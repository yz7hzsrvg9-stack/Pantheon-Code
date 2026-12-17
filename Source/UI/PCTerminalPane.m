#import "PCTerminalPane.h"
#import "../Terminal/PCTerminalANSIParser.h"

@class PCTerminalPane;

@interface PCTerminalInputField : NSTextField
{
    PCTerminalPane *_terminalPane;
}
- (void)setTerminalPane:(PCTerminalPane *)pane;
@end

@interface PCTerminalFieldEditor : NSTextView
{
    PCTerminalPane *_terminalPane;
}
- (void)setTerminalPane:(PCTerminalPane *)pane;
@end

@interface PCTerminalPane (Private)
- (BOOL)sendPhysicalControlCharacter:(unsigned char)character;
- (void)sendPressed:(id)sender;
- (void)interruptPressed:(id)sender;
- (void)restartPressed:(id)sender;
- (void)startSession;
- (void)appendOutput:(NSString *)text;
- (NSString *)historyDefaultsKey;
- (void)loadHistory;
- (void)saveHistory;
- (void)resizeSession;
- (void)updateInputSecurity;
- (void)setInputSecure:(BOOL)secure;
- (BOOL)rerouteSecretEvent:(NSEvent *)event;
@end

@interface PCTerminalSecurityPoller : NSObject { PCTerminalPane *_pane; }
- (id)initWithPane:(PCTerminalPane *)pane;
- (void)poll:(NSTimer *)timer;
@end
@implementation PCTerminalSecurityPoller
- (id)initWithPane:(PCTerminalPane *)pane { self=[super init]; if (self) _pane=pane; return self; }
- (void)poll:(NSTimer *)timer { (void)timer; [_pane updateInputSecurity]; }
@end

@implementation PCTerminalInputField

- (void)setTerminalPane:(PCTerminalPane *)pane
{
    _terminalPane = pane;
}

@end

@implementation PCTerminalFieldEditor

- (void)setTerminalPane:(PCTerminalPane *)pane
{
    _terminalPane = pane;
}

- (void)keyDown:(NSEvent *)event
{
    if ([_terminalPane rerouteSecretEvent:event]) return;
    unsigned int flags = [event modifierFlags];
    if ((flags & NSControlKeyMask) != 0 &&
        (flags & (NSCommandKeyMask | NSAlternateKeyMask)) == 0) {
        NSString *plain = [[event charactersIgnoringModifiers] lowercaseString];
        if ([plain length] == 1) {
            unichar ch = [plain characterAtIndex:0];
            if (ch >= 'a' && ch <= 'z') {
                unsigned char control = (unsigned char)(ch - 'a' + 1);
                if ([_terminalPane sendPhysicalControlCharacter:control])
                    return;
            }
        }
    }
    [super keyDown:event];
}

@end

@implementation PCTerminalPane

- (id)initWithFrame:(NSRect)frame
{
    self = [super initWithFrame:frame];
    if (self) {
        _parser = [[PCTerminalANSIParser alloc] init];
        _history = [[NSMutableArray alloc] init];
        _historyIndex = 0;

        _statusLabel = [[NSTextField alloc] initWithFrame:NSMakeRect(8, NSHeight(frame)-24, NSWidth(frame)-230, 16)];
        [_statusLabel setEditable:NO]; [_statusLabel setSelectable:NO]; [_statusLabel setBordered:NO]; [_statusLabel setDrawsBackground:NO];
        [_statusLabel setFont:[NSFont systemFontOfSize:10.0]]; [_statusLabel setTextColor:[NSColor darkGrayColor]];
        [_statusLabel setStringValue:@"Terminal not started."];
        [_statusLabel setAutoresizingMask:NSViewWidthSizable | NSViewMinYMargin];
        [self addSubview:_statusLabel];

        _interruptButton = [[NSButton alloc] initWithFrame:NSMakeRect(NSWidth(frame)-214, NSHeight(frame)-30, 64, 22)];
        [_interruptButton setTitle:@"Ctrl-C"]; [_interruptButton setBezelStyle:NSRoundedBezelStyle];
        [_interruptButton setTarget:self]; [_interruptButton setAction:@selector(interruptPressed:)]; [_interruptButton setEnabled:NO];
        [_interruptButton setAutoresizingMask:NSViewMinXMargin | NSViewMinYMargin]; [self addSubview:_interruptButton];

        _restartButton = [[NSButton alloc] initWithFrame:NSMakeRect(NSWidth(frame)-144, NSHeight(frame)-30, 70, 22)];
        [_restartButton setTitle:@"Start"]; [_restartButton setBezelStyle:NSRoundedBezelStyle]; [_restartButton setEnabled:NO];
        [_restartButton setTarget:self]; [_restartButton setAction:@selector(restartPressed:)];
        [_restartButton setAutoresizingMask:NSViewMinXMargin | NSViewMinYMargin]; [self addSubview:_restartButton];

        _sendButton = [[NSButton alloc] initWithFrame:NSMakeRect(NSWidth(frame)-68, 4, 60, 22)];
        [_sendButton setTitle:@"Send"]; [_sendButton setBezelStyle:NSRoundedBezelStyle];
        [_sendButton setTarget:self]; [_sendButton setAction:@selector(sendPressed:)]; [_sendButton setEnabled:NO];
        [_sendButton setAutoresizingMask:NSViewMinXMargin | NSViewMaxYMargin]; [self addSubview:_sendButton];
        /* 13 Dec (owner): the buttons were clipped: a regular rounded button needs about 32 points, these have 22.
         * The small size is drawn whole at 22 points. */
        {
            NSButton *buttons[3]; NSUInteger i;
            buttons[0]=_interruptButton; buttons[1]=_restartButton; buttons[2]=_sendButton;
            for (i=0U; i<3U; i++) {
                [[buttons[i] cell] setControlSize:NSSmallControlSize];
                [buttons[i] setFont:[NSFont systemFontOfSize:[NSFont systemFontSizeForControlSize:NSSmallControlSize]]];
            }
        }

        _inputField = [[PCTerminalInputField alloc] initWithFrame:NSMakeRect(8, 4, NSWidth(frame)-82, 22)];
        [(PCTerminalInputField *)_inputField setTerminalPane:self];
        [_inputField setTarget:self]; [_inputField setAction:@selector(sendPressed:)]; [_inputField setDelegate:self];
        [_inputField setEnabled:NO];
        [_inputField setAutoresizingMask:NSViewWidthSizable | NSViewMaxYMargin]; [self addSubview:_inputField];

        _secureInputField = [[NSSecureTextField alloc] initWithFrame:[_inputField frame]];
        [_secureInputField setTarget:self]; [_secureInputField setAction:@selector(sendPressed:)];
        [_secureInputField setAutoresizingMask:NSViewWidthSizable | NSViewMaxYMargin];
        [_secureInputField setEnabled:NO]; [_secureInputField setHidden:YES]; [self addSubview:_secureInputField];

        PCTerminalSecurityPoller *poller=[[[PCTerminalSecurityPoller alloc] initWithPane:self] autorelease];
        _securityTimer=[[NSTimer timerWithTimeInterval:0.1 target:poller selector:@selector(poll:) userInfo:nil repeats:YES] retain];
        [[NSRunLoop mainRunLoop] addTimer:_securityTimer forMode:NSRunLoopCommonModes];

        _terminalFieldEditor = [[PCTerminalFieldEditor alloc] initWithFrame:NSZeroRect];
        [(PCTerminalFieldEditor *)_terminalFieldEditor setTerminalPane:self];
        [_terminalFieldEditor setFieldEditor:YES];
        [_terminalFieldEditor setRichText:NO];

        NSScrollView *scroll = [[[NSScrollView alloc] initWithFrame:NSMakeRect(0, 30, NSWidth(frame), MAX((CGFloat)1.0, NSHeight(frame)-62))] autorelease];
        [scroll setHasVerticalScroller:YES]; [scroll setHasHorizontalScroller:YES]; [scroll setBorderType:NSBezelBorder];
        [scroll setAutoresizingMask:NSViewWidthSizable | NSViewHeightSizable];
        _outputTextView = [[NSTextView alloc] initWithFrame:[[scroll contentView] bounds]];
        [_outputTextView setEditable:NO]; [_outputTextView setSelectable:YES]; [_outputTextView setRichText:NO];
        [_outputTextView setFont:[NSFont userFixedPitchFontOfSize:10.0]];
        [_outputTextView setString:@"Interactive shell will start when a workspace is opened.\n"];
        [scroll setDocumentView:_outputTextView]; [self addSubview:scroll];
    }
    return self;
}

- (NSString *)historyDefaultsKey
{
    return [NSString stringWithFormat:@"PCTerminalHistory::%@", (_workspaceRoot != nil ? _workspaceRoot : @"")];
}

- (void)loadHistory
{
    [_history removeAllObjects];
    NSArray *saved = [[NSUserDefaults standardUserDefaults] arrayForKey:[self historyDefaultsKey]];
    if ([saved isKindOfClass:[NSArray class]]) [_history addObjectsFromArray:saved];
    _historyIndex = (NSInteger)[_history count];
}

- (void)saveHistory
{
    while ([_history count] > 100) [_history removeObjectAtIndex:0];
    [[NSUserDefaults standardUserDefaults] setObject:_history forKey:[self historyDefaultsKey]];
}

- (void)setWorkspaceRoot:(NSString *)workspaceRoot
{
    if (!((_workspaceRoot==workspaceRoot) || [_workspaceRoot isEqual:workspaceRoot]))
        [self appendOutput:[NSString stringWithFormat:@"\n[Terminal workspace changed: %@ → %@]\n",
            ([_workspaceRoot length] > 0U ? _workspaceRoot : @"no workspace"),
            ([workspaceRoot length] > 0U ? workspaceRoot : @"no workspace")]];
    [self stopTerminal];
    [_workspaceRoot release]; _workspaceRoot = [workspaceRoot copy];
    [[self window] endEditingFor:_secureInputField];
    [_inputField setStringValue:@""]; [_secureInputField setStringValue:@""]; [self setInputSecure:NO];
    [_restartButton setTitle:@"Start"]; [_restartButton setEnabled:([_workspaceRoot length]>0U)];
    [self loadHistory];
    if ([_workspaceRoot length] > 0) [self startSession];
    else {
        [_session setDelegate:nil]; [_session release]; _session=nil;
        [_parser reset];
        [_sendButton setEnabled:NO]; [_interruptButton setEnabled:NO];
        [_inputField setEnabled:NO]; [_secureInputField setEnabled:NO];
        [_statusLabel setStringValue:@"No workspace selected."];
    }
}

- (void)startSession
{
    if ([_workspaceRoot length]==0U) { NSBeep(); return; }
    if (_session != nil)
        [_session setDelegate:nil];

    [_session release];
    _session = [[PCTerminalSession alloc] initWithWorkspaceRoot:_workspaceRoot];
    [_session setDelegate:self];
    [_parser reset];
    _reportedColumns=0; _reportedRows=0;
    if ([_session start]) {
        [_statusLabel setStringValue:[NSString stringWithFormat:@"Interactive %@ • %@", [[_session shellPath] lastPathComponent], _workspaceRoot]];
        [_sendButton setEnabled:YES]; [_interruptButton setEnabled:YES];
        [_inputField setEnabled:YES]; [_secureInputField setEnabled:YES]; [_restartButton setTitle:@"Restart"];
        [self resizeSession];
    } else {
        [_statusLabel setStringValue:@"Unable to start local PTY shell."];
        [_sendButton setEnabled:NO]; [_interruptButton setEnabled:NO];
        [_inputField setEnabled:NO]; [_secureInputField setEnabled:NO];
    }
}

- (void)stopTerminal
{
    [_session stop];
}

- (void)restartPressed:(id)sender
{
    if ([_workspaceRoot length]==0U) { NSBeep(); return; }
    [self stopTerminal];
    [self appendOutput:@"\n[Restarting terminal]\n"];
    [self startSession];
}

- (BOOL)sendPhysicalControlCharacter:(unsigned char)character
{
    if (_session == nil || ![_session isRunning]) return NO;
    return [_session writeControlCharacter:character];
}

- (void)sendPressed:(id)sender
{
    NSTextField *field=(_secureMode ? (NSTextField *)_secureInputField : _inputField);
    NSString *line = [field stringValue];
    if (![line length] || ![_session isRunning]) return;
    /* Rev5 closure S5 (W1-29-012): the history is persisted in plaintext (like a shell's history file), so a line typed at a
     * password prompt (echo off, canonical: sudo/ssh/su) is never recorded, nor - as with HISTCONTROL=ignorespace - a line
     * the user starts with a space to keep it out of history. */
    BOOL historyEligible = !_secureMode && ![_session isReadingSecretInput] && ![line hasPrefix:@" "];
    if (![_session writeString:[line stringByAppendingString:@"\n"]]) {
        NSBeep();
        [_statusLabel setStringValue:@"Terminal input was not queued. Retry after pending input drains or restart the terminal."];
        return;
    }
    if (historyEligible) {
        [_history addObject:line]; [self saveHistory];
    }
    _historyIndex = (NSInteger)[_history count];
    if (_secureMode) {
        NSText *editor=[field currentEditor];
        BOOL focused=(editor!=nil && [[self window] firstResponder]==editor);
        if (focused) [[self window] endEditingFor:field];
        [field setStringValue:@""];
        [self setInputSecure:NO];
        if (focused) [[self window] makeFirstResponder:_inputField];
    } else [field setStringValue:@""];
}

- (void)setInputSecure:(BOOL)secure
{
    if (secure==_secureMode) return;
    NSTextField *old=(_secureMode ? (NSTextField *)_secureInputField : _inputField);
    NSTextField *next=(secure ? (NSTextField *)_secureInputField : _inputField);
    NSText *editor=[old currentEditor];
    BOOL focused=(editor!=nil && [[self window] firstResponder]==editor);
    if (focused) [[self window] endEditingFor:old];
    NSString *draft=[[[old stringValue] copy] autorelease];
    [old setStringValue:@""]; [old setHidden:YES];
    _secureMode=secure; [next setStringValue:draft]; [next setHidden:NO];
    if (focused) [[self window] makeFirstResponder:next];
}

- (void)updateInputSecurity
{
    if (!_secureMode && [_session isReadingSecretInput]) [self setInputSecure:YES];
}

- (BOOL)rerouteSecretEvent:(NSEvent *)event
{
    if (_secureMode || ![_session isReadingSecretInput]) return NO;
    [self setInputSecure:YES];
    if ([[self window] firstResponder] == [_secureInputField currentEditor]) {
        [[self window] sendEvent:event];
        return YES;
    }
    return YES;
}

- (void)interruptPressed:(id)sender
{
    if (![_session writeControlCharacter:0x03]) {
        NSBeep(); [_statusLabel setStringValue:@"Interrupt could not be sent; try again."];
    }
}

- (void)terminalSession:(id)session didReceiveData:(NSData *)data
{
    if (session != _session)
        return;
    [self updateInputSecurity];
    NSString *clean = [_parser consumeData:data];
    if ([clean length] > 0) [self appendOutput:clean];
}

- (void)terminalSession:(id)session didDropOutputBytes:(unsigned long long)count
{
    if (session != _session) return;
    [_parser reset];
    [self appendOutput:[NSString stringWithFormat:@"\n[Pantheon Code: %llu bytes of terminal output were dropped because the display could not keep up.]\n",count]];
}

- (void)terminalSessionDidExit:(id)session result:(NSDictionary *)result
{
    if (session != _session) return;
    [self appendOutput:[_parser finish]];
    if (![[result objectForKey:@"capture_complete"] boolValue])
        [self appendOutput:@"\n[Terminal output may be incomplete.]\n"];
    if ([[result objectForKey:@"wait_status_lost"] boolValue])
        [_statusLabel setStringValue:@"Terminal ended • termination unknown"];
    else if ([result objectForKey:@"signal"]!=nil)
        [_statusLabel setStringValue:[NSString stringWithFormat:@"Terminal ended • signal %@",[result objectForKey:@"signal"]]];
    else
        [_statusLabel setStringValue:[NSString stringWithFormat:@"Terminal exited • status %@",[result objectForKey:@"exit_status"]]];
    [_sendButton setEnabled:NO]; [_interruptButton setEnabled:NO];
    [_inputField setEnabled:NO]; [_secureInputField setEnabled:NO];
}

- (void)appendOutput:(NSString *)text
{
    if ([text length] == 0)
        return;

    NSTextStorage *storage = [_outputTextView textStorage];
    [storage beginEditing];
    NSUInteger start=0, i;
    for (i=0; i<[text length]; i++) if ([text characterAtIndex:i]=='\b') {
        if (i>start) [storage appendAttributedString:[[[NSAttributedString alloc] initWithString:[text substringWithRange:NSMakeRange(start,i-start)]] autorelease]];
        if ([storage length]>0) {
            NSRange prior=[[storage string] rangeOfComposedCharacterSequenceAtIndex:[storage length]-1];
            [storage deleteCharactersInRange:prior];
        }
        start=i+1;
    }
    if (start<[text length]) [storage appendAttributedString:[[[NSAttributedString alloc] initWithString:[text substringFromIndex:start]] autorelease]];

    /*
     * Keep the visible transcript bounded without deleting a few bytes on
     * every append. Trimming back to a lower watermark reduces repeated
     * NSLayoutManager work during sustained xcodebuild/find output.
     */
    if ([storage length] > (512 * 1024)) {
        NSUInteger keep = (448 * 1024);
        NSUInteger remove = [storage length] - keep;
        NSRange boundary=[[storage string] rangeOfComposedCharacterSequenceAtIndex:remove];
        if (boundary.location!=remove) remove=NSMaxRange(boundary);
        [storage deleteCharactersInRange:NSMakeRange(0, remove)];
    }
    [storage endEditing];
    [_outputTextView scrollRangeToVisible:NSMakeRange([storage length], 0)];
}

- (BOOL)ownsInputControl:(id)control
{
    return (control == _inputField);
}

- (NSTextView *)terminalFieldEditor
{
    return _terminalFieldEditor;
}


- (void)resizeSession
{
    if (_session == nil) return;
    /* Only tell the shell about real, visible sizes, and only when they change: every size report makes the shell
     * redraw its prompt, and a hidden or collapsed pane reported 20 columns, so the prompt was reprinted and wrapped
     * over and over as the window laid itself out (seen on the MacBook, 12 Dec). */
    if ([self isHiddenOrHasHiddenAncestor] || [self window]==nil || NSWidth([self bounds])<240.0 || NSHeight([self bounds])<90.0) return;
    NSFont *font = [_outputTextView font];
    CGFloat charWidth = [@"M" sizeWithAttributes:[NSDictionary dictionaryWithObject:font forKey:NSFontAttributeName]].width;
    CGFloat lineHeight = [font ascender] - [font descender] + [font leading];
    if (charWidth < 1.0) charWidth = 7.0;
    if (lineHeight < 1.0) lineHeight = 12.0;
    unsigned short columns = (unsigned short)MAX(20.0, ((NSWidth([self bounds]) - 18.0) / charWidth));
    unsigned short rows = (unsigned short)MAX(4.0, ((NSHeight([self bounds]) - 70.0) / lineHeight));
    if (columns==_reportedColumns && rows==_reportedRows) return;
    _reportedColumns=columns; _reportedRows=rows;
    [_session resizeToColumns:columns rows:rows];
}

- (void)viewDidUnhide
{
    [super viewDidUnhide];
    [self resizeSession];
}

- (void)setFrameSize:(NSSize)newSize
{
    [super setFrameSize:newSize];
    [self resizeSession];
}

- (BOOL)control:(NSControl *)control textView:(NSTextView *)textView doCommandBySelector:(SEL)commandSelector
{
    if (control != _inputField) return NO;
    if (commandSelector == @selector(moveUp:)) {
        if (_historyIndex > 0) _historyIndex--;
        if (_historyIndex >= 0 && (NSUInteger)_historyIndex < [_history count])
            [_inputField setStringValue:[_history objectAtIndex:(NSUInteger)_historyIndex]];
        return YES;
    }
    if (commandSelector == @selector(moveDown:)) {
        if (_historyIndex < (NSInteger)[_history count]) _historyIndex++;
        if (_historyIndex >= (NSInteger)[_history count]) [_inputField setStringValue:@""];
        else [_inputField setStringValue:[_history objectAtIndex:(NSUInteger)_historyIndex]];
        return YES;
    }
    return NO;
}

- (void)dealloc
{
    if (_session != nil)
        [_session setDelegate:nil];

    [self stopTerminal];
    [_securityTimer invalidate]; [_securityTimer release];
    [_workspaceRoot release]; [_session release]; [_parser release];
    [_outputTextView release]; [_inputField release]; [_secureInputField release]; [_terminalFieldEditor release]; [_sendButton release];
    [_interruptButton release]; [_restartButton release]; [_statusLabel release];
    [_history release];
    [super dealloc];
}

@end
