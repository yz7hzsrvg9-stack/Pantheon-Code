#import "../AI/PCAIProviderRegistry.h"
#import "PCAppDelegate.h"
#import "../Process/PCProcessLauncher.h"
#import "PCMainWindowController.h"
#import "PCPreferencesWindowController.h"
#import "../UI/PCHelpWindowController.h"

/*
 * Pantheon donor pattern:
 * AppKit implements -setAppleMenu: on the classic systems we target,
 * although the public SDK header does not declare it. Redeclare the
 * selector locally so GCC 4.0 can type-check the call cleanly.
 */
@interface NSApplication (PCAppleMenuDeclaration)
- (void)setAppleMenu:(NSMenu *)menu;
@end


@interface PCAppDelegate (Private)
- (void)buildMainMenu;
- (NSMenuItem *)menuItemWithTitle:(NSString *)title
                           action:(SEL)action
                    keyEquivalent:(NSString *)keyEquivalent
                           target:(id)target;
@end

@implementation PCAppDelegate

- (void)applicationDidFinishLaunching:(NSNotification *)notification
{
    [self buildMainMenu];

    NSString *iconPath =
        [[NSBundle mainBundle]
            pathForResource:@"Pantheon_Code_Logo"
                     ofType:@"icns"];

    if ([iconPath length] > 0) {
        NSImage *applicationIcon =
            [[[NSImage alloc]
                initWithContentsOfFile:iconPath] autorelease];

        if (applicationIcon != nil)
            [NSApp setApplicationIconImage:applicationIcon];
    }

    _preferencesWindowController =
        [[PCPreferencesWindowController alloc] init];

    _helpWindowController =
        [[PCHelpWindowController alloc] init];

    _mainWindowController =
        [[PCMainWindowController alloc] init];

    [_mainWindowController showWindow:self];
    [_mainWindowController restoreLastWorkspaceIfAvailable];
    [NSApp activateIgnoringOtherApps:YES];
}

- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)sender
{
    return YES;
}

/* G5C11 D-3: the main window is the only control surface; a Dock click with no visible window brings it back. */
- (BOOL)applicationShouldHandleReopen:(NSApplication *)sender hasVisibleWindows:(BOOL)flag
{
    if (!flag && _mainWindowController != nil)
        [_mainWindowController showWindow:self];
    return YES;
}

/* D18-01: every exit (Quit, last window closed, restart) is admitted here and
 * then runs the single host-service teardown before the process exits. */
- (NSApplicationTerminateReply)applicationShouldTerminate:(NSApplication *)sender
{
    if (_mainWindowController == nil)
        return NSTerminateNow;
    if (_restartTerminationApproved) {
        /* G5C11 D-2: an approved restart is re-admitted at the moment of termination; the process never exits over an Agent
         * operation that started after the restart was admitted.  The saved settings stand; the relaunch helper waits for exit. */
        if (![_mainWindowController agentOperationActive]) {
            if ([_mainWindowController prepareForApplicationTermination]) return NSTerminateNow;
            _restartTerminationApproved = NO;
            return NSTerminateCancel;
        }
        _restartTerminationApproved = NO;
        NSRunAlertPanel(@"Restart Deferred",
            @"An Agent operation started before Pantheon Code could restart. Your connection settings are saved. Stop the task or let it finish, then quit Pantheon Code; it will reopen with the new settings.",
            @"OK", nil, nil);
        return NSTerminateCancel;
    }
    return ([_mainWindowController prepareForApplicationTermination]
        ? NSTerminateNow : NSTerminateCancel);
}

- (void)applicationWillTerminate:(NSNotification *)notification
{
    [_mainWindowController shutdownHostServices];
}

- (NSMenuItem *)menuItemWithTitle:(NSString *)title
                           action:(SEL)action
                    keyEquivalent:(NSString *)keyEquivalent
                           target:(id)target
{
    NSMenuItem *item =
        [[[NSMenuItem alloc]
            initWithTitle:title
                   action:action
            keyEquivalent:
                (keyEquivalent != nil ? keyEquivalent : @"")]
            autorelease];

    [item setTarget:target];
    return item;
}

- (void)buildMainMenu
{
    /*
     * Use the proven Pantheon nibless-menu ordering.
     *
     * Do NOT install mainMenu on NSApp yet. First build and designate the
     * application submenu; install the complete main menu only after every
     * top-level menu has been added.
     */
    NSMenu *mainMenu =
        [[NSMenu alloc] initWithTitle:@""];

    NSMenuItem *appRoot =
        [[NSMenuItem alloc]
            initWithTitle:@""
                   action:NULL
            keyEquivalent:@""];

    NSMenu *appMenu =
        [[NSMenu alloc] initWithTitle:@"Pantheon Code"];

    [appMenu addItem:
        [self menuItemWithTitle:@"About Pantheon Code"
                         action:@selector(showAbout:)
                  keyEquivalent:@""
                         target:self]];

    [appMenu addItem:[NSMenuItem separatorItem]];

    [appMenu addItem:
        [self menuItemWithTitle:@"Preferences…"
                         action:@selector(showPreferences:)
                  keyEquivalent:@","
                         target:self]];

    [appMenu addItem:[NSMenuItem separatorItem]];

    NSMenuItem *servicesRoot =
        [[[NSMenuItem alloc]
            initWithTitle:@"Services"
                   action:NULL
            keyEquivalent:@""] autorelease];

    NSMenu *servicesMenu =
        [[[NSMenu alloc]
            initWithTitle:@"Services"] autorelease];

    [servicesRoot setSubmenu:servicesMenu];
    [appMenu addItem:servicesRoot];
    [NSApp setServicesMenu:servicesMenu];

    [appMenu addItem:[NSMenuItem separatorItem]];

    [appMenu addItem:
        [self menuItemWithTitle:@"Hide Pantheon Code"
                         action:@selector(hide:)
                  keyEquivalent:@"h"
                         target:NSApp]];

    NSMenuItem *hideOthers =
        [self menuItemWithTitle:@"Hide Others"
                         action:@selector(hideOtherApplications:)
                  keyEquivalent:@"h"
                         target:NSApp];

    [hideOthers setKeyEquivalentModifierMask:
        (NSCommandKeyMask | NSAlternateKeyMask)];

    [appMenu addItem:hideOthers];

    [appMenu addItem:
        [self menuItemWithTitle:@"Show All"
                         action:@selector(unhideAllApplications:)
                  keyEquivalent:@""
                         target:NSApp]];

    [appMenu addItem:[NSMenuItem separatorItem]];

    [appMenu addItem:
        [self menuItemWithTitle:@"Quit Pantheon Code"
                         action:@selector(terminate:)
                  keyEquivalent:@"q"
                         target:NSApp]];

    /*
     * This is the critical Pantheon ordering:
     *
     * 1. Populate the application submenu.
     * 2. Attach it to the blank root item.
     * 3. Tell AppKit which submenu is the application menu.
     * 4. Add that root item to mainMenu.
     * 5. Install mainMenu only after every menu is complete.
     */
    [appRoot setSubmenu:appMenu];
    [NSApp setAppleMenu:appMenu];
    [mainMenu addItem:appRoot];

    [appMenu release];
    [appRoot release];

    /*
     * File
     */
    NSMenuItem *fileRoot =
        [[[NSMenuItem alloc]
            initWithTitle:@"File"
                   action:NULL
            keyEquivalent:@""] autorelease];

    NSMenu *fileMenu =
        [[[NSMenu alloc] initWithTitle:@"File"] autorelease];

    [fileMenu addItem:
        [self menuItemWithTitle:@"Open Workspace Folder…"
                         action:@selector(openWorkspace:)
                  keyEquivalent:@"o"
                         target:nil]];

    [fileMenu addItem:[NSMenuItem separatorItem]];

    [fileMenu addItem:
        [self menuItemWithTitle:@"Open Project in Xcode"
                         action:@selector(openProjectInXcode:)
                  keyEquivalent:@""
                         target:nil]];

    [fileMenu addItem:
        [self menuItemWithTitle:@"Open Selected Item in Xcode"
                         action:@selector(openSelectedItemInXcode:)
                  keyEquivalent:@""
                         target:nil]];

    [fileMenu addItem:
        [self menuItemWithTitle:@"Reveal Selected Item in Finder"
                         action:@selector(revealSelectedItemInFinder:)
                  keyEquivalent:@""
                         target:nil]];

    [fileMenu addItem:[NSMenuItem separatorItem]];

    [fileMenu addItem:
        [self menuItemWithTitle:@"Save Source File"
                         action:@selector(saveEditorFile:)
                  keyEquivalent:@"s"
                         target:nil]];

    [fileMenu addItem:[NSMenuItem separatorItem]];

    [fileMenu addItem:
        [self menuItemWithTitle:@"Close Window"
                         action:@selector(performClose:)
                  keyEquivalent:@"w"
                         target:nil]];

    [fileRoot setSubmenu:fileMenu];
    [mainMenu addItem:fileRoot];

    /*
     * Edit
     */
    NSMenuItem *editRoot =
        [[[NSMenuItem alloc]
            initWithTitle:@"Edit"
                   action:NULL
            keyEquivalent:@""] autorelease];

    NSMenu *editMenu =
        [[[NSMenu alloc] initWithTitle:@"Edit"] autorelease];

    [editMenu addItem:
        [self menuItemWithTitle:@"Undo"
                         action:@selector(undo:)
                  keyEquivalent:@"z"
                         target:nil]];

    NSMenuItem *redo =
        [self menuItemWithTitle:@"Redo"
                         action:@selector(redo:)
                  keyEquivalent:@"z"
                         target:nil];

    [redo setKeyEquivalentModifierMask:
        (NSCommandKeyMask | NSShiftKeyMask)];

    [editMenu addItem:redo];
    [editMenu addItem:[NSMenuItem separatorItem]];

    [editMenu addItem:
        [self menuItemWithTitle:@"Cut"
                         action:@selector(cut:)
                  keyEquivalent:@"x"
                         target:nil]];

    [editMenu addItem:
        [self menuItemWithTitle:@"Copy"
                         action:@selector(copy:)
                  keyEquivalent:@"c"
                         target:nil]];

    [editMenu addItem:
        [self menuItemWithTitle:@"Paste"
                         action:@selector(paste:)
                  keyEquivalent:@"v"
                         target:nil]];

    [editMenu addItem:
        [self menuItemWithTitle:@"Select All"
                         action:@selector(selectAll:)
                  keyEquivalent:@"a"
                         target:nil]];

    [editMenu addItem:[NSMenuItem separatorItem]];

    NSMenuItem *findRoot =
        [[[NSMenuItem alloc]
            initWithTitle:@"Find"
                   action:NULL
            keyEquivalent:@""] autorelease];

    NSMenu *findMenu =
        [[[NSMenu alloc] initWithTitle:@"Find"] autorelease];

    NSMenuItem *find =
        [self menuItemWithTitle:@"Find…"
                         action:@selector(performFindPanelAction:)
                  keyEquivalent:@"f"
                         target:nil];

    [find setTag:NSFindPanelActionShowFindPanel];
    [findMenu addItem:find];

    NSMenuItem *findNext =
        [self menuItemWithTitle:@"Find Next"
                         action:@selector(performFindPanelAction:)
                  keyEquivalent:@"g"
                         target:nil];

    [findNext setTag:NSFindPanelActionNext];
    [findMenu addItem:findNext];

    NSMenuItem *findPrevious =
        [self menuItemWithTitle:@"Find Previous"
                         action:@selector(performFindPanelAction:)
                  keyEquivalent:@"g"
                         target:nil];

    [findPrevious setTag:NSFindPanelActionPrevious];
    [findPrevious setKeyEquivalentModifierMask:
        (NSCommandKeyMask | NSShiftKeyMask)];

    [findMenu addItem:findPrevious];
    [findMenu addItem:[NSMenuItem separatorItem]];

    NSMenuItem *findProject =
        [self menuItemWithTitle:@"Find in Project…"
                         action:@selector(focusProjectSearch:)
                  keyEquivalent:@"f"
                         target:nil];

    [findProject setKeyEquivalentModifierMask:
        (NSCommandKeyMask | NSShiftKeyMask)];

    [findMenu addItem:findProject];

    [findRoot setSubmenu:findMenu];
    [editMenu addItem:findRoot];

    [editMenu addItem:
        [self menuItemWithTitle:@"Go to Line…"
                         action:@selector(focusEditorGoToLine:)
                  keyEquivalent:@"l"
                         target:nil]];

    [editRoot setSubmenu:editMenu];
    [mainMenu addItem:editRoot];

    /*
     * View
     */
    NSMenuItem *viewRoot =
        [[[NSMenuItem alloc]
            initWithTitle:@"View"
                   action:NULL
            keyEquivalent:@""] autorelease];

    NSMenu *viewMenu =
        [[[NSMenu alloc] initWithTitle:@"View"] autorelease];

    [viewMenu addItem:
        [self menuItemWithTitle:@"Problems"
                         action:@selector(showProblemsPane:)
                  keyEquivalent:@""
                         target:nil]];

    [viewMenu addItem:
        [self menuItemWithTitle:@"Build"
                         action:@selector(showBuildPane:)
                  keyEquivalent:@""
                         target:nil]];

    [viewMenu addItem:
        [self menuItemWithTitle:@"Changes"
                         action:@selector(showChangesPane:)
                  keyEquivalent:@""
                         target:nil]];

    [viewMenu addItem:
        [self menuItemWithTitle:@"Tasks"
                         action:@selector(showTasksPane:)
                  keyEquivalent:@""
                         target:nil]];

    [viewMenu addItem:
        [self menuItemWithTitle:@"Search"
                         action:@selector(showSearchPane:)
                  keyEquivalent:@""
                         target:nil]];

    [viewMenu addItem:[self menuItemWithTitle:@"Commands" action:@selector(showCommandsPane:) keyEquivalent:@"" target:nil]];
    [viewMenu addItem:[self menuItemWithTitle:@"Terminal" action:@selector(showTerminalPane:) keyEquivalent:@"" target:nil]];
    [viewMenu addItem:[self menuItemWithTitle:@"Runtime" action:@selector(showRuntimePane:) keyEquivalent:@"" target:nil]];
    [viewMenu addItem:[self menuItemWithTitle:@"Debug" action:@selector(showDebuggerPane:) keyEquivalent:@"" target:nil]];
    [viewMenu addItem:[NSMenuItem separatorItem]];
    [viewMenu addItem:[self menuItemWithTitle:@"Investigation Layout" action:@selector(showInvestigationLayout:) keyEquivalent:@"" target:nil]];
    [viewMenu addItem:[self menuItemWithTitle:@"Development Layout" action:@selector(showDevelopmentLayout:) keyEquivalent:@"" target:nil]];
    [viewMenu addItem:[NSMenuItem separatorItem]];
    [viewMenu addItem:[self menuItemWithTitle:@"Bigger Text" action:@selector(w34BiggerText:) keyEquivalent:@"+" target:self]];
    [viewMenu addItem:[self menuItemWithTitle:@"Smaller Text" action:@selector(w34SmallerText:) keyEquivalent:@"-" target:self]];
    [viewRoot setSubmenu:viewMenu];
    [mainMenu addItem:viewRoot];

    /*
     * Build
     */
    NSMenuItem *buildRoot =
        [[[NSMenuItem alloc]
            initWithTitle:@"Build"
                   action:NULL
            keyEquivalent:@""] autorelease];

    NSMenu *buildMenu =
        [[[NSMenu alloc] initWithTitle:@"Build"] autorelease];

    [buildMenu addItem:
        [self menuItemWithTitle:@"Build Xcode Project"
                         action:@selector(buildWorkspace:)
                  keyEquivalent:@"b"
                         target:nil]];

    [buildRoot setSubmenu:buildMenu];
    [mainMenu addItem:buildRoot];

    NSMenuItem *taskRoot = [[[NSMenuItem alloc] initWithTitle:@"Task" action:NULL keyEquivalent:@""] autorelease];
    NSMenu *taskMenu = [[[NSMenu alloc] initWithTitle:@"Task"] autorelease];
    [taskMenu addItem:[self menuItemWithTitle:@"Send" action:@selector(runAgentPrompt:) keyEquivalent:@"" target:nil]];
    [taskMenu addItem:[self menuItemWithTitle:@"Stop" action:@selector(cancelAgent:) keyEquivalent:@"." target:nil]];
    [taskMenu addItem:[self menuItemWithTitle:@"Record Test Result…" action:@selector(returnUserTest:) keyEquivalent:@"" target:nil]];   /* restored 15 Dec */
    [taskMenu addItem:[self menuItemWithTitle:@"Requirements…" action:@selector(editAgentRequirements:) keyEquivalent:@"" target:nil]];
    [taskMenu addItem:[self menuItemWithTitle:@"Scope Change…" action:@selector(recordAgentScopeChange:) keyEquivalent:@"" target:nil]];
    [taskMenu addItem:[self menuItemWithTitle:@"New Investigation" action:@selector(newInvestigation:) keyEquivalent:@"" target:nil]];   /* 17 Dec (owner) */
    [taskMenu addItem:[self menuItemWithTitle:@"End Investigation…" action:@selector(endAgentInvestigation:) keyEquivalent:@"" target:nil]];
    [taskMenu addItem:[self menuItemWithTitle:@"Switch Workspace History…" action:@selector(switchWorkspaceHistory:) keyEquivalent:@"" target:nil]];
    NSMenuItem *exportRoot=[[[NSMenuItem alloc] initWithTitle:@"Export" action:NULL keyEquivalent:@""] autorelease];
    NSMenu *exportMenu=[[[NSMenu alloc] initWithTitle:@"Export"] autorelease];
    [exportMenu addItem:[self menuItemWithTitle:@"Progress Report…" action:@selector(exportW33Progress:) keyEquivalent:@"" target:nil]];
    [exportMenu addItem:[self menuItemWithTitle:@"Full Task Record…" action:@selector(exportW33Record:) keyEquivalent:@"" target:nil]];
    [exportRoot setSubmenu:exportMenu]; [taskMenu addItem:exportRoot];

    [taskRoot setSubmenu:taskMenu];
    [mainMenu addItem:taskRoot];

    /*
     * Window
     */
    NSMenuItem *windowRoot =
        [[[NSMenuItem alloc]
            initWithTitle:@"Window"
                   action:NULL
            keyEquivalent:@""] autorelease];

    NSMenu *windowMenu =
        [[[NSMenu alloc] initWithTitle:@"Window"] autorelease];

    [windowMenu addItem:
        [self menuItemWithTitle:@"Minimize"
                         action:@selector(performMiniaturize:)
                  keyEquivalent:@"m"
                         target:nil]];

    [windowMenu addItem:
        [self menuItemWithTitle:@"Zoom"
                         action:@selector(performZoom:)
                  keyEquivalent:@""
                         target:nil]];

    [windowMenu addItem:[NSMenuItem separatorItem]];

    [windowMenu addItem:
        [self menuItemWithTitle:@"Bring All to Front"
                         action:@selector(arrangeInFront:)
                  keyEquivalent:@""
                         target:NSApp]];

    [windowRoot setSubmenu:windowMenu];
    [mainMenu addItem:windowRoot];
    [NSApp setWindowsMenu:windowMenu];

    /*
     * Help
     */
    NSMenuItem *helpRoot =
        [[[NSMenuItem alloc]
            initWithTitle:@"Help"
                   action:NULL
            keyEquivalent:@""] autorelease];

    NSMenu *helpMenu =
        [[[NSMenu alloc] initWithTitle:@"Help"] autorelease];

    [helpMenu addItem:
        [self menuItemWithTitle:@"Pantheon Code Help"
                         action:@selector(showHelp:)
                  keyEquivalent:@"?"
                         target:self]];

    NSMenuItem *diagnosticsRoot=[[[NSMenuItem alloc] initWithTitle:@"Diagnostics" action:NULL keyEquivalent:@""] autorelease];
    NSMenu *diagnostics=[[[NSMenu alloc] initWithTitle:@"Diagnostics"] autorelease];
    NSMenuItem *capture=[self menuItemWithTitle:@"Capture Provider Requests" action:@selector(toggleProviderCapture:) keyEquivalent:@"" target:self];
    [capture setToolTip:@"(applies to runs started afterwards)"];
    [diagnostics addItem:capture];
    [diagnostics addItem:[self menuItemWithTitle:@"Export Developer Diagnostics…" action:@selector(exportW33Diagnostics:) keyEquivalent:@"" target:nil]];
    [diagnosticsRoot setSubmenu:diagnostics]; [helpMenu addItem:diagnosticsRoot];
    [helpMenu addItem:[NSMenuItem separatorItem]];

    [helpMenu addItem:
        [self menuItemWithTitle:@"Keyboard Shortcuts"
                         action:@selector(showKeyboardShortcuts:)
                  keyEquivalent:@""
                         target:self]];

    [helpRoot setSubmenu:helpMenu];
    [mainMenu addItem:helpRoot];

    /*
     * Pantheon installs the completed menu bar only now. Doing this earlier
     * is what made Leopard synthesize/retain a competing application-menu
     * presentation during our /experiments.
     */
    [NSApp setMainMenu:mainMenu];
    [mainMenu release];
}

- (void)w34BiggerText:(id)sender { (void)sender; [_mainWindowController w34ChangeTextSize:1]; }
- (void)w34SmallerText:(id)sender { (void)sender; [_mainWindowController w34ChangeTextSize:-1]; }

- (void)toggleProviderCapture:(id)sender
{
    NSUserDefaults *defaults=[NSUserDefaults standardUserDefaults];
    BOOL enabled=![defaults boolForKey:PCAICaptureProviderRequestsDefaultsKey];
    [defaults setBool:enabled forKey:PCAICaptureProviderRequestsDefaultsKey];
    [defaults synchronize];
    if ([sender respondsToSelector:@selector(setState:)]) [sender setState:(enabled ? NSOnState : NSOffState)];
    [_mainWindowController w34CaptureStatusChanged:enabled];
}

- (BOOL)validateMenuItem:(NSMenuItem *)item
{
    if ([item action] == @selector(toggleProviderCapture:))
        [item setState:([[NSUserDefaults standardUserDefaults] boolForKey:PCAICaptureProviderRequestsDefaultsKey] ? NSOnState : NSOffState)];
    return YES;
}

- (BOOL)prepareForConnectionSettingsRestart
{
    return (_mainWindowController == nil
        ? YES
        : [_mainWindowController prepareForConnectionSettingsRestart]);
}

- (void)armConnectionSettingsRestartWorkspaceRestoration
{
    [_mainWindowController armConnectionSettingsRestartWorkspaceRestoration];
}

- (void)restartApplicationForConnectionSettingsChange
{
    /* Admitted by -prepareForConnectionSettingsRestart before this call. */
    NSString *bundlePath = [[NSBundle mainBundle] bundlePath];
    NSString *processIdentifier = [NSString stringWithFormat:@"%d",
        (int)[[NSProcessInfo processInfo] processIdentifier]];

    if ([bundlePath length] == 0) {
        NSRunAlertPanel(
            @"Restart Required",
            @"The new AI connection settings were saved, but Pantheon Code could not determine its application path for automatic restart. Pantheon Code remains open; please reopen it manually when ready.",
            @"OK", nil, nil);
        return;
    }

    /*
     * A helper must wait for this process to disappear before asking Launch
     * Services to open the bundle. Calling NSWorkspace while this instance is
     * still alive can merely reactivate the process that is about to quit.
     * Positional shell parameters keep the bundle path out of command text.
     */
    NSString *script =
        @"while kill -0 \"$1\" 2>/dev/null; do /bin/sleep 1; done; exec /usr/bin/open \"$2\"";
    NSArray *arguments = [NSArray arrayWithObjects:
        @"-c", script, @"PantheonCodeRelaunch",
        processIdentifier, bundlePath, nil];

    /* D18-09: the helper is created by the canonical process owner as a
     * detached child, because it must outlive this process. */
    if (![[[PCProcessLauncher launchDetachedExecutable:@"/bin/sh" arguments:arguments]
            objectForKey:@"launched"] boolValue]) {
        NSRunAlertPanel(
            @"Restart Required",
            @"The new AI connection settings were saved, but Pantheon Code could not start its automatic relaunch helper. Pantheon Code remains open; please reopen it manually when ready.",
            @"OK", nil, nil);
        return;
    }

    _restartTerminationApproved = YES;
    [NSApp terminate:self];
}

/*
 * Landscape About window. The Dock carries the simpler building icon; this
 * window shows the full original artwork (Pantheon_Code_About.png, 320 px:
 * Leopard draws at 1x) beside the name, version and Credits.rtf.
 */
- (void)showAbout:(id)sender
{
    if (_aboutWindow == nil) {
        NSBundle *bundle = [NSBundle mainBundle];
        NSDictionary *info = [bundle infoDictionary];
        NSString *shortVersion = [info objectForKey:@"CFBundleShortVersionString"];
        NSString *build = [info objectForKey:@"CFBundleVersion"];
        NSString *artPath = [bundle pathForResource:@"Pantheon_Code_About" ofType:@"png"];
        NSString *creditsPath = [bundle pathForResource:@"Credits" ofType:@"rtf"];
        NSImage *art = nil;
        NSView *content;
        NSImageView *artView;
        NSTextField *name, *version;
        NSScrollView *scroll;
        NSTextView *credits;

        _aboutWindow =
            [[NSWindow alloc]
                initWithContentRect:NSMakeRect(0.0, 0.0, 700.0, 368.0)
                          styleMask:(NSTitledWindowMask | NSClosableWindowMask)
                            backing:NSBackingStoreBuffered
                              defer:YES];
        [_aboutWindow setReleasedWhenClosed:NO];
        [_aboutWindow setTitle:@"About Pantheon Code"];
        content = [_aboutWindow contentView];

        if ([artPath length] > 0)
            art = [[[NSImage alloc] initWithContentsOfFile:artPath] autorelease];
        if (art == nil)
            art = [NSApp applicationIconImage];

        artView = [[[NSImageView alloc]
                       initWithFrame:NSMakeRect(24.0, 24.0, 320.0, 320.0)] autorelease];
        [artView setImageFrameStyle:NSImageFrameNone];
        [artView setImageScaling:NSImageScaleProportionallyUpOrDown];
        [artView setEditable:NO];
        [artView setImage:art];
        [content addSubview:artView];

        name = [[[NSTextField alloc]
                    initWithFrame:NSMakeRect(368.0, 306.0, 308.0, 32.0)] autorelease];
        [name setStringValue:@"Pantheon Code"];
        [name setFont:[NSFont boldSystemFontOfSize:24.0]];
        [name setBezeled:NO];
        [name setDrawsBackground:NO];
        [name setEditable:NO];
        [name setSelectable:NO];
        [content addSubview:name];

        version = [[[NSTextField alloc]
                       initWithFrame:NSMakeRect(368.0, 284.0, 308.0, 18.0)] autorelease];
        [version setStringValue:
            [NSString stringWithFormat:@"Version %@ (%@)",
                (shortVersion != nil ? shortVersion : @"?"),
                (build != nil ? build : @"?")]];
        [version setFont:[NSFont systemFontOfSize:[NSFont smallSystemFontSize]]];
        [version setTextColor:[NSColor disabledControlTextColor]];
        [version setBezeled:NO];
        [version setDrawsBackground:NO];
        [version setEditable:NO];
        [version setSelectable:YES];
        [content addSubview:version];

        scroll = [[[NSScrollView alloc]
                      initWithFrame:NSMakeRect(368.0, 24.0, 308.0, 248.0)] autorelease];
        [scroll setHasVerticalScroller:YES];
        [scroll setAutohidesScrollers:YES];
        [scroll setBorderType:NSNoBorder];
        [scroll setDrawsBackground:NO];

        credits = [[[NSTextView alloc]
                       initWithFrame:NSMakeRect(0.0, 0.0, [scroll contentSize].width,
                                                [scroll contentSize].height)] autorelease];
        [credits setEditable:NO];
        [credits setSelectable:YES];
        [credits setDrawsBackground:NO];
        [credits setTextContainerInset:NSMakeSize(0.0, 0.0)];
        [[credits textContainer] setLineFragmentPadding:0.0];
        [credits setVerticallyResizable:YES];
        [credits setHorizontallyResizable:NO];
        [credits setAutoresizingMask:NSViewWidthSizable];
        [[credits textContainer] setWidthTracksTextView:YES];
        if ([creditsPath length] > 0) {
            NSAttributedString *text =
                [[[NSAttributedString alloc]
                    initWithPath:creditsPath documentAttributes:NULL] autorelease];
            if (text != nil)
                [[credits textStorage] setAttributedString:text];
        }
        [scroll setDocumentView:credits];
        [content addSubview:scroll];

        [_aboutWindow center];
    }

    [NSApp activateIgnoringOtherApps:YES];
    [_aboutWindow makeKeyAndOrderFront:sender];
}

- (void)showPreferences:(id)sender
{
    [_preferencesWindowController showPreferences:sender];
}

- (void)showHelp:(id)sender
{
    [_helpWindowController showHelp:sender];
}

- (void)showKeyboardShortcuts:(id)sender
{
    [_helpWindowController showKeyboardShortcuts:sender];
}

- (void)dealloc
{
    [_preferencesWindowController release];
    [_helpWindowController release];
    [_mainWindowController release];
    [_aboutWindow release];

    [super dealloc];
}

@end
