#import <Cocoa/Cocoa.h>

@class PCMainWindowController;
@class PCPreferencesWindowController;
@class PCHelpWindowController;

@interface PCAppDelegate : NSObject
{
    PCMainWindowController *_mainWindowController;
    PCPreferencesWindowController *_preferencesWindowController;
    PCHelpWindowController *_helpWindowController;
    NSWindow *_aboutWindow;
    BOOL _restartTerminationApproved;
}

- (void)showAbout:(id)sender;
- (void)showPreferences:(id)sender;
- (void)showHelp:(id)sender;
- (void)showKeyboardShortcuts:(id)sender;
- (BOOL)prepareForConnectionSettingsRestart;
- (void)armConnectionSettingsRestartWorkspaceRestoration;
- (void)restartApplicationForConnectionSettingsChange;

@end
