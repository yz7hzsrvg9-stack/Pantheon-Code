#import <Cocoa/Cocoa.h>
#import "../Terminal/PCTerminalSession.h"

@class PCTerminalANSIParser;

@interface PCTerminalPane : NSView <PCTerminalSessionDelegate>
{
    NSString *_workspaceRoot;
    PCTerminalSession *_session;
    PCTerminalANSIParser *_parser;
    NSTextView *_outputTextView;
    unsigned short _reportedColumns, _reportedRows;
    NSTextField *_inputField;
    NSSecureTextField *_secureInputField;
    NSTimer *_securityTimer;
    BOOL _secureMode;
    NSTextView *_terminalFieldEditor;
    NSButton *_sendButton;
    NSButton *_interruptButton;
    NSButton *_restartButton;
    NSTextField *_statusLabel;
    NSMutableArray *_history;
    NSInteger _historyIndex;
}

- (void)setWorkspaceRoot:(NSString *)workspaceRoot;
- (void)stopTerminal;
- (BOOL)ownsInputControl:(id)control;
- (NSTextView *)terminalFieldEditor;

@end
