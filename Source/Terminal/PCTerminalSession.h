#import <Cocoa/Cocoa.h>

@protocol PCTerminalSessionDelegate <NSObject>
- (void)terminalSession:(id)session didReceiveData:(NSData *)data;
- (void)terminalSession:(id)session didDropOutputBytes:(unsigned long long)count;
- (void)terminalSessionDidExit:(id)session result:(NSDictionary *)result;
@end

@interface PCTerminalSession : NSObject
{
    NSString *_workspaceRoot;
    NSString *_shellPath;
    id<PCTerminalSessionDelegate> _delegate;
    int _masterFD;
    int _childPID;
    BOOL _running;
    NSMutableData *_pendingOutput;
    NSMutableData *_pendingInput;
    NSObject *_masterFDLock;   /* D18-13: guards writes to and the close of _masterFD; never held with a blocking read */
    BOOL _deliveryScheduled;
    unsigned long long _droppedPendingBytes;   /* Rev5 closure W1-26-015: output dropped since the last delivery */
}

- (id)initWithWorkspaceRoot:(NSString *)workspaceRoot;
- (void)setDelegate:(id<PCTerminalSessionDelegate>)delegate;
- (BOOL)start;
- (void)stop;
- (BOOL)isRunning;
- (BOOL)writeString:(NSString *)string;
- (BOOL)writeControlCharacter:(unsigned char)character;
- (void)interruptForegroundJob;
- (void)resizeToColumns:(unsigned short)columns rows:(unsigned short)rows;
- (NSString *)shellPath;
/* Rev5 closure S5 (W1-29-012): YES while the program on the terminal reads a line with echo off in canonical mode - the
 * getpass()/readpassphrase() state of a password prompt (sudo, ssh, su).  A line-editing shell prompt is non-canonical, so it
 * is not reported.  The pane does not record such a line in its persisted history. */
- (BOOL)isReadingSecretInput;

@end
