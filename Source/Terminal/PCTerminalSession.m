#include "../Workspace/PCTextStreamCore.h"
#import "PCTerminalSession.h"
#import "../Process/PCProcessSpawn.h"
#include <sys/types.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <sys/select.h>
#include <fcntl.h>
#include <termios.h>
#include <unistd.h>
#include <signal.h>
#include <stdlib.h>
#include <errno.h>
#include <string.h>

extern int grantpt(int);
extern int unlockpt(int);
extern char *ptsname(int);

static const NSUInteger PCTerminalMaximumPendingBytes = (1024U * 1024U);
static const NSUInteger PCTerminalMaximumInputBytes = (64U * 1024U);

@interface PCTerminalSession (Private)
- (void)readerThread:(NSNumber *)pidObject;
- (void)queueOutputBytes:(const void *)bytes length:(NSUInteger)length;
- (void)deliverPendingDataOnMainThread;
- (void)deliverExitOnMainThread:(NSDictionary *)result;
- (void)reportDiscardedInputOnMainThread:(NSNumber *)count;
- (void)reportPendingInputOnMainThread;
- (void)forceStopThread:(NSNumber *)pidObject;
@end

@implementation PCTerminalSession

- (id)initWithWorkspaceRoot:(NSString *)workspaceRoot
{
    self = [super init];
    if (self) {
        _workspaceRoot = [[workspaceRoot stringByStandardizingPath] copy];
        NSString *candidate = [[[NSProcessInfo processInfo] environment] objectForKey:@"SHELL"];
        if ([candidate length] == 0 || ![[NSFileManager defaultManager] isExecutableFileAtPath:candidate])
            candidate = @"/bin/bash";
        _shellPath = [candidate copy];
        _masterFD = -1;
        _childPID = -1;
        _running = NO;
        _delegate = nil;
        _pendingOutput = [[NSMutableData alloc] init];
        _masterFDLock = [[NSObject alloc] init];
        _deliveryScheduled = NO;
    }
    return self;
}

- (void)setDelegate:(id<PCTerminalSessionDelegate>)delegate { _delegate = delegate; }
- (NSString *)shellPath { return _shellPath; }
- (BOOL)isRunning
{
    BOOL running = NO;
    @synchronized(self) {
        running = _running;
    }
    return running;
}

- (BOOL)start
{
    BOOL alreadyRunning=NO;
    @synchronized(self) { alreadyRunning=_running; }
    if (alreadyRunning) return YES;

    int master = open("/dev/ptmx", O_RDWR | O_NOCTTY);
    if (master < 0) return NO;
    if (master>=FD_SETSIZE) { close(master); return NO; }
    /* D18-13: no later child (command, debugger, product) inherits the PTY master. */
    int flags=fcntl(master,F_GETFL,0);
    if (flags<0 || fcntl(master,F_SETFL,flags|O_NONBLOCK)<0 || fcntl(master,F_SETFD,FD_CLOEXEC)<0) { close(master); return NO; }
    if (grantpt(master) != 0 || unlockpt(master) != 0) { close(master); return NO; }
    char *slaveName = ptsname(master);
    if (slaveName == NULL) { close(master); return NO; }

    /* Build every string/array needed by the child before fork(). */
    const char *workspaceFS = ([_workspaceRoot length] > 0 ? [_workspaceRoot fileSystemRepresentation] : "/");
    const char *shellFS = [_shellPath fileSystemRepresentation];
    const char *shellNameFS = [[_shellPath lastPathComponent] fileSystemRepresentation];
    char *workspaceCopy = (workspaceFS != NULL ? strdup(workspaceFS) : NULL);
    char *shellCopy = (shellFS != NULL ? strdup(shellFS) : NULL);
    char *shellNameCopy = (shellNameFS != NULL ? strdup(shellNameFS) : NULL);
    char *slaveCopy = strdup(slaveName);

    NSDictionary *sourceEnvironment = [[NSProcessInfo processInfo] environment];
    NSMutableDictionary *terminalEnvironment = [NSMutableDictionary dictionaryWithDictionary:sourceEnvironment];
    [terminalEnvironment setObject:@"xterm-color" forKey:@"TERM"];
    [terminalEnvironment setObject:@"1" forKey:@"PANTHEON_CODE"];
    NSArray *keys = [terminalEnvironment allKeys];
    NSUInteger envCount = [keys count];
    char **envp = (char **)calloc(envCount + 1, sizeof(char *));
    BOOL allocationFailed = (workspaceCopy == NULL || shellCopy == NULL || shellNameCopy == NULL || slaveCopy == NULL || envp == NULL);
    NSUInteger i;
    for (i = 0; i < envCount && !allocationFailed; i++) {
        NSString *key = [keys objectAtIndex:i];
        NSString *entry = [NSString stringWithFormat:@"%@=%@", key, [terminalEnvironment objectForKey:key]];
        const char *utf8 = [entry UTF8String];
        envp[i] = (utf8 != NULL ? strdup(utf8) : NULL);
        if (envp[i] == NULL) allocationFailed = YES;
    }
    if (envp != NULL) envp[envCount] = NULL;

    if (allocationFailed) {
        if (workspaceCopy != NULL) free(workspaceCopy);
        if (shellCopy != NULL) free(shellCopy);
        if (shellNameCopy != NULL) free(shellNameCopy);
        if (slaveCopy != NULL) free(slaveCopy);
        if (envp != NULL) { for (i = 0; i < envCount; i++) if (envp[i] != NULL) free(envp[i]); free(envp); }
        close(master);
        return NO;
    }

    char *argv[3];
    argv[0] = shellNameCopy;
    argv[1] = "-l";
    argv[2] = NULL;

    /* D18-09: the login shell is created by the canonical spawn primitive:
     * new session, the PTY slave as controlling terminal and stdio, no other
     * inherited descriptor.  Launch truth (e.g. an unreachable workspace
     * directory) is known before the session is reported as started. */
    PCProcessSpawnSpec spawnSpec;
    PCProcessSpawnHandle spawnHandle;
    PCProcessSpawnStatus spawnStatus;
    memset(&spawnSpec, 0, sizeof(spawnSpec));
    memset(&spawnStatus, 0, sizeof(spawnStatus));
    spawnSpec.path = shellCopy;
    spawnSpec.argv = argv;
    spawnSpec.envp = envp;
    spawnSpec.workingDirectory = workspaceCopy;
    spawnSpec.standardInputFD = -1;
    spawnSpec.standardOutputFD = -1;
    spawnSpec.standardErrorFD = -1;
    spawnSpec.newSession = 1;
    spawnSpec.controllingTerminal = slaveCopy;
    pid_t pid = (pid_t)-1;
    if (PCProcessSpawn(&spawnSpec, &spawnHandle)) {
        pid = (pid_t)spawnHandle.pid;
        PCProcessSpawnCollectStatus(&spawnHandle, &spawnStatus);
        if (spawnStatus.execFailed) {
            int reaped = 0;
            while (waitpid(pid, &reaped, 0) < 0 && errno == EINTR) {}
            pid = (pid_t)-1;
        }
    }
    if (workspaceCopy != NULL) free(workspaceCopy);
    if (shellCopy != NULL) free(shellCopy);
    if (shellNameCopy != NULL) free(shellNameCopy);
    if (slaveCopy != NULL) free(slaveCopy);
    for (i = 0; i < envCount; i++) if (envp[i] != NULL) free(envp[i]);
    free(envp);

    if (pid < 0) { close(master); return NO; }

    @synchronized(self) {
        @synchronized(_masterFDLock) {
            _masterFD = master;
            [_pendingInput release]; _pendingInput=[[NSMutableData alloc] init];
        }
        _childPID = (int)pid;
        _running = YES;
        [_pendingOutput setLength:0];
        _droppedPendingBytes = 0ULL;
        _deliveryScheduled = NO;
    }

    [NSThread detachNewThreadSelector:@selector(readerThread:) toTarget:self withObject:[NSNumber numberWithInt:(int)pid]];
    return YES;
}

- (void)queueOutputBytes:(const void *)bytes length:(NSUInteger)length
{
    if (bytes == NULL || length == 0) return;
    BOOL schedule = NO;
    @synchronized(self) {
        [_pendingOutput appendBytes:bytes length:length];
        if ([_pendingOutput length] > PCTerminalMaximumPendingBytes) {
            NSUInteger excess = [_pendingOutput length] - PCTerminalMaximumPendingBytes;
            excess=pc_ts_utf8_safe_tail_start([_pendingOutput bytes],[_pendingOutput length],excess);
            [_pendingOutput replaceBytesInRange:NSMakeRange(0, excess) withBytes:NULL length:0];
            _droppedPendingBytes += (unsigned long long)excess;   /* Rev5 closure (Haiku W1-26-015): the loss is reported, not silent */
        }
        if (!_deliveryScheduled) { _deliveryScheduled = YES; schedule = YES; }
    }
    if (schedule)
        [self performSelectorOnMainThread:@selector(deliverPendingDataOnMainThread) withObject:nil waitUntilDone:NO];
}

- (void)readerThread:(NSNumber *)pidObject
{
    NSAutoreleasePool *outerPool = [[NSAutoreleasePool alloc] init];
    int pid = [pidObject intValue], readError=0;
    BOOL captureComplete=YES;
    char buffer[8192];
    while (YES) {
        NSAutoreleasePool *iterationPool = [[NSAutoreleasePool alloc] init];
        int fd=-1; BOOL hasInput=NO;
        @synchronized(_masterFDLock) { fd=_masterFD; hasInput=([_pendingInput length]>0U); }
        if (fd<0 || fd>=FD_SETSIZE) { if (fd>=FD_SETSIZE) { captureComplete=NO; readError=EINVAL; } [iterationPool drain]; break; }
        fd_set reads,writes; FD_ZERO(&reads); FD_ZERO(&writes); FD_SET(fd,&reads);
        if (hasInput) FD_SET(fd,&writes);
        struct timeval timeout; timeout.tv_sec=0; timeout.tv_usec=100000;
        int ready=select(fd+1,&reads,&writes,NULL,&timeout);
        if (ready<0) {
            if (errno==EINTR) { [iterationPool drain]; continue; }
            captureComplete=NO; readError=errno; [iterationPool drain]; break;
        }
        if (ready>0 && FD_ISSET(fd,&writes)) {
            BOOL inputFailed=NO; NSUInteger discarded=0U;
            @synchronized(_masterFDLock) {
                if (_masterFD==fd && [_pendingInput length]>0U) {
                    ssize_t written=write(fd,[_pendingInput bytes],[_pendingInput length]);
                    if (written>0) [_pendingInput replaceBytesInRange:NSMakeRange(0,(NSUInteger)written) withBytes:NULL length:0];
                    else if (written==0 || (errno!=EINTR && errno!=EAGAIN && errno!=EWOULDBLOCK)) {
                        discarded=[_pendingInput length]; [_pendingInput setLength:0U]; inputFailed=YES;
                    }
                }
            }
            if (inputFailed) {
                NSString *notice=[NSString stringWithFormat:@"\n[Terminal input unavailable; %lu queued bytes were discarded.]\n",(unsigned long)discarded];
                NSData *message=[notice dataUsingEncoding:NSUTF8StringEncoding];
                [self queueOutputBytes:[message bytes] length:[message length]];
            }
        }
        if (ready>0 && FD_ISSET(fd,&reads)) {
            ssize_t count; int error=0;
            @synchronized(_masterFDLock) {
                count=(_masterFD==fd ? read(fd,buffer,sizeof(buffer)) : -1);
                if (count<0) error=(_masterFD==fd ? errno : EBADF);
            }
            if (count>0) [self queueOutputBytes:buffer length:(NSUInteger)count];
            else if (count==0 || error==EIO) { [iterationPool drain]; break; }
            else if (error!=EINTR && error!=EAGAIN && error!=EWOULDBLOCK) {
                captureComplete=NO; readError=error; [iterationPool drain]; break;
            }
        }
        [iterationPool drain];
    }
    if (!captureComplete && pid>1) {
        @synchronized(_masterFDLock) { if (_masterFD>=0) { close(_masterFD); _masterFD=-1; } }
        kill((pid_t)-pid,SIGHUP);
        [NSThread detachNewThreadSelector:@selector(forceStopThread:) toTarget:self withObject:pidObject];
    }
    int status=0; pid_t waited;
    do { waited=waitpid((pid_t)pid,&status,0); } while (waited<0 && errno==EINTR);
    BOOL lost=(waited!=(pid_t)pid);
    NSMutableDictionary *result=[NSMutableDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:lost],@"wait_status_lost",[NSNumber numberWithBool:captureComplete],@"capture_complete",nil];
    if (!lost && WIFEXITED(status)) [result setObject:[NSNumber numberWithInt:WEXITSTATUS(status)] forKey:@"exit_status"];
    else if (!lost && WIFSIGNALED(status)) [result setObject:[NSNumber numberWithInt:WTERMSIG(status)] forKey:@"signal"];
    else if (!lost) [result setObject:[NSNumber numberWithBool:YES] forKey:@"wait_status_lost"];
    if (readError!=0) [result setObject:[NSNumber numberWithInt:readError] forKey:@"read_error"];
    @synchronized(self) {
        @synchronized(_masterFDLock) {
            if (_masterFD >= 0) { close(_masterFD); _masterFD = -1; }
        }
        _childPID = -1; _running = NO;
    }
    /* Stop and natural exit race on the same queue: whichever reaches the
     * main thread first reports the remaining bytes before a delegate swap. */
    [self performSelectorOnMainThread:@selector(reportPendingInputOnMainThread) withObject:nil waitUntilDone:NO];
    [self performSelectorOnMainThread:@selector(deliverPendingDataOnMainThread) withObject:nil waitUntilDone:NO];
    [self performSelectorOnMainThread:@selector(deliverExitOnMainThread:) withObject:result waitUntilDone:NO];
    [outerPool drain];
}

- (void)deliverPendingDataOnMainThread
{
    NSData *data=nil; unsigned long long dropped=0;
    @synchronized(self) {
        if ([_pendingOutput length]>0) {
            data=[[NSData alloc] initWithData:_pendingOutput];
            [_pendingOutput setLength:0];
        }
        dropped=_droppedPendingBytes; _droppedPendingBytes=0;
        _deliveryScheduled=NO;
    }
    if (dropped>0 && _delegate!=nil && [_delegate respondsToSelector:@selector(terminalSession:didDropOutputBytes:)])
        [_delegate terminalSession:self didDropOutputBytes:dropped];
    if (data!=nil) {
        if (_delegate!=nil && [_delegate respondsToSelector:@selector(terminalSession:didReceiveData:)])
            [_delegate terminalSession:self didReceiveData:data];
        [data release];
    }
}

- (void)deliverExitOnMainThread:(NSDictionary *)result
{
    if (_delegate != nil && [_delegate respondsToSelector:@selector(terminalSessionDidExit:result:)])
        [_delegate terminalSessionDidExit:self result:result];
}

- (void)reportDiscardedInputOnMainThread:(NSNumber *)count
{
    if (_delegate!=nil && [_delegate respondsToSelector:@selector(terminalSession:didReceiveData:)]) {
        NSString *notice=[NSString stringWithFormat:@"\n[Terminal stopped; %lu queued input bytes were discarded.]\n",(unsigned long)[count unsignedIntegerValue]];
        [_delegate terminalSession:self didReceiveData:[notice dataUsingEncoding:NSUTF8StringEncoding]];
    }
}

- (void)reportPendingInputOnMainThread
{
    NSUInteger discarded=0U;
    @synchronized(_masterFDLock) { discarded=[_pendingInput length]; [_pendingInput release]; _pendingInput=nil; }
    if (discarded>0U) [self reportDiscardedInputOnMainThread:[NSNumber numberWithUnsignedInteger:discarded]];
}

- (BOOL)writeString:(NSString *)string
{
    if ([string length] == 0) return YES;
    if ([string lengthOfBytesUsingEncoding:NSUTF8StringEncoding]>PCTerminalMaximumInputBytes) return NO;
    NSData *data=[string dataUsingEncoding:NSUTF8StringEncoding];
    if (data==nil) return NO;
    BOOL ok=NO;
    @synchronized(_masterFDLock) {
        if (_masterFD>=0 && _pendingInput!=nil && [data length]<=PCTerminalMaximumInputBytes-[_pendingInput length]) {
            [_pendingInput appendData:data]; ok=YES;
        }
    }
    return ok;
}

- (BOOL)writeControlCharacter:(unsigned char)character
{
    BOOL ok = NO;
    @synchronized(_masterFDLock) {
        if (_masterFD>=0 && _pendingInput!=nil) {
            if (character==0x03) ok=(write(_masterFD,&character,1)==1);
            else if ([_pendingInput length]<PCTerminalMaximumInputBytes) {
                [_pendingInput appendBytes:&character length:1U]; ok=YES;
            }
        }
    }
    return ok;
}

/* Rev5 closure S5 (W1-29-012): a password prompt reads in canonical mode with echo off; a line editor (readline, zle) reads
 * non-canonically and echoes itself, and an ordinary program reads with echo on. */
static BOOL PCTerminalLocalModesReadSecret(unsigned long localModes)
{
    return ((localModes & (unsigned long)ECHO) == 0UL && (localModes & (unsigned long)ICANON) != 0UL) ? YES : NO;
}

- (BOOL)isReadingSecretInput
{
    struct termios modes;
    BOOL secret = NO;
    @synchronized(_masterFDLock) {
        if (_masterFD >= 0 && tcgetattr(_masterFD, &modes) == 0)
            secret = PCTerminalLocalModesReadSecret((unsigned long)modes.c_lflag);
    }
    return secret;
}

- (void)interruptForegroundJob
{
    [self writeControlCharacter:0x03];
}

- (void)resizeToColumns:(unsigned short)columns rows:(unsigned short)rows
{
    struct winsize size; memset(&size, 0, sizeof(size));
    size.ws_col = (columns > 1 ? columns : 1); size.ws_row = (rows > 1 ? rows : 1);
    @synchronized(_masterFDLock) {
        if (_masterFD>=0) ioctl(_masterFD, TIOCSWINSZ, &size);
    }
}

- (void)stop
{
    int pid = -1; NSUInteger discarded=0U;
    @synchronized(self) {
        pid = _childPID;
        @synchronized(_masterFDLock) { discarded=[_pendingInput length]; [_pendingInput release]; _pendingInput=nil; }
    }
    if (pid > 1) {
        /* setsid() makes the shell the process-group leader; stop all jobs. */
        kill((pid_t)-pid, SIGHUP);
        [NSThread detachNewThreadSelector:@selector(forceStopThread:) toTarget:self withObject:[NSNumber numberWithInt:pid]];
    }
    if (discarded>0U) {
        NSNumber *count=[NSNumber numberWithUnsignedInteger:discarded];
        if ([NSThread isMainThread]) [self reportDiscardedInputOnMainThread:count];
        else [self performSelectorOnMainThread:@selector(reportDiscardedInputOnMainThread:) withObject:count waitUntilDone:NO];
    }
}

- (void)forceStopThread:(NSNumber *)pidObject
{
    NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
    int pid = [pidObject intValue];
    [NSThread sleepForTimeInterval:2.0];
    BOOL stillCurrent = NO; @synchronized(self) { stillCurrent = (_running && _childPID == pid); }
    if (stillCurrent && pid > 1) kill((pid_t)-pid, SIGKILL);
    [pool drain];
}

- (void)dealloc
{
    [self stop];
    [_workspaceRoot release]; [_shellPath release]; [_pendingOutput release]; [_pendingInput release]; [_masterFDLock release];
    [super dealloc];
}

@end
