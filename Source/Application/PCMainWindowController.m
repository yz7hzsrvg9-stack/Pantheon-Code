#import "../AI/PCResponsesHint.h"
#import "../AI/PCAIProviderRegistry.h"
#import "../UI/PCRegionalDate.h"
#import "PCBuildHistoryStore.h"
#import "../Stage16/PCLineageOwner.h"
#import "PCMainWindowController.h"
#import "PCPreferencesWindowController.h"
#import "../Workspace/PCWorkspace.h"
#import "../Workspace/PCWorkspaceIdentity.h"
#import "../Workspace/PCXcodePresenceMonitor.h"
#import "../Changes/PCChangeLedger.h"
#import "../Changes/PCFileTransaction.h"
#import "../Changes/PCDurableFile.h"
#include <sys/stat.h>
#include <math.h>
#include <copyfile.h>
#import "../Stage16/PCLineageCore.h"
#include <limits.h>
#include <fcntl.h>
#include <errno.h>
#include <unistd.h>
#import "../Build/PCBuildManager.h"
#import "PCConductorPresenting.h"
#import "PCConductorUIAdapter.h"
#import "../Conductor/PCConductor.h"
#import "../Agent/PCTaskHistoryStore.h"
#import "../Project/PCProjectNode.h"
#import "../Project/PCProjectNavigatorCell.h"
#import "../UI/PCProjectOutlineView.h"
#import "../Editor/PCSourceDocument.h"
#import "../Editor/PCSourceTextView.h"
#import "../Editor/PCLineNumberRulerView.h"
#import "../Editor/PCSyntaxHighlighter.h"
#import "../Editor/PCSelectionHighlighter.h"
#import "../UI/PCProblemsPane.h"
#import "../UI/PCProjectSearchPane.h"
#import "../UI/PCBuildHistoryPane.h"
#import "../Changes/PCChangesPane.h"
#import "../UI/PCTasksPane.h"
#import "../UI/PCInvestigationPanes.h"
#import "../UI/PCExecutionPresentation.h"
#import "../Workspace/PCWorkspaceWatcher.h"
#import "../UI/PCCommandsPane.h"
#import "../UI/PCTerminalPane.h"
#import "../Project/PCBuildSystemDiscovery.h"
#import "../UI/PCRuntimePane.h"
#import "../UI/PCDebuggerPane.h"
#import "../Runtime/PCRuntimeManager.h"
#import "../Debugger/PCDebuggerManager.h"
#import "../Debugger/PCDebuggerHistoryStore.h"
#import "../BinaryLab/PCBinaryLabManager.h"
#import "../Project/PCProjectSearchOperation.h"
#import "../JSON/PCJSON.h"
#import "../Networking/PCHTTPClient.h"
#import "../Tools/PCRefusalDeclaration.h"

/* 12 Dec (owner): short enough for a narrow conversation panel; the tooltip on the box says it in full. */
static NSString *const PCW37ComposerHint=@"Return sends · Option-Return new line · ⌘. stops";

/* A source revision invalidates numeric locations until exact matching evidence
 * exists.  This transient table belongs to the window and is never persisted. */
static NSMutableDictionary *PCEditorStaleCoordinates;
static NSArray *PCEditorCoordinateKey(NSString *root, NSString *path)
{
    if (![root isKindOfClass:[NSString class]] || ![path isKindOfClass:[NSString class]] || [root length]==0U || [path length]==0U) return nil;
    return [NSArray arrayWithObjects:[[root stringByStandardizingPath] stringByResolvingSymlinksInPath],
        [[path stringByStandardizingPath] stringByResolvingSymlinksInPath],nil];
}
static NSMutableDictionary *PCEditorCoordinateEntry(id owner, NSString *root, NSString *path, BOOL create)
{
    NSArray *key=PCEditorCoordinateKey(root,path); NSValue *ownerKey; NSMutableDictionary *paths, *entry;
    if (key==nil) return nil;
    if (PCEditorStaleCoordinates==nil && create) PCEditorStaleCoordinates=[[NSMutableDictionary alloc] init];
    ownerKey=[NSValue valueWithNonretainedObject:owner]; paths=[PCEditorStaleCoordinates objectForKey:ownerKey];
    if (paths==nil && create) { paths=[NSMutableDictionary dictionary]; [PCEditorStaleCoordinates setObject:paths forKey:ownerKey]; }
    entry=[paths objectForKey:key];
    if (entry==nil && create) { entry=[NSMutableDictionary dictionaryWithObject:[NSNumber numberWithUnsignedLongLong:0ULL] forKey:@"revision"]; [paths setObject:entry forKey:key]; }
    return entry;
}
static void PCEditorMarkCoordinatesStale(id owner, NSString *root, NSString *path)
{
    NSMutableDictionary *entry=PCEditorCoordinateEntry(owner,root,path,YES);
    unsigned long long revision=[[entry objectForKey:@"revision"] unsignedLongLongValue];
    if (entry!=nil) { [entry setObject:[NSNumber numberWithUnsignedLongLong:(revision==ULLONG_MAX ? ULLONG_MAX : revision+1ULL)] forKey:@"revision"]; [entry removeObjectForKey:@"diagnostics"]; }
}
static BOOL PCEditorCoordinatesAreStale(id owner, NSString *root, NSString *path)
{ return [[PCEditorCoordinateEntry(owner,root,path,NO) objectForKey:@"revision"] unsignedLongLongValue]>0ULL; }
static BOOL PCEditorDiagnosticsAreStale(id owner, NSString *root, NSString *path)
{
    NSDictionary *entry=PCEditorCoordinateEntry(owner,root,path,NO);
    return ([[entry objectForKey:@"revision"] unsignedLongLongValue]>0ULL && ![[entry objectForKey:@"revision"] isEqual:[entry objectForKey:@"diagnostics"]]);
}
static BOOL PCEditorBooleanIs(id value, BOOL expected)
{
    return ([value isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)value)==CFBooleanGetTypeID() && [value boolValue]==expected);
}
static void PCEditorInvalidateDiagnosticEvidence(id owner)
{
    NSDictionary *paths=[PCEditorStaleCoordinates objectForKey:[NSValue valueWithNonretainedObject:owner]];
    for (NSMutableDictionary *entry in [paths allValues]) [entry removeObjectForKey:@"diagnostics"];
}
/* A bounded named regular-file observation for UI alignment only; it is not
 * a claim about the inputs read by the compiler. */
static BOOL PCEditorSameFileStat(struct stat *a, struct stat *b)
{
    return (S_ISREG(b->st_mode) && a->st_dev==b->st_dev && a->st_ino==b->st_ino && a->st_size==b->st_size &&
        a->st_mtimespec.tv_sec==b->st_mtimespec.tv_sec && a->st_mtimespec.tv_nsec==b->st_mtimespec.tv_nsec &&
        a->st_ctimespec.tv_sec==b->st_ctimespec.tv_sec && a->st_ctimespec.tv_nsec==b->st_ctimespec.tv_nsec);
}
static NSString *PCEditorSavedFileWitness(PCWorkspace *workspace, NSString *path)
{
    struct stat named, opened, after, final, parentBefore, parentAfter; NSString *canonical, *parent; NSMutableData *data;
    unsigned char bytes[16384]; unsigned long long remaining; int fd; BOOL good=YES;
    if (workspace==nil || ![path isKindOfClass:[NSString class]]) return nil;
    canonical=[[path stringByStandardizingPath] stringByResolvingSymlinksInPath];
    parent=[canonical stringByDeletingLastPathComponent];
    if (![[path stringByStandardizingPath] isEqual:canonical] || ![workspace containsCanonicalPath:canonical] ||
        lstat([parent fileSystemRepresentation],&parentBefore)!=0 || !S_ISDIR(parentBefore.st_mode) ||
        lstat([canonical fileSystemRepresentation],&named)!=0 || !S_ISREG(named.st_mode) || named.st_size<0 || named.st_size>2*1024*1024) return nil;
    fd=open([canonical fileSystemRepresentation],O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
    if (fd<0) return nil;
    if (fstat(fd,&opened)!=0 || !PCEditorSameFileStat(&named,&opened)) { close(fd); return nil; }
    data=[NSMutableData dataWithCapacity:(NSUInteger)opened.st_size]; remaining=(unsigned long long)opened.st_size;
    while (remaining>0ULL) {
        size_t wanted=(remaining<sizeof(bytes) ? (size_t)remaining : sizeof(bytes));
        ssize_t count=read(fd,bytes,wanted);
        if (count<0 && errno==EINTR) continue;
        if (count<=0) { good=NO; break; }
        [data appendBytes:bytes length:(NSUInteger)count]; remaining-=(unsigned long long)count;
    }
    if (fstat(fd,&after)!=0 || !PCEditorSameFileStat(&opened,&after)) good=NO;
    if (close(fd)!=0) good=NO;
    if (!good || ![[canonical stringByResolvingSymlinksInPath] isEqual:canonical] ||
        lstat([parent fileSystemRepresentation],&parentAfter)!=0 || !S_ISDIR(parentAfter.st_mode) ||
        parentBefore.st_dev!=parentAfter.st_dev || parentBefore.st_ino!=parentAfter.st_ino ||
        lstat([canonical fileSystemRepresentation],&final)!=0 || !PCEditorSameFileStat(&opened,&final)) return nil;
    return [PCFileTransaction sha256ForData:data];
}
/* UI reads avoid the Store monitor while a queued toggle may wait for MI. */
static NSMutableDictionary *PCEditorPendingToggles;
static NSUInteger PCEditorPendingToggleCount(id owner)
{ return [[PCEditorPendingToggles objectForKey:[NSValue valueWithNonretainedObject:owner]] unsignedIntegerValue]; }
static void PCEditorChangePendingToggles(id owner, BOOL adding)
{
    NSValue *key=[NSValue valueWithNonretainedObject:owner]; NSUInteger count=PCEditorPendingToggleCount(owner);
    if (adding) { if (PCEditorPendingToggles==nil) PCEditorPendingToggles=[[NSMutableDictionary alloc] init]; [PCEditorPendingToggles setObject:[NSNumber numberWithUnsignedInteger:count+1U] forKey:key]; }
    else if (count>1U) [PCEditorPendingToggles setObject:[NSNumber numberWithUnsignedInteger:count-1U] forKey:key];
    else { [PCEditorPendingToggles removeObjectForKey:key]; if ([PCEditorPendingToggles count]==0U) { [PCEditorPendingToggles release]; PCEditorPendingToggles=nil; } }
}
static void PCEditorForgetCoordinateOwner(id owner)
{
    [PCEditorStaleCoordinates removeObjectForKey:[NSValue valueWithNonretainedObject:owner]];
    [PCEditorPendingToggles removeObjectForKey:[NSValue valueWithNonretainedObject:owner]];
    if ([PCEditorPendingToggles count]==0U) { [PCEditorPendingToggles release]; PCEditorPendingToggles=nil; }
    if ([PCEditorStaleCoordinates count]==0U) { [PCEditorStaleCoordinates release]; PCEditorStaleCoordinates=nil; }
}

@interface PCCommandsPane (PCExitCustody)
- (BOOL)hasUnsettledCommandOperation;
@end

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdint.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

static NSString * const PCAgentPresentationBlockAttributeName = @"PCAgentPresentationBlock";   /* Rev5 W1-07-001 */
static NSString * const PCAgentLinkSelectionAttributeName = @"PCAgentLinkSelection";
static NSDictionary *PCAgentSelection(id presenter, NSDictionary *snapshot)
{
    id task=[snapshot objectForKey:@"task_identifier"], history=[snapshot objectForKey:@"_l16_history"];
    if (presenter==nil || ![task isKindOfClass:[NSString class]] || [task length]==0U || ![history isKindOfClass:[NSDictionary class]]) return nil;
    return [NSDictionary dictionaryWithObjectsAndKeys:presenter,@"presenter",task,@"task",history,@"history",nil];
}
static void PCAgentInstallSnapshot(NSMutableDictionary *state, NSMutableArray *activities, id presenter, NSDictionary *snapshot)
{
    NSDictionary *old=PCAgentSelection(presenter,[state objectForKey:@"_l16_snapshot"]);
    NSDictionary *next=PCAgentSelection(presenter,snapshot);
    if (old==nil || next==nil || ![old isEqual:next] ||
        ([state objectForKey:@"_l16_link"]!=nil && ![[[state objectForKey:@"_l16_link"] objectForKey:@"selection"] isEqual:next])) {
        [state removeObjectForKey:@"_l16_link"]; [state removeObjectForKey:@"_l16_prompt"];
        [state removeObjectForKey:@"current_activity"]; [state removeObjectForKey:@"current_activity_started_unix"];
        [state removeObjectForKey:@"task_started_unix"]; [state removeObjectForKey:@"task_finished_unix"];
        [state removeObjectForKey:@"clock_task_identifier"]; [state removeObjectForKey:@"clock_running"];
        [state setObject:[NSNumber numberWithUnsignedInt:0U] forKey:@"activity_count"];
        [activities removeAllObjects];
    }
    if ([snapshot isKindOfClass:[NSDictionary class]]) [state setObject:snapshot forKey:@"_l16_snapshot"];
    else [state removeObjectForKey:@"_l16_snapshot"];
}
static NSString * const PCAgentPromptPresentationModeDefaultsKey =
    @"PantheonCode.AgentPromptPresentationMode";

static BOOL PCRemoteObserverSendAll(int socketDescriptor, NSData *data);

@interface PCRemoteObserverServer : NSObject
{
    unsigned short _port;
    int _listenSocket;
    BOOL _running;
    NSThread *_thread;
    NSDictionary *_snapshot;
    NSString *_accessCode;
    NSString *_lastError;
    NSString *_exportWorkspaceRoot;
    NSString *_exportTaskIdentifier;
    id _exportOwner;
    NSCondition *_snapshotCondition;
    unsigned long long _observerRevision;
    unsigned int _activeClients;
    BOOL _loopbackOnly;                       /* D18-04: bound to 127.0.0.1 when only ngrok reaches the service */
    unsigned int _activeLongPolls;            /* D18-18: held long-polls; capped below the client budget */
    NSString *_observerEpoch;                 /* D17-01: per-start identity; revisions are only comparable within one epoch */
    BOOL _threadExited;                       /* D17-06: the accept thread owns and closes the listen socket */
    BOOL _exportInFlight;                     /* D17-09: one export at a time */
    BOOL _exportPermitted;                    /* D17-05: the dedicated export gate (Preferences); transport-independent */
    unsigned int _authFailures;               /* D17-05: failed access attempts in the current window */
    NSTimeInterval _authWindowStart;
    NSTimeInterval _authLockedUntil;
    NSTimeInterval _authLockoutSeconds;
    id _controlTarget;                        /* W35: LAN listener only; not retained (owner clears it via -stop) */
}

- (id)initWithPort:(unsigned short)port accessCode:(NSString *)accessCode loopbackOnly:(BOOL)loopbackOnly;
- (void)setControlTarget:(id)target;
- (BOOL)isLoopbackOnly;
- (BOOL)start;
- (void)stop;
- (void)updateSnapshot:(NSDictionary *)snapshot;
- (NSString *)lastError;
- (BOOL)matchesAccessCode:(NSString *)accessCode;
- (void)setExportPermitted:(BOOL)permitted;
- (BOOL)exportPermitted;

@end

/* Both listeners share the existing one-export-at-a-time boundary; their
 * authentication counters remain on their individual server instances. */
static BOOL PCRemoteObserverAnyExportInFlight = NO;

@interface PCRemoteObserverServer (Private)
- (void)serverThreadMain:(id)unused;
- (void)clientThreadMain:(id)socketNumber;
- (BOOL)isRunning;
- (void)serveClient:(int)clientSocket;
- (void)sendRetainedTaskArchiveToSocket:(int)clientSocket taskIdentifier:(NSString *)requestedIdentifier product:(NSString *)product;
- (BOOL)accessCodeAccepted:(NSString *)providedCode lockedOut:(BOOL *)lockedOut;
- (void)sendRetainedTaskArchiveBodyToSocket:(int)clientSocket taskIdentifier:(NSString *)requestedIdentifier product:(NSString *)product;

- (void)sendStatus:(NSString *)status
       contentType:(NSString *)contentType
              body:(NSString *)body
          toSocket:(int)socketDescriptor;
- (NSString *)dashboardHTML;
- (NSString *)accessCodeFromRequest:(NSString *)request;
- (NSString *)queryValueNamed:(NSString *)name fromRequestTarget:(NSString *)target;
- (NSString *)headerValueNamed:(NSString *)name fromRequest:(NSString *)request;
- (void)w35ServeControlRequest:(NSString *)request path:(NSString *)path body:(NSMutableData *)body toSocket:(int)clientSocket;
@end

static BOOL PCRemoteObserverPrivateClientAddress(unsigned long address)
{
    unsigned long host = ntohl((uint32_t)address);
    unsigned int first = (unsigned int)((host >> 24) & 0xffU);
    unsigned int second = (unsigned int)((host >> 16) & 0xffU);

    if (first == 10U || first == 127U)
        return YES;
    if (first == 172U && second >= 16U && second <= 31U)
        return YES;
    if (first == 192U && second == 168U)
        return YES;
    if (first == 169U && second == 254U)
        return YES;
    if (first == 100U && second >= 64U && second <= 127U)
        return YES;
    return NO;
}

static NSString *PCRemoteObserverBoundedText(NSString *text, NSUInteger limit)
{
    if (![text isKindOfClass:[NSString class]])
        return @"";
    if ([text length] <= limit)
        return text;
    if (limit > 0U) {
        unichar high=[text characterAtIndex:limit - 1U];
        unichar low=[text characterAtIndex:limit];
        if (high >= 0xD800U && high <= 0xDBFFU && low >= 0xDC00U && low <= 0xDFFFU) limit--;
    }
    return [[text substringToIndex:limit] stringByAppendingString:@"…"];
}

/* The progress endpoint has a byte limit, not merely a character limit.
 * JSON escaping and UTF-8 can make even a short NSString much larger on the
 * wire.  Bound each string after JSON encoding, preserving surrogate pairs. */
static NSString *PCRemoteObserverBoundedJSONText(NSString *text, NSUInteger limit, NSUInteger byteLimit)
{
    NSString *bounded=PCRemoteObserverBoundedText(text,limit);
    NSData *encoded=[[PCJSON stringify:bounded] dataUsingEncoding:NSUTF8StringEncoding];
    NSUInteger low=0U, high=[bounded length];
    if (encoded!=nil && [encoded length]<=byteLimit) return bounded;
    while (low<high) {
        NSUInteger middle=low+(high-low+1U)/2U;
        NSString *candidate=PCRemoteObserverBoundedText(bounded,middle);
        NSData *bytes=[[PCJSON stringify:candidate] dataUsingEncoding:NSUTF8StringEncoding];
        if (bytes!=nil && [bytes length]<=byteLimit) low=middle;
        else high=middle-1U;
    }
    return PCRemoteObserverBoundedText(bounded,low);
}

static NSString *PCAgentPresentationOneLineText(NSString *text, NSUInteger limit)
{
    if (![text isKindOfClass:[NSString class]] || [text length] == 0U)
        return @"";

    NSArray *parts = [text componentsSeparatedByCharactersInSet:
        [NSCharacterSet whitespaceAndNewlineCharacterSet]];
    NSMutableArray *words = [NSMutableArray array];
    NSEnumerator *enumerator = [parts objectEnumerator];
    NSString *part = nil;
    while ((part = [enumerator nextObject]) != nil) {
        if ([part length] > 0U)
            [words addObject:part];
    }
    return PCRemoteObserverBoundedText([words componentsJoinedByString:@" "], limit);
}

static BOOL PCRemoteObserverSendAll(int socketDescriptor, NSData *data)
{
    const unsigned char *bytes = (const unsigned char *)[data bytes];
    NSUInteger length = [data length];
    NSUInteger sent = 0U;

    while (sent < length) {
        ssize_t result = send(socketDescriptor,
                              bytes + sent,
                              length - sent,
                              0);
        if (result < 0) {
            if (errno == EINTR)
                continue;
            return NO;
        }
        if (result == 0)
            return NO;
        sent += (NSUInteger)result;
    }
    return YES;
}


@interface PCMainWindowController (Private)
- (void)configureToolbar;
- (void)constructInterface;
- (NSScrollView *)projectNavigatorScrollView;
- (NSView *)sourceEditorView;
- (void)appendOutput:(NSString *)text;
- (void)appendAgentText:(NSString *)text;
- (void)appendAgentSpeaker:(NSString *)speaker
                  message:(NSString *)message;
- (void)appendAgentStatus:(NSString *)status;
- (void)appendAgentAnswer:(NSString *)answer;
- (void)performPresenterCallback:(SEL)selector presenter:(id<PCConductorPresenting>)presenter object:(id)object;
- (void)deliverPresenterCallback:(NSDictionary *)envelope;
- (void)appendAgentAttributedString:(NSAttributedString *)text;
- (NSAttributedString *)w15FoldedText:(NSString *)full attributes:(NSDictionary *)attributes limit:(NSUInteger)limit label:(NSString *)label;
- (NSAttributedString *)w15FoldedText:(NSString *)full attributes:(NSDictionary *)attributes limit:(NSUInteger)limit label:(NSString *)label open:(BOOL)open;
- (BOOL)w15ToggleFoldAtIndex:(NSUInteger)index;
- (NSString *)w15WorkspaceFolderForName:(NSString *)token;
- (void)w15LinkWorkspaceNamesIn:(NSMutableAttributedString *)text;
- (BOOL)w15RangeHasNoLink:(NSRange)range in:(NSAttributedString *)text;
- (void)appendAgentInterventionFolderLink:(NSString *)relativePath label:(NSString *)label;
- (NSString *)normalizedAgentInterventionRelativePath:(NSString *)candidatePath;
- (NSString *)safeInterventionDirectoryForRelativePath:(NSString *)relativePath;
- (void)runAgentOperation:(NSDictionary *)context;
- (void)enqueuePendingCloseRetry;
- (void)w60StopHeldClose;
- (void)w60RequestCloseRetryWhenIdle;
- (void)w60ServiceCloseRetry;
- (void)w60CancelCloseRetryRequest;
- (void)setAgentControlsForRunningTask;                        /* RC582 R10 */
- (void)restoreAgentControlsAfterOperation;
- (void)submitAgentMessageToRunningTask;                       /* RC582 R10 */
- (void)agentMessageOperation:(NSDictionary *)context;         /* RC582 R10: background */
- (void)agentMessageSubmitted:(NSDictionary *)result;          /* RC582 R10: main thread */
- (void)conductorDidPresentUserInputs:(NSNotification *)note;   /* RC582 R10 */
- (void)runDeferredIntakeChainForPresenter:(id<PCConductorPresenting>)presenter;
- (IBAction)endAgentInvestigation:(id)sender;   /* F8-007 */
- (IBAction)recordAgentScopeChange:(id)sender;  /* Gate 2 K */
- (void)agentOperationFinished:(NSDictionary *)result;
- (void)deliverAgentOperationResult:(NSDictionary *)envelope;
- (void)beginAgentAdmissionHold;
- (void)endAgentAdmissionHold;
- (void)appendAgentActivity:(NSString *)activity;
- (void)applyAgentTaskStateUpdate:(NSDictionary *)update;
- (void)clearEditor;
- (void)updateEditorChrome;
- (void)updateEditorStatus;
- (void)configureEditorServicesForCurrentDocument;
- (BOOL)openProjectNodeInEditor:(PCProjectNode *)node;
- (BOOL)prepareToAbandonEditorChanges;
- (BOOL)saveCurrentEditor;
- (void)reloadEditorFromDiskIfSafe;
- (void)refreshEditorForChangeLedgerEffects:(NSArray *)effects;
- (void)reloadEditorFromDiskWithChangeLedgerOrigin:(BOOL)ledgerOrigin;
- (BOOL)prepareChangeMutationForTaskIdentifier:(NSString *)taskIdentifier error:(NSError **)error;
- (BOOL)prepareChangeMutationForTaskIdentifier:(NSString *)taskIdentifier mutationRecords:(NSMutableArray *)effects
                                         error:(NSError **)error;
- (PCProjectNode *)selectedProjectNode;
- (BOOL)prepareCurrentEditorForXcodeHandoff;
- (BOOL)openPathInXcode:(NSString *)path;
- (void)updateXcodePresenceIndicator;
- (void)preferencesDidChange:(NSNotification *)notification;
- (void)configureRemoteObserverFromPreferences;
- (void)configureRemoteInternetAccessFromPreferences;
- (void)ngrokConnectorDidChange:(NSNotification *)notification;
- (BOOL)ownsEnabledNgrokConnector:(id)connector;
- (void)applyNgrokConnectorUpdate:(NSDictionary *)update;
- (void)publishRemoteObserverSnapshot;
- (void)w33PublishDeferredObserverActivity:(NSTimer *)timer;
- (void)w33ScheduleObserverActivity;
- (void)populateRemoteObserverCanonicalProjectionInSnapshot:(NSMutableDictionary *)snapshot;
- (NSDictionary *)canonicalPresentationValues;
- (void)remoteObserverCommittedTurn:(NSNumber *)turnNumber;
- (void)recordRemoteObserverActivity:(NSString *)activity;
- (void)updateRemoteObserverTaskState:(PCUIState)state
                             stateName:(NSString *)stateName
                        taskIdentifier:(NSString *)taskIdentifier;
- (void)renderAgentPresentation;
- (NSArray *)currentNavigatorGroups;
- (NSAttributedString *)agentWelcomeString;
- (void)refreshAgentWelcome;
- (void)syncNavigatorSelection;
- (void)investigationViewStateChanged:(BOOL)force;
- (void)investigationSnapshotRead:(NSDictionary *)result;
- (void)investigationPushSnapshot;
- (NSString *)investigationReportDocument:(NSString **)failure;   /* 16 Dec (owner): the Conclusion pane's report */
- (NSString *)investigationExportReportToPath:(NSString *)path;
- (void)investigationReadInBackground:(NSDictionary *)request;
- (void)w33SetMessageState:(NSString *)state forKey:(NSArray *)key bindLatest:(BOOL)bind matchingText:(NSString *)text;
- (void)w33ShowSendFailure:(NSString *)message;
- (void)w35PerformRemoteControl:(NSMutableDictionary *)job;   /* W35: main thread, from the LAN listener */
- (NSDictionary *)w35RemoteSend:(NSString *)text;
- (NSDictionary *)w35RemoteStop;
- (void)w33RememberVisibleTask;
- (void)w33InsertReturnMarker;
- (NSString *)w33VisibleTaskKey;
- (void)beginLiveRunForTask:(NSString *)task;
- (void)finishLiveRun;
- (BOOL)appendLiveRunActivity:(NSString *)activity;
- (void)w61AppendStepNote:(NSString *)note time:(NSDate *)when;
- (void)w61ReplayInvestigation:(NSString *)lineage;
- (void)w61ReportRetainedInvestigations;
- (void)updateRetainedTaskKind;
- (void)updateRequirementsAvailability;
- (void)updateAgentAvailability;
- (void)setEditorHasVisibleContent:(BOOL)visible;
- (void)applyCurrentLayout;
- (void)updateWindowTitle;
- (void)refreshActionBanner;
- (void)w15LayoutActionBar;
- (NSString *)w15RecoveryViewMismatch;
- (void)w15ClearActionBarState;
- (void)openActionFolder:(id)sender;
- (NSString *)userTestFolderForRequestIdentifier:(NSString *)requestIdentifier;
- (BOOL)revealWorkspaceRelativePath:(NSString *)relativePath;
/* Record Result... asks how a user test went (the user's own outcome; restored 15 Dec) */
- (IBAction)returnUserTest:(id)sender;
- (BOOL)resumeAgentWithUserTestResult:(NSDictionary *)structuredResult;
- (BOOL)presentUserTestResumeSheetForRequestIdentifier:(NSString *)requestIdentifier;
- (BOOL)presentUserTestResumeSheetForRequestIdentifier:(NSString *)requestIdentifier prefilled:(NSDictionary *)prefilled;
- (void)restoreUserTestResumeSheet:(NSDictionary *)context;
- (void)userTestChoiceDidEnd:(NSAlert *)alert returnCode:(NSInteger)code contextInfo:(void *)contextInfo;
- (void)userTestResultDidEnd:(NSAlert *)alert returnCode:(NSInteger)code contextInfo:(void *)contextInfo;
+ (NSArray *)userTestOutcomeLabels;
- (void)userTestEvidencePanelDidEnd:(NSOpenPanel *)panel returnCode:(NSInteger)code contextInfo:(void *)contextInfo;
- (void)userTestEvidenceCopyDidEnd:(NSAlert *)alert returnCode:(NSInteger)code contextInfo:(void *)contextInfo;
- (BOOL)w33EvidenceContextIsCurrent:(NSDictionary *)context;
- (void)w33ApplyEvidenceContext:(NSDictionary *)context copyExternal:(BOOL)copy;
- (void)chooseUserTestEvidenceFiles:(id)sender;
+ (NSString *)importUserTestEvidenceAtPath:(NSString *)source workspaceRoot:(NSString *)root error:(NSError **)error;
+ (NSString *)userTestOutcomeCodeAtIndex:(NSInteger)index;
- (NSInteger)requestActionAttention;
- (void)cancelActionAttention:(NSInteger)request;
- (void)refreshStatusBar;
- (void)w37RefreshStatusBarText;
- (void)w37LayoutStatusBar;
- (void)w37RestoreLastTaskWithRecovery:(NSDictionary *)recovery;
- (IBAction)newInvestigation:(id)sender;
- (NSMutableArray *)w56RecordedEventsInHistory:(NSString *)history lineage:(NSString *)lineage request:(NSString *)request started:(NSDate *)started lastStepAnswers:(BOOL)lastStep;
- (NSString *)w56AnswerTextOfDecisionAtPath:(NSString *)path allowCalls:(BOOL)allowCalls;
- (NSString *)w56AnswerTextOfDecisionAtPath:(NSString *)path allowCalls:(BOOL)allowCalls readable:(BOOL *)readable;
- (void)w60HeldChangesRefresh;
- (void)w60CancelHeldChangesRefresh;
- (NSArray *)w56RemoteRecordedConversation;
- (void)w56AddInvestigationRecordsToRemoteSnapshot:(NSMutableDictionary *)snapshot;
- (NSDictionary *)w57RemotePosition;
- (NSArray *)w57RemoteStory;
- (NSString *)w58PharosPacketForRequest:(NSString *)request pharos:(BOOL *)pharos;
- (void)w58PublishIfWaitChanged;
- (void)w59SendTypedMessageHeld;
- (void)w59RestoreTypedMessage:(NSString *)typed;
- (NSString *)w59HeldMessageNotice:(NSString *)error;
- (void)w42ShowReportedFindings:(NSDictionary *)presentation;
- (void)resizeComposer;
- (void)setNewMessageButtonShown:(BOOL)shown;
- (void)launchProductOfBuild:(NSString *)buildIdentifier sender:(id)sender;
- (NSString *)w39LinesAroundProblems:(NSArray *)problems root:(NSString *)root maxBytes:(NSUInteger)maxBytes;
- (void)showNewestAgentMessage:(id)sender;
- (void)agentTranscriptScrolled:(NSNotification *)notification;
- (BOOL)promptShouldInsertNewlineWithModifiers:(NSUInteger)flags;
- (void)rememberActionNoticeFromResult:(NSDictionary *)result;
- (void)setLayoutMode:(NSString *)mode userOverride:(BOOL)override;
- (void)saveCurrentLayoutPositions;
- (void)layoutControlChanged:(id)sender;
- (BOOL)saveEditorCopyToPath:(NSString *)path error:(NSError **)error;
- (void)saveEditorConflictCopy;
- (NSString *)outstandingUserTestRequestIdentifier;
- (void)appendAgentFinding:(NSString *)activity;
- (void)agentPresentationTimerFired:(NSTimer *)timer;
- (NSString *)agentPresentationElapsedFromUnix:(NSNumber *)startNumber finish:(NSNumber *)finishNumber;
- (NSString *)agentPresentationClockTimeFromUnix:(NSNumber *)timeNumber;

- (BOOL)openWorkspaceRootPath:(NSString *)path;
- (BOOL)openWorkspaceRootPath:(NSString *)path
       skipStartupHistoryChoice:(BOOL)skipStartupHistoryChoice;
- (BOOL)chooseWorkspaceHistoryAtStartupForWorkspaceRoot:(NSString *)workspaceRoot receipt:(NSDictionary **)receipt;
- (BOOL)agentStartedDuringWorkspaceOpen;
- (NSString *)workspaceHistoryChoiceTitle:(NSDictionary *)choice;
- (BOOL)verifyBinaryLabReferencesForHistoryChoice:(NSDictionary *)historyChoice
                                          workspaceRoot:(NSString *)workspaceRoot;
- (void)tasksPane:(PCTasksPane *)pane
    didRequestHistoryIdentifier:(NSString *)historyIdentifier;

- (NSArray *)expandedProjectPaths;
- (PCProjectNode *)projectNodeForPath:(NSString *)path
                           underNode:(PCProjectNode *)node;
- (void)restoreExpandedProjectPaths:(NSArray *)paths;
- (void)reloadProjectNavigatorPreservingExpansion;
- (void)updateProjectNavigatorDocumentSize;

- (NSString *)resolvedPathForDiagnostic:(NSDictionary *)diagnostic;
- (NSString *)resolvedBuildPathForDiagnostic:(NSDictionary *)diagnostic;
- (void)updateProblemMarkersForOpenDocument;
- (void)updateAgentFindingMarkersForOpenDocument;
- (void)openWorkspacePath:(NSString *)path
                     line:(NSUInteger)line
                   column:(NSUInteger)column;
- (void)revealProjectNode:(PCProjectNode *)node;

- (void)projectSearchOperationDidFinish:(NSDictionary *)result;
- (void)refreshChangesPane;
- (void)refreshTasksPane;
- (NSString *)selectedPermissionMode;
- (void)configurePermissionModeControl;
- (void)conductorPresenterRequestTaskApproval:(NSMutableDictionary *)request;
- (void)conductorPresenterRequestWebResearchApproval:(NSMutableDictionary *)request;
- (void)conductorPresenterRequestCommandTargetApproval:(NSMutableDictionary *)request;
- (void)selectBottomPaneWithIdentifier:(NSString *)identifier;
- (void)updateProblemsFromBuildResult:(NSDictionary *)result;
- (void)buildManagerDidPublishResult:(NSNotification *)notification;
- (void)processObservedBuildResult:(NSDictionary *)result;
- (void)runtimeManagerDidUpdate:(NSNotification *)notification;
- (void)debuggerManagerDidUpdate:(NSNotification *)notification;
- (void)refreshDebuggerPaneAndMarkers;
- (void)updateDebuggerMarkersForOpenDocument;
- (NSString *)workspaceRelativePathForOpenEditor;
- (NSString *)developmentEditorContext;
- (NSString *)viewMismatchForTaskAction:(NSString *)action;
- (NSString *)w16SelectionGuidance;
- (void)askPantheonAboutSelection:(id)sender;
- (void)performDebuggerBreakpointToggle:(NSDictionary *)request;
- (void)finishDebuggerBreakpointToggle:(NSDictionary *)payload;
- (void)refreshRuntimePane;
- (void)toggleBottomPaneExpansion;
- (void)updateBottomPaneExpansionControls;
- (void)ensureDebugPaneReadableHeight;
- (void)updateAgentRequirementsButton;
@end

static NSColor *PCAgentErrorColor(void)
{
    return [NSColor colorWithCalibratedRed:(122.0 / 255.0)
                                     green:(31.0 / 255.0)
                                      blue:(31.0 / 255.0)
                                     alpha:1.0];
}

static NSColor *PCAgentWarningColor(void)
{
    return [NSColor colorWithCalibratedRed:(107.0 / 255.0)
                                     green:(62.0 / 255.0)
                                      blue:0.0
                                     alpha:1.0];
}

static NSColor *PCAgentSuggestionColor(void)
{
    return [NSColor colorWithCalibratedRed:0.0
                                     green:(51.0 / 255.0)
                                      blue:(102.0 / 255.0)
                                     alpha:1.0];
}

static NSString *PCAgentSourceLinkURL(
    NSString *path,
    NSUInteger line,
    NSUInteger column)
{
    NSString *escaped =
        [path stringByAddingPercentEscapesUsingEncoding:
            NSUTF8StringEncoding];

    return [NSString stringWithFormat:
        @"pantheoncode://source?path=%@&line=%lu&column=%lu",
        (escaped != nil ? escaped : @""),
        (unsigned long)line,
        (unsigned long)column];
}

static NSString *PCAgentWorkspaceFolderLinkURL(NSString *relativePath)
{
    NSString *escaped =
        [relativePath stringByAddingPercentEscapesUsingEncoding:
            NSUTF8StringEncoding];

    return [NSString stringWithFormat:
        @"pantheoncode://workspace-folder?path=%@",
        (escaped != nil ? escaped : @"")];
}

static BOOL PCParseAgentSourceLocation(
    NSString *token,
    NSString **pathOut,
    NSUInteger *lineOut,
    NSUInteger *columnOut)
{
    NSArray *parts = [token componentsSeparatedByString:@":"];

    if ([parts count] < 2)
        return NO;

    NSInteger finalIndex = (NSInteger)[parts count] - 1;

    NSString *last = [parts objectAtIndex:(NSUInteger)finalIndex];
    NSInteger lastNumber = [last integerValue];

    if (lastNumber <= 0)
        return NO;

    NSUInteger line = (NSUInteger)lastNumber;
    NSUInteger column = 1;
    NSInteger pathEnd = finalIndex;

    if (finalIndex >= 2) {
        NSString *previous =
            [parts objectAtIndex:(NSUInteger)(finalIndex - 1)];

        NSInteger previousNumber = [previous integerValue];

        if (previousNumber > 0) {
            line = (NSUInteger)previousNumber;
            column = (NSUInteger)lastNumber;
            pathEnd = finalIndex - 1;
        }
    }

    NSMutableString *path = [NSMutableString string];
    NSInteger index;

    for (index = 0; index < pathEnd; index++) {
        if ([path length] > 0)
            [path appendString:@":"];

        [path appendString:
            [parts objectAtIndex:(NSUInteger)index]];
    }

    if ([path length] == 0)
        return NO;

    if (pathOut != NULL)
        *pathOut = path;

    if (lineOut != NULL)
        *lineOut = line;

    if (columnOut != NULL)
        *columnOut = column;

    return YES;
}

static NSString *PCToolbarOpenWorkspaceIdentifier =
    @"PantheonCode.Toolbar.OpenWorkspace";

static NSString *PCToolbarBuildIdentifier =
    @"PantheonCode.Toolbar.Build";
static NSString *PCToolbarStopIdentifier =
    @"PantheonCode.Toolbar.Stop";

static NSString *PCToolbarAuthorityIdentifier = @"PantheonCode.Toolbar.Authority";
static NSString *PCToolbarLayoutIdentifier = @"PantheonCode.Toolbar.Layout";

static NSString *PCToolbarXcodeStatusIdentifier =
    @"PantheonCode.Toolbar.XcodeStatus";

static NSColor *PCW33RGB(unsigned int rgb)
{
    return [NSColor colorWithCalibratedRed:((rgb>>16)&255U)/255.0 green:((rgb>>8)&255U)/255.0 blue:(rgb&255U)/255.0 alpha:1.0];
}
static CGFloat PCW34TextSize(NSString *key, CGFloat fallback)
{
    id value=[[NSUserDefaults standardUserDefaults] objectForKey:key];
    CGFloat size=([value respondsToSelector:@selector(floatValue)] ? [value floatValue] : fallback);
    return MAX(11.0,MIN(20.0,size));
}
static void PCW34ScaleFonts(NSMutableAttributedString *text, CGFloat factor)
{
    NSUInteger at=0U, length=[text length];
    while (at<length) {
        NSRange range; NSFont *font=[text attribute:NSFontAttributeName atIndex:at effectiveRange:&range];
        if (range.length==0U) break;
        if (font!=nil) { NSFont *scaled=[[NSFontManager sharedFontManager] convertFont:font toSize:[font pointSize]*factor]; if (scaled!=nil) [text addAttribute:NSFontAttributeName value:scaled range:range]; }
        at=NSMaxRange(range);
    }
}
static NSString * const PCConversationRoleAttribute=@"PCConversationRole";
static NSString * const PCW33FindingAttribute=@"PCW33FindingRow";
@interface PCConversationTextView : NSTextView
+ (NSDictionary *)w33PaletteForRole:(NSString *)role;
@end
@implementation PCConversationTextView
+ (NSDictionary *)w33PaletteForRole:(NSString *)role
{
    BOOL user=[role isEqual:@"You"];
    return [NSDictionary dictionaryWithObjectsAndKeys:PCW33RGB(user?0xE4EDF9U:0xF1F1F2U),@"fill",PCW33RGB(user?0xBACDE8U:0xD9D9DCU),@"edge",PCW33RGB(user?0x1D1D1DU:0x262626U),@"text",PCW33RGB(user?0x55667CU:0x6B6B70U),@"label",nil];
}
/* 19 Dec 2026 (Working-stage lag, Astra UI check): the bubbles, findings and live-run boxes are drawn only for the text inside the
 * dirty rectangle.  Before, every redraw (one per appended activity line) walked every attribute run of the whole conversation and
 * measured each, so its cost grew with the investigation.  The walk now starts at the first character laid out in the dirty area
 * (without forcing more layout) and stops after its last; each run is still measured over its FULL extent, so a bubble that starts
 * above the dirty area is drawn exactly as before.  The area is widened by the 4-point bubble padding. */
static NSRange PCConversationDirtyCharacters(NSLayoutManager *layout, NSTextContainer *container, NSPoint origin, NSRect dirty, NSUInteger length)
{
    NSRect area=NSOffsetRect(NSInsetRect(dirty,0.0,-8.0),-origin.x,-origin.y);
    NSRange glyphs=[layout glyphRangeForBoundingRectWithoutAdditionalLayout:area inTextContainer:container];
    NSRange chars=[layout characterRangeForGlyphRange:glyphs actualGlyphRange:NULL];
    if (chars.location>length) return NSMakeRange(length,0U);
    if (NSMaxRange(chars)>length) chars.length=length-chars.location;
    return chars;
}
static void PCConversationDrawRun(NSTextView *view, id value, NSRange range, NSRect dirty, int style)
{
    NSLayoutManager *layout=[view layoutManager]; NSTextContainer *container=[view textContainer];
    NSRange glyph; NSRect rect; NSPoint origin;
    if (value==nil || (style==1 && ![value boolValue])) return;
    glyph=[layout glyphRangeForCharacterRange:range actualCharacterRange:NULL];
    rect=[layout boundingRectForGlyphRange:glyph inTextContainer:container]; origin=[view textContainerOrigin];
    rect=NSOffsetRect(NSInsetRect(rect,0.0,-4.0),origin.x,origin.y); rect.origin.x=origin.x+4.0; rect.size.width=MAX(20.0,[container containerSize].width-8.0);
    if (!NSIntersectsRect(rect,dirty)) return;
    if (style==0) {
        NSDictionary *palette=[PCConversationTextView w33PaletteForRole:value];
        NSBezierPath *bubble=[NSBezierPath bezierPathWithRoundedRect:NSInsetRect(rect,0.5,0.5) xRadius:6.0 yRadius:6.0];
        [[palette objectForKey:@"fill"] setFill]; [bubble fill];
        [[palette objectForKey:@"edge"] setStroke]; [bubble setLineWidth:1.0]; [bubble stroke];
    } else if (style==1) {
        NSBezierPath *box=[NSBezierPath bezierPathWithRoundedRect:NSInsetRect(rect,0.5,0.5) xRadius:6.0 yRadius:6.0]; [PCW33RGB(0xF3F9F3U) setFill]; [box fill]; [PCW33RGB(0x5F9A68U) setStroke]; [box setLineWidth:1.0]; [box stroke];
    } else {
        NSBezierPath *box=[NSBezierPath bezierPathWithRoundedRect:NSInsetRect(rect,0.5,0.5) xRadius:6.0 yRadius:6.0];
        [NSGraphicsContext saveGraphicsState]; [box addClip]; NSGradient *gradient=[[[NSGradient alloc] initWithStartingColor:PCW33RGB(0xE2E4E7U) endingColor:PCW33RGB(0xD3D6DAU)] autorelease]; [gradient drawInRect:rect angle:270.0]; [NSGraphicsContext restoreGraphicsState];
        [PCW33RGB(0x8C9199U) setStroke]; [box setLineWidth:1.0]; [box stroke];
    }
}
static void PCConversationDrawRuns(NSTextView *view, NSString *attribute, NSRange window, NSRect dirty, int style)
{
    NSTextStorage *storage=[view textStorage]; NSUInteger length=[storage length], index=window.location, drawnFrom=length, drawnTo=0U;
    NSRange range, last; id value;
    if (length==0U) return;
    /* 1. the runs touching the dirty window, each over its full extent */
    while (window.length>0U && index<NSMaxRange(window) && index<length) {
        /* 20 Dec (Astra): an absent decoration is stepped over run by run inside the window; only a present one is measured
         * over its full extent.  Asking for the longest range of an absent attribute walked the whole conversation. */
        value=[storage attribute:attribute atIndex:index effectiveRange:&range];
        if (range.length==0U) break;
        if (value==nil || (style==1 && ![value boolValue])) { index=NSMaxRange(range); continue; }
        value=[storage attribute:attribute atIndex:index longestEffectiveRange:&range inRange:NSMakeRange(0U,length)];
        if (range.length==0U) break;
        if (range.location<drawnFrom) drawnFrom=range.location;
        drawnTo=NSMaxRange(range);
        PCConversationDrawRun(view,value,range,dirty,style);
        index=NSMaxRange(range);
    }
    /* 2. the conversation's last run, unless step 1 drew it: its trailing newline lies on the extra line fragment, which the
     *    bounding-rect glyph query never returns, yet its bubble covers it (Astra round 3, N4). */
    value=[storage attribute:attribute atIndex:length-1U effectiveRange:NULL];   /* absent: nothing to draw, and no whole-conversation walk */
    if (value==nil || (style==1 && ![value boolValue])) return;
    /* 20 Dec (Astra r2): measuring the last run lays out everything before it.  Text not yet laid out cannot be in the
     * area being drawn (contiguous layout), so the trailing-newline case (N4) only arises once layout reaches the end. */
    if ([[view layoutManager] firstUnlaidCharacterIndex]<length) return;
    value=[storage attribute:attribute atIndex:length-1U longestEffectiveRange:&last inRange:NSMakeRange(0U,length)];
    if (last.length>0U && !(drawnTo>drawnFrom && last.location>=drawnFrom && NSMaxRange(last)<=drawnTo))
        PCConversationDrawRun(view,value,last,dirty,style);
}
- (void)drawRect:(NSRect)dirty
{
    NSUInteger length=[[self textStorage] length];
    NSRange window=PCConversationDirtyCharacters([self layoutManager],[self textContainer],[self textContainerOrigin],dirty,length);
    if (length>0U) {
        PCConversationDrawRuns(self,PCConversationRoleAttribute,window,dirty,0);
        PCConversationDrawRuns(self,PCW33FindingAttribute,window,dirty,1);
        PCConversationDrawRuns(self,@"PCW33LiveRun",window,dirty,2);
    }
    [super drawRect:dirty];
}
@end

/* Toolbar artwork drawn in code, in the 2007 style of the mockups: Stop is a red stop sign (the toolbar dims it when there is
 * nothing to stop).  13 Dec (owner): the New Task sheet and its button were removed; the message box starts a task in its view. */
static NSAttributedString *PCConversationMarkdownLine(NSString *line, NSFont *body, NSFont *bold);   /* declared before use for GCC 4.0 */

/* A Markdown table ("| a | b |" rows) as a real AppKit table: header row in bold on grey, thin grey rules. */
static NSAttributedString *PCW36AttributedTable(NSArray *rows, NSFont *body, NSFont *bold)
{
    NSMutableArray *cells=[NSMutableArray array]; NSUInteger columns=0U;
    for (NSString *row in rows) {
        NSString *trimmed=[row stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        if ([trimmed hasPrefix:@"|"]) trimmed=[trimmed substringFromIndex:1U];
        if ([trimmed hasSuffix:@"|"]) trimmed=[trimmed substringToIndex:[trimmed length]-1U];
        NSArray *parts=[trimmed componentsSeparatedByString:@"|"];
        NSString *joined=[[parts componentsJoinedByString:@""] stringByTrimmingCharactersInSet:[NSCharacterSet characterSetWithCharactersInString:@" -:"]];
        if ([joined length]==0U) continue;   /* the |---|---| rule under the header */
        NSMutableArray *clean=[NSMutableArray array];
        for (NSString *part in parts) [clean addObject:[part stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]]];
        [cells addObject:clean]; columns=MAX(columns,[clean count]);
    }
    NSMutableAttributedString *result=[[[NSMutableAttributedString alloc] init] autorelease];
    if ([cells count]==0U || columns==0U) return result;
    NSTextTable *table=[[[NSTextTable alloc] init] autorelease];
    [table setNumberOfColumns:columns]; [table setLayoutAlgorithm:NSTextTableAutomaticLayoutAlgorithm]; [table setCollapsesBorders:YES];
    [table setValue:100.0 type:NSTextBlockPercentageValueType forDimension:NSTextBlockWidth];
    NSUInteger r, c;
    for (r=0U; r<[cells count]; r++) {
        NSArray *row=[cells objectAtIndex:r];
        for (c=0U; c<columns; c++) {
            NSTextTableBlock *block=[[[NSTextTableBlock alloc] initWithTable:table startingRow:(NSInteger)r rowSpan:1 startingColumn:(NSInteger)c columnSpan:1] autorelease];
            [block setWidth:0.5 type:NSTextBlockAbsoluteValueType forLayer:NSTextBlockBorder]; [block setBorderColor:PCW33RGB(0xC8C8CCU)];
            [block setWidth:3.0 type:NSTextBlockAbsoluteValueType forLayer:NSTextBlockPadding];
            if (r==0U) [block setBackgroundColor:PCW33RGB(0xE9E9ECU)];
            NSMutableParagraphStyle *style=[[[NSMutableParagraphStyle alloc] init] autorelease]; [style setTextBlocks:[NSArray arrayWithObject:block]];
            NSString *text=(c<[row count] ? [row objectAtIndex:c] : @"");
            NSMutableAttributedString *cell=[[PCConversationMarkdownLine(text,(r==0U?bold:[NSFont systemFontOfSize:11.0]),bold) mutableCopy] autorelease];
            if (r>0U) [cell addAttribute:NSFontAttributeName value:[NSFont systemFontOfSize:11.0] range:NSMakeRange(0,[cell length])];
            [cell appendAttributedString:[[[NSAttributedString alloc] initWithString:@"\n" attributes:[NSDictionary dictionaryWithObject:body forKey:NSFontAttributeName]] autorelease]];
            [cell addAttribute:NSParagraphStyleAttributeName value:style range:NSMakeRange(0,[cell length])];
            [result appendAttributedString:cell];
        }
    }
    return result;
}

/* Toolbar art from Pantheon's own icon suite (owner, 15 Dec 2026); the same on every Mac, with or without Xcode.
 * 15 Dec (owner): Leopard only fades a disabled toolbar icon, and a faded red octagon still reads as live, so Stop
 * uses the suite's grey Stop while there is nothing to stop. */
static NSImage *PCW45StopColour=nil, *PCW45StopGrey=nil;

static void PCConversationIndentBlock(NSMutableAttributedString *block)
{
    NSUInteger at=0U, length=[block length];
    while (at<length) {
        NSRange range; NSParagraphStyle *old=[block attribute:NSParagraphStyleAttributeName atIndex:at longestEffectiveRange:&range inRange:NSMakeRange(at,length-at)];
        NSMutableParagraphStyle *style=[[(old!=nil?old:[NSParagraphStyle defaultParagraphStyle]) mutableCopy] autorelease];
        [style setFirstLineHeadIndent:[style firstLineHeadIndent]+10.0]; [style setHeadIndent:[style headIndent]+10.0]; [style setTailIndent:-10.0];
        [block addAttribute:NSParagraphStyleAttributeName value:style range:range];
        if (range.length==0U) break; at=NSMaxRange(range);
    }
}

static NSAttributedString *PCConversationMarkdownLine(NSString *line, NSFont *body, NSFont *bold)
{
    NSMutableAttributedString *result=[[[NSMutableAttributedString alloc] init] autorelease];
    NSUInteger i=0, n=[line length];
    NSDictionary *base=[NSDictionary dictionaryWithObjectsAndKeys:body,NSFontAttributeName,PCW33RGB(0x262626U),NSForegroundColorAttributeName,nil];
    while (i<n) {
        NSString *rest=[line substringFromIndex:i]; NSString *marker=nil; NSRange close;
        if ([rest hasPrefix:@"**"]) marker=@"**"; else if ([rest hasPrefix:@"*"]) marker=@"*"; else if ([rest hasPrefix:@"`"]) marker=@"`";
        if (marker!=nil && [rest length]>[marker length]) {
            close=[rest rangeOfString:marker options:0 range:NSMakeRange([marker length],[rest length]-[marker length])];
            if (close.location!=NSNotFound && close.location>[marker length]) {
                NSString *content=[rest substringWithRange:NSMakeRange([marker length],close.location-[marker length])];
                NSFont *font=body;
                if ([marker isEqual:@"**"]) font=bold;
                else if ([marker isEqual:@"*"]) font=[[NSFontManager sharedFontManager] convertFont:body toHaveTrait:NSItalicFontMask];
                else font=[NSFont fontWithName:@"Monaco" size:11.0];
                NSMutableDictionary *attrs=[NSMutableDictionary dictionaryWithObjectsAndKeys:(font!=nil?font:body),NSFontAttributeName,([marker isEqual:@"`"]?PCW33RGB(0x3C1F70U):PCW33RGB(0x262626U)),NSForegroundColorAttributeName,nil];
                if ([marker isEqual:@"`"]) [attrs setObject:PCW33RGB(0xE2E2E5U) forKey:NSBackgroundColorAttributeName];
                [result appendAttributedString:[[[NSAttributedString alloc] initWithString:content attributes:attrs] autorelease]];
                i+=close.location+[marker length]; continue;
            }
        }
        if ([rest hasPrefix:@"["]) {
            NSRange mid=[rest rangeOfString:@"]("];
            if (mid.location!=NSNotFound) {
                NSRange end=[rest rangeOfString:@")" options:0 range:NSMakeRange(NSMaxRange(mid),[rest length]-NSMaxRange(mid))];
                if (end.location!=NSNotFound) {
                    NSString *url=[rest substringWithRange:NSMakeRange(NSMaxRange(mid),end.location-NSMaxRange(mid))];
                    if ([url hasPrefix:@"http://"] || [url hasPrefix:@"https://"]) {
                        NSString *label=[rest substringWithRange:NSMakeRange(1,mid.location-1)];
                        NSMutableDictionary *attrs=[NSMutableDictionary dictionaryWithDictionary:base]; [attrs setObject:url forKey:NSLinkAttributeName]; [attrs setObject:PCW33RGB(0x1D55B3U) forKey:NSForegroundColorAttributeName];
                        [result appendAttributedString:[[[NSAttributedString alloc] initWithString:label attributes:attrs] autorelease]];
                        i+=end.location+1; continue;
                    }
                }
            }
        }
        [result appendAttributedString:[[[NSAttributedString alloc] initWithString:[line substringWithRange:NSMakeRange(i,1)] attributes:base] autorelease]]; i++;
    }
    return result;
}

static NSScrollView *PCScrollViewWithTextView(NSTextView **textViewOut, NSString *initialText)
{
    NSScrollView *scroll = [[[NSScrollView alloc] initWithFrame:NSMakeRect(0, 0, 100, 100)] autorelease];
    [scroll setHasVerticalScroller:YES];
    [scroll setHasHorizontalScroller:NO];
    [scroll setAutohidesScrollers:YES];
    [scroll setBorderType:NSBezelBorder];

    NSTextView *textView = [[[PCConversationTextView alloc] initWithFrame:NSMakeRect(0, 0, 100, 100)] autorelease];
    [textView setDrawsBackground:NO];
    [textView setAutoresizingMask:NSViewWidthSizable | NSViewHeightSizable];
    [textView setFont:[NSFont userFixedPitchFontOfSize:11.0]];
    [textView setRichText:NO];
    [textView setUsesFindPanel:YES];
    [textView setLinkTextAttributes:[NSDictionary dictionaryWithObject:[NSCursor pointingHandCursor] forKey:NSCursorAttributeName]];   /* each link carries its own colour */
    [textView setTextContainerInset:NSMakeSize(6.0,8.0)];
    [textView setString:(initialText ? initialText : @"")];
    [scroll setDocumentView:textView];

    if (textViewOut != NULL)
        *textViewOut = [textView retain];

    return scroll;
}

static void PCRefreshScrollIndicatorsInView(NSView *view)
{
    NSEnumerator *enumerator;
    NSView *subview;

    if (view == nil)
        return;

    if ([view isKindOfClass:[NSScrollView class]]) {
        NSScrollView *scrollView = (NSScrollView *)view;
        [scrollView tile];
        [scrollView reflectScrolledClipView:[scrollView contentView]];
    }

    enumerator = [[view subviews] objectEnumerator];
    while ((subview = [enumerator nextObject]) != nil)
        PCRefreshScrollIndicatorsInView(subview);
}

static NSString * const PCConnectionRestartWorkspacePathDefaultsKey =
    @"PantheonCode.ConnectionRestartWorkspacePath";
static NSString * const PCConnectionRestartRestoreDefaultsKey =
    @"PantheonCode.RestoreWorkspaceAfterConnectionSettingsRestart";


/* a user-initiated Change Ledger mutation from the
 * Changes pane is a workspace mutation, so it must carry the current
 * workspace execution-lease epoch like any other. While an Agent session
 * owns the workspace lease the mutation is refused (no overlapping
 * writers); otherwise the lease is held only for the mutation itself. */
static PCLineageOwner *PCMainWindowBeginChangeLedgerFence(PCChangeLedger *ledger,
                                                         NSString *workspaceRoot)
{
    NSString *historyRoot=[PCWorkspaceIdentity historyRootForWorkspaceRoot:workspaceRoot error:NULL];
    NSString *reason=nil;
    PCLineageOwner *owner=([historyRoot length]>0U
        ? [[PCLineageOwner alloc] initWithHistoryRoot:historyRoot] : nil);
    if (ledger==nil || owner==nil) {
        [owner release];
        NSRunAlertPanel(@"Unable to Change Workspace",@"Pantheon Code could not open this workspace's execution lease, so no change was made.",@"OK",nil,nil);
        return nil;
    }
    if ([owner acquireWorkspaceLease:&reason]!=PCLineageOwnerOK) {
        [owner release];
        NSRunAlertPanel(@"Unable to Change Workspace",(reason!=nil?reason:@"The workspace execution lease is not available; no change was made."),@"OK",nil,nil);
        return nil;
    }
    [ledger setExecutionFenceLockPath:[owner workspaceLockPath]
                                epoch:[owner workspaceEpoch]
                    lineageIdentifier:nil
                    segmentIdentifier:nil];
    return owner;
}

static void PCMainWindowEndChangeLedgerFence(PCChangeLedger *ledger, PCLineageOwner *owner)
{
    [ledger clearExecutionFence];
    [owner releaseLeases];
    [owner release];
}

#include <mach/mach_time.h>   /* instrumentation: queue and dependency-return timing (monotonic) */
/* instrumentation helper: monotonic ticks to seconds (measurement only) */
static double PCInstrSeconds(unsigned long long ticks)
{
    static double secondsPerTick = 0.0;
    mach_timebase_info_data_t timebase;
    if (secondsPerTick == 0.0) {
        if (mach_timebase_info(&timebase) != KERN_SUCCESS || timebase.denom == 0U) return 0.0;
        secondsPerTick = ((double)timebase.numer / (double)timebase.denom) / 1.0e9;
    }
    return (double)ticks * secondsPerTick;
}

static NSString *PCMainHistoryReceiptNote(NSDictionary *receipt)
{
    if (![receipt isKindOfClass:[NSDictionary class]]) return @"";
    if ([[receipt objectForKey:@"prior_receipts"] isKindOfClass:[NSArray class]]) {
        NSMutableString *prior=[NSMutableString string];
        NSMutableDictionary *current;
        for (NSDictionary *item in [receipt objectForKey:@"prior_receipts"]) [prior appendString:PCMainHistoryReceiptNote(item)];
        if ([receipt objectForKey:@"history_identifier"]==nil && ![[receipt objectForKey:@"fresh"] boolValue]) return prior;
        current=[NSMutableDictionary dictionaryWithDictionary:receipt];
        [current removeObjectForKey:@"prior_receipts"];
        [prior appendString:PCMainHistoryReceiptNote(current)];
        return prior;
    }
    if ([[receipt objectForKey:@"fresh"] boolValue]) return @"\n\nA new workspace history was already started; that change is retained.";
    return [NSString stringWithFormat:@"\n\nHistory %@: %u lineage(s) were durably moved from %@ into %@.%@%@%@ These changes are retained.",
        ([receipt objectForKey:@"history_identifier"] ?: @"(unknown)"),[[receipt objectForKey:@"completed"] unsignedIntValue],
        ([receipt objectForKey:@"source"] ?: @"(unavailable)"),([receipt objectForKey:@"destination"] ?: @"(unavailable)"),
        ([receipt objectForKey:@"pending_identifier"] ? @" Pending lineage: " : @""),([receipt objectForKey:@"pending_identifier"] ?: @""),
        ([[receipt objectForKey:@"activated"] boolValue] ? @" The destination history was activated." : @"")];
}

static NSString *PCMainHistoryReceiptNotes(NSArray *receipts)
{
    NSMutableString *text=[NSMutableString string];
    for (NSDictionary *receipt in receipts) [text appendString:PCMainHistoryReceiptNote(receipt)];
    return text;
}

@interface PCRequirementsEntryEditor : NSObject
{
    NSAlert *_alert;
    NSTextView *_text;
    id _target;
    SEL _action;
    NSArray *_entries;
}
- (id)initWithAlert:(NSAlert *)alert text:(NSTextView *)text target:(id)target action:(SEL)action;
- (void)save:(id)sender;
- (NSArray *)entries;
@end

@implementation PCRequirementsEntryEditor
- (id)initWithAlert:(NSAlert *)alert text:(NSTextView *)text target:(id)target action:(SEL)action
{
    self = [super init];
    if (self != nil) { _alert=alert; _text=text; _target=target; _action=action; }
    return self;
}
- (void)save:(id)sender
{
    NSMutableArray *entries=[NSMutableArray array]; NSMutableSet *seen=[NSMutableSet set];
    NSCharacterSet *space=[NSCharacterSet whitespaceCharacterSet];
    for (NSString *line in [[_text string] componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]]) {
        NSString *trimmed=[line stringByTrimmingCharactersInSet:space];
        if ([trimmed length]==0U) continue;
        NSArray *parts=[trimmed componentsSeparatedByString:@"|"];
        NSString *did=[[parts objectAtIndex:0] stringByTrimmingCharactersInSet:space];
        NSString *scope=([parts count]==2U ? [[parts objectAtIndex:1] stringByTrimmingCharactersInSet:space] : nil);
        const char *didBytes=[did UTF8String], *scopeBytes=[scope UTF8String];
        if ([parts count]>2U || [did length]==0U || didBytes==NULL || strlen(didBytes)>=96U || [seen containsObject:did] || (scope!=nil && ([scope length]==0U || scopeBytes==NULL || strlen(scopeBytes)>=96U))) {
            NSString *shown=([trimmed length]>100U ? [[trimmed substringToIndex:100U] stringByAppendingString:@"…"] : trimmed);
            [_alert setInformativeText:[NSString stringWithFormat:@"Check ‘%@’: use unique, nonempty requirements and an optional nonempty scope, each at most 95 UTF-8 bytes. Separate the scope with one |.",shown]];
            NSBeep();
            return;
        }
        [seen addObject:did];
        [entries addObject:(scope ? [NSDictionary dictionaryWithObjectsAndKeys:did,@"deliverable_id",scope,@"scope_id",nil] : [NSDictionary dictionaryWithObjectsAndKeys:did,@"deliverable_id",nil])];
    }
    [_entries release]; _entries=[entries copy];
    [NSApp sendAction:_action to:_target from:sender];
}
- (NSArray *)entries { return _entries; }
- (void)dealloc { [_entries release]; [super dealloc]; }
@end

@interface PCActionBannerBox : NSBox
+ (NSArray *)w33GradientColours;
@end
@implementation PCActionBannerBox
+ (NSArray *)w33GradientColours
{
    /* Owner, 15 Dec: a thin grey bar like Mail's "Load Images" bar, not a yellow note. */
    return [NSArray arrayWithObjects:
        [NSColor colorWithCalibratedWhite:0.93 alpha:1.0],
        [NSColor colorWithCalibratedWhite:0.85 alpha:1.0], nil];
}
- (void)drawRect:(NSRect)dirty
{
    NSArray *colours=[[self class] w33GradientColours]; (void)dirty;
    NSGradient *gradient=[[[NSGradient alloc] initWithStartingColor:[colours objectAtIndex:0] endingColor:[colours objectAtIndex:1]] autorelease];
    [gradient drawInRect:[self bounds] angle:270.0];
    [[NSColor colorWithCalibratedWhite:0.65 alpha:1.0] set];
    NSRectFill(NSMakeRect(0,0,NSWidth([self bounds]),1.0));
}
@end

/* The action bar's small buttons (retained by the caller). */
static NSButton *PCActionBarButton(NSString *title, id target, SEL action)
{
    NSButton *button=[[NSButton alloc] initWithFrame:NSMakeRect(0,4,80,22)];
    [button setBezelStyle:NSRoundedBezelStyle]; [[button cell] setControlSize:NSSmallControlSize];
    [button setFont:[NSFont systemFontOfSize:[NSFont smallSystemFontSize]]];
    [button setTitle:title]; [button setTarget:target]; [button setAction:action]; [button sizeToFit];
    [button setAutoresizingMask:NSViewMinXMargin];
    return button;
}

/* Restored 15 Dec (owner: "UI simplification must never come at the expense of scientific functionality"). */
@interface PCUserTestChoiceValidator : NSObject
{
    NSAlert *_alert; NSPopUpButton *_outcome; NSTextField *_note; id _target; SEL _action;
}
- (id)initWithAlert:(NSAlert *)alert outcome:(NSPopUpButton *)outcome note:(NSTextField *)note target:(id)target action:(SEL)action;
- (void)apply:(id)sender;
@end
@implementation PCUserTestChoiceValidator
- (id)initWithAlert:(NSAlert *)alert outcome:(NSPopUpButton *)outcome note:(NSTextField *)note target:(id)target action:(SEL)action
{ self=[super init]; if (self!=nil) { _alert=alert; _outcome=outcome; _note=note; _target=target; _action=action; } return self; }
- (void)apply:(id)sender
{
    if ([_outcome indexOfSelectedItem]<=0) { [_alert setInformativeText:@"Choose the outcome you observed before continuing."]; NSBeep(); return; }
    if ([_outcome indexOfSelectedItem]==5 && [[[_note stringValue] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] length]==0U) { [_alert setInformativeText:@"Explain why the test could not be run before continuing."]; NSBeep(); return; }
    [NSApp sendAction:_action to:_target from:sender];
}
@end

/* set by -w56RecordedEventsInHistory: when a record could not be read, so a cache built from it is not kept (main thread) */
static BOOL PCW56RecordsIncomplete = NO;

@implementation PCMainWindowController

+ (NSRect)boundedWindowFrame:(NSRect)frame visibleFrame:(NSRect)visible
{
    if (NSWidth(visible)<=0.0 || NSHeight(visible)<=0.0) return frame;
    frame.size.width=MIN(NSWidth(frame),NSWidth(visible)); frame.size.height=MIN(NSHeight(frame),NSHeight(visible));
    frame.origin.x=MAX(NSMinX(visible),MIN(NSMinX(frame),NSMaxX(visible)-NSWidth(frame)));
    frame.origin.y=MAX(NSMinY(visible),MIN(NSMinY(frame),NSMaxY(visible)-NSHeight(frame)));
    return frame;
}

- (id)init
{
    NSRect frame = NSMakeRect(120, 90, 1180, 760);
    NSWindow *window = [[[NSWindow alloc]
        initWithContentRect:frame
                  styleMask:(NSTitledWindowMask |
                             NSClosableWindowMask |
                             NSMiniaturizableWindowMask |
                             NSResizableWindowMask)
                    backing:NSBackingStoreBuffered
                      defer:NO] autorelease];

    [window setTitle:@"Pantheon Code"];
    [window setMinSize:NSMakeSize(900, 580)];
    [window setFrameAutosaveName:@"PantheonCode.MainWindow"];
    NSScreen *visibleScreen=[window screen];
    if (visibleScreen == nil) visibleScreen=[NSScreen mainScreen];
    if (visibleScreen != nil) [window setFrame:[[self class] boundedWindowFrame:[window frame] visibleFrame:[visibleScreen visibleFrame]] display:NO];
    [window setDelegate:self];

    self = [super initWithWindow:window];
    if (self) {
        [PCPreferencesWindowController registerDefaults];
        _buildManager = [[PCBuildManager alloc] init];

        _agentQueue = [[NSOperationQueue alloc] init];
        [_agentQueue setMaxConcurrentOperationCount:1];

        _agentMessageQueue = [[NSOperationQueue alloc] init];   /* RC582 R10 */
        [_agentMessageQueue setMaxConcurrentOperationCount:1];
        _agentQueuedMessageIdentifiers = [[NSMutableSet alloc] init];
        _agentPresentedUnclaimedIdentifiers = [[NSMutableSet alloc] init];
        _agentMessageInFlight = NO;

        _searchQueue = [[NSOperationQueue alloc] init];
        [_searchQueue setMaxConcurrentOperationCount:1];

        _debuggerUIQueue = [[NSOperationQueue alloc] init];
        [_debuggerUIQueue setMaxConcurrentOperationCount:1];

        _agentSourceFindings = [[NSMutableArray alloc] init];

        _remoteObserverServer = nil;
        _remoteLoopbackObserverServer = nil;
        _remoteNgrokConnector = nil;
        _agentPresentationState = [[NSMutableDictionary alloc] init];
        [_agentPresentationState setObject:[NSNumber numberWithUnsignedInt:0U] forKey:@"activity_count"];
        _agentRecentActivities = [[NSMutableArray alloc] init];
        _liveRunRows = [[NSMutableDictionary alloc] init];
        _agentPromptPresentationMode = 1;
        id savedPromptMode = [[NSUserDefaults standardUserDefaults]
            objectForKey:PCAgentPromptPresentationModeDefaultsKey];
        if ([savedPromptMode isKindOfClass:[NSNumber class]]) {
            NSInteger candidate = [savedPromptMode integerValue];
            if (candidate >= 0 && candidate <= 2)
                _agentPromptPresentationMode = candidate;
        }

        _layoutMode = [@"investigation" copy];
        _layoutOverridden = NO; _layoutApplying = YES; _toolPaneChosen = NO; _attentionRequest=-1;
        [self constructInterface];
        /* 14 Dec (owner): Investigation opens on its Overview.  Development, when the task kind selects it, starts from
         * its own saved state (Problems, as before). */
        if ([_bottomTabView indexOfTabViewItemWithIdentifier:@"inv.overview"]!=NSNotFound) {
            [_bottomTabView selectTabViewItemWithIdentifier:@"inv.overview"]; _toolPaneChosen=YES;
        }
        [_editorTextView setFont:[NSFont userFixedPitchFontOfSize:PCW34TextSize(@"PantheonCode.EditorTextSize",11.0)]];
        [self configureToolbar];
        [self applyCurrentLayout];

        _xcodePresenceMonitor =
            [[PCXcodePresenceMonitor alloc]
                initWithDelegate:(id)self];

        [self updateXcodePresenceIndicator];

        [[NSNotificationCenter defaultCenter]
            addObserver:self
               selector:@selector(buildManagerDidPublishResult:)
                   name:PCBuildManagerDidFinishBuildNotification
                 object:nil];

        [[NSNotificationCenter defaultCenter]
            addObserver:self
               selector:@selector(preferencesDidChange:)
                   name:PCPreferencesDidChangeNotification
                 object:nil];

        [[NSNotificationCenter defaultCenter]
            addObserver:self
               selector:@selector(ngrokConnectorDidChange:)
                   name:PCNgrokConnectorDidChangeNotification
                 object:nil];

        [[NSNotificationCenter defaultCenter]
            addObserver:self
               selector:@selector(runtimeManagerDidUpdate:)
                   name:PCRuntimeManagerDidUpdateNotification
                 object:nil];

        [[NSNotificationCenter defaultCenter]
            addObserver:self
               selector:@selector(debuggerManagerDidUpdate:)
                   name:PCDebuggerManagerDidUpdateNotification
                 object:nil];

        [[NSNotificationCenter defaultCenter]   /* RC582 R10: a committed decision presented mid-run messages */
            addObserver:self
               selector:@selector(conductorDidPresentUserInputs:)
                   name:PCConductorUserInputsPresentedNotification
                 object:nil];

        [self configureRemoteObserverFromPreferences];
        [self configureRemoteInternetAccessFromPreferences];
        _agentPresentationTimer = [[NSTimer scheduledTimerWithTimeInterval:10.0 target:self selector:@selector(agentPresentationTimerFired:) userInfo:nil repeats:YES] retain];
        [self renderAgentPresentation];
    }
    return self;
}

- (void)configureToolbar
{
    NSToolbar *toolbar =
        [[[NSToolbar alloc]
            initWithIdentifier:@"PantheonCode.MainToolbar.2"] autorelease];

    [toolbar setDelegate:self];
    [toolbar setAllowsUserCustomization:YES];
    [toolbar setAutosavesConfiguration:YES];
    [toolbar setDisplayMode:NSToolbarDisplayModeIconAndLabel];
    [toolbar setSizeMode:NSToolbarSizeModeDefault];

    [[self window] setToolbar:toolbar];
}

- (NSArray *)toolbarAllowedItemIdentifiers:(NSToolbar *)toolbar
{
    return [NSArray arrayWithObjects:
        PCToolbarOpenWorkspaceIdentifier,
        PCToolbarBuildIdentifier,
        PCToolbarStopIdentifier,
        PCToolbarAuthorityIdentifier,
        PCToolbarXcodeStatusIdentifier,
        PCToolbarLayoutIdentifier,
        NSToolbarFlexibleSpaceItemIdentifier,
        NSToolbarSpaceItemIdentifier,
        nil];
}

- (NSArray *)toolbarDefaultItemIdentifiers:(NSToolbar *)toolbar
{
        return [NSArray arrayWithObjects:
        PCToolbarOpenWorkspaceIdentifier,
        PCToolbarBuildIdentifier,
        PCToolbarStopIdentifier,
        PCToolbarAuthorityIdentifier,
        NSToolbarFlexibleSpaceItemIdentifier,
        PCToolbarLayoutIdentifier,
        nil];
}

- (NSToolbarItem *)toolbar:(NSToolbar *)toolbar
     itemForItemIdentifier:(NSString *)itemIdentifier
 willBeInsertedIntoToolbar:(BOOL)flag
{
    /* A saved toolbar may name an item that no longer exists (Info, removed 13 Dec): no item, not a blank one. */
    if (![[self toolbarAllowedItemIdentifiers:toolbar] containsObject:itemIdentifier]) return nil;
    NSToolbarItem *item =
        [[[NSToolbarItem alloc]
            initWithItemIdentifier:itemIdentifier] autorelease];

    if ([itemIdentifier isEqualToString:
            PCToolbarOpenWorkspaceIdentifier]) {
        [item setLabel:@"Open"];
        [item setPaletteLabel:@"Open Workspace"];
        [item setToolTip:@"Open a project workspace"];
        [item setTarget:self];
        [item setAction:@selector(openWorkspace:)];

        [item setImage:[PCProjectNavigatorCell iconNamed:@"Open" size:32]];
    }
    else if ([itemIdentifier isEqualToString:
                 PCToolbarBuildIdentifier]) {
        [item setLabel:@"Build"];
        [item setPaletteLabel:@"Build Project"];
        [item setToolTip:@"Build using the installed Xcode toolchain"];
        [item setTarget:self];
        [item setAction:@selector(buildWorkspace:)];

        [item setImage:[PCProjectNavigatorCell iconNamed:@"Build" size:32]];
    }

    else if ([itemIdentifier isEqualToString:PCToolbarStopIdentifier]) {
        [item setLabel:@"Stop"];
        [item setPaletteLabel:@"Stop"];
        [item setToolTip:@"Stop the active task or build"];
        [item setTarget:self];
        [item setAction:@selector(cancelAgent:)];
        if (PCW45StopColour==nil) {
            PCW45StopColour=[[PCProjectNavigatorCell iconNamed:@"Stop" size:32] retain];
            PCW45StopGrey=[[PCProjectNavigatorCell iconNamed:@"Stop-Disabled" size:32] retain];
        }
        [item setImage:PCW45StopColour];
    }
    else if ([itemIdentifier isEqualToString:PCToolbarAuthorityIdentifier]) {
        [_permissionModePopUp removeFromSuperview]; [_permissionModePopUp setHidden:NO];
        [_permissionModePopUp setFrame:NSMakeRect(0,0,105,26)];
        [item setLabel:@"Authority"]; [item setPaletteLabel:@"Authority"]; [item setView:_permissionModePopUp];
        [item setMinSize:NSMakeSize(105,26)]; [item setMaxSize:NSMakeSize(105,26)];
    }
    else if ([itemIdentifier isEqualToString:PCToolbarLayoutIdentifier]) {
        NSSegmentedControl *control=[[[NSSegmentedControl alloc] initWithFrame:NSMakeRect(0,0,200,25)] autorelease];
        [control setSegmentCount:2]; [control setLabel:@"Development" forSegment:0]; [control setLabel:@"Investigation" forSegment:1];   /* alphabetical (owner, 17 Dec) */
        [control setSegmentStyle:NSSegmentStyleTexturedRounded];
        {   /* each segment fits its label with room to spare, so the rounded ends are never clipped */
            NSDictionary *font=[NSDictionary dictionaryWithObject:[NSFont systemFontOfSize:[NSFont systemFontSizeForControlSize:NSRegularControlSize]] forKey:NSFontAttributeName];
            CGFloat w0=ceil([@"Investigation" sizeWithAttributes:font].width)+22.0, w1=ceil([@"Development" sizeWithAttributes:font].width)+22.0, w=MAX(w0,w1);
            [control setWidth:w forSegment:0]; [control setWidth:w forSegment:1];
            [control setFrame:NSMakeRect(0.0,0.0,2.0*w+8.0,25.0)];
        }
        [control setTarget:self]; [control setAction:@selector(layoutControlChanged:)];
        [control setSelectedSegment:([_layoutMode isEqual:@"development"] ? 0 : 1)];
        [_layoutControl release]; _layoutControl=[control retain];
        [item setLabel:@"Layout"]; [item setPaletteLabel:@"Layout"]; [item setView:control];
        [item setMinSize:[control frame].size]; [item setMaxSize:[control frame].size];
    }
    else if ([itemIdentifier isEqualToString:
                 PCToolbarXcodeStatusIdentifier]) {
        [item setLabel:@""];
        [item setPaletteLabel:@"Xcode Status"];
        [item setToolTip:@"Xcode is currently running"];

        NSView *statusView =
            [[[NSView alloc]
                initWithFrame:NSMakeRect(0, 0, 126, 30)] autorelease];

        NSImageView *imageView =
            [[[NSImageView alloc]
                initWithFrame:NSMakeRect(2, 6, 18, 18)] autorelease];

        NSImage *xcodeImage = nil;
        NSString *xcodePath =
            [[NSWorkspace sharedWorkspace]
                fullPathForApplication:@"Xcode"];

        if ([xcodePath length] > 0) {
            xcodeImage =
                [[[[NSWorkspace sharedWorkspace]
                    iconForFile:xcodePath] copy] autorelease];
        }

        if (xcodeImage == nil)   /* no Xcode on this Mac: the suite's build-tools mark, not a blank document */
            xcodeImage = [PCProjectNavigatorCell iconNamed:@"XcodeStatus" size:18];

        if (xcodeImage != nil) {
            [xcodeImage setSize:NSMakeSize(18.0, 18.0)];
            [imageView setImage:xcodeImage];
        }

        [statusView addSubview:imageView];

        NSTextField *statusLabel =
            [[[NSTextField alloc]
                initWithFrame:NSMakeRect(25, 6, 98, 18)] autorelease];

        [statusLabel setEditable:NO];
        [statusLabel setSelectable:NO];
        [statusLabel setBordered:NO];
        [statusLabel setDrawsBackground:NO];
        [statusLabel setFont:
            [NSFont systemFontOfSize:
                [NSFont smallSystemFontSize]]];
        [statusLabel setTextColor:[NSColor controlTextColor]];
        [statusLabel setStringValue:@"Xcode Running"];

        [statusView addSubview:statusLabel];

        [item setView:statusView];
        [item setMinSize:NSMakeSize(126, 30)];
        [item setMaxSize:NSMakeSize(126, 30)];

        [_xcodeStatusView release];
        _xcodeStatusView = [statusView retain];

        [_xcodeStatusImageView release];
        _xcodeStatusImageView = [imageView retain];

        [_xcodeStatusLabel release];
        _xcodeStatusLabel = [statusLabel retain];

        [_xcodeStatusView setHidden:YES];
    }

    return item;
}

- (void)constructInterface
{
    NSView *content = [[self window] contentView];
    NSRect bounds = [content bounds];

    _statusBar=[[NSView alloc] initWithFrame:NSMakeRect(0,0,bounds.size.width,22)];
    [_statusBar setAutoresizingMask:NSViewWidthSizable | NSViewMaxYMargin]; [content addSubview:_statusBar];
    _statusSpinner=[[NSProgressIndicator alloc] initWithFrame:NSMakeRect(4,3,16,16)]; [_statusSpinner setStyle:NSProgressIndicatorSpinningStyle]; [_statusSpinner setDisplayedWhenStopped:NO]; [_statusBar addSubview:_statusSpinner];
    _statusLeft=[[NSTextField alloc] initWithFrame:NSMakeRect(24,2,MAX(100.0,bounds.size.width*0.52-24),18)];
    [_statusLeft setEditable:NO]; [_statusLeft setSelectable:NO]; [_statusLeft setBordered:NO]; [_statusLeft setDrawsBackground:NO]; [_statusLeft setFont:[NSFont systemFontOfSize:11.0]]; [[_statusLeft cell] setLineBreakMode:NSLineBreakByTruncatingTail]; [_statusLeft setAutoresizingMask:NSViewWidthSizable]; [_statusBar addSubview:_statusLeft];
    _statusRight=[[NSTextField alloc] initWithFrame:NSMakeRect(bounds.size.width*0.52,2,bounds.size.width*0.48-8,18)];
    [_statusRight setEditable:NO]; [_statusRight setSelectable:NO]; [_statusRight setBordered:NO]; [_statusRight setDrawsBackground:NO]; [_statusRight setFont:[NSFont systemFontOfSize:11.0]]; [[_statusRight cell] setLineBreakMode:NSLineBreakByTruncatingTail]; [_statusRight setAlignment:NSRightTextAlignment]; [_statusRight setAutoresizingMask:NSViewMinXMargin]; [_statusBar addSubview:_statusRight];
    NSSplitView *rootSplit = [[[NSSplitView alloc]
        initWithFrame:NSMakeRect(0, 22, bounds.size.width, MAX(1.0,bounds.size.height-22))] autorelease];
    [rootSplit setVertical:YES];
    [rootSplit setDividerStyle:NSSplitViewDividerStyleThin];
    [rootSplit setAutoresizingMask:NSViewWidthSizable | NSViewHeightSizable];
    _rootSplitView = rootSplit;
    [rootSplit setDelegate:self];
    [content addSubview:rootSplit];

    [rootSplit addSubview:[self projectNavigatorScrollView]];

    NSSplitView *centerSplit = [[[NSSplitView alloc]
        initWithFrame:NSMakeRect(0, 0, 650, 700)] autorelease];
    _centerSplitView = centerSplit;
    _bottomPaneRestoreHeight = 145.0;
    _bottomPaneExpanded = NO;
    [centerSplit setVertical:NO];
    [centerSplit setDelegate:self];
    [centerSplit setDividerStyle:NSSplitViewDividerStyleThin];
    [rootSplit addSubview:centerSplit];

    [centerSplit addSubview:[self sourceEditorView]];

    _bottomTabView =
        [[NSTabView alloc]
            initWithFrame:NSMakeRect(0, 0, 650, 145)];

    [_bottomTabView setAutoresizingMask:
        NSViewWidthSizable | NSViewHeightSizable];
    [_bottomTabView setDelegate:self];
    [_bottomTabView setTabViewType:NSNoTabsNoBorder];

    _problemsPane =
        [[PCProblemsPane alloc]
            initWithFrame:NSMakeRect(0, 0, 650, 118)];

    [_problemsPane setDelegate:self];

    NSTabViewItem *problemsItem =
        [[[NSTabViewItem alloc]
            initWithIdentifier:@"problems"] autorelease];

    [problemsItem setLabel:@"Problems"];
    [problemsItem setView:_problemsPane];
    [_bottomTabView addTabViewItem:problemsItem];

    _buildHistoryPane = [[PCBuildHistoryPane alloc]
        initWithFrame:NSMakeRect(0, 0, 650, 118)];

    NSTabViewItem *buildItem = [[[NSTabViewItem alloc]
        initWithIdentifier:@"build"] autorelease];
    [buildItem setLabel:@"Build"];
    [buildItem setView:_buildHistoryPane];
    [_bottomTabView addTabViewItem:buildItem];

    _changesPane = [[PCChangesPane alloc]
        initWithFrame:NSMakeRect(0, 0, 650, 118)];
    [_changesPane setDelegate:self];
    NSTabViewItem *changesItem = [[[NSTabViewItem alloc]
        initWithIdentifier:@"changes"] autorelease];
    [changesItem setLabel:@"Changes"];
    [changesItem setView:_changesPane];
    [_bottomTabView addTabViewItem:changesItem];

    _tasksPane =
        [[PCTasksPane alloc]
            initWithFrame:NSMakeRect(0, 0, 650, 118)];
    [_tasksPane setHistorySelectionDelegate:(id <PCTasksPaneHistorySelectionDelegate>)self];
    [_tasksPane setInvestigationScope:![_layoutMode isEqual:@"development"]];   /* owner, 16 Dec: each view lists its own kind */

    NSTabViewItem *tasksItem =
        [[[NSTabViewItem alloc]
            initWithIdentifier:@"tasks"] autorelease];

    [tasksItem setLabel:@"Tasks"];
    [tasksItem setView:_tasksPane];
    [_bottomTabView addTabViewItem:tasksItem];

    _projectSearchPane =
        [[PCProjectSearchPane alloc]
            initWithFrame:NSMakeRect(0, 0, 650, 118)];

    [_projectSearchPane setDelegate:self];

    NSTabViewItem *searchItem =
        [[[NSTabViewItem alloc]
            initWithIdentifier:@"search"] autorelease];

    [searchItem setLabel:@"Search"];
    [searchItem setView:_projectSearchPane];
    [_bottomTabView addTabViewItem:searchItem];

    _commandsPane = [[PCCommandsPane alloc]
        initWithFrame:NSMakeRect(0, 0, 650, 118)];
    [_commandsPane setDelegate:self];
    NSTabViewItem *commandsItem = [[[NSTabViewItem alloc]
        initWithIdentifier:@"commands"] autorelease];
    [commandsItem setLabel:@"Commands"];
    [commandsItem setView:_commandsPane];
    [_bottomTabView addTabViewItem:commandsItem];

    _terminalPane = [[PCTerminalPane alloc]
        initWithFrame:NSMakeRect(0, 0, 650, 118)];
    NSTabViewItem *terminalItem = [[[NSTabViewItem alloc]
        initWithIdentifier:@"terminal"] autorelease];
    [terminalItem setLabel:@"Terminal"];
    [terminalItem setView:_terminalPane];
    [_bottomTabView addTabViewItem:terminalItem];
    _runtimePane =
        [[PCRuntimePane alloc]
            initWithFrame:NSMakeRect(0, 0, 650, 118)];

    [_runtimePane setDelegate:self];

    NSTabViewItem *runtimeItem =
        [[[NSTabViewItem alloc]
            initWithIdentifier:@"runtime"] autorelease];

    [runtimeItem setLabel:@"Runtime"];
    [runtimeItem setView:_runtimePane];
    [_bottomTabView addTabViewItem:runtimeItem];

    _debuggerPane = [[PCDebuggerPane alloc]
        initWithFrame:NSMakeRect(0, 0, 650, 118)];
    NSTabViewItem *debugItem = [[[NSTabViewItem alloc]
        initWithIdentifier:@"debug"] autorelease];
    [debugItem setLabel:@"Debug"];
    [debugItem setView:_debuggerPane];
    [_bottomTabView addTabViewItem:debugItem];

    /* 14 Dec (owner): the Investigation view's knowledge panes, appended so existing tab indexes are unchanged. */
    {
        NSArray *ids=[NSArray arrayWithObjects:@"inv.overview",@"inv.hypotheses",@"inv.findings",@"inv.evidence",@"inv.conclusion",nil];
        NSArray *labels=[NSArray arrayWithObjects:@"Overview",@"Hypotheses",@"Findings",@"Evidence",@"Conclusion",nil];
        NSUInteger i;
        _invOverviewPane=[[PCInvestigationOverviewPane alloc] initWithFrame:NSMakeRect(0,0,650,300)];
        _invHypothesesPane=[[PCInvestigationListPane alloc] initWithFrame:NSMakeRect(0,0,650,300) kind:@"hypotheses"];
        _invFindingsPane=[[PCInvestigationListPane alloc] initWithFrame:NSMakeRect(0,0,650,300) kind:@"findings"];
        _invEvidencePane=[[PCInvestigationListPane alloc] initWithFrame:NSMakeRect(0,0,650,300) kind:@"evidence"];
        _invConclusionPane=[[PCInvestigationConclusionPane alloc] initWithFrame:NSMakeRect(0,0,650,300)];   /* 16 Dec (owner) */
        for (i=0; i<[ids count]; i++) {
            id pane=(i==0U ? _invOverviewPane : (i==1U ? _invHypothesesPane : (i==2U ? _invFindingsPane : (i==3U ? _invEvidencePane : _invConclusionPane))));
            NSTabViewItem *item=[[[NSTabViewItem alloc] initWithIdentifier:[ids objectAtIndex:i]] autorelease];
            [pane setDelegate:self];
            [item setLabel:[labels objectAtIndex:i]]; [item setView:pane];
            [_bottomTabView addTabViewItem:item];
        }
    }

    [_bottomTabView selectTabViewItem:problemsItem];
    [centerSplit addSubview:_bottomTabView];

    NSView *agentPanel = [[[NSView alloc]
        initWithFrame:NSMakeRect(0, 0, 340, 700)] autorelease];
    _agentPanel = agentPanel;

    NSScrollView *agentScroll = PCScrollViewWithTextView(
        &_agentTextView,
        @"Open a workspace to begin.");
    _agentScroll = agentScroll;
    [[agentScroll documentView] setEditable:NO];
    [_agentTextView setRichText:YES];
    [_agentTextView setSelectable:YES];
    [_agentTextView setDelegate:self];
    [_agentTextView setFont:[NSFont systemFontOfSize:13.0]];

    [agentScroll setFrame:NSMakeRect(0, 96, 340, 604)];
    [agentScroll setAutoresizingMask:NSViewWidthSizable | NSViewHeightSizable];
    [agentPanel addSubview:agentScroll];
    _newMessageButton=[[NSButton alloc] initWithFrame:NSMakeRect(205,100,125,22)];
    [_newMessageButton setTitle:@"New message ↓"]; [_newMessageButton setBezelStyle:NSRoundedBezelStyle];
    [[_newMessageButton cell] setControlSize:NSSmallControlSize]; [_newMessageButton setFont:[NSFont systemFontOfSize:[NSFont smallSystemFontSize]]]; [_newMessageButton sizeToFit];
    [_newMessageButton setTarget:self]; [_newMessageButton setAction:@selector(showNewestAgentMessage:)];
    [_newMessageButton setAutoresizingMask:NSViewMinXMargin | NSViewMaxYMargin];
    [_newMessageButton setHidden:YES]; [agentPanel addSubview:_newMessageButton];
    [[agentScroll contentView] setPostsBoundsChangedNotifications:YES];
    [[NSNotificationCenter defaultCenter] addObserver:self selector:@selector(agentTranscriptScrolled:) name:NSViewBoundsDidChangeNotification object:[agentScroll contentView]];

    _actionBanner=[[PCActionBannerBox alloc] initWithFrame:NSMakeRect(0,NSHeight([agentPanel bounds])-30,NSWidth([agentPanel bounds]),30)];
    [_actionBanner setBoxType:NSBoxCustom]; [_actionBanner setBorderType:NSNoBorder]; [_actionBanner setContentViewMargins:NSZeroSize];
    [_actionBanner setAutoresizingMask:NSViewWidthSizable | NSViewMinYMargin];
    _actionBannerText=[[NSTextField alloc] initWithFrame:NSMakeRect(10,7,200,16)];
    [_actionBannerText setEditable:NO]; [_actionBannerText setSelectable:NO]; [_actionBannerText setBordered:NO]; [_actionBannerText setDrawsBackground:NO];
    [_actionBannerText setFont:[NSFont systemFontOfSize:11.0]]; [[_actionBannerText cell] setLineBreakMode:NSLineBreakByTruncatingTail];
    [_actionBannerText setAutoresizingMask:NSViewWidthSizable];
    [[_actionBanner contentView] addSubview:_actionBannerText];
    _actionOpenButton=PCActionBarButton(@"Show Folder",self,@selector(openActionFolder:)); [[_actionBanner contentView] addSubview:_actionOpenButton];
    _actionResumeButton=PCActionBarButton(@"Resume",self,@selector(runAgentPrompt:)); [[_actionBanner contentView] addSubview:_actionResumeButton];
    /* Record Result… shows whenever a user test is waiting, whatever else is waiting (8ef448a's Return Result…, Sol r3) */
    _actionReturnButton=PCActionBarButton([NSString stringWithFormat:@"Record Result%C",(unichar)0x2026],self,@selector(returnUserTest:)); [[_actionBanner contentView] addSubview:_actionReturnButton];
    _actionStopButton=PCActionBarButton(@"Stop",self,@selector(cancelAgent:)); [[_actionBanner contentView] addSubview:_actionStopButton];
    [_actionBanner setHidden:YES]; [agentPanel addSubview:_actionBanner];

    _agentRunButton = [[NSButton alloc]
        initWithFrame:NSMakeRect(8, 63, 52, 28)];
    [_agentRunButton setAutoresizingMask:NSViewMinXMargin | NSViewMaxYMargin];
    [_agentRunButton setTitle:@"Send"];
    [_agentRunButton setBezelStyle:NSRoundedBezelStyle];
    [_agentRunButton setTarget:self];
    [_agentRunButton setAction:@selector(runAgentPrompt:)];
    [_agentRunButton setEnabled:NO];
    [agentPanel addSubview:_agentRunButton];


    _agentCancelButton = [[NSButton alloc]
        initWithFrame:NSMakeRect(144, 63, 44, 28)];
    [_agentCancelButton setAutoresizingMask:NSViewMaxXMargin | NSViewMaxYMargin];
    [_agentCancelButton setTitle:@"Stop"];
    [[_agentCancelButton cell] setControlSize:NSMiniControlSize];
    [_agentCancelButton setBezelStyle:NSRoundedBezelStyle];
    [_agentCancelButton setTarget:self];
    [_agentCancelButton setAction:@selector(cancelAgent:)];
    [_agentCancelButton setEnabled:NO];
    [_agentCancelButton setHidden:YES]; [agentPanel addSubview:_agentCancelButton];


    NSTextField *permissionLabel =
        [[[NSTextField alloc]
            initWithFrame:NSMakeRect(245, 45, 82, 16)] autorelease];

    [permissionLabel setEditable:NO];
    [permissionLabel setSelectable:NO];
    [permissionLabel setBordered:NO];
    [permissionLabel setDrawsBackground:NO];
    [permissionLabel setAlignment:NSRightTextAlignment];
    [permissionLabel setFont:
        [NSFont systemFontOfSize:[NSFont smallSystemFontSize]]];
    [permissionLabel setStringValue:@"Authority:"];
    [permissionLabel setAutoresizingMask:NSViewMinXMargin | NSViewMaxYMargin];
    [permissionLabel setHidden:YES]; [agentPanel addSubview:permissionLabel];

    _permissionModePopUp =
        [[NSPopUpButton alloc]
            initWithFrame:NSMakeRect(270, 65, 62, 24)
                pullsDown:NO];

    [_permissionModePopUp addItemWithTitle:@"Low"];
    [_permissionModePopUp addItemWithTitle:@"Medium"];
    [_permissionModePopUp addItemWithTitle:@"High"];
    [_permissionModePopUp setTarget:self];
    [_permissionModePopUp
        setAction:@selector(permissionModeChanged:)];
    [_permissionModePopUp setToolTip:
        @"Low (investigative): Pantheon examines, analyses and reports; it recommends "
         "changes but does not make them. Raise the setting to implement. "
         "Medium (partly supervised): Pantheon investigates and develops in the workspace "
         "on its own, and asks you before any command changes files outside it. "
         "High (autonomous): Pantheon gets on with the task, including commands that change "
         "the folders it names, and runs this Mac's own acquisitions. At every level commands "
         "are contained: no network, no sudo, no system or personal folders, and the same "
         "history and rollback safeguards."];
    [_permissionModePopUp setAutoresizingMask:
        NSViewMinXMargin | NSViewMaxYMargin];

    [_permissionModePopUp setHidden:YES]; [agentPanel addSubview:_permissionModePopUp];
    [self configurePermissionModeControl];

    NSScrollView *agentPromptScroll = [[[NSScrollView alloc]
        initWithFrame:NSMakeRect(8, 24, 250, 40)] autorelease];
    _agentPromptScroll=agentPromptScroll;
    [agentPromptScroll setHasVerticalScroller:YES];
    [agentPromptScroll setHasHorizontalScroller:NO];
    [agentPromptScroll setAutohidesScrollers:YES];
    [agentPromptScroll setBorderType:NSBezelBorder];
    [agentPromptScroll setAutoresizingMask:NSViewWidthSizable | NSViewMaxYMargin];

    _agentPromptField = [[NSTextView alloc]
        initWithFrame:NSMakeRect(0, 0, 324, 50)];
    [_agentPromptField setMinSize:NSMakeSize(0.0, 50.0)];
    [_agentPromptField setMaxSize:NSMakeSize(100000.0, 10000000.0)];
    [_agentPromptField setVerticallyResizable:YES];
    [_agentPromptField setHorizontallyResizable:NO];
    [[_agentPromptField textContainer]
        setContainerSize:NSMakeSize(324.0, 10000000.0)];
    [[_agentPromptField textContainer]
        setWidthTracksTextView:YES];
    [_agentPromptField setAutoresizingMask:NSViewWidthSizable];
    [_agentPromptField setFont:[NSFont systemFontOfSize:13.0]];
    [_agentPromptField setRichText:NO];
    [_agentPromptField setAllowsUndo:YES];
    [_agentPromptField setUsesFindPanel:YES];
    [_agentPromptField setEditable:YES];
    [_agentPromptField setSelectable:YES];
    [_agentPromptField setDelegate:self];
    [_agentPromptField setToolTip:
        @"Return sends. Option-Return adds a line."];
    [agentPromptScroll setDocumentView:_agentPromptField];
    [agentPanel addSubview:agentPromptScroll];
    _agentRequirementsButton=[[NSButton alloc] initWithFrame:NSMakeRect(246, 16, 86, 28)];
    [_agentRequirementsButton setTitle:@"Requirements…"];
    [_agentRequirementsButton setBezelStyle:NSRoundedBezelStyle];
    [_agentRequirementsButton setAutoresizingMask:NSViewMinXMargin | NSViewMaxYMargin];
    [_agentRequirementsButton setTarget:self]; [_agentRequirementsButton setAction:@selector(editAgentRequirements:)];
    [_agentRequirementsButton setToolTip:@"Optionally list your explicit requirements for the next investigation."];
    [_agentRequirementsButton setHidden:YES]; [agentPanel addSubview:_agentRequirementsButton];
    _agentPromptHint=[[NSTextField alloc] initWithFrame:NSMakeRect(8,2,NSWidth([agentPanel bounds])-16,18)];
    [_agentPromptHint setEditable:NO]; [_agentPromptHint setSelectable:NO]; [_agentPromptHint setBordered:NO]; [_agentPromptHint setDrawsBackground:YES];
    [_agentPromptHint setDrawsBackground:NO];
    [[_agentPromptHint cell] setLineBreakMode:NSLineBreakByTruncatingTail];
    [_agentPromptHint setFont:[NSFont systemFontOfSize:11.0]]; [_agentPromptHint setTextColor:[NSColor colorWithCalibratedWhite:85.0/255.0 alpha:1.0]];
    [_agentPromptHint setStringValue:PCW37ComposerHint];
    [_agentPromptHint setAutoresizingMask:NSViewWidthSizable | NSViewMaxYMargin]; [agentPanel addSubview:_agentPromptHint];
    [self resizeComposer];

    [rootSplit addSubview:agentPanel];

    [rootSplit adjustSubviews];
    [centerSplit adjustSubviews];

    CGFloat rootWidth = NSWidth([rootSplit bounds]);

    if (rootWidth > 760.0) {
        [rootSplit setPosition:230.0
              ofDividerAtIndex:0];

        [rootSplit setPosition:(rootWidth - 340.0)
              ofDividerAtIndex:1];
    }

    CGFloat centerHeight = NSHeight([centerSplit bounds]);

    if (centerHeight > 360.0) {
        [centerSplit setPosition:(centerHeight - 145.0)
                 ofDividerAtIndex:0];
    }

    [self updateBottomPaneExpansionControls];
    [self updateProjectNavigatorDocumentSize];
    PCRefreshScrollIndicatorsInView(content);
}

- (NSScrollView *)projectNavigatorScrollView
{
    NSScrollView *scroll =
        [[[NSScrollView alloc]
            initWithFrame:NSMakeRect(0, 0, 230, 100)] autorelease];

    [scroll setHasVerticalScroller:YES];
    [scroll setHasHorizontalScroller:NO];
    [scroll setAutohidesScrollers:YES];
    [scroll setBorderType:NSBezelBorder];

    if (_navigatorGroups==nil) {
        NSArray *build=[NSArray arrayWithObjects:[NSDictionary dictionaryWithObjectsAndKeys:@"Build Results",@"title",@"build",@"id",@"BuildResults",@"icon",nil],[NSDictionary dictionaryWithObjectsAndKeys:@"Problems",@"title",@"problems",@"id",@"Problems",@"icon",nil],[NSDictionary dictionaryWithObjectsAndKeys:@"Changes",@"title",@"changes",@"id",@"Changes",@"icon",nil],nil];
        NSArray *history=[NSArray arrayWithObject:[NSDictionary dictionaryWithObjectsAndKeys:@"Tasks",@"title",@"tasks",@"id",@"Tasks",@"icon",nil]];
        NSArray *tools=[NSArray arrayWithObjects:[NSDictionary dictionaryWithObjectsAndKeys:@"Terminal",@"title",@"terminal",@"id",@"Terminal",@"icon",[NSNumber numberWithBool:YES],@"tool",nil],[NSDictionary dictionaryWithObjectsAndKeys:@"Commands",@"title",@"commands",@"id",@"Commands",@"icon",[NSNumber numberWithBool:YES],@"tool",nil],[NSDictionary dictionaryWithObjectsAndKeys:@"Runtime",@"title",@"runtime",@"id",@"Runtime",@"icon",[NSNumber numberWithBool:YES],@"tool",nil],[NSDictionary dictionaryWithObjectsAndKeys:@"Debug",@"title",@"debug",@"id",@"Debug",@"icon",[NSNumber numberWithBool:YES],@"tool",nil],[NSDictionary dictionaryWithObjectsAndKeys:@"Search",@"title",@"search",@"id",@"Search",@"icon",[NSNumber numberWithBool:YES],@"tool",nil],nil];
        _navigatorGroups=[[NSArray alloc] initWithObjects:
            [NSDictionary dictionaryWithObjectsAndKeys:@"WORKSPACE",@"title",[NSNumber numberWithBool:YES],@"group",[NSNumber numberWithBool:YES],@"workspace",nil],
            /* 13 Dec (owner): Info and the TASK group's Conversation row are gone: in Development neither did anything visible,
             * and the task's record is under HISTORY > Tasks. */
            [NSDictionary dictionaryWithObjectsAndKeys:@"BUILD & CHANGES",@"title",[NSNumber numberWithBool:YES],@"group",build,@"children",nil],
            [NSDictionary dictionaryWithObjectsAndKeys:@"HISTORY",@"title",[NSNumber numberWithBool:YES],@"group",history,@"children",nil],
            [NSDictionary dictionaryWithObjectsAndKeys:@"TOOLS",@"title",[NSNumber numberWithBool:YES],@"group",tools,@"children",nil],nil];
    }
    if (_investigationNavigatorGroups==nil) {
        NSArray *knowledge=[NSArray arrayWithObjects:
            [NSDictionary dictionaryWithObjectsAndKeys:@"Overview",@"title",@"inv.overview",@"id",@"Overview",@"icon",nil],
            [NSDictionary dictionaryWithObjectsAndKeys:@"Hypotheses",@"title",@"inv.hypotheses",@"id",@"Hypotheses",@"icon",nil],
            [NSDictionary dictionaryWithObjectsAndKeys:@"Findings",@"title",@"inv.findings",@"id",@"Findings",@"icon",nil],
            [NSDictionary dictionaryWithObjectsAndKeys:@"Evidence",@"title",@"inv.evidence",@"id",@"Evidence",@"icon",nil],
            [NSDictionary dictionaryWithObjectsAndKeys:@"Conclusion",@"title",@"inv.conclusion",@"id",@"Conclusion",@"icon",nil],nil];   /* 16 Dec (owner) */
        /* 14 Dec (owner, MacBook): Investigation shows no source tree and no Tools: only what the investigation knows and
         * its history. */
        _investigationNavigatorGroups=[[NSArray alloc] initWithObjects:
            [NSDictionary dictionaryWithObjectsAndKeys:@"INVESTIGATION",@"title",[NSNumber numberWithBool:YES],@"group",knowledge,@"children",nil],
            /* owner, 16 Dec: the same history pane, named for what it lists here */
            [NSDictionary dictionaryWithObjectsAndKeys:@"HISTORY",@"title",[NSNumber numberWithBool:YES],@"group",
                [NSArray arrayWithObject:[NSDictionary dictionaryWithObjectsAndKeys:@"Investigations",@"title",@"tasks",@"id",@"Tasks",@"icon",nil]],@"children",nil],nil];
    }

    _projectOutlineView =
        [[PCProjectOutlineView alloc]
            initWithFrame:NSMakeRect(0, 0, 230, 1)];

    NSTableColumn *column =
        [[[NSTableColumn alloc]
            initWithIdentifier:@"project"] autorelease];

    [column setWidth:230.0];

    PCProjectNavigatorCell *navigatorCell =
        [[[PCProjectNavigatorCell alloc] init] autorelease];

    [column setDataCell:navigatorCell];

    [_projectOutlineView addTableColumn:column];
    [_projectOutlineView setOutlineTableColumn:column];
    [_projectOutlineView setHeaderView:nil];
    [_projectOutlineView setIndentationPerLevel:14.0];
    [_projectOutlineView setRowHeight:20.0];
    [_projectOutlineView setUsesAlternatingRowBackgroundColors:NO];
    [_projectOutlineView setSelectionHighlightStyle:NSTableViewSelectionHighlightStyleSourceList];
    [_projectOutlineView setAutoresizingMask:NSViewWidthSizable];
    [_projectOutlineView setDataSource:self];
    [_projectOutlineView setDelegate:self];
    [_projectOutlineView setAllowsMultipleSelection:NO];

    NSMenu *projectContextMenu =
        [[[NSMenu alloc] initWithTitle:@"Project Item"] autorelease];

    NSMenuItem *openInXcodeItem =
        [[[NSMenuItem alloc]
            initWithTitle:@"Open Selected Item in Xcode"
                   action:@selector(openSelectedItemInXcode:)
            keyEquivalent:@""] autorelease];

    [openInXcodeItem setTarget:self];
    [projectContextMenu addItem:openInXcodeItem];

    NSMenuItem *revealInFinderItem =
        [[[NSMenuItem alloc]
            initWithTitle:@"Reveal Selected Item in Finder"
                   action:@selector(revealSelectedItemInFinder:)
            keyEquivalent:@""] autorelease];

    [revealInFinderItem setTarget:self];
    [projectContextMenu addItem:revealInFinderItem];

    [_projectOutlineView setMenu:projectContextMenu];

    [scroll setDocumentView:_projectOutlineView];
    for (NSDictionary *group in [self currentNavigatorGroups]) [_projectOutlineView expandItem:group];
    return scroll;
}

- (NSView *)sourceEditorView
{
    NSView *panel =
        [[[NSView alloc]
            initWithFrame:NSMakeRect(0, 0, 650, 430)] autorelease];

    _editorPathLabel =
        [[NSTextField alloc]
            initWithFrame:NSMakeRect(8, 407, 520, 18)];

    [_editorPathLabel setEditable:NO];
    [_editorPathLabel setSelectable:YES];
    [_editorPathLabel setBordered:NO];
    [_editorPathLabel setDrawsBackground:NO];
    [_editorPathLabel setFont:[NSFont systemFontOfSize:11.0]];
    [_editorPathLabel setAutoresizingMask:
        NSViewWidthSizable | NSViewMinYMargin];
    [_editorPathLabel setStringValue:@"No source file selected"];
    [panel addSubview:_editorPathLabel];

    _editorLoadEntireFileButton =
        [[NSButton alloc]
            initWithFrame:NSMakeRect(430, 401, 124, 28)];

    [_editorLoadEntireFileButton setTitle:@"Load Entire File"];
    [_editorLoadEntireFileButton setBezelStyle:NSRoundedBezelStyle];
    [_editorLoadEntireFileButton setTarget:self];
    [_editorLoadEntireFileButton
        setAction:@selector(loadEntireEditorFile:)];
    [_editorLoadEntireFileButton setHidden:YES];
    [_editorLoadEntireFileButton setAutoresizingMask:
        NSViewMinXMargin | NSViewMinYMargin];
    [panel addSubview:_editorLoadEntireFileButton];

    _editorStatusLabel =
        [[NSTextField alloc]
            initWithFrame:NSMakeRect(8, 2, 360, 18)];

    [_editorStatusLabel setEditable:NO];
    [_editorStatusLabel setSelectable:NO];
    [_editorStatusLabel setBordered:NO];
    [_editorStatusLabel setDrawsBackground:NO];
    [_editorStatusLabel setFont:
        [NSFont systemFontOfSize:
            [NSFont smallSystemFontSize]]];
    [_editorStatusLabel setStringValue:
        @"Ln —, Col —  •  Spaces: 4"];
    [_editorStatusLabel setAutoresizingMask:
        NSViewWidthSizable | NSViewMaxYMargin];
    [panel addSubview:_editorStatusLabel];

    _editorGoToLineLabel = [[NSTextField alloc] initWithFrame:NSMakeRect(491, 2, 48, 18)];
    NSTextField *goToLabel = _editorGoToLineLabel;

    [goToLabel setEditable:NO];
    [goToLabel setSelectable:NO];
    [goToLabel setBordered:NO];
    [goToLabel setDrawsBackground:NO];
    [goToLabel setAlignment:NSRightTextAlignment];
    [goToLabel setFont:
        [NSFont systemFontOfSize:
            [NSFont smallSystemFontSize]]];
    [goToLabel setStringValue:@"Line:"];
    [goToLabel setAutoresizingMask:
        NSViewMinXMargin | NSViewMaxYMargin];
    [panel addSubview:goToLabel];

    _editorGoToLineField =
        [[NSTextField alloc]
            initWithFrame:NSMakeRect(545, 0, 97, 22)];

    [_editorGoToLineField setTarget:self];
    [_editorGoToLineField setAction:@selector(goToEditorLine:)];
    [_editorGoToLineField setEnabled:NO];
    [_editorGoToLineField setAutoresizingMask:
        NSViewMinXMargin | NSViewMaxYMargin];
    [panel addSubview:_editorGoToLineField];

    NSScrollView *editorScroll =
        [[[NSScrollView alloc]
            initWithFrame:NSMakeRect(0, 22, 650, 375)] autorelease];

    [editorScroll setHasVerticalScroller:YES];
    [editorScroll setHasHorizontalScroller:YES];
    [editorScroll setAutohidesScrollers:YES];
    [editorScroll setBorderType:NSBezelBorder];
    [editorScroll setAutoresizingMask:
        NSViewWidthSizable | NSViewHeightSizable];

    PCSourceTextView *sourceTextView =
        [[[PCSourceTextView alloc]
            initWithFrame:NSMakeRect(0, 0, 650, 375)] autorelease];

    NSSize editorContentSize =
        [editorScroll contentSize];

    [sourceTextView setFrameSize:
        NSMakeSize(MAX((CGFloat)1.0, editorContentSize.width),
                   MAX((CGFloat)1.0, editorContentSize.height))];

    [sourceTextView setMinSize:
        NSMakeSize(MAX((CGFloat)1.0, editorContentSize.width),
                   MAX((CGFloat)1.0, editorContentSize.height))];

    [sourceTextView setAutoresizingMask:NSViewHeightSizable];

    [sourceTextView setString:@""];

    [sourceTextView setEditable:NO];
    [sourceTextView setDelegate:self];

    [editorScroll setDocumentView:sourceTextView];

    _editorTextView = [sourceTextView retain];

    _editorLineNumberRuler =
        [[PCLineNumberRulerView alloc]
            initWithScrollView:editorScroll
                      textView:_editorTextView];

    [_editorLineNumberRuler setMarkerDelegate:self];

    [editorScroll
        setVerticalRulerView:_editorLineNumberRuler];

    [editorScroll setHasVerticalRuler:YES];
    [editorScroll setRulersVisible:YES];

    _syntaxHighlighter =
        [[PCSyntaxHighlighter alloc]
            initWithTextView:_editorTextView];

    _selectionHighlighter =
        [[PCSelectionHighlighter alloc]
            initWithTextView:_editorTextView];

    [panel addSubview:editorScroll];

    _editorEmptyLabel = [[NSTextField alloc] initWithFrame:NSMakeRect(125, 195, 400, 24)];
    [_editorEmptyLabel setEditable:NO]; [_editorEmptyLabel setSelectable:NO]; [_editorEmptyLabel setBordered:NO];
    [_editorEmptyLabel setDrawsBackground:NO]; [_editorEmptyLabel setAlignment:NSCenterTextAlignment];
    [_editorEmptyLabel setFont:[NSFont systemFontOfSize:13.0]];
    [_editorEmptyLabel setStringValue:@"Select a source file in the Project navigator."];
    [_editorEmptyLabel setAutoresizingMask:NSViewMinXMargin | NSViewMaxXMargin | NSViewMinYMargin | NSViewMaxYMargin];
    [panel addSubview:_editorEmptyLabel];
    [self setEditorHasVisibleContent:NO];

    return panel;
}

- (void)setEditorHasVisibleContent:(BOOL)visible
{
    [[_editorTextView enclosingScrollView] setHidden:!visible];
    [_editorEmptyLabel setHidden:visible];
    [_editorStatusLabel setHidden:!visible];
    [_editorGoToLineLabel setHidden:!visible];
    [_editorGoToLineField setHidden:!visible];
    if (_rootSplitView != nil && _agentPanel != nil && [_layoutMode isEqual:@"investigation"]) [self applyCurrentLayout];
}


- (BOOL)verifyBinaryLabReferencesForHistoryChoice:(NSDictionary *)historyChoice
                                          workspaceRoot:(NSString *)workspaceRoot
{
    NSArray *identifiers = [historyChoice objectForKey:@"binaryLabInvestigationIdentifiers"];
    if (![identifiers isKindOfClass:[NSArray class]])
        identifiers = [NSArray array];
    NSArray *taskIdentifiers = [historyChoice objectForKey:@"taskIdentifiers"];
    if (![taskIdentifiers isKindOfClass:[NSArray class]])
        taskIdentifiers = [NSArray array];

    NSError *choicesError = nil;
    NSArray *allChoices = [PCBinaryLabManager retainedInvestigationChoicesForWorkspaceRoot:workspaceRoot
                                                                                      error:&choicesError];
    if (choicesError != nil) {
        NSRunAlertPanel(@"Binary Lab Investigation History Unavailable",
            [choicesError localizedDescription],@"OK",nil,nil);
        return NO;
    }

    NSMutableSet *explicitIdentifiers = [NSMutableSet setWithArray:identifiers];
    NSMutableSet *taskIdentifierSet = [NSMutableSet setWithArray:taskIdentifiers];
    NSMutableSet *resolvedInvestigationIdentifiers = [NSMutableSet set];
    NSMutableSet *foundExplicitIdentifiers = [NSMutableSet set];
    NSMutableArray *binaryLabInvestigationChoices = [NSMutableArray array];
    NSEnumerator *choiceEnumerator = [allChoices objectEnumerator];
    NSDictionary *choice = nil;
    while ((choice = [choiceEnumerator nextObject]) != nil) {
        NSString *identifier = [choice objectForKey:@"investigationIdentifier"];
        NSString *createdByTaskIdentifier = [choice objectForKey:@"createdByTaskIdentifier"];
        BOOL explicitlyReferenced =
            ([identifier isKindOfClass:[NSString class]] &&
             [explicitIdentifiers containsObject:identifier]);
        BOOL createdByTaskMatch =
            ([createdByTaskIdentifier isKindOfClass:[NSString class]] &&
             [createdByTaskIdentifier length] > 0U &&
             [taskIdentifierSet containsObject:createdByTaskIdentifier]);

        if (explicitlyReferenced)
            [foundExplicitIdentifiers addObject:identifier];

        if (![identifier isKindOfClass:[NSString class]] ||
            [identifier length] == 0U ||
            (!explicitlyReferenced && !createdByTaskMatch) ||
            [resolvedInvestigationIdentifiers containsObject:identifier]) {
            continue;
        }

        [resolvedInvestigationIdentifiers addObject:identifier];
        [binaryLabInvestigationChoices addObject:choice];
    }

    if ([foundExplicitIdentifiers count] != [explicitIdentifiers count]) {
        NSRunAlertPanel(@"Referenced Binary Lab Investigation Unavailable",
            @"The selected workspace history refers to Binary Lab investigation data that is missing, malformed, or belongs to another workspace. Pantheon Code will not silently substitute the latest investigation.",
            @"OK",nil,nil);
        return NO;
    }

    /* PC-15 / UI-11 (D-12): Investigations/latest.plist and the retained-investigation list are PRESENTATION ONLY. The former
     * "Choose Binary Lab Investigation" alert and every select/clear write of that pointer are removed: history adoption (which
     * moves lineages, PC-13) and Contract 04 preflight are the only road to a lineage or an investigation identity. What remains
     * here is the read-only consistency check above. */
    return YES;
}

- (NSDictionary *)tasksPaneCurrentPresentation:(PCTasksPane *)pane
{
    NSDictionary *snapshot; NSMutableDictionary *result;
    (void)pane; snapshot=[_conductorPresenter taskPresentationSnapshot];
    if (![snapshot isKindOfClass:[NSDictionary class]]) return snapshot;
    result=[NSMutableDictionary dictionaryWithDictionary:snapshot];
    if (_conductorPresenter!=nil) [result setObject:_conductorPresenter forKey:@"_export_owner"];
    return result;
}

- (BOOL)tasksPaneCanSelectTask:(PCTasksPane *)pane
{
    (void)pane;
    return (_workspace != nil && _conductorPresenter != nil && ![self agentOperationActive] &&
        ![_runtimeManager isRunning] && ![_debuggerManager isSessionActive]);
}

/* 17 Dec (owner): "restore the ability to start a new investigation within an existing workspace without forcing the current
 * investigation to reach a conclusion".  The current one is left exactly as it is on disk and stays under Investigations, where
 * Select Investigation returns to it; only one runs at a time (the presenter's own admission).  Nothing goes to the model here:
 * the new investigation starts with the next Send. */
- (IBAction)newInvestigation:(id)sender
{
    NSString *error=nil, *previous=[[[[_agentPresentationState objectForKey:@"_l16_snapshot"] objectForKey:@"task_identifier"] copy] autorelease];   /* kept: the state is cleared below (Sol) */
    (void)sender;
    if (_workspace==nil || _conductorPresenter==nil || [self agentOperationActive] || ![_layoutMode isEqual:@"investigation"] ||
        ![_conductorPresenter respondsToSelector:@selector(leaveRetainedTaskForNewTask:)]) { NSBeep(); return; }
    [self w33RememberVisibleTask];
    if (![_conductorPresenter leaveRetainedTaskForNewTask:&error]) { NSBeep(); [self appendAgentStatus:(error ?: @"A new investigation cannot be started right now.")]; return; }
    [self w15ClearActionBarState];
    [_agentPresentationState removeAllObjects]; [_agentPresentationState setObject:[NSNumber numberWithUnsignedInt:0U] forKey:@"activity_count"]; [_agentRecentActivities removeAllObjects]; [_agentPresentationPurpose release]; _agentPresentationPurpose=nil;
    [self renderAgentPresentation];
    [self appendAgentStatus:([previous isKindOfClass:[NSString class]] && [previous length]>0U
        ? [NSString stringWithFormat:@"New investigation: describe the problem and Send. Investigation %@ is kept as it was; to return to it, choose it under Investigations and click Select Investigation.",previous]
        : @"New investigation: describe the problem and Send.")];
    [self w33InsertReturnMarker];
    [self refreshActionBanner];
    [self investigationViewStateChanged:YES];
    [_tasksPane reloadTasks];
    [self publishRemoteObserverSnapshot];
    [[NSApp mainMenu] update];
}

- (void)tasksPane:(PCTasksPane *)pane didRequestInvestigationIdentifier:(NSString *)identifier
{
    (void)pane;
    if (_workspace==nil || _conductorPresenter==nil || [self agentOperationActive] || (_runtimeManager!=nil && [_runtimeManager isRunning]) || (_debuggerManager!=nil && [_debuggerManager isSessionActive])) { NSBeep(); [self appendAgentStatus:@"Stop active work before choosing an investigation."]; return; }
    [self w33RememberVisibleTask];
    [self beginAgentAdmissionHold];
    NSString *error=nil;
    if (![_conductorPresenter selectRecoverableLineageIdentifier:identifier error:&error]) { NSBeep(); [self appendAgentStatus:(error ?: @"The selected investigation is unavailable.")]; return; }
    NSDictionary *projection=[_conductorPresenter canonicalProjection];
    [self applyAgentTaskStateUpdate:[NSDictionary dictionaryWithObjectsAndKeys:([projection objectForKey:@"state_code"] ?: [NSNumber numberWithInt:0]),@"state",([projection objectForKey:@"state_name"] ?: @"UNKNOWN"),@"state_name",identifier,@"task_identifier",[_conductorPresenter taskPresentationSnapshot],@"_l16_snapshot",nil]];
    if ([_layoutMode isEqual:@"investigation"]) {   /* 21 Dec (owner): the conversation shows the selected investigation's history */
        [[_agentTextView textStorage] setAttributedString:[self agentWelcomeString]];
        [self w61ReplayInvestigation:identifier];
    }
    if ([[projection objectForKey:@"user_check"] isKindOfClass:[NSDictionary class]]) [self appendAgentAnswer:[projection objectForKey:@"answer"]];
    if ([[projection objectForKey:@"state_name"] isEqual:@"ENDED"] && [[projection objectForKey:@"reason_name"] isEqual:@"USER"])
        [self appendAgentStatus:[NSString stringWithFormat:@"Selected investigation %@. Ended by you; send a new nonempty message to re-enter.",identifier]];
    else if ([[projection objectForKey:@"state_name"] isEqual:@"ENDED"] && [[projection objectForKey:@"reason_name"] isEqual:@"CONCLUDED"])
        [self appendAgentStatus:[NSString stringWithFormat:@"Selected investigation %@. It has concluded and stays ended. Ask a question about it and Pantheon answers from its records, without investigating further. To investigate further, choose Task > New Investigation.",identifier]];
    else [self appendAgentStatus:[NSString stringWithFormat:@"Selected investigation %@. Send a message to continue.",identifier]];
    [self w33InsertReturnMarker];
    [pane reloadTasks];
    [[NSApp mainMenu] update];
}

- (void)tasksPane:(PCTasksPane *)pane
    didRequestHistoryIdentifier:(NSString *)historyIdentifier
{
    if (_workspace == nil || [historyIdentifier length] == 0) {
        NSBeep();
        return;
    }

    if ([self agentOperationActive]) {
        NSRunAlertPanel(
            @"Agent Is Working",
            @"Stop or allow the current Agent operation to finish before switching workspace history.",
            @"OK",
            nil,
            nil);
        return;
    }

    if (_runtimeManager != nil && [_runtimeManager hasUnsettledRuntimeOperation]) {
        NSRunAlertPanel(
            @"Runtime Is Active",
            @"Stop the active Runtime session before switching workspace history.",
            @"OK",
            nil,
            nil);
        return;
    }

    if (_debuggerManager != nil && [_debuggerManager hasUnsettledOperation]) {
        NSRunAlertPanel(
            @"Debugger Is Active",
            @"Terminate the active debugger session before switching workspace history.",
            @"OK",
            nil,
            nil);
        return;
    }

    if (![self saveCurrentEditor])
        return;

    NSString *workspaceRoot = [[_workspace rootPath] copy];
    NSError *error = nil;
    NSArray *historyChoices =
        [PCWorkspaceIdentity retainedHistoryChoicesForWorkspaceRoot:workspaceRoot
                                                               error:&error];
    if (error != nil) {
        NSRunAlertPanel(@"Workspace History Unavailable",
            [error localizedDescription],@"OK",nil,nil);
        [workspaceRoot release];
        return;
    }

    NSDictionary *selectedHistoryChoice = nil;
    NSEnumerator *historyEnumerator = [historyChoices objectEnumerator];
    NSDictionary *historyChoice = nil;
    while ((historyChoice = [historyEnumerator nextObject]) != nil) {
        if ([[historyChoice objectForKey:@"historyIdentifier"]
                isEqualToString:historyIdentifier]) {
            selectedHistoryChoice = historyChoice;
            break;
        }
    }
    if (selectedHistoryChoice == nil) {
        NSRunAlertPanel(@"Workspace History Unavailable",
            @"The selected retained workspace history no longer exists.",
            @"OK",nil,nil);
        [workspaceRoot release];
        return;
    }


    if (![self verifyBinaryLabReferencesForHistoryChoice:selectedHistoryChoice
                                                workspaceRoot:workspaceRoot]) {
        [workspaceRoot release];
        return;
    }

    NSDictionary *historyReceipt=nil;
    if (![PCWorkspaceIdentity
            adoptRetainedHistoryForWorkspaceRoot:workspaceRoot
                               historyIdentifier:historyIdentifier
                                         receipt:&historyReceipt
                                           error:&error]) {
        if ([[historyReceipt objectForKey:@"activated"] isEqual:[NSNumber numberWithBool:YES]] && [[historyReceipt objectForKey:@"destination"] isKindOfClass:[NSString class]] &&
            [[_workspace rootPath] isEqual:workspaceRoot]) {
            [_conductorPresenter setProgressDelegate:nil]; [_conductorPresenter release]; _conductorPresenter=nil; [self w15ClearActionBarState];   /* Sol r6 P2: the bar belongs to the presenter */
            [_agentPresentationState removeAllObjects]; [_agentPresentationState setObject:[NSNumber numberWithUnsignedInt:0U] forKey:@"activity_count"]; [_agentRecentActivities removeAllObjects]; [_agentPresentationPurpose release]; _agentPresentationPurpose=nil;
            [self renderAgentPresentation]; [self publishRemoteObserverSnapshot];
        }
        {
            NSRunAlertPanel(
                @"Unable to Switch Workspace History",
                @"%@%@",
                @"OK", nil, nil,
                (error != nil ? [error localizedDescription] : @"Pantheon Code could not activate the selected retained history."), PCMainHistoryReceiptNote(historyReceipt));
        }
        [workspaceRoot release];
        return;
    }
    [_conductorPresenter setProgressDelegate:nil];
    [_conductorPresenter release]; _conductorPresenter=nil; [self w15ClearActionBarState];   /* Sol r6 P2 */
    [_agentPresentationState removeAllObjects]; [_agentPresentationState setObject:[NSNumber numberWithUnsignedInt:0U] forKey:@"activity_count"];
    [_agentRecentActivities removeAllObjects]; [_agentPresentationPurpose release]; _agentPresentationPurpose=nil;
    [self renderAgentPresentation]; [self publishRemoteObserverSnapshot];

    /*
     * Reopen the same workspace through the existing setup path so every
     * subsystem that derives state from PCWorkspaceIdentity is reconstructed
     * together. no Binary Lab selection pointer is written:
     * the adopted history's lineages are the only authority, and
     * Investigations/latest.plist is never consulted for execution.
     */
    if (![self openWorkspaceRootPath:workspaceRoot
                    skipStartupHistoryChoice:YES]) {
        NSRunAlertPanel(
            @"Workspace History Switched",
            @"The selected history was activated, but Pantheon Code could not rebuild the workspace UI. Close and reopen the workspace before continuing.%@",
            @"OK", nil, nil, PCMainHistoryReceiptNote(historyReceipt));
    }

    [workspaceRoot release];
}


- (IBAction)openWorkspace:(id)sender
{
    NSOpenPanel *panel = [NSOpenPanel openPanel];
    [panel setCanChooseFiles:NO];
    [panel setCanChooseDirectories:YES];
    [panel setAllowsMultipleSelection:NO];
    [panel setPrompt:@"Open"];

    if ([panel runModal] != NSOKButton)
        return;

    NSString *path = [[panel filenames] objectAtIndex:0];
    [self openWorkspaceRootPath:path];
}

- (NSString *)workspaceHistoryChoiceTitle:(NSDictionary *)choice
{
    NSMutableArray *markers = [NSMutableArray array];
    if ([[choice objectForKey:@"isLatest"] boolValue])
        [markers addObject:@"LATEST"];
    if ([[choice objectForKey:@"isCurrent"] boolValue])
        [markers addObject:@"CURRENT"];

    NSString *marker =
        ([markers count] > 0U
            ? [NSString stringWithFormat:@"%@ — ", [markers componentsJoinedByString:@" / "]]
            : @"");
    NSDate *date = [choice objectForKey:@"activityDate"];
    NSString *dateText = @"No dated task";
    if ([date isKindOfClass:[NSDate class]]) {
        dateText = PCRegionalDateTime(date);
    }
    NSString *state = [choice objectForKey:@"latestTaskState"];
    if (![state isKindOfClass:[NSString class]] || [state length] == 0U)
        state = @"NO TASK STATE";
    NSNumber *count = [choice objectForKey:@"taskCount"];
    NSString *prompt = [choice objectForKey:@"latestTaskPrompt"];
    if (![prompt isKindOfClass:[NSString class]] || [prompt length] == 0U)
        prompt = @"No retained task prompt";
    NSMutableString *singlePrompt = [NSMutableString stringWithString:prompt];
    [singlePrompt replaceOccurrencesOfString:@"\n" withString:@" " options:0 range:NSMakeRange(0,[singlePrompt length])];
    [singlePrompt replaceOccurrencesOfString:@"\r" withString:@" " options:0 range:NSMakeRange(0,[singlePrompt length])];
    if ([singlePrompt length] > 90U)
        singlePrompt = [NSMutableString stringWithString:[[singlePrompt substringToIndex:87U] stringByAppendingString:@"…"]];

    return [NSString stringWithFormat:@"%@%@ — %@ — %u tasks — %@",
        marker,dateText,state,(unsigned int)[count unsignedIntValue],singlePrompt];
}

/* Rev5 closure S5 (W1-07-023): the workspace-open admission re-check, taken after each modal step and before the history is mutated
 * (the hold taken at entry stops intake, not an operation started through another path while a modal ran). */
- (BOOL)agentStartedDuringWorkspaceOpen
{
    if (![self agentOperationActive]) return NO;
    NSRunAlertPanel(
        @"Agent Is Working",
        @"An Agent operation started while the workspace was being opened. Stop or allow it to finish, then open the workspace again.",
        @"OK", nil, nil);
    return YES;
}

+ (BOOL)shouldOpenSoleCurrentHistory:(NSArray *)choices
{
    if (![choices isKindOfClass:[NSArray class]] || [choices count]!=1U) return NO;
    id choice=[choices objectAtIndex:0];
    return ([choice isKindOfClass:[NSDictionary class]] && [[choice objectForKey:@"isCurrent"] boolValue]);
}

- (BOOL)chooseWorkspaceHistoryAtStartupForWorkspaceRoot:(NSString *)workspaceRoot receipt:(NSDictionary **)receipt
{
    NSError *historyError = nil;
    if (receipt!=NULL) *receipt=nil;
    NSArray *historyChoices =
        [PCWorkspaceIdentity retainedHistoryChoicesForWorkspaceRoot:workspaceRoot
                                                               error:&historyError];

    if (historyError != nil) {
        NSRunAlertPanel(@"Workspace History Unavailable",
            [historyError localizedDescription],@"OK",nil,nil);
        return NO;
    }

    if ([historyChoices count] == 0U)
        return YES;
    if ([[self class] shouldOpenSoleCurrentHistory:historyChoices])
        return [self verifyBinaryLabReferencesForHistoryChoice:[historyChoices objectAtIndex:0] workspaceRoot:workspaceRoot];

    NSPopUpButton *historyPopUp =
        [[[NSPopUpButton alloc] initWithFrame:NSMakeRect(0.0,0.0,520.0,26.0)
                                    pullsDown:NO] autorelease];
    NSEnumerator *historyEnumerator = [historyChoices objectEnumerator];
    NSDictionary *historyChoice = nil;
    while ((historyChoice = [historyEnumerator nextObject]) != nil)
        [historyPopUp addItemWithTitle:[self workspaceHistoryChoiceTitle:historyChoice]];
    [historyPopUp selectItemAtIndex:0];

    NSAlert *historyAlert = [[[NSAlert alloc] init] autorelease];
    [historyAlert setMessageText:@"Choose Workspace History"];
    [historyAlert setInformativeText:
        @"Pantheon Code found retained investigation/history for this workspace. Resume the exact selected history, start a clean current history while preserving all retained histories, or cancel opening the workspace."];
    [historyAlert setAccessoryView:historyPopUp];
    [historyAlert addButtonWithTitle:@"Open Selected History"];
    [historyAlert addButtonWithTitle:@"Start New History"];
    [historyAlert addButtonWithTitle:@"Cancel"];

    NSInteger response = [historyAlert runModal];
    if (response == NSAlertThirdButtonReturn)
        return NO;
    if ([self agentStartedDuringWorkspaceOpen])   /* Rev5 closure S5 (W1-07-023): re-admitted before any history mutation */
        return NO;


    if (response == NSAlertSecondButtonReturn) {
        if (![PCWorkspaceIdentity startFreshHistoryForWorkspaceRoot:workspaceRoot
                                                               error:&historyError]) {
            {
                NSRunAlertPanel(@"Unable to Start New Workspace History",
                    (historyError != nil ? [historyError localizedDescription]
                                         : @"Pantheon Code could not preserve the current history and start a clean one."),
                    @"OK",nil,nil);
            }
            return NO;
        }
        [_conductorPresenter setProgressDelegate:nil]; [_conductorPresenter release]; _conductorPresenter=nil; [self w15ClearActionBarState];   /* Sol r6 P2: the bar belongs to the presenter */
        [_agentPresentationState removeAllObjects]; [_agentPresentationState setObject:[NSNumber numberWithUnsignedInt:0U] forKey:@"activity_count"]; [_agentRecentActivities removeAllObjects]; [_agentPresentationPurpose release]; _agentPresentationPurpose=nil;
        [self renderAgentPresentation]; [self publishRemoteObserverSnapshot];
        if (receipt!=NULL) *receipt=[NSDictionary dictionaryWithObject:[NSNumber numberWithBool:YES] forKey:@"fresh"];
        return YES;
    }

    NSInteger selectedIndex = [historyPopUp indexOfSelectedItem];
    if (selectedIndex < 0 || (NSUInteger)selectedIndex >= [historyChoices count])
        return NO;
    NSDictionary *selected = [historyChoices objectAtIndex:(NSUInteger)selectedIndex];

    if (![self verifyBinaryLabReferencesForHistoryChoice:selected
                                                workspaceRoot:workspaceRoot])
        return NO;

    if ([[selected objectForKey:@"isCurrent"] boolValue])
        return YES;

    NSString *historyIdentifier = [selected objectForKey:@"historyIdentifier"];
    if (![PCWorkspaceIdentity adoptRetainedHistoryForWorkspaceRoot:workspaceRoot
                                                  historyIdentifier:historyIdentifier
                                                            receipt:receipt
                                                              error:&historyError]) {
        if (receipt!=NULL && [[*receipt objectForKey:@"activated"] isEqual:[NSNumber numberWithBool:YES]] && [[*receipt objectForKey:@"destination"] isKindOfClass:[NSString class]] &&
            [[_workspace rootPath] isEqual:workspaceRoot]) {
            [_conductorPresenter setProgressDelegate:nil]; [_conductorPresenter release]; _conductorPresenter=nil; [self w15ClearActionBarState];   /* Sol r6 P2: the bar belongs to the presenter */
            [_agentPresentationState removeAllObjects]; [_agentPresentationState setObject:[NSNumber numberWithUnsignedInt:0U] forKey:@"activity_count"]; [_agentRecentActivities removeAllObjects]; [_agentPresentationPurpose release]; _agentPresentationPurpose=nil;
            [self renderAgentPresentation]; [self publishRemoteObserverSnapshot];
        }
        {
            NSRunAlertPanel(@"Unable to Resume Workspace History",
                @"%@%@",
                @"OK",nil,nil, (historyError != nil ? [historyError localizedDescription]
                                     : @"Pantheon Code could not activate the selected retained history."), PCMainHistoryReceiptNote(receipt!=NULL ? *receipt : nil));
        }
        return NO;
    }
    [_conductorPresenter setProgressDelegate:nil]; [_conductorPresenter release]; _conductorPresenter=nil; [self w15ClearActionBarState];   /* Sol r6 P2: the bar belongs to the presenter */
    [_agentPresentationState removeAllObjects]; [_agentPresentationState setObject:[NSNumber numberWithUnsignedInt:0U] forKey:@"activity_count"]; [_agentRecentActivities removeAllObjects]; [_agentPresentationPurpose release]; _agentPresentationPurpose=nil;
    [self renderAgentPresentation]; [self publishRemoteObserverSnapshot];
    return YES;
}

- (BOOL)openWorkspaceRootPath:(NSString *)path
{
    return [self openWorkspaceRootPath:path skipStartupHistoryChoice:NO];
}

- (BOOL)openWorkspaceRootPath:(NSString *)path
       skipStartupHistoryChoice:(BOOL)skipStartupHistoryChoice
{
    NSError *error = nil;
    PCWorkspace *newWorkspace = nil;
    BOOL watcherStarted;
    NSArray *recoveryReceipts=nil;

    /* G5C10 F-4: opening a workspace replaces the conductor presenter, Change Ledger and watcher.  It is admitted exactly like a history
     * switch, a connection-settings restart or Quit: never while an Agent operation (run, resume, grant or intake) is queued. */
    if ([self agentOperationActive]) {
        NSRunAlertPanel(
            @"Agent Is Working",
            @"Stop or allow the current Agent operation to finish before opening a workspace.",
            @"OK", nil, nil);
        return NO;
    }
    /* Rev5 P10-5: same admission as a history switch (tasksPane:didRequestHistoryIdentifier:): refuse before any history change
     * rather than terminating the user's running product or debugger as a side effect of opening a workspace. */
    if (_runtimeManager != nil && [_runtimeManager hasUnsettledRuntimeOperation]) {
        NSRunAlertPanel(@"Runtime Is Active",
            @"Stop the active Runtime session before opening a workspace.", @"OK", nil, nil);
        return NO;
    }
    if (_debuggerManager != nil && [_debuggerManager hasUnsettledOperation]) {
        NSRunAlertPanel(@"Debugger Is Active",
            @"Terminate the active debugger session before opening a workspace.", @"OK", nil, nil);
        return NO;
    }
    [self beginAgentAdmissionHold];     /* G5C11 D-2: no intake may start inside the modals below */

    newWorkspace = [[[PCWorkspace alloc]
        initWithRootPath:path error:&error] autorelease];

    if (!newWorkspace) {
        NSRunAlertPanel(@"Unable to open workspace",
                        [error localizedDescription],
                        @"OK", nil, nil);
        return NO;
    }

    if (![self prepareToAbandonEditorChanges])
        return NO;

    {   /* Rev5 P10-1 (reopens B7-001): an interrupted adoption leaves the current history present, so no conflict is offered;
         * complete such moves on every open, before the conflict decision.  An unresolvable one is reported, nothing is opened. */
        NSError *adoptionError = nil;
        if ([self agentStartedDuringWorkspaceOpen]) return NO;
        if (![PCWorkspaceIdentity completeInterruptedAdoptionsForWorkspaceRoot:[newWorkspace rootPath] receipts:&recoveryReceipts error:&adoptionError]) {
            /* Rev6 V4b (A4/A5): a lineage archived with no copy anywhere is not mid-recovery; the user is told and the workspace
             * opens.  Every other failure (transient or mid-recovery) still refuses the open. */
            if (adoptionError != nil && [adoptionError code] == PCWorkspaceIdentityLostLineageNoticeCode) {
                NSRunAlertPanel(@"A Task's History Is Missing",
                    @"%@%@",
                    @"OK",nil,nil,[adoptionError localizedDescription],PCMainHistoryReceiptNotes(recoveryReceipts));
            } else if (adoptionError!=nil && [adoptionError code]==31 && [[[adoptionError userInfo] objectForKey:@"PCWorkspaceHistorySourceUnavailable"] isEqual:[NSNumber numberWithBool:YES]]) {
                NSRunAlertPanel(@"History Recovery Unavailable",@"%@\n\nThe current workspace is verified. The affected retained history remains unavailable and recovery will be retried when the workspace is opened again.%@",@"OK",nil,nil,[adoptionError localizedDescription],PCMainHistoryReceiptNotes(recoveryReceipts));
            } else {
                NSRunAlertPanel(@"Unable to Prepare Workspace History", @"%@%@", @"OK",nil,nil,
                    (adoptionError != nil ? [adoptionError localizedDescription] : @"Pantheon Code could not complete an interrupted history adoption."), PCMainHistoryReceiptNotes(recoveryReceipts));
                return NO;
            }
        }
    }

    PCWorkspaceHistoryConflict historyConflict =
        [PCWorkspaceIdentity
            historyConflictForWorkspaceRoot:[newWorkspace rootPath]];
    BOOL historyResolvedByConflict = NO;
    NSDictionary *historyReceipt=nil;

    if (historyConflict != PCWorkspaceHistoryConflictNone) {
        NSString *historyMessage = nil;

        {
            historyMessage =
                @"Pantheon Code has history for an earlier workspace at "
                 "this location, but this folder has a different filesystem "
                 "identity. It is therefore treated as a new workspace "
                 "incarnation.\n\n"
                 "Start Fresh keeps the earlier history separate. "
                 "Use Previous History copies the most recent earlier "
                 "history into this workspace.";
        }

        NSInteger response =
            NSRunAlertPanel(@"Workspace History",historyMessage,
                @"Start Fresh",@"Use Previous History",@"Cancel");
        if (response == NSAlertOtherReturn) {
            if ([recoveryReceipts count]>0U) NSRunAlertPanel(@"Workspace Not Opened",@"Earlier recovery changes remain in effect.%@",@"OK",nil,nil,PCMainHistoryReceiptNotes(recoveryReceipts));
            return NO;
        }

        BOOL usePrevious = (response == NSAlertAlternateReturn);
        NSError *historyError = nil;
        if ([self agentOperationActive]) {
            NSRunAlertPanel(@"Agent Is Working",@"An Agent operation started while the workspace was opening.%@",@"OK",nil,nil,PCMainHistoryReceiptNotes(recoveryReceipts));
            return NO;
        }
        if (![PCWorkspaceIdentity
                resolveHistoryForWorkspaceRoot:[newWorkspace rootPath]
                           usePreviousHistory:usePrevious
                                      receipt:&historyReceipt
                                        error:&historyError]) {
            if ([[historyReceipt objectForKey:@"activated"] isEqual:[NSNumber numberWithBool:YES]] && [[historyReceipt objectForKey:@"destination"] isKindOfClass:[NSString class]] &&
                [[_workspace rootPath] isEqual:[newWorkspace rootPath]]) {
                [_conductorPresenter setProgressDelegate:nil]; [_conductorPresenter release]; _conductorPresenter=nil; [self w15ClearActionBarState];   /* Sol r6 P2: the bar belongs to the presenter */
                [_agentPresentationState removeAllObjects]; [_agentPresentationState setObject:[NSNumber numberWithUnsignedInt:0U] forKey:@"activity_count"]; [_agentRecentActivities removeAllObjects]; [_agentPresentationPurpose release]; _agentPresentationPurpose=nil;
                [self renderAgentPresentation]; [self publishRemoteObserverSnapshot];
            }
            NSRunAlertPanel(@"Unable to Prepare Workspace History",
                @"%@%@", @"OK",nil,nil,
                (historyError != nil ? [historyError localizedDescription] : @"Pantheon Code could not prepare the workspace history."), [PCMainHistoryReceiptNotes(recoveryReceipts) stringByAppendingString:PCMainHistoryReceiptNote(historyReceipt)]);
            return NO;
        }
        historyResolvedByConflict = YES;
    }
    /* Rev5 P10-8: every refusal after the history choice was applied says so (the durable change is not undone by cancelling the open). */
    NSString *historyAppliedNote = [PCMainHistoryReceiptNotes(recoveryReceipts) stringByAppendingString:PCMainHistoryReceiptNote(historyReceipt)];
    if (!skipStartupHistoryChoice && !historyResolvedByConflict) {
        if (![self chooseWorkspaceHistoryAtStartupForWorkspaceRoot:[newWorkspace rootPath] receipt:&historyReceipt]) {
            if ([recoveryReceipts count]>0U) NSRunAlertPanel(@"Workspace Not Opened",@"Earlier recovery changes remain in effect.%@",@"OK",nil,nil,PCMainHistoryReceiptNotes(recoveryReceipts));
            return NO;
        }
        historyAppliedNote=[PCMainHistoryReceiptNotes(recoveryReceipts) stringByAppendingString:PCMainHistoryReceiptNote(historyReceipt)];
    }

    NSError *historyError = nil;
    if ([self agentOperationActive]) {
        NSRunAlertPanel(@"Agent Is Working",@"An Agent operation started while the workspace was opening.%@",@"OK",nil,nil,historyAppliedNote);
        return NO;
    }
    /* B7-009 (owner decision): read before the refresh creates this location's first history */
    NSArray *unreachablePreviousRoots =
        [PCWorkspaceIdentity unreachablePreviousHistoryRootsForWorkspaceRoot:[newWorkspace rootPath]];
    if ([[PCWorkspaceIdentity refreshHistoryRootForWorkspaceRoot:[newWorkspace rootPath]
                                                     error:&historyError] length] == 0) {
        NSRunAlertPanel(@"Unable to Prepare Workspace History",
            [(historyError != nil ? [historyError localizedDescription]
                                  : @"Pantheon Code could not prepare the workspace history.") stringByAppendingString:historyAppliedNote],
            @"OK",nil,nil);
        return NO;
    }
    if ([unreachablePreviousRoots count] > 0U) {
        /* B7-009: never silently discard or silently adopt an earlier history.  The open started a new history here (it was not
         * relocated: the folder's filesystem identity differs); the earlier history is kept untouched and the user is told. */
        NSRunAlertPanel(@"Earlier Workspace History Not Adopted",
            [NSString stringWithFormat:
                @"Pantheon Code keeps history for a workspace with this folder name that used to be at:\n\n%@\n\n"
                 "That location no longer exists, and this folder has a different filesystem identity, so the earlier history "
                 "was not adopted and a new history was started here. The earlier history has not been deleted; it remains in "
                 "Pantheon Code's Workspaces store.",
                [unreachablePreviousRoots componentsJoinedByString:@"\n"]],
            @"OK", nil, nil);
    }

    if (historyResolvedByConflict) {
        NSError *selectionHistoryError = nil;
        NSArray *resolvedHistoryChoices =
            [PCWorkspaceIdentity retainedHistoryChoicesForWorkspaceRoot:[newWorkspace rootPath]
                                                                   error:&selectionHistoryError];
        if (selectionHistoryError != nil) {
            NSRunAlertPanel(@"Binary Lab Investigation Selection Unavailable",
                [[selectionHistoryError localizedDescription] stringByAppendingString:historyAppliedNote],@"OK",nil,nil);
            return NO;
        }
        NSDictionary *currentHistoryChoice = nil;
        NSEnumerator *resolvedEnumerator = [resolvedHistoryChoices objectEnumerator];
        NSDictionary *resolvedChoice = nil;
        while ((resolvedChoice = [resolvedEnumerator nextObject]) != nil) {
            if ([[resolvedChoice objectForKey:@"isCurrent"] boolValue]) {
                currentHistoryChoice = resolvedChoice;
                break;
            }
        }
        if (currentHistoryChoice == nil)
            currentHistoryChoice = [NSDictionary dictionary];
        if (![self verifyBinaryLabReferencesForHistoryChoice:currentHistoryChoice
                                                    workspaceRoot:[newWorkspace rootPath]]) {
            NSRunAlertPanel(@"Workspace Not Opened", @"The workspace was not opened.%@", @"OK", nil, nil, historyAppliedNote);
            return NO;
        }
    }

    /* G5C11 D-2: re-admitted immediately before the first replacement step; the check above was taken before modal UI. */
    if ([self agentOperationActive]) {
        NSRunAlertPanel(
            @"Agent Is Working",
            @"An Agent operation started while the workspace was being opened. Stop or allow it to finish, then open the workspace again.%@",
            @"OK", nil, nil, historyAppliedNote);
        return NO;
    }

    if ((_runtimeManager != nil && [_runtimeManager hasUnsettledRuntimeOperation]) ||
        (_debuggerManager != nil && [_debuggerManager hasUnsettledOperation])) {   /* Rev5 P10-5: refuse, never terminate */
        NSRunAlertPanel(@"Runtime Is Active",
            @"A product or debugger session started while the workspace was being opened. Stop it, then open the workspace again.%@",
            @"OK", nil, nil, historyAppliedNote);
        return NO;
    }

    [_workspace release];
    _workspace = [newWorkspace retain];

    [_runtimeManager release];
    [_debuggerManager release];
    _runtimeManager =
        [[PCRuntimeManager
            sharedManagerForWorkspaceRoot:[_workspace rootPath]] retain];

    _debuggerManager =
        [[PCDebuggerManager
            sharedManagerForWorkspaceRoot:[_workspace rootPath]] retain];

    [_latestObservedBuildResult release];
    _latestObservedBuildResult = nil;
    [_lastQualifiedBuildIdentifier release]; _lastQualifiedBuildIdentifier=nil;

    [_runtimePane setWorkspaceRoot:[_workspace rootPath]];
    [self refreshRuntimePane];
    [_debuggerPane setWorkspaceRoot:[_workspace rootPath]];
    [_debuggerPane setDebuggerManager:_debuggerManager];
    [self refreshDebuggerPaneAndMarkers];

    [_changeLedger release];
    _changeLedger = [[PCChangeLedger alloc]
        initWithWorkspaceRoot:[_workspace rootPath]];

    [_workspaceWatcher stopWatching];
    [self w60CancelHeldChangesRefresh];   /* a held refresh belongs to the old workspace */
    [self w60CancelCloseRetryRequest];
    [_workspaceWatcher release];
    _workspaceWatcher = [[PCWorkspaceWatcher alloc]
        initWithRootPath:[_workspace rootPath] delegate:self];
    watcherStarted = [_workspaceWatcher startWatching];

    [_conductorPresenter release];
    [_agentQueuedMessageIdentifiers removeAllObjects];        /* RC582 R10 (review R10-4): notices belong to the old conductor presenter */
    [_agentPresentedUnclaimedIdentifiers removeAllObjects];
    _conductorPresenter = [[PCConductorUIAdapter alloc]
        initWithWorkspaceRoot:[_workspace rootPath]];
    [_conductorPresenter setPermissionMode:[self selectedPermissionMode]];
    [_conductorPresenter setProgressDelegate:self];
    [self appendAgentStatus:@"Development conductor: live progress and automatic return intake are not yet available; messages, End Investigation and user-test results go to the conductor."];
    /* Rev5 closure S5 (F8-003/W1-07-003): the presentation state (clocks, current activity, live progress, recent activity, the
     * prompt) belonged to the previous workspace's conductor presenter; it is cleared before the new conductor presenter's first snapshot is published. */
    [_agentPresentationState removeAllObjects];
    [_agentPresentationState setObject:[NSNumber numberWithUnsignedInt:0U] forKey:@"activity_count"];
    [_agentRecentActivities removeAllObjects];
    /* Owner, 15 Dec (screenshot): the bar's own notice belonged to the previous workspace too; a new workspace starts with none */
    [self w15ClearActionBarState];
    [_agentPresentationPurpose release];
    _agentPresentationPurpose = nil;
    [self renderAgentPresentation];
    [self publishRemoteObserverSnapshot];

    [_previousNavigatorNode release]; _previousNavigatorNode = nil;
    [_developmentExpandedPaths release]; _developmentExpandedPaths=nil; [_developmentSelection release]; _developmentSelection=nil;
    _developmentNavigatorScroll=NSZeroPoint;
    [_projectRootNode release];
    _projectRootNode =
        [[PCProjectNode alloc]
            initWithPath:[_workspace rootPath]
                  parent:nil];

    [_projectOutlineView reloadData];
    for (NSDictionary *group in [self currentNavigatorGroups]) [_projectOutlineView expandItem:group];
    [self syncNavigatorSelection];
    [self investigationViewStateChanged:NO];
    if ([_projectRootNode numberOfChildren]==1U && [[_projectRootNode childAtIndex:0U] isDirectory]) [_projectOutlineView expandItem:[_projectRootNode childAtIndex:0U]];   /* a single project folder opens, as in Xcode */
    [self updateProjectNavigatorDocumentSize];
    [self clearEditor];

    [_searchQueue cancelAllOperations];
    [_activeProjectSearchOperation release]; _activeProjectSearchOperation=nil;
        [_w36ReviewFindings release]; _w36ReviewFindings=nil; [_w42ReportedSource release]; _w42ReportedSource=nil; [_w42ReportNote release]; _w42ReportNote=nil;
    [self updateProblemsFromBuildResult:nil];
    [_buildHistoryPane setWorkspaceRoot:[_workspace rootPath]];
    [self refreshChangesPane];
    [_tasksPane setWorkspaceRoot:[_workspace rootPath]];
    [_projectSearchPane clearResults];
    [_commandsPane setWorkspaceRoot:[_workspace rootPath]];
    [_terminalPane setWorkspaceRoot:[_workspace rootPath]];

    [_agentTextView setString:@""];
    [[_agentTextView textStorage] setAttributedString:[self agentWelcomeString]];
    [_agentTextView setTypingAttributes:[NSDictionary dictionaryWithObjectsAndKeys:[NSFont systemFontOfSize:13.0],NSFontAttributeName,[NSColor controlTextColor],NSForegroundColorAttributeName,nil]];

    [self w61ReportRetainedInvestigations];

    /* Component audit C14-03: a recovered Development task decides the view before its history is restored, by the same
     * rule as updateRetainedTaskKind (a retained CODING task means Development), so a workspace without an .xcodeproj
     * does not reopen in Development with an empty conversation. */
    if (!_layoutOverridden && [_conductorPresenter recoverableTaskInfo]!=nil && ![_layoutMode isEqual:@"development"]) {
        NSDictionary *recovered=[_conductorPresenter taskPresentationSnapshot];
        id recoveredIdentifier=[recovered objectForKey:@"task_identifier"];
        if ([recoveredIdentifier isKindOfClass:[NSString class]] && [recoveredIdentifier length]>0U && [[recovered objectForKey:@"task_class"] isEqual:@"CODING"])
            [self setLayoutMode:@"development" userOverride:NO];
    }
    [self w37RestoreLastTaskWithRecovery:[_conductorPresenter recoverableTaskInfo]];   /* history first, then any recovery notice */

    NSDictionary *recovery =
        [_conductorPresenter recoverableTaskInfo];

    if (recovery != nil) {
        NSDictionary *checkProjection=[_conductorPresenter canonicalProjection];
        if ([[checkProjection objectForKey:@"user_check"] isKindOfClass:[NSDictionary class]]) [self appendAgentAnswer:[checkProjection objectForKey:@"answer"]];
        PCAgentInstallSnapshot(_agentPresentationState,_agentRecentActivities,_conductorPresenter,[_conductorPresenter taskPresentationSnapshot]);
        [self renderAgentPresentation]; [self publishRemoteObserverSnapshot];
        NSString *recoveryState =
            [recovery objectForKey:@"state"];
        NSString *recoveryIdentifier =
            [recovery objectForKey:@"lineageIdentifier"];
        NSString *recoveryPrompt =
            [recovery objectForKey:@"prompt"];
        NSString *recoveryPermission =
            [recovery objectForKey:@"permissionMode"];

        [self appendAgentText:@"\n"];
        /* Display text only, chosen from the retained record's own state label (UI-02: never parsed back into authority).
         * WAITING does not imply "evidence": a lineage may wait on evidence, a user test or local access. */
        BOOL lineageWaiting = [recoveryState isEqualToString:@"WAITING"];
        BOOL userEnded = [recoveryState isEqualToString:@"ENDED"] && [[recovery objectForKey:@"reason"] isEqual:@"USER"];
        BOOL concluded = [recoveryState isEqualToString:@"ENDED"] && [[recovery objectForKey:@"reason"] isEqual:@"CONCLUDED"];   /* 21 Dec */
        /* Owner, 15 Dec: one quiet line and the request folded to one line, not a block of host text. */
        NSString *recoveryMessage = (lineageWaiting ? @"Waiting for you. Send a message to carry on, or choose Task > End Investigation."
                                                    : @"Paused. Send a message to carry on, or choose Task > End Investigation.");
        if (userEnded) recoveryMessage=@"Ended by you. Send a message to reopen this investigation.";
        if (concluded) recoveryMessage=@"Concluded. Ask a question about it, or choose Task > New Investigation.";
        (void)recoveryIdentifier; (void)recoveryPermission;
        [_resultActionNotice release]; _resultActionNotice=[recoveryMessage copy]; _recoveryNotice=YES; [self refreshActionBanner];
        if ([self w15RecoveryViewMismatch]!=nil) [self appendAgentStatus:[@"Reopened. " stringByAppendingString:[self w15RecoveryViewMismatch]]];
        else [self appendAgentStatus:(userEnded ? @"Reopened. You ended this investigation; send a message to reopen it."
            : (concluded ? @"Reopened. This investigation has concluded and stays ended: ask a question about it and Pantheon answers from its records. To investigate further, choose Task > New Investigation."
            : @"Reopened. Send a message to carry on."))];
        /* audit, 15 Dec: the reopened task's identity, state and authority stay in view (as in 8ef448a), in one line */
        [self appendAgentStatus:[NSString stringWithFormat:@"Task %@ · %@ · Authority: %@. Completed Pantheon Code edits are kept.",
            (recoveryIdentifier != nil ? recoveryIdentifier : @"<unknown>"),
            (recoveryState != nil ? recoveryState : @"RECOVERABLE"),
            (recoveryPermission != nil && [recoveryPermission length] > 0 ? recoveryPermission : @"not recorded")]];
        if ([recoveryPrompt isKindOfClass:[NSString class]] && [recoveryPrompt length]>0U) {
            NSDictionary *quiet=[NSDictionary dictionaryWithObjectsAndKeys:[NSFont systemFontOfSize:12.0],NSFontAttributeName,PCW33RGB(0x3F3F3FU),NSForegroundColorAttributeName,nil];
            NSMutableAttributedString *line=[[[NSMutableAttributedString alloc] initWithString:@"Request: " attributes:
                [NSDictionary dictionaryWithObjectsAndKeys:[NSFont boldSystemFontOfSize:12.0],NSFontAttributeName,PCW33RGB(0x3F3F3FU),NSForegroundColorAttributeName,nil]] autorelease];
            [line appendAttributedString:[self w15FoldedText:recoveryPrompt attributes:quiet limit:110U label:@"Show full request"]];
            [line appendAttributedString:[[[NSAttributedString alloc] initWithString:@"\n" attributes:quiet] autorelease]];
            [self appendAgentAttributedString:line];
        }
    }

    [[self window] setTitle:
        [NSString stringWithFormat:@"Pantheon Code — %@", [_workspace displayName]]];
    [self updateRetainedTaskKind];
    [self updateAgentAvailability];

    [self appendOutput:[NSString stringWithFormat:
        @"Opened workspace: %@\nFSEvents watcher %@.\nWorkspace history ready.\n",
        [_workspace rootPath], (watcherStarted ? @"active" : @"unavailable")]];

    [[self window] makeFirstResponder:_agentPromptField];
    {   /* 17 Dec: the bar is set after the first publication; publish again only if the page would gain why it is waiting */
        NSString *needed=((_actionBanner!=nil && ![_actionBanner isHidden]) ? [_actionBannerText stringValue] : nil);
        if ([needed length]>0U && ![PCRemoteObserverBoundedText(needed,300U) isEqual:_w56PublishedActionNeeded]) [self publishRemoteObserverSnapshot];
    }

    return YES;
}

/* 12 Dec (owner): after a restart the conversation and Problems were empty.  Both are rebuilt from Pantheon's own records, read only:
 * Problems from the latest build record, then the newest task of this view (or the recovered one) replayed in order: its request,
 * later messages ("uin-NNNN") and each answer (a decision with no calls).  A review's answer refills Problems as it did live; a
 * Fix message followed by its answer marks the problems whose file changed after it as Fixed, the same rule as live. */
- (void)w37RestoreLastTaskWithRecovery:(NSDictionary *)recovery
{
    /* Development only (owner, 12 Dec): opening a workspace in Investigation stays exactly as it was. */
    if (_workspace==nil || ![_layoutMode isEqual:@"development"]) return;
    NSString *root=[_workspace rootPath];
    {
        NSArray *recent=[[[[PCBuildHistoryStore alloc] initWithWorkspaceRoot:root] autorelease] recentBuildsWithLimit:1U failure:NULL];
        NSDictionary *latest=([recent count]>0U ? [recent objectAtIndex:0U] : nil);
        if ([latest isKindOfClass:[NSDictionary class]] && [[latest objectForKey:@"diagnostics"] isKindOfClass:[NSArray class]]) [self updateProblemsFromBuildResult:latest];
    }
    NSString *history=[PCWorkspaceIdentity historyRootForWorkspaceRoot:root error:NULL];
    if ([history length]==0U) return;
    PCLineageOwner *owner=[[[PCLineageOwner alloc] initWithHistoryRoot:history] autorelease];
    NSString *wanted=[recovery objectForKey:@"lineageIdentifier"], *lineage=nil, *request=nil; NSDate *started=nil;
    for (NSDictionary *task in [[[[PCTaskHistoryStore alloc] initWithWorkspaceRoot:root] autorelease] recentTasksWithLimit:0U failure:NULL]) {
        NSString *ident=[task objectForKey:@"lineageIdentifier"]; NSDate *when=[task objectForKey:@"startedAt"];
        if (![ident isKindOfClass:[NSString class]] || ![when isKindOfClass:[NSDate class]]) continue;
        if ([wanted isKindOfClass:[NSString class]] && [wanted length]>0U ? ![ident isEqual:wanted] : (started!=nil && [when compare:started]!=NSOrderedDescending)) continue;
        NSDictionary *intent=[owner intentForLineage:ident revision:1UL];
        if (![[intent objectForKey:@"task_class"] isEqual:@"CODING"]) continue;   /* never replays an investigation, recovered or not */
        lineage=ident; started=when; request=([[intent objectForKey:@"objective"] isKindOfClass:[NSString class]] ? [intent objectForKey:@"objective"] : nil);
    }
    if (lineage==nil) return;
    NSMutableArray *events=[self w56RecordedEventsInHistory:history lineage:lineage request:request started:started lastStepAnswers:NO];
    if ([events count]==0U) return;
    [self appendAgentStatus:[NSString stringWithFormat:@"Your last Development task, started %@, from Pantheon's records:",PCRegionalDateTime(started)]];
    for (NSDictionary *event in events) {
        NSString *text=[event objectForKey:@"text"];
        [_w37ReplayClock release]; _w37ReplayClock=[[event objectForKey:@"time"] retain];
        if ([[event objectForKey:@"who"] isEqual:@"You"]) {
            [self appendAgentSpeaker:@"You" message:text];
        } else [self appendAgentAnswer:text];
    }
    [_w37ReplayClock release]; _w37ReplayClock=nil;
    {   /* 13 Dec: and the findings it reported, as they now stand */
        NSDictionary *reported=[PCConductor developmentFindingsInHistoryRoot:history lineage:lineage];
        [self w42ShowReportedFindings:[NSDictionary dictionaryWithObjectsAndKeys:@"CODING",@"task_class",([reported objectForKey:@"findings"] ?: [NSArray array]),@"review_findings",
            ([reported objectForKey:@"state"] ?: @"UNAVAILABLE"),@"review_reporting_state",([reported objectForKey:@"refusal"] ?: @""),@"review_refusal",[NSNumber numberWithUnsignedInt:(unsigned)[events count]],@"turn_count",nil]];
    }
    if (recovery==nil) [self appendAgentStatus:@"That task has finished. A new message starts a new task."];
}

/* 17 Dec (owner): a task's conversation from Pantheon's own records, read only: the request, later messages ("uin-NNNN") and each
 * answer (a decision with no calls), oldest first.  The Development replay on reopen and the web page both read it, so the page
 * shows the task's conversation after a restart, not only what this session has shown. */
- (NSMutableArray *)w56RecordedEventsInHistory:(NSString *)history lineage:(NSString *)lineage request:(NSString *)request started:(NSDate *)started lastStepAnswers:(BOOL)lastStep
{   /* 21 Dec: the shared reader (PCConductorUIAdapter), so follow-up questions read the same conversation */
    return [PCConductorUIAdapter recordedConversationInHistoryRoot:history lineage:lineage request:request started:started
        steps:(lastStep ? PCRecordedStepsLastWord : PCRecordedStepsNone) newest:0U incomplete:&PCW56RecordsIncomplete];
}

/* The text of a recorded model decision, without Pantheon's tag lines; nil for a technical rejection, no text, or (unless allowed) a decision with calls. */
- (NSString *)w56AnswerTextOfDecisionAtPath:(NSString *)path allowCalls:(BOOL)allowCalls
{
    return [self w56AnswerTextOfDecisionAtPath:path allowCalls:allowCalls readable:NULL];
}

/* 20 Dec (Astra): *readable says whether the record was read and parsed, so a failed read is never remembered as "no text". */
- (NSString *)w56AnswerTextOfDecisionAtPath:(NSString *)path allowCalls:(BOOL)allowCalls readable:(BOOL *)readable
{
    return [PCConductorUIAdapter answerTextOfDecisionAtPath:path allowCalls:allowCalls readable:readable];
}

- (BOOL)processCustodyAllowsExit
{
    if (_runtimeManager!=nil && [_runtimeManager hasUnsettledRuntimeOperation]) {
        NSRunAlertPanel(@"Runtime Is Active",@"Stop the Runtime and wait for its process to settle before closing or restarting Pantheon Code.",@"OK",nil,nil);
        return NO;
    }
    if (_debuggerManager!=nil && [_debuggerManager hasUnsettledOperation]) {
        NSRunAlertPanel(@"Debugger Is Active",@"Terminate the debugger and wait for its process to settle before closing or restarting Pantheon Code.",@"OK",nil,nil);
        return NO;
    }
    if (_commandsPane!=nil && [_commandsPane hasUnsettledCommandOperation]) {
        NSRunAlertPanel(@"Command Is Active",@"Stop the command and wait for its process to settle before closing or restarting Pantheon Code.",@"OK",nil,nil);
        return NO;
    }
    if ([PCBuildManager hasAdmittedBuildInWorkspaceRoot:@"/"]) {
        if ([_buildManager hasUnsettledBuildOperation]) {
            NSInteger answer=NSRunAlertPanel(@"Build Is Active",@"Stop the build and wait for it to settle before closing?",@"Keep Working",@"Stop Build",nil);
            if (answer==NSAlertAlternateReturn) [self cancelAgent:self];
        } else NSRunAlertPanel(@"Build Is Active",@"Wait for the build to settle before closing or restarting Pantheon Code.",@"OK",nil,nil);
        return NO;
    }
    return YES;
}

- (BOOL)prepareForConnectionSettingsRestart
{
    if ([self agentOperationActive]) {
        NSRunAlertPanel(
            @"Stop Agent Task First",
            @"Connection settings cannot be changed while Pantheon Code is running an Agent task. Stop the task, wait for the active operation to settle, then save the connection settings again.",
            @"OK", nil, nil);
        return NO;
    }

    if (![self processCustodyAllowsExit]) return NO;
    [self beginAgentAdmissionHold];     /* G5C11 D-2 */
    if (![self prepareToAbandonEditorChanges]) { return NO; }

    /* G5C11 D-2: re-admitted after the modal; the hold persists until the admitted action has returned. */
    if ([self agentOperationActive]) {
        NSRunAlertPanel(
            @"Stop Agent Task First",
            @"Connection settings cannot be changed while Pantheon Code is running an Agent task. Stop the task, wait for the active operation to settle, then save the connection settings again.",
            @"OK", nil, nil);
        return NO;
    }

    return [self processCustodyAllowsExit];
}

/* D18-01: Quit and last-window-close pass through the same admission as a
 * connection-settings restart: no exit while an Agent task is active, and
 * unsaved editor changes must be resolved first. */
- (BOOL)offerToStopForClosing
{
    NSInteger answer=NSRunAlertPanel(@"Task Is Working",@"Stop the current task and wait for it to settle before closing Pantheon Code?",@"Keep Working",@"Stop Task",nil);
    return answer==NSAlertAlternateReturn;
}

- (BOOL)prepareForApplicationTermination
{
    if ([self agentOperationActive]) {
        if ([self offerToStopForClosing]) [self cancelAgent:self];
        return NO;
    }

    if (![self processCustodyAllowsExit]) return NO;
    [self beginAgentAdmissionHold];     /* G5C11 D-2 */
    if (![self prepareToAbandonEditorChanges]) { return NO; }

    /* G5C11 D-2: re-admitted after the modal; the hold persists until the admitted action has returned. */
    if ([self agentOperationActive]) {
        if ([self offerToStopForClosing]) [self cancelAgent:self];
        return NO;
    }

    return [self processCustodyAllowsExit];
}

- (void)armConnectionSettingsRestartWorkspaceRestoration
{
    NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
    if (_workspace != nil) {
        [defaults setObject:[_workspace rootPath]
                     forKey:PCConnectionRestartWorkspacePathDefaultsKey];
        [defaults setBool:YES
                   forKey:PCConnectionRestartRestoreDefaultsKey];
    }
    else {
        [defaults removeObjectForKey:PCConnectionRestartWorkspacePathDefaultsKey];
        [defaults setBool:NO
                   forKey:PCConnectionRestartRestoreDefaultsKey];
    }
    [defaults synchronize];
}

- (void)restoreLastWorkspaceIfAvailable
{
    NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
    if (![defaults boolForKey:PCConnectionRestartRestoreDefaultsKey])
        return;

    NSString *path =
        [defaults stringForKey:PCConnectionRestartWorkspacePathDefaultsKey];

    /* One-shot restoration: never create an automatic relaunch loop. */
    [defaults setBool:NO forKey:PCConnectionRestartRestoreDefaultsKey];
    [defaults removeObjectForKey:PCConnectionRestartWorkspacePathDefaultsKey];
    [defaults synchronize];

    if ([path length] == 0)
        return;

    BOOL isDirectory = NO;
    if (![[NSFileManager defaultManager] fileExistsAtPath:path
                                              isDirectory:&isDirectory] ||
        !isDirectory) {
        return;
    }

    [self openWorkspaceRootPath:path];
}

- (NSInteger)outlineView:(NSOutlineView *)outlineView
    numberOfChildrenOfItem:(id)item
{
    if (item==nil) return (NSInteger)[[self currentNavigatorGroups] count];
    PCProjectNode *node=nil;
    if ([item isKindOfClass:[NSDictionary class]]) {
        if (![[item objectForKey:@"workspace"] boolValue]) return (NSInteger)[[item objectForKey:@"children"] count];
        node=_projectRootNode;   /* the workspace group lists the root's children, with the same error notice */
        if (node==nil) return 0;
    } else node=(PCProjectNode *)item;
    NSUInteger count=[node numberOfChildren];
    if ([node childrenLoadError]!=nil) [self appendAgentStatus:[NSString stringWithFormat:@"Navigator cannot list %@: %@",[node path],[node childrenLoadError]]];
    return (NSInteger)count;
}

- (id)outlineView:(NSOutlineView *)outlineView
            child:(NSInteger)index
           ofItem:(id)item
{
    if (item==nil) return [[self currentNavigatorGroups] objectAtIndex:(NSUInteger)index];
    if ([item isKindOfClass:[NSDictionary class]]) {
        if ([[item objectForKey:@"workspace"] boolValue]) return [_projectRootNode childAtIndex:(NSUInteger)index];
        return [[item objectForKey:@"children"] objectAtIndex:(NSUInteger)index];
    }
    return [(PCProjectNode *)item childAtIndex:(NSUInteger)index];
}

- (BOOL)outlineView:(NSOutlineView *)outlineView
   isItemExpandable:(id)item
{
    if ([item isKindOfClass:[NSDictionary class]]) return [[item objectForKey:@"group"] boolValue];
    return [(PCProjectNode *)item isExpandable];
}

- (id)outlineView:(NSOutlineView *)outlineView
    objectValueForTableColumn:(NSTableColumn *)tableColumn
                       byItem:(id)item
{
    if ([item isKindOfClass:[NSDictionary class]]) return [item objectForKey:@"title"];
    return [(PCProjectNode *)item name];
}

- (void)outlineView:(NSOutlineView *)outlineView
    willDisplayCell:(id)cell
     forTableColumn:(NSTableColumn *)tableColumn
               item:(id)item
{
    if (![cell isKindOfClass:[PCProjectNavigatorCell class]])
        return;

    if ([item isKindOfClass:[NSDictionary class]]) { [(PCProjectNavigatorCell *)cell configureForSourceItem:item]; return; }
    PCProjectNode *node = (PCProjectNode *)item;

    BOOL modified =
        (_editorDocument != nil &&
         [_editorDocument isModified] &&
         [[_editorDocument path] isEqualToString:[node path]]);

    [(PCProjectNavigatorCell *)cell configureForProjectNode:node modified:modified];
    [(PCProjectNavigatorCell *)cell setLedgerModified:(![node isDirectory] && [_activeEditPaths containsObject:[[node path] stringByStandardizingPath]])];
}

- (BOOL)outlineView:(NSOutlineView *)outlineView isGroupItem:(id)item
{
    (void)outlineView;
    return ([item isKindOfClass:[NSDictionary class]] && [[item objectForKey:@"group"] boolValue]);
}

- (BOOL)outlineView:(NSOutlineView *)outlineView shouldSelectItem:(id)item
{
    (void)outlineView;
    return !([item isKindOfClass:[NSDictionary class]] && [[item objectForKey:@"group"] boolValue]);
}

- (void)outlineViewItemDidExpand:(NSNotification *)notification
{
    [self updateProjectNavigatorDocumentSize];
}

- (void)outlineViewItemDidCollapse:(NSNotification *)notification
{
    [self updateProjectNavigatorDocumentSize];
}

- (void)outlineViewSelectionDidChange:(NSNotification *)notification
{
    NSInteger selectedRow = [_projectOutlineView selectedRow];

    if (selectedRow < 0)
        return;

    PCProjectNode *node =
        [_projectOutlineView itemAtRow:selectedRow];

    if (node == nil || _navigatorSyncing) return;
    if ([(id)node isKindOfClass:[NSDictionary class]]) {
        NSString *identifier=[(id)node objectForKey:@"id"];
        if ([identifier length]>0U) [self selectBottomPaneWithIdentifier:identifier];
        return;
    }

    /*
     * Ordinary folders are navigation-only. Packages, however, are
     * selectable file-like navigator items (.xcodeproj, .app, .bundle,
     * etc.). Send them through the source-document loader so the editor
     * replaces any previously displayed source with the normal
     * "cannot edit this navigator item as text" explanation.
     */
    if ([node isDirectory] &&
        ![node isPackage]) {
        [node retain]; [_previousNavigatorNode release]; _previousNavigatorNode = node;
        return;
    }

    if ([self openProjectNodeInEditor:node]) {
        [node retain]; [_previousNavigatorNode release]; _previousNavigatorNode = node;
    } else {
        NSInteger oldRow = (_previousNavigatorNode != nil ? [_projectOutlineView rowForItem:_previousNavigatorNode] : -1);
        if (oldRow >= 0) [_projectOutlineView selectRowIndexes:[NSIndexSet indexSetWithIndex:(NSUInteger)oldRow] byExtendingSelection:NO];
        else [_projectOutlineView deselectAll:nil];
    }
}

- (void)configureEditorServicesForCurrentDocument
{
    BOOL previewOnly =
        (_editorDocument != nil &&
         [_editorDocument isLargeFile] &&
         ![_editorDocument isFullyLoaded]);

    if (previewOnly) {
        [_editorTextView setEditable:NO];
        [_syntaxHighlighter setDocumentPath:nil];
        [_syntaxHighlighter highlightNow];
        [_selectionHighlighter setActive:NO];
    } else if (_editorDocument != nil) {
        [_editorTextView setEditable:[_editorDocument isWritable]];
        [_syntaxHighlighter setDocumentPath:[_editorDocument path]];
        [_syntaxHighlighter highlightNow];
        [_selectionHighlighter setActive:YES];
    } else {
        [_editorTextView setEditable:NO];
        [_syntaxHighlighter setDocumentPath:nil];
        [_syntaxHighlighter highlightNow];
        [_selectionHighlighter setActive:NO];
    }
}

- (BOOL)openProjectNodeInEditor:(PCProjectNode *)node
{
    if (node == nil)
        return NO;

    NSString *path = [node path];

    if (_editorDocument != nil &&
        [[_editorDocument path] isEqualToString:path]) {
        return YES;
    }

    if (![self prepareToAbandonEditorChanges])
        return NO;

    NSError *error = nil;

    PCSourceDocument *document =
        [[[PCSourceDocument alloc]
            initWithPath:path
           workspaceRoot:[_workspace rootPath]
                   error:&error] autorelease];

    if (document == nil) {
        [self clearEditor];
        [self setEditorHasVisibleContent:YES];
        _loadingEditorText = YES;
        [_editorTextView setString:
            [NSString stringWithFormat:
                @"Pantheon Code cannot edit this navigator item as text.\n\n%@",
                (error != nil
                    ? [error localizedDescription]
                    : @"Unsupported source file.")]];
        [_editorTextView setSelectedRange:NSMakeRange(0,0)];
        _loadingEditorText = NO;

        [_editorTextView setEditable:NO];
        [_editorPathLabel setStringValue:
            [NSString stringWithFormat:
                @"%@ — not editable as text",
                [path lastPathComponent]]];
        [_syntaxHighlighter setDocumentPath:nil];
        [_syntaxHighlighter highlightNow];
        [_selectionHighlighter setActive:NO];
        return YES;
    }

    [_editorDocument release];
    _editorDocument = [document retain];
    [self setEditorHasVisibleContent:YES];
    _editorDiskChanged = NO;
    [_editorLineNumberRuler clearAllMarkers];

    _loadingEditorText = YES;
    [_editorTextView setString:[_editorDocument text]];
    [[_editorTextView undoManager] removeAllActions];
    [_editorTextView setSelectedRange:NSMakeRange(0, 0)];
    _loadingEditorText = NO;

    [self configureEditorServicesForCurrentDocument];
    [_editorTextView scrollRangeToVisible:NSMakeRange(0, 0)];
    [_editorLineNumberRuler refreshLineCache];
    [self updateProblemMarkersForOpenDocument];
    [self updateDebuggerMarkersForOpenDocument];
    [self updateEditorChrome];
    [_projectOutlineView setNeedsDisplay:YES];
    return YES;
}

- (void)clearEditor
{
    [_editorDocument release];
    _editorDocument = nil;
    _editorDiskChanged = NO;
    [[self window] setDocumentEdited:NO];

    _loadingEditorText = YES;
    [_editorTextView setString:@""];
    [[_editorTextView undoManager] removeAllActions];
    [_editorTextView setSelectedRange:NSMakeRange(0,0)];
    _loadingEditorText = NO;

    [_editorTextView setEditable:NO];
    [self setEditorHasVisibleContent:NO];
    [_syntaxHighlighter setDocumentPath:nil];
    [_syntaxHighlighter highlightNow];
    [_selectionHighlighter setActive:NO];
    [_editorPathLabel setStringValue:@"No source file selected"];
    [_editorLoadEntireFileButton setHidden:YES];
    [_editorGoToLineField setStringValue:@""];
    [_editorLineNumberRuler clearAllMarkers];
    [_editorLineNumberRuler refreshLineCache];
    [self updateEditorStatus];
}

- (void)updateEditorChrome
{
    [[self window] setDocumentEdited:(_editorDocument != nil && [_editorDocument isModified])];
    if (_editorDocument == nil) {
        [_editorPathLabel setStringValue:@"No source file selected"];
        [_editorLoadEntireFileButton setHidden:YES];
        return;
    }

    NSString *path = [_editorDocument path];
    NSString *relative = path;
    NSString *root = [_workspace rootPath];

    if ([path hasPrefix:
            [root stringByAppendingString:@"/"]]) {
        relative =
            [path substringFromIndex:
                [root length] + 1];
    }

    NSString *modified =
        ([_editorDocument isModified] ? @" • Modified" : @"");
    NSString *diskChanged =
        (_editorDiskChanged ? @" • Disk changed" : @"");
    NSString *readOnly =
        (![_editorDocument isWritable] ? @" • Read only" : @"");

    BOOL previewOnly =
        ([_editorDocument isLargeFile] &&
         ![_editorDocument isFullyLoaded]);

    if (previewOnly) {
        double megabytes =
            ((double)[_editorDocument fileSize] /
             (1024.0 * 1024.0));

        [_editorPathLabel setStringValue:
            [NSString stringWithFormat:
                @"%@ — Large file %.1f MB • preview only • read only",
                relative,
                megabytes]];
    } else {
        [_editorPathLabel setStringValue:
            [NSString stringWithFormat:
                @"%@ — %lu lines%@%@%@",
                relative,
                (unsigned long)[_editorLineNumberRuler lineCount],
                modified,
                diskChanged,
                readOnly]];
    }

    [_editorLoadEntireFileButton setHidden:!previewOnly];
    [_editorLoadEntireFileButton setEnabled:previewOnly];

    [self updateEditorStatus];
    [_projectOutlineView setNeedsDisplay:YES];
}

- (void)updateEditorStatus
{
    if (_editorDocument == nil ||
        _editorLineNumberRuler == nil) {
        [_editorStatusLabel setStringValue:
            @"Ln —, Col —  •  Spaces: 4"];
        [_editorGoToLineField setEnabled:NO];
        return;
    }

    NSRange selection = [_editorTextView selectedRange];
    NSUInteger characterIndex = selection.location;
    NSUInteger textLength = [[_editorTextView string] length];

    if (characterIndex > textLength)
        characterIndex = textLength;

    NSUInteger lineNumber =
        [_editorLineNumberRuler
            lineNumberForCharacterIndex:characterIndex];

    NSUInteger lineStart =
        [_editorLineNumberRuler
            characterIndexForLineNumber:lineNumber];

    NSUInteger column = 1;
    NSUInteger tabWidth = 4;
    BOOL usesSpaces = YES;

    if ([_editorTextView
            isKindOfClass:[PCSourceTextView class]]) {
        PCSourceTextView *sourceTextView =
            (PCSourceTextView *)_editorTextView;

        tabWidth = [sourceTextView editorTabWidth];
        usesSpaces = [sourceTextView indentUsesSpaces];
        column =
            [sourceTextView
                visualColumnForCharacterIndex:characterIndex] + 1;
    } else if (lineStart != NSNotFound &&
               characterIndex >= lineStart) {
        column = (characterIndex - lineStart) + 1;
    }

    [_editorStatusLabel setStringValue:
        [NSString stringWithFormat:
            @"Ln %lu, Col %lu  •  %@: %lu",
            (unsigned long)lineNumber,
            (unsigned long)column,
            (usesSpaces ? @"Spaces" : @"Tab width"),
            (unsigned long)tabWidth]];

    [_editorGoToLineField setEnabled:YES];
    [_editorGoToLineField setStringValue:
        [NSString stringWithFormat:@"%lu",
            (unsigned long)lineNumber]];
}

- (void)textViewDidChangeSelection:(NSNotification *)notification
{
    if ([notification object] == _editorTextView) {
        [self updateEditorStatus];
        [_selectionHighlighter refreshHighlight];
    }
}

- (void)textDidChange:(NSNotification *)notification
{
    if ([notification object] == _agentPromptField) { [self resizeComposer]; return; }
    if (_loadingEditorText ||
        [notification object] != _editorTextView ||
        _editorDocument == nil ||
        [_syntaxHighlighter isApplyingHighlight]) {
        return;
    }

    [_editorDocument markModified];
    PCEditorMarkCoordinatesStale(self,[_workspace rootPath],[_editorDocument path]);
    [_editorLineNumberRuler clearPrimaryMarkers];
    [_editorLineNumberRuler clearAgentFindingMarkers];
    [_editorLineNumberRuler setExecutionLineNumber:0];
    [_searchQueue cancelAllOperations];
    [_activeProjectSearchOperation cancel];
    [_activeProjectSearchOperation release]; _activeProjectSearchOperation=nil;
    [_projectSearchPane clearResults];
    [_syntaxHighlighter scheduleHighlight];
    [_selectionHighlighter refreshHighlight];
    [self updateEditorChrome];
    [_editorStatusLabel setStringValue:@"Source changed; diagnostic and execution locations are unavailable. Breakpoints refer to saved source lines."];
}

- (void)updateXcodePresenceIndicator
{
    BOOL running = (_xcodePresenceMonitor != nil &&
                    [_xcodePresenceMonitor isXcodeRunning]);

    if (_xcodeStatusView != nil)
        [_xcodeStatusView setHidden:!running];

    if (_xcodeStatusLabel != nil) {
        [_xcodeStatusLabel setStringValue:
            (running ? @"Xcode Running" : @"")];
    }
}

- (NSString *)w33ConfigureObserverSlot:(id *)slot enabled:(BOOL)enabled port:(unsigned short)port loopbackOnly:(BOOL)loopbackOnly accessCode:(NSString *)accessCode exportPermitted:(BOOL)exportPermitted label:(NSString *)label
{
    PCRemoteObserverServer *server=(PCRemoteObserverServer *)*slot;
    if (enabled && server!=nil && [server isRunning] && [server isLoopbackOnly]==loopbackOnly && [server matchesAccessCode:accessCode]) {
        [server setExportPermitted:exportPermitted];
        if (!loopbackOnly) [server setControlTarget:self];
        return nil;
    }
    if (server!=nil) { *slot=nil; [server stop]; [server release]; }
    if (!enabled) return nil;
    server=[[PCRemoteObserverServer alloc] initWithPort:port accessCode:accessCode loopbackOnly:loopbackOnly];
    if (server==nil) return [NSString stringWithFormat:@"%@ observer could not be created.",label];
    *slot=server;
    [server setExportPermitted:exportPermitted];
    if (!loopbackOnly) [server setControlTarget:self];   /* W35: LAN control (Send, Stop) */
    if (![server start]) {
        NSString *reason=[NSString stringWithFormat:@"%@ observer: %@",label,([server lastError]!=nil?[server lastError]:@"unable to start")];
        *slot=nil; [server stop]; [server release];
        return reason;
    }
    return nil;
}

- (void)configureRemoteObserverFromPreferences
{
    NSUserDefaults *defaults=[NSUserDefaults standardUserDefaults];
    BOOL lanEnabled=[defaults boolForKey:PCRemoteObserverEnabledDefaultsKey];
    BOOL internetEnabled=[defaults boolForKey:PCNgrokRemoteAccessEnabledDefaultsKey];
    BOOL enabled=(lanEnabled || internetEnabled);
    BOOL exportPermitted=[defaults boolForKey:PCRemoteObserverExportEnabledDefaultsKey];
    NSString *accessCode=(enabled?[PCPreferencesWindowController remoteObserverAccessCode]:nil);
    NSString *lanError=nil, *loopbackError=nil, *error=nil;
    if (enabled && [accessCode length]<8U) {
        [self w33ConfigureObserverSlot:&_remoteObserverServer enabled:NO port:PCRemoteObserverDefaultPort loopbackOnly:NO accessCode:nil exportPermitted:NO label:@"Local network"];
        [self w33ConfigureObserverSlot:&_remoteLoopbackObserverServer enabled:NO port:PCRemoteObserverLoopbackPort loopbackOnly:YES accessCode:nil exportPermitted:NO label:@"This Mac"];
        error=@"The observer password is unavailable in Keychain. Unlock Keychain or save a new password in Preferences.";
    } else {
        lanError=[self w33ConfigureObserverSlot:&_remoteObserverServer enabled:lanEnabled port:PCRemoteObserverDefaultPort loopbackOnly:NO accessCode:accessCode exportPermitted:exportPermitted label:@"Local network"];
        loopbackError=[self w33ConfigureObserverSlot:&_remoteLoopbackObserverServer enabled:enabled port:PCRemoteObserverLoopbackPort loopbackOnly:YES accessCode:accessCode exportPermitted:exportPermitted label:@"This Mac"];
        if (lanError!=nil && loopbackError!=nil) error=[NSString stringWithFormat:@"%@ %@",lanError,loopbackError];
        else error=(lanError!=nil?lanError:loopbackError);
    }
    [[NSNotificationCenter defaultCenter] postNotificationName:PCRemoteObserverStatusDidChangeNotification object:self
        userInfo:[NSDictionary dictionaryWithObject:(error!=nil?error:@"") forKey:@"error"]];
    if (_remoteObserverServer!=nil || _remoteLoopbackObserverServer!=nil) [self publishRemoteObserverSnapshot];
}

- (void)configureRemoteInternetAccessFromPreferences
{
    NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
    BOOL enabled = [defaults boolForKey:PCNgrokRemoteAccessEnabledDefaultsKey];
    NSString *authtoken = [PCPreferencesWindowController ngrokAuthtoken];
    NSString *requestedURL = [defaults stringForKey:PCNgrokRequestedURLDefaultsKey];
    BOOL localReady = (_remoteLoopbackObserverServer != nil &&
        [(PCRemoteObserverServer *)_remoteLoopbackObserverServer isRunning]);

    if (!enabled || !localReady || [authtoken length] == 0U) {
        if (_remoteNgrokConnector != nil) {
            PCNgrokConnector *retired;
            @synchronized(self) { retired=_remoteNgrokConnector; _remoteNgrokConnector=nil; }
            [retired stop]; [retired release];
        }
        [defaults removeObjectForKey:PCNgrokRemoteURLDefaultsKey];
        [defaults synchronize];
        if (enabled) {
            NSString *reason = (!localReady
                ? @"Internet access cannot start because the local observer listener is not running."
                : @"Internet access cannot start because the ngrok authtoken is unavailable in Keychain.");
            [[NSNotificationCenter defaultCenter]
                postNotificationName:PCRemoteObserverStatusDidChangeNotification
                              object:self
                            userInfo:[NSDictionary dictionaryWithObject:reason forKey:@"error"]];
        }
        return;
    }

    if (_remoteNgrokConnector != nil &&
        [(PCNgrokConnector *)_remoteNgrokConnector matchesAuthtoken:authtoken
                                                          localHost:@"127.0.0.1"
                                                          localPort:(int)PCRemoteObserverLoopbackPort
                                                 requestedPublicURL:requestedURL]) {
        if ([(PCNgrokConnector *)_remoteNgrokConnector isRunning]) return;
    }

    if (_remoteNgrokConnector != nil) {
        PCNgrokConnector *retired;
        @synchronized(self) { retired=_remoteNgrokConnector; _remoteNgrokConnector=nil; }
        [retired stop]; [retired release];
        [defaults removeObjectForKey:PCNgrokRemoteURLDefaultsKey];
        [defaults synchronize];
    }

    PCNgrokConnector *connector = [[PCNgrokConnector alloc]
        initWithAuthtoken:authtoken
                localHost:@"127.0.0.1"
                localPort:(int)PCRemoteObserverLoopbackPort
       requestedPublicURL:requestedURL];
    @synchronized(self) { _remoteNgrokConnector = connector; }
    if (![connector start]) {
        NSLog(@"Pantheon Remote Observer: ngrok connector could not start.");
        @synchronized(self) { _remoteNgrokConnector = nil; }
        [connector stop]; [connector release];
        [defaults removeObjectForKey:PCNgrokRemoteURLDefaultsKey];
        [defaults synchronize];
        [[NSNotificationCenter defaultCenter]
            postNotificationName:PCRemoteObserverStatusDidChangeNotification
                          object:self
                        userInfo:[NSDictionary dictionaryWithObject:
                            @"The ngrok connector could not start. Check the local listener and Internet-access settings."
                                                             forKey:@"error"]];
    }
}

- (BOOL)ownsEnabledNgrokConnector:(id)connector
{
    BOOL current;
    @synchronized(self) { current=(connector!=nil && connector==_remoteNgrokConnector); }
    return current && [[NSUserDefaults standardUserDefaults] boolForKey:PCNgrokRemoteAccessEnabledDefaultsKey];
}

- (void)ngrokConnectorDidChange:(NSNotification *)notification
{
    PCNgrokConnector *connector = (PCNgrokConnector *)[notification object];
    NSDictionary *update;
    NSString *url, *status, *error;
    BOOL connected;
    if (![self ownsEnabledNgrokConnector:connector]) return;
    @synchronized(connector) {
        url=[connector publicURL]; status=[connector statusText]; error=[connector lastError];
        connected=[connector isConnected];
        update = [NSDictionary dictionaryWithObjectsAndKeys:
            self, @"owner", connector, @"connector", (url != nil ? url : @""), @"url",
            (status != nil ? status : @""), @"status", (error != nil ? error : @""), @"error",
            [NSNumber numberWithBool:connected], @"connected", nil];
    }
    [self performSelectorOnMainThread:@selector(applyNgrokConnectorUpdate:)
                           withObject:update
                        waitUntilDone:NO];
}

- (void)applyNgrokConnectorUpdate:(NSDictionary *)update
{
    NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
    if (![update isKindOfClass:[NSDictionary class]] || [update objectForKey:@"owner"]!=self ||
        ![self ownsEnabledNgrokConnector:[update objectForKey:@"connector"]]) return;
    NSString *url = [update objectForKey:@"url"];
    BOOL connected = [[update objectForKey:@"connected"] boolValue];
    /* The published address is a connected-session fact, not a cached promise.
     * Keep the separately configured requested address intact. */
    if (connected && [url isKindOfClass:[NSString class]] && [url length] > 0U)
        [defaults setObject:url forKey:PCNgrokRemoteURLDefaultsKey];
    else
        [defaults removeObjectForKey:PCNgrokRemoteURLDefaultsKey];
    [defaults synchronize];
    if ([self ownsEnabledNgrokConnector:[update objectForKey:@"connector"]]) {
        NSDictionary *relay = [NSDictionary dictionaryWithObjectsAndKeys:
            [update objectForKey:@"url"], @"url", [update objectForKey:@"status"], @"status",
            [update objectForKey:@"error"], @"error", [update objectForKey:@"connected"], @"connected", nil];
        [[NSNotificationCenter defaultCenter] postNotificationName:PCRemoteObserverStatusDidChangeNotification object:self
            userInfo:[NSDictionary dictionaryWithObject:relay forKey:@"ngrok_update"]];
    }
}

/* ---------------------------------------------------------------- the one projection of canonical state
 * Everything the window and the Remote Observer show about execution, dependencies, the scientific outcome, resource totals and
 * late returns is computed HERE from [conductor presenter canonicalProjection] (the arbiter's immutable snapshot, the lineage resource
 * ledger's own summary and the durable ENDLATE records). It is a one-way projection (UI-02): no value of this dictionary, of
 * the Observer snapshot or of any control is ever passed back to the conductor presenter or an owner. The text comes from the pure
 * formatter in PCExecutionPresentation.c. Preflight / "no lineage" render as PREFLIGHT, which is not an execution state. */
- (NSDictionary *)canonicalPresentationValues
{
    NSMutableDictionary *values = [NSMutableDictionary dictionary];
    NSDictionary *projection = [[_agentPresentationState objectForKey:@"_l16_snapshot"] objectForKey:@"_l16_canonical"];
    char text[2048];
    int state = (int)PCUIStateNone;
    unsigned int outstanding = 0U;
    unsigned int surviving = 0U;
    unsigned int stagnation = 0U;
    NSArray *dependencies = nil;
    NSArray *requirements = nil;
    NSArray *late = nil;
    NSDictionary *resources = nil;
    NSMutableArray *lines = nil;
    NSEnumerator *enumerator = nil;
    NSDictionary *item = nil;

    if (PCAgentSelection(_conductorPresenter, [_agentPresentationState objectForKey:@"_l16_snapshot"]) != nil &&
        (![projection isKindOfClass:[NSDictionary class]] || ![[projection objectForKey:@"has_lineage"] boolValue] ||
         ![[projection objectForKey:@"task_identifier"] isEqual:[[_agentPresentationState objectForKey:@"_l16_snapshot"] objectForKey:@"task_identifier"]] ||
         ![[projection objectForKey:@"state_code"] isKindOfClass:[NSNumber class]] ||
         CFGetTypeID((CFTypeRef)[projection objectForKey:@"state_code"]) == CFBooleanGetTypeID() ||
         CFNumberIsFloatType((CFNumberRef)[projection objectForKey:@"state_code"]) ||
         [[projection objectForKey:@"state_code"] intValue] < (int)PCUIStateRunning ||
         [[projection objectForKey:@"state_code"] intValue] > (int)PCUIStateEnded)) {
        [values setObject:@"UNAVAILABLE" forKey:@"task_state"];
        [values setObject:@"Execution state unavailable" forKey:@"execution_headline"];
        return values;
    }
    if (![projection isKindOfClass:[NSDictionary class]])
        projection = [NSDictionary dictionary];
    if ([[projection objectForKey:@"has_lineage"] boolValue]) {
        state = [[projection objectForKey:@"state_code"] intValue];
        outstanding = [[projection objectForKey:@"outstanding_count"] unsignedIntValue];
        surviving = [[projection objectForKey:@"surviving_causes"] unsignedIntValue];
        stagnation = [[projection objectForKey:@"stagnation_causes"] unsignedIntValue];
        dependencies = [projection objectForKey:@"dependencies"];
        requirements = [projection objectForKey:@"requirements"];
    }
    late = [projection objectForKey:@"late_returns"];
    resources = [projection objectForKey:@"resources"];

    /* D17-08: the task identity shown and exported is the conductor presenter's own, never a presentation copy. */
    if ([[projection objectForKey:@"task_identifier"] isKindOfClass:[NSString class]])
        [values setObject:PCRemoteObserverBoundedText([projection objectForKey:@"task_identifier"], 128U) forKey:@"task_identifier"];
    /* D17-04 / D17-15 (UI-04, UI-05): frontier and outstanding ACQ/Test requests come ONLY from the Binary Lab owner
     * projection (BL-07, EP-07).  Nothing here is inferred from tool names, tool arguments or prose. */
    {
        NSDictionary *scientific = [projection objectForKey:@"scientific"];
        NSDictionary *frontier = ([scientific isKindOfClass:[NSDictionary class]] ? [scientific objectForKey:@"frontier"] : nil);
        NSDictionary *outstandingRequests = ([scientific isKindOfClass:[NSDictionary class]] ? [scientific objectForKey:@"outstanding_requests"] : nil);
        NSArray *keys = [NSArray arrayWithObjects:@"runnable_local_gap_ids", @"runnable_external_gap_ids", @"dependency_bound_gap_ids", nil];
        NSEnumerator *keyEnumerator = [keys objectEnumerator];
        NSString *key = nil;
        if ([frontier isKindOfClass:[NSDictionary class]]) {
            while ((key = [keyEnumerator nextObject]) != nil) {
                NSArray *ids = [frontier objectForKey:key];
                if ([ids isKindOfClass:[NSArray class]])
                    [values setObject:ids forKey:[@"frontier_" stringByAppendingString:key]];
            }
            if ([frontier objectForKey:@"independent_runnable_work"] != nil)
                [values setObject:[NSNumber numberWithBool:[[frontier objectForKey:@"independent_runnable_work"] boolValue]]
                           forKey:@"frontier_independent_runnable_work"];
        }
        if ([outstandingRequests isKindOfClass:[NSDictionary class]]) {
            if ([[outstandingRequests objectForKey:@"evidence_request"] isKindOfClass:[NSString class]])
                [values setObject:[outstandingRequests objectForKey:@"evidence_request"] forKey:@"outstanding_acquisition_request"];
            if ([[outstandingRequests objectForKey:@"user_test_request"] isKindOfClass:[NSString class]])
                [values setObject:[outstandingRequests objectForKey:@"user_test_request"] forKey:@"outstanding_user_test_request"];
        }
    }

    /* G5C16 amend-contract §7.2 / amend-final M1.2: an ENDED task whose VERIFIED_BUILD requirement is UNSATISFIABLE is
     * presented with its basis (never as verified).  The basis is the canonical requirement's own field. */
    {
        NSString *unverifiedBuildBasis = nil;
        NSEnumerator *requirementEnumerator = [requirements objectEnumerator];
        NSDictionary *requirement = nil;
        while (unverifiedBuildBasis == nil && (requirement = [requirementEnumerator nextObject]) != nil) {
            if (![requirement isKindOfClass:[NSDictionary class]]) continue;
            if ([[requirement objectForKey:@"kind"] isEqual:@"VERIFIED_BUILD"] &&
                [[requirement objectForKey:@"status_name"] isEqual:@"UNSATISFIABLE"] &&
                [[requirement objectForKey:@"basis"] isKindOfClass:[NSString class]])
                unverifiedBuildBasis = [requirement objectForKey:@"basis"];
        }
        (void)pc_xp_headline(state,
            [[projection objectForKey:@"primary_code"] intValue], [[projection objectForKey:@"interruption_code"] intValue],
            surviving, stagnation, (unverifiedBuildBasis != nil ? [unverifiedBuildBasis UTF8String] : NULL),
            text, sizeof(text));
        if (unverifiedBuildBasis != nil)
            [values setObject:unverifiedBuildBasis forKey:@"unverified_build_basis"];
    }
    NSString *headline=(([[projection objectForKey:@"state_name"] isEqual:@"ENDED"] && [[projection objectForKey:@"reason_name"] isEqual:@"USER"]) ? @"Ended by you" : [NSString stringWithUTF8String:text]);
    if ([[projection objectForKey:@"supervision_settlement_pending"] boolValue])
        headline=[headline stringByAppendingString:@" — waiting for operation settlement"];
    [values setObject:headline forKey:@"execution_headline"];
    [values setObject:[NSString stringWithUTF8String:pc_xp_state_name(state)] forKey:@"execution_state"];
    /* D17-07 (UI-01): the header state and the active/terminal flags are derived from the canonical state only. */
    [values setObject:[NSString stringWithUTF8String:pc_xp_state_name(state)] forKey:@"task_state"];
    [values setObject:[NSNumber numberWithBool:(state == (int)PCUIStateRunning)] forKey:@"is_active"];
    [values setObject:[NSNumber numberWithBool:(state == (int)PCUIStateEnded)] forKey:@"is_terminal"];
    [values setObject:[NSNumber numberWithBool:(state != (int)PCUIStateNone)] forKey:@"has_lineage"];
    (void)pc_xp_pending_causes(surviving, stagnation, text, sizeof(text));
    [values setObject:[NSString stringWithUTF8String:text] forKey:@"pending_causes"];
    /* G5C16 R7 (mechanisms §3.7): the pending RESOURCE_BOUND capacity is the canonical fact's capacity_id. */
    {
        id capacityName = [projection objectForKey:@"resource_bound_capacity_id"];
        int capacity = ([capacityName isKindOfClass:[NSString class]]
            ? pc_xp_capacity_from_name([(NSString *)capacityName UTF8String]) : (int)PC_XP_CAP_NONE);
        (void)pc_xp_resume_note(state, surviving, stagnation, capacity, text, sizeof(text));
        if ([capacityName isKindOfClass:[NSString class]])
            [values setObject:capacityName forKey:@"resource_bound_capacity_id"];
    }
    [values setObject:(([[projection objectForKey:@"state_name"] isEqual:@"ENDED"] && [[projection objectForKey:@"reason_name"] isEqual:@"USER"]) ? @"Send a new nonempty message to re-enter this investigation." : [NSString stringWithUTF8String:text]) forKey:@"resume_note"];
    if (([[projection objectForKey:@"state_name"] isEqual:@"ENDED"] && [[projection objectForKey:@"reason_name"] isEqual:@"USER"])) [values setObject:@"" forKey:@"blocking_note"];
    else if ([[projection objectForKey:@"has_lineage"] boolValue] && ![[projection objectForKey:@"pending_coverage_known"] boolValue])
        [values setObject:@"The full pending dependency set is unavailable; listed dependencies are only known members." forKey:@"blocking_note"];
    else {
        (void)pc_xp_blocking_note(state, outstanding, text, sizeof(text));
        [values setObject:[NSString stringWithUTF8String:text] forKey:@"blocking_note"];
        [values setObject:[NSNumber numberWithUnsignedInt:outstanding] forKey:@"outstanding_dependency_count"];
    }
    if ([[projection objectForKey:@"reason_name"] isEqual:@"HOST_DEFECT"]) {
        id detail=[projection objectForKey:@"pause_detail"];
        if ([detail isKindOfClass:[NSString class]] && [detail length]>0U) {
            NSString *existing=[values objectForKey:@"blocking_note"];
            [values setObject:([existing length]>0U ? [NSString stringWithFormat:@"%@\nHost diagnostic: %@",existing,detail] : [NSString stringWithFormat:@"Host diagnostic: %@",detail]) forKey:@"blocking_note"];
        }
    }
    /* The scientific outcome is its OWN field (UI-01): it is never derived from the execution state or from prose. */
    /* Rev5 closure S5 (F8-001/W1-07-011): the window and the Remote Observer show the user vocabulary the chat uses (Charter Q3). */
    {
        id observed=[projection objectForKey:@"scientific_outcome_code"]; int code=-1;
        if ([observed isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)observed)!=CFBooleanGetTypeID() &&
            !CFNumberIsFloatType((CFNumberRef)observed) && [observed longLongValue]>=0 && [observed longLongValue]<=3)
            code=[observed intValue];
        [values setObject:[NSString stringWithUTF8String:pc_xp_scientific_outcome_user_name(code)] forKey:@"scientific_outcome"];
    }

    lines = [NSMutableArray array];
    enumerator = [dependencies objectEnumerator];
    while ((item = [enumerator nextObject]) != nil) {
        NSString *identifier = [item objectForKey:@"identifier"];
        NSString *scope = [item objectForKey:@"dependent_scope"];
        (void)pc_xp_dependency_line([[item objectForKey:@"kind"] intValue], [[item objectForKey:@"owner_state"] intValue],
            ([identifier isKindOfClass:[NSString class]] ? [identifier UTF8String] : ""),
            ([scope isKindOfClass:[NSString class]] ? [scope UTF8String] : ""), text, sizeof(text));
        NSString *line=[NSString stringWithUTF8String:text];
        if ([[item objectForKey:@"partial_returns"] unsignedIntValue]>0U)
            line=[line stringByAppendingString:@" (partial return retained)"];
        [lines addObject:line];
    }
    if ([[projection objectForKey:@"global_wait_identifier"] isKindOfClass:[NSString class]] && [[projection objectForKey:@"global_wait_identifier"] length]>0U)
        [lines addObject:[NSString stringWithFormat:@"Selected global wait: %@", [projection objectForKey:@"global_wait_identifier"]]];
    [values setObject:lines forKey:@"dependency_lines"];

    lines = [NSMutableArray array];
    enumerator = [requirements objectEnumerator];
    while ((item = [enumerator nextObject]) != nil) {
        NSString *name = [item objectForKey:@"status_name"];
        NSString *question = [item objectForKey:@"question"];
        NSString *basis = [item objectForKey:@"basis"];
        NSString *kind = [item objectForKey:@"kind"];
        /* G5C16: an UNSATISFIABLE requirement shows its basis (VERIFIED_BUILD: BUILD_CAPABILITY_UNAVAILABLE:... /
         * BUILD_FAILED_WRITES_NOT_AUTHORISED:...). */
        if ([kind isKindOfClass:[NSString class]] && [basis isKindOfClass:[NSString class]] && [basis length] > 0U)
            [lines addObject:[NSString stringWithFormat:@"[%@] %@: %@ (%@)",
                ([name isKindOfClass:[NSString class]] ? name : @"OPEN"), kind,
                ([question isKindOfClass:[NSString class]] ? question : @""), basis]];
        else
            [lines addObject:[NSString stringWithFormat:@"[%@] %@",
                ([name isKindOfClass:[NSString class]] ? name : @"OPEN"),
                ([question isKindOfClass:[NSString class]] ? question : @"")]];
    }
    [values setObject:lines forKey:@"requirement_lines"];

    lines = [NSMutableArray array];
    enumerator = [late objectEnumerator];
    while ((item = [enumerator nextObject]) != nil) {
        NSString *identifier = [item objectForKey:@"dependency_id"];
        (void)pc_xp_late_return_line([[item objectForKey:@"ordinal"] unsignedLongValue],
            ([identifier isKindOfClass:[NSString class]] ? [identifier UTF8String] : ""), text, sizeof(text));
        [lines addObject:[NSString stringWithUTF8String:text]];
    }
    [values setObject:lines forKey:@"late_return_lines"];

    if ([resources isKindOfClass:[NSDictionary class]]) {
        id rawUsage = [resources objectForKey:@"usage"], rawBounds = [resources objectForKey:@"usage_is_lower_bound"];
        NSDictionary *usage = ([rawUsage isKindOfClass:[NSDictionary class]] ? rawUsage : nil);
        NSDictionary *bounds = ([rawBounds isKindOfClass:[NSDictionary class]] ? rawBounds : nil);
        id tokenBound = [bounds objectForKey:@"tokens"];
        BOOL observationsUnknown=[[resources objectForKey:@"resource_observation_unknown"] boolValue];
        if (![bounds isKindOfClass:[NSDictionary class]] || ![tokenBound isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)tokenBound)!=CFBooleanGetTypeID()) observationsUnknown=YES;
        if (![usage isKindOfClass:[NSDictionary class]] || ![[usage objectForKey:@"committed_turns"] isKindOfClass:[NSNumber class]] ||
            ![[usage objectForKey:@"tokens"] isKindOfClass:[NSNumber class]] || ![[usage objectForKey:@"active_ms"] isKindOfClass:[NSNumber class]] ||
            ![[resources objectForKey:@"provider_attempts_tokens_unmeasured"] isKindOfClass:[NSNumber class]] ||
            ![[resources objectForKey:@"active_intervals_lower_bound"] isKindOfClass:[NSNumber class]]) observationsUnknown=YES;
        unsigned long long turns = [[usage objectForKey:@"committed_turns"] unsignedLongLongValue];
        unsigned long long tokens = [[usage objectForKey:@"tokens"] unsignedLongLongValue];
        unsigned long long cost = [[usage objectForKey:@"cost_micros"] unsignedLongLongValue];
        unsigned long long activeMs = [[usage objectForKey:@"active_ms"] unsignedLongLongValue];
        (void)pc_xp_resource_line(turns, tokens, cost, activeMs,
            [[resources objectForKey:@"provider_attempts_consumption_unreported"] unsignedLongLongValue],
            [[resources objectForKey:@"active_intervals_lower_bound"] unsignedLongLongValue],
            [[resources objectForKey:@"provider_attempts_tokens_unmeasured"] unsignedLongLongValue],
            [[resources objectForKey:@"provider_attempts_cost_unmeasured"] unsignedLongLongValue], text, sizeof(text));
        {
            id attempts=[resources objectForKey:@"provider_attempts"];
            NSString *attemptText;
            id input=[resources objectForKey:@"input_tokens"], output=[resources objectForKey:@"output_tokens"];
            id inputMissing=[resources objectForKey:@"input_tokens_unmeasured_attempts"], outputMissing=[resources objectForKey:@"output_tokens_unmeasured_attempts"];
            BOOL inputUnknown=(![inputMissing isKindOfClass:[NSNumber class]] || [inputMissing unsignedLongLongValue]>0ULL || observationsUnknown), outputUnknown=(![outputMissing isKindOfClass:[NSNumber class]] || [outputMissing unsignedLongLongValue]>0ULL || observationsUnknown);
            NSString *inputText=([input isKindOfClass:[NSNumber class]] && [inputMissing isKindOfClass:[NSNumber class]]
                ? [NSString stringWithFormat:@"%@%llu%@", (inputUnknown || [input unsignedLongLongValue]==ULLONG_MAX ? @"at least " : @""), [input unsignedLongLongValue], (inputUnknown ? @" (some observations unavailable)" : @"")] : @"not available");
            NSString *outputText=([output isKindOfClass:[NSNumber class]] && [outputMissing isKindOfClass:[NSNumber class]]
                ? [NSString stringWithFormat:@"%@%llu%@", (outputUnknown || [output unsignedLongLongValue]==ULLONG_MAX ? @"at least " : @""), [output unsignedLongLongValue], (outputUnknown ? @" (some observations unavailable)" : @"")] : @"not available");
            NSDictionary *costs=[resources objectForKey:@"calculated_expenditure"];
            NSNumber *unmeasured=[resources objectForKey:@"expenditure_unmeasured_attempts"];
            NSMutableArray *costParts=[NSMutableArray array]; NSEnumerator *ce;
            if ([costs isKindOfClass:[NSDictionary class]]) {
                ce=[[[costs allKeys] sortedArrayUsingSelector:@selector(compare:)] objectEnumerator]; NSString *currency;
                while ((currency=[ce nextObject])!=nil) [costParts addObject:[NSString stringWithFormat:@"%@ %@",currency,[costs objectForKey:currency]]];
            }
            NSString *costText=([costParts count]>0U ? [costParts componentsJoinedByString:@", "] : @"unknown (no priced usage)");
            NSString *costNote=([unmeasured isKindOfClass:[NSNumber class]] && [unmeasured unsignedLongLongValue]>0ULL
                ? [NSString stringWithFormat:@"; %llu attempt(s) have unknown pricing or usage",[unmeasured unsignedLongLongValue]] : @"");
            if (observationsUnknown) costNote=[costNote stringByAppendingString:@"; some resource observations are unavailable"];
            NSString *knownLine=([[usage objectForKey:@"tokens"] isKindOfClass:[NSNumber class]] && [[usage objectForKey:@"active_ms"] isKindOfClass:[NSNumber class]] && [[resources objectForKey:@"provider_attempts_tokens_unmeasured"] isKindOfClass:[NSNumber class]] && [[resources objectForKey:@"active_intervals_lower_bound"] isKindOfClass:[NSNumber class]]) ? [NSString stringWithUTF8String:text] : @"Resource totals unavailable.";
            if (observationsUnknown) knownLine=[NSString stringWithFormat:@"Known subtotals: %@ Resource observations incomplete.",knownLine];
            attemptText=([attempts isKindOfClass:[NSNumber class]]
                ? [NSString stringWithFormat:@"%@%llu", (observationsUnknown || [attempts unsignedLongLongValue]==ULLONG_MAX ? @"at least " : @""), [attempts unsignedLongLongValue]] : @"unavailable");
            [values setObject:[NSString stringWithFormat:@"%@ Provider attempts: %@. Input tokens: %@. Output tokens: %@. Calculated expenditure using supplied prices: %@%@.", knownLine, attemptText, inputText, outputText, costText, costNote] forKey:@"resource_line"];
            /* Remote page: the calculated cost by currency, only when every attempt was priced and observed. */
            if ([costParts count]>0U && [costNote length]==0U) [values setObject:costs forKey:@"resource_cost"];
        }
        if (!observationsUnknown && [usage isKindOfClass:[NSDictionary class]]) {
            if ([[usage objectForKey:@"tokens"] isKindOfClass:[NSNumber class]] && [[resources objectForKey:@"provider_attempts_tokens_unmeasured"] isKindOfClass:[NSNumber class]] &&
                [[resources objectForKey:@"provider_attempts_tokens_unmeasured"] unsignedLongLongValue]==0ULL && ![tokenBound boolValue] && tokens!=ULLONG_MAX)
                [values setObject:[NSNumber numberWithUnsignedLongLong:tokens] forKey:@"resource_tokens"];
        }
    }
    return values;
}

/* UI-03 / UI-07: the Observer snapshot is a pure projection. Cumulative totals are the lineage resource ledger's; the "session"
 * figures are bounded live-progress counters of the CURRENT run and are labelled as such. Nothing here reads a task manifest. */
- (void)populateRemoteObserverCanonicalProjectionInSnapshot:(NSMutableDictionary *)snapshot
{
    if (![snapshot isKindOfClass:[NSMutableDictionary class]])
        return;

    [snapshot addEntriesFromDictionary:[self canonicalPresentationValues]];

    double sessionElapsed = 0.0;
    NSNumber *startNumber = [snapshot objectForKey:@"task_started_unix"];
    NSNumber *finishNumber = [snapshot objectForKey:@"task_finished_unix"];
    if ([startNumber isKindOfClass:[NSNumber class]]) {
        double end = ([finishNumber isKindOfClass:[NSNumber class]]
            ? [finishNumber doubleValue] : [[NSDate date] timeIntervalSince1970]);
        sessionElapsed = end - [startNumber doubleValue];
        if (sessionElapsed < 0.0) sessionElapsed = 0.0;
    }
    {
        NSArray *sourceKeys = [NSArray arrayWithObjects:@"turn_count", @"activity_count", nil];
        NSArray *targetKeys = [NSArray arrayWithObjects:@"session_turn_count", @"session_activity_count", nil];
        NSUInteger i;
        for (i = 0U; i < [sourceKeys count]; i++) {
            id count = [snapshot objectForKey:[sourceKeys objectAtIndex:i]];
            if ([count isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)count) != CFBooleanGetTypeID() &&
                !CFNumberIsFloatType((CFNumberRef)count) && [count longLongValue] >= 0)
                [snapshot setObject:count forKey:[targetKeys objectAtIndex:i]];
        }
    }
    if ([startNumber isKindOfClass:[NSNumber class]])
        [snapshot setObject:[NSNumber numberWithDouble:sessionElapsed] forKey:@"session_elapsed_seconds"];
}

- (NSDictionary *)w33RemoteConversation
{
    NSString *taskKey=[self w33VisibleTaskKey]; if (taskKey==nil) return [NSDictionary dictionary];
    NSTextStorage *storage=[_agentTextView textStorage]; NSMutableDictionary *events=[NSMutableDictionary dictionary]; NSMutableArray *order=[NSMutableArray array];
    NSUInteger length=[storage length], offset=(length>100000U?length-100000U:0U);
    NSString *partialID=(offset>0U ? [storage attribute:@"PCW33EventID" atIndex:offset effectiveRange:NULL] : nil);
    while (offset<length) {
        NSRange range; NSDictionary *attrs=[storage attributesAtIndex:offset longestEffectiveRange:&range inRange:NSMakeRange(offset,[storage length]-offset)];
        NSString *eventID=[attrs objectForKey:@"PCW33EventID"], *eventKey=[attrs objectForKey:@"PCW33TaskKey"], *role=[attrs objectForKey:PCConversationRoleAttribute], *kind=[attrs objectForKey:@"PCW33EventKind"];
        if (partialID!=nil && ![eventID isEqual:partialID]) partialID=nil;
        if (partialID==nil && [eventKey isEqual:taskKey] && [eventID isKindOfClass:[NSString class]] && ([role isKindOfClass:[NSString class]] || [kind isEqual:@"finding"])) {
            NSMutableDictionary *event=[events objectForKey:eventID];
            if (event==nil) { event=[NSMutableDictionary dictionaryWithObjectsAndKeys:[NSMutableString string],@"text",([kind isEqual:@"finding"]?@"finding":role),@"role",nil]; [events setObject:event forKey:eventID]; [order addObject:eventID]; }
            NSMutableString *text=[event objectForKey:@"text"]; if ([text length]<500U) {
                NSUInteger limit=MIN(range.length,500U-[text length]); NSString *all=[storage string];
                if (limit>0U && NSMaxRange(NSMakeRange(range.location,limit))<[all length]) {
                    unichar high=[all characterAtIndex:range.location+limit-1U], low=[all characterAtIndex:range.location+limit];
                    if (high>=0xD800U && high<=0xDBFFU && low>=0xDC00U && low<=0xDFFFU) limit--;
                }
                NSString *piece=[all substringWithRange:NSMakeRange(range.location,limit)];
                [text appendString:piece];
            }
        }
        if (range.length==0U) break; offset=NSMaxRange(range);
    }
    NSMutableArray *messages=[NSMutableArray array], *findings=[NSMutableArray array];
    NSUInteger first=([order count]>30U?[order count]-30U:0U), i;
    for (i=first;i<[order count];i++) {
        NSDictionary *event=[events objectForKey:[order objectAtIndex:i]]; NSString *role=[event objectForKey:@"role"], *text=PCRemoteObserverBoundedText([event objectForKey:@"text"],499U);
        if ([role isEqual:@"finding"]) [findings addObject:text];
        else [messages addObject:[NSDictionary dictionaryWithObjectsAndKeys:role,@"role",text,@"text",nil]];
    }
    return [NSDictionary dictionaryWithObjectsAndKeys:messages,@"conversation",findings,@"findings",nil];
}

/* 17 Dec (owner): "the web interface must reflect the investigation, rather than the life of the current desktop session".
 * The open task's conversation from its records (cached until the record folder gains an entry), its last 30 messages. */
- (NSArray *)w56RemoteRecordedConversation
{
    NSDictionary *snapshot=[_agentPresentationState objectForKey:@"_l16_snapshot"], *intent, *event;
    id lineage=[snapshot objectForKey:@"task_identifier"];
    NSString *history, *conductor, *key, *request=nil;
    NSArray *names, *followUps=nil; NSMutableArray *events, *messages; NSUInteger first, i;
    if (_workspace==nil || ![lineage isKindOfClass:[NSString class]] || [(NSString *)lineage length]==0U) return nil;
    history=[PCWorkspaceIdentity historyRootForWorkspaceRoot:[_workspace rootPath] error:NULL];
    if ([history length]==0U) return nil;
    conductor=[[[[history stringByAppendingPathComponent:@"Stage16"] stringByAppendingPathComponent:@"Lineages"] stringByAppendingPathComponent:lineage] stringByAppendingPathComponent:@"conductor"];
    names=[[NSFileManager defaultManager] contentsOfDirectoryAtPath:conductor error:NULL];
    {   /* only finished messages and decisions count, so a temporary file being renamed into one is never mistaken for it (Sol) */
        NSUInteger recorded=0U; NSString *name;
        for (name in names) if (([name hasPrefix:@"uin-"] && [name length]==8U) || ([name hasPrefix:@"decision-"] && [name hasSuffix:@"-json"])) recorded++;
        followUps=[PCConductorUIAdapter followUpsInHistoryRoot:history lineage:lineage];   /* 21 Dec: questions about a concluded one */
        key=[NSString stringWithFormat:@"%@\n%@\n%lu\n%lu",history,lineage,(unsigned long)recorded,(unsigned long)[followUps count]];
    }
    if ([key isEqual:_w56RecordedKey]) return _w56RecordedConversation;
    intent=[[[[PCLineageOwner alloc] initWithHistoryRoot:history] autorelease] intentForLineage:lineage revision:1UL];
    if ([[intent objectForKey:@"objective"] isKindOfClass:[NSString class]]) request=[intent objectForKey:@"objective"];
    events=[self w56RecordedEventsInHistory:history lineage:lineage request:request started:[NSDate distantPast] lastStepAnswers:YES];   /* with any follow-ups */
    messages=[NSMutableArray array];
    first=([events count]>30U ? [events count]-30U : 0U);
    for (i=first; i<[events count]; i++) {
        event=[events objectAtIndex:i];
        [messages addObject:[NSDictionary dictionaryWithObjectsAndKeys:[event objectForKey:@"who"],@"role",PCRemoteObserverBoundedText([event objectForKey:@"text"],499U),@"text",nil]];
    }
    [_w56RecordedConversation release]; _w56RecordedConversation=[messages copy];
    [_w56RecordedKey release]; _w56RecordedKey=(PCW56RecordsIncomplete ? nil : [key copy]);   /* nil: read again next time */
    return _w56RecordedConversation;
}

/* 17 Dec (owner): for an Investigation, the page's Findings, Focus and (when this session has seen no activity yet) Recent activity
 * come from the same records the Overview reads, so they are the same after quitting and reopening. */
- (void)w56AddInvestigationRecordsToRemoteSnapshot:(NSMutableDictionary *)snapshot
{
    id lineage=[snapshot objectForKey:@"task_identifier"];
    NSString *root=(_workspace!=nil ? [_workspace rootPath] : @""), *text;
    NSMutableArray *findings=[NSMutableArray array], *dated=[NSMutableArray array], *activity=[NSMutableArray array];
    NSEnumerator *e; NSDictionary *row, *focus; NSUInteger i;
    if ([[[_agentPresentationState objectForKey:@"_l16_snapshot"] objectForKey:@"task_class"] isEqual:@"CODING"] || ![lineage isKindOfClass:[NSString class]] ||
        _invSnapshot==nil || ![_invReadKey isEqual:[NSString stringWithFormat:@"%@\n%@",root,lineage]]) return;
    e=[[_invSnapshot objectForKey:@"findings"] objectEnumerator];
    while ((row=[e nextObject])!=nil) {
        NSString *claim=[row objectForKey:@"claim"], *status=[row objectForKey:@"status"];
        if (![claim isKindOfClass:[NSString class]] || [claim length]==0U) continue;
        [findings addObject:PCRemoteObserverBoundedText(([status isKindOfClass:[NSString class]] && [status length]>0U ? [NSString stringWithFormat:@"%@ (%@)",claim,status] : claim),499U)];
        if ([[row objectForKey:@"date"] isKindOfClass:[NSDate class]]) [dated addObject:[NSDictionary dictionaryWithObjectsAndKeys:[row objectForKey:@"date"],@"date",[@"Finding recorded: " stringByAppendingString:claim],@"text",nil]];
    }
    [snapshot setObject:findings forKey:@"findings"];
    e=[[_invSnapshot objectForKey:@"hypotheses"] objectEnumerator];
    while ((row=[e nextObject])!=nil)
        if ([[row objectForKey:@"date"] isKindOfClass:[NSDate class]] && [[row objectForKey:@"claim"] isKindOfClass:[NSString class]])
            [dated addObject:[NSDictionary dictionaryWithObjectsAndKeys:[row objectForKey:@"date"],@"date",[@"Hypothesis recorded: " stringByAppendingString:[row objectForKey:@"claim"]],@"text",nil]];
    e=[[_invSnapshot objectForKey:@"evidence"] objectEnumerator];
    while ((row=[e nextObject])!=nil)
        if ([[row objectForKey:@"date"] isKindOfClass:[NSDate class]] && [[row objectForKey:@"summary"] isKindOfClass:[NSString class]])
            [dated addObject:[NSDictionary dictionaryWithObjectsAndKeys:[row objectForKey:@"date"],@"date",[@"Evidence recorded: " stringByAppendingString:[row objectForKey:@"summary"]],@"text",nil]];
    focus=[_invSnapshot objectForKey:@"focus"];
    if ([focus isKindOfClass:[NSDictionary class]] && [[focus objectForKey:@"discriminator"] length]>0U)
        [snapshot setObject:[NSDictionary dictionaryWithObjectsAndKeys:PCRemoteObserverBoundedText([focus objectForKey:@"discriminator"],400U),@"discriminator",
            PCRemoteObserverBoundedText(([focus objectForKey:@"why"] ?: @""),400U),@"why",PCRemoteObserverBoundedText(([focus objectForKey:@"falsifier"] ?: @""),400U),@"falsifier",nil] forKey:@"focus"];
    if ([[snapshot objectForKey:@"recent_activity"] count]==0U && [dated count]>0U) {
        [dated sortUsingDescriptors:[NSArray arrayWithObject:[[[NSSortDescriptor alloc] initWithKey:@"date" ascending:YES] autorelease]]];
        for (i=([dated count]>5U ? [dated count]-5U : 0U); i<[dated count]; i++) {
            row=[dated objectAtIndex:i]; text=PCRemoteObserverBoundedText([row objectForKey:@"text"],200U);
            [activity addObject:[NSDictionary dictionaryWithObjectsAndKeys:text,@"text",[NSNumber numberWithDouble:[[row objectForKey:@"date"] timeIntervalSince1970]],@"time_unix",nil]];
        }
        [snapshot setObject:activity forKey:@"recent_activity"];
    }
}

/* W57 (owner, 17 Dec): what the page shows when the owner taps a section.  The Overview's own reading, in the desktop's names and
 * labels; record identifiers are left out.  Built again only when the Overview has read something new. */
static NSString *PCW57Text(id value, NSUInteger limit)
{
    return ([value isKindOfClass:[NSString class]] ? PCRemoteObserverBoundedText(value,limit) : @"");
}

static NSArray *PCW57Texts(id value, NSUInteger count, NSUInteger limit)
{
    NSMutableArray *out=[NSMutableArray array];
    NSEnumerator *e; id item;
    if (![value isKindOfClass:[NSArray class]]) return out;
    e=[value objectEnumerator];
    while ((item=[e nextObject])!=nil && [out count]<count)
        if ([item isKindOfClass:[NSString class]] && [(NSString *)item length]>0U) [out addObject:PCRemoteObserverBoundedText(item,limit)];
    return out;
}

static void PCW57SetDate(NSMutableDictionary *row, id date)
{
    if ([date isKindOfClass:[NSDate class]]) [row setObject:[NSNumber numberWithDouble:[(NSDate *)date timeIntervalSince1970]] forKey:@"time_unix"];
}

- (NSDictionary *)w57RemotePosition
{
    NSDictionary *source=_invSnapshot, *row, *focus, *conclusion;
    NSMutableDictionary *position, *item;
    NSMutableArray *hypotheses=[NSMutableArray array], *findings=[NSMutableArray array], *evidence=[NSMutableArray array], *questions=[NSMutableArray array], *seen=[NSMutableArray array], *unavailable=[NSMutableArray array];
    NSEnumerator *e, *qe; NSString *text; NSUInteger recorded=0U;
    id lineage=[[_agentPresentationState objectForKey:@"_l16_snapshot"] objectForKey:@"task_identifier"];
    NSString *root=(_workspace!=nil ? [_workspace rootPath] : @"");
    if ([[[_agentPresentationState objectForKey:@"_l16_snapshot"] objectForKey:@"task_class"] isEqual:@"CODING"] || ![lineage isKindOfClass:[NSString class]] ||
        source==nil || ![_invReadKey isEqual:[NSString stringWithFormat:@"%@\n%@",root,lineage]]) return nil;
    if (source==_w57PositionSource) return _w57Position;

    e=[[source objectForKey:@"hypotheses"] objectEnumerator];
    while ((row=[e nextObject])!=nil) {
        if ([PCW57Text([row objectForKey:@"claim"],1U) length]==0U) continue;
        item=[NSMutableDictionary dictionaryWithObjectsAndKeys:PCW57Text([row objectForKey:@"claim"],2000U),@"claim",PCW57Text([row objectForKey:@"maturity"],60U),@"label",
            PCW57Text([row objectForKey:@"reason"],4000U),@"reason",PCW57Texts([row objectForKey:@"predictions"],NSUIntegerMax,4000U),@"predictions",
            PCW57Texts([row objectForKey:@"falsifiers"],NSUIntegerMax,4000U),@"ruled_out_by",PCW57Texts([row objectForKey:@"openQuestions"],NSUIntegerMax,4000U),@"questions",nil];
        PCW57SetDate(item,[row objectForKey:@"date"]);
        [hypotheses addObject:item]; recorded++;
        qe=[[row objectForKey:@"openQuestions"] objectEnumerator];
        while ((text=[qe nextObject])!=nil)
            if ([text isKindOfClass:[NSString class]] && [text length]>0U && ![seen containsObject:text]) {
                [seen addObject:text];
                [questions addObject:[NSDictionary dictionaryWithObjectsAndKeys:PCRemoteObserverBoundedText(text,600U),@"text",@"hypothesis",@"from",PCW57Text([row objectForKey:@"claim"],300U),@"about",nil]];
            }
    }
    e=[[source objectForKey:@"notebookHypotheses"] objectEnumerator];
    while ((text=[e nextObject])!=nil)
        if ([text isKindOfClass:[NSString class]] && [text length]>0U)
            [hypotheses addObject:[NSDictionary dictionaryWithObjectsAndKeys:PCRemoteObserverBoundedText(text,800U),@"claim",@"Working note",@"label",[NSNumber numberWithBool:YES],@"note",nil]];
    e=[[source objectForKey:@"questions"] objectEnumerator];
    while ((text=[e nextObject])!=nil)
        if ([text isKindOfClass:[NSString class]] && [text length]>0U && ![seen containsObject:text]) {
            [seen addObject:text];
            [questions addObject:[NSDictionary dictionaryWithObjectsAndKeys:PCRemoteObserverBoundedText(text,600U),@"text",@"notebook",@"from",nil]];
        }
    e=[[source objectForKey:@"findings"] objectEnumerator];
    while ((row=[e nextObject])!=nil) {
        if ([PCW57Text([row objectForKey:@"claim"],1U) length]==0U) continue;
        item=[NSMutableDictionary dictionaryWithObjectsAndKeys:PCW57Text([row objectForKey:@"claim"],2000U),@"claim",PCW57Text([row objectForKey:@"status"],60U),@"label",
            PCW57Texts([row objectForKey:@"warnings"],NSUIntegerMax,4000U),@"cautions",PCW57Texts([row objectForKey:@"referencedBy"],NSUIntegerMax,4000U),@"referenced_by",nil];
        PCW57SetDate(item,[row objectForKey:@"date"]);
        [findings addObject:item];
    }
    e=[[source objectForKey:@"evidence"] objectEnumerator];   /* the reader's order: newest first */
    while ((row=[e nextObject])!=nil) {
        if ([PCW57Text([row objectForKey:@"summary"],1U) length]==0U) continue;
        item=[NSMutableDictionary dictionaryWithObject:PCW57Text([row objectForKey:@"summary"],400U) forKey:@"summary"];
        if ([PCW57Text([row objectForKey:@"validity"],60U) length]>0U && ![[row objectForKey:@"validity"] isEqual:@"Valid"]) [item setObject:PCW57Text([row objectForKey:@"validity"],60U) forKey:@"label"];   /* never shown as valid when unknown (Sol) */
        PCW57SetDate(item,[row objectForKey:@"date"]);
        [evidence addObject:item];
    }
    if ([[source objectForKey:@"hypothesesState"] intValue]==2) [unavailable addObject:@"hypotheses"];   /* 2: the reader's "could not be read" */
    if ([[source objectForKey:@"findingsState"] intValue]==2) [unavailable addObject:@"findings"];
    if ([[source objectForKey:@"evidenceState"] intValue]==2) [unavailable addObject:@"evidence"];
    if ([[source objectForKey:@"notebookState"] intValue]==2) [unavailable addObject:@"notebook"];
    position=[NSMutableDictionary dictionaryWithObjectsAndKeys:hypotheses,@"hypotheses",[NSNumber numberWithUnsignedInteger:recorded],@"hypotheses_recorded",
        findings,@"findings",evidence,@"evidence",questions,@"questions",unavailable,@"unavailable",nil];
    focus=[source objectForKey:@"focus"];
    if ([focus isKindOfClass:[NSDictionary class]] && [PCW57Text([focus objectForKey:@"discriminator"],1U) length]>0U)
        [position setObject:[NSDictionary dictionaryWithObjectsAndKeys:PCW57Text([focus objectForKey:@"discriminator"],1200U),@"discriminator",
            PCW57Text([focus objectForKey:@"why"],1200U),@"why",PCW57Text([focus objectForKey:@"falsifier"],1200U),@"falsifier",nil] forKey:@"focus"];
    conclusion=[source objectForKey:@"conclusion"];
    if ([conclusion isKindOfClass:[NSDictionary class]]) {
        NSString *identifier=PCW57Text([conclusion objectForKey:@"conclusionIdentifier"],200U), *report=nil;
        item=[NSMutableDictionary dictionary];
        if ([[conclusion objectForKey:@"state"] isEqual:@"concluded"]) {
            [item setObject:PCW57Text([conclusion objectForKey:@"outcomeText"],400U) forKey:@"outcome"];
            [item setObject:PCW57Text([conclusion objectForKey:@"summary"],4000U) forKey:@"summary"];
            PCW57SetDate(item,[conclusion objectForKey:@"recordedAt"]);
            if ([[conclusion objectForKey:@"reportAvailable"] boolValue] && [identifier length]>0U) {
                /* the report is read once for each conclusion; it never changes */
                if (![identifier isEqual:_w57ReportKey]) {
                    NSString *full=PCInvestigationConclusionReport(PCW57Text([conclusion objectForKey:@"investigationPath"],4096U),identifier,NULL);
                    [_w57Report release]; _w57Report=[([full length]>30000U ? [PCRemoteObserverBoundedText(full,30000U) stringByAppendingString:@"\n…"] : (full!=nil ? full : @"")) copy];
                    [_w57ReportKey release]; _w57ReportKey=[identifier copy];
                }
                report=_w57Report;
                if ([report hasSuffix:@"\n…"] && [report length]>30000U) [item setObject:[NSNumber numberWithBool:YES] forKey:@"report_shortened"];
            }
            if ([report length]>0U) [item setObject:report forKey:@"report"];
            [item setObject:([report length]>0U ? @"available" : PCW57Text([conclusion objectForKey:@"report"],20U)) forKey:@"report_state"];
        } else [item setObject:@"Not available right now" forKey:@"outcome"];
        [position setObject:item forKey:@"conclusion"];
    }
    [_w57PositionSource release]; _w57PositionSource=[source retain];
    [_w57Position release]; _w57Position=[position copy];
    return _w57Position;
}

/* W57: Pantheon's own words for each step, newest first.  A recorded decision never changes, so each is read once; steps with no
 * words are left out. */
- (NSArray *)w57RemoteStory
{
    NSDictionary *snapshot=[_agentPresentationState objectForKey:@"_l16_snapshot"];
    id lineage=[snapshot objectForKey:@"task_identifier"];
    NSString *history, *conductor, *name, *key;
    NSArray *names; NSMutableArray *steps=[NSMutableArray array];
    NSEnumerator *e; NSUInteger recorded=0U; BOOL older, incomplete=NO;
    if (_workspace==nil || ![lineage isKindOfClass:[NSString class]] || [(NSString *)lineage length]==0U) return nil;
    history=[PCWorkspaceIdentity historyRootForWorkspaceRoot:[_workspace rootPath] error:NULL];
    if ([history length]==0U) return nil;
    conductor=[[[[history stringByAppendingPathComponent:@"Stage16"] stringByAppendingPathComponent:@"Lineages"] stringByAppendingPathComponent:lineage] stringByAppendingPathComponent:@"conductor"];
    names=[[NSFileManager defaultManager] contentsOfDirectoryAtPath:conductor error:NULL];
    e=[names objectEnumerator];
    while ((name=[e nextObject])!=nil) if ([name hasPrefix:@"decision-"] && [name hasSuffix:@"-json"]) recorded++;
    key=[NSString stringWithFormat:@"%@\n%lu",conductor,(unsigned long)recorded];
    if ([key isEqual:_w57StoryKey]) return _w57Story;
    incomplete=(names==nil);   /* 20 Dec (Astra r2): an unreadable step is not remembered; the key is not kept, so it is read again */
    if (_w57StepTexts==nil || _w57StoryKey==nil || ![_w57StoryKey hasPrefix:[conductor stringByAppendingString:@"\n"]]) {
        [_w57StepTexts release]; _w57StepTexts=[[NSMutableDictionary alloc] init];
    }
    {   /* the newest 500 decisions only (Sol): a long history costs the G5 no more than this; decision names sort by number */
        NSMutableArray *decisions=[NSMutableArray array];
        e=[names objectEnumerator];
        while ((name=[e nextObject])!=nil) if ([name hasPrefix:@"decision-"] && [name hasSuffix:@"-json"]) [decisions addObject:name];
        [decisions sortUsingSelector:@selector(compare:)];
        older=([decisions count]>500U);
        names=(older ? [decisions subarrayWithRange:NSMakeRange([decisions count]-500U,500U)] : decisions);
    }
    {   /* only the window's steps are kept (Sol r2): a step that has left it is forgotten */
        NSMutableDictionary *kept=[[NSMutableDictionary alloc] init];
        e=[names objectEnumerator];
        while ((name=[e nextObject])!=nil) if ([_w57StepTexts objectForKey:name]!=nil) [kept setObject:[_w57StepTexts objectForKey:name] forKey:name];
        [_w57StepTexts release]; _w57StepTexts=kept;
    }
    e=[names objectEnumerator];
    while ((name=[e nextObject])!=nil) {
        NSDictionary *step=[_w57StepTexts objectForKey:name];
        if (step==nil) {
            NSAutoreleasePool *pool=[[NSAutoreleasePool alloc] init];
            NSString *path=[conductor stringByAppendingPathComponent:name];
            NSDate *when=[[[NSFileManager defaultManager] attributesOfItemAtPath:path error:NULL] fileModificationDate];
            BOOL readable=NO;
            NSString *text=[PCConductorUIAdapter stepWordsOfDecisionAtPath:path readable:&readable];   /* 21 Dec: or its reasoning summary */
            if (!readable || when==nil) { incomplete=YES; [pool drain]; continue; }   /* tried again next time (Astra r3: also its date) */
            step=[[NSDictionary alloc] initWithObjectsAndKeys:PCRemoteObserverBoundedText((text!=nil ? text : @""),8000U),@"text",
                [NSNumber numberWithDouble:(when!=nil ? [when timeIntervalSince1970] : 0.0)],@"time_unix",
                [NSNumber numberWithBool:([text length]>8000U)],@"shortened",nil];   /* the page says the rest is in Pantheon Code (Sol r2) */
            [_w57StepTexts setObject:step forKey:name];
            [step release];
            [pool drain];
            step=[_w57StepTexts objectForKey:name];
        }
        if ([[step objectForKey:@"text"] length]>0U) [steps addObject:step];
    }
    [steps sortUsingDescriptors:[NSArray arrayWithObject:[[[NSSortDescriptor alloc] initWithKey:@"time_unix" ascending:NO] autorelease]]];
    _w57StoryOlder=older;
    [_w57Story release]; _w57Story=[steps copy];
    /* an incomplete reading keeps only the folder prefix, so the step texts stay but the next publish reads again */
    [_w57StoryKey release]; _w57StoryKey=(incomplete ? [[conductor stringByAppendingString:@"\n"] copy] : [key copy]);
    return _w57Story;
}

- (NSArray *)w34RegionalRunRows:(NSArray *)intervals
{
    NSMutableArray *rows = [NSMutableArray array];
    for (NSDictionary *interval in intervals) {
        if (![interval isKindOfClass:[NSDictionary class]]) continue;
        NSMutableDictionary *row = [NSMutableDictionary dictionaryWithDictionary:interval];
        id start = [interval objectForKey:@"start"], end = [interval objectForKey:@"end"];
        if ([start isKindOfClass:[NSNumber class]])
            [row setObject:PCRegionalDateTime([NSDate dateWithTimeIntervalSince1970:[start doubleValue]]) forKey:@"start_display"];
        if ([end isKindOfClass:[NSNumber class]])
            [row setObject:PCRegionalDateTime([NSDate dateWithTimeIntervalSince1970:[end doubleValue]]) forKey:@"end_display"];
        [rows addObject:row];
    }
    return rows;
}

- (void)publishRemoteObserverSnapshot
{
    if (_remoteObserverServer == nil && _remoteLoopbackObserverServer == nil)
        return;

    NSMutableDictionary *snapshot = [NSMutableDictionary dictionary];
    NSDictionary *presentation = [_agentPresentationState objectForKey:@"_l16_snapshot"];
    NSDictionary *selection = PCAgentSelection(_conductorPresenter, presentation);
    [snapshot addEntriesFromDictionary:_agentPresentationState];
    [snapshot removeObjectForKey:@"_l16_snapshot"];
    [snapshot removeObjectForKey:@"_l16_link"];
    [snapshot removeObjectForKey:@"_l16_prompt"];
    [snapshot setObject:[NSNumber numberWithInt:2] forKey:@"schema_version"];
    [snapshot setObject:@"PASSIVE_READ_ONLY" forKey:@"observer_mode"];
    [snapshot setObject:[NSNumber numberWithDouble:[[NSDate date] timeIntervalSince1970]]
                 forKey:@"last_published_unix"];

    if (_workspace != nil) {
        NSString *workspaceName = [[_workspace rootPath] lastPathComponent];
        if ([workspaceName length] > 0)
            [snapshot setObject:PCRemoteObserverBoundedText(workspaceName, 160U)
                         forKey:@"workspace_name"];
    }

    if (selection != nil) {
        NSMutableArray *visible=[NSMutableArray array];
        for (NSDictionary *entry in _agentRecentActivities) if (![[PCConductorUIAdapter destinationForActivity:[entry objectForKey:@"text"]] isEqual:@"diagnostics"]) [visible addObject:entry];
        [snapshot setObject:visible forKey:@"recent_activity"];
        if ([[PCConductorUIAdapter destinationForActivity:[snapshot objectForKey:@"current_activity"]] isEqual:@"diagnostics"]) { [snapshot removeObjectForKey:@"current_activity"]; [snapshot removeObjectForKey:@"current_activity_started_unix"]; }
    } else {
        [snapshot removeObjectForKey:@"current_activity"]; [snapshot removeObjectForKey:@"current_activity_started_unix"];
        [snapshot removeObjectForKey:@"activity_count"]; [snapshot removeObjectForKey:@"task_started_unix"];
        [snapshot removeObjectForKey:@"task_finished_unix"];
    }
    if (selection != nil && [presentation isKindOfClass:[NSDictionary class]]) {
        NSMutableDictionary *publicPresentation=[NSMutableDictionary dictionaryWithDictionary:presentation];
        [publicPresentation removeObjectForKey:@"_l16_canonical"]; [publicPresentation removeObjectForKey:@"_l16_history"];
        [snapshot addEntriesFromDictionary:publicPresentation];
    }
    {
        NSDictionary *boundPrompt = [_agentPresentationState objectForKey:@"_l16_prompt"];
        NSString *prompt = [boundPrompt objectForKey:@"text"];
        if (selection != nil && [[boundPrompt objectForKey:@"selection"] isEqual:selection] && [prompt isKindOfClass:[NSString class]]) {
            [snapshot setObject:PCRemoteObserverBoundedText(prompt, 8000U) forKey:@"user_prompt"];
            [snapshot setObject:[NSNumber numberWithBool:([prompt length] > 8000U)] forKey:@"user_prompt_truncated"];
        }
    }

    [self populateRemoteObserverCanonicalProjectionInSnapshot:snapshot];
    [snapshot addEntriesFromDictionary:[self w33RemoteConversation]];
    {   /* 17 Dec (owner): the investigation's own records, so the page is the same after quitting and reopening */
        NSArray *recorded=[self w56RemoteRecordedConversation];
        if ([recorded count]>0U) [snapshot setObject:recorded forKey:@"conversation"];
        if (selection!=nil) [self w56AddInvestigationRecordsToRemoteSnapshot:snapshot];
    }
    {   /* W57 (owner, 17 Dec): the investigation's position and Pantheon's own words for each step, for the page to open on request */
        NSDictionary *position=(selection!=nil ? [self w57RemotePosition] : nil);
        NSArray *story=[self w57RemoteStory];
        NSArray *published=[NSArray arrayWithObjects:(position!=nil ? (id)position : (id)[NSNull null]),(story!=nil ? (id)story : (id)[NSNull null]),nil];
        if (position!=nil) [snapshot setObject:position forKey:@"position"];
        if (story!=nil) [snapshot setObject:story forKey:@"story"];
        if (story!=nil && _w57StoryOlder) [snapshot setObject:[NSNumber numberWithBool:YES] forKey:@"story_older"];
        if (![published isEqual:_w57PublishedPosition]) { [_w57PublishedPosition release]; _w57PublishedPosition=[published retain]; _w57PositionStamp++; }
        [snapshot setObject:[NSNumber numberWithUnsignedLong:_w57PositionStamp] forKey:@"position_stamp"];
    }
    NSDictionary *canonical=[presentation objectForKey:@"_l16_canonical"];
    id reason=[canonical objectForKey:@"reason_name"]; if ([reason isKindOfClass:[NSString class]]) [snapshot setObject:reason forKey:@"reason"];
    NSDictionary *task=[_tasksPane taskRecordForLineage:[presentation objectForKey:@"task_identifier"]];
    NSDictionary *runSummary=[PCTasksPane w33RunSummaryForTask:task];
    if ([runSummary objectForKey:@"run_count"]!=nil) [snapshot setObject:[runSummary objectForKey:@"run_count"] forKey:@"run_count"];
    NSArray *intervals=[PCTasksPane w33RunIntervalsForTask:task];
    if ([intervals count]>20U) intervals=[intervals subarrayWithRange:NSMakeRange([intervals count]-20U,20U)];
    if ([intervals count]>0U) [snapshot setObject:[self w34RegionalRunRows:intervals] forKey:@"run_history"];
    if (_actionBanner!=nil && ![_actionBanner isHidden] && [[_actionBannerText stringValue] length]>0U) [snapshot setObject:PCRemoteObserverBoundedText([_actionBannerText stringValue],300U) forKey:@"action_needed"];

    if (_workspace!=nil && [snapshot objectForKey:@"task_identifier"]!=nil) {
        [snapshot setObject:[_workspace rootPath] forKey:@"_observer_export_root"];
        if (_conductorPresenter!=nil) [snapshot setObject:_conductorPresenter forKey:@"_observer_export_owner"];
    }
    if ([_w58WaitKind length]>0U && [_w58WaitText length]>0U)   /* W58 (owner, 18 Dec): Right now says what Pantheon is waiting for */
        [snapshot setObject:[NSDictionary dictionaryWithObjectsAndKeys:_w58WaitKind,@"kind",PCRemoteObserverBoundedText(_w58WaitText,600U),@"text",nil] forKey:@"waiting_for"];
    [_w56PublishedActionNeeded release]; _w56PublishedActionNeeded=[[snapshot objectForKey:@"action_needed"] copy];
    [_w58PublishedWaitKind release]; _w58PublishedWaitKind=[_w58WaitKind copy]; [_w58PublishedWaitText release]; _w58PublishedWaitText=[_w58WaitText copy];
    [(PCRemoteObserverServer *)_remoteObserverServer updateSnapshot:snapshot];
    [(PCRemoteObserverServer *)_remoteLoopbackObserverServer updateSnapshot:snapshot];
}

- (void)w33PublishDeferredObserverActivity:(NSTimer *)timer
{
    (void)timer;
    [_observerActivityTimer invalidate]; [_observerActivityTimer release]; _observerActivityTimer=nil;
    _observerActivityPublishPending=NO; _lastObserverActivityPublish=[[NSDate date] timeIntervalSince1970]; [self publishRemoteObserverSnapshot];
}
- (void)w33ScheduleObserverActivity
{
    if (_remoteObserverServer==nil && _remoteLoopbackObserverServer==nil) return;
    NSTimeInterval now=[[NSDate date] timeIntervalSince1970], elapsed=now-_lastObserverActivityPublish;
    if (elapsed>=1.0 && !_observerActivityPublishPending) { [self w33PublishDeferredObserverActivity:nil]; return; }
    if (!_observerActivityPublishPending) {
        _observerActivityPublishPending=YES;
        _observerActivityTimer=[[NSTimer timerWithTimeInterval:MAX(0.01,1.0-elapsed) target:self selector:@selector(w33PublishDeferredObserverActivity:) userInfo:nil repeats:NO] retain];
        [[NSRunLoop mainRunLoop] addTimer:_observerActivityTimer forMode:NSRunLoopCommonModes];
    }
}

- (void)recordRemoteObserverActivity:(NSString *)activity
{
    if (![activity isKindOfClass:[NSString class]] || [activity length] == 0U)
        return;

    NSString *bounded = PCRemoteObserverBoundedText(activity, 600U);
    NSString *previous = [_agentPresentationState objectForKey:@"current_activity"];
    if (![previous isEqualToString:bounded]) {
        [_agentPresentationState setObject:bounded forKey:@"current_activity"];
        [_agentPresentationState setObject:[NSNumber numberWithDouble:[[NSDate date] timeIntervalSince1970]] forKey:@"current_activity_started_unix"];
    }

    unsigned int count = [[_agentPresentationState
        objectForKey:@"activity_count"] unsignedIntValue];
    [_agentPresentationState setObject:
        [NSNumber numberWithUnsignedInt:(count + 1U)]
        forKey:@"activity_count"];

    NSDictionary *entry = [NSDictionary dictionaryWithObjectsAndKeys:
        bounded, @"text",
        [NSNumber numberWithDouble:[[NSDate date] timeIntervalSince1970]], @"time_unix",
        nil];
    [_agentRecentActivities addObject:entry];
    while ([_agentRecentActivities count] > 5U)
        [_agentRecentActivities removeObjectAtIndex:0U];
}

- (void)updateRemoteObserverTaskState:(PCUIState)state
                             stateName:(NSString *)stateName
                        taskIdentifier:(NSString *)taskIdentifier
{
    /* D17-07 (UI-01, dictionary §14): this keeps only presentation clocks.  The displayed state, the active/terminal flags
     * and the task identity are read from the canonical projection at publish time (canonicalPresentationValues); no
     * UI-owned lifecycle value is stored here.  `state` is the canonical snapshot state carried by the delegate. */
    NSString *previousTaskIdentifier = [_agentPresentationState objectForKey:@"clock_task_identifier"];
    BOOL wasActive = [[_agentPresentationState objectForKey:@"clock_running"] boolValue];
    NSNumber *existingStart = [_agentPresentationState objectForKey:@"task_started_unix"];
    NSNumber *existingFinish = [_agentPresentationState objectForKey:@"task_finished_unix"];
    NSTimeInterval now = [[NSDate date] timeIntervalSince1970];
    BOOL sameTask = ([taskIdentifier length] > 0U &&
                     [previousTaskIdentifier isKindOfClass:[NSString class]] &&
                     [previousTaskIdentifier isEqualToString:taskIdentifier]);
    BOOL active = (state == PCUIStateRunning);

    (void)stateName;
    if ([taskIdentifier length] > 0U)
        [_agentPresentationState setObject:taskIdentifier forKey:@"clock_task_identifier"];
    else
        [_agentPresentationState removeObjectForKey:@"clock_task_identifier"];
    [_agentPresentationState setObject:[NSNumber numberWithBool:active] forKey:@"clock_running"];

    if (active) {
        /* Start the wall-clock duration only when a new active run begins; repeated RUNNING notifications for the same
         * task do not move it.  A task resumed after a non-running state begins a new active segment. */
        if (!wasActive || !sameTask || ![existingStart isKindOfClass:[NSNumber class]]) {
            [_agentPresentationState setObject:[NSNumber numberWithDouble:now] forKey:@"task_started_unix"];
            [_agentPresentationState removeObjectForKey:@"current_activity"];
            [_agentPresentationState removeObjectForKey:@"current_activity_started_unix"];
            [_agentPresentationState setObject:[NSNumber numberWithUnsignedInt:0U] forKey:@"activity_count"];
            [_agentRecentActivities removeAllObjects];
        }
        [_agentPresentationState removeObjectForKey:@"task_finished_unix"];
    }
    else {
        /* Freeze the duration at the first transition out of active execution. */
        if ([existingStart isKindOfClass:[NSNumber class]] && ![existingFinish isKindOfClass:[NSNumber class]])
            [_agentPresentationState setObject:[NSNumber numberWithDouble:now] forKey:@"task_finished_unix"];
    }

    [self publishRemoteObserverSnapshot];
    [self renderAgentPresentation];
}

- (void)preferencesDidChange:(NSNotification *)notification
{
    (void)notification;
    [self updateXcodePresenceIndicator];
    [self configureRemoteObserverFromPreferences];
    [self configureRemoteInternetAccessFromPreferences];
}

- (void)xcodePresenceMonitor:(PCXcodePresenceMonitor *)monitor
            didChangeRunning:(BOOL)running
{
    [self performSelectorOnMainThread:
        @selector(updateXcodePresenceIndicator)
                         withObject:nil
                      waitUntilDone:NO];
}

- (PCProjectNode *)selectedProjectNode
{
    if (_projectOutlineView == nil)
        return nil;

    NSInteger selectedRow =
        [_projectOutlineView selectedRow];

    if (selectedRow < 0)
        return nil;

    id item =
        [_projectOutlineView itemAtRow:selectedRow];

    if (![item isKindOfClass:[PCProjectNode class]])
        return nil;

    return (PCProjectNode *)item;
}

- (BOOL)prepareCurrentEditorForXcodeHandoff
{
    PCWorkspace *workspace=[[_workspace retain] autorelease];
    PCProjectNode *node=[[[self selectedProjectNode] retain] autorelease];
    PCSourceDocument *document=[[_editorDocument retain] autorelease];
    NSString *path=[[[node revalidatedPath] copy] autorelease];
    struct stat before, after, rootBefore, rootAfter;
    NSInteger result;
    if (document==nil || ![document isModified]) return YES;
    if ([path length]==0U || ![[document path] isEqual:path] ||
        lstat([[workspace rootPath] fileSystemRepresentation],&rootBefore)!=0 || !S_ISDIR(rootBefore.st_mode) ||
        lstat([path fileSystemRepresentation],&before)!=0 || !S_ISREG(before.st_mode)) return NO;
    result=NSRunAlertPanel(@"Unsaved Source Changes",
        [NSString stringWithFormat:@"%@ has unsaved changes in Pantheon Code. Xcode can only open the saved copy on disk.\n\nSave the current Pantheon Code source before opening it in Xcode?",[document displayName]],
        @"Save and Open",@"Cancel",@"Open Saved Copy");
    if (result==NSAlertAlternateReturn) return NO;
    if (_workspace!=workspace || _editorDocument!=document || [self selectedProjectNode]!=node ||
        ![[node revalidatedPath] isEqual:path] ||
        lstat([[workspace rootPath] fileSystemRepresentation],&rootAfter)!=0 || !S_ISDIR(rootAfter.st_mode) ||
        rootBefore.st_dev!=rootAfter.st_dev || rootBefore.st_ino!=rootAfter.st_ino ||
        lstat([path fileSystemRepresentation],&after)!=0 ||
        !S_ISREG(after.st_mode) || before.st_dev!=after.st_dev || before.st_ino!=after.st_ino) {
        NSRunAlertPanel(@"Unable to Open in Xcode",@"The workspace or selected item changed. Refresh the navigator and select it again.",@"OK",nil,nil);
        return NO;
    }
    if (result==NSAlertDefaultReturn) {
        if (![self saveCurrentEditor]) return NO;
        if (_workspace!=workspace || _editorDocument!=document || [self selectedProjectNode]!=node ||
            ![[node revalidatedPath] isEqual:path] ||
            lstat([[workspace rootPath] fileSystemRepresentation],&rootAfter)!=0 || !S_ISDIR(rootAfter.st_mode) ||
            rootBefore.st_dev!=rootAfter.st_dev || rootBefore.st_ino!=rootAfter.st_ino || [document hasChangedOnDisk]) {
            NSRunAlertPanel(@"Unable to Open in Xcode",@"The workspace or selected item changed. Refresh the navigator and select it again.",@"OK",nil,nil);
            return NO;
        }
    }
    return YES;
}

- (BOOL)openPathInXcode:(NSString *)path
{
    if ([path length] == 0) {
        NSBeep();
        return NO;
    }

    if (![[NSFileManager defaultManager]
            fileExistsAtPath:path]) {
        NSRunAlertPanel(
            @"Unable to Open in Xcode",
            [NSString stringWithFormat:
                @"The selected item no longer exists on disk:\n\n%@",
                path],
            @"OK",
            nil,
            nil);

        return NO;
    }

    if ([[[path pathExtension] lowercaseString] isEqualToString:@"xcodeproj"] &&
        [PCBuildSystemDiscovery xcodeTargetNamesAtXcodeProjectPath:path] == nil) {
        NSRunAlertPanel(@"Xcode Project Unavailable", @"The selected project metadata is unavailable or changed.", @"OK", nil, nil);
        return NO;
    }

    /*
     * Native Leopard NSWorkspace/Launch Services handoff.
     * Pantheon Code never copies the project or invokes a shell here.
     */
    BOOL opened =
        [[NSWorkspace sharedWorkspace]
            openFile:path
     withApplication:@"Xcode"];

    if (!opened) {
        NSRunAlertPanel(
            @"Unable to Open in Xcode",
            [NSString stringWithFormat:
                @"Mac OS X could not open %@ with Xcode.\n\n"
                 "Make sure Xcode is installed and registered with "
                 "Launch Services.",
                [path lastPathComponent]],
            @"OK",
            nil,
            nil);

        return NO;
    }

    return YES;
}

- (BOOL)validateMenuItem:(NSMenuItem *)menuItem
{
    SEL action = [menuItem action];

    if (action == @selector(exportW33Record:)) [menuItem setTitle:([_layoutMode isEqual:@"development"] ? @"Full Task Record…" : @"Full Investigation Record…")];   /* owner, 16 Dec */
    if (action == @selector(exportW33Progress:) || action == @selector(exportW33Record:) || action == @selector(exportW33Diagnostics:)) return ([_tasksPane taskRecordForLineage:[[_agentPresentationState objectForKey:@"_l16_snapshot"] objectForKey:@"task_identifier"]]!=nil);
    if (action == @selector(openWorkspace:))
        return (![self agentOperationActive] && ![_runtimeManager hasUnsettledRuntimeOperation] && ![_debuggerManager hasUnsettledOperation]);
    if (action == @selector(cancelAgent:))
        return ([[_agentQueue operations] count] > 0U || [_conductorPresenter hasPendingClose] || [_buildManager hasUnsettledBuildOperation]);
    /* 13 Dec (owner): Build greys out while a task runs, like Open (it could compile files mid-edit). */
    /* 15 Dec (typing lag): validation runs after nearly every event, so it never scans the workspace for a project.
     * buildWorkspace: and openProjectInXcode: look for the project when clicked and report when there is none. */
    if (action == @selector(buildWorkspace:))   /* 14 Dec (owner): Investigation never builds */
        return ([_layoutMode isEqual:@"development"] && _workspace != nil && ![self agentOperationActive]);
    if (action == @selector(saveEditorFile:)) return (_editorDocument != nil && ![self agentOperationActive]);
    if (action == @selector(focusEditorGoToLine:) || action == @selector(goToEditorLine:))
        return (_editorDocument != nil && _editorLineNumberRuler != nil);
    if (action == @selector(loadEntireEditorFile:))
        return (_editorDocument != nil && [_editorDocument isLargeFile] && ![_editorDocument isFullyLoaded]);
    if (action == @selector(editAgentRequirements:)) return ([[_agentQueue operations] count] == 0U);
    if (action == @selector(returnUserTest:))   /* restored from 8ef448a; 21 Dec: not for an ended investigation */
        return (_workspace != nil && _conductorPresenter != nil && [_conductorPresenter recoverableTaskInfo] != nil && ![[[_conductorPresenter recoverableTaskInfo] objectForKey:@"state"] isEqual:@"ENDED"] && !_agentControlsBusy && ![self agentOperationActive]);
    if (action == @selector(runAgentPrompt:)) return (_workspace != nil && _conductorPresenter != nil && !_agentMessageInFlight);
    if (action == @selector(switchWorkspaceHistory:))
        return (_workspace != nil && ![self agentOperationActive] && ![_runtimeManager hasUnsettledRuntimeOperation] && ![_debuggerManager hasUnsettledOperation]);

    if (action == @selector(openSelectedItemInXcode:)) {
        PCProjectNode *node = [self selectedProjectNode];

        return (node != nil &&
                (![node isDirectory] || [node isPackage]));
    }

    if (action == @selector(revealSelectedItemInFinder:))
        return ([self selectedProjectNode] != nil);

    if (action == @selector(openProjectInXcode:))
        return (_workspace != nil);

    if (action == @selector(endAgentInvestigation:)) {      /* F8-007: a retained task that is not running */
        NSString *state = [[_conductorPresenter recoverableTaskInfo] objectForKey:@"state"];
        return (_workspace != nil && ![self agentOperationActive] &&
                ([state isEqual:@"WAITING"] || [state isEqual:@"PAUSED"] || [state isEqual:@"INTERRUPTED"]));
    }

    if (action == @selector(newInvestigation:))          /* 17 Dec: there is a retained investigation to leave, and nothing is running */
        return (_workspace != nil && ![self agentOperationActive] && [_layoutMode isEqual:@"investigation"] && [_conductorPresenter recoverableTaskInfo] != nil &&
                [_conductorPresenter respondsToSelector:@selector(leaveRetainedTaskForNewTask:)]);

    if (action == @selector(recordAgentScopeChange:)) {     /* Gate 2 K: same availability as End Investigation (a retained task that is not running) */
        NSString *state = [[_conductorPresenter recoverableTaskInfo] objectForKey:@"state"];
        return (_workspace != nil && ![self agentOperationActive] &&
                ([state isEqual:@"WAITING"] || [state isEqual:@"PAUSED"] || [state isEqual:@"INTERRUPTED"]));
    }

    return YES;
}

- (BOOL)validateToolbarItem:(NSToolbarItem *)item
{
    SEL action = [item action];
    NSMenuItem *menuItem = [[[NSMenuItem alloc] initWithTitle:@"" action:action keyEquivalent:@""] autorelease];
    BOOL enabled=[self validateMenuItem:menuItem];
    if ([[item itemIdentifier] isEqual:PCToolbarStopIdentifier] && PCW45StopGrey!=nil) {
        NSImage *wanted=(enabled ? PCW45StopColour : PCW45StopGrey);
        if ([item image]!=wanted) [item setImage:wanted];   /* only when the state changes: this runs on every event */
    }
    return enabled;
}

- (IBAction)switchWorkspaceHistory:(id)sender
{
    if (_workspace == nil) { NSBeep(); return; }
    [_tasksPane chooseHistory:sender];
}

- (IBAction)openProjectInXcode:(id)sender
{
    NSString *discoveryError=nil, *projectPath;
    PCWorkspaceReadCause discoveryCause=PCWorkspaceReadUnknown;
    if (_workspace == nil) {
        NSBeep();

        NSRunAlertPanel(
            @"No Workspace Open",
            @"Open a workspace before handing a project to Xcode.",
            @"OK",
            nil,
            nil);

        return;
    }

    projectPath = [PCBuildSystemDiscovery preferredXcodeProjectAtWorkspaceRoot:[_workspace rootPath] error:&discoveryError cause:&discoveryCause];

    if (discoveryError != nil) { NSRunAlertPanel(@"Xcode Project Unavailable", @"%@", @"OK", nil, nil, discoveryError); return; }
    if ([projectPath length] == 0) {
        NSBeep();

        NSRunAlertPanel(
            @"No Xcode Project Found",
            @"Pantheon Code could not find a usable .xcodeproj in the workspace.",
            @"OK",
            nil,
            nil);

        return;
    }

    [self openPathInXcode:projectPath];
}

- (IBAction)openSelectedItemInXcode:(id)sender
{
    PCProjectNode *node =
        [self selectedProjectNode];

    if (node == nil) {
        NSBeep();

        NSRunAlertPanel(
            @"No Project Item Selected",
            @"Select a file or project in the Project navigator first.",
            @"OK",
            nil,
            nil);

        return;
    }

    if ([node isDirectory] &&
        ![node isPackage]) {
        NSBeep();

        NSRunAlertPanel(
            @"Folder Selected",
            @"Select a source file or an Xcode project/package to open "
             "it in Xcode.",
            @"OK",
            nil,
            nil);

        return;
    }

    NSString *revalidatedPath=[node revalidatedPath];
    if ([revalidatedPath length] == 0U) {
        NSRunAlertPanel(
            @"Unable to Open in Xcode",
            @"The selected navigator item changed on disk or is no longer a workspace-owned regular file/package. Refresh the navigator and select it again.",
            @"OK", nil, nil);
        return;
    }

    if (_editorDocument != nil &&
        [[_editorDocument path]
            isEqualToString:revalidatedPath] &&
        ![self prepareCurrentEditorForXcodeHandoff]) {
        return;
    }

    [self openPathInXcode:revalidatedPath];
}

- (IBAction)revealSelectedItemInFinder:(id)sender
{
    PCProjectNode *node =
        [self selectedProjectNode];

    if (node == nil) {
        NSBeep();

        NSRunAlertPanel(
            @"No Project Item Selected",
            @"Select an item in the Project navigator before choosing "
             "Reveal Selected Item in Finder.",
            @"OK",
            nil,
            nil);

        return;
    }

    NSString *path = [node revalidatedPath];

    if ([path length] == 0U) {
        NSRunAlertPanel(
            @"Unable to Reveal Item",
            @"The selected Project navigator item changed on disk or is no longer workspace-owned. Refresh the navigator and select it again.",
            @"OK",
            nil,
            nil);

        return;
    }

    if (![[NSWorkspace sharedWorkspace] selectFile:path inFileViewerRootedAtPath:[path stringByDeletingLastPathComponent]])
        NSRunAlertPanel(@"Unable to Reveal Item", @"Could not reveal %@ in Finder.", @"OK", nil, nil, path);
}

- (BOOL)saveCurrentEditor
{
    if (_editorDocument == nil ||
        ![_editorDocument isModified]) {
        return YES;
    }

    if ([self agentOperationActive]) {
        [self appendOutput:@"Save is unavailable while the active investigation operation is running. Try again after it settles.\n"];
        return NO;
    }
    [self beginAgentAdmissionHold];

    NSError *error = nil;

    if (![_editorDocument
            saveText:[_editorTextView string]
               error:&error]) {
        _editorDiskChanged =
            [_editorDocument hasChangedOnDisk];

        [self updateEditorChrome];

        NSRunAlertPanel(
            @"Unable to save source file",
            (error != nil
                ? [error localizedDescription]
                : @"Pantheon Code could not save the current source file."),
            @"OK", nil, nil);

        return NO;
    }

    _editorDiskChanged = NO;
    [self updateEditorChrome];

    [self appendOutput:
        [NSString stringWithFormat:
            @"Saved source file: %@\n",
            [_editorDocument path]]];

    return YES;
}

- (BOOL)saveEditorCopyToPath:(NSString *)path error:(NSError **)error
{
    NSData *data;
    int status;
    if (_editorDocument == nil || [self agentOperationActive] || ![path isKindOfClass:[NSString class]] || ![path isAbsolutePath]) {
        if (error != NULL) *error=[NSError errorWithDomain:NSPOSIXErrorDomain code:EINVAL userInfo:nil];
        return NO;
    }
    data=[[_editorTextView string] dataUsingEncoding:[_editorDocument encoding] allowLossyConversion:NO];
    if (data == nil) {
        if (error != NULL) *error=[NSError errorWithDomain:NSPOSIXErrorDomain code:EILSEQ userInfo:nil];
        return NO;
    }
    status=pc_df_write_file_new([path fileSystemRepresentation],[data bytes],(size_t)[data length],0600);
    if (status != 0 && error != NULL) {
        NSString *message=(status == -2 ? @"The copy exists, but its folder could not be confirmed durable." : @"The copy was not written. Choose an unused destination and try again.");
        *error=[NSError errorWithDomain:NSPOSIXErrorDomain code:(errno != 0 ? errno : EIO) userInfo:[NSDictionary dictionaryWithObject:message forKey:NSLocalizedDescriptionKey]];
    }
    return status == 0;
}

- (void)saveEditorConflictCopy
{
    PCSourceDocument *document=[[_editorDocument retain] autorelease];
    PCWorkspace *workspace=[[_workspace retain] autorelease];
    NSString *draft=[[[_editorTextView string] copy] autorelease];
    NSSavePanel *panel=[NSSavePanel savePanel];
    [panel setCanCreateDirectories:YES];
    NSString *name=[NSString stringWithFormat:@"%@ copy",[document displayName]];
    if ([panel runModalForDirectory:[[document path] stringByDeletingLastPathComponent] file:name] != NSOKButton) return;
    if (_editorDocument != document || _workspace != workspace || ![[_editorTextView string] isEqual:draft] || [self agentOperationActive]) {
        NSRunAlertPanel(@"Copy Not Saved",@"The editor or workspace changed. Review the current draft and try again.",@"OK",nil,nil); return;
    }
    NSError *error=nil;
    if (![self saveEditorCopyToPath:[panel filename] error:&error])
        NSRunAlertPanel(@"Copy Not Saved",@"%@",@"OK",nil,nil,([error localizedDescription] ?: @"The copy could not be saved."));
}

- (IBAction)saveEditorFile:(id)sender
{
    [self saveCurrentEditor];
}

- (IBAction)loadEntireEditorFile:(id)sender
{
    if (_editorDocument == nil ||
        ![_editorDocument isLargeFile] ||
        [_editorDocument isFullyLoaded]) {
        NSBeep();
        return;
    }

    NSInteger result =
        NSRunAlertPanel(
            @"Load Entire Large File?",
            @"Loading the complete file enables normal editing and syntax services, but may use substantially more memory on older Macs.",
            @"Load Entire File",
            @"Cancel",
            nil);

    if (result != NSAlertDefaultReturn)
        return;

    NSError *error = nil;

    if (![_editorDocument loadEntireFile:&error]) {
        NSRunAlertPanel(
            @"Unable to Load Entire File",
            (error != nil
                ? [error localizedDescription]
                : @"Pantheon Code could not load the complete source file."),
            @"OK",
            nil,
            nil);
        return;
    }

    _editorDiskChanged = NO;
    _loadingEditorText = YES;
    [_editorTextView setString:[_editorDocument text]];
    [[_editorTextView undoManager] removeAllActions];
    [_editorTextView setSelectedRange:NSMakeRange(0, 0)];
    _loadingEditorText = NO;

    [self configureEditorServicesForCurrentDocument];
    [_editorLineNumberRuler refreshLineCache];
    [self updateProblemMarkersForOpenDocument];
    [self updateDebuggerMarkersForOpenDocument];
    [self updateEditorChrome];
    [_editorTextView scrollRangeToVisible:NSMakeRange(0, 0)];
}

- (IBAction)focusEditorGoToLine:(id)sender
{
    if (_editorDocument == nil) {
        NSBeep();
        return;
    }

    [[self window] makeFirstResponder:_editorGoToLineField];
    [_editorGoToLineField selectText:self];
}

- (IBAction)goToEditorLine:(id)sender
{
    if (_editorDocument == nil ||
        _editorLineNumberRuler == nil) {
        NSBeep();
        return;
    }

    NSInteger requested =
        [_editorGoToLineField integerValue];

    if (requested < 1) {
        NSBeep();
        return;
    }

    NSUInteger characterIndex =
        [_editorLineNumberRuler
            characterIndexForLineNumber:(NSUInteger)requested];

    if (characterIndex == NSNotFound) {
        NSBeep();

        [_editorGoToLineField setStringValue:
            [NSString stringWithFormat:@"%lu",
                (unsigned long)[_editorLineNumberRuler lineCount]]];

        return;
    }

    [_editorTextView
        setSelectedRange:NSMakeRange(characterIndex, 0)];

    [_editorTextView
        scrollRangeToVisible:NSMakeRange(characterIndex, 0)];

    [[self window] makeFirstResponder:_editorTextView];
    [self updateEditorStatus];
}

- (BOOL)prepareToAbandonEditorChanges
{
    if (_editorDocument == nil ||
        ![_editorDocument isModified]) {
        return YES;
    }

    NSInteger result =
        NSRunAlertPanel(
            @"Unsaved Source Changes",
            [NSString stringWithFormat:
                @"Save changes to %@ before continuing?",
                [_editorDocument displayName]],
            @"Save",
            @"Cancel",
            @"Don't Save");

    if (result == NSAlertDefaultReturn)
        return [self saveCurrentEditor];

    if (result == NSAlertAlternateReturn)
        return NO;

    return YES;
}

- (void)reloadEditorFromDiskIfSafe
{ [self reloadEditorFromDiskWithChangeLedgerOrigin:NO]; }

- (void)refreshEditorForChangeLedgerEffects:(NSArray *)effects
{
    NSString *path=[_editorDocument path], *parent;
    if ([path length]==0U) return;
    parent=[[[path stringByDeletingLastPathComponent] stringByStandardizingPath] stringByResolvingSymlinksInPath];
    for (id effect in effects) {
        NSString *otherParent;
        if (![effect isKindOfClass:[NSString class]]) continue;
        otherParent=[[[effect stringByDeletingLastPathComponent] stringByStandardizingPath] stringByResolvingSymlinksInPath];
        if ([[path lastPathComponent] isEqual:[effect lastPathComponent]] && [parent isEqual:otherParent]) {
            [self reloadEditorFromDiskWithChangeLedgerOrigin:YES];
            return;
        }
    }
}

- (void)reloadEditorFromDiskWithChangeLedgerOrigin:(BOOL)ledgerOrigin
{
    if (_editorDocument == nil ||
        ![_editorDocument hasChangedOnDisk]) {
        return;
    }

    /*
     * If the user explicitly kept a clean snapshot after an external
     * change, avoid repeating the same question on unrelated FSEvents.
     * Reopening the navigator item establishes a fresh disk view.
     */
    if (!ledgerOrigin && _editorDiskChanged &&
        ![_editorDocument isModified]) {
        return;
    }

    if ([_editorDocument isModified]) {
        BOOL firstConflict = !_editorDiskChanged;

        _editorDiskChanged = YES;
        [self updateEditorChrome];

        if (ledgerOrigin) [_editorStatusLabel setStringValue:@"Change Ledger Revert changed the file on disk; unsaved editor text was preserved."];
        if (firstConflict) {
            PCSourceDocument *document=[[_editorDocument retain] autorelease];
            PCWorkspace *workspace=[[_workspace retain] autorelease];
            NSString *draft=[[[_editorTextView string] copy] autorelease];
            NSInteger choice=NSRunAlertPanel(@"Source Changed on Disk",
                [NSString stringWithFormat:@"%@ changed on disk while this editor has unsaved text. Reloading discards the held text; Save a Copy preserves it at a new path.",[document displayName]],
                @"Reload from Disk", @"Keep Editing", @"Save a Copy…");
            if (_editorDocument != document || _workspace != workspace || ![[_editorTextView string] isEqual:draft]) return;
            if (choice == NSAlertOtherReturn) [self saveEditorConflictCopy];
            else if (choice == NSAlertDefaultReturn) {
                NSError *error=nil;
                if ([self agentOperationActive]) { NSBeep(); return; }
                if (![document reload:&error]) {
                    NSRunAlertPanel(@"Unable to Reload Source",@"%@",@"OK",nil,nil,([error localizedDescription] ?: @"The source could not be reloaded."));
                    return;
                }
                _editorDiskChanged=NO; _loadingEditorText=YES;
                [_editorTextView setString:[document text]]; [[_editorTextView undoManager] removeAllActions];
                _loadingEditorText=NO;
                [self configureEditorServicesForCurrentDocument]; [_editorLineNumberRuler refreshLineCache];
                [self updateProblemMarkersForOpenDocument]; [self updateDebuggerMarkersForOpenDocument]; [self updateEditorChrome];
            }
        }
        return;
    }

    NSError *error = nil;

    if (![_editorDocument reload:&error]) {
        [self updateEditorChrome];
        [_editorStatusLabel setStringValue:[NSString stringWithFormat:@"Source reload failed: %@. The next workspace update will retry.",
            ([error localizedDescription] != nil ? [error localizedDescription] : @"the source could not be read")]];

        if (error != nil) {
            NSRunAlertPanel(
                @"Unable to Reload Source",
                [error localizedDescription],
                @"OK",
                nil,
                nil);
        }

        return;
    }

    _editorDiskChanged = NO;

    _loadingEditorText = YES;
    [_editorTextView setString:[_editorDocument text]];
    [[_editorTextView undoManager] removeAllActions];
    _loadingEditorText = NO;

    [self configureEditorServicesForCurrentDocument];
    [_selectionHighlighter clearHighlight];
    [_selectionHighlighter refreshHighlight];
    [_editorLineNumberRuler refreshLineCache];
    [self updateProblemMarkersForOpenDocument];
    [self updateEditorChrome];

    [self appendOutput:
        [NSString stringWithFormat:
            (ledgerOrigin ? @"Reloaded source after Change Ledger Revert: %@\n" : @"Reloaded externally changed source file: %@\n"),
            [_editorDocument path]]];
}

- (BOOL)windowShouldClose:(id)sender
{
    /* G5C11 D-3: the main window is the only control surface (Stop, Resume, user-test return).  It is not closed while an Agent
     * operation is queued; closing it would leave a live run with no reachable Stop while Quit is refused. */
    if ([self agentOperationActive]) {
        if ([self offerToStopForClosing]) [self cancelAgent:self];
        return NO;
    }
    if (![self processCustodyAllowsExit] || ![self prepareToAbandonEditorChanges]) return NO;
    return [self processCustodyAllowsExit];
}

- (BOOL)textView:(NSTextView *)textView
       doCommandBySelector:(SEL)commandSelector
{
    if (textView != _agentPromptField)
        return NO;

    if (commandSelector == @selector(insertNewline:)) {
        NSEvent *event = [NSApp currentEvent];
        unsigned int modifiers =
            (event != nil ? [event modifierFlags] : 0);

        if ([self promptShouldInsertNewlineWithModifiers:modifiers]) {
            [textView insertNewlineIgnoringFieldEditor:self];
            return YES;
        }

        [self runAgentPrompt:textView];
        return YES;
    }

    return NO;
}

- (void)configurePermissionModeControl
{
    NSString *stored =
        [[NSUserDefaults standardUserDefaults]
            stringForKey:PCConductorAuthorityDefaultsKey];

    NSInteger index = 1;

    if ([stored isEqualToString:PCConductorAuthorityLow])
        index = 0;
    else if ([stored isEqualToString:PCConductorAuthorityHigh])
        index = 2;

    [_permissionModePopUp selectItemAtIndex:index];
}

- (NSString *)selectedPermissionMode
{
    NSInteger index = [_permissionModePopUp indexOfSelectedItem];

    if (index == 0)
        return PCConductorAuthorityLow;

    if (index == 2)
        return PCConductorAuthorityHigh;

    return PCConductorAuthorityMedium;
}

- (IBAction)permissionModeChanged:(id)sender
{
    NSString *mode = [self selectedPermissionMode];

    [[NSUserDefaults standardUserDefaults]
        setObject:mode
           forKey:PCConductorAuthorityDefaultsKey];

    [[NSUserDefaults standardUserDefaults] synchronize];

    if (_conductorPresenter != nil)
        [_conductorPresenter setPermissionMode:mode];

    [self appendAgentStatus:
        [NSString stringWithFormat:
            @"Authority set to %@. It applies to actions that have not started; the next task will retain this mode.",
            mode]];
}

- (void)conductorPresenterRequestTaskApproval:(NSMutableDictionary *)request
{
    NSAssert([NSThread isMainThread],
        @"Task approval UI must run on the main thread.");

    NSString *prompt = [request objectForKey:@"prompt"];

    NSAlert *alert = [[[NSAlert alloc] init] autorelease];
    [alert setMessageText:@"Allow Pantheon to act on this prompt?"];
    /* D18-08: the approval names exactly the capability classes that the
     * typed Authority setting does not grant; approving admits those only. */
    NSArray *capabilities = [request objectForKey:@"capabilities"];
    NSString *mode = [request objectForKey:@"permission_mode"];
    [alert setInformativeText:
        [NSString stringWithFormat:
            @"Authority is %@. This prompt needs capabilities that setting does "
             "not grant: %@.\n\n%@\n\nOne approval admits only these capabilities "
             "for the complete prompt. Pantheon's workspace, policy, history "
             "and rollback safeguards remain active.",
            ([mode length] > 0 ? mode : @"Low"),
            ([capabilities count] > 0 ? [capabilities componentsJoinedByString:@", "] : @"none listed"),
            (prompt != nil ? prompt : @"")]];
    /* Rev5 P10-7: the safe choice is the first (default, Return) button; approval is the explicit second button. */
    [alert addButtonWithTitle:@"Do Not Allow"];
    [alert addButtonWithTitle:@"Allow This Task"];

    NSInteger result = [alert runModal];
    [request setObject:[NSNumber numberWithBool:
        (result == NSAlertSecondButtonReturn)]
                   forKey:@"approved"];
}

- (void)conductorPresenterRequestWebResearchApproval:(NSMutableDictionary *)request
{
    NSAssert([NSThread isMainThread], @"Web research approval UI must run on the main thread.");
    NSString *tool = [request objectForKey:@"tool"];
    NSDictionary *arguments = [request objectForKey:@"arguments"];
    NSString *subject = [arguments objectForKey:([tool isEqualToString:@"web_fetch"] ? @"url" : @"query")];
    NSAlert *alert = [[[NSAlert alloc] init] autorelease];
    [alert setMessageText:@"Allow this external web research request?"];
    [alert setInformativeText:[NSString stringWithFormat:
        @"Web Search is set to Ask First. Pantheon Code proposes %@:\n\n%@\n\nOnly this one search/fetch is being approved.",
        (tool != nil ? tool : @"web research"), (subject != nil ? subject : @"")]];
    [alert addButtonWithTitle:@"Allow"];
    [alert addButtonWithTitle:@"Do Not Allow"];
    NSInteger result = [alert runModal];
    [request setObject:[NSNumber numberWithBool:(result == NSAlertFirstButtonReturn)] forKey:@"approved"];
}

/* Authority tiers (19 Dec 2026): Medium authority's veto.  Pantheon pauses, says what it wants to run, where it will make changes outside
 * the workspace and why; the user answers for this one command.  The safe choice is the default button. */
- (void)conductorPresenterRequestCommandTargetApproval:(NSMutableDictionary *)request
{
    NSAssert([NSThread isMainThread], @"Command approval UI must run on the main thread.");
    NSDictionary *arguments = [request objectForKey:@"arguments"];
    NSArray *targets = [request objectForKey:@"target_paths"];
    NSString *executable = ([[arguments objectForKey:@"executable"] isKindOfClass:[NSString class]] ? [arguments objectForKey:@"executable"] : @"");
    NSArray *commandArguments = ([[arguments objectForKey:@"arguments"] isKindOfClass:[NSArray class]] ? [arguments objectForKey:@"arguments"] : [NSArray array]);
    NSString *reason = ([[arguments objectForKey:@"reason"] isKindOfClass:[NSString class]] && [[arguments objectForKey:@"reason"] length] > 0U
        ? [arguments objectForKey:@"reason"] : @"(no reason given)");
    NSMutableArray *words = [NSMutableArray arrayWithObject:executable];
    NSEnumerator *e = [commandArguments objectEnumerator]; id word;
    while ((word = [e nextObject]) != nil) if ([word isKindOfClass:[NSString class]]) [words addObject:word];
    NSString *command = [words componentsJoinedByString:@" "];
    if ([command length] > 600U) command = [[command substringToIndex:600U] stringByAppendingString:@" ..."];
    NSAlert *alert = [[[NSAlert alloc] init] autorelease];
    [alert setMessageText:@"Pantheon wants to change files outside the workspace"];
    [alert setInformativeText:[NSString stringWithFormat:
        @"Authority is Medium, so Pantheon asks before changing the machine.\n\nWhy: %@\n\nCommand: %@\n\nIt may change files in:\n%@\n\n"
         "Only this one command is being approved. It runs without network access or administrator rights, and cannot change anything outside these folders and the workspace.",
        reason, command, ([targets count] > 0U ? [targets componentsJoinedByString:@"\n"] : @"(none)")]];
    [alert addButtonWithTitle:@"Do Not Allow"];
    [alert addButtonWithTitle:@"Allow"];
    NSInteger result = [alert runModal];
    [request setObject:[NSNumber numberWithBool:(result == NSAlertSecondButtonReturn)] forKey:@"approved"];
}

- (IBAction)runAgentPrompt:(id)sender
{
        if (_workspace == nil || _conductorPresenter == nil) {
        [self w33ShowSendFailure:@"Open a workspace before sending a message."];
        return;
    }

    /* RC582 R10 (review R10-3): while a message is still being recorded its text stays in the box; sending it again now (as a
     * new task or a continuation) would deliver it twice. */
    if (_agentMessageInFlight) {
        NSBeep();
        return;
    }

    /* RC582 R10 MID-RUN MESSAGES: while a task runs, Send gives the text to that task (it reaches the agent with its next
     * request); nothing new starts, and the editor is not saved under the running agent (a message is not a task start). */
    if ([[_agentQueue operations] count] > 0) {
        /* Owner, 12 Dec: the view decides the kind of task, for a running task too.  This covers Send, LAN Send and Fix. */
        NSString *mismatch=[self viewMismatchForTaskAction:@"send it a message"];
        if (mismatch!=nil) { [self w33ShowSendFailure:mismatch]; return; }
        [self submitAgentMessageToRunningTask];
        return;
    }
    if ([_conductorPresenter hasPendingClose]) { [self enqueuePendingCloseRetry]; return; }
    if ([_conductorPresenter hasExecutionCustody]) {
        [self w33ShowSendFailure:@"The investigation is still settling; no message was sent."];
        return;
    }

    if ([_conductorPresenter recoverableTaskInfo]==nil) {
        NSString *discoveryError=nil; NSArray *found=[_conductorPresenter discoverRecoverableLineages:&discoveryError];
        if (found==nil || ([found count]>0U && [_conductorPresenter recoverableTaskInfo]==nil)) {
            if(discoveryError!=nil) [self appendAgentStatus:discoveryError];
            [self appendAgentStatus:[self w16SelectionGuidance]];
            [_resultActionNotice release]; _resultActionNotice=[[self w16SelectionGuidance] copy]; _recoveryNotice=NO; _actionSelectionRequired=YES; [self refreshActionBanner]; return;
        }
    }
    {
        /* Owner, 12 Dec: a task continues only in its own view; Send never carries a task of the other kind on from here. */
        NSDictionary *retainedSnapshot=[_agentPresentationState objectForKey:@"_l16_snapshot"];
        id retainedTask=[retainedSnapshot objectForKey:@"task_identifier"];
        if ([_conductorPresenter recoverableTaskInfo]!=nil && [retainedTask isKindOfClass:[NSString class]] && [retainedTask length]>0U) {
            BOOL retainedCoding=[[retainedSnapshot objectForKey:@"task_class"] isEqual:@"CODING"];
            if (retainedCoding != [_layoutMode isEqual:@"development"]) {
                [self w33ShowSendFailure:(retainedCoding ? @"This workspace's task is a Development task. Switch to the Development view to continue it."
                                                         : @"This workspace's task is an Investigation. Switch to the Investigation view to continue it.")];
                return;
            }
        }
    }

    NSDictionary *currentProjection=[_conductorPresenter canonicalProjection];
    if (([[currentProjection objectForKey:@"state_name"] isEqual:@"ENDED"] && [[currentProjection objectForKey:@"reason_name"] isEqual:@"USER"]) &&
        [[[_agentPromptField string] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] length]==0U) {
        [self w33ShowSendFailure:@"Send a nonempty message to reopen the user-ended investigation."];
        return;
    }

    /*
     * Disk is the authority shared by the human editor and agent.
     * Do not begin an agent task against unsaved editor contents.
     */
    if (![self saveCurrentEditor])
        return;

    NSString *prompt = [[[_agentPromptField string] copy] autorelease];
    prompt = [prompt stringByTrimmingCharactersInSet:
            [NSCharacterSet whitespaceAndNewlineCharacterSet]];

    if ([prompt length] > 0U && !_w59SendHeld && [[self window] attachedSheet]==nil && [self outstandingUserTestRequestIdentifier] != nil) {
        /* W59 (owner, 18 Dec): Pantheon reads nothing until an outstanding test's result is recorded, and the outcome is always the
         * user's own choice.  So a message typed now opens the same question as Record Result…, with the message as its note:
         * choosing how the test went records both, and the investigation carries on.  Cancel sends the message the ordinary way
         * (kept until the result is recorded).  Only the presentation changes: the result goes through the existing route. */
        [_w59PromptNote release]; _w59PromptNote=[prompt copy];
        [self returnUserTest:nil];
        if ([[self window] attachedSheet]!=nil) return;   /* none was attached before: this is the question (or the choice of test) */
        [_w59PromptNote release]; _w59PromptNote=nil;   /* no question could open: the message goes the ordinary way */
    }

    if ([prompt length] == 0) {
        /* UI-09 / R-3 (restored 15 Dec): with nothing typed and a user test outstanding, Send asks how the test went
         * (the bar's Record Result…).  The question only captures; the conductor decides what the result means. */
        if ([self outstandingUserTestRequestIdentifier] != nil) {
            [self returnUserTest:nil];
            return;
        }
        NSDictionary *projection = [_conductorPresenter canonicalProjection];
        BOOL externalWait=NO;
        for (NSDictionary *dependency in [projection objectForKey:@"dependencies"])
            if (strcmp(pc_xp_dependency_kind_name([[dependency objectForKey:@"kind"] intValue]), "EXTERNAL_EVIDENCE") == 0 &&
                [[dependency objectForKey:@"owner_state"] intValue] != 1 && [[dependency objectForKey:@"owner_state"] intValue] != 2) externalWait=YES;
        if ([projection objectForKey:@"user_action"] == nil && externalWait && [[projection objectForKey:@"state_name"] isEqual:@"WAITING"]) {
            NSDictionary *refresh = [_conductorPresenter refreshUserActionProjection];
            if (![[refresh objectForKey:@"ok"] boolValue]) {
                if ([_conductorPresenter hasPendingClose]) { [self agentOperationFinished:refresh]; return; }
                [self appendAgentText:[NSString stringWithFormat:@"\n%@\n", ([refresh objectForKey:@"error"] ?: @"Outstanding action is unavailable.")]];
                return;
            }
            projection = [_conductorPresenter canonicalProjection];
            PCAgentInstallSnapshot(_agentPresentationState,_agentRecentActivities,_conductorPresenter,[_conductorPresenter taskPresentationSnapshot]);
            [self renderAgentPresentation]; [self publishRemoteObserverSnapshot];
            if ([self outstandingUserTestRequestIdentifier] != nil) {
                [self returnUserTest:nil];
                return;
            }
        }
        NSDictionary *action = [projection objectForKey:@"user_action"];
        if ([[action objectForKey:@"kind"] isEqual:@"EXTERNAL_EVIDENCE"]) {
            [self appendAgentAnswer:([projection objectForKey:@"answer"] ?: @"Pantheon Code is waiting for an acquisition.")];
            if ([[projection objectForKey:@"intervention_workspace_path"] length] > 0U)
                [self appendAgentInterventionFolderLink:[projection objectForKey:@"intervention_workspace_path"] label:([projection objectForKey:@"intervention_label"] ?: @"Open Acquisition Folder")];
            return;
        }
        if ([[projection objectForKey:@"state_name"] isEqual:@"PAUSED"] &&
            [[projection objectForKey:@"blank_resume_eligible"] boolValue] &&
            [[projection objectForKey:@"task_identifier"] isKindOfClass:[NSString class]] &&
            [[projection objectForKey:@"task_identifier"] length]>0U) {
            [_conductorPresenter setPermissionMode:[self selectedPermissionMode]];
            [self setAgentControlsForRunningTask];
            NSDictionary *context=[NSDictionary dictionaryWithObjectsAndKeys:_conductorPresenter,@"presenter",
                [NSNumber numberWithBool:YES],@"resume_without_message",
                [projection objectForKey:@"task_identifier"],@"resume_lineage",nil];
            NSInvocationOperation *operation=[[[NSInvocationOperation alloc] initWithTarget:self
                selector:@selector(runAgentOperation:) object:context] autorelease];
            [self w60CancelCloseRetryRequest];   /* any new operation owns its own close: a retry Stop left is dropped (20-12, Astra) */
            [_agentQueue addOperation:operation];
            return;
        }
        NSBeep();
        return;
    }
    /* RC582 R10 (review R10-4): a new prompt starts a new entry; earlier undelivered notices belong to their own task (the engine
     * keeps those messages with that task), so the window stops reporting them here. */
    [_agentQueuedMessageIdentifiers removeAllObjects];
    [_agentPresentedUnclaimedIdentifiers removeAllObjects];
    [_agentInterventionRelativePath release]; _agentInterventionRelativePath = nil;
    [_agentInterventionLabel release]; _agentInterventionLabel = nil;

    [_conductorPresenter setPermissionMode:[self selectedPermissionMode]];

    /*
     * AI findings belong to the most recently completed Agent response.
     * Starting a new task clears only that opinion layer; compiler/toolchain
     * diagnostics remain available from Problems/build state.
     */
    [_agentSourceFindings removeAllObjects];
    [self updateProblemMarkersForOpenDocument];

    [_agentPromptField setString:@""];
    [self setAgentControlsForRunningTask];   /* RC582 R10: the prompt stays usable for mid-run messages */

    NSString *currentAgentText = [_agentTextView string];

    {
        /* The welcome lines leave once the conversation starts. */
        NSTextStorage *storage=[_agentTextView textStorage]; NSUInteger at=0U;
        while (at<[storage length]) {
            NSRange range; id welcome=[storage attribute:@"PCW36Welcome" atIndex:at longestEffectiveRange:&range inRange:NSMakeRange(at,[storage length]-at)];
            if (welcome!=nil) { [storage deleteCharactersInRange:range]; continue; }
            at=NSMaxRange(range);
        }
        currentAgentText=[_agentTextView string];
    }
    if ([currentAgentText isEqualToString:@"Open a workspace to begin."]) {
        [_agentTextView setString:@""];
    }
    else if ([currentAgentText length] > 0) {
        [self appendAgentText:@"\n"];
    }

    {
        /* Owner, 12 Dec (IDE review item 3): in Development a message names the file open in the editor and any selected lines,
         * so "fix this" means this file.  Shown in the message as sent; Investigations are unchanged. */
        NSString *editorContext=[self developmentEditorContext];
        if (editorContext!=nil) prompt=[NSString stringWithFormat:@"%@\n\n(%@)",prompt,editorContext];
    }
    [self appendAgentSpeaker:@"You"
                     message:prompt];

    [self appendAgentText:@"\n"];


    NSMutableDictionary *context = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        prompt, @"prompt", _conductorPresenter, @"presenter", nil];
    [context setObject:([_layoutMode isEqual:@"development"] ? @"CODING" : @"INVESTIGATION") forKey:@"task_class"];   /* owner, 12 Dec: the view you are in is the kind of task you start */
    if ([_agentUserRequiredDeliverables count]>0U) [context setObject:_agentUserRequiredDeliverables forKey:@"user_required_deliverables"];
    if (_w42FixTargets!=nil && [_layoutMode isEqual:@"development"]) [context setObject:_w42FixTargets forKey:@"fix_targets"];   /* 13 Dec: Fix of reported findings */
    [self updateAgentRequirementsButton];

    NSInvocationOperation *operation = [[[NSInvocationOperation alloc]
        initWithTarget:self
              selector:@selector(runAgentOperation:)
                object:context] autorelease];

    [self w60CancelCloseRetryRequest];   /* any new operation owns its own close: a retry Stop left is dropped (20-12, Astra) */
    [_agentQueue addOperation:operation];
}

/* A user test's outcome is the user's own answer to Record Result… (returnUserTest:, restored 15 Dec); the model cannot record it. */
/* The request id of the outstanding USER_TEST dependency (the owner's own record identity). nil while a run is active or when none
 * is outstanding.  G5C6 (N2): the request identity comes from the conductor presenter's derivation over canonical dependency records at action time, never
 * from the retained presentation snapshot. */
- (NSString *)outstandingUserTestRequestIdentifier
{
    return (_conductorPresenter != nil ? [_conductorPresenter outstandingUserTestRequestIdentifier] : nil);
}

/* F8-007 (owner decision): the user's explicit End Investigation, separate from the model's scientific conclusion.  It invokes the
 * conductor presenter's typed end entry (engine USER_END; the ENDED record says ended_by=USER and carries no scientific outcome).  The user
 * can reopen the investigation later with a new message (the existing re-entry). */
- (IBAction)endAgentInvestigation:(id)sender
{
    NSString *state = [[_conductorPresenter recoverableTaskInfo] objectForKey:@"state"];
    (void)sender;
    if (_workspace == nil || _conductorPresenter == nil ||
        !([state isEqual:@"WAITING"] || [state isEqual:@"PAUSED"] || [state isEqual:@"INTERRUPTED"])) { NSBeep(); return; }
    if ([self agentOperationActive]) {
        NSBeep();
        [self appendAgentText:@"\nThe agent is already working.\n"];
        return;
    }
    if (NSRunAlertPanel(@"End Investigation",
            @"End the retained investigation now?\n\nIt is recorded as ended by you, not as a conclusion by the model. Its records and evidence are kept, and you can reopen it later with a new message.",
            @"End Investigation", @"Cancel", nil) != NSAlertDefaultReturn) return;
    [self setAgentControlsForRunningTask];
    [self appendAgentText:@"\n"];
    [self appendAgentSpeaker:@"Pantheon Code" message:@"Ending the retained investigation at your request…"];
    {
        NSDictionary *context = [NSDictionary dictionaryWithObjectsAndKeys:
            [NSNumber numberWithBool:YES], @"end_investigation", _conductorPresenter, @"presenter", nil];
        NSInvocationOperation *operation = [[[NSInvocationOperation alloc]
            initWithTarget:self selector:@selector(runAgentOperation:) object:context] autorelease];
        [self w60CancelCloseRetryRequest];   /* any new operation owns its own close: a retry Stop left is dropped (20-12, Astra) */
        [_agentQueue addOperation:operation];
    }
}

/* Gate 2 K (UNVERIFIED): the user's explicit scope change for one user-required deliverable.  Every field is typed by the user here; nothing is
 * prefilled from the model.  The presenter (conductor) retains the statement as a user record and commits the S1 revision; the investigation is
 * not resumed.  Nothing is sent unless the user presses Record Scope Change with all three fields filled. */
- (IBAction)recordAgentScopeChange:(id)sender
{
    NSString *state = [[_conductorPresenter recoverableTaskInfo] objectForKey:@"state"];
    NSView *accessory = [[[NSView alloc] initWithFrame:NSMakeRect(0.0, 0.0, 440.0, 112.0)] autorelease];
    NSTextField *deliverableLabel = [[[NSTextField alloc] initWithFrame:NSMakeRect(0.0, 88.0, 92.0, 17.0)] autorelease];
    NSTextField *changeLabel = [[[NSTextField alloc] initWithFrame:NSMakeRect(0.0, 54.0, 92.0, 17.0)] autorelease];
    NSTextField *statementLabel = [[[NSTextField alloc] initWithFrame:NSMakeRect(0.0, 20.0, 92.0, 17.0)] autorelease];
    NSTextField *deliverableField = [[[NSTextField alloc] initWithFrame:NSMakeRect(96.0, 84.0, 344.0, 22.0)] autorelease];
    NSPopUpButton *changePopUp = [[[NSPopUpButton alloc] initWithFrame:NSMakeRect(96.0, 49.0, 200.0, 26.0) pullsDown:NO] autorelease];
    NSTextField *statementField = [[[NSTextField alloc] initWithFrame:NSMakeRect(96.0, 16.0, 344.0, 22.0)] autorelease];
    NSAlert *alert = [[[NSAlert alloc] init] autorelease];
    NSTextField *labels[3];
    NSString *deliverable, *statement;
    int index;
    (void)sender;
    if (_workspace == nil || _conductorPresenter == nil ||
        !([state isEqual:@"WAITING"] || [state isEqual:@"PAUSED"] || [state isEqual:@"INTERRUPTED"])) { NSBeep(); return; }
    if ([self agentOperationActive]) {
        NSBeep();
        [self appendAgentText:@"\nThe agent is already working.\n"];
        return;
    }
    labels[0] = deliverableLabel; labels[1] = changeLabel; labels[2] = statementLabel;
    [deliverableLabel setStringValue:@"Deliverable"];
    [changeLabel setStringValue:@"Change"];
    [statementLabel setStringValue:@"Your statement"];
    for (index = 0; index < 3; index++) {
        [labels[index] setEditable:NO]; [labels[index] setBordered:NO];
        [labels[index] setDrawsBackground:NO]; [labels[index] setSelectable:NO];
        [accessory addSubview:labels[index]];
    }
    [changePopUp addItemsWithTitles:[NSArray arrayWithObjects:@"EXCLUDED", @"REDUCED", @"REPLACED", nil]];
    [accessory addSubview:deliverableField];
    [accessory addSubview:changePopUp];
    [accessory addSubview:statementField];
    [alert setMessageText:@"Record A Scope Change"];
    [alert setInformativeText:@"Authorise a change to one user-required deliverable of this investigation. Enter the deliverable's identifier exactly as the commission names it, choose the change, and say in your own words what you are authorising. Your statement is kept as your own record and is shown to the agent unchanged. This does not resume the investigation, and silence or a message you did not write here is never an authorisation."];
    [alert setAccessoryView:accessory];
    [alert addButtonWithTitle:@"Record Scope Change"];
    [alert addButtonWithTitle:@"Cancel"];
    if ([alert runModal] != NSAlertFirstButtonReturn) return;
    deliverable = [[deliverableField stringValue] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    statement = [[statementField stringValue] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if ([deliverable length] == 0U || [statement length] == 0U) {
        NSBeep();
        [self appendAgentText:@"\nNo scope change was recorded: the deliverable and your statement are both required.\n"];
        return;
    }
    [self setAgentControlsForRunningTask];
    [self appendAgentText:@"\n"];
    [self appendAgentSpeaker:@"Pantheon Code" message:@"Recording your scope change…"];
    {
        NSDictionary *scope = [NSDictionary dictionaryWithObjectsAndKeys:deliverable, @"deliverable", [changePopUp titleOfSelectedItem], @"change", statement, @"statement", nil];
        NSDictionary *context = [NSDictionary dictionaryWithObjectsAndKeys:scope, @"scope_change", _conductorPresenter, @"presenter", nil];
        NSInvocationOperation *operation = [[[NSInvocationOperation alloc]
            initWithTarget:self selector:@selector(runAgentOperation:) object:context] autorelease];
        [self w60CancelCloseRetryRequest];   /* any new operation owns its own close: a retry Stop left is dropped (20-12, Astra) */
        [_agentQueue addOperation:operation];
    }
}

- (void)conductorPresenter:(id<PCConductorPresenting>)presenter
            didCommitTurn:(unsigned int)turn
{
    NSNumber *turnNumber = [NSNumber numberWithUnsignedInt:turn];
    [self performPresenterCallback:@selector(remoteObserverCommittedTurn:) presenter:presenter object:turnNumber];
}

- (void)remoteObserverCommittedTurn:(NSNumber *)turnNumber
{
    /* D17-03: the committed turn count is the conductor record's (turns_used); this is only the publish boundary. */
    (void)turnNumber;
    [self publishRemoteObserverSnapshot];
}

/* `presentation` = {state: NSNumber(PCUIState), state_name, reason_name} from the conductor record (PCConductorPresenting.h);
 * nil while the task is in preflight, which is a presentation condition and not an execution state. */
- (void)conductorPresenter:(id<PCConductorPresenting>)presenter
   didChangeExecutionState:(NSDictionary *)presentation
            taskIdentifier:(NSString *)taskIdentifier
{
    BOOL have = [presentation isKindOfClass:[NSDictionary class]];
    NSString *stateName = (have ? [presentation objectForKey:@"state_name"] : nil);
    NSString *reasonName = (have ? [presentation objectForKey:@"reason_name"] : nil);
    if (![stateName isKindOfClass:[NSString class]]) stateName = @"PREFLIGHT";
    NSDictionary *update = [NSDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithInt:(have ? [[presentation objectForKey:@"state"] intValue] : (int)PCUIStateNone)], @"state",
        (([reasonName isKindOfClass:[NSString class]] && [reasonName length] > 0U) ? [NSString stringWithFormat:@"%@ (%@)", stateName, reasonName] : stateName), @"state_name",
        (taskIdentifier != nil ? taskIdentifier : @""), @"task_identifier",
        ([presentation objectForKey:@"_l16_snapshot"] ?: [NSDictionary dictionary]), @"_l16_snapshot",
        nil];

    [self performPresenterCallback:@selector(applyAgentTaskStateUpdate:) presenter:presenter object:update];
}

- (void)refreshLiveRunRow:(NSString *)key
{
    NSMutableDictionary *run=[_liveRunRows objectForKey:key]; if (run==nil) return;
    /* 21 Dec (owner): in an Investigation the conversation shows what Pantheon says at each step as it says it (w61AppendStepNote),
     * between the messages, as the web page's "What Pantheon has been doing" does; the collapsible run card is not shown.  The
     * turns and calls of each run stay under Investigations (select the run) and in Export.  Development keeps its run card. */
    if ([_layoutMode isEqual:@"investigation"]) return;
    /* 20 Dec (G5 Working-stage lag, Astra): the counts are kept as lines arrive (appendLiveRunActivity) and only the lines
     * that will be shown are read, newest first: a collapsed run reads at most its last five.  Before, every activity
     * walked the whole run twice. */
    NSUInteger decisions=[[run objectForKey:@"count_decisions"] unsignedIntegerValue], steps=[[run objectForKey:@"count_steps"] unsignedIntegerValue];
    NSUInteger shownTotal=[[run objectForKey:@"count_shown"] unsignedIntegerValue];
    NSDate *end=[run objectForKey:@"finished"]; if (end==nil) end=[NSDate date];
    NSUInteger seconds=(NSUInteger)MAX(0.0,[end timeIntervalSinceDate:[run objectForKey:@"started"]]);
    BOOL expanded=[[run objectForKey:@"expanded"] boolValue], live=([run objectForKey:@"finished"]==nil);
    /* 12 Dec (owner): show what Pantheon did ("Read RVBoard.m, lines 1–80"), not engine bookkeeping. */
    NSMutableArray *shown=[NSMutableArray array];
    NSArray *display=[run objectForKey:@"shown_lines"];   /* kept by appendLiveRunActivity (Astra r2: no scan of hidden lines) */
    /* 20 Dec (owner): the Investigation overview says what Pantheon is doing in its own words (its notes); the calls it made,
     * commands included, stay in the investigation's history, where each run lists its turns and calls. Development is
     * unchanged. Nothing new is recorded: the notes are the lines already kept, read newest first. */
    BOOL wordsOnly=[_layoutMode isEqual:@"investigation"];
    if (wordsOnly) {
        NSUInteger wanted=(expanded ? NSUIntegerMax : (live ? 2U : 0U));
        NSMutableArray *newestFirst=[NSMutableArray array]; NSString *line; NSEnumerator *e;
        if (display!=nil || [[run objectForKey:@"lines"] count]==0U) {
            e=[display reverseObjectEnumerator];
            while ([newestFirst count]<wanted && (line=[e nextObject])!=nil) if ([line hasPrefix:@"“"]) [newestFirst addObject:line];
        } else {
            e=[[run objectForKey:@"lines"] reverseObjectEnumerator];
            while ([newestFirst count]<wanted && (line=[e nextObject])!=nil)
                if ([line hasPrefix:@"Note: "]) [newestFirst addObject:[NSString stringWithFormat:@"“%@”",[line substringFromIndex:6U]]];
        }
        [shown addObjectsFromArray:[[newestFirst reverseObjectEnumerator] allObjects]];
        shownTotal=[[run objectForKey:@"count_notes"] unsignedIntegerValue];
    } else if (display!=nil || [[run objectForKey:@"lines"] count]==0U) {
        NSUInteger wanted=(expanded ? [display count] : (live ? MIN((NSUInteger)5U,[display count]) : 0U));
        if (wanted>0U) [shown addObjectsFromArray:[display subarrayWithRange:NSMakeRange([display count]-wanted,wanted)]];
    } else {
        NSUInteger wanted=(expanded ? NSUIntegerMax : (live ? 5U : 0U)); NSEnumerator *e=[[run objectForKey:@"lines"] reverseObjectEnumerator]; NSString *line;
        NSMutableArray *newestFirst=[NSMutableArray array];
        while ([newestFirst count]<wanted && (line=[e nextObject])!=nil) {
            if ([line hasPrefix:@"Step: "]) [newestFirst addObject:[line substringFromIndex:6U]];
            else if ([line hasPrefix:@"Note: "]) [newestFirst addObject:[NSString stringWithFormat:@"“%@”",[line substringFromIndex:6U]]];
        }
        [shown addObjectsFromArray:[[newestFirst reverseObjectEnumerator] allObjects]];
    }
    if (steps==0U) steps=decisions;
    NSString *label=[NSString stringWithFormat:@"%@ Run %@ · %@%lu step%@ · %lu min %02lu s\n",([[run objectForKey:@"expanded"] boolValue]?@"▾":@"▸"),[run objectForKey:@"number"],([run objectForKey:@"finished"]==nil?@"working · ":@""),(unsigned long)steps,(steps==1U?@"":@"s"),(unsigned long)(seconds/60U),(unsigned long)(seconds%60U)];
    NSDictionary *runAttributes=[NSDictionary dictionaryWithObjectsAndKeys:[NSFont systemFontOfSize:11.0],NSFontAttributeName,PCW33RGB(0x2B2B2BU),NSForegroundColorAttributeName,nil];
    NSMutableAttributedString *replacement=[[[NSMutableAttributedString alloc] initWithString:label attributes:runAttributes] autorelease];
    if ([label length]>0U) [replacement addAttribute:NSForegroundColorAttributeName value:PCW33RGB(0x555A61U) range:NSMakeRange(0,1)];
    [replacement addAttribute:NSLinkAttributeName value:[@"pantheoncode://live-run/" stringByAppendingString:key] range:NSMakeRange(0,[label length]-1U)];
    {
        /* Expanded: everything. Collapsed while working: the latest few, so progress is visible without opening it. */
        NSUInteger earlier=(!expanded && live && shownTotal>[shown count] ? shownTotal-[shown count] : 0U), first=0U;
        NSDictionary *noteAttributes=[NSDictionary dictionaryWithObjectsAndKeys:[[NSFontManager sharedFontManager] convertFont:[NSFont systemFontOfSize:11.0] toHaveTrait:NSItalicFontMask],NSFontAttributeName,PCW33RGB(0x555A61U),NSForegroundColorAttributeName,nil];
        if (earlier>0U) [replacement appendAttributedString:[[[NSAttributedString alloc] initWithString:[NSString stringWithFormat:@"    … %lu earlier\n",(unsigned long)earlier] attributes:noteAttributes] autorelease]];
        NSUInteger index;
        for (index=first; index<[shown count]; index++) {
            NSString *line=[shown objectAtIndex:index];
            [replacement appendAttributedString:[[[NSAttributedString alloc] initWithString:[NSString stringWithFormat:@"    %@\n",line] attributes:([line hasPrefix:@"“"]?noteAttributes:runAttributes)] autorelease]];
        }
    }
    [replacement addAttribute:@"PCW33LiveRun" value:key range:NSMakeRange(0,[replacement length])];
    PCConversationIndentBlock(replacement);
    NSTextStorage *storage=[_agentTextView textStorage]; NSUInteger limit=[storage length];
    /* 13 Dec (owner): a reader following at the bottom stays there as the run grows (it was left just above the end). */
    BOOL following=(NSMaxY([[_agentScroll contentView] bounds])>=NSMaxY([[_agentScroll documentView] frame])-4.0);
    /* 19 Dec (G5 Working-stage lag): the run being refreshed is the newest one, at or near the end, so it is looked for from
     * the end.  Walking from the start crossed the whole transcript for every step, on the main thread. */
    while (limit>0U) {
        NSRange range; id value=[storage attribute:@"PCW33LiveRun" atIndex:limit-1U longestEffectiveRange:&range inRange:NSMakeRange(0U,limit)];
        if ([value isEqual:key]) {
            NSDictionary *attrs=[storage attributesAtIndex:range.location effectiveRange:NULL];
            for (NSString *name in [NSArray arrayWithObjects:@"PCW33TaskKey",@"PCW33EventTime",@"PCW33EventKind",@"PCW33EventID",nil]) { id v=[attrs objectForKey:name]; if (v!=nil) [replacement addAttribute:name value:v range:NSMakeRange(0,[replacement length])]; }
            [storage replaceCharactersInRange:range withAttributedString:replacement];
            if (following) [self showNewestAgentMessage:nil];
            return;
        }
        if (range.length==0U) break; limit=range.location;
    }
    [self appendAgentAttributedString:replacement];
}

- (void)beginLiveRunForTask:(NSString *)task
{
    if (![task isKindOfClass:[NSString class]] || [task length]==0U) return;
    if (_activeLiveRunKey!=nil && [[[_liveRunRows objectForKey:_activeLiveRunKey] objectForKey:@"task"] isEqual:task]) return;
    [_activeLiveRunKey release]; _activeLiveRunKey=[[NSString stringWithFormat:@"%lu",(unsigned long)++_liveRunSequence] copy];
    NSDictionary *record=[_tasksPane taskRecordForLineage:task]; NSDictionary *summary=[PCTasksPane w33RunSummaryForTask:record];
    NSUInteger recordedRuns=[[summary objectForKey:@"run_count"] unsignedIntegerValue];
    NSString *number=(summary!=nil ? [NSString stringWithFormat:@"%lu",(unsigned long)(recordedRuns+([[summary objectForKey:@"open_run"] boolValue]?0U:1U))] : @"1");
    NSMutableDictionary *run=[NSMutableDictionary dictionaryWithObjectsAndKeys:task,@"task",number,@"number",[NSDate date],@"started",[NSMutableArray array],@"lines",[NSMutableArray array],@"shown_lines",[NSNumber numberWithBool:NO],@"expanded",nil];
    NSDictionary *selection=PCAgentSelection(_conductorPresenter,[_agentPresentationState objectForKey:@"_l16_snapshot"]);
    if (selection!=nil) [run setObject:selection forKey:@"selection"];
    NSDictionary *snapshot=[_agentPresentationState objectForKey:@"_l16_snapshot"];
    if ([[snapshot objectForKey:@"task_class"] isEqual:@"CODING"] && [task isEqual:[_changeLedger currentTaskIdentifier]]) {
        NSDictionary *projection=[_changeLedger taskChangesProjectionIncludingDiffs:NO];
        if ([[projection objectForKey:@"unreadable_count"] unsignedIntegerValue]==0U) {
            NSMutableSet *ids=[NSMutableSet set];
            for (NSDictionary *edit in [projection objectForKey:@"edits"]) if ([[edit objectForKey:@"active"] boolValue] && [[edit objectForKey:@"edit_id"] length]>0U) [ids addObject:[edit objectForKey:@"edit_id"]];
            [run setObject:ids forKey:@"startEdits"];
        }
    }
    [_liveRunRows setObject:run forKey:_activeLiveRunKey]; [self refreshLiveRunRow:_activeLiveRunKey];
}

- (void)appendDevelopmentCardsForRun:(NSMutableDictionary *)run key:(NSString *)key
{
    NSSet *start=[run objectForKey:@"startEdits"]; NSString *task=[run objectForKey:@"task"];
    NSDictionary *projection=(start!=nil && [task isEqual:[_changeLedger currentTaskIdentifier]] ? [_changeLedger taskChangesProjectionIncludingDiffs:YES] : nil);
    NSMutableDictionary *byPath=[NSMutableDictionary dictionary];
    if (projection!=nil && [[projection objectForKey:@"unreadable_count"] unsignedIntegerValue]==0U) for (NSDictionary *edit in [projection objectForKey:@"edits"]) {
        NSString *ident=[edit objectForKey:@"edit_id"], *path=[edit objectForKey:@"path"];
        if ([[edit objectForKey:@"active"] boolValue] && [ident length]>0U && [path length]>0U && ![start containsObject:ident]) [byPath setObject:edit forKey:path];
    }
    NSArray *paths=[[byPath allKeys] sortedArrayUsingSelector:@selector(compare:)]; NSMutableArray *cards=[NSMutableArray array];
    /* 13 Dec (owner): the cards sat flush against the run, unindented and in another size; they are now one block, spaced
     * and indented like the run above them, in its font. */
    NSMutableAttributedString *block=[[[NSMutableAttributedString alloc] init] autorelease];
    for (NSString *path in paths) {
        NSDictionary *edit=[byPath objectForKey:path]; NSUInteger additions=0U, removals=0U; NSString *diff=[edit objectForKey:@"diff"];
        if ([diff isKindOfClass:[NSString class]]) for (NSString *line in [diff componentsSeparatedByString:@"\n"]) {
            if ([line hasPrefix:@"+"] && ![line hasPrefix:@"+++"]) additions++; else if ([line hasPrefix:@"-"] && ![line hasPrefix:@"---"]) removals++;
        }
        NSString *summary=([diff isKindOfClass:[NSString class]] ? [NSString stringWithFormat:@" (+%lu/−%lu)",(unsigned long)additions,(unsigned long)removals] : @"");
        NSString *label=[NSString stringWithFormat:@"Change: %@%@  Open\n",path,summary];
        NSMutableAttributedString *card=[[[NSMutableAttributedString alloc] initWithString:label] autorelease]; NSRange open=[label rangeOfString:@"Open" options:NSBackwardsSearch];
        NSString *link=[NSString stringWithFormat:@"pantheoncode://run-card/%@/%lu",key,(unsigned long)[cards count]];
        [card addAttribute:NSLinkAttributeName value:link range:open]; [card addAttribute:NSForegroundColorAttributeName value:PCW33RGB(0x1D55B3U) range:open]; [card addAttribute:@"PCW33Card" value:link range:open];
        [cards addObject:[NSDictionary dictionaryWithObjectsAndKeys:task,@"task",[edit objectForKey:@"edit_id"],@"edit",nil]];
        [block appendAttributedString:card];
    }
    NSDictionary *build=[run objectForKey:@"finishedBuild"]; NSString *buildID=[build objectForKey:@"build_identifier"];
    if ([buildID isKindOfClass:[NSString class]] && [buildID length]>0U) {
        NSString *label=[NSString stringWithFormat:@"Build: %@  Open\n",([[build objectForKey:@"build_succeeded"] boolValue]?@"Succeeded":@"Failed")];
        NSMutableAttributedString *card=[[[NSMutableAttributedString alloc] initWithString:label] autorelease]; NSRange open=[label rangeOfString:@"Open" options:NSBackwardsSearch];
        NSString *link=[NSString stringWithFormat:@"pantheoncode://run-card/%@/%lu",key,(unsigned long)[cards count]];
        [card addAttribute:NSLinkAttributeName value:link range:open]; [card addAttribute:NSForegroundColorAttributeName value:PCW33RGB(0x1D55B3U) range:open]; [card addAttribute:@"PCW33Card" value:link range:open];
        [cards addObject:[NSDictionary dictionaryWithObjectsAndKeys:task,@"task",buildID,@"build",[NSNumber numberWithBool:[[build objectForKey:@"build_succeeded"] boolValue]],@"succeeded",nil]]; [block appendAttributedString:card];
    }
    [run setObject:cards forKey:@"cards"];
    if ([block length]>0U) {
        [block addAttribute:NSFontAttributeName value:[NSFont systemFontOfSize:11.0] range:NSMakeRange(0,[block length])];
        [block addAttribute:@"PCW39RunCards" value:key range:NSMakeRange(0,[block length])];
        [self appendAgentAttributedString:block];
    }
}

- (void)finishLiveRun
{
    NSMutableDictionary *run=[_liveRunRows objectForKey:_activeLiveRunKey];
    if (run!=nil) { [run setObject:[NSDate date] forKey:@"finished"]; [self refreshLiveRunRow:_activeLiveRunKey]; [self appendDevelopmentCardsForRun:run key:_activeLiveRunKey]; }
    [_activeLiveRunKey release]; _activeLiveRunKey=nil;
}

- (BOOL)appendLiveRunActivity:(NSString *)activity
{
    NSMutableDictionary *run=[_liveRunRows objectForKey:_activeLiveRunKey]; if (run==nil) return NO;
    if ([run objectForKey:@"selection"]==nil) {
        NSDictionary *snapshot=[_agentPresentationState objectForKey:@"_l16_snapshot"];
        NSDictionary *selection=PCAgentSelection(_conductorPresenter,snapshot);
        if (selection!=nil && [[run objectForKey:@"task"] isEqual:[snapshot objectForKey:@"task_identifier"]]) [run setObject:selection forKey:@"selection"];
    }
    {   /* the counts refreshLiveRunRow shows, kept here so it never recounts the whole run */
        NSString *counter=([activity hasPrefix:@"Step: "] ? @"count_steps" : ([activity hasPrefix:@"Committed decision "] ? @"count_decisions" :
            ([activity hasPrefix:@"Note: "] ? @"count_notes" : nil)));   /* count_notes: the Investigation card's "… N earlier" */
        if (counter!=nil) [run setObject:[NSNumber numberWithUnsignedInteger:[[run objectForKey:counter] unsignedIntegerValue]+1U] forKey:counter];
        if ([activity hasPrefix:@"Step: "] || [activity hasPrefix:@"Note: "]) {
            NSMutableArray *display=[run objectForKey:@"shown_lines"];
            if (display==nil) { display=[NSMutableArray array]; [run setObject:display forKey:@"shown_lines"]; }
            [display addObject:([activity hasPrefix:@"Step: "] ? [activity substringFromIndex:6U] : [NSString stringWithFormat:@"“%@”",[activity substringFromIndex:6U]])];
            [run setObject:[NSNumber numberWithUnsignedInteger:[display count]] forKey:@"count_shown"];
            if ([activity hasPrefix:@"Step: "]) [run setObject:[activity substringFromIndex:6U] forKey:@"latest_step"];   /* for the status bar */
        }
    }
    [[run objectForKey:@"lines"] addObject:activity];
    if ([_layoutMode isEqual:@"investigation"]) {   /* 21 Dec (owner): Pantheon's words go into the conversation; its calls do not */
        if ([activity hasPrefix:@"Note: "]) [self w61AppendStepNote:[activity substringFromIndex:6U] time:nil];
        return YES;
    }
    [self refreshLiveRunRow:_activeLiveRunKey]; return YES;
}

/* 21 Dec (owner): "what the user needs is a hybrid of sorts between the 'Conversation' and 'What has Pantheon Code been doing' from
 * the web view".  One step of Pantheon's, in its own words, as a quiet indented line with its time.  Its text is the note the
 * run card showed (one line, at most 240 characters); the whole decision is in the run under Investigations and in Export. */
- (void)w61AppendStepNote:(NSString *)note time:(NSDate *)when
{
    NSString *text; NSDateFormatter *clock; NSMutableAttributedString *line;
    if (![note isKindOfClass:[NSString class]]) return;
    text=[[[note componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]] componentsJoinedByString:@" "] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
    while ([text rangeOfString:@"  "].location!=NSNotFound) text=[text stringByReplacingOccurrencesOfString:@"  " withString:@" "];
    if ([text hasPrefix:@"“"] && [text hasSuffix:@"”"] && [text length]>=2U) text=[text substringWithRange:NSMakeRange(1U,[text length]-2U)];
    if ([text length]==0U) return;
    if ([text length]>240U) text=[[text substringToIndex:239U] stringByAppendingString:@"…"];
    clock=[[[NSDateFormatter alloc] init] autorelease]; [clock setDateFormat:@"HH:mm"];
    line=[[[NSMutableAttributedString alloc] initWithString:[NSString stringWithFormat:@"%@  ",[clock stringFromDate:(when!=nil ? when : [NSDate date])]]
        attributes:[NSDictionary dictionaryWithObjectsAndKeys:[NSFont systemFontOfSize:10.0],NSFontAttributeName,PCW33RGB(0x8A8A90U),NSForegroundColorAttributeName,nil]] autorelease];
    [line appendAttributedString:[[[NSAttributedString alloc] initWithString:[text stringByAppendingString:@"\n"]
        attributes:[NSDictionary dictionaryWithObjectsAndKeys:[[NSFontManager sharedFontManager] convertFont:[NSFont systemFontOfSize:12.0] toHaveTrait:NSItalicFontMask],NSFontAttributeName,PCW33RGB(0x555A61U),NSForegroundColorAttributeName,nil]] autorelease]];
    PCConversationIndentBlock(line);
    [line addAttribute:@"PCW61Step" value:[NSNumber numberWithBool:YES] range:NSMakeRange(0U,[line length])];
    [line addAttribute:@"PCW33EventKind" value:@"step" range:NSMakeRange(0U,[line length])];
    [self appendAgentAttributedString:line];
}

/* Startup discovery (moved here unchanged from -openWorkspaceRootPath:, 21 Dec, so it can be checked on its own) */
- (void)w61ReportRetainedInvestigations
{
    /* Startup discovery: the conductor's read-only lister.  Nothing is resumed, ended or granted here; the user chooses.  Damaged records and
     * several candidates are stated, never skipped or silently picked. */
    {
        NSString *discoveryError=nil;
        NSArray *found = [_conductorPresenter discoverRecoverableLineages:&discoveryError];
        if (found==nil) [self appendAgentStatus:[NSString stringWithFormat:@"Investigation discovery is unavailable: %@",(discoveryError ?: @"unknown error")]];
        NSEnumerator *foundEnumerator = [found objectEnumerator];
        NSDictionary *entry = nil;
        unsigned int live = 0U;
        while ((entry = [foundEnumerator nextObject]) != nil) {
            if ([[entry objectForKey:@"damaged"] boolValue]) {
                if ([[entry objectForKey:@"reason"] isEqual:@"VERSION"])
                    [self appendAgentStatus:[NSString stringWithFormat:@"Investigation %@ uses an incompatible record format. Start a fresh investigation.", [entry objectForKey:@"lineageIdentifier"]]];
                else
                    [self appendAgentStatus:[NSString stringWithFormat:@"Investigation record %@ is damaged (%@); it was not read, repaired or resumed.",
                        [entry objectForKey:@"lineageIdentifier"], ([entry objectForKey:@"reason"] != nil ? [entry objectForKey:@"reason"] : @"unreadable")]];
            } else
                live++;
        }
        if (live > 1U) {
            [self appendAgentStatus:[NSString stringWithFormat:@"%u retained investigations were found in this workspace history. Open Investigations (under HISTORY) to review and select one.", live]];
            /* 21 Dec (owner): with several investigations, concluded ones included, the owner is asked on opening: the bar offers
             * Select Investigation at once, as it does after a Send that needs a choice */
            if ([_conductorPresenter recoverableTaskInfo]==nil) {
                [_resultActionNotice release]; _resultActionNotice=[[self w16SelectionGuidance] copy]; _recoveryNotice=NO; _actionSelectionRequired=YES; [self refreshActionBanner];
            }
        }
    }

}

/* 21 Dec (owner): the selected investigation's conversation, from Pantheon's own records through the one conversation reader: its
 * newest 30 entries (your messages, Pantheon's answers, what it said at its steps, follow-up questions and their answers), oldest
 * first.  Only those are read and drawn; the whole of it is under Investigations and in Export.  Investigation view only. */
static const NSUInteger PCW61ConversationShown = 30U;
- (void)w61ReplayInvestigation:(NSString *)lineage
{
    NSString *history, *request=nil; NSDate *started=nil; NSDictionary *intent, *record; NSArray *events;
    if (_workspace==nil || ![_layoutMode isEqual:@"investigation"] || ![lineage isKindOfClass:[NSString class]] || [lineage length]==0U) return;
    history=[PCWorkspaceIdentity historyRootForWorkspaceRoot:[_workspace rootPath] error:NULL];
    if ([history length]==0U) return;
    intent=[[[[PCLineageOwner alloc] initWithHistoryRoot:history] autorelease] intentForLineage:lineage revision:1UL];
    if ([[intent objectForKey:@"task_class"] isEqual:@"CODING"]) return;
    if ([[intent objectForKey:@"objective"] isKindOfClass:[NSString class]]) request=[intent objectForKey:@"objective"];
    record=[_tasksPane taskRecordForLineage:lineage];
    if ([[record objectForKey:@"startedAt"] isKindOfClass:[NSDate class]]) started=[record objectForKey:@"startedAt"];
    events=[PCConductorUIAdapter recordedConversationInHistoryRoot:history lineage:lineage request:request started:started steps:PCRecordedStepsAll newest:PCW61ConversationShown incomplete:NULL];
    if ([events count]==0U) return;
    [self appendAgentStatus:@"This investigation's latest conversation, from Pantheon's records (all of it is under Investigations and in Export):"];
    for (NSDictionary *event in events) {
        NSString *text=[event objectForKey:@"text"];
        [_w37ReplayClock release]; _w37ReplayClock=[[event objectForKey:@"time"] retain];
        if ([[event objectForKey:@"progress"] boolValue]) [self w61AppendStepNote:text time:[event objectForKey:@"time"]];
        else if ([[event objectForKey:@"who"] isEqual:@"You"]) [self appendAgentSpeaker:@"You" message:text];
        else [self appendAgentAnswer:text];
    }
    [_w37ReplayClock release]; _w37ReplayClock=nil;
}

- (void)applyAgentTaskStateUpdate:(NSDictionary *)update
{
    [_resultActionNotice release]; _resultActionNotice=nil; _recoveryNotice=NO;
    [_resultActionFolder release]; _resultActionFolder=nil; _resultTestOutstanding=NO; _actionSelectionRequired=NO;
    PCUIState state =
        (PCUIState)[[update objectForKey:@"state"] intValue];
    NSString *stateName = [update objectForKey:@"state_name"];
    NSString *taskIdentifier = [update objectForKey:@"task_identifier"];
    if ([[update objectForKey:@"_l16_snapshot"] isKindOfClass:[NSDictionary class]])
        PCAgentInstallSnapshot(_agentPresentationState,_agentRecentActivities,_conductorPresenter,[update objectForKey:@"_l16_snapshot"]);
    if (state==PCUIStateRunning) [self beginLiveRunForTask:taskIdentifier];
    else if (state==PCUIStateWaiting || state==PCUIStatePaused || state==PCUIStateInterrupted || state==PCUIStateEnded) [self finishLiveRun];

    [self updateRemoteObserverTaskState:state
                              stateName:stateName
                         taskIdentifier:taskIdentifier];

    [self refreshStatusBar];
    [self refreshTasksPane];

    if (state == PCUIStateRunning) {
        [self setAgentControlsForRunningTask];   /* RC582 R10 */
    }
    else if (state == PCUIStateWaiting ||
             state == PCUIStatePaused ||
             state == PCUIStateInterrupted ||
             state == PCUIStateEnded) {
        [self restoreAgentControlsAfterOperation];
    }
}

- (void)conductorPresenter:(id<PCConductorPresenting>)presenter
         didEmitActivity:(NSString *)activity
{
    if (activity == nil)
        return;

    [self performPresenterCallback:@selector(appendAgentActivity:) presenter:presenter object:activity];
}

/* G5C10 F-4: asynchronous conductor presenter callbacks carry the conductor presenter that emitted them and are applied on the main thread only while
 * that conductor presenter is still the window's conductor presenter.  A callback queued by a conductor presenter that has since been replaced is dropped: it can
 * never paint another workspace's task state, activity, live progress or committed turn. */
- (void)performPresenterCallback:(SEL)selector presenter:(id<PCConductorPresenting>)presenter object:(id)object
{
    NSDictionary *captured=([object isKindOfClass:[NSDictionary class]] ? [object objectForKey:@"_l16_snapshot"] : nil);
    if (![captured isKindOfClass:[NSDictionary class]]) captured=[presenter taskPresentationSnapshot];
    NSDictionary *envelope = [NSDictionary dictionaryWithObjectsAndKeys:
        NSStringFromSelector(selector), @"selector",
        (presenter != nil ? (id)presenter : (id)[NSNull null]), @"presenter",
        (object != nil ? object : (id)[NSNull null]), @"object",
        (captured != nil ? captured : [NSDictionary dictionary]), @"snapshot",
        nil];
    [self performSelectorOnMainThread:@selector(deliverPresenterCallback:)
                           withObject:envelope
                        waitUntilDone:NO];
}

- (void)deliverPresenterCallback:(NSDictionary *)envelope
{
    id presenter = [envelope objectForKey:@"presenter"];
    id object = [envelope objectForKey:@"object"];
    SEL selector = NSSelectorFromString([envelope objectForKey:@"selector"]);
    NSDictionary *captured, *current;
    if (presenter == nil || presenter != (id)_conductorPresenter || selector == NULL) return;
    captured=[envelope objectForKey:@"snapshot"]; current=[presenter taskPresentationSnapshot];
    if (![[captured objectForKey:@"task_identifier"] isEqual:[current objectForKey:@"task_identifier"]] ||
        ![[captured objectForKey:@"_l16_history"] isEqual:[current objectForKey:@"_l16_history"]]) return;
    PCAgentInstallSnapshot(_agentPresentationState,_agentRecentActivities,presenter,captured);
    if (object == (id)[NSNull null]) object = nil;
    [self performSelector:selector withObject:object];
}

- (void)appendAgentFinding:(NSString *)activity
{
    if (![activity isKindOfClass:[NSString class]]) return;
    NSDictionary *badge=[NSDictionary dictionaryWithObjectsAndKeys:[NSFont boldSystemFontOfSize:11.0],NSFontAttributeName,PCW33RGB(0x1E5E2AU),NSForegroundColorAttributeName,PCW33RGB(0xDCEFDCU),NSBackgroundColorAttributeName,nil];
    NSDictionary *body=[NSDictionary dictionaryWithObjectsAndKeys:[NSFont systemFontOfSize:13.0],NSFontAttributeName,PCW33RGB(0x262626U),NSForegroundColorAttributeName,nil];
    NSMutableAttributedString *row=[[[NSMutableAttributedString alloc] initWithString:@"FINDING" attributes:badge] autorelease];
    [row appendAttributedString:[[[NSAttributedString alloc] initWithString:[NSString stringWithFormat:@"  %@\n",activity] attributes:body] autorelease]];
    [row addAttribute:PCW33FindingAttribute value:[NSNumber numberWithBool:YES] range:NSMakeRange(0,[row length])];
    [row addAttribute:@"PCW33EventKind" value:@"finding" range:NSMakeRange(0,[row length])]; [self appendAgentAttributedString:row];
}

- (void)appendAgentActivity:(NSString *)activity
{
    NSString *destination;
    /* Owner, 15 Dec: host boilerplate with nothing for the owner to act on is not shown; scientific cautions and limitations
     * always are.  Only this exact line is hidden (it reports the display history, not the investigation). */
    if ([activity isEqual:@"Earlier conclusion presentation is unavailable from the bounded verified history; retained results remain available for inspection."]) return;
    destination=[PCConductorUIAdapter destinationForActivity:activity];
    if ([destination isEqualToString:@"finding"]) [self appendAgentFinding:activity];
    else if (![destination isEqualToString:@"diagnostics"] && ![destination isEqualToString:@"status"] &&
             !([destination isEqualToString:@"run"] && [self appendLiveRunActivity:activity])) [self appendAgentStatus:activity];
    [self recordRemoteObserverActivity:activity];
    [self renderAgentPresentation]; [self w33ScheduleObserverActivity];
}

- (IBAction)cancelAgent:(id)sender
{
    /* 20-12 (Astra): a held investigation close comes first, so an unsettled toolbar build cannot divert Stop from it;
     * the toolbar build is cancelled too.  (With an operation still queued, Stop goes to requestUserStop below, which
     * itself only cancels, without latching, while a close is in progress or held.) */
    if (_conductorPresenter != nil && [[_agentQueue operations] count] == 0U && [_conductorPresenter hasPendingClose]) {
        [self w60StopHeldClose];
        return;
    }
    if ([[_agentQueue operations] count] == 0U && [_buildManager hasUnsettledBuildOperation]) {
        [_buildManager cancelAllBuilds];
        return;
    }
    if (_conductorPresenter == nil) {
        NSBeep();
        return;
    }

    /* Stop is accepted only once a conductor is bound. The conductor settles
     * in-flight effects and publishes the user pause at the appropriate boundary. */
    if ([[_agentQueue operations] count] == 0U) {
        /* Step 1 (20-12): a held close was handled above: the retained conductor is asked to cancel the command, build,
         * runtime, research or Binary Lab work it still owns (requestHeldCloseCancellation, which latches no Stop, so a
         * later continuation is not paused: Astra), and the close is then retried.  Cancellation is a request: it does
         * not by itself establish settlement.  The queue can empty after the check above (a worker finishing its
         * result handoff), so a held close found here is handled the same way, as base did (Astra). */
        if ([_conductorPresenter hasPendingClose]) { [self w60StopHeldClose]; return; }
        NSBeep();
        return;
    }

    /* G5C11 D-1: the conductor presenter says whether this Stop addressed a run.  A refused Stop (the queued operation has not opened its run
     * yet, or the run just ended) leaves Stop enabled and says so; the UI never shows "Stopping…" for a Stop that stopped nothing. */
    BOOL stopAccepted=[_conductorPresenter requestUserStop];
    /* 20-12 (Astra): if Stop found this investigation's custody (accepted, or refused during a held close's teardown) and
     * the operation ends with its close held, the close is retried once the agent queue is empty; the latest such Stop
     * replaces any earlier request, and a Stop that found no custody records none. */
    [self w60RequestCloseRetryWhenIdle];
    if (!stopAccepted) {
        [_agentCancelButton setTitle:@"Stop"];
        [_agentCancelButton setEnabled:YES];
        [self appendAgentText:
            @"\nStop was not applied: no run is open yet (the task is still starting) or the run has just ended. "
             "If the task is still starting, try Stop again shortly; if it has ended, no Stop is needed.\n"];
        return;
    }
    [_agentCancelButton setEnabled:NO];
    [_agentCancelButton setTitle:@"Stopping…"];

    if ([_layoutMode isEqual:@"investigation"])
        [self appendAgentText:@"\nStop requested. Pantheon stops at its next safe point; a network call or record being written finishes first.\n"];
    else
    [self appendAgentText:
        @"\nCancellation requested. Pantheon Code will terminate an active "
         "xcodebuild immediately. Source transactions and network calls "
         "still stop only at their safe boundary.\n"];
}

/* W35: LAN Send and Stop run here, on the main thread, through the Mac's own runAgentPrompt: and cancelAgent:.  The job is
 * shared with the waiting listener thread under its condition: if the listener has given up (abandoned) nothing is done. */
- (void)w35PerformRemoteControl:(NSMutableDictionary *)job
{
    NSCondition *condition = [job objectForKey:@"condition"];
    NSString *action = nil, *text = nil;
    NSDictionary *outcome = nil;
    [condition lock];
    if ([job objectForKey:@"abandoned"] != nil) { [condition unlock]; return; }
    [job setObject:@"yes" forKey:@"started"];
    action = [[[job objectForKey:@"action"] retain] autorelease];
    text = [[[job objectForKey:@"text"] retain] autorelease];
    [condition unlock];
    @try {
        outcome = ([action isEqualToString:@"send"] ? [self w35RemoteSend:text] : [self w35RemoteStop]);
    }
    @catch (id exception) {
        outcome = nil;
    }
    if (outcome == nil)
        outcome = [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithInt:409], @"code",
            @"Pantheon could not carry out the request; see the Mac.", @"message", nil];
    [condition lock];
    [job setObject:outcome forKey:@"outcome"];
    [condition signal];
    [condition unlock];
}

static NSDictionary *PCW35Outcome(int code, NSString *message)
{
    return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithInt:code], @"code", message, @"message", nil];
}

/* The phone's text is placed in the Mac's message box and the Mac's own Send runs.  A draft already in the box is never
 * overwritten; if the Mac does not take the message, the box is put back as it was and the phone is told why. */
- (NSDictionary *)w35RemoteSend:(NSString *)text
{
    NSCharacterSet *space = [NSCharacterSet whitespaceAndNewlineCharacterSet];
    NSString *priorHint = nil, *hint = nil;
    if (_workspace == nil || _conductorPresenter == nil)
        return PCW35Outcome(409, @"Open a workspace on the Mac first.");
    if (_agentMessageInFlight)
        return PCW35Outcome(409, @"A message is still being recorded. Try again in a moment.");
    if ([[[_agentPromptField string] stringByTrimmingCharactersInSet:space] length] > 0U)
        return PCW35Outcome(409, @"The Mac's message box has unsent text. Send or clear it on the Mac first.");
    if ([[_agentQueue operations] count] > 0U) {   /* owner, 12 Dec: the view on the Mac decides which kind of task a message may reach */
        NSString *mismatch=[self viewMismatchForTaskAction:@"send it a message"];
        if (mismatch!=nil) return PCW35Outcome(409, mismatch);
    }
    priorHint = [[[_agentPromptHint stringValue] copy] autorelease];
    BOOL testWaiting=([self outstandingUserTestRequestIdentifier] != nil);
    [_agentPromptField setString:text];
    _w59SendHeld=YES; [self runAgentPrompt:nil]; _w59SendHeld=NO;   /* W59: from the page a message is never a question on the Mac */
    if (testWaiting && [[[_agentPromptField string] stringByTrimmingCharactersInSet:space] length] == 0U)
        return PCW35Outcome(202, @"Kept. Pantheon reads it once your test result is recorded: on the Mac, click Record Result… and choose how the test went.");
    if (_agentMessageInFlight)
        return PCW35Outcome(202, @"Sent to the running task. Pantheon reads it at its next step.");
    if ([[[_agentPromptField string] stringByTrimmingCharactersInSet:space] length] == 0U)
        return PCW35Outcome(200, @"Sent. Pantheon has started work on it.");
    [_agentPromptField setString:@""];
    hint = [_agentPromptHint stringValue];
    return PCW35Outcome(409, (([hint length] > 0U && ![hint isEqualToString:priorHint])
        ? hint : @"Pantheon did not take the message. See the Mac for the reason."));
}

- (NSDictionary *)w35RemoteStop
{
    BOOL agentRunning = ([[_agentQueue operations] count] > 0U);
    BOOL building = (!agentRunning && [_buildManager hasUnsettledBuildOperation]);
    if (!agentRunning && !building)
        return PCW35Outcome(409, @"Nothing is running.");
    [self cancelAgent:nil];
    if (building)
        return PCW35Outcome(200, @"Stopping the build.");
    if (![_agentCancelButton isEnabled])
        return PCW35Outcome(200, @"Stopping. Pantheon stops at its next safe point.");
    return PCW35Outcome(409, @"Stop was not applied: the task is still starting or has just ended. Try again shortly.");
}

/* G5C6 (R-B): worker-level containment.  An object thrown out of a conductor presenter entry never escapes the operation: the window receives
 * a typed HOST_DEFECT result and the deferred-intake chain stops.  Nothing here depends on how NSOperation treats an escaped
 * exception. */
static NSDictionary *PCMainWindowWorkerDefectResult(id exception)
{
    NSString *name = ([exception isKindOfClass:[NSException class]] && [(NSException *)exception name] != nil
        ? [(NSException *)exception name] : NSStringFromClass([exception class]));
    /* G5C16 R3/R11: a host fault names its invariant and carries host facts (never model prose).  This is a window-level
     * containment result, not a model-tool refusal: it never crosses the capability boundary. */
    return PCRefusalWithExtras(
        /* the exception was thrown out of a conductor presenter entry that may have written durable state before it threw: UNKNOWN, never NONE */
        PCRefusalHostWithMutation(@"SESSION_HOST", @"AGENT_WORKER_EXCEPTION", @"AGENT_WORKER_CONTAINS_NO_EXCEPTION",
            [NSDictionary dictionaryWithObjectsAndKeys:(name != nil ? name : @"exception"), @"exception_name",
                @"WORKER", @"failure_phase", nil],
            PC_MUT_UNKNOWN, nil,
            [NSString stringWithFormat:@"The agent worker contained an unexpected exception (%@). Deferred intake was stopped.", (name != nil ? name : @"exception")]),
        [NSDictionary dictionaryWithObjectsAndKeys:
            @"HOST_DEFECT", @"outcome_class",
            @"WORKER", @"failure_phase",
            [NSNumber numberWithBool:YES], @"deferred_intake_chain_stopped",
            nil]);
}

/* G5C11 D-2: an operation result travels with the conductor presenter that produced it; -deliverAgentOperationResult: presents it only while
 * that conductor presenter is still the window's conductor presenter. */
static NSDictionary *PCMainWindowResultEnvelope(id<PCConductorPresenting> presenter, NSDictionary *result)
{
    return [NSDictionary dictionaryWithObjectsAndKeys:
        (presenter != nil ? (id)presenter : (id)[NSNull null]), @"presenter",
        (result != nil ? (id)result : (id)[NSNull null]), @"result",
        ([presenter taskPresentationSnapshot] ?: [NSDictionary dictionary]), @"snapshot", nil];
}

/* A run-boundary breach / poisoned conductor presenter (or a contained worker defect) stops the deferred-intake chain. */
static BOOL PCMainWindowResultStopsDeferredIntake(NSDictionary *result)
{
    return (![result isKindOfClass:[NSDictionary class]] || [[result objectForKey:@"deferred_intake_chain_stopped"] boolValue]);
}

/* G5C6 (OD-1): the release-time chain.  Eligibility is the conductor presenter's, derived afresh from canonical durable state on every call;
 * the chain ends when nothing is eligible, when a run-boundary breach or worker defect stops it, or at the first intake result
 * that is not ok (a failed intake made no durable progress; a later release or watcher event re-derives eligibility). */
- (void)runDeferredIntakeChainForPresenter:(id<PCConductorPresenting>)presenter
{
    @try {
        NSDictionary *intakeResult = nil;
        while ((intakeResult = [[presenter runNextDeferredIntake] retain]) != nil) {
            BOOL stop = (PCMainWindowResultStopsDeferredIntake(intakeResult) || ![[intakeResult objectForKey:@"ok"] boolValue]);
            if (![[intakeResult objectForKey:@"deferred_intake_silent"] boolValue])
                [self performSelectorOnMainThread:@selector(deliverAgentOperationResult:)
                                       withObject:PCMainWindowResultEnvelope(presenter, intakeResult)
                                    waitUntilDone:YES];
            [intakeResult release];
            if (stop) break;
        }
    }
    @catch (id exception) {
        [self performSelectorOnMainThread:@selector(deliverAgentOperationResult:)
                               withObject:PCMainWindowResultEnvelope(presenter, PCMainWindowWorkerDefectResult(exception))
                            waitUntilDone:YES];
    }
}

/* ---------------------------------------------------------------- RC582 R10 MID-RUN MESSAGES
 * The engine already admits a message while a lineage runs (-[PCConductorUIAdapter submitUserInput:...]): in this development build the adapter answers that it is unavailable; the conductor will need a durable USER_INPUT,
 * a RESPONSE requirement, delivered with the next model request, presented when that decision commits, re-derived from the
 * lineage's records at the next run entry after a crash or stop.  The window only offers it: no queue, state or policy of its own
 * beyond showing what the engine reports. */
- (void)setAgentControlsForRunningTask
{
    _agentControlsBusy = YES;
    [_agentPromptHint setStringValue:@"Sent now, read at Pantheon's next step · ⌘. stops the task"];
    [_agentRequirementsButton setEnabled:NO];
    [_changesPane setWorkspaceHeldByAgent:YES];
    [_agentRunButton setEnabled:(_workspace != nil && _conductorPresenter != nil && !_agentMessageInFlight)];
    [_agentPromptField setEditable:(!_agentMessageInFlight)];
    [_agentCancelButton setTitle:@"Stop"];
    [_agentCancelButton setEnabled:YES];
    [_permissionModePopUp setEnabled:NO];
}

- (void)updateRequirementsAvailability
{
    BOOL busy = ([[_agentQueue operations] count] > 0U);
    [_agentRequirementsButton setEnabled:!busy];
    [self updateAgentAvailability];
    [NSObject cancelPreviousPerformRequestsWithTarget:self selector:@selector(updateRequirementsAvailability) object:nil];
    if (busy) [self performSelector:@selector(updateRequirementsAvailability) withObject:nil afterDelay:0.1];
}

- (void)updateAgentAvailability
{
    [_agentRunButton setEnabled:(_workspace != nil && _conductorPresenter != nil && !_agentMessageInFlight)];
    [_tasksPane refreshActionAvailability];
    [_changesPane setWorkspaceHeldByAgent:(_agentControlsBusy || [self agentOperationActive])];
}

- (void)restoreAgentControlsAfterOperation
{
    _agentControlsBusy = NO;
    [_agentPromptHint setStringValue:PCW37ComposerHint];
    [self updateRequirementsAvailability];
    [_agentRunButton setEnabled:(_workspace != nil && _conductorPresenter != nil && !_agentMessageInFlight)];
    [_agentPromptField setEditable:(!_agentMessageInFlight)];
    [_agentCancelButton setEnabled:([_conductorPresenter hasPendingClose] || [_buildManager hasUnsettledBuildOperation])];
    [_agentCancelButton setTitle:@"Stop"];
    [_permissionModePopUp setEnabled:![_conductorPresenter hasExecutionCustody]];
    [self updateRetainedTaskKind];
}

- (void)submitAgentMessageToRunningTask
{
    NSString *text = [[[[_agentPromptField string] copy] autorelease]
        stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if ([text length] == 0U) {
        NSBeep();
        [self appendAgentText:@"\nThe agent is already working. Type a message and press Send to give it to the running task.\n"];
        return;
    }
    if (_agentMessageInFlight) { NSBeep(); return; }
    NSString *draft = text;   /* audit UI-02: what the user typed; the composer is cleared by this, not by the enriched text below */
    if ([[[_conductorPresenter taskPresentationSnapshot] objectForKey:@"task_class"] isEqual:@"CODING"]) {   /* the running task now, not a cached view */
        /* Owner, 12 Dec (IDE review item 3): a message to a running Development task carries the editor's file and selected lines too;
         * a running Investigation gets the message exactly as typed. */
        NSString *editorContext=[self developmentEditorContext];
        if (editorContext!=nil) text=[NSString stringWithFormat:@"%@\n\n(%@)",text,editorContext];
    }
    _agentMessageInFlight = YES;
    [_agentRunButton setEnabled:NO];          /* the text stays in the box until the engine has recorded it */
    [_agentPromptField setEditable:NO];
    [self appendAgentStatus:@"Recording your message for the running task…"];
    {
        NSDictionary *context = [NSDictionary dictionaryWithObjectsAndKeys:text, @"text", draft, @"draft", _conductorPresenter, @"presenter", nil];
        NSInvocationOperation *operation = [[[NSInvocationOperation alloc]
            initWithTarget:self selector:@selector(agentMessageOperation:) object:context] autorelease];
        [_agentMessageQueue addOperation:operation];
    }
}

/* Background: the admission takes the conductor presenter's execution lock, which a safe-boundary arbitration holds for seconds. */
- (void)agentMessageOperation:(NSDictionary *)context
{
    NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
    id<PCConductorPresenting> presenter = [context objectForKey:@"presenter"];
    NSString *text = [context objectForKey:@"text"];
    NSString *identifier = nil, *reason = nil, *task = nil;
    BOOL ok = NO;
    NSMutableDictionary *result;
    @try {
        ok = [presenter submitUserInput:text identifier:&identifier task:&task reason:&reason];
    }
    @catch (id exception) {   /* every variable read below is written again here (setjmp/longjmp exceptions) */
        ok = NO; identifier = nil; task = nil;
        reason = @"An exception was raised while the message was being recorded; it was not sent.";
    }
    result = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:ok], @"ok", (text != nil ? text : @""), @"text", nil];
    if ([[context objectForKey:@"draft"] isKindOfClass:[NSString class]]) [result setObject:[context objectForKey:@"draft"] forKey:@"draft"];
    if (presenter != nil) [result setObject:presenter forKey:@"presenter"];
    if (task != nil && (ok || identifier != nil)) [result setObject:task forKey:@"task"];   /* the task that took it (an intake run may be another lineage's) */
    if (identifier != nil) [result setObject:identifier forKey:@"identifier"];
    if (reason != nil) [result setObject:reason forKey:@"reason"];
    [self performSelectorOnMainThread:@selector(agentMessageSubmitted:) withObject:result waitUntilDone:NO];
    [pool drain];
}

- (void)agentMessageSubmitted:(NSDictionary *)result
{
    BOOL ok = [[result objectForKey:@"ok"] boolValue];
    NSString *reason = [result objectForKey:@"reason"];
    _agentMessageInFlight = NO;
    [_agentRunButton setEnabled:(_workspace != nil)];
    [_agentPromptField setEditable:YES];
    if ([result objectForKey:@"presenter"] != (id)_conductorPresenter) return;   /* G5C11 D-2: never present another Session's outcome */
    if (ok) {
        NSString *typed = ([[result objectForKey:@"draft"] isKindOfClass:[NSString class]] ? [result objectForKey:@"draft"] : [result objectForKey:@"text"]);
        if ([[_agentPromptField string] isEqualToString:typed] ||
            [[[_agentPromptField string] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]]
                isEqualToString:typed])
            [_agentPromptField setString:@""];
        [self appendAgentText:@"\n"];
        [self appendAgentSpeaker:@"You" message:[result objectForKey:@"text"]];

        if ([[result objectForKey:@"identifier"] isKindOfClass:[NSString class]] &&
            [[result objectForKey:@"task"] isKindOfClass:[NSString class]] && [[result objectForKey:@"task"] length] > 0U) {
            NSArray *key = [NSArray arrayWithObjects:[result objectForKey:@"task"], [result objectForKey:@"identifier"], nil];
            if ([_agentPresentedUnclaimedIdentifiers containsObject:key]) {
                [_agentPresentedUnclaimedIdentifiers removeObject:key];
                [self w33SetMessageState:@"read" forKey:key bindLatest:YES matchingText:[result objectForKey:@"text"]];
            } else {
                [self w33SetMessageState:@"queued" forKey:key bindLatest:YES matchingText:[result objectForKey:@"text"]];
                [_agentQueuedMessageIdentifiers addObject:key];
            }
        }
    } else if ([result objectForKey:@"identifier"]!=nil && [result objectForKey:@"task"]!=nil) {
        [self w33ShowSendFailure:[NSString stringWithFormat:@"Pending confirmation. Retry Send with the same text. %@",(reason ?: @"")]];
    } else if ([reason isEqualToString:@"NOT_RUNNING"]) {
        [self w33ShowSendFailure:@"The message was not sent. It remains in the box; retry after the task stops."];
    } else {
        [self w33ShowSendFailure:[NSString stringWithFormat:@"The message was not sent and remains in the box: %@",(reason ?: @"no reason was given")]];
    }
}

/* Main thread (posted by the conductor presenter after a committed decision presented the messages). */
- (void)conductorDidPresentUserInputs:(NSNotification *)note
{
    NSArray *identifiers = [[note userInfo] objectForKey:PCConductorUserInputIdentifiersKey];
    NSString *task = [[note userInfo] objectForKey:PCConductorUserInputTaskKey];
    NSEnumerator *e = nil; id identifier = nil;
    unsigned int delivered = 0U;
    if ([note object] != (id)_conductorPresenter || ![identifiers isKindOfClass:[NSArray class]] ||
        ![task isKindOfClass:[NSString class]] || [task length] == 0U) return;
    e = [identifiers objectEnumerator];
    while ((identifier = [e nextObject]) != nil) {
        NSArray *key;
        if (![identifier isKindOfClass:[NSString class]]) continue;
        key = [NSArray arrayWithObjects:task, identifier, nil];
        if ([_agentQueuedMessageIdentifiers containsObject:key]) { [_agentQueuedMessageIdentifiers removeObject:key]; [self w33SetMessageState:@"read" forKey:key bindLatest:NO matchingText:nil]; delivered++; }
        else if ((_agentMessageInFlight || [[_agentQueue operations] count]>0U) && ([identifier hasPrefix:@"uin-"] || [identifier hasPrefix:@"UI-"])) [_agentPresentedUnclaimedIdentifiers addObject:key];
    }
    (void)delivered;
}

- (void)updateAgentRequirementsButton
{
    NSUInteger count=[_agentUserRequiredDeliverables count];
    [_agentRequirementsButton setTitle:(count ? [NSString stringWithFormat:@"Reqs (%lu)…",(unsigned long)count] : @"Requirements…")];
    [_agentRequirementsButton setToolTip:(count ? @"Requirements are selected for the next new investigation; click to review or change them." : @"Optionally list your explicit requirements for the next investigation.")];
}

- (void)editAgentRequirements:(id)sender
{
    (void)sender;
    if ([[_agentQueue operations] count]>0) { NSBeep(); return; }
    NSAlert *alert=[[[NSAlert alloc] init] autorelease];
    [alert setMessageText:@"Requirements for the next investigation"];
    [alert setInformativeText:@"Optional. Enter one requirement per line. To name its scope, add | followed by the scope. Leave blank to specify none. These are your words; Pantheon will not infer requirements from the prompt."];
    NSButton *saveButton=[alert addButtonWithTitle:@"Save"]; [alert addButtonWithTitle:@"Cancel"];
    NSScrollView *scroll=[[[NSScrollView alloc] initWithFrame:NSMakeRect(0,0,420,130)] autorelease];
    [scroll setHasVerticalScroller:YES]; [scroll setBorderType:NSBezelBorder];
    NSTextView *text=[[[NSTextView alloc] initWithFrame:NSMakeRect(0,0,420,130)] autorelease]; [text setRichText:NO]; [scroll setDocumentView:text];
    NSMutableArray *prior=[NSMutableArray array];
    for (NSDictionary *entry in _agentUserRequiredDeliverables) {
        NSString *did=[entry objectForKey:@"deliverable_id"], *scope=[entry objectForKey:@"scope_id"];
        [prior addObject:(scope ? [NSString stringWithFormat:@"%@ | %@",did,scope] : did)];
    }
    [text setString:[prior componentsJoinedByString:@"\n"]]; [alert setAccessoryView:scroll];
    PCRequirementsEntryEditor *validator=[[[PCRequirementsEntryEditor alloc] initWithAlert:alert text:text target:[saveButton target] action:[saveButton action]] autorelease];
    [saveButton setTarget:validator]; [saveButton setAction:@selector(save:)];
    if ([alert runModal]!=NSAlertFirstButtonReturn) return;
    [_agentUserRequiredDeliverables release]; _agentUserRequiredDeliverables=[[validator entries] copy];
    [self updateAgentRequirementsButton];
}

- (void)runAgentOperation:(NSDictionary *)context
{
    NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];

    id<PCConductorPresenting> presenter = [context objectForKey:@"presenter"];
    NSString *prompt = [context objectForKey:@"prompt"];
    /* BL-12 hook (restored 15 Dec): a structured USER_TEST return (see resumeAgentWithUserTestResult:) resumes through the conductor presenter's one entry for it. */
    NSDictionary *userTestResult = [context objectForKey:@"user_test_result"];
    /* instrumentation: queue transition and path label */
    unsigned long long instrOpStart = mach_absolute_time();
    const char *instrPath = (userTestResult != nil ? "USER_TEST_RETURN"
        : ([[context objectForKey:@"end_investigation"] boolValue] ? "USER_END"
        : ([context objectForKey:@"scope_change"] != nil ? "SCOPE_CHANGE"
        : "NORMAL_PROMPT")));
    NSLog(@"PANTHEON_PERF QUEUE event=START path=%s operations_in_queue=%lu", instrPath, (unsigned long)[[_agentQueue operations] count]);
    NSDictionary * volatile result = nil;     /* volatile: written in @try, read after it (setjmp/longjmp exceptions) */
    @try {
        result = [([[context objectForKey:@"retry_close"] boolValue] ? [presenter retryPendingClose]
                   : ([[context objectForKey:@"resume_without_message"] boolValue] ? [presenter resumePausedTaskForLineage:[context objectForKey:@"resume_lineage"]]
                   : (userTestResult != nil ? [presenter resumeWithUserTestResult:userTestResult]
                   : ([[context objectForKey:@"end_investigation"] boolValue] ? [presenter endRecoverableTaskByUser]     /* F8-007 */
                   : ([context objectForKey:@"scope_change"] != nil
                        ? [presenter recordUserScopeChangeForDeliverable:[[context objectForKey:@"scope_change"] objectForKey:@"deliverable"]
                                                                   change:[[context objectForKey:@"scope_change"] objectForKey:@"change"]
                                                                statement:[[context objectForKey:@"scope_change"] objectForKey:@"statement"]]   /* Gate 2 K */
                   : ([context objectForKey:@"fix_targets"]!=nil ? ([presenter respondsToSelector:@selector(runReadOnlyPrompt:userRequiredDeliverables:taskClass:fixTargets:)] ? [presenter runReadOnlyPrompt:prompt userRequiredDeliverables:[context objectForKey:@"user_required_deliverables"] taskClass:[context objectForKey:@"task_class"] fixTargets:[context objectForKey:@"fix_targets"]] : [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:NO],@"ok",@"Fix is unavailable.",@"error",nil])
                   : ([presenter respondsToSelector:@selector(runReadOnlyPrompt:userRequiredDeliverables:taskClass:)] ? [presenter runReadOnlyPrompt:prompt userRequiredDeliverables:[context objectForKey:@"user_required_deliverables"] taskClass:[context objectForKey:@"task_class"]] : ([context objectForKey:@"user_required_deliverables"] != nil ? [presenter runReadOnlyPrompt:prompt userRequiredDeliverables:[context objectForKey:@"user_required_deliverables"]] : [presenter runReadOnlyPrompt:prompt])))))))) retain];
    }
    @catch (id exception) {
        result = [PCMainWindowWorkerDefectResult(exception) retain];
    }
    if (result == nil)
        result = [PCMainWindowWorkerDefectResult(nil) retain];

    unsigned long long instrHandoffStart = mach_absolute_time();   /* instrumentation */
    NSMutableDictionary *resultEnvelope=[NSMutableDictionary dictionaryWithDictionary:PCMainWindowResultEnvelope(presenter, (NSDictionary *)result)];
    if ([context objectForKey:@"user_required_deliverables"] != nil)
        [resultEnvelope setObject:[context objectForKey:@"user_required_deliverables"] forKey:@"submitted_requirements"];
    if (![[context objectForKey:@"retry_close"] boolValue] && [[result objectForKey:@"commission_started"] boolValue] && [prompt isKindOfClass:[NSString class]]) [resultEnvelope setObject:prompt forKey:@"pending_input_text"];
    if ([[context objectForKey:@"retry_close"] boolValue]) [resultEnvelope setObject:[NSNumber numberWithBool:YES] forKey:@"retry_close"];
    if (([(NSDictionary *)result objectForKey:@"pending_input_identifier"]!=nil || [(NSDictionary *)result objectForKey:@"input_identifier"]!=nil || [[(NSDictionary *)result objectForKey:@"selection_required"] boolValue]) && [prompt isKindOfClass:[NSString class]]) [resultEnvelope setObject:prompt forKey:@"pending_input_text"];
    [self performSelectorOnMainThread:@selector(deliverAgentOperationResult:)
                           withObject:resultEnvelope
                        waitUntilDone:YES];
    NSLog(@"PANTHEON_PERF QUEUE event=HANDOFF path=%s seconds=%.4f", instrPath,   /* instrumentation: worker blocked on main thread */
        PCInstrSeconds(mach_absolute_time() - instrHandoffStart));

    /* RC1 PC-12 / D-25 / R-8: the workspace lease was just released. The conductor presenter decides and orders the deferred intake;
     * this worker only gives it a thread. A lineage that settles non-RUNNING makes no model call and is not announced. */
    unsigned long long instrIntakeStart = mach_absolute_time();   /* instrumentation */
    if (!PCMainWindowResultStopsDeferredIntake((NSDictionary *)result))
        [self runDeferredIntakeChainForPresenter:presenter];
    NSLog(@"PANTHEON_PERF QUEUE event=END path=%s operation_s=%.4f deferred_intake_s=%.4f", instrPath,   /* instrumentation */
        PCInstrSeconds(mach_absolute_time() - instrOpStart), PCInstrSeconds(mach_absolute_time() - instrIntakeStart));
    if ([[context objectForKey:@"w59_typed_message"] isKindOfClass:[NSString class]] && ![[(NSDictionary *)result objectForKey:@"ok"] boolValue])
        [self performSelectorOnMainThread:@selector(w59RestoreTypedMessage:) withObject:[context objectForKey:@"w59_typed_message"] waitUntilDone:NO];
    {   /* restored from 8ef448a: a refused "Could not run" declaration reopens the question with the user's answer filled in */
        NSDictionary *ownerResult=[(NSDictionary *)result objectForKey:@"user_test_result"];
        if ([[userTestResult objectForKey:@"outcome"] isEqual:@"CANNOT_SUPPLY"] &&
            [[ownerResult objectForKey:@"provenance"] isEqual:@"HOST"] &&
            [[ownerResult objectForKey:@"invariant"] isEqual:@"EPISTEMIC_ORCHESTRATOR_USER_TEST_DECLARATION_READABLE"])
            [self performSelectorOnMainThread:@selector(restoreUserTestResumeSheet:) withObject:context waitUntilDone:NO];
    }
    [(NSDictionary *)result release];

    [pool drain];
}

/* G5C11 D-2: main thread.  A result from a conductor presenter that is no longer the window's conductor presenter is dropped: it can never print another
 * conductor presenter's canonical projection or re-enable controls for a workspace it does not belong to. */
- (void)deliverAgentOperationResult:(NSDictionary *)envelope
{
    id presenter = [envelope objectForKey:@"presenter"];
    id result = [envelope objectForKey:@"result"];
    NSDictionary *captured, *selection, *currentSelection;
    if (presenter == nil || presenter != (id)_conductorPresenter) {
        NSLog(@"PANTHEON_UI dropped an operation result from a replaced conductor presenter");
        return;
    }
    captured=[envelope objectForKey:@"snapshot"];
    selection=PCAgentSelection(presenter,captured);
    currentSelection=PCAgentSelection(presenter,[presenter taskPresentationSnapshot]);
    if ((selection!=nil || currentSelection!=nil) && ![selection isEqual:currentSelection]) return;
    if (selection!=nil) PCAgentInstallSnapshot(_agentPresentationState,_agentRecentActivities,presenter,captured);
    if ([result isKindOfClass:[NSDictionary class]] && [result objectForKey:@"pending_input_identifier"]!=nil) {
        NSString *draft=[envelope objectForKey:@"pending_input_text"];
        if ([draft isKindOfClass:[NSString class]] && [[_agentPromptField string] length]==0U) [_agentPromptField setString:draft];
        [self w33ShowSendFailure:@"The message is pending confirmation. Retry Send with the same text."];
    }
    if ([result isKindOfClass:[NSDictionary class]] && [[result objectForKey:@"input_identifier"] isKindOfClass:[NSString class]] && [[result objectForKey:@"input_task"] isKindOfClass:[NSString class]]) {
        NSArray *key=[NSArray arrayWithObjects:[result objectForKey:@"input_task"], [result objectForKey:@"input_identifier"], nil];
        if ([_agentPresentedUnclaimedIdentifiers containsObject:key]) { [_agentPresentedUnclaimedIdentifiers removeObject:key]; [self w33SetMessageState:@"read" forKey:key bindLatest:YES matchingText:[envelope objectForKey:@"pending_input_text"]]; }
        else { [self w33SetMessageState:@"sent" forKey:key bindLatest:YES matchingText:[envelope objectForKey:@"pending_input_text"]]; [_agentQueuedMessageIdentifiers addObject:key]; }
    }
    if ([[result objectForKey:@"selection_required"] boolValue]) {
        NSString *draft=[envelope objectForKey:@"pending_input_text"];
        if ([draft isKindOfClass:[NSString class]] && ([[_agentPromptField string] length]==0U || [[_agentPromptField string] isEqual:draft])) [_agentPromptField setString:draft];
        [self appendAgentStatus:[self w16SelectionGuidance]];
    }
    if ([[envelope objectForKey:@"retry_close"] boolValue]) {
        NSString *answer=([result objectForKey:@"answer"] ?: [result objectForKey:@"error"]);
        if ([answer isKindOfClass:[NSString class]]) [self appendAgentText:[NSString stringWithFormat:@"\n%@\n",answer]];
        [self restoreAgentControlsAfterOperation];
        return;
    }
    NSString *submittedPrompt=[envelope objectForKey:@"pending_input_text"];
    if ([[result objectForKey:@"commission_started"] boolValue] && selection != nil && [submittedPrompt isKindOfClass:[NSString class]])
        [_agentPresentationState setObject:[NSDictionary dictionaryWithObjectsAndKeys:selection, @"selection", submittedPrompt, @"text", nil] forKey:@"_l16_prompt"];
    if ([[result objectForKey:@"commission_started"] boolValue] && [submittedPrompt isKindOfClass:[NSString class]] && [[_agentPromptField string] isEqual:submittedPrompt]) [_agentPromptField setString:@""];
    id submitted=[envelope objectForKey:@"submitted_requirements"];
    if ([result isKindOfClass:[NSDictionary class]] && [[result objectForKey:@"commission_started"] boolValue] && submitted!=nil && [_agentUserRequiredDeliverables isEqual:submitted]) {
        [_agentUserRequiredDeliverables release]; _agentUserRequiredDeliverables=nil;
        [self updateAgentRequirementsButton];
    }
    [self agentOperationFinished:([result isKindOfClass:[NSDictionary class]] ? (NSDictionary *)result : nil)];
}

- (void)agentOperationFinished:(NSDictionary *)result
{
    BOOL scopeAnswerPresented=NO;
    NSString *scopeAnswer=[result objectForKey:@"answer"];
    NSDictionary *projection;
    [self restoreAgentControlsAfterOperation];
    [self rememberActionNoticeFromResult:result];
    [self refreshActionBanner];
    if ([[result objectForKey:@"ok"] boolValue] && [[result objectForKey:@"scope_change_recorded"] boolValue] &&
        [scopeAnswer isKindOfClass:[NSString class]] && [scopeAnswer length]>0U) {
        [self appendAgentAnswer:scopeAnswer]; scopeAnswerPresented=YES;
    }
    projection = [[_agentPresentationState objectForKey:@"_l16_snapshot"] objectForKey:@"_l16_canonical"];
    NSString *executionState = ([[projection objectForKey:@"has_lineage"] boolValue]
        ? [projection objectForKey:@"state_name"] : nil);
    if ([_agentQueuedMessageIdentifiers count] > 0U) {   /* RC582 R10: recorded, not yet read (the engine keeps them for the next run) */
        if ([executionState isEqual:@"ENDED"])   /* audit CORE2-01: an ended task has no next run, so say so */
            [self appendAgentStatus:[NSString stringWithFormat:@"%u message(s) you sent arrived while the agent was finishing and were not read before the task ended. A concluded task does not continue: send them again if they are still needed.",
                (unsigned int)[_agentQueuedMessageIdentifiers count]]];
        else
            [self appendAgentStatus:[NSString stringWithFormat:@"%u message(s) you sent were recorded, but the task stopped before the agent read them. They are kept with this task for the agent when it next continues.",
                (unsigned int)[_agentQueuedMessageIdentifiers count]]];
    }
    if ([_conductorPresenter hasPendingClose]) {
        NSString *answer=[result objectForKey:@"answer"];
        if (!scopeAnswerPresented && [answer isKindOfClass:[NSString class]] && [answer length]>0U) [self appendAgentAnswer:answer];
        [_agentCancelButton setEnabled:YES];
        NSString *reason=[result objectForKey:@"error"];
        [self appendAgentText:[NSString stringWithFormat:@"\nInvestigation close is still pending%@%@. Stop requests cancellation of what the investigation still owns and retries the close; Send retries the close only. Neither establishes settlement: the close stays pending until the host can.\n",
            ([reason isKindOfClass:[NSString class]] && [reason length]>0U ? @": " : @""),
            ([reason isKindOfClass:[NSString class]] && [reason length]>0U ? reason : @"")]];
        return;
    }

    if (![[result objectForKey:@"ok"] boolValue] && [[result objectForKey:@"answer"] isKindOfClass:[NSString class]] &&
        ![[result objectForKey:@"answer"] isEqual:[result objectForKey:@"error"]]) [self appendAgentAnswer:[result objectForKey:@"answer"]];

    /* Rev5 P10-2: a refused Resume or End Investigation (and a worker exception) returns ok=NO with an error while
     * the canonical state stays PAUSED/WAITING; the state branches below must not hide it.  Normal stops carry no "error" key. */
    id resultError = [result objectForKey:@"error"];
    if (![[result objectForKey:@"ok"] boolValue] && [resultError isKindOfClass:[NSString class]]) {
        NSString *errorText=(NSString *)resultError;
        NSRange prefix=[errorText rangeOfString:@"PROVIDER_HTTP_"];
        if (prefix.location != NSNotFound) {
            NSString *codeText=[errorText substringFromIndex:NSMaxRange(prefix)];
            NSInteger code=[codeText integerValue];
            if (PCResponsesFailureNeedsHint([PCAIProviderRegistry selectedProtocol],code,errorText))
                [self appendAgentStatus:PCResponsesEndpointHint()];
        }
    }
    if (![[result objectForKey:@"ok"] boolValue] && [resultError isKindOfClass:[NSString class]] &&
        [(NSString *)resultError length] > 0U && ![(NSString *)resultError hasPrefix:@"ACTION NEEDED: "] &&
        ([executionState isEqualToString:@"PAUSED"] || [executionState isEqualToString:@"WAITING"])) {
        NSString *held=[self w59HeldMessageNotice:resultError];
        if (held!=nil) { [self appendAgentStatus:held]; scopeAnswerPresented=YES; }   /* W59: the waiting text is not repeated below */
        else [self appendAgentText:[NSString stringWithFormat:@"\nError: %@\n", resultError]];
    }

    if ([[projection objectForKey:@"supervision_settlement_pending"] boolValue]) {
        [self appendAgentText:@"\nWaiting for the active operation to settle before applying the supervision pause.\n"];
    }
    else if ([executionState isEqualToString:@"PAUSED"]) {
        [self appendAgentText:@"\nPaused.\n"];
    }
    else if ([executionState isEqualToString:@"INTERRUPTED"]) {
        NSString *error = [result objectForKey:@"error"];
        [self appendAgentText:[NSString stringWithFormat:
            @"\nExecution interrupted. The retained task has been preserved for explicit recovery.\n%@\n",
            (error != nil ? error : @"The canonical execution record contains the interruption reason.")]];
    }
    else if ([[result objectForKey:@"user_action_required"] boolValue] &&
             [[result objectForKey:@"intervention_workspace_path"] isKindOfClass:[NSString class]] &&
             [[result objectForKey:@"intervention_workspace_path"] length] > 0U) {
        /* RC579.12 B: the run stopped WAITING on an owner-published user action: the answer carries the canonical steps and the
         * link opens the folder (the same message and folder the activity announcement carried). */
        NSString *answer = [result objectForKey:@"answer"];
        NSString *label = [result objectForKey:@"intervention_label"];
        if (!scopeAnswerPresented) [self appendAgentAnswer:(answer != nil ? answer : @"Pantheon Code is waiting for you.")];
        [self appendAgentInterventionFolderLink:[result objectForKey:@"intervention_workspace_path"]
                                          label:([label isKindOfClass:[NSString class]] && [label length] > 0U ? label : @"Open Acquisition Folder")];
    }
    else if ([executionState isEqualToString:@"WAITING"]) {
        /* RC579.12 (review finding 5): a WAITING stop without a folder (e.g. a LOCAL_ACCESS dependency) shows its answer, never an error */
        NSString *answer = [result objectForKey:@"answer"];
        /* W59 (owner, 18 Dec): on 18 Dec a run ended waiting on a user test with an empty answer: the chat showed an empty
         * message, and later "waiting for an outstanding dependency".  Say what it waits for, in the bar's words. */
        NSString *waiting=([_w58WaitText length]>0U ? _w58WaitText : @"Pantheon is waiting for you.");
        if (![answer isKindOfClass:[NSString class]] || [[answer stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] length]==0U) answer=nil;
        if (!scopeAnswerPresented) [self appendAgentAnswer:(answer != nil ? answer : waiting)];
        if (answer != nil || scopeAnswerPresented) { if (![[result objectForKey:@"error"] isKindOfClass:[NSString class]] || [self w59HeldMessageNotice:[result objectForKey:@"error"]]==nil) [self appendAgentStatus:waiting]; }
    }
    else if ([[result objectForKey:@"test_result_outstanding"] boolValue]) {
        NSString *answer = [result objectForKey:@"answer"];
        if (!scopeAnswerPresented) [self appendAgentAnswer:(answer != nil ? answer : @"Investigation paused for a real-machine user test.")];
        [self appendAgentInterventionFolderLink:[result objectForKey:@"intervention_workspace_path"]
                                          label:@"Open User Test Folder"];
    }
    else if ([[result objectForKey:@"ok"] boolValue] && [[result objectForKey:@"terminal_kind"] isEqual:@"USER_ENDED"]) {
        /* F8-007: ended by the user's explicit action: a lifecycle fact, shown as such and never as a conclusion by the model */
        [self appendAgentStatus:@"ENDED BY YOU (user-ended)."];
        if (!scopeAnswerPresented) [self appendAgentText:[NSString stringWithFormat:@"\n%@\n", [result objectForKey:@"answer"]]];
    }
    else if ([[result objectForKey:@"ok"] boolValue]) {
        NSString *answer = [result objectForKey:@"answer"];
        if (!scopeAnswerPresented) [self appendAgentAnswer:answer];
        if ([[result objectForKey:@"terminal_kind"] isEqual:@"TERMINAL_CONCLUSION"] && [_layoutMode isEqual:@"investigation"])   /* 21 Dec (owner) */
            [self appendAgentStatus:@"This investigation has concluded and stays ended. Questions you send now are answered from its records, without investigating further. To investigate further, choose Task > New Investigation."];
    }
    else {
        NSString *error = [result objectForKey:@"error"];
        if (![error isKindOfClass:[NSString class]] || ![error hasPrefix:@"ACTION NEEDED: "])
            [self appendAgentText:[NSString stringWithFormat:@"\nError: %@\n",(error != nil ? error : @"Unknown error")]];
    }

    [self refreshChangesPane];
    /* Task-state transition already schedules the coalesced Tasks refresh. */
    [_commandsPane reloadHistory];

    [[self window] makeFirstResponder:_agentPromptField];
}

- (IBAction)buildWorkspace:(id)sender
{
    if (![_layoutMode isEqual:@"development"]) { NSBeep(); return; }   /* 14 Dec (owner): Investigation never builds */
    if (![self saveCurrentEditor])
        return;

    if (!_workspace) {
        NSBeep();
        [self appendOutput:@"Open a workspace before building.\n"];
        return;
    }

    NSString *discoveryError=nil; PCWorkspaceReadCause discoveryCause=PCWorkspaceReadUnknown;
    NSString *projectPath = [PCBuildSystemDiscovery preferredXcodeProjectAtWorkspaceRoot:[_workspace rootPath] error:&discoveryError cause:&discoveryCause];
    if(discoveryError!=nil) { [self appendOutput:[NSString stringWithFormat:@"Build discovery unavailable: %@\n",discoveryError]]; return; }

    if (!projectPath) {
        NSDictionary *discovery =
            [PCBuildSystemDiscovery discoverAtWorkspaceRoot:[_workspace rootPath]];
        [self appendOutput:[NSString stringWithFormat:
            @"No .xcodeproj was found in this workspace. Detected build system: %@.\n",
            ([discovery objectForKey:@"primary_build_system"] != nil
                ? [discovery objectForKey:@"primary_build_system"] : @"none")]];
        return;
    }

    if (_bottomTabView != nil &&
        [_bottomTabView numberOfTabViewItems] > 1) {
        [_bottomTabView selectTabViewItem:
            [_bottomTabView tabViewItemAtIndex:1]];
    }

    NSString *projectScope=[[_workspace rootPath] stringByStandardizingPath];
    [_buildHistoryPane setWorkspaceRoot:projectScope];
    [self appendOutput:[NSString stringWithFormat:@"\nBuilding project %@ in workspace scope %@…\n",[projectPath lastPathComponent],projectScope]];

    id completion=_workspace;
    if (_editorDocument!=nil && ![_editorDocument isModified] && ![_editorDocument hasChangedOnDisk] &&
        [[_editorTextView string] isEqual:[_editorDocument text]]) {
        NSString *path=[_editorDocument path], *digest=PCEditorSavedFileWitness(_workspace,path);
        if (digest!=nil) {
            NSNumber *revision=[PCEditorCoordinateEntry(self,[_workspace rootPath],path,YES) objectForKey:@"revision"];
            if ([revision unsignedLongLongValue]!=ULLONG_MAX)
                completion=[NSDictionary dictionaryWithObjectsAndKeys:_workspace,@"workspace",_editorDocument,@"document",path,@"path",digest,@"digest",revision,@"revision",nil];
        }
    }
    [_buildManager buildProjectAtPath:projectPath workspaceRoot:projectScope
                               target:nil
                        configuration:@"Debug"
                             delegate:self completionContext:completion];
    [_agentCancelButton setEnabled:YES];
}

- (void)refreshTasksPane
{
    [_tasksPane reloadTasks];
}

- (void)refreshChangesPane
{
    PCChangeLedger *probe;
    NSString *failure=nil;
    NSArray *histories;
    if (_changeLedger == nil || _changesPane == nil)
        return;

    probe=[[[PCChangeLedger alloc] initWithWorkspaceRoot:[_workspace rootPath]] autorelease];
    histories=[probe workspaceChangeHistoriesWithFailure:&failure];
    [_changesPane setChangeHistories:histories failure:failure];
    NSDictionary *projection=[_changeLedger taskChangesProjectionIncludingDiffs:NO];
    NSMutableSet *paths=[NSMutableSet set];
    for (NSDictionary *edit in [projection objectForKey:@"edits"]) {
        NSString *relative=[edit objectForKey:@"path"];
        if ([[edit objectForKey:@"active"] boolValue] && [relative isKindOfClass:[NSString class]] && [relative length]>0U && ![relative isAbsolutePath] && ![[relative pathComponents] containsObject:@".."]) {
            [paths addObject:[[[_workspace rootPath] stringByAppendingPathComponent:relative] stringByStandardizingPath]];
        }
    }
    [_activeEditPaths release]; _activeEditPaths=[paths copy]; [_projectOutlineView setNeedsDisplay:YES];
}

- (BOOL)prepareChangeMutationForTaskIdentifier:(NSString *)taskIdentifier error:(NSError **)error
{ return [self prepareChangeMutationForTaskIdentifier:taskIdentifier mutationRecords:nil error:error]; }

- (BOOL)prepareChangeMutationForTaskIdentifier:(NSString *)taskIdentifier mutationRecords:(NSMutableArray *)effects
                                         error:(NSError **)error
{
    if (_changeLedger == nil ||
        ![taskIdentifier isKindOfClass:[NSString class]] ||
        [taskIdentifier length] == 0) {
        if (error != NULL) {
            *error = [NSError errorWithDomain:@"PantheonCode.Changes"
                                         code:1
                                     userInfo:[NSDictionary dictionaryWithObject:
                @"The selected retained task is no longer available for mutation."
                forKey:NSLocalizedDescriptionKey]];
        }
        return NO;
    }

    NSError *storeError = nil;
    PCChangeLedger *probe=[[[PCChangeLedger alloc] initWithWorkspaceRoot:[_workspace rootPath]] autorelease];
    NSString *latestIdentifier = [probe mostRecentTaskIdentifierWithError:&storeError];
    if (latestIdentifier == nil && storeError != nil) {          /* G5C9 CD-9: a damaged task store refuses mutation */
        if (error != NULL) *error = storeError;
        return NO;
    }
    if (![latestIdentifier isEqualToString:taskIdentifier]) {
        if (error != NULL) {
            *error = [NSError errorWithDomain:@"PantheonCode.Changes"
                                         code:2
                                     userInfo:[NSDictionary dictionaryWithObject:
                @"The Changes selection does not match the established current task. Refresh Changes before attempting this mutation."
                forKey:NSLocalizedDescriptionKey]];
        }
        return NO;
    }

    return [_changeLedger loadTaskForRecoveryWithIdentifier:taskIdentifier mutationRecords:effects error:error];
}

- (void)changesPane:(PCChangesPane *)pane
 didRequestRevertLastEditForTask:(NSString *)taskIdentifier
{
    if (_changeLedger == nil) return;
    NSInteger r=NSRunAlertPanel(@"Revert Last Agent Edit",
        @"Restore the source state retained immediately before the last active Pantheon Code edit?",
        @"Revert",@"Cancel",nil);
    if(r!=NSAlertDefaultReturn) return;
    NSError *error=nil; NSMutableArray *effects=[NSMutableArray array];
    PCLineageOwner *ledgerFence=PCMainWindowBeginChangeLedgerFence(_changeLedger,[_workspace rootPath]);
    if(ledgerFence==nil) return;
    if (![self prepareChangeMutationForTaskIdentifier:taskIdentifier mutationRecords:effects error:&error]) {
        PCMainWindowEndChangeLedgerFence(_changeLedger,ledgerFence);
        NSRunAlertPanel(@"Unable to Revert",(error?[error localizedDescription]:@"The selected retained task is no longer authoritative."),@"OK",nil,nil);
        [self refreshChangesPane];
        [self refreshEditorForChangeLedgerEffects:effects];
        return;
    }
    if(![_changeLedger revertLastEditWithMutationRecords:effects error:&error]) NSRunAlertPanel(@"Unable to Revert",(error?[error localizedDescription]:@"Pantheon Code could not revert the last edit."),@"OK",nil,nil);
    PCMainWindowEndChangeLedgerFence(_changeLedger,ledgerFence);
    [self refreshChangesPane]; [self reloadProjectNavigatorPreservingExpansion]; [self refreshEditorForChangeLedgerEffects:effects];
}

- (void)changesPane:(PCChangesPane *)pane
 didRequestRevertFile:(NSString *)relativePath
       taskIdentifier:(NSString *)taskIdentifier
{
    if (_changeLedger == nil || [relativePath length]==0) return;
    NSInteger r=NSRunAlertPanel(@"Revert Agent Changes to File",
        [NSString stringWithFormat:@"Restore %@ to its retained task-start state?",relativePath],@"Revert",@"Cancel",nil);
    if(r!=NSAlertDefaultReturn) return;
    NSError *error=nil; NSMutableArray *effects=[NSMutableArray array];
    PCLineageOwner *ledgerFence=PCMainWindowBeginChangeLedgerFence(_changeLedger,[_workspace rootPath]);
    if(ledgerFence==nil) return;
    if (![self prepareChangeMutationForTaskIdentifier:taskIdentifier mutationRecords:effects error:&error]) {
        PCMainWindowEndChangeLedgerFence(_changeLedger,ledgerFence);
        NSRunAlertPanel(@"Unable to Revert File",(error?[error localizedDescription]:@"The selected retained task is no longer authoritative."),@"OK",nil,nil);
        [self refreshChangesPane];
        [self refreshEditorForChangeLedgerEffects:effects];
        return;
    }
    if(![_changeLedger revertFileAtRelativePath:relativePath mutationRecords:effects error:&error]) NSRunAlertPanel(@"Unable to Revert File",(error?[error localizedDescription]:@"Pantheon Code could not revert the selected file."),@"OK",nil,nil);
    PCMainWindowEndChangeLedgerFence(_changeLedger,ledgerFence);
    [self refreshChangesPane]; [self reloadProjectNavigatorPreservingExpansion]; [self refreshEditorForChangeLedgerEffects:effects];
}

- (void)changesPane:(PCChangesPane *)pane
 didRequestRevertCheckpoint:(NSString *)checkpointIdentifier
       taskIdentifier:(NSString *)taskIdentifier
{
    if (_changeLedger == nil ||
        [checkpointIdentifier length] == 0) {
        return;
    }

    NSInteger response =
        NSRunAlertPanel(
            @"Revert to Source Checkpoint",
            @"Revert later retained edits to this post-Build checkpoint? "
             "Later Pantheon Code edits remain in history and are marked "
             "reverted. Every affected file is preflighted before restore.",
            @"Revert Checkpoint",
            @"Cancel",
            nil);

    if (response != NSAlertDefaultReturn)
        return;

    NSError *error = nil; NSMutableArray *effects=[NSMutableArray array];
    PCLineageOwner *ledgerFence = PCMainWindowBeginChangeLedgerFence(_changeLedger, [_workspace rootPath]);
    if (ledgerFence == nil) return;
    if (![self prepareChangeMutationForTaskIdentifier:taskIdentifier mutationRecords:effects error:&error]) {
        PCMainWindowEndChangeLedgerFence(_changeLedger, ledgerFence);
        NSRunAlertPanel(@"Unable to Revert Checkpoint",
            (error != nil ? [error localizedDescription] : @"The selected retained task is no longer authoritative."),
            @"OK", nil, nil);
        [self refreshChangesPane];
        [self refreshEditorForChangeLedgerEffects:effects];
        return;
    }

    /* Rev5 closure S5 (W1-07-002): the checkpoint revert is a workspace mutation like its three siblings and carries the same
     * execution-lease fence; without it the ledger's epoch check saw no lock path and refused every checkpoint revert. */
    BOOL reverted = [_changeLedger
            revertToCheckpointWithIdentifier:checkpointIdentifier
                             mutationRecords:effects error:&error];
    PCMainWindowEndChangeLedgerFence(_changeLedger, ledgerFence);

    if (!reverted) {

        NSRunAlertPanel(
            @"Unable to Revert Checkpoint",
            (error != nil
                ? [error localizedDescription]
                : @"Pantheon Code could not restore the selected checkpoint."),
            @"OK",
            nil,
            nil);

        [self refreshChangesPane];
        [self reloadProjectNavigatorPreservingExpansion];
        [self refreshEditorForChangeLedgerEffects:effects];
        return;
    }

    [self refreshChangesPane];
    [self reloadProjectNavigatorPreservingExpansion];
    [self refreshEditorForChangeLedgerEffects:effects];

    [self appendOutput:@"Reverted later retained edits to the source checkpoint.\n"];
}

- (void)changesPane:(PCChangesPane *)pane
 didRequestRevertTask:(NSString *)taskIdentifier
{
    if (_changeLedger == nil) return;
    NSInteger r=NSRunAlertPanel(@"Revert Entire Agent Task",
        @"Restore every file touched by this retained task to its task-start state? Pantheon Code will preflight every file before restoring anything.",
        @"Revert Task",@"Cancel",nil);
    if(r!=NSAlertDefaultReturn) return;
    NSError *error=nil; NSMutableArray *effects=[NSMutableArray array];
    PCLineageOwner *ledgerFence=PCMainWindowBeginChangeLedgerFence(_changeLedger,[_workspace rootPath]);
    if(ledgerFence==nil) return;
    if (![self prepareChangeMutationForTaskIdentifier:taskIdentifier mutationRecords:effects error:&error]) {
        PCMainWindowEndChangeLedgerFence(_changeLedger,ledgerFence);
        NSRunAlertPanel(@"Unable to Revert Task",(error?[error localizedDescription]:@"The selected retained task is no longer authoritative."),@"OK",nil,nil);
        [self refreshChangesPane];
        [self refreshEditorForChangeLedgerEffects:effects];
        return;
    }
    if(![_changeLedger revertCurrentTaskWithMutationRecords:effects error:&error]) NSRunAlertPanel(@"Unable to Revert Task",(error?[error localizedDescription]:@"Pantheon Code could not revert the retained task."),@"OK",nil,nil);
    PCMainWindowEndChangeLedgerFence(_changeLedger,ledgerFence);
    [self refreshChangesPane]; [self reloadProjectNavigatorPreservingExpansion]; [self refreshEditorForChangeLedgerEffects:effects];
}

- (void)splitViewDidResizeSubviews:(NSNotification *)notification
{
    id split=[notification object];
    if (!_layoutApplying && (split==_rootSplitView || split==_centerSplitView)) [self saveCurrentLayoutPositions];
    [self w15LayoutActionBar];   /* the bar fits its new width (Sol r4) */
}

- (void)saveCurrentLayoutPositions
{
    if (_rootSplitView == nil || [[_rootSplitView subviews] count] < 3U || [_centerSplitView isHidden]) return;
    NSUserDefaults *defaults=[NSUserDefaults standardUserDefaults];
    NSString *prefix=[@"PantheonCode.Layout." stringByAppendingString:_layoutMode];
    NSArray *views=[_rootSplitView subviews];
    [defaults setFloat:NSWidth([[views objectAtIndex:0] frame]) forKey:[prefix stringByAppendingString:@".Navigator"]];
    [defaults setFloat:NSWidth([[views objectAtIndex:1] frame]) forKey:[prefix stringByAppendingString:@".Editor"]];
    [defaults setFloat:NSHeight([_bottomTabView frame]) forKey:[prefix stringByAppendingString:@".Tools"]];
}

- (void)applyCurrentLayout
{
    if (_rootSplitView == nil || _centerSplitView == nil || _agentPanel == nil || [[_rootSplitView subviews] count] < 3U) return;
    BOOL investigation=[_layoutMode isEqual:@"investigation"];
    /* 14 Dec (owner, MacBook): Investigation shows no source editor; an open document stays open for Development. */
    BOOL showCentre=(!investigation || _toolPaneChosen);
    NSUserDefaults *defaults=[NSUserDefaults standardUserDefaults];
    NSString *prefix=[@"PantheonCode.Layout." stringByAppendingString:_layoutMode];
    CGFloat width=NSWidth([_rootSplitView bounds]), divider=[_rootSplitView dividerThickness];
    CGFloat navigator=[defaults floatForKey:[prefix stringByAppendingString:@".Navigator"]];
    CGFloat editor=[defaults floatForKey:[prefix stringByAppendingString:@".Editor"]];
    CGFloat tools=[defaults floatForKey:[prefix stringByAppendingString:@".Tools"]];
    BOOL hideEditor=investigation;
    NSView *editorView=([[_centerSplitView subviews] count]>0U ? [[_centerSplitView subviews] objectAtIndex:0] : nil);
    _layoutApplying=YES;
    [_centerSplitView setHidden:!showCentre]; [editorView setHidden:hideEditor];
    [_bottomTabView setHidden:(investigation && !_toolPaneChosen)];
    [_rootSplitView adjustSubviews]; [_centerSplitView adjustSubviews];
    navigator=(navigator>=200.0 ? navigator : 230.0);   /* never narrower than names need */
    navigator=MAX(140.0,MIN(navigator,MAX(140.0,width-540.0)));
    if (showCentre) {
        editor=(editor>0 ? editor : (investigation ? 460.0 : MAX(400.0,width-navigator-400.0)));
        editor=MAX(250.0,MIN(editor,MAX(250.0,width-navigator-260.0-2.0*divider)));   /* same 260-point conversation minimum as the divider drag bound */
        [_rootSplitView setPosition:(navigator+divider+editor) ofDividerAtIndex:1];
        [_rootSplitView setPosition:navigator ofDividerAtIndex:0];
        if (![_bottomTabView isHidden] && !hideEditor) {
            CGFloat height=NSHeight([_centerSplitView bounds]);
            tools=(tools>0 ? tools : 145.0); tools=MAX(125.0,MIN(tools,MAX(125.0,height-180.0)));
            [_centerSplitView setPosition:(height-tools-[_centerSplitView dividerThickness]) ofDividerAtIndex:0];
        }
    } else {
        /* Centre hidden: set the frames directly.  13 Dec (owner): setPosition: beside a hidden subview left the
         * navigator stretched under the conversation, shown as a grey panel after switching views. */
        NSArray *panes=[_rootSplitView subviews]; CGFloat height=NSHeight([_rootSplitView bounds]);
        [[panes objectAtIndex:0] setFrame:NSMakeRect(0.0,0.0,navigator,height)];
        [[panes objectAtIndex:1] setFrame:NSMakeRect(navigator+divider,0.0,0.0,height)];
        [[panes objectAtIndex:2] setFrame:NSMakeRect(navigator+2.0*divider,0.0,MAX(0.0,width-navigator-2.0*divider),height)];
        [_rootSplitView setNeedsDisplay:YES];
    }
    [_centerSplitView setHidden:!showCentre]; [editorView setHidden:hideEditor];
    [_bottomTabView setHidden:(investigation && !_toolPaneChosen)];
    [_layoutControl setSelectedSegment:(investigation ? 1 : 0)];
    _layoutApplying=NO;
    [self updateWindowTitle];
}

- (void)setLayoutMode:(NSString *)mode userOverride:(BOOL)override
{
    if (![mode isEqual:@"investigation"] && ![mode isEqual:@"development"]) return;
    BOOL changed=![_layoutMode isEqual:mode];
    if (changed) {
        /* 14 Dec (owner): each view keeps its own centre: the selected pane and whether it is open.  Development's comes
         * back exactly as it was left; Investigation opens on its Overview the first time. */
        NSString *current=[[_bottomTabView selectedTabViewItem] identifier];
        BOOL wasInvestigation=[_layoutMode isEqual:@"investigation"];
        NSString *restore;
        [self saveCurrentLayoutPositions];
        if (wasInvestigation) { [_investigationTabIdentifier release]; _investigationTabIdentifier=[current copy]; }
        else { [_developmentTabIdentifier release]; _developmentTabIdentifier=[current copy]; _developmentToolPaneChosen=_toolPaneChosen; }
        [_layoutMode release]; _layoutMode=[mode copy];
        [_tasksPane setInvestigationScope:[mode isEqual:@"investigation"]];
        if ([mode isEqual:@"investigation"]) {
            restore=(_investigationTabIdentifier!=nil ? _investigationTabIdentifier : @"inv.overview");
            _toolPaneChosen=YES;   /* 15 Dec: no Close button; the Investigation centre always shows (Sol round 3) */
        } else {
            restore=(_developmentTabIdentifier!=nil ? _developmentTabIdentifier : @"problems");
            _toolPaneChosen=_developmentToolPaneChosen;
        }
        if ([restore length]>0U && [_bottomTabView indexOfTabViewItemWithIdentifier:restore]!=NSNotFound) {
            [_bottomTabView selectTabViewItemWithIdentifier:restore];
        }
        if (_projectOutlineView!=nil) {
            NSClipView *clip=([[_projectOutlineView superview] isKindOfClass:[NSClipView class]] ? (NSClipView *)[_projectOutlineView superview] : nil);
            if (!wasInvestigation) {
                /* Leaving Development: remember its folders, selection and scroll; they come back unchanged. */
                id item=([_projectOutlineView selectedRow]>=0 ? [_projectOutlineView itemAtRow:[_projectOutlineView selectedRow]] : nil);
                [_developmentExpandedPaths release]; _developmentExpandedPaths=[[self expandedProjectPaths] retain];
                [_developmentSelection release];
                if ([item isKindOfClass:[NSDictionary class]] && [[item objectForKey:@"id"] length]>0U) _developmentSelection=[[@"id:" stringByAppendingString:[item objectForKey:@"id"]] copy];
                else if ([item isKindOfClass:[PCProjectNode class]]) _developmentSelection=[[@"path:" stringByAppendingString:[(PCProjectNode *)item path]] copy];
                else _developmentSelection=nil;
                _developmentNavigatorScroll=(clip!=nil ? [clip bounds].origin : NSZeroPoint);
            }
            _navigatorSyncing=YES;
            [_projectOutlineView deselectAll:nil];
            [_projectOutlineView reloadData];
            for (NSDictionary *group in [self currentNavigatorGroups]) [_projectOutlineView expandItem:group];
            if (![mode isEqual:@"investigation"]) {
                if (_developmentExpandedPaths!=nil) [self restoreExpandedProjectPaths:_developmentExpandedPaths];
                else if ([_projectRootNode numberOfChildren]==1U && [[_projectRootNode childAtIndex:0U] isDirectory]) [_projectOutlineView expandItem:[_projectRootNode childAtIndex:0U]];
                if ([_developmentSelection hasPrefix:@"path:"]) {
                    PCProjectNode *node=[self projectNodeForPath:[_developmentSelection substringFromIndex:5U] underNode:_projectRootNode];
                    NSInteger row=(node!=nil ? [_projectOutlineView rowForItem:node] : -1);
                    if (row>=0) [_projectOutlineView selectRowIndexes:[NSIndexSet indexSetWithIndex:(NSUInteger)row] byExtendingSelection:NO];
                } else if ([_developmentSelection hasPrefix:@"id:"]) {
                    NSInteger row, rows=[_projectOutlineView numberOfRows];
                    for (row=0; row<rows; row++) {
                        id item=[_projectOutlineView itemAtRow:row];
                        if ([item isKindOfClass:[NSDictionary class]] && [[item objectForKey:@"id"] isEqual:[_developmentSelection substringFromIndex:3U]]) {
                            [_projectOutlineView selectRowIndexes:[NSIndexSet indexSetWithIndex:(NSUInteger)row] byExtendingSelection:NO]; break;
                        }
                    }
                }
            }
            _navigatorSyncing=NO;
            [self syncNavigatorSelection];
            [self updateProjectNavigatorDocumentSize];
            if (![mode isEqual:@"investigation"] && clip!=nil) {
                [clip scrollToPoint:[clip constrainScrollPoint:_developmentNavigatorScroll]];
                if ([[clip superview] isKindOfClass:[NSScrollView class]]) [(NSScrollView *)[clip superview] reflectScrolledClipView:clip];
            }
        }
        [self refreshAgentWelcome];
        [self refreshActionBanner];   /* the reopen notice follows the view */
    }
    if (override) _layoutOverridden=YES;
    [self applyCurrentLayout];
    if (changed && [mode isEqual:@"investigation"]) [self investigationViewStateChanged:YES];
}

/* The greeting in an empty conversation follows the view: Development builds and changes code, Investigation does not. */
- (NSAttributedString *)agentWelcomeString
{
    NSString *text;
    if ([_layoutMode isEqual:@"investigation"])
        text=@"Describe the problem you want Pantheon to investigate: what you see, when it happens and what you have already tried.\n";
    else {
        NSDictionary *buildDiscovery=[PCBuildSystemDiscovery discoverAtWorkspaceRoot:[_workspace rootPath]];
        NSArray *detectedProjects=[buildDiscovery objectForKey:@"xcode_projects"];
        text=[NSString stringWithFormat:
            @"Describe what you want to inspect, change, build, diagnose or run.\n\nBuild system: %@%@%@\n",
            ([buildDiscovery objectForKey:@"primary_build_system"] ?: @"unavailable"),
            ([detectedProjects count] > 0
                ? [NSString stringWithFormat:@" • %@", [detectedProjects objectAtIndex:0]]
                : @""),
            ([[buildDiscovery objectForKey:@"discovery_complete"] isEqual:[NSNumber numberWithBool:NO]] ? @" (discovery incomplete)" : @"")];
    }
    return [[[NSAttributedString alloc] initWithString:text
        attributes:[NSDictionary dictionaryWithObjectsAndKeys:[NSFont systemFontOfSize:12.0],NSFontAttributeName,PCW33RGB(0x6B6B70U),NSForegroundColorAttributeName,[NSNumber numberWithBool:YES],@"PCW36Welcome",nil]] autorelease];
}

/* On a view switch, replace the greeting only while it is all the conversation shows. */
- (void)refreshAgentWelcome
{
    NSTextStorage *storage=[_agentTextView textStorage];
    NSRange range;
    if (_workspace==nil || storage==nil || [storage length]==0U) return;
    if (![[storage attribute:@"PCW36Welcome" atIndex:0U longestEffectiveRange:&range inRange:NSMakeRange(0U,[storage length])] boolValue]) return;
    if (range.length!=[storage length]) return;
    [storage setAttributedString:[self agentWelcomeString]];
}

- (NSArray *)currentNavigatorGroups
{
    return ([_layoutMode isEqual:@"investigation"] && _investigationNavigatorGroups!=nil ? _investigationNavigatorGroups : _navigatorGroups);
}

/* Investigation: the navigator row for the open pane is selected without running its action (none when the pane is
 * closed).  Development's selection is the owner's and is never changed here. */
- (void)syncNavigatorSelection
{
    NSString *identifier=[[_bottomTabView selectedTabViewItem] identifier];
    NSInteger row, rows=[_projectOutlineView numberOfRows];
    if (_projectOutlineView==nil || ![_layoutMode isEqual:@"investigation"]) return;
    _navigatorSyncing=YES;
    [_projectOutlineView deselectAll:nil];
    if (_toolPaneChosen)
        for (row=0; row<rows; row++) {
            id item=[_projectOutlineView itemAtRow:row];
            if ([item isKindOfClass:[NSDictionary class]] && [[item objectForKey:@"id"] isEqual:identifier]) {
                [_projectOutlineView selectRowIndexes:[NSIndexSet indexSetWithIndex:(NSUInteger)row] byExtendingSelection:NO];
                break;
            }
        }
    _navigatorSyncing=NO;
}

/* ---- 14 Dec (owner): Investigation knowledge panes.  Display only: the read happens off the main thread through
 * PCInvestigationReadSnapshot, which opens no Pantheon store and writes nothing. ---- */

- (void)investigationReadInBackground:(NSDictionary *)request
{
    NSAutoreleasePool *pool=[[NSAutoreleasePool alloc] init];
    NSDictionary *located=PCInvestigationLocate([request objectForKey:@"workspaceRoot"],[request objectForKey:@"lineage"]);
    NSDictionary *snapshot=nil;
    NSMutableDictionary *result=[NSMutableDictionary dictionaryWithDictionary:request];
    if (located!=nil) {
        NSString *inv=[located objectForKey:@"investigationPath"], *nb=[located objectForKey:@"notebookPath"];
        snapshot=PCInvestigationReadSnapshot(([inv length]>0U ? inv : nil),([nb length]>0U ? nb : nil));
        if ([[located objectForKey:@"title"] length]>0U) [result setObject:[located objectForKey:@"title"] forKey:@"title"];
    }
    if (snapshot!=nil) [result setObject:snapshot forKey:@"snapshot"];
    [self performSelectorOnMainThread:@selector(investigationSnapshotRead:) withObject:result waitUntilDone:NO];
    [pool release];
}

/* Called whenever the conversation state is shown.  Reads again when the workspace, task, its state or its turn
 * count changes (15 Dec, owner: the panes fill in as the investigation runs; no Refresh button), or when forced
 * (entering Investigation); otherwise only the banner line on the Overview is updated. */
- (void)investigationViewStateChanged:(BOOL)force
{
    NSDictionary *snapshot=[_agentPresentationState objectForKey:@"_l16_snapshot"];
    NSDictionary *canonical=([snapshot isKindOfClass:[NSDictionary class]] ? [snapshot objectForKey:@"_l16_canonical"] : nil);
    id lineage=([snapshot isKindOfClass:[NSDictionary class]] ? [snapshot objectForKey:@"task_identifier"] : nil);
    id state=([canonical isKindOfClass:[NSDictionary class]] ? [canonical objectForKey:@"state_name"] : nil);
    id turns=([snapshot isKindOfClass:[NSDictionary class]] ? [snapshot objectForKey:@"turn_count"] : nil);
    NSString *root=(_workspace!=nil ? [_workspace rootPath] : @"");
    NSString *key;
    if (_invOverviewPane==nil || ![_layoutMode isEqual:@"investigation"]) return;
    if (![lineage isKindOfClass:[NSString class]]) lineage=@"";
    if (![state isKindOfClass:[NSString class]]) state=@"";
    state=[NSString stringWithFormat:@"%@#%@",state,([turns isKindOfClass:[NSNumber class]] ? [turns stringValue] : @"")];
    if (![root isKindOfClass:[NSString class]]) root=@"";
    key=[NSString stringWithFormat:@"%@\n%@",root,lineage];
    if (!force && [key isEqual:_invReadKey] && [[key stringByAppendingString:state] isEqual:_invShownKey]) { [self investigationPushSnapshot]; return; }
    if (![key isEqual:_invReadKey]) {
        /* A different workspace or task: what was shown belongs to the old one. */
        [_invSnapshot release]; _invSnapshot=nil; [_invTitle release]; _invTitle=nil;
    }
    [_invReadKey release]; _invReadKey=[key copy];
    [_invShownKey release]; _invShownKey=[[key stringByAppendingString:state] copy];
    if ([root length]==0U || [(NSString *)lineage length]==0U) {
        _invReadToken++;
        [_invSnapshot release]; _invSnapshot=nil;
        /* 15 Dec (owner): a new workspace has nothing to select. */
        [_invStatus release];
        _invStatus=[([root length]==0U ? @"No workspace open."
            : (![_tasksPane hasLoadedTasks] ? @"No investigation open. Describe the problem on the right to begin."   /* task list not read (yet) */
                : ([_tasksPane taskCount]==0U ? @"No investigation started yet. Describe the problem on the right to begin."
                    : @"No investigation open. Choose one under Tasks, or describe a new problem on the right."))) copy];
        [self investigationPushSnapshot];
        return;
    }
    /* "Refreshing…" only before the first read: the reads that follow each turn replace what is shown quietly. */
    if (_invReading) {
        _invReadAgain=YES;
        if (_invSnapshot==nil) { [_invStatus release]; _invStatus=[@"Refreshing…" copy]; [self investigationPushSnapshot]; }
        return;
    }
    _invReading=YES; _invReadToken++;
    if (_invSnapshot==nil) { [_invStatus release]; _invStatus=[@"Refreshing…" copy]; [self investigationPushSnapshot]; }
    [self performSelectorInBackground:@selector(investigationReadInBackground:) withObject:
        [NSDictionary dictionaryWithObjectsAndKeys:root,@"workspaceRoot",lineage,@"lineage",key,@"key",[NSNumber numberWithUnsignedLong:_invReadToken],@"token",nil]];
}

/* The task list finished loading: the empty Overview's wording depends on whether the workspace has any tasks. */
- (void)tasksPaneDidReload:(PCTasksPane *)pane
{
    (void)pane;
    if (_invReadKey!=nil && [_invReadKey hasSuffix:@"\n"]) [self investigationViewStateChanged:YES];   /* no task open: no read */
}

- (void)investigationSnapshotRead:(NSDictionary *)result
{
    _invReading=NO;
    /* Discard a read for a task or workspace the owner has since left. */
    if ([[result objectForKey:@"token"] unsignedLongValue]==_invReadToken && [[result objectForKey:@"key"] isEqual:_invReadKey]) {
        NSDictionary *snapshot=[result objectForKey:@"snapshot"];
        /* Records unchanged since the last read (most turns add nothing): keep what is shown, so the panes are not
         * redrawn and the owner's selection and scroll position stay put. */
        if (snapshot!=nil && _invSnapshot!=nil && [snapshot isEqual:_invSnapshot]) snapshot=_invSnapshot;
        if (snapshot!=_invSnapshot) { [_invSnapshot release]; _invSnapshot=[snapshot retain]; }
        [_invTitle release]; _invTitle=[[result objectForKey:@"title"] copy];
        [_invStatus release]; _invStatus=(snapshot==nil ? [@"No investigation records yet." copy] : nil);
    }
    /* Show what was just read before starting the read that was queued behind it (Sol, 15 Dec). */
    [self investigationPushSnapshot];
    [self publishRemoteObserverSnapshot];   /* 17 Dec: the page's Findings, Focus and activity come from this reading */
    if (_invReadAgain) { _invReadAgain=NO; [self investigationViewStateChanged:YES]; }
}

- (void)investigationPushSnapshot
{
    NSString *phrase=nil, *waiting=nil, *title;
    NSDictionary *canonical=[[_agentPresentationState objectForKey:@"_l16_snapshot"] objectForKey:@"_l16_canonical"];
    NSString *state=([canonical isKindOfClass:[NSDictionary class]] ? [canonical objectForKey:@"state_name"] : nil);
    if ([state isEqual:@"RUNNING"]) phrase=@"Working";
    else if ([state isEqual:@"WAITING"]) phrase=@"Waiting for you";
    else if ([state isEqual:@"PAUSED"] || [state isEqual:@"INTERRUPTED"]) phrase=@"Paused";
    else if ([state isEqual:@"ENDED"]) phrase=@"Ended";
    if (_actionBanner!=nil && ![_actionBanner isHidden]) waiting=[_actionBannerText stringValue];
    title=([_invTitle length]>0U ? _invTitle : @"Investigation");
    if (_workspace!=nil && [[_workspace displayName] length]>0U) title=[NSString stringWithFormat:@"%@ — %@",title,[_workspace displayName]];
    if ([phrase length]>0U) title=[NSString stringWithFormat:@"%@ — %@",title,phrase];
    {
        /* The conversation redraws often during a run: leave the panes (and the owner's scroll position) alone unless
         * what they show has changed. */
        NSString *signature=[NSString stringWithFormat:@"%p|%@|%@|%@",(void *)_invSnapshot,(_invStatus?_invStatus:@""),title,(waiting?waiting:@"")];
        if ([signature isEqual:_invPushedSignature]) return;
        [_invPushedSignature release]; _invPushedSignature=[signature copy];
    }
    [(PCInvestigationOverviewPane *)_invOverviewPane setSnapshot:_invSnapshot state:title waiting:waiting status:_invStatus];
    [(PCInvestigationListPane *)_invHypothesesPane setSnapshot:_invSnapshot status:_invStatus];
    [(PCInvestigationListPane *)_invFindingsPane setSnapshot:_invSnapshot status:_invStatus];
    [(PCInvestigationListPane *)_invEvidencePane setSnapshot:_invSnapshot status:_invStatus];
    [(PCInvestigationConclusionPane *)_invConclusionPane setSnapshot:_invSnapshot state:title ended:[state isEqual:@"ENDED"] status:_invStatus];
}

/* 16 Dec (owner): Export Report… writes the report the model sent with the recorded conclusion to a file the owner
 * chooses.  It reads the retained records afresh and writes only that file: the investigation is unchanged. */
- (NSString *)investigationReportDocument:(NSString **)failure
{
    NSDictionary *shown=[(PCInvestigationConclusionPane *)_invConclusionPane conclusion], *current;
    NSString *investigation=[shown objectForKey:@"investigationPath"], *identifier=[shown objectForKey:@"conclusionIdentifier"], *report;
    if (failure) *failure=nil;
    current=([investigation isKindOfClass:[NSString class]] ? PCInvestigationReadConclusion(investigation) : nil);
    report=([identifier isKindOfClass:[NSString class]] ? PCInvestigationConclusionReport(investigation,identifier,NULL) : nil);
    if (report==nil || ![[current objectForKey:@"state"] isEqual:@"concluded"] || ![[current objectForKey:@"conclusionIdentifier"] isEqual:identifier]) {
        if (failure) *failure=@"The investigation report could not be read. Nothing was saved.";
        return nil;
    }
    return PCInvestigationReportDocument(current,report,_invTitle);
}

- (NSString *)investigationExportReportToPath:(NSString *)path
{
    NSString *failure=nil, *document=[self investigationReportDocument:&failure];
    NSError *error=nil;
    struct stat existing;
    if (document==nil) return failure;
    if (lstat([path fileSystemRepresentation],&existing)==0 || errno!=ENOENT)   /* as the Tasks exports: never over an existing file */
        return @"A file with that name already exists. Nothing was saved; choose another name.";
    if (![document writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:&error])
        return ([error localizedDescription] ?: @"The report could not be saved.");
    return nil;
}

- (void)investigationPaneExportReport
{
    NSString *failure=nil, *name;
    NSSavePanel *panel;
    if ([self investigationReportDocument:&failure]==nil) { NSRunAlertPanel(@"Report Not Exported",@"%@",@"OK",nil,nil,failure); return; }
    name=([_invTitle length]>0U ? [NSString stringWithFormat:@"%@ - Investigation Report.md",[[_invTitle componentsSeparatedByString:@"/"] componentsJoinedByString:@"-"]] : @"Investigation Report.md");
    if ([name length]>200U) name=@"Investigation Report.md";
    panel=[NSSavePanel savePanel];
    [panel setCanCreateDirectories:YES]; [panel setAllowedFileTypes:[NSArray arrayWithObject:@"md"]]; [panel setAllowsOtherFileTypes:NO];
    [panel setTitle:@"Export Investigation Report"];
    if ([panel runModalForDirectory:nil file:name]!=NSOKButton) return;
    failure=[self investigationExportReportToPath:[panel filename]];
    if (failure!=nil) NSRunAlertPanel(@"Report Not Exported",@"%@",@"OK",nil,nil,failure);
}


- (void)investigationPaneOpenLink:(NSString *)link
{
    NSArray *parts=[link componentsSeparatedByString:@"/"];
    NSString *where=[parts objectAtIndex:0U];
    id pane=([where isEqual:@"hypotheses"] ? _invHypothesesPane : ([where isEqual:@"findings"] ? _invFindingsPane : ([where isEqual:@"evidence"] ? _invEvidencePane : nil)));
    if (pane==nil) return;
    [self selectBottomPaneWithIdentifier:[@"inv." stringByAppendingString:where]];
    [self syncNavigatorSelection];
    if ([parts count]>1U) [(PCInvestigationListPane *)pane selectItemWithKey:[[parts subarrayWithRange:NSMakeRange(1U,[parts count]-1U)] componentsJoinedByString:@"/"]];
}
- (IBAction)showInvestigationLayout:(id)sender { (void)sender; [self setLayoutMode:@"investigation" userOverride:YES]; }
- (IBAction)showDevelopmentLayout:(id)sender { (void)sender; [self setLayoutMode:@"development" userOverride:YES]; }
- (void)layoutControlChanged:(id)sender { if ([sender selectedSegment]==0) [self showDevelopmentLayout:sender]; else [self showInvestigationLayout:sender]; }

- (void)selectBottomPaneWithIdentifier:(NSString *)identifier
{
    if (_bottomTabView == nil ||
        [identifier length] == 0) {
        return;
    }

    _toolPaneChosen = YES;
    if ([_layoutMode isEqual:@"investigation"]) [self applyCurrentLayout];
    NSArray *items =
        [_bottomTabView tabViewItems];

    NSEnumerator *enumerator =
        [items objectEnumerator];

    NSTabViewItem *item = nil;

    while ((item = [enumerator nextObject]) != nil) {
        id itemIdentifier = [item identifier];

        if ([itemIdentifier isKindOfClass:[NSString class]] &&
            [(NSString *)itemIdentifier isEqualToString:identifier]) {
            [_bottomTabView selectTabViewItem:item];
            return;
        }
    }
}


- (IBAction)showCommandsPane:(id)sender { [self selectBottomPaneWithIdentifier:@"commands"]; }
- (IBAction)showTerminalPane:(id)sender { [self selectBottomPaneWithIdentifier:@"terminal"]; }
- (IBAction)showDebuggerPane:(id)sender { [self selectBottomPaneWithIdentifier:@"debug"]; }

- (IBAction)showProblemsPane:(id)sender
{
    [self selectBottomPaneWithIdentifier:@"problems"];
}

- (IBAction)showBuildPane:(id)sender
{
    [self selectBottomPaneWithIdentifier:@"build"];
}

- (IBAction)showChangesPane:(id)sender
{
    [self selectBottomPaneWithIdentifier:@"changes"];
}

- (void)w33ExportCurrentProduct:(NSString *)product
{
    NSString *lineage=[[_agentPresentationState objectForKey:@"_l16_snapshot"] objectForKey:@"task_identifier"];
    if (![_tasksPane selectTaskRecordForLineage:lineage]) { NSBeep(); return; }
    [self showTasksPane:self]; [_tasksPane exportProduct:product];
}
- (IBAction)exportW33Progress:(id)sender { (void)sender; [self w33ExportCurrentProduct:@"progress"]; }
- (IBAction)exportW33Record:(id)sender { (void)sender; [self w33ExportCurrentProduct:@"record"]; }
- (void)w34CaptureStatusChanged:(BOOL)enabled
{
    [_statusLeft setStringValue:(enabled ? @"Provider request capture is on; applies to runs started afterwards." : @"Provider request capture is off; applies to runs started afterwards.")];
}
- (IBAction)exportW33Diagnostics:(id)sender { (void)sender; [self w33ExportCurrentProduct:@"diagnostics"]; }

- (IBAction)showTasksPane:(id)sender
{
    [self selectBottomPaneWithIdentifier:@"tasks"];
}

- (IBAction)showSearchPane:(id)sender
{
    [self selectBottomPaneWithIdentifier:@"search"];
}




- (IBAction)showRuntimePane:(id)sender
{
    [self selectBottomPaneWithIdentifier:@"runtime"];
    [self refreshRuntimePane];
}

- (void)tabView:(NSTabView *)tabView
    didSelectTabViewItem:(NSTabViewItem *)tabViewItem
{
    if (tabView != _bottomTabView)
        return;

    id identifier = [tabViewItem identifier];
    if ([identifier isKindOfClass:[NSString class]] &&
        [(NSString *)identifier isEqualToString:@"debug"]) {
        [self ensureDebugPaneReadableHeight];
        [self refreshDebuggerPaneAndMarkers];
    }
}

- (void)ensureDebugPaneReadableHeight
{
    if (_centerSplitView == nil ||
        [[_centerSplitView subviews] count] < 2)
        return;

    CGFloat totalHeight = NSHeight([_centerSplitView bounds]);
    CGFloat divider = [_centerSplitView dividerThickness];
    NSView *topView = [[_centerSplitView subviews] objectAtIndex:0];
    CGFloat currentBottom = totalHeight - NSHeight([topView frame]) - divider;
    CGFloat maximumBottom = totalHeight - 180.0 - divider;
    CGFloat targetBottom = MIN(maximumBottom, (CGFloat)260.0);

    if (targetBottom > 0.0 && currentBottom < targetBottom) {
        _bottomPaneRestoreHeight = MAX(_bottomPaneRestoreHeight, currentBottom);
        [_centerSplitView setPosition:(totalHeight - targetBottom - divider)
                     ofDividerAtIndex:0];
    }
}

- (IBAction)launchWorkspaceProduct:(id)sender
{
    [self launchProductOfBuild:_lastQualifiedBuildIdentifier sender:sender];
}

/* A nil build means the latest successful one. */
- (void)launchProductOfBuild:(NSString *)buildIdentifier sender:(id)sender
{
    if (_runtimeManager == nil || _workspace == nil) {
        NSBeep();
        return;
    }

    PCBuildHistoryStore *store=[[[PCBuildHistoryStore alloc] initWithWorkspaceRoot:[_workspace rootPath]] autorelease];
    NSDictionary *selected=(buildIdentifier!=nil ? [store authoritativeSuccessfulBuildRecordWithIdentifier:buildIdentifier error:NULL] : [store latestAuthoritativeSuccessfulBuildRecordWithError:NULL]);
    if (buildIdentifier!=nil && selected==nil) { NSRunAlertPanel(@"Unable to Launch Product",@"The selected Build can no longer be verified.",@"OK",nil,nil); return; }
    NSString *taskIdentifier=[selected objectForKey:@"task_identifier"];
    NSDictionary *result =
        [_runtimeManager
            launchLatestBuiltProductWithTaskIdentifier:taskIdentifier
                                           buildResult:selected];

    if (![[result objectForKey:@"ok"] boolValue]) {
        NSRunAlertPanel(
            @"Unable to Launch Product",
            ([result objectForKey:@"error"] != nil
                ? [result objectForKey:@"error"]
                : @"Pantheon Code could not launch the built product."),
            @"OK",
            nil,
            nil);
        return;
    }

    [self showRuntimePane:sender];
    [self refreshRuntimePane];
}

- (IBAction)terminateWorkspaceProduct:(id)sender
{
    if (_runtimeManager == nil) {
        NSBeep();
        return;
    }

    NSDictionary *result = [_runtimeManager terminateProduct];

    if (![[result objectForKey:@"ok"] boolValue]) {
        NSRunAlertPanel(
            @"Unable to Stop Product",
            ([result objectForKey:@"error"] != nil
                ? [result objectForKey:@"error"]
                : @"Pantheon Code could not stop the product."),
            @"OK",
            nil,
            nil);
    }

    [self refreshRuntimePane];
}

- (CGFloat)splitView:(NSSplitView *)splitView
    constrainMinCoordinate:(CGFloat)proposedMinimumPosition
    ofSubviewAt:(NSInteger)dividerIndex
{
    if (splitView == _centerSplitView) {
        /* Keep the source/editor workspace usable. */
        if (dividerIndex == 0)
            return MAX(proposedMinimumPosition, (CGFloat)180.0);
    }

    if (splitView == _rootSplitView) {
        CGFloat divider = [splitView dividerThickness];
        NSArray *subviews = [splitView subviews];

        if (dividerIndex == 0) {
            /* Project navigator minimum width. */
            return MAX(proposedMinimumPosition, (CGFloat)140.0);
        }

        if (dividerIndex == 1 && [subviews count] >= 3) {
            /* Preserve the current navigator plus a usable central workspace. */
            NSView *navigator = [subviews objectAtIndex:0];
            CGFloat minimum = NSMaxX([navigator frame]) + divider + 400.0;
            return MAX(proposedMinimumPosition, minimum);
        }
    }

    return proposedMinimumPosition;
}

- (CGFloat)splitView:(NSSplitView *)splitView
    constrainMaxCoordinate:(CGFloat)proposedMaximumPosition
    ofSubviewAt:(NSInteger)dividerIndex
{
    if (splitView == _centerSplitView) {
        if (dividerIndex == 0) {
            /* Keep the lower tool workspace tall enough for controls/content. */
            CGFloat maximum = NSHeight([splitView bounds])
                - [splitView dividerThickness] - 125.0;
            return MIN(proposedMaximumPosition, maximum);
        }
    }

    if (splitView == _rootSplitView) {
        CGFloat width = NSWidth([splitView bounds]);
        CGFloat divider = [splitView dividerThickness];
        NSArray *subviews = [splitView subviews];

        if (dividerIndex == 0 && [subviews count] >= 3) {
            /* Preserve the current Agent boundary plus central workspace width. */
            NSView *agent = [subviews objectAtIndex:2];
            CGFloat secondDivider = NSMinX([agent frame]) - divider;
            CGFloat maximum = secondDivider - divider - 400.0;
            return MIN(proposedMaximumPosition, maximum);
        }

        if (dividerIndex == 1) {
            /* Agent panel minimum width: 260 points after the divider itself, the same bound applyCurrentLayout restores. */
            CGFloat maximum = width - 260.0 - divider;
            return MIN(proposedMaximumPosition, maximum);
        }
    }

    return proposedMaximumPosition;
}

- (BOOL)splitView:(NSSplitView *)splitView canCollapseSubview:(NSView *)subview
{
    if (splitView == _centerSplitView || splitView == _rootSplitView)
        return YES;

    return NO;
}

- (void)updateBottomPaneExpansionControls
{
    [_commandsPane setExpanded:_bottomPaneExpanded];
    [_runtimePane setExpanded:_bottomPaneExpanded];
}

- (void)toggleBottomPaneExpansion
{
    if (_centerSplitView == nil || [[_centerSplitView subviews] count] < 2)
        return;

    CGFloat totalHeight = NSHeight([_centerSplitView bounds]);
    CGFloat divider = [_centerSplitView dividerThickness];
    NSView *topView = [[_centerSplitView subviews] objectAtIndex:0];
    CGFloat currentBottom = totalHeight - NSHeight([topView frame]) - divider;

    if (!_bottomPaneExpanded) {
        _bottomPaneRestoreHeight = MAX((CGFloat)110.0, currentBottom);
        CGFloat targetBottom = MIN(totalHeight - 180.0 - divider,
            MAX((CGFloat)260.0, totalHeight * 0.55));
        if (targetBottom > 0.0)
            [_centerSplitView setPosition:(totalHeight - targetBottom - divider)
                         ofDividerAtIndex:0];
        _bottomPaneExpanded = YES;
    } else {
        CGFloat restore = MIN(totalHeight - 180.0 - divider,
            MAX((CGFloat)125.0, _bottomPaneRestoreHeight));
        [_centerSplitView setPosition:(totalHeight - restore - divider)
                     ofDividerAtIndex:0];
        _bottomPaneExpanded = NO;
    }

    [self updateBottomPaneExpansionControls];
}

- (void)commandsPaneDidRequestToggleExpansion:(id)pane
{
    [self toggleBottomPaneExpansion];
}

- (void)runtimePaneDidRequestToggleExpansion:(id)pane
{
    [self toggleBottomPaneExpansion];
}

- (void)runtimePaneDidRequestLaunch:(id)pane
{
    [self launchWorkspaceProduct:pane];
}

- (void)runtimePaneDidRequestStop:(id)pane
{
    [self terminateWorkspaceProduct:pane];
}

- (IBAction)focusProjectSearch:(id)sender
{
    [self showSearchPane:sender];
    [_projectSearchPane focusSearchField];
}

- (void)w36ShowProblemsWithBuildDiagnostics:(NSArray *)diagnostics
{
    NSMutableArray *all=[NSMutableArray array];
    for (NSDictionary *problem in diagnostics) if (![[problem objectForKey:@"source"] isEqual:@"review"]) [all addObject:problem];
    [all addObjectsFromArray:(_w36ReviewFindings ?: [NSArray array])];   /* 13 Dec: the findings the task reported (report_problems) */
    /* Component audit C13-02: an empty list from a truncated build log is not "No problems". */
    if (_buildDiagnosticsTruncated) {
        NSString *partial=@"Build diagnostics are incomplete: only the first 1 MB of the build log was read.";
        [_problemsPane setNote:(_w42ReportNote!=nil ? [NSString stringWithFormat:@"%@ %@",_w42ReportNote,partial] : partial) listIncomplete:YES];
    } else [_problemsPane setNote:_w42ReportNote];
    [_problemsPane setProblems:all workspaceRoot:(_workspace != nil ? [_workspace rootPath] : nil)];
    [self updateProblemMarkersForOpenDocument];
}

/* 13 Dec (owner, agreed with Astra): Problems shows what a Development task reported with report_problems, from its
 * committed records (the snapshot), never what Pantheon guesses from the answer's prose.  Withdrawn findings leave. */
- (void)w42ShowReportedFindings:(NSDictionary *)presentation
{
    BOOL coding=[[presentation objectForKey:@"task_class"] isEqual:@"CODING"];
    NSArray *reported=(coding ? [presentation objectForKey:@"review_findings"] : nil);
    NSString *state=(coding ? [presentation objectForKey:@"review_reporting_state"] : nil), *root=[_workspace rootPath];
    NSString *refusal=(coding && [[presentation objectForKey:@"review_refusal"] isKindOfClass:[NSString class]] ? [presentation objectForKey:@"review_refusal"] : @"");
    BOOL started=([[presentation objectForKey:@"turn_count"] unsignedIntValue]>0U);
    NSDictionary *source=[NSDictionary dictionaryWithObjectsAndKeys:(reported ?: [NSArray array]),@"findings",(state ?: @""),@"state",(root ?: @""),@"root",refusal,@"refusal",[NSNumber numberWithBool:started],@"started",nil];
    if ([source isEqual:_w42ReportedSource]) return;
    [_w42ReportedSource release]; _w42ReportedSource=[source retain];
    NSMutableArray *rows=[NSMutableArray array]; NSUInteger open=0U;
    for (NSDictionary *finding in ([reported isKindOfClass:[NSArray class]] ? reported : [NSArray array])) {
        NSString *status=[finding objectForKey:@"status"], *path=[finding objectForKey:@"path"], *kind=[finding objectForKey:@"kind"];
        if ([status isEqual:@"withdrawn"] || ![path isKindOfClass:[NSString class]] || root==nil) continue;
        NSMutableArray *related=[NSMutableArray array];
        for (NSDictionary *place in [finding objectForKey:@"related"]) {
            id first=[place objectForKey:@"first_line"], last=[place objectForKey:@"last_line"];
            [related addObject:([first isEqual:last] ? [NSString stringWithFormat:@"%@:%@",[place objectForKey:@"path"],first] : [NSString stringWithFormat:@"%@:%@%C%@",[place objectForKey:@"path"],first,(unichar)0x2013,last])];
        }
        kind=([kind isKindOfClass:[NSString class]] && [kind length]>0U ? [[[kind substringToIndex:1U] uppercaseString] stringByAppendingString:[[kind substringFromIndex:1U] stringByReplacingOccurrencesOfString:@"_" withString:@" "]] : @"Finding");
        NSMutableDictionary *row=[NSMutableDictionary dictionaryWithObjectsAndKeys:([status isEqual:@"fixed"] ? @"fixed" : @"finding"),@"severity",@"review",@"source",
            [root stringByAppendingPathComponent:path],@"file",[finding objectForKey:@"first_line"],@"line",[NSNumber numberWithInt:1],@"column",
            ([finding objectForKey:@"description"] ?: @""),@"message",kind,@"kind",([finding objectForKey:@"id"] ?: @""),@"id",([finding objectForKey:@"suggestion"] ?: @""),@"suggestion",related,@"related",nil];
        if (![[finding objectForKey:@"last_line"] isEqual:[finding objectForKey:@"first_line"]]) [row setObject:[finding objectForKey:@"last_line"] forKey:@"end_line"];
        if ([[finding objectForKey:@"reason"] isKindOfClass:[NSString class]]) [row setObject:[finding objectForKey:@"reason"] forKey:@"reason"];
        if (![status isEqual:@"fixed"]) open++;
        [rows addObject:row];
    }
    [_w36ReviewFindings release]; _w36ReviewFindings=[rows copy];
    [_w42ReportNote release];
    _w42ReportNote=[([state isEqual:@"UNAVAILABLE"] ? @"Some reported findings could not be read from this task's records."
                   : ([state isEqual:@"REPORTED"] && open==0U ? @"No open reported findings."
                   : ([state isEqual:@"NONE"] && started ? @"This task reported no findings; any in its answer are not listed here." : nil))) copy];
    if ([refusal length]>0U) {   /* 13 Dec: a refused report recorded nothing; say so, with the reason given to Pantheon */
        NSString *note=[NSString stringWithFormat:@"Pantheon's last problem report was refused, so it is not listed: %@",refusal];
        NSString *combined=(_w42ReportNote!=nil ? [NSString stringWithFormat:@"%@ %@",_w42ReportNote,note] : note);
        [_w42ReportNote release]; _w42ReportNote=[combined copy];
    }
    [self w36ShowProblemsWithBuildDiagnostics:[_problemsPane problems]];
}

/* 12 Dec (owner): Fix in Problems. Fixing is Development work, so the Investigation view greys it out. */
- (NSString *)problemsPaneFixUnavailableReason:(PCProblemsPane *)pane
{
    if (_workspace==nil || _conductorPresenter==nil) return @"Open a workspace first.";
    if (![_layoutMode isEqual:@"development"]) return @"Switch to the Development view to fix problems.";
    if (_agentMessageInFlight) return @"Pantheon is still taking the last message.";
    return nil;
}

- (void)problemsPane:(PCProblemsPane *)pane fixProblems:(NSArray *)problems
{
    NSString *reason=[self problemsPaneFixUnavailableReason:pane];
    if (reason!=nil) { [self w33ShowSendFailure:reason]; return; }
    NSString *typed=[[_agentPromptField string] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if ([typed length]>0U) { [self w33ShowSendFailure:@"The message box has text in it. Send or clear it, then press Fix."]; return; }
    NSString *root=[[_workspace rootPath] stringByAppendingString:@"/"];
    NSMutableString *text=nil; NSMutableArray *targets=nil; int pass;
    /* (Sol review 8) the list of problems must itself fit the conductor's 8000-byte message: related places are dropped
     * first; a selection that still does not fit is declined whole, so no problem is silently left out. */
    NSUInteger reserve=[@"Change only what is needed for this. Do not build." lengthOfBytesUsingEncoding:NSUTF8StringEncoding]+[[self developmentEditorContext] lengthOfBytesUsingEncoding:NSUTF8StringEncoding]+4U;
    for (pass=0; pass<2; pass++) {
    text=[NSMutableString stringWithString:([problems count]==1U ? @"Fix this problem:\n" : [NSString stringWithFormat:@"Fix these %lu problems:\n",(unsigned long)[problems count]])];
    targets=[NSMutableArray array];
    for (NSDictionary *problem in problems) {
        NSString *file=[problem objectForKey:@"file"]; NSString *shown=([file hasPrefix:root] ? [file substringFromIndex:[root length]] : file);
        {   /* 13 Dec (owner): the range and the places the review related to the problem */
            id endLine=[problem objectForKey:@"end_line"]; NSArray *related=[problem objectForKey:@"related"];
            NSString *lines=(endLine!=nil ? [NSString stringWithFormat:@"%@%C%@",[problem objectForKey:@"line"],(unichar)0x2013,endLine] : [[problem objectForKey:@"line"] description]);
            NSString *ident=[problem objectForKey:@"id"];   /* 13 Dec: a reported finding goes with its ID, so the fix can close it */
            if ([ident isKindOfClass:[NSString class]] && [ident length]>0U) { [targets addObject:ident]; lines=[NSString stringWithFormat:@"%@ [%@]",lines,ident]; }
            [text appendFormat:@"• %@:%@ — %@%@\n",shown,lines,[problem objectForKey:@"message"],(pass==0 && [related isKindOfClass:[NSArray class]] && [related count]>0U ? [NSString stringWithFormat:@" (also: %@)",[related componentsJoinedByString:@", "]] : @"")];
        }
    }
    if ([text lengthOfBytesUsingEncoding:NSUTF8StringEncoding]+reserve<=7800U) break;
    }
    if (pass==2) { [self w33ShowSendFailure:@"Too many problems are selected to send in one request. Select fewer and press Fix again."]; return; }
    /* 13 Dec (owner): the fix the review already wrote (and the user paid for) goes with the request, so the model applies
     * it rather than working it out again.  Each suggestion is sent once, whole, while the request stays within 4500
     * bytes; the lines on disk below still get their room. */
    {
        NSMutableString *fixes=[NSMutableString string]; NSMutableSet *sent=[NSMutableSet set]; NSUInteger considered=0U;
        NSString *heading=@"Pantheon's review already suggested these fixes; apply them unless the code shows they are wrong:\n";
        for (NSDictionary *problem in problems) {
            NSString *suggestion=[problem objectForKey:@"suggestion"], *file=[problem objectForKey:@"file"], *entry;
            if (![suggestion isKindOfClass:[NSString class]] || [suggestion length]==0U || [sent containsObject:suggestion]) continue;
            entry=[NSString stringWithFormat:@"For %@:%@\n%@\n",([file hasPrefix:root] ? [file substringFromIndex:[root length]] : file),[problem objectForKey:@"line"],suggestion];
            considered++;
            if ([text lengthOfBytesUsingEncoding:NSUTF8StringEncoding]+[heading lengthOfBytesUsingEncoding:NSUTF8StringEncoding]+[fixes lengthOfBytesUsingEncoding:NSUTF8StringEncoding]+[entry lengthOfBytesUsingEncoding:NSUTF8StringEncoding]>MIN(4500U,(reserve<7800U ? 7800U-reserve : 0U))) continue;   /* (Sol review 9) within the whole message too */
            [fixes appendString:entry]; [sent addObject:suggestion];
        }
        if ([fixes length]>0U) [text appendFormat:@"%@%@",heading,fixes];
        if ([sent count]<considered) [text appendFormat:@"(The suggested fix for %lu of these problems was left out for size; work it out from the code.)\n",(unsigned long)(considered-[sent count])];
        for (NSDictionary *problem in problems) {   /* 13 Dec: a place a finding names that cannot be read now (file gone, or line past its end) */
            NSString *file=[problem objectForKey:@"file"], *shown;
            NSUInteger line=MAX([[problem objectForKey:@"line"] unsignedIntegerValue],[[problem objectForKey:@"end_line"] unsignedIntegerValue]);   /* a range: its last line */
            if (![file isKindOfClass:[NSString class]]) continue;
            shown=([file hasPrefix:root] ? [file substringFromIndex:[root length]] : file);
            if (![[NSFileManager defaultManager] fileExistsAtPath:file]) [text appendFormat:@"(%@ cannot be read now; its current lines are not included.)\n",shown];
            else if (line>0U) {
                struct stat st;   /* the size first: a file over 4 MB is not read (Sol review 42) */
                NSData *data=(stat([file fileSystemRepresentation],&st)==0 && S_ISREG(st.st_mode) && st.st_size<=4*1024*1024 ? [NSData dataWithContentsOfFile:file] : nil);
                NSString *body=([data length]<=4U*1024U*1024U ? [PCWorkspace sourceStringFromData:data encoding:NULL] : nil);
                if (body!=nil && line>[[PCWorkspace linesOfText:body] count]) [text appendFormat:@"(%@:%lu is past the end of the file now; its current lines are not included.)\n",shown,(unsigned long)line];
            }
        }
    }
    /* 13 Dec (owner): a one-line fix still took about 20 s: before editing, Pantheon spent turns finding and reading
     * the lines.  The lines round each problem go with the request, as they are on disk now. */
    /* The whole request stays within the conductor's 8000-byte message limit; the lines are left out if they do not fit. */
    NSString *intro=@"The lines as they are now (number, then text), with each file's SHA-256 for apply_patch, so you can edit without reading the file first:\n";
    NSString *closing=([targets count]>0U ? @"When a listed finding is fixed, close it with report_problems (fixed, with the reason); if it is not a problem, close it as withdrawn.\nChange only what is needed for this. Do not build."
                       : @"Change only what is needed for this. Do not build.");
    NSUInteger fixed=[text lengthOfBytesUsingEncoding:NSUTF8StringEncoding]+[intro lengthOfBytesUsingEncoding:NSUTF8StringEncoding]+[closing lengthOfBytesUsingEncoding:NSUTF8StringEncoding]
        +[[self developmentEditorContext] lengthOfBytesUsingEncoding:NSUTF8StringEncoding]+4U;   /* Send adds "\n\n(context)" */
    NSMutableArray *places=[NSMutableArray arrayWithArray:problems];
    for (NSDictionary *problem in problems) {   /* the related places' lines follow the problems' own, while they fit */
        NSArray *related=[problem objectForKey:@"related"]; NSString *place; NSEnumerator *e=([related isKindOfClass:[NSArray class]] ? [related objectEnumerator] : nil);
        while ((place=[e nextObject])!=nil) {
            NSRange colon=[place rangeOfString:@":" options:NSBackwardsSearch];
            if (colon.location!=NSNotFound && colon.location>0U) [places addObject:[NSDictionary dictionaryWithObjectsAndKeys:[place substringToIndex:colon.location],@"file",[NSNumber numberWithInteger:[[place substringFromIndex:colon.location+1U] integerValue]],@"line",nil]];
        }
    }
    NSString *lines=(fixed<7000U ? [self w39LinesAroundProblems:places root:[_workspace rootPath] maxBytes:MIN(6000U,7600U-fixed)] : nil);
    if ([lines length]>0U) [text appendFormat:@"%@%@",intro,lines];
    /* 12 Dec (owner): one line took 23 steps because the build failed in other files and Pantheon fixed those too. */
    [text appendString:closing];
    if ([targets count]>0U) {
        /* a running task can close only findings it reported or that its own Fix named */
        NSDictionary *presentation=[_conductorPresenter taskPresentationSnapshot]; NSString *task=[presentation objectForKey:@"task_identifier"];   /* the receiving task, as the presenter has it now */
        if ([[_agentQueue operations] count]>0U) for (NSString *target in targets)
            if (!([task isKindOfClass:[NSString class]] && [target hasPrefix:[task stringByAppendingString:@"/"]]) && ![[presentation objectForKey:@"review_fix_targets"] containsObject:target]) {
                [self w33ShowSendFailure:@"These problems were reported by another task. Wait for this task to finish, then press Fix."]; return; }
    }
    /* (Sol review 9) the final check: the whole message as Send will make it */
    if ([text lengthOfBytesUsingEncoding:NSUTF8StringEncoding]+[[self developmentEditorContext] lengthOfBytesUsingEncoding:NSUTF8StringEncoding]+4U>8000U) {
        [self w33ShowSendFailure:@"Too many problems are selected to send in one request. Select fewer and press Fix again."]; return;
    }
    [_agentPromptField setString:text];
    [_w42FixTargets release]; _w42FixTargets=([targets count]>0U ? [targets copy] : nil);
    [self runAgentPrompt:nil];
    [_w42FixTargets release]; _w42FixTargets=nil;
}

/* Two lines either side of each problem, for at most 20 problems, within maxBytes of UTF-8.  13 Dec (Sol review): only
 * regular files inside the workspace (relative names are workspace-relative; no symlinks), at most 1 MB, with no NUL
 * bytes; lines over 240 characters are shortened.  Anything else is left out: the request still names the problem. */
- (NSString *)w39LinesAroundProblems:(NSArray *)problems root:(NSString *)root maxBytes:(NSUInteger)maxBytes
{
    NSMutableString *out=[NSMutableString string]; NSMutableDictionary *files=[NSMutableDictionary dictionary], *hashes=[NSMutableDictionary dictionary]; NSUInteger used=0U;
    NSString *raw=[root stringByStandardizingPath], *canonical=[[raw stringByResolvingSymlinksInPath] stringByStandardizingPath];
    if ([raw length]==0U || [canonical length]==0U) return out;
    NSString *rawPrefix=[raw stringByAppendingString:@"/"], *prefix=[canonical stringByAppendingString:@"/"];
    for (NSDictionary *problem in problems) {
        if (used>=20U) break;
        NSString *file=[problem objectForKey:@"file"]; id lineValue=[problem objectForKey:@"line"];
        if (![file isKindOfClass:[NSString class]] || [file length]==0U || ![lineValue respondsToSelector:@selector(integerValue)] || [lineValue integerValue]<1) continue;
        NSString *relative=([file isAbsolutePath] ? ([file hasPrefix:prefix] ? [file substringFromIndex:[prefix length]] : ([file hasPrefix:rawPrefix] ? [file substringFromIndex:[rawPrefix length]] : nil)) : file);
        if ([relative length]==0U) continue;
        NSString *candidate=[[canonical stringByAppendingPathComponent:relative] stringByStandardizingPath];
        NSString *resolved=[[candidate stringByResolvingSymlinksInPath] stringByStandardizingPath];
        struct stat st;
        if (![candidate isEqual:resolved] || ![resolved hasPrefix:prefix] || lstat([resolved fileSystemRepresentation],&st)!=0 || !S_ISREG(st.st_mode) || st.st_size>1048576) continue;
        NSArray *text=[files objectForKey:resolved];
        if (text==nil) {
            NSData *data=[NSData dataWithContentsOfFile:resolved]; NSString *contents=nil;
            if (data!=nil) [hashes setObject:[PCFileTransaction sha256ForData:data] forKey:resolved];   /* 13 Dec (owner): apply_patch's expected_sha256 */
            if (data!=nil && memchr([data bytes],0,[data length])==NULL) {
                contents=[[[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] autorelease];
                if (contents==nil) contents=[[[NSString alloc] initWithData:data encoding:NSMacOSRomanStringEncoding] autorelease];
            }
            text=(contents!=nil ? [PCWorkspace linesOfText:contents] : [NSArray array]); [files setObject:text forKey:resolved];   /* 13 Dec (Astra F14): numbered as read_file and report_problems number them */
        }
        NSUInteger line=(NSUInteger)[lineValue integerValue]; if (line>[text count]) continue;
        NSUInteger endLine=[[problem objectForKey:@"end_line"] unsignedIntegerValue];   /* 13 Dec: a range is sent whole, up to 40 lines */
        NSUInteger first=(line>2U ? line-2U : 1U), last=MIN([text count],(endLine>line ? MIN(endLine,line+40U) : line)+2U), index;
        NSString *hash=[hashes objectForKey:resolved];
        NSMutableString *window=([hash length]>0U ? [NSMutableString stringWithFormat:@"%@  (SHA-256 %@)\n",[resolved substringFromIndex:[prefix length]],hash]
                                                  : [NSMutableString stringWithFormat:@"%@\n",[resolved substringFromIndex:[prefix length]]]);
        for (index=first; index<=last; index++) {
            NSString *source=[text objectAtIndex:index-1U];
            /* Cut on a whole character (Sol recheck 13/12: a cut inside a surrogate pair made the request unencodable). */
            if ([source length]>240U) source=[[source substringToIndex:[source rangeOfComposedCharacterSequenceAtIndex:240U].location] stringByAppendingString:@"…"];
            [window appendFormat:@"    %lu  %@\n",(unsigned long)index,source];
        }
        NSUInteger windowBytes=[window lengthOfBytesUsingEncoding:NSUTF8StringEncoding];
        if (windowBytes==0U || [window UTF8String]==NULL) continue;   /* not encodable as UTF-8: leave it out */
        if ([out lengthOfBytesUsingEncoding:NSUTF8StringEncoding]+windowBytes>maxBytes) break;
        [out appendString:window]; used++;
    }
    return out;
}

- (void)lineNumberRulerView:(PCLineNumberRulerView *)ruler didClickMarkerAtLine:(NSUInteger)lineNumber
{
    [self selectBottomPaneWithIdentifier:@"problems"];
    [_problemsPane selectProblemForFile:[_editorDocument path] line:lineNumber];
}

- (void)updateProblemsFromBuildResult:(NSDictionary *)result
{
    PCEditorInvalidateDiagnosticEvidence(self);
    NSArray *diagnostics =
        [result objectForKey:@"diagnostics"];

    if (![diagnostics isKindOfClass:[NSArray class]])
        diagnostics = [NSArray array];

    { id truncated=([result isKindOfClass:[NSDictionary class]] ? [result objectForKey:@"diagnostics_truncated"] : nil);
      _buildDiagnosticsTruncated=([truncated isKindOfClass:[NSNumber class]] && [truncated boolValue]); }
    [self w36ShowProblemsWithBuildDiagnostics:diagnostics];
    if (_bottomTabView != nil && [_bottomTabView numberOfTabViewItems] > 0) {
        id complete=[result objectForKey:@"diagnostic_capture_complete"];
        NSString *source=[result objectForKey:@"diagnostic_capture_source"];
        NSString *label=(![result isKindOfClass:[NSDictionary class]] ? @"Problems" :
            (![complete isKindOfClass:[NSNumber class]] || [source isEqual:@"none"] ? @"Problems (unavailable)" :
             ([complete boolValue] && !_buildDiagnosticsTruncated ? @"Problems" : @"Problems (partial)")));
        [[_bottomTabView tabViewItemAtIndex:0] setLabel:label];
    }

    [self updateProblemMarkersForOpenDocument];

    if ([diagnostics count] > 0 &&
        _bottomTabView != nil &&
        [_bottomTabView numberOfTabViewItems] > 0) {
        [_bottomTabView selectTabViewItem:
            [_bottomTabView tabViewItemAtIndex:0]];
    }
}

- (void)buildManagerDidPublishResult:(NSNotification *)notification
{
    /*
     * The window's own toolbar build arrives through the delegate below.
     * Ignore its notification to avoid presenting the same result twice.
     * Agent builds use a separate PCBuildManager and therefore arrive here.
     */
    if ([notification object] == _buildManager)
        return;

    NSDictionary *result =
        [notification userInfo];

    if (![result isKindOfClass:[NSDictionary class]] ||
        _workspace == nil) {
        return;
    }

    NSString *publishedRoot =
        [result objectForKey:@"workspace_root"];

    if ([publishedRoot length] == 0)
        return;

    NSString *canonicalPublished =
        [[[publishedRoot stringByStandardizingPath]
            stringByResolvingSymlinksInPath]
            stringByStandardizingPath];

    NSString *canonicalOpen =
        [[[_workspace rootPath]
            stringByResolvingSymlinksInPath]
            stringByStandardizingPath];

    if (![canonicalPublished isEqualToString:canonicalOpen] && ![canonicalPublished hasPrefix:[canonicalOpen stringByAppendingString:@"/"]]) return;

    NSDictionary *retainedResult = [[NSDictionary alloc] initWithObjectsAndKeys:result,@"result",_workspace,@"workspace",nil];

    /*
     * Wait until the main-thread UI update consumes retainedResult before
     * releasing it. Agent builds run off the main thread.
     */
    [self performSelectorOnMainThread:
        @selector(processObservedBuildResult:)
                         withObject:retainedResult
                      waitUntilDone:YES];

    [retainedResult release];
}

- (void)rememberQualifiedBuildResult:(NSDictionary *)result
{
    NSString *identifier=[result objectForKey:@"build_identifier"];
    if (![[result objectForKey:@"action"] isEqual:@"build"] || ![identifier isKindOfClass:[NSString class]]) return;
    PCBuildHistoryStore *store=[[[PCBuildHistoryStore alloc] initWithWorkspaceRoot:[_workspace rootPath]] autorelease];
    NSDictionary *bound=[store authoritativeSuccessfulBuildRecordWithIdentifier:identifier error:NULL];
    if (bound!=nil) {
        [_lastQualifiedBuildIdentifier release]; _lastQualifiedBuildIdentifier=[identifier copy];
    }
}

- (void)processObservedBuildResult:(NSDictionary *)envelope
{
    if ([envelope objectForKey:@"workspace"]!=_workspace) return;
    NSDictionary *result=[envelope objectForKey:@"result"];
    NSString *root=[result objectForKey:@"workspace_root"];
    if (![root isKindOfClass:[NSString class]] || _workspace==nil) return;
    NSString *buildRoot=[[[root stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
    NSString *openRoot=[[[_workspace rootPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
    if (![buildRoot isEqual:openRoot] && ![buildRoot hasPrefix:[openRoot stringByAppendingString:@"/"]]) return;
    [self rememberQualifiedBuildResult:result];
    NSMutableDictionary *liveRun=[_liveRunRows objectForKey:_activeLiveRunKey];
    if (liveRun!=nil && [[result objectForKey:@"test_origin_lineage_id"] isEqual:[liveRun objectForKey:@"task"]] && [[result objectForKey:@"build_identifier"] isKindOfClass:[NSString class]]) [liveRun setObject:result forKey:@"finishedBuild"];
    [_latestObservedBuildResult release];
    _latestObservedBuildResult = [[NSDictionary alloc] initWithDictionary:result];

    [self updateProblemsFromBuildResult:result];
    [_buildHistoryPane showBuildResult:_latestObservedBuildResult];
    [self refreshRuntimePane];
}

- (void)buildManager:(PCBuildManager *)manager didFinishWithResult:(NSDictionary *)result completionContext:(id)context
{
    NSDictionary *witness=([context isKindOfClass:[NSDictionary class]] ? context : nil);
    id workspace=(witness!=nil ? [witness objectForKey:@"workspace"] : context), signal=[result objectForKey:@"signal"];
    if (manager!=_buildManager || workspace!=_workspace) return;
    [_agentCancelButton setEnabled:([[_agentQueue operations] count] > 0U || [_conductorPresenter hasPendingClose] || [_buildManager hasUnsettledBuildOperation])];
    [self buildManager:manager didFinishWithResult:result];
    if (witness!=nil && [witness objectForKey:@"document"]==_editorDocument &&
        [[witness objectForKey:@"path"] isEqual:[_editorDocument path]] && ![_editorDocument isModified] && ![_editorDocument hasChangedOnDisk] &&
        [[_editorTextView string] isEqual:[_editorDocument text]] && [[result objectForKey:@"action"] isEqual:@"build"] &&
        [[result objectForKey:@"build_identifier"] isKindOfClass:[NSString class]] && [[result objectForKey:@"build_identifier"] length]>0U &&
        PCEditorBooleanIs([result objectForKey:@"launched"],YES) && PCEditorBooleanIs([result objectForKey:@"exec_failed"],NO) &&
        PCEditorBooleanIs([result objectForKey:@"wait_status_lost"],NO) && PCEditorBooleanIs([result objectForKey:@"cancelled"],NO) &&
        (signal==nil || ([signal isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)signal)!=CFBooleanGetTypeID() && [signal intValue]==0)) &&
        [[result objectForKey:@"status"] isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)[result objectForKey:@"status"])!=CFBooleanGetTypeID() && [[result objectForKey:@"status"] intValue]>=0) {
        NSMutableDictionary *entry=PCEditorCoordinateEntry(self,[_workspace rootPath],[_editorDocument path],NO);
        NSString *digest=PCEditorSavedFileWitness(_workspace,[_editorDocument path]);
        if ([[entry objectForKey:@"revision"] isEqual:[witness objectForKey:@"revision"]] && digest!=nil && [digest isEqual:[witness objectForKey:@"digest"]]) {
            [entry setObject:[witness objectForKey:@"revision"] forKey:@"diagnostics"];
            [self updateProblemMarkersForOpenDocument];
            [_editorStatusLabel setStringValue:@"Diagnostic positions match the saved source before and after this Build; compiler inputs are not established."];
        }
    }
}

- (void)buildManager:(PCBuildManager *)manager
 didFinishWithResult:(NSDictionary *)result
{
    id cancelled=[result objectForKey:@"cancelled"];
    NSString *displayTruth=([cancelled isKindOfClass:[NSNumber class]] && [cancelled boolValue] ? @"STOPPED" : ([result objectForKey:@"build_truth_state"] ?: @"UNKNOWN"));
    [self rememberQualifiedBuildResult:result];
    [_latestObservedBuildResult release];
    _latestObservedBuildResult =
        [[NSDictionary alloc] initWithDictionary:result];

    NSNumber *status = [result objectForKey:@"status"];
    NSNumber *errors = [result objectForKey:@"error_count"];
    NSNumber *warnings = [result objectForKey:@"warning_count"];
    NSArray *diagnostics = [result objectForKey:@"diagnostics"];
    NSString *logPath = [result objectForKey:@"log_path"];

    [self updateProblemsFromBuildResult:result];

    [self appendOutput:[NSString stringWithFormat:
        @"\nBuild %@ — exit status %@ • %@ error(s) • %@ warning(s) • history %@\n",
        displayTruth,
        (status != nil ? (id)status : (id)@"unknown"),
        (errors != nil ? (id)errors : (id)@"unknown"),
        (warnings != nil ? (id)warnings : (id)@"unknown"),
        ([[result objectForKey:@"build_history_persisted"] boolValue] ? @"confirmed durable" : @"not confirmed durable")]];
    if ([[result objectForKey:@"launch_error"] isKindOfClass:[NSString class]] && [[result objectForKey:@"launch_error"] length] > 0U)
        [self appendOutput:[NSString stringWithFormat:@"%@\n", [result objectForKey:@"launch_error"]]];

    if ([diagnostics count] > 0) {
        [self appendOutput:@"Structured diagnostics:\n"];
        NSEnumerator *enumerator = [diagnostics objectEnumerator];
        NSDictionary *diagnostic = nil;

        while ((diagnostic = [enumerator nextObject]) != nil) {
            NSString *file = [diagnostic objectForKey:@"file"];
            NSNumber *line = [diagnostic objectForKey:@"line"];
            NSNumber *column = [diagnostic objectForKey:@"column"];
            NSString *severity = [diagnostic objectForKey:@"severity"];
            NSString *message = [diagnostic objectForKey:@"message"];

            NSMutableString *location = [NSMutableString string];
            if ([file length] > 0)
                [location appendString:file];
            if (line != nil)
                [location appendFormat:@":%@", line];
            if (column != nil)
                [location appendFormat:@":%@", column];
            if ([location length] > 0)
                [location appendString:@": "];

            [self appendOutput:[NSString stringWithFormat:@"%@%@: %@\n",
                location,
                (severity != nil ? severity : @"diagnostic"),
                (message != nil ? message : @"")]];
        }
    }

    if ([logPath length] > 0) {
        [self appendOutput:[NSString stringWithFormat:
            @"Build log path recorded locally at:\n%@\n", logPath]];
    }
    NSMutableDictionary *displayResult=[NSMutableDictionary dictionaryWithDictionary:_latestObservedBuildResult];
    NSMutableString *transcript=[NSMutableString stringWithFormat:@"Build %@; exit status %@\n",displayTruth,([result objectForKey:@"status"] ?: @"unknown")];
    if ([[result objectForKey:@"launch_error"] isKindOfClass:[NSString class]] && [[result objectForKey:@"launch_error"] length] > 0U)
        [transcript appendFormat:@"%@\n", [result objectForKey:@"launch_error"]];
    for (NSDictionary *diagnostic in diagnostics) [transcript appendFormat:@"%@: %@\n",([diagnostic objectForKey:@"severity"] ?: @"diagnostic"),([diagnostic objectForKey:@"message"] ?: @"")];
    [displayResult setObject:transcript forKey:@"_ui_admitted_transcript"];
    [_buildHistoryPane showBuildResult:displayResult];
    [self refreshRuntimePane];
}

- (void)runtimeManagerDidUpdate:(NSNotification *)notification
{
    if (_workspace == nil)
        return;

    NSDictionary *info = [notification userInfo];
    NSString *publishedRoot = [info objectForKey:@"workspace_root"];

    if ([publishedRoot length] == 0)
        return;

    NSString *canonicalPublished =
        [[[publishedRoot stringByStandardizingPath]
            stringByResolvingSymlinksInPath]
            stringByStandardizingPath];

    NSString *canonicalOpen =
        [[[_workspace rootPath] stringByResolvingSymlinksInPath]
            stringByStandardizingPath];

    if (![canonicalPublished isEqualToString:canonicalOpen])
        return;

    [self refreshRuntimePane];
}

- (void)refreshRuntimePane
{
    if (_runtimePane == nil)
        return;

    BOOL running =
        (_runtimeManager != nil && [_runtimeManager isRunning]);

    /* Custody can remain unsettled after the product leader exits.  Keep the
     * Stop path available even when current-history presentation is withheld. */
    BOOL unsettled=(_runtimeManager != nil && [_runtimeManager hasUnsettledRuntimeOperation]);
    [_runtimePane setRunning:(running || unsettled)];
    NSError *buildError = nil;
    PCBuildHistoryStore *buildStore = (_workspace != nil ? [[[PCBuildHistoryStore alloc] initWithWorkspaceRoot:[_workspace rootPath]] autorelease] : nil);
    NSDictionary *build = (_lastQualifiedBuildIdentifier != nil ? [buildStore authoritativeSuccessfulBuildRecordWithIdentifier:_lastQualifiedBuildIdentifier error:&buildError] : [buildStore latestAuthoritativeSuccessfulBuildRecordWithError:&buildError]);
    [_runtimePane setHasEligibleProduct:(build != nil)];

    NSDictionary *status=(_runtimeManager!=nil ? [_runtimeManager runtimeStatus] : nil);
    NSDictionary *selected=([status isKindOfClass:[NSDictionary class]] ? [status objectForKey:@"result"] : nil);
    NSDictionary *record=([[selected objectForKey:@"runtime_identifier"] isKindOfClass:[NSString class]] ? selected : nil);
    NSString *warning=[status objectForKey:@"history_warning"];
    NSMutableArray *overlays=[NSMutableArray arrayWithArray:(_runtimeManager != nil ? [_runtimeManager unconfirmedRuntimeRecords] : [NSArray array])];
    if (record!=nil) {
        NSString *identifier=[record objectForKey:@"runtime_identifier"];
        for (NSInteger i=(NSInteger)[overlays count]-1;i>=0;i--) if ([[[overlays objectAtIndex:(NSUInteger)i] objectForKey:@"runtime_identifier"] isEqual:identifier]) [overlays removeObjectAtIndex:(NSUInteger)i];
        [overlays insertObject:record atIndex:0U];
    }
    [_runtimePane setLiveRuntimeRecords:overlays];
    if (record!=nil) {
        NSString *state=[record objectForKey:@"state"];
        NSNumber *pid=[record objectForKey:@"pid"];
        id persisted=[record objectForKey:@"runtime_history_persisted"];
        BOOL known=([persisted isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)persisted)==CFBooleanGetTypeID());
        [_runtimePane setStatusText:[NSString stringWithFormat:@"%@%@%@%@",(state?:@"Runtime state unavailable"),
            ([pid isKindOfClass:[NSNumber class]] ? [NSString stringWithFormat:@" • PID %@",pid] : @""),
            (!known ? @" • prior writer status unavailable" : (![persisted boolValue] ? @" • history not confirmed durable" : @"")),
            ([warning isKindOfClass:[NSString class]] ? @" • retained history unavailable or incomplete" : @"")]];
    } else {
        NSString *state=[selected objectForKey:@"state"];
        [_runtimePane setStatusText:(unsettled ? @"Runtime process settlement remains unresolved; Stop remains available." :
            (_runtimeManager==nil || [state isEqual:@"NO_RUNTIME"] ? @"No runtime has been launched." :
             (![[status objectForKey:@"ok"] boolValue] ? @"Retained runtime history is unavailable." : @"Current runtime identity unavailable; retained history remains available.")))];
    }

    if (!running && !unsettled && build == nil && _workspace != nil)
        [_runtimePane setStatusText:(buildError != nil ? @"No built product yet, or the eligible build cannot be verified." : @"No built product yet")];
    [_runtimePane reloadHistory];
}

- (NSString *)resolvedBuildPathForDiagnostic:(NSDictionary *)diagnostic
{
    NSString *file=[diagnostic objectForKey:@"file"], *project=[_latestObservedBuildResult objectForKey:@"project_path"];
    NSString *resultRoot=[_latestObservedBuildResult objectForKey:@"workspace_root"], *root, *candidate, *resolved;
    struct stat st;
    if (_workspace == nil || ![file isKindOfClass:[NSString class]] || [file length]==0U ||
        ![project isKindOfClass:[NSString class]] || ![project isAbsolutePath] || ![resultRoot isKindOfClass:[NSString class]]) return nil;
    root=[[[_workspace rootPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
    if (![[[resultRoot stringByResolvingSymlinksInPath] stringByStandardizingPath] isEqual:root] ||
        ![[project stringByStandardizingPath] hasPrefix:([root hasSuffix:@"/"] ? root : [root stringByAppendingString:@"/"])]) return nil;
    candidate=[([file isAbsolutePath] ? file : [root stringByAppendingPathComponent:file]) stringByStandardizingPath];
    resolved=[[candidate stringByResolvingSymlinksInPath] stringByStandardizingPath];
    if (![candidate isEqual:resolved] || ![_workspace containsCanonicalPath:resolved] ||
        lstat([resolved fileSystemRepresentation],&st)!=0 || !S_ISREG(st.st_mode)) return nil;
    return resolved;
}

- (NSString *)resolvedPathForDiagnostic:(NSDictionary *)diagnostic
{
    if (_workspace == nil || diagnostic == nil)
        return nil;

    NSString *file = [diagnostic objectForKey:@"file"];

    if ([file length] == 0)
        return nil;

    NSString *root = [_workspace rootPath];

    if ([file isAbsolutePath]) {
        NSString *canonical =
            [[[file stringByStandardizingPath]
                stringByResolvingSymlinksInPath]
                stringByStandardizingPath];

        if ([_workspace containsCanonicalPath:canonical])
            return canonical;

        return nil;
    }

    NSString *direct =
        [[[root stringByAppendingPathComponent:file]
            stringByStandardizingPath]
            stringByResolvingSymlinksInPath];

    if ([_workspace containsCanonicalPath:direct] &&
        [[NSFileManager defaultManager]
            fileExistsAtPath:direct]) {
        return direct;
    }

    /*
     * Classic GCC output can occasionally provide only a basename.
     * Resolve it only when exactly one workspace file matches.
     */
    NSString *basename = [file lastPathComponent];
    NSArray *manifest = [_workspace relativeFileManifestWithError:NULL cause:NULL];
    if(manifest==nil) return nil;

    NSString *candidate = nil;
    NSUInteger matchCount = 0;

    NSEnumerator *enumerator = [manifest objectEnumerator];
    NSString *relative = nil;

    while ((relative = [enumerator nextObject]) != nil) {
        if ([[relative lastPathComponent]
                isEqualToString:basename]) {
            candidate =
                [root stringByAppendingPathComponent:relative];

            matchCount++;

            if (matchCount > 1)
                break;
        }
    }

    return (matchCount == 1 ? candidate : nil);
}

- (void)w36TintEditorLine:(NSUInteger)line colour:(NSColor *)colour
{
    NSUInteger start=[_editorLineNumberRuler characterIndexForLineNumber:line];
    NSString *text=[_editorTextView string];
    if (start==NSNotFound || start>=[text length]) return;
    NSRange lineRange=[text lineRangeForRange:NSMakeRange(start,0)];
    [[_editorTextView layoutManager] addTemporaryAttribute:NSBackgroundColorAttributeName value:colour forCharacterRange:lineRange];
}

- (void)updateProblemMarkersForOpenDocument
{
        [_editorLineNumberRuler clearPrimaryMarkers];
    [_editorLineNumberRuler clearAgentFindingMarkers];
    {
        NSLayoutManager *tint=[_editorTextView layoutManager];
        if (tint!=nil && [[_editorTextView string] length]>0U) [tint removeTemporaryAttribute:NSBackgroundColorAttributeName forCharacterRange:NSMakeRange(0,[[_editorTextView string] length])];
    }

    if (_editorDocument == nil ||
        _problemsPane == nil) {
        return;
    }

    NSString *openPath = [_editorDocument path];
    if (PCEditorDiagnosticsAreStale(self,[_workspace rootPath],openPath)) return;

    NSEnumerator *enumerator =
        [[_problemsPane problems] objectEnumerator];

    NSDictionary *problem = nil;

    while ((problem = [enumerator nextObject]) != nil) {
                BOOL review=[[problem objectForKey:@"source"] isEqual:@"review"];
        NSString *resolved =
            (review ? [problem objectForKey:@"file"] : [self resolvedBuildPathForDiagnostic:problem]);

        if (resolved == nil ||
            ![resolved isEqualToString:openPath]) {
            continue;
        }

        if (review) {
            /* 12 Dec (owner): flagged code is marked where it is — gutter icon, a tint on the line, the finding on hover. */
            NSUInteger flagged=[[problem objectForKey:@"line"] unsignedIntegerValue];
            if (flagged==0 || [[problem objectForKey:@"severity"] isEqual:@"fixed"]) continue;
            [_editorLineNumberRuler setAgentFindingMarkerForLineNumber:flagged];
            [_editorLineNumberRuler setMarkerMessage:[problem objectForKey:@"message"] forLineNumber:flagged];
            [self w36TintEditorLine:flagged colour:[NSColor colorWithCalibratedRed:1.0 green:0.96 blue:0.78 alpha:1.0]];
            continue;
        }

        [_editorLineNumberRuler setMarkerMessage:[problem objectForKey:@"message"] forLineNumber:[[problem objectForKey:@"line"] unsignedIntegerValue]];

        NSNumber *lineNumber =
            [problem objectForKey:@"line"];

        if (lineNumber == nil)
            continue;

        NSUInteger line =
            [lineNumber unsignedIntegerValue];

        if (line == 0)
            continue;

        NSString *severity =
            [[problem objectForKey:@"severity"] lowercaseString];

        PCEditorMarkerType markerType =
            ([severity isEqualToString:@"error"]
                ? PCEditorMarkerError
                : ([severity isEqualToString:@"warning"]
                    ? PCEditorMarkerWarning
                    : PCEditorMarkerAgentChange));

        PCEditorMarkerType existing =
            [_editorLineNumberRuler
                markerTypeForLineNumber:line];

        /*
         * Error wins if several diagnostics share one source line.
         */
        if (existing == PCEditorMarkerError)
            continue;

                if (markerType == PCEditorMarkerError ||
            (markerType == PCEditorMarkerWarning && existing != PCEditorMarkerWarning) ||
            existing == PCEditorMarkerNone) {
            [_editorLineNumberRuler
                setMarkerType:markerType
                forLineNumber:line];
        }
        if (markerType==PCEditorMarkerError) [self w36TintEditorLine:line colour:[NSColor colorWithCalibratedRed:1.0 green:0.88 blue:0.88 alpha:1.0]];
        else if (markerType==PCEditorMarkerWarning) [self w36TintEditorLine:line colour:[NSColor colorWithCalibratedRed:1.0 green:0.96 blue:0.78 alpha:1.0]];
    }

    [self updateAgentFindingMarkersForOpenDocument];
}

- (void)updateAgentFindingMarkersForOpenDocument
{
    if (_editorDocument == nil ||
        _editorLineNumberRuler == nil ||
        [_agentSourceFindings count] == 0) {
        return;
    }

    NSString *openPath = [_editorDocument path];

    NSEnumerator *enumerator =
        [_agentSourceFindings objectEnumerator];

    NSDictionary *finding = nil;

    while ((finding = [enumerator nextObject]) != nil) {
        NSString *resolved =
            [self resolvedPathForDiagnostic:finding];

        if (resolved == nil ||
            ![resolved isEqualToString:openPath]) {
            continue;
        }

        NSUInteger line =
            [[finding objectForKey:@"line"] unsignedIntegerValue];

        if (line == 0)
            continue;

        [_editorLineNumberRuler
            setAgentFindingMarkerForLineNumber:line];
    }
}

- (void)revealProjectNode:(PCProjectNode *)node
{
    if (node == nil)
        return;

    PCProjectNode *parent = [node parent];

    if (parent != nil) {
        [self revealProjectNode:parent];

        if ([parent isExpandable])
            [_projectOutlineView expandItem:parent];
    }

    NSInteger row = [_projectOutlineView rowForItem:node];

    if (row >= 0) {
        [_projectOutlineView
            selectRowIndexes:
                [NSIndexSet indexSetWithIndex:(NSUInteger)row]
            byExtendingSelection:NO];

        [_projectOutlineView scrollRowToVisible:row];
    }
}

- (void)openWorkspacePath:(NSString *)path
                     line:(NSUInteger)line
                   column:(NSUInteger)column
{
    if (_workspace == nil ||
        [path length] == 0) {
        NSBeep();
        return;
    }

    NSString *root = [_workspace rootPath];
    NSString *fullPath = path;

    if (![fullPath isAbsolutePath])
        fullPath = [root stringByAppendingPathComponent:fullPath];

    fullPath =
        [[[fullPath stringByStandardizingPath]
            stringByResolvingSymlinksInPath]
            stringByStandardizingPath];

    if (![_workspace containsCanonicalPath:fullPath]) {
        NSBeep();
        return;
    }

    PCProjectNode *node =
        [self projectNodeForPath:fullPath
                       underNode:_projectRootNode];

    if (node != nil) {
        [self revealProjectNode:node];
        [self openProjectNodeInEditor:node];
    }
    else {
        PCProjectNode *temporary =
            [[[PCProjectNode alloc]
                initWithPath:fullPath
                      parent:nil] autorelease];

        [self openProjectNodeInEditor:temporary];
    }

    if (_editorDocument == nil ||
        ![[_editorDocument path] isEqualToString:fullPath] ||
        line == 0) {
        return;
    }

    NSUInteger characterIndex =
        [_editorLineNumberRuler
            characterIndexForLineNumber:line];

    if (characterIndex == NSNotFound)
        return;

    NSString *text = [_editorTextView string];
    NSUInteger textLength = [text length];

    NSUInteger target = characterIndex;

    if (column > 1 &&
        characterIndex < textLength) {
        NSRange lineRange =
            [text lineRangeForRange:
                NSMakeRange(characterIndex, 0)];

        NSUInteger maximum =
            (NSMaxRange(lineRange) > characterIndex
                ? NSMaxRange(lineRange) - 1
                : characterIndex);

        target =
            MIN(characterIndex + column - 1,
                maximum);
    }

    [_editorTextView
        setSelectedRange:NSMakeRange(target, 0)];

    [_editorTextView
        scrollRangeToVisible:NSMakeRange(target, 0)];

    [[self window] makeFirstResponder:_editorTextView];
    [self updateEditorStatus];
}

- (BOOL)textView:(NSTextView *)textView
    clickedOnLink:(id)link
          atIndex:(NSUInteger)charIndex
{
    if (textView != _agentTextView)
        return NO;

    NSString *linkString = nil;
    if ([link isKindOfClass:[NSString class]])
        linkString = (NSString *)link;
    else if ([link isKindOfClass:[NSURL class]])
        linkString = [(NSURL *)link absoluteString];
    else
        return NO;

    if ([linkString hasPrefix:@"pantheoncode://reveal?path="]) {
        /* The same containment check again at the click: a folder that has gone or changed into a link is refused. */
        NSString *relative=[[[linkString substringFromIndex:[@"pantheoncode://reveal?path=" length]] stringByReplacingPercentEscapesUsingEncoding:NSUTF8StringEncoding] stringByStandardizingPath];
        if (relative==nil || ![self revealWorkspaceRelativePath:relative]) NSBeep();
        return YES;
    }

    if ([linkString isEqual:@"pantheoncode://fold"]) {
        if (![self w15ToggleFoldAtIndex:charIndex]) NSBeep();
        return YES;
    }

    if ([linkString hasPrefix:@"pantheoncode://run-card/"]) {
        NSString *tail=[linkString substringFromIndex:[@"pantheoncode://run-card/" length]]; NSArray *parts=[tail componentsSeparatedByString:@"/"];
        NSTextStorage *storage=[textView textStorage]; id marker=(charIndex<[storage length] ? [storage attribute:@"PCW33Card" atIndex:charIndex effectiveRange:NULL] : nil);
        if ([parts count]!=2U || ![marker isEqual:linkString]) { NSBeep(); return YES; }
        NSMutableDictionary *run=[_liveRunRows objectForKey:[parts objectAtIndex:0]]; NSArray *cards=[run objectForKey:@"cards"];
        NSString *indexText=[parts objectAtIndex:1]; NSCharacterSet *nonDigits=[[NSCharacterSet decimalDigitCharacterSet] invertedSet];
        if ([indexText length]==0U || [indexText rangeOfCharacterFromSet:nonDigits].location!=NSNotFound) { NSBeep(); return YES; }
        NSUInteger index=(NSUInteger)[indexText integerValue]; NSDictionary *selection=PCAgentSelection(_conductorPresenter,[_agentPresentationState objectForKey:@"_l16_snapshot"]);
        if (index>=[cards count] || selection==nil || ![[run objectForKey:@"selection"] isEqual:selection]) { NSBeep(); return YES; }
        NSDictionary *card=[cards objectAtIndex:index];
        if ([card objectForKey:@"edit"]!=nil) { [self refreshChangesPane]; if ([_changesPane selectEditIdentifier:[card objectForKey:@"edit"] taskIdentifier:[card objectForKey:@"task"]]) [self showChangesPane:self]; else NSBeep(); }
        /* 13 Dec (owner): Open on a successful build opens the app itself (as Run does), not Build Results. */
        else if ([card objectForKey:@"build"]!=nil && [[card objectForKey:@"succeeded"] boolValue]) [self launchProductOfBuild:[card objectForKey:@"build"] sender:self];
        else if ([card objectForKey:@"build"]!=nil) { [_buildHistoryPane reloadHistory]; if ([_buildHistoryPane selectBuildIdentifier:[card objectForKey:@"build"]]) [self showBuildPane:self]; else NSBeep(); }
        else NSBeep();
        return YES;
    }

    if ([linkString hasPrefix:@"pantheoncode://live-run/"]) {
        NSString *key=[linkString substringFromIndex:[@"pantheoncode://live-run/" length]]; NSMutableDictionary *run=[_liveRunRows objectForKey:key];
        NSTextStorage *storage=[textView textStorage]; id marker=(charIndex<[storage length] ? [storage attribute:@"PCW33LiveRun" atIndex:charIndex effectiveRange:NULL] : nil);
        NSString *current=[[_agentPresentationState objectForKey:@"_l16_snapshot"] objectForKey:@"task_identifier"];
        NSDictionary *selection=PCAgentSelection(_conductorPresenter,[_agentPresentationState objectForKey:@"_l16_snapshot"]);
        if (run==nil || ![marker isEqual:key] || ![[run objectForKey:@"task"] isEqual:current] || selection==nil || ![[run objectForKey:@"selection"] isEqual:selection]) { NSBeep(); return YES; }
        [run setObject:[NSNumber numberWithBool:![[run objectForKey:@"expanded"] boolValue]] forKey:@"expanded"]; [self refreshLiveRunRow:key]; return YES;
    }

    if ([linkString hasPrefix:@"pantheoncode://agent-prompt?mode="]) {
        NSString *modeText = [linkString substringFromIndex:
            [@"pantheoncode://agent-prompt?mode=" length]];
        NSInteger mode = [modeText integerValue];
        if (mode < 0 || mode > 2) {
            NSBeep();
            return YES;
        }
        _agentPromptPresentationMode = mode;
        [[NSUserDefaults standardUserDefaults]
            setInteger:mode forKey:PCAgentPromptPresentationModeDefaultsKey];
        [self renderAgentPresentation];
        return YES;
    }

    if ([linkString hasPrefix:@"pantheoncode://workspace-folder?path="]) {
        NSString *encoded = [linkString substringFromIndex:[@"pantheoncode://workspace-folder?path=" length]];
        NSString *relativePath = [[encoded stringByReplacingPercentEscapesUsingEncoding:NSUTF8StringEncoding] stringByStandardizingPath];
        NSTextStorage *storage=[textView textStorage];
        NSDictionary *linkSelection=(charIndex<[storage length] ? [storage attribute:PCAgentLinkSelectionAttributeName atIndex:charIndex effectiveRange:NULL] : nil);
        NSDictionary *currentSelection=PCAgentSelection(_conductorPresenter,[_conductorPresenter taskPresentationSnapshot]);
        if (![linkSelection isKindOfClass:[NSDictionary class]] || ![linkSelection isEqual:currentSelection]) {
            NSBeep();
            PCAgentInstallSnapshot(_agentPresentationState,_agentRecentActivities,_conductorPresenter,[_conductorPresenter taskPresentationSnapshot]);
            [self appendAgentStatus:@"The previous intervention link belongs to another selection; the current presentation has been refreshed."];
            [self renderAgentPresentation]; [self publishRemoteObserverSnapshot];
            return YES;
        }
        if ([relativePath hasPrefix:@"99-Working/AcquisitionPackets/"]) {
            NSDictionary *refresh, *fresh, *action;
            if (charIndex >= [storage length] || ![[storage attribute:PCAgentPresentationBlockAttributeName atIndex:charIndex effectiveRange:NULL] boolValue]) {
                NSBeep();
                [self appendAgentText:@"\nUse the current acquisition link in the activity panel; historical links do not identify the current packet.\n"];
                return YES;
            }
            refresh=(_conductorPresenter!=nil ? [_conductorPresenter refreshUserActionProjection] : nil);
            fresh=([[refresh objectForKey:@"ok"] boolValue] ? [_conductorPresenter taskPresentationSnapshot] : nil);
            action=[[fresh objectForKey:@"_l16_canonical"] objectForKey:@"user_action"];
            if (![linkSelection isEqual:PCAgentSelection(_conductorPresenter,fresh)]) {
                NSBeep(); PCAgentInstallSnapshot(_agentPresentationState,_agentRecentActivities,_conductorPresenter,fresh);
                [self renderAgentPresentation]; [self publishRemoteObserverSnapshot];
                return YES;
            }
            if (![[action objectForKey:@"kind"] isEqual:@"EXTERNAL_EVIDENCE"] || ![relativePath isEqual:[action objectForKey:@"folder"]]) {
                NSBeep();
                [self appendAgentText:@"\nThe current acquisition folder is unavailable or has changed; refresh the outstanding action before opening it.\n"];
                return YES;
            }
        }
        NSString *absolutePath = [self safeInterventionDirectoryForRelativePath:relativePath];
        if (absolutePath == nil) {
            NSBeep();
            return YES;
        }
        NSString *finderRoot = [absolutePath stringByDeletingLastPathComponent];
        if (![[NSWorkspace sharedWorkspace]
                selectFile:absolutePath inFileViewerRootedAtPath:finderRoot]) {
            NSRunAlertPanel(@"Unable to Open Intervention Folder",
                @"Pantheon Code could not open the retained intervention folder in Finder.",
                @"OK", nil, nil);
        }
        return YES;
    }

    if (![linkString hasPrefix:@"pantheoncode://source?"])
        return NO;

    NSRange queryStart =
        [linkString rangeOfString:@"?"];

    if (queryStart.location == NSNotFound)
        return NO;

    NSString *query =
        [linkString substringFromIndex:NSMaxRange(queryStart)];

    NSArray *pairs =
        [query componentsSeparatedByString:@"&"];

    NSString *path = nil;
    NSUInteger line = 0;
    NSUInteger column = 1;

    NSEnumerator *enumerator = [pairs objectEnumerator];
    NSString *pair = nil;

    while ((pair = [enumerator nextObject]) != nil) {
        NSRange equals = [pair rangeOfString:@"="];

        if (equals.location == NSNotFound)
            continue;

        NSString *key =
            [pair substringToIndex:equals.location];

        NSString *value =
            [pair substringFromIndex:NSMaxRange(equals)];

        if ([key isEqualToString:@"path"]) {
            path =
                [value stringByReplacingPercentEscapesUsingEncoding:
                    NSUTF8StringEncoding];
        }
        else if ([key isEqualToString:@"line"]) {
            line = (NSUInteger)[value integerValue];
        }
        else if ([key isEqualToString:@"column"]) {
            column = (NSUInteger)[value integerValue];

            if (column == 0)
                column = 1;
        }
    }

    if ([path length] == 0 || line == 0) {
        NSBeep();
        return YES;
    }

    [self openWorkspacePath:path
                       line:line
                     column:column];

    return YES;
}

- (void)problemsPane:(PCProblemsPane *)pane
  didActivateProblem:(NSDictionary *)problem
{
    if ([[problem objectForKey:@"source"] isEqual:@"review"]) {
        [self openWorkspacePath:[problem objectForKey:@"file"] line:[[problem objectForKey:@"line"] unsignedIntegerValue] column:1U];
        {   /* 13 Dec (owner): a finding about lines 158–164 selects all of them, so the whole place the fix touches shows */
            NSUInteger first=[[problem objectForKey:@"line"] unsignedIntegerValue], last=[[problem objectForKey:@"end_line"] unsignedIntegerValue];
            NSString *wanted=[[[[problem objectForKey:@"file"] stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
            /* (Sol review 8) only in the finding's own file: the user may have cancelled the switch and kept another open */
            if (last>first && _editorDocument!=nil && [[_editorDocument path] isEqualToString:wanted]) {
                NSUInteger start=[_editorLineNumberRuler characterIndexForLineNumber:first], end=[_editorLineNumberRuler characterIndexForLineNumber:last];
                NSString *text=[_editorTextView string];
                if (start!=NSNotFound && end!=NSNotFound && end>=start && end<=[text length]) {
                    NSRange whole=NSMakeRange(start,NSMaxRange([text lineRangeForRange:NSMakeRange(end,0U)])-start);
                    [_editorTextView setSelectedRange:whole]; [_editorTextView scrollRangeToVisible:whole]; [self updateEditorStatus];
                }
            }
        }
        [self applyCurrentLayout];   /* in Investigation the editor appears once a file is open */
        return;
    }
    NSString *path =
        [self resolvedBuildPathForDiagnostic:problem];

    if ([path length] == 0) {
        NSBeep();
        return;
    }

    NSUInteger line =
        [[problem objectForKey:@"line"]
            unsignedIntegerValue];

    NSUInteger column =
        [[problem objectForKey:@"column"]
            unsignedIntegerValue];

    [self openWorkspacePath:path
                       line:line
                     column:column];
}

- (void)projectSearchPane:(PCProjectSearchPane *)pane
        didRequestSearch:(NSString *)query
{
    NSString *trimmed =
        [query stringByTrimmingCharactersInSet:
            [NSCharacterSet whitespaceAndNewlineCharacterSet]];

    [_searchQueue cancelAllOperations];
    [_activeProjectSearchOperation cancel];
    [_activeProjectSearchOperation release]; _activeProjectSearchOperation=nil;

    if ([trimmed length] == 0) {
        [_projectSearchPane clearResults];
        return;
    }

    if (_workspace == nil) {
        NSBeep();

        [_projectSearchPane setResults:[NSArray array]
                                query:trimmed
                            truncated:NO
                                error:@"Open a workspace before searching."];
        return;
    }

    [_projectSearchPane setSearching:YES];

    NSString *overlayRelativePath = nil;
    NSString *overlayText = nil;

    if (_editorDocument != nil &&
        [_editorDocument isModified]) {
        NSString *openPath = [_editorDocument path];
        NSString *root = [_workspace rootPath];
        NSString *prefix =
            [root stringByAppendingString:@"/"];

        if ([openPath hasPrefix:prefix]) {
            overlayRelativePath =
                [openPath substringFromIndex:[prefix length]];

            overlayText = [_editorTextView string];
        }
    }

    PCProjectSearchOperation *operation =
        [[[PCProjectSearchOperation alloc]
            initWithRootPath:[_workspace rootPath]
                       query:trimmed
              maximumResults:250
         overlayRelativePath:overlayRelativePath
                 overlayText:overlayText
             overlayEncoding:(_editorDocument != nil ? [_editorDocument encoding] : NSUTF8StringEncoding)
                   matchCase:[_projectSearchPane matchCase]
                   wholeWord:[_projectSearchPane wholeWord]
            completionTarget:self
                    selector:
                @selector(projectSearchOperationDidFinish:)]
            autorelease];

    _activeProjectSearchOperation=[operation retain];
    [_searchQueue addOperation:operation];
}

- (void)projectSearchOperationDidFinish:(NSDictionary *)envelope
{
    PCProjectSearchOperation *operation=[envelope objectForKey:@"operation"];
    NSString *root=[envelope objectForKey:@"workspace_root"];
    NSDictionary *result=[envelope objectForKey:@"result"];
    if (operation!=_activeProjectSearchOperation) return;
    if ([operation isCancelled] || _workspace==nil || ![root isKindOfClass:[NSString class]] ||
        ![[[[root stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath]
          isEqual:[[[_workspace rootPath] stringByResolvingSymlinksInPath] stringByStandardizingPath]]) {
        [_activeProjectSearchOperation release]; _activeProjectSearchOperation=nil;
        return;
    }
    NSString *query =
        [result objectForKey:@"query"];

    /*
     * If the user has already changed the query, ignore stale results
     * from the previous asynchronous search.
     */
    if (![[[_projectSearchPane currentQuery]
            stringByTrimmingCharactersInSet:
                [NSCharacterSet whitespaceAndNewlineCharacterSet]]
            isEqualToString:query] ||
        [_projectSearchPane matchCase] !=
            [[result objectForKey:@"matchCase"] boolValue] ||
        [_projectSearchPane wholeWord] !=
            [[result objectForKey:@"wholeWord"] boolValue]) {
        [_activeProjectSearchOperation release]; _activeProjectSearchOperation=nil;
        return;
    }

    [_projectSearchPane setSkippedFileCount:[[result objectForKey:@"skippedFileCount"] unsignedIntegerValue]];
    [_projectSearchPane
        setResults:[result objectForKey:@"matches"]
             query:query
         truncated:
            [[result objectForKey:@"truncated"] boolValue]
             error:[result objectForKey:@"error"]];
    /* Keep the completed operation as the identity of the published rows.
     * Its completion target was released by deliverResult: before this call. */
}

- (void)projectSearchPane:(PCProjectSearchPane *)pane
       didActivateResult:(NSDictionary *)result
{
    PCProjectSearchOperation *operation=[[_activeProjectSearchOperation retain] autorelease];
    PCWorkspace *workspace=[[_workspace retain] autorelease];
    NSString *path=[result objectForKey:@"path"], *fullPath, *query;
    id lineValue=[result objectForKey:@"line"], columnValue=[result objectForKey:@"column"];
    NSUInteger line, column, location=0U, index=0U, lineStart=0U, lineEnd=0U, contentsEnd=0U;
    BOOL matchCase, wholeWord, found=NO;
    NSString *text, *lineText;
    NSRange match;
    NSStringCompareOptions options;
    if (pane!=_projectSearchPane || operation==nil || [operation isCancelled] || workspace==nil ||
        ![path isKindOfClass:[NSString class]] || [path length]==0U ||
        ![lineValue isKindOfClass:[NSNumber class]] || ![columnValue isKindOfClass:[NSNumber class]]) return;
    line=[lineValue unsignedIntegerValue]; column=[columnValue unsignedIntegerValue];
    if (line==0U || column==0U) return;
    query=[[[pane currentQuery] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] copy];
    matchCase=[pane matchCase]; wholeWord=[pane wholeWord];
    if ([query length]==0U) { [query release]; return; }
    fullPath=([path isAbsolutePath] ? path : [[workspace rootPath] stringByAppendingPathComponent:path]);
    fullPath=[[[fullPath stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
    if (![workspace containsCanonicalPath:fullPath] ||
        (_editorDocument!=nil && [[_editorDocument path] isEqual:fullPath] && ![_editorDocument isModified] && [_editorDocument hasChangedOnDisk])) goto changed;
    [self openWorkspacePath:path line:0U column:0U];
    if (_workspace!=workspace || _activeProjectSearchOperation!=operation || [operation isCancelled] ||
        ![[[pane currentQuery] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] isEqual:query] ||
        [pane matchCase]!=matchCase || [pane wholeWord]!=wholeWord || _editorDocument==nil ||
        ![[_editorDocument path] isEqual:fullPath] || (![_editorDocument isModified] && [_editorDocument hasChangedOnDisk])) goto changed;
    text=[_editorTextView string];
    while (location<[text length] && index<line) {
        [text getLineStart:&lineStart end:&lineEnd contentsEnd:&contentsEnd forRange:NSMakeRange(location,0U)];
        location=lineEnd; index++;
    }
    if (index!=line || column-1U>=contentsEnd-lineStart) goto changed;
    lineText=[text substringWithRange:NSMakeRange(lineStart,contentsEnd-lineStart)];
    options=(matchCase ? 0 : NSCaseInsensitiveSearch);
    match=[lineText rangeOfString:query options:(options | NSAnchoredSearch)
                            range:NSMakeRange(column-1U,[lineText length]-(column-1U))];
    if (match.location!=NSNotFound) {
        BOOL left=YES, right=YES;
        NSUInteger after=NSMaxRange(match);
        if (wholeWord) {
            if (match.location>0U) { unichar c=[lineText characterAtIndex:match.location-1U]; left=!(c=='_' || c=='$' || [[NSCharacterSet alphanumericCharacterSet] characterIsMember:c]); }
            if (after<[lineText length]) { unichar c=[lineText characterAtIndex:after]; right=!(c=='_' || c=='$' || [[NSCharacterSet alphanumericCharacterSet] characterIsMember:c]); }
        }
        found=left && right;
    }
    if (!found) goto changed;
    [_editorTextView setSelectedRange:NSMakeRange(lineStart+match.location,0U)];
    [_editorTextView scrollRangeToVisible:NSMakeRange(lineStart+match.location,0U)];
    [[self window] makeFirstResponder:_editorTextView];
    [self updateEditorStatus];
    [query release]; return;
changed:
    [query release];
    if (_workspace==workspace && _activeProjectSearchOperation==operation)
        [pane setResults:[NSArray array] query:nil truncated:NO error:@"Result changed; search again."];
}

- (void)updateProjectNavigatorDocumentSize
{
    if (_projectOutlineView == nil)
        return;

    NSScrollView *scrollView =
        [_projectOutlineView enclosingScrollView];

    if (scrollView == nil)
        return;

    NSClipView *clipView = [scrollView contentView];
    NSRect clipBounds = [clipView bounds];

    CGFloat rowPitch =
        [_projectOutlineView rowHeight] +
        [_projectOutlineView intercellSpacing].height;

    CGFloat contentHeight =
        ((CGFloat)[_projectOutlineView numberOfRows]) * rowPitch;

    contentHeight =
        MAX(contentHeight, NSHeight(clipBounds));

    CGFloat contentWidth =
        MAX((CGFloat)1.0, NSWidth(clipBounds));

    [_projectOutlineView setFrameSize:
        NSMakeSize(contentWidth, contentHeight)];

    NSArray *columns = [_projectOutlineView tableColumns];
    if ([columns count] > 0) {
        NSTableColumn *column = [columns objectAtIndex:0];
        [column setWidth:MAX((CGFloat)40.0, contentWidth - 2.0)];
    }

    [scrollView tile];
    [scrollView reflectScrolledClipView:clipView];
}

- (NSArray *)expandedProjectPaths
{
    if (_projectOutlineView == nil)
        return [NSArray array];

    NSMutableArray *paths = [NSMutableArray array];
    NSInteger rowCount = [_projectOutlineView numberOfRows];
    NSInteger row;

    for (row = 0; row < rowCount; row++) {
        PCProjectNode *node =
            [_projectOutlineView itemAtRow:row];

        if (node != nil && [(id)node respondsToSelector:@selector(isExpandable)] &&
            [node isExpandable] &&
            [_projectOutlineView isItemExpanded:node]) {
            [paths addObject:[node path]];
        }
    }

    return paths;
}

- (PCProjectNode *)projectNodeForPath:(NSString *)path
                           underNode:(PCProjectNode *)node
{
    if (path == nil || node == nil)
        return nil;

    NSString *nodePath = [node path];

    if ([nodePath isEqualToString:path])
        return node;

    NSString *prefix =
        [nodePath stringByAppendingString:@"/"];

    if (![path hasPrefix:prefix])
        return nil;

    NSUInteger count = [node numberOfChildren];
    NSUInteger index;

    for (index = 0; index < count; index++) {
        PCProjectNode *child = [node childAtIndex:index];

        NSString *childPath = [child path];

        if ([childPath isEqualToString:path])
            return child;

        if ([child isExpandable] &&
            [path hasPrefix:
                [childPath stringByAppendingString:@"/"]]) {
            return [self projectNodeForPath:path
                                  underNode:child];
        }
    }

    return nil;
}

- (void)restoreExpandedProjectPaths:(NSArray *)paths
{
    NSEnumerator *enumerator = [paths objectEnumerator];
    NSString *path = nil;

    while ((path = [enumerator nextObject]) != nil) {
        PCProjectNode *node =
            [self projectNodeForPath:path
                           underNode:_projectRootNode];

        if (node != nil && [node isExpandable])
            [_projectOutlineView expandItem:node];
    }
}

- (void)reloadProjectNavigatorPreservingExpansion
{
    if (_projectRootNode == nil)
        return;

    NSArray *expanded =
        [[self expandedProjectPaths] retain];

    [_projectRootNode invalidateChildrenRecursively];
    [_projectOutlineView reloadData];

    [self restoreExpandedProjectPaths:expanded];
    [self syncNavigatorSelection];
    [self updateProjectNavigatorDocumentSize];

    [expanded release];
}

/* 20 Dec (G5 Working-stage lag): only the navigator folders whose listing has been read, and that changed, are listed again.
 * A write deep in 99-Working, which nobody has opened in the navigator, costs nothing here; before, every batch of
 * changes listed and examined every folder on screen again.  The root, or a change FSEvents cannot place, reloads all
 * (in Investigation the navigator shows no workspace folders, so that reload is cheap).  While an agent operation runs,
 * Changes is refreshed at most every PCWorkspaceChangesHoldDelay seconds (the first batch starts the hold; later batches
 * join it, so continuous writing cannot postpone it: Astra r2), and the log line is not repeated, since a running
 * investigation writes into 99-Working continuously.  With no operation running, both happen at once as before. */
static const NSTimeInterval PCWorkspaceChangesHoldDelay = 5.0;
static BOOL PCWorkspaceChangesRefreshHeld = NO;   /* one window controller; main thread only */

- (void)w60HeldChangesRefresh { PCWorkspaceChangesRefreshHeld=NO; [self refreshChangesPane]; }
- (void)w60CancelHeldChangesRefresh
{
    if (!PCWorkspaceChangesRefreshHeld) return;
    [NSObject cancelPreviousPerformRequestsWithTarget:self selector:@selector(w60HeldChangesRefresh) object:nil];
    PCWorkspaceChangesRefreshHeld=NO;
}

- (void)workspaceWatcher:(PCWorkspaceWatcher *)watcher didObserveChangesInDirectories:(NSArray *)directories
{
    NSString *root=[[_projectRootNode path] stringByStandardizingPath], *workspaceRoot=[[[_workspace rootPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
    NSMutableDictionary *shown=[NSMutableDictionary dictionary]; NSMutableArray *changed=[NSMutableArray array];
    NSInteger row, rows=[_projectOutlineView numberOfRows]; BOOL everything=(root==nil), treeShown=NO;
    if (directories==nil) { [self workspaceWatcherDidObserveChange:watcher]; return; }
    for (row=0; !everything && row<rows; row++) {
        id item=[_projectOutlineView itemAtRow:row];
        if ([item isKindOfClass:[PCProjectNode class]]) { treeShown=YES; if ([item isExpandable]) [shown setObject:item forKey:[[item path] stringByStandardizingPath]]; }
    }
    if (!treeShown) everything=YES;   /* no workspace folder on screen (Investigation, or the group closed): a plain reload is cheap */
    for (NSString *directory in (everything ? nil : directories)) {
        PCProjectNode *node;
        if ([directory isEqual:root] || [directory isEqual:workspaceRoot]) { everything=YES; break; }
        /* an .xcodeproj folder is a package only while it holds project.pbxproj (PCProjectNode), decided when its node is
         * made: a change in one is shown by the full reload, which makes the node again (Astra r3) */
        if ([[[directory pathExtension] lowercaseString] isEqualToString:@"xcodeproj"]) { everything=YES; break; }
        if (!([directory hasPrefix:[root stringByAppendingString:@"/"]] || (workspaceRoot!=nil && [directory hasPrefix:[workspaceRoot stringByAppendingString:@"/"]]))) { everything=YES; break; }
        {   /* the folder's own row, or the collapsed row above it that hides it (an earlier listing below it is dropped) */
            NSString *path=directory;
            while ((node=[shown objectForKey:path])==nil && [path length]>[root length] && [path hasPrefix:root]) path=[path stringByDeletingLastPathComponent];
            if (node==nil) { everything=YES; break; }   /* nothing of it on screen to place it by: as before */
            /* below an open folder that listed cleanly, yet not listed itself: never read.  An open folder whose listing
             * failed or was incomplete is listed again (Astra r2). */
            if (path!=directory && [_projectOutlineView isItemExpanded:node] && [node childrenLoaded] && [node childrenLoadError]==nil) continue;
        }
        /* a listing that failed is retried, as the full reload did (Astra) */
        if (([node childrenLoaded] || [node childrenLoadError]!=nil) && ![changed containsObject:node]) [changed addObject:node];
    }
    if (everything) [self reloadProjectNavigatorPreservingExpansion];
    else if ([changed count]>0U) {
        NSArray *expanded=[[self expandedProjectPaths] retain];
        /* Outermost first; a folder inside one already reloaded is reloaded with it. */
        for (PCProjectNode *node in changed) {
            PCProjectNode *above=[node parent]; BOOL inside=NO;
            for (; above!=nil && !inside; above=[above parent]) inside=[changed containsObject:above];
            if (inside) continue;
            [node invalidateChildrenRecursively];
            [_projectOutlineView reloadItem:node reloadChildren:YES];
        }
        [self restoreExpandedProjectPaths:expanded];
        [self syncNavigatorSelection];
        [self updateProjectNavigatorDocumentSize];
        [expanded release];
    }
    [self reloadEditorFromDiskIfSafe];
    if ([self agentOperationActive]) {
        if (!PCWorkspaceChangesRefreshHeld) { PCWorkspaceChangesRefreshHeld=YES; [self performSelector:@selector(w60HeldChangesRefresh) withObject:nil afterDelay:PCWorkspaceChangesHoldDelay]; }
    } else {
        [self w60CancelHeldChangesRefresh];
        [self refreshChangesPane];
        [self appendOutput:
            @"Workspace change observed by Leopard FSEvents. "
             "The next agent read will use current on-disk contents.\n"];
    }
}

- (void)workspaceWatcherDidObserveChange:(PCWorkspaceWatcher *)watcher
{
    [self reloadProjectNavigatorPreservingExpansion];
    [self reloadEditorFromDiskIfSafe];
    [self refreshChangesPane];

    [self appendOutput:
        @"Workspace change observed by Leopard FSEvents. "
         "The next agent read will use current on-disk contents.\n"];
}

/* G5C11 D-2: an admission that checked "no Agent operation is queued" and then shows modal UI (unsaved-changes, history choice)
 * holds intake: an intake trigger delivered inside that modal is deferred, not started, so the admitted action (workspace
 * replacement, Quit, connection restart) cannot run over an operation that began after its check.  The hold is released by a
 * default-mode timer, which cannot fire inside any modal session, so it ends only after the whole admitted action has
 * returned.  Main thread only. */
- (void)beginAgentAdmissionHold
{
    _agentAdmissionHold = YES;
    /* a zero-interval timer in the default run-loop mode only: NSModalPanelRunLoopMode never runs it, so the hold cannot end inside
     * the admitted action's modal panels.  Release is idempotent; an earlier timer can only fire after the current action returns. */
    [NSTimer scheduledTimerWithTimeInterval:0.0 target:self selector:@selector(endAgentAdmissionHold) userInfo:nil repeats:NO];
}

- (void)endAgentAdmissionHold
{
    _agentAdmissionHold = NO;

}

- (BOOL)agentOperationActive
{
    return ([[_agentQueue operations] count] > 0U || [_conductorPresenter hasExecutionCustody]);
}

/* 20-12: Stop on a held close with no operation queued: cancel what the retained conductor still owns (no latch),
 * cancel an unsettled toolbar build, and retry the close. */
- (void)w60StopHeldClose
{
    BOOL addressed=[_conductorPresenter requestHeldCloseCancellation];
    if ([_buildManager hasUnsettledBuildOperation]) [_buildManager cancelAllBuilds];
    [self appendAgentText:(addressed ?
        @"\nStop requested cancellation of the operations this investigation still owns; retrying the close.\n" :
        @"\nNo retained investigation could be addressed for cancellation; retrying the close.\n")];
    [self enqueuePendingCloseRetry];
}

/* 20-12 (Astra): a close retry requested by Stop while operations are queued (a worker may still be delivering a result
 * whose close failed).  The request belongs to those operations and that presenter: once all of them have left the
 * queue it is serviced if nothing else has been queued since and the close is still held; otherwise it is dropped (a
 * later operation handles its own close).  An explicit retry consumes it.  Main thread only; one request at most. */
static NSArray *PCW60CloseRetryOperations = nil;   /* retained snapshot of the queue when Stop asked */
static id PCW60CloseRetryPresenter = nil;          /* not retained: compared by identity only */
static unsigned long PCW60CloseRetryGeneration = 0UL;   /* presenter lifecycle generation when Stop asked */
static const NSTimeInterval PCW60CloseRetryPoll = 0.25;

- (void)w60RequestCloseRetryWhenIdle
{
    NSArray *operations=[_agentQueue operations];
    unsigned long generation=(_conductorPresenter!=nil ? [_conductorPresenter stopAddressedGeneration] : 0UL);
    [self w60CancelCloseRetryRequest];   /* the latest Stop that found custody owns the request */
    if (_conductorPresenter==nil || generation==0UL) return;   /* an empty snapshot (the queue drained meanwhile) is serviced at the next poll */
    PCW60CloseRetryOperations=[operations copy]; PCW60CloseRetryPresenter=_conductorPresenter;
    PCW60CloseRetryGeneration=generation;
    [self performSelector:@selector(w60ServiceCloseRetry) withObject:nil afterDelay:PCW60CloseRetryPoll];
}
- (void)w60ServiceCloseRetry
{
    NSArray *queued; BOOL ownStillQueued=NO, othersQueued=NO;
    if (PCW60CloseRetryOperations==nil) return;
    queued=[_agentQueue operations];
    for (NSOperation *operation in queued) { if ([PCW60CloseRetryOperations indexOfObjectIdenticalTo:operation]!=NSNotFound) ownStillQueued=YES; else othersQueued=YES; }
    if (ownStillQueued) { [self performSelector:@selector(w60ServiceCloseRetry) withObject:nil afterDelay:PCW60CloseRetryPoll]; return; }
    {
        BOOL samePresenter=(_conductorPresenter!=nil && _conductorPresenter==PCW60CloseRetryPresenter);
        unsigned long generation=PCW60CloseRetryGeneration;
        [self w60CancelCloseRetryRequest];
        /* not this request's close any more: another operation, presenter, or any conductor lifecycle begun since Stop
         * (including synchronous ones such as a user-test return), or the close is no longer held (Astra) */
        if (othersQueued || !samePresenter || [_conductorPresenter conductorLifecycleGeneration]!=generation || ![_conductorPresenter hasPendingClose]) return;
    }
    [self appendAgentText:@"\nRetrying the held investigation close after Stop.\n"];
    [self enqueuePendingCloseRetry];
}
- (void)w60CancelCloseRetryRequest
{
    if (PCW60CloseRetryOperations==nil) return;
    [NSObject cancelPreviousPerformRequestsWithTarget:self selector:@selector(w60ServiceCloseRetry) object:nil];
    [PCW60CloseRetryOperations release]; PCW60CloseRetryOperations=nil; PCW60CloseRetryPresenter=nil;
}

- (void)enqueuePendingCloseRetry
{
    if (_conductorPresenter==nil || [[_agentQueue operations] count]>0U || ![_conductorPresenter hasPendingClose]) return;
    [self w60CancelCloseRetryRequest];   /* an explicit retry consumes a request Stop left (20-12, Astra) */
    [self setAgentControlsForRunningTask];
    NSDictionary *context=[NSDictionary dictionaryWithObjectsAndKeys:_conductorPresenter,@"presenter",[NSNumber numberWithBool:YES],@"retry_close",nil];
    NSInvocationOperation *operation=[[[NSInvocationOperation alloc] initWithTarget:self selector:@selector(runAgentOperation:) object:context] autorelease];
    [self w60CancelCloseRetryRequest];   /* any new operation owns its own close: a retry Stop left is dropped (20-12, Astra) */
    [_agentQueue addOperation:operation];
}

- (NSString *)agentPresentationElapsedFromUnix:(NSNumber *)startNumber finish:(NSNumber *)finishNumber
{
    if (![startNumber isKindOfClass:[NSNumber class]]) return @"—";
    NSTimeInterval start = [startNumber doubleValue];
    NSTimeInterval finish = ([finishNumber isKindOfClass:[NSNumber class]] ? [finishNumber doubleValue] : [[NSDate date] timeIntervalSince1970]);
    long total = (long)MAX(0.0, finish - start);
    return [NSString stringWithFormat:@"%02ld:%02ld:%02ld", total / 3600L, (total % 3600L) / 60L, total % 60L];
}

- (NSString *)agentPresentationClockTimeFromUnix:(NSNumber *)timeNumber
{
    if (![timeNumber isKindOfClass:[NSNumber class]]) return @"";
    NSDateFormatter *formatter = [[[NSDateFormatter alloc] init] autorelease];
    [formatter setDateFormat:@"HH:mm"];
    return [formatter stringFromDate:[NSDate dateWithTimeIntervalSince1970:[timeNumber doubleValue]]];
}

- (void)agentPresentationTimerFired:(NSTimer *)timer
{
    (void)timer;
    [self renderAgentPresentation];
}

- (void)refreshStatusBar
{
    [self w37RefreshStatusBarText];
    [self w37LayoutStatusBar];
}

/* The right-hand text takes the width it needs (at most 60%); the left gets the rest, both truncating with "…". */
- (void)w37LayoutStatusBar
{
    if (_statusBar==nil || _statusLeft==nil || _statusRight==nil) return;
    NSRect bar=[_statusBar bounds]; CGFloat available=NSWidth(bar)-24.0-8.0, right=0.0;
    if ([[_statusRight stringValue] length]>0U) right=MIN(ceil([[_statusRight cell] cellSizeForBounds:NSMakeRect(0.0,0.0,10000.0,18.0)].width)+4.0,floor(available*0.6));
    [_statusRight setFrame:NSMakeRect(NSMaxX(bar)-8.0-right,2.0,right,18.0)];
    [_statusLeft setFrame:NSMakeRect(24.0,2.0,MAX(40.0,available-right-8.0),18.0)];
}

- (void)w37RefreshStatusBarText
{
    if (_statusLeft==nil) return;
    NSDictionary *snapshot=[_agentPresentationState objectForKey:@"_l16_snapshot"];
    NSDictionary *canonical=[snapshot objectForKey:@"_l16_canonical"];
    NSString *state=[canonical objectForKey:@"state_name"], *phrase=@"Idle";
    BOOL running=[state isEqual:@"RUNNING"];
    if (running) phrase=@"Working"; else if ([state isEqual:@"WAITING"]) phrase=@"Waiting for you";
    else if ([state isEqual:@"PAUSED"] || [state isEqual:@"INTERRUPTED"]) phrase=@"Paused"; else if ([state isEqual:@"ENDED"]) phrase=@"Ended";
    if (running) [_statusSpinner startAnimation:self]; else [_statusSpinner stopAnimation:self];
    NSString *activity=PCAgentPresentationOneLineText([_agentPresentationState objectForKey:@"current_activity"],80U);
    if ([[PCConductorUIAdapter destinationForActivity:activity] isEqual:@"diagnostics"]) activity=nil;
    if (!running) activity=nil;
    /* 13 Dec (owner): in Development, a provider that has not replied for 20 s is named, so a stall never looks like
     * Pantheon being slow.  The 10 s presentation timer keeps the count moving. */
    NSString *waiting=nil;
    if ((![activity hasPrefix:@"Requesting model decision "] && ![activity hasPrefix:@"Retrying model request "]) || ![[snapshot objectForKey:@"task_class"] isEqual:@"CODING"]) {
        [_w40RequestActivity release]; _w40RequestActivity=nil; [_w40RequestSince release]; _w40RequestSince=nil;
    } else {
        NSTimeInterval waited, backoff=0.0;
        if (![activity isEqual:_w40RequestActivity]) {
            [_w40RequestActivity release]; _w40RequestActivity=[activity copy];
            [_w40RequestSince release]; _w40RequestSince=[[NSDate alloc] init];
        }
        /* (Sol review 6) "Retrying model request 2 of 3 after HTTP 429 in 120 seconds.": the provider did answer; the wait
         * it asked for is shown as it is, and the silence clock starts only when the retry is sent. */
        if ([activity hasPrefix:@"Retrying "]) {
            NSRange in=[activity rangeOfString:@" in " options:NSBackwardsSearch]; int seconds=0;
            NSScanner *scanner=(in.location!=NSNotFound ? [NSScanner scannerWithString:[activity substringFromIndex:NSMaxRange(in)]] : nil);
            backoff=(scanner!=nil && [scanner scanInt:&seconds] && seconds>0 ? (NSTimeInterval)seconds : 0.0);
        }
        waited=-[_w40RequestSince timeIntervalSinceNow]-backoff;
        if (waited>=20.0) waiting=[NSString stringWithFormat:([activity hasPrefix:@"Retrying "] ? @"No reply from the provider; trying again · %lu s" : @"Waiting for the provider · no reply for %lu s"),(unsigned long)waited];
    }
    if (waiting!=nil) activity=waiting;
    else if (running && ([activity hasPrefix:@"Checking "] || [activity hasPrefix:@"Committed decision "] || [activity hasPrefix:@"Requesting model decision "] || [activity hasPrefix:@"Step: "] || [activity hasPrefix:@"Note: "])) {
        NSDictionary *liveRun=[_liveRunRows objectForKey:_activeLiveRunKey];
        NSString *latest=[liveRun objectForKey:@"latest_step"]; NSEnumerator *lines=(latest==nil && [liveRun objectForKey:@"shown_lines"]==nil ? [[liveRun objectForKey:@"lines"] reverseObjectEnumerator] : nil); NSString *line;
        while ((line=[lines nextObject])!=nil) if ([line hasPrefix:@"Step: "]) { latest=[line substringFromIndex:6U]; break; }
        activity=(latest!=nil ? PCAgentPresentationOneLineText(latest,80U) : @"thinking");
    }
    NSString *elapsed=([_agentPresentationState objectForKey:@"task_started_unix"] != nil ? [self agentPresentationElapsedFromUnix:[_agentPresentationState objectForKey:@"task_started_unix"] finish:[_agentPresentationState objectForKey:@"task_finished_unix"]] : @"—");
    if ([_agentPresentationState objectForKey:@"task_started_unix"]==nil) elapsed=nil;
    [_statusLeft setStringValue:[NSString stringWithFormat:@"%@%@%@%@%@",phrase,([activity length]>0U ? @" · " : @""),([activity length]>0U ? activity : @""),(elapsed!=nil?@" · ":@""),(elapsed!=nil?elapsed:@"")]];
    NSDictionary *task=[_tasksPane taskRecordForLineage:[snapshot objectForKey:@"task_identifier"]];
    NSDictionary *summary=[PCTasksPane w33RunSummaryForTask:task];
    if (summary==nil) { [_statusRight setStringValue:@""]; return; }
    unsigned long seconds=(unsigned long)[[summary objectForKey:@"recorded_seconds"] doubleValue];
    NSDate *started=[summary objectForKey:@"started_at"]; NSString *date=@"—";
    if ([started isKindOfClass:[NSDate class]]) date=PCRegionalDateTime(started);
    {
        /* Matches the mockup: "Investigation · 4 runs · 1 h 00 m 59 s working · started 10/12 16:27"; recorded time only once there is some. */
        unsigned long runs=(unsigned long)[[summary objectForKey:@"run_count"] unsignedIntegerValue];
        NSString *kind=([[snapshot objectForKey:@"task_class"] isEqual:@"CODING"] ? @"Development" : @"Investigation");
        NSString *worked=(seconds>0UL ? [NSString stringWithFormat:@" · %lu h %02lu m %02lu s working",seconds/3600UL,(seconds%3600UL)/60UL,seconds%60UL] : @"");
        NSString *cost=[PCTasksPane w39CostTextForResources:[task objectForKey:@"resources"]];   /* 13 Dec (owner) */
        [_statusRight setStringValue:[NSString stringWithFormat:@"%@ · %lu run%@%@%@ · started %@",kind,runs,(runs==1UL?@"":@"s"),worked,(cost!=nil?[@" · " stringByAppendingString:cost]:@""),date]];
    }
}

- (BOOL)promptShouldInsertNewlineWithModifiers:(NSUInteger)flags
{
    return ((flags & NSAlternateKeyMask) != 0U);
}

- (void)resizeComposer
{
    if (_agentPromptScroll == nil || _agentPromptField == nil || _agentPanel == nil) return;
    {
        /* Wrap to the box: the text view was wider than the box, so long lines ran off the right edge. */
        NSRect target=NSMakeRect(8.0,24.0,MAX(80.0,NSWidth([_agentPanel bounds])-84.0),NSHeight([_agentPromptScroll frame]));
        [_agentPromptScroll setFrame:target];
        NSSize content=[_agentPromptScroll contentSize];
        [_agentPromptField setFrameSize:NSMakeSize(content.width,MAX(NSHeight([_agentPromptField frame]),content.height))];
        [[_agentPromptField textContainer] setContainerSize:NSMakeSize(content.width,10000000.0)];
    }
    NSLayoutManager *manager=[_agentPromptField layoutManager];
    NSTextContainer *container=[_agentPromptField textContainer];
    (void)[manager glyphRangeForTextContainer:container];
    CGFloat line=ceil([[_agentPromptField font] ascender]-[[_agentPromptField font] descender]+[[_agentPromptField font] leading]);
    if (line<14.0) line=16.0;
    CGFloat used=NSHeight([manager usedRectForTextContainer:container]);
    CGFloat height=MAX(2.0*line+8.0,MIN(6.0*line+8.0,used+8.0));
    NSRect scroll=NSMakeRect(8.0,24.0,MAX(80.0,NSWidth([_agentPanel bounds])-84.0),height);
    [_agentPromptScroll setFrame:scroll];
    [_agentPromptField setFrameSize:NSMakeSize([_agentPromptScroll contentSize].width,NSHeight([_agentPromptField frame]))];
    [_agentRunButton setFrame:NSMakeRect(NSWidth([_agentPanel bounds])-72.0,floor(NSMidY(scroll)-14.0),64.0,28.0)];   /* centred on the message box */
    /* 13 Dec (owner): New message floated over the conversation's text.  While it shows it has its own strip
     * between the message box and the conversation, which ends above it. */
    CGFloat strip=([_newMessageButton isHidden] ? 0.0 : 26.0);
    NSRect transcript=[_agentScroll frame]; transcript.origin.y=NSMaxY(scroll)+8.0+strip; [_agentScroll setFrame:transcript];
    [_newMessageButton setFrame:NSMakeRect(NSWidth([_agentPanel bounds])-NSWidth([_newMessageButton frame])-20.0,NSMaxY(scroll)+6.0,NSWidth([_newMessageButton frame]),24.0)];
    [_agentPromptHint setFrame:NSMakeRect(8.0,2.0,MAX(40.0,NSWidth([_agentPanel bounds])-16.0),18.0)];
    [self refreshActionBanner];
}

- (void)rememberActionNoticeFromResult:(NSDictionary *)result
{
    NSString *notice=nil, *error=[result objectForKey:@"error"];
    if ([error isKindOfClass:[NSString class]] && [error hasPrefix:@"ACTION NEEDED: "])
        notice=[error substringFromIndex:[@"ACTION NEEDED: " length]];
    else if ([[result objectForKey:@"selection_required"] boolValue]) notice=[self w16SelectionGuidance];
    else if ([[result objectForKey:@"user_action_required"] boolValue] || [[result objectForKey:@"test_result_outstanding"] boolValue]) {
        id answer=[result objectForKey:@"answer"];
        if ([answer isKindOfClass:[NSString class]] && [answer length]>0U) notice=answer;
    }
    [_resultActionNotice release]; _resultActionNotice=[notice copy]; _recoveryNotice=NO;
    id folder=[result objectForKey:@"intervention_workspace_path"];
    [_resultActionFolder release]; _resultActionFolder=([folder isKindOfClass:[NSString class]] ? [folder copy] : nil);
    _resultTestOutstanding=[[result objectForKey:@"test_result_outstanding"] boolValue];
    _actionSelectionRequired=[[result objectForKey:@"selection_required"] boolValue];
}

- (void)openActionFolder:(id)sender
{
    (void)sender;
    NSDictionary *snapshot=[_agentPresentationState objectForKey:@"_l16_snapshot"];
    NSDictionary *action=[[snapshot objectForKey:@"_l16_canonical"] objectForKey:@"user_action"];
    id path=([action isKindOfClass:[NSDictionary class]] ? [action objectForKey:@"folder"] : nil);
    if (![path isKindOfClass:[NSString class]] || [path length]==0U) path=_resultActionFolder;
    if (![path isKindOfClass:[NSString class]] || [path length]==0U) path=[[_agentPresentationState objectForKey:@"_l16_link"] objectForKey:@"path"];
    if (![path isKindOfClass:[NSString class]] || [path length]==0U) {
        /* An outstanding user test: its own folder, through the same workspace containment check. */
        NSString *test=[self outstandingUserTestRequestIdentifier], *folder=(test!=nil ? [self userTestFolderForRequestIdentifier:test] : nil);
        if (folder==nil || ![self revealWorkspaceRelativePath:folder]) NSBeep();
        return;
    }
    NSString *expected=PCAgentWorkspaceFolderLinkURL(path);
    NSTextStorage *storage=[_agentTextView textStorage]; NSUInteger at=0U;
    while (at<[storage length]) {
        NSRange range=NSMakeRange(at,0); id link=[storage attribute:NSLinkAttributeName atIndex:at effectiveRange:&range];
        NSString *value=([link isKindOfClass:[NSURL class]] ? [link absoluteString] : link);
        if ([value isKindOfClass:[NSString class]] && [value isEqual:expected] && [[storage attribute:PCAgentPresentationBlockAttributeName atIndex:at effectiveRange:NULL] boolValue]) {
            [self textView:_agentTextView clickedOnLink:link atIndex:at]; return;
        }
        if (NSMaxRange(range)<=at) break; at=NSMaxRange(range);
    }
    NSBeep();
}

/* The test folder (workspace-relative) whose MANIFEST.plist names this request; nil when none passes the containment check. */
- (NSString *)userTestFolderForRequestIdentifier:(NSString *)requestIdentifier
{
    NSString *base=@"99-Working/BinaryLab-User-Test", *root=[self safeInterventionDirectoryForRelativePath:base], *name;
    NSEnumerator *e;
    if (root==nil || ![requestIdentifier isKindOfClass:[NSString class]] || [requestIdentifier length]==0U) return nil;
    e=[[[[NSFileManager defaultManager] contentsOfDirectoryAtPath:root error:NULL] sortedArrayUsingSelector:@selector(compare:)] objectEnumerator];
    while ((name=[e nextObject])!=nil) {
        NSString *relative=[base stringByAppendingPathComponent:name], *folder;
        NSDictionary *manifest;
        if ([name hasPrefix:@"."] || (folder=[self safeInterventionDirectoryForRelativePath:relative])==nil) continue;
        manifest=[NSDictionary dictionaryWithContentsOfFile:[folder stringByAppendingPathComponent:@"MANIFEST.plist"]];
        if ([[manifest objectForKey:@"requestIdentifier"] isEqual:requestIdentifier]) return relative;
    }
    return nil;
}

/* Shows a workspace folder in Finder, only when it passes the same containment check as intervention folders. */
- (BOOL)revealWorkspaceRelativePath:(NSString *)relativePath
{
    NSString *absolute=[self safeInterventionDirectoryForRelativePath:relativePath];
    if (absolute==nil) return NO;
    return [[NSWorkspace sharedWorkspace] selectFile:absolute inFileViewerRootedAtPath:[absolute stringByDeletingLastPathComponent]];
}

- (IBAction)returnUserTest:(id)sender
{
    (void)sender;
    if (_workspace==nil || _conductorPresenter==nil || [_conductorPresenter recoverableTaskInfo]==nil || [self agentOperationActive]) { NSBeep(); return; }
    {   NSString *mismatch=[self viewMismatchForTaskAction:@"continue it"];   /* owner, 12 Dec: the view decides the kind of task */
        if (mismatch!=nil) { [self w33ShowSendFailure:mismatch]; return; } }
    [_conductorPresenter setPermissionMode:[self selectedPermissionMode]];
    if (![_conductorPresenter respondsToSelector:@selector(userTestReturnChoices)]) {
        NSString *single=[self outstandingUserTestRequestIdentifier];
        if (single!=nil) (void)[self presentUserTestResumeSheetForRequestIdentifier:single]; else NSBeep();
        return;
    }
    NSDictionary *choices=[_conductorPresenter userTestReturnChoices];
    if (![[choices objectForKey:@"ok"] boolValue]) {
        if ([_conductorPresenter hasPendingClose]) { [self agentOperationFinished:choices]; return; }
        NSBeep(); [self appendAgentText:[NSString stringWithFormat:@"\n%@\n", ([choices objectForKey:@"error"]?:@"Could not read outstanding user tests.")]]; return;
    }
    NSArray *ids=[choices objectForKey:@"request_identifiers"];
    if (![ids isKindOfClass:[NSArray class]] || [ids count]==0U) {
        NSBeep(); [self appendAgentText:@"\nNo user-test result is currently outstanding.\n"]; return;
    }
    NSString *selected=[ids objectAtIndex:0U];
    if ([ids count]>1U) {
        if ([[self window] attachedSheet]!=nil) { NSBeep(); [_conductorPresenter cancelUserTestReturnChoice]; return; }
        NSAlert *choice=[[[NSAlert alloc] init] autorelease];
        NSPopUpButton *popup=[[[NSPopUpButton alloc] initWithFrame:NSMakeRect(0,0,360,26) pullsDown:NO] autorelease];
        [popup addItemsWithTitles:ids]; [choice setMessageText:@"Choose a User Test"];
        [choice setInformativeText:@"Select the request whose result you want to return."];
        [choice setAccessoryView:popup]; [choice addButtonWithTitle:@"Continue"]; [choice addButtonWithTitle:@"Cancel"];
        NSDictionary *selection=PCAgentSelection(_conductorPresenter,[_conductorPresenter taskPresentationSnapshot]);
        if (selection==nil) { [_conductorPresenter cancelUserTestReturnChoice]; NSBeep(); return; }
        NSDictionary *context=[[NSDictionary alloc] initWithObjectsAndKeys:choice,@"alert",popup,@"popup",_conductorPresenter,@"presenter",selection,@"selection",nil];
        [choice beginSheetModalForWindow:[self window] modalDelegate:self didEndSelector:@selector(userTestChoiceDidEnd:returnCode:contextInfo:) contextInfo:context];
        return;
    }
    if (![self presentUserTestResumeSheetForRequestIdentifier:selected]) [_conductorPresenter cancelUserTestReturnChoice];
}

- (void)userTestChoiceDidEnd:(NSAlert *)alert returnCode:(NSInteger)code contextInfo:(void *)contextInfo
{
    NSDictionary *context=(NSDictionary *)contextInfo; id presenter=[context objectForKey:@"presenter"];
    NSDictionary *current=(presenter==(id)_conductorPresenter ? PCAgentSelection(_conductorPresenter,[_conductorPresenter taskPresentationSnapshot]) : nil);
    if (presenter==(id)_conductorPresenter && [[context objectForKey:@"selection"] isEqual:current]) {
        if (code==NSAlertFirstButtonReturn) {
            NSString *selected=[[context objectForKey:@"popup"] titleOfSelectedItem];
            if (![self presentUserTestResumeSheetForRequestIdentifier:selected]) [_conductorPresenter cancelUserTestReturnChoice];
        } else [_conductorPresenter cancelUserTestReturnChoice];
    }
    /* W59: a typed message whose question did not open (the choice was cancelled) is sent on its own, as Cancel does. */
    if (_w59PromptNote!=nil) {
        [_w59PromptNote release]; _w59PromptNote=nil;
        if (presenter==(id)_conductorPresenter) [self performSelector:@selector(w59SendTypedMessageHeld) withObject:nil afterDelay:0.0];
    }
    [context release];
}

- (BOOL)presentUserTestResumeSheetForRequestIdentifier:(NSString *)requestIdentifier
{
    return [self presentUserTestResumeSheetForRequestIdentifier:requestIdentifier prefilled:nil];
}

- (void)restoreUserTestResumeSheet:(NSDictionary *)context
{
    if ([context objectForKey:@"presenter"]!=(id)_conductorPresenter) return;
    NSDictionary *result=[context objectForKey:@"user_test_result"];
    NSString *identifier=[result objectForKey:@"request_id"];
    if ([identifier isKindOfClass:[NSString class]]) (void)[self presentUserTestResumeSheetForRequestIdentifier:identifier prefilled:result];
}

+ (NSArray *)userTestOutcomeLabels
{
    return [NSArray arrayWithObjects:@"Choose an outcome…",@"Passed",@"Failed",@"Inconclusive",@"Blocked",@"Could not run",nil];
}
+ (NSString *)userTestOutcomeCodeAtIndex:(NSInteger)index
{
    NSArray *codes=[NSArray arrayWithObjects:@"PASS",@"FAIL",@"INCONCLUSIVE",@"BLOCKED",@"CANNOT_SUPPLY",nil];
    return (index>0 && (NSUInteger)index<=[codes count] ? [codes objectAtIndex:(NSUInteger)index-1U] : nil);
}

/* Owner, 15 Dec: one question records how the test went.  The outcome is the user's own: the Binary Lab accepts PASS, FAIL,
 * INCONCLUSIVE, BLOCKED or CANNOT_SUPPLY only through this host-captured return (resumeWithUserTestResult:), never from the model,
 * and it binds the whole returned Results folder to the request itself (every file is hashed).  Add Files… keeps the baseline's
 * optional extra evidence (outside files are copied into the workspace first).  Restored from 8ef448a with a plainer sheet;
 * the context keys, validation and submission are the baseline's. */
- (BOOL)presentUserTestResumeSheetForRequestIdentifier:(NSString *)requestIdentifier prefilled:(NSDictionary *)prefilled
{
    NSView *accessory = [[[NSView alloc] initWithFrame:NSMakeRect(0.0, 0.0, 420.0, 100.0)] autorelease];
    NSTextField *resultLabel = [[[NSTextField alloc] initWithFrame:NSMakeRect(0.0, 77.0, 92.0, 17.0)] autorelease];
    NSTextField *noteLabel = [[[NSTextField alloc] initWithFrame:NSMakeRect(0.0, 43.0, 92.0, 17.0)] autorelease];
    NSTextField *extraLabel = [[[NSTextField alloc] initWithFrame:NSMakeRect(0.0, 9.0, 92.0, 17.0)] autorelease];
    NSPopUpButton *outcomePopUp = [[[NSPopUpButton alloc] initWithFrame:NSMakeRect(96.0, 72.0, 220.0, 26.0) pullsDown:NO] autorelease];
    NSTextField *noteField = [[[NSTextField alloc] initWithFrame:NSMakeRect(96.0, 40.0, 324.0, 22.0)] autorelease];
    NSButton *chooseButton = [[[NSButton alloc] initWithFrame:NSMakeRect(92.0, 2.0, 110.0, 28.0)] autorelease];
    NSAlert *alert = [[[NSAlert alloc] init] autorelease];
    NSArray *outcomes = [[self class] userTestOutcomeLabels];
    NSString *folder, *name; NSDictionary *selection; NSButton *apply; PCUserTestChoiceValidator *validator; NSDictionary *context;
    NSTextField *labels[3]; int index;

    if (![requestIdentifier isKindOfClass:[NSString class]] || [requestIdentifier length] == 0U || [[self window] attachedSheet]!=nil)
        return NO;
    selection=PCAgentSelection(_conductorPresenter,[_conductorPresenter taskPresentationSnapshot]);
    if (selection==nil) return NO;
    if (_userTestEvidenceChoices == nil)
        _userTestEvidenceChoices = [[NSMutableArray alloc] init];
    [_userTestEvidenceChoices removeAllObjects];
    if ([[prefilled objectForKey:@"evidence_files"] isKindOfClass:[NSArray class]]) [_userTestEvidenceChoices addObjectsFromArray:[prefilled objectForKey:@"evidence_files"]];
    labels[0] = resultLabel; labels[1] = noteLabel; labels[2] = extraLabel;
    [resultLabel setStringValue:@"Result:"];
    [noteLabel setStringValue:@"Note:"];
    [extraLabel setStringValue:@"Extra files:"];
    for (index = 0; index < 3; index++) {
        [labels[index] setEditable:NO]; [labels[index] setBordered:NO]; [labels[index] setAlignment:NSRightTextAlignment];
        [labels[index] setDrawsBackground:NO]; [labels[index] setSelectable:NO];
        [accessory addSubview:labels[index]];
    }
    [outcomePopUp addItemsWithTitles:outcomes];
    if ([[prefilled objectForKey:@"outcome"] isKindOfClass:[NSString class]]) {
        NSInteger selected; for (selected=1; selected<=(NSInteger)[outcomes count]-1; selected++)
            if ([[[self class] userTestOutcomeCodeAtIndex:selected] isEqual:[prefilled objectForKey:@"outcome"]]) { [outcomePopUp selectItemAtIndex:selected]; break; }
    }
    [accessory addSubview:outcomePopUp];
    [[noteField cell] setPlaceholderString:@"Optional; needed for Could not run"];
    if ([[prefilled objectForKey:@"note"] isKindOfClass:[NSString class]]) [noteField setStringValue:[prefilled objectForKey:@"note"]];
    else if (_w59PromptNote!=nil) [noteField setStringValue:_w59PromptNote];   /* W59: the message just typed */
    [accessory addSubview:noteField];
    [chooseButton setBezelStyle:NSRoundedBezelStyle];
    [chooseButton setTitle:[NSString stringWithFormat:@"Add Files%C",(unichar)0x2026]];
    [chooseButton setTarget:self];
    [chooseButton setAction:@selector(chooseUserTestEvidenceFiles:)];
    [accessory addSubview:chooseButton];
    _userTestEvidenceLabel = [[[NSTextField alloc] initWithFrame:NSMakeRect(208.0, 9.0, 212.0, 17.0)] autorelease];
    [_userTestEvidenceLabel setEditable:NO]; [_userTestEvidenceLabel setBordered:NO];
    [_userTestEvidenceLabel setDrawsBackground:NO]; [_userTestEvidenceLabel setSelectable:NO];
    [_userTestEvidenceLabel setFont:[NSFont systemFontOfSize:11.0]]; [_userTestEvidenceLabel setTextColor:[NSColor disabledControlTextColor]];
    [_userTestEvidenceLabel setStringValue:([_userTestEvidenceChoices count]>0U ? [NSString stringWithFormat:@"%lu file(s) selected",(unsigned long)[_userTestEvidenceChoices count]] : @"Optional; the Results folder is always included")];
    [accessory addSubview:_userTestEvidenceLabel];

    folder=[self userTestFolderForRequestIdentifier:requestIdentifier];
    name=(folder!=nil ? [folder lastPathComponent] : requestIdentifier);
    [alert setMessageText:[NSString stringWithFormat:@"How did %@ go?",name]];
    [alert setInformativeText:[NSString stringWithFormat:
        @"Choose what you saw. Pantheon records your answer as the result of %@ and checks the Results folder%@ against this test. "
         "A note goes to Pantheon in your own words.",
        requestIdentifier,(folder!=nil ? [NSString stringWithFormat:@" in %@",name] : @"")]];
    if (_w59PromptNote!=nil)
        [alert setInformativeText:[NSString stringWithFormat:
            @"Pantheon is waiting for the result of %@ and reads nothing until it is recorded. Your message is in the note: choose how the test went "
             "and click Record Result to send both. Cancel sends your message on its own; Pantheon reads it once the result is recorded.",name]];
    [alert setAccessoryView:accessory];
    apply=[alert addButtonWithTitle:@"Record Result"];
    [alert addButtonWithTitle:@"Cancel"];
    validator=[[[PCUserTestChoiceValidator alloc] initWithAlert:alert outcome:outcomePopUp note:noteField target:[apply target] action:[apply action]] autorelease];
    [apply setTarget:validator]; [apply setAction:@selector(apply:)];
    context=[[NSDictionary alloc] initWithObjectsAndKeys:alert,@"alert",requestIdentifier,@"identifier",outcomePopUp,@"outcome",noteField,@"note",validator,@"validator",_conductorPresenter,@"presenter",selection,@"selection",
        [NSNumber numberWithBool:(_w59PromptNote!=nil)],@"typed_message",nil];
    [_w59PromptNote release]; _w59PromptNote=nil;
    [alert beginSheetModalForWindow:[self window] modalDelegate:self didEndSelector:@selector(userTestResultDidEnd:returnCode:contextInfo:) contextInfo:context];
    return YES;
}

- (void)userTestResultDidEnd:(NSAlert *)alert returnCode:(NSInteger)code contextInfo:(void *)contextInfo
{
    NSDictionary *context=(NSDictionary *)contextInfo; id presenter=[context objectForKey:@"presenter"];
    NSDictionary *current=(presenter==(id)_conductorPresenter ? PCAgentSelection(_conductorPresenter,[_conductorPresenter taskPresentationSnapshot]) : nil);
    BOOL typed=[[context objectForKey:@"typed_message"] boolValue], recorded=NO;
    _userTestEvidenceLabel=nil;
    if (presenter==(id)_conductorPresenter && [[context objectForKey:@"selection"] isEqual:current]) {
        if (code==NSAlertFirstButtonReturn) {
            NSPopUpButton *outcome=[context objectForKey:@"outcome"]; NSTextField *noteField=[context objectForKey:@"note"];
            NSString *outcomeCode=[[self class] userTestOutcomeCodeAtIndex:[outcome indexOfSelectedItem]];
            if (outcomeCode!=nil) {
                NSMutableDictionary *structured=[NSMutableDictionary dictionaryWithObjectsAndKeys:[context objectForKey:@"identifier"],@"request_id",outcomeCode,@"outcome",[NSArray arrayWithArray:_userTestEvidenceChoices],@"evidence_files",nil];
                NSString *note=[noteField stringValue], *trimmed=[note stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
                if ([trimmed length]>0U) [structured setObject:([outcomeCode isEqual:@"CANNOT_SUPPLY"]?note:trimmed) forKey:@"note"];
                if (typed) { [_w59ResultMessage release]; _w59ResultMessage=[[_agentPromptField string] copy]; }
                if (([outcomeCode isEqual:@"CANNOT_SUPPLY"] && [trimmed length]==0U) || !(recorded=[self resumeAgentWithUserTestResult:structured])) {
                    if ([_conductorPresenter respondsToSelector:@selector(cancelUserTestReturnChoice)]) [_conductorPresenter cancelUserTestReturnChoice];
                }
                [_w59ResultMessage release]; _w59ResultMessage=nil;
            } else if ([_conductorPresenter respondsToSelector:@selector(cancelUserTestReturnChoice)]) [_conductorPresenter cancelUserTestReturnChoice];
        } else if ([_conductorPresenter respondsToSelector:@selector(cancelUserTestReturnChoice)]) [_conductorPresenter cancelUserTestReturnChoice];
    }
    /* W59: the typed message went with the result as its note; otherwise it is sent on its own, once this sheet has gone. */
    if (typed && recorded) [_agentPromptField setString:@""];   /* the submission holds it (_w59ResultMessage): a refusal puts it back */
    else if (typed && presenter==(id)_conductorPresenter) [self performSelector:@selector(w59SendTypedMessageHeld) withObject:nil afterDelay:0.0];
    [context release];
}

+ (NSString *)importUserTestEvidenceAtPath:(NSString *)source workspaceRoot:(NSString *)root error:(NSError **)error
{
    NSString *working=PCWorkspaceIdentityResolvedDirectory(root,@"99-Working",NO);
    NSString *userTest=PCWorkspaceIdentityResolvedDirectory(working,@"BinaryLab-User-Test",NO);
    NSString *parent=PCWorkspaceIdentityResolvedDirectory(userTest,@"Returned-Evidence",YES);
    NSString *name=[source lastPathComponent];
    struct stat before, opened, after, named, parentBefore, parentAfter;
    int input=-1, output=-1, status=-1; char directory[PATH_MAX]; NSString *relative=nil; NSString *destination=nil;
    if (error!=NULL) *error=nil;
    if (![source isKindOfClass:[NSString class]] || ![source isAbsolutePath] || [parent length]==0U || [name length]==0U || [name hasPrefix:@"."] ||
        lstat([source fileSystemRepresentation],&before)!=0 || !S_ISREG(before.st_mode) ||
        lstat([parent fileSystemRepresentation],&parentBefore)!=0 || !S_ISDIR(parentBefore.st_mode)) goto done;
    input=open([source fileSystemRepresentation],O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
    if (input<0 || fstat(input,&opened)!=0 || !S_ISREG(opened.st_mode) || opened.st_dev!=before.st_dev || opened.st_ino!=before.st_ino) goto done;
    if (snprintf(directory,sizeof(directory),"%s/Return-XXXXXX",[parent fileSystemRepresentation]) >= (int)sizeof(directory) || mkdtemp(directory)==NULL) goto done;
    NSString *folder=[NSString stringWithUTF8String:directory];
    destination=[folder stringByAppendingPathComponent:name];
    output=open([destination fileSystemRepresentation],O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
    if (output<0 || fcopyfile(input,output,NULL,COPYFILE_DATA)!=0 || pc_ln_durable_sync(output)!=0 || fstat(input,&after)!=0 ||
        lstat([source fileSystemRepresentation],&named)!=0 || after.st_dev!=opened.st_dev || after.st_ino!=opened.st_ino ||
        named.st_dev!=opened.st_dev || named.st_ino!=opened.st_ino || after.st_size!=opened.st_size ||
        after.st_mtimespec.tv_sec!=opened.st_mtimespec.tv_sec || after.st_mtimespec.tv_nsec!=opened.st_mtimespec.tv_nsec ||
        lstat([parent fileSystemRepresentation],&parentAfter)!=0 || parentAfter.st_dev!=parentBefore.st_dev || parentAfter.st_ino!=parentBefore.st_ino ||
        pc_df_sync_parent_directory([destination fileSystemRepresentation])!=0 || pc_df_sync_parent_directory(directory)!=0) goto done;
    relative=[[@"99-Working/BinaryLab-User-Test/Returned-Evidence" stringByAppendingPathComponent:[folder lastPathComponent]] stringByAppendingPathComponent:name];
    status=0;
done:
    if (input>=0) close(input); if (output>=0) close(output);
    if (status!=0) {
        if (destination!=nil && lstat([parent fileSystemRepresentation],&parentAfter)==0 && parentAfter.st_dev==parentBefore.st_dev && parentAfter.st_ino==parentBefore.st_ino) {
            unlink([destination fileSystemRepresentation]); rmdir([[[destination stringByDeletingLastPathComponent] stringByStandardizingPath] fileSystemRepresentation]);
        }
        if (error!=NULL) *error=[NSError errorWithDomain:NSPOSIXErrorDomain code:(errno!=0 ? errno : EINVAL) userInfo:[NSDictionary dictionaryWithObject:@"The selected file could not be safely copied into the user-test workspace." forKey:NSLocalizedDescriptionKey]];
    }
    return relative;
}

- (void)chooseUserTestEvidenceFiles:(id)sender
{
    NSString *root=(_workspace!=nil?[[_workspace rootPath] stringByStandardizingPath]:nil); NSWindow *parent=[sender window];
    NSDictionary *selection=PCAgentSelection(_conductorPresenter,[_conductorPresenter taskPresentationSnapshot]);
    if (root==nil || parent==nil || selection==nil) { NSBeep(); return; }
    NSOpenPanel *panel=[NSOpenPanel openPanel]; [panel setCanChooseFiles:YES]; [panel setCanChooseDirectories:NO]; [panel setAllowsMultipleSelection:YES]; [panel setPrompt:@"Choose Evidence"];
    NSDictionary *context=[[NSDictionary alloc] initWithObjectsAndKeys:root,@"root",parent,@"parent",_conductorPresenter,@"presenter",selection,@"selection",nil];
    [panel beginSheetForDirectory:root file:nil types:nil modalForWindow:parent modalDelegate:self didEndSelector:@selector(userTestEvidencePanelDidEnd:returnCode:contextInfo:) contextInfo:context];
}

- (BOOL)w33EvidenceContextIsCurrent:(NSDictionary *)context
{
    id presenter=[context objectForKey:@"presenter"];
    NSDictionary *current=(presenter==(id)_conductorPresenter ? PCAgentSelection(_conductorPresenter,[_conductorPresenter taskPresentationSnapshot]) : nil);
    return (_userTestEvidenceLabel!=nil && presenter==(id)_conductorPresenter && [[context objectForKey:@"selection"] isEqual:current] && [[context objectForKey:@"root"] isEqual:[[_workspace rootPath] stringByStandardizingPath]]);
}

- (void)w33ApplyEvidenceContext:(NSDictionary *)context copyExternal:(BOOL)copy
{
    if (![self w33EvidenceContextIsCurrent:context]) return;
    NSMutableArray *kept=[NSMutableArray arrayWithArray:[context objectForKey:@"kept"]]; NSUInteger refused=0U; NSString *firstError=nil;
    if (copy) for (NSString *file in [context objectForKey:@"external"]) {
        NSError *error=nil; NSString *relative=[[self class] importUserTestEvidenceAtPath:file workspaceRoot:[context objectForKey:@"root"] error:&error];
        if (relative!=nil) [kept addObject:relative]; else { refused++; if (firstError==nil) firstError=([error localizedDescription] ?: @"Evidence could not be copied."); }
    }
    [_userTestEvidenceChoices setArray:kept];
    [_userTestEvidenceLabel setStringValue:(refused>0U ? [NSString stringWithFormat:@"%lu selected; %lu not copied",(unsigned long)[kept count],(unsigned long)refused] : [NSString stringWithFormat:@"%lu file(s) selected",(unsigned long)[kept count]])];
    [_userTestEvidenceLabel setToolTip:firstError]; if (refused>0U) NSBeep();
}

- (void)userTestEvidenceCopyDidEnd:(NSAlert *)alert returnCode:(NSInteger)code contextInfo:(void *)contextInfo
{
    NSDictionary *context=(NSDictionary *)contextInfo; [self w33ApplyEvidenceContext:context copyExternal:(code==NSAlertFirstButtonReturn)]; [context release];
}

- (void)userTestEvidencePanelDidEnd:(NSOpenPanel *)panel returnCode:(NSInteger)code contextInfo:(void *)contextInfo
{
    NSDictionary *context=(NSDictionary *)contextInfo;
    if (code==NSOKButton && [self w33EvidenceContextIsCurrent:context]) {
        NSString *root=[context objectForKey:@"root"], *canonical=[[[root stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
        NSString *prefix=([canonical hasSuffix:@"/"]?canonical:[canonical stringByAppendingString:@"/"]); NSMutableArray *kept=[NSMutableArray array], *external=[NSMutableArray array];
        for (NSString *path in [panel filenames]) { NSString *standard=[[[path stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath]; if ([standard hasPrefix:prefix]) [kept addObject:[standard substringFromIndex:[prefix length]]]; else [external addObject:path]; }
        NSMutableDictionary *next=[NSMutableDictionary dictionaryWithDictionary:context]; [next setObject:kept forKey:@"kept"]; [next setObject:external forKey:@"external"];
        if ([external count]>0U) {
            NSAlert *confirm=[[[NSAlert alloc] init] autorelease]; [confirm setMessageText:@"Copy Evidence into Workspace?"];
            [confirm setInformativeText:[NSString stringWithFormat:@"Copy %lu selected file(s) into the user-test workspace? The originals will not be changed.",(unsigned long)[external count]]];
            [confirm addButtonWithTitle:@"Copy Files"]; [confirm addButtonWithTitle:@"Cancel"]; [next setObject:confirm forKey:@"alert"];
            [confirm beginSheetModalForWindow:[context objectForKey:@"parent"] modalDelegate:self didEndSelector:@selector(userTestEvidenceCopyDidEnd:returnCode:contextInfo:) contextInfo:[next retain]];
        } else [self w33ApplyEvidenceContext:next copyExternal:NO];
    }
    [context release];
}

/* ---------------------------------------------------------------- BL-12 hook (restored 15 Dec from 8ef448a)
 * The ONE controller entry for a structured USER_TEST return captured from the user (D-16, R-3): {request_id,
 * outcome:PASS|FAIL|INCONCLUSIVE|BLOCKED|CANNOT_SUPPLY, evidence_files:[paths], note}.  The outcome question (Record Result…)
 * calls this method; the note is USER_INPUT and the conductor presenter routes it, the UI does not.  The conductor presenter
 * applies the result through its owner's kernel entry and resumes the retained task, with no model turn for the return itself.
 * A free-text report is NOT this: it is typed into the prompt like any message and reaches the model as USER_INPUT; the model
 * cannot record a human outcome (binary_lab_record_user_test_result only withdraws). */
- (BOOL)resumeAgentWithUserTestResult:(NSDictionary *)structuredResult
{
    if (_workspace == nil || _conductorPresenter == nil || ![structuredResult isKindOfClass:[NSDictionary class]]) {
        NSBeep();
        return NO;
    }
    if ([self agentOperationActive]) {
        NSBeep();
        [self appendAgentText:@"\nThe agent is already working.\n"];
        return NO;
    }
    {   NSString *mismatch=[self viewMismatchForTaskAction:@"continue it"];   /* owner, 12 Dec: the view decides the kind of task */
        if (mismatch!=nil) { [self w33ShowSendFailure:mismatch]; return NO; } }
    if (![self saveCurrentEditor]) return NO;

    [_conductorPresenter setPermissionMode:[self selectedPermissionMode]];

    [self setAgentControlsForRunningTask];   /* RC582 R10: the prompt stays usable for mid-run messages */

    [self appendAgentText:@"\n"];
    [self appendAgentSpeaker:@"Pantheon Code"
                     message:@"Applying the returned user-test result and resuming the retained task…"];

    NSDictionary *context = [NSDictionary dictionaryWithObjectsAndKeys:
        structuredResult, @"user_test_result",
        _conductorPresenter, @"presenter",
        _w59ResultMessage, @"w59_typed_message",   /* W59: window-side only; the presenter gets the result alone */
        nil];

    NSInvocationOperation *operation = [[[NSInvocationOperation alloc]
        initWithTarget:self
              selector:@selector(runAgentOperation:)
                object:context] autorelease];

    [self w60CancelCloseRetryRequest];   /* any new operation owns its own close: a retry Stop left is dropped (20-12, Astra) */
    [_agentQueue addOperation:operation];
    return YES;
}

/* Lay the bar out (owner, 15 Dec; Sol r4): buttons on the right, primary last, text on the left in one line or two.  When the
 * buttons leave the text under 160 points (a narrow conversation panel, or four buttons), the bar stacks: the text across the
 * top, the buttons below in right-aligned rows, so nothing overlaps and no button leaves the bar.  No file work here: it also
 * runs while the panes are being resized. */
- (void)w15LayoutActionBar
{
    NSButton *order[4]; NSUInteger i, row=0U, rows=1U, rowOf[4]; CGFloat width, x, total=0.0, xOf[4], textWidth, textHeight, height;
    NSAttributedString *formatted;
    if (_actionBanner == nil || _agentPanel == nil || [_actionBanner isHidden]) return;
    width=NSWidth([_agentPanel bounds]); formatted=[_actionBannerText attributedStringValue];
    order[0]=_actionResumeButton; order[1]=_actionReturnButton; order[2]=_actionOpenButton; order[3]=_actionStopButton;
    for (i=0; i<4U; i++) { rowOf[i]=0U; xOf[i]=0.0; if (![order[i] isHidden]) { [order[i] sizeToFit]; total+=NSWidth([order[i] frame])+6.0; } }
    if (width-18.0-total >= 160.0) {   /* one row: text beside the buttons */
        x=width-8.0;
        for (i=0; i<4U; i++) { if ([order[i] isHidden]) continue; x-=NSWidth([order[i] frame]); xOf[i]=x; x-=6.0; }
        textWidth=x-10.0;
        height=([formatted boundingRectWithSize:NSMakeSize(textWidth-4.0,1000.0) options:NSStringDrawingUsesLineFragmentOrigin].size.height>16.0 ? 44.0 : 30.0);
        textHeight=(height>30.0 ? 30.0 : 16.0);
        [_actionBannerText setFrame:NSMakeRect(10,(height>30.0 ? 6.0 : 7.0),textWidth,textHeight)];
        for (i=0; i<4U; i++) if (![order[i] isHidden]) [order[i] setFrameOrigin:NSMakePoint(xOf[i],floor((height-NSHeight([order[i] frame]))/2.0))];
    } else {   /* stacked: text across the top, buttons in rows below */
        x=width-8.0;
        for (i=0; i<4U; i++) {
            CGFloat w;
            if ([order[i] isHidden]) continue;
            w=NSWidth([order[i] frame]);
            if (x-w < 8.0 && x < width-8.0) { row++; x=width-8.0; }
            if (w > width-16.0) { w=MAX((CGFloat)20.0,width-16.0); [order[i] setFrameSize:NSMakeSize(w,NSHeight([order[i] frame]))]; }
            xOf[i]=x-w; rowOf[i]=row; x-=w+6.0;
        }
        rows=row+1U; textWidth=MAX((CGFloat)20.0,width-20.0);
        textHeight=([formatted boundingRectWithSize:NSMakeSize(textWidth-4.0,1000.0) options:NSStringDrawingUsesLineFragmentOrigin].size.height>16.0 ? 30.0 : 16.0);
        height=4.0+rows*26.0+2.0+textHeight+6.0;
        [_actionBannerText setFrame:NSMakeRect(10,4.0+rows*26.0+2.0,textWidth,textHeight)];
        for (i=0; i<4U; i++) if (![order[i] isHidden])
            [order[i] setFrameOrigin:NSMakePoint(xOf[i],4.0+(rows-1U-rowOf[i])*26.0+floor((26.0-NSHeight([order[i] frame]))/2.0))];
    }
    _actionBarHeight=height;
    [_actionBanner setFrame:NSMakeRect(0,NSHeight([_agentPanel bounds])-height,width,height)];
    [[_actionBannerText cell] setWraps:(textHeight>16.0)]; [[_actionBannerText cell] setTruncatesLastVisibleLine:YES];
    [[_actionBannerText cell] setLineBreakMode:(textHeight>16.0 ? NSLineBreakByWordWrapping : NSLineBreakByTruncatingTail)];
    [_actionBanner setNeedsDisplay:YES];
    {   NSRect frame=[_agentScroll frame]; frame.size.height=MAX(1.0,NSHeight([_agentPanel bounds])-frame.origin.y-height); [_agentScroll setFrame:frame]; }
}

/* The bar's own state (notice, folder, waiting test, Select Task, reopen flag) belongs to one presenter and goes with it. */
- (void)w15ClearActionBarState
{
    [_resultActionNotice release]; _resultActionNotice=nil; [_resultActionFolder release]; _resultActionFolder=nil;
    _resultTestOutstanding=NO; _actionSelectionRequired=NO; _recoveryNotice=NO;
}

/* The retained task's view, when it is not this one: the sentence Send itself would give (nil when the views agree or no task
 * is retained).  Display only; Send still decides. */
- (NSString *)w15RecoveryViewMismatch
{
    NSDictionary *snapshot=[_agentPresentationState objectForKey:@"_l16_snapshot"];
    id task=[snapshot objectForKey:@"task_identifier"]; BOOL coding;
    if (_conductorPresenter==nil || [_conductorPresenter recoverableTaskInfo]==nil || ![task isKindOfClass:[NSString class]] || [task length]==0U) return nil;
    coding=[[snapshot objectForKey:@"task_class"] isEqual:@"CODING"];
    if (coding == [_layoutMode isEqual:@"development"]) return nil;
    return (coding ? @"This workspace's task is a Development task. Switch to the Development view to carry it on."
                   : @"This workspace's task is an Investigation. Switch to the Investigation view to carry it on.");
}

- (NSInteger)requestActionAttention { return [NSApp requestUserAttention:NSInformationalRequest]; }
- (void)cancelActionAttention:(NSInteger)request { [NSApp cancelUserAttentionRequest:request]; }

- (void)refreshActionBanner
{
    if (_actionBanner == nil || _agentPanel == nil) return;
    NSDictionary *snapshot=[_agentPresentationState objectForKey:@"_l16_snapshot"];
    if (![snapshot isKindOfClass:[NSDictionary class]]) snapshot=nil;
    NSDictionary *canonical=[snapshot objectForKey:@"_l16_canonical"];
    if (![canonical isKindOfClass:[NSDictionary class]]) canonical=nil;
    NSDictionary *action=[canonical objectForKey:@"user_action"], *check=[canonical objectForKey:@"user_check"];
    id scientific=[canonical objectForKey:@"scientific"];
    id outstanding=([scientific isKindOfClass:[NSDictionary class]] ? [scientific objectForKey:@"outstanding_requests"] : nil);
    if (![outstanding isKindOfClass:[NSDictionary class]]) outstanding=nil;
    NSString *testRequest=[outstanding objectForKey:@"user_test_request"];
    if ((![testRequest isKindOfClass:[NSString class]] || [testRequest length]==0U) &&
        [_conductorPresenter respondsToSelector:@selector(outstandingUserTestRequestIdentifier)]) testRequest=[_conductorPresenter outstandingUserTestRequestIdentifier];
    NSString *acquisition=[outstanding objectForKey:@"evidence_request"];
    if ((![acquisition isKindOfClass:[NSString class]] || [acquisition length]==0U) && [action isKindOfClass:[NSDictionary class]] &&
        [[action objectForKey:@"requestIdentifier"] isKindOfClass:[NSString class]]) acquisition=[action objectForKey:@"requestIdentifier"];   /* W58 (Astra r1): the projection's own field */
    NSString *message=nil, *state=[canonical objectForKey:@"state_name"], *testFolder=nil, *waitKind=nil;
    if ([action isKindOfClass:[NSDictionary class]]) {
        BOOL pharos=NO;
        waitKind=@"action";
        if ([[action objectForKey:@"kind"] isEqual:@"EXTERNAL_EVIDENCE"]) { (void)[self w58PharosPacketForRequest:acquisition pharos:&pharos]; waitKind=(pharos ? @"pharos" : @"acquisition"); }
        message=[action objectForKey:@"message"];
        if (![message isKindOfClass:[NSString class]] || [message length]==0U) message=[canonical objectForKey:@"answer"];
        if (![message isKindOfClass:[NSString class]] || [message length]==0U) message=@"Action needed.";
    } else if ([check isKindOfClass:[NSDictionary class]]) {
        waitKind=@"check";
        message=[canonical objectForKey:@"answer"];
        if (![message isKindOfClass:[NSString class]] || [message length]==0U) message=[check objectForKey:@"instructions"];
        if (![message isKindOfClass:[NSString class]] || [message length]==0U) message=@"Waiting for your check.";
    } else if ([testRequest isKindOfClass:[NSString class]] && [testRequest length]>0U) {
        /* Owner, 15 Dec: the results go back in the test's folder; Record Result… then asks how the test went. */
        testFolder=[self userTestFolderForRequestIdentifier:testRequest]; waitKind=@"test";
        message=(testFolder!=nil ? [NSString stringWithFormat:@"Waiting for your test results. Put the Results folder back in %@, then click Record Result… and choose how the test went. A message you send asks the same question.",[testFolder lastPathComponent]]
                                 : @"Waiting for your test results. Put the Results folder back in the test's folder, then click Record Result… and choose how the test went. A message you send asks the same question.");
    }
    else if ([acquisition isKindOfClass:[NSString class]] && [acquisition length]>0U) {
        /* W58 (owner, 18 Dec): a Pharos request is an acquisition packet marked KEXT_FUNCTION_DECOMPILATION; say which, and what to do */
        BOOL pharos=NO; NSString *packet=[self w58PharosPacketForRequest:acquisition pharos:&pharos];
        waitKind=(pharos ? @"pharos" : @"acquisition");
        if (pharos) message=(packet!=nil ? [NSString stringWithFormat:@"Waiting for Pharos. Open the %@ folder in Pharos on the Apple Silicon Mac and click Analyse. When it shows Ready for return, copy the packet with its Results back into the same folder, then send Pantheon a message.",packet]
                                         : @"Waiting for Pharos. Open the request's folder in Pharos on the Apple Silicon Mac and click Analyse. When it shows Ready for return, copy the packet with its Results back into the same folder, then send Pantheon a message.");
        else message=(packet!=nil ? [NSString stringWithFormat:@"Waiting for an acquisition. Follow the instructions in the %@ folder, put its Results back in the same folder, then send Pantheon a message.",packet]
                                  : @"Waiting for an acquisition. Follow the packet's instructions, put its Results back in the packet's folder, then send Pantheon a message.");
    }
    else if ([[canonical objectForKey:@"user_action_required"] boolValue]) {
        id answer=[canonical objectForKey:@"answer"]; message=([answer isKindOfClass:[NSString class]] && [answer length]>0U ? answer : @"Action needed."); waitKind=@"action";
    }
    else if ([_resultActionNotice length]>0U &&
             !(_recoveryNotice && [state isEqual:@"WAITING"] && [_resultActionNotice hasPrefix:@"Waiting for you."] && [self w15RecoveryViewMismatch]==nil)) {
        /* a reopened task belongs to one view: in the other one the bar says where to carry it on (owner, 12 Dec rule) */
        NSString *mismatch=(_recoveryNotice ? [self w15RecoveryViewMismatch] : nil);
        message=(mismatch!=nil ? [([state isEqual:@"WAITING"] ? @"Waiting for you. " : ([_resultActionNotice hasPrefix:@"Ended by you."] ? @"Ended by you. " : @"Paused. ")) stringByAppendingString:mismatch] : _resultActionNotice);
    }
    else if ([_conductorPresenter hasPendingClose]) message=@"Paused. Investigation close is pending.";
    else if ([state isEqual:@"INTERRUPTED"]) message=@"Paused. The retained task was interrupted and needs recovery.";
    else if ([state isEqual:@"PAUSED"] && ![[canonical objectForKey:@"reason_name"] isEqual:@"USER_REQUESTED"]) {
        id detail=[canonical objectForKey:@"pause_detail"]; message=([detail isKindOfClass:[NSString class]] && [detail length]>0U ? detail : @"Paused. Review the task before continuing.");
        if ([message hasPrefix:@"ACTION NEEDED: "]) message=[message substringFromIndex:[@"ACTION NEEDED: " length]];
    }
    else if ([state isEqual:@"WAITING"]) {
        /* W58 (owner, 18 Dec): every authoritative wait says what it waits for, from the record's own dependencies (1 external
         * evidence, 2 user test, 3 local dialog: PCConductorUIAdapter.m).  With none, once the run is over, the wait is Pantheon's
         * reply waiting for yours (the 14 Dec direct-reply wait); while a run is still finishing nothing is claimed. */
        int kind=0; NSString *identifier=nil; id deps=[canonical objectForKey:@"dependencies"];
        if ([deps isKindOfClass:[NSArray class]]) for (id dep in deps)
            if ([dep isKindOfClass:[NSDictionary class]] && [[dep objectForKey:@"kind"] respondsToSelector:@selector(intValue)] && [[dep objectForKey:@"kind"] intValue]>=1 && [[dep objectForKey:@"kind"] intValue]<=3 && kind==0) {
                kind=[[dep objectForKey:@"kind"] intValue]; identifier=([[dep objectForKey:@"identifier"] isKindOfClass:[NSString class]] ? [dep objectForKey:@"identifier"] : nil);
            }
        if (kind==2) {
            testFolder=([identifier length]>0U ? [self userTestFolderForRequestIdentifier:identifier] : nil); waitKind=@"test";
            if ([identifier length]>0U) testRequest=identifier;   /* the record's own test identity: Record Result… shows for it */
            message=(testFolder!=nil ? [NSString stringWithFormat:@"Waiting for your test results. Put the Results folder back in %@, then click Record Result… and choose how the test went. A message you send asks the same question.",[testFolder lastPathComponent]]
                                     : @"Waiting for your test results. Put the Results folder back in the test's folder, then click Record Result… and choose how the test went. A message you send asks the same question.");
        } else if (kind==1) {
            BOOL pharos=NO; NSString *packet=([identifier length]>0U ? [self w58PharosPacketForRequest:identifier pharos:&pharos] : nil);
            waitKind=(pharos ? @"pharos" : @"acquisition");
            if (pharos) message=(packet!=nil ? [NSString stringWithFormat:@"Waiting for Pharos. Open the %@ folder in Pharos on the Apple Silicon Mac and click Analyse. When it shows Ready for return, copy the packet with its Results back into the same folder, then send Pantheon a message.",packet]
                                             : @"Waiting for Pharos. Open the request's folder in Pharos on the Apple Silicon Mac and click Analyse. When it shows Ready for return, copy the packet with its Results back into the same folder, then send Pantheon a message.");
            else message=(packet!=nil ? [NSString stringWithFormat:@"Waiting for an acquisition. Follow the instructions in the %@ folder, put its Results back in the same folder, then send Pantheon a message.",packet]
                                      : @"Waiting for an acquisition. Follow the packet's instructions, put its Results back in the packet's folder, then send Pantheon a message.");
        } else if (kind==3) {
            waitKind=@"dialog"; message=@"Waiting for you to finish a dialog on the Mac.";
        } else if (![self agentOperationActive]) {
            waitKind=@"reply"; message=@"Waiting for your reply. Answer in the message box below.";
        }
    }
    /* W58 (Astra r1): a reopened WAITING task says what it waits for; the reopen line stays only when the record names nothing yet */
    if ((![message isKindOfClass:[NSString class]] || [message length]==0U) && _recoveryNotice && [_resultActionNotice length]>0U) message=_resultActionNotice;
    BOOL visible=([message isKindOfClass:[NSString class]] && [message length]>0U);
    [_actionBanner setHidden:!visible];
    [_w58WaitKind release]; _w58WaitKind=(visible ? [(waitKind ?: @"notice") copy] : nil); [_w58WaitText release]; _w58WaitText=nil;
    NSMutableSet *keys=[NSMutableSet set];
    id taskValue=[snapshot objectForKey:@"task_identifier"];
    NSString *taskID=([taskValue isKindOfClass:[NSString class]] ? taskValue : @"");
    if ([action isKindOfClass:[NSDictionary class]] || [check isKindOfClass:[NSDictionary class]] || [[canonical objectForKey:@"user_action_required"] boolValue]) {
        id identity=([action isKindOfClass:[NSDictionary class]] ? [action objectForKey:@"identifier"] : nil);
        if (![identity isKindOfClass:[NSString class]] || [identity length]==0U) identity=([action isKindOfClass:[NSDictionary class]] ? [action objectForKey:@"folder"] : nil);
        if (![identity isKindOfClass:[NSString class]] || [identity length]==0U) identity=([check isKindOfClass:[NSDictionary class]] ? [check objectForKey:@"identifier"] : nil);
        if (![identity isKindOfClass:[NSString class]] || [identity length]==0U) identity=(message ?: @"");
        [keys addObject:[NSString stringWithFormat:@"action:%@:%@",taskID,identity]];
    }
    if ([testRequest isKindOfClass:[NSString class]] && [testRequest length]>0U) [keys addObject:[@"test:" stringByAppendingString:testRequest]];
    if ([acquisition isKindOfClass:[NSString class]] && [acquisition length]>0U && !([action isKindOfClass:[NSDictionary class]] && [[action objectForKey:@"kind"] isEqual:@"EXTERNAL_EVIDENCE"])) [keys addObject:[@"acquisition:" stringByAppendingString:acquisition]];
    if (visible && [keys count]==0U) [keys addObject:[@"notice:" stringByAppendingString:taskID]];
    NSMutableSet *newKeys=[NSMutableSet setWithSet:keys]; if (_lastActionKeys!=nil) [newKeys minusSet:_lastActionKeys];
    [[NSApp dockTile] setBadgeLabel:([keys count]>0U ? [NSString stringWithFormat:@"%lu",(unsigned long)[keys count]] : nil)];
    if ([newKeys count]>0U) { if (_attentionRequest>=0) [self cancelActionAttention:_attentionRequest]; _attentionRequest=[self requestActionAttention]; }
    else if ([keys count]==0U && _attentionRequest>=0) { [self cancelActionAttention:_attentionRequest]; _attentionRequest=-1; }
    [_lastActionKeys release]; _lastActionKeys=[keys copy];
    if (visible) {
        NSString *shown=message;
        BOOL testOutstanding=(_resultTestOutstanding || ([testRequest isKindOfClass:[NSString class]] && [testRequest length]>0U));
        BOOL testWaiting=(testOutstanding && ![action isKindOfClass:[NSDictionary class]] && ![check isKindOfClass:[NSDictionary class]]);   /* the test is the only thing waiting */
        if (![shown hasPrefix:@"Action needed."] && ![shown hasPrefix:@"Waiting for "] && ![shown hasPrefix:@"Paused."] && ![shown hasPrefix:@"Ended by you."])
            shown=[NSString stringWithFormat:@"%@ %@",([state isEqual:@"PAUSED"] || [state isEqual:@"INTERRUPTED"] ? @"Paused." : @"Action needed."),shown];
        shown=[[shown componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]] componentsJoinedByString:@" "];
        _w58WaitText=[shown copy];   /* W58: the page says what the bar says */
        NSDictionary *attrs=[NSDictionary dictionaryWithObjectsAndKeys:[NSFont systemFontOfSize:11.0],NSFontAttributeName,[NSColor colorWithCalibratedWhite:0.15 alpha:1.0],NSForegroundColorAttributeName,nil];
        NSMutableAttributedString *formatted=[[[NSMutableAttributedString alloc] initWithString:shown attributes:attrs] autorelease];
        NSRange first=[shown rangeOfString:@"."]; NSUInteger end=(first.location==NSNotFound ? [shown length] : first.location+1U);
        [formatted addAttribute:NSFontAttributeName value:[NSFont boldSystemFontOfSize:11.0] range:NSMakeRange(0,end)]; [_actionBannerText setAttributedStringValue:formatted];
        [_actionBannerText setToolTip:([message length]>0U ? message : nil)];
        id path=([action isKindOfClass:[NSDictionary class]] ? [action objectForKey:@"folder"] : nil);
        if (![path isKindOfClass:[NSString class]] || [path length]==0U) path=_resultActionFolder;
        if (![path isKindOfClass:[NSString class]] || [path length]==0U) path=[[_agentPresentationState objectForKey:@"_l16_link"] objectForKey:@"path"];
        if (![path isKindOfClass:[NSString class]] || [path length]==0U) path=testFolder;
        [_actionOpenButton setHidden:(![path isKindOfClass:[NSString class]] || [path length]==0U)];
        [_actionResumeButton setTitle:(_actionSelectionRequired ? ([_layoutMode isEqual:@"development"] ? @"Select Task" : @"Select Investigation") : @"Resume")];
        [_actionResumeButton setAction:(_actionSelectionRequired ? @selector(showTasksPane:) : @selector(runAgentPrompt:))];
        /* Owner, 16 Dec: while an investigation waits (ACQ, UTEST, Pharos or a reply) Send and Stop are the controls; there is
         * no Resume button.  Resume stays for PAUSED and INTERRUPTED. */
        [_actionResumeButton setHidden:(!_actionSelectionRequired && ([state isEqual:@"RUNNING"] || [state isEqual:@"ENDED"] || [state isEqual:@"WAITING"] || testWaiting))];
        [_actionResumeButton setEnabled:(_workspace!=nil && (_actionSelectionRequired || _conductorPresenter!=nil) && !_agentMessageInFlight)];
        /* Record Result… follows Task > Record Test Result… exactly (8ef448a rule) */
        [_actionReturnButton setHidden:!testOutstanding];
        [_actionReturnButton setEnabled:(_workspace!=nil && _conductorPresenter!=nil && [_conductorPresenter recoverableTaskInfo]!=nil && !_agentControlsBusy && ![self agentOperationActive])];
        [_actionStopButton setHidden:!([state isEqual:@"RUNNING"] || [_conductorPresenter hasPendingClose])];
        [_actionStopButton setEnabled:([[_agentQueue operations] count]>0U || [_conductorPresenter hasPendingClose] || [_buildManager hasUnsettledBuildOperation])];
        [self w15LayoutActionBar];
    }
    NSRect frame=[_agentScroll frame]; frame.size.height=MAX(1.0,NSHeight([_agentPanel bounds])-frame.origin.y-(visible ? _actionBarHeight : 0.0)); [_agentScroll setFrame:frame];
    /* W58 (owner, 18 Dec): the page learns what Pantheon waits for from this bar.  A run's end fills the bar without publishing
     * (the 18 Dec UTEST the page never showed), so a change of what is waiting is published once the current event is done; a
     * publication made in the meantime already carries it, and then nothing more is sent. */
    if ((_remoteObserverServer!=nil || _remoteLoopbackObserverServer!=nil) &&
        !((_w58WaitKind==_w58PublishedWaitKind || [_w58WaitKind isEqual:_w58PublishedWaitKind]) && (_w58WaitText==_w58PublishedWaitText || [_w58WaitText isEqual:_w58PublishedWaitText]))) {
        [NSObject cancelPreviousPerformRequestsWithTarget:self selector:@selector(w58PublishIfWaitChanged) object:nil];
        [self performSelector:@selector(w58PublishIfWaitChanged) withObject:nil afterDelay:0.0];
    }
}

/* W59 (Astra r1): the result a typed message went with was refused (for example no Results folder yet).  The message was never
 * sent, so it goes back in the message box, as typed, and the chat says so. */
- (void)w59RestoreTypedMessage:(NSString *)typed
{
    if (![typed isKindOfClass:[NSString class]] || [typed length]==0U) return;
    if ([[[_agentPromptField string] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] length]==0U) [_agentPromptField setString:typed];
    [self appendAgentStatus:@"The test result was not recorded, so your message was not sent. It is back in the message box."];
}

- (void)w59SendTypedMessageHeld
{
    if ([[[_agentPromptField string] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] length]==0U) return;
    _w59SendHeld=YES; [self runAgentPrompt:nil]; _w59SendHeld=NO;
}

/* W59 (owner, 18 Dec): a message held by a wait is not an error.  Say it is kept and what Pantheon is waiting for, in the bar's
 * words, instead of the conductor's own reason ("An owner-declared global dependency still prevents continuation."). */
- (NSString *)w59HeldMessageNotice:(NSString *)error
{
    if (![error isKindOfClass:[NSString class]] || [error rangeOfString:@"has not been presented"].location==NSNotFound) return nil;
    if ([_w58WaitKind isEqual:@"test"]) return @"Your message is kept. Pantheon reads nothing until your test result is recorded: click Record Result… (or Send) and choose how the test went.";
    if ([_w58WaitKind isEqual:@"pharos"] || [_w58WaitKind isEqual:@"acquisition"]) return [NSString stringWithFormat:@"Your message is kept and Pantheon reads it when the results return. %@",_w58WaitText];
    if ([_w58WaitText length]>0U) return [NSString stringWithFormat:@"Your message is kept. %@",_w58WaitText];
    return nil;
}

- (void)w58PublishIfWaitChanged
{
    if (_remoteObserverServer==nil && _remoteLoopbackObserverServer==nil) return;
    if ((_w58WaitKind==_w58PublishedWaitKind || [_w58WaitKind isEqual:_w58PublishedWaitKind]) && (_w58WaitText==_w58PublishedWaitText || [_w58WaitText isEqual:_w58PublishedWaitText])) return;
    [self publishRemoteObserverSnapshot];
}

/* W58: the outstanding request's packet folder, read only from its PACKET.plist (the Binary Lab writes it; this never does).
 * A Pharos request is the packet whose requestKind is KEXT_FUNCTION_DECOMPILATION.  Cached per request and folder date, since
 * the bar is refreshed on every layout. */
- (NSString *)w58PharosPacketForRequest:(NSString *)request pharos:(BOOL *)pharos
{
    NSString *root, *key, *name; NSDictionary *attributes; NSEnumerator *names;
    if (pharos!=NULL) *pharos=NO;
    if (![request isKindOfClass:[NSString class]] || [request length]==0U || _workspace==nil) return nil;
    root=[[_workspace rootPath] stringByAppendingPathComponent:@"99-Working/AcquisitionPackets"];
    attributes=[[NSFileManager defaultManager] attributesOfItemAtPath:root error:NULL];
    key=[NSString stringWithFormat:@"%@\n%@\n%@",request,root,[attributes objectForKey:NSFileModificationDate]];
    if (![key isEqual:_w58PacketKey]) {
        [_w58PacketKey release]; _w58PacketKey=[key copy]; [_w58PacketName release]; _w58PacketName=nil; _w58PacketPharos=NO;
        names=[[[NSFileManager defaultManager] contentsOfDirectoryAtPath:root error:NULL] objectEnumerator];
        while ((name=[names nextObject])!=nil) {
            NSString *plist=[[root stringByAppendingPathComponent:name] stringByAppendingPathComponent:@"PACKET.plist"];
            NSDictionary *size=[[NSFileManager defaultManager] attributesOfItemAtPath:plist error:NULL];
            NSDictionary *packet;
            if (![name hasPrefix:@"ACQ"] || size==nil || ![[size fileType] isEqual:NSFileTypeRegular] || [size fileSize]>1048576ULL) continue;
            packet=[NSDictionary dictionaryWithContentsOfFile:plist];
            if (![packet isKindOfClass:[NSDictionary class]] || ![[packet objectForKey:@"evidenceRequestIdentifier"] isEqual:request]) continue;
            _w58PacketName=[name copy]; _w58PacketPharos=[[packet objectForKey:@"requestKind"] isEqual:@"KEXT_FUNCTION_DECOMPILATION"];
            break;
        }
    }
    if (pharos!=NULL) *pharos=_w58PacketPharos;
    return _w58PacketName;
}

- (void)updateWindowTitle
{
    NSDictionary *snapshot=[_agentPresentationState objectForKey:@"_l16_snapshot"];
    NSDictionary *canonical=[snapshot objectForKey:@"_l16_canonical"];
    NSString *state=[canonical objectForKey:@"state_name"];
    NSString *phrase=@"Idle";
    if ([state isEqual:@"RUNNING"]) phrase=@"Working";
    else if ([state isEqual:@"WAITING"]) phrase=@"Waiting for you";
    else if ([state isEqual:@"PAUSED"] || [state isEqual:@"INTERRUPTED"]) phrase=@"Paused";
    else if ([state isEqual:@"ENDED"]) phrase=@"Ended";
    NSString *workspace=(_workspace != nil ? [_workspace displayName] : @"No Workspace");
    if (![workspace isKindOfClass:[NSString class]] || [workspace length]==0U) workspace=@"No Workspace";
    [[self window] setTitle:[NSString stringWithFormat:@"Pantheon Code — %@ — %@ — %@",workspace,([_layoutMode isEqual:@"development"] ? @"Development" : @"Investigation"),phrase]];
}

- (void)updateRetainedTaskKind
{
    NSDictionary *snapshot = [_agentPresentationState objectForKey:@"_l16_snapshot"];
    id identifier = [snapshot objectForKey:@"task_identifier"];
    BOOL retained = [identifier isKindOfClass:[NSString class]] && [identifier length] > 0U;
    BOOL coding = [[snapshot objectForKey:@"task_class"] isEqual:@"CODING"];
    if (!_layoutOverridden) {
        /* 15 Dec (typing lag): look for a project once per opened workspace, not on every render. */
        if (_projectHintWorkspace != _workspace) {
            [_projectHintWorkspace release]; _projectHintWorkspace = [_workspace retain];
            _projectHintPresent = (_workspace != nil && [[_workspace firstXcodeProjectPath] length] > 0U);
        }
        BOOL development = (retained ? coding : (_workspace != nil && _projectHintPresent));
        NSString *wanted = (development ? @"development" : @"investigation");
        if (![_layoutMode isEqual:wanted]) [self setLayoutMode:wanted userOverride:NO];
    }
    if (retained) {
    }
    [self updateWindowTitle];
}

- (void)renderAgentPresentation
{
    if (_agentTextView == nil || _agentPresentationState == nil) return;
    /* D17-07 (UI-01): the displayed state is the canonical execution state only. */
    NSDictionary *canonicalView = [self canonicalPresentationValues];
    NSString *state = [canonicalView objectForKey:@"execution_state"];
    if (![state isKindOfClass:[NSString class]] || [state length] == 0U) state = @"PREFLIGHT";
    NSString *activity = [_agentPresentationState objectForKey:@"current_activity"];
    NSString *activityDestination=[PCConductorUIAdapter destinationForActivity:activity];
    if ([activityDestination isEqual:@"diagnostics"] || [activityDestination isEqual:@"status"]) activity=nil;
    NSDictionary *presentation = ([_agentPresentationState objectForKey:@"_l16_snapshot"] ?: [NSDictionary dictionary]);
    BOOL coding=[[presentation objectForKey:@"task_class"] isEqual:@"CODING"];
    if ([presentation objectForKey:@"review_reporting_state"]!=nil || ([[presentation objectForKey:@"task_class"] isKindOfClass:[NSString class]] && !coding))
        [self w42ShowReportedFindings:presentation];   /* a snapshot that has not read the findings keeps what is shown (a restart's) */
    [self updateRetainedTaskKind];
    [self updateAgentAvailability];
    [self refreshActionBanner];
    [self refreshStatusBar];
    [self investigationViewStateChanged:NO];
    NSFont *body = [NSFont systemFontOfSize:11.0];
    NSFont *bold = [NSFont boldSystemFontOfSize:11.0];
    NSDictionary *bodyAttrs = [NSDictionary dictionaryWithObjectsAndKeys:body,NSFontAttributeName,[NSColor controlTextColor],NSForegroundColorAttributeName,nil];
    NSDictionary *boldAttrs = [NSDictionary dictionaryWithObjectsAndKeys:bold,NSFontAttributeName,[NSColor controlTextColor],NSForegroundColorAttributeName,nil];
    NSMutableAttributedString *out = [[[NSMutableAttributedString alloc] init] autorelease];
    /* 12 Dec (owner): the engineering dashboard (state, prompt modes, progress, owner projection) is gone from the
     * conversation; state lives in the title bar, banner and status bar, as in the approved mockups. */
    if (coding) {
        /* 12 Dec (owner): no Objective (the request is the "You" message below) and no "Now:" (the status bar says it). */
        NSMutableString *overview=[NSMutableString string];
        NSString *taskIdentifier=[presentation objectForKey:@"task_identifier"];
        if ([taskIdentifier isKindOfClass:[NSString class]] && [taskIdentifier isEqual:[_changeLedger currentTaskIdentifier]]) {
            NSArray *edits=[[_changeLedger taskChangesProjectionIncludingDiffs:NO] objectForKey:@"edits"]; NSMutableSet *files=[NSMutableSet set];
            for (NSDictionary *edit in edits) if ([[edit objectForKey:@"active"] boolValue] && [[edit objectForKey:@"path"] isKindOfClass:[NSString class]]) [files addObject:[edit objectForKey:@"path"]];
            if ([files count]>0U) [overview appendFormat:@"Changes (%lu): %@\n",(unsigned long)[files count],[[[files allObjects] sortedArrayUsingSelector:@selector(compare:)] componentsJoinedByString:@", "]];
        }
        NSDictionary *build=[presentation objectForKey:@"latest_build_result"];
        if ([build isKindOfClass:[NSDictionary class]] && [build objectForKey:@"build_succeeded"]!=nil) [overview appendFormat:@"Last build: %@\n",[[build objectForKey:@"build_succeeded"] boolValue]?@"Succeeded":@"Failed"];
        if (![_actionBanner isHidden] && [[_actionBannerText stringValue] length]>0U) [overview appendFormat:@"Outstanding: %@\n",[_actionBannerText stringValue]];
        if ([overview length]>0U) {
            [out appendAttributedString:[[[NSAttributedString alloc] initWithString:@"Task overview\n" attributes:boldAttrs] autorelease]];
            [out appendAttributedString:[[[NSAttributedString alloc] initWithString:[overview stringByAppendingString:@"\n"] attributes:bodyAttrs] autorelease]];
        }
    }


    NSDictionary *currentAction=[[[ _agentPresentationState objectForKey:@"_l16_snapshot"] objectForKey:@"_l16_canonical"] objectForKey:@"user_action"];
    NSDictionary *link=[_agentPresentationState objectForKey:@"_l16_link"];
    NSDictionary *selection=PCAgentSelection(_conductorPresenter,presentation);
    NSString *retainedPath=([[link objectForKey:@"selection"] isEqual:selection] ? [link objectForKey:@"path"] : nil);
    BOOL acquisitionPath=[retainedPath hasPrefix:@"99-Working/AcquisitionPackets/"];
    BOOL currentAcquisition=[[currentAction objectForKey:@"kind"] isEqual:@"EXTERNAL_EVIDENCE"];
    NSString *offeredPath=(currentAcquisition ? [currentAction objectForKey:@"folder"] : (acquisitionPath ? nil : retainedPath));
    if (selection!=nil && [offeredPath isKindOfClass:[NSString class]] && [offeredPath length] > 0U && [self safeInterventionDirectoryForRelativePath:offeredPath] != nil) {
        NSString *label=(currentAcquisition ? @"Open Acquisition Folder" : ([[link objectForKey:@"label"] length]>0U?[link objectForKey:@"label"]:@"Open Intervention Folder"));
        NSDictionary *linkAttrs=[NSDictionary dictionaryWithObjectsAndKeys:body,NSFontAttributeName,PCAgentSuggestionColor(),NSForegroundColorAttributeName,[NSNumber numberWithInt:NSSingleUnderlineStyle],NSUnderlineStyleAttributeName,PCAgentWorkspaceFolderLinkURL(offeredPath),NSLinkAttributeName,selection,PCAgentLinkSelectionAttributeName,nil];
        [out appendAttributedString:[[[NSAttributedString alloc] initWithString:@"\nGenerated artefacts\n" attributes:boldAttrs] autorelease]];
        [out appendAttributedString:[[[NSAttributedString alloc] initWithString:[NSString stringWithFormat:@"%@\n",label] attributes:linkAttrs] autorelease]];
    }
    /* Rev5 (Haiku W1-07-001): the presentation block is a marked header at the top of the agent view, not the whole view.  Before,
     * setAttributedString: replaced everything every 10 s and after each activity, so the transcript - including the final answer
     * appended by appendAgentAnswer: - vanished within seconds.  Only the marked range is replaced; the transcript below stays. */
    if ([out length]>0U) [out appendAttributedString:[[[NSAttributedString alloc] initWithString:@"\n" attributes:bodyAttrs] autorelease]];
    [out addAttribute:PCAgentPresentationBlockAttributeName value:[NSNumber numberWithBool:YES] range:NSMakeRange(0, [out length])];
    {
        NSTextStorage *storage = [_agentTextView textStorage];
        NSRect visibleRect = [_agentTextView visibleRect];
        NSRect textBounds = [_agentTextView bounds];
        BOOL atBottom = (NSMaxY(visibleRect) >= (NSMaxY(textBounds) - 4.0));
        NSRange block = NSMakeRange(0, 0);
        BOOL hadBlock = NO;
        /* 19 Dec (G5 Working-stage lag): this runs for every activity.  The block's range is measured only when index 0
         * carries the block: asked of a transcript without one, the longest "absent" range is the whole transcript, walked
         * on the main thread each time.  An unchanged block (an Investigation's is usually empty) is not edited, because
         * an edit at index 0 invalidates the whole transcript's layout and the scroll below then lays it all out again. */
        if ([storage length] > 0U && [storage attribute:PCAgentPresentationBlockAttributeName atIndex:0 effectiveRange:NULL] != nil &&
            [storage attribute:PCAgentPresentationBlockAttributeName atIndex:0 longestEffectiveRange:&block
                       inRange:NSMakeRange(0, [storage length])] != nil)
            hadBlock = YES;
        else block = NSMakeRange(0, 0);
        if (block.length == [out length] && (block.length == 0U || [[storage attributedSubstringFromRange:block] isEqualToAttributedString:out]))
            return;
        /* 13 Dec (owner): while a task ran, every refresh jumped the reader to the top (to their own prompt): an empty
         * block counted as "no block yet", which scrolled to the top.  Now the newest text stays in view for a reader at
         * the bottom; anyone reading higher up keeps the same text in view however the block above changes size. */
        NSLayoutManager *layout=[_agentTextView layoutManager]; NSTextContainer *container=[_agentTextView textContainer];
        NSClipView *clip=[_agentScroll contentView]; NSPoint origin=[clip bounds].origin;
        NSUInteger anchor=NSNotFound; CGFloat anchorY=0.0;
        if (!atBottom && [storage length]>NSMaxRange(block)) {
            NSUInteger glyph=[layout glyphIndexForPoint:NSMakePoint(0.0,origin.y-[_agentTextView textContainerOrigin].y) inTextContainer:container];
            NSUInteger character=[layout characterIndexForGlyphAtIndex:glyph];
            if (character>=NSMaxRange(block) && character<[storage length]) { anchor=character; anchorY=[layout boundingRectForGlyphRange:NSMakeRange(glyph,1U) inTextContainer:container].origin.y; }
        }
        [storage replaceCharactersInRange:block withAttributedString:out];
        if (atBottom && [storage length] > [out length]) [_agentTextView scrollRangeToVisible:NSMakeRange([storage length], 0)];
        else if (anchor!=NSNotFound) {
            NSUInteger moved=anchor-NSMaxRange(block)+[out length];
            [layout ensureLayoutForTextContainer:container];
            NSUInteger glyph=[layout glyphIndexForCharacterAtIndex:moved];
            origin.y+=[layout boundingRectForGlyphRange:NSMakeRange(glyph,1U) inTextContainer:container].origin.y-anchorY;
            [clip scrollToPoint:origin]; [_agentScroll reflectScrolledClipView:clip];
        }
    }
}

- (NSString *)w33VisibleTaskKey
{
    NSDictionary *snapshot=[_agentPresentationState objectForKey:@"_l16_snapshot"], *history=[snapshot objectForKey:@"_l16_history"];
    NSString *task=[snapshot objectForKey:@"task_identifier"], *path=[history objectForKey:@"path"];
    if (![task isKindOfClass:[NSString class]] || [task length]==0U || ![path isKindOfClass:[NSString class]] || [history objectForKey:@"device"]==nil || [history objectForKey:@"inode"]==nil) return nil;
    return [NSString stringWithFormat:@"%@|%@|%@|%@",path,[history objectForKey:@"device"],[history objectForKey:@"inode"],task];
}

- (void)w33RememberVisibleTask
{
    NSString *key=[self w33VisibleTaskKey]; if (key==nil) return;
    NSUserDefaults *defaults=[NSUserDefaults standardUserDefaults]; NSDictionary *old=[defaults dictionaryForKey:@"PantheonCode.W33.LastVisible"];
    NSMutableDictionary *times=[NSMutableDictionary dictionaryWithDictionary:(old!=nil?old:[NSDictionary dictionary])];
    [times setObject:[NSDate date] forKey:key]; [defaults setObject:times forKey:@"PantheonCode.W33.LastVisible"];
}

- (void)w33InsertReturnMarker
{
    NSString *key=[self w33VisibleTaskKey]; if (key==nil) return;
    NSDate *last=[[[NSUserDefaults standardUserDefaults] dictionaryForKey:@"PantheonCode.W33.LastVisible"] objectForKey:key];
    if (![last isKindOfClass:[NSDate class]]) return;
    NSTextStorage *storage=[_agentTextView textStorage]; NSUInteger offset=0U, first=NSNotFound, runs=0U, findings=0U, answers=0U;
    NSMutableSet *seen=[NSMutableSet set];
    while (offset<[storage length]) {
        NSRange range; NSDictionary *attrs=[storage attributesAtIndex:offset longestEffectiveRange:&range inRange:NSMakeRange(offset,[storage length]-offset)];
        NSDate *time=[attrs objectForKey:@"PCW33EventTime"]; NSString *eventKey=[attrs objectForKey:@"PCW33TaskKey"];
        if ([eventKey isEqual:key] && [time isKindOfClass:[NSDate class]] && [time compare:last]==NSOrderedDescending) {
            if (first==NSNotFound) first=range.location;
            NSString *kind=[attrs objectForKey:@"PCW33EventKind"], *eventID=[attrs objectForKey:@"PCW33EventID"];
            if (eventID!=nil && ![seen containsObject:eventID]) {
                [seen addObject:eventID];
                if ([kind isEqual:@"run"]) runs++; else if ([kind isEqual:@"finding"]) findings++; else if ([kind isEqual:@"answer"]) answers++;
            }
        }
        if (range.length==0U) break; offset=NSMaxRange(range);
    }
    if (first==NSNotFound) return;
    NSDateFormatter *clock=[[[NSDateFormatter alloc] init] autorelease]; [clock setDateFormat:@"HH:mm"];
    NSString *state=[[[ _agentPresentationState objectForKey:@"_l16_snapshot"] objectForKey:@"_l16_canonical"] objectForKey:@"state_name"];
    if (![state isEqual:@"RUNNING"] && ![state isEqual:@"WAITING"]) return;
    NSString *marker=[NSString stringWithFormat:@"NEW SINCE YOU LAST VIEWED THIS TASK (%@) — %lu runs · %lu findings · %lu answers · %@\n",[clock stringFromDate:last],(unsigned long)runs,(unsigned long)findings,(unsigned long)answers,([state isEqual:@"RUNNING"]?@"working":@"waiting for you")];
    NSDictionary *markerAttributes=[NSDictionary dictionaryWithObjectsAndKeys:[NSFont systemFontOfSize:11.0],NSFontAttributeName,PCW33RGB(0xB0421AU),NSForegroundColorAttributeName,nil];
    [storage insertAttributedString:[[[NSAttributedString alloc] initWithString:marker attributes:markerAttributes] autorelease] atIndex:first];
    [self w33RememberVisibleTask];
}

- (void)windowDidResignKey:(NSNotification *)notification { if ([notification object]==[self window]) [self w33RememberVisibleTask]; }
- (void)windowDidBecomeKey:(NSNotification *)notification { if ([notification object]==[self window]) [self w33InsertReturnMarker]; }

- (void)setNewMessageButtonShown:(BOOL)shown
{
    if ([_newMessageButton isHidden]!=shown) return;
    [_newMessageButton setHidden:!shown]; [self resizeComposer];
}

- (void)showNewestAgentMessage:(id)sender
{
    [_agentTextView scrollRangeToVisible:NSMakeRange([[[_agentTextView textStorage] string] length],0)];
    [self setNewMessageButtonShown:NO];
}

/* Scrolling down to the newest text yourself also dismisses New message. */
- (void)agentTranscriptScrolled:(NSNotification *)notification
{
    (void)notification;
    if ([_newMessageButton isHidden]) return;
    if (NSMaxY([[_agentScroll contentView] bounds])>=NSMaxY([[_agentScroll documentView] frame])-4.0) [self setNewMessageButtonShown:NO];
}

- (void)w34ChangeTextSize:(NSInteger)delta
{
    BOOL editor=([[self window] firstResponder]==_editorTextView);
    NSString *key=(editor ? @"PantheonCode.EditorTextSize" : @"PantheonCode.ConversationTextSize");
    CGFloat old=PCW34TextSize(key,editor ? 11.0 : 13.0), next=MAX(11.0,MIN(20.0,old+(CGFloat)delta));
    if (next==old) return;
    NSTextView *view=(editor ? _editorTextView : _agentTextView);
    NSScrollView *scroll=[view enclosingScrollView]; NSClipView *clip=[scroll contentView];
    NSPoint origin=[clip bounds].origin; NSRange selection=[view selectedRange];
    NSLayoutManager *layout=[view layoutManager]; NSTextContainer *container=[view textContainer];
    NSUInteger glyph=0U; CGFloat oldY=0.0;
    if ([[view textStorage] length]>0U) { NSPoint point=NSMakePoint(origin.x,origin.y-[view textContainerOrigin].y); glyph=[layout glyphIndexForPoint:point inTextContainer:container]; oldY=[layout boundingRectForGlyphRange:NSMakeRange(glyph,1U) inTextContainer:container].origin.y; }
    if (editor) [view setFont:[[NSFontManager sharedFontManager] convertFont:[view font] toSize:next]];
    else PCW34ScaleFonts([view textStorage],next/old);
    [[NSUserDefaults standardUserDefaults] setFloat:next forKey:key]; [[NSUserDefaults standardUserDefaults] synchronize];
    [layout ensureLayoutForTextContainer:container];
    if ([[view textStorage] length]>0U && glyph<[layout numberOfGlyphs]) origin.y += [layout boundingRectForGlyphRange:NSMakeRange(glyph,1U) inTextContainer:container].origin.y-oldY;
    if (!NSEqualRanges([view selectedRange],selection)) [view setSelectedRange:selection];
    [clip scrollToPoint:origin]; [scroll reflectScrolledClipView:clip];
}

- (void)appendAgentAttributedString:(NSAttributedString *)text
{
    if (text == nil) return;
    NSClipView *clip=[_agentScroll contentView];
    NSRect visible=[clip bounds];
    CGFloat bottom=NSMaxY([[_agentScroll documentView] frame]);
    BOOL following=(NSMaxY(visible)>=bottom-4.0);
    NSTextStorage *storage=[_agentTextView textStorage];
    NSMutableAttributedString *event=[[[NSMutableAttributedString alloc] initWithAttributedString:text] autorelease];
    if ([event length]>0U && ([event attribute:PCConversationRoleAttribute atIndex:0 effectiveRange:NULL]!=nil || [event attribute:@"PCW33LiveRun" atIndex:0 effectiveRange:NULL]!=nil || [event attribute:PCW33FindingAttribute atIndex:0 effectiveRange:NULL]!=nil || [event attribute:@"PCW39RunCards" atIndex:0 effectiveRange:NULL]!=nil)) {
        /* Each card gets breathing room above it and its text is kept off the card edge. */
        PCConversationIndentBlock(event);
        if ([storage length]>0U) [storage appendAttributedString:[[[NSAttributedString alloc] initWithString:@"\n" attributes:[NSDictionary dictionaryWithObject:[NSFont systemFontOfSize:9.0] forKey:NSFontAttributeName]] autorelease]];
    }
    PCW34ScaleFonts(event, PCW34TextSize(@"PantheonCode.ConversationTextSize",13.0)/13.0);
    NSString *taskKey=[self w33VisibleTaskKey];
    if ([event length]>0U && taskKey!=nil) {
        [event addAttribute:@"PCW33TaskKey" value:taskKey range:NSMakeRange(0,[event length])];
        [event addAttribute:@"PCW33EventTime" value:[NSDate date] range:NSMakeRange(0,[event length])];
        [event addAttribute:@"PCW33EventID" value:[[NSProcessInfo processInfo] globallyUniqueString] range:NSMakeRange(0,[event length])];
        id role=[event attribute:PCConversationRoleAttribute atIndex:0 effectiveRange:NULL];
        if ([role isEqual:@"Pantheon"]) [event addAttribute:@"PCW33EventKind" value:@"answer" range:NSMakeRange(0,[event length])];
        else if ([event attribute:@"PCW33LiveRun" atIndex:0 effectiveRange:NULL]!=nil) [event addAttribute:@"PCW33EventKind" value:@"run" range:NSMakeRange(0,[event length])];
    }
    [storage appendAttributedString:event];
    if (following) [self showNewestAgentMessage:nil];
    else [self setNewMessageButtonShown:YES];
}

- (NSString *)safeInterventionDirectoryForRelativePath:(NSString *)relativePath
{
    if (_workspace == nil || ![relativePath isKindOfClass:[NSString class]] ||
        [relativePath length] == 0 || [relativePath hasPrefix:@"/"])
        return nil;

    NSString *standard = [relativePath stringByStandardizingPath];
    if ([standard isEqualToString:@"."] || [standard isEqualToString:@".."] ||
        [standard hasPrefix:@"../"])
        return nil;

    BOOL allowed = ([standard isEqualToString:@"99-Working/AcquisitionPackets"] ||
        [standard hasPrefix:@"99-Working/AcquisitionPackets/"] ||
        [standard isEqualToString:@"99-Working/BinaryLab-User-Test"] ||
        [standard hasPrefix:@"99-Working/BinaryLab-User-Test/"]);
    if (!allowed) return nil;

    NSString *root = [[_workspace rootPath] stringByStandardizingPath];
    NSString *absolute = [[root stringByAppendingPathComponent:standard] stringByStandardizingPath];
    NSString *prefix = [root hasSuffix:@"/"] ? root : [root stringByAppendingString:@"/"];
    if (![absolute hasPrefix:prefix]) return nil;

    NSArray *components = [standard pathComponents];
    NSString *cursor = root;
    NSEnumerator *enumerator = [components objectEnumerator];
    NSString *component = nil;
    while ((component = [enumerator nextObject]) != nil) {
        cursor = [cursor stringByAppendingPathComponent:component];
        NSDictionary *attrs = [[NSFileManager defaultManager] attributesOfItemAtPath:cursor error:NULL];
        if (attrs == nil) return nil;
        if ([[attrs objectForKey:NSFileType] isEqualToString:NSFileTypeSymbolicLink]) return nil;
    }

    BOOL isDirectory = NO;
    if (![[NSFileManager defaultManager] fileExistsAtPath:absolute isDirectory:&isDirectory] || !isDirectory)
        return nil;
    return absolute;
}

- (NSString *)normalizedAgentInterventionRelativePath:(NSString *)candidatePath
{
    if (_workspace == nil || ![candidatePath isKindOfClass:[NSString class]] ||
        [candidatePath length] == 0U)
        return nil;

    NSString *candidate = [candidatePath stringByStandardizingPath];
    NSString *relative = candidate;

    if ([candidate isAbsolutePath]) {
        NSString *root = [[_workspace rootPath] stringByStandardizingPath];
        NSString *prefix = [root hasSuffix:@"/"] ? root : [root stringByAppendingString:@"/"];
        if (![candidate hasPrefix:prefix])
            return nil;
        relative = [candidate substringFromIndex:[prefix length]];
    }

    relative = [relative stringByStandardizingPath];
    if ([self safeInterventionDirectoryForRelativePath:relative] == nil)
        return nil;
    return relative;
}

- (void)appendAgentInterventionFolderLink:(NSString *)relativePath label:(NSString *)label
{
    NSString *normalizedRelativePath =
        [self normalizedAgentInterventionRelativePath:relativePath];
    NSDictionary *selection;
    if (normalizedRelativePath == nil)
        return;

    if (![label isKindOfClass:[NSString class]] || [label length] == 0)
        label = @"Open Intervention Folder";
    selection=PCAgentSelection(_conductorPresenter,[_agentPresentationState objectForKey:@"_l16_snapshot"]);
    if (selection==nil) return;
    [_agentPresentationState setObject:[NSDictionary dictionaryWithObjectsAndKeys:normalizedRelativePath,@"path",label,@"label",selection,@"selection",nil] forKey:@"_l16_link"];
    [_agentInterventionRelativePath release];
    _agentInterventionRelativePath = [normalizedRelativePath copy];
    [_agentInterventionLabel release];
    _agentInterventionLabel = [label copy];

    NSFont *bodyFont = [NSFont systemFontOfSize:13.0];
    NSString *linkURL = PCAgentWorkspaceFolderLinkURL(normalizedRelativePath);
    NSMutableAttributedString *output = [[[NSMutableAttributedString alloc] init] autorelease];
    [output appendAttributedString:[[[NSAttributedString alloc]
        initWithString:[NSString stringWithFormat:@"\n%@\n", label]
        attributes:[NSDictionary dictionaryWithObjectsAndKeys:
            bodyFont, NSFontAttributeName,
            PCW33RGB(0x1D55B3U), NSForegroundColorAttributeName,
            [NSNumber numberWithInt:NSSingleUnderlineStyle], NSUnderlineStyleAttributeName,
            linkURL, NSLinkAttributeName,
            selection, PCAgentLinkSelectionAttributeName,
            nil]] autorelease]];
    if ([normalizedRelativePath hasPrefix:@"99-Working/AcquisitionPackets/"]) {
        NSDictionary *historyAttributes=[NSDictionary dictionaryWithObjectsAndKeys:bodyFont,NSFontAttributeName,PCAgentSuggestionColor(),NSForegroundColorAttributeName,nil];
        [output setAttributedString:[[[NSAttributedString alloc] initWithString:[NSString stringWithFormat:@"\nAcquisition folder: %@\n",normalizedRelativePath] attributes:historyAttributes] autorelease]];
    }
    [self appendAgentAttributedString:output];
}

/* Owner, 15 Dec: in Pantheon's replies, a workspace folder path (99-Working/…), a test folder name (TEST-…), an acquisition
 * packet (ACQ…) or a user-test request (UTEST-…) becomes a link that shows the folder in Finder.  Only names that resolve to a
 * real folder through safeInterventionDirectoryForRelativePath (the user-test and acquisition folders, no symbolic links,
 * nothing outside the workspace) are linked; the click checks again.  Leopard has no NSRegularExpression: the words are
 * scanned by hand. */
- (NSString *)w15WorkspaceFolderForName:(NSString *)token
{
    NSString *relative=nil; NSCharacterSet *plain=[NSCharacterSet characterSetWithCharactersInString:@"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_."];
    if ([token length]<5U || [token length]>240U) return nil;
    if ([token hasPrefix:@"99-Working/"]) relative=[token stringByStandardizingPath];
    else if ([[token stringByTrimmingCharactersInSet:plain] length]!=0U || [token rangeOfString:@".."].location!=NSNotFound) return nil;
    else if ([token hasPrefix:@"UTEST-"]) return [self userTestFolderForRequestIdentifier:token];
    else if ([token hasPrefix:@"TEST-"]) relative=[@"99-Working/BinaryLab-User-Test" stringByAppendingPathComponent:token];
    else if ([token hasPrefix:@"ACQ"] && [token rangeOfString:@"-"].location!=NSNotFound) relative=[@"99-Working/AcquisitionPackets" stringByAppendingPathComponent:token];
    if (relative==nil) return nil;
    if ([self safeInterventionDirectoryForRelativePath:relative]!=nil) return relative;
    relative=[relative stringByDeletingLastPathComponent];   /* a file inside one: its folder */
    return ([token hasPrefix:@"99-Working/"] && [self safeInterventionDirectoryForRelativePath:relative]!=nil ? relative : nil);
}

- (void)w15LinkWorkspaceNamesIn:(NSMutableAttributedString *)text
{
    NSString *string=[text string]; NSUInteger at=0U, length=[string length], links=0U;
    NSCharacterSet *breaks=[NSCharacterSet characterSetWithCharactersInString:@" \t\n\r()[]{}<>\"'`,;|*"];
    NSCharacterSet *trailing=[NSCharacterSet characterSetWithCharactersInString:@".:;,!?"];
    if (_workspace==nil) return;
    while (at<length && links<40U) {
        NSRange stop=[string rangeOfCharacterFromSet:breaks options:0 range:NSMakeRange(at,length-at)];
        NSUInteger end=(stop.location==NSNotFound ? length : stop.location);
        if (end>at) {
            NSRange word=NSMakeRange(at,end-at); NSString *token;
            while (word.length>0U && [trailing characterIsMember:[string characterAtIndex:NSMaxRange(word)-1U]]) word.length--;
            token=[string substringWithRange:word];
            if (word.length>=5U && ([token hasPrefix:@"99-Working/"] || [token hasPrefix:@"TEST-"] || [token hasPrefix:@"ACQ"] || [token hasPrefix:@"UTEST-"]) &&
                [self w15RangeHasNoLink:word in:text]) {
                NSString *folder=[self w15WorkspaceFolderForName:token];
                if (folder!=nil) {
                    NSString *escaped=[(NSString *)CFURLCreateStringByAddingPercentEscapes(NULL,(CFStringRef)folder,NULL,CFSTR("?&=#%+ "),kCFStringEncodingUTF8) autorelease];
                    [text addAttribute:NSLinkAttributeName value:[@"pantheoncode://reveal?path=" stringByAppendingString:escaped] range:word];
                    [text addAttribute:NSForegroundColorAttributeName value:PCW33RGB(0x1D55B3U) range:word];
                    [text addAttribute:NSToolTipAttributeName value:[NSString stringWithFormat:@"Show %@ in Finder",folder] range:word];
                    links++;
                }
            }
        }
        at=end+1U;
    }
}

/* Folded text: when longer than limit, the first part (cut at a line or word) and a "Show …" link that opens it in
 * place; "Show less" folds it again.  The full text is kept in the attribute, so nothing is lost. */
- (NSAttributedString *)w15FoldedText:(NSString *)full attributes:(NSDictionary *)attributes limit:(NSUInteger)limit label:(NSString *)label
{
    return [self w15FoldedText:full attributes:attributes limit:limit label:label open:NO];
}

- (NSAttributedString *)w15FoldedText:(NSString *)full attributes:(NSDictionary *)attributes limit:(NSUInteger)limit label:(NSString *)label open:(BOOL)open
{
    NSMutableAttributedString *out; NSString *shown; NSUInteger cut; NSRange breakAt; NSMutableDictionary *linkAttributes; NSDictionary *fold;
    if (![full isKindOfClass:[NSString class]]) full=@"";
    if ([full length]<=limit) return [[[NSAttributedString alloc] initWithString:full attributes:attributes] autorelease];
    cut=limit; breakAt=[full rangeOfString:@"\n" options:0 range:NSMakeRange(0,limit)];   /* the first line, when it is a fair length */
    if (breakAt.location!=NSNotFound && breakAt.location>limit/3U) cut=breakAt.location;
    else { breakAt=[full rangeOfString:@" " options:NSBackwardsSearch range:NSMakeRange(0,limit)]; if (breakAt.location!=NSNotFound && breakAt.location>limit/2U) cut=breakAt.location; }
    shown=(open ? full : [[[[full substringToIndex:cut] componentsSeparatedByString:@"\n"] componentsJoinedByString:@" "] stringByAppendingString:@"…"]);
    out=[[[NSMutableAttributedString alloc] initWithString:shown attributes:attributes] autorelease];
    linkAttributes=[NSMutableDictionary dictionaryWithDictionary:attributes];
    [linkAttributes setObject:@"pantheoncode://fold" forKey:NSLinkAttributeName];
    [linkAttributes setObject:PCW33RGB(0x1D55B3U) forKey:NSForegroundColorAttributeName];
    [linkAttributes setObject:[NSFont systemFontOfSize:11.0] forKey:NSFontAttributeName];
    [out appendAttributedString:[[[NSAttributedString alloc] initWithString:@"  " attributes:attributes] autorelease]];
    [out appendAttributedString:[[[NSAttributedString alloc] initWithString:[(open ? @"Show less" : label) stringByReplacingOccurrencesOfString:@" " withString:[NSString stringWithFormat:@"%C",(unichar)0x00A0]] attributes:linkAttributes] autorelease]];   /* the link stays on one line */
    fold=[NSDictionary dictionaryWithObjectsAndKeys:full,@"full",attributes,@"attributes",[NSNumber numberWithUnsignedInteger:limit],@"limit",label,@"label",[NSNumber numberWithBool:open],@"open",nil];
    [out addAttribute:@"PCW15Fold" value:fold range:NSMakeRange(0,[out length])];
    return out;
}

/* Sol, 15 Dec: a name is linked only if no part of it already carries a link. */
- (BOOL)w15RangeHasNoLink:(NSRange)range in:(NSAttributedString *)text
{
    NSRange found;
    if (range.length==0U) return NO;
    return [text attribute:NSLinkAttributeName atIndex:range.location longestEffectiveRange:&found inRange:range]==nil && NSEqualRanges(found,range);
}

- (BOOL)w15ToggleFoldAtIndex:(NSUInteger)index
{
    NSTextStorage *storage=[_agentTextView textStorage]; NSRange range; NSDictionary *fold; NSAttributedString *replacement; NSDictionary *keep;
    if (index>=[storage length]) return NO;
    fold=[storage attribute:@"PCW15Fold" atIndex:index longestEffectiveRange:&range inRange:NSMakeRange(0,[storage length])];
    if (![fold isKindOfClass:[NSDictionary class]]) return NO;
    keep=[storage attributesAtIndex:range.location effectiveRange:NULL];
    replacement=[self w15FoldedText:[fold objectForKey:@"full"] attributes:[fold objectForKey:@"attributes"] limit:[[fold objectForKey:@"limit"] unsignedIntegerValue]
                              label:[fold objectForKey:@"label"] open:![[fold objectForKey:@"open"] boolValue]];
    {   /* the surrounding bubble's own attributes (role, message keys) stay on the text */
        NSMutableAttributedString *merged=[[replacement mutableCopy] autorelease]; NSEnumerator *e=[keep keyEnumerator]; NSString *key;
        while ((key=[e nextObject])!=nil) {
            if ([key isEqual:NSFontAttributeName] || [key isEqual:NSForegroundColorAttributeName] || [key isEqual:NSLinkAttributeName] || [key isEqual:@"PCW15Fold"]) continue;
            [merged addAttribute:key value:[keep objectForKey:key] range:NSMakeRange(0,[merged length])];
        }
        PCW34ScaleFonts(merged, PCW34TextSize(@"PantheonCode.ConversationTextSize",13.0)/13.0);   /* the chosen text size, as when appended */
        [storage replaceCharactersInRange:range withAttributedString:merged];
    }
    return YES;
}

- (void)appendAgentSpeaker:(NSString *)speaker
                  message:(NSString *)message
{
    if (speaker == nil)
        speaker = @"";

    if (message == nil)
        message = @"";

    NSFont *bodyFont = [NSFont systemFontOfSize:13.0];
    NSFont *boldFont = [NSFont boldSystemFontOfSize:11.0];

    NSDictionary *palette=[PCConversationTextView w33PaletteForRole:speaker];
    NSColor *speakerColor=[palette objectForKey:@"label"];

    NSMutableAttributedString *output =
        [[[NSMutableAttributedString alloc] init] autorelease];

    NSDateFormatter *speakerClock=[[[NSDateFormatter alloc] init] autorelease];
    [speakerClock setDateFormat:@"HH:mm"];
    [output appendAttributedString:
        [[[NSAttributedString alloc]
            initWithString:
                [NSString stringWithFormat:@"%@ · %@\n", speaker, [speakerClock stringFromDate:(_w37ReplayClock!=nil ? _w37ReplayClock : [NSDate date])]]
                attributes:
                    [NSDictionary dictionaryWithObjectsAndKeys:
                        boldFont, NSFontAttributeName,
                        speakerColor, NSForegroundColorAttributeName,
                        nil]]
            autorelease]];

    if ([speaker isEqual:@"You"] && [output length]>0U) {
        [output addAttribute:@"PCW33UserLabel" value:[speakerClock stringFromDate:(_w37ReplayClock!=nil ? _w37ReplayClock : [NSDate date])] range:NSMakeRange(0,[output length])];
        [output addAttribute:@"PCW33UserText" value:message range:NSMakeRange(0,[output length])];
    }

    {   /* Owner, 15 Dec: a long message of yours (such as the original brief) shows its first lines; the rest is a click away. */
        NSDictionary *messageAttributes=[NSDictionary dictionaryWithObjectsAndKeys:bodyFont,NSFontAttributeName,[palette objectForKey:@"text"],NSForegroundColorAttributeName,nil];
        if ([speaker isEqual:@"You"]) [output appendAttributedString:[self w15FoldedText:message attributes:messageAttributes limit:480U label:@"Show full message"]];
        else [output appendAttributedString:[[[NSAttributedString alloc] initWithString:message attributes:messageAttributes] autorelease]];
        [output appendAttributedString:[[[NSAttributedString alloc] initWithString:@"\n" attributes:messageAttributes] autorelease]];
    }

    [output addAttribute:PCConversationRoleAttribute value:speaker range:NSMakeRange(0,[output length])];
    [self appendAgentAttributedString:output];
}

- (void)w33SetMessageState:(NSString *)state forKey:(NSArray *)key bindLatest:(BOOL)bind matchingText:(NSString *)text
{
    if (![key isKindOfClass:[NSArray class]] || [key count]!=2U) return;
    NSTextStorage *storage=[_agentTextView textStorage]; NSUInteger offset=0U; NSRange found=NSMakeRange(NSNotFound,0);
    while (offset<[storage length]) {
        NSRange range; id clock=[storage attribute:@"PCW33UserLabel" atIndex:offset longestEffectiveRange:&range inRange:NSMakeRange(offset,[storage length]-offset)];
        if (clock!=nil) {
            id existing=[storage attribute:@"PCW33MessageKey" atIndex:range.location effectiveRange:NULL];
            if ([existing isEqual:key]) { found=range; break; }
            NSString *original=[storage attribute:@"PCW33UserText" atIndex:range.location effectiveRange:NULL];
            if (bind && existing==nil && text!=nil && [original isEqual:text]) found=range;
        }
        if (range.length==0U) break; offset=NSMaxRange(range);
    }
    if (found.location==NSNotFound) return;
    NSDictionary *attrs=[storage attributesAtIndex:found.location effectiveRange:NULL]; NSString *clock=[attrs objectForKey:@"PCW33UserLabel"];
    NSMutableAttributedString *label=[[[NSMutableAttributedString alloc] initWithString:[NSString stringWithFormat:@"You · %@ · %@\n",clock,state] attributes:attrs] autorelease];
    [label addAttribute:@"PCW33MessageKey" value:key range:NSMakeRange(0,[label length])];
    [storage replaceCharactersInRange:found withAttributedString:label];
}

- (void)w33ShowSendFailure:(NSString *)message
{
    [_agentPromptHint setStringValue:(message!=nil?message:@"The message could not be sent.")];
    NSBeep();
}

- (void)appendAgentStatus:(NSString *)status
{
    if (status == nil)
        return;

    /*
     * #3F3F3F gives lifecycle/status copy substantial AAA headroom
     * against the white editor/chat canvas while remaining visually
     * secondary to the main conversation.
     */
    NSDictionary *attributes =
        [NSDictionary dictionaryWithObjectsAndKeys:
            [NSFont systemFontOfSize:13.0], NSFontAttributeName,
            [NSColor colorWithCalibratedRed:(63.0 / 255.0)
                                      green:(63.0 / 255.0)
                                       blue:(63.0 / 255.0)
                                      alpha:1.0],
                NSForegroundColorAttributeName,
            nil];

    [self appendAgentAttributedString:
        [[[NSAttributedString alloc]
            initWithString:
                [NSString stringWithFormat:@"› %@\n", status]
                attributes:attributes]
            autorelease]];
}

- (void)appendAgentAnswer:(NSString *)answer
{
    if (answer == nil)
        answer = @"<no text>";

    NSFont *bodyFont = [NSFont systemFontOfSize:13.0];
    NSFont *boldFont = [NSFont boldSystemFontOfSize:13.0];

    NSDictionary *bodyAttributes =
        [NSDictionary dictionaryWithObjectsAndKeys:
            bodyFont, NSFontAttributeName,
            PCW33RGB(0x262626U), NSForegroundColorAttributeName,
            nil];

    NSMutableAttributedString *output =
        [[[NSMutableAttributedString alloc] init] autorelease];

    {
        NSDateFormatter *clock=[[[NSDateFormatter alloc] init] autorelease]; [clock setDateFormat:@"HH:mm"];
        [output appendAttributedString:[[[NSAttributedString alloc] initWithString:[NSString stringWithFormat:@"Pantheon · %@\n",[clock stringFromDate:(_w37ReplayClock!=nil ? _w37ReplayClock : [NSDate date])]]
            attributes:[NSDictionary dictionaryWithObjectsAndKeys:[NSFont boldSystemFontOfSize:11.0],NSFontAttributeName,PCW33RGB(0x6B6B70U),NSForegroundColorAttributeName,nil]] autorelease]];
    }

    NSArray *lines =
        [answer componentsSeparatedByString:@"\n"];

    NSEnumerator *enumerator = [lines objectEnumerator];
    NSString *line = nil;

        BOOL inCode=NO; NSMutableArray *tableRows=[NSMutableArray array];
    while ((line = [enumerator nextObject]) != nil) {
        NSString *trimmed =
            [line stringByTrimmingCharactersInSet:
                [NSCharacterSet whitespaceCharacterSet]];

        if (!inCode && [trimmed hasPrefix:@"|"]) { [tableRows addObject:trimmed]; continue; }
        if ([tableRows count]>0U) { [output appendAttributedString:PCW36AttributedTable(tableRows,bodyFont,[NSFont boldSystemFontOfSize:11.0])]; [tableRows removeAllObjects]; }
        if ([trimmed hasPrefix:@"```"]) { inCode=!inCode; continue; }
        if (inCode) {
            NSDictionary *codeAttributes=[NSDictionary dictionaryWithObjectsAndKeys:
                [NSFont fontWithName:@"Monaco" size:11.0], NSFontAttributeName,
                PCW33RGB(0x3C1F70U), NSForegroundColorAttributeName,
                PCW33RGB(0xE2E2E5U), NSBackgroundColorAttributeName, nil];
            [output appendAttributedString:[[[NSAttributedString alloc] initWithString:[line stringByAppendingString:@"\n"] attributes:codeAttributes] autorelease]];
            continue;
        }

        NSString *severity = nil;
        NSColor *severityColor = nil;

        if ([trimmed hasPrefix:@"ERROR "]) {
            severity = @"ERROR";
            severityColor = PCAgentErrorColor();
        }
        else if ([trimmed hasPrefix:@"WARNING "]) {
            severity = @"WARNING";
            severityColor = PCAgentWarningColor();
        }
        else if ([trimmed hasPrefix:@"SUGGESTION "]) {
            severity = @"SUGGESTION";
            severityColor = PCAgentSuggestionColor();
        }

        if (severity != nil) {
            NSUInteger severityLength = [severity length];
            NSString *rest =
                [trimmed substringFromIndex:(severityLength + 1)];

            NSRange divider =
                [rest rangeOfString:@" — "];

            if (divider.location == NSNotFound)
                divider = [rest rangeOfString:@" - "];

            if (divider.location != NSNotFound) {
                NSString *location =
                    [rest substringToIndex:divider.location];

                NSString *message =
                    [rest substringFromIndex:
                        NSMaxRange(divider)];

                NSString *path = nil;
                NSUInteger lineNumber = 0;
                NSUInteger columnNumber = 1;

                BOOL locationOK =
                    PCParseAgentSourceLocation(
                        location,
                        &path,
                        &lineNumber,
                        &columnNumber);

                if (locationOK) {
                    NSDictionary *finding =
                        [NSDictionary dictionaryWithObjectsAndKeys:
                            path, @"file",
                            [NSNumber numberWithUnsignedInteger:lineNumber],
                                @"line",
                            [NSNumber numberWithUnsignedInteger:columnNumber],
                                @"column",
                            [severity lowercaseString], @"severity",
                            message, @"message",
                            @"agent", @"provenance",
                            nil];

                    [_agentSourceFindings addObject:finding];
                }

                NSAttributedString *severityText =
                    [[[NSAttributedString alloc]
                        initWithString:
                            [NSString stringWithFormat:@"%@  ", severity]
                            attributes:
                                [NSDictionary dictionaryWithObjectsAndKeys:
                                    boldFont, NSFontAttributeName,
                                    severityColor,
                                        NSForegroundColorAttributeName,
                                    nil]]
                        autorelease];

                [output appendAttributedString:severityText];

                if (locationOK) {
                    NSString *linkURL =
                        PCAgentSourceLinkURL(
                            path,
                            lineNumber,
                            columnNumber);

                    NSAttributedString *locationText =
                        [[[NSAttributedString alloc]
                            initWithString:location
                                attributes:
                                    [NSDictionary dictionaryWithObjectsAndKeys:
                                        bodyFont, NSFontAttributeName,
                                        PCW33RGB(0x1D55B3U),
                                            NSForegroundColorAttributeName,
                                        [NSNumber numberWithInt:
                                            NSSingleUnderlineStyle],
                                            NSUnderlineStyleAttributeName,
                                        linkURL, NSLinkAttributeName,
                                        nil]]
                            autorelease];

                    [output appendAttributedString:locationText];
                }
                else {
                    [output appendAttributedString:
                        [[[NSAttributedString alloc]
                            initWithString:location
                                attributes:bodyAttributes]
                            autorelease]];
                }

                [output appendAttributedString:
                    [[[NSAttributedString alloc]
                        initWithString:
                            [NSString stringWithFormat:@" — %@\n", message]
                            attributes:bodyAttributes]
                        autorelease]];

                continue;
            }
        }

        NSString *display=line; NSUInteger level=0U;
        while (level<[line length] && [line characterAtIndex:level]=='#') level++;
        BOOL heading=(level>0U && level<=6U && level<[line length] && [line characterAtIndex:level]==' ');
        if (heading) display=[line substringFromIndex:level+1U];
        NSUInteger paragraphStart=[output length];
        [output appendAttributedString:PCConversationMarkdownLine(display,(heading?boldFont:bodyFont),boldFont)];
        if (heading) {
            NSUInteger cursor=paragraphStart, end=[output length];
            while (cursor<end) { NSRange partRange; NSDictionary *attrs=[output attributesAtIndex:cursor longestEffectiveRange:&partRange inRange:NSMakeRange(cursor,end-cursor)]; if ([attrs objectForKey:NSBackgroundColorAttributeName]==nil && [attrs objectForKey:NSLinkAttributeName]==nil) [output addAttribute:NSForegroundColorAttributeName value:PCW33RGB(0x111111U) range:partRange]; if (partRange.length==0U) break; cursor=NSMaxRange(partRange); }
        }
        [output appendAttributedString:[[[NSAttributedString alloc] initWithString:@"\n" attributes:bodyAttributes] autorelease]];
        NSString *listProbe=[line stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        BOOL list=([listProbe hasPrefix:@"- "] || [listProbe hasPrefix:@"* "] || [listProbe hasPrefix:@"> "]);
        if (!list && [listProbe length]>2U) {
            NSUInteger digit=0U; while (digit<[listProbe length] && [[NSCharacterSet decimalDigitCharacterSet] characterIsMember:[listProbe characterAtIndex:digit]]) digit++;
            list=(digit>0U && digit+1U<[listProbe length] && [listProbe characterAtIndex:digit]=='.' && [listProbe characterAtIndex:digit+1U]==' ');
        }
        if (list) { NSMutableParagraphStyle *style=[[[NSMutableParagraphStyle alloc] init] autorelease]; [style setFirstLineHeadIndent:10.0]; [style setHeadIndent:22.0]; [output addAttribute:NSParagraphStyleAttributeName value:style range:NSMakeRange(paragraphStart,[output length]-paragraphStart)]; }
    }
    if ([tableRows count]>0U) [output appendAttributedString:PCW36AttributedTable(tableRows,bodyFont,[NSFont boldSystemFontOfSize:11.0])];

    [self w15LinkWorkspaceNamesIn:output];   /* owner, 15 Dec: folder and test names open in Finder */
    [output addAttribute:PCConversationRoleAttribute value:@"Pantheon" range:NSMakeRange(0,[output length])];
    [self appendAgentAttributedString:output];

    /*
     * The Agent transcript remains the authoritative presentation of AI
     * reasoning; the gutter adds source-location provenance only.
     */
    [self updateProblemMarkersForOpenDocument];
}

- (NSString *)workspaceRelativePathForOpenEditor
{
    if (_editorDocument == nil || _workspace == nil) return nil;
    NSString *path = [[_editorDocument path] stringByStandardizingPath];
    NSString *root = [[_workspace rootPath] stringByStandardizingPath];
    NSString *prefix = [root stringByAppendingString:@"/"];
    if (![path hasPrefix:prefix]) return nil;
    return [path substringFromIndex:[prefix length]];
}

/* Owner, 12 Dec: a task continues only in its own view.  The engine's current task decides (not a cached view of it); nil when
 * the view matches or the task's kind is not known. */
/* Astra UI-02, 16 Dec: the selection guidance names the list and button of the view the user is in (Tasks / Select Task in
 * Development, Investigations / Select Investigation otherwise), as the history pane does. */
- (NSString *)w16SelectionGuidance
{
    return ([_layoutMode isEqual:@"development"] ? @"Choose a task in Tasks using Select Task, then Send."
                                                 : @"Choose an investigation in Investigations using Select Investigation, or choose Task > New Investigation, then Send.");
}

- (NSString *)viewMismatchForTaskAction:(NSString *)action
{
    id kind=[[_conductorPresenter taskPresentationSnapshot] objectForKey:@"task_class"];
    BOOL coding;
    if (![kind isKindOfClass:[NSString class]] || [kind length]==0U) return nil;
    coding=[kind isEqual:@"CODING"];
    if (coding==[_layoutMode isEqual:@"development"]) return nil;
    return (coding ? [NSString stringWithFormat:@"This task is a Development task. Switch to the Development view to %@.",action]
                   : [NSString stringWithFormat:@"This task is an Investigation. Switch to the Investigation view to %@.",action]);
}

/* Development only: "Open in the editor: path" and, with a selection, its lines.  nil in Investigations or with no file open. */
- (NSString *)developmentEditorContext
{
    NSString *relative;
    NSRange selected;
    if (![_layoutMode isEqual:@"development"]) return nil;
    relative=[self workspaceRelativePathForOpenEditor];
    if ([relative length]==0U) return nil;
    selected=[_editorTextView selectedRange];
    if (selected.location!=NSNotFound && selected.length>0U && _editorLineNumberRuler!=nil && NSMaxRange(selected)<=[[_editorTextView string] length]) {
        NSUInteger first=[_editorLineNumberRuler lineNumberForCharacterIndex:selected.location];
        NSUInteger last=[_editorLineNumberRuler lineNumberForCharacterIndex:NSMaxRange(selected)-1U];
        if (first>0U && last>=first)
            return (first==last ? [NSString stringWithFormat:@"Open in the editor: %@, line %lu selected",relative,(unsigned long)first]
                                : [NSString stringWithFormat:@"Open in the editor: %@, lines %lu-%lu selected",relative,(unsigned long)first,(unsigned long)last]);
    }
    return [NSString stringWithFormat:@"Open in the editor: %@",relative];
}

/* Editor context menu, Development only: "Ask Pantheon about Selection" moves to the message box; Send carries the lines. */
- (NSMenu *)textView:(NSTextView *)view menu:(NSMenu *)menu forEvent:(NSEvent *)event atIndex:(NSUInteger)charIndex
{
    (void)event; (void)charIndex;
    if (view==_editorTextView && [_layoutMode isEqual:@"development"] && [view selectedRange].length>0U && [self workspaceRelativePathForOpenEditor]!=nil) {
        NSMenuItem *item=[[[NSMenuItem alloc] initWithTitle:@"Ask Pantheon about Selection" action:@selector(askPantheonAboutSelection:) keyEquivalent:@""] autorelease];
        [item setTarget:self];
        [menu insertItem:[NSMenuItem separatorItem] atIndex:0];
        [menu insertItem:item atIndex:0];
    }
    return menu;
}

- (void)askPantheonAboutSelection:(id)sender
{
    (void)sender;
    if ([[[_agentPromptField string] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] length]==0U)
        [_agentPromptField setString:@"About the selected lines: "];
    [[self window] makeFirstResponder:_agentPromptField];
    [_agentPromptField setSelectedRange:NSMakeRange([[_agentPromptField string] length],0U)];
}

- (void)updateDebuggerMarkersForOpenDocument
{
    if (_editorLineNumberRuler == nil) return;
    [_editorLineNumberRuler setExecutionLineNumber:0];
    if (PCEditorPendingToggleCount(self)>0U) {
        [_editorStatusLabel setStringValue:@"Breakpoint update pending; displayed saved-source markers may be stale."];
        return;
    }
    if ([[_editorStatusLabel stringValue] isEqualToString:@"Breakpoint update pending; displayed saved-source markers may be stale."])
        [self updateEditorStatus];
    if (_debuggerManager == nil || _editorDocument == nil) { [_editorLineNumberRuler clearBreakpointMarkers]; return; }

    NSString *relative = [self workspaceRelativePathForOpenEditor];
    if ([relative length] == 0) { [_editorLineNumberRuler clearBreakpointMarkers]; return; }
    NSArray *breakpoints = [_debuggerManager storedBreakpoints];
    if (breakpoints==nil) {
        [_editorStatusLabel setStringValue:@"Retained breakpoints are unavailable; existing markers may be stale."];
        return;
    }
    if ([[_editorStatusLabel stringValue] isEqualToString:@"Retained breakpoints are unavailable; existing markers may be stale."])
        [self updateEditorStatus];
    [_editorLineNumberRuler clearBreakpointMarkers];
    NSEnumerator *enumerator = [breakpoints objectEnumerator];
    NSDictionary *record = nil;
    while ((record = [enumerator nextObject]) != nil) {
        if ([[record objectForKey:@"path"] isEqualToString:relative]) {
            NSUInteger line = [[record objectForKey:@"line"] unsignedIntegerValue];
            if (line > 0) [_editorLineNumberRuler setBreakpointMarkerForLineNumber:line enabled:YES];
        }
    }

    NSDictionary *location = [_debuggerManager currentSourceLocation];
    if (!PCEditorCoordinatesAreStale(self,[_workspace rootPath],[_editorDocument path]) &&
        [[location objectForKey:@"path"] isEqualToString:relative] &&
        [[_debuggerManager state] isEqualToString:@"STOPPED"]) {
        NSUInteger line = [[location objectForKey:@"line"] unsignedIntegerValue];
        if (line > 0) [_editorLineNumberRuler setExecutionLineNumber:line];
    }
    if (PCEditorCoordinatesAreStale(self,[_workspace rootPath],[_editorDocument path]))
        [_editorStatusLabel setStringValue:(PCEditorDiagnosticsAreStale(self,[_workspace rootPath],[_editorDocument path]) ?
            @"Diagnostic and execution locations are unavailable for this source revision. Breakpoints refer to saved source lines." :
            @"Execution location is unavailable for this source revision. Breakpoints refer to saved source lines.")];
}

- (void)refreshDebuggerPaneAndMarkers
{
    [_debuggerPane reloadData];
    [self updateDebuggerMarkersForOpenDocument];
}

- (void)debuggerManagerDidUpdate:(NSNotification *)notification
{
    if (_debuggerManager == nil || [notification object] != _debuggerManager) return;
    [self refreshDebuggerPaneAndMarkers];

    if (![[_debuggerManager state] isEqualToString:@"STOPPED"]) return;
    NSDictionary *location = [_debuggerManager currentSourceLocation];
    NSString *path = [location objectForKey:@"path"];
    NSUInteger line = [[location objectForKey:@"line"] unsignedIntegerValue];
    if ([path length] == 0 || line == 0) return;

    NSString *current = [self workspaceRelativePathForOpenEditor];
    if (PCEditorCoordinatesAreStale(self,[_workspace rootPath],[[_workspace rootPath] stringByAppendingPathComponent:path])) return;
    if ([current isEqualToString:path] ||
        _editorDocument == nil || ![_editorDocument isModified]) {
        [self openWorkspacePath:path line:line column:1];
        [self updateDebuggerMarkersForOpenDocument];
    }
}

- (void)lineNumberRulerView:(PCLineNumberRulerView *)ruler
 didToggleBreakpointAtLine:(NSUInteger)lineNumber
{
    if (ruler != _editorLineNumberRuler || _debuggerManager == nil || _debuggerUIQueue == nil || _workspace == nil || _editorDocument == nil || lineNumber == 0) {
        NSBeep();
        return;
    }
    NSString *relative = [self workspaceRelativePathForOpenEditor];
    if ([relative length] == 0) { NSBeep(); return; }

    NSDictionary *request = [NSDictionary dictionaryWithObjectsAndKeys:
        _debuggerManager, @"manager", _editorDocument, @"document", _workspace, @"workspace", relative, @"path",
        [NSNumber numberWithUnsignedInteger:lineNumber], @"line", nil];
    NSInvocationOperation *operation = [[[NSInvocationOperation alloc]
        initWithTarget:self selector:@selector(performDebuggerBreakpointToggle:)
                 object:request] autorelease];
    if (operation==nil) { NSBeep(); return; }
    PCEditorChangePendingToggles(self,YES);
    @try { [_debuggerUIQueue addOperation:operation]; }
    @catch (NSException *exception) {
        PCEditorChangePendingToggles(self,NO);
        NSRunAlertPanel(@"Unable to Change Breakpoint",@"The breakpoint update could not be queued.",@"OK",nil,nil);
    }
}

- (void)performDebuggerBreakpointToggle:(NSDictionary *)request
{
    NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
    PCDebuggerManager *manager = [request objectForKey:@"manager"];
    NSString *path = [request objectForKey:@"path"];
    unsigned int line = [[request objectForKey:@"line"] unsignedIntValue];
    NSDictionary *result=nil, *payload; BOOL removing=NO;
    @try {
        @synchronized([PCDebuggerHistoryStore class]) {
            NSArray *rows=[manager storedBreakpoints];
            if (rows==nil) result=[NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:NO],@"ok",@"Retained breakpoints are unavailable.",@"error",nil];
            else {
                for (NSDictionary *row in rows) if ([[row objectForKey:@"path"] isEqual:path] && [[row objectForKey:@"line"] unsignedIntValue]==line) { removing=YES; break; }
                result=(removing ? [manager removeBreakpointAtWorkspaceRelativePath:path line:line] : [manager setBreakpointAtWorkspaceRelativePath:path line:line]);
            }
        }
    } @catch (NSException *exception) {
        result=[NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:NO],@"ok",@"The breakpoint update could not be confirmed.",@"error",nil];
    }
    payload = [NSDictionary dictionaryWithObjectsAndKeys:
        manager, @"manager", [request objectForKey:@"document"], @"document", [request objectForKey:@"workspace"], @"workspace", path, @"path",
        [NSNumber numberWithUnsignedInt:line], @"line", (result != nil ? result : [NSDictionary dictionary]), @"result", nil];
    [self performSelectorOnMainThread:@selector(finishDebuggerBreakpointToggle:)
                           withObject:payload waitUntilDone:YES];
    [pool drain];
}

- (void)finishDebuggerBreakpointToggle:(NSDictionary *)payload
{
    PCEditorChangePendingToggles(self,NO);
    if ([payload objectForKey:@"manager"] != _debuggerManager || [payload objectForKey:@"document"] != _editorDocument ||
        [payload objectForKey:@"workspace"] != _workspace ||
        ![[payload objectForKey:@"path"] isEqual:[self workspaceRelativePathForOpenEditor]]) {
        if (PCEditorPendingToggleCount(self)==0U) [self updateDebuggerMarkersForOpenDocument];
        return;
    }
    NSDictionary *result = [payload objectForKey:@"result"];
    [self refreshDebuggerPaneAndMarkers];
    if ([[result objectForKey:@"ok"] boolValue]) {
        if ([[result objectForKey:@"pending"] boolValue] && [[result objectForKey:@"message"] isKindOfClass:[NSString class]])
            [_editorStatusLabel setStringValue:[result objectForKey:@"message"]];
        return;
    }
    NSRunAlertPanel(@"Unable to Change Breakpoint",
        ([result objectForKey:@"error"] != nil ? [result objectForKey:@"error"] : @"Pantheon Code could not change the breakpoint."),
        @"OK", nil, nil);
}

- (void)appendAgentText:(NSString *)text
{
    if (text == nil)
        return;

    NSDictionary *attributes =
        [NSDictionary dictionaryWithObjectsAndKeys:
            [NSFont systemFontOfSize:13.0], NSFontAttributeName,
            [NSColor controlTextColor], NSForegroundColorAttributeName,
            nil];

    [self appendAgentAttributedString:
        [[[NSAttributedString alloc]
            initWithString:text
                attributes:attributes] autorelease]];
}

- (void)appendOutput:(NSString *)text
{
    if (text == nil) return;
    [_buildHistoryPane appendTranscriptText:text];
}

/* D18-01: the one host-service teardown.  Called from
 * -applicationWillTerminate: (the production exit path) and from -dealloc;
 * idempotent, so the second call is a no-op. */
- (void)shutdownHostServices
{
    if (_hostServicesShutDown)
        return;
    _hostServicesShutDown = YES;

    [_commandsPane cancelActiveCommandForShutdown];
    [_terminalPane stopTerminal];
    [PCRuntimeManager terminateAllManagedProducts];
    [PCDebuggerManager terminateAllDebuggerSessions];

    if (_remoteNgrokConnector != nil) {
        PCNgrokConnector *retired;
        @synchronized(self) { retired=_remoteNgrokConnector; _remoteNgrokConnector=nil; }
        [retired stop]; [retired release];
    }
    if (_remoteObserverServer == nil && _remoteLoopbackObserverServer == nil) [_agentQueue cancelAllOperations];
    if (_remoteObserverServer != nil) {
        [(PCRemoteObserverServer *)_remoteObserverServer stop];
        [_remoteObserverServer release];
        _remoteObserverServer = nil;
    }
    if (_remoteLoopbackObserverServer != nil) {
        [(PCRemoteObserverServer *)_remoteLoopbackObserverServer stop];
        [_remoteLoopbackObserverServer release];
        _remoteLoopbackObserverServer = nil;
    }
}

- (void)dealloc
{
    PCEditorForgetCoordinateOwner(self);
    [self shutdownHostServices];
    [_agentPresentationTimer invalidate];
    [_agentPresentationTimer release];
    [_agentPresentationPurpose release];
    [_agentInterventionRelativePath release];
    [_agentInterventionLabel release];
    [_agentPresentationState release];
    _agentPresentationState = nil;
    [_agentRecentActivities release];
    _agentRecentActivities = nil;
    [_observerActivityTimer invalidate]; [_observerActivityTimer release]; _observerActivityTimer=nil;
    [_liveRunRows release]; [_activeLiveRunKey release];

    [[NSNotificationCenter defaultCenter]
        removeObserver:self
                  name:PCBuildManagerDidFinishBuildNotification
                object:nil];

    [[NSNotificationCenter defaultCenter]
        removeObserver:self
                  name:PCPreferencesDidChangeNotification
                object:nil];

    [[NSNotificationCenter defaultCenter]
        removeObserver:self
                  name:PCNgrokConnectorDidChangeNotification
                object:nil];

    [[NSNotificationCenter defaultCenter]
        removeObserver:self
                  name:PCRuntimeManagerDidUpdateNotification
                object:nil];

    [[NSNotificationCenter defaultCenter]
        removeObserver:self
                  name:PCDebuggerManagerDidUpdateNotification
                object:nil];

    [[NSNotificationCenter defaultCenter]
        removeObserver:self
                  name:PCConductorUserInputsPresentedNotification
                object:nil];
    [[NSNotificationCenter defaultCenter] removeObserver:self name:NSViewBoundsDidChangeNotification object:nil];

    [_agentQueue release];
    [_agentMessageQueue cancelAllOperations];   /* RC582 R10 */
    [_agentMessageQueue release];
    [_agentQueuedMessageIdentifiers release];
    [_agentPresentedUnclaimedIdentifiers release];

    [_searchQueue cancelAllOperations];
    [_activeProjectSearchOperation release]; _activeProjectSearchOperation=nil;
    [_searchQueue release];

    [_debuggerUIQueue cancelAllOperations];
    [_debuggerUIQueue release];

    [_workspaceWatcher stopWatching];
    [self w60CancelHeldChangesRefresh];
    [self w60CancelCloseRetryRequest];
    [_workspaceWatcher release];


    [_userTestEvidenceChoices release];
    _userTestEvidenceChoices = nil;

    [_xcodePresenceMonitor release];
    _xcodePresenceMonitor = nil;

    [_xcodeStatusView release];
    _xcodeStatusView = nil;

    [_xcodeStatusImageView release];
    _xcodeStatusImageView = nil;

    [_xcodeStatusLabel release];
    _xcodeStatusLabel = nil;

    [_conductorPresenter release];
    [_workspace release];
    [_projectHintWorkspace release];
    [_activeEditPaths release];
    [_changeLedger release];
    [_buildManager release];
    [_runtimeManager release];
    [_debuggerManager release];
    [_latestObservedBuildResult release];
    [_lastQualifiedBuildIdentifier release];

    [_layoutMode release];
    [_layoutControl release];
    [_w56RecordedConversation release]; [_w56RecordedKey release]; [_w56PublishedActionNeeded release];
    [_w57PositionSource release]; [_w57Position release]; [_w57ReportKey release]; [_w57Report release];
    [_w57StepTexts release]; [_w57StoryKey release]; [_w57Story release]; [_w57PublishedPosition release];
    [NSObject cancelPreviousPerformRequestsWithTarget:self selector:@selector(w58PublishIfWaitChanged) object:nil];
    [_w58WaitKind release]; [_w58WaitText release]; [_w58PublishedWaitKind release]; [_w58PublishedWaitText release]; [_w58PacketKey release]; [_w58PacketName release]; [_w59PromptNote release]; [_w59ResultMessage release];
    [NSObject cancelPreviousPerformRequestsWithTarget:self selector:@selector(w59SendTypedMessageHeld) object:nil];
    [_statusBar release]; [_statusLeft release]; [_statusRight release]; [_statusSpinner release]; [_w40RequestActivity release]; [_w40RequestSince release];
    [_actionBanner release]; [_actionBannerText release]; [_actionOpenButton release];
    [_actionResumeButton release]; [_actionReturnButton release]; [_actionStopButton release]; [_resultActionNotice release]; [_resultActionFolder release];
    if (_attentionRequest>=0) [self cancelActionAttention:_attentionRequest];
    [_lastActionKeys release];
    [_agentPromptField release];
    [_agentPromptHint release];
    [_agentUserRequiredDeliverables release];
    [_agentRequirementsButton release];
    [_agentRunButton release];
    [_agentCancelButton release];
    [_permissionModePopUp release];

    [_navigatorGroups release];
    [_investigationNavigatorGroups release]; [_developmentTabIdentifier release]; [_developmentExpandedPaths release]; [_developmentSelection release]; [_investigationTabIdentifier release];
    [_invOverviewPane release]; [_invHypothesesPane release]; [_invFindingsPane release]; [_invEvidencePane release]; [_invConclusionPane release];
    [_invSnapshot release]; [_invReadKey release]; [_invShownKey release]; [_invTitle release]; [_invStatus release]; [_invPushedSignature release];
    [_projectOutlineView release];
    [_projectRootNode release];
    [_previousNavigatorNode release];

    [_editorTextView release];
    [_editorPathLabel release];
    [_editorStatusLabel release];
    [_editorEmptyLabel release];
    [_editorGoToLineLabel release];
    [_editorGoToLineField release];
    [_editorLoadEntireFileButton release];
    [_editorLineNumberRuler release];
    [_syntaxHighlighter release];
    [_selectionHighlighter release];
    [_editorDocument release];

    [_newMessageButton release];
    [_agentTextView release];
    [_agentSourceFindings release];

    [_bottomTabView release];
    [_w36ReviewFindings release];
    [_w37ReplayClock release];
    [_w42ReportedSource release]; [_w42ReportNote release]; [_w42FixTargets release];
    [_problemsPane release];
    [_buildHistoryPane release];
    [_changesPane release];
    [_tasksPane release];
    [_projectSearchPane release];
    [_commandsPane release];
    [_terminalPane release];
    [_runtimePane release];
    [_debuggerPane release];

    [super dealloc];
}


- (id)windowWillReturnFieldEditor:(NSWindow *)sender toObject:(id)client
{
    if (_terminalPane != nil && [_terminalPane ownsInputControl:client])
        return [_terminalPane terminalFieldEditor];
    return nil;
}

@end

@implementation PCRemoteObserverServer

- (id)initWithPort:(unsigned short)port accessCode:(NSString *)accessCode loopbackOnly:(BOOL)loopbackOnly
{
    self = [super init];
    if (self != nil) {
        _port = port;
        _loopbackOnly = loopbackOnly;
        _listenSocket = -1;
        _running = NO;
        _thread = nil;
        _snapshot = nil;
        _accessCode = [accessCode copy];
        _lastError = nil;
        _exportWorkspaceRoot = nil;
        _exportTaskIdentifier = nil;
        _snapshotCondition = [[NSCondition alloc] init];
        _observerRevision = 0ULL;
        _activeClients = 0U;
        _activeLongPolls = 0U;
        _observerEpoch = [[NSString alloc] initWithFormat:@"%08x%08x", (unsigned int)arc4random(), (unsigned int)arc4random()];
        _threadExited = YES;
        _exportInFlight = NO;
        _exportPermitted = NO;
        _authFailures = 0U;
        _authWindowStart = 0.0;
        _authLockedUntil = 0.0;
        _authLockoutSeconds = 60.0;
        _controlTarget = nil;
    }
    return self;
}

/* W35: only the LAN listener is given a control target; the loopback (ngrok) listener never is, and also refuses every POST. */
- (void)setControlTarget:(id)target
{
    @synchronized(self) { _controlTarget = (_loopbackOnly ? nil : target); }
}

- (BOOL)start
{
    BOOL alreadyRunning = NO;
    @synchronized(self) {
        alreadyRunning = _running;
    }
    if (alreadyRunning)
        return YES;

    int serverSocket = socket(AF_INET, SOCK_STREAM, 0);
    if (serverSocket < 0) {
        @synchronized(self) {
            [_lastError release];
            _lastError = [@"Unable to create the Remote Observer socket." copy];
        }
        return NO;
    }

    int reuse = 1;
    setsockopt(serverSocket, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(_loopbackOnly ? INADDR_LOOPBACK : INADDR_ANY);   /* D18-04 */
    address.sin_port = htons(_port);

    if (bind(serverSocket, (struct sockaddr *)&address, sizeof(address)) != 0) {
        close(serverSocket);
        @synchronized(self) {
            [_lastError release];
            _lastError = [[NSString stringWithFormat:
                @"Remote Observer could not bind TCP port %u.",
                (unsigned int)_port] copy];
        }
        return NO;
    }

    if (listen(serverSocket, 8) != 0) {
        close(serverSocket);
        @synchronized(self) {
            [_lastError release];
            _lastError = [@"Remote Observer could not listen for local connections." copy];
        }
        return NO;
    }

    @synchronized(self) {
        _listenSocket = serverSocket;
        _running = YES;
        _threadExited = NO;
        [_lastError release];
        _lastError = nil;
        [_thread release];
        _thread = [[NSThread alloc]
            initWithTarget:self
                  selector:@selector(serverThreadMain:)
                    object:nil];
        [_thread start];
    }

    return YES;
}

- (BOOL)isLoopbackOnly
{
    return _loopbackOnly;
}

- (BOOL)matchesAccessCode:(NSString *)accessCode
{
    BOOL matches = NO;
    @synchronized(self) {
        matches = (accessCode != nil && [_accessCode isEqualToString:accessCode]);
    }
    return matches;
}

- (void)setExportPermitted:(BOOL)permitted
{
    @synchronized(self) { _exportPermitted = permitted; }
}

- (BOOL)exportPermitted
{
    BOOL permitted = NO;
    @synchronized(self) { permitted = _exportPermitted; }
    return permitted;
}

/* D17-08: a point-in-time copy of the retained task directory for the task the conductor presenter itself reports.  The task
 * journal exposes no consistency fence to this reader, so the copy is labelled as unfenced and is never described as
 * canonical.  D17-09: one export runs at a time. */
- (void)sendRetainedTaskArchiveToSocket:(int)clientSocket taskIdentifier:(NSString *)requestedIdentifier product:(NSString *)product
{
    BOOL busy = NO;
    BOOL unavailable = NO;
    @synchronized([PCRemoteObserverServer class]) {
        @synchronized(self) {
            unavailable = !_running;
            if (!unavailable) {
                busy = PCRemoteObserverAnyExportInFlight;
                if (!busy) { PCRemoteObserverAnyExportInFlight = YES; _exportInFlight = YES; }
            }
        }
    }
    if (unavailable) {
        [self sendStatus:@"503 Service Unavailable" contentType:@"text/plain; charset=utf-8" body:@"Remote Observer is not running.\n" toSocket:clientSocket];
        return;
    }
    if (busy) {
        [self sendStatus:@"429 Too Many Requests" contentType:@"text/plain; charset=utf-8" body:@"Another export is in progress.\n" toSocket:clientSocket];
        return;
    }
    @try {
        [self sendRetainedTaskArchiveBodyToSocket:clientSocket taskIdentifier:requestedIdentifier product:product];
    } @finally {
        @synchronized([PCRemoteObserverServer class]) {
            @synchronized(self) { _exportInFlight = NO; }
            PCRemoteObserverAnyExportInFlight = NO;
        }
    }
}
- (void)sendRetainedTaskArchiveBodyToSocket:(int)clientSocket taskIdentifier:(NSString *)requestedIdentifier product:(NSString *)product
{
    NSString *workspaceRoot = nil;
    NSString *taskIdentifier = nil; id exportOwner=nil;
    @synchronized(self) {
        workspaceRoot = [[_exportWorkspaceRoot retain] autorelease];
        taskIdentifier = [[_exportTaskIdentifier retain] autorelease];
        exportOwner=[[_exportOwner retain] autorelease];
    }
    if ([workspaceRoot length] == 0U || [taskIdentifier length] == 0U ||
        ![requestedIdentifier isKindOfClass:[NSString class]] || ![requestedIdentifier isEqual:taskIdentifier]) {
        [self sendStatus:@"409 Conflict" contentType:@"text/plain; charset=utf-8" body:@"No retained task is currently available for export.\n" toSocket:clientSocket];
        return;
    }

    if (![product isEqual:@"progress"]) { [self sendStatus:@"404 Not Found" contentType:@"text/plain; charset=utf-8" body:@"Not found.\n" toSocket:clientSocket]; return; }
    NSString *temporaryName = [NSString stringWithFormat:@"Pantheon-Remote-Export-%@.txt", [[NSProcessInfo processInfo] globallyUniqueString]];
    NSString *temporaryPath = [NSTemporaryDirectory() stringByAppendingPathComponent:temporaryName];
    /* D18-14: the canonical exporter; the observer only transports its archive.
     * The remote page offers only the Progress Report (owner, 15 Dec 2026); its completeness travels in a response header. */
    NSString *exportError = nil;
    NSDictionary *exportStatus = nil;
    if (![PCTasksPane w33ExportProduct:product taskIdentifier:taskIdentifier workspaceRoot:workspaceRoot owner:exportOwner toPath:temporaryPath status:&exportStatus error:&exportError]) {
        BOOL notAuthoritative = ([exportError hasPrefix:@"The retained task changed"] ||
                                 [exportError rangeOfString:@"can no longer be proven authoritative"].location != NSNotFound);   /* RC582 review L5: a member that changed mid-export is 409 too */
        [self sendStatus:(notAuthoritative ? @"409 Conflict" : @"500 Internal Server Error")
             contentType:@"text/plain; charset=utf-8"
                    body:[NSString stringWithFormat:@"%@\n", (exportError != nil ? exportError : @"The task archive could not be created.")]
                toSocket:clientSocket];
        return;
    }

    int archiveFD = open([temporaryPath fileSystemRepresentation], O_RDONLY);
    struct stat archiveStat;
    if (archiveFD < 0 || fstat(archiveFD, &archiveStat) != 0 || !S_ISREG(archiveStat.st_mode) || archiveStat.st_size < 0) {
        if (archiveFD >= 0) close(archiveFD);
        [[NSFileManager defaultManager] removeItemAtPath:temporaryPath error:NULL];
        [self sendStatus:@"500 Internal Server Error" contentType:@"text/plain; charset=utf-8" body:@"The task archive could not be opened.\n" toSocket:clientSocket];
        return;
    }
    unsigned long long length = (unsigned long long)archiveStat.st_size;
    NSString *downloadName = @"Progress-Report.txt";
    BOOL exportComplete = [[exportStatus objectForKey:@"complete"] boolValue];   /* RC582 X2: diagnostic header only */
    NSString *header = [NSString stringWithFormat:
        @"HTTP/1.1 200 OK\r\n"
         "Content-Type: %@\r\n"
         "Content-Length: %llu\r\n"
         "Content-Disposition: attachment; filename=\"%@\"\r\n"
         "Cache-Control: no-store, no-cache, must-revalidate\r\n"
         "Pragma: no-cache\r\n"
         "X-Content-Type-Options: nosniff\r\n"
         "X-Pantheon-Export: POINT_IN_TIME_COPY_UNFENCED\r\n"
         "X-Pantheon-Export-Scope: INVESTIGATION\r\n"
         "X-Pantheon-Export-Complete: %@\r\n"
         "X-Pantheon-Export-At-Rest: %@\r\n"
         "X-Pantheon-Resource-History: %@\r\n"
         "Connection: close\r\n\r\n", @"text/plain; charset=utf-8", length, downloadName, (exportComplete ? @"true" : @"false"), ([[exportStatus objectForKey:@"at_rest"] boolValue] ? @"true" : @"false"), ([exportStatus objectForKey:@"historical_resource_unverified"]==nil ? @"unavailable" : ([[exportStatus objectForKey:@"historical_resource_unverified"] boolValue] ? @"unverified" : @"confirmed"))];
    NSData *headerData = [header dataUsingEncoding:NSUTF8StringEncoding];
    BOOL sent = PCRemoteObserverSendAll(clientSocket, headerData);
    if (sent) {
        unsigned char buffer[65536];
        unsigned long long remaining = length;
        while (sent && remaining > 0U) {
            size_t wanted = (remaining < sizeof(buffer) ? (size_t)remaining : sizeof(buffer));
            ssize_t amount = read(archiveFD, buffer, wanted);
            if (amount < 0 && errno == EINTR) continue;
            if (amount <= 0) { sent = NO; break; }
            NSData *chunk = [NSData dataWithBytes:buffer length:(NSUInteger)amount];
            sent = PCRemoteObserverSendAll(clientSocket, chunk);
            remaining -= (unsigned long long)amount;
        }
    }
    close(archiveFD);
    [[NSFileManager defaultManager] removeItemAtPath:temporaryPath error:NULL];
}


- (void)stop
{
    /* D17-06: the accept thread waits in select() with a one-second timeout and closes the listen socket itself, so stop
     * never depends on close() unblocking accept().  stop signals, wakes long-poll waiters, then joins the accept thread
     * (bounded); the listen descriptor is never closed by a thread that is not its owner. */
    BOOL exited = NO;
    NSDate *deadline = nil;

    @synchronized(self) { _running = NO; _controlTarget = nil; }
    @synchronized(self) {
        if (_threadExited) return;
    }
    [_snapshotCondition lock];
    [_snapshotCondition broadcast];
    [_snapshotCondition unlock];

    deadline = [NSDate dateWithTimeIntervalSinceNow:3.0];
    for (;;) {
        @synchronized(self) { exited = _threadExited; }
        if (exited || [deadline timeIntervalSinceNow] <= 0.0)
            break;
        [NSThread sleepUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];
    }
    if (!exited)
        NSLog(@"Pantheon Remote Observer: accept thread did not exit within 3 s; it will close its socket on its next wake.");
}

- (BOOL)isRunning
{
    BOOL running = NO;

    @synchronized(self) {
        running = _running;
    }

    return running;
}

+ (id)w33PublicObserverValue:(id)value
{
    if ([value isKindOfClass:[NSDictionary class]]) {
        NSMutableDictionary *out=[NSMutableDictionary dictionary];
        for (id key in value) {
            if (![key isKindOfClass:[NSString class]] || [key isEqual:@"workspace_root"] || [key isEqual:@"live_progress"] || [key isEqual:@"tool_action_count"] || [key isEqual:@"session_tool_action_count"] || [key hasPrefix:@"_l16_"] || [key hasPrefix:@"clock_"] || [key hasPrefix:@"_observer_"]) continue;
            id safe=[self w33PublicObserverValue:[value objectForKey:key]]; if (safe!=nil) [out setObject:safe forKey:key];
        }
        return out;
    }
    if ([value isKindOfClass:[NSArray class]]) { NSMutableArray *out=[NSMutableArray array]; for (id item in value) { id safe=[self w33PublicObserverValue:item]; if (safe!=nil) [out addObject:safe]; } return out; }
    return value;
}

+ (NSDictionary *)w33ProgressForSnapshot:(NSDictionary *)snapshot
{
    NSMutableDictionary *result=[NSMutableDictionary dictionary];
    NSArray *keys=[NSArray arrayWithObjects:@"task_state",@"reason",@"is_active",@"turn_count",@"current_activity",@"current_activity_started_unix",@"action_needed",@"outstanding_acquisition_request",@"outstanding_user_test_request",@"run_count",@"last_published_unix",nil];
    for (NSString *key in keys) {
        id value=[snapshot objectForKey:key];
        if ([value isKindOfClass:[NSString class]]) value=PCRemoteObserverBoundedJSONText(value,([key isEqual:@"current_activity"]?299U:199U),([key isEqual:@"current_activity"]?300U:180U));
        if ([value isKindOfClass:[NSString class]] || [value isKindOfClass:[NSNumber class]]) [result setObject:value forKey:key];
    }
    return result;
}

/* Keep task detail out of the routinely polled status response.  The same
 * sanitised, immutable snapshot supplies the separately requested detail. */
+ (NSDictionary *)w33StatusForSnapshot:(NSDictionary *)snapshot
{
    NSMutableDictionary *trimmed=[NSMutableDictionary dictionaryWithDictionary:snapshot], *result;
    [trimmed removeObjectsForKeys:[NSArray arrayWithObjects:@"user_prompt",@"user_prompt_truncated",@"task_objective",@"conversation",@"findings",@"run_history",@"position",@"story",@"story_older",nil]];
    result=[NSMutableDictionary dictionaryWithDictionary:[[self class] w33PublicObserverValue:trimmed]];
    return result;
}

/* W57: the position and the story, a page at a time: the newest `evidence` evidence rows and `story` steps. */
+ (NSDictionary *)w57InvestigationForSnapshot:(NSDictionary *)snapshot evidence:(NSUInteger)evidenceShown story:(NSUInteger)storyShown
{
    NSMutableDictionary *picked=[NSMutableDictionary dictionary], *result=[NSMutableDictionary dictionary], *position;
    NSDictionary *safe;
    NSArray *list;
    id value;
    for (value in [NSArray arrayWithObjects:@"task_identifier",@"position_stamp",@"position",@"story",@"story_older",nil]) if ([snapshot objectForKey:value]!=nil) [picked setObject:[snapshot objectForKey:value] forKey:value];
    safe=[[self class] w33PublicObserverValue:picked];
    value=[safe objectForKey:@"task_identifier"];
    if (value!=nil) [result setObject:value forKey:@"task_identifier"];
    value=[safe objectForKey:@"position_stamp"];
    if (value!=nil) [result setObject:value forKey:@"position_stamp"];
    if ([[safe objectForKey:@"position"] isKindOfClass:[NSDictionary class]]) {
        position=[NSMutableDictionary dictionaryWithDictionary:[safe objectForKey:@"position"]];
        list=[position objectForKey:@"evidence"];
        if ([list isKindOfClass:[NSArray class]]) {
            [position setObject:[NSNumber numberWithUnsignedInteger:[list count]] forKey:@"evidence_total"];
            if ([list count]>evidenceShown) [position setObject:[list subarrayWithRange:NSMakeRange(0U,evidenceShown)] forKey:@"evidence"];
        }
        [result setObject:position forKey:@"position"];
    }
    list=[safe objectForKey:@"story"];
    if ([list isKindOfClass:[NSArray class]]) {
        [result setObject:[NSNumber numberWithUnsignedInteger:[list count]] forKey:@"story_total"];
        [result setObject:([list count]>storyShown ? [list subarrayWithRange:NSMakeRange(0U,storyShown)] : list) forKey:@"story"];
        if ([[safe objectForKey:@"story_older"] boolValue]) [result setObject:[NSNumber numberWithBool:YES] forKey:@"story_older"];
    }
    return result;
}

+ (NSDictionary *)w33DetailsForSnapshot:(NSDictionary *)snapshot
{
    NSDictionary *safe=[[self class] w33PublicObserverValue:snapshot];
    NSMutableDictionary *result=[NSMutableDictionary dictionary];
    for (NSString *key in [NSArray arrayWithObjects:@"task_identifier",@"user_prompt",@"user_prompt_truncated",@"task_objective",@"conversation",@"findings",@"run_history",nil]) {
        id value=[safe objectForKey:key];
        if (value!=nil) [result setObject:value forKey:key];
    }
    return result;
}

- (void)updateSnapshot:(NSDictionary *)snapshot
{
    NSDictionary *copy = nil;
    if ([snapshot isKindOfClass:[NSDictionary class]]) {
        NSDictionary *publicCopy=[[self class] w33PublicObserverValue:snapshot];
        copy=[[NSDictionary alloc] initWithDictionary:publicCopy];
    }

    /* Revision changes are the observer's only normal wake-up boundary.
     * Holding the condition while replacing the immutable snapshot prevents
     * a long-poll waiter from missing the commit notification. */
    [_snapshotCondition lock];
    @synchronized(self) {
        [_snapshot release];
        _snapshot = copy;
        [_exportWorkspaceRoot release];
        _exportWorkspaceRoot=[[snapshot objectForKey:@"_observer_export_root"] copy];
        [_exportTaskIdentifier release];
        _exportTaskIdentifier=[[snapshot objectForKey:@"task_identifier"] copy];
        [_exportOwner release]; _exportOwner=[[snapshot objectForKey:@"_observer_export_owner"] retain];
        _observerRevision++;
        if (_observerRevision == 0ULL)
            _observerRevision = 1ULL;
    }
    [_snapshotCondition broadcast];
    [_snapshotCondition unlock];
}

- (NSString *)lastError
{
    NSString *error = nil;

    @synchronized(self) {
        error = [[_lastError retain] autorelease];
    }

    return error;
}

- (void)serverThreadMain:(id)unused
{
    NSAutoreleasePool *outerPool = [[NSAutoreleasePool alloc] init];
    int serverSocket = -1;

    (void)unused;

    @synchronized(self) {
        serverSocket = _listenSocket;
    }

    while ([self isRunning] && serverSocket >= 0) {
        struct sockaddr_in clientAddress;
        socklen_t clientAddressLength = sizeof(clientAddress);
        fd_set readable;
        struct timeval wait;
        int ready;
        FD_ZERO(&readable);
        FD_SET(serverSocket, &readable);
        wait.tv_sec = 1;
        wait.tv_usec = 0;
        ready = select(serverSocket + 1, &readable, NULL, NULL, &wait);
        if (ready <= 0)
            continue;          /* timeout, EINTR or error: re-check running */
        int clientSocket = accept(serverSocket,
            (struct sockaddr *)&clientAddress,
            &clientAddressLength);

        if (clientSocket < 0) {
            if (errno == EINTR)
                continue;
            if (![self isRunning])
                break;
            continue;
        }

        if (!PCRemoteObserverPrivateClientAddress(clientAddress.sin_addr.s_addr)) {
            close(clientSocket);
            continue;
        }

        {
            BOOL acceptClient = NO;
            @synchronized(self) {
                if (_activeClients < 8U) {
                    _activeClients++;
                    acceptClient = YES;
                }
            }
            if (!acceptClient) {
                close(clientSocket);
                continue;
            }
            [NSThread detachNewThreadSelector:@selector(clientThreadMain:)
                                     toTarget:self
                                   withObject:[NSNumber numberWithInt:clientSocket]];
        }
    }

    @synchronized(self) {
        if (_listenSocket == serverSocket && serverSocket >= 0) {
            shutdown(serverSocket, SHUT_RDWR);
            close(serverSocket);
        }
        _listenSocket = -1;
        _running = NO;
        _threadExited = YES;
    }

    [outerPool drain];
}

- (void)clientThreadMain:(id)socketNumber
{
    NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
    int clientSocket = [socketNumber intValue];
    @try {
        [self serveClient:clientSocket];
    } @finally {
        if (clientSocket >= 0) close(clientSocket);
        @synchronized(self) {
            if (_activeClients > 0U) _activeClients--;
        }
        [pool drain];
    }
}

- (NSString *)queryValueNamed:(NSString *)name fromRequestTarget:(NSString *)target
{
    NSRange question = [target rangeOfString:@"?"];
    if ([name length] == 0U || question.location == NSNotFound ||
        question.location + 1U >= [target length])
        return nil;

    NSString *query = [target substringFromIndex:question.location + 1U];
    NSArray *pairs = [query componentsSeparatedByString:@"&"];
    NSEnumerator *enumerator = [pairs objectEnumerator];
    NSString *pair = nil;
    NSString *prefix = [name stringByAppendingString:@"="];
    while ((pair = [enumerator nextObject]) != nil) {
        if ([pair hasPrefix:prefix]) {
            NSString *encoded = [pair substringFromIndex:[prefix length]];
            return [encoded stringByReplacingPercentEscapesUsingEncoding:NSUTF8StringEncoding];
        }
    }
    return nil;
}

- (NSString *)headerValueNamed:(NSString *)name fromRequest:(NSString *)request
{
    if ([name length] == 0U || [request length] == 0U)
        return nil;
    NSArray *lines = [request componentsSeparatedByCharactersInSet:
        [NSCharacterSet newlineCharacterSet]];
    NSEnumerator *enumerator = [lines objectEnumerator];
    NSString *line = nil;
    NSString *needleName = [name lowercaseString];
    while ((line = [enumerator nextObject]) != nil) {
        NSString *trimmed = [line stringByTrimmingCharactersInSet:
            [NSCharacterSet whitespaceAndNewlineCharacterSet]];
        NSRange colon = [trimmed rangeOfString:@":"];
        if (colon.location == NSNotFound)
            continue;
        NSString *field = [[[trimmed substringToIndex:colon.location]
            stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]]
            lowercaseString];
        if ([field isEqualToString:needleName])
            return [[trimmed substringFromIndex:colon.location + 1U]
                stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
    }
    return nil;
}

- (NSString *)accessCodeFromRequest:(NSString *)request
{
    /* D17-05: the access code is accepted from the request header only; a query-string key is never read. */
    return [self headerValueNamed:@"X-Pantheon-Observer-Key" fromRequest:request];
}

/* D17-05: constant-time comparison and global attempt limiting.  ngrok delivers Internet clients from loopback, so the
 * limit is global rather than per address: more than 5 failures inside 60 s locks access for a period that doubles on
 * each lockout (60 s up to 15 min) and resets after a successful login. */
- (BOOL)accessCodeAccepted:(NSString *)providedCode lockedOut:(BOOL *)lockedOut
{
    NSData *provided = [(providedCode != nil ? providedCode : @"") dataUsingEncoding:NSUTF8StringEncoding];
    NSData *expected = nil;
    NSTimeInterval now = [[NSDate date] timeIntervalSince1970];
    const unsigned char *a = NULL;
    const unsigned char *b = NULL;
    NSUInteger index, length;
    unsigned int difference = 0U;
    BOOL accepted = NO;

    BOOL locked = NO;
    if (lockedOut != NULL) *lockedOut = NO;
    @synchronized(self) {
        locked = (now < _authLockedUntil);
        if (!locked)
            expected = [[[_accessCode dataUsingEncoding:NSUTF8StringEncoding] retain] autorelease];
    }
    if (locked) {
        if (lockedOut != NULL) *lockedOut = YES;
        return NO;
    }
    a = (const unsigned char *)[provided bytes];
    b = (const unsigned char *)[expected bytes];
    length = [expected length];
    difference = (unsigned int)([provided length] ^ length);
    for (index = 0U; index < length; index++)
        difference |= (unsigned int)(b[index] ^ ([provided length] > 0U ? a[index % [provided length]] : 0U));
    accepted = (length > 0U && difference == 0U);

    @synchronized(self) {
        if (accepted) {
            _authFailures = 0U;
            _authLockoutSeconds = 60.0;
        } else {
            if (now - _authWindowStart > 60.0) {
                _authWindowStart = now;
                _authFailures = 0U;
            }
            _authFailures++;
            if (_authFailures > 5U) {
                _authLockedUntil = now + _authLockoutSeconds;
                _authLockoutSeconds = (_authLockoutSeconds * 2.0 > 900.0 ? 900.0 : _authLockoutSeconds * 2.0);
                _authFailures = 0U;
                _authWindowStart = now;
            }
        }
    }
    return accepted;
}

- (void)serveClient:(int)clientSocket
{
    int noSignal = 1;
    struct timeval timeout, sendTimeout;
    mach_timebase_info_data_t timebase;
    unsigned long long start;
    char requestBuffer[4097];
    size_t used = 0U, headerLength = 0U;
    double secondsPerTick;
    setsockopt(clientSocket, SOL_SOCKET, SO_NOSIGPIPE,
               &noSignal, sizeof(noSignal));
    if (mach_timebase_info(&timebase) != KERN_SUCCESS || timebase.numer == 0U || timebase.denom == 0U) return;
    secondsPerTick = ((double)timebase.numer / (double)timebase.denom) / 1.0e9;
    start = mach_absolute_time();
    /* D17-09: a client that stops reading cannot pin a slot. */
    sendTimeout.tv_sec = 10;
    sendTimeout.tv_usec = 0;
    setsockopt(clientSocket, SOL_SOCKET, SO_SNDTIMEO,
               &sendTimeout, sizeof(sendTimeout));

    while (headerLength == 0U && used < sizeof(requestBuffer) - 1U) {
        double elapsed = (double)(mach_absolute_time() - start) * secondsPerTick;
        double remaining = 3.0 - elapsed;
        size_t scan = (used > 3U ? used - 3U : 0U), i;
        ssize_t received;
        if (remaining <= 0.0) return;
        timeout.tv_sec = (long)remaining;
        timeout.tv_usec = (long)((remaining - (double)timeout.tv_sec) * 1000000.0);
        if (timeout.tv_sec == 0 && timeout.tv_usec == 0) timeout.tv_usec = 1;
        if (setsockopt(clientSocket, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0) return;
        received = recv(clientSocket, requestBuffer + used, sizeof(requestBuffer) - 1U - used, 0);
        if (received < 0 && errno == EINTR) continue;
        if (received <= 0) return;
        if ((double)(mach_absolute_time() - start) * secondsPerTick >= 3.0) return;
        used += (size_t)received;
        for (i = scan; i < used; i++) {
            if (i + 1U < used && requestBuffer[i] == '\n' && requestBuffer[i + 1U] == '\n') {
                headerLength = i + 2U; break;
            }
            if (i + 3U < used && requestBuffer[i] == '\r' && requestBuffer[i + 1U] == '\n' &&
                requestBuffer[i + 2U] == '\r' && requestBuffer[i + 3U] == '\n') {
                headerLength = i + 4U; break;
            }
        }
    }
    if (headerLength == 0U) return;
    NSMutableData *bodyPrefix = [NSMutableData dataWithBytes:requestBuffer + headerLength length:(NSUInteger)(used - headerLength)];   /* W35 */
    requestBuffer[headerLength] = '\0';

    NSString *request = [[[NSString alloc]
        initWithBytes:requestBuffer
               length:(NSUInteger)headerLength
             encoding:NSUTF8StringEncoding] autorelease];
    if (request == nil)
        return;

    NSRange lineEnd = [request rangeOfString:@"\r\n"];
    if (lineEnd.location == NSNotFound)
        lineEnd = [request rangeOfString:@"\n"];
    NSString *requestLine = (lineEnd.location == NSNotFound
        ? request
        : [request substringToIndex:lineEnd.location]);

    NSArray *parts = [requestLine componentsSeparatedByString:@" "];
    /* W35: POST is accepted on the LAN listener only (Send and Stop); the loopback/ngrok listener stays read-only. */
    BOOL isPost = ([parts count] >= 2U && [[parts objectAtIndex:0] isEqualToString:@"POST"] && !_loopbackOnly);
    if ([parts count] < 2U || (!isPost && ![[parts objectAtIndex:0] isEqualToString:@"GET"])) {
        [self sendStatus:@"405 Method Not Allowed"
             contentType:@"text/plain; charset=utf-8"
                    body:@"Remote Observer is read-only.\n"
                toSocket:clientSocket];
        return;
    }

    NSString *target = [parts objectAtIndex:1];
    NSString *path = target;
    NSRange question = [target rangeOfString:@"?"];
    if (question.location != NSNotFound)
        path = [target substringToIndex:question.location];

    if (isPost) {
        [self w35ServeControlRequest:request path:path body:bodyPrefix toSocket:clientSocket];
        return;
    }

    if ([path isEqualToString:@"/"]) {
        [self sendStatus:@"200 OK"
             contentType:@"text/html; charset=utf-8"
                    body:[self dashboardHTML]
                toSocket:clientSocket];
        return;
    }

    if ([path isEqualToString:@"/favicon.ico"]) {
        [self sendStatus:@"204 No Content"
             contentType:@"image/x-icon"
                    body:@""
                toSocket:clientSocket];
        return;
    }

    if (![path isEqualToString:@"/api/status"] &&
        ![path isEqualToString:@"/api/progress"] &&
        ![path isEqualToString:@"/api/details"] &&
        ![path isEqualToString:@"/api/investigation"] &&
        ![path isEqualToString:@"/api/progress-report"]) {
        [self sendStatus:@"404 Not Found"
             contentType:@"text/plain; charset=utf-8"
                    body:@"Not found.\n"
                toSocket:clientSocket];
        return;
    }

    NSString *providedCode = [self accessCodeFromRequest:request];
    BOOL lockedOut = NO;
    if (![self accessCodeAccepted:providedCode lockedOut:&lockedOut]) {
        if (lockedOut) {
            [self sendStatus:@"429 Too Many Requests"
                 contentType:@"application/json; charset=utf-8"
                        body:@"{\"ok\":false,\"error\":\"locked_out\"}"
                    toSocket:clientSocket];
            return;
        }
        [self sendStatus:@"403 Forbidden"
             contentType:@"application/json; charset=utf-8"
                    body:@"{\"ok\":false,\"error\":\"access_denied\"}"
                toSocket:clientSocket];
        return;
    }

    if ([path isEqualToString:@"/api/progress-report"]) {   /* owner, 15 Dec 2026: the remote page offers the Progress Report only */
        /* D17-05: export has its own authorisation decision, the dedicated export gate, evaluated identically for every
         * session.  The transport (LAN or ngrok) is orthogonal and neither grants nor denies export. */
        if (![self exportPermitted]) {
            [self sendStatus:@"403 Forbidden" contentType:@"application/json; charset=utf-8"
                        body:@"{\"ok\":false,\"error\":\"export_not_permitted\"}" toSocket:clientSocket];
            return;
        }
        [self sendRetainedTaskArchiveToSocket:clientSocket taskIdentifier:[self queryValueNamed:@"task" fromRequestTarget:target] product:@"progress"];
        return;
    }

    {
        NSString *afterText = [self queryValueNamed:@"after" fromRequestTarget:target];
        NSString *clientEpoch = [self queryValueNamed:@"epoch" fromRequestTarget:target];
        BOOL sameEpoch = ([clientEpoch length] > 0U && [clientEpoch isEqualToString:_observerEpoch]);
        unsigned long long afterRevision = 0ULL;
        unsigned long long revision = 0ULL;
        BOOL timedOut = NO;
        NSDictionary *snapshot = nil;
        if ([afterText length] > 0U)
            afterRevision = (unsigned long long)strtoull([afterText UTF8String], NULL, 10);

        /* D18-18: at most 4 of the 8 client slots may be held by long-polls,
         * so authenticated waiters can never exhaust the listener. */
        BOOL mayWait = NO;
        @synchronized(self) {
            if (![path isEqual:@"/api/details"] && ![path isEqual:@"/api/investigation"] && _activeLongPolls < 4U) { _activeLongPolls++; mayWait = YES; }
        }
        [_snapshotCondition lock];
        for (;;) {
            BOOL running = NO;
            @synchronized(self) {
                revision = _observerRevision;
                running = _running;
            }
            /* D17-01: a revision from another epoch (restart) or ahead of this server is stale: answer at once. */
            if (!mayWait || !running || !sameEpoch || afterRevision == 0ULL ||
                revision > afterRevision || afterRevision > revision)
                break;
            NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:50.0];
            if (![_snapshotCondition waitUntilDate:deadline]) {
                timedOut = YES;
                break;
            }
        }
        @synchronized(self) {
            revision = _observerRevision;
            snapshot = [_snapshot retain];
            if (mayWait && _activeLongPolls > 0U) _activeLongPolls--;
        }
        [_snapshotCondition unlock];

        if (timedOut && sameEpoch && afterRevision != 0ULL && revision == afterRevision) {
            [snapshot release];
            [self sendStatus:@"204 No Content"
                 contentType:@"application/json; charset=utf-8"
                        body:@""
                    toSocket:clientSocket];
            return;
        }

        NSMutableDictionary *response = [NSMutableDictionary dictionary];
        if (snapshot != nil) {
            NSDictionary *publicSnapshot=([path isEqual:@"/api/progress"] ? [[self class] w33ProgressForSnapshot:snapshot] :
                ([path isEqual:@"/api/details"] ? [[self class] w33DetailsForSnapshot:snapshot] :
                ([path isEqual:@"/api/investigation"] ? [[self class] w57InvestigationForSnapshot:snapshot
                    evidence:(NSUInteger)MAX(1,MIN(5000,[[self queryValueNamed:@"evidence" fromRequestTarget:target] intValue]))
                    story:(NSUInteger)MAX(1,MIN(5000,[[self queryValueNamed:@"story" fromRequestTarget:target] intValue]))] :
                [[self class] w33StatusForSnapshot:snapshot])));
            [response addEntriesFromDictionary:publicSnapshot];
        }
        [response setObject:[NSNumber numberWithDouble:[[NSDate date] timeIntervalSince1970]]
                     forKey:@"observer_response_unix"];
        [response setObject:[NSNumber numberWithUnsignedLongLong:revision]
                     forKey:@"observer_revision"];
        [response setObject:_observerEpoch forKey:@"observer_epoch"];
        [response setObject:[NSNumber numberWithBool:[self exportPermitted]] forKey:@"export_permitted"];
        {
            BOOL canControl = NO;
            @synchronized(self) { canControl = (!_loopbackOnly && _controlTarget != nil); }
            [response setObject:[NSNumber numberWithBool:canControl] forKey:@"can_control"];   /* W35 */
        }
        [response setObject:[NSNumber numberWithBool:YES] forKey:@"ok"];

        NSString *json = [PCJSON stringify:response];
        if (json == nil)
            json = @"{\"ok\":false,\"error\":\"encoding_failed\"}";
        [snapshot release];

        [self sendStatus:@"200 OK"
             contentType:@"application/json; charset=utf-8"
                    body:json
                toSocket:clientSocket];
    }
}

/* W35: LAN Send and Stop.  The same password header as every other API request authorises them (browsers cannot add a
 * custom header cross-site without a CORS preflight, which this server never grants).  The action runs on the main thread
 * through the same code as the Mac's own Send and Stop; if the Mac has not picked it up within 15 s (a dialog is open),
 * nothing is done and the phone is told so. */
- (void)w35ServeControlRequest:(NSString *)request path:(NSString *)path body:(NSMutableData *)body toSocket:(int)clientSocket
{
    BOOL isSend = [path isEqualToString:@"/api/send"];
    BOOL isStop = [path isEqualToString:@"/api/stop"];
    NSString *providedCode = nil, *lengthText = nil, *contentType = nil, *text = nil;
    BOOL lockedOut = NO;
    long long length = 0LL;
    id target = nil;
    if (!isSend && !isStop) {
        [self sendStatus:@"404 Not Found" contentType:@"text/plain; charset=utf-8" body:@"Not found.\n" toSocket:clientSocket];
        return;
    }
    providedCode = [self accessCodeFromRequest:request];
    if (![self accessCodeAccepted:providedCode lockedOut:&lockedOut]) {
        [self sendStatus:(lockedOut ? @"429 Too Many Requests" : @"403 Forbidden") contentType:@"application/json; charset=utf-8"
                    body:(lockedOut ? @"{\"ok\":false,\"error\":\"locked_out\"}" : @"{\"ok\":false,\"error\":\"access_denied\"}")
                toSocket:clientSocket];
        return;
    }
    @synchronized(self) { target = [[_controlTarget retain] autorelease]; }
    if (target == nil) {
        [self sendStatus:@"403 Forbidden" contentType:@"application/json; charset=utf-8"
                    body:@"{\"ok\":false,\"error\":\"control_unavailable\"}" toSocket:clientSocket];
        return;
    }

    lengthText = [self headerValueNamed:@"Content-Length" fromRequest:request];
    if ([lengthText length] > 0U) {
        NSCharacterSet *nonDigits = [[NSCharacterSet decimalDigitCharacterSet] invertedSet];
        if ([lengthText length] > 9U || [lengthText rangeOfCharacterFromSet:nonDigits].location != NSNotFound) {
            [self sendStatus:@"400 Bad Request" contentType:@"application/json; charset=utf-8"
                        body:@"{\"ok\":false,\"error\":\"bad_length\"}" toSocket:clientSocket];
            return;
        }
        length = strtoll([lengthText UTF8String], NULL, 10);
    }
    if (length > 16384LL) {
        [self sendStatus:@"413 Payload Too Large" contentType:@"application/json; charset=utf-8"
                    body:@"{\"ok\":false,\"error\":\"too_large\"}" toSocket:clientSocket];
        return;
    }
    if (isSend) {
        contentType = [[self headerValueNamed:@"Content-Type" fromRequest:request] lowercaseString];
        if (![contentType hasPrefix:@"application/x-www-form-urlencoded"] || length <= 0LL) {
            [self sendStatus:@"400 Bad Request" contentType:@"application/json; charset=utf-8"
                        body:@"{\"ok\":false,\"error\":\"form_body_required\"}" toSocket:clientSocket];
            return;
        }
    }
    {
        NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:5.0];
        char chunk[4096];
        while ((long long)[body length] < length) {
            struct timeval timeout;
            NSTimeInterval remaining = [deadline timeIntervalSinceNow];
            ssize_t received;
            if (remaining <= 0.0) return;
            timeout.tv_sec = (long)remaining;
            timeout.tv_usec = (long)((remaining - (double)timeout.tv_sec) * 1000000.0);
            if (timeout.tv_sec == 0 && timeout.tv_usec == 0) timeout.tv_usec = 1;
            if (setsockopt(clientSocket, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0) return;
            received = recv(clientSocket, chunk, sizeof(chunk), 0);
            if (received < 0 && errno == EINTR) continue;
            if (received <= 0) return;
            [body appendBytes:chunk length:(NSUInteger)received];
        }
        if ((long long)[body length] > length) [body setLength:(NSUInteger)length];
    }
    if (isSend) {
        NSString *form = [[[NSString alloc] initWithData:body encoding:NSUTF8StringEncoding] autorelease];
        NSEnumerator *pairs = [[form componentsSeparatedByString:@"&"] objectEnumerator];
        NSString *pair = nil;
        while (form != nil && (pair = [pairs nextObject]) != nil) {
            if ([pair hasPrefix:@"text="]) {
                NSString *raw = [[pair substringFromIndex:5U] stringByReplacingOccurrencesOfString:@"+" withString:@" "];
                text = [raw stringByReplacingPercentEscapesUsingEncoding:NSUTF8StringEncoding];
                break;
            }
        }
        text = [text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        if ([text length] == 0U) {
            [self sendStatus:@"400 Bad Request" contentType:@"application/json; charset=utf-8"
                        body:@"{\"ok\":false,\"error\":\"empty_message\"}" toSocket:clientSocket];
            return;
        }
    }

    {
        NSCondition *condition = [[[NSCondition alloc] init] autorelease];
        NSMutableDictionary *job = [NSMutableDictionary dictionaryWithObjectsAndKeys:
            (isSend ? @"send" : @"stop"), @"action", condition, @"condition", nil];
        NSDictionary *outcome = nil;
        NSString *status = nil, *json = nil;
        int code = 503;
        if (text != nil) [job setObject:text forKey:@"text"];
        [target performSelectorOnMainThread:@selector(w35PerformRemoteControl:) withObject:job waitUntilDone:NO];
        [condition lock];
        {
            NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:15.0];
            while ([job objectForKey:@"outcome"] == nil) {
                if (![condition waitUntilDate:deadline]) {
                    if ([job objectForKey:@"started"] == nil) { [job setObject:@"yes" forKey:@"abandoned"]; break; }
                    deadline = [NSDate dateWithTimeIntervalSinceNow:15.0];   /* started: the Mac finishes what it began */
                }
            }
            outcome = [[[job objectForKey:@"outcome"] retain] autorelease];
        }
        [condition unlock];
        if (outcome == nil)
            outcome = [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithInt:503], @"code",
                @"The Mac is busy (a dialog may be open). Nothing was done; try again.", @"message", nil];
        code = [[outcome objectForKey:@"code"] intValue];
        status = (code == 200 ? @"200 OK" : (code == 202 ? @"202 Accepted" : (code == 409 ? @"409 Conflict" : @"503 Service Unavailable")));
        json = [PCJSON stringify:[NSDictionary dictionaryWithObjectsAndKeys:
            [NSNumber numberWithBool:(code == 200 || code == 202)], @"ok",
            ([outcome objectForKey:@"message"] != nil ? [outcome objectForKey:@"message"] : @""), @"message", nil]];
        [self sendStatus:status contentType:@"application/json; charset=utf-8"
                    body:(json != nil ? json : @"{\"ok\":false}") toSocket:clientSocket];
    }
}

- (void)sendStatus:(NSString *)status
       contentType:(NSString *)contentType
              body:(NSString *)body
          toSocket:(int)socketDescriptor
{
    NSData *bodyData = [(body != nil ? body : @"")
        dataUsingEncoding:NSUTF8StringEncoding];
    NSString *header = [NSString stringWithFormat:
        @"HTTP/1.1 %@\r\n"
         "Content-Type: %@\r\n"
         "Content-Length: %u\r\n"
         "Cache-Control: no-store, no-cache, must-revalidate\r\n"
         "Pragma: no-cache\r\n"
         "X-Content-Type-Options: nosniff\r\n"
         "X-Frame-Options: DENY\r\n"
         "Content-Security-Policy: default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'\r\n"
         "Connection: close\r\n\r\n",
        status,
        contentType,
        (unsigned int)[bodyData length]];
    NSData *headerData = [header dataUsingEncoding:NSUTF8StringEncoding];
    if (!PCRemoteObserverSendAll(socketDescriptor, headerData))
        return;
    PCRemoteObserverSendAll(socketDescriptor, bodyData);
}

- (NSString *)dashboardHTML
{
    /* Remote page (owner, 15 Dec 2026): one page for phone, tablet and computer; modern browsers only.
     * W57 (owner, 17 Dec): Right now, the investigation at a glance, tappable sections in the desktop's names, and Pantheon's own
     * words for each step; no tool names or record identifiers. */
    return @"<!DOCTYPE html>\n"
    "<html lang=\"en\">\n"
    "<head>\n"
    "<meta charset=\"utf-8\">\n"
    "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1,viewport-fit=cover\">\n"
    "<meta name=\"referrer\" content=\"no-referrer\">\n"
    "<meta name=\"theme-color\" content=\"#ffffff\" media=\"(prefers-color-scheme: light)\">\n"
    "<meta name=\"theme-color\" content=\"#171a20\" media=\"(prefers-color-scheme: dark)\">\n"
    "<title>Pantheon Code</title>\n"
    "<style>\n"
    ":root{color-scheme:light dark;--bg:#f4f5f7;--panel:#fff;--line:#dfe2e7;--ink:#15181d;--mute:#5b6370;--acc:#1f5fd6;--accInk:#fff;--accSoft:#e6eefc;--me:#e6eefc;--warnBg:#fff3d6;--warn:#7a4a00;--stop:#b3261e;--stopSoft:#fde8e6;--ok:#1d6b3a;--okSoft:#e3f3e8;--chip:#eef0f3;--shadow:0 1px 2px rgba(16,24,40,.06),0 1px 3px rgba(16,24,40,.08)}\n"
    "@media(prefers-color-scheme:dark){:root{--bg:#0d0f13;--panel:#171a20;--line:#2a2f38;--ink:#eceef2;--mute:#a3abb8;--acc:#7aa8ff;--accInk:#0d0f13;--accSoft:#1c2a44;--me:#1c2a44;--warnBg:#3a2c0c;--warn:#ffd27a;--stop:#ff8a80;--stopSoft:#3a1714;--ok:#7fd3a0;--okSoft:#15301f;--chip:#232731;--shadow:none}}\n"
    "*{box-sizing:border-box;min-width:0}\n"
    "html,body{height:100%}\n"
    "body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 -apple-system,BlinkMacSystemFont,\"Helvetica Neue\",Helvetica,Arial,sans-serif;-webkit-text-size-adjust:100%;overflow-x:hidden}\n"
    "body.locked{overflow:hidden}\n"
    "button{font:inherit;color:inherit;cursor:pointer}\n"
    "button:focus-visible,textarea:focus-visible,input:focus-visible{outline:3px solid var(--acc);outline-offset:2px}\n"
    ".hidden{display:none!important}\n"
    ".app{display:flex;flex-direction:column;min-height:100%;max-width:1180px;margin:0 auto}\n"
    "header{position:sticky;top:0;z-index:5;display:flex;align-items:center;gap:12px;padding:12px max(16px,env(safe-area-inset-right)) 12px max(16px,env(safe-area-inset-left));padding-top:max(12px,env(safe-area-inset-top));background:var(--panel);border-bottom:1px solid var(--line)}\n"
    ".mark{width:30px;height:30px;border-radius:8px;background:var(--ink);color:var(--bg);display:grid;place-items:center;font-weight:700;font-size:15px;flex:none}\n"
    ".title{flex:1;line-height:1.25}\n"
    ".title b,.title span{display:block;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\n"
    ".title b{font-size:17px}.title span{font-size:13px;color:var(--mute)}\n"
    ".chip{display:inline-flex;align-items:center;gap:7px;padding:5px 11px;border-radius:999px;background:var(--chip);font-size:14px;font-weight:600;white-space:nowrap}\n"
    ".chip i{width:8px;height:8px;border-radius:50%;background:var(--mute)}\n"
    ".chip.run i{background:var(--acc);animation:pulse 1.4s ease-in-out infinite}\n"
    ".chip.wait{background:var(--warnBg);color:var(--warn)}.chip.wait i{background:var(--warn)}\n"
    ".chip.done i{background:var(--ok)}\n"
    "@keyframes pulse{50%{opacity:.25}}\n"
    ".stop{border:1px solid var(--stop);color:var(--stop);background:none;border-radius:8px;padding:6px 12px;min-height:36px;font-weight:600}\n"
    "@media(max-width:420px){header .mark{display:none}}\n"
    ".now{margin:14px 16px 0;padding:16px 18px;border-radius:14px;background:var(--panel);border:1px solid var(--line);box-shadow:var(--shadow)}\n"
    ".eyebrow{font-size:12px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;color:var(--acc)}\n"
    ".nowstory{margin:4px 0 6px;font-size:18px;line-height:1.45;font-weight:500;overflow-wrap:anywhere;display:-webkit-box;-webkit-line-clamp:4;-webkit-box-orient:vertical;overflow:hidden}\n"
    ".nowmeta{display:flex;gap:10px;align-items:baseline;font-size:14px;color:var(--mute)}\n"
    ".nowmeta strong{flex:1;font-weight:600;color:var(--ink)}\n"
    ".nowmeta span{font-variant-numeric:tabular-nums;white-space:nowrap}\n"
    ".offline{margin:10px 16px 0;padding:8px 14px;border-radius:10px;background:var(--chip);color:var(--mute);font-size:14px}\n"
    ".wait{margin:4px 0 6px;font-size:18px;line-height:1.45;overflow-wrap:anywhere}.wait b{font-weight:700;color:var(--warn)}\n"
    ".waitnote{margin:0 0 8px;font-size:14px;color:var(--mute)}\n"
    ".nowstory.said{font-size:15px;font-weight:400;color:var(--mute);-webkit-line-clamp:3}.nowstory.said:before{content:'Pantheon said: ';font-weight:600}\n"
    ".tiles{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;padding:14px 16px 0}\n"
    ".tile{display:flex;flex-direction:column;justify-content:flex-start;align-items:stretch;border:1px solid var(--line);background:var(--panel);border-radius:14px;padding:12px 14px;text-align:left;min-height:84px;box-shadow:var(--shadow);transition:border-color .15s,transform .15s}\n"
    ".tile:hover{border-color:var(--acc)}.tile:active{transform:scale(.98)}\n"
    ".tile b{display:block;font-size:28px;line-height:1.1;font-variant-numeric:tabular-nums}\n"
    ".tile span{display:block;font-weight:600;font-size:14px}\n"
    ".tile small{display:block;color:var(--mute);font-size:12px;line-height:1.35;margin-top:2px}\n"
    ".tile[aria-pressed=true]{border-color:var(--acc);background:var(--accSoft)}\n"
    "@media(max-width:620px){.tiles{grid-template-columns:repeat(2,minmax(0,1fr))}}\n"
    ".body{flex:1;display:flex;flex-direction:column;gap:0}\n"
    ".col{padding:14px 16px 24px}\n"
    ".storycol{order:-1}\n"
    "h2{font-size:13px;font-weight:700;letter-spacing:.04em;text-transform:uppercase;color:var(--mute);margin:6px 0 10px}\n"
    ".secs{display:flex;flex-direction:column;gap:10px;margin-bottom:22px}\n"
    ".sec{background:var(--panel);border:1px solid var(--line);border-radius:14px;box-shadow:var(--shadow)}\n"
    ".sechead{display:flex;align-items:center;gap:10px;width:100%;border:0;background:none;padding:14px 16px;text-align:left;min-height:56px}\n"
    ".sechead b{font-size:16px}\n"
    ".count{flex:none;min-width:24px;padding:1px 8px;border-radius:999px;background:var(--chip);font-size:13px;font-weight:700;text-align:center}\n"
    ".peek{flex:1;color:var(--mute);font-size:14px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}\n"
    ".chev{flex:none;color:var(--mute);font-size:20px;line-height:1;transition:transform .15s}\n"
    ".sec.open .chev{transform:rotate(90deg)}\n"
    ".back{display:none;flex:none;font-size:26px;line-height:1;color:var(--acc)}\n"
    ".secbody{display:none;padding:0 16px 16px}\n"
    ".sec.open .secbody{display:block}\n"
    ".sec.open .peek{visibility:hidden}\n"
    ".item{border-top:1px solid var(--line);padding:12px 0}\n"
    ".item:first-child{border-top:0;padding-top:2px}\n"
    ".item.tap{cursor:pointer}\n"
    ".claim{overflow-wrap:anywhere;white-space:pre-wrap}\n"
    ".lab{display:inline-block;margin:0 0 4px;padding:1px 9px;border-radius:999px;font-size:12px;font-weight:700;background:var(--chip);color:var(--mute)}\n"
    ".lab.good{background:var(--okSoft);color:var(--ok)}\n"
    ".lab.live{background:var(--accSoft);color:var(--acc)}\n"
    ".lab.bad{background:var(--stopSoft);color:var(--stop)}\n"
    ".when{font-size:12px;color:var(--mute);margin-top:2px}\n"
    ".hint{font-size:13px;color:var(--acc);margin-top:4px}\n"
    ".extra{display:none;margin-top:8px;padding:10px 12px;border-radius:10px;background:var(--bg)}\n"
    ".item.open .extra{display:block}\n"
    ".extra h4{margin:8px 0 2px;font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.04em;color:var(--mute)}\n"
    ".extra h4:first-child{margin-top:0}\n"
    ".extra ul{margin:2px 0 0;padding-left:20px}.extra p{margin:2px 0 0;white-space:pre-wrap;overflow-wrap:anywhere}\n"
    ".big{font-size:17px;font-weight:500;margin:0 0 10px;white-space:pre-wrap;overflow-wrap:anywhere}\n"
    ".para h4{margin:12px 0 2px;font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.04em;color:var(--mute)}\n"
    ".para p{margin:0;white-space:pre-wrap;overflow-wrap:anywhere}\n"
    ".report{margin-top:6px;padding:12px;border-radius:10px;background:var(--bg);white-space:pre-wrap;overflow-wrap:anywhere;font-size:15px;max-height:none}\n"
    ".more{display:block;width:100%;margin-top:10px;min-height:44px;border:1px solid var(--line);border-radius:10px;background:var(--panel);font-weight:600;color:var(--acc)}\n"
    ".empty{color:var(--mute)}\n"
    "ol.story{list-style:none;margin:0;padding:0 0 0 4px}\n"
    "ol.story li{position:relative;padding:0 0 16px 22px;cursor:pointer}\n"
    "ol.story li:before{content:\"\";position:absolute;left:4px;top:7px;width:9px;height:9px;border-radius:50%;background:var(--acc)}\n"
    "ol.story li:after{content:\"\";position:absolute;left:8px;top:20px;bottom:-2px;width:1px;background:var(--line)}\n"
    "ol.story li:last-child:after{display:none}\n"
    "ol.story li.old:before{background:var(--line)}\n"
    "ol.story .t{font-size:12px;color:var(--mute);font-variant-numeric:tabular-nums}\n"
    "ol.story p{margin:1px 0 0;overflow-wrap:anywhere;white-space:pre-wrap;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}\n"
    "ol.story li.full p{display:block;overflow:visible}\n"
    "code{font:.9em/1.4 ui-monospace,Menlo,monospace;background:var(--chip);padding:0 4px;border-radius:4px}\n"
    "ol.story .less{display:none}ol.story li.full .less{display:block}\n"
    ".block{margin-bottom:22px}\n"
    ".msgs{display:flex;flex-direction:column;gap:14px;max-width:760px}\n"
    ".msg{max-width:92%}\n"
    ".who{font-size:13px;color:var(--mute);margin-bottom:3px}\n"
    ".txt{white-space:pre-wrap;overflow-wrap:anywhere;padding:10px 14px}\n"
    ".msg.me{align-self:flex-end}.msg.me .who{text-align:right}\n"
    ".msg.me .txt{background:var(--me);border-radius:16px 16px 4px 16px}\n"
    ".msg.pc .txt{background:var(--panel);border:1px solid var(--line);border-radius:16px 16px 16px 4px}\n"
    "dl{display:grid;grid-template-columns:auto 1fr;gap:8px 16px;margin:0}\n"
    "dt{color:var(--mute)}dd{margin:0;text-align:right;font-variant-numeric:tabular-nums}\n"
    "h3{font-size:13px;color:var(--mute);font-weight:600;margin:22px 0 8px}\n"
    ".first{margin-top:0}\n"
    ".runs{list-style:none;margin:0;padding:0;font-size:14px}\n"
    ".runs li{display:flex;justify-content:space-between;gap:10px;padding:6px 0;border-bottom:1px solid var(--line)}\n"
    ".dl{border:1px solid var(--line);background:var(--panel);border-radius:10px;padding:10px 14px;min-height:44px;width:100%;text-align:left;font-weight:600}\n"
    ".dl:disabled{color:var(--mute);font-weight:500;cursor:default}\n"
    ".note{font-size:13px;color:var(--mute);margin-top:6px}\n"
    ".composer,.readonly{position:sticky;bottom:0;background:var(--panel);border-top:1px solid var(--line);padding:10px max(16px,env(safe-area-inset-right)) max(10px,env(safe-area-inset-bottom)) max(16px,env(safe-area-inset-left))}\n"
    ".row{display:flex;gap:8px;align-items:flex-end;max-width:760px}\n"
    "textarea{flex:1;resize:none;font:inherit;font-size:16px;line-height:1.4;padding:10px 14px;border:1px solid var(--line);border-radius:20px;background:var(--bg);color:var(--ink);max-height:160px;min-height:44px}\n"
    ".send{flex:none;width:44px;height:44px;border-radius:50%;border:0;background:var(--acc);color:var(--accInk);font-size:20px;font-weight:700}\n"
    ".send:disabled{opacity:.4;cursor:default}\n"
    ".readonly{font-size:14px;color:var(--mute);text-align:center}\n"
    ".scrim{position:fixed;inset:0;background:rgba(0,0,0,.4);display:grid;place-items:end center;z-index:40}\n"
    ".sheet{background:var(--panel);width:min(440px,100%);border-radius:16px 16px 0 0;padding:20px 20px max(20px,env(safe-area-inset-bottom))}\n"
    ".sheet h2{margin:0 0 6px;font-size:19px;text-transform:none;letter-spacing:0;color:var(--ink)}.sheet p{margin:0 0 16px;color:var(--mute)}\n"
    ".btns{display:flex;gap:10px}.btns button{flex:1;min-height:46px;border-radius:10px;border:1px solid var(--line);background:var(--panel);font-weight:600}\n"
    ".btns .danger{background:var(--stop);border-color:var(--stop);color:var(--accInk)}\n"
    ".login{max-width:400px;margin:12vh auto;padding:28px 24px;background:var(--panel);border:1px solid var(--line);border-radius:16px}\n"
    ".login h1{font-size:24px;margin:14px 0 4px}.login p{margin:0 0 18px;color:var(--mute)}\n"
    ".login input{width:100%;font-size:16px;padding:12px 14px;border:1px solid var(--line);border-radius:10px;background:var(--bg);color:var(--ink);min-height:46px}\n"
    ".login button{width:100%;margin-top:12px;min-height:46px;border:0;border-radius:10px;background:var(--acc);color:var(--accInk);font-weight:700}\n"
    ".bad{color:var(--stop);font-weight:600;margin-top:10px}\n"
    "@media(max-width:899px){\n"
    " .sec.open{position:fixed;inset:0;z-index:30;border:0;border-radius:0;overflow-y:auto;-webkit-overflow-scrolling:touch;background:var(--panel);padding-bottom:env(safe-area-inset-bottom)}\n"
    " .sec.open .sechead{position:sticky;top:0;z-index:1;background:var(--panel);border-bottom:1px solid var(--line);padding-top:max(14px,env(safe-area-inset-top))}\n"
    " .sec.open .back{display:block}.sec.open .chev,.sec.open .peek{display:none}\n"
    " .sec.open .secbody{padding-top:12px}\n"
    "}\n"
    "@media(min-width:900px){\n"
    " .body{display:grid;grid-template-columns:minmax(0,1fr) 380px;align-items:start}\n"
    " .storycol{order:0;position:sticky;top:70px;max-height:calc(100vh - 80px);overflow-y:auto}\n"
    " .scrim{place-items:center}.sheet{border-radius:16px}\n"
    "}\n"
    "@media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}\n"
    "</style>\n"
    "</head>\n"
    "<body>\n"
    "<form id=\"login\" class=\"login\" onsubmit=\"begin();return false;\">\n"
    " <div class=\"mark\" aria-hidden=\"true\">P</div>\n"
    " <h1>Pantheon Code</h1>\n"
    " <p>Enter the remote password set in Pantheon Code’s Preferences.</p>\n"
    " <input id=\"code\" type=\"password\" maxlength=\"64\" autocomplete=\"current-password\" aria-label=\"Password\" placeholder=\"Password\">\n"
    " <button type=\"submit\">Open</button>\n"
    " <div id=\"loginError\" class=\"bad\" role=\"alert\" aria-live=\"polite\"></div>\n"
    "</form>\n"
    "\n"
    "<div id=\"app\" class=\"app hidden\">\n"
    " <header>\n"
    "  <div class=\"mark\" aria-hidden=\"true\">P</div>\n"
    "  <div class=\"title\"><b id=\"title\">Pantheon Code</b><span id=\"subtitle\"></span></div>\n"
    "  <span id=\"chip\" class=\"chip\"><i></i><span id=\"chipText\">Connecting</span></span>\n"
    "  <button id=\"stopButton\" class=\"stop hidden\" onclick=\"stopTask()\">Stop</button>\n"
    " </header>\n"
    " <section class=\"now\" aria-label=\"Right now\"><div class=\"eyebrow\">Right now</div><p id=\"nowWait\" class=\"wait hidden\" role=\"status\" aria-live=\"polite\"></p><p id=\"nowNote\" class=\"waitnote hidden\"></p><p id=\"nowStory\" class=\"nowstory hidden\"></p><div class=\"nowmeta\"><strong id=\"nowText\">Connecting…</strong><span id=\"nowTime\"></span></div></section>\n"
    " <div id=\"offline\" class=\"offline hidden\" role=\"status\" aria-live=\"polite\"></div>\n"
    " <div id=\"tiles\" class=\"tiles hidden\" aria-label=\"The investigation at a glance\"></div>\n"
    " <div class=\"body\">\n"
    "  <div class=\"col\">\n"
    "   <div id=\"sections\" class=\"secs hidden\"></div>\n"
    "   <section class=\"block\" aria-label=\"Conversation\"><h2>Conversation</h2><div id=\"msgs\" class=\"msgs\"></div><p id=\"msgsEmpty\" class=\"empty\">No messages yet.</p></section>\n"
    "   <section id=\"taskBlock\" class=\"block\" aria-label=\"This task\"></section>\n"
    "  </div>\n"
    "  <aside id=\"storyCol\" class=\"col storycol hidden\" aria-label=\"What Pantheon has been doing\"><h2>What Pantheon has been doing</h2><ol id=\"story\" class=\"story\"></ol><button id=\"storyMore\" class=\"more hidden\" onclick=\"moreStory()\"></button><p id=\"storyOlder\" class=\"note hidden\">Earlier steps are in Pantheon Code.</p></aside>\n"
    " </div>\n"
    " <div id=\"control\" class=\"composer hidden\">\n"
    "  <div class=\"row\"><textarea id=\"controlText\" rows=\"1\" maxlength=\"8000\" placeholder=\"Message Pantheon\" aria-label=\"Message Pantheon\" onkeydown=\"controlKey(event)\" oninput=\"grow()\"></textarea><button id=\"sendButton\" class=\"send\" aria-label=\"Send\" onclick=\"sendMessage()\">↑</button></div>\n"
    "  <div id=\"controlResult\" class=\"note\" role=\"status\" aria-live=\"polite\">Return sends · Shift-Return for a new line</div>\n"
    " </div>\n"
    " <div id=\"readonly\" class=\"readonly hidden\">View only. Messages and Stop work on your home network.</div>\n"
    "</div>\n"
    "\n"
    "<div id=\"stopSheet\" class=\"scrim hidden\"><div class=\"sheet\" role=\"dialog\" aria-modal=\"true\" aria-labelledby=\"stopHeading\">\n"
    " <h2 id=\"stopHeading\">Stop this task?</h2><p>Pantheon stops after the step it is on. You can continue it later.</p>\n"
    " <div class=\"btns\"><button id=\"stopCancel\" onclick=\"closeStop()\">Keep going</button><button class=\"danger\" onclick=\"confirmStop()\">Stop</button></div>\n"
    "</div></div>\n"
    "\n"
    "<script>\n"
    "var accessCode='',lastSnapshot=null,detailSnapshot=null,observerRevision=0,observerEpoch='',connected=false,requestInFlight=false,detailInFlight=false,detailGeneration=0,loginGeneration=0;\n"
    "var position=null,story=[],storyTotal=0,storyOlder=false,openSteps={},positionTask='',positionEpoch='',positionStamp=-1,positionInFlight=false,positionAgain=false,positionGeneration=0,evidenceWanted=25,storyWanted=40,storyShown=12,openSection='',openItems={};\n"
    "function byId(x){return document.getElementById(x);}\n"
    "function show(id,on){var e=byId(id),c=(e.className||'').replace(/\\s*\\bhidden\\b/g,'');e.className=on?c:(c?c+' hidden':'hidden');}\n"
    "function clearNode(n){while(n.firstChild)n.removeChild(n.firstChild);}\n"
    "function el(tag,cls,text){var e=document.createElement(tag);if(cls)e.className=cls;if(text!=null)e.textContent=text;return e;}\n"
    "function add(p,c){p.appendChild(c);return c;}\n"
    "/* Pantheon's words may carry **bold** and `code`: shown as such, built as elements (never as HTML). */\n"
    "function inline(p,t){var re=/(\\*\\*[^*\\n]+\\*\\*|`[^`\\n]+`)/g,last=0,m,x;t=String(t||'');\n"
    " while((m=re.exec(t))){if(m.index>last)p.appendChild(document.createTextNode(t.slice(last,m.index)));x=m[0];if(x.charAt(0)==='`')add(p,el('code','',x.slice(1,-1)));else add(p,el('b','',x.slice(2,-2)));last=m.index+x.length;}\n"
    " if(last<t.length)p.appendChild(document.createTextNode(t.slice(last)));return p;}\n"
    "\n"
    "/* Sign-in.  The password is kept in this browser only after Pantheon has accepted it. */\n"
    "function resetPosition(){position=null;story=[];storyTotal=0;storyOlder=false;openSteps={};positionTask='';positionEpoch='';positionStamp=-1;positionInFlight=false;positionAgain=false;positionGeneration++;evidenceWanted=25;storyWanted=40;storyShown=12;openSection='';openItems={};}\n"
    "function begin(){accessCode=byId('code').value;if(!accessCode)return;loginGeneration++;requestInFlight=false;detailInFlight=false;observerRevision=0;observerEpoch='';lastSnapshot=null;detailSnapshot=null;detailGeneration++;resetPosition();load();}\n"
    "function rememberLogin(){try{localStorage.setItem('pantheonObserverKey',accessCode);}catch(e){}}\n"
    "function showLogin(message){show('app',false);show('login',true);byId('loginError').textContent=message||'';}\n"
    "function logout(){loginGeneration++;detailGeneration++;requestInFlight=false;detailInFlight=false;connected=false;accessCode='';lastSnapshot=null;detailSnapshot=null;resetPosition();byId('code').value='';controlBusy(false);showLogin('');try{localStorage.removeItem('pantheonObserverKey');}catch(e){}}\n"
    "function denied(){logout();byId('loginError').textContent='Password not accepted.';}\n"
    "\n"
    "function request(method,url,done,responseType){var x=new XMLHttpRequest(),generation=loginGeneration;x.open(method,url,true);if(responseType)x.responseType=responseType;x.setRequestHeader('X-Pantheon-Observer-Key',accessCode);x.setRequestHeader('ngrok-skip-browser-warning','pantheon-code');x.onreadystatechange=function(){if(x.readyState!==4||generation!==loginGeneration)return;if(x.status===401){denied();return;}done(x);};x.send(null);}\n"
    "function post(url,body,done){var x=new XMLHttpRequest(),generation=loginGeneration;x.open('POST',url,true);x.setRequestHeader('X-Pantheon-Observer-Key',accessCode);x.setRequestHeader('Content-Type','application/x-www-form-urlencoded');x.onreadystatechange=function(){if(x.readyState!==4||generation!==loginGeneration)return;if(x.status===401||x.status===403&&x.responseText.indexOf('access_denied')>=0){denied();return;}var m='';try{m=JSON.parse(x.responseText).message||'';}catch(e){}if(!m)m=(x.status===413?'The message is too long.':x.status===0?'The Mac could not be reached.':'Not done (HTTP '+x.status+').');done(x.status===200||x.status===202,m);};x.send(body);}\n"
    "\n"
    "/* Live updates: one long-poll at a time; Pantheon answers when something changes. */\n"
    "function offline(text){show('offline',!!text);byId('offline').textContent=text||'';}\n"
    "function load(){if(!accessCode||requestInFlight)return;requestInFlight=true;var generation=loginGeneration;request('GET','/api/status?epoch='+encodeURIComponent(observerEpoch)+'&after='+encodeURIComponent(observerRevision),function(x){if(generation!==loginGeneration)return;requestInFlight=false;\n"
    " if(x.status===200){try{var s=JSON.parse(x.responseText);rememberLogin();observerEpoch=s.observer_epoch||'';observerRevision=s.observer_revision||0;connected=true;offline('');render(s);setTimeout(load,0);}catch(e){connected=false;offline('Pantheon sent an unreadable update. Retrying…');setTimeout(load,5000);}}\n"
    " else if(x.status===204){rememberLogin();connected=true;offline('');setTimeout(load,0);}\n"
    " else if(x.status===403){denied();}\n"
    " else if(x.status===429){connected=false;showLogin('Too many wrong passwords. Try again in a few minutes.');}\n"
    " else{connected=false;if(lastSnapshot)offline('Can’t reach Pantheon Code. Showing the last update; retrying…');setTimeout(load,5000);}});}\n"
    "\n"
    "/* Conversation and runs come separately; a reply for an older update or task is thrown away. */\n"
    "function requestDetails(){if(detailInFlight||!accessCode||!lastSnapshot)return;detailInFlight=true;var generation=detailGeneration;request('GET','/api/details',function(x){detailInFlight=false;if(generation!==detailGeneration){setTimeout(requestDetails,0);return;}if(x.status!==200)return;var d;try{d=JSON.parse(x.responseText);}catch(e){return;}\n"
    " if(lastSnapshot&&d.observer_epoch===lastSnapshot.observer_epoch&&d.observer_revision===lastSnapshot.observer_revision&&d.task_identifier===lastSnapshot.task_identifier){detailSnapshot=d;renderDetails();}\n"
    " else if(lastSnapshot&&(d.observer_epoch!==lastSnapshot.observer_epoch||d.observer_revision<lastSnapshot.observer_revision)){setTimeout(requestDetails,200);}});}\n"
    "\n"
    "/* The investigation's position and Pantheon's own words for each step: fetched when they change, a page at a time. */\n"
    "function requestPosition(){if(!accessCode||!lastSnapshot||!lastSnapshot.task_identifier)return;if(positionInFlight){positionAgain=true;return;}positionInFlight=true;positionAgain=false;var generation=positionGeneration,task=lastSnapshot.task_identifier;\n"
    " request('GET','/api/investigation?evidence='+evidenceWanted+'&story='+storyWanted,function(x){positionInFlight=false;if(generation!==positionGeneration)return;var d=null;if(x.status===200){try{d=JSON.parse(x.responseText);}catch(e){d=null;}}\n"
    "  if(d&&lastSnapshot&&d.task_identifier===lastSnapshot.task_identifier&&d.task_identifier===task&&d.observer_epoch===lastSnapshot.observer_epoch){if(positionTask!==task){openSection='';openItems={};openSteps={};storyShown=12;}position=d.position||null;story=d.story||[];storyTotal=d.story_total||story.length;storyOlder=!!d.story_older;positionTask=task;positionEpoch=d.observer_epoch;positionStamp=d.position_stamp;renderPosition();}\n"
    "  if(positionAgain||(d&&lastSnapshot&&(d.position_stamp!==lastSnapshot.position_stamp||d.observer_epoch!==lastSnapshot.observer_epoch)&&d.task_identifier===lastSnapshot.task_identifier))setTimeout(requestPosition,200);});}\n"
    "\n"
    "/* Plain wording for what Pantheon is doing at this moment. */\n"
    "function plain(t){var m;t=String(t||'');\n"
    " if((m=/^Requesting model decision (\\d+)/.exec(t)))return 'Thinking about step '+m[1];\n"
    " if(/^Retrying model request/.test(t))return 'Trying again to reach the model';\n"
    " if((m=/^Committed decision (\\d+)/.exec(t)))return 'Step '+m[1]+' done';\n"
    " if(/^Checking /.test(t))return 'Checking the result';\n"
    " if((m=/^Step: (?:Binary lab )?(.+)$/.exec(t)))return m[1].charAt(0).toUpperCase()+m[1].slice(1);\n"
    " if((m=/^Note: ([\\s\\S]+)$/.exec(t)))return m[1];\n"
    " return t;}\n"
    "function dur(n){n=Math.max(0,Math.floor(n||0));var h=Math.floor(n/3600),m=Math.floor(n%3600/60),s=n%60;return h?h+'h '+(m<10?'0':'')+m+'m':m+'m '+(s<10?'0':'')+s+'s';}\n"
    "function nowUnix(){return Date.now()/1000;}\n"
    "function ago(t){if(!t)return '';var n=Math.max(0,Math.floor(nowUnix()-t));return n<5?'now':n<60?n+' s ago':n<3600?Math.floor(n/60)+' min ago':n<86400?Math.floor(n/3600)+' h ago':clock(t);}\n"
    "function clock(t){if(!t)return '';var d=new Date(t*1000);try{return d.toLocaleString([],{day:'numeric',month:'short',hour:'2-digit',minute:'2-digit'});}catch(e){return d.toString().slice(4,21);}}\n"
    "function tokens(n){return n>=1e6?(n/1e6).toFixed(1)+' M':n>=1e3?Math.round(n/1e3)+' k':String(n);}\n"
    "function money(c){if(!c)return '';var k=Object.keys(c),out=[];for(var i=0;i<k.length;i++){var v=Number(c[k[i]]);if(isNaN(v))continue;out.push(k[i]==='USD'?'$'+v.toFixed(2):k[i]+' '+v.toFixed(2));}return out.join(', ');}\n"
    "function isDev(s){return s&&s.task_class==='CODING';}\n"
    "/* W58 (owner, 18 Dec): what Pantheon is waiting for leads Right now, in the desktop bar's own words. */\n"
    "function waitText(s){var w=s&&s.waiting_for,t,n='';if(!w||!w.text||!s.task_identifier||s.task_state==='RUNNING'||s.task_state==='ENDED')return null;t=String(w.text);\n"
    " if(w.kind==='reply')t=s.can_control===true?'Waiting for your reply. Answer in the message box below.':'Waiting for your reply. Answer in Pantheon on the Mac.';\n"
    " else if(w.kind==='test')n=s.can_control===true?'Do this on the Mac. A message you send from here is kept until the result is recorded.':'Do this on the Mac.';\n"
    " else if(w.kind==='dialog'||w.kind==='check')n='Do this on the Mac.';\n"
    " return [t,n];}\n"
    "function renderWait(s){var w=waitText(s),p=byId('nowWait'),i;clearNode(p);show('nowWait',!!w);show('nowNote',!!(w&&w[1]));byId('nowNote').textContent=w?w[1]:'';if(!w)return;\n"
    " i=w[0].indexOf('. ');i=i<0?w[0].length:i+1;add(p,el('b','',w[0].slice(0,i)));if(i<w[0].length)p.appendChild(document.createTextNode(w[0].slice(i)));}\n"
    "function stateOf(s){var st=s.task_state||'';\n"
    " if(!s.task_identifier)return ['idle','No task running'];\n"
    " if(st==='RUNNING')return ['run','Working'];\n"
    " if(st==='WAITING')return ['wait','Waiting for you'];\n"
    " if(st==='PAUSED')return ['wait','Paused'];\n"
    " if(st==='INTERRUPTED')return ['idle','Interrupted'];\n"
    " if(st==='ENDED')return ['done',s.reason==='USER'?'Stopped':'Ended'];\n"
    " return ['idle','Unavailable'];}\n"
    "\n"
    "function render(s){\n"
    " if(detailSnapshot&&(detailSnapshot.observer_epoch!==s.observer_epoch||detailSnapshot.observer_revision!==s.observer_revision||detailSnapshot.task_identifier!==s.task_identifier))detailSnapshot=null;\n"
    " var changed=!lastSnapshot||lastSnapshot.observer_revision!==s.observer_revision||lastSnapshot.observer_epoch!==s.observer_epoch||lastSnapshot.task_identifier!==s.task_identifier;\n"
    " lastSnapshot=s;show('login',false);show('app',true);\n"
    " var st=stateOf(s),title=s.workspace_name||'Pantheon Code';\n"
    " byId('title').textContent=title;byId('subtitle').textContent=s.task_identifier?(isDev(s)?'Development':'Investigation'):'';\n"
    " byId('chip').className='chip '+st[0];byId('chipText').textContent=st[1];document.title=title+' — '+st[1];\n"
    " var control=s.can_control===true;show('control',control);show('readonly',s.can_control===false);\n"
    " show('stopButton',control&&!!s.task_identifier&&s.task_state!=='ENDED');\n"
    " renderWait(s);\n"
    " if(positionTask&&(positionTask!==s.task_identifier||positionEpoch!==s.observer_epoch)){positionGeneration++;positionInFlight=false;position=null;story=[];storyTotal=0;storyOlder=false;positionTask='';positionEpoch='';positionStamp=-1;evidenceWanted=25;storyWanted=40;}\n"
    " tick();renderPosition();renderDetails();\n"
    " if(changed&&s.task_identifier){detailGeneration++;requestDetails();}\n"
    " if(s.task_identifier&&(positionTask!==s.task_identifier||positionStamp!==s.position_stamp))requestPosition();}\n"
    "\n"
    "function tick(){var s=lastSnapshot;if(!s)return;var live=connected&&s.is_active&&s.task_state==='RUNNING';\n"
    " byId('nowText').textContent=s.task_state==='RUNNING'&&s.current_activity?plain(s.current_activity):(waitText(s)?'Waiting for you':stateOf(s)[1]);\n"
    " var since=s.current_activity_started_unix,t='';if(live&&since)t=dur(nowUnix()-since);else if(s.session_elapsed_seconds!=null)t=(s.task_state==='ENDED'?'took ':'')+dur(s.session_elapsed_seconds);\n"
    " byId('nowTime').textContent=t;}\n"
    "\n"
    "/* The desktop's own labels, coloured by what they mean. */\n"
    "function labelClass(l){return /^(Verified|Supported)$/.test(l)?'lab good':/^(Active|Testable)$/.test(l)?'lab live':/^(Disproved|Disfavoured|Invalidated)$/.test(l)?'lab bad':'lab';}\n"
    "function counts(rows){var c={},order=[],out=[];for(var i=0;i<rows.length;i++){var l=rows[i].label||'';if(!l||rows[i].note)continue;if(!c[l]){c[l]=0;order.push(l);}c[l]++;}for(var j=0;j<order.length;j++)out.push(c[order[j]]+' '+order[j]);return out.join(' · ');}\n"
    "function unavailable(k){return !!(position&&position.unavailable&&position.unavailable.indexOf(k)>=0);}\n"
    "function list(box,title,items){if(!items||!items.length)return;add(box,el('h4','',title));var ul=add(box,el('ul'));for(var i=0;i<items.length;i++)add(ul,el('li','',items[i]));}\n"
    "function para(box,title,text){if(!text)return;add(box,el('h4','',title));add(box,el('p','',text));}\n"
    "function tapItem(d,key,hint){function show(){d.className=d.className.replace(/\\s*\\bopen\\b/g,'')+(openItems[key]?' open':'');hint.textContent=openItems[key]?'Hide the detail':'Show the detail';}if(!/\\btap\\b/.test(d.className))d.className+=' tap';show();d.onclick=function(){openItems[key]=!openItems[key];show();};}\n"
    "function itemHead(d,label,text,time){if(label)add(d,el('span',labelClass(label),label));add(d,el('div','claim',text));if(time)add(d,el('div','when',clock(time)));}\n"
    "\n"
    "function hypothesesBody(box){var h=position.hypotheses||[];if(unavailable('hypotheses'))add(box,el('p','empty','Not available right now.'));else if(!h.length)add(box,el('p','empty','No hypotheses recorded yet.'));\n"
    " for(var i=0;i<h.length;i++){var d=add(box,el('div','item')),x;itemHead(d,h[i].label,h[i].claim,h[i].time_unix);\n"
    "  if(h[i].note){add(d,el('div','when','A working note in Pantheon’s notebook.'));continue;}\n"
    "  x=el('div','extra');para(x,'Reason recorded',h[i].reason);list(x,'Predictions',h[i].predictions);list(x,'Would be ruled out by',h[i].ruled_out_by);list(x,'Open questions',h[i].questions);\n"
    "  if(x.firstChild){add(d,x);tapItem(d,'h'+i+h[i].claim,add(d,el('div','hint','Show the detail')));}}}\n"
    "function findingsBody(box){var f=position.findings||[];if(unavailable('findings'))add(box,el('p','empty','Not available right now.'));else if(!f.length)add(box,el('p','empty','No findings recorded yet.'));\n"
    " for(var i=0;i<f.length;i++){var d=add(box,el('div','item')),x;itemHead(d,f[i].label,f[i].claim,f[i].time_unix);\n"
    "  x=el('div','extra');list(x,'Cautions',f[i].cautions);list(x,'Referenced by recorded claims',f[i].referenced_by);\n"
    "  if(x.firstChild){add(d,x);tapItem(d,'f'+i+f[i].claim,add(d,el('div','hint','Show the detail')));}}}\n"
    "function evidenceBody(box){var v=position.evidence||[],total=position.evidence_total||v.length;if(unavailable('evidence'))add(box,el('p','empty','Not available right now.'));else if(!v.length)add(box,el('p','empty','No evidence recorded yet.'));\n"
    " for(var i=0;i<v.length;i++){var d=add(box,el('div','item'));itemHead(d,v[i].label||'',v[i].summary,v[i].time_unix);}\n"
    " if(total>v.length){var b=add(box,el('button','more','Show more evidence ('+(total-v.length)+' more)'));b.onclick=function(e){if(e&&e.stopPropagation)e.stopPropagation();evidenceWanted+=50;requestPosition();};}}\n"
    "function questionsBody(box){var q=position.questions||[];if(!q.length)add(box,el('p','empty',unavailable('notebook')?'Not available right now.':'No open questions recorded.'));\n"
    " for(var i=0;i<q.length;i++){var d=add(box,el('div','item'));add(d,el('div','claim',q[i].text));add(d,el('div','when',q[i].from==='hypothesis'?'Recorded with the hypothesis: '+(q[i].about||''):'In Pantheon’s notebook'));}\n"
    " if(q.length&&unavailable('notebook'))add(box,el('p','note','The notebook is not available right now.'));}\n"
    "function focusBlock(){var f=position&&position.focus,box;if(!f||!f.discriminator)return null;box=el('div','para');add(box,el('p','big',f.discriminator));if(f.why){add(box,el('h4','','Why it matters'));add(box,el('p','',f.why));}if(f.falsifier){add(box,el('h4','','What would rule it out'));add(box,el('p','',f.falsifier));}return box;}\n"
    "function conclusionBody(box){var c=position.conclusion;add(box,el('p','big',c.outcome||''));if(c.time_unix)add(box,el('div','when','Recorded '+clock(c.time_unix)));var p=add(box,el('div','para'));para(p,'Summary',c.summary);\n"
    " if(c.report){add(p,el('h4','','Report'));add(p,el('div','report',c.report));if(c.report_shortened)add(p,el('p','note','The report is longer than shown here; the whole report is in Pantheon Code.'));}\n"
    " else add(p,el('p','note',c.report_state==='none'?'No report was sent with this conclusion.':c.report_state==='tooLarge'?'The report is too large to show here; it is in Pantheon Code.':'The report is not available right now.'));}\n"
    "\n"
    "function sectionList(){if(!position)return [];var p=position,h=p.hypotheses||[],f=p.findings||[],v=p.evidence||[],q=p.questions||[],out=[];\n"
    " if(p.conclusion)out.push({k:'conclusion',t:'Conclusion',peek:p.conclusion.outcome||'',body:conclusionBody});\n"
    " out.push({k:'hypotheses',t:'Hypotheses',n:unavailable('hypotheses')?'–':(p.hypotheses_recorded||0),peek:h.length?h[0].claim:'',body:hypothesesBody,tile:counts(h)||(h.length?'':'None yet'),notes:h.length-(p.hypotheses_recorded||0)});\n"
    " out.push({k:'findings',t:'Findings',n:unavailable('findings')?'–':f.length,peek:f.length?f[0].claim:'',body:findingsBody,tile:counts(f)||'None yet'});\n"
    " out.push({k:'evidence',t:'Evidence',n:unavailable('evidence')?'–':(p.evidence_total||v.length),peek:v.length?v[0].summary:'',body:evidenceBody,tile:v.length&&v[0].time_unix?'Latest '+ago(v[0].time_unix):'None yet'});\n"
    " out.push({k:'questions',t:'Open questions',n:q.length,peek:q.length?q[0].text:(unavailable('notebook')?'The notebook is not available right now':''),body:questionsBody,tile:unavailable('notebook')?'The notebook is not available right now':(q.length?'Still to answer':'None open')});\n"
    " out.push({k:'focus',t:'Focus',peek:p.focus&&p.focus.discriminator?p.focus.discriminator:(unavailable('notebook')?'Not available right now':'No focus recorded'),body:function(box){var fb=focusBlock();add(box,fb||el('p','empty',unavailable('notebook')?'Not available right now.':'No focus recorded.'));}});\n"
    " return out;}\n"
    "function toggleSection(k){openSection=(openSection===k?'':k);renderPosition();if(openSection){var s=byId('sec-'+k);if(s&&s.scrollIntoView&&!narrow())try{s.scrollIntoView({block:'nearest',behavior:'smooth'});}catch(e){}}}\n"
    "function narrow(){try{return window.matchMedia('(max-width:899px)').matches;}catch(e){return false;}}\n"
    "function renderPosition(){var s=lastSnapshot,secs=byId('sections'),tiles=byId('tiles'),inv=!!(s&&s.task_identifier&&!isDev(s)&&position&&positionTask===s.task_identifier),all=sectionList(),i;\n"
    " clearNode(secs);clearNode(tiles);show('sections',inv);show('tiles',inv);\n"
    " if(!inv)openSection='';\n"
    " if(inv){for(i=0;i<all.length;i++){var c=all[i];if(c.n==null)continue;(function(c){var b=add(tiles,el('button','tile'));b.setAttribute('aria-pressed',openSection===c.k?'true':'false');add(b,el('b','',String(c.n)));add(b,el('span','',c.t));add(b,el('small','',c.tile+(c.notes>0?' · '+c.notes+' working note'+(c.notes===1?'':'s'):'')));b.onclick=function(){toggleSection(c.k);};})(c);}\n"
    "  for(i=0;i<all.length;i++){(function(c){var open=openSection===c.k,d=add(secs,el('div','sec'+(open?' open':''))),h=add(d,el('button','sechead'));d.id='sec-'+c.k;h.setAttribute('aria-expanded',open?'true':'false');\n"
    "   add(h,el('span','back','‹'));add(h,el('b','',c.t));if(c.n!=null)add(h,el('span','count',String(c.n)));add(h,el('span','peek',c.peek||''));add(h,el('span','chev','›'));h.onclick=function(){toggleSection(c.k);};\n"
    "   if(open){var body=add(d,el('div','secbody'));c.body(body);}})(all[i]);}}\n"
    " try{document.body.className=(inv&&openSection&&narrow())?'locked':'';}catch(e){}\n"
    " renderStory();}\n"
    "\n"
    "function renderStory(){var s=lastSnapshot,ol=byId('story'),i,n,has=!!(s&&s.task_identifier&&positionTask===s.task_identifier&&(story.length||storyOlder));\n"
    " clearNode(ol);show('storyCol',has);var latest=has&&story.length&&(s.task_state==='RUNNING'||s.task_state==='WAITING')?story[0].text:'';show('nowStory',!!latest);byId('nowStory').className=byId('nowStory').className.replace(/\\s*\\bsaid\\b/g,'')+(latest&&waitText(s)?' said':'');clearNode(byId('nowStory'));inline(byId('nowStory'),latest);\n"
    " if(!has){show('storyMore',false);show('storyOlder',false);return;}\n"
    " n=Math.min(storyShown,story.length);\n"
    " for(i=0;i<n;i++){(function(step,i){var key=step.time_unix+'|'+String(step.text).slice(0,60),li=add(ol,el('li',(i?'old':'')+(openSteps[key]?' full':'')));add(li,el('div','t',ago(step.time_unix)));add(li,inline(el('p'),step.text));if(step.shortened)add(li,el('div','when','The rest of this step is in Pantheon Code.'));add(li,el('div','hint less','Show less'));li.onclick=function(){openSteps[key]=!openSteps[key];li.className=(i?'old':'')+(openSteps[key]?' full':'');};})(story[i],i);}\n"
    " var earlier=Math.max(storyTotal,story.length)-n;show('storyMore',earlier>0);byId('storyMore').textContent='Show '+earlier+' earlier step'+(earlier===1?'':'s');show('storyOlder',earlier<=0&&storyOlder);}\n"
    "function moreStory(){storyShown+=30;if(storyShown>story.length&&storyTotal>story.length){storyWanted=storyShown+40;requestPosition();}renderStory();}\n"
    "\n"
    "function detailBlock(){var s=lastSnapshot||{},box=el('div'),dl;\n"
    " add(box,el('h2','','This task'));dl=add(box,el('dl'));\n"
    " function row(k,v){if(v==null||v==='')return;add(dl,el('dt','',k));add(dl,el('dd','',v));}\n"
    " row('Kind',s.task_identifier?(isDev(s)?'Development':'Investigation'):'');\n"
    " row('This run',s.session_elapsed_seconds==null?'':dur(s.session_elapsed_seconds+(connected&&s.is_active&&s.last_published_unix?Math.max(0,nowUnix()-s.last_published_unix):0)));\n"
    " row('Model turns this run',s.session_turn_count);row('Cost so far',money(s.resource_cost));row('Tokens so far',s.resource_tokens==null?'':tokens(s.resource_tokens));\n"
    " var runs=(detailSnapshot&&detailSnapshot.run_history)||[];if(runs.length){add(box,el('h3','','Runs'));var ul=add(box,el('ul','runs'));for(var i=runs.length-1;i>=0;i--){var li=add(ul,el('li'));add(li,el('span','',runs[i].start_display||''));add(li,el('span','',runs[i].end_display?dur(runs[i].duration):'running'));}}\n"
    " add(box,el('h3','','Download'));var b=add(box,el('button','dl','Progress report (.txt)'));b.disabled=!(s.export_permitted&&s.task_identifier);b.onclick=downloadReport;\n"
    " if(!s.export_permitted)add(box,el('p','note','Downloads are off. Turn them on in Pantheon Code’s Preferences.'));\n"
    " return box;}\n"
    "function renderDetails(){var c=byId('msgs'),a=(detailSnapshot&&detailSnapshot.conversation)||[];clearNode(c);\n"
    " for(var i=0;i<a.length;i++){var me=a[i].role==='You',text=String(a[i].text||''),m=/^(.+?) · (\\d\\d:\\d\\d)\\n/.exec(text),when='';if(m){when=m[2];text=text.slice(m[0].length);}text=text.replace(/\\s*Show full message\\s*$/,'').replace(/\\s+$/,'');\n"
    "  var d=add(c,el('div','msg '+(me?'me':'pc')));add(d,el('div','who',(me?'You':(a[i].role||'Pantheon'))+(when?' · '+when:'')));add(d,inline(el('div','txt'),text));}\n"
    " show('msgsEmpty',!a.length);\n"
    " var t=byId('taskBlock');clearNode(t);add(t,detailBlock());}\n"
    "\n"
    "function downloadReport(){if(!accessCode||!lastSnapshot||!lastSnapshot.task_identifier)return;request('GET','/api/progress-report?task='+encodeURIComponent(lastSnapshot.task_identifier),function(x){if(x.status===200){var u=URL.createObjectURL(x.response),a=document.createElement('a');a.href=u;a.download='Progress-Report.txt';document.body.appendChild(a);a.click();document.body.removeChild(a);setTimeout(function(){URL.revokeObjectURL(u);},1000);}else offline('The progress report could not be downloaded.');},'blob');}\n"
    "\n"
    "/* Send and Stop (home network only). */\n"
    "function controlBusy(b){byId('sendButton').disabled=b;byId('stopButton').disabled=b;}\n"
    "function grow(){var t=byId('controlText');if(!t.style)return;t.style.height='auto';t.style.height=Math.min(t.scrollHeight,160)+'px';}\n"
    "function sendMessage(){if(byId('sendButton').disabled)return;var raw=byId('controlText').value,t=raw.replace(/^\\s+|\\s+$/g,'');if(!t)return;controlBusy(true);byId('controlResult').textContent='Sending…';post('/api/send','text='+encodeURIComponent(t),function(ok,m){controlBusy(false);byId('controlResult').textContent=m;if(ok&&byId('controlText').value===raw){byId('controlText').value='';grow();}});}\n"
    "function controlKey(e){if((e.key==='Enter'||e.keyCode===13)&&!e.shiftKey&&!e.isComposing){e.preventDefault();sendMessage();}}\n"
    "function stopTask(){show('stopSheet',true);try{byId('stopCancel').focus();}catch(e){}}\n"
    "function closeStop(){show('stopSheet',false);}\n"
    "function confirmStop(){closeStop();controlBusy(true);byId('controlResult').textContent='Stopping…';post('/api/stop','',function(ok,m){controlBusy(false);byId('controlResult').textContent=m;});}\n"
    "\n"
    "try{var saved=localStorage.getItem('pantheonObserverKey');if(saved){byId('code').value=saved;accessCode=saved;load();}}catch(e){}\n"
    "setInterval(function(){if(lastSnapshot&&connected){tick();}},1000);\n"
    "</script>\n"
    "</body>\n"
    "</html>\n";
}

- (void)dealloc
{
    [self stop];
    [_thread release];
    [_snapshot release];
    [_accessCode release];
    [_lastError release];
    [_exportWorkspaceRoot release];
    [_exportTaskIdentifier release]; [_exportOwner release];
    [_snapshotCondition release];
    [_observerEpoch release];
    [super dealloc];
}

@end
