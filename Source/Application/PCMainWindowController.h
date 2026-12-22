#import <Cocoa/Cocoa.h>
#import "../Build/PCBuildManager.h"
#import "../Workspace/PCWorkspaceWatcher.h"
#import "PCConductorPresenting.h"
#import "../UI/PCRuntimePane.h"
#import "../UI/PCCommandsPane.h"
#import "../Editor/PCLineNumberRulerView.h"

@class PCConductorUIAdapter;
@class PCWorkspace;
@class PCChangeLedger;
@class PCBuildManager;
@class PCProjectNode;
@class PCSourceDocument;
@class PCLineNumberRulerView;
@class PCSyntaxHighlighter;
@class PCSelectionHighlighter;
@class PCProblemsPane;
@class PCProjectSearchPane;
@class PCProjectSearchOperation;
@class PCBuildHistoryPane;
@class PCChangesPane;
@class PCTasksPane;
@class PCXcodePresenceMonitor;
@class PCCommandsPane;
@class PCTerminalPane;
@class PCRuntimeManager;
@class PCRuntimePane;
@class PCDebuggerPane;
@class PCDebuggerManager;

@interface PCMainWindowController : NSWindowController
    <PCBuildManagerDelegate, PCWorkspaceWatcherDelegate,
     PCConductorProgressDelegate, PCRuntimePaneDelegate,
     PCCommandsPaneDelegate, PCLineNumberRulerViewDelegate>
{
    NSOutlineView *_projectOutlineView;
    NSArray *_navigatorGroups;
    /* 14 Dec (owner): Investigation's navigator -- WORKSPACE, INVESTIGATION, HISTORY, TOOLS (the same group objects as
     * Development's apart from INVESTIGATION, which replaces BUILD & CHANGES) -- and its knowledge panes. */
    NSArray *_investigationNavigatorGroups;
    BOOL _navigatorSyncing;
    NSString *_developmentTabIdentifier, *_investigationTabIdentifier;
    BOOL _developmentToolPaneChosen;
    NSArray *_developmentExpandedPaths;   /* Development's navigator while Investigation shows its own */
    NSString *_developmentSelection;      /* "id:<pane>" or "path:<file>" */
    NSPoint _developmentNavigatorScroll;
    id _invOverviewPane, _invHypothesesPane, _invFindingsPane, _invEvidencePane, _invConclusionPane;
    NSDictionary *_invSnapshot;
    NSString *_invReadKey, *_invShownKey, *_invTitle, *_invStatus, *_invPushedSignature;
    unsigned long _invReadToken;
    BOOL _invReading, _invReadAgain;
    NSTimeInterval _lastObserverActivityPublish;
    BOOL _observerActivityPublishPending;
    NSTimer *_observerActivityTimer;
    NSSet *_activeEditPaths;
    PCProjectNode *_projectRootNode;
    PCProjectNode *_previousNavigatorNode;

    NSTextView *_editorTextView;
    NSTextField *_editorPathLabel;
    NSTextField *_editorStatusLabel;
    NSTextField *_editorEmptyLabel;
    NSTextField *_editorGoToLineLabel;
    NSTextField *_editorGoToLineField;
    NSButton *_editorLoadEntireFileButton;
    PCLineNumberRulerView *_editorLineNumberRuler;
    PCSyntaxHighlighter *_syntaxHighlighter;
    PCSelectionHighlighter *_selectionHighlighter;
    PCSourceDocument *_editorDocument;
    BOOL _loadingEditorText;
    BOOL _editorDiskChanged;

    NSTextView *_agentTextView;
    NSButton *_newMessageButton;
    NSMutableDictionary *_liveRunRows;
    NSString *_activeLiveRunKey;
    NSUInteger _liveRunSequence;
    NSMutableArray *_agentSourceFindings;

    NSString *_layoutMode;
    BOOL _layoutOverridden;
    id _projectHintWorkspace;   /* the workspace _projectHintPresent was computed for (retained) */
    BOOL _projectHintPresent;
    BOOL _layoutApplying;
    BOOL _toolPaneChosen;
    NSSegmentedControl *_layoutControl;
    NSView *_agentPanel;
    NSView *_statusBar;
    NSTextField *_statusLeft;
    NSTextField *_statusRight;
    NSString *_w40RequestActivity;   /* the model request the status bar is timing (Development) */
    NSDate *_w40RequestSince;
    NSProgressIndicator *_statusSpinner;
    NSScrollView *_agentScroll;
    NSBox *_actionBanner;
    NSTextField *_actionBannerText;
    NSButton *_actionOpenButton;
    NSMutableArray *_userTestEvidenceChoices;   /* workspace-relative evidence paths chosen in the Resume sheet (presentation input only) */
    NSTextField *_userTestEvidenceLabel;        /* not retained: owned by the sheet's accessory view */
    BOOL _recoveryNotice;            /* _resultActionNotice is the reopen notice (it follows the view) */
    NSButton *_actionReturnButton;   /* Record Result…: shown while a user test waits */
    CGFloat _actionBarHeight;   /* the grey action bar: one line or two */
    NSButton *_actionResumeButton;
    NSButton *_actionStopButton;
    NSString *_resultActionNotice;
    NSString *_resultActionFolder;
    BOOL _resultTestOutstanding;
    BOOL _actionSelectionRequired;
    NSSet *_lastActionKeys;
    NSInteger _attentionRequest;
    NSSplitView *_rootSplitView;
    NSSplitView *_centerSplitView;
    CGFloat _bottomPaneRestoreHeight;
    BOOL _bottomPaneExpanded;
    NSTabView *_bottomTabView;
    NSArray *_w36ReviewFindings;
    NSDictionary *_w42ReportedSource;   /* 13 Dec: the reported findings Problems shows now (to notice a change) */
    NSString *_w42ReportNote;
    BOOL _buildDiagnosticsTruncated;   /* component audit C13-02: the last build's diagnostics came from a bounded excerpt */
    NSArray *_w42FixTargets;            /* set only while Fix sends its message */
    NSDate *_w37ReplayClock;   /* set while a restored task is replayed: its messages keep their own times */
    NSArray *_w56RecordedConversation; NSString *_w56RecordedKey; NSString *_w56PublishedActionNeeded;   /* the page's conversation from the task's records, and its cache key */
    NSDictionary *_w57PositionSource, *_w57Position; NSString *_w57ReportKey, *_w57Report;   /* W57: the page's view of the Overview reading, and the report shown with a conclusion */
    NSMutableDictionary *_w57StepTexts; NSString *_w57StoryKey; NSArray *_w57Story; id _w57PublishedPosition; unsigned long _w57PositionStamp; BOOL _w57StoryOlder;   /* W57: Pantheon's step texts, read once per record */
    NSString *_w58WaitKind, *_w58WaitText, *_w58PublishedWaitKind, *_w58PublishedWaitText; NSString *_w58PacketKey, *_w58PacketName; BOOL _w58PacketPharos;
    NSString *_w59PromptNote, *_w59ResultMessage; BOOL _w59SendHeld;   /* W59: a message typed while a test is outstanding opens Record Result */   /* W58: what the task waits for, as the bar says it */
    PCProblemsPane *_problemsPane;
    PCBuildHistoryPane *_buildHistoryPane;
    PCChangesPane *_changesPane;
    PCTasksPane *_tasksPane;
    PCProjectSearchPane *_projectSearchPane;
    PCProjectSearchOperation *_activeProjectSearchOperation;
    PCCommandsPane *_commandsPane;
    PCTerminalPane *_terminalPane;
    PCRuntimePane *_runtimePane;
    PCDebuggerPane *_debuggerPane;

    NSTextView *_agentPromptField;
    NSScrollView *_agentPromptScroll;
    NSTextField *_agentPromptHint;
    NSArray *_agentUserRequiredDeliverables;
    NSButton *_agentRequirementsButton;
    NSButton *_agentRunButton;
    NSButton *_agentCancelButton;
    BOOL _agentControlsBusy;
    NSPopUpButton *_permissionModePopUp;

    PCWorkspace *_workspace;
    PCChangeLedger *_changeLedger;
    PCBuildManager *_buildManager;
    PCWorkspaceWatcher *_workspaceWatcher;
    PCXcodePresenceMonitor *_xcodePresenceMonitor;
    PCRuntimeManager *_runtimeManager;
    PCDebuggerManager *_debuggerManager;
    NSDictionary *_latestObservedBuildResult;
    NSString *_lastQualifiedBuildIdentifier;

    NSView *_xcodeStatusView;
    NSImageView *_xcodeStatusImageView;
    NSTextField *_xcodeStatusLabel;

    id<PCConductorPresenting> _conductorPresenter;   /* a PCConductorUIAdapter over the one conductor */
    NSOperationQueue *_agentQueue;
    NSOperationQueue *_agentMessageQueue;           /* RC582 R10: mid-run messages are admitted off the main thread, in order */
    NSMutableSet *_agentQueuedMessageIdentifiers;   /* RC582 R10: admitted, not yet presented (cache of the engine's state) */
    BOOL _agentMessageInFlight;                     /* RC582 R10: one admission at a time; the prompt keeps its text until it succeeds */
    NSMutableSet *_agentPresentedUnclaimedIdentifiers;   /* RC582 R10: presented before its admission result reached the window */
    NSOperationQueue *_searchQueue;
    NSOperationQueue *_debuggerUIQueue;

    id _remoteObserverServer;
    id _remoteNgrokConnector;
    BOOL _hostServicesShutDown;
    BOOL _agentAdmissionHold;             /* G5C11 D-2: an admission with modal UI is in progress; intake is deferred */
    NSMutableDictionary *_agentPresentationState;
    NSMutableArray *_agentRecentActivities;
    NSTimer *_agentPresentationTimer;
    NSString *_agentPresentationPurpose;
    NSInteger _agentPromptPresentationMode;
    NSString *_agentInterventionRelativePath;
    NSString *_agentInterventionLabel;
    id _remoteLoopbackObserverServer;
}

- (IBAction)openWorkspace:(id)sender;
- (IBAction)openProjectInXcode:(id)sender;
- (IBAction)openSelectedItemInXcode:(id)sender;
- (IBAction)revealSelectedItemInFinder:(id)sender;
- (IBAction)saveEditorFile:(id)sender;
- (IBAction)loadEntireEditorFile:(id)sender;
- (IBAction)goToEditorLine:(id)sender;
- (IBAction)focusEditorGoToLine:(id)sender;
- (IBAction)focusProjectSearch:(id)sender;

- (IBAction)showInvestigationLayout:(id)sender;
- (IBAction)showDevelopmentLayout:(id)sender;
- (IBAction)showCommandsPane:(id)sender;
- (IBAction)showTerminalPane:(id)sender;
- (IBAction)showDebuggerPane:(id)sender;
- (IBAction)showProblemsPane:(id)sender;
- (IBAction)showBuildPane:(id)sender;
- (IBAction)showChangesPane:(id)sender;
- (IBAction)showTasksPane:(id)sender;
- (IBAction)exportW33Progress:(id)sender;
- (IBAction)exportW33Record:(id)sender;
- (IBAction)exportW33Diagnostics:(id)sender;
- (IBAction)showSearchPane:(id)sender;
- (IBAction)showRuntimePane:(id)sender;
- (IBAction)launchWorkspaceProduct:(id)sender;
- (IBAction)terminateWorkspaceProduct:(id)sender;
- (IBAction)buildWorkspace:(id)sender;
- (IBAction)runAgentPrompt:(id)sender;
- (IBAction)cancelAgent:(id)sender;
- (IBAction)switchWorkspaceHistory:(id)sender;
- (IBAction)permissionModeChanged:(id)sender;

/* connection-settings lifecycle / restart restoration. */
- (BOOL)prepareForConnectionSettingsRestart;
/* D18-01 canonical application shutdown. */
- (BOOL)prepareForApplicationTermination;
/* G5C11 D-2: YES while any Agent operation (run, resume, grant or intake) is queued or executing. */
- (BOOL)agentOperationActive;
- (void)shutdownHostServices;
- (void)armConnectionSettingsRestartWorkspaceRestoration;
- (void)restoreLastWorkspaceIfAvailable;

- (void)w34CaptureStatusChanged:(BOOL)enabled;

- (void)w34ChangeTextSize:(NSInteger)delta;

@end
