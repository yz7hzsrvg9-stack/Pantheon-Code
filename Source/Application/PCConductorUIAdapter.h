/* Thin application-facing adapter.  The conductor remains the sole lifecycle owner; this class is NOT a session and keeps no
 * lifecycle state of its own beyond "a run is in progress" and a copy of the conductor's last durable record for presentation.
 * It implements PCConductorPresenting (see PCConductorPresenting.h) over one PCConductor.  UNVERIFIED: not compiled with Cocoa. */
#import <Foundation/Foundation.h>
#import "PCConductorPresenting.h"
@class PCConductor;
@protocol PCConductorProvider;
@interface PCConductorUIAdapter : NSObject <PCConductorPresenting> {
    NSString *_workspaceRoot, *_historyRoot, *_lineage, *_permissionMode;
    id<PCConductorProvider> _injectedProvider;
    PCConductor *_conductor;
    PCConductor *_runningConductor, *_blockedConductor;
    BOOL _running;
    BOOL _closeBlocked;
    BOOL _uiClosing;
    BOOL _supervisionSettlementHeld;
    BOOL _haveSnapshot;
    BOOL _newTaskArmed;   /* 17 Dec (owner): the next Send starts a new task; the retained ones stay on disk, selectable */
    BOOL _followUpActive, _followUpStopped;  /* 21 Dec (owner): a follow-up question about a concluded investigation is being answered */
    id _followUpProvider;  /* the provider answering it (retained while it runs), so Stop can cancel the request */
    NSDictionary *_terminalPresentationSnapshot;             /* matched terminal owner view */
    NSDictionary *_codingBuildSnapshot;
    NSString *_codingBuildSnapshotLineage;
    unsigned int _codingBuildSnapshotTurn;
    int _scientificOutcomeCode;                     /* owner observation; -1 means unavailable */
    void *_snapshot;                                /* malloc'd pc_cond_record copy taken between turns (never the live record) */
    NSArray *_pendingSnapshot;                    /* owner-thread copy; nil means unavailable */
    NSDictionary *_userActionSnapshot;             /* secondary owner-thread presentation copy */
    BOOL _pendingCoverageKnown;
    NSDictionary *_resourceSnapshot;               /* presentation copy taken on the conductor thread */
    id<PCConductorProgressDelegate> _progressDelegate; /* weak; owned by the window */
}
- (id)initWithWorkspaceRoot:(NSString *)root;
- (id)initWithWorkspaceRoot:(NSString *)root historyRoot:(NSString *)history provider:(id<PCConductorProvider>)provider;
/* Conductor activity sink (PCConductor calls this on its worker thread). */
+ (NSString *)destinationForActivity:(NSString *)activity;
+ (NSString *)w36DescribeCall:(NSString *)name arguments:(id)rawArguments;
+ (NSArray *)w36ReadableStepsForDecision:(id)decision;
- (void)conductorDidEmitActivity:(NSString *)activity;
/* 21 Dec (owner): the follow-up questions asked about a concluded investigation and their answers, oldest first:
 * [{question, answer, asked (NSDate), answered (NSDate)}], from <history>/AgentTasks/<lineage>/follow-ups.plist.  Read only; an
 * empty array when there are none or the file cannot be read.  They are kept beside the investigation's records, never in them. */
+ (NSArray *)followUpsInHistoryRoot:(NSString *)history lineage:(NSString *)lineage;
/* A task's conversation from Pantheon's records, oldest first: [{time, who ("You"/"Pantheon"), text, progress?, follow_up?}].
 * steps: None, only answers; LastWord, also a run's last words when it came with a call; All, also what Pantheon said with each
 * working step (progress = YES).  newest > 0 keeps (and examines) only the newest that many entries.  Read only. */
typedef enum { PCRecordedStepsNone = 0, PCRecordedStepsLastWord = 1, PCRecordedStepsAll = 2 } PCRecordedSteps;
+ (NSMutableArray *)recordedConversationInHistoryRoot:(NSString *)history lineage:(NSString *)lineage request:(NSString *)request started:(NSDate *)started
                                               steps:(PCRecordedSteps)steps newest:(NSUInteger)newest incomplete:(BOOL *)incomplete;
+ (NSString *)answerTextOfDecisionAtPath:(NSString *)path allowCalls:(BOOL)allowCalls readable:(BOOL *)readable;
/* A working step's words for the story and progress notes: its text, or with none its reasoning summary; never an answer. */
+ (NSString *)stepWordsOfDecisionAtPath:(NSString *)path readable:(BOOL *)readable;
@end
