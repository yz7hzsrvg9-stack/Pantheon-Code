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
@end
