/*
 * PCConductorPresenting.h -- the application's view of the conductor. The adapter is an application target Sources member;
 * native supported-platform compilation and execution remain unverified.
 *
 * This header is the ONLY thing the main window knows about the investigation engine.  It declares two small protocols and
 * the constants the user interface legitimately needs.  It is NOT a session type and it owns no lifecycle:
 *
 *   PCConductorPresenting      window -> adapter.  Implemented by PCConductorUIAdapter, which reads and drives the one
 *                              PCConductor and its one durable investigation record.  Every entry returns either a real
 *                              result of the conductor or an explicit "unavailable in this development build" result
 *                              (ok=NO, error=..., deferred_intake_chain_stopped=YES).  Nothing falls back to the retired
 *                              session-management path.
 *   PCConductorProgressDelegate adapter -> window.  Implemented by PCMainWindowController.  Presentation only: the window never
 *                              parses what it is given back into authority.
 *
 * Constants and notification names are re-homed here from the retired session type.  The defaults key keeps its stored
 * string so that the user's saved Authority setting survives.
 */
#import <Foundation/Foundation.h>

@protocol PCConductorPresenting;

/* Execution-state codes of the presentation vocabulary.  The numbering is the one pc_xp_state_name() in
 * Source/UI/PCExecutionPresentation.c documents (RUNNING 1, WAITING 2, PAUSED 3, INTERRUPTED 4, ENDED 5, none 0); the
 * conductor record has no INTERRUPTED state (a provider failure is PAUSED(PROVIDER_FAILURE)), so the adapter never emits 4.
 * QUALIFICATION/sonnet/check_ui_bindings.py checks these against PCExecutionVocabulary.h. */
typedef enum {
    PCUIStateNone = 0,
    PCUIStateRunning = 1,
    PCUIStateWaiting = 2,
    PCUIStatePaused = 3,
    PCUIStateInterrupted = 4,
    PCUIStateEnded = 5
} PCUIState;

/* Authority (permission) modes: the user's typed setting, stored under the same defaults key and strings as before. */
extern NSString * const PCConductorAuthorityDefaultsKey;
extern NSString * const PCConductorAuthorityLow;
extern NSString * const PCConductorAuthorityMedium;
extern NSString * const PCConductorAuthorityHigh;

/* Mid-run message delivery (posted by the adapter on the main thread, object: the adapter, userInfo
 * PCConductorUserInputIdentifiersKey: NSArray of presented identifiers, and PCConductorUserInputTaskKey: the owning lineage)
 * once a durable user input has been presented to the model. */
extern NSString * const PCConductorUserInputsPresentedNotification;
extern NSString * const PCConductorUserInputIdentifiersKey;
extern NSString * const PCConductorUserInputTaskKey;

/* The one visible phrase for a capability the conductor does not yet provide. */
extern NSString * const PCConductorUnavailableSuffix;   /* @"unavailable in this development build" */

/* ------------------------------------------------------------------------------------------------------------------ */
@protocol PCConductorProgressDelegate <NSObject>
/* Called from the conductor's worker thread; the window re-dispatches to the main thread. */
- (void)conductorPresenter:(id<PCConductorPresenting>)presenter didEmitActivity:(NSString *)activity;
/* `presentation` = {state: NSNumber(PCUIState), state_name: NSString, reason_name: NSString}.  Derived from the conductor
 * record only; a presentation value, never parsed back into authority. */
- (void)conductorPresenter:(id<PCConductorPresenting>)presenter
   didChangeExecutionState:(NSDictionary *)presentation
            taskIdentifier:(NSString *)taskIdentifier;
/* Presentation-only turn boundary, emitted after the conductor's turn is durable. */
- (void)conductorPresenter:(id<PCConductorPresenting>)presenter didCommitTurn:(unsigned int)turn;
/* Approval for a capability class the typed Authority does not grant.  Delivered on the main thread; the delegate sets
 * request[@"approved"] to YES or NO before returning.  Keys: prompt, capabilities (NSArray), permission_mode. */
- (void)conductorPresenterRequestTaskApproval:(NSMutableDictionary *)request;
@optional
/* Reserved: no conductor tool asks for it yet (web research maps to the capability authority).  Same contract. */
- (void)conductorPresenterRequestWebResearchApproval:(NSMutableDictionary *)request;
/* Authority tiers (19 Dec 2026): Medium's veto of ONE command naming target_paths outside the workspace.  Delivered on the main thread;
 * keys tool, arguments (executable, arguments, working_directory, target_paths, reason), target_paths; the delegate sets approved. */
- (void)conductorPresenterRequestCommandTargetApproval:(NSMutableDictionary *)request;
@end

/* ------------------------------------------------------------------------------------------------------------------ */
@protocol PCConductorPresenting <NSObject>
/* Lifecycle entries.  Each blocks until the run settles (call from an NSOperationQueue) and returns a result dictionary:
 * ok (BOOL), answer (NSString, when ok), error (NSString, when not ok), deferred_intake_chain_stopped (BOOL). */
- (NSDictionary *)runReadOnlyPrompt:(NSString *)prompt;
- (NSDictionary *)resumePausedTaskForLineage:(NSString *)lineage;
- (NSDictionary *)runReadOnlyPrompt:(NSString *)prompt userRequiredDeliverables:(NSArray *)deliverables;
- (NSDictionary *)runReadOnlyPrompt:(NSString *)prompt userRequiredDeliverables:(NSArray *)deliverables taskClass:(NSString *)taskClass;
- (NSDictionary *)endRecoverableTaskByUser;
/* Gate 2 K (UNVERIFIED): the user's explicit scope change for ONE user-required deliverable of the retained investigation.  `change` is
 * EXCLUDED, REDUCED or REPLACED; `statement` is the user's own words.  The conductor retains the statement as a user record (uin-NNNN) and, only
 * then, commits an S1 intent revision naming it as the authority; nothing is derived from model text and the investigation is NOT resumed.  Returns
 * a result dictionary: ok YES with `scope_change_recorded` YES, `user_record` and `intent_revision`, or ok NO with `error` (nothing written). */
- (NSDictionary *)recordUserScopeChangeForDeliverable:(NSString *)deliverable change:(NSString *)change statement:(NSString *)statement;
- (NSDictionary *)resumeWithUserTestResult:(NSDictionary *)result;
/* Deferred intake: nil means "nothing eligible" (the window's chain ends); otherwise a result dictionary. */
- (NSDictionary *)runNextDeferredIntake;
/* Mid-run message.  NO + *reason when the conductor cannot take it. */
- (BOOL)submitUserInput:(NSString *)text identifier:(NSString **)identifier task:(NSString **)task reason:(NSString **)reason;
/* YES only when a run was addressed. */
- (BOOL)requestUserStop;
/* Held close: cancel what the retained conductor still owns without latching a Stop.  YES when a conductor was addressed. */
- (BOOL)requestHeldCloseCancellation;
/* Increases whenever a conductor lifecycle begins (start or reopen); compared, never interpreted. */
- (unsigned long)conductorLifecycleGeneration;
/* The lifecycle generation whose custody the last -requestUserStop found (0: no custody was held). */
- (unsigned long)stopAddressedGeneration;
- (BOOL)hasExecutionCustody;
- (BOOL)hasPendingClose;
- (NSDictionary *)retryPendingClose;
- (void)setPermissionMode:(NSString *)mode;
- (void)setProgressDelegate:(id<PCConductorProgressDelegate>)delegate;
/* Presentation projections computed from the conductor record (keys documented in PCConductorUIAdapter.m). */
- (NSDictionary *)canonicalProjection;
- (NSDictionary *)refreshUserActionProjection;
- (NSDictionary *)taskPresentationSnapshot;
/* Read-only exact owner-close proof; nil when the selected owner is not proved closed. */
- (NSDictionary *)recoverableTaskInfo;
/* Startup discovery (read-only; no resume, no end, no grant).  Returns the conductor lister's entries (damaged ones flagged); exactly one
 * live entry becomes the retained candidate that -recoverableTaskInfo then reports. */
- (NSArray *)discoverRecoverableLineages;
- (NSArray *)discoverRecoverableLineages:(NSString **)error;
- (BOOL)selectRecoverableLineageIdentifier:(NSString *)identifier error:(NSString **)error;
- (NSString *)outstandingUserTestRequestIdentifier;
/* Owner-backed pending identities for the user's exact result selection. */
- (NSDictionary *)userTestReturnChoices;
- (void)cancelUserTestReturnChoice;
/* 13 Dec (owner): Fix of reported findings: fixTargets are their qualified IDs ("<lineage>/<id>").  A new Development task
 * carries them in its commission; a retained task takes them only when it reported them or its own Fix named them. */
@optional
- (NSDictionary *)runReadOnlyPrompt:(NSString *)prompt userRequiredDeliverables:(NSArray *)deliverables taskClass:(NSString *)taskClass fixTargets:(NSArray *)fixTargets;
/* 17 Dec (owner): leave the selected retained task as it is on disk (it stays listed and selectable) so that the next Send starts a new
 * task.  In memory only: no engine call, no write, no model activity.  Refused while a task runs or its custody is settling. */
- (BOOL)leaveRetainedTaskForNewTask:(NSString **)error;
@end
