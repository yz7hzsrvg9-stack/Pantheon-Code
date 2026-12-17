/*
 * PCConductorCore.h -- portable C core of the Pantheon conductor.
 *
 * Governing rule: the conductor coordinates facts and decisions owned elsewhere.  It never creates a second authority,
 * invents a scientific obligation, or hides an uncertain outcome.
 *
 * This core holds no Objective-C and no I/O policy beyond durable files: the investigation record (one per investigation,
 * one writer), the lifecycle transition function, the stall/repetition check and the call journal.  It builds with GCC 4.0
 * on Mac OS X 10.5 (C89 declarations, no VLAs, no blocks) and with any modern C compiler for host tests.
 */
#ifndef PC_CONDUCTOR_CORE_H
#define PC_CONDUCTOR_CORE_H

#include <stddef.h>

#define PC_COND_RECORD_VERSION 3       /* 3 = single supervision state machine */
#define PC_COND_ID_MAX 96
#define PC_COND_TEXT_MAX 2048
#define PC_COND_FP_MAX 72               /* SHA-256 hex + tool tag fits */

/* ---------------------------------------------------------------- states ---------------------------------------------- */

typedef enum { PC_ST_ACTIVE = 1, PC_ST_WAITING, PC_ST_PAUSED, PC_ST_ENDED } pc_cond_state;

typedef enum {
    PC_WAIT_NONE = 0,
    PC_WAIT_ACQUISITION,    /* a packet visit on the target; leaves only by your Resume + admitted intake */
    PC_WAIT_USER_TEST,      /* a user test card; leaves when the result is recorded */
    PC_WAIT_CONSENT,        /* a local dialog (e.g. hdiutil licence); leaves when the interaction completes */
    PC_WAIT_QUESTION        /* coding task user check */
} pc_cond_wait_kind;

typedef enum { PC_STAGE_NONE = 0, PC_STAGE_PREPARING, PC_STAGE_ISSUED } pc_cond_wait_stage;

typedef enum {
    PC_PAUSE_NONE = 0,
    PC_PAUSE_USER,          /* you pressed Pause or Stop */
    PC_PAUSE_HOST_DEFECT,   /* a compartment reported a broken invariant (named in detail) */
    PC_PAUSE_PROVIDER,      /* account or permanent provider failure */
    PC_PAUSE_REPETITION,    /* detector A1 deterministic failure after its delivered warning */
    PC_PAUSE_ACTION_FAILED = 6, /* a pending action failed or was refused (consent declined, intake rejected) */
    PC_PAUSE_TRAJECTORY = 8     /* the issue-specific 30/45/60/75 ladder reached a pause review and every Charter condition held */
} pc_cond_pause_reason;

typedef enum { PC_END_NONE = 0, PC_END_CONCLUDED = 1, PC_END_RESERVED = 2, PC_END_USER = 3 } pc_cond_end_reason;

/* ---------------------------------------------------------------- record ---------------------------------------------- */

/* ------------------------------------------------------------ supervision state (stored in the record) -------------- */
/* One supervisor, one state machine (Charter: Progress supervision; Investigation management: intent-to-action
 * continuity).  Everything here is bounded: a 64-entry recent-decision ring, PC_SUP_EPISODES active-issue slots and a
 * 64-entry audit ring.  An unresolved episode is never evicted to make room; when no slot is free the overflow is counted
 * and disclosed (sup.overflow) and stays advisory.  Supervision never terminates a run, holds no refusal power and can
 * only REQUEST a recoverable pause, which the single conductor applies (PC_EV_REPETITION / PC_EV_TRAJECTORY). */

#define PC_SUP_RING 64                  /* recent eligible decisions (Charter: bounded 64-entry ring; A2 periods 2..4) */
#define PC_SUP_EPISODES 16              /* active-issue projection (target 8 issues; the rest hold the model's own commitments) */
#define PC_SUP_AUDIT 64                 /* recent audit records kept in the record; every record also has a durable text line */
#define PC_SUP_KEY_MAX 48
#define PC_SUP_TEXT 160                 /* a bounded excerpt of the model's own words / owner evidence; the original stays in lineage */
#define PC_SUP_NOTICE_ITEMS 8
#define PC_SUP_CHECKPOINT 30            /* automatic continuity/checkpoint boundary, in eligible decisions */
#define PC_SUP_ENQUIRY 30               /* nominal enquiry point */
#define PC_SUP_STEP 15                  /* challenge follows 15 relevant decisions */
#define PC_SUP_A1_NOTIFY 3
#define PC_SUP_A1_PAUSE 6
#define PC_SUP_A1_WINDOW 10
#define PC_SUP_A2_NOTIFY 3              /* complete repeated circuits */
#define PC_SUP_A2_MIN_PERIOD 2
#define PC_SUP_A2_MAX_PERIOD 4
#define PC_SUP_DEFERRAL_FLAG 3          /* repeated deferral with reasons is recorded from the third; never a pause (Charter, 15 Dec) */

typedef struct { unsigned int hi, lo; } pc_sup_hash;    /* 64-bit fingerprint hash; {0,0} = unknown */

typedef enum {
    PC_SUP_K_BROAD = 1,        /* broad scientific-development enquiry; advisory only, never authorizes a pause */
    PC_SUP_K_OWNER_ISSUE,      /* a concrete recurring owner issue (e.g. terminal/lifecycle conflict) */
    PC_SUP_K_DET_FAILURE,      /* detector A1 */
    PC_SUP_K_CYCLE,            /* detector A2 */
    PC_SUP_K_INTENT            /* an attributable commitment from the model's own words */
} pc_sup_kind;

/* Charter episode table.  OBSERVING is the absence of any live episode (plus the broad window counter); a slot starts at
 * TRACKING.  ENQUIRY / CHALLENGE / FINAL_WARNING mean that notice was DELIVERED (receipt), never merely composed. */
typedef enum {
    PC_SUP_S_TRACKING = 1, PC_SUP_S_ENQUIRY, PC_SUP_S_CHALLENGE, PC_SUP_S_FINAL_WARNING,
    PC_SUP_S_ACTIVE_WORK,      /* hold: actual work/reasoning/new direction makes the alleged stall unproved */
    PC_SUP_S_DISPUTED,         /* hold: ambiguity in a response or attribution */
    PC_SUP_S_HOST_RECOVERY,    /* hold: host contradiction/recovery; never model stagnation */
    PC_SUP_S_PAUSED,
    PC_SUP_S_RESOLVED, PC_SUP_S_SUPERSEDED
} pc_sup_state;

typedef enum { PC_SUP_COMMIT_NONE = 0, PC_SUP_COMMIT_ACQUIRE, PC_SUP_COMMIT_EXPERIMENT, PC_SUP_COMMIT_CONCLUDE, PC_SUP_COMMIT_OTHER } pc_sup_commit_kind;

typedef struct {
    unsigned int id;                  /* 0 never used */
    unsigned int linked_from;         /* the earlier RESOLVED/SUPERSEDED episode on the same key; 0 = none */
    pc_sup_kind kind;
    pc_sup_state state;
    int phase;                        /* highest phase DELIVERED in the current enforcement: 0 none, 1 enquiry, 2 challenge, 3 final */
    int history_phase;                /* highest ever delivered; retained across a user resume */
    int established;                  /* a named, positively evidenced issue or attributable execution commitment */
    int advisory_only;                /* owner says: advice only (unknown purpose/equivalence, unestablished) */
    int pause_capable;                /* kind/commitment may support a pause at all */
    pc_sup_commit_kind commit_kind;   /* INTENT only */
    char key[PC_SUP_KEY_MAX];
    char text[PC_SUP_TEXT];           /* owner evidence, or the model's own words for an intent */
    char condition[PC_SUP_TEXT];      /* retained factual condition, including historical final warnings */
    char recovery[PC_SUP_TEXT];       /* the supported recovery route, if any */
    char resp_words[PC_SUP_TEXT];     /* latest retained response, verbatim excerpt */
    unsigned int opened_at;           /* decision number */
    unsigned int age;                 /* relevant eligible decisions since the last delivery (or since opening) */
    unsigned int recurrences;         /* all recurrences/opportunities (history; survives resume) */
    unsigned int rec_since_final;     /* qualifying recurrences since the delivered warning */
    unsigned int pending_phase;       /* 0 none; 1..3 ladder phase or PC_SUP_PHASE_FAST composed and awaiting a delivery receipt */
    unsigned int delivered_at[5];     /* decision number of the receipt: [1..3] ladder phases, [4] the A1/A2 notification; 0 none */
    unsigned int explanations;        /* reasons/explanations retained (intents: deferral count) */
    unsigned int engagements;         /* work toward an intent, including failed attempts */
    unsigned int repeat_promises;
    unsigned int resumed;             /* user resumes survived */
    unsigned int obstruct;            /* PC_SUP_O_* of the latest recurrence (condition 2) */
    unsigned int period;              /* A2 period */
    int responded;                    /* RESPONDED (distinct from EXECUTED, which is never inferred) */
    int uncertain;                    /* an ambiguous response makes attribution uncertain */
    int flagged;                      /* recorded (repeated deferral / moving on); never a pause */
    int advisory_noted, review_noted; /* audit de-duplication */
    int final_named;                  /* retained historical final-warning fact */
    pc_sup_hash fp;                   /* A1 failure key / A2 cycle key (ring matching) */
    pc_sup_hash failure_owner;        /* canonical correction identity for A1 */
} pc_sup_episode;

#define PC_SUP_PHASE_FAST 4

typedef struct {
    unsigned int seq;                 /* decision number of the sampled decision */
    pc_sup_hash op, result, precond;  /* operation, verified result, relevant preconditions; unknown = {0,0} */
    pc_sup_hash fail;                 /* qualifying A1 failure key; {0,0} = not qualifying */
    pc_sup_hash fail_owner;           /* canonical correction obligation, when known */
    unsigned int flags;               /* PC_SUP_RF_* */
} pc_sup_ring_entry;

#define PC_SUP_RF_BREAK 1u             /* independent sample / genuine intermediate effect / changed experiment ... */

typedef enum {
    PC_SUP_A_CHECKPOINT = 1, PC_SUP_A_CHECKPOINT_ACK, PC_SUP_A_OPENED, PC_SUP_A_NOTICE_QUEUED, PC_SUP_A_NOTICE_DELIVERED,
    PC_SUP_A_NOTICE_CANCELLED, PC_SUP_A_TRANSITION, PC_SUP_A_RESPONSE, PC_SUP_A_INTENT, PC_SUP_A_DEFERRAL_FLAG,
    PC_SUP_A_PAUSE_REQUESTED, PC_SUP_A_PAUSED, PC_SUP_A_RESUME_FRESH, PC_SUP_A_REVIEW_HELD, PC_SUP_A_ADVISORY,
    PC_SUP_A_OVERFLOW, PC_SUP_A_RESOLVED, PC_SUP_A_BROAD
} pc_sup_audit_kind;

typedef struct {
    unsigned int seq;                 /* strictly increasing, never reused */
    unsigned int decision;            /* decisions completed when recorded */
    pc_sup_audit_kind kind;
    unsigned int episode;             /* 0 = none */
    unsigned int a, b;                /* kind-specific numbers (e.g. old/new state, phase) */
    char text[PC_SUP_TEXT];
} pc_sup_audit_entry;

typedef struct { unsigned int episode, phase; } pc_sup_notice_item;

typedef struct {
    unsigned int total;               /* eligible completed model decisions, lifetime of the investigation */
    unsigned int nondecisions[4];     /* waits, host-only recovery, transport retries, running tools: counted, never decisions */
    unsigned int checkpoint_pending;  /* boundary decision number awaiting its durable checkpoint; 0 none */
    unsigned int checkpoints_taken, checkpoints_missed, last_checkpoint;
    char checkpoint_ref[PC_COND_ID_MAX];
    unsigned int broad_age;           /* eligible decisions since visible scientific-state development (not reset by IDs/output) */
    unsigned int broad_unknown;       /* decisions in the window whose provenance was unknown */
    unsigned int broad_execution;     /* decisions in the window with execution advance */
    unsigned int enforce_from;        /* total at the last user resume; older ring entries are history, not enforcement */
    unsigned int next_episode, next_notice, audit_seq;
    unsigned int event_count[6];      /* OBSERVATION_CHANGED, ACCOUNT_CHANGED, EXECUTION_ADVANCED, RECORD_ONLY, PATTERN_RECURRED, UNKNOWN */
    unsigned int overflow;            /* commitments/issues that could not be tracked: explicit, advisory */
    unsigned int resumes;
    unsigned int ring_n;
    pc_sup_ring_entry ring[PC_SUP_RING];
    unsigned int ep_n;
    pc_sup_episode ep[PC_SUP_EPISODES];
    unsigned int notice_id;           /* coalesced notice awaiting delivery; 0 none */
    unsigned int notice_n;
    pc_sup_notice_item notice[PC_SUP_NOTICE_ITEMS];
    unsigned int pause_pending;       /* episode id the supervisor asks the conductor to pause on; 0 none */
    int pause_fast;                   /* 1 = A1 (PC_PAUSE_REPETITION), 0 = trajectory */
    char pause_text[768];
    unsigned int audit_total, audit_n;
    pc_sup_audit_entry audit[PC_SUP_AUDIT];
} pc_sup;

typedef struct {
    int version;
    char investigation_id[PC_COND_ID_MAX];
    char objective[PC_COND_TEXT_MAX];          /* your words, verbatim */
    char workspace[PC_COND_TEXT_MAX];
    unsigned int permissions;                  /* bit set owned by the caller; the core only stores it */

    pc_cond_state state;
    pc_cond_wait_kind wait_kind;
    pc_cond_wait_stage wait_stage;
    char wait_id[PC_COND_ID_MAX];              /* identity of the pending action (packet id, test id, dialog id, question id) */
    char wait_detail[PC_COND_TEXT_MAX];        /* what counts as done, for the presenter */
    pc_cond_pause_reason pause_reason;
    char pause_detail[PC_COND_TEXT_MAX];       /* the named invariant, provider reason, limit, refusal ... */
    pc_cond_end_reason end_reason;
    unsigned int last_reentry_uin;               /* 0 before first user-ended re-entry; otherwise 1..9999 */
    char end_receipt[PC_COND_ID_MAX];          /* the accepted terminal receipt identity that ended a WAITING/PAUSED run (receipt before ENDED); empty otherwise */

    unsigned long generation;                  /* run generation; bumped at every run start */

    /* the one supervision state machine (see pc_sup): persisted so a restart cannot reset it */
    pc_sup sup;

    /* limits you set; 0 = none (the default) */
    unsigned int limit_turns;
    unsigned int turns_used;
} pc_cond_record;

void pc_cond_record_init(pc_cond_record *r, const char *investigation_id, const char *objective, const char *workspace,
                         unsigned int permissions);
int pc_cond_is_legacy_resource_pause(const pc_cond_record *r);

/* ------------------------------------------------------------ transitions --------------------------------------------- */

typedef enum {
    PC_EV_PENDING_BEGIN = 1,   /* kind, id, detail; stage PREPARING for acquisitions, ISSUED for the others */
    PC_EV_PENDING_ISSUED,      /* acquisition packet complete on disk: PREPARING -> ISSUED; id must match */
    PC_EV_PENDING_COMPLETE,    /* the pending action completed; id must match; acquisitions need user_confirmed */
    PC_EV_PENDING_FAILED,      /* the pending action failed or was refused; detail says why */
    PC_EV_PENDING_RETIRED,     /* the owner RETIRED the pending operation (superseded/abandoned) with NO return: the wait is released, id must
                                  match; nothing is inferred as returned or as absence; no supervisor clock ages or advances */
    PC_EV_USER_PAUSE,
    PC_EV_USER_RESUME,         /* also clears retained legacy resource pauses */
    PC_EV_USER_END,
    PC_EV_HOST_DEFECT,         /* detail = the named invariant */
    PC_EV_PROVIDER_FAILURE,    /* detail = the provider's reason */
    PC_EV_REPETITION,          /* the supervisor requested an A1 pause (sup.pause_pending); illegal without that request */
    PC_EV_TRAJECTORY = 13,          /* the supervisor requested a trajectory pause (sup.pause_pending); the pause text is the
                                  supervisor's stored text, not the event detail */
    PC_EV_CONCLUDED,           /* the Scientific Terminal Authority reports a committed conclusion */
    PC_EV_TASK_COMPLETE,       /* reserved historical event value; cannot end an investigation */
    PC_EV_RECOVER,             /* process start: resolve anything a crash interrupted */
    PC_EV_PENDING_OTHER_SETTLED, /* another owner-backed operation settled; the named wait is still pending */
    PC_EV_PENDING_HOST_WORK_REQUIRED, /* owner requests host preparation; no human return occurred */
    PC_EV_USER_REENTER /* id is the newly retained uin-NNNN */
} pc_cond_event_kind;

typedef struct {
    pc_cond_event_kind kind;
    pc_cond_wait_kind wait_kind;
    const char *id;
    const char *detail;
    int user_confirmed;    /* PENDING_COMPLETE of an acquisition: you pressed Resume and intake admitted the return */
    const char *receipt;   /* CONCLUDED from WAITING or PAUSED: the accepted terminal receipt identity (required there; ACTIVE needs none) */
} pc_cond_event;

typedef enum {
    PC_TR_OK = 0,
    PC_TR_NO_CHANGE,           /* event legal but nothing to do (e.g. RECOVER on a clean ACTIVE record) */
    PC_TR_ILLEGAL,             /* the event cannot happen in this state; the record is unchanged */
    PC_TR_IDENTITY_MISMATCH,   /* a pending-action event named a different action; unchanged */
    PC_TR_NEEDS_CONFIRMATION   /* acquisition completion without your Resume / admitted intake; unchanged */
} pc_cond_transition;

/* Pure function: computes the next record from `in` and `ev` into `out` (in may equal out).  On anything other than
 * PC_TR_OK, *out is a copy of *in.  The caller writes *out durably BEFORE acting on it. */
pc_cond_transition pc_cond_apply(const pc_cond_record *in, const pc_cond_event *ev, pc_cond_record *out);
void pc_cond_retire_pause_request(pc_cond_record *r);

const char *pc_cond_state_name(pc_cond_state s);
const char *pc_cond_wait_name(pc_cond_wait_kind k);
const char *pc_cond_pause_name(pc_cond_pause_reason p);
const char *pc_cond_end_name(pc_cond_end_reason e);
const char *pc_cond_transition_name(pc_cond_transition t);

/* Run generation: a callback carries the generation it was created under and is ignored unless it is current. */
unsigned long pc_cond_begin_run(pc_cond_record *r);

/* ------------------------------------------------------------ journal progress verdicts ------------------------------ */

/* The retired STRONG-only liveness ladder (18/6/12/6), the runway, the exact-repeat counter and the structural-cycle
 * counter are gone; the single supervisor (pc_sup_* below) replaces them.  The progress verdict below survives only as
 * the call journal's recorded per-call fact; it no longer drives any ladder or pause. */

/* Progress classes (restored from the pre-Stage 16 runway design, mechanically determined by the caller, never by
 * model prose):
 *   STRONG  a new scientific observation (canonical observation fingerprint not seen before, from a tool with a
 *           versioned observation schema), or an evidence-backed avenue status change, or a conclusion outcome change;
 *   WEAK    a necessary intermediate state changed (a candidate built, a packet prepared, a file edited) without new
 *           scientific observation;
 *   NONE    activity without task-state advance: re-reads, duplicate observations, notebook edits, failed calls,
 *           refused closures or conclusions. */
typedef enum { PC_PROGRESS_NONE = 0, PC_PROGRESS_WEAK, PC_PROGRESS_STRONG } pc_progress;

/* ---- every tool's relationship to scientific progress ------------------------------------------------------------
 * Every tool in the catalogue carries ONE class, in the same table row as its other columns.  Not every tool needs its
 * own observation schema: an observation tool without one is judged by the generic normalised result key.  The class,
 * together with facts the caller establishes mechanically, decides the progress of a call.  Model prose never does. */
typedef enum {
    PC_TOOL_UNCLASSIFIED = 0,  /* never valid in a loaded catalogue */
    PC_TOOL_OBSERVATION,       /* can earn STRONG when it produces a valid, genuinely new observation */
    PC_TOOL_OUTCOME,           /* can earn STRONG when the owner establishes a material, evidence-backed outcome */
    PC_TOOL_TACTICAL,          /* can earn WEAK when it advances a necessary intermediate task; STRONG only if it also
                                  yields a valid, distinct observation (e.g. a command that runs a diagnostic) */
    PC_TOOL_INFORMATIONAL      /* read-only or bookkeeping: never earns progress merely by being called */
} pc_tool_class;

typedef struct {
    pc_tool_class cls;
    int ok;                    /* the call itself succeeded */
    int valid;                 /* the result is a valid observation under its tool contract: complete (not truncated or
                                  resource-limited), and either successful or a failure the contract certifies as
                                  informative (e.g. a validator that stops at a named gate) */
    int distinct;              /* its observation identity has not been seen before in this investigation */
    int outcome_established;   /* the owner confirms a material, evidence-backed outcome (conclusion accepted, avenue
                                  closed with evidence) */
    int tactical_advanced;     /* a necessary intermediate state genuinely changed (not a repeat of an earlier state) */
} pc_call_facts;

/* Failed or repeated operations earn nothing unless they yield a distinct, valid observation. */
pc_progress pc_progress_for_call(const pc_call_facts *f);
/* A turn's progress is the strongest of its calls. */
pc_progress pc_progress_for_turn(const pc_progress *calls, size_t n);
/* Catalogue gate.  0 = every tool classified and no name repeated; 1 = tool at *bad_index is UNCLASSIFIED or out of range;
 * 2 = the name at *bad_index repeats an earlier one.  The conductor refuses to load a catalogue that fails. */
int pc_tool_table_check(const char *const *names, const int *classes, size_t n, size_t *bad_index);

/* ------------------------------------------------------------ the single supervisor ------------------------------- */

#define PC_SUP_X_WAITING 1u             /* pending dependency: genuine wait or no structured call from which to infer progress */
#define PC_SUP_X_MISSING_CAPABILITY 2u
#define PC_SUP_X_HOST_RECOVERY 4u
#define PC_SUP_X_UNRESOLVED_EXECUTION 8u
/* A decision carrying any PC_SUP_X_* still counts as an eligible completed model decision (checkpoint accounting) but
 * never ages any episode, the broad window or the detector ring. */

#define PC_SUP_EV_OBSERVATION_CHANGED 1u    /* owner-proven new observation with execution provenance */
#define PC_SUP_EV_ACCOUNT_CHANGED 2u        /* newly authored reasoning/interpretation/negative result (not merely a new record ID) */
#define PC_SUP_EV_EXECUTION_ADVANCED 4u
#define PC_SUP_EV_RECORD_ONLY 8u            /* a write that proves neither observation nor account change */
#define PC_SUP_EV_PATTERN_RECURRED 16u      /* informational: set by the core from the issue/failure/cycle facts */
#define PC_SUP_EV_UNKNOWN 32u               /* provenance missing; zero events supplied is treated as UNKNOWN, never as no progress */

#define PC_SUP_O_HOST_CAUSED 1u             /* Charter pause condition 2: none of these may hold */
#define PC_SUP_O_PERMISSION_BOUND 2u
#define PC_SUP_O_EXTERNAL_WAITING 4u
#define PC_SUP_O_EFFECT_UNCERTAIN 8u

typedef enum {
    PC_SUP_RESP_NONE = 0,
    PC_SUP_RESP_EXPLANATION,            /* ordinary attributable prose: retained, RESPONDED, not execution */
    PC_SUP_RESP_UNCERTAIN,              /* ambiguous / paraphrase / attribution-uncertain: DISPUTED, never convicted */
    PC_SUP_RESP_CHANGED_DIRECTION,      /* changed hypothesis/plan: held, a fresh interval is required */
    PC_SUP_RESP_REPEATED_PROMISE        /* exact repeat of an unchanged intent: not execution, erases nothing */
} pc_sup_response_kind;

typedef struct {                        /* detector A1: only an established deterministic failure may be passed */
    const char *failure_fp;             /* NULL/"" = no deterministic failure in this decision */
    const char *inputs_fp;              /* relevant inputs and preconditions; unknown (NULL) can never qualify */
    const char *owner_correction_id;    /* C02 correction identity, never inferred */
    int established;
    int corrected;
    const char *evidence;
    const char *recovery;
} pc_sup_failure_fact;

typedef struct {                        /* detector A2: one entry per decision, in order */
    const char *op_fp;                  /* the decision's operation(s); NULL = prose-only/no operation */
    const char *result_fp;              /* result fingerprint; NULL = unknown */
    const char *evidence;
} pc_sup_op_fact;

typedef struct {
    unsigned int turn;                  /* committed decision identity (audit only) */
    unsigned int exempt;                /* PC_SUP_X_* */
    unsigned int events;                /* PC_SUP_EV_* */
    int live_operation_unsettled;      /* independent live operation still needs settlement */
    pc_sup_failure_fact failure;
    pc_sup_op_fact op;
} pc_sup_facts;

typedef enum { PC_SUP_PAUSE_NONE = 0, PC_SUP_PAUSE_FAST } pc_sup_pause_kind;

typedef struct {
    unsigned int decision;              /* eligible decisions completed, including this one */
    int checkpoint_boundary;            /* 1 exactly when decision is a multiple of PC_SUP_CHECKPOINT */
    int notice_pending;
    unsigned int notice_id;
    pc_sup_pause_kind pause;
    pc_cond_event_kind pause_event;     /* PC_EV_REPETITION or PC_EV_TRAJECTORY: pass to pc_cond_apply */
    char pause_detail[PC_COND_TEXT_MAX];
    unsigned int audit_first, audit_last;   /* audit sequence numbers produced by this call (0,0 = none) */
    int overflow;                       /* unknown/overflow is in effect: everything stays advisory */
} pc_sup_outcome;

typedef enum {
    PC_SUP_OK = 0, PC_SUP_BAD_ARG, PC_SUP_NOT_ACTIVE, PC_SUP_REFUSED, PC_SUP_UNKNOWN_EPISODE, PC_SUP_NO_NOTICE, PC_SUP_STALE
} pc_sup_status;

void pc_sup_facts_init(pc_sup_facts *f);
void pc_sup_init(pc_sup *s);

/* Compute a supervisor update for one model decision (several calls in one decision are one decision), with owner-established
 * facts only. A caller may prepare this pure update on a private copy before turn commit, but must not publish it or
 * act on *out unless the canonical turn cursor confirms that decision committed. Only one update may be adopted for a
 * committed decision. The record must be ACTIVE; persist
 * the committed update before acting on *out. Also maintains r->turns_used (== sup.total): do not increment it separately. */
pc_sup_status pc_sup_decision(pc_cond_record *r, const pc_sup_facts *f, pc_sup_outcome *out);

typedef enum { PC_SUP_ND_WAIT = 0, PC_SUP_ND_HOST_RECOVERY, PC_SUP_ND_TRANSPORT_RETRY, PC_SUP_ND_TOOL_RUNNING } pc_sup_nondecision;
/* Waits, host-only recovery, transport retries and running tools are not model decisions: counted for disclosure only. */
pc_sup_status pc_sup_note_nondecision(pc_cond_record *r, pc_sup_nondecision why);

/* Notice delivery.  A notice is composed by the supervisor but nothing ladder-related advances until a delivery receipt
 * arrives: call pc_sup_notice_delivered only when the provider request carrying the text was accepted.  Late delivery
 * receives its full subsequent interval; a missing receipt keeps the notice pending and is never inferred. */
int pc_sup_notice_pending(const pc_cond_record *r, unsigned int *notice_id);
size_t pc_sup_notice_text(const pc_cond_record *r, unsigned int notice_id, char *buf, size_t cap);
pc_sup_status pc_sup_notice_delivered(pc_cond_record *r, unsigned int notice_id);

/* The durable automatic checkpoint at each multiple of PC_SUP_CHECKPOINT: pending until acknowledged (survives restart,
 * so exactly one checkpoint per boundary).  No accounting or episode is reset.  reference identifies the durable
 * checkpoint the conductor wrote (commission/revisions, brief reference, outstanding items, unassimilated results...). */
int pc_sup_checkpoint_pending(const pc_cond_record *r, unsigned int *boundary);
pc_sup_status pc_sup_checkpoint_ack(pc_cond_record *r, const char *reference);

/* Intent-to-action continuity: the model's own words only. */
typedef enum { PC_SUP_INT_DECLARE = 1, PC_SUP_INT_FULFIL, PC_SUP_INT_WORK_TOWARD, PC_SUP_INT_REASON, PC_SUP_INT_CHANGE, PC_SUP_INT_DROP } pc_sup_intent_event;
typedef enum {
    PC_SUP_SRC_NONE = 0, PC_SUP_SRC_MODEL_RECORD /* an evidence need the model recorded */, PC_SUP_SRC_MODEL_DIRECTION /* note_direction */,
    PC_SUP_SRC_STRUCTURED_TOOL /* a commitment an existing tool already produced from the model's request */
} pc_sup_source;
/* DECLARE/CHANGE need the model's words and a model source (otherwise PC_SUP_REFUSED: no commitment is invented).  FULFIL, WORK_TOWARD
 * (including a failed attempt), REASON (settles; fresh window; repeated deferral is flagged from the third, never paused),
 * DROP (superseded; no permission needed). FULFIL/WORK_TOWARD require exact identity; id "" selects every
 * reminded commitment only for REASON. */
pc_sup_status pc_sup_intent_event_apply(pc_cond_record *r, pc_sup_intent_event ev, const char *id, pc_sup_commit_kind ck,
                                        pc_sup_source src, const char *words);

/* A user resume: fresh enforcement, history retained (called by pc_cond_apply on PC_EV_USER_RESUME). */
void pc_sup_user_resume(pc_cond_record *r);

/* Read-only views. */
const pc_sup_episode *pc_sup_find_episode(const pc_cond_record *r, unsigned int id);
const char *pc_sup_kind_name(pc_sup_kind k);
const char *pc_sup_audit_name(pc_sup_audit_kind k);
/* One durable text line for an audit entry (for the lineage's linked history).  Returns the length. */
size_t pc_sup_audit_format(const pc_sup_audit_entry *e, char *buf, size_t cap);
/* Entries with seq > after, oldest first; returns the number copied.  Entries evicted from the ring are counted in
 * sup.audit_total - sup.audit_n and must have been appended to the durable history when produced. */
unsigned int pc_sup_audit_since(const pc_cond_record *r, unsigned int after, pc_sup_audit_entry *out, unsigned int cap);
/* A deterministic fingerprint hash for facts supplied as strings (NULL/"" -> {0,0}). */
pc_sup_hash pc_sup_hash_string(const char *s);

/* ------------------------------------------------------------ record I/O ---------------------------------------------- */

typedef enum { PC_IO_OK = 0, PC_IO_MISSING, PC_IO_UNREADABLE, PC_IO_MALFORMED, PC_IO_VERSION, PC_IO_WRITE_FAILED, PC_IO_INCOMPLETE } pc_cond_io;

/* key=value lines, values escaped (\\ \n \r).  Written to <path>.tmp, flushed to disk (F_FULLFSYNC where available),
 * renamed over <path>, directory flushed.  Reading is strict: any unknown key, missing key, bad number or bad enum is
 * PC_IO_MALFORMED (damaged state fails closed; there is no fallback reader). */
/* Canonical serializer for the retained lineage owner's fenced writer.
 * On success *out is heap allocated; the caller must free it. */
pc_cond_io pc_cond_record_serialize(const pc_cond_record *r, char **out, size_t *len);
pc_cond_io pc_cond_record_write(const char *path, const pc_cond_record *r);
pc_cond_io pc_cond_record_read(const char *path, pc_cond_record *r);
const char *pc_cond_io_name(pc_cond_io s);

/* ------------------------------------------------------------ call journal -------------------------------------------- */

typedef enum {
    PC_EFFECT_READ_ONLY = 1,   /* analysers, reads: safe to run again */
    PC_EFFECT_WORKSPACE,       /* file edits: recovered by the file transaction + mutation journal first */
    PC_EFFECT_EVIDENCE,        /* evidence admission: the ledger fence decides */
    PC_EFFECT_EXTERNAL         /* commands, runtime, packets, anything outside: never re-run automatically */
} pc_effect_class;

typedef enum {
    PC_CALL_NOT_STARTED = 0,   /* no complete STARTED line: the call never ran */
    PC_CALL_DONE,
    PC_CALL_FAILED,
    PC_CALL_REDO_SAFE,         /* STARTED without outcome, read-only */
    PC_CALL_RECONCILE_FILES,   /* STARTED without outcome, workspace edit: ask the file journal / change ledger */
    PC_CALL_RECONCILE_LEDGER,  /* STARTED without outcome, evidence: ask the ledger fence */
    PC_CALL_UNCERTAIN          /* STARTED without outcome, external: put to the model as uncertain */
} pc_call_outcome;

/* Derive the sole call-journal location from the already-owned investigation identity.  No free-form path is accepted
 * for a call operation.  Every journal also has a durable owner header, checked on every read/write; a swapped or
 * incorrectly routed journal is rejected.  The Objective-C conductor must obtain state_root from PCLineageOwner. */
pc_cond_io pc_calls_journal_path(const pc_cond_record *owner, const char *state_root, char *out, size_t cap);
/* Create the investigation-owned journal even if the initial turn issues zero calls.
 * Its absence on resume is then a corruption/missing-state event, never silently accepted. */
typedef int (*pc_calls_fence_fn)(void *context);
typedef int (*pc_calls_cursor_fn)(void *context, unsigned int *committed_turn);
typedef struct pc_calls_session pc_calls_session;
typedef struct { const char *stage; int error_number; char identity[768]; } pc_calls_failure;

pc_cond_io pc_calls_session_open(const pc_cond_record *owner, const char *state_root, unsigned int committed_turn, pc_calls_fence_fn fence, void *fence_context, pc_calls_cursor_fn cursor, void *cursor_context, pc_calls_session **session);
pc_cond_io pc_calls_session_started(pc_calls_session *session, unsigned int turn, unsigned int index, pc_effect_class cls, const char *tool, const char *args_sha256);
pc_cond_io pc_calls_session_started_ex(pc_calls_session *session, unsigned int turn, unsigned int index, pc_effect_class cls, const char *tool, const char *args_sha256, pc_calls_failure *failure);
pc_cond_io pc_calls_session_finished(pc_calls_session *session, unsigned int index, int ok, const pc_call_facts *facts);
pc_cond_io pc_calls_session_finished_ex(pc_calls_session *session, unsigned int index, int ok, const pc_call_facts *facts, pc_calls_failure *failure);
pc_cond_io pc_calls_session_advance(pc_calls_session *session, unsigned int committed_turn);
const char *pc_calls_session_failure_detail(const pc_calls_session *session);
void pc_calls_session_close(pc_calls_session *session);
#ifdef PC_CONDUCTOR_TESTING
unsigned long pc_calls_test_load_count(void);
#endif
pc_cond_io pc_calls_initialize_fenced(const pc_cond_record *owner, const char *state_root, pc_calls_fence_fn fence, void *context);
/* Non-creating recovery of an interrupted initial header publication. */
pc_cond_io pc_calls_reconcile_header_fenced(const pc_cond_record *owner, const char *state_root, pc_calls_fence_fn fence, void *context);
pc_cond_io pc_calls_reconfirm_fenced(const pc_cond_record *owner, const char *state_root, pc_calls_fence_fn fence, void *context, pc_calls_failure *failure);
pc_cond_io pc_calls_started_fenced_ex(const pc_cond_record *owner, const char *state_root, const char *call_id, unsigned int turn, pc_effect_class cls, const char *tool, const char *args_sha256, pc_calls_fence_fn fence, void *context, pc_calls_failure *failure);
pc_cond_io pc_calls_started_fenced(const pc_cond_record *owner, const char *state_root, const char *call_id, unsigned int turn, pc_effect_class cls, const char *tool, const char *args_sha256, pc_calls_fence_fn fence, void *context);
pc_cond_io pc_calls_finished_fenced(const pc_cond_record *owner, const char *state_root, const char *call_id, int ok, const pc_call_facts *verified_facts, pc_calls_fence_fn fence, void *context);
pc_cond_io pc_calls_finished_fenced_ex(const pc_cond_record *owner, const char *state_root, const char *call_id, int ok, const pc_call_facts *verified_facts, pc_calls_fence_fn fence, void *context, pc_calls_failure *failure);
#ifdef PC_CONDUCTOR_TESTING
pc_cond_io pc_calls_initialize(const pc_cond_record *owner, const char *state_root);
/* Appends one line and flushes it to disk before returning. STARTED must be durable before the tool runs. */
pc_cond_io pc_calls_started(const pc_cond_record *owner, const char *state_root, const char *call_id, unsigned int turn, pc_effect_class cls,
                            const char *tool, const char *args_sha256);
/* Written once, when the call finishes. Derive progress using the EXISTING pc_progress_for_call() rule from the
 * executor/evidence-owner facts for THIS call; the caller cannot simply assert a progress enum. The Objective-C bridge
 * must supply contract-validated facts from the actual tool result and canonical observation/evidence owner, not the model's
 * prose or requested progress. Those connected checks are NOT yet qualified by portable C tests. */
pc_cond_io pc_calls_finished(const pc_cond_record *owner, const char *state_root, const char *call_id,
                             int ok, const pc_call_facts *verified_facts);
#endif /* PC_CONDUCTOR_TESTING: legacy unleased harness only */

typedef struct {
    char call_id[PC_COND_ID_MAX];
    char tool[PC_COND_ID_MAX];
    unsigned int turn;
    pc_effect_class cls;
    pc_call_outcome outcome;
} pc_call_entry;

/* Reads the journal and reports every call STARTED but not finished, classified by effect class.  A torn final line
 * (no newline) is ignored: a torn STARTED never ran, a torn outcome line counts as no outcome.  Any other malformed
 * line is PC_IO_MALFORMED.  Returns the number written to out (at most cap) in *n, and the total open in *total. */
pc_cond_io pc_calls_open_after_crash(const pc_cond_record *owner, const char *state_root, pc_call_entry *out, size_t cap, size_t *n, size_t *total);
/* Returns a count of tool calls started beyond the lineage's durable committed cursor,
 * INCLUDING calls with DONE outcomes.  An apparently finished call in an uncommitted
 * turn must not be silently executed again after restart. */
pc_cond_io pc_calls_after_committed_turn(const pc_cond_record *owner, const char *state_root,
                                         unsigned int committed_turn, size_t *count_out);

typedef struct {
    pc_call_outcome state;     /* DONE or FAILED if it finished; the open class outcome if it started and did not; NOT_STARTED */
    pc_progress progress;      /* as recorded when it finished (NONE if it did not) */
    unsigned int turn;         /* model turn recorded when it started */
    pc_effect_class cls;
    char tool[PC_COND_ID_MAX];
    char args_sha256[PC_COND_FP_MAX];
    int test_proof_required; /* new run_tests STARTED records; old journals remain zero */
} pc_call_fact;

/* Read-only view of calls already present in the existing C05 journal. The
 * caller owns the returned array and frees it with free(); no records change. */
typedef struct {
    char call_id[PC_COND_ID_MAX];
    pc_call_fact fact;
} pc_call_fact_record;
pc_cond_io pc_calls_copy_tool_facts(const pc_cond_record *owner, const char *state_root,
                                   const char *tool, pc_call_fact_record **records, size_t *count);

/* Everything the journal durably says about ONE call. */
pc_cond_io pc_calls_call_fact(const pc_cond_record *owner, const char *state_root, const char *call_id, pc_call_fact *fact);

/* ------------------------------------------------------------ avenues and the exit ------------------------------- */

/* the model’s avenue statuses are notebook information. */
typedef enum {
    PC_AV_UNEXAMINED = 1, PC_AV_IN_PROGRESS, PC_AV_TESTED, PC_AV_RULED_OUT, PC_AV_DEFERRED, PC_AV_BLOCKED
} pc_avenue_status;


#endif
