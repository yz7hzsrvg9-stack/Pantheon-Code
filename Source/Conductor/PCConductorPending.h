/*
 * PCConductorPending.h -- S4: the conductor's REFERENCES to owner-backed pending operations (portable C89).
 *
 * Governing rule.  An acquisition, a user test or a local-access request is owned by Binary Lab / the intent layer.  The conductor
 * keeps only a disposable, bounded set of REFERENCES to them (kind, owner reference, dependent scope) and reads every state from the
 * OWNER's answer (binaryLabDependencyOwnerStateForKind:ownerReference: -> OUTSTANDING | RETURNED | RETIRED | HOST_WORK_REQUIRED | UNKNOWN).  Nothing here
 * stores evidence, a verdict or a second authority. The owner's outstanding list can re-derive current outstanding references, but
 * cannot by itself prove recovery of all historical returned or retired references; an unreadable retained set is unknown.
 *
 * This replaces the single global wait identity as the model of "what is pending": the core record still has ONE wait identity
 * (agent A's pc_cond_record), but it is used only for a GENUINE GLOBAL WAIT -- no runnable work, or a genuine global dependency -- and
 * is recorded with the first reference of the set as its identity.  While independent work can proceed the run stays ACTIVE.
 *
 * NOT here (scientific policy of the retiring session, deliberately not ported): whether the avenue is worth acquiring, locality or
 * "try local first" ordering, readiness rituals, absence conclusions.  A failed / declined / unknown dependency is a fact about the
 * dependency; it is never converted into a scientific absence.
 *
 * UNVERIFIED on the native toolchain; the C is tested on Linux (QUALIFICATION/conductor_proto/test_pending_core.c).
 */
#ifndef PC_CONDUCTOR_PENDING_H
#define PC_CONDUCTOR_PENDING_H

#include <stddef.h>
#include "PCConductorCore.h"
#include "../Stage16/PCAcquisitionReceipt.h"   /* the OWNERS' typed receipts (accept-only here: this module never mints one) */

#ifdef __cplusplus
extern "C" {
#endif

#define PC_PEND_MAX 16
#define PC_PEND_ID_MAX PC_COND_ID_MAX   /* the core wait identity is this wide: a reference is never truncated */

typedef enum { PC_PEND_K_NONE = 0, PC_PEND_K_EXTERNAL_EVIDENCE = 1, PC_PEND_K_USER_TEST, PC_PEND_K_LOCAL_ACCESS } pc_pend_kind;
typedef enum { PC_PEND_OWNER_UNKNOWN = 0, PC_PEND_OWNER_OUTSTANDING, PC_PEND_OWNER_RETURNED, PC_PEND_OWNER_RETIRED, PC_PEND_OWNER_HOST_WORK_REQUIRED } pc_pend_owner_state;

/* 0 for a name that is not a known dependency kind (the Session's reason 33: a typed failure, never guessed). */
pc_pend_kind pc_pend_kind_from_name(const char *name);
const char *pc_pend_kind_name(pc_pend_kind k);
/* Anything but the three owner words (NULL, "UNKNOWN", prose) is UNKNOWN: an owner state is never inferred. */
pc_pend_owner_state pc_pend_owner_state_from_name(const char *name);
const char *pc_pend_owner_state_name(pc_pend_owner_state s);

typedef struct {
    pc_pend_kind kind;
    char owner_ref[PC_PEND_ID_MAX];         /* the owner's own identifier (request id, test id, access id) */
    char dependent_scope[PC_PEND_ID_MAX];   /* owner-declared scope; "" when the owner declared none */
    pc_pend_owner_state last_owner;         /* the last answer the OWNER gave (never a conductor judgement) */
    unsigned int partials;                  /* times the OWNER's receipt reported more returned material while the request stayed OUTSTANDING */
    unsigned int partial_seen;              /* the artifacts-taken count the owner's last PARTIAL receipt reported (so a repeat is not recounted) */
    int disposition;                        /* the owner's typed return disposition (pc_acqr_return_disposition) from its last VERIFIED receipt; 0 when none */
} pc_pend_ref;

typedef struct {
    pc_pend_ref refs[PC_PEND_MAX];
    size_t count;
    unsigned int released_returned;         /* counters only; they carry no state */
    unsigned int released_retired;
    unsigned int late_returns;
} pc_pend_set;

typedef enum { PC_PEND_OK = 0, PC_PEND_BAD_ARG, PC_PEND_FULL, PC_PEND_DUPLICATE_KEPT } pc_pend_status;

void pc_pend_set_init(pc_pend_set *s);
/* Registers one owner-backed pending operation.  Idempotent per (kind, owner_ref): a second registration changes nothing and
 * returns PC_PEND_DUPLICATE_KEPT.  A full set is refused (PC_PEND_FULL): a reference is never silently dropped. */
pc_pend_status pc_pend_register(pc_pend_set *s, pc_pend_kind kind, const char *owner_ref, const char *dependent_scope);
const pc_pend_ref *pc_pend_find(const pc_pend_set *s, pc_pend_kind kind, const char *owner_ref);
/* References in deterministic order (kind, then owner_ref).  Returns NULL past the end. */
const pc_pend_ref *pc_pend_at_sorted(const pc_pend_set *s, size_t index);

typedef enum {
    PC_PEND_ACT_KEEP = 1,         /* owner: OUTSTANDING -- still pending, nothing released */
    PC_PEND_ACT_RELEASE_RETURNED, /* owner: RETURNED -- the owner applied the return; the reference is released (evidence is the owner's) */
    PC_PEND_ACT_RELEASE_RETIRED,  /* owner: RETIRED  -- withdrawn/superseded by the owner; released; NEVER read as returned or as an absence */
    PC_PEND_ACT_FAIL_UNKNOWN,     /* owner: UNKNOWN or no such reference -- a typed failure; the reference is KEPT, nothing inferred */
    PC_PEND_ACT_RETAIN_LATE,      /* owner answers RETURNED/RETIRED for a reference the set never held */
    PC_PEND_ACT_RELEASE_HOST_WORK /* human wait released; host preparation remains */
} pc_pend_action;

/* Applies the OWNER's answer for one reference.  `intake_applied` is the owner's own report that a return was taken in by this
 * intake: with the owner still OUTSTANDING it counts a PARTIAL return (the reference stays; it is never released by a partial). */
pc_pend_action pc_pend_apply_owner_state(pc_pend_set *s, pc_pend_kind kind, const char *owner_ref, pc_pend_owner_state owner,
                                         int intake_applied);
/* The OWNER-TYPED form of the above.  `encoded_receipt` is what the owner returned for this reference (a RETURN receipt); `legacy_owner_word`
 * is the owner's own state answer, kept as a CROSS-CHECK (a receipt that disagrees with it is a host defect, never reconciled by guessing).
 *   VERIFIED receipt  -> the state the receipt implies, the owner's typed disposition recorded on the reference; PARTIAL counts a partial
 *                        return only when the owner reports MORE material taken in than its previous partial receipt (never inferred
 *                        from "an intake ran");
 *   UNAVAILABLE / HOST_DEFECT / unacceptable (forged, torn, wrong subject, empty) -> PC_PEND_ACT_FAIL_UNKNOWN with *fault set (typed apart);
 *                        the reference is KEPT and nothing is inferred.
 * `out` (optional) receives the accepted receipt (the superseding successor is the one the OWNER names, never guessed from the set). */
typedef enum { PC_PEND_RF_NONE = 0, PC_PEND_RF_UNAVAILABLE, PC_PEND_RF_DEFECT } pc_pend_receipt_fault;
pc_pend_action pc_pend_apply_owner_receipt(pc_pend_set *s, pc_pend_kind kind, const char *owner_ref, const char *encoded_receipt,
                                           pc_pend_owner_state legacy_owner_word, pc_pend_receipt_fault *fault, char *fault_code,
                                           size_t fault_code_cap, pc_acqr_receipt *out);
size_t pc_pend_outstanding(const pc_pend_set *s);   /* references whose last owner answer is OUTSTANDING */

/* ------------------------------------------------------------------ run state: ACTIVE vs global WAITING -------------------- */

typedef struct {
    size_t outstanding;             /* owner-backed pending references (from the set) */
    int independent_runnable;       /* 0 after a no-call decision with an outstanding dependency; otherwise 1 */
    int global_dependency;          /* the OWNER declares a dependency that gates the whole run (owner-supplied; 0 when none declared) */
    int owner_unknown;              /* some dependency's owner answered UNKNOWN or the owner could not be asked */
} pc_pend_facts;

typedef enum {
    PC_PEND_RUN_ACTIVE = 1,         /* nothing pending, or independent work can proceed */
    PC_PEND_RUN_GLOBAL_WAIT,        /* pending references AND (no runnable work, or a genuine global dependency) */
    PC_PEND_RUN_FAILED_UNKNOWN      /* an owner could not answer: fail closed, a host defect is raised by the caller */
} pc_pend_run_decision;

pc_pend_run_decision pc_pend_decide(const pc_pend_facts *f);

/* Supervisor coordination. With a pending operation, a no-call decision carries the existing exemption because no structured call
 * establishes its progress; this does not mean the run entered WAITING. Entering a global wait is a non-decision. */
unsigned int pc_pend_supervisor_exempt(size_t outstanding, size_t calls_executed, int global_wait_entered_now);

/* ------------------------------------------------------------------ crash recovery from OWNER receipts --------------------- */

typedef enum {
    PC_PEND_REC_KEEP_WAITING = 1,   /* the owner's receipt says OUTSTANDING: the operation was issued; the wait stands */
    PC_PEND_REC_COMPLETE_RETURNED,  /* the owner's receipt says RETURNED: leave the wait (the owner holds the evidence) */
    PC_PEND_REC_COMPLETE_RETIRED,   /* the owner's receipt says RETIRED: leave the wait; nothing was returned */
    PC_PEND_REC_DEFECT_NO_RECEIPT,  /* the owner has no receipt for the recorded wait */
    PC_PEND_REC_HOST_WORK_REQUIRED /* leave the human wait without asserting a return */
} pc_pend_recovery;

/* Decides ONLY from the owner's receipt.  The recorded stage label (PREPARING/ISSUED) is accepted so that a caller cannot be tempted
 * to use it: it does not change the result.  *needs_issued_edge is set (mechanical, for the core state machine) when the record still
 * says PREPARING and the owner proves issuance, so the caller applies PC_EV_PENDING_ISSUED before any further edge. */
pc_pend_recovery pc_pend_recover_wait(pc_cond_wait_kind recorded_kind, pc_cond_wait_stage recorded_stage, pc_pend_owner_state owner,
                                      int *needs_issued_edge);

/* ------------------------------------------------------------------ licence / consent: decline is not terminal -------------- */

typedef enum { PC_PEND_C_NONE = 0, PC_PEND_C_ASKED, PC_PEND_C_DECLINED, PC_PEND_C_AUTHORISED } pc_pend_consent_state;
typedef enum { PC_PEND_CE_ASK = 1, PC_PEND_CE_DECLINE, PC_PEND_CE_AUTHORISE, PC_PEND_CE_INTERRUPTED } pc_pend_consent_event;
typedef struct {
    pc_pend_consent_state state;
    char receipt[PC_PEND_ID_MAX];       /* the owner receipt of the last answer (a decline and a later authorisation have different receipts) */
    unsigned int declines;
    unsigned int last_seq;              /* the owner's decision sequence last applied: an older or repeated receipt never moves the state */
} pc_pend_consent;
typedef enum { PC_PEND_CONSENT_OK = 0, PC_PEND_CONSENT_ILLEGAL, PC_PEND_CONSENT_NEEDS_RECEIPT } pc_pend_consent_result;

void pc_pend_consent_init(pc_pend_consent *c);
/* ASK from NONE or DECLINED (a decline never forbids a later request).  DECLINE and AUTHORISE only from ASKED and only with the
 * owner's receipt (a non-empty id; an AUTHORISE must carry a receipt different from the declined one).  INTERRUPTED (the dialog
 * died with the process): ASKED -> NONE, outcome unknown, never AUTHORISED and never DECLINED.  No state converts to absence. */
pc_pend_consent_result pc_pend_consent_apply(pc_pend_consent *c, pc_pend_consent_event ev, const char *owner_receipt);

/* Feeds the consent model from the OWNER's LICENCE receipt (what the owner and the user-authority machinery retained).  Only a VERIFIED
 * licence receipt moves the state; UNAVAILABLE (nothing asked) and HOST_DEFECT never do (PC_PEND_CONSENT_NEEDS_RECEIPT).  ASK is implied by
 * the owner having asked (dialog or the user's standing opt-in); then ACCEPTED -> AUTHORISE, DECLINED -> DECLINE, each with the receipt's
 * own id.  Idempotent for a receipt already applied; a receipt whose sequence is not newer is ILLEGAL (a replay).  A decline is never
 * terminal: a later receipt for a new decision authorises.  The receipt records authority; it is information and refuses nothing. */
pc_pend_consent_result pc_pend_consent_from_licence_receipt(pc_pend_consent *c, const pc_acqr_receipt *r);

/* ------------------------------------------------------------------ breadcrumbs from existing owner diagnostics -------------- */

/* Formats a breadcrumb from the OWNER's own diagnostic fields only: "<code>: <detail> [owner: <owner>]".  There is no parameter for
 * a retry command and none is produced.  Returns 0 (and writes an empty string) when the owner gave no code, i.e. when there is no
 * real diagnostic to show; otherwise the length written (truncated safely to cap-1). */
size_t pc_pend_breadcrumb(const char *owner_code, const char *owner_detail, const char *owner_name, char *out, size_t cap);

#ifdef __cplusplus
}
#endif
#endif
