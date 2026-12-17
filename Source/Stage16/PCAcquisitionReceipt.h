/*
 * PCAcquisitionReceipt.h -- S4: typed OWNER receipts of the acquisition path (portable C89).
 *
 * Blueprint S4: "preserve partial, late and superseded returns.  Reconcile issuance/consent from owner receipts after crashes, not
 * PREPARING/ISSUED labels alone" and "no fabricated retry command, automatic acceptance or conversion of failure into scientific
 * absence"; Charter (operational obstacle): "retains its actual diagnostic, affected evidence or action, current authority and any
 * supported recovery route ... must not fabricate a recovery capability, grant consent or convert failure to execute into scientific
 * absence"; Charter (request identity): the identity of an acquisition request survives packet issue, restart and result intake.
 *
 * A receipt is the OWNER's typed statement of a fact the owner itself holds (its EvidenceRequest / user-test / local-access record, its
 * recorded licence decision, its corpus frontier).  Three kinds:
 *   RETURN   -- the typed disposition of a pending operation's return (none yet / complete / partial / repair required / superseded /
 *               withdrawn / late);
 *   LICENCE  -- what the owner and the user-authority machinery RETAINED about a disk-image licence prompt: the decision, who made it
 *               (the user at the dialog, the user's standing Preferences opt-in, or no dialog available) and a receipt identity that
 *               differs for a later decision on the same subject.  It records; it never refuses anything (information, not permission);
 *   CORPUS   -- the owner's descendant-sensitive frontier signature of a declared corpus root, or the typed reason it is unavailable.
 * Every receipt is VERIFIED (the owner read its own record and the fields are complete and consistent), UNAVAILABLE (the owner has no
 * such fact, with a typed reason -- a fact about the dependency, never an absence of evidence) or HOST_DEFECT (the owner's own record is
 * malformed or contradictory).  The three are never merged.
 *
 * MINTING IS OWNER-ONLY.  The pc_acqr_mint_* / pc_acqr_encode functions below are called by the acquisition owners (Binary Lab manager,
 * external-evidence manager, intent layer).  The conductor only ACCEPTS an encoded receipt that an owner returned (pc_acqr_accept) and
 * never calls a minting function; the static check check_acquisition_receipts.py proves it, with negative controls.  The checksum
 * detects torn or corrupted records and accidental edits; it is NOT authentication (an attacker with file access could recompute it).
 *
 * UNVERIFIED on the native toolchain for the Objective-C callers; this C is tested on Linux (test_acquisition_receipt.c).
 */
#ifndef PC_ACQUISITION_RECEIPT_H
#define PC_ACQUISITION_RECEIPT_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PC_ACQR_FIELD_MAX 128
#define PC_ACQR_ENCODED_MAX 1024

typedef enum { PC_ACQR_K_NONE = 0, PC_ACQR_K_RETURN = 1, PC_ACQR_K_LICENCE, PC_ACQR_K_CORPUS } pc_acqr_kind;
typedef enum { PC_ACQR_S_NONE = 0, PC_ACQR_S_VERIFIED = 1, PC_ACQR_S_UNAVAILABLE, PC_ACQR_S_HOST_DEFECT } pc_acqr_status;

/* RETURN dispositions */
typedef enum {
    PC_ACQR_RET_NONE = 0,
    PC_ACQR_RET_NONE_YET = 1,    /* issued; nothing taken in */
    PC_ACQR_RET_PARTIAL,         /* some returned material taken in; the request is still outstanding */
    PC_ACQR_RET_COMPLETE,        /* every mandatory contract satisfied (READY) */
    PC_ACQR_RET_REPAIR_REQUIRED, /* a return was taken in but did not complete it; the next step is Pantheon's own repair */
    PC_ACQR_RET_SUPERSEDED,      /* retired in favour of the successor the OWNER names (successor may be empty for local access) */
    PC_ACQR_RET_WITHDRAWN,       /* retired with no successor (abandoned / withdrawn); never a return, never an absence */
    PC_ACQR_RET_LATE,            /* return taken in after the run had ended; retained, owner-asserted only */
    PC_ACQR_RET_HOST_WORK_REQUIRED /* no human wait; owner must prepare or reissue the same live request */
} pc_acqr_return_disposition;

/* LICENCE decisions */
typedef enum {
    PC_ACQR_LIC_NONE = 0,
    PC_ACQR_LIC_ACCEPTED = 1,   /* the licence was accepted (authority says by whom) */
    PC_ACQR_LIC_DECLINED        /* it was not accepted (authority says why) */
} pc_acqr_licence_decision;

/* authority words for a licence receipt: the machinery that decided */
#define PC_ACQR_AUTH_USER_DIALOG "USER_DIALOG"
#define PC_ACQR_AUTH_STANDING_OPT_IN "USER_STANDING_OPT_IN"
#define PC_ACQR_AUTH_STANDING_POLICY "APPLICATION_STANDING_POLICY"
#define PC_ACQR_AUTH_NO_DIALOG "NO_DIALOG_AVAILABLE"

/* CORPUS: disposition is unused (0); fingerprint is the owner's signature when VERIFIED. */

typedef struct {
    pc_acqr_kind kind;
    pc_acqr_status status;
    int disposition;                         /* pc_acqr_return_disposition or pc_acqr_licence_decision */
    char subject[PC_ACQR_FIELD_MAX];         /* request id / test id / access id; licence subject (image identity); corpus root */
    char receipt_id[PC_ACQR_FIELD_MAX];      /* owner-minted; changes when the fact changes */
    char detail[PC_ACQR_FIELD_MAX];          /* the owner's own diagnostic code ("" when none) */
    char successor[PC_ACQR_FIELD_MAX];       /* RETURN: the successor the owner names ("" when it names none) */
    char fingerprint[PC_ACQR_FIELD_MAX];     /* CORPUS: the owner's frontier signature */
    char authority[PC_ACQR_FIELD_MAX];       /* LICENCE: who decided; "" otherwise */
    unsigned int taken;                      /* RETURN: artifacts the owner has taken in */
    unsigned int missing;                    /* RETURN: paths the owner still lacks */
    unsigned int seq;                        /* LICENCE: the owner's decision sequence (monotonic per log) */
} pc_acqr_receipt;

/* ----------------------------------------------------------------------- encoding and acceptance */

typedef enum {
    PC_ACQR_ACCEPT_OK = 0,
    PC_ACQR_ACCEPT_EMPTY,            /* the owner returned nothing: UNAVAILABLE for the caller, not a defect */
    PC_ACQR_ACCEPT_MALFORMED,        /* not a receipt, wrong field count, bad enum or number */
    PC_ACQR_ACCEPT_CHECKSUM,         /* torn / corrupted / hand-edited */
    PC_ACQR_ACCEPT_KIND_MISMATCH,
    PC_ACQR_ACCEPT_SUBJECT_MISMATCH  /* a receipt for something other than what was asked */
} pc_acqr_accept_result;

/* OWNER ONLY.  Writes one canonical line (no newline) and returns its length, or 0 if a field contains a tab/CR/LF or the buffer is
 * too small.  Fields are never truncated. */
size_t pc_acqr_encode(const pc_acqr_receipt *r, char *out, size_t cap);
/* Parses and validates one line.  expected_kind NONE accepts any kind; expected_subject NULL accepts any subject.  `out` is written only
 * for PC_ACQR_ACCEPT_OK.  A status/field combination that is internally inconsistent (e.g. VERIFIED return with no disposition,
 * UNAVAILABLE without a typed reason, a licence ACCEPTED without authority) is MALFORMED. */
pc_acqr_accept_result pc_acqr_accept(const char *encoded, pc_acqr_kind expected_kind, const char *expected_subject, pc_acqr_receipt *out);
const char *pc_acqr_accept_result_name(pc_acqr_accept_result r);
const char *pc_acqr_return_disposition_name(int d);

/* ----------------------------------------------------------------------- RETURN receipts (owner-only minting) */

/* What the owner read from its own request record.  Plain data; the owner fills it, this function classifies it. */
typedef struct {
    const char *subject;             /* the reference asked about */
    int record_present;              /* the owner found a record under that reference */
    int record_valid;                /* the record parsed with a recognised state and a matching identity */
    const char *state;               /* the owner's own state word (uppercase) */
    unsigned int artifacts_taken;
    unsigned int paths_missing;
    int contract_integrity_failed;
    const char *superseded_by;       /* the successor the OWNER's records name; NULL/"" when none */
    int missing_paths_verified_optional; /* owner proved each missing path is optional and unfulfilled */
} pc_acqr_return_facts;

/* Classifies the owner's facts into a RETURN receipt (status VERIFIED / UNAVAILABLE / HOST_DEFECT).  Returns the status.  A record that is
 * absent is UNAVAILABLE(NO_OWNER_RECORD); present but invalid, or internally contradictory (READY with missing paths not proved optional, a
 * supersession that names the request itself), is HOST_DEFECT.  Evidence-request states: ACQUISITION_PACKET_REQUIRED, RETURN_OUTSTANDING,
 * ACQUISITION_REPAIR_REQUIRED, ACQUISITION_REPAIR_AWAITING_VALIDATION, READY, ABANDONED.  User-test states: WITHDRAWN, RESULT_RECORDED,
 * anything else is outstanding.  Local access: APPLIED, SUPERSEDED, OUTSTANDING. */
pc_acqr_status pc_acqr_mint_evidence_return(const pc_acqr_return_facts *f, pc_acqr_receipt *out);
pc_acqr_status pc_acqr_mint_user_test_return(const pc_acqr_return_facts *f, pc_acqr_receipt *out);
pc_acqr_status pc_acqr_mint_local_access_return(const pc_acqr_return_facts *f, pc_acqr_receipt *out);

/* The owner-state word a RETURN receipt implies (OUTSTANDING / RETURNED / RETIRED / HOST_WORK_REQUIRED / "" for a non-VERIFIED or non-return receipt).  The
 * conductor cross-checks this against the owner's own state answer: a disagreement is a host defect, never reconciled by guessing. */
const char *pc_acqr_return_owner_state(const pc_acqr_receipt *r);

/* ----------------------------------------------------------------------- LICENCE receipts (owner-only minting) */

/* One decision the owner observed.  `subject` is the disk image's SHA-256 (the owner hashes it before attaching).  `seq` is the owner's
 * next sequence number for its log.  Rejects a decision without authority or a subject; returns VERIFIED or HOST_DEFECT(BAD_LICENCE_INPUT). */
pc_acqr_status pc_acqr_mint_licence(const char *subject, pc_acqr_licence_decision decision, const char *authority, unsigned int seq,
                                    pc_acqr_receipt *out);
/* The owner has no recorded licence decision (none was asked, or the log is absent): UNAVAILABLE(LICENCE_NOT_ASKED). */
pc_acqr_status pc_acqr_mint_licence_unavailable(const char *subject, pc_acqr_receipt *out);

/* The owner's licence log: one encoded receipt per line, append-only, sequence strictly increasing from 1.  Reads the LATEST receipt (for
 * `subject`, or the latest overall when subject is NULL/empty).  A log line that does not accept (torn, corrupted, out of sequence) makes the
 * whole read HOST_DEFECT(LICENCE_LOG_CORRUPT) -- nothing is skipped silently.  An empty/absent log, or none for the subject, is UNAVAILABLE.
 * *next_seq receives the sequence the owner must use for its next decision (valid whenever the log is not corrupt). */
pc_acqr_status pc_acqr_licence_log_latest(const char *log_text, const char *subject, pc_acqr_receipt *out, unsigned int *next_seq);

/* ----------------------------------------------------------------------- CORPUS receipts (owner-only minting) */

/* The owner's frontier computation outcome.  failure_code is the owner's typed reason when no signature was produced (NULL/"" when the
 * signature is present).  A signature that is not 64 lowercase hex digits is HOST_DEFECT; no signature and no reason is HOST_DEFECT;
 * a typed reason is UNAVAILABLE(reason). */

typedef enum { PC_ACQR_COV_VALID = 1, PC_ACQR_COV_INVALIDATED, PC_ACQR_COV_UNKNOWN, PC_ACQR_COV_DEFECT } pc_acqr_coverage;
/* A coverage claim recorded against `recorded_signature` stays valid only while a VERIFIED CORPUS receipt for the same root carries the same
 * signature.  A different signature INVALIDATES it (stale, not false).  An UNAVAILABLE receipt, a missing recorded signature or a receipt for
 * another root is UNKNOWN, never VALID.  A HOST_DEFECT receipt is DEFECT (surfaced; never read as valid, invalid or absent). */

#ifdef __cplusplus
}
#endif
#endif
