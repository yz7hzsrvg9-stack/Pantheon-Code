/*
 * PCConductorTerminal.h -- S5: conductor-side terminal consistency (portable C89).
 *
 * Charter, "Host completion consistency comes first": before the next ordinary paid provider request after an accepted terminal receipt,
 * the conductor reconciles the existing owners.  The SCIENTIFIC outcome is the Scientific Terminal Authority's single answer
 * (BinaryLabManager scientificTerminalState, read-only); this module only decides what the HOST does with that answer:
 *   accepted terminal, consistent  -> publish the conductor's terminal receipt, then end the run (recoverable at every cut);
 *   no conclusion                  -> continue investigation;
 *   unreadable / contradictory     -> existing host recovery (Contract 02 boundary) once, then a recoverable host-defect pause that is
 *                                     never attributed to the model.
 * It never invents a requirement, never asks for another scientific record to satisfy a hidden gate, and never lets a provider request
 * happen between an accepted terminal receipt and the run ending.
 *
 * UNVERIFIED on the native toolchain; the C is tested on Linux (QUALIFICATION/conductor_proto/test_terminal_core.c).
 */
#ifndef PC_CONDUCTOR_TERMINAL_H
#define PC_CONDUCTOR_TERMINAL_H

#include <stddef.h>
#include "PCConductorCore.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum { PC_TERM_OUT_NONE = 0, PC_TERM_OUT_COMPLETED, PC_TERM_OUT_BLOCKED, PC_TERM_OUT_INCONCLUSIVE, PC_TERM_OUT_UNKNOWN } pc_term_outcome;

/* The owner's outcome word; anything unrecognised (NULL, prose) is UNKNOWN, never NONE. */
pc_term_outcome pc_term_outcome_from_name(const char *name);
const char *pc_term_outcome_name(pc_term_outcome o);

typedef struct {
    int owner_read_ok;          /* the owner answered with a well-formed terminal state */
    pc_term_outcome outcome;    /* the owner's single answer (UNKNOWN when it could not be read) */
    int investigation_bound;
    int host_defect;            /* the owner reports a defect (STA_OUTCOME_CONFLICT_*, STA_BASIS_MISSING ...) */
    int receipt_present;        /* the conductor's terminal receipt record exists */
    int receipt_matches;        /* ... and names the owner's current outcome, basis fingerprint and basis record */
    int record_ended;           /* the conductor record is ENDED */
    int recovery_attempted;     /* the existing host recovery (Contract 02 boundary) already ran in this reconciliation */
} pc_term_facts;

typedef enum {
    PC_TERM_CONTINUE = 1,       /* nothing terminal: the ordinary provider request may proceed (or the run is already ended) */
    PC_TERM_PUBLISH_RECEIPT,    /* write the terminal receipt (create-exclusive), then ask again */
    PC_TERM_END_RUN,            /* the receipt is durable: end the run through the one applyEvent path */
    PC_TERM_RECOVER_THEN_RECHECK = 5,/* run the existing host recovery once, then read the owners again */
    PC_TERM_HOST_DEFECT         /* unresolved contradiction / uncertainty: recoverable host-defect pause; *defect names it */
} pc_term_action;

/* One step of the reconciliation.  *defect (may be NULL) is set to a static code only for PC_TERM_HOST_DEFECT. */
pc_term_action pc_term_decide(const pc_term_facts *f, const char **defect);

/* Terminal receipt record text (lineage record "terminal-rec"), deterministic; returns the length or 0 if it does not fit.  The turn is
 * informational and excluded from the comparison. */
size_t pc_term_receipt_format(pc_term_outcome outcome, const char *basis_fingerprint, const char *basis_record, unsigned int turn, char *out, size_t cap);
/* 1 if `text` is a receipt for exactly this outcome, basis fingerprint and basis record (turn ignored). */
int pc_term_receipt_matches(const char *text, pc_term_outcome outcome, const char *basis_fingerprint, const char *basis_record);

/* ---- distinct meanings in lifecycle and presentation ---- */
typedef enum {
    PC_TERM_KIND_NOT_ENDED = 0,         /* running / waiting / paused: there may be findings, none is terminal */
    PC_TERM_KIND_TERMINAL_CONCLUSION,   /* the owner accepted a conclusion (COMPLETED / BLOCKED / INCONCLUSIVE) */
    PC_TERM_KIND_ASSIGNMENT_COMPLETE,   /* reserved historical numeric value; no current producer */
    PC_TERM_KIND_USER_ENDED             /* you ended it; no outcome is claimed */
} pc_term_kind;
/* Kind from the record's end reason; *successful is 1 only for a COMPLETED conclusion. BLOCKED and INCONCLUSIVE
 * are terminal conclusions and are not successful outcomes; a user end claims no outcome. */
pc_term_kind pc_term_classify(pc_cond_end_reason reason, pc_term_outcome outcome, int *successful);
const char *pc_term_kind_name(pc_term_kind k);

/* After a successful conclusion call in a batch, a LATER conclusion call of the same decision must not be run (no repeated closure
 * record after terminal success).  1 = skip. */
int pc_term_skip_call(int call_is_conclusion, int terminal_accepted_earlier_in_batch);


#ifdef __cplusplus
}
#endif
#endif
