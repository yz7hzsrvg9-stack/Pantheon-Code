/*
 * PCConductorBinding.h -- portable (C89) decisions of the conductor's Change Ledger binding (S12).
 *
 * PORT NOTE.  Faithful port of the retiring session's -recordChangeLedgerBindingForTask: / -executionBoundLineageLedgerTaskIdentifierDamaged:
 * (G5C6 OD-2, G5C9 CD-21, G5C17 R04) and PCAgentCompletionChecksSatisfied (RC585 Rev5 semantics: SCIENTIFIC_TERMINAL is satisfied by the model's
 * recorded conclusion whatever its outcome; a file check needs the ledger's durable proof that the CURRENT bytes are a committed, unreverted
 * edit result).  The Objective-C callers gather facts (read the S12 record, hash a file, ask the ledger); every decision is here.
 * UNVERIFIED on the native toolchain; the C is tested on Linux.
 */
#ifndef PC_CONDUCTOR_BINDING_H
#define PC_CONDUCTOR_BINDING_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- S12: lineage -> Change Ledger task binding ---- */
typedef enum { PC_S12_BORN = 0, PC_S12_BOUND, PC_S12_DAMAGED } pc_s12_state;
typedef enum { PC_S12_RECORDED = 0, PC_S12_WRITE, PC_S12_DAMAGED_REFUSE, PC_S12_NOT_DURABLE, PC_S12_PUBLISHED_UNCONFIRMED, PC_S12_PROVEN_UNBOUND } pc_s12_action;

/* A retained identifier is a single, non-empty path component ("", ".", "..", anything with '/' is not). */
int pc_s12_safe_identifier(const char *id);
/* The record bytes: NULL (missing/unreadable) is DAMAGED; exactly "\n" is BORN (no ledger bound yet); a safe identifier is BOUND (copied to
 * `bound`, cap >= 1); anything else is DAMAGED.  A damaged record is evidence: it is never overwritten and never read as "no ledger". */
pc_s12_state pc_s12_classify(const char *bytes, size_t n, char *bound, size_t cap);
/* What a write attempt for `task` must do.  run_bound/lease: the run is bound to a lineage and holds its lease; not both, or an unsafe task,
 * a missing lease on a bound run fails closed; an unbound run needs no lineage binding. DAMAGED never writes; the same task
 * needs no new write, but its owner must still confirm durability before granting authority. */
pc_s12_action pc_s12_decide(int run_bound, int lease, const char *task, pc_s12_state state, const char *bound);
/* After write: 0 durable, -1 unpublished, -2 visible but unconfirmed. */
pc_s12_action pc_s12_after_write(int status);

#ifdef __cplusplus
}
#endif
#endif
