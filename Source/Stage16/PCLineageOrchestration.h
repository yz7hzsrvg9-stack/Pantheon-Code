/*
 * PCLineageOrchestration.h — cross-lineage orchestration that Contract 05 / Contract 04 give
 * to the host and that no single lineage owns.
 *
 *   (PC-12 deferred intake retired with the execution engine; see PCLineageOrchestration.c.)
 *   PC-13 / R-6 / D-14 (C04 §5.5): workspace history adoption MOVES a lineage; the source is archived and
 *                                  non-continuable; an executable lineage is never in two histories.
 *
 * Neither function decides execution state: the move never opens a lineage's execution.  Portable C (GCC 4.0; no ObjC).
 */
#ifndef PC_LINEAGE_ORCHESTRATION_H
#define PC_LINEAGE_ORCHESTRATION_H

#include <stddef.h>
#include "PCLineageCore.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ---------------------------------------------------------------- history move */

typedef enum {
    PC_LO_OK = 0,
    PC_LO_INVALID_ARGUMENT,
    PC_LO_NOT_FOUND,         /* the lineage is not in the source history (or already archived) */
    PC_LO_ACTIVE_EXECUTOR,   /* a live owner holds the lineage lease: refused, nothing changed */
    PC_LO_DEST_EXISTS,       /* the destination history already has the lineage: refused, nothing changed */
    PC_LO_LOCK_FAILED,
    PC_LO_IO_ERROR,
    PC_LO_VERIFY_FAILED,     /* the copy did not verify byte-for-byte: nothing archived */
    PC_LO_UNRESOLVED         /* G5C9 CD-11: an archived lineage whose pending move cannot be explained (reported, never skipped) */
} pc_lo_status;

typedef struct pc_lo_move pc_lo_move;

/* Steps (a)-(c) of the move, under both workspace leases and the source lineage lease:
 *   (a) copy the lineage into the destination as a NON-executable incoming directory, verify byte-for-byte;
 *   (c) archive the source (rename into Stage16/Archived/<id>, with an ARCHIVED record): it is now
 *       non-continuable. At this instant there are ZERO executable copies.
 * `pc_lo_move_commit` is step (d): the incoming copy becomes the executable lineage in the destination.
 * A crash between the two leaves zero executable copies, never two; `pc_lo_move_recover` completes it. */
pc_lo_move *pc_lo_move_begin(const char *src_history_root, const char *dst_history_root,
                             const char *lineage_id, pc_lo_status *status);
pc_lo_status pc_lo_move_commit(pc_lo_move *m);
void pc_lo_move_release(pc_lo_move *m);

pc_lo_status pc_lo_move_recover(const char *src_history_root, const char *dst_history_root, const char *lineage_id);

/* Every lineage of one history, moved one at a time (PC-13 / R-6: "Use Previous History" moves, never copies).
 * Rev5: a move into this destination that an interruption left pending is completed first (UNRESOLVED when it cannot be).
 * Lineages already archived are skipped. On the first failure it stops: `*failed_id` names the lineage (it stays
 * wholly in the source, never half-moved), earlier ones are complete in the destination, and `*moved` counts them. */
pc_lo_status pc_lo_history_move_all(const char *src_history_root, const char *dst_history_root,
                                    unsigned *moved, char *failed_id, size_t failed_cap);
/* Rev6 V4b: as pc_lo_history_move_all, except that a pending move into dst that is UNRESOLVED (archived, no copy anywhere) does not
 * stop the remaining lineages from moving; the result is still UNRESOLVED when nothing else failed.  Used by the workspace-open
 * completion of an interrupted adoption only. */
pc_lo_status pc_lo_history_move_remaining(const char *src_history_root, const char *dst_history_root,
                                          unsigned *moved, char *failed_id, size_t failed_cap);

/* Crash recovery for interrupted moves out of `src_history_root`: every archived lineage whose ARCHIVED record
 * names a destination holding its incoming copy but not yet the executable lineage is completed. Idempotent. */
pc_lo_status pc_lo_recover_pending_moves(const char *src_history_root, unsigned *completed);
/* RC585 Rev5: the pending moves out of src_history_root INTO dst_history_root only, finding a destination relocated since the move was
 * recorded.  Same statuses as pc_lo_recover_pending_moves (UNRESOLVED: a lineage of this destination is executable in no history). */
pc_lo_status pc_lo_recover_pending_moves_into(const char *src_history_root, const char *dst_history_root, unsigned *completed, char *failed_id, size_t failed_cap);

/* A lineage that was created for a task and never started (C05 X37b: preflight could not construct its completion
 * basis) is removed, so no invalid unstarted lineage remains. The caller holds BOTH leases. Refused
 * (PC_LO_INVALID_ARGUMENT, nothing changed) when the lineage has any turn commit, any execution-state record, or any
 * lifecycle fact: a lineage that ran is never discarded.  G5C5: the lineage is withdrawn from every reader by one rename(2)
 * to a non-identifier name before it is removed; PC_LO_IO_ERROR only when that rename fails, and then nothing is changed. */
pc_lo_status pc_lo_discard_unstarted(const pc_ln_lease *workspace, const pc_ln_lease *lineage);
/* Read-only form of the same unstarted test for any lineage of a history root: 1 only when PROVEN unstarted, else 0. */

/* G5C4: the same X37b rule for a lineage that was created under the held workspace lease but whose lineage lease was then
 * never acquired (so pc_lo_discard_unstarted, which needs that lease, cannot be used).  The caller holds the WORKSPACE lease
 * only.  Refused, nothing changed: PC_LO_INVALID_ARGUMENT when the lineage has any turn commit, execution-state record or
 * lifecycle fact (the same unstarted test as pc_lo_discard_unstarted); PC_LO_ACTIVE_EXECUTOR when any holder has its
 * lineage lock; PC_LO_LOCK_FAILED when that cannot be established.  Otherwise the lineage is withdrawn from every reader by
 * one rename(2) to a non-identifier name in Stage16/Lineages (the existing ".creating-" convention), then removed.
 * PC_LO_NOT_FOUND: no such lineage (nothing to retire). */
pc_lo_status pc_lo_retire_unacquired(const pc_ln_lease *workspace, const char *lineage_id);

/* Convenience: begin + commit + release. */
pc_lo_status pc_lo_history_move(const char *src_history_root, const char *dst_history_root, const char *lineage_id);

const char *pc_lo_status_name(pc_lo_status s);

#ifdef PC_LINEAGE_TESTING
/* Test-only: the recursive removal fails (as an I/O error would) on the first entry named `leaf`; NULL clears it. */
void pc_lo_testing_fail_remove_at(const char *leaf);
/* Test-only: fn(path) is called before every directory flush of a lineage move; returning 0 makes that flush fail (NULL: off). */
void pc_lo_testing_set_dir_sync_hook(int (*fn)(const char *path));
#endif

#ifdef __cplusplus
}
#endif
#endif /* PC_LINEAGE_ORCHESTRATION_H */
