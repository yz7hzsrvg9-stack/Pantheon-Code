/*
 * PCLineageCore.h — lineage, leases and execution fencing.
 *
 * Contract 04 §2, §2.1, §4.1a; RC1 PC-01, PC-02, PC-03, PC-10 hook.
 *
 * Portable C (GCC 4.0 / Mac OS X 10.5 compatible; no ObjC, no blocks).
 * This is the ONLY implementation of:
 *   - the workspace execution lease and the lineage execution lease
 *     (exclusive flock(2); OS-proven release; never time-based);
 *   - the monotonic, host-owned execution epoch of each lease;
 *   - canonical lineage_id / segment_id / S1 intent revisions;
 *   - the canonical TURN_COMMITTED recovery cursor (S3).
 *
 * Lock order is structural: a lineage lease can only be acquired while
 * the caller holds the workspace lease of the same history root.
 *
 * Nothing here is model-visible. Nothing here arbitrates lifecycle
 * (Contract 05 / ) or owns transactions (Contract 02 / ).
 *
 * On-disk layout (under the workspace history root):
 *   Stage16/workspace.lock
 *   Stage16/Lineages/<lineage_id>/lineage.lock
 *   Stage16/Lineages/<lineage_id>/LINEAGE
 *   Stage16/Lineages/<lineage_id>/intent/<revision:06>
 *   Stage16/Lineages/<lineage_id>/segments/<segment_id>
 *   Stage16/Lineages/<lineage_id>/SEGMENT_HEAD
 *   Stage16/Lineages/<lineage_id>/TURN_COMMITTED
 *   Stage16/Lineages/<lineage_id>/hwm/<store>
 *   Stage16/Lineages/<lineage_id>/S12/change-ledger   (born "\n" = no Change Ledger bound yet)
 * Every record carries a canonical schema_id. Any other schema_id is
 * rejected with no mutation; there is no reader for earlier formats.
 *
 * G5C9 (durable-state corruption audit, CD-1/CD-2/CD-14 and the store high-water marks): a lineage is BORN with its
 * TURN_COMMITTED cursor (turn 0 = no turn committed yet) and with one high-water-mark record per owner store that keeps
 * ordinals.  Absence of a born record is therefore always corruption, never "fresh".  LINEAGE carries schema v2; a v1
 * (pre-G5C9) lineage has no birth records and is refused at lease acquisition (no migration, as for G5C7).
 */
#ifndef PC_LINEAGE_CORE_H
#define PC_LINEAGE_CORE_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PC_LN_PATH_MAX 1024
#include "PCIdentity.h"
#define PC_LN_ID_MAX PC_LINEAGE_ID_MAX

#define PC_LN_SCHEMA_LEASE    "pantheon.stage16.lease.v1"
#define PC_LN_SCHEMA_LINEAGE  "pantheon.stage16.lineage.v2"   /* G5C9: v1 had no birth records */
#define PC_LN_SCHEMA_INTENT   "pantheon.stage16.lineage-intent.v1"
#define PC_LN_SCHEMA_SEGMENT  "pantheon.stage16.segment.v1"
#define PC_LN_SCHEMA_HEAD     "pantheon.stage16.segment-head.v1"
#define PC_LN_SCHEMA_TURN     "pantheon.stage16.turn-committed.v1"
#define PC_LN_SCHEMA_HWM      "pantheon.stage16.store-hwm.v1"

/* G5C9: owner stores whose ordinals are guarded by a lineage high-water mark (hwm/<store>), born with the lineage. */
#define PC_LN_HWM_RESOURCES   "C05-resources"
#define PC_LN_HWM_LIFECYCLE   "C05-lifecycle"
#define PC_LN_HWM_HANDLES     "S2h-handles"
#define PC_LN_HWM_FRESHNESS   "S4-freshness"

typedef enum {
    PC_LN_OK = 0,
    PC_LN_HELD,                 /* live owner holds the lease; no execution */
    PC_LN_UNSUPPORTED_VOLUME,   /* flock not honoured; fail closed */
    PC_LN_SCHEMA_REJECTED,      /* non-canonical/corrupt record; no mutation */
    PC_LN_STALE_EPOCH,          /* writer epoch older than current; rejected */
    PC_LN_LOCK_ORDER,           /* lineage lease without workspace lease */
    PC_LN_NOT_HELD,             /* write attempted without a held lease */
    PC_LN_NOT_FOUND,
    PC_LN_EXISTS,
    PC_LN_NON_MONOTONIC,        /* turn does not advance within an epoch */
    PC_LN_INVALID_ARGUMENT,
    PC_LN_IO_ERROR,
    PC_LN_IO_PUBLISHED,         /* the publishing rename(2)/link(2) completed and the record is VISIBLE, but the directory flush
                                 * that makes it durable failed (Changes/PCDurableFile.h -2).  Still a failure (fail closed), but never
                                 * "not committed": a caller reports the record as published and not proven durable. */
    PC_LN_OPERATION_UNCERTAIN   /* the operation owner exited without proving settlement */
} pc_ln_status;

typedef enum {
    PC_LN_LEASE_NONE = 0,
    PC_LN_LEASE_WORKSPACE,
    PC_LN_LEASE_LINEAGE
} pc_ln_lease_kind;

typedef struct {
    int fd;
    int held;
    pc_ln_lease_kind kind;
    unsigned long long lock_device, lock_inode; /* captured from the acquired descriptor */
    unsigned long long epoch;
    char history_root[PC_LN_PATH_MAX];
    char lineage_id[PC_LN_ID_MAX + 1];
    char lock_path[PC_LN_PATH_MAX];
    void *operation_guard; /* owned by the lineage lease and its C02 engine */
    void *canonical_storage; /* lease objects are not copyable */
} pc_ln_lease;

typedef struct {
    char lineage_id[PC_LN_ID_MAX + 1];
    char segment_id[PC_LN_ID_MAX + 1];
    unsigned long long epoch;
    unsigned long turn;
} pc_ln_cursor;

const char *pc_ln_status_name(pc_ln_status status);

/* C15 PER-G5-01: the one durability primitive for every Stage-16 store write. On Mac OS X fsync(2) does not
 * flush the drive cache; F_FULLFSYNC does. Falls back to fsync(2) only where F_FULLFSYNC is not supported.
 * Returns 0 on success, -1 on failure (errno set). */
int pc_ln_durable_sync(int fd);
/* IR1 R-07: cumulative count and wall time (microseconds) of pc_ln_durable_sync calls in this process.  Measurement only
 * (PANTHEON_PERF); a reader takes deltas.  Either pointer may be NULL. */

/* Identifier rule for host-minted ids: 1..64 of [A-Za-z0-9_-]. */
int pc_ln_identifier_valid(const char *identifier);

/* Lease storage is noncopyable and must not be reinitialised while held.
 * It remains at the same address until release and all borrowers close. */
void pc_ln_lease_init(pc_ln_lease *lease);

/* A fork child must not acquire leases or enter guard APIs before exec; it
 * may close inherited descriptors or exit. An inherited lease is not authority. */

/* Workspace execution lease. Acquired only after deterministic binding or
 * accepted semantic preflight. PC_LN_HELD => return existing state only. */
pc_ln_status pc_ln_workspace_lease_acquire(const char *history_root,
                                           pc_ln_lease *out);

/* Lineage execution lease. Requires `workspace` to be a held workspace
 * lease on the same history root (lock order: workspace, then lineage).
 * Validates every lineage record's schema before advancing the epoch. */
pc_ln_status pc_ln_lineage_lease_acquire(const pc_ln_lease *workspace,
                                         const char *lineage_id,
                                         pc_ln_lease *out);

/* The legacy void release is only for leases without an attached operation
 * owner. Attached owners must use checked release and must not release the
 * enclosing workspace or free lease storage unless released is true. */
void pc_ln_lease_release(pc_ln_lease *lease);
/* Checked release waits for a foreign owned operation; a release attempted
 * by that operation itself returns HELD without unlocking. On a close error
 * after successful unlock, released is true and cleanup is unconfirmed. */
pc_ln_status pc_ln_lease_release_checked(pc_ln_lease *lease, int *released);
/* Prepare drains outside callback-dependent locks. The successful ticket is
 * finished by the same thread while holding the owner's publication lock. A
 * A ticket with non-NULL guard returned with an error still requires cancellation/retry.
 * Finish clears it only when released is true; successful cancel clears it.
 * Thread exit relinquishes the release reservation but never unlocks the lease. */
typedef struct { void *guard; unsigned long long generation; } pc_ln_release_ticket;
pc_ln_status pc_ln_lease_prepare_release(pc_ln_lease *lease, pc_ln_release_ticket *ticket);
pc_ln_status pc_ln_lease_finish_release(pc_ln_lease *lease, pc_ln_release_ticket *ticket, int *released);
/* A cancelled ticket is consumed; closing remains in force and the owner
 * must retain the lease until a later release succeeds. */
pc_ln_status pc_ln_lease_cancel_release(pc_ln_lease *lease, pc_ln_release_ticket *ticket);
/* The attached guard remains owned by the caller until a successful detach;
 * it must not be accessed afterward. An abandoned operation cannot detach. */
pc_ln_status pc_ln_operation_attach(pc_ln_lease *lease, void *owner, void **guard);
/* One C02 engine may own an acquired lineage at a time. The cookie is the
 * exact engine object and must be released before the lease can be released. */
pc_ln_status pc_ln_engine_claim(pc_ln_lease *lease, void *cookie);
pc_ln_status pc_ln_engine_ready(pc_ln_lease *lease, void *cookie);
pc_ln_status pc_ln_engine_unclaim(pc_ln_lease *lease, void *cookie);
typedef struct { void *guard; unsigned long long generation; } pc_ln_operation_token;
pc_ln_status pc_ln_operation_begin(void *guard, void *owner, pc_ln_operation_token *token);
/* One exclusive teardown operation after this thread's release ticket has
 * drained. It does not authorize new ordinary C02 dispatch. */
pc_ln_status pc_ln_operation_begin_teardown(void *guard, void *owner, const pc_ln_release_ticket *ticket, pc_ln_operation_token *token);
pc_ln_status pc_ln_operation_end(void *guard, void *owner, pc_ln_operation_token *token);
/* The owning thread can explicitly quarantine a failed operation. This does
 * not prove its effects settled and does not release either lease. */
pc_ln_status pc_ln_operation_abandon(void *guard, void *owner, pc_ln_operation_token *token);
pc_ln_status pc_ln_operation_detach(void *guard, void *owner);
/* Read-only owner inspection: an uncertain token identifies the abandoned
 * operation; it does not prove its effects settled or authorize release. */
pc_ln_status pc_ln_operation_inspect(void *guard, void *owner, pc_ln_operation_token *token);
/* Only the owning thread can inspect its active mode: zero is ordinary,
 * one is ticket-authorized teardown, two disallows ordinary C02 dispatch while
 * the caller retains the result. The caller must bound its own lease writes. */
pc_ln_status pc_ln_operation_current_mode(void *guard, void *owner, int *teardown);
pc_ln_status pc_ln_operation_validate_token(void *guard, void *owner, const pc_ln_operation_token *token, int *teardown);
pc_ln_status pc_ln_operation_restrict_to_publication(void *guard, void *owner, const pc_ln_operation_token *token);

/* Epoch fence: PC_LN_OK only if the lease is held and its epoch equals
 * the epoch currently recorded in its lock file. */
pc_ln_status pc_ln_fence_check(const pc_ln_lease *lease);

/* Store-side fence (e.g. Change Ledger): PC_LN_OK only if `epoch`
 * equals the epoch currently recorded in `lock_path`. */
pc_ln_status pc_ln_fence_check_path(const char *lock_path,
                                    unsigned long long epoch);

/* Creates a new lineage with S1 intent revision 1 (opaque host bytes).
 * Requires the held, current workspace lease. PC_LN_EXISTS if present. */
pc_ln_status pc_ln_lineage_create(const pc_ln_lease *workspace,
                                  const char *lineage_id,
                                  const void *intent, size_t intent_len);

/* Validates schema identity of every record of an existing lineage.
 * Read-only. */
pc_ln_status pc_ln_lineage_validate(const char *history_root,
                                    const char *lineage_id);

/* Reads the latest COHERENT S1 intent revision. `*out_len` receives the full
 * length; bytes beyond `cap` are not copied (PC_LN_INVALID_ARGUMENT). */
pc_ln_status pc_ln_intent_read_latest(const char *history_root,
                                      const char *lineage_id,
                                      void *buffer, size_t cap,
                                      size_t *out_len,
                                      unsigned long *out_revision);

/* Reads one exact COHERENT historical revision without substituting another. */
pc_ln_status pc_ln_intent_read_revision(const char *history_root,
                                        const char *lineage_id,
                                        unsigned long revision,
                                        void *buffer, size_t cap,
                                        size_t *out_len);

/* S1 revisions (C04 5.4).  Every revision is immutable once COHERENT; earlier revisions are retained as provenance.
 * pc_ln_intent_revise writes revision n+1 as PENDING_OWNER_TRANSITIONS (PC_LN_EXISTS if one is already pending).
 * pc_ln_intent_mark_coherent makes exactly that pending revision COHERENT (step 6).  pc_ln_intent_read_latest returns
 * only the latest COHERENT revision.  pc_ln_intent_pending reports the pending revision (0 = none).  Fenced by the
 * lineage epoch. */
pc_ln_status pc_ln_intent_revise(const pc_ln_lease *lineage, const void *intent, size_t intent_len,
                                 unsigned long *out_revision);
pc_ln_status pc_ln_intent_mark_coherent(const pc_ln_lease *lineage, unsigned long revision);
/* Removes a PENDING revision whose scope-revision transaction never reached its owners (it was never current, so it is
 * not provenance).  OK when none is pending. */
pc_ln_status pc_ln_intent_discard_pending(const pc_ln_lease *lineage);
pc_ln_status pc_ln_intent_pending(const char *history_root, const char *lineage_id, unsigned long *out_revision);

/* Begins a new segment under the held lineage lease. Records the
 * predecessor segment (audit only) and the lease epoch. */
/* Read-only validated committed head-to-root chain, returned oldest first as newline-separated identifiers. */
pc_ln_status pc_ln_segment_chain(const char *history_root, const char *lineage_id, char *out, size_t cap);

pc_ln_status pc_ln_segment_begin(const pc_ln_lease *lineage,
                                 const char *segment_id,
                                 char *predecessor_out,
                                 size_t predecessor_cap);

/* Canonical TURN_COMMITTED (Contract 04 §4.1a): one atomic
 * temp-file + rename(2) record. Fenced by the lineage epoch. The turn must
 * strictly increase across the whole lineage (C13 D-15). */
pc_ln_status pc_ln_turn_commit(const pc_ln_lease *lineage,
                               const char *segment_id,
                               unsigned long turn);

/* Reads the canonical recovery cursor. PC_LN_NOT_FOUND if no turn has
 * ever been committed on this lineage (the born turn-0 cursor).  G5C9 CD-1: an ABSENT cursor record of an existing lineage
 * is PC_LN_SCHEMA_REJECTED (a damaged authoritative record is never "no turn committed").  Read-only. */
pc_ln_status pc_ln_cursor_read(const char *history_root,
                               const char *lineage_id,
                               pc_ln_cursor *out);

/* The lineage's recovery segment: the segment of the TURN_COMMITTED cursor
 * or, before any turn is committed, the lineage's first segment (the one
 * with no predecessor). PC_LN_NOT_FOUND if the lineage has no segment;
 * PC_LN_SCHEMA_REJECTED if a record is non-canonical or the segment chain
 * has no single first segment. Read-only. */

/* Owner-store primitives for lineage-level state of other owners
 * (e.g. the Contract 02 journal and obligation ledger, ).
 * `relative_dir` is one or more '/'-separated identifier segments under
 * the lineage directory ("C02/txn"); it is created as needed.
 * Every write is fenced by the lineage epoch and is atomic
 * (temp + fsync + rename + directory fsync). */
pc_ln_status pc_ln_write_record(const pc_ln_lease *lineage,
                                const char *relative_dir,
                                const char *name,
                                const void *data, size_t len);
/* Fenced append. A crash or I/O error may leave a partial trailing record. */
pc_ln_status pc_ln_append_record(const pc_ln_lease *lineage,
                                 const char *relative_dir, const char *name,
                                 const void *data, size_t len);
pc_ln_status pc_ln_remove_record(const pc_ln_lease *lineage,
                                 const char *relative_dir,
                                 const char *name);
/* Read-only path of a lineage sub-directory (no creation). */
pc_ln_status pc_ln_lineage_subpath(const char *history_root,
                                   const char *lineage_id,
                                   const char *relative_dir,
                                   char *out, size_t cap);

/* G5C9 store high-water marks.  hwm/<store> is born with the lineage (every key 0); a missing record is SCHEMA_REJECTED.
 * pc_ln_hwm_read: the value of `key` (0 if never set).  pc_ln_hwm_set: fenced, durable, monotonic (a lower value is
 * PC_LN_NON_MONOTONIC).  Owners write an ordinal-bearing record FIRST and advance the mark after it, so on load the
 * highest present ordinal M must satisfy M == mark (committed) or M == mark + 1 (written, mark not yet advanced: the
 * owner rolls the mark forward under its lease).  pc_ln_hwm_check: 1..M contiguous (`present` = number of ordinals
 * found, `max_present` = M) and M in {mark, mark+1}; PC_LN_OK, else PC_LN_SCHEMA_REJECTED.  *roll = 1 when M == mark+1. */
pc_ln_status pc_ln_hwm_read(const char *history_root, const char *lineage_id, const char *store,
                            const char *key, unsigned long long *value);
pc_ln_status pc_ln_hwm_set(const pc_ln_lease *lineage, const char *store, const char *key, unsigned long long value);
pc_ln_status pc_ln_hwm_check(unsigned long long max_present, unsigned long long present, unsigned long long mark,
                             int contiguous_required, int *roll);
/* G5C9 CD-4/CD-20: create-exclusive record write (never replaces an existing record; PC_LN_EXISTS if present). */
pc_ln_status pc_ln_write_record_new(const pc_ln_lease *lineage, const char *relative_dir, const char *name,
                                    const void *data, size_t len);
pc_ln_status pc_ln_write_private_record_new(const pc_ln_lease *lineage, const char *relative_dir, const char *name,
                                            const void *data, size_t len);


#ifdef PC_LINEAGE_TESTING
/* Test-only injection of flock(2) behaviour (e.g. ENOTSUP volumes). */
typedef int (*pc_ln_flock_fn)(int fd, int operation);
void pc_ln_testing_set_flock(pc_ln_flock_fn fn);
/* Test-only: the next `count` directory flushes of a directory whose last path component is `leaf` fail (leaf NULL: off). */
void pc_ln_testing_fail_dir_sync(const char *leaf, int count);
#endif

#ifdef __cplusplus
}
#endif

#endif /* PC_LINEAGE_CORE_H */
