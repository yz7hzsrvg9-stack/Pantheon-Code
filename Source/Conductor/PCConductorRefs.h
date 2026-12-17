/*
 * PCConductorRefs.h -- portable C (C89, GCC 4.0): the small, DISPOSABLE reference projection (blueprint S3 "Protection from forgetting").
 *
 * WHAT IT IS: a navigation cache of REFERENCES to durable originals.  Per item: id, kind, origin reference (where the owner's durable
 * original lives, e.g. "turn-000012-rec#q1" or "TR-12-0"), superseding/reopening link (a reference to the owner record that did it),
 * and a paging cursor.  It stores NO evidence text, NO copied statuses, NO validity, NO scientific verdicts.  "open" means only
 * "no owner record currently supersedes it" -- a navigation fact derived from owner receipts, never a scientific status, and never
 * evidence validity or permission.  Historical statuses stay descriptions at their revision in the originals.
 *
 * WHAT IT IS FOR: unresolved questions, explicit requirements, pending dependencies and significant recorded contradictions stay
 * retrievable with a COUNT and a CONTINUATION HANDLE far beyond the fixed notebook slots (PC_NB_QUESTIONS etc.), independent of the
 * latest brief and of any model summary.  Nothing is lost at capacity: the projection is bounded only by PC_REFS_MAX_ITEMS and
 * reports PC_REFS_E_FULL explicitly beyond it.
 *
 * LIFECYCLE
 *   Update:   the owner feeds ONLY committed changes, in commit order, with a strictly increasing `seq` from the owner's receipt
 *             (pc_refs_apply).  Each event is appended to an append-only item log (no in-place rewrite; a crash can only tear the tail).
 *   Checkpoint: pc_refs_checkpoint(processed_seq) fsyncs the item log, THEN atomically replaces the cursor file.  The cursor is never
 *             ahead of durable items.  The caller supplies lineage fencing: call checkpoint/apply only while holding the lineage fence.
 *   Restart:  pc_refs_open reads the projection (cost O(projection records), NEVER O(history)); the caller replays the TAIL of
 *             committed changes with seq > pc_refs_processed_seq() through pc_refs_apply.  Replay is idempotent (an event already
 *             reflected is PC_REFS_ALREADY_APPLIED; events at or below the cursor are skipped the same way).
 *   Missing/corrupt/foreign/wrong-version projection -> state PC_REFS_REBUILD_NEEDED with a reason.  EVERY query then returns
 *             PC_REFS_E_REBUILD_NEEDED -- never an empty page.  A brand-new investigation must say so explicitly (pc_refs_initialize_new).
 *   Rebuild:  pc_refs_rebuild is the ONLY operation that enumerates durable originals; the caller supplies the enumerator.  It builds
 *             into temporary files, removes the cursor, installs the items, then writes the cursor, so an interrupted rebuild is
 *             still REBUILD_NEEDED.  It is an explicit recovery operation; never call it per decision.
 *
 * COST: apply is O(1) amortised (O(open items of that kind) only for reopen/supersede list maintenance).  Count is O(1).  A page is O(page * kinds).
 * Instrumentation (pc_refs_counters) is for tests/diagnostics; it confers no authority.
 */
#ifndef PC_CONDUCTOR_REFS_H
#define PC_CONDUCTOR_REFS_H
#include <stddef.h>

#define PC_REF_ID_MAX 88          /* including NUL; characters limited to [A-Za-z0-9._:#/@-] so no escaping can ever be needed */
#define PC_REF_ORIGIN_MAX 128
#ifndef PC_REFS_MAX_ITEMS            /* overridable for capacity tests only */
#define PC_REFS_MAX_ITEMS 262144UL
#endif
#define PC_REFS_PAGE_MAX 64
#define PC_REFS_CURSOR_MAX 64

typedef enum {
    PC_REF_QUESTION = 1,
    PC_REF_REQUIREMENT,
    PC_REF_DEPENDENCY,
    PC_REF_CONTRADICTION,
    PC_REF_RESULT,           /* retained-result manifest entry (paged manifest where no owner lookup exists) */
    PC_REF_BRIEF,            /* a brief revision */
    PC_REF_SCI_REVISION,     /* an owner's scientific revision identity */
    PC_REF_KIND_LAST = PC_REF_SCI_REVISION
} pc_ref_kind;
#define PC_REF_BIT(k) (1U << (k))
#define PC_REF_UNRESOLVED_MASK (PC_REF_BIT(PC_REF_QUESTION) | PC_REF_BIT(PC_REF_REQUIREMENT) | PC_REF_BIT(PC_REF_DEPENDENCY) | PC_REF_BIT(PC_REF_CONTRADICTION))

typedef enum { PC_REF_EV_ADD = 1, PC_REF_EV_SUPERSEDE, PC_REF_EV_REOPEN } pc_ref_event_type;
typedef struct {
    unsigned long seq;                   /* the owner receipt's commit sequence; strictly increasing across the stream */
    pc_ref_event_type type;
    pc_ref_kind kind;                    /* ADD only */
    char id[PC_REF_ID_MAX];
    char ref[PC_REF_ORIGIN_MAX];         /* ADD: origin reference.  SUPERSEDE/REOPEN: reference to the owner record that did it */
} pc_ref_event;

typedef enum { PC_REF_LINK_NONE = 0, PC_REF_LINK_SUPERSEDED, PC_REF_LINK_REOPENED } pc_ref_link;
typedef struct {
    unsigned long ordinal;               /* creation order, never reused */
    pc_ref_kind kind;
    int open;                            /* navigation fact only: 1 unless the latest link is a supersede */
    pc_ref_link link;
    unsigned long seq_added, seq_last;
    char id[PC_REF_ID_MAX];
    char origin[PC_REF_ORIGIN_MAX];
    char link_ref[PC_REF_ORIGIN_MAX];    /* "" when link == NONE */
} pc_ref_item;

typedef enum {
    PC_REFS_OK = 0,
    PC_REFS_ALREADY_APPLIED,       /* not an error: idempotent tail replay */
    PC_REFS_REBUILD_NEEDED,        /* state is REBUILD_NEEDED; see pc_refs_rebuild_reason */
    PC_REFS_E_ARG,
    PC_REFS_E_UNKNOWN_ID,          /* supersede/reopen of an item the projection never saw: the caller must rebuild, not ignore */
    PC_REFS_E_DUPLICATE,           /* ADD of an existing id with a different seq */
    PC_REFS_E_ORDER,               /* seq not strictly after the last applied one (and not an idempotent replay) */
    PC_REFS_E_FULL,
    PC_REFS_E_IO,
    PC_REFS_E_CURSOR               /* matching-scope handle cannot validate against the current projection */
} pc_refs_status;
#define PC_REFS_E_REBUILD_NEEDED PC_REFS_REBUILD_NEEDED

typedef enum { PC_REFS_READY = 0, PC_REFS_STATE_REBUILD_NEEDED = 1 } pc_refs_state;
typedef enum {
    PC_REBUILD_NONE = 0,
    PC_REBUILD_MISSING,            /* items and/or cursor file absent */
    PC_REBUILD_CORRUPT,            /* bad record checksum/shape, cursor checksum, cursor ahead of items */
    PC_REBUILD_FOREIGN,            /* belongs to another investigation */
    PC_REBUILD_VERSION,
    PC_REBUILD_IO
} pc_refs_rebuild_reason;

typedef struct {
    unsigned long records_read, bytes_read;        /* cold open / rebuild only */
    unsigned long records_written, bytes_written;
    unsigned long items_touched;                   /* items returned by pages / lookups */
    unsigned long events_applied;
    unsigned long rebuild_events;                  /* events enumerated from durable originals by pc_refs_rebuild */
} pc_refs_counters;

typedef struct {
    size_t total_open;            /* open items matching the mask: the COUNT */
    size_t total_items;           /* every item of those kinds, open or not (history of the projection, not a status) */
    size_t returned;
    int has_more;
    char next_cursor[PC_REFS_CURSOR_MAX];          /* continuation handle; "" when !has_more */
} pc_refs_page;

/* ---- OWNER RECEIPTS FOR THE FOUR UNRESOLVED KINDS (blueprint S3 "Protection from forgetting"; Charter 4 Nov continuity amendment) ----
 *
 * A kind's items are only as complete as the OWNER READ that fed them.  The projection therefore carries, per kind, what the last
 * owner read established.  It is in-memory only: the conductor re-reads the owner at bind/restart (cost O(owner record), never history).
 *   VERIFIED     the owner was read successfully; the items listed ARE the owner's retained facts of that kind (an empty list is then
 *                "verified none at that owner revision").
 *   UNAVAILABLE  the owner (or an OPTIONAL record) could not answer: not bound, no such optional record, ambiguous latest.  Absence is
 *                NOT "verified none" and NOT a veto: nothing is refused because of it.
 *   HOST_DEFECT  the owner read failed or its record is unreadable/inconsistent: a host fault.  Facts from such a read are discarded.
 *   NOT_READ     no owner read has been made since the projection was opened.
 * `reason` is a token naming the owner fact that was missing or broken; `owner_ref` names the owner record read (e.g. "intent-r3").
 * None of this is a scientific status, an evidence validity or a permission. */
typedef enum { PC_REF_SRC_NOT_READ = 0, PC_REF_SRC_VERIFIED, PC_REF_SRC_UNAVAILABLE, PC_REF_SRC_HOST_DEFECT } pc_ref_source_state;
typedef struct {
    pc_ref_source_state state;
    char reason[PC_REF_ID_MAX];           /* "" when VERIFIED / NOT_READ */
    char owner_ref[PC_REF_ORIGIN_MAX];    /* "" when none */
} pc_ref_source;

/* One positively stated OWNER FACT about one reference (never a conductor inference).  LIVE: the owner's retained records currently
 * show it (a requirement the commission declares, a dependency the owner holds OUTSTANDING, an interpretation whose own record says
 * CONTRADICTS at material relevance).  CLOSED: the owner's own record says it no longer stands (RETURNED/RETIRED, replaced by a later
 * interpretation, user-authorised EXCLUDED/REPLACED); link_ref names that owner record. */
typedef enum { PC_REF_FACT_LIVE = 1, PC_REF_FACT_CLOSED } pc_ref_fact_state;
typedef struct {
    char id[PC_REF_ID_MAX];
    char ref[PC_REF_ORIGIN_MAX];          /* the owner record the item points at (LIVE); ignored for CLOSED when the item is known */
    pc_ref_fact_state state;
    char link_ref[PC_REF_ORIGIN_MAX];     /* CLOSED: the owner record that closed it */
} pc_ref_owner_fact;

typedef struct pc_refs pc_refs;

/* Directory = the investigation state root; files are refs-<investigation_id>.items / .cursor. */
pc_refs_status pc_refs_initialize_new(const char *dir, const char *investigation_id, pc_refs **out);   /* E_IO if files already exist */
pc_refs_status pc_refs_open(const char *dir, const char *investigation_id, pc_refs **out);             /* never NULL on OK or REBUILD_NEEDED */
void pc_refs_close(pc_refs *r);
pc_refs_state pc_refs_get_state(const pc_refs *r);
pc_refs_rebuild_reason pc_refs_rebuild_reason_of(const pc_refs *r);
const char *pc_refs_rebuild_reason_name(pc_refs_rebuild_reason why);
unsigned long pc_refs_processed_seq(const pc_refs *r);          /* the durable cursor as read at open / last checkpoint */
unsigned long pc_refs_applied_seq(const pc_refs *r);            /* highest seq applied in memory (>= processed after replay) */

pc_refs_status pc_refs_apply(pc_refs *r, const pc_ref_event *ev);
pc_refs_status pc_refs_checkpoint(pc_refs *r, unsigned long processed_seq);   /* processed_seq must be <= applied_seq and >= current processed */

pc_refs_status pc_refs_counts(const pc_refs *r, unsigned int kind_mask, size_t *open_out, size_t *total_out);
pc_refs_status pc_refs_lookup(pc_refs *r, const char *id, pc_ref_item *out);
/* One page of open items in creation order. A handle is bound to the same mask,
 * investigation and applied sequence. On E_CURSOR restart with an empty cursor. */
pc_refs_status pc_refs_page_open(pc_refs *r, unsigned int kind_mask, const char *cursor, size_t max_items, pc_ref_item *out, size_t out_cap, pc_refs_page *page);
/* Text for the ordinary context: count + bounded page + continuation handle, or an explicit REBUILD NEEDED notice.  Renders as many
 * items as fit in `cap`, then continues the handle at the first item NOT shown (no silent drop).  Returns bytes written. */
size_t pc_refs_render_context(pc_refs *r, unsigned int kind_mask, const char *cursor, size_t max_items, char *out, size_t cap);

/* Explicit recovery: next() yields events from the durable originals in commit order: 1 = event produced, 0 = end, -1 = error.
 * On success the new projection replaces the old and is opened READY with cursor = last event seq. */
typedef int (*pc_refs_enum_fn)(void *context, pc_ref_event *ev);
pc_refs_status pc_refs_rebuild(const char *dir, const char *investigation_id, pc_refs_enum_fn next, void *context, pc_refs **out);

/* Record what an owner read of `kind` established (in memory).  Only the four unresolved kinds.  PC_REFS_E_ARG for a bad kind/state/token. */
pc_refs_status pc_refs_set_source(pc_refs *r, pc_ref_kind kind, pc_ref_source_state state, const char *reason, const char *owner_ref);
pc_refs_status pc_refs_get_source(const pc_refs *r, pc_ref_kind kind, pc_ref_source *out);
const char *pc_ref_source_name(pc_ref_source_state s);

/* PLAN (does not apply) the events that make the projection state of `kind` agree with the owner facts, and record the source receipt.
 *   - HOST_DEFECT: the facts are discarded, no event, the source is recorded (the caller must treat the kind as unreadable).
 *   - VERIFIED / UNAVAILABLE: each fact is applied as the owner stated it:  unknown id + LIVE -> ADD(kind, ref);  unknown id + CLOSED ->
 *     nothing (the owner closed something this projection never held);  open id + CLOSED -> SUPERSEDE(link_ref);  superseded id +
 *     LIVE -> REOPEN(ref);  anything already in that state -> nothing.  An id held under a DIFFERENT kind is E_DUPLICATE: the caller
 *     minted a colliding id.  Ids the facts do not mention are NEVER touched (absence is not a closing fact).
 *   Events get seq = seq_first, seq_first+1, ...; seq_first must be > pc_refs_applied_seq (E_ORDER).  If more events are needed than
 *   `cap`, nothing is planned and PC_REFS_E_FULL is returned: the caller must not drop the rest silently.  *nout = events planned.
 * The caller persists the planned events in its committed record BEFORE applying them with pc_refs_apply (the same order as any receipt). */
pc_refs_status pc_refs_plan_owner_facts(pc_refs *r, pc_ref_kind kind, pc_ref_source_state source, const char *reason, const char *owner_ref,
                                        const pc_ref_owner_fact *facts, size_t nfacts, unsigned long seq_first,
                                        pc_ref_event *out, size_t cap, size_t *nout);

const char *pc_refs_status_name(pc_refs_status s);
int pc_refs_valid_token(const char *s, size_t max);   /* id/ref character policy, exposed for callers that mint ids */

#endif
