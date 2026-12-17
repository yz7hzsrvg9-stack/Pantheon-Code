/*
 * PCResourceLedgerCore.h — the lineage resource ledger and
 * budget epochs (Contract 05 §7; Contract 04 S10, §4.1a A1; RC1 RA-01–RA-04).
 *
 * This is the ONLY implementation of resource accounting. Three independent
 * streams, each advanced only by its real event and keyed exactly once:
 *   A committed model turns    — TURN_COMMITTED only, key (segment, turn)
 *   B provider consumption     — one record per provider attempt, durable at
 *                                its start, closed with what the provider
 *                                reported (never estimated)
 *   C active execution time    — intervals durable at their start
 * Budget epochs are configuration, not architecture: the limits arrive from
 * the caller; 0 means the dimension is unlimited. A grant opens a new epoch
 * and never erases usage.
 *
 * The ledger computes exhaustion; it never writes execution state (the
 * Contract 05 arbiter does) and it is never read by liveness (C05 X29).
 *
 * Records: Stage16/Lineages/<lineage_id>/C05/resources/, written only through
 * the lineage owner's fenced primitive. Clocks are supplied by the caller
 * (milliseconds), so the ledger is deterministic under replay.
 *
 * Portable C (GCC 4.0 / Mac OS X 10.5; no ObjC).
 */
#ifndef PC_RESOURCE_LEDGER_CORE_H
#define PC_RESOURCE_LEDGER_CORE_H

#include <stddef.h>
#include "PCLineageCore.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PC_RA_DIR "C05/resources"
#define PC_RA_SCHEMA_EPOCH    "pantheon.stage16.c05.budget-epoch.v1"
#define PC_RA_SCHEMA_TURN     "pantheon.stage16.c05.committed-turn.v1"
#define PC_RA_SCHEMA_ATTEMPT  "pantheon.stage16.c05.provider-attempt.v1"
#define PC_RA_SCHEMA_INTERVAL "pantheon.stage16.c05.active-interval.v1"

typedef enum {
    PC_RA_OK = 0,
    PC_RA_SCHEMA_REJECTED = 2,   /* non-canonical record: open failure, no mutation */
    PC_RA_STORE_FAILED,      /* fenced write failed (stale epoch, I/O) */
    PC_RA_INVALID_ARGUMENT
} pc_ra_status;

typedef enum {
    PC_RA_ATTEMPT_STARTED = 0,
    PC_RA_ATTEMPT_REPORTED,
    PC_RA_ATTEMPT_CONSUMPTION_UNREPORTED
} pc_ra_attempt_state;

typedef enum {
    PC_RA_INTERVAL_OPEN = 0,
    PC_RA_INTERVAL_CLOSED,
    PC_RA_INTERVAL_LOWER_BOUND
} pc_ra_interval_state;

/* One vector for usage and for limits (limit 0 = unlimited). */
typedef struct {
    unsigned long long committed_turns;   /* A */
    unsigned long long tokens;            /* B: provider-reported total tokens */
    unsigned long long cost_micros;       /* B: provider-reported cost, where reported */
    unsigned long long active_ms;         /* C */
} pc_ra_vector;

typedef struct {
    pc_ra_vector usage;                   /* cumulative for the lineage */
    unsigned long long attempts;
    unsigned long long attempts_reported;
    unsigned long long attempts_unreported;
    unsigned long long intervals_lower_bound;
    /* F4-009: an attempt whose consumption was not measured contributes nothing to the totals, so a total that omits any
     * attempt is a lower bound, never an exact figure.  Counts of attempts (any state: in flight, unreported, or reported
     * without that figure) whose tokens / cost are unmeasured, and the dimensions whose totals are therefore lower bounds
     * (bit 1 tokens, 2 cost, 3 time; committed turns are always exact). */
    unsigned long long attempts_tokens_unmeasured;
    unsigned long long attempts_cost_unmeasured;
    unsigned lower_bound_dimensions;
    unsigned long long input_tokens, output_tokens;
    unsigned long long input_tokens_unmeasured, output_tokens_unmeasured;
} pc_ra_summary;

/* What the provider reported for one attempt. has_* = 0 means not reported;
 * nothing is ever invented for a missing figure. */
typedef struct {
    int has_usage;
    unsigned long long input_tokens;
    unsigned long long output_tokens;
    unsigned long long total_tokens;
    int has_cost;
    unsigned long long cost_micros;
    int http_status;
    int has_input_tokens, has_output_tokens, has_total_tokens;
    int token_source_validated;
} pc_ra_consumption;

/* User-supplied per-million prices are snapshotted with an attempt. Empty or
 * absent pricing remains unknown; no price is inferred from a model name. */
typedef struct {
    int present;
    char model[128], currency[16], input_per_million[64], output_per_million[64];
} pc_ra_pricing;
typedef struct {
    pc_ra_attempt_state state;
    pc_ra_consumption reported;
    pc_ra_pricing pricing;
} pc_ra_attempt_detail;

typedef struct pc_ra_ledger pc_ra_ledger;

/* Opens the ledger of the lineage held by `lineage` for `segment_id`.
 * Recovery is idempotent and runs first: an attempt the previous process
 * never closed becomes CONSUMPTION_UNREPORTED; an interval it never closed
 * is closed at its last durable timestamp as LOWER_BOUND; a canonical
 * TURN_COMMITTED with no stream-A record receives it. The first epoch is
 * opened when none exists. */
pc_ra_ledger *pc_ra_open(const pc_ln_lease *lineage, const char *segment_id,
                         unsigned long long now_ms, pc_ra_status *status);
void pc_ra_close(pc_ra_ledger *ledger);

/* Stream B records attempts; retained historical limits do not refuse calls.
 * `attempt_id_out` receives the exactly-once key. */
pc_ra_status pc_ra_attempt_begin_priced(pc_ra_ledger *ledger, unsigned long turn,
                                        unsigned long long now_ms, const pc_ra_pricing *pricing,
                                        char *attempt_id_out, size_t cap);
int pc_ra_attempt_count(const pc_ra_ledger *ledger);
int pc_ra_attempt_detail_at(const pc_ra_ledger *ledger, int index, pc_ra_attempt_detail *detail);
int pc_ra_attempt_detail_named(const pc_ra_ledger *ledger, const char *identifier, pc_ra_attempt_detail *detail);
/* Rev6 V9 (A-03[preflight]): records the start of an attempt that was ALREADY MADE before this ledger could be asked (the
 * pre-bind intent resolution, F-08). It records work already made. Close it with pc_ra_attempt_end. */
#define PC_RA_ATTEMPT_MADE 1
/* Closes the attempt with what the provider reported. Idempotent. An
 * in-flight attempt is never cancelled by budget (D-24). */
pc_ra_status pc_ra_attempt_end(pc_ra_ledger *ledger, const char *attempt_id,
                               const pc_ra_consumption *reported,
                               unsigned long long now_ms);

/* Stream A: called after the canonical TURN_COMMITTED. Idempotent. */
pc_ra_status pc_ra_turn_committed(pc_ra_ledger *ledger, const char *segment_id,
                                  unsigned long turn);

/* Stream C. Only one interval is open at a time. checkpoint records the
 * last durable timestamp of the open interval. */
pc_ra_status pc_ra_interval_open(pc_ra_ledger *ledger, unsigned long long now_ms);
pc_ra_status pc_ra_interval_checkpoint(pc_ra_ledger *ledger, unsigned long long now_ms);
pc_ra_status pc_ra_interval_close(pc_ra_ledger *ledger, unsigned long long now_ms);

void pc_ra_summarize(const pc_ra_ledger *ledger, pc_ra_summary *out);
const char *pc_ra_status_name(pc_ra_status status);

/* G5C14b R-G1: a per-call resource override.  A call may ask for more time or output than a capability's default, bounded
 * by a ceiling of factor x default; the existing typed limit refusal still fires when the raised limit is reached.
 * requested == 0 keeps the default; a request below the default keeps the default (an override never lowers a limit); a
 * request above the ceiling is clamped to it and *clamped is set.  Returns the effective limit. */
#define PC_RA_G5C14B_CALL_OVERRIDE 1
#define PC_RA_CALL_TIMEOUT_CEILING_FACTOR 4U
#define PC_RA_CALL_OUTPUT_CEILING_FACTOR 2U    /* output is held in memory by a 32-bit process: a lower ceiling */
unsigned long long pc_ra_call_limit(unsigned long long default_limit, unsigned long long requested, unsigned factor, int *clamped);

/* G5C14b R-G1 (strict contract, fail closed): admissibility of one model-supplied per-call request (timeout_s or
 * max_output_bytes) BEFORE it reaches pc_ra_call_limit.  The model-facing schema makes both fields required, with 0 the
 * explicit "use the default" value.  The host admits: an absent field (= 0, the default; omission can never raise a limit) or
 * a JSON integer in [0, maximum].  It refuses anything else -- a boolean, a floating-point or string value, a negative
 * integer (which would otherwise wrap to a huge unsigned request and be clamped UP to the ceiling) or a value above the
 * schema maximum.  Returns 1 and *out on admission, 0 on refusal (*out untouched). */
#define PC_RA_G5C14B_CALL_REQUEST_VALIDATION 1
typedef enum {
    PC_RA_CALL_ARG_ABSENT = 0,
    PC_RA_CALL_ARG_INTEGER = 1,
    PC_RA_CALL_ARG_OTHER = 2       /* boolean, floating point, string, array, object, null */
} pc_ra_call_arg_kind;
#define PC_RA_CALL_TIMEOUT_MAX_SECONDS 7200ULL
#define PC_RA_CALL_OUTPUT_MAX_BYTES (256ULL * 1024ULL * 1024ULL)
int pc_ra_call_request_admissible(pc_ra_call_arg_kind kind, long long value, unsigned long long maximum, unsigned long long *out);

#ifdef __cplusplus
}
#endif

#endif /* PC_RESOURCE_LEDGER_CORE_H */
