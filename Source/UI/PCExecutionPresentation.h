/*
 * PCExecutionPresentation.h — pure presentation formatting of CANONICAL execution values.
 *
 * Every function takes plain values that the owners already decided (execution state, pause causes, dependency kind and
 * owner state, resource-ledger vector, ENDLATE record) and returns display text. Nothing here reads or writes state,
 * calls an owner, or parses text: it is a one-way projection (UI-01, UI-02, UI-04). The enum values are the ones of
 * PCExecutionVocabulary.h (re-homed from the retired PCExecutionCore.h); the window controller maps the single conductor's record
 * (state, pause reason) onto them.
 *
 * All functions NUL-terminate `out` (cap > 0) and return the length written, truncating rather than overflowing.
 * Portable C (C89 + snprintf-free). Objective-C 1.0 / GCC 4.0 callable.
 */
#ifndef PC_EXECUTION_PRESENTATION_H
#define PC_EXECUTION_PRESENTATION_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* RUNNING / WAITING / PAUSED / INTERRUPTED / ENDED for a canonical state; "PREFLIGHT" for state 0 (no lineage: a
 * presentation condition, never an execution state); "UNKNOWN" for anything else. */
const char *pc_xp_state_name(int state);
const char *pc_xp_dependency_kind_name(int kind);        /* 1 EXTERNAL_EVIDENCE, 2 USER_TEST, 3 LOCAL_ACCESS */
const char *pc_xp_owner_state_name(int owner_state);     /* 0 OUTSTANDING, 1 RETURNED, 2 RETIRED, 3 HOST_WORK_REQUIRED, else UNKNOWN */
/* Rev5 closure S5 (F8-001/W1-07-011): the same outcome in the user vocabulary (Charter amendment Q3): 1 RESTORED, 2 CANNOT BE DONE,
 * 3 NOT AT THIS TIME, 0 NONE, else UNKNOWN - the labels the chat already shows, so one record never reads two ways. */
const char *pc_xp_scientific_outcome_user_name(int outcome);

/* "USER_REQUESTED, MODEL_STAGNATION(REPETITION|CYCLE)": every pending cause, stable order. */
size_t pc_xp_pending_causes(unsigned surviving, unsigned stagnation, char *out, size_t cap);

/* PAUSED(primary) — pending: <all causes>; INTERRUPTED(kind); RUNNING; WAITING; ENDED; PREFLIGHT.
 * G5C16 (amend-final M1.2): `unverified_build_basis` is the VERIFIED_BUILD UNSATISFIABLE basis of an ENDED task (NULL or ""
 * when none).  Its prefix selects the one string per basis kind:
 *   "BUILD_CAPABILITY_UNAVAILABLE:..."        -> "ENDED -- build verification not performed: <basis>"
 *   "BUILD_FAILED_WRITES_NOT_AUTHORISED:..."  -> "ENDED -- build verification failed and source changes are not authorised: <basis>"
 * A task that ENDED with VERIFIED_BUILD UNSATISFIABLE is never presented as verified. */
size_t pc_xp_headline(int state, int primary, int interruption, unsigned surviving, unsigned stagnation,
                      const char *unverified_build_basis, char *out, size_t cap);

/* G5C16 R7 (mechanisms §3.7): the RESOURCE_BOUND capacity named by the pending fact or event (capacity_id). */
enum {
    PC_XP_CAP_NONE = 0,
    PC_XP_CAP_C02_OBLIGATION_LEDGER = 2,
    PC_XP_CAP_C02_TRANSACTION_JOURNAL = 3
};
/* Known C02 capacity names -> PC_XP_CAP_*; PC_XP_CAP_NONE for anything else. */
int pc_xp_capacity_from_name(const char *capacity_id);

/* What one Resume does with the pending causes (C05 §3.5): which clear, which are re-checked, which need a grant.
 * Empty unless the state is PAUSED or INTERRUPTED. Describes the owner's behaviour; clears nothing itself.
 * G5C16 R7: `capacity_id` (PC_XP_CAP_*) names the pending RESOURCE_BOUND capacity; its sentence (mechanisms §3.7, S11 per
 * amend-contract §7.4) is appended when the RESOURCE_BOUND cause is pending.  Never "budget grant" for RESOURCE_BOUND. */
size_t pc_xp_resume_note(int state, unsigned surviving, unsigned stagnation, int capacity_id, char *out, size_t cap);

/* "EXTERNAL_EVIDENCE REQ-7 [OUTSTANDING] — blocks: GAP-3" */
size_t pc_xp_dependency_line(int kind, int owner_state, const char *identifier, const char *scope,
                             char *out, size_t cap);

/* UI-05: a dependency blocks only its dependent work. The text depends on the canonical state ONLY:
 * WAITING says the lineage is waiting; RUNNING with outstanding dependencies says the lineage still has runnable
 * work; the other states say the dependencies remain registered. Empty when there are none. */
size_t pc_xp_blocking_note(int state, unsigned outstanding, char *out, size_t cap);

/* Provider token totals retain lower-bound and unmeasured-attempt disclosures.
 * Provider-reported cost is identified as currency unknown; the caller separately
 * displays calculated expenditure from supplied prices. */
size_t pc_xp_resource_line(unsigned long long committed_turns, unsigned long long tokens,
                           unsigned long long cost_micros, unsigned long long active_ms,
                           unsigned long long attempts_unreported, unsigned long long intervals_lower_bound,
                           unsigned long long tokens_unmeasured, unsigned long long cost_unmeasured,
                           char *out, size_t cap);

/* "Late return #2 applied after ENDED: DEP-9. Execution remains ENDED." */
size_t pc_xp_late_return_line(unsigned long ordinal, const char *dependency_id, char *out, size_t cap);

#ifdef __cplusplus
}
#endif
#endif /* PC_EXECUTION_PRESENTATION_H */
