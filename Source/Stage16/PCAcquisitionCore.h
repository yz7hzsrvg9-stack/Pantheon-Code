/*
 * PCAcquisitionCore.h — the current external-evidence transaction contract.
 * Owns the declared fields and fixed transaction step table, decision-context
 * identity, destination mapping and typed dependency construction. The intent
 * layer admits the model's stated need and delegates technical validation and
 * durable request/packet effects to Binary Lab. Reserved local-step slots remain
 * no-effect steps in current journals; their identifiers are not renumbered.
 * The transaction engine owns validation, journaling, amendment and replay.
 * Dependency registration does not decide whether execution should wait.
 * Portable C (GCC 4 / Mac OS X 10.5).
 */
#ifndef PC_ACQUISITION_CORE_H
#define PC_ACQUISITION_CORE_H

#include <stddef.h>
#include "PCTransactionCore.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Rev 6.5 I2A: pure conditional-acquisition decision core. The result must come
 * from a separately validated, target-bound probe record before calling this.
 * It does not read the filesystem, create evidence or admit an acquisition. */
typedef enum {
    PC_ACQ_PROBE_PRESENT_REGULAR = 1,
    PC_ACQ_PROBE_PRESENT_DIRECTORY,
    PC_ACQ_PROBE_PRESENT_OTHER,
    PC_ACQ_PROBE_ABSENT_PROVEN,
    PC_ACQ_PROBE_UNREADABLE,
    PC_ACQ_PROBE_FAILED
} pc_acq_probe_kind;
typedef enum {
    PC_ACQ_CONDITION_INVALID = 0,
    PC_ACQ_CONDITION_RUN,
    PC_ACQ_CONDITION_UNMET,
    PC_ACQ_CONDITION_UNDETERMINED
} pc_acq_condition_result;
pc_acq_condition_result pc_acq_evaluate_path_condition(const char *collect_if,
    const char *observed_subject_path, pc_acq_probe_kind observed);
/* I2B evidence boundary: parse one bounded, complete target probe record.
 * This checks its typed form and subject; the existing ACQ pipeline MUST ALSO
 * bind the record bytes to packet, operation, digest and target identity before
 * admitting it. A parsed record is not itself authenticated evidence. */
int pc_acq_probe_record_parse(const char *record, size_t length,
    const char *expected_path, pc_acq_probe_kind *out_kind);
/* Validate the condition syntax and target path before persisting a contract. */
int pc_acq_collect_if_valid(const char *collect_if);
/* Parse then evaluate a complete typed record; still requires packet and digest binding. */
pc_acq_condition_result pc_acq_probe_record_condition(const char *collect_if,
    const char *record, size_t length);
/* I2B4: the independently testable returned-outcome rule. Every probe record
 * must already be digest-checked and parsed; these facts alone do not confer
 * evidence authority or admit a returned acquisition. */
int pc_acq_condition_outcome_proven(pc_acq_condition_result claimed,
    pc_acq_condition_result parsed, int probe_present, int digest_valid,
    unsigned long long probe_bytes, unsigned int process_exit,
    int timed_out, int truncated, int descendants);
/* I2C: 1 = judge the item's COND row, 0 = the runner never completed this item (not a contradiction), -1 = rows contradict each other. */
int pc_acq_condition_reached(int cond_row_present, int op_row_present, int output_present);
int pc_acq_condition_reached_terminal(int cond_row_present, int op_row_present, int output_present, int terminal_success);

#define PC_ACQ_CAPABILITY "binary_lab_request_external_evidence"
#define PC_PHAROS_CAPABILITY "binary_lab_request_kext_decompilation"
#define PC_ACQ_TEXT 4096
#define PC_ACQ_PATH 1024

/* ---- §5.1 step table (steps 0 VALIDATE and 1 PREPARE are the engine's own; the rest are these) ---- */
enum {
    PC_ACQ_STEP_DERIVE_NEED = 0,        /* pure: resolve target, derive the requested-path set */
    PC_ACQ_STEP_NEED_IDENTITY,          /* reserved decision slot; not required by stated-need admission */
    PC_ACQ_STEP_LOCAL_DISCOVER,         /* no effect: records STATED_NEED admission */
    PC_ACQ_STEP_INSPECTION_CHOICE,      /* reserved decision slot; not required by stated-need admission */
    PC_ACQ_STEP_LOCAL_BOUNDARY,         /* no effect: records NOT_REQUIRED */
    PC_ACQ_STEP_LOCAL_ASSESS,           /* reserved decision slot; not required by stated-need admission */
    PC_ACQ_STEP_LOCAL_RECORD,           /* no effect: records PROCEED */
    PC_ACQ_STEP_ACQUISITION_DECISION,   /* reserved decision slot; not required by stated-need admission */
    PC_ACQ_STEP_PREFLIGHT,              /* pure: full derivation and every knowable refusal, together (§5.2) */
    PC_ACQ_STEP_COMMIT_SUPERSEDE,
    PC_ACQ_STEP_COMMIT_PLAN,
    PC_ACQ_STEP_COMMIT_CHANNEL_REVIEW,
    PC_ACQ_STEP_COMMIT_REQUEST,         /* commits the stated request and its K2 destination map */
    PC_ACQ_STEP_PACKET_COMPILE,
    PC_ACQ_STEP_PACKET_DECISION,        /* decision: ACCEPT or REVISE with complete review deficiencies */
    PC_ACQ_STEP_PACKET_REVIEW,          /* kernel: records the review; REVISE recompiles and asks again */
    PC_ACQ_STEP_FINALISE,               /* registers the EXTERNAL_EVIDENCE dependency */
    PC_ACQ_STEP_COUNT
};

#define PC_ACQ_FROM(s) ((0xFFFFFFFFU << (s)) & ((1U << PC_ACQ_STEP_COUNT) - 1U))
#define PC_ACQ_BETWEEN(a, b) (PC_ACQ_FROM(a) & ~PC_ACQ_FROM(b))

/* the `acquisition` object's declared children: the acquisition-decision input classes of §5.5 */
#define PC_ACQ_IN_CHANNEL_DISPOSITIONS 0x0001U   /* channel_review + discriminating_outcomes */
#define PC_ACQ_IN_COST_CLASS 0x0002U
#define PC_ACQ_IN_BATCHING_RATIONALE 0x0004U
#define PC_ACQ_IN_EXISTENCE_BASIS 0x0008U
#define PC_ACQ_IN_EVIDENCE_ORIGIN_CLASS 0x0010U
#define PC_ACQ_IN_DERIVATION_STATUS 0x0020U
#define PC_ACQ_IN_EXTERNAL_ACQUISITION_ACTION 0x0040U
#define PC_ACQ_IN_FORWARD_DEPENDENCY_ANALYSIS 0x0080U
#define PC_ACQ_IN_SOLUTION_ORACLE_RISK 0x0100U
#define PC_ACQ_IN_ITEM_JUDGEMENTS 0x0200U        /* per-item acquisition_action / why_foreseeable */
#define PC_ACQ_IN_SUPERSESSION 0x0400U           /* explicitly named outstanding predecessor and reason */
#define PC_ACQ_IN_LOCAL_METHODS 0x0800U          /* host-derived; asked only if the derivation is empty */
#define PC_ACQ_IN_WHY_LOCAL_INSUFFICIENT 0x1000U /* host-derived for LOCAL_INSUFFICIENT where possible */
#define PC_ACQ_IN_ALWAYS_MODEL (PC_ACQ_IN_CHANNEL_DISPOSITIONS | PC_ACQ_IN_COST_CLASS | PC_ACQ_IN_BATCHING_RATIONALE | \
    PC_ACQ_IN_EXISTENCE_BASIS | PC_ACQ_IN_EVIDENCE_ORIGIN_CLASS | PC_ACQ_IN_DERIVATION_STATUS | \
    PC_ACQ_IN_EXTERNAL_ACQUISITION_ACTION | PC_ACQ_IN_FORWARD_DEPENDENCY_ANALYSIS | PC_ACQ_IN_SOLUTION_ORACLE_RISK | \
    PC_ACQ_IN_ITEM_JUDGEMENTS)

/* The declarative transaction (data, not control flow). */
extern const pc_tx_field_spec pc_acq_fields[];
extern const int pc_acq_field_count;
/* G5C16 RD-4 (amend-contract §2.2(b)): the presentation column of pc_acq_fields (same paths, plus "" = the tool description),
 * read by +[PCCapabilityRegistry journaledCanonicalRecordNamed:error:] and registered as pc_tx_capability.presentation. */
#define PC_ACQ_HAS_PRESENTATION 1
extern const pc_tx_field_presentation pc_acq_presentation[];
extern const int pc_acq_presentation_count;
/* The Pharos operation shares this acquisition lifecycle but retains its
 * own journalled capability identity and literal selected-function tuple. */
extern const pc_tx_field_spec pc_pharos_fields[];
extern const int pc_pharos_field_count;
extern const pc_tx_field_presentation pc_pharos_presentation[];
extern const int pc_pharos_presentation_count;
int pc_acq_is_family_capability(const char *capability);
extern const char *const pc_acq_enum_procedure_invocation[];   /* RC580: the qualified invocation catalogue ids, in catalogue order */
extern const pc_tx_step_spec pc_acq_steps[];
extern const char *const pc_acq_lawful_transitions[];
extern const char *const pc_acq_identity_choice_values[];
extern const char *const pc_acq_packet_review_values[];

/* ---- E23c / E33: a bound answer binds from the decision context, whatever the prose ---- */
typedef struct {
    const char *transaction_id;
    const char *gap_id;
    const char *target;
    const char *missing_fact;
    unsigned outstanding_decision_fields;       /* PC_ACQ_DF_* the transaction is waiting for */
} pc_acq_open_decision;
#define PC_ACQ_DF_IDENTITY_CHOICE 0x01U
#define PC_ACQ_DF_INSPECTION_CHOICES 0x02U
#define PC_ACQ_DF_LOCAL_ASSESSMENTS 0x04U
#define PC_ACQ_DF_ACQUISITION 0x08U
#define PC_ACQ_DF_PACKET_REVIEW 0x10U
/* The one open transaction whose outstanding decision the call answers: it carries a decision field that the transaction
 * is waiting for, on the same gap and target. Exactly one => bound (returns it); none => NULL; several => *ambiguous = 1
 * (an exactly equal statement wins; otherwise Pantheon does not guess). */
const char *pc_acq_bind_decision(const pc_acq_open_decision *open, int n, const char *gap_id, const char *target,
                                 const char *missing_fact, unsigned supplied_decision_fields, int *ambiguous);

/* ---- §5.6 K2: deterministic, non-colliding acquisition destinations ---- */
typedef struct { char requested[PC_ACQ_PATH]; char landing[PC_ACQ_PATH]; } pc_acq_destination;
/* One landing path per requested path under 99-Working/AcquisitionReturns/<request_id>/, never an existing file, the same
 * inputs always giving the same map. The requested scientific target is kept separately from the landing path.
 * Returns n, or (G5C16 B-2, provenance B.1) a distinct negative value for the failing stage:
 *   PC_ACQ_MAP_INVALID_REQUEST (-1)  invalid host-minted request id / arguments (or an invalid requested leaf);
 *   PC_ACQ_MAP_REQUESTED_TOO_LONG (-2) a requested path of PC_ACQ_PATH bytes or more (host representation capacity);
 *   PC_ACQ_MAP_LANDING_TOO_LONG (-3)  the landing path would reach PC_ACQ_PATH bytes (host representation capacity);
 *   PC_ACQ_MAP_SUFFIX_EXHAUSTED (-4)  more than 1000 occupied suffixes (HOST: ACQUISITION_DESTINATION_ASSIGNMENT_FAILED).
 * `*failed_index` (may be NULL) receives the index of the failing requested path (-1 when none). */
#define PC_ACQ_MAP_INVALID_REQUEST (-1)
#define PC_ACQ_MAP_REQUESTED_TOO_LONG (-2)
#define PC_ACQ_MAP_LANDING_TOO_LONG (-3)
#define PC_ACQ_MAP_SUFFIX_EXHAUSTED (-4)
int pc_acq_map_destinations_at(const char *request_id, const char *const *requested, int n,
                               int (*exists)(void *user, const char *path), void *user, pc_acq_destination *out,
                               int *failed_index);

/* ---- dependency descriptors (IA-1, C05 §4) ---- */
/* need_id and gap_id may be NULL or "" for a request admitted on a stated need: the request id stands in (Management Charter) */
int pc_acq_external_dependency(pc_tx_dependency *out, const char *request_id, const char *need_id, const char *gap_id);

/* A3 for DYLD_DIRECT_LAUNCH_TRACE (RC585-D02 audit F-A3-01): the launched program must not be a command interpreter or shell, a
 * program that runs other programs or changes identity/privilege, or a tool that deletes, overwrites, formats, signals or powers
 * off.  Basename compared case-insensitively (HFS+ is case-insensitive).  1 = allowed, 0 = refused (NULL/empty/no basename: 0).
 * *reason (optional) receives a short static explanation of the class refused. */
int pc_acq_direct_launch_target_allowed(const char *absolute_path, const char **reason);

/* A3 for DYLD_DIRECT_LAUNCH_TRACE, three tiers (RC585-D02 re-audit; design record design/RC585-AUDIT-RESPONSE.md):
 *   PC_ACQ_LAUNCH_REFUSED       a refused program class (see pc_acq_direct_launch_target_allowed): never compiled into a packet;
 *   PC_ACQ_LAUNCH_SAFE          an exact allow-listed diagnostic program whose arguments match its read-only argument policy:
 *                               compiled and issued as usual;
 *   PC_ACQ_LAUNCH_NEEDS_CONSENT anything else: Pantheon cannot establish it is safe, so the packet runner shows the operator the exact
 *                               command and runs it only if the operator explicitly allows it (never silently).
 * argv may be NULL when argc is 0.  *reason (optional) receives a short static explanation. */
typedef enum { PC_ACQ_LAUNCH_REFUSED = 0, PC_ACQ_LAUNCH_SAFE = 1, PC_ACQ_LAUNCH_NEEDS_CONSENT = 2 } pc_acq_launch_class;
pc_acq_launch_class pc_acq_direct_launch_classify(const char *absolute_path, const char *const *argv, int argc, const char **reason);
/* rev 3 (David 28 Oct): reading is broad and automatic; there is no credential deny-list or copy prompt for read-only collection. */

/* ---- Rev6.5 I1 (David 31 Oct): host-owned bookkeeping for acquisition items ----
 * the model owns the scientific target (target_path), the evidence_type and the intended observation (fact).  The workspace path the
 * return lands at and, for read-only evidence types, the narrative acquisition_action are bookkeeping: when the model sends the ""
 * sentinel, Pantheon derives them deterministically from what she did state.  Pure; no I/O.
 *
 * pc_acq_derive_item_workspace_path: the derived workspace-relative path, written into out (cap bytes).
 *   EXACT_FILE_SET with a target_path    -> 99-Working/TargetNative<target_path>            (the natural mirror, so material
 *                                            already present at that path is found by the existing local-material search)
 *   any other type with a target_path    -> 99-Working/TargetObservations/<TYPE><target_path>
 *   a type without one                   -> 99-Working/TargetObservations/<TYPE>/<type-lowercase>.txt
 *   collection_phase POST                -> "/POST" is inserted after the root folder (PRE and "" are unchanged)
 *   ordinal >= 2                         -> "-<ordinal>" is appended to the leaf (the caller's deterministic de-duplication)
 * Returns 1 on success; 0 when evidence_type is not a closed type name, target_path is given but is not a safe absolute path
 * (relative, "..", "." or empty components, "//", control characters, backslash), or the result does not fit. */
int pc_acq_derive_item_workspace_path(const char *evidence_type, const char *target_path, const char *collection_phase,
                                      unsigned ordinal, char *out, size_t cap);
/* The host's narrative acquisition_action for a read-only type (static text), or NULL for any other type: an operation that
 * launches, traces or captures is described by the model. */
const char *pc_acq_default_acquisition_action(const char *evidence_type);

/* ---- Rev6.5 I3B: bounded single-directory manifest (read-only; lstat/listdir/readlink; each listed entry is lstat-ed and never opened or traversed; ancestor links are resolved by the target OS; never recurses) ----
 * One exact directory, immediate entries only: names, types, sizes, modes, link targets.  At most PC_ACQ_MANIFEST_MAX_ENTRIES
 * entries (sorted by name bytes; a larger directory is reported as TRUNCATED with its true total), names/targets hex-encoded.
 * The parser states what the record says.  Only ABSENT_PROVEN proves absence; UNREADABLE, FAILED, NOT_DIRECTORY and a capped listing never do. */
#define PC_ACQ_MANIFEST_MAX_ENTRIES 256U
#define PC_ACQ_MANIFEST_MAX_BYTES (1024U*1024U)
#define PC_ACQ_MANIFEST_NAME_MAX 255U
#define PC_ACQ_MANIFEST_LINK_MAX 256U
#define PC_ACQ_MANIFEST_PATH_MAX 1024U
typedef enum {
    PC_ACQ_MANIFEST_LISTED = 1,
    PC_ACQ_MANIFEST_ABSENT_PROVEN,
    PC_ACQ_MANIFEST_NOT_DIRECTORY,
    PC_ACQ_MANIFEST_UNREADABLE,
    PC_ACQ_MANIFEST_FAILED
} pc_acq_manifest_state;
typedef struct {
    pc_acq_manifest_state state;
    long errno_value;          /* -1 when the record states none */
    long total;                /* names in the directory when LISTED, else -1 */
    unsigned long listed, files, directories, links, others, unstatable;
    int truncated;
} pc_acq_manifest_summary;
/* 1 only for a complete, well-formed, sorted, bounded record bound to expected_dir; 0 otherwise (also on any NUL / control byte). */
int pc_acq_manifest_parse(const char *record, size_t length, const char *expected_dir, pc_acq_manifest_summary *out);
int pc_acq_manifest_listing_complete(const pc_acq_manifest_summary *m);
int pc_acq_manifest_absence_proven(const pc_acq_manifest_summary *m);

#ifdef __cplusplus
}
#endif
#endif /* PC_ACQUISITION_CORE_H */
