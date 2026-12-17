#ifndef PC_CAPABILITY_AUTHORITY_H
#define PC_CAPABILITY_AUTHORITY_H

/*
 * canonical capability/guard authority.
 *
 * Runtime pattern matching is intentionally absent: every checked-in guard
 * code is materialised as an explicit row. The Objective-C generator uses
 * the same capability rows for schemas and the model map; liveness receives
 * its immutable view from this table.
 */

#include <stddef.h>
/* J1 effect class. */
enum {
    PCLC_EFFECT_UNKNOWN = 0,
    PCLC_EFFECT_READ,
    PCLC_EFFECT_OBSERVATION,
    PCLC_EFFECT_SCIENTIFIC_MUTATION,
    PCLC_EFFECT_CONTROL_MUTATION,
    PCLC_EFFECT_ENGINEERING,
    /* G5C16 R2 (amend-contract 1.2): the adapter's row-less gateway refusal of a name with no authority row
     * ($UNKNOWN_CAPABILITY): a disposition-6 denial, never replayed, never ok.  Appended (value 6). */
    PCLC_EFFECT_GATEWAY_REFUSED
};
#define PCLC_HAS_EFFECT_GATEWAY_REFUSED 1

/* J2 refusal disposition. */
enum {
    PCLC_REFUSAL_NONE = 0,
    PCLC_REFUSAL_MODEL_OBLIGATION,
    PCLC_REFUSAL_HOST_INTERNAL,
    PCLC_REFUSAL_SCIENTIFIC_ADMISSIBILITY_DENIAL,
    PCLC_REFUSAL_TASK_REQUIREMENT_UNMET,
    PCLC_REFUSAL_UNREGISTERED,
    /* the invocation is not admissible under current task authority, policy, environment or user control; no obligation.
     * Numbered after UNREGISTERED so every previously persisted disposition value keeps its meaning. */
    PCLC_REFUSAL_CAPABILITY_ADMISSIBILITY_DENIAL
};

/* J10 obligation owner. */
enum {
    PCLC_OBLIGATION_OWNER_MODEL = 1,
    PCLC_OBLIGATION_OWNER_HOST_INTERNAL = 2
};

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const char *capability;
    int effect_class;
    const char *normalizer_id;
    const char *implementation_route;
    int inspector;
    int host_invocable;
    const char *canonical_target_argument; /* exact argument key whose resolved value identifies the target */
    const char *semantic_exclusions_csv;   /* lower-case result keys excluded by this capability semantic normaliser */
    /* C14 R-02: every per-capability classification is a column of this row; no consumer derives it from the name. */
    const char *intent_capabilities_csv;   /* task-contract capabilities that must ALL be authorised; "" = always available */
    int requires_investigation;            /* 1 = executes only under an exact task-bound Binary Lab investigation */
    int produces_evidence;                 /* 1 = a successful result is recorded as Binary Lab TOOL_RESULT evidence */
    int mechanistic_eligible;              /* 1 = a TOOL_RESULT may support a mechanistic disposition (Binary Lab owner) */
    int exposure_gate;                     /* PCCAP_EXPOSURE_*: owner predicate enforced at advertisement AND dispatch */
    /* Conductor (3 Nov): two further columns of the same row.  There is no second list of tools anywhere.  Both default to 0
     * (unclassified) for a row that omits them, and the conductor refuses to load a catalogue containing such a row.
     * progress_class: this tool's relationship to scientific progress (liveness input; never decided from model prose).
     * journal_effect: how a call interrupted by a crash is reconciled.  This is NOT effect_class: a tool that is READ or
     * OBSERVATION in effect_class (binary_lab_record_conclusion, binary_lab_qualify_*) can still write durable scientific
     * state, and must never be replayed. */
    int progress_class;
    int journal_effect;
} PCCanonicalCapabilityAuthorityRow;
enum { PCCAP_PROGRESS_UNCLASSIFIED = 0, PCCAP_PROGRESS_OBSERVATION = 1, PCCAP_PROGRESS_OUTCOME = 2, PCCAP_PROGRESS_TACTICAL = 3, PCCAP_PROGRESS_INFORMATIONAL = 4 };
enum { PCCAP_JOURNAL_UNCLASSIFIED = 0, PCCAP_JOURNAL_READ_ONLY = 1, PCCAP_JOURNAL_WORKSPACE = 2, PCCAP_JOURNAL_EVIDENCE = 3, PCCAP_JOURNAL_EXTERNAL = 4 };

/* implementation_route values: the one route the Session gateway takes for the capability. */
#define PCCAP_ROUTE_EXECUTOR_READ "PCToolExecutor.executeReadOnlyToolNamed"
#define PCCAP_ROUTE_EXECUTOR_AGENT "PCToolExecutor.executeAgentToolNamed"
/* A notebook planning operation owned by the conductor, never by the scientific evidence ledger. */
#define PCCAP_ROUTE_CONDUCTOR_NOTEBOOK "PCConductor.executeNotebookToolNamed"
/* The conductor's pager over retained TR-* results (cursor/bytes paging, PCConductorPaging.h). */
#define PCCAP_ROUTE_CONDUCTOR_RETAINED_RESULT "PCConductor.executeRetainedResultRead"
/* Reference-page retrieval over the disposable PCConductorRefs projection (cursor/continuation). */
#define PCCAP_ROUTE_CONDUCTOR_REFERENCE_PAGE "PCConductor.executeReferencePageRead"
enum { PCCAP_EXPOSURE_NONE = 0, PCCAP_EXPOSURE_ACQ_REPAIR = 2,
       PCCAP_EXPOSURE_WORKSPACE_CONNECTION = 3, PCCAP_EXPOSURE_EXTERNAL_CONNECTION = 4 };
/* G5C16 R2 (amend-contract §1.4-§1.6): the reserved identity under which a gateway-refused name that has no authority row
 * crosses C02 (disposition 6, MODEL_CHOICE).  Reserved: no capability row, prohibited-tools canonical name or guard
 * refusing/satisfier entry may begin with '$' (G-CONTRACT C0); every lookup below answers "no authority" for it. */
#define PCCAP_UNKNOWN_CAPABILITY "$UNKNOWN_CAPABILITY"

/* Row-attribute accessors (0 / "" for an unknown capability: unknown names carry no authority). */
int PCCanonicalCapabilityRouteIs(const char *capability, const char *route);
int PCCanonicalCapabilityRequiresIntent(const char *capability, const char *intentCapability);
int PCCanonicalCapabilityRequiresInvestigation(const char *capability);
int PCCanonicalCapabilityProducesEvidence(const char *capability);
/* Rev6 V2 (provenance): 1 = a successful result of this capability is an observation of a process or of state ON THE PANTHEON HOST
 * (the managed runtime, the debugger, the test runner, the host environment report), so its evidence is host-observed and carries the
 * host provenance stamp the verification-basis A2 rule reads.  Binary Lab observation tools stamp their own payloads; capabilities
 * whose output is a fact about a named file (read_file, static analysers, run_command's model-chosen argv, build_project) are not
 * classified host observations here. */
int PCCanonicalCapabilityObservesPantheonHost(const char *capability);
int PCCanonicalCapabilityExposureGate(const char *capability);

/*
 * Contract 03 §4.2 / ACQ-15 (F-09): local-material inspector eligibility is a capability-record attribute, never a
 * tool-name prefix.  The `inspector` column of the capability row above and this table have EXACTLY the same
 * membership: one row per inspector capability.  A capability may run automatically at the inspection step only when
 * `host_invocable` is set, which requires a fixed canonical argument mapping with no scientific choice in it; every
 * other inspector is chosen (with its own arguments) by the model.
 *
 *   material_kinds       csv of the kinds of material the capability inspects.  "TEXT" is a text file read whole;
 *                        "TEXT_BOUNDED" is the same material read through a bounded line range (the bounded rung of
 *                        the host remediation ladder, C03 §4.3).  Other kinds are descriptive (MACHO, KEXT, ...).
 *   argument_keys        csv of the argument keys that can carry the candidate path (a value equal to the candidate's
 *                        workspace-relative or absolute path, or an array containing it, targets the candidate).
 *   canonical_arguments  JSON object template with %PATH% standing for the candidate's workspace-relative path; ""
 *                        unless host_invocable.
 */
typedef struct {
    const char *capability;
    int host_invocable;
    const char *material_kinds;
    const char *argument_keys;
    const char *canonical_arguments;
} PCCanonicalLocalInspectorRow;

/*
 * Contract 03 §5 (E18/E26): the capability-map entry of a capability whose model-facing description is generated
 * from its record rather than from prose written at a call site.  `provide_in_call`, `asks_when_real` are '|'
 * separated item lists.  Nothing here names a step of the transaction.
 */
typedef struct {
    const char *capability;
    const char *purpose;
    const char *use_when;
    const char *provide_in_call;
    const char *pantheon_handles;
    const char *asks_when_real;
    const char *optional_early_supply;
    const char *outcome;
    const char *not_needed_before;      /* "" or the capability this one is not a prerequisite of */
    const char *not_needed_reason;      /* why, when not_needed_before is set */
} PCCanonicalCapabilityMapEntryRow;

typedef struct {
    const char *code;
    int disposition;
    int owner;
    int precondition_advertised;      /* J9: the precondition is shown on every refusing capability */
    const char *satisfier_csv;        /* "$SELF" = the refusing capability itself */
    const char *precondition_text;    /* the enforcing site's own rule statement; "" when not advertised */
    const char *refusing_csv;         /* model-facing capabilities whose result can carry this refusal; "*" = every one */
    const char *authority;            /* owner of the refusal (scientific_reason.authority) */
    /* Rev5 closure (Charter governance: the authority register).  Every refusal is declared with the Charter authority it
     * exercises and the condition under which that authority approves it.  charter_authority is one of A1 (input), A2 (evidence
     * integrity), A3 (execution safety), A4 (durability), A5 (user), A6 (conclusion integrity), HOST (a host invariant/fault, never
     * the model's obligation) or ENVIRONMENT (a fact about the machine, network or returned material), or a "/"-joined set of them
     * for a code emitted from sites of different classes.  approved_condition states the refusing condition in plain words.
     * Enforced by QUALIFICATION/c/test_rev5c_authority_register.c and QUALIFICATION/static/rev5_authority_register_guard.sh. */
    const char *charter_authority;
    const char *approved_condition;
} PCCanonicalGuardAuthorityRow;

unsigned PCCanonicalCapabilityAuthorityCount(void);
const PCCanonicalCapabilityAuthorityRow *PCCanonicalCapabilityAuthorityAt(unsigned index);
const PCCanonicalCapabilityAuthorityRow *PCCanonicalCapabilityAuthorityLookup(const char *capability);
/* Stable table index used by Contract-02 obligation satisfier sets. */
int PCCanonicalCapabilityAuthorityIndex(const char *capability);
const char *PCCanonicalCapabilityAuthorityNameAt(unsigned index);

/* The first host-invocable inspector whose material_kinds contains `kind` exactly (table order), or NULL. */
/* 1 when `item` is one of the comma-separated tokens of `csv` (exact match). */
int PCCanonicalCsvContains(const char *csv, const char *item);
/* Expands the row's canonical_arguments template for `path` (every %PATH% replaced by the JSON-escaped path). Returns
 * the length needed excluding the NUL, or 0 when the row has no canonical mapping; writes only when `cap` suffices. */

unsigned PCCanonicalCapabilityMapEntryCount(void);
const PCCanonicalCapabilityMapEntryRow *PCCanonicalCapabilityMapEntryLookup(const char *capability);

unsigned PCCanonicalGuardAuthorityCount(void);
const PCCanonicalGuardAuthorityRow *PCCanonicalGuardAuthorityAt(unsigned index);
const PCCanonicalGuardAuthorityRow *PCCanonicalGuardAuthorityLookup(const char *code);

/* 1 when `capability` can return `guard` (refusing_csv). */
int PCCanonicalGuardRefusedBy(const PCCanonicalGuardAuthorityRow *guard, const char *capability);
/* J9 for the (guard, capability) pair, read from the same record that renders the map:
 * 1 iff the guard is advertised and this capability is one of its refusing capabilities. */
int PCCanonicalGuardAdvertisedFor(const PCCanonicalGuardAuthorityRow *guard, const char *capability);


#ifdef __cplusplus
}
#endif

#endif /* PC_CAPABILITY_AUTHORITY_H */
