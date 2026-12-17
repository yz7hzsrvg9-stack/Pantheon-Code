/*
 * PCTransactionCore.h — the one Contract 02 host-transaction
 * engine (C02 §3–§9; RC1 IN-01, IN-03–IN-10, IN-13, IN-14).
 *
 * Owns: the canonical result envelope, the transaction journal (journal-
 * first, PENDING→ARMED→APPLIED|REFUSED|PARTIAL_COMMIT), field classes and
 * amendment, identity binding, idempotent replay, correction contexts, the
 * orchestration obligation ledger, the single obligation-reconciliation choke
 * point, explicit blocked_by_dependency_ids, and the sequential-execution
 * assertion.
 *
 * Does not own: scientific meaning (kernel callbacks), liveness, execution
 * state, or task completion. Values arrive from the adapter as a type tag and
 * a canonical string per declared (dotted) path; the core never parses JSON
 * and never parses `message`.
 *
 * Persistence: Stage16/Lineages/<lineage_id>/C02/{txn,ledger}/ through the
 * lineage owner's fenced primitive, so every write carries the lineage epoch.
 * Portable C (GCC 4 / Mac OS X 10.5).
 */
#ifndef PC_TRANSACTION_CORE_H
#define PC_TRANSACTION_CORE_H

#include <stddef.h>
#include <stdint.h>
#include "PCLineageCore.h"
#include "PCIdentity.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Holds every registered refusal code (longest 78) unchanged across the
 * envelope; qualification asserts the bound against the guard table. */
#define PC_TX_NAME 96
#define PC_TX_DEP_SCOPE PC_DEPENDENCY_SCOPE_CAP
#define PC_TX_TEXT 256
#define PC_TX_MAX_FIELDS 112        /* fits the canonical 102-field Contract 03 acquisition schema (RC580: + QUALIFIED_PROCEDURE steps); registration remains bounded */
#define PC_TX_MAX_INPUT 64          /* Management Charter: the 50 non-element acquisition fields (+rationale, +expected_learning); registration refuses a capability whose non-element fields exceed it */
#define PC_TX_MAX_STEPS 20          /* the Contract 03 external-evidence program has 17 steps */
#define PC_TX_MAX_DEF 40
#define PC_TX_MAX_ALLOWED 12
#define PC_TX_MAX_DECISIONS 8
#define PC_TX_MAX_EVENTS 24
#define PC_TX_MAX_DEPS 8
#define PC_TX_MAX_BLOCKERS 4
#define PC_TX_MAX_RECORDS 4         /* inline owner storage; additional record identities grow dynamically */
#define PC_TX_MAX_ADDRESSED 24   /* = PC_TX_MAX_EVENTS: every obligation a call binds is reported (OF-C12-N6) */
#define PC_TX_MAX_DEFECTS 4
#define PC_TX_MAX_TXNS 512         /* Q12-02: bounded active/history window exceeds 300 owner-superseded decisions */
#define PC_TX_MAX_OBLIGATIONS 1024   /* OF-C12-N1: no decision expiry for direct obligations (AM-8); >= every live MODEL_OBLIGATION guard.
                                        * G5C14a R-D6: at this bound the oldest DEFERRED direct obligation is retired (DEFERRED_CAPACITY_RECLAIMED) */
#define PC_TX_MAX_CAPS 256         /* C14-02: 2 programmes + 27 owner-journaled single mutations; G5C16 R6 (mechanisms §2.2.2):
                                     * raised to hold every canonical capability (direct ones are registered for typed admission) */
#define PC_TX_MAX_CLASSES 24
#define PC_TX_MAX_SCOPES 16
#define PC_TX_SCOPE_TRANSACTION_STATE (1U << 0)
#define PC_TX_SCOPE_SPECIALIST_OWNER_RESULT (1U << 1)
#define PC_TX_MAX_SATISFIERS 128
#define PC_TX_MAX_NESTED 96        /* distinct nested key paths ("a.b", "a[].b") per call */
/* G5C16 PD-11 (integration decision; mechanisms §2.4, §3.2 row "overflow -> MALFORMED"): array element VALUES have their own
 * capacity, sized so that no call within the canonical schemas overflows.  It was computed from the canonical schemas (journaled owner
 * tables + direct canonical records): per capability, the element entries of its largest call = sum over scalar-items arrays of maxItems
 * + sum over closed object arrays of maxItems x declared children.  Only the 8-path arrays declare maxItems (8); an array that declares
 * none is counted at PC_TX_UNDECLARED_MAX_ITEMS items.  That computation gave 1568 (binary_lab_reconcile_investigation_breadth; G5C16
 * PD-13), and 1568 stays.
 * RC584 WO-15 adds one element row "a[]" per object array (its own type, with the element index): +PC_TX_UNDECLARED_MAX_ITEMS per object
 * array.  What the REAL adapter collects from the largest call (QUALIFICATION/objc_gnustep/rc584_element_capacity, which feeds
 * PCTXBuildInput a model-shaped dictionary) is at most 1376 element values (binary_lab_review_engineering_exhaustion, with the new rows),
 * because the adapter collects one level, a[] and a[].b: a child whose path continues past a dot (a[].b.c) is not collected, and the
 * PD-13 figure counted those.  So the WO-15 rows fit with 192 to spare and the capacity is not raised.
 * Both tests fail if a table change needs more: QUALIFICATION/c/test_g5c16_element_capacity.c (the engine side, whose formula now counts
 * what the adapter collects) and the adapter-built one above.  Overflow is still the typed MALFORMED deficiency, never a silent pass. */
#define PC_TX_UNDECLARED_MAX_ITEMS 32
#define PC_TX_MAX_ELEMENTS 1568
#define PC_TX_MAX_ELEMENTS_TEXT "1568"
#define PC_TX_ABANDONMENT_E 5   /* provisional constant E (C02 §5.1) */
/* G5C14a R-D6 (D-06): a direct-origin obligation left unaddressed for E decisions is DEFERRED, never abandoned.  No owner exposes
 * a currency answer for a direct refusal (no transaction; AM-8b put the per-guard owner-predicate programme out of scope), so
 * E decisions are not evidence that the owner condition ceased.  DEFERRED keeps the obligation's identity, refusing capability,
 * satisfiers, canonical target and age; it is not frontier work (never blocks WAITING) and emits no J10 event.  Addressing it
 * (a listed satisfier, the refusing capability, or the same refusal reasserted) reactivates the SAME obligation; the refusing
 * owner's success for the same canonical target then closes it exactly once.  INPUT_CORRECTION keeps bounded abandonment. */
#define PC_TX_G5C14A_DIRECT_DEFERRED 1

#define PC_TX_SCHEMA_TXN "pantheon.stage16.c02.transaction.v1"
#define PC_TX_SCHEMA_OBL "pantheon.stage16.c02.obligation.v1"
#define PC_TX_SCHEMA_META "pantheon.stage16.c02.meta.v1"
#define PC_TX_SCHEMA_META_BODY_V1 "pantheon.stage16.c02.meta.v2"
#define PC_TX_CROSSING_TOKEN 0xC020001UL

typedef enum { PC_TX_T_ABSENT = 0, PC_TX_T_STRING, PC_TX_T_NUMBER, PC_TX_T_BOOL,
               PC_TX_T_ARRAY, PC_TX_T_OBJECT, PC_TX_T_NULL } pc_tx_type;
/* Exact JSON decimal classification; never converts through binary floating point. */
typedef enum { PC_TX_NUM_WHOLE = 0, PC_TX_NUM_FRACTION, PC_TX_NUM_OVERFLOW, PC_TX_NUM_INVALID } pc_tx_numeric_status;
pc_tx_numeric_status pc_tx_exact_integer(const char *token, long long *value, int *floating_spelling);
typedef enum { PC_TX_FIELD_IDENTITY = 0, PC_TX_FIELD_AMENDABLE, PC_TX_FIELD_DECISION } pc_tx_field_class;
typedef enum { PC_TX_OWNER_HOST = 0, PC_TX_OWNER_KERNEL, PC_TX_OWNER_MODEL_DECISION } pc_tx_step_owner;
typedef enum { PC_TX_EFFECT_NONE = 0, PC_TX_EFFECT_CONTROL, PC_TX_EFFECT_SCIENTIFIC } pc_tx_effect;
typedef enum { PC_TX_STEP_PENDING = 0, PC_TX_STEP_ARMED, PC_TX_STEP_APPLIED,
               PC_TX_STEP_REFUSED, PC_TX_STEP_PARTIAL_COMMIT, PC_TX_STEP_UNKNOWN } pc_tx_step_state;
typedef enum { PC_TX_OUT_APPLIED = 0, PC_TX_OUT_NEEDS_MODEL_DECISION, PC_TX_OUT_MALFORMED,
               PC_TX_OUT_SCIENTIFIC_ADMISSIBILITY_DENIAL, PC_TX_OUT_HOST_INCONSISTENCY,
               PC_TX_OUT_CAPABILITY_ADMISSIBILITY_DENIAL, PC_TX_OUT_TASK_REQUIREMENT_UNMET,
               /* G5C16 R7 (mechanisms §3.3): appended, value 7.  A classified capacity (the obligation ledger, the transaction
                * journal) is exhausted: the code names it (OBLIGATION_LEDGER_CAPACITY / TRANSACTION_JOURNAL_CAPACITY) and
                * defect_facts carries the RESOURCE_BOUND record.  Nothing was opened or executed.  Never HOST_INCONSISTENCY. */
               PC_TX_OUT_RESOURCE_BOUND } pc_tx_outcome;
typedef enum { PC_TX_DEF_MISSING = 0, PC_TX_DEF_TYPE, PC_TX_DEF_ENUM, PC_TX_DEF_CONFLICT,
               PC_TX_DEF_RANGE, PC_TX_DEF_UNKNOWN_FIELD, PC_TX_DEF_AMBIGUOUS_IDENTITY } pc_tx_def_kind;
typedef enum { PC_TX_ORIGIN_NONE = 0, PC_TX_ORIGIN_MODEL, PC_TX_ORIGIN_HOST_DIRECTED,
               PC_TX_ORIGIN_INTERNAL } pc_tx_origin;
/* G5C16 RD-1 (amend-engine §1.2): the engine's own call context at the moment an obligation is opened.  Set by the engine entry
 * point, never inferred, persisted with the obligation (key "origin"), carried into the J10 fact.  0 is never persisted: an
 * obligation opened with no context is refused (OBLIGATION_ORIGIN_UNSET) and a record without a valid value is SCHEMA_REJECTED.
 * pc_tx_origin above is the REPLAY origin of an envelope, a different fact. */
#define PC_TX_HAS_OBL_ORIGIN 1
typedef enum { PC_TX_OBL_ORIGIN_NONE = 0, PC_TX_OBL_ORIGIN_MODEL_CALL = 1, PC_TX_OBL_ORIGIN_HOST_JUNCTION = 2,
               PC_TX_OBL_ORIGIN_HOST_RECONCILE = 3 } pc_tx_obl_origin;
/* G5C16 R5 (mechanisms §1.4): why a capability is absent from the turn offer.  0 = offered and admissible this turn. */
#define PC_TX_HAS_OFFER 1
typedef enum { PC_TX_ABSENT_NONE = 0, PC_TX_ABSENT_TASK_SCOPE = 1, PC_TX_ABSENT_USER_PROHIBITED_CLASS,
               PC_TX_ABSENT_USER_PROHIBITED_TOOL, PC_TX_ABSENT_AUTHORITY_NOT_GRANTED, PC_TX_ABSENT_ENVIRONMENT,
               PC_TX_ABSENT_OWNER_GATE, PC_TX_ABSENT_COMPLETION_MODE } pc_tx_absence;
typedef enum { PC_TX_PROV_TRANSACTION_VALIDATOR = 0, PC_TX_PROV_SESSION_HOST_STATE,
               PC_TX_PROV_BINARY_LAB, PC_TX_PROV_EPISTEMIC_LEDGER, PC_TX_PROV_ORCHESTRATOR,
               PC_TX_PROV_SPECIALIST_OWNER_RESULT, PC_TX_PROV_COUNT } pc_tx_provider;
typedef enum { PC_TX_OBL_OPEN = 0, PC_TX_OBL_SATISFIED, PC_TX_OBL_INVALIDATED,
               PC_TX_OBL_DEFERRED /* G5C14a R-D6: direct origin only; not closed, not frontier work */ } pc_tx_obl_state;
typedef enum { PC_TX_EVT_OPENED = 0, PC_TX_EVT_SATISFIED, PC_TX_EVT_INVALIDATED } pc_tx_event_kind;
typedef enum { PC_TX_DEP_EXTERNAL_EVIDENCE = 0, PC_TX_DEP_USER_TEST, PC_TX_DEP_LOCAL_ACCESS } pc_tx_dep_kind;
typedef enum { PC_TX_TXN_OPEN = 0, PC_TX_TXN_APPLIED, PC_TX_TXN_SUPERSEDED } pc_tx_txn_state;

/* ---- declarative capability specification (data, not control flow) ---- */
typedef struct {
    const char *path;                 /* dotted, e.g. "reconciliation.impact" */
    pc_tx_type type;
    int required;
    pc_tx_field_class cls;
    const char *const *enum_values;   /* NULL-terminated, or NULL */
    unsigned invalidates_steps;       /* bitmask of step indices */
} pc_tx_field_spec;

typedef struct {
    const char *name;
    pc_tx_step_owner owner;
    pc_tx_effect effect;
    unsigned depends_on_scopes;       /* bitmask of scope indices */
    const char *decision_field;       /* MODEL_DECISION steps */
    const char *const *decision_values;
    int decision_depends_on_step;     /* -1: independent */
} pc_tx_step_spec;

/* G5C16 RD-4 (amend-contract §2.2(b)): the presentation column of a field table, in the same owner file as the field table.
 * The engine reads two columns: `sentinel` (an empty required value is the declared "none") and `items` (scalar array
 * element type).  Direct capabilities get a presentation array derived from their canonical record (R6). */
typedef enum { PC_TX_SENTINEL_NONE = 0, PC_TX_SENTINEL_EMPTY_STRING, PC_TX_SENTINEL_EMPTY_ARRAY,
               PC_TX_SENTINEL_FALSE, PC_TX_SENTINEL_INTEGER } pc_tx_sentinel_kind;
typedef struct {
    const char *path;            /* same grammar as pc_tx_field_spec.path; "" = the capability itself */
    const char *description;     /* ASCII only; model-facing prose (for "" the tool description) */
    int has_range;               /* NUMBER only */
    long long minimum, maximum;
    pc_tx_type items;            /* ARRAY whose elements are scalars (no "<path>[]." rows): element type; else PC_TX_T_ABSENT */
    int open_object;             /* OBJECT with no child rows: 1 = intentionally open (capability becomes strict:false).
                                  * G5C16 PD-13 (owner-approved Option A; amend-contract §2.3 rules 4/9 amendment): 1 on an OBJECT row WITH
                                  * child rows ("a.b"), or on an ARRAY row WITH "a[].b" child rows, = typed children AND
                                  * additionalProperties:true (the G5C15 hand-written open-object semantics); capability strict:false.
                                  * Legal only on the closed list of documented shapes in g5c16_schema_owner_gate.py (S5). */
    pc_tx_sentinel_kind sentinel;
    long sentinel_integer;       /* PC_TX_SENTINEL_INTEGER only */
} pc_tx_field_presentation;

/* ---- values supplied by the adapter ---- */
typedef struct {
    char path[PC_TX_NAME];
    pc_tx_type type;
    char *value;                      /* canonical string; owned by caller */
    int index_plus1;                  /* RC584 WO-15: object-array element rows only: zero-based index + 1 (0 = not an indexed element) */
    int numeric_issue;                /* transient exact integer fact: 0 none, 1 non-integral/encoding, 2 overflow */
} pc_tx_value;

typedef struct {
    int count;
    pc_tx_value items[PC_TX_MAX_INPUT];
    int top_level_count;              /* every supplied top-level key */
    char top_level[PC_TX_MAX_INPUT][PC_TX_NAME];
    /* every supplied nested key path under an object that has declared
     * children ("a.b", array items "a[].b"): unknown ones are MALFORMED */
    int nested_count;
    char nested[PC_TX_MAX_NESTED][PC_TX_NAME];
    /* G5C16 R6 (mechanisms §2.4, amend-contract §2.4): array elements, one entry per element of every array whose
     * presentation declares scalar `items` (path "a[]") and per child value of an object element (path "a[].b").  A STRING
     * element carries its canonical value (NULL when the text is not UTF-8 encodable: the adapter could not encode it). */
    int element_count;
    pc_tx_value elements[PC_TX_MAX_ELEMENTS];   /* PD-11: own capacity (was PC_TX_MAX_NESTED) */
    /* G5C16 R6 (mechanisms §2.2.5): the adapter's two silent truncations become typed deficiencies.  Set by the one input
     * builder when it could not represent the call: validate_static reports UNKNOWN_FIELD on "<arguments>". */
    int overflow_top_level;      /* more than PC_TX_MAX_INPUT top-level keys */
    int overflow_name;           /* a key of PC_TX_NAME bytes or more */
    int overflow_nested;         /* more than PC_TX_MAX_NESTED nested keys */
    int overflow_elements;       /* more than PC_TX_MAX_ELEMENTS array element values (PD-11) */
    unsigned char breadth_reference_defect[3]; /* bounded first defect for each nested breadth reference array */
    unsigned char acquisition_classification_bad;
    unsigned char numeric_issue_unrepresented; /* fail closed if a projected defect has no C02 field */
} pc_tx_input;

/* Streams the three declared nested breadth evidence-reference arrays into a
 * bounded per-path fact; valid items consume no generic element slots. */
void pc_tx_note_breadth_reference(pc_tx_input *input, unsigned int path, pc_tx_type type, const char *value);
void pc_tx_note_acquisition_classification(pc_tx_input *input, const pc_tx_field_spec *field,
                                           const pc_tx_field_presentation *presentation, const pc_tx_value *value);

/* ---- envelope parts ---- */
typedef struct {
    pc_tx_def_kind kind;
    char field[PC_TX_NAME];
    char expected[PC_TX_NAME];
    char allowed[PC_TX_TEXT];         /* '|'-joined allowed values or fields */
} pc_tx_deficiency;

typedef struct { int count; char ids[PC_TX_MAX_BLOCKERS][PC_TX_NAME]; } pc_tx_blockers;

typedef struct {
    char decision[PC_TX_NAME];
    char field[PC_TX_NAME];
    char allowed[PC_TX_TEXT];
    char evidence[PC_TX_TEXT];
    pc_tx_blockers blocked_by;
} pc_tx_decision;

typedef struct {
    pc_tx_dep_kind kind;
    char owner[PC_TX_NAME];
    char owner_ref[PC_CANONICAL_ID_CAP];
    char dependent_scope[PC_TX_DEP_SCOPE];
} pc_tx_dependency;

typedef struct {
    pc_tx_event_kind event;
    char obligation_id[PC_TX_NAME];
    char obligation_class[PC_TX_NAME];
    char reason[PC_TX_NAME];
} pc_tx_event;

typedef struct {
    char authority[PC_TX_NAME];
    char code[PC_TX_NAME];
    char *facts;                      /* owned, lossless canonical kernel facts (C02 §3) */
} pc_tx_scientific_reason;

typedef struct {
    int ok;
    unsigned long crossing_token;     /* set only by the C02 engine when a capability result crosses */
    char capability[PC_TX_NAME];
    char transaction_id[PC_TX_NAME];  /* "" for non-journaled reads */
    pc_tx_outcome outcome;
    pc_tx_scientific_reason scientific_reason;
    char *denial_facts;               /* owned: non-scientific refusal facts (capability/task requirement; never a scientific reason) */
    char code[PC_TX_NAME];
    int deficiency_count; pc_tx_deficiency deficiencies[PC_TX_MAX_DEF];
    int decision_count;   pc_tx_decision decisions[PC_TX_MAX_DECISIONS];
    int replayed;
    pc_tx_origin replay_origin;
    int event_count;      pc_tx_event events[PC_TX_MAX_EVENTS];
    int addressed_count;  char addressed[PC_TX_MAX_ADDRESSED][PC_TX_NAME];
    int dependency_count; pc_tx_dependency dependencies[PC_TX_MAX_DEPS];
    int committed;
    int record_count, record_capacity;
    char (*record_ids)[PC_CANONICAL_ID_CAP]; /* owned, grows to disclose every new record */
    int defect_count;     char host_defects[PC_TX_MAX_DEFECTS][PC_TX_NAME];
    char *result;                     /* owned by envelope; free with pc_tx_envelope_clear */
    char message[PC_TX_TEXT];         /* human prose; never parsed */
    /* G5C16 RD-13 / R11 / R7: owned key=value record ("k=v\n" lines, values never contain a newline).  For a C02 host invariant
     * (HOST_INCONSISTENCY with an engine code such as OBLIGATION_OWNER_MISSING, DEPENDENCY_CAPACITY, RECORD_CAPACITY,
     * OBLIGATION_ORIGIN_UNSET, OFFER_NOT_INSTALLED, DIRECT_CAPABILITY_INVOKED_AS_TRANSACTION, JOURNAL_WRITE_FAILED,
     * OBLIGATION_UNAVAILABLE) it is the R11 record: lifecycle_key=C02:<CODE>, invariant=<CODE>, sub_reason, context.  For
     * PC_TX_OUT_RESOURCE_BOUND it is the RESOURCE_BOUND record: capacity_id, owner, used, capacity, recovery, by_state /
     * open_transactions.  NULL otherwise. */
    char *defect_facts;
    /* G5C16 R3 (provenance A.4.1, amend-provenance §3.3): the emitter's declaration, carried unchanged for a refusal
     * (0 = absent: an ok result, or an engine-produced outcome). */
    int provenance;                   /* pc_refusal_provenance */
    int declared_disposition;         /* pc_refusal_disposition */
    int mutation;                     /* pc_refusal_mutation */
    char invariant[PC_TX_NAME];       /* "NONE" unless provenance HOST; "" when absent */
    char *host_facts;                 /* owned JSON object text; NULL when absent */
    int registry_gap;                 /* 1: the refusal crossed as a REGISTRY_GAP typed denial (provenance A.4.4) */
    /* G5C16 RD-14 (amend-provenance §7.3 item 5(b), §7.4): the refusing journaled step's mutation journal summary */
    unsigned long mj_seq;
    int mj_closed, mj_aborted;
    unsigned mj_levels_unwound;
    unsigned long mj_owner_count, mj_syncs_unlabelled_owner;
    int mj_overflow;
    char mj_first_path[PC_TX_TEXT];
    /* RC585 Rev5 R1 (PETD REV5-RES-01): recovery/commit disclosure.  `committed`/`record_ids` above keep their Rev4 meaning:
     * progress newly created BY THIS INVOCATION (a replay or adoption never re-counts old work).  These fields add the
     * HISTORICAL truth: the transaction's durable scientific records, and how this envelope came to describe them. */
    int recovery_origin;              /* pc_tx_recovery_origin */
    int durable_record_count, durable_record_capacity;
    char (*durable_record_ids)[PC_CANONICAL_ID_CAP]; /* owned, all retained records */
} pc_tx_envelope;

/* Rev5 R1: how an applied envelope relates to the durable effect it describes */
typedef enum { PC_TX_RECOVERY_FRESH = 0, PC_TX_RECOVERY_REPLAY_OF_COMMITTED = 1, PC_TX_RECOVERY_ADOPTED_AFTER_INTERRUPTION = 2, PC_TX_RECOVERY_RESUMED_AFTER_INTERRUPTION = 3 } pc_tx_recovery_origin;

/* ---- transaction view handed to callbacks ---- */
typedef struct {
    pc_tx_step_state state;
    char record_id[PC_CANONICAL_ID_CAP];
    char *blob;
} pc_tx_step;

typedef struct {
    char transaction_id[PC_TX_NAME];
    char capability_name[PC_TX_NAME];
    int capability;                   /* index into registered capabilities; -1 until resolved */
    char *identity_key;
    pc_tx_txn_state state;
    int value_count;
    pc_tx_value values[PC_TX_MAX_FIELDS];
    pc_tx_step steps[PC_TX_MAX_STEPS];
    char *final_result;
    int wait_dependency_active;       /* durable: a PENDING step is waiting on a typed dependency */
    pc_tx_dep_kind wait_dependency_kind;
    int wait_step;                    /* durable step index, -1 when no wait is active */
    int continuation_stall;           /* in memory only: 1 + applied steps where the continuation junction stopped */
    int rev5_recovered;               /* in memory only (no journal format change): loaded from the journal by this process */
    int rev5_adopted;                 /* in memory only: a step was adopted (exact commit found, not re-run) by this process */
} pc_tx_txn;

/* ---- kernel step I/O ---- */
/* PC_TX_STEP_WAIT: the step could not complete because the work it needs is a user act already owned and registered
 * as a typed dependency (Contract 03 `LOCAL_ACCESS`, IA-1). The step stays PENDING, the dependencies in the step io are
 * registered in the envelope (APPLIED, DEPENDENCY_REGISTERED), the transaction stays OPEN and is not continued again until
 * its owner resets it (pc_tx_reset_steps). Registration never stops execution: the Contract 05 arbiter decides. */
typedef enum { PC_TX_STEP_OK = 0, PC_TX_STEP_REFUSE, PC_TX_STEP_PARTIAL, PC_TX_STEP_HOST_FAILURE,
               PC_TX_STEP_INVALID, PC_TX_STEP_WAIT, PC_TX_STEP_NEEDS_MODEL_INPUT } pc_tx_step_result;
typedef enum { PC_TX_REFUSE_SCIENTIFIC = 0, PC_TX_REFUSE_MODEL_OBLIGATION,
               PC_TX_REFUSE_HOST_INTERNAL, PC_TX_REFUSE_CAPABILITY_ADMISSIBILITY,
               PC_TX_REFUSE_TASK_REQUIREMENT } pc_tx_refusal_disposition;
/* REPLAY_COMMITTED_REFUSAL means the owner has attributed a committed effect
 * and provides its read-only capability refusal in step I/O. Recovery leaves
 * the step ARMED; invocation presents the refusal without re-executing it.
 * CONTINUE_ATTRIBUTED_EFFECT means the owner has attributed a partial effect
 * and proved that continuation of the original inputs is safe. Its record ID
 * is in step I/O; recovery keeps ARMED and invocation completes that step
 * before considering an amendment. CONTINUE_PREPARED_REUSE means the owner
 * has a durable control witness that the original operation can safely
 * continue without attributing its reused evidence as a new effect. */
typedef enum { PC_TX_RECONCILE_ADOPT = 0, PC_TX_RECONCILE_NOT_COMMITTED,
               PC_TX_RECONCILE_DIVERGED, PC_TX_RECONCILE_REPLAY_COMMITTED_REFUSAL,
               PC_TX_RECONCILE_CONTINUE_ATTRIBUTED_EFFECT, PC_TX_RECONCILE_CONTINUE_PREPARED_REUSE,
               PC_TX_RECONCILE_UNKNOWN_ISOLATED } pc_tx_reconcile_result;
enum { PC_TX_RECONCILE_CONTEXT_INLINE = 0, PC_TX_RECONCILE_CONTEXT_BOUNDARY = 1 };

typedef struct {
    char obligation_class[PC_TX_NAME];
    char target[PC_TX_TEXT];
    char predicate[PC_TX_NAME];
    char satisfier[PC_TX_NAME];       /* first satisfying capability (presentation/J10) */
    int satisfier_count;
    unsigned short satisfier_indices[PC_TX_MAX_SATISFIERS]; /* indexes into canonical capability authority */
    char predicate_authority[PC_TX_NAME];
    pc_tx_provider predicate_provider;
    unsigned scopes;
    pc_tx_blockers blocked_by;
    /* G5C13 R2 (F1): the refusing capability, carried so a step-route
     * DIRECT_MODEL_OBLIGATION can be bound by a listed satisfier the same way
     * the direct route's obligations are (direct_binds). */
    char refusing[PC_TX_NAME];
} pc_tx_obligation_request;

typedef struct {
    /* out: */
    int recovery_context;             /* owner input: boundary or inline reconciliation */
    char record_id[PC_CANONICAL_ID_CAP];       /* scientific record committed by this step */
    char *blob;                       /* malloc'd step result; engine takes ownership */
    int scientific_commit;
    int dependency_count; pc_tx_dependency dependencies[PC_TX_MAX_DEPS];
    pc_tx_refusal_disposition disposition;
    pc_tx_scientific_reason reason;
    char *denial_facts;               /* capability/task-requirement refusal facts; owned by the engine once returned */
    pc_tx_obligation_request obligation;
    int deficiency_count; pc_tx_deficiency deficiencies[PC_TX_MAX_DEF];  /* PC_TX_STEP_INVALID */
    char code[PC_TX_NAME];
    /* C14-02: further records the owner declared for the same committed step (envelope J11 only; record_id stays the
     * step's recovery identity). The helper below grows overflow storage; a count without matching storage remains invalid. */
    int extra_record_count; char extra_record_ids[PC_TX_MAX_RECORDS][PC_CANONICAL_ID_CAP];
    int extra_record_overflow_capacity; char (*extra_record_overflow)[PC_CANONICAL_ID_CAP];
    /* G5C16 R3 (provenance A.4.2, amend-provenance §3.3): the emitter's declaration for a refusing step, copied unchanged into
     * the envelope and the obligation record. */
    int provenance;                   /* pc_refusal_provenance */
    int emitter_disposition;          /* pc_refusal_disposition (the declared escalation class; `disposition` above is the
                                         engine route derived from it by the router) */
    int mutation;                     /* pc_refusal_mutation */
    char invariant[PC_TX_NAME];
    char *host_facts;                 /* owned by the engine once returned (freed with the io) */
    int registry_gap;                 /* 1: REGISTRY_GAP typed denial (provenance A.4.4) */
    /* G5C16 RD-14 (amend-provenance §7.3 item 4, 5(b); §7.4 S3(d)): the owner step's mutation journal */
    unsigned long mj_seq;
    int mj_closed, mj_aborted;
    unsigned mj_levels_unwound;
    unsigned long mj_owner_count, mj_syncs_unlabelled_owner;
    int mj_overflow;
    char mj_first_path[PC_TX_TEXT];
} pc_tx_step_io;

/* Append one declared extra identity. Returns 0 on invalid identity or allocation failure. */
int pc_tx_step_io_add_extra_record(pc_tx_step_io *io, const char *identifier);

typedef struct pc_tx_engine pc_tx_engine;

typedef struct {
    const char *name;
    int journaled;
    const pc_tx_field_spec *fields; int field_count;
    const pc_tx_step_spec *steps;   int step_count;
    const char *host_id_field;              
    const char *const *lawful_transitions;  /* offered when an amendment hits a SCIENTIFIC APPLIED step */
    void *user;
    /* kernel callbacks */
    pc_tx_step_result (*execute)(void *user, const pc_tx_txn *txn, int step, pc_tx_step_io *io);
    pc_tx_reconcile_result (*reconcile_armed)(void *user, const pc_tx_txn *txn, int step, pc_tx_step_io *io);
    int (*idempotent)(void *user, const pc_tx_txn *txn);   /* >0 current; 0 changed; <0 owner state unknown */
    /* Rev5 R1: records the owner durably committed for this transaction beyond the step record ids (the owner's own receipt); fills
     * up to `max` ids into `ids` and returns the count, 0 when unknown.  Used only for the recovery disclosure; optional. */
    int (*durable_records)(void *user, const pc_tx_txn *txn, char ids[][PC_CANONICAL_ID_CAP], int max);
    /* Owner authority over liveness of an OPEN transaction.  1 = still current;
     * 0 = authoritative scientific state makes it moot.  NULL means the host
     * has no authority to guess and therefore keeps it current. */
    int (*still_current)(void *user, const pc_tx_txn *txn); /* >0 current; 0 moot; <0 unavailable */
    int (*decision_needed)(void *user, const pc_tx_txn *txn, int step, pc_tx_decision *d);
    void (*context_blockers)(void *user, const pc_tx_input *input, pc_tx_blockers *out);
    char *(*compose_result)(void *user, const pc_tx_txn *txn);  /* malloc'd; NULL = last step blob */
    /* C14-02: a journaled single mutation that was a direct capability before it was journaled keeps the direct
     * obligation semantics: applying it addresses and satisfies the open direct obligations that name it as the refusing
     * capability or a satisfier (exactly as pc_tx_finish_direct does). */
    int satisfies_direct_obligations;
    /* G5C16 R6 (mechanisms §2.2.2): a direct capability, registered only for typed admission (pc_tx_admit_direct); fields
     * derived from its canonical record; journaled = 0, steps = NULL, step_count = 0, no callbacks.  pc_tx_invoke refuses it
     * (HOST_INCONSISTENCY DIRECT_CAPABILITY_INVOKED_AS_TRANSACTION). */
    int direct;
    /* G5C16 RD-4 (amend-contract §2.2(b)): the presentation table of the same owner (sentinel, items). */
    const pc_tx_field_presentation *presentation; int presentation_count;
    /* RC585-D02 (audit F-ACQ-02): optional.  When a decision step's field is present, may it still not be an ANSWER (e.g. a
     * disposition that asks to see the draft first)?  Returns 1 = answered.  NULL = present means answered (the default). */
    int (*decision_answered)(void *user, const pc_tx_txn *txn, int step);
    /* Opt in only when the owner can re-prove an archived APPLIED transaction
     * against its current retained authority. */
    int replay_archived;
    /* Optional owner cross-check before dispatch when no live or archived
     * replay matched, or before a live replay (replay is then non-NULL).
     * Negative means the relevant prior identity cannot be established. */
    int (*replay_history_available)(void *user, const pc_tx_txn *replay, const pc_tx_input *input);
    int unknown_isolation_supported; /* owner proves a terminal unknown effect at boundary recovery */
    /* Optional owner proof for a completed, clean refusal of the
     * common two-step programme. 1 supplies the original routed refusal and
     * its complete retained outcome in io->blob; 0 is ineligible; -1 means
     * retained authority is unavailable. It never executes the operation.
     * Read-side confirmation of existing receipt durability is permitted
     * before initial retirement; historical terminal reads remain read-only. */
    int (*completed_refusal)(void *user, const pc_tx_txn *txn, int step, pc_tx_step_io *io);
    /* Uses the direct adapter's canonical target normalization. */
    int (*canonical_target_identity)(const char *value, char *output, size_t capacity);
} pc_tx_capability;

/* One read-only interpretation of transaction completion for every consumer.
 * FINISHED means that the registered programme and its terminal publication
 * finished. It does not mean that an operation, command, test or scientific
 * claim succeeded: consumers retain the owner's actual result unchanged.
 * OPEN with all_applied still requires terminal publication. Owner-specific
 * authority, replay and dependency policy remain with their existing owners.
 * This view is transient; it adds no persisted fields or recovery actions. */
typedef enum {
    PC_TX_SETTLEMENT_INVALID = 0,
    PC_TX_SETTLEMENT_OPEN,
    PC_TX_SETTLEMENT_FINISHED,
    PC_TX_SETTLEMENT_SUPERSEDED
} pc_tx_settlement_status;

typedef struct {
    pc_tx_settlement_status status;
    int all_applied;
    int ambiguous;
    int applied_effect;
    int first_incomplete;
} pc_tx_settlement;

/* Returns 1 for a valid registered-program view, 0 with INVALID otherwise.
 * No owner I/O, allocation, mutation, result parsing or success inference. */
int pc_tx_read_settlement(const pc_tx_txn *txn, const pc_tx_capability *program,
                          pc_tx_settlement *settlement);

/* Generic obligation classes of the direct-capability boundary. The refusing
 * guard code is part of the obligation target ("<capability>#<code>#D<n>"),
 * so one class per disposition suffices (T29: one provider per class). */
#define PC_TX_CLASS_DIRECT_MODEL "DIRECT_MODEL_OBLIGATION"

typedef enum { PC_TX_PRED_NOT_HOLDS = 0, PC_TX_PRED_HOLDS, PC_TX_PRED_MOOT } pc_tx_predicate_result;

typedef struct {
    char obligation_id[PC_TX_NAME];
    char obligation_class[PC_TX_NAME];
    char target[PC_TX_TEXT];
    char satisfier[PC_TX_NAME];
    char predicate[PC_TX_NAME];
    pc_tx_provider provider;
    int predicate_host_guaranteed;
    unsigned scopes;
    pc_tx_blockers blocked_by;
    pc_tx_obl_state state;
    char opened_by[PC_TX_NAME];
    pc_tx_obl_origin origin;          /* G5C16 RD-1: the opening entry point's context; persisted, mandatory at load */
    char closed_by[PC_TX_NAME];
    char close_reason[PC_TX_NAME];
    char scope_fingerprints_at_close[PC_TX_TEXT];
    /* G5C16 R3: the declaration of the guard refusal that opened it (0 for host-built classes) */
    int provenance, declared_disposition, mutation;
    /* correction contexts (class INPUT_CORRECTION) */
    int capability;
    char *partial_key;
    char *deficiency_key;
    unsigned long last_addressed_decision;
    /* direct-capability obligations: the exact owner refusal and bounded
     * canonical satisfier indexes.  Listed satisfiers address only; the
     * owner-result predicate is the sole closure authority. */
    char refusing[PC_TX_NAME];
    char canonical_target[PC_TX_TEXT];
    char predicate_authority[PC_TX_NAME];
    int satisfier_count;
    unsigned short satisfier_indices[PC_TX_MAX_SATISFIERS];
    int direct_predicate_holds;
    unsigned long closed_decision;
} pc_tx_obligation;

typedef pc_tx_predicate_result (*pc_tx_predicate_fn)(void *user, const pc_tx_obligation *o);

/* G5C14b D-06 residual (owner currency for direct obligations).  G5C14a could not tell a quietly stale direct obligation from
 * a deliberately deferred one: no owner answered for a direct refusal.  G5C14b adds that answer:
 *   - CALL-BOUND: an obligation whose only satisfier is its own refusing capability can be met only by retrying that call;
 *     unaddressed for E decisions it is a dead end exactly like INPUT_CORRECTION and is retired INVALIDATED
 *     OWNER_CONDITION_CALL_BOUND (one J10 event).
 *   - STATE-BOUND: any other direct obligation names an owner condition.  The owner registered with
 *     pc_tx_register_direct_currency answers HOLDS / CEASED / UNKNOWN.  CEASED retires it INVALIDATED OWNER_CONDITION_CEASED
 *     (at E and at every pc_tx_reconcile_open_obligations, OPEN or DEFERRED); HOLDS and UNKNOWN keep the G5C14a DEFERRED
 *     path unchanged (deferral is now the deliberate case: the owner condition still holds or nobody can say it ceased).
 * Decision count alone still never retires a state-bound obligation. */
#define PC_TX_G5C14B_DIRECT_OWNER_CURRENCY 1
typedef enum { PC_TX_DIRECT_CURRENCY_UNKNOWN = 0, PC_TX_DIRECT_CURRENCY_HOLDS, PC_TX_DIRECT_CURRENCY_CEASED } pc_tx_direct_currency;
typedef pc_tx_direct_currency (*pc_tx_direct_currency_fn)(void *user, const pc_tx_obligation *o);


/* ---- engine lifecycle ---- */
/* Loads journal and ledger of the lineage owned by `lineage` (held lease).
 * Non-canonical records => NULL with *status = PC_LN_SCHEMA_REJECTED. */
/* Open accepts deferred pthread cancellation; the caller owns the returned
 * engine and must serialize its use and close. Asynchronous cancellation and
 * concurrent raw close/use are not supported. The borrowed lease must remain
 * alive until the engine is closed. */
pc_tx_engine *pc_tx_engine_open(pc_ln_lease *lineage, void *user, pc_ln_status *status);
void pc_tx_engine_close(pc_tx_engine *engine);
/* Bind an engine opened under the owner's admission lock to that owner's
 * guard. Bound effect and attribution entries require an ordinary token. */
int pc_tx_bind_operation_guard(pc_tx_engine *engine, void *guard, void *owner);

/* Registers a capability; re-registering a name whose owner was unbound
 * (pc_tx_unbind_owner) rebinds it. A bound name cannot be taken over. */
int pc_tx_register_capability(pc_tx_engine *e, const pc_tx_capability *cap);
/* An owner object is going away: every capability and provider bound to
 * `owner` is unbound (calls to it return HOST_INCONSISTENCY
 * CAPABILITY_OWNER_UNBOUND) until re-registered. Prevents dangling owners. */
void pc_tx_unbind_owner(pc_tx_engine *e, void *owner);
int pc_tx_unbind_owner_checked(pc_tx_engine *e, void *owner);
/* 1 bound, 0 absent, -1 authority unavailable. */
int pc_tx_owner_has_bindings(const pc_tx_engine *e, const void *owner);
/* Current owner (callback user) of a registered capability, or NULL. */
void *pc_tx_capability_owner(const pc_tx_engine *e, const char *name);
/* Exactly one provider per obligation class (T29); second registration fails. */
int pc_tx_register_obligation_class(pc_tx_engine *e, const char *obligation_class,
                                    pc_tx_provider provider, const char *predicate);
int pc_tx_register_provider(pc_tx_engine *e, pc_tx_provider provider, pc_tx_predicate_fn fn, void *user);
/* G5C14b D-06: the one owner-currency answer for direct obligations (the same owner may refresh it; pc_tx_unbind_owner of
 * `user` removes it).  1 ok. */
int pc_tx_register_direct_currency(pc_tx_engine *e, pc_tx_direct_currency_fn fn, void *user);
/* G5C14b D-06: 1 when a direct obligation's satisfier set is exactly its refusing capability. */
int pc_tx_direct_obligation_call_bound(const pc_tx_obligation *o);

/* ---- the canonical call ---- */
void pc_tx_envelope_init(pc_tx_envelope *env);
void pc_tx_envelope_clear(pc_tx_envelope *env);
void pc_tx_invoke(pc_tx_engine *e, const char *capability, const pc_tx_input *input,
                  pc_tx_envelope *env);

/* ---- the direct-capability boundary (C02 §3) ---- */
/* A one-step capability whose specialist owner already executed (reads,
 * observations, engineering actions, and one-step mutations whose
 * exactly-once semantics remain the specialist's own). The engine owns the
 * envelope, the obligation ledger and J10 for such a call; it never journals
 * it and never re-enters the specialist. */
typedef enum { PC_TX_DIRECT_APPLIED = 0, PC_TX_DIRECT_REFUSED, PC_TX_DIRECT_HOST_FAILURE } pc_tx_direct_kind;

typedef struct {
    pc_tx_direct_kind kind;
    /* APPLIED */
    char *result;                     /* canonical JSON of the specialist result payload; engine copies it */
    int committed;                    /* J11, declared by the owning authority */
    int record_count; char record_ids[PC_TX_MAX_RECORDS][PC_CANONICAL_ID_CAP];
    int record_overflow_capacity; char (*record_overflow)[PC_CANONICAL_ID_CAP];
    int dependency_count; pc_tx_dependency dependencies[PC_TX_MAX_DEPS];
    /* REFUSED (routed from the canonical guard authority) */
    char code[PC_TX_NAME];
    pc_tx_refusal_disposition disposition;
    pc_tx_scientific_reason reason;   /* SCIENTIFIC: propagated unchanged; engine takes ownership of facts */
    char *denial_facts;               /* capability/task-requirement refusal facts; engine takes ownership */
    char canonical_target[PC_TX_TEXT];
    int canonical_target_known;       /* actual target supplied, including an intentionally empty value */
    char predicate[PC_TX_NAME];
    char predicate_authority[PC_TX_NAME];
    pc_tx_provider predicate_provider;
    unsigned scopes;
    int satisfier_count;
    unsigned short satisfier_indices[PC_TX_MAX_SATISFIERS];
    /* HOST_FAILURE */
    char failure_code[PC_TX_NAME];
    /* G5C16 R3 (provenance A.4.1, amend-provenance §3.3): the emitter's declaration, never re-inferred.  `disposition` above is
     * the routed class, derived by the router from declared_disposition (never from the registry row). */
    int provenance;                   /* pc_refusal_provenance */
    int declared_disposition;         /* pc_refusal_disposition */
    int mutation;                     /* pc_refusal_mutation */
    char invariant[PC_TX_NAME];       /* "NONE" unless HOST */
    char *host_facts;                 /* JSON object text; the engine copies it (released by pc_rr_release) */
    int registry_gap;                 /* 1: REGISTRY_GAP typed denial (A.4.4): no row to compare, PC_TX_REFUSE_CAPABILITY_ADMISSIBILITY */
} pc_tx_direct_outcome;

/* Append a direct owner's declared identity; overflow storage is released by pc_rr_release. */
int pc_tx_direct_outcome_add_record(pc_tx_direct_outcome *outcome, const char *identifier);

/* Finishes one direct capability invocation: 0 with a complete envelope. A
 * HOST_INTERNAL refusal is a HOST_INCONSISTENCY envelope carrying the
 * specialist's code; it opens no obligation. -1: durable write failed
 * (envelope already carries HOST_INCONSISTENCY C02_DURABLE_WRITE_FAILED). */
int pc_tx_finish_direct(pc_tx_engine *e, const char *capability, const pc_tx_direct_outcome *outcome,
                        pc_tx_envelope *env);

/* G5C16 R6 (mechanisms §2.2.3): typed admission of a DIRECT capability's raw model arguments, before dispatch, through the
 * same validation path as pc_tx_invoke (static validation, correction-context compatibility, INPUT_CORRECTION open/address).
 *   1  admitted: an admission slot is recorded (capability, compatible correction context if exactly one); `env` is cleared
 *      and carries no crossing token.  The slot is consumed by the next pc_tx_finish_direct for the same capability, which
 *      closes that context SATISFIED (INPUT_VALID, BOUND_INVOCATION) in the RESULT envelope; an unconsumed slot is discarded
 *      by pc_tx_model_decision_completed.
 *   0  `env` is the complete envelope to return at once as the tool result (MALFORMED with its deficiencies and its
 *      INPUT_CORRECTION event, or HOST_INCONSISTENCY / RESOURCE_BOUND); nothing was dispatched.
 *  -1  a durable C02 write failed (env HOST_INCONSISTENCY C02_DURABLE_WRITE_FAILED). */
int pc_tx_admit_direct(pc_tx_engine *e, const char *capability, const pc_tx_input *input, pc_tx_envelope *env);
/* G5C16 PD-11: 1 iff `v` equals the sentinel declared by `cap`'s presentation row for `path` (strict-schema "absent") */
/* RC584 WO-01B: the single sentinel predicate behind pc_tx_value_is_sentinel, for callers that hold the presentation row themselves
 * (the gateway's schema resolver and the adapter's sentinel stripper): a whitespace-only string is the EMPTY_STRING sentinel. */
int pc_tx_presented_value_is_sentinel(const pc_tx_field_presentation *pr, const pc_tx_value *v);

/* G5C16 R5 (mechanisms §1.4): the turn offer, the C02 engine's typed input.  absence_by_index[i] (i < n) is 0 when canonical
 * capability i (PCCanonicalCapabilityAuthorityNameAt) is offered and admissible this turn, else a pc_tx_absence reason;
 * n must equal PCCanonicalCapabilityAuthorityCount().  Kept in memory only (re-installed after every engine open).  Every OPEN
 * direct-origin obligation whose offered satisfier set became empty is DEFERRED (no J10 event).  Returns 1, 0 when refused
 * (bad n or reason; the previous offer stays), or -1 when a durable write failed (engine reloaded from disk). */
int pc_tx_set_offer(pc_tx_engine *e, unsigned long offer_revision, const unsigned char *absence_by_index, unsigned n);
int pc_tx_offer_installed(const pc_tx_engine *e);
unsigned long pc_tx_offer_revision(const pc_tx_engine *e);
int pc_tx_offer_absence(const pc_tx_engine *e, unsigned index);   /* absence reason, or -1 when no offer / out of range */
const char *pc_tx_absence_name(int absence);                      /* "TASK_SCOPE" ... ; "" for 0 or unknown */

#ifdef PC_TX_TESTING
/* RC585 Rev5 (test-only): gate on the core's durable record writes (is_remove 0) and removes (1).  Return non-OK to fail the boundary
 * before it is durable; return PC_LN_OK with *fail_after = 1 to make it durable but reported failed.  NULL removes the gate. */
typedef pc_ln_status (*pc_tx_testing_write_gate)(int is_remove, const char *dir, const char *name, int *fail_after);
void pc_tx_testing_set_write_gate(pc_tx_testing_write_gate gate);
/* G5C16 amend-final M2.4 row 84 (test-only, never compiled into Pantheon): opens an obligation with open_origin == NONE,
 * as a future opener reached outside every entry point would.  Returns NULL; env = HOST_INCONSISTENCY OBLIGATION_ORIGIN_UNSET. */
const pc_tx_obligation *pc_tx_test_open_outside_entry(pc_tx_engine *e, pc_tx_envelope *env);
#endif

/* ---- obligation reconciliation (C02 §7.4, §8) ---- */
/* Every function below returns -1 when a durable C02 write failed: the
 * engine then reloads its state from disk (so it holds exactly what is
 * durable), strips every C02 claim from `env`, and sets HOST_INCONSISTENCY
 * C02_DURABLE_WRITE_FAILED. Callers must act on -1 (fail closed). */
/* The one obligation-reconciliation choke point at a named boundary: every OPEN obligation whose scopes intersect
 * `scopes` is re-evaluated against its predicate (HOLDS -> SATISFIED, MOOT -> INVALIDATED). Idempotent. 0 ok. */
int pc_tx_reconcile_scopes(pc_tx_engine *e, unsigned scopes, pc_tx_envelope *env);
/* Before every model turn (Session). 0 ok. */
int pc_tx_reconcile_open_obligations(pc_tx_engine *e, pc_tx_envelope *env);

/* Finish only a recovered transaction whose every step is already APPLIED
 * and whose owner still confirms the committed state. Never runs a step.
 * The caller must separately bind the transaction to its interrupted call. */
int pc_tx_finish_recovered_applied(pc_tx_engine *e, const char *transaction_id, pc_tx_envelope *env);
/* Retire/recover an exact owner-proved clean failed attempt. Never applies
 * the operation, runs a step, satisfies an obligation or grants success
 * replay. 1 returns the original refusal; 0 is ineligible; -1 is unavailable
 * authority or failed durable publication. Requires an ordinary lease operation. */
/* On 1, env remains a refusal and env->result owns the complete failed owner
 * outcome for the presentation layer (not a successful operation result). */
int pc_tx_finish_completed_refusal(pc_tx_engine *e, const char *transaction_id, pc_tx_envelope *env);
/* Exact independently owned snapshot, from the active journal or archive.
 * 1 found, 0 genuinely absent, -1 unavailable/mismatched. No current-state
 * idempotence test or success inference. Free with the matching function. */
int pc_tx_copy_retained_transaction(const pc_tx_engine *e, const char *transaction_id, pc_tx_txn **snapshot);
void pc_tx_free_retained_transaction(pc_tx_txn *snapshot);
/* Finish a recovered transaction with a pending tail only when its owner
 * proves every remaining step is a no-effect continuation. */
typedef int (*pc_tx_recovered_tail_proof)(void *user, const pc_tx_capability *capability, const pc_tx_txn *txn);
int pc_tx_finish_recovered_noeffect_tail(pc_tx_engine *e, const char *transaction_id, pc_tx_recovered_tail_proof proof, void *user, pc_tx_envelope *env);
/* Continue a recovered pending tail only after the caller has established
 * the exact original call and the owner has proved the remaining steps. */
int pc_tx_continue_recovered_tail(pc_tx_engine *e, const char *transaction_id, pc_tx_recovered_tail_proof proof, void *user, int revalidate_step, pc_tx_envelope *env);
/* Owner-driven re-run: resets steps [from, to) of an OPEN
 * journaled transaction to PENDING so the continuation junction re-executes them with no model turn. Refused (0) unless the
 * transaction is open, the range is valid, and EVERY step at or after `to` is still PENDING: a step downstream that has
 * applied, armed or committed is never silently re-run. Also clears the transaction's stall. 1 done, 0 refused, -1 if a
 * durable write failed. */
int pc_tx_reset_steps(pc_tx_engine *e, const char *transaction_id, int from, int to);
/* After each completed model decision: advances the abandonment clock (E), discards an unconsumed admission slot and prunes
 * closed obligations on positive proof of a terminal owner (G5C16 C3 + RD-13).  0 ok; -1 durability gate failed; -2 C02
 * invariant breach: a closed obligation names an owner transaction that is in neither journal (env HOST_INCONSISTENCY
 * OBLIGATION_OWNER_MISSING with the R11 record in env->defect_facts; nothing was pruned). */
int pc_tx_model_decision_completed_for_turn(pc_tx_engine *e, unsigned long turn, pc_tx_envelope *env);
int pc_tx_finish_pending_model_decision(pc_tx_engine *e, pc_tx_envelope *env);
unsigned long pc_tx_pending_model_decision_turn(const pc_tx_engine *e);
/* Owner-driven supersession of a transaction target (T18). 1 done, 0 unknown id. */
/* Continuation step 2 (C04 §4): reconcile ARMED steps of open transactions
 * (origin INTERNAL). `unrecoverable` counts ARMED steps whose owning
 * capability is not bound. The caller must fail closed on diverged > 0 or
 * unrecoverable > 0. Returns 0, or -1 on durable-write failure. */
int pc_tx_recover(pc_tx_engine *e, int *adopted, int *diverged, int *unrecoverable);

/* ---- read-only views ---- */
/* G5C14a R-D6: completed model decisions so far (an obligation's age is this minus its last_addressed_decision). */
int pc_tx_engine_healthy(const pc_tx_engine *e);
int pc_tx_transaction_count(const pc_tx_engine *e);
const pc_tx_txn *pc_tx_transaction_at(const pc_tx_engine *e, int index);
const pc_tx_capability *pc_tx_find_capability(const pc_tx_engine *e, const char *name);
const pc_tx_txn *pc_tx_find_transaction(const pc_tx_engine *e, const char *transaction_id);
/* Verify an owner-record witness against the live journal or exact archive.
 * 1 proves the binding; -1 includes missing, unreadable or mismatched state. */
int pc_tx_verify_retained_step_record_guarded(const pc_tx_engine *e, const char *transaction_id, const char *capability, int step, const char *record_id);
int pc_tx_verify_retained_step_record(const pc_tx_engine *e, const char *transaction_id,
                                      const char *capability, int step, const char *record_id);
/* Static self-check (T29): every open obligation's satisfier is a registered
 * capability, every class has one provider. Returns number of defects. */
int pc_tx_self_check(const pc_tx_engine *e, char *report, size_t cap);

const char *pc_tx_outcome_name(pc_tx_outcome o);
const char *pc_tx_def_kind_name(pc_tx_def_kind k);
const char *pc_tx_origin_name(pc_tx_origin o);
const char *pc_tx_event_name(pc_tx_event_kind k);
const char *pc_tx_dep_kind_name(pc_tx_dep_kind k);

#ifdef __cplusplus
}
#endif
#endif /* PC_TRANSACTION_CORE_H */
