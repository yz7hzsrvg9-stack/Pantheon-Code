/*
 * PCRefusalRouter.h — Stage 16.
 *
 * The one place where a structured refusal code becomes a Contract 02
 * outcome. The disposition of a refusal is the canonical guard record's
 * (Contract 01 J2, generated with the capability records); nothing here
 * classifies a code by its spelling and nothing reads prose.
 *
 *   SCIENTIFIC_ADMISSIBILITY_DENIAL  reason propagated unchanged, no obligation
 *   TASK_REQUIREMENT_UNMET           the same envelope; opens nothing (C01 §4.1)
 *   MODEL_OBLIGATION                 opens a model obligation (J10 OPENED), except
 *                                    for proven completed two-step owner failures
 *   HOST_INTERNAL                    a host incident: HOST_INCONSISTENCY with
 *                                    the specialist's code; no obligation,
 *                                    never model work (C02 §7.5)
 *
 * A code with no guard record is not routed (returns 0): the caller reports
 * a host inconsistency, which is Contract 01 L10.
 *
 * G5C16 R3: the declared forms (pc_rr_route_*_declared) take the escalation class from the EMITTER's declared disposition;
 * the row verifies (equality, refusing set, advertisement, satisfiers) and never reclassifies.
 *
 * Portable C (GCC 4.0 / Mac OS X 10.5; C99 hosts).
 */
#ifndef PC_REFUSAL_ROUTER_H
#define PC_REFUSAL_ROUTER_H

#include "PCTransactionCore.h"
#include "PCRefusalProvenance.h"   /* G5C16 R3: the declaration values */

#ifdef __cplusplus
extern "C" {
#endif

/* Direct capability: fills a REFUSED outcome. `authority` names the owner of
 * the refusal (the guard record's authority when `authority` is NULL/empty);
 * `facts` is the owner's lossless canonical facts (copied). Returns 1 when
 * routed, 0 when `code` has no guard record. */

/* Transaction step: fills a step refusal for `t` at `step`. Returns 1 when
 * routed (the step result is PC_TX_STEP_REFUSE), 0 when unregistered. */

/* Releases the facts an out-parameter owns after a failed route (reason facts, denial facts, host_facts). */
void pc_rr_release(pc_tx_direct_outcome *out);

/* ------------------------------------------------------------------------------------------------------------------
 * G5C16 R3 (provenance A.4.1-A.4.3 as amended by amend-provenance §3.3, RD-6): the emitter declares provenance, disposition
 * and mutation; the registry row only VERIFIES coverage and equality and supplies satisfiers and advertisement.  The two
 * functions above remain for callers that have no declaration (they take the class from the row; tests of the registry path
 * only).  Every production crossing uses the declared forms below.
 * ------------------------------------------------------------------------------------------------------------------ */
typedef enum {
    PC_RR_UNREGISTERED = 0,          /* no guard row: REGISTRY_GAP gap "UNREGISTERED" (A.4.4) */
    PC_RR_ROUTED = 1,                /* routed; the out-parameter is filled */
    PC_RR_NOT_REFUSING = 2,          /* row present, capability not in refusing_csv: gap "NOT_REFUSING_FOR_CAPABILITY" */
    PC_RR_NOT_ADVERTISED = 3,        /* MODEL_OBLIGATION row not advertised for the capability (J9): gap "NOT_ADVERTISED_FOR_CAPABILITY" */
    PC_RR_CONTRADICTION = 4,         /* A.4.3 for a code registered FOR this capability: disposition not in
                                        allowed(provenance), or row disposition != declared: HOST_DEFECT
                                        REFUSAL_CLASS_CONTRADICTION */
    PC_RR_DECLARATION_MISSING = 5,   /* provenance/disposition/mutation absent or invalid: HOST_DEFECT REFUSAL_PROVENANCE_MISSING */
    PC_RR_SATISFIER_UNRESOLVED = 6,  /* MODEL_OBLIGATION row whose satisfier set does not resolve (A.4.3 check 3):
                                        HOST_DEFECT REFUSAL_CLASS_CONTRADICTION */
    PC_RR_REGISTRY_COVERAGE = 8,     /* A.4.4 S4: the code is registered at disposition 2, or registered (not for this
                                        capability) with a disposition other than the declared one: HOST_DEFECT
                                        REFUSAL_REGISTRY_COVERAGE (when S1-S3 hold; the caller checks them) */
    PC_RR_HOST_DECLARED = 7          /* provenance HOST: the out-parameter carries the host failure (direct: kind
                                        PC_TX_DIRECT_HOST_FAILURE, failure_code = code; step: io->code, invariant, host_facts);
                                        the registry was not consulted to decide (A.4.1 item 3) */
} pc_rr_verdict;

typedef struct {
    int provenance;                  /* pc_refusal_provenance */
    int disposition;                 /* pc_refusal_disposition (declared by the emitter) */
    int mutation;                    /* pc_refusal_mutation */
    const char *invariant;           /* "NONE" unless HOST */
    const char *host_facts;          /* JSON object text ("{}" unless HOST); copied */
} pc_rr_declaration;

/* The same partial-commit classification applies to direct and step routes
 * after code and declaration completeness have been checked. */
pc_rr_verdict pc_rr_partial_verdict(int flags_valid, int partial, int provenance);

const char *pc_rr_verdict_name(pc_rr_verdict v);   /* "UNREGISTERED", "ROUTED", ... */
/* The REGISTRY_GAP `gap` value for a gap verdict (A.4.4), or "" for any other verdict. */
const char *pc_rr_gap_name(pc_rr_verdict v);

/* Direct route.  On PC_RR_ROUTED the escalation class is the DECLARED disposition (never the row's); out->provenance,
 * declared_disposition, mutation, invariant and host_facts carry the declaration.  On a gap verdict the caller applies the D2
 * predicate (A.4.4) and, when it holds, calls pc_rr_registry_gap_direct. */
pc_rr_verdict pc_rr_route_direct_declared(const char *capability, const char *code, const char *authority,
                                          const char *facts, const pc_rr_declaration *decl, pc_tx_direct_outcome *out);
/* Step route: the same rule for a journaled step (io->provenance, emitter_disposition, mutation, invariant, host_facts). */
pc_rr_verdict pc_rr_route_step_declared(const char *capability, const pc_tx_txn *t, int step, const char *code,
                                        const char *authority, const char *facts, const pc_rr_declaration *decl,
                                        pc_tx_step_io *io);

/* A.4.4 typed denial after the caller established S1-S4: PC_TX_REFUSE_CAPABILITY_ADMISSIBILITY with the emitter's facts,
 * registry_gap = 1, the declaration carried.  No obligation is opened (no satisfier set). */
void pc_rr_registry_gap_direct(const char *code, const char *facts, const pc_rr_declaration *decl, pc_tx_direct_outcome *out);
void pc_rr_registry_gap_step(const char *code, const char *facts, const pc_rr_declaration *decl, pc_tx_step_io *io);

/* G5C16 R3 (provenance A.4.4 as amended by amend-provenance §3.3, §7.4): the D2 "safe to continue" predicate for a refusal
 * whose router verdict is a gap (UNREGISTERED / NOT_REFUSING / NOT_ADVERTISED) or REGISTRY_COVERAGE.  One pure evaluation the
 * adapter (direct) and the intent layer (journaled) both use, so the two routes cannot drift.  Returns NULL when S1-S4 all
 * hold (the call becomes the REGISTRY_GAP typed denial), otherwise the HOST_DEFECT code of the first failing fact:
 *   REFUSAL_NOT_MODEL_ATTRIBUTED (S1: provenance ENVIRONMENT or HOST), REFUSAL_PROVENANCE_MISSING (S1 other clauses),
 *   REFUSAL_ADMISSION_UNCERTAIN (S2), REFUSAL_MUTATION_UNCERTAIN (S3; *sub_reason one of JOURNAL_ABSENT, JOURNAL_NOT_CLOSED,
 *   JOURNAL_NOT_THIS_CALL, JOURNAL_SCOPE_OPEN, OWNER_WRITES, UNLABELLED_SYNCS, OVERFLOW, MUTATION_DECLARED, TRUTH_KEYS,
 *   COMMIT_SCOPE, ASYNC_WRITER, DECLARED_EMITTER), REFUSAL_REGISTRY_COVERAGE (S1-S3 hold, S4 fails). */
typedef struct {
    int ok_is_false_bool;               /* S1: `ok` present as a boolean NO */
    const char *code;                   /* S1: non-empty */
    int provenance, disposition, mutation;
    const char *invariant;              /* S1: "NONE" */
    int host_facts_empty;               /* S1: host_facts == {} */
    int emitter_known;                  /* S1 */
    int rewrapped;                      /* S1: outcome_class HOST_INCONSISTENCY or binary_lab_tool_execution_succeeded present */
    int admitted;                       /* S2: an applied payload / crossing token (direct) or a step that did not refuse */
    int mutation_records_empty;         /* S3(a) */
    int truth_keys_mutated;             /* S3(b): partial_commit, authority_committed, reconciliation_required, workspace_mutated */
    int scientific_commit_present, committed, record_ids_empty, owner_receipt_failed, authority_read_failure;   /* S3(c) */
    int journal_present, journal_closed, journal_aborted, journal_this_call, scope_depth_after;               /* S3(d) */
    unsigned long owner_count, syncs_unlabelled_owner;
    int overflow;
    int async_writer;                   /* S3(e): the capability is on ASYNC_WRITER_CAPABILITIES */
    int declared_emitter;               /* S3(f): the code is on DECLARED_EMITTERS or the G4 interprocedural report */
    pc_rr_verdict verdict;              /* S4: the router's verdict for (capability, code, declaration) */
} pc_rr_d2_facts;
const char *pc_rr_d2_evaluate(const pc_rr_d2_facts *f, const char **sub_reason);

#ifdef __cplusplus
}
#endif

#endif /* PC_REFUSAL_ROUTER_H */
