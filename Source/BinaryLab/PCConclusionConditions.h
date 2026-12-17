/*
 * PCConclusionConditions.h -- A6 conclusion owner: the bounded assignment-accounting conditions (portable C89).
 *
 * Authority: CHARTER-4-NOV-2026.md, authority table row A6 ("Conclusion integrity and bounded assignment accounting") and the
 * paragraph "A6 has a deliberately narrow contract":
 *   "For an unqualified claim that the commissioned assignment is complete, A6 may additionally withhold that designation only when:
 *    1. an explicit user-required deliverable has no attributable result, demonstrated successful-alternative fulfilment under the rule
 *       below, or authenticated user-authorised scope change;
 *    2. the model explicitly acknowledges an unresolved question within the scope it nevertheless claims to have exhaustively completed; or
 *    3. a claimed performed action, evidence coverage or result is contradicted by its canonical owner's retained facts."
 * Charter, "Host completion consistency comes first": an accepted terminal receipt is published as terminal; a legitimately incomplete
 * claim returns "a truthful nonterminal finding with the actual named unmet requirement".  Charter A6 first paragraph: "A valid bounded
 * finding may be recorded while the assignment remains unfinished; an intermediate finding does not itself terminate the run."
 * Blueprint S5 (T10 conclusion): "split intermediate finding from terminal declaration ... One owner validates citations and terminal
 * proposals."
 *
 * This module decides ONLY execution-integrity / accounting questions from facts the Binary Lab conclusion owner reads from its own
 * retained records.  It is not a scientific judgement: it never reads, grades or infers scientific relevance, sufficiency or
 * persuasiveness (Charter: "It may not grade scientific persuasiveness, prescribe experiments or demand a minimum evidence count").
 * Citation identity / authenticity / currentness / role admissibility (A2, A6 first duty) stay where they are in the owner.
 *
 * Interpretation (documented, see AGENT-REPORT-I.md): the "unqualified assignment-completion claim" is a terminal designation of the
 * outcome RESTORED (internal COMPLETED).  CANNOT_BE_DONE and NOT_AT_THIS_TIME are the Charter's honest dispositions (evidence-supported
 * negative resolution; honest inconclusive with limitations disclosed) and "remain valid without an unqualified claim that the original
 * objective was fulfilled"; a nonterminal finding of any outcome claims nothing. Condition 3 evaluates explicit structured claims
 * against attributable owner facts; it does not classify ordinary prose.
 *
 * UNVERIFIED on the native toolchain; the C is executed on Linux (QUALIFICATION/c/test_pc_conclusion_conditions.c).
 */
#ifndef PC_CONCLUSION_CONDITIONS_H
#define PC_CONCLUSION_CONDITIONS_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PC_CC_MAX_DELIVERABLES 32
#define PC_CC_MAX_ADMITTED_ITEMS 2048U
#define PC_CC_MAX_RECORD_BYTES (48U * 1024U * 1024U)
#define PC_CC_MAX_RETAINED_CONDITIONS (3U * PC_CC_MAX_ADMITTED_ITEMS + 3U)
#define PC_CC_ID_MAX 96
#define PC_CC_MAX_FINDINGS (PC_CC_MAX_DELIVERABLES * 2 + PC_CC_MAX_CLAIMS + 1)

typedef enum {
    PC_CC_OUTCOME_UNKNOWN = 0,   /* anything unrecognised: never treated as a completion claim, never accepted by the owner */
    PC_CC_OUTCOME_RESTORED,
    PC_CC_OUTCOME_CANNOT_BE_DONE,
    PC_CC_OUTCOME_NOT_AT_THIS_TIME
} pc_cc_outcome;

/* Exact owner vocabulary (the tool enum); NULL / anything else -> UNKNOWN. */
pc_cc_outcome pc_cc_outcome_from_name(const char *name);

/* Tri-state owner fact.  Zero-initialised memory is UNAVAILABLE on purpose. */
typedef enum {
    PC_CC_UNAVAILABLE = 0,   /* the owner could not be read, or retains no record that could decide it: NOT a verdict */
    PC_CC_TRUE,              /* verified true from the owner's retained facts */
    PC_CC_FALSE              /* verified false from the owner's retained facts */
} pc_cc_tri;

/* State of the OPTIONAL deliverable projection (Charter: no compulsory deliverable-registration ritual; absence of host-preferred metadata is
 * neither a verified empty list nor a reason to withhold).  Zero value = UNREADABLE (an unknown is never read as "none"). */
typedef enum { PC_CC_PROJECTION_UNREADABLE = 0, PC_CC_PROJECTION_PRESENT, PC_CC_PROJECTION_ABSENT } pc_cc_projection;

/* One explicit user-required deliverable and the owner's retained facts about it (Charter A6 condition 1). */
typedef struct {
    char id[PC_CC_ID_MAX];
    pc_cc_tri attributable_result;      /* the owner holds an attributable result for it (a hash-verified PASS user test of a candidate) */
    pc_cc_tri successful_alternative;   /* a demonstrated successful-alternative fulfilment is retained (see AGENT-REPORT-J: same owner record) */
    pc_cc_tri authorised_scope_change;  /* an authenticated user-authorised scope change is retained (lineage owner S1 revisions) */
} pc_cc_deliverable;

/* Condition 3: one explicitly identifiable claim the conclusion carries (a cited evidence id) and what its canonical owner's retained
 * facts say about it.  consistent: TRUE = the owner's facts agree, FALSE = they POSITIVELY contradict the claim, UNAVAILABLE = unread. */
typedef enum { PC_CC_CLAIM_ACTION = 1, PC_CC_CLAIM_COVERAGE, PC_CC_CLAIM_RESULT } pc_cc_claim_kind;
typedef struct {
    char id[PC_CC_ID_MAX];              /* the cited evidence id */
    pc_cc_claim_kind kind;
    pc_cc_tri consistent;
} pc_cc_claim;
#define PC_CC_MAX_CLAIMS 64

typedef struct {
    pc_cc_outcome outcome;
    int terminal_requested;                       /* the model's explicit `terminal` designation (the owner resolves its documented default) */
    unsigned int open_question_count;             /* questions the model itself listed as left open (Charter condition 2: explicit acknowledgement) */
    const pc_cc_deliverable *deliverables;        /* the task's explicit user-required deliverables; may be NULL iff n_deliverables == 0 */
    size_t n_deliverables;
    int deliverable_facts_ok;                     /* 0 when the deliverable LIST itself is malformed (host fault, nothing recorded); an unreadable
                                                   * per-deliverable fact is expressed as PC_CC_UNAVAILABLE instead */
    pc_cc_projection projection_state;            /* the OPTIONAL deliverable projection (user_required_deliverables): PRESENT = it was read (an empty
                                                   * array is verified "none"); ABSENT = intent readable, key not present: condition 1 over the
                                                   * projection is NOT APPLICABLE (neither verified-empty nor a reason to withhold); UNREADABLE (the
                                                   * zero value) = intent/lineage damaged or lease/lookup failure: a host defect / unavailable fact, so
                                                   * unqualified completion is NOT_PROVEN naming projection_dependency.  Owner-tracked explicit
                                                   * requirements are listed in `deliverables` whatever the projection state. */
    char projection_dependency[48];               /* UNREADABLE only: the actual missing dependency (empty = "deliverable_projection") */
    const pc_cc_claim *claims;                    /* condition 3 claims; may be NULL iff n_claims == 0 */
    size_t n_claims;
    int open_question_scope_unavailable;           /* an explicitly requested question scope could not be matched to retained commission facts */
} pc_cc_facts;

typedef enum {
    PC_CC_A6_1_USER_DELIVERABLE_UNMET = 1,        /* Charter A6 condition 1; subject = the deliverable id */
    PC_CC_A6_2_ACKNOWLEDGED_UNRESOLVED_QUESTION,  /* Charter A6 condition 2; subject = the number of acknowledged open questions */
    PC_CC_A6_3_CLAIM_CONTRADICTED                 /* Charter A6 condition 3; subject = the cited evidence id; detail = claim kind */
} pc_cc_condition;

/* Why a finding is in the verdict: ESTABLISHED = the owner's verified facts decide it (contradiction / verified unmet / acknowledged);
 * MISSING_DEPENDENCY = the named owner fact is unavailable, so completion is not proven (never a scientific objection). */
typedef enum { PC_CC_BASIS_ESTABLISHED = 1, PC_CC_BASIS_MISSING_DEPENDENCY } pc_cc_basis;

typedef struct {
    pc_cc_condition condition;
    pc_cc_basis basis;
    char subject[PC_CC_ID_MAX];
    char dependency[48];       /* MISSING_DEPENDENCY only: the owner fact that could not be verified (e.g. "attributable_result") */
    pc_cc_claim_kind claim_kind;   /* condition 3 only */
} pc_cc_finding;

typedef enum {
    PC_CC_NOT_REQUESTED = 0,   /* the model designated a nonterminal finding: recorded, pointer not moved, nothing claimed */
    PC_CC_ACCEPTED,            /* terminal designation accepted: the owner moves the conclusion pointer */
    PC_CC_WITHHELD,            /* unqualified completion claim conflicts with A6 condition(s) on established facts: finding recorded, no pointer */
    PC_CC_NOT_PROVEN           /* no established conflict, but a named owner fact is unavailable: accounting is unknown */
} pc_cc_designation;

typedef struct {
    pc_cc_designation designation;
    int completion_claim;                         /* 1 when the designation was an unqualified completion claim (terminal RESTORED) */
    pc_cc_projection projection_state;            /* copied from the facts when completion_claim (else UNREADABLE/0 = not evaluated) */
    size_t n_findings;                            /* ALL independently determinable discrepancies together (Charter "A challenge identifies all ...") */
    pc_cc_finding findings[PC_CC_MAX_FINDINGS];
} pc_cc_verdict;

/* 0 = verdict filled; -1 = facts malformed (NULL, outcome UNKNOWN, deliverable_facts_ok == 0, n_deliverables or n_claims above the
 * bound, a NULL array with n > 0, an empty or unterminated id, a claim kind out of range).  The owner reports -1 as a host fault and
 * records nothing.  An UNAVAILABLE fact is never -1: it yields a NOT_PROVEN finding naming the dependency. */
int pc_cc_evaluate(const pc_cc_facts *facts, pc_cc_verdict *verdict);

const char *pc_cc_condition_name(pc_cc_condition c);          /* "A6.1_USER_DELIVERABLE_UNMET" ... */
const char *pc_cc_designation_name(pc_cc_designation d);      /* "NOT_REQUESTED" | "ACCEPTED" | "WITHHELD" | "NOT_PROVEN" */
const char *pc_cc_basis_name(pc_cc_basis b);                  /* "ESTABLISHED" | "MISSING_DEPENDENCY" */
const char *pc_cc_claim_kind_name(pc_cc_claim_kind k);        /* "ACTION" | "COVERAGE" | "RESULT" */

/* ---- owner-fact readers (portable C decisions over records the Objective-C owner reads; the owner only gathers, this decides) ---- */

/* One user-test request record of the investigation (the UserTestRequests plists), as the owner read it. */
typedef struct {
    char request_id[PC_CC_ID_MAX];
    char deliverable_id[PC_CC_ID_MAX];
    char candidate_sha[72];
    char scope_id[PC_CC_ID_MAX];   /* the scope the retained test demonstrates against (its test contract identifier; empty = none retained) */
    int readable;               /* 0: the plist could not be read exactly (its binding is unknown) */
    int result_recorded;        /* state == RESULT_RECORDED */
    int pass;                   /* outcome == PASS */
    int non_diagnostic;         /* INCONCLUSIVE, BLOCKED or CANNOT_SUPPLY: no positive or negative test result */
    int has_time;               /* resultRecordedAt present */
    double recorded_at;         /* seconds since a fixed epoch */
    int has_authority_ordinal;
    unsigned long long authority_ordinal;
    pc_cc_tri hash_verified;    /* the retained candidate file hashes to candidate_sha: TRUE; hashes differently: FALSE; absent/unreadable: UNAVAILABLE */
} pc_cc_utest_record;

/* Existing USER_TEST evidence order decides chronology. Missing or tied authority ordinals on
 * conflicting potentially newest results are UNAVAILABLE; equivalent results do not require an ordering. listing_ok = 0 (the directory
 * could not be enumerated) -> UNAVAILABLE; any unreadable record -> UNAVAILABLE
 * (it might be the newest).  Newest PASS with verified hash -> TRUE; PASS whose bytes now hash differently -> FALSE; PASS with an
 * unverifiable hash -> UNAVAILABLE; newest FAIL, or no decisive result at all -> FALSE. Non-diagnostic outcomes do not erase a prior result. */
/* With an explicitly commissioned test-contract scope, results in other known contracts do not decide this deliverable.
 * A potentially relevant result whose contract is missing is unavailable rather than silently ignored. */
pc_cc_tri pc_cc_user_test_result_for_scope(const pc_cc_utest_record *records, size_t n, int listing_ok, const char *deliverable_id, const char *scope_id);


/* Is there a decisive non-PASS recorded LATER for the same candidate and retained test contract? Distinct known contracts are not
 * automatically contradictions. UNAVAILABLE covers missing scope for a potentially relevant result, unreadable authority or ordering. */
pc_cc_tri pc_cc_later_nonpass_for_candidate(const pc_cc_utest_record *records, size_t n, int listing_ok, const char *request_id);

/* A6.3 RESULT claim: a cited USER_TEST evidence that says PASS, against the user-test owner's own record of that request. */
typedef struct {
    int evidence_readable;      /* authenticated report is bound to the named owner request */
    int evidence_pass;          /* the attributable report says PASS */
    int evidence_outcome_known; /* the report names a recognised outcome */
    char evidence_candidate_sha[72]; /* canonical lower-case 64-hex digest, or empty when unknown */
    int record_found;           /* the owner's request record was read (0 = absent or unreadable) */
    int record_pass;            /* the owner's recorded outcome is PASS */
    int record_outcome_known;   /* the owner has a recognised recorded outcome */
    char record_candidate_sha[72];   /* canonical lower-case 64-hex digest, or empty when unknown */
    pc_cc_tri later_nonpass_same_candidate;   /* a LATER decisive non-PASS result for the same candidate hash exists: TRUE; none: FALSE; unknown: UNAVAILABLE */
    pc_cc_tri hash_verified;
} pc_cc_result_claim_facts;
pc_cc_tri pc_cc_result_claim_consistent(const pc_cc_result_claim_facts *f);

/* A6.3 ACTION claim: a cited tool-result evidence against the action's own retained result (ok / not ok). */
typedef struct { int evidence_readable; int ok_known; int ok; } pc_cc_action_claim_facts;
pc_cc_tri pc_cc_action_claim_consistent(const pc_cc_action_claim_facts *f);

/* A6.3 COVERAGE claim: a cited SEARCH_COVERAGE evidence against its own retained coverage disposition. */
typedef struct { int evidence_readable; int disposition_known; int complete_for_declared_corpus; } pc_cc_coverage_claim_facts;
pc_cc_tri pc_cc_coverage_claim_consistent(const pc_cc_coverage_claim_facts *f);

/* Scope change: the lineage owner's S1 intent revisions.  Revision 1 is the commission itself; an amendment is a COHERENT revision > 1.
 * Each amendment entry names a deliverable and carries a non-empty user-authority reference.  intent_readable = 0 (damaged / missing
 * store) -> UNAVAILABLE. The latest authenticated full exclusion or replacement
 * closes it; a reduction leaves remaining work. */
typedef struct {
    char deliverable_id[PC_CC_ID_MAX];
    int authority_ref_present;
    int disposition_ok;         /* 0 invalid, 1 fully excluded/replaced, 2 reduced, 3 disposition unavailable */
} pc_cc_scope_entry;
pc_cc_tri pc_cc_scope_change_fact(int intent_readable, unsigned long revision, const pc_cc_scope_entry *entries, size_t n, const char *deliverable_id);

/* Optional, non-compulsory supersession declaration retained with the conclusion record: the model (or the user) explicitly declares that the
 * demonstrated outcome of user-test request `request_id` fulfils / supersedes the named deliverable `deliverable_id`.  Nothing is required to
 * declare one; absent declarations simply leave the other condition-1 facts to decide. */
typedef struct { char deliverable_id[PC_CC_ID_MAX]; char request_id[PC_CC_ID_MAX]; } pc_cc_supersession_decl;

/* Condition 1 successful-alternative fact for one deliverable, verified (never taken on the model's word) against the user-test owner's retained
 * demonstrated outcome and scope: a declaration counts only when the named request is RESULT_RECORDED PASS with a hash-verified candidate, no
 * later decisive non-PASS for that candidate, AND the request's retained scope equals the deliverable's COMMISSIONED scope (`commissioned_scope`; NULL or
 * empty = the commission records none, so nothing can match).  A promising workaround (no demonstrated outcome, or a different scope) is FALSE.
 * No declaration for the deliverable -> FALSE (verified none).  Declared but the commissioned scope is unreadable (scope_readable == 0), the
 * request listing failed, a record is unreadable, or a hash/later-result fact is unavailable (and nothing satisfied) -> UNAVAILABLE. */
pc_cc_tri pc_cc_supersession_fact(const pc_cc_utest_record *records, size_t n, int listing_ok,
    const pc_cc_supersession_decl *decls, size_t n_decls, const char *deliverable_id, const char *commissioned_scope, int scope_readable);

/* Neutral receipt note when the projection is ABSENT for a completion claim; "" otherwise. */
const char *pc_cc_projection_note(const pc_cc_verdict *verdict);

/* The named unmet requirement text for a WITHHELD or NOT_PROVEN verdict (what the model is told; deterministic; states the factual basis and the
 * recoverable routes, never a scientific instruction).  Returns the length written, or 0 if it does not fit / verdict is not WITHHELD. */
size_t pc_cc_withheld_text(const pc_cc_verdict *verdict, char *out, size_t cap);

#ifdef __cplusplus
}
#endif
#endif
