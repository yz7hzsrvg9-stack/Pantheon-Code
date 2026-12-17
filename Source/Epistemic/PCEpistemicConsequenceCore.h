#ifndef PC_EPISTEMIC_CONSEQUENCE_CORE_H
#define PC_EPISTEMIC_CONSEQUENCE_CORE_H

/*
 * G5C7 investigative-reasoning consequence core.
 *
 * Portable C (GCC 4.0 / C89 safe).  No I/O, no clocks, no prose authority.
 * Each function is the single canonical decision for one repaired rule; the
 * Objective-C owners (Epistemic Record Store, Epistemic Ledger, Binary Lab
 * Manager, Reconstruction Manager, Tool Executor) gather deterministic host
 * facts, call the decision here and apply its verdict.  No owner carries a
 * second copy of any rule below.
 */

/* Gate 1 (Stage 2d): the maturity vocabulary moved here from the deleted PCEpistemicDisciplineCore.h (verbatim). */
typedef enum PCEHypothesisMaturity {
    PCE_HYPOTHESIS_PROVISIONAL = 0,
    PCE_HYPOTHESIS_TESTABLE = 1,
    PCE_HYPOTHESIS_ACTIVE = 2,
    PCE_HYPOTHESIS_DISFAVOURED = 3,
    PCE_HYPOTHESIS_SUPERSEDED = 4,
    PCE_HYPOTHESIS_DISPROVED = 5,
    PCE_HYPOTHESIS_REOPENED = 6
} PCEHypothesisMaturity;

#ifdef __cplusplus
extern "C" {
#endif

/* ---- interpretation and relation vocabularies (D4/D5/D13) -------------- */
int PCECInterpretationEffectValid(const char *effect);       /* SUPPORTS CONTRADICTS NEUTRAL UNEXPLAINED */
int PCECInterpretationRelevanceValid(const char *relevance); /* CENTRAL MATERIAL PERIPHERAL */
int PCECInterpretationCentralUnexplained(const char *effect, const char *relevance);

/* Rev6 V9 (W3G2-05 / W4ORCH-08, M10 clean retirement): the terminal consequence mask (the retired closure rule's "blocks
 * COMPLETED / BLOCKED / INCONCLUSIVE" decision), the prediction-refutation and relation-kind predicates that only fed it, the
 * ordinal-recency comparison of the retired whole-route exhaustion authority and the accounted-work discharge predicate are
 * deleted: no production code called them, and they are not to be wired up again (A6 replaces the closure rule). */

/* ---- hypothesis lifecycle (D2/D3) and ledger projection (D1) ----------- */
typedef enum {
    PCEC_HYP_OK = 0,
    PCEC_HYP_CREATE_MATURITY_INVALID,
    /* A3 R3: the former "retired changes only by REOPENED" decision is gone (the host records the implicit REOPENED).
       SO-01 / F1: the "REOPENED requires a prior retirement" decision is gone too. */
    PCEC_HYP_SUPERSESSION_SUCCESSOR_REQUIRED
} pcec_hyp_check;

typedef struct {
    PCEHypothesisMaturity prior;
    PCEHypothesisMaturity next;
    int successor_valid;                      /* existing, distinct successor HYP */
    /* DESIGN-02 (SONNET-04r2 P2-4): the post-baseline novelty, contrary-polarity, retiring-evidence and absent-at-retirement
     * flags are gone with the gates they fed.  A hypothesis is the model's notebook record: DISPROVED / SUPERSEDED / REOPENED are its
     * dispositions, admitted on A1 lifecycle shape plus A2 citation validation (refs exist and are current, checked by the
     * record store); Pantheon does not judge whether her evidence is new enough or contrary enough. */
} pcec_hyp_transition;

pcec_hyp_check PCECHypothesisCreateCheck(PCEHypothesisMaturity maturity);
pcec_hyp_check PCECHypothesisTransitionCheck(const pcec_hyp_transition *in);
/* A3 R3: 1 when revising `prior` to `next` passes through a host-recorded implicit REOPENED (a retired hypothesis revised to any
 * maturity other than REOPENED). */
int PCECHypothesisImplicitReopen(PCEHypothesisMaturity prior, PCEHypothesisMaturity next);
int PCECMaturityRetired(PCEHypothesisMaturity maturity);

/* Ledger status a HYP maturity projects to: HYPOTHESIS, DISPROVED, SUPERSEDED or REOPENED. */
const char *PCECLedgerStatusForMaturity(PCEHypothesisMaturity maturity);
typedef enum {
    PCEC_PROJECTION_CONSISTENT = 0,   /* nothing to write */
    PCEC_PROJECTION_TRANSITION = 1,   /* a single ledger transition reaches the projection */
    PCEC_PROJECTION_ILLEGAL = 2       /* the ledger cannot reach it in one legal step: host defect */
} pcec_projection_step;
pcec_projection_step PCECLedgerProjectionStep(const char *ledger_status, const char *projected_status);

/* ---- frozen gap claim class (GAP-EFE promotion prerequisite) ----------- */
/* The one closed claim-class vocabulary of an ordinary evidence gap:
 * GENERAL or BOUNDED_NEGATIVE, exactly. */
int PCECGapClaimClassValid(const char *claim_class);

/* ---- RC582 SCIENTIFIC_POSITION (false-progress accounting) --------------
 * Does a committed epistemic record change the investigation's scientific
 * position?  The Epistemic Record Store (the owner of that position) declares
 * the verdict on the result it returns, under PCEC_POSITION_CHANGE_KEY, and
 * never stores it in the record.  Liveness (C01 J11) counts only an ADVANCED
 * commit as durable progress; a CHANGED commit can disclose a removed claim
 * without claiming progress, and an UNCHANGED commit is still retained as new
 * information. Neither resets the progress accounting (drift,
 * repetition).  Field defect: AGENTTASK-A44CAC78DCACF072, three hours of
 * NEUTRAL interpretations and reconciliations that changed no hypothesis, open
 * question or frontier, each of which reset the drift reminder, so the model was
 * never told she had stopped advancing. */
#define PCEC_POSITION_CHANGE_KEY "scientificPositionChange"
typedef enum {
    PCEC_POSITION_UNCHANGED = 0,
    PCEC_POSITION_ADVANCED = 1,
    PCEC_POSITION_CHANGED = 2,
    PCEC_POSITION_UNKNOWN = 3 /* ephemeral comparison failure; never a retained position */
} pcec_position_change;
const char *PCECPositionChangeName(pcec_position_change change);   /* "UNCHANGED" / "ADVANCED" / "CHANGED" / "UNKNOWN" */
/* An interpretation advances the position unless (a) its effect is NEUTRAL and
 * it replaces no non-NEUTRAL verdict on the same (evidence, framework) pair, or
 * (b) it repeats exactly the verdict it replaces (same effect AND relevance on
 * that pair: re-recording a verdict changes nothing; independent review R10-2).
 * superseded_effect / superseded_relevance: the latest earlier interpretation
 * of that pair, NULL or "" when there is none.  Anything outside the closed
 * effect vocabulary is ADVANCED (never weaker on bad input). */
pcec_position_change PCECInterpretationPositionChange(const char *effect, const char *relevance,
                                                      const char *superseded_effect, const char *superseded_relevance);
/* A reconciliation or breadth record advances the position when there is no
 * prior record, when impact_changes_hypotheses is set, or when its canonical
 * position parts differ from the prior record's as a multiset (order never
 * matters).  For a reconciliation the record store sets
 * impact_changes_hypotheses only for a NEW hypothesis claim, one the prior
 * reconciliation did not already make (independent review R10-1).  The owner builds the parts from the scientific fields only:
 * never record identifiers, evidence references, timestamps or prose.  A NULL
 * part or an allocation failure returns UNKNOWN. */
pcec_position_change PCECRecordPositionChange(int prior_exists, int impact_changes_hypotheses,
                                              const char *const *prior_parts, unsigned prior_count,
                                              const char *const *parts, unsigned count);

#ifdef __cplusplus
}
#endif

#endif
