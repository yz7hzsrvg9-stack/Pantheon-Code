#include "PCEpistemicConsequenceCore.h"
#include "PCEvidenceIntegrityCore.h"   /* PCEILedgerStatusRetired: moved with the evidence-integrity decisions */
#include <string.h>
#include <stdlib.h>   /* RC582 SCIENTIFIC_POSITION: qsort, malloc */

static int PCECEquals(const char *a, const char *b)
{
    if (a == 0 || b == 0) return 0;
    return strcmp(a, b) == 0;
}

static int PCECNonEmpty(const char *a)
{
    return (a != 0 && a[0] != '\0');
}

/* ---- vocabularies ------------------------------------------------------- */

int PCECInterpretationEffectValid(const char *effect)
{
    return PCECEquals(effect, "SUPPORTS") || PCECEquals(effect, "CONTRADICTS") ||
           PCECEquals(effect, "NEUTRAL") || PCECEquals(effect, "UNEXPLAINED");
}

int PCECInterpretationRelevanceValid(const char *relevance)
{
    return PCECEquals(relevance, "CENTRAL") || PCECEquals(relevance, "MATERIAL") ||
           PCECEquals(relevance, "PERIPHERAL");
}

int PCECInterpretationCentralUnexplained(const char *effect, const char *relevance)
{
    return PCECEquals(effect, "UNEXPLAINED") && PCECEquals(relevance, "CENTRAL");
}

/* ---- hypothesis lifecycle ---------------------------------------------- */

int PCECMaturityRetired(PCEHypothesisMaturity maturity)
{
    return maturity == PCE_HYPOTHESIS_DISPROVED || maturity == PCE_HYPOTHESIS_SUPERSEDED;
}

pcec_hyp_check PCECHypothesisCreateCheck(PCEHypothesisMaturity maturity)
{
    /* SO-01 / F1 (A1: an unknown maturity is the only malformed one): a hypothesis may be recorded at any maturity the vocabulary
     * knows, so the model can enter a hypothesis it already disproved or reopened.  SUPERSEDED alone stays out of creation: it names a
     * existing distinct successor and creation has no successor to name. */
    switch (maturity) {
    case PCE_HYPOTHESIS_SUPERSEDED: return PCEC_HYP_CREATE_MATURITY_INVALID;
    default: break;
    }
    if (maturity == PCE_HYPOTHESIS_PROVISIONAL || maturity == PCE_HYPOTHESIS_TESTABLE || maturity == PCE_HYPOTHESIS_ACTIVE ||
        maturity == PCE_HYPOTHESIS_DISFAVOURED || maturity == PCE_HYPOTHESIS_DISPROVED || maturity == PCE_HYPOTHESIS_REOPENED)
        return PCEC_HYP_OK;
    return PCEC_HYP_CREATE_MATURITY_INVALID;
}

pcec_hyp_check PCECHypothesisTransitionCheck(const pcec_hyp_transition *in)
{
    if (in == 0) return PCEC_HYP_CREATE_MATURITY_INVALID;   /* no transition to judge: never admissible */
    /* DESIGN-02 (P2-4): lifecycle SHAPE only (A1).  SUPERSEDED names an existing distinct successor.  SO-01 / F1: REOPENED no
     * longer requires a prior retirement; the host records the stated maturity (and the implicit-reopen marker where history shows a
     * retirement).  No evidence-novelty or contrary-polarity judgement: whether evidence disproves, supersedes or reopens the model's
     * hypothesis is her scientific call.  A3 R3 (bookkeeping): revising a retired hypothesis to anything but REOPENED is no
     * longer refused -- the host records the implicit REOPENED step (PCECHypothesisImplicitReopen) and the requested change
     * is then judged as from a reopened (live) hypothesis.  (Was the retired "hypothesis retired requires reopen" refusal.) */
    if (in->next == PCE_HYPOTHESIS_REOPENED) return PCEC_HYP_OK;
    if (in->next == PCE_HYPOTHESIS_SUPERSEDED && !in->successor_valid) return PCEC_HYP_SUPERSESSION_SUCCESSOR_REQUIRED;
    return PCEC_HYP_OK;
}


int PCECHypothesisImplicitReopen(PCEHypothesisMaturity prior, PCEHypothesisMaturity next)
{
    return PCECMaturityRetired(prior) && next != PCE_HYPOTHESIS_REOPENED;
}

const char *PCECLedgerStatusForMaturity(PCEHypothesisMaturity maturity)
{
    if (maturity == PCE_HYPOTHESIS_DISPROVED) return "DISPROVED";
    if (maturity == PCE_HYPOTHESIS_SUPERSEDED) return "SUPERSEDED";
    if (maturity == PCE_HYPOTHESIS_REOPENED) return "REOPENED";
    return "HYPOTHESIS";
}

pcec_projection_step PCECLedgerProjectionStep(const char *ledger_status, const char *projected_status)
{
    if (!PCECNonEmpty(ledger_status) || !PCECNonEmpty(projected_status)) return PCEC_PROJECTION_ILLEGAL;
    if (PCECEquals(ledger_status, projected_status)) return PCEC_PROJECTION_CONSISTENT;
    if (PCECEquals(projected_status, "HYPOTHESIS")) {
        /* A live projection agrees with every non-retired ledger strength
         * (support-collapse UNKNOWN, model-asserted SUPPORTED/VERIFIED, or a
         * REOPENED item still under review).  Retired ledger state can reach a
         * live projection only through REOPENED. */
        return PCEILedgerStatusRetired(ledger_status) ? PCEC_PROJECTION_ILLEGAL : PCEC_PROJECTION_CONSISTENT;
    }
    /* SO-01 / F1: a REOPENED maturity over a ledger item that was never retired is already live in the ledger: nothing to write
     * (the ledger cannot, and need not, record a reopening of something never closed).  Over a retired item it is one transition.
     * DISPROVED / SUPERSEDED are reachable only from a non-retired state. */
    if (PCECEquals(projected_status, "REOPENED"))
        return PCEILedgerStatusRetired(ledger_status) ? PCEC_PROJECTION_TRANSITION : PCEC_PROJECTION_CONSISTENT;
    return PCEILedgerStatusRetired(ledger_status) ? PCEC_PROJECTION_ILLEGAL : PCEC_PROJECTION_TRANSITION;
}

/* ---- gap claim class ----------------------------------------------------- */

int PCECGapClaimClassValid(const char *claim_class)
{
    return PCECEquals(claim_class, "GENERAL") || PCECEquals(claim_class, "BOUNDED_NEGATIVE");
}

/* ---- RC582 SCIENTIFIC_POSITION ------------------------------------------ */
const char *PCECPositionChangeName(pcec_position_change change)
{
    if (change == PCEC_POSITION_UNCHANGED) return "UNCHANGED";
    if (change == PCEC_POSITION_CHANGED) return "CHANGED";
    if (change == PCEC_POSITION_ADVANCED) return "ADVANCED";
    return "UNKNOWN";
}

pcec_position_change PCECInterpretationPositionChange(const char *effect, const char *relevance,
                                                      const char *superseded_effect, const char *superseded_relevance)
{
    if (!PCECInterpretationEffectValid(effect)) return PCEC_POSITION_ADVANCED;
    /* the same verdict re-recorded on the same pair changes nothing */
    if (superseded_effect != 0 && PCECEquals(effect, superseded_effect) &&
        relevance != 0 && superseded_relevance != 0 && PCECInterpretationRelevanceValid(relevance) &&
        PCECEquals(relevance, superseded_relevance))
        return PCEC_POSITION_UNCHANGED;
    if (!PCECEquals(effect, "NEUTRAL")) return PCEC_POSITION_ADVANCED;
    /* a NEUTRAL that replaces an earlier SUPPORTS / CONTRADICTS / UNEXPLAINED verdict withdraws it: a change */
    if (superseded_effect != 0 && superseded_effect[0] != '\0' && !PCECEquals(superseded_effect, "NEUTRAL"))
        return PCEC_POSITION_ADVANCED;
    return PCEC_POSITION_UNCHANGED;
}

static int PCECPartCompare(const void *a, const void *b)
{
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static const char **PCECSortedParts(const char *const *parts, unsigned count)
{
    const char **copy;
    unsigned i;
    copy = (const char **)malloc((count > 0U ? count : 1U) * sizeof(const char *));
    if (copy == 0) return 0;
    for (i = 0U; i < count; i++) copy[i] = parts[i];
    if (count > 1U) qsort(copy, count, sizeof(const char *), PCECPartCompare);
    return copy;
}

pcec_position_change PCECRecordPositionChange(int prior_exists, int impact_changes_hypotheses,
                                              const char *const *prior_parts, unsigned prior_count,
                                              const char *const *parts, unsigned count)
{
    const char **a, **b;
    unsigned i;
    pcec_position_change change = PCEC_POSITION_UNCHANGED;
    if ((size_t)count>((size_t)-1)/sizeof(const char *) || (prior_exists && (size_t)prior_count>((size_t)-1)/sizeof(const char *))) return PCEC_POSITION_UNKNOWN;
    if (count > 0U && parts == 0) return PCEC_POSITION_UNKNOWN;
    for (i = 0U; i < count; i++) if (parts[i] == 0) return PCEC_POSITION_UNKNOWN;
    if (!prior_exists) return PCEC_POSITION_ADVANCED;
    if (prior_count > 0U && prior_parts == 0) return PCEC_POSITION_UNKNOWN;
    for (i = 0U; i < prior_count; i++) if (prior_parts[i] == 0) return PCEC_POSITION_UNKNOWN;
    if (impact_changes_hypotheses || prior_count != count) return PCEC_POSITION_ADVANCED;
    a = PCECSortedParts(prior_parts, prior_count);
    b = PCECSortedParts(parts, count);
    if (a == 0 || b == 0) { free(a); free(b); return PCEC_POSITION_UNKNOWN; }
    for (i = 0U; i < count; i++)
        if (strcmp(a[i], b[i]) != 0) { change = PCEC_POSITION_ADVANCED; break; }
    free(a); free(b);
    return change;
}
