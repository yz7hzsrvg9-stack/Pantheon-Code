#ifndef PC_EVIDENCE_INTEGRITY_CORE_H
#define PC_EVIDENCE_INTEGRITY_CORE_H

/*
 * PCEvidenceIntegrityCore.h -- the evidence owner's portable decision core (Charter authority A2, with the A6 revalidation
 * predicate and the A5 declaration-minting predicate).
 *
 * RE-HOMED (Charter "What is removed": "Evidence-integrity rules found embedded in the closure code are moved, not deleted"; savepoint 2.4, blueprint S5).
 * These decisions were declared in the retired-by-Charter PCEpistemicConsequenceCore.h / PCEpistemicDisciplineCore.h next to the
 * epistemic orchestrator's management rules.  They are enforcement (evidence authenticity, currentness, provenance admissibility),
 * so they survive under the owners that call them: PCEpistemicLedger (proof reuse, recency, dependency staleness), the Binary Lab
 * managers and executor (pair identity, host-observation admissibility, negative-claim currency, reconstruction premises).
 * Names are unchanged except the prefix (PCEC -> PCEI, pcec_ -> pcei_).  Bodies are moved verbatim.
 *
 * Portable C (GCC 4.0 / C89 safe).  No I/O, no clocks, no prose authority.
 */

#ifdef __cplusplus
extern "C" {
#endif

/* Ledger status of a retired hypothesis (DISPROVED or SUPERSEDED): shared by the dependency-staleness rule below and by the
 * orchestrator's record-lifecycle projection. */
int PCEILedgerStatusRetired(const char *ledger_status);

/* ---- verdicts and predictions (hypothesis_predictions; D3/D4/D5) ------- */
typedef enum {
    PCEI_VERDICT_NONE = 0,
    PCEI_VERDICT_AFFIRM = 1,
    PCEI_VERDICT_FALSIFY = 2
} pcei_verdict;

/* "AFFIRM"/"FALSIFY" exactly (already upper-cased by the caller); else NONE. */
pcei_verdict PCEIVerdictFromString(const char *value);
const char *PCEIVerdictName(pcei_verdict verdict);
/* Resolution-basis disposition -> host verdict.  QUESTION_ANSWERED affirms,
 * QUESTION_FALSIFIED falsifies; DISPOSITIVE_EVIDENCE carries the verdict of its
 * host-minted assertion (assertion_verdict); every other disposition, including
 * NONDISCRIMINATING_EVIDENCE, settles nothing. */
pcei_verdict PCEIResolvedVerdictForDisposition(const char *disposition, pcei_verdict assertion_verdict);

/* ---- dependency staleness (D13) ---------------------------------------- */
int PCEIDependencyStatusStale(const char *ledger_status);

/* ---- ordinal recency (D12) --------------------------------------------- */
/* Index of the unique maximum ordinal, or -1.  Any absent ordinal or a tie at
 * the maximum fails closed (-1; *ambiguous set to 1). */
int PCEISelectLatestOrdinal(const unsigned int *ordinals, const int *present, unsigned int count, int *ambiguous);

/* ---- negative-claim currency (D7) -------------------------------------- */
int PCEINegativeClaimFrontierCurrent(const char *qualified_signature, const char *live_signature);

/* ---- canonical pair order (D9) ----------------------------------------- */
/* 1 when (left,right) is already canonical (left <= right bytewise). */

/* ---- G5C12 N-1: immutable evidence-proof reuse (Epistemic Ledger replay) --
 * The Ledger re-proves authority from append-only history at every authority
 * boundary.  Evidence records and their objects are immutable once written, so
 * a completed proof of one record (plist schema + investigation binding +
 * evidence-object SHA-256 and size) may be reused inside the same Ledger
 * instance only while BOTH files still have exactly the identity they had when
 * the proof ran.  The owner (Objective-C) observes identities with lstat and
 * supplies them here; this core owns the two decisions.  No I/O, no clock: the
 * proof start second is supplied by the owner. */
typedef struct {
    unsigned long long device;
    unsigned long long inode;
    unsigned long long size;
    unsigned long mode;                 /* full st_mode: type and permission bits */
    long long mtime_sec, mtime_nsec;
    long long ctime_sec, ctime_nsec;
} pcei_file_identity;

/* 1 when every field is equal (both non-NULL). */
int PCEIFileIdentityEqual(const pcei_file_identity *a, const pcei_file_identity *b);

/* A completed proof may be retained for reuse only when both files are regular
 * files whose last data/inode change (mtime and ctime, whole seconds) is
 * STRICTLY earlier than the second at which the proof began.  A file changed in
 * the same second as, or after, the start of the proof is never cached: on a
 * one-second-resolution filesystem (HFS+) a later same-second, same-size
 * rewrite would otherwise be indistinguishable from the proved bytes. */
int PCEIImmutableProofCacheable(const pcei_file_identity *record,
                                const pcei_file_identity *object,
                                long long proof_started_sec);

/* A retained proof is reused only when the Ledger holds no authority-read
 * failure and both files are currently observed with identities equal to the
 * retained ones.  Anything else (latched, unobservable, replaced, rewritten,
 * touched, re-permissioned) requires the full proof again. */
int PCEIImmutableProofReusable(int authority_read_failure_latched,
                               const pcei_file_identity *retained_record,
                               const pcei_file_identity *retained_object,
                               int record_observed, const pcei_file_identity *current_record,
                               int object_observed, const pcei_file_identity *current_object);

/* ---- G5C12 N-2: scientific recency order (Working State, latestEvidence) --
 * Retained identifiers are opaque: their lexical order has no temporal meaning.
 * Recency is the durable authority-store ordinal Pantheon stamps on each
 * new evidence record and each state transition (the store's high-water mark + 1
 * at write; G5C9 CD-16 makes it unique and crash-consistent).  Order:
 *   1. tier ascending (0 = dependency-relevant, 1 = other);
 *   2. ordinal descending (newer first; 0 = record predates G5C12, sorts last);
 *   3. updated/created time descending (durable record date, whole seconds);
 *   4. identifier ascending - a deterministic tie-break only, never recency.
 * Returns <0 when a precedes b, >0 when b precedes a, 0 only for equal keys. */
typedef struct {
    int tier;
    unsigned long long ordinal;
    double recorded_at;
    const char *identifier;
} pcei_recency_key;
int PCEIRecencyOrder(const pcei_recency_key *a, const pcei_recency_key *b);


/* RC583 P1: may a Pantheon-host observation support a Verification Basis bound to a GAP?  Local-first: the host is normally
 * the investigation's own subject, so a host observation is admissible unless the basis is EXPLICITLY about another
 * environment.  The environment is the GAP's frozen environment or, when that is blank (a derived GAP-AUTO gap is minted
 * with an empty environment), the environment the basis itself declares (target_observational_environment).  It is about
 * the host when it names the host's Mac OS X version as a whole token (e.g. "10.5.8"); blank everywhere = host-is-target.
 * hostVersion NULL/""/"unknown" with a non-blank environment fails closed.  isHostObservation 0: not decided here (1). */
/* Relation: 1 = exact matching or no target named; 2 = matching product family without the host patch version;
 * 0 = foreign/unknown host; -1 = target product version unresolved. Unrecognized prose is not an established match. */
int PCEHostObservationVersionRelation(int isHostObservation, const char *hostVersion, const char *gapEnvironment, const char *basisEnvironment);
/* Rev5 provenance L-3 / B-04: the architecture dimension (host architecture "powerpc" / "i386" against an architecture the GAP's or basis's
 * environment names).  Used beside PCEHostObservationAdmissible; both must hold. */
int PCEHostObservationArchitectureAdmissible(int isHostObservation, const char *hostArchitecture, const char *gapEnvironment, const char *basisEnvironment);
/* Rev6 V2 (provenance): the architecture this process is actually executing on, as the host-observation records state it:
 * "powerpc" for native PowerPC, "i386" for Intel, and "i386-rosetta" for a PowerPC build translated by Rosetta on an Intel Mac (the
 * compile-time __ppc__ alone said "powerpc" there, so a Rosetta run could qualify as PowerPC evidence).  "unknown" otherwise.  One
 * source for every host-provenance stamp (observation tools, crash envelopes, host-run capabilities). */
const char *PCEHostArchitectureName(void);

/* R-C2: the USER_DECLARED_UNAVAILABLE exemption authority is minted only by a host-captured human return whose typed
 * outcome is CANNOT_SUPPLY (never by a model call, never by a withdrawal). */
int PCEUserDeclaredUnavailableMintable(int hostCapturedHumanReturn, int outcomeCannotSupply, int modelWithdrawal);


/* ---- materiality-demotion citations (A2) -- moved verbatim from PCEpistemicDisciplineCore (Gate 1, Stage 2d; PCE -> PCEI) ----
 * A demotion_basis is a citation the model may supply; the rule validates the citation (A2) and preserves a retained one (append-only);
 * it never requires a basis and never decides whether the demotion itself is right. */
/* R-C4: a demotion basis, when the model supplies one, is a citation: a reason and at least one evidence reference, all current. */
int PCEIDemotionBasisAdmissible(int hasReason, unsigned int evidenceRefCount, int evidenceRefsAllCurrent);
/* Rev6 V9 (AQ-07 / AQ-07-GAPPATH): the ONE rule for a demotion_basis on every path that can demote materiality (strategic
 * frontier MATERIAL_CANDIDATE -> OPTIONAL_FUTURE, a material source class, a material evidence gap).  The demotion itself is
 * the model's materiality call and happens with or without a basis (Charter: no mandatory verification bases; records are
 * information).  A supplied basis is never dropped silently:
 *   a retained basis is carried (append-only), and a differing resubmission is recorded as a note;
 *   no retained basis, none supplied: nothing to record;
 *   supplied with no demotion: recorded as a note, never adopted as the demotion basis;
 *   supplied with a demotion: recorded when admissible (PCEIDemotionBasisAdmissible), refused (A1/A2) when not. */
#define PCEI_DEMOTION_BASIS_NONE   0U
#define PCEI_DEMOTION_BASIS_RECORD 1U
#define PCEI_DEMOTION_BASIS_CARRY  2U
#define PCEI_DEMOTION_BASIS_NOTE   4U
#define PCEI_DEMOTION_BASIS_REFUSE 8U
unsigned int PCEIDemotionBasisDispositionFor(int demoting, int priorBasisRetained, int basisSupplied, int suppliedBasisValid,
                                            int suppliedIdenticalToPrior);
#ifdef __cplusplus
}
#endif

#endif
