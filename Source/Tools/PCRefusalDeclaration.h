#import <Foundation/Foundation.h>
#include "PCRefusalProvenance.h"

/* G5C16 R3 / RD-6 (provenance A.1-A.3, amend-provenance §3.2): the one constructor of an emitter-declared refusal.
 *
 * Every refusal result dictionary carries the required fields
 *     ok = NO, code, error,
 *     provenance       "MODEL_INPUT" | "MODEL_CHOICE" | "ENVIRONMENT" | "HOST" | "UNKNOWN"
 *     disposition      NSNumber 1 | 2 | 3 | 4 | 6
 *     mutation         "NONE" | "ROLLED_BACK" | "DECLARED" | "UNKNOWN"
 *     mutation_records NSArray of record ids ([] for NONE and UNKNOWN)
 *     invariant        "NONE" unless provenance == HOST
 *     host_facts       {} unless provenance == HOST
 *     emitter          the owner vocabulary of the guards.tsv authority column (BINARY_LAB, EPISTEMIC_LEDGER, ...)
 * and nothing infers them downstream.  Each emitter family (PABLModelRefusal, PCEOModelRefusal, -modelRefusal:..., ...)
 * is a thin wrapper over these four constructors that supplies its own `emitter`.
 *
 * Model and Declared constructors take the disposition as a required enum-literal argument (G1 resolvability); the
 * Environment constructor takes a disposition in {3, 4, 6}; the Host constructor takes none and always sets 2.
 * Runtime check: a disposition outside allowed(provenance) yields the Host refusal REFUSAL_CLASS_CONTRADICTION
 * (and asserts in Debug).  G2(d) makes that unreachable in a qualified build. */

extern NSString *const PCRefusalCodeClassContradiction;      /* REFUSAL_CLASS_CONTRADICTION */
extern NSString *const PCRefusalInvariantClassDeclared;      /* REFUSAL_CLASS_DECLARED (the helper's own invariant) */

NSDictionary *PCRefusalModel(NSString *emitter, NSString *code, int provenance, int disposition, NSString *message);
NSDictionary *PCRefusalEnvironment(NSString *emitter, NSString *code, int disposition, NSString *message, NSDictionary *facts);
/* Only when no durable write occurred; use the declared/rollback paths when effects exist or are unknown. */
NSDictionary *PCRefusalUnknown(NSString *emitter, NSString *code, NSString *message);
NSDictionary *PCRefusalHost(NSString *emitter, NSString *code, NSString *invariant, NSDictionary *facts, NSString *message);
/* A host fault after this call wrote durable state: mutation DECLARED (records listed) or UNKNOWN. */
NSDictionary *PCRefusalHostWithMutation(NSString *emitter, NSString *code, NSString *invariant, NSDictionary *facts,
                                        int mutation, NSArray *records, NSString *message);
/* A refusal by an emitter that intentionally committed the listed records first (provenance A.3). */
NSDictionary *PCRefusalDeclared(NSString *emitter, NSString *code, int provenance, int disposition, NSArray *records,
                                NSString *message);
/* A refusal after the emitter wrote, undid, and re-read the durable location to the pre-call state (provenance A.3).
 * proof non-empty -> mutation ROLLED_BACK with `records`; proof nil/empty -> mutation UNKNOWN, records [] (A.3: "Without that
 * proof the declaration is UNKNOWN").  HOST: disposition 2, host_facts = facts + {rollback_proof: proof}, invariant required.
 * Non-HOST: disposition checked against allowed(provenance), host_facts {} (A.1), and the proof is carried as the extra
 * top-level key `rollback_proof`. */
NSDictionary *PCRefusalRolledBack(NSString *emitter, NSString *code, int provenance, int disposition, NSString *invariant,
                                  NSArray *records, NSDictionary *proof, NSDictionary *facts, NSString *message);
/* A partial or authority commit: always HOST, 2, DECLARED with the committed records (provenance A.1; finding 25). */
NSDictionary *PCRefusalPartialCommit(NSString *emitter, NSString *code, NSString *invariant, NSArray *records,
                                     NSDictionary *facts, NSString *message);

/* Fold exact surviving writes into an existing refusal. Uncertainty is absorbing;
 * rolled-back records and scoped proof remain historical facts, never surviving writes. */
NSDictionary *PCRefusalAddingKnownEffects(NSDictionary *refusal, NSArray *records, BOOL uncertain);
/* Invalid present flags conservatively imply possible effects and set valid=NO. */
BOOL PCRefusalHasPartialCommitFlags(NSDictionary *result, BOOL *valid);
/* Journal counters are generated integer facts, not floating-point inputs. */
BOOL PCRefusalJournalUnsigned(id value, unsigned long *out);

/* Adds extra keys (preflight_rejected, state, problems, ...) to a declared refusal; never overrides a declaration key. */
NSDictionary *PCRefusalWithExtras(NSDictionary *refusal, NSDictionary *extras);

/* RC584 WO-12 (I-12.1): the machine field channel of a model-input refusal.  The owner that knows the field it rejected attaches it here, in the
 * shape of the engine's existing deficiency (kind, field, expected, allowed values): kind is one of MISSING, TYPE, ENUM, CONFLICT, RANGE.
 * Calls accumulate (one entry per rejected field).  The intent layer carries the entries into the step's deficiencies, from which the one
 * envelope renders them; a refusal that attaches none is unchanged.  `field` is the full path, indexed for array elements ("contract_reviews[0].contract_id");
 * `allowed` may be nil.  The refusal's code, provenance, disposition and message are not touched (I-12.4). */
NSDictionary *PCRefusalWithDeficiency(NSDictionary *refusal, NSString *kind, NSString *field, NSString *expected, NSArray *allowed);
NSArray *PCRefusalDeficienciesOf(NSDictionary *refusal);

/* Reading a carried declaration.  Each returns the ABSENT value (0) when the key is missing or of the wrong type. */
int PCRefusalProvenanceOf(NSDictionary *result);
int PCRefusalDispositionOf(NSDictionary *result);
int PCRefusalMutationOf(NSDictionary *result);
/* YES when every required field is present, well typed and consistent (allowed(provenance), invariant/host_facts rule,
 * mutation_records rule).  On NO, *reason names the first failing field. */
BOOL PCRefusalDeclarationIsComplete(NSDictionary *result, NSString **reason);
/* The most severe provenance first (HOST > UNKNOWN > ENVIRONMENT > MODEL_*), then the first such member in collection order. */
NSDictionary *PCRefusalMostSevereMember(NSArray *members);
