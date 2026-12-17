#ifndef PC_BINARY_LAB_MUTATION_SEMANTICS_H
#define PC_BINARY_LAB_MUTATION_SEMANTICS_H
/* Component 14 C14-02: Binary Lab's owner-declared Contract 02 §4.4 semantics for its durable single-step mutations.
 * See PCBinaryLabMutationSemantics.c. */
#include "../Stage16/PCTransactionCore.h"

#ifdef __cplusplus
extern "C" {
#endif

enum { PCBLM_STEP_OWNER_PRESTATE = 0, PCBLM_STEP_OWNER_COMMIT = 1, PCBLM_STEP_COUNT = 2 };
enum { PCBLM_OWNER_INVESTIGATION = 1, PCBLM_OWNER_EXTERNAL_EVIDENCE = 2 };

typedef struct {
    const char *capability;
    pc_tx_effect effect;               /* PC_TX_EFFECT_SCIENTIFIC or PC_TX_EFFECT_CONTROL (= the authority row) */
    int owner;                         /* PCBLM_OWNER_* : the canonical owner of the mutated state */
    const char *identity_csv;          /* identity fields; "" = the owner's single current subject (one per investigation) */
    const char *owner_scope;           /* INVESTIGATION | LEDGER_CURRENT | LEDGER_ITEM:<field> | ORCH:<scope> |
                                          EVIDENCE_REQUEST | EXTERNAL_STORE | EXTERNAL_MOUNTS */
    int durable;                       /* 0 = owner state is process-local: interrupted commit recovery is DIVERGED */
    const pc_tx_field_spec *fields;
    int field_count;
    /* G5C16 RD-4 (amend-contract §2.2(b)): the presentation column of `fields` (same paths, plus "" = the tool description);
     * read by +[PCCapabilityRegistry journaledCanonicalRecordNamed:error:] and registered as pc_tx_capability.presentation */
    const pc_tx_field_presentation *presentation;
    int presentation_count;
} PCBinaryLabMutationSemanticsRow;
#define PCBLM_HAS_PRESENTATION 1

unsigned PCBinaryLabMutationSemanticsCount(void);
const PCBinaryLabMutationSemanticsRow *PCBinaryLabMutationSemanticsAt(unsigned index);
const PCBinaryLabMutationSemanticsRow *PCBinaryLabMutationSemanticsLookup(const char *capability);
const pc_tx_step_spec *PCBinaryLabMutationSteps(const PCBinaryLabMutationSemanticsRow *row);

#ifdef __cplusplus
}
#endif
#endif
