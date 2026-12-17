#ifndef PC_SCIENTIFIC_AUTHORITY_CORE_H
#define PC_SCIENTIFIC_AUTHORITY_CORE_H

/*
 * Pantheon Code Stage 16 — Scientific Terminal Authority core (Contract 05
 * §5.1 item 3, §6.2).
 *
 * Portable C. A retained conclusion provides the outcome and its record
 * identity. This core validates that representation and produces a stable
 * basis fingerprint; it does not decide scientific readiness or sufficiency.
 * Nothing here reads files, clocks, prose or capability names.
 */

#include "PCIdentity.h"
#define PC_STA_ID_MAX PC_CANONICAL_ID_CAP
#define PC_STA_REASON_MAX 64
#define PC_STA_FINGERPRINT_LEN 16

typedef enum {
    PC_STA_NONE = 0,
    PC_STA_COMPLETED = 1,
    PC_STA_BLOCKED = 2,
    PC_STA_INCONCLUSIVE = 3
} pc_sta_outcome;

typedef struct {
    int investigation_bound;          /* an investigation is bound to the lineage */
    pc_sta_outcome conclusion_outcome;
    const char *conclusion_record_id;
} pc_sta_inputs;

typedef struct {
    pc_sta_outcome outcome;
    int host_defect;                          /* single-valuedness violated */
    char defect_reason[PC_STA_REASON_MAX];
    char basis_fingerprint[PC_STA_FINGERPRINT_LEN + 1];
    char basis_record[PC_STA_ID_MAX];
} pc_sta_result;

/* Returns 0 on success, -1 on a NULL argument. */
int pc_sta_evaluate(const pc_sta_inputs *in, pc_sta_result *out);

const char *pc_sta_outcome_name(pc_sta_outcome outcome);

/* Deterministic 16-hex-digit basis fingerprint of a NUL-terminated string. */
void pc_sta_fingerprint(const char *material, char out[PC_STA_FINGERPRINT_LEN + 1]);

#endif /* PC_SCIENTIFIC_AUTHORITY_CORE_H */
