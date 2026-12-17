#ifndef PC_REFUSAL_PROVENANCE_H
#define PC_REFUSAL_PROVENANCE_H
#include <string.h>
/* G5C16 R3 / RD-6 (provenance A.1, amend-provenance §3.1): the emitter-owned classification of a refusal.
 *
 * Every refusal carries exactly three declarations, set only by the emitter that knows the cause:
 *   provenance  - who caused it (MODEL_INPUT, MODEL_CHOICE, ENVIRONMENT, HOST);
 *   disposition - the escalation class (the guards.tsv numbers 1, 2, 3, 4, 6);
 *   mutation    - what durable state the call changed before refusing.
 * Value 0 of every enum is reserved as ABSENT, so a struct cleared with memset can never pass as a declaration.
 * The boundary consumes these declarations and never re-infers them; the registry verifies them and never reclassifies
 * (INV-3).  Portable C99 and GCC 4.0 safe; shared by the C cores and the Objective-C emitters. */

typedef enum {
    PC_PROV_ABSENT = 0,
    PC_PROV_MODEL_INPUT = 1,     /* arguments, types, ids, paths, values */
    PC_PROV_MODEL_CHOICE = 2,    /* ordering, prerequisites, repetition, wrong tool or route, wrong state */
    PC_PROV_ENVIRONMENT = 3,     /* facts outside both host and model control; never continues under D2 */
    PC_PROV_HOST = 4,            /* Pantheon's own state, storage, code or invariants */
    PC_PROV_UNKNOWN = 5          /* cause cannot be attributed */
} pc_refusal_provenance;

typedef enum {
    PC_MUT_ABSENT = 0,
    PC_MUT_NONE = 1,             /* no durable write happened on this call */
    PC_MUT_ROLLED_BACK = 2,      /* wrote, undid, and re-read proof is in host_facts.rollback_proof */
    PC_MUT_DECLARED = 3,         /* intentionally committed exactly the listed records */
    PC_MUT_UNKNOWN = 4           /* a write may have happened and its outcome is unknown */
} pc_refusal_mutation;

typedef enum {
    PC_DISP_ABSENT = 0,
    PC_DISP_MODEL_OBLIGATION = 1,
    PC_DISP_HOST_INTERNAL = 2,
    PC_DISP_SCIENTIFIC = 3,
    PC_DISP_TASK_REQUIREMENT = 4,
    PC_DISP_CAPABILITY_ADMISSIBILITY = 6
} pc_refusal_disposition;

/* allowed(provenance) (provenance A.1 second table):
 *   MODEL_INPUT  -> 1, 3, 6
 *   MODEL_CHOICE -> 1, 3, 4, 6
 *   ENVIRONMENT  -> 3, 4, 6
 *   HOST         -> 2 only */
static __inline__ int pc_refusal_disposition_allowed(int provenance, int disposition)
{
    switch (provenance) {
    case PC_PROV_MODEL_INPUT:
        return disposition == PC_DISP_MODEL_OBLIGATION || disposition == PC_DISP_SCIENTIFIC ||
               disposition == PC_DISP_CAPABILITY_ADMISSIBILITY;
    case PC_PROV_MODEL_CHOICE:
        return disposition == PC_DISP_MODEL_OBLIGATION || disposition == PC_DISP_SCIENTIFIC ||
               disposition == PC_DISP_TASK_REQUIREMENT || disposition == PC_DISP_CAPABILITY_ADMISSIBILITY;
    case PC_PROV_ENVIRONMENT:
        return disposition == PC_DISP_SCIENTIFIC || disposition == PC_DISP_TASK_REQUIREMENT ||
               disposition == PC_DISP_CAPABILITY_ADMISSIBILITY;
    case PC_PROV_HOST:
        return disposition == PC_DISP_HOST_INTERNAL;
    case PC_PROV_UNKNOWN:
        return disposition == PC_DISP_CAPABILITY_ADMISSIBILITY;
    default:
        return 0;
    }
}

static __inline__ int pc_refusal_provenance_valid(int provenance)
{
    return provenance >= PC_PROV_MODEL_INPUT && provenance <= PC_PROV_UNKNOWN;
}

static __inline__ int pc_refusal_mutation_valid(int mutation)
{
    return mutation >= PC_MUT_NONE && mutation <= PC_MUT_UNKNOWN;
}

/* MODEL class merges MODEL_INPUT and MODEL_CHOICE (RD-7, G2(f)). */
static __inline__ int pc_refusal_provenance_is_model(int provenance)
{
    return provenance == PC_PROV_MODEL_INPUT || provenance == PC_PROV_MODEL_CHOICE;
}

/* Canonical spellings, used by the Objective-C dictionaries, the C02 record and the export. */
static __inline__ const char *pc_refusal_provenance_name(int provenance)
{
    switch (provenance) {
    case PC_PROV_MODEL_INPUT: return "MODEL_INPUT";
    case PC_PROV_MODEL_CHOICE: return "MODEL_CHOICE";
    case PC_PROV_ENVIRONMENT: return "ENVIRONMENT";
    case PC_PROV_HOST: return "HOST";
    case PC_PROV_UNKNOWN: return "UNKNOWN";
    default: return "";
    }
}

static __inline__ const char *pc_refusal_mutation_name(int mutation)
{
    switch (mutation) {
    case PC_MUT_NONE: return "NONE";
    case PC_MUT_ROLLED_BACK: return "ROLLED_BACK";
    case PC_MUT_DECLARED: return "DECLARED";
    case PC_MUT_UNKNOWN: return "UNKNOWN";
    default: return "";
    }
}

static __inline__ int pc_refusal_provenance_from_name(const char *name)
{
    if (name == 0) return PC_PROV_ABSENT;
    if (strcmp(name, "MODEL_INPUT") == 0) return PC_PROV_MODEL_INPUT;
    if (strcmp(name, "MODEL_CHOICE") == 0) return PC_PROV_MODEL_CHOICE;
    if (strcmp(name, "ENVIRONMENT") == 0) return PC_PROV_ENVIRONMENT;
    if (strcmp(name, "HOST") == 0) return PC_PROV_HOST;
    if (strcmp(name, "UNKNOWN") == 0) return PC_PROV_UNKNOWN;
    return PC_PROV_ABSENT;
}

static __inline__ int pc_refusal_mutation_from_name(const char *name)
{
    if (name == 0) return PC_MUT_ABSENT;
    if (strcmp(name, "NONE") == 0) return PC_MUT_NONE;
    if (strcmp(name, "ROLLED_BACK") == 0) return PC_MUT_ROLLED_BACK;
    if (strcmp(name, "DECLARED") == 0) return PC_MUT_DECLARED;
    if (strcmp(name, "UNKNOWN") == 0) return PC_MUT_UNKNOWN;
    return PC_MUT_ABSENT;
}

#endif
