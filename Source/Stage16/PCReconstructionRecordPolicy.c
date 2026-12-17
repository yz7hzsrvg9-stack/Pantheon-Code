#include "PCReconstructionRecordPolicy.h"
#include <string.h>
static int same(const char *a, const char *b) { return a != 0 && b != 0 && strcmp(a,b)==0; }
int pc_rc_record_state_valid(const char *kind, const char *state)
{
    if (same(kind,"RECONSTRUCTION_PLAN_V1")) return same(state,"SPECIFIED");
    if (same(kind,"RECONSTRUCTION_TRANSFORMATION_SPECIFICATION_V1")) return same(state,"EVIDENCE_BOUND") || same(state,"MODEL_SPECIFIED");
    if (same(kind,"RECONSTRUCTION_CANDIDATE_V1")) return same(state,"CONSTRUCTED_OFFLINE");
    if (same(kind,"RECONSTRUCTION_BUILD_RECORD_V1")) return same(state,"BUILD_FAILED") || same(state,"BUILD_VERIFIED");
    if (same(kind,"RECONSTRUCTION_RUNTIME_OUTCOME_V1")) return same(state,"FALSIFIED") || same(state,"RUNTIME_VALIDATED") || same(state,"RUNTIME_ELIGIBLE");
    return 0;
}
