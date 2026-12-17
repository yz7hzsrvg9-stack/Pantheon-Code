#include "PCScientificAuthorityCore.h"

#include <string.h>

static void pc_sta_copy(char *dst, size_t cap, const char *src)
{
    size_t n;
    if (cap == 0U) return;
    if (src == NULL) { dst[0] = '\0'; return; }
    n = strlen(src);
    if (n >= cap) n = cap - 1U;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static unsigned long pc_sta_fnv1a32(const char *s, unsigned long seed)
{
    unsigned long h = seed & 0xffffffffUL;
    const unsigned char *p = (const unsigned char *)s;
    while (*p != '\0') {
        h ^= (unsigned long)(*p++);
        h = (h * 16777619UL) & 0xffffffffUL;
    }
    return h;
}

void pc_sta_fingerprint(const char *material, char out[PC_STA_FINGERPRINT_LEN + 1])
{
    static const char hex[] = "0123456789abcdef";
    unsigned long hi, lo;
    int i;
    const char *m = (material != NULL ? material : "");
    hi = pc_sta_fnv1a32(m, 2166136261UL);
    lo = pc_sta_fnv1a32(m, 84696351UL);
    for (i = 7; i >= 0; i--) { out[i] = hex[hi & 0xFUL]; hi >>= 4; }
    for (i = 15; i >= 8; i--) { out[i] = hex[lo & 0xFUL]; lo >>= 4; }
    out[PC_STA_FINGERPRINT_LEN] = '\0';
}

const char *pc_sta_outcome_name(pc_sta_outcome outcome)
{
    switch (outcome) {
    case PC_STA_COMPLETED: return "COMPLETED";
    case PC_STA_BLOCKED: return "BLOCKED";
    case PC_STA_INCONCLUSIVE: return "INCONCLUSIVE";
    case PC_STA_NONE: break;
    }
    return "NONE";
}

int pc_sta_evaluate(const pc_sta_inputs *in, pc_sta_result *out)
{
    char material[3U * PC_STA_ID_MAX + 32U];
    const char *record = "";

    if (in == NULL || out == NULL) return -1;
    memset(out, 0, sizeof(*out));
    out->outcome = PC_STA_NONE;
    if (!in->investigation_bound) return 0;

    /* A recorded conclusion is the only scientific outcome source. */
    if (in->conclusion_outcome == PC_STA_NONE) return 0;
    record = (in->conclusion_record_id != NULL ? in->conclusion_record_id : "");
    /* LT (B4-007/B4-008, A6): an outcome is published only when it is one of the three and its basis record id is exact;
     * otherwise a host defect with outcome NONE (never a truncated basis or an out-of-enum outcome). */
    if (in->conclusion_outcome != PC_STA_COMPLETED && in->conclusion_outcome != PC_STA_BLOCKED &&
        in->conclusion_outcome != PC_STA_INCONCLUSIVE) {
        out->host_defect = 1;
        pc_sta_copy(out->defect_reason, sizeof(out->defect_reason), "STA_OUTCOME_INVALID");
        return 0;
    }
    if (record[0] == '\0') {
        out->host_defect = 1;
        pc_sta_copy(out->defect_reason, sizeof(out->defect_reason), "STA_BASIS_MISSING");
        return 0;
    }
    if (strlen(record) >= sizeof(out->basis_record)) {
        out->host_defect = 1;
        pc_sta_copy(out->defect_reason, sizeof(out->defect_reason), "STA_BASIS_ID_INVALID");
        return 0;
    }
    out->outcome = in->conclusion_outcome;
    pc_sta_copy(out->basis_record, sizeof(out->basis_record), record);
    pc_sta_copy(material, sizeof(material), pc_sta_outcome_name(out->outcome));
    strncat(material, "|", sizeof(material) - strlen(material) - 1U);
    strncat(material, out->basis_record, sizeof(material) - strlen(material) - 1U);
    pc_sta_fingerprint(material, out->basis_fingerprint);
    return 0;
}
