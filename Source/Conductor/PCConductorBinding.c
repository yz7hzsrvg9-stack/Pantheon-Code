/* PCConductorBinding.c -- see PCConductorBinding.h.  Portable C89. */
#include "PCConductorBinding.h"
#include <string.h>

int pc_s12_safe_identifier(const char *id)
{
    if (id == NULL || id[0] == '\0') return 0;
    if (strcmp(id, ".") == 0 || strcmp(id, "..") == 0) return 0;
    return strchr(id, '/') == NULL ? 1 : 0;
}

pc_s12_state pc_s12_classify(const char *bytes, size_t n, char *bound, size_t cap)
{
    char tmp[256];
    if (bound != NULL && cap > 0U) bound[0] = '\0';
    if (bytes == NULL) return PC_S12_DAMAGED;
    if (n == 1U && bytes[0] == '\n') return PC_S12_BORN;
    if (n == 0U || n >= sizeof(tmp)) return PC_S12_DAMAGED;
    memcpy(tmp, bytes, n);
    tmp[n] = '\0';
    if (strlen(tmp) != n || !pc_s12_safe_identifier(tmp)) return PC_S12_DAMAGED;   /* an embedded NUL is damage */
    {   /* STRICTER than the retiring session (which accepted any single path component): a control byte in the record is damage, so a stray
         * newline is never silently part of a task name. */
        size_t i;
        for (i = 0U; i < n; i++) if ((unsigned char)tmp[i] < 0x20U || (unsigned char)tmp[i] == 0x7fU) return PC_S12_DAMAGED;
    }
    if (bound == NULL || n + 1U > cap) return PC_S12_DAMAGED;
    memcpy(bound, tmp, n + 1U);
    return PC_S12_BOUND;
}

pc_s12_action pc_s12_decide(int run_bound, int lease, const char *task, pc_s12_state state, const char *bound)
{
    if (!run_bound) return PC_S12_RECORDED;
    if (!lease || !pc_s12_safe_identifier(task)) return PC_S12_NOT_DURABLE;
    if (state == PC_S12_DAMAGED) return PC_S12_DAMAGED_REFUSE;
    if (state == PC_S12_BOUND && bound != NULL && strcmp(bound, task) == 0) return PC_S12_RECORDED;
    return PC_S12_WRITE;
}

pc_s12_action pc_s12_after_write(int status) { return status == 0 ? PC_S12_RECORDED : status == -2 ? PC_S12_PUBLISHED_UNCONFIRMED : PC_S12_NOT_DURABLE; }

