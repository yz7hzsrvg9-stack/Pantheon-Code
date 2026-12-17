/* PCActionIdentity.c -- see PCActionIdentity.h.  Portable C89. */
#include "PCActionIdentity.h"
#include <stdio.h>

#define PCAI_OFFSET 1469598103934665603ULL
#define PCAI_PRIME 1099511628211ULL

void pc_action_fingerprint_text(const char *utf8, char out[17])
{
    const unsigned char *p = (const unsigned char *)(utf8 != NULL ? utf8 : "");
    unsigned long long h = PCAI_OFFSET;
    if (out == NULL) return;
    for (; *p != '\0'; p++) {
        h ^= (unsigned long long)*p;
        h *= PCAI_PRIME;
    }
    h ^= 0xffULL;
    h *= PCAI_PRIME;
    sprintf(out, "%016llx", h);
}

static int pcai_keep(unsigned long c)
{
    return ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-');
}

/* Decodes one UTF-8 sequence at p; returns bytes consumed (>=1) and the code point (0xFFFFFFFF for an invalid byte). */
static size_t pcai_decode(const unsigned char *p, unsigned long *cp)
{
    unsigned char c = p[0];
    size_t need, i;
    unsigned long v;
    if (c < 0x80U) { *cp = c; return 1U; }
    if (c >= 0xC2U && c <= 0xDFU) { need = 1U; v = c & 0x1FU; }
    else if (c >= 0xE0U && c <= 0xEFU) { need = 2U; v = c & 0x0FU; }
    else if (c >= 0xF0U && c <= 0xF4U) { need = 3U; v = c & 0x07U; }
    else { *cp = 0xFFFFFFFFUL; return 1U; }
    for (i = 1U; i <= need; i++) {
        if ((p[i] & 0xC0U) != 0x80U) { *cp = 0xFFFFFFFFUL; return 1U; }
        v = (v << 6) | (unsigned long)(p[i] & 0x3FU);
    }
    if ((need == 2U && v < 0x800UL) || (need == 3U && (v < 0x10000UL || v > 0x10FFFFUL)) || (v >= 0xD800UL && v <= 0xDFFFUL)) {
        *cp = 0xFFFFFFFFUL;
        return 1U;
    }
    *cp = v;
    return need + 1U;
}

size_t pc_action_unknown_identity(const char *name_utf8, unsigned cut_units, char *out, size_t cap)
{
    const unsigned char *p = (const unsigned char *)(name_utf8 != NULL ? name_utf8 : "");
    size_t n = 0U;
    unsigned units = 0U;
    char fp[17];
    if (out == NULL || cap == 0U) return 0U;
    out[0] = '\0';
    if (cap < PC_ACTION_UNKNOWN_IDENTITY_CAP) return 0U;
    if (cut_units > PC_ACTION_PREFIX_UNITS_MAX) cut_units = PC_ACTION_PREFIX_UNITS_MAX;
    out[n++] = 'N';
    out[n++] = ':';
    while (*p != '\0' && units < cut_units) {
        unsigned long cp;
        size_t used = pcai_decode(p, &cp);
        unsigned width = (cp != 0xFFFFFFFFUL && cp >= 0x10000UL) ? 2U : 1U;
        unsigned k;
        for (k = 0U; k < width && units < cut_units; k++, units++)
            out[n++] = (cp != 0xFFFFFFFFUL && cp < 0x10000UL && pcai_keep(cp)) ? (char)cp : '?';
        p += used;
    }
    out[n++] = '#';
    pc_action_fingerprint_text(name_utf8, fp);
    {
        size_t i;
        for (i = 0U; i < 16U; i++) out[n++] = fp[i];
    }
    out[n] = '\0';
    return n;
}
