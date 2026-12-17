/* PCBinaryLabFreshness.c — see PCBinaryLabFreshness.h. */
#include "PCBinaryLabFreshness.h"
#include "../Changes/PCDurableFile.h"
#include <limits.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

const char *pc_blf_channel_name(pc_blf_channel ch) { return ch == PC_BLF_PUBLIC_WEB ? "PUBLIC_WEB" : ch == PC_BLF_EXTERNAL_CORPUS ? "EXTERNAL_CORPUS" : NULL; }
const char *pc_blf_event_name(pc_blf_event ev)
{
    switch (ev) {
    case PC_BLF_EV_AVAILABILITY_CHANGED: return "AVAILABILITY_CHANGED";
    case PC_BLF_EV_AUTHORISATION_CHANGED: return "AUTHORISATION_CHANGED";
    case PC_BLF_EV_CORPUS_FRONTIER_CHANGED: return "CORPUS_FRONTIER_CHANGED";
    case PC_BLF_EV_OWNER_INVALIDATION: return "OWNER_INVALIDATION";
    }
    return NULL;
}

static int pc_blf_kv(const char *rec, const char *key, char *out, size_t cap)
{
    size_t k = strlen(key);
    const char *p = rec;
    while (p && *p) {
        const char *eol = strchr(p, '\n');
        size_t n = eol ? (size_t)(eol - p) : strlen(p);
        if (n > k && strncmp(p, key, k) == 0 && p[k] == '=') {
            if (n - k - 1 >= cap) return 0;
            memcpy(out, p + k + 1, n - k - 1); out[n - k - 1] = '\0'; return 1;
        }
        p = eol ? eol + 1 : NULL;
    }
    return 0;
}

static int pc_blf_text_ok(const char *s, size_t max)
{
    size_t n;
    if (s == NULL) return 0;
    n = strlen(s);
    if (n == 0 || n > max) return 0;
    for (; *s; s++) if (*s == '\n' || *s == '\r') return 0;
    return 1;
}

static pc_blf_status pc_blf_validate_witness(const char *root, const char *lineage, pc_blf_channel ch, unsigned long long epoch, const char *fp);

pc_blf_status pc_blf_current(const char *root, const char *lineage, pc_blf_channel ch,
                             unsigned long long *epoch, char *fp, size_t fp_cap)
{
    char dir[PC_LN_PATH_MAX], path[PC_LN_PATH_MAX], rec[2048], v[64];
    int fd; ssize_t n; size_t used;
    unsigned long long parsed_epoch;
    char stored_channel[64], stored_fingerprint[1001];
    const char *name = pc_blf_channel_name(ch);
    *epoch = 0ULL;
    if (fp && fp_cap) fp[0] = '\0';
    if (name == NULL || pc_ln_lineage_subpath(root, lineage, "BinaryLab/freshness", dir, sizeof dir) != PC_LN_OK) return PC_BLF_INVALID;
    if ((size_t)snprintf(path, sizeof path, "%s/%s", dir, name) >= sizeof path) return PC_BLF_INVALID;
    {
        unsigned long long mark = 0ULL;
        pc_ln_status ms = pc_ln_hwm_read(root, lineage, PC_LN_HWM_FRESHNESS, name, &mark);
        if (ms != PC_LN_OK) return (ms == PC_LN_SCHEMA_REJECTED ? PC_BLF_SCHEMA_REJECTED : PC_BLF_IO);
        struct stat record_stat;
        fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
        if (fd < 0) {
            /* G5C9 CD-20: "never observed" only when the record is ABSENT and the channel's mark says no epoch was ever
             * established.  Unreadable, or absent after an epoch was established, is damage: never epoch 0. */
            if (errno == ELOOP) return PC_BLF_SCHEMA_REJECTED;
            if (errno != ENOENT) return PC_BLF_IO;
            return mark == 0ULL ? PC_BLF_OK : PC_BLF_SCHEMA_REJECTED;
        }
        if (fstat(fd,&record_stat)!=0) { close(fd); return PC_BLF_IO; }
        if (!S_ISREG(record_stat.st_mode) || record_stat.st_size<=0 || record_stat.st_size >= (off_t)sizeof rec) {
            close(fd); return PC_BLF_SCHEMA_REJECTED;
        }
        used = 0U;
        while (used < (size_t)record_stat.st_size) {
            n = read(fd, rec + used, (size_t)record_stat.st_size - used);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) { close(fd); return PC_BLF_IO; }
            used += (size_t)n;
        }
        close(fd);
        if (memchr(rec, '\0', used) != NULL) return PC_BLF_SCHEMA_REJECTED;
        rec[used] = '\0';
        if (strncmp(rec, "schema_id=" PC_BLF_SCHEMA "\n", strlen("schema_id=" PC_BLF_SCHEMA "\n")) != 0 ||
            !pc_blf_kv(rec, "epoch", v, sizeof v)) return PC_BLF_SCHEMA_REJECTED;
        {
            char *end = NULL;
            if (v[0] < '0' || v[0] > '9') return PC_BLF_SCHEMA_REJECTED;
            errno = 0;
            parsed_epoch = strtoull(v, &end, 10);
            if (errno == ERANGE || end == NULL || *end != '\0') return PC_BLF_SCHEMA_REJECTED;
        }
        if (parsed_epoch == 0ULL || (parsed_epoch != mark && (mark == ULLONG_MAX || parsed_epoch != mark + 1ULL))) return PC_BLF_SCHEMA_REJECTED;
        if (!pc_blf_kv(rec, "channel", stored_channel, sizeof stored_channel) || strcmp(stored_channel,name)!=0 ||
            !pc_blf_kv(rec, "fingerprint", stored_fingerprint, sizeof stored_fingerprint) || stored_fingerprint[0]=='\0') return PC_BLF_SCHEMA_REJECTED;
        if (parsed_epoch > 1ULL) {
            pc_blf_status witness = pc_blf_validate_witness(root, lineage, ch, parsed_epoch, stored_fingerprint);
            if (witness != PC_BLF_OK) return witness;
        }
        if (fp && fp_cap) {
            if (strlen(stored_fingerprint)>=fp_cap) return PC_BLF_SCHEMA_REJECTED;
            strcpy(fp,stored_fingerprint);
        }
        *epoch = parsed_epoch;
        return PC_BLF_OK;
    }
}

/* A lag is recoverable only when its event is the actual well-formed witness. */
static pc_blf_status pc_blf_validate_witness(const char *root, const char *lineage, pc_blf_channel ch, unsigned long long epoch, const char *fp)
{
    char dir[PC_LN_PATH_MAX], path[PC_LN_PATH_MAX], name[96], rec[2048], value[1024], expected[64];
    struct stat sb; int fd, i, known = 0; ssize_t n; size_t used;
    if (epoch <= 1ULL) return PC_BLF_OK;
    snprintf(name, sizeof name, "%s-%llu", pc_blf_channel_name(ch), epoch);
    { char *p; for (p = name; *p; p++) if (*p == '_') *p = '-'; }
    if (pc_ln_lineage_subpath(root, lineage, "BinaryLab/freshness-events", dir, sizeof dir) != PC_LN_OK ||
        (size_t)snprintf(path, sizeof path, "%s/%s", dir, name) >= sizeof path) return PC_BLF_IO;
    fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return errno == ENOENT || errno == ELOOP ? PC_BLF_SCHEMA_REJECTED : PC_BLF_IO;
    if (fstat(fd, &sb) != 0) { close(fd); return PC_BLF_IO; }
    if (!S_ISREG(sb.st_mode) || sb.st_size <= 0 || sb.st_size >= (off_t)sizeof rec) { close(fd); return PC_BLF_SCHEMA_REJECTED; }
    used = 0U;
    while (used < (size_t)sb.st_size) {
        n = read(fd, rec + used, (size_t)sb.st_size - used);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { close(fd); return PC_BLF_IO; }
        used += (size_t)n;
    }
    close(fd);
    if (memchr(rec, '\0', used) != NULL) return PC_BLF_SCHEMA_REJECTED;
    rec[used] = '\0'; snprintf(expected, sizeof expected, "%llu", epoch);
    if (strncmp(rec, "schema_id=" PC_BLF_EVENT_SCHEMA "\n", strlen("schema_id=" PC_BLF_EVENT_SCHEMA "\n")) != 0 ||
        !pc_blf_kv(rec, "channel", value, sizeof value) || strcmp(value, pc_blf_channel_name(ch)) != 0 ||
        !pc_blf_kv(rec, "epoch", value, sizeof value) || strcmp(value, expected) != 0 ||
        !pc_blf_kv(rec, "fingerprint", value, sizeof value) || strcmp(value, fp) != 0 ||
        !pc_blf_kv(rec, "evidence_ref", value, sizeof value) || !pc_blf_text_ok(value, 512) ||
        !pc_blf_kv(rec, "event", value, sizeof value)) return PC_BLF_SCHEMA_REJECTED;
    for (i = PC_BLF_EV_AVAILABILITY_CHANGED; i <= PC_BLF_EV_OWNER_INVALIDATION; i++)
        if (strcmp(value, pc_blf_event_name((pc_blf_event)i)) == 0) known = 1;
    return known ? PC_BLF_OK : PC_BLF_SCHEMA_REJECTED;
}

/* Confirm the currently visible epoch and mark before another publication.  An
 * equal mark may itself be the result of a prior unconfirmed rename, so equality
 * in pc_ln_hwm_set alone is not a durability confirmation. */
static pc_blf_status pc_blf_settle(const pc_ln_lease *l, pc_blf_channel ch, unsigned long long cur, const char *fp)
{
    char dir[PC_LN_PATH_MAX], path[PC_LN_PATH_MAX];
    unsigned long long mark;
    pc_ln_status st = pc_ln_fence_check(l);
    if (st != PC_LN_OK) return (st == PC_LN_STALE_EPOCH || st == PC_LN_NOT_HELD) ? PC_BLF_FENCED : PC_BLF_IO;
    st = pc_ln_hwm_read(l->history_root, l->lineage_id, PC_LN_HWM_FRESHNESS, pc_blf_channel_name(ch), &mark);
    if (st != PC_LN_OK) return st == PC_LN_SCHEMA_REJECTED ? PC_BLF_SCHEMA_REJECTED : PC_BLF_IO;
    if (cur != mark && (mark == ULLONG_MAX || cur != mark + 1ULL)) return PC_BLF_SCHEMA_REJECTED;
    { pc_blf_status witness = pc_blf_validate_witness(l->history_root, l->lineage_id, ch, cur, fp); if (witness != PC_BLF_OK) return witness; }
    if (cur != 0ULL) {
        if (pc_ln_lineage_subpath(l->history_root, l->lineage_id, "BinaryLab/freshness", dir, sizeof dir) != PC_LN_OK ||
            (size_t)snprintf(path, sizeof path, "%s/%s", dir, pc_blf_channel_name(ch)) >= sizeof path ||
            pc_df_sync_parent_directory(path) != 0) return PC_BLF_IO;
    }
    if (cur != mark) {
        st = pc_ln_hwm_set(l, PC_LN_HWM_FRESHNESS, pc_blf_channel_name(ch), cur);
        if (st != PC_LN_OK) return (st == PC_LN_STALE_EPOCH || st == PC_LN_NOT_HELD) ? PC_BLF_FENCED : PC_BLF_IO;
    }
    if (cur != 0ULL) {
        if (pc_ln_lineage_subpath(l->history_root, l->lineage_id, "hwm", dir, sizeof dir) != PC_LN_OK ||
            (size_t)snprintf(path, sizeof path, "%s/%s", dir, PC_LN_HWM_FRESHNESS) >= sizeof path ||
            pc_df_sync_parent_directory(path) != 0) return PC_BLF_IO;
    }
    st = pc_ln_fence_check(l);
    if (st != PC_LN_OK) return (st == PC_LN_STALE_EPOCH || st == PC_LN_NOT_HELD) ? PC_BLF_FENCED : PC_BLF_IO;
    st = pc_ln_hwm_read(l->history_root, l->lineage_id, PC_LN_HWM_FRESHNESS, pc_blf_channel_name(ch), &mark);
    if (st != PC_LN_OK || mark != cur) return PC_BLF_IO;
    return PC_BLF_OK;
}

static pc_blf_status pc_blf_write(const pc_ln_lease *l, pc_blf_channel ch, unsigned long long epoch, const char *fp,
                                  const char *event, const char *evidence)
{
    char rec[2048], name[96];
    int n;
    pc_ln_status st;
    if (event != NULL) {   /* the evidenced event first: an epoch never exists without its cause */
        n = snprintf(rec, sizeof rec, "schema_id=%s\nchannel=%s\nepoch=%llu\nevent=%s\nevidence_ref=%s\nfingerprint=%s\n",
                     PC_BLF_EVENT_SCHEMA, pc_blf_channel_name(ch), epoch, event, evidence, fp);
        if (n <= 0 || (size_t)n >= sizeof rec) return PC_BLF_INVALID;
        snprintf(name, sizeof name, "%s-%llu", pc_blf_channel_name(ch), epoch);
        { char *p; for (p = name; *p; p++) if (*p == '_') *p = '-'; }
        st = pc_ln_write_record(l, "BinaryLab/freshness-events", name, rec, (size_t)n);
        if (st != PC_LN_OK) return (st == PC_LN_STALE_EPOCH || st == PC_LN_NOT_HELD) ? PC_BLF_FENCED : PC_BLF_IO;
    }
    n = snprintf(rec, sizeof rec, "schema_id=%s\nchannel=%s\nepoch=%llu\nfingerprint=%s\n",
                 PC_BLF_SCHEMA, pc_blf_channel_name(ch), epoch, fp);
    if (n <= 0 || (size_t)n >= sizeof rec) return PC_BLF_INVALID;
    snprintf(name, sizeof name, "%s", pc_blf_channel_name(ch));
    { char *p; for (p = name; *p; p++) if (*p == '_') *p = '_'; }
    st = pc_ln_write_record(l, "BinaryLab/freshness", name, rec, (size_t)n);
    if (st != PC_LN_OK) return (st == PC_LN_STALE_EPOCH || st == PC_LN_NOT_HELD) ? PC_BLF_FENCED : PC_BLF_IO;
    /* G5C9 CD-20: the channel mark follows the committed epoch (an event above the mark is only ever the uncommitted
     * residue of epoch mark+1, which this write replaces). */
    st = pc_ln_hwm_set(l, PC_LN_HWM_FRESHNESS, pc_blf_channel_name(ch), epoch);
    if (st != PC_LN_OK) return (st == PC_LN_STALE_EPOCH || st == PC_LN_NOT_HELD) ? PC_BLF_FENCED : PC_BLF_IO;
    return PC_BLF_OK;
}

pc_blf_status pc_blf_observe(const pc_ln_lease *l, pc_blf_channel ch, const char *fp, pc_blf_event ev,
                             const char *evidence, unsigned long long *epoch_out)
{
    unsigned long long cur;
    char old[1024];
    pc_blf_status st;
    if (l == NULL || !l->held || pc_blf_channel_name(ch) == NULL || !pc_blf_text_ok(fp, 1000)) return PC_BLF_INVALID;
    st = pc_blf_current(l->history_root, l->lineage_id, ch, &cur, old, sizeof old);
    if (st != PC_BLF_OK) return st;
    st = pc_blf_settle(l, ch, cur, old);
    if (st != PC_BLF_OK) return st;
    if (cur == 0ULL) {                                   /* first observation: epoch 1, nothing to invalidate */
        st = pc_blf_write(l, ch, 1ULL, fp, NULL, NULL);
        if (st == PC_BLF_OK && epoch_out) *epoch_out = 1ULL;
        return st;
    }
    if (strcmp(old, fp) == 0) { if (epoch_out) *epoch_out = cur; return PC_BLF_UNCHANGED; }
    if (pc_blf_event_name(ev) == NULL || !pc_blf_text_ok(evidence, 512)) return PC_BLF_INVALID;
    if (cur == ULLONG_MAX) return PC_BLF_INVALID;
    st = pc_blf_write(l, ch, cur + 1ULL, fp, pc_blf_event_name(ev), evidence);
    if (st == PC_BLF_OK && epoch_out) *epoch_out = cur + 1ULL;
    return st;
}

pc_blf_status pc_blf_establish_public_web(const pc_ln_lease *l, int configured, int tools_available, int authorised,
                                          unsigned long long *epoch_out)
{
    unsigned long long cur = 0ULL;
    char fp[1024], evidence[128];
    pc_blf_status st;
    if (epoch_out) *epoch_out = 0ULL;
    if (l == NULL || !l->held) return PC_BLF_INVALID;
    st = pc_blf_current(l->history_root, l->lineage_id, PC_BLF_PUBLIC_WEB, &cur, fp, sizeof fp);
    if (st != PC_BLF_OK) return st;                      /* damage is never epoch 0 and is never reset */
    st = pc_blf_settle(l, PC_BLF_PUBLIC_WEB, cur, fp);
    if (st != PC_BLF_OK) return st;
    if (epoch_out) *epoch_out = cur;
    if (cur != 0ULL) return PC_BLF_UNCHANGED;            /* already established: idempotent, no new epoch */
    if (!configured || !tools_available || !authorised) return PC_BLF_UNCHANGED;   /* web not usable: unchanged behaviour */
    snprintf(fp, sizeof fp, "available=%d;authorised=%d", tools_available ? 1 : 0, authorised ? 1 : 0);
    snprintf(evidence, sizeof evidence, "host-capability-context:%s", fp);
    return pc_blf_observe(l, PC_BLF_PUBLIC_WEB, fp, PC_BLF_EV_AUTHORISATION_CHANGED, evidence, epoch_out);
}

pc_blf_status pc_blf_invalidate(const pc_ln_lease *l, pc_blf_channel ch, pc_blf_event ev, const char *evidence,
                                unsigned long long *epoch_out)
{
    unsigned long long cur;
    char fp[1024];
    pc_blf_status st;
    if (l == NULL || !l->held || pc_blf_channel_name(ch) == NULL || pc_blf_event_name(ev) == NULL ||
        !pc_blf_text_ok(evidence, 512)) return PC_BLF_INVALID;
    st = pc_blf_current(l->history_root, l->lineage_id, ch, &cur, fp, sizeof fp);
    if (st != PC_BLF_OK) return st;
    st = pc_blf_settle(l, ch, cur, fp);
    if (st != PC_BLF_OK) return st;
    if (cur == 0ULL) return PC_BLF_INVALID;             /* nothing established, nothing to invalidate */
    if (cur == ULLONG_MAX) return PC_BLF_INVALID;
    st = pc_blf_write(l, ch, cur + 1ULL, fp, pc_blf_event_name(ev), evidence);
    if (st == PC_BLF_OK && epoch_out) *epoch_out = cur + 1ULL;
    return st;
}
