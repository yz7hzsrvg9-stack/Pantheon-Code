/*
 * PCResourceLedgerCore.c — . See PCResourceLedgerCore.h.
 */
#include "PCResourceLedgerCore.h"
#include "PCStage16Record.h"
#include "PCFaultPoint.h"
#include "../Changes/PCDurableFile.h"

#include <stdio.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

typedef struct {
    unsigned long ordinal;
    unsigned long long opened_ms;
    pc_ra_vector limits;
    pc_ra_vector baseline;
} pc_ra_epoch_rec;

typedef struct {
    char segment[PC_LN_ID_MAX + 1];
    unsigned long turn;
} pc_ra_turn_rec;

typedef struct {
    char id[PC_LN_ID_MAX + 1];
    char segment[PC_LN_ID_MAX + 1];
    unsigned long turn;
    pc_ra_attempt_state state;
    unsigned long long started_ms, ended_ms;
    pc_ra_consumption reported;
    pc_ra_pricing pricing;
} pc_ra_attempt_rec;

typedef struct {
    char id[PC_LN_ID_MAX + 1];
    char segment[PC_LN_ID_MAX + 1];
    pc_ra_interval_state state;
    unsigned long long started_ms, durable_ms, ended_ms;
} pc_ra_interval_rec;

struct pc_ra_ledger {
    const pc_ln_lease *lineage;
    char segment[PC_LN_ID_MAX + 1];
    pc_ra_epoch_rec *epochs; int nepochs, epoch_capacity;
    pc_ra_turn_rec *turns; int nturns, turn_capacity;
    int *turn_index; size_t turn_index_capacity;
    pc_ra_attempt_rec *attempts; int nattempts, attempt_capacity;
    pc_ra_interval_rec *intervals; int nintervals, interval_capacity;
    int open_interval;                    /* index, or -1 */
    int append_uncertain;                 /* reopen before another ordinal */
    pc_ra_summary summary;
};

const char *pc_ra_status_name(pc_ra_status status)
{
    switch (status) {
    case PC_RA_OK: return "OK";
    case PC_RA_SCHEMA_REJECTED: return "SCHEMA_REJECTED";
    case PC_RA_STORE_FAILED: return "STORE_FAILED";
    case PC_RA_INVALID_ARGUMENT: return "INVALID_ARGUMENT";
    }
    return "UNKNOWN";
}

static void *pc_ra_grow(void *p, int count, int *capacity, size_t size)
{
    int next; void *grown;
    if (count < *capacity) return p;
    if (count < 0 || *capacity > INT_MAX / 2) return NULL;
    next = (*capacity == 0 ? 64 : *capacity * 2);
    if ((size_t)next > ((size_t)-1) / size) return NULL;
    grown = realloc(p, (size_t)next * size);
    if (grown != NULL) *capacity = next;
    return grown;
}

static void pc_ra_copy_id(char *dst, const char *src)
{
    size_t n = (src != NULL ? strlen(src) : 0U);
    if (n > PC_LN_ID_MAX) n = PC_LN_ID_MAX;
    if (n > 0U) memcpy(dst, src, n);
    dst[n] = '\0';
}

static int pc_ra_retained_observation_gap(const pc_ln_lease *lease)
{
    char dir[PC_LN_PATH_MAX], path[PC_LN_PATH_MAX]; struct stat st; int i; pc_ln_cursor cursor; unsigned long turn=0UL;
    const char *dirs[2]={"C05/observation","conductor"};
    if (lease==NULL) return 0;
    for (i=0;i<2;i++) {
        if (pc_ln_lineage_subpath(lease->history_root,lease->lineage_id,dirs[i],dir,sizeof dir)!=PC_LN_OK ||
            snprintf(path,sizeof path,"%s/RESOURCE_GAP",dir)>=(int)sizeof path) return 0;
        if (lstat(path,&st)==0) return 1;
    }
    if (pc_ln_cursor_read(lease->history_root,lease->lineage_id,&cursor)==PC_LN_OK) turn=cursor.turn;
    if (pc_ln_lineage_subpath(lease->history_root,lease->lineage_id,"conductor",dir,sizeof dir)!=PC_LN_OK) return 0;
    for (i=0;i<2;i++) {
        if (turn==0UL && i==0) continue;
        if (snprintf(path,sizeof path,"%s/resource-gap-%06lu",dir,turn+(unsigned long)i)>=(int)sizeof path) return 0;
        if (lstat(path,&st)==0) return 1;
    }
    return 0;
}

/* ---- record writers ------------------------------------------------ */

static void pc_ra_put_vector(pc_rec_builder *b, const char *prefix, const pc_ra_vector *v)
{
    char key[48];
    sprintf(key, "%s.committed_turns", prefix); pc_rec_put_ull(b, key, v->committed_turns);
    sprintf(key, "%s.tokens", prefix); pc_rec_put_ull(b, key, v->tokens);
    sprintf(key, "%s.cost_micros", prefix); pc_rec_put_ull(b, key, v->cost_micros);
    sprintf(key, "%s.active_ms", prefix); pc_rec_put_ull(b, key, v->active_ms);
}

static void pc_ra_get_vector(const pc_rec *r, const char *prefix, pc_ra_vector *v)
{
    char key[48];
    sprintf(key, "%s.committed_turns", prefix); v->committed_turns = pc_rec_ull(r, key);
    sprintf(key, "%s.tokens", prefix); v->tokens = pc_rec_ull(r, key);
    sprintf(key, "%s.cost_micros", prefix); v->cost_micros = pc_rec_ull(r, key);
    sprintf(key, "%s.active_ms", prefix); v->active_ms = pc_rec_ull(r, key);
}

static pc_ra_status pc_ra_store(pc_ra_ledger *l, const char *name, pc_rec_builder *b)
{
    pc_ln_status st;
    if (b->failed) { pc_rec_builder_free(b); return PC_RA_STORE_FAILED; }
    st = pc_ln_write_record(l->lineage, PC_RA_DIR, name, b->data, b->length);
    pc_rec_builder_free(b);
    return (st == PC_LN_OK ? PC_RA_OK : PC_RA_STORE_FAILED);
}

/* G5C9 CD-4/CD-5: a NEW ordinal-bearing record is created exclusively (never replaces a record: a gap can no longer make the
 * next ordinal overwrite an existing one), then the store's high-water mark is advanced to it. */
static pc_ra_status pc_ra_store_new(pc_ra_ledger *l, const char *name, const char *key, unsigned long long ordinal,
                                    pc_rec_builder *b)
{
    pc_ln_status st;
    if (b->failed || l->append_uncertain) { pc_rec_builder_free(b); return PC_RA_STORE_FAILED; }
    st = pc_ln_write_record_new(l->lineage, PC_RA_DIR, name, b->data, b->length);
    pc_rec_builder_free(b);
    if (st == PC_LN_IO_PUBLISHED) {
        /* The mark was not advanced. Withdraw the visible record; if the
         * withdrawal is unconfirmed, no ordinal may be reused until reopen. */
        if (pc_ln_remove_record(l->lineage, PC_RA_DIR, name) != PC_LN_OK) l->append_uncertain = 1;
        return PC_RA_STORE_FAILED;
    }
    if (st != PC_LN_OK) return (st == PC_LN_EXISTS ? PC_RA_SCHEMA_REJECTED : PC_RA_STORE_FAILED);
    st = pc_ln_hwm_set(l->lineage, PC_LN_HWM_RESOURCES, key, ordinal);
    if (st == PC_LN_IO_PUBLISHED) {
        /* The visible mark may name this record. Reopen to reconcile it. */
        l->append_uncertain = 1;
        return PC_RA_STORE_FAILED;
    }
    if (st != PC_LN_OK) {
        /* F15: discard the just-created record when its high-water mark could not be written. */
        if (pc_ln_remove_record(l->lineage, PC_RA_DIR, name) != PC_LN_OK) l->append_uncertain = 1;
        return PC_RA_STORE_FAILED;
    }
    return PC_RA_OK;
}

static pc_ra_status pc_ra_write_epoch(pc_ra_ledger *l, const pc_ra_epoch_rec *e)   /* epochs are created, never rewritten */
{
    pc_rec_builder b;
    char name[24];
    sprintf(name, "E-%06lu", e->ordinal);
    pc_rec_builder_init(&b, PC_RA_SCHEMA_EPOCH);
    pc_rec_put_ull(&b, "epoch", e->ordinal);
    pc_rec_put_ull(&b, "opened_ms", e->opened_ms);
    pc_ra_put_vector(&b, "limit", &e->limits);
    pc_ra_put_vector(&b, "baseline", &e->baseline);
    return pc_ra_store_new(l, name, "E", (unsigned long long)e->ordinal, &b);
}

static pc_ra_status pc_ra_write_turn(pc_ra_ledger *l, int index)
{
    pc_rec_builder b;
    char name[24];
    sprintf(name, "T-%010d", index + 1);
    pc_rec_builder_init(&b, PC_RA_SCHEMA_TURN);
    pc_rec_put(&b, "segment_id", l->turns[index].segment);
    pc_rec_put_ull(&b, "turn", l->turns[index].turn);
    return pc_ra_store_new(l, name, "T", (unsigned long long)(index + 1), &b);   /* stream A records are append-only */
}

static pc_ra_status pc_ra_write_attempt_as(pc_ra_ledger *l, const pc_ra_attempt_rec *a, int create)
{
    pc_rec_builder b;
    pc_rec_builder_init(&b, PC_RA_SCHEMA_ATTEMPT);
    pc_rec_put(&b, "attempt_id", a->id);
    pc_rec_put(&b, "segment_id", a->segment);
    pc_rec_put_ull(&b, "turn", a->turn);
    pc_rec_put_ull(&b, "state", (unsigned long long)a->state);
    pc_rec_put_ull(&b, "started_ms", a->started_ms);
    pc_rec_put_ull(&b, "ended_ms", a->ended_ms);
    pc_rec_put_ull(&b, "has_usage", (unsigned long long)(a->reported.has_usage ? 1 : 0));
    pc_rec_put_ull(&b, "has_input_tokens", (unsigned long long)(a->reported.has_input_tokens ? 1 : 0));
    pc_rec_put_ull(&b, "has_output_tokens", (unsigned long long)(a->reported.has_output_tokens ? 1 : 0));
    pc_rec_put_ull(&b, "has_total_tokens", (unsigned long long)(a->reported.has_total_tokens ? 1 : 0));
    pc_rec_put_ull(&b, "token_source_validated", (unsigned long long)(a->reported.token_source_validated ? 1 : 0));
    pc_rec_put_ull(&b, "input_tokens", a->reported.input_tokens);
    pc_rec_put_ull(&b, "output_tokens", a->reported.output_tokens);
    pc_rec_put_ull(&b, "total_tokens", a->reported.total_tokens);
    pc_rec_put_ull(&b, "has_cost", (unsigned long long)(a->reported.has_cost ? 1 : 0));
    pc_rec_put_ull(&b, "cost_micros", a->reported.cost_micros);
    pc_rec_put_ull(&b, "http_status", (unsigned long long)(a->reported.http_status > 0 ? a->reported.http_status : 0));
    pc_rec_put_ull(&b, "pricing_present", (unsigned long long)(a->pricing.present ? 1 : 0));
    pc_rec_put(&b, "pricing_model", a->pricing.model);
    pc_rec_put(&b, "pricing_currency", a->pricing.currency);
    pc_rec_put(&b, "pricing_input_per_million", a->pricing.input_per_million);
    pc_rec_put(&b, "pricing_output_per_million", a->pricing.output_per_million);
    if (create) return pc_ra_store_new(l, a->id, "A", strtoull(a->id + 2, NULL, 10), &b);
    return pc_ra_store(l, a->id, &b);
}

static pc_ra_status pc_ra_write_attempt(pc_ra_ledger *l, const pc_ra_attempt_rec *a) { return pc_ra_write_attempt_as(l, a, 0); }

static pc_ra_status pc_ra_write_interval_as(pc_ra_ledger *l, const pc_ra_interval_rec *iv, int create)
{
    pc_rec_builder b;
    pc_rec_builder_init(&b, PC_RA_SCHEMA_INTERVAL);
    pc_rec_put(&b, "interval_id", iv->id);
    pc_rec_put(&b, "segment_id", iv->segment);
    pc_rec_put_ull(&b, "state", (unsigned long long)iv->state);
    pc_rec_put_ull(&b, "started_ms", iv->started_ms);
    pc_rec_put_ull(&b, "durable_ms", iv->durable_ms);
    pc_rec_put_ull(&b, "ended_ms", iv->ended_ms);
    if (create) return pc_ra_store_new(l, iv->id, "I", strtoull(iv->id + 2, NULL, 10), &b);
    return pc_ra_store(l, iv->id, &b);
}

static pc_ra_status pc_ra_write_interval(pc_ra_ledger *l, const pc_ra_interval_rec *iv) { return pc_ra_write_interval_as(l, iv, 0); }

/* ---- usage --------------------------------------------------------- */

static unsigned long long pc_ra_attempt_tokens(const pc_ra_attempt_rec *a, int *saturated)
{
    if (saturated != NULL) *saturated=0;
    if (a->state != PC_RA_ATTEMPT_REPORTED || !a->reported.has_usage || !a->reported.token_source_validated) return 0ULL;
    if (a->reported.has_total_tokens || a->reported.total_tokens > 0ULL) return a->reported.total_tokens;
    if (ULLONG_MAX - a->reported.input_tokens < a->reported.output_tokens) { if(saturated)*saturated=1; return ULLONG_MAX; }
    return a->reported.input_tokens + a->reported.output_tokens;
}

/* Contributions are adjusted only when the accepted in-memory record changes. */
#define PC_RA_ADJUST(field, value) do { unsigned long long v_=(unsigned long long)(value); if (add) (field)+=v_; else (field)-=v_; } while (0)
#define PC_RA_ADJUST_BOUNDED(field, value, bit) do { unsigned long long v_=(unsigned long long)(value); if (add) { if (ULLONG_MAX-(field)<v_) { (field)=ULLONG_MAX; s->lower_bound_dimensions|=(bit); } else (field)+=v_; } else (field)-=v_; } while (0)
static void pc_ra_attempt_contribution(pc_ra_summary *s, const pc_ra_attempt_rec *a, int add)
{
    int tokenSaturated=0;
    unsigned long long tokens=pc_ra_attempt_tokens(a,&tokenSaturated);
    PC_RA_ADJUST_BOUNDED(s->usage.tokens,tokens,2U);
    if (add && tokenSaturated) s->lower_bound_dimensions|=2U;
    PC_RA_ADJUST_BOUNDED(s->usage.cost_micros, (a->state==PC_RA_ATTEMPT_REPORTED && a->reported.has_cost) ? a->reported.cost_micros : 0ULL,4U);
    PC_RA_ADJUST(s->attempts,1);
    PC_RA_ADJUST(s->attempts_reported,a->state==PC_RA_ATTEMPT_REPORTED);
    PC_RA_ADJUST(s->attempts_unreported,a->state==PC_RA_ATTEMPT_CONSUMPTION_UNREPORTED);
    PC_RA_ADJUST(s->attempts_tokens_unmeasured,a->state!=PC_RA_ATTEMPT_REPORTED || !a->reported.has_usage || !a->reported.token_source_validated || (!a->reported.has_total_tokens && !(a->reported.has_input_tokens && a->reported.has_output_tokens)));
    PC_RA_ADJUST(s->attempts_cost_unmeasured,a->state!=PC_RA_ATTEMPT_REPORTED || !a->reported.has_cost);
    if (a->state==PC_RA_ATTEMPT_REPORTED && a->reported.token_source_validated) { PC_RA_ADJUST_BOUNDED(s->input_tokens,a->reported.input_tokens,0U); PC_RA_ADJUST_BOUNDED(s->output_tokens,a->reported.output_tokens,0U); }
    PC_RA_ADJUST(s->input_tokens_unmeasured,a->state!=PC_RA_ATTEMPT_REPORTED || !a->reported.token_source_validated || !a->reported.has_input_tokens);
    PC_RA_ADJUST(s->output_tokens_unmeasured,a->state!=PC_RA_ATTEMPT_REPORTED || !a->reported.token_source_validated || !a->reported.has_output_tokens);
}
static void pc_ra_interval_contribution(pc_ra_summary *s, const pc_ra_interval_rec *iv, int add)
{
    unsigned long long end=(iv->state==PC_RA_INTERVAL_OPEN ? iv->durable_ms : iv->ended_ms);
    PC_RA_ADJUST_BOUNDED(s->usage.active_ms,end>iv->started_ms ? end-iv->started_ms : 0ULL,8U);
    PC_RA_ADJUST(s->intervals_lower_bound,iv->state==PC_RA_INTERVAL_LOWER_BOUND);
}
#undef PC_RA_ADJUST
#undef PC_RA_ADJUST_BOUNDED
static void pc_ra_build_summary(pc_ra_ledger *l)
{
    int i; memset(&l->summary,0,sizeof(l->summary));
    l->summary.usage.committed_turns=(unsigned long long)l->nturns;
    for(i=0;i<l->nattempts;i++) pc_ra_attempt_contribution(&l->summary,&l->attempts[i],1);
    for(i=0;i<l->nintervals;i++) pc_ra_interval_contribution(&l->summary,&l->intervals[i],1);
}
void pc_ra_summarize(const pc_ra_ledger *l, pc_ra_summary *out)
{
    memset(out,0,sizeof(*out)); if(l==NULL) return; *out=l->summary;
    if(out->attempts_tokens_unmeasured>0ULL) out->lower_bound_dimensions|=2U;
    if(out->attempts_cost_unmeasured>0ULL) out->lower_bound_dimensions|=4U;
    if(out->intervals_lower_bound>0ULL) out->lower_bound_dimensions|=8U;
}

/* ---- load / recovery ----------------------------------------------- */

/* In-memory index only: durable turn records remain the authority. Slots hold
 * array index + 1, so zero represents empty and reallocation never invalidates it. */
static size_t pc_ra_turn_hash(const char *segment, unsigned long turn)
{
    size_t h = (size_t)2166136261UL; const unsigned char *p=(const unsigned char *)segment;
    while (*p) { h=(h ^ *p++) * (size_t)16777619UL; }
    while (turn) { h=(h ^ (turn & 255UL)) * (size_t)16777619UL; turn >>= 8; }
    return h;
}
static int pc_ra_has_turn(const pc_ra_ledger *l, const char *segment, unsigned long turn)
{
    size_t slot; int index;
    if (l->turn_index_capacity==0U) return 0;
    slot=pc_ra_turn_hash(segment,turn) & (l->turn_index_capacity-1U);
    while ((index=l->turn_index[slot])!=0) {
        const pc_ra_turn_rec *row=&l->turns[index-1];
        if (row->turn==turn && strcmp(row->segment,segment)==0) return 1;
        slot=(slot+1U) & (l->turn_index_capacity-1U);
    }
    return 0;
}
static int pc_ra_turn_index_reserve(pc_ra_ledger *l)
{
    size_t cap, slot; int *index; int i;
    if (l->turn_index_capacity && ((size_t)l->nturns+1U) <= l->turn_index_capacity/2U) return 1;
    if (l->turn_index_capacity > ((size_t)-1)/2U/sizeof(int)) return 0;
    cap=(l->turn_index_capacity ? l->turn_index_capacity*2U : 128U);
    index=(int *)calloc(cap,sizeof(int)); if (index==NULL) return 0;
    for (i=0;i<l->nturns;i++) {
        slot=pc_ra_turn_hash(l->turns[i].segment,l->turns[i].turn) & (cap-1U);
        while (index[slot]) slot=(slot+1U) & (cap-1U);
        index[slot]=i+1;
    }
    free(l->turn_index); l->turn_index=index; l->turn_index_capacity=cap; return 1;
}
static void pc_ra_turn_index_add(pc_ra_ledger *l, int i)
{
    size_t slot=pc_ra_turn_hash(l->turns[i].segment,l->turns[i].turn) & (l->turn_index_capacity-1U);
    while (l->turn_index[slot]) slot=(slot+1U) & (l->turn_index_capacity-1U);
    l->turn_index[slot]=i+1;
}

/* G5C9 CD-4: the ordinal of a canonical resource record name (fixed width after the two-character prefix). */
static int pc_ra_name_ordinal(const char *n, size_t width, unsigned long long *out)
{
    size_t i;
    unsigned long long v = 0ULL;
    if (strlen(n) != 2U + width) return 0;
    for (i = 2U; i < 2U + width; i++) {
        if (n[i] < '0' || n[i] > '9') return 0;
        v = v * 10ULL + (unsigned long long)(n[i] - '0');
    }
    if (v == 0ULL) return 0;
    *out = v;
    return 1;
}

/* G5C9 CD-4/CD-5: every stream is 1..M contiguous and M agrees with the lineage high-water mark (M == mark, or M == mark+1
 * after an interrupted mark advance, which is rolled forward here under the lineage lease).  A lost record anywhere,
 * including the newest epoch / attempt / interval / turn, fails the open instead of silently lowering usage or reverting
 * the budget epoch. */
static pc_ra_status pc_ra_hwm_settle(pc_ra_ledger *l, const char *key, unsigned long long max_present,
                                     unsigned long long present)
{
    unsigned long long mark = 0ULL;
    int roll = 0;
    pc_ln_status st = pc_ln_hwm_read(l->lineage->history_root, l->lineage->lineage_id, PC_LN_HWM_RESOURCES, key, &mark);
    if (st != PC_LN_OK) return (st == PC_LN_SCHEMA_REJECTED ? PC_RA_SCHEMA_REJECTED : PC_RA_STORE_FAILED);
    if (pc_ln_hwm_check(max_present, present, mark, 1, &roll) != PC_LN_OK) return PC_RA_SCHEMA_REJECTED;
    if (roll) {
        char dir[PC_LN_PATH_MAX], path[PC_LN_PATH_MAX];
        /* A failed withdrawal may have left the new ordinal visible. */
        if (pc_ln_fence_check(l->lineage) != PC_LN_OK ||
            pc_ln_lineage_subpath(l->lineage->history_root, l->lineage->lineage_id, PC_RA_DIR, dir, sizeof dir) != PC_LN_OK ||
            (size_t)snprintf(path, sizeof path, "%s/record", dir) >= sizeof path ||
            pc_df_sync_parent_directory(path) != 0 ||
            pc_ln_hwm_set(l->lineage, PC_LN_HWM_RESOURCES, key, max_present) != PC_LN_OK) return PC_RA_STORE_FAILED;
    }
    if (max_present != 0ULL) {
        char dir[PC_LN_PATH_MAX], path[PC_LN_PATH_MAX];
        if (pc_ln_fence_check(l->lineage) != PC_LN_OK ||
            pc_ln_lineage_subpath(l->lineage->history_root, l->lineage->lineage_id, "hwm", dir, sizeof dir) != PC_LN_OK ||
            (size_t)snprintf(path, sizeof path, "%s/%s", dir, PC_LN_HWM_RESOURCES) >= sizeof path ||
            pc_df_sync_parent_directory(path) != 0) return PC_RA_STORE_FAILED;
    }
    return PC_RA_OK;
}

static pc_ra_status pc_ra_load(pc_ra_ledger *l)
{
    char **names = NULL;
    int count = 0, i;
    unsigned long long ord, max_e = 0ULL, max_t = 0ULL, max_a = 0ULL, max_i = 0ULL;
    pc_ln_status st = pc_rec_list(l->lineage->history_root, l->lineage->lineage_id,
                                  PC_RA_DIR, &names, &count);
    if (st != PC_LN_OK) return PC_RA_STORE_FAILED;
    for (i = 0; i < count; i++) {
        char path[PC_LN_PATH_MAX];
        pc_rec r;
        const char *n = names[i];
        if (pc_rec_path(l->lineage->history_root, l->lineage->lineage_id, PC_RA_DIR, n,
                        path, sizeof(path)) != PC_LN_OK ||
            !pc_rec_parse_file(path, &r)) {
            pc_rec_names_free(names, count);
            return PC_RA_SCHEMA_REJECTED;
        }
        if ((strncmp(n, "E-", 2) == 0 && !pc_ra_name_ordinal(n, 6U, &ord)) ||
            (strncmp(n, "E-", 2) != 0 && !pc_ra_name_ordinal(n, 10U, &ord))) goto schema;   /* G5C9: canonical names only */
        if (strncmp(n, "E-", 2) == 0 && ord > max_e) max_e = ord;
        if (strncmp(n, "T-", 2) == 0 && ord > max_t) max_t = ord;
        if (strncmp(n, "A-", 2) == 0 && ord > max_a) max_a = ord;
        if (strncmp(n, "I-", 2) == 0 && ord > max_i) max_i = ord;
        if (strncmp(n, "E-", 2) == 0 && pc_rec_schema_is(&r, PC_RA_SCHEMA_EPOCH)) {
            pc_ra_epoch_rec *p = (pc_ra_epoch_rec *)pc_ra_grow(l->epochs, l->nepochs, &l->epoch_capacity, sizeof(*p));
            if (p == NULL) goto oom;
            l->epochs = p;
            memset(&p[l->nepochs], 0, sizeof(*p));
            p[l->nepochs].ordinal = (unsigned long)pc_rec_ull(&r, "epoch");
            p[l->nepochs].opened_ms = pc_rec_ull(&r, "opened_ms");
            pc_ra_get_vector(&r, "limit", &p[l->nepochs].limits);
            pc_ra_get_vector(&r, "baseline", &p[l->nepochs].baseline);
            if (p[l->nepochs].ordinal != (unsigned long)(l->nepochs + 1)) goto schema;
            l->nepochs++;
        } else if (strncmp(n, "T-", 2) == 0 && pc_rec_schema_is(&r, PC_RA_SCHEMA_TURN)) {
            pc_ra_turn_rec *p = (pc_ra_turn_rec *)pc_ra_grow(l->turns, l->nturns, &l->turn_capacity, sizeof(*p));
            if (p == NULL) goto oom;
            l->turns = p;
            pc_ra_copy_id(p[l->nturns].segment, pc_rec_get(&r, "segment_id"));
            p[l->nturns].turn = (unsigned long)pc_rec_ull(&r, "turn");
            if (pc_ra_has_turn(l, p[l->nturns].segment, p[l->nturns].turn)) goto schema;
            if (!pc_ra_turn_index_reserve(l)) goto oom;
            pc_ra_turn_index_add(l, l->nturns); l->nturns++;
        } else if (strncmp(n, "A-", 2) == 0 && pc_rec_schema_is(&r, PC_RA_SCHEMA_ATTEMPT)) {
            pc_ra_attempt_rec *p = (pc_ra_attempt_rec *)pc_ra_grow(l->attempts, l->nattempts, &l->attempt_capacity, sizeof(*p));
            pc_ra_attempt_rec *a;
            if (p == NULL) goto oom;
            l->attempts = p;
            a = &p[l->nattempts];
            memset(a, 0, sizeof(*a));
            pc_ra_copy_id(a->id, pc_rec_get(&r, "attempt_id"));
            if (strcmp(a->id, n) != 0) goto schema;
            pc_ra_copy_id(a->segment, pc_rec_get(&r, "segment_id"));
            a->turn = (unsigned long)pc_rec_ull(&r, "turn");
            if (pc_rec_ull(&r, "state") > (unsigned long long)PC_RA_ATTEMPT_CONSUMPTION_UNREPORTED) goto schema;
            a->state = (pc_ra_attempt_state)(int)pc_rec_ull(&r, "state");
            a->started_ms = pc_rec_ull(&r, "started_ms");
            a->ended_ms = pc_rec_ull(&r, "ended_ms");
            a->reported.has_usage = (int)pc_rec_ull(&r, "has_usage");
            { const char *validated=pc_rec_get(&r,"token_source_validated");
              a->reported.token_source_validated=(validated!=NULL && strcmp(validated,"1")==0); }
            /* Legacy attempts do not distinguish an absent zero from a
             * reported zero. Retain their values and disclose uncertainty. */
            { const char *hi=pc_rec_get(&r,"has_input_tokens"), *ho=pc_rec_get(&r,"has_output_tokens"), *ht=pc_rec_get(&r,"has_total_tokens");
              /* Presence metadata was added after the original journal format.
               * Missing or malformed flags make the split unknown, not a gate. */
              if (hi!=NULL && ho!=NULL && (strcmp(hi,"0")==0 || strcmp(hi,"1")==0) && (strcmp(ho,"0")==0 || strcmp(ho,"1")==0)) {
                  a->reported.has_input_tokens=(strcmp(hi,"1")==0); a->reported.has_output_tokens=(strcmp(ho,"1")==0);
              }
              if (ht!=NULL && (strcmp(ht,"0")==0 || strcmp(ht,"1")==0)) a->reported.has_total_tokens=(strcmp(ht,"1")==0);
            }
            a->reported.input_tokens = pc_rec_ull(&r, "input_tokens");
            a->reported.output_tokens = pc_rec_ull(&r, "output_tokens");
            a->reported.total_tokens = pc_rec_ull(&r, "total_tokens");
            a->reported.has_cost = (int)pc_rec_ull(&r, "has_cost");
            a->reported.cost_micros = pc_rec_ull(&r, "cost_micros");
            a->reported.http_status = (int)pc_rec_ull(&r, "http_status");
            if (pc_rec_get(&r,"pricing_present")!=NULL) {
                const char *model=pc_rec_get(&r,"pricing_model"), *currency=pc_rec_get(&r,"pricing_currency");
                const char *input=pc_rec_get(&r,"pricing_input_per_million"), *output=pc_rec_get(&r,"pricing_output_per_million");
                const char *present=pc_rec_get(&r,"pricing_present");
                /* Optional pricing is observational. An invalid or incomplete
                 * snapshot is unknown, not authority to refuse recovery. */
                if ((strcmp(present,"0")==0 || strcmp(present,"1")==0) && model!=NULL && currency!=NULL && input!=NULL && output!=NULL &&
                    strlen(model)<sizeof(a->pricing.model) && strlen(currency)<sizeof(a->pricing.currency) &&
                    strlen(input)<sizeof(a->pricing.input_per_million) && strlen(output)<sizeof(a->pricing.output_per_million)) {
                    a->pricing.present=(strcmp(present,"1")==0); strcpy(a->pricing.model,model); strcpy(a->pricing.currency,currency);
                    strcpy(a->pricing.input_per_million,input); strcpy(a->pricing.output_per_million,output);
                }
            }
            l->nattempts++;
        } else if (strncmp(n, "I-", 2) == 0 && pc_rec_schema_is(&r, PC_RA_SCHEMA_INTERVAL)) {
            pc_ra_interval_rec *p = (pc_ra_interval_rec *)pc_ra_grow(l->intervals, l->nintervals, &l->interval_capacity, sizeof(*p));
            pc_ra_interval_rec *iv;
            if (p == NULL) goto oom;
            l->intervals = p;
            iv = &p[l->nintervals];
            memset(iv, 0, sizeof(*iv));
            pc_ra_copy_id(iv->id, pc_rec_get(&r, "interval_id"));
            if (strcmp(iv->id, n) != 0) goto schema;
            pc_ra_copy_id(iv->segment, pc_rec_get(&r, "segment_id"));
            if (pc_rec_ull(&r, "state") > (unsigned long long)PC_RA_INTERVAL_LOWER_BOUND) goto schema;
            iv->state = (pc_ra_interval_state)(int)pc_rec_ull(&r, "state");
            iv->started_ms = pc_rec_ull(&r, "started_ms");
            iv->durable_ms = pc_rec_ull(&r, "durable_ms");
            iv->ended_ms = pc_rec_ull(&r, "ended_ms");
            l->nintervals++;
        } else {
            goto schema;
        }
        if (pc_rec_field_error(&r)) goto schema;   /* C15 PER-MA-01 */
        pc_rec_free(&r);
        continue;
    schema:
        pc_rec_free(&r);
        pc_rec_names_free(names, count);
        return PC_RA_SCHEMA_REJECTED;
    oom:
        pc_rec_free(&r);
        pc_rec_names_free(names, count);
        return PC_RA_STORE_FAILED;
    }
    pc_rec_names_free(names, count);
    {
        unsigned long long nt = 0ULL;
        pc_ra_status hs;
        for (i = 0; i < l->nturns; i++) nt++;
        hs = pc_ra_hwm_settle(l, "E", max_e, (unsigned long long)l->nepochs);
        if (hs == PC_RA_OK) hs = pc_ra_hwm_settle(l, "T", max_t, nt);
        if (hs == PC_RA_OK) hs = pc_ra_hwm_settle(l, "A", max_a, (unsigned long long)l->nattempts);
        if (hs == PC_RA_OK) hs = pc_ra_hwm_settle(l, "I", max_i, (unsigned long long)l->nintervals);
        if (hs != PC_RA_OK) return hs;
    }
    return PC_RA_OK;
}

static pc_ra_status pc_ra_append_turn(pc_ra_ledger *l, const char *segment, unsigned long turn)
{
    pc_ra_turn_rec *p;
    pc_ra_status st;
    if (pc_ra_has_turn(l, segment, turn)) return PC_RA_OK;
    if (!pc_ra_turn_index_reserve(l)) return PC_RA_STORE_FAILED;
    p = (pc_ra_turn_rec *)pc_ra_grow(l->turns, l->nturns, &l->turn_capacity, sizeof(*p));
    if (p == NULL) return PC_RA_STORE_FAILED;
    l->turns = p;
    pc_ra_copy_id(p[l->nturns].segment, segment);
    p[l->nturns].turn = turn;
    st = pc_ra_write_turn(l, l->nturns);
    if (st == PC_RA_OK) { pc_ra_turn_index_add(l, l->nturns); l->nturns++; l->summary.usage.committed_turns=(unsigned long long)l->nturns; }
    return st;
}

static pc_ra_status pc_ra_recover(pc_ra_ledger *l)
{
    int i;
    pc_ln_cursor cursor;
    pc_ln_status cursor_status;
    pc_ra_status st;
    /* The lineage lease is exclusive, so an attempt or interval still open
     * at open time belongs to a process that no longer exists. */
    for (i = 0; i < l->nattempts; i++) {
        if (l->attempts[i].state != PC_RA_ATTEMPT_STARTED) continue;
        l->attempts[i].state = PC_RA_ATTEMPT_CONSUMPTION_UNREPORTED;
        memset(&l->attempts[i].reported, 0, sizeof(l->attempts[i].reported));
        l->attempts[i].ended_ms = l->attempts[i].started_ms;
        st = pc_ra_write_attempt(l, &l->attempts[i]);
        if (st != PC_RA_OK) return st;
    }
    for (i = 0; i < l->nintervals; i++) {
        if (l->intervals[i].state != PC_RA_INTERVAL_OPEN) continue;
        l->intervals[i].state = PC_RA_INTERVAL_LOWER_BOUND;
        l->intervals[i].ended_ms = l->intervals[i].durable_ms;
        st = pc_ra_write_interval(l, &l->intervals[i]);
        if (st != PC_RA_OK) return st;
    }
    /* Stream A is keyed by the canonical cursor: a commit whose stream-A
     * record was not yet written receives it exactly once. */
    cursor_status = pc_ln_cursor_read(l->lineage->history_root, l->lineage->lineage_id, &cursor);
    if (cursor_status == PC_LN_NOT_FOUND) return (l->nturns == 0 ? PC_RA_OK : PC_RA_SCHEMA_REJECTED);
    if (cursor_status != PC_LN_OK) return PC_RA_STORE_FAILED;
    if (cursor.turn > 0UL)
        return pc_ra_append_turn(l, cursor.segment_id, cursor.turn);
    return PC_RA_OK;
}

pc_ra_ledger *pc_ra_open(const pc_ln_lease *lineage, const char *segment_id,
                         unsigned long long now_ms, pc_ra_status *status)
{
    pc_ra_ledger *l;
    pc_ra_status st;
    if (status != NULL) *status = PC_RA_INVALID_ARGUMENT;
    if (lineage == NULL || lineage->kind != PC_LN_LEASE_LINEAGE ||
        !pc_ln_identifier_valid(segment_id))
        return NULL;
    l = (pc_ra_ledger *)calloc(1U, sizeof(*l));
    if (l == NULL) { if (status != NULL) *status = PC_RA_STORE_FAILED; return NULL; }
    l->lineage = lineage;
    l->open_interval = -1;
    pc_ra_copy_id(l->segment, segment_id);
    st = pc_ra_load(l);
    if (st == PC_RA_OK && l->nepochs == 0) {
        /* Preserve the historical no-epoch integrity check unless a fenced
         * resource-gap marker proves accounting was unavailable. With no
         * budget authority, that marker permits a new observational ledger
         * while keeping the prior usage explicitly unknown. */
        pc_ln_cursor probe;
        pc_ln_status cst = pc_ln_cursor_read(lineage->history_root, lineage->lineage_id, &probe);
        if (cst != PC_LN_NOT_FOUND && !(cst == PC_LN_OK && pc_ra_retained_observation_gap(lineage)))
            st = (cst == PC_LN_OK ? PC_RA_SCHEMA_REJECTED : PC_RA_STORE_FAILED);
    }
    if (st == PC_RA_OK) st = pc_ra_recover(l);
    if (st == PC_RA_OK && l->nepochs == 0) {
        pc_ra_epoch_rec e;
        memset(&e, 0, sizeof(e));
        e.ordinal = 1UL;
        e.opened_ms = now_ms;
        st = pc_ra_write_epoch(l, &e);
        if (st == PC_RA_OK) {
            l->epochs = (pc_ra_epoch_rec *)malloc(64U * sizeof(pc_ra_epoch_rec));
            if (l->epochs == NULL) st = PC_RA_STORE_FAILED;
            else { l->epochs[0] = e; l->nepochs = 1; l->epoch_capacity = 64; }
        }
    }
    if (status != NULL) *status = st;
    if (st != PC_RA_OK) { pc_ra_close(l); return NULL; }
    pc_ra_build_summary(l);
    return l;
}

void pc_ra_close(pc_ra_ledger *l)
{
    if (l == NULL) return;
    free(l->epochs);
    free(l->turns);
    free(l->turn_index);
    free(l->attempts);
    free(l->intervals);
    free(l);
}

/* ---- streams ------------------------------------------------------- */

static int pc_ra_attempt_index(const pc_ra_ledger *l, const char *id)
{
    unsigned long long ordinal=0ULL; size_t i;
    if (l==NULL || id==NULL || strlen(id)!=12U || id[0]!='A' || id[1]!='-') return -1;
    for(i=2U;i<12U;i++) { if(id[i]<'0' || id[i]>'9') return -1; ordinal=ordinal*10ULL+(unsigned long long)(id[i]-'0'); }
    if(ordinal==0ULL || ordinal>(unsigned long long)l->nattempts) return -1;
    if(strcmp(l->attempts[(int)(ordinal-1ULL)].id,id)!=0) return -1;
    return (int)(ordinal-1ULL);
}
static pc_ra_attempt_rec *pc_ra_find_attempt(pc_ra_ledger *l, const char *id)
{
    int i=pc_ra_attempt_index(l,id); return i<0 ? NULL : &l->attempts[i];
}

static pc_ra_status pc_ra_attempt_start(pc_ra_ledger *l, unsigned long turn, unsigned long long now_ms,
                                       char *attempt_id_out, size_t cap, const pc_ra_pricing *pricing);


pc_ra_status pc_ra_attempt_begin_priced(pc_ra_ledger *l, unsigned long turn, unsigned long long now_ms,
                                        const pc_ra_pricing *pricing, char *attempt_id_out, size_t cap)
{ return pc_ra_attempt_start(l,turn,now_ms,attempt_id_out,cap,pricing); }

int pc_ra_attempt_count(const pc_ra_ledger *l) { return l!=NULL ? l->nattempts : 0; }
int pc_ra_attempt_detail_at(const pc_ra_ledger *l, int index, pc_ra_attempt_detail *detail)
{
    if (l==NULL || detail==NULL || index<0 || index>=l->nattempts) return 0;
    detail->state=l->attempts[index].state; detail->reported=l->attempts[index].reported;
    detail->pricing=l->attempts[index].pricing; return 1;
}

int pc_ra_attempt_detail_named(const pc_ra_ledger *l, const char *id, pc_ra_attempt_detail *detail)
{
    int i=pc_ra_attempt_index(l,id); return i<0 ? 0 : pc_ra_attempt_detail_at(l,i,detail);
}


static pc_ra_status pc_ra_attempt_start(pc_ra_ledger *l, unsigned long turn, unsigned long long now_ms,
                                       char *attempt_id_out, size_t cap, const pc_ra_pricing *pricing)
{
    pc_ra_attempt_rec *p, a;
    pc_ra_status st;
    if (l == NULL || attempt_id_out == NULL || cap < 13U) return PC_RA_INVALID_ARGUMENT;
    attempt_id_out[0] = '\0';
    if (l->open_interval >= 0) {
        st = pc_ra_interval_checkpoint(l, now_ms);
        if (st != PC_RA_OK) return st;
    }
    memset(&a, 0, sizeof(a));
    if (pricing!=NULL) {
        if ((pricing->present!=0 && pricing->present!=1) || memchr(pricing->model,'\0',sizeof(pricing->model))==NULL ||
            memchr(pricing->currency,'\0',sizeof(pricing->currency))==NULL || memchr(pricing->input_per_million,'\0',sizeof(pricing->input_per_million))==NULL ||
            memchr(pricing->output_per_million,'\0',sizeof(pricing->output_per_million))==NULL) return PC_RA_INVALID_ARGUMENT;
        a.pricing=*pricing;
    }
    sprintf(a.id, "A-%010d", l->nattempts + 1);
    pc_ra_copy_id(a.segment, l->segment);
    a.turn = turn;
    a.state = PC_RA_ATTEMPT_STARTED;
    a.started_ms = now_ms;
    p = (pc_ra_attempt_rec *)pc_ra_grow(l->attempts, l->nattempts, &l->attempt_capacity, sizeof(*p));
    if (p == NULL) return PC_RA_STORE_FAILED;
    l->attempts = p;
    st = pc_ra_write_attempt_as(l, &a, 1);     /* durable at its start; G5C9: created exclusively, mark advanced */
    if (st != PC_RA_OK) return st;
    l->attempts[l->nattempts++] = a;
    pc_ra_attempt_contribution(&l->summary,&a,1);
    strcpy(attempt_id_out, a.id);
    return PC_RA_OK;
}

pc_ra_status pc_ra_attempt_end(pc_ra_ledger *l, const char *attempt_id,
                               const pc_ra_consumption *reported,
                               unsigned long long now_ms)
{
    pc_ra_attempt_rec *a, updated;
    pc_ra_status st;
    if (l == NULL || attempt_id == NULL) return PC_RA_INVALID_ARGUMENT;
    a = pc_ra_find_attempt(l, attempt_id);
    if (a == NULL) return PC_RA_INVALID_ARGUMENT;
    if (a->state != PC_RA_ATTEMPT_STARTED) return PC_RA_OK;   /* exactly once */
    updated = *a;
    /* Rev5 closure (Haiku W1-25-007): an attempt that ended without any reported consumption (no usage and no cost, e.g. a failed
     * provider call) is CONSUMPTION_UNREPORTED, exactly as recovery labels an attempt it never saw end.  Before, every live end was
     * REPORTED, so the summary's unreported count (the user-visible "lower bound" disclosure) missed live failures. */
    updated.state = (reported != NULL && (reported->has_usage || reported->has_cost)) ? PC_RA_ATTEMPT_REPORTED
                                                                                   : PC_RA_ATTEMPT_CONSUMPTION_UNREPORTED;
    updated.ended_ms = now_ms;
    if (reported != NULL) updated.reported = *reported;
    else memset(&updated.reported, 0, sizeof(updated.reported));
    st = pc_ra_write_attempt(l, &updated);
    if (st != PC_RA_OK) return st;
    if ((l->summary.lower_bound_dimensions & (2U|4U)) != 0U || l->summary.input_tokens==ULLONG_MAX || l->summary.output_tokens==ULLONG_MAX) {
        *a=updated; pc_ra_build_summary(l);
    } else {
        pc_ra_attempt_contribution(&l->summary,a,0);
        *a=updated;
        pc_ra_attempt_contribution(&l->summary,a,1);
    }
    if (l->open_interval >= 0) return pc_ra_interval_checkpoint(l, now_ms);
    return PC_RA_OK;
}

pc_ra_status pc_ra_turn_committed(pc_ra_ledger *l, const char *segment_id, unsigned long turn)
{
    if (l == NULL || !pc_ln_identifier_valid(segment_id) || turn == 0UL) return PC_RA_INVALID_ARGUMENT;
    if (PC_FAULT_FAILS("C05.RESOURCE.TURN_ACCOUNTING_WRITE")) return PC_RA_STORE_FAILED;
    return pc_ra_append_turn(l, segment_id, turn);
}

pc_ra_status pc_ra_interval_open(pc_ra_ledger *l, unsigned long long now_ms)
{
    pc_ra_interval_rec *p, iv;
    pc_ra_status st;
    if (l == NULL) return PC_RA_INVALID_ARGUMENT;
    if (l->open_interval >= 0) return PC_RA_OK;
    memset(&iv, 0, sizeof(iv));
    sprintf(iv.id, "I-%010d", l->nintervals + 1);
    pc_ra_copy_id(iv.segment, l->segment);
    iv.state = PC_RA_INTERVAL_OPEN;
    iv.started_ms = iv.durable_ms = now_ms;
    p = (pc_ra_interval_rec *)pc_ra_grow(l->intervals, l->nintervals, &l->interval_capacity, sizeof(*p));
    if (p == NULL) return PC_RA_STORE_FAILED;
    l->intervals = p;
    st = pc_ra_write_interval_as(l, &iv, 1);   /* durable at its start; G5C9: created exclusively, mark advanced */
    if (st != PC_RA_OK) return st;
    l->intervals[l->nintervals] = iv;
    pc_ra_interval_contribution(&l->summary,&iv,1);
    l->open_interval = l->nintervals++;
    return PC_RA_OK;
}

pc_ra_status pc_ra_interval_checkpoint(pc_ra_ledger *l, unsigned long long now_ms)
{
    pc_ra_interval_rec updated;
    pc_ra_status st;
    if (l == NULL) return PC_RA_INVALID_ARGUMENT;
    if (l->open_interval < 0) return PC_RA_OK;
    updated = l->intervals[l->open_interval];
    if (now_ms <= updated.durable_ms) return PC_RA_OK;
    updated.durable_ms = now_ms;
    st = pc_ra_write_interval(l, &updated);
    if (st == PC_RA_OK) {
        if ((l->summary.lower_bound_dimensions & 8U) != 0U) { l->intervals[l->open_interval]=updated; pc_ra_build_summary(l); }
        else { pc_ra_interval_contribution(&l->summary,&l->intervals[l->open_interval],0); l->intervals[l->open_interval]=updated; pc_ra_interval_contribution(&l->summary,&updated,1); }
    }
    return st;
}

pc_ra_status pc_ra_interval_close(pc_ra_ledger *l, unsigned long long now_ms)
{
    pc_ra_interval_rec updated;
    pc_ra_status st;
    if (l == NULL) return PC_RA_INVALID_ARGUMENT;
    if (l->open_interval < 0) return PC_RA_OK;
    updated = l->intervals[l->open_interval];
    updated.state = PC_RA_INTERVAL_CLOSED;
    updated.ended_ms = (now_ms > updated.durable_ms ? now_ms : updated.durable_ms);
    updated.durable_ms = updated.ended_ms;
    st = pc_ra_write_interval(l, &updated);
    if (st != PC_RA_OK) return st;
    if ((l->summary.lower_bound_dimensions & 8U) != 0U) { l->intervals[l->open_interval]=updated; pc_ra_build_summary(l); }
    else { pc_ra_interval_contribution(&l->summary,&l->intervals[l->open_interval],0); l->intervals[l->open_interval]=updated; pc_ra_interval_contribution(&l->summary,&updated,1); }
    l->open_interval = -1;
    return PC_RA_OK;
}

/* G5C14b R-G1 */
unsigned long long pc_ra_call_limit(unsigned long long default_limit, unsigned long long requested, unsigned factor, int *clamped)
{
    unsigned long long ceiling;
    if (clamped != NULL) *clamped = 0;
    if (factor == 0U) factor = 1U;
    ceiling = default_limit * (unsigned long long)factor;
    if (default_limit != 0ULL && ceiling / (unsigned long long)factor != default_limit) ceiling = default_limit;   /* overflow: no raise */
    if (requested <= default_limit) return default_limit;
    if (requested > ceiling) { if (clamped != NULL) *clamped = 1; return ceiling; }
    return requested;
}

/* G5C14b R-G1 strict contract */
int pc_ra_call_request_admissible(pc_ra_call_arg_kind kind, long long value, unsigned long long maximum, unsigned long long *out)
{
    if (kind == PC_RA_CALL_ARG_ABSENT) { if (out != NULL) *out = 0ULL; return 1; }
    if (kind != PC_RA_CALL_ARG_INTEGER) return 0;
    if (value < 0LL) return 0;                                   /* never converted to unsigned: no wrap */
    if ((unsigned long long)value > maximum) return 0;
    if (out != NULL) *out = (unsigned long long)value;
    return 1;
}
