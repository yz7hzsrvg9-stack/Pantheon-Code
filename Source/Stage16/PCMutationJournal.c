#include "PCMutationJournal.h"
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
typedef struct {
    unsigned int depth;
    unsigned long open_seq, seq_counter;
    unsigned int section_depth, labelled_depth;
    unsigned int saved_section[PC_MJ_MAX_DEPTH + 1], saved_labelled[PC_MJ_MAX_DEPTH + 1];
    pc_mj_journal j;                 /* the open journal (valid while depth > 0) */
} mj_thread;
static pthread_key_t mj_key; static pthread_once_t mj_once = PTHREAD_ONCE_INIT;
static void mj_free(void *p) { free(p); }
static void mj_make_key(void) { (void)pthread_key_create(&mj_key, mj_free); }
static mj_thread *mj_get(int create)
{
    mj_thread *t;
    (void)pthread_once(&mj_once, mj_make_key);
    t = (mj_thread *)pthread_getspecific(mj_key);
    if (t == NULL && create) { t = (mj_thread *)calloc(1U, sizeof(*t)); if (t != NULL) (void)pthread_setspecific(mj_key, t); }
    return t;
}
static void mj_reset(mj_thread *t) { t->depth = 0U; t->section_depth = 0U; t->labelled_depth = 0U; memset(&t->j, 0, sizeof(t->j)); }

pc_mj_token pc_mj_begin(void)
{
    pc_mj_token k; mj_thread *t = mj_get(1);
    k.seq = 0UL; k.level = 0U;
    if (t == NULL) return k;                                 /* allocation failure: level 0 never matches -> END_MISMATCH */
    if (t->depth >= PC_MJ_MAX_DEPTH) { t->j.overflow = 1; return k; }
    if (t->depth == 0U) { mj_reset(t); t->open_seq = ++t->seq_counter; t->j.seq = t->open_seq; }
    t->saved_section[t->depth] = t->section_depth; t->saved_labelled[t->depth] = t->labelled_depth;
    t->depth++;
    k.seq = t->open_seq; k.level = t->depth;
    return k;
}
int pc_mj_end(pc_mj_token k, pc_mj_journal *out)
{
    mj_thread *t = mj_get(0);
    if (out != NULL) memset(out, 0, sizeof(*out));
    if (t == NULL || t->depth == 0U || k.level == 0U || k.seq != t->open_seq || k.level != t->depth) {
        if (t != NULL && t->depth > 0U) {                    /* an inner scope was skipped: the open journal is uncertain */
            if (out != NULL) { *out = t->j; out->seq = t->open_seq; out->closed = 0; out->aborted = 1; out->levels_unwound = t->depth; }
            mj_reset(t);
        }
        return PC_MJ_END_MISMATCH;
    }
    t->depth--;
    t->section_depth = t->saved_section[t->depth]; t->labelled_depth = t->saved_labelled[t->depth];
    if (t->depth > 0U) return PC_MJ_END_INNER;             /* not outermost: out stays zeroed (seq 0, closed 0) */
    if (out != NULL) { *out = t->j; out->seq = t->open_seq; out->closed = 1; out->aborted = 0; }
    mj_reset(t);
    return PC_MJ_END_OUTERMOST;
}
unsigned int pc_mj_unwind(unsigned int base, pc_mj_journal *out)
{
    mj_thread *t = mj_get(0); unsigned int k;
    if (out != NULL) memset(out, 0, sizeof(*out));
    if (t == NULL || t->depth <= base) return 0U;
    k = t->depth - base;
    if (out != NULL) { out->seq = t->open_seq; out->aborted = 1; out->levels_unwound = k; }
    if (base == 0U) { if (out != NULL) { unsigned int u = out->levels_unwound; *out = t->j; out->seq = t->open_seq; out->aborted = 1; out->levels_unwound = u; } mj_reset(t); }
    else { t->depth = base; t->section_depth = t->saved_section[base]; t->labelled_depth = t->saved_labelled[base]; }
    return k;
}
unsigned int pc_mj_depth(void) { mj_thread *t = mj_get(0); return t ? t->depth : 0U; }
int pc_mj_snapshot(pc_mj_journal *out)
{
    mj_thread *t=mj_get(0);
    if (out==NULL) return 0;
    memset(out,0,sizeof(*out));
    if (t==NULL || t->depth==0U) return 0;
    *out=t->j; out->seq=t->open_seq;
    return 1;
}
unsigned long pc_mj_last_seq(void) { mj_thread *t = mj_get(0); return t ? t->seq_counter : 0UL; }
void pc_mj_note(pc_mj_kind kind, const char *path)
{
    mj_thread *t = mj_get(0); int sec;
    if (t == NULL || t->depth == 0U) return;
    sec = (t->section_depth > 0U ? PC_MJ_HOST_CACHE : PC_MJ_OWNER);
    if (sec == PC_MJ_OWNER) t->j.owner_count++; else t->j.host_count++;
    if (t->j.n < PC_MJ_MAX_ENTRIES) { pc_mj_entry *e = &t->j.e[t->j.n++]; e->kind = (int)kind; e->section = sec;
        strncpy(e->path, path ? path : "", PC_MJ_PATH_MAX - 1); e->path[PC_MJ_PATH_MAX - 1] = '\0'; }
    else t->j.overflow = 1;
}
void pc_mj_confirm_last(const char *path)
{
    mj_thread *t=mj_get(0); unsigned int i;
    if (t==NULL || t->depth==0U || t->j.overflow || path==NULL) return;
    i=t->j.n;
    if (i>0U) {
        pc_mj_entry *e=&t->j.e[i-1U];
        if (e->section==PC_MJ_OWNER && e->kind==PC_MJ_WRITE && !e->confirmed && strcmp(e->path,path)==0) e->confirmed=1;
    }
}
void pc_mj_labelled_enter(void) { mj_thread *t = mj_get(0); if (t && t->depth) t->labelled_depth++; }
void pc_mj_labelled_leave(void) { mj_thread *t = mj_get(0); if (t && t->depth && t->labelled_depth) t->labelled_depth--; }
void pc_mj_host_section_begin(const char *s) { mj_thread *t = mj_get(0); (void)s; if (t && t->depth) t->section_depth++; }
void pc_mj_host_section_end(void) { mj_thread *t = mj_get(0); if (t && t->depth && t->section_depth) t->section_depth--; }
void pc_mj_sync_observed(void)
{
    mj_thread *t = mj_get(0);
    if (t == NULL || t->depth == 0U || t->labelled_depth > 0U) return;
    if (t->section_depth > 0U) t->j.syncs_unlabelled_host++; else t->j.syncs_unlabelled_owner++;
}
