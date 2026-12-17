/* PCMutationJournal: the per-model-call mutation journal (G5C16 RD-14; amend-provenance §7 as amended by amend-final M3).
 *
 * Every durable-write primitive (pc_ln_durable_sync and the owner store writers) notes into the journal of the model call
 * that is open on this thread.  The executor opens and closes it by extending enter/leaveScientificCommitScope to every
 * model call.  The scope is token-checked and depth-correct: only the outermost close fills the journal, and an unbalanced
 * close is reported as a mismatch (HOST MUTATION_SCOPE_UNBALANCED at the caller).  Containment points unwind to the depth
 * at which they were entered.  D2's S3(d) accepts only the journal that this call opened and closed:
 * closed == 1, aborted == 0, before < seq == after, and pc_mj_depth() == 0 after dispatch.
 * In-memory only: pc_mj_note writes nothing durable.  Portable C99 / GCC 4.0: no __thread, no blocks; per thread via
 * pthread keys. */
#ifndef PC_MUTATION_JOURNAL_H
#define PC_MUTATION_JOURNAL_H
#define PC_MJ_MAX_ENTRIES 32
#define PC_MJ_MAX_DEPTH   8
#include "PCLineageCore.h"
#define PC_MJ_PATH_MAX    PC_LN_PATH_MAX
typedef enum { PC_MJ_WRITE = 1, PC_MJ_SYNC, PC_MJ_STORE_WRITE, PC_MJ_STORE_REMOVE } pc_mj_kind;
typedef enum { PC_MJ_OWNER = 1, PC_MJ_HOST_CACHE } pc_mj_section;
typedef struct { int kind; int section; char path[PC_MJ_PATH_MAX]; int confirmed; } pc_mj_entry;
typedef struct { unsigned long seq; unsigned int level; } pc_mj_token;     /* minted by pc_mj_begin, consumed by pc_mj_end */
typedef struct {
    unsigned long seq;               /* the outermost open this journal belongs to; 0 = nothing was filled */
    int closed;                      /* 1 = filled by the outermost pc_mj_end of `seq` */
    int aborted;                     /* 1 = captured by pc_mj_unwind (containment) or a token mismatch */
    unsigned int levels_unwound;     /* scope levels discarded by pc_mj_unwind / a mismatch */
    unsigned long owner_count, host_count, syncs_unlabelled_owner, syncs_unlabelled_host;
    int overflow;
    unsigned int n; pc_mj_entry e[PC_MJ_MAX_ENTRIES];
} pc_mj_journal;
enum { PC_MJ_END_MISMATCH = -1, PC_MJ_END_INNER = 0, PC_MJ_END_OUTERMOST = 1 };

pc_mj_token   pc_mj_begin(void);                                   /* every scope level; the outermost opens */
int           pc_mj_end(pc_mj_token token, pc_mj_journal *out);    /* LIFO-checked; fills out ONLY on the outermost close */
unsigned int  pc_mj_unwind(unsigned int base_depth, pc_mj_journal *out);   /* containment: back to base_depth */
unsigned int  pc_mj_depth(void);
int           pc_mj_snapshot(pc_mj_journal *out);                 /* current in-memory scope; 0 if no scope */
unsigned long pc_mj_last_seq(void);                                /* seq of the latest outermost open on this thread */
void pc_mj_note(pc_mj_kind kind, const char *path);
/* Mark an already-noted write only when its owner confirms completion. */
void pc_mj_confirm_last(const char *path);
void pc_mj_labelled_enter(void); void pc_mj_labelled_leave(void);
void pc_mj_host_section_begin(const char *site_id); void pc_mj_host_section_end(void);
void pc_mj_sync_observed(void);                                    /* called by pc_ln_durable_sync */
#endif
