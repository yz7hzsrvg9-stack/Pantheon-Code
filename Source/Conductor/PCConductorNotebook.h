/*
 * PCConductorNotebook.h -- portable C: the OPTIONAL, BOUNDED, MODEL-AUTHORED WORKING BRIEF (blueprint S3, Charter "Lightweight scientific
 * continuity"), plus the context assembler.  GCC 4.0 / C89.  Part of the conductor; adds no authority.
 *
 * The brief is the model's working memory: avenues (with the first-turn inventory kept as a baseline), hypotheses in its words, evidence
 * interpretations, open questions, a "current focus", all in her words.  It is a notebook, not a ledger:
 *   - It confers NO evidence validity, NO scientific permission and NO completion status.  Evidence ids it holds are citations the
 *     model wrote; nothing here checks or certifies them (the evidence owners do that elsewhere).
 *   - No scientific action requires updating it first, and it may be absent (pc_nb_read returns PC_IO_MISSING; that is not an error).
 *   - It is bounded.  Beyond the fixed slots below an add returns PC_NB_FULL -- explicit, never a silent drop.  Unresolved questions,
 *     explicit requirements, pending dependencies and significant recorded contradictions are NOT kept here: they stay retrievable,
 *     beyond these slots, through the reference projection (PCConductorRefs.h) and the durable originals.
 *   - There is no exit, completion or corpus predicate in this file (removed in S3; the single exit authority lives in the
 *     conductor core / specialist owners).  pc_nb_render says so to the model in its heading.
 * File format version 2 (version 1 carried specimen dispositions that existed only to feed the removed corpus predicate; it is refused
 * explicitly as PC_IO_VERSION, never silently reinterpreted).
 */
#ifndef PC_CONDUCTOR_NOTEBOOK_H
#define PC_CONDUCTOR_NOTEBOOK_H
#include "PCConductorCore.h"

#define PC_NB_ID 24
#define PC_NB_TEXT 400
#define PC_NB_AVENUES 48
#define PC_NB_HYPS 24
#define PC_NB_INTERPS 64
#define PC_NB_QUESTIONS 24
#define PC_NB_EVREFS 6
#define PC_NB_VERSION 3
#define PC_NB_RENDER_MAX 24576   /* the brief never contributes more than this many bytes to a context */

typedef struct {
    char id[PC_NB_ID];
    char text[PC_NB_TEXT];
    pc_avenue_status status;
    unsigned int n_evidence;
    char evidence[PC_NB_EVREFS][PC_COND_ID_MAX];
    char established[PC_NB_TEXT];     /* what the test or observation established, in the model's words */
    char next[PC_NB_TEXT];            /* her next experiment on this avenue */
    char reason[PC_NB_TEXT];          /* why DEFERRED or BLOCKED */
    unsigned int opened_turn;
    int baseline;                     /* part of the first-turn inventory */
} pc_nb_avenue;

typedef struct { char id[PC_NB_ID]; char text[PC_NB_TEXT]; } pc_nb_hypothesis;
typedef enum { PC_NB_SUPPORTS = 1, PC_NB_CONTRADICTS, PC_NB_CONTEXT } pc_nb_stance;
typedef struct { char id[PC_NB_ID]; char evidence_id[PC_COND_ID_MAX]; pc_nb_stance stance; char text[PC_NB_TEXT]; } pc_nb_interpretation;
typedef struct { char id[PC_NB_ID]; char text[PC_NB_TEXT]; char reason[PC_NB_TEXT]; int closed; unsigned int state_turn, state_call; } pc_nb_question;
typedef enum { PC_FOCUS_NONE = 0, PC_FOCUS_MODEL, PC_FOCUS_HUMAN, PC_FOCUS_MIXED } pc_nb_provenance;
typedef struct {
    char discriminator[PC_NB_TEXT];   /* the experiment or fact that would tell the leading explanations apart */
    char why[PC_NB_TEXT];
    char falsifier[PC_NB_TEXT];
    pc_nb_provenance provenance;
} pc_nb_focus;

typedef struct {
    int version;
    char investigation_id[PC_COND_ID_MAX];
    unsigned int baseline_turn;       /* the turn on which the first avenues were listed; 0 = none yet */
    unsigned int next_ordinal;
    unsigned int n_avenues, n_hyps, n_interps, n_questions;
    pc_nb_avenue avenues[PC_NB_AVENUES];
    pc_nb_hypothesis hyps[PC_NB_HYPS];
    pc_nb_interpretation interps[PC_NB_INTERPS];
    pc_nb_question questions[PC_NB_QUESTIONS];
    pc_nb_focus focus;
} pc_notebook;

typedef enum {
    PC_NB_OK = 0,
    PC_NB_FULL,                 /* a bounded list is full: explicit; the caller must route the item elsewhere (e.g. the reference projection) */
    PC_NB_NOT_FOUND,
    PC_NB_BAD_ARGUMENT          /* missing or oversized text; never truncated */
} pc_nb_result;

const char *pc_nb_result_name(pc_nb_result r);
pc_notebook *pc_nb_new(const char *investigation_id);   /* heap; free() it */
/* Avenues.  Every avenue opened on the first turn that lists any is baseline; later ones are additions.  The id is host-minted. */
pc_nb_result pc_nb_open_avenue(pc_notebook *nb, const char *text, unsigned int turn, char *id_out, size_t id_cap);
/* Update an avenue.  Any status may be set at any time (changing her mind needs no permission and no evidence).  `evidence` is the list of
 * evidence ids the MODEL cites; they are stored as her citations and validated by nobody here.
 * All-or-nothing: on an error nothing changes. */
pc_nb_result pc_nb_update_avenue(pc_notebook *nb, const char *id, pc_avenue_status status, const char *const *evidence, unsigned int n_ev,
                                 const char *established, const char *next, const char *reason);
pc_nb_result pc_nb_add_interpretation(pc_notebook *nb, const char *evidence_id, pc_nb_stance stance, const char *text, char *id_out, size_t id_cap);
pc_nb_result pc_nb_add_hypothesis(pc_notebook *nb, const char *text, char *id_out, size_t id_cap);
pc_nb_result pc_nb_revise_hypothesis(pc_notebook *nb, const char *id, const char *text);
pc_nb_result pc_nb_remove_hypothesis(pc_notebook *nb, const char *id);
pc_nb_result pc_nb_add_question_for_turn(pc_notebook *nb, const char *text, const char *reason, unsigned int turn, char *id_out, size_t id_cap);
pc_nb_result pc_nb_revise_question(pc_notebook *nb, const char *id, const char *text, const char *reason);
pc_nb_result pc_nb_resolve_question(pc_notebook *nb, const char *id, unsigned int turn, unsigned int call);
pc_nb_result pc_nb_reopen_question(pc_notebook *nb, const char *id, unsigned int turn, unsigned int call);
pc_nb_result pc_nb_set_focus(pc_notebook *nb, const char *discriminator, const char *why, const char *falsifier, pc_nb_provenance who);
/* Text for tool replies and the context: the whole avenue inventory (her notes: results, what she still has open, next experiments).
 * Returns the length written, or cap if truncated. A trailing marker is included when it fits;
 * callers use the return value because the model's notes may contain the same literal text. */
size_t pc_nb_render_inventory(const pc_notebook *nb, char *out, size_t cap);
size_t pc_nb_render_context(const pc_notebook *nb, char *out, size_t cap);
size_t pc_nb_render(const pc_notebook *nb, char *out, size_t cap);   /* inventory + focus + hypotheses + interpretations + questions */

pc_cond_io pc_nb_write(const char *path, const pc_notebook *nb);
pc_cond_io pc_nb_read(const char *path, const char *expected_investigation_id, pc_notebook *nb);   /* strict; wrong owner is MALFORMED */

/* ---- the context assembler (capability 9/10/15).  Stable material first (objective, tools: unchanged turn to turn, so a provider's
 * prompt cache stays valid), then the notebook, state, note, the final unassimilated result IN FULL (bounded at 32 KB, flagged when
 * cut), then as many recent turns as the budget allows, newest preferred.  Required sections are never dropped: if they alone exceed
 * the budget the function returns -2 and the caller pauses with a resource reason instead of sending a context that lost them. ---- */
#define PC_CTX_UNASSIMILATED_MAX 32768
typedef struct {
    const char *objective;
    const char *tools_text;
    const char *notebook_text;
    const char *state_text;
    const char *note_for_model;          /* "" when none */
    const char *unassimilated;          /* "" when none: the previous turn's results, which the model has not yet reasoned on */
    const char *examined_text;          /* optional bounded historical checks */
    const char *const *turns;           /* OLDER turns, oldest first, already individually bounded by the caller */
    size_t n_turns;
    size_t budget;                      /* bytes of context */
    int incremental;                    /* omit stable headings from an update */
} pc_ctx_in;
typedef struct {
    size_t prefix_len;                  /* bytes of the cache-stable prefix */
    size_t notebook_offset, state_start, state_end, examined_start, examined_end; /* CC-2 */
    size_t turn_start[128], turn_end[128];
    size_t turns_included;
    size_t turns_omitted;
    int unassimilated_truncated;
    size_t length;
} pc_ctx_out;
/* 0 on success; -1 on a NULL/invalid argument or an output buffer too small; -2 when the required sections exceed the budget. */
int pc_ctx_unassimilated_capacity(const pc_ctx_in *in, size_t cap, size_t *available);
int pc_ctx_assemble(const pc_ctx_in *in, char *out, size_t cap, pc_ctx_out *info);

#endif
