/*
 * PCConductorNotebook.c -- see PCConductorNotebook.h.  C89 (GCC 4.0), no VLAs, no I/O except notebook files.
 */
#include "PCConductorNotebook.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* ------------------------------------------------------------------------------------------------------- small helpers */

static int nb_copy(char *dst, size_t cap, const char *src)
{
    size_t n;
    if (src == NULL) src = "";
    n = strlen(src);
    if (n >= cap) return 0;
    memcpy(dst, src, n + 1);
    return 1;
}

static int nb_blank(const char *s)
{
    if (s == NULL) return 1;
    for (; *s; s++) if (*s != ' ' && *s != '\t' && *s != '\n' && *s != '\r') return 0;
    return 1;
}

const char *pc_nb_result_name(pc_nb_result r)
{
    switch (r) {
    case PC_NB_OK: return "OK";
    case PC_NB_FULL: return "FULL";
    case PC_NB_NOT_FOUND: return "NOT_FOUND";
    case PC_NB_BAD_ARGUMENT: return "BAD_ARGUMENT";
    }
    return "?";
}

static const char *status_name(pc_avenue_status s)
{
    switch (s) {
    case PC_AV_UNEXAMINED: return "UNEXAMINED";
    case PC_AV_IN_PROGRESS: return "IN_PROGRESS";
    case PC_AV_TESTED: return "TESTED";
    case PC_AV_RULED_OUT: return "RULED_OUT";
    case PC_AV_DEFERRED: return "DEFERRED";
    case PC_AV_BLOCKED: return "BLOCKED";
    }
    return "?";
}

static int status_from_name(const char *n, pc_avenue_status *out)
{
    int i;
    for (i = PC_AV_UNEXAMINED; i <= PC_AV_BLOCKED; i++) if (strcmp(status_name((pc_avenue_status)i), n) == 0) { *out = (pc_avenue_status)i; return 1; }
    return 0;
}

pc_notebook *pc_nb_new(const char *investigation_id)
{
    pc_notebook *nb = (pc_notebook *)calloc(1, sizeof(pc_notebook));
    if (nb == NULL) return NULL;
    nb->version = PC_NB_VERSION;
    if (!nb_copy(nb->investigation_id, sizeof(nb->investigation_id), investigation_id)) { free(nb); return NULL; }
    nb->next_ordinal = 1;
    return nb;
}

static void mint(char *out, size_t cap, const char *prefix, pc_notebook *nb)
{
    char buf[PC_NB_ID];
    sprintf(buf, "%s%u", prefix, nb->next_ordinal++);
    if (out != NULL && cap > 0) { size_t n = strlen(buf); if (n >= cap) n = cap - 1; memcpy(out, buf, n); out[n] = '\0'; }
}

static pc_nb_avenue *find_avenue(pc_notebook *nb, const char *id)
{
    unsigned int i;
    if (id == NULL) return NULL;
    for (i = 0; i < nb->n_avenues; i++) if (strcmp(nb->avenues[i].id, id) == 0) return &nb->avenues[i];
    return NULL;
}

/* -------------------------------------------------------------------------------------------------------- operations */

pc_nb_result pc_nb_open_avenue(pc_notebook *nb, const char *text, unsigned int turn, char *id_out, size_t id_cap)
{
    pc_nb_avenue *a;
    if (nb_blank(text)) return PC_NB_BAD_ARGUMENT;
    if (nb->n_avenues >= PC_NB_AVENUES || nb->next_ordinal==0U || nb->next_ordinal==UINT_MAX) return PC_NB_FULL;
    a = &nb->avenues[nb->n_avenues];
    memset(a, 0, sizeof(*a));
    if (!nb_copy(a->text, sizeof(a->text), text)) return PC_NB_BAD_ARGUMENT;
    mint(a->id, sizeof(a->id), "AV", nb);
    a->status = PC_AV_UNEXAMINED;
    a->opened_turn = turn;
    if (nb->baseline_turn == 0) nb->baseline_turn = (turn ? turn : 1);
    a->baseline = (turn == nb->baseline_turn || (turn == 0 && nb->baseline_turn == 1));
    nb->n_avenues++;
    if (id_out != NULL && id_cap > 0) { size_t n = strlen(a->id); if (n >= id_cap) n = id_cap - 1; memcpy(id_out, a->id, n); id_out[n] = '\0'; }
    return PC_NB_OK;
}

pc_nb_result pc_nb_update_avenue(pc_notebook *nb, const char *id, pc_avenue_status status, const char *const *evidence, unsigned int n_ev,
                                 const char *established, const char *next, const char *reason)
{
    pc_nb_avenue *a = find_avenue(nb, id), work;
    unsigned int i;
    if (a == NULL) return PC_NB_NOT_FOUND;
    if (status < PC_AV_UNEXAMINED || status > PC_AV_BLOCKED) return PC_NB_BAD_ARGUMENT;
    work = *a;
    work.status = status;
    if (evidence != NULL) {
        if (n_ev > PC_NB_EVREFS) return PC_NB_BAD_ARGUMENT;
        memset(work.evidence, 0, sizeof(work.evidence));
        work.n_evidence = n_ev;
        for (i = 0; i < n_ev; i++) if (nb_blank(evidence[i]) || !nb_copy(work.evidence[i], sizeof(work.evidence[i]), evidence[i])) return PC_NB_BAD_ARGUMENT;
    }
    if (established != NULL && !nb_copy(work.established, sizeof(work.established), established)) return PC_NB_BAD_ARGUMENT;
    if (next != NULL && !nb_blank(next) && !nb_copy(work.next, sizeof(work.next), next)) return PC_NB_BAD_ARGUMENT;
    if (reason != NULL && !nb_blank(reason) && !nb_copy(work.reason, sizeof(work.reason), reason)) return PC_NB_BAD_ARGUMENT;
    *a = work;       /* all-or-nothing */
    return PC_NB_OK;
}

pc_nb_result pc_nb_add_interpretation(pc_notebook *nb, const char *evidence_id, pc_nb_stance stance, const char *text, char *id_out, size_t id_cap)
{
    pc_nb_interpretation item;
    if (nb_blank(evidence_id) || nb_blank(text) || stance < PC_NB_SUPPORTS || stance > PC_NB_CONTEXT) return PC_NB_BAD_ARGUMENT;
    if (nb->n_interps >= PC_NB_INTERPS || nb->next_ordinal==0U || nb->next_ordinal==UINT_MAX) return PC_NB_FULL;
    memset(&item, 0, sizeof(item));
    if (!nb_copy(item.evidence_id, sizeof(item.evidence_id), evidence_id) || !nb_copy(item.text, sizeof(item.text), text)) return PC_NB_BAD_ARGUMENT;
    item.stance = stance;
    mint(item.id, sizeof(item.id), "IN", nb);
    nb->interps[nb->n_interps++] = item;
    if (id_out != NULL && id_cap > 0) { size_t n = strlen(item.id); if (n >= id_cap) n = id_cap - 1; memcpy(id_out, item.id, n); id_out[n] = '\0'; }
    return PC_NB_OK;
}

pc_nb_result pc_nb_add_hypothesis(pc_notebook *nb, const char *text, char *id_out, size_t id_cap)
{
    pc_nb_hypothesis *h;
    if (nb_blank(text)) return PC_NB_BAD_ARGUMENT;
    if (nb->n_hyps >= PC_NB_HYPS || nb->next_ordinal==0U || nb->next_ordinal==UINT_MAX) return PC_NB_FULL;
    h = &nb->hyps[nb->n_hyps];
    memset(h, 0, sizeof(*h));
    if (!nb_copy(h->text, sizeof(h->text), text)) return PC_NB_BAD_ARGUMENT;
    mint(h->id, sizeof(h->id), "HY", nb);
    nb->n_hyps++;
    if (id_out != NULL && id_cap > 0) { size_t n = strlen(h->id); if (n >= id_cap) n = id_cap - 1; memcpy(id_out, h->id, n); id_out[n] = '\0'; }
    return PC_NB_OK;
}

pc_nb_result pc_nb_revise_hypothesis(pc_notebook *nb, const char *id, const char *text)
{
    unsigned int i; pc_nb_hypothesis copy;
    if (id==NULL || nb_blank(text)) return PC_NB_BAD_ARGUMENT;
    for (i=0; i<nb->n_hyps; i++) if (strcmp(nb->hyps[i].id,id)==0) {
        copy=nb->hyps[i]; if (!nb_copy(copy.text,sizeof(copy.text),text)) return PC_NB_BAD_ARGUMENT;
        nb->hyps[i]=copy; return PC_NB_OK;
    }
    return PC_NB_NOT_FOUND;
}
pc_nb_result pc_nb_remove_hypothesis(pc_notebook *nb, const char *id)
{
    unsigned int i;
    if (id==NULL) return PC_NB_BAD_ARGUMENT;
    for (i=0; i<nb->n_hyps; i++) if (strcmp(nb->hyps[i].id,id)==0) {
        if (i+1U<nb->n_hyps) memmove(&nb->hyps[i],&nb->hyps[i+1U],(nb->n_hyps-i-1U)*sizeof(nb->hyps[0]));
        memset(&nb->hyps[--nb->n_hyps],0,sizeof(nb->hyps[0])); return PC_NB_OK;
    }
    return PC_NB_NOT_FOUND;
}

pc_nb_result pc_nb_add_question_for_turn(pc_notebook *nb, const char *text, const char *reason, unsigned int turn, char *id_out, size_t id_cap)
{
    pc_nb_question *q, copy; unsigned int i,slot=nb->n_questions;
    if (nb_blank(text)) return PC_NB_BAD_ARGUMENT;
    if (nb_blank(reason)) reason = "";
    if (nb->next_ordinal==0U || nb->next_ordinal==UINT_MAX) return PC_NB_FULL;
    memset(&copy, 0, sizeof(copy));
    if (!nb_copy(copy.text, sizeof(copy.text), text) || !nb_copy(copy.reason, sizeof(copy.reason), reason)) return PC_NB_BAD_ARGUMENT;
    if (slot >= PC_NB_QUESTIONS) {
        for (i=0; i<nb->n_questions; i++) if (nb->questions[i].closed && turn>nb->questions[i].state_turn) { slot=i; break; }
        if (slot>=PC_NB_QUESTIONS) return PC_NB_FULL;
    }
    mint(copy.id, sizeof(copy.id), "Q", nb);
    q = &nb->questions[slot]; *q=copy;
    if (slot==nb->n_questions) nb->n_questions++;
    if (id_out != NULL && id_cap > 0) { size_t n = strlen(q->id); if (n >= id_cap) n = id_cap - 1; memcpy(id_out, q->id, n); id_out[n] = '\0'; }
    return PC_NB_OK;
}

pc_nb_result pc_nb_revise_question(pc_notebook *nb, const char *id, const char *text, const char *reason)
{
    unsigned int i; pc_nb_question copy;
    if (id==NULL || nb_blank(text)) return PC_NB_BAD_ARGUMENT;
    for (i=0; i<nb->n_questions; i++) if (strcmp(nb->questions[i].id,id)==0) {
        copy=nb->questions[i];
        if (!nb_copy(copy.text,sizeof(copy.text),text) || (reason!=NULL && !nb_copy(copy.reason,sizeof(copy.reason),reason))) return PC_NB_BAD_ARGUMENT;
        nb->questions[i]=copy; return PC_NB_OK;
    }
    return PC_NB_NOT_FOUND;
}
pc_nb_result pc_nb_resolve_question(pc_notebook *nb, const char *id, unsigned int turn, unsigned int call)
{
    unsigned int i;
    if (id==NULL || turn==0U || call>31U) return PC_NB_BAD_ARGUMENT;
    for (i=0; i<nb->n_questions; i++) if (strcmp(nb->questions[i].id,id)==0) {
        if (!nb->questions[i].closed) { nb->questions[i].closed=1; nb->questions[i].state_turn=turn; nb->questions[i].state_call=call; }
        return PC_NB_OK;
    }
    return PC_NB_NOT_FOUND;
}
pc_nb_result pc_nb_reopen_question(pc_notebook *nb, const char *id, unsigned int turn, unsigned int call)
{
    unsigned int i;
    if (id==NULL || turn==0U || call>31U) return PC_NB_BAD_ARGUMENT;
    for (i=0; i<nb->n_questions; i++) if (strcmp(nb->questions[i].id,id)==0) {
        if (nb->questions[i].closed) { nb->questions[i].closed=0; nb->questions[i].state_turn=turn; nb->questions[i].state_call=call; } return PC_NB_OK;
    }
    return PC_NB_NOT_FOUND;
}

pc_nb_result pc_nb_set_focus(pc_notebook *nb, const char *discriminator, const char *why, const char *falsifier, pc_nb_provenance who)
{
    pc_nb_focus f;
    if (nb_blank(discriminator) || who < PC_FOCUS_MODEL || who > PC_FOCUS_MIXED) return PC_NB_BAD_ARGUMENT;
    memset(&f, 0, sizeof(f));
    if (!nb_copy(f.discriminator, sizeof(f.discriminator), discriminator) || !nb_copy(f.why, sizeof(f.why), why) ||
        !nb_copy(f.falsifier, sizeof(f.falsifier), falsifier)) return PC_NB_BAD_ARGUMENT;
    f.provenance = who;
    nb->focus = f;
    return PC_NB_OK;
}

/* --------------------------------------------------------------------------------------------------------- rendering */

typedef struct { char *p; size_t cap, len; int cut; } out_t;

static void put(out_t *o, const char *s)
{
    size_t n = strlen(s);
    if (o->cut) return;
    if (o->len + n + 1 > o->cap) {
        const char *mark = "\n[...cut: output limit]\n";
        size_t m = strlen(mark);
        if (o->cap > m + 1) {
            size_t at = (o->len + m + 1 > o->cap) ? o->cap - m - 1 : o->len;
            memcpy(o->p + at, mark, m + 1);
            o->len = at + m;
        }
        o->cut = 1;
        return;
    }
    memcpy(o->p + o->len, s, n + 1);
    o->len += n;
}

static void putf(out_t *o, const char *a, const char *b, const char *c)
{
    if (a) put(o, a);
    if (b) put(o, b);
    if (c) put(o, c);
}

size_t pc_nb_render_inventory(const pc_notebook *nb, char *out, size_t cap)
{
    out_t o;
    unsigned int i, j, open = 0, baseline = 0;
    char num[160];
    o.p = out; o.cap = cap; o.len = 0; o.cut = 0;
    if (cap == 0) return 0;
    out[0] = '\0';
    for (i = 0; i < nb->n_avenues; i++) {
        if (nb->avenues[i].status != PC_AV_TESTED && nb->avenues[i].status != PC_AV_RULED_OUT) open++;
        if (nb->avenues[i].baseline) baseline++;
    }
    if (nb->n_avenues == 0) { put(&o, "AVENUE INVENTORY: No notebook avenues are recorded.\n"); return o.cut ? cap : o.len; }
    sprintf(num, "%u avenue(s), %u still open, %u in the first-turn inventory", nb->n_avenues, open, baseline);
    putf(&o, "AVENUE INVENTORY -- your own working notes; they carry no evidence validity or completion status (", num, ")\n");
    for (i = 0; i < nb->n_avenues; i++) {
        const pc_nb_avenue *a = &nb->avenues[i];
        putf(&o, a->id, a->baseline ? " [baseline] " : " [added] ", status_name(a->status));
        putf(&o, ": ", a->text, "\n");
        if (a->established[0]) putf(&o, "    established: ", a->established, "\n");
        if (a->n_evidence) {
            put(&o, "    evidence:");
            for (j = 0; j < a->n_evidence; j++) putf(&o, " ", a->evidence[j], NULL);
            put(&o, "\n");
        }
        if (a->reason[0]) putf(&o, "    reason unresolved: ", a->reason, "\n");
        if (a->next[0]) putf(&o, "    next experiment: ", a->next, "\n");
    }
    return o.cut ? cap : o.len;
}

size_t pc_nb_render(const pc_notebook *nb, char *out, size_t cap)
{
    out_t o;
    unsigned int i;
    size_t inv;
    if (cap == 0) return 0;
    inv = pc_nb_render_inventory(nb, out, cap);
    if (inv >= cap) return cap;
    o.p = out; o.cap = cap; o.len = inv; o.cut = 0;
    if (nb->focus.provenance != PC_FOCUS_NONE) {
        putf(&o, "CURRENT FOCUS (", nb->focus.provenance == PC_FOCUS_MODEL ? "set by you" : (nb->focus.provenance == PC_FOCUS_HUMAN ? "set by the user" : "set jointly"), ")\n");
        putf(&o, "    discriminator: ", nb->focus.discriminator, "\n");
        if (nb->focus.why[0]) putf(&o, "    why it matters: ", nb->focus.why, "\n");
        if (nb->focus.falsifier[0]) putf(&o, "    what would falsify it: ", nb->focus.falsifier, "\n");
    }
    if (nb->n_hyps) { put(&o, "HYPOTHESES (your words)\n"); for (i = 0; i < nb->n_hyps; i++) putf(&o, "    ", nb->hyps[i].id, NULL), putf(&o, ": ", nb->hyps[i].text, "\n"); }
    if (nb->n_interps) {
        put(&o, "EVIDENCE INTERPRETATIONS\n");
        for (i = 0; i < nb->n_interps; i++) {
            const pc_nb_interpretation *p = &nb->interps[i];
            putf(&o, "    ", p->id, " ");
            putf(&o, p->stance == PC_NB_SUPPORTS ? "SUPPORTS " : (p->stance == PC_NB_CONTRADICTS ? "CONTRADICTS " : "CONTEXT "), p->evidence_id, ": ");
            putf(&o, p->text, "\n", NULL);
        }
    }
    { int heading=0; for (i = 0; i < nb->n_questions; i++) if (!nb->questions[i].closed) { if (!heading) { put(&o, "OPEN QUESTIONS\n"); heading=1; } putf(&o, "    ", nb->questions[i].id, ": "); put(&o, nb->questions[i].text); if (nb->questions[i].reason[0]) putf(&o, " -- left open because: ", nb->questions[i].reason, ""); put(&o, "\n"); } }
    if (nb->n_avenues >= PC_NB_AVENUES || nb->n_hyps >= PC_NB_HYPS || nb->n_interps >= PC_NB_INTERPS || nb->n_questions >= PC_NB_QUESTIONS)
        put(&o, "BRIEF CAPACITY: at least one list in this working brief is at capacity; a resolved question slot may be reused on a later turn. Recorded unresolved questions, requirements, dependencies and contradictions remain retrievable from the reference list and the durable originals regardless of this brief.\n");
    return o.cut ? cap : o.len;
}

/* Inventory is reserved first; each optional item is included whole or omitted. */
static void context_unit(out_t *o, pc_notebook *unit, char *scratch, size_t scratchcap, size_t reserve, unsigned int *omitted)
{
    size_t n = pc_nb_render(unit, scratch, scratchcap);
    const char *detail = scratch;
    const char *empty_inventory = "AVENUE INVENTORY: No notebook avenues are recorded.\n";
    if (n < scratchcap && unit->n_avenues == 0 && strncmp(scratch, empty_inventory, strlen(empty_inventory)) == 0) {
        detail += strlen(empty_inventory); n -= strlen(empty_inventory);
    }
    if (n < scratchcap && o->len + n + reserve + 1U <= o->cap) put(o, detail);
    else (*omitted)++;
}
size_t pc_nb_render_context(const pc_notebook *nb, char *out, size_t cap)
{
    out_t o; unsigned int i, omitted = 0; char marker[160];
    size_t scratchcap = sizeof(pc_notebook) * 4U + 8192U;
    char *scratch; pc_notebook *unit;
    if (cap == 0) return 0;
    if (cap > PC_NB_RENDER_MAX) cap = PC_NB_RENDER_MAX;
    o.p = out; o.cap = cap; o.len = 0; o.cut = 0; out[0] = '\0';
    put(&o, "AVENUE INVENTORY -- your notes, not evidence certification\n");
    for (i = 0; i < nb->n_avenues; i++) {
        const pc_nb_avenue *a = &nb->avenues[i];
        putf(&o, a->id, a->baseline ? " [baseline] " : " [added] ", status_name(a->status));
        putf(&o, ": ", a->text, "\n");
    }
    if (o.cut) return cap;
    scratch = (char *)malloc(scratchcap); unit = (pc_notebook *)calloc(1, sizeof(*unit));
    if (scratch == NULL || unit == NULL) { free(scratch); free(unit); put(&o, "[Notebook details unavailable; use notebook_read.]\n"); return o.cut ? cap : o.len; }
    if (nb->focus.provenance != PC_FOCUS_NONE) { unit->focus = nb->focus; context_unit(&o, unit, scratch, scratchcap, sizeof(marker), &omitted); memset(unit, 0, sizeof(*unit)); }
    for (i = 0; i < nb->n_avenues; i++) { unit->n_avenues = 1; unit->avenues[0] = nb->avenues[i]; context_unit(&o, unit, scratch, scratchcap, sizeof(marker), &omitted); memset(unit, 0, sizeof(*unit)); }
    for (i = 0; i < nb->n_hyps; i++) { unit->n_hyps = 1; unit->hyps[0] = nb->hyps[i]; context_unit(&o, unit, scratch, scratchcap, sizeof(marker), &omitted); memset(unit, 0, sizeof(*unit)); }
    for (i = 0; i < nb->n_interps; i++) { unit->n_interps = 1; unit->interps[0] = nb->interps[i]; context_unit(&o, unit, scratch, scratchcap, sizeof(marker), &omitted); memset(unit, 0, sizeof(*unit)); }
    for (i = 0; i < nb->n_questions; i++) if (!nb->questions[i].closed) { unit->n_questions = 1; unit->questions[0] = nb->questions[i]; context_unit(&o, unit, scratch, scratchcap, sizeof(marker), &omitted); memset(unit, 0, sizeof(*unit)); }
    if (omitted) { sprintf(marker, "[Notebook detail units omitted: %u; use notebook_read for the complete notebook.]\n", omitted); put(&o, marker); }
    free(scratch); free(unit); return o.cut ? cap : o.len;
}

/* ------------------------------------------------------------------------------------------------------- durable I/O */

static void esc(FILE *f, const char *s)
{
    for (; *s; s++) {
        if (*s == '\\') fputs("\\\\", f);
        else if (*s == '\n') fputs("\\n", f);
        else if (*s == '\r') fputs("\\r", f);
        else if (*s == '\t') fputs("\\t", f);
        else fputc(*s, f);
    }
}

static int flush_fd(int fd)
{
#ifdef F_FULLFSYNC
    if (fcntl(fd, F_FULLFSYNC) == 0) return 0;
#endif
    return fsync(fd);
}

static int flush_parent(const char *path)
{
    char dir[1024];
    const char *slash = strrchr(path, '/');
    int fd, rc;
    if (slash == NULL) strcpy(dir, ".");
    else if (slash == path) strcpy(dir, "/");
    else { size_t n = (size_t)(slash - path); if (n >= sizeof(dir)) return -1; memcpy(dir, path, n); dir[n] = '\0'; }
    fd = open(dir, O_RDONLY);
    if (fd < 0) return -1;
    rc = fsync(fd);
    close(fd);
    return rc;
}

/* writes a text file durably: temp, flush, rename, flush directory */
static pc_cond_io durable_text(const char *path, const char *tmp, FILE *f)
{
    int fd;
    if (fflush(f) != 0) { fclose(f); unlink(tmp); return PC_IO_WRITE_FAILED; }
    fd = fileno(f);
    if (flush_fd(fd) != 0) { fclose(f); unlink(tmp); return PC_IO_WRITE_FAILED; }
    if (fclose(f) != 0) { unlink(tmp); return PC_IO_WRITE_FAILED; }
    if (rename(tmp, path) != 0) { unlink(tmp); return PC_IO_WRITE_FAILED; }
    if (flush_parent(path) != 0) return PC_IO_WRITE_FAILED;
    return PC_IO_OK;
}

pc_cond_io pc_nb_write(const char *path, const pc_notebook *nb)
{
    char tmp[1100];
    FILE *f;
    unsigned int i, j;
    if (path == NULL || strlen(path) + 5 > sizeof(tmp)) return PC_IO_WRITE_FAILED;
    strcpy(tmp, path); strcat(tmp, ".tmp");
    f = fopen(tmp, "w");
    if (f == NULL) return PC_IO_WRITE_FAILED;
    fprintf(f, "version\t%d\ninvestigation\t", PC_NB_VERSION); esc(f, nb->investigation_id);
    fprintf(f, "\nbaseline_turn\t%u\nnext_ordinal\t%u\n", nb->baseline_turn, nb->next_ordinal);
    for (i = 0; i < nb->n_avenues; i++) {
        const pc_nb_avenue *a = &nb->avenues[i];
        fputs("avenue\t", f); esc(f, a->id);
        fprintf(f, "\t%s\t%d\t%u\t", status_name(a->status), a->baseline, a->opened_turn);
        esc(f, a->text); fputc('\t', f); esc(f, a->established); fputc('\t', f); esc(f, a->next); fputc('\t', f); esc(f, a->reason);
        fprintf(f, "\t%u", a->n_evidence);
        for (j = 0; j < a->n_evidence; j++) { fputc('\t', f); esc(f, a->evidence[j]); }
        fputc('\n', f);
    }
    for (i = 0; i < nb->n_hyps; i++) { fputs("hyp\t", f); esc(f, nb->hyps[i].id); fputc('\t', f); esc(f, nb->hyps[i].text); fputc('\n', f); }
    for (i = 0; i < nb->n_interps; i++) {
        const pc_nb_interpretation *p = &nb->interps[i];
        fputs("interp\t", f); esc(f, p->id); fprintf(f, "\t%d\t", (int)p->stance); esc(f, p->evidence_id); fputc('\t', f); esc(f, p->text); fputc('\n', f);
    }
    for (i = 0; i < nb->n_questions; i++) { fputs("question\t", f); esc(f, nb->questions[i].id); fputc('\t', f); esc(f, nb->questions[i].text); fputc('\t', f); esc(f, nb->questions[i].reason); fprintf(f,"\t%d\t%u\t%u\n",nb->questions[i].closed,nb->questions[i].state_turn,nb->questions[i].state_call); }
    fprintf(f, "focus\t%d\t", (int)nb->focus.provenance); esc(f, nb->focus.discriminator); fputc('\t', f); esc(f, nb->focus.why); fputc('\t', f); esc(f, nb->focus.falsifier); fputc('\n', f);
    fputs("end\t1\n", f);
    return durable_text(path, tmp, f);
}

/* in-place unescape of one field; returns 0 on a bad escape */
static int unesc(char *s)
{
    char *w = s;
    for (; *s; s++) {
        if (*s == '\\') {
            s++;
            if (*s == '\\') *w++ = '\\'; else if (*s == 'n') *w++ = '\n'; else if (*s == 'r') *w++ = '\r'; else if (*s == 't') *w++ = '\t'; else return 0;
        } else *w++ = *s;
    }
    *w = '\0';
    return 1;
}

static int parse_u(const char *s, unsigned long max, unsigned long *out)
{
    unsigned long v = 0;
    if (*s == '\0') return 0;
    for (; *s; s++) {
        unsigned long digit;
        if (*s < '0' || *s > '9') return 0;
        digit = (unsigned long)(*s - '0');
        if (digit > max || v > (max - digit) / 10UL) return 0;
        v = v * 10UL + digit;
    }
    *out = v;
    return 1;
}

/* The writer uses one ordinal across every family. Validate only this bounded
 * retained snapshot: removed entries may leave gaps, and a closed question's
 * slot may legitimately hold a later ID. No historical allocator is inferred. */
static int nb_retained_identity(const char *id, const char *prefix, unsigned int next,
                                unsigned long *seen, unsigned int *count)
{
    size_t n=strlen(prefix);
    unsigned long ordinal;
    unsigned int i;
    if (strncmp(id,prefix,n)!=0 || id[n]<'1' || id[n]>'9' ||
        !parse_u(id+n,0xFFFFFFFFUL,&ordinal) || ordinal>=(unsigned long)next) return 0;
    for (i=0U;i<*count;i++) if (seen[i]==ordinal) return 0;
    seen[(*count)++]=ordinal;
    return 1;
}

static int nb_retained_identities_valid(const pc_notebook *nb)
{
    unsigned long seen[PC_NB_AVENUES+PC_NB_HYPS+PC_NB_INTERPS+PC_NB_QUESTIONS];
    unsigned int i,count=0U;
    if (nb->next_ordinal==0U) return 0;
    for (i=0U;i<nb->n_avenues;i++) if (!nb_retained_identity(nb->avenues[i].id,"AV",nb->next_ordinal,seen,&count)) return 0;
    for (i=0U;i<nb->n_hyps;i++) if (!nb_retained_identity(nb->hyps[i].id,"HY",nb->next_ordinal,seen,&count)) return 0;
    for (i=0U;i<nb->n_interps;i++) if (!nb_retained_identity(nb->interps[i].id,"IN",nb->next_ordinal,seen,&count)) return 0;
    for (i=0U;i<nb->n_questions;i++) if (!nb_retained_identity(nb->questions[i].id,"Q",nb->next_ordinal,seen,&count)) return 0;
    return 1;
}

#define NB_MAXF 16
#define PC_NB_LINE_MAX (2 * (PC_NB_ID + 4 * PC_NB_TEXT + PC_NB_EVREFS * PC_COND_ID_MAX) + 128)
static int split(char *line, char **f)
{
    int n = 0;
    char *p = line;
    for (;;) {
        if (n >= NB_MAXF) return -1;
        f[n++] = p;
        p = strchr(p, '\t');
        if (p == NULL) break;
        *p++ = '\0';
    }
    return n;
}

pc_cond_io pc_nb_read(const char *path, const char *expected_investigation_id, pc_notebook *nb)
{
    FILE *f = fopen(path, "r");
    char line[PC_NB_LINE_MAX];
    char *fld[NB_MAXF];
    pc_notebook *w;
    int saw_version = 0, saw_inv = 0, saw_end = 0, saw_focus = 0, saw_base = 0, saw_next = 0, nf, k;
    unsigned long u;
    if (f == NULL) return (errno == ENOENT ? PC_IO_MISSING : PC_IO_UNREADABLE);
    w = (pc_notebook *)calloc(1, sizeof(pc_notebook));
    if (w == NULL) { fclose(f); return PC_IO_UNREADABLE; }
#define BAD do { free(w); fclose(f); return PC_IO_MALFORMED; } while (0)
    while (fgets(line, sizeof(line), f) != NULL) {
        size_t len = strlen(line);
        if (len == 0 || line[len - 1] != '\n') BAD;
        line[len - 1] = '\0';
        if (saw_end) BAD;                                   /* nothing after the completeness marker */
        nf = split(line, fld);
        if (nf < 2) BAD;
        for (k = 1; k < nf; k++) if (!unesc(fld[k])) BAD;
        if (strcmp(fld[0], "version") == 0) {
            if (saw_version || nf != 2 || !parse_u(fld[1], 1000UL, &u)) BAD;
            if (u != PC_NB_VERSION) { free(w); fclose(f); return PC_IO_VERSION; }
            w->version = PC_NB_VERSION; saw_version = 1;
        } else if (strcmp(fld[0], "investigation") == 0) {
            if (saw_inv || nf != 2 || !nb_copy(w->investigation_id, sizeof(w->investigation_id), fld[1])) BAD;
            saw_inv = 1;
        } else if (strcmp(fld[0], "baseline_turn") == 0) {
            if (saw_base || nf != 2 || !parse_u(fld[1], 0xFFFFFFFFUL, &u)) BAD;
            w->baseline_turn = (unsigned int)u; saw_base = 1;
        } else if (strcmp(fld[0], "next_ordinal") == 0) {
            if (saw_next || nf != 2 || !parse_u(fld[1], 0xFFFFFFFFUL, &u)) BAD;
            w->next_ordinal = (unsigned int)u; saw_next = 1;
        } else if (strcmp(fld[0], "avenue") == 0) {
            pc_nb_avenue *a;
            unsigned long ne, bl, ot;
            unsigned int j;
            if (nf < 10 || w->n_avenues >= PC_NB_AVENUES) BAD;
            a = &w->avenues[w->n_avenues];
            if (!nb_copy(a->id, sizeof(a->id), fld[1]) || !status_from_name(fld[2], &a->status) || !parse_u(fld[3], 1UL, &bl) ||
                !parse_u(fld[4], 0xFFFFFFFFUL, &ot) || !nb_copy(a->text, sizeof(a->text), fld[5]) || !nb_copy(a->established, sizeof(a->established), fld[6]) ||
                !nb_copy(a->next, sizeof(a->next), fld[7]) || !nb_copy(a->reason, sizeof(a->reason), fld[8]) || !parse_u(fld[9], PC_NB_EVREFS, &ne)) BAD;
                if ((int)nf != 10 + (int)ne) BAD;
            a->baseline = (int)bl; a->opened_turn = (unsigned int)ot; a->n_evidence = (unsigned int)ne;
            for (j = 0; j < a->n_evidence; j++) if (!nb_copy(a->evidence[j], sizeof(a->evidence[j]), fld[10 + j])) BAD;
            w->n_avenues++;
        } else if (strcmp(fld[0], "hyp") == 0) {
            if (nf != 3 || w->n_hyps >= PC_NB_HYPS || !nb_copy(w->hyps[w->n_hyps].id, PC_NB_ID, fld[1]) || !nb_copy(w->hyps[w->n_hyps].text, PC_NB_TEXT, fld[2])) BAD;
            w->n_hyps++;
        } else if (strcmp(fld[0], "interp") == 0) {
            pc_nb_interpretation *p;
            if (nf != 5 || w->n_interps >= PC_NB_INTERPS) BAD;
            p = &w->interps[w->n_interps];
            if (!nb_copy(p->id, sizeof(p->id), fld[1]) || !parse_u(fld[2], 3UL, &u) || u < 1UL || !nb_copy(p->evidence_id, sizeof(p->evidence_id), fld[3]) ||
                !nb_copy(p->text, sizeof(p->text), fld[4])) BAD;
            p->stance = (pc_nb_stance)u;
            w->n_interps++;
        } else if (strcmp(fld[0], "question") == 0) {
            pc_nb_question *q;
            unsigned long closed=0UL, turn=0UL, call=0UL;
            if (!saw_version || nf!=7 || w->n_questions >= PC_NB_QUESTIONS) BAD;
            q = &w->questions[w->n_questions];
            if (!nb_copy(q->id, sizeof(q->id), fld[1]) || !nb_copy(q->text, sizeof(q->text), fld[2]) || !nb_copy(q->reason, sizeof(q->reason), fld[3])) BAD;
            if (!parse_u(fld[4],1UL,&closed) || !parse_u(fld[5],0xFFFFFFFFUL,&turn) || !parse_u(fld[6],31UL,&call) ||
                (closed ? turn==0UL : (turn==0UL && call!=0UL))) BAD;
            q->closed=(int)closed; q->state_turn=(unsigned int)turn; q->state_call=(unsigned int)call;
            w->n_questions++;
        } else if (strcmp(fld[0], "focus") == 0) {
            if (saw_focus || nf != 5 || !parse_u(fld[1], 3UL, &u) || !nb_copy(w->focus.discriminator, PC_NB_TEXT, fld[2]) ||
                !nb_copy(w->focus.why, PC_NB_TEXT, fld[3]) || !nb_copy(w->focus.falsifier, PC_NB_TEXT, fld[4])) BAD;
            w->focus.provenance = (pc_nb_provenance)u; saw_focus = 1;
        } else if (strcmp(fld[0], "end") == 0) {
            if (nf != 2 || strcmp(fld[1], "1") != 0) BAD;
            saw_end = 1;
        } else BAD;
    }
    if (ferror(f)) { free(w); fclose(f); return PC_IO_UNREADABLE; }
    fclose(f);
    if (!saw_version || !saw_inv || !saw_base || !saw_next || !saw_focus || !saw_end) { free(w); return PC_IO_MALFORMED; }
    if (expected_investigation_id != NULL && strcmp(w->investigation_id, expected_investigation_id) != 0) { free(w); return PC_IO_MALFORMED; }
    if (!nb_retained_identities_valid(w)) { free(w); return PC_IO_MALFORMED; }
#undef BAD
    *nb = *w;
    free(w);
    return PC_IO_OK;
}

/* --------------------------------------------------------------------------------------------------- context assembler */

static size_t ctx_put(char *out, size_t cap, size_t at, const char *s)
{
    size_t n = strlen(s);
    if (at + n + 1 > cap) return (size_t)-1;
    memcpy(out + at, s, n + 1);
    return at + n;
}

int pc_ctx_unassimilated_capacity(const pc_ctx_in *in, size_t cap, size_t *available)
{
    const char *sections[5]; size_t req=256U, i, n, limit;
    if (in==NULL || available==NULL || cap==0U || in->objective==NULL || in->tools_text==NULL ||
        in->notebook_text==NULL || in->state_text==NULL || in->note_for_model==NULL) return -1;
    sections[0]=in->objective; sections[1]=in->tools_text; sections[2]=in->notebook_text;
    sections[3]=in->state_text; sections[4]=in->note_for_model;
    for (i=0U;i<5U;i++) { n=strlen(sections[i]); if (n>(size_t)-1-req) return -2; req+=n; }
    if (req>in->budget) return -2;
    if (req>=cap) return -1;
    limit=in->budget-req; if (limit>cap-1U-req) limit=cap-1U-req;
    *available=(limit<PC_CTX_UNASSIMILATED_MAX ? limit : PC_CTX_UNASSIMILATED_MAX); return 0;
}

int pc_ctx_assemble(const pc_ctx_in *in, char *out, size_t cap, pc_ctx_out *info)
{
    size_t at = 0, req, i, first, used, context_limit;
    size_t unas_len;
    const char *unas;
    char marker[200];
    if (in == NULL || out == NULL || cap == 0 || in->objective == NULL || in->tools_text == NULL || in->notebook_text == NULL ||
        in->state_text == NULL || in->note_for_model == NULL || in->unassimilated == NULL || (in->n_turns > 0 && in->turns == NULL)) return -1;
    if (info != NULL) memset(info, 0, sizeof(*info));
    unas = in->unassimilated;
    unas_len = strlen(unas);
    if (unas_len > PC_CTX_UNASSIMILATED_MAX) { unas_len = PC_CTX_UNASSIMILATED_MAX; if (info) info->unassimilated_truncated = 1; }
    /* required bytes: every required section's text plus headings (generous constant) */
    req = strlen(in->objective) + strlen(in->tools_text) + strlen(in->notebook_text) + strlen(in->state_text) + strlen(in->note_for_model) + unas_len + 256;
    if (req > in->budget) return -2;
    if (req > cap) return -1;
    out[0] = '\0';
#define PUT(s) do { at = ctx_put(out, cap, at, (s)); if (at == (size_t)-1) return -1; } while (0)
    if (!in->incremental) { PUT("OBJECTIVE (the user's words)\n"); PUT(in->objective); PUT("\n\nTOOLS AVAILABLE\n"); PUT(in->tools_text); PUT("\n"); }
    if (info) info->prefix_len = at;                                  /* everything above is identical turn to turn */
    if (!in->incremental || in->notebook_text[0]) { PUT(in->incremental ? "\nNOTEBOOK AND OWNER UPDATES\n" : "\nNOTEBOOK\n"); if (info) info->notebook_offset=at; PUT(in->notebook_text[0] ? in->notebook_text : "(empty)\n"); }
    if (info) info->state_start=at; PUT("\nSTATE\n"); PUT(in->state_text); PUT("\n"); if (info) info->state_end=at;
    if (in->note_for_model[0]) { PUT("\nNOTE FOR YOU\n"); PUT(in->note_for_model); PUT("\n"); }
    if (unas_len > 0) {
        char *tmp = (char *)malloc(unas_len + 1);
        if (tmp == NULL) return -1;
        memcpy(tmp, unas, unas_len); tmp[unas_len] = '\0';
        PUT("\nLATEST RESULTS (not yet reasoned on)\n"); 
        { size_t r = ctx_put(out, cap, at, tmp); free(tmp); if (r == (size_t)-1) return -1; at = r; }
        if (info && info->unassimilated_truncated) PUT("\n[cut at 32 KB: the full result is retained and can be read by its call handle]");
        PUT("\n");
    }
    /* Recall is discretionary: pay from the same remaining space as old turns.
     * Keep the existing 200-byte reserve for headings and omission notices.
     * An oversized or unavailable view must never make required context fail. */
    if (in->examined_text != NULL && in->examined_text[0]) {
        size_t limit = in->budget < cap - 1U ? in->budget : cap - 1U;
        size_t remaining = limit > at ? limit - at : 0U;
        size_t examined_len = strlen(in->examined_text);
        const char *omitted = "\nAlready examined: partial view omitted for context budget.\n";
        if (remaining > 200U && examined_len <= remaining - 200U && remaining - 200U - examined_len >= 2U) {
            if (info) info->examined_start=at; PUT("\n"); PUT(in->examined_text); PUT("\n"); if (info) info->examined_end=at;
        } else if (remaining > 200U && strlen(omitted) <= remaining - 200U) {
            PUT(omitted);
        }
    }
    /* recent turns: newest first while they fit, printed oldest first */
    context_limit = in->budget < cap - 1U ? in->budget : cap - 1U;
    used = at + 200;
    first = in->n_turns;
    for (i = in->n_turns; i > 0; i--) {
        size_t n = strlen(in->turns[i - 1]) + 2;
        if (used > context_limit || n > context_limit - used) break;
        used += n;
        first = i - 1;
    }
    if (first < in->n_turns) {
        PUT("\nRECENT TURNS (durable record, oldest first)\n");
        for (i = first; i < in->n_turns; i++) { if (info && i<128U) info->turn_start[i]=at; PUT(in->turns[i]); PUT("\n"); if (info && i<128U) info->turn_end[i]=at; }
    }
    if (first > 0) {
        sprintf(marker, "\n[%lu earlier turn(s) not shown; their results are retained and readable by call handle]\n", (unsigned long)first);
        PUT(marker);
    }
#undef PUT
    if (info) { info->turns_included = in->n_turns - first; info->turns_omitted = first; info->length = at; }
    return 0;
}
