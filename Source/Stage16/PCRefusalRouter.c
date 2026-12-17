/*
 * PCRefusalRouter.c — Stage 16. See PCRefusalRouter.h.
 * Portable C (GCC 4.0 / Mac OS X 10.5; C99 hosts).
 */
#include "PCRefusalRouter.h"
#include "../Tools/PCCapabilityAuthority.h"
#include "PCRefusalProvenance.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void rr_copy(char *dst, size_t cap, const char *src)
{
    size_t n;
    if (cap == 0) return;
    if (src == NULL) src = "";
    n = strlen(src);
    if (n >= cap) n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static char *rr_dup(const char *s)
{
    size_t n = strlen(s != NULL ? s : "");
    char *d = (char *)malloc(n + 1);
    if (d != NULL) memcpy(d, s != NULL ? s : "", n + 1);
    return d;
}

/* MODEL_OBLIGATION satisfiers are canonical capability-authority indexes,
 * never a truncated CSV.  The first name remains only for presentation/J10. */
static int rr_satisfiers(const PCCanonicalGuardAuthorityRow *g, const char *capability,
                         int *count, unsigned short *indices, char *first, size_t first_cap)
{
    const char *csv;
    char *copy, *p, *comma;
    int n = 0;
    if (count == NULL || indices == NULL) return 0;
    *count = 0;
    if (first != NULL && first_cap > 0) first[0] = '\0';
    csv = (g->satisfier_csv == NULL || g->satisfier_csv[0] == '\0' || strcmp(g->satisfier_csv, "$SELF") == 0)
        ? capability : g->satisfier_csv;
    copy = rr_dup(csv != NULL ? csv : "");
    if (copy == NULL) return 0;
    p = copy;
    while (*p != '\0') {
        int index;
        comma = strchr(p, ',');
        if (comma != NULL) *comma = '\0';
        if (*p == '\0' || n >= PC_TX_MAX_SATISFIERS) { free(copy); return 0; }
        index = PCCanonicalCapabilityAuthorityIndex(p);
        if (index < 0 || index > 65535) { free(copy); return 0; }
        indices[n++] = (unsigned short)index;
        if (n == 1 && first != NULL) rr_copy(first, first_cap, p);
        if (comma == NULL) break;
        p = comma + 1;
    }
    free(copy);
    *count = n;
    return n > 0;
}


static int rr_fill_direct(const PCCanonicalGuardAuthorityRow *g, pc_tx_refusal_disposition d,
                          const char *capability, const char *code, const char *authority,
                          const char *facts, pc_tx_direct_outcome *out)
{
    memset(out, 0, sizeof(*out));
    out->kind = PC_TX_DIRECT_REFUSED;
    out->disposition = d;
    rr_copy(out->code, sizeof(out->code), code);
    if (d == PC_TX_REFUSE_SCIENTIFIC) {
        rr_copy(out->reason.authority, sizeof(out->reason.authority),
                (authority != NULL && authority[0] != '\0') ? authority : g->authority);
        rr_copy(out->reason.code, sizeof(out->reason.code), code);
        out->reason.facts = rr_dup(facts != NULL ? facts : "{}");
    } else if (d == PC_TX_REFUSE_CAPABILITY_ADMISSIBILITY || d == PC_TX_REFUSE_TASK_REQUIREMENT) {
        out->denial_facts = rr_dup(facts != NULL ? facts : "{}");   /* its own facts; no scientific reason, no satisfiers */
    } else if (d == PC_TX_REFUSE_MODEL_OBLIGATION) {
        char first[PC_TX_NAME];
        if (!rr_satisfiers(g, capability, &out->satisfier_count, out->satisfier_indices, first, sizeof(first))) return 0;
        rr_copy(out->predicate, sizeof(out->predicate), code);
        rr_copy(out->predicate_authority, sizeof(out->predicate_authority), g->authority);
        out->predicate_provider = PC_TX_PROV_SPECIALIST_OWNER_RESULT;
        out->scopes = PC_TX_SCOPE_SPECIALIST_OWNER_RESULT;
    }
    return 1;
}


static int rr_fill_step(const PCCanonicalGuardAuthorityRow *g, pc_tx_refusal_disposition d,
                        const char *capability, const pc_tx_txn *t, int step, const char *code,
                        const char *authority, const char *facts, pc_tx_step_io *io)
{
    rr_copy(io->code, sizeof(io->code), code);
    io->disposition = d;
    if (d == PC_TX_REFUSE_SCIENTIFIC) {
        rr_copy(io->reason.authority, sizeof(io->reason.authority),
                (authority != NULL && authority[0] != '\0') ? authority : g->authority);
        rr_copy(io->reason.code, sizeof(io->reason.code), code);
        free(io->reason.facts);
        io->reason.facts = rr_dup(facts != NULL ? facts : "{}");
    } else if (d == PC_TX_REFUSE_CAPABILITY_ADMISSIBILITY || d == PC_TX_REFUSE_TASK_REQUIREMENT) {
        free(io->denial_facts);
        io->denial_facts = rr_dup(facts != NULL ? facts : "{}");
    } else if (d == PC_TX_REFUSE_MODEL_OBLIGATION) {
        char target[PC_TX_TEXT];
        rr_copy(io->obligation.obligation_class, sizeof(io->obligation.obligation_class), PC_TX_CLASS_DIRECT_MODEL);
        if (snprintf(target, sizeof target, "%s#%d", t->transaction_id, step) >= (int)sizeof target)
            return 0;
        rr_copy(io->obligation.target, sizeof(io->obligation.target), target);
        if (!rr_satisfiers(g, capability, &io->obligation.satisfier_count, io->obligation.satisfier_indices,
                           io->obligation.satisfier, sizeof(io->obligation.satisfier))) return 0;
        /* G5C13 R2 (F1): the step route carries the refusing capability like the direct route. */
        rr_copy(io->obligation.refusing, sizeof(io->obligation.refusing), capability);
        rr_copy(io->obligation.predicate, sizeof(io->obligation.predicate), code);
        rr_copy(io->obligation.predicate_authority, sizeof(io->obligation.predicate_authority), g->authority);
        io->obligation.predicate_provider = PC_TX_PROV_SPECIALIST_OWNER_RESULT;
        io->obligation.scopes = PC_TX_SCOPE_SPECIALIST_OWNER_RESULT;
    }
    return 1;
}


void pc_rr_release(pc_tx_direct_outcome *out)
{
    if (out == NULL) return;
    free(out->reason.facts);
    out->reason.facts = NULL;
    free(out->denial_facts);
    out->denial_facts = NULL;
    free(out->host_facts);
    out->host_facts = NULL;
    free(out->record_overflow);
    out->record_overflow = NULL;
    out->record_overflow_capacity = 0;
}

/* ---------------------------------------------------------------- G5C16 R3: the declared route ---------------- */

const char *pc_rr_verdict_name(pc_rr_verdict v)
{
    switch (v) {
    case PC_RR_UNREGISTERED: return "UNREGISTERED";
    case PC_RR_ROUTED: return "ROUTED";
    case PC_RR_NOT_REFUSING: return "NOT_REFUSING";
    case PC_RR_NOT_ADVERTISED: return "NOT_ADVERTISED";
    case PC_RR_CONTRADICTION: return "CONTRADICTION";
    case PC_RR_DECLARATION_MISSING: return "DECLARATION_MISSING";
    case PC_RR_SATISFIER_UNRESOLVED: return "SATISFIER_UNRESOLVED";
    case PC_RR_HOST_DECLARED: return "HOST_DECLARED";
    case PC_RR_REGISTRY_COVERAGE: return "REGISTRY_COVERAGE";
    default: return "";
    }
}

const char *pc_rr_gap_name(pc_rr_verdict v)
{
    switch (v) {
    case PC_RR_UNREGISTERED: return "UNREGISTERED";
    case PC_RR_NOT_REFUSING: return "NOT_REFUSING_FOR_CAPABILITY";
    case PC_RR_NOT_ADVERTISED: return "NOT_ADVERTISED_FOR_CAPABILITY";
    default: return "";
    }
}

pc_rr_verdict pc_rr_partial_verdict(int flags_valid, int partial, int provenance)
{
    if (!flags_valid) return PC_RR_DECLARATION_MISSING;
    if (partial && provenance!=PC_PROV_HOST) return PC_RR_CONTRADICTION;
    return PC_RR_ROUTED;
}

static int rr_declared_route(int disposition, pc_tx_refusal_disposition *d)
{
    switch (disposition) {
    case PC_DISP_MODEL_OBLIGATION: *d = PC_TX_REFUSE_MODEL_OBLIGATION; return 1;
    case PC_DISP_HOST_INTERNAL: *d = PC_TX_REFUSE_HOST_INTERNAL; return 1;
    case PC_DISP_SCIENTIFIC: *d = PC_TX_REFUSE_SCIENTIFIC; return 1;
    case PC_DISP_TASK_REQUIREMENT: *d = PC_TX_REFUSE_TASK_REQUIREMENT; return 1;
    case PC_DISP_CAPABILITY_ADMISSIBILITY: *d = PC_TX_REFUSE_CAPABILITY_ADMISSIBILITY; return 1;
    default: return 0;
    }
}

/* The verification half shared by both routes (A.4.1 items 2-4, A.4.3 checks 1-3).  *row receives the guard row. */
static pc_rr_verdict rr_verify(const char *capability, const char *code, const pc_rr_declaration *decl,
                               const PCCanonicalGuardAuthorityRow **row, pc_tx_refusal_disposition *d)
{
    const PCCanonicalGuardAuthorityRow *g;
    *row = NULL;
    if (decl == NULL || !pc_refusal_provenance_valid(decl->provenance) || !pc_refusal_mutation_valid(decl->mutation) ||
        !rr_declared_route(decl->disposition, d))
        return PC_RR_DECLARATION_MISSING;
    if (!pc_refusal_disposition_allowed(decl->provenance, decl->disposition)) return PC_RR_CONTRADICTION;   /* check 1 */
    if (decl->provenance == PC_PROV_HOST) return PC_RR_HOST_DECLARED;   /* the registry decides nothing for HOST */
    g = PCCanonicalGuardAuthorityLookup(code);
    *row = g;
    if (g == NULL) return PC_RR_UNREGISTERED;
    if (!PCCanonicalGuardRefusedBy(g, capability)) {
        /* the gap path (A.4.4 S4, amend-provenance §3.3): a code registered at disposition 2, or registered (not for this
         * capability) with another disposition, is a coverage contradiction; otherwise a REGISTRY_GAP candidate */
        if (g->disposition == PC_DISP_HOST_INTERNAL || g->disposition != decl->disposition) return PC_RR_REGISTRY_COVERAGE;
        return PC_RR_NOT_REFUSING;
    }
    if (g->disposition != decl->disposition &&
        !(decl->provenance == PC_PROV_UNKNOWN && g->disposition == PC_DISP_MODEL_OBLIGATION))
        return PC_RR_CONTRADICTION;
    if (g->disposition == PC_DISP_MODEL_OBLIGATION && !PCCanonicalGuardAdvertisedFor(g, capability))
        return PC_RR_NOT_ADVERTISED;
    return PC_RR_ROUTED;
}

static void rr_carry_direct(const pc_rr_declaration *decl, pc_tx_direct_outcome *out)
{
    out->provenance = decl->provenance;
    out->declared_disposition = decl->disposition;
    out->mutation = decl->mutation;
    rr_copy(out->invariant, sizeof(out->invariant),
            (decl->invariant != NULL && decl->invariant[0] != '\0') ? decl->invariant : "NONE");
    free(out->host_facts);
    out->host_facts = rr_dup(decl->host_facts != NULL && decl->host_facts[0] != '\0' ? decl->host_facts : "{}");
}

static void rr_carry_step(const pc_rr_declaration *decl, pc_tx_step_io *io)
{
    io->provenance = decl->provenance;
    io->emitter_disposition = decl->disposition;
    io->mutation = decl->mutation;
    rr_copy(io->invariant, sizeof(io->invariant),
            (decl->invariant != NULL && decl->invariant[0] != '\0') ? decl->invariant : "NONE");
    free(io->host_facts);
    io->host_facts = rr_dup(decl->host_facts != NULL && decl->host_facts[0] != '\0' ? decl->host_facts : "{}");
}

pc_rr_verdict pc_rr_route_direct_declared(const char *capability, const char *code, const char *authority,
                                          const char *facts, const pc_rr_declaration *decl, pc_tx_direct_outcome *out)
{
    const PCCanonicalGuardAuthorityRow *g;
    pc_tx_refusal_disposition d;
    pc_rr_verdict v;
    if (out == NULL || capability == NULL || code == NULL || code[0] == '\0') return PC_RR_DECLARATION_MISSING;
    v = rr_verify(capability, code, decl, &g, &d);
    if (v == PC_RR_HOST_DECLARED) {
        memset(out, 0, sizeof(*out));
        out->kind = PC_TX_DIRECT_HOST_FAILURE;
        rr_copy(out->failure_code, sizeof(out->failure_code), code);
        rr_copy(out->code, sizeof(out->code), code);
        rr_carry_direct(decl, out);
        return v;
    }
    if (v != PC_RR_ROUTED) return v;
    if (!rr_fill_direct(g, d, capability, code, authority, facts, out))
        return PC_RR_SATISFIER_UNRESOLVED;
    rr_carry_direct(decl, out);
    return PC_RR_ROUTED;
}

pc_rr_verdict pc_rr_route_step_declared(const char *capability, const pc_tx_txn *t, int step, const char *code,
                                        const char *authority, const char *facts, const pc_rr_declaration *decl,
                                        pc_tx_step_io *io)
{
    const PCCanonicalGuardAuthorityRow *g;
    pc_tx_refusal_disposition d;
    pc_rr_verdict v;
    if (io == NULL || t == NULL || capability == NULL || code == NULL || code[0] == '\0') return PC_RR_DECLARATION_MISSING;
    v = rr_verify(capability, code, decl, &g, &d);
    if (v == PC_RR_HOST_DECLARED) {
        rr_copy(io->code, sizeof(io->code), code);
        io->disposition = PC_TX_REFUSE_HOST_INTERNAL;
        rr_carry_step(decl, io);
        return v;
    }
    if (v != PC_RR_ROUTED) return v;
    if (d == PC_TX_REFUSE_MODEL_OBLIGATION) {
        int count = 0; unsigned short idx[PC_TX_MAX_SATISFIERS];
        if (!rr_satisfiers(g, capability, &count, idx, NULL, 0)) return PC_RR_SATISFIER_UNRESOLVED;
    }
    if (decl->provenance == PC_PROV_UNKNOWN && g->disposition == PC_DISP_MODEL_OBLIGATION) {
        rr_copy(io->code, sizeof(io->code), code);
        io->disposition = d;
        memset(&io->obligation, 0, sizeof(io->obligation));
        free(io->denial_facts);
        io->denial_facts = rr_dup(facts != NULL ? facts : "{}");
    } else {
        /* the row-based filler with the declared class substituted (equal by construction: check 2) */
        if (!rr_fill_step(g, d, capability, t, step, code, authority, facts, io)) return PC_RR_SATISFIER_UNRESOLVED;
        io->disposition = d;
    }
    rr_carry_step(decl, io);
    return PC_RR_ROUTED;
}

void pc_rr_registry_gap_direct(const char *code, const char *facts, const pc_rr_declaration *decl, pc_tx_direct_outcome *out)
{
    if (out == NULL) return;
    memset(out, 0, sizeof(*out));
    out->kind = PC_TX_DIRECT_REFUSED;
    out->disposition = PC_TX_REFUSE_CAPABILITY_ADMISSIBILITY;
    rr_copy(out->code, sizeof(out->code), code);
    out->denial_facts = rr_dup(facts != NULL ? facts : "{}");
    out->registry_gap = 1;
    if (decl != NULL) rr_carry_direct(decl, out);
}

void pc_rr_registry_gap_step(const char *code, const char *facts, const pc_rr_declaration *decl, pc_tx_step_io *io)
{
    if (io == NULL) return;
    rr_copy(io->code, sizeof(io->code), code);
    io->disposition = PC_TX_REFUSE_CAPABILITY_ADMISSIBILITY;
    free(io->denial_facts);
    io->denial_facts = rr_dup(facts != NULL ? facts : "{}");
    io->registry_gap = 1;
    if (decl != NULL) rr_carry_step(decl, io);
}


const char *pc_rr_d2_evaluate(const pc_rr_d2_facts *f, const char **sub_reason)
{
    if (sub_reason != NULL) *sub_reason = "";
    if (f == NULL) return "REFUSAL_PROVENANCE_MISSING";
    /* S1: an authoritative model-attributed refusal by the emitter itself */
    if (f->provenance == PC_PROV_ENVIRONMENT || f->provenance == PC_PROV_HOST || f->provenance == PC_PROV_UNKNOWN) return "REFUSAL_NOT_MODEL_ATTRIBUTED";
    if (!f->ok_is_false_bool || f->code == NULL || f->code[0] == '\0' || !pc_refusal_provenance_is_model(f->provenance) ||
        f->invariant == NULL || strcmp(f->invariant, "NONE") != 0 || !f->host_facts_empty || !f->emitter_known || f->rewrapped ||
        !pc_refusal_disposition_allowed(f->provenance, f->disposition) || !pc_refusal_mutation_valid(f->mutation))
        return "REFUSAL_PROVENANCE_MISSING";
    /* S2: non-admission */
    if (f->admitted) return "REFUSAL_ADMISSION_UNCERTAIN";
    /* S3: absence of mutation and durability certainty */
    {
        const char *s = NULL;
        if (f->mutation != PC_MUT_NONE || !f->mutation_records_empty) s = "MUTATION_DECLARED";
        else if (f->truth_keys_mutated) s = "TRUTH_KEYS";
        else if (!f->scientific_commit_present || f->committed || !f->record_ids_empty || f->owner_receipt_failed ||
                 f->authority_read_failure) s = "COMMIT_SCOPE";
        else if (!f->journal_present) s = "JOURNAL_ABSENT";
        else if (!f->journal_closed || f->journal_aborted) s = "JOURNAL_NOT_CLOSED";
        else if (!f->journal_this_call) s = "JOURNAL_NOT_THIS_CALL";
        else if (f->scope_depth_after != 0) s = "JOURNAL_SCOPE_OPEN";
        else if (f->owner_count != 0UL) s = "OWNER_WRITES";
        else if (f->syncs_unlabelled_owner != 0UL) s = "UNLABELLED_SYNCS";
        else if (f->overflow) s = "OVERFLOW";
        else if (f->async_writer) s = "ASYNC_WRITER";
        else if (f->declared_emitter) s = "DECLARED_EMITTER";
        if (s != NULL) { if (sub_reason != NULL) *sub_reason = s; return "REFUSAL_MUTATION_UNCERTAIN"; }
    }
    /* S4: no contradiction */
    if (f->verdict == PC_RR_REGISTRY_COVERAGE || f->verdict == PC_RR_CONTRADICTION) return "REFUSAL_REGISTRY_COVERAGE";
    if (f->verdict != PC_RR_UNREGISTERED && f->verdict != PC_RR_NOT_REFUSING && f->verdict != PC_RR_NOT_ADVERTISED)
        return "REFUSAL_REGISTRY_COVERAGE";
    return NULL;
}
