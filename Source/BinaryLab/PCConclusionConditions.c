/*
 * PCConclusionConditions.c -- A6 bounded assignment accounting (portable C89).  See PCConclusionConditions.h for the Charter text.
 * UNVERIFIED on the native toolchain; executed on Linux only.
 */
#include "PCConclusionConditions.h"

#include <string.h>

pc_cc_outcome pc_cc_outcome_from_name(const char *name)
{
    if (name == NULL) return PC_CC_OUTCOME_UNKNOWN;
    if (strcmp(name, "RESTORED") == 0) return PC_CC_OUTCOME_RESTORED;
    if (strcmp(name, "CANNOT_BE_DONE") == 0) return PC_CC_OUTCOME_CANNOT_BE_DONE;
    if (strcmp(name, "NOT_AT_THIS_TIME") == 0) return PC_CC_OUTCOME_NOT_AT_THIS_TIME;
    return PC_CC_OUTCOME_UNKNOWN;
}

const char *pc_cc_condition_name(pc_cc_condition c)
{
    switch (c) {
    case PC_CC_A6_1_USER_DELIVERABLE_UNMET: return "A6.1_USER_DELIVERABLE_UNMET";
    case PC_CC_A6_2_ACKNOWLEDGED_UNRESOLVED_QUESTION: return "A6.2_ACKNOWLEDGED_UNRESOLVED_QUESTION";
    case PC_CC_A6_3_CLAIM_CONTRADICTED: return "A6.3_CLAIM_CONTRADICTED";
    }
    return "A6.UNKNOWN";
}

const char *pc_cc_designation_name(pc_cc_designation d)
{
    switch (d) {
    case PC_CC_NOT_REQUESTED: return "NOT_REQUESTED";
    case PC_CC_ACCEPTED: return "ACCEPTED";
    case PC_CC_WITHHELD: return "WITHHELD";
    case PC_CC_NOT_PROVEN: return "NOT_PROVEN";
    }
    return "UNKNOWN";
}

const char *pc_cc_basis_name(pc_cc_basis b)
{
    switch (b) {
    case PC_CC_BASIS_ESTABLISHED: return "ESTABLISHED";
    case PC_CC_BASIS_MISSING_DEPENDENCY: return "MISSING_DEPENDENCY";
    }
    return "UNKNOWN";
}

const char *pc_cc_claim_kind_name(pc_cc_claim_kind k)
{
    switch (k) {
    case PC_CC_CLAIM_ACTION: return "ACTION";
    case PC_CC_CLAIM_COVERAGE: return "COVERAGE";
    case PC_CC_CLAIM_RESULT: return "RESULT";
    }
    return "UNKNOWN";
}

static int cc_id_ok(const char *id)
{
    size_t i;
    if (id[0] == '\0') return 0;
    for (i = 0U; i < PC_CC_ID_MAX; i++) if (id[i] == '\0') return 1;
    return 0;   /* unterminated */
}

static void cc_copy(char *dst, size_t cap, const char *src)
{
    strncpy(dst, src, cap - 1U);
    dst[cap - 1U] = '\0';
}

static pc_cc_finding *cc_add(pc_cc_verdict *v, pc_cc_condition c, pc_cc_basis basis, const char *subject)
{
    pc_cc_finding *f = &v->findings[v->n_findings++];
    memset(f, 0, sizeof(*f));
    f->condition = c;
    f->basis = basis;
    cc_copy(f->subject, PC_CC_ID_MAX, subject);
    return f;
}

static int cc_tri_ok(pc_cc_tri t) { return t == PC_CC_UNAVAILABLE || t == PC_CC_TRUE || t == PC_CC_FALSE; }

int pc_cc_evaluate(const pc_cc_facts *facts, pc_cc_verdict *verdict)
{
    size_t i;
    unsigned int established = 0U, missing = 0U;
    if (verdict == NULL) return -1;
    memset(verdict, 0, sizeof(*verdict));
    if (facts == NULL || facts->outcome == PC_CC_OUTCOME_UNKNOWN || !facts->deliverable_facts_ok) return -1;
    if (facts->projection_state != PC_CC_PROJECTION_UNREADABLE && facts->projection_state != PC_CC_PROJECTION_PRESENT &&
        facts->projection_state != PC_CC_PROJECTION_ABSENT) return -1;
    if (facts->n_deliverables > PC_CC_MAX_DELIVERABLES || (facts->n_deliverables > 0U && facts->deliverables == NULL)) return -1;
    if (facts->n_claims > PC_CC_MAX_CLAIMS || (facts->n_claims > 0U && facts->claims == NULL)) return -1;
    for (i = 0U; i < facts->n_deliverables; i++) {
        const pc_cc_deliverable *d = &facts->deliverables[i];
        if (!cc_id_ok(d->id) || !cc_tri_ok(d->attributable_result) || !cc_tri_ok(d->successful_alternative) || !cc_tri_ok(d->authorised_scope_change)) return -1;
    }
    for (i = 0U; i < facts->n_claims; i++) {
        const pc_cc_claim *c = &facts->claims[i];
        if (!cc_id_ok(c->id) || !cc_tri_ok(c->consistent) ||
            (c->kind != PC_CC_CLAIM_ACTION && c->kind != PC_CC_CLAIM_COVERAGE && c->kind != PC_CC_CLAIM_RESULT)) return -1;
    }

    if (!facts->terminal_requested) { verdict->designation = PC_CC_NOT_REQUESTED; return 0; }   /* a finding claims nothing */

    verdict->completion_claim = (facts->outcome == PC_CC_OUTCOME_RESTORED);
    if (verdict->completion_claim) {
        /* Condition 1: every explicit user-required deliverable needs an attributable result, a demonstrated successful alternative
         * or an authenticated scope change.  Any verified TRUE satisfies it.  Unmet is ESTABLISHED only when all three owner facts are
         * verified FALSE; otherwise an unavailable fact is a named missing dependency (an unreadable fact is not "unmet").  All
         * deliverables are reported together. */
        verdict->projection_state = facts->projection_state;
        if (facts->projection_state == PC_CC_PROJECTION_UNREADABLE) {
            /* host defect / unavailable fact: the projection cannot be read, so completion over it cannot be proven (not a scientific veto) */
            pc_cc_finding *lf = cc_add(verdict, PC_CC_A6_1_USER_DELIVERABLE_UNMET, PC_CC_BASIS_MISSING_DEPENDENCY, "(deliverable projection)");
            cc_copy(lf->dependency, sizeof(lf->dependency), facts->projection_dependency[0] != '\0' ? facts->projection_dependency : "deliverable_projection");
            missing++;
        }
        /* PRESENT: evaluated below (an empty array is verified none).  ABSENT: not applicable; only owner-tracked requirements (the entries of
         * `deliverables`) are evaluated, and the receipt carries the neutral note (pc_cc_projection_note). */
        for (i = 0U; i < facts->n_deliverables; i++) {
            const pc_cc_deliverable *d = &facts->deliverables[i];
            if (d->attributable_result == PC_CC_TRUE || d->successful_alternative == PC_CC_TRUE || d->authorised_scope_change == PC_CC_TRUE) continue;
            if (d->attributable_result == PC_CC_FALSE && d->successful_alternative == PC_CC_FALSE && d->authorised_scope_change == PC_CC_FALSE) {
                cc_add(verdict, PC_CC_A6_1_USER_DELIVERABLE_UNMET, PC_CC_BASIS_ESTABLISHED, d->id);
                established++;
            } else {
                pc_cc_finding *f = cc_add(verdict, PC_CC_A6_1_USER_DELIVERABLE_UNMET, PC_CC_BASIS_MISSING_DEPENDENCY, d->id);
                cc_copy(f->dependency, sizeof(f->dependency),
                    d->attributable_result == PC_CC_UNAVAILABLE ? "attributable_result" :
                    d->successful_alternative == PC_CC_UNAVAILABLE ? "successful_alternative" : "authorised_scope_change");
                missing++;
            }
        }
        /* Condition 2: the model's own explicit list of open questions acknowledges unresolved work; the claim is exhaustive completion of
         * the commissioned assignment (the tool carries no narrower scope), so the acknowledged questions lie within it. */
        if (facts->open_question_count > 0U) {
            char n[24];
            unsigned int c = facts->open_question_count; int k = 0, j;
            char rev[24];
            while (c > 0U && k < 20) { rev[k++] = (char)('0' + (int)(c % 10U)); c /= 10U; }
            for (j = 0; j < k; j++) n[j] = rev[k - 1 - j];
            n[k] = '\0';
            cc_add(verdict, PC_CC_A6_2_ACKNOWLEDGED_UNRESOLVED_QUESTION, PC_CC_BASIS_ESTABLISHED, n);
            established++;
        }
        if (facts->open_question_scope_unavailable) {
            pc_cc_finding *f = cc_add(verdict, PC_CC_A6_2_ACKNOWLEDGED_UNRESOLVED_QUESTION, PC_CC_BASIS_MISSING_DEPENDENCY, "(question scope)");
            cc_copy(f->dependency, sizeof(f->dependency), "question_assignment_scope");
            missing++;
        }
        /* Condition 3: a claim the conclusion carries is contradicted by its canonical owner's retained facts (FALSE), or cannot be
         * checked because the owner's facts are unavailable (a named missing dependency: completion is not proven). */
        for (i = 0U; i < facts->n_claims; i++) {
            const pc_cc_claim *cl = &facts->claims[i];
            pc_cc_finding *f;
            if (cl->consistent == PC_CC_TRUE) continue;
            f = cc_add(verdict, PC_CC_A6_3_CLAIM_CONTRADICTED,
                (cl->consistent == PC_CC_FALSE ? PC_CC_BASIS_ESTABLISHED : PC_CC_BASIS_MISSING_DEPENDENCY), cl->id);
            f->claim_kind = cl->kind;
            if (cl->consistent == PC_CC_FALSE) established++;
            else {
                cc_copy(f->dependency, sizeof(f->dependency),
                    cl->kind == PC_CC_CLAIM_ACTION ? "action_result_record" :
                    cl->kind == PC_CC_CLAIM_COVERAGE ? "coverage_record" : "user_test_result_record");
                missing++;
            }
        }
    }
    verdict->designation = (established > 0U) ? PC_CC_WITHHELD : (missing > 0U ? PC_CC_NOT_PROVEN : PC_CC_ACCEPTED);
    return 0;
}

const char *pc_cc_projection_note(const pc_cc_verdict *verdict)
{
    if (verdict == NULL || !verdict->completion_claim || verdict->projection_state != PC_CC_PROJECTION_ABSENT) return "";
    return "deliverable projection absent; condition 1 evaluated only over owner-tracked explicit requirements";
}

/* ------------------------------------------------------------------------------------------------ owner-fact readers */

/* 1 after, -1 before, 0 unknown/equal; only evidence-store order is chronological. */
static int cc_order(const pc_cc_utest_record *a, const pc_cc_utest_record *b)
{
    if (!a->has_authority_ordinal || !b->has_authority_ordinal || a->authority_ordinal==b->authority_ordinal) return 0;
    return a->authority_ordinal>b->authority_ordinal ? 1 : -1;
}

/* Request identifiers provide deterministic enumeration, not chronology. */
static int cc_equivalent_result(const pc_cc_utest_record *a, const pc_cc_utest_record *b)
{
    return a->pass == b->pass && a->hash_verified == b->hash_verified &&
        strcmp(a->candidate_sha, b->candidate_sha) == 0 && strcmp(a->scope_id, b->scope_id) == 0;
}

pc_cc_tri pc_cc_user_test_result_for_scope(const pc_cc_utest_record *records, size_t n, int listing_ok, const char *deliverable_id, const char *scope_id)
{
    const pc_cc_utest_record *newest = NULL;
    int scoped=(scope_id!=NULL && scope_id[0]!='\0');
    size_t i;
    if (!listing_ok || deliverable_id == NULL || deliverable_id[0] == '\0' || (n > 0U && records == NULL)) return PC_CC_UNAVAILABLE;
    for (i = 0U; i < n; i++) if (!records[i].readable) return PC_CC_UNAVAILABLE;
    for (i = 0U; i < n; i++) {
        const pc_cc_utest_record *r = &records[i];
        if (!r->result_recorded || r->non_diagnostic || strcmp(r->deliverable_id, deliverable_id) != 0) continue;
        if (scoped && (r->scope_id[0]=='\0' || strcmp(r->scope_id,scope_id)!=0)) continue;
        if (newest == NULL || (r->has_authority_ordinal && !newest->has_authority_ordinal) || cc_order(r, newest)>0) newest = r;
    }
    for (i = 0U; i < n; i++) {
        const pc_cc_utest_record *r = &records[i];
        if (r == newest || !r->result_recorded || r->non_diagnostic || strcmp(r->deliverable_id, deliverable_id) != 0) continue;
        if (scoped && r->scope_id[0]=='\0') {
            /* Whether this record belongs to the commissioned scope cannot
             * change an already identical candidate/outcome/hash fact. */
            if (newest!=NULL && r->pass==newest->pass && r->hash_verified==newest->hash_verified &&
                strcmp(r->candidate_sha,newest->candidate_sha)==0) continue;
            if (newest==NULL || cc_order(r,newest)>=0) return PC_CC_UNAVAILABLE;
            continue;
        }
        if (scoped && strcmp(r->scope_id,scope_id)!=0) continue;
        if (newest != NULL && cc_order(r,newest)==0 && !cc_equivalent_result(r, newest))
            return PC_CC_UNAVAILABLE;
    }
    if (newest == NULL || !newest->pass) return PC_CC_FALSE;
    if (newest->candidate_sha[0] == '\0') return PC_CC_FALSE;
    /* Audit CONC-01: the same decision the citation and alternative readers make.  A later decisive non-PASS of the same
     * candidate under the same contract, retained under ANY deliverable, contradicts this PASS; an undecidable order is
     * unavailable. */
    {
        pc_cc_tri later = pc_cc_later_nonpass_for_candidate(records, n, listing_ok, newest->request_id);
        if (later == PC_CC_TRUE) return PC_CC_FALSE;
        if (later == PC_CC_UNAVAILABLE) return PC_CC_UNAVAILABLE;
    }
    return newest->hash_verified;
}


static int cc_sha256_valid(const char *s)
{
    size_t i;
    if (s == NULL) return 0;
    for (i = 0U; i < 64U; i++) {
        char c = s[i];
        if (c == '\0' || !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return 0;
    }
    return s[64] == '\0';
}

pc_cc_tri pc_cc_later_nonpass_for_candidate(const pc_cc_utest_record *records, size_t n, int listing_ok, const char *request_id)
{
    const pc_cc_utest_record *me = NULL;
    int unknown = 0;
    size_t i;
    if (!listing_ok || request_id == NULL || request_id[0] == '\0' || (n > 0U && records == NULL)) return PC_CC_UNAVAILABLE;
    for (i = 0U; i < n; i++) {
        if (!records[i].readable) { unknown = 1; continue; }
        if (strcmp(records[i].request_id, request_id) == 0) {
            if (me != NULL) return PC_CC_UNAVAILABLE;
            me = &records[i];
        }
    }
    if (me == NULL || !cc_sha256_valid(me->candidate_sha)) return PC_CC_UNAVAILABLE;
    for (i = 0U; i < n; i++) {
        const pc_cc_utest_record *r = &records[i];
        if (r == me || !r->readable || !r->result_recorded || r->pass || r->non_diagnostic) continue;
        if (r->scope_id[0] != '\0' && me->scope_id[0] != '\0' && strcmp(r->scope_id, me->scope_id) != 0) continue;
        if (cc_sha256_valid(r->candidate_sha) && strcmp(r->candidate_sha, me->candidate_sha) != 0) continue;
        if (cc_order(r,me)<0) continue;
        if (!cc_sha256_valid(r->candidate_sha)) { unknown = 1; continue; }
        if (r->scope_id[0] == '\0' || me->scope_id[0] == '\0') { unknown = 1; continue; }
        if (cc_order(r,me)==0) { unknown = 1; continue; }
        if (cc_order(r,me)>0) return PC_CC_TRUE;
    }
    return unknown ? PC_CC_UNAVAILABLE : PC_CC_FALSE;
}

pc_cc_tri pc_cc_result_claim_consistent(const pc_cc_result_claim_facts *f)
{
    int contradicted = 0, unknown = 0, evidence_sha, record_sha;
    if (f == NULL || !f->evidence_readable || !f->evidence_outcome_known) return PC_CC_UNAVAILABLE;
    if (!f->evidence_pass) return PC_CC_FALSE;
    evidence_sha = cc_sha256_valid(f->evidence_candidate_sha);
    record_sha = cc_sha256_valid(f->record_candidate_sha);
    if (!f->record_found) unknown = 1;
    else {
        if (!f->record_outcome_known) unknown = 1;
        else if (!f->record_pass) contradicted = 1;
        if (!evidence_sha || !record_sha) unknown = 1;
        else if (strcmp(f->evidence_candidate_sha, f->record_candidate_sha) != 0) contradicted = 1;
        if (f->later_nonpass_same_candidate == PC_CC_TRUE) contradicted = 1;
        else if (f->later_nonpass_same_candidate == PC_CC_UNAVAILABLE) unknown = 1;
        if (record_sha && f->hash_verified == PC_CC_FALSE) contradicted = 1;
        else if (!record_sha || f->hash_verified == PC_CC_UNAVAILABLE) unknown = 1;
    }
    if (contradicted) return PC_CC_FALSE;
    return unknown ? PC_CC_UNAVAILABLE : PC_CC_TRUE;
}

pc_cc_tri pc_cc_action_claim_consistent(const pc_cc_action_claim_facts *f)
{
    if (f == NULL || !f->evidence_readable || !f->ok_known) return PC_CC_UNAVAILABLE;
    return f->ok ? PC_CC_TRUE : PC_CC_FALSE;
}

pc_cc_tri pc_cc_coverage_claim_consistent(const pc_cc_coverage_claim_facts *f)
{
    if (f == NULL || !f->evidence_readable || !f->disposition_known) return PC_CC_UNAVAILABLE;
    return f->complete_for_declared_corpus ? PC_CC_TRUE : PC_CC_FALSE;
}

pc_cc_tri pc_cc_scope_change_fact(int intent_readable, unsigned long revision, const pc_cc_scope_entry *entries, size_t n, const char *deliverable_id)
{
    size_t i;
    if (!intent_readable || deliverable_id == NULL || deliverable_id[0] == '\0' || (n > 0U && entries == NULL)) return PC_CC_UNAVAILABLE;
    if (revision < 2UL) return PC_CC_FALSE;   /* revision 1 is the commission, not an amendment */
    for (i = n; i > 0U; i--) {
        const pc_cc_scope_entry *entry = &entries[i - 1U];
        if (strcmp(entry->deliverable_id, deliverable_id) != 0 || !entry->authority_ref_present) continue;
        if (entry->disposition_ok == 1) return PC_CC_TRUE;
        if (entry->disposition_ok == 2) return PC_CC_FALSE;
        if (entry->disposition_ok == 3) return PC_CC_UNAVAILABLE;
    }
    return PC_CC_FALSE;
}

pc_cc_tri pc_cc_supersession_fact(const pc_cc_utest_record *records, size_t n, int listing_ok,
    const pc_cc_supersession_decl *decls, size_t n_decls, const char *deliverable_id, const char *commissioned_scope, int scope_readable)
{
    size_t d, i;
    int declared = 0, unknown = 0;
    if (deliverable_id == NULL || deliverable_id[0] == '\0' || (n > 0U && records == NULL) || (n_decls > 0U && decls == NULL)) return PC_CC_UNAVAILABLE;
    for (d = 0U; d < n_decls; d++) if (strcmp(decls[d].deliverable_id, deliverable_id) == 0) declared = 1;
    if (!declared) return PC_CC_FALSE;                       /* optional record: none declared is a verified none */
    if (!scope_readable || !listing_ok) return PC_CC_UNAVAILABLE;
    for (i = 0U; i < n; i++) if (!records[i].readable) unknown = 1;   /* an unreadable record might be the declared one or a later result */
    if (commissioned_scope == NULL || commissioned_scope[0] == '\0') return PC_CC_FALSE;   /* no commissioned scope recorded: nothing can match */
    for (d = 0U; d < n_decls; d++) {
        const pc_cc_utest_record *r = NULL;
        pc_cc_tri later;
        if (strcmp(decls[d].deliverable_id, deliverable_id) != 0) continue;
        for (i = 0U; i < n; i++) if (records[i].readable && strcmp(records[i].request_id, decls[d].request_id) == 0) r = &records[i];
        if (r == NULL) continue;                              /* named request not retained: demonstrates nothing */
        if (!r->result_recorded || !r->pass || r->candidate_sha[0] == '\0') continue;
        if (r->scope_id[0] == '\0' || strcmp(r->scope_id, commissioned_scope) != 0) continue;   /* scope mismatch: a workaround, not the commissioned outcome */
        if (r->hash_verified == PC_CC_FALSE) continue;
        later = pc_cc_later_nonpass_for_candidate(records, n, listing_ok, r->request_id);
        if (later == PC_CC_TRUE) continue;
        if (r->hash_verified == PC_CC_UNAVAILABLE || later == PC_CC_UNAVAILABLE) { unknown = 1; continue; }
        return PC_CC_TRUE;
    }
    return unknown ? PC_CC_UNAVAILABLE : PC_CC_FALSE;
}

static int cc_put(char *out, size_t cap, size_t *len, const char *s)
{
    size_t n = strlen(s);
    if (*len + n + 1U > cap) return 0;
    memcpy(out + *len, s, n + 1U);
    *len += n;
    return 1;
}

size_t pc_cc_withheld_text(const pc_cc_verdict *verdict, char *out, size_t cap)
{
    size_t len = 0U, i;
    int any_missing = 0, any_established = 0;
    if (out == NULL || cap == 0U) return 0U;
    out[0] = '\0';
    if (verdict == NULL || (verdict->designation != PC_CC_WITHHELD && verdict->designation != PC_CC_NOT_PROVEN)) return 0U;
    if (verdict->designation == PC_CC_WITHHELD) {
        if (!cc_put(out, cap, &len, "Recorded as a finding; NOT designated terminal. Claiming the commissioned assignment complete conflicts with:")) goto fail;
    } else {
        if (!cc_put(out, cap, &len, "Recorded as a finding; NOT designated terminal. Completion is NOT PROVEN: Pantheon could not verify a named fact from its own records (a missing dependency, not an objection to your science):")) goto fail;
    }
    for (i = 0U; i < verdict->n_findings; i++) {
        const pc_cc_finding *f = &verdict->findings[i];
        int miss = (f->basis == PC_CC_BASIS_MISSING_DEPENDENCY);
        if (miss) any_missing = 1; else any_established = 1;
        if (!cc_put(out, cap, &len, " [")) goto fail;
        if (!cc_put(out, cap, &len, pc_cc_condition_name(f->condition))) goto fail;
        if (!cc_put(out, cap, &len, miss ? " / MISSING_DEPENDENCY " : " / ESTABLISHED ")) goto fail;
        if (f->condition == PC_CC_A6_1_USER_DELIVERABLE_UNMET) {
            if (miss && strcmp(f->subject, "(deliverable projection)") == 0) {
                if (!cc_put(out, cap, &len, ": Pantheon could not establish the commission's requirement accounting authority (missing dependency '")) goto fail;
                if (!cc_put(out, cap, &len, f->dependency)) goto fail;
                if (!cc_put(out, cap, &len, "'), so completion over it cannot be proven; this is not a finding about your science]")) goto fail;
                continue;
            }
            if (!cc_put(out, cap, &len, ": user-required deliverable ")) goto fail;
            if (!cc_put(out, cap, &len, f->subject)) goto fail;
            if (miss) {
                if (!cc_put(out, cap, &len, ": its fact '")) goto fail;
                if (!cc_put(out, cap, &len, f->dependency)) goto fail;
                if (!cc_put(out, cap, &len, "' could not be verified, and no other retained fact satisfies it]")) goto fail;
            } else if (!cc_put(out, cap, &len, " has no attributable result, demonstrated successful alternative or authenticated scope change]")) goto fail;
        } else if (f->condition == PC_CC_A6_2_ACKNOWLEDGED_UNRESOLVED_QUESTION) {
            if (miss) {
                if (!cc_put(out, cap, &len, ": question scope could not be established: '")) goto fail;
                if (!cc_put(out, cap, &len, f->dependency)) goto fail;
                if (!cc_put(out, cap, &len, "' was unavailable]")) goto fail;
            } else {
                if (!cc_put(out, cap, &len, ": you listed ")) goto fail;
                if (!cc_put(out, cap, &len, f->subject)) goto fail;
                if (!cc_put(out, cap, &len, " open question(s) yet claim the assignment complete]")) goto fail;
            }
        } else {
            if (!cc_put(out, cap, &len, ": cited evidence ")) goto fail;
            if (!cc_put(out, cap, &len, f->subject)) goto fail;
            if (!cc_put(out, cap, &len, " (")) goto fail;
            if (!cc_put(out, cap, &len, pc_cc_claim_kind_name(f->claim_kind))) goto fail;
            if (miss) {
                if (!cc_put(out, cap, &len, " claim) could not be checked: '")) goto fail;
                if (!cc_put(out, cap, &len, f->dependency)) goto fail;
                if (!cc_put(out, cap, &len, "' was unavailable]")) goto fail;
            } else if (!cc_put(out, cap, &len, " claim) is contradicted by its canonical owner's retained facts]")) goto fail;
        }
    }
    if (!cc_put(out, cap, &len, any_missing && !any_established
            ? " Routes: conclude again (the missing fact is re-read from the owner each time; nothing you wrote is lost); or conclude with CANNOT_BE_DONE or NOT_AT_THIS_TIME (honest dispositions that claim no completion); or keep investigating (the finding stands and the run continues). Pantheon does not judge the science."
            : " Routes: resolve the named item and conclude again; or conclude with CANNOT_BE_DONE or NOT_AT_THIS_TIME (honest dispositions that claim no completion); or keep investigating (the finding stands and the run continues). Pantheon does not judge the science; the user alone may waive or reduce an explicit requirement.")) goto fail;
    return len;
fail:
    out[0] = '\0';
    return 0U;
}
