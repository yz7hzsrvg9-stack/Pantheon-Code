/* PCEvidenceIntegrityCore.c -- see PCEvidenceIntegrityCore.h.  Bodies moved verbatim from the retired
 * PCEpistemicConsequenceCore.c / PCEpistemicDisciplineCore.c (prefix PCEC -> PCEI, pcec_ -> pcei_). */
#include "PCEvidenceIntegrityCore.h"
#include <string.h>
#include <stdlib.h>
#if defined(__APPLE__)
#include <sys/types.h>
#include <sys/sysctl.h>
#endif

static int PCEIEquals(const char *a, const char *b)
{
    if (a == 0 || b == 0) return 0;
    return strcmp(a, b) == 0;
}

static int PCEINonEmpty(const char *a)
{
    return (a != 0 && a[0] != '\0');
}

int PCEILedgerStatusRetired(const char *status)
{
    return PCEIEquals(status, "DISPROVED") || PCEIEquals(status, "SUPERSEDED");
}

/* ---- verdicts ----------------------------------------------------------- */

pcei_verdict PCEIVerdictFromString(const char *value)
{
    if (PCEIEquals(value, "AFFIRM")) return PCEI_VERDICT_AFFIRM;
    if (PCEIEquals(value, "FALSIFY")) return PCEI_VERDICT_FALSIFY;
    return PCEI_VERDICT_NONE;
}

const char *PCEIVerdictName(pcei_verdict verdict)
{
    if (verdict == PCEI_VERDICT_AFFIRM) return "AFFIRM";
    if (verdict == PCEI_VERDICT_FALSIFY) return "FALSIFY";
    return "NONE";
}

pcei_verdict PCEIResolvedVerdictForDisposition(const char *disposition, pcei_verdict assertion_verdict)
{
    if (PCEIEquals(disposition, "QUESTION_ANSWERED")) return PCEI_VERDICT_AFFIRM;
    if (PCEIEquals(disposition, "QUESTION_FALSIFIED")) return PCEI_VERDICT_FALSIFY;
    if (PCEIEquals(disposition, "DISPOSITIVE_EVIDENCE")) return assertion_verdict;
    return PCEI_VERDICT_NONE;
}

/* ---- dependency staleness ---------------------------------------------- */

int PCEIDependencyStatusStale(const char *ledger_status)
{
    return PCEILedgerStatusRetired(ledger_status);
}

/* ---- ordinal recency ---------------------------------------------------- */

int PCEISelectLatestOrdinal(const unsigned int *ordinals, const int *present, unsigned int count, int *ambiguous)
{
    unsigned int i;
    int best = -1;
    int tie = 0;
    if (ambiguous != 0) *ambiguous = 0;
    if (count == 0U) return -1;
    if (ordinals == 0 || present == 0) { if (ambiguous != 0) *ambiguous = 1; return -1; }
    for (i = 0U; i < count; i++) {
        if (!present[i]) { if (ambiguous != 0) *ambiguous = 1; return -1; }
        if (best < 0 || ordinals[i] > ordinals[best]) { best = (int)i; tie = 0; }
        else if (ordinals[i] == ordinals[best]) tie = 1;
    }
    if (tie) { if (ambiguous != 0) *ambiguous = 1; return -1; }
    return best;
}

/* ---- negative claims ----------------------------------------------------- */

int PCEINegativeClaimFrontierCurrent(const char *qualified_signature, const char *live_signature)
{
    if (!PCEINonEmpty(qualified_signature) || !PCEINonEmpty(live_signature)) return 0;
    return strcmp(qualified_signature, live_signature) == 0;
}

/* ---- canonical pair ------------------------------------------------------ */


/* ---- G5C12 N-1: immutable evidence-proof reuse --------------------------- */

#define PCEI_MODE_TYPE_MASK 0170000UL
#define PCEI_MODE_REGULAR   0100000UL

int PCEIFileIdentityEqual(const pcei_file_identity *a, const pcei_file_identity *b)
{
    if (a == 0 || b == 0) return 0;
    return (a->device == b->device && a->inode == b->inode && a->size == b->size && a->mode == b->mode &&
            a->mtime_sec == b->mtime_sec && a->mtime_nsec == b->mtime_nsec &&
            a->ctime_sec == b->ctime_sec && a->ctime_nsec == b->ctime_nsec) ? 1 : 0;
}

static int PCEIIdentitySettledBefore(const pcei_file_identity *f, long long second)
{
    if (f == 0) return 0;
    if ((f->mode & PCEI_MODE_TYPE_MASK) != PCEI_MODE_REGULAR) return 0;
    return (f->mtime_sec < second && f->ctime_sec < second) ? 1 : 0;
}

int PCEIImmutableProofCacheable(const pcei_file_identity *record,
                                const pcei_file_identity *object,
                                long long proof_started_sec)
{
    return (PCEIIdentitySettledBefore(record, proof_started_sec) &&
            PCEIIdentitySettledBefore(object, proof_started_sec)) ? 1 : 0;
}

int PCEIImmutableProofReusable(int authority_read_failure_latched,
                               const pcei_file_identity *retained_record,
                               const pcei_file_identity *retained_object,
                               int record_observed, const pcei_file_identity *current_record,
                               int object_observed, const pcei_file_identity *current_object)
{
    if (authority_read_failure_latched) return 0;
    if (!record_observed || !object_observed) return 0;
    if (!PCEIFileIdentityEqual(retained_record, current_record)) return 0;
    if (!PCEIFileIdentityEqual(retained_object, current_object)) return 0;
    if ((current_record->mode & PCEI_MODE_TYPE_MASK) != PCEI_MODE_REGULAR ||
        (current_object->mode & PCEI_MODE_TYPE_MASK) != PCEI_MODE_REGULAR) return 0;
    return 1;
}

/* ---- G5C12 N-2: scientific recency order ---------------------------------- */

int PCEIRecencyOrder(const pcei_recency_key *a, const pcei_recency_key *b)
{
    int s;
    if (a == 0 || b == 0) return (a == 0) - (b == 0);
    if (a->tier != b->tier) return (a->tier < b->tier) ? -1 : 1;
    if (a->ordinal != b->ordinal) return (a->ordinal > b->ordinal) ? -1 : 1;
    if (a->recorded_at != b->recorded_at) return (a->recorded_at > b->recorded_at) ? -1 : 1;
    s = strcmp(a->identifier != 0 ? a->identifier : "", b->identifier != 0 ? b->identifier : "");
    return (s < 0) ? -1 : (s > 0 ? 1 : 0);
}


static int pce_is_version_char(char c) { return (c >= '0' && c <= '9') || c == '.'; }

static int pce_ascii_word_char(char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'; }
static int pce_negated_token(const char *text, const char *token)
{
    const char *end=token, *start; size_t n, i;
    static const char *const negators[]={"not","non","except","excluding",0};
    while (end>text && (end[-1]==' ' || end[-1]=='\t' || end[-1]=='-' || end[-1]=='(' || end[-1]=='\"' || end[-1]=='\'')) end--;
    start=end; while (start>text && pce_ascii_word_char(start[-1])) start--;
    n=(size_t)(end-start);
    for (i=0U; negators[i]!=0; i++) {
        size_t j; if (strlen(negators[i])!=n) continue;
        for (j=0U; j<n; j++) { char c=start[j]; if (c>='A' && c<='Z') c=(char)(c-'A'+'a'); if (c!=negators[i][j]) break; }
        if (j==n) return 1;
    }
    return 0;
}
/* A version following a compatibility cue is a compatibility target, not
 * automatically the installed release. Stop at clause boundaries. */
static int pce_compatibility_context(const char *text, const char *token)
{
    const char *p=text; int compatible=0;
    static const char *const cues[]={"compatible","compatibility","incompatible",0};
    while (p<token && *p!='\0') {
        const char *start; size_t n,i,j;
        if (*p==',' || *p==';' || *p=='\n') { compatible=0; p++; continue; }
        if (!pce_ascii_word_char(*p)) { p++; continue; }
        start=p; while (p<token && pce_ascii_word_char(*p)) p++; n=(size_t)(p-start);
        for (i=0U; cues[i]!=0; i++) {
            if (strlen(cues[i])!=n) continue;
            for (j=0U; j<n; j++) { char c=start[j]; if (c>='A' && c<='Z') c=(char)(c-'A'+'a'); if (c!=cues[i][j]) break; }
            if (j==n) { compatible=1; break; }
        }
    }
    return compatible;
}
static int pce_other_version_scheme(const char *text, const char *token)
{
    static const char *const names[]={"darwin","kernel","xnu","build","sdk","compiler",0};
    const char *end=token,*start; size_t n,i;
    while (end>text && (end[-1]==' ' || end[-1]=='\t' || end[-1]=='(' || end[-1]=='=' || end[-1]==':')) end--;
    start=end; while (start>text && pce_ascii_word_char(start[-1])) start--;
    n=(size_t)(end-start);
    for (i=0U; names[i]!=0; i++) {
        size_t j; if (strlen(names[i])!=n) continue;
        for (j=0U; j<n; j++) { char c=start[j]; if (c>='A' && c<='Z') c=(char)(c-'A'+'a'); if (c!=names[i][j]) break; }
        if (j==n) return 1;
    }
    return 0;
}
static int pce_named_release(const char *text, const char *name)
{
    const char *p; size_t n=strlen(name), i;
    if (text==NULL) return 0;
    for (p=text; *p!='\0'; p++) {
        if ((p!=text && pce_ascii_word_char(p[-1])) || pce_negated_token(text,p)) continue;
        for (i=0U; i<n && p[i]!='\0'; i++) {
            char c=p[i]; if (c>='A' && c<='Z') c=(char)(c-'A'+'a');
            if (c!=name[i]) break;
        }
        if (i==n && !pce_ascii_word_char(p[i]) && p[i]!='-') return 1;
    }
    return 0;
}
static int pce_leopard_without_snow(const char *text)
{
    const char *p;
    if (text==NULL) return 0;
    for (p=text; *p!='\0'; p++) {
        const char *end, *start; size_t i;
        if ((p!=text && pce_ascii_word_char(p[-1])) || pce_negated_token(text,p)) continue;
        for (i=0U; i<7U && p[i]!='\0'; i++) {
            char c=p[i]; if (c>='A' && c<='Z') c=(char)(c-'A'+'a');
            if (c!="leopard"[i]) break;
        }
        if (i!=7U || pce_ascii_word_char(p[i]) || p[i]=='-') continue;
        end=p; while (end>text && (end[-1]==' ' || end[-1]=='\t')) end--;
        start=end; while (start>text && pce_ascii_word_char(start[-1])) start--;
        if ((size_t)(end-start)==4U && (start[0]=='s'||start[0]=='S') && (start[1]=='n'||start[1]=='N') && (start[2]=='o'||start[2]=='O') && (start[3]=='w'||start[3]=='W')) continue;
        return 1;
    }
    return 0;
}
/* Only mechanically recognise release names in a simple environment label.
 * Comparison prose, negation and qualifiers remain unresolved. */
static int pce_simple_release_environment_range(const char *text, const char *end)
{
    static const char *const allowed[]={"mac","os","x","powerpc","ppc","ppc32","ppc64","g3","g4","g5","intel","i386","i686","x86","x86_64","amd64","cheetah","puma","jaguar","panther","tiger","leopard","snow",0};
    const char *p=text;
    if (p==NULL) return 0;
    if (end==NULL) end=text+strlen(text);
    while (p<end && *p!='\0') {
        const char *start; size_t n,i,j; int found=0;
        if ((*p>='0' && *p<='9')) { while (p<end && pce_is_version_char(*p)) p++; continue; }
        if (!pce_ascii_word_char(*p)) {
            if (*p==' ' || *p=='\t' || *p=='(' || *p==')' || *p==',' || *p==':' || *p=='.') { p++; continue; }
            return 0;
        }
        start=p; while (p<end && pce_ascii_word_char(*p)) p++; n=(size_t)(p-start);
        for (i=0U; allowed[i]!=0; i++) {
            if (strlen(allowed[i])!=n) continue;
            for (j=0U; j<n; j++) { char c=start[j]; if (c>='A' && c<='Z') c=(char)(c-'A'+'a'); if (c!=allowed[i][j]) break; }
            if (j==n) { found=1; break; }
        }
        if (!found) return 0;
    }
    return 1;
}
static int pce_simple_release_environment(const char *text)
{ return pce_simple_release_environment_range(text,NULL); }
int PCEHostObservationVersionRelation(int isHostObservation, const char *hostVersion, const char *gapEnvironment, const char *basisEnvironment)
{
    const char *environment;
    size_t n;
    if (!isHostObservation) return 1;
    environment = (gapEnvironment != NULL && gapEnvironment[0] != '\0') ? gapEnvironment : basisEnvironment;
    if (environment == NULL || environment[0] == '\0') return 1;                  /* nothing names another environment */
    if (hostVersion == NULL || hostVersion[0] == '\0' || strcmp(hostVersion, "unknown") == 0) return 0;
    n = strlen(hostVersion);
    /* Rev5 closure (Haiku W1-20-005): the environment must be about the host, not merely mention it.  Every dotted version token it
     * names ("10.6.8", "10.5") is compared: one equal to the host version (or a dotted prefix of it, "10.5" for 10.5.8) makes it
     * the host's; any other version token names another environment ("Snow Leopard 10.6.8 target, compared against the 10.5.8
     * host" is the target's), and a host observation is not admissible for it (A6: an observation of the host is not one of the
     * target).  Tokens without a dot ("G5", "A5") are not versions; another numbering ("Darwin 9.8.0") is not another release. */
    {
        const char *p = environment;
        int host_named = 0, family_named = 0, other_named = 0, ambiguous_named = 0;
        while (*p != '\0') {
            const char *a, *b;
            size_t len;
            int dots = 0;
            if (!(*p >= '0' && *p <= '9') || (p > environment && pce_is_version_char(p[-1]))) { p++; continue; }
            a = p;
            while (pce_is_version_char(*p)) { if (*p == '.') dots++; p++; }
            b = p;
            while (b > a && b[-1] == '.') { b--; dots--; }   /* a sentence's full stop is not part of the version */
            len = (size_t)(b - a);
            if (dots < 1 || *b=='-' || pce_negated_token(environment,a) || pce_other_version_scheme(environment,a) || pce_compatibility_context(environment,a)) continue;
            if (len == n && strncmp(a, hostVersion, n) == 0) host_named = 1;
            else if (len < n && strncmp(a, hostVersion, len) == 0 && hostVersion[len] == '.') family_named = 1;
            else {
                /* only another release of the same version family (10.x beside 10.5.8) names another environment; a different
                 * numbering beside it (a Darwin 9.8.0 kernel version, a build number) is not an OS release */
                const char *hd = strchr(hostVersion, '.'), *td = memchr(a, '.', len);
                size_t hl = (hd != NULL ? (size_t)(hd - hostVersion) : n), tl = (td != NULL ? (size_t)(td - a) : len);
                if (hl == tl && strncmp(a, hostVersion, hl) == 0) other_named = 1;
            }
        }
        /* Recognise explicit classic Mac OS X release names without treating
         * unrecognised prose as proof of a particular product version. */
        {
            static const char *const names[]={"cheetah","puma","jaguar","panther","tiger","leopard","snow leopard",0};
            static const char *const versions[]={"10.0","10.1","10.2","10.3","10.4","10.5","10.6",0};
            size_t i; int namedCount=0, namedHost=0, namedFamily=0, namedOther=0;
            for (i=0U; names[i]!=0; i++) {
                size_t vlen;
                if (i==5U ? !pce_leopard_without_snow(environment) : !pce_named_release(environment,names[i])) continue;
                vlen=strlen(versions[i]);
                if (!pce_simple_release_environment(environment)) {
                    if (!(strncmp(hostVersion,versions[i],vlen)==0 && (hostVersion[vlen]=='\0' || hostVersion[vlen]=='.'))) ambiguous_named=1;
                    continue;
                }
                namedCount++;
                if (strncmp(hostVersion,versions[i],vlen)==0 && hostVersion[vlen]=='\0') namedHost=1;
                else if (strncmp(hostVersion,versions[i],vlen)==0 && hostVersion[vlen]=='.') namedFamily=1;
                else namedOther=1;
                /* A matching family alone does not identify a host patch version. */
            }
            if (namedCount>1) ambiguous_named=1;
            else { if (namedHost) host_named=1; if (namedFamily) family_named=1; if (namedOther) other_named=1; }
        }
        if (other_named) return 0;
        if (ambiguous_named) return -1;
        return host_named ? 1 : (family_named ? 2 : -1);
    }
}


/* Rev5 provenance (L-3 / B-04): the architecture dimension of the host-observation rule.  PCEHostObservationAdmissible compares the
 * product version only, so a PowerPC 10.5.8 host observation read as admissible for an Intel 10.5.8 basis.  When the environment that
 * decides the question (the GAP's, else the basis's: the same selection) NAMES an architecture, the host's own architecture must be
 * among those named: one that names only another architecture is another environment (A6).  An environment naming no architecture
 * decides nothing here.  The host's architecture named beside another (a comparison) is the host's: a mention of another architecture
 * is not refused here.  Families: powerpc ("powerpc", "ppc", "ppc32", "ppc64", "g3", "g4", "g5") and intel ("intel", "i386", "i686", "x86",
 * "x86_64", "amd64").  A host architecture that is blank or unknown while the environment names one fails closed. */
static int pce_arch_family(const char *tok, size_t len)
{
    static const char *const ppc[] = { "powerpc", "ppc", "ppc32", "ppc64", "g3", "g4", "g5", 0 };
    static const char *const intel[] = { "intel", "i386", "i686", "x86", "x86_64", "amd64", 0 };
    size_t i, j;
    char low[16];
    if (len == 0U || len >= sizeof(low)) return 0;
    for (i = 0U; i < len; i++) low[i] = (char)((tok[i] >= 'A' && tok[i] <= 'Z') ? tok[i] - 'A' + 'a' : tok[i]);
    low[len] = '\0';
    for (j = 0U; ppc[j] != 0; j++) if (strcmp(low, ppc[j]) == 0) return 1;
    for (j = 0U; intel[j] != 0; j++) if (strcmp(low, intel[j]) == 0) return 2;
    return 0;
}

static unsigned pce_arch_families_named(const char *text, unsigned *excluded, unsigned *ambiguous)
{
    unsigned named = 0U;
    const char *p = text;
    if (text == NULL) return 0U;
    while (*p != '\0') {
        const char *a;
        int fam;
        while (*p != '\0' && !((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || *p == '_')) p++;
        a = p;
        while ((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || *p == '_') p++;
        fam = pce_arch_family(a, (size_t)(p - a));
        if (fam != 0) {
            unsigned bit=(1U << fam);
            if (pce_negated_token(text,a)) { if (excluded!=NULL) *excluded |= bit; }
            else if (ambiguous!=NULL) {
                const char *start=a, *end=p;
                while (start>text && start[-1]!=',' && start[-1]!=';' && start[-1]!='\n') start--;
                while (*end!='\0' && *end!=',' && *end!=';' && *end!='\n') end++;
                if (pce_compatibility_context(start,a) || !pce_simple_release_environment_range(start,end)) *ambiguous |= bit;
                else named |= bit;
            } else named |= bit;
        }
    }
    return named;
}

int PCEHostObservationArchitectureAdmissible(int isHostObservation, const char *hostArchitecture, const char *gapEnvironment, const char *basisEnvironment)
{
    const char *environment;
    unsigned named, host, excluded=0U, ambiguous=0U;
    if (!isHostObservation) return 1;
    environment = (gapEnvironment != NULL && gapEnvironment[0] != '\0') ? gapEnvironment : basisEnvironment;
    if (environment == NULL || environment[0] == '\0') return 1;
    named = pce_arch_families_named(environment,&excluded,&ambiguous);
    if ((named | excluded | ambiguous)==0U) return 1; /* no architecture asserted */
    host = (hostArchitecture != NULL) ? pce_arch_families_named(hostArchitecture,NULL,NULL) : 0U;
    if (host == 0U) return 0;
    if ((named & excluded)!=0U || (named & (named-1U))!=0U || (named & ambiguous)!=0U || (named==0U && ambiguous!=0U)) return -1;
    if ((excluded & host)!=0U) return 0;
    if (named==0U) return -1;
    return ((named & host) != 0U) ? 1 : 0;
}

const char *PCEHostArchitectureName(void)
{
#if defined(__ppc__) || defined(__ppc64__)
#if defined(__APPLE__)
    /* Rosetta: sysctl.proc_native reads 0 for a translated process (Universal Binary Programming Guidelines, "Determining Whether a
     * Process Is Translated"); absent (ENOENT) on a system without Rosetta, i.e. native PowerPC. */
    int native = 1;
    size_t length = sizeof(native);
    if (sysctlbyname("sysctl.proc_native", &native, &length, NULL, 0) == 0 && native == 0) return "i386-rosetta";
#endif
    return "powerpc";
#elif defined(__i386__) || defined(__x86_64__)
    return "i386";
#else
    return "unknown";
#endif
}


int PCEUserDeclaredUnavailableMintable(int hostCapturedHumanReturn, int outcomeCannotSupply, int modelWithdrawal)
{
    return (hostCapturedHumanReturn && outcomeCannotSupply && !modelWithdrawal) ? 1 : 0;
}

/* ---- G5C14b RC-2: materiality demotion (R-C4) and the user-declared-unavailable authority (R-C2); see the header ---- */
int PCEIDemotionBasisAdmissible(int hasReason, unsigned int evidenceRefCount, int evidenceRefsAllCurrent)
{
    return (hasReason && evidenceRefCount > 0U && evidenceRefsAllCurrent) ? 1 : 0;
}

unsigned int PCEIDemotionBasisDispositionFor(int demoting, int priorBasisRetained, int basisSupplied, int suppliedBasisValid,
                                            int suppliedIdenticalToPrior)
{
    if (priorBasisRetained)          /* append-only: the retained basis is carried; a differing resubmission is noted */
        return PCEI_DEMOTION_BASIS_CARRY | ((basisSupplied && !suppliedIdenticalToPrior) ? PCEI_DEMOTION_BASIS_NOTE : 0U);
    if (!basisSupplied) return PCEI_DEMOTION_BASIS_NONE;
    if (!demoting) return PCEI_DEMOTION_BASIS_NOTE;   /* a basis for no demotion is recorded as information, never adopted */
    return suppliedBasisValid ? PCEI_DEMOTION_BASIS_RECORD : PCEI_DEMOTION_BASIS_REFUSE;
}

