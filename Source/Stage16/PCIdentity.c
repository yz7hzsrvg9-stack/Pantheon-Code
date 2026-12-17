#include "PCIdentity.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/param.h>
#include <fcntl.h>
#include <errno.h>
#include <unistd.h>
#include <limits.h>

/* Registry owns prefixes and allocation scope; no minter invents spelling. */
static const pc_id_kind kKinds[] = {
    {"EVD", PC_ID_OWNER_LEDGER, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"STATE", PC_ID_OWNER_LEDGER, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"TRN", PC_ID_OWNER_LEDGER, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"EVTRN", PC_ID_OWNER_LEDGER, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"FRAME", PC_ID_OWNER_ORCHESTRATOR, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"DIM", PC_ID_OWNER_ORCHESTRATOR, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"HYP", PC_ID_OWNER_ORCHESTRATOR, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"HREV", PC_ID_OWNER_ORCHESTRATOR, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"EINT", PC_ID_OWNER_ORCHESTRATOR, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"SRC", PC_ID_OWNER_ORCHESTRATOR, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"DST", PC_ID_OWNER_ORCHESTRATOR, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"BREADTH", PC_ID_OWNER_ORCHESTRATOR, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"TFCP", PC_ID_OWNER_ORCHESTRATOR, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"GAP-AUTO", PC_ID_OWNER_ORCHESTRATOR, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"RPLAN", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"RRA", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"RID", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"OQ", PC_ID_OWNER_ORCHESTRATOR, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"NF", PC_ID_OWNER_ORCHESTRATOR, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"HREL", PC_ID_OWNER_ORCHESTRATOR, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"GAP", PC_ID_OWNER_ORCHESTRATOR, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"STRAT", PC_ID_OWNER_ORCHESTRATOR, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"RECON", PC_ID_OWNER_ORCHESTRATOR, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"TEST", PC_ID_OWNER_ORCHESTRATOR, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"TREV", PC_ID_OWNER_ORCHESTRATOR, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"ACQSUP", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"ACQ2", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"ACQREVIEW", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"REQ", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"CONTRACT", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"CONTRACTSET", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"SAT", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"EXP", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"RCR", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"TGT", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"PLATFORM", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"PLAN", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"BLOCKED", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"INCONCLUSIVE", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"CONCLUSION", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 1, 1},   /* Management Charter producer 2 */
    {"UTEST", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"ANALYSIS", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_STORE, 0, 1},
    {"COMPARE", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_STORE, 0, 1},
    {"CLASSIFY", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_STORE, 0, 1},
    {"STANDALONE", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_STORE, 0, 1},
    {"IMPORT", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_STORE, 0, 1},
    {"IMPORTINDEX", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 0, 1},
    {"CANDINDEX", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 0, 1},
    {"REPAIRINDEX", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 0, 1},
    {"OBSRUN", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_STORE, 0, 1},
    {"OBSNET", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_STORE, 0, 1},
    {"AUTORUN", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 0, 1},
    {"HISTORYARC", PC_ID_OWNER_WORKSPACE, PC_ID_SCOPE_STORE, 0, 1},
    {"RECONOUT", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_STORE, 0, 1},
    {"PLANOUT", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_STORE, 0, 1},
    {"RESULTMANIFEST", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"UTESTRESULTMANIFEST", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"RBUILD", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"RQUAL", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"RUNTIME", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"RSPEC", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"RCAND", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"RTC", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"RQA", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"RUNTIMEQ", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"OP", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"SYNC", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"AUTHQ", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"ACQ", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"PACKET", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"EVIDENCE", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_INVESTIGATION, 1, 1},
    {"INV", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_TASK, 1, 1},
    {"CAPREQ", PC_ID_OWNER_BINARY_LAB, PC_ID_SCOPE_TASK, 1, 1},
    {"TASK", PC_ID_OWNER_OTHER, PC_ID_SCOPE_STORE, 0, 1},
    {"AGENTTASK", PC_ID_OWNER_AGENT, PC_ID_SCOPE_STORE, 0, 1},
    {"CHECKPOINT", PC_ID_OWNER_OTHER, PC_ID_SCOPE_TASK, 0, 1},
    {"EDIT", PC_ID_OWNER_OTHER, PC_ID_SCOPE_TASK, 0, 1},
    {"REVERTOP", PC_ID_OWNER_OTHER, PC_ID_SCOPE_TASK, 0, 1},
    {"BUILD", PC_ID_OWNER_OTHER, PC_ID_SCOPE_STORE, 0, 1},
    {"COMMAND", PC_ID_OWNER_OTHER, PC_ID_SCOPE_STORE, 0, 1},
    {"CRASH", PC_ID_OWNER_OTHER, PC_ID_SCOPE_STORE, 0, 1},
    {"SESSION", PC_ID_OWNER_OTHER, PC_ID_SCOPE_STORE, 0, 1},
    {"SCENARIO", PC_ID_OWNER_OTHER, PC_ID_SCOPE_STORE, 0, 1},
    {"RUNTIMESESSION", PC_ID_OWNER_OTHER, PC_ID_SCOPE_STORE, 0, 1},
    {"TXN", PC_ID_OWNER_OTHER, PC_ID_SCOPE_STORE, 0, 1},
    {"LINEAGE", PC_ID_OWNER_OTHER, PC_ID_SCOPE_STORE, 0, 1},
    {"SEGMENT", PC_ID_OWNER_OTHER, PC_ID_SCOPE_STORE, 0, 1},
    {"UI", PC_ID_OWNER_AGENT, PC_ID_SCOPE_STORE, 0, 1},
};
size_t pc_id_kind_count(void) { return sizeof(kKinds)/sizeof(kKinds[0]); }
const pc_id_kind *pc_id_kind_lookup(const char *prefix)
{
    size_t i;
    if (prefix==NULL) return NULL;
    for (i=0U;i<pc_id_kind_count();i++)
        if (strcmp(kKinds[i].prefix,prefix)==0) return &kKinds[i];
    return NULL;
}
int pc_id_valid(const char *id)
{
    size_t i;
    if (id==NULL || id[0]=='\0') return 0;
    for (i=0U;id[i]!='\0';i++) {
        unsigned char c=(unsigned char)id[i];
        if (i>=PC_CANONICAL_ID_CAP-1U || !((c>='A'&&c<='Z') ||
            (c>='a'&&c<='z') || (c>='0'&&c<='9') || c=='_' || c=='-')) return 0;
    }
    return 1;
}
/* One spelling implementation for BOTH reserved records and read-only
 * acquisition previews. Only the owner can grant publication authority. */
static pc_id_mint_status pc_id_random_candidate(const pc_id_kind *kind,
                                                char *out, size_t cap)
{
    size_t need;
    unsigned int left, right;
    if (out==NULL || cap==0U) return PC_ID_MINT_ARG;
    out[0]='\0';
    if (kind==NULL) return PC_ID_MINT_KIND;
    need=strlen(kind->prefix)+1U+PC_ID_RANDOM_HEX_LENGTH;
    if (need>=cap) return PC_ID_MINT_CAPACITY;
#if defined(__APPLE__)
    /* RC579.10: Mac OS X 10.5's arc4random keeps its stream across fork(), so processes forked from one parent draw the SAME
     * candidates (the G5 run of test_identity_owner_claim: 5 of 8 forked minters exhausted the 32-attempt collision limit).
     * mkdir exclusivity already made duplicates impossible; restirring once per process restores progress.  A benign race
     * between threads only stirs twice.  (glibc's arc4random is fork-safe and has no arc4random_stir.) */
    {
        static pid_t stirred_for = 0;
        pid_t now = getpid();
        if (now != stirred_for) { arc4random_stir(); stirred_for = now; }
    }
#endif
    left=(unsigned int)arc4random(); right=(unsigned int)arc4random();
    if (snprintf(out,cap,"%s-%08X%08X",kind->prefix,left,right)!=(int)need) {
        out[0]='\0'; return PC_ID_MINT_ARG;
    }
    return PC_ID_MINT_OK;
}
pc_id_mint_status pc_id_mint(const char *prefix, char *out, size_t cap,
                             pc_id_claim_fn claim, void *user)
{
    const pc_id_kind *kind;
    unsigned int attempt;
    char candidate[PC_CANONICAL_ID_CAP];
    size_t need;
    if (out==NULL || cap==0U) return PC_ID_MINT_ARG;
    out[0]='\0';
    if (prefix==NULL || claim==NULL) return PC_ID_MINT_ARG;
    kind=pc_id_kind_lookup(prefix);
    if (kind==NULL) return PC_ID_MINT_KIND;
    need=strlen(kind->prefix)+1U+PC_ID_RANDOM_HEX_LENGTH;
    if (need>=cap || need>=sizeof(candidate)) return PC_ID_MINT_CAPACITY;
    for (attempt=0U;attempt<32U;attempt++) {
        int disposition;
        if (pc_id_random_candidate(kind,candidate,sizeof(candidate))!=PC_ID_MINT_OK)
            return PC_ID_MINT_ARG;
        disposition=claim(user,candidate);
        if (disposition<0) return PC_ID_MINT_OWNER_ERROR;
        if (disposition==1) { memcpy(out,candidate,need+1U); return PC_ID_MINT_OK; }
    }
    return PC_ID_MINT_COLLISION_LIMIT;
}

/* Only registered acquisition graph kinds may be proposed without a claim. */
static int pc_id_deferred_kind(const char *prefix)
{
    return prefix!=NULL && pc_id_kind_lookup(prefix)!=NULL &&
        (strcmp(prefix,"OP")==0 || strcmp(prefix,"SYNC")==0 || strcmp(prefix,"CONTRACT")==0 ||
         strcmp(prefix,"AGENTTASK")==0 || strcmp(prefix,"PLAN")==0 || strcmp(prefix,"REQ")==0 ||
         strcmp(prefix,"TGT")==0 || strcmp(prefix,"PLATFORM")==0 || strcmp(prefix,"SAT")==0 ||
         strcmp(prefix,"CONTRACTSET")==0);
}
pc_id_mint_status pc_id_deferred_preview(const char *prefix, char *out, size_t cap)
{
    if (out==NULL || cap==0U) return PC_ID_MINT_ARG;
    out[0]='\0';
    if (!pc_id_deferred_kind(prefix))
        return PC_ID_MINT_KIND;
    return pc_id_random_candidate(pc_id_kind_lookup(prefix),out,cap);
}
int pc_id_deferred_preview_valid(const char *prefix, const char *id)
{
    size_t i, n;
    if (!pc_id_deferred_kind(prefix) || id==NULL) return 0;
    n=strlen(prefix);
    /* Check the full length before subscripting the separator. A malformed
     * short identifier must not cause an out-of-bounds read. */
    if (strlen(id)!=n+1U+PC_ID_RANDOM_HEX_LENGTH ||
        strncmp(id,prefix,n)!=0 || id[n]!='-') return 0;
    for (i=n+1U;i<n+1U+PC_ID_RANDOM_HEX_LENGTH;i++)
        if (!((id[i]>='0'&&id[i]<='9') || (id[i]>='A'&&id[i]<='F'))) return 0;
    return 1;
}

/* The one durable identity-allocation namespace for each owner. The root is
 * the owning store, not a temp directory. All processes that can mint a kind
 * for that store must provide exactly this root. The claims are append-only.
 * A failed later scientific record write leaves its identifier claimed: this
 * is intentional, and prevents replay/recovery from reusing an identity. */
typedef struct { char claim_root[PATH_MAX]; } pc_id_owner_claim;
static int pc_id_real_directory(const char *path)
{
    struct stat st;
    return path != NULL && lstat(path,&st)==0 && S_ISDIR(st.st_mode);
}
static int pc_id_ensure_claim_dir(const char *parent, const char *component,
                                  char *out, size_t cap)
{
    int n;
    if (!pc_id_real_directory(parent) || component==NULL || out==NULL) return 0;
    n=snprintf(out,cap,"%s/%s",parent,component);
    if (n<0 || (size_t)n>=cap) return 0;
    if (mkdir(out,0700)!=0 && errno!=EEXIST) return 0;
    return pc_id_real_directory(out);
}
static int pc_id_claim_on_disk(void *opaque, const char *identifier)
{
    pc_id_owner_claim *claim=(pc_id_owner_claim *)opaque;
    char path[PATH_MAX];
    int n, fd;
    if (claim==NULL || identifier==NULL || !pc_id_valid(identifier)) return -1;
    n=snprintf(path,sizeof(path),"%s/%s",claim->claim_root,identifier);
    if (n<0 || (size_t)n>=sizeof(path)) return -1;
    if (mkdir(path,0700)!=0) {
        struct stat st;
        if (errno!=EEXIST || lstat(path,&st)!=0 || !S_ISDIR(st.st_mode)) return -1;
        fd=open(claim->claim_root,O_RDONLY);
        if (fd<0) return -1;
        if (fsync(fd)!=0) { (void)close(fd); return -1; }
        if (close(fd)!=0) return -1;
        return 0;
    }
    /* A claim that cannot be synced is not published. Its directory remains
     * reserved so interruption or retry can never reuse that candidate. */
    fd=open(claim->claim_root,O_RDONLY);
    if (fd<0) return -1;
    if (fsync(fd)!=0) { (void)close(fd); return -1; }
    if (close(fd)!=0) return -1;
    return 1;
}
pc_id_mint_status pc_id_mint_in_owner_root(const char *prefix, const char *root,
                                            char *out, size_t cap)
{
    pc_id_owner_claim claim;
    char base[PATH_MAX];
    if (out==NULL || cap==0U) return PC_ID_MINT_ARG;
    out[0]='\0';
    if (prefix==NULL || root==NULL || root[0]!='/') return PC_ID_MINT_ARG;
    {
        const pc_id_kind *kind=pc_id_kind_lookup(prefix);
        if (kind==NULL) return PC_ID_MINT_KIND;
        /* Invalid capacity cannot mutate a store even by creating claim
         * directories. This is validation, not a best-effort allocation. */
        if (strlen(kind->prefix)+1U+PC_ID_RANDOM_HEX_LENGTH>=cap)
            return PC_ID_MINT_CAPACITY;
    }
    if (!pc_id_ensure_claim_dir(root,".PantheonIdentityClaims",base,sizeof(base)) ||
        !pc_id_ensure_claim_dir(base,prefix,claim.claim_root,sizeof(claim.claim_root)))
        return PC_ID_MINT_OWNER_ERROR;
    return pc_id_mint(prefix,out,cap,pc_id_claim_on_disk,&claim);
}

int pc_id_issued_in_owner_root(const char *prefix, const char *root, const char *identifier)
{
    char path[PATH_MAX];
    struct stat st;
    size_t plen;
    int n;
    if (prefix==NULL || root==NULL || root[0]!='/' || identifier==NULL || pc_id_kind_lookup(prefix)==NULL) return -1;
    plen=strlen(prefix);
    if (!pc_id_valid(identifier) || strncmp(identifier,prefix,plen)!=0 || identifier[plen]!='-') return 0;
    /* Absence is meaningful only under a readable, real owner and namespace.
     * A non-directory or symlink at a namespace boundary is damaged state,
     * not proof that the identifier was never issued. */
    if (lstat(root,&st)!=0 || !S_ISDIR(st.st_mode)) return -1;
    n=snprintf(path,sizeof(path),"%s/.PantheonIdentityClaims",root);
    if (n<0 || (size_t)n>=sizeof(path)) return -1;
    if (lstat(path,&st)!=0) return errno==ENOENT ? 0 : -1;
    if (!S_ISDIR(st.st_mode)) return -1;
    n=snprintf(path,sizeof(path),"%s/.PantheonIdentityClaims/%s",root,prefix);
    if (n<0 || (size_t)n>=sizeof(path)) return -1;
    if (lstat(path,&st)!=0) return errno==ENOENT ? 0 : -1;
    if (!S_ISDIR(st.st_mode)) return -1;
    n=snprintf(path,sizeof(path),"%s/.PantheonIdentityClaims/%s/%s",root,prefix,identifier);
    if (n<0 || (size_t)n>=sizeof(path)) return -1;
    if (lstat(path,&st)==0) return S_ISDIR(st.st_mode) ? 1 : -1;
    return errno==ENOENT ? 0 : -1;
}

pc_id_mint_status pc_id_deferred_publish(const char *prefix, const char *root,
                                      const char *preview_identifier)
{
    pc_id_owner_claim claim;
    char base[PATH_MAX];
    int result;
    if (prefix==NULL || root==NULL || root[0]!='/' || preview_identifier==NULL)
        return PC_ID_MINT_ARG;
    /* Validate before any write, including creating a claims subdirectory. */
    if (!pc_id_deferred_preview_valid(prefix,preview_identifier))
        return PC_ID_MINT_ARG;
    if (!pc_id_ensure_claim_dir(root,".PantheonIdentityClaims",base,sizeof(base)) ||
        !pc_id_ensure_claim_dir(base,prefix,claim.claim_root,sizeof(claim.claim_root)))
        return PC_ID_MINT_OWNER_ERROR;
    result=pc_id_claim_on_disk(&claim,preview_identifier);
    return result==1 ? PC_ID_MINT_OK :
        (result==0 ? PC_ID_MINT_OCCUPIED : PC_ID_MINT_OWNER_ERROR);
}

/* Output-directory ownership is distinct from record claims: the directory
 * itself is the authoritative, collision-exclusive object. A namespace is an
 * existing real directory, and the C API never reopens or reuses an existing
 * output path, including occupied names from earlier allocations. */
typedef struct { const char *root; } pc_id_output_claim;
static int pc_id_claim_output_directory(void *opaque, const char *identifier)
{
    pc_id_output_claim *claim=(pc_id_output_claim *)opaque;
    char candidate[PATH_MAX];
    int n, fd, synced;
    if (claim==NULL || !pc_id_real_directory(claim->root) ||
        !pc_id_valid(identifier)) return -1;
    n=snprintf(candidate,sizeof(candidate),"%s/%s",claim->root,identifier);
    if (n<0 || (size_t)n>=sizeof(candidate)) return -1;
    if (mkdir(candidate,0700)!=0) return errno==EEXIST ? 0 : -1;
    fd=open(claim->root,O_RDONLY);
    if (fd<0) { (void)rmdir(candidate); return -1; }
    synced=(fsync(fd)==0);
    if (close(fd)!=0) synced=0;
    if (!synced) { (void)rmdir(candidate); return -1; }
    return 1;
}
pc_id_mint_status pc_id_mint_output_directory(const char *prefix,
                       const char *owner_parent, char *out, size_t cap)
{
    pc_id_output_claim claim;
    if (out==NULL || cap==0U) return PC_ID_MINT_ARG;
    out[0]='\0';
    if (owner_parent==NULL || owner_parent[0]!='/' ||
        !pc_id_real_directory(owner_parent)) return PC_ID_MINT_OWNER_ERROR;
    claim.root=owner_parent;
    return pc_id_mint(prefix,out,cap,pc_id_claim_output_directory,&claim);
}
