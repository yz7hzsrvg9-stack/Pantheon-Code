/*
 * PCTransactionCore.c — canonical Contract 02 transaction/obligation engine. See PCTransactionCore.h.
 * Portable C (GCC 4.0 / Mac OS X 10.5; C99 hosts).
 */
#include "PCTransactionCore.h"
#include "PCAcquisitionCore.h"
#include <limits.h>
#include <stdint.h>
#include <string.h>

pc_tx_numeric_status pc_tx_exact_integer(const char *token, long long *value, int *floating_spelling)
{
    const char *p, *mantissa, *mantissaEnd; size_t total=0U, fraction=0U, leading=0U, trailing=0U, exp=0U, limit, cut=0U, append=0U, keep, seen=0U; int negative=0, expNegative=0, floating=0, nonzero=0; unsigned long long magnitude=0ULL, maximum;
    if (value!=NULL) *value=0LL;
    if (floating_spelling!=NULL) *floating_spelling=0;
    if (token==NULL || token[0]=='\0') return PC_TX_NUM_INVALID;
    limit=strlen(token); if (limit>((size_t)-1)-32U) return PC_TX_NUM_INVALID; limit+=32U;
    p=token; if (*p=='-') { negative=1; p++; }
    if (*p<'0' || *p>'9') return PC_TX_NUM_INVALID;
    mantissa=p;
    if (*p=='0' && p[1]>='0' && p[1]<='9') return PC_TX_NUM_INVALID;
    while (*p>='0' && *p<='9') { int d=*p++-'0'; total++; if (!nonzero && d==0) leading++; else if (d!=0) nonzero=1; trailing=(d==0 ? trailing+1U : 0U); }
    if (*p=='.') {
        floating=1; p++; if (*p<'0' || *p>'9') return PC_TX_NUM_INVALID;
        while (*p>='0' && *p<='9') { int d=*p++-'0'; total++; fraction++; if (!nonzero && d==0) leading++; else if (d!=0) nonzero=1; trailing=(d==0 ? trailing+1U : 0U); }
    }
    mantissaEnd=p;
    if (*p=='e' || *p=='E') {
        floating=1; p++; if (*p=='+' || *p=='-') { expNegative=(*p=='-'); p++; }
        if (*p<'0' || *p>'9') return PC_TX_NUM_INVALID;
        while (*p>='0' && *p<='9') { unsigned d=(unsigned)(*p++-'0'); if (exp>(limit-d)/10U) exp=limit; else { exp=exp*10U+d; if (exp>limit) exp=limit; } }
    }
    if (*p!='\0') return PC_TX_NUM_INVALID;
    if (floating_spelling!=NULL) *floating_spelling=floating;
    if (!nonzero) return PC_TX_NUM_WHOLE;
    if (expNegative) { if (exp>((size_t)-1)-fraction) return PC_TX_NUM_FRACTION; cut=fraction+exp; }
    else if (exp<fraction) cut=fraction-exp;
    else append=exp-fraction;
    if (cut>trailing) return PC_TX_NUM_FRACTION;
    keep=total-cut;
    if (keep<leading || keep-leading>19U || append>19U || keep-leading+append>19U) return PC_TX_NUM_OVERFLOW;
    maximum=(unsigned long long)LLONG_MAX+(negative?1ULL:0ULL);
    for (p=mantissa;p<mantissaEnd && seen<keep;p++) if (*p>='0' && *p<='9') {
        unsigned d=(unsigned)(*p-'0'); seen++;
        if (magnitude>(maximum-d)/10ULL) return PC_TX_NUM_OVERFLOW;
        magnitude=magnitude*10ULL+d;
    }
    while (append-- > 0U) { if (magnitude>maximum/10ULL) return PC_TX_NUM_OVERFLOW; magnitude*=10ULL; }
    if (value!=NULL) *value=(negative ? (magnitude==(unsigned long long)LLONG_MAX+1ULL ? LLONG_MIN : -(long long)magnitude) : (long long)magnitude);
    return PC_TX_NUM_WHOLE;
}

static int supersede_transaction_body(pc_tx_engine *, const char *, const char *, pc_tx_envelope *);
static int direct_binds(const pc_tx_obligation *, const char *);

#ifdef PC_TX_TESTING
/* RC585 Rev5 (test-only, never compiled into Pantheon; same rule as pc_tx_test_open_outside_entry): a gate on this core's own durable
 * record writes and removes, so the C suite can fail the n-th C02 boundary BEFORE it is durable or AFTER (durable, reported failed).
 * This is the boundary Haiku's B3 harness reached with a build shim; it lets that fault matrix live in QUALIFICATION/c. */
static pc_tx_testing_write_gate pc_tx_testing_gate = NULL;
void pc_tx_testing_set_write_gate(pc_tx_testing_write_gate gate) { pc_tx_testing_gate = gate; }
static pc_ln_status pc_tx_testing_write(const pc_ln_lease *l, const char *dir, const char *name, const void *data, size_t len)
{
    int after = 0; pc_ln_status g = (pc_tx_testing_gate != NULL ? pc_tx_testing_gate(0, dir, name, &after) : PC_LN_OK), st;
    if (g != PC_LN_OK) return g;
    st = pc_ln_write_record(l, dir, name, data, len);
    return after ? PC_LN_IO_ERROR : st;
}
static pc_ln_status pc_tx_testing_remove(const pc_ln_lease *l, const char *dir, const char *name)
{
    int after = 0; pc_ln_status g = (pc_tx_testing_gate != NULL ? pc_tx_testing_gate(1, dir, name, &after) : PC_LN_OK), st;
    if (g != PC_LN_OK) return g;
    st = pc_ln_remove_record(l, dir, name);
    return after ? PC_LN_IO_ERROR : st;
}
#define pc_ln_write_record pc_tx_testing_write
#define pc_ln_remove_record pc_tx_testing_remove
#endif
#include "../Tools/PCCapabilityAuthority.h"
#include "PCRefusalProvenance.h"
#include "PCFaultPoint.h"   /* G5C16 RD-5 / §10 capacity: PC_FAULT_CAPACITY (Debug-only; the compiled capacity in Release) */
#include "PCMutationJournal.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define PC_TX_STR_(x) #x
#define PC_TX_STR(x) PC_TX_STR_(x)

typedef struct { char name[PC_TX_NAME]; pc_tx_provider provider;
                 char predicate[PC_TX_NAME]; int builtin; } pc_tx_class_row;

struct pc_tx_engine {
    pc_ln_lease *lineage;
    unsigned long long original_lease_epoch;
    dev_t original_lock_device;
    ino_t original_lock_inode;
    void *operation_guard, *operation_owner;
    int lineage_claimed;
    void *user;
    pc_tx_capability caps[PC_TX_MAX_CAPS]; int ncaps;
    int cap_unbound[PC_TX_MAX_CAPS];
    pc_tx_class_row classes[PC_TX_MAX_CLASSES]; int nclasses;
    pc_tx_predicate_fn providers[PC_TX_PROV_COUNT];
    void *provider_users[PC_TX_PROV_COUNT];
    pc_tx_direct_currency_fn direct_currency;   /* G5C14b D-06 */
    void *direct_currency_user;
    pc_tx_txn *txns[PC_TX_MAX_TXNS]; int ntxns;
    /* A visible retirement record is not confirmation of a failed write.
     * Keep ordinary continuation stopped until exact recovery republishes it. */
    char failed_refusal_retirement[PC_TX_NAME];
    pc_tx_obligation *obls[PC_TX_MAX_OBLIGATIONS]; int nobls;
    unsigned long decision_counter;
    unsigned long decision_accounted_turn, decision_pending_turn;
    unsigned long txn_seq;
    int busy;
    unsigned long violations;
    int io_failed;
    int broken;        /* state could not be reloaded after a failed write */
    int body_format_meta, body_format_confirmed, body_meta_upgrade_eligible;
    pc_tx_obl_origin open_origin;   /* G5C16 RD-1: call context of the running entry point; NONE outside every entry point */
    int invariant_breach;           /* G5C16 RD-13: set when pruning met an obligation whose owner is not proven terminal */
    int open_failure;               /* G5C16: why the last obl_open/direct_open returned NULL (OPEN_FAIL_*) */
    int decl_provenance, decl_disposition, decl_mutation;  /* F19: first-write declaration */
    char open_fail_ctx[PC_TX_TEXT * 2];   /* G5C16 R11: the R11 context of that failure (key=value lines) */
    /* G5C16 R5: the turn offer (in memory only) */
    int offer_installed;
    unsigned long offer_revision;
    unsigned offer_n;
    unsigned char *offer_absence;
    /* G5C16 R6: the admission slot of pc_tx_admit_direct */
    int admit_active;
    int admit_capability;
    char admit_context[PC_TX_NAME];
};

/* This is a sequential stale-owner check, not a release/operation lock.
 * The latter is still required to cover a release racing an owner callback. */
static int pc_tx_physical_authority_current(const pc_tx_engine *e)
{
    struct stat held, named;
    const pc_ln_lease *lease;
    if (e==NULL) return 0;
    if ((lease=e->lineage)==NULL || !lease->held || lease->fd<0 ||
        lease->kind!=PC_LN_LEASE_LINEAGE || lease->epoch!=e->original_lease_epoch ||
        fstat(lease->fd,&held)!=0 || lstat(lease->lock_path,&named)!=0 ||
        !S_ISREG(held.st_mode) || !S_ISREG(named.st_mode) ||
        held.st_dev!=e->original_lock_device || held.st_ino!=e->original_lock_inode ||
        named.st_dev!=e->original_lock_device || named.st_ino!=e->original_lock_inode ||
        pc_ln_fence_check(lease)!=PC_LN_OK ||
        (e->operation_guard!=NULL && lease->operation_guard!=e->operation_guard)) return 0;
    return 1;
}
static int pc_tx_authority_problem(const pc_tx_engine *e)
{
    int mode=0;
    if (e==NULL) return 2;
    if (e->operation_guard!=NULL &&
        (pc_ln_operation_current_mode(e->operation_guard,e->operation_owner,&mode)!=PC_LN_OK || mode!=0)) return 1;
    return pc_tx_physical_authority_current(e) ? 0 : 2;
}
static int pc_tx_binding_authorized(const pc_tx_engine *e)
{
    int mode=0;
    if (e==NULL) return 0;
    if (e->operation_guard==NULL) return 1;
    if (pc_ln_operation_current_mode(e->operation_guard,e->operation_owner,&mode)!=PC_LN_OK || (mode!=0 && mode!=1)) return 0;
    return pc_tx_physical_authority_current(e);
}
static int pc_tx_registration_authorized(const pc_tx_engine *e)
{ return e!=NULL && (e->operation_guard==NULL || pc_tx_authority_problem(e)==0); }
static int pc_tx_original_lease_current(const pc_tx_engine *e)
{ return pc_tx_authority_problem(e)==0; }

int pc_tx_bind_operation_guard(pc_tx_engine *e, void *guard, void *owner)
{
    pc_ln_operation_token unused;
    if (e==NULL || guard==NULL || owner==NULL || e->operation_guard!=NULL || e->busy ||
        e->lineage==NULL || e->lineage->operation_guard!=guard || !pc_tx_original_lease_current(e)) return 0;
    if (pc_ln_operation_inspect(guard,owner,&unused)!=PC_LN_OK) return 0;
    e->operation_guard=guard; e->operation_owner=owner;
    return 1;
}

/* G5C16: why an opener returned NULL, mapped by every caller to one typed envelope (map_open_failure). */
enum { OPEN_FAIL_NONE = 0, OPEN_FAIL_DEFECT, OPEN_FAIL_STALE, OPEN_FAIL_ORIGIN_UNSET, OPEN_FAIL_CAPACITY,
       OPEN_FAIL_OWNER_MISSING, OPEN_FAIL_OFFER_NOT_INSTALLED, OPEN_FAIL_NO_OFFERED_SATISFIER, OPEN_FAIL_WRITE };

#define PC_TX_DIR_TXN "C02/txn"
#define PC_TX_DIR_OBL "C02/ledger"
#define PC_TX_DIR_META "C02"
#define PC_TX_DIR_BODIES "C02/bodies"
/* Existing inline transaction records are bounded by the same 16 MiB reader
 * ceiling. No formerly readable individual value can exceed this bound. */
#define PC_TX_BODY_BYTES_MAX (16U * 1024U * 1024U)
/* The request and return documents remain limited to 16 MiB each. The
 * transaction also retains the source-bound plan, contract, request and
 * final result; their repeated JSON representations are percent-escaped in
 * C02. Allow the journal to hold those derived representations without
 * imposing a smaller selector limit than the document contract. */
#define PC_TX_PHAROS_RECORD_BYTES_MAX (32U * PC_TX_BODY_BYTES_MAX + 1024U * 1024U)

static pc_tx_predicate_result specialist_owner_result_predicate(void *user, const pc_tx_obligation *o);

/* ================================================================== */
/* small utilities                                                     */
/* ================================================================== */

static void scpy(char *dst, size_t cap, const char *src)
{
    size_t n;
    if (cap == 0) return;
    if (src == NULL) src = "";
    n = strlen(src);
    if (n >= cap) n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static char *xstrdup(const char *s)
{
    char *d;
    size_t n;
    if (s == NULL) return NULL;
    n = strlen(s);
    d = (char *)malloc(n + 1);
    if (d != NULL) memcpy(d, s, n + 1);
    return d;
}

static int streq(const char *a, const char *b)
{
    if (a == NULL) a = "";
    if (b == NULL) b = "";
    return strcmp(a, b) == 0;
}

static unsigned long long fnv64(const char *s)
{
    unsigned long long h = 1469598103934665603ULL;
    while (s != NULL && *s != '\0') {
        h ^= (unsigned char)*s++;
        h *= 1099511628211ULL;
    }
    return h;
}

/* C02 §7.1 obligation identities use the complete SHA-256 digest of the
 * canonical identity seed.  This tiny self-contained implementation keeps the
 * portable C core independent of CommonCrypto/OpenSSL and is qualified on the
 * same GCC-4.0-compatible path as the transaction engine. */
typedef struct { uint32_t h[8]; uint64_t bits; unsigned char block[64]; unsigned used; } pc_sha256;
static uint32_t pc_rotr32(uint32_t x, unsigned n) { return (x>>n)|(x<<(32U-n)); }
static void pc_sha256_block(pc_sha256 *c, const unsigned char *p)
{
    static const uint32_t k[64]={
      0x428a2f98U,0x71374491U,0xb5c0fbcfU,0xe9b5dba5U,0x3956c25bU,0x59f111f1U,0x923f82a4U,0xab1c5ed5U,
      0xd807aa98U,0x12835b01U,0x243185beU,0x550c7dc3U,0x72be5d74U,0x80deb1feU,0x9bdc06a7U,0xc19bf174U,
      0xe49b69c1U,0xefbe4786U,0x0fc19dc6U,0x240ca1ccU,0x2de92c6fU,0x4a7484aaU,0x5cb0a9dcU,0x76f988daU,
      0x983e5152U,0xa831c66dU,0xb00327c8U,0xbf597fc7U,0xc6e00bf3U,0xd5a79147U,0x06ca6351U,0x14292967U,
      0x27b70a85U,0x2e1b2138U,0x4d2c6dfcU,0x53380d13U,0x650a7354U,0x766a0abbU,0x81c2c92eU,0x92722c85U,
      0xa2bfe8a1U,0xa81a664bU,0xc24b8b70U,0xc76c51a3U,0xd192e819U,0xd6990624U,0xf40e3585U,0x106aa070U,
      0x19a4c116U,0x1e376c08U,0x2748774cU,0x34b0bcb5U,0x391c0cb3U,0x4ed8aa4aU,0x5b9cca4fU,0x682e6ff3U,
      0x748f82eeU,0x78a5636fU,0x84c87814U,0x8cc70208U,0x90befffaU,0xa4506cebU,0xbef9a3f7U,0xc67178f2U};
    uint32_t w[64],a,b,d,e,f,g,h,t1,t2,cc; unsigned i;
    for(i=0;i<16;i++) w[i]=((uint32_t)p[i*4]<<24)|((uint32_t)p[i*4+1]<<16)|((uint32_t)p[i*4+2]<<8)|p[i*4+3];
    for(i=16;i<64;i++) { uint32_t s0=pc_rotr32(w[i-15],7)^pc_rotr32(w[i-15],18)^(w[i-15]>>3); uint32_t s1=pc_rotr32(w[i-2],17)^pc_rotr32(w[i-2],19)^(w[i-2]>>10); w[i]=w[i-16]+s0+w[i-7]+s1; }
    a=c->h[0]; b=c->h[1]; cc=c->h[2]; d=c->h[3]; e=c->h[4]; f=c->h[5]; g=c->h[6]; h=c->h[7];
    for(i=0;i<64;i++){ uint32_t S1=pc_rotr32(e,6)^pc_rotr32(e,11)^pc_rotr32(e,25); uint32_t ch=(e&f)^((~e)&g); uint32_t S0=pc_rotr32(a,2)^pc_rotr32(a,13)^pc_rotr32(a,22); uint32_t maj=(a&b)^(a&cc)^(b&cc); t1=h+S1+ch+k[i]+w[i]; t2=S0+maj; h=g; g=f; f=e; e=d+t1; d=cc; cc=b; b=a; a=t1+t2; }
    c->h[0]+=a; c->h[1]+=b; c->h[2]+=cc; c->h[3]+=d; c->h[4]+=e; c->h[5]+=f; c->h[6]+=g; c->h[7]+=h;
}
static void pc_sha256_init(pc_sha256 *c){ static const uint32_t iv[8]={0x6a09e667U,0xbb67ae85U,0x3c6ef372U,0xa54ff53aU,0x510e527fU,0x9b05688cU,0x1f83d9abU,0x5be0cd19U}; memcpy(c->h,iv,sizeof(iv)); c->bits=0; c->used=0; }
static void pc_sha256_update(pc_sha256 *c,const unsigned char *p,size_t n){ c->bits+=(uint64_t)n*8U; while(n){ unsigned take=64U-c->used; if(take>n) take=(unsigned)n; memcpy(c->block+c->used,p,take); c->used+=take; p+=take; n-=take; if(c->used==64U){pc_sha256_block(c,c->block);c->used=0;} } }
static void pc_sha256_final(pc_sha256 *c,unsigned char out[32]){ unsigned i; uint64_t bits=c->bits; c->block[c->used++]=0x80U; if(c->used>56U){while(c->used<64U)c->block[c->used++]=0;pc_sha256_block(c,c->block);c->used=0;} while(c->used<56U)c->block[c->used++]=0; for(i=0;i<8;i++) c->block[63-i]=(unsigned char)(bits>>(i*8)); pc_sha256_block(c,c->block); for(i=0;i<8;i++){out[i*4]=(unsigned char)(c->h[i]>>24);out[i*4+1]=(unsigned char)(c->h[i]>>16);out[i*4+2]=(unsigned char)(c->h[i]>>8);out[i*4+3]=(unsigned char)c->h[i];} }

static void obligation_id(char out[PC_TX_NAME], const char *seed){ pc_sha256 c; unsigned char d[32]; unsigned i; pc_sha256_init(&c); pc_sha256_update(&c,(const unsigned char *)(seed!=NULL?seed:""),strlen(seed!=NULL?seed:"")); pc_sha256_final(&c,d); for(i=0;i<32;i++) sprintf(out+i*2,"%02x",d[i]); out[64]='\0'; }

typedef struct { char *p; size_t n, cap; int oom; } sbuf;

static void sb_add(sbuf *b, const char *s)
{
    size_t k;
    if (s == NULL) s = "";
    k = strlen(s);
    if (b->oom) return;
    if (b->n + k + 1 > b->cap) {
        size_t nc = (b->cap == 0 ? 256 : b->cap);
        char *np;
        while (b->n + k + 1 > nc) nc *= 2;
        np = (char *)realloc(b->p, nc);
        if (np == NULL) { b->oom = 1; return; }
        b->p = np; b->cap = nc;
    }
    memcpy(b->p + b->n, s, k);
    b->n += k;
    b->p[b->n] = '\0';
}

static void sb_enc(sbuf *b, const char *s)
{
    char tmp[4];
    if (s == NULL) s = "";
    for (; *s != '\0'; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '%' || c == '\n' || c == '\r' || c == '=' || c < 0x20) {
            sprintf(tmp, "%%%02X", c);
            sb_add(b, tmp);
        } else {
            tmp[0] = (char)c; tmp[1] = '\0';
            sb_add(b, tmp);
        }
    }
}

static void sb_kv(sbuf *b, const char *key, const char *value)
{
    sb_add(b, key); sb_add(b, "="); sb_enc(b, value); sb_add(b, "\n");
}

static void sb_kvn(sbuf *b, const char *key, unsigned long value)
{
    char tmp[32];
    sprintf(tmp, "%lu", value);
    sb_kv(b, key, tmp);
}

static char *dec_dup(const char *s)
{
    size_t n = strlen(s), i, o = 0;
    char *d = (char *)malloc(n + 1);
    if (d == NULL) return NULL;
    for (i = 0; i < n; i++) {
        if (s[i] == '%' && i + 2 < n + 0 && s[i + 1] != '\0' && s[i + 2] != '\0') {
            char hex[3]; hex[0] = s[i + 1]; hex[1] = s[i + 2]; hex[2] = '\0';
            d[o++] = (char)strtol(hex, NULL, 16);
            i += 2;
        } else {
            d[o++] = s[i];
        }
    }
    d[o] = '\0';
    return d;
}

/* record parsing: lines "key=value" */
typedef struct { int n, unsafe_meta_bytes; char *keys[256]; char *vals[256]; char *buf; } kvrec;

static void kv_free(kvrec *r)
{
    int i;
    for (i = 0; i < r->n; i++) free(r->vals[i]);
    free(r->buf);
    memset(r, 0, sizeof(*r));
}

/* A larger read is allowed only for the exact canonical Pharos transaction
 * header. Other transaction, obligation and metadata records retain their
 * existing 16 MiB limit. The full record is still decoded and validated by
 * the ordinary transaction loader. */
static int pc_tx_pharos_large_record_header(int fd)
{
    char header[1024]; ssize_t n; const char *prefix="schema_id=" PC_TX_SCHEMA_TXN "\ntransaction_id=", *line, *id;
    const char *capability="capability=" PC_PHAROS_CAPABILITY "\n"; size_t prefix_len=strlen(prefix), capability_len=strlen(capability);
    do { n=pread(fd,header,sizeof(header)-1U,0); } while (n<0 && errno==EINTR);
    if (n<=0 || (size_t)n<=prefix_len || memchr(header,'\0',(size_t)n)!=NULL) return 0;
    header[n]='\0'; if (memcmp(header,prefix,prefix_len)!=0) return 0;
    id=header+prefix_len; line=strchr(id,'\n');
    if (line==NULL || line==id || (size_t)(line-id)>=PC_TX_NAME) return 0;
    line++; return strlen(line)>=capability_len && memcmp(line,capability,capability_len)==0;
}

static int kv_parse(const char *path, kvrec *r)
{
    int fd = open(path, O_RDONLY
#ifdef O_NOFOLLOW
                  | O_NOFOLLOW
#endif
                  );
    struct stat st;
    char *line;
    size_t total = 0;
    memset(r, 0, sizeof(*r));
    if (fd < 0) return 0;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        (st.st_size > PC_TX_BODY_BYTES_MAX && (st.st_size > PC_TX_PHAROS_RECORD_BYTES_MAX || !pc_tx_pharos_large_record_header(fd)))) { close(fd); return 0; }
    r->buf = (char *)malloc((size_t)st.st_size + 1);
    if (r->buf == NULL) { close(fd); return 0; }
    while (total < (size_t)st.st_size) {
        ssize_t k = read(fd, r->buf + total, (size_t)st.st_size - total);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) break;
        total += (size_t)k;
    }
    close(fd);
    if (total!=(size_t)st.st_size) { kv_free(r); return 0; }
    /* META's canonical fields require no escaping or control bytes. Preserve
     * legacy reads but never discard hidden bytes during a format upgrade. */
    { size_t i; for (i=0;i<total;i++) { unsigned char c=(unsigned char)r->buf[i];
        if (c=='%' || (c<0x20 && c!='\n')) { r->unsafe_meta_bytes=1; break; }
    } }
    r->buf[total] = '\0';
    line = r->buf;
    while (*line != '\0' && r->n < 256) {
        char *eol = strchr(line, '\n');
        char *eq;
        if (eol == NULL) { kv_free(r); return 0; }
        *eol = '\0';
        eq = strchr(line, '=');
        if (eq == NULL) { kv_free(r); return 0; }
        *eq = '\0';
        r->keys[r->n] = line;
        r->vals[r->n] = dec_dup(eq + 1);
        r->n++;
        line = eol + 1;
    }
    /* G5C9 CD-12: a record with more lines than the parser holds is rejected, never silently truncated. */
    if (*line != '\0') { kv_free(r); return 0; }
    return 1;
}

static const char *kv_get(const kvrec *r, const char *key)
{
    int i;
    for (i = 0; i < r->n; i++) if (strcmp(r->keys[i], key) == 0) return r->vals[i];
    return NULL;
}

static int kv_strict_num(const kvrec *r, const char *key, unsigned long *out)
{
    const char *v = kv_get(r, key);
    char *end = NULL;
    if (v == NULL || *v == '\0' || strspn(v, "0123456789") != strlen(v) || strlen(v) > 18) return 0;
    *out = strtoul(v, &end, 10);
    return end != NULL && *end == '\0';
}

static unsigned long kv_num(const kvrec *r, const char *key)
{
    const char *v = kv_get(r, key);
    return (v != NULL ? strtoul(v, NULL, 10) : 0UL);
}

/* ================================================================== */
/* names                                                               */
/* ================================================================== */

const char *pc_tx_outcome_name(pc_tx_outcome o)
{
    switch (o) {
    case PC_TX_OUT_APPLIED: return "APPLIED";
    case PC_TX_OUT_NEEDS_MODEL_DECISION: return "NEEDS_MODEL_DECISION";
    case PC_TX_OUT_MALFORMED: return "MALFORMED";
    case PC_TX_OUT_SCIENTIFIC_ADMISSIBILITY_DENIAL: return "SCIENTIFIC_ADMISSIBILITY_DENIAL";
    case PC_TX_OUT_HOST_INCONSISTENCY: return "HOST_INCONSISTENCY";
    case PC_TX_OUT_CAPABILITY_ADMISSIBILITY_DENIAL: return "CAPABILITY_ADMISSIBILITY_DENIAL";
    case PC_TX_OUT_TASK_REQUIREMENT_UNMET: return "TASK_REQUIREMENT_UNMET";
    case PC_TX_OUT_RESOURCE_BOUND: return "RESOURCE_BOUND";            /* G5C16 R7 */
    }
    return "UNKNOWN";
}

const char *pc_tx_def_kind_name(pc_tx_def_kind k)
{
    switch (k) {
    case PC_TX_DEF_MISSING: return "MISSING";
    case PC_TX_DEF_TYPE: return "TYPE";
    case PC_TX_DEF_ENUM: return "ENUM";
    case PC_TX_DEF_CONFLICT: return "CONFLICT";
    case PC_TX_DEF_RANGE: return "RANGE";
    case PC_TX_DEF_UNKNOWN_FIELD: return "UNKNOWN_FIELD";
    case PC_TX_DEF_AMBIGUOUS_IDENTITY: return "AMBIGUOUS_IDENTITY";
    }
    return "UNKNOWN";
}

const char *pc_tx_origin_name(pc_tx_origin o)
{
    switch (o) {
    case PC_TX_ORIGIN_MODEL: return "MODEL";
    case PC_TX_ORIGIN_HOST_DIRECTED: return "HOST_DIRECTED";
    case PC_TX_ORIGIN_INTERNAL: return "INTERNAL";
    default: return "";
    }
}


const char *pc_tx_absence_name(int a)
{
    switch (a) {
    case PC_TX_ABSENT_TASK_SCOPE: return "TASK_SCOPE";
    case PC_TX_ABSENT_USER_PROHIBITED_CLASS: return "USER_PROHIBITED_CLASS";
    case PC_TX_ABSENT_USER_PROHIBITED_TOOL: return "USER_PROHIBITED_TOOL";
    case PC_TX_ABSENT_AUTHORITY_NOT_GRANTED: return "AUTHORITY_NOT_GRANTED";
    case PC_TX_ABSENT_ENVIRONMENT: return "ENVIRONMENT";
    case PC_TX_ABSENT_OWNER_GATE: return "OWNER_GATE";
    case PC_TX_ABSENT_COMPLETION_MODE: return "COMPLETION_MODE";
    default: return "";
    }
}

const char *pc_tx_event_name(pc_tx_event_kind k)
{
    switch (k) {
    case PC_TX_EVT_OPENED: return "OPENED";
    case PC_TX_EVT_SATISFIED: return "SATISFIED";
    case PC_TX_EVT_INVALIDATED: return "INVALIDATED";
    }
    return "UNKNOWN";
}

const char *pc_tx_dep_kind_name(pc_tx_dep_kind k)
{
    switch (k) {
    case PC_TX_DEP_EXTERNAL_EVIDENCE: return "EXTERNAL_EVIDENCE";
    case PC_TX_DEP_USER_TEST: return "USER_TEST";
    case PC_TX_DEP_LOCAL_ACCESS: return "LOCAL_ACCESS";
    }
    return "UNKNOWN";
}

static const char *type_name(pc_tx_type t)
{
    switch (t) {
    case PC_TX_T_STRING: return "string";
    case PC_TX_T_NUMBER: return "number";
    case PC_TX_T_BOOL: return "bool";
    case PC_TX_T_ARRAY: return "array";
    case PC_TX_T_OBJECT: return "object";
    case PC_TX_T_NULL: return "null";
    default: return "absent";
    }
}

/* ================================================================== */
/* envelope                                                            */
/* ================================================================== */

void pc_tx_envelope_init(pc_tx_envelope *env)
{
    memset(env, 0, sizeof(*env));
}

void pc_tx_envelope_clear(pc_tx_envelope *env)
{
    free(env->result);
    free(env->scientific_reason.facts);
    free(env->denial_facts);
    free(env->defect_facts);   /* G5C16 RD-13 / R11 / R7 */
    free(env->host_facts);     /* G5C16 R3 */
    free(env->record_ids);
    free(env->durable_record_ids);
    memset(env, 0, sizeof(*env));
}

/* Record identities are disclosures, not a reason to cap a valid owner
 * operation. Allocation failure remains an explicit host inconsistency. */
static int env_append_record(pc_tx_envelope *env, const char *id, int durable, int unique)
{
    int *count=(durable ? &env->durable_record_count : &env->record_count);
    int *capacity=(durable ? &env->durable_record_capacity : &env->record_capacity);
    char (**records)[PC_CANONICAL_ID_CAP]=(durable ? &env->durable_record_ids : &env->record_ids);
    int i, next;
    void *grown;
    if (id==NULL || id[0]=='\0' || memchr(id,'\0',PC_CANONICAL_ID_CAP)==NULL || *count<0 || *capacity<0 || *count>*capacity || (*capacity>0 && *records==NULL)) return 0;
    if (unique) for (i=0;i<*count;i++) if (streq((*records)[i],id)) return 1;
    if (*count==*capacity) {
        if (*capacity>0 && PC_FAULT_FAILS("C02.RECORD_DISCLOSURE_GROW")) return 0;
        if (*capacity > INT_MAX/2) return 0;
        next=(*capacity>0 ? *capacity*2 : PC_TX_MAX_RECORDS);
        if ((size_t)next > ((size_t)-1)/sizeof(**records)) return 0;
        grown=realloc(*records,(size_t)next*sizeof(**records));
        if (grown==NULL) return 0;
        *records=grown; *capacity=next;
    }
    scpy((*records)[*count],sizeof((*records)[0]),id); (*count)++;
    return 1;
}

static void env_take_reason(pc_tx_envelope *env, pc_tx_scientific_reason *reason)
{
    free(env->scientific_reason.facts);
    env->scientific_reason = *reason;   /* ownership of facts moves to env */
    reason->facts = NULL;
}


static void env_set(pc_tx_envelope *env, pc_tx_outcome outcome, const char *code, const char *msg)
{
    env->outcome = outcome;
    env->ok = (outcome == PC_TX_OUT_APPLIED);
    scpy(env->code, sizeof(env->code), code);
    scpy(env->message, sizeof(env->message), msg);
}

static void pc_tx_authority_envelope(const pc_tx_engine *e, pc_tx_envelope *env, int prior_effect_possible)
{
    int problem;
    if (env==NULL) return;
    problem=pc_tx_authority_problem(e);
    pc_tx_envelope_clear(env);
    env_set(env,PC_TX_OUT_HOST_INCONSISTENCY,
        problem==1 ? "C02_OPERATION_NOT_AUTHORIZED" : "C02_ORIGINAL_LEASE_STALE",
        prior_effect_possible ? "The transaction authority is unavailable; earlier owner effects may be unresolved." :
            "The transaction operation could not be authorized; no new transaction work was started.");
    if (prior_effect_possible) env->mutation=PC_MUT_UNKNOWN;
}

static void env_disclosure_error(pc_tx_envelope *env)
{
    env_set(env,PC_TX_OUT_HOST_INCONSISTENCY,"RECORD_DISCLOSURE_UNAVAILABLE","Committed record identities could not be disclosed completely.");
    env->mutation=PC_MUT_UNKNOWN;
}

/* G5C16 R11 / R7: the envelope's key=value record (replaces any earlier one).  `fmt` builds the lines after the head. */
static void env_record(pc_tx_envelope *env, const char *head, const char *body)
{
    size_t n;
    char *r;
    if (env == NULL) return;
    n = strlen(head) + strlen(body != NULL ? body : "") + 1;
    r = (char *)malloc(n);
    if (r == NULL) return;
    strcpy(r, head);
    strcat(r, body != NULL ? body : "");
    free(env->defect_facts);
    env->defect_facts = r;
}

/* G5C16 R11 (mechanisms §4.3, amend-final m9): a C02 host invariant.  The envelope is HOST_INCONSISTENCY with the engine's code;
 * defect_facts holds lifecycle_key=C02:<CODE>, invariant=<CODE>, sub_reason and the context lines. */
static void env_host_invariant(pc_tx_envelope *env, const char *code, const char *sub_reason, const char *context,
                               const char *message)
{
    char head[PC_TX_NAME * 3 + 96];
    if (env == NULL) return;
    snprintf(head, sizeof head, "lifecycle_key=C02:%s\ninvariant=%s\nsub_reason=%s\n", code, code,
             (sub_reason != NULL && sub_reason[0] != '\0') ? sub_reason : code);
    env_record(env, head, context);
    env->outcome = PC_TX_OUT_HOST_INCONSISTENCY;
    env->ok = 0;
    scpy(env->code, sizeof(env->code), code);
    scpy(env->message, sizeof(env->message), message != NULL ? message : "");
}

static void env_defect(pc_tx_envelope *env, const char *defect)
{
    int i;
    for (i = 0; i < env->defect_count; i++) if (streq(env->host_defects[i], defect)) return;
    if (env->defect_count < PC_TX_MAX_DEFECTS)
        scpy(env->host_defects[env->defect_count++], PC_TX_NAME, defect);
}

/* Rev5 closure (Haiku B3-005, W1-26-007 family): an envelope list at its capacity never drops an entry silently.  The durable
 * state is unchanged by the cap (the obligation record is the truth); the envelope names the loss as a host defect. */
static void env_event(pc_tx_envelope *env, pc_tx_event_kind k, const pc_tx_obligation *o)
{
    pc_tx_event *ev;
    if (env == NULL) return;
    if (env->event_count >= PC_TX_MAX_EVENTS) { env_defect(env, "ENVELOPE_EVENT_CAPACITY"); return; }
    ev = &env->events[env->event_count++];
    ev->event = k;
    scpy(ev->obligation_id, sizeof(ev->obligation_id), o->obligation_id);
    scpy(ev->obligation_class, sizeof(ev->obligation_class), o->obligation_class);
    scpy(ev->reason, sizeof(ev->reason), (k == PC_TX_EVT_OPENED ? "" : o->close_reason));
}

static void env_addressed(pc_tx_envelope *env, const char *id)
{
    int i;
    if (env == NULL) return;
    for (i = 0; i < env->addressed_count; i++) if (streq(env->addressed[i], id)) return;
    if (env->addressed_count < PC_TX_MAX_ADDRESSED)
        scpy(env->addressed[env->addressed_count++], PC_TX_NAME, id);
    else
        env_defect(env, "ENVELOPE_ADDRESSED_CAPACITY");
}

static void env_def(pc_tx_envelope *env, pc_tx_def_kind k, const char *field,
                    const char *expected, const char *allowed)
{
    pc_tx_deficiency *d;
    int i;
    for (i = 0; i < env->deficiency_count; i++)
        if (env->deficiencies[i].kind == k && streq(env->deficiencies[i].field, field)) return;
    if (env->deficiency_count >= PC_TX_MAX_DEF) { env_defect(env, "ENVELOPE_DEFICIENCY_CAPACITY"); return; }
    d = &env->deficiencies[env->deficiency_count++];
    d->kind = k;
    scpy(d->field, sizeof(d->field), field);
    scpy(d->expected, sizeof(d->expected), expected);
    scpy(d->allowed, sizeof(d->allowed), allowed);
}

static int def_cmp(const void *a, const void *b)
{
    const pc_tx_deficiency *x = (const pc_tx_deficiency *)a, *y = (const pc_tx_deficiency *)b;
    int c;
    if (x->kind != y->kind) return (int)x->kind - (int)y->kind;
    c = strcmp(x->field, y->field);
    if (c != 0) return c;
    return strcmp(x->expected, y->expected);
}

static void env_sort_defs(pc_tx_envelope *env)
{
    qsort(env->deficiencies, (size_t)env->deficiency_count, sizeof(pc_tx_deficiency), def_cmp);
}

/* canonical deficiency key: identical sets hash identically */
static char *deficiency_key(const pc_tx_envelope *env)
{
    sbuf b = {0, 0, 0, 0};
    int i;
    sb_add(&b, "");
    for (i = 0; i < env->deficiency_count; i++) {
        const pc_tx_deficiency *d = &env->deficiencies[i];
        sb_add(&b, pc_tx_def_kind_name(d->kind)); sb_add(&b, "|");
        sb_add(&b, d->field); sb_add(&b, "|"); sb_add(&b, d->expected);
        sb_add(&b, "|"); sb_add(&b, d->allowed); sb_add(&b, ";");
    }
    return b.p;
}

/* ================================================================== */
/* engine registration                                                 */
/* ================================================================== */

static pc_tx_class_row *class_find(pc_tx_engine *e, const char *name)
{
    int i;
    for (i = 0; i < e->nclasses; i++) if (streq(e->classes[i].name, name)) return &e->classes[i];
    return NULL;
}

int pc_tx_register_obligation_class(pc_tx_engine *e, const char *obligation_class,
                                    pc_tx_provider provider, const char *predicate)
{
    pc_tx_class_row *row;
    if (e == NULL || e->busy || obligation_class == NULL || provider >= PC_TX_PROV_COUNT || !pc_tx_registration_authorized(e)) return 0;
    if (class_find(e, obligation_class) != NULL) return 0;  /* exactly one provider (T29) */
    if (e->nclasses >= PC_TX_MAX_CLASSES) return 0;
    row = &e->classes[e->nclasses++];
    memset(row, 0, sizeof(*row));
    scpy(row->name, sizeof(row->name), obligation_class);
    row->provider = provider;
    scpy(row->predicate, sizeof(row->predicate), predicate);
    return 1;
}

int pc_tx_register_direct_currency(pc_tx_engine *e, pc_tx_direct_currency_fn fn, void *user)
{
    if (e == NULL || e->busy || fn == NULL || !pc_tx_registration_authorized(e)) return 0;
    if (e->direct_currency!=NULL && e->direct_currency_user!=user) return 0;
    e->direct_currency = fn;
    e->direct_currency_user = user;
    return 1;
}

int pc_tx_register_provider(pc_tx_engine *e, pc_tx_provider provider, pc_tx_predicate_fn fn, void *user)
{
    if (e == NULL || e->busy || provider >= PC_TX_PROV_COUNT || provider == PC_TX_PROV_TRANSACTION_VALIDATOR || !pc_tx_registration_authorized(e))
        return 0;  /* the transaction validator is this engine */
    if (e->providers[provider] != NULL) return 0;   /* one provider (T29); unbind first */
    e->providers[provider] = fn;
    e->provider_users[provider] = user;
    return 1;
}


static int cap_find(const pc_tx_engine *e, const char *name)
{
    int i;
    for (i = 0; i < e->ncaps; i++) if (streq(e->caps[i].name, name)) return i;
    return -1;
}

/* Management Charter: the number of fields a call may supply as input items (every non-element path).  A capability whose
 * schema exceeds PC_TX_MAX_INPUT could never admit a complete call, so it is refused at registration, never at call time. */
static int cap_input_items(const pc_tx_capability *cap)
{
    int i, n = 0;
    for (i = 0; i < cap->field_count; i++)
        if (cap->fields == NULL || cap->fields[i].path == NULL || strstr(cap->fields[i].path, "[]") == NULL) n++;
    return n;
}

int pc_tx_register_capability(pc_tx_engine *e, const pc_tx_capability *cap)
{
    int existing;
    if (e == NULL || e->busy || cap == NULL || cap->name == NULL || !pc_tx_registration_authorized(e)) return 0;
    if (cap->field_count > PC_TX_MAX_FIELDS || cap_input_items(cap) > PC_TX_MAX_INPUT) return 0;
    /* G5C16 R6: a direct capability has no steps, is never journaled and has no callbacks */
    if (cap->direct && (cap->step_count != 0 || cap->steps != NULL || cap->journaled || cap->execute != NULL)) return 0;
    existing = cap_find(e, cap->name);
    if (existing >= 0) {
        if (!e->cap_unbound[existing]) return 0;
        if (cap->field_count > PC_TX_MAX_FIELDS || cap->step_count > PC_TX_MAX_STEPS || (!cap->direct && cap->step_count < 1)) return 0;
        e->caps[existing] = *cap;          /* rebind to the new owner */
        e->cap_unbound[existing] = 0;
        return 1;
    }
    if (e->ncaps >= PC_TX_MAX_CAPS || cap->field_count > PC_TX_MAX_FIELDS ||
        cap->step_count > PC_TX_MAX_STEPS || (!cap->direct && cap->step_count < 1))
        return 0;
    e->caps[e->ncaps++] = *cap;
    return 1;
}

/* ================================================================== */
/* persistence                                                         */
/* ================================================================== */

static pc_ln_status persist_meta(pc_tx_engine *e)
{
    sbuf b = {0, 0, 0, 0};
    pc_ln_status st;
    sb_kv(&b, "schema_id", e->body_format_meta ? PC_TX_SCHEMA_META_BODY_V1 : PC_TX_SCHEMA_META);
    sb_kvn(&b, "decision_counter", e->decision_counter);
    sb_kvn(&b, "decision_accounted_turn", e->decision_accounted_turn);
    sb_kvn(&b, "decision_pending_turn", e->decision_pending_turn);
    sb_kvn(&b, "txn_seq", e->txn_seq);
    st=(b.oom ? PC_LN_IO_ERROR : pc_ln_write_record(e->lineage, PC_TX_DIR_META, "META", b.p, b.n));
    if (st!=PC_LN_OK) e->io_failed=1;
    free(b.p);
    return st;
}

static int persist_txn(pc_tx_engine *e, pc_tx_txn *t)
{
    sbuf b = {0, 0, 0, 0};
    char key[64];
    int i, ok;
    const pc_tx_capability *cap;
    if (t->capability < 0) {
        for (i = 0; i < e->ncaps; i++) if (streq(e->caps[i].name, t->capability_name)) t->capability = i;
        if (((pc_tx_txn *)t)->capability < 0) { e->io_failed = 1; return 0; }
    }
    cap = &e->caps[t->capability];
    sb_kv(&b, "schema_id", PC_TX_SCHEMA_TXN);
    sb_kv(&b, "transaction_id", t->transaction_id);
    sb_kv(&b, "capability", cap->name);
    sb_kv(&b, "identity_key", t->identity_key);
    sb_kvn(&b, "state", (unsigned long)t->state);
    sb_kvn(&b, "value_count", (unsigned long)t->value_count);
    for (i = 0; i < t->value_count; i++) {
        sprintf(key, "v%d.path", i); sb_kv(&b, key, t->values[i].path);
        sprintf(key, "v%d.type", i); sb_kvn(&b, key, (unsigned long)t->values[i].type);
        sprintf(key, "v%d.value", i); sb_kv(&b, key, t->values[i].value);
    }
    sb_kvn(&b, "step_count", (unsigned long)cap->step_count);
    for (i = 0; i < cap->step_count; i++) {
        sprintf(key, "s%d.state", i); sb_kvn(&b, key, (unsigned long)t->steps[i].state);
        sprintf(key, "s%d.record", i); sb_kv(&b, key, t->steps[i].record_id);
        sprintf(key, "s%d.blob", i); sb_kv(&b, key, t->steps[i].blob);
    }
    sb_kv(&b, "final_result", t->final_result);
    sb_kvn(&b, "wait_dependency_active", (unsigned long)t->wait_dependency_active);
    sb_kvn(&b, "wait_dependency_kind", (unsigned long)t->wait_dependency_kind);
    sb_kvn(&b, "wait_step", (unsigned long)(t->wait_step + 1));
    sb_kvn(&b, "continuation_stall", (unsigned long)(t->continuation_stall > 0 ? t->continuation_stall : 0));
    /* A transaction must remain readable by kv_parse after publication.
     * This is a final guard, not a substitute for a caller's pre-effect
     * bound on future variable-size owner results. */
    ok = (!b.oom && b.n <= (streq(cap->name,PC_PHAROS_CAPABILITY) ? PC_TX_PHAROS_RECORD_BYTES_MAX : PC_TX_BODY_BYTES_MAX) &&
          t->value_count >= 0 && cap->step_count >= 0 &&
          12U + 3U * ((unsigned int)t->value_count + (unsigned int)cap->step_count) <= 256U &&
          pc_ln_write_record(e->lineage, PC_TX_DIR_TXN, t->transaction_id, b.p, b.n) == PC_LN_OK);
    free(b.p);
    if (!ok) e->io_failed = 1;
    return ok;
}

static int persist_obl(pc_tx_engine *e, const pc_tx_obligation *o)
{
    sbuf b = {0, 0, 0, 0};
    char key[32];
    int i, ok;
    sb_kv(&b, "schema_id", PC_TX_SCHEMA_OBL);
    sb_kv(&b, "obligation_id", o->obligation_id);
    sb_kv(&b, "class", o->obligation_class);
    sb_kv(&b, "target", o->target);
    sb_kv(&b, "satisfier", o->satisfier);
    sb_kv(&b, "predicate", o->predicate);
    sb_kvn(&b, "provider", (unsigned long)o->provider);
    sb_kvn(&b, "host_guaranteed", (unsigned long)o->predicate_host_guaranteed);
    sb_kvn(&b, "scopes", (unsigned long)o->scopes);
    sb_kvn(&b, "blocker_count", (unsigned long)o->blocked_by.count);
    for (i = 0; i < o->blocked_by.count; i++) { sprintf(key, "b%d", i); sb_kv(&b, key, o->blocked_by.ids[i]); }
    sb_kvn(&b, "state", (unsigned long)o->state);
    sb_kv(&b, "opened_by", o->opened_by);
    sb_kvn(&b, "origin", (unsigned long)o->origin);                       /* G5C16 RD-1 */
    sb_kvn(&b, "provenance", (unsigned long)o->provenance);               /* G5C16 R3 */
    sb_kvn(&b, "declared_disposition", (unsigned long)o->declared_disposition);
    sb_kvn(&b, "mutation", (unsigned long)o->mutation);
    sb_kv(&b, "closed_by", o->closed_by);
    sb_kv(&b, "close_reason", o->close_reason);
    sb_kv(&b, "scope_fingerprints_at_close", o->scope_fingerprints_at_close);
    sb_kv(&b, "partial_key", o->partial_key);
    sb_kv(&b, "deficiency_key", o->deficiency_key);
    sb_kvn(&b, "last_addressed_decision", o->last_addressed_decision);
    sb_kv(&b, "refusing", o->refusing);
    sb_kv(&b, "canonical_target", o->canonical_target);
    sb_kv(&b, "predicate_authority", o->predicate_authority);
    sb_kvn(&b, "satisfier_count", (unsigned long)o->satisfier_count);
    for (i = 0; i < o->satisfier_count; i++) { sprintf(key, "sat%d", i); sb_kvn(&b, key, (unsigned long)o->satisfier_indices[i]); }
    sb_kvn(&b, "direct_predicate_holds", (unsigned long)o->direct_predicate_holds);
    sb_kvn(&b, "closed_decision", o->closed_decision);
    ok = (!b.oom && pc_ln_write_record(e->lineage, PC_TX_DIR_OBL, o->obligation_id, b.p, b.n) == PC_LN_OK);
    free(b.p);
    if (!ok) e->io_failed = 1;
    return ok;
}

static void txn_free(pc_tx_txn *t)
{
    int i;
    if (t == NULL) return;
    free(t->identity_key);
    for (i = 0; i < t->value_count; i++) free(t->values[i].value);
    for (i = 0; i < PC_TX_MAX_STEPS; i++) free(t->steps[i].blob);
    free(t->final_result);
    free(t);
}

static void obl_free(pc_tx_obligation *o)
{
    if (o == NULL) return;
    free(o->partial_key);
    free(o->deficiency_key);
    free(o);
}

/* Loads records. Capabilities are registered after loading, so each
 * record keeps its capability name and is resolved lazily. */

static int obl_direct_origin(const pc_tx_obligation *o);   /* G5C14a R-D6: the loader admits DEFERRED only for direct origin */

/* One strict transaction decoder is shared by active-journal loading and
 * bounded historical replay. The caller owns the record and returned txn. */
static pc_tx_txn *parse_transaction_record(kvrec *r, const char *name)
{
    pc_tx_txn *t=(pc_tx_txn *)calloc(1,sizeof(*t));
    char key[32]; int i, has_unknown=0;
    if (t==NULL) return NULL;
    {
        unsigned long nstate, nvalues, nsteps;
        scpy(t->transaction_id, sizeof(t->transaction_id), kv_get(r, "transaction_id"));
        if (t->transaction_id[0]=='\0' || strcmp(name,t->transaction_id)!=0 ||
            !kv_strict_num(r,"state",&nstate) || nstate>(unsigned long)PC_TX_TXN_SUPERSEDED ||
            !kv_strict_num(r,"value_count",&nvalues) || nvalues>PC_TX_MAX_FIELDS ||
            !kv_strict_num(r,"step_count",&nsteps) || nsteps>PC_TX_MAX_STEPS) {
            goto invalid;
        }
        t->capability = -1;
        scpy(t->capability_name, PC_TX_NAME, kv_get(r, "capability"));
        if (t->capability_name[0]=='\0') { goto invalid; }
        t->identity_key = xstrdup(kv_get(r, "identity_key") ? kv_get(r, "identity_key") : "");
        t->state = (pc_tx_txn_state)nstate;
        t->value_count = (int)nvalues;
        for (i = 0; i < t->value_count; i++) {
            unsigned long ty;
            sprintf(key, "v%d.path", i); scpy(t->values[i].path, PC_TX_NAME, kv_get(r, key));
            sprintf(key, "v%d.type", i);
            if (t->values[i].path[0]=='\0' || !kv_strict_num(r,key,&ty) || ty>(unsigned long)PC_TX_T_NULL) {
                goto invalid;
            }
            t->values[i].type = (pc_tx_type)ty;
            sprintf(key, "v%d.value", i);
            if (kv_get(r, key) == NULL) { goto invalid; }   /* G5C9 CD-12 */
            t->values[i].value = xstrdup(kv_get(r, key));
        }
        for (i = 0; i < (int)nsteps; i++) {
            const char *blob; unsigned long ss;
            sprintf(key, "s%d.state", i);
            if (!kv_strict_num(r,key,&ss) || ss>(unsigned long)PC_TX_STEP_UNKNOWN) {
                goto invalid;
            }
            t->steps[i].state = (pc_tx_step_state)ss;
            if (ss==(unsigned long)PC_TX_STEP_UNKNOWN) {
                int prior;
                if (has_unknown || t->state!=PC_TX_TXN_SUPERSEDED || i!=(int)nsteps-1) goto invalid;
                for (prior=0; prior<i; prior++) if (t->steps[prior].state!=PC_TX_STEP_APPLIED) goto invalid;
                has_unknown=1;
            }
            sprintf(key, "s%d.record", i);
            if (kv_get(r, key) == NULL) { goto invalid; }   /* G5C9 CD-12 */
            scpy(t->steps[i].record_id, sizeof(t->steps[i].record_id), kv_get(r, key));
            if (ss==(unsigned long)PC_TX_STEP_UNKNOWN && t->steps[i].record_id[0]!='\0') goto invalid;
            sprintf(key, "s%d.blob", i); blob = kv_get(r, key);
            if (blob == NULL) { goto invalid; }              /* G5C9 CD-12 */
            t->steps[i].blob = (blob != NULL && *blob != '\0') ? xstrdup(blob) : NULL;
            if (*blob!='\0' && t->steps[i].blob==NULL) goto invalid;
        }
    }
    {
        const char *fr = kv_get(r, "final_result");
        unsigned long wa = 0UL, wk = 0UL, ws = 0UL;
        /* G5C9 CD-12: every persisted key is present; a truncated record never defaults to "not waiting" */
        if (fr == NULL || !kv_strict_num(r,"wait_dependency_active",&wa) || !kv_strict_num(r,"wait_dependency_kind",&wk) ||
            !kv_strict_num(r,"wait_step",&ws) || kv_get(r, "identity_key") == NULL) {
            goto invalid;
        }
        t->final_result = (*fr != '\0') ? xstrdup(fr) : NULL;
        if (wa > 1UL || (has_unknown && wa!=0UL) || wk > (unsigned long)PC_TX_DEP_LOCAL_ACCESS || ws > (unsigned long)PC_TX_MAX_STEPS) {
            goto invalid;
        }
        /* F18: the model-input stall survives a relaunch. */
        if (kv_get(r, "continuation_stall") != NULL) {
            unsigned long cs = 0UL;
            if (!kv_strict_num(r,"continuation_stall",&cs) || cs > (unsigned long)PC_TX_MAX_STEPS + 1UL) {
                goto invalid;
            }
            t->continuation_stall = (int)cs;
        }
        t->rev5_recovered = 1;   /* Rev5 R1 */
        t->wait_dependency_active=(int)wa;
        t->wait_dependency_kind=(pc_tx_dep_kind)wk;
        t->wait_step=(ws==0UL ? -1 : (int)ws-1);
        if ((!t->wait_dependency_active && t->wait_step!=-1) ||
            (t->wait_dependency_active && (t->wait_step<0 || t->wait_step>=PC_TX_MAX_STEPS))) {
            goto invalid;
        }
    }
    if (t->identity_key==NULL || (kv_get(r,"final_result")[0]!='\0' && t->final_result==NULL)) goto invalid;
    for (i=0;i<t->value_count;i++) if (t->values[i].value==NULL) goto invalid;
    return t;
invalid:
    txn_free(t);
    return NULL;
}

static pc_ln_status load_dir(pc_tx_engine *e, const char *rel, int is_txn)
{
    char dir[PC_LN_PATH_MAX], path[PC_LN_PATH_MAX];
    DIR *d;
    struct dirent *ent;
    pc_ln_status st = pc_ln_lineage_subpath(e->lineage->history_root, e->lineage->lineage_id,
                                            rel, dir, sizeof(dir));
    if (st != PC_LN_OK) return st;
    d = opendir(dir);
    /* C15 PER-BL-02: only ENOENT means nothing journaled yet; any other failure is never an empty journal. */
    if (d == NULL) return (errno == ENOENT ? PC_LN_OK : PC_LN_IO_ERROR);
    while ((errno=0, ent = readdir(d)) != NULL) {
        kvrec r;
        int i;
        if (ent->d_name[0] == '.') continue;
        if ((size_t)snprintf(path, sizeof(path), "%s/%s", dir, ent->d_name) >= sizeof(path)) continue;
        if (!kv_parse(path, &r)) { closedir(d); return PC_LN_SCHEMA_REJECTED; }
        if (!streq(kv_get(&r, "schema_id"), is_txn ? PC_TX_SCHEMA_TXN : PC_TX_SCHEMA_OBL) ||
            r.n < 2 || strcmp(r.keys[0], "schema_id") != 0) {
            kv_free(&r); closedir(d); return PC_LN_SCHEMA_REJECTED;
        }
        if (is_txn) {
            pc_tx_txn *t;
            if (e->ntxns >= PC_TX_MAX_TXNS) { kv_free(&r); closedir(d); return PC_LN_IO_ERROR; }
            t=parse_transaction_record(&r,ent->d_name);
            if (t==NULL) { kv_free(&r); closedir(d); return PC_LN_SCHEMA_REJECTED; }
            for (i=0;i<e->ntxns;i++) if (streq(e->txns[i]->transaction_id,t->transaction_id)) {
                txn_free(t); kv_free(&r); closedir(d); return PC_LN_SCHEMA_REJECTED;
            }
            e->txns[e->ntxns++] = t;
        } else {
            pc_tx_obligation *o;
            char key[16];
            if (e->nobls >= PC_TX_MAX_OBLIGATIONS) { kv_free(&r); closedir(d); return PC_LN_IO_ERROR; }
            o = (pc_tx_obligation *)calloc(1, sizeof(*o));
            if (o == NULL) { kv_free(&r); closedir(d); return PC_LN_IO_ERROR; }
            {
                unsigned long provider, hostg, scopes, blockers, state;
                scpy(o->obligation_id, PC_TX_NAME, kv_get(&r, "obligation_id"));
                if (o->obligation_id[0]=='\0' || strcmp(ent->d_name,o->obligation_id)!=0) {
                    obl_free(o); kv_free(&r); closedir(d); return PC_LN_SCHEMA_REJECTED;
                }
                for (i=0;i<e->nobls;i++) if (streq(e->obls[i]->obligation_id,o->obligation_id)) {
                    obl_free(o); kv_free(&r); closedir(d); return PC_LN_SCHEMA_REJECTED;
                }
                scpy(o->obligation_class, PC_TX_NAME, kv_get(&r, "class"));
                scpy(o->target, PC_TX_TEXT, kv_get(&r, "target"));
                scpy(o->satisfier, PC_TX_NAME, kv_get(&r, "satisfier"));
                scpy(o->predicate, PC_TX_NAME, kv_get(&r, "predicate"));
                if (o->obligation_class[0]=='\0' || o->target[0]=='\0' ||
                    !kv_strict_num(&r,"provider",&provider) || provider>=(unsigned long)PC_TX_PROV_COUNT ||
                    !kv_strict_num(&r,"host_guaranteed",&hostg) || hostg>1UL ||
                    !kv_strict_num(&r,"scopes",&scopes) || scopes>0xFFFFFFFFUL ||
                    !kv_strict_num(&r,"blocker_count",&blockers) || blockers>PC_TX_MAX_BLOCKERS ||
                    !kv_strict_num(&r,"state",&state) || state>(unsigned long)PC_TX_OBL_DEFERRED) {
                    obl_free(o); kv_free(&r); closedir(d); return PC_LN_SCHEMA_REJECTED;
                }
                o->provider=(pc_tx_provider)provider; o->predicate_host_guaranteed=(int)hostg;
                o->scopes=(unsigned)scopes; o->blocked_by.count=(int)blockers; o->state=(pc_tx_obl_state)state;
            }
            {   /* G5C9 CD-12: every persisted obligation key is present; nothing truncated defaults */
                static const char *const req[] = { "satisfier", "predicate", "opened_by", "closed_by", "close_reason",
                    "scope_fingerprints_at_close", "partial_key", "deficiency_key", "refusing", "canonical_target",
                    "predicate_authority", NULL };
                unsigned long probe;
                int q;
                for (q = 0; req[q] != NULL; q++) if (kv_get(&r, req[q]) == NULL) break;
                if (req[q] != NULL || !kv_strict_num(&r, "last_addressed_decision", &probe) ||
                    !kv_strict_num(&r, "closed_decision", &probe)) {
                    obl_free(o); kv_free(&r); closedir(d); return PC_LN_SCHEMA_REJECTED;
                }
                for (i = 0; i < o->blocked_by.count; i++) {
                    sprintf(key, "b%d", i);
                    if (kv_get(&r, key) == NULL) { obl_free(o); kv_free(&r); closedir(d); return PC_LN_SCHEMA_REJECTED; }
                }
            }
            for (i = 0; i < o->blocked_by.count; i++) { sprintf(key, "b%d", i); scpy(o->blocked_by.ids[i], PC_TX_NAME, kv_get(&r, key)); }
            scpy(o->opened_by, PC_TX_NAME, kv_get(&r, "opened_by"));
            {   /* G5C16 RD-1: no migration; a record without a valid origin is refused fail-closed (amend-engine §1.2).
                 * G5C16 R3: the refusal declaration is mandatory too (0 = not a guard refusal). */
                unsigned long og, pv, dd, mu;
                if (!kv_strict_num(&r, "origin", &og) || og < (unsigned long)PC_TX_OBL_ORIGIN_MODEL_CALL ||
                    og > (unsigned long)PC_TX_OBL_ORIGIN_HOST_RECONCILE ||
                    !kv_strict_num(&r, "provenance", &pv) || pv > (unsigned long)PC_PROV_UNKNOWN ||
                    !kv_strict_num(&r, "declared_disposition", &dd) || dd > (unsigned long)PC_DISP_CAPABILITY_ADMISSIBILITY ||
                    !kv_strict_num(&r, "mutation", &mu) || mu > (unsigned long)PC_MUT_UNKNOWN) {
                    obl_free(o); kv_free(&r); closedir(d); return PC_LN_SCHEMA_REJECTED;
                }
                o->origin = (pc_tx_obl_origin)og;
                o->provenance = (int)pv; o->declared_disposition = (int)dd; o->mutation = (int)mu;
            }
            scpy(o->closed_by, PC_TX_NAME, kv_get(&r, "closed_by"));
            scpy(o->close_reason, PC_TX_NAME, kv_get(&r, "close_reason"));
            scpy(o->scope_fingerprints_at_close, PC_TX_TEXT, kv_get(&r, "scope_fingerprints_at_close"));
            o->capability = -2;   /* resolved from its satisfier once capabilities are registered */
            o->partial_key = xstrdup(kv_get(&r, "partial_key") ? kv_get(&r, "partial_key") : "");
            o->deficiency_key = xstrdup(kv_get(&r, "deficiency_key") ? kv_get(&r, "deficiency_key") : "");
            o->last_addressed_decision = kv_num(&r, "last_addressed_decision");
            scpy(o->refusing, PC_TX_NAME, kv_get(&r, "refusing"));
            scpy(o->canonical_target, PC_TX_TEXT, kv_get(&r, "canonical_target"));
            scpy(o->predicate_authority, PC_TX_NAME, kv_get(&r, "predicate_authority"));
            { unsigned long sc;
              if (!kv_strict_num(&r,"satisfier_count",&sc) || sc>PC_TX_MAX_SATISFIERS) { obl_free(o); kv_free(&r); closedir(d); return PC_LN_SCHEMA_REJECTED; }
              o->satisfier_count=(int)sc; }
            for (i = 0; i < o->satisfier_count; i++) {
                unsigned long si; sprintf(key, "sat%d", i);
                if (!kv_strict_num(&r,key,&si) || si >= PCCanonicalCapabilityAuthorityCount() || si > 65535UL) { obl_free(o); kv_free(&r); closedir(d); return PC_LN_SCHEMA_REJECTED; }
                o->satisfier_indices[i]=(unsigned short)si;
            }
            { unsigned long dph;
              if (!kv_strict_num(&r,"direct_predicate_holds",&dph) || dph>1UL) { obl_free(o); kv_free(&r); closedir(d); return PC_LN_SCHEMA_REJECTED; }
              o->direct_predicate_holds=(int)dph; }
            o->closed_decision = kv_num(&r, "closed_decision");
            if (o->state == PC_TX_OBL_DEFERRED && !obl_direct_origin(o)) {   /* G5C14a R-D6: only a direct obligation defers */
                obl_free(o); kv_free(&r); closedir(d); return PC_LN_SCHEMA_REJECTED;
            }
            e->obls[e->nobls++] = o;
        }
        kv_free(&r);
    }
    if (errno != 0) { closedir(d); return PC_LN_IO_ERROR; }
    closedir(d);
    return PC_LN_OK;
}

static void builtin_classes(pc_tx_engine *e)
{
    pc_tx_register_obligation_class(e, "INPUT_CORRECTION",
        PC_TX_PROV_TRANSACTION_VALIDATOR, "INPUT_STATICALLY_VALID");
    pc_tx_register_obligation_class(e, "MODEL_DECISION",
        PC_TX_PROV_TRANSACTION_VALIDATOR, "DECISION_SUPPLIED");
    pc_tx_register_obligation_class(e, "AMENDMENT_DECISION",
        PC_TX_PROV_TRANSACTION_VALIDATOR, "AMENDMENT_RESOLVED");
    pc_tx_register_obligation_class(e, PC_TX_CLASS_DIRECT_MODEL,
        PC_TX_PROV_SPECIALIST_OWNER_RESULT, "OWNER_REFUSAL_REQUIREMENT_CLEARED");
    e->classes[0].builtin = e->classes[1].builtin = e->classes[2].builtin = 1;
    e->classes[3].builtin = 0;
}

static void free_state(pc_tx_engine *e)
{
    int i;
    for (i = 0; i < e->ntxns; i++) txn_free(e->txns[i]);
    for (i = 0; i < e->nobls; i++) obl_free(e->obls[i]);
    e->ntxns = 0;
    e->nobls = 0;
}

/* With no META, any visible journal member is a rejected orphan. Inspect
 * names only: future versioned records must not hydrate bodies without the
 * META gate that authorizes their representation. */
static pc_ln_status pc_tx_dir_has_entries(pc_tx_engine *e, const char *relative, int strict_directory, int *present)
{
    char path[PC_LN_PATH_MAX]; DIR *dir; struct dirent *entry; pc_ln_status st; struct stat sb;
    *present=0;
    st=pc_ln_lineage_subpath(e->lineage->history_root,e->lineage->lineage_id,relative,path,sizeof(path));
    if (st!=PC_LN_OK) return st;
    if (strict_directory) {
        if (lstat(path,&sb)!=0) return errno==ENOENT ? PC_LN_OK : PC_LN_IO_ERROR;
        if (!S_ISDIR(sb.st_mode)) return PC_LN_SCHEMA_REJECTED;
    }
    dir=opendir(path);
    if (dir==NULL) return errno==ENOENT ? PC_LN_OK : PC_LN_IO_ERROR;
    for (;;) {
        errno=0; entry=readdir(dir);
        if (entry==NULL) { int error=errno; closedir(dir); return error==0 ? PC_LN_OK : PC_LN_IO_ERROR; }
        if (entry->d_name[0]!='.' || (strict_directory && strcmp(entry->d_name,".")!=0 && strcmp(entry->d_name,"..")!=0)) {
            *present=1; closedir(dir); return PC_LN_OK;
        }
    }
}

/* Loads journal, ledger and META with schema identity and range checks.
 * PC_LN_NOT_FOUND only when nothing has ever been written (no META, no
 * records). Existing-but-invalid META, or records without META, reject. */
static pc_ln_status load_state(pc_tx_engine *e)
{
    char meta[PC_LN_PATH_MAX];
    kvrec r;
    pc_ln_status st;
    int i, meta_exists;
    struct stat sb;
    free_state(e);
    st = pc_ln_lineage_subpath(e->lineage->history_root, e->lineage->lineage_id, "C02/META", meta, sizeof(meta));
    if (st != PC_LN_OK) return st;
    meta_exists = (lstat(meta, &sb) == 0);
    if (!meta_exists && errno != ENOENT) return PC_LN_IO_ERROR;          /* G5C9 CD-13: unreadable is never absent */
    if (!meta_exists) {
        /* G5C9 CD-13: META is absent legitimately only when nothing was ever journaled, archive included (an archived
         * TXN-n would otherwise collide with a re-minted one). */
        int present=0;
        st=pc_tx_dir_has_entries(e,PC_TX_DIR_TXN,0,&present);
        if (st==PC_LN_OK && !present) st=pc_tx_dir_has_entries(e,PC_TX_DIR_OBL,0,&present);
        if (st==PC_LN_OK && !present) st=pc_tx_dir_has_entries(e,"C02/txn-archive",0,&present);
        if (st==PC_LN_OK && !present) st=pc_tx_dir_has_entries(e,PC_TX_DIR_BODIES,1,&present);
        if (st!=PC_LN_OK) return st;
        return present ? PC_LN_SCHEMA_REJECTED : PC_LN_NOT_FOUND;
    }
    if (!S_ISREG(sb.st_mode) || !kv_parse(meta, &r)) return PC_LN_SCHEMA_REJECTED;
    if (r.n < 1 || strcmp(r.keys[0], "schema_id") != 0 ||
        (!streq(kv_get(&r,"schema_id"),PC_TX_SCHEMA_META) && !streq(kv_get(&r,"schema_id"),PC_TX_SCHEMA_META_BODY_V1)) ||
        !kv_strict_num(&r, "decision_counter", &e->decision_counter) ||
        !kv_strict_num(&r, "txn_seq", &e->txn_seq)) {
        kv_free(&r);
        return PC_LN_SCHEMA_REJECTED;
    }
    e->body_format_meta=streq(kv_get(&r,"schema_id"),PC_TX_SCHEMA_META_BODY_V1);
    e->body_format_confirmed=0;
    e->decision_accounted_turn=0UL; e->decision_pending_turn=0UL;
    if ((kv_get(&r,"decision_accounted_turn")==NULL)!=(kv_get(&r,"decision_pending_turn")==NULL) ||
        (kv_get(&r,"decision_accounted_turn")!=NULL &&
         (!kv_strict_num(&r,"decision_accounted_turn",&e->decision_accounted_turn) ||
          !kv_strict_num(&r,"decision_pending_turn",&e->decision_pending_turn) ||
          (e->decision_pending_turn!=0UL && e->decision_pending_turn<=e->decision_accounted_turn)))) {
        kv_free(&r);
        return PC_LN_SCHEMA_REJECTED;
    }
    e->body_meta_upgrade_eligible=(!r.unsafe_meta_bytes && r.n==(kv_get(&r,"decision_accounted_turn")!=NULL ? 5 : 3));
    kv_free(&r);
    /* Classify META before consuming a versioned transaction body. A missing
     * META still follows the existing journal/archive rejection path above. */
    st = load_dir(e, PC_TX_DIR_TXN, 1);
    if (st == PC_LN_OK) st = load_dir(e, PC_TX_DIR_OBL, 0);
    if (st != PC_LN_OK) { free_state(e); return st; }
    for (i = 0; i < e->ntxns; i++) {
        const char *dash = strrchr(e->txns[i]->transaction_id, '-');
        if (strncmp(e->txns[i]->transaction_id, "TXN-", 4) != 0 || dash == NULL ||
            strtoul(dash + 1, NULL, 10) == 0UL || strtoul(dash + 1, NULL, 10) > e->txn_seq)
            return PC_LN_SCHEMA_REJECTED;   /* a record META never reserved */
    }
    for (i = 0; i < e->nobls; i++)
        if (e->obls[i]->last_addressed_decision > e->decision_counter) return PC_LN_SCHEMA_REJECTED;
    /* bind reloaded records to the capabilities registered now */
    for (i = 0; i < e->ntxns; i++) {
        int k;
        for (k = 0; k < e->ncaps; k++) if (streq(e->caps[k].name, e->txns[i]->capability_name)) e->txns[i]->capability = k;
    }
    for (i = 0; i < e->nobls; i++) {
        int k;
        /* Rev5 closure (Haiku W1-26-008): the engine loads before its capabilities are registered, so an unmatched satisfier stays
         * UNRESOLVED (-2) and resolve_obl_capability binds it once the capability exists.  Before, -1 here was final: a reloaded
         * INPUT_CORRECTION never matched its capability again and a valid call could not close it. */
        e->obls[i]->capability = -2;
        for (k = 0; k < e->ncaps; k++) if (streq(e->caps[k].name, e->obls[i]->satisfier)) e->obls[i]->capability = k;
    }
    return PC_LN_OK;
}

/* C02 durability gate: if any authoritative write failed, the engine returns
 * to exactly the durable state and the envelope claims nothing C02-owned. */
static int durability_gate(pc_tx_engine *e, pc_tx_envelope *env)
{
    if (!e->io_failed) return 0;
    if (load_state(e) != PC_LN_OK) {
        /* a fresh-looking directory after failure is still consistent */
        e->broken = 1;
    }
    if (env != NULL) {
        env->event_count = 0;
        env->addressed_count = 0;
        env->decision_count = 0;
        env->replayed = 0;
        free(env->result);
        env->result = NULL;
        if (env->transaction_id[0] != '\0') {
            int i, found = 0;
            for (i = 0; i < e->ntxns; i++) if (streq(e->txns[i]->transaction_id, env->transaction_id)) found = 1;
            if (!found) env->transaction_id[0] = '\0';
        }
        if (env->outcome == PC_TX_OUT_HOST_INCONSISTENCY && env->defect_facts != NULL &&
            strncmp(env->defect_facts, "lifecycle_key=C02:", 18) == 0) {
            /* G5C16 R11: a typed C02 host invariant (its own record) stays the reported fact; nothing is claimed */
            env->ok = 0;
        } else {
            char ctx[PC_TX_NAME + 32];
            snprintf(ctx, sizeof ctx, "capability=%.95s\n", env->capability);
            env_host_invariant(env, "C02_DURABLE_WRITE_FAILED", "C02_DURABLE_WRITE_FAILED", ctx,
                "A Contract 02 journal or ledger write did not become durable; nothing C02-owned is claimed by this result.");
        }
    }
    e->io_failed = 0;
    return -1;
}

static void pc_tx_open_cancelled(void *context)
{
    pc_tx_engine **engine=(pc_tx_engine **)context;
    if (*engine!=NULL) { pc_tx_engine_close(*engine); *engine=NULL; }
}

pc_tx_engine *pc_tx_engine_open(pc_ln_lease *lineage, void *user, pc_ln_status *status)
{
    pc_tx_engine *e;
    pc_tx_engine *result=NULL;
    pc_ln_status st;
    int old_cancel;

    if (status != NULL) *status = PC_LN_OK;
    if (lineage == NULL || lineage->canonical_storage!=lineage) {
        if (status != NULL) *status = PC_LN_NOT_HELD;
        return NULL;
    }
    e = (pc_tx_engine *)calloc(1, sizeof(*e));
    if (e == NULL) { if (status != NULL) *status = PC_LN_IO_ERROR; return NULL; }
    if (pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&old_cancel)!=0) {
        free(e); if (status!=NULL) *status=PC_LN_IO_ERROR; return NULL;
    }
    e->lineage = lineage;
    st=pc_ln_engine_claim(lineage,e);
    if (st!=PC_LN_OK) {
        free(e); (void)pthread_setcancelstate(old_cancel,NULL);
        if (status!=NULL) *status=st; return NULL;
    }
    e->lineage_claimed=1;
    pthread_cleanup_push(pc_tx_open_cancelled,&e);
    e->original_lease_epoch=lineage->epoch;
    e->original_lock_device=(dev_t)lineage->lock_device;
    e->original_lock_inode=(ino_t)lineage->lock_inode;
    e->user = user;
    builtin_classes(e);
    /* Owner-result facts are produced by the specialist result itself.  The
     * registered provider only evaluates that retained fact; it does not infer
     * satisfaction from a satisfier capability name. */
    (void)pc_tx_register_provider(e, PC_TX_PROV_SPECIALIST_OWNER_RESULT, specialist_owner_result_predicate, e);

    st = load_state(e);
    if (st == PC_LN_NOT_FOUND) {
        /* Never written: a fresh engine establishes META before any record. */
        e->decision_counter = 0UL;
        e->txn_seq = 0UL;
        e->body_meta_upgrade_eligible=1;
        persist_meta(e);
        st = (e->io_failed ? PC_LN_IO_ERROR : PC_LN_OK);
        e->io_failed = 0;
    }
    if (st == PC_LN_OK) {
        char report[512];
        if (pc_tx_self_check(e, report, sizeof(report)) != 0) st=PC_LN_SCHEMA_REJECTED;
    }
    if (st!=PC_LN_OK) { pc_tx_engine_close(e); e=NULL; }
    if (status!=NULL) *status=st;
    (void)pthread_setcancelstate(old_cancel,NULL);
    if (old_cancel==PTHREAD_CANCEL_ENABLE) pthread_testcancel();
    if (e!=NULL && (st=pc_ln_engine_ready(lineage,e))!=PC_LN_OK) {
        pc_tx_engine_close(e); e=NULL; if (status!=NULL) *status=st;
    }
    result=e; e=NULL;
    pthread_cleanup_pop(0);
    return result;
}

static int resolve_txn_capability(pc_tx_engine *e, pc_tx_txn *t)
{
    if (t->capability < 0) t->capability = cap_find(e, t->capability_name);
    return t->capability;
}

static int resolve_obl_capability(pc_tx_engine *e, pc_tx_obligation *o)
{
    if (o->capability != -2) return o->capability;
    /* contexts and decisions carry their capability as MODEL satisfier; not registered (yet): stays unresolved (-2), never final */
    o->capability = cap_find(e, o->satisfier);
    if (o->capability < 0) o->capability = -2;
    return o->capability;
}

void pc_tx_engine_close(pc_tx_engine *e)
{
    if (e == NULL) return;
    if (e->lineage_claimed) {
        if (pc_ln_engine_unclaim(e->lineage,e)!=PC_LN_OK) return;
        e->lineage_claimed=0;
    }
    free_state(e);
    free(e->offer_absence);
    free(e);
}

/* ================================================================== */
/* values, validation and identity                                     */
/* ================================================================== */

static const pc_tx_value *input_get(const pc_tx_input *in, const char *path)
{
    int i;
    for (i = 0; in != NULL && i < in->count; i++)
        if (streq(in->items[i].path, path)) return &in->items[i];
    return NULL;
}

static const pc_tx_value *txn_get(const pc_tx_txn *t, const char *path)
{
    int i;
    for (i = 0; i < t->value_count; i++) if (streq(t->values[i].path, path)) return &t->values[i];
    return NULL;
}

static int present(const pc_tx_value *v)
{
    return v != NULL && v->type != PC_TX_T_ABSENT && v->type != PC_TX_T_NULL;
}

static int has_def_on(const pc_tx_envelope *env, const char *path)
{
    int i;
    for (i = 0; i < env->deficiency_count; i++) if (streq(env->deficiencies[i].field, path)) return 1;
    return 0;
}

static int parent_deficient(const pc_tx_envelope *env, const char *path)
{
    char parent[PC_TX_NAME];
    char *dot;
    scpy(parent, sizeof(parent), path);
    while ((dot = strrchr(parent, '.')) != NULL) {
        *dot = '\0';
        if (has_def_on(env, parent)) return 1;
    }
    return 0;
}

/* G5C16 PD-13: a required child ("o.c") of an OPTIONAL object "o" is required only when "o" is supplied (JSON-schema semantics, the
 * G5C15 verification_basis: optional object, required verification_method/concrete_evidence_refs/limitations).  True when an
 * ancestor object row of `path` is not supplied: the whole subtree is absent, so the child is not MISSING.  An absent REQUIRED
 * ancestor is reported on the ancestor itself (and parent_deficient suppresses its children), never here. */
static int ancestor_object_absent(const pc_tx_capability *cap, const pc_tx_input *in, const char *path)
{
    char anc[PC_TX_NAME];
    char *dot;
    int j;
    scpy(anc, sizeof(anc), path);
    while ((dot = strrchr(anc, '.')) != NULL) {
        *dot = '\0';
        if (strstr(anc, "[]") != NULL) return 0;       /* element rows are checked per element, not here */
        for (j = 0; j < cap->field_count; j++)
            if (streq(cap->fields[j].path, anc) && cap->fields[j].type == PC_TX_T_OBJECT) {
                const pc_tx_value *pv = input_get(in, anc);
                if (pv == NULL || pv->type == PC_TX_T_ABSENT || pv->type == PC_TX_T_NULL) return 1;
            }
    }
    return 0;
}

static void join_values(const char *const *values, char *out, size_t cap)
{
    size_t i;
    out[0] = '\0';
    for (i = 0; values != NULL && values[i] != NULL; i++) {
        if (i > 0) strncat(out, "|", cap - strlen(out) - 1);
        strncat(out, values[i], cap - strlen(out) - 1);
    }
}

/* G5C16 RD-4 (amend-contract §2.4): the presentation row of `path`, or NULL. */
static const pc_tx_field_presentation *presentation_of(const pc_tx_capability *cap, const char *path)
{
    int i;
    for (i = 0; cap->presentation != NULL && i < cap->presentation_count; i++)
        if (cap->presentation[i].path != NULL && streq(cap->presentation[i].path, path)) return &cap->presentation[i];
    return NULL;
}

/* RC584 WO-01B (ruling P-1): "not answered" is one predicate.  A STRING whose every character is whitespace is unanswered exactly as "" is
 * (the empty-string sentinel where the field declares it, MISSING where it does not).  Whitespace = Foundation's
 * whitespaceAndNewlineCharacterSet, which the owners' own predicates (PCBLNonEmptyString, PCIILHasText) use: U+0009-000D, U+0020,
 * U+0085, U+00A0, U+1680, U+2000-200A, U+2028, U+2029, U+202F, U+205F, U+3000.  A string with any other character is never touched:
 * it is admitted byte-for-byte (no trim, no normalisation).  The value must already be well-formed UTF-8 to be judged blank; a malformed
 * sequence is "not whitespace" and reaches the UTF-8 check as before. */
static int text_is_blank(const char *s)
{
    const unsigned char *p = (const unsigned char *)s;
    if (s == NULL) return 0;
    while (*p != 0) {
        unsigned long c;
        if (*p < 0x80) { c = *p; p += 1; }
        /* an overlong encoding (C0/C1 lead, E0 followed by < A0) is NOT the character it decodes to: C0 A0 must not read as a space */
        else if ((p[0] & 0xE0) == 0xC0 && p[0] >= 0xC2 && (p[1] & 0xC0) == 0x80) { c = ((unsigned long)(p[0] & 0x1F) << 6) | (p[1] & 0x3F); p += 2; }
        else if ((p[0] & 0xF0) == 0xE0 && (p[1] & 0xC0) == 0x80 && (p[2] & 0xC0) == 0x80 && !(p[0] == 0xE0 && p[1] < 0xA0)) {
            c = ((unsigned long)(p[0] & 0x0F) << 12) | ((unsigned long)(p[1] & 0x3F) << 6) | (p[2] & 0x3F); p += 3; }
        else return 0;
        if (!((c >= 0x09 && c <= 0x0D) || c == 0x20 || c == 0x85 || c == 0xA0 || c == 0x1680 || (c >= 0x2000 && c <= 0x200A) ||
              c == 0x2028 || c == 0x2029 || c == 0x202F || c == 0x205F || c == 0x3000)) return 0;
    }
    return 1;   /* "" is blank by the same rule */
}

/* G5C16 PD-11 / amend-contract §2.4 / mechanisms §2.3: a value equal to the declared sentinel of its path is the strict-schema
 * encoding of "absent" (C03 §5.5: "not answered in this call"), never a model decision.  The one predicate: validation accepts
 * it (validate_static), and every reader below treats it as not supplied (decisions, recorded transaction values, identity,
 * amendment).  Values: STRING raw text; ARRAY/BOOL/NUMBER the adapter's canonical JSON ("[]", "false", "<integer>"). */
int pc_tx_presented_value_is_sentinel(const pc_tx_field_presentation *pr, const pc_tx_value *v)
{
    if (pr == NULL || v == NULL || v->value == NULL) return 0;
    switch (pr->sentinel) {
    case PC_TX_SENTINEL_EMPTY_STRING:
        return v->type == PC_TX_T_STRING && text_is_blank(v->value);   /* RC584 WO-01B */
    case PC_TX_SENTINEL_EMPTY_ARRAY: {
        const char *p = v->value;
        if (v->type != PC_TX_T_ARRAY) return 0;
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
        if (*p++ != '[') return 0;
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
        if (*p++ != ']') return 0;
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
        return *p == '\0';
    }
    case PC_TX_SENTINEL_FALSE:
        return v->type == PC_TX_T_BOOL && (streq(v->value, "false") || streq(v->value, "0"));
    case PC_TX_SENTINEL_INTEGER: {
        char *end = NULL;
        long n;
        if (v->type != PC_TX_T_NUMBER) return 0;
        errno = 0;
        n = strtol(v->value, &end, 10);
        return errno == 0 && end != v->value && *end == '\0' && n == pr->sentinel_integer;
    }
    default:
        return 0;
    }
}

/* RC584 WO-01B: THE rule.  The gateway's schema resolver (PCCapabilityRegistry) and the adapter's sentinel stripper call
 * pc_tx_presented_value_is_sentinel directly, so "this value is the declared sentinel" has exactly one definition. */
static int value_is_sentinel(const pc_tx_capability *cap, const char *path, const pc_tx_value *v)
{
    if (cap == NULL || path == NULL || v == NULL || v->value == NULL) return 0;
    return pc_tx_presented_value_is_sentinel(presentation_of(cap, path), v);
}

/* present and not the declared sentinel of its path */
static int supplied(const pc_tx_capability *cap, const char *path, const pc_tx_value *v)
{
    return present(v) && !value_is_sentinel(cap, path, v);
}


/* G5C16 R6 (mechanisms §2.2): a STRING value must be UTF-8 encodable (no NUL-less invalid sequence, no lone surrogate). */
static int utf8_valid(const char *s)
{
    const unsigned char *p = (const unsigned char *)s;
    if (s == NULL) return 0;
    while (*p != 0) {
        unsigned c = *p, n, k;
        unsigned long cp;
        if (c < 0x80) { p++; continue; }
        if (c >= 0xC2 && c <= 0xDF) { n = 1; cp = c & 0x1F; }
        else if (c >= 0xE0 && c <= 0xEF) { n = 2; cp = c & 0x0F; }
        else if (c >= 0xF0 && c <= 0xF4) { n = 3; cp = c & 0x07; }
        else return 0;
        for (k = 1; k <= n; k++) {
            if ((p[k] & 0xC0) != 0x80) return 0;
            cp = (cp << 6) | (p[k] & 0x3F);
        }
        if ((n == 2 && cp < 0x800) || (n == 3 && (cp < 0x10000 || cp > 0x10FFFF)) || (cp >= 0xD800 && cp <= 0xDFFF)) return 0;
        p += n + 1;
    }
    return 1;
}

void pc_tx_note_breadth_reference(pc_tx_input *input, unsigned int path, pc_tx_type type, const char *value)
{
    unsigned char defect;
    if (input==NULL || path>=3U || input->breadth_reference_defect[path]!=0U) return;
    defect=(type!=PC_TX_T_STRING ? 1U : !utf8_valid(value) ? 2U : text_is_blank(value) ? 3U : 0U);
    input->breadth_reference_defect[path]=defect;
}

/* These two owner paths historically uppercase their submitted enum before
 * deciding it. Preserve ASCII spelling equivalence while enforcing the
 * declared vocabulary at admission. */
static int breadth_ascii_enum_equal(const char *a, const char *b)
{
    if (a==NULL || b==NULL) return 0;
    while (*a && *b) {
        unsigned char x=(unsigned char)*a++, y=(unsigned char)*b++;
        if (x>='a' && x<='z') x=(unsigned char)(x-'a'+'A');
        if (y>='a' && y<='z') y=(unsigned char)(y-'a'+'A');
        if (x!=y) return 0;
    }
    return *a=='\0' && *b=='\0';
}

void pc_tx_note_acquisition_classification(pc_tx_input *input, const pc_tx_field_spec *field,
                                           const pc_tx_field_presentation *presentation, const pc_tx_value *value)
{
    int i;
    if (input==NULL || field==NULL || field->enum_values==NULL || value==NULL || value->type!=PC_TX_T_STRING || !utf8_valid(value->value)) return;
    if (presentation!=NULL && pc_tx_presented_value_is_sentinel(presentation,value)) return;
    for (i=0;field->enum_values[i]!=NULL;i++) if (breadth_ascii_enum_equal(field->enum_values[i],value->value)) return;
    input->acquisition_classification_bad=1U;
}

/* RC579.10 D6: where an undeclared key belongs, derived from the capability's own declared field table (never hard-coded): the
 * declared field whose last path segment equals the key's last segment, when EXACTLY ONE declared field of any depth carries that
 * name (array-element rows count towards the ambiguity) and that field is not an array-element row.  Anything else - no such
 * name, several, or an array-element key - leaves `out` empty: the hint is never a guess.  Task 26: a flat
 * `acquisition.human_acquisition_disposition` came back UNKNOWN_FIELD with expected "" although the schema declares that name at
 * exactly one place, `acquisition.channel_review.human_acquisition_disposition`. */
static void unknown_field_relocation(const pc_tx_capability *cap, const char *key, char *out, size_t outcap)
{
    const char *leaf = strrchr(key, '.');
    int j, found = -1, count = 0;
    out[0] = '\0';
    leaf = (leaf != NULL) ? leaf + 1 : key;
    if (leaf[0] == '\0' || strstr(key, "[]") != NULL) return;
    for (j = 0; j < cap->field_count; j++) {
        const char *fp = cap->fields[j].path;
        const char *fl = strrchr(fp, '.');
        fl = (fl != NULL) ? fl + 1 : fp;
        if (streq(fl, leaf) && !streq(fp, key)) { count++; found = j; }
    }
    if (count == 1 && strstr(cap->fields[found].path, "[]") == NULL) scpy(out, outcap, cap->fields[found].path);
}

/* C02 §5: one complete, sorted deficiency set. Never first-error. */
/* RC584 WO-10 (FAM-10, ruling P-4; I-10.1): a number outside the [minimum, maximum] the schema shows the model is refused with the
 * existing RANGE deficiency, never substituted by an owner.  A value equal to the field's declared sentinel is admissible whatever the
 * range (checked by the caller).  Integer-looking text is compared exactly (an overflowing integer is out of range); anything else
 * (fractions, exponents) is compared as a double.  Text that parses as no number is not judged here (the owner / type check decide). */
static int number_out_of_range(const pc_tx_field_presentation *pr, const char *text)
{
    char *end = NULL;
    if (pr == NULL || !pr->has_range || text == NULL || text[0] == '\0') return 0;
    if (strpbrk(text, ".eE") == NULL) {
        long long n;
        errno = 0;
        n = strtoll(text, &end, 10);
        if (end == text || *end != '\0') return 0;
        if (errno == ERANGE) return 1;
        return n < pr->minimum || n > pr->maximum;
    } else {
        double d;
        errno = 0;
        d = strtod(text, &end);
        if (end == text || *end != '\0') return 0;
        return d < (double)pr->minimum || d > (double)pr->maximum;
    }
}

static void range_def(pc_tx_envelope *env, const char *path, const pc_tx_field_presentation *pr)
{
    char expected[PC_TX_TEXT], allowed[PC_TX_TEXT];
    snprintf(expected, sizeof expected, "number from %lld to %lld", pr->minimum, pr->maximum);
    snprintf(allowed, sizeof allowed, "%lld..%lld", pr->minimum, pr->maximum);
    env_def(env, PC_TX_DEF_RANGE, path, expected, allowed);
}

static void validate_static(const pc_tx_capability *cap, const pc_tx_input *in, pc_tx_envelope *env)
{
    int i, j;
    /* G5C16 R6 (mechanisms §2.2.5): the adapter could not represent the call; never a silent pass */
    if (in != NULL) {
        if (in->numeric_issue_unrepresented)
            env_def(env,in->numeric_issue_unrepresented==2 ? PC_TX_DEF_RANGE : PC_TX_DEF_TYPE,"<integer argument>","declared integer","");
        if (in->overflow_top_level) env_def(env, PC_TX_DEF_UNKNOWN_FIELD, "<arguments>", "at most " PC_TX_STR(PC_TX_MAX_INPUT) " declared fields", "");
        else if (in->overflow_name) env_def(env, PC_TX_DEF_UNKNOWN_FIELD, "<arguments>", "field name shorter than 96 bytes", "");
        else if (in->overflow_nested) env_def(env, PC_TX_DEF_UNKNOWN_FIELD, "<arguments>", "at most 96 nested fields", "");
        else if (in->overflow_elements)
            env_def(env, PC_TX_DEF_UNKNOWN_FIELD, "<arguments>", "at most " PC_TX_MAX_ELEMENTS_TEXT " array element values", "");
    }
    for (i = 0; i < cap->field_count; i++) {
        const pc_tx_field_spec *f = &cap->fields[i];
        const pc_tx_value *v = input_get(in, f->path);
        const pc_tx_field_presentation *pr;
        if (strstr(f->path, "[]") != NULL) continue;   /* structural; elements are checked below (G5C16 R6) */
        if (parent_deficient(env, f->path)) continue;
        pr = presentation_of(cap, f->path);
        /* A supplied JSON null is not omission for a non-nullable optional
         * schema field. Admitting it leaves an NSNull in the original call
         * while the transaction treats the field as absent. */
        if (v != NULL && v->type == PC_TX_T_NULL) {
            env_def(env, PC_TX_DEF_TYPE, f->path, type_name(f->type), "");
            continue;
        }
        /* CC-5: only omission of a declared empty-string sentinel is
         * equivalent to the already-supported blank sentinel. */
        if ((v == NULL || v->type == PC_TX_T_ABSENT) && f->required &&
            pr != NULL && pr->sentinel == PC_TX_SENTINEL_EMPTY_STRING) continue;
        if (!present(v) || (f->type == PC_TX_T_STRING && v->type == PC_TX_T_STRING &&
                            v->value != NULL && text_is_blank(v->value) && f->required &&   /* RC584 WO-01B: whitespace-only == "" */
                            
                            !(pr != NULL && pr->sentinel == PC_TX_SENTINEL_EMPTY_STRING))) {   /* RD-4: declared sentinel */
            if (f->required && !ancestor_object_absent(cap, in, f->path)) {
                /* RC579.3: a required field that has a declared sentinel names it (it is the value that means "not answered in
                 * this call"); 24 of Task 9's 59 acquisition calls were INPUT_INVALID for sentinel fields the model left out. */
                char hint[32];
                hint[0] = '\0';
                if (pr != NULL && pr->sentinel == PC_TX_SENTINEL_EMPTY_STRING) strcpy(hint, "\"\"");
                else if (pr != NULL && pr->sentinel == PC_TX_SENTINEL_EMPTY_ARRAY) strcpy(hint, "[]");
                else if (pr != NULL && pr->sentinel == PC_TX_SENTINEL_FALSE) strcpy(hint, "false");
                else if (pr != NULL && pr->sentinel == PC_TX_SENTINEL_INTEGER) sprintf(hint, "%ld", pr->sentinel_integer);
                env_def(env, PC_TX_DEF_MISSING, f->path, type_name(f->type), hint);
            }
            continue;
        }
        if (v->type != f->type) {
            env_def(env, PC_TX_DEF_TYPE, f->path, type_name(f->type), "");
            continue;
        }
        if (v->type==PC_TX_T_NUMBER && v->numeric_issue!=0) {
            if (v->numeric_issue==2 && pr!=NULL && pr->has_range) range_def(env,f->path,pr);
            else env_def(env,v->numeric_issue==2 ? PC_TX_DEF_RANGE : PC_TX_DEF_TYPE,f->path,
                         v->numeric_issue==2 ? "integer in supported range" : "integer","");
            continue;
        }
        if (v->type == PC_TX_T_STRING && !utf8_valid(v->value)) {   /* G5C16 R6: UTF-8 encodability */
            env_def(env, PC_TX_DEF_TYPE, f->path, "UTF-8 encodable string", "");
            continue;
        }
        if (v->type == PC_TX_T_NUMBER && pr != NULL && pr->has_range && !value_is_sentinel(cap, f->path, v) &&
            number_out_of_range(pr, v->value)) {
            range_def(env, f->path, pr);
            continue;
        }
        if (f->enum_values != NULL) {
            int ok = 0;
            for (j = 0; f->enum_values[j] != NULL; j++) if (streq(f->enum_values[j], v->value)) ok = 1;
            /* RC584 WO-01 (FAM-1, latent class): a value equal to the field's declared sentinel is the strict-schema encoding of "not
             * answered" (value_is_sentinel above: the one predicate), never an enum violation; an enum need not list it. */
            if (!ok && !value_is_sentinel(cap, f->path, v)) {
                char allowed[PC_TX_TEXT];
                join_values(f->enum_values, allowed, sizeof(allowed));
                env_def(env, PC_TX_DEF_ENUM, f->path, "enum", allowed);
            }
        }
    }
    /* G5C16 R6 (mechanisms §2.4, amend-contract §2.4): array element typing.  "a[]" elements are checked against the
     * presentation `items`; "a[].b" values against the child row of the same path. */
    for (i = 0; in != NULL && i < in->element_count && i < PC_TX_MAX_ELEMENTS; i++) {
        const pc_tx_value *el = &in->elements[i];
        pc_tx_type want = PC_TX_T_ABSENT;
        size_t n = strlen(el->path);
        if (parent_deficient(env, el->path)) continue;
        if (n >= 2 && streq(el->path + n - 2, "[]")) {
            char arr[PC_TX_NAME];
            const pc_tx_field_presentation *pr;
            scpy(arr, sizeof arr, el->path);
            arr[n - 2] = '\0';
            if (has_def_on(env, arr)) continue;
            pr = presentation_of(cap, arr);
            if (pr != NULL) want = pr->items;
            if (want == PC_TX_T_ABSENT) {   /* RC584 WO-15: an array whose elements have declared "a[].b" children is an array of objects */
                size_t an = strlen(arr);
                for (j = 0; j < cap->field_count; j++)
                    if (strncmp(cap->fields[j].path, arr, an) == 0 && strncmp(cap->fields[j].path + an, "[].", 3) == 0) { want = PC_TX_T_OBJECT; break; }
            }
        } else {
            for (j = 0; j < cap->field_count; j++)
                if (streq(cap->fields[j].path, el->path)) { want = cap->fields[j].type; break; }
        }
        if (want == PC_TX_T_ABSENT) continue;   /* undeclared element type: the owner's own checks */
        if (el->type == PC_TX_T_ABSENT && streq(el->path, "evidence_gaps[].resolution_basis.rationale")) {
            env_def(env, PC_TX_DEF_MISSING, el->path, type_name(want), "");
        } else if (el->type == PC_TX_T_ABSENT || el->type == PC_TX_T_NULL || el->type != want) {
            char shown[PC_TX_NAME + 16];
            snprintf(shown, sizeof shown, "%s", el->path);
            if (el->index_plus1 > 0 && n >= 2) snprintf(shown + n - 2, sizeof shown - (n - 2), "[%d]", el->index_plus1 - 1);   /* a[] -> a[<i>] */
            env_def(env, PC_TX_DEF_TYPE, shown, type_name(want), "");
        } else if (el->type==PC_TX_T_NUMBER && el->numeric_issue!=0) {
            const pc_tx_field_presentation *epr=presentation_of(cap,el->path);
            if (el->numeric_issue==2 && epr!=NULL && epr->has_range) range_def(env,el->path,epr);
            else env_def(env,el->numeric_issue==2 ? PC_TX_DEF_RANGE : PC_TX_DEF_TYPE,el->path,
                         el->numeric_issue==2 ? "integer in supported range" : "integer","");
        } else if (el->type == PC_TX_T_STRING && !utf8_valid(el->value)) {
            env_def(env, PC_TX_DEF_TYPE, el->path, "UTF-8 encodable string", "");
        } else if (el->type == PC_TX_T_STRING &&
                   streq(el->path, "open_question_delta.dispositions[].disposition")) {
            /* This declared child enum is projected by the existing
             * object-array builder. Apply their own declared sentinel too. */
            const pc_tx_field_spec *ef = NULL;
            const pc_tx_field_presentation *epr = presentation_of(cap, el->path);
            int ok = 0;
            for (j = 0; j < cap->field_count; j++) if (streq(cap->fields[j].path, el->path)) { ef = &cap->fields[j]; break; }
            if (ef != NULL && ef->enum_values != NULL) {
                for (j = 0; ef->enum_values[j] != NULL; j++) if (breadth_ascii_enum_equal(ef->enum_values[j], el->value)) ok = 1;
                if (!ok && !(epr != NULL && pc_tx_presented_value_is_sentinel(epr, el))) {
                    char allowed[PC_TX_TEXT];
                    join_values(ef->enum_values, allowed, sizeof(allowed));
                    env_def(env, PC_TX_DEF_ENUM, el->path, "enum", allowed);
                }
            }
        } else if (el->type == PC_TX_T_NUMBER) {
            /* RC584 WO-10: an "a[].b" number carries the bounds of its own presentation row; a bare "a[]" element has none (has_range is
             * a property of a named row), so only the named child rows are judged. */
            const pc_tx_field_presentation *epr = presentation_of(cap, el->path);
            if (epr != NULL && epr->has_range && !pc_tx_presented_value_is_sentinel(epr, el) && number_out_of_range(epr, el->value))
                range_def(env, el->path, epr);   /* a value equal to the row's declared sentinel is "not answered", whatever the range (as for a top-level field) */
        }
    }
    if (in != NULL && in->acquisition_classification_bad &&
        !parent_deficient(env,"evidence_items[].classification") && !has_def_on(env,"evidence_items[].classification")) {
        const char *path="evidence_items[].classification";
        for (j=0;j<cap->field_count;j++) if (streq(cap->fields[j].path,path) && cap->fields[j].enum_values!=NULL) {
            char allowed[PC_TX_TEXT]; join_values(cap->fields[j].enum_values,allowed,sizeof(allowed));
            env_def(env,PC_TX_DEF_ENUM,path,"enum",allowed); break;
        }
    }
    if (in != NULL) {
        static const char *const paths[3]={"source_coverage[].evidence_refs[]", "evidence_gaps[].evidence_refs[]", "evidence_gaps[].resolution_basis.evidence_refs[]"};
        for (i=0;i<3;i++) {
            unsigned char defect=in->breadth_reference_defect[i];
            char parent[PC_TX_NAME]; size_t n=strlen(paths[i]);
            scpy(parent,sizeof(parent),paths[i]); parent[n-2U]='\0';
            if (defect==0U || parent_deficient(env,paths[i]) || has_def_on(env,parent)) continue;
            env_def(env, defect==3U ? PC_TX_DEF_MISSING : PC_TX_DEF_TYPE, paths[i],
                defect==3U ? "nonblank evidence reference" : defect==2U ? "UTF-8 encodable string" : "string", "");
        }
    }
    /* Rev5 closure (Haiku F1-001): a REQUIRED child "a[].b" of an object array is required in every object element of "a" (the same
     * rule as a required top-level field, applied per element; ancestor_object_absent leaves element rows to this check).  The
     * adapter emits one indexed "a[]" row per element and one "a[].b" row per element that carries b, so fewer "a[].b" rows than
     * object elements means an element omits it.  An absent array has no elements (nothing is missing); a mistyped element is
     * already a TYPE deficiency at a[<i>] and is not counted. */
    for (i = 0; in != NULL && !in->overflow_elements && i < cap->field_count; i++) {
        const pc_tx_field_spec *f = &cap->fields[i];
        const char *mark = strstr(f->path, "[].");
        char arr[PC_TX_NAME], row[PC_TX_NAME + 2];
        size_t an;
        int objects = 0, children = 0;
        /* Only a DIRECT child "a[].b" is checked: the adapter does not collect "a[].x.b" rows, and "required" there is relative to the
         * (possibly optional) object "x", which an element may omit (Rev5 closure merge review: the first version demanded every
         * required grandchild in every element and refused the largest schema-valid call, test_g5c16_element_capacity E2/E2'). */
        if (!f->required || mark == NULL || strchr(mark + 3, '.') != NULL || strstr(mark + 3, "[]") != NULL) continue;
        an = (size_t)(mark - f->path);
        if (an == 0U || an + 3U > sizeof arr) continue;
        memcpy(arr, f->path, an);
        arr[an] = '\0';
        snprintf(row, sizeof row, "%s[]", arr);
        if (has_def_on(env, arr) || parent_deficient(env, arr) || has_def_on(env, f->path)) continue;
        for (j = 0; j < in->element_count && j < PC_TX_MAX_ELEMENTS; j++) {
            if (in->elements[j].index_plus1 > 0 && in->elements[j].type == PC_TX_T_OBJECT && streq(in->elements[j].path, row)) objects++;
            else if (streq(in->elements[j].path, f->path)) children++;
        }
        if (children < objects) {
            const pc_tx_field_presentation *pr = presentation_of(cap, f->path);
            char hint[32];
            /* CC-5: omitted empty-string sentinel children are unanswered. */
            if (pr != NULL && pr->sentinel == PC_TX_SENTINEL_EMPTY_STRING) continue;
            hint[0] = '\0';
            if (pr != NULL && pr->sentinel == PC_TX_SENTINEL_EMPTY_STRING) strcpy(hint, "\"\"");
            else if (pr != NULL && pr->sentinel == PC_TX_SENTINEL_EMPTY_ARRAY) strcpy(hint, "[]");
            else if (pr != NULL && pr->sentinel == PC_TX_SENTINEL_FALSE) strcpy(hint, "false");
            else if (pr != NULL && pr->sentinel == PC_TX_SENTINEL_INTEGER) sprintf(hint, "%ld", pr->sentinel_integer);
            env_def(env, PC_TX_DEF_MISSING, f->path, type_name(f->type), hint);
        }
    }
    /* nested keys under objects whose children are declared (closed objects) */
    for (i = 0; in != NULL && i < in->nested_count; i++) {
        const char *p = in->nested[i];
        const char *dot = strrchr(p, '.');
        size_t plen;
        int closed = 0, declared = 0;
        if (dot == NULL) continue;
        plen = (size_t)(dot - p);
        {   /* G5C16 PD-13 (amend-contract §2.3 rule 9 amendment): an object whose presentation row is open_object has typed
             * children AND additionalProperties:true (G5C15 open-object semantics): an undeclared key is not unknown. */
            char parent_path[PC_TX_NAME];
            const pc_tx_field_presentation *ppr;
            size_t pn = plen;
            if (pn >= sizeof parent_path) continue;
            memcpy(parent_path, p, pn);
            parent_path[pn] = '\0';
            if (pn >= 2U && parent_path[pn - 2U] == '[' && parent_path[pn - 1U] == ']') parent_path[pn - 2U] = '\0';
            ppr = presentation_of(cap, parent_path);
            if (ppr != NULL && ppr->open_object) continue;
        }
        for (j = 0; j < cap->field_count; j++) {
            const char *fp = cap->fields[j].path;
            if (strncmp(fp, p, plen) == 0 && fp[plen] == '.') closed = 1;
            if (streq(fp, p)) declared = 1;
        }
        if (closed && !declared) {
            char relocated[PC_TX_NAME];
            unknown_field_relocation(cap, p, relocated, sizeof relocated);   /* RC579.10 D6 */
            env_def(env, PC_TX_DEF_UNKNOWN_FIELD, p, relocated, "");
        }
    }
    for (i = 0; in != NULL && i < in->top_level_count; i++) {
        const char *key = in->top_level[i];
        int known = streq(key, cap->host_id_field);
        for (j = 0; !known && j < cap->field_count; j++) {
            size_t n = strlen(key);
            const char *p = cap->fields[j].path;
            if (strncmp(p, key, n) == 0 && (p[n] == '\0' || p[n] == '.')) known = 1;
        }
        if (!known) {
            char relocated[PC_TX_NAME];
            unknown_field_relocation(cap, key, relocated, sizeof relocated);   /* RC579.10 D6 */
            env_def(env, PC_TX_DEF_UNKNOWN_FIELD, key, relocated, "");
        }
    }
    env_sort_defs(env);
}

/* canonical identity key over present-and-valid identity fields */
static char *identity_key(const pc_tx_capability *cap, const pc_tx_input *in,
                          const pc_tx_envelope *env, int partial)
{
    sbuf b = {0, 0, 0, 0};
    int i;
    sb_add(&b, "");
    for (i = 0; i < cap->field_count; i++) {
        const pc_tx_field_spec *f = &cap->fields[i];
        const pc_tx_value *v;
        if (f->cls != PC_TX_FIELD_IDENTITY) continue;
        v = input_get(in, f->path);
        if (partial && (!supplied(cap, f->path, v) || has_def_on(env, f->path))) continue;   /* PD-11: sentinel = absent */
        sb_add(&b, f->path); sb_add(&b, "=");
        sb_enc(&b, supplied(cap, f->path, v) ? v->value : "");
        sb_add(&b, "\n");
    }
    return b.p;
}

/* Reconstruct the journaled identity with the same field/presentation rules
 * used for a fresh invocation. A damaged index key is not proof of absence. */
static char *identity_key_from_txn(const pc_tx_capability *cap, const pc_tx_txn *t)
{
    sbuf b={0,0,0,0}; int i; sb_add(&b,"");
    for (i=0;i<cap->field_count;i++) {
        const pc_tx_field_spec *f=&cap->fields[i]; const pc_tx_value *v;
        if (f->cls!=PC_TX_FIELD_IDENTITY) continue;
        v=txn_get(t,f->path); sb_add(&b,f->path); sb_add(&b,"=");
        sb_enc(&b,supplied(cap,f->path,v)?v->value:""); sb_add(&b,"\n");
    }
    if (b.oom) { free(b.p); return NULL; }
    return b.p;
}

/* Does key `a` conflict with key `b`? (same path, different value) */
static int keys_conflict(const char *a, const char *b)
{
    const char *p = a;
    while (p != NULL && *p != '\0') {
        const char *eol = strchr(p, '\n');
        const char *eq = strchr(p, '=');
        size_t plen, vlen;
        const char *q = b;
        if (eol == NULL || eq == NULL || eq > eol) break;
        plen = (size_t)(eq - p);
        vlen = (size_t)(eol - eq - 1);
        while (q != NULL && *q != '\0') {
            const char *qe = strchr(q, '\n');
            const char *qq = strchr(q, '=');
            if (qe == NULL || qq == NULL || qq > qe) break;
            if ((size_t)(qq - q) == plen && strncmp(p, q, plen) == 0) {
                if ((size_t)(qe - qq - 1) != vlen || strncmp(eq + 1, qq + 1, vlen) != 0) return 1;
            }
            q = qe + 1;
        }
        p = eol + 1;
    }
    return 0;
}

/* fields whose values distinguish contexts (present in some, differing or absent in others) */
static void distinguishing_fields(const pc_tx_capability *cap, pc_tx_obligation **ctx, int n,
                                  char *out, size_t cap_out)
{
    int i, j;
    out[0] = '\0';
    for (i = 0; i < cap->field_count; i++) {
        const pc_tx_field_spec *f = &cap->fields[i];
        char needle[PC_TX_NAME + 2];
        const char *first = NULL;
        int differs = 0;
        if (f->cls != PC_TX_FIELD_IDENTITY) continue;
        sprintf(needle, "%.*s=", PC_TX_NAME - 1, f->path);
        for (j = 0; j < n; j++) {
            const char *hit = strstr(ctx[j]->partial_key, needle);
            const char *val = (hit != NULL ? hit + strlen(needle) : "");
            if (j == 0) first = val;
            else if (hit == NULL || first == NULL ||
                     strcspn(val, "\n") != strcspn(first, "\n") ||
                     strncmp(val, first, strcspn(val, "\n")) != 0) differs = 1;
            if (hit == NULL) differs = 1;
        }
        if (differs) {
            if (out[0] != '\0') strncat(out, "|", cap_out - strlen(out) - 1);
            strncat(out, f->path, cap_out - strlen(out) - 1);
        }
    }
}

/* ================================================================== */
/* obligations                                                         */
/* ================================================================== */

static pc_tx_obligation *obl_find(pc_tx_engine *e, const char *id)
{
    int i;
    for (i = 0; i < e->nobls; i++) if (streq(e->obls[i]->obligation_id, id)) return e->obls[i];
    return NULL;
}

static pc_tx_txn *txn_find(pc_tx_engine *e, const char *id)
{
    int i;
    for (i = 0; i < e->ntxns; i++) if (streq(e->txns[i]->transaction_id, id)) return e->txns[i];
    return NULL;
}

static pc_tx_predicate_result builtin_predicate(pc_tx_engine *e, const pc_tx_obligation *o)
{
    char txid[PC_TX_NAME];
    const char *hash;
    pc_tx_txn *t;
    pc_tx_settlement settlement;
    int step;
    if (streq(o->obligation_class, "INPUT_CORRECTION") ||
        streq(o->obligation_class, PC_TX_CLASS_DIRECT_MODEL))
        return PC_TX_PRED_NOT_HOLDS;   /* closed only by binding success or abandonment (§5.1) */
    hash = strchr(o->target, '#');
    if (hash == NULL) return PC_TX_PRED_MOOT;
    scpy(txid, sizeof(txid), o->target);
    txid[hash - o->target] = '\0';
    t = txn_find(e, txid);
    if (t == NULL) return PC_TX_PRED_MOOT;
    if (!pc_tx_read_settlement(t, pc_tx_find_capability(e, t->capability_name), &settlement))
        return PC_TX_PRED_NOT_HOLDS;
    if (settlement.status == PC_TX_SETTLEMENT_SUPERSEDED) return PC_TX_PRED_MOOT;
    step = atoi(hash + 1);
    if (streq(o->obligation_class, "MODEL_DECISION")) {
        if (step < 0 || step >= PC_TX_MAX_STEPS) return PC_TX_PRED_MOOT;
        return (t->steps[step].state == PC_TX_STEP_APPLIED || settlement.status == PC_TX_SETTLEMENT_FINISHED)
            ? PC_TX_PRED_HOLDS : PC_TX_PRED_NOT_HOLDS;
    }
    if (streq(o->obligation_class, "AMENDMENT_DECISION"))
        return (settlement.status == PC_TX_SETTLEMENT_FINISHED ? PC_TX_PRED_MOOT : PC_TX_PRED_NOT_HOLDS);
    return PC_TX_PRED_NOT_HOLDS;
}

static pc_tx_predicate_result evaluate(pc_tx_engine *e, const pc_tx_obligation *o)
{
    pc_tx_class_row *row = class_find(e, o->obligation_class);
    if (row == NULL) return PC_TX_PRED_NOT_HOLDS;
    if (o->provider == PC_TX_PROV_TRANSACTION_VALIDATOR) return builtin_predicate(e, o);
    if (o->provider < 0 || o->provider >= PC_TX_PROV_COUNT || e->providers[o->provider] == NULL)
        return PC_TX_PRED_NOT_HOLDS;
    return e->providers[o->provider](e->provider_users[o->provider], o);   /* never reinterpreted */
}

/* G5C13 R2: the obligation's ROUTE.  Before G5C13 only the direct route set `refusing`, so the engine used
 * refusing[0] != '\0' as "opened by the direct route".  Step-route obligations now carry `refusing` for
 * BINDING only; their lifetime (predicate, abandonment, pruning, re-assertion) stays the step route's.
 * opened_by "DIRECT" is the durable stamp direct_open has always written. */
static int obl_direct_origin(const pc_tx_obligation *o)
{
    return o != NULL && o->refusing[0] != '\0' && streq(o->opened_by, "DIRECT");
}

int pc_tx_direct_obligation_call_bound(const pc_tx_obligation *o)
{
    const char *only;
    if (!obl_direct_origin(o) || o->satisfier_count != 1) return 0;
    only = PCCanonicalCapabilityAuthorityNameAt(o->satisfier_indices[0]);
    return only != NULL && streq(only, o->refusing);
}

/* G5C14b D-06: the owner's answer for one state-bound direct obligation (UNKNOWN when no owner is registered). */
static pc_tx_direct_currency direct_owner_currency(pc_tx_engine *e, const pc_tx_obligation *o)
{
    if (e->direct_currency == NULL || !obl_direct_origin(o) || pc_tx_direct_obligation_call_bound(o)) return PC_TX_DIRECT_CURRENCY_UNKNOWN;
    return e->direct_currency(e->direct_currency_user, o);
}

static pc_tx_predicate_result specialist_owner_result_predicate(void *user, const pc_tx_obligation *o)
{
    pc_tx_engine *e=(pc_tx_engine *)user;
    const char *hash;
    char txid[PC_TX_NAME];
    pc_tx_txn *t;
    int step;
    if (o == NULL || e == NULL) return PC_TX_PRED_NOT_HOLDS;
    if (obl_direct_origin(o)) {
        return o->direct_predicate_holds ? PC_TX_PRED_HOLDS : PC_TX_PRED_NOT_HOLDS;
    }
    /* Journaled specialist refusal: owner success is represented by the exact
     * transaction step becoming APPLIED; supersession makes the requirement moot. */
    hash=strchr(o->target,'#');
    if (hash == NULL) return PC_TX_PRED_NOT_HOLDS;
    scpy(txid,sizeof(txid),o->target); txid[hash-o->target]='\0';
    t=txn_find(e,txid);
    if (t == NULL || t->state == PC_TX_TXN_SUPERSEDED) return PC_TX_PRED_MOOT;
    step=atoi(hash+1);
    if (step>=0 && step<PC_TX_MAX_STEPS && t->steps[step].state==PC_TX_STEP_APPLIED) return PC_TX_PRED_HOLDS;
    return PC_TX_PRED_NOT_HOLDS;
}

/* OF-C12-N6: a state change and its J10 event are one act. When this call's envelope cannot carry the event the
 * obligation stays OPEN (truthfully reported) and closes at the next reconciliation. */
static void obl_close(pc_tx_engine *e, pc_tx_obligation *o, pc_tx_obl_state state,
                      const char *reason, const char *closed_by, pc_tx_envelope *env)
{
    char fp[32];
    /* Rev5 closure (Haiku B3-005): the closure is durable state and always happens; a full envelope only loses the J10 event,
     * which env_event reports as ENVELOPE_EVENT_CAPACITY (before, the obligation silently stayed OPEN). */
    o->state = state;
    scpy(o->close_reason, sizeof(o->close_reason), reason);
    scpy(o->closed_by, sizeof(o->closed_by), closed_by);
    sprintf(fp, "decision:%lu", e->decision_counter);
    o->closed_decision = e->decision_counter;
    scpy(o->scope_fingerprints_at_close, sizeof(o->scope_fingerprints_at_close), fp);
    persist_obl(e, o);
    env_event(env, state == PC_TX_OBL_SATISFIED ? PC_TX_EVT_SATISFIED : PC_TX_EVT_INVALIDATED, o);
}

/* G5C14a R-D6 (D-06): DEFERRED is a lifetime state of a direct-origin obligation, not a closure: no J10 event, nothing in the
 * record but the state changes (identity, refusing capability, satisfiers, canonical target, predicate and age are kept). */
static void obl_defer(pc_tx_engine *e, pc_tx_obligation *o)
{
    if (o == NULL || o->state != PC_TX_OBL_OPEN || !obl_direct_origin(o)) return;
    o->state = PC_TX_OBL_DEFERRED;
    persist_obl(e, o);
}

/* G5C14a R-D6: the model addressed a DEFERRED obligation (a binding call, or the same refusal reasserted): the SAME obligation
 * is OPEN again.  Not a new opening: no OPENED event (J10 exactly once per identity lifetime). */
static void obl_reactivate(pc_tx_engine *e, pc_tx_obligation *o)
{
    if (o == NULL || o->state != PC_TX_OBL_DEFERRED) return;
    o->state = PC_TX_OBL_OPEN;
    o->last_addressed_decision = e->decision_counter;
    persist_obl(e, o);
}

/* G5C14a R-D6: the ledger bound.  DEFERRED obligations are never pruned, so when the ledger is full the oldest DEFERRED one
 * (least recently addressed; lowest index on a tie) is retired INVALIDATED (J10 event in this envelope).  Fires only where the
 * parent reported OBLIGATION_LEDGER_FULL; never on elapsed decisions alone.  Returns 1 if a slot was retired. */
static int reclaim_deferred_capacity(pc_tx_engine *e, pc_tx_envelope *env)
{
    int i, oldest = -1;
    for (i = 0; i < e->nobls; i++)
        if (e->obls[i]->state == PC_TX_OBL_DEFERRED &&
            (oldest < 0 || e->obls[i]->last_addressed_decision < e->obls[oldest]->last_addressed_decision)) oldest = i;
    if (oldest < 0) return 0;
    obl_close(e, e->obls[oldest], PC_TX_OBL_INVALIDATED, "DEFERRED_CAPACITY_RECLAIMED", "LEDGER_CAPACITY", env);
    if (e->obls[oldest]->state != PC_TX_OBL_INVALIDATED) return 0;   /* envelope full: nothing changed */
    /* the closure event is in this envelope; the slot is needed now, so the record is retired at once (as pruning would) */
    if (pc_ln_remove_record(e->lineage, PC_TX_DIR_OBL, e->obls[oldest]->obligation_id) != PC_LN_OK) { e->io_failed = 1; return 0; }
    obl_free(e->obls[oldest]);
    e->obls[oldest] = e->obls[--e->nobls];
    return 1;
}

static void prune_closed_obligations(pc_tx_engine *e, pc_tx_envelope *env);   /* G5C16 C3 */
static int obligation_owner_terminal(pc_tx_engine *e, const pc_tx_obligation *o, char *why, size_t whycap);   /* RC578 PD-2 */
/* G5C16 R7 (mechanisms §3.2, amend-contract §10 capacity injection): the effective capacities.  Release: the compiled value. */
static int obl_capacity(void)
{
    return (int)PC_FAULT_CAPACITY("G5C16.CAP.C02_OBLIGATION_LEDGER", PC_TX_MAX_OBLIGATIONS);
}
static int txn_capacity(void)
{
    return (int)PC_FAULT_CAPACITY("G5C16.CAP.C02_TRANSACTION_JOURNAL", PC_TX_MAX_TXNS);
}

/* G5C16 R7: the RESOURCE_BOUND identifying record of the C02 obligation ledger (mechanisms §3.4 "The identifying record"). */
static void ledger_resource_bound(pc_tx_engine *e, pc_tx_envelope *env, const char *capability)
{
    int i, nopen = 0, ndef = 0, nclosed = 0, nblocked = 0, ntxo = 0, cap = obl_capacity();
    char rec[900];
    for (i = 0; i < e->nobls; i++) {
        const pc_tx_obligation *o = e->obls[i];
        if (o->state == PC_TX_OBL_OPEN) nopen++;
        else if (o->state == PC_TX_OBL_DEFERRED) ndef++;
        else {
            char why[40];
            nclosed++;
            /* RC578 PD-2: a closed record is held by its owner only while that owner is not terminal (obligation_owner_terminal
             * != 1).  A record whose owner is terminal is retained for two accepted decisions and then pruned automatically. */
            why[0] = '\0';
            if (obligation_owner_terminal(e, o, why, sizeof why) != 1) nblocked++;
        }
        if (!obl_direct_origin(o) && !streq(o->obligation_class, "INPUT_CORRECTION")) ntxo++;
    }
    /* C02 owns the recovery classification.  Resume may reconcile and continue current work, but an OPEN obligation is never
     * expired by that event.  A DEFERRED direct obligation is reclaimed by the next admission that can record the reclaim.
     * A closed record whose owner is not terminal waits for that owner.  Otherwise it is retained for two accepted model
     * decisions and removed automatically, with no owner action.  Prune runs before this classification, so no closed
     * record here is already eligible. */
    const char *recovery = ndef > 0 ? "RETRY_RECLAIMS_DEFERRED"
        : (nblocked > 0 ? "OWNER_TERMINAL_PRUNE_REQUIRED"
        : (nclosed > 0 ? "CLOSED_RETENTION_PENDING" : "OWNER_PROGRESS_REQUIRED"));
    const char *guidance = ndef > 0
        ? "The obligation ledger is full; no new obligation was opened. The next admission reclaims the oldest eligible DEFERRED obligation; if this response had no room to record that reclaim, retry. OPEN obligations are not discarded."
        : (nblocked > 0
            ? "The obligation ledger is full; no new obligation was opened. Closed records are held because their owning transaction is not yet terminal. Once that owner is terminal and two accepted model decisions have completed since the records closed, they are removed automatically. OPEN obligations remain authoritative."
            : (nclosed > 0
                ? "The obligation ledger is full; no new obligation was opened. Closed records are removed automatically once two accepted model decisions have completed since they closed; no owner action is needed. Retry after that. OPEN obligations remain authoritative."
                : "The obligation ledger is full of OPEN obligations; no new obligation was opened. Resume alone does not free capacity. Complete or lawfully supersede existing owner work, then retry; OPEN obligations are never discarded for capacity."));
    snprintf(rec, sizeof rec, "capacity_id=C02_OBLIGATION_LEDGER\nowner=C02\nused=%d\ncapacity=%d\nrecovery=%s\n"
             "by_state=OPEN:%d,DEFERRED:%d,CLOSED_UNPRUNED:%d,TRANSACTION_OWNED:%d\ncapability=%.95s\ndecision_counter=%lu\n%s",
             e->nobls, cap, recovery, nopen, ndef, nclosed, ntxo, capability != NULL ? capability : "", e->decision_counter,
             cap != PC_TX_MAX_OBLIGATIONS ? "injected_capacity=1\ncompiled_capacity=1024\n" : "");
    env_record(env, "", rec);
    if (env != NULL) env_set(env, PC_TX_OUT_RESOURCE_BOUND, "OBLIGATION_LEDGER_CAPACITY", guidance);
    e->open_failure = OPEN_FAIL_CAPACITY;
}

/* G5C16 R7: the transaction-journal record (the OPEN-transaction count). */
static void journal_resource_bound(pc_tx_engine *e, pc_tx_envelope *env, const char *capability)
{
    int i, nopen = 0, cap = txn_capacity();
    char rec[600];
    for (i = 0; i < e->ntxns; i++) if (e->txns[i]->state == PC_TX_TXN_OPEN) nopen++;
    snprintf(rec, sizeof rec, "capacity_id=C02_TRANSACTION_JOURNAL\nowner=C02\nused=%d\ncapacity=%d\nrecovery=RESUME_RECLAIM\n"
             "open_transactions=%d\ncapability=%.95s\ndecision_counter=%lu\n%s",
             e->ntxns, cap, nopen, capability != NULL ? capability : "", e->decision_counter,
             cap != PC_TX_MAX_TXNS ? "injected_capacity=1\ncompiled_capacity=512\n" : "");
    env_record(env, "", rec);
    env_set(env, PC_TX_OUT_RESOURCE_BOUND, "TRANSACTION_JOURNAL_CAPACITY",
        "The transaction journal is full; nothing was executed.  Resume archives finished transactions.");
}

/* G5C16 RD-13 in an opener: a breach found while pruning for capacity opens nothing (amend-engine §1.6). */
static void owner_missing_envelope(pc_tx_engine *e, pc_tx_envelope *env)
{
    if (env != NULL) {
        env->outcome = PC_TX_OUT_HOST_INCONSISTENCY; env->ok = 0;
        scpy(env->code, sizeof(env->code), "OBLIGATION_OWNER_MISSING");
        scpy(env->message, sizeof(env->message),
             "A closed obligation names an owning transaction that is in neither the active journal nor the archive; nothing was opened.");
    }
    e->open_failure = OPEN_FAIL_OWNER_MISSING;
}

/* G5C16 RD-1: the opener refuses with no call context (amend-engine §1.2). */
static void origin_unset_envelope(pc_tx_engine *e, pc_tx_envelope *env, const char *cls)
{
    char ctx[PC_TX_NAME + 64];
    if (env != NULL) {
        env_defect(env, "OBLIGATION_ORIGIN_UNSET");
        snprintf(ctx, sizeof ctx, "obligation_class=%s\n", cls != NULL ? cls : "");
        env_host_invariant(env, "OBLIGATION_ORIGIN_UNSET", "OBLIGATION_ORIGIN_UNSET", ctx,
            "An obligation opening was reached outside every C02 entry point; nothing was opened.");
    }
    e->open_failure = OPEN_FAIL_ORIGIN_UNSET;
}

/* Every caller maps an unopened obligation through this one function: a typed failure the opener already wrote stays as it is;
 * anything else (an opener defect) becomes HOST_INCONSISTENCY `fallback`. */
static void map_open_failure(pc_tx_engine *e, pc_tx_envelope *env, const char *fallback)
{
    const char *sub;
    switch (e->open_failure) {
    case OPEN_FAIL_ORIGIN_UNSET: case OPEN_FAIL_CAPACITY: case OPEN_FAIL_OWNER_MISSING:
    case OPEN_FAIL_OFFER_NOT_INSTALLED: case OPEN_FAIL_NO_OFFERED_SATISFIER:
        return;
    case OPEN_FAIL_WRITE: sub = "LEDGER_WRITE_FAILED"; break;
    case OPEN_FAIL_STALE: sub = "STALE_REQUIREMENT"; break;
    default: sub = (env != NULL && env->defect_count > 0) ? env->host_defects[env->defect_count - 1] : "OPENER_DEFECT"; break;
    }
    /* G5C16 R11 (amend-contract §8.2 row 72): a genuine opener failure, never capacity, with its context */
    env_host_invariant(env, fallback, sub, e->open_fail_ctx,
        "The obligation this result requires could not be opened (a host fault); nothing was opened.");
}

/* G5C16 R11: the context an opener failure carries (class, target, opener, capability). */
static void open_fail_note(pc_tx_engine *e, const char *cls, const char *target, const char *opened_by, const char *capability)
{
    snprintf(e->open_fail_ctx, sizeof e->open_fail_ctx, "obligation_class=%.95s\ntarget=%.250s\nopened_by=%.95s\ncapability=%.95s\n",
             cls != NULL ? cls : "", target != NULL ? target : "", opened_by != NULL ? opened_by : "",
             capability != NULL ? capability : "");
}

/* G5C16 R5 (mechanisms §1.4): absence → recovery route of the typed denial. */
static const char *absence_recovery(int a)
{
    switch (a) {
    case PC_TX_ABSENT_TASK_SCOPE: return "SCOPE_REVISION";
    case PC_TX_ABSENT_USER_PROHIBITED_CLASS: case PC_TX_ABSENT_USER_PROHIBITED_TOOL:
    case PC_TX_ABSENT_AUTHORITY_NOT_GRANTED: return "USER_AUTHORITY";
    case PC_TX_ABSENT_ENVIRONMENT: return "ENVIRONMENT";
    case PC_TX_ABSENT_OWNER_GATE: return "OWNER_STATE";
    default: return "NONE";
    }
}

static void sb_json_str(sbuf *b, const char *v)
{
    char tmp[8];
    sb_add(b, "\"");
    for (; v != NULL && *v != '\0'; v++) {
        unsigned char c = (unsigned char)*v;
        if (c == '"' || c == '\\') { tmp[0] = '\\'; tmp[1] = (char)c; tmp[2] = '\0'; sb_add(b, tmp); }
        else if (c < 0x20) { sprintf(tmp, "\\u%04x", c); sb_add(b, tmp); }
        else { tmp[0] = (char)c; tmp[1] = '\0'; sb_add(b, tmp); }
    }
    sb_add(b, "\"");
}

/* G5C16 R5: the engine rule at both guard-refusal opening sites (S1 step route, S6 direct route), before creating or
 * re-activating an obligation.  S = the request's satisfier set; S_off = its offered members.
 *   1  S_off is not empty (open as today with the full S);
 *   0  S_off is empty: nothing may open; env is TASK_REQUIREMENT_UNMET (every absence TASK_SCOPE) or
 *      CAPABILITY_ADMISSIBILITY_DENIAL, code = the guard code, denial_facts = the canonical facts.  *disp (if not NULL) receives
 *      the matching refusal disposition;
 *  -1  no offer installed (or a satisfier index outside the installed vector): HOST_INCONSISTENCY OFFER_NOT_INSTALLED. */
static int offer_rule(pc_tx_engine *e, pc_tx_envelope *env, const char *guard, const char *refusing,
                      int count, const unsigned short *indices, pc_tx_refusal_disposition *disp)
{
    int k, all_scope = 1, any_off = 0, first_reason = 0;
    sbuf b;
    char tmp[64];
    if (!e->offer_installed) {
        char ctx[PC_TX_NAME * 2 + 64];
        snprintf(ctx, sizeof ctx, "guard=%s\nrefusing=%s\n", guard != NULL ? guard : "", refusing != NULL ? refusing : "");
        env_host_invariant(env, "OFFER_NOT_INSTALLED", "OFFER_NOT_INSTALLED", ctx,
            "No turn offer is installed in the C02 engine; no model obligation can be opened.");
        e->open_failure = OPEN_FAIL_OFFER_NOT_INSTALLED;
        return -1;
    }
    for (k = 0; k < count; k++) {
        if ((unsigned)indices[k] >= e->offer_n) {
            char ctx[PC_TX_NAME * 2 + 96];
            snprintf(ctx, sizeof ctx, "guard=%s\nrefusing=%s\nsatisfier_index=%u\noffer_n=%u\noffer_revision=%lu\n",
                     guard != NULL ? guard : "", refusing != NULL ? refusing : "", (unsigned)indices[k], e->offer_n, e->offer_revision);
            env_host_invariant(env, "OFFER_NOT_INSTALLED", "OFFER_VECTOR_SHORT", ctx,
                "The installed offer does not cover the obligation's satisfier set; nothing was opened.");
            e->open_failure = OPEN_FAIL_OFFER_NOT_INSTALLED;
            return -1;
        }
        if (e->offer_absence[indices[k]] == 0) any_off = 1;
    }
    if (any_off) return 1;
    memset(&b, 0, sizeof b);
    sb_add(&b, "{\"guard\":"); sb_json_str(&b, guard);
    sb_add(&b, ",\"refusing\":"); sb_json_str(&b, refusing);
    sb_add(&b, ",\"unoffered_satisfiers\":[");
    for (k = 0; k < count; k++) {
        int a = e->offer_absence[indices[k]];
        if (a != PC_TX_ABSENT_TASK_SCOPE) { all_scope = 0; if (first_reason == 0) first_reason = a; }
        if (k > 0) sb_add(&b, ",");
        sb_add(&b, "{\"capability\":"); sb_json_str(&b, PCCanonicalCapabilityAuthorityNameAt(indices[k]));
        sb_add(&b, ",\"absence\":"); sb_json_str(&b, pc_tx_absence_name(a)); sb_add(&b, "}");
    }
    if (count <= 0) all_scope = 0;
    sb_add(&b, "],\"recovery\":");
    sb_json_str(&b, all_scope ? "SCOPE_REVISION" : absence_recovery(first_reason));
    sprintf(tmp, ",\"offer_revision\":%lu}", e->offer_revision);
    sb_add(&b, tmp);
    if (b.oom) { free(b.p); b.p = NULL; }
    if (env != NULL) {
        free(env->denial_facts);
        env->denial_facts = (b.p != NULL ? b.p : xstrdup("{}"));
        env_set(env, all_scope ? PC_TX_OUT_TASK_REQUIREMENT_UNMET : PC_TX_OUT_CAPABILITY_ADMISSIBILITY_DENIAL, guard, "");
    } else free(b.p);
    if (disp != NULL) *disp = all_scope ? PC_TX_REFUSE_TASK_REQUIREMENT : PC_TX_REFUSE_CAPABILITY_ADMISSIBILITY;
    e->open_failure = OPEN_FAIL_NO_OFFERED_SATISFIER;
    return 0;
}

/* Opens an obligation. Returns NULL when not opened: stale (predicate holds,
 * STALE_REQUIREMENT defect) or unregistered class (HOST defect). */
static pc_tx_obligation *obl_open(pc_tx_engine *e, pc_tx_envelope *env, const char *cls,
                                  const char *target, const char *satisfier, unsigned scopes,
                                  const pc_tx_blockers *blockers, const char *opened_by,
                                  int capability, const char *partial, const char *defkey,
                                  const pc_tx_obligation_request *request)
{
    pc_tx_class_row *row = class_find(e, cls);
    pc_tx_obligation *o, *existing;
    char seed[PC_TX_TEXT * 2];
    char id[PC_TX_NAME];
    e->open_failure = OPEN_FAIL_DEFECT;
    open_fail_note(e, cls, target, opened_by, satisfier);
    if (row == NULL) { env_defect(env, "UNREGISTERED_OBLIGATION_CLASS"); return NULL; }
    if (e->open_origin == PC_TX_OBL_ORIGIN_NONE) { origin_unset_envelope(e, env, cls); return NULL; }   /* G5C16 RD-1 */
    if (env != NULL && env->event_count >= PC_TX_MAX_EVENTS) { env_defect(env, "ENVELOPE_EVENT_CAPACITY"); return NULL; }   /* OF-C12-N6 */
    if (snprintf(seed, sizeof seed, "%s|%s|%s", cls, target, opened_by) >= (int)sizeof seed) {
        env_defect(env, "OBLIGATION_IDENTITY_CAPACITY"); return NULL;
    }
    obligation_id(id, seed);
    existing = obl_find(e, id);
    if (existing != NULL && existing->state == PC_TX_OBL_OPEN) { e->open_failure = OPEN_FAIL_NONE; return existing; }
    if (e->nobls >= obl_capacity() && existing == NULL) {   /* G5C16 C3: the journaled open path prunes too */
        e->invariant_breach = 0;
        prune_closed_obligations(e, env);
        if (e->invariant_breach) { owner_missing_envelope(e, env); return NULL; }   /* RD-13 */
    }
    if (e->nobls >= obl_capacity() && existing == NULL) (void)reclaim_deferred_capacity(e, env);   /* G5C14a R-D6 */
    if (e->nobls >= obl_capacity() && existing == NULL) { ledger_resource_bound(e, env, satisfier); return NULL; }   /* G5C16 R7 */
    o = (pc_tx_obligation *)calloc(1, sizeof(*o));
    if (o == NULL) return NULL;
    scpy(o->obligation_id, sizeof(o->obligation_id), id);
    scpy(o->obligation_class, sizeof(o->obligation_class), cls);
    scpy(o->target, sizeof(o->target), target);
    scpy(o->satisfier, sizeof(o->satisfier), satisfier);
    scpy(o->predicate, sizeof(o->predicate), row->predicate);
    o->provider = row->provider;
    o->scopes = scopes;
    /* A step-owned refusal may select a more specific owner predicate/provider.
     * Install that authority before the C02 §7.3 stale check: no generic/default
     * class predicate may decide whether the requested obligation already holds. */
    if (request != NULL) {
        int k;
        if (request->predicate[0] != '\0') scpy(o->predicate, sizeof(o->predicate), request->predicate);
        if (request->predicate_authority[0] != '\0')
            scpy(o->predicate_authority, sizeof(o->predicate_authority), request->predicate_authority);
        o->provider = request->predicate_provider;
        o->satisfier_count = request->satisfier_count;
        if (o->satisfier_count < 0) o->satisfier_count = 0;
        if (o->satisfier_count > PC_TX_MAX_SATISFIERS) o->satisfier_count = PC_TX_MAX_SATISFIERS;
        for (k = 0; k < o->satisfier_count; k++) o->satisfier_indices[k] = request->satisfier_indices[k];
        if (request->scopes != 0U) o->scopes = request->scopes;
        /* G5C13 R2 (F1): a step-route refusal's obligation records its refusing capability (binding only). */
        if (request->refusing[0] != '\0') scpy(o->refusing, sizeof(o->refusing), request->refusing);
    }
    if (blockers != NULL) o->blocked_by = *blockers;
    o->state = PC_TX_OBL_OPEN;
    scpy(o->opened_by, sizeof(o->opened_by), opened_by);
    o->origin = e->open_origin;                                   /* G5C16 RD-1 */
    o->capability = capability;
    o->provenance = e->decl_provenance; o->declared_disposition = e->decl_disposition; o->mutation = e->decl_mutation;
    o->partial_key = xstrdup(partial != NULL ? partial : "");
    o->deficiency_key = xstrdup(defkey != NULL ? defkey : "");
    o->last_addressed_decision = e->decision_counter;
    /* C02 §7.3: no stale obligations, for every class. */
    if (evaluate(e, o) != PC_TX_PRED_NOT_HOLDS) {
        env_defect(env, "STALE_REQUIREMENT");
        e->open_failure = OPEN_FAIL_STALE;
        obl_free(o);
        return NULL;
    }
    if (existing != NULL) {
        /* same identity re-opened after closure: reuse the slot */
        int i;
        for (i = 0; i < e->nobls; i++) if (e->obls[i] == existing) { obl_free(existing); e->obls[i] = o; break; }
    } else {
        e->obls[e->nobls++] = o;
    }
    persist_obl(e, o);
    if (e->io_failed) { e->open_failure = OPEN_FAIL_WRITE; return NULL; }   /* G5C16 R11 row 72: the record is not durable */
    env_event(env, PC_TX_EVT_OPENED, o);
    e->open_failure = OPEN_FAIL_NONE;
    return o;
}

static void reconcile(pc_tx_engine *e, unsigned scopes, int all, pc_tx_envelope *env, const char *by)
{
    int i;
    for (i = 0; i < e->nobls; i++) {
        pc_tx_obligation *o = e->obls[i];
        pc_tx_predicate_result r;
        if (o->state != PC_TX_OBL_OPEN) continue;
        if (!all && (o->scopes & scopes) == 0) continue;
        r = evaluate(e, o);
        if (r == PC_TX_PRED_HOLDS) obl_close(e, o, PC_TX_OBL_SATISFIED, "PREDICATE_HOLDS", by, env);
        else if (r == PC_TX_PRED_MOOT) obl_close(e, o, PC_TX_OBL_INVALIDATED, "MOOT", by, env);
    }
}

static int txn_holds_open_obligation(const pc_tx_engine *e, const pc_tx_txn *t)
{
    int i;
    size_t n = strlen(t->transaction_id);
    for (i = 0; i < e->nobls; i++) {
        const pc_tx_obligation *o = e->obls[i];
        if ((o->state == PC_TX_OBL_OPEN || o->state == PC_TX_OBL_DEFERRED) &&
            (streq(o->opened_by,t->transaction_id) ||
             (strncmp(o->target,t->transaction_id,n)==0 && (o->target[n]=='#' || o->target[n]=='\0')))) return 1;
    }
    return 0;
}

/* D-1 / AM-8: the canonical owner is asked, at the reconciliation choke point, whether each OPEN transaction that
 * holds obligations is still current. Only the owner's negative answer supersedes; nothing else (no time, no count). */
static int owner_currency(pc_tx_engine *e, pc_tx_envelope *env)
{
    int i;
    /* G5C14b D-06: a state-bound direct obligation (OPEN or DEFERRED) whose owner condition the owner says has CEASED is
     * retired exactly once; HOLDS / UNKNOWN leave it as it is. */
    for (i = 0; i < e->nobls; i++) {
        pc_tx_obligation *o = e->obls[i];
        if ((o->state != PC_TX_OBL_OPEN && o->state != PC_TX_OBL_DEFERRED) || !obl_direct_origin(o)) continue;
        if (direct_owner_currency(e, o) == PC_TX_DIRECT_CURRENCY_CEASED)
            obl_close(e, o, PC_TX_OBL_INVALIDATED, "OWNER_CONDITION_CEASED", "OWNER_CURRENCY", env);
    }
    /* G5C16 Group 2 (PD-21): pc_tx_supersede_transaction clears the sticky latch on entry, so a failure latched by the loop above
     * must be left to the caller's durability_gate() before any supersession starts (the caller returns -1 for it). */
    if (e->io_failed) return -1;
    for (i = 0; i < e->ntxns; i++) {
        pc_tx_txn *t = e->txns[i];
        const pc_tx_capability *cap;
        if (t->state != PC_TX_TXN_OPEN || !txn_holds_open_obligation(e, t)) continue;
        resolve_txn_capability(e, t);
        if (t->capability < 0 || e->cap_unbound[t->capability]) { env_defect(env, "OBLIGATION_OWNER_UNBOUND"); continue; }
        cap = &e->caps[t->capability];
        if (cap->still_current == NULL) { env_defect(env, "OWNER_CURRENCY_UNAVAILABLE"); continue; }
        /* G5C16 Group 2 (PD-21): the supersession result is consumed.  -1 = its record or an obligation closure did not become
         * durable: pc_tx_supersede_transaction has already run durability_gate() (the engine is reloaded to the durable state,
         * the envelope is C02_DURABLE_WRITE_FAILED, the latch is consumed), so this walk stops (its pointers are stale after the
         * reload) and the caller returns -1. */
        {
            int current=cap->still_current(cap->user, t);
            if (current<0) {
                env_host_invariant(env, "OWNER_CURRENCY_UNAVAILABLE", "OWNER_CURRENCY_UNAVAILABLE", "",
                    "The owner cannot establish whether the open transaction is current; it remains open.");
                return -1;
            }
            if (current==0 && supersede_transaction_body(e, t->transaction_id, "MOOT_SCIENTIFIC_STATE", env) < 0) return -1;
        }
    }
    return 0;
}

/* OF-C12-N2: the active journal held every transaction for the lineage's life (PC_TX_MAX_TXNS), after which every new
 * transaction failed. A terminal transaction leaves the active journal (fenced copy into C02/txn-archive, fenced removal;
 * never loaded as active state) once nothing can need it: SUPERSEDED, or APPLIED whose owner idempotence predicate no
 * longer holds (no replay possible) - and in both cases no OPEN obligation targets it. OPEN transactions never move. */
#define PC_TX_DIR_TXN_ARCHIVE "C02/txn-archive"
static int archive_terminal_txns(pc_tx_engine *e)
{
    int i = 0, moved = 0;
    while (i < e->ntxns) {
        pc_tx_txn *t = e->txns[i];
        int done = 0;
        if (t->state != PC_TX_TXN_OPEN && !txn_holds_open_obligation(e, t)) {
            if (t->state == PC_TX_TXN_SUPERSEDED) done = 1;
            else {
                resolve_txn_capability(e, t);
                if (t->capability >= 0 && !e->cap_unbound[t->capability] &&
                    (e->caps[t->capability].idempotent == NULL || e->caps[t->capability].idempotent(e->caps[t->capability].user, t)==0))
                    done = 1;
            }
        }
        if (done) {
            char from[PC_LN_PATH_MAX];
            FILE *fp; long n; char *buf;
            if (pc_ln_lineage_subpath(e->lineage->history_root, e->lineage->lineage_id, PC_TX_DIR_TXN, from, sizeof(from)) != PC_LN_OK ||
                strlen(from) + strlen(t->transaction_id) + 2 > sizeof(from)) { e->io_failed = 1; return moved; }
            strcat(from, "/"); strcat(from, t->transaction_id);
            fp = fopen(from, "rb");
            if (fp == NULL) { e->io_failed = 1; return moved; }
            if (fseek(fp, 0, SEEK_END) != 0 || (n = ftell(fp)) < 0 || fseek(fp, 0, SEEK_SET) != 0 ||
                (buf = (char *)malloc((size_t)n + 1)) == NULL) { fclose(fp); e->io_failed = 1; return moved; }
            if (fread(buf, 1, (size_t)n, fp) != (size_t)n) { free(buf); fclose(fp); e->io_failed = 1; return moved; }
            fclose(fp);
            if (pc_ln_write_record(e->lineage, PC_TX_DIR_TXN_ARCHIVE, t->transaction_id, buf, (size_t)n) != PC_LN_OK ||
                pc_ln_remove_record(e->lineage, PC_TX_DIR_TXN, t->transaction_id) != PC_LN_OK) { free(buf); e->io_failed = 1; return moved; }
            free(buf);
            txn_free(t);
            e->txns[i] = e->txns[--e->ntxns];
            moved++;
            continue;
        }
        i++;
    }
    return moved;
}

/* A terminal failed attempt may have been interrupted before its exact
 * correction was retired. Only the completed-refusal finalizer may decide
 * that relationship; generic predicate reconciliation cannot moot it. */
static int failed_attempt_obligation_pending(pc_tx_engine *e)
{
    int i,j;
    for (i=0;i<e->ntxns;i++) {
        pc_tx_txn *t=e->txns[i]; size_t n=strlen(t->transaction_id);
        int ci=(t->capability>=0 ? t->capability : cap_find(e,t->capability_name));
        if (t->state!=PC_TX_TXN_SUPERSEDED || t->final_result==NULL || ci<0 ||
            e->cap_unbound[ci] || e->caps[ci].completed_refusal==NULL) continue;
        for (j=0;j<e->nobls;j++) {
            pc_tx_obligation *o=e->obls[j];
            if (o->state!=PC_TX_OBL_OPEN && o->state!=PC_TX_OBL_DEFERRED &&
                !(t->rev5_recovered && o->state==PC_TX_OBL_INVALIDATED &&
                  streq(o->close_reason,"MOOT") && streq(o->closed_by,"OWNER_SUPERSESSION"))) continue;
            if (streq(o->opened_by,t->transaction_id) ||
                (strncmp(o->target,t->transaction_id,n)==0 && (o->target[n]=='\0' || o->target[n]=='#'))) {
                scpy(e->failed_refusal_retirement,sizeof(e->failed_refusal_retirement),t->transaction_id);
                return 1;
            }
        }
    }
    return 0;
}

static int reconcile_open_body(pc_tx_engine *e, pc_tx_envelope *env)
{
    int oc, rc;
    if (e == NULL || e->broken || e->failed_refusal_retirement[0]!='\0' || failed_attempt_obligation_pending(e)) return -1;
    e->io_failed = 0;
    oc = owner_currency(e, env);
    if (oc == 0) reconcile(e, 0U, 1, env, "RECONCILIATION");
    rc = durability_gate(e, env);
    return (oc < 0 ? -1 : rc);   /* G5C16 Group 2 (PD-21): a persistence failure inside owner_currency never returns success */
}

static int reconcile_scopes_body(pc_tx_engine *e, unsigned scopes, pc_tx_envelope *env)
{
    if (e == NULL || e->broken || e->failed_refusal_retirement[0]!='\0' || failed_attempt_obligation_pending(e)) return -1;
    e->io_failed = 0;
    reconcile(e, scopes, 0, env, "PREPARATION");
    return durability_gate(e, env);
}

/* G5C16 C3 + RD-13 (amend-engine §1.6): the owner of a closed obligation, proven positively.
 *   1  prunable: no transaction owns it (DIRECT origin; INPUT_CORRECTION context), or its owning transaction is present in the
 *      active journal in a terminal state (APPLIED / SUPERSEDED), or present in C02/txn-archive with a terminal state;
 *   0  keep: its owning transaction is OPEN;
 *  -1  invariant breach: the owner named by opened_by is in neither journal (or the archive record cannot be read). */
static int obligation_owner_terminal(pc_tx_engine *e, const pc_tx_obligation *o, char *why, size_t whycap)
{
    pc_tx_txn *t;
    char path[PC_LN_PATH_MAX];
    struct stat sb;
    kvrec r;
    unsigned long st;
    if (obl_direct_origin(o) || streq(o->obligation_class, "INPUT_CORRECTION")) return 1;
    if (o->opened_by[0] == '\0') { scpy(why, whycap, "OWNER_UNNAMED"); return -1; }
    t = txn_find(e, o->opened_by);
    if (t != NULL) return t->state == PC_TX_TXN_OPEN ? 0 : 1;
    if (pc_ln_lineage_subpath(e->lineage->history_root, e->lineage->lineage_id, "C02/txn-archive", path, sizeof(path)) != PC_LN_OK ||
        strlen(path) + strlen(o->opened_by) + 2 > sizeof(path)) { scpy(why, whycap, "ARCHIVE_PATH_UNAVAILABLE"); return -1; }
    strcat(path, "/"); strcat(path, o->opened_by);
    if (lstat(path, &sb) != 0) { scpy(why, whycap, errno == ENOENT ? "OWNER_ABSENT" : "ARCHIVE_UNREADABLE"); return -1; }
    if (!S_ISREG(sb.st_mode) || !kv_parse(path, &r)) { scpy(why, whycap, "ARCHIVE_RECORD_INVALID"); return -1; }
    if (!streq(kv_get(&r, "schema_id"), PC_TX_SCHEMA_TXN) || !kv_strict_num(&r, "state", &st) ||
        st == (unsigned long)PC_TX_TXN_OPEN || st > (unsigned long)PC_TX_TXN_SUPERSEDED) {
        kv_free(&r); scpy(why, whycap, "ARCHIVE_RECORD_NOT_TERMINAL"); return -1;
    }
    kv_free(&r);
    return 1;
}

/* Closed obligations are needed only while their closing decision is being accounted.  Keep them for two completed
 * decisions, then remove their durable ledger records -- G5C16 C3 + RD-13: only on positive proof that their owner is
 * terminal (obligation_owner_terminal).  A missing owner is an invariant breach: the record is kept, e->invariant_breach is
 * set and the first breach of the call writes the R11 record into env->defect_facts (amend-final m9 field names). */
static void prune_closed_obligations(pc_tx_engine *e, pc_tx_envelope *env)
{
    int i = 0;
    while (i < e->nobls) {
        pc_tx_obligation *o = e->obls[i];
        int owner;
        char why[40];
        if (!((o->state == PC_TX_OBL_SATISFIED || o->state == PC_TX_OBL_INVALIDATED) &&   /* G5C14a R-D6: DEFERRED is not closed */
              o->closed_decision + 2UL <= e->decision_counter)) { i++; continue; }
        why[0] = '\0';
        owner = obligation_owner_terminal(e, o, why, sizeof why);
        if (owner < 0) {
            if (!e->invariant_breach && env != NULL) {
                char rec[700];
                snprintf(rec, sizeof rec, "obligation_id=%s\nobligation_class=%s\nowner_transaction=%s\nclosed_decision=%lu\n"
                         "decision_counter=%lu\n", o->obligation_id, o->obligation_class, o->opened_by, o->closed_decision,
                         e->decision_counter);
                {
                    char head[200];
                    snprintf(head, sizeof head, "lifecycle_key=C02:OBLIGATION_OWNER_MISSING\ninvariant=OBLIGATION_OWNER_MISSING\n"
                             "sub_reason=%s\n", why);
                    env_record(env, head, rec);
                }
                env_defect(env, "OBLIGATION_OWNER_MISSING");
            }
            e->invariant_breach = 1;
            i++;
            continue;
        }
        if (owner == 1) {
            if (pc_ln_remove_record(e->lineage, PC_TX_DIR_OBL, o->obligation_id) != PC_LN_OK) { e->io_failed = 1; return; }
            obl_free(o);
            e->obls[i] = e->obls[--e->nobls];
            continue;
        }
        i++;
    }
}

static void step_reset(pc_tx_step *s);
static int continuation_applied(const pc_tx_engine *e, const pc_tx_txn *t);

int pc_tx_reset_steps(pc_tx_engine *e, const char *transaction_id, int from, int to)
{
    pc_tx_txn *t;
    const pc_tx_capability *cap;
    int i;
    if (e == NULL || e->broken || e->busy || transaction_id == NULL || !pc_tx_original_lease_current(e)) return 0;
    t = txn_find(e, transaction_id);
    if (t == NULL || t->state != PC_TX_TXN_OPEN) return 0;
    resolve_txn_capability(e, t);
    if (t->capability < 0 || e->cap_unbound[t->capability]) return 0;
    cap = &e->caps[t->capability];
    if (!cap->journaled || from < 0 || to <= from || to > cap->step_count || to > PC_TX_MAX_STEPS) return 0;
    for (i = to; i < cap->step_count && i < PC_TX_MAX_STEPS; i++)
        if (t->steps[i].state != PC_TX_STEP_PENDING || t->steps[i].record_id[0] != '\0') return 0;   /* never re-run committed work */
    for (i = from; i < to; i++)
        if (t->steps[i].state == PC_TX_STEP_ARMED || t->steps[i].state == PC_TX_STEP_PARTIAL_COMMIT) return 0;
    for (i = from; i < to; i++)   /* Rev5 K1 (Haiku B3 scen 5): a committed scientific record inside the range is never re-run either */
        if (t->steps[i].state == PC_TX_STEP_APPLIED && cap->steps[i].effect == PC_TX_EFFECT_SCIENTIFIC && t->steps[i].record_id[0] != '\0')
            return 0;
    e->io_failed = 0;
    for (i = from; i < to; i++) step_reset(&t->steps[i]);
    if (t->wait_dependency_active && t->wait_step >= from && t->wait_step < to) {
        t->wait_dependency_active = 0;
        t->wait_dependency_kind = PC_TX_DEP_EXTERNAL_EVIDENCE;
        t->wait_step = -1;
    }
    t->continuation_stall = 0;
    persist_txn(e, t);
    return durability_gate(e, NULL) != 0 ? -1 : 1;
}

static int model_decision_completed(pc_tx_engine *e, unsigned long turn, pc_tx_envelope *env)
{
    int i;
    if (e == NULL || e->broken) return -1;
    if (!pc_tx_original_lease_current(e)) { pc_tx_authority_envelope(e,env,0); return -1; }
    if (e->busy) { e->violations++; return -1; }
    if (turn==0UL && e->decision_pending_turn!=0UL) return -1;
    if (turn!=0UL) {
        if (e->decision_pending_turn!=0UL && e->decision_pending_turn!=turn) return -1;
        if (e->decision_pending_turn==0UL && e->decision_accounted_turn==turn) return 0;
        if (e->decision_pending_turn==0UL && turn<e->decision_accounted_turn) return -1;
    }
    e->busy = 1;
    e->io_failed = 0;
    if (turn==0UL || e->decision_pending_turn==0UL) {
        e->decision_counter++;
        if (turn!=0UL) {
            e->decision_pending_turn=turn;
            persist_meta(e); /* counter and pending identity become durable together */
            if (durability_gate(e,env)!=0) { e->busy=0; return -1; }
        }
    }
    e->admit_active = 0;            /* G5C16 R6: an admission slot not consumed by this decision is discarded */
    e->admit_context[0] = '\0';
    for (i = 0; i < e->nobls; i++) {
        pc_tx_obligation *o = e->obls[i];
        if (o->state != PC_TX_OBL_OPEN || !(streq(o->obligation_class, "INPUT_CORRECTION") || obl_direct_origin(o))) continue;
        if (e->decision_counter - o->last_addressed_decision < PC_TX_ABANDONMENT_E) continue;
        if (streq(o->obligation_class, "INPUT_CORRECTION"))
            obl_close(e, o, PC_TX_OBL_INVALIDATED, "ABANDONED", "ABANDONMENT_EXPIRY", env);   /* bounded rule, unchanged */
        else if (pc_tx_direct_obligation_call_bound(o))
            obl_close(e, o, PC_TX_OBL_INVALIDATED, "OWNER_CONDITION_CALL_BOUND", "ABANDONMENT_EXPIRY", env);   /* G5C14b D-06 */
        else if (direct_owner_currency(e, o) == PC_TX_DIRECT_CURRENCY_CEASED)
            obl_close(e, o, PC_TX_OBL_INVALIDATED, "OWNER_CONDITION_CEASED", "OWNER_CURRENCY", env);          /* G5C14b D-06 */
        else
            obl_defer(e, o);   /* G5C14a R-D6, now the deliberate case: the owner condition holds or cannot be said to have ceased */
    }
    e->invariant_breach = 0;
    prune_closed_obligations(e, env);
    if (turn!=0UL && e->io_failed) { (void)durability_gate(e,env); e->busy=0; return -1; }
    if (turn!=0UL) { e->decision_accounted_turn=turn; e->decision_pending_turn=0UL; }
    persist_meta(e);
    if (durability_gate(e, env) != 0) { e->busy = 0; return -1; }
    if (e->invariant_breach) {   /* G5C16 RD-13: a C02 invariant breach, distinct from a durability failure */
        if (env != NULL) {
            env->outcome = PC_TX_OUT_HOST_INCONSISTENCY; env->ok = 0;
            scpy(env->code, sizeof(env->code), "OBLIGATION_OWNER_MISSING");
            scpy(env->message, sizeof(env->message),
                 "A closed obligation names an owning transaction that is in neither the active journal nor the archive; that obligation was retained. Other eligible closed obligations may already have been pruned.");
        }
        e->busy = 0;
        return -2;
    }
    e->busy = 0;
    return 0;
}

int pc_tx_model_decision_completed_for_turn(pc_tx_engine *e, unsigned long turn, pc_tx_envelope *env)
{ return turn==0UL ? -1 : model_decision_completed(e,turn,env); }
int pc_tx_finish_pending_model_decision(pc_tx_engine *e, pc_tx_envelope *env)
{ if (e!=NULL && !pc_tx_original_lease_current(e)) { pc_tx_authority_envelope(e,env,0); return -1; }
  return (e==NULL ? -1 : (e->decision_pending_turn==0UL ? 0 : model_decision_completed(e,e->decision_pending_turn,env))); }
unsigned long pc_tx_pending_model_decision_turn(const pc_tx_engine *e)
{ return (e!=NULL ? e->decision_pending_turn : 0UL); }

enum { ARMED_ADOPTED = 1, ARMED_RESET = 2, ARMED_DIVERGED = 3, ARMED_REPLAYED_REFUSAL = 4, ARMED_CONTINUE_EFFECT = 5, ARMED_COMPLETED_REFUSAL = 6 };
static int resolve_armed_step(pc_tx_engine *e, pc_tx_envelope *env, int ci, pc_tx_txn *t, int i, int journaled, int present_replayed_refusal);

static int supersede_transaction_body(pc_tx_engine *e, const char *transaction_id,
                                const char *reason, pc_tx_envelope *env)
{
    pc_tx_txn *t = (e != NULL && !e->broken ? txn_find(e, transaction_id) : NULL);
    int i;
    size_t n;
    if (t == NULL) return 0;
    resolve_txn_capability(e, t);
    if (t->capability < 0 || e->cap_unbound[t->capability]) {
        if (env != NULL) env_set(env, PC_TX_OUT_HOST_INCONSISTENCY, "CAPABILITY_OWNER_UNBOUND",
            "The transaction owner is unavailable; supersession and armed-step reconciliation were not performed.");
        return -1;
    }
    e->io_failed = 0;
    /* Rev5 (Haiku F5-005): a transaction is never superseded with a step ARMED.  The owner's effect may have landed; it is
     * resolved exactly as run_step would (ADOPT -> APPLIED with its record, RESET -> PENDING).  DIVERGED cannot be attributed:
     * the transaction stays OPEN and the host fault is carried.  The adoption belongs to the older transaction, so this call's
     * recovery origin is left as it was. */
    for (i = 0; i < e->caps[t->capability].step_count; i++) {
        if (t->steps[i].state == PC_TX_STEP_PARTIAL_COMMIT) {
            if (env != NULL) {
                env_set(env, PC_TX_OUT_HOST_INCONSISTENCY, "RETAINED_PARTIAL_COMMIT", "The previous owner effect is unresolved; it cannot be superseded.");
                env->mutation = PC_MUT_UNKNOWN;
            }
            return -1;
        }
        if (t->steps[i].state == PC_TX_STEP_ARMED) {
            int saved_origin = (env != NULL ? (int)env->recovery_origin : 0), ar;
            ar = resolve_armed_step(e, env, t->capability, t, i, e->caps[t->capability].journaled, 0);
            if (env != NULL && (ar == ARMED_ADOPTED || ar == ARMED_REPLAYED_REFUSAL)) env->recovery_origin = saved_origin;
            if (ar == ARMED_DIVERGED) { (void)durability_gate(e, env); return -1; }
            if (ar == ARMED_CONTINUE_EFFECT) {
                if (env != NULL) env_set(env, PC_TX_OUT_HOST_INCONSISTENCY, "ATTRIBUTED_EFFECT_CONTINUATION_REQUIRED", "The original owner step must be continued before it can be superseded.");
                (void)durability_gate(e, env); return -1;
            }
        }
    }
    t->state = PC_TX_TXN_SUPERSEDED;
    persist_txn(e, t);
    n = strlen(transaction_id);
    for (i = 0; i < e->nobls; i++) {
        pc_tx_obligation *o = e->obls[i];
        if (o->state == PC_TX_OBL_OPEN && strncmp(o->target, transaction_id, n) == 0 &&
            (o->target[n] == '#' || o->target[n] == '\0'))
            obl_close(e, o, PC_TX_OBL_INVALIDATED, (reason != NULL ? reason : "SUPERSEDED"), "OWNER_SUPERSESSION", env);
    }
    return durability_gate(e, env) != 0 ? -1 : 1;
}


/* ================================================================== */
/* transactions                                                        */
/* ================================================================== */

/* *at_capacity (G5C16 R7): 1 when NULL was returned because the journal is full after archiving (a classified capacity, not a
 * write failure). */
static pc_tx_txn *txn_new(pc_tx_engine *e, int capability, const pc_tx_input *in, const char *key, int *at_capacity)
{
    const pc_tx_capability *cap = &e->caps[capability];
    pc_tx_txn *t;
    int i;
    *at_capacity = 0;
    if (e->ntxns >= txn_capacity()) archive_terminal_txns(e);
    if (e->ntxns >= txn_capacity()) { *at_capacity = 1; return NULL; }
    t = (pc_tx_txn *)calloc(1, sizeof(*t));
    if (t == NULL) return NULL;
    t->wait_step = -1;
    e->txn_seq++;
    sprintf(t->transaction_id, "TXN-%llu-%lu", e->lineage->epoch, e->txn_seq);
    t->capability = capability;
    scpy(t->capability_name, sizeof(t->capability_name), e->caps[capability].name);
    t->identity_key = xstrdup(key);
    t->state = PC_TX_TXN_OPEN;
    for (i = 0; i < cap->field_count; i++) {
        const pc_tx_value *v = input_get(in, cap->fields[i].path);
        if (!supplied(cap, cap->fields[i].path, v)) continue;   /* PD-11: a declared sentinel is recorded as absent */
        scpy(t->values[t->value_count].path, PC_TX_NAME, v->path);
        t->values[t->value_count].type = v->type;
        t->values[t->value_count].value = xstrdup(v->value);
        t->value_count++;
    }
    e->txns[e->ntxns++] = t;
    return t;
}

static void txn_store_values(const pc_tx_capability *cap, pc_tx_txn *t, const pc_tx_input *in)
{
    int i;
    for (i = 0; i < t->value_count; i++) free(t->values[i].value);
    t->value_count = 0;
    for (i = 0; i < cap->field_count; i++) {
        const pc_tx_value *v = input_get(in, cap->fields[i].path);
        if (!supplied(cap, cap->fields[i].path, v)) continue;   /* PD-11: a declared sentinel is recorded as absent */
        scpy(t->values[t->value_count].path, PC_TX_NAME, v->path);
        t->values[t->value_count].type = v->type;
        t->values[t->value_count].value = xstrdup(v->value);
        t->value_count++;
    }
}

/* RC579.3: a CONTINUATION of an open transaction records what the call answers; a field the call leaves at its sentinel (or omits) keeps
 * its recorded value when that value is an input of a COMMITTED scientific step (`keep[i]`, decided by invoke_body).  By the strict-schema
 * contract (C03 5.5) a sentinel is "not answered in this call", never a withdrawal; and a committed record's inputs are part of the
 * record - silence cannot withdraw them.  txn_store_values() rebuilds the record from the current call alone, so before this the
 * only lawful reply to a one-field decision after the request was committed (the packet review) was a conflict with the committed
 * record (Task 9: 16 AMENDMENT_CONFLICTS, 0 applied).  Every other unanswered field behaves exactly as before (erased, its steps re-run:
 * the REVISE/ask-again recovery depends on it). */
static void txn_merge_values(const pc_tx_capability *cap, pc_tx_txn *t, const pc_tx_input *in, const int *keep)
{
    pc_tx_value old[PC_TX_MAX_FIELDS];
    int old_count = t->value_count, moved[PC_TX_MAX_FIELDS], i, j;
    memcpy(old, t->values, sizeof(pc_tx_value) * (size_t)old_count);
    memset(moved, 0, sizeof(moved));
    t->value_count = 0;
    for (i = 0; i < cap->field_count; i++) {
        const pc_tx_value *v = input_get(in, cap->fields[i].path);
        if (supplied(cap, cap->fields[i].path, v)) {
            scpy(t->values[t->value_count].path, PC_TX_NAME, v->path);
            t->values[t->value_count].type = v->type;
            t->values[t->value_count].value = xstrdup(v->value);
            t->value_count++;
            continue;
        }
        if (!keep[i]) continue;
        for (j = 0; j < old_count; j++)
            if (!moved[j] && streq(old[j].path, cap->fields[i].path)) {
                t->values[t->value_count++] = old[j];   /* ownership of the string moves with the record */
                moved[j] = 1;
                break;
            }
    }
    for (j = 0; j < old_count; j++) if (!moved[j]) free(old[j].value);
}

/* Does leaving `f` at its sentinel withdraw an input of a COMMITTED scientific step?  (RC579.3; the one predicate of invoke_body's
 * amendment loop and of the answer template below.) */
static int field_backs_commit(const pc_tx_capability *cap, const pc_tx_txn *t, const pc_tx_field_spec *f)
{
    int k;
    for (k = 0; k < cap->step_count; k++)
        if ((f->invalidates_steps & (1U << k)) && t->steps[k].state == PC_TX_STEP_APPLIED &&
            cap->steps[k].effect == PC_TX_EFFECT_SCIENTIFIC) return 1;
    return 0;
}

static void sb_json_value(sbuf *b, const pc_tx_value *w)
{
    if (w->type == PC_TX_T_STRING) sb_json_str(b, w->value);
    else sb_add(b, w->value != NULL && w->value[0] != '\0' ? w->value : "null");   /* canonical JSON of an object/array/bool/number */
}

/* RC584 WO-11 (FAM-11, I-11.1/I-11.2): the RC579.10 text told the model to send "" or [] for any required field it could not answer.  That is
 * a value the SAME validator rejects for a string without a declared sentinel (resend loop), for a number or an object (TYPE) and for an
 * integer whose sentinel is -1 or 0.  The sentinel, where one is declared, is carried by the deficiency itself (allowed_values, from the
 * presentation `sentinel` column), so the text prescribes no value of its own and does not tell the model to copy an allowed_values entry
 * (a RANGE deficiency's allowed_values is a range such as "1..5000", and the MISSING hint for an empty-string sentinel is the literal `""`,
 * neither of which is a value to paste).  "Omit no required field" is scoped to REQUIRED fields: an optional field may be omitted or sent as
 * its declared sentinel.  233 bytes (limit 255; PC_TX_TEXT is 256 with the terminator) (I-11.3). */
/* RC579.3: a call refused for its input says so in words (the deficiency list alone reached the model as a bare code: Task 9 saw
 * INPUT_INVALID 24 times).  Nothing was recorded; every listed deficiency is fixed in one corrected call. */
/* RC579.10 D6: env->message is PC_TX_TEXT (256) bytes; the RC579.3 prose was 276 characters, so the model received it cut off mid-word
 * ("... [] for a l").  Rewritten to 255 characters so all of it - including what a non-empty UNKNOWN_FIELD expected means - arrives
 * (test_rc57910_d6_d8 D6f asserts the full text). */
#define INPUT_INVALID_PROSE \
    "This call was not valid; nothing was recorded. Fix EVERY listed deficiency and call again; each names its field and what it needs. " \
    "Omit no required field. An UNKNOWN_FIELD's expected, if set, is its declared full path: send it there."

/* RC579.3: a field the refusal itself reports as wrong is not echoed back: the template carries its empty value so the model has to answer it
 * afresh (echoing a rejected value would send the model round the same refusal). */
static int named_by_deficiency(const pc_tx_envelope *env, const char *path)
{
    int j; size_t m = strlen(path);
    for (j = 0; j < env->deficiency_count; j++) {
        const char *f = env->deficiencies[j].field;
        if (strncmp(f, path, m) == 0 && (f[m] == '\0' || f[m] == '.' || f[m] == '[')) return 1;
    }
    return 0;
}

/* RC584 WO-12 (I-12.3): an owner's model-input refusal that names NO field (about 1,085 emitters do not yet carry one) cannot show which recorded
 * value it rejected, so the template must not re-supply any recorded value it cannot show to be sound: a required non-identity value that
 * backs no committed step is neither echoed nor kept (the model is told to send it again, as for a cleared field).  Identity values
 * (P-7, by design) and committed values are unchanged; a refusal that names its field (deficiency_count > 0) is handled by
 * named_by_deficiency as before. */
static int unnamed_model_input_refusal(const pc_tx_envelope *env)
{
    return env->outcome == PC_TX_OUT_NEEDS_MODEL_DECISION && env->decision_count == 0 && env->deficiency_count == 0 &&
           env->provenance == PC_PROV_MODEL_INPUT;
}

/* RC579.10 D8: does the answer template itself carry `f`'s recorded value?  The template renders only top-level non-array fields:
 * identity values verbatim, and a required value at its recorded value unless it backs a committed step or a deficiency names it
 * (exactly the rendering rule of attach_answer_template below; nothing here changes it). */
static int template_carries_value(const pc_tx_envelope *env, const pc_tx_capability *cap, const pc_tx_txn *t,
                                  const pc_tx_field_spec *f)
{
    if (strchr(f->path, '.') != NULL || strstr(f->path, "[]") != NULL) return 0;
    if (f->cls == PC_TX_FIELD_IDENTITY) return 1;
    return f->required && !field_backs_commit(cap, t, f) && !named_by_deficiency(env, f->path) && !unnamed_model_input_refusal(env);
}

/* RC579.10 D8 (transparency only; the journal's merge semantics are untouched): the NAMES of this transaction's recorded fields that
 *   retained=1  back a committed scientific step: kept although the template omits them or shows their sentinel; a different value
 *               is refused as AMENDMENT_CONFLICTS (txn_merge_values keep[i]);
 *   retained=0  were recorded in an earlier call but back no committed step, are not carried by the template and are not named by a
 *               deficiency: a continuation that omits them CLEARS them (txn_merge_values, by design - the REVISE recovery needs it),
 *               so the model must send them again to keep them.
 * Identity fields (rendered verbatim) and array-element rows are excluded; the most specific path wins (a parent object is omitted when
 * one of its children is listed).  Values are never echoed here, so nothing committed becomes editable.  Returns the member count. */
static int answer_field_list(sbuf *out, const pc_tx_envelope *env, const pc_tx_capability *cap, const pc_tx_txn *t, int retained)
{
    char take[PC_TX_MAX_FIELDS];
    int i, j, n = 0, count = cap->field_count < PC_TX_MAX_FIELDS ? cap->field_count : PC_TX_MAX_FIELDS;
    for (i = 0; i < count; i++) {
        const pc_tx_field_spec *f = &cap->fields[i];
        int backs;
        take[i] = 0;
        if (f->cls == PC_TX_FIELD_IDENTITY || strstr(f->path, "[]") != NULL || txn_get(t, f->path) == NULL) continue;
        backs = field_backs_commit(cap, t, f);
        if (retained) take[i] = (char)(backs ? 1 : 0);
        else take[i] = (char)((!backs && !template_carries_value(env, cap, t, f) && !named_by_deficiency(env, f->path)) ? 1 : 0);
    }
    for (i = 0; i < count; i++) {
        size_t m;
        int child = 0;
        if (!take[i]) continue;
        m = strlen(cap->fields[i].path);
        for (j = 0; j < count && !child; j++)
            if (j != i && take[j] && strncmp(cap->fields[j].path, cap->fields[i].path, m) == 0 && cap->fields[j].path[m] == '.') child = 1;
        if (child) continue;
        if (n++ > 0) sb_add(out, ",");
        sb_json_str(out, cap->fields[i].path);
    }
    return n;
}

/* RC579.10 D8: the exact field paths - nested ones included - that this envelope asks the model to supply or correct (the decisions
 * asked, then the fields the deficiencies name), each once, in reported order.  decision_answer_fields keeps its RC579.3 meaning (the
 * top-level members to add to the template); this names the precise nested path inside them.  Empty for an amendment conflict, as
 * decision_answer_fields is (the conflict is not a field to answer).  *nested = 1 when any listed path is dotted. */
static int answer_field_paths(sbuf *out, const pc_tx_envelope *env, int *nested)
{
    int d, j, k, n = 0;
    *nested = 0;
    if (strcmp(env->code, "AMENDMENT_CONFLICTS_WITH_COMMITTED_RECORD") == 0) return 0;
    for (d = 0; d < env->decision_count; d++) {
        int seen = 0;
        if (env->decisions[d].field[0] == '\0') continue;
        for (k = 0; k < d && !seen; k++) if (streq(env->decisions[k].field, env->decisions[d].field)) seen = 1;
        if (seen) continue;
        if (n++ > 0) sb_add(out, ",");
        sb_json_str(out, env->decisions[d].field);
        if (strchr(env->decisions[d].field, '.') != NULL) *nested = 1;
    }
    for (j = 0; j < env->deficiency_count; j++) {
        const char *f = env->deficiencies[j].field;
        int seen = 0;
        if (f[0] == '\0' || f[0] == '<') continue;   /* "<arguments>": the adapter's capacity overflow, not a field */
        for (k = 0; k < env->decision_count && !seen; k++) if (streq(env->decisions[k].field, f)) seen = 1;
        for (k = 0; k < j && !seen; k++) if (streq(env->deficiencies[k].field, f)) seen = 1;
        if (seen) continue;
        if (n++ > 0) sb_add(out, ",");
        sb_json_str(out, f);
        if (strchr(f, '.') != NULL) *nested = 1;
    }
    return n;
}

/* RC579.3: the answer template.  A decision is answered by calling the capability again, and a call must identify its request: the
 * identity fields (for acquisition: gap, target, the missing-fact statement) are free text the model re-typed from memory, and every
 * re-typing that differed by a word was a NEW scientific need (Task 9: the committed requests of TXN-1-94, -110 and -128 were
 * abandoned that way, and the semantic-cycle guard then refused the re-ask).  The engine therefore hands back the exact call that
 * identifies this transaction and satisfies static validation: identity values verbatim, every other required field at its sentinel
 * (or, where a sentinel would withdraw an answer that backs no committed step, at its recorded value).  The model adds the decision.
 * Rendered by the adapter's existing `result` path; no model-facing schema changes. */
static void attach_answer_template(pc_tx_envelope *env, const pc_tx_capability *cap, const pc_tx_txn *t)
{
    sbuf b = {0, 0, 0, 0};
    sbuf paths = {0, 0, 0, 0}, kept = {0, 0, 0, 0}, resend = {0, 0, 0, 0};   /* RC579.10 D8 */
    int npaths = 0, nkept = 0, nresend = 0, nested = 0;
    int i, first = 1, d;
    if (env == NULL || cap == NULL || t == NULL || env->result != NULL) return;
    sb_add(&b, "{\"decision_answer_template\":{");
    for (i = 0; i < cap->field_count; i++) {
        const pc_tx_field_spec *f = &cap->fields[i];
        const pc_tx_value *w;
        const pc_tx_field_presentation *pr;
        sbuf one = {0, 0, 0, 0};
        if (strchr(f->path, '.') != NULL || strstr(f->path, "[]") != NULL) continue;
        w = txn_get(t, f->path);
        pr = presentation_of(cap, f->path);
        if (f->cls == PC_TX_FIELD_IDENTITY) {
            if (w == NULL) continue;
            sb_json_value(&one, w);
        } else if (f->required) {
            if (w != NULL && !field_backs_commit(cap, t, f) && !named_by_deficiency(env, f->path) && !unnamed_model_input_refusal(env)) sb_json_value(&one, w);
            else if (pr != NULL && pr->sentinel == PC_TX_SENTINEL_EMPTY_STRING) sb_add(&one, "\"\"");
            else if (pr != NULL && pr->sentinel == PC_TX_SENTINEL_EMPTY_ARRAY) sb_add(&one, "[]");
            else if (pr != NULL && pr->sentinel == PC_TX_SENTINEL_FALSE) sb_add(&one, "false");
            else if (pr != NULL && pr->sentinel == PC_TX_SENTINEL_INTEGER) { char n[32]; sprintf(n, "%ld", pr->sentinel_integer); sb_add(&one, n); }
            else if (w != NULL && !((unnamed_model_input_refusal(env) || named_by_deficiency(env, f->path)) && !field_backs_commit(cap, t, f))) sb_json_value(&one, w);   /* RC584 WO-12 (I-12.3): no sentinel and the field is rejected (named) or may be (unnamed refusal): never echoed, also not when named */
            else continue;
        } else continue;
        if (!first) sb_add(&b, ",");
        first = 0;
        sb_json_str(&b, f->path); sb_add(&b, ":"); sb_add(&b, one.p);
        free(one.p);
    }
    sb_add(&b, "},\"decision_answer_instructions\":");
    {   /* RC579.10 D8: the RC579.3 sentence, then - only when it applies - what is retained, what must be sent again, and where nested
         * fields go.  The lists themselves follow decision_answer_fields below. */
        sbuf ins = {0, 0, 0, 0};
        sb_add(&paths, ""); sb_add(&kept, ""); sb_add(&resend, "");
        npaths = answer_field_paths(&paths, env, &nested);
        nkept = answer_field_list(&kept, env, cap, t, 1);
        nresend = answer_field_list(&resend, env, cap, t, 0);
        if (strcmp(env->code, "AMENDMENT_CONFLICTS_WITH_COMMITTED_RECORD") == 0)
            sb_add(&ins, "This value is already committed and cannot be replaced inside this request. To KEEP it and carry on, call this capability "
                         "again with decision_answer_template exactly as given (its [] or \"\" means 'not restated'); any decision still pending is then "
                         "asked. To CHANGE it, finish this request first, then make a new call with the new value that supersedes it.");
        else if (env->decision_count > 0)
            sb_add(&ins, "Answer by calling this capability again with decision_answer_template exactly as given, plus the decision field(s) named in "
                         "decisions_required. The template's values identify this request or are already committed; do not reword them.");
        else
        {   /* RC584 WO-12 (I-12.2): the text cites only the channels that are populated */
            sb_add(&ins, "This request is open and waiting for your correction. Call this capability again with decision_answer_template exactly as "
                         "given, changing only what this refusal asks you to correct (see its message, ");
            if (env->deficiency_count > 0) sb_add(&ins, "deficiencies and ");
            sb_add(&ins, "kernel_result). The template's values identify this request or are already committed; do not reword them.");
        }
        if (npaths > 0 && nested)
            sb_add(&ins, " decision_answer_field_paths names each field to supply or correct by its full path; a dotted path goes inside its parent "
                         "object (for a.b send a as an object containing b).");
        if (nkept > 0)
            sb_add(&ins, " The fields in decision_answer_retained_fields are already committed in this request: they are kept although the template "
                         "omits them or shows their empty value, and a different value for one is refused.");
        if (nresend > 0)
            sb_add(&ins, " The fields in decision_answer_resupply_fields were sent in an earlier call but are not committed yet: a call that leaves "
                         "them out CLEARS them, so send each one again (unchanged if it still holds) at its full path together with the template.");
        if (ins.oom || paths.oom || kept.oom || resend.oom) b.oom = 1;
        sb_json_str(&b, ins.p != NULL ? ins.p : "");
        free(ins.p);
    }
    sb_add(&b, ",\"decision_answer_fields\":[");
    {
        int n = 0, j, k;
        int amendment = (strcmp(env->code, "AMENDMENT_CONFLICTS_WITH_COMMITTED_RECORD") == 0);
        for (d = 0; d < env->decision_count && !amendment; d++) {
            if (n++ > 0) sb_add(&b, ",");
            sb_json_str(&b, env->decisions[d].field);
        }
        if (env->decision_count <= 0 && !amendment) {   /* the top-level fields the deficiencies name, once each, in the order reported */
            for (j = 0; j < env->deficiency_count; j++) {
                char top[PC_TX_NAME];
                size_t m = strcspn(env->deficiencies[j].field, ".[");
                int seen = 0;
                if (m == 0 || m >= sizeof top) continue;
                memcpy(top, env->deficiencies[j].field, m);
                top[m] = '\0';
                for (k = 0; k < j && !seen; k++)
                    if (strlen(env->deficiencies[k].field) >= m && strncmp(env->deficiencies[k].field, top, m) == 0 &&
                        strcspn(env->deficiencies[k].field, ".[") == m) seen = 1;
                if (seen) continue;
                if (n++ > 0) sb_add(&b, ",");
                sb_json_str(&b, top);
            }
        }
    }
    /* RC579.10 D8: names only - no committed value is echoed, so nothing committed becomes editable */
    sb_add(&b, "],\"decision_answer_field_paths\":[");
    sb_add(&b, paths.p);
    sb_add(&b, "],\"decision_answer_retained_fields\":[");
    sb_add(&b, kept.p);
    sb_add(&b, "],\"decision_answer_resupply_fields\":[");
    sb_add(&b, resend.p);
    sb_add(&b, "]}");
    free(paths.p); free(kept.p); free(resend.p);
    if (!b.oom) env->result = b.p; else free(b.p);
}

static void step_reset(pc_tx_step *s)
{
    s->state = PC_TX_STEP_PENDING;
    s->record_id[0] = '\0';
    free(s->blob);
    s->blob = NULL;
}

static int append_inline_record(int *count, char base[][PC_CANONICAL_ID_CAP], int *capacity,
                                char (**overflow)[PC_CANONICAL_ID_CAP], const char *identifier)
{
    int index, needed, next; void *grown; char *slot;
    if (identifier==NULL || identifier[0]=='\0' || memchr(identifier,'\0',PC_CANONICAL_ID_CAP)==NULL || *count<0 || *count==INT_MAX || *capacity<0 || (*capacity>0 && *overflow==NULL) ||
        (*count>PC_TX_MAX_RECORDS && (*overflow==NULL || *capacity<*count-PC_TX_MAX_RECORDS))) return 0;
    index=*count;
    if (index<PC_TX_MAX_RECORDS) slot=base[index];
    else {
        needed=index-PC_TX_MAX_RECORDS+1;
        if (needed>*capacity) {
            if (PC_FAULT_FAILS("C02.OWNER_RECORD_GROW")) return 0;
            if (*capacity>INT_MAX/2) return 0;
            next=(*capacity>0 ? *capacity*2 : PC_TX_MAX_RECORDS);
            if (next<needed) next=needed;
            if ((size_t)next>((size_t)-1)/sizeof(**overflow)) return 0;
            grown=realloc(*overflow,(size_t)next*sizeof(**overflow));
            if (grown==NULL) return 0;
            *overflow=grown; *capacity=next;
        }
        slot=(*overflow)[index-PC_TX_MAX_RECORDS];
    }
    scpy(slot,PC_CANONICAL_ID_CAP,identifier); (*count)++;
    return 1;
}

int pc_tx_step_io_add_extra_record(pc_tx_step_io *io, const char *identifier)
{
    return io!=NULL && append_inline_record(&io->extra_record_count,io->extra_record_ids,&io->extra_record_overflow_capacity,&io->extra_record_overflow,identifier);
}

static int io_extra_records_valid(const pc_tx_step_io *io)
{
    return io->extra_record_count>=0 && (io->extra_record_count<=PC_TX_MAX_RECORDS ||
        (io->extra_record_overflow!=NULL && io->extra_record_overflow_capacity>=io->extra_record_count-PC_TX_MAX_RECORDS));
}

static const char *io_extra_record_at(const pc_tx_step_io *io, int index)
{
    return (index<PC_TX_MAX_RECORDS ? io->extra_record_ids[index] : io->extra_record_overflow[index-PC_TX_MAX_RECORDS]);
}

int pc_tx_direct_outcome_add_record(pc_tx_direct_outcome *out, const char *identifier)
{
    return out!=NULL && append_inline_record(&out->record_count,out->record_ids,&out->record_overflow_capacity,&out->record_overflow,identifier);
}

static int direct_records_valid(const pc_tx_direct_outcome *out)
{
    return out->record_count>=0 && (out->record_count<=PC_TX_MAX_RECORDS ||
        (out->record_overflow!=NULL && out->record_overflow_capacity>=out->record_count-PC_TX_MAX_RECORDS));
}

static const char *direct_record_at(const pc_tx_direct_outcome *out, int index)
{
    return (index<PC_TX_MAX_RECORDS ? out->record_ids[index] : out->record_overflow[index-PC_TX_MAX_RECORDS]);
}

static void io_free(pc_tx_step_io *io)
{
    free(io->blob);
    io->blob = NULL;
    free(io->reason.facts);
    io->reason.facts = NULL;
    free(io->denial_facts);
    io->denial_facts = NULL;
    free(io->host_facts);
    io->host_facts = NULL;
    free(io->extra_record_overflow);
    io->extra_record_overflow=NULL;
    io->extra_record_overflow_capacity=0;
}

/* G5C16 R3 / RD-14: the refusing step's declaration and mutation-journal summary, carried unchanged into the envelope. */
static void env_carry_io(pc_tx_envelope *env, const pc_tx_step_io *io)
{
    if (env == NULL || io == NULL) return;
    env->provenance = io->provenance;
    env->declared_disposition = io->emitter_disposition;
    env->mutation = io->mutation;
    scpy(env->invariant, sizeof(env->invariant), io->invariant);
    free(env->host_facts);
    env->host_facts = (io->host_facts != NULL ? xstrdup(io->host_facts) : NULL);
    env->registry_gap = io->registry_gap;
    env->mj_seq = io->mj_seq;
    env->mj_closed = io->mj_closed;
    env->mj_aborted = io->mj_aborted;
    env->mj_levels_unwound = io->mj_levels_unwound;
    env->mj_owner_count = io->mj_owner_count;
    env->mj_syncs_unlabelled_owner = io->mj_syncs_unlabelled_owner;
    env->mj_overflow = io->mj_overflow;
    scpy(env->mj_first_path, sizeof(env->mj_first_path), io->mj_first_path);
}

/* G5C16 R7 (mechanisms §3.2): malformed owner counts and bounded dependency overflow are host invariants, never silent drops.
 * Returns 1 (and sets the envelope) when `count` exceeds `max`. */
static int capacity_invariant(pc_tx_envelope *env, const char *code, const char *capability, int count, int max)
{
    char ctx[PC_TX_NAME + 96];
    if (count <= max) return 0;
    snprintf(ctx, sizeof ctx, "capability=%.95s\ncount=%d\ncapacity=%d\n", capability != NULL ? capability : "", count, max);
    env_host_invariant(env, code, code, ctx, "An owner result carried more entries than the C02 envelope holds; nothing was dropped silently.");
    return 1;
}

static void take_io(pc_tx_step *s, pc_tx_step_io *io)
{
    free(s->blob);
    s->blob = io->blob;
    io->blob = NULL;
    scpy(s->record_id, sizeof(s->record_id), io->record_id);
}

/* Rev5 closure (Haiku W1-26-007): the one dependency copier checks capacity itself (G5C16 R7), so no caller can drop a
 * dependency silently.  Returns 1 (envelope set to the DEPENDENCY_CAPACITY host invariant, nothing copied) when the owner's
 * dependencies do not fit. */
static int add_deps(pc_tx_envelope *env, const pc_tx_step_io *io, const char *capability)
{
    int i;
    if (capacity_invariant(env, "DEPENDENCY_CAPACITY", capability, env->dependency_count + io->dependency_count, PC_TX_MAX_DEPS))
        return 1;
    for (i = 0; i < io->dependency_count; i++)
        env->dependencies[env->dependency_count++] = io->dependencies[i];
    return 0;
}

enum { RUN_CONTINUE = 0, RUN_STOP, RUN_RETRY, RUN_DEPENDENCY, RUN_WAIT };

/* RC578 PD-1 (execution-time obligation-capacity refusal).  A journaled transaction whose step asked for an obligation that
 * the full ledger refused has opened nothing.  Its journal record would otherwise stay OPEN and be re-admitted on every
 * repetition.  It is withdrawn to SUPERSEDED (the existing terminal state, archived by the existing archiver) only on
 * affirmative proof that nothing was executed: the refusing step declared PC_MUT_NONE, declared no records or dependencies,
 * its own mutation journal (when one is carried) shows a closed, unaborted, non-overflowed journal with no owner write or
 * unlabelled sync (RC578 A1),
 * no earlier step of this transaction was applied, and nothing is armed or waiting.  Any other declaration (undeclared,
 * ROLLED_BACK, DECLARED, UNKNOWN) keeps the transaction OPEN for canonical owner recovery.  The archiver is not run here: the
 * caller still holds the transaction pointer. */
/* RC578 A1: a journal the refusing step carried must itself prove that nothing was written (see step_journal_clear). */
static int step_journal_clear(const pc_tx_step_io *io)
{
    if (io->mj_seq == 0UL) return 1;   /* no journal: the declaration stands alone (see R1) */
    return io->mj_closed == 1 && io->mj_aborted == 0 && io->mj_overflow == 0 && io->mj_levels_unwound == 0U &&
           io->mj_owner_count == 0UL && io->mj_syncs_unlabelled_owner == 0UL;
}

static int txn_withdraw_unexecuted(pc_tx_engine *e, pc_tx_txn *t, int step, int mutation, int records, int deps, int journal_clear)
{
    int k;
    if (e == NULL || t == NULL || t->state != PC_TX_TXN_OPEN || step < 0 || step >= PC_TX_MAX_STEPS) return 0;
    if (mutation != PC_MUT_NONE || records != 0 || deps != 0 || t->wait_dependency_active || !journal_clear) return 0;
    for (k = 0; k < step; k++)
        if (t->steps[k].state != PC_TX_STEP_PENDING || t->steps[k].record_id[0] != '\0') return 0;
    t->state = PC_TX_TXN_SUPERSEDED;
    if (!persist_txn(e, t)) { t->state = PC_TX_TXN_OPEN; return 0; }
    return 1;
}

/* Rev5 R1: the transaction's durable scientific records (one per applied step that committed one), for the recovery disclosure. */
static int collect_durable_records(pc_tx_envelope *env, const pc_tx_txn *t, int step_count, const pc_tx_capability *cap)
{
    int i;
    env->durable_record_count = 0;
    for (i = 0; i < step_count && i < PC_TX_MAX_STEPS; i++) {
        if (t->steps[i].state != PC_TX_STEP_APPLIED || t->steps[i].record_id[0] == '\0') continue;
        if (!env_append_record(env,t->steps[i].record_id,1,1)) return 0;
    }
    if (cap != NULL && cap->durable_records != NULL) {   /* the owner's receipt names every record of the commit, not only the step's own */
        char (*more)[PC_CANONICAL_ID_CAP]=NULL, (*previous)[PC_CANONICAL_ID_CAP]=NULL;
        int limit=PC_TX_MAX_RECORDS, n, x, previous_count=0;
        for (;;) {
            void *grown;
            if ((size_t)limit>((size_t)-1)/sizeof(*more)) { free(previous); free(more); return 0; }
            grown=realloc(more,(size_t)limit*sizeof(*more));
            if (grown==NULL) { free(previous); free(more); return 0; }
            more=grown;
            memset(more,0,(size_t)limit*sizeof(*more));
            n=cap->durable_records(cap->user,t,more,limit);
            if (n<0 || n>limit || n<previous_count) { free(previous); free(more); return 0; }
            for (x=0;x<previous_count;x++) if (memchr(previous[x],'\0',PC_CANONICAL_ID_CAP)==NULL || memchr(more[x],'\0',PC_CANONICAL_ID_CAP)==NULL || strncmp(previous[x],more[x],PC_CANONICAL_ID_CAP)!=0) { free(previous); free(more); return 0; }
            free(previous); previous=NULL; previous_count=0;
            if (n<limit) break;
            if (limit>INT_MAX/2) { free(more); return 0; }
            previous=malloc((size_t)n*sizeof(*previous));
            if (previous==NULL) { free(more); return 0; }
            memcpy(previous,more,(size_t)n*sizeof(*previous)); previous_count=n;
            limit*=2;
        }
        for (x=0;x<n;x++) if (more[x][0]=='\0' || !env_append_record(env,more[x],1,1)) { free(more); return 0; }
        free(more);
    }
    return 1;
}

/* Rev5 K1 (Haiku B3-015): the single resolution of an ARMED step (the owner's effect may or may not have landed).  Used by run_step
 * and by the amendment branch of invoke_body: an amendment must never reset an ARMED step to PENDING without first asking the
 * owner, or the effect runs a second time.  ADOPTED: the exact commit is now APPLIED.  RESET: the owner says nothing landed (or
 * restored its pre-state); the step is PENDING.  DIVERGED: retained state cannot be attributed; env carries the host fault. */
/* Completion of a failed owner attempt is distinct from successful
 * application and from unknown isolation. Only the registered owner can
 * supply the exact retained refusal. The core owns its terminal publication. */
static int completed_refusal_io_valid(const pc_tx_step_io *io)
{
    int declared;
    if (io->disposition==PC_TX_REFUSE_MODEL_OBLIGATION) declared=PC_DISP_MODEL_OBLIGATION;
    else if (io->disposition==PC_TX_REFUSE_SCIENTIFIC) declared=PC_DISP_SCIENTIFIC;
    else if (io->disposition==PC_TX_REFUSE_CAPABILITY_ADMISSIBILITY) declared=PC_DISP_CAPABILITY_ADMISSIBILITY;
    else if (io->disposition==PC_TX_REFUSE_TASK_REQUIREMENT) declared=PC_DISP_TASK_REQUIREMENT;
    else return 0;
    return io->emitter_disposition==declared && io->provenance!=PC_PROV_HOST &&
        pc_refusal_disposition_allowed(io->provenance,declared) &&
        (io->mutation==PC_MUT_NONE || io->mutation==PC_MUT_ROLLED_BACK) &&
        io->code[0]!='\0' && io->blob!=NULL && io->blob[0]!='\0' && !io->registry_gap &&
        !io->scientific_commit && io->record_id[0]=='\0' && io->extra_record_count==0 &&
        io->dependency_count==0 && io->mj_seq!=0UL && io->mj_closed==1 && !io->mj_aborted &&
        !io->mj_overflow && io->mj_levels_unwound==0U && io->mj_syncs_unlabelled_owner==0UL &&
        (io->mutation!=PC_MUT_NONE || io->mj_owner_count==0UL) &&
        (io->disposition!=PC_TX_REFUSE_SCIENTIFIC ||
            (io->reason.authority[0]!='\0' && streq(io->reason.code,io->code) && io->reason.facts!=NULL));
}

static int same_completed_refusal(const pc_tx_step_io *a,const pc_tx_step_io *b)
{
    return a->disposition==b->disposition && a->provenance==b->provenance &&
        a->emitter_disposition==b->emitter_disposition && a->mutation==b->mutation && a->registry_gap==b->registry_gap &&
        (a->blob==NULL || streq(a->blob,b->blob)) &&
        streq(a->code,b->code) && streq(a->invariant,b->invariant) && streq(a->host_facts,b->host_facts) &&
        streq(a->reason.authority,b->reason.authority) && streq(a->reason.code,b->reason.code) &&
        streq(a->reason.facts,b->reason.facts) && streq(a->denial_facts,b->denial_facts) &&
        a->scientific_commit==b->scientific_commit && streq(a->record_id,b->record_id) &&
        a->extra_record_count==b->extra_record_count && a->dependency_count==b->dependency_count &&
        a->mj_seq==b->mj_seq && a->mj_closed==b->mj_closed && a->mj_aborted==b->mj_aborted &&
        a->mj_levels_unwound==b->mj_levels_unwound && a->mj_owner_count==b->mj_owner_count &&
        a->mj_syncs_unlabelled_owner==b->mj_syncs_unlabelled_owner && a->mj_overflow==b->mj_overflow &&
        streq(a->mj_first_path,b->mj_first_path);
}

/* An unrelated direct obligation is not an effect of this attempt.  A
 * relationship mentioning the attempt is accepted only if both endpoints
 * identify the same model-refusal step; all other relationships fail closed. */
static int completed_refusal_obligations(pc_tx_engine *e,const pc_tx_txn *t,
                                         const pc_tx_step_io *proof,pc_tx_envelope *env,int retire)
{
    int i,j; char target[PC_TX_TEXT]; size_t n=strlen(t->transaction_id);
    if (snprintf(target,sizeof(target),"%s#1",t->transaction_id)>=(int)sizeof(target)) return 0;
    for (i=0;i<e->nobls;i++) {
        pc_tx_obligation *o=e->obls[i]; int owned, targeted, exact, active, retry;
        active=(o->state==PC_TX_OBL_OPEN || o->state==PC_TX_OBL_DEFERRED);
        retry=(o->state==PC_TX_OBL_INVALIDATED && streq(o->close_reason,"MOOT") && streq(o->closed_by,"OWNER_SUPERSESSION"));
        if (!active && !retry) continue;
        owned=streq(o->opened_by,t->transaction_id);
        targeted=strncmp(o->target,t->transaction_id,n)==0 && (o->target[n]=='\0' || o->target[n]=='#');
        if (!owned && !targeted) continue;
        exact=owned && streq(o->target,target) && proof!=NULL && proof->disposition==PC_TX_REFUSE_MODEL_OBLIGATION &&
            streq(o->obligation_class,proof->obligation.obligation_class) &&
            streq(o->refusing,proof->obligation.refusing) && streq(o->satisfier,proof->obligation.satisfier) &&
            streq(o->predicate,proof->obligation.predicate) && streq(o->predicate_authority,proof->obligation.predicate_authority) &&
            o->provider==proof->obligation.predicate_provider && o->scopes==proof->obligation.scopes &&
            o->provenance==proof->provenance && o->declared_disposition==proof->emitter_disposition &&
            o->mutation==proof->mutation && o->satisfier_count==proof->obligation.satisfier_count;
        for (j=0;exact && j<o->satisfier_count;j++)
            if (o->satisfier_indices[j]!=proof->obligation.satisfier_indices[j]) exact=0;
        if (!exact) { if (active) return 0; continue; }
        if (retire) {
            if (active) obl_close(e,o,PC_TX_OBL_INVALIDATED,"MOOT","OWNER_SUPERSESSION",env);
            else persist_obl(e,o); /* retry a possibly published but unsynced invalidation */
            if (e->io_failed) return 0;
        }
    }
    return 1;
}


static int finish_completed_refusal_body(pc_tx_engine *e,pc_tx_txn *t,const pc_tx_step_io *live,
                                         pc_tx_envelope *env,int archived)
{
    const pc_tx_capability *cap; pc_tx_step_io proof; pc_tx_step_state refused_state;
    char *payload=NULL,*final=NULL; int verdict,rc=0;
    if (e==NULL || t==NULL || e->broken || t->capability<0 || e->cap_unbound[t->capability]) return 0;
    cap=&e->caps[t->capability];
    if (cap->completed_refusal==NULL || !cap->journaled || cap->step_count!=2 || cap->steps==NULL ||
        cap->steps[0].owner!=PC_TX_OWNER_HOST || cap->steps[0].effect!=PC_TX_EFFECT_NONE ||
        cap->steps[1].owner!=PC_TX_OWNER_KERNEL ||
        (cap->steps[1].effect!=PC_TX_EFFECT_SCIENTIFIC && cap->steps[1].effect!=PC_TX_EFFECT_CONTROL) ||
        t->steps[0].state!=PC_TX_STEP_APPLIED ||
        t->steps[0].record_id[0]!='\0' || t->steps[1].record_id[0]!='\0' || t->wait_dependency_active ||
        (t->state!=PC_TX_TXN_OPEN && t->state!=PC_TX_TXN_SUPERSEDED) ||
        (t->steps[1].state!=PC_TX_STEP_ARMED && t->steps[1].state!=PC_TX_STEP_REFUSED && t->steps[1].state!=PC_TX_STEP_PENDING) ||
        (t->state==PC_TX_TXN_SUPERSEDED && (t->final_result==NULL || t->steps[1].state==PC_TX_STEP_ARMED)) ||
        (archived && t->state!=PC_TX_TXN_SUPERSEDED)) return 0;
    memset(&proof,0,sizeof(proof));
    proof.recovery_context=(live!=NULL ? PC_TX_RECONCILE_CONTEXT_INLINE : PC_TX_RECONCILE_CONTEXT_BOUNDARY);
    verdict=cap->completed_refusal(cap->user,t,1,&proof);
    if (verdict==0) { io_free(&proof); return 0; }
    if (verdict<0 || !completed_refusal_io_valid(&proof) || (live!=NULL && !same_completed_refusal(live,&proof)) ||
        (t->steps[1].blob!=NULL && !streq(t->steps[1].blob,proof.blob)) ||
        (t->final_result!=NULL && !streq(t->final_result,proof.blob))) {
        if (env!=NULL) {
            env_set(env,PC_TX_OUT_HOST_INCONSISTENCY,"OWNER_MUTATION_RECEIPT_RESULT_INVALID",
                "The retained failed owner outcome is unavailable or inconsistent; the attempt was not retired.");
            env->mutation=PC_MUT_UNKNOWN;
        }
        io_free(&proof); return -1;
    }
    if (!completed_refusal_obligations(e,t,&proof,env,0)) {
        if (t->state==PC_TX_TXN_SUPERSEDED) {
            scpy(e->failed_refusal_retirement,sizeof(e->failed_refusal_retirement),t->transaction_id);
            io_free(&proof); return -1;
        }
        io_free(&proof); return 0;
    }
    refused_state=(proof.disposition==PC_TX_REFUSE_SCIENTIFIC ? PC_TX_STEP_REFUSED : PC_TX_STEP_PENDING);
    if (t->state==PC_TX_TXN_SUPERSEDED && t->steps[1].state!=refused_state) { io_free(&proof); return -1; }
    if (t->state==PC_TX_TXN_OPEN) {
        payload=xstrdup(proof.blob); final=xstrdup(proof.blob);
        if (payload==NULL || final==NULL) { free(payload); free(final); io_free(&proof); return -1; }
        free(t->steps[1].blob); t->steps[1].blob=payload;
        free(t->final_result); t->final_result=final;
        t->steps[1].state=refused_state;
        /* Retain the failed outcome while OPEN before terminal publication.
         * Either interrupted prefix can be completed without executing it. */
        if (!persist_txn(e,t)) goto publication_failed;
        t->state=PC_TX_TXN_SUPERSEDED;
        if (!persist_txn(e,t)) goto publication_failed;
    } else if (!archived && (t->rev5_recovered || streq(e->failed_refusal_retirement,t->transaction_id))) {
        /* A prior write may have installed visible bytes but reported failed
         * durability. Exact recovery confirms publication before continuing. */
        if (!persist_txn(e,t)) goto publication_failed;
    }
    if (!completed_refusal_obligations(e,t,&proof,env,1)) goto publication_failed;
    t->rev5_recovered=0; /* this completed failure's terminal and obligation publications are confirmed */
    if (streq(e->failed_refusal_retirement,t->transaction_id)) e->failed_refusal_retirement[0]='\0';
    if (env!=NULL) {
        env->crossing_token=PC_TX_CROSSING_TOKEN;
        scpy(env->capability,sizeof(env->capability),t->capability_name);
        scpy(env->transaction_id,sizeof(env->transaction_id),t->transaction_id);
        env_carry_io(env,&proof);
        if (proof.disposition==PC_TX_REFUSE_MODEL_OBLIGATION) {
            int k;
            for (k=0;k<proof.deficiency_count;k++)
                env_def(env,proof.deficiencies[k].kind,proof.deficiencies[k].field,
                        proof.deficiencies[k].expected,proof.deficiencies[k].allowed);
            if (proof.deficiency_count>0) env_sort_defs(env);
            env_set(env,PC_TX_OUT_NEEDS_MODEL_DECISION,proof.code,"");
        } else if (proof.disposition==PC_TX_REFUSE_SCIENTIFIC) {
            env_set(env,PC_TX_OUT_SCIENTIFIC_ADMISSIBILITY_DENIAL,proof.code,"");
            env_take_reason(env,&proof.reason);
        } else {
            free(env->denial_facts); env->denial_facts=proof.denial_facts; proof.denial_facts=NULL;
            env_set(env,(proof.disposition==PC_TX_REFUSE_CAPABILITY_ADMISSIBILITY ?
                PC_TX_OUT_CAPABILITY_ADMISSIBILITY_DENIAL : PC_TX_OUT_TASK_REQUIREMENT_UNMET),proof.code,"");
        }
    }
    rc=1;
    io_free(&proof); return rc;
publication_failed:
    scpy(e->failed_refusal_retirement,sizeof(e->failed_refusal_retirement),t->transaction_id);
    io_free(&proof); return -1;
}

static int resolve_armed_step(pc_tx_engine *e, pc_tx_envelope *env, int ci, pc_tx_txn *t, int i, int journaled, int present_replayed_refusal)
{
    const pc_tx_capability *cap = &e->caps[ci];
    pc_tx_step *s = &t->steps[i];
    pc_tx_step_io io;
    pc_tx_reconcile_result rr;
    if (i==1 && cap->completed_refusal!=NULL) {
        int completed=finish_completed_refusal_body(e,t,NULL,env,0);
        if (completed>0) return ARMED_COMPLETED_REFUSAL;
        if (completed<0) return ARMED_DIVERGED;
    }
    memset(&io, 0, sizeof(io));
    io.recovery_context=PC_TX_RECONCILE_CONTEXT_INLINE;
    rr = (cap->reconcile_armed != NULL ? cap->reconcile_armed(cap->user, t, i, &io) : PC_TX_RECONCILE_DIVERGED);
    if (rr == PC_TX_RECONCILE_UNKNOWN_ISOLATED) {
        io_free(&io);
        if (env!=NULL) {
            env_set(env, PC_TX_OUT_HOST_INCONSISTENCY, "ARMED_STEP_REQUIRES_BOUNDARY_RECOVERY", "The uncertain step requires boundary recovery.");
            env->mutation=PC_MUT_UNKNOWN;
        }
        return ARMED_DIVERGED;
    }
    if (rr == PC_TX_RECONCILE_ADOPT) {
        take_io(s, &io);
        io_free(&io);
        s->state = PC_TX_STEP_APPLIED;       /* exact commit adopted; no second mint */
        env->recovery_origin = PC_TX_RECOVERY_ADOPTED_AFTER_INTERRUPTION;   /* Rev5 R1 */
        t->rev5_adopted = 1;
        if (journaled) persist_txn(e, t);
        return ARMED_ADOPTED;
    }
    if (rr == PC_TX_RECONCILE_REPLAY_COMMITTED_REFUSAL) {
        int x;
        /* The owner witnessed a committed effect and supplied its read-only
         * capability refusal. Keep ARMED: neither an amendment nor a retry
         * may re-dispatch the effect as though nothing had committed. */
        if (io.disposition != PC_TX_REFUSE_CAPABILITY_ADMISSIBILITY || io.emitter_disposition != PC_DISP_CAPABILITY_ADMISSIBILITY || !pc_refusal_disposition_allowed(io.provenance,io.emitter_disposition) || io.mutation != PC_MUT_NONE || io.code[0] == '\0' || !io_extra_records_valid(&io)) {
            io_free(&io);
            env_set(env, PC_TX_OUT_HOST_INCONSISTENCY, "COMMITTED_REFUSAL_REPLAY_INVALID", "The owner did not provide a read-only capability refusal.");
            env->mutation = PC_MUT_UNKNOWN;
            return ARMED_DIVERGED;
        }
        if (!present_replayed_refusal) { io_free(&io); return ARMED_REPLAYED_REFUSAL; }
        env_carry_io(env, &io);
        scpy(env->transaction_id, sizeof(env->transaction_id), t->transaction_id);
        if (!collect_durable_records(env,t,cap->step_count,cap)) { io_free(&io); env_disclosure_error(env); return ARMED_DIVERGED; }
        for (x = -1; x < io.extra_record_count; x++) {
            const char *record = (x < 0 ? io.record_id : io_extra_record_at(&io,x));
            if (record[0] == '\0') { if (x<0) continue; io_free(&io); env_disclosure_error(env); return ARMED_DIVERGED; }
            if (!env_append_record(env,record,1,1)) { io_free(&io); env_disclosure_error(env); return ARMED_DIVERGED; }
        }
        free(env->denial_facts); env->denial_facts = io.denial_facts; io.denial_facts = NULL;
        env_set(env, PC_TX_OUT_CAPABILITY_ADMISSIBILITY_DENIAL, io.code, "");
        env->recovery_origin = PC_TX_RECOVERY_ADOPTED_AFTER_INTERRUPTION;
        t->rev5_adopted = 1;
        io_free(&io);
        return ARMED_REPLAYED_REFUSAL;
    }
    if (rr == PC_TX_RECONCILE_CONTINUE_PREPARED_REUSE) {
        if (io.mutation != PC_MUT_NONE || io.record_id[0] != '\0' || io.extra_record_count != 0 || io.scientific_commit) {
            io_free(&io); env_set(env, PC_TX_OUT_HOST_INCONSISTENCY, "PREPARED_REUSE_CONTINUATION_INVALID", "The owner did not provide a control-only continuation witness."); env->mutation=PC_MUT_UNKNOWN; return ARMED_DIVERGED;
        }
        if (!present_replayed_refusal) { io_free(&io); return ARMED_CONTINUE_EFFECT; }
        scpy(env->transaction_id,sizeof(env->transaction_id),t->transaction_id);
        if (!collect_durable_records(env,t,cap->step_count,cap)) { io_free(&io); env_disclosure_error(env); return ARMED_DIVERGED; }
        env->recovery_origin=PC_TX_RECOVERY_ADOPTED_AFTER_INTERRUPTION; t->rev5_adopted=1; io_free(&io); return ARMED_CONTINUE_EFFECT;
    }
    if (rr == PC_TX_RECONCILE_CONTINUE_ATTRIBUTED_EFFECT) {
        int x;
        if (io.mutation != PC_MUT_NONE || io.record_id[0] == '\0' || !io_extra_records_valid(&io)) {
            io_free(&io); env_set(env, PC_TX_OUT_HOST_INCONSISTENCY, "ATTRIBUTED_EFFECT_CONTINUATION_INVALID", "The owner did not identify a retained partial effect."); env->mutation = PC_MUT_UNKNOWN; return ARMED_DIVERGED;
        }
        if (!present_replayed_refusal) { io_free(&io); return ARMED_CONTINUE_EFFECT; }
        scpy(env->transaction_id, sizeof(env->transaction_id), t->transaction_id);
        if (!collect_durable_records(env,t,cap->step_count,cap)) { io_free(&io); env_disclosure_error(env); return ARMED_DIVERGED; }
        for (x=-1; x<io.extra_record_count; x++) {
            const char *record=(x<0 ? io.record_id : io_extra_record_at(&io,x)); if (record[0]=='\0') { io_free(&io); env_disclosure_error(env); return ARMED_DIVERGED; }
            if (!env_append_record(env,record,1,1)) { io_free(&io); env_disclosure_error(env); return ARMED_DIVERGED; }
        }
        env->recovery_origin=PC_TX_RECOVERY_ADOPTED_AFTER_INTERRUPTION; t->rev5_adopted=1; io_free(&io); return ARMED_CONTINUE_EFFECT;
    }
    if (rr == PC_TX_RECONCILE_DIVERGED) {
        env_carry_io(env, &io);
        env_set(env, PC_TX_OUT_HOST_INCONSISTENCY, io.code[0] ? io.code : "ARMED_STATE_DIVERGED",
            "A journaled step was armed before an interruption and retained state advanced differently.");
        /* V3 (C-01 family): the owner cannot attribute the retained state of an armed step, so a write may have happened and its
         * outcome is unknown.  The envelope says so (never an absent declaration, which reads as no effect). */
        env->mutation = PC_MUT_UNKNOWN;
        io_free(&io);
        return ARMED_DIVERGED;
    }
    io_free(&io);
    step_reset(s);
    return ARMED_RESET;
}

/* Rev5 txn C-01 (V3: the one rule for every host-failure exit of run_step): a host failure that declares a possible owner effect
 * (UNKNOWN or DECLARED) leaves the step ARMED, never PENDING, so the next run resolves it with the owner (reconcile_armed: ADOPT,
 * NOT_COMMITTED, DIVERGED) and cannot dispatch the owner a second time over an effect that may have landed.  NONE, ROLLED_BACK and
 * undeclared stay PENDING. */
static pc_tx_step_state host_failure_state(int mutation)
{
    return (mutation == PC_MUT_UNKNOWN || mutation == PC_MUT_DECLARED) ? PC_TX_STEP_ARMED : PC_TX_STEP_PENDING;
}

static int run_step(pc_tx_engine *e, pc_tx_envelope *env, int ci, pc_tx_txn *t, int i, int journaled)
{
    const pc_tx_capability *cap = &e->caps[ci];
    pc_tx_step *s = &t->steps[i];
    pc_tx_step_io io;
    pc_tx_step_result r;
    char target[PC_TX_TEXT];
    pc_tx_obligation *o;

    memset(&io, 0, sizeof(io));
    if (s->state == PC_TX_STEP_ARMED) {
        int ar = resolve_armed_step(e, env, ci, t, i, journaled, 1);
        if (ar == ARMED_ADOPTED) return RUN_CONTINUE;
        if (ar == ARMED_DIVERGED || ar == ARMED_REPLAYED_REFUSAL || ar == ARMED_COMPLETED_REFUSAL) return RUN_STOP;
    }
    if (cap->execute == NULL) {
        env_set(env, PC_TX_OUT_HOST_INCONSISTENCY, "STEP_HAS_NO_IMPLEMENTATION", "");
        return RUN_STOP;
    }
    if (journaled && e->io_failed) {
        /* Rev5 K1 (A4; Haiku B3 harness mask 128): an authoritative write of this call already failed, so the durability gate
         * will return the engine to the durable state.  No owner effect may run on top of a journal that will be discarded. */
        env_set(env, PC_TX_OUT_HOST_INCONSISTENCY, "JOURNAL_NOT_DURABLE_BEFORE_EFFECT",
            "The step was not executed because an earlier journal write of this call did not become durable.");
        return RUN_STOP;
    }
    s->state = PC_TX_STEP_ARMED;
    if (journaled && !persist_txn(e, t)) {
        s->state = PC_TX_STEP_PENDING;
        env_set(env, PC_TX_OUT_HOST_INCONSISTENCY, "JOURNAL_ARM_FAILED",
            "The step was not executed because its arm record could not be persisted.");
        return RUN_STOP;
    }
    memset(&io, 0, sizeof(io));
    r = cap->execute(cap->user, t, i, &io);
    if (snprintf(target, sizeof target, "%s#%d", t->transaction_id, i) >= (int)sizeof target) {
        env_set(env, PC_TX_OUT_HOST_INCONSISTENCY, "OBLIGATION_TARGET_CAPACITY", "");
        io_free(&io);
        return RUN_STOP;
    }
    switch (r) {
    case PC_TX_STEP_OK:
        take_io(s, &io);
        free(io.reason.facts);
        io.reason.facts = NULL;
        s->state = PC_TX_STEP_APPLIED;
        if (journaled && !persist_txn(e, t)) {
            env_set(env, PC_TX_OUT_HOST_INCONSISTENCY, "JOURNAL_POSTCOMMIT_FAILED",
                "The step committed but its journal entry could not be written; recovery adopts it.");
            env->mutation=PC_MUT_UNKNOWN;
            io_free(&io);
            return RUN_STOP;
        }
        if (io.scientific_commit && s->record_id[0] != '\0') {
            int x;
            if (!io_extra_records_valid(&io)) {
                if (io.extra_record_count>PC_TX_MAX_RECORDS) (void)capacity_invariant(env,"RECORD_CAPACITY",cap->name,io.extra_record_count,PC_TX_MAX_RECORDS);
                else env_set(env,PC_TX_OUT_HOST_INCONSISTENCY,"RECORD_CAPACITY","The owner's record declaration is invalid.");
                env->mutation=PC_MUT_UNKNOWN; io_free(&io); return RUN_STOP;
            }
            env->committed = 1;
            if (!env_append_record(env,s->record_id,0,0)) { env_disclosure_error(env); io_free(&io); return RUN_STOP; }
            for (x = 0; x < io.extra_record_count; x++)
                if (!env_append_record(env,io_extra_record_at(&io,x),0,0)) { env_disclosure_error(env); io_free(&io); return RUN_STOP; }
        }
        if (add_deps(env, &io, cap->name)) { env->mutation = PC_MUT_UNKNOWN; io_free(&io); return RUN_STOP; }   /* effect already durable */
        io_free(&io);
        return (io.dependency_count > 0 ? RUN_DEPENDENCY : RUN_CONTINUE);
    case PC_TX_STEP_REFUSE:
        env_carry_io(env, &io);   /* G5C16 R3: the emitter's declaration, unchanged */
        if (journaled && cap->completed_refusal!=NULL) {
            int completed=finish_completed_refusal_body(e,t,&io,env,0);
            if (completed!=0) {
                if (completed<0 && !e->io_failed && env->outcome!=PC_TX_OUT_HOST_INCONSISTENCY) {
                    env_set(env,PC_TX_OUT_HOST_INCONSISTENCY,"OWNER_MUTATION_RECEIPT_RESULT_INVALID",
                        "The failed owner outcome could not be retained safely; the attempt remains unresolved.");
                    env->mutation=PC_MUT_UNKNOWN;
                }
                io_free(&io); return RUN_STOP;
            }
        }
        if (io.scientific_commit) {
            int x;
            if (io.mutation!=PC_MUT_DECLARED || io.record_id[0]=='\0' || !io_extra_records_valid(&io)) {
                io_free(&io); s->state=PC_TX_STEP_ARMED; if (journaled) persist_txn(e,t);
                env_set(env,PC_TX_OUT_HOST_INCONSISTENCY,"REFUSAL_COMMIT_DECLARATION_INVALID","The refusal's newly committed effects cannot be disclosed safely."); env->mutation=PC_MUT_UNKNOWN; return RUN_STOP;
            }
            env->committed=1;
            for (x=-1;x<io.extra_record_count;x++) {
                const char *record=(x<0?io.record_id:io_extra_record_at(&io,x));
                if (record[0]=='\0') { io_free(&io); s->state=PC_TX_STEP_ARMED; if (journaled) persist_txn(e,t); env_set(env,PC_TX_OUT_HOST_INCONSISTENCY,"REFUSAL_COMMIT_DECLARATION_INVALID","A declared record identity is missing."); env->mutation=PC_MUT_UNKNOWN; return RUN_STOP; }
                if (!env_append_record(env,record,0,1)) { io_free(&io); s->state=PC_TX_STEP_ARMED; if (journaled) persist_txn(e,t); env_disclosure_error(env); return RUN_STOP; }
            }
        }
        if (io.disposition == PC_TX_REFUSE_MODEL_OBLIGATION) {
            /* G5C16 R5 (mechanisms §1.4, S1): no obligation without an offered satisfier */
            int count = io.obligation.satisfier_count;
            unsigned short one[1];
            const unsigned short *idx = io.obligation.satisfier_indices;
            pc_tx_refusal_disposition od = PC_TX_REFUSE_MODEL_OBLIGATION;
            int rule;
            if (count <= 0) {   /* a request naming one satisfier by name only */
                int k = PCCanonicalCapabilityAuthorityIndex(io.obligation.satisfier[0] ? io.obligation.satisfier : cap->name);
                if (k >= 0 && k <= 65535) { one[0] = (unsigned short)k; idx = one; count = 1; }
            }
            rule = offer_rule(e, env, io.code[0] ? io.code : io.obligation.obligation_class,
                              io.obligation.refusing[0] ? io.obligation.refusing : cap->name, count, idx, &od);
            if (rule <= 0) {
                io_free(&io);
                s->state = PC_TX_STEP_PENDING;   /* fail closed: nothing committed, nothing opened */
                if (journaled) persist_txn(e, t);
                return RUN_STOP;
            }
        }
        if (io.disposition == PC_TX_REFUSE_SCIENTIFIC) {
            free(io.blob);
            io.blob = NULL;
            s->state = PC_TX_STEP_REFUSED;
            if (journaled) persist_txn(e, t);
            env_set(env, PC_TX_OUT_SCIENTIFIC_ADMISSIBILITY_DENIAL, io.reason.code, "");
            env_take_reason(env, &io.reason);   /* propagated unchanged and lossless; never an obligation */
            io_free(&io);
            return RUN_STOP;
        }
        if (io.disposition == PC_TX_REFUSE_TASK_REQUIREMENT) {
            free(env->denial_facts);
            env->denial_facts = io.denial_facts;
            io.denial_facts = NULL;
            io_free(&io);
            s->state = PC_TX_STEP_PENDING;
            if (journaled) persist_txn(e, t);
            env_set(env, PC_TX_OUT_TASK_REQUIREMENT_UNMET, io.code, "");
            return RUN_STOP;
        }
        if (io.disposition == PC_TX_REFUSE_CAPABILITY_ADMISSIBILITY) {
            /* not admissible now: nothing is opened, nothing scientific is created, the step stays pending (§7.2 sibling) */
            free(env->denial_facts);
            env->denial_facts = io.denial_facts;
            io.denial_facts = NULL;
            io_free(&io);
            s->state = PC_TX_STEP_PENDING;
            if (journaled) persist_txn(e, t);
            env_set(env, PC_TX_OUT_CAPABILITY_ADMISSIBILITY_DENIAL, io.code, "");
            return RUN_STOP;
        }
        io_free(&io);
        /* V3 (C-01 family): a host-internal refusal is the same host failure as the default branch below; one state rule */
        s->state = (io.disposition == PC_TX_REFUSE_HOST_INTERNAL ? host_failure_state(io.mutation) : PC_TX_STEP_PENDING);
        if (journaled) persist_txn(e, t);
        if (io.disposition == PC_TX_REFUSE_HOST_INTERNAL) {
            /* a host failure is a host incident: no obligation, the step stays PENDING (ARMED when an effect may have landed) for the
             * continuation junction (§7.5) */
            env_set(env, PC_TX_OUT_HOST_INCONSISTENCY, io.code, "");
            return RUN_STOP;
        }
        e->decl_provenance = io.provenance; e->decl_disposition = io.emitter_disposition; e->decl_mutation = io.mutation;
        o = obl_open(e, env, io.obligation.obligation_class,
                     io.obligation.target[0] ? io.obligation.target : target,
                     io.obligation.satisfier[0] ? io.obligation.satisfier : cap->name,
                     io.obligation.scopes, &io.obligation.blocked_by, t->transaction_id, -1, "", "",
                     &io.obligation);
        e->decl_provenance = e->decl_disposition = e->decl_mutation = 0;
        if (o == NULL) {
            if (e->open_failure == OPEN_FAIL_STALE) return RUN_RETRY;  /* proceeds */
            /* RC578 PD-1: a capacity refusal of a refusing step that proves it executed nothing leaves no OPEN record */
            if (e->open_failure == OPEN_FAIL_CAPACITY && journaled)
                (void)txn_withdraw_unexecuted(e, t, i, io.mutation, io.extra_record_count, io.dependency_count, step_journal_clear(&io));
            map_open_failure(e, env, "OBLIGATION_UNAVAILABLE");   /* G5C16: typed failures (RESOURCE_BOUND, ...) stay */
            return RUN_STOP;
        }
        o->provenance = io.provenance; o->declared_disposition = io.emitter_disposition; o->mutation = io.mutation;   /* G5C16 R3 */
        persist_obl(e, o);
        {
            /* G5C15 R1: a step-route model obligation raised for the model's own input (a typed-input deficiency routed
             * through the guard authority) carries its complete deficiency set in the envelope, lossless, so the model's
             * next turn can correct the call without re-deriving what was missing.  A refusal that recorded none is
             * unchanged (the set stays empty). */
            int k;
            for (k = 0; k < io.deficiency_count; k++)
                env_def(env, io.deficiencies[k].kind, io.deficiencies[k].field,
                        io.deficiencies[k].expected, io.deficiencies[k].allowed);
            if (io.deficiency_count > 0) env_sort_defs(env);
        }
        env_set(env, PC_TX_OUT_NEEDS_MODEL_DECISION, io.code[0] ? io.code : io.obligation.obligation_class, "");
        return RUN_STOP;
    case PC_TX_STEP_WAIT:
        /* WAIT is reserved for work represented by at least one typed dependency. */
        if (io.dependency_count <= 0) {
            io_free(&io);
            step_reset(s);
            if (journaled) persist_txn(e, t);
            env_set(env, PC_TX_OUT_HOST_INCONSISTENCY, "WAIT_WITHOUT_DEPENDENCY",
                "A transaction step attempted to wait without registering a typed dependency.");
            return RUN_STOP;
        }
        if (env->dependency_count + io.dependency_count > PC_TX_MAX_DEPS) {
            /* Rev5 closure (Haiku W1-26-007): checked before the wait is journaled; the step stays PENDING */
            (void)add_deps(env, &io, cap->name);
            io_free(&io);
            step_reset(s);
            if (journaled) persist_txn(e, t);
            return RUN_STOP;
        }
        step_reset(s);
        t->wait_dependency_active = 1;
        t->wait_dependency_kind = io.dependencies[0].kind;
        t->wait_step = i;
        if (journaled && !persist_txn(e, t)) {
            io_free(&io);
            env_set(env, PC_TX_OUT_HOST_INCONSISTENCY, "JOURNAL_WAIT_FAILED", "The waiting step's journal entry could not be written.");
            return RUN_STOP;
        }
        (void)add_deps(env, &io, cap->name);   /* fits: checked above */
        io_free(&io);
        return RUN_WAIT;
    case PC_TX_STEP_NEEDS_MODEL_INPUT: {
        int k;
        /* Continuation-time model work must be visible in the obligation ledger. */
        for (k = 0; k < io.deficiency_count; k++)
            env_def(env, io.deficiencies[k].kind, io.deficiencies[k].field,
                    io.deficiencies[k].expected, io.deficiencies[k].allowed);
        env_sort_defs(env);
        io_free(&io);
        step_reset(s);
        if (journaled && !persist_txn(e, t)) {
            env_set(env, PC_TX_OUT_HOST_INCONSISTENCY, "JOURNAL_MODEL_INPUT_WAIT_FAILED",
                "The model-input wait could not be persisted.");
            return RUN_STOP;
        }
        o = obl_open(e, env, "MODEL_DECISION", target, cap->name, PC_TX_SCOPE_TRANSACTION_STATE, NULL, t->transaction_id, i, "", "", NULL);
        if (o == NULL) {
            /* RC578 PD-1: the same proof-gated withdrawal as the refusing step (the model-input request opened nothing) */
            if (e->open_failure == OPEN_FAIL_CAPACITY && journaled)
                (void)txn_withdraw_unexecuted(e, t, i, io.mutation, io.extra_record_count, io.dependency_count, step_journal_clear(&io));
            map_open_failure(e, env, "MODEL_INPUT_OBLIGATION_UNAVAILABLE");
            return RUN_STOP;
        }
        env_set(env, PC_TX_OUT_NEEDS_MODEL_DECISION, io.code[0] ? io.code : "MODEL_INPUT_REQUIRED", "");
        return RUN_STOP; }
    case PC_TX_STEP_PARTIAL:
        /* Known records created by this invocation are effects, even though the owner operation is incomplete.
         * Report them without treating the partial step as applied or changing its recovery disposition. */
        if (io.scientific_commit) {
            int x;
            if (io.mutation!=PC_MUT_DECLARED || io.record_id[0]=='\0' || !io_extra_records_valid(&io)) {
                io_free(&io); s->state=PC_TX_STEP_ARMED; if (journaled) persist_txn(e,t);
                env_set(env,PC_TX_OUT_HOST_INCONSISTENCY,"PARTIAL_COMMIT_DECLARATION_INVALID","The partial owner's effects cannot be disclosed safely."); env->mutation=PC_MUT_UNKNOWN; return RUN_STOP;
            }
            env->committed=1;
            for (x=-1;x<io.extra_record_count;x++) {
                const char *record=(x<0?io.record_id:io_extra_record_at(&io,x));
                if (record[0]=='\0' || !env_append_record(env,record,0,1)) {
                    io_free(&io); s->state=PC_TX_STEP_ARMED; if (journaled) persist_txn(e,t); env_disclosure_error(env); return RUN_STOP;
                }
            }
        }
        take_io(s, &io);
        s->state = PC_TX_STEP_PARTIAL_COMMIT;
        if (journaled) persist_txn(e, t);
        env_set(env, PC_TX_OUT_HOST_INCONSISTENCY, "PARTIAL_COMMIT", "");
        io_free(&io);
        return RUN_STOP;
    case PC_TX_STEP_INVALID: {
        int k;
        io_free(&io);
        s->state = PC_TX_STEP_PENDING;
        /* a step that needs the MODEL's input is not host work. It stays PENDING for the model's next call, and the
         * continuation junction must not re-run it with no input (that would fail the lineage closed). */
        t->continuation_stall = 1 + continuation_applied(e, t);
        if (journaled) persist_txn(e, t);
        for (k = 0; k < io.deficiency_count; k++)
            env_def(env, io.deficiencies[k].kind, io.deficiencies[k].field,
                    io.deficiencies[k].expected, io.deficiencies[k].allowed);
        env_sort_defs(env);
        env_set(env, PC_TX_OUT_MALFORMED, io.code[0] ? io.code : "STATE_DEPENDENT_VALIDATION", "");
        return RUN_STOP; }
    default:
        env_carry_io(env, &io);   /* G5C16 R3/R11: invariant, host_facts and the mutation journal of the host failure */
        if (io.scientific_commit) {
            int x;
            if ((io.mutation!=PC_MUT_DECLARED && io.mutation!=PC_MUT_UNKNOWN) || io.record_id[0]=='\0' || !io_extra_records_valid(&io)) {
                io_free(&io); s->state=PC_TX_STEP_ARMED; if (journaled) persist_txn(e,t);
                env_set(env,PC_TX_OUT_HOST_INCONSISTENCY,"HOST_COMMIT_DECLARATION_INVALID","The host owner's effects cannot be disclosed safely."); env->mutation=PC_MUT_UNKNOWN; return RUN_STOP;
            }
            env->committed=1;
            for (x=-1;x<io.extra_record_count;x++) {
                const char *record=(x<0?io.record_id:io_extra_record_at(&io,x));
                if (record[0]=='\0' || !env_append_record(env,record,0,1)) {
                    io_free(&io); s->state=PC_TX_STEP_ARMED; if (journaled) persist_txn(e,t); env_disclosure_error(env); return RUN_STOP;
                }
            }
        }
        io_free(&io);
        /* Rev5 txn C-01: a host failure that declares a possible owner effect (UNKNOWN or DECLARED) leaves the step ARMED, never
         * PENDING: the next run resolves it with the owner (reconcile_armed: ADOPT, NOT_COMMITTED, DIVERGED) and cannot dispatch
         * the owner a second time over an effect that may have landed.  NONE, ROLLED_BACK and undeclared stay PENDING. */
        s->state = host_failure_state(io.mutation);
        if (journaled) persist_txn(e, t);
        env_set(env, PC_TX_OUT_HOST_INCONSISTENCY, io.code[0] ? io.code : "STEP_HOST_FAILURE", "");
        return RUN_STOP;
    }
}

/* PD-11: a declared sentinel (C03 §5.5 "not answered in this call") is not a decision */
static int decision_supplied(const pc_tx_capability *cap, const pc_tx_txn *t, const char *field, int step)
{
    if (!supplied(cap, field, txn_get(t, field))) return 0;
    return (cap->decision_answered == NULL || cap->decision_answered(cap->user, t, step));   /* RC585-D02 F-ACQ-02 */
}

/* C02 §6: stop at a missing decision and return every simultaneously
 * knowable decision; a decision depending on a pending one is later. */
static int collect_decisions(pc_tx_engine *e, pc_tx_envelope *env, int ci, pc_tx_txn *t, int first, int journaled)
{
    const pc_tx_capability *cap = &e->caps[ci];
    int pending[PC_TX_MAX_STEPS];
    int i, n = 0;
    memset(pending, 0, sizeof(pending));
    for (i = first; i < cap->step_count; i++) {
        const pc_tx_step_spec *sp = &cap->steps[i];
        pc_tx_decision d;
        int needed;
        if (sp->owner != PC_TX_OWNER_MODEL_DECISION) break;
        if (t->steps[i].state == PC_TX_STEP_APPLIED) continue;
        if (sp->decision_depends_on_step >= 0 && sp->decision_depends_on_step < PC_TX_MAX_STEPS &&
            pending[sp->decision_depends_on_step]) break;
        memset(&d, 0, sizeof(d));
        needed = (cap->decision_needed != NULL ? cap->decision_needed(cap->user, t, i, &d) : 1);
        if (!needed || decision_supplied(cap, t, sp->decision_field, i)) continue;
        {
            char target[PC_TX_TEXT];
            pc_tx_obligation *o;
            pc_tx_decision *out;
            if (env->decision_count >= PC_TX_MAX_DECISIONS) break;
            out = &env->decisions[env->decision_count++];
            *out = d;
            scpy(out->decision, sizeof(out->decision), sp->name);
            scpy(out->field, sizeof(out->field), sp->decision_field);
            join_values(sp->decision_values, out->allowed, sizeof(out->allowed));
            if (snprintf(target, sizeof target, "%s#%d", t->transaction_id, i) >= (int)sizeof target) {
                env_defect(env, "OBLIGATION_TARGET_CAPACITY");
                return -1;
            }
            o = obl_open(e, env, "MODEL_DECISION", target, cap->name, sp->depends_on_scopes,
                         &d.blocked_by, t->transaction_id, ci, "", "", NULL);
            if (o == NULL && e->open_failure != OPEN_FAIL_STALE) {
                /* G5C16 R7 / RD-1 (S3): a decision that cannot be opened is never a silent DECISION_REQUIRED */
                env->decision_count--;
                /* RC578 PD-1: with no decision_needed callback registered, no owner code ran for this decision, so the
                 * capacity refusal is provably effect-free.  The transaction opened nothing and is withdrawn (see
                 * txn_withdraw_unexecuted).  A registered callback may have published state, so its record stays OPEN. */
                if (e->open_failure == OPEN_FAIL_CAPACITY && journaled && cap->decision_needed == NULL)
                    (void)txn_withdraw_unexecuted(e, t, i, PC_MUT_NONE, 0, 0, 1);   /* no owner code ran (no callback): no journal */
                map_open_failure(e, env, "OBLIGATION_UNAVAILABLE");
                return -1;
            }
            pending[i] = 1;
            n++;
        }
    }
    return n;
}

static int direct_binds(const pc_tx_obligation *o, const char *capability);
/* Long target identities must use the same full normalization as the direct
 * adapter; a digest suffix alone is insufficient to establish identity. */
static int canonical_target_matches(const pc_tx_capability *cap, const char *retained, const char *actual)
{
    char normalized[PC_TX_TEXT];
    if (retained == NULL || actual == NULL) return 0;
    if (strlen(actual) < PC_TX_TEXT) return streq(retained, actual);
    if (cap == NULL || cap->canonical_target_identity == NULL ||
        !cap->canonical_target_identity(actual, normalized, sizeof(normalized))) return 0;
    return streq(retained, normalized);
}

static void finish_applied(pc_tx_engine *e, pc_tx_envelope *env, int ci, pc_tx_txn *t, int journaled)
{
    const pc_tx_capability *cap = &e->caps[ci];
    int disclosed;
    char *result = (cap->compose_result != NULL ? cap->compose_result(cap->user, t) : NULL);
    if (result == NULL) {
        int i;
        for (i = cap->step_count - 1; i >= 0 && result == NULL; i--)
            if (t->steps[i].blob != NULL) result = xstrdup(t->steps[i].blob);
    }
    free(t->final_result);
    t->final_result = result;
    t->state = PC_TX_TXN_APPLIED;
    disclosed=collect_durable_records(env, t, cap->step_count, cap);   /* Rev5 R1 */
    if (env->recovery_origin == PC_TX_RECOVERY_FRESH && (t->rev5_adopted || t->rev5_recovered))
        env->recovery_origin = (t->rev5_adopted ? PC_TX_RECOVERY_ADOPTED_AFTER_INTERRUPTION : PC_TX_RECOVERY_RESUMED_AFTER_INTERRUPTION);
    {
        /* generic guard obligations opened by a refusal of this transaction are
         * satisfied by its application (the refused step ran to completion) */
        int oi;
        size_t tn = strlen(t->transaction_id);
        for (oi = 0; oi < e->nobls; oi++) {
            pc_tx_obligation *o = e->obls[oi];
            if (o->state == PC_TX_OBL_OPEN &&
                (o->refusing[0] == '\0' || streq(o->refusing, cap->name)) &&
                streq(o->obligation_class, PC_TX_CLASS_DIRECT_MODEL) &&
                strncmp(o->target, t->transaction_id, tn) == 0 && o->target[tn] == '#')
                obl_close(e, o, PC_TX_OBL_SATISFIED, "TRANSACTION_APPLIED", "BOUND_INVOCATION", env);
        }
        if (cap->satisfies_direct_obligations) {
            for (oi = 0; oi < e->nobls; oi++) {
                pc_tx_obligation *o = e->obls[oi];
                if (!direct_binds(o, cap->name)) continue;
                const PCCanonicalCapabilityAuthorityRow *authority;
                const pc_tx_value *value;
                const char *target = NULL;
                env_addressed(env, o->obligation_id);
                obl_reactivate(e, o);
                o->last_addressed_decision = e->decision_counter;
                /* A direct-origin specialist predicate advances only when its
                 * own capability succeeded for the authoritative target. */
                authority = PCCanonicalCapabilityAuthorityLookup(cap->name);
                if (authority != NULL && authority->canonical_target_argument != NULL) {
                    if (authority->canonical_target_argument[0] == '\0') target = "";
                    else {
                        value = txn_get(t, authority->canonical_target_argument);
                        if (present(value) && value->value != NULL) target = value->value;
                    }
                }
                if (obl_direct_origin(o) && streq(o->refusing, cap->name) &&
                    target != NULL && canonical_target_matches(cap, o->canonical_target, target))
                    o->direct_predicate_holds = 1;
                persist_obl(e, o);
            }
        }
    }
    if (journaled && !persist_txn(e, t)) {
        env_set(env, PC_TX_OUT_HOST_INCONSISTENCY, "JOURNAL_FINALISE_FAILED", "");
        return;
    }
    if (!disclosed) { env_disclosure_error(env); return; }
    free(env->result);
    env->result = xstrdup(t->final_result);
    env_set(env, PC_TX_OUT_APPLIED, "", "");
}

static int continuation_applied(const pc_tx_engine *e, const pc_tx_txn *t);

/* the execution loop: runs to the next genuine decision, refusal or dependency (INV-B2) */
static void execute(pc_tx_engine *e, pc_tx_envelope *env, int ci, pc_tx_txn *t, int journaled)
{
    const pc_tx_capability *cap = &e->caps[ci];
    int i, retries = 0;
    for (i = 0; i < cap->step_count; i++) {
        const pc_tx_step_spec *sp = &cap->steps[i];
        pc_tx_step *s = &t->steps[i];
        int r;
        if (s->state == PC_TX_STEP_UNKNOWN) {
            env_set(env, PC_TX_OUT_HOST_INCONSISTENCY, "UNKNOWN_STEP_EXECUTED", "An isolated unknown step cannot execute.");
            env->mutation=PC_MUT_UNKNOWN;
            return;
        }
        if (s->state == PC_TX_STEP_APPLIED) continue;
        if (s->state == PC_TX_STEP_PARTIAL_COMMIT) {
            env_set(env, PC_TX_OUT_HOST_INCONSISTENCY, "RETAINED_PARTIAL_COMMIT", "");
            return;
        }
        if (s->state == PC_TX_STEP_REFUSED) { step_reset(s); }
        if (sp->depends_on_scopes != 0)
            reconcile(e, sp->depends_on_scopes, 0, env, "PREPARATION");   /* §7.4: predicates of the scopes this step reads */
        if (sp->owner == PC_TX_OWNER_MODEL_DECISION) {
            pc_tx_decision d;
            int needed;
            memset(&d, 0, sizeof(d));
            needed = (cap->decision_needed != NULL ? cap->decision_needed(cap->user, t, i, &d) : 1);
            if (!needed || decision_supplied(cap, t, sp->decision_field, i)) {
                const pc_tx_value *v = txn_get(t, sp->decision_field);
                free(s->blob);
                s->blob = xstrdup(needed && v != NULL ? v->value : "NOT_REQUIRED");
                s->state = PC_TX_STEP_APPLIED;
                if (journaled) persist_txn(e, t);
                continue;
            }
            {
                int nd = collect_decisions(e, env, ci, t, i, journaled);
                if (nd > 0) env_set(env, PC_TX_OUT_NEEDS_MODEL_DECISION, "DECISION_REQUIRED", "");
            }
            return;
        }
        r = run_step(e, env, ci, t, i, journaled);
        if (r == RUN_RETRY) {
            if (++retries > 1) {
                env_set(env, PC_TX_OUT_HOST_INCONSISTENCY, "REFUSAL_LOOP", "");
                return;
            }
            i--;
            continue;
        }
        if (r == RUN_STOP) return;
        if (r == RUN_WAIT) {
            env_set(env, PC_TX_OUT_APPLIED, "DEPENDENCY_REGISTERED", "");
            t->continuation_stall = 1 + continuation_applied(e, t);        /* not continued again until its owner resets it */
            return;
        }
        if (r == RUN_DEPENDENCY) {
            int k, remaining = 0;
            for (k = i + 1; k < cap->step_count; k++) if (t->steps[k].state != PC_TX_STEP_APPLIED) remaining = 1;
            if (remaining) {
                env_set(env, PC_TX_OUT_APPLIED, "DEPENDENCY_REGISTERED", "");
                return;   /* result returns to the model; the arbiter decides */
            }
        }
    }
    finish_applied(e, env, ci, t, journaled);
}

static void replay(pc_tx_envelope *env, const pc_tx_txn *t, const pc_tx_capability *cap)
{
    /* J4/J8: a replay never publishes progress or satisfaction. */
    env->event_count = 0;
    env->addressed_count = 0;
    env->committed = 0;
    env->record_count = 0;
    env->dependency_count = 0;
    env->replayed = 1;
    env->replay_origin = PC_TX_ORIGIN_MODEL;
    env->recovery_origin = PC_TX_RECOVERY_REPLAY_OF_COMMITTED;   /* Rev5 R1 */
    if (!collect_durable_records(env, t, PC_TX_MAX_STEPS, cap)) { env_disclosure_error(env); return; }
    scpy(env->transaction_id, sizeof(env->transaction_id), t->transaction_id);
    free(env->result);
    env->result = xstrdup(t->final_result);
    env_set(env, PC_TX_OUT_APPLIED, "", "");
}

static void address_txn_obligations(pc_tx_engine *e, pc_tx_envelope *env, const pc_tx_txn *t)
{
    int i;
    size_t n = strlen(t->transaction_id);
    for (i = 0; i < e->nobls; i++) {
        const pc_tx_obligation *o = e->obls[i];
        if (o->state == PC_TX_OBL_OPEN &&
            strncmp(o->target, t->transaction_id, n) == 0 && o->target[n] == '#')
            env_addressed(env, o->obligation_id);
    }
}

/* G5C16 R6 (mechanisms §2.2.3): the one validation path shared by pc_tx_invoke and pc_tx_admit_direct. */
static int correction_contexts(pc_tx_engine *e, int ci, const char *partial, pc_tx_obligation **compat)
{
    int i, n = 0;
    for (i = 0; i < e->nobls; i++) {
        pc_tx_obligation *o = e->obls[i];
        if (o->state == PC_TX_OBL_OPEN && streq(o->obligation_class, "INPUT_CORRECTION") &&
            o->capability == ci && !keys_conflict(o->partial_key, partial))
            compat[n++] = o;
    }
    return n;
}

/* Several compatible contexts => Pantheon does not guess, whether or not this call is statically valid: AMBIGUOUS_IDENTITY,
 * no context modified. */
static void correction_ambiguous(pc_tx_engine *e, pc_tx_envelope *env, const pc_tx_capability *cap,
                                 pc_tx_obligation **compat, int ncompat)
{
    char fields[PC_TX_TEXT];
    int i;
    /* G5C13 R1b (F7): the ambiguous call is an attempt at every compatible
     * correction context.  Addressing them keeps the envelope within the
     * liveness J2/J10 contract (no obligation-less MALFORMED).  Nothing is
     * resolved: every context stays OPEN and the model must disambiguate. */
    for (i = 0; i < ncompat; i++) {
        env_addressed(env, compat[i]->obligation_id);
        compat[i]->last_addressed_decision = e->decision_counter;
        persist_obl(e, compat[i]);
    }
    distinguishing_fields(cap, compat, ncompat, fields, sizeof(fields));
    env_def(env, PC_TX_DEF_AMBIGUOUS_IDENTITY, "identity", "distinguishing identity values", fields);
    env_sort_defs(env);
    env_set(env, PC_TX_OUT_MALFORMED, "AMBIGUOUS_IDENTITY", "");
}

/* A deficient call: the one compatible context is addressed and updated, or a new INPUT_CORRECTION is opened.  0: the
 * caller sets MALFORMED INPUT_INVALID; -1: the context could not be opened and env carries the typed failure (S4). */
static int correction_record(pc_tx_engine *e, pc_tx_envelope *env, int ci, const pc_tx_input *in, const char *partial,
                             pc_tx_obligation **compat, int ncompat)
{
    const pc_tx_capability *cap = &e->caps[ci];
    char *defkey = deficiency_key(env);
    int rc = 0;
    if (ncompat == 1) {
        pc_tx_obligation *o = compat[0];
        free(o->partial_key); o->partial_key = xstrdup(partial);
        free(o->deficiency_key); o->deficiency_key = xstrdup(defkey);
        o->last_addressed_decision = e->decision_counter;
        persist_obl(e, o);
        env_addressed(env, o->obligation_id);
    } else {
        pc_tx_blockers blockers;
        char target[PC_TX_TEXT];
        char opened[PC_TX_NAME];
        pc_tx_obligation *o;
        memset(&blockers, 0, sizeof(blockers));
        if (cap->context_blockers != NULL) cap->context_blockers(cap->user, in, &blockers);
        /* A correction's durable target must distinguish the complete partial input.
         * Keep the readable form if it fits; otherwise mint a digest from the
         * entire canonical partial, never its first N bytes. */
        if (snprintf(target, sizeof target, "%s|%s", cap->name, partial) >= (int)sizeof target) {
            char digest[PC_TX_NAME];
            obligation_id(digest, partial);
            if (snprintf(target, sizeof target, "%s|SHA256-%s", cap->name, digest) >= (int)sizeof target) {
                env_defect(env, "CORRECTION_IDENTITY_CAPACITY");
                free(defkey);
                return -1;
            }
        }
        sprintf(opened, "D%lu-%016llX", e->decision_counter, fnv64(defkey));
        o = obl_open(e, env, "INPUT_CORRECTION", target, cap->name, 0U, &blockers, opened, ci, partial, defkey, NULL);
        if (o != NULL) env_addressed(env, o->obligation_id);
        else if (e->open_failure != OPEN_FAIL_STALE) {
            /* G5C16 R7 / RD-1 (S4, mechanisms §3.2): never a bare MALFORMED fallback */
            map_open_failure(e, env, "OBLIGATION_UNAVAILABLE");
            rc = -1;
        }
    }
    free(defkey);
    return rc;
}

/* Exact replay uses the same supplied/sentinel rules for live and archived
 * transactions. An identity key may intentionally omit other call fields.
 * A declared sentinel is recorded as absent (PD-11); supplied(), rather than
 * present(), makes an explicit empty sentinel match its stored absence. */
static int exact_transaction_call(const pc_tx_capability *cap, const pc_tx_input *in, const pc_tx_txn *txn)
{
    int i;
    for (i=0;i<cap->field_count;i++) {
        const pc_tx_value *v=input_get(in,cap->fields[i].path), *w=txn_get(txn,cap->fields[i].path);
        if (supplied(cap,cap->fields[i].path,v)!=(w!=NULL) || (supplied(cap,cap->fields[i].path,v) && w!=NULL && !streq(v->value,w->value))) return 0;
    }
    return 1;
}

/* A prior release could archive an APPLIED acquisition while its request was
 * still witnessed. Read archives without reviving or rewriting them. An
 * owner must opt in and positively re-prove an identical retained request. */
static int archived_replay_candidate(pc_tx_engine *e, const pc_tx_capability *cap, const pc_tx_input *in,
                                     const char *key, pc_tx_txn **found)
{
    char dir[PC_LN_PATH_MAX], path[PC_LN_PATH_MAX];
    struct stat st; DIR *d; struct dirent *ent;
    *found=NULL;
    if (!cap->replay_archived || cap->idempotent==NULL) return 0;
    if (pc_ln_lineage_subpath(e->lineage->history_root,e->lineage->lineage_id,PC_TX_DIR_TXN_ARCHIVE,dir,sizeof(dir))!=PC_LN_OK) return -1;
    if (lstat(dir,&st)!=0) return (errno==ENOENT ? 0 : -1);
    if (!S_ISDIR(st.st_mode)) return -1;
    d=opendir(dir); if (d==NULL) return -1;
    for (;;) {
        kvrec r; pc_tx_txn *candidate; pc_tx_settlement settlement; int currency; unsigned long steps;
        errno=0; ent=readdir(d);
        if (ent==NULL) { if (errno!=0) goto invalid; break; }
        if (ent->d_name[0]=='.') continue;
        if (snprintf(path,sizeof(path),"%s/%s",dir,ent->d_name)>=(int)sizeof(path) || lstat(path,&st)!=0 || !S_ISREG(st.st_mode) || !kv_parse(path,&r)) goto invalid;
        if (r.n<2 || strcmp(r.keys[0],"schema_id")!=0 || !streq(kv_get(&r,"schema_id"),PC_TX_SCHEMA_TXN) ||
            kv_get(&r,"capability")==NULL || kv_get(&r,"identity_key")==NULL) { kv_free(&r); goto invalid; }
        if (!streq(kv_get(&r,"capability"),cap->name) || !streq(kv_get(&r,"identity_key"),key)) { kv_free(&r); continue; }
        candidate=parse_transaction_record(&r,ent->d_name);
        if (candidate==NULL || !kv_strict_num(&r,"step_count",&steps) || steps!=(unsigned long)cap->step_count) {
            txn_free(candidate); kv_free(&r); goto invalid;
        }
        kv_free(&r);
        if (txn_find(e,candidate->transaction_id)!=NULL) { txn_free(candidate); continue; }
        if (!pc_tx_read_settlement(candidate,cap,&settlement)) { txn_free(candidate); goto invalid; }
        if (settlement.status==PC_TX_SETTLEMENT_SUPERSEDED) { txn_free(candidate); continue; }
        if (settlement.status!=PC_TX_SETTLEMENT_FINISHED || candidate->final_result==NULL) { txn_free(candidate); goto invalid; }
        if (!exact_transaction_call(cap,in,candidate)) { txn_free(candidate); continue; }
        currency=cap->idempotent(cap->user,candidate);
        if (currency<0 || (currency>0 && *found!=NULL)) { txn_free(candidate); goto invalid; }
        if (currency>0) *found=candidate; else txn_free(candidate);
    }
    closedir(d);
    return (*found!=NULL ? 1 : 0);
invalid:
    closedir(d); txn_free(*found); *found=NULL; return -1;
}

static void invoke_body(pc_tx_engine *e, const char *capability, const pc_tx_input *in, pc_tx_envelope *env)
{
    const pc_tx_capability *cap;
    int ci, i, ncompat = 0;
    pc_tx_obligation *compat[PC_TX_MAX_OBLIGATIONS];
    char *partial = NULL, *key = NULL;
    pc_tx_txn *t = NULL, *bound = NULL;
    const pc_tx_value *host_id;

    pc_tx_envelope_clear(env);
    env->crossing_token = PC_TX_CROSSING_TOKEN;
    scpy(env->capability, sizeof(env->capability), capability);
    if (e == NULL) { env_set(env, PC_TX_OUT_HOST_INCONSISTENCY, "ENGINE_UNAVAILABLE", ""); return; }
    /* C02 §4.7 / IN-14: sequential execution within a lineage, asserted. */
    if (e->busy) {
        e->violations++;
        env_set(env, PC_TX_OUT_HOST_INCONSISTENCY, "CONCURRENT_TRANSACTION_EXECUTION",
            "A transaction was invoked while another was executing in this lineage.");
        return;
    }
    e->busy = 1;
    e->io_failed = 0;
    if (e->broken || e->failed_refusal_retirement[0]!='\0' || failed_attempt_obligation_pending(e)) {
        env_set(env, PC_TX_OUT_HOST_INCONSISTENCY, "C02_STATE_UNRELIABLE",
            "The lineage transaction state could not be re-established after a failed write; nothing was executed.");
        e->busy = 0;
        return;
    }
    ci = cap_find(e, capability);
    if (ci < 0) {
        env_set(env, PC_TX_OUT_MALFORMED, "UNKNOWN_CAPABILITY", "");
        env_def(env, PC_TX_DEF_ENUM, "capability", "registered capability", "");
        e->busy = 0;
        return;
    }
    cap = &e->caps[ci];
    if (cap->direct) {   /* G5C16 R6 (mechanisms §2.2.2): a direct capability is admitted, never journaled */
        char ctx[PC_TX_NAME + 32];
        snprintf(ctx, sizeof ctx, "capability=%.95s\n", cap->name);
        env_host_invariant(env, "DIRECT_CAPABILITY_INVOKED_AS_TRANSACTION", "DIRECT_CAPABILITY_INVOKED_AS_TRANSACTION", ctx,
            "A direct capability was invoked through the transaction entry point; nothing was executed.");
        e->busy = 0;
        return;
    }
    if (e->cap_unbound[ci]) {
        env_set(env, PC_TX_OUT_HOST_INCONSISTENCY, "CAPABILITY_OWNER_UNBOUND",
            "The capability's owning component is not bound to this lineage engine; nothing was executed.");
        e->busy = 0;
        return;
    }
    for (i = 0; i < e->ntxns; i++) resolve_txn_capability(e, e->txns[i]);
    for (i = 0; i < e->nobls; i++) resolve_obl_capability(e, e->obls[i]);

    /* 1. static validation: one complete deficiency set, before any journal record */
    validate_static(cap, in, env);
    partial = identity_key(cap, in, env, 1);

    /* 2.*/
    host_id = (cap->host_id_field != NULL ? input_get(in, cap->host_id_field) : NULL);
    if (present(host_id)) {
        bound = txn_find(e, host_id->value);
        if (bound == NULL || bound->capability != ci) {
            env_def(env, PC_TX_DEF_CONFLICT, cap->host_id_field, "transaction of this capability", "");
        } else if (keys_conflict(partial, bound->identity_key)) {
            for (i = 0; i < cap->field_count; i++) {
                const pc_tx_field_spec *f = &cap->fields[i];
                const pc_tx_value *v = input_get(in, f->path), *w = txn_get(bound, f->path);
                if (f->cls == PC_TX_FIELD_IDENTITY && present(v) && !has_def_on(env, f->path) &&
                    (w == NULL || !streq(v->value, w->value)))
                    env_def(env, PC_TX_DEF_CONFLICT, f->path, "identity of the bound transaction", "");
            }
            env_def(env, PC_TX_DEF_CONFLICT, cap->host_id_field, "identity key", "");
            bound = NULL;
        }
        env_sort_defs(env);
    }

    /* 3. correction-context compatibility (§5.1) -- G5C16 R6: shared with pc_tx_admit_direct */
    ncompat = correction_contexts(e, ci, partial, compat);
    if (ncompat > 1) { correction_ambiguous(e, env, cap, compat, ncompat); goto done; }

    /* 4. replay decision: a replay never publishes satisfaction */
    if (env->deficiency_count == 0 && cap->journaled) {
        key = identity_key(cap, in, env, 0);
        if (bound == NULL) {
            for (i = e->ntxns - 1; i >= 0 && t == NULL; i--)
                if (e->txns[i]->capability == ci && e->txns[i]->state == PC_TX_TXN_OPEN &&
                    streq(e->txns[i]->identity_key, key)) t = e->txns[i];
            if (t == NULL && cap->replay_archived && cap->idempotent!=NULL) {
                /* An exact live call can have multiple retained copies after an
                 * earlier replay failure. Never choose one arbitrarily. */
                pc_tx_txn *live=NULL, *archived=NULL;
                for (i=e->ntxns-1;i>=0;i--) {
                    pc_tx_txn *candidate=e->txns[i]; int currency;
                    pc_tx_settlement settlement;
                    if (candidate->capability!=ci || candidate->state!=PC_TX_TXN_APPLIED ||
                        !streq(candidate->identity_key,key) || !exact_transaction_call(cap,in,candidate)) continue;
                    if (!pc_tx_read_settlement(candidate,cap,&settlement) || settlement.status!=PC_TX_SETTLEMENT_FINISHED) {
                        env_host_invariant(env,"ARCHIVED_REPLAY_UNAVAILABLE","ARCHIVED_REPLAY_UNAVAILABLE","",
                            "The retained transaction does not match its registered terminal program; no replay or new effect was dispatched.");
                        goto done;
                    }
                    currency=cap->idempotent(cap->user,candidate);
                    if (currency<0) {
                        env_host_invariant(env,"OWNER_IDEMPOTENCE_UNAVAILABLE","OWNER_IDEMPOTENCE_UNAVAILABLE","",
                            "The owner cannot establish whether a matching transaction remains current; no new effect was dispatched.");
                        goto done;
                    }
                    if (currency>0) {
                        if (live!=NULL) {
                            env_host_invariant(env,"ARCHIVED_REPLAY_UNAVAILABLE","ARCHIVED_REPLAY_UNAVAILABLE","",
                                "More than one matching transaction remains current; no replay or new effect was dispatched.");
                            goto done;
                        }
                        live=candidate;
                    }
                }
                if (live!=NULL) {
                    int archivedState;
                    /* A missing outstanding transaction might be another exact
                     * match, even if the selected live record itself is sound. */
                    if (cap->replay_history_available!=NULL && cap->replay_history_available(cap->user,live,in)<0) {
                        env_host_invariant(env,"ARCHIVED_REPLAY_UNAVAILABLE","ARCHIVED_REPLAY_UNAVAILABLE","",
                            "Outstanding transaction history cannot establish a unique replay; no new effect was dispatched.");
                        goto done;
                    }
                    archivedState=archived_replay_candidate(e,cap,in,key,&archived);
                    if (archivedState<0 || archivedState>0) {
                        txn_free(archived);
                        env_host_invariant(env,"ARCHIVED_REPLAY_UNAVAILABLE","ARCHIVED_REPLAY_UNAVAILABLE","",
                            "Retained transaction history cannot establish a unique current replay; no new effect was dispatched.");
                        goto done;
                    }
                    t=live;
                }
            } else if (t == NULL) {
                for (i = e->ntxns - 1; i >= 0 && t == NULL; i--)
                    if (e->txns[i]->capability == ci && e->txns[i]->state == PC_TX_TXN_APPLIED &&
                        streq(e->txns[i]->identity_key, key)) t = e->txns[i];
            }
        } else {
            t = bound;
        }
        if (t!=NULL && t->state==PC_TX_TXN_OPEN && cap->completed_refusal!=NULL) {
            /* A new invocation is not recovery of the old call. Retire its
             * exact retained failure before selecting a fresh attempt; never
             * reset REFUSED and overwrite that attempt's owner receipt. */
            int completed=finish_completed_refusal_body(e,t,NULL,NULL,0);
            if (completed<0) {
                env_set(env,PC_TX_OUT_HOST_INCONSISTENCY,"OWNER_MUTATION_RECEIPT_RESULT_INVALID",
                    "The prior failed attempt could not be closed safely; no new owner operation was run.");
                env->mutation=PC_MUT_UNKNOWN; goto done;
            }
            if (completed>0) t=NULL;
        }
        if (t != NULL && t->state == PC_TX_TXN_APPLIED) {
            pc_tx_settlement settlement;
            if (!pc_tx_read_settlement(t,cap,&settlement) || settlement.status!=PC_TX_SETTLEMENT_FINISHED) {
                env_host_invariant(env,"ARCHIVED_REPLAY_UNAVAILABLE","ARCHIVED_REPLAY_UNAVAILABLE","",
                    "The retained transaction does not match its registered terminal program; no replay or new effect was dispatched.");
                goto done;
            }
            /* §4.4/§4.5: only an IDENTICAL call replays, and only while the
             * owner's idempotence predicate holds; anything else is new work. */
            if (exact_transaction_call(cap,in,t) && cap->idempotent != NULL) {
                int currency=cap->idempotent(cap->user, t);
                if (currency<0) {
                    env_host_invariant(env, "OWNER_IDEMPOTENCE_UNAVAILABLE", "OWNER_IDEMPOTENCE_UNAVAILABLE", "",
                        "The owner cannot establish whether the completed transaction remains current; no new effect was dispatched.");
                    goto done;
                }
                if (currency>0) {
                    if (cap->replay_history_available!=NULL && cap->replay_history_available(cap->user,t,in)<0) {
                        env_host_invariant(env,"ARCHIVED_REPLAY_UNAVAILABLE","ARCHIVED_REPLAY_UNAVAILABLE","",
                            "The completed transaction's durable record cannot be verified; no replay or new effect was dispatched.");
                        goto done;
                    }
                    replay(env, t, cap);
                    goto done;
                }
            }
            t = NULL;   /* T10b: scientific state moved on → new transaction */
        }
        if (t != NULL && t->state == PC_TX_TXN_SUPERSEDED) t = NULL;
        if (t==NULL && bound==NULL && cap->replay_archived) {
            pc_tx_txn *archived=NULL;
            int archivedState=archived_replay_candidate(e,cap,in,key,&archived);
            if (archivedState<0) {
                env_host_invariant(env,"ARCHIVED_REPLAY_UNAVAILABLE","ARCHIVED_REPLAY_UNAVAILABLE","",
                    "The retained transaction archive or owner authority cannot establish safe replay; no new effect was dispatched.");
                goto done;
            }
            if (archivedState>0) {
                if (cap->replay_history_available!=NULL && cap->replay_history_available(cap->user,archived,in)<0) {
                    txn_free(archived);
                    env_host_invariant(env,"ARCHIVED_REPLAY_UNAVAILABLE","ARCHIVED_REPLAY_UNAVAILABLE","",
                        "Outstanding transaction history cannot establish a unique archived replay; no new effect was dispatched.");
                    goto done;
                }
                replay(env,archived,cap);
                txn_free(archived);
                goto done;
            }
            if (cap->replay_history_available!=NULL && cap->replay_history_available(cap->user,NULL,in)<0) {
                env_host_invariant(env,"ARCHIVED_REPLAY_UNAVAILABLE","ARCHIVED_REPLAY_UNAVAILABLE","",
                    "Retained owner and transaction history cannot establish safe replay or a distinct acquisition; no new effect was dispatched.");
                goto done;
            }
        }
    }

    /* 5. correction contexts (§5.1): 0 or 1 compatible -- G5C16 R6: shared with pc_tx_admit_direct */
    if (env->deficiency_count > 0) {
        if (correction_record(e, env, ci, in, partial, compat, ncompat) == 0)
            env_set(env, PC_TX_OUT_MALFORMED, "INPUT_INVALID", INPUT_INVALID_PROSE);
        goto done;
    }
    if (ncompat == 1) {
        env_addressed(env, compat[0]->obligation_id);
        obl_close(e, compat[0], PC_TX_OBL_SATISFIED, "INPUT_VALID", "BOUND_INVOCATION", env);
    }

    /* 5. non-journaled capability: executes without a journal, no transaction_id */
    if (!cap->journaled) {
        pc_tx_txn scratch;
        memset(&scratch, 0, sizeof(scratch));
        scratch.capability = ci;
        txn_store_values(cap, &scratch, in);
        execute(e, env, ci, &scratch, 0);
        for (i = 0; i < scratch.value_count; i++) free(scratch.values[i].value);
        for (i = 0; i < PC_TX_MAX_STEPS; i++) free(scratch.steps[i].blob);
        free(scratch.final_result);
        free(scratch.identity_key);
        goto reconcile_done;
    }

    /* 6. open transaction: amendment rules (§4.6); or a new one, journal-first */
    if (t != NULL) {
        unsigned mask = 0U;
        int keep[PC_TX_MAX_FIELDS];
        int conflict_step = -1;
        const char *conflict_field = NULL;
        /* A partial owner effect is neither an unexecuted step nor an applied
         * result. An amendment must not reset it and run the owner again. */
        for (i = 0; i < cap->step_count && i < PC_TX_MAX_STEPS; i++) {
            if (t->steps[i].state == PC_TX_STEP_PARTIAL_COMMIT) {
                env_set(env, PC_TX_OUT_HOST_INCONSISTENCY, "RETAINED_PARTIAL_COMMIT", "The previous owner effect is unresolved; it was not run again.");
                env->mutation = PC_MUT_UNKNOWN;
                goto done;
            }
        }
        address_txn_obligations(e, env, t);
        /* Rev5 K1 (Haiku B3-015): an ARMED step is resolved with its owner before the amendment is judged, so a commit that landed
         * before an interruption is treated as committed (immutable) and is never reset and executed a second time. */
        for (i = 0; i < cap->step_count && i < PC_TX_MAX_STEPS; i++)
            if (t->steps[i].state == PC_TX_STEP_ARMED) {
                int armed = resolve_armed_step(e, env, ci, t, i, cap->journaled, 1);
                if (armed == ARMED_DIVERGED || armed == ARMED_REPLAYED_REFUSAL || armed == ARMED_COMPLETED_REFUSAL) goto done;
                if (armed == ARMED_CONTINUE_EFFECT) { execute(e,env,ci,t,cap->journaled); goto done; }
            }
        memset(keep, 0, sizeof(keep));
        for (i = 0; i < cap->field_count; i++) {
            const pc_tx_field_spec *f = &cap->fields[i];
            const pc_tx_value *v = input_get(in, f->path), *w = txn_get(t, f->path);
            int changed;
            if (f->cls == PC_TX_FIELD_IDENTITY) continue;
            if (!supplied(cap, f->path, v) && w != NULL) {
                /* RC579.3: silence about an input of a COMMITTED scientific step is not a withdrawal of it (see txn_merge_values) */
                if (field_backs_commit(cap, t, f)) { keep[i] = 1; continue; }
            }
            changed = (supplied(cap, f->path, v) != (w != NULL)) ||
                      (supplied(cap, f->path, v) && w != NULL && !streq(v->value, w->value));   /* PD-11: sentinel = absent */
            if (!changed) continue;
            mask |= f->invalidates_steps;
            {
                int k;
                for (k = 0; k < cap->step_count; k++)
                    if ((f->invalidates_steps & (1U << k)) && t->steps[k].state == PC_TX_STEP_APPLIED &&
                        cap->steps[k].effect == PC_TX_EFFECT_SCIENTIFIC && conflict_step < 0) {
                        conflict_step = k;
                        conflict_field = f->path;
                    }
            }
        }
        if (conflict_step >= 0) {
            /* committed scientific steps are immutable: offer only lawful owner transitions */
            char target[PC_TX_TEXT], prose[PC_TX_TEXT];
            pc_tx_decision *d = &env->decisions[env->decision_count++];
            memset(d, 0, sizeof(*d));
            scpy(d->decision, sizeof(d->decision), "AMENDMENT_CONFLICTS_WITH_COMMITTED_RECORD");
            scpy(d->field, sizeof(d->field), conflict_field);
            join_values(cap->lawful_transitions, d->allowed, sizeof(d->allowed));
            scpy(d->evidence, sizeof(d->evidence), t->steps[conflict_step].record_id);
            if (snprintf(target, sizeof target, "%s#%d#%s", t->transaction_id, conflict_step, conflict_field) >= (int)sizeof target) {
                env->decision_count--;
                env_defect(env, "AMENDMENT_OBLIGATION_TARGET_CAPACITY");
                goto done;
            }
            scpy(env->transaction_id, sizeof(env->transaction_id), t->transaction_id);
            if (obl_open(e, env, "AMENDMENT_DECISION", target, cap->name, PC_TX_SCOPE_TRANSACTION_STATE, NULL, t->transaction_id, ci, "", "", NULL) == NULL &&
                e->open_failure != OPEN_FAIL_STALE) {
                env->decision_count--;   /* G5C16 (S5): the decision could not be opened */
                map_open_failure(e, env, "OBLIGATION_UNAVAILABLE");
                goto done;
            }
            /* RC579.3: the refusal tells the model what conflicted and how each lawful transition is exercised (the prose was empty,
             * and the allowed values read as inputs that no field could carry).
             * RC579.10: that text was 369 characters and env->message holds 255, so the model received it cut off before the
             * "to change it" half (found by an ILP32 -Wformat-truncation check; run_c.sh suppresses that warning).  Same meaning,
             * bounded for the longest field name (%.60s). */
            snprintf(prose, sizeof prose,
                "'%.60s' is committed. To keep it, omit it if optional, use its declared sentinel, or resend the exact value. "
                "To change it, finish this request, then supersede it in a new call.",
                conflict_field);
            env_set(env, PC_TX_OUT_NEEDS_MODEL_DECISION, "AMENDMENT_CONFLICTS_WITH_COMMITTED_RECORD", prose);
            goto done;
        }
        /* no conflict: any open amendment decision on this transaction is resolved */
        for (i = 0; i < e->nobls; i++) {
            pc_tx_obligation *o = e->obls[i];
            size_t n = strlen(t->transaction_id);
            if (o->state == PC_TX_OBL_OPEN && streq(o->obligation_class, "AMENDMENT_DECISION") &&
                strncmp(o->target, t->transaction_id, n) == 0 && o->target[n] == '#')
                obl_close(e, o, PC_TX_OBL_SATISFIED, "AMENDMENT_RESOLVED", "BOUND_INVOCATION", env);
        }
        for (i = 0; i < cap->step_count; i++)
            if (mask & (1U << i)) step_reset(&t->steps[i]);   /* invalidated steps re-run */
        txn_merge_values(cap, t, in, keep);   /* RC579.3: inputs of committed steps the call does not restate are kept */
        persist_txn(e, t);
    } else {
        /* §7.4 owner-driven supersession: opening a different identity never
         * lets the host infer that older work is moot.  The specialist owner
         * is asked explicitly for every older OPEN transaction of this
         * capability; only an authoritative false answer supersedes it and
         * invalidates all transaction-owned obligations. */
        if (cap->still_current != NULL) {
            int k, currency[PC_TX_MAX_TXNS];
            memset(currency,0,sizeof(currency));
            for (k = e->ntxns - 1; k >= 0; k--) {
                pc_tx_txn *older = e->txns[k];
                if (older->state != PC_TX_TXN_OPEN || older->capability != ci ||
                    streq(older->identity_key, key)) continue;
                currency[k]=cap->still_current(cap->user, older);
                if (currency[k]<0) {
                    env_host_invariant(env, "OWNER_CURRENCY_UNAVAILABLE", "OWNER_CURRENCY_UNAVAILABLE", "",
                        "The owner cannot establish whether an earlier transaction is current; no competing effect was dispatched.");
                    goto done;
                }
            }
            for (k = e->ntxns - 1; k >= 0; k--) {
                pc_tx_txn *older = e->txns[k];
                if (older->state != PC_TX_TXN_OPEN || older->capability != ci ||
                    streq(older->identity_key, key)) continue;
                if (currency[k]==0) {
                    int sr = supersede_transaction_body(e, older->transaction_id,
                        "MOOT_SCIENTIFIC_STATE", env);
                    if (sr < 0) goto done;
                }
            }
        }
        {
            int at_capacity = 0;
            t = txn_new(e, ci, in, key, &at_capacity);
            if (t == NULL && at_capacity) {   /* G5C16 R7: TRANSACTION_JOURNAL_CAPACITY, never JOURNAL_WRITE_FAILED */
                journal_resource_bound(e, env, cap->name);
                goto done;
            }
        }
        /* A fresh transaction whose FIRST step needs a model decision must not
         * consume journal capacity merely to discover that the obligation
         * ledger is entirely occupied by OPEN obligations.  No obligation
         * can be reclaimed in that state, and no execution or durable
         * transaction publication has yet occurred.  Check the decision
         * against the actual in-memory transaction (including its identity),
         * then withdraw only this unpublished allocation.  Other paths,
         * especially transactions with earlier durable steps, keep their
         * journaled state and use the normal obligation opener. */
        if (t != NULL && cap->step_count > 0 &&
            cap->steps[0].owner == PC_TX_OWNER_MODEL_DECISION &&
            e->nobls >= obl_capacity()) {
            int j, all_open = 1, needed;
            for (j = 0; j < e->nobls; j++)
                if (e->obls[j]->state != PC_TX_OBL_OPEN) { all_open = 0; break; }
            if (all_open) {
                /* An owner decision_needed callback can publish decision
                 * context; do not invoke it before the journal-first boundary.
                 * The default (no callback) is contractually always needed. */
                needed = cap->decision_needed == NULL;
                if (needed && !decision_supplied(cap, t, cap->steps[0].decision_field, 0)) {
                    txn_free(t);
                    e->txns[--e->ntxns] = NULL;
                    e->txn_seq--;  /* never published in META or the journal */
                    t = NULL;
                    ledger_resource_bound(e, env, cap->name);
                    goto done;
                }
            }
        }
        /* META (sequence reservation) is durable before the record it names. */
        const char *failed_stage = NULL;
        if (t == NULL) failed_stage = "ALLOCATION";
        else {
            persist_meta(e);
            if (e->io_failed) failed_stage = "META_WRITE";
            else if (!persist_txn(e, t)) failed_stage = "TRANSACTION_WRITE";
        }
        if (failed_stage != NULL) {
            char ctx[PC_TX_NAME * 2 + 64];
            snprintf(ctx, sizeof ctx, "capability=%.95s\nstage=%s\n", cap->name, failed_stage);
            env_host_invariant(env, "JOURNAL_WRITE_FAILED", t == NULL ? "ALLOCATION_FAILED" : "WRITE_FAILED", ctx,
                "The transaction record could not be written before execution; nothing was executed.");
            goto done;
        }
    }
    scpy(env->transaction_id, sizeof(env->transaction_id), t->transaction_id);
    execute(e, env, ci, t, 1);

reconcile_done:
    /* continuous reconciliation: satisfaction proven in this call is reported here */
    reconcile(e, 0U, 1, env, "INVOCATION");
done:
    /* RC579.3: whatever the model must answer or correct on an open transaction carries the exact call that identifies it: the identity
     * values verbatim and the committed values, so the next call binds to the SAME transaction (a reworded statement is a new need). */
    if ((env->outcome == PC_TX_OUT_NEEDS_MODEL_DECISION || (env->outcome == PC_TX_OUT_MALFORMED && env->deficiency_count > 0)) &&
        t != NULL && t->capability >= 0 && t->state == PC_TX_TXN_OPEN) {
        if (env->message[0] == '\0')
            scpy(env->message, sizeof(env->message),
                 env->decision_count > 0
                 ? "Answer by calling this capability again with decision_answer_template exactly as given plus the decision field(s) listed in "
                   "decisions_required; the template's values identify this request or are already committed."
                 : (env->deficiency_count > 0   /* RC584 WO-12 (I-12.2): cite only the populated channels */
                    ? "This request is open and waiting for your correction: see kernel_result, the deficiencies and the refusal code for what to "
                      "change, then call this capability again with decision_answer_template exactly as given (do not reword its values)."
                    : "This request is open and waiting for your correction: see kernel_result and the refusal code for what to "
                      "change, then call this capability again with decision_answer_template exactly as given (do not reword its values)."));
        attach_answer_template(env, &e->caps[t->capability], t);
    }
    /* every outcome, not only APPLIED: no non-durable C02 claim escapes */
    (void)durability_gate(e, env);
    free(partial);
    free(key);
    e->busy = 0;
}

/* ================================================================== */
/* the direct-capability boundary (C02 §3, §7.2)                       */
/* ================================================================== */

static int direct_satisfier_has(const pc_tx_obligation *o, const char *capability)
{
    int index=PCCanonicalCapabilityAuthorityIndex(capability), i;
    if (index < 0) return 0;
    for (i=0;i<o->satisfier_count;i++) if ((int)o->satisfier_indices[i]==index) return 1;
    return 0;
}

/* Listed satisfiers address an obligation; they never satisfy it. */
static int direct_binds(const pc_tx_obligation *o, const char *capability)
{
    if (o->state != PC_TX_OBL_OPEN && !(o->state == PC_TX_OBL_DEFERRED && obl_direct_origin(o))) return 0;   /* G5C14a R-D6 */
    if (o->refusing[0] == '\0') return 0;
    if (obl_direct_origin(o)) {
        return streq(o->refusing, capability) || direct_satisfier_has(o, capability);
    }
    /* G5C13 R2 (F1): a step-route obligation binds only a listed satisfier OTHER than the refusing capability.
     * The refusing capability's own success closes it only through its own transaction's application
     * (finish_applied, TRANSACTION_APPLIED), exactly as before, so every $SELF step row is unchanged. */
    return !streq(o->refusing, capability) && direct_satisfier_has(o, capability);
}

static pc_tx_obligation *direct_find_open(pc_tx_engine *e, const char *cls, const char *capability,
                                          const char *code, const char *canonical_target)
{
    int i;
    for (i = 0; i < e->nobls; i++) {
        pc_tx_obligation *o = e->obls[i];
        if ((o->state == PC_TX_OBL_OPEN || o->state == PC_TX_OBL_DEFERRED) && obl_direct_origin(o) && streq(o->obligation_class, cls) &&
            streq(o->refusing, capability) && streq(o->predicate, code) && streq(o->canonical_target, canonical_target)) return o;
    }
    return NULL;
}

static pc_tx_obligation *direct_open(pc_tx_engine *e, pc_tx_envelope *env, const char *cls, const char *capability,
                                     const pc_tx_direct_outcome *out)
{
    pc_tx_class_row *row = class_find(e, cls);
    pc_tx_obligation *o, *existing;
    char target[PC_TX_TEXT], seed[PC_TX_TEXT * 2], id[PC_TX_NAME];
    int i; const char *first;
    e->open_failure = OPEN_FAIL_DEFECT;
    open_fail_note(e, cls, out->canonical_target, "DIRECT", capability);
    if (row == NULL) { env_defect(env, "UNREGISTERED_OBLIGATION_CLASS"); return NULL; }
    if (e->open_origin == PC_TX_OBL_ORIGIN_NONE) { origin_unset_envelope(e, env, cls); return NULL; }   /* G5C16 RD-1 */
    if (out->satisfier_count <= 0 || out->satisfier_count > PC_TX_MAX_SATISFIERS) { env_defect(env,"INVALID_SATISFIER_SET"); return NULL; }
    if (env != NULL && env->event_count >= PC_TX_MAX_EVENTS) { env_defect(env,"ENVELOPE_EVENT_CAPACITY"); return NULL; }   /* OF-C12-N6 */
    /* OF-C12-N5: identity from the FULL capability, code and canonical target (never a truncated prefix) */
    if (strlen(capability) >= PC_TX_NAME || strlen(out->code) >= PC_TX_NAME || strlen(out->canonical_target) >= PC_TX_TEXT) {
        env_defect(env,"DIRECT_IDENTITY_TOO_LONG"); return NULL; }
    /* The owner target is either the exact composite or a stable digest of
     * its entire contents. No two inputs are deliberately aliased by a prefix. */
    if (snprintf(target,sizeof(target),"%s#%s#%s",capability,out->code,out->canonical_target) >= (int)sizeof target) {
        char digest[PC_TX_NAME];
        if (snprintf(seed, sizeof seed, "%s|%s|%s", capability, out->code, out->canonical_target) >= (int)sizeof seed) {
            env_defect(env,"DIRECT_IDENTITY_CAPACITY"); return NULL;
        }
        obligation_id(digest, seed);
        if (snprintf(target,sizeof(target),"DIRECT-SHA256-%s",digest) >= (int)sizeof target) {
            env_defect(env,"DIRECT_IDENTITY_CAPACITY"); return NULL;
        }
    }
    snprintf(seed,sizeof(seed),"%s|%s#%s#%s|DIRECT",cls,capability,out->code,out->canonical_target);
    obligation_id(id, seed);
    existing = obl_find(e,id);
    if (existing != NULL && existing->state == PC_TX_OBL_OPEN) { e->open_failure = OPEN_FAIL_NONE; return existing; }
    if (existing != NULL && existing->state == PC_TX_OBL_DEFERRED) { obl_reactivate(e, existing); e->open_failure = OPEN_FAIL_NONE; return existing; }   /* G5C14a R-D6 */
    if (e->nobls >= obl_capacity() && existing == NULL) {
        e->invariant_breach = 0;
        prune_closed_obligations(e, env);
        if (e->invariant_breach) { owner_missing_envelope(e, env); return NULL; }   /* G5C16 RD-13 */
    }
    if (e->nobls >= obl_capacity() && existing == NULL) (void)reclaim_deferred_capacity(e, env);   /* G5C14a R-D6 */
    if (e->nobls >= obl_capacity() && existing == NULL) { ledger_resource_bound(e, env, capability); return NULL; }   /* G5C16 R7 */
    o=(pc_tx_obligation *)calloc(1,sizeof(*o)); if (o==NULL) return NULL;
    scpy(o->obligation_id,sizeof(o->obligation_id),id); scpy(o->obligation_class,sizeof(o->obligation_class),cls);
    scpy(o->target,sizeof(o->target),target); scpy(o->refusing,sizeof(o->refusing),capability);
    scpy(o->canonical_target,sizeof(o->canonical_target),out->canonical_target);
    scpy(o->predicate,sizeof(o->predicate),out->predicate); scpy(o->predicate_authority,sizeof(o->predicate_authority),out->predicate_authority);
    o->provider=out->predicate_provider; o->scopes=out->scopes; o->state=PC_TX_OBL_OPEN;
    o->satisfier_count=out->satisfier_count;
    for(i=0;i<o->satisfier_count;i++) o->satisfier_indices[i]=out->satisfier_indices[i];
    first=PCCanonicalCapabilityAuthorityNameAt(o->satisfier_indices[0]); scpy(o->satisfier,sizeof(o->satisfier),first);
    scpy(o->opened_by,sizeof(o->opened_by),"DIRECT"); o->origin=e->open_origin; o->capability=-1; o->partial_key=xstrdup(""); o->deficiency_key=xstrdup("");
    o->last_addressed_decision=e->decision_counter; o->direct_predicate_holds=0;
    o->provenance=out->provenance; o->declared_disposition=out->declared_disposition; o->mutation=out->mutation;
    if (evaluate(e,o) != PC_TX_PRED_NOT_HOLDS) { env_defect(env,"STALE_REQUIREMENT"); e->open_failure = OPEN_FAIL_STALE; obl_free(o); return NULL; }
    if (existing != NULL) { for(i=0;i<e->nobls;i++) if(e->obls[i]==existing){obl_free(existing);e->obls[i]=o;break;} }
    else e->obls[e->nobls++]=o;
    persist_obl(e,o);
    if (e->io_failed) { e->open_failure = OPEN_FAIL_WRITE; return NULL; }   /* G5C16 R11 row 72 */
    env_event(env,PC_TX_EVT_OPENED,o); e->open_failure = OPEN_FAIL_NONE; return o;
}

static int finish_direct_body(pc_tx_engine *e, const char *capability, const pc_tx_direct_outcome *out, pc_tx_envelope *env)
{
    int i, rc = 0;
    pc_tx_obligation *bound[PC_TX_MAX_OBLIGATIONS];   /* audit TXN-01: every match is bound; env_addressed reports envelope overflow */
    int nbound = 0;

    pc_tx_envelope_clear(env);
    env->crossing_token = PC_TX_CROSSING_TOKEN;
    scpy(env->capability, sizeof(env->capability), capability);
    if (e == NULL || out == NULL || capability == NULL || capability[0] == '\0') {
        env_set(env, PC_TX_OUT_HOST_INCONSISTENCY, "ENGINE_UNAVAILABLE", "");
        return 0;
    }
    if (e->busy) {
        e->violations++;
        env_set(env, PC_TX_OUT_HOST_INCONSISTENCY, "CONCURRENT_TRANSACTION_EXECUTION",
            "A capability result was finished while another transaction was executing in this lineage.");
        return 0;
    }
    e->busy = 1;
    e->io_failed = 0;
    if (e->broken || e->failed_refusal_retirement[0]!='\0' || failed_attempt_obligation_pending(e)) {
        env_set(env, PC_TX_OUT_HOST_INCONSISTENCY, "C02_STATE_UNRELIABLE",
            "The lineage transaction state could not be re-established after a failed write.");
        e->busy = 0;
        return 0;
    }
    /* G5C16 R6: the admission slot of this capability is consumed here: its compatible correction context closes in the
     * RESULT envelope (the call was admitted with valid input).  A slot of another capability is left untouched. */
    if (e->admit_active && streq(e->caps[e->admit_capability].name, capability)) {
        if (e->admit_context[0] != '\0') {
            pc_tx_obligation *c = obl_find(e, e->admit_context);
            if (c != NULL && c->state == PC_TX_OBL_OPEN && streq(c->obligation_class, "INPUT_CORRECTION")) {
                env_addressed(env, c->obligation_id);
                obl_close(e, c, PC_TX_OBL_SATISFIED, "INPUT_VALID", "BOUND_INVOCATION", env);
            }
        }
        e->admit_active = 0;
        e->admit_context[0] = '\0';
    }
    /* G5C16 R3: the emitter's declaration is carried unchanged into the envelope (refusals and host failures) */
    if (out->kind != PC_TX_DIRECT_APPLIED) {
        env->provenance = out->provenance;
        env->declared_disposition = out->declared_disposition;
        env->mutation = out->mutation;
        scpy(env->invariant, sizeof(env->invariant), out->invariant);
        free(env->host_facts);
        env->host_facts = (out->host_facts != NULL ? xstrdup(out->host_facts) : NULL);
        env->registry_gap = out->registry_gap;
    }
    /* G5C16 R7: an owner result beyond the envelope capacities is a host invariant, never a silent drop */
    if ((out->kind == PC_TX_DIRECT_APPLIED || (out->kind != PC_TX_DIRECT_APPLIED && out->committed)) && !direct_records_valid(out)) {
        if (out->record_count>PC_TX_MAX_RECORDS) (void)capacity_invariant(env,"RECORD_CAPACITY",capability,out->record_count,PC_TX_MAX_RECORDS);
        else env_set(env,PC_TX_OUT_HOST_INCONSISTENCY,"RECORD_CAPACITY","The owner's record declaration is invalid.");
        env->mutation=PC_MUT_UNKNOWN;
        reconcile(e,0U,1,env,"INVOCATION");
        if (durability_gate(e,env)!=0) rc=-1;
        e->busy=0; return rc;
    }
    if (out->kind == PC_TX_DIRECT_APPLIED &&
        capacity_invariant(env, "DEPENDENCY_CAPACITY", capability, out->dependency_count, PC_TX_MAX_DEPS)) {
        env->mutation = PC_MUT_UNKNOWN;   /* the owner's effect is already durable (txn C-01 family): never an absent or NONE declaration */
        reconcile(e, 0U, 1, env, "INVOCATION");
        if (durability_gate(e, env) != 0) rc = -1;
        e->busy = 0;
        return rc;
    }
    /* obligations this call addresses (bound before it can change any) */
    for (i = 0; i < e->nobls; i++)
        if (direct_binds(e->obls[i], capability)) bound[nbound++] = e->obls[i];
    for (i = 0; i < nbound; i++) {
        env_addressed(env, bound[i]->obligation_id);
        obl_reactivate(e, bound[i]);   /* G5C14a R-D6: addressing a DEFERRED obligation reactivates the same identity */
        bound[i]->last_addressed_decision = e->decision_counter;
        persist_obl(e, bound[i]);
    }

    switch (out->kind) {
    case PC_TX_DIRECT_APPLIED:
        env->result = xstrdup(out->result != NULL ? out->result : "{}");
        env->committed = out->committed;
        for (i = 0; i < out->record_count; i++)
            if (!env_append_record(env,direct_record_at(out,i),0,0)) { env_disclosure_error(env); break; }
        if (i < out->record_count) break;
        for (i = 0; i < out->dependency_count && i < PC_TX_MAX_DEPS; i++)
            env->dependencies[env->dependency_count++] = out->dependencies[i];
        env_set(env, PC_TX_OUT_APPLIED, "", "");
        /* A listed satisfier only addresses.  The original specialist owner
         * proves its own refusal predicate cleared only by succeeding for the
         * same canonical target after the obligation opened. */
        for (i = 0; i < nbound; i++) {
            const PCCanonicalCapabilityAuthorityRow *authority=PCCanonicalCapabilityAuthorityLookup(capability);
            int known=out->canonical_target_known || out->canonical_target[0]!='\0' ||
                (authority!=NULL && authority->canonical_target_argument!=NULL && authority->canonical_target_argument[0]=='\0');
            if (known && streq(bound[i]->refusing, capability) &&
                streq(bound[i]->canonical_target, out->canonical_target)) {
                bound[i]->direct_predicate_holds = 1;
                persist_obl(e,bound[i]);
            }
        }
        break;
    case PC_TX_DIRECT_REFUSED:
        /* A refusal may follow effects already declared by the owner. Preserve
         * those per-call receipts without changing the refusal classification. */
        if (out->committed) {
            if ((out->mutation != PC_MUT_DECLARED && out->mutation != PC_MUT_UNKNOWN) || out->record_count <= 0) {
                env_set(env,PC_TX_OUT_HOST_INCONSISTENCY,"PARTIAL_COMMIT_DECLARATION_INVALID","The partial owner's effects cannot be disclosed safely.");
                env->mutation=PC_MUT_UNKNOWN;
                break;
            }
            env->committed=1;
            for (i=0;i<out->record_count;i++)
                if (!env_append_record(env,direct_record_at(out,i),0,1)) { env_disclosure_error(env); break; }
            if (i<out->record_count) break;
        }
        if (out->disposition == PC_TX_REFUSE_SCIENTIFIC) {
            /* never an obligation; the owner's reason is propagated unchanged (§7.2) */
            pc_tx_scientific_reason r = out->reason;
            r.facts = xstrdup(out->reason.facts != NULL ? out->reason.facts : "");
            env_set(env, PC_TX_OUT_SCIENTIFIC_ADMISSIBILITY_DENIAL, out->code, "");
            env_take_reason(env, &r);
        } else if (out->disposition == PC_TX_REFUSE_TASK_REQUIREMENT) {
            free(env->denial_facts);
            env->denial_facts = xstrdup(out->denial_facts != NULL ? out->denial_facts : "{}");
            env_set(env, PC_TX_OUT_TASK_REQUIREMENT_UNMET, out->code, "");
        } else if (out->disposition == PC_TX_REFUSE_CAPABILITY_ADMISSIBILITY) {
            /* the invocation is not admissible under current authority: no obligation, no scientific reason, no host defect */
            free(env->denial_facts);
            env->denial_facts = xstrdup(out->denial_facts != NULL ? out->denial_facts : "{}");
            env_set(env, PC_TX_OUT_CAPABILITY_ADMISSIBILITY_DENIAL, out->code, "");
        } else if (out->disposition == PC_TX_REFUSE_MODEL_OBLIGATION) {
            pc_tx_obligation *o;
            /* G5C16 R5 (mechanisms §1.4, S6): no obligation (and no re-activation) without an offered satisfier */
            if (offer_rule(e, env, out->code, capability, out->satisfier_count, out->satisfier_indices, NULL) <= 0) break;
            o = direct_find_open(e, PC_TX_CLASS_DIRECT_MODEL, capability, out->code, out->canonical_target);
            if (o != NULL) {
                obl_reactivate(e, o);                      /* G5C14a R-D6: a reasserted DEFERRED refusal is the same obligation */
                env_addressed(env, o->obligation_id);      /* still open: this call was another attempt at it */
                o->last_addressed_decision = e->decision_counter;
                o->direct_predicate_holds = 0;             /* current owner refusal reasserts the predicate */
                persist_obl(e, o);
            } else {
                o = direct_open(e, env, PC_TX_CLASS_DIRECT_MODEL, capability, out);
                if (o != NULL) {   /* G5C16 R3: the opening refusal's declaration is part of the record */
                    o->provenance = out->provenance; o->declared_disposition = out->declared_disposition; o->mutation = out->mutation;
                    persist_obl(e, o);
                }
            }
            if (o == NULL) map_open_failure(e, env, "OBLIGATION_UNAVAILABLE");
            else env_set(env, PC_TX_OUT_NEEDS_MODEL_DECISION, out->code, "");
        } else {
            /* HOST_INTERNAL: a host incident carrying the specialist's code; never an obligation, never model work (§7.5) */
            env_set(env, PC_TX_OUT_HOST_INCONSISTENCY, out->code, "");
        }
        break;
    default:
        env_set(env, PC_TX_OUT_HOST_INCONSISTENCY, out->failure_code[0] ? out->failure_code : "SPECIALIST_HOST_FAILURE", "");
        if (out->committed) {
            if ((out->mutation != PC_MUT_DECLARED && out->mutation != PC_MUT_UNKNOWN) || out->record_count <= 0) {
                env_set(env,PC_TX_OUT_HOST_INCONSISTENCY,"PARTIAL_COMMIT_DECLARATION_INVALID","The partial owner's effects cannot be disclosed safely.");
                env->mutation=PC_MUT_UNKNOWN;
                break;
            }
            env->committed=1;
            for (i=0;i<out->record_count;i++)
                if (!env_append_record(env,direct_record_at(out,i),0,1)) { env_disclosure_error(env); break; }
        }
        break;
    }
    reconcile(e, 0U, 1, env, "INVOCATION");
    if (durability_gate(e, env) != 0) rc = -1;
    e->busy = 0;
    return rc;
}

static void close_unknown_obligations(pc_tx_engine *e, const pc_tx_txn *t)
{
    int i;
    size_t n=strlen(t->transaction_id);
    for (i=0; i<e->nobls; i++) {
        pc_tx_obligation *o=e->obls[i];
        if (o->state==PC_TX_OBL_OPEN &&
            (strcmp(o->opened_by,t->transaction_id)==0 ||
             (strncmp(o->target,t->transaction_id,n)==0 && (o->target[n]=='#' || o->target[n]=='\0'))))
            obl_close(e,o,PC_TX_OBL_INVALIDATED,"OUTCOME_UNKNOWN_NOT_REPLAYED","OWNER_SUPERSESSION",NULL);
    }
}

static int close_unknown_isolated(pc_tx_engine *e, pc_tx_txn *t, int step, const pc_tx_step_io *io)
{
    const pc_tx_capability *cap=&e->caps[t->capability];
    int i;
    if (!cap->unknown_isolation_supported || io->mutation!=PC_MUT_UNKNOWN || io->record_id[0]!='\0' ||
        io->extra_record_count!=0 || io->scientific_commit || step!=cap->step_count-1 ||
        cap->steps[step].effect==PC_TX_EFFECT_NONE || t->wait_dependency_active)
        return 0;
    for (i=0; i<cap->step_count; i++) {
        if (t->steps[i].state==PC_TX_STEP_PARTIAL_COMMIT || t->steps[i].state==PC_TX_STEP_REFUSED) return 0;
        if (i<step && (cap->steps[i].effect!=PC_TX_EFFECT_NONE || t->steps[i].state!=PC_TX_STEP_APPLIED ||
                       t->steps[i].record_id[0]!='\0')) return 0;
    }
    t->steps[step].state=PC_TX_STEP_UNKNOWN;
    t->state=PC_TX_TXN_SUPERSEDED;
    if (persist_txn(e,t)) close_unknown_obligations(e,t);
    return 1;
}

static int recover_body(pc_tx_engine *e, int *adopted, int *diverged, int *unrecoverable)
{
    int i, s, a = 0, d = 0, u = 0;
    if (unrecoverable != NULL) *unrecoverable = 0;
    if (e == NULL || e->broken) return -1;
    /* Rev5 closure (Haiku F5-016): recovery is a lineage execution like invoke and continuation (C02 4.7 / IN-14): it holds the
     * engine's busy flag, so an invocation cannot enter while recovery is partway through (e.g. re-entered from an owner's
     * reconcile_armed callback); the attempt is CONCURRENT_TRANSACTION_EXECUTION, and a recovery entered during execution fails. */
    if (e->busy) { e->violations++; return -1; }
    e->busy = 1;
    e->io_failed = 0;
    for (i = 0; i < e->ntxns; i++) resolve_txn_capability(e, e->txns[i]);
    for (i = 0; i < e->ntxns; i++) {
        pc_tx_txn *t = e->txns[i];
        const pc_tx_capability *cap;
        if (t->capability>=0 && !e->cap_unbound[t->capability] &&
            e->caps[t->capability].completed_refusal!=NULL &&
            (t->state==PC_TX_TXN_OPEN || (t->state==PC_TX_TXN_SUPERSEDED && t->rev5_recovered) ||
             streq(e->failed_refusal_retirement,t->transaction_id))) {
            int completed=finish_completed_refusal_body(e,t,NULL,NULL,0);
            if (completed>0) continue;
            if (completed<0) { d++; continue; }
        }
        if (t->state==PC_TX_TXN_SUPERSEDED) {
            for (s=0; s<PC_TX_MAX_STEPS; s++) if (t->steps[s].state==PC_TX_STEP_UNKNOWN) {
                int k, valid=1;
                if (t->capability<0 || e->cap_unbound[t->capability]) { u++; break; }
                cap=&e->caps[t->capability];
                if (!cap->unknown_isolation_supported || s!=cap->step_count-1 ||
                    cap->steps[s].effect==PC_TX_EFFECT_NONE || t->wait_dependency_active ||
                    t->steps[s].record_id[0]!='\0') valid=0;
                for (k=0; valid && k<s; k++)
                    if (cap->steps[k].effect!=PC_TX_EFFECT_NONE || t->steps[k].state!=PC_TX_STEP_APPLIED ||
                        t->steps[k].record_id[0]!='\0') valid=0;
                if (valid) close_unknown_obligations(e,t); else d++;
                break;
            }
        }
        if (t->state != PC_TX_TXN_OPEN) continue;
        if (t->capability < 0 || e->cap_unbound[t->capability]) {
            /* ARMED work whose owner is not bound cannot be reconciled: the
             * continuation must not proceed as if it were safe. */
            for (s = 0; s < PC_TX_MAX_STEPS; s++) if (t->steps[s].state == PC_TX_STEP_ARMED) u++;
            continue;
        }
        cap = &e->caps[t->capability];
        for (s = 0; s < cap->step_count; s++) {
            pc_tx_step_io io;
            pc_tx_reconcile_result r;
            if (t->steps[s].state != PC_TX_STEP_ARMED) continue;
            memset(&io, 0, sizeof(io));
            io.recovery_context=PC_TX_RECONCILE_CONTEXT_BOUNDARY;
            r = (cap->reconcile_armed != NULL ? cap->reconcile_armed(cap->user, t, s, &io)
                                              : PC_TX_RECONCILE_DIVERGED);
            if (r == PC_TX_RECONCILE_UNKNOWN_ISOLATED) {
                if (!close_unknown_isolated(e,t,s,&io)) d++;
                io_free(&io);
            } else if (r == PC_TX_RECONCILE_ADOPT) {
                take_io(&t->steps[s], &io);
                io_free(&io);
                t->steps[s].state = PC_TX_STEP_APPLIED;   /* origin INTERNAL; not returned to the model */
                t->rev5_adopted = 1;   /* Rev5 R1 */
                persist_txn(e, t);
                a++;
            } else if (r == PC_TX_RECONCILE_CONTINUE_PREPARED_REUSE && io.mutation == PC_MUT_NONE && io.record_id[0] == '\0' && io.extra_record_count == 0 && !io.scientific_commit) {
                /* A control-only witness still requires the original call to finish before amendment. */
                io_free(&io);
            } else if (r == PC_TX_RECONCILE_CONTINUE_ATTRIBUTED_EFFECT && io.mutation == PC_MUT_NONE && io.record_id[0] != '\0' && io_extra_records_valid(&io)) {
                /* The original call must finish before an amendment can run. */
                io_free(&io);
            } else if (r == PC_TX_RECONCILE_REPLAY_COMMITTED_REFUSAL && io.disposition == PC_TX_REFUSE_CAPABILITY_ADMISSIBILITY && io.emitter_disposition == PC_DISP_CAPABILITY_ADMISSIBILITY && pc_refusal_disposition_allowed(io.provenance,io.emitter_disposition) && io.mutation == PC_MUT_NONE && io.code[0] != '\0' && io_extra_records_valid(&io)) {
                /* Keep ARMED until the invocation can present the witnessed refusal. */
                io_free(&io);
            } else if (r == PC_TX_RECONCILE_NOT_COMMITTED) {
                io_free(&io);
                step_reset(&t->steps[s]);
                persist_txn(e, t);
            } else {
                io_free(&io);
                d++;
            }
        }
    }
    if (adopted != NULL) *adopted = a;
    if (diverged != NULL) *diverged = d;
    if (unrecoverable != NULL) *unrecoverable = u;
    s = durability_gate(e, NULL);
    e->busy = 0;
    return s;
}

static int continuation_applied(const pc_tx_engine *e, const pc_tx_txn *t)
{
    int i, n = 0;
    const pc_tx_capability *cap;
    if (t->capability < 0) return 0;
    cap = &e->caps[t->capability];
    for (i = 0; i < cap->step_count && i < PC_TX_MAX_STEPS; i++) if (t->steps[i].state == PC_TX_STEP_APPLIED) n++;
    return n;
}

/* ================================================================== */
/* G5C16 RD-1 (amend-engine §1.2): every entry point sets its own call context and restores the saved one on every return. */
/* ================================================================== */
static pc_tx_obl_origin origin_enter(pc_tx_engine *e, pc_tx_obl_origin o)
{
    pc_tx_obl_origin saved = PC_TX_OBL_ORIGIN_NONE;
    if (e != NULL) { saved = e->open_origin; e->open_origin = o; }
    return saved;
}
static void origin_leave(pc_tx_engine *e, pc_tx_obl_origin saved) { if (e != NULL) e->open_origin = saved; }

void pc_tx_invoke(pc_tx_engine *e, const char *capability, const pc_tx_input *in, pc_tx_envelope *env)
{
    if (e!=NULL && !pc_tx_original_lease_current(e)) { pc_tx_authority_envelope(e,env,0); return; }
    pc_tx_obl_origin saved = origin_enter(e, PC_TX_OBL_ORIGIN_MODEL_CALL);   /* reached only by a model tool call */
    invoke_body(e, capability, in, env);
    origin_leave(e, saved);
}
int pc_tx_finish_direct(pc_tx_engine *e, const char *capability, const pc_tx_direct_outcome *out, pc_tx_envelope *env)
{
    if (e!=NULL && !pc_tx_original_lease_current(e)) { pc_tx_authority_envelope(e,env,1); return -1; }
    pc_tx_obl_origin saved = origin_enter(e, PC_TX_OBL_ORIGIN_MODEL_CALL);
    int rc = finish_direct_body(e, capability, out, env);
    origin_leave(e, saved);
    return rc;
}
int pc_tx_recover(pc_tx_engine *e, int *adopted, int *diverged, int *unrecoverable)
{
    if (e!=NULL && !pc_tx_original_lease_current(e)) { if (unrecoverable!=NULL) *unrecoverable=0; return -1; }
    pc_tx_obl_origin saved = origin_enter(e, PC_TX_OBL_ORIGIN_HOST_JUNCTION);   /* opens nothing today; typed fail-closed */
    int rc = recover_body(e, adopted, diverged, unrecoverable);
    origin_leave(e, saved);
    return rc;
}
int pc_tx_finish_recovered_applied(pc_tx_engine *e, const char *transaction_id, pc_tx_envelope *env)
{
    pc_tx_txn *t;
    const pc_tx_capability *cap;
    pc_tx_settlement settlement;
    pc_tx_obl_origin saved;
    int ci, rc=0;
    if (e==NULL || env==NULL || transaction_id==NULL || e->busy || !pc_tx_engine_healthy(e) || !pc_tx_original_lease_current(e)) return 0;
    pc_tx_envelope_clear(env);
    t=txn_find(e,transaction_id);
    if (t==NULL || !t->rev5_recovered) return 0;
    resolve_txn_capability(e,t);
    ci=t->capability;
    if (ci<0 || e->cap_unbound[ci]) return 0;
    cap=&e->caps[ci];
    if (cap->idempotent==NULL || !pc_tx_read_settlement(t,cap,&settlement) || !settlement.all_applied ||
        (settlement.status!=PC_TX_SETTLEMENT_OPEN && settlement.status!=PC_TX_SETTLEMENT_FINISHED)) return 0;
    saved=origin_enter(e,PC_TX_OBL_ORIGIN_HOST_JUNCTION);
    e->busy=1; e->io_failed=0;
    if (cap->idempotent(cap->user,t)<=0) {
        e->busy=0;
        origin_leave(e,saved);
        return 0;
    }
    env->crossing_token=PC_TX_CROSSING_TOKEN;
    scpy(env->capability,sizeof(env->capability),t->capability_name);
    scpy(env->transaction_id,sizeof(env->transaction_id),t->transaction_id);
    if (settlement.status==PC_TX_SETTLEMENT_FINISHED) {
        replay(env,t,cap);
        if (env->outcome==PC_TX_OUT_APPLIED)
            env->recovery_origin=(t->rev5_adopted ? PC_TX_RECOVERY_ADOPTED_AFTER_INTERRUPTION : PC_TX_RECOVERY_RESUMED_AFTER_INTERRUPTION);
    } else {
        env->recovery_origin=(t->rev5_adopted ? PC_TX_RECOVERY_ADOPTED_AFTER_INTERRUPTION : PC_TX_RECOVERY_RESUMED_AFTER_INTERRUPTION);
        finish_applied(e,env,ci,t,1);
        /* A different failed attempt may still own an exact correction.
         * Preserve it for its own finalizer; a later normal reconciliation
         * can consume the predicate recorded by this successful recovery. */
        if (env->outcome==PC_TX_OUT_APPLIED && e->failed_refusal_retirement[0]=='\0' &&
            !failed_attempt_obligation_pending(e)) reconcile(e,0U,1,env,"INVOCATION");
        if (durability_gate(e,env)!=0) rc=-1;
    }
    if (rc==0 && env->outcome==PC_TX_OUT_APPLIED) rc=1;
    e->busy=0;
    origin_leave(e,saved);
    return rc;
}

int pc_tx_finish_completed_refusal(pc_tx_engine *e,const char *transaction_id,pc_tx_envelope *env)
{
    pc_tx_txn *t,*owned=NULL; pc_tx_obl_origin saved; int rc,archived=0;
    if (e==NULL || env==NULL || transaction_id==NULL || e->busy || e->broken || !pc_tx_original_lease_current(e)) return -1;
    pc_tx_envelope_clear(env);
    if (e->failed_refusal_retirement[0]!='\0' && !streq(e->failed_refusal_retirement,transaction_id)) return -1;
    /* An exact public recovery may not overwrite a contradictory active
     * record from its in-memory view. Validate both active and archived bytes. */
    rc=pc_tx_copy_retained_transaction(e,transaction_id,&owned);
    if (rc!=1) return rc;
    t=txn_find(e,transaction_id);
    if (t==NULL) {
        t=owned; archived=1;
    } else { txn_free(owned); owned=NULL; resolve_txn_capability(e,t); }
    saved=origin_enter(e,PC_TX_OBL_ORIGIN_HOST_JUNCTION);
    e->busy=1; e->io_failed=0;
    scpy(env->capability,sizeof(env->capability),t->capability_name);
    scpy(env->transaction_id,sizeof(env->transaction_id),t->transaction_id);
    rc=finish_completed_refusal_body(e,t,NULL,env,archived);
    if (durability_gate(e,env)!=0) rc=-1;
    if (rc==1) {
        /* Carry the exact retained failure explicitly. A presentation layer
         * must not depend on a callback mutating its last-owner-result cache. */
        env->result=xstrdup(t->final_result);
        if (env->result==NULL) {
            env_set(env,PC_TX_OUT_HOST_INCONSISTENCY,"OWNER_RESULT_BLOB_UNAVAILABLE","The completed failure could not be presented.");
            rc=-1;
        }
    }
    e->busy=0; origin_leave(e,saved); txn_free(owned);
    return rc;
}
static int continue_recovered_tail(pc_tx_engine *e, const char *transaction_id, pc_tx_recovered_tail_proof proof, void *user, pc_tx_envelope *env, int report_refusal, int revalidate_step)
{
    pc_tx_txn *t; const pc_tx_capability *cap; pc_tx_obl_origin saved;
    int i, ci, pending=0, rc=0;
    if (e==NULL || env==NULL || transaction_id==NULL || proof==NULL || e->busy || !pc_tx_engine_healthy(e)) return 0;
    pc_tx_envelope_clear(env);
    t=txn_find(e,transaction_id);
    if (t==NULL || !t->rev5_recovered || t->state!=PC_TX_TXN_OPEN) return 0;
    resolve_txn_capability(e,t); ci=t->capability;
    if (ci<0 || e->cap_unbound[ci]) return 0;
    cap=&e->caps[ci];
    if (!cap->journaled || cap->step_count<=0 || cap->step_count>PC_TX_MAX_STEPS || cap->idempotent==NULL) return 0;
    if (revalidate_step < -1 || revalidate_step >= cap->step_count) return 0;
    for (i=0;i<cap->step_count;i++) {
        if (t->steps[i].state==PC_TX_STEP_PENDING) pending=1;
        else if (t->steps[i].state!=PC_TX_STEP_APPLIED || pending) return 0;
    }
    if (!pending) return 0;
    saved=origin_enter(e,PC_TX_OBL_ORIGIN_HOST_JUNCTION);
    e->busy=1; e->io_failed=0;
    if (proof(user,cap,t)<=0 || cap->idempotent(cap->user,t)<=0) goto done_noeffect;
    env->crossing_token=PC_TX_CROSSING_TOKEN;
    scpy(env->capability,sizeof(env->capability),t->capability_name);
    scpy(env->transaction_id,sizeof(env->transaction_id),t->transaction_id);
    env->recovery_origin=(t->rev5_adopted ? PC_TX_RECOVERY_ADOPTED_AFTER_INTERRUPTION : PC_TX_RECOVERY_RESUMED_AFTER_INTERRUPTION);
    if (revalidate_step>=0 && revalidate_step<cap->step_count && t->steps[revalidate_step].state==PC_TX_STEP_APPLIED) {
        if (cap->steps[revalidate_step].owner!=PC_TX_OWNER_HOST || cap->steps[revalidate_step].effect!=PC_TX_EFFECT_NONE ||
            t->steps[revalidate_step].record_id[0]!='\0') goto done_noeffect;
        for (i=revalidate_step+1;i<cap->step_count;i++) if (t->steps[i].state!=PC_TX_STEP_PENDING) goto done_noeffect;
        step_reset(&t->steps[revalidate_step]);
        if (!persist_txn(e,t)) {
            env_set(env,PC_TX_OUT_HOST_INCONSISTENCY,"JOURNAL_REVALIDATION_RESET_FAILED","");
            (void)durability_gate(e,env);
            rc=-1;
            goto done_noeffect;
        }
    }
    execute(e,env,ci,t,1);
    if (durability_gate(e,env)!=0) rc=-1;
    else if (env->outcome==PC_TX_OUT_APPLIED && t->state==PC_TX_TXN_APPLIED) rc=1;
    else if (report_refusal && env->outcome!=PC_TX_OUT_APPLIED && env->outcome!=PC_TX_OUT_HOST_INCONSISTENCY) {
        /* A later refusal does not undo an already recovered owner commit. */
        if (!collect_durable_records(env,t,cap->step_count,cap)) { env_disclosure_error(env); rc=-1; }
        else rc=1;
    }
done_noeffect:
    e->busy=0;
    origin_leave(e,saved);
    return rc;
}
int pc_tx_finish_recovered_noeffect_tail(pc_tx_engine *e, const char *transaction_id, pc_tx_recovered_tail_proof proof, void *user, pc_tx_envelope *env)
{
    if (e!=NULL && !pc_tx_original_lease_current(e)) { pc_tx_authority_envelope(e,env,1); return -1; }
    return continue_recovered_tail(e,transaction_id,proof,user,env,0,-1);
}
int pc_tx_continue_recovered_tail(pc_tx_engine *e, const char *transaction_id, pc_tx_recovered_tail_proof proof, void *user, int revalidate_step, pc_tx_envelope *env)
{
    if (e!=NULL && !pc_tx_original_lease_current(e)) { pc_tx_authority_envelope(e,env,1); return -1; }
    return continue_recovered_tail(e,transaction_id,proof,user,env,1,revalidate_step);
}
int pc_tx_reconcile_open_obligations(pc_tx_engine *e, pc_tx_envelope *env)
{
    pc_tx_obl_origin saved;
    int rc;
    if (e!=NULL && !pc_tx_original_lease_current(e)) { pc_tx_authority_envelope(e,env,0); return -1; }
    if (e != NULL && e->busy) { e->violations++; return -1; }
    if (e == NULL) return -1;
    e->busy = 1;
    saved = origin_enter(e, PC_TX_OBL_ORIGIN_HOST_RECONCILE);
    rc = reconcile_open_body(e, env);
    origin_leave(e, saved);
    e->busy = 0;
    return rc;
}
int pc_tx_reconcile_scopes(pc_tx_engine *e, unsigned scopes, pc_tx_envelope *env)
{
    pc_tx_obl_origin saved;
    int rc;
    if (e!=NULL && !pc_tx_original_lease_current(e)) { pc_tx_authority_envelope(e,env,0); return -1; }
    if (e != NULL && e->busy) { e->violations++; return -1; }
    if (e == NULL) return -1;
    e->busy = 1;
    saved = origin_enter(e, PC_TX_OBL_ORIGIN_HOST_RECONCILE);
    rc = reconcile_scopes_body(e, scopes, env);
    origin_leave(e, saved);
    e->busy = 0;
    return rc;
}

#ifdef PC_TX_TESTING
/* amend-final M2.4 row 84: an opening reached outside every entry point (open_origin NONE). */
const pc_tx_obligation *pc_tx_test_open_outside_entry(pc_tx_engine *e, pc_tx_envelope *env)
{
    pc_tx_obligation *o;
    if (e == NULL || env == NULL) return NULL;
    pc_tx_envelope_clear(env);
    o = obl_open(e, env, "MODEL_DECISION", "TEST#0", "test", PC_TX_SCOPE_TRANSACTION_STATE, NULL, "TEST", -1, "", "", NULL);
    if (o == NULL) map_open_failure(e, env, "OBLIGATION_UNAVAILABLE");
    return o;
}
#endif

/* ================================================================== */
/* G5C16 R6: typed admission of a direct capability (mechanisms §2.2.3) */
/* ================================================================== */
static int admit_direct_body(pc_tx_engine *e, const char *capability, const pc_tx_input *in, pc_tx_envelope *env)
{
    const pc_tx_capability *cap;
    int ci, i, ncompat, rc = 0;
    pc_tx_obligation *compat[PC_TX_MAX_OBLIGATIONS];
    char *partial;

    pc_tx_envelope_clear(env);
    if (e == NULL || capability == NULL) {
        env->crossing_token = PC_TX_CROSSING_TOKEN;
        env_set(env, PC_TX_OUT_HOST_INCONSISTENCY, "ENGINE_UNAVAILABLE", "");
        return 0;
    }
    if (e->busy) {
        e->violations++;
        env->crossing_token = PC_TX_CROSSING_TOKEN;
        scpy(env->capability, sizeof(env->capability), capability);
        env_set(env, PC_TX_OUT_HOST_INCONSISTENCY, "CONCURRENT_TRANSACTION_EXECUTION",
            "A direct admission was requested while another transaction was executing in this lineage.");
        return 0;
    }
    e->busy = 1;
    e->io_failed = 0;
    scpy(env->capability, sizeof(env->capability), capability);
    if (e->broken || e->failed_refusal_retirement[0]!='\0' || failed_attempt_obligation_pending(e)) {
        env->crossing_token = PC_TX_CROSSING_TOKEN;
        env_set(env, PC_TX_OUT_HOST_INCONSISTENCY, "C02_STATE_UNRELIABLE",
            "The lineage transaction state could not be re-established after a failed write; nothing was executed.");
        e->busy = 0;
        return 0;
    }
    ci = cap_find(e, capability);
    if (ci < 0 || !e->caps[ci].direct || e->cap_unbound[ci]) {
        char ctx[PC_TX_NAME + 32];
        env->crossing_token = PC_TX_CROSSING_TOKEN;
        snprintf(ctx, sizeof ctx, "capability=%.95s\n", capability);
        env_host_invariant(env, "DIRECT_CAPABILITY_NOT_REGISTERED", ci < 0 ? "UNREGISTERED" : "NOT_DIRECT", ctx,
            "The capability is not registered for direct admission; nothing was dispatched.");
        e->busy = 0;
        return 0;
    }
    cap = &e->caps[ci];
    for (i = 0; i < e->nobls; i++) resolve_obl_capability(e, e->obls[i]);
    e->admit_active = 0;                 /* a new admission replaces any unconsumed slot */
    e->admit_context[0] = '\0';
    validate_static(cap, in, env);
    partial = identity_key(cap, in, env, 1);
    ncompat = correction_contexts(e, ci, partial, compat);
    /* CC-7: malformed optional handovers report validation deficiencies but
     * never create a correction obligation or require a further model call. */
    if (env->deficiency_count > 0 && streq(capability,"record_continuation_handover")) {
        env->crossing_token = PC_TX_CROSSING_TOKEN;
        env_set(env, PC_TX_OUT_MALFORMED, "INPUT_INVALID", "Optional handover was not recorded; investigation may continue.");
    } else if (ncompat > 1) {
        env->crossing_token = PC_TX_CROSSING_TOKEN;
        correction_ambiguous(e, env, cap, compat, ncompat);
    } else if (env->deficiency_count > 0) {
        env->crossing_token = PC_TX_CROSSING_TOKEN;
        if (correction_record(e, env, ci, in, partial, compat, ncompat) == 0)
            env_set(env, PC_TX_OUT_MALFORMED, "INPUT_INVALID", INPUT_INVALID_PROSE);
    } else {
        /* admitted: the slot; the envelope stays cleared, without a crossing token */
        e->admit_active = 1;
        e->admit_capability = ci;
        if (ncompat == 1) scpy(e->admit_context, sizeof(e->admit_context), compat[0]->obligation_id);
        rc = 1;
    }
    free(partial);
    if (durability_gate(e, env) != 0) {
        env->crossing_token = PC_TX_CROSSING_TOKEN;
        e->admit_active = 0;
        rc = -1;
    }
    if (rc == 1) {   /* nothing crosses on admission */
        pc_tx_envelope_clear(env);
    }
    e->busy = 0;
    return rc;
}

int pc_tx_admit_direct(pc_tx_engine *e, const char *capability, const pc_tx_input *input, pc_tx_envelope *env)
{
    if (e!=NULL && !pc_tx_original_lease_current(e)) { pc_tx_authority_envelope(e,env,0); return -1; }
    pc_tx_obl_origin saved = origin_enter(e, PC_TX_OBL_ORIGIN_MODEL_CALL);   /* the model's own call, before dispatch */
    int rc = admit_direct_body(e, capability, input, env);
    origin_leave(e, saved);
    return rc;
}

/* ================================================================== */
/* G5C16 R5: the turn offer (mechanisms §1.4)                          */
/* ================================================================== */
int pc_tx_set_offer(pc_tx_engine *e, unsigned long offer_revision, const unsigned char *absence_by_index, unsigned n)
{
    unsigned i;
    unsigned char *copy;
    int k;
    if (e == NULL || e->broken || e->busy || absence_by_index == NULL || n == 0 || n != PCCanonicalCapabilityAuthorityCount())
        return 0;
    for (i = 0; i < n; i++) if (absence_by_index[i] > (unsigned char)PC_TX_ABSENT_COMPLETION_MODE) return 0;
    copy = (unsigned char *)malloc(n);
    if (copy == NULL) return 0;
    memcpy(copy, absence_by_index, n);
    free(e->offer_absence);
    e->offer_absence = copy;
    e->offer_n = n;
    e->offer_revision = offer_revision;
    e->offer_installed = 1;
    /* satisfier loss after opening (mechanisms §1.4 item 5): an OPEN direct-origin obligation with no offered satisfier is
     * DEFERRED (no J10 event); step-route obligations belong to their transaction and are not deferred. */
    e->io_failed = 0;
    for (k = 0; k < e->nobls; k++) {
        pc_tx_obligation *o = e->obls[k];
        int j, any = 0;
        if (o->state != PC_TX_OBL_OPEN || !obl_direct_origin(o) || o->satisfier_count <= 0) continue;
        for (j = 0; j < o->satisfier_count; j++)
            if ((unsigned)o->satisfier_indices[j] < n && copy[o->satisfier_indices[j]] == 0) any = 1;
        if (!any) obl_defer(e, o);
    }
    return durability_gate(e, NULL) != 0 ? -1 : 1;
}

int pc_tx_offer_installed(const pc_tx_engine *e) { return e != NULL && e->offer_installed; }
unsigned long pc_tx_offer_revision(const pc_tx_engine *e) { return e != NULL ? e->offer_revision : 0UL; }
int pc_tx_offer_absence(const pc_tx_engine *e, unsigned index)
{
    if (e == NULL || !e->offer_installed || index >= e->offer_n) return -1;
    return (int)e->offer_absence[index];
}

/* Shared settlement interpretation. Keep result success separate from the
 * lifecycle of the registered transaction; even a retained failed call can
 * have durably completed effects after exact owner recovery. */
int pc_tx_read_settlement(const pc_tx_txn *txn, const pc_tx_capability *program,
                          pc_tx_settlement *settlement)
{
    pc_tx_settlement value;
    int i;
    memset(&value,0,sizeof(value));
    value.first_incomplete=-1;
    if (settlement==NULL) return 0;
    *settlement=value;
    if (txn==NULL || program==NULL || !program->journaled || program->name==NULL || program->steps==NULL ||
        program->step_count<=0 || program->step_count>PC_TX_MAX_STEPS ||
        strcmp(txn->capability_name,program->name)!=0 ||
        (txn->state!=PC_TX_TXN_OPEN && txn->state!=PC_TX_TXN_APPLIED && txn->state!=PC_TX_TXN_SUPERSEDED)) return 0;
    for (i=0;i<program->step_count;i++) {
        pc_tx_step_state state=txn->steps[i].state;
        if (state<PC_TX_STEP_PENDING || state>PC_TX_STEP_UNKNOWN) return 0;
        /* Preserve the supersession writer's existing isolated-unknown form:
         * one final unknown effect after a pure applied prefix, with no wait
         * or claimed record. It never grants replay of that effect. */
        if (txn->state==PC_TX_TXN_SUPERSEDED) {
            if (state!=PC_TX_STEP_PENDING && state!=PC_TX_STEP_APPLIED &&
                state!=PC_TX_STEP_REFUSED && state!=PC_TX_STEP_UNKNOWN) return 0;
            if (state==PC_TX_STEP_UNKNOWN) {
                int k;
                if (!program->unknown_isolation_supported || i!=program->step_count-1 ||
                    program->steps[i].effect==PC_TX_EFFECT_NONE || txn->wait_dependency_active ||
                    txn->steps[i].record_id[0]!='\0') return 0;
                for (k=0;k<i;k++)
                    if (program->steps[k].effect!=PC_TX_EFFECT_NONE || txn->steps[k].state!=PC_TX_STEP_APPLIED ||
                        txn->steps[k].record_id[0]!='\0') return 0;
            }
        }
        if (state==PC_TX_STEP_APPLIED) {
            if (value.first_incomplete>=0) value.ambiguous=1;
            if (program->steps[i].effect!=PC_TX_EFFECT_NONE) value.applied_effect=1;
        } else {
            if (value.first_incomplete<0) value.first_incomplete=i;
            if (state!=PC_TX_STEP_PENDING && state!=PC_TX_STEP_REFUSED) value.ambiguous=1;
        }
    }
    value.all_applied=(value.first_incomplete<0 && !txn->wait_dependency_active);
    if (txn->state==PC_TX_TXN_APPLIED && !value.all_applied) return 0;
    if (txn->wait_dependency_active && (txn->wait_step<0 || txn->wait_step>=program->step_count ||
        txn->steps[txn->wait_step].state!=PC_TX_STEP_PENDING || txn->wait_step!=value.first_incomplete)) return 0;
    value.status=(txn->state==PC_TX_TXN_APPLIED ? PC_TX_SETTLEMENT_FINISHED :
                  (txn->state==PC_TX_TXN_SUPERSEDED ? PC_TX_SETTLEMENT_SUPERSEDED : PC_TX_SETTLEMENT_OPEN));
    *settlement=value;
    return 1;
}

int pc_tx_engine_healthy(const pc_tx_engine *e) { return e != NULL && !e->broken && e->failed_refusal_retirement[0]=='\0'; }
int pc_tx_transaction_count(const pc_tx_engine *e) { return e != NULL ? e->ntxns : 0; }
const pc_tx_txn *pc_tx_transaction_at(const pc_tx_engine *e, int i)
{ return (e != NULL && i >= 0 && i < e->ntxns) ? e->txns[i] : NULL; }

int pc_tx_self_check(const pc_tx_engine *e, char *report, size_t cap)
{
    int i, j, defects = 0;
    if (report != NULL && cap > 0) report[0] = '\0';
    if (e == NULL) return 1;
    for (i = 0; i < e->nclasses; i++) {
        const pc_tx_class_row *c = &e->classes[i];
        if (!c->builtin && c->provider != PC_TX_PROV_TRANSACTION_VALIDATOR && e->providers[c->provider] == NULL) {
            defects++;
            if (report != NULL) { strncat(report, "NO_PROVIDER:", cap - strlen(report) - 1); strncat(report, c->name, cap - strlen(report) - 1); strncat(report, ";", cap - strlen(report) - 1); }
        }
        for (j = i + 1; j < e->nclasses; j++)
            if (streq(c->name, e->classes[j].name)) defects++;
    }
    for (i = 0; i < e->nobls; i++) {
        const pc_tx_obligation *o = e->obls[i];
        int found = 0;
        if (o->state != PC_TX_OBL_OPEN && o->state != PC_TX_OBL_DEFERRED) continue;   /* G5C14a R-D6: DEFERRED stays live */
        if (o->provider != PC_TX_PROV_TRANSACTION_VALIDATOR &&
            (o->provider < 0 || o->provider >= PC_TX_PROV_COUNT || e->providers[o->provider] == NULL)) {
            defects++;
            if (report != NULL) { strncat(report,"NO_PROVIDER_FOR_OBLIGATION:",cap-strlen(report)-1); strncat(report,o->obligation_id,cap-strlen(report)-1); strncat(report,";",cap-strlen(report)-1); }
        }
        if (o->satisfier_count > 0) {
            int k; found=1;
            if (o->satisfier_count > PC_TX_MAX_SATISFIERS) found=0;
            for (k=0; found && k<o->satisfier_count; k++)
                if (o->satisfier_indices[k] >= PCCanonicalCapabilityAuthorityCount()) found=0;
        } else found = (e->ncaps == 0 ? 1 : (cap_find(e, o->satisfier) >= 0));
        if (!found) {
            defects++;
            if (report != NULL) { strncat(report, "UNRESOLVED_SATISFIER:", cap - strlen(report) - 1); strncat(report, o->satisfier, cap - strlen(report) - 1); strncat(report, ";", cap - strlen(report) - 1); }
        }
    }
    return defects;
}

const pc_tx_capability *pc_tx_find_capability(const pc_tx_engine *e, const char *name)
{
    int i = (e != NULL ? cap_find(e, name) : -1);
    return i >= 0 ? &e->caps[i] : NULL;
}

const pc_tx_txn *pc_tx_find_transaction(const pc_tx_engine *e, const char *transaction_id)
{
    int i;
    for (i = 0; e != NULL && i < e->ntxns; i++)
        if (streq(e->txns[i]->transaction_id, transaction_id)) return e->txns[i];
    return NULL;
}

int pc_tx_copy_retained_transaction(const pc_tx_engine *e,const char *transaction_id,pc_tx_txn **snapshot)
{
    char dir[PC_LN_PATH_MAX],path[PC_LN_PATH_MAX]; struct stat st;
    kvrec record; pc_tx_txn *disk=NULL; const pc_tx_txn *live;
    const pc_tx_capability *cap; pc_tx_settlement settlement;
    char *computed; unsigned long count; int ci,i,ok; const char *p;
    if (snapshot==NULL) return -1;
    *snapshot=NULL;
    if (e==NULL || e->broken || !pc_tx_original_lease_current(e) || transaction_id==NULL ||
        (e->failed_refusal_retirement[0]!='\0' && !streq(e->failed_refusal_retirement,transaction_id)) ||
        strncmp(transaction_id,"TXN-",4)!=0 || strlen(transaction_id)>=PC_TX_NAME || transaction_id[4]=='\0') return -1;
    for (p=transaction_id+4;*p!='\0';p++) if ((*p<'0' || *p>'9') && *p!='-') return -1;
    live=pc_tx_find_transaction(e,transaction_id);
    if (pc_ln_lineage_subpath(e->lineage->history_root,e->lineage->lineage_id,PC_TX_DIR_TXN,dir,sizeof(dir))!=PC_LN_OK ||
        snprintf(path,sizeof(path),"%s/%s",dir,transaction_id)>=(int)sizeof(path)) return -1;
    if (live==NULL) {
        /* An unaccounted active record is not permission to select an older
         * archive copy of the same identity. */
        if (lstat(path,&st)==0 || errno!=ENOENT) return -1;
        if (pc_ln_lineage_subpath(e->lineage->history_root,e->lineage->lineage_id,PC_TX_DIR_TXN_ARCHIVE,dir,sizeof(dir))!=PC_LN_OK ||
            snprintf(path,sizeof(path),"%s/%s",dir,transaction_id)>=(int)sizeof(path)) return -1;
    }
    if (lstat(dir,&st)!=0) return (live==NULL && errno==ENOENT ? 0 : -1);
    if (!S_ISDIR(st.st_mode)) return -1;
    if (lstat(path,&st)!=0) return (live==NULL && errno==ENOENT ? 0 : -1);
    if (!S_ISREG(st.st_mode) || !kv_parse(path,&record)) return -1;
    if (record.n<2 || strcmp(record.keys[0],"schema_id")!=0 || !streq(kv_get(&record,"schema_id"),PC_TX_SCHEMA_TXN) ||
        (ci=cap_find(e,kv_get(&record,"capability")))<0 || e->cap_unbound[ci]) { kv_free(&record); return -1; }
    cap=&e->caps[ci];
    if (!kv_strict_num(&record,"step_count",&count) || count!=(unsigned long)cap->step_count) { kv_free(&record); return -1; }
    disk=parse_transaction_record(&record,transaction_id); kv_free(&record);
    if (disk==NULL) return -1;
    disk->capability=ci;
    computed=identity_key_from_txn(cap,disk);
    ok=computed!=NULL && streq(computed,disk->identity_key) && streq(disk->transaction_id,transaction_id) &&
        pc_tx_read_settlement(disk,cap,&settlement) && (live!=NULL || settlement.status!=PC_TX_SETTLEMENT_OPEN);
    free(computed);
    if (ok && live!=NULL) {
        ok=streq(live->capability_name,disk->capability_name) && live->state==disk->state &&
            streq(live->identity_key,disk->identity_key) && live->value_count==disk->value_count &&
            streq(live->final_result,disk->final_result) && live->wait_dependency_active==disk->wait_dependency_active &&
            live->wait_dependency_kind==disk->wait_dependency_kind && live->wait_step==disk->wait_step;
        for (i=0;ok && i<live->value_count;i++)
            if (!streq(live->values[i].path,disk->values[i].path) || live->values[i].type!=disk->values[i].type ||
                !streq(live->values[i].value,disk->values[i].value)) ok=0;
        for (i=0;ok && i<PC_TX_MAX_STEPS;i++)
            if (live->steps[i].state!=disk->steps[i].state || !streq(live->steps[i].record_id,disk->steps[i].record_id) ||
                !streq(live->steps[i].blob,disk->steps[i].blob)) ok=0;
    }
    if (!ok || !pc_tx_original_lease_current(e)) { txn_free(disk); return -1; }
    disk->rev5_recovered=1;
    *snapshot=disk;
    return 1;
}

void pc_tx_free_retained_transaction(pc_tx_txn *snapshot) { txn_free(snapshot); }

int pc_tx_verify_retained_step_record(const pc_tx_engine *e, const char *transaction_id,
                                      const char *capability, int step, const char *record_id)
{
    char dir[PC_LN_PATH_MAX], path[PC_LN_PATH_MAX]; struct stat st; kvrec r;
    const pc_tx_txn *live; pc_tx_txn *disk; const pc_tx_capability *cap; char *computed; unsigned long steps; int ok, i, ci;
    if (e==NULL || !pc_tx_original_lease_current(e) || transaction_id==NULL || capability==NULL || record_id==NULL ||
        strncmp(transaction_id,"TXN-",4)!=0 || strchr(transaction_id,'/')!=NULL ||
        step<0 || step>=PC_TX_MAX_STEPS || record_id[0]=='\0') return -1;
    ci=cap_find(e,capability); if (ci<0) return -1; cap=&e->caps[ci];
    live=pc_tx_find_transaction(e,transaction_id);
    if (pc_ln_lineage_subpath(e->lineage->history_root,e->lineage->lineage_id,
            (live!=NULL?PC_TX_DIR_TXN:PC_TX_DIR_TXN_ARCHIVE),dir,sizeof(dir))!=PC_LN_OK ||
        lstat(dir,&st)!=0 || !S_ISDIR(st.st_mode) ||
        snprintf(path,sizeof(path),"%s/%s",dir,transaction_id)>=(int)sizeof(path) ||
        lstat(path,&st)!=0 || !S_ISREG(st.st_mode) || !kv_parse(path,&r)) return -1;
    if (r.n<2 || strcmp(r.keys[0],"schema_id")!=0 || !streq(kv_get(&r,"schema_id"),PC_TX_SCHEMA_TXN)) { kv_free(&r); return -1; }
    if (!kv_strict_num(&r,"step_count",&steps) || steps!=(unsigned long)cap->step_count) { kv_free(&r); return -1; }
    disk=parse_transaction_record(&r,transaction_id); kv_free(&r);
    if (disk==NULL) return -1;
    computed=identity_key_from_txn(cap,disk);
    ok=(computed!=NULL && streq(computed,disk->identity_key)); free(computed);
    ok=ok && streq(disk->capability_name,capability) && disk->state!=PC_TX_TXN_SUPERSEDED &&
       (live!=NULL || disk->state==PC_TX_TXN_APPLIED) && disk->steps[step].state==PC_TX_STEP_APPLIED &&
       streq(disk->steps[step].record_id,record_id) &&
       (live==NULL || (streq(live->capability_name,capability) && live->state==disk->state &&
        streq(live->identity_key,disk->identity_key) && live->value_count==disk->value_count &&
        streq(live->final_result,disk->final_result) && live->wait_dependency_active==disk->wait_dependency_active &&
        live->wait_dependency_kind==disk->wait_dependency_kind && live->wait_step==disk->wait_step));
    if (ok && live!=NULL) {
        for (i=0;i<live->value_count && ok;i++)
            if (!streq(live->values[i].path,disk->values[i].path) || live->values[i].type!=disk->values[i].type ||
                !streq(live->values[i].value,disk->values[i].value)) ok=0;
        for (i=0;i<PC_TX_MAX_STEPS && ok;i++)
            if (live->steps[i].state!=disk->steps[i].state || !streq(live->steps[i].record_id,disk->steps[i].record_id) ||
                !streq(live->steps[i].blob,disk->steps[i].blob)) ok=0;
    }
    txn_free(disk);
    return (ok ? 1 : -1);
}

int pc_tx_verify_retained_step_record_guarded(const pc_tx_engine *e, const char *transaction_id, const char *capability, int step, const char *record_id)
{
    pc_ln_operation_token token; int result;
    if (e==NULL || e->broken) return -1;
    if (pc_tx_original_lease_current(e)) return pc_tx_verify_retained_step_record(e,transaction_id,capability,step,record_id);
    if (e->operation_guard==NULL || e->operation_owner==NULL ||
        pc_ln_operation_begin(e->operation_guard,e->operation_owner,&token)!=PC_LN_OK) return -1;
    result=pc_tx_verify_retained_step_record(e,transaction_id,capability,step,record_id);
    if (pc_ln_operation_end(e->operation_guard,e->operation_owner,&token)!=PC_LN_OK) return -1;
    return result;
}

int pc_tx_unbind_owner_checked(pc_tx_engine *e, void *owner)
{
    int i;
    if (e == NULL || e->busy || owner == NULL || !pc_tx_binding_authorized(e)) return 0;
    for (i = 0; i < e->ncaps; i++)
        if (e->caps[i].user == owner) { e->caps[i].user = NULL; e->cap_unbound[i] = 1; }
    for (i = 0; i < PC_TX_PROV_COUNT; i++)
        if (e->provider_users[i] == owner) { e->providers[i] = NULL; e->provider_users[i] = NULL; }
    if (e->direct_currency_user == owner) { e->direct_currency = NULL; e->direct_currency_user = NULL; }   /* G5C14b D-06 */
    return 1;
}

void pc_tx_unbind_owner(pc_tx_engine *e, void *owner) { (void)pc_tx_unbind_owner_checked(e,owner); }

int pc_tx_owner_has_bindings(const pc_tx_engine *e, const void *owner)
{
    int i;
    if (e==NULL || owner==NULL || !pc_tx_binding_authorized(e)) return -1;
    if (e->direct_currency!=NULL && e->direct_currency_user==owner) return 1;
    for (i=0;i<e->ncaps;i++) if (!e->cap_unbound[i] && e->caps[i].user==owner) return 1;
    for (i=0;i<PC_TX_PROV_COUNT;i++) if (e->providers[i]!=NULL && e->provider_users[i]==owner) return 1;
    return 0;
}

void *pc_tx_capability_owner(const pc_tx_engine *e, const char *name)
{
    int i = (e != NULL ? cap_find(e, name) : -1);
    return (i >= 0 && !e->cap_unbound[i]) ? e->caps[i].user : NULL;
}
