/* Canonical identity types, exact boundaries and the single allocation API.
 * GCC 4.0 / Leopard-compatible portable C. Owner stores make the reservation;
 * no name is published unless its owning namespace successfully claims it. */
#ifndef PC_IDENTITY_H
#define PC_IDENTITY_H
#include <stddef.h>
#include <string.h>
#define PC_CANONICAL_ID_CAP 128u /* capacity, including NUL; not minted ID length */
#define PC_LINEAGE_ID_MAX 64u
#define PC_DEPENDENCY_SCOPE_CAP (2u * PC_CANONICAL_ID_CAP)
#define PC_ID_RANDOM_HEX_LENGTH 16u

typedef enum { PC_ID_OWNER_LEDGER=1, PC_ID_OWNER_ORCHESTRATOR, PC_ID_OWNER_BINARY_LAB,
               PC_ID_OWNER_AGENT, PC_ID_OWNER_WORKSPACE, PC_ID_OWNER_OTHER } pc_id_owner;
typedef enum { PC_ID_SCOPE_INVESTIGATION=1, PC_ID_SCOPE_TASK, PC_ID_SCOPE_STORE } pc_id_scope;
typedef struct {
    const char *prefix;
    pc_id_owner owner;
    pc_id_scope scope;
    int model_handle; /* 1 supported, 0 not model-visible, -1 requires runtime classification */
    int persisted;
} pc_id_kind;

/* Returns the sole registry row, or NULL. Prefix excludes the hyphen. */
const pc_id_kind *pc_id_kind_lookup(const char *prefix);
size_t pc_id_kind_count(void);
/* Canonical retained identifiers are opaque. Newly minted identifiers follow
 * the shorter registered spelling; retained longer/dashed identifiers remain
 * valid at exact-copy boundaries, without a separate historical path. */
int pc_id_valid(const char *id);
static inline int pc_id_copy(char *dst, size_t cap, const char *src)
{
    size_t len;
    if (dst==NULL || cap==0U || src==NULL) return 0;
    len=strlen(src);
    if (len>=cap) return 0;
    memcpy(dst,src,len+1U);
    return 1;
}
/* Descriptive text only: 1 = complete, 2 = truncated, 0 = invalid.
 * Never use for identity, filenames that carry identity, or owner references. */
static inline int pc_text_copy(char *dst, size_t cap, const char *src)
{
    size_t n;
    if (dst==NULL || cap==0U || src==NULL) return 0;
    n=strlen(src);
    if (n<cap) { memcpy(dst,src,n+1U); return 1; }
    memcpy(dst,src,cap-1U); dst[cap-1U]='\0'; return 2;
}
/* claim MUST atomically test-and-reserve in the kind's owning namespace:
 * 1 = reserved, 0 = collision (retry), -1 = owner/storage failure (abort).
 * A check without a reservation is insufficient across concurrent writers. */
typedef int (*pc_id_claim_fn)(void *user, const char *identifier);
typedef enum { PC_ID_MINT_OK=0, PC_ID_MINT_ARG, PC_ID_MINT_KIND,
               PC_ID_MINT_CAPACITY, PC_ID_MINT_OWNER_ERROR, PC_ID_MINT_COLLISION_LIMIT,
               PC_ID_MINT_OCCUPIED } pc_id_mint_status;
pc_id_mint_status pc_id_mint(const char *prefix, char *out, size_t cap,
                             pc_id_claim_fn claim, void *user);
/* Owner-supplied root must already exist, be a directory, and represent the
 * namespace for the kind. Claims are persistent and atomically created with
 * mkdir(O_EXCL semantics); an abandoned mint consumes an identifier but never
 * permits two owners to publish it. No in-memory/volatile existence check. */
pc_id_mint_status pc_id_mint_in_owner_root(const char *prefix, const char *root,
                                            char *out, size_t cap);
/* Deferred Agent task and acquisition derivation are read-only.
 * Preview creates a prospective value without checking or claiming the
 * namespace; it may already be occupied and is never filesystem authority.
 * The publication owner must atomically claim that SAME opaque value before
 * writing an acquisition packet. Collision refuses the draft, it cannot be
 * silently renamed after model review. No other prefix may use this API. */
int pc_id_deferred_preview_valid(const char *prefix, const char *id);
/* Rev6 V9 (AQ-06-UNISSUED): was `identifier` issued in the owner namespace `root` for kind `prefix`?  Read-only (creates
 * nothing).  Every identifier pc_id_mint_in_owner_root or pc_id_deferred_publish ever issued there has its persistent claim, so
 * the claim IS the issue record: 1 = issued; 0 = never issued there (including a malformed identifier or one of another kind);
 * -1 = the namespace could not be read (an argument error, or a claim entry that is not a directory). */
#define PC_ID_ISSUED_QUERY 1
int pc_id_issued_in_owner_root(const char *prefix, const char *root, const char *identifier);
pc_id_mint_status pc_id_deferred_preview(const char *prefix, char *out, size_t cap);
pc_id_mint_status pc_id_deferred_publish(const char *prefix, const char *root,
                                      const char *preview_identifier);
/* The canonical identifier is also the actual output-container directory.
 * The output owner claims by atomically mkdir-ing its name inside a trusted,
 * pre-existing parent. No pre-existing output directory may be reused.
 * Caller must retain the resulting container as its sole output authority. */
pc_id_mint_status pc_id_mint_output_directory(const char *prefix,
                      const char *owner_parent, char *out, size_t cap);
#endif
