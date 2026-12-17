/* Foundation bridge to the registered portable-C identity allocator.
 * Nil is a host refusal: every caller must check before constructing a record.
 * The root is the durable, shared namespace of that kind's owning store. */
#ifndef PC_IDENTITY_BRIDGE_H
#define PC_IDENTITY_BRIDGE_H
#import <Foundation/Foundation.h>
#include "PCIdentity.h"
static inline NSString *PCIdentityMintAtRoot(NSString *prefix, NSString *ownerRoot)
{
    char bytes[PC_CANONICAL_ID_CAP];
    const char *kind, *root;
    if (![prefix isKindOfClass:[NSString class]] ||
        ![ownerRoot isKindOfClass:[NSString class]]) return nil;
    kind=[prefix UTF8String];
    root=[ownerRoot fileSystemRepresentation];
    if (kind==NULL || root==NULL) return nil;
    if (pc_id_mint_in_owner_root(kind,root,bytes,sizeof(bytes))!=PC_ID_MINT_OK) return nil;
    return [NSString stringWithUTF8String:bytes];
}
/* Rev6 V9 (AQ-06-UNISSUED): 1 issued in that owner namespace, 0 never issued there, -1 namespace unreadable (pc_id_issued_in_owner_root). */
static inline int PCIdentityIssuedAtRoot(NSString *prefix, NSString *ownerRoot, NSString *identifier)
{
    if (![prefix isKindOfClass:[NSString class]] || ![ownerRoot isKindOfClass:[NSString class]] ||
        ![identifier isKindOfClass:[NSString class]]) return -1;
    if ([prefix UTF8String]==NULL || [ownerRoot fileSystemRepresentation]==NULL || [identifier UTF8String]==NULL) return -1;
    return pc_id_issued_in_owner_root([prefix UTF8String],[ownerRoot fileSystemRepresentation],[identifier UTF8String]);
}
/* Deferred previews never write. Their owner must claim the exact candidate before journal or scientific publication. */
static inline NSString *PCIdentityDeferredPreview(NSString *prefix)
{
    char bytes[PC_CANONICAL_ID_CAP];
    if (![prefix isKindOfClass:[NSString class]] ||
        pc_id_deferred_preview([prefix UTF8String],bytes,sizeof(bytes))!=PC_ID_MINT_OK) return nil;
    return [NSString stringWithUTF8String:bytes];
}
static inline BOOL PCIdentityPublishDeferredPreview(NSString *prefix, NSString *ownerRoot,
                                                       NSString *candidate)
{
    if (![prefix isKindOfClass:[NSString class]] ||
        ![ownerRoot isKindOfClass:[NSString class]] ||
        ![candidate isKindOfClass:[NSString class]]) return NO;
    return pc_id_deferred_publish([prefix UTF8String],[ownerRoot fileSystemRepresentation],
                             [candidate UTF8String])==PC_ID_MINT_OK;
}
#endif
