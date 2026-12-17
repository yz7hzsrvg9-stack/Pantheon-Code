/*
 * PCActionIdentity.h -- the one canonical identity of a model call's arguments, and of a name that has no authority row.
 *
 * RE-HOMED from the retired liveness controller (Charter "Migration rules" 2 and 4; savepoint 2.4).  Behaviour and bytes are
 * identical to the retired implementations: +[PCLivenessController argumentFingerprintForArguments:], PCLivenessArgumentFingerprint
 * and PCUnknownCapabilityIdentity.  There is no forwarding class or shim: the old symbols are deleted.
 *
 * Layers:
 *   C (this header, PCActionIdentity.c): the hash, and the bounded identity of an unknown name over UTF-8.  Portable C89, no
 *       allocation, tested on Linux with golden vectors (QUALIFICATION/c/test_action_identity.c).
 *   Objective-C (PCActionIdentity.m, UNVERIFIED: not executed here): the canonical text walk over an NSDictionary graph and the
 *       composed-character cut, which need Foundation.
 */
#ifndef PC_ACTION_IDENTITY_H
#define PC_ACTION_IDENTITY_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* 16 lower-case hex digits + NUL: FNV-1a 64 (offset 14695981039346656037, prime 1099511628211) over the UTF-8 bytes, then one
 * 0xff separator step.  NULL is the empty text. */
void pc_action_fingerprint_text(const char *utf8, char out[17]);

/* Identity of a name with no authority row (amend-contract 1.6): "N:" + S + "#" + H, ASCII, at most 67 bytes + NUL.
 *   S = the first `cut_units` UTF-16 units of the name, each unit outside [A-Za-z0-9_.-] replaced by '?' (so a non-BMP
 *       character contributes two '?'); `cut_units` is chosen by the caller at a composed-character boundary and clamped to 48.
 *   H = pc_action_fingerprint_text(whole UTF-8 name).
 * A byte that is not valid UTF-8 counts as one unit and becomes '?'.  Returns the length written (excluding NUL); 0 and an empty
 * string when cap < 68. */
size_t pc_action_unknown_identity(const char *name_utf8, unsigned cut_units, char *out, size_t cap);

#define PC_ACTION_UNKNOWN_IDENTITY_CAP 68u
#define PC_ACTION_PREFIX_UNITS_MAX 48u

#ifdef __cplusplus
}
#endif

#ifdef __OBJC__
#import <Foundation/Foundation.h>
/* "PCActionIdentityV1:" + the key-sorted canonical text of the arguments (free-text context values of the prose keys dropped, as
 * the retired controller did).  nil/non-dictionary arguments read as {}.  A string argument (an unparsed argument text) is
 * represented by its fingerprint under "$unparsed_arguments". */
NSString *PCActionStructuredIdentity(id arguments);
/* The 16-hex fingerprint of PCActionStructuredIdentity(arguments). */
NSString *PCActionArgumentFingerprint(NSDictionary *arguments);
/* The identity of a requested name with no authority row ("N:...#<16 hex>", at most 67 bytes).  Used by the adapter. */
NSString *PCUnknownCapabilityIdentity(NSString *name);
#endif

#endif /* PC_ACTION_IDENTITY_H */
