/*
 * PCActionIdentity.m -- Objective-C half of PCActionIdentity.h.  UNVERIFIED: syntax-checked against the mock SDK only; never
 * executed (no Foundation on the build host).  The canonical walk is moved verbatim from the retired PCLivenessController.m
 * (PCLVAppendCanonicalWithExclusions with semanticOnly=NO, identityOnly=YES; PCLVAppendString; PCLVIsBoolean;
 * PCLVContextProseKey; PCLVStructuredIdentity; PCUnknownCapabilityIdentity).  The 'semanticOnly' branch of the old walker was
 * never reachable from the fingerprint and is not carried over.
 */
#import "PCActionIdentity.h"
#include <string.h>

static BOOL PCAIIsBoolean(id value)
{
    return ([value isKindOfClass:[NSNumber class]] && strcmp([(NSNumber *)value objCType], @encode(BOOL)) == 0);
}

static void PCAIAppendString(NSMutableString *out, NSString *s)
{
    NSUInteger i, n = [s length];
    [out appendString:@"\""];
    for (i = 0; i < n; i++) {
        unichar c = [s characterAtIndex:i];
        if (c == '"') [out appendString:@"\\\""];
        else if (c == '\\') [out appendString:@"\\\\"];
        else if (c < 0x20) [out appendFormat:@"\\u%04x", (unsigned int)c];
        else [out appendFormat:@"%C", c];
    }
    [out appendString:@"\""];
}

/* Argument keys whose value is the model's prose about a call, never the call itself (Rev5 closure W1-05-016). */
static BOOL PCAIContextProseKey(NSString *key)
{
    NSString *lower = [key lowercaseString];
    return ([lower isEqualToString:@"repeat_reason"] || [lower isEqualToString:@"rationale"] || [lower isEqualToString:@"reason"] ||
            [lower isEqualToString:@"explanation"] || [lower isEqualToString:@"expected_learning"] || [lower isEqualToString:@"note"] ||
            [lower isEqualToString:@"notes"] || [lower isEqualToString:@"comment"]) ? YES : NO;
}

static void PCAIAppendCanonical(NSMutableString *out, id value)
{
    if (value == nil || [value isKindOfClass:[NSNull class]]) {
        [out appendString:@"null"];
    } else if ([value isKindOfClass:[NSDictionary class]]) {
        NSArray *keys = [[(NSDictionary *)value allKeys] sortedArrayUsingSelector:@selector(compare:)];
        NSUInteger i;
        BOOL first = YES;
        [out appendString:@"{"];
        for (i = 0; i < [keys count]; i++) {
            id key = [keys objectAtIndex:i];
            id child = [(NSDictionary *)value objectForKey:key];
            /* identity drops free-text CONTEXT only: a prose key's value is dropped only when it contains whitespace */
            if ([child isKindOfClass:[NSString class]] && PCAIContextProseKey([key description]) &&
                [(NSString *)child rangeOfCharacterFromSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]].location != NSNotFound)
                continue;
            if (!first) [out appendString:@","];
            first = NO;
            PCAIAppendString(out, [key description]);
            [out appendString:@":"];
            PCAIAppendCanonical(out, child);
        }
        [out appendString:@"}"];
    } else if ([value isKindOfClass:[NSArray class]]) {
        NSUInteger i;
        [out appendString:@"["];
        for (i = 0; i < [(NSArray *)value count]; i++) {
            if (i > 0) [out appendString:@","];
            PCAIAppendCanonical(out, [(NSArray *)value objectAtIndex:i]);
        }
        [out appendString:@"]"];
    } else if (PCAIIsBoolean(value)) {
        [out appendString:([value boolValue] ? @"true" : @"false")];
    } else if ([value isKindOfClass:[NSNumber class]]) {
        [out appendString:[(NSNumber *)value stringValue]];
    } else {
        PCAIAppendString(out, [value description]);
    }
}

static NSString *PCAIFingerprintOfText(NSString *text)
{
    char out[17];
    const char *u = [(text != nil ? text : @"") UTF8String];
    pc_action_fingerprint_text((u != NULL ? u : ""), out);
    return [NSString stringWithUTF8String:out];
}

NSString *PCActionStructuredIdentity(id arguments)
{
    NSMutableString *identity = [NSMutableString stringWithString:@"PCActionIdentityV1:"];
    id value = arguments;
    /* an unknown name may carry unparsed argument text (the name check precedes parsing) */
    if ([arguments isKindOfClass:[NSString class]])
        value = [NSDictionary dictionaryWithObject:PCAIFingerprintOfText((NSString *)arguments) forKey:@"$unparsed_arguments"];
    else if (![arguments isKindOfClass:[NSDictionary class]])
        value = [NSDictionary dictionary];
    PCAIAppendCanonical(identity, value);
    return identity;
}

NSString *PCActionArgumentFingerprint(NSDictionary *arguments)
{
    return PCAIFingerprintOfText(PCActionStructuredIdentity(arguments));
}

NSString *PCUnknownCapabilityIdentity(NSString *name)
{
    NSString *text = ([name isKindOfClass:[NSString class]] ? name : @"");
    NSUInteger cut = [text length];
    const char *u;
    char buf[PC_ACTION_UNKNOWN_IDENTITY_CAP];
    if (cut > PC_ACTION_PREFIX_UNITS_MAX) {
        NSRange r = [text rangeOfComposedCharacterSequenceAtIndex:PC_ACTION_PREFIX_UNITS_MAX];
        cut = (r.location < PC_ACTION_PREFIX_UNITS_MAX ? r.location : PC_ACTION_PREFIX_UNITS_MAX);
    }
    u = [text UTF8String];
    if (u == NULL) {
        /* a string that has no UTF-8 form (an unpaired surrogate): the prefix is built per unit as before, the hash is of "" */
        NSMutableString *prefix = [NSMutableString stringWithCapacity:cut];
        NSUInteger i;
        for (i = 0; i < cut; i++) {
            unichar c = [text characterAtIndex:i];
            BOOL keep = ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-');
            [prefix appendFormat:@"%C", (unichar)(keep ? c : '?')];
        }
        return [NSString stringWithFormat:@"N:%@#%@", prefix, PCAIFingerprintOfText(@"")];
    }
    if (pc_action_unknown_identity(u, (unsigned)cut, buf, sizeof buf) == 0U) return @"N:#";   /* unreachable: buf is large enough */
    return [NSString stringWithUTF8String:buf];
}
