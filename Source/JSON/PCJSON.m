//
//  PCJSON.m
//  Pantheon Code
//

#import "PCJSON.h"
#include <time.h>
#include <math.h>
#import <stdlib.h>
#import <errno.h>

/* Optional per-thread capture during this parser invocation. Ordinary parse
 * calls remain unchanged and no lexical metadata enters the object graph. */
static NSString *const PCJSONNumericCaptureKey=@"Pantheon.PCJSON.numericCapture";
static NSMutableDictionary *PCJSONNumericCapture(void)
{
    return [[[NSThread currentThread] threadDictionary] objectForKey:PCJSONNumericCaptureKey];
}
static NSMutableDictionary *PCJSONNumericNode(void)
{
    return [NSMutableDictionary dictionaryWithObject:[NSMutableDictionary dictionary] forKey:@"children"];
}
static void PCJSONNumericEnter(id component)
{
    NSMutableDictionary *context=PCJSONNumericCapture(); NSMutableArray *stack=[context objectForKey:@"stack"];
    if (context==nil || component==nil) return;
    NSMutableDictionary *node=PCJSONNumericNode();
    [node setObject:component forKey:@"component"];
    [[[stack lastObject] objectForKey:@"children"] setObject:node forKey:component];
    [stack addObject:node];
}
static void PCJSONNumericLeave(void)
{
    NSMutableArray *stack=[PCJSONNumericCapture() objectForKey:@"stack"];
    if ([stack count]>1U) {
        NSDictionary *node=[stack lastObject];
        if ([node objectForKey:@"token"]==nil && [[node objectForKey:@"children"] count]==0U)
            [[[stack objectAtIndex:[stack count]-2U] objectForKey:@"children"] removeObjectForKey:[node objectForKey:@"component"]];
        [stack removeLastObject];
    }
}
static void PCJSONNumericRecord(NSString *token)
{
    NSMutableDictionary *context=PCJSONNumericCapture();
    if (context!=nil && token!=nil) [[[context objectForKey:@"stack"] lastObject] setObject:token forKey:@"token"];
}
static void PCJSONNumericFlatten(NSDictionary *node, NSArray *path, NSMutableDictionary *tokens, NSMutableArray *nonfinite)
{
    id token=[node objectForKey:@"token"]; NSDictionary *children=[node objectForKey:@"children"];
    if (token!=nil) [tokens setObject:token forKey:path];
    if ([[node objectForKey:@"nonfinite"] boolValue]) [nonfinite addObject:path];
    for (id key in children) PCJSONNumericFlatten([children objectForKey:key],[path arrayByAddingObject:key],tokens,nonfinite);
}

// ---------------------------------------------------------------
// Encoding (Foundation object graph -> JSON NSString)
// ---------------------------------------------------------------

@interface PCJSON (Private)
+ (id)parseJSONStringCapturing:(NSString *)jsonString error:(NSString **)errorMessage;
+ (void)appendObject:(id)object toString:(NSMutableString *)output;
+ (void)appendEscapedString:(NSString *)string toString:(NSMutableString *)output;
+ (BOOL)number:(NSNumber *)number isBoolean:(BOOL *)outBoolValue;

+ (id)parseValueFromString:(NSString *)source
                     cursor:(unsigned int *)cursor
                     length:(unsigned int)length
                      error:(NSString **)errorMessage;
+ (void)skipWhitespaceInString:(NSString *)source
                         cursor:(unsigned int *)cursor
                         length:(unsigned int)length;
+ (id)parseObjectFromString:(NSString *)source
                      cursor:(unsigned int *)cursor
                      length:(unsigned int)length
                       error:(NSString **)errorMessage;
+ (id)parseArrayFromString:(NSString *)source
                     cursor:(unsigned int *)cursor
                     length:(unsigned int)length
                      error:(NSString **)errorMessage;
+ (NSString *)parseStringFromString:(NSString *)source
                              cursor:(unsigned int *)cursor
                              length:(unsigned int)length
                               error:(NSString **)errorMessage;
+ (NSNumber *)parseNumberFromString:(NSString *)source
                              cursor:(unsigned int *)cursor
                              length:(unsigned int)length
                               error:(NSString **)errorMessage;
+ (id)parseLiteralFromString:(NSString *)source
                       cursor:(unsigned int *)cursor
                       length:(unsigned int)length
                        error:(NSString **)errorMessage;
@end

/* F04: bound nesting before recursive-descent parsing. Strings and escapes are ignored. */
static BOOL PCJSONNestingWithinLimit(NSString *source, unsigned int length)
{
    unsigned int depth = 0, i;
    BOOL inString = NO, escaped = NO;
    for (i = 0; i < length; i++) {
        unichar c = [source characterAtIndex:i];
        if (inString) {
            if (escaped) escaped = NO;
            else if (c == '\\') escaped = YES;
            else if (c == '"') inString = NO;
            continue;
        }
        if (c == '"') inString = YES;
        else if (c == '[' || c == '{') { if (++depth > PCJSON_MAX_NESTING) return NO; }
        else if ((c == ']' || c == '}') && depth > 0) depth--;
    }
    return YES;
}

@implementation PCJSON

// -----------------------------------------------------------------
// Public: stringify
// -----------------------------------------------------------------

+ (NSString *)stringify:(id)object
{
    NSMutableString *output = [NSMutableString string];
    [self appendObject:object toString:output];
    return output;
}

// Distinguishes an NSNumber created via +numberWithBool: from other
// NSNumbers, by inspecting its Objective-C type encoding. BOOL is a
// signed char on this platform, so +numberWithBool: produces a
// number whose -objCType is "c". This is a convention, not a
// language guarantee -- see the header comment for why it's safe in
// this codebase.
+ (BOOL)number:(NSNumber *)number isBoolean:(BOOL *)outBoolValue
{
    /* +numberWithBool: returns a shared singleton on each Foundation (CFBoolean on Apple; cached on GNUstep, where the
     * BOOL type encoding is 'C' rather than 'c').  Pointer identity with those singletons is therefore the portable
     * test.  The 'c' encoding test is retained for NSNumbers whose BOOL encoding is a signed char. */
    NSNumber *trueValue = [NSNumber numberWithBool:YES];
    NSNumber *falseValue = [NSNumber numberWithBool:NO];
    BOOL isSingleton = (number == trueValue || number == falseValue);
    const char *type = [number objCType];
    BOOL isCharEncoded = (type != NULL && type[0] == 'c' && type[1] == '\0');
    if (isSingleton || isCharEncoded) {
        if (outBoolValue != NULL) {
            *outBoolValue = [number boolValue];
        }
        return YES;
    }
    return NO;
}

+ (void)appendObject:(id)object toString:(NSMutableString *)output
{
    if (object == nil || object == [NSNull null]) {
        [output appendString:@"null"];
        return;
    }

    if ([object isKindOfClass:[NSString class]]) {
        [self appendEscapedString:(NSString *)object toString:output];
        return;
    }

    if ([object isKindOfClass:[NSNumber class]]) {
        NSNumber *number = (NSNumber *)object;
        BOOL boolValue = NO;
        const char *numberType = [number objCType];
        if ([self number:number isBoolean:&boolValue]) {
            [output appendString:(boolValue ? @"true" : @"false")];
        } else if (numberType != NULL && (numberType[0] == 'd' || numberType[0] == 'f') && !isfinite([number doubleValue])) {
            /* LT (Haiku W1-21-014/B1-011): NaN and infinities have no JSON form; -stringValue wrote nan/inf, which made the whole
             * provider request (and every later one carrying this message) invalid JSON.  null is the only valid encoding. */
            [output appendString:@"null"];
        } else {
            // NSNumber's -stringValue produces a locale-independent
            // decimal representation, which is what JSON requires.
            [output appendString:[number stringValue]];
        }
        return;
    }

    if ([object isKindOfClass:[NSArray class]]) {
        NSArray *array = (NSArray *)object;
        unsigned int count = [array count];
        unsigned int i;
        [output appendString:@"["];
        for (i = 0; i < count; i++) {
            if (i > 0) {
                [output appendString:@","];
            }
            [self appendObject:[array objectAtIndex:i] toString:output];
        }
        [output appendString:@"]"];
        return;
    }

    if ([object isKindOfClass:[NSDictionary class]]) {
        NSDictionary *dict = (NSDictionary *)object;
        NSEnumerator *keyEnumerator = [dict keyEnumerator];
        id key;
        BOOL first = YES;
        [output appendString:@"{"];
        while ((key = [keyEnumerator nextObject]) != nil) {
            if (!first) {
                [output appendString:@","];
            }
            first = NO;
            // JSON object keys must be strings; if a caller hands us
            // a non-string key, coerce via -description rather than
            // fail the whole encode.
            NSString *keyString = [key isKindOfClass:[NSString class]]
                ? (NSString *)key
                : [key description];
            [self appendEscapedString:keyString toString:output];
            [output appendString:@":"];
            [self appendObject:[dict objectForKey:key] toString:output];
        }
        [output appendString:@"}"];
        return;
    }

    /* Rev5 closure S5 (W1-21-013): dates are values every tool result carries (captured_at, recorded_at ...); they were silently
     * emitted as null.  They are encoded as UTC ISO-8601 strings ("2026-10-30T12:34:56Z"). */
    if ([object isKindOfClass:[NSDate class]]) {
        time_t seconds = (time_t)[(NSDate *)object timeIntervalSince1970];
        struct tm utc;
        char text[32];
        if (gmtime_r(&seconds, &utc) != NULL && strftime(text, sizeof(text), "%Y-%m-%dT%H:%M:%SZ", &utc) > 0) {
            [self appendEscapedString:[NSString stringWithUTF8String:text] toString:output];
            return;
        }
    }

    // Any other type cannot be represented: it is logged and emitted as
    // `null` so the document stays syntactically valid (the header states
    // this contract; stringify: never returns nil).
    NSLog(@"PCJSON: cannot encode object of class %@, emitting null", [object class]);
    [output appendString:@"null"];
}

/* Rev5 wave 2 (W2P8-03): 0 = not a surrogate; 1 = c is a high surrogate and `next` is the low surrogate that completes it (a pair);
 * 2 = a lone surrogate half (a high one not followed by a low one, or a low one on its own). */
static int PCJSONSurrogateKind(unichar c, unichar next)
{
    if (c >= 0xD800 && c <= 0xDBFF) return (next >= 0xDC00 && next <= 0xDFFF) ? 1 : 2;
    if (c >= 0xDC00 && c <= 0xDFFF) return 2;
    return 0;
}

+ (void)appendEscapedString:(NSString *)string toString:(NSMutableString *)output
{
    unsigned int length = [string length];
    unsigned int i;

    [output appendString:@"\""];

    for (i = 0; i < length; i++) {
        unichar c = [string characterAtIndex:i];

        switch (c) {
            case '"':  [output appendString:@"\\\""]; break;
            case '\\': [output appendString:@"\\\\"]; break;
            case '\b': [output appendString:@"\\b"];  break;
            case '\f': [output appendString:@"\\f"];  break;
            case '\n': [output appendString:@"\\n"];  break;
            case '\r': [output appendString:@"\\r"];  break;
            case '\t': [output appendString:@"\\t"];  break;
            default:
                if (c < 0x20) {
                    [output appendFormat:@"\\u%04x", c];
                } else {
                    // Everything else, including multi-byte UTF-8
                    // characters and characters outside the BMP
                    // (represented as UTF-16 surrogate pairs), is
                    // passed straight through -- valid JSON permits
                    // literal UTF-8 in string content, only the
                    // handful of characters above require escaping.
                    /* Rev5 wave 2 (W2P8-03): a well-formed surrogate pair is passed through; a lone half (no UTF-8 form, which made
                     * -dataUsingEncoding:NSUTF8StringEncoding return nil for the whole document) is written as U+FFFD. */
                    int surrogate = PCJSONSurrogateKind(c, (i + 1 < length ? [string characterAtIndex:i + 1] : (unichar)0));
                    if (surrogate == 1) {
                        [output appendFormat:@"%C%C", c, [string characterAtIndex:i + 1]];
                        i++;
                    } else if (surrogate == 2) {
                        [output appendString:@"\\ufffd"];
                    } else {
                        [output appendFormat:@"%C", c];
                    }
                }
                break;
        }
    }

    [output appendString:@"\""];
}

// -----------------------------------------------------------------
// Public: parsing
// -----------------------------------------------------------------

static NSString * const PCJSONStrictKey = @"PCJSONStrictDuplicateKeys";

+ (id)parseStrictJSONData:(NSData *)jsonData error:(NSString **)errorMessage
{
    return [self parseStrictJSONData:jsonData numericTokens:NULL error:errorMessage];
}

+ (id)parseStrictJSONData:(NSData *)jsonData numericTokens:(NSDictionary **)tokens error:(NSString **)errorMessage
{
    NSMutableDictionary *thread = [[NSThread currentThread] threadDictionary];
    id previous = [[thread objectForKey:PCJSONStrictKey] retain];
    id result = nil;
    const unsigned char *bytes = (const unsigned char *)[jsonData bytes];
    NSString *source;
    if (tokens != NULL) *tokens = nil;
    if (jsonData == nil || [jsonData length] > 16U * 1024U * 1024U ||
        ([jsonData length] >= 3U && bytes[0] == 0xef && bytes[1] == 0xbb && bytes[2] == 0xbf)) {
        if (errorMessage != NULL) *errorMessage = @"Invalid or oversized strict JSON data";
        [previous release];
        return nil;
    }
    source = [[[NSString alloc] initWithData:jsonData encoding:NSUTF8StringEncoding] autorelease];
    if (source == nil) {
        if (errorMessage != NULL) *errorMessage = @"Data is not valid UTF-8";
        [previous release];
        return nil;
    }
    [thread setObject:[NSNumber numberWithBool:YES] forKey:PCJSONStrictKey];
    @try { result = [self parseJSONString:source numericTokens:tokens nonfinitePaths:NULL error:errorMessage]; }
    @finally {
        if (previous != nil) [thread setObject:previous forKey:PCJSONStrictKey];
        else [thread removeObjectForKey:PCJSONStrictKey];
        [previous release];
    }
    return result;
}

+ (id)parseJSONData:(NSData *)jsonData error:(NSString **)errorMessage
{
    if (jsonData == nil) {
        if (errorMessage != NULL) {
            *errorMessage = @"No data provided";
        }
        return nil;
    }

    NSString *source = [[[NSString alloc] initWithData:jsonData
                                                encoding:NSUTF8StringEncoding] autorelease];
    if (source == nil) {
        if (errorMessage != NULL) {
            *errorMessage = @"Data is not valid UTF-8";
        }
        return nil;
    }

    return [self parseJSONString:source error:errorMessage];
}


+ (id)parseJSONString:(NSString *)jsonString numericTokens:(NSDictionary **)tokens
       nonfinitePaths:(NSArray **)nonfinitePaths error:(NSString **)errorMessage
{
    NSMutableDictionary *thread=[[NSThread currentThread] threadDictionary];
    id previous=[[thread objectForKey:PCJSONNumericCaptureKey] retain];
    NSMutableDictionary *root=PCJSONNumericNode();
    NSMutableDictionary *context=[NSMutableDictionary dictionaryWithObjectsAndKeys:root,@"root",[NSMutableArray arrayWithObject:root],@"stack",[NSMutableArray array],@"nonfinite",nil];
    id result=nil;
    if (tokens!=NULL) *tokens=nil;
    if (nonfinitePaths!=NULL) *nonfinitePaths=nil;
    [thread setObject:context forKey:PCJSONNumericCaptureKey];
    @try {
        result=[self parseJSONStringCapturing:jsonString error:errorMessage];
        if (result!=nil) {
            NSMutableDictionary *captured=[NSMutableDictionary dictionary];
            PCJSONNumericFlatten(root,[NSArray array],captured,[context objectForKey:@"nonfinite"]);
            if (nonfinitePaths==NULL && [[context objectForKey:@"nonfinite"] count]>0U) {
                result=nil;
                if (errorMessage!=NULL) *errorMessage=@"Number out of range";
            } else {
                if (tokens!=NULL) *tokens=[NSDictionary dictionaryWithDictionary:captured];
                if (nonfinitePaths!=NULL) *nonfinitePaths=[NSArray arrayWithArray:[context objectForKey:@"nonfinite"]];
            }
        }
    } @finally {
        if (previous!=nil) [thread setObject:previous forKey:PCJSONNumericCaptureKey];
        else [thread removeObjectForKey:PCJSONNumericCaptureKey];
        [previous release];
    }
    return result;
}

+ (id)parseJSONString:(NSString *)jsonString error:(NSString **)errorMessage
{
    NSMutableDictionary *thread=[[NSThread currentThread] threadDictionary];
    id previous=[[thread objectForKey:PCJSONNumericCaptureKey] retain]; id result=nil;
    [thread removeObjectForKey:PCJSONNumericCaptureKey];
    @try { result=[self parseJSONStringCapturing:jsonString error:errorMessage]; }
    @finally { if (previous!=nil) [thread setObject:previous forKey:PCJSONNumericCaptureKey]; [previous release]; }
    return result;
}

+ (id)parseJSONStringCapturing:(NSString *)jsonString error:(NSString **)errorMessage
{
    if (jsonString == nil) {
        if (errorMessage != NULL) {
            *errorMessage = @"No string provided";
        }
        return nil;
    }

    unsigned int length = [jsonString length];
    unsigned int cursor = 0;

    if (!PCJSONNestingWithinLimit(jsonString, length)) {
        if (errorMessage != NULL) *errorMessage = [NSString stringWithFormat:@"JSON nesting exceeds the supported depth of %u", PCJSON_MAX_NESTING];
        return nil;
    }

    [self skipWhitespaceInString:jsonString cursor:&cursor length:length];
    id result = [self parseValueFromString:jsonString cursor:&cursor length:length error:errorMessage];
    if (result == nil) {
        return nil;
    }

    [self skipWhitespaceInString:jsonString cursor:&cursor length:length];
    if (cursor != length) {
        if (errorMessage != NULL) {
            *errorMessage = [NSString stringWithFormat:
                @"Unexpected trailing content at character %u", cursor];
        }
        return nil;
    }

    return result;
}

+ (void)skipWhitespaceInString:(NSString *)source
                         cursor:(unsigned int *)cursor
                         length:(unsigned int)length
{
    while (*cursor < length) {
        unichar c = [source characterAtIndex:*cursor];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
            (*cursor)++;
        } else {
            break;
        }
    }
}

+ (id)parseValueFromString:(NSString *)source
                     cursor:(unsigned int *)cursor
                     length:(unsigned int)length
                      error:(NSString **)errorMessage
{
    [self skipWhitespaceInString:source cursor:cursor length:length];

    if (*cursor >= length) {
        if (errorMessage != NULL) {
            *errorMessage = @"Unexpected end of JSON while expecting a value";
        }
        return nil;
    }

    unichar c = [source characterAtIndex:*cursor];

    if (c == '{') {
        return [self parseObjectFromString:source cursor:cursor length:length error:errorMessage];
    }
    if (c == '[') {
        return [self parseArrayFromString:source cursor:cursor length:length error:errorMessage];
    }
    if (c == '"') {
        return [self parseStringFromString:source cursor:cursor length:length error:errorMessage];
    }
    if (c == 't' || c == 'f' || c == 'n') {
        return [self parseLiteralFromString:source cursor:cursor length:length error:errorMessage];
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
        return [self parseNumberFromString:source cursor:cursor length:length error:errorMessage];
    }

    if (errorMessage != NULL) {
        *errorMessage = [NSString stringWithFormat:
            @"Unexpected character '%C' at position %u", c, *cursor];
    }
    return nil;
}

+ (id)parseObjectFromString:(NSString *)source
                      cursor:(unsigned int *)cursor
                      length:(unsigned int)length
                       error:(NSString **)errorMessage
{
    // Consume '{'
    (*cursor)++;

    NSMutableDictionary *result = [NSMutableDictionary dictionary];

    [self skipWhitespaceInString:source cursor:cursor length:length];
    if (*cursor < length && [source characterAtIndex:*cursor] == '}') {
        (*cursor)++;
        return result;
    }

    while (YES) {
        [self skipWhitespaceInString:source cursor:cursor length:length];

        if (*cursor >= length || [source characterAtIndex:*cursor] != '"') {
            if (errorMessage != NULL) {
                *errorMessage = [NSString stringWithFormat:
                    @"Expected string key at position %u", *cursor];
            }
            return nil;
        }

        NSString *key = [self parseStringFromString:source cursor:cursor length:length error:errorMessage];
        if (key == nil) {
            return nil;
        }

        if ([[[[NSThread currentThread] threadDictionary] objectForKey:PCJSONStrictKey] boolValue] &&
            [result objectForKey:key] != nil) {
            if (errorMessage != NULL) *errorMessage = @"Duplicate object key";
            return nil;
        }

        [self skipWhitespaceInString:source cursor:cursor length:length];
        if (*cursor >= length || [source characterAtIndex:*cursor] != ':') {
            if (errorMessage != NULL) {
                *errorMessage = [NSString stringWithFormat:
                    @"Expected ':' after key at position %u", *cursor];
            }
            return nil;
        }
        (*cursor)++; // consume ':'

        PCJSONNumericEnter(key);
        id value = [self parseValueFromString:source cursor:cursor length:length error:errorMessage];
        PCJSONNumericLeave();
        if (value == nil) {
            return nil;
        }

        [result setObject:value forKey:key];

        [self skipWhitespaceInString:source cursor:cursor length:length];
        if (*cursor >= length) {
            if (errorMessage != NULL) {
                *errorMessage = @"Unterminated object";
            }
            return nil;
        }

        unichar next = [source characterAtIndex:*cursor];
        if (next == ',') {
            (*cursor)++;
            continue;
        }
        if (next == '}') {
            (*cursor)++;
            break;
        }

        if (errorMessage != NULL) {
            *errorMessage = [NSString stringWithFormat:
                @"Expected ',' or '}' at position %u", *cursor];
        }
        return nil;
    }

    return result;
}

+ (id)parseArrayFromString:(NSString *)source
                     cursor:(unsigned int *)cursor
                     length:(unsigned int)length
                      error:(NSString **)errorMessage
{
    // Consume '['
    (*cursor)++;

    NSMutableArray *result = [NSMutableArray array];

    [self skipWhitespaceInString:source cursor:cursor length:length];
    if (*cursor < length && [source characterAtIndex:*cursor] == ']') {
        (*cursor)++;
        return result;
    }

    while (YES) {
        PCJSONNumericEnter([NSNumber numberWithUnsignedInteger:[result count]]);
        id value = [self parseValueFromString:source cursor:cursor length:length error:errorMessage];
        PCJSONNumericLeave();
        if (value == nil) {
            return nil;
        }
        [result addObject:value];

        [self skipWhitespaceInString:source cursor:cursor length:length];
        if (*cursor >= length) {
            if (errorMessage != NULL) {
                *errorMessage = @"Unterminated array";
            }
            return nil;
        }

        unichar next = [source characterAtIndex:*cursor];
        if (next == ',') {
            (*cursor)++;
            continue;
        }
        if (next == ']') {
            (*cursor)++;
            break;
        }

        if (errorMessage != NULL) {
            *errorMessage = [NSString stringWithFormat:
                @"Expected ',' or ']' at position %u", *cursor];
        }
        return nil;
    }

    return result;
}

/* G5C16 RD-8: four hex digits at `position` (caller checked the bounds). */
static BOOL PCJSONReadHex4(NSString *source, unsigned int position, unsigned int *value)
{
    unsigned int result = 0;
    unsigned int i;
    for (i = 0; i < 4; i++) {
        unichar hexChar = [source characterAtIndex:(position + i)];
        unsigned int digitValue;
        if (hexChar >= '0' && hexChar <= '9') digitValue = hexChar - '0';
        else if (hexChar >= 'a' && hexChar <= 'f') digitValue = 10 + (hexChar - 'a');
        else if (hexChar >= 'A' && hexChar <= 'F') digitValue = 10 + (hexChar - 'A');
        else return NO;
        result = (result << 4) | digitValue;
    }
    *value = result;
    return YES;
}

/*
 * G5C16 RD-8 (amend-contract §4.1): any unpaired UTF-16 surrogate, escaped or raw, makes the input invalid.  There is no
 * replacement-character substitution anywhere: a high surrogate must be immediately followed by a low surrogate (an escaped
 * high by an escaped low, a raw high by a raw low); a lone high or low surrogate is an error.
 */
+ (NSString *)parseStringFromString:(NSString *)source
                              cursor:(unsigned int *)cursor
                              length:(unsigned int)length
                               error:(NSString **)errorMessage
{
    // Consume opening quote
    (*cursor)++;

    NSMutableString *result = [NSMutableString string];

    while (YES) {
        if (*cursor >= length) {
            if (errorMessage != NULL) {
                *errorMessage = @"Unterminated string";
            }
            return nil;
        }

        unichar c = [source characterAtIndex:*cursor];

        if (c == '"') {
            (*cursor)++; // consume closing quote
            break;
        }

        if (c == '\\') {
            unsigned int start = *cursor;   /* position of the backslash (RD-8 diagnostics) */
            (*cursor)++;
            if (*cursor >= length) {
                if (errorMessage != NULL) {
                    *errorMessage = @"Unterminated escape sequence";
                }
                return nil;
            }

            unichar escaped = [source characterAtIndex:*cursor];
            switch (escaped) {
                case '"':  [result appendString:@"\""]; (*cursor)++; break;
                case '\\': [result appendString:@"\\"]; (*cursor)++; break;
                case '/':  [result appendString:@"/"];  (*cursor)++; break;
                case 'b':  [result appendString:@"\b"]; (*cursor)++; break;
                case 'f':  [result appendString:@"\f"]; (*cursor)++; break;
                case 'n':  [result appendString:@"\n"]; (*cursor)++; break;
                case 'r':  [result appendString:@"\r"]; (*cursor)++; break;
                case 't':  [result appendString:@"\t"]; (*cursor)++; break;
                case 'u': {
                    (*cursor)++; // move past 'u'
                    if (*cursor + 4 > length) {
                        if (errorMessage != NULL) {
                            *errorMessage = @"Truncated \\u escape";
                        }
                        return nil;
                    }

                    // Parse the 4 hex digits by hand rather than via
                    // NSScanner, to avoid depending on a Foundation
                    // method whose exact OS X version availability
                    // isn't clearly documented -- this needs nothing
                    // beyond basic character comparisons.
                    unsigned int codeUnit = 0;
                    unsigned int hexIndex;
                    BOOL validHex = YES;
                    for (hexIndex = 0; hexIndex < 4; hexIndex++) {
                        unichar hexChar = [source characterAtIndex:(*cursor + hexIndex)];
                        unsigned int digitValue;
                        if (hexChar >= '0' && hexChar <= '9') {
                            digitValue = hexChar - '0';
                        } else if (hexChar >= 'a' && hexChar <= 'f') {
                            digitValue = 10 + (hexChar - 'a');
                        } else if (hexChar >= 'A' && hexChar <= 'F') {
                            digitValue = 10 + (hexChar - 'A');
                        } else {
                            validHex = NO;
                            break;
                        }
                        codeUnit = (codeUnit << 4) | digitValue;
                    }

                    if (!validHex) {
                        if (errorMessage != NULL) {
                            *errorMessage = [NSString stringWithFormat:
                                @"Invalid \\u escape at position %u", *cursor];
                        }
                        return nil;
                    }

                    unichar unit = (unichar)codeUnit;
                    if (codeUnit >= 0xD800U && codeUnit <= 0xDBFFU) {
                        /* RD-8: an escaped high surrogate must be followed by an escaped low surrogate. */
                        unsigned int lowUnit = 0;
                        if (*cursor + 10 > length ||
                            [source characterAtIndex:(*cursor + 4)] != '\\' ||
                            [source characterAtIndex:(*cursor + 5)] != 'u' ||
                            !PCJSONReadHex4(source, *cursor + 6, &lowUnit) ||
                            lowUnit < 0xDC00U || lowUnit > 0xDFFFU) {
                            if (errorMessage != NULL) {
                                *errorMessage = [NSString stringWithFormat:
                                    @"Unpaired high surrogate escape at position %u", start];
                            }
                            return nil;
                        }
                        [result appendFormat:@"%C%C", unit, (unichar)lowUnit];
                        *cursor += 10;
                        break;
                    }
                    if (codeUnit >= 0xDC00U && codeUnit <= 0xDFFFU) {
                        if (errorMessage != NULL) {
                            *errorMessage = [NSString stringWithFormat:
                                @"Unpaired low surrogate escape at position %u", start];
                        }
                        return nil;
                    }
                    [result appendFormat:@"%C", unit];
                    *cursor += 4;
                    break;
                }
                default:
                    if (errorMessage != NULL) {
                        *errorMessage = [NSString stringWithFormat:
                            @"Invalid escape character '%C'", escaped];
                    }
                    return nil;
            }
        } else if (c >= 0xD800 && c <= 0xDBFF) {
            /* RD-8: a raw high surrogate must be followed by a raw low surrogate. */
            unichar next = (*cursor + 1 < length) ? [source characterAtIndex:(*cursor + 1)] : 0;
            if (next < 0xDC00 || next > 0xDFFF) {
                if (errorMessage != NULL) {
                    *errorMessage = [NSString stringWithFormat:@"Unpaired surrogate at position %u", *cursor];
                }
                return nil;
            }
            [result appendFormat:@"%C%C", c, next];
            *cursor += 2;
        } else if (c >= 0xDC00 && c <= 0xDFFF) {
            if (errorMessage != NULL) {
                *errorMessage = [NSString stringWithFormat:@"Unpaired surrogate at position %u", *cursor];
            }
            return nil;
        } else {
            [result appendFormat:@"%C", c];
            (*cursor)++;
        }
    }

    return result;
}

+ (NSNumber *)parseNumberFromString:(NSString *)source
                              cursor:(unsigned int *)cursor
                              length:(unsigned int)length
                               error:(NSString **)errorMessage
{
    unsigned int start = *cursor, digitStart;
    BOOL isFloatingPoint = NO;
    if (*cursor < length && [source characterAtIndex:*cursor] == '-') (*cursor)++;
    digitStart = *cursor;
    while (*cursor < length) {
        unichar c = [source characterAtIndex:*cursor];
        if (c >= '0' && c <= '9') (*cursor)++; else break;
    }
    if (*cursor == digitStart ||
        ([source characterAtIndex:digitStart] == '0' && *cursor - digitStart > 1)) {
        if (errorMessage != NULL) *errorMessage = [NSString stringWithFormat:@"Invalid number at position %u", start];
        return nil;
    }
    if (*cursor < length && [source characterAtIndex:*cursor] == '.') {
        unsigned int fractionStart;
        isFloatingPoint = YES; (*cursor)++; fractionStart = *cursor;
        while (*cursor < length) {
            unichar c = [source characterAtIndex:*cursor];
            if (c >= '0' && c <= '9') (*cursor)++; else break;
        }
        if (*cursor == fractionStart) {
            if (errorMessage != NULL) *errorMessage = [NSString stringWithFormat:@"Invalid number at position %u", start];
            return nil;
        }
    }
    if (*cursor < length && ([source characterAtIndex:*cursor] == 'e' || [source characterAtIndex:*cursor] == 'E')) {
        unsigned int exponentStart;
        isFloatingPoint = YES; (*cursor)++;
        if (*cursor < length && ([source characterAtIndex:*cursor] == '+' || [source characterAtIndex:*cursor] == '-')) (*cursor)++;
        exponentStart = *cursor;
        while (*cursor < length) {
            unichar c = [source characterAtIndex:*cursor];
            if (c >= '0' && c <= '9') (*cursor)++; else break;
        }
        if (*cursor == exponentStart) {
            if (errorMessage != NULL) *errorMessage = [NSString stringWithFormat:@"Invalid number at position %u", start];
            return nil;
        }
    }
    NSString *numberString = [source substringWithRange:NSMakeRange(start, *cursor - start)];
    PCJSONNumericRecord(numberString);
    if (!isFloatingPoint) {
        long long llValue;
        errno = 0;
        llValue = strtoll([numberString UTF8String], NULL, 10);
        if (errno != ERANGE) return [NSNumber numberWithLongLong:llValue];
    }
    {
        double value = [numberString doubleValue];
        if (value != value || (value - value) != 0.0) {
            NSMutableDictionary *context=PCJSONNumericCapture();
            if (context!=nil) {
                [[[context objectForKey:@"stack"] lastObject] setObject:[NSNumber numberWithBool:YES] forKey:@"nonfinite"];
                return [NSNumber numberWithInt:0]; /* C02 checks the exact token before admission */
            }
            if (errorMessage != NULL) *errorMessage = [NSString stringWithFormat:@"Number out of range at position %u", start];
            return nil;
        }
        return [NSNumber numberWithDouble:value];
    }
}

+ (id)parseLiteralFromString:(NSString *)source
                       cursor:(unsigned int *)cursor
                       length:(unsigned int)length
                        error:(NSString **)errorMessage
{
    struct { const char *word; unsigned int wordLength; } literals[3] = {
        { "true", 4 },
        { "false", 5 },
        { "null", 4 }
    };

    unsigned int i;
    for (i = 0; i < 3; i++) {
        unsigned int wordLength = literals[i].wordLength;
        if (*cursor + wordLength > length) {
            continue;
        }

        NSString *candidate = [source substringWithRange:NSMakeRange(*cursor, wordLength)];
        NSString *expected = [NSString stringWithUTF8String:literals[i].word];

        if ([candidate isEqualToString:expected]) {
            *cursor += wordLength;
            if (i == 0) {
                return [NSNumber numberWithBool:YES];
            } else if (i == 1) {
                return [NSNumber numberWithBool:NO];
            } else {
                return [NSNull null];
            }
        }
    }

    if (errorMessage != NULL) {
        *errorMessage = [NSString stringWithFormat:
            @"Unrecognized literal at position %u", *cursor];
    }
    return nil;
}

@end
