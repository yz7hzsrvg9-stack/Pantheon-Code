#import "PCCommandRecord.h"

@implementation PCCommandRecord

- (id)initWithDictionary:(NSDictionary *)dictionary
{
    self = [super init];
    if (self) {
        _dictionary = [[NSMutableDictionary alloc] init];
        if ([dictionary isKindOfClass:[NSDictionary class]])
            [_dictionary addEntriesFromDictionary:dictionary];
    }
    return self;
}

- (id)objectForKey:(NSString *)key
{
    return [_dictionary objectForKey:key];
}

- (void)setObject:(id)object forKey:(NSString *)key
{
    if (object != nil && key != nil)
        [_dictionary setObject:object forKey:key];
}

+ (NSString *)redactAssignmentNames:(NSArray *)names inString:(NSString *)input
{
    NSMutableString *result = [NSMutableString stringWithString:input];
    NSEnumerator *nameEnumerator = [names objectEnumerator];
    NSString *name = nil;
    NSCharacterSet *space = [NSCharacterSet whitespaceAndNewlineCharacterSet];

    /* Rev5 (P4-03): one scan for every spelling -- name=value, name: value, "name": "value" (JSON, also with escaped quotes
     * \"name\":\"value\"), name => value -- the same rule as the Agent log redactor (PCAgentRedactSecretText).  A credential scheme
     * ("Authorization: Bearer <token>") is skipped so the token, not the scheme word, is redacted. */
    while ((name = [nameEnumerator nextObject]) != nil) {
        NSUInteger from = 0U;

        while (from < [result length]) {
            NSRange hit = [result rangeOfString:name options:NSCaseInsensitiveSearch
                                          range:NSMakeRange(from, [result length] - from)];
            NSUInteger i, valueStart, valueEnd, length;
            unichar quote = 0;
            BOOL escapedQuote = NO, structured = NO;
            if (hit.location == NSNotFound)
                break;

            length = [result length];
            i = NSMaxRange(hit);
            from = i;
            while (i < length && ([result characterAtIndex:i] == '"' || [result characterAtIndex:i] == '\'' ||
                                  [result characterAtIndex:i] == '\\')) {
                structured = YES;   /* the name's closing quote */
                i++;
            }
            while (i < length && ([result characterAtIndex:i] == ' ' || [result characterAtIndex:i] == '\t')) i++;
            if (i >= length || !([result characterAtIndex:i] == ':' || [result characterAtIndex:i] == '='))
                continue;
            i++;
            if (i < length && [result characterAtIndex:i] == '>') i++;   /* => */

            /* Rev5 closure (Haiku W1-26-019): the value is the whole value.  Blanks after the separator ("password: x") are
             * skipped, and a quoted value ('p a s s', "a b") runs to its closing quote (or the end), so a value with spaces
             * keeps no tail.  An unquoted value still ends at whitespace, '&' or ';'. */
            while (i < length && ([result characterAtIndex:i] == ' ' || [result characterAtIndex:i] == '\t')) i++;
            valueStart = i;
            if (i + 1U < length && [result characterAtIndex:i] == '\\' &&
                ([result characterAtIndex:i + 1U] == '"' || [result characterAtIndex:i + 1U] == '\'')) {
                escapedQuote = YES; quote = [result characterAtIndex:i + 1U]; i += 2U;
            } else if (i < length && ([result characterAtIndex:i] == '"' || [result characterAtIndex:i] == '\'')) {
                quote = [result characterAtIndex:i]; i++;
            }
            {
                static NSString *const schemes[] = { @"Bearer", @"Basic", @"Token", @"Digest", @"Negotiate", nil };
                int si;
                for (si = 0; schemes[si] != nil; si++) {
                    NSUInteger sl = [schemes[si] length];
                    if (i + sl < length &&
                        [result compare:schemes[si] options:NSCaseInsensitiveSearch range:NSMakeRange(i, sl)] == NSOrderedSame &&
                        [space characterIsMember:[result characterAtIndex:i + sl]]) {
                        i += sl;
                        while (i < length && [space characterIsMember:[result characterAtIndex:i]] && [result characterAtIndex:i] != '\n') i++;
                        valueStart = i;   /* the token only; any opening quote stays with the scheme side */
                        quote = 0; escapedQuote = NO;
                        break;
                    }
                }
            }
            valueEnd = i;
            if (quote != 0) {
                while (valueEnd < length) {
                    unichar c = [result characterAtIndex:valueEnd];
                    if (escapedQuote) {
                        if (c == '\\' && valueEnd + 1U < length && [result characterAtIndex:valueEnd + 1U] == quote) { valueEnd += 2U; break; }
                    } else {
                        if (c == '\\' && valueEnd + 1U < length) { valueEnd += 2U; continue; }
                        if (c == quote) { valueEnd++; break; }   /* the closing quote */
                    }
                    valueEnd++;
                }
                if (valueEnd > length) valueEnd = length;
            } else {
                while (valueEnd < length) {
                    unichar c = [result characterAtIndex:valueEnd];
                    if ([space characterIsMember:c] || c == '&' || c == ';')
                        break;
                    if (structured && (c == ',' || c == '}' || c == ']' || c == ')' || c == '"' || c == '\'' ||
                                       (c == '\\' && valueEnd + 1U < length)))
                        break;
                    valueEnd++;
                }
            }
            if (valueEnd <= valueStart || [[result substringWithRange:NSMakeRange(valueStart, valueEnd - valueStart)] isEqualToString:@"<redacted>"])
                continue;

            [result replaceCharactersInRange:NSMakeRange(valueStart, valueEnd - valueStart)
                                  withString:@"<redacted>"];
            from = valueStart + [@"<redacted>" length];
        }
    }

    return result;
}

+ (NSString *)redactedString:(NSString *)string
{
    if ([string length] == 0)
        return (string != nil ? string : @"");

    NSMutableString *result = [NSMutableString stringWithString:
        [self redactAssignmentNames:
            [NSArray arrayWithObjects:@"password", @"passwd", @"passphrase", @"pwd", @"secret", @"token",
                @"api_key", @"apikey", @"api-key", @"access_key", @"accesskey", @"private_key", @"privatekey",
                @"client_secret", @"authorization", @"credential", @"cookie", @"session_key", @"auth_key", nil]
            inString:string]];

    /* Redact OpenAI-style key tokens without flattening output whitespace. */
    NSRange search = NSMakeRange(0, [result length]);
    while (search.length > 0) {
        NSRange hit = [result rangeOfString:@"sk-" options:0 range:search];
        if (hit.location == NSNotFound)
            break;
        NSUInteger end = NSMaxRange(hit);
        while (end < [result length]) {
            unichar c = [result characterAtIndex:end];
            if ([[NSCharacterSet whitespaceAndNewlineCharacterSet] characterIsMember:c] ||
                c == '\"' || c == '\'' || c == ',' || c == ';')
                break;
            end++;
        }
        if ((end - hit.location) > 8) {
            [result replaceCharactersInRange:NSMakeRange(hit.location, end-hit.location)
                                  withString:@"<redacted-key>"];
            NSUInteger next = hit.location + [@"<redacted-key>" length];
            search = NSMakeRange(next, [result length]-next);
        } else {
            NSUInteger next = NSMaxRange(hit);
            search = NSMakeRange(next, [result length]-next);
        }
    }

    NSArray *tokenPrefixes =
        [NSArray arrayWithObjects:@"AIza", @"ghp_", @"github_pat_", nil];

    NSEnumerator *tokenEnumerator =
        [tokenPrefixes objectEnumerator];

    NSString *tokenPrefix = nil;

    while ((tokenPrefix = [tokenEnumerator nextObject]) != nil) {
        search = NSMakeRange(0, [result length]);

        while (search.length > 0) {
            NSRange hit =
                [result rangeOfString:tokenPrefix
                              options:NSCaseInsensitiveSearch
                                range:search];

            if (hit.location == NSNotFound)
                break;

            NSUInteger end = NSMaxRange(hit);

            while (end < [result length]) {
                unichar c = [result characterAtIndex:end];

                if ([[NSCharacterSet whitespaceAndNewlineCharacterSet]
                        characterIsMember:c] ||
                    c == '"' || c == '\'' || c == ',' || c == ';') {
                    break;
                }

                end++;
            }

            if ((end - hit.location) > [tokenPrefix length]) {
                [result replaceCharactersInRange:
                    NSMakeRange(hit.location, end - hit.location)
                                      withString:@"<redacted-token>"];

                NSUInteger next =
                    hit.location + [@"<redacted-token>" length];

                search =
                    NSMakeRange(next, [result length] - next);
            }
            else {
                NSUInteger next = NSMaxRange(hit);
                search =
                    NSMakeRange(next, [result length] - next);
            }
        }
    }

    search = NSMakeRange(0, [result length]);
    while (search.length > 0) {
        NSRange hit = [result rangeOfString:@"Bearer "
                                    options:NSCaseInsensitiveSearch
                                      range:search];
        if (hit.location == NSNotFound)
            break;
        NSUInteger valueStart = NSMaxRange(hit);
        NSUInteger valueEnd = valueStart;
        while (valueEnd < [result length]) {
            unichar c = [result characterAtIndex:valueEnd];
            if ([[NSCharacterSet whitespaceAndNewlineCharacterSet] characterIsMember:c])
                break;
            valueEnd++;
        }
        [result replaceCharactersInRange:NSMakeRange(valueStart, valueEnd-valueStart)
                              withString:@"<redacted-token>"];
        NSUInteger next = valueStart + [@"<redacted-token>" length];
        search = NSMakeRange(next, [result length]-next);
    }

    return result;
}

- (void)dealloc
{
    [_dictionary release];
    [super dealloc];
}

@end
