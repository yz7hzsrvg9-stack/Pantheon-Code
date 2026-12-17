#import "PCDebuggerMIParser.h"

/* Rev5 D-02: parser input bounds (not policy): the value grammar is recursive and the reader thread's stack is small, so a hostile or
 * corrupt line of nested braces/brackets must not recurse without limit, and one MI line is not parsed past a generous length.
 * Real gdb output nests a handful of levels and its longest records are far below the line bound.  A line that exceeds either
 * bound is a malformed record: it is returned as UNCLASSIFIED_DEBUGGER_OUTPUT with its raw text, like any other unparseable line. */
#define PCMI_MAXIMUM_NESTING_DEPTH 200U
#define PCMI_MAXIMUM_LINE_LENGTH (4U * 1024U * 1024U)

@interface PCMIValueParser : NSObject
{
    NSString *_text;
    NSUInteger _index;
    NSUInteger _depth;
    BOOL _exceededBounds;
}
- (BOOL)exceededBounds;
- (BOOL)atEnd;
- (id)initWithText:(NSString *)text;
- (NSDictionary *)parseResults;
- (id)parseValue;
@end

static void PCMISetResult(NSMutableDictionary *dictionary,
                          NSString *key,
                          id value)
{
    if (dictionary == nil || [key length] == 0 || value == nil)
        return;

    id existing = [dictionary objectForKey:key];
    if (existing == nil) {
        [dictionary setObject:value forKey:key];
    }
    else if ([existing isKindOfClass:[NSArray class]]) {
        NSMutableArray *values = [NSMutableArray arrayWithArray:existing];
        [values addObject:value];
        [dictionary setObject:values forKey:key];
    }
    else {
        [dictionary setObject:[NSArray arrayWithObjects:existing, value, nil]
                       forKey:key];
    }
}

@implementation PCMIValueParser

- (id)initWithText:(NSString *)text
{
    self = [super init];
    if (self) {
        _text = [(text != nil ? text : @"") copy];
        _index = 0;
    }
    return self;
}

- (void)dealloc
{
    [_text release];
    [super dealloc];
}

- (void)skipWhitespace
{
    while (_index < [_text length]) {
        unichar c = [_text characterAtIndex:_index];
        if (c != ' ' && c != '\t') break;
        _index++;
    }
}

- (NSString *)parseIdentifier
{
    [self skipWhitespace];
    NSUInteger start = _index;
    while (_index < [_text length]) {
        unichar c = [_text characterAtIndex:_index];
        if ((c >= 'a' && c <= 'z') ||
            (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') ||
            c == '-' || c == '_' || c == '.') {
            _index++;
        }
        else break;
    }
    if (_index == start) return nil;
    return [_text substringWithRange:NSMakeRange(start, _index - start)];
}

- (NSString *)parseCString
{
    [self skipWhitespace];
    if (_index >= [_text length] || [_text characterAtIndex:_index] != '"')
        return nil;

    _index++;
    NSMutableString *result = [NSMutableString string];
    while (_index < [_text length]) {
        unichar c = [_text characterAtIndex:_index++];
        if (c == '"') return result;
        if (c != '\\') {
            [result appendFormat:@"%C", c];
            continue;
        }

        if (_index >= [_text length]) break;
        unichar escaped = [_text characterAtIndex:_index++];
        switch (escaped) {
            case 'n': [result appendString:@"\n"]; break;
            case 'r': [result appendString:@"\r"]; break;
            case 't': [result appendString:@"\t"]; break;
            case 'b': [result appendString:@"\b"]; break;
            case 'f': [result appendString:@"\f"]; break;
            case 'v': [result appendString:@"\v"]; break;
            case 'a': [result appendFormat:@"%C", (unichar)7]; break;
            case '\\': [result appendString:@"\\"]; break;
            case '"': [result appendString:@"\""]; break;
            default:
                if (escaped >= '0' && escaped <= '7') {
                    unsigned int value = (unsigned int)(escaped - '0');
                    unsigned int digits = 1;
                    while (digits < 3 && _index < [_text length]) {
                        unichar next = [_text characterAtIndex:_index];
                        if (next < '0' || next > '7') break;
                        value = (value * 8U) + (unsigned int)(next - '0');
                        _index++;
                        digits++;
                    }
                    [result appendFormat:@"%C", (unichar)value];
                }
                else {
                    [result appendFormat:@"%C", escaped];
                }
                break;
        }
    }
    return nil;
}

- (NSDictionary *)parseResult
{
    NSUInteger saved = _index;
    NSString *key = [self parseIdentifier];
    if ([key length] == 0 || _index >= [_text length] ||
        [_text characterAtIndex:_index] != '=') {
        _index = saved;
        return nil;
    }
    _index++;
    id value = [self parseValue];
    if (value == nil) return nil;
    return [NSDictionary dictionaryWithObject:value forKey:key];
}

- (NSDictionary *)parseTuple
{
    if (_index >= [_text length] || [_text characterAtIndex:_index] != '{')
        return nil;
    _index++;
    NSMutableDictionary *result = [NSMutableDictionary dictionary];
    while (_index < [_text length]) {
        [self skipWhitespace];
        if (_index < [_text length] && [_text characterAtIndex:_index] == '}') {
            _index++;
            return result;
        }
        NSDictionary *entry = [self parseResult];
        if (entry == nil) return nil;
        NSString *key = [[entry allKeys] objectAtIndex:0];
        PCMISetResult(result, key, [entry objectForKey:key]);
        [self skipWhitespace];
        if (_index < [_text length] && [_text characterAtIndex:_index] == ',') {
            _index++; [self skipWhitespace];
            if (_index >= [_text length] || [_text characterAtIndex:_index] == '}') return nil;
            continue;
        }
        if (_index < [_text length] && [_text characterAtIndex:_index] == '}') {
            _index++;
            return result;
        }
        return nil;
    }
    return nil;
}

- (NSArray *)parseList
{
    if (_index >= [_text length] || [_text characterAtIndex:_index] != '[')
        return nil;
    _index++;
    NSMutableArray *result = [NSMutableArray array];
    while (_index < [_text length]) {
        [self skipWhitespace];
        if (_index < [_text length] && [_text characterAtIndex:_index] == ']') {
            _index++;
            return result;
        }

        NSUInteger saved = _index;
        NSDictionary *entry = [self parseResult];
        if (entry != nil) {
            [result addObject:entry];
        }
        else {
            _index = saved;
            id value = [self parseValue];
            if (value == nil) return nil;
            [result addObject:value];
        }

        [self skipWhitespace];
        if (_index < [_text length] && [_text characterAtIndex:_index] == ',') {
            _index++; [self skipWhitespace];
            if (_index >= [_text length] || [_text characterAtIndex:_index] == ']') return nil;
            continue;
        }
        if (_index < [_text length] && [_text characterAtIndex:_index] == ']') {
            _index++;
            return result;
        }
        return nil;
    }
    return nil;
}

- (BOOL)exceededBounds
{
    return _exceededBounds;
}

- (BOOL)atEnd
{ [self skipWhitespace]; return _index==[_text length]; }

- (id)parseValue
{
    [self skipWhitespace];
    if (_index >= [_text length]) return nil;
    unichar c = [_text characterAtIndex:_index];
    if (c == '"') return [self parseCString];
    if (c == '{' || c == '[') {
        /* Every nesting level is entered here (tuples and lists are reached only through parseValue). */
        if (_depth >= PCMI_MAXIMUM_NESTING_DEPTH) {
            _exceededBounds = YES;
            _index = [_text length];
            return nil;
        }
        _depth++;
        id nested = (c == '{' ? (id)[self parseTuple] : (id)[self parseList]);
        _depth--;
        return nested;
    }
    return nil;
}

- (NSDictionary *)parseResults
{
    NSMutableDictionary *result = [NSMutableDictionary dictionary];
    while (_index < [_text length]) {
        [self skipWhitespace];
        NSDictionary *entry = [self parseResult];
        if (entry == nil) return nil;
        NSString *key = [[entry allKeys] objectAtIndex:0];
        PCMISetResult(result, key, [entry objectForKey:key]);
        [self skipWhitespace];
        if (_index >= [_text length]) break;
        if ([_text characterAtIndex:_index] != ',') return nil;
        _index++; [self skipWhitespace];
        if (_index >= [_text length]) return nil;
    }
    return result;
}

@end

@implementation PCDebuggerMIParser

+ (NSDictionary *)unclassifiedRecordForLine:(NSString *)line
{
    return [NSDictionary dictionaryWithObjectsAndKeys:
        @"UNCLASSIFIED_DEBUGGER_OUTPUT", @"type",
        (line != nil ? line : @""), @"raw",
        nil];
}

+ (NSDictionary *)recordFromLine:(NSString *)line
{
    if (![line isKindOfClass:[NSString class]])
        return [self unclassifiedRecordForLine:@""];

    if ([line length] > PCMI_MAXIMUM_LINE_LENGTH + 2U)
        return [self unclassifiedRecordForLine:line];

    NSString *raw = line;
    while ([raw hasSuffix:@"\n"] || [raw hasSuffix:@"\r"])
        raw = [raw substringToIndex:[raw length] - 1];

    NSString *promptCandidate = [raw stringByTrimmingCharactersInSet:
        [NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if ([promptCandidate isEqualToString:@"(gdb)"]) {
        return [NSDictionary dictionaryWithObjectsAndKeys:
            @"prompt", @"type", raw, @"raw", nil];
    }
    if ([raw length] == 0)
        return [self unclassifiedRecordForLine:raw];

    NSUInteger index = 0;
    while (index < [raw length]) {
        unichar c = [raw characterAtIndex:index];
        if (c < '0' || c > '9') break;
        index++;
    }

    NSNumber *token = nil;
    if (index > 0) {
        unsigned long long value =
            [[raw substringToIndex:index] longLongValue];
        token = [NSNumber numberWithUnsignedLongLong:value];
    }
    if (index >= [raw length])
        return [self unclassifiedRecordForLine:raw];

    unichar prefix = [raw characterAtIndex:index++];
    NSString *type = nil;
    if (prefix == '^') type = @"result";
    else if (prefix == '*') type = @"exec";
    else if (prefix == '+') type = @"status";
    else if (prefix == '=') type = @"notify";
    else if (prefix == '~') type = @"console";
    else if (prefix == '@') type = @"target";
    else if (prefix == '&') type = @"log";
    else return [self unclassifiedRecordForLine:raw];

    NSMutableDictionary *record = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        type, @"type", raw, @"raw", nil];
    if (token != nil) [record setObject:token forKey:@"token"];

    NSString *remainder = [raw substringFromIndex:index];
    if (prefix == '~' || prefix == '@' || prefix == '&') {
        PCMIValueParser *parser = [[[PCMIValueParser alloc] initWithText:remainder] autorelease];
        id content = [parser parseValue];
        if ([parser exceededBounds] || ![parser atEnd] || ![content isKindOfClass:[NSString class]])
            return [self unclassifiedRecordForLine:raw];
        [record setObject:content forKey:@"content"];
        return record;
    }

    NSRange comma = [remainder rangeOfString:@","];
    NSString *className = nil;
    NSString *payloadText = nil;
    if (comma.location == NSNotFound) {
        className = remainder;
        payloadText = @"";
    }
    else {
        className = [remainder substringToIndex:comma.location];
        payloadText = [remainder substringFromIndex:NSMaxRange(comma)];
    }
    if ([className length] == 0 || (comma.location!=NSNotFound && [payloadText length]==0U))
        return [self unclassifiedRecordForLine:raw];
    for (NSUInteger i=0;i<[className length];i++) {
        unichar c=[className characterAtIndex:i];
        if (!((c>='a' && c<='z') || (c>='A' && c<='Z') || (c>='0' && c<='9') || c=='-' || c=='_'))
            return [self unclassifiedRecordForLine:raw];
    }
    if (prefix=='^' && ![[NSArray arrayWithObjects:@"done",@"running",@"connected",@"error",@"exit",nil] containsObject:className])
        return [self unclassifiedRecordForLine:raw];
    if (prefix=='*' && ![className isEqualToString:@"running"] && ![className isEqualToString:@"stopped"])
        return [self unclassifiedRecordForLine:raw];
    [record setObject:className forKey:@"class"];

    if ([payloadText length] > 0) {
        PCMIValueParser *parser = [[[PCMIValueParser alloc] initWithText:payloadText] autorelease];
        NSDictionary *payload = [parser parseResults];
        if (payload == nil || [parser exceededBounds] || ![parser atEnd])
            return [self unclassifiedRecordForLine:raw];
        [record setObject:payload forKey:@"payload"];
    }
    else {
        [record setObject:[NSDictionary dictionary] forKey:@"payload"];
    }
    return record;
}

@end
