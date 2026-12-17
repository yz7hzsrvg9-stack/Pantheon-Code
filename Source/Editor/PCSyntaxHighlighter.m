#import "PCSyntaxHighlighter.h"

/*
 * Pantheon Code syntax palette.
 *
 * The editor background is fixed at white (#FFFFFF). Every foreground
 * colour below exceeds WCAG AAA 7:1 normal-text contrast against white:
 *
 * plain       #000000   21.00:1
 * keyword     #003366   12.61:1
 * comment     #005500    9.13:1
 * string      #7A1F1F   10.28:1
 * directive   #5B2C6F   10.32:1
 * type        #005A5A    8.05:1
 * number      #6B3E00    9.07:1
 *
 * Keep the palette understated. Colour communicates lexical role; it is
 * not decoration.
 */

static NSSet *PCCFamilyKeywords = nil;
static NSSet *PCCFamilyTypes = nil;
static NSSet *PCObjectiveCDirectives = nil;
static NSSet *PCPythonKeywords = nil;
static NSSet *PCPythonTypes = nil;
static NSSet *PCShellKeywords = nil;
static NSSet *PCJavaScriptKeywords = nil;
static NSSet *PCJavaScriptTypes = nil;
static NSSet *PCCSSKeywords = nil;

static NSColor *PCColorFromRGB(unsigned int red,
                               unsigned int green,
                               unsigned int blue)
{
    return [NSColor colorWithCalibratedRed:((CGFloat)red / 255.0)
                                     green:((CGFloat)green / 255.0)
                                      blue:((CGFloat)blue / 255.0)
                                     alpha:1.0];
}

static NSColor *PCPlainColor(void)      { return PCColorFromRGB(0x00, 0x00, 0x00); }
static NSColor *PCKeywordColor(void)    { return PCColorFromRGB(0x00, 0x33, 0x66); }
static NSColor *PCCommentColor(void)    { return PCColorFromRGB(0x00, 0x55, 0x00); }
static NSColor *PCStringColor(void)     { return PCColorFromRGB(0x7A, 0x1F, 0x1F); }
static NSColor *PCDirectiveColor(void)  { return PCColorFromRGB(0x5B, 0x2C, 0x6F); }
static NSColor *PCTypeColor(void)       { return PCColorFromRGB(0x00, 0x5A, 0x5A); }
static NSColor *PCNumberColor(void)     { return PCColorFromRGB(0x6B, 0x3E, 0x00); }

static BOOL PCIsIdentifierStart(unichar character)
{
    return ((character >= 'a' && character <= 'z') ||
            (character >= 'A' && character <= 'Z') ||
            character == '_');
}

static BOOL PCIsIdentifierCharacter(unichar character)
{
    return (PCIsIdentifierStart(character) ||
            (character >= '0' && character <= '9'));
}

static BOOL PCIsDecimalDigit(unichar character)
{
    return (character >= '0' && character <= '9');
}

static BOOL PCIsHexDigit(unichar character)
{
    return PCIsDecimalDigit(character) ||
           (character >= 'a' && character <= 'f') ||
           (character >= 'A' && character <= 'F');
}

static BOOL PCAtLogicalLineStartIgnoringWhitespace(NSString *string,
                                                    NSUInteger index)
{
    while (index > 0) {
        unichar previous = [string characterAtIndex:(index - 1)];

        if (previous == '\n' || previous == '\r')
            return YES;

        if (previous != ' ' && previous != '\t')
            return NO;

        index--;
    }

    return YES;
}

static NSUInteger PCScanQuotedString(NSString *string,
                                     NSUInteger index,
                                     unichar quote,
                                     BOOL allowNewline)
{
    NSUInteger length = [string length];
    NSUInteger cursor = index + 1;
    BOOL escaped = NO;

    while (cursor < length) {
        unichar character = [string characterAtIndex:cursor];

        if (escaped) {
            escaped = NO;
            cursor++;
            continue;
        }

        if (character == '\\') {
            escaped = YES;
            cursor++;
            continue;
        }

        if (character == quote) {
            cursor++;
            break;
        }

        if (!allowNewline &&
            (character == '\n' || character == '\r')) {
            break;
        }

        cursor++;
    }

    return cursor;
}

static NSUInteger PCScanNumber(NSString *string, NSUInteger index)
{
    NSUInteger length = [string length];
    NSUInteger cursor = index;

    if ((cursor + 1) < length &&
        [string characterAtIndex:cursor] == '0' &&
        ([string characterAtIndex:(cursor + 1)] == 'x' ||
         [string characterAtIndex:(cursor + 1)] == 'X')) {
        cursor += 2;

        while (cursor < length &&
               PCIsHexDigit([string characterAtIndex:cursor])) {
            cursor++;
        }

        return cursor;
    }

    while (cursor < length &&
           PCIsDecimalDigit([string characterAtIndex:cursor])) {
        cursor++;
    }

    if (cursor < length && [string characterAtIndex:cursor] == '.') {
        cursor++;
        while (cursor < length &&
               PCIsDecimalDigit([string characterAtIndex:cursor])) {
            cursor++;
        }
    }

    if (cursor < length &&
        ([string characterAtIndex:cursor] == 'e' ||
         [string characterAtIndex:cursor] == 'E')) {
        cursor++;

        if (cursor < length &&
            ([string characterAtIndex:cursor] == '+' ||
             [string characterAtIndex:cursor] == '-')) {
            cursor++;
        }

        while (cursor < length &&
               PCIsDecimalDigit([string characterAtIndex:cursor])) {
            cursor++;
        }
    }

    while (cursor < length) {
        unichar suffix = [string characterAtIndex:cursor];
        if (suffix == 'u' || suffix == 'U' ||
            suffix == 'l' || suffix == 'L' ||
            suffix == 'f' || suffix == 'F') {
            cursor++;
        } else {
            break;
        }
    }

    return cursor;
}

@interface PCSyntaxHighlighter (Private)
- (PCSyntaxLanguage)languageForPath:(NSString *)path;
- (void)applyColor:(NSColor *)color
             range:(NSRange)range
           storage:(NSTextStorage *)storage;
- (void)highlightCFamily:(NSString *)string storage:(NSTextStorage *)storage;
- (void)highlightPython:(NSString *)string storage:(NSTextStorage *)storage;
- (void)highlightShell:(NSString *)string storage:(NSTextStorage *)storage;
- (void)highlightMarkup:(NSString *)string storage:(NSTextStorage *)storage;
- (void)highlightCSS:(NSString *)string storage:(NSTextStorage *)storage;
- (void)highlightJavaScript:(NSString *)string storage:(NSTextStorage *)storage;
- (void)highlightJSON:(NSString *)string storage:(NSTextStorage *)storage;
- (void)highlightCLikeString:(NSString *)string
                      storage:(NSTextStorage *)storage
                     keywords:(NSSet *)keywords
                        types:(NSSet *)types
              directivesStyle:(BOOL)directivesStyle;
@end

@implementation PCSyntaxHighlighter

+ (void)initialize
{
    if (self != [PCSyntaxHighlighter class])
        return;

    PCCFamilyKeywords = [[NSSet alloc] initWithObjects:
        @"auto", @"break", @"case", @"const", @"continue", @"default",
        @"do", @"else", @"enum", @"extern", @"for", @"goto", @"if",
        @"inline", @"register", @"restrict", @"return", @"sizeof",
        @"static", @"struct", @"switch", @"typedef", @"union",
        @"volatile", @"while", @"class", @"namespace", @"new", @"delete",
        @"public", @"private", @"protected", @"virtual", @"template",
        @"typename", @"using", @"operator", @"this", @"throw", @"try",
        @"catch", @"true", @"false", @"nil", @"Nil", @"NULL", @"self",
        @"super", @"YES", @"NO", nil];

    PCCFamilyTypes = [[NSSet alloc] initWithObjects:
        @"void", @"char", @"short", @"int", @"long", @"float", @"double",
        @"signed", @"unsigned", @"BOOL", @"NSInteger", @"NSUInteger",
        @"CGFloat", @"unichar", @"id", @"Class", @"SEL", @"IMP",
        @"size_t", @"int8_t", @"uint8_t", @"int16_t", @"uint16_t",
        @"int32_t", @"uint32_t", @"int64_t", @"uint64_t", nil];

    PCObjectiveCDirectives = [[NSSet alloc] initWithObjects:
        @"@interface", @"@implementation", @"@end", @"@protocol",
        @"@class", @"@selector", @"@encode", @"@defs", @"@public",
        @"@private", @"@protected", @"@package", @"@property",
        @"@synthesize", @"@dynamic", @"@try", @"@catch", @"@finally",
        @"@throw", @"@synchronized", @"@autoreleasepool", @"@required",
        @"@optional", nil];

    PCPythonKeywords = [[NSSet alloc] initWithObjects:
        @"and", @"as", @"assert", @"break", @"class", @"continue",
        @"def", @"del", @"elif", @"else", @"except", @"exec", @"finally",
        @"for", @"from", @"global", @"if", @"import", @"in", @"is",
        @"lambda", @"not", @"or", @"pass", @"print", @"raise", @"return",
        @"try", @"while", @"with", @"yield", @"True", @"False", @"None",
        nil];

    PCPythonTypes = [[NSSet alloc] initWithObjects:
        @"str", @"unicode", @"int", @"long", @"float", @"bool", @"list",
        @"tuple", @"dict", @"set", @"object", @"file", nil];

    PCShellKeywords = [[NSSet alloc] initWithObjects:
        @"if", @"then", @"else", @"elif", @"fi", @"for", @"while",
        @"until", @"do", @"done", @"case", @"esac", @"in", @"function",
        @"select", @"time", @"return", @"break", @"continue", @"export",
        @"local", @"readonly", @"shift", @"test", nil];

    PCJavaScriptKeywords = [[NSSet alloc] initWithObjects:
        @"break", @"case", @"catch", @"continue", @"debugger", @"default",
        @"delete", @"do", @"else", @"finally", @"for", @"function", @"if",
        @"in", @"instanceof", @"new", @"return", @"switch", @"this",
        @"throw", @"try", @"typeof", @"var", @"void", @"while", @"with",
        @"true", @"false", @"null", @"undefined", nil];

    PCJavaScriptTypes = [[NSSet alloc] initWithObjects:
        @"Array", @"Boolean", @"Date", @"Error", @"Function", @"Math",
        @"Number", @"Object", @"RegExp", @"String", nil];

    PCCSSKeywords = [[NSSet alloc] initWithObjects:
        @"important", @"inherit", @"initial", @"none", @"auto", @"block",
        @"inline", @"inline-block", @"absolute", @"relative", @"fixed",
        @"solid", @"dashed", @"hidden", @"visible", nil];
}

- (id)initWithTextView:(NSTextView *)textView
{
    self = [super init];
    if (self) {
        _textView = textView;
        _documentPath = nil;
        _language = PCSyntaxLanguagePlain;
        _applyingHighlight = NO;
    }
    return self;
}

- (void)setDocumentPath:(NSString *)documentPath
{
    if (_documentPath == documentPath ||
        [_documentPath isEqualToString:documentPath]) {
        return;
    }

    [_documentPath release];
    _documentPath = [documentPath copy];
    _language = [self languageForPath:_documentPath];
}


- (PCSyntaxLanguage)language
{
    return _language;
}

- (BOOL)isApplyingHighlight
{
    return _applyingHighlight;
}

- (PCSyntaxLanguage)languageForPath:(NSString *)path
{
    NSString *extension = [[path pathExtension] lowercaseString];

    if ([extension isEqualToString:@"m"] ||
        [extension isEqualToString:@"mm"] ||
        [extension isEqualToString:@"h"] ||
        [extension isEqualToString:@"c"] ||
        [extension isEqualToString:@"cc"] ||
        [extension isEqualToString:@"cpp"] ||
        [extension isEqualToString:@"cxx"] ||
        [extension isEqualToString:@"hpp"]) {
        return PCSyntaxLanguageCFamily;
    }

    if ([extension isEqualToString:@"py"])
        return PCSyntaxLanguagePython;

    if ([extension isEqualToString:@"sh"] ||
        [extension isEqualToString:@"bash"] ||
        [extension isEqualToString:@"zsh"])
        return PCSyntaxLanguageShell;

    if ([extension isEqualToString:@"xml"] ||
        [extension isEqualToString:@"plist"] ||
        [extension isEqualToString:@"html"] ||
        [extension isEqualToString:@"htm"])
        return PCSyntaxLanguageMarkup;

    if ([extension isEqualToString:@"css"])
        return PCSyntaxLanguageCSS;

    if ([extension isEqualToString:@"js"])
        return PCSyntaxLanguageJavaScript;

    if ([extension isEqualToString:@"json"])
        return PCSyntaxLanguageJSON;

    return PCSyntaxLanguagePlain;
}

- (void)applyColor:(NSColor *)color
             range:(NSRange)range
           storage:(NSTextStorage *)storage
{
    if (range.length == 0)
        return;

    [storage addAttribute:NSForegroundColorAttributeName
                    value:color
                    range:range];
}

- (void)scheduleHighlight
{
    [NSObject cancelPreviousPerformRequestsWithTarget:self];
    [self performSelector:@selector(highlightNow)
               withObject:nil
               afterDelay:0.12];
}

- (void)highlightNow
{
    if (_textView == nil || _applyingHighlight)
        return;

    [NSObject cancelPreviousPerformRequestsWithTarget:self];

    NSTextStorage *storage = [_textView textStorage];
    NSString *string = [storage string];
    NSUInteger length = [string length];

    _applyingHighlight = YES;
    [storage beginEditing];

    if (length > 0) {
        [storage addAttribute:NSForegroundColorAttributeName
                        value:PCPlainColor()
                        range:NSMakeRange(0, length)];
    }

    switch (_language) {
        case PCSyntaxLanguageCFamily:
            [self highlightCFamily:string storage:storage];
            break;
        case PCSyntaxLanguagePython:
            [self highlightPython:string storage:storage];
            break;
        case PCSyntaxLanguageShell:
            [self highlightShell:string storage:storage];
            break;
        case PCSyntaxLanguageMarkup:
            [self highlightMarkup:string storage:storage];
            break;
        case PCSyntaxLanguageCSS:
            [self highlightCSS:string storage:storage];
            break;
        case PCSyntaxLanguageJavaScript:
            [self highlightJavaScript:string storage:storage];
            break;
        case PCSyntaxLanguageJSON:
            [self highlightJSON:string storage:storage];
            break;
        default:
            break;
    }

    [storage endEditing];

    NSDictionary *typingAttributes =
        [NSDictionary dictionaryWithObjectsAndKeys:
            PCPlainColor(), NSForegroundColorAttributeName,
            ([_textView font] != nil
                ? [_textView font]
                : [NSFont userFixedPitchFontOfSize:11.0]),
                NSFontAttributeName,
            nil];

    [_textView setTypingAttributes:typingAttributes];
    _applyingHighlight = NO;
}

- (void)highlightCFamily:(NSString *)string storage:(NSTextStorage *)storage
{
    [self highlightCLikeString:string
                       storage:storage
                      keywords:PCCFamilyKeywords
                         types:PCCFamilyTypes
               directivesStyle:YES];
}

- (void)highlightJavaScript:(NSString *)string storage:(NSTextStorage *)storage
{
    [self highlightCLikeString:string
                       storage:storage
                      keywords:PCJavaScriptKeywords
                         types:PCJavaScriptTypes
               directivesStyle:NO];
}

- (void)highlightCLikeString:(NSString *)string
                      storage:(NSTextStorage *)storage
                     keywords:(NSSet *)keywords
                        types:(NSSet *)types
              directivesStyle:(BOOL)directivesStyle
{
    NSUInteger length = [string length];
    NSUInteger index = 0;

    while (index < length) {
        unichar character = [string characterAtIndex:index];

        if (character == '/' && (index + 1) < length) {
            unichar next = [string characterAtIndex:(index + 1)];

            if (next == '/') {
                NSUInteger start = index;
                index += 2;
                while (index < length &&
                       [string characterAtIndex:index] != '\n' &&
                       [string characterAtIndex:index] != '\r') {
                    index++;
                }
                [self applyColor:PCCommentColor()
                           range:NSMakeRange(start, index - start)
                         storage:storage];
                continue;
            }

            if (next == '*') {
                NSUInteger start = index;
                BOOL closed = NO;
                index += 2;
                while ((index + 1) < length) {
                    if ([string characterAtIndex:index] == '*' &&
                        [string characterAtIndex:(index + 1)] == '/') {
                        index += 2;
                        closed = YES;
                        break;
                    }
                    index++;
                }
                if (!closed)
                    index = length;
                [self applyColor:PCCommentColor()
                           range:NSMakeRange(start, index - start)
                         storage:storage];
                continue;
            }
        }

        if (directivesStyle && character == '#' &&
            PCAtLogicalLineStartIgnoringWhitespace(string, index)) {
            NSUInteger start = index;
            while (index < length &&
                   [string characterAtIndex:index] != '\n' &&
                   [string characterAtIndex:index] != '\r') {
                index++;
            }
            [self applyColor:PCDirectiveColor()
                       range:NSMakeRange(start, index - start)
                     storage:storage];
            continue;
        }

        if (directivesStyle && character == '@' &&
            (index + 1) < length &&
            PCIsIdentifierStart([string characterAtIndex:(index + 1)])) {
            NSUInteger start = index;
            index += 2;
            while (index < length &&
                   PCIsIdentifierCharacter([string characterAtIndex:index])) {
                index++;
            }
            NSString *token = [string substringWithRange:
                NSMakeRange(start, index - start)];
            if ([PCObjectiveCDirectives containsObject:token]) {
                [self applyColor:PCDirectiveColor()
                           range:NSMakeRange(start, index - start)
                         storage:storage];
            }
            continue;
        }

        if (character == '@' && (index + 1) < length &&
            [string characterAtIndex:(index + 1)] == '"') {
            NSUInteger start = index;
            index = PCScanQuotedString(string, index + 1, '"', NO);
            [self applyColor:PCStringColor()
                       range:NSMakeRange(start, index - start)
                     storage:storage];
            continue;
        }

        if (character == '"' || character == '\'') {
            NSUInteger start = index;
            index = PCScanQuotedString(string, index, character, NO);
            [self applyColor:PCStringColor()
                       range:NSMakeRange(start, index - start)
                     storage:storage];
            continue;
        }

        if (PCIsDecimalDigit(character)) {
            NSUInteger start = index;
            index = PCScanNumber(string, index);
            [self applyColor:PCNumberColor()
                       range:NSMakeRange(start, index - start)
                     storage:storage];
            continue;
        }

        if (PCIsIdentifierStart(character)) {
            NSUInteger start = index;
            index++;
            while (index < length &&
                   PCIsIdentifierCharacter([string characterAtIndex:index])) {
                index++;
            }

            NSString *token = [string substringWithRange:
                NSMakeRange(start, index - start)];

            if ([keywords containsObject:token]) {
                [self applyColor:PCKeywordColor()
                           range:NSMakeRange(start, index - start)
                         storage:storage];
            } else if ([types containsObject:token] ||
                       [token hasPrefix:@"NS"] ||
                       [token hasPrefix:@"CF"] ||
                       [token hasPrefix:@"CG"]) {
                [self applyColor:PCTypeColor()
                           range:NSMakeRange(start, index - start)
                         storage:storage];
            }
            continue;
        }

        index++;
    }
}

- (void)highlightPython:(NSString *)string storage:(NSTextStorage *)storage
{
    NSUInteger length = [string length];
    NSUInteger index = 0;

    while (index < length) {
        unichar character = [string characterAtIndex:index];

        if (character == '#') {
            NSUInteger start = index;
            while (index < length &&
                   [string characterAtIndex:index] != '\n' &&
                   [string characterAtIndex:index] != '\r') {
                index++;
            }
            [self applyColor:PCCommentColor()
                       range:NSMakeRange(start, index - start)
                     storage:storage];
            continue;
        }

        if (character == '"' || character == '\'') {
            NSUInteger start = index;
            unichar quote = character;

            if ((index + 2) < length &&
                [string characterAtIndex:(index + 1)] == quote &&
                [string characterAtIndex:(index + 2)] == quote) {
                BOOL closed = NO;
                index += 3;
                while ((index + 2) < length) {
                    if ([string characterAtIndex:index] == quote &&
                        [string characterAtIndex:(index + 1)] == quote &&
                        [string characterAtIndex:(index + 2)] == quote) {
                        index += 3;
                        closed = YES;
                        break;
                    }
                    index++;
                }
                if (!closed) index = length;
            } else {
                index = PCScanQuotedString(string, index, quote, NO);
            }

            [self applyColor:PCStringColor()
                       range:NSMakeRange(start, index - start)
                     storage:storage];
            continue;
        }

        if (PCIsDecimalDigit(character)) {
            NSUInteger start = index;
            index = PCScanNumber(string, index);
            [self applyColor:PCNumberColor()
                       range:NSMakeRange(start, index - start)
                     storage:storage];
            continue;
        }

        if (PCIsIdentifierStart(character)) {
            NSUInteger start = index;
            index++;
            while (index < length &&
                   PCIsIdentifierCharacter([string characterAtIndex:index])) {
                index++;
            }
            NSString *token = [string substringWithRange:
                NSMakeRange(start, index - start)];
            if ([PCPythonKeywords containsObject:token]) {
                [self applyColor:PCKeywordColor()
                           range:NSMakeRange(start, index - start)
                         storage:storage];
            } else if ([PCPythonTypes containsObject:token]) {
                [self applyColor:PCTypeColor()
                           range:NSMakeRange(start, index - start)
                         storage:storage];
            }
            continue;
        }

        index++;
    }
}

- (void)highlightShell:(NSString *)string storage:(NSTextStorage *)storage
{
    NSUInteger length = [string length];
    NSUInteger index = 0;

    while (index < length) {
        unichar character = [string characterAtIndex:index];

        if (character == '#') {
            NSUInteger start = index;
            while (index < length &&
                   [string characterAtIndex:index] != '\n' &&
                   [string characterAtIndex:index] != '\r') {
                index++;
            }
            [self applyColor:PCCommentColor()
                       range:NSMakeRange(start, index - start)
                     storage:storage];
            continue;
        }

        if (character == '"' || character == '\'') {
            NSUInteger start = index;
            index = PCScanQuotedString(string, index, character, NO);
            [self applyColor:PCStringColor()
                       range:NSMakeRange(start, index - start)
                     storage:storage];
            continue;
        }

        if (character == '$') {
            NSUInteger start = index++;
            if (index < length && [string characterAtIndex:index] == '{') {
                index++;
                while (index < length && [string characterAtIndex:index] != '}')
                    index++;
                if (index < length)
                    index++;
            } else {
                while (index < length &&
                       PCIsIdentifierCharacter([string characterAtIndex:index])) {
                    index++;
                }
            }
            [self applyColor:PCDirectiveColor()
                       range:NSMakeRange(start, index - start)
                     storage:storage];
            continue;
        }

        if (PCIsDecimalDigit(character)) {
            NSUInteger start = index;
            index = PCScanNumber(string, index);
            [self applyColor:PCNumberColor()
                       range:NSMakeRange(start, index - start)
                     storage:storage];
            continue;
        }

        if (PCIsIdentifierStart(character)) {
            NSUInteger start = index;
            index++;
            while (index < length &&
                   PCIsIdentifierCharacter([string characterAtIndex:index]))
                index++;
            NSString *token = [string substringWithRange:
                NSMakeRange(start, index - start)];
            if ([PCShellKeywords containsObject:token]) {
                [self applyColor:PCKeywordColor()
                           range:NSMakeRange(start, index - start)
                         storage:storage];
            }
            continue;
        }

        index++;
    }
}

- (void)highlightMarkup:(NSString *)string storage:(NSTextStorage *)storage
{
    NSUInteger length = [string length];
    NSUInteger index = 0;

    while (index < length) {
        if ((index + 3) < length &&
            [[string substringWithRange:NSMakeRange(index, 4)]
                isEqualToString:@"<!--"]) {
            NSUInteger start = index;
            BOOL closed = NO;
            index += 4;
            while ((index + 2) < length) {
                if ([[string substringWithRange:NSMakeRange(index, 3)]
                        isEqualToString:@"-->"]) {
                    index += 3;
                    closed = YES;
                    break;
                }
                index++;
            }
            if (!closed)
                index = length;
            [self applyColor:PCCommentColor()
                       range:NSMakeRange(start, index - start)
                     storage:storage];
            continue;
        }

        unichar character = [string characterAtIndex:index];

        if (character == '<') {
            NSUInteger start = index;
            NSUInteger cursor = index + 1;

            while (cursor < length &&
                   [string characterAtIndex:cursor] != '>') {
                unichar current = [string characterAtIndex:cursor];
                if (current == '"' || current == '\'')
                    cursor = PCScanQuotedString(string, cursor, current, YES);
                else
                    cursor++;
            }

            if (cursor < length)
                cursor++;

            [self applyColor:PCDirectiveColor()
                       range:NSMakeRange(start, cursor - start)
                     storage:storage];

            /* Attribute strings are re-applied after the tag colour. */
            NSUInteger quoteCursor = start + 1;
            while (quoteCursor < cursor) {
                unichar current = [string characterAtIndex:quoteCursor];
                if (current == '"' || current == '\'') {
                    NSUInteger quoteStart = quoteCursor;
                    quoteCursor = PCScanQuotedString(
                        string, quoteCursor, current, YES);
                    if (quoteCursor > cursor)
                        quoteCursor = cursor;
                    [self applyColor:PCStringColor()
                               range:NSMakeRange(
                                   quoteStart,
                                   quoteCursor - quoteStart)
                             storage:storage];
                } else {
                    quoteCursor++;
                }
            }

            index = cursor;
            continue;
        }

        index++;
    }
}

- (void)highlightCSS:(NSString *)string storage:(NSTextStorage *)storage
{
    NSUInteger length = [string length];
    NSUInteger index = 0;

    while (index < length) {
        unichar character = [string characterAtIndex:index];

        if (character == '/' && (index + 1) < length &&
            [string characterAtIndex:(index + 1)] == '*') {
            NSUInteger start = index;
            BOOL closed = NO;
            index += 2;
            while ((index + 1) < length) {
                if ([string characterAtIndex:index] == '*' &&
                    [string characterAtIndex:(index + 1)] == '/') {
                    index += 2;
                    closed = YES;
                    break;
                }
                index++;
            }
            if (!closed)
                index = length;
            [self applyColor:PCCommentColor()
                       range:NSMakeRange(start, index - start)
                     storage:storage];
            continue;
        }

        if (character == '"' || character == '\'') {
            NSUInteger start = index;
            index = PCScanQuotedString(string, index, character, NO);
            [self applyColor:PCStringColor()
                       range:NSMakeRange(start, index - start)
                     storage:storage];
            continue;
        }

        if (character == '@') {
            NSUInteger start = index++;
            while (index < length &&
                   PCIsIdentifierCharacter([string characterAtIndex:index]))
                index++;
            [self applyColor:PCDirectiveColor()
                       range:NSMakeRange(start, index - start)
                     storage:storage];
            continue;
        }

        if (PCIsDecimalDigit(character)) {
            NSUInteger start = index;
            index = PCScanNumber(string, index);
            while (index < length &&
                   PCIsIdentifierCharacter([string characterAtIndex:index]))
                index++;
            [self applyColor:PCNumberColor()
                       range:NSMakeRange(start, index - start)
                     storage:storage];
            continue;
        }

        if (PCIsIdentifierStart(character)) {
            NSUInteger start = index++;
            while (index < length) {
                unichar current = [string characterAtIndex:index];
                if (!PCIsIdentifierCharacter(current) && current != '-')
                    break;
                index++;
            }
            NSString *token = [string substringWithRange:
                NSMakeRange(start, index - start)];
            if ([PCCSSKeywords containsObject:token]) {
                [self applyColor:PCKeywordColor()
                           range:NSMakeRange(start, index - start)
                         storage:storage];
            } else {
                NSUInteger probe = index;
                while (probe < length &&
                       ([string characterAtIndex:probe] == ' ' ||
                        [string characterAtIndex:probe] == '\t'))
                    probe++;
                if (probe < length && [string characterAtIndex:probe] == ':') {
                    [self applyColor:PCTypeColor()
                               range:NSMakeRange(start, index - start)
                             storage:storage];
                }
            }
            continue;
        }

        index++;
    }
}

- (void)highlightJSON:(NSString *)string storage:(NSTextStorage *)storage
{
    NSUInteger length = [string length];
    NSUInteger index = 0;

    while (index < length) {
        unichar character = [string characterAtIndex:index];

        if (character == '"') {
            NSUInteger start = index;
            index = PCScanQuotedString(string, index, '"', NO);
            [self applyColor:PCStringColor()
                       range:NSMakeRange(start, index - start)
                     storage:storage];
            continue;
        }

        if (PCIsDecimalDigit(character) || character == '-') {
            NSUInteger start = index;
            if (character == '-')
                index++;
            index = PCScanNumber(string, index);
            [self applyColor:PCNumberColor()
                       range:NSMakeRange(start, index - start)
                     storage:storage];
            continue;
        }

        if (PCIsIdentifierStart(character)) {
            NSUInteger start = index++;
            while (index < length &&
                   PCIsIdentifierCharacter([string characterAtIndex:index]))
                index++;
            NSString *token = [string substringWithRange:
                NSMakeRange(start, index - start)];
            if ([token isEqualToString:@"true"] ||
                [token isEqualToString:@"false"] ||
                [token isEqualToString:@"null"]) {
                [self applyColor:PCKeywordColor()
                           range:NSMakeRange(start, index - start)
                         storage:storage];
            }
            continue;
        }

        index++;
    }
}

- (void)dealloc
{
    [NSObject cancelPreviousPerformRequestsWithTarget:self];
    [_documentPath release];
    [super dealloc];
}

@end
