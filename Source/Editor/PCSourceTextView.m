#import "PCSourceTextView.h"

NSString *PCEditorIndentUsesSpacesPreference =
    @"PCEditorIndentUsesSpaces";

NSString *PCEditorTabWidthPreference =
    @"PCEditorTabWidth";

@interface PCSourceTextView (Private)
- (NSUInteger)lineStartForCharacterIndex:(NSUInteger)characterIndex;
- (NSUInteger)visualColumnFromLineStart:(NSUInteger)lineStart
                       toCharacterIndex:(NSUInteger)characterIndex;

- (BOOL)isOpeningDelimiter:(unichar)character;
- (BOOL)isClosingDelimiter:(unichar)character;
- (unichar)closingDelimiterForOpening:(unichar)character;
- (NSString *)indentationUnit;
- (BOOL)replaceEditorRange:(NSRange)range
                withString:(NSString *)string
             selectedRange:(NSRange)selectedRange;
@end

@implementation PCSourceTextView

+ (void)initialize
{
    if (self != [PCSourceTextView class])
        return;

    NSDictionary *defaults =
        [NSDictionary dictionaryWithObjectsAndKeys:
            [NSNumber numberWithBool:YES],
                PCEditorIndentUsesSpacesPreference,
            [NSNumber numberWithInt:4],
                PCEditorTabWidthPreference,
            nil];

    [[NSUserDefaults standardUserDefaults]
        registerDefaults:defaults];
}

- (id)initWithFrame:(NSRect)frameRect
{
    self = [super initWithFrame:frameRect];
    if (self) {
        _sourceUndoManager = [[NSUndoManager alloc] init];
        [self setAllowsUndo:YES];
        [self setRichText:NO];
        [self setUsesFindPanel:YES];
        [self setContinuousSpellCheckingEnabled:NO];
        [self setFont:[NSFont userFixedPitchFontOfSize:11.0]];
        [self setBackgroundColor:[NSColor whiteColor]];
        [self setTextColor:[NSColor blackColor]];
        [self setInsertionPointColor:[NSColor blackColor]];

        /*
         * selected-text accessibility:
         *
         * Leopard's native pale Aqua selection background is retained,
         * but the selected foreground is forced to black.  Several of the
         * AAA syntax colours that exceed 7:1 on white fall below 7:1 when
         * drawn unchanged over Aqua selection.  Black retains strong
         * contrast while preserving a completely native Leopard selection
         * appearance.
         *
         * Use runtime selector discovery so this remains compile-safe
         * against the classic SDK headers.
         */
        SEL selectionAttributesSelector =
            NSSelectorFromString(@"setSelectedTextAttributes:");

        if ([self respondsToSelector:selectionAttributesSelector]) {
            NSDictionary *selectionAttributes =
                [NSDictionary dictionaryWithObjectsAndKeys:
                    [NSColor blackColor],
                        NSForegroundColorAttributeName,
                    [NSColor selectedTextBackgroundColor],
                        NSBackgroundColorAttributeName,
                    nil];

            [self performSelector:selectionAttributesSelector
                       withObject:selectionAttributes];
        }

        /*
         * Leopard-safe no-wrap source layout.
         * Keep the layout width finite on the 32-bit Leopard text stack.
         */
        const CGFloat PCMaximumSourceLayoutWidth = 100000.0;

        [self setHorizontallyResizable:YES];
        [self setVerticallyResizable:YES];

        [self setMinSize:
            NSMakeSize(MAX((CGFloat)1.0, NSWidth(frameRect)),
                       MAX((CGFloat)1.0, NSHeight(frameRect)))];

        [self setMaxSize:
            NSMakeSize(PCMaximumSourceLayoutWidth,
                       10000000.0)];

        [[self textContainer]
            setContainerSize:
                NSMakeSize(PCMaximumSourceLayoutWidth,
                           10000000.0)];

        [[self textContainer]
            setWidthTracksTextView:NO];

        [self setAutoresizingMask:NSViewHeightSizable];
    }
    return self;
}

- (NSUndoManager *)undoManager
{
    return _sourceUndoManager;
}

- (void)dealloc
{
    [_sourceUndoManager release]; _sourceUndoManager = nil;
    [super dealloc];
}

- (BOOL)indentUsesSpaces
{
    return [[NSUserDefaults standardUserDefaults]
        boolForKey:PCEditorIndentUsesSpacesPreference];
}

- (NSUInteger)editorTabWidth
{
    NSInteger value =
        [[NSUserDefaults standardUserDefaults]
            integerForKey:PCEditorTabWidthPreference];

    if (value < 1)
        value = 1;

    if (value > 8)
        value = 8;

    return (NSUInteger)value;
}

- (NSUInteger)lineStartForCharacterIndex:(NSUInteger)characterIndex
{
    NSString *string = [self string];
    NSUInteger length = [string length];

    if (characterIndex > length)
        characterIndex = length;

    NSUInteger index = characterIndex;

    while (index > 0) {
        unichar character =
            [string characterAtIndex:(index - 1)];

        if (character == '\n' || character == '\r')
            break;

        index--;
    }

    return index;
}

- (NSUInteger)visualColumnFromLineStart:(NSUInteger)lineStart
                       toCharacterIndex:(NSUInteger)characterIndex
{
    NSString *string = [self string];
    NSUInteger length = [string length];

    if (characterIndex > length)
        characterIndex = length;

    if (lineStart > characterIndex)
        lineStart = characterIndex;

    NSUInteger tabWidth = [self editorTabWidth];
    NSUInteger column = 0;
    NSUInteger index;

    for (index = lineStart;
         index < characterIndex;
         index++) {
        unichar character =
            [string characterAtIndex:index];

        if (character == '\t') {
            NSUInteger advance =
                tabWidth - (column % tabWidth);

            column += advance;
        } else {
            column++;
        }
    }

    return column;
}

- (NSUInteger)visualColumnForCharacterIndex:(NSUInteger)characterIndex
{
    NSUInteger lineStart =
        [self lineStartForCharacterIndex:characterIndex];

    return [self visualColumnFromLineStart:lineStart
                         toCharacterIndex:characterIndex];
}

- (BOOL)isOpeningDelimiter:(unichar)character
{
    return (character == '(' ||
            character == '[' ||
            character == '{');
}

- (BOOL)isClosingDelimiter:(unichar)character
{
    return (character == ')' ||
            character == ']' ||
            character == '}');
}

- (unichar)closingDelimiterForOpening:(unichar)character
{
    switch (character) {
        case '(': return ')';
        case '[': return ']';
        case '{': return '}';
        default:  return 0;
    }
}

- (NSString *)indentationUnit
{
    if (![self indentUsesSpaces])
        return @"\t";

    NSUInteger width = [self editorTabWidth];
    NSMutableString *spaces =
        [NSMutableString stringWithCapacity:width];

    NSUInteger index;
    for (index = 0; index < width; index++)
        [spaces appendString:@" "];

    return spaces;
}

- (BOOL)replaceEditorRange:(NSRange)range
                withString:(NSString *)string
             selectedRange:(NSRange)selectedRange
{
    if (string == nil)
        string = @"";

    if (![self shouldChangeTextInRange:range
                     replacementString:string]) {
        return NO;
    }

    [[self textStorage]
        replaceCharactersInRange:range
                      withString:string];

    [self didChangeText];
    [self setSelectedRange:selectedRange];

    return YES;
}

/*
 * Structural pairing is intentionally limited to (), [] and {} in this
 * slice. Quote pairing needs lexical awareness of strings/comments and
 * Objective-C @"..." behaviour, so it should not be guessed here.
 */
- (void)insertText:(id)insertString
{
    if (![insertString isKindOfClass:[NSString class]]) {
        [super insertText:insertString];
        return;
    }

    NSString *text = (NSString *)insertString;

    if ([text length] != 1) {
        [super insertText:insertString];
        return;
    }

    unichar character = [text characterAtIndex:0];
    NSRange selection = [self selectedRange];
    NSString *current = [self string];
    NSUInteger currentLength = [current length];

    if ([self isOpeningDelimiter:character]) {
        unichar closing =
            [self closingDelimiterForOpening:character];

        NSString *openingString =
            [NSString stringWithCharacters:&character length:1];

        NSString *closingString =
            [NSString stringWithCharacters:&closing length:1];

        if (selection.length > 0 &&
            NSMaxRange(selection) <= currentLength) {
            NSString *selected =
                [current substringWithRange:selection];

            NSString *replacement =
                [NSString stringWithFormat:@"%@%@%@",
                    openingString,
                    selected,
                    closingString];

            [self replaceEditorRange:selection
                          withString:replacement
                       selectedRange:
                NSMakeRange(selection.location + 1,
                            selection.length)];
            return;
        }

        NSString *replacement =
            [NSString stringWithFormat:@"%@%@",
                openingString,
                closingString];

        [self replaceEditorRange:selection
                      withString:replacement
                   selectedRange:
            NSMakeRange(selection.location + 1, 0)];
        return;
    }

    /*
     * If the editor already inserted the matching closer, typing the same
     * closer advances over it instead of creating a duplicate character.
     */
    if ([self isClosingDelimiter:character] &&
        selection.length == 0 &&
        selection.location < currentLength &&
        [current characterAtIndex:selection.location] == character) {
        [self setSelectedRange:
            NSMakeRange(selection.location + 1, 0)];
        return;
    }

    [super insertText:insertString];
}

- (void)deleteBackward:(id)sender
{
    NSRange selection = [self selectedRange];
    NSString *current = [self string];
    NSUInteger length = [current length];

    if (selection.length == 0 &&
        selection.location > 0 &&
        selection.location < length) {
        unichar before =
            [current characterAtIndex:(selection.location - 1)];

        unichar after =
            [current characterAtIndex:selection.location];

        if ([self isOpeningDelimiter:before] &&
            [self closingDelimiterForOpening:before] == after) {
            [self replaceEditorRange:
                    NSMakeRange(selection.location - 1, 2)
                              withString:@""
                           selectedRange:
                    NSMakeRange(selection.location - 1, 0)];
            return;
        }
    }

    [super deleteBackward:sender];
}

- (void)insertTab:(id)sender
{
    if (![self indentUsesSpaces]) {
        [super insertTab:sender];
        return;
    }

    NSRange selection = [self selectedRange];
    NSUInteger lineStart =
        [self lineStartForCharacterIndex:selection.location];

    NSUInteger column =
        [self visualColumnFromLineStart:lineStart
                      toCharacterIndex:selection.location];

    NSUInteger tabWidth = [self editorTabWidth];
    NSUInteger spaceCount =
        tabWidth - (column % tabWidth);

    NSMutableString *spaces =
        [NSMutableString stringWithCapacity:spaceCount];

    NSUInteger index;

    for (index = 0; index < spaceCount; index++)
        [spaces appendString:@" "];

    [self insertText:spaces];
}

- (void)insertNewline:(id)sender
{
    NSRange selection = [self selectedRange];
    NSString *string = [self string];
    NSUInteger length = [string length];

    NSUInteger caret = selection.location;

    if (caret > length)
        caret = length;

    NSUInteger lineStart =
        [self lineStartForCharacterIndex:caret];

    NSUInteger index = lineStart;

    while (index < caret) {
        unichar character =
            [string characterAtIndex:index];

        if (character != ' ' && character != '\t')
            break;

        index++;
    }

    NSString *indentation = @"";

    if (index > lineStart) {
        indentation =
            [string substringWithRange:
                NSMakeRange(lineStart, index - lineStart)];
    }

    /*
     * Return between an empty structural pair:
     *
     *     {|}
     *
     * becomes:
     *
     *     {
     *         |
     *     }
     */
    if (selection.length == 0 &&
        caret > 0 &&
        caret < length) {
        unichar before =
            [string characterAtIndex:(caret - 1)];

        unichar after =
            [string characterAtIndex:caret];

        if ([self isOpeningDelimiter:before] &&
            [self closingDelimiterForOpening:before] == after) {
            NSString *innerIndent =
                [indentation stringByAppendingString:
                    [self indentationUnit]];

            NSString *replacement =
                [NSString stringWithFormat:
                    @"\n%@\n%@",
                    innerIndent,
                    indentation];

            [self replaceEditorRange:selection
                          withString:replacement
                       selectedRange:
                NSMakeRange(caret + 1 + [innerIndent length], 0)];
            return;
        }
    }

    [super insertNewline:sender];

    if ([indentation length] > 0)
        [self insertText:indentation];
}

@end
