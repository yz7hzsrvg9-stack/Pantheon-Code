#import "PCSelectionHighlighter.h"

static NSColor *PCSelectionOccurrenceColor(void)
{
    /*
     * #FFF3D0: a warmer, more visible occurrence highlight while remaining
     * deliberately understated. The lowest-contrast syntax foreground
     * (#005A5A) still exceeds WCAG AAA at approximately 7.27:1.
     */
    return [NSColor colorWithCalibratedRed:(255.0 / 255.0)
                                     green:(243.0 / 255.0)
                                      blue:(208.0 / 255.0)
                                     alpha:1.0];
}

static BOOL PCSelectionCharacterIsIdentifier(unichar character)
{
    return ((character >= 'a' && character <= 'z') ||
            (character >= 'A' && character <= 'Z') ||
            (character >= '0' && character <= '9') ||
            character == '_');
}

static BOOL PCSelectionStringIsIdentifier(NSString *string)
{
    NSUInteger length = [string length];

    if (length == 0)
        return NO;

    NSUInteger index;

    for (index = 0; index < length; index++) {
        if (!PCSelectionCharacterIsIdentifier(
                [string characterAtIndex:index])) {
            return NO;
        }
    }

    return YES;
}

static BOOL PCSelectionRangeHasIdentifierBoundaries(
    NSString *string,
    NSRange range)
{
    NSUInteger length = [string length];

    if (range.location > 0) {
        if (PCSelectionCharacterIsIdentifier(
                [string characterAtIndex:(range.location - 1)])) {
            return NO;
        }
    }

    if (NSMaxRange(range) < length) {
        if (PCSelectionCharacterIsIdentifier(
                [string characterAtIndex:NSMaxRange(range)])) {
            return NO;
        }
    }

    return YES;
}

@implementation PCSelectionHighlighter

- (id)initWithTextView:(NSTextView *)textView
{
    self = [super init];

    if (self) {
        _textView = textView;
        _highlightedRanges = [[NSMutableArray alloc] init];
        _active = NO;
    }

    return self;
}

- (void)setActive:(BOOL)active
{
    if (_active == active)
        return;

    _active = active;

    if (_active)
        [self refreshHighlight];
    else
        [self clearHighlight];
}

- (void)clearHighlight
{
    NSLayoutManager *layoutManager =
        [_textView layoutManager];

    NSEnumerator *enumerator =
        [_highlightedRanges objectEnumerator];

    NSValue *value = nil;

    while ((value = [enumerator nextObject]) != nil) {
        [layoutManager
            removeTemporaryAttribute:NSBackgroundColorAttributeName
                   forCharacterRange:[value rangeValue]];
    }

    [_highlightedRanges removeAllObjects];
}

- (void)refreshHighlight
{
    [self clearHighlight];

    if (!_active || _textView == nil)
        return;

    NSRange selection = [_textView selectedRange];
    NSString *string = [_textView string];
    NSUInteger stringLength = [string length];

    /*
     * One-character selections are too noisy, while extremely large or
     * multiline selections are better left to Find in Project.
     */
    if (selection.length < 2 ||
        selection.length > 256 ||
        NSMaxRange(selection) > stringLength) {
        return;
    }

    NSString *selected =
        [string substringWithRange:selection];

    if ([selected rangeOfCharacterFromSet:
            [NSCharacterSet newlineCharacterSet]].location
            != NSNotFound) {
        return;
    }

    NSString *trimmed =
        [selected stringByTrimmingCharactersInSet:
            [NSCharacterSet whitespaceAndNewlineCharacterSet]];

    if ([trimmed length] == 0)
        return;

    BOOL identifier =
        PCSelectionStringIsIdentifier(selected);

    NSUInteger searchLocation = 0;
    NSUInteger matchCount = 0;
    const NSUInteger maximumMatches = 250;

    NSLayoutManager *layoutManager =
        [_textView layoutManager];

    while (searchLocation < stringLength &&
           matchCount < maximumMatches) {
        NSRange searchRange =
            NSMakeRange(searchLocation,
                        stringLength - searchLocation);

        NSRange found =
            [string rangeOfString:selected
                         options:0
                           range:searchRange];

        if (found.location == NSNotFound)
            break;

        BOOL valid = YES;

        if (identifier) {
            valid =
                PCSelectionRangeHasIdentifierBoundaries(
                    string,
                    found);
        }

        /*
         * The primary selection keeps Aqua's native selection appearance.
         * Only the other exact occurrences receive our secondary highlight.
         */
        if (valid && !NSEqualRanges(found, selection)) {
            [layoutManager
                addTemporaryAttribute:NSBackgroundColorAttributeName
                                value:PCSelectionOccurrenceColor()
                    forCharacterRange:found];

            [_highlightedRanges addObject:
                [NSValue valueWithRange:found]];

            matchCount++;
        }

        searchLocation =
            found.location +
            MAX((NSUInteger)1, found.length);
    }
}

- (void)dealloc
{
    [self clearHighlight];
    [_highlightedRanges release];

    [super dealloc];
}

@end
