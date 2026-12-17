#import "PCLineNumberRulerView.h"
#include <math.h>

@interface PCLineNumberRulerView (Private)
- (void)textStorageDidProcessEditing:(NSNotification *)notification;
- (void)clipViewBoundsDidChange:(NSNotification *)notification;
- (NSUInteger)zeroBasedLineIndexForCharacterIndex:(NSUInteger)characterIndex;
- (void)updateRequiredThickness;
- (NSRect)lineFragmentRectForCharacterIndex:(NSUInteger)characterIndex;
- (CGFloat)markerLaneWidth;
- (void)drawMarkerType:(PCEditorMarkerType)markerType
                inRect:(NSRect)rect;
- (void)drawAgentFindingMarkerInRect:(NSRect)rect
                  besidePrimaryMarker:(BOOL)besidePrimaryMarker;
- (void)drawBreakpointMarkerInRect:(NSRect)rect;
- (void)drawExecutionMarkerInRect:(NSRect)rect;
- (NSColor *)executionArrowFillColor;
- (NSUInteger)lineNumberForMouseEvent:(NSEvent *)event;
@end

@implementation PCLineNumberRulerView

- (id)initWithScrollView:(NSScrollView *)scrollView
                textView:(NSTextView *)textView
{
    self = [super initWithScrollView:scrollView
                        orientation:NSVerticalRuler];
    if (self) {
        _textView = textView;
        _lineStarts = [[NSMutableArray alloc] init];

        NSFont *font =
            [NSFont systemFontOfSize:
                [NSFont smallSystemFontSize] - 1.0];

        _labelAttributes =
            [[NSDictionary alloc] initWithObjectsAndKeys:
                font, NSFontAttributeName,
                [NSColor controlTextColor],
                    NSForegroundColorAttributeName,
                nil];

        _markersByLine = [[NSMutableDictionary alloc] init];
        _agentFindingLines = [[NSMutableSet alloc] init];
        _breakpointLines = [[NSMutableSet alloc] init];
        _markerMessages = [[NSMutableDictionary alloc] init];
        _executionLineNumber = 0;
        _markerDelegate = nil;

        [self setClientView:_textView];

        [[scrollView contentView]
            setPostsBoundsChangedNotifications:YES];

        [[NSNotificationCenter defaultCenter]
            addObserver:self
               selector:@selector(textStorageDidProcessEditing:)
                   name:NSTextStorageDidProcessEditingNotification
                 object:[_textView textStorage]];

        [[NSNotificationCenter defaultCenter]
            addObserver:self
               selector:@selector(clipViewBoundsDidChange:)
                   name:NSViewBoundsDidChangeNotification
                 object:[scrollView contentView]];

        [self refreshLineCache];
    }
    return self;
}

- (BOOL)isFlipped
{
    return YES;
}

- (void)setMarkerDelegate:(id<PCLineNumberRulerViewDelegate>)delegate
{
    _markerDelegate = delegate;
}

- (void)refreshLineCache
{
    [_lineStarts removeAllObjects];
    [_lineStarts addObject:[NSNumber numberWithUnsignedInteger:0]];

    NSString *string = [_textView string];
    NSUInteger length = [string length];
    NSUInteger index = 0;

    while (index < length) {
        unichar character = [string characterAtIndex:index];

        if (character == '\r') {
            if ((index + 1) < length &&
                [string characterAtIndex:(index + 1)] == '\n') {
                index++;
            }

            [_lineStarts addObject:
                [NSNumber numberWithUnsignedInteger:(index + 1)]];
        } else if (character == '\n') {
            [_lineStarts addObject:
                [NSNumber numberWithUnsignedInteger:(index + 1)]];
        }

        index++;
    }

    [self updateRequiredThickness];
    [self setNeedsDisplay:YES];
}

- (NSUInteger)lineCount
{
    return [_lineStarts count];
}

- (NSUInteger)zeroBasedLineIndexForCharacterIndex:(NSUInteger)characterIndex
{
    NSUInteger count = [_lineStarts count];

    if (count == 0)
        return 0;

    NSUInteger low = 0;
    NSUInteger high = count;

    while (low < high) {
        NSUInteger middle = low + ((high - low) / 2);
        NSUInteger start =
            [[_lineStarts objectAtIndex:middle]
                unsignedIntegerValue];

        if (start <= characterIndex)
            low = middle + 1;
        else
            high = middle;
    }

    if (low == 0)
        return 0;

    return low - 1;
}

- (NSUInteger)lineNumberForCharacterIndex:(NSUInteger)characterIndex
{
    NSUInteger length = [[_textView string] length];

    if (characterIndex > length)
        characterIndex = length;

    return [self zeroBasedLineIndexForCharacterIndex:characterIndex] + 1;
}

- (NSUInteger)characterIndexForLineNumber:(NSUInteger)lineNumber
{
    if (lineNumber == 0 ||
        lineNumber > [_lineStarts count]) {
        return NSNotFound;
    }

    return [[_lineStarts objectAtIndex:(lineNumber - 1)]
        unsignedIntegerValue];
}

- (void)updateRequiredThickness
{
    NSString *largest =
        [NSString stringWithFormat:@"%lu",
            (unsigned long)MAX((NSUInteger)1, [_lineStarts count])];

    NSSize size =
        [largest sizeWithAttributes:_labelAttributes];

    CGFloat thickness =
        MAX((CGFloat)48.0,
            [self markerLaneWidth] + ceil(size.width) + 12.0);

    if (fabs([self ruleThickness] - thickness) > 0.5)
        [self setRuleThickness:thickness];
}

- (NSRect)lineFragmentRectForCharacterIndex:(NSUInteger)characterIndex
{
    NSLayoutManager *layoutManager =
        [_textView layoutManager];

    NSString *string = [_textView string];
    NSUInteger length = [string length];

    NSRect fragment = NSZeroRect;

    if (characterIndex < length &&
        [layoutManager numberOfGlyphs] > 0) {
        NSUInteger glyphIndex =
            [layoutManager
                glyphIndexForCharacterAtIndex:characterIndex];

        fragment =
            [layoutManager
                lineFragmentRectForGlyphAtIndex:glyphIndex
                                  effectiveRange:NULL];
    } else {
        fragment = [layoutManager extraLineFragmentRect];

        if (NSIsEmptyRect(fragment)) {
            NSFont *font = [_textView font];
            CGFloat lineHeight = 14.0;

            if (font != nil) {
                lineHeight =
                    ceil([font ascender] -
                         [font descender] +
                         [font leading]);

                if (lineHeight < 1.0)
                    lineHeight = 14.0;
            }

            fragment =
                NSMakeRect(0.0,
                           NSMaxY([_textView bounds]) - lineHeight,
                           1.0,
                           lineHeight);
        }
    }

    NSPoint origin = [_textView textContainerOrigin];
    fragment.origin.x += origin.x;
    fragment.origin.y += origin.y;

    return fragment;
}

- (CGFloat)markerLaneWidth
{
    return 29.0;
}

- (void)setMarkerType:(PCEditorMarkerType)markerType
        forLineNumber:(NSUInteger)lineNumber
{
    if (lineNumber == 0)
        return;

    NSNumber *key =
        [NSNumber numberWithUnsignedInteger:lineNumber];

    if (markerType == PCEditorMarkerNone) {
        [_markersByLine removeObjectForKey:key];
    } else {
        [_markersByLine setObject:
            [NSNumber numberWithInteger:(NSInteger)markerType]
                           forKey:key];
    }

    [self setNeedsDisplay:YES];
}

- (PCEditorMarkerType)markerTypeForLineNumber:(NSUInteger)lineNumber
{
    NSNumber *value =
        [_markersByLine objectForKey:
            [NSNumber numberWithUnsignedInteger:lineNumber]];

    if (value == nil)
        return PCEditorMarkerNone;

    return (PCEditorMarkerType)[value integerValue];
}

- (void)setAgentFindingMarkerForLineNumber:(NSUInteger)lineNumber
{
    if (lineNumber == 0)
        return;

    [_agentFindingLines addObject:
        [NSNumber numberWithUnsignedInteger:lineNumber]];

    [self setNeedsDisplay:YES];
}

- (BOOL)hasAgentFindingMarkerForLineNumber:(NSUInteger)lineNumber
{
    if (lineNumber == 0)
        return NO;

    return [_agentFindingLines containsObject:
        [NSNumber numberWithUnsignedInteger:lineNumber]];
}

- (void)clearAgentFindingMarkers
{
    [_agentFindingLines removeAllObjects];
    [self setNeedsDisplay:YES];
}

- (void)clearPrimaryMarkers
{
    [_markerMessages removeAllObjects];
    [_markersByLine removeAllObjects];
    [self setNeedsDisplay:YES];
}

- (void)setBreakpointMarkerForLineNumber:(NSUInteger)lineNumber enabled:(BOOL)enabled
{
    if (lineNumber == 0) return;
    NSNumber *key = [NSNumber numberWithUnsignedInteger:lineNumber];
    if (enabled) [_breakpointLines addObject:key];
    else [_breakpointLines removeObject:key];
    [self setNeedsDisplay:YES];
}

- (BOOL)hasBreakpointMarkerForLineNumber:(NSUInteger)lineNumber
{
    if (lineNumber == 0) return NO;
    return [_breakpointLines containsObject:
        [NSNumber numberWithUnsignedInteger:lineNumber]];
}

- (void)clearBreakpointMarkers
{
    [_breakpointLines removeAllObjects];
    [self setNeedsDisplay:YES];
}

- (void)setExecutionLineNumber:(NSUInteger)lineNumber
{
    _executionLineNumber = lineNumber;
    [self setNeedsDisplay:YES];
}

- (void)setMarkerMessage:(NSString *)message forLineNumber:(NSUInteger)lineNumber
{
    if (lineNumber==0) return;
    NSNumber *key=[NSNumber numberWithUnsignedInteger:lineNumber];
    NSString *existing=[_markerMessages objectForKey:key];
    if ([message length]==0U) [_markerMessages removeObjectForKey:key];
    else if (existing!=nil && ![existing isEqualToString:message] && [existing rangeOfString:message].location==NSNotFound)
        [_markerMessages setObject:[NSString stringWithFormat:@"%@\n%@",existing,message] forKey:key];
    else [_markerMessages setObject:message forKey:key];
    [self setNeedsDisplay:YES];
}

- (void)clearAllMarkers
{
    [_markerMessages removeAllObjects];
    [_markersByLine removeAllObjects];
    [_agentFindingLines removeAllObjects];
    [_breakpointLines removeAllObjects];
    _executionLineNumber = 0;
    [self setNeedsDisplay:YES];
}

- (void)drawMarkerType:(PCEditorMarkerType)markerType
                inRect:(NSRect)rect
{
    if (markerType == PCEditorMarkerNone)
        return;

    /*
     * Marker drawing deliberately uses AppKit primitives rather than
     * bundled image assets. Later Problems/breakpoint integrations can
     * substitute Leopard system imagery where appropriate.
     */
    NSRect markerRect =
        NSMakeRect(NSMidX(rect) - 3.0,
                   NSMidY(rect) - 3.0,
                   6.0,
                   6.0);

    switch (markerType) {
        case PCEditorMarkerError:
            [[NSColor redColor] set];
            [[NSBezierPath bezierPathWithOvalInRect:markerRect] fill];
            break;

        case PCEditorMarkerWarning: {
            [[NSColor orangeColor] set];

            NSBezierPath *triangle =
                [NSBezierPath bezierPath];

            [triangle moveToPoint:
                NSMakePoint(NSMidX(rect), NSMinY(markerRect))];

            [triangle lineToPoint:
                NSMakePoint(NSMaxX(markerRect), NSMaxY(markerRect))];

            [triangle lineToPoint:
                NSMakePoint(NSMinX(markerRect), NSMaxY(markerRect))];

            [triangle closePath];
            [triangle fill];
            break;
        }

        case PCEditorMarkerBreakpoint:
            [[NSColor redColor] set];
            [[NSBezierPath bezierPathWithOvalInRect:markerRect] stroke];
            break;

        case PCEditorMarkerAgentChange:
            [[NSColor darkGrayColor] set];
            [[NSBezierPath bezierPathWithOvalInRect:markerRect] fill];
            break;

        default:
            break;
    }
}

- (void)drawAgentFindingMarkerInRect:(NSRect)rect
                  besidePrimaryMarker:(BOOL)besidePrimaryMarker
{
    /*
     * Provenance is encoded by shape, not colour alone:
     * compiler/toolchain markers remain circle/triangle based;
     * AI findings use a diamond.
     */
    /* AI provenance owns the far-right marker slot regardless of other layers. */
    CGFloat centreX = NSMaxX(rect) - 3.5;

    CGFloat centreY = NSMidY(rect);
    CGFloat radius = 3.0;

    NSBezierPath *diamond = [NSBezierPath bezierPath];

    [diamond moveToPoint:
        NSMakePoint(centreX, centreY - radius)];
    [diamond lineToPoint:
        NSMakePoint(centreX + radius, centreY)];
    [diamond lineToPoint:
        NSMakePoint(centreX, centreY + radius)];
    [diamond lineToPoint:
        NSMakePoint(centreX - radius, centreY)];
    [diamond closePath];

    /*
     * Dark navy remains legible against the Leopard ruler background
     * while the geometry supplies the primary provenance distinction.
     */
    [[NSColor colorWithCalibratedRed:0.0
                               green:(51.0 / 255.0)
                                blue:(102.0 / 255.0)
                               alpha:1.0] set];
    [diamond fill];
}

- (void)drawBreakpointMarkerInRect:(NSRect)rect
{
    NSRect ring = NSMakeRect(NSMinX(rect) + 7.0, NSMidY(rect) - 3.5, 7.0, 7.0);
    [[NSColor colorWithCalibratedRed:(153.0/255.0) green:0.0 blue:0.0 alpha:1.0] set];
    NSBezierPath *path = [NSBezierPath bezierPathWithOvalInRect:ring];
    [path setLineWidth:1.5];
    [path stroke];
}

- (NSColor *)executionArrowFillColor
{
    return [NSColor colorWithCalibratedRed:0.0
                                     green:(92.0 / 255.0)
                                      blue:(190.0 / 255.0)
                                     alpha:1.0];
}

- (void)drawExecutionMarkerInRect:(NSRect)rect
{
    /*
     * The current instruction pointer is a filled right-facing blue arrow
     * in the far-left debugger slot. A retained breakpoint remains a hollow
     * dark-red ring beside it, so the two states can coexist on one line and
     * are distinguishable by both shape and colour.
     */
    CGFloat y = NSMidY(rect);
    NSBezierPath *arrow = [NSBezierPath bezierPath];
    [arrow moveToPoint:NSMakePoint(0.75, y - 2.0)];
    [arrow lineToPoint:NSMakePoint(3.5, y - 2.0)];
    [arrow lineToPoint:NSMakePoint(3.5, y - 4.5)];
    [arrow lineToPoint:NSMakePoint(7.0, y)];
    [arrow lineToPoint:NSMakePoint(3.5, y + 4.5)];
    [arrow lineToPoint:NSMakePoint(3.5, y + 2.0)];
    [arrow lineToPoint:NSMakePoint(0.75, y + 2.0)];
    [arrow closePath];

    [[self executionArrowFillColor] set];
    [arrow fill];
    [[NSColor whiteColor] set];
    [arrow setLineWidth:0.75];
    [arrow stroke];
}

- (NSUInteger)lineNumberForMouseEvent:(NSEvent *)event
{
    if (event == nil || [_lineStarts count] == 0) return 0;
    NSPoint rulerPoint = [self convertPoint:[event locationInWindow] fromView:nil];
    /* Only the debugger slot toggles breakpoints; compiler/AI marker slots keep their own interaction space. */
    if (rulerPoint.x > 14.5) return 0;
    NSPoint textPoint = [_textView convertPoint:[event locationInWindow] fromView:nil];
    NSTextContainer *container = [_textView textContainer];
    NSLayoutManager *layout = [_textView layoutManager];
    NSPoint origin = [_textView textContainerOrigin];
    textPoint.x -= origin.x;
    textPoint.y -= origin.y;
    if (textPoint.y < 0.0) return 0;
    NSUInteger glyphCount = [layout numberOfGlyphs];
    if (glyphCount == 0) return 1;
    CGFloat fraction = 0.0;
    NSUInteger glyph = [layout glyphIndexForPoint:textPoint
                                    inTextContainer:container
                     fractionOfDistanceThroughGlyph:&fraction];
    if (glyph >= glyphCount) glyph = glyphCount - 1;
    NSUInteger character = [layout characterIndexForGlyphAtIndex:glyph];
    return [self lineNumberForCharacterIndex:character];
}

- (void)mouseDown:(NSEvent *)event
{
    {
        /* The problem slot: clicking a marker shows that problem. */
        NSPoint rulerPoint=[self convertPoint:[event locationInWindow] fromView:nil];
        if (rulerPoint.x>14.5 && rulerPoint.x<[self markerLaneWidth] && [_markerDelegate respondsToSelector:@selector(lineNumberRulerView:didClickMarkerAtLine:)]) {
            NSPoint textPoint=[_textView convertPoint:[event locationInWindow] fromView:nil];
            NSLayoutManager *layout=[_textView layoutManager]; NSPoint origin=[_textView textContainerOrigin];
            textPoint.x=0.0; textPoint.y-=origin.y;
            if ([layout numberOfGlyphs]>0U && textPoint.y>=0.0) {
                NSUInteger glyph=[layout glyphIndexForPoint:textPoint inTextContainer:[_textView textContainer]];
                NSUInteger markedLine=[self lineNumberForCharacterIndex:[layout characterIndexForGlyphAtIndex:glyph]];
                if ([self markerTypeForLineNumber:markedLine]!=PCEditorMarkerNone || [self hasAgentFindingMarkerForLineNumber:markedLine]) {
                    [_markerDelegate lineNumberRulerView:self didClickMarkerAtLine:markedLine];
                    return;
                }
            }
        }
    }
    NSUInteger line = [self lineNumberForMouseEvent:event];
    if (line > 0 && _markerDelegate != nil &&
        [_markerDelegate respondsToSelector:@selector(lineNumberRulerView:didToggleBreakpointAtLine:)]) {
        [_markerDelegate lineNumberRulerView:self didToggleBreakpointAtLine:line];
        return;
    }
    [super mouseDown:event];
}

- (void)drawRect:(NSRect)dirtyRect
{
    [[NSColor controlBackgroundColor] set];
    NSRectFill(dirtyRect);

    NSRect markerSeparator =
        NSMakeRect([self markerLaneWidth] - 1.0,
                   NSMinY(dirtyRect),
                   1.0,
                   NSHeight(dirtyRect));

    NSRect separator =
        NSMakeRect(NSMaxX([self bounds]) - 1.0,
                   NSMinY(dirtyRect),
                   1.0,
                   NSHeight(dirtyRect));

    [[NSColor controlShadowColor] set];
    NSRectFill(markerSeparator);
    [self removeAllToolTips];
    NSRectFill(separator);

    NSString *string = [_textView string];
    NSUInteger stringLength = [string length];

    NSLayoutManager *layoutManager =
        [_textView layoutManager];

    NSTextContainer *textContainer =
        [_textView textContainer];

    NSRect visibleRect = [_textView visibleRect];
    NSPoint textContainerOrigin =
        [_textView textContainerOrigin];

    visibleRect.origin.x -= textContainerOrigin.x;
    visibleRect.origin.y -= textContainerOrigin.y;

    NSRange glyphRange =
        [layoutManager glyphRangeForBoundingRect:visibleRect
                                inTextContainer:textContainer];

    NSUInteger firstCharacter = 0;
    NSUInteger lastCharacter = stringLength;

    if (glyphRange.length > 0) {
        firstCharacter =
            [layoutManager
                characterIndexForGlyphAtIndex:glyphRange.location];

        lastCharacter =
            [layoutManager
                characterIndexForGlyphAtIndex:
                    (NSMaxRange(glyphRange) - 1)];
    }

    NSUInteger firstLine =
        [self zeroBasedLineIndexForCharacterIndex:firstCharacter];

    NSUInteger count = [_lineStarts count];
    NSUInteger lineIndex;

    for (lineIndex = firstLine; lineIndex < count; lineIndex++) {
        NSUInteger characterIndex =
            [[_lineStarts objectAtIndex:lineIndex]
                unsignedIntegerValue];

        if (lineIndex > firstLine &&
            characterIndex > lastCharacter &&
            characterIndex < stringLength) {
            break;
        }

        NSRect fragment =
            [self lineFragmentRectForCharacterIndex:characterIndex];

        NSPoint converted =
            [_textView convertPoint:
                NSMakePoint(NSMinX(fragment), NSMinY(fragment))
                             toView:self];

        NSString *label =
            [NSString stringWithFormat:@"%lu",
                (unsigned long)(lineIndex + 1)];

        NSSize labelSize =
            [label sizeWithAttributes:_labelAttributes];

        CGFloat x =
            [self ruleThickness] - labelSize.width - 7.0;

        CGFloat y =
            converted.y +
            floor((NSHeight(fragment) - labelSize.height) / 2.0);

        [label drawAtPoint:NSMakePoint(x, y)
            withAttributes:_labelAttributes];

        NSRect markerLaneRect =
            NSMakeRect(0.0,
                       converted.y,
                       [self markerLaneWidth] - 1.0,
                       NSHeight(fragment));

        PCEditorMarkerType primaryMarker =
            [self markerTypeForLineNumber:(lineIndex + 1)];

        BOOL hasAgentFinding =
            [self hasAgentFindingMarkerForLineNumber:(lineIndex + 1)];

        NSRect primaryRect = NSMakeRect(15.0, NSMinY(markerLaneRect),
            7.0, NSHeight(markerLaneRect));

                {
            /* The same drawn markers on every Mac (owner, 15 Dec 2026: no artwork is read from an installed Xcode). */
            [self drawMarkerType:primaryMarker inRect:primaryRect];
            if (hasAgentFinding)
                [self drawAgentFindingMarkerInRect:markerLaneRect besidePrimaryMarker:(primaryMarker != PCEditorMarkerNone)];
            NSString *tip=[_markerMessages objectForKey:[NSNumber numberWithUnsignedInteger:(lineIndex + 1)]];
            if (tip!=nil) [self addToolTipRect:markerLaneRect owner:tip userData:NULL];
        }

        if ([self hasBreakpointMarkerForLineNumber:(lineIndex + 1)])
            [self drawBreakpointMarkerInRect:markerLaneRect];

        if (_executionLineNumber == (lineIndex + 1))
            [self drawExecutionMarkerInRect:markerLaneRect];

        if (characterIndex >= stringLength)
            break;
    }
}

- (void)textStorageDidProcessEditing:(NSNotification *)notification
{
    NSTextStorage *storage = [notification object];

    if (([storage editedMask] & NSTextStorageEditedCharacters) != 0)
        [self refreshLineCache];
    else
        [self setNeedsDisplay:YES];
}

- (void)clipViewBoundsDidChange:(NSNotification *)notification
{
    [self setNeedsDisplay:YES];
}

- (void)dealloc
{
    [[NSNotificationCenter defaultCenter]
        removeObserver:self];

    [_lineStarts release];
    [_labelAttributes release];
    [_markersByLine release];
    [_agentFindingLines release];
        [_breakpointLines release];
    [_markerMessages release];
    [super dealloc];
}

@end
