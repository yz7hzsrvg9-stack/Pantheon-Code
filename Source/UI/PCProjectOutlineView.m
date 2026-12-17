#import "PCProjectOutlineView.h"

@implementation PCProjectOutlineView

- (NSMenu *)menuForEvent:(NSEvent *)event
{
    NSPoint point =
        [self convertPoint:[event locationInWindow]
                  fromView:nil];

    NSInteger row = [self rowAtPoint:point];

    if (row < 0)
        return nil;

    if ([[self itemAtRow:row] isKindOfClass:[NSDictionary class]]) return nil;
    [self selectRowIndexes:
        [NSIndexSet indexSetWithIndex:(NSUInteger)row]
       byExtendingSelection:NO];

    return [self menu];
}

@end
