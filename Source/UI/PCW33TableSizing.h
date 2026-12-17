#import <Cocoa/Cocoa.h>
#include <math.h>

/* Presentation only: saved widths never become task or evidence authority. */
static void PCW33ConfigureTable(NSTableView *table, NSScrollView *scroll, NSString *name, NSString *flexibleIdentifier)
{
    [scroll setHasHorizontalScroller:YES];
    [table setColumnAutoresizingStyle:NSTableViewSequentialColumnAutoresizingStyle];
    for (NSTableColumn *column in [table tableColumns]) {
        NSString *heading=[[column headerCell] stringValue];
        NSFont *font=[[column headerCell] font];
        if (font==nil) font=[NSFont systemFontOfSize:[NSFont systemFontSize]];
        CGFloat measured=ceil([heading sizeWithAttributes:[NSDictionary dictionaryWithObject:font forKey:NSFontAttributeName]].width)+20.0;
        CGFloat minimum=MAX(44.0,measured);
        NSString *identifier=[column identifier];
        BOOL flexible=[identifier isEqual:flexibleIdentifier];
        if (flexible) minimum=MAX(minimum,160.0);
        if ([identifier isEqual:@"date"]) minimum=MAX(minimum,90.0);
        if ([identifier isEqual:@"time"]) minimum=MAX(minimum,62.0);
        [column setMinWidth:minimum];
        if ([column width]<minimum) [column setWidth:minimum];
        [column setResizingMask:(NSTableColumnUserResizingMask | (flexible ? NSTableColumnAutoresizingMask : 0))];
    }
    [table setAutosaveName:name];
    [table setAutosaveTableColumns:YES];
}
