#import "PCProjectNavigatorCell.h"
#import "PCProjectNode.h"
#include <math.h>

@implementation PCProjectNavigatorCell

- (id)init
{
    self = [super init];
    if (self) {
        _nodeIcon = nil;
        _directory = NO;
        _modified = NO;

        [self setEditable:NO];
        [self setSelectable:NO];
        [self setLineBreakMode:NSLineBreakByTruncatingMiddle];
    }
    return self;
}

- (id)copyWithZone:(NSZone *)zone
{
    PCProjectNavigatorCell *copy =
        [super copyWithZone:zone];

    copy->_nodeIcon = [_nodeIcon retain];
    copy->_directory = _directory;
    copy->_modified = _modified;
    copy->_ledgerModified = _ledgerModified;

    return copy;
}

- (void)configureForProjectNode:(PCProjectNode *)node
                       modified:(BOOL)modified
{
    _sourceGroup=NO;
    [_nodeIcon release];
    _nodeIcon = nil;

    _directory = [node isExpandable];
    _modified = modified;

    if (node != nil) {
        NSImage *icon = [[self class] iconForWorkspacePath:[node path] directory:_directory];
        if (icon == nil)
            icon = [[NSWorkspace sharedWorkspace] iconForFile:[node path]];

        _nodeIcon = [icon retain];

        [self setStringValue:
            ([node name] != nil ? [node name] : @"")];
    } else {
        [self setStringValue:@""];
    }

    if (_directory) {
        [self setFont:
            [NSFont boldSystemFontOfSize:
                [NSFont smallSystemFontSize]]];
    } else {
        [self setFont:
            [NSFont systemFontOfSize:
                [NSFont smallSystemFontSize]]];
    }
}

/* Pantheon's own period icon suite (owner, 15 Dec 2026), bundled in Resources/Icons as NAME-SIZE.png.  The same art on
 * every Mac: nothing is read from an installed Xcode. */
static NSString *PCIconTestDirectory=nil;
static NSMutableDictionary *PCIconCache=nil;

/* The suite's workspace mapping (folders, property lists, text, scripts, source, projects, interface files, logs);
 * any other file keeps the icon the Finder shows for it.  Source and project types are covered because their Finder
 * icons come from Xcode and are blank pages on a Mac without it. */
+ (NSImage *)iconForWorkspacePath:(NSString *)path directory:(BOOL)directory
{
    NSString *extension=[[path pathExtension] lowercaseString];
    NSString *name=nil;
    if ([extension isEqual:@"xcodeproj"]) name=@"XcodeProject";
    else if ([extension isEqual:@"nib"] || [extension isEqual:@"xib"]) name=@"InterfaceFile";
    else if (directory) return ([[NSWorkspace sharedWorkspace] isFilePackageAtPath:path] ? nil : [self iconNamed:@"Folder" size:16]);
    else if ([extension isEqual:@"plist"]) name=@"PropertyList";
    else if ([extension isEqual:@"txt"] || [extension isEqual:@"md"]) name=@"TextDocument";
    else if ([extension isEqual:@"command"] || [extension isEqual:@"sh"]) name=@"ShellScript";
    else if ([extension isEqual:@"m"] || [extension isEqual:@"mm"]) name=@"ObjectiveCSource";
    else if ([extension isEqual:@"h"]) name=@"HeaderSource";
    else if ([extension isEqual:@"c"]) name=@"CSource";
    else if ([extension isEqual:@"log"] || [extension isEqual:@"crash"]) name=@"LogFile";
    return (name!=nil ? [self iconNamed:name size:16] : nil);
}

+ (void)setIconDirectoryForTesting:(NSString *)directory
{
    [PCIconTestDirectory release]; PCIconTestDirectory=[directory copy];
    [PCIconCache release]; PCIconCache=nil;
}

+ (NSImage *)iconNamed:(NSString *)name size:(int)size
{
    NSString *file, *path;
    NSImage *image=nil;
    id cached;
    if (![name isKindOfClass:[NSString class]] || [name length]==0U) return nil;
    file=[NSString stringWithFormat:@"%@-%d",name,size];
    if (PCIconCache==nil) PCIconCache=[[NSMutableDictionary alloc] init];
    cached=[PCIconCache objectForKey:file];
    if (cached!=nil) return ([cached isKindOfClass:[NSImage class]] ? cached : nil);
    path=(PCIconTestDirectory!=nil ? [PCIconTestDirectory stringByAppendingPathComponent:[file stringByAppendingPathExtension:@"png"]]
                                   : [[NSBundle mainBundle] pathForResource:file ofType:@"png" inDirectory:@"Icons"]);
    if (path!=nil) image=[[[NSImage alloc] initWithContentsOfFile:path] autorelease];
    if (image!=nil) { [image setScalesWhenResized:YES]; [image setSize:NSMakeSize((CGFloat)size,(CGFloat)size)]; }
    [PCIconCache setObject:(image!=nil ? (id)image : (id)[NSNull null]) forKey:file];
    return image;
}

- (void)configureForSourceItem:(NSDictionary *)item
{
    [_nodeIcon release]; _nodeIcon=nil; _modified=NO; _ledgerModified=NO;
    _directory=[[item objectForKey:@"group"] boolValue];
    _sourceGroup=_directory;
    NSString *icon=[item objectForKey:@"icon"];
    if ([icon isKindOfClass:[NSString class]]) _nodeIcon=[[[self class] iconNamed:icon size:16] retain];
    [self setStringValue:([item objectForKey:@"title"] ?: @"")];
    [self setFont:(_directory ? [NSFont boldSystemFontOfSize:[NSFont smallSystemFontSize]] : [NSFont systemFontOfSize:[NSFont smallSystemFontSize]])];
}

- (void)setLedgerModified:(BOOL)modified { _ledgerModified=modified; }

- (NSRect)textRectForBounds:(NSRect)cellFrame
{
    NSRect textRect = cellFrame;

    if (_sourceGroup) return textRect;   /* section headers sit flush left, with no icon */
    textRect.origin.x += 21.0;
    textRect.size.width -= 24.0;

    if (_modified) textRect.size.width -= 10.0;
    if (_ledgerModified) textRect.size.width -= 14.0;

    return textRect;
}

- (void)drawWithFrame:(NSRect)cellFrame
               inView:(NSView *)controlView
{
    NSRect iconRect =
        NSMakeRect(cellFrame.origin.x + 2.0,
                   cellFrame.origin.y +
                       floor((cellFrame.size.height - 16.0) / 2.0),
                   16.0,
                   16.0);

    if (_nodeIcon != nil) {
        /* The source list is a flipped view and Leopard's drawInRect: does not correct for that (respectFlipped: is
         * 10.6 only), so turn the context round the icon or the bitmap art draws upside down. */
        [NSGraphicsContext saveGraphicsState];
        if ([controlView isFlipped]) {
            NSAffineTransform *flip=[NSAffineTransform transform];
            [flip translateXBy:0.0 yBy:NSMaxY(iconRect)+NSMinY(iconRect)];
            [flip scaleXBy:1.0 yBy:-1.0];
            [flip concat];
        }
        [_nodeIcon drawInRect:iconRect
                     fromRect:NSZeroRect
                    operation:NSCompositeSourceOver
                     fraction:1.0];
        [NSGraphicsContext restoreGraphicsState];
    }

    NSRect textRect = [self textRectForBounds:cellFrame];
    {
        /* Draw the name directly: the inherited text drawing lost the name on a selected source-list row. */
        BOOL selected=([self isHighlighted] || [self backgroundStyle]==NSBackgroundStyleDark);
        if (!selected && [controlView isKindOfClass:[NSTableView class]]) {
            /* Ask the list itself: an inactive window's selection does not always mark the cell. */
            NSInteger row=[(NSTableView *)controlView rowAtPoint:NSMakePoint(NSMidX(cellFrame),NSMidY(cellFrame))];
            selected=(row>=0 && [(NSTableView *)controlView isRowSelected:row]);
        }
        NSColor *colour=(_sourceGroup ? [NSColor colorWithCalibratedWhite:0.38 alpha:1.0] : (selected ? [NSColor whiteColor] : [NSColor controlTextColor]));
        NSMutableParagraphStyle *style=[[[NSMutableParagraphStyle alloc] init] autorelease]; [style setLineBreakMode:NSLineBreakByTruncatingMiddle];
        NSFont *font=([self font]!=nil ? [self font] : [NSFont systemFontOfSize:[NSFont smallSystemFontSize]]);
        NSDictionary *attributes=[NSDictionary dictionaryWithObjectsAndKeys:font,NSFontAttributeName,colour,NSForegroundColorAttributeName,style,NSParagraphStyleAttributeName,nil];
        CGFloat height=ceil([font ascender]-[font descender]);
        NSRect line=NSMakeRect(NSMinX(textRect)+2.0,NSMinY(textRect)+floor((NSHeight(textRect)-height)/2.0),MAX(0.0,NSWidth(textRect)-4.0),height);
        [[self stringValue] drawInRect:line withAttributes:attributes];
    }

    if (_ledgerModified) {
        NSDictionary *attributes=[NSDictionary dictionaryWithObjectsAndKeys:[NSFont boldSystemFontOfSize:10.0],NSFontAttributeName,[NSColor controlTextColor],NSForegroundColorAttributeName,nil];
        [@"M" drawAtPoint:NSMakePoint(NSMaxX(cellFrame)-(_modified?22.0:14.0),cellFrame.origin.y+2.0) withAttributes:attributes];
    }

    if (_modified) {
        NSRect dotRect =
            NSMakeRect(NSMaxX(cellFrame) - 8.0,
                       cellFrame.origin.y +
                           floor((cellFrame.size.height - 5.0) / 2.0),
                       5.0,
                       5.0);

        [[NSColor darkGrayColor] set];
        [[NSBezierPath bezierPathWithOvalInRect:dotRect] fill];
    }
}

- (NSSize)cellSize
{
    NSSize size = [super cellSize];
    size.width += 25.0;

    if (_modified) size.width += 10.0;
    if (_ledgerModified) size.width += 14.0;

    size.height = MAX(size.height, 18.0);
    return size;
}

- (void)dealloc
{
    [_nodeIcon release];
    [super dealloc];
}

@end
