#import <Cocoa/Cocoa.h>

@class PCProjectNode;

@interface PCProjectNavigatorCell : NSTextFieldCell
{
    NSImage *_nodeIcon;
    BOOL _directory;
    BOOL _sourceGroup;
    BOOL _modified;
    BOOL _ledgerModified;
}

- (void)configureForProjectNode:(PCProjectNode *)node
                       modified:(BOOL)modified;

- (void)setLedgerModified:(BOOL)modified;
- (void)configureForSourceItem:(NSDictionary *)item;

/* Pantheon's bundled icon suite (Resources/Icons/NAME-SIZE.png), nil when the file is missing. */
+ (NSImage *)iconNamed:(NSString *)name size:(int)size;
+ (NSImage *)iconForWorkspacePath:(NSString *)path directory:(BOOL)directory;
+ (void)setIconDirectoryForTesting:(NSString *)directory;
@end
