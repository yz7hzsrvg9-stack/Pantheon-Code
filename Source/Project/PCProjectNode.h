#import <Cocoa/Cocoa.h>

@interface PCProjectNode : NSObject
{
    NSString *_name;
    NSString *_path;
    BOOL _directory;
    BOOL _package;
    PCProjectNode *_parent;
    NSMutableArray *_children;
    BOOL _childrenLoaded;
    NSString *_childrenLoadError;
}

- (id)initWithPath:(NSString *)path parent:(PCProjectNode *)parent;
- (id)initWithPath:(NSString *)path parent:(PCProjectNode *)parent error:(NSError **)error;

- (NSString *)name;
- (NSString *)path;
- (NSString *)revalidatedPath;
- (PCProjectNode *)parent;

- (BOOL)isDirectory;
- (BOOL)isPackage;
- (BOOL)isExpandable;

- (NSUInteger)numberOfChildren;
- (NSString *)childrenLoadError;
- (BOOL)childrenLoaded;   /* whether this directory has been listed since it was last invalidated */
- (PCProjectNode *)childAtIndex:(NSUInteger)index;
- (void)invalidateChildrenRecursively;
- (NSComparisonResult)compareForNavigator:(PCProjectNode *)other;

@end
