#import "PCProjectNode.h"
#include <sys/stat.h>
#include <errno.h>
#include <string.h>


static NSString *PCProjectNodeOwnedWorkspacePath(
    NSString *path,
    NSString *workspaceRoot,
    NSString *expectedType)
{
    if (![path isKindOfClass:[NSString class]] || [path length] == 0U ||
        ![workspaceRoot isKindOfClass:[NSString class]] ||
        [workspaceRoot length] == 0U ||
        ![expectedType isKindOfClass:[NSString class]] ||
        (![(NSString *)expectedType isEqualToString:NSFileTypeDirectory] &&
         ![(NSString *)expectedType isEqualToString:NSFileTypeRegular])) return nil;

    NSString *root=[workspaceRoot stringByStandardizingPath];
    NSDictionary *rootAttributes=[[NSFileManager defaultManager]
        fileAttributesAtPath:root traverseLink:NO];
    if (![[rootAttributes objectForKey:NSFileType]
            isEqualToString:NSFileTypeDirectory]) return nil;
    NSString *resolvedRoot=[[root stringByResolvingSymlinksInPath]
        stringByStandardizingPath];
    if (![resolvedRoot isEqualToString:root]) return nil;

    NSString *candidate=[path stringByStandardizingPath];
    if (![candidate isAbsolutePath]) return nil;
    if ([candidate isEqualToString:root])
        return ([expectedType isEqualToString:NSFileTypeDirectory] ? root : nil);

    NSString *prefix=[root hasSuffix:@"/"] ? root : [root stringByAppendingString:@"/"];
    if (![candidate hasPrefix:prefix]) return nil;
    NSString *relative=[candidate substringFromIndex:[prefix length]];
    NSArray *components=[relative pathComponents];
    if ([components count] == 0U) return nil;

    NSString *cursor=root;
    NSUInteger index=0U;
    for (index=0U; index<[components count]; index++) {
        NSString *component=[components objectAtIndex:index];
        if ([component length] == 0U || [component isEqualToString:@"."] ||
            [component isEqualToString:@".."] ||
            ![[component lastPathComponent] isEqualToString:component]) return nil;
        cursor=[cursor stringByAppendingPathComponent:component];
        NSDictionary *attributes=[[NSFileManager defaultManager]
            fileAttributesAtPath:cursor traverseLink:NO];
        NSString *type=[attributes objectForKey:NSFileType];
        BOOL finalComponent=(index + 1U == [components count]);
        if (finalComponent) {
            if (![type isEqualToString:expectedType]) return nil;
        } else if (![type isEqualToString:NSFileTypeDirectory]) {
            return nil;
        }
    }

    NSString *resolvedCandidate=[[cursor stringByResolvingSymlinksInPath]
        stringByStandardizingPath];
    if (![resolvedCandidate isEqualToString:cursor] ||
        ![resolvedCandidate hasPrefix:prefix]) return nil;
    return cursor;
}

@interface PCProjectNode (Private)
- (void)loadChildrenIfNeeded;
- (BOOL)shouldHideChildNamed:(NSString *)name;
- (BOOL)pathShouldBehaveAsPackage:(NSString *)path;
- (NSString *)workspaceRootPath;
@end

@implementation PCProjectNode

- (id)initWithPath:(NSString *)path parent:(PCProjectNode *)parent
{
    return [self initWithPath:path parent:parent error:NULL];
}

- (id)initWithPath:(NSString *)path parent:(PCProjectNode *)parent error:(NSError **)error
{
    if (error != NULL) *error=nil;
    self = [super init];
    if (self) {
        NSString *standardPath = [path stringByStandardizingPath];
        struct stat st;
        NSDictionary *attributes;
        NSString *type;
        if (lstat([standardPath fileSystemRepresentation], &st) != 0) {
            int e=errno;
            if (error != NULL) *error=[NSError errorWithDomain:NSPOSIXErrorDomain code:e userInfo:
                [NSDictionary dictionaryWithObject:[NSString stringWithFormat:@"Could not examine %@ (%s)", standardPath, strerror(e)] forKey:NSLocalizedDescriptionKey]];
            [self release]; return nil;
        }
        if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode)) { [self release]; return nil; }
        attributes = [[NSFileManager defaultManager] fileAttributesAtPath:standardPath traverseLink:NO];
        if (attributes == nil) {
            if (error != NULL) *error=[NSError errorWithDomain:NSPOSIXErrorDomain code:EIO userInfo:
                [NSDictionary dictionaryWithObject:[NSString stringWithFormat:@"Could not examine %@", standardPath] forKey:NSLocalizedDescriptionKey]];
            [self release]; return nil;
        }
        type = [attributes objectForKey:NSFileType];

        if ([type isEqualToString:NSFileTypeSymbolicLink] ||
            (![type isEqualToString:NSFileTypeDirectory] &&
             ![type isEqualToString:NSFileTypeRegular])) {
            [self release];
            return nil;
        }

        NSString *resolvedPath = [[standardPath stringByResolvingSymlinksInPath]
            stringByStandardizingPath];

        if (parent != nil) {
            NSString *workspaceRootPath = [parent workspaceRootPath];
            NSString *rootPrefix = [workspaceRootPath hasSuffix:@"/"]
                ? workspaceRootPath : [workspaceRootPath stringByAppendingString:@"/"];
            if (![resolvedPath isEqualToString:workspaceRootPath] &&
                ![resolvedPath hasPrefix:rootPrefix]) {
                [self release];
                return nil;
            }
        }

        _path = [resolvedPath copy];
        _name = [[_path lastPathComponent] copy];
        _parent = parent;
        _children = nil;
        _childrenLoaded = NO;
        _directory = [type isEqualToString:NSFileTypeDirectory];
        _package =
            (_directory && [self pathShouldBehaveAsPackage:_path]);
    }
    return self;
}

- (NSString *)workspaceRootPath
{
    PCProjectNode *node = self;
    while ([node parent] != nil)
        node = [node parent];
    return [node path];
}

- (NSString *)name
{
    return _name;
}

- (NSString *)path
{
    return _path;
}

- (NSString *)revalidatedPath
{
    NSString *expectedType=(_directory ? NSFileTypeDirectory : NSFileTypeRegular);
    return PCProjectNodeOwnedWorkspacePath(_path,[self workspaceRootPath],expectedType);
}

- (PCProjectNode *)parent
{
    return _parent;
}

- (BOOL)isDirectory
{
    return _directory;
}

- (BOOL)isPackage
{
    return _package;
}

- (BOOL)isExpandable
{
    return (_directory && !_package);
}

- (BOOL)pathShouldBehaveAsPackage:(NSString *)path
{
    NSString *extension =
        [[path pathExtension] lowercaseString];

    if ([extension length] == 0)
        return NO;

    static NSArray *packageExtensions = nil;

    if (packageExtensions == nil) {
        packageExtensions = [[NSArray alloc] initWithObjects:
            @"xcodeproj",
            @"xcworkspace",
            @"app",
            @"framework",
            @"bundle",
            @"plugin",
            @"prefpane",
            nil];
    }

    if ([extension isEqualToString:@"xcodeproj"]) {
        NSString *root = [self workspaceRootPath];
        return (PCProjectNodeOwnedWorkspacePath(path, root, NSFileTypeDirectory) != nil &&
            PCProjectNodeOwnedWorkspacePath([path stringByAppendingPathComponent:@"project.pbxproj"], root, NSFileTypeRegular) != nil);
    }
    return [packageExtensions containsObject:extension];
}

- (BOOL)shouldHideChildNamed:(NSString *)name
{
    return ([name isEqualToString:@".DS_Store"] ||
            [name isEqualToString:@".git"] ||
            [name isEqualToString:@".svn"] ||
            [name isEqualToString:@"CVS"] ||
            [name isEqualToString:@"build"] ||
            [name isEqualToString:@"DerivedData"]);
}

- (void)loadChildrenIfNeeded
{
    if (_childrenLoaded)
        return;

    if (![self isExpandable]) { _childrenLoaded=YES; return; }
    NSError *listError=nil;
    NSArray *names = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:_path error:&listError];
    if(names==nil) { [_childrenLoadError release]; _childrenLoadError=[[listError localizedDescription] copy]; return; }
    NSMutableArray *children=[NSMutableArray array];
    NSString *childFailure=nil;

    NSEnumerator *enumerator = [names objectEnumerator];
    NSString *name = nil;

    while ((name = [enumerator nextObject]) != nil) {
        if ([self shouldHideChildNamed:name])
            continue;

        NSString *childPath =
            [_path stringByAppendingPathComponent:name];

        NSError *childError=nil;
        PCProjectNode *child =
            [[[PCProjectNode alloc]
                initWithPath:childPath
                      parent:self error:&childError] autorelease];

        if (child != nil) [children addObject:child];
        /* A name that vanished between the listing and its examination (an editor's or build's temporary file) is
         * simply not there any more: nothing to report (owner, 15 Dec 2026). Other failures are still reported. */
        else if (childError != nil && childFailure == nil &&
                 !([[childError domain] isEqualToString:NSPOSIXErrorDomain] && [childError code] == ENOENT))
            childFailure=[childError localizedDescription];
    }

    [children sortUsingSelector:@selector(compareForNavigator:)];
    [_children release]; _children=[children mutableCopy]; _childrenLoaded=YES; [_childrenLoadError release]; _childrenLoadError=[childFailure copy];
}

- (NSString *)childrenLoadError { return _childrenLoadError; }
- (BOOL)childrenLoaded { return _childrenLoaded; }

- (NSUInteger)numberOfChildren
{
    [self loadChildrenIfNeeded];
    return [_children count];
}

- (PCProjectNode *)childAtIndex:(NSUInteger)index
{
    [self loadChildrenIfNeeded];

    if (index >= [_children count])
        return nil;

    return [_children objectAtIndex:index];
}

- (void)invalidateChildrenRecursively
{
    if (_children != nil) {
        NSEnumerator *enumerator = [_children objectEnumerator];
        PCProjectNode *child = nil;

        while ((child = [enumerator nextObject]) != nil)
            [child invalidateChildrenRecursively];
    }

    [_children release];
    _children = nil;
    _childrenLoaded = NO;
    [_childrenLoadError release]; _childrenLoadError=nil;
}

- (NSComparisonResult)compareForNavigator:(PCProjectNode *)other
{
    if ([self isExpandable] && ![other isExpandable])
        return NSOrderedAscending;

    if (![self isExpandable] && [other isExpandable])
        return NSOrderedDescending;

    return [[self name]
        localizedCaseInsensitiveCompare:[other name]];
}

- (void)dealloc
{
    [_name release];
    [_path release];
    [_children release];
    [_childrenLoadError release];
    [super dealloc];
}

@end
