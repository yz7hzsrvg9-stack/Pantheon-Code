#import "PCProjectSearchOperation.h"
#import "../Workspace/PCWorkspace.h"
#import "../BinaryLab/PCBoundedFileRead.h"
#include <sys/types.h>
#include <sys/stat.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

static BOOL PCSearchShouldSkipRelativePath(NSString *relativePath)
{
    NSArray *components = [relativePath pathComponents];
    NSEnumerator *enumerator = [components objectEnumerator];
    NSString *component = nil;

    while ((component = [enumerator nextObject]) != nil) {
        if ([component isEqualToString:@".git"] ||
            [component isEqualToString:@".svn"] ||
            [component isEqualToString:@"CVS"] ||
            [component isEqualToString:@"build"] ||
            [component isEqualToString:@"DerivedData"] ||
            [component isEqualToString:@"xcuserdata"]) {
            return YES;
        }
    }

    return NO;
}

static BOOL PCSearchLooksLikeTextPath(NSString *path)
{
    NSString *name = [[path lastPathComponent] lowercaseString];
    NSString *extension = [[path pathExtension] lowercaseString];

    if ([name isEqualToString:@"makefile"] ||
        [name isEqualToString:@"readme"] ||
        [name isEqualToString:@"license"] ||
        [name isEqualToString:@"gemfile"] ||
        [name isEqualToString:@"rakefile"]) {
        return YES;
    }

    if ([extension length] == 0)
        return YES;

    static NSArray *extensions = nil;

    if (extensions == nil) {
        extensions = [[NSArray alloc] initWithObjects:
            @"h", @"m", @"mm", @"c", @"cc", @"cpp", @"cxx", @"hpp",
            @"pch", @"py", @"rb", @"pl", @"php",
            @"sh", @"bash", @"zsh", @"command",
            @"txt", @"md", @"markdown",
            @"json", @"xml", @"plist", @"strings", @"pbxproj",
            @"html", @"htm", @"css", @"js",
            @"y", @"l", @"asm", @"s", @"sql", @"csv",
            nil];
    }

    return [extensions containsObject:extension];
}

static BOOL PCSearchIsIdentifierCharacter(unichar character)
{
    if (character == '_' || character == '$')
        return YES;

    return [[NSCharacterSet alphanumericCharacterSet]
        characterIsMember:character];
}

static BOOL PCSearchRangeHasWholeWordBoundaries(NSString *line,
                                                NSRange range)
{
    if (range.location == NSNotFound)
        return NO;

    if (range.location > 0) {
        unichar before =
            [line characterAtIndex:(range.location - 1)];

        if (PCSearchIsIdentifierCharacter(before))
            return NO;
    }

    NSUInteger afterIndex = NSMaxRange(range);

    if (afterIndex < [line length]) {
        unichar after = [line characterAtIndex:afterIndex];

        if (PCSearchIsIdentifierCharacter(after))
            return NO;
    }

    return YES;
}

static NSRange PCSearchRangeInLine(NSString *line,
                                   NSString *query,
                                   BOOL matchCase,
                                   BOOL wholeWord)
{
    NSStringCompareOptions options =
        (matchCase ? 0 : NSCaseInsensitiveSearch);

    NSRange remaining = NSMakeRange(0, [line length]);

    while (remaining.length > 0) {
        NSRange found =
            [line rangeOfString:query
                       options:options
                         range:remaining];

        if (found.location == NSNotFound)
            return found;

        if (!wholeWord ||
            PCSearchRangeHasWholeWordBoundaries(line, found)) {
            return found;
        }

        NSUInteger next =
            found.location + 1U;

        if (next >= [line length])
            break;

        remaining = NSMakeRange(next, [line length] - next);
    }

    return NSMakeRange(NSNotFound, 0);
}

@interface PCProjectSearchOperation (Private)
- (NSDictionary *)performSearch;
@end

@implementation PCProjectSearchOperation

- (id)initWithRootPath:(NSString *)rootPath
                 query:(NSString *)query
        maximumResults:(NSUInteger)maximumResults
      completionTarget:(id)completionTarget
              selector:(SEL)selector
{
    return [self initWithRootPath:rootPath
                           query:query
                  maximumResults:maximumResults
             overlayRelativePath:nil
                     overlayText:nil
                 overlayEncoding:NSUTF8StringEncoding
                       matchCase:NO
                       wholeWord:NO
                completionTarget:completionTarget
                        selector:selector];
}

- (id)initWithRootPath:(NSString *)rootPath
                 query:(NSString *)query
        maximumResults:(NSUInteger)maximumResults
   overlayRelativePath:(NSString *)overlayRelativePath
           overlayText:(NSString *)overlayText
             matchCase:(BOOL)matchCase
             wholeWord:(BOOL)wholeWord
      completionTarget:(id)completionTarget
              selector:(SEL)selector
{
    return [self initWithRootPath:rootPath query:query maximumResults:maximumResults overlayRelativePath:overlayRelativePath
        overlayText:overlayText overlayEncoding:NSUTF8StringEncoding matchCase:matchCase wholeWord:wholeWord
        completionTarget:completionTarget selector:selector];
}

- (id)initWithRootPath:(NSString *)rootPath
                 query:(NSString *)query
        maximumResults:(NSUInteger)maximumResults
   overlayRelativePath:(NSString *)overlayRelativePath
           overlayText:(NSString *)overlayText
       overlayEncoding:(NSStringEncoding)overlayEncoding
             matchCase:(BOOL)matchCase
             wholeWord:(BOOL)wholeWord
      completionTarget:(id)completionTarget
              selector:(SEL)selector
{
    self = [super init];

    if (self) {
        _rootPath =
            [[[[rootPath stringByStandardizingPath]
                stringByResolvingSymlinksInPath]
                stringByStandardizingPath] copy];

        _query = [query copy];

        _maximumResults =
            (maximumResults > 0 ? maximumResults : 250);

        _overlayRelativePath = [overlayRelativePath copy];
        if (overlayText != nil && [overlayText length] <= 2U * 1024U * 1024U) {
            NSData *overlayData = [overlayText dataUsingEncoding:overlayEncoding allowLossyConversion:NO];
            if (overlayData != nil && [overlayData length] <= 2U * 1024U * 1024U) _overlayText = [overlayText copy];
        }
        _matchCase = matchCase;
        _wholeWord = wholeWord;

        _completionTarget = [completionTarget retain];
        _completionSelector = selector;
    }

    return self;
}

- (void)main
{
    NSAutoreleasePool *pool =
        [[NSAutoreleasePool alloc] init];

    if ([self isCancelled]) {
        [pool drain];
        return;
    }

    NSDictionary *result =
        [[self performSearch] retain];

    if (![self isCancelled]) {
        [self performSelectorOnMainThread:@selector(deliverResult:)
                             withObject:result
                          waitUntilDone:NO];
    }

    [result release];
    [pool drain];
}

- (void)deliverResult:(NSDictionary *)result
{
    id target=nil; SEL selector=NULL;
    @synchronized(self) {
        if (![self isCancelled]) { target=[_completionTarget retain]; selector=_completionSelector; }
        [_completionTarget release]; _completionTarget=nil;
    }
    if (target==nil || selector==NULL) { [target release]; return; }
    NSDictionary *envelope=[NSDictionary dictionaryWithObjectsAndKeys:self,@"operation",_rootPath,@"workspace_root",result,@"result",nil];
    [target performSelector:selector withObject:envelope];
    [target release];
}

- (void)cancel
{
    [super cancel];
    @synchronized(self) { [_completionTarget release]; _completionTarget=nil; }
}

- (NSDictionary *)performSearch
{
    NSMutableArray *matches =
        [NSMutableArray array];

    if ([_rootPath length] == 0 ||
        [_query length] == 0) {
        return [NSDictionary dictionaryWithObjectsAndKeys:
            (_query != nil ? _query : @""), @"query",
            matches, @"matches",
            [NSNumber numberWithBool:NO], @"truncated",
            [NSNumber numberWithBool:_matchCase], @"matchCase",
            [NSNumber numberWithBool:_wholeWord], @"wholeWord",
            @"Search requires a workspace and query.", @"error",
            nil];
    }

    NSDirectoryEnumerator *enumerator =
        [[NSFileManager defaultManager]
            enumeratorAtPath:_rootPath];

    NSString *enumerationError=(enumerator==nil ? @"Pantheon Code could not enumerate the workspace." : nil);

    BOOL truncated = NO;
    BOOL overlayVisited = NO, enumerationDone = (enumerator==nil);
    NSString *relativePath = nil;
    /* Rev5 P-02: files the search could have searched but did not (too large, not a regular file, unreadable, binary, undecodable).
     * They are counted and returned so that "no matches" is never presented as a complete answer when files were skipped. */
    NSUInteger skippedFiles = 0;

    NSString *rootPrefix = ([_rootPath hasSuffix:@"/"] ? _rootPath : [_rootPath stringByAppendingString:@"/"]);

    while (![self isCancelled]) {
        BOOL fallback=NO, isOverlay;
        relativePath = (!enumerationDone ? [enumerator nextObject] : nil);
        if (relativePath==nil) {
            enumerationDone=YES;
            if (!overlayVisited && _overlayRelativePath!=nil) { relativePath=_overlayRelativePath; fallback=YES; }
            else break;
        }
        isOverlay=(_overlayRelativePath!=nil && [relativePath isEqualToString:_overlayRelativePath]);
        if (isOverlay) overlayVisited=YES;
        if (PCSearchShouldSkipRelativePath(relativePath)) {
            if (!fallback) [enumerator skipDescendents];
            continue;
        }

        NSString *fullPath =
            [_rootPath stringByAppendingPathComponent:relativePath];

        if (!PCSearchLooksLikeTextPath(fullPath))
            continue;

        NSString *canonical =
            [[[fullPath stringByStandardizingPath]
                stringByResolvingSymlinksInPath]
                stringByStandardizingPath];

        if (![canonical hasPrefix:rootPrefix])
            continue;
        if (isOverlay) {
            NSString *ancestor=[fullPath stringByStandardizingPath];
            struct stat ancestorStat;
            BOOL confined=NO;
            while ([ancestor length] > 0U) {
                if (lstat([ancestor fileSystemRepresentation],&ancestorStat)==0) {
                    char resolvedPath[PATH_MAX];
                    if (realpath([ancestor fileSystemRepresentation],resolvedPath)!=NULL) {
                        NSString *resolved=[[[NSFileManager defaultManager] stringWithFileSystemRepresentation:resolvedPath length:strlen(resolvedPath)] stringByStandardizingPath];
                        confined=([resolved isEqual:_rootPath] || [resolved hasPrefix:rootPrefix]);
                    }
                    break;
                }
                if (errno!=ENOENT) break;
                NSString *parent=[ancestor stringByDeletingLastPathComponent];
                if ([parent isEqual:ancestor]) break;
                ancestor=parent;
            }
            if (!confined) continue;
        }

        NSString *text = nil;

        /*
         * Find in Project is a user-facing editor search, so the visible
         * unsaved source buffer must win for the one currently edited file.
         * Agent/build operations still use disk as their authority.
         */
        if (isOverlay) {
            if (_overlayText == nil) {
                skippedFiles++;
                continue;
            }

            text = _overlayText;
        }
        else {
            BOOL isDirectory = NO;
            if (![[NSFileManager defaultManager] fileExistsAtPath:fullPath isDirectory:&isDirectory]) { skippedFiles++; continue; }
            if (isDirectory) continue;
            /* Rev5 P-01: only a regular file is read.  A FIFO (or device, socket) inside the workspace blocks
             * dataWithContentsOfFile: forever and would hang the search.  canonical is already symlink-resolved. */
            struct stat fileStatus;
            if (lstat([canonical fileSystemRepresentation], &fileStatus) != 0 ||
                !S_ISREG(fileStatus.st_mode)) {
                skippedFiles++;
                continue;
            }

            NSDictionary *attributes =
                [[NSFileManager defaultManager]
                    attributesOfItemAtPath:canonical
                                     error:NULL];

            if (attributes == nil) { skippedFiles++; continue; }
            unsigned long long size =
                [[attributes objectForKey:NSFileSize]
                    unsignedLongLongValue];

            if (size > (2ULL * 1024ULL * 1024ULL)) {
                skippedFiles++;
                continue;
            }

            NSData *data = PCBFRReadData(canonical, 0ULL, 0ULL, 2ULL * 1024ULL * 1024ULL, NO, NULL, NULL, NULL);

            if (data == nil) {
                skippedFiles++;
                continue;
            }

            text = [PCWorkspace sourceStringFromData:data encoding:NULL];

            if (text == nil || [text rangeOfCharacterFromSet:[NSCharacterSet characterSetWithRange:NSMakeRange(0U, 1U)]].location != NSNotFound) {
                skippedFiles++;
                continue;
            }
        }

        NSUInteger lineIndex = 0U, location = 0U;
        while (![self isCancelled] && location < [text length]) {
            NSUInteger lineStart, lineEnd, contentsEnd;
            NSString *line;
            [text getLineStart:&lineStart end:&lineEnd contentsEnd:&contentsEnd forRange:NSMakeRange(location, 0U)];
            line = [text substringWithRange:NSMakeRange(lineStart, contentsEnd-lineStart)];
            location = lineEnd;
            lineIndex++;

            NSRange found =
                PCSearchRangeInLine(line,
                                    _query,
                                    _matchCase,
                                    _wholeWord);

            if (found.location == NSNotFound)
                continue;

            NSString *displayLine = line;

            if ([displayLine length] > 500U) {
                NSUInteger length=[line length], center=found.location + found.length/2U;
                NSUInteger start=(center>250U ? center-250U : 0U), end, windowStart, windowEnd;
                NSRange boundary;
                if (start>length-500U) start=length-500U;
                end=start+500U; windowStart=start; windowEnd=end;
                if (start>0U) {
                    boundary=[line rangeOfComposedCharacterSequenceAtIndex:start];
                    if (boundary.location<start) start=NSMaxRange(boundary);
                }
                if (end<length) {
                    boundary=[line rangeOfComposedCharacterSequenceAtIndex:end];
                    if (boundary.location<end) end=boundary.location;
                }
                if (start>=end || start>MAX(windowStart,found.location) || end<MIN(windowEnd,NSMaxRange(found))) {
                    start=windowStart; end=windowEnd;
                    if (start>0U && [line characterAtIndex:start]>=0xDC00 && [line characterAtIndex:start]<=0xDFFF &&
                        [line characterAtIndex:start-1U]>=0xD800 && [line characterAtIndex:start-1U]<=0xDBFF) start++;
                    if (end<length && [line characterAtIndex:end]>=0xDC00 && [line characterAtIndex:end]<=0xDFFF &&
                        [line characterAtIndex:end-1U]>=0xD800 && [line characterAtIndex:end-1U]<=0xDBFF) end--;
                }
                displayLine=[NSString stringWithFormat:@"%@%@%@",(start>0U ? @"…" : @""),
                    [line substringWithRange:NSMakeRange(start,end-start)],(end<length ? @"…" : @"")];
            }

            [matches addObject:
                [NSDictionary dictionaryWithObjectsAndKeys:
                    relativePath, @"path",
                    [NSNumber numberWithUnsignedInteger:lineIndex],
                        @"line",
                    [NSNumber numberWithUnsignedInteger:(found.location + 1)],
                        @"column",
                    displayLine, @"text",
                    nil]];

            if ([matches count] >= _maximumResults) {
                truncated = YES;
                break;
            }
        }

        if (truncated)
            break;
    }

    NSMutableDictionary *result=[NSMutableDictionary dictionaryWithObjectsAndKeys:
        _query, @"query",
        matches, @"matches",
        [NSNumber numberWithBool:truncated], @"truncated",
        [NSNumber numberWithUnsignedInteger:skippedFiles], @"skippedFileCount",
        [NSNumber numberWithBool:_matchCase], @"matchCase",
        [NSNumber numberWithBool:_wholeWord], @"wholeWord",
        nil];
    if (enumerationError!=nil) [result setObject:enumerationError forKey:@"error"];
    return result;
}

- (void)dealloc
{
    [_rootPath release];
    [_query release];
    [_overlayRelativePath release];
    [_overlayText release];
    [_completionTarget release];

    [super dealloc];
}

@end
