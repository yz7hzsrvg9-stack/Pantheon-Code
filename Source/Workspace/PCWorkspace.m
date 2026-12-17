#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#elif defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE 1
#endif
#import "PCWorkspace.h"
#import "../Project/PCBuildSystemDiscovery.h"
#import <CommonCrypto/CommonDigest.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <unistd.h>
#include <stdio.h>
#include <fnmatch.h>
#include <dirent.h>
#include <time.h>
#include "PCTextStreamCore.h"   /* IR1 T-01/T-02/T-05: bounded streaming text core, fixed reference corpora */

@interface PCBuildSystemDiscovery (PCWorkspaceDiscoveryPrivate)
+ (NSString *)ownedRegularFileAtWorkspaceRoot:(NSString *)workspaceRoot relativePath:(NSString *)relativePath;
@end

/* IR1 T-01: files above this size are searched by bounded streaming (no context lines); above the hard ceiling they are
 * skipped and REPORTED (reason SIZE).  read_file_range streams files above PCWorkspaceInMemoryRangeBytes. */
static const unsigned long long PCWorkspaceInMemorySearchBytes = 2ULL * 1024ULL * 1024ULL;
static const unsigned long long PCWorkspaceStreamSearchCeiling = 256ULL * 1024ULL * 1024ULL;
static const unsigned long long PCWorkspaceInMemoryRangeBytes = PC_TS_RANGE_STREAM_THRESHOLD;
static const size_t PCWorkspaceStreamRangeMaxBytes = 256U * 1024U;
static const unsigned int PCWorkspaceSkipExampleLimit = 8U;

/* GCC 4.0 requires the static helper prototype before its first use. */
static NSString *PCWorkspaceCorpusDisplayPath(NSString *corpus, NSString *corpusRoot, NSString *canonical);

static NSString *PCWorkspaceSHA256ForDigest(const unsigned char digest[CC_SHA256_DIGEST_LENGTH])
{
    char hex[(CC_SHA256_DIGEST_LENGTH * 2) + 1];
    unsigned int i;
    for (i = 0U; i < CC_SHA256_DIGEST_LENGTH; i++)
        sprintf(hex + (i * 2U), "%02x", digest[i]);
    hex[CC_SHA256_DIGEST_LENGTH * 2U] = '\0';
    return [NSString stringWithUTF8String:hex];
}

static int PCDiscoveryUnderlyingErrno(NSError *error)
{
    NSError *current=error;
    for (unsigned int i=0U;current!=nil && i<8U;i++) {
        if ([[current domain] isEqual:NSPOSIXErrorDomain]) return (int)[current code];
        id underlying=[[current userInfo] objectForKey:NSUnderlyingErrorKey];
        current=([underlying isKindOfClass:[NSError class]] ? underlying : nil);
    }
    return 0;
}

typedef enum { PCReadStageUnknown=0, PCReadStageStat, PCReadStageKind, PCReadStageOpen, PCReadStageIO, PCReadStageChanged, PCReadStageCapacity } PCWorkspaceReadStage;
static PCWorkspaceReadCause PCWorkspaceCauseForStage(PCWorkspaceReadStage stage, int savedErrno)
{
    if (stage==PCReadStageKind || (stage==PCReadStageStat && (savedErrno==ENOENT || savedErrno==ENOTDIR))) return PCWorkspaceReadInput;
    if ((stage==PCReadStageOpen || stage==PCReadStageStat || stage==PCReadStageIO) && (savedErrno==EACCES || savedErrno==EPERM)) return PCWorkspaceReadEnvironment;
    if (stage==PCReadStageIO || (stage==PCReadStageStat && savedErrno==EIO)) return PCWorkspaceReadHost;
    if (stage==PCReadStageCapacity) return PCWorkspaceReadHostCapacity;
    return PCWorkspaceReadUnknown;
}

static PCWorkspaceReadCause PCWorkspaceDirectoryFailure(int e, BOOL selected)
{
    if(e==EACCES || e==EPERM) return PCWorkspaceReadEnvironment;
    if(e==ENOENT || e==ENOTDIR) return (selected ? PCWorkspaceReadInput : PCWorkspaceReadUnknown);
    return PCWorkspaceReadHost;
}

static NSData *PCWorkspaceReadBoundRegularFile(NSString *path,
                                                NSUInteger captureLimit,
                                                unsigned long long maximumFileBytes,
                                                unsigned long long *fileSize,
                                                NSString **sourceHash,
                                                BOOL *limitExceeded,
                                                PCWorkspaceReadStage *stage, int *failureErrno, struct stat *identity,
                                                BOOL prefixOnly)
{
    struct stat before, opened, after, named;
    int descriptor;
    NSMutableData *captured;
    unsigned long long targetBytes, scanBytes, totalRead = 0ULL;
    NSUInteger captureTarget;
    unsigned char buffer[64U * 1024U];
    CC_SHA256_CTX shaContext;
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    BOOL shouldHash = (sourceHash != NULL);

    if (limitExceeded != NULL) *limitExceeded = NO;
    if (fileSize != NULL) *fileSize = 0ULL;
    if (sourceHash != NULL) *sourceHash = nil;
    if (stage != NULL) *stage=PCReadStageUnknown;
    if (failureErrno != NULL) *failureErrno=0;
    if (![path isKindOfClass:[NSString class]] || [path length] == 0U) return nil;
    if (lstat([path fileSystemRepresentation], &before) != 0) { if(stage)*stage=PCReadStageStat; if(failureErrno)*failureErrno=errno; return nil; }
    if (!S_ISREG(before.st_mode)) { if(stage)*stage=PCReadStageKind; if(failureErrno && S_ISDIR(before.st_mode))*failureErrno=EISDIR; return nil; }
    descriptor = open([path fileSystemRepresentation], O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (descriptor < 0) { if(stage)*stage=PCReadStageOpen; if(failureErrno)*failureErrno=errno; return nil; }
    if (fstat(descriptor, &opened) != 0) { if(stage)*stage=PCReadStageIO; if(failureErrno)*failureErrno=errno; (void)close(descriptor); return nil; }
    if (!S_ISREG(opened.st_mode) || before.st_dev != opened.st_dev || before.st_ino != opened.st_ino || before.st_size != opened.st_size || opened.st_size < 0) {
        if(stage)*stage=PCReadStageChanged;
        (void)close(descriptor);
        return nil;
    }
    targetBytes = (unsigned long long)opened.st_size;
    if (maximumFileBytes > 0ULL && targetBytes > maximumFileBytes) {
        if (limitExceeded != NULL) *limitExceeded = YES;
        if (stage != NULL) *stage=PCReadStageCapacity;
        (void)close(descriptor);
        return nil;
    }
    if (captureLimit == 0U) {
        if (targetBytes > (unsigned long long)NSUIntegerMax) {
            if (stage != NULL) *stage=PCReadStageCapacity;
            (void)close(descriptor);
            return nil;
        }
        captureTarget = (NSUInteger)targetBytes;
    } else {
        captureTarget = (targetBytes < (unsigned long long)captureLimit ?
            (NSUInteger)targetBytes : captureLimit);
    }
    scanBytes=(prefixOnly && !shouldHash ? (unsigned long long)captureTarget : targetBytes);
    captured = [NSMutableData dataWithCapacity:captureTarget];
    if (shouldHash) CC_SHA256_Init(&shaContext);
    while (totalRead < scanBytes) {
        size_t wanted = sizeof(buffer);
        unsigned long long remaining = scanBytes - totalRead;
        if (remaining < (unsigned long long)wanted) wanted = (size_t)remaining;
        ssize_t count = read(descriptor, buffer, wanted);
        if (count > 0) {
            NSUInteger alreadyCaptured = [captured length];
            NSUInteger appendCount = 0U;
            if (shouldHash) CC_SHA256_Update(&shaContext, buffer, (CC_LONG)count);
            if (alreadyCaptured < captureTarget) {
                NSUInteger remainingCapture = captureTarget - alreadyCaptured;
                appendCount = ((NSUInteger)count < remainingCapture ? (NSUInteger)count : remainingCapture);
                if (appendCount > 0U) [captured appendBytes:buffer length:appendCount];
            }
            totalRead += (unsigned long long)count;
            continue;
        }
        if (count == 0) break;
        if (errno == EINTR) continue;
        if(stage)*stage=PCReadStageIO; if(failureErrno)*failureErrno=errno;
        (void)close(descriptor);
        return nil;
    }
    if (fstat(descriptor, &after) != 0) { if(stage)*stage=PCReadStageIO; if(failureErrno)*failureErrno=errno; (void)close(descriptor); return nil; }
    if (!S_ISREG(after.st_mode) || opened.st_dev != after.st_dev || opened.st_ino != after.st_ino ||
        opened.st_size != after.st_size || totalRead != scanBytes) {
        if(stage)*stage=PCReadStageChanged;
        (void)close(descriptor);
        return nil;
    }
    if (lstat([path fileSystemRepresentation], &named) != 0 || !S_ISREG(named.st_mode) ||
        named.st_dev != after.st_dev || named.st_ino != after.st_ino || named.st_size != after.st_size ||
        named.st_mtime != after.st_mtime || named.st_ctime != after.st_ctime) {
        if(stage)*stage=PCReadStageChanged;
        (void)close(descriptor);
        return nil;
    }
    if (prefixOnly && (opened.st_mtimespec.tv_sec!=after.st_mtimespec.tv_sec || opened.st_mtimespec.tv_nsec!=after.st_mtimespec.tv_nsec ||
        opened.st_ctimespec.tv_sec!=after.st_ctimespec.tv_sec || opened.st_ctimespec.tv_nsec!=after.st_ctimespec.tv_nsec ||
        named.st_mtimespec.tv_nsec!=after.st_mtimespec.tv_nsec || named.st_ctimespec.tv_nsec!=after.st_ctimespec.tv_nsec)) {
        if(stage)*stage=PCReadStageChanged; (void)close(descriptor); return nil;
    }
    if (close(descriptor)!=0 && prefixOnly) { if(stage)*stage=PCReadStageIO; if(failureErrno)*failureErrno=errno; return nil; }
    if (shouldHash) CC_SHA256_Final(digest, &shaContext);
    if (fileSize != NULL) *fileSize = targetBytes;
    if (sourceHash != NULL) *sourceHash = PCWorkspaceSHA256ForDigest(digest);
    if (identity != NULL) *identity=after;
    return [NSData dataWithData:captured];
}

static BOOL PCWorkspaceShouldSkipRelativePath(NSString *relativePath)
{
    if (relativePath == nil) return NO;

    NSArray *components = [relativePath pathComponents];
    NSEnumerator *enumerator = [components objectEnumerator];
    NSString *component = nil;

    while ((component = [enumerator nextObject]) != nil) {
        if ([component isEqualToString:@".git"] ||
            [component isEqualToString:@".svn"] ||
            [component isEqualToString:@"build"] ||
            [component isEqualToString:@"DerivedData"] ||
            [component isEqualToString:@"xcuserdata"]) {
            return YES;
        }
    }

    return NO;
}

static BOOL PCWorkspaceLooksLikeTextPath(NSString *path)
{
    NSString *name = [[path lastPathComponent] lowercaseString];
    NSString *ext = [[path pathExtension] lowercaseString];

    if ([name isEqualToString:@"makefile"] ||
        [name isEqualToString:@"readme"] ||
        [name isEqualToString:@"license"] ||
        [name isEqualToString:@"gemfile"] ||
        [name isEqualToString:@"rakefile"]) {
        return YES;
    }

    if ([ext length] == 0) return YES;

    static NSSet *textExtensions = nil;
    if (textExtensions == nil) {
        textExtensions = [[NSSet alloc] initWithObjects:
            @"h", @"m", @"mm", @"c", @"cc", @"cpp", @"cxx", @"hpp",
            @"pch", @"swift", @"java", @"py", @"rb", @"pl", @"php",
            @"sh", @"bash", @"zsh", @"command",
            @"txt", @"md", @"markdown", @"rtf",
            @"json", @"xml", @"plist", @"strings", @"pbxproj",
            @"html", @"htm", @"css", @"js", @"ts",
            @"y", @"l", @"asm", @"s", @"sql", @"csv",
            /* IR1 T-01: logs, crash/panic reports, build configuration, autotools and patches */
            @"log", @"crash", @"panic", @"xcconfig", @"in", @"am", @"ac", @"mk", @"inc",
            @"diff", @"patch", @"conf", @"cfg", @"exp",
            nil];
    }

    return [textExtensions containsObject:ext];
}


static BOOL PCWorkspaceSearchLineRange(NSString *text,
                                       NSUInteger location,
                                       NSRange *contentRange,
                                       NSUInteger *nextLocation);
@implementation PCWorkspace (LineNumbers)
+ (NSArray *)linesOfText:(NSString *)text
{
    NSMutableArray *lines = [NSMutableArray array];
    NSUInteger cursor = 0U, next = 0U;
    NSRange lineRange;
    while (PCWorkspaceSearchLineRange(text, cursor, &lineRange, &next)) {
        [lines addObject:[text substringWithRange:lineRange]];
        cursor = next;
    }
    if ([text length] == 0U || ([text length] > 0U && [[NSCharacterSet newlineCharacterSet] characterIsMember:[text characterAtIndex:[text length]-1U]]))
        [lines addObject:@""];
    return lines;
}
@end

static BOOL PCWorkspaceSearchLineRange(NSString *text,
                                       NSUInteger location,
                                       NSRange *contentRange,
                                       NSUInteger *nextLocation)
{
    NSUInteger length;
    NSUInteger lineStart;
    NSUInteger lineEnd;
    NSUInteger contentsEnd;

    if (text == nil) return NO;
    length = [text length];
    if (location >= length) return NO;

    lineStart = 0;
    lineEnd = 0;
    contentsEnd = 0;
    [text getLineStart:&lineStart
                   end:&lineEnd
           contentsEnd:&contentsEnd
              forRange:NSMakeRange(location, 0)];

    if (lineEnd <= location)
        lineEnd = MIN(length, location + 1);
    if (contentsEnd < lineStart)
        contentsEnd = lineStart;

    if (contentRange != NULL)
        *contentRange = NSMakeRange(lineStart, contentsEnd - lineStart);
    if (nextLocation != NULL)
        *nextLocation = lineEnd;
    return YES;
}

static void PCWorkspaceAppendSearchContextLine(NSMutableString *context,
                                                NSString *text,
                                                NSRange contentRange,
                                                unsigned int lineNumber)
{
    NSString *line;

    line = [text substringWithRange:contentRange];
    if ([line length] > 700)
        /* G5C16 O7: cut on a composed-character boundary, never inside a surrogate pair. */
        line = [[line substringToIndex:[line rangeOfComposedCharacterSequenceAtIndex:700].location] stringByAppendingString:@"…"];

    [context appendFormat:@"%u: %@\n", lineNumber, line];
}

@interface PCWorkspace (Private)
- (NSString *)canonicalPathForRelativePath:(NSString *)relativePath
                                      error:(NSString **)errorMessage;
- (NSString *)relativePathForCanonicalPath:(NSString *)canonicalPath;
- (NSString *)textFromData:(NSData *)data;
- (BOOL)dataLooksBinary:(NSData *)data;
- (BOOL)appendSearchMatchesForCanonicalPath:(NSString *)path
                                 displayPath:(NSString *)displayPath
                                       query:(NSString *)query
                                  maxResults:(unsigned int)maxResults
                                        skip:(unsigned int *)skipRemaining
                                     matches:(NSMutableArray *)matches
                                   truncated:(BOOL *)truncated;
- (NSString *)resolvedSearchRootForCorpus:(NSString *)corpus
                             relativePath:(NSString *)relativePath
                              corpusRoot:(NSString **)corpusRootOut
                                   error:(NSString **)errorMessage cause:(PCWorkspaceReadCause *)cause;
@end

/* IR1 T-01: one streamed-search collector (bounded: only returned matches are kept). */
typedef struct {
    NSMutableArray *matches;
    NSString *displayPath;
    unsigned int *skip;
    unsigned int maxResults;
    BOOL *truncated;
} PCWorkspaceStreamCollector;

static int PCWorkspaceStreamMatch(void *user, unsigned long line, const char *text, size_t len, int textTruncated)
{
    PCWorkspaceStreamCollector *c = (PCWorkspaceStreamCollector *)user;
    NSString *display;
    if (c->skip != NULL && *(c->skip) > 0U) { (*(c->skip))--; return 1; }
    display = [[[NSString alloc] initWithBytes:text length:len encoding:NSUTF8StringEncoding] autorelease];
    if (display == nil) display = [[[NSString alloc] initWithBytes:text length:len encoding:NSISOLatin1StringEncoding] autorelease];
    if (display == nil) display = @"";
    if (textTruncated) display = [display stringByAppendingString:@"\u2026"];
    [c->matches addObject:[NSDictionary dictionaryWithObjectsAndKeys:
        c->displayPath, @"path",
        [NSNumber numberWithUnsignedLong:line], @"line",
        display, @"text",
        [NSNumber numberWithUnsignedLong:line], @"context_start_line",
        [NSNumber numberWithUnsignedLong:line], @"context_end_line",
        [NSString stringWithFormat:@"%lu: %@\n", line, display], @"context",
        [NSNumber numberWithBool:YES], @"streamed",
        nil]];
    if ([c->matches count] >= c->maxResults) { if (c->truncated != NULL) *(c->truncated) = YES; return 0; }
    return 1;
}

static void PCWorkspaceCountSkip(NSMutableDictionary *counts, NSMutableArray *examples, NSString *reason, NSString *displayPath)
{
    NSNumber *n = [counts objectForKey:reason];
    [counts setObject:[NSNumber numberWithUnsignedInt:(n != nil ? [n unsignedIntValue] : 0U) + 1U] forKey:reason];
    if ([examples count] < PCWorkspaceSkipExampleLimit && displayPath != nil)
        [examples addObject:[NSDictionary dictionaryWithObjectsAndKeys:displayPath, @"path", reason, @"reason", nil]];
}

static BOOL PCWorkspaceIsCompressedPath(NSString *path)
{
    NSString *ext = [[path pathExtension] lowercaseString];
    return [ext isEqualToString:@"gz"] || [ext isEqualToString:@"z"] || [ext isEqualToString:@"bz2"] || [ext isEqualToString:@"zip"];
}

/* Rev5 closure S5 (W1-19-021): the decodings to try, in order.  UTF-16 is tried only when the bytes begin with a UTF-16 byte-order
 * mark: without one, NSUnicodeStringEncoding / UTF-16LE accept almost any even-length byte string, so an even-length Latin-1 or
 * MacRoman file was decoded as UTF-16 garbage (and saved back as UTF-16).  BOM-less UTF-16 of ASCII text decodes as UTF-8 with
 * NULs and is refused as binary-looking, exactly as before. */
static NSUInteger PCWorkspaceCandidateEncodings(const unsigned char *bytes, NSUInteger length,
                                                     NSStringEncoding *out, NSUInteger capacity)
{
    NSUInteger n = 0U;
    BOOL bom = (bytes != NULL && length >= 2U &&
                ((bytes[0] == 0xFFU && bytes[1] == 0xFEU) || (bytes[0] == 0xFEU && bytes[1] == 0xFFU)));
    if (capacity < 6U) return 0U;
    if (!bom) out[n++] = NSUTF8StringEncoding;   /* FF FE / FE FF are never valid UTF-8 */
    if (bom) {
        out[n++] = NSUnicodeStringEncoding;
        out[n++] = NSUTF16LittleEndianStringEncoding;
        out[n++] = NSUTF16BigEndianStringEncoding;
    }
    out[n++] = NSMacOSRomanStringEncoding;
    out[n++] = NSISOLatin1StringEncoding;
    return n;
}

static NSString *PCWorkspaceStringFromData(
    NSData *data,
    NSStringEncoding *usedEncoding)
{
    NSStringEncoding encodings[6];
    NSUInteger count, index;
    if (data == nil) return nil;
    count = PCWorkspaceCandidateEncodings((const unsigned char *)[data bytes], [data length], encodings, 6U);
    for (index = 0U; index < count; index++) {
        NSString *value = [[[NSString alloc] initWithData:data encoding:encodings[index]] autorelease];
        if (value != nil) {
            if (usedEncoding != NULL) *usedEncoding = encodings[index];
            return value;
        }
    }
    return nil;
}

static BOOL PCWorkspaceNextSearchCursor(unsigned int skip, NSUInteger count, unsigned int *next)
{
    if (count > (NSUInteger)(0xFFFFFFFFU - skip)) return NO;
    *next = skip + (unsigned int)count;
    return YES;
}

@implementation PCWorkspace

+ (NSString *)sourceStringFromData:(NSData *)data encoding:(NSStringEncoding *)encoding
{
    return PCWorkspaceStringFromData(data, encoding);
}


- (id)initWithRootPath:(NSString *)path error:(NSError **)error
{
    self = [super init];
    if (!self) return nil;

    NSString *standard = [[path stringByStandardizingPath] stringByResolvingSymlinksInPath];
    BOOL isDirectory = NO;
    if (![[NSFileManager defaultManager] fileExistsAtPath:standard isDirectory:&isDirectory] || !isDirectory) {
        if (error) {
            NSDictionary *info = [NSDictionary dictionaryWithObject:@"The selected workspace must be a directory."
                                                             forKey:NSLocalizedDescriptionKey];
            *error = [NSError errorWithDomain:@"PantheonCode.Workspace" code:1 userInfo:info];
        }
        [self release];
        return nil;
    }

    _rootPath = [standard copy];
    _displayName = [[standard lastPathComponent] copy];
    return self;
}

- (NSString *)rootPath
{
    return _rootPath;
}

- (NSString *)displayName
{
    return _displayName;
}

- (NSArray *)relativeFileManifestWithError:(NSString **)error cause:(PCWorkspaceReadCause *)cause
{
    if(error)*error=nil; if(cause)*cause=PCWorkspaceReadUnknown;
    NSMutableArray *items=[NSMutableArray array], *pending=[NSMutableArray arrayWithObject:[NSDictionary dictionaryWithObject:@"" forKey:@"path"]];
    while ([pending count]>0U) {
        NSDictionary *queued=[[[pending lastObject] retain] autorelease]; [pending removeLastObject]; NSString *relative=[queued objectForKey:@"path"];
        NSString *directory=([relative length] ? [_rootPath stringByAppendingPathComponent:relative] : _rootPath);
        struct stat before,after;
        if(lstat([directory fileSystemRepresentation],&before)!=0 || !S_ISDIR(before.st_mode)) { int e=errno; if(cause)*cause=PCWorkspaceDirectoryFailure(e,[relative length]==0U); if(error)*error=[NSString stringWithFormat:@"Cannot examine directory %@ (%s)",directory,strerror(e)]; return nil; }
        if ([queued objectForKey:@"dev"]!=nil && (before.st_dev!=(dev_t)[[queued objectForKey:@"dev"] unsignedLongLongValue] || before.st_ino!=(ino_t)[[queued objectForKey:@"ino"] unsignedLongLongValue])) { if(error)*error=[NSString stringWithFormat:@"Directory changed before listing: %@",directory]; return nil; }
        time_t listingStarted=time(NULL);
        NSError *readError=nil; NSArray *names=[[NSFileManager defaultManager] contentsOfDirectoryAtPath:directory error:&readError];
        if(names==nil) { int e=PCDiscoveryUnderlyingErrno(readError); if(cause)*cause=PCWorkspaceDirectoryFailure(e,NO); if(error)*error=[NSString stringWithFormat:@"Cannot list directory %@: %@",directory,([readError localizedDescription] ?: @"unknown")]; return nil; }
        if (listingStarted==(time_t)-1) { if(error)*error=[NSString stringWithFormat:@"Directory changed during listing: %@",directory]; return nil; }
        if (before.st_mtimespec.tv_sec>=listingStarted || before.st_ctimespec.tv_sec>=listingStarted) {
            time_t now=time(NULL);
            while (now!=(time_t)-1 && now==listingStarted) { usleep(10000U); now=time(NULL); }
            if (now==(time_t)-1 || now<listingStarted) { if(error)*error=[NSString stringWithFormat:@"Directory changed during listing: %@",directory]; return nil; }
            readError=nil; NSArray *again=[[NSFileManager defaultManager] contentsOfDirectoryAtPath:directory error:&readError];
            if(again==nil) { int e=PCDiscoveryUnderlyingErrno(readError); if(cause)*cause=PCWorkspaceDirectoryFailure(e,NO); if(error)*error=[NSString stringWithFormat:@"Cannot list directory %@: %@",directory,([readError localizedDescription] ?: @"unknown")]; return nil; }
            if (![[names sortedArrayUsingSelector:@selector(compare:)] isEqual:[again sortedArrayUsingSelector:@selector(compare:)]]) { if(error)*error=[NSString stringWithFormat:@"Directory changed during listing: %@",directory]; return nil; }
        }
        for (NSString *name in names) {
            NSString *child=([relative length] ? [relative stringByAppendingPathComponent:name] : name);
            if(PCWorkspaceShouldSkipRelativePath(child)) continue;
            NSString *full=[_rootPath stringByAppendingPathComponent:child]; struct stat st;
            if(lstat([full fileSystemRepresentation],&st)!=0) { int e=errno; if(cause)*cause=PCWorkspaceDirectoryFailure(e,NO); if(error)*error=[NSString stringWithFormat:@"Cannot examine %@ (%s)",full,strerror(e)]; return nil; }
            [items addObject:child]; if(S_ISDIR(st.st_mode)) [pending addObject:[NSDictionary dictionaryWithObjectsAndKeys:child,@"path",[NSNumber numberWithUnsignedLongLong:st.st_dev],@"dev",[NSNumber numberWithUnsignedLongLong:st.st_ino],@"ino",nil]];
        }
        if(lstat([directory fileSystemRepresentation],&after)!=0 || !S_ISDIR(after.st_mode) || before.st_dev!=after.st_dev || before.st_ino!=after.st_ino || before.st_mtimespec.tv_sec!=after.st_mtimespec.tv_sec || before.st_mtimespec.tv_nsec!=after.st_mtimespec.tv_nsec || before.st_ctimespec.tv_sec!=after.st_ctimespec.tv_sec || before.st_ctimespec.tv_nsec!=after.st_ctimespec.tv_nsec) { if(error)*error=[NSString stringWithFormat:@"Directory changed during listing: %@",directory]; return nil; }
    }
    [items sortUsingSelector:@selector(localizedCaseInsensitiveCompare:)]; return items;
}

- (NSString *)firstXcodeProjectPath
{
    return [PCBuildSystemDiscovery preferredXcodeProjectAtWorkspaceRoot:_rootPath error:NULL cause:NULL];
}

- (BOOL)containsCanonicalPath:(NSString *)path
{
    if (path == nil) return NO;

    NSString *canonicalRoot = [[_rootPath stringByStandardizingPath] stringByResolvingSymlinksInPath];
    NSString *canonicalPath = [[path stringByStandardizingPath] stringByResolvingSymlinksInPath];

    if ([canonicalPath isEqualToString:canonicalRoot]) return YES;
    return [canonicalPath hasPrefix:([canonicalRoot hasSuffix:@"/"] ? canonicalRoot : [canonicalRoot stringByAppendingString:@"/"])];
}

- (NSString *)canonicalPathForRelativePath:(NSString *)relativePath
                                      error:(NSString **)errorMessage
{
    if (errorMessage != NULL) *errorMessage = nil;

    if (relativePath == nil || [relativePath length] == 0 ||
        [relativePath isEqualToString:@"."]) {
        return _rootPath;
    }

    if ([relativePath isAbsolutePath]) {
        if (errorMessage != NULL)
            *errorMessage = @"Agent tools accept workspace-relative paths only.";
        return nil;
    }

    NSString *joined = [_rootPath stringByAppendingPathComponent:relativePath];
    NSString *canonical = [[joined stringByStandardizingPath] stringByResolvingSymlinksInPath];

    if (![self containsCanonicalPath:canonical]) {
        if (errorMessage != NULL)
            *errorMessage = [NSString stringWithFormat:
                @"Path escapes the workspace boundary: %@", relativePath];
        return nil;
    }

    return canonical;
}

- (NSString *)relativePathForCanonicalPath:(NSString *)canonicalPath
{
    NSString *prefix = ([_rootPath hasSuffix:@"/"] ? _rootPath : [_rootPath stringByAppendingString:@"/"]);
    if ([canonicalPath isEqualToString:_rootPath]) return @".";
    if ([canonicalPath hasPrefix:prefix])
        return [canonicalPath substringFromIndex:[prefix length]];

    return canonicalPath;
}

- (BOOL)dataLooksBinary:(NSData *)data
{
    NSString *text = [PCWorkspace sourceStringFromData:data encoding:NULL];
    unsigned int length = (unsigned int)[text length];
    unsigned int i;
    unsigned int checkLength = MIN(length, (unsigned int)8192);

    for (i = 0; i < checkLength; i++) {
        if ([text characterAtIndex:i] == 0) return YES;
    }
    return NO;
}

/* Rev5 closure S5 (W1-29-002): the longest prefix of `bytes` that does not end inside a UTF-8 multi-byte sequence.  A byte-count
 * cut that split one character made the strict UTF-8 decode fail and the WHOLE excerpt fall back to Latin-1 (mojibake). */
static NSUInteger PCWorkspaceUTF8SafePrefixLength(const unsigned char *bytes, NSUInteger length)
{
    return (NSUInteger)pc_ts_utf8_safe_prefix_length(bytes, length);
}

- (NSString *)textFromData:(NSData *)data
{
    return [PCWorkspace sourceStringFromData:data encoding:NULL];
}

- (NSDictionary *)workspaceInfoWithError:(NSString **)error cause:(PCWorkspaceReadCause *)cause
{
    NSArray *manifest = [self relativeFileManifestWithError:error cause:cause];
    if(manifest==nil) {
        NSDictionary *discovery=[PCBuildSystemDiscovery discoverAtWorkspaceRoot:_rootPath error:NULL cause:NULL];
        if(discovery==nil) return nil;
        if(error)*error=nil;
        return [NSDictionary dictionaryWithObjectsAndKeys:_displayName,@"name",_rootPath,@"root",
            [discovery objectForKey:@"xcode_projects"],@"xcode_projects",[NSNumber numberWithBool:NO],@"discovery_complete",
            @"Workspace inventory is incomplete.",@"discovery_error",@"read_only",@"mode",nil];
    }
    NSMutableArray *projects = [NSMutableArray array];
    NSEnumerator *enumerator = [manifest objectEnumerator];
    NSString *relativePath = nil;

    while ((relativePath = [enumerator nextObject])) {
        if ([[[relativePath pathExtension] lowercaseString] isEqualToString:@"xcodeproj"] &&
            [PCBuildSystemDiscovery ownedRegularFileAtWorkspaceRoot:_rootPath relativePath:[relativePath stringByAppendingPathComponent:@"project.pbxproj"]] != nil)
            [projects addObject:relativePath];
    }

    return [NSDictionary dictionaryWithObjectsAndKeys:
            _displayName, @"name",
            _rootPath, @"root",
            [NSNumber numberWithUnsignedInt:(unsigned int)[manifest count]], @"item_count",
            projects, @"xcode_projects",
            @"read_only", @"mode",
            nil];
}


- (NSDictionary *)listDirectoryAtRelativePath:(NSString *)relativePath
                                     maxItems:(unsigned int)maxItems
                                        error:(NSString **)errorMessage
                                        cause:(PCWorkspaceReadCause *)cause
{
    if (cause != NULL) *cause = PCWorkspaceReadUnknown;
    NSString *canonical = [self canonicalPathForRelativePath:relativePath error:errorMessage];
    if (canonical == nil) { if(cause)*cause=PCWorkspaceReadInput; return nil; }

    struct stat st; int statResult=lstat([canonical fileSystemRepresentation],&st), statError=errno;
    BOOL exists=(statResult==0), isDirectory=(exists && S_ISDIR(st.st_mode));
    if (!exists || !isDirectory) {
        if(cause)*cause=(exists ? PCWorkspaceReadInput : PCWorkspaceDirectoryFailure(statError,YES));
        /* RC579.5: say which it is, and what to do.  "Not a directory" for a path that does not exist sent the model into
         * repeated list_directory attempts on guessed paths (Task 18: eight refused listings). */
        if (errorMessage != NULL)
            *errorMessage = (exists ? [NSString stringWithFormat:@"Not a directory: %@",relativePath] : [NSString stringWithFormat:@"Cannot examine directory %@ at lstat (%s)",relativePath,strerror(statError)]);
        return nil;
    }


    NSError *listError=nil;
    NSArray *names = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:canonical error:&listError];
    if (names == nil) {
        struct stat after; int status=lstat([canonical fileSystemRepresentation],&after), saved=errno;
        if (cause != NULL && !(status!=0 && (saved==ENOENT || saved==ENOTDIR)) &&
            !(status==0 && (after.st_dev!=st.st_dev || after.st_ino!=st.st_ino))) *cause = PCWorkspaceDirectoryFailure(PCDiscoveryUnderlyingErrno(listError),NO);
        if (errorMessage != NULL)
            *errorMessage = [NSString stringWithFormat:@"Could not read directory %@: %@",relativePath,([listError localizedDescription] ?: @"unknown")];
        return nil;
    }

    names = [names sortedArrayUsingSelector:@selector(localizedCaseInsensitiveCompare:)];

    NSMutableArray *items = [NSMutableArray array];
    unsigned int count = (unsigned int)[names count];
    unsigned int limit = MIN(count, maxItems);
    unsigned int i;

    for (i = 0; i < limit; i++) {
        NSString *name = [names objectAtIndex:i];
        NSString *full = [canonical stringByAppendingPathComponent:name];
        struct stat childStat;
        if(lstat([full fileSystemRepresentation],&childStat)!=0) { int e=errno; if(cause)*cause=PCWorkspaceDirectoryFailure(e,NO); if(errorMessage)*errorMessage=[NSString stringWithFormat:@"Cannot examine %@ (%s)",full,strerror(e)]; return nil; }
        BOOL childIsDirectory=S_ISDIR(childStat.st_mode);

        [items addObject:[NSDictionary dictionaryWithObjectsAndKeys:
            name, @"name",
            (childIsDirectory ? @"directory" : @"file"), @"type",
            nil]];
    }

    struct stat afterListing;
    if(lstat([canonical fileSystemRepresentation],&afterListing)!=0) { int e=errno; if(cause)*cause=PCWorkspaceDirectoryFailure(e,NO); if(errorMessage)*errorMessage=[NSString stringWithFormat:@"Cannot recheck directory %@ (%s)",canonical,strerror(e)]; return nil; }
    if (!S_ISDIR(afterListing.st_mode) || st.st_dev!=afterListing.st_dev || st.st_ino!=afterListing.st_ino || st.st_mtimespec.tv_sec!=afterListing.st_mtimespec.tv_sec || st.st_mtimespec.tv_nsec!=afterListing.st_mtimespec.tv_nsec || st.st_ctimespec.tv_sec!=afterListing.st_ctimespec.tv_sec || st.st_ctimespec.tv_nsec!=afterListing.st_ctimespec.tv_nsec) { if(cause)*cause=PCWorkspaceReadUnknown; if(errorMessage)*errorMessage=[NSString stringWithFormat:@"Directory changed while listing: %@",canonical]; return nil; }
    return [NSDictionary dictionaryWithObjectsAndKeys:
            [self relativePathForCanonicalPath:canonical], @"path",
            items, @"items",
            [NSNumber numberWithUnsignedInt:count], @"total_items",
            [NSNumber numberWithBool:(count > limit)], @"truncated",
            nil];
}


- (NSDictionary *)fileInfoAtRelativePath:(NSString *)relativePath error:(NSString **)errorMessage cause:(PCWorkspaceReadCause *)cause
{
    if(cause)*cause=PCWorkspaceReadUnknown;
    NSString *canonical = [self canonicalPathForRelativePath:relativePath error:errorMessage];
    if (canonical == nil) { if(cause)*cause=PCWorkspaceReadInput; return nil; }

    struct stat st; if (lstat([canonical fileSystemRepresentation],&st)!=0) {
        int e=errno;
        if(cause)*cause=PCWorkspaceDirectoryFailure(e,YES);
        if (errorMessage != NULL)
            *errorMessage = ((e==ENOENT || e==ENOTDIR) ? [NSString stringWithFormat:@"Path does not exist: %@", relativePath] : [NSString stringWithFormat:@"Cannot examine %@ (%s)",relativePath,strerror(e)]);
        return nil;
    }
    BOOL isDirectory=S_ISDIR(st.st_mode);

    NSError *attributeError=nil;
    NSDictionary *attributes = [[NSFileManager defaultManager] attributesOfItemAtPath:canonical error:&attributeError];
    NSNumber *size = [attributes objectForKey:NSFileSize];
    NSDate *modified = [attributes objectForKey:NSFileModificationDate];
    if (![size isKindOfClass:[NSNumber class]] || ![modified isKindOfClass:[NSDate class]]) {
        NSError *underlying=[[attributeError userInfo] objectForKey:NSUnderlyingErrorKey];
        NSError *posix=([[attributeError domain] isEqual:NSPOSIXErrorDomain] ? attributeError : underlying);
        if (cause && [[posix domain] isEqual:NSPOSIXErrorDomain]) {
            if ([posix code]==EACCES || [posix code]==EPERM) *cause=PCWorkspaceReadEnvironment;
            else if ([posix code]==EIO) *cause=PCWorkspaceReadHost;
        } else if (cause && [[attributeError domain] isEqual:NSCocoaErrorDomain] && [attributeError code]==NSFileReadNoPermissionError) *cause=PCWorkspaceReadEnvironment;
        if (errorMessage) *errorMessage=[NSString stringWithFormat:@"Could not retrieve file attributes for %@%@.",relativePath,(attributeError!=nil ? [NSString stringWithFormat:@": %@",[attributeError localizedDescription]] : @"")];
        return nil;
    }

    return [NSDictionary dictionaryWithObjectsAndKeys:
            [self relativePathForCanonicalPath:canonical], @"path",
            (isDirectory ? @"directory" : @"file"), @"type",
            size, @"size_bytes",
            [modified description], @"modified",
            [NSNumber numberWithBool:[[NSFileManager defaultManager] isReadableFileAtPath:canonical]], @"readable",
            nil];
}


- (NSDictionary *)readFileAtRelativePath:(NSString *)relativePath
                                maxBytes:(unsigned int)maxBytes
                                   error:(NSString **)errorMessage
                                   cause:(PCWorkspaceReadCause *)cause
{
    if (cause != NULL) *cause = PCWorkspaceReadUnknown;
    NSString *canonical = [self canonicalPathForRelativePath:relativePath error:errorMessage];
    unsigned long long fullSize = 0ULL;
    NSString *sourceHash = nil;
    NSData *data;
    NSString *text;
    PCWorkspaceReadStage stage=PCReadStageUnknown; int readError=0; struct stat firstIdentity, secondIdentity;
    if (canonical == nil) { if(cause)*cause=PCWorkspaceReadInput; return nil; }

    NSUInteger readLimit=(NSUInteger)maxBytes;
    if (readLimit>0U && readLimit<=NSUIntegerMax-3U) readLimit+=3U;
    data = PCWorkspaceReadBoundRegularFile(canonical, readLimit, 0ULL,
                                           &fullSize, &sourceHash, NULL, &stage, &readError, &firstIdentity, NO);
    if (data == nil) {
        if(cause)*cause=PCWorkspaceCauseForStage(stage,readError);
        {   /* RC579.5: name the actual problem (a directory, a missing path, or an unreadable file) and the next step. */
            if (errorMessage != NULL)
                *errorMessage = (stage==PCReadStageKind && readError==EISDIR
                    ? [NSString stringWithFormat:@"Not a readable regular file: %@ (it is a directory; list it with list_directory)", relativePath]
                    : (stage==PCReadStageStat && (readError==ENOENT || readError==ENOTDIR)
                        ? [NSString stringWithFormat:@"Does not exist: %@ (list its parent directory to see what is actually there; do not guess further path names)", relativePath]
                        : [NSString stringWithFormat:@"Not a readable regular file: %@", relativePath]));
        }
        return nil;
    }

    if ((maxBytes==0U || maxBytes>=8U) && [data length] >= 8U && memcmp([data bytes], "bplist00", 8U) == 0) {
        /* IR1 T-06: a binary property list is decoded READ-ONLY through NSPropertyListSerialization (Leopard API) and
         * returned as XML text.  The decoded view is never an edit base: editable is NO, there is no `sha256` of the
         * decoded text (raw_sha256 is the on-disk bytes), and apply_patch refuses binary property lists. */
        unsigned long long plistSize = 0ULL;
        NSString *rawHash = nil, *plistError = nil;
        BOOL limitExceeded = NO;
        NSData *raw;
        if(fullSize>8ULL*1024ULL*1024ULL) { if(cause)*cause=PCWorkspaceReadHostCapacity; if(errorMessage)*errorMessage=@"The binary property list exceeds the 8 MiB whole-file decode limit."; return nil; }
        raw = PCWorkspaceReadBoundRegularFile(canonical, (NSUInteger)(8U * 1024U * 1024U), 8ULL * 1024ULL * 1024ULL, &plistSize, &rawHash, &limitExceeded, &stage, &readError, &secondIdentity, NO);
        if (limitExceeded || (raw!=nil && (firstIdentity.st_dev!=secondIdentity.st_dev || firstIdentity.st_ino!=secondIdentity.st_ino || plistSize!=fullSize || ![rawHash isEqual:sourceHash]))) { if(cause)*cause=PCWorkspaceReadUnknown; if(errorMessage)*errorMessage=@"The binary property list changed while it was being read."; return nil; }
        id plist = (raw != nil ? [NSPropertyListSerialization propertyListFromData:raw mutabilityOption:NSPropertyListImmutable
                                                                            format:NULL errorDescription:&plistError] : nil);
        NSData *xml = (plist != nil ? [NSPropertyListSerialization dataFromPropertyList:plist format:NSPropertyListXMLFormat_v1_0
                                                                      errorDescription:&plistError] : nil);
        NSString *xmlText = (xml != nil ? [[[NSString alloc] initWithData:xml encoding:NSUTF8StringEncoding] autorelease] : nil);
        if (xmlText == nil) {
            if(cause)*cause=(raw==nil ? ((stage==PCReadStageStat || stage==PCReadStageKind) ? PCWorkspaceReadUnknown : PCWorkspaceCauseForStage(stage,readError)) : PCWorkspaceReadInput);
            if (errorMessage != NULL)
                *errorMessage = [NSString stringWithFormat:@"BINARY_PLIST_DECODE_FAILED: %@ is a binary property list that could not be decoded%@.", relativePath,
                    (plistError != nil ? [NSString stringWithFormat:@" (%@)", plistError] : @"")];
            return nil;
        }
        BOOL xmlTruncated = ([xmlText length] > (NSUInteger)maxBytes);
        if (xmlTruncated)   /* G5C16 O7: composed-character-safe cut */
            xmlText = [xmlText substringToIndex:[xmlText rangeOfComposedCharacterSequenceAtIndex:(NSUInteger)maxBytes].location];
        return [NSDictionary dictionaryWithObjectsAndKeys:
            [self relativePathForCanonicalPath:canonical], @"path",
            xmlText, @"content",
            @"BINARY_PLIST", @"decoded_from",
            [NSNumber numberWithBool:xmlTruncated], @"truncated",
            (rawHash != nil ? rawHash : @""), @"raw_sha256",
            [NSNumber numberWithUnsignedLongLong:plistSize], @"raw_size_bytes",
            [NSNumber numberWithBool:NO], @"editable",
            @"", @"sha256",
            nil];
    }

    {
        NSStringEncoding selectedEncoding=0;
        NSData *probe=data;
        const unsigned char *bytes=(const unsigned char *)[data bytes];
        BOOL utf16=([data length]>=2U && ((bytes[0]==0xffU && bytes[1]==0xfeU) || (bytes[0]==0xfeU && bytes[1]==0xffU)));
        BOOL little=(utf16 && bytes[0]==0xffU);
        NSUInteger probeLength=[data length];
        if (fullSize>(unsigned long long)probeLength) {
            if (utf16) {
                probeLength &= ~(NSUInteger)1U;
                if (probeLength>=4U) {
                    unsigned int unit=(little ? (bytes[probeLength-2U] | (bytes[probeLength-1U]<<8)) : ((bytes[probeLength-2U]<<8) | bytes[probeLength-1U]));
                    if (unit>=0xd800U && unit<=0xdbffU) probeLength-=2U;
                }
            } else probeLength=PCWorkspaceUTF8SafePrefixLength(bytes,probeLength);
            if (probeLength<[data length]) probe=[data subdataWithRange:NSMakeRange(0,probeLength)];
        }
        (void)PCWorkspaceStringFromData(probe,&selectedEncoding);
        if (maxBytes>0U && [data length]>(NSUInteger)maxBytes) {
            NSUInteger cut=(NSUInteger)maxBytes;
            if (utf16 && (selectedEncoding==NSUnicodeStringEncoding || selectedEncoding==NSUTF16LittleEndianStringEncoding || selectedEncoding==NSUTF16BigEndianStringEncoding)) {
                cut &= ~(NSUInteger)1U;
                if (cut>=4U) {
                    unsigned int unit=(little ? (bytes[cut-2U] | (bytes[cut-1U]<<8)) : ((bytes[cut-2U]<<8) | bytes[cut-1U]));
                    if (unit>=0xd800U && unit<=0xdbffU) cut-=2U;
                }
            } else if (selectedEncoding==NSUTF8StringEncoding)
                cut=PCWorkspaceUTF8SafePrefixLength(bytes,cut);
            data=[data subdataWithRange:NSMakeRange(0,cut)];
        }
        text=([data length]==0U ? @"" : [[[NSString alloc] initWithData:data encoding:selectedEncoding] autorelease]);
    }

    if ([self dataLooksBinary:data]) {
        if(cause)*cause=PCWorkspaceReadInput;
        if (errorMessage != NULL)
            *errorMessage = [NSString stringWithFormat:@"Binary file is not exposed to read_file: %@", relativePath];
        return nil;
    }

    if (text == nil) {
        if(cause)*cause=PCWorkspaceReadInput;
        if (errorMessage != NULL)
            *errorMessage = [NSString stringWithFormat:@"Could not decode text file: %@", relativePath];
        return nil;
    }

    return [NSDictionary dictionaryWithObjectsAndKeys:
            [self relativePathForCanonicalPath:canonical], @"path",
            text, @"content",
            (fullSize > (unsigned long long)[data length] ? @"EXCERPT" : @"FULL"), @"encoding_scope",
            [NSNumber numberWithUnsignedInt:(unsigned int)[data length]], @"bytes_returned",
            [NSNumber numberWithBool:(fullSize > (unsigned long long)[data length])], @"truncated",
            (sourceHash != nil ? sourceHash : @""), @"sha256",
            nil];
}


/* IR1 T-02 / T-05.  Files up to 4 MB keep the exact in-memory behaviour (content, total_lines, has_more, sha256) and are
 * editable.  Larger text files are read by the bounded streaming core: rows of at most 4000 UTF-8 bytes, at most 256 KB of
 * content, a cached sparse line index; they are marked editable:false and carry no sha256 (sha256_status says why), so
 * no transactional edit can be based on them.  from_end returns the LAST line_count lines.  A reference corpus file is
 * always editable:false. */

- (NSDictionary *)readFileRangeAtRelativePath:(NSString *)relativePath startLine:(unsigned int)startLine lineCount:(unsigned int)lineCount fromEnd:(BOOL)fromEnd corpus:(NSString *)corpus error:(NSString **)errorMessage cause:(PCWorkspaceReadCause *)cause
{
    if(cause)*cause=PCWorkspaceReadUnknown;
    NSString *corpusRoot = nil;
    NSString *corpusName = ([corpus length] > 0U ? corpus : @"WORKSPACE");
    NSString *canonical = [self resolvedSearchRootForCorpus:corpusName relativePath:relativePath corpusRoot:&corpusRoot error:errorMessage cause:cause];
    NSString *displayPath;
    struct stat st;
    if (canonical == nil) return nil;
    displayPath = (corpusRoot != nil ? PCWorkspaceCorpusDisplayPath(corpusName, corpusRoot, canonical) : [self relativePathForCanonicalPath:canonical]);
    if (lstat([canonical fileSystemRepresentation], &st)!=0) { int e=errno; if(cause)*cause=(corpusRoot!=nil && (e==ENOENT || e==ENOTDIR) ? PCWorkspaceReadHost : PCWorkspaceDirectoryFailure(e,YES)); if(errorMessage)*errorMessage=[NSString stringWithFormat:@"Could not recheck bounded regular text file: %@ (%s)",relativePath,strerror(e)]; return nil; }
    if (!S_ISREG(st.st_mode)) { if(cause)*cause=PCWorkspaceReadInput; if(errorMessage)*errorMessage=[NSString stringWithFormat:@"Could not read bounded regular text file: %@",relativePath]; return nil; }
    if ((unsigned long long)st.st_size > PCWorkspaceInMemoryRangeBytes) {
        pc_ts_range range;
        char streamError[200];
        int streamCause=0;
        NSString *content;
        streamError[0] = '\0';
        if (pc_ts_read_range_checked([canonical fileSystemRepresentation], &st, (unsigned long)(startLine == 0U ? 1U : startLine), (unsigned long)lineCount,
                                     fromEnd ? 1 : 0, PCWorkspaceStreamRangeMaxBytes, &range, streamError, sizeof(streamError), &streamCause) != 0) {
            if(cause)*cause=(streamCause==PC_TS_CAUSE_INPUT ? PCWorkspaceReadInput : (streamCause==PC_TS_CAUSE_ENVIRONMENT ? PCWorkspaceReadEnvironment : (streamCause==PC_TS_CAUSE_HOST ? PCWorkspaceReadHost : PCWorkspaceReadUnknown)));
            if (errorMessage != NULL)
                *errorMessage = [NSString stringWithFormat:@"Could not read the requested range of %@: %s", relativePath, streamError];
            return nil;
        }
        content = [[[NSString alloc] initWithBytes:range.text length:range.text_len encoding:NSUTF8StringEncoding] autorelease];
        if (content == nil) content = [[[NSString alloc] initWithBytes:range.text length:range.text_len encoding:NSISOLatin1StringEncoding] autorelease];
        pc_ts_range_free(&range);
        NSMutableDictionary *streamedResult = [NSMutableDictionary dictionaryWithObjectsAndKeys:
            displayPath, @"path",
            [NSNumber numberWithUnsignedLong:range.start_line], @"start_line",
            [NSNumber numberWithUnsignedLong:range.end_line], @"end_line",
            [NSNumber numberWithUnsignedLong:range.total_lines], @"total_lines",
            (content != nil ? content : @""), @"content",
            [NSNumber numberWithBool:range.has_more], @"has_more",
            [NSNumber numberWithBool:range.byte_limited], @"byte_limited",
            @"", @"sha256",
            @"NOT_COMPUTED_LARGE_FILE", @"sha256_status",
            [NSNumber numberWithBool:NO], @"editable",
            [NSNumber numberWithBool:YES], @"streamed",
            [NSNumber numberWithUnsignedLongLong:(unsigned long long)st.st_size], @"size_bytes",
            corpusName, @"corpus",
            nil];
        if (range.byte_lf_escaped) [streamedResult setObject:@"BYTE_LF_ESCAPED" forKey:@"interpretation"];
        return streamedResult;
    }

    unsigned long long fileSize = 0ULL;
    NSString *sourceHash = nil;
    PCWorkspaceReadStage stage=PCReadStageUnknown; int readError=0; struct stat readIdentity;
    NSData *data = PCWorkspaceReadBoundRegularFile(canonical, 0U,
        4ULL * 1024ULL * 1024ULL, &fileSize, &sourceHash, NULL, &stage, &readError, &readIdentity, NO);
    if(data!=nil && (st.st_dev!=readIdentity.st_dev || st.st_ino!=readIdentity.st_ino || st.st_size!=readIdentity.st_size)) { if(errorMessage)*errorMessage=[NSString stringWithFormat:@"The file changed while reading %@.",relativePath]; return nil; }
    if (data == nil || [self dataLooksBinary:data]) {
        if(cause)*cause=(data==nil ? ((stage==PCReadStageStat || stage==PCReadStageKind || stage==PCReadStageCapacity) ? PCWorkspaceReadUnknown : PCWorkspaceCauseForStage(stage,readError)) : PCWorkspaceReadInput);
        if (errorMessage != NULL)
            *errorMessage = [NSString stringWithFormat:@"Could not read bounded regular text file: %@", relativePath];
        return nil;
    }

    NSString *text = [self textFromData:data];
    if (text == nil) {
        if(cause)*cause=PCWorkspaceReadInput;
        if (errorMessage != NULL)
            *errorMessage = [NSString stringWithFormat:@"Could not decode text file: %@", relativePath];
        return nil;
    }

    NSArray *lines = [PCWorkspace linesOfText:text];
    unsigned int totalLines = (unsigned int)[lines count];

    if (startLine == 0) startLine = 1;
    if (fromEnd) startLine = (totalLines > lineCount ? totalLines - lineCount + 1U : 1U);

    if (startLine > totalLines) {
        if(cause)*cause=PCWorkspaceReadInput;
        if (errorMessage != NULL)
            *errorMessage = [NSString stringWithFormat:
                @"start_line %u is beyond the file's %u lines.", startLine, totalLines];
        return nil;
    }

    unsigned int endLine = MIN(totalLines, startLine + lineCount - 1);
    NSMutableString *content = [NSMutableString string];
    unsigned int lineNumber;

    for (lineNumber = startLine; lineNumber <= endLine; lineNumber++) {
        NSString *line = [lines objectAtIndex:lineNumber - 1];
        if ([line hasSuffix:@"\r"])
            line = [line substringToIndex:[line length] - 1];
        [content appendFormat:@"%u: %@\n", lineNumber, line];
    }

    return [NSDictionary dictionaryWithObjectsAndKeys:
            displayPath, @"path",
            [NSNumber numberWithUnsignedInt:startLine], @"start_line",
            [NSNumber numberWithUnsignedInt:endLine], @"end_line",
            [NSNumber numberWithUnsignedInt:totalLines], @"total_lines",
            content, @"content",
            [NSNumber numberWithBool:(endLine < totalLines)], @"has_more",
            (sourceHash != nil ? sourceHash : @""), @"sha256",
            [NSNumber numberWithBool:(corpusRoot == nil)], @"editable",
            corpusName, @"corpus",
            nil];
}

/* IR1 T-01: returns YES only when the file was actually read and searched (a binary, unreadable or undecodable file
 * returns NO so the caller reports it as skipped).  skipRemaining implements skip_matches paging. */
- (BOOL)appendSearchMatchesForCanonicalPath:(NSString *)path
                                 displayPath:(NSString *)displayPath
                                       query:(NSString *)query
                                  maxResults:(unsigned int)maxResults
                                        skip:(unsigned int *)skipRemaining
                                     matches:(NSMutableArray *)matches
                                   truncated:(BOOL *)truncated
{
    NSAutoreleasePool *filePool;
    BOOL scanned = NO;

    if (truncated != NULL && *truncated) return NO;
    if (![path isKindOfClass:[NSString class]] || ![query isKindOfClass:[NSString class]] ||
        ![matches isKindOfClass:[NSMutableArray class]]) return NO;

    filePool = [[NSAutoreleasePool alloc] init];

    do {
        unsigned long long size;
        NSData *data;
        NSString *text;
        NSUInteger location;
        unsigned int lineNumber;
        NSRange previousRanges[2];
        unsigned int previousCount;

        size = 0ULL;
        /* SEARCH_TEXT_FAST_SCAN: search does not expose a source hash, so
         * the bound reader deliberately skips SHA-256 work for this call. */
        data = PCWorkspaceReadBoundRegularFile(path, 0U,
            2ULL * 1024ULL * 1024ULL, &size, NULL, NULL, NULL, NULL, NULL, NO);
        if (data == nil || [self dataLooksBinary:data]) break;

        text = [self textFromData:data];
        if (text == nil) break;
        scanned = YES;

        /* Most files in an exhaustive workspace search do not contain the
         * query.  Reject those files with one whole-string search before
         * allocating a substring for every line.  Matching files retain the
         * exact line/context algorithm below. */
        if ([text rangeOfString:query options:NSCaseInsensitiveSearch].location == NSNotFound)
            break;

        location = 0;
        lineNumber = 1;
        previousCount = 0;

        while (location < [text length]) {
            NSRange contentRange;
            NSUInteger nextLocation;
            NSString *line;
            NSRange matchRange;

            if (!PCWorkspaceSearchLineRange(text, location, &contentRange, &nextLocation))
                break;

            line = [text substringWithRange:contentRange];
            matchRange = [line rangeOfString:query options:NSCaseInsensitiveSearch];

            if (matchRange.location != NSNotFound) {
                unsigned int contextStart;
                unsigned int contextEnd;
                NSMutableString *context;
                unsigned int i;
                NSUInteger forwardLocation;
                unsigned int forwardLineNumber;
                NSRange tailRanges[2];
                unsigned int tailCount;
                NSRange matchTailRanges[2];
                unsigned int matchTailCount;
                NSString *displayLine;

                contextStart = lineNumber - previousCount;
                contextEnd = lineNumber;
                context = [NSMutableString string];
                tailCount = 0;

                for (i = 0; i < previousCount; i++) {
                    PCWorkspaceAppendSearchContextLine(context, text,
                        previousRanges[i], contextStart + i);
                    if (tailCount < 2) {
                        tailRanges[tailCount++] = previousRanges[i];
                    } else {
                        tailRanges[0] = tailRanges[1];
                        tailRanges[1] = previousRanges[i];
                    }
                }

                PCWorkspaceAppendSearchContextLine(context, text,
                    contentRange, lineNumber);
                if (tailCount < 2) {
                    tailRanges[tailCount++] = contentRange;
                } else {
                    tailRanges[0] = tailRanges[1];
                    tailRanges[1] = contentRange;
                }
                /* Rev5 closure S5 (W1-29-001): the scan resumes on the line after the match, so its two preceding lines are
                 * the match line and the one before it (the forward context lines are context only, not skipped). */
                matchTailCount = tailCount;
                for (i = 0; i < tailCount; i++)
                    matchTailRanges[i] = tailRanges[i];

                forwardLocation = nextLocation;
                forwardLineNumber = lineNumber + 1;
                for (i = 0; i < 3 && forwardLocation < [text length]; i++) {
                    NSRange forwardRange;
                    NSUInteger afterForward;

                    if (!PCWorkspaceSearchLineRange(text, forwardLocation,
                                                   &forwardRange, &afterForward))
                        break;

                    PCWorkspaceAppendSearchContextLine(context, text,
                        forwardRange, forwardLineNumber);
                    contextEnd = forwardLineNumber;

                    if (tailCount < 2) {
                        tailRanges[tailCount++] = forwardRange;
                    } else {
                        tailRanges[0] = tailRanges[1];
                        tailRanges[1] = forwardRange;
                    }

                    forwardLocation = afterForward;
                    forwardLineNumber++;
                }

                displayLine = line;
                if ([displayLine length] > 500)
                    displayLine = [[displayLine substringToIndex:   /* G5C16 O7: composed-character-safe cut */
                        [displayLine rangeOfComposedCharacterSequenceAtIndex:500].location]
                        stringByAppendingString:@"…"];

                if (skipRemaining != NULL && *skipRemaining > 0U) {
                    (*skipRemaining)--;      /* IR1 T-01 paging: an earlier page already returned this match */
                } else {
                [matches addObject:[NSDictionary dictionaryWithObjectsAndKeys:
                    displayPath, @"path",
                    [NSNumber numberWithUnsignedInt:lineNumber], @"line",
                    displayLine, @"text",
                    [NSNumber numberWithUnsignedInt:contextStart], @"context_start_line",
                    [NSNumber numberWithUnsignedInt:contextEnd], @"context_end_line",
                    context, @"context",
                    nil]];

                if ([matches count] >= maxResults) {
                    if (truncated != NULL) *truncated = YES;
                    break;
                }
                }

                /* Rev5 closure S5 (W1-29-001): resume at the next line, not after the forward context, so a match inside the
                 * three forward context lines is reported as a match of its own instead of being skipped. */
                previousCount = matchTailCount;
                for (i = 0; i < matchTailCount; i++)
                    previousRanges[i] = matchTailRanges[i];
                location = nextLocation;
                lineNumber = lineNumber + 1;
                continue;
            }

            if (previousCount < 2) {
                previousRanges[previousCount++] = contentRange;
            } else {
                previousRanges[0] = previousRanges[1];
                previousRanges[1] = contentRange;
            }

            location = nextLocation;
            lineNumber++;
        }
    } while (0);

    [filePool drain];
    return scanned;
}

/* IR1 T-05: the fixed read-only reference corpora.  WORKSPACE (default) is the opened workspace; every other name maps to
 * exactly one fixed system root (PCTextStreamCore.c).  The supplied path is relative to that root and is confined to it
 * after resolving symbolic links; no other filesystem location is reachable. */
+ (NSArray *)referenceCorpusNames
{
    NSMutableArray *names = [NSMutableArray arrayWithObject:@"WORKSPACE"];
    int k;
    for (k = 0; k < PC_TS_CORPUS_COUNT; k++) [names addObject:[NSString stringWithUTF8String:pc_ts_corpus_name(k)]];
    return names;
}

- (NSString *)resolvedSearchRootForCorpus:(NSString *)corpus
                             relativePath:(NSString *)relativePath
                              corpusRoot:(NSString **)corpusRootOut
                                   error:(NSString **)errorMessage cause:(PCWorkspaceReadCause *)cause
{
    const char *root;
    char resolved[4096];
    int rc, confineError;
    if (corpusRootOut != NULL) *corpusRootOut = nil;
    if (corpus == nil || [corpus length] == 0U || [corpus isEqualToString:@"WORKSPACE"]) {
        NSString *path=[self canonicalPathForRelativePath:relativePath error:errorMessage];
        if(path==nil && cause)*cause=PCWorkspaceReadInput;
        return path;
    }
    root = pc_ts_corpus_root([corpus UTF8String]);
    if (root == NULL) {
        NSArray *names=[PCWorkspace referenceCorpusNames];
        if(cause && [names isKindOfClass:[NSArray class]]) *cause=([names containsObject:corpus]?PCWorkspaceReadEnvironment:PCWorkspaceReadInput);
        if (errorMessage != NULL) *errorMessage = [NSString stringWithFormat:@"CORPUS_UNKNOWN: %@ is not a reference corpus (%@).", corpus, [[PCWorkspace referenceCorpusNames] componentsJoinedByString:@", "]];
        return nil;
    }
    rc = pc_ts_confine(root, [(relativePath != nil ? relativePath : @".") fileSystemRepresentation], resolved, sizeof(resolved));
    confineError=errno;
    if (rc == PC_TS_CONFINE_ROOT_UNAVAILABLE) {
        BOOL missing=(confineError==ENOENT || confineError==ENOTDIR);
        if(cause)*cause=(missing || confineError==EACCES || confineError==EPERM ? PCWorkspaceReadEnvironment : PCWorkspaceReadHost);
        if (errorMessage != NULL) *errorMessage = (missing ? [NSString stringWithFormat:@"CORPUS_UNAVAILABLE: %@ (%s) is not installed or is not a directory; nothing was searched or read.", corpus, root] : [NSString stringWithFormat:@"CORPUS_UNAVAILABLE: %@ (%s) could not be examined (%s); nothing was searched or read.", corpus, root, strerror(confineError)]);
        return nil;
    }
    if (rc == PC_TS_CONFINE_ESCAPE) {
        if(cause)*cause=PCWorkspaceReadInput;
        if (errorMessage != NULL) *errorMessage = [NSString stringWithFormat:@"CORPUS_PATH_ESCAPE: the path must be relative to the %@ corpus root and stay inside it.", corpus];
        return nil;
    }
    if (rc != PC_TS_CONFINE_OK) {
        BOOL missing=(confineError==ENOENT || confineError==ENOTDIR);
        if(cause)*cause=(missing ? PCWorkspaceReadInput : ((confineError==EACCES || confineError==EPERM) ? PCWorkspaceReadEnvironment : PCWorkspaceReadHost));
        if (errorMessage != NULL) *errorMessage = (missing ? [NSString stringWithFormat:@"CORPUS_PATH_NOT_FOUND: %@ does not exist in the %@ corpus.", relativePath, corpus] : [NSString stringWithFormat:@"CORPUS_UNAVAILABLE: %@ could not be examined in the %@ corpus (%s).", relativePath, corpus, strerror(confineError)]);
        return nil;
    }
    {
        char rroot[4096], rechecked[4096];
        NSString *rootString, *pathString;
        size_t rootLength;
        int recheck, e;
        if (realpath(root, rroot)==NULL) { e=errno; if(cause)*cause=((e==EACCES || e==EPERM) ? PCWorkspaceReadEnvironment : PCWorkspaceReadHost); if(errorMessage)*errorMessage=[NSString stringWithFormat:@"CORPUS_UNAVAILABLE: %@ root could not be rechecked (%s).",corpus,strerror(e)]; return nil; }
        recheck=pc_ts_confine(root, [(relativePath != nil ? relativePath : @".") fileSystemRepresentation], rechecked, sizeof(rechecked)); e=errno;
        rootLength=strlen(rroot);
        rootString=[NSString stringWithUTF8String:rroot]; pathString=[NSString stringWithUTF8String:resolved];
        if (recheck!=PC_TS_CONFINE_OK || strcmp(resolved,rechecked)!=0 || rootString==nil || pathString==nil ||
            strncmp(resolved,rroot,rootLength)!=0 || !(resolved[rootLength]=='\0' || resolved[rootLength]=='/' || (rootLength==1U && rroot[0]=='/'))) {
            if(cause)*cause=(recheck!=PC_TS_CONFINE_OK && (e==EACCES || e==EPERM) ? PCWorkspaceReadEnvironment : PCWorkspaceReadHost);
            if(errorMessage)*errorMessage=[NSString stringWithFormat:@"CORPUS_UNAVAILABLE: %@ binding could not be rechecked.",corpus];
            return nil;
        }
        if(corpusRootOut!=NULL) *corpusRootOut=rootString;
        return pathString;
    }
}

static NSString *PCWorkspaceCorpusDisplayPath(NSString *corpus, NSString *corpusRoot, NSString *canonical)
{
    NSString *rel = canonical;
    if ([canonical hasPrefix:corpusRoot]) {
        rel = [canonical substringFromIndex:[corpusRoot length]];
        if ([rel hasPrefix:@"/"]) rel = [rel substringFromIndex:1U];
        if ([rel length] == 0U) rel = @".";
    }
    return [NSString stringWithFormat:@"%@:%@", corpus, rel];
}


/* IR1 T-01 (closes TD-3) / T-02 / T-05.  Every result carries a `coverage` block: files scanned, files skipped by reason
 * (EXTENSION, BINARY, SIZE, EXCLUDED_DIRECTORY, UNREADABLE, UNREADABLE_DIRECTORY, COMPRESSED, NOT_REGULAR) with the first
 * few skipped paths, and whether the selected tree was covered completely.  Zero matches with files_scanned 0 is never
 * reported as an ordinary empty search: `searched` is NO and `not_searched_reason` says why.  An explicitly named single
 * file is searched whatever its extension (binary content is still refused and reported).  Files above 2 MB are searched by
 * bounded streaming (match line only); files above 256 MB are skipped and reported.  Paging: skip_matches skips that many
 * matches in deterministic enumeration order; a truncated page returns a cursor only when the next call can admit it. */

- (NSDictionary *)searchText:(NSString *)query relativePath:(NSString *)relativePath maxResults:(unsigned int)maxResults skipMatches:(unsigned int)skipMatches fileGlob:(NSString *)fileGlob corpus:(NSString *)corpus error:(NSString **)errorMessage cause:(PCWorkspaceReadCause *)cause
{
    if(cause)*cause=PCWorkspaceReadUnknown;
    NSString *canonicalStart, *corpusRoot = nil;
    BOOL startIsDirectory, truncated, isCorpus, manPages;
    NSMutableArray *matches, *skipExamples;
    NSMutableDictionary *skipCounts;
    unsigned int filesScanned = 0U, filesNotSelected = 0U, skipRemaining = skipMatches;
    BOOL pagingRangeExhausted = NO;
    NSDictionary *result;
    NSString *corpusName = ([corpus length] > 0U ? corpus : @"WORKSPACE");

    if (query == nil || [query length] == 0) {
        if(cause)*cause=PCWorkspaceReadInput;
        if (errorMessage != NULL) *errorMessage = @"search_text requires a non-empty query.";
        return nil;
    }
    canonicalStart = [self resolvedSearchRootForCorpus:corpusName relativePath:relativePath corpusRoot:&corpusRoot error:errorMessage cause:cause];
    if (canonicalStart == nil) return nil;
    isCorpus = (corpusRoot != nil);
    manPages = [corpusName isEqualToString:@"MAN_PAGES"];

    struct stat startStat;
    if (lstat([canonicalStart fileSystemRepresentation],&startStat)!=0) {
        int e=errno;
        if(cause)*cause=(corpusRoot!=nil && (e==ENOENT || e==ENOTDIR) ? PCWorkspaceReadHost : PCWorkspaceDirectoryFailure(e,YES));
        if (errorMessage != NULL)
            *errorMessage = [NSString stringWithFormat:@"Cannot recheck search path %@ (%s)",relativePath,strerror(e)];
        return nil;
    }
    startIsDirectory=S_ISDIR(startStat.st_mode);
    if(startIsDirectory) { DIR *directory=opendir([canonicalStart fileSystemRepresentation]); if(directory==NULL) { int e=errno; if(cause)*cause=(corpusRoot!=nil && (e==ENOENT || e==ENOTDIR) ? PCWorkspaceReadHost : PCWorkspaceDirectoryFailure(e,YES)); if(errorMessage)*errorMessage=[NSString stringWithFormat:@"Could not open directory %@ (%s)",relativePath,strerror(e)]; return nil; } if(closedir(directory)!=0) { int e=errno; if(cause)*cause=PCWorkspaceDirectoryFailure(e,NO); if(errorMessage)*errorMessage=[NSString stringWithFormat:@"Could not close directory %@ (%s)",relativePath,strerror(e)]; return nil; } }

    matches = [[NSMutableArray alloc] init];
    skipCounts = [NSMutableDictionary dictionary];
    skipExamples = [NSMutableArray array];
    truncated = NO;

    {
        NSDirectoryEnumerator *enumerator = nil;
        NSString *relativeCandidate = nil;
        NSAutoreleasePool *enumerationPool;
        unsigned int enumeratedSinceDrain = 0;
        BOOL single = !startIsDirectory, first = YES;

        /* OWNERSHIP: -enumeratorAtPath: returns an autoreleased enumerator.  The scratch pool below is drained and
         * recreated every 256 entries, so the enumerator must NOT be owned by that pool: it is explicitly retained here
         * (before the scratch pool exists) and released only after the final drain.  Every exit from the loop is a
         * `break`; there is no return inside this block, so the single release below balances the retain on every path
         * (completion, truncation, single-file mode, nil enumerator). */
        if (!single) enumerator = [[[NSFileManager defaultManager] enumeratorAtPath:canonicalStart] retain];
        if (!single && enumerator==nil) { [matches release]; if(errorMessage)*errorMessage=[NSString stringWithFormat:@"Could not enumerate directory: %@",relativePath]; return nil; }
        enumerationPool = [[NSAutoreleasePool alloc] init];
        while (!truncated) {
            NSString *full, *display;
            BOOL isDirectory = NO;
            struct stat st;
            if (single) { if (!first) break; full = canonicalStart; first = NO; }
            else { if ((relativeCandidate = [enumerator nextObject]) == nil) break; full = [canonicalStart stringByAppendingPathComponent:relativeCandidate]; }
            display = (isCorpus ? PCWorkspaceCorpusDisplayPath(corpusName, corpusRoot, full) : [self relativePathForCanonicalPath:full]);

            if (!isCorpus && !single && PCWorkspaceShouldSkipRelativePath([self relativePathForCanonicalPath:full])) {
                [enumerator skipDescendents];
                PCWorkspaceCountSkip(skipCounts, skipExamples, @"EXCLUDED_DIRECTORY", display);
            } else if (lstat([full fileSystemRepresentation], &st) != 0) {
                PCWorkspaceCountSkip(skipCounts, skipExamples, @"UNREADABLE", display);
            } else if (S_ISDIR(st.st_mode)) {
                isDirectory = YES;
                if (access([full fileSystemRepresentation], R_OK | X_OK) != 0)
                    PCWorkspaceCountSkip(skipCounts, skipExamples, @"UNREADABLE_DIRECTORY", display);
            } else if (!S_ISREG(st.st_mode)) {
                PCWorkspaceCountSkip(skipCounts, skipExamples, @"NOT_REGULAR", display);
            } else if (!single && [fileGlob length] > 0U &&
                       fnmatch([fileGlob fileSystemRepresentation], [[full lastPathComponent] fileSystemRepresentation], 0) != 0) {
                filesNotSelected++;   /* not part of the requested set: not a coverage gap */
            } else if (PCWorkspaceIsCompressedPath(full)) {
                PCWorkspaceCountSkip(skipCounts, skipExamples, @"COMPRESSED", display);
            } else if (!single && !manPages && !PCWorkspaceLooksLikeTextPath(full)) {
                PCWorkspaceCountSkip(skipCounts, skipExamples, @"EXTENSION", display);
            } else if (st.st_size<0 || (unsigned long long)st.st_size > PCWorkspaceStreamSearchCeiling) {
                PCWorkspaceCountSkip(skipCounts, skipExamples, @"SIZE", display);
            } else if ((unsigned long long)st.st_size > PCWorkspaceInMemorySearchBytes) {
                {
                    PCWorkspaceStreamCollector collector;
                    pc_ts_search_stats stats;
                    struct stat prefixIdentity;
                    NSData *prefix=PCWorkspaceReadBoundRegularFile(full,8192U,PCWorkspaceStreamSearchCeiling,NULL,NULL,NULL,NULL,NULL,&prefixIdentity,YES);
                    int searchStatus;
                    NSUInteger firstMatch = [matches count];
                    unsigned int originalSkip=skipRemaining;
                    BOOL originalTruncated=truncated;
                    collector.matches = matches; collector.displayPath = display; collector.skip = &skipRemaining;
                    collector.maxResults = maxResults; collector.truncated = &truncated;
                    if (prefix==nil || st.st_dev!=prefixIdentity.st_dev || st.st_ino!=prefixIdentity.st_ino || st.st_size!=prefixIdentity.st_size ||
                        st.st_mtimespec.tv_sec!=prefixIdentity.st_mtimespec.tv_sec || st.st_mtimespec.tv_nsec!=prefixIdentity.st_mtimespec.tv_nsec ||
                        st.st_ctimespec.tv_sec!=prefixIdentity.st_ctimespec.tv_sec || st.st_ctimespec.tv_nsec!=prefixIdentity.st_ctimespec.tv_nsec) {
                        PCWorkspaceCountSkip(skipCounts, skipExamples, @"UNREADABLE", display);
                        searchStatus=-2;
                    } else if (memchr([prefix bytes],0,[prefix length])!=NULL) {
                        PCWorkspaceCountSkip(skipCounts, skipExamples, @"BINARY", display);
                        searchStatus=-2;
                    } else searchStatus=pc_ts_search([full fileSystemRepresentation], &st, PCWorkspaceStreamSearchCeiling, [query UTF8String], strlen([query UTF8String]), 1,
                                     PCWorkspaceStreamMatch, &collector, &stats);
                    if (searchStatus == 0) {
                        NSUInteger index;
                        filesScanned++;
                        if (!stats.ascii_compatible || !stats.logical_lines_compatible) {
                            PCWorkspaceCountSkip(skipCounts, skipExamples, @"STREAM_INTERPRETATION", display);
                            for (index=firstMatch; index<[matches count]; index++) {
                                NSMutableDictionary *qualified=[NSMutableDictionary dictionaryWithDictionary:[matches objectAtIndex:index]];
                                [qualified removeObjectForKey:@"line"];
                                [qualified removeObjectForKey:@"context_start_line"];
                                [qualified removeObjectForKey:@"context_end_line"];
                                [qualified setObject:@"ASCII_LF" forKey:@"interpretation"];
                                [qualified setObject:[NSNumber numberWithBool:NO] forKey:@"exact_position"];
                                [matches replaceObjectAtIndex:index withObject:qualified];
                            }
                        }
                    }
                    else if (searchStatus != -2) {
                        if ([matches count]>firstMatch) [matches removeObjectsInRange:NSMakeRange(firstMatch,[matches count]-firstMatch)];
                        skipRemaining=originalSkip; truncated=originalTruncated;
                        PCWorkspaceCountSkip(skipCounts, skipExamples, @"UNREADABLE", display);
                    }
                }
            } else {
                if ([self appendSearchMatchesForCanonicalPath:full displayPath:display query:query maxResults:maxResults
                                                              skip:&skipRemaining matches:matches truncated:&truncated]) filesScanned++;
                else PCWorkspaceCountSkip(skipCounts, skipExamples, @"UNREADABLE", display);
            }
            (void)isDirectory;
            enumeratedSinceDrain++;
            if (enumeratedSinceDrain >= 256 && !truncated) {
                [enumerationPool drain];
                enumerationPool = [[NSAutoreleasePool alloc] init];
                enumeratedSinceDrain = 0;
            }
        }
        [enumerationPool drain];
        [enumerator release];   /* balances the retain above; nil in single-file mode */
    }

    {
        unsigned int skippedTotal = 0U;
        NSEnumerator *ke = [skipCounts objectEnumerator]; NSNumber *n;
        while ((n = [ke nextObject]) != nil) skippedTotal += [n unsignedIntValue];
        NSMutableDictionary *coverage = [NSMutableDictionary dictionaryWithObjectsAndKeys:
            [NSNumber numberWithUnsignedInt:filesScanned], @"files_scanned",
            [NSNumber numberWithUnsignedInt:skippedTotal], @"files_skipped",
            skipCounts, @"skipped_by_reason",
            skipExamples, @"skipped_examples",
            [NSNumber numberWithUnsignedInt:filesNotSelected], @"files_not_matching_glob",
            [NSNumber numberWithBool:(!truncated && skippedTotal == 0U)], @"complete",
            (truncated ? @"STOPPED_AT_MAX_RESULTS" : (skippedTotal > 0U ? @"FILES_SKIPPED" : @"COMPLETE")), @"completeness",
            nil];
        NSMutableDictionary *mutableResult = [NSMutableDictionary dictionaryWithObjectsAndKeys:
              query, @"query",
              (relativePath != nil && [relativePath length] > 0 ? relativePath : @"."), @"search_root",
              corpusName, @"corpus",
              matches, @"matches",
              [NSNumber numberWithUnsignedInt:(unsigned int)[matches count]], @"match_count",
              [NSNumber numberWithUnsignedInt:skipMatches], @"skip_matches",
              @"2 lines before + match + 3 lines after (streamed files above 2 MB: match line only)", @"context_window",
              [NSNumber numberWithBool:truncated], @"truncated",
              coverage, @"coverage",
              [NSNumber numberWithBool:(filesScanned > 0U)], @"searched",
              nil];
        if (truncated) {
            /* Check before adding, so the continuation remains representable. */
            unsigned int next;
            if (!PCWorkspaceNextSearchCursor(skipMatches, [matches count], &next))
                pagingRangeExhausted=YES;
            else [mutableResult setObject:[NSNumber numberWithUnsignedInt:next] forKey:@"next_skip_matches"];
        }
        if (pagingRangeExhausted) {
            [coverage setObject:[NSNumber numberWithBool:NO] forKey:@"complete"];
            [coverage setObject:@"PAGING_RANGE_EXHAUSTED_NARROW_QUERY" forKey:@"completeness"];
        }
        if (filesScanned == 0U)
            [mutableResult setObject:(skippedTotal > 0U
                ? @"NOTHING_SEARCHED: every selected file was skipped (see coverage); zero matches is not evidence of absence."
                : @"NOTHING_SEARCHED: no file was selected by the path and glob.") forKey:@"not_searched_reason"];
        if (isCorpus) [mutableResult setObject:[NSNumber numberWithBool:NO] forKey:@"editable"];
        result = mutableResult;
    }
    [matches release];
    return result;
}

- (void)dealloc
{
    [_rootPath release];
    [_displayName release];
    [super dealloc];
}

@end
