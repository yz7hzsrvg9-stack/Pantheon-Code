#include "../Workspace/PCTextStreamCore.h"
#import "PCSourceDocument.h"
#import "../Workspace/PCWorkspaceIdentity.h"
#import "../Workspace/PCWorkspace.h"
#import <CommonCrypto/CommonDigest.h>
#include "../Changes/PCDurableFile.h"   /* Rev5 closure S5 (F2-008/F8-004/W1-19-019): the one durable writer */
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <unistd.h>
#include <string.h>
#include <time.h>
#include <limits.h>

static NSString *PCSourceDocumentErrorDomain =
    @"PantheonCode.SourceDocument";

static const unsigned long long PCLargeSourceThresholdBytes =
    (2ULL * 1024ULL * 1024ULL);

static const NSUInteger PCLargeSourcePreviewBytes =
    (256U * 1024U);


static NSString *PCSourceDocumentOwnedRegularPath(
    NSString *path,
    NSString *workspaceRoot)
{
    if (![path isKindOfClass:[NSString class]] || [path length] == 0U ||
        ![workspaceRoot isKindOfClass:[NSString class]] ||
        [workspaceRoot length] == 0U) return nil;

    NSString *root=[workspaceRoot stringByStandardizingPath];
    NSDictionary *rootAttributes=[[NSFileManager defaultManager]
        fileAttributesAtPath:root traverseLink:NO];
    if (![[rootAttributes objectForKey:NSFileType]
            isEqualToString:NSFileTypeDirectory]) return nil;

    NSString *resolvedRoot=[[[root stringByResolvingSymlinksInPath]
        stringByStandardizingPath] copy];
    BOOL rootStable=[resolvedRoot isEqualToString:root];
    [resolvedRoot release];
    if (!rootStable) return nil;

    NSString *candidate=[path stringByStandardizingPath];
    if (![candidate isAbsolutePath] || [candidate isEqualToString:root]) return nil;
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
            if (![type isEqualToString:NSFileTypeRegular]) return nil;
        } else if (![type isEqualToString:NSFileTypeDirectory]) {
            return nil;
        }
    }

    NSString *resolvedCandidate=[[cursor stringByResolvingSymlinksInPath]
        stringByStandardizingPath];
    if (![resolvedCandidate isEqualToString:cursor] ||
        (![resolvedCandidate isEqualToString:root] &&
         ![resolvedCandidate hasPrefix:prefix])) return nil;
    return cursor;
}

/* Rev5 closure S5 (F8-006): the disk state of a file as stat(2) gives it; racy when its mtime second had not ended at `now`. */
static void PCSourceDocumentDiskStateFromStat(const struct stat *st, time_t now, PCSourceDiskState *state)
{
    memset(state, 0, sizeof(*state));
    state->valid = 1;
    state->device = (unsigned long long)st->st_dev;
    state->inode = (unsigned long long)st->st_ino;
    state->size = (unsigned long long)st->st_size;
    state->mtimeSeconds = (long long)st->st_mtimespec.tv_sec;
    state->mtimeNanoseconds = (long long)st->st_mtimespec.tv_nsec;
    state->ctimeSeconds = (long long)st->st_ctimespec.tv_sec;
    state->ctimeNanoseconds = (long long)st->st_ctimespec.tv_nsec;
    state->racy = ((long long)now <= state->mtimeSeconds) ? 1 : 0;
}

/* Rev5 closure S5 (F8-006): has the disk version changed since `loaded`?  Any identity, size or time difference is a change.
 * When those agree but `loaded` was racy, the content digest decides (currentDigest NULL = could not be read = changed). */
static BOOL PCSourceDocumentDiskStateChanged(const PCSourceDiskState *loaded, const PCSourceDiskState *current,
                                             const unsigned char *currentDigest)
{
    if (!loaded->valid) return NO;            /* nothing loaded yet: nothing to compare */
    if (!current->valid) return YES;          /* gone, or no longer a regular owned file */
    if (loaded->device != current->device || loaded->inode != current->inode || loaded->size != current->size ||
        loaded->mtimeSeconds != current->mtimeSeconds || loaded->mtimeNanoseconds != current->mtimeNanoseconds ||
        loaded->ctimeSeconds != current->ctimeSeconds || loaded->ctimeNanoseconds != current->ctimeNanoseconds)
        return YES;
    if (!loaded->racy || !loaded->hasDigest) return NO;
    if (currentDigest == NULL) return YES;
    return (memcmp(loaded->digest, currentDigest, sizeof(loaded->digest)) != 0) ? YES : NO;
}

static BOOL PCSourceDocumentStatEqual(const struct stat *a, const struct stat *b);

static BOOL PCSourceDocumentDigestOfFile(NSString *path, unsigned char digest[32])
{
    CC_SHA256_CTX context;
    unsigned char buffer[64U * 1024U];
    struct stat before, opened, after, named;
    unsigned long long remaining;
    if (lstat([path fileSystemRepresentation],&before)!=0 || !S_ISREG(before.st_mode) || before.st_size<0) return NO;
    int descriptor = open([path fileSystemRepresentation], O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (descriptor < 0) return NO;
    if (fstat(descriptor,&opened)!=0 || !PCSourceDocumentStatEqual(&before,&opened)) { (void)close(descriptor); return NO; }
    remaining=(unsigned long long)opened.st_size;
    CC_SHA256_Init(&context);
    while (remaining>0ULL) {
        size_t wanted=(remaining<(unsigned long long)sizeof(buffer) ? (size_t)remaining : sizeof(buffer));
        ssize_t count = read(descriptor, buffer, wanted);
        if (count > 0) { CC_SHA256_Update(&context, buffer, (CC_LONG)count); remaining-=(unsigned long long)count; continue; }
        if (count < 0 && errno == EINTR) continue;
        (void)close(descriptor);
        return NO;
    }
    if (fstat(descriptor,&after)!=0 || !PCSourceDocumentStatEqual(&opened,&after) ||
        lstat([path fileSystemRepresentation],&named)!=0 || !PCSourceDocumentStatEqual(&after,&named)) { (void)close(descriptor); return NO; }
    (void)close(descriptor);
    CC_SHA256_Final(digest, &context);
    return YES;
}

static BOOL PCSourceDocumentStatEqual(const struct stat *a, const struct stat *b)
{
    return S_ISREG(a->st_mode) && S_ISREG(b->st_mode) && a->st_dev==b->st_dev && a->st_ino==b->st_ino && a->st_size==b->st_size &&
        a->st_mtimespec.tv_sec==b->st_mtimespec.tv_sec && a->st_mtimespec.tv_nsec==b->st_mtimespec.tv_nsec &&
        a->st_ctimespec.tv_sec==b->st_ctimespec.tv_sec && a->st_ctimespec.tv_nsec==b->st_ctimespec.tv_nsec;
}

static NSData *PCSourceDocumentReadBoundRegularFile(
    NSString *path,
    NSUInteger maximumBytes,
    BOOL requireComplete,
    BOOL automatic,
    unsigned long long *fileSize,
    NSDate **modificationDate,
    PCSourceDiskState *diskState)
{
    struct stat before, opened, after, secondBefore, secondAfter, named;
    int descriptor;
    unsigned long long sourceBytes, targetBytes, totalRead = 0ULL;
    NSMutableData *data;
    unsigned char buffer[64U * 1024U];
    unsigned char firstDigest[CC_SHA256_DIGEST_LENGTH], secondDigest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_CTX firstContext, secondContext;

    if (fileSize != NULL) *fileSize = 0ULL;
    if (modificationDate != NULL) *modificationDate = nil;
    if (diskState != NULL) memset(diskState, 0, sizeof(*diskState));
    if (![path isKindOfClass:[NSString class]] || [path length] == 0U) return nil;
    if (lstat([path fileSystemRepresentation], &before) != 0 || !S_ISREG(before.st_mode)) return nil;
    descriptor = open([path fileSystemRepresentation], O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (descriptor < 0) return nil;
    if (fstat(descriptor, &opened) != 0 || !S_ISREG(opened.st_mode) ||
        (automatic ? (before.st_dev!=opened.st_dev || before.st_ino!=opened.st_ino) : !PCSourceDocumentStatEqual(&before,&opened)) ||
        opened.st_size < 0) {
        (void)close(descriptor);
        return nil;
    }

    sourceBytes = (unsigned long long)opened.st_size;
    if (automatic && sourceBytes > PCLargeSourceThresholdBytes) {
        maximumBytes=PCLargeSourcePreviewBytes+3U;
        requireComplete=NO;
    }
    targetBytes = sourceBytes;
    if (maximumBytes > 0U && targetBytes > (unsigned long long)maximumBytes)
        targetBytes = (unsigned long long)maximumBytes;
    if (targetBytes > (unsigned long long)NSUIntegerMax) {
        (void)close(descriptor);
        return nil;
    }

    data = [NSMutableData dataWithCapacity:(NSUInteger)targetBytes];
    CC_SHA256_Init(&firstContext);
    while (totalRead < targetBytes) {
        size_t wanted = sizeof(buffer);
        unsigned long long remaining = targetBytes - totalRead;
        if (remaining < (unsigned long long)wanted) wanted = (size_t)remaining;
        ssize_t count = read(descriptor, buffer, wanted);
        if (count > 0) {
            [data appendBytes:buffer length:(NSUInteger)count];
            CC_SHA256_Update(&firstContext,buffer,(CC_LONG)count);
            totalRead += (unsigned long long)count;
            continue;
        }
        if (count == 0) break;
        if (errno == EINTR) continue;
        (void)close(descriptor);
        return nil;
    }

    if (fstat(descriptor, &after) != 0 || !PCSourceDocumentStatEqual(&opened,&after) || totalRead != targetBytes ||
        (requireComplete && targetBytes != sourceBytes)) {
        (void)close(descriptor);
        return nil;
    }
    CC_SHA256_Final(firstDigest,&firstContext);
    if (targetBytes == sourceBytes) {
        unsigned long long secondRead=0ULL;
        if (fstat(descriptor,&secondBefore)!=0 || !PCSourceDocumentStatEqual(&after,&secondBefore) || lseek(descriptor,0,SEEK_SET)<0) { (void)close(descriptor); return nil; }
        CC_SHA256_Init(&secondContext);
        while (secondRead < sourceBytes) {
            size_t wanted=sizeof(buffer);
            if (sourceBytes-secondRead < (unsigned long long)wanted) wanted=(size_t)(sourceBytes-secondRead);
            ssize_t count=read(descriptor,buffer,wanted);
            if (count>0) { CC_SHA256_Update(&secondContext,buffer,(CC_LONG)count); secondRead+=(unsigned long long)count; continue; }
            if (count<0 && errno==EINTR) continue;
            (void)close(descriptor); return nil;
        }
        CC_SHA256_Final(secondDigest,&secondContext);
        if (fstat(descriptor,&secondAfter)!=0 || !PCSourceDocumentStatEqual(&secondBefore,&secondAfter) || memcmp(firstDigest,secondDigest,sizeof(firstDigest))!=0) { (void)close(descriptor); return nil; }
        after=secondAfter;
    }
    if (lstat([path fileSystemRepresentation],&named)!=0 || !PCSourceDocumentStatEqual(&after,&named)) { (void)close(descriptor); return nil; }
    (void)close(descriptor);

    if (fileSize != NULL) *fileSize = (unsigned long long)after.st_size;
    if (diskState != NULL) {
        PCSourceDocumentDiskStateFromStat(&after, time(NULL), diskState);
        if (targetBytes == sourceBytes) {   /* the whole file was read: its digest is known */
            memcpy(diskState->digest,firstDigest,sizeof(firstDigest));
            diskState->hasDigest = 1;
        }
    }
    if (modificationDate != NULL) {
        NSTimeInterval timestamp = (NSTimeInterval)after.st_mtimespec.tv_sec +
            ((NSTimeInterval)after.st_mtimespec.tv_nsec / 1000000000.0);
        *modificationDate = [NSDate dateWithTimeIntervalSince1970:timestamp];
    }
    return [NSData dataWithData:data];
}

typedef struct {
    PCSourceDiskState expected;
    NSString *path;
    NSString *workspaceRoot;
    BOOL rejected;
    unsigned char admittedDigest[32];
} PCSourcePrepublicationContext;

static int PCSourceDocumentBeforeRename(const char *path, void *opaque)
{
    PCSourcePrepublicationContext *context=(PCSourcePrepublicationContext *)opaque;
    NSString *owned=PCSourceDocumentOwnedRegularPath(context->path,context->workspaceRoot);
    struct stat before, after;
    PCSourceDiskState current;
    unsigned char digest[32]; BOOL haveDigest=NO;
    memset(&current,0,sizeof(current));
    if (!context->expected.valid || owned==nil || [owned fileSystemRepresentation]==NULL || strcmp([owned fileSystemRepresentation],path)!=0 || lstat(path,&before)!=0 || !S_ISREG(before.st_mode)) goto reject;
    PCSourceDocumentDiskStateFromStat(&before,time(NULL),&current);
    haveDigest=PCSourceDocumentDigestOfFile(owned,digest);
    if (!haveDigest || memcmp(digest,context->admittedDigest,sizeof(digest))!=0 || lstat(path,&after)!=0 || !PCSourceDocumentStatEqual(&before,&after) ||
        PCSourceDocumentDiskStateChanged(&context->expected,&current,haveDigest?digest:NULL)) goto reject;
    return 0;
reject:
    context->rejected=YES; errno=ESTALE; return -1;
}

static NSError *PCSourceDocumentError(
    NSInteger code,
    NSString *message)
{
    return [NSError errorWithDomain:PCSourceDocumentErrorDomain
                               code:code
                           userInfo:
        [NSDictionary dictionaryWithObject:
            (message != nil
                ? message
                : @"Source document error.")
                                  forKey:NSLocalizedDescriptionKey]];
}

@interface PCSourceDocument (Private)
+ (NSString *)retainPredecessorAtPath:(NSString *)path admittedSHA:(NSData *)sha workspaceRoot:(NSString *)workspaceRoot error:(NSError **)error;
- (BOOL)canonicalPath:(NSString *)path
    isInsideWorkspace:(NSString *)workspaceRoot;
- (unsigned long long)currentFileSize;
- (BOOL)reloadFileAutomatically:(BOOL)automatic error:(NSError **)error;
@end

@implementation PCSourceDocument

/* One nonoverwriting plain copy in the existing owner-selected history root. */
+ (NSString *)retainPredecessorAtPath:(NSString *)path admittedSHA:(NSData *)sha workspaceRoot:(NSString *)workspaceRoot error:(NSError **)error
{
    NSString *root=[PCWorkspaceIdentity historyRootForWorkspaceRoot:workspaceRoot error:error];
    NSString *copy=nil; int input=-1, output=-1; struct stat named, opened, after, copied, final;
    unsigned char bytes[64U*1024U], digest[32]; CC_SHA256_CTX hash; BOOL ok=NO, created=NO;
    unsigned long long remaining=0ULL;
    if (root==nil || ![sha isKindOfClass:[NSData class]] || [sha length]!=32U ||
        ![path isKindOfClass:[NSString class]] || ![path isAbsolutePath] ||
        lstat([path fileSystemRepresentation],&named)!=0 || !S_ISREG(named.st_mode)) goto done;
    input=open([path fileSystemRepresentation],O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
    if (input<0 || fstat(input,&opened)!=0 || !PCSourceDocumentStatEqual(&named,&opened) || opened.st_size<0) goto done;
    remaining=(unsigned long long)opened.st_size;
    NSString *nonce=[[NSProcessInfo processInfo] globallyUniqueString];
    NSString *leaf=[NSString stringWithFormat:@"%@.%@.recovery",[path lastPathComponent],nonce];
    const char *leafBytes=[leaf fileSystemRepresentation];
    if (leafBytes==NULL) goto done;
    if (strlen(leafBytes)>NAME_MAX) leaf=[NSString stringWithFormat:@"source.%@.recovery",nonce];
    copy=[root stringByAppendingPathComponent:leaf];
    output=open([copy fileSystemRepresentation],O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
    if (output<0) goto done;
    created=YES;
    if (fstat(output,&copied)!=0 || !S_ISREG(copied.st_mode)) goto done;
    CC_SHA256_Init(&hash);
    while (remaining>0ULL) {
        size_t wanted=(remaining<sizeof(bytes) ? (size_t)remaining : sizeof(bytes));
        ssize_t n=read(input,bytes,wanted);
        if (n==0) goto done;
        if (n<0) { if (errno==EINTR) continue; goto done; }
        CC_SHA256_Update(&hash,bytes,(CC_LONG)n);
        remaining-=(unsigned long long)n;
        ssize_t at=0; while (at<n) { ssize_t w=write(output,bytes+at,(size_t)(n-at)); if (w<0 && errno==EINTR) continue; if (w<=0) goto done; at+=w; }
    }
    CC_SHA256_Final(digest,&hash);
    if (memcmp(digest,[sha bytes],32U)!=0 || fstat(input,&after)!=0 || !PCSourceDocumentStatEqual(&opened,&after) ||
        lstat([path fileSystemRepresentation],&named)!=0 || !PCSourceDocumentStatEqual(&after,&named) ||
        fstat(output,&final)!=0 || final.st_dev!=copied.st_dev || final.st_ino!=copied.st_ino || final.st_size!=opened.st_size) goto done;
    if (close(output)!=0) { output=-1; goto done; } output=-1;
    if (pc_df_sync_file([copy fileSystemRepresentation])!=0 || pc_df_sync_parent_directory([copy fileSystemRepresentation])!=0 ||
        lstat([copy fileSystemRepresentation],&final)!=0 || !S_ISREG(final.st_mode) || final.st_dev!=copied.st_dev || final.st_ino!=copied.st_ino ||
        !PCSourceDocumentDigestOfFile(copy,digest) || memcmp(digest,[sha bytes],32U)!=0 ||
        lstat([copy fileSystemRepresentation],&final)!=0 || !S_ISREG(final.st_mode) || final.st_dev!=copied.st_dev || final.st_ino!=copied.st_ino) goto done;
    ok=YES;
done:
    if (input>=0) (void)close(input); if (output>=0) (void)close(output);
    if (!ok && error!=NULL) *error=PCSourceDocumentError(7,[NSString stringWithFormat:@"The original file %@ could not be retained and confirmed; nothing was replaced.%@%@",([path isKindOfClass:[NSString class]] ? [path lastPathComponent] : @"<unavailable>"),(created ? @" Retained path: " : @""),(created ? copy : @"")]);
    return ok ? copy : nil;
}

- (id)initWithPath:(NSString *)path
     workspaceRoot:(NSString *)workspaceRoot
             error:(NSError **)error
{
    self = [super init];
    if (!self)
        return nil;

    NSString *canonicalRoot=[workspaceRoot stringByStandardizingPath];
    NSString *ownedPath=PCSourceDocumentOwnedRegularPath(path,canonicalRoot);
    if ([ownedPath length] == 0U) {
        if (error != NULL) {
            *error = PCSourceDocumentError(
                2,
                @"Refusing to open source material that is outside the current workspace, symlinked, missing, or not a regular file.");
        }
        [self release];
        return nil;
    }

    _path = [ownedPath copy];
    _workspaceRoot = [canonicalRoot copy];
    _text = nil;
    _loadedModificationDate = nil;
    _fileSize = 0ULL;
    _modified = NO;
    _encoding = NSUTF8StringEncoding;
    _largeFile = NO;
    _fullyLoaded = NO;

    if (![self reload:error]) {
        [self release];
        return nil;
    }

    return self;
}

- (BOOL)canonicalPath:(NSString *)path
    isInsideWorkspace:(NSString *)workspaceRoot
{
    if (path == nil || workspaceRoot == nil)
        return NO;

    if ([path isEqualToString:workspaceRoot])
        return YES;

    return [path hasPrefix:
        [workspaceRoot stringByAppendingString:@"/"]];
}

- (NSString *)path
{
    return _path;
}

- (NSString *)displayName
{
    return [_path lastPathComponent];
}

- (NSString *)text
{
    return _text;
}

- (NSStringEncoding)encoding
{
    return _encoding;
}

- (BOOL)isModified
{
    return _modified;
}

- (void)markModified
{
    _modified = YES;
}

- (BOOL)isWritable
{
    if (_largeFile && !_fullyLoaded)
        return NO;

    NSString *ownedPath=PCSourceDocumentOwnedRegularPath(_path,_workspaceRoot);
    return ([ownedPath length] > 0U &&
        [[NSFileManager defaultManager] isWritableFileAtPath:ownedPath]);
}

- (unsigned long long)fileSize
{
    return _fileSize;
}

- (BOOL)isLargeFile
{
    return _largeFile;
}

- (BOOL)isFullyLoaded
{
    return _fullyLoaded;
}


- (unsigned long long)currentFileSize
{
    NSString *ownedPath=PCSourceDocumentOwnedRegularPath(_path,_workspaceRoot);
    if ([ownedPath length] == 0U) return 0ULL;
    NSDictionary *attributes =
        [[NSFileManager defaultManager]
            attributesOfItemAtPath:ownedPath
                             error:NULL];

    NSNumber *size =
        [attributes objectForKey:NSFileSize];

    return (size != nil
        ? [size unsignedLongLongValue]
        : 0ULL);
}

- (BOOL)hasChangedOnDisk
{
    /* Rev5 closure S5 (F8-006): device, inode, size and nanosecond mtime, then the content digest for a racy version. */
    PCSourceDiskState current;
    struct stat st;
    unsigned char digest[32];
    BOOL haveDigest = NO;
    NSString *ownedPath;

    if (!_diskState.valid)
        return NO;
    memset(&current, 0, sizeof(current));
    ownedPath = PCSourceDocumentOwnedRegularPath(_path, _workspaceRoot);
    if ([ownedPath length] > 0U && lstat([ownedPath fileSystemRepresentation], &st) == 0 && S_ISREG(st.st_mode))
        PCSourceDocumentDiskStateFromStat(&st, time(NULL), &current);
    if (current.valid && _diskState.racy && _diskState.hasDigest)
        haveDigest = PCSourceDocumentDigestOfFile(ownedPath, digest);
    return PCSourceDocumentDiskStateChanged(&_diskState, &current, haveDigest ? digest : NULL);
}

- (BOOL)reloadFileAutomatically:(BOOL)automatic error:(NSError **)error
{
    NSString *ownedPath=PCSourceDocumentOwnedRegularPath(_path,_workspaceRoot);
    unsigned long long loadedFileSize=0ULL;
    NSDate *loadedModificationDate=nil;
    NSStringEncoding encoding=NSUTF8StringEncoding;
    PCSourceDiskState loadedState;
    NSData *data;
    NSString *loaded;
    BOOL large, preview;
    if ([ownedPath length]==0U) {
        if (error!=NULL) *error=PCSourceDocumentError(3,@"Source ownership changed before the file could be read.");
        return NO;
    }
    data=PCSourceDocumentReadBoundRegularFile(ownedPath,0U,YES,automatic,
        &loadedFileSize,&loadedModificationDate,&loadedState);
    if (data==nil) {
        if (error!=NULL) *error=PCSourceDocumentError(3,@"Pantheon Code could not read the source file through bound regular-file authority.");
        return NO;
    }
    large=(loadedFileSize>PCLargeSourceThresholdBytes);
    preview=(automatic && large);
    if (preview) {
        const unsigned char *bytes=[data bytes];
        BOOL utf16=([data length]>=2U && ((bytes[0]==0xffU && bytes[1]==0xfeU) || (bytes[0]==0xfeU && bytes[1]==0xffU)));
        BOOL little=(utf16 && bytes[0]==0xffU);
        NSUInteger probeLength=[data length], cut;
        NSData *probe=data;
        if (loadedFileSize>(unsigned long long)probeLength) {
            if (utf16) {
                probeLength &= ~(NSUInteger)1U;
                if (probeLength>=4U) {
                    unsigned int unit=(little ? (bytes[probeLength-2U] | (bytes[probeLength-1U]<<8)) : ((bytes[probeLength-2U]<<8) | bytes[probeLength-1U]));
                    if (unit>=0xd800U && unit<=0xdbffU) probeLength-=2U;
                }
            } else probeLength=pc_ts_utf8_safe_prefix_length(bytes,probeLength);
            if (probeLength<[data length]) probe=[data subdataWithRange:NSMakeRange(0,probeLength)];
        }
        (void)[PCWorkspace sourceStringFromData:probe encoding:&encoding];
        cut=MIN([data length],PCLargeSourcePreviewBytes);
        if (utf16 && (encoding==NSUnicodeStringEncoding || encoding==NSUTF16LittleEndianStringEncoding || encoding==NSUTF16BigEndianStringEncoding)) {
            cut &= ~(NSUInteger)1U;
            if (cut>=4U) {
                unsigned int unit=(little ? (bytes[cut-2U] | (bytes[cut-1U]<<8)) : ((bytes[cut-2U]<<8) | bytes[cut-1U]));
                if (unit>=0xd800U && unit<=0xdbffU) cut-=2U;
            }
        } else if (encoding==NSUTF8StringEncoding) cut=pc_ts_utf8_safe_prefix_length(bytes,cut);
        data=[data subdataWithRange:NSMakeRange(0,cut)];
        loaded=([data length]==0U ? @"" : [[[NSString alloc] initWithData:data encoding:encoding] autorelease]);
    } else loaded=[PCWorkspace sourceStringFromData:data encoding:&encoding];
    if (loaded==nil || [loaded rangeOfString:[NSString stringWithFormat:@"%C",(unichar)0]].location!=NSNotFound) {
        if (error!=NULL) *error=PCSourceDocumentError(4,@"Pantheon Code will not open this binary-looking file in the source editor.");
        return NO;
    }
    [_text release];
    _text=[loaded copy];
    _encoding=encoding;
    _modified=NO;
    _largeFile=large;
    _fullyLoaded=!preview;
    _fileSize=loadedFileSize;
    [_loadedModificationDate release];
    _loadedModificationDate=[loadedModificationDate retain];
    _diskState=loadedState;
    return YES;
}

- (BOOL)reload:(NSError **)error
{
    return [self reloadFileAutomatically:!(_largeFile && _fullyLoaded) error:error];
}

- (BOOL)loadEntireFile:(NSError **)error
{
    if (!_largeFile) return YES;
    return [self reloadFileAutomatically:NO error:error];
}

- (BOOL)saveText:(NSString *)text error:(NSError **)error
{
    if (text == nil)
        text = @"";

    NSString *ownedPath=PCSourceDocumentOwnedRegularPath(_path,_workspaceRoot);
    if ([ownedPath length] == 0U) {
        if (error != NULL) {
            *error = PCSourceDocumentError(
                8,
                @"SOURCE_OWNERSHIP_CHANGED: the file is no longer a regular workspace-owned source path. Pantheon Code refused to write it.");
        }
        return NO;
    }

    if (![self isWritable]) {
        if (error != NULL) {
            *error = PCSourceDocumentError(
                5,
                @"The current source file is not writable.");
        }

        return NO;
    }

    if ([self hasChangedOnDisk]) {
        if (error != NULL) {
            *error = PCSourceDocumentError(
                6,
                @"SOURCE_CHANGED_ON_DISK: the file changed after it was opened. Pantheon Code refused to overwrite the newer disk version.");
        }

        return NO;
    }

    /* Rev5 closure S5 (F2-008/F8-004/W1-19-019, A4): the one durable writer (temp file + F_FULLFSYNC + rename + directory sync,
     * existing permissions kept) replaces -writeToFile:atomically:, which renamed without syncing anything.  Its three outcomes
     * are reported truthfully: 0 durable; -1 nothing replaced; -2 the new text IS on disk but the directory sync failed. */
    NSData *encoded = [text dataUsingEncoding:_encoding];
    if (encoded == nil) {
        if (error != NULL)
            *error = PCSourceDocumentError(7, [NSString stringWithFormat:
                @"Unable to save %@. The text cannot be represented in the file's encoding.", [_path lastPathComponent]]);
        return NO;
    }
    unsigned char admitted[32], afterCopy[32];
    if (!PCSourceDocumentDigestOfFile(ownedPath,admitted) || [self hasChangedOnDisk] ||
        (_diskState.hasDigest && memcmp(admitted,_diskState.digest,sizeof(admitted))!=0)) {
        if (error!=NULL) *error=PCSourceDocumentError(6,@"SOURCE_CHANGED_ON_DISK: the source version could not be confirmed. Nothing was replaced.");
        return NO;
    }
    NSString *predecessor=[[self class] retainPredecessorAtPath:ownedPath admittedSHA:[NSData dataWithBytes:admitted length:sizeof(admitted)] workspaceRoot:_workspaceRoot error:error];
    if (predecessor==nil) return NO;
    if ([self hasChangedOnDisk] || !PCSourceDocumentDigestOfFile(ownedPath,afterCopy) ||
        memcmp(admitted,afterCopy,sizeof(admitted))!=0) {
        if (error!=NULL) *error=PCSourceDocumentError(6,[NSString stringWithFormat:@"SOURCE_CHANGED_ON_DISK: nothing was replaced. Recovery copy: %@",predecessor]);
        return NO;
    }
    errno = 0;
    PCSourcePrepublicationContext context;
    memset(&context,0,sizeof(context)); context.expected=_diskState; context.path=_path; context.workspaceRoot=_workspaceRoot; memcpy(context.admittedDigest,admitted,sizeof(admitted));
    int written = pc_df_write_file_checked([ownedPath fileSystemRepresentation], [encoded bytes], (size_t)[encoded length], -1, PCSourceDocumentBeforeRename, &context);
    if (written == -1) {
        if (error != NULL) {
            if (context.rejected) {
                *error=PCSourceDocumentError(6,[NSString stringWithFormat:@"SOURCE_CHANGED_ON_DISK: the source version could not be confirmed immediately before publication. The write was refused. Recovery copy: %@",predecessor]);
                return NO;
            }
            int code = (errno != 0 ? errno : EIO);
            *error = PCSourceDocumentError(7, [NSString stringWithFormat:
                @"Unable to save %@. %s. The file on disk is unchanged. Recovery copy: %@", [_path lastPathComponent], strerror(code),predecessor]);
        }
        return NO;
    }

    NSString *verifiedPath=PCSourceDocumentOwnedRegularPath(_path,_workspaceRoot);
    PCSourceDiskState verifiedState;
    unsigned long long verifiedSize=0ULL;
    NSDate *verifiedDate=nil;
    NSData *verified=([verifiedPath length]>0U && [verifiedPath isEqual:ownedPath] ? PCSourceDocumentReadBoundRegularFile(verifiedPath,0U,YES,NO,&verifiedSize,&verifiedDate,&verifiedState) : nil);
    if (verified==nil || ![verified isEqualToData:encoded] || ![PCSourceDocumentOwnedRegularPath(_path,_workspaceRoot) isEqual:verifiedPath]) {
        if (error != NULL) {
            *error = PCSourceDocumentError(
                9,
                [NSString stringWithFormat:@"SAVE_COMMITTED_REVALIDATION_REQUIRED: source bytes may have been written, but Pantheon Code could not confirm the published bytes and workspace ownership after the save. Recovery copy: %@",predecessor]);
        }
        return NO;
    }

    [_text release];
    _text = [text copy];
    _modified = (written == -2) ? YES : NO;

    [_loadedModificationDate release];
    _loadedModificationDate = [verifiedDate retain];
    _diskState = verifiedState;
    _fileSize = verifiedSize;

    if (written == -2) {
        if (error != NULL)
            *error = PCSourceDocumentError(10, [NSString stringWithFormat:
                @"SAVE_NOT_DURABLE: the new text of %@ is in place on disk, but its folder could not be synced, so the save may not survive a power loss. The document stays marked as edited. Recovery copy: %@",
                [_path lastPathComponent],predecessor]);
        return NO;
    }

    return YES;
}

- (NSUInteger)lineCount
{
    if ([_text length] == 0)
        return 1;

    NSUInteger count = 1;
    NSUInteger index = 0;
    NSUInteger length = [_text length];

    while (index < length) {
        unichar character = [_text characterAtIndex:index];

        if (character == '\n') {
            count++;
        } else if (character == '\r') {
            count++;

            if ((index + 1) < length &&
                [_text characterAtIndex:(index + 1)] == '\n') {
                index++;
            }
        }

        index++;
    }

    return count;
}

- (void)dealloc
{
    [_path release];
    [_workspaceRoot release];
    [_text release];
    [_loadedModificationDate release];
    [super dealloc];
}

@end
