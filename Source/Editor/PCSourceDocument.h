#import <Cocoa/Cocoa.h>
#include <sys/types.h>

/* Rev5 closure S5 (F8-006): what the editor knows about the disk version it loaded or last saved.  Modification time alone
 * misses a same-second, same-size change (HFS+ keeps whole seconds); device, inode and size are compared too, and when the
 * version was "racy" (its mtime second was not yet over when it was read or written) its SHA-256 settles it. */
typedef struct {
    int valid;
    unsigned long long device, inode, size;
    long long mtimeSeconds, mtimeNanoseconds;
    long long ctimeSeconds, ctimeNanoseconds;
    int racy;
    int hasDigest;
    unsigned char digest[32];
} PCSourceDiskState;

@interface PCSourceDocument : NSObject
{
    PCSourceDiskState _diskState;
    NSString *_path;
    NSString *_workspaceRoot;
    NSString *_text;
    NSStringEncoding _encoding;
    NSDate *_loadedModificationDate;
    unsigned long long _fileSize;
    BOOL _modified;
    BOOL _largeFile;
    BOOL _fullyLoaded;
}

- (id)initWithPath:(NSString *)path
     workspaceRoot:(NSString *)workspaceRoot
             error:(NSError **)error;

- (NSString *)path;
- (NSString *)displayName;
- (NSString *)text;
- (NSStringEncoding)encoding;

- (BOOL)isModified;
- (void)markModified;

- (BOOL)isWritable;
- (BOOL)hasChangedOnDisk;

- (unsigned long long)fileSize;
- (BOOL)isLargeFile;
- (BOOL)isFullyLoaded;
- (BOOL)loadEntireFile:(NSError **)error;

- (BOOL)reload:(NSError **)error;
- (BOOL)saveText:(NSString *)text error:(NSError **)error;

- (NSUInteger)lineCount;

@end
