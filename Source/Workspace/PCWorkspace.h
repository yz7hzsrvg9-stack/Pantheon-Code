#import <Cocoa/Cocoa.h>

typedef enum { PCWorkspaceReadUnknown=0, PCWorkspaceReadInput, PCWorkspaceReadEnvironment, PCWorkspaceReadHost, PCWorkspaceReadHostCapacity } PCWorkspaceReadCause;

@interface PCWorkspace : NSObject
{
    NSString *_rootPath;
    NSString *_displayName;
}

+ (NSString *)sourceStringFromData:(NSData *)data encoding:(NSStringEncoding *)encoding;

@property (readonly, copy) NSString *rootPath;
@property (readonly, copy) NSString *displayName;

- (id)initWithRootPath:(NSString *)path error:(NSError **)error;

- (NSArray *)relativeFileManifestWithError:(NSString **)error cause:(PCWorkspaceReadCause *)cause;
- (NSString *)firstXcodeProjectPath;
- (BOOL)containsCanonicalPath:(NSString *)path;

/* Read-only agent surface. All paths supplied here are workspace-relative. */
- (NSDictionary *)workspaceInfoWithError:(NSString **)error cause:(PCWorkspaceReadCause *)cause;
- (NSDictionary *)listDirectoryAtRelativePath:(NSString *)relativePath
                                     maxItems:(unsigned int)maxItems
                                        error:(NSString **)errorMessage
                                        cause:(PCWorkspaceReadCause *)cause;
- (NSDictionary *)fileInfoAtRelativePath:(NSString *)relativePath error:(NSString **)errorMessage cause:(PCWorkspaceReadCause *)cause;
- (NSDictionary *)readFileAtRelativePath:(NSString *)relativePath
                                maxBytes:(unsigned int)maxBytes
                                   error:(NSString **)errorMessage
                                   cause:(PCWorkspaceReadCause *)cause;
/* IR1 T-02 / T-05 / T-01: see PCWorkspace.m. */
+ (NSArray *)referenceCorpusNames;
- (NSDictionary *)readFileRangeAtRelativePath:(NSString *)relativePath startLine:(unsigned int)startLine lineCount:(unsigned int)lineCount fromEnd:(BOOL)fromEnd corpus:(NSString *)corpus error:(NSString **)errorMessage cause:(PCWorkspaceReadCause *)cause;
- (NSDictionary *)searchText:(NSString *)query relativePath:(NSString *)relativePath maxResults:(unsigned int)maxResults skipMatches:(unsigned int)skipMatches fileGlob:(NSString *)fileGlob corpus:(NSString *)corpus error:(NSString **)errorMessage cause:(PCWorkspaceReadCause *)cause;

@end

@interface PCWorkspace (LineNumbers)
/* The lines of text as read_file_range numbers them (an empty last line after a final line break, and for empty text). */
+ (NSArray *)linesOfText:(NSString *)text;
@end
