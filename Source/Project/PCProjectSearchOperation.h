#import <Cocoa/Cocoa.h>

@interface PCProjectSearchOperation : NSOperation
{
    NSString *_rootPath;
    NSString *_query;
    NSUInteger _maximumResults;
    NSString *_overlayRelativePath;
    NSString *_overlayText;
    BOOL _matchCase;
    BOOL _wholeWord;
    id _completionTarget;
    SEL _completionSelector;
}

- (id)initWithRootPath:(NSString *)rootPath
                 query:(NSString *)query
        maximumResults:(NSUInteger)maximumResults
      completionTarget:(id)completionTarget
              selector:(SEL)selector;

- (id)initWithRootPath:(NSString *)rootPath
                 query:(NSString *)query
        maximumResults:(NSUInteger)maximumResults
   overlayRelativePath:(NSString *)overlayRelativePath
           overlayText:(NSString *)overlayText
             matchCase:(BOOL)matchCase
             wholeWord:(BOOL)wholeWord
      completionTarget:(id)completionTarget
              selector:(SEL)selector;

- (id)initWithRootPath:(NSString *)rootPath
                 query:(NSString *)query
        maximumResults:(NSUInteger)maximumResults
   overlayRelativePath:(NSString *)overlayRelativePath
           overlayText:(NSString *)overlayText
       overlayEncoding:(NSStringEncoding)overlayEncoding
             matchCase:(BOOL)matchCase
             wholeWord:(BOOL)wholeWord
      completionTarget:(id)completionTarget
              selector:(SEL)selector;

@end
