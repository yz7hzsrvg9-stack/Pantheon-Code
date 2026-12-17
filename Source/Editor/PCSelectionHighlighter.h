#import <Cocoa/Cocoa.h>

@interface PCSelectionHighlighter : NSObject
{
    NSTextView *_textView;
    NSMutableArray *_highlightedRanges;
    BOOL _active;
}

- (id)initWithTextView:(NSTextView *)textView;

- (void)setActive:(BOOL)active;

- (void)refreshHighlight;
- (void)clearHighlight;

@end
