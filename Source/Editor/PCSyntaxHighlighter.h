#import <Cocoa/Cocoa.h>

typedef enum {
    PCSyntaxLanguagePlain = 0,
    PCSyntaxLanguageCFamily,
    PCSyntaxLanguagePython,
    PCSyntaxLanguageShell,
    PCSyntaxLanguageMarkup,
    PCSyntaxLanguageCSS,
    PCSyntaxLanguageJavaScript,
    PCSyntaxLanguageJSON
} PCSyntaxLanguage;

@interface PCSyntaxHighlighter : NSObject
{
    NSTextView *_textView;
    NSString *_documentPath;
    PCSyntaxLanguage _language;
    BOOL _applyingHighlight;
}

- (id)initWithTextView:(NSTextView *)textView;

- (void)setDocumentPath:(NSString *)documentPath;
- (PCSyntaxLanguage)language;

- (void)highlightNow;
- (void)scheduleHighlight;
- (BOOL)isApplyingHighlight;

@end
