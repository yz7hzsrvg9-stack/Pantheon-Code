#import <Cocoa/Cocoa.h>

extern NSString *PCEditorIndentUsesSpacesPreference;
extern NSString *PCEditorTabWidthPreference;

@interface PCSourceTextView : NSTextView
{
    NSUndoManager *_sourceUndoManager;
}

- (BOOL)indentUsesSpaces;
- (NSUInteger)editorTabWidth;
- (NSUInteger)visualColumnForCharacterIndex:(NSUInteger)characterIndex;

@end
