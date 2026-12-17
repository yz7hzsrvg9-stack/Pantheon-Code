#import <Cocoa/Cocoa.h>

@class PCLineNumberRulerView;

@protocol PCLineNumberRulerViewDelegate <NSObject>
- (void)lineNumberRulerView:(PCLineNumberRulerView *)ruler
 didToggleBreakpointAtLine:(NSUInteger)lineNumber;
@optional
/* A click on a problem or finding marker: show that problem. */
- (void)lineNumberRulerView:(PCLineNumberRulerView *)ruler
     didClickMarkerAtLine:(NSUInteger)lineNumber;
@end

typedef enum {
    PCEditorMarkerNone = 0,
    PCEditorMarkerError,
    PCEditorMarkerWarning,
    PCEditorMarkerBreakpoint,
    PCEditorMarkerAgentChange
} PCEditorMarkerType;

@interface PCLineNumberRulerView : NSRulerView
{
    NSTextView *_textView;
    NSMutableArray *_lineStarts;
    NSDictionary *_labelAttributes;
    NSMutableDictionary *_markersByLine;
    NSMutableSet *_agentFindingLines;
    NSMutableSet *_breakpointLines;
    NSMutableDictionary *_markerMessages;
    NSUInteger _executionLineNumber;
    id<PCLineNumberRulerViewDelegate> _markerDelegate;
}

- (id)initWithScrollView:(NSScrollView *)scrollView
                textView:(NSTextView *)textView;

- (void)setMarkerDelegate:(id<PCLineNumberRulerViewDelegate>)delegate;
- (void)refreshLineCache;

- (NSUInteger)lineCount;
- (NSUInteger)lineNumberForCharacterIndex:(NSUInteger)characterIndex;
- (NSUInteger)characterIndexForLineNumber:(NSUInteger)lineNumber;

/*
 * establishes a generic marker lane. Problems, breakpoints and
 * agent-change annotations plug into this API later without redesigning
 * the source editor.
 */
- (void)setMarkerType:(PCEditorMarkerType)markerType
        forLineNumber:(NSUInteger)lineNumber;
- (PCEditorMarkerType)markerTypeForLineNumber:(NSUInteger)lineNumber;

/*
 * keeps AI findings independent from compiler/toolchain markers.
 * A source line may therefore show both a build/problem glyph and an
 * AI-finding diamond without either provenance replacing the other.
 */
- (void)setAgentFindingMarkerForLineNumber:(NSUInteger)lineNumber;
- (BOOL)hasAgentFindingMarkerForLineNumber:(NSUInteger)lineNumber;
- (void)clearAgentFindingMarkers;
- (void)clearPrimaryMarkers;

- (void)setBreakpointMarkerForLineNumber:(NSUInteger)lineNumber enabled:(BOOL)enabled;
- (BOOL)hasBreakpointMarkerForLineNumber:(NSUInteger)lineNumber;
- (void)clearBreakpointMarkers;
- (void)setExecutionLineNumber:(NSUInteger)lineNumber;

- (void)clearAllMarkers;

/* The text shown when the pointer rests on a line's marker. */
- (void)setMarkerMessage:(NSString *)message forLineNumber:(NSUInteger)lineNumber;

@end
