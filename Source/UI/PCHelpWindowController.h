#import <Cocoa/Cocoa.h>

/* Pantheon Code Help (owner, 15 Dec 2026): a native, offline, searchable guide with links inside itself.
 * The text is Source/Resources/PantheonHelp.txt (format: a "=== Section" line, then topics opened by "@topic id",
 * "@title", optional "@keywords" and "@covers", then body lines with ## headings, - bullets, 1. steps, > notes,
 * **bold**, `code` and [[topic-id#Heading|text]] links).  Nothing is fetched from the network. */
@interface PCHelpWindowController : NSWindowController
{
    NSOutlineView *_outline;
    NSTextView *_contentTextView;
    NSSearchField *_searchField;
    NSSegmentedControl *_historyControl;
    NSMutableArray *_sections;        /* [{name, topics:[topic ids]}] in file order */
    NSMutableDictionary *_topicsByID; /* id -> {id, title, section, keywords, covers, lines, text} */
    NSMutableArray *_topicOrder;
    NSMutableArray *_problems;        /* format problems found while reading the text */
    NSMutableDictionary *_backlinks;  /* id -> ids of topics that link to it */
    NSMutableArray *_back, *_forward;
    NSString *_current;               /* "topic-id", "topic-id#Heading" or "?query" */
    NSDictionary *_anchors;           /* heading -> character index in the page shown */
}

- (id)init;                                    /* reads PantheonHelp.txt from the application's resources */
- (id)initWithHelpText:(NSString *)text;       /* for tests and the missing-resource case */

- (void)showHelp:(id)sender;
- (void)showKeyboardShortcuts:(id)sender;
- (IBAction)goBack:(id)sender;
- (IBAction)goForward:(id)sender;
- (IBAction)goHome:(id)sender;
- (IBAction)search:(id)sender;

- (BOOL)showTopic:(NSString *)target;           /* "topic-id" or "topic-id#Heading"; NO when there is no such topic */
- (void)showSearchResultsFor:(NSString *)query;
- (NSArray *)searchResultsFor:(NSString *)query; /* topic ids, best first */
- (NSArray *)topicIdentifiers;
- (NSDictionary *)topicWithIdentifier:(NSString *)identifier;
- (NSArray *)sectionNames;
- (NSAttributedString *)renderedTopic:(NSString *)identifier anchors:(NSDictionary **)anchors;
- (NSSet *)coveredItems;                        /* every "kind:name" listed by an @covers line */
- (NSArray *)problems;                          /* format problems and links that lead nowhere */
- (NSString *)currentLocation;
- (NSTextView *)contentTextView;

@end
