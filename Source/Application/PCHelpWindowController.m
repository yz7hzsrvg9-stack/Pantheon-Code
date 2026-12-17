#import "PCHelpWindowController.h"

/* Pantheon Code Help (owner, 15 Dec 2026): native, offline, searchable, with links inside itself, covering every
 * tool and function.  The words live in PantheonHelp.txt in the application's resources; this window reads them
 * once, shows one topic at a time with Back and Forward, searches titles, keywords and text as you type, and
 * follows [[topic#Heading]] links.  A regression test checks that every model tool, menu command, toolbar item and
 * Preferences tab is covered and that every link leads somewhere. */

static NSString * const PCHelpLinkPrefix = @"help:";
static NSString * const PCHelpToolbarHistory = @"PantheonCode.Help.History";
static NSString * const PCHelpToolbarHome = @"PantheonCode.Help.Home";
static NSString * const PCHelpToolbarSearch = @"PantheonCode.Help.Search";

static NSString *PCHelpTrim(NSString *s)
{
    return [s stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
}

static NSString *PCHelpMissingText(void)
{
    return @"=== Pantheon Code Help\n@topic start-welcome\n@title Help is missing\n"
           @"The Help text (PantheonHelp.txt) is missing from this copy of Pantheon Code. Reinstall Pantheon Code to restore it.\n";
}

/* A list line's marker: "- " bullet, "1. " step, "> " note; returns the kind and sets *rest and *number. */
static NSString *PCHelpLineKind(NSString *line, NSString **rest, NSString **number)
{
    NSUInteger i=0U, n=[line length];
    if ([line hasPrefix:@"- "]) { *rest=[line substringFromIndex:2U]; return @"bullet"; }
    if ([line hasPrefix:@"> "]) { *rest=[line substringFromIndex:2U]; return @"note"; }
    while (i<n && i<3U && [[NSCharacterSet decimalDigitCharacterSet] characterIsMember:[line characterAtIndex:i]]) i++;
    if (i>0U && i+1U<n && [line characterAtIndex:i]=='.' && [line characterAtIndex:i+1U]==' ') {
        *number=[line substringToIndex:i]; *rest=[line substringFromIndex:i+2U]; return @"number";
    }
    return nil;
}

@interface PCHelpWindowController (Private)
- (void)readHelpText:(NSString *)text;
- (void)finishTopic:(NSMutableDictionary *)topic;
- (void)checkLinks;
- (NSString *)plainText:(NSString *)line;
- (void)appendInline:(NSString *)text attributes:(NSDictionary *)base to:(NSMutableAttributedString *)output;
- (void)appendParagraph:(NSString *)text kind:(NSString *)kind number:(NSString *)number to:(NSMutableAttributedString *)output;
- (NSDictionary *)bodyAttributes;
- (NSMutableParagraphStyle *)paragraphStyleForKind:(NSString *)kind;
- (NSAttributedString *)renderedSearchFor:(NSString *)query;
- (NSString *)snippetForTopic:(NSDictionary *)topic words:(NSArray *)words;
- (NSArray *)searchWords:(NSString *)query;
- (void)navigateTo:(NSString *)location record:(BOOL)record highlight:(NSArray *)words;
- (void)highlightWords:(NSArray *)words;
- (void)updateHistoryControl;
- (void)selectOutlineTopic:(NSString *)identifier;
- (NSString *)topicPartOf:(NSString *)location;
- (NSString *)homeTopic;
- (void)historyClicked:(id)sender;
- (void)presentWindow:(id)sender;
- (NSArray *)toolbarAllowedItemIdentifiers:(NSToolbar *)toolbar;
- (NSArray *)toolbarDefaultItemIdentifiers:(NSToolbar *)toolbar;
- (NSToolbarItem *)toolbar:(NSToolbar *)toolbar itemForItemIdentifier:(NSString *)identifier willBeInsertedIntoToolbar:(BOOL)flag;
- (BOOL)textView:(NSTextView *)textView clickedOnLink:(id)link atIndex:(NSUInteger)charIndex;
@end

@implementation PCHelpWindowController

- (id)init
{
    NSString *path=[[NSBundle mainBundle] pathForResource:@"PantheonHelp" ofType:@"txt"];
    NSString *text=(path!=nil ? [NSString stringWithContentsOfFile:path encoding:NSUTF8StringEncoding error:NULL] : nil);
    return [self initWithHelpText:(text!=nil ? text : PCHelpMissingText())];
}

- (id)initWithHelpText:(NSString *)text
{
    NSWindow *window=[[[NSWindow alloc] initWithContentRect:NSMakeRect(0, 0, 860, 580)
                                                  styleMask:(NSTitledWindowMask|NSClosableWindowMask|NSMiniaturizableWindowMask|NSResizableWindowMask|NSUnifiedTitleAndToolbarWindowMask)
                                                    backing:NSBackingStoreBuffered defer:YES] autorelease];
    [window setTitle:@"Pantheon Code Help"];
    [window setMinSize:NSMakeSize(640, 400)];
    [window setFrameAutosaveName:@"PantheonCode.Help.Window"];
    self=[super initWithWindow:window];
    if (self==nil) return nil;

    _sections=[[NSMutableArray alloc] init]; _topicsByID=[[NSMutableDictionary alloc] init]; _topicOrder=[[NSMutableArray alloc] init];
    _problems=[[NSMutableArray alloc] init]; _backlinks=[[NSMutableDictionary alloc] init];
    _back=[[NSMutableArray alloc] init]; _forward=[[NSMutableArray alloc] init];
    [self readHelpText:(text!=nil ? text : PCHelpMissingText())];
    if ([_topicOrder count]==0U) [self readHelpText:PCHelpMissingText()];

    {   /* toolbar: Back/Forward, Home, and the search field, as in Leopard's Help Viewer */
        NSToolbar *toolbar=[[[NSToolbar alloc] initWithIdentifier:@"PantheonCode.Help.Toolbar"] autorelease];
        [toolbar setDelegate:(id)self]; [toolbar setAllowsUserCustomization:NO]; [toolbar setDisplayMode:NSToolbarDisplayModeIconOnly];
        [window setToolbar:toolbar];
    }
    {
        NSView *content=[window contentView];
        NSSplitView *split=[[[NSSplitView alloc] initWithFrame:[content bounds]] autorelease];
        NSScrollView *left=[[[NSScrollView alloc] initWithFrame:NSMakeRect(0, 0, 220, NSHeight([content bounds]))] autorelease];
        NSScrollView *right=[[[NSScrollView alloc] initWithFrame:NSMakeRect(0, 0, 640, NSHeight([content bounds]))] autorelease];
        NSTableColumn *column=[[[NSTableColumn alloc] initWithIdentifier:@"topic"] autorelease];
        NSEnumerator *e; NSDictionary *section;

        [split setVertical:YES]; [split setDividerStyle:NSSplitViewDividerStyleThin];
        [split setAutoresizingMask:(NSViewWidthSizable|NSViewHeightSizable)];

        [left setHasVerticalScroller:YES]; [left setAutohidesScrollers:YES]; [left setBorderType:NSNoBorder];
        _outline=[[NSOutlineView alloc] initWithFrame:[[left contentView] bounds]];
        [column setEditable:NO]; [column setResizingMask:NSTableColumnAutoresizingMask];
        [[column dataCell] setLineBreakMode:NSLineBreakByTruncatingTail];
        [_outline addTableColumn:column]; [_outline setOutlineTableColumn:column];
        [_outline setHeaderView:nil];
        [_outline setSelectionHighlightStyle:NSTableViewSelectionHighlightStyleSourceList];
        [_outline setColumnAutoresizingStyle:NSTableViewUniformColumnAutoresizingStyle];
        [_outline setDataSource:(id)self]; [_outline setDelegate:(id)self];
        [left setDocumentView:_outline];
        [column setWidth:NSWidth([[left contentView] bounds])];

        [right setHasVerticalScroller:YES]; [right setAutohidesScrollers:NO]; [right setBorderType:NSNoBorder];
        _contentTextView=[[NSTextView alloc] initWithFrame:[[right contentView] bounds]];
        [_contentTextView setEditable:NO]; [_contentTextView setSelectable:YES]; [_contentTextView setRichText:YES];
        [_contentTextView setTextContainerInset:NSMakeSize(28.0, 20.0)];
        [_contentTextView setAutoresizingMask:NSViewWidthSizable];
        [_contentTextView setMinSize:NSMakeSize(0.0, 0.0)]; [_contentTextView setMaxSize:NSMakeSize(1.0e7, 1.0e7)];
        [_contentTextView setVerticallyResizable:YES]; [_contentTextView setHorizontallyResizable:NO];
        [[_contentTextView textContainer] setWidthTracksTextView:YES];
        [_contentTextView setLinkTextAttributes:[NSDictionary dictionaryWithObjectsAndKeys:
            [NSColor colorWithCalibratedRed:0.11 green:0.33 blue:0.70 alpha:1.0],NSForegroundColorAttributeName,
            [NSCursor pointingHandCursor],NSCursorAttributeName,nil]];
        [_contentTextView setDelegate:(id)self];
        [right setDocumentView:_contentTextView];

        [split addSubview:left]; [split addSubview:right];
        [content addSubview:split];
        [split adjustSubviews];
        [split setPosition:220.0 ofDividerAtIndex:0];

        [_outline reloadData];
        e=[_sections objectEnumerator];
        while ((section=[e nextObject])!=nil) [_outline expandItem:section];
    }
    [self navigateTo:[self homeTopic] record:NO highlight:nil];
    return self;
}

- (void)dealloc
{
    [[[self window] toolbar] setDelegate:nil];
    [_outline setDataSource:nil]; [_outline setDelegate:nil]; [_contentTextView setDelegate:nil];
    [_outline release]; [_contentTextView release]; [_searchField release]; [_historyControl release];
    [_sections release]; [_topicsByID release]; [_topicOrder release]; [_problems release]; [_backlinks release];
    [_back release]; [_forward release]; [_current release]; [_anchors release];
    [super dealloc];
}

#pragma mark Reading the text

- (void)readHelpText:(NSString *)text
{
    NSArray *lines=[[text stringByReplacingOccurrencesOfString:@"\r" withString:@""] componentsSeparatedByString:@"\n"];
    NSEnumerator *e=[lines objectEnumerator]; NSString *line; NSMutableDictionary *topic=nil; NSString *section=@"Pantheon Code Help";
    NSUInteger number=0U;
    NSCharacterSet *idChars=[NSCharacterSet characterSetWithCharactersInString:@"abcdefghijklmnopqrstuvwxyz0123456789-"];
    while ((line=[e nextObject])!=nil) {
        number++;
        if ([line hasPrefix:@"//"]) continue;   /* a note for whoever edits the text */
        if ([line hasPrefix:@"=== "]) {
            NSEnumerator *s=[_sections objectEnumerator]; NSDictionary *existing; BOOL found=NO;
            [self finishTopic:topic]; topic=nil;
            section=PCHelpTrim([line substringFromIndex:4U]);
            while ((existing=[s nextObject])!=nil) if ([[existing objectForKey:@"name"] isEqual:section]) found=YES;
            if (!found) [_sections addObject:[NSDictionary dictionaryWithObjectsAndKeys:section,@"name",[NSMutableArray array],@"topics",nil]];
        } else if ([line hasPrefix:@"@topic "]) {
            NSString *identifier=PCHelpTrim([line substringFromIndex:7U]);
            [self finishTopic:topic]; topic=nil;
            if ([identifier length]==0U || [[identifier stringByTrimmingCharactersInSet:idChars] length]>0U)
                [_problems addObject:[NSString stringWithFormat:@"line %lu: bad topic id \"%@\"",(unsigned long)number,identifier]];
            else if ([_topicsByID objectForKey:identifier]!=nil)
                [_problems addObject:[NSString stringWithFormat:@"line %lu: topic id \"%@\" is used twice",(unsigned long)number,identifier]];
            else {
                if ([_sections count]==0U) [_sections addObject:[NSDictionary dictionaryWithObjectsAndKeys:section,@"name",[NSMutableArray array],@"topics",nil]];
                topic=[NSMutableDictionary dictionaryWithObjectsAndKeys:identifier,@"id",section,@"section",[NSMutableArray array],@"lines",
                       @"",@"keywords",[NSMutableArray array],@"covers",nil];
            }
        } else if (topic!=nil && [line hasPrefix:@"@title "]) {
            [topic setObject:PCHelpTrim([line substringFromIndex:7U]) forKey:@"title"];
        } else if (topic!=nil && [line hasPrefix:@"@keywords "]) {
            [topic setObject:PCHelpTrim([line substringFromIndex:10U]) forKey:@"keywords"];
        } else if (topic!=nil && [line hasPrefix:@"@covers "]) {
            /* items are "kind:name"; a menu title may contain spaces, so a word without a kind joins the item before it */
            NSEnumerator *c=[[PCHelpTrim([line substringFromIndex:8U]) componentsSeparatedByString:@" "] objectEnumerator]; NSString *word;
            NSMutableArray *covers=[topic objectForKey:@"covers"]; BOOL open=NO;
            while ((word=[c nextObject])!=nil) {
                if ([word length]==0U) continue;
                if ([word hasPrefix:@"tool:"] || [word hasPrefix:@"menu:"] || [word hasPrefix:@"toolbar:"] || [word hasPrefix:@"pref:"]) { [covers addObject:word]; open=YES; }
                else if (open) [covers replaceObjectAtIndex:[covers count]-1U withObject:[NSString stringWithFormat:@"%@ %@",[covers lastObject],word]];
                else [_problems addObject:[NSString stringWithFormat:@"line %lu: @covers item \"%@\" has no kind (tool:, menu:, toolbar:, pref:)",(unsigned long)number,word]];
            }
        } else if ([line hasPrefix:@"@"]) {
            [_problems addObject:[NSString stringWithFormat:@"line %lu: unknown or misplaced directive \"%@\"",(unsigned long)number,line]];
        } else if (topic!=nil) {
            [[topic objectForKey:@"lines"] addObject:line];
        } else if ([PCHelpTrim(line) length]>0U) {
            [_problems addObject:[NSString stringWithFormat:@"line %lu: text outside a topic",(unsigned long)number]];
        }
    }
    [self finishTopic:topic];
    [self checkLinks];
}

- (void)finishTopic:(NSMutableDictionary *)topic
{
    NSMutableString *plain; NSEnumerator *e; NSString *line, *identifier=[topic objectForKey:@"id"];
    NSEnumerator *s; NSDictionary *section;
    if (topic==nil) return;
    if ([[topic objectForKey:@"title"] length]==0U) {
        [_problems addObject:[NSString stringWithFormat:@"topic \"%@\" has no @title",identifier]];
        [topic setObject:identifier forKey:@"title"];
    }
    plain=[NSMutableString string];
    e=[[topic objectForKey:@"lines"] objectEnumerator];
    while ((line=[e nextObject])!=nil) { [plain appendString:[self plainText:line]]; [plain appendString:@"\n"]; }
    [topic setObject:plain forKey:@"plain"];
    [topic setObject:[[topic objectForKey:@"title"] lowercaseString] forKey:@"titleLower"];
    [topic setObject:[[topic objectForKey:@"keywords"] lowercaseString] forKey:@"keywordsLower"];
    [topic setObject:[[[topic objectForKey:@"covers"] componentsJoinedByString:@" "] lowercaseString] forKey:@"coversLower"];
    [topic setObject:[plain lowercaseString] forKey:@"plainLower"];
    [_topicsByID setObject:topic forKey:identifier];
    [_topicOrder addObject:identifier];
    s=[_sections objectEnumerator];
    while ((section=[s nextObject])!=nil) if ([[section objectForKey:@"name"] isEqual:[topic objectForKey:@"section"]]) [[section objectForKey:@"topics"] addObject:identifier];
}

/* "## Heading" text of a topic, for #anchor links. */
static NSArray *PCHelpHeadings(NSDictionary *topic)
{
    NSMutableArray *out=[NSMutableArray array]; NSEnumerator *e=[[topic objectForKey:@"lines"] objectEnumerator]; NSString *line;
    while ((line=[e nextObject])!=nil) {
        if ([line hasPrefix:@"### "]) [out addObject:PCHelpTrim([line substringFromIndex:4U])];
        else if ([line hasPrefix:@"## "]) [out addObject:PCHelpTrim([line substringFromIndex:3U])];
    }
    return out;
}

- (void)checkLinks
{
    NSEnumerator *e=[_topicOrder objectEnumerator]; NSString *identifier;
    [_backlinks removeAllObjects];
    while ((identifier=[e nextObject])!=nil) {
        NSDictionary *topic=[_topicsByID objectForKey:identifier];
        NSString *all=[[topic objectForKey:@"lines"] componentsJoinedByString:@"\n"];
        NSUInteger at=0U, length=[all length];
        while (at<length) {
            NSRange open=[all rangeOfString:@"[[" options:0 range:NSMakeRange(at,length-at)], close;
            NSString *inner, *target, *to, *anchor=nil; NSRange bar, hash;
            if (open.location==NSNotFound) break;
            close=[all rangeOfString:@"]]" options:0 range:NSMakeRange(NSMaxRange(open),length-NSMaxRange(open))];
            if (close.location==NSNotFound) { [_problems addObject:[NSString stringWithFormat:@"%@: a link is not closed with ]]",identifier]]; break; }
            inner=[all substringWithRange:NSMakeRange(NSMaxRange(open),close.location-NSMaxRange(open))];
            bar=[inner rangeOfString:@"|"]; target=(bar.location==NSNotFound ? inner : [inner substringToIndex:bar.location]);
            hash=[target rangeOfString:@"#"]; to=target;
            if (hash.location!=NSNotFound) { to=[target substringToIndex:hash.location]; anchor=[target substringFromIndex:NSMaxRange(hash)]; }
            to=PCHelpTrim(to);
            if ([_topicsByID objectForKey:to]==nil)
                [_problems addObject:[NSString stringWithFormat:@"%@: link to \"%@\" leads nowhere",identifier,target]];
            else if (anchor!=nil && ![PCHelpHeadings([_topicsByID objectForKey:to]) containsObject:PCHelpTrim(anchor)])
                [_problems addObject:[NSString stringWithFormat:@"%@: link to \"%@\" names a heading that is not there",identifier,target]];
            else if (![to isEqual:identifier]) {
                NSMutableArray *list=[_backlinks objectForKey:to];
                if (list==nil) { list=[NSMutableArray array]; [_backlinks setObject:list forKey:to]; }
                if (![list containsObject:identifier]) [list addObject:identifier];
            }
            at=NSMaxRange(close);
        }
    }
}

/* The line as a reader sees it (markers and link targets removed), for searching and snippets. */
- (NSString *)plainText:(NSString *)line
{
    NSMutableString *out=[NSMutableString string]; NSString *rest=nil, *number=nil; NSUInteger at=0U, length;
    if ([line hasPrefix:@"### "]) line=[line substringFromIndex:4U];
    else if ([line hasPrefix:@"## "]) line=[line substringFromIndex:3U];
    else if (PCHelpLineKind(line,&rest,&number)!=nil) line=rest;
    length=[line length];
    while (at<length) {
        NSRange open=[line rangeOfString:@"[[" options:0 range:NSMakeRange(at,length-at)], close, bar;
        NSString *inner;
        if (open.location==NSNotFound) { [out appendString:[line substringFromIndex:at]]; break; }
        [out appendString:[line substringWithRange:NSMakeRange(at,open.location-at)]];
        close=[line rangeOfString:@"]]" options:0 range:NSMakeRange(NSMaxRange(open),length-NSMaxRange(open))];
        if (close.location==NSNotFound) { [out appendString:[line substringFromIndex:open.location]]; break; }
        inner=[line substringWithRange:NSMakeRange(NSMaxRange(open),close.location-NSMaxRange(open))];
        bar=[inner rangeOfString:@"|"];
        if (bar.location!=NSNotFound) [out appendString:[inner substringFromIndex:NSMaxRange(bar)]];
        else {
            NSRange hash=[inner rangeOfString:@"#"]; NSDictionary *t=[_topicsByID objectForKey:(hash.location==NSNotFound ? inner : [inner substringToIndex:hash.location])];
            [out appendString:(hash.location!=NSNotFound ? [inner substringFromIndex:NSMaxRange(hash)] : (t!=nil ? [t objectForKey:@"title"] : inner))];
        }
        at=NSMaxRange(close);
    }
    [out replaceOccurrencesOfString:@"**" withString:@"" options:0 range:NSMakeRange(0,[out length])];
    [out replaceOccurrencesOfString:@"`" withString:@"" options:0 range:NSMakeRange(0,[out length])];
    return out;
}

#pragma mark Rendering

- (NSDictionary *)bodyAttributes
{
    return [NSDictionary dictionaryWithObjectsAndKeys:[NSFont systemFontOfSize:13.0],NSFontAttributeName,
            [NSColor colorWithCalibratedWhite:0.12 alpha:1.0],NSForegroundColorAttributeName,nil];
}

- (NSMutableParagraphStyle *)paragraphStyleForKind:(NSString *)kind
{
    NSMutableParagraphStyle *style=[[[NSParagraphStyle defaultParagraphStyle] mutableCopy] autorelease];
    [style setLineSpacing:2.0]; [style setParagraphSpacing:9.0];
    if ([kind isEqual:@"bullet"] || [kind isEqual:@"number"]) {
        NSTextTab *tab=[[[NSTextTab alloc] initWithType:NSLeftTabStopType location:26.0] autorelease];
        [style setTabStops:[NSArray arrayWithObject:tab]]; [style setDefaultTabInterval:26.0];
        [style setFirstLineHeadIndent:8.0]; [style setHeadIndent:26.0]; [style setParagraphSpacing:4.0];
    } else if ([kind isEqual:@"note"]) {
        NSTextBlock *block=[[[NSTextBlock alloc] init] autorelease];
        [block setBackgroundColor:[NSColor colorWithCalibratedRed:0.94 green:0.96 blue:0.99 alpha:1.0]];
        [block setBorderColor:[NSColor colorWithCalibratedRed:0.70 green:0.78 blue:0.90 alpha:1.0]];
        [block setWidth:1.0 type:NSTextBlockAbsoluteValueType forLayer:NSTextBlockBorder];
        [block setWidth:9.0 type:NSTextBlockAbsoluteValueType forLayer:NSTextBlockPadding];
        [block setWidth:2.0 type:NSTextBlockAbsoluteValueType forLayer:NSTextBlockMargin];
        /* the box takes the page's width: with no width its text area is 0 wide, one letter a line (owner, 17 Dec) */
        [block setValue:100.0 type:NSTextBlockPercentageValueType forDimension:NSTextBlockWidth];
        [style setTextBlocks:[NSArray arrayWithObject:block]]; [style setParagraphSpacing:10.0];
    }
    return style;
}

- (void)appendInline:(NSString *)text attributes:(NSDictionary *)base to:(NSMutableAttributedString *)output
{
    NSUInteger at=0U, length=[text length]; BOOL bold=NO, code=NO;
    NSFont *font=[base objectForKey:NSFontAttributeName]; CGFloat size=[font pointSize];
    NSFont *monaco=[NSFont fontWithName:@"Monaco" size:size-2.0];
    if (monaco==nil) monaco=[NSFont userFixedPitchFontOfSize:size-2.0];
    while (at<length) {
        unichar c=[text characterAtIndex:at];
        if (!code && c=='*' && at+1U<length && [text characterAtIndex:at+1U]=='*') { bold=!bold; at+=2U; continue; }
        if (c=='`') { code=!code; at++; continue; }
        if (!code && c=='[' && at+1U<length && [text characterAtIndex:at+1U]=='[') {
            NSRange close=[text rangeOfString:@"]]" options:0 range:NSMakeRange(at+2U,length-at-2U)];
            if (close.location!=NSNotFound) {
                NSString *inner=[text substringWithRange:NSMakeRange(at+2U,close.location-at-2U)], *target, *shown, *to;
                NSRange bar=[inner rangeOfString:@"|"], hash; NSDictionary *topic;
                NSMutableDictionary *attributes=[[base mutableCopy] autorelease];
                target=PCHelpTrim(bar.location==NSNotFound ? inner : [inner substringToIndex:bar.location]);
                hash=[target rangeOfString:@"#"]; to=(hash.location==NSNotFound ? target : [target substringToIndex:hash.location]);
                topic=[_topicsByID objectForKey:to];
                shown=(bar.location!=NSNotFound ? [inner substringFromIndex:NSMaxRange(bar)] :
                       (hash.location!=NSNotFound ? [target substringFromIndex:NSMaxRange(hash)] : (topic!=nil ? [topic objectForKey:@"title"] : to)));
                if (bold) [attributes setObject:[[NSFontManager sharedFontManager] convertFont:font toHaveTrait:NSBoldFontMask] forKey:NSFontAttributeName];
                if (topic!=nil) {
                    [attributes setObject:[PCHelpLinkPrefix stringByAppendingString:target] forKey:NSLinkAttributeName];
                    [attributes setObject:[topic objectForKey:@"title"] forKey:NSToolTipAttributeName];
                }
                [output appendAttributedString:[[[NSAttributedString alloc] initWithString:shown attributes:attributes] autorelease]];
                at=NSMaxRange(close); continue;
            }
        }
        {   /* a run of ordinary characters */
            NSUInteger end=at+1U; NSMutableDictionary *attributes;
            while (end<length) {
                unichar d=[text characterAtIndex:end];
                if (d=='`' || (!code && ((d=='*' && end+1U<length && [text characterAtIndex:end+1U]=='*') || (d=='[' && end+1U<length && [text characterAtIndex:end+1U]=='[')))) break;
                end++;
            }
            attributes=[[base mutableCopy] autorelease];
            if (code) {
                [attributes setObject:monaco forKey:NSFontAttributeName];
                [attributes setObject:[NSColor colorWithCalibratedWhite:0.92 alpha:1.0] forKey:NSBackgroundColorAttributeName];
            } else if (bold) [attributes setObject:[[NSFontManager sharedFontManager] convertFont:font toHaveTrait:NSBoldFontMask] forKey:NSFontAttributeName];
            [output appendAttributedString:[[[NSAttributedString alloc] initWithString:[text substringWithRange:NSMakeRange(at,end-at)] attributes:attributes] autorelease]];
            at=end;
        }
    }
}

- (void)appendParagraph:(NSString *)text kind:(NSString *)kind number:(NSString *)number to:(NSMutableAttributedString *)output
{
    NSMutableDictionary *attributes=[[[self bodyAttributes] mutableCopy] autorelease];
    NSUInteger start=[output length];
    if (text==nil) return;
    [attributes setObject:[self paragraphStyleForKind:kind] forKey:NSParagraphStyleAttributeName];
    if ([kind isEqual:@"bullet"]) [output appendAttributedString:[[[NSAttributedString alloc] initWithString:@"•\t" attributes:attributes] autorelease]];
    else if ([kind isEqual:@"number"]) [output appendAttributedString:[[[NSAttributedString alloc] initWithString:[number stringByAppendingString:@".\t"] attributes:attributes] autorelease]];
    [self appendInline:text attributes:attributes to:output];
    [output appendAttributedString:[[[NSAttributedString alloc] initWithString:@"\n" attributes:attributes] autorelease]];
    [output addAttribute:NSParagraphStyleAttributeName value:[attributes objectForKey:NSParagraphStyleAttributeName] range:NSMakeRange(start,[output length]-start)];
}

static void PCHelpAppendHeading(NSMutableAttributedString *out, NSString *text, CGFloat size, CGFloat before, CGFloat after, NSColor *colour)
{
    NSMutableParagraphStyle *style=[[[NSParagraphStyle defaultParagraphStyle] mutableCopy] autorelease];
    [style setParagraphSpacingBefore:before]; [style setParagraphSpacing:after];
    [out appendAttributedString:[[[NSAttributedString alloc] initWithString:[text stringByAppendingString:@"\n"] attributes:
        [NSDictionary dictionaryWithObjectsAndKeys:[NSFont boldSystemFontOfSize:size],NSFontAttributeName,colour,NSForegroundColorAttributeName,style,NSParagraphStyleAttributeName,nil]] autorelease]];
}

- (NSAttributedString *)renderedTopic:(NSString *)identifier anchors:(NSDictionary **)anchors
{
    NSDictionary *topic=[_topicsByID objectForKey:identifier];
    NSMutableAttributedString *out=[[[NSMutableAttributedString alloc] init] autorelease];
    NSMutableDictionary *marks=[NSMutableDictionary dictionary];
    NSMutableString *paragraph=nil; NSString *kind=nil, *number=nil;
    NSEnumerator *e; NSString *line;
    NSColor *ink=[NSColor colorWithCalibratedWhite:0.10 alpha:1.0], *grey=[NSColor colorWithCalibratedWhite:0.45 alpha:1.0];
    if (topic==nil) return nil;
    {
        NSMutableParagraphStyle *style=[[[NSParagraphStyle defaultParagraphStyle] mutableCopy] autorelease]; [style setParagraphSpacing:2.0];
        [out appendAttributedString:[[[NSAttributedString alloc] initWithString:[[[topic objectForKey:@"section"] uppercaseString] stringByAppendingString:@"\n"] attributes:
            [NSDictionary dictionaryWithObjectsAndKeys:[NSFont boldSystemFontOfSize:10.0],NSFontAttributeName,grey,NSForegroundColorAttributeName,style,NSParagraphStyleAttributeName,nil]] autorelease]];
    }
    PCHelpAppendHeading(out,[topic objectForKey:@"title"],20.0,0.0,12.0,ink);
    e=[[topic objectForKey:@"lines"] objectEnumerator];
    while (1) {
        NSString *rest=nil, *n=nil, *lineKind;
        line=[e nextObject];
        if (line!=nil) line=[line stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        lineKind=(line!=nil ? PCHelpLineKind(line,&rest,&n) : nil);
        if (line==nil || [line length]==0U || lineKind!=nil || [line hasPrefix:@"#"]) {
            if (paragraph!=nil) { [self appendParagraph:paragraph kind:kind number:number to:out]; paragraph=nil; kind=nil; number=nil; }
        }
        if (line==nil) break;
        if ([line length]==0U) continue;
        if ([line hasPrefix:@"### "] || [line hasPrefix:@"## "]) {
            BOOL major=[line hasPrefix:@"## "]; NSString *heading=PCHelpTrim([line substringFromIndex:(major ? 3U : 4U)]);
            [marks setObject:[NSNumber numberWithUnsignedInteger:[out length]] forKey:heading];
            PCHelpAppendHeading(out,heading,(major ? 15.0 : 13.0),(major ? 12.0 : 8.0),(major ? 5.0 : 3.0),ink);
            continue;
        }
        if (lineKind!=nil) { paragraph=[NSMutableString stringWithString:rest]; kind=lineKind; number=n; continue; }
        if (paragraph==nil) { paragraph=[NSMutableString stringWithString:line]; kind=@"body"; }
        else { [paragraph appendString:@" "]; [paragraph appendString:line]; }
    }
    if ([identifier hasPrefix:@"g-"] && [[_backlinks objectForKey:identifier] count]>0U) {   /* glossary: where the term is used */
        NSMutableArray *links=[NSMutableArray array]; NSEnumerator *b=[[_backlinks objectForKey:identifier] objectEnumerator]; NSString *from;
        while ((from=[b nextObject])!=nil) if (![from hasPrefix:@"g-"]) [links addObject:[NSString stringWithFormat:@"[[%@]]",from]];
        if ([links count]>0U) {
            PCHelpAppendHeading(out,@"Mentioned in",13.0,12.0,4.0,ink);
            [self appendParagraph:[links componentsJoinedByString:@" · "] kind:@"body" number:nil to:out];
        }
    }
    if (anchors!=NULL) *anchors=marks;
    return out;
}

#pragma mark Search

- (NSArray *)searchWords:(NSString *)query
{
    NSMutableArray *words=[NSMutableArray array];
    NSEnumerator *e=[[[PCHelpTrim(query) lowercaseString] componentsSeparatedByCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] objectEnumerator];
    NSString *word;
    while ((word=[e nextObject])!=nil) if ([word length]>0U && ![words containsObject:word]) [words addObject:word];
    return words;
}

static NSUInteger PCHelpCount(NSString *haystack, NSString *needle, NSUInteger cap)
{
    NSUInteger count=0U, at=0U, length=[haystack length];
    while (at<length && count<cap) {
        NSRange r=[haystack rangeOfString:needle options:NSLiteralSearch range:NSMakeRange(at,length-at)];
        if (r.location==NSNotFound) break;
        count++; at=NSMaxRange(r);
    }
    return count;
}

- (NSArray *)searchResultsFor:(NSString *)query
{
    NSArray *words=[self searchWords:query]; NSMutableArray *scored=[NSMutableArray array], *out=[NSMutableArray array];
    NSEnumerator *e=[_topicOrder objectEnumerator]; NSString *identifier; NSUInteger order=0U, i;
    if ([words count]==0U) return out;
    while ((identifier=[e nextObject])!=nil) {
        NSDictionary *t=[_topicsByID objectForKey:identifier]; NSUInteger score=0U; BOOL all=YES; NSEnumerator *w=[words objectEnumerator]; NSString *word;
        while (all && (word=[w nextObject])!=nil) {
            NSUInteger inTitle=PCHelpCount([t objectForKey:@"titleLower"],word,1U), inKeys=PCHelpCount([t objectForKey:@"keywordsLower"],word,1U),
                       inCovers=PCHelpCount([t objectForKey:@"coversLower"],word,1U), inBody=PCHelpCount([t objectForKey:@"plainLower"],word,12U);
            if (inTitle+inKeys+inCovers+inBody==0U) all=NO;
            score+=inTitle*40U+inKeys*12U+inCovers*12U+inBody;
            if ([[t objectForKey:@"titleLower"] isEqual:word]) score+=60U;
        }
        if (all) [scored addObject:[NSArray arrayWithObjects:[NSNumber numberWithUnsignedInteger:score],[NSNumber numberWithUnsignedInteger:order],identifier,nil]];
        order++;
    }
    /* best score first, then the guide's own order (a stable selection sort keeps this simple and Leopard-safe) */
    while ([scored count]>0U) {
        NSUInteger best=0U;
        for (i=1U; i<[scored count]; i++) {
            NSArray *a=[scored objectAtIndex:i], *b=[scored objectAtIndex:best];
            NSUInteger sa=[[a objectAtIndex:0] unsignedIntegerValue], sb=[[b objectAtIndex:0] unsignedIntegerValue];
            if (sa>sb || (sa==sb && [[a objectAtIndex:1] unsignedIntegerValue]<[[b objectAtIndex:1] unsignedIntegerValue])) best=i;
        }
        [out addObject:[[scored objectAtIndex:best] objectAtIndex:2]]; [scored removeObjectAtIndex:best];
    }
    return out;
}

- (NSString *)snippetForTopic:(NSDictionary *)topic words:(NSArray *)words
{
    NSString *plain=[[[topic objectForKey:@"plain"] componentsSeparatedByString:@"\n"] componentsJoinedByString:@" "];
    NSString *lower=[plain lowercaseString]; NSRange hit=NSMakeRange(NSNotFound,0U); NSEnumerator *e=[words objectEnumerator]; NSString *word;
    NSUInteger start, end, length=[plain length]; NSRange space;
    while (hit.location==NSNotFound && (word=[e nextObject])!=nil) hit=[lower rangeOfString:word];
    if (hit.location==NSNotFound) hit=NSMakeRange(0U,0U);
    start=(hit.location>60U ? hit.location-60U : 0U); end=MIN(length,start+180U);
    if (start>0U) { space=[plain rangeOfString:@" " options:0 range:NSMakeRange(start,end-start)]; if (space.location!=NSNotFound) start=NSMaxRange(space); }
    if (end<length) { space=[plain rangeOfString:@" " options:NSBackwardsSearch range:NSMakeRange(start,end-start)]; if (space.location!=NSNotFound && space.location>start) end=space.location; }
    return [NSString stringWithFormat:@"%@%@%@",(start>0U ? @"…" : @""),PCHelpTrim([plain substringWithRange:NSMakeRange(start,end-start)]),(end<length ? @"…" : @"")];
}

- (NSAttributedString *)renderedSearchFor:(NSString *)query
{
    NSArray *results=[self searchResultsFor:query], *words=[self searchWords:query];
    NSMutableAttributedString *out=[[[NSMutableAttributedString alloc] init] autorelease];
    NSEnumerator *e=[results objectEnumerator]; NSString *identifier;
    NSColor *ink=[NSColor colorWithCalibratedWhite:0.10 alpha:1.0], *grey=[NSColor colorWithCalibratedWhite:0.45 alpha:1.0];
    PCHelpAppendHeading(out,@"Search Results",20.0,0.0,6.0,ink);
    [self appendParagraph:([results count]==0U ? [NSString stringWithFormat:@"Nothing in Help mentions “%@”. Try fewer or different words, or look under [[g-investigation|Glossary]].",PCHelpTrim(query)] :
                           [NSString stringWithFormat:@"%lu %@ “%@”.",(unsigned long)[results count],([results count]==1U ? @"topic mentions" : @"topics mention"),PCHelpTrim(query)])
                     kind:@"body" number:nil to:out];
    while ((identifier=[e nextObject])!=nil) {
        NSDictionary *t=[_topicsByID objectForKey:identifier];
        NSMutableParagraphStyle *style=[[[NSParagraphStyle defaultParagraphStyle] mutableCopy] autorelease];
        [style setParagraphSpacingBefore:8.0]; [style setParagraphSpacing:1.0];
        [out appendAttributedString:[[[NSAttributedString alloc] initWithString:[t objectForKey:@"title"] attributes:
            [NSDictionary dictionaryWithObjectsAndKeys:[NSFont boldSystemFontOfSize:13.0],NSFontAttributeName,style,NSParagraphStyleAttributeName,
             [PCHelpLinkPrefix stringByAppendingString:identifier],NSLinkAttributeName,nil]] autorelease]];
        [out appendAttributedString:[[[NSAttributedString alloc] initWithString:[NSString stringWithFormat:@"  —  %@\n",[t objectForKey:@"section"]] attributes:
            [NSDictionary dictionaryWithObjectsAndKeys:[NSFont systemFontOfSize:11.0],NSFontAttributeName,grey,NSForegroundColorAttributeName,style,NSParagraphStyleAttributeName,nil]] autorelease]];
        {
            NSMutableParagraphStyle *snip=[[[NSParagraphStyle defaultParagraphStyle] mutableCopy] autorelease]; [snip setParagraphSpacing:4.0];
            [out appendAttributedString:[[[NSAttributedString alloc] initWithString:[[self snippetForTopic:t words:words] stringByAppendingString:@"\n"] attributes:
                [NSDictionary dictionaryWithObjectsAndKeys:[NSFont systemFontOfSize:12.0],NSFontAttributeName,[NSColor colorWithCalibratedWhite:0.25 alpha:1.0],NSForegroundColorAttributeName,snip,NSParagraphStyleAttributeName,nil]] autorelease]];
        }
    }
    return out;
}

#pragma mark Navigation

- (NSString *)topicPartOf:(NSString *)location
{
    NSRange hash;
    if (location==nil || [location hasPrefix:@"?"]) return nil;
    hash=[location rangeOfString:@"#"];
    return (hash.location==NSNotFound ? location : [location substringToIndex:hash.location]);
}

- (NSString *)homeTopic
{
    if ([_topicsByID objectForKey:@"start-welcome"]!=nil) return @"start-welcome";
    return ([_topicOrder count]>0U ? [_topicOrder objectAtIndex:0] : nil);
}

- (void)navigateTo:(NSString *)location record:(BOOL)record highlight:(NSArray *)words
{
    NSAttributedString *page; NSDictionary *anchors=nil; NSString *topic=[self topicPartOf:location]; NSUInteger scrollTo=0U;
    if (location==nil) return;
    if ([location hasPrefix:@"?"]) page=[self renderedSearchFor:[location substringFromIndex:1U]];
    else {
        page=[self renderedTopic:topic anchors:&anchors];
        if (page==nil) return;
        if (![topic isEqual:location]) {
            NSNumber *mark=[anchors objectForKey:[location substringFromIndex:[topic length]+1U]];
            if (mark!=nil) scrollTo=[mark unsignedIntegerValue];
        }
    }
    if (record && _current!=nil && ![_current isEqual:location] && !([_current hasPrefix:@"?"] && [location hasPrefix:@"?"])) {
        [_back addObject:_current]; [_forward removeAllObjects];
    }
    [_current release]; _current=[location copy];
    [_anchors release]; _anchors=[anchors retain];
    [[_contentTextView textStorage] setAttributedString:page];
    [_contentTextView setSelectedRange:NSMakeRange(0U,0U)];
    if (topic!=nil) [self selectOutlineTopic:topic]; else [_outline deselectAll:nil];
    [_contentTextView scrollPoint:NSZeroPoint];
    if (scrollTo>0U) {
        NSLayoutManager *layout=[_contentTextView layoutManager]; NSRange glyphs; NSRect rect;
        glyphs=[layout glyphRangeForCharacterRange:NSMakeRange(scrollTo,1U) actualCharacterRange:NULL];
        rect=[layout boundingRectForGlyphRange:glyphs inTextContainer:[_contentTextView textContainer]];
        [_contentTextView scrollPoint:NSMakePoint(0.0,MAX(0.0,NSMinY(rect)-8.0))];
    }
    if ([words count]>0U) [self highlightWords:words];
    [self updateHistoryControl];
}

/* After a search, the words found are shaded in the topic and the first one is scrolled into view. */
- (void)highlightWords:(NSArray *)words
{
    NSLayoutManager *layout=[_contentTextView layoutManager]; NSString *text=[[_contentTextView string] lowercaseString];
    NSEnumerator *e=[words objectEnumerator]; NSString *word; NSUInteger first=NSNotFound;
    NSDictionary *shade=[NSDictionary dictionaryWithObject:[NSColor colorWithCalibratedRed:1.0 green:0.90 blue:0.45 alpha:1.0] forKey:NSBackgroundColorAttributeName];
    while ((word=[e nextObject])!=nil) {
        NSUInteger at=0U, length=[text length], count=0U;
        while (at<length && count<200U) {
            NSRange r=[text rangeOfString:word options:NSLiteralSearch range:NSMakeRange(at,length-at)];
            if (r.location==NSNotFound) break;
            [layout addTemporaryAttributes:shade forCharacterRange:r];
            if (first==NSNotFound || r.location<first) first=r.location;
            at=NSMaxRange(r); count++;
        }
    }
    if (first!=NSNotFound) [_contentTextView scrollRangeToVisible:NSMakeRange(first,0U)];
}

- (BOOL)showTopic:(NSString *)target
{
    NSString *topic=[self topicPartOf:target];
    if (topic==nil || [_topicsByID objectForKey:topic]==nil) return NO;
    [self navigateTo:target record:YES highlight:nil];
    return YES;
}

- (void)showSearchResultsFor:(NSString *)query
{
    if ([PCHelpTrim(query) length]==0U) return;
    [self navigateTo:[@"?" stringByAppendingString:PCHelpTrim(query)] record:YES highlight:nil];
}

- (IBAction)search:(id)sender
{
    NSString *query=PCHelpTrim([_searchField stringValue]);
    (void)sender;
    if ([query length]==0U) { if ([_current hasPrefix:@"?"]) [self goBack:nil]; return; }
    [self showSearchResultsFor:query];
}

- (IBAction)goBack:(id)sender
{
    NSString *location;
    (void)sender;
    if ([_back count]==0U) return;
    location=[[[_back lastObject] retain] autorelease]; [_back removeLastObject];
    if (_current!=nil) [_forward addObject:_current];
    [self navigateTo:location record:NO highlight:nil];
}

- (IBAction)goForward:(id)sender
{
    NSString *location;
    (void)sender;
    if ([_forward count]==0U) return;
    location=[[[_forward lastObject] retain] autorelease]; [_forward removeLastObject];
    if (_current!=nil) [_back addObject:_current];
    [self navigateTo:location record:NO highlight:nil];
}

- (IBAction)goHome:(id)sender
{
    (void)sender;
    [self navigateTo:[self homeTopic] record:YES highlight:nil];
}

- (void)historyClicked:(id)sender
{
    if ([sender selectedSegment]==0) [self goBack:sender]; else [self goForward:sender];
}

- (void)updateHistoryControl
{
    [_historyControl setEnabled:([_back count]>0U) forSegment:0];
    [_historyControl setEnabled:([_forward count]>0U) forSegment:1];
}

- (BOOL)textView:(NSTextView *)textView clickedOnLink:(id)link atIndex:(NSUInteger)charIndex
{
    NSString *value=([link isKindOfClass:[NSURL class]] ? [link absoluteString] : link);
    (void)textView; (void)charIndex;
    if (![value isKindOfClass:[NSString class]] || ![value hasPrefix:PCHelpLinkPrefix]) return YES;   /* nothing leaves the guide */
    value=[value substringFromIndex:[PCHelpLinkPrefix length]];
    if ([self topicPartOf:value]==nil || [_topicsByID objectForKey:[self topicPartOf:value]]==nil) { NSBeep(); return YES; }
    if ([_current hasPrefix:@"?"]) [self navigateTo:value record:YES highlight:[self searchWords:[_current substringFromIndex:1U]]];
    else [self navigateTo:value record:YES highlight:nil];
    return YES;
}

- (void)presentWindow:(id)sender
{
    NSWindow *window=[self window];
    [self showWindow:sender];
    if (![window isVisible] && [[NSUserDefaults standardUserDefaults] objectForKey:@"NSWindow Frame PantheonCode.Help.Window"]==nil) [window center];
    [window makeKeyAndOrderFront:sender];
    [NSApp activateIgnoringOtherApps:YES];
}

- (void)showHelp:(id)sender
{
    if (_current==nil || [_current hasPrefix:@"?"]) [self navigateTo:[self homeTopic] record:YES highlight:nil];
    [self presentWindow:sender];
}

- (void)showKeyboardShortcuts:(id)sender
{
    if (![self showTopic:@"keys-shortcuts"]) [self goHome:nil];
    [self presentWindow:sender];
}

#pragma mark Outline (sidebar)

- (void)selectOutlineTopic:(NSString *)identifier
{
    NSEnumerator *e=[_sections objectEnumerator]; NSDictionary *section;
    while ((section=[e nextObject])!=nil) {
        NSUInteger index=[[section objectForKey:@"topics"] indexOfObject:identifier];
        if (index!=NSNotFound) {
            NSInteger row;
            [_outline expandItem:section];
            row=[_outline rowForItem:[[section objectForKey:@"topics"] objectAtIndex:index]];
            if (row>=0 && row!=[_outline selectedRow]) { [_outline selectRowIndexes:[NSIndexSet indexSetWithIndex:(NSUInteger)row] byExtendingSelection:NO]; [_outline scrollRowToVisible:row]; }
            return;
        }
    }
}

- (NSInteger)outlineView:(NSOutlineView *)view numberOfChildrenOfItem:(id)item
{
    (void)view;
    if (item==nil) return (NSInteger)[_sections count];
    if ([item isKindOfClass:[NSDictionary class]]) return (NSInteger)[[item objectForKey:@"topics"] count];
    return 0;
}

- (id)outlineView:(NSOutlineView *)view child:(NSInteger)index ofItem:(id)item
{
    (void)view;
    if (item==nil) return [_sections objectAtIndex:(NSUInteger)index];
    return [[item objectForKey:@"topics"] objectAtIndex:(NSUInteger)index];
}

- (BOOL)outlineView:(NSOutlineView *)view isItemExpandable:(id)item
{
    (void)view;
    return [item isKindOfClass:[NSDictionary class]];
}

- (id)outlineView:(NSOutlineView *)view objectValueForTableColumn:(NSTableColumn *)column byItem:(id)item
{
    (void)view; (void)column;
    if ([item isKindOfClass:[NSDictionary class]]) return [[item objectForKey:@"name"] uppercaseString];
    return [[_topicsByID objectForKey:item] objectForKey:@"title"];
}

- (BOOL)outlineView:(NSOutlineView *)view isGroupItem:(id)item
{
    (void)view;
    return [item isKindOfClass:[NSDictionary class]];
}

- (BOOL)outlineView:(NSOutlineView *)view shouldSelectItem:(id)item
{
    (void)view;
    return ![item isKindOfClass:[NSDictionary class]];
}

- (BOOL)outlineView:(NSOutlineView *)view shouldEditTableColumn:(NSTableColumn *)column item:(id)item
{
    (void)view; (void)column; (void)item;
    return NO;
}

- (void)outlineViewSelectionDidChange:(NSNotification *)note
{
    id item=[_outline itemAtRow:[_outline selectedRow]];
    (void)note;
    if (![item isKindOfClass:[NSString class]] || [item isEqual:[self topicPartOf:_current]]) return;
    [self showTopic:item];
}

#pragma mark Toolbar

- (NSArray *)toolbarAllowedItemIdentifiers:(NSToolbar *)toolbar
{
    (void)toolbar;
    return [NSArray arrayWithObjects:PCHelpToolbarHistory,PCHelpToolbarHome,NSToolbarFlexibleSpaceItemIdentifier,PCHelpToolbarSearch,nil];
}

- (NSArray *)toolbarDefaultItemIdentifiers:(NSToolbar *)toolbar
{
    return [self toolbarAllowedItemIdentifiers:toolbar];
}

- (NSToolbarItem *)toolbar:(NSToolbar *)toolbar itemForItemIdentifier:(NSString *)identifier willBeInsertedIntoToolbar:(BOOL)flag
{
    NSToolbarItem *item=[[[NSToolbarItem alloc] initWithItemIdentifier:identifier] autorelease];
    (void)toolbar; (void)flag;
    if ([identifier isEqual:PCHelpToolbarHistory]) {
        if (_historyControl==nil) {
            _historyControl=[[NSSegmentedControl alloc] initWithFrame:NSMakeRect(0, 0, 64, 25)];
            [_historyControl setSegmentCount:2];
            [[_historyControl cell] setTrackingMode:NSSegmentSwitchTrackingMomentary];
            [_historyControl setSegmentStyle:NSSegmentStyleTexturedRounded];
            [_historyControl setImage:[NSImage imageNamed:NSImageNameGoLeftTemplate] forSegment:0];
            [_historyControl setImage:[NSImage imageNamed:NSImageNameGoRightTemplate] forSegment:1];
            [_historyControl setWidth:28.0 forSegment:0]; [_historyControl setWidth:28.0 forSegment:1];
            [[_historyControl cell] setToolTip:@"Back" forSegment:0]; [[_historyControl cell] setToolTip:@"Forward" forSegment:1];
            [_historyControl sizeToFit];
            [_historyControl setTarget:self]; [_historyControl setAction:@selector(historyClicked:)];
        }
        [item setLabel:@"Back/Forward"]; [item setPaletteLabel:@"Back/Forward"]; [item setView:_historyControl];
        [item setMinSize:[_historyControl frame].size]; [item setMaxSize:[_historyControl frame].size];
        [self updateHistoryControl];
    } else if ([identifier isEqual:PCHelpToolbarHome]) {
        NSButton *button=[[[NSButton alloc] initWithFrame:NSMakeRect(0, 0, 70, 25)] autorelease];
        [button setBezelStyle:NSTexturedRoundedBezelStyle]; [button setTitle:@"Contents"]; [button sizeToFit];
        [button setTarget:self]; [button setAction:@selector(goHome:)]; [button setToolTip:@"Back to the start of Help"];
        [item setLabel:@"Contents"]; [item setPaletteLabel:@"Contents"]; [item setView:button];
        [item setMinSize:[button frame].size]; [item setMaxSize:[button frame].size];
    } else if ([identifier isEqual:PCHelpToolbarSearch]) {
        if (_searchField==nil) {
            _searchField=[[NSSearchField alloc] initWithFrame:NSMakeRect(0, 0, 220, 22)];
            [[_searchField cell] setPlaceholderString:@"Search Help"];
            [[_searchField cell] setSendsWholeSearchString:NO];
            [_searchField setTarget:self]; [_searchField setAction:@selector(search:)];
        }
        [item setLabel:@"Search"]; [item setPaletteLabel:@"Search"]; [item setView:_searchField];
        [item setMinSize:NSMakeSize(140, 22)]; [item setMaxSize:NSMakeSize(260, 22)];
    } else return nil;
    return item;
}

#pragma mark For tests

- (NSArray *)topicIdentifiers { return [[_topicOrder copy] autorelease]; }
- (NSDictionary *)topicWithIdentifier:(NSString *)identifier { return [_topicsByID objectForKey:identifier]; }
- (NSString *)currentLocation { return _current; }
- (NSTextView *)contentTextView { return _contentTextView; }
- (NSArray *)problems { return [[_problems copy] autorelease]; }

- (NSArray *)sectionNames
{
    NSMutableArray *out=[NSMutableArray array]; NSEnumerator *e=[_sections objectEnumerator]; NSDictionary *section;
    while ((section=[e nextObject])!=nil) [out addObject:[section objectForKey:@"name"]];
    return out;
}

- (NSSet *)coveredItems
{
    NSMutableSet *out=[NSMutableSet set]; NSEnumerator *e=[_topicOrder objectEnumerator]; NSString *identifier;
    while ((identifier=[e nextObject])!=nil) [out addObjectsFromArray:[[_topicsByID objectForKey:identifier] objectForKey:@"covers"]];
    return out;
}

@end
