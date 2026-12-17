#import "PCBuildDiagnosticParser.h"

static BOOL PCBuildStringIsUnsignedInteger(NSString *value)
{
    if (value == nil || [value length] == 0)
        return NO;

    NSUInteger i;
    for (i = 0; i < [value length]; i++) {
        unichar c = [value characterAtIndex:i];
        if (c < '0' || c > '9')
            return NO;
    }

    return YES;
}

static NSString *PCBuildRelativePath(NSString *path, NSString *workspaceRoot)
{
    if (path == nil)
        return nil;

    NSString *standardPath = [path stringByStandardizingPath];

    if (workspaceRoot == nil || [workspaceRoot length] == 0)
        return standardPath;

    NSString *standardRoot = [workspaceRoot stringByStandardizingPath];

    if ([standardPath isEqualToString:standardRoot])
        return @".";

    NSString *prefix = ([standardRoot hasSuffix:@"/"] ? standardRoot : [standardRoot stringByAppendingString:@"/"]);
    if ([standardPath hasPrefix:prefix])
        return [standardPath substringFromIndex:[prefix length]];

    return standardPath;
}

static NSString *PCBuildDiagnosticKey(NSDictionary *diagnostic)
{
    return [NSString stringWithFormat:@"%@|%@|%@|%@|%@",
        ([diagnostic objectForKey:@"severity"] != nil ? [diagnostic objectForKey:@"severity"] : @""),
        ([diagnostic objectForKey:@"file"] != nil ? [diagnostic objectForKey:@"file"] : @""),
        ([diagnostic objectForKey:@"line"] != nil ? [diagnostic objectForKey:@"line"] : @""),
        ([diagnostic objectForKey:@"column"] != nil ? [diagnostic objectForKey:@"column"] : @""),
        ([diagnostic objectForKey:@"message"] != nil ? [diagnostic objectForKey:@"message"] : @"")];
}

static NSMutableDictionary *PCBuildCompilerDiagnostic(NSString *line,
                                                       NSString *workspaceRoot,
                                                       NSString *invocationDirectory)
{
    NSArray *markers = [NSArray arrayWithObjects:@": error: ", @": warning: ", @": note: ", nil];
    NSArray *severities = [NSArray arrayWithObjects:@"error", @"warning", @"note", nil];
    NSUInteger position, length = [line length];
    for (position = 0U; position < length; position++) {
        NSUInteger i, digitStart, fileEnd, priorStart;
        NSString *severity = nil, *last, *file, *message;
        NSNumber *lineNumber, *columnNumber = nil;
        NSMutableDictionary *diagnostic;
        if ([line characterAtIndex:position] != ':') continue;
        for (i = 0U; i < [markers count]; i++) {
            NSString *marker = [markers objectAtIndex:i];
            NSUInteger markerLength = [marker length];
            if (markerLength <= length - position &&
                [line compare:marker options:0 range:NSMakeRange(position, markerLength)] == NSOrderedSame) {
                severity = [severities objectAtIndex:i];
                break;
            }
        }
        if (severity == nil) continue;
        digitStart = position;
        while (digitStart > 0U && [line characterAtIndex:digitStart-1U] >= '0' && [line characterAtIndex:digitStart-1U] <= '9') digitStart--;
        if (digitStart == position || digitStart == 0U || [line characterAtIndex:digitStart-1U] != ':') continue;
        last = [line substringWithRange:NSMakeRange(digitStart, position-digitStart)];
        fileEnd = digitStart-1U;
        priorStart = fileEnd;
        while (priorStart > 0U && [line characterAtIndex:priorStart-1U] >= '0' && [line characterAtIndex:priorStart-1U] <= '9') priorStart--;
        if (priorStart < fileEnd && priorStart > 0U && [line characterAtIndex:priorStart-1U] == ':') {
            lineNumber = [NSNumber numberWithUnsignedInt:(unsigned int)[[line substringWithRange:NSMakeRange(priorStart,fileEnd-priorStart)] intValue]];
            columnNumber = [NSNumber numberWithUnsignedInt:(unsigned int)[last intValue]];
            fileEnd = priorStart-1U;
        } else lineNumber = [NSNumber numberWithUnsignedInt:(unsigned int)[last intValue]];
        if (fileEnd == 0U) continue;
        file = [line substringToIndex:fileEnd];
        if (![file isAbsolutePath] && [invocationDirectory isKindOfClass:[NSString class]] && [invocationDirectory isAbsolutePath])
            file = [invocationDirectory stringByAppendingPathComponent:file];
        message = [line substringFromIndex:position + [[markers objectAtIndex:i] length]];
        diagnostic = [NSMutableDictionary dictionary];
        [diagnostic setObject:severity forKey:@"severity"];
        [diagnostic setObject:@"compiler" forKey:@"tool"];
        [diagnostic setObject:PCBuildRelativePath(file, workspaceRoot) forKey:@"file"];
        [diagnostic setObject:lineNumber forKey:@"line"];
        if (columnNumber != nil) [diagnostic setObject:columnNumber forKey:@"column"];
        [diagnostic setObject:message forKey:@"message"];
        [diagnostic setObject:[NSMutableArray array] forKey:@"detail_lines"];
        return diagnostic;
    }

    return nil;
}

static NSMutableDictionary *PCBuildSimpleDiagnostic(NSString *severity,
                                                     NSString *tool,
                                                     NSString *message)
{
    NSMutableDictionary *diagnostic = [NSMutableDictionary dictionary];
    [diagnostic setObject:(severity != nil ? severity : @"error") forKey:@"severity"];
    [diagnostic setObject:(tool != nil ? tool : @"build") forKey:@"tool"];
    [diagnostic setObject:(message != nil ? message : @"") forKey:@"message"];
    [diagnostic setObject:[NSMutableArray array] forKey:@"detail_lines"];
    return diagnostic;
}

static BOOL PCBuildLineLooksLikeDetail(NSString *line)
{
    if (line == nil || [line length] == 0)
        return NO;

    if ([line hasPrefix:@" "] || [line hasPrefix:@"\t"] ||
        [line hasPrefix:@"^"] || [line hasPrefix:@"~"] ||
        [line hasPrefix:@"\""])
        return YES;

    return NO;
}

static NSString *PCBuildQuotedLinkerSymbol(NSString *line)
{
    if (line == nil)
        return nil;

    NSRange firstQuote = [line rangeOfString:@"\""];
    if (firstQuote.location == NSNotFound)
        return nil;

    NSRange remainder = NSMakeRange(NSMaxRange(firstQuote),
        [line length] - NSMaxRange(firstQuote));
    NSRange secondQuote = [line rangeOfString:@"\"" options:0 range:remainder];

    if (secondQuote.location == NSNotFound ||
        secondQuote.location <= NSMaxRange(firstQuote))
        return nil;

    return [line substringWithRange:NSMakeRange(
        NSMaxRange(firstQuote),
        secondQuote.location - NSMaxRange(firstQuote))];
}

static NSString *PCBuildSourceSymbolCandidate(NSString *linkerSymbol)
{
    if (linkerSymbol == nil || [linkerSymbol length] < 2)
        return nil;

    /*
     * Mach-O C symbols normally receive one leading underscore in the
     * linker namespace.  This is a search hint, not an assertion that every
     * linker symbol maps directly to source spelling.
     */
    if ([linkerSymbol hasPrefix:@"_"] &&
        ![linkerSymbol hasPrefix:@"."])
        return [linkerSymbol substringFromIndex:1];

    return nil;
}

static void PCBuildDecorateUndefinedSymbolDiagnostic(
    NSMutableDictionary *diagnostic,
    NSString *detailLine)
{
    if (![[diagnostic objectForKey:@"message"] isEqualToString:@"Undefined symbols"])
        return;

    NSString *symbol = PCBuildQuotedLinkerSymbol(detailLine);
    if (symbol == nil)
        return;

    NSMutableArray *symbols = [diagnostic objectForKey:@"symbols"];
    if (symbols == nil) {
        symbols = [NSMutableArray array];
        [diagnostic setObject:symbols forKey:@"symbols"];
    }

    if (![symbols containsObject:symbol])
        [symbols addObject:symbol];

    NSString *candidate = PCBuildSourceSymbolCandidate(symbol);
    if (candidate != nil) {
        NSMutableArray *candidates =
            [diagnostic objectForKey:@"source_symbol_candidates"];

        if (candidates == nil) {
            candidates = [NSMutableArray array];
            [diagnostic setObject:candidates
                           forKey:@"source_symbol_candidates"];
        }

        if (![candidates containsObject:candidate])
            [candidates addObject:candidate];
    }
}

static NSArray *PCBuildCoalescedDiagnostics(NSArray *diagnostics)
{
    BOOL hasUndefinedSymbols = NO;

    NSEnumerator *scan = [diagnostics objectEnumerator];
    NSDictionary *diagnostic = nil;

    while ((diagnostic = [scan nextObject]) != nil) {
        NSString *tool = [diagnostic objectForKey:@"tool"];
        NSString *message = [diagnostic objectForKey:@"message"];

        if ([tool isEqualToString:@"ld"] &&
            [message isEqualToString:@"Undefined symbols"])
            hasUndefinedSymbols = YES;

    }

    NSMutableArray *result = [NSMutableArray array];
    scan = [diagnostics objectEnumerator];

    while ((diagnostic = [scan nextObject]) != nil) {
        NSString *tool = [diagnostic objectForKey:@"tool"];
        NSString *message = [diagnostic objectForKey:@"message"];
        NSString *lower = [message lowercaseString];

        if (hasUndefinedSymbols &&
            [tool isEqualToString:@"ld"] &&
            [lower rangeOfString:@"symbol(s) not found"].location != NSNotFound)
            continue;

        if (hasUndefinedSymbols &&
            [tool isEqualToString:@"collect2"] &&
            [lower rangeOfString:@"ld returned"].location != NSNotFound)
            continue;

        [result addObject:diagnostic];
    }

    return result;
}

@implementation PCBuildDiagnosticParser

+ (NSArray *)diagnosticsFromBuildLog:(NSString *)log
                       workspaceRoot:(NSString *)workspaceRoot
{
    return [self diagnosticsFromBuildLog:log workspaceRoot:workspaceRoot invocationDirectory:nil];
}

+ (NSArray *)diagnosticsFromBuildLog:(NSString *)log
                       workspaceRoot:(NSString *)workspaceRoot
                 invocationDirectory:(NSString *)invocationDirectory
{
    if (log == nil || [log length] == 0)
        return [NSArray array];

    NSArray *lines = [log componentsSeparatedByCharactersInSet:
        [NSCharacterSet newlineCharacterSet]];

    NSMutableArray *diagnostics = [NSMutableArray array];
    NSMutableDictionary *byKey = [NSMutableDictionary dictionary];
    NSMutableDictionary *currentDiagnostic = nil;

    NSEnumerator *enumerator = [lines objectEnumerator];
    NSString *line = nil;

    while ((line = [enumerator nextObject]) != nil) {
        NSMutableDictionary *diagnostic =
            PCBuildCompilerDiagnostic(line, workspaceRoot, invocationDirectory);

        if (diagnostic == nil) {
            NSString *lower = [line lowercaseString];

            if ([lower hasPrefix:@"ld: warning"] || [lower hasPrefix:@"ld warning:"]) {
                /* Rev5 closure S5 (W1-17-018): ld64/cctools warnings ("ld: warning: ...", "ld warning: ...") are warnings; as
                 * errors they made an exit-0 build an AMBIGUOUS_DIAGNOSTIC_CONFLICT.  Checked before the duplicate-symbol rule. */
                diagnostic = PCBuildSimpleDiagnostic(@"warning", @"ld", line);
            }
            else if ([line hasPrefix:@"Undefined symbols:"]) {
                diagnostic = PCBuildSimpleDiagnostic(@"error", @"ld", @"Undefined symbols");
            }
            else if ([line hasPrefix:@"ld:"]) {
                diagnostic = PCBuildSimpleDiagnostic(@"error", @"ld", line);
            }
            else if ([line hasPrefix:@"collect2: "]) {
                diagnostic = PCBuildSimpleDiagnostic(@"error", @"collect2", line);
            }
            else if ([lower hasPrefix:@"command "]) {
                NSRange marker = [line rangeOfString:@" failed with exit code " options:NSCaseInsensitiveSearch | NSBackwardsSearch];
                if (marker.location != NSNotFound && marker.location > [@"command " length]) {
                    NSString *command = [[line substringWithRange:NSMakeRange([@"command " length], marker.location - [@"command " length])]
                        stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
                    if ([command length] > 0U && PCBuildStringIsUnsignedInteger([[line substringFromIndex:NSMaxRange(marker)]
                        stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]]))
                        diagnostic = PCBuildSimpleDiagnostic(@"error", @"xcodebuild", line);
                }
            }
            else if ([line hasPrefix:@"error: "]) {
                diagnostic = PCBuildSimpleDiagnostic(@"error", @"build", line);
            }
            else if ([line hasPrefix:@"warning: "]) {
                diagnostic = PCBuildSimpleDiagnostic(@"warning", @"build", line);
            }
        }

        if (diagnostic != nil) {
            NSString *key = PCBuildDiagnosticKey(diagnostic);
            NSMutableDictionary *existing = [byKey objectForKey:key];

            if (existing != nil) {
                currentDiagnostic = existing;
            } else {
                [diagnostics addObject:diagnostic];
                [byKey setObject:diagnostic forKey:key];
                currentDiagnostic = diagnostic;
            }
            continue;
        }

        if (currentDiagnostic != nil && PCBuildLineLooksLikeDetail(line)) {
            NSMutableArray *details = [currentDiagnostic objectForKey:@"detail_lines"];
            if ([details count] < 10 && [line length] < 1200) {
                [details addObject:line];
                PCBuildDecorateUndefinedSymbolDiagnostic(
                    currentDiagnostic, line);
            }
        }
        else if ([line length] == 0) {
            currentDiagnostic = nil;
        }
    }

    return PCBuildCoalescedDiagnostics(diagnostics);
}

+ (NSDictionary *)summaryForDiagnostics:(NSArray *)diagnostics
{
    NSUInteger errors = 0;
    NSUInteger warnings = 0;
    NSUInteger notes = 0;

    NSEnumerator *enumerator = [diagnostics objectEnumerator];
    NSDictionary *diagnostic = nil;

    while ((diagnostic = [enumerator nextObject]) != nil) {
        NSString *severity = [diagnostic objectForKey:@"severity"];
        if ([severity isEqualToString:@"error"])
            errors++;
        else if ([severity isEqualToString:@"warning"])
            warnings++;
        else if ([severity isEqualToString:@"note"])
            notes++;
    }

    return [NSDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithUnsignedInt:(unsigned int)[diagnostics count]], @"diagnostic_count",
        [NSNumber numberWithUnsignedInt:(unsigned int)errors], @"error_count",
        [NSNumber numberWithUnsignedInt:(unsigned int)warnings], @"warning_count",
        [NSNumber numberWithUnsignedInt:(unsigned int)notes], @"note_count",
        nil];
}

@end
