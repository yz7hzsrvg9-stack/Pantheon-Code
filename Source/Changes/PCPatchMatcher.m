#import "PCPatchMatcher.h"
#include <stdlib.h>

static NSString *PCPatchNormalizedLine(NSString *line)
{
    if (line == nil)
        return @"";

    NSUInteger length = [line length];

    while (length > 0) {
        unichar c = [line characterAtIndex:length - 1];

        if (c == ' ' || c == '\t')
            length--;
        else
            break;
    }

    if (length == [line length])
        return line;

    return [line substringToIndex:length];
}

static NSArray *PCPatchLineRecords(NSString *text)
{
    NSMutableArray *records = [NSMutableArray array];

    if (text == nil || [text length] == 0)
        return records;

    NSUInteger length = [text length];
    NSUInteger index = 0;

    while (index < length) {
        NSUInteger start = index;

        while (index < length) {
            unichar c = [text characterAtIndex:index];

            if (c == '\r' || c == '\n')
                break;

            index++;
        }

        NSRange contentRange = NSMakeRange(start, index - start);
        NSString *line = [text substringWithRange:contentRange];

        [records addObject:[NSDictionary dictionaryWithObjectsAndKeys:
            line, @"text",
            PCPatchNormalizedLine(line), @"normalized",
            [NSValue valueWithRange:contentRange], @"contentRange",
            nil]];

        if (index < length) {
            unichar c = [text characterAtIndex:index];

            if (c == '\r' &&
                index + 1 < length &&
                [text characterAtIndex:index + 1] == '\n') {
                index += 2;
            } else {
                index++;
            }
        }
    }

    return records;
}

static NSArray *PCPatchNormalizedLines(NSArray *records)
{
    NSMutableArray *lines = [NSMutableArray array];
    NSEnumerator *enumerator = [records objectEnumerator];
    NSDictionary *record = nil;

    while ((record = [enumerator nextObject]) != nil) {
        NSString *line = [record objectForKey:@"normalized"];
        [lines addObject:(line != nil ? line : @"")];
    }

    return lines;
}

static NSRange PCPatchRangeForRecordSpan(NSArray *records,
                                         NSUInteger startIndex,
                                         NSUInteger count)
{
    if (records == nil || count == 0 ||
        startIndex >= [records count] ||
        startIndex + count > [records count]) {
        return NSMakeRange(NSNotFound, 0);
    }

    NSRange first =
        [[[records objectAtIndex:startIndex]
            objectForKey:@"contentRange"] rangeValue];

    NSRange last =
        [[[records objectAtIndex:startIndex + count - 1]
            objectForKey:@"contentRange"] rangeValue];

    return NSMakeRange(first.location,
                       NSMaxRange(last) - first.location);
}

static NSUInteger PCPatchExactOccurrenceCount(NSString *needle,
                                              NSString *haystack)
{
    if (needle == nil || [needle length] == 0 || haystack == nil)
        return 0;

    NSUInteger count = 0;
    NSRange remaining = NSMakeRange(0, [haystack length]);

    while (remaining.length > 0) {
        NSRange hit =
            [haystack rangeOfString:needle
                            options:0
                              range:remaining];

        if (hit.location == NSNotFound)
            break;

        count++;

        /* Rev5 (Haiku W1-18-019): uniqueness must count OVERLAPPING occurrences ('x = x' occurs twice in 'x = x = x'), so the
         * next search starts one unit after the hit, not after its end. */
        NSUInteger next = hit.location + 1U;

        if (next >= [haystack length])
            break;

        remaining =
            NSMakeRange(next, [haystack length] - next);
    }

    return count;
}

static BOOL PCPatchLinesEqualAt(NSArray *source,
                                NSUInteger sourceStart,
                                NSArray *needle)
{
    NSUInteger needleCount = [needle count];

    if (sourceStart + needleCount > [source count])
        return NO;

    NSUInteger i;

    for (i = 0; i < needleCount; i++) {
        if (![[source objectAtIndex:sourceStart + i]
                isEqualToString:[needle objectAtIndex:i]]) {
            return NO;
        }
    }

    return YES;
}

static BOOL PCPatchLineContainsAlphaNumeric(NSString *line)
{
    if (line == nil)
        return NO;

    NSCharacterSet *set =
        [NSCharacterSet alphanumericCharacterSet];

    return ([line rangeOfCharacterFromSet:set].location != NSNotFound);
}

static BOOL PCPatchStrongAnchorLine(NSString *line)
{
    if (line == nil)
        return NO;

    NSString *trimmed =
        [line stringByTrimmingCharactersInSet:
            [NSCharacterSet whitespaceCharacterSet]];

    if ([trimmed length] < 4)
        return NO;

    return PCPatchLineContainsAlphaNumeric(trimmed);
}

static NSUInteger PCPatchLCSLength(NSArray *a, NSArray *b)
{
    NSUInteger aCount = [a count];
    NSUInteger bCount = [b count];

    if (aCount == 0 || bCount == 0)
        return 0;

    /*
     * Anchored fuzzy matching is deliberately bounded. Model patch blocks
     * should be small; refusing enormous fuzzy blocks is safer than spending
     * unbounded memory on an old machine.
     */
    if (aCount > 256 || bCount > 256)
        return 0;

    NSUInteger columns = bCount + 1;
    NSUInteger cellCount = (aCount + 1) * columns;
    NSUInteger *cells =
        (NSUInteger *)calloc(cellCount, sizeof(NSUInteger));

    if (cells == NULL)
        return 0;

    NSUInteger i;
    NSUInteger j;

    for (i = 1; i <= aCount; i++) {
        for (j = 1; j <= bCount; j++) {
            NSUInteger current = (i * columns) + j;

            if ([[a objectAtIndex:i - 1]
                    isEqualToString:[b objectAtIndex:j - 1]]) {
                cells[current] =
                    cells[((i - 1) * columns) + (j - 1)] + 1;
            } else {
                NSUInteger up =
                    cells[((i - 1) * columns) + j];
                NSUInteger left =
                    cells[(i * columns) + (j - 1)];

                cells[current] = (up > left ? up : left);
            }
        }
    }

    NSUInteger result =
        cells[(aCount * columns) + bCount];

    free(cells);
    return result;
}

@implementation PCPatchMatcher

+ (NSDictionary *)matchOldText:(NSString *)oldText
                        inText:(NSString *)currentText
                         error:(NSString **)errorMessage
{
    if (errorMessage != NULL)
        *errorMessage = nil;

    if (oldText == nil || [oldText length] == 0 ||
        currentText == nil) {
        if (errorMessage != NULL)
            *errorMessage =
                @"PATCH_NOT_FOUND: a non-empty old_text block is required.";
        return nil;
    }

    /*
     * Tier 1: exact unique substring.
     */
    NSUInteger exactCount =
        PCPatchExactOccurrenceCount(oldText, currentText);

    if (exactCount == 1) {
        NSRange range =
            [currentText rangeOfString:oldText options:0];

        return [NSDictionary dictionaryWithObjectsAndKeys:
            [NSValue valueWithRange:range], @"range",
            @"exact", @"strategy",
            [NSNumber numberWithDouble:1.0], @"confidence",
            nil];
    }

    if (exactCount > 1) {
        if (errorMessage != NULL) {
            *errorMessage = [NSString stringWithFormat:
                @"AMBIGUOUS_PATCH: old_text matched exactly %u times.",
                (unsigned int)exactCount];
        }
        return nil;
    }

    NSArray *sourceRecords =
        PCPatchLineRecords(currentText);
    NSArray *oldRecords =
        PCPatchLineRecords(oldText);

    NSArray *sourceLines =
        PCPatchNormalizedLines(sourceRecords);
    NSArray *oldLines =
        PCPatchNormalizedLines(oldRecords);

    if ([oldLines count] == 0) {
        if (errorMessage != NULL)
            *errorMessage =
                @"PATCH_NOT_FOUND: old_text contains no matchable lines.";
        return nil;
    }

    /*
     * Tier 2: line-normalised matching. Only CR/LF representation and
     * trailing spaces/tabs are ignored. Leading indentation and source text
     * remain authoritative.
     */
    NSUInteger normalizedMatches = 0;
    NSRange normalizedRange = NSMakeRange(NSNotFound, 0);

    if ([oldLines count] <= [sourceLines count]) {
        NSUInteger i;
        NSUInteger limit =
            [sourceLines count] - [oldLines count];

        for (i = 0; i <= limit; i++) {
            if (PCPatchLinesEqualAt(sourceLines, i, oldLines)) {
                normalizedMatches++;
                normalizedRange =
                    PCPatchRangeForRecordSpan(
                        sourceRecords, i, [oldLines count]);
            }
        }
    }

    if (normalizedMatches == 1) {
        NSUInteger end = NSMaxRange(normalizedRange);
        unichar oldLast = [oldText characterAtIndex:[oldText length] - 1U];
        if ((oldLast == '\r' || oldLast == '\n') && end < [currentText length]) {
            unichar sourceTerminator = [currentText characterAtIndex:end];
            if (sourceTerminator == '\r' || sourceTerminator == '\n') {
                normalizedRange.length++;
                if (sourceTerminator == '\r' && end + 1U < [currentText length] &&
                    [currentText characterAtIndex:end + 1U] == '\n') normalizedRange.length++;
            }
        }
        return [NSDictionary dictionaryWithObjectsAndKeys:
            [NSValue valueWithRange:normalizedRange], @"range",
            @"normalized", @"strategy",
            [NSNumber numberWithDouble:0.98], @"confidence",
            nil];
    }

    if (normalizedMatches > 1) {
        if (errorMessage != NULL) {
            *errorMessage = [NSString stringWithFormat:
                @"AMBIGUOUS_PATCH: normalized old_text matched %u blocks.",
                (unsigned int)normalizedMatches];
        }
        return nil;
    }

    /*
     * Tier 3: conservative anchored block match.
     *
     * Requirements:
     * - at least four source lines in old_text;
     * - at least two strong alphanumeric anchor lines;
     * - candidate span differs by at most two lines;
     * - >= 80%% line-sequence similarity;
     * - one uniquely best candidate.
     *
     * This is intentionally not GNU patch-style permissive fuzz.
     */
    NSUInteger oldCount = [oldLines count];

    if (oldCount < 4) {
        if (errorMessage != NULL)
            *errorMessage =
                @"PATCH_NOT_FOUND: no unique exact or normalized match was found.";
        return nil;
    }

    NSInteger firstAnchorIndex = -1;
    NSInteger lastAnchorIndex = -1;
    NSUInteger anchorIndex;

    for (anchorIndex = 0; anchorIndex < oldCount; anchorIndex++) {
        NSString *line = [oldLines objectAtIndex:anchorIndex];

        if (PCPatchStrongAnchorLine(line)) {
            firstAnchorIndex = (NSInteger)anchorIndex;
            break;
        }
    }

    for (anchorIndex = oldCount; anchorIndex > 0; anchorIndex--) {
        NSString *line =
            [oldLines objectAtIndex:anchorIndex - 1];

        if (PCPatchStrongAnchorLine(line)) {
            lastAnchorIndex = (NSInteger)(anchorIndex - 1);
            break;
        }
    }

    if (firstAnchorIndex < 0 ||
        lastAnchorIndex < 0 ||
        firstAnchorIndex == lastAnchorIndex) {
        if (errorMessage != NULL)
            *errorMessage =
                @"PATCH_NOT_FOUND: the fuzzy block lacks two strong unique anchors.";
        return nil;
    }

    NSString *firstAnchor =
        [oldLines objectAtIndex:(NSUInteger)firstAnchorIndex];
    NSString *lastAnchor =
        [oldLines objectAtIndex:(NSUInteger)lastAnchorIndex];

    double bestScore = 0.0;
    NSRange bestRange = NSMakeRange(NSNotFound, 0);
    NSUInteger equallyBest = 0;

    NSUInteger minimumLength =
        (oldCount > 2 ? oldCount - 2 : oldCount);
    NSUInteger maximumLength = oldCount + 2;

    NSUInteger candidateLength;

    for (candidateLength = minimumLength;
         candidateLength <= maximumLength;
         candidateLength++) {
        if (candidateLength == 0 ||
            candidateLength > [sourceLines count]) {
            continue;
        }

        NSUInteger startIndex;
        NSUInteger maximumStart =
            [sourceLines count] - candidateLength;

        for (startIndex = 0;
             startIndex <= maximumStart;
             startIndex++) {
            NSArray *candidate =
                [sourceLines subarrayWithRange:
                    NSMakeRange(startIndex, candidateLength)];

            NSUInteger firstPos = NSNotFound;
            NSUInteger lastPos = NSNotFound;
            NSUInteger j;

            for (j = 0; j < [candidate count]; j++) {
                if ([[candidate objectAtIndex:j]
                        isEqualToString:firstAnchor]) {
                    firstPos = j;
                    break;
                }
            }

            for (j = [candidate count]; j > 0; j--) {
                if ([[candidate objectAtIndex:j - 1]
                        isEqualToString:lastAnchor]) {
                    lastPos = j - 1;
                    break;
                }
            }

            if (firstPos == NSNotFound ||
                lastPos == NSNotFound ||
                firstPos >= lastPos) {
                continue;
            }

            NSUInteger lcs =
                PCPatchLCSLength(oldLines, candidate);

            NSUInteger denominator =
                (oldCount > candidateLength
                    ? oldCount : candidateLength);

            double score =
                (denominator > 0
                    ? ((double)lcs / (double)denominator)
                    : 0.0);

            if (score < 0.80)
                continue;

            NSRange candidateRange =
                PCPatchRangeForRecordSpan(
                    sourceRecords, startIndex, candidateLength);

            if (score > bestScore + 0.0001) {
                bestScore = score;
                bestRange = candidateRange;
                equallyBest = 1;
            } else if (score >= bestScore - 0.0001 &&
                       score <= bestScore + 0.0001) {
                if (!NSEqualRanges(candidateRange, bestRange))
                    equallyBest++;
            }
        }
    }

    if (bestRange.location != NSNotFound && equallyBest == 1) {
        return [NSDictionary dictionaryWithObjectsAndKeys:
            [NSValue valueWithRange:bestRange], @"range",
            @"anchored", @"strategy",
            [NSNumber numberWithDouble:bestScore], @"confidence",
            nil];
    }

    if (bestRange.location != NSNotFound && equallyBest > 1) {
        if (errorMessage != NULL)
            *errorMessage =
                @"AMBIGUOUS_PATCH: multiple anchored candidates were equally plausible.";
        return nil;
    }

    if (errorMessage != NULL)
        *errorMessage =
            @"PATCH_NOT_FOUND: old_text did not produce a unique exact, normalized, or anchored match.";

    return nil;
}

@end
