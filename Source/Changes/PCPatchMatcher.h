#import <Cocoa/Cocoa.h>

@interface PCPatchMatcher : NSObject

/*
 * Locate oldText inside currentText without trusting model-generated line
 * numbers or unified-diff hunk counts.
 *
 * Matching order is deliberately conservative:
 *   1. exact unique substring
 *   2. unique line-normalised block (line endings + trailing whitespace)
 *   3. unique anchored block with strong similarity
 *
 * The caller must perform stale-source hash verification BEFORE invoking
 * this matcher.
 *
 * Result keys:
 *   range       NSValue containing NSRange in currentText
 *   strategy    exact | normalized | anchored
 *   confidence  NSNumber 0.0-1.0
 */
+ (NSDictionary *)matchOldText:(NSString *)oldText
                        inText:(NSString *)currentText
                         error:(NSString **)errorMessage;

@end
