#ifndef PC_RESPONSES_HINT_H
#define PC_RESPONSES_HINT_H
#import <Foundation/Foundation.h>
static inline BOOL PCResponsesFailureNeedsHint(NSString *protocol, NSInteger status, NSString *detail)
{
    NSString *lower;
    BOOL route, unsupported;
    if (![protocol isEqualToString:@"responses"] || status == 401 || status == 403 || status == 429 || status < 400)
        return NO;
    lower = ([detail isKindOfClass:[NSString class]] ? [detail lowercaseString] : @"");
    if ([lower rangeOfString:@"timeout"].location != NSNotFound || [lower rangeOfString:@"timed out"].location != NSNotFound || [lower rangeOfString:@"network"].location != NSNotFound || [lower rangeOfString:@"tls"].location != NSNotFound || [lower rangeOfString:@"certificate"].location != NSNotFound) return NO;
    if (status == 404 || status == 405) return YES;
    route = ([lower rangeOfString:@"endpoint"].location != NSNotFound || [lower rangeOfString:@"route"].location != NSNotFound);
    unsupported = ([lower rangeOfString:@"unsupported"].location != NSNotFound || [lower rangeOfString:@"unknown"].location != NSNotFound || [lower rangeOfString:@"not supported"].location != NSNotFound);
    return route && unsupported;
}
static inline NSString *PCResponsesEndpointHint(void)
{
    return @"This endpoint may not support the Responses API; choose Chat Completions in Preferences ▸ AI.";
}
#endif
