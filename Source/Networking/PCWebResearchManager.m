#import "PCWebResearchManager.h"
#import "PCHTTPClient.h"
#import "../JSON/PCJSON.h"
#import "../Security/PCKeychain.h"
#import "../Tools/PCRefusalDeclaration.h"
#import <CommonCrypto/CommonDigest.h>
#import <sys/types.h>
#import <sys/socket.h>
#import <netdb.h>
#import <netinet/in.h>
#import <arpa/inet.h>
#include <string.h>
#include <stdio.h>

NSString * const PCWebSearchModeDefaultsKey = @"PantheonCodeWebSearchMode";
NSString * const PCWebSearchModeNo = @"no";
NSString * const PCWebSearchModeYes = @"yes";
NSString * const PCWebSearchModeAsk = @"ask";
NSString * const PCWebSearchProviderDefaultsKey = @"PantheonCodeWebSearchProvider";
NSString * const PCWebSearchProviderBrave = @"Brave";
NSString * const PCWebSearchProviderExa = @"Exa";
NSString * const PCWebSearchProviderLinkup = @"Linkup";
NSString * const PCWebSearchProviderTavily = @"Tavily";
NSString * const PCWebSearchBraveKeychainService = @"Pantheon Code Web Search — Brave";
NSString * const PCWebSearchExaKeychainService = @"Pantheon Code Web Search — Exa";
NSString * const PCWebSearchLinkupKeychainService = @"Pantheon Code Web Search — Linkup";
NSString * const PCWebSearchTavilyKeychainService = @"Pantheon Code Web Search — Tavily";

static NSString *PCWRHashData(NSData *data)
{
    if (data == nil) return nil;
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256([data bytes], (CC_LONG)[data length], digest);
    char hex[(CC_SHA256_DIGEST_LENGTH * 2) + 1];
    unsigned int i;
    for (i = 0; i < CC_SHA256_DIGEST_LENGTH; i++)
        sprintf(hex + (i * 2), "%02x", digest[i]);
    hex[CC_SHA256_DIGEST_LENGTH * 2] = '\0';
    return [NSString stringWithUTF8String:hex];
}

static NSString *PCWRPercentEncode(NSString *value)
{
    if (value == nil) return @"";
    NSData *data = [value dataUsingEncoding:NSUTF8StringEncoding];
    const unsigned char *bytes = (const unsigned char *)[data bytes];
    unsigned int length = (unsigned int)[data length];
    NSMutableString *encoded = [NSMutableString string];
    unsigned int i;
    for (i = 0; i < length; i++) {
        unsigned char c = bytes[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~')
            [encoded appendFormat:@"%c", c];
        else
            [encoded appendFormat:@"%%%02X", c];
    }
    return encoded;
}

/* Rev5 (F6-005/W1-22-007): the address rule lives in PCHTTPClient (PCHTTPSockaddrIsPrivate), shared with connect-time enforcement. */
static BOOL PCWRHostIsPublic(NSString *host)
{
    if (![host isKindOfClass:[NSString class]] || [host length] == 0) return NO;
    NSString *lower = [host lowercaseString];
    if ([lower isEqualToString:@"localhost"] || [lower hasSuffix:@".local"]) return NO;

    struct addrinfo hints;
    struct addrinfo *result = NULL;
    struct addrinfo *cursor = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    /* Rev5 closure S5 (W1-22-008): a name that does not resolve is not shown to be private.  It proceeds to the connect, which
     * resolves it again under the public-only rule (PCHTTPClient) and classifies the failure truthfully: EAI_NONAME is the
     * model's input (WEB_FETCH_FAILED), any other resolver failure is the network's (WEB_FETCH_NETWORK_UNAVAILABLE).  Labelling
     * it WEB_FETCH_PRIVATE_ADDRESS made that branch unreachable.  No private address can be connected either way. */
    if (getaddrinfo([host UTF8String], NULL, &hints, &result) != 0 || result == NULL) {
        if (result != NULL) freeaddrinfo(result);
        return YES;
    }

    BOOL sawPublic = NO;
    BOOL sawPrivate = NO;
    for (cursor = result; cursor != NULL; cursor = cursor->ai_next) {
        if (PCHTTPSockaddrIsPrivate(cursor->ai_addr)) sawPrivate = YES;
        else sawPublic = YES;
    }
    freeaddrinfo(result);
    return (sawPublic && !sawPrivate);
}

static NSString *PCWRDecodedEntityText(NSString *text)
{
    if (text == nil) return @"";
    NSMutableString *value = [NSMutableString stringWithString:text];
    NSArray *pairs = [NSArray arrayWithObjects:
        @"&amp;", @"&", @"&lt;", @"<", @"&gt;", @">",
        @"&quot;", @"\"", @"&#39;", @"'", @"&nbsp;", @" ", nil];
    unsigned int i;
    for (i = 0; i + 1 < [pairs count]; i += 2)
        [value replaceOccurrencesOfString:[pairs objectAtIndex:i]
                              withString:[pairs objectAtIndex:i + 1]
                                 options:0 range:NSMakeRange(0, [value length])];
    return value;
}

static NSString *PCWRHTMLToText(NSString *html)
{
    if (html == nil) return @"";
    NSMutableString *result = [NSMutableString string];
    BOOL inTag = NO;
    BOOL lastSpace = YES;
    unsigned int i;
    for (i = 0; i < [html length]; i++) {
        unichar c = [html characterAtIndex:i];
        if (c == '<') { inTag = YES; if (!lastSpace) { [result appendString:@" "]; lastSpace = YES; } continue; }
        if (inTag) { if (c == '>') inTag = NO; continue; }
        if ([[NSCharacterSet whitespaceAndNewlineCharacterSet] characterIsMember:c]) {
            if (!lastSpace) { [result appendString:@" "]; lastSpace = YES; }
        } else {
            [result appendFormat:@"%C", c];
            lastSpace = NO;
        }
    }
    return PCWRDecodedEntityText([result stringByTrimmingCharactersInSet:
        [NSCharacterSet whitespaceAndNewlineCharacterSet]]);
}

static NSString *PCWRHTMLTitle(NSString *html)
{
    if (html == nil) return nil;
    NSRange start = [html rangeOfString:@"<title" options:NSCaseInsensitiveSearch];
    if (start.location == NSNotFound) return nil;
    NSRange gt = [html rangeOfString:@">" options:0
        range:NSMakeRange(start.location, [html length] - start.location)];
    if (gt.location == NSNotFound) return nil;
    NSRange end = [html rangeOfString:@"</title>" options:NSCaseInsensitiveSearch
        range:NSMakeRange(gt.location + 1, [html length] - (gt.location + 1))];
    if (end.location == NSNotFound) return nil;
    NSString *title = [html substringWithRange:NSMakeRange(gt.location + 1,
        end.location - (gt.location + 1))];
    return PCWRDecodedEntityText([title stringByTrimmingCharactersInSet:
        [NSCharacterSet whitespaceAndNewlineCharacterSet]]);
}

@interface PCWebResearchManager (Private)
- (NSDictionary *)searchBrave:(NSString *)query count:(unsigned int)count apiKey:(NSString *)apiKey;
- (NSDictionary *)searchExa:(NSString *)query count:(unsigned int)count apiKey:(NSString *)apiKey;
- (NSDictionary *)searchLinkup:(NSString *)query count:(unsigned int)count apiKey:(NSString *)apiKey;
- (NSDictionary *)searchTavily:(NSString *)query count:(unsigned int)count apiKey:(NSString *)apiKey;
- (NSDictionary *)normalisedSearchResultForProvider:(NSString *)provider query:(NSString *)query rawItems:(NSArray *)rawItems titleKey:(NSString *)titleKey urlKey:(NSString *)urlKey contentKey:(NSString *)contentKey count:(unsigned int)count status:(int)status;
- (NSDictionary *)searchFailureForProvider:(NSString *)provider status:(int)status error:(NSString *)error;
@end

@implementation PCWebResearchManager

+ (NSString *)searchMode
{
    NSString *mode = [[NSUserDefaults standardUserDefaults] stringForKey:PCWebSearchModeDefaultsKey];
    if (![mode isEqualToString:PCWebSearchModeYes] && ![mode isEqualToString:PCWebSearchModeAsk])
        mode = PCWebSearchModeNo;
    return mode;
}

+ (NSArray *)supportedSearchProviders
{
    return [NSArray arrayWithObjects:PCWebSearchProviderBrave, PCWebSearchProviderExa,
        PCWebSearchProviderLinkup, PCWebSearchProviderTavily, nil];
}

+ (NSString *)searchProvider
{
    NSString *provider = [[NSUserDefaults standardUserDefaults] stringForKey:PCWebSearchProviderDefaultsKey];
    if (![[self supportedSearchProviders] containsObject:provider]) return nil;
    return provider;
}

+ (NSString *)keychainServiceForProvider:(NSString *)provider
{
    if ([provider isEqualToString:PCWebSearchProviderExa]) return PCWebSearchExaKeychainService;
    if ([provider isEqualToString:PCWebSearchProviderLinkup]) return PCWebSearchLinkupKeychainService;
    if ([provider isEqualToString:PCWebSearchProviderTavily]) return PCWebSearchTavilyKeychainService;
    if ([provider isEqualToString:PCWebSearchProviderBrave]) return PCWebSearchBraveKeychainService;
    return nil;
}

+ (NSString *)apiKeyForProvider:(NSString *)provider
{
    return [self apiKeyForProvider:provider error:NULL];
}

+ (NSString *)apiKeyForProvider:(NSString *)provider error:(NSError **)error
{
    if (error != NULL) *error=nil;
    NSString *service = [self keychainServiceForProvider:provider];
    return (service != nil ? [PCKeychain secretForService:service error:error] : nil);
}

+ (NSString *)selectedSearchAPIKey
{
    return [self apiKeyForProvider:[self searchProvider]];
}

+ (BOOL)fullWebSearchConfigured
{
    NSString *key = [self selectedSearchAPIKey];
    return ([key isKindOfClass:[NSString class]] && [key length] > 0);
}

+ (BOOL)webToolsAvailable
{
    return (![[self searchMode] isEqualToString:PCWebSearchModeNo] && [self fullWebSearchConfigured]);
}

/* G5C16 R3 (site-class PCWebResearchManager rows): the web-research refusal families, thin wrappers over the
 * PCRefusalDeclaration constructors with emitter WEB_RESEARCH. */
static NSDictionary *PCWRModelRefusal(NSString *code, int provenance, int disposition, NSString *message)
{
    return PCRefusalModel(@"WEB_RESEARCH", code, provenance, disposition, message);
}

static NSDictionary *PCWREnvironmentRefusal(NSString *code, int disposition, NSString *message, NSDictionary *facts)
{
    return PCRefusalEnvironment(@"WEB_RESEARCH", code, disposition, message, facts);
}

/* Rev5 wave 2 (W2P8-04): the path of an absolute URL string exactly as written (percent escapes kept), "/" when it has none.  NSURL's
 * -path returns the DECODED path, so %2F, %3F, %20 and %23 in it became a different resource on the wire than the one requested. */
static NSString *PCWREncodedPathOfURLString(NSString *urlString)
{
    NSRange scheme = [urlString rangeOfString:@"://"];
    NSString *rest;
    NSUInteger i;
    NSUInteger length;
    if (scheme.location == NSNotFound) return @"/";
    rest = [urlString substringFromIndex:scheme.location + 3U];
    length = [rest length];
    for (i = 0U; i < length; i++) {
        unichar c = [rest characterAtIndex:i];
        if (c == '/' || c == '?' || c == '#') break;
    }
    if (i >= length || [rest characterAtIndex:i] != '/') return @"/";
    rest = [rest substringFromIndex:i];
    length = [rest length];
    for (i = 0U; i < length; i++) {
        unichar c = [rest characterAtIndex:i];
        if (c == '?' || c == '#') break;
    }
    return [rest substringWithRange:NSMakeRange(0U, i)];
}

/* W2P8-05: a redirect target the web_fetch contract does not follow is the remote server's behaviour (ENVIRONMENT + SCIENTIFIC, no
 * model obligation), the same class and code as the other redirect branches; the stage fact says which condition occurred. */
static NSDictionary *PCWRRedirectTargetRefusal(NSString *stage, NSString *message)
{
    return PCWREnvironmentRefusal(@"WEB_FETCH_REDIRECT_LIMIT", PC_DISP_SCIENTIFIC, message,
                                  [NSDictionary dictionaryWithObject:stage forKey:@"stage"]);
}

static NSString *PCWRProviderError(id parsed, NSString *provider)
{
    if (![parsed isKindOfClass:[NSDictionary class]]) return nil;
    id error = [parsed objectForKey:@"error"];
    if (error == nil || error == [NSNull null] ||
        ([error isKindOfClass:[NSString class]] && [error length] == 0) ||
        ([error isKindOfClass:[NSDictionary class]] && [error count] == 0) ||
        ([error isKindOfClass:[NSArray class]] && [error count] == 0)) return nil;
    if ([error isKindOfClass:[NSString class]]) return error;
    id message = [error isKindOfClass:[NSDictionary class]] ? [error objectForKey:@"message"] : nil;
    if ([message isKindOfClass:[NSString class]] && [message length] > 0) return message;
    return [NSString stringWithFormat:@"%@ returned a provider error.", provider];
}

/* The configured search provider is unavailable (not configured, network or provider failure): ENVIRONMENT, 6. */
- (NSDictionary *)searchFailureForProvider:(NSString *)provider status:(int)status error:(NSString *)error
{
    NSMutableDictionary *extras = [NSMutableDictionary dictionaryWithObject:(provider != nil ? provider : @"")
                                                                     forKey:@"search_backend"];
    if (status > 0) [extras setObject:[NSNumber numberWithInt:status] forKey:@"http_status"];
    return PCRefusalWithExtras(PCWREnvironmentRefusal(@"WEB_SEARCH_UNAVAILABLE", PC_DISP_CAPABILITY_ADMISSIBILITY,
        (error != nil ? error : @"The configured full-search provider was unavailable."), nil), extras);
}

- (NSDictionary *)normalisedSearchResultForProvider:(NSString *)provider query:(NSString *)query rawItems:(NSArray *)rawItems titleKey:(NSString *)titleKey urlKey:(NSString *)urlKey contentKey:(NSString *)contentKey count:(unsigned int)count status:(int)status
{
    if (![rawItems isKindOfClass:[NSArray class]])
        return [self searchFailureForProvider:provider status:status error:@"The provider returned malformed search results."];
    NSMutableArray *results=[NSMutableArray array], *reasons=[NSMutableArray array];
    NSUInteger observed=[rawItems count], scoped=MIN(observed,(NSUInteger)count), omitted=0U, i;
    for (i=0U;i<scoped;i++) {
        id item=[rawItems objectAtIndex:i]; NSString *reason=nil, *url=nil;
        if (![item isKindOfClass:[NSDictionary class]]) reason=@"NONOBJECT";
        else {
            url=[item objectForKey:urlKey];
            if (url==nil || ([url isKindOfClass:[NSString class]] && [url length]==0U)) reason=@"MISSING_URL";
            else if (![url isKindOfClass:[NSString class]]) reason=@"INVALID_URL";
            else {
                NSURL *parsed=[NSURL URLWithString:url]; NSString *scheme=[[parsed scheme] lowercaseString];
                if (!([scheme isEqualToString:@"http"] || [scheme isEqualToString:@"https"]) || [[parsed host] length]==0U) reason=@"INVALID_URL";
            }
        }
        if (reason!=nil) {
            omitted++;
            if ([reasons count]<16U) [reasons addObject:[NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithUnsignedLong:(unsigned long)i],@"index",reason,@"reason",nil]];
            continue;
        }
        NSString *title=[item objectForKey:titleKey], *content=[item objectForKey:contentKey];
        if (![content isKindOfClass:[NSString class]] || [content length]==0U) {
            id highlights=[item objectForKey:@"highlights"]; BOOL valid=[highlights isKindOfClass:[NSArray class]];
            if (valid) for (id highlight in highlights) if (![highlight isKindOfClass:[NSString class]]) { valid=NO; break; }
            content=(valid ? [highlights componentsJoinedByString:@" "] : nil);
        }
        NSMutableDictionary *record=[NSMutableDictionary dictionaryWithObject:url forKey:@"url"];
        if ([title isKindOfClass:[NSString class]]) [record setObject:title forKey:@"title"];
        if ([content isKindOfClass:[NSString class]]) [record setObject:content forKey:@"description"];
        [results addObject:record];
    }
    NSDictionary *facts=[NSDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:(omitted==0U)],@"complete",[NSNumber numberWithBool:(omitted!=0U)],@"partial",
        [NSNumber numberWithUnsignedLong:(unsigned long)observed],@"observed_count",[NSNumber numberWithUnsignedInt:count],@"requested_count",[NSNumber numberWithUnsignedLong:(unsigned long)scoped],@"scoped_count",
        [NSNumber numberWithUnsignedLong:(unsigned long)[results count]],@"returned_count",[NSNumber numberWithUnsignedLong:(unsigned long)omitted],@"omitted_count",
        [NSNumber numberWithUnsignedLong:(unsigned long)(observed-scoped)],@"provider_extra_count",reasons,@"omission_reasons",
        [NSNumber numberWithBool:(omitted>[reasons count])],@"omission_reasons_truncated",nil];
    if (scoped>0U && [results count]==0U && omitted>0U)
        return PCRefusalWithExtras([self searchFailureForProvider:provider status:status error:@"The provider returned no usable search results."],facts);
    NSMutableDictionary *answer=[NSMutableDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"ok",@"web_search",@"action",
        query,@"query",results,@"results",provider,@"search_backend",[NSDate date],@"captured_at",nil];
    [answer addEntriesFromDictionary:facts]; return answer;
}

- (NSDictionary *)searchBrave:(NSString *)query count:(unsigned int)count apiKey:(NSString *)apiKey
{
    NSString *path = [NSString stringWithFormat:@"/res/v1/web/search?q=%@&count=%u&text_decorations=false&safesearch=moderate", PCWRPercentEncode(query), count];
    NSDictionary *headers = [NSDictionary dictionaryWithObjectsAndKeys:apiKey,@"X-Subscription-Token",@"application/json",@"Accept",@"PantheonCode/1.0 Leopard",@"User-Agent",nil];
    int status=0; NSString *networkError=nil;
    NSData *data=[PCHTTPClient getFromHost:@"api.search.brave.com" port:443 path:path headers:headers useTLS:YES statusCode:&status error:&networkError];
    if (data==nil || status<200 || status>=300) return [self searchFailureForProvider:PCWebSearchProviderBrave status:status error:(networkError!=nil?networkError:[NSString stringWithFormat:@"Brave Search returned HTTP %d.",status])];
    NSString *parseError=nil; id parsed=[PCJSON parseJSONData:data error:&parseError];
    NSDictionary *web=([parsed isKindOfClass:[NSDictionary class]]?[(NSDictionary *)parsed objectForKey:@"web"]:nil);
    NSArray *items=([web isKindOfClass:[NSDictionary class]]?[web objectForKey:@"results"]:nil);
    if (![parsed isKindOfClass:[NSDictionary class]]) return [self searchFailureForProvider:PCWebSearchProviderBrave status:status error:(parseError!=nil?parseError:@"Brave Search returned invalid JSON.")];
    NSString *providerError=PCWRProviderError(parsed, PCWebSearchProviderBrave);
    if (providerError != nil) return [self searchFailureForProvider:PCWebSearchProviderBrave status:status error:providerError];
    if (![web isKindOfClass:[NSDictionary class]]) return [self searchFailureForProvider:PCWebSearchProviderBrave status:status error:@"Brave Search returned malformed results."];
    if (![items isKindOfClass:[NSArray class]]) return [self searchFailureForProvider:PCWebSearchProviderBrave status:status error:@"Brave Search returned malformed results."];
    return [self normalisedSearchResultForProvider:PCWebSearchProviderBrave query:query rawItems:items titleKey:@"title" urlKey:@"url" contentKey:@"description" count:count status:status];
}

- (NSDictionary *)searchExa:(NSString *)query count:(unsigned int)count apiKey:(NSString *)apiKey
{
    NSDictionary *body=[NSDictionary dictionaryWithObjectsAndKeys:query,@"query",[NSNumber numberWithUnsignedInt:count],@"numResults",@"fast",@"type",[NSDictionary dictionaryWithObject:[NSNumber numberWithBool:YES] forKey:@"highlights"],@"contents",nil];
    NSData *json=[[PCJSON stringify:body] dataUsingEncoding:NSUTF8StringEncoding];
    NSDictionary *headers=[NSDictionary dictionaryWithObjectsAndKeys:@"application/json",@"Content-Type",@"application/json",@"Accept",[NSString stringWithFormat:@"Bearer %@",apiKey],@"Authorization",nil];
    int status=0; NSString *networkError=nil;
    NSData *data=[PCHTTPClient postToHost:@"api.exa.ai" port:443 path:@"/search" headers:headers body:json useTLS:YES statusCode:&status error:&networkError];
    if (data==nil || status<200 || status>=300) return [self searchFailureForProvider:PCWebSearchProviderExa status:status error:(networkError!=nil?networkError:[NSString stringWithFormat:@"Exa returned HTTP %d.",status])];
    NSString *parseError=nil; id parsed=[PCJSON parseJSONData:data error:&parseError];
    if (![parsed isKindOfClass:[NSDictionary class]]) return [self searchFailureForProvider:PCWebSearchProviderExa status:status error:(parseError!=nil?parseError:@"Exa returned invalid JSON.")];
    NSString *providerError=PCWRProviderError(parsed, PCWebSearchProviderExa);
    if (providerError != nil) return [self searchFailureForProvider:PCWebSearchProviderExa status:status error:providerError];
    id items=[parsed objectForKey:@"results"];
    if (![items isKindOfClass:[NSArray class]]) return [self searchFailureForProvider:PCWebSearchProviderExa status:status error:@"Exa returned malformed results."];
    return [self normalisedSearchResultForProvider:PCWebSearchProviderExa query:query rawItems:items titleKey:@"title" urlKey:@"url" contentKey:@"text" count:count status:status];
}

- (NSDictionary *)searchLinkup:(NSString *)query count:(unsigned int)count apiKey:(NSString *)apiKey
{
    NSString *path=[NSString stringWithFormat:@"/v1/search?q=%@&depth=standard&outputType=searchResults&maxResults=%u",PCWRPercentEncode(query),count];
    NSDictionary *headers=[NSDictionary dictionaryWithObjectsAndKeys:@"application/json",@"Accept",[NSString stringWithFormat:@"Bearer %@",apiKey],@"Authorization",nil];
    int status=0; NSString *networkError=nil;
    NSData *data=[PCHTTPClient getFromHost:@"api.linkup.so" port:443 path:path headers:headers useTLS:YES statusCode:&status error:&networkError];
    if (data==nil || status<200 || status>=300) return [self searchFailureForProvider:PCWebSearchProviderLinkup status:status error:(networkError!=nil?networkError:[NSString stringWithFormat:@"Linkup returned HTTP %d.",status])];
    NSString *parseError=nil; id parsed=[PCJSON parseJSONData:data error:&parseError];
    NSArray *items=nil;
    if ([parsed isKindOfClass:[NSArray class]]) items=(NSArray *)parsed;
    else if ([parsed isKindOfClass:[NSDictionary class]]) {
        NSString *providerError=PCWRProviderError(parsed, PCWebSearchProviderLinkup);
        if (providerError != nil) return [self searchFailureForProvider:PCWebSearchProviderLinkup status:status error:providerError];
        id primary=[parsed objectForKey:@"results"], alternate=[parsed objectForKey:@"searchResults"];
        if (primary != nil) items=primary;
        else items=alternate;
        if (![items isKindOfClass:[NSArray class]]) return [self searchFailureForProvider:PCWebSearchProviderLinkup status:status error:@"Linkup returned malformed results."];
    }
    else return [self searchFailureForProvider:PCWebSearchProviderLinkup status:status error:(parseError!=nil?parseError:@"Linkup returned invalid JSON.")];
    return [self normalisedSearchResultForProvider:PCWebSearchProviderLinkup query:query rawItems:items titleKey:@"name" urlKey:@"url" contentKey:@"content" count:count status:status];
}

- (NSDictionary *)searchTavily:(NSString *)query count:(unsigned int)count apiKey:(NSString *)apiKey
{
    NSDictionary *body=[NSDictionary dictionaryWithObjectsAndKeys:query,@"query",@"basic",@"search_depth",[NSNumber numberWithUnsignedInt:count],@"max_results",[NSNumber numberWithBool:NO],@"include_answer",[NSNumber numberWithBool:NO],@"include_raw_content",nil];
    NSData *json=[[PCJSON stringify:body] dataUsingEncoding:NSUTF8StringEncoding];
    NSDictionary *headers=[NSDictionary dictionaryWithObjectsAndKeys:@"application/json",@"Content-Type",@"application/json",@"Accept",[NSString stringWithFormat:@"Bearer %@",apiKey],@"Authorization",nil];
    int status=0; NSString *networkError=nil;
    NSData *data=[PCHTTPClient postToHost:@"api.tavily.com" port:443 path:@"/search" headers:headers body:json useTLS:YES statusCode:&status error:&networkError];
    if (data==nil || status<200 || status>=300) return [self searchFailureForProvider:PCWebSearchProviderTavily status:status error:(networkError!=nil?networkError:[NSString stringWithFormat:@"Tavily returned HTTP %d.",status])];
    NSString *parseError=nil; id parsed=[PCJSON parseJSONData:data error:&parseError];
    if (![parsed isKindOfClass:[NSDictionary class]]) return [self searchFailureForProvider:PCWebSearchProviderTavily status:status error:(parseError!=nil?parseError:@"Tavily returned invalid JSON.")];
    NSString *providerError=PCWRProviderError(parsed, PCWebSearchProviderTavily);
    if (providerError != nil) return [self searchFailureForProvider:PCWebSearchProviderTavily status:status error:providerError];
    id items=[parsed objectForKey:@"results"];
    if (![items isKindOfClass:[NSArray class]]) return [self searchFailureForProvider:PCWebSearchProviderTavily status:status error:@"Tavily returned malformed results."];
    return [self normalisedSearchResultForProvider:PCWebSearchProviderTavily query:query rawItems:items titleKey:@"title" urlKey:@"url" contentKey:@"content" count:count status:status];
}

- (NSDictionary *)searchWeb:(NSString *)query count:(unsigned int)count
{
    NSString *provider=[[self class] searchProvider];
    if ([[[self class] searchMode] isEqualToString:PCWebSearchModeNo])
        return PCWREnvironmentRefusal(@"WEB_RESEARCH_DISABLED", PC_DISP_CAPABILITY_ADMISSIBILITY, @"Web research is switched off by the user.", nil);
    NSError *keyError=nil;
    NSString *apiKey=[[self class] apiKeyForProvider:provider error:&keyError];
    if (keyError!=nil) return [self searchFailureForProvider:provider status:0 error:[NSString stringWithFormat:@"Search credential could not be read: %@",[keyError localizedDescription]]];
    if (![apiKey isKindOfClass:[NSString class]] || [apiKey length]==0U)
        return PCRefusalWithExtras(PCWREnvironmentRefusal(@"WEB_SEARCH_UNAVAILABLE", PC_DISP_CAPABILITY_ADMISSIBILITY,
            [NSString stringWithFormat:@"Full web search is disabled or %@ is not configured. Pantheon Code has no degraded search fallback.",provider], nil),
            [NSDictionary dictionaryWithObject:(provider != nil ? provider : @"") forKey:@"search_backend"]);
    NSString *trimmed=[query stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if ([trimmed length]==0) return PCWRModelRefusal(@"WEB_SEARCH_INVALID_QUERY", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"web_search requires a non-empty query.");
    if ([provider isEqualToString:PCWebSearchProviderExa]) return [self searchExa:trimmed count:count apiKey:apiKey];
    if ([provider isEqualToString:PCWebSearchProviderLinkup]) return [self searchLinkup:trimmed count:count apiKey:apiKey];
    if ([provider isEqualToString:PCWebSearchProviderTavily]) return [self searchTavily:trimmed count:count apiKey:apiKey];
    if ([provider isEqualToString:PCWebSearchProviderBrave]) return [self searchBrave:trimmed count:count apiKey:apiKey];
    return [self searchFailureForProvider:provider status:0 error:@"The configured full-search provider is invalid. Pantheon Code will not switch providers automatically."];
}

- (NSDictionary *)fetchURLString:(NSString *)urlString maxBytes:(unsigned int)maxBytes
{
    if ([[[self class] searchMode] isEqualToString:PCWebSearchModeNo])
        return PCWREnvironmentRefusal(@"WEB_RESEARCH_DISABLED", PC_DISP_CAPABILITY_ADMISSIBILITY,
            @"Web research is switched off by the user.", nil);
    if (maxBytes == 0U) maxBytes = 65536U;
    if (maxBytes > (512U * 1024U)) maxBytes = 512U * 1024U;

    NSString *current = urlString;
    unsigned int maxRedirects = 3U;
    unsigned int redirectCount = 0U;
    /* amend-provenance §4.4.7: every path returns inside this loop (the G5C15 fall-through after it is deleted).  The
     * loop runs at most maxRedirects + 1 times: a redirect at redirectCount == maxRedirects returns REDIRECT_LIMIT. */
    for (;;) {
        NSURL *url = [NSURL URLWithString:current];
        NSString *scheme = [[url scheme] lowercaseString];
        NSString *host = [url host];
        /* W2P8-05: on a redirect hop (redirectCount > 0) the URL is the remote server's, not the model's input: ENVIRONMENT, as the
         * other redirect branches below. */
        if (!([scheme isEqualToString:@"http"] || [scheme isEqualToString:@"https"]) || [host length] == 0) {
            if (redirectCount > 0U)
                return PCWRRedirectTargetRefusal(@"REDIRECT_TARGET_INVALID_URL", @"web_fetch followed a redirect whose target is not an absolute HTTP or HTTPS URL, so the redirect was not followed. Use a different URL for the resource.");
            return PCWRModelRefusal(@"WEB_FETCH_INVALID_URL", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
                                    @"web_fetch accepts only absolute HTTP or HTTPS URLs.");
        }
        if (!PCWRHostIsPublic(host)) {
            if (redirectCount > 0U)
                return PCWRRedirectTargetRefusal(@"REDIRECT_TARGET_PRIVATE_ADDRESS", @"web_fetch refused a redirect to a localhost, private, link-local or LAN destination. Use a different URL for the resource.");
            return PCWRModelRefusal(@"WEB_FETCH_PRIVATE_ADDRESS", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
                                    @"web_fetch refuses localhost, private, link-local or LAN destinations.");
        }

        BOOL tls = [scheme isEqualToString:@"https"];
        NSNumber *portObject = [url port];
        int port = (portObject != nil ? [portObject intValue] : (tls ? 443 : 80));
        NSString *path = PCWREncodedPathOfURLString(current);   /* W2P8-04: the path as requested, not NSURL's decoded -path */
        if ([[url query] length] > 0) path = [path stringByAppendingFormat:@"?%@", [url query]];
        int status = 0;
        NSDictionary *responseHeaders = nil;
        NSString *networkError = nil;
        PCHTTPFailure failure = PCHTTPFailureNone;
        /* Rev5 (Haiku F6-005 / W1-22-007): the check above resolved the name once; the connect resolves it again.  The connect is
         * therefore held to the same rule on the address it actually uses, so a rebinding answer cannot reach a private host. */
        [PCHTTPClient setCurrentThreadRequiresPublicAddress:YES];
        NSData *data = [PCHTTPClient getFromHost:host port:port path:path headers:
            [NSDictionary dictionaryWithObject:@"text/html, text/plain, application/xhtml+xml" forKey:@"Accept"] useTLS:tls statusCode:&status responseHeaders:&responseHeaders error:&networkError failure:&failure];
        [PCHTTPClient setCurrentThreadRequiresPublicAddress:NO];
        if (data == nil && failure == PCHTTPFailurePrivateAddress && redirectCount > 0U)
            return PCWRRedirectTargetRefusal(@"REDIRECT_TARGET_PRIVATE_ADDRESS", @"web_fetch refused a redirect to a localhost, private, link-local or LAN destination. Use a different URL for the resource.");
        if (data == nil && failure == PCHTTPFailurePrivateAddress)
            return PCWRModelRefusal(@"WEB_FETCH_PRIVATE_ADDRESS", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
                                    @"web_fetch refuses localhost, private, link-local or LAN destinations.");
        if (data == nil) {
            NSString *message = (networkError != nil ? networkError : @"web_fetch received no response.");
            /* Only the initial URL is model input; redirect destinations come from the remote server. */
            if (failure == PCHTTPFailureResolveNoName && redirectCount == 0U)
                return PCWRModelRefusal(@"WEB_FETCH_FAILED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, message);
            return PCWREnvironmentRefusal(@"WEB_FETCH_NETWORK_UNAVAILABLE", PC_DISP_SCIENTIFIC, message,
                [NSDictionary dictionaryWithObjectsAndKeys:
                    (failure != PCHTTPFailureNone ? PCHTTPFailureName(failure) : @"IO"), @"transport_failure",
                    host, @"host", nil]);
        }

        if (status >= 300 && status < 400) {
            NSString *location = [responseHeaders objectForKey:@"location"];
            /* Both conditions are the remote server's behaviour (A3 R3 RELABEL: ENVIRONMENT + SCIENTIFIC, no model obligation); the
             * model-facing sentence says which condition occurred.  No remote text (the Location value) is echoed. */
            if ([location length] == 0)
                return PCWREnvironmentRefusal(@"WEB_FETCH_REDIRECT_LIMIT", PC_DISP_SCIENTIFIC,
                                        @"web_fetch received a redirect response with no Location header, so there is no redirect target to follow. Use a different URL for the resource.",
                                        [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithInt:status], @"http_status", @"NO_LOCATION", @"stage", nil]);
            if (redirectCount >= maxRedirects)
                return PCWREnvironmentRefusal(@"WEB_FETCH_REDIRECT_LIMIT", PC_DISP_SCIENTIFIC,
                                        [NSString stringWithFormat:@"web_fetch stopped after following its maximum of %u redirects (the URL may redirect in a loop or through a long chain). Use a different or more direct URL for the resource.", maxRedirects],
                                        [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithInt:status], @"http_status", [NSNumber numberWithUnsignedInt:maxRedirects], @"redirects_followed", @"REDIRECT_LIMIT", @"stage", nil]);
            NSURL *next = [NSURL URLWithString:location relativeToURL:url];
            NSString *nextString = [next absoluteString];
            /* W2P8-05: a Location that does not form a URL leaves no target; a nil URL string is never fed to the next hop. */
            if ([nextString length] == 0)
                return PCWRRedirectTargetRefusal(@"REDIRECT_TARGET_INVALID_URL", @"web_fetch received a redirect whose Location is not a valid URL, so there is no redirect target to follow. Use a different URL for the resource.");
            current = nextString;
            redirectCount++;
            continue;
        }
        if (status < 200 || status >= 300)
            return PCRefusalWithExtras(
                PCWREnvironmentRefusal(@"WEB_FETCH_HTTP_ERROR", PC_DISP_SCIENTIFIC,
                                 [NSString stringWithFormat:@"web_fetch returned HTTP %d.",status],
                                 [NSDictionary dictionaryWithObject:[NSNumber numberWithInt:status] forKey:@"http_status"]),
                [NSDictionary dictionaryWithObject:[NSNumber numberWithInt:status] forKey:@"http_status"]);

        NSUInteger fullLength = [data length];
        NSData *bounded = data;
        BOOL truncated = NO;
        if (fullLength > maxBytes) {
            /* G5C16 O7 (closures O7 step 1, web body cuts): never cut inside a UTF-8 sequence, which would make the
             * strict UTF-8 decode below fail and the Latin-1 fallback alter the text. */
            NSUInteger cut = maxBytes;
            const unsigned char *bodyBytes = (const unsigned char *)[data bytes];
            unsigned int backoff = 0U;
            while (cut > 0U && backoff < 3U && (bodyBytes[cut] & 0xC0U) == 0x80U) { cut--; backoff++; }
            bounded = [data subdataWithRange:NSMakeRange(0, cut)];
            truncated = YES;
        }
        NSString *raw = [[[NSString alloc] initWithData:bounded encoding:NSUTF8StringEncoding] autorelease];
        if (raw == nil) raw = [[[NSString alloc] initWithData:bounded encoding:NSISOLatin1StringEncoding] autorelease];
        if (raw == nil) raw = @"";
        NSString *contentType = [responseHeaders objectForKey:@"content-type"];
        NSString *text = raw;
        NSString *title = nil;
        if (([contentType isKindOfClass:[NSString class]] &&
             [contentType rangeOfString:@"html" options:NSCaseInsensitiveSearch].location != NSNotFound) ||
            [raw rangeOfString:@"<html" options:NSCaseInsensitiveSearch].location != NSNotFound) {
            title = PCWRHTMLTitle(raw);
            text = PCWRHTMLToText(raw);
        }
        NSMutableDictionary *result = [NSMutableDictionary dictionaryWithObjectsAndKeys:
            [NSNumber numberWithBool:YES],@"ok",@"web_fetch",@"action",urlString,@"requested_url",current,@"final_url",text,@"text",
            [NSNumber numberWithUnsignedInt:(unsigned int)fullLength],@"response_bytes",[NSNumber numberWithBool:truncated],@"truncated",
            [NSNumber numberWithUnsignedInt:redirectCount],@"redirect_count",PCWRHashData(data),@"sha256",[NSDate date],@"captured_at",nil];
        if ([contentType length] > 0) [result setObject:contentType forKey:@"content_type"];
        if ([title length] > 0) [result setObject:title forKey:@"title"];
        return result;
    }
}

@end
