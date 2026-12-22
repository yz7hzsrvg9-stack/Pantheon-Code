#import "PCAIProviderRegistry.h"

NSString * const PCAIProviderAnthropic = @"Anthropic";
NSString * const PCAIProviderGoogle = @"Google";
NSString * const PCAIProviderLocaiLabs = @"Locai Labs";
NSString * const PCAIProviderOpenAI = @"OpenAI";
NSString * const PCAIProviderCustom = @"Custom";

NSString * const PCAISelectedProviderDefaultsKey = @"PantheonCodeAIProvider";
NSString * const PCAICustomBaseURLDefaultsKey = @"PantheonCodeCustomBaseURL";
NSString * const PCAICustomModelDefaultsKey = @"PantheonCodeCustomModel";
NSString * const PCAICustomProtocolDefaultsKey = @"PantheonCodeCustomAPIProtocol";

NSString * const PCAIAnthropicWorkspaceIDDefaultsKey = @"PantheonCodeAnthropicWorkspaceID";

NSString * const PCAIProtocolChatCompletions = @"chat_completions";
NSString * const PCAIProtocolResponses = @"responses";

static NSString * const PCAIKeychainServiceAnthropic = @"PantheonCode-API-Anthropic";
static NSString * const PCAIKeychainServiceGoogle = @"PantheonCode-API-Google";
static NSString * const PCAIKeychainServiceLocaiLabs = @"PantheonCode-API-LocaiLabs";
static NSString * const PCAIKeychainServiceOpenAI = @"PantheonCode-API-OpenAI";
static NSString * const PCAIKeychainServiceCustom = @"PantheonCode-API-Custom";

static NSString *PCCanonicalProviderName(NSString *provider)
{
    if ([provider isEqualToString:PCAIProviderAnthropic]) return PCAIProviderAnthropic;
    if ([provider isEqualToString:PCAIProviderGoogle]) return PCAIProviderGoogle;
    if ([provider isEqualToString:PCAIProviderLocaiLabs]) return PCAIProviderLocaiLabs;
    if ([provider isEqualToString:PCAIProviderOpenAI]) return PCAIProviderOpenAI;
    if ([provider isEqualToString:PCAIProviderCustom]) return PCAIProviderCustom;

    return nil;
}

static NSString *PCSafeProviderKeyComponent(NSString *provider)
{
    if ([provider isEqualToString:PCAIProviderAnthropic]) return @"Anthropic";
    if ([provider isEqualToString:PCAIProviderGoogle]) return @"Google";
    if ([provider isEqualToString:PCAIProviderLocaiLabs]) return @"LocaiLabs";
    if ([provider isEqualToString:PCAIProviderOpenAI]) return @"OpenAI";
    return @"Custom";
}

NSString * const PCAICaptureProviderRequestsDefaultsKey = @"PantheonCodeCaptureProviderRequests";

@implementation PCAIProviderRegistry

/* CC-8: default is zero; reject values outside the Preferences choices. */
+ (NSArray *)contextLimitTokenChoices
{
    return [NSArray arrayWithObjects:[NSNumber numberWithUnsignedInt:128000U], [NSNumber numberWithUnsignedInt:200000U],
        [NSNumber numberWithUnsignedInt:256000U], [NSNumber numberWithUnsignedInt:400000U],
        [NSNumber numberWithUnsignedInt:600000U], [NSNumber numberWithUnsignedInt:800000U],
        [NSNumber numberWithUnsignedInt:1000000U], nil];
}
+ (NSString *)contextLimitKeyForProvider:(NSString *)provider model:(NSString *)model
{
    if ([model length]==0U) return nil;
    return [NSString stringWithFormat:@"PantheonCodeContextLimit-%@-%@", PCCanonicalProviderName(provider) ?: PCAIProviderCustom, model];
}
+ (NSUInteger)contextLimitTokensForProvider:(NSString *)provider model:(NSString *)model
{
    NSString *key=[self contextLimitKeyForProvider:provider model:model];
    id value=(key!=nil ? [[NSUserDefaults standardUserDefaults] objectForKey:key] : nil);
    return ([value isKindOfClass:[NSNumber class]] && [[self contextLimitTokenChoices] containsObject:value]) ? [value unsignedIntegerValue] : 0U;
}
+ (void)setContextLimitTokens:(NSUInteger)tokens forProvider:(NSString *)provider model:(NSString *)model
{
    NSString *key=[self contextLimitKeyForProvider:provider model:model]; if (key==nil) return;
    NSUserDefaults *defaults=[NSUserDefaults standardUserDefaults];
    if (tokens==0U) [defaults removeObjectForKey:key];
    else { NSNumber *value=[NSNumber numberWithUnsignedInteger:tokens]; if ([[self contextLimitTokenChoices] containsObject:value]) [defaults setObject:value forKey:key]; }
}

+ (NSArray *)reasoningEfforts
{
    return [NSArray arrayWithObjects:@"none", @"minimal", @"low", @"medium", @"high", @"xhigh", @"max", nil];
}

+ (NSString *)reasoningEffortKeyForProvider:(NSString *)provider model:(NSString *)model
{
    if ([model length]==0U) return nil;
    return [NSString stringWithFormat:@"PantheonCodeReasoningEffort-%@-%@", PCCanonicalProviderName(provider) ?: PCAIProviderCustom, model];
}

+ (NSString *)reasoningEffortForProvider:(NSString *)provider model:(NSString *)model
{
    NSString *key=[self reasoningEffortKeyForProvider:provider model:model];
    NSString *effort=(key!=nil ? [[NSUserDefaults standardUserDefaults] stringForKey:key] : nil);
    return (effort!=nil && [[self reasoningEfforts] containsObject:effort]) ? effort : nil;
}

+ (void)setReasoningEffort:(NSString *)effort forProvider:(NSString *)provider model:(NSString *)model
{
    NSString *key=[self reasoningEffortKeyForProvider:provider model:model];
    if (key==nil) return;
    NSUserDefaults *defaults=[NSUserDefaults standardUserDefaults];
    if (effort==nil) [defaults removeObjectForKey:key];
    else if ([[self reasoningEfforts] containsObject:effort]) [defaults setObject:effort forKey:key];
}

+ (NSArray *)providerNames
{
    return [NSArray arrayWithObjects:
        PCAIProviderAnthropic,
        PCAIProviderGoogle,
        PCAIProviderLocaiLabs,
        PCAIProviderOpenAI,
        PCAIProviderCustom,
        nil];
}

+ (NSString *)selectedProvider
{
    NSString *stored = [[NSUserDefaults standardUserDefaults]
        stringForKey:PCAISelectedProviderDefaultsKey];
    NSString *canonical = PCCanonicalProviderName(stored);

    if (canonical != nil)
        return canonical;

    /* Fresh installs begin on the canonical OpenAI endpoint. */
    return PCAIProviderOpenAI;
}

+ (void)setSelectedProvider:(NSString *)provider
{
    NSString *canonical = PCCanonicalProviderName(provider);
    if (canonical == nil)
        canonical = PCAIProviderCustom;

    [[NSUserDefaults standardUserDefaults]
        setObject:canonical
           forKey:PCAISelectedProviderDefaultsKey];
}

+ (NSString *)keychainServiceForProvider:(NSString *)provider
{
    NSString *canonical = PCCanonicalProviderName(provider);

    if ([canonical isEqualToString:PCAIProviderAnthropic]) return PCAIKeychainServiceAnthropic;
    if ([canonical isEqualToString:PCAIProviderGoogle]) return PCAIKeychainServiceGoogle;
    if ([canonical isEqualToString:PCAIProviderLocaiLabs]) return PCAIKeychainServiceLocaiLabs;
    if ([canonical isEqualToString:PCAIProviderOpenAI]) return PCAIKeychainServiceOpenAI;
    return PCAIKeychainServiceCustom;
}

+ (BOOL)providerAcceptsWorkspaceID:(NSString *)provider
{
    return [PCCanonicalProviderName(provider) isEqualToString:PCAIProviderAnthropic];
}

/* An identifier is visible ASCII; anything else (a space or line break picked up by a paste) is left out, so the value is always
 * safe in a header. */
+ (NSString *)normalizedWorkspaceID:(NSString *)value
{
    NSMutableString *clean = [NSMutableString string];
    NSUInteger i, count = [value length];
    for (i = 0; i < count; i++) {
        unichar c = [value characterAtIndex:i];
        if (c > 0x20 && c < 0x7F) [clean appendFormat:@"%C", c];
    }
    return clean;
}

+ (NSString *)workspaceIDForProvider:(NSString *)provider
{
    if (![self providerAcceptsWorkspaceID:provider]) return @"";
    return [self normalizedWorkspaceID:[[NSUserDefaults standardUserDefaults] stringForKey:PCAIAnthropicWorkspaceIDDefaultsKey]];
}

+ (void)setWorkspaceID:(NSString *)value forProvider:(NSString *)provider
{
    NSString *clean = [self normalizedWorkspaceID:value];
    if (![self providerAcceptsWorkspaceID:provider]) return;
    if ([clean length] == 0U) [[NSUserDefaults standardUserDefaults] removeObjectForKey:PCAIAnthropicWorkspaceIDDefaultsKey];
    else [[NSUserDefaults standardUserDefaults] setObject:clean forKey:PCAIAnthropicWorkspaceIDDefaultsKey];
}

+ (NSDictionary *)requestHeadersForProvider:(NSString *)provider workspaceID:(NSString *)value
{
    NSString *clean = [self normalizedWorkspaceID:value];
    if (![self providerAcceptsWorkspaceID:provider] || [clean length] == 0U) return [NSDictionary dictionary];
    return [NSDictionary dictionaryWithObject:clean forKey:@"anthropic-workspace-id"];
}

+ (NSDictionary *)modelListHeadersForProvider:(NSString *)provider workspaceID:(NSString *)value
{
    NSMutableDictionary *headers = [NSMutableDictionary dictionaryWithDictionary:[self requestHeadersForProvider:provider workspaceID:value]];
    if ([PCCanonicalProviderName(provider) isEqualToString:PCAIProviderAnthropic]) [headers setObject:@"2023-06-01" forKey:@"anthropic-version"];
    return headers;
}

+ (NSString *)selectedProtocol
{
    NSString *protocol = [[NSUserDefaults standardUserDefaults]
        stringForKey:PCAICustomProtocolDefaultsKey];

    if ([protocol isEqualToString:PCAIProtocolChatCompletions]) return PCAIProtocolChatCompletions;
    return PCAIProtocolResponses;
}

+ (void)setSelectedProtocol:(NSString *)protocol
{
    if (![protocol isEqualToString:PCAIProtocolResponses] &&
        ![protocol isEqualToString:PCAIProtocolChatCompletions])
        protocol = PCAIProtocolResponses;

    [[NSUserDefaults standardUserDefaults]
        setObject:protocol
           forKey:PCAICustomProtocolDefaultsKey];
}

+ (BOOL)usesResponsesAPI
{
    return [[self selectedProtocol] isEqualToString:PCAIProtocolResponses];
}

+ (NSDictionary *)configurationForProvider:(NSString *)provider
{
    NSString *canonical = PCCanonicalProviderName(provider);
    if (canonical == nil)
        canonical = PCAIProviderCustom;

    NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
    NSString *baseURL = nil;

    if ([canonical isEqualToString:PCAIProviderAnthropic])
        baseURL = @"https://api.anthropic.com/v1";
    else if ([canonical isEqualToString:PCAIProviderGoogle])
        baseURL = @"https://generativelanguage.googleapis.com/v1beta/openai";
    else if ([canonical isEqualToString:PCAIProviderLocaiLabs])
        baseURL = @"https://api.locai.computer/v1";
    else if ([canonical isEqualToString:PCAIProviderOpenAI])
        baseURL = @"https://api.openai.com/v1";
    else
        baseURL = [defaults stringForKey:PCAICustomBaseURLDefaultsKey];

    if (baseURL == nil)
        baseURL = @"";

    while ([baseURL hasSuffix:@"/"] && [baseURL length] > 8)
        baseURL = [baseURL substringToIndex:[baseURL length] - 1];

    NSURL *url = [NSURL URLWithString:baseURL];
    NSString *host = [url host];
    NSNumber *portNumber = [url port];
    NSString *scheme = [url scheme];
    NSString *basePath = [url path];

    int port = 443;
    if (portNumber != nil)
        port = [portNumber intValue];
    else if ([scheme isEqualToString:@"http"])
        port = 80;

    if (host == nil) host = @"";
    if (basePath == nil || [basePath length] == 0) basePath = @"";

    NSString *modelsPath = [basePath stringByAppendingString:@"/models"];
    if (![modelsPath hasPrefix:@"/"])
        modelsPath = [@"/" stringByAppendingString:modelsPath];

    return [NSDictionary dictionaryWithObjectsAndKeys:
            canonical, @"provider",
            baseURL, @"baseURL",
            host, @"host",
            [NSNumber numberWithInt:port], @"port",
            modelsPath, @"modelsPath",
            [self selectedProtocol], @"protocol",
            nil];
}

+ (NSString *)selectedModelDefaultsKeyForProvider:(NSString *)provider
{
    NSString *canonical = PCCanonicalProviderName(provider);
    if (canonical == nil) canonical = PCAIProviderCustom;

    return [NSString stringWithFormat:@"PantheonCodeSelectedModel-%@",
        PCSafeProviderKeyComponent(canonical)];
}

+ (NSString *)cachedModelsDefaultsKeyForProvider:(NSString *)provider
{
    NSString *canonical = PCCanonicalProviderName(provider);
    if (canonical == nil) canonical = PCAIProviderCustom;

    return [NSString stringWithFormat:@"PantheonCodeCachedModels-%@",
        PCSafeProviderKeyComponent(canonical)];
}

+ (NSArray *)availableModelsForProvider:(NSString *)provider
{
    NSString *canonical = PCCanonicalProviderName(provider);
    if (canonical == nil) canonical = PCAIProviderCustom;

    NSString *cacheKey = [self cachedModelsDefaultsKeyForProvider:canonical];
    NSArray *models = ([canonical isEqualToString:PCAIProviderCustom] ? nil : [[NSUserDefaults standardUserDefaults] arrayForKey:cacheKey]);

    if (![models isKindOfClass:[NSArray class]] || [models count] == 0) {
        NSString *selected = [self selectedModelForProvider:canonical];
        if (selected != nil && [selected length] > 0)
            models = [NSArray arrayWithObject:selected];
        else
            models = [NSArray array];
    }

    return models;
}

+ (void)setCachedModels:(NSArray *)models forProvider:(NSString *)provider
{
    NSString *canonical = PCCanonicalProviderName(provider);
    if (canonical == nil) canonical = PCAIProviderCustom;

    NSMutableArray *clean = [NSMutableArray array];
    NSEnumerator *enumerator = [models objectEnumerator];
    id item = nil;

    while ((item = [enumerator nextObject]) != nil) {
        if ([item isKindOfClass:[NSString class]] &&
            [(NSString *)item length] > 0 &&
            ![clean containsObject:item]) {
            [clean addObject:item];
        }
    }

    NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
    NSString *key = [self cachedModelsDefaultsKeyForProvider:canonical];
    if ([canonical isEqualToString:PCAIProviderCustom]) { [defaults removeObjectForKey:key]; return; }

    if ([clean count] > 0)
        [defaults setObject:clean forKey:key];
    else
        [defaults removeObjectForKey:key];
}

+ (NSString *)selectedModelForProvider:(NSString *)provider
{
    NSString *canonical = PCCanonicalProviderName(provider);
    if (canonical == nil) canonical = PCAIProviderCustom;

    NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
    NSString *key = [self selectedModelDefaultsKeyForProvider:canonical];
    NSString *model = [defaults stringForKey:key];

    /* Preserve the model entered in the single-endpoint build. */
    if ((model == nil || [model length] == 0) &&
        [canonical isEqualToString:PCAIProviderCustom]) {
        model = [defaults stringForKey:PCAICustomModelDefaultsKey];
    }

    if (model == nil)
        model = @"";

    return model;
}

+ (void)setSelectedModel:(NSString *)model forProvider:(NSString *)provider
{
    NSString *canonical = PCCanonicalProviderName(provider);
    if (canonical == nil) canonical = PCAIProviderCustom;

    NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
    NSString *key = [self selectedModelDefaultsKeyForProvider:canonical];

    if (model == nil || [model length] == 0) {
        [defaults removeObjectForKey:key];
        if ([canonical isEqualToString:PCAIProviderCustom])
            [defaults removeObjectForKey:PCAICustomModelDefaultsKey];
    }
    else {
        [defaults setObject:model forKey:key];
        if ([canonical isEqualToString:PCAIProviderCustom])
            [defaults setObject:model forKey:PCAICustomModelDefaultsKey];
    }
}

@end
