#import <Cocoa/Cocoa.h>

/*
 * Provider names are configuration presets only. Pantheon Code still speaks
 * exactly the OpenAI protocol selected by the user (Responses or Chat
 * Completions); provider identity never selects or rewrites the wire format.
 */
extern NSString * const PCAIProviderAnthropic;
extern NSString * const PCAIProviderGoogle;
extern NSString * const PCAIProviderLocaiLabs;
extern NSString * const PCAIProviderOpenAI;
extern NSString * const PCAIProviderCustom;

extern NSString * const PCAISelectedProviderDefaultsKey;
extern NSString * const PCAICustomBaseURLDefaultsKey;
extern NSString * const PCAICustomModelDefaultsKey;
extern NSString * const PCAICustomProtocolDefaultsKey;

extern NSString * const PCAIAnthropicWorkspaceIDDefaultsKey;

extern NSString * const PCAIProtocolChatCompletions;
extern NSString * const PCAIProtocolResponses;
extern NSString * const PCAICaptureProviderRequestsDefaultsKey;

@interface PCAIProviderRegistry : NSObject

+ (NSArray *)providerNames;
+ (NSArray *)reasoningEfforts;
+ (NSUInteger)contextLimitTokensForProvider:(NSString *)provider model:(NSString *)model;
+ (void)setContextLimitTokens:(NSUInteger)tokens forProvider:(NSString *)provider model:(NSString *)model;
+ (NSString *)reasoningEffortForProvider:(NSString *)provider model:(NSString *)model;
+ (void)setReasoningEffort:(NSString *)effort forProvider:(NSString *)provider model:(NSString *)model;

+ (NSString *)selectedProvider;
+ (void)setSelectedProvider:(NSString *)provider;

+ (NSDictionary *)configurationForProvider:(NSString *)provider;
+ (NSString *)keychainServiceForProvider:(NSString *)provider;

/*
 * Extra HTTP headers a provider's account needs, beside Authorization.  The table is the only place that knows a provider's
 * header name; every request path just sends what it is given.  Only Anthropic has one (anthropic-workspace-id, required with an
 * organisation-scoped key).  A blank value, or any other provider, gives an empty dictionary, so no header is sent.
 */
+ (BOOL)providerAcceptsWorkspaceID:(NSString *)provider;
+ (NSString *)normalizedWorkspaceID:(NSString *)value;
+ (NSString *)workspaceIDForProvider:(NSString *)provider;
+ (void)setWorkspaceID:(NSString *)value forProvider:(NSString *)provider;
+ (NSDictionary *)requestHeadersForProvider:(NSString *)provider workspaceID:(NSString *)value;
/* The same, plus anthropic-version for Anthropic: its model list is its own service, not part of the OpenAI-compatible one. */
+ (NSDictionary *)modelListHeadersForProvider:(NSString *)provider workspaceID:(NSString *)value;

+ (NSString *)selectedProtocol;
+ (void)setSelectedProtocol:(NSString *)protocol;
+ (BOOL)usesResponsesAPI;

+ (NSString *)selectedModelDefaultsKeyForProvider:(NSString *)provider;
+ (NSString *)cachedModelsDefaultsKeyForProvider:(NSString *)provider;

+ (NSArray *)availableModelsForProvider:(NSString *)provider;
+ (void)setCachedModels:(NSArray *)models forProvider:(NSString *)provider;

+ (NSString *)selectedModelForProvider:(NSString *)provider;
+ (void)setSelectedModel:(NSString *)model forProvider:(NSString *)provider;

@end
