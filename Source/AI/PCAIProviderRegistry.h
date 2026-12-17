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
