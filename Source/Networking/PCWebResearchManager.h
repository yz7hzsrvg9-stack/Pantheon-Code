#import <Cocoa/Cocoa.h>

extern NSString * const PCWebSearchModeDefaultsKey;
extern NSString * const PCWebSearchModeNo;
extern NSString * const PCWebSearchModeYes;
extern NSString * const PCWebSearchModeAsk;

extern NSString * const PCWebSearchProviderDefaultsKey;
extern NSString * const PCWebSearchProviderBrave;
extern NSString * const PCWebSearchProviderExa;
extern NSString * const PCWebSearchProviderLinkup;
extern NSString * const PCWebSearchProviderTavily;

extern NSString * const PCWebSearchBraveKeychainService;
extern NSString * const PCWebSearchExaKeychainService;
extern NSString * const PCWebSearchLinkupKeychainService;
extern NSString * const PCWebSearchTavilyKeychainService;

@interface PCWebResearchManager : NSObject

+ (NSString *)searchMode;
+ (NSString *)searchProvider;
+ (NSArray *)supportedSearchProviders;
+ (NSString *)keychainServiceForProvider:(NSString *)provider;
+ (NSString *)apiKeyForProvider:(NSString *)provider;
+ (NSString *)apiKeyForProvider:(NSString *)provider error:(NSError **)error;
+ (NSString *)selectedSearchAPIKey;
+ (BOOL)fullWebSearchConfigured;
+ (BOOL)webToolsAvailable;

- (NSDictionary *)searchWeb:(NSString *)query count:(unsigned int)count;
- (NSDictionary *)fetchURLString:(NSString *)urlString maxBytes:(unsigned int)maxBytes;

@end
