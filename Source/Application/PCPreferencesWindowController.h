#import <Cocoa/Cocoa.h>
#import "../AI/PCModelDiscoveryOperation.h"

extern NSString * const PCPreferencesDidChangeNotification;

extern NSString * const PCPharosEnabledDefaultsKey;
extern NSString * const PCRemoteObserverEnabledDefaultsKey;
extern NSString * const PCRemoteObserverStatusDidChangeNotification;
extern NSString * const PCNgrokRemoteAccessEnabledDefaultsKey;
extern NSString * const PCRemoteObserverExportEnabledDefaultsKey;
extern NSString * const PCNgrokRemoteURLDefaultsKey;
extern NSString * const PCNgrokRequestedURLDefaultsKey;
extern const unsigned short PCRemoteObserverDefaultPort;
extern const unsigned short PCRemoteObserverLoopbackPort;



@interface PCPreferencesWindowController : NSWindowController <PCModelDiscoveryOperationDelegate>
{
    NSTabView *_preferencesTabView;

    NSPopUpButton *_providerPopup;
    NSTextField *_baseURLField;
    NSSecureTextField *_apiKeyField;
    NSTextField *_workspaceIDLabel, *_workspaceIDField;   /* shown only for a provider that accepts one */
    NSComboBox *_modelComboBox;
    NSPopUpButton *_effortPopup, *_contextLimitPopup;
    NSArray *_effortSelectionIdentity;
    NSSearchField *_modelFilterField;
    NSButton *_refreshModelsButton;
    NSButton *_chatCompletionsButton;
    NSButton *_responsesButton;
    NSButton *_testConnectionButton;
    NSButton *_saveAIButton;
    NSTextField *_statusLabel;
    NSTextField *_priceCurrencyField, *_priceInputField, *_priceOutputField;
    NSOperationQueue *_modelDiscoveryQueue;
    PCModelDiscoveryOperation *_activeModelDiscovery;
    NSString *_discoveryProvider;
    NSString *_discoveryBaseURL;


    NSButton *_pharosEnabledButton;

    NSButton *_webSearchNoButton;
    NSButton *_webSearchYesButton;
    NSButton *_webSearchAskButton;
    NSPopUpButton *_webSearchProviderPopup;
    NSTextField *_webSearchAPIKeyLabel;
    NSSecureTextField *_webSearchAPIKeyField;
    NSButton *_saveResearchButton;
    NSTextField *_researchPreferencesStatusLabel;

    NSButton *_remoteObserverEnabledButton;
    NSTextField *_remoteObserverAddressField;
    NSTextField *_remoteObserverAccessCodeField;
    NSButton *_ngrokRemoteAccessEnabledButton;
    NSButton *_remoteObserverExportEnabledButton;
    NSTextField *_ngrokAuthtokenField;
    /* Rev5 closure S5 (W1-08-001/002/003): YES while the secret field shows a blank because the stored secret could NOT be read.
     * A blank field then means "unknown", never "delete the stored secret". */
    BOOL _apiKeyReadFailed;
    BOOL _researchKeyReadFailed;
    BOOL _ngrokAuthtokenReadFailed;
    NSTextField *_ngrokRequestedURLField;
    NSTextField *_ngrokRemoteURLField;
    NSButton *_saveRemoteObserverButton;
    NSTextField *_remoteObserverStatusLabel;
    NSString *_remoteObserverRuntimeError;
    NSString *_ngrokRuntimeStatus;
}

+ (void)registerDefaults;
+ (NSString *)remoteObserverAccessCode;
+ (NSString *)ngrokAuthtoken;

- (void)showPreferences:(id)sender;

@end
