#import "../AI/PCResponsesHint.h"
#import "PCPreferencesWindowController.h"
#import "../Project/PCProjectNavigatorCell.h"
#import "../Security/PCKeychain.h"
#import "../AI/PCAIProviderRegistry.h"
#import "../AI/PCModelDiscoveryOperation.h"
#import "../Networking/PCWebResearchManager.h"
#import "../Networking/PCHTTPClient.h"
#import "../BinaryLab/PCBinaryLabManager.h"
#import "../Stage16/PCResourceLedger.h"
#import "PCAppDelegate.h"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>

/* Main-thread preferences session state; keys do not retain controllers. */
static NSMutableDictionary *PCPreferencesSessions = nil;
static BOOL PCPreferencesValidProviderURL(NSString *text)
{
    NSURL *url = [NSURL URLWithString:text];
    NSString *scheme = [[url scheme] lowercaseString];
    NSNumber *port = [url port];
    long long number = (port != nil ? [port longLongValue] : ([scheme isEqualToString:@"https"] ? 443 : 80));
    return ([text length] > 0U && [[url host] length] > 0U &&
        ([scheme isEqualToString:@"http"] || [scheme isEqualToString:@"https"]) &&
        number >= 1 && number <= 65535);
}
static id PCPreferencesSessionValue(id owner, NSString *key)
{
    NSDictionary *entry = [PCPreferencesSessions objectForKey:[NSValue valueWithNonretainedObject:owner]];
    return [entry objectForKey:key];
}
static void PCPreferencesSetSessionValue(id owner, NSString *key, id value)
{
    NSValue *identity = [NSValue valueWithNonretainedObject:owner];
    NSMutableDictionary *entry = [PCPreferencesSessions objectForKey:identity];
    if (value != nil) {
        if (PCPreferencesSessions == nil) PCPreferencesSessions = [[NSMutableDictionary alloc] init];
        if (entry == nil) { entry = [NSMutableDictionary dictionary]; [PCPreferencesSessions setObject:entry forKey:identity]; }
        [entry setObject:value forKey:key];
    } else {
        [entry removeObjectForKey:key];
        if ([entry count] == 0U) [PCPreferencesSessions removeObjectForKey:identity];
        if ([PCPreferencesSessions count] == 0U) { [PCPreferencesSessions release]; PCPreferencesSessions=nil; }
    }
}

NSString * const PCPreferencesDidChangeNotification =
    @"PantheonCode.PreferencesDidChange";

NSString * const PCPharosEnabledDefaultsKey =
    @"PantheonCode.EnablePharosKextDecompilation";
NSString * const PCRemoteObserverEnabledDefaultsKey =
    @"PantheonCode.RemoteObserverEnabled";
/* D17-16: the main window posts this after every observer (re)configuration; userInfo "error" is the start failure or "". */
NSString * const PCRemoteObserverStatusDidChangeNotification =
    @"PCRemoteObserverStatusDidChangeNotification";
/* D17-05: the dedicated export gate.  Task-log export is a disclosure boundary of its own: it is permitted only when this
 * setting says so, evaluated identically for every session whatever the transport (LAN or ngrok). Default: not permitted. */
NSString * const PCRemoteObserverExportEnabledDefaultsKey =
    @"PantheonCode.RemoteObserverExportEnabled";
NSString * const PCNgrokRemoteAccessEnabledDefaultsKey =
    @"PantheonCode.NgrokRemoteAccessEnabled";
NSString * const PCNgrokRemoteURLDefaultsKey =
    @"PantheonCode.NgrokRemoteURL";
NSString * const PCNgrokRequestedURLDefaultsKey =
    @"PantheonCode.NgrokRequestedURL";
/* D17-05: the Remote Observer password is a secret and is held in Keychain, like the ngrok authtoken. */
static NSString * const PCRemoteObserverAccessCodeKeychainService =
    @"Pantheon Code Remote Observer";
static NSString * const PCNgrokAuthtokenKeychainService =
    @"PantheonCode-Remote-ngrok";
const unsigned short PCRemoteObserverDefaultPort = 8765;
const unsigned short PCRemoteObserverLoopbackPort = 8766;
static BOOL PCRemoteObserverPrivateIPv4(unsigned long address)
{
    unsigned long host = ntohl((uint32_t)address);
    unsigned int first = (unsigned int)((host >> 24) & 0xffU);
    unsigned int second = (unsigned int)((host >> 16) & 0xffU);

    if (first == 10U || first == 127U)
        return YES;
    if (first == 172U && second >= 16U && second <= 31U)
        return YES;
    if (first == 192U && second == 168U)
        return YES;
    if (first == 169U && second == 254U)
        return YES;
    return NO;
}

static NSString *PCRemoteObserverLocalIPv4Address(void)
{
    struct ifaddrs *interfaces = NULL;
    struct ifaddrs *cursor = NULL;
    NSString *result = nil;

    if (getifaddrs(&interfaces) != 0 || interfaces == NULL)
        return nil;

    for (cursor = interfaces; cursor != NULL; cursor = cursor->ifa_next) {
        if (cursor->ifa_addr == NULL ||
            cursor->ifa_addr->sa_family != AF_INET ||
            (cursor->ifa_flags & IFF_UP) == 0 ||
            (cursor->ifa_flags & IFF_LOOPBACK) != 0)
            continue;

        struct sockaddr_in *address = (struct sockaddr_in *)cursor->ifa_addr;
        if (!PCRemoteObserverPrivateIPv4(address->sin_addr.s_addr))
            continue;

        char buffer[INET_ADDRSTRLEN];
        const char *text = inet_ntop(AF_INET, &address->sin_addr,
                                     buffer, sizeof(buffer));
        if (text != NULL) {
            result = [NSString stringWithUTF8String:text];
            break;
        }
    }

    freeifaddrs(interfaces);
    return result;
}

static NSColor *PCW34NoteColour(void)
{
    return [NSColor colorWithCalibratedWhite:85.0/255.0 alpha:1.0];
}

static NSString *PCRemoteObserverAddressString(void)
{
    NSString *address = PCRemoteObserverLocalIPv4Address();
    if ([address length] > 0) {
        return [NSString stringWithFormat:@"http://%@:%u/",
            address, (unsigned int)PCRemoteObserverDefaultPort];
    }

    char hostname[256];
    hostname[0] = '\0';
    if (gethostname(hostname, sizeof(hostname) - 1) == 0) {
        hostname[sizeof(hostname) - 1] = '\0';
        NSString *name = [NSString stringWithUTF8String:hostname];
        if ([name length] > 0) {
            return [NSString stringWithFormat:@"http://%@:%u/",
                name, (unsigned int)PCRemoteObserverDefaultPort];
        }
    }

    return [NSString stringWithFormat:@"http://<this-mac>:%u/",
        (unsigned int)PCRemoteObserverDefaultPort];
}

static NSString *PCNormalizedConnectionBaseURL(NSString *value)
{
    NSString *normal = [value stringByTrimmingCharactersInSet:
        [NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (normal == nil) normal = @"";

    while ([normal hasSuffix:@"/"] && [normal length] > 8)
        normal = [normal substringToIndex:[normal length] - 1];

    return normal;
}

static BOOL PCConnectionStringEqual(NSString *left, NSString *right)
{
    if (left == nil) left = @"";
    if (right == nil) right = @"";
    return [left isEqualToString:right];
}

/*
 * Normalize an optional user-pasted ngrok public URL.  The connector still
 * supports the original automatic endpoint allocation when this is empty.
 * A pasted value is deliberately limited to one HTTPS origin: no credentials,
 * non-default port, path, query or fragment are accepted.
 */
static NSString *PCNormalizedNgrokRequestedURL(NSString *value)
{
    NSString *normal = [value stringByTrimmingCharactersInSet:
        [NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (normal == nil || [normal length] == 0U)
        return @"";

    if ([normal rangeOfString:@"://"].location == NSNotFound)
        normal = [@"https://" stringByAppendingString:normal];

    NSURL *url = [NSURL URLWithString:normal];
    NSString *scheme = [url scheme];
    NSString *host = [url host];
    NSString *path = [url path];
    if (url == nil || ![[scheme lowercaseString] isEqualToString:@"https"] ||
        [host length] == 0U || [url user] != nil || [url password] != nil ||
        [url port] != nil || [url query] != nil || [url fragment] != nil ||
        ([path length] > 0U && ![path isEqualToString:@"/"]))
        return nil;

    return [NSString stringWithFormat:@"https://%@", [host lowercaseString]];
}

@interface PCPreferencesWindowController (Private)
- (NSError *)loadResearchKeyFieldForProvider:(NSString *)provider;   /* Rev5 closure S5 (W1-08-002) */
- (void)constructInterface;
- (void)w34SelectPaneIdentifier:(NSString *)identifier;
- (void)w34SelectPane:(id)sender;
- (void)w34LayoutAIView:(NSView *)view;
- (void)w34LayoutRemoteView:(NSView *)view;
- (void)w34LayoutResearchView:(NSView *)view;
- (void)w34CopyRemoteValue:(id)sender;
- (void)w34OpenRemoteAddress:(id)sender;
- (NSView *)constructResearchViewWithFrame:(NSRect)frame;
- (NSView *)constructRemoteObserverViewWithFrame:(NSRect)frame;
- (void)loadSelectedPricing:(id)sender;
- (BOOL)savePricing:(id)sender;
- (void)loadAIPreferences;
- (void)updateSavePresentation;
- (NSString *)enteredWorkspaceID;
- (void)providerChanged:(id)sender;
- (NSString *)selectedProviderFromPopup;
- (void)loadProviderFieldsForProvider:(NSString *)provider;
- (void)populateModelComboBoxForProvider:(NSString *)provider preservingValue:(NSString *)value;
- (void)populateModelComboBoxForProvider:(NSString *)provider preservingValue:(NSString *)value preserveBlank:(BOOL)preserveBlank;
- (void)refreshEffortForCurrentModel;
- (void)modelChanged:(id)sender;
- (void)modelFilterChanged:(id)sender;
- (void)refreshModels:(id)sender;
- (void)protocolChanged:(id)sender;
- (void)savePreferences:(id)sender;
- (void)testConnection:(id)sender;
- (void)modelDiscoveryOperationDidFinish:(PCModelDiscoveryOperation *)operation;
- (void)setStatus:(NSString *)status;
- (void)loadResearchPreferences;
- (void)webSearchModeChanged:(id)sender;
- (void)researchPreferenceChanged:(id)sender;
- (void)researchAPIKeyTextDidChange:(NSNotification *)notification;
- (void)markResearchPreferencesUnsaved;
- (void)saveResearchPreferences:(id)sender;
- (void)loadRemoteObserverPreferences;
- (void)remoteObserverPreferenceChanged:(id)sender;
- (void)saveRemoteObserverPreferences:(id)sender;
- (void)applyNgrokConnectorPreferenceUpdate:(NSDictionary *)update;
- (void)remoteObserverStatusDidChange:(NSNotification *)notification;
@end

@implementation PCPreferencesWindowController

+ (void)registerDefaults
{
    NSDictionary *defaults = [NSDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:NO], PCPharosEnabledDefaultsKey,
        PCAIProviderOpenAI, PCAISelectedProviderDefaultsKey,
        PCAIProtocolResponses, PCAICustomProtocolDefaultsKey,
        PCWebSearchModeNo, PCWebSearchModeDefaultsKey,
        PCWebSearchProviderBrave, PCWebSearchProviderDefaultsKey,
        [NSNumber numberWithBool:NO], PCRemoteObserverEnabledDefaultsKey,
        [NSNumber numberWithBool:NO], PCNgrokRemoteAccessEnabledDefaultsKey,
        [NSNumber numberWithBool:NO], PCRemoteObserverExportEnabledDefaultsKey,
        nil];
    [[NSUserDefaults standardUserDefaults] registerDefaults:defaults];
}

+ (NSString *)remoteObserverAccessCode
{
    /* D17-05: the password is read only from Keychain.  When none is stored, a 20-character random password is generated
     * and stored there, so the observer never runs behind a short numeric default.  There is no NSUserDefaults reader. */
    NSError *readError = nil;
    NSString *password = [PCKeychain secretForService:PCRemoteObserverAccessCodeKeychainService error:&readError];
    if (readError != nil)
        return @"";   /* D18-03: unreadable is not absent; never replace the stored password. The observer stays stopped. */
    if ([password isKindOfClass:[NSString class]] && [password length] >= 8U && [password length] <= 64U)
        return password;

    static const char alphabet[] = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    char generated[21];
    unsigned int index;
    for (index = 0U; index < 20U; index++)
        generated[index] = alphabet[arc4random() % (unsigned int)(sizeof(alphabet) - 1U)];
    generated[20] = '\0';
    password = [NSString stringWithUTF8String:generated];
    if (![PCKeychain setSecret:password forService:PCRemoteObserverAccessCodeKeychainService error:NULL])
        return @"";
    return password;
}

+ (NSString *)ngrokAuthtoken
{
    NSString *token = [PCKeychain secretForService:PCNgrokAuthtokenKeychainService error:NULL];
    return ([token isKindOfClass:[NSString class]] ? token : @"");
}

/* Rev5 closure S5 (W1-08-001): the same value, with the read error kept (unreadable is not absent). */
+ (NSString *)ngrokAuthtokenWithError:(NSError **)error
{
    NSError *readError = nil;
    NSString *token = [PCKeychain secretForService:PCNgrokAuthtokenKeychainService error:&readError];
    if (error != NULL) *error = readError;
    return ([token isKindOfClass:[NSString class]] ? token : @"");
}

- (id)init
{
    [PCPreferencesWindowController registerDefaults];

    NSRect frame = NSMakeRect(0.0, 0.0, 630.0, 500.0);
    NSUInteger style = NSTitledWindowMask | NSClosableWindowMask;
    NSWindow *window = [[[NSWindow alloc]
        initWithContentRect:frame styleMask:style
        backing:NSBackingStoreBuffered defer:NO] autorelease];

    self = [super initWithWindow:window];
    if (self != nil) {
        [[self window] setTitle:@"Pantheon Code Preferences"];
        [[self window] setBackgroundColor:[NSColor colorWithCalibratedRed:241.0/255.0 green:241.0/255.0 blue:242.0/255.0 alpha:1.0]];
        [[self window] setReleasedWhenClosed:NO];
        [[NSNotificationCenter defaultCenter] addObserver:self selector:@selector(preferencesWindowWillClose:)
            name:NSWindowWillCloseNotification object:[self window]];
        _modelDiscoveryQueue = [[NSOperationQueue alloc] init];
        [_modelDiscoveryQueue setMaxConcurrentOperationCount:1];
        _activeModelDiscovery = nil;
        [self constructInterface];
        [[NSNotificationCenter defaultCenter]
            addObserver:self
               selector:@selector(remoteObserverStatusDidChange:)
                   name:PCRemoteObserverStatusDidChangeNotification
                 object:nil];
    }
    return self;
}

- (void)constructInterface
{
    NSView *windowContent = [[self window] contentView];
    NSView *content = [[[NSView alloc]
        initWithFrame:NSMakeRect(0.0, 0.0, 610.0, 452.0)] autorelease];

    NSTextField *heading = [[[NSTextField alloc]
        initWithFrame:NSMakeRect(24.0, 340.0, 562.0, 22.0)] autorelease];
    [heading setEditable:NO]; [heading setBordered:NO];
    [heading setDrawsBackground:NO]; [heading setSelectable:NO];
    [heading setFont:[NSFont boldSystemFontOfSize:13.0]];
    [heading setStringValue:@"AI Configuration"];
    [content addSubview:heading];

    NSTextField *providerLabel = [[[NSTextField alloc]
        initWithFrame:NSMakeRect(20.0, 306.0, 108.0, 22.0)] autorelease];
    [providerLabel setEditable:NO]; [providerLabel setBordered:NO];
    [providerLabel setDrawsBackground:NO]; [providerLabel setSelectable:NO];
    [providerLabel setAlignment:NSRightTextAlignment]; [providerLabel setStringValue:@"Provider:"];
    [content addSubview:providerLabel];

    _providerPopup = [[NSPopUpButton alloc]
        initWithFrame:NSMakeRect(136.0, 300.0, 450.0, 26.0) pullsDown:NO];
    [_providerPopup addItemsWithTitles:[PCAIProviderRegistry providerNames]];
    [_providerPopup setTarget:self];
    [_providerPopup setAction:@selector(providerChanged:)];
    [content addSubview:_providerPopup];

    NSTextField *baseLabel = [[[NSTextField alloc]
        initWithFrame:NSMakeRect(20.0, 268.0, 108.0, 22.0)] autorelease];
    [baseLabel setEditable:NO]; [baseLabel setBordered:NO];
    [baseLabel setDrawsBackground:NO]; [baseLabel setSelectable:NO];
    [baseLabel setAlignment:NSRightTextAlignment]; [baseLabel setStringValue:@"Base URL:"];
    [content addSubview:baseLabel];
    _baseURLField = [[NSTextField alloc]
        initWithFrame:NSMakeRect(136.0, 264.0, 450.0, 24.0)];
    [_baseURLField setSelectable:YES]; [_baseURLField setDelegate:self];
    [content addSubview:_baseURLField];

    NSTextField *keyLabel = [[[NSTextField alloc]
        initWithFrame:NSMakeRect(20.0, 230.0, 108.0, 22.0)] autorelease];
    [keyLabel setEditable:NO]; [keyLabel setBordered:NO];
    [keyLabel setDrawsBackground:NO]; [keyLabel setSelectable:NO];
    [keyLabel setAlignment:NSRightTextAlignment]; [keyLabel setStringValue:@"API Key:"];
    [content addSubview:keyLabel];
    _apiKeyField = [[NSSecureTextField alloc]
        initWithFrame:NSMakeRect(136.0, 226.0, 280.0, 24.0)];
    [_apiKeyField setDelegate:self];
    [content addSubview:_apiKeyField];

    NSTextField *modelLabel = [[[NSTextField alloc]
        initWithFrame:NSMakeRect(20.0, 192.0, 108.0, 22.0)] autorelease];
    [modelLabel setEditable:NO]; [modelLabel setBordered:NO];
    [modelLabel setDrawsBackground:NO]; [modelLabel setSelectable:NO];
    [modelLabel setAlignment:NSRightTextAlignment]; [modelLabel setStringValue:@"Model:"];
    [content addSubview:modelLabel];
    _modelComboBox = [[NSComboBox alloc]
        initWithFrame:NSMakeRect(136.0, 186.0, 180.0, 26.0)];
    [_modelComboBox setUsesDataSource:NO];
    [_modelComboBox setDelegate:(id)self];
    [_modelComboBox setCompletes:YES];
    [_modelComboBox setTarget:self];
    [_modelComboBox setAction:@selector(modelChanged:)];
    [content addSubview:_modelComboBox];

    _modelFilterField = [[NSSearchField alloc]
        initWithFrame:NSMakeRect(322.0, 186.0, 128.0, 24.0)];
    [[_modelFilterField cell] setPlaceholderString:@"Filter models"];
    [[_modelFilterField cell] setSendsWholeSearchString:NO];
    [[_modelFilterField cell] setSendsSearchStringImmediately:YES];
    [_modelFilterField setTarget:self];
    [_modelFilterField setAction:@selector(modelFilterChanged:)];
    [content addSubview:_modelFilterField];

    _refreshModelsButton = [[NSButton alloc]
        initWithFrame:NSMakeRect(454.0, 184.0, 132.0, 28.0)];
    [_refreshModelsButton setBezelStyle:NSRoundedBezelStyle];
    [_refreshModelsButton setTitle:@"Refresh Models"];
    [_refreshModelsButton setTarget:self];
    [_refreshModelsButton setAction:@selector(refreshModels:)];
    [content addSubview:_refreshModelsButton];

    NSTextField *effortLabel = [[[NSTextField alloc] initWithFrame:NSMakeRect(20, 155, 108, 20)] autorelease];
    [effortLabel setEditable:NO]; [effortLabel setBordered:NO]; [effortLabel setDrawsBackground:NO];
    [effortLabel setAlignment:NSRightTextAlignment]; [effortLabel setStringValue:@"Reasoning Effort:"];
    [content addSubview:effortLabel];
    _effortPopup=[[NSPopUpButton alloc] initWithFrame:NSMakeRect(136, 150, 190, 26) pullsDown:NO];
    [_effortPopup addItemsWithTitles:[NSArray arrayWithObjects:@"Provider Default", @"None", @"Minimal", @"Low", @"Medium", @"High", @"Extra High", @"Max", nil]];
    NSUInteger effortIndex=1U;
    for (NSString *effort in [PCAIProviderRegistry reasoningEfforts])
        [[_effortPopup itemAtIndex:effortIndex++] setRepresentedObject:effort];
    [content addSubview:_effortPopup];

    NSTextField *protocolLabel = [[[NSTextField alloc]
        initWithFrame:NSMakeRect(20.0, 121.0, 108.0, 22.0)] autorelease];
    [protocolLabel setEditable:NO]; [protocolLabel setBordered:NO];
    [protocolLabel setDrawsBackground:NO]; [protocolLabel setSelectable:NO];
    [protocolLabel setAlignment:NSRightTextAlignment]; [protocolLabel setStringValue:@"API Protocol:"];
    [content addSubview:protocolLabel];

    _responsesButton = [[NSButton alloc]
        initWithFrame:NSMakeRect(336.0, 119.0, 190.0, 22.0)];
    [_responsesButton setButtonType:NSRadioButton];
    [_responsesButton setTitle:@"Responses"];
    [_responsesButton setTarget:self];
    [_responsesButton setAction:@selector(protocolChanged:)];
    [content addSubview:_responsesButton];

    _chatCompletionsButton = [[NSButton alloc]
        initWithFrame:NSMakeRect(136.0, 119.0, 190.0, 22.0)];
    [_chatCompletionsButton setButtonType:NSRadioButton];
    [_chatCompletionsButton setTitle:@"Chat Completions"];
    [_chatCompletionsButton setTarget:self];
    [_chatCompletionsButton setAction:@selector(protocolChanged:)];
    [content addSubview:_chatCompletionsButton];

    _testConnectionButton = [[NSButton alloc]
        initWithFrame:NSMakeRect(24.0, 20.0, 140.0, 30.0)];
    [_testConnectionButton setBezelStyle:NSRoundedBezelStyle];
    [_testConnectionButton setTitle:@"Test Connection"];
    [_testConnectionButton setTarget:self];
    [_testConnectionButton setAction:@selector(testConnection:)];
    [content addSubview:_testConnectionButton];

    _saveAIButton = [[NSButton alloc] initWithFrame:NSMakeRect(426.0, 20.0, 160.0, 30.0)];
    [_saveAIButton setBezelStyle:NSRoundedBezelStyle];
    [_saveAIButton setTitle:@"Save"];
    [_saveAIButton setTarget:self];
    [_saveAIButton setAction:@selector(savePreferences:)];
    [content addSubview:_saveAIButton];

    _statusLabel = [[NSTextField alloc]
        initWithFrame:NSMakeRect(24.0, 52.0, 562.0, 38.0)];
    [_statusLabel setEditable:NO]; [_statusLabel setBordered:NO];
    [_statusLabel setDrawsBackground:NO]; [_statusLabel setSelectable:YES];
    [_statusLabel setFont:[NSFont systemFontOfSize:11.0]]; [_statusLabel setTextColor:PCW34NoteColour()];
    [content addSubview:_statusLabel];

    /* CC-8: make space for the caption without crowding the existing controls. */
    for (NSView *view in [content subviews]) {
        if (view==_testConnectionButton || view==_saveAIButton || view==_statusLabel) continue;
        NSRect frame=[view frame]; frame.origin.y+=70.0; [view setFrame:frame];
    }
    NSTextField *limitLabel=[[[NSTextField alloc] initWithFrame:NSMakeRect(333,225,95,20)] autorelease];
    [limitLabel setEditable:NO]; [limitLabel setBordered:NO]; [limitLabel setDrawsBackground:NO]; [limitLabel setStringValue:@"Context Limit:"]; [content addSubview:limitLabel];
    _contextLimitPopup=[[NSPopUpButton alloc] initWithFrame:NSMakeRect(428,220,158,26) pullsDown:NO];
    [_contextLimitPopup addItemsWithTitles:[NSArray arrayWithObjects:@"Pantheon default (no token limit)",@"128,000 tokens",@"200,000 tokens",@"256,000 tokens",@"400,000 tokens",@"600,000 tokens",@"800,000 tokens",@"1,000,000 tokens",nil]];
    NSArray *limits=[NSArray arrayWithObjects:[NSNumber numberWithUnsignedInt:0U],[NSNumber numberWithUnsignedInt:128000U],[NSNumber numberWithUnsignedInt:200000U],[NSNumber numberWithUnsignedInt:256000U],[NSNumber numberWithUnsignedInt:400000U],[NSNumber numberWithUnsignedInt:600000U],[NSNumber numberWithUnsignedInt:800000U],[NSNumber numberWithUnsignedInt:1000000U],nil];
    for (NSUInteger i=0U;i<[limits count];i++) [[_contextLimitPopup itemAtIndex:i] setRepresentedObject:[limits objectAtIndex:i]];
    [content addSubview:_contextLimitPopup];
    NSTextField *limitCaption=[[[NSTextField alloc] initWithFrame:NSMakeRect(136,94,450,32)] autorelease];
    [limitCaption setEditable:NO]; [limitCaption setBordered:NO]; [limitCaption setDrawsBackground:NO]; [limitCaption setFont:[NSFont systemFontOfSize:11.0]]; [limitCaption setTextColor:PCW34NoteColour()];
    [limitCaption setStringValue:@"Larger limits keep more of the investigation in view but make every decision slower and costlier. Choose a value no larger than the model's real context window."]; [content addSubview:limitCaption];

    NSTextField *priceLabel=[[[NSTextField alloc] initWithFrame:NSMakeRect(20,145,108,20)] autorelease];
    [priceLabel setEditable:NO]; [priceLabel setBordered:NO]; [priceLabel setDrawsBackground:NO]; [priceLabel setAlignment:NSRightTextAlignment]; [priceLabel setStringValue:@"Prices / million:"]; [content addSubview:priceLabel];
    _priceInputField=[[NSTextField alloc] initWithFrame:NSMakeRect(136,142,120,24)]; [[_priceInputField cell] setPlaceholderString:@"Input"]; [content addSubview:_priceInputField];
    _priceOutputField=[[NSTextField alloc] initWithFrame:NSMakeRect(264,142,120,24)]; [[_priceOutputField cell] setPlaceholderString:@"Output"]; [content addSubview:_priceOutputField];
    _priceCurrencyField=[[NSTextField alloc] initWithFrame:NSMakeRect(392,142,100,24)]; [[_priceCurrencyField cell] setPlaceholderString:@"Currency"]; [content addSubview:_priceCurrencyField];
    _workspaceIDLabel=[[NSTextField alloc] initWithFrame:NSMakeRect(20,0,108,22)];
    [_workspaceIDLabel setEditable:NO]; [_workspaceIDLabel setBordered:NO]; [_workspaceIDLabel setDrawsBackground:NO]; [_workspaceIDLabel setSelectable:NO];
    [_workspaceIDLabel setStringValue:@"Workspace ID:"]; [_workspaceIDLabel setHidden:YES]; [content addSubview:_workspaceIDLabel];
    _workspaceIDField=[[NSTextField alloc] initWithFrame:NSMakeRect(136,0,280,24)];
    [[_workspaceIDField cell] setPlaceholderString:@"Optional"]; [_workspaceIDField setDelegate:self]; [_workspaceIDField setHidden:YES];
    [_workspaceIDField setToolTip:@"Needed only when the API key belongs to the whole organisation rather than one workspace. Leave blank otherwise."];
    [content addSubview:_workspaceIDField];
    [_providerPopup setNextKeyView:_baseURLField];
    [_baseURLField setNextKeyView:_apiKeyField];
    [_apiKeyField setNextKeyView:_workspaceIDField];
    [_workspaceIDField setNextKeyView:_modelFilterField];
    [_modelFilterField setNextKeyView:_modelComboBox];
    [_modelComboBox setNextKeyView:_refreshModelsButton];
    [_refreshModelsButton setNextKeyView:_effortPopup];
    [_effortPopup setNextKeyView:_contextLimitPopup];
    [_contextLimitPopup setNextKeyView:_chatCompletionsButton];
    [_chatCompletionsButton setNextKeyView:_responsesButton];
    [_responsesButton setNextKeyView:_testConnectionButton];

    _preferencesTabView = [[NSTabView alloc]
        initWithFrame:NSMakeRect(8.0, 8.0, 614.0, 484.0)];
    [_preferencesTabView setAutoresizingMask:(NSViewWidthSizable | NSViewHeightSizable)];

    [self w34LayoutAIView:content];
    NSTabViewItem *aiItem = [[[NSTabViewItem alloc] initWithIdentifier:@"ai"] autorelease];
    [aiItem setLabel:@"AI"];
    [aiItem setView:content];
    [_preferencesTabView addTabViewItem:aiItem];

    NSTabViewItem *researchItem = [[[NSTabViewItem alloc] initWithIdentifier:@"research"] autorelease];
    [researchItem setLabel:@"Research"];
    NSView *researchView=[self constructResearchViewWithFrame:NSMakeRect(0.0, 0.0, 610.0, 382.0)];
    [self w34LayoutResearchView:researchView]; [researchItem setView:researchView];
    [_preferencesTabView addTabViewItem:researchItem];

    NSTabViewItem *remoteItem = [[[NSTabViewItem alloc] initWithIdentifier:@"remote"] autorelease];
    [remoteItem setLabel:@"Remote"];
    NSView *remoteView=[self constructRemoteObserverViewWithFrame:NSMakeRect(0.0, 0.0, 610.0, 552.0)];
    [self w34LayoutRemoteView:remoteView]; [remoteItem setView:remoteView];
    [_preferencesTabView addTabViewItem:remoteItem];

    [_preferencesTabView setTabViewType:NSNoTabsNoBorder];
    [windowContent addSubview:_preferencesTabView];
    NSToolbar *toolbar=[[[NSToolbar alloc] initWithIdentifier:@"PantheonCode.Preferences.Toolbar"] autorelease];
    [toolbar setDelegate:(id)self]; [toolbar setAllowsUserCustomization:NO]; [toolbar setDisplayMode:NSToolbarDisplayModeIconAndLabel];
    [[self window] setToolbar:toolbar];
    NSString *last=[[NSUserDefaults standardUserDefaults] stringForKey:@"PantheonCode.LastPreferencesPane"];
    if (![[NSArray arrayWithObjects:@"ai",@"research",@"remote",nil] containsObject:last]) last=@"ai";
    [self w34SelectPaneIdentifier:last];
}

- (void)w34LayoutAIView:(NSView *)view
{
    [view setFrame:NSMakeRect(0,0,610,552)];
    for (NSView *sub in [view subviews]) {
        if (![sub isKindOfClass:[NSTextField class]]) continue;
        NSTextField *field=(NSTextField *)sub; NSString *label=[field stringValue]; CGFloat y=-1.0;
        if ([label isEqual:@"AI Configuration"]) { [field setStringValue:@"Connection"]; [field setFrame:NSMakeRect(24,520,562,22)]; continue; }
        if ([label isEqual:@"Provider:"]) y=486; else if ([label isEqual:@"Base URL:"]) { y=458; [field setStringValue:@"Endpoint:"]; }
        else if ([label isEqual:@"API Key:"]) y=430; else if ([label isEqual:@"Workspace ID:"]) y=374; else if ([label isEqual:@"API Protocol:"]) { y=402; [field setStringValue:@"API:"]; }
        else if ([label isEqual:@"Model:"]) y=286; else if ([label isEqual:@"Reasoning Effort:"]) { y=246; [field setStringValue:@"Reasoning effort:"]; }
        else if ([label isEqual:@"Context Limit:"]) { y=211; [field setStringValue:@"Context limit:"]; }
        else if ([label isEqual:@"Prices / million:"]) { y=141; [field setStringValue:@"Price per million:"]; }
        if (y>=0) { [field setFrame:NSMakeRect(20,y,160,22)]; [field setAlignment:NSRightTextAlignment]; [field setFont:[NSFont systemFontOfSize:13.0]]; }
        else if ([label hasPrefix:@"Larger limits"]) [field setFrame:NSMakeRect(190,162,396,44)];   /* 13 Dec: three lines; its last was cut off */
    }
    [_providerPopup setFrame:NSMakeRect(190,482,260,26)]; [_baseURLField setFrame:NSMakeRect(190,454,396,24)];
    [_apiKeyField setFrame:NSMakeRect(190,426,280,24)]; [_responsesButton setFrame:NSMakeRect(190,398,130,22)]; [_chatCompletionsButton setFrame:NSMakeRect(325,398,220,22)];
    [_workspaceIDField setFrame:NSMakeRect(190,370,280,24)];
    /* 13 Dec (owner): model names were cut off ("deepinfra/deepse…").  The box and its list take the whole row; Filter and
     * Refresh Models sit on the Model heading's line instead. */
    [_modelComboBox setFrame:NSMakeRect(190,282,396,26)]; [_modelFilterField setFrame:NSMakeRect(338,319,120,24)]; [_refreshModelsButton setFrame:NSMakeRect(462,317,124,28)];
    [_effortPopup setFrame:NSMakeRect(190,242,190,26)]; [_contextLimitPopup setFrame:NSMakeRect(190,207,285,26)];
    [_priceInputField setFrame:NSMakeRect(235,137,80,24)]; [_priceOutputField setFrame:NSMakeRect(373,137,80,24)]; [_priceCurrencyField setFrame:NSMakeRect(462,137,80,24)];
    NSArray *captions=[NSArray arrayWithObjects:@"Input",@"Output",nil]; NSUInteger i; CGFloat x[2]={190,320};
    for (i=0;i<2U;i++) { NSTextField *label=[[[NSTextField alloc] initWithFrame:NSMakeRect(x[i],140,50,20)] autorelease]; [label setEditable:NO]; [label setBordered:NO]; [label setDrawsBackground:NO]; [label setStringValue:[captions objectAtIndex:i]]; [view addSubview:label]; }
    NSTextField *model=[[[NSTextField alloc] initWithFrame:NSMakeRect(24,320,300,22)] autorelease]; [model setEditable:NO]; [model setBordered:NO]; [model setDrawsBackground:NO]; [model setFont:[NSFont boldSystemFontOfSize:13.0]]; [model setStringValue:@"Model"]; [view addSubview:model];
    NSTextField *note=[[[NSTextField alloc] initWithFrame:NSMakeRect(190,104,390,28)] autorelease]; [note setEditable:NO]; [note setBordered:NO]; [note setDrawsBackground:NO]; [note setFont:[NSFont systemFontOfSize:11.0]]; [note setTextColor:PCW34NoteColour()]; [note setStringValue:@"Blank means unknown; costs never appear as zero."]; [view addSubview:note];
    NSBox *line=[[[NSBox alloc] initWithFrame:NSMakeRect(24,348,562,1)] autorelease]; [line setBoxType:NSBoxSeparator]; [view addSubview:line];
}

- (void)w34LayoutResearchView:(NSView *)view
{
    for (NSView *sub in [view subviews]) {
        if (![sub isKindOfClass:[NSTextField class]]) continue;
        NSTextField *field=(NSTextField *)sub; NSString *label=[field stringValue];
        if ([label isEqual:@"External Research and Binary Lab Resources"]) { [field setStringValue:@"Web Search"]; [field setFrame:NSMakeRect(24,346,562,22)]; }
        else if ([label isEqual:@"Web Search"]) [field setHidden:YES];
        else if ([label hasPrefix:@"Pantheon Code either"]) [field setHidden:YES];
        else if ([label isEqual:@"Search Provider:"]) { [field setStringValue:@"Search provider:"]; [field setFrame:NSMakeRect(20,267,160,20)]; }
        else if ([label isEqual:@"API Key:"]) [field setFrame:NSMakeRect(20,232,160,20)];
        else if ([label hasPrefix:@"The selected provider's key"]) { [field setStringValue:@"Search uses only the provider you choose."]; [field setFrame:NSMakeRect(190,202,390,25)]; }
    }
    [_webSearchNoButton setFrame:NSMakeRect(190,306,65,22)]; [_webSearchYesButton setFrame:NSMakeRect(260,306,130,22)]; [_webSearchAskButton setFrame:NSMakeRect(395,306,150,22)];
    [_webSearchProviderPopup setFrame:NSMakeRect(190,263,200,26)]; [_webSearchAPIKeyLabel setFrame:NSMakeRect(20,232,160,20)]; [_webSearchAPIKeyField setFrame:NSMakeRect(190,228,360,24)];
    [_pharosEnabledButton setFrame:NSMakeRect(190,143,390,22)]; [_researchPreferencesStatusLabel setFrame:NSMakeRect(24,53,560,30)];
    NSTextField *search=[[[NSTextField alloc] initWithFrame:NSMakeRect(20,307,160,20)] autorelease]; [search setEditable:NO]; [search setBordered:NO]; [search setDrawsBackground:NO]; [search setAlignment:NSRightTextAlignment]; [search setStringValue:@"Search the web:"]; [view addSubview:search];
    NSTextField *binary=[[[NSTextField alloc] initWithFrame:NSMakeRect(24,173,562,20)] autorelease]; [binary setEditable:NO]; [binary setBordered:NO]; [binary setDrawsBackground:NO]; [binary setFont:[NSFont boldSystemFontOfSize:13.0]]; [binary setStringValue:@"Binary Analysis"]; [view addSubview:binary];
    NSTextField *note=[[[NSTextField alloc] initWithFrame:NSMakeRect(190,96,390,43)] autorelease]; [note setEditable:NO]; [note setBordered:NO]; [note setDrawsBackground:NO]; [note setFont:[NSFont systemFontOfSize:11.0]]; [note setTextColor:PCW34NoteColour()]; [note setStringValue:@"Pantheon can ask for kernel-extension decompilation. Each request goes out as a package for you to run on the Mac with Pharos, and comes back as evidence."]; [view addSubview:note];
    NSBox *line=[[[NSBox alloc] initWithFrame:NSMakeRect(24,194,562,1)] autorelease]; [line setBoxType:NSBoxSeparator]; [view addSubview:line];
}

- (void)w34CopyRemoteValue:(id)sender
{
    NSInteger tag=[sender tag]; NSString *value=(tag==1 ? [_remoteObserverAddressField stringValue] : (tag==2 ? [_remoteObserverAccessCodeField stringValue] : [_ngrokRemoteURLField stringValue]));
    if ([value length]==0U) return;
    NSPasteboard *pasteboard=[NSPasteboard generalPasteboard]; [pasteboard declareTypes:[NSArray arrayWithObject:NSStringPboardType] owner:nil]; [pasteboard setString:value forType:NSStringPboardType];
}

- (void)w34OpenRemoteAddress:(id)sender
{
    NSString *value=([sender tag]==1 ? [_remoteObserverAddressField stringValue] : [_ngrokRemoteURLField stringValue]);
    if (!PCPreferencesValidProviderURL(value)) { [_remoteObserverStatusLabel setStringValue:@"The viewer address is not available."]; return; }
    if (![[NSWorkspace sharedWorkspace] openURL:[NSURL URLWithString:value]]) [_remoteObserverStatusLabel setStringValue:@"The viewer address could not be opened."];
}

- (void)w34LayoutRemoteView:(NSView *)view
{
    for (NSView *sub in [view subviews]) {
        if (![sub isKindOfClass:[NSTextField class]]) continue;
        NSTextField *field=(NSTextField *)sub; NSString *label=[field stringValue]; CGFloat y=-1.0;
        if ([label isEqual:@"Remote Web Access"]) { [field setStringValue:@"This Network"]; [field setFrame:NSMakeRect(24,520,562,22)]; continue; }
        if ([label hasPrefix:@"Pantheon's observer:"]) { [field setStringValue:@"Anyone on your network with the password can direct Pantheon and cause changes, commands and provider costs. Use only on a trusted private network; never forward this port."]; [field setDrawsBackground:YES]; [field setBackgroundColor:[NSColor colorWithCalibratedRed:1.0 green:244.0/255.0 blue:194.0/255.0 alpha:1.0]]; [field setFrame:NSMakeRect(190,433,390,47)]; continue; }
        if ([label isEqual:@"Local address:"]) y=410; else if ([label isEqual:@"Pantheon password:"]) { y=375; [field setStringValue:@"Password (both):"]; }
        else if ([label isEqual:@"ngrok authtoken:"]) y=250; else if ([label isEqual:@"ngrok URL:"]) { y=215; [field setStringValue:@"Reserved URL:"]; }
        else if ([label isEqual:@"Connected address:"]) y=180;
        if (y>=0) { [field setFrame:NSMakeRect(20,y,160,22)]; [field setAlignment:NSRightTextAlignment]; [field setFont:[NSFont systemFontOfSize:13.0]]; }
        else if ([label hasPrefix:@"Paste your ngrok"]) [field setFrame:NSMakeRect(190,101,390,32)];
    }
    [_remoteObserverEnabledButton setFrame:NSMakeRect(190,485,390,22)]; [_remoteObserverAddressField setFrame:NSMakeRect(190,406,390,24)];
    [_remoteObserverAccessCodeField setFrame:NSMakeRect(190,371,260,24)]; [_ngrokRemoteAccessEnabledButton setFrame:NSMakeRect(190,285,390,22)];
    [_ngrokAuthtokenField setFrame:NSMakeRect(190,246,390,24)]; [_ngrokRequestedURLField setFrame:NSMakeRect(190,211,390,24)]; [_ngrokRemoteURLField setFrame:NSMakeRect(190,176,390,24)];
    [_remoteObserverExportEnabledButton setFrame:NSMakeRect(190,140,250,22)];
    [_remoteObserverAddressField setFrame:NSMakeRect(190,406,240,24)]; [_ngrokRemoteURLField setFrame:NSMakeRect(190,176,240,24)]; [_remoteObserverAccessCodeField setFrame:NSMakeRect(190,371,210,24)];
    CGFloat copyY[3]={405,370,175}; CGFloat copyX[3]={430,405,430}; NSUInteger copyIndex;
    for (copyIndex=0U;copyIndex<3U;copyIndex++) { NSButton *copy=[[[NSButton alloc] initWithFrame:NSMakeRect(copyX[copyIndex],copyY[copyIndex],75,26)] autorelease]; [copy setTitle:@"Copy"]; [copy setBezelStyle:NSRoundedBezelStyle]; [copy setTag:(NSInteger)copyIndex+1]; [copy setTarget:self]; [copy setAction:@selector(w34CopyRemoteValue:)]; [view addSubview:copy]; }
    for (copyIndex=0U;copyIndex<2U;copyIndex++) { NSButton *open=[[[NSButton alloc] initWithFrame:NSMakeRect(505,copyIndex==0U?405:175,75,26)] autorelease]; [open setTitle:@"Open"]; [open setBezelStyle:NSRoundedBezelStyle]; [open setTag:(copyIndex==0U?1:3)]; [open setTarget:self]; [open setAction:@selector(w34OpenRemoteAddress:)]; [view addSubview:open]; }
    NSTextField *heading=[[[NSTextField alloc] initWithFrame:NSMakeRect(24,320,562,22)] autorelease]; [heading setEditable:NO]; [heading setBordered:NO]; [heading setDrawsBackground:NO]; [heading setFont:[NSFont boldSystemFontOfSize:13.0]]; [heading setStringValue:@"Internet (ngrok)"]; [view addSubview:heading];
    NSBox *line=[[[NSBox alloc] initWithFrame:NSMakeRect(24,345,562,1)] autorelease]; [line setBoxType:NSBoxSeparator]; [view addSubview:line];
}

- (NSArray *)toolbarAllowedItemIdentifiers:(NSToolbar *)toolbar { (void)toolbar; return [NSArray arrayWithObjects:@"ai",@"research",@"remote",NSToolbarFlexibleSpaceItemIdentifier,nil]; }
- (NSArray *)toolbarDefaultItemIdentifiers:(NSToolbar *)toolbar { (void)toolbar; return [NSArray arrayWithObjects:NSToolbarFlexibleSpaceItemIdentifier,@"ai",@"research",@"remote",NSToolbarFlexibleSpaceItemIdentifier,nil]; }
- (NSArray *)toolbarSelectableItemIdentifiers:(NSToolbar *)toolbar { (void)toolbar; return [NSArray arrayWithObjects:@"ai",@"research",@"remote",nil]; }
- (NSToolbarItem *)toolbar:(NSToolbar *)toolbar itemForItemIdentifier:(NSString *)identifier willBeInsertedIntoToolbar:(BOOL)flag
{
    (void)toolbar; (void)flag;
    NSToolbarItem *item=[[[NSToolbarItem alloc] initWithItemIdentifier:identifier] autorelease];
    NSString *label=([identifier isEqual:@"ai"] ? @"AI" : ([identifier isEqual:@"research"] ? @"Research" : @"Remote"));
    NSString *imageName=([identifier isEqual:@"ai"] ? @"PreferencesAI" : ([identifier isEqual:@"research"] ? @"PreferencesResearch" : @"PreferencesRemote"));
    [item setLabel:label]; [item setPaletteLabel:label]; [item setImage:[PCProjectNavigatorCell iconNamed:imageName size:32]]; [item setTarget:self]; [item setAction:@selector(w34SelectPane:)]; return item;
}
- (void)w34SelectPane:(id)sender { [self w34SelectPaneIdentifier:[sender itemIdentifier]]; }
- (void)w34SelectPaneIdentifier:(NSString *)identifier
{
    NSInteger index=[_preferencesTabView indexOfTabViewItemWithIdentifier:identifier];
    if (index==NSNotFound) return;
    [_preferencesTabView selectTabViewItemAtIndex:index]; [[[self window] toolbar] setSelectedItemIdentifier:identifier];
    [[self window] setTitle:([identifier isEqual:@"ai"] ? @"AI" : ([identifier isEqual:@"research"] ? @"Research" : @"Remote"))];
    [[NSUserDefaults standardUserDefaults] setObject:identifier forKey:@"PantheonCode.LastPreferencesPane"];
    NSRect frame=[[self window] frame]; CGFloat desired=([identifier isEqual:@"research"] ? 520.0 : 640.0); frame.origin.y+=frame.size.height-desired; frame.size.height=desired;
    [[self window] setFrame:frame display:YES animate:NO];
}

- (void)loadSelectedPricing:(id)sender
{
    NSDictionary *all, *price; NSString *key; (void)sender;
    key=[PCResourceLedger pricingKeyForURL:[NSURL URLWithString:[_baseURLField stringValue]] model:[_modelComboBox stringValue]];
    all=[[NSUserDefaults standardUserDefaults] objectForKey:PCResourcePricingDefaultsKey];
    price=([all isKindOfClass:[NSDictionary class]] && key!=nil ? [all objectForKey:key] : nil);
    if (![price isKindOfClass:[NSDictionary class]]) price=nil;
    [_priceCurrencyField setStringValue:([[price objectForKey:@"currency"] isKindOfClass:[NSString class]]?[price objectForKey:@"currency"]:@"")];
    [_priceInputField setStringValue:([[price objectForKey:@"input_per_million"] isKindOfClass:[NSString class]]?[price objectForKey:@"input_per_million"]:@"")];
    [_priceOutputField setStringValue:([[price objectForKey:@"output_per_million"] isKindOfClass:[NSString class]]?[price objectForKey:@"output_per_million"]:@"")];
}

- (BOOL)savePricing:(id)sender
{
    NSCharacterSet *trim=[NSCharacterSet whitespaceAndNewlineCharacterSet]; (void)sender;
    NSString *url=[[_baseURLField stringValue] stringByTrimmingCharactersInSet:trim], *model=[[_modelComboBox stringValue] stringByTrimmingCharactersInSet:trim];
    NSString *currency=[[[_priceCurrencyField stringValue] stringByTrimmingCharactersInSet:trim] uppercaseString];
    NSString *input=[[_priceInputField stringValue] stringByTrimmingCharactersInSet:trim], *output=[[_priceOutputField stringValue] stringByTrimmingCharactersInSet:trim];
    NSString *key=[PCResourceLedger pricingKeyForURL:[NSURL URLWithString:url] model:model];
    NSDictionary *old=[[NSUserDefaults standardUserDefaults] objectForKey:PCResourcePricingDefaultsKey];
    if (key==nil || ([currency length] && ![PCResourceLedger validPricingCurrency:currency input:@"0" output:@"0"]) || ([input length] && ![PCResourceLedger validPricingCurrency:@"USD" input:input output:@"0"]) || ([output length] && ![PCResourceLedger validPricingCurrency:@"USD" input:@"0" output:output])) {
        [self setStatus:@"Enter a three-letter currency and nonnegative prices, or leave them blank."]; NSBeep(); return NO;
    }
    { NSMutableDictionary *all=([old isKindOfClass:[NSDictionary class]] ? [NSMutableDictionary dictionaryWithDictionary:old] : [NSMutableDictionary dictionary]);
      if (![currency length] && ![input length] && ![output length]) [all removeObjectForKey:key];
      else { NSMutableDictionary *entry=[NSMutableDictionary dictionary]; if ([currency length]) [entry setObject:currency forKey:@"currency"]; if ([input length]) [entry setObject:input forKey:@"input_per_million"]; if ([output length]) [entry setObject:output forKey:@"output_per_million"]; [all setObject:entry forKey:key]; }
      [[NSUserDefaults standardUserDefaults] setObject:all forKey:PCResourcePricingDefaultsKey]; }
    if (![[NSUserDefaults standardUserDefaults] synchronize]) { NSString *message=@"Pricing changed for this process, but persistence was not confirmed. Earlier attempt prices remain unchanged. Check storage and try again."; [self setStatus:message]; return NO; }
    [_priceCurrencyField setStringValue:currency];
    return YES;
}

- (NSView *)constructResearchViewWithFrame:(NSRect)frame
{
    NSView *view = [[[NSView alloc] initWithFrame:frame] autorelease];

    NSTextField *heading = [[[NSTextField alloc]
        initWithFrame:NSMakeRect(24.0, 336.0, 562.0, 22.0)] autorelease];
    [heading setEditable:NO]; [heading setBordered:NO];
    [heading setDrawsBackground:NO]; [heading setSelectable:NO];
    [heading setFont:[NSFont boldSystemFontOfSize:13.0]];
    [heading setStringValue:@"External Research and Binary Lab Resources"];
    [view addSubview:heading];

    NSTextField *intro = [[[NSTextField alloc]
        initWithFrame:NSMakeRect(24.0, 292.0, 562.0, 38.0)] autorelease];
    [intro setEditable:NO]; [intro setBordered:NO];
    [intro setDrawsBackground:NO]; [intro setSelectable:NO];
    [intro setFont:[NSFont systemFontOfSize:11.0]]; [intro setTextColor:PCW34NoteColour()];
    [intro setStringValue:
        @"Pantheon Code either has full configured web search or no web search. "
         "There is no Wikipedia, DDG or other reduced fallback."];
    [view addSubview:intro];

    NSTextField *searchHeading = [[[NSTextField alloc]
        initWithFrame:NSMakeRect(24.0, 260.0, 180.0, 20.0)] autorelease];
    [searchHeading setEditable:NO]; [searchHeading setBordered:NO];
    [searchHeading setDrawsBackground:NO]; [searchHeading setSelectable:NO];
    [searchHeading setFont:[NSFont boldSystemFontOfSize:11.0]];
    [searchHeading setStringValue:@"Web Search"];
    [view addSubview:searchHeading];

    _webSearchNoButton = [[NSButton alloc] initWithFrame:NSMakeRect(36.0, 232.0, 90.0, 22.0)];
    [_webSearchNoButton setButtonType:NSRadioButton]; [_webSearchNoButton setTitle:@"Off"];
    [_webSearchNoButton setTarget:self]; [_webSearchNoButton setAction:@selector(webSearchModeChanged:)];
    [view addSubview:_webSearchNoButton];

    _webSearchYesButton = [[NSButton alloc] initWithFrame:NSMakeRect(126.0, 232.0, 140.0, 22.0)];
    [_webSearchYesButton setButtonType:NSRadioButton]; [_webSearchYesButton setTitle:@"Automatically"];
    [_webSearchYesButton setTarget:self]; [_webSearchYesButton setAction:@selector(webSearchModeChanged:)];
    [view addSubview:_webSearchYesButton];

    _webSearchAskButton = [[NSButton alloc] initWithFrame:NSMakeRect(276.0, 232.0, 140.0, 22.0)];
    [_webSearchAskButton setButtonType:NSRadioButton]; [_webSearchAskButton setTitle:@"Ask each time"];
    [_webSearchAskButton setTarget:self]; [_webSearchAskButton setAction:@selector(webSearchModeChanged:)];
    [view addSubview:_webSearchAskButton];

    NSTextField *providerLabel = [[[NSTextField alloc]
        initWithFrame:NSMakeRect(20.0, 200.0, 160.0, 20.0)] autorelease];
    [providerLabel setEditable:NO]; [providerLabel setBordered:NO]; [providerLabel setDrawsBackground:NO];
    [providerLabel setAlignment:NSRightTextAlignment]; [providerLabel setStringValue:@"Search Provider:"];
    [view addSubview:providerLabel];

    _webSearchProviderPopup = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(188.0, 196.0, 200.0, 26.0) pullsDown:NO];
    [_webSearchProviderPopup addItemsWithTitles:[NSArray arrayWithObjects:
        PCWebSearchProviderBrave, PCWebSearchProviderExa, PCWebSearchProviderLinkup, PCWebSearchProviderTavily, nil]];
    [_webSearchProviderPopup setTarget:self]; [_webSearchProviderPopup setAction:@selector(webSearchProviderChanged:)];
    [view addSubview:_webSearchProviderPopup];

    _webSearchAPIKeyLabel = [[NSTextField alloc] initWithFrame:NSMakeRect(20.0, 164.0, 160.0, 20.0)];
    [_webSearchAPIKeyLabel setEditable:NO]; [_webSearchAPIKeyLabel setBordered:NO]; [_webSearchAPIKeyLabel setDrawsBackground:NO];
    [_webSearchAPIKeyLabel setAlignment:NSRightTextAlignment]; [_webSearchAPIKeyLabel setStringValue:@"API Key:"];
    [view addSubview:_webSearchAPIKeyLabel];

    _webSearchAPIKeyField = [[NSSecureTextField alloc] initWithFrame:NSMakeRect(188.0, 160.0, 376.0, 24.0)];
    [_webSearchAPIKeyField setTarget:self]; [_webSearchAPIKeyField setAction:@selector(w34SaveResearchKey:)]; [_webSearchAPIKeyField setDelegate:self];
    [[NSNotificationCenter defaultCenter] addObserver:self selector:@selector(researchAPIKeyTextDidChange:)
        name:NSControlTextDidChangeNotification object:_webSearchAPIKeyField];
    [view addSubview:_webSearchAPIKeyField];

    NSTextField *keyNote = [[[NSTextField alloc]
        initWithFrame:NSMakeRect(36.0, 126.0, 528.0, 30.0)] autorelease];
    [keyNote setEditable:NO]; [keyNote setBordered:NO]; [keyNote setDrawsBackground:NO];
    [keyNote setSelectable:NO]; [keyNote setFont:[NSFont systemFontOfSize:11.0]]; [keyNote setTextColor:PCW34NoteColour()];
    [keyNote setStringValue:@"The selected provider's key is stored in the user's Keychain. Pantheon Code never falls back to another provider, Wikipedia or DuckDuckGo."];
    [view addSubview:keyNote];

    _pharosEnabledButton = [[NSButton alloc] initWithFrame:NSMakeRect(24.0,80.0,540.0,22.0)];
    [_pharosEnabledButton setButtonType:NSSwitchButton]; [_pharosEnabledButton setTitle:@"Use the Pharos decompiler (runs on another Mac)"];
    [_pharosEnabledButton setTarget:self]; [_pharosEnabledButton setAction:@selector(researchPreferenceChanged:)]; [view addSubview:_pharosEnabledButton];

    _saveResearchButton = [[NSButton alloc] initWithFrame:NSMakeRect(486.0, 20.0, 100.0, 30.0)];
    [_saveResearchButton setBezelStyle:NSRoundedBezelStyle]; [_saveResearchButton setTitle:@"Save"];
    [_saveResearchButton setTarget:self]; [_saveResearchButton setAction:@selector(saveResearchPreferences:)];
    [_saveResearchButton setEnabled:NO]; [_saveResearchButton setHidden:YES]; [view addSubview:_saveResearchButton];

    _researchPreferencesStatusLabel = [[NSTextField alloc]
        initWithFrame:NSMakeRect(24.0, 18.0, 448.0, 30.0)];
    [_researchPreferencesStatusLabel setEditable:NO]; [_researchPreferencesStatusLabel setBordered:NO];
    [_researchPreferencesStatusLabel setDrawsBackground:NO]; [_researchPreferencesStatusLabel setSelectable:YES];
    [_researchPreferencesStatusLabel setFont:[NSFont systemFontOfSize:11.0]]; [_researchPreferencesStatusLabel setTextColor:PCW34NoteColour()];
    [view addSubview:_researchPreferencesStatusLabel];

    NSTextField *footer=[[[NSTextField alloc] initWithFrame:NSMakeRect(24.0,3.0,560.0,18.0)] autorelease];
    [footer setEditable:NO]; [footer setBordered:NO]; [footer setDrawsBackground:NO]; [footer setFont:[NSFont systemFontOfSize:11.0]]; [footer setTextColor:PCW34NoteColour()];
    [footer setStringValue:@"Changes apply from Pantheon's next step, including in a task that is running."]; [view addSubview:footer];
    return view;
}

- (NSView *)constructRemoteObserverViewWithFrame:(NSRect)frame
{
    NSView *view = [[[NSView alloc] initWithFrame:frame] autorelease];

    NSTextField *heading = [[[NSTextField alloc]
        initWithFrame:NSMakeRect(24.0, 346.0, 562.0, 22.0)] autorelease];
    [heading setEditable:NO]; [heading setBordered:NO];
    [heading setDrawsBackground:NO]; [heading setSelectable:NO];
    [heading setFont:[NSFont boldSystemFontOfSize:13.0]];
    [heading setStringValue:@"Remote Web Access"];
    [view addSubview:heading];

    NSTextField *intro = [[[NSTextField alloc]
        initWithFrame:NSMakeRect(24.0, 316.0, 562.0, 30.0)] autorelease];
    [intro setEditable:NO]; [intro setBordered:NO];
    [intro setDrawsBackground:NO]; [intro setSelectable:NO];
    [intro setFont:[NSFont systemFontOfSize:11.0]]; [intro setTextColor:PCW34NoteColour()];
    [intro setStringValue:
        @"Pantheon's observer: control from this network asks for the password once per browser. Internet access uses your ngrok account and the same password, and is view-only."];
    [view addSubview:intro];

    _remoteObserverEnabledButton = [[NSButton alloc]
        initWithFrame:NSMakeRect(36.0, 282.0, 360.0, 22.0)];
    [_remoteObserverEnabledButton setButtonType:NSSwitchButton];
    [_remoteObserverEnabledButton setTitle:@"Allow control from this network"];
    [_remoteObserverEnabledButton setTarget:self];
    [_remoteObserverEnabledButton setAction:@selector(remoteObserverPreferenceChanged:)];
    [view addSubview:_remoteObserverEnabledButton];

    _remoteObserverExportEnabledButton = [[NSButton alloc]
        initWithFrame:NSMakeRect(404.0, 282.0, 186.0, 22.0)];
    [_remoteObserverExportEnabledButton setButtonType:NSSwitchButton];
    [_remoteObserverExportEnabledButton setTitle:@"Allow web exports"];
    [_remoteObserverExportEnabledButton setTarget:self];
    [_remoteObserverExportEnabledButton setAction:@selector(remoteObserverPreferenceChanged:)];
    [view addSubview:_remoteObserverExportEnabledButton];

    NSTextField *addressLabel = [[[NSTextField alloc]
        initWithFrame:NSMakeRect(36.0, 250.0, 110.0, 22.0)] autorelease];
    [addressLabel setEditable:NO]; [addressLabel setBordered:NO];
    [addressLabel setDrawsBackground:NO]; [addressLabel setSelectable:NO];
    [addressLabel setStringValue:@"Local address:"];
    [view addSubview:addressLabel];

    _remoteObserverAddressField = [[NSTextField alloc]
        initWithFrame:NSMakeRect(146.0, 246.0, 420.0, 24.0)];
    [_remoteObserverAddressField setEditable:NO];
    [_remoteObserverAddressField setSelectable:YES];
    [view addSubview:_remoteObserverAddressField];

    NSTextField *codeLabel = [[[NSTextField alloc]
        initWithFrame:NSMakeRect(36.0, 216.0, 110.0, 22.0)] autorelease];
    [codeLabel setEditable:NO]; [codeLabel setBordered:NO];
    [codeLabel setDrawsBackground:NO]; [codeLabel setSelectable:NO];
    [codeLabel setStringValue:@"Pantheon password:"];
    [view addSubview:codeLabel];

    _remoteObserverAccessCodeField = [[NSSecureTextField alloc]
        initWithFrame:NSMakeRect(146.0, 212.0, 260.0, 24.0)];
    [_remoteObserverAccessCodeField setEditable:YES];
    [_remoteObserverAccessCodeField setSelectable:YES];
    [_remoteObserverAccessCodeField setDelegate:self];
    [_remoteObserverAccessCodeField setTarget:self];
    [_remoteObserverAccessCodeField setAction:@selector(remoteObserverPreferenceChanged:)];
    [view addSubview:_remoteObserverAccessCodeField];

    _ngrokRemoteAccessEnabledButton = [[NSButton alloc]
        initWithFrame:NSMakeRect(36.0, 176.0, 390.0, 22.0)];
    [_ngrokRemoteAccessEnabledButton setButtonType:NSSwitchButton];
    [_ngrokRemoteAccessEnabledButton setTitle:@"Allow read-only viewing over the Internet"];
    [_ngrokRemoteAccessEnabledButton setTarget:self];
    [_ngrokRemoteAccessEnabledButton setAction:@selector(remoteObserverPreferenceChanged:)];
    [view addSubview:_ngrokRemoteAccessEnabledButton];

    NSTextField *tokenLabel = [[[NSTextField alloc]
        initWithFrame:NSMakeRect(36.0, 144.0, 110.0, 22.0)] autorelease];
    [tokenLabel setEditable:NO]; [tokenLabel setBordered:NO];
    [tokenLabel setDrawsBackground:NO]; [tokenLabel setSelectable:NO];
    [tokenLabel setStringValue:@"ngrok authtoken:"];
    [view addSubview:tokenLabel];

    _ngrokAuthtokenField = [[NSSecureTextField alloc]
        initWithFrame:NSMakeRect(146.0, 140.0, 420.0, 24.0)];
    [_ngrokAuthtokenField setEditable:YES];
    [_ngrokAuthtokenField setSelectable:YES];
    [_ngrokAuthtokenField setDelegate:self];
    [_ngrokAuthtokenField setTarget:self];
    [_ngrokAuthtokenField setAction:@selector(remoteObserverPreferenceChanged:)];
    [view addSubview:_ngrokAuthtokenField];

    NSTextField *requestedURLLabel = [[[NSTextField alloc]
        initWithFrame:NSMakeRect(36.0, 110.0, 110.0, 22.0)] autorelease];
    [requestedURLLabel setEditable:NO]; [requestedURLLabel setBordered:NO];
    [requestedURLLabel setDrawsBackground:NO]; [requestedURLLabel setSelectable:NO];
    [requestedURLLabel setStringValue:@"ngrok URL:"];
    [view addSubview:requestedURLLabel];

    _ngrokRequestedURLField = [[NSTextField alloc]
        initWithFrame:NSMakeRect(146.0, 106.0, 420.0, 24.0)];
    [_ngrokRequestedURLField setEditable:YES];
    [_ngrokRequestedURLField setSelectable:YES];
    [_ngrokRequestedURLField setDelegate:self];
    [_ngrokRequestedURLField setTarget:self];
    [_ngrokRequestedURLField setAction:@selector(remoteObserverPreferenceChanged:)];
    [view addSubview:_ngrokRequestedURLField];

    NSTextField *remoteLabel = [[[NSTextField alloc]
        initWithFrame:NSMakeRect(36.0, 80.0, 110.0, 22.0)] autorelease];
    [remoteLabel setEditable:NO]; [remoteLabel setBordered:NO];
    [remoteLabel setDrawsBackground:NO]; [remoteLabel setSelectable:NO];
    [remoteLabel setStringValue:@"Connected address:"];
    [view addSubview:remoteLabel];

    _ngrokRemoteURLField = [[NSTextField alloc]
        initWithFrame:NSMakeRect(146.0, 76.0, 420.0, 24.0)];
    [_ngrokRemoteURLField setEditable:NO];
    [_ngrokRemoteURLField setSelectable:YES];
    [view addSubview:_ngrokRemoteURLField];

    NSTextField *note = [[[NSTextField alloc]
        initWithFrame:NSMakeRect(36.0, 46.0, 530.0, 28.0)] autorelease];
    [note setEditable:NO]; [note setBordered:NO];
    [note setDrawsBackground:NO]; [note setSelectable:NO];
    [note setFont:[NSFont systemFontOfSize:11.0]]; [note setTextColor:PCW34NoteColour()];
    [note setStringValue:
        @"Paste your ngrok HTTPS URL above, or leave it blank for automatic allocation. The authtoken remains Keychain-only."];
    [view addSubview:note];

    _saveRemoteObserverButton = [[NSButton alloc]
        initWithFrame:NSMakeRect(486.0, 20.0, 100.0, 30.0)];
    [_saveRemoteObserverButton setBezelStyle:NSRoundedBezelStyle];
    [_saveRemoteObserverButton setTitle:@"Apply"];
    [_saveRemoteObserverButton setTarget:self];
    [_saveRemoteObserverButton setAction:@selector(saveRemoteObserverPreferences:)];
    [_saveRemoteObserverButton setEnabled:NO];
    [view addSubview:_saveRemoteObserverButton];

    _remoteObserverStatusLabel = [[NSTextField alloc]
        initWithFrame:NSMakeRect(24.0, 4.0, 448.0, 38.0)];
    [_remoteObserverStatusLabel setEditable:NO];
    [_remoteObserverStatusLabel setBordered:NO];
    [_remoteObserverStatusLabel setDrawsBackground:NO];
    [_remoteObserverStatusLabel setSelectable:YES];
    [_remoteObserverStatusLabel setFont:[NSFont systemFontOfSize:11.0]]; [_remoteObserverStatusLabel setTextColor:PCW34NoteColour()];
    [view addSubview:_remoteObserverStatusLabel];

    return view;
}

- (void)clearCustomModelCatalogue
{
    PCPreferencesSetSessionValue(self, @"catalogue", nil);
}

- (void)clearDiscoveryContext
{
    PCPreferencesSetSessionValue(self, @"operation", nil);
}

- (void)preferencesWindowWillClose:(NSNotification *)notification
{
    (void)notification;
    [_activeModelDiscovery cancel]; [_activeModelDiscovery release]; _activeModelDiscovery=nil;
    [self clearDiscoveryContext]; [self clearCustomModelCatalogue];
    PCPreferencesSetSessionValue(self, @"savedConnection", nil);
    [_refreshModelsButton setEnabled:YES]; [_testConnectionButton setEnabled:YES]; [_providerPopup setEnabled:YES]; [_saveAIButton setEnabled:YES];
}

- (void)showPreferences:(id)sender
{
    if (![[self window] isVisible]) {
        [self loadAIPreferences];
        [self loadSelectedPricing:nil];
        [self loadResearchPreferences];
        [self loadRemoteObserverPreferences];
        [[self window] center];
    }
    [self showWindow:sender];
    [[self window] makeKeyAndOrderFront:sender];
}

- (void)loadAIPreferences
{
    [_effortSelectionIdentity release]; _effortSelectionIdentity=nil;
    NSString *provider = [PCAIProviderRegistry selectedProvider];
    [_modelFilterField setStringValue:@""];
    [_providerPopup selectItemWithTitle:provider];
    if ([_providerPopup selectedItem] == nil) {
        provider = PCAIProviderOpenAI;
        [_providerPopup selectItemWithTitle:provider];
    }

    [self loadProviderFieldsForProvider:provider];

    BOOL responses = [PCAIProviderRegistry usesResponsesAPI];
    [_chatCompletionsButton setState:(responses ? NSOffState : NSOnState)];
    [_responsesButton setState:(responses ? NSOnState : NSOffState)];
    if (_apiKeyReadFailed) { PCPreferencesSetSessionValue(self, @"savedConnection", nil); return; }
    PCPreferencesSetSessionValue(self, @"savedConnection", [NSArray arrayWithObjects:provider, PCNormalizedConnectionBaseURL([_baseURLField stringValue]), (responses ? PCAIProtocolResponses : PCAIProtocolChatCompletions), [_apiKeyField stringValue], [self enteredWorkspaceID], nil]);
    [self updateSavePresentation];

    if ([provider isEqualToString:PCAIProviderCustom]) {
        [self setStatus:@"Custom accepts an OpenAI-protocol Internet or LAN endpoint. API Key may be blank when the endpoint does not require authentication. Protocol choice is always manual."];
    }
    else {
        [self setStatus:[NSString stringWithFormat:
            @"%@ is a Base URL preset only. Responses API and Chat Completions remain manual choices; Pantheon Code never switches protocol automatically.",
            provider]];
    }
}

- (void)updateSavePresentation
{
    NSArray *saved=PCPreferencesSessionValue(self, @"savedConnection");
    if ([saved count]!=5U) return;
    NSString *protocol=([_responsesButton state]==NSOnState ? PCAIProtocolResponses : PCAIProtocolChatCompletions);
    BOOL changed=!PCConnectionStringEqual([saved objectAtIndex:0], [self selectedProviderFromPopup]) || !PCConnectionStringEqual([saved objectAtIndex:1], PCNormalizedConnectionBaseURL([_baseURLField stringValue])) || !PCConnectionStringEqual([saved objectAtIndex:2], protocol) || !PCConnectionStringEqual([saved objectAtIndex:3], [[_apiKeyField stringValue] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]]) || !PCConnectionStringEqual([saved objectAtIndex:4], [self enteredWorkspaceID]);
    [_saveAIButton setTitle:(changed ? @"Save and Relaunch" : @"Save")];
    if (changed) [self setStatus:@"Pantheon Code relaunches to apply this; your workspace reopens and no task starts."];
    else if ([[_statusLabel stringValue] isEqual:@"Pantheon Code relaunches to apply this; your workspace reopens and no task starts."]) [self setStatus:@""];
}

/* Blank unless the selected provider accepts a workspace ID. */
- (NSString *)enteredWorkspaceID
{
    if (![PCAIProviderRegistry providerAcceptsWorkspaceID:[self selectedProviderFromPopup]]) return @"";
    return [PCAIProviderRegistry normalizedWorkspaceID:[_workspaceIDField stringValue]];
}

- (NSString *)selectedProviderFromPopup
{
    NSMenuItem *item = [_providerPopup selectedItem];
    if (item == nil || [[item title] length] == 0)
        return PCAIProviderCustom;
    return [item title];
}

- (void)loadProviderFieldsForProvider:(NSString *)provider
{
    NSDictionary *config = [PCAIProviderRegistry configurationForProvider:provider];
    NSString *baseURL = [config objectForKey:@"baseURL"];
    NSString *model = [PCAIProviderRegistry selectedModelForProvider:provider];
    NSString *service = [PCAIProviderRegistry keychainServiceForProvider:provider];
    NSError *keyError = nil;
    NSString *key = [PCKeychain secretForService:service error:&keyError];
    _apiKeyReadFailed = (keyError != nil);   /* Rev5 closure S5 (W1-08-003): a blank field after a failed read is not "no key" */
    if (keyError != nil)
        [self setStatus:[keyError localizedDescription]];   /* D18-03: shown, and the save path refuses to proceed */
    BOOL custom = [provider isEqualToString:PCAIProviderCustom];

    [_baseURLField setStringValue:(baseURL != nil ? baseURL : @"")];
    [_baseURLField setEditable:custom];
    [_baseURLField setBordered:custom];
    [_baseURLField setDrawsBackground:custom];
    [_baseURLField setSelectable:YES];
    [_apiKeyField setStringValue:(key != nil ? key : @"")];
    BOOL workspace = [PCAIProviderRegistry providerAcceptsWorkspaceID:provider];
    [_workspaceIDField setStringValue:[PCAIProviderRegistry workspaceIDForProvider:provider]];
    [_workspaceIDLabel setHidden:!workspace]; [_workspaceIDField setHidden:!workspace];
    [self populateModelComboBoxForProvider:provider preservingValue:model];
}

- (void)populateModelComboBoxForProvider:(NSString *)provider preservingValue:(NSString *)value
{
    [self populateModelComboBoxForProvider:provider preservingValue:value preserveBlank:NO];
}

- (void)populateModelComboBoxForProvider:(NSString *)provider preservingValue:(NSString *)value preserveBlank:(BOOL)preserveBlank
{
    NSString *preserved = value;
    if (preserved == nil) preserved = [_modelComboBox stringValue];
    if (preserved == nil) preserved = @"";

    NSString *filter = [[_modelFilterField stringValue]
        stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (filter == nil) filter = @"";

    [_modelComboBox removeAllItems];

    NSArray *models;
    NSDictionary *catalogue=PCPreferencesSessionValue(self, @"catalogue");
    if ([provider isEqualToString:PCAIProviderCustom] && catalogue!=nil &&
        [[catalogue objectForKey:@"baseURL"] isEqual:PCNormalizedConnectionBaseURL([_baseURLField stringValue])] &&
        [[catalogue objectForKey:@"apiKey"] isEqual:[[_apiKeyField stringValue] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]]]) models=[catalogue objectForKey:@"models"];
    else {
        if ([provider isEqualToString:PCAIProviderCustom]) [self clearCustomModelCatalogue];
        models=[PCAIProviderRegistry availableModelsForProvider:provider];
    }
    NSEnumerator *enumerator = [models objectEnumerator];
    id item = nil;
    while ((item = [enumerator nextObject]) != nil) {
        if (![item isKindOfClass:[NSString class]] ||
            [(NSString *)item length] == 0)
            continue;
        if ([filter length] > 0 &&
            [(NSString *)item rangeOfString:filter options:NSCaseInsensitiveSearch].location == NSNotFound)
            continue;
        [_modelComboBox addItemWithObjectValue:item];
    }

    /* A filter changes only the visible catalogue. It never changes the
     * selected/model text and never rewrites the provider's model identity. */
    if ([preserved length] > 0 && ![models containsObject:preserved]) {
        if ([filter length] == 0 ||
            [preserved rangeOfString:filter options:NSCaseInsensitiveSearch].location != NSNotFound)
            [_modelComboBox insertItemWithObjectValue:preserved atIndex:0];
    }

    if ([preserved length] > 0 || preserveBlank)
        [_modelComboBox setStringValue:preserved];
    else if ([_modelComboBox numberOfItems] > 0)
        [_modelComboBox selectItemAtIndex:0];
    else
        [_modelComboBox setStringValue:@""];
    [self refreshEffortForCurrentModel];
}

- (void)refreshEffortForCurrentModel
{
    NSString *model=[[_modelComboBox stringValue] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    NSString *provider=[self selectedProviderFromPopup];
    NSArray *identity=[NSArray arrayWithObjects:provider,model,nil];
    if ([_effortSelectionIdentity isEqual:identity]) return;
    [_effortSelectionIdentity release]; _effortSelectionIdentity=[identity copy];
    NSString *effort=[PCAIProviderRegistry reasoningEffortForProvider:provider model:model];
    [_effortPopup selectItemAtIndex:effort==nil ? 0 : [_effortPopup indexOfItemWithRepresentedObject:effort]];
    NSNumber *limit=[NSNumber numberWithUnsignedInteger:[PCAIProviderRegistry contextLimitTokensForProvider:provider model:model]];
    NSInteger index=[_contextLimitPopup indexOfItemWithRepresentedObject:limit]; [_contextLimitPopup selectItemAtIndex:(index>=0 ? index : 0)];
}

- (void)modelChanged:(id)sender
{
    [self refreshEffortForCurrentModel];
    [self loadSelectedPricing:nil];
    NSString *model = [[_modelComboBox stringValue]
        stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if ([model length] > 0)
        [self setStatus:[NSString stringWithFormat:@"Model selected: %@. Click Save to apply it.", model]];
}

- (void)modelFilterChanged:(id)sender
{
    (void)sender;
    NSString *provider = [self selectedProviderFromPopup];
    NSString *preserved = [_modelComboBox stringValue];
    [self populateModelComboBoxForProvider:provider preservingValue:preserved preserveBlank:YES];
}

- (void)refreshModels:(id)sender
{
    if (_activeModelDiscovery != nil && ![_activeModelDiscovery isFinished]) {
        [self setStatus:@"A model refresh is already in progress."];
        NSBeep();
        return;
    }

    NSString *provider = [self selectedProviderFromPopup];
    NSString *baseURL = [[_baseURLField stringValue]
        stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    NSString *apiKey = [[_apiKeyField stringValue]
        stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];

    if (!PCPreferencesValidProviderURL(baseURL)) {
        [self setStatus:@"Enter a valid OpenAI-protocol Base URL before refreshing models."];
        NSBeep();
        return;
    }

    [_refreshModelsButton setEnabled:NO];
    [_testConnectionButton setEnabled:NO];
    [_providerPopup setEnabled:NO];
    [_saveAIButton setEnabled:NO];
    [self setStatus:[NSString stringWithFormat:@"Refreshing the model list for %@…", provider]];

    [_activeModelDiscovery release];
    [self clearDiscoveryContext];
    PCPreferencesSetSessionValue(self, @"operation", [NSDictionary dictionaryWithObjectsAndKeys:provider, @"provider", PCNormalizedConnectionBaseURL(baseURL), @"baseURL", apiKey, @"apiKey", ([_responsesButton state]==NSOnState ? PCAIProtocolResponses : PCAIProtocolChatCompletions), @"protocol", [self enteredWorkspaceID], @"workspaceID", nil]);
    _activeModelDiscovery = [[PCModelDiscoveryOperation alloc]
        initWithBaseURL:baseURL apiKey:apiKey delegate:self];
    [_activeModelDiscovery setAdditionalHeaders:[PCAIProviderRegistry modelListHeadersForProvider:provider workspaceID:[self enteredWorkspaceID]]];
    [_modelDiscoveryQueue addOperation:_activeModelDiscovery];
}

- (void)providerChanged:(id)sender
{
    NSString *provider = [self selectedProviderFromPopup];
    [self clearCustomModelCatalogue];
    [_modelFilterField setStringValue:@""];
    [self loadProviderFieldsForProvider:provider];
    [self loadSelectedPricing:nil];

    if (_apiKeyReadFailed) return;
    if ([provider isEqualToString:PCAIProviderCustom]) {
        [self setStatus:@"Custom: enter any OpenAI-protocol Base URL and Model. The API Key may be left blank for a LAN/server endpoint that does not require authentication."];
    }
    else {
        [self setStatus:[NSString stringWithFormat:
            @"%@ preset loaded. Choose Responses API or Chat Completions explicitly; provider selection does not change the protocol.",
            provider]];
    }
    [self updateSavePresentation];
}

- (void)protocolChanged:(id)sender
{
    BOOL responses = (sender == _responsesButton);
    [_chatCompletionsButton setState:(responses ? NSOffState : NSOnState)];
    [_responsesButton setState:(responses ? NSOnState : NSOffState)];
    [self updateSavePresentation];
}

- (void)savePreferences:(id)sender
{
    if (_activeModelDiscovery != nil && ![_activeModelDiscovery isFinished]) {
        [self setStatus:@"Wait for the current model refresh or connection test to finish before saving AI settings."];
        NSBeep();
        return;
    }

    NSString *provider = [self selectedProviderFromPopup];
    NSString *baseURL = [[_baseURLField stringValue]
        stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    NSString *model = [[_modelComboBox stringValue]
        stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    NSString *apiKey = [[_apiKeyField stringValue]
        stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    NSString *protocol =
        ([_responsesButton state] == NSOnState
            ? PCAIProtocolResponses
            : PCAIProtocolChatCompletions);

    if (([_responsesButton state] == NSOnState) == ([_chatCompletionsButton state] == NSOnState)) {
        [self setStatus:@"Select an API protocol before saving."];
        NSBeep();
        return;
    }
    if ([baseURL length] == 0) {
        [self setStatus:@"Enter the OpenAI-protocol Base URL before saving."];
        NSBeep();
        return;
    }
    if (!PCPreferencesValidProviderURL(baseURL)) {
        [self setStatus:@"The Base URL is not valid. Include http:// or https:// and the API host."];
        NSBeep();
        return;
    }
    if ([model length] == 0) {
        [self setStatus:@"Enter the model identifier documented by the selected provider or local model server."];
        NSBeep();
        return;
    }

    NSCharacterSet *pricingTrim=[NSCharacterSet whitespaceAndNewlineCharacterSet];
    NSString *pricingCurrency=[[[_priceCurrencyField stringValue] stringByTrimmingCharactersInSet:pricingTrim] uppercaseString];
    NSString *pricingInput=[[_priceInputField stringValue] stringByTrimmingCharactersInSet:pricingTrim];
    NSString *pricingOutput=[[_priceOutputField stringValue] stringByTrimmingCharactersInSet:pricingTrim];
    if (([pricingCurrency length] && ![PCResourceLedger validPricingCurrency:pricingCurrency input:@"0" output:@"0"]) || ([pricingInput length] && ![PCResourceLedger validPricingCurrency:@"USD" input:pricingInput output:@"0"]) || ([pricingOutput length] && ![PCResourceLedger validPricingCurrency:@"USD" input:@"0" output:pricingOutput])) {
        [self setStatus:@"Enter a three-letter currency and nonnegative prices, or leave them blank."]; NSBeep(); return;
    }

    /*
     * lifecycle boundary: compare the complete connection identity
     * before changing defaults or Keychain. Model-only changes do not require
     * restart, but an existing conductor retains its constructed provider.
     * Endpoint/protocol/authentication changes require restart.
     */
    NSString *oldProvider = [PCAIProviderRegistry selectedProvider];
    NSString *oldProtocol = [PCAIProviderRegistry selectedProtocol];
    NSDictionary *oldConfiguration =
        [PCAIProviderRegistry configurationForProvider:oldProvider];
    NSString *oldBaseURL = [oldConfiguration objectForKey:@"baseURL"];
    NSString *oldService =
        [PCAIProviderRegistry keychainServiceForProvider:oldProvider];
    NSError *oldKeyError = nil;
    NSString *oldAPIKey = [PCKeychain secretForService:oldService error:&oldKeyError];
    if (oldKeyError != nil) {
        /* D18-03: an unreadable stored key is not "no key"; do not infer an identity change or overwrite it. */
        [self setStatus:[oldKeyError localizedDescription]];
        NSBeep();
        return;
    }

    BOOL connectionIdentityChanged =
        !PCConnectionStringEqual(oldProvider, provider) ||
        !PCConnectionStringEqual(PCNormalizedConnectionBaseURL(oldBaseURL),
                                 PCNormalizedConnectionBaseURL(baseURL)) ||
        !PCConnectionStringEqual(oldProtocol, protocol) ||
        !PCConnectionStringEqual(oldAPIKey, apiKey) ||
        !PCConnectionStringEqual([PCAIProviderRegistry workspaceIDForProvider:provider], [self enteredWorkspaceID]);

    if (connectionIdentityChanged) {
        NSInteger restartChoice = NSRunAlertPanel(
            @"AI connection settings changed.",
            @"These changes require Pantheon Code to restart before they can be used.",
            @"Restart Now",
            @"Cancel",
            nil);

        if (restartChoice != NSAlertDefaultReturn) {
            [self setStatus:@"Connection settings were not changed."];
            return;
        }

        PCAppDelegate *appDelegate = (PCAppDelegate *)[NSApp delegate];
        if (appDelegate != nil &&
            ![appDelegate prepareForConnectionSettingsRestart]) {
            [self setStatus:@"Connection settings were not changed."];
            return;
        }
    }

    NSString *service = [PCAIProviderRegistry keychainServiceForProvider:provider];
    NSError *error = nil;
    BOOL keyLeftUnreadable = NO;
    if ([apiKey length] == 0 && _apiKeyReadFailed) {
        /* Rev5 closure S5 (W1-08-003): the selected provider's stored key could not be read, so the blank field is not a request
         * to delete it; it is left exactly as it is. */
        keyLeftUnreadable = YES;
    }
    else if ([apiKey length] > 0) {
        if (![PCKeychain setSecret:apiKey forService:service error:&error]) {
            [self setStatus:[error localizedDescription]];
            NSBeep();
            return;
        }
    }
    else {
        /* Empty key means no Authorization header; supported for endpoints that permit it. */
        if (![PCKeychain deleteSecretForService:service error:&error]) {
            [self setStatus:[error localizedDescription]];
            NSBeep();
            return;
        }
    }

    if (![self savePricing:nil]) return;
    NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
    if ([provider isEqualToString:PCAIProviderCustom])
        [defaults setObject:baseURL forKey:PCAICustomBaseURLDefaultsKey];

    [self refreshEffortForCurrentModel];
    [PCAIProviderRegistry setReasoningEffort:[[_effortPopup selectedItem] representedObject] forProvider:provider model:model];
    [PCAIProviderRegistry setContextLimitTokens:[[[_contextLimitPopup selectedItem] representedObject] unsignedIntegerValue] forProvider:provider model:model];
    [PCAIProviderRegistry setWorkspaceID:[self enteredWorkspaceID] forProvider:provider];
    [PCAIProviderRegistry setSelectedModel:model forProvider:provider];
    [PCAIProviderRegistry setSelectedProtocol:protocol];
    [PCAIProviderRegistry setSelectedProvider:provider];

    if (![defaults synchronize]) {
        [self setStatus:(keyLeftUnreadable ? @"Current-process settings changed, but preferences could not be confirmed saved. The unreadable stored API key was left unchanged." : @"Current-process settings changed, but preferences could not be confirmed saved. Any accepted Keychain change remains applied.")];
        return;
    }

    if (connectionIdentityChanged) {
        PCAppDelegate *appDelegate = (PCAppDelegate *)[NSApp delegate];
        [appDelegate armConnectionSettingsRestartWorkspaceRestoration];
        [self setStatus:@"AI connection settings saved. Restarting Pantheon Code…"];
        if (appDelegate != nil)
            [appDelegate restartApplicationForConnectionSettingsChange];
        else
            [NSApp terminate:self];
        return;
    }

    [self setStatus:[NSString stringWithFormat:@"%@ saved. New connections use %@ and the saved model and reasoning settings; an existing investigation may retain its earlier settings.%@",
        provider,
        [PCAIProviderRegistry usesResponsesAPI] ? @"Responses API" : @"Chat Completions",
        (keyLeftUnreadable ? @" The stored API key could not be read and was left unchanged; enter a key to replace it." : @"")]];

    [[NSNotificationCenter defaultCenter]
        postNotificationName:PCPreferencesDidChangeNotification object:self];
}

- (void)testConnection:(id)sender
{
    if (_activeModelDiscovery != nil && ![_activeModelDiscovery isFinished]) {
        [self setStatus:@"A model refresh or connection test is already in progress."];
        NSBeep();
        return;
    }

    NSString *provider = [self selectedProviderFromPopup];
    NSString *baseURL = [[_baseURLField stringValue]
        stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    NSString *apiKey = [[_apiKeyField stringValue]
        stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    NSString *model = [[_modelComboBox stringValue]
        stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    NSString *protocol =
        ([_responsesButton state] == NSOnState
            ? PCAIProtocolResponses
            : PCAIProtocolChatCompletions);

    if (([_responsesButton state] == NSOnState) == ([_chatCompletionsButton state] == NSOnState)) {
        [self setStatus:@"Select an API protocol before testing."];
        NSBeep();
        return;
    }
    if (!PCPreferencesValidProviderURL(baseURL)) {
        [self setStatus:@"Enter a valid OpenAI-protocol Base URL before testing."];
        NSBeep();
        return;
    }
    if ([model length] == 0) {
        [self setStatus:@"Enter or select a model before testing this connection."];
        NSBeep();
        return;
    }

    [_testConnectionButton setEnabled:NO];
    [_refreshModelsButton setEnabled:NO];
    [_providerPopup setEnabled:NO];
    [_saveAIButton setEnabled:NO];

    NSString *protocolName =
        ([protocol isEqualToString:PCAIProtocolResponses]
            ? @"Responses API"
            : @"Chat Completions");
    [self setStatus:[NSString stringWithFormat:@"Testing %@ with %@…",
        provider, protocolName]];

    [_activeModelDiscovery release];
    [self clearDiscoveryContext];
    PCPreferencesSetSessionValue(self, @"operation", [NSDictionary dictionaryWithObjectsAndKeys:provider, @"provider", PCNormalizedConnectionBaseURL(baseURL), @"baseURL", apiKey, @"apiKey", model, @"model", protocol, @"protocol", [self enteredWorkspaceID], @"workspaceID", nil]);
    _activeModelDiscovery = [[PCModelDiscoveryOperation alloc]
        initForConnectionTestWithBaseURL:baseURL
                                  apiKey:apiKey
                                   model:model
                                protocol:protocol
                                delegate:self];
    [_activeModelDiscovery setAdditionalHeaders:[PCAIProviderRegistry requestHeadersForProvider:provider workspaceID:[self enteredWorkspaceID]]];
    [_modelDiscoveryQueue addOperation:_activeModelDiscovery];
}

- (void)modelDiscoveryOperationDidFinish:(PCModelDiscoveryOperation *)operation
{
    NSDictionary *result;
    int status;
    NSArray *models;
    NSString *error, *kind, *hintProtocol;
    BOOL contextMatches, connectionTest;
    NSDictionary *context=PCPreferencesSessionValue(self, @"operation");
    NSString *discoveryKey=[context objectForKey:@"apiKey"];
    if (operation != _activeModelDiscovery) return;
    contextMatches = ![operation isCancelled] && [[context objectForKey:@"provider"] isEqualToString:[self selectedProviderFromPopup]] &&
        [[context objectForKey:@"baseURL"] isEqualToString:PCNormalizedConnectionBaseURL([_baseURLField stringValue])] &&
        [discoveryKey isEqualToString:[[_apiKeyField stringValue] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]]] &&
        [[context objectForKey:@"workspaceID"] isEqualToString:[self enteredWorkspaceID]] &&
        ([context objectForKey:@"model"]==nil || (([_responsesButton state] == NSOnState) != ([_chatCompletionsButton state] == NSOnState) && [[context objectForKey:@"model"] isEqualToString:[[_modelComboBox stringValue] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]]] &&
        [[context objectForKey:@"protocol"] isEqualToString:([_responsesButton state]==NSOnState ? PCAIProtocolResponses : PCAIProtocolChatCompletions)]));
    result = [[[operation result] retain] autorelease];
    status = [[result objectForKey:@"status"] intValue];
    models = [result objectForKey:@"models"];
    error = [result objectForKey:@"error"];
    if ([error isKindOfClass:[NSString class]] && [discoveryKey length]>0U)
        error=[error stringByReplacingOccurrencesOfString:discoveryKey withString:@"[redacted]"];
    kind = [result objectForKey:@"kind"];
    hintProtocol = [[[context objectForKey:@"protocol"] copy] autorelease];
    connectionTest = [kind isEqualToString:@"connection_test"];

    [_testConnectionButton setEnabled:YES];
    [_refreshModelsButton setEnabled:YES];
    [_providerPopup setEnabled:YES];
    [_saveAIButton setEnabled:YES];
    [_activeModelDiscovery release]; _activeModelDiscovery=nil;
    [self clearDiscoveryContext];
    if (!contextMatches) {
        [self setStatus:@"The previous request's inputs changed or it was cancelled. Its result was discarded."];
        return;
    }

    if (connectionTest) {
        NSString *protocol = [result objectForKey:@"protocol"];
        NSString *model = [result objectForKey:@"model"];
        NSString *protocolName =
            ([protocol isEqualToString:PCAIProtocolResponses]
                ? @"Responses API"
                : @"Chat Completions");

        if (status >= 200 && status < 300 && error == nil &&
            [[result objectForKey:@"protocol_validated"] boolValue]) {
            [self setStatus:[NSString stringWithFormat:
                @"Connection succeeded. %@ completed a request with %@.",
                protocolName, (model != nil ? model : @"the selected model")]];
            return;
        }

        if (status == 401)
            [self setStatus:@"Connection reached the endpoint, but the API Key was rejected (401)."];
        else if (error != nil)
            [self setStatus:error];
        else if (status != 0)
            [self setStatus:[NSString stringWithFormat:
                @"%@ connection test failed (HTTP %d).", protocolName, status]];
        else
            [self setStatus:@"Connection test failed before an HTTP response was received."];
        if (PCResponsesFailureNeedsHint(hintProtocol,status,error))
            [self setStatus:[NSString stringWithFormat:@"%@\n%@",[_statusLabel stringValue],PCResponsesEndpointHint()]];
        return;
    }

    if (error != nil) {
        [self setStatus:error];
        if (PCResponsesFailureNeedsHint(hintProtocol,status,error))
            [self setStatus:[NSString stringWithFormat:@"%@\n%@",[_statusLabel stringValue],PCResponsesEndpointHint()]];
        return;
    }
    if (status >= 200 && status < 300) {
        if ([models count] > 0) {
            NSString *provider = [self selectedProviderFromPopup];
            NSString *currentModel = [[[_modelComboBox stringValue] copy] autorelease];
            if ([provider isEqualToString:PCAIProviderCustom]) {
                [self clearCustomModelCatalogue];
                PCPreferencesSetSessionValue(self, @"catalogue", [NSDictionary dictionaryWithObjectsAndKeys:models, @"models", PCNormalizedConnectionBaseURL([_baseURLField stringValue]), @"baseURL", [[_apiKeyField stringValue] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]], @"apiKey", nil]);
            } else [PCAIProviderRegistry setCachedModels:models forProvider:provider];
            [self populateModelComboBoxForProvider:provider preservingValue:currentModel preserveBlank:YES];
            if (![provider isEqualToString:PCAIProviderCustom] && ![[NSUserDefaults standardUserDefaults] synchronize]) {
                [self setStatus:@"Model refresh succeeded for this session, but the catalogue could not be confirmed saved to preferences. Save again after correcting storage."];
                return;
            }
            [self setStatus:[NSString stringWithFormat:
                @"Model refresh succeeded. Found %u model%@; choose one and click Save.",
                (unsigned int)[models count], ([models count] == 1 ? @"" : @"s")]];
        }
        else {
            [self setStatus:@"Model refresh succeeded. No model catalogue was returned; type the model identifier manually and click Save."];
        }
        return;
    }

    if (status == 401)
        [self setStatus:@"Model refresh reached the endpoint, but the API Key was rejected (401)."];
    else if (error != nil)
        [self setStatus:error];
    else if (status != 0)
        [self setStatus:[NSString stringWithFormat:@"Model refresh failed (HTTP %d).", status]];
    else
        [self setStatus:@"Model refresh failed before an HTTP response was received."];
    if (PCResponsesFailureNeedsHint(hintProtocol,status,error))
        [self setStatus:[NSString stringWithFormat:@"%@\n%@",[_statusLabel stringValue],PCResponsesEndpointHint()]];
}


- (void)loadResearchPreferences
{
    NSString *mode = [PCWebResearchManager searchMode];
    BOOL yes = [mode isEqualToString:PCWebSearchModeYes];
    BOOL ask = [mode isEqualToString:PCWebSearchModeAsk];
    [_webSearchNoButton setState:(!yes && !ask ? NSOnState : NSOffState)];
    [_webSearchYesButton setState:(yes ? NSOnState : NSOffState)];
    [_webSearchAskButton setState:(ask ? NSOnState : NSOffState)];
    NSString *provider = [PCWebResearchManager searchProvider];
    /* LT (Haiku W1-08-005): an unsupported stored provider read as nil: the popup kept Brave, the key field loaded nothing, and the
     * next Save (which falls back to Brave) deleted Brave's stored key.  Load the provider Save will write, so its key is shown. */
    if (![[PCWebResearchManager supportedSearchProviders] containsObject:provider]) provider = PCWebSearchProviderBrave;
    [_webSearchProviderPopup selectItemWithTitle:provider];
    [_webSearchAPIKeyLabel setStringValue:[NSString stringWithFormat:@"%@ API Key:", provider]];
    NSError *keyError=[self loadResearchKeyFieldForProvider:provider];
    [_pharosEnabledButton setState:([[NSUserDefaults standardUserDefaults] boolForKey:PCPharosEnabledDefaultsKey] ? NSOnState : NSOffState)];
    NSString *webStatus = (keyError!=nil ? [_researchPreferencesStatusLabel stringValue] :
        ([[_webSearchAPIKeyField stringValue] length] > 0U ? @"Full web search configured" : @"Full web search not configured"));
    [_researchPreferencesStatusLabel setStringValue:webStatus];
    [_saveResearchButton setEnabled:NO];
}

- (void)webSearchModeChanged:(id)sender
{
    [_webSearchNoButton setState:(sender == _webSearchNoButton ? NSOnState : NSOffState)];
    [_webSearchYesButton setState:(sender == _webSearchYesButton ? NSOnState : NSOffState)];
    [_webSearchAskButton setState:(sender == _webSearchAskButton ? NSOnState : NSOffState)];
    [self saveResearchPreferences:nil];
}


- (void)webSearchProviderChanged:(id)sender
{
    NSString *provider = [_webSearchProviderPopup titleOfSelectedItem];
    [_webSearchAPIKeyLabel setStringValue:[NSString stringWithFormat:@"%@ API Key:", provider]];
    NSError *keyError=[self loadResearchKeyFieldForProvider:provider];
    if (keyError!=nil) {
        [_saveResearchButton setEnabled:YES];
        [_researchPreferencesStatusLabel setStringValue:[[_researchPreferencesStatusLabel stringValue] stringByAppendingString:@" Unsaved Research preference changes."]];
    } else [self saveResearchPreferences:nil];
}

/* Rev5 closure S5 (W1-08-002): the search key is read with its error kept; a failed read leaves the field blank AND marked, so a
 * later save does not delete the stored key, and the failure is shown. */
- (NSError *)loadResearchKeyFieldForProvider:(NSString *)provider
{
    NSError *keyError = nil;
    NSString *key = [PCKeychain secretForService:[PCWebResearchManager keychainServiceForProvider:provider] error:&keyError];
    _researchKeyReadFailed = (keyError != nil);
    [_webSearchAPIKeyField setStringValue:([key isKindOfClass:[NSString class]] ? key : @"")];
    if (keyError != nil)
        [_researchPreferencesStatusLabel setStringValue:[NSString stringWithFormat:
            @"The stored %@ search key could not be read (%@); it is left unchanged unless you enter a new one.",
            provider, [keyError localizedDescription]]];
    return keyError;
}

- (void)researchPreferenceChanged:(id)sender
{
    (void)sender; [self saveResearchPreferences:nil];
}
- (void)w34SaveResearchKey:(id)sender
{
    (void)sender; [self saveResearchPreferences:nil];
    if (![_saveResearchButton isEnabled] && !_researchKeyReadFailed) [_researchPreferencesStatusLabel setStringValue:([[_webSearchAPIKeyField stringValue] length] ? @"Key saved in your Keychain" : @"Key removed from your Keychain")];
}
- (void)controlTextDidEndEditing:(NSNotification *)notification
{
    if ([notification object]==_webSearchAPIKeyField) [self w34SaveResearchKey:nil];
}

- (void)researchAPIKeyTextDidChange:(NSNotification *)notification
{
    [self markResearchPreferencesUnsaved];
}

- (void)markResearchPreferencesUnsaved
{
    [_saveResearchButton setEnabled:YES];
    [_researchPreferencesStatusLabel setStringValue:@"Unsaved Research preference changes."];
}

- (void)saveResearchPreferences:(id)sender
{
    NSString *mode = PCWebSearchModeNo;
    if ([_webSearchYesButton state] == NSOnState) mode = PCWebSearchModeYes;
    else if ([_webSearchAskButton state] == NSOnState) mode = PCWebSearchModeAsk;

    NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
    NSString *provider = [_webSearchProviderPopup titleOfSelectedItem];
    if (![[PCWebResearchManager supportedSearchProviders] containsObject:provider]) provider = PCWebSearchProviderBrave;
    [defaults setObject:mode forKey:PCWebSearchModeDefaultsKey];
    [defaults setObject:provider forKey:PCWebSearchProviderDefaultsKey];
    [defaults setBool:([_pharosEnabledButton state] == NSOnState) forKey:PCPharosEnabledDefaultsKey];
    BOOL defaultsSaved=[defaults synchronize];

    NSString *key = [[_webSearchAPIKeyField stringValue]
        stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    NSError *keyError = nil;
    BOOL keyOK = YES;
    NSString *keychainService = [PCWebResearchManager keychainServiceForProvider:provider];
    if ([key length] > 0)
        keyOK = [PCKeychain setSecret:key forService:keychainService error:&keyError];
    else if (!_researchKeyReadFailed)   /* Rev5 closure S5 (W1-08-002): an unreadable stored key is left unchanged */
        keyOK = [PCKeychain deleteSecretForService:keychainService error:&keyError];

    if (!defaultsSaved) {
        NSString *keyStatus=(!keyOK ? [NSString stringWithFormat:@"The %@ search key could not be updated: %@",provider,(keyError!=nil?[keyError localizedDescription]:@"Keychain error")] :
            ([key length]==0U && _researchKeyReadFailed ? @"The unreadable stored search key was left unchanged." : @"The Keychain change was applied."));
        [_saveResearchButton setEnabled:YES];
        [_researchPreferencesStatusLabel setStringValue:[NSString stringWithFormat:@"Current-process preferences changed, but persistence was not confirmed. %@",keyStatus]];
        return;
    }
    if (!keyOK) {
        [_saveResearchButton setEnabled:YES];
        [_researchPreferencesStatusLabel setStringValue:[NSString stringWithFormat:
            @"Preferences saved, but the %@ search key could not be updated: %@", provider,
            (keyError != nil ? [keyError localizedDescription] : @"Keychain error")]];
        return;
    }

    if ([key length] > 0U) _researchKeyReadFailed=NO;
    [_saveResearchButton setEnabled:NO];
    [_researchPreferencesStatusLabel setStringValue:
        ([PCWebResearchManager webToolsAvailable]
            ? @"Research preferences saved. Full web search is available."
            : @"Research preferences saved. Web search tools are not exposed unless full search is enabled and configured.")];
    if ([key length] == 0 && _researchKeyReadFailed)
        [_researchPreferencesStatusLabel setStringValue:[[_researchPreferencesStatusLabel stringValue] stringByAppendingString:
            @" The stored search key could not be read and was left unchanged."]];
    [[NSNotificationCenter defaultCenter]
        postNotificationName:PCPreferencesDidChangeNotification object:self];
}

/* D17-16: a Remote Observer that could not start is reported here, not only in the system log. */
- (void)remoteObserverStatusDidChange:(NSNotification *)notification
{
    NSDictionary *ngrokUpdate=[[notification userInfo] objectForKey:@"ngrok_update"];
    NSString *error = [[notification userInfo] objectForKey:@"error"];
    if ([ngrokUpdate isKindOfClass:[NSDictionary class]]) {
        if ([_ngrokRemoteAccessEnabledButton state]==NSOnState && [[NSUserDefaults standardUserDefaults] boolForKey:PCNgrokRemoteAccessEnabledDefaultsKey])
            [self applyNgrokConnectorPreferenceUpdate:ngrokUpdate];
        return;
    }
    if ([error isKindOfClass:[NSString class]] && [error length] > 0U &&
        [[[NSUserDefaults standardUserDefaults] stringForKey:PCNgrokRemoteURLDefaultsKey] length] == 0U)
        [_ngrokRemoteURLField setStringValue:@"Not connected yet"];
    if (_remoteObserverStatusLabel == nil)
        return;
    {
        NSString *current = [_remoteObserverStatusLabel stringValue];
        NSString *oldError = [[_remoteObserverRuntimeError retain] autorelease];
        NSString *suffix = ([oldError length] > 0U ? [NSString stringWithFormat:@" Remote Observer issue: %@", oldError] : nil);
        NSString *runtimeSuffix = ([oldError length] > 0U ? [NSString stringWithFormat:@" Runtime error: %@", oldError] : nil);
        BOOL partial = ([current rangeOfString:@"Requested preferences remain unsaved"].location != NSNotFound ||
                        [current rangeOfString:@"persistence was not confirmed"].location != NSNotFound);
        BOOL enabled = ([[NSUserDefaults standardUserDefaults] boolForKey:PCRemoteObserverEnabledDefaultsKey] ||
                        [[NSUserDefaults standardUserDefaults] boolForKey:PCNgrokRemoteAccessEnabledDefaultsKey]);
        if (partial && suffix != nil && [current hasSuffix:suffix]) current = [current substringToIndex:[current length] - [suffix length]];
        if (partial && runtimeSuffix != nil && [current hasSuffix:runtimeSuffix]) current = [current substringToIndex:[current length] - [runtimeSuffix length]];
        [_remoteObserverRuntimeError release];
        _remoteObserverRuntimeError = (([error isKindOfClass:[NSString class]] && [error length] > 0U) ? [error copy] : nil);
        if (_remoteObserverRuntimeError != nil) {
            NSString *failure = [NSString stringWithFormat:@"Remote Observer issue: %@", _remoteObserverRuntimeError];
            [_remoteObserverStatusLabel setStringValue:(partial ? [current stringByAppendingFormat:@" %@", failure] : failure)];
        } else {
            [_remoteObserverStatusLabel setStringValue:(partial ? current : (enabled ? @"On" : @"Off"))];
        }
    }
}

- (void)loadRemoteObserverPreferences
{
    NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
    BOOL enabled = [defaults boolForKey:PCRemoteObserverEnabledDefaultsKey];
    BOOL internetEnabled = [defaults boolForKey:PCNgrokRemoteAccessEnabledDefaultsKey];
    NSString *requestedURL = [defaults stringForKey:PCNgrokRequestedURLDefaultsKey];
    NSString *remoteURL = [defaults stringForKey:PCNgrokRemoteURLDefaultsKey];

    [_remoteObserverEnabledButton setState:(enabled ? NSOnState : NSOffState)];
    [_ngrokRemoteAccessEnabledButton setState:(internetEnabled ? NSOnState : NSOffState)];
    [_remoteObserverExportEnabledButton setState:
        ([defaults boolForKey:PCRemoteObserverExportEnabledDefaultsKey] ? NSOnState : NSOffState)];
    [_remoteObserverAddressField setStringValue:(enabled ? PCRemoteObserverAddressString() : @"")];
    [_remoteObserverAccessCodeField setStringValue:
        [PCPreferencesWindowController remoteObserverAccessCode]];
    {
        NSError *tokenError = nil;
        [_ngrokAuthtokenField setStringValue:[PCPreferencesWindowController ngrokAuthtokenWithError:&tokenError]];
        _ngrokAuthtokenReadFailed = (tokenError != nil);   /* Rev5 closure S5 (W1-08-001) */
    }
    [_ngrokRequestedURLField setStringValue:([requestedURL length] > 0U ? requestedURL : @"")];
    [_ngrokRemoteURLField setStringValue:([remoteURL length] > 0U ? remoteURL : @"Not connected yet")];
    [_saveRemoteObserverButton setEnabled:NO];
    [_remoteObserverStatusLabel setStringValue:((enabled || internetEnabled) ? @"On" : @"Off")];
    /* The controller exists before the main window and receives startup notifications.
     * Reopening Preferences must not overwrite a recorded failure with 'enabled'. */
    if ((enabled || internetEnabled) && [_remoteObserverRuntimeError length] > 0U)
        [_remoteObserverStatusLabel setStringValue:
            [NSString stringWithFormat:@"Remote Observer issue: %@", _remoteObserverRuntimeError]];
    else if (internetEnabled && [_ngrokRuntimeStatus length] > 0U)
        [_remoteObserverStatusLabel setStringValue:_ngrokRuntimeStatus];
}

- (void)remoteObserverPreferenceChanged:(id)sender
{
    /* D18-04: Internet (ngrok) access no longer switches on local-network
     * access; each transport follows its own explicit setting. */
    (void)sender;
    [_saveRemoteObserverButton setEnabled:YES];
    [_remoteObserverStatusLabel setStringValue:
        @"Unsaved Remote Web Access preference changes."];
}

- (void)controlTextDidChange:(NSNotification *)notification
{
    if ([notification object] == _modelComboBox) [self refreshEffortForCurrentModel];
    if ([notification object] == _modelComboBox || [notification object] == _baseURLField) [self loadSelectedPricing:nil];
    if ([notification object] == _baseURLField || [notification object] == _apiKeyField || [notification object] == _workspaceIDField) [self updateSavePresentation];
    if (([notification object] == _baseURLField || [notification object] == _apiKeyField) && PCPreferencesSessionValue(self, @"catalogue")!=nil)
        [self populateModelComboBoxForProvider:[self selectedProviderFromPopup] preservingValue:[_modelComboBox stringValue] preserveBlank:YES];
    if ([notification object] == _remoteObserverAccessCodeField ||
        [notification object] == _ngrokAuthtokenField ||
        [notification object] == _ngrokRequestedURLField)
        [self remoteObserverPreferenceChanged:[notification object]];
}

- (void)saveRemoteObserverPreferences:(id)sender
{
    (void)sender;
    BOOL internetEnabled = ([_ngrokRemoteAccessEnabledButton state] == NSOnState);
    BOOL lanEnabled = ([_remoteObserverEnabledButton state] == NSOnState);
    BOOL enabled = lanEnabled || internetEnabled;   /* the observer service exists for either transport */
    NSString *password = [[_remoteObserverAccessCodeField stringValue]
        stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    NSString *authtoken = [[_ngrokAuthtokenField stringValue]
        stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    NSString *requestedURL = PCNormalizedNgrokRequestedURL([_ngrokRequestedURLField stringValue]);

    if (enabled && ([password length] < 8U || [password length] > 64U)) {
        NSBeep();
        [_remoteObserverStatusLabel setStringValue:
            @"Choose a Pantheon Remote Observer password between 8 and 64 characters before enabling it."];
        return;
    }
    if (internetEnabled && [password length] < 12U) {
        NSBeep();
        [_remoteObserverStatusLabel setStringValue:
            @"Internet Remote Observer access requires a password of at least 12 characters."];
        return;
    }
    if (internetEnabled && [authtoken length] == 0U) {
        NSBeep();
        [_remoteObserverStatusLabel setStringValue:
            @"Paste your ngrok authtoken before enabling Internet Remote Observer access."];
        return;
    }
    if (internetEnabled && requestedURL == nil) {
        NSBeep();
        [_remoteObserverStatusLabel setStringValue:
            @"The ngrok URL is not valid. Paste an HTTPS origin such as https://example.ngrok-free.app, with no path, query, port or credentials."];
        return;
    }

    NSError *keychainError = nil;
    BOOL keychainOK = YES;
    if ([password length] > 0U &&
        ![PCKeychain setSecret:password forService:PCRemoteObserverAccessCodeKeychainService error:&keychainError]) {
        NSBeep();
        [_remoteObserverStatusLabel setStringValue:[NSString stringWithFormat:
            @"The Remote Observer password could not be stored in Keychain: %@",
            (keychainError != nil ? [keychainError localizedDescription] : @"Keychain error")]];
        return;
    }
    if ([authtoken length] > 0U)
        keychainOK = [PCKeychain setSecret:authtoken
                                forService:PCNgrokAuthtokenKeychainService
                                     error:&keychainError];
    else if (!_ngrokAuthtokenReadFailed)   /* Rev5 closure S5 (W1-08-001): a token that could not be read is left unchanged */
        keychainOK = [PCKeychain deleteSecretForService:PCNgrokAuthtokenKeychainService
                                                  error:&keychainError];
    if (!keychainOK) {
        NSString *status;
        NSBeep();
        if ([password length] > 0U) {
            [[NSNotificationCenter defaultCenter] postNotificationName:PCPreferencesDidChangeNotification object:self];
        }
        [_saveRemoteObserverButton setEnabled:YES];
        status = [NSString stringWithFormat:
            @"The ngrok authtoken could not be updated in Keychain: %@ %@Requested preferences remain unsaved.",
            (keychainError != nil ? [keychainError localizedDescription] : @"Keychain error."),
            ([password length] > 0U ? @"The password was stored and remains applied. " : @"")];
        if ([password length] > 0U && [_remoteObserverRuntimeError length] > 0U)
            status = [status stringByAppendingFormat:@" Runtime error: %@", _remoteObserverRuntimeError];
        [_remoteObserverStatusLabel setStringValue:status];
        return;
    }

    NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
    [defaults setBool:lanEnabled forKey:PCRemoteObserverEnabledDefaultsKey];   /* D18-04: LAN exposure only */
    [defaults setBool:internetEnabled forKey:PCNgrokRemoteAccessEnabledDefaultsKey];
    [defaults setBool:([_remoteObserverExportEnabledButton state] == NSOnState)
               forKey:PCRemoteObserverExportEnabledDefaultsKey];
    if ([requestedURL length] > 0U)
        [defaults setObject:requestedURL forKey:PCNgrokRequestedURLDefaultsKey];
    else
        [defaults removeObjectForKey:PCNgrokRequestedURLDefaultsKey];
    if (!internetEnabled)
        [defaults removeObjectForKey:PCNgrokRemoteURLDefaultsKey];
    if (![defaults synchronize]) {
        NSString *status;
        [[NSNotificationCenter defaultCenter] postNotificationName:PCPreferencesDidChangeNotification object:self];
        [_saveRemoteObserverButton setEnabled:YES];
        status=@"Current-process Remote Observer preferences changed, but persistence was not confirmed. Any accepted Keychain change remains applied. Save again after correcting storage.";
        if ([_remoteObserverRuntimeError length] > 0U) status=[status stringByAppendingFormat:@" Runtime error: %@",_remoteObserverRuntimeError];
        [_remoteObserverStatusLabel setStringValue:status];
        return;
    }

    [_remoteObserverEnabledButton setState:(lanEnabled ? NSOnState : NSOffState)];
    [_remoteObserverAddressField setStringValue:(lanEnabled ? PCRemoteObserverAddressString() : @"")];   /* 13 Dec (Astra F12) */
    /* A saved Internet-only configuration does not imply LAN exposure. */
    [_remoteObserverRuntimeError release];
    _remoteObserverRuntimeError = nil;
    [_ngrokRuntimeStatus release];
    _ngrokRuntimeStatus = nil;
    [_ngrokRequestedURLField setStringValue:([requestedURL length] > 0U ? requestedURL : @"")];
    if (!internetEnabled)
        [_ngrokRemoteURLField setStringValue:@"Not connected"];
    [_saveRemoteObserverButton setEnabled:NO];
    [_remoteObserverStatusLabel setStringValue:
        (internetEnabled
            ? @"On" : (enabled ? @"On" : @"Off"))];

    [[NSNotificationCenter defaultCenter]
        postNotificationName:PCPreferencesDidChangeNotification object:self];
}

- (void)applyNgrokConnectorPreferenceUpdate:(NSDictionary *)update
{
    if (![update isKindOfClass:[NSDictionary class]] || _ngrokRemoteURLField == nil ||
        [_ngrokRemoteAccessEnabledButton state]!=NSOnState ||
        ![[NSUserDefaults standardUserDefaults] boolForKey:PCNgrokRemoteAccessEnabledDefaultsKey]) return;
    NSString *url = [update objectForKey:@"url"];
    NSString *status = [update objectForKey:@"status"];
    NSString *error = [update objectForKey:@"error"];
    BOOL connected = [[update objectForKey:@"connected"] boolValue];
    [_ngrokRuntimeStatus release];
    if (connected)
        _ngrokRuntimeStatus = [@"Connected" copy];
    else if ([error isKindOfClass:[NSString class]] && [error length] > 0U)
        _ngrokRuntimeStatus = [[NSString stringWithFormat:@"%@ — %@",
            (status != nil ? status : @"ngrok unavailable"), error] copy];
    else
        _ngrokRuntimeStatus = ([status isKindOfClass:[NSString class]] ? [status copy] : nil);
    if (connected && [url isKindOfClass:[NSString class]] && [url length] > 0U)
        [_ngrokRemoteURLField setStringValue:url];
    else
        [_ngrokRemoteURLField setStringValue:@"Not connected"];
    if ([_ngrokRemoteAccessEnabledButton state] == NSOnState) {
        if (connected)
            [_remoteObserverStatusLabel setStringValue:@"Connected"];
        else if ([error isKindOfClass:[NSString class]] && [error length] > 0U)
            [_remoteObserverStatusLabel setStringValue:[NSString stringWithFormat:@"%@ — %@", (status != nil ? status : @"ngrok unavailable"), error]];
        else if ([status isKindOfClass:[NSString class]] && [status length] > 0U)
            [_remoteObserverStatusLabel setStringValue:status];
    }
}

- (void)setStatus:(NSString *)status
{
    [_statusLabel setStringValue:(status != nil ? status : @"")];
}

- (void)dealloc
{
    [[NSNotificationCenter defaultCenter] removeObserver:self];
    [_preferencesTabView release];
    [_providerPopup release];
    [_baseURLField release];
    [_apiKeyField release];
    [_workspaceIDLabel release]; [_workspaceIDField release];
    [_effortPopup release]; [_contextLimitPopup release]; [_effortSelectionIdentity release];
    [_modelComboBox release];
    [_priceCurrencyField release]; [_priceInputField release]; [_priceOutputField release];
    [_modelFilterField release];
    [_refreshModelsButton release];
    [_chatCompletionsButton release];
    [_responsesButton release];
    [_testConnectionButton release];
    [_saveAIButton release];
    [_activeModelDiscovery cancel];
    [_activeModelDiscovery release];
    [self clearDiscoveryContext];
    [self clearCustomModelCatalogue];
    PCPreferencesSetSessionValue(self, @"savedConnection", nil);
    [_modelDiscoveryQueue cancelAllOperations];
    [_modelDiscoveryQueue release];
    [_statusLabel release];

    [_pharosEnabledButton release];
    [_webSearchNoButton release];
    [_webSearchYesButton release];
    [_webSearchAskButton release];
    [_webSearchProviderPopup release];
    [_webSearchAPIKeyLabel release];
    [_webSearchAPIKeyField release];
    [_saveResearchButton release];
    [_researchPreferencesStatusLabel release];
    [_remoteObserverEnabledButton release];
    [_remoteObserverAddressField release];
    [_remoteObserverAccessCodeField release];
    [_ngrokRemoteAccessEnabledButton release];
    [_remoteObserverExportEnabledButton release];
    [_ngrokAuthtokenField release];
    [_ngrokRequestedURLField release];
    [_ngrokRemoteURLField release];
    [_saveRemoteObserverButton release];
    [_remoteObserverStatusLabel release];
    [_remoteObserverRuntimeError release];
    [_ngrokRuntimeStatus release];

    [super dealloc];
}

@end
