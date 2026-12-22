#import "PCModelDiscoveryOperation.h"
#import "PCAIProviderRegistry.h"
#import "../Networking/PCHTTPClient.h"
#import "../Conductor/PCConductorLiveProvider.h"
#import "../JSON/PCJSON.h"

static NSString * const PCModelOperationKindModels = @"models";
static NSString * const PCModelOperationKindConnectionTest = @"connection_test";

@interface PCModelDiscoveryOperation (Private)
- (NSArray *)modelIdentifiersFromParsedResponse:(id)parsedResponse;
- (NSString *)apiErrorMessageFromParsedResponse:(id)parsedResponse;
- (NSString *)protocolFailureForParsedResponse:(id)parsedResponse protocol:(NSString *)protocol;
- (void)deliverResultOnMainThread;
@end

@implementation PCModelDiscoveryOperation

- (id)initWithBaseURL:(NSString *)baseURL apiKey:(NSString *)apiKey delegate:(id <PCModelDiscoveryOperationDelegate>)delegate
{
    self = [super init];
    if (self != nil) {
        _baseURL = [baseURL copy];
        _apiKey = [apiKey copy];
        _model = nil;
        _protocol = nil;
        _operationKind = [PCModelOperationKindModels copy];
        _delegate = delegate;
        _result = nil;
    }
    return self;
}

- (id)initForConnectionTestWithBaseURL:(NSString *)baseURL
                                apiKey:(NSString *)apiKey
                                 model:(NSString *)model
                              protocol:(NSString *)protocol
                              delegate:(id <PCModelDiscoveryOperationDelegate>)delegate
{
    self = [super init];
    if (self != nil) {
        _baseURL = [baseURL copy];
        _apiKey = [apiKey copy];
        _model = [model copy];
        _protocol = [protocol copy];
        _operationKind = [PCModelOperationKindConnectionTest copy];
        _delegate = delegate;
        _result = nil;
    }
    return self;
}

- (NSDictionary *)result { return _result; }

- (void)setAdditionalHeaders:(NSDictionary *)headers
{
    NSDictionary *copy = [headers copy];
    [_additionalHeaders release];
    _additionalHeaders = copy;
}

- (void)main
{
    NSAutoreleasePool *pool = [[NSAutoreleasePool alloc] init];
    if ([self isCancelled]) { [pool release]; return; }

    NSURL *url = [NSURL URLWithString:_baseURL];
    NSString *host = [url host];
    NSNumber *portNumber = [url port];
    NSString *scheme = [[url scheme] lowercaseString];
    NSString *basePath = [url path];
    BOOL useTLS = ![scheme isEqualToString:@"http"];

    int port = (portNumber != nil
        ? [portNumber intValue]
        : (useTLS ? 443 : 80));

    if (basePath == nil) basePath = @"";
    while ([basePath hasSuffix:@"/"] && [basePath length] > 0)
        basePath = [basePath substringToIndex:[basePath length] - 1];

    NSMutableDictionary *result = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        PCAIProviderCustom, @"provider",
        (_operationKind != nil ? _operationKind : PCModelOperationKindModels), @"kind",
        [NSNumber numberWithInt:0], @"status", nil];

    if (_protocol != nil)
        [result setObject:_protocol forKey:@"protocol"];
    if (_model != nil)
        [result setObject:_model forKey:@"model"];

    if (host == nil || [host length] == 0 ||
        (![scheme isEqualToString:@"http"] && ![scheme isEqualToString:@"https"]) ||
        (portNumber != nil && ([portNumber longLongValue] < 1 || [portNumber longLongValue] > 65535)) ||
        ([_operationKind isEqualToString:PCModelOperationKindConnectionTest] &&
         ([[_model stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] length] == 0 ||
          (![_protocol isEqualToString:PCAIProtocolResponses] && ![_protocol isEqualToString:PCAIProtocolChatCompletions])))) {
        [result setObject:@"The Base URL or connection-test settings are invalid." forKey:@"error"];
        [_result release];
        _result = [result copy];
        if (![self isCancelled])
            [self performSelectorOnMainThread:@selector(deliverResultOnMainThread)
                                   withObject:nil
                                waitUntilDone:NO];
        [pool release];
        return;
    }

    NSMutableDictionary *headers = [NSMutableDictionary dictionary];
    if (_additionalHeaders != nil) [headers addEntriesFromDictionary:_additionalHeaders];
    NSString *trimmedKey = [_apiKey stringByTrimmingCharactersInSet:
        [NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (trimmedKey != nil && [trimmedKey length] > 0) {
        [headers setObject:[NSString stringWithFormat:@"Bearer %@", trimmedKey]
                    forKey:@"Authorization"];
    }

    int status = 0;
    NSString *networkError = nil;
    NSData *data = nil;

    if ([_operationKind isEqualToString:PCModelOperationKindConnectionTest]) {
        NSString *model = [_model stringByTrimmingCharactersInSet:
            [NSCharacterSet whitespaceAndNewlineCharacterSet]];
        NSString *requestPath = nil;
        NSDictionary *requestObject = nil;

        [headers setObject:@"application/json" forKey:@"Content-Type"];

        if ([_protocol isEqualToString:PCAIProtocolResponses]) {
            requestPath = [basePath stringByAppendingString:@"/responses"];
            requestObject = [NSDictionary dictionaryWithObjectsAndKeys:
                (model != nil ? model : @""), @"model",
                @"Reply with OK.", @"input",
                [NSNumber numberWithBool:NO], @"stream",
                nil];
        }
        else if ([_protocol isEqualToString:PCAIProtocolChatCompletions]) {
            requestPath = [basePath stringByAppendingString:@"/chat/completions"];
            NSDictionary *message = [NSDictionary dictionaryWithObjectsAndKeys:
                @"user", @"role",
                @"Reply with OK.", @"content",
                nil];
            requestObject = [NSDictionary dictionaryWithObjectsAndKeys:
                (model != nil ? model : @""), @"model",
                [NSArray arrayWithObject:message], @"messages",
                [NSNumber numberWithBool:NO], @"stream",
                nil];
        }
        else {
            [result setObject:@"Unsupported API protocol selected for connection test."
                       forKey:@"error"];
        }

        if (requestObject != nil) {
            if (![requestPath hasPrefix:@"/"])
                requestPath = [@"/" stringByAppendingString:requestPath];

            NSString *json = [PCJSON stringify:requestObject];
            if (json == nil) {
                [result setObject:@"Pantheon Code could not encode the connection-test request." forKey:@"error"];
            }
            else {
                NSData *body = [json dataUsingEncoding:NSUTF8StringEncoding];
                data = [PCHTTPClient postToHost:host
                                           port:port
                                           path:requestPath
                                        headers:headers
                                           body:body
                                         useTLS:useTLS
                                     statusCode:&status
                                          error:&networkError];
            }
        }
    }
    else {
        NSString *modelsPath = [basePath stringByAppendingString:@"/models"];
        if (![modelsPath hasPrefix:@"/"])
            modelsPath = [@"/" stringByAppendingString:modelsPath];

        data = [PCHTTPClient getFromHost:host
                                    port:port
                                    path:modelsPath
                                 headers:headers
                                  useTLS:useTLS
                              statusCode:&status
                                   error:&networkError];
    }

    [result setObject:[NSNumber numberWithInt:status] forKey:@"status"];

    if (data != nil) {
        NSString *parseError = nil;
        id parsed = [PCJSON parseJSONData:data error:&parseError];

        if ([_operationKind isEqualToString:PCModelOperationKindConnectionTest]) {
            NSString *apiError = [self apiErrorMessageFromParsedResponse:parsed];
            if (status >= 200 && status < 300) {
                if (parseError != nil) {
                    [result setObject:parseError forKey:@"error"];
                }
                else {
                    id providerError = [parsed isKindOfClass:[NSDictionary class]]
                        ? [parsed objectForKey:@"error"] : nil;
                    NSString *failure = nil;
                    if (providerError != nil && providerError != [NSNull null])
                        failure = (apiError != nil ? apiError : @"The provider returned an error without a message.");
                    else
                        failure = [self protocolFailureForParsedResponse:parsed protocol:_protocol];
                    if (failure != nil)
                        [result setObject:failure forKey:@"error"];
                    else
                        [result setObject:[NSNumber numberWithBool:YES] forKey:@"protocol_validated"];
                }
            }
            else if (apiError != nil) {
                [result setObject:apiError forKey:@"error"];
            }
            else if (parseError != nil) {
                [result setObject:parseError forKey:@"error"];
            }
        }
        else {
            id providerError = [parsed isKindOfClass:[NSDictionary class]] ? [parsed objectForKey:@"error"] : nil;
            if (parseError != nil) [result setObject:parseError forKey:@"error"];
            else if (providerError != nil && providerError != [NSNull null]) {
                NSString *message = [self apiErrorMessageFromParsedResponse:parsed];
                [result setObject:(message != nil ? message : @"The provider returned an error without a message.") forKey:@"error"];
            } else {
                NSArray *models = [self modelIdentifiersFromParsedResponse:parsed];
                if ([models count] > 0) [result setObject:models forKey:@"models"];
            }
        }
    }
    if (networkError != nil) [result setObject:networkError forKey:@"error"];

    [_result release];
    _result = [result copy];

    if (![self isCancelled]) {
        [self performSelectorOnMainThread:@selector(deliverResultOnMainThread)
                               withObject:nil
                            waitUntilDone:NO];
    }
    [pool release];
}

- (NSString *)apiErrorMessageFromParsedResponse:(id)parsedResponse
{
    if (![parsedResponse isKindOfClass:[NSDictionary class]])
        return nil;

    id error = [(NSDictionary *)parsedResponse objectForKey:@"error"];
    if ([error isKindOfClass:[NSString class]] && [(NSString *)error length] > 0)
        return error;

    if ([error isKindOfClass:[NSDictionary class]]) {
        id message = [(NSDictionary *)error objectForKey:@"message"];
        if ([message isKindOfClass:[NSString class]] && [(NSString *)message length] > 0)
            return message;
    }

    return nil;
}

- (NSString *)protocolFailureForParsedResponse:(id)parsedResponse protocol:(NSString *)protocol
{
    NSString *failure = nil;
    NSDictionary *decision;
    if (![protocol isEqualToString:PCAIProtocolResponses] && ![protocol isEqualToString:PCAIProtocolChatCompletions])
        return @"Unsupported API protocol selected for connection test.";
    decision = PCCLiveParseDecision(parsedResponse, [protocol isEqualToString:PCAIProtocolChatCompletions], YES, &failure);
    if (decision == nil) return (failure != nil ? failure : @"The endpoint returned an invalid protocol response.");
    return [decision objectForKey:@"technical_rejection"];
}

- (NSArray *)modelIdentifiersFromParsedResponse:(id)parsedResponse
{
    NSMutableArray *models = [NSMutableArray array];
    NSArray *candidateLists = nil;

    if ([parsedResponse isKindOfClass:[NSArray class]]) {
        candidateLists = [NSArray arrayWithObject:parsedResponse];
    }
    else if ([parsedResponse isKindOfClass:[NSDictionary class]]) {
        id dataList = [(NSDictionary *)parsedResponse objectForKey:@"data"];
        id modelsList = [(NSDictionary *)parsedResponse objectForKey:@"models"];
        if ([dataList isKindOfClass:[NSArray class]] && [modelsList isKindOfClass:[NSArray class]])
            candidateLists = [NSArray arrayWithObjects:dataList, modelsList, nil];
        else if ([dataList isKindOfClass:[NSArray class]])
            candidateLists = [NSArray arrayWithObject:dataList];
        else if ([modelsList isKindOfClass:[NSArray class]])
            candidateLists = [NSArray arrayWithObject:modelsList];
    }

    NSEnumerator *lists = [candidateLists objectEnumerator];
    NSArray *list = nil;
    while ((list = [lists nextObject]) != nil) {
        NSEnumerator *items = [list objectEnumerator];
        id item = nil;
        while ((item = [items nextObject]) != nil) {
            NSString *identifier = nil;
            if ([item isKindOfClass:[NSString class]]) identifier = item;
            else if ([item isKindOfClass:[NSDictionary class]]) {
                id value = [(NSDictionary *)item objectForKey:@"id"];
                if ([value isKindOfClass:[NSString class]]) identifier = value;
                if (identifier == nil) {
                    value = [(NSDictionary *)item objectForKey:@"name"];
                    if ([value isKindOfClass:[NSString class]]) identifier = value;
                }
            }
            if (identifier != nil && [identifier length] > 0 && ![models containsObject:identifier])
                [models addObject:identifier];
        }
    }
    return models;
}

- (void)deliverResultOnMainThread
{
    if (_delegate != nil && [_delegate respondsToSelector:@selector(modelDiscoveryOperationDidFinish:)])
        [_delegate modelDiscoveryOperationDidFinish:self];
}

- (void)dealloc
{
    [_baseURL release];
    [_apiKey release];
    [_model release];
    [_protocol release];
    [_operationKind release];
    [_additionalHeaders release];
    [_result release];
    [super dealloc];
}

@end
