#import <Cocoa/Cocoa.h>

@class PCModelDiscoveryOperation;

@protocol PCModelDiscoveryOperationDelegate <NSObject>
- (void)modelDiscoveryOperationDidFinish:(PCModelDiscoveryOperation *)operation;
@end


@interface PCModelDiscoveryOperation : NSOperation
{
    NSString *_baseURL;
    NSString *_apiKey;
    NSString *_model;
    NSString *_protocol;
    NSString *_operationKind;
    NSDictionary *_additionalHeaders;
    id <PCModelDiscoveryOperationDelegate> _delegate;
    NSDictionary *_result;
}

/* GET <Base URL>/models. Used only by Refresh Models. */
- (id)initWithBaseURL:(NSString *)baseURL
               apiKey:(NSString *)apiKey
             delegate:(id <PCModelDiscoveryOperationDelegate>)delegate;

/*
 * POST one minimal generation request through exactly the selected protocol.
 * This intentionally does not enumerate or mutate the model catalogue.
 */
- (id)initForConnectionTestWithBaseURL:(NSString *)baseURL
                                apiKey:(NSString *)apiKey
                                 model:(NSString *)model
                              protocol:(NSString *)protocol
                              delegate:(id <PCModelDiscoveryOperationDelegate>)delegate;

/* Provider account headers (PCAIProviderRegistry); set before the operation is queued. */
- (void)setAdditionalHeaders:(NSDictionary *)headers;

- (NSDictionary *)result;

@end
