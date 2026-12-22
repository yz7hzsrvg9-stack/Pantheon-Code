//
//  PCChatCompletionsTransport.h
//  Pantheon Code
//
//  Handles the HTTPS requests required by Pantheon Code using raw BSD sockets
//  plus wolfSSL (the target's native networking stack cannot negotiate the
//  TLS versions current endpoints require).
//
//  This is intentionally not a general-purpose HTTP client. It supports
//  complete JSON responses, authenticated and caller-header GET requests,
//  and OpenAI Chat Completions SSE streaming responses.
//
//  IMPORTANT: every request blocks its calling thread for DNS lookup,
//  TCP connection, TLS negotiation and response handling. Call these
//  methods only from a background thread.
//
//  Requests are serialized internally because the transport maintains one
//  active cancellable socket.
//

#import <Foundation/Foundation.h>
#import "PCHTTPClient.h"

@interface PCChatCompletionsTransport : NSObject
{
}

+ (NSData *)postJSONData:(NSData *)jsonData
                  toHost:(NSString *)host
                    port:(int)port
                    path:(NSString *)path
            bearerAPIKey:(NSString *)apiKey
              statusCode:(int *)outStatusCode
                   error:(NSString **)errorMessage;
+ (NSData *)postJSONData:(NSData *)jsonData toHost:(NSString *)host port:(int)port path:(NSString *)path bearerAPIKey:(NSString *)apiKey statusCode:(int *)outStatusCode error:(NSString **)errorMessage retryAfter:(NSString **)outRetryAfter;
+ (NSData *)postJSONData:(NSData *)jsonData toHost:(NSString *)host port:(int)port path:(NSString *)path bearerAPIKey:(NSString *)apiKey statusCode:(int *)outStatusCode error:(NSString **)errorMessage retryAfter:(NSString **)outRetryAfter failure:(PCHTTPFailure *)outFailure;
/* headers: extra request headers beside Authorization and Content-Type; nil or empty sends none. */
+ (NSData *)postJSONData:(NSData *)jsonData toHost:(NSString *)host port:(int)port path:(NSString *)path bearerAPIKey:(NSString *)apiKey headers:(NSDictionary *)headers statusCode:(int *)outStatusCode error:(NSString **)errorMessage retryAfter:(NSString **)outRetryAfter failure:(PCHTTPFailure *)outFailure;



// P16-14 / P16-04: the one validator for a non-streaming Chat Completions
// choice. Returns nil when the choice is a completed decision with valid
// tool-call identities; otherwise the protocol failure text.  Shared by every
// non-streaming adapter so the streaming and non-streaming representations
// accept and refuse the same decisions.
+ (NSString *)completedChoiceFailure:(NSDictionary *)choice
                           toolCalls:(id)toolCalls;

+ (void)setCurrentThreadRequestOwnerToken:(NSString *)ownerToken;
+ (void)cancelRequestForOwnerToken:(NSString *)ownerToken;
+ (void)retireCancelledRequestForOwnerToken:(NSString *)ownerToken;

@end
