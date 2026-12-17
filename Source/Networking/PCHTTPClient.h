#import <Foundation/Foundation.h>

/* G5C16 amend-provenance §4.4.7 (rule WEB): the transport failure class of a request that returned nil, so the caller can
 * tell a host name that does not exist (RESOLVE_NONAME: getaddrinfo EAI_NONAME) from other network failures.
 * Callers attribute the name to the model or the remote server according to its origin.  PCHTTPFailureNone when a response was parsed. */
typedef enum {
    PCHTTPFailureNone = 0,
    PCHTTPFailureResolveNoName = 1,      /* getaddrinfo EAI_NONAME */
    PCHTTPFailureResolveTemporary = 2,   /* EAI_AGAIN, EAI_FAIL (and any other resolver failure) */
    PCHTTPFailureConnect = 3,
    PCHTTPFailureTLS = 4,
    PCHTTPFailureTimeout = 5,
    PCHTTPFailureIO = 6,
    PCHTTPFailureProtocol = 7,
    PCHTTPFailurePrivateAddress = 8,     /* Rev5 (F6-005/W1-22-007): every resolved address was non-public under the public-only rule */
    PCHTTPFailureCleartextCredential = 9, /* Rev5 closure S5: a credential over plain HTTP to a public address (refused, nothing sent) */
    PCHTTPFailureCancelled = 10
} PCHTTPFailure;

/* Rev5 (Haiku F6-005 / W1-22-007): the ONE non-public address rule (loopback, RFC1918, CGNAT, link-local, multicast, ULA, unspecified,
 * v4-mapped private).  PCWebResearchManager's pre-check and the connect-time enforcement below both use it. */
struct sockaddr;
BOOL PCHTTPSockaddrIsPrivate(const struct sockaddr *address);

NSString *PCHTTPFailureName(PCHTTPFailure failure);   /* "RESOLVE_NONAME", ..., "" for None */

/* Rev5 closure S5: the ONE HTTP/1.1 framing rule set, shared by PCHTTPClient and PCChatCompletionsTransport (which had a second,
 * more lenient copy of each).
 *  - PCHTTPFieldIsSafe (W1-22-017): a request-line or header field may not carry CR, LF or NUL (no request/header splitting).
 *  - PCHTTPDechunkedBody (F6-002/W1-22-003): a chunked body is complete only with its zero-length terminal chunk and every chunk's
 *    CRLF; a body that simply ends is truncated (nil + error), never a shorter success.
 *  - PCHTTPContentLengthOfHeaders (W1-22-004): -1 when the headers carry no Content-Length, -2 when it is malformed or two values
 *    conflict, otherwise the declared length.  A non-chunked body shorter than it is truncated.
 *  - PCHTTPHeaderNameIsCredential (F6-007/W1-01-001/W1-22-009): Authorization, Proxy-Authorization, X-Api-Key, Api-Key. */
BOOL PCHTTPFieldIsSafe(NSString *value);
NSData *PCHTTPDechunkedBody(NSData *chunkedData, NSString **errorMessage);
long long PCHTTPContentLengthOfHeaders(const unsigned char *headerBytes, unsigned int headerLength);
int PCHTTPFinalHeader(const unsigned char *bytes, unsigned int length, unsigned int *start, unsigned int *end, int *status, NSString **error);
int PCHTTPChunkedTransferEncoding(const unsigned char *headerBytes, unsigned int headerLength);
BOOL PCHTTPHeaderNameIsCredential(NSString *name);

BOOL PCHTTPWolfSSLErrorIsCertificateRejection(int wolfError);

@interface PCHTTPClient : NSObject
+ (BOOL)responseAppearsComplete:(NSData *)rawResponse;

/* Agent transport ownership: a Stop may wake only the request owned by that run. */
+ (void)setCurrentThreadRequestOwnerToken:(NSString *)ownerToken;
+ (void)cancelRequestForOwnerToken:(NSString *)ownerToken;
+ (void)retireCancelledRequestForOwnerToken:(NSString *)ownerToken;
/* Rev5 (F6-005/W1-22-007): while set on the calling thread, a connect uses only public addresses, checked on the very address
 * being connected (no second lookup can rebind it).  web_fetch sets it around each request. */
+ (void)setCurrentThreadRequiresPublicAddress:(BOOL)requiresPublic;
/* 13 Dec (owner): Development gives up sooner on a provider that does not answer.  While set on the calling thread, a
 * request waits at most this many seconds for its reply (PCHTTPClient's request deadline; the Chat Completions transport's
 * silence limit) instead of 300.  0 restores 300; values are kept within 1-300 s. */
+ (void)setCurrentThreadReplyLimitSeconds:(NSTimeInterval)seconds;
+ (NSTimeInterval)currentThreadReplyLimitSeconds;
/* Rev5 closure S5 (F6-007/W1-01-001/W1-22-009, authority A3 credentials): a request that is NOT TLS and carries a credential header
 * (PCHTTPHeaderNameIsCredential) connects only to loopback / private-network (LAN) addresses, checked on the address actually
 * connected.  A public host is refused with PCHTTPFailureCleartextCredential before any byte is sent: an API key never crosses the
 * Internet in cleartext.  Plain-HTTP LAN model servers are unchanged. */


+ (NSData *)getFromHost:(NSString *)host
                   port:(int)port
                   path:(NSString *)path
                headers:(NSDictionary *)headers
                 useTLS:(BOOL)useTLS
             statusCode:(int *)outStatusCode
                  error:(NSString **)errorMessage;


+ (NSData *)getFromHost:(NSString *)host
                   port:(int)port
                   path:(NSString *)path
                headers:(NSDictionary *)headers
                 useTLS:(BOOL)useTLS
             statusCode:(int *)outStatusCode
        responseHeaders:(NSDictionary **)outResponseHeaders
                  error:(NSString **)errorMessage
                failure:(PCHTTPFailure *)outFailure;

+ (NSData *)postToHost:(NSString *)host
                  port:(int)port
                  path:(NSString *)path
               headers:(NSDictionary *)headers
                  body:(NSData *)body
            statusCode:(int *)outStatusCode
                 error:(NSString **)errorMessage;

+ (NSData *)postToHost:(NSString *)host
                  port:(int)port
                  path:(NSString *)path
               headers:(NSDictionary *)headers
                  body:(NSData *)body
                useTLS:(BOOL)useTLS
            statusCode:(int *)outStatusCode
                 error:(NSString **)errorMessage;
+ (NSData *)postToHost:(NSString *)host port:(int)port path:(NSString *)path headers:(NSDictionary *)headers body:(NSData *)body useTLS:(BOOL)useTLS statusCode:(int *)outStatusCode error:(NSString **)errorMessage retryAfter:(NSString **)outRetryAfter failure:(PCHTTPFailure *)outFailure;

@end

/*
 * Pantheon-native ngrok reverse connector.
 *
 * This deliberately exposes only one local HTTP origin.  It is not a general
 * TCP proxy, LAN router or shell tunnel.  The implementation lives in the
 * existing PCHTTPClient compilation unit so the V3.5.3 Xcode target does not
 * require a project-membership mutation.
 */
extern NSString * const PCNgrokConnectorDidChangeNotification;

@interface PCNgrokConnector : NSObject
{
    NSString *_authtoken;
    NSString *_localHost;
    int _localPort;
    NSString *_requestedPublicURL;
    NSThread *_thread;
    BOOL _running;
    BOOL _connected;
    BOOL _stopRequested;
    int _transportSocketFD;
    NSString *_publicURL;
    NSString *_statusText;
    NSString *_lastError;
}

- (id)initWithAuthtoken:(NSString *)authtoken
              localHost:(NSString *)localHost
              localPort:(int)localPort
     requestedPublicURL:(NSString *)requestedPublicURL;
- (BOOL)start;
- (void)stop;
- (BOOL)isRunning;
- (BOOL)isConnected;
- (BOOL)matchesAuthtoken:(NSString *)authtoken
               localHost:(NSString *)localHost
               localPort:(int)localPort
      requestedPublicURL:(NSString *)requestedPublicURL;
- (NSString *)publicURL;
- (NSString *)statusText;
- (NSString *)lastError;

@end

