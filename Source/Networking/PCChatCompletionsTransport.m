//
//  PCChatCompletionsTransport.m
//  Pantheon
//

#import "PCChatCompletionsTransport.h"
#import "../JSON/PCJSON.h"
#import "PCHTTPClient.h"

#define WOLFSSL_USE_OPTIONS_H
#include <wolfssl/options.h>
#include <wolfssl/ssl.h>

#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>
#include <netinet/in.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/time.h>
#include <sys/select.h>
#include <mach/mach_time.h>

typedef struct {
    int socketFD;
    WOLFSSL_CTX *context;
    WOLFSSL *ssl;
} GB1TLSConnection;

static int gb1ActiveSocketFD = -1;
/* P16-11: bounded silence on an open model stream (G5 timing to be confirmed on target). */
static const CFAbsoluteTime GB1StreamInactivityLimitSeconds = 300.0;
/* Rev5 closure S5 (F6-001/W1-22-001): the HTTP response safety limit PCHTTPClient already applies (16 MB), now applied to this
 * transport's own paths as well: the decoded streamed reply (text + tool-call fragments), one unterminated SSE event, and a
 * non-streaming response.  An error body is retained only as a diagnostic (4096 characters are shown), so 64 KB of it is kept. */
static const unsigned int GB1ResponseSafetyLimitBytes = 16U * 1024U * 1024U;
static const unsigned int GB1ErrorBodyRetainBytes = 64U * 1024U;
static volatile int gb1CancellationRequested = 0;
/* Audit RP-03: an absolute reply deadline (monotonic seconds; 0 = none) for a request whose thread carries a reply limit
 * below the stream inactivity limit, i.e. a Development task's first attempt (60 s).  The per-read inactivity clock restarts
 * on every byte, so a reply trickling in never met that limit.  Investigations set no limit and are unchanged.  Requests are
 * serialised by gb1RequestLock, so one value serves the request in flight. */
static NSTimeInterval gb1ReplyDeadline = 0.0;
static NSLock *gb1RequestLock = nil;
static NSLock *gb1CancellationLock = nil;
static NSString *gb1ActiveOwnerToken = nil;
static NSMutableSet *gb1CancelledOwnerTokens = nil;
static NSString * const GB1RequestOwnerThreadKey = @"Pantheon.PCChatCompletionsTransport.RequestOwner";

static NSTimeInterval GB1MonotonicSeconds(void)
{
    mach_timebase_info_data_t base;
    if (mach_timebase_info(&base)!=KERN_SUCCESS || base.denom==0) return [NSDate timeIntervalSinceReferenceDate];
    return ((NSTimeInterval)mach_absolute_time()*(NSTimeInterval)base.numer)/((NSTimeInterval)base.denom*1000000000.0);
}

static BOOL GB1Candidate(int fd, BOOL publish)
{
    NSString *token=[[[NSThread currentThread] threadDictionary] objectForKey:GB1RequestOwnerThreadKey]; BOOL cancelled=NO;
    [gb1CancellationLock lock];
    if (token!=nil && [gb1ActiveOwnerToken isEqual:token]) {
        cancelled=(gb1CancellationRequested!=0 || [gb1CancelledOwnerTokens containsObject:token]);
        if (publish && !cancelled) gb1ActiveSocketFD=fd;
        else if (!publish && gb1ActiveSocketFD==fd) gb1ActiveSocketFD=-1;
    }
    [gb1CancellationLock unlock]; return !cancelled;
}


static void GB1CloseSocketSafely(int socketFD)
{
    if (socketFD < 0) return;
    (void)GB1Candidate(socketFD,NO);
    close(socketFD);
}

static NSString *GB1CurrentRequestOwnerToken(void)
{
    return [[[[NSThread currentThread] threadDictionary]
        objectForKey:GB1RequestOwnerThreadKey] copy];
}

static BOOL GB1BeginOwnedRequest(NSString *ownerToken)
{
    BOOL cancelled;
    [gb1CancellationLock lock];
    @try {
        cancelled = (ownerToken != nil && [gb1CancelledOwnerTokens containsObject:ownerToken]);
        if (!cancelled) {
            [gb1ActiveOwnerToken release]; gb1ActiveOwnerToken=[ownerToken copy];
            gb1ActiveSocketFD=-1; gb1CancellationRequested=0;
        }
    } @finally { [gb1CancellationLock unlock]; }
    return !cancelled;
}

static BOOL GB1PublishActiveSocket(int socketFD)
{
    return GB1Candidate(socketFD,YES);
}

static void GB1EndOwnedRequest(NSString *ownerToken)
{
    [gb1CancellationLock lock];
    if ((ownerToken == nil && gb1ActiveOwnerToken == nil) ||
        [gb1ActiveOwnerToken isEqualToString:ownerToken]) {
        gb1ActiveSocketFD = -1;
        [gb1ActiveOwnerToken release];
        gb1ActiveOwnerToken = nil;
        if (ownerToken != nil)
            [gb1CancelledOwnerTokens removeObject:ownerToken];
        gb1CancellationRequested = 0;
    }
    [gb1CancellationLock unlock];
}

/*
 * Return one HTTP header value without attaching provider semantics to it.
 * Retry-After is an HTTP instruction, not a provider-specific extension.
 */
static NSString *GB1HTTPHeaderValue(NSString *headerString, NSString *name)
{
    if (headerString == nil || name == nil)
        return nil;

    NSArray *lines = [headerString componentsSeparatedByString:@"\r\n"];
    NSString *prefix = [NSString stringWithFormat:@"%@:", name];
    unsigned int i;

    for (i = 0; i < [lines count]; i++) {
        NSString *line = [lines objectAtIndex:i];

        if ([line length] < [prefix length])
            continue;

        if ([line compare:prefix
                  options:NSCaseInsensitiveSearch
                    range:NSMakeRange(0, [prefix length])] == NSOrderedSame) {
            NSString *value =
                [line substringFromIndex:[prefix length]];
            return [value stringByTrimmingCharactersInSet:
                [NSCharacterSet whitespaceAndNewlineCharacterSet]];
        }
    }

    return nil;
}

@interface PCChatCompletionsTransport (Private)

+ (int)connectedSocketForHost:(NSString *)host
                         port:(int)port
                        error:(NSString **)errorMessage;
+ (int)connectedSocketForHost:(NSString *)host port:(int)port error:(NSString **)errorMessage failure:(PCHTTPFailure *)failure;

+ (BOOL)openTLSConnection:(GB1TLSConnection *)connection
                 socketFD:(int)socketFD
                     host:(NSString *)host
                    error:(NSString **)errorMessage;
+ (BOOL)openTLSConnection:(GB1TLSConnection *)connection socketFD:(int)socketFD host:(NSString *)host error:(NSString **)errorMessage failure:(PCHTTPFailure *)failure;

+ (void)closeTLSConnection:(GB1TLSConnection *)connection;

+ (BOOL)writeAllData:(NSData *)data
       TLSConnection:(GB1TLSConnection *)connection
               error:(NSString **)errorMessage;

+ (int)readFromTLSConnection:(GB1TLSConnection *)connection
                      buffer:(unsigned char *)buffer
                      length:(int)length
                    cleanEOF:(BOOL *)cleanEOF
                       error:(NSString **)errorMessage;

+ (NSString *)wolfSSLErrorForOperation:(NSString *)operation
                                  ssl:(WOLFSSL *)ssl
                               result:(int)result;

+ (NSData *)buildHTTPRequestWithMethod:(NSString *)method
                                  path:(NSString *)path
                                  host:(NSString *)host
                          bearerAPIKey:(NSString *)apiKey
                               headers:(NSDictionary *)headers
                              jsonBody:(NSData *)jsonBody;

+ (NSData *)performUnlockedRequestWithMethod:(NSString *)method
                                    jsonData:(NSData *)jsonData
                                      toHost:(NSString *)host
                                        port:(int)port
                                        path:(NSString *)path
                                bearerAPIKey:(NSString *)apiKey
                                     headers:(NSDictionary *)headers
                                  statusCode:(int *)outStatusCode
                                       error:(NSString **)errorMessage retryAfter:(NSString **)outRetryAfter failure:(PCHTTPFailure *)outFailure;


+ (BOOL)parseHTTPResponse:(NSData *)rawResponse
               statusCode:(int *)outStatusCode
                     body:(NSData **)outBody
                    error:(NSString **)errorMessage;

+ (NSData *)dechunkBody:(NSData *)chunkedData
                  error:(NSString **)errorMessage;

+ (NSData *)performRequestWithMethod:(NSString *)method jsonData:(NSData *)jsonData toHost:(NSString *)host port:(int)port path:(NSString *)path bearerAPIKey:(NSString *)apiKey headers:(NSDictionary *)headers statusCode:(int *)outStatusCode error:(NSString **)errorMessage retryAfter:(NSString **)outRetryAfter failure:(PCHTTPFailure *)outFailure;
@end

@implementation PCChatCompletionsTransport

+ (void)initialize
{
    if (self == [PCChatCompletionsTransport class]) {
        if (gb1RequestLock == nil) {
            gb1RequestLock = [[NSLock alloc] init];
        }
        if (gb1CancellationLock == nil) {
            gb1CancellationLock = [[NSLock alloc] init];
        }
        if (gb1CancelledOwnerTokens == nil) {
            gb1CancelledOwnerTokens = [[NSMutableSet alloc] init];
        }
        wolfSSL_Init();
    }
}



+ (void)setCurrentThreadRequestOwnerToken:(NSString *)ownerToken
{
    NSMutableDictionary *dictionary = [[NSThread currentThread] threadDictionary];
    if ([ownerToken isKindOfClass:[NSString class]] && [ownerToken length] > 0U)
        [dictionary setObject:ownerToken forKey:GB1RequestOwnerThreadKey];
    else
        [dictionary removeObjectForKey:GB1RequestOwnerThreadKey];
}

+ (void)retireCancelledRequestForOwnerToken:(NSString *)ownerToken
{
    if (ownerToken==nil) return;
    [gb1CancellationLock lock];
    @try { if (![gb1ActiveOwnerToken isEqualToString:ownerToken]) [gb1CancelledOwnerTokens removeObject:ownerToken]; }
    @finally { [gb1CancellationLock unlock]; }
}

+ (void)cancelRequestForOwnerToken:(NSString *)ownerToken
{
    int socketFD = -1;
    if (![ownerToken isKindOfClass:[NSString class]] || [ownerToken length] == 0U)
        return;

    [gb1CancellationLock lock];
    [gb1CancelledOwnerTokens addObject:ownerToken];
    if ([gb1ActiveOwnerToken isEqualToString:ownerToken]) {
        gb1CancellationRequested = 1;
        socketFD = gb1ActiveSocketFD;
        if (socketFD >= 0) shutdown(socketFD, SHUT_RDWR);
    }
    [gb1CancellationLock unlock];
}


+ (NSData *)postJSONData:(NSData *)jsonData
                  toHost:(NSString *)host
                    port:(int)port
                    path:(NSString *)path
            bearerAPIKey:(NSString *)apiKey
              statusCode:(int *)outStatusCode
                   error:(NSString **)errorMessage
{
    return [self postJSONData:jsonData toHost:host port:port path:path bearerAPIKey:apiKey statusCode:outStatusCode error:errorMessage retryAfter:NULL];
}

+ (NSData *)postJSONData:(NSData *)jsonData toHost:(NSString *)host port:(int)port path:(NSString *)path bearerAPIKey:(NSString *)apiKey statusCode:(int *)outStatusCode error:(NSString **)errorMessage retryAfter:(NSString **)outRetryAfter
{
    return [self postJSONData:jsonData toHost:host port:port path:path bearerAPIKey:apiKey statusCode:outStatusCode error:errorMessage retryAfter:outRetryAfter failure:NULL];
}
+ (NSData *)postJSONData:(NSData *)jsonData toHost:(NSString *)host port:(int)port path:(NSString *)path bearerAPIKey:(NSString *)apiKey statusCode:(int *)outStatusCode error:(NSString **)errorMessage retryAfter:(NSString **)outRetryAfter failure:(PCHTTPFailure *)outFailure
{
    return [self postJSONData:jsonData toHost:host port:port path:path bearerAPIKey:apiKey headers:nil statusCode:outStatusCode error:errorMessage retryAfter:outRetryAfter failure:outFailure];
}
+ (NSData *)postJSONData:(NSData *)jsonData toHost:(NSString *)host port:(int)port path:(NSString *)path bearerAPIKey:(NSString *)apiKey headers:(NSDictionary *)headers statusCode:(int *)outStatusCode error:(NSString **)errorMessage retryAfter:(NSString **)outRetryAfter failure:(PCHTTPFailure *)outFailure
{
    return [self performRequestWithMethod:@"POST"
                                 jsonData:jsonData
                                   toHost:host
                                     port:port
                                     path:path
                             bearerAPIKey:apiKey
                                  headers:headers
                               statusCode:outStatusCode
                                    error:errorMessage retryAfter:outRetryAfter failure:outFailure];
}



+ (NSString *)wolfSSLErrorForOperation:(NSString *)operation
                                  ssl:(WOLFSSL *)ssl
                               result:(int)result
{
    int wolfError;
    char errorBuffer[WOLFSSL_MAX_ERROR_SZ];

    if (ssl == NULL) {
        return [NSString stringWithFormat:@"%@ failed", operation];
    }

    wolfError = wolfSSL_get_error(ssl, result);
    memset(errorBuffer, 0, sizeof errorBuffer);
    wolfSSL_ERR_error_string((unsigned long)wolfError, errorBuffer);

    {
        NSString *wolfText = [NSString stringWithUTF8String:errorBuffer];
        NSString *lower = (wolfText != nil ? [wolfText lowercaseString] : @"");
        NSTimeInterval now = [[NSDate date] timeIntervalSince1970];
        if (now < 1577836800.0 ||
            [lower rangeOfString:@"expired"].location != NSNotFound ||
            [lower rangeOfString:@"date"].location != NSNotFound ||
            [lower rangeOfString:@"not yet valid"].location != NSNotFound) {
            return [NSString stringWithFormat:
                @"%@ failed because certificate date validation did not succeed. Check your Mac's date and time; older Macs with exhausted PRAM batteries can start with an incorrect date. (wolfSSL error %d: %s)",
                operation, wolfError, errorBuffer];
        }
    }

    if (errno != 0) {
        return [NSString stringWithFormat:
            @"%@ failed (wolfSSL error %d: %s; socket error: %s)",
            operation, wolfError, errorBuffer, strerror(errno)];
    }

    return [NSString stringWithFormat:
        @"%@ failed (wolfSSL error %d: %s)",
        operation, wolfError, errorBuffer];
}

+ (BOOL)openTLSConnection:(GB1TLSConnection *)connection
                 socketFD:(int)socketFD
                     host:(NSString *)host
                    error:(NSString **)errorMessage
{
    return [self openTLSConnection:connection socketFD:socketFD host:host error:errorMessage failure:NULL];
}
+ (BOOL)openTLSConnection:(GB1TLSConnection *)connection socketFD:(int)socketFD host:(NSString *)host error:(NSString **)errorMessage failure:(PCHTTPFailure *)failure
{
    if (failure != NULL) *failure=PCHTTPFailureTLS;
    NSString *caPath = nil;
    const char *hostUTF8;
    int hostLength;
    int result;

    if (connection == NULL) {
        if (errorMessage != NULL) {
            *errorMessage = @"Internal TLS connection error";
        }
        return NO;
    }

    memset(connection, 0, sizeof *connection);
    connection->socketFD = socketFD;

    /* P16-17: one trust source, the bundled cacert.pem, as in PCHTTPClient. */
    caPath = [[[NSBundle mainBundle] pathForResource:@"cacert" ofType:@"pem"] copy];

    if (caPath == nil || [caPath length] == 0) {
        if (errorMessage != NULL) {
            *errorMessage = @"TLS_SETUP_FAILED: the bundled CA certificate file cacert.pem could not be found";
        }
        [caPath release];
        return NO;
    }

    connection->context = wolfSSL_CTX_new(wolfTLS_client_method());
    if (connection->context == NULL) {
        if (errorMessage != NULL) {
            *errorMessage = @"TLS_SETUP_FAILED: failed to create the wolfSSL client context";
        }
        [caPath release];
        return NO;
    }

    wolfSSL_CTX_set_verify(connection->context, WOLFSSL_VERIFY_PEER, NULL);

    result = wolfSSL_CTX_load_verify_locations(
        connection->context, [caPath fileSystemRepresentation], NULL);
    if (result != SSL_SUCCESS) {
        if (errorMessage != NULL) {
            *errorMessage = [NSString stringWithFormat:
                @"TLS_SETUP_FAILED: failed to load the bundled CA certificates from '%@'",
                caPath];
        }
        [caPath release];
        [self closeTLSConnection:connection];
        return NO;
    }

    [caPath release];
    connection->ssl = wolfSSL_new(connection->context);
    if (connection->ssl == NULL) {
        if (errorMessage != NULL) {
            *errorMessage = @"TLS_SETUP_FAILED: failed to create the wolfSSL session";
        }
        [self closeTLSConnection:connection];
        return NO;
    }

    hostUTF8 = [host UTF8String];
    hostLength = (int)strlen(hostUTF8);

    result = wolfSSL_UseSNI(connection->ssl,
                            WOLFSSL_SNI_HOST_NAME,
                            (void *)hostUTF8,
                            (unsigned short)hostLength);
    if (result != SSL_SUCCESS) {
        if (errorMessage != NULL) {
            *errorMessage = @"TLS_SETUP_FAILED: failed to configure TLS Server Name Indication";
        }
        [self closeTLSConnection:connection];
        return NO;
    }

    result = wolfSSL_check_domain_name(connection->ssl, hostUTF8);
    if (result != SSL_SUCCESS) {
        if (errorMessage != NULL) {
            *errorMessage = @"TLS_SETUP_FAILED: failed to configure TLS hostname verification";
        }
        [self closeTLSConnection:connection];
        return NO;
    }

    result = wolfSSL_set_fd(connection->ssl, socketFD);
    if (result != SSL_SUCCESS) {
        if (errorMessage != NULL) {
            *errorMessage = @"TLS_SETUP_FAILED: failed to attach the socket to wolfSSL";
        }
        [self closeTLSConnection:connection];
        return NO;
    }

    errno = 0;
    result = wolfSSL_connect(connection->ssl);
    if (result != SSL_SUCCESS) {
        int sslError=wolfSSL_get_error(connection->ssl,result);
        if (failure != NULL) *failure=(gb1CancellationRequested ? PCHTTPFailureCancelled : ((errno == EAGAIN || errno == EWOULDBLOCK) ? PCHTTPFailureTimeout : ((sslError==SOCKET_ERROR_E || sslError==WOLFSSL_ERROR_SYSCALL) ? PCHTTPFailureIO : PCHTTPFailureTLS)));
        if (errorMessage != NULL) {
            if (gb1CancellationRequested) {
                *errorMessage = @"Request cancelled";
            } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                *errorMessage = @"TLS handshake timed out";
            } else {
                NSString *handshakeText = [self wolfSSLErrorForOperation:@"TLS handshake"
                                                                     ssl:connection->ssl
                                                                  result:result];
                /* Rev5 wave 2 (W2P8-01): a rejected certificate is the same on every attempt; it is not retried. */
                *errorMessage = (PCHTTPWolfSSLErrorIsCertificateRejection(wolfSSL_get_error(connection->ssl, result))
                    ? [@"TLS_VERIFICATION_FAILED: " stringByAppendingString:handshakeText] : handshakeText);
            }
        }
        [self closeTLSConnection:connection];
        return NO;
    }

    if (failure != NULL) *failure=PCHTTPFailureNone;
    return YES;
}

+ (void)closeTLSConnection:(GB1TLSConnection *)connection
{
    if (connection == NULL) {
        return;
    }

    if (connection->ssl != NULL) {
        if (!gb1CancellationRequested) {
            wolfSSL_shutdown(connection->ssl);
        }
        wolfSSL_free(connection->ssl);
        connection->ssl = NULL;
    }

    if (connection->context != NULL) {
        wolfSSL_CTX_free(connection->context);
        connection->context = NULL;
    }
}

+ (BOOL)writeAllData:(NSData *)data
       TLSConnection:(GB1TLSConnection *)connection
               error:(NSString **)errorMessage
{
    const unsigned char *bytes;
    unsigned int totalLength;
    unsigned int offset;
    CFAbsoluteTime idleSince = 0.0;

    if (connection == NULL || connection->ssl == NULL) {
        if (errorMessage != NULL) {
            *errorMessage = @"Internal TLS write error";
        }
        return NO;
    }

    bytes = (const unsigned char *)[data bytes];
    totalLength = (unsigned int)[data length];
    offset = 0;
    if (data == nil) {   /* Rev5 closure S5 (W1-22-017): a refused request (unsafe field) is never sent */
        if (errorMessage != NULL) *errorMessage = @"HTTP_REQUEST_FIELD_INVALID: the request method, path, host, API key or a header contains CR, LF or NUL. Nothing was sent.";
        return NO;
    }

    while (offset < totalLength) {
        int result;
        int wolfError;

        if (gb1CancellationRequested) {
            if (errorMessage != NULL) {
                *errorMessage = @"Request cancelled";
            }
            return NO;
        }

        if (gb1ReplyDeadline > 0.0 && GB1MonotonicSeconds() >= gb1ReplyDeadline) {   /* audit RP-03 */
            if (errorMessage != NULL) *errorMessage = @"Request timed out while sending data";
            errno=ETIMEDOUT; return NO;
        }
        errno = 0;
        result = wolfSSL_write(connection->ssl,
                               bytes + offset,
                               (int)(totalLength - offset));
        if (result > 0) {
            offset += (unsigned int)result;
            idleSince = 0.0;
            continue;
        }

        wolfError = wolfSSL_get_error(connection->ssl, result);
        if (wolfError == WOLFSSL_ERROR_WANT_READ ||
            wolfError == WOLFSSL_ERROR_WANT_WRITE) {
            /* Rev5 closure S5 (W1-22-002): WANT_* without progress ticks the same inactivity clock as the read path (whatever
             * errno says), so a peer that never drains the socket ends the request instead of looping until Stop. */
            CFAbsoluteTime now = CFAbsoluteTimeGetCurrent();
            if (idleSince == 0.0) idleSince = now;
            if (now - idleSince >= MIN(GB1StreamInactivityLimitSeconds, [PCHTTPClient currentThreadReplyLimitSeconds])) {
                if (errorMessage != NULL) *errorMessage = @"Request timed out while sending data";
                errno=ETIMEDOUT; return NO;
            }
            continue;
        }

        if (errorMessage != NULL) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                *errorMessage = @"Request timed out while sending data";
            } else {
                *errorMessage = [self wolfSSLErrorForOperation:@"TLS write"
                                                           ssl:connection->ssl
                                                        result:result];
            }
        }
        return NO;
    }

    return YES;
}

+ (int)readFromTLSConnection:(GB1TLSConnection *)connection
                      buffer:(unsigned char *)buffer
                      length:(int)length
                    cleanEOF:(BOOL *)cleanEOF
                       error:(NSString **)errorMessage
{
    int result;
    int wolfError;
    CFAbsoluteTime idleSince = 0.0;

    if (cleanEOF != NULL) {
        *cleanEOF = NO;
    }

    for (;;) {
        if (gb1CancellationRequested) {
            if (errorMessage != NULL) {
                *errorMessage = @"Request cancelled";
            }
            return -1;
        }

        if (gb1ReplyDeadline > 0.0 && GB1MonotonicSeconds() >= gb1ReplyDeadline) {   /* audit RP-03 */
            if (errorMessage != NULL) *errorMessage = @"Request timed out waiting for data";
            errno=ETIMEDOUT; return -1;
        }
        errno = 0;
        result = wolfSSL_read(connection->ssl, buffer, length);
        if (result > 0) {
            return result;
        }

        wolfError = wolfSSL_get_error(connection->ssl, result);

        if (wolfError == WOLFSSL_ERROR_WANT_READ ||
            wolfError == WOLFSSL_ERROR_WANT_WRITE) {
            /*
             * P16-11: SO_RCVTIMEO expiry surfaces from wolfSSL as WANT_READ.
             * Accumulate idle time and fail closed once the stream has been
             * silent for GB1StreamInactivityLimitSeconds; never wait forever.
             */
            /* Rev5 closure S5 (F6-014): the inactivity clock runs on EVERY WANT_* without data, not only when errno still
             * reads EAGAIN (wolfSSL need not preserve errno), so this loop always ends after the inactivity limit. */
            {
                CFAbsoluteTime now = CFAbsoluteTimeGetCurrent();
                if (idleSince == 0.0) idleSince = now;
                if (now - idleSince >= MIN(GB1StreamInactivityLimitSeconds, [PCHTTPClient currentThreadReplyLimitSeconds])) {
                    if (errorMessage != NULL)
                        *errorMessage = @"Request timed out waiting for data";
                    errno=ETIMEDOUT; return -1;
                }
            }
            continue;
        }

        if (wolfError == WOLFSSL_ERROR_ZERO_RETURN ||
            result == 0) {
            if (cleanEOF != NULL) {
                *cleanEOF = YES;
            }
            return 0;
        }

        if (errorMessage != NULL) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                *errorMessage = @"Request timed out waiting for data";
            } else {
                *errorMessage = [self wolfSSLErrorForOperation:@"TLS read"
                                                           ssl:connection->ssl
                                                        result:result];
            }
        }
        return -1;
    }
}

+ (NSString *)completedChoiceFailure:(NSDictionary *)choice
                           toolCalls:(id)toolCalls
{
    id finishReason = [choice objectForKey:@"finish_reason"];

    if ([finishReason isKindOfClass:[NSString class]] && [finishReason length] > 0 &&
        ![finishReason isEqualToString:@"stop"] && ![finishReason isEqualToString:@"tool_calls"])
        return [NSString stringWithFormat:
            @"OpenAI Chat Completions response did not complete (finish_reason=%@). Pantheon Code will not accept a truncated or filtered response as a completed turn.", finishReason];
    if ([finishReason isKindOfClass:[NSString class]] && [finishReason isEqualToString:@"tool_calls"] &&
        !([toolCalls isKindOfClass:[NSArray class]] && [(NSArray *)toolCalls count] > 0))
        /* Rev5 closure S5 (W1-22-006): same rule as the streaming path. */
        return @"PROVIDER_STREAM_TOOL_CALLS_MISSING: the response has finish_reason=tool_calls but carries no tool call. Pantheon Code will not accept the turn as an empty reply.";
    if (toolCalls == nil || toolCalls == [NSNull null])
        return nil;
    if (![toolCalls isKindOfClass:[NSArray class]])
        return @"OpenAI Chat Completions protocol error: tool_calls is not an array.";
    /* G5C16 R8 (amend-contract §5.1): the per-call id checks are deleted here; the whole batch (items possibly without an
     * id, with a repeated id, or with a non-dictionary function) goes to the Session's PCAgentFunctionCallBatchShape. */
    return nil;
}

+ (NSData *)performRequestWithMethod:(NSString *)method jsonData:(NSData *)jsonData toHost:(NSString *)host port:(int)port path:(NSString *)path bearerAPIKey:(NSString *)apiKey headers:(NSDictionary *)headers statusCode:(int *)outStatusCode error:(NSString **)errorMessage retryAfter:(NSString **)outRetryAfter failure:(PCHTTPFailure *)outFailure
{
    NSData *result = nil;
    if(outFailure!=NULL) *outFailure=PCHTTPFailureNone;
    if(outRetryAfter!=NULL) *outRetryAfter=nil;
    if(outStatusCode!=NULL) *outStatusCode=0;
    if(errorMessage!=NULL) *errorMessage=nil;
    NSString *ownerToken = GB1CurrentRequestOwnerToken();

    while (![gb1RequestLock tryLock]) {
        BOOL cancelled;
        [gb1CancellationLock lock]; cancelled=(ownerToken!=nil && [gb1CancelledOwnerTokens containsObject:ownerToken]); [gb1CancellationLock unlock];
        if (cancelled) { if(errorMessage)*errorMessage=@"Request cancelled"; if(outFailure)*outFailure=PCHTTPFailureCancelled; [ownerToken release]; return nil; }
        [NSThread sleepForTimeInterval:0.05];
    }
    if (!GB1BeginOwnedRequest(ownerToken)) {
        if (errorMessage!=NULL) *errorMessage=@"Request cancelled";
        if (outFailure!=NULL) *outFailure=PCHTTPFailureCancelled;
        [gb1RequestLock unlock]; [ownerToken release]; return nil;
    }
    @try {
        result = [self performUnlockedRequestWithMethod:method
                                               jsonData:jsonData
                                                 toHost:host
                                                   port:port
                                                   path:path
                                           bearerAPIKey:apiKey
                                                headers:headers
                                             statusCode:outStatusCode
                                                  error:errorMessage retryAfter:outRetryAfter failure:outFailure];
    } @finally {
        GB1EndOwnedRequest(ownerToken);
        [gb1RequestLock unlock];
        [ownerToken release];
    }

    return result;
}

+ (NSData *)performUnlockedRequestWithMethod:(NSString *)method
                                    jsonData:(NSData *)jsonData
                                      toHost:(NSString *)host
                                        port:(int)port
                                        path:(NSString *)path
                                bearerAPIKey:(NSString *)apiKey
                                     headers:(NSDictionary *)headers
                                  statusCode:(int *)outStatusCode
                                       error:(NSString **)errorMessage retryAfter:(NSString **)outRetryAfter failure:(PCHTTPFailure *)outFailure
{
    int socketFD=-1;
    GB1TLSConnection tls; memset(&tls,0,sizeof(tls));
    BOOL tlsReady=NO;
    NSData *requestData;
    NSMutableData *responseData;
    unsigned char readBuffer[16384];
    BOOL cleanEOF;
    NSString *readError;
    int readErrno=0;
    int statusCode;
    NSData *bodyData;
    NSString *parseError;
    NSString *retryAfterHeader;

    if (outStatusCode != NULL) {
        *outStatusCode = 0;
    }
    if (errorMessage != NULL) {
        *errorMessage = nil;
    }
    {
        NSTimeInterval replyLimit = [PCHTTPClient currentThreadReplyLimitSeconds];
        gb1ReplyDeadline = (replyLimit < GB1StreamInactivityLimitSeconds ? GB1MonotonicSeconds() + replyLimit : 0.0);
    }
    if ([method isEqualToString:@"POST"] && jsonData == nil) {   /* Rev5 wave 2 (W2P8-03): see postStreamingJSONData */
        if (errorMessage != NULL)
            *errorMessage = @"HTTP_REQUEST_BODY_MISSING: the POST body could not be encoded. Nothing was sent.";
        if (outFailure != NULL) *outFailure=PCHTTPFailureProtocol;
        return nil;
    }

    @try {
    socketFD = [self connectedSocketForHost:host port:port error:errorMessage failure:outFailure];
    if (socketFD < 0) {
        return nil;
    }
    if (!GB1PublishActiveSocket(socketFD)) {
        if (errorMessage!=NULL) *errorMessage=@"Request cancelled";
        if (outFailure!=NULL) *outFailure=PCHTTPFailureCancelled;
        return nil;
    }

    if (![self openTLSConnection:&tls
                        socketFD:socketFD
                            host:host
                           error:errorMessage failure:outFailure]) {
        return nil;
    }

    tlsReady=YES;
    requestData = [self buildHTTPRequestWithMethod:method
                                              path:path
                                              host:host
                                      bearerAPIKey:apiKey
                                           headers:headers
                                          jsonBody:jsonData];

    if (requestData == nil) { if(outFailure!=NULL) *outFailure=PCHTTPFailureProtocol; return nil; }
    if (![self writeAllData:requestData TLSConnection:&tls error:errorMessage]) {
        if (outFailure != NULL) *outFailure=(gb1CancellationRequested ? PCHTTPFailureCancelled : ((errno==EAGAIN || errno==EWOULDBLOCK || errno==ETIMEDOUT) ? PCHTTPFailureTimeout : PCHTTPFailureIO));
        return nil;
    }

    responseData = [NSMutableData data];
    cleanEOF = NO;
    readError = nil;

    while (!gb1CancellationRequested) {
        int bytesRead;

        bytesRead = [self readFromTLSConnection:&tls
                                         buffer:readBuffer
                                         length:(int)sizeof readBuffer
                                       cleanEOF:&cleanEOF
                                          error:&readError];
        if (bytesRead <= 0) {
            readErrno=errno;
            break;
        }
        [responseData appendBytes:readBuffer length:(unsigned int)bytesRead];
        if ([responseData length] > GB1ResponseSafetyLimitBytes) {   /* Rev5 closure S5: PCHTTPClient's limit */
            readError = @"HTTP response exceeded Pantheon Code's 16 MB safety limit";
            break;
        }
        if ([PCHTTPClient responseAppearsComplete:responseData]) break;
    }

    if (gb1CancellationRequested) {
        if (outFailure != NULL) *outFailure=PCHTTPFailureCancelled;
        if (errorMessage != NULL) {
            *errorMessage = @"Request cancelled";
        }
        return nil;
    }

    statusCode = 0;
    bodyData = nil;
    parseError = nil;
    retryAfterHeader = nil;

    {
        const unsigned char *rawBytes=(const unsigned char *)[responseData bytes];
        unsigned int rawLength=(unsigned int)[responseData length], headerStart=0U, headerEnd=0U;
        int finalStatus=0;
        if (PCHTTPFinalHeader(rawBytes,rawLength,&headerStart,&headerEnd,&finalStatus,NULL)==1) {
            NSData *headersData=[NSData dataWithBytes:rawBytes+headerStart length:headerEnd-headerStart];
            NSString *headersText=[[[NSString alloc] initWithData:headersData encoding:NSISOLatin1StringEncoding] autorelease];
            retryAfterHeader=GB1HTTPHeaderValue(headersText,@"Retry-After");
            if (outStatusCode!=NULL) *outStatusCode=finalStatus;
            if (outRetryAfter!=NULL) *outRetryAfter=retryAfterHeader;
        }
    }

    if (readError != nil) {
        if (outFailure != NULL) *outFailure=([responseData length]>GB1ResponseSafetyLimitBytes ? PCHTTPFailureProtocol : ((readErrno==EAGAIN || readErrno==EWOULDBLOCK || readErrno==ETIMEDOUT) ? PCHTTPFailureTimeout : PCHTTPFailureIO));
        if (errorMessage != NULL) {
            *errorMessage = readError;
        }
        return nil;
    }

    if ([responseData length] == 0) {
        if (outFailure != NULL) *outFailure=PCHTTPFailureConnect;
        if (errorMessage != NULL) {
            *errorMessage = @"No data received from server";
        }
        return nil;
    }

    if (![self parseHTTPResponse:responseData
                      statusCode:&statusCode
                            body:&bodyData
                           error:&parseError]) {
        if (outFailure != NULL) *outFailure=PCHTTPFailureProtocol;
        if (errorMessage != NULL) {
            *errorMessage = parseError;
        }
        return nil;
    }

    if (outStatusCode != NULL) {
        *outStatusCode = statusCode;
    }
    if(outRetryAfter!=NULL) *outRetryAfter=retryAfterHeader;

    if ((statusCode < 200 || statusCode >= 300) &&
        errorMessage != NULL &&
        retryAfterHeader != nil &&
        [retryAfterHeader length] > 0) {
        *errorMessage = [NSString stringWithFormat:
            @"Retry-After: %@", retryAfterHeader];
    }

    return bodyData;
    } @finally {
        if (tlsReady || tls.context != NULL || tls.ssl != NULL) [self closeTLSConnection:&tls];
        if (socketFD >= 0) GB1CloseSocketSafely(socketFD);
    }
    /* GCC 4.0 does not recognize the exits inside @try. */
    return nil;
}

+ (int)connectedSocketForHost:(NSString *)host
                         port:(int)port
                        error:(NSString **)errorMessage
{
    return [self connectedSocketForHost:host port:port error:errorMessage failure:NULL];
}
+ (int)connectedSocketForHost:(NSString *)host port:(int)port error:(NSString **)errorMessage failure:(PCHTTPFailure *)failure
{
    BOOL attempted=NO, temporary=NO, timedOut=NO;
    const char *hostUTF8;
    char portString[16];
    int families[2];
    int familyIndex;
    int socketFD;
    NSString *lastConnectError;

    hostUTF8 = [host UTF8String];
    sprintf(portString, "%d", port);

    families[0] = AF_INET;
    families[1] = AF_INET6;
    socketFD = -1;
    lastConnectError = nil;

    for (familyIndex = 0; familyIndex < 2 && socketFD < 0; familyIndex++) {
        struct addrinfo hints;
        struct addrinfo *results;
        struct addrinfo *addr;
        int gaiResult;

        memset(&hints, 0, sizeof hints);
        hints.ai_family = families[familyIndex];
        hints.ai_socktype = SOCK_STREAM;
        results = NULL;

        if (!GB1Candidate(-1,NO)) { if(errorMessage)*errorMessage=@"Request cancelled"; if(failure)*failure=PCHTTPFailureCancelled; return -1; }
        gaiResult = getaddrinfo(hostUTF8, portString, &hints, &results);
        if (!GB1Candidate(-1,NO)) { if(results!=NULL) freeaddrinfo(results); if(errorMessage)*errorMessage=@"Request cancelled"; if(failure)*failure=PCHTTPFailureCancelled; return -1; }
        if (gaiResult != 0 || results == NULL) {
            if (gaiResult != EAI_NONAME) temporary=YES;
            continue;
        }

        addr = results;
        while (addr != NULL) {
            attempted=YES;
            socketFD = socket(addr->ai_family, addr->ai_socktype, addr->ai_protocol);
            if (socketFD >= 0) {
                int noSigPipe = 1;
                setsockopt(socketFD, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, sizeof noSigPipe);
                int originalFlags;
                int connectResult;

                originalFlags = fcntl(socketFD, F_GETFL, 0);
                connectResult = -1;

                if (originalFlags < 0 || fcntl(socketFD,F_SETFL,originalFlags|O_NONBLOCK)<0 || !GB1Candidate(socketFD,YES)) {
                    GB1CloseSocketSafely(socketFD); socketFD=-1;
                    if (!GB1Candidate(-1,NO)) break;
                    addr=addr->ai_next; continue;
                }
                connectResult = connect(socketFD, addr->ai_addr, addr->ai_addrlen);
                if (connectResult < 0 && errno == EINPROGRESS) {
                    fd_set writeSet;
                    struct timeval connectTimeout;
                    int selectResult;

                    NSTimeInterval deadline=GB1MonotonicSeconds()+8.0;
                    do {
                        NSTimeInterval remaining=deadline-GB1MonotonicSeconds();
                        if (!GB1Candidate(-1,NO) || remaining<=0.0) { selectResult=0; break; }
                        if (remaining>0.1) remaining=0.1;
                        FD_ZERO(&writeSet); FD_SET(socketFD,&writeSet);
                        connectTimeout.tv_sec=0; connectTimeout.tv_usec=(long)(remaining*1000000.0);
                        if (connectTimeout.tv_usec<1) connectTimeout.tv_usec=1;
                        selectResult=select(socketFD+1,NULL,&writeSet,NULL,&connectTimeout);
                    } while (selectResult==0 || (selectResult<0 && errno==EINTR));
                    if (selectResult > 0 && FD_ISSET(socketFD, &writeSet)) {
                        int socketError;
                        socklen_t socketErrorLength;

                        socketError = 0;
                        socketErrorLength = sizeof socketError;

                        if (getsockopt(socketFD,
                                       SOL_SOCKET,
                                       SO_ERROR,
                                       &socketError,
                                       &socketErrorLength) == 0 &&
                            socketError == 0) {
                            connectResult = 0;
                        } else if (socketError != 0) {
                            lastConnectError = [NSString stringWithFormat:
                                @"Connection failed: %s", strerror(socketError)];
                        }
                    } else if (selectResult == 0) {
                        timedOut=YES;
                        lastConnectError = @"Connection timed out";
                    }
                } else if (connectResult < 0) {
                    lastConnectError = [NSString stringWithFormat:
                        @"Connection failed: %s", strerror(errno)];
                }

                if (originalFlags >= 0) {
                    fcntl(socketFD, F_SETFL, originalFlags);
                }

                if (connectResult == 0) {
                    struct timeval ioTimeout;

                    ioTimeout.tv_sec =
                        12;
                    ioTimeout.tv_usec = 0;

                    setsockopt(socketFD,
                               SOL_SOCKET,
                               SO_RCVTIMEO,
                               &ioTimeout,
                               sizeof ioTimeout);
                    setsockopt(socketFD,
                               SOL_SOCKET,
                               SO_SNDTIMEO,
                               &ioTimeout,
                               sizeof ioTimeout);
                    break;
                }

                GB1CloseSocketSafely(socketFD);
                socketFD = -1;
            }

            if (!GB1Candidate(-1,NO)) break;
            addr = addr->ai_next;
        }

        freeaddrinfo(results);
        if (!GB1Candidate(-1,NO)) break;
    }
    if (!GB1Candidate(-1,NO)) { if(socketFD>=0) { GB1CloseSocketSafely(socketFD); socketFD=-1; } if(errorMessage)*errorMessage=@"Request cancelled"; if(failure)*failure=PCHTTPFailureCancelled; return -1; }

    if (socketFD < 0 && failure != NULL) *failure=(attempted ? (timedOut ? PCHTTPFailureTimeout : PCHTTPFailureConnect) : (temporary ? PCHTTPFailureResolveTemporary : PCHTTPFailureResolveNoName));
    if (socketFD < 0 && errorMessage != NULL) {
        if (lastConnectError != nil) {
            *errorMessage = lastConnectError;
        } else {
            *errorMessage = [NSString stringWithFormat:
                @"DNS lookup or connection failed for host '%@'", host];
        }
    }

    return socketFD;
}

+ (NSData *)buildHTTPRequestWithMethod:(NSString *)method
                                  path:(NSString *)path
                                  host:(NSString *)host
                          bearerAPIKey:(NSString *)apiKey
                               headers:(NSDictionary *)headers
                              jsonBody:(NSData *)jsonBody
{
    NSMutableString *header;
    NSMutableData *requestData;

    /* Rev5 closure S5 (W1-22-017): CR/LF/NUL in the request line, the host, the API key or a header is refused (nil), never
     * written and never silently dropped (dropping a header changes the request the caller asked for). */
    if (!PCHTTPFieldIsSafe(method) || !PCHTTPFieldIsSafe(path) || !PCHTTPFieldIsSafe(host) ||
        !PCHTTPFieldIsSafe([apiKey stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]]))
        return nil;
    header = [NSMutableString string];
    [header appendFormat:@"%@ %@ HTTP/1.1\r\n", method, path];
    [header appendFormat:@"Host: %@\r\n", host];

    if (apiKey != nil) {
        apiKey = [apiKey stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    }
    if (apiKey != nil && [apiKey length] > 0) {
        [header appendFormat:@"Authorization: Bearer %@\r\n", apiKey];
    }

    if (headers != nil) {
        NSEnumerator *keyEnumerator;
        NSString *headerName;

        keyEnumerator = [headers keyEnumerator];
        headerName = nil;

        while ((headerName = [keyEnumerator nextObject]) != nil) {
            NSString *headerValue;

            headerValue = [headers objectForKey:headerName];

            if (![headerName isKindOfClass:[NSString class]] ||
                ![headerValue isKindOfClass:[NSString class]]) {
                continue;
            }
            if (!PCHTTPFieldIsSafe(headerName) || !PCHTTPFieldIsSafe(headerValue))
                return nil;

            [header appendFormat:@"%@: %@\r\n", headerName, headerValue];
        }
    }

    if (jsonBody != nil) {
        [header appendString:@"Content-Type: application/json\r\n"];
        [header appendFormat:@"Content-Length: %u\r\n",
            (unsigned int)[jsonBody length]];
    }

    [header appendString:@"Connection: close\r\n"];
    [header appendString:@"\r\n"];

    requestData = [NSMutableData dataWithData:
        [header dataUsingEncoding:NSUTF8StringEncoding]];

    if (jsonBody != nil) {
        [requestData appendData:jsonBody];
    }

    return requestData;
}

+ (BOOL)parseHTTPResponse:(NSData *)rawResponse
               statusCode:(int *)outStatusCode
                     body:(NSData **)outBody
                    error:(NSString **)errorMessage
{
    const unsigned char *bytes;
    unsigned int length;
    NSData *headerData;
    unsigned int bodyStart;
    NSData *bodyData;
    NSString *headerString;
    int statusCode;
    BOOL isChunked;
    NSData *finalBody;

    bytes = (const unsigned char *)[rawResponse bytes];
    length = (unsigned int)[rawResponse length];
    unsigned int headerStart=0U, headerEnd=0U;
    if (PCHTTPFinalHeader(bytes,length,&headerStart,&headerEnd,&statusCode,errorMessage)!=1) {
        if (errorMessage!=NULL && *errorMessage==nil) *errorMessage=@"Malformed HTTP response: final headers were incomplete";
        return NO;
    }
    if (outStatusCode != NULL) *outStatusCode = statusCode;
    bodyStart=headerEnd;
    headerData=[rawResponse subdataWithRange:NSMakeRange(headerStart,headerEnd-headerStart)];
    bodyData=[rawResponse subdataWithRange:NSMakeRange(bodyStart,length-bodyStart)];
    headerString=[[[NSString alloc] initWithData:headerData encoding:NSISOLatin1StringEncoding] autorelease];
    if (headerString==nil) { if (errorMessage!=NULL) *errorMessage=@"Malformed HTTP response headers"; return NO; }

    int transfer=PCHTTPChunkedTransferEncoding(bytes+headerStart,headerEnd-headerStart);
    if (transfer<0) { if (errorMessage!=NULL) *errorMessage=@"Unsupported or malformed HTTP Transfer-Encoding"; return NO; }
    isChunked=(transfer==1);

    finalBody = (statusCode==204 || statusCode==304 ? [NSData data] : bodyData);
    if (!isChunked && !(statusCode >= 100 && statusCode < 200) && statusCode != 204 && statusCode != 304) {
        /* Rev5 closure S5 (W1-22-004): the same Content-Length rule as PCHTTPClient. */
        long long declared = PCHTTPContentLengthOfHeaders(bytes+headerStart, headerEnd-headerStart);
        if (declared == -2) {
            if (errorMessage != NULL) *errorMessage = @"Malformed HTTP response: invalid or conflicting Content-Length";
            return NO;
        }
        if (declared >= 0 && (unsigned long long)[bodyData length] < (unsigned long long)declared) {
            if (errorMessage != NULL) *errorMessage = [NSString stringWithFormat:
                @"Truncated HTTP response: received %u of the %lld body bytes the server declared",
                (unsigned int)[bodyData length], declared];
            return NO;
        }
        if (declared >= 0 && (unsigned long long)[bodyData length] > (unsigned long long)declared)
            finalBody = [bodyData subdataWithRange:NSMakeRange(0, (NSUInteger)declared)];
    }
    if (isChunked && statusCode!=204 && statusCode!=304) {
        NSString *dechunkError;

        dechunkError = nil;
        finalBody = [self dechunkBody:bodyData error:&dechunkError];
        if (finalBody == nil) {
            if (errorMessage != NULL) {
                *errorMessage = dechunkError;
            }
            return NO;
        }
    }

    if (outStatusCode != NULL) {
        *outStatusCode = statusCode;
    }
    if (outBody != NULL) {
        *outBody = finalBody;
    }

    return YES;
}

+ (NSData *)dechunkBody:(NSData *)chunkedData
                  error:(NSString **)errorMessage
{
    /* Rev5 closure S5 (F6-002/W1-22-003): the one strict dechunker (PCHTTPClient.h); this copy accepted a body that simply
     * ended without its terminal zero-length chunk, and a chunk without its CRLF. */
    return PCHTTPDechunkedBody(chunkedData, errorMessage);
}

@end
