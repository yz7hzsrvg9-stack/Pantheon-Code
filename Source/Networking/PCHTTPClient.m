#import "PCHTTPClient.h"
#import "../JSON/PCJSON.h"

#define WOLFSSL_USE_OPTIONS_H
#include <wolfssl/options.h>
#include <wolfssl/ssl.h>
#include <wolfssl/error-ssl.h>
#include <wolfssl/wolfcrypt/error-crypt.h>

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
#include <stdint.h>
#include <stdlib.h>

typedef struct {
    int socketFD;
    WOLFSSL_CTX *context;
    WOLFSSL *ssl;
    NSTimeInterval requestDeadline;
} PCTLSConnection;

/*
 * transport liveness.  The socket timeout is an I/O
 * scheduling slice, not the lifetime of an HTTP request.  A long-latency
 * model response may legitimately span many slices, but one request is
 * still bounded by an independent monotonic deadline.
 */
static const NSTimeInterval PCHTTPIOSliceSeconds = 10.0;
static const NSTimeInterval PCHTTPRequestDeadlineSeconds = 300.0;

static NSTimeInterval PCHTTPMonotonicSeconds(void)
{
    mach_timebase_info_data_t timebase;
    uint64_t ticks;

    if (mach_timebase_info(&timebase) != KERN_SUCCESS ||
        timebase.denom == 0) {
        /* Defensive fallback only; normal Leopard path is monotonic. */
        return [NSDate timeIntervalSinceReferenceDate];
    }

    ticks = mach_absolute_time();
    return ((NSTimeInterval)ticks * (NSTimeInterval)timebase.numer) /
           ((NSTimeInterval)timebase.denom * 1000000000.0);
}

static NSTimeInterval PCHTTPSecondsRemaining(NSTimeInterval deadline)
{
    NSTimeInterval now = PCHTTPMonotonicSeconds();
    NSTimeInterval remaining = deadline - now;
    return (remaining > 0.0 ? remaining : 0.0);
}

static BOOL PCHTTPDeadlineExpired(NSTimeInterval deadline)
{
    return (PCHTTPSecondsRemaining(deadline) <= 0.0);
}

static void PCHTTPTimevalForDeadline(NSTimeInterval deadline,
                                     struct timeval *timeout)
{
    NSTimeInterval remaining = PCHTTPSecondsRemaining(deadline);
    NSTimeInterval slice = remaining;
    long seconds;
    long microseconds;

    if (slice > PCHTTPIOSliceSeconds)
        slice = PCHTTPIOSliceSeconds;
    if (slice < 0.0)
        slice = 0.0;

    seconds = (long)slice;
    microseconds = (long)((slice - (NSTimeInterval)seconds) * 1000000.0);

    if (slice > 0.0 && seconds == 0 && microseconds == 0)
        microseconds = 1;

    timeout->tv_sec = seconds;
    timeout->tv_usec = microseconds;
}

static BOOL PCHTTPConfigureSocketIOSlice(int socketFD,
                                         NSTimeInterval deadline)
{
    struct timeval timeout;

    if (socketFD < 0 || PCHTTPDeadlineExpired(deadline))
        return NO;

    PCHTTPTimevalForDeadline(deadline, &timeout);
    setsockopt(socketFD, SOL_SOCKET, SO_RCVTIMEO,
               &timeout, sizeof(timeout));
    setsockopt(socketFD, SOL_SOCKET, SO_SNDTIMEO,
               &timeout, sizeof(timeout));
    return YES;
}

static BOOL PCHTTPIsTransientWolfSSLError(int code)
{
    return (code == WOLFSSL_ERROR_WANT_READ ||
            code == WOLFSSL_ERROR_WANT_WRITE);
}

static NSLock *pcHTTPClientLock = nil;
static NSLock *pcHTTPCancellationLock = nil;
static volatile int pcHTTPCancellationRequested = 0;
static int pcHTTPActiveSocketFD = -1;
static NSString *pcHTTPActiveOwnerToken = nil;
static NSMutableSet *pcHTTPCancelledOwnerTokens = nil;
static NSString * const PCHTTPRequestOwnerThreadKey = @"Pantheon.PCHTTPClient.RequestOwner";

/* Only the request thread bearing the active token may publish or retire its socket. */
static BOOL PCHTTPCandidate(int fd, BOOL publish)
{
    NSString *token=[[[NSThread currentThread] threadDictionary] objectForKey:PCHTTPRequestOwnerThreadKey]; BOOL cancelled=NO;
    [pcHTTPCancellationLock lock];
    if (token!=nil && [pcHTTPActiveOwnerToken isEqual:token]) {
        cancelled=(pcHTTPCancellationRequested!=0 || [pcHTTPCancelledOwnerTokens containsObject:token]);
        if (publish && !cancelled) pcHTTPActiveSocketFD=fd;
        else if (!publish && pcHTTPActiveSocketFD==fd) pcHTTPActiveSocketFD=-1;
    }
    [pcHTTPCancellationLock unlock]; return !cancelled;
}



static NSString *PCHTTPHeaderValue(NSData *rawResponse, NSString *name)
{
    if (rawResponse == nil || name == nil)
        return nil;

    const unsigned char *bytes =
        (const unsigned char *)[rawResponse bytes];
    unsigned int length = (unsigned int)[rawResponse length];
    unsigned int headerStart=0, headerEnd=0, i;
    int status=0;
    if (PCHTTPFinalHeader(bytes,length,&headerStart,&headerEnd,&status,NULL)!=1) return nil;

    NSData *headerData =
        [NSData dataWithBytes:bytes+headerStart length:headerEnd-headerStart];
    NSString *headerString = [[[NSString alloc]
        initWithData:headerData
            encoding:NSISOLatin1StringEncoding] autorelease];

    if (headerString == nil)
        return nil;

    NSArray *lines =
        [headerString componentsSeparatedByString:@"\r\n"];
    NSString *prefix =
        [NSString stringWithFormat:@"%@:", name];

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

@interface PCHTTPClient (Private)
+ (NSData *)sendRequestWithMethod:(NSString *)method host:(NSString *)host port:(int)port path:(NSString *)path headers:(NSDictionary *)headers body:(NSData *)body useTLS:(BOOL)useTLS statusCode:(int *)outStatusCode responseHeaders:(NSDictionary **)outResponseHeaders error:(NSString **)errorMessage failure:(PCHTTPFailure *)outFailure;
+ (int)connectedSocketForHost:(NSString *)host port:(int)port deadline:(NSTimeInterval)deadline privateOnly:(BOOL)privateOnly error:(NSString **)errorMessage failure:(PCHTTPFailure *)outFailure;
+ (BOOL)openTLSConnection:(PCTLSConnection *)connection socketFD:(int)socketFD host:(NSString *)host deadline:(NSTimeInterval)deadline error:(NSString **)errorMessage failure:(PCHTTPFailure *)failure;
+ (void)closeTLSConnection:(PCTLSConnection *)connection;
+ (BOOL)writeAllData:(NSData *)data TLSConnection:(PCTLSConnection *)connection error:(NSString **)errorMessage;
+ (int)readFromTLSConnection:(PCTLSConnection *)connection buffer:(unsigned char *)buffer length:(int)length cleanEOF:(BOOL *)cleanEOF error:(NSString **)errorMessage;
+ (NSString *)wolfSSLErrorForOperation:(NSString *)operation ssl:(WOLFSSL *)ssl result:(int)result;
+ (NSData *)buildRequestWithMethod:(NSString *)method path:(NSString *)path host:(NSString *)host headers:(NSDictionary *)headers body:(NSData *)body;
+ (BOOL)parseHTTPResponse:(NSData *)rawResponse statusCode:(int *)outStatusCode body:(NSData **)outBody responseHeaders:(NSDictionary **)outResponseHeaders error:(NSString **)errorMessage;
+ (NSData *)dechunkBody:(NSData *)chunkedData error:(NSString **)errorMessage;
+ (BOOL)responseAppearsComplete:(NSData *)rawResponse;
@end

@implementation PCHTTPClient



+ (void)setCurrentThreadRequestOwnerToken:(NSString *)ownerToken
{
    NSMutableDictionary *dictionary = [[NSThread currentThread] threadDictionary];
    if ([ownerToken isKindOfClass:[NSString class]] && [ownerToken length] > 0U)
        [dictionary setObject:ownerToken forKey:PCHTTPRequestOwnerThreadKey];
    else
        [dictionary removeObjectForKey:PCHTTPRequestOwnerThreadKey];
}

static NSString *const PCHTTPRequiresPublicAddressThreadKey = @"PCHTTPRequiresPublicAddress";

+ (void)setCurrentThreadRequiresPublicAddress:(BOOL)requiresPublic
{
    NSMutableDictionary *dictionary = [[NSThread currentThread] threadDictionary];
    if (requiresPublic) [dictionary setObject:[NSNumber numberWithBool:YES] forKey:PCHTTPRequiresPublicAddressThreadKey];
    else [dictionary removeObjectForKey:PCHTTPRequiresPublicAddressThreadKey];
}

static NSString *const PCHTTPReplyLimitThreadKey = @"PCHTTPReplyLimitSeconds";

+ (void)setCurrentThreadReplyLimitSeconds:(NSTimeInterval)seconds
{
    NSMutableDictionary *dictionary = [[NSThread currentThread] threadDictionary];
    if (seconds > 0.0 && seconds < PCHTTPRequestDeadlineSeconds) [dictionary setObject:[NSNumber numberWithDouble:MAX(1.0, seconds)] forKey:PCHTTPReplyLimitThreadKey];
    else [dictionary removeObjectForKey:PCHTTPReplyLimitThreadKey];
}

+ (NSTimeInterval)currentThreadReplyLimitSeconds
{
    id value = [[[NSThread currentThread] threadDictionary] objectForKey:PCHTTPReplyLimitThreadKey];
    double seconds = ([value isKindOfClass:[NSNumber class]] ? [value doubleValue] : 0.0);
    return (seconds >= 1.0 && seconds < PCHTTPRequestDeadlineSeconds ? seconds : PCHTTPRequestDeadlineSeconds);
}

static BOOL PCHTTPIPv4IsPrivate(unsigned long hostOrder)
{
    unsigned int a = (unsigned int)((hostOrder >> 24) & 0xff);
    unsigned int b = (unsigned int)((hostOrder >> 16) & 0xff);
    if (a == 0 || a == 10 || a == 127 || a >= 224) return YES;
    if (a == 169 && b == 254) return YES;
    if (a == 172 && b >= 16 && b <= 31) return YES;
    if (a == 192 && b == 168) return YES;
    if (a == 100 && b >= 64 && b <= 127) return YES;
    return NO;
}

BOOL PCHTTPSockaddrIsPrivate(const struct sockaddr *address)
{
    if (address == NULL) return YES;
    if (address->sa_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)address;
        return PCHTTPIPv4IsPrivate((unsigned long)ntohl(a->sin_addr.s_addr));
    }
#ifdef AF_INET6
    if (address->sa_family == AF_INET6) {
        const struct sockaddr_in6 *a6 = (const struct sockaddr_in6 *)address;
        const unsigned char *b = (const unsigned char *)&a6->sin6_addr;
        unsigned int i;
        BOOL allZero = YES, prefixZero = YES;
        for (i = 0; i < 16; i++) if (b[i] != 0) { allZero = NO; break; }
        if (allZero) return YES;                                     /* :: */
        for (i = 0; i < 10; i++) if (b[i] != 0) { prefixZero = NO; break; }
        if (prefixZero && b[10] == 0 && b[11] == 0 && b[12] == 0 && b[13] == 0 && b[14] == 0 && b[15] == 1) return YES;   /* ::1 */
        if ((b[0] & 0xfe) == 0xfc) return YES;                       /* fc00::/7 */
        if (b[0] == 0xfe && (b[1] & 0xc0) == 0x80) return YES;       /* fe80::/10 */
        if (b[0] == 0xff) return YES;                                /* ff00::/8 multicast */
        if (prefixZero && b[10] == 0xff && b[11] == 0xff) {          /* ::ffff:a.b.c.d */
            unsigned long mapped = ((unsigned long)b[12] << 24) | ((unsigned long)b[13] << 16) |
                                   ((unsigned long)b[14] << 8) | (unsigned long)b[15];
            return PCHTTPIPv4IsPrivate(mapped);
        }
        return NO;
    }
#endif
    return YES;
}

/* Rev5 closure S5 (W1-22-017): no CR, LF or NUL in a request-line or header field (request/header splitting). */
BOOL PCHTTPFieldIsSafe(NSString *value)
{
    NSUInteger i, n;
    if (value == nil) return YES;
    n = [value length];
    for (i = 0; i < n; i++) {
        unichar c = [value characterAtIndex:i];
        if (c == '\r' || c == '\n' || c == 0) return NO;
    }
    return YES;
}

/* Rev5 closure S5 (F6-007/W1-01-001/W1-22-009): header names that carry a credential. */
BOOL PCHTTPHeaderNameIsCredential(NSString *name)
{
    NSString *lower;
    if (name == nil) return NO;
    lower = [name lowercaseString];
    return ([lower isEqualToString:@"authorization"] || [lower isEqualToString:@"proxy-authorization"] ||
            [lower isEqualToString:@"x-api-key"] || [lower isEqualToString:@"api-key"]);
}

/* Rev5 wave 2 (W2P8-01): the wolfSSL results that mean the peer's certificate was rejected (a socket failure or a closed
 * connection during the handshake is not among them and stays a transient failure). */
BOOL PCHTTPWolfSSLErrorIsCertificateRejection(int wolfError)
{
    return (wolfError == ASN_NO_SIGNER_E || wolfError == ASN_SELF_SIGNED_E ||
            wolfError == ASN_BEFORE_DATE_E || wolfError == ASN_AFTER_DATE_E ||
            wolfError == DOMAIN_NAME_MISMATCH || wolfError == VERIFY_CERT_ERROR ||
            wolfError == VERIFY_SIGN_ERROR);
}

/* Rev5 closure S5 (W1-22-004): the Content-Length the response headers declare: -1 absent, -2 malformed or conflicting. */
int PCHTTPFinalHeader(const unsigned char *bytes, unsigned int length, unsigned int *start, unsigned int *end, int *status, NSString **error)
{
    unsigned int offset=0U;
    if (error!=NULL) *error=nil;
    while (offset<length) {
        unsigned int i, boundary=0U, lineEnd=0U;
        for (i=offset; i+3U<length; i++) if (bytes[i]=='\r' && bytes[i+1]=='\n' && bytes[i+2]=='\r' && bytes[i+3]=='\n') { boundary=i+4U; break; }
        if (boundary==0U) return 0;
        for (i=offset; i+1U<boundary; i++) if (bytes[i]=='\r' && bytes[i+1]=='\n') { lineEnd=i; break; }
        unsigned int codeAt=offset+5U, version=offset+5U;
        while (codeAt<lineEnd && bytes[codeAt]!=' ') codeAt++;
        while (version<codeAt && bytes[version]>='0' && bytes[version]<='9') version++;
        if (version==offset+5U || version>=codeAt || bytes[version]!='.') version=codeAt+1U;
        else { unsigned int minor=++version; while (version<codeAt && bytes[version]>='0' && bytes[version]<='9') version++; if (version==minor) version=codeAt+1U; }
        if (lineEnd==0U || lineEnd-offset<10U || memcmp(bytes+offset,"HTTP/",5)!=0 || version!=codeAt || codeAt+3U>=lineEnd ||
            bytes[codeAt+1U]<'0' || bytes[codeAt+1U]>'9' || bytes[codeAt+2U]<'0' || bytes[codeAt+2U]>'9' || bytes[codeAt+3U]<'0' || bytes[codeAt+3U]>'9' ||
            (codeAt+4U<lineEnd && bytes[codeAt+4U]!=' ')) {
            if (error!=NULL) *error=@"Malformed HTTP status line"; return -1;
        }
        int code=(bytes[codeAt+1U]-'0')*100+(bytes[codeAt+2U]-'0')*10+(bytes[codeAt+3U]-'0');
        if (code<100 || code>599) { if (error!=NULL) *error=@"Malformed HTTP status code"; return -1; }
        if (code==101) { if (error!=NULL) *error=@"HTTP protocol upgrade is not supported"; return -1; }
        if (code>=100 && code<200) { offset=boundary; continue; }
        if (start!=NULL) *start=offset;
        if (end!=NULL) *end=boundary;
        if (status!=NULL) *status=code;
        return 1;
    }
    return 0;
}

int PCHTTPChunkedTransferEncoding(const unsigned char *headerBytes, unsigned int headerLength)
{
    NSString *text=[[[NSString alloc] initWithBytes:headerBytes length:headerLength encoding:NSISOLatin1StringEncoding] autorelease];
    if (text==nil) return -1;
    NSArray *lines=[text componentsSeparatedByString:@"\r\n"];
    BOOL found=NO;
    for (NSUInteger i=1U;i<[lines count];i++) {
        NSString *line=[lines objectAtIndex:i];
        if ([line length]==0U) break;
        NSRange colon=[line rangeOfString:@":"];
        if (colon.location==NSNotFound) continue;
        NSString *name=[[line substringToIndex:colon.location] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        if ([name caseInsensitiveCompare:@"Transfer-Encoding"]!=NSOrderedSame) continue;
        if (found) return -1;
        found=YES;
        NSString *value=[[line substringFromIndex:colon.location+1U] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        if ([value caseInsensitiveCompare:@"chunked"]!=NSOrderedSame) return -1;
    }
    return found ? 1 : 0;
}

long long PCHTTPContentLengthOfHeaders(const unsigned char *headerBytes, unsigned int headerLength)
{
    unsigned int pos = 0;
    long long found = -1;
    static const char name[] = "content-length";
    const unsigned int nameLength = (unsigned int)(sizeof(name) - 1U);
    if (headerBytes == NULL) return -1;
    while (pos < headerLength) {
        unsigned int lineEnd = pos, k;
        while (lineEnd < headerLength && headerBytes[lineEnd] != '\n') lineEnd++;
        if (pos > 0 && lineEnd - pos > nameLength) {           /* the status line (pos 0) is never a header */
            BOOL match = YES;
            for (k = 0; k < nameLength; k++) {
                unsigned char c = headerBytes[pos + k];
                if (c >= 'A' && c <= 'Z') c = (unsigned char)(c - 'A' + 'a');
                if (c != (unsigned char)name[k]) { match = NO; break; }
            }
            if (match) {
                unsigned int v = pos + nameLength;
                long long value = 0;
                BOOL digits = NO;
                while (v < lineEnd && (headerBytes[v] == ' ' || headerBytes[v] == '\t')) v++;
                if (v < lineEnd && headerBytes[v] == ':') {
                    v++;
                    while (v < lineEnd && (headerBytes[v] == ' ' || headerBytes[v] == '\t')) v++;
                    while (v < lineEnd && headerBytes[v] >= '0' && headerBytes[v] <= '9') {
                        if (value > (0x7fffffffffffffffLL - 9LL) / 10LL) return -2;
                        value = value * 10LL + (long long)(headerBytes[v] - '0');
                        digits = YES;
                        v++;
                    }
                    while (v < lineEnd && (headerBytes[v] == ' ' || headerBytes[v] == '\t' || headerBytes[v] == '\r')) v++;
                    if (!digits || v != lineEnd) return -2;
                    if (found >= 0 && found != value) return -2;
                    found = value;
                }
            }
        }
        pos = lineEnd + 1U;
    }
    return found;
}

/* Rev5 closure S5 (F6-002/W1-22-003): the one strict dechunker.  Complete only with the zero-length terminal chunk; chunk
 * extensions (";...") are allowed; every data chunk must be followed by CRLF; trailers after the terminal chunk are ignored. */
NSData *PCHTTPDechunkedBody(NSData *chunkedData, NSString **errorMessage)
{
    const unsigned char *bytes = (const unsigned char *)[chunkedData bytes];
    unsigned int length = (unsigned int)[chunkedData length];
    unsigned int pos = 0;
    NSMutableData *result = [NSMutableData data];

    if (errorMessage != NULL) *errorMessage = nil;
    while (pos < length) {
        unsigned int lineEnd = pos, k;
        unsigned long chunkSize = 0;
        BOOL digits = NO;

        while (lineEnd + 1 < length && !(bytes[lineEnd] == '\r' && bytes[lineEnd + 1] == '\n')) lineEnd++;
        if (lineEnd + 1 >= length) {
            if (errorMessage != NULL) *errorMessage = @"Truncated chunked HTTP response: the body ended inside a chunk size line";
            return nil;
        }
        for (k = pos; k < lineEnd; k++) {
            unsigned char c = bytes[k];
            unsigned int digit;
            if (c >= '0' && c <= '9') digit = (unsigned int)(c - '0');
            else if (c >= 'a' && c <= 'f') digit = 10U + (unsigned int)(c - 'a');
            else if (c >= 'A' && c <= 'F') digit = 10U + (unsigned int)(c - 'A');
            else break;
            if (chunkSize > (0xFFFFFFFFUL >> 4)) { digits = NO; k = lineEnd + 1U; break; }
            chunkSize = (chunkSize << 4) | digit;
            digits = YES;
        }
        while (k < lineEnd && (bytes[k] == ' ' || bytes[k] == '\t')) k++;
        if (k < lineEnd && bytes[k] != ';') digits = NO;      /* only a chunk extension may follow the size */
        if (!digits) {
            if (errorMessage != NULL) *errorMessage = @"Invalid HTTP chunk size";
            return nil;
        }
        pos = lineEnd + 2;
        if (chunkSize == 0) {
            for (;;) {
                unsigned int trailerEnd=pos;
                while (trailerEnd+1U<length && !(bytes[trailerEnd]=='\r' && bytes[trailerEnd+1U]=='\n')) trailerEnd++;
                if (trailerEnd+1U>=length) { if (errorMessage!=NULL) *errorMessage=@"Truncated chunked HTTP response: incomplete trailer"; return nil; }
                if (trailerEnd==pos) return result;
                BOOL colon=NO;
                for (k=pos;k<trailerEnd;k++) if (bytes[k]==':') { colon=YES; break; }
                if (!colon || k==pos) { if (errorMessage!=NULL) *errorMessage=@"Malformed HTTP trailer"; return nil; }
                pos=trailerEnd+2U;
            }
        }
        if (chunkSize > (unsigned long)(length - pos)) {
            if (errorMessage != NULL) *errorMessage = @"Truncated chunked HTTP response: a chunk extends past the received data";
            return nil;
        }
        [result appendBytes:bytes + pos length:(unsigned int)chunkSize];
        pos += (unsigned int)chunkSize;
        if (pos + 1 >= length) {
            if (errorMessage != NULL) *errorMessage = @"Truncated chunked HTTP response: the body ended after a chunk";
            return nil;
        }
        if (bytes[pos] != '\r' || bytes[pos + 1] != '\n') {
            if (errorMessage != NULL) *errorMessage = @"Malformed HTTP chunk terminator";
            return nil;
        }
        pos += 2;
    }
    if (errorMessage != NULL)
        *errorMessage = @"Truncated chunked HTTP response: the terminal zero-length chunk is missing";
    return nil;
}

+ (void)retireCancelledRequestForOwnerToken:(NSString *)ownerToken
{
    if (ownerToken==nil) return;
    [pcHTTPCancellationLock lock];
    @try { if (![pcHTTPActiveOwnerToken isEqualToString:ownerToken]) [pcHTTPCancelledOwnerTokens removeObject:ownerToken]; }
    @finally { [pcHTTPCancellationLock unlock]; }
}

+ (void)cancelRequestForOwnerToken:(NSString *)ownerToken
{
    int socketFD = -1;
    if (![ownerToken isKindOfClass:[NSString class]] || [ownerToken length] == 0U)
        return;

    [pcHTTPCancellationLock lock];
    [pcHTTPCancelledOwnerTokens addObject:ownerToken];
    if ([pcHTTPActiveOwnerToken isEqualToString:ownerToken]) {
        pcHTTPCancellationRequested = 1;
        socketFD = pcHTTPActiveSocketFD;
        if (socketFD >= 0) shutdown(socketFD, SHUT_RDWR);
    }
    [pcHTTPCancellationLock unlock];
}

+ (void)initialize
{
    if (self == [PCHTTPClient class]) {
        if (pcHTTPClientLock == nil) pcHTTPClientLock = [[NSLock alloc] init];
        if (pcHTTPCancellationLock == nil) pcHTTPCancellationLock = [[NSLock alloc] init];
        if (pcHTTPCancelledOwnerTokens == nil) pcHTTPCancelledOwnerTokens = [[NSMutableSet alloc] init];
        wolfSSL_Init();
    }
}


+ (NSData *)getFromHost:(NSString *)host
                   port:(int)port
                   path:(NSString *)path
                headers:(NSDictionary *)headers
                 useTLS:(BOOL)useTLS
             statusCode:(int *)outStatusCode
                  error:(NSString **)errorMessage
{
    return [self sendRequestWithMethod:@"GET"
                                  host:host
                                  port:port
                                  path:path
                               headers:headers
                                  body:nil
                                useTLS:useTLS
                            statusCode:outStatusCode
                    responseHeaders:NULL
                                 error:errorMessage
                               failure:NULL];
}

+ (NSData *)getFromHost:(NSString *)host
                   port:(int)port
                   path:(NSString *)path
                headers:(NSDictionary *)headers
                 useTLS:(BOOL)useTLS
             statusCode:(int *)outStatusCode
        responseHeaders:(NSDictionary **)outResponseHeaders
                  error:(NSString **)errorMessage
                failure:(PCHTTPFailure *)outFailure
{
    return [self sendRequestWithMethod:@"GET"
                                  host:host
                                  port:port
                                  path:path
                               headers:headers
                                  body:nil
                                useTLS:useTLS
                            statusCode:outStatusCode
                       responseHeaders:outResponseHeaders
                                 error:errorMessage
                               failure:outFailure];
}

+ (NSData *)postToHost:(NSString *)host
                  port:(int)port
                  path:(NSString *)path
               headers:(NSDictionary *)headers
                  body:(NSData *)body
            statusCode:(int *)outStatusCode
                 error:(NSString **)errorMessage
{
    return [self postToHost:host
                       port:port
                       path:path
                    headers:headers
                       body:body
                     useTLS:YES
                 statusCode:outStatusCode
                      error:errorMessage];
}

+ (NSData *)postToHost:(NSString *)host
                  port:(int)port
                  path:(NSString *)path
               headers:(NSDictionary *)headers
                  body:(NSData *)body
                useTLS:(BOOL)useTLS
            statusCode:(int *)outStatusCode
                 error:(NSString **)errorMessage
{
    return [self postToHost:host port:port path:path headers:headers body:body useTLS:useTLS statusCode:outStatusCode error:errorMessage retryAfter:NULL failure:NULL];
}

+ (NSData *)postToHost:(NSString *)host port:(int)port path:(NSString *)path headers:(NSDictionary *)headers body:(NSData *)body useTLS:(BOOL)useTLS statusCode:(int *)outStatusCode error:(NSString **)errorMessage retryAfter:(NSString **)outRetryAfter failure:(PCHTTPFailure *)outFailure
{
    NSDictionary *responseHeaders=nil; NSData *result;
    if(outFailure!=NULL) *outFailure=PCHTTPFailureNone;
    if(outRetryAfter!=NULL) *outRetryAfter=nil;
    /* Rev5 wave 2 (W2P8-03): a POST whose body could not be encoded (nil) is refused here, before any connection; sending it would
     * transmit the request line and the Authorization header with no body. */
    if (body == nil) {
        if (outStatusCode != NULL) *outStatusCode = 0;
        if (errorMessage != NULL)
            *errorMessage = @"HTTP_REQUEST_BODY_MISSING: the POST body could not be encoded. Nothing was sent.";
        return nil;
    }
    result=[self sendRequestWithMethod:@"POST" host:host port:port path:path headers:headers body:body useTLS:useTLS statusCode:outStatusCode responseHeaders:&responseHeaders error:errorMessage failure:outFailure];
    if(outRetryAfter!=NULL) *outRetryAfter=[responseHeaders objectForKey:@"retry-after"];
    return result;
}

NSString *PCHTTPFailureName(PCHTTPFailure failure)
{
    switch (failure) {
    case PCHTTPFailureResolveNoName: return @"RESOLVE_NONAME";
    case PCHTTPFailureResolveTemporary: return @"RESOLVE_TEMPORARY";
    case PCHTTPFailureConnect: return @"CONNECT";
    case PCHTTPFailureTLS: return @"TLS";
    case PCHTTPFailureCancelled: return @"CANCELLED";
    case PCHTTPFailureTimeout: return @"TIMEOUT";
    case PCHTTPFailureIO: return @"IO";
    case PCHTTPFailureProtocol: return @"PROTOCOL";
    case PCHTTPFailurePrivateAddress: return @"PRIVATE_ADDRESS";
    case PCHTTPFailureCleartextCredential: return @"CLEARTEXT_CREDENTIAL";
    case PCHTTPFailureNone: return @"";
    }
    return @"";
}

/* G5C16 §4.4.7: the first failure class recorded for a request (later stages never overwrite an earlier cause). */
static void PCHTTPNoteFailure(PCHTTPFailure *outFailure, PCHTTPFailure failure)
{
    if (outFailure != NULL && *outFailure == PCHTTPFailureNone) *outFailure = failure;
}

+ (NSData *)sendRequestWithMethod:(NSString *)method
                             host:(NSString *)host
                             port:(int)port
                             path:(NSString *)path
                          headers:(NSDictionary *)headers
                             body:(NSData *)body
                           useTLS:(BOOL)useTLS
                       statusCode:(int *)outStatusCode
                  responseHeaders:(NSDictionary **)outResponseHeaders
                            error:(NSString **)errorMessage
                          failure:(PCHTTPFailure *)outFailure
{
    int socketFD = -1;
    PCTLSConnection tls;
    NSData *requestData = nil;
    NSMutableData *responseData = nil;
    unsigned char readBuffer[16384];
    BOOL cleanEOF = NO;
    NSString *readError = nil;
    NSData *bodyData = nil;
    NSString *parseError = nil;
    int statusCode = 0;
    BOOL tlsOpen = NO;
    NSTimeInterval requestDeadline = 0.0;
    NSString *ownerToken = [[[[NSThread currentThread] threadDictionary]
        objectForKey:PCHTTPRequestOwnerThreadKey] copy];

    memset(&tls, 0, sizeof(tls));
    tls.socketFD = -1;

    if (outStatusCode != NULL) *outStatusCode = 0;
    if (outResponseHeaders != NULL) *outResponseHeaders = nil;
    if (errorMessage != NULL) *errorMessage = nil;
    if (outFailure != NULL) *outFailure = PCHTTPFailureNone;

    if (host == nil || [host length] == 0) {
        if (errorMessage != NULL) *errorMessage = @"HTTP_REQUEST_FIELD_INVALID: no HTTP host was supplied. Nothing was sent.";   /* V58: deterministic (W2P8-01) */
        PCHTTPNoteFailure(outFailure, PCHTTPFailureProtocol);
        [ownerToken release];
        return nil;
    }
    if (path == nil || [path length] == 0) path = @"/";
    if (method == nil || [method length] == 0) method = @"GET";

    requestDeadline = PCHTTPMonotonicSeconds() +
        [PCHTTPClient currentThreadReplyLimitSeconds];

    while (![pcHTTPClientLock tryLock]) {
        BOOL cancelled;
        [pcHTTPCancellationLock lock]; cancelled=(ownerToken!=nil && [pcHTTPCancelledOwnerTokens containsObject:ownerToken]); [pcHTTPCancellationLock unlock];
        if (cancelled || PCHTTPDeadlineExpired(requestDeadline)) {
            if (errorMessage!=NULL) *errorMessage=(cancelled ? @"Request cancelled" : @"HTTP request deadline exceeded before connection setup");
            PCHTTPNoteFailure(outFailure,(cancelled ? ([method isEqual:@"POST"] ? PCHTTPFailureCancelled : PCHTTPFailureIO) : PCHTTPFailureTimeout));
            [ownerToken release]; return nil;
        }
        [NSThread sleepForTimeInterval:MIN(0.05,PCHTTPSecondsRemaining(requestDeadline))];
    }
    BOOL queuedCancelled;
    [pcHTTPCancellationLock lock];
    queuedCancelled=(ownerToken!=nil && [pcHTTPCancelledOwnerTokens containsObject:ownerToken]);
    if (!queuedCancelled) {
        [pcHTTPActiveOwnerToken release]; pcHTTPActiveOwnerToken=[ownerToken copy];
        pcHTTPActiveSocketFD=-1; pcHTTPCancellationRequested=0;
    }
    [pcHTTPCancellationLock unlock];
    if (queuedCancelled) {
        if(errorMessage)*errorMessage=@"Request cancelled";
        PCHTTPNoteFailure(outFailure,([method isEqual:@"POST"] ? PCHTTPFailureCancelled : PCHTTPFailureIO));
        [pcHTTPClientLock unlock]; [ownerToken release]; return nil;
    }
    @try {

    if (PCHTTPDeadlineExpired(requestDeadline)) {
        if (errorMessage != NULL)
            *errorMessage = @"HTTP request deadline exceeded before connection setup";
        PCHTTPNoteFailure(outFailure, PCHTTPFailureTimeout);
        goto done;
    }

    {   /* Rev5 closure S5 (F6-007/W1-01-001/W1-22-009): a credential header without TLS may reach only a loopback/LAN address. */
        BOOL cleartextCredential = NO;
        NSEnumerator *credentialKeys = [headers keyEnumerator];
        NSString *credentialKey = nil;
        while (!useTLS && (credentialKey = [credentialKeys nextObject]) != nil)
            if ([credentialKey isKindOfClass:[NSString class]] && PCHTTPHeaderNameIsCredential(credentialKey)) cleartextCredential = YES;
    socketFD = [self connectedSocketForHost:host
                                       port:port
                                   deadline:requestDeadline
                                privateOnly:cleartextCredential
                                      error:errorMessage
                                    failure:outFailure];
    }
    if (socketFD < 0) {
        if (pcHTTPCancellationRequested && ![method isEqual:@"POST"] && outFailure!=NULL) *outFailure=PCHTTPFailureIO;
        goto done;
    }
    (void)PCHTTPCandidate(socketFD,YES);
    if (pcHTTPCancellationRequested) { PCHTTPNoteFailure(outFailure, ([method isEqual:@"POST"] ? PCHTTPFailureCancelled : PCHTTPFailureIO)); goto done; }

    if (useTLS) {
        if (![self openTLSConnection:&tls
                                socketFD:socketFD
                                    host:host
                                deadline:requestDeadline
                                   error:errorMessage failure:([method isEqual:@"POST"] ? outFailure : NULL)]) {
            [self closeTLSConnection:&tls];
            socketFD = -1;
            PCHTTPNoteFailure(outFailure, (pcHTTPCancellationRequested && [method isEqual:@"POST"]) ? PCHTTPFailureCancelled : (PCHTTPDeadlineExpired(requestDeadline) ? PCHTTPFailureTimeout : PCHTTPFailureTLS));
            goto done;
        }
        tlsOpen = YES;
    }

    requestData = [self buildRequestWithMethod:method
                                          path:path
                                          host:host
                                       headers:headers
                                          body:body];
    if (requestData == nil) {   /* Rev5 closure S5 (W1-22-017) */
        if (errorMessage != NULL)
            *errorMessage = @"HTTP_REQUEST_FIELD_INVALID: the request method, path, host or a header contains CR, LF or NUL. Nothing was sent.";
        PCHTTPNoteFailure(outFailure, PCHTTPFailureProtocol);
        goto done;
    }

    if (useTLS) {
        if (![self writeAllData:requestData TLSConnection:&tls error:errorMessage]) {
            PCHTTPNoteFailure(outFailure, (pcHTTPCancellationRequested && [method isEqual:@"POST"]) ? PCHTTPFailureCancelled : (PCHTTPDeadlineExpired(requestDeadline) ? PCHTTPFailureTimeout : PCHTTPFailureIO));
            goto done;
        }
    }
    else {
        const unsigned char *bytes = (const unsigned char *)[requestData bytes];
        unsigned int total = (unsigned int)[requestData length];
        unsigned int sent = 0;

        while (sent < total) {
            int wrote;

            if (pcHTTPCancellationRequested) {
                if (errorMessage != NULL) *errorMessage = @"Request cancelled";
                PCHTTPNoteFailure(outFailure, ([method isEqual:@"POST"] ? PCHTTPFailureCancelled : PCHTTPFailureIO));
                goto done;
            }
            if (!PCHTTPConfigureSocketIOSlice(socketFD, requestDeadline)) {
                if (errorMessage != NULL)
                    *errorMessage = @"HTTP request deadline exceeded while sending request data";
                PCHTTPNoteFailure(outFailure, PCHTTPFailureTimeout);
                goto done;
            }

            wrote = (int)send(socketFD, bytes + sent, total - sent, 0);
            if (wrote > 0) {
                sent += (unsigned int)wrote;
                continue;
            }
            if (wrote < 0 && errno == EINTR)
                continue;
            if (wrote < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                if (PCHTTPDeadlineExpired(requestDeadline)) {
                    if (errorMessage != NULL)
                        *errorMessage = @"HTTP request deadline exceeded while sending request data";
                    PCHTTPNoteFailure(outFailure, PCHTTPFailureTimeout);
                    goto done;
                }
                continue;
            }
            if (errorMessage != NULL)
                *errorMessage = [NSString stringWithFormat:
                    @"HTTP write failed: %s", strerror(errno)];
            PCHTTPNoteFailure(outFailure, PCHTTPFailureIO);
            goto done;
        }
    }

    responseData = [NSMutableData data];

    while (!cleanEOF && !pcHTTPCancellationRequested) {
        int bytesRead = 0;

        if (useTLS) {
            bytesRead = [self readFromTLSConnection:&tls
                                             buffer:readBuffer
                                             length:(int)sizeof(readBuffer)
                                           cleanEOF:&cleanEOF
                                              error:&readError];
        }
        else {
            if (!PCHTTPConfigureSocketIOSlice(socketFD, requestDeadline)) {
                readError = @"HTTP request deadline exceeded while awaiting response data";
                break;
            }

            bytesRead = (int)recv(socketFD, readBuffer, sizeof(readBuffer), 0);
            if (pcHTTPCancellationRequested) {
                readError = @"Request cancelled";
                break;
            }
            if (bytesRead == 0) {
                cleanEOF = YES;
            }
            else if (bytesRead < 0) {
                if (errno == EINTR)
                    continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    if (PCHTTPDeadlineExpired(requestDeadline)) {
                        readError = @"HTTP request deadline exceeded while awaiting response data";
                        break;
                    }
                    continue;
                }
                readError = [NSString stringWithFormat:
                    @"HTTP read failed: %s", strerror(errno)];
                break;
            }
        }

        if (bytesRead <= 0) break;

        [responseData appendBytes:readBuffer length:(unsigned int)bytesRead];

        if ([responseData length] > (16U * 1024U * 1024U)) {
            readError = @"HTTP response exceeded Pantheon Code's 16 MB safety limit";
            break;
        }

        if ([self responseAppearsComplete:responseData])
            break;
    }

    if (pcHTTPCancellationRequested) {
        if (errorMessage != NULL) *errorMessage = @"Request cancelled";
        bodyData = nil;
        PCHTTPNoteFailure(outFailure, ([method isEqual:@"POST"] ? PCHTTPFailureCancelled : PCHTTPFailureIO));
        goto done;
    }

    if (readError != nil) {
        PCHTTPFailure readFailure=PCHTTPDeadlineExpired(requestDeadline) ? PCHTTPFailureTimeout :
            ([responseData length] > (16U * 1024U * 1024U) ? PCHTTPFailureProtocol : PCHTTPFailureIO);
        const unsigned char *raw=(const unsigned char *)[responseData bytes];
        unsigned int start=0U, end=0U; int finalStatus=0;
        if (PCHTTPFinalHeader(raw,(unsigned int)[responseData length],&start,&end,&finalStatus,NULL)==1) {
            NSData *headers=[NSData dataWithBytes:raw length:end];
            (void)[self parseHTTPResponse:headers statusCode:outStatusCode body:NULL responseHeaders:outResponseHeaders error:NULL];
        }
        if (errorMessage != NULL) *errorMessage = readError;
        PCHTTPNoteFailure(outFailure, readFailure);
        goto done;
    }

    if ([responseData length] == 0) {
        if (errorMessage != NULL) *errorMessage = @"No data received from server";
        PCHTTPNoteFailure(outFailure, ([method isEqual:@"POST"] ? PCHTTPFailureConnect : PCHTTPFailureProtocol));
        goto done;
    }

    if (![self parseHTTPResponse:responseData
                      statusCode:&statusCode
                            body:&bodyData
                 responseHeaders:outResponseHeaders
                           error:&parseError]) {
        if (outStatusCode != NULL) *outStatusCode = statusCode;
        if (errorMessage != NULL) *errorMessage = parseError;
        bodyData = nil;
        PCHTTPNoteFailure(outFailure, PCHTTPFailureProtocol);
        goto done;
    }

    if (outStatusCode != NULL) *outStatusCode = statusCode;

    if ((statusCode < 200 || statusCode >= 300) &&
        errorMessage != NULL) {
        NSString *retryAfter =
            PCHTTPHeaderValue(responseData, @"Retry-After");

        if (retryAfter != nil && [retryAfter length] > 0) {
            *errorMessage = [NSString stringWithFormat:
                @"Retry-After: %@", retryAfter];
        }
    }

done:;
    } @finally {
    /* Clear this run's published ownership before close so a later descriptor
     * reuse can never be cancelled by an earlier Session Stop. */
    [pcHTTPCancellationLock lock];
    if ((ownerToken == nil && pcHTTPActiveOwnerToken == nil) ||
        [pcHTTPActiveOwnerToken isEqualToString:ownerToken]) {
        pcHTTPActiveSocketFD = -1;
        [pcHTTPActiveOwnerToken release];
        pcHTTPActiveOwnerToken = nil;
        /* The outer request owner retires its cancellation after all redirects. */
        pcHTTPCancellationRequested = 0;
    }
    [pcHTTPCancellationLock unlock];
    if (tlsOpen || tls.context != NULL || tls.ssl != NULL) {
        [self closeTLSConnection:&tls];
        socketFD = -1;
    }
    if (socketFD >= 0) close(socketFD);
    [pcHTTPClientLock unlock];
    [ownerToken release];
    }
    return bodyData;
}

+ (int)connectedSocketForHost:(NSString *)host port:(int)port deadline:(NSTimeInterval)deadline privateOnly:(BOOL)privateOnly error:(NSString **)errorMessage failure:(PCHTTPFailure *)outFailure
{
    const char *hostUTF8 = [host UTF8String];
    char portString[16];
    struct addrinfo hints;
    struct addrinfo *results = NULL;
    struct addrinfo *addr = NULL;
    int socketFD = -1;
    int gaiResult;

    sprintf(portString, "%d", port);
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    if (!PCHTTPCandidate(-1,NO)) { if(errorMessage)*errorMessage=@"Request cancelled"; PCHTTPNoteFailure(outFailure,PCHTTPFailureCancelled); return -1; }
    gaiResult = getaddrinfo(hostUTF8, portString, &hints, &results);
    if (!PCHTTPCandidate(-1,NO)) { if (results!=NULL) freeaddrinfo(results); if(errorMessage)*errorMessage=@"Request cancelled"; PCHTTPNoteFailure(outFailure,PCHTTPFailureCancelled); return -1; }
    if (gaiResult != 0 || results == NULL) {
        if (results != NULL) freeaddrinfo(results);
        if (errorMessage != NULL) *errorMessage = [NSString stringWithFormat:@"Could not resolve %@", host];
        /* §4.4.7: only EAI_NONAME says the name does not exist; every other resolver failure is the network's. */
        PCHTTPNoteFailure(outFailure, (gaiResult == EAI_NONAME) ? PCHTTPFailureResolveNoName : PCHTTPFailureResolveTemporary);
        return -1;
    }

    if (PCHTTPDeadlineExpired(deadline)) {
        freeaddrinfo(results);
        if (errorMessage != NULL)
            *errorMessage = @"HTTP request deadline exceeded during host resolution";
        PCHTTPNoteFailure(outFailure, PCHTTPFailureTimeout);
        return -1;
    }

    {   /* Rev5 (F6-005/W1-22-007): public-only requests are checked on the addresses actually connected below. */
        BOOL publicOnly = [[[[NSThread currentThread] threadDictionary] objectForKey:PCHTTPRequiresPublicAddressThreadKey] boolValue];
        BOOL anyPublic = NO;
        if (publicOnly) {
            for (addr = results; addr != NULL; addr = addr->ai_next) if (!PCHTTPSockaddrIsPrivate(addr->ai_addr)) anyPublic = YES;
            if (!anyPublic) {
                freeaddrinfo(results);
                if (errorMessage != NULL) *errorMessage = [NSString stringWithFormat:@"%@ resolved only to non-public addresses", host];
                PCHTTPNoteFailure(outFailure, PCHTTPFailurePrivateAddress);
                return -1;
            }
        }
        if (privateOnly) {   /* Rev5 closure S5: a cleartext credential goes only to a loopback / LAN address */
            BOOL anyPrivate = NO;
            for (addr = results; addr != NULL; addr = addr->ai_next) if (PCHTTPSockaddrIsPrivate(addr->ai_addr)) anyPrivate = YES;
            if (!anyPrivate) {
                freeaddrinfo(results);
                if (errorMessage != NULL) *errorMessage = [NSString stringWithFormat:
                    @"CLEARTEXT_CREDENTIAL_REFUSED: %@ is a public Internet address and the base URL is plain http://. Pantheon Code sends an API key over plain HTTP only to a local or private-network (LAN) server; use an https:// base URL for this host. Nothing was sent.", host];
                PCHTTPNoteFailure(outFailure, PCHTTPFailureCleartextCredential);
                return -1;
            }
        }
    for (addr = results; addr != NULL && socketFD < 0; addr = addr->ai_next) {
        int fd;
        if (PCHTTPDeadlineExpired(deadline) || !PCHTTPCandidate(-1,NO)) break;
        if (publicOnly && PCHTTPSockaddrIsPrivate(addr->ai_addr)) continue;   /* never connect a non-public address */
        if (privateOnly && !PCHTTPSockaddrIsPrivate(addr->ai_addr)) continue; /* never send a cleartext credential to a public address */
        fd = socket(addr->ai_family, addr->ai_socktype, addr->ai_protocol);
        if (fd < 0) continue;

        {
            int noSigPipe = 1;
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, sizeof(noSigPipe));
        }

        {
            int originalFlags = fcntl(fd, F_GETFL, 0);
            int connectResult;
            if (originalFlags < 0 || fcntl(fd, F_SETFL, originalFlags | O_NONBLOCK)<0 || !PCHTTPCandidate(fd,YES)) { (void)PCHTTPCandidate(fd,NO); close(fd); if (!PCHTTPCandidate(-1,NO)) break; continue; }
            connectResult = connect(fd, addr->ai_addr, addr->ai_addrlen);
            if (connectResult < 0 && errno == EINPROGRESS) {
                fd_set writeSet;
                struct timeval timeout;
                do {
                    if (!PCHTTPCandidate(-1,NO) || PCHTTPDeadlineExpired(deadline)) { connectResult=-1; break; }
                    FD_ZERO(&writeSet); FD_SET(fd,&writeSet);
                    PCHTTPTimevalForDeadline(deadline,&timeout);
                    if (timeout.tv_sec>0 || timeout.tv_usec>100000) { timeout.tv_sec=0; timeout.tv_usec=100000; }
                    connectResult=select(fd+1,NULL,&writeSet,NULL,&timeout);
                } while (connectResult==0 || (connectResult<0 && errno==EINTR));
                if (connectResult > 0 && FD_ISSET(fd, &writeSet)) {
                    int socketError = 0;
                    socklen_t socketErrorLength = sizeof(socketError);
                    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &socketError, &socketErrorLength) == 0 && socketError == 0)
                        connectResult = 0;
                    else
                        connectResult = -1;
                } else {
                    connectResult = -1;
                }
            }
            if (originalFlags >= 0) fcntl(fd, F_SETFL, originalFlags);
            if (connectResult == 0 &&
                PCHTTPConfigureSocketIOSlice(fd, deadline)) {
                socketFD = fd;
            }
            else { (void)PCHTTPCandidate(fd,NO); close(fd); }
            if (!PCHTTPCandidate(-1,NO)) break;
        }
    }
    }
    freeaddrinfo(results);
    if (!PCHTTPCandidate(-1,NO)) { if (socketFD>=0) { (void)PCHTTPCandidate(socketFD,NO); close(socketFD); } if(errorMessage)*errorMessage=@"Request cancelled"; PCHTTPNoteFailure(outFailure,PCHTTPFailureCancelled); return -1; }

    if (socketFD < 0) {
        PCHTTPNoteFailure(outFailure, PCHTTPDeadlineExpired(deadline) ? PCHTTPFailureTimeout : PCHTTPFailureConnect);
        if (errorMessage != NULL) {
            if (PCHTTPDeadlineExpired(deadline))
                *errorMessage = @"HTTP request deadline exceeded during connection setup";
            else
                *errorMessage = [NSString stringWithFormat:@"Could not connect to %@:%d", host, port];
        }
    }
    return socketFD;
}

+ (BOOL)openTLSConnection:(PCTLSConnection *)connection socketFD:(int)socketFD host:(NSString *)host deadline:(NSTimeInterval)deadline error:(NSString **)errorMessage failure:(PCHTTPFailure *)failure
{
    NSString *caPath = [[[NSBundle mainBundle] pathForResource:@"cacert" ofType:@"pem"] retain];
    const char *hostUTF8 = [host UTF8String];
    int result;

    memset(connection, 0, sizeof(*connection));
    connection->socketFD = socketFD;
    connection->requestDeadline = deadline;

    if (caPath == nil) {
        if (errorMessage != NULL) *errorMessage = @"TLS_SETUP_FAILED: the bundled CA certificate file cacert.pem was not found";
        return NO;
    }

    connection->context = wolfSSL_CTX_new(wolfTLS_client_method());
    if (connection->context == NULL) {
        [caPath release];
        if (errorMessage != NULL) *errorMessage = @"TLS_SETUP_FAILED: could not create the wolfSSL client context";
        return NO;
    }

    wolfSSL_CTX_set_verify(connection->context, SSL_VERIFY_PEER, NULL);
    result = wolfSSL_CTX_load_verify_locations(connection->context, [caPath fileSystemRepresentation], NULL);
    [caPath release];
    if (result != SSL_SUCCESS) {
        if (errorMessage != NULL) *errorMessage = @"TLS_SETUP_FAILED: wolfSSL could not load Pantheon Code's CA certificate bundle";
        [self closeTLSConnection:connection];
        return NO;
    }

    connection->ssl = wolfSSL_new(connection->context);
    if (connection->ssl == NULL) {
        if (errorMessage != NULL) *errorMessage = @"TLS_SETUP_FAILED: could not create the wolfSSL session";
        [self closeTLSConnection:connection];
        return NO;
    }

    wolfSSL_set_fd(connection->ssl, socketFD);
    wolfSSL_UseSNI(connection->ssl, WOLFSSL_SNI_HOST_NAME, hostUTF8, (unsigned short)strlen(hostUTF8));
    if (wolfSSL_check_domain_name(connection->ssl, hostUTF8) != SSL_SUCCESS) {
        if (errorMessage != NULL) *errorMessage = @"TLS_SETUP_FAILED: could not configure TLS hostname verification";
        [self closeTLSConnection:connection];
        return NO;
    }

    for (;;) {
        int code;

        if (pcHTTPCancellationRequested) {
            if (errorMessage != NULL) *errorMessage = @"Request cancelled";
            [self closeTLSConnection:connection];
            return NO;
        }

        if (!PCHTTPConfigureSocketIOSlice(socketFD, deadline)) {
            if (errorMessage != NULL)
                *errorMessage = @"HTTPS request deadline exceeded during TLS handshake";
            [self closeTLSConnection:connection];
            return NO;
        }

        result = wolfSSL_connect(connection->ssl);
        if (result == SSL_SUCCESS)
            break;

        if (pcHTTPCancellationRequested) {
            if (errorMessage != NULL) *errorMessage = @"Request cancelled";
            [self closeTLSConnection:connection];
            return NO;
        }

        code = wolfSSL_get_error(connection->ssl, result);
        if (PCHTTPIsTransientWolfSSLError(code)) {
            if (PCHTTPDeadlineExpired(deadline)) {
                if (errorMessage != NULL)
                    *errorMessage = @"HTTPS request deadline exceeded during TLS handshake";
                [self closeTLSConnection:connection];
                return NO;
            }
            continue;
        }

        PCHTTPNoteFailure(failure, (code==SOCKET_ERROR_E || code==WOLFSSL_ERROR_SYSCALL) ? PCHTTPFailureIO : PCHTTPFailureTLS);
        if (errorMessage != NULL) {
            NSString *handshakeText = [self wolfSSLErrorForOperation:@"TLS connection"
                                                                 ssl:connection->ssl
                                                              result:result];
            /* Rev5 wave 2 (W2P8-01): a rejected certificate is the same on every attempt. */
            *errorMessage = (PCHTTPWolfSSLErrorIsCertificateRejection(code)
                ? [@"TLS_VERIFICATION_FAILED: " stringByAppendingString:handshakeText] : handshakeText);
        }
        [self closeTLSConnection:connection];
        return NO;
    }

    return YES;
}

+ (void)closeTLSConnection:(PCTLSConnection *)connection
{
    if (connection == NULL) return;
    if (connection->ssl != NULL) {
        if (!pcHTTPCancellationRequested)
            wolfSSL_shutdown(connection->ssl);
        wolfSSL_free(connection->ssl);
        connection->ssl = NULL;
    }
    if (connection->context != NULL) {
        wolfSSL_CTX_free(connection->context);
        connection->context = NULL;
    }
    if (connection->socketFD >= 0) {
        (void)PCHTTPCandidate(connection->socketFD,NO);
        close(connection->socketFD);
        connection->socketFD = -1;
    }
}

+ (BOOL)writeAllData:(NSData *)data TLSConnection:(PCTLSConnection *)connection error:(NSString **)errorMessage
{
    const unsigned char *bytes = (const unsigned char *)[data bytes];
    unsigned int total = (unsigned int)[data length];
    unsigned int sent = 0;
    while (sent < total) {
        int result;
        int code;

        if (pcHTTPCancellationRequested) {
            if (errorMessage != NULL) *errorMessage = @"Request cancelled";
            return NO;
        }
        if (!PCHTTPConfigureSocketIOSlice(connection->socketFD,
                                          connection->requestDeadline)) {
            if (errorMessage != NULL)
                *errorMessage = @"HTTPS request deadline exceeded while sending request data";
            return NO;
        }

        result = wolfSSL_write(connection->ssl, bytes + sent,
                               (int)(total - sent));
        if (result > 0) {
            sent += (unsigned int)result;
            continue;
        }

        if (pcHTTPCancellationRequested) {
            if (errorMessage != NULL) *errorMessage = @"Request cancelled";
            return NO;
        }

        code = wolfSSL_get_error(connection->ssl, result);
        if (PCHTTPIsTransientWolfSSLError(code)) {
            if (PCHTTPDeadlineExpired(connection->requestDeadline)) {
                if (errorMessage != NULL)
                    *errorMessage = @"HTTPS request deadline exceeded while sending request data";
                return NO;
            }
            continue;
        }

        if (errorMessage != NULL)
            *errorMessage = [self wolfSSLErrorForOperation:@"HTTPS write"
                                                       ssl:connection->ssl
                                                    result:result];
        return NO;
    }
    return YES;
}

+ (int)readFromTLSConnection:(PCTLSConnection *)connection buffer:(unsigned char *)buffer length:(int)length cleanEOF:(BOOL *)cleanEOF error:(NSString **)errorMessage
{
    for (;;) {
        int result;
        int code;

        if (pcHTTPCancellationRequested) {
            if (errorMessage != NULL) *errorMessage = @"Request cancelled";
            return -1;
        }
        if (!PCHTTPConfigureSocketIOSlice(connection->socketFD,
                                          connection->requestDeadline)) {
            if (errorMessage != NULL)
                *errorMessage = @"HTTPS request deadline exceeded while awaiting response data";
            return -1;
        }

        result = wolfSSL_read(connection->ssl, buffer, length);

        if (pcHTTPCancellationRequested) {
            if (errorMessage != NULL) *errorMessage = @"Request cancelled";
            return -1;
        }
        if (result > 0)
            return result;
        if (result == 0) {
            if (cleanEOF != NULL) *cleanEOF = YES;
            return 0;
        }

        code = wolfSSL_get_error(connection->ssl, result);
        if (code == WOLFSSL_ERROR_ZERO_RETURN) {
            if (cleanEOF != NULL) *cleanEOF = YES;
            return 0;
        }

        if (PCHTTPIsTransientWolfSSLError(code)) {
            if (PCHTTPDeadlineExpired(connection->requestDeadline)) {
                if (errorMessage != NULL)
                    *errorMessage = @"HTTPS request deadline exceeded while awaiting response data";
                return -1;
            }
            continue;
        }

        if (errorMessage != NULL)
            *errorMessage = [self wolfSSLErrorForOperation:@"HTTPS read"
                                                       ssl:connection->ssl
                                                    result:result];
        return -1;
    }
}

+ (NSString *)wolfSSLErrorForOperation:(NSString *)operation ssl:(WOLFSSL *)ssl result:(int)result
{
    int wolfError = wolfSSL_get_error(ssl, result);
    char buffer[WOLFSSL_MAX_ERROR_SZ];
    memset(buffer, 0, sizeof(buffer));
    wolfSSL_ERR_error_string((unsigned long)wolfError, buffer);
    return [NSString stringWithFormat:@"%@ failed (wolfSSL error %d: %s)", operation, wolfError, buffer];
}

+ (NSData *)buildRequestWithMethod:(NSString *)method
                               path:(NSString *)path
                               host:(NSString *)host
                            headers:(NSDictionary *)headers
                               body:(NSData *)body
{
    BOOL hasAccept = NO;
    NSEnumerator *acceptKeys = [headers keyEnumerator];
    NSString *acceptKey = nil;
    /* Rev5 closure S5 (W1-22-017): a CR/LF/NUL in any request-line or header field would split the request; refuse (nil). */
    if (!PCHTTPFieldIsSafe(method) || !PCHTTPFieldIsSafe(path) || !PCHTTPFieldIsSafe(host)) return nil;
    {
        NSEnumerator *checkKeys = [headers keyEnumerator];
        id checkKey = nil;
        while ((checkKey = [checkKeys nextObject]) != nil) {
            id checkValue = [headers objectForKey:checkKey];
            if (![checkKey isKindOfClass:[NSString class]] || !PCHTTPFieldIsSafe(checkKey) ||
                ([checkValue isKindOfClass:[NSString class]] && !PCHTTPFieldIsSafe(checkValue))) return nil;
        }
    }
    while ((acceptKey = [acceptKeys nextObject]) != nil) {
        if ([acceptKey caseInsensitiveCompare:@"Accept"] == NSOrderedSame) {
            hasAccept = YES;
            break;
        }
    }

    NSMutableString *request = [NSMutableString stringWithFormat:
        @"%@ %@ HTTP/1.1\r\nHost: %@\r\nConnection: close\r\nUser-Agent: PantheonCode/0.1\r\n",
        method, path, host];
    if (!hasAccept) [request appendString:@"Accept: application/json\r\n"];

    BOOL hasContentType = NO;
    NSEnumerator *keys = [headers keyEnumerator];
    NSString *key = nil;

    while ((key = [keys nextObject]) != nil) {
        id value = [headers objectForKey:key];
        if (value == nil) continue;

        if ([key caseInsensitiveCompare:@"Content-Type"] == NSOrderedSame)
            hasContentType = YES;

        [request appendFormat:@"%@: %@\r\n", key, value];
    }

    if (body != nil) {
        if (!hasContentType)
            [request appendString:@"Content-Type: application/json\r\n"];

        [request appendFormat:@"Content-Length: %u\r\n",
            (unsigned int)[body length]];
    }

    [request appendString:@"\r\n"];

    NSMutableData *requestData = [NSMutableData dataWithData:
        [request dataUsingEncoding:NSUTF8StringEncoding]];

    if (body != nil)
        [requestData appendData:body];

    return requestData;
}

 + (BOOL)responseAppearsComplete:(NSData *)rawResponse
{
    const unsigned char *bytes=(const unsigned char *)[rawResponse bytes];
    unsigned int length=(unsigned int)[rawResponse length], start=0U, end=0U;
    int status=0, header=PCHTTPFinalHeader(bytes,length,&start,&end,&status,NULL);
    if (header<0) return YES; /* let the parser report the protocol failure */
    if (header==0) return NO;
    if (status==204 || status==304) return YES;
    int transfer=PCHTTPChunkedTransferEncoding(bytes+start,end-start);
    if (transfer<0) return YES;
    if (transfer==1) {
        NSAutoreleasePool *probePool=[[NSAutoreleasePool alloc] init];
        NSData *body=[NSData dataWithBytes:bytes+end length:length-end];
        NSString *failure=nil;
        BOOL complete=(PCHTTPDechunkedBody(body,&failure)!=nil);
        if (!complete) complete=(failure!=nil && ![failure hasPrefix:@"Truncated"]);
        [probePool drain];
        return complete;
    }
    long long declared=PCHTTPContentLengthOfHeaders(bytes+start,end-start);
    if (declared==-2) return YES;
    if (declared>=0) return ((unsigned long long)(length-end)>=(unsigned long long)declared);
    return NO;
}


+ (BOOL)parseHTTPResponse:(NSData *)rawResponse statusCode:(int *)outStatusCode body:(NSData **)outBody responseHeaders:(NSDictionary **)outResponseHeaders error:(NSString **)errorMessage
{
    const unsigned char *bytes = (const unsigned char *)[rawResponse bytes];
    unsigned int length = (unsigned int)[rawResponse length];
    unsigned int headerStart = 0, headerEnd = 0;
    NSString *headersText = nil;
    NSArray *lines = nil;
    int statusCode = 0;
    NSData *body = nil;

    if (PCHTTPFinalHeader(bytes,length,&headerStart,&headerEnd,&statusCode,errorMessage)!=1) {
        if (errorMessage!=NULL && *errorMessage==nil) *errorMessage=@"Malformed HTTP response: final headers were incomplete";
        return NO;
    }
    headersText = [[[NSString alloc] initWithBytes:bytes+headerStart length:headerEnd-headerStart encoding:NSISOLatin1StringEncoding] autorelease];
    lines = [headersText componentsSeparatedByString:@"\r\n"];

    if (outResponseHeaders != NULL) {
        NSMutableDictionary *parsedHeaders = [NSMutableDictionary dictionary];
        unsigned int lineIndex;
        for (lineIndex = 1; lineIndex < [lines count]; lineIndex++) {
            NSString *line = [lines objectAtIndex:lineIndex];
            NSRange colon = [line rangeOfString:@":"];
            if (colon.location == NSNotFound) continue;
            NSString *name = [[[line substringToIndex:colon.location]
                stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] lowercaseString];
            NSString *value = [[line substringFromIndex:colon.location + 1]
                stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
            if ([name length] > 0 && value != nil) [parsedHeaders setObject:value forKey:name];
        }
        *outResponseHeaders = parsedHeaders;
    }
    if (outStatusCode != NULL) *outStatusCode = statusCode;
    if (outBody == NULL) return YES;

    body = [NSData dataWithBytes:bytes + headerEnd length:length - headerEnd];
    int transfer=PCHTTPChunkedTransferEncoding(bytes+headerStart,headerEnd-headerStart);
    if (transfer<0) { if (errorMessage!=NULL) *errorMessage=@"Unsupported or malformed HTTP Transfer-Encoding"; return NO; }
    if (statusCode==204 || statusCode==304) body=[NSData data];
    else if (transfer==1) {
        body = [self dechunkBody:body error:errorMessage];
        if (body == nil) return NO;
    }
    else if (!(statusCode >= 100 && statusCode < 200) && statusCode != 204 && statusCode != 304) {
        /* Rev5 closure S5 (W1-22-004): a Content-Length body cut short by EOF is truncated, never a shorter success. */
        long long declared = PCHTTPContentLengthOfHeaders(bytes+headerStart, headerEnd-headerStart);
        if (declared == -2) {
            if (errorMessage != NULL) *errorMessage = @"Malformed HTTP response: invalid or conflicting Content-Length";
            return NO;
        }
        if (declared >= 0 && (unsigned long long)[body length] < (unsigned long long)declared) {
            if (errorMessage != NULL) *errorMessage = [NSString stringWithFormat:
                @"Truncated HTTP response: received %u of the %lld body bytes the server declared",
                (unsigned int)[body length], declared];
            return NO;
        }
        if (declared >= 0 && (unsigned long long)[body length] > (unsigned long long)declared)
            body = [body subdataWithRange:NSMakeRange(0, (NSUInteger)declared)];
    }

    if (outBody != NULL) *outBody = body;
    return YES;
}

+ (NSData *)dechunkBody:(NSData *)chunkedData error:(NSString **)errorMessage
{
    return PCHTTPDechunkedBody(chunkedData, errorMessage);
}

@end

/* ========================================================================== */
/* PANTHEON_NGROK_CONNECTOR                                                */
/* PANTHEON_NGROK_PROTOCOL_CONFORMANCE                           */
/*                                                                            */
/* A deliberately narrow ngrok Agent-protocol client for Leopard/PPC.         */
/*                                                                            */
/* The implementation is kept in this existing compilation unit so applying   */
/* the V3.5.4 overlay does not mutate PantheonCode.xcodeproj.  It implements   */
/* only the protocol surface needed to publish Pantheon's existing HTTP        */
/* Remote Observer on 127.0.0.1:8765.  It provides no arbitrary destination,   */
/* shell, SOCKS, LAN-routing or generic TCP-forwarding facility.               */
/* ========================================================================== */

NSString * const PCNgrokConnectorDidChangeNotification =
    @"PantheonCode.NgrokConnectorDidChange";

static NSString * const PCNgrokAgentHost = @"connect.ngrok-agent.com";
static const int PCNgrokAgentPort = 443;
static const uint32_t PCNgrokMuxDefaultWindow = 0x40000U; /* 256 KiB */
static const uint32_t PCNgrokMuxMaxFrame = 0x00ffffffU;
static const uint32_t PCNgrokHeartbeatType = 0xffffffffU;
static const uint32_t PCNgrokAuthType = 0U;
static const uint32_t PCNgrokBindType = 1U;
static const uint32_t PCNgrokProxyType = 3U;
static const uint32_t PCNgrokRestartType = 4U;
static const uint32_t PCNgrokStopType = 5U;
static const uint32_t PCNgrokUpdateType = 6U;
static const uint32_t PCNgrokStopTunnelType = 9U;
static const NSTimeInterval PCNgrokHeartbeatInterval = 10.0;
static const NSTimeInterval PCNgrokHeartbeatTolerance = 15.0;
static const NSTimeInterval PCNgrokConnectTimeout = 15.0;
static const NSTimeInterval PCNgrokRPCTimeout = 30.0;
static const unsigned int PCNgrokMaxStreams = 16U;
static const NSUInteger PCNgrokMaxBufferedWireBytes = 2U * 1024U * 1024U;
static const NSUInteger PCNgrokMaxProxyHeaderBytes = 64U * 1024U;
static const NSUInteger PCNgrokIOChunk = 16U * 1024U;

/* ngrok's Agent SDK pins this root for connect.ngrok-agent.com.  Keeping the
 * same root makes validation independent of Leopard's obsolete system trust
 * store and mirrors the official embedded-agent trust boundary. */
static const char PCNgrokRootCAPEM[] =
"-----BEGIN CERTIFICATE-----\n"
"MIID4TCCAsmgAwIBAgIUZqF2AkB17pISojTndgc2U5BDt74wDQYJKoZIhvcNAQEL\n"
"BQAwbzEQMA4GA1UEAwwHUm9vdCBDQTENMAsGA1UECwwEcHJvZDESMBAGA1UECgwJ\n"
"bmdyb2sgSW5jMRYwFAYDVQQHDA1TYW4gRnJhbmNpc2NvMRMwEQYDVQQIDApDYWxp\n"
"Zm9ybmlhMQswCQYDVQQGEwJVUzAgFw0yMjA4MzExNTE3MjFaGA80NzYwMDcyODE1\n"
"MTcyMVowbzEQMA4GA1UEAwwHUm9vdCBDQTENMAsGA1UECwwEcHJvZDESMBAGA1UE\n"
"CgwJbmdyb2sgSW5jMRYwFAYDVQQHDA1TYW4gRnJhbmNpc2NvMRMwEQYDVQQIDApD\n"
"YWxpZm9ybmlhMQswCQYDVQQGEwJVUzCCASIwDQYJKoZIhvcNAQEBBQADggEPADCC\n"
"AQoCggEBAMPkZpOguChG8QXfp1eCu21wipptiWO9U6F2DRf5ln8XXAAokZyfo4IZ\n"
"795G+KdkEbq4KxSXHehhKQFDwlFnzIkZsDu6PHabXsutAmNLmoRQzsETTdh3gMEJ\n"
"JiCW+mtqmbWPH22GXnUXxe5R6dWbkXqrITy6nFpZWdFbKmo9/1VoyWdIgcXujq2D\n"
"aNCWm2BoQ9seCebc5+6gF2syXzvoKVZ4qg6O1anCl1K0ZH/2mDXu/22O2U4Tr/j7\n"
"6Da1Y7TWZYDU2dIz+tyfTOMrlaxXyxxmXewzOpYjBiHisfPpz7AtrTlAzaEVVhRk\n"
"c86vC2h42zqH8Jv0fjJdfMkVXe3eegECAwEAAaNzMHEwHQYDVR0OBBYEFNxeUxPI\n"
"M8G7cX0DhFc81pLD4W+HMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEG\n"
"MC8GA1UdHwQoMCYwJKAioCCGHmh0dHA6Ly9jcmwubmdyb2suY29tL25ncm9rLmNy\n"
"bDANBgkqhkiG9w0BAQsFAAOCAQEAChXl+eYIQbn0OOHLuCBvXxDKHqccJLPaxJR1\n"
"LeWj8HjWbyLXnS405YNn84NFirpYzemeYSex+os92kjjLhBXEOIEpAE9JebDk7N5\n"
"X4xSOkS7vrOepX4JFNhqVdxut7pqEmuj1Xf7KhHtFquFM5fhLJHnWEJGWOTRbRVp\n"
"KWqZI/HzaltSbgiikf3S2qu6oZHph/BpueCqLKwvJziPQGE+cYdYQzRKPJZbuorj\n"
"+CnYUXd7kHC3RZzs6egVIvUYy+bGgv1CeeAm9EccL2RmPkSzThOo6oXBLR50Zlke\n"
"1x7y/5om6zp9vGTW4PWVAW/VWw1x4zxtSQ7NrP1Ldh7Xmnb7sw==\n"
"-----END CERTIFICATE-----\n";

@interface PCNgrokMuxStream : NSObject
{
@public
    uint32_t streamID;
    uint32_t streamType;
    uint32_t sendWindow;
    uint32_t receiveWindow;
    BOOL localInitiated;
    BOOL typeKnown;
    BOOL needsSyn;
    BOOL remoteFin;
    BOOL localFin;
    BOOL reset;
    BOOL resetLocally; /* RST we sent must never be blamed on ngrok. */
    uint32_t resetErrorCode;
    BOOL proxyHeaderLengthKnown;
    uint64_t proxyHeaderLength;
    BOOL proxyHeaderParsed;
    int localSocketFD;
    BOOL localWriteShutdown;
    NSMutableData *inputBuffer;
}
- (id)initWithStreamID:(uint32_t)value localInitiated:(BOOL)local type:(uint32_t)type;
@end

@implementation PCNgrokMuxStream
- (id)initWithStreamID:(uint32_t)value localInitiated:(BOOL)local type:(uint32_t)type
{
    self = [super init];
    if (self != nil) {
        streamID = value;
        streamType = type;
        sendWindow = PCNgrokMuxDefaultWindow;
        receiveWindow = PCNgrokMuxDefaultWindow;
        localInitiated = local;
        typeKnown = local;
        needsSyn = local;
        remoteFin = NO;
        localFin = NO;
        reset = NO;
        resetLocally = NO;
        resetErrorCode = 0U;
        proxyHeaderLengthKnown = NO;
        proxyHeaderLength = 0ULL;
        proxyHeaderParsed = NO;
        localSocketFD = -1;
        localWriteShutdown = NO;
        inputBuffer = [[NSMutableData alloc] init];
    }
    return self;
}
- (void)dealloc
{
    if (localSocketFD >= 0) {
        shutdown(localSocketFD, SHUT_RDWR);
        close(localSocketFD);
        localSocketFD = -1;
    }
    [inputBuffer release];
    [super dealloc];
}
@end

typedef struct {
    PCNgrokConnector *owner; /* assign; worker thread target retains owner */
    int socketFD;
    WOLFSSL_CTX *context;
    WOLFSSL *ssl;
    NSMutableData *wireInput;
    NSMutableDictionary *streams;
    uint32_t nextLocalStreamID;
    uint32_t lastRemoteStreamID;
    uint32_t heartbeatStreamID;
    uint32_t heartbeatNonce;
    BOOL heartbeatOutstanding;
    NSTimeInterval heartbeatSentAt;
    NSTimeInterval nextHeartbeatAt;
    NSTimeInterval lastHeartbeatAckAt;
} PCNgrokSession;

@interface PCNgrokConnector (Private)
- (void)connectorThreadMain:(id)unused;
- (BOOL)ngrokStopRequested;
- (void)setNgrokTransportSocketFD:(int)socketFD;
- (void)setNgrokConnected:(BOOL)connected
                publicURL:(NSString *)publicURL
                   status:(NSString *)status
                    error:(NSString *)error;
- (BOOL)sleepForReconnectDelay:(NSTimeInterval)seconds;
- (NSString *)ngrokAuthtokenForRedaction;
- (NSString *)ngrokLocalHost;
- (int)ngrokLocalPort;
@end

static uint32_t PCNgrokReadBE32(const unsigned char *p)
{
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

static void PCNgrokWriteBE32(unsigned char *p, uint32_t value)
{
    p[0] = (unsigned char)((value >> 24) & 0xffU);
    p[1] = (unsigned char)((value >> 16) & 0xffU);
    p[2] = (unsigned char)((value >> 8) & 0xffU);
    p[3] = (unsigned char)(value & 0xffU);
}

static uint64_t PCNgrokReadLE64(const unsigned char *p)
{
    uint64_t value = 0ULL;
    unsigned int i;
    for (i = 0U; i < 8U; i++)
        value |= ((uint64_t)p[i]) << (8U * i);
    return value;
}

static NSString *PCNgrokMuxErrorName(uint32_t errorCode)
{
    switch (errorCode) {
        case 0U: return @"NoError";
        case 1U: return @"ProtocolError";
        case 2U: return @"InternalError";
        case 3U: return @"FlowControlError";
        case 4U: return @"StreamClosed";
        case 5U: return @"StreamRefused";
        case 6U: return @"StreamCancelled";
        case 7U: return @"StreamReset";
        case 8U: return @"FrameSizeError";
        case 9U: return @"AcceptQueueFull";
        case 10U: return @"EnhanceYourCalm";
        case 11U: return @"RemoteGoneAway";
        case 12U: return @"StreamsExhausted";
        case 13U: return @"WriteTimeout";
        case 14U: return @"SessionClosed";
        case 15U: return @"PeerEOF";
        case 255U: return @"ErrorUnknown";
        default: return @"UnknownError";
    }
}

static NSString *PCNgrokRPCTypeName(uint32_t type)
{
    if (type == PCNgrokAuthType) return @"AUTH";
    if (type == PCNgrokBindType) return @"BIND";
    return [NSString stringWithFormat:@"RPC type %u", (unsigned int)type];
}

static NSString *PCNgrokSafeError(PCNgrokConnector *owner, NSString *value)
{
    NSString *token = nil;
    NSString *safe = value;
    if (![value isKindOfClass:[NSString class]])
        return @"Unknown ngrok connector error";
    token = [owner ngrokAuthtokenForRedaction];
    if ([token length] > 0U)
        safe = [safe stringByReplacingOccurrencesOfString:token withString:@"[REDACTED]"];
    if ([safe length] > 1200U)
        safe = [[safe substringToIndex:1200U] stringByAppendingString:@"…"];
    return safe;
}

static BOOL PCNgrokWaitSocket(int fd, BOOL readReady, BOOL writeReady,
                              NSTimeInterval seconds)
{
    fd_set reads;
    fd_set writes;
    struct timeval timeout;
    int result;

    if (fd < 0)
        return NO;

    FD_ZERO(&reads);
    FD_ZERO(&writes);
    if (readReady) FD_SET(fd, &reads);
    if (writeReady) FD_SET(fd, &writes);

    if (seconds < 0.0) seconds = 0.0;
    timeout.tv_sec = (long)seconds;
    timeout.tv_usec = (long)((seconds - (NSTimeInterval)timeout.tv_sec) * 1000000.0);
    if (seconds > 0.0 && timeout.tv_sec == 0 && timeout.tv_usec == 0)
        timeout.tv_usec = 1;

    do {
        result = select(fd + 1,
                        (readReady ? &reads : NULL),
                        (writeReady ? &writes : NULL),
                        NULL,
                        &timeout);
    } while (result < 0 && errno == EINTR);

    return (result > 0);
}

static int PCNgrokConnectTCP(PCNgrokConnector *owner, NSString *host, int port,
                             NSTimeInterval timeoutSeconds, NSString **errorMessage)
{
    struct addrinfo hints;
    struct addrinfo *results = NULL;
    struct addrinfo *item = NULL;
    char portText[16];
    int fd = -1;
    int gai;
    NSTimeInterval deadline = PCHTTPMonotonicSeconds() + timeoutSeconds;

    if (errorMessage != NULL) *errorMessage = nil;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    sprintf(portText, "%d", port);

    gai = getaddrinfo([host UTF8String], portText, &hints, &results);
    if (gai != 0 || results == NULL) {
        if (errorMessage != NULL)
            *errorMessage = [NSString stringWithFormat:@"Could not resolve %@", host];
        return -1;
    }

    for (item = results; item != NULL && fd < 0; item = item->ai_next) {
        int candidate;
        int flags;
        int result;
        int socketError = 0;
        socklen_t socketErrorLength = sizeof(socketError);
        NSTimeInterval remaining;

        if ([owner ngrokStopRequested])
            break;
        remaining = deadline - PCHTTPMonotonicSeconds();
        if (remaining <= 0.0)
            break;

        candidate = socket(item->ai_family, item->ai_socktype, item->ai_protocol);
        if (candidate < 0)
            continue;
        {
            int noSigPipe = 1;
            setsockopt(candidate, SOL_SOCKET, SO_NOSIGPIPE,
                       &noSigPipe, sizeof(noSigPipe));
        }
        flags = fcntl(candidate, F_GETFL, 0);
        if (flags >= 0)
            fcntl(candidate, F_SETFL, flags | O_NONBLOCK);

        result = connect(candidate, item->ai_addr, item->ai_addrlen);
        if (result < 0 && errno == EINPROGRESS) {
            remaining = deadline - PCHTTPMonotonicSeconds();
            if (remaining > 2.0) remaining = 2.0;
            if (remaining > 0.0 && PCNgrokWaitSocket(candidate, NO, YES, remaining) &&
                getsockopt(candidate, SOL_SOCKET, SO_ERROR,
                           &socketError, &socketErrorLength) == 0 &&
                socketError == 0) {
                result = 0;
            }
            else {
                result = -1;
            }
        }
        if (flags >= 0)
            fcntl(candidate, F_SETFL, flags);

        if (result == 0) {
            struct timeval slice;
            slice.tv_sec = 5;
            slice.tv_usec = 0;
            setsockopt(candidate, SOL_SOCKET, SO_RCVTIMEO, &slice, sizeof(slice));
            setsockopt(candidate, SOL_SOCKET, SO_SNDTIMEO, &slice, sizeof(slice));
            fd = candidate;
        }
        else {
            close(candidate);
        }
    }
    freeaddrinfo(results);

    if (fd < 0 && errorMessage != NULL && ![owner ngrokStopRequested])
        *errorMessage = [NSString stringWithFormat:@"Could not connect to %@:%d", host, port];
    return fd;
}

static void PCNgrokCloseSession(PCNgrokSession *session)
{
    if (session == NULL) return;
    if (session->ssl != NULL) {
        wolfSSL_shutdown(session->ssl);
        wolfSSL_free(session->ssl);
        session->ssl = NULL;
    }
    if (session->context != NULL) {
        wolfSSL_CTX_free(session->context);
        session->context = NULL;
    }
    if (session->socketFD >= 0) {
        [session->owner setNgrokTransportSocketFD:-1];
        shutdown(session->socketFD, SHUT_RDWR);
        close(session->socketFD);
        session->socketFD = -1;
    }
    [session->wireInput release];
    session->wireInput = nil;
    [session->streams release];
    session->streams = nil;
}

static BOOL PCNgrokOpenTLS(PCNgrokSession *session, NSString **errorMessage)
{
    NSString *tcpError = nil;
    const char *hostUTF8 = [PCNgrokAgentHost UTF8String];
    int result;
    int flags;

    if (errorMessage != NULL) *errorMessage = nil;
    /* Caller owns session initialisation.  In particular, do not memset here:
     * session->owner is already bound to the connector before transport setup. */
    session->socketFD = -1;
    session->nextLocalStreamID = 1U;
    session->lastRemoteStreamID = 0U;
    session->wireInput = [[NSMutableData alloc] init];
    session->streams = [[NSMutableDictionary alloc] init];

    session->socketFD = PCNgrokConnectTCP(session->owner, PCNgrokAgentHost,
        PCNgrokAgentPort, PCNgrokConnectTimeout, &tcpError);
    if (session->socketFD < 0) {
        if (errorMessage != NULL) *errorMessage = tcpError;
        return NO;
    }
    [session->owner setNgrokTransportSocketFD:session->socketFD];

    session->context = wolfSSL_CTX_new(wolfTLS_client_method());
    if (session->context == NULL) {
        if (errorMessage != NULL) *errorMessage = @"Could not create the ngrok wolfSSL context";
        return NO;
    }
    wolfSSL_CTX_set_verify(session->context, SSL_VERIFY_PEER, NULL);
    result = wolfSSL_CTX_load_verify_buffer(session->context,
        (const unsigned char *)PCNgrokRootCAPEM,
        (long)strlen(PCNgrokRootCAPEM), SSL_FILETYPE_PEM);
    if (result != SSL_SUCCESS) {
        if (errorMessage != NULL)
            *errorMessage = @"wolfSSL could not load the pinned ngrok Agent root CA";
        return NO;
    }

    session->ssl = wolfSSL_new(session->context);
    if (session->ssl == NULL) {
        if (errorMessage != NULL) *errorMessage = @"Could not create the ngrok wolfSSL session";
        return NO;
    }
    wolfSSL_set_fd(session->ssl, session->socketFD);
    if (wolfSSL_UseSNI(session->ssl, WOLFSSL_SNI_HOST_NAME, hostUTF8,
                       (unsigned short)strlen(hostUTF8)) != SSL_SUCCESS ||
        wolfSSL_check_domain_name(session->ssl, hostUTF8) != SSL_SUCCESS) {
        if (errorMessage != NULL)
            *errorMessage = @"Could not configure ngrok TLS hostname verification";
        return NO;
    }

    {
        NSTimeInterval handshakeDeadline = PCHTTPMonotonicSeconds() + 20.0;
        for (;;) {
        int code;
        if ([session->owner ngrokStopRequested])
            return NO;
        if (PCHTTPMonotonicSeconds() >= handshakeDeadline) {
            if (errorMessage != NULL)
                *errorMessage = @"ngrok TLS handshake timed out";
            return NO;
        }
        result = wolfSSL_connect(session->ssl);
        if (result == SSL_SUCCESS)
            break;
        code = wolfSSL_get_error(session->ssl, result);
        if (code == WOLFSSL_ERROR_WANT_READ) {
            if (!PCNgrokWaitSocket(session->socketFD, YES, NO, 2.0))
                continue;
        }
        else if (code == WOLFSSL_ERROR_WANT_WRITE) {
            if (!PCNgrokWaitSocket(session->socketFD, NO, YES, 2.0))
                continue;
        }
        else {
            char buffer[WOLFSSL_MAX_ERROR_SZ];
            memset(buffer, 0, sizeof(buffer));
            wolfSSL_ERR_error_string((unsigned long)code, buffer);
            if (errorMessage != NULL)
                *errorMessage = [NSString stringWithFormat:
                    @"ngrok TLS handshake failed (wolfSSL %d: %s)", code, buffer];
            return NO;
        }
        }
    }

    flags = fcntl(session->socketFD, F_GETFL, 0);
    if (flags >= 0)
        fcntl(session->socketFD, F_SETFL, flags | O_NONBLOCK);
    return YES;
}

static BOOL PCNgrokTLSWriteAll(PCNgrokSession *session,
                               const unsigned char *bytes,
                               NSUInteger length,
                               NSTimeInterval timeoutSeconds,
                               NSString **errorMessage)
{
    NSUInteger sent = 0U;
    NSTimeInterval deadline = PCHTTPMonotonicSeconds() + timeoutSeconds;
    if (errorMessage != NULL) *errorMessage = nil;

    while (sent < length) {
        int result;
        int code;
        NSTimeInterval remaining;
        if ([session->owner ngrokStopRequested])
            return NO;
        result = wolfSSL_write(session->ssl, bytes + sent,
                               (int)(length - sent));
        if (result > 0) {
            sent += (NSUInteger)result;
            continue;
        }
        code = wolfSSL_get_error(session->ssl, result);
        remaining = deadline - PCHTTPMonotonicSeconds();
        if (remaining <= 0.0) {
            if (errorMessage != NULL) *errorMessage = @"ngrok TLS write timed out";
            return NO;
        }
        if (remaining > 1.0) remaining = 1.0;
        if (code == WOLFSSL_ERROR_WANT_READ) {
            PCNgrokWaitSocket(session->socketFD, YES, NO, remaining);
            continue;
        }
        if (code == WOLFSSL_ERROR_WANT_WRITE) {
            PCNgrokWaitSocket(session->socketFD, NO, YES, remaining);
            continue;
        }
        if (errorMessage != NULL)
            *errorMessage = [NSString stringWithFormat:@"ngrok TLS write failed (wolfSSL %d)", code];
        return NO;
    }
    return YES;
}

static BOOL PCNgrokSendFrame(PCNgrokSession *session,
                             uint8_t type,
                             uint8_t flags,
                             uint32_t streamID,
                             const unsigned char *payload,
                             uint32_t payloadLength,
                             NSString **errorMessage)
{
    unsigned char header[8];
    uint32_t packed;
    if (payloadLength > PCNgrokMuxMaxFrame) {
        if (errorMessage != NULL) *errorMessage = @"ngrok mux frame exceeds protocol maximum";
        return NO;
    }
    packed = (payloadLength << 8) |
             (((uint32_t)type & 0x0fU) << 4) |
             ((uint32_t)flags & 0x0fU);
    PCNgrokWriteBE32(header, packed);
    PCNgrokWriteBE32(header + 4, streamID & 0x7fffffffU);
    if (!PCNgrokTLSWriteAll(session, header, sizeof(header), 10.0, errorMessage))
        return NO;
    if (payloadLength > 0U &&
        !PCNgrokTLSWriteAll(session, payload, payloadLength, 10.0, errorMessage))
        return NO;
    return YES;
}

static PCNgrokMuxStream *PCNgrokStreamForID(PCNgrokSession *session, uint32_t streamID)
{
    return [session->streams objectForKey:[NSNumber numberWithUnsignedLong:streamID]];
}

static PCNgrokMuxStream *PCNgrokCreateLocalStream(PCNgrokSession *session, uint32_t type)
{
    uint32_t streamID = session->nextLocalStreamID + 2U;
    if (streamID == 0U || streamID > 0x7fffffffU)
        return nil;
    if ([session->streams count] >= PCNgrokMaxStreams)
        return nil;
    session->nextLocalStreamID = streamID;
    PCNgrokMuxStream *stream = [[[PCNgrokMuxStream alloc]
        initWithStreamID:streamID localInitiated:YES type:type] autorelease];
    [session->streams setObject:stream
                         forKey:[NSNumber numberWithUnsignedLong:streamID]];
    return stream;
}

static BOOL PCNgrokSendStreamBytes(PCNgrokSession *session,
                                   PCNgrokMuxStream *stream,
                                   const unsigned char *bytes,
                                   NSUInteger length,
                                   BOOL finish,
                                   NSString **errorMessage)
{
    NSUInteger offset = 0U;
    if (errorMessage != NULL) *errorMessage = nil;

    if (stream == nil || stream->localFin || stream->reset)
        return NO;

    if (length == 0U) {
        uint8_t flags = (stream->needsSyn ? 0x02U : 0U) | (finish ? 0x01U : 0U);
        if (!PCNgrokSendFrame(session, 1U, flags, stream->streamID,
                              NULL, 0U, errorMessage))
            return NO;
        stream->needsSyn = NO;
        if (finish) stream->localFin = YES;
        return YES;
    }

    while (offset < length) {
        NSUInteger chunk = length - offset;
        uint8_t flags = 0U;
        if (chunk > PCNgrokIOChunk) chunk = PCNgrokIOChunk;
        if (chunk > stream->sendWindow) chunk = stream->sendWindow;
        if (chunk == 0U)
            return NO;
        if (stream->needsSyn) flags |= 0x02U;
        if (finish && offset + chunk == length) flags |= 0x01U;
        if (!PCNgrokSendFrame(session, 1U, flags, stream->streamID,
                              bytes + offset, (uint32_t)chunk, errorMessage))
            return NO;
        stream->needsSyn = NO;
        stream->sendWindow -= (uint32_t)chunk;
        offset += chunk;
    }
    if (finish) stream->localFin = YES;
    return YES;
}

static BOOL PCNgrokSendWindowIncrement(PCNgrokSession *session,
                                       PCNgrokMuxStream *stream,
                                       uint32_t amount)
{
    unsigned char body[4];
    NSString *ignored = nil;
    if (amount == 0U || stream == nil || stream->reset)
        return YES;
    PCNgrokWriteBE32(body, amount & 0x7fffffffU);
    if (!PCNgrokSendFrame(session, 2U, 0U, stream->streamID,
                          body, 4U, &ignored))
        return NO;
    if (amount >= PCNgrokMuxDefaultWindow ||
        stream->receiveWindow >= PCNgrokMuxDefaultWindow - amount)
        stream->receiveWindow = PCNgrokMuxDefaultWindow;
    else
        stream->receiveWindow += amount;
    return YES;
}

static BOOL PCNgrokConsumeStreamBytes(PCNgrokSession *session,
                                      PCNgrokMuxStream *stream,
                                      NSUInteger amount)
{
    if (amount == 0U) return YES;
    if (stream == nil || amount > [stream->inputBuffer length])
        return NO;
    [stream->inputBuffer replaceBytesInRange:NSMakeRange(0U, amount)
                                    withBytes:NULL length:0U];
    while (amount > 0U) {
        uint32_t chunk = (amount > 0x7fffffffU ? 0x7fffffffU : (uint32_t)amount);
        if (!PCNgrokSendWindowIncrement(session, stream, chunk))
            return NO;
        amount -= chunk;
    }
    return YES;
}

static void PCNgrokResetStream(PCNgrokSession *session,
                               PCNgrokMuxStream *stream,
                               uint32_t errorCode)
{
    unsigned char body[4];
    NSString *ignored = nil;
    if (stream == nil || stream->reset) return;
    stream->reset = YES;
    stream->resetLocally = YES;
    stream->resetErrorCode = errorCode;
    PCNgrokWriteBE32(body, errorCode);
    PCNgrokSendFrame(session, 0U, 0U, stream->streamID, body, 4U, &ignored);
    if (stream->localSocketFD >= 0) {
        shutdown(stream->localSocketFD, SHUT_RDWR);
        close(stream->localSocketFD);
        stream->localSocketFD = -1;
    }
}

/*
 * Retire completed server-initiated streams promptly.  Pantheon deliberately
 * caps the live mux stream table at a small value so remote access can never
 * consume investigation memory without bound.  RPC streams opened by
 * Pantheon are retired by PCNgrokRPC itself; the heartbeat is session-long.
 */
static BOOL PCNgrokIncomingStreamIsRetirable(PCNgrokSession *session,
                                              PCNgrokMuxStream *stream)
{
    if (session == NULL || stream == nil || stream->localInitiated)
        return NO;
    if (stream->reset)
        return YES;
    if (!stream->typeKnown)
        return NO;
    if (stream->streamType == PCNgrokHeartbeatType) {
        return (stream->localFin && stream->remoteFin &&
                [stream->inputBuffer length] == 0U);
    }
    if (stream->streamType == PCNgrokProxyType) {
        return (stream->proxyHeaderParsed && stream->localFin && stream->remoteFin &&
                stream->localSocketFD < 0 && [stream->inputBuffer length] == 0U);
    }
    if (stream->streamType == PCNgrokRestartType ||
        stream->streamType == PCNgrokStopType ||
        stream->streamType == PCNgrokUpdateType ||
        stream->streamType == PCNgrokStopTunnelType) {
        return (stream->localFin && stream->remoteFin &&
                [stream->inputBuffer length] == 0U);
    }
    return NO;
}

static void PCNgrokRetireCompletedIncomingStreams(PCNgrokSession *session)
{
    NSArray *keys;
    NSEnumerator *enumerator;
    NSNumber *key;
    NSMutableArray *removeKeys;

    if (session == NULL || session->streams == nil)
        return;
    keys = [session->streams allKeys];
    removeKeys = [NSMutableArray array];
    enumerator = [keys objectEnumerator];
    while ((key = [enumerator nextObject]) != nil) {
        PCNgrokMuxStream *stream = [session->streams objectForKey:key];
        if (PCNgrokIncomingStreamIsRetirable(session, stream))
            [removeKeys addObject:key];
    }
    if ([removeKeys count] > 0U)
        [session->streams removeObjectsForKeys:removeKeys];
}

static int PCNgrokConnectLocalOrigin(NSString *host, int port)
{
    int fd;
    struct sockaddr_in addr;
    int flags;
    int result;
    int socketError = 0;
    socklen_t socketErrorLength = sizeof(socketError);

    if (![host isEqualToString:@"127.0.0.1"] || port <= 0 || port > 65535)
        return -1;

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    {
        int noSigPipe = 1;
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, sizeof(noSigPipe));
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((unsigned short)port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    result = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    if (result < 0 && errno == EINPROGRESS) {
        if (PCNgrokWaitSocket(fd, NO, YES, 3.0) &&
            getsockopt(fd, SOL_SOCKET, SO_ERROR,
                       &socketError, &socketErrorLength) == 0 &&
            socketError == 0)
            result = 0;
        else
            result = -1;
    }
    if (result != 0) {
        close(fd);
        return -1;
    }
    /* Leave the origin socket non-blocking for the connector event loop. */
    return fd;
}

static BOOL PCNgrokProcessTypedInput(PCNgrokSession *session,
                                     PCNgrokMuxStream *stream,
                                     NSString *tunnelID,
                                     BOOL *stopTunnelRequested,
                                     NSString **errorMessage)
{
    if (errorMessage != NULL) *errorMessage = nil;
    if (stopTunnelRequested != NULL) *stopTunnelRequested = NO;
    if (stream == nil || stream->reset)
        return YES;

    if (!stream->typeKnown && [stream->inputBuffer length] >= 4U) {
        const unsigned char *bytes = (const unsigned char *)[stream->inputBuffer bytes];
        stream->streamType = PCNgrokReadBE32(bytes);
        stream->typeKnown = YES;
        if (!PCNgrokConsumeStreamBytes(session, stream, 4U))
            return NO;
    }

    if (!stream->typeKnown)
        return YES;

    if (stream->streamType == PCNgrokHeartbeatType) {
        while ([stream->inputBuffer length] >= 4U) {
            unsigned char echo[4];
            const unsigned char *bytes = (const unsigned char *)[stream->inputBuffer bytes];
            memcpy(echo, bytes, 4U);
            if (!PCNgrokConsumeStreamBytes(session, stream, 4U))
                return NO;
            if (stream->localInitiated) {
                uint32_t value = PCNgrokReadBE32(echo);
                if (session->heartbeatOutstanding && value == session->heartbeatNonce) {
                    session->heartbeatOutstanding = NO;
                    session->lastHeartbeatAckAt = PCHTTPMonotonicSeconds();
                }
            }
            else {
                if (!PCNgrokSendStreamBytes(session, stream, echo, 4U, NO, errorMessage))
                    return NO;
            }
        }
        if (!stream->localInitiated && stream->remoteFin &&
            [stream->inputBuffer length] == 0U && !stream->localFin) {
            if (!PCNgrokSendStreamBytes(session, stream, NULL, 0U, YES, errorMessage))
                return NO;
        }
        return YES;
    }

    /* NGROK_RPC_RESPONSE_OWNERSHIP
     * AUTH and BIND are CLIENT-initiated typed RPCs. Their inbound DATA is
     * the RPC response, owned and decoded by PCNgrokRPC; it is not an
     * unsolicited server request. Because local reset provenance/code were not recorded, the
     * resulting user diagnostic misleadingly said "RST 0 by server".
     * Keep heartbeat handling above intact. No other local stream types
     * are currently created by this connector. Unknown types still fail
     * closed through the existing fallback below. */
    if (stream->localInitiated &&
        (stream->streamType == PCNgrokAuthType ||
         stream->streamType == PCNgrokBindType))
        return YES;

    if (stream->streamType == PCNgrokProxyType) {
        if (!stream->proxyHeaderLengthKnown && [stream->inputBuffer length] >= 8U) {
            const unsigned char *bytes = (const unsigned char *)[stream->inputBuffer bytes];
            uint64_t rawLength = PCNgrokReadLE64(bytes);
            if ((rawLength & 0x8000000000000000ULL) != 0ULL ||
                rawLength == 0ULL || rawLength > PCNgrokMaxProxyHeaderBytes) {
                PCNgrokResetStream(session, stream, 1U);
                if (errorMessage != NULL) *errorMessage = @"ngrok supplied an invalid proxy-header length";
                return YES;
            }
            stream->proxyHeaderLength = rawLength;
            stream->proxyHeaderLengthKnown = YES;
        }

        if (stream->proxyHeaderLengthKnown && !stream->proxyHeaderParsed &&
            [stream->inputBuffer length] >= (NSUInteger)(8ULL + stream->proxyHeaderLength)) {
            NSData *headerData = [NSData dataWithBytes:
                ((const unsigned char *)[stream->inputBuffer bytes]) + 8U
                length:(NSUInteger)stream->proxyHeaderLength];
            NSString *parseError = nil;
            id value = [PCJSON parseJSONData:headerData error:&parseError];
            if (![value isKindOfClass:[NSDictionary class]]) {
                PCNgrokResetStream(session, stream, 1U);
                if (errorMessage != NULL) *errorMessage = @"ngrok supplied a malformed proxy header";
                return YES;
            }
            NSString *headerTunnelID = [value objectForKey:@"Id"];
            if (![headerTunnelID isKindOfClass:[NSString class]] ||
                ![headerTunnelID isEqualToString:tunnelID]) {
                PCNgrokResetStream(session, stream, 5U);
                if (errorMessage != NULL) *errorMessage = @"ngrok proxy stream did not match Pantheon's bound endpoint";
                return YES;
            }
            if (!PCNgrokConsumeStreamBytes(session, stream,
                    (NSUInteger)(8ULL + stream->proxyHeaderLength)))
                return NO;
            stream->proxyHeaderParsed = YES;
            {
                NSString *originHost = [session->owner ngrokLocalHost];
                int originPort = [session->owner ngrokLocalPort];
                stream->localSocketFD = PCNgrokConnectLocalOrigin(originHost, originPort);
            }
            if (stream->localSocketFD < 0) {
                PCNgrokResetStream(session, stream, 7U);
                return YES;
            }
        }
        return YES;
    }

    if (stream->streamType == PCNgrokRestartType ||
        stream->streamType == PCNgrokStopType ||
        stream->streamType == PCNgrokUpdateType) {
        if ([stream->inputBuffer length] > 0U) {
            NSString *parseError = nil;
            id request = [PCJSON parseJSONData:stream->inputBuffer error:&parseError];
            if ([request isKindOfClass:[NSDictionary class]]) {
                NSDictionary *response = [NSDictionary dictionaryWithObject:
                    @"the agent has no defined callback for this operation"
                    forKey:@"Error"];
                NSString *json = [PCJSON stringify:response];
                NSData *data = [json dataUsingEncoding:NSUTF8StringEncoding];
                NSUInteger consumed = [stream->inputBuffer length];
                if (!PCNgrokConsumeStreamBytes(session, stream, consumed))
                    return NO;
                if (!PCNgrokSendStreamBytes(session, stream,
                        (const unsigned char *)[data bytes], [data length], YES,
                        errorMessage))
                    return NO;
            }
            else if (stream->remoteFin) {
                PCNgrokResetStream(session, stream, 1U);
            }
        }
        return YES;
    }

    if (stream->streamType == PCNgrokStopTunnelType) {
        if ([stream->inputBuffer length] > 0U) {
            NSString *parseError = nil;
            id request = [PCJSON parseJSONData:stream->inputBuffer error:&parseError];
            if ([request isKindOfClass:[NSDictionary class]]) {
                NSString *identifier = [request objectForKey:@"Id"];
                if ([identifier isKindOfClass:[NSString class]] &&
                    [identifier isEqualToString:tunnelID] &&
                    stopTunnelRequested != NULL)
                    *stopTunnelRequested = YES;
                if (!PCNgrokConsumeStreamBytes(session, stream,
                        [stream->inputBuffer length]))
                    return NO;
                if (!stream->localFin &&
                    !PCNgrokSendStreamBytes(session, stream, NULL, 0U, YES,
                                            errorMessage))
                    return NO;
            }
            else if (stream->remoteFin) {
                PCNgrokResetStream(session, stream, 1U);
            }
        }
        return YES;
    }

    PCNgrokResetStream(session, stream, 5U);
    return YES;
}

static BOOL PCNgrokParseFrames(PCNgrokSession *session,
                               NSString *tunnelID,
                               BOOL *stopTunnelRequested,
                               NSString **errorMessage)
{
    if (stopTunnelRequested != NULL) *stopTunnelRequested = NO;
    while ([session->wireInput length] >= 8U) {
        const unsigned char *bytes = (const unsigned char *)[session->wireInput bytes];
        uint32_t packed = PCNgrokReadBE32(bytes);
        uint32_t length = (packed >> 8) & 0x00ffffffU;
        uint8_t type = (uint8_t)((packed >> 4) & 0x0fU);
        uint8_t flags = (uint8_t)(packed & 0x0fU);
        uint32_t streamID = PCNgrokReadBE32(bytes + 4) & 0x7fffffffU;
        NSUInteger frameBytes = 8U + (NSUInteger)length;
        NSData *body = nil;
        PCNgrokMuxStream *stream = nil;

        if (length > PCNgrokMuxMaxFrame || frameBytes > PCNgrokMaxBufferedWireBytes) {
            if (errorMessage != NULL) *errorMessage = @"ngrok supplied an oversized mux frame";
            return NO;
        }
        if ([session->wireInput length] < frameBytes)
            break;
        body = [NSData dataWithBytes:bytes + 8U length:(NSUInteger)length];
        [session->wireInput replaceBytesInRange:NSMakeRange(0U, frameBytes)
                                       withBytes:NULL length:0U];

        if (type == 3U) { /* GOAWAY */
            if (streamID != 0U || length < 8U) {
                if (errorMessage != NULL) *errorMessage = @"Invalid ngrok GOAWAY frame";
                return NO;
            }
            if (errorMessage != NULL) {
                const unsigned char *goAwayBytes = (const unsigned char *)[body bytes];
                uint32_t goAwayCode = PCNgrokReadBE32(goAwayBytes + 4U);
                NSString *debugText = nil;
                if (length > 8U) {
                    debugText = [[[NSString alloc] initWithBytes:goAwayBytes + 8U
                        length:(NSUInteger)length - 8U encoding:NSUTF8StringEncoding] autorelease];
                }
                if ([debugText length] > 0U)
                    *errorMessage = [NSString stringWithFormat:
                        @"ngrok closed the mux session (GOAWAY %u: %@) — %@",
                        (unsigned int)goAwayCode, PCNgrokMuxErrorName(goAwayCode), debugText];
                else
                    *errorMessage = [NSString stringWithFormat:
                        @"ngrok closed the mux session (GOAWAY %u: %@)",
                        (unsigned int)goAwayCode, PCNgrokMuxErrorName(goAwayCode)];
            }
            return NO;
        }

        if (streamID == 0U) {
            if (errorMessage != NULL) *errorMessage = @"ngrok supplied a zero stream identifier";
            return NO;
        }

        stream = PCNgrokStreamForID(session, streamID);
        if (type == 1U && (flags & 0x02U) != 0U) { /* SYN */
            if (stream != nil || (streamID & 1U) != 0U ||
                [session->streams count] >= PCNgrokMaxStreams) {
                if (stream != nil) PCNgrokResetStream(session, stream, 1U);
                continue;
            }
            if (streamID <= session->lastRemoteStreamID) {
                if (errorMessage != NULL) *errorMessage = @"ngrok reused an old mux stream identifier";
                return NO;
            }
            session->lastRemoteStreamID = streamID;
            stream = [[[PCNgrokMuxStream alloc]
                initWithStreamID:streamID localInitiated:NO type:0U] autorelease];
            [session->streams setObject:stream
                                 forKey:[NSNumber numberWithUnsignedLong:streamID]];
        }

        if (stream == nil) {
            if (type == 1U) {
                unsigned char rst[4];
                NSString *ignored = nil;
                PCNgrokWriteBE32(rst, 4U);
                PCNgrokSendFrame(session, 0U, 0U, streamID, rst, 4U, &ignored);
            }
            continue;
        }

        if (type == 0U) { /* RST */
            if (length != 4U) {
                if (errorMessage != NULL) *errorMessage = @"Invalid ngrok RST frame";
                return NO;
            }
            if (!stream->reset) {
                stream->resetErrorCode = PCNgrokReadBE32((const unsigned char *)[body bytes]);
                stream->reset = YES;
            }
            if (stream->localSocketFD >= 0) {
                shutdown(stream->localSocketFD, SHUT_RDWR);
                close(stream->localSocketFD);
                stream->localSocketFD = -1;
            }
            PCNgrokRetireCompletedIncomingStreams(session);
            continue;
        }
        /* A peer RST (or our own prior RST) terminates this stream. DATA
         * arriving afterwards must not turn a terminated RPC into success. */
        if (stream->reset)
            continue;
        if (type == 2U) { /* WNDINC */
            if (length != 4U) {
                PCNgrokResetStream(session, stream, 1U);
                continue;
            }
            {
                uint32_t increment = PCNgrokReadBE32((const unsigned char *)[body bytes]) & 0x7fffffffU;
                if (increment == 0U) {
                    PCNgrokResetStream(session, stream, 1U);
                    continue;
                }
                /* muxado's outbound window is additive; do not silently clamp a
                 * valid peer increment to Pantheon's initial receive-window size. */
                if (0xffffffffU - stream->sendWindow < increment)
                    stream->sendWindow = 0xffffffffU;
                else
                    stream->sendWindow += increment;
            }
            continue;
        }
        if (type != 1U) {
            PCNgrokResetStream(session, stream, 1U);
            continue;
        }
        if (length > stream->receiveWindow) {
            PCNgrokResetStream(session, stream, 3U);
            continue;
        }
        stream->receiveWindow -= length;
        if (length > 0U)
            [stream->inputBuffer appendData:body];
        if ((flags & 0x01U) != 0U)
            stream->remoteFin = YES;

        {
            BOOL stopThisTunnel = NO;
            NSString *typedError = nil;
            if (!PCNgrokProcessTypedInput(session, stream, tunnelID,
                                          &stopThisTunnel, &typedError)) {
                if (errorMessage != NULL) *errorMessage = typedError;
                return NO;
            }
            if (stopThisTunnel && stopTunnelRequested != NULL)
                *stopTunnelRequested = YES;
        }
        PCNgrokRetireCompletedIncomingStreams(session);
    }
    PCNgrokRetireCompletedIncomingStreams(session);
    return YES;
}

static int PCNgrokPumpTransport(PCNgrokSession *session,
                                NSString *tunnelID,
                                NSTimeInterval waitSeconds,
                                BOOL *stopTunnelRequested,
                                NSString **errorMessage)
{
    unsigned char buffer[32768];
    int result;
    int code;
    BOOL readable = NO;

    if (errorMessage != NULL) *errorMessage = nil;
    if (stopTunnelRequested != NULL) *stopTunnelRequested = NO;
    if ([session->owner ngrokStopRequested])
        return -1;

    if (wolfSSL_pending(session->ssl) > 0)
        readable = YES;
    else
        readable = PCNgrokWaitSocket(session->socketFD, YES, NO, waitSeconds);
    if (!readable)
        return 0;

    result = wolfSSL_read(session->ssl, buffer, (int)sizeof(buffer));
    if (result > 0) {
        [session->wireInput appendBytes:buffer length:(NSUInteger)result];
        if ([session->wireInput length] > PCNgrokMaxBufferedWireBytes) {
            if (errorMessage != NULL) *errorMessage = @"ngrok transport buffer exceeded Pantheon's safety limit";
            return -1;
        }
        if (!PCNgrokParseFrames(session, tunnelID, stopTunnelRequested, errorMessage))
            return -1;
        return 1;
    }
    if (result == 0)
        return -1;
    code = wolfSSL_get_error(session->ssl, result);
    if (code == WOLFSSL_ERROR_WANT_READ || code == WOLFSSL_ERROR_WANT_WRITE)
        return 0;
    if (errorMessage != NULL)
        *errorMessage = [NSString stringWithFormat:@"ngrok TLS read failed (wolfSSL %d)", code];
    return -1;
}

static BOOL PCNgrokStartHeartbeat(PCNgrokSession *session, NSString **errorMessage)
{
    PCNgrokMuxStream *stream = PCNgrokCreateLocalStream(session, PCNgrokHeartbeatType);
    unsigned char typed[4];
    if (stream == nil) {
        if (errorMessage != NULL) *errorMessage = @"Could not allocate ngrok heartbeat stream";
        return NO;
    }
    session->heartbeatStreamID = stream->streamID;
    PCNgrokWriteBE32(typed, PCNgrokHeartbeatType);
    if (!PCNgrokSendStreamBytes(session, stream, typed, 4U, NO, errorMessage))
        return NO;
    session->nextHeartbeatAt = PCHTTPMonotonicSeconds();
    session->heartbeatOutstanding = NO;
    session->lastHeartbeatAckAt = 0.0;
    return YES;
}

static BOOL PCNgrokMaybeHeartbeat(PCNgrokSession *session, NSString **errorMessage)
{
    NSTimeInterval now = PCHTTPMonotonicSeconds();
    PCNgrokMuxStream *stream = PCNgrokStreamForID(session, session->heartbeatStreamID);
    unsigned char payload[4];
    if (stream == nil || stream->reset || stream->remoteFin) {
        if (errorMessage != NULL) *errorMessage = @"ngrok heartbeat stream was lost";
        return NO;
    }
    if (session->heartbeatOutstanding &&
        now - session->heartbeatSentAt >
            (PCNgrokHeartbeatInterval + PCNgrokHeartbeatTolerance)) {
        if (errorMessage != NULL) *errorMessage = @"ngrok heartbeat timed out";
        return NO;
    }
    if (!session->heartbeatOutstanding && now >= session->nextHeartbeatAt) {
        session->heartbeatNonce = (uint32_t)arc4random();
        PCNgrokWriteBE32(payload, session->heartbeatNonce);
        if (!PCNgrokSendStreamBytes(session, stream, payload, 4U, NO, errorMessage))
            return NO;
        session->heartbeatOutstanding = YES;
        session->heartbeatSentAt = now;
        session->nextHeartbeatAt = now + PCNgrokHeartbeatInterval;
    }
    return YES;
}

/* Return 0 while the JSON is incomplete, +1 for a complete successful
 * response, and -1 for an explicit server rejection. PCJSON rejects trailing
 * non-whitespace bytes, so a fragmented response is never prematurely
 * treated as complete. Response decoding does not require a subsequent FIN or RST: ngrok-go's json.Decoder returns once
 * a complete JSON response is available. */
static int PCNgrokInspectRPCPayload(PCNgrokMuxStream *stream,
                                    uint32_t type,
                                    NSDictionary **decoded,
                                    NSString **errorMessage)
{
    NSString *parseError = nil;
    id value;
    id rpcError;
    if (decoded != NULL) *decoded = nil;
    if ([stream->inputBuffer length] == 0U)
        return 0;
    value = [PCJSON parseJSONData:stream->inputBuffer error:&parseError];
    if (![value isKindOfClass:[NSDictionary class]])
        return 0;
    rpcError = [value objectForKey:@"Error"];
    /* Go's AuthResp/BindResp Error member is a string. Don't silently treat
     * a malformed non-string Error as success. */
    if (rpcError != nil && ![rpcError isKindOfClass:[NSString class]])
        return 0;
    if ([rpcError isKindOfClass:[NSString class]] && [rpcError length] > 0U) {
        if (errorMessage != NULL) *errorMessage = [NSString stringWithFormat:
            @"ngrok %@ RPC rejected: %@", PCNgrokRPCTypeName(type), rpcError];
        return -1;
    }
    if (decoded != NULL) *decoded = [NSDictionary dictionaryWithDictionary:value];
    return 1;
}

/* NGROK_RPC_LIFECYCLE: preserve the server's buffered answer
 * before interpreting terminal stream state. Distinguish a locally generated
 * RST from a genuine peer reset and report response-byte counts, never body
 * content or the Keychain authtoken, when an RPC has no usable response. */
static NSDictionary *PCNgrokRPC(PCNgrokSession *session,
                                 uint32_t type,
                                 NSDictionary *request,
                                 NSString *tunnelID,
                                 NSString **errorMessage)
{
    PCNgrokMuxStream *stream = PCNgrokCreateLocalStream(session, type);
    NSString *json = [PCJSON stringify:request];
    NSData *jsonData = [json dataUsingEncoding:NSUTF8StringEncoding];
    NSMutableData *wire = [NSMutableData data];
    unsigned char typed[4];
    NSTimeInterval deadline = PCHTTPMonotonicSeconds() + PCNgrokRPCTimeout;
    NSDictionary *response = nil;
    NSUInteger lastInspectedLength = 0U;
    BOOL terminal = NO;
    BOOL finishLocalWrite = NO;

    if (errorMessage != NULL) *errorMessage = nil;
    if (stream == nil || json == nil || jsonData == nil) {
        if (errorMessage != NULL) *errorMessage = @"Could not construct ngrok RPC request";
        goto finish;
    }
    PCNgrokWriteBE32(typed, type);
    [wire appendBytes:typed length:4U];
    [wire appendData:jsonData];
    if ([wire length] > stream->sendWindow) {
        if (errorMessage != NULL) *errorMessage = @"ngrok RPC request exceeds the send window";
        goto finish;
    }
    if (!PCNgrokSendStreamBytes(session, stream,
            (const unsigned char *)[wire bytes], [wire length], NO, errorMessage))
        goto finish;

    while (YES) {
        NSUInteger replyBytes = [stream->inputBuffer length];
        BOOL ended = (stream->remoteFin || stream->reset);
        /* A locally emitted RST is NOT an ngrok AUTH/BIND rejection, even
         * if ngrok later acknowledges it with its own RST 0. */
        if (stream->resetLocally) {
            if (errorMessage != NULL) *errorMessage = [NSString stringWithFormat:
                @"ngrok %@ RPC aborted locally (RST %u: %@; %lu response bytes)",
                PCNgrokRPCTypeName(type), (unsigned int)stream->resetErrorCode,
                PCNgrokMuxErrorName(stream->resetErrorCode), (unsigned long)replyBytes];
            break;
        }
        if (replyBytes > 0U && (replyBytes != lastInspectedLength || ended)) {
            int result;
            NSDictionary *candidate = nil;
            lastInspectedLength = replyBytes;
            result = PCNgrokInspectRPCPayload(stream, type,
                                              &candidate, errorMessage);
            if (result < 0) {
                terminal = YES; /* explicit Error response, including with RST */
                finishLocalWrite = YES;
                break;
            }
            if (result > 0) {
                if (stream->reset && stream->resetErrorCode != 0U) {
                    /* A non-zero peer RST does not become success merely
                     * because some syntactically valid JSON was buffered. */
                    if (errorMessage != NULL) *errorMessage = [NSString stringWithFormat:
                        @"ngrok %@ RPC reset by server (RST %u: %@; %lu response bytes)",
                        PCNgrokRPCTypeName(type), (unsigned int)stream->resetErrorCode,
                        PCNgrokMuxErrorName(stream->resetErrorCode), (unsigned long)replyBytes];
                    break;
                }
                response = candidate;
                terminal = YES;
                finishLocalWrite = YES;
                break;
            }
        }
        if (stream->reset) {
            if (errorMessage != NULL) *errorMessage = [NSString stringWithFormat:
                @"ngrok %@ RPC reset by server (RST %u: %@; %lu response bytes%@)",
                PCNgrokRPCTypeName(type), (unsigned int)stream->resetErrorCode,
                PCNgrokMuxErrorName(stream->resetErrorCode), (unsigned long)replyBytes,
                (replyBytes > 0U ? @"; incomplete or invalid response" : @"")];
            break;
        }
        if (stream->remoteFin) {
            if (errorMessage != NULL) *errorMessage = [NSString stringWithFormat:
                @"ngrok %@ RPC ended without a valid JSON response (%lu bytes)",
                PCNgrokRPCTypeName(type), (unsigned long)replyBytes];
            terminal = YES;
            finishLocalWrite = YES;
            break;
        }
        {
            NSString *pumpError = nil;
            BOOL stopTunnel = NO;
            if ([session->owner ngrokStopRequested])
                break;
            if (PCHTTPMonotonicSeconds() >= deadline) {
                if (errorMessage != NULL) *errorMessage = [NSString stringWithFormat:
                    @"ngrok %@ RPC timed out (%lu response bytes)",
                    PCNgrokRPCTypeName(type), (unsigned long)replyBytes];
                PCNgrokResetStream(session, stream, 0x0dU);
                break;
            }
            if (!PCNgrokMaybeHeartbeat(session, &pumpError)) {
                if (errorMessage != NULL) *errorMessage = [NSString stringWithFormat:
                    @"ngrok %@ RPC failed while maintaining the session: %@",
                    PCNgrokRPCTypeName(type), (pumpError != nil ? pumpError : @"heartbeat failure")];
                break;
            }
            if (PCNgrokPumpTransport(session, tunnelID, 0.5,
                                     &stopTunnel, &pumpError) < 0) {
                if (errorMessage != NULL) *errorMessage = [NSString stringWithFormat:
                    @"ngrok %@ RPC transport failed: %@",
                    PCNgrokRPCTypeName(type), (pumpError != nil ? pumpError : @"connection closed")];
                break;
            }
            if (stopTunnel) {
                if (errorMessage != NULL) *errorMessage = @"ngrok stopped the endpoint";
                break;
            }
        }
    }

    if (stream != nil) {
        /* Match json.Decoder's buffered-read semantics: consume a full RPC
         * reply before closing the stream. Never send WNDINC/FIN for a reset. */
        if (terminal && [stream->inputBuffer length] > 0U)
            PCNgrokConsumeStreamBytes(session, stream, [stream->inputBuffer length]);
        if (finishLocalWrite && !stream->localFin && !stream->reset)
            PCNgrokSendStreamBytes(session, stream, NULL, 0U, YES, NULL);
    }
finish:
    if (stream != nil)
        [session->streams removeObjectForKey:[NSNumber numberWithUnsignedLong:stream->streamID]];
    return response;
}

static NSDictionary *PCNgrokAuthRequest(NSString *authtoken,
                                         NSString *clientID,
                                         NSString *cookie)
{
    id null = [NSNull null];
    NSString *unsupported = @"the agent has not defined a callback for this operation";
    NSDictionary *extra = [NSDictionary dictionaryWithObjectsAndKeys:
        @"darwin", @"OS",
        @"ppc", @"Arch",
        (authtoken != nil ? authtoken : @""), @"Authtoken",
        @"3.5.4-pantheon", @"Version",
        @"", @"Hostname",
        @"pantheon-code/3.5.4-pantheon (darwin; ppc)", @"UserAgent",
        @"pantheon-code", @"Metadata",
        (cookie != nil ? cookie : @""), @"Cookie",
        [NSNumber numberWithLongLong:10000000000LL], @"HeartbeatInterval",
        [NSNumber numberWithLongLong:15000000000LL], @"HeartbeatTolerance",
        null, @"Fingerprint",
        unsupported, @"UpdateUnsupportedError",
        unsupported, @"StopUnsupportedError",
        unsupported, @"RestartUnsupportedError",
        @"", @"ProxyType",
        [NSNumber numberWithBool:NO], @"MutualTLS",
        [NSNumber numberWithBool:NO], @"ServiceRun",
        @"", @"ConfigVersion",
        [NSNumber numberWithBool:NO], @"CustomInterface",
        [NSNumber numberWithBool:NO], @"CustomCAs",
        @"pantheon-code", @"ClientType",
        [NSNumber numberWithUnsignedInt:0U], @"LegNumber",
        nil];
    return [NSDictionary dictionaryWithObjectsAndKeys:
        [NSArray arrayWithObjects:@"3", @"2", nil], @"Version",
        (clientID != nil ? clientID : @""), @"ClientId",
        extra, @"Extra",
        nil];
}

static NSString *PCNgrokRequestedPublicURLHost(NSString *value)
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
    return [host lowercaseString];
}

static NSDictionary *PCNgrokBindRequest(NSString *tunnelID, NSString *bindToken,
                                         NSString *requestedPublicURL,
                                         NSString *localHost, int localPort)
{
    id null = [NSNull null];
    NSString *requestedDomain = PCNgrokRequestedPublicURLHost(requestedPublicURL);
    NSString *requestedURL = @"";
    NSString *forwardsTo = @"127.0.0.1:8765";
    if (requestedDomain == nil) requestedDomain = @"";
    if ([requestedDomain length] > 0U)
        requestedURL = [NSString stringWithFormat:@"https://%@", requestedDomain];
    if ([localHost length] > 0U && localPort > 0 && localPort <= 65535)
        forwardsTo = [NSString stringWithFormat:@"%@:%d", localHost, localPort];

    /* Mirror ngrok-go's current proto.HTTPEndpoint JSON shape.  The explicit
     * endpoint belongs in URL. */
    NSDictionary *opts = [NSDictionary dictionaryWithObjectsAndKeys:
        requestedURL, @"URL",
        @"", @"Domain",
        @"", @"Hostname",
        @"", @"Subdomain",
        @"", @"Auth",
        [NSNumber numberWithBool:NO], @"HostHeaderRewrite",
        @"", @"LocalURLScheme",
        [NSNumber numberWithInt:0], @"ProxyProto",
        null, @"Compression",
        null, @"CircuitBreaker",
        null, @"IPRestriction",
        null, @"BasicAuth",
        null, @"OAuth",
        null, @"OIDC",
        null, @"WebhookVerification",
        null, @"MutualTLSCA",
        null, @"RequestHeaders",
        null, @"ResponseHeaders",
        null, @"WebsocketTCPConverter",
        null, @"UserAgentFilter",
        @"", @"TrafficPolicy",
        nil];
    NSDictionary *extra = [NSDictionary dictionaryWithObjectsAndKeys:
        @"", @"Name",
        (bindToken != nil ? bindToken : @""), @"Token",
        @"", @"IPPolicyRef",
        @"pantheon-code", @"Metadata",
        @"", @"Description",
        null, @"Bindings",
        [NSNumber numberWithBool:NO], @"PoolingEnabled",
        nil];
    return [NSDictionary dictionaryWithObjectsAndKeys:
        (tunnelID != nil ? tunnelID : @""), @"Id",
        @"https", @"Proto",
        forwardsTo, @"ForwardsTo",
        @"", @"ForwardsProto",
        opts, @"Opts",
        extra, @"Extra",
        nil];
}

static BOOL PCNgrokServiceProxySockets(PCNgrokSession *session,
                                       NSString *tunnelID,
                                       NSTimeInterval waitSeconds,
                                       NSString **errorMessage)
{
    fd_set reads;
    fd_set writes;
    int maxFD = session->socketFD;
    struct timeval timeout;
    NSEnumerator *enumerator;
    NSNumber *key;
    NSMutableArray *streams = [NSMutableArray array];
    int selectResult;

    if (errorMessage != NULL) *errorMessage = nil;
    FD_ZERO(&reads);
    FD_ZERO(&writes);
    FD_SET(session->socketFD, &reads);

    enumerator = [session->streams keyEnumerator];
    while ((key = [enumerator nextObject]) != nil) {
        PCNgrokMuxStream *stream = [session->streams objectForKey:key];
        if (stream->streamType != PCNgrokProxyType || !stream->proxyHeaderParsed ||
            stream->localSocketFD < 0 || stream->reset)
            continue;
        [streams addObject:stream];
        if (!stream->localFin && stream->sendWindow > 0U)
            FD_SET(stream->localSocketFD, &reads);
        if ([stream->inputBuffer length] > 0U)
            FD_SET(stream->localSocketFD, &writes);
        if (stream->localSocketFD > maxFD) maxFD = stream->localSocketFD;
    }

    if (wolfSSL_pending(session->ssl) > 0)
        waitSeconds = 0.0;
    if (waitSeconds < 0.0) waitSeconds = 0.0;
    timeout.tv_sec = (long)waitSeconds;
    timeout.tv_usec = (long)((waitSeconds - (NSTimeInterval)timeout.tv_sec) * 1000000.0);
    if (waitSeconds > 0.0 && timeout.tv_sec == 0 && timeout.tv_usec == 0)
        timeout.tv_usec = 1;

    do {
        selectResult = select(maxFD + 1, &reads, &writes, NULL, &timeout);
    } while (selectResult < 0 && errno == EINTR);
    if (selectResult < 0) {
        if (errorMessage != NULL) *errorMessage = @"ngrok connector select() failed";
        return NO;
    }

    if (wolfSSL_pending(session->ssl) > 0 || FD_ISSET(session->socketFD, &reads)) {
        BOOL stopTunnel = NO;
        NSString *pumpError = nil;
        if (PCNgrokPumpTransport(session, tunnelID, 0.0, &stopTunnel, &pumpError) < 0) {
            if (errorMessage != NULL) *errorMessage = pumpError;
            return NO;
        }
        if (stopTunnel) {
            if (errorMessage != NULL) *errorMessage = @"ngrok stopped Pantheon's endpoint";
            return NO;
        }
    }

    enumerator = [streams objectEnumerator];
    PCNgrokMuxStream *stream = nil;
    while ((stream = [enumerator nextObject]) != nil) {
        if (stream->localSocketFD < 0 || stream->reset)
            continue;

        if ([stream->inputBuffer length] > 0U &&
            FD_ISSET(stream->localSocketFD, &writes)) {
            NSUInteger amount = [stream->inputBuffer length];
            ssize_t wrote;
            if (amount > PCNgrokIOChunk) amount = PCNgrokIOChunk;
            wrote = send(stream->localSocketFD, [stream->inputBuffer bytes], amount, 0);
            if (wrote > 0) {
                if (!PCNgrokConsumeStreamBytes(session, stream, (NSUInteger)wrote))
                    return NO;
            }
            else if (wrote < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                PCNgrokResetStream(session, stream, 7U);
                continue;
            }
        }

        if (stream->remoteFin && [stream->inputBuffer length] == 0U &&
            !stream->localWriteShutdown) {
            shutdown(stream->localSocketFD, SHUT_WR);
            stream->localWriteShutdown = YES;
        }

        if (!stream->localFin && stream->sendWindow > 0U &&
            FD_ISSET(stream->localSocketFD, &reads)) {
            unsigned char buffer[16384];
            NSUInteger capacity = sizeof(buffer);
            ssize_t received;
            NSString *sendError = nil;
            if (capacity > stream->sendWindow) capacity = stream->sendWindow;
            if (capacity == 0U) continue;
            received = recv(stream->localSocketFD, buffer, capacity, 0);
            if (received > 0) {
                if (!PCNgrokSendStreamBytes(session, stream, buffer,
                        (NSUInteger)received, NO, &sendError)) {
                    if (errorMessage != NULL) *errorMessage = sendError;
                    return NO;
                }
            }
            else if (received == 0) {
                if (!PCNgrokSendStreamBytes(session, stream, NULL, 0U, YES, &sendError)) {
                    if (errorMessage != NULL) *errorMessage = sendError;
                    return NO;
                }
                shutdown(stream->localSocketFD, SHUT_RDWR);
                close(stream->localSocketFD);
                stream->localSocketFD = -1;
            }
            else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                PCNgrokResetStream(session, stream, 7U);
            }
        }
    }
    PCNgrokRetireCompletedIncomingStreams(session);
    return YES;
}

@implementation PCNgrokConnector

- (id)initWithAuthtoken:(NSString *)authtoken
              localHost:(NSString *)localHost
              localPort:(int)localPort
     requestedPublicURL:(NSString *)requestedPublicURL
{
    self = [super init];
    if (self != nil) {
        NSString *requestedDomain = PCNgrokRequestedPublicURLHost(requestedPublicURL);
        if (requestedDomain == nil) {
            [self release];
            return nil;
        }
        _authtoken = [authtoken copy];
        _localHost = [(localHost != nil ? localHost : @"127.0.0.1") copy];
        _localPort = localPort;
        _requestedPublicURL = [([requestedDomain length] > 0U
            ? [NSString stringWithFormat:@"https://%@", requestedDomain] : @"") copy];
        _thread = nil;
        _running = NO;
        _connected = NO;
        _stopRequested = NO;
        _transportSocketFD = -1;
        _publicURL = nil;
        _statusText = [@"Not connected" copy];
        _lastError = nil;
    }
    return self;
}

- (BOOL)start
{
    BOOL canStart = YES;
    BOOL alreadyRunning = NO;
    @synchronized(self) {
        alreadyRunning = _running;
        if (!_running && ([_authtoken length] == 0U ||
            ![_localHost isEqualToString:@"127.0.0.1"] ||
            _localPort <= 0 || _localPort > 65535))
            canStart = NO;
        if (!_running && canStart) {
            _stopRequested = NO;
            _running = YES;
            _connected = NO;
            [_thread release];
            _thread = [[NSThread alloc] initWithTarget:self
                selector:@selector(connectorThreadMain:) object:nil];
            [_thread start];
        }
    }
    if (!canStart) return NO;
    if (alreadyRunning) return YES;
    [self setNgrokConnected:NO publicURL:nil
                     status:@"Connecting to ngrok…" error:nil];
    return YES;
}

- (void)stop
{
    int socketFD = -1;
    @synchronized(self) {
        _stopRequested = YES;
        socketFD = _transportSocketFD;
    }
    if (socketFD >= 0)
        shutdown(socketFD, SHUT_RDWR);
}

- (BOOL)isRunning
{
    BOOL value;
    @synchronized(self) { value = (_running && !_stopRequested); }
    return value;
}

- (BOOL)isConnected
{
    BOOL value;
    @synchronized(self) { value = _connected; }
    return value;
}

- (BOOL)matchesAuthtoken:(NSString *)authtoken
               localHost:(NSString *)localHost
               localPort:(int)localPort
      requestedPublicURL:(NSString *)requestedPublicURL
{
    NSString *requestedDomain = PCNgrokRequestedPublicURLHost(requestedPublicURL);
    NSString *normalRequested = nil;
    if (requestedDomain == nil)
        return NO;
    normalRequested = ([requestedDomain length] > 0U
        ? [NSString stringWithFormat:@"https://%@", requestedDomain] : @"");

    BOOL value;
    @synchronized(self) {
        value = (authtoken != nil && [_authtoken isEqualToString:authtoken] &&
                 localHost != nil && [_localHost isEqualToString:localHost] &&
                 _localPort == localPort &&
                 [_requestedPublicURL isEqualToString:normalRequested]);
    }
    return value;
}

- (NSString *)publicURL
{
    NSString *value;
    @synchronized(self) { value = [[_publicURL retain] autorelease]; }
    return value;
}

- (NSString *)statusText
{
    NSString *value;
    @synchronized(self) { value = [[_statusText retain] autorelease]; }
    return value;
}

- (NSString *)lastError
{
    NSString *value;
    @synchronized(self) { value = [[_lastError retain] autorelease]; }
    return value;
}

- (NSString *)ngrokAuthtokenForRedaction
{
    NSString *value;
    @synchronized(self) { value = [[_authtoken retain] autorelease]; }
    return value;
}

- (NSString *)ngrokLocalHost
{
    NSString *value;
    @synchronized(self) { value = [[_localHost retain] autorelease]; }
    return value;
}

- (int)ngrokLocalPort
{
    int value;
    @synchronized(self) { value = _localPort; }
    return value;
}

- (BOOL)ngrokStopRequested
{
    BOOL value;
    @synchronized(self) { value = _stopRequested; }
    return value;
}

- (void)setNgrokTransportSocketFD:(int)socketFD
{
    @synchronized(self) { _transportSocketFD = socketFD; }
}

- (void)setNgrokConnected:(BOOL)connected
                publicURL:(NSString *)publicURL
                   status:(NSString *)status
                    error:(NSString *)error
{
    @synchronized(self) {
        _connected = connected;
        [_publicURL release];
        _publicURL = [publicURL copy];
        [_statusText release];
        _statusText = [(status != nil ? status : @"") copy];
        [_lastError release];
        _lastError = [error copy];
    }
    [[NSNotificationCenter defaultCenter]
        postNotificationName:PCNgrokConnectorDidChangeNotification object:self];
}

- (BOOL)sleepForReconnectDelay:(NSTimeInterval)seconds
{
    NSTimeInterval remaining = seconds;
    while (remaining > 0.0) {
        NSTimeInterval slice = (remaining > 0.25 ? 0.25 : remaining);
        if ([self ngrokStopRequested]) return NO;
        [NSThread sleepForTimeInterval:slice];
        remaining -= slice;
    }
    return ![self ngrokStopRequested];
}

- (void)connectorThreadMain:(id)unused
{
    NSAutoreleasePool *outerPool = [[NSAutoreleasePool alloc] init];
    NSString *clientID = nil;
    NSString *cookie = nil;
    NSString *tunnelID = nil;
    NSString *bindToken = nil;
    NSString *knownURL = nil;
    NSTimeInterval backoff = 1.0;

    (void)unused;
    wolfSSL_Init();

    while (![self ngrokStopRequested]) {
        NSAutoreleasePool *attemptPool = [[NSAutoreleasePool alloc] init];
        PCNgrokSession session;
        NSString *error = nil;
        BOOL sessionReady = NO;
        BOOL loopOK = YES;
        memset(&session, 0, sizeof(session));
        session.owner = self;
        session.socketFD = -1;

        [self setNgrokConnected:NO publicURL:knownURL
                         status:@"Connecting to ngrok…" error:nil];

        if (!PCNgrokOpenTLS(&session, &error)) {
            loopOK = NO;
        }
        if (loopOK)
            [self setNgrokConnected:NO publicURL:knownURL
                             status:@"TLS connected; starting ngrok session…" error:nil];
        if (loopOK && !PCNgrokStartHeartbeat(&session, &error))
            loopOK = NO;

        if (loopOK) {
            [self setNgrokConnected:NO publicURL:knownURL
                             status:@"Authenticating with ngrok…" error:nil];
            NSDictionary *authResponse = PCNgrokRPC(&session, PCNgrokAuthType,
                PCNgrokAuthRequest(_authtoken, clientID, cookie), tunnelID, &error);
            if (authResponse == nil) {
                loopOK = NO;
            }
            else {
                NSString *newClientID = [authResponse objectForKey:@"ClientId"];
                NSDictionary *extra = [authResponse objectForKey:@"Extra"];
                NSString *newCookie = ([extra isKindOfClass:[NSDictionary class]]
                    ? [extra objectForKey:@"Cookie"] : nil);
                if ([newClientID isKindOfClass:[NSString class]] && [newClientID length] > 0U) {
                    [clientID release]; clientID = [newClientID copy];
                }
                if ([newCookie isKindOfClass:[NSString class]]) {
                    [cookie release]; cookie = [newCookie copy];
                }
            }
        }

        if (loopOK) {
            [self setNgrokConnected:NO publicURL:knownURL
                             status:@"Authenticated; binding ngrok endpoint…" error:nil];
            NSDictionary *bindResponse = PCNgrokRPC(&session, PCNgrokBindType,
                PCNgrokBindRequest(tunnelID, bindToken, _requestedPublicURL,
                    _localHost, _localPort), tunnelID, &error);
            if (bindResponse == nil && [tunnelID length] > 0U) {
                /* A stale rebind token must not permanently strand remote access.
                 * Retry this connection once as a fresh endpoint binding. */
                [tunnelID release]; tunnelID = nil;
                [bindToken release]; bindToken = nil;
                bindResponse = PCNgrokRPC(&session, PCNgrokBindType,
                    PCNgrokBindRequest(nil, nil, _requestedPublicURL,
                        _localHost, _localPort), nil, &error);
            }
            if (bindResponse == nil) {
                loopOK = NO;
            }
            else {
                NSString *newID = [bindResponse objectForKey:@"Id"];
                NSString *newURL = [bindResponse objectForKey:@"URL"];
                NSDictionary *extra = [bindResponse objectForKey:@"Extra"];
                NSString *newToken = ([extra isKindOfClass:[NSDictionary class]]
                    ? [extra objectForKey:@"Token"] : nil);
                if (![newID isKindOfClass:[NSString class]] || [newID length] == 0U ||
                    ![newURL isKindOfClass:[NSString class]] || [newURL length] == 0U) {
                    error = @"ngrok bind response did not contain an endpoint identifier and URL";
                    loopOK = NO;
                }
                else {
                    NSString *requestedHost = PCNgrokRequestedPublicURLHost(_requestedPublicURL);
                    NSString *returnedHost = [[NSURL URLWithString:newURL] host];
                    if ([requestedHost length] > 0U &&
                        (![returnedHost isKindOfClass:[NSString class]] ||
                         [requestedHost caseInsensitiveCompare:returnedHost] != NSOrderedSame)) {
                        error = [NSString stringWithFormat:
                            @"ngrok bound %@ instead of the requested URL %@",
                            newURL, _requestedPublicURL];
                        loopOK = NO;
                    }
                }
                if (loopOK) {
                    [tunnelID release]; tunnelID = [newID copy];
                    [knownURL release]; knownURL = [newURL copy];
                    if ([newToken isKindOfClass:[NSString class]]) {
                        [bindToken release]; bindToken = [newToken copy];
                    }
                    sessionReady = YES;
                }
            }
        }

        if (sessionReady) {
            backoff = 1.0;
            [self setNgrokConnected:YES publicURL:knownURL
                             status:@"Connected" error:nil];
            while (![self ngrokStopRequested] && loopOK) {
                NSString *serviceError = nil;
                if (!PCNgrokMaybeHeartbeat(&session, &serviceError)) {
                    error = serviceError;
                    loopOK = NO;
                    break;
                }
                if (!PCNgrokServiceProxySockets(&session, tunnelID, 0.5,
                                                &serviceError)) {
                    error = serviceError;
                    loopOK = NO;
                    break;
                }
            }
        }

        PCNgrokCloseSession(&session);

        if (![self ngrokStopRequested]) {
            NSString *safe = PCNgrokSafeError(self,
                (error != nil ? error : @"ngrok connection closed"));
            [self setNgrokConnected:NO publicURL:knownURL
                             status:[NSString stringWithFormat:
                                @"Reconnecting to ngrok in %.0f seconds…", backoff]
                              error:safe];
        }
        [attemptPool drain];

        if ([self ngrokStopRequested])
            break;
        if (![self sleepForReconnectDelay:backoff])
            break;
        if (backoff < 30.0) {
            backoff *= 2.0;
            if (backoff > 30.0) backoff = 30.0;
        }
    }

    [self setNgrokTransportSocketFD:-1];
    @synchronized(self) {
        _running = NO;
        _connected = NO;
    }
    [self setNgrokConnected:NO publicURL:knownURL
                     status:@"Remote Internet access is off" error:nil];
    [clientID release];
    [cookie release];
    [tunnelID release];
    [bindToken release];
    [knownURL release];
    [outerPool drain];
}

- (void)dealloc
{
    [self stop];
    [_authtoken release];
    [_localHost release];
    [_requestedPublicURL release];
    [_thread release];
    [_publicURL release];
    [_statusText release];
    [_lastError release];
    [super dealloc];
}

@end

