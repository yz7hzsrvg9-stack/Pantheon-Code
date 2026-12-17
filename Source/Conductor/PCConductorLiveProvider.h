/*
 * PCConductorLiveProvider.h -- the protocol-only model adapter for the canonical conductor.
 * Leopard / GCC 4.0, no blocks, manual retain/release.  No agent, completion or scientific policy here.
 *
 * API credentials are injected in memory by the application owner.  This component never stores them
 * in the investigation record, logs, context or resource ledger.
 */
#import <Foundation/Foundation.h>
#import "PCConductor.h"

@class PCLineageOwner;
@class PCResourceLedger;

NSDictionary *PCCLiveParseDecision(NSDictionary *response, BOOL chat, BOOL enforceDepth, NSString **error);

@interface PCConductorLiveProvider : NSObject <PCConductorProvider>
{
    NSString *_host;
    NSString *_path;
    NSString *_model;
    NSString *_reasoningEffort;
    BOOL _captureRequests;
    BOOL _codingTask;
    NSString *_pricingKey;
    NSString *_apiKey;
    NSString *_protocol;
    NSString *_ownerToken;
    NSString *_requestToken;
    int _port;
    BOOL _tls;
    PCResourceLedger *_ledger;  /* canonical lineage resource owner; no mirrored usage */
    PCLineageOwner *_resourceOwner;
    BOOL _resourceDegraded, _resourceObservationUnknown, _resourceSegmentUnavailable;
    unsigned int _turn;
    NSCondition *_retryCondition;
    BOOL _retryCancelled, _retryWaiting, _requestInFlight;
    NSDictionary *_previousDecision;
    NSArray *_previousResults;
    NSArray *_continuationTurns;
    NSString *_continuationPrefix, *_continuationCurrent, *_continuationFallback;
    NSDictionary *_continuationDelivery;
    BOOL _continuationPrepared;
    NSUInteger _contextLimitTokens, _contextLastBytes, _contextLastTokens, _contextLastHistory, _contextPendingHistory;
    BOOL _contextFallbackWarned, _contextUseDefault;
    NSDictionary *_contextLastMeasurement;
    NSString *_contextRefusedDigest;
    NSMutableArray *_contextAttempts;
    NSUInteger _contextAttemptsOmitted;
}
/* protocol is exactly @"responses" or @"chat". URL must have a resolvable HTTP(S) scheme and host.
 * Plain HTTP credentials are still protected by PCHTTPClient's connect-time private-address check. */
- (id)initWithEndpointURL:(NSURL *)url protocol:(NSString *)protocol model:(NSString *)model apiKey:(NSString *)apiKey;
- (id)initWithEndpointURL:(NSURL *)url protocol:(NSString *)protocol model:(NSString *)model apiKey:(NSString *)apiKey
          reasoningEffort:(NSString *)effort captureRequests:(BOOL)capture;
- (void)setContextLimitTokens:(NSUInteger)tokens;
- (void)setCodingTask:(BOOL)coding;
- (NSUInteger)contextLimitTokens;
- (NSDictionary *)contextLimitMeasurement;
- (NSUInteger)contextSoftHistoryLimit;
- (NSUInteger)contextHardHistoryLimit;
- (void)restoreContextLimitMeasurement:(NSDictionary *)measurement;
- (BOOL)bindLineageOwner:(PCLineageOwner *)owner reason:(NSString **)reason;
- (void)setCurrentTurn:(unsigned int)turn;
- (BOOL)recordCommittedTurn:(unsigned int)turn reason:(NSString **)reason;
- (void)cancelActiveRequest;
- (void)endBoundRun;
/* Only the conductor's final segment close may publish completion. */
- (void)sealResourceSegmentAndEndBoundRun;
@end
