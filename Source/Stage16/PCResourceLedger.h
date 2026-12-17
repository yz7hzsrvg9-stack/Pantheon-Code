/*
 * PCResourceLedger.h — the Objective-C boundary of the one
 * lineage resource ledger (PCResourceLedgerCore; Contract 05 §7).
 *
 * Opened on the lineage lease for the current segment, closed before the
 * lease is released. It records what happened (committed turns, provider
 * attempts, active intervals) and reports budget exhaustion; the budget
 * limits come from user configuration, never from code. It writes no
 * execution state and is never read by liveness.
 *
 * Objective-C 1.0, manual retain/release, GCC 4.0/4.2, Mac OS X 10.5.
 */
#import <Foundation/Foundation.h>

@class PCLineageOwner;

/* User-configuration keys for the initial budget epoch (0 or absent =
 * unlimited): committed turns, provider tokens, cost in micro-units of the
 * provider's reported currency, active seconds. */
extern NSString * const PCResourcePricingDefaultsKey;

@interface PCResourceLedger : NSObject
{
    void *_ledger;                         /* pc_ra_ledger * */
    NSString *_segmentIdentifier;
    unsigned long long _clockOriginMs, _clockOriginMonotonicMs;
    BOOL _clockAvailable;
    BOOL _activeIntervalUncertain;
    NSMutableDictionary *_expenditureTotals;
    NSDictionary *_expenditureBeforeLast;
    NSString *_expenditureLastIdentifier;
    unsigned long long _expenditureUnknown, _expenditureBeforeLastUnknown;
}

- (id)initWithLineageOwner:(PCLineageOwner *)owner reason:(NSString **)reason;
/* Designated initialiser. */
- (id)initWithLineageLease:(const void *)lineageLease
                   segment:(NSString *)segmentIdentifier
                     nowMs:(unsigned long long)nowMs
                    reason:(NSString **)reason;

+ (unsigned long long)nowMs;
+ (NSString *)pricingKeyForURL:(NSURL *)url model:(NSString *)model;
+ (BOOL)validPricingCurrency:(NSString *)currency input:(NSString *)input output:(NSString *)output;
- (BOOL)currentTimeMs:(unsigned long long *)nowMs;

/* Stream B: record provider attempts. */
- (BOOL)beginProviderAttemptForTurn:(unsigned int)turn
                  attemptIdentifier:(NSString **)attemptIdentifier
                         pricingKey:(NSString *)pricingKey model:(NSString *)model;
- (BOOL)endProviderAttempt:(NSString *)attemptIdentifier
                     usage:(NSDictionary *)usage
                httpStatus:(int)httpStatus;
- (BOOL)endProviderAttempt:(NSString *)attemptIdentifier
                     usage:(NSDictionary *)usage
                httpStatus:(int)httpStatus
                     nowMs:(unsigned long long)nowMs;

/* Stream A: after the canonical TURN_COMMITTED. */
- (BOOL)recordCommittedTurn:(unsigned int)turn;

/* Stream C. */
- (BOOL)openActiveIntervalAt:(unsigned long long)nowMs;
- (BOOL)checkpointActiveIntervalAt:(unsigned long long)nowMs;
- (BOOL)closeActiveIntervalAt:(unsigned long long)nowMs;
- (void)markActiveIntervalUncertain;

- (NSDictionary *)summary;
- (void)close;
@end
