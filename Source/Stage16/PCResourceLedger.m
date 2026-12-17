/*
 * PCResourceLedger.m — . See PCResourceLedger.h.
 */
#import "PCResourceLedger.h"
#import "PCLineageOwner.h"
#import <CoreFoundation/CoreFoundation.h>
#include "PCResourceLedgerCore.h"
#include <sys/time.h>
#include <string.h>
#include <limits.h>
#if defined(__APPLE__)
#include <mach/mach_time.h>
#else
#include <time.h>
#endif

static BOOL PCRAMonotonicMilliseconds(unsigned long long *out)
{
    if (out==NULL) return NO;
#if defined(__APPLE__)
    mach_timebase_info_data_t base; unsigned long long ticks=mach_absolute_time();
    if (mach_timebase_info(&base)!=KERN_SUCCESS || base.denom==0U) return NO;
    *out=((ticks / base.denom) * base.numer) / 1000000ULL + (((ticks % base.denom) * base.numer) / base.denom) / 1000000ULL;
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC,&ts)!=0) return NO;
    *out=(unsigned long long)ts.tv_sec*1000ULL+(unsigned long long)ts.tv_nsec/1000000ULL;
#endif
    return YES;
}

NSString * const PCResourcePricingDefaultsKey = @"PantheonCode.ResourcePricing";

static BOOL PCRAReportedTokens(id value, unsigned long long *out)
{
    double n;
    if (![value isKindOfClass:[NSNumber class]] || out==NULL || CFGetTypeID((CFTypeRef)value)==CFBooleanGetTypeID()) return NO;
    n=[value doubleValue];
    if (!(n>=0.0 && n<9007199254740992.0 && n==(double)(unsigned long long)n)) return NO;
    *out=(unsigned long long)n; return YES;
}

static NSDecimalNumber *PCRAPrice(id text)
{
    NSUInteger i, dots=0, digits=0;
    if (![text isKindOfClass:[NSString class]] || [text length]==0U || [text length]>=64U) return nil;
    for (i=0U;i<[text length];i++) { unichar c=[text characterAtIndex:i];
        if (c=='.') { if (++dots>1U) return nil; }
        else if (c>='0' && c<='9') digits++; else return nil;
    }
    if (digits==0U || digits>30U) return nil;
    { NSDecimalNumber *number=[NSDecimalNumber decimalNumberWithString:text locale:[NSDictionary dictionaryWithObject:@"." forKey:NSLocaleDecimalSeparator]];
      return ([number isEqualToNumber:[NSDecimalNumber notANumber]] ? nil : number); }
}

static NSDictionary *PCRADictionaryFromVector(const pc_ra_vector *v)
{
    return [NSDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithUnsignedLongLong:v->committed_turns], @"committed_turns",
        [NSNumber numberWithUnsignedLongLong:v->tokens], @"tokens",
        [NSNumber numberWithUnsignedLongLong:v->cost_micros], @"cost_micros",
        [NSNumber numberWithUnsignedLongLong:v->active_ms], @"active_ms", nil];
}

/* Apply one retained attempt in its original order. */
static void PCRAAddExpenditure(const pc_ra_attempt_detail *d, NSMutableDictionary *totals, unsigned long long *unknown)
{
    NSString *currency=[NSString stringWithUTF8String:d->pricing.currency], *input=[NSString stringWithUTF8String:d->pricing.input_per_million], *output=[NSString stringWithUTF8String:d->pricing.output_per_million];
    NSDecimalNumber *inPrice, *outPrice, *amount, *prior; BOOL incomplete;
    if (!d->pricing.present || d->pricing.model[0]=='\0' || ![PCResourceLedger validPricingCurrency:currency input:input output:output]) { (*unknown)++; return; }
    inPrice=PCRAPrice(input); outPrice=PCRAPrice(output);
    incomplete=(d->state!=PC_RA_ATTEMPT_REPORTED || !d->reported.token_source_validated || !d->reported.has_input_tokens || !d->reported.has_output_tokens);
    @try {
        NSDecimalNumber *inCount=[NSDecimalNumber decimalNumberWithString:[NSString stringWithFormat:@"%llu",(d->state==PC_RA_ATTEMPT_REPORTED && d->reported.token_source_validated && d->reported.has_input_tokens ? d->reported.input_tokens : 0ULL)]];
        NSDecimalNumber *outCount=[NSDecimalNumber decimalNumberWithString:[NSString stringWithFormat:@"%llu",(d->state==PC_RA_ATTEMPT_REPORTED && d->reported.token_source_validated && d->reported.has_output_tokens ? d->reported.output_tokens : 0ULL)]];
        amount=[[[inPrice decimalNumberByMultiplyingBy:inCount] decimalNumberByAdding:[outPrice decimalNumberByMultiplyingBy:outCount]] decimalNumberByDividingBy:[NSDecimalNumber decimalNumberWithString:@"1000000"]];
        prior=[totals objectForKey:currency]; if (prior!=nil) amount=[prior decimalNumberByAdding:amount];
        if ([amount isEqualToNumber:[NSDecimalNumber notANumber]]) { (*unknown)++; return; }
        [totals setObject:amount forKey:currency]; if(incomplete) (*unknown)++;
    } @catch (NSException *ex) { (void)ex; (*unknown)++; }
}

@interface PCResourceLedger (PCRAExpenditureOwner)
- (void)rebuildExpenditure;
- (void)expenditureDidBegin:(NSString *)identifier;
- (void)expenditureDidEnd:(NSString *)identifier previousState:(pc_ra_attempt_state)previousState;
@end

@implementation PCResourceLedger

+ (NSString *)pricingKeyForURL:(NSURL *)url model:(NSString *)model
{
    NSString *scheme=[[url scheme] lowercaseString], *host=[[url host] lowercaseString], *path=[url path];
    NSNumber *port=[url port]; int p;
    if (!([scheme isEqual:@"http"] || [scheme isEqual:@"https"]) || [host length]==0U || ![model isKindOfClass:[NSString class]] || [model length]==0U ||
        [model UTF8String]==NULL || strlen([model UTF8String])>=128U || [model rangeOfCharacterFromSet:[NSCharacterSet newlineCharacterSet]].location!=NSNotFound) return nil;
    p=(port!=nil?[port intValue]:([scheme isEqual:@"https"]?443:80)); if (p<1 || p>65535) return nil;
    if (path==nil) path=@""; while ([path hasSuffix:@"/"] && [path length]>0U) path=[path substringToIndex:[path length]-1U];
    return [NSString stringWithFormat:@"%@://%@:%d%@\n%@",scheme,host,p,path,model];
}

+ (BOOL)validPricingCurrency:(NSString *)currency input:(NSString *)input output:(NSString *)output
{
    NSUInteger i; if (![currency isKindOfClass:[NSString class]] || [currency length]!=3U || PCRAPrice(input)==nil || PCRAPrice(output)==nil) return NO;
    for (i=0U;i<3U;i++) { unichar c=[currency characterAtIndex:i]; if (c<'A' || c>'Z') return NO; }
    return YES;
}

+ (unsigned long long)nowMs
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (unsigned long long)tv.tv_sec * 1000ULL + (unsigned long long)(tv.tv_usec / 1000);
}

- (BOOL)currentTimeMs:(unsigned long long *)nowMs
{
    unsigned long long current;
    if (nowMs==NULL || !_clockAvailable || !PCRAMonotonicMilliseconds(&current) || current<_clockOriginMonotonicMs ||
        current-_clockOriginMonotonicMs>ULLONG_MAX-_clockOriginMs) return NO;
    *nowMs=_clockOriginMs+(current-_clockOriginMonotonicMs);
    return YES;
}

- (id)initWithLineageOwner:(PCLineageOwner *)owner reason:(NSString **)reason
{
    return [self initWithLineageLease:[owner lineageLeaseHandle]
                              segment:[owner segmentIdentifier]
                                nowMs:[PCResourceLedger nowMs]
                               reason:reason];
}

- (id)initWithLineageLease:(const void *)lineageLease
                   segment:(NSString *)segmentIdentifier
                     nowMs:(unsigned long long)nowMs
                    reason:(NSString **)reason
{
    pc_ra_status status = PC_RA_INVALID_ARGUMENT;
    self = [super init];
    if (self == nil) return nil;
    _clockOriginMs=nowMs;
    _clockAvailable=PCRAMonotonicMilliseconds(&_clockOriginMonotonicMs);
    if (lineageLease != NULL && [segmentIdentifier length] > 0U)
        _ledger = pc_ra_open((const pc_ln_lease *)lineageLease, [segmentIdentifier UTF8String],
                             nowMs, &status);
    if (_ledger == NULL) {
        if (reason != NULL)
            *reason = [NSString stringWithFormat:@"The lineage resource ledger could not be opened (%s); nothing was executed.",
                pc_ra_status_name(status)];
        [self release];
        return nil;
    }
    _segmentIdentifier = [segmentIdentifier copy];
    [self rebuildExpenditure];
    return self;
}

- (void)dealloc
{
    [self close];
    [_segmentIdentifier release];
    [super dealloc];
}

- (void)close
{
    if (_ledger != NULL) pc_ra_close((pc_ra_ledger *)_ledger);
    _ledger = NULL;
    [_expenditureTotals release]; _expenditureTotals=nil;
    [_expenditureBeforeLast release]; _expenditureBeforeLast=nil;
    [_expenditureLastIdentifier release]; _expenditureLastIdentifier=nil;
    _expenditureUnknown=0ULL; _expenditureBeforeLastUnknown=0ULL;
}

- (void)rebuildExpenditure
{
    int count=pc_ra_attempt_count((pc_ra_ledger *)_ledger), i; pc_ra_attempt_detail detail;
    [_expenditureTotals release]; _expenditureTotals=[[NSMutableDictionary alloc] init]; _expenditureUnknown=0ULL;
    [_expenditureBeforeLast release]; _expenditureBeforeLast=nil;
    [_expenditureLastIdentifier release]; _expenditureLastIdentifier=nil;
    for(i=0;i<count;i++) {
        if(i==count-1) { _expenditureBeforeLast=[_expenditureTotals copy]; _expenditureBeforeLastUnknown=_expenditureUnknown; _expenditureLastIdentifier=[[NSString alloc] initWithFormat:@"A-%010d",i+1]; }
        if(pc_ra_attempt_detail_at((pc_ra_ledger *)_ledger,i,&detail)) PCRAAddExpenditure(&detail,_expenditureTotals,&_expenditureUnknown); else _expenditureUnknown++;
    }
}
- (void)expenditureDidBegin:(NSString *)identifier
{
    pc_ra_attempt_detail detail;
    if (_expenditureTotals==nil || !pc_ra_attempt_detail_named((pc_ra_ledger *)_ledger,[identifier UTF8String],&detail)) { [self rebuildExpenditure]; return; }
    [_expenditureBeforeLast release]; _expenditureBeforeLast=[_expenditureTotals copy]; _expenditureBeforeLastUnknown=_expenditureUnknown;
    [_expenditureLastIdentifier release]; _expenditureLastIdentifier=[identifier copy];
    PCRAAddExpenditure(&detail,_expenditureTotals,&_expenditureUnknown);
}
- (void)expenditureDidEnd:(NSString *)identifier previousState:(pc_ra_attempt_state)previousState
{
    pc_ra_attempt_detail detail;
    if (!pc_ra_attempt_detail_named((pc_ra_ledger *)_ledger,[identifier UTF8String],&detail)) { [self rebuildExpenditure]; return; }
    if (detail.state==previousState) return;
    if (![_expenditureLastIdentifier isEqual:identifier] || _expenditureBeforeLast==nil) { [self rebuildExpenditure]; return; }
    [_expenditureTotals release]; _expenditureTotals=[_expenditureBeforeLast mutableCopy]; _expenditureUnknown=_expenditureBeforeLastUnknown;
    PCRAAddExpenditure(&detail,_expenditureTotals,&_expenditureUnknown);
}
- (NSDictionary *)expenditureSnapshot
{
    NSMutableDictionary *strings=[NSMutableDictionary dictionary];
    for(NSString *key in _expenditureTotals) [strings setObject:[[_expenditureTotals objectForKey:key] stringValue] forKey:key];
    return [NSDictionary dictionaryWithObjectsAndKeys:strings,@"totals",[NSNumber numberWithUnsignedLongLong:_expenditureUnknown],@"unknown",nil];
}


- (BOOL)beginProviderAttemptForTurn:(unsigned int)turn attemptIdentifier:(NSString **)attemptIdentifier
                          pricingKey:(NSString *)pricingKey model:(NSString *)model
{
    unsigned long long nowMs; char identifier[PC_LN_ID_MAX+1]; pc_ra_pricing p; pc_ra_status status;
    NSDictionary *all=[[NSUserDefaults standardUserDefaults] objectForKey:PCResourcePricingDefaultsKey];
    NSDictionary *price=([all isKindOfClass:[NSDictionary class]] && pricingKey!=nil ? [all objectForKey:pricingKey] : nil);
    NSString *currency=[price isKindOfClass:[NSDictionary class]]?[price objectForKey:@"currency"]:nil;
    NSString *input=[price isKindOfClass:[NSDictionary class]]?[price objectForKey:@"input_per_million"]:nil;
    NSString *output=[price isKindOfClass:[NSDictionary class]]?[price objectForKey:@"output_per_million"]:nil;
    const char *m=([model isKindOfClass:[NSString class]]?[model UTF8String]:NULL);
    memset(&p,0,sizeof p); if (attemptIdentifier) *attemptIdentifier=nil;
    if (m!=NULL && strlen(m)<sizeof p.model) strcpy(p.model,m);
    if (p.model[0]!='\0' && [PCResourceLedger validPricingCurrency:currency input:input output:output]) {
        const char *c=[currency UTF8String], *in=[input UTF8String], *out=[output UTF8String];
        if (c && in && out && strlen(c)<sizeof p.currency && strlen(in)<sizeof p.input_per_million && strlen(out)<sizeof p.output_per_million) {
            p.present=1; strcpy(p.currency,c); strcpy(p.input_per_million,in); strcpy(p.output_per_million,out);
        }
    }
    if (_ledger==NULL || ![self currentTimeMs:&nowMs]) return NO;
    status=pc_ra_attempt_begin_priced((pc_ra_ledger *)_ledger,(unsigned long)turn,nowMs,&p,identifier,sizeof identifier);
    if (status!=PC_RA_OK) return NO;
    [self expenditureDidBegin:[NSString stringWithUTF8String:identifier]];
    if (attemptIdentifier) *attemptIdentifier=[NSString stringWithUTF8String:identifier]; return YES;
}


- (BOOL)endProviderAttempt:(NSString *)attemptIdentifier
                     usage:(NSDictionary *)usage
                httpStatus:(int)httpStatus
{
    unsigned long long nowMs;
    if (![self currentTimeMs:&nowMs]) return NO;
    return [self endProviderAttempt:attemptIdentifier usage:usage httpStatus:httpStatus nowMs:nowMs];
}

- (BOOL)endProviderAttempt:(NSString *)attemptIdentifier
                     usage:(NSDictionary *)usage
                httpStatus:(int)httpStatus
                     nowMs:(unsigned long long)nowMs
{
    pc_ra_consumption c;
    id input, output, total, cost;
    if (_ledger == NULL || [attemptIdentifier length] == 0U) return NO;
    memset(&c, 0, sizeof(c));
    c.token_source_validated=1; /* this adapter validates each JSON numeric type */
    c.http_status = httpStatus;
    if ([usage isKindOfClass:[NSDictionary class]]) {
        /* Only what the provider reported (Responses and Chat Completions
         * names); a missing figure stays missing. */
        input = [usage objectForKey:@"input_tokens"];
        if (input == nil) input = [usage objectForKey:@"prompt_tokens"];
        output = [usage objectForKey:@"output_tokens"];
        if (output == nil) output = [usage objectForKey:@"completion_tokens"];
        total = [usage objectForKey:@"total_tokens"];
        cost = [usage objectForKey:@"cost"];
        if (PCRAReportedTokens(input,&c.input_tokens)) { c.has_usage = 1; c.has_input_tokens=1; }
        if (PCRAReportedTokens(output,&c.output_tokens)) { c.has_usage = 1; c.has_output_tokens=1; }
        if (PCRAReportedTokens(total,&c.total_tokens)) { c.has_usage = 1; c.has_total_tokens=1; }
        if ([cost isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)cost)!=CFBooleanGetTypeID() &&
            [cost doubleValue]>=0.0 && [cost doubleValue]<(double)(ULLONG_MAX/1000000ULL)) {
            c.has_cost = 1;
            c.cost_micros = (unsigned long long)([cost doubleValue] * 1000000.0 + 0.5);
        }
    }
    { pc_ra_attempt_detail before; pc_ra_status status;
      BOOL hadBefore=pc_ra_attempt_detail_named((pc_ra_ledger *)_ledger,[attemptIdentifier UTF8String],&before);
      status=pc_ra_attempt_end((pc_ra_ledger *)_ledger, [attemptIdentifier UTF8String], &c, nowMs);
      if(hadBefore) [self expenditureDidEnd:attemptIdentifier previousState:before.state];
      return status == PC_RA_OK; }
}

- (BOOL)recordCommittedTurn:(unsigned int)turn
{
    if (_ledger == NULL) return NO;
    return pc_ra_turn_committed((pc_ra_ledger *)_ledger, [_segmentIdentifier UTF8String],
                                (unsigned long)turn) == PC_RA_OK;
}

- (BOOL)openActiveIntervalAt:(unsigned long long)nowMs
{
    /* A failed close leaves the old interval open. Reusing it would charge
     * paused time; reopening the ledger first recovers its durable bound. */
    return (!_activeIntervalUncertain && _ledger != NULL && pc_ra_interval_open((pc_ra_ledger *)_ledger, nowMs) == PC_RA_OK);
}

- (BOOL)checkpointActiveIntervalAt:(unsigned long long)nowMs
{
    return (_ledger != NULL && pc_ra_interval_checkpoint((pc_ra_ledger *)_ledger, nowMs) == PC_RA_OK);
}

- (BOOL)closeActiveIntervalAt:(unsigned long long)nowMs
{
    BOOL ok=(_ledger != NULL && pc_ra_interval_close((pc_ra_ledger *)_ledger, nowMs) == PC_RA_OK);
    if (!ok) _activeIntervalUncertain=YES;
    return ok;
}

- (void)markActiveIntervalUncertain { _activeIntervalUncertain=YES; }

- (NSDictionary *)summary
{
    pc_ra_summary s;
    NSDictionary *expenditure;
    if (_ledger == NULL) return nil;
    pc_ra_summarize((pc_ra_ledger *)_ledger, &s);
    expenditure=[self expenditureSnapshot];
    if (_activeIntervalUncertain) { s.lower_bound_dimensions |= 8U; s.intervals_lower_bound++; }
    return [NSDictionary dictionaryWithObjectsAndKeys:
        PCRADictionaryFromVector(&s.usage), @"usage",
        [NSNumber numberWithUnsignedLongLong:s.attempts], @"provider_attempts",
        [NSNumber numberWithUnsignedLongLong:s.attempts_reported], @"provider_attempts_reported",
        [NSNumber numberWithUnsignedLongLong:s.attempts_unreported], @"provider_attempts_consumption_unreported",
        [NSNumber numberWithUnsignedLongLong:s.intervals_lower_bound], @"active_intervals_lower_bound",
        /* F4-009: unmeasured attempts are disclosed and the affected totals are declared lower bounds, never exact */
        [NSNumber numberWithUnsignedLongLong:s.attempts_tokens_unmeasured], @"provider_attempts_tokens_unmeasured",
        [NSNumber numberWithUnsignedLongLong:s.attempts_cost_unmeasured], @"provider_attempts_cost_unmeasured",
        [NSNumber numberWithUnsignedLongLong:s.input_tokens], @"input_tokens",
        [NSNumber numberWithUnsignedLongLong:s.output_tokens], @"output_tokens",
        [NSNumber numberWithUnsignedLongLong:s.input_tokens_unmeasured], @"input_tokens_unmeasured_attempts",
        [NSNumber numberWithUnsignedLongLong:s.output_tokens_unmeasured], @"output_tokens_unmeasured_attempts",
        [expenditure objectForKey:@"totals"], @"calculated_expenditure",
        [expenditure objectForKey:@"unknown"], @"expenditure_unmeasured_attempts",
        [NSDictionary dictionaryWithObjectsAndKeys:
            [NSNumber numberWithBool:NO], @"committed_turns",
            [NSNumber numberWithBool:((s.lower_bound_dimensions & 2U) != 0U)], @"tokens",
            [NSNumber numberWithBool:((s.lower_bound_dimensions & 4U) != 0U)], @"cost_micros",
            [NSNumber numberWithBool:((s.lower_bound_dimensions & 8U) != 0U)], @"active_ms", nil], @"usage_is_lower_bound",
        (s.lower_bound_dimensions != 0U || s.input_tokens==ULLONG_MAX || s.output_tokens==ULLONG_MAX
            ? @"Some usage figures are lower bounds (at least the figure shown) because observations are unavailable or a sum reached its representable limit."
            : @"All provider attempts and active-time intervals were measured; usage totals are exact."), @"usage_disclosure",
        nil];
}

@end
