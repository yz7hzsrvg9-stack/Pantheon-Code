/* Disposable projection: never supplies policy or scientific authority. */
#import "PCConductorObservations.h"
#import "PCConductor.h"
#import "../Stage16/PCLineageOwner.h"
#import "../Stage16/PCLineageCore.h"
#import "../JSON/PCJSON.h"
#include "PCConductorPaging.h"
#include <sys/stat.h>
#include <errno.h>
#include <stdlib.h>
#include <limits.h>

/* Read canonical originals without accepting a changed or unowned name. */
/* 15 Dec (cold restore): the committed call facts of the newest turns, for projecting results of turns still inside a native
 * window.  A window never exceeds PCC_CONT_GROUP_LIMIT (128) turns, so older turns are dropped; their results use the display. */
#define PCO_CALL_FACT_TURNS 128U
static void PCORememberCalls(NSMutableDictionary *byTurn, NSArray *calls, unsigned int turn)
{
    if (turn==0U) return;
    [byTurn setObject:[NSArray arrayWithArray:(calls ?: [NSArray array])] forKey:[NSNumber numberWithUnsignedInt:turn]];
    if (turn>PCO_CALL_FACT_TURNS) [byTurn removeObjectForKey:[NSNumber numberWithUnsignedInt:turn-PCO_CALL_FACT_TURNS]];
}
static NSData *PCOReadBound(NSString *path, size_t limit, BOOL *absent)
{
    struct stat before, after; char *bytes=NULL; size_t length=0U; int status;
    if (absent) *absent=NO;
    if (lstat([path fileSystemRepresentation],&before)!=0) {
        if (absent && errno==ENOENT) *absent=YES;
        return nil;
    }
    if (!S_ISREG(before.st_mode) || before.st_nlink!=1) return nil;
    status=pc_fs_read_bounded([path fileSystemRepresentation],limit,&bytes,&length);
    if (status!=0 || lstat([path fileSystemRepresentation],&after)!=0 || !S_ISREG(after.st_mode) || after.st_nlink!=1 ||
        before.st_dev!=after.st_dev || before.st_ino!=after.st_ino || before.st_size!=after.st_size ||
        before.st_mtime!=after.st_mtime || before.st_ctime!=after.st_ctime) { free(bytes); return nil; }
    return [NSData dataWithBytesNoCopy:bytes length:length freeWhenDone:YES];
}

static NSDictionary *PCOReadTurn(NSString *root, unsigned int turn)
{
    NSString *turnPath=[root stringByAppendingPathComponent:[NSString stringWithFormat:@"turn-%06u-rec",turn]];
    NSString *decisionPath=[root stringByAppendingPathComponent:[NSString stringWithFormat:@"decision-%06u-json",turn]];
    NSData *turnBytes=PCOReadBound(turnPath,4U*1024U*1024U,NULL);
    BOOL absent=NO;
    NSData *decisionBytes=PCOReadBound(decisionPath,96U*1024U*1024U,&absent);
    NSString *body=(turnBytes!=nil ? [[[NSString alloc] initWithData:turnBytes encoding:NSUTF8StringEncoding] autorelease] : nil);
    id decision=(decisionBytes!=nil ? [PCJSON parseJSONData:decisionBytes error:NULL] : nil);
    NSDictionary *facts;
    NSArray *calls;
    NSMutableArray *results=[NSMutableArray array];
    if (turnBytes==nil || (decisionBytes==nil && !absent) || (decisionBytes!=nil && ![decision isKindOfClass:[NSDictionary class]])) return nil;
    facts=[PCConductor exportFactsForCommittedTurnBody:body turn:turn decision:decision];
    if (facts==nil) return nil;
    calls=([decision isKindOfClass:[NSDictionary class]] ? [decision objectForKey:@"calls"] : nil);
    for (NSUInteger i=0U; i<[calls count]; i++) {
        NSString *path=[root stringByAppendingPathComponent:[NSString stringWithFormat:@"result-%06u-%02lu-json",turn,(unsigned long)i]];
        NSData *result=PCOReadBound(path,PC_PAGE_MAX_PAYLOAD,NULL);
        NSDictionary *binding=[[facts objectForKey:@"digests"] objectForKey:[NSString stringWithFormat:@"%lu",(unsigned long)i]];
        char digest[PC_SHA256_HEX]; id parsed;
        if (result==nil || [result length]!=[[binding objectForKey:@"bytes"] unsignedLongLongValue]) return nil;
        pc_sha256_hex([result bytes],[result length],digest);
        parsed=[PCJSON parseJSONData:result error:NULL];
        if (![[binding objectForKey:@"sha256"] isEqual:[NSString stringWithUTF8String:digest]] || ![parsed isKindOfClass:[NSDictionary class]]) return nil;
        [results addObject:parsed];
    }
    return [NSDictionary dictionaryWithObjectsAndKeys:(calls ?: [NSArray array]),@"calls",results,@"results",nil];
}

static BOOL PCOReplayable(NSString *root, unsigned int cursor)
{
    unsigned int turn;
    for (turn=1U; turn<=cursor; turn++) {
        NSAutoreleasePool *pool=[[NSAutoreleasePool alloc] init];
        BOOL valid=(PCOReadTurn(root,turn)!=nil);
        [pool drain]; if (!valid) return NO;
        if (turn==UINT_MAX) break;
    }
    return YES;
}

static NSArray *PCOFields(NSString *tool)
{
    if ([tool isEqual:@"list_directory"]) return [NSArray arrayWithObjects:@"items",@"total_items",@"truncated",nil];
    if ([tool isEqual:@"file_info"]) return [NSArray arrayWithObjects:@"type",@"size_bytes",@"modified",@"readable",nil];
    if ([tool isEqual:@"read_file"]) return [NSArray arrayWithObjects:@"content",@"bytes_returned",@"truncated",@"sha256",@"decoded_from",@"raw_sha256",@"raw_size_bytes",@"editable",nil];
    if ([tool isEqual:@"read_file_range"]) return [NSArray arrayWithObjects:@"content",@"start_line",@"end_line",@"total_lines",@"has_more",@"sha256",@"streamed",@"byte_limited",@"sha256_status",@"editable",@"size_bytes",nil];
    if ([tool isEqual:@"binary_lab_external_list"]) return [NSArray arrayWithObjects:@"entries",@"truncated",nil];
    if ([tool isEqual:@"binary_lab_external_info"]) return [NSArray arrayWithObjects:@"readable",@"is_directory",@"trust_classification",@"file_type",@"size",@"size_bytes",@"modified",@"modified_at",@"sha256",nil];
    return nil;
}

/* Canonical encoding is independent of NSDictionary enumeration order. */
static BOOL PCOBoolean(id value)
{
    return [value isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)value)==CFBooleanGetTypeID();
}
static BOOL PCONonnegativeInteger(id value)
{
    return [value isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)value)==CFNumberGetTypeID() &&
        !CFNumberIsFloatType((CFNumberRef)value) && [value longLongValue]>=0;
}
static BOOL PCOListingItemsValid(NSArray *items, BOOL external)
{
    for (id item in items) {
        if (![item isKindOfClass:[NSDictionary class]]) return NO;
        id name=[item objectForKey:@"name"]; if (![name isKindOfClass:[NSString class]] || [name length]==0U) return NO;
        if (external) {
            id path=[item objectForKey:@"absolute_path"], directory=[item objectForKey:@"is_directory"], size=[item objectForKey:@"size"];
            if (![path isKindOfClass:[NSString class]] || [path length]==0U || !PCOBoolean(directory) || (size!=nil && !PCONonnegativeInteger(size))) return NO;
        } else {
            id type=[item objectForKey:@"type"]; if (![type isKindOfClass:[NSString class]] || !([type isEqual:@"file"] || [type isEqual:@"directory"])) return NO;
        }
    }
    return YES;
}

static NSString *PCOCanonical(id value)
{
    if ([value isKindOfClass:[NSDictionary class]]) {
        NSMutableArray *parts=[NSMutableArray array];
        NSArray *keys=[[value allKeys] sortedArrayUsingSelector:@selector(compare:)];
        for (NSString *key in keys) [parts addObject:[NSString stringWithFormat:@"%@:%@",[PCJSON stringify:key],PCOCanonical([value objectForKey:key])]];
        return [NSString stringWithFormat:@"{%@}",[parts componentsJoinedByString:@","]];
    }
    if ([value isKindOfClass:[NSArray class]]) {
        NSMutableArray *parts=[NSMutableArray array];
        for (id item in value) [parts addObject:PCOCanonical(item)];
        return [NSString stringWithFormat:@"[%@]",[parts componentsJoinedByString:@","]];
    }
    return [PCJSON stringify:value];
}
static NSString *PCODigest(id value)
{
    NSData *data=[PCOCanonical(value) dataUsingEncoding:NSUTF8StringEncoding]; char hex[PC_SHA256_HEX];
    if (data == nil) return nil; pc_sha256_hex([data bytes],[data length],hex); return [NSString stringWithUTF8String:hex];
}

static NSString *PCOBounded(NSString *value, NSUInteger limit)
{
    NSData *data=[value dataUsingEncoding:NSUTF8StringEncoding]; NSUInteger n=[data length]; const unsigned char *p=[data bytes];
    if (n <= limit) return value;
    n=limit; while (n>0U && (p[n] & 0xc0U)==0x80U) n--;
    NSString *cut=[[[NSString alloc] initWithBytes:p length:n encoding:NSUTF8StringEncoding] autorelease];
    return [NSString stringWithFormat:@"%@…",(cut ?: @"")];
}
/* CC-3a: a readable scope for analysis rows. Identity still uses the full
 * canonical arguments; this text only lets the model tell rows apart.
 * Long values are shortened in the middle so the distinguishing tail stays. */
static NSString *PCOElided(NSString *value, NSUInteger limit)
{
    NSData *data=[value dataUsingEncoding:NSUTF8StringEncoding]; NSUInteger n=[data length], head, tail; const unsigned char *p=[data bytes];
    if (data==nil) return @"";
    if (n<=limit) return value;
    if (limit<12U) return PCOBounded(value,limit);
    head=(limit-3U)/3U; tail=n-((limit-3U)-head);
    while (head>0U && (p[head]&0xc0U)==0x80U) head--;
    while (tail<n && (p[tail]&0xc0U)==0x80U) tail++;
    NSString *a=[[[NSString alloc] initWithBytes:p length:head encoding:NSUTF8StringEncoding] autorelease];
    NSString *b=[[[NSString alloc] initWithBytes:p+tail length:n-tail encoding:NSUTF8StringEncoding] autorelease];
    return [NSString stringWithFormat:@"%@…%@",(a ?: @""),(b ?: @"")];
}
/* Keep whole trailing path components: the import or reconstruction
 * identifier and the file name are what distinguish one analysis from another. */
static NSString *PCOShortPath(NSString *value)
{
    if ([value rangeOfString:@"/"].location==NSNotFound || [value lengthOfBytesUsingEncoding:NSUTF8StringEncoding]<=40U) return value;
    NSArray *parts=[value componentsSeparatedByString:@"/"]; NSString *tail=nil; NSInteger i;
    for (i=(NSInteger)[parts count]-1;i>=0;i--) {
        NSString *next=(tail==nil ? [parts objectAtIndex:(NSUInteger)i] : [NSString stringWithFormat:@"%@/%@",[parts objectAtIndex:(NSUInteger)i],tail]);
        if (tail!=nil && [next lengthOfBytesUsingEncoding:NSUTF8StringEncoding]>52U) break;
        tail=next;
    }
    if (i<0) return value; /* every component fitted: nothing was left out */
    return [@"…/" stringByAppendingString:PCOElided(tail ?: @"",52U)];
}
/* Plain printable ASCII appears bare; anything else is JSON-quoted, so a
 * value can never start a new line or imitate another row. */
static NSString *PCOScopeValue(id value)
{
    if ([value isKindOfClass:[NSString class]]) {
        /* Decide on the original value; the shortening mark itself is ours. */
        const char *u=[value UTF8String]; BOOL bare=(u!=NULL && *u!='\0'); NSString *s=PCOElided(PCOShortPath(value),64U); /* one huge value cannot crowd out the rest */
        for (const char *q=u; bare && *q; q++) if (*q<=' ' || *q>'~' || *q=='"' || *q=='\\' || *q=='=') bare=NO;
        return (bare ? s : [PCJSON stringify:s]);
    }
    if ([value isKindOfClass:[NSArray class]]) {
        NSMutableArray *items=[NSMutableArray array]; for (id item in value) [items addObject:PCOScopeValue(item)];
        return [NSString stringWithFormat:@"[%@]",[items componentsJoinedByString:@","]];
    }
    return PCOCanonical(value);
}
static NSString *PCOScope(NSString *tool, NSDictionary *args)
{
    NSMutableArray *parts=[NSMutableArray array];
    if ([tool isEqual:@"run_command"]) {
        id exe=[args objectForKey:@"executable"], list=[args objectForKey:@"arguments"], wd=[args objectForKey:@"working_directory"];
        if (exe!=nil && ![exe isKindOfClass:[NSString class]]) [parts addObject:PCOScopeValue(exe)]; /* a string executable is already the row subject */
        if ([list isKindOfClass:[NSArray class]]) { for (id a in list) [parts addObject:PCOScopeValue(a)]; }
        else if (list!=nil) [parts addObject:PCOScopeValue(list)];
        if (wd!=nil && ![wd isEqual:@"."] && ![wd isEqual:@""]) [parts addObject:[@"in " stringByAppendingString:PCOScopeValue(wd)]];
    } else {
        for (id key in [args allKeys]) if (![key isKindOfClass:[NSString class]]) return PCOElided(PCOCanonical(args),160U);
        /* Path arguments name what was analysed, so they come first and survive the cut. */
        NSMutableArray *keys=[NSMutableArray array], *others=[NSMutableArray array];
        for (NSString *key in [[args allKeys] sortedArrayUsingSelector:@selector(compare:)])
            [(([[key lowercaseString] hasSuffix:@"path"] || [[key lowercaseString] hasSuffix:@"paths"]) ? keys : others) addObject:key];
        [keys addObjectsFromArray:others];
        for (NSString *key in keys) {
            id v=[args objectForKey:key];
            if (v==[NSNull null] || ([v isKindOfClass:[NSString class]] && [v length]==0U) || ([v isKindOfClass:[NSArray class]] && [v count]==0U) || ([v isKindOfClass:[NSDictionary class]] && [v count]==0U)) continue;
            [parts addObject:[NSString stringWithFormat:@"%@=%@",PCOScopeValue(key),PCOScopeValue(v)]];
        }
    }
    return PCOBounded([parts componentsJoinedByString:@" "],157U);
}
static NSString *PCOObserved(NSString *tool, NSDictionary *payload, BOOL ok)
{
    if (!ok) return @"check failed; see retained diagnostic";
    if ([tool isEqual:@"file_info"] || [tool isEqual:@"binary_lab_external_info"]) {
        id size=[payload objectForKey:@"size_bytes"]; if (size==nil) size=[payload objectForKey:@"size"];
        id type=[payload objectForKey:@"type"]; if (type==nil) type=[payload objectForKey:@"file_type"];
        if (type==nil && [payload objectForKey:@"is_directory"]!=nil) type=[[payload objectForKey:@"is_directory"] boolValue] ? @"directory" : @"file";
        id readable=[payload objectForKey:@"readable"], modified=[payload objectForKey:@"modified"]; if (modified==nil) modified=[payload objectForKey:@"modified_at"];
        return [NSString stringWithFormat:@"inspected metadata; type %@; size %@ bytes; readable %@; modified %@",(type ?: @"unknown"),(size ?: @"unknown"),(readable ?: @"unknown"),(modified ?: @"unknown")];
    }
    if ([tool isEqual:@"list_directory"] || [tool isEqual:@"binary_lab_external_list"]) {
        id rows=[payload objectForKey:([tool isEqual:@"list_directory"] ? @"items" : @"entries")], truncated=[payload objectForKey:@"truncated"];
        if (![rows isKindOfClass:[NSArray class]]) return @"listing entries unavailable; consult retained result";
        return [NSString stringWithFormat:@"listed %lu entries%@",(unsigned long)[rows count],truncated==nil ? @"; completeness unreported" : ([truncated boolValue] ? @"; listing truncated" : @"; listing not truncated within scope")];
    }
    if ([tool isEqual:@"read_file_range"]) {
        id more=[payload objectForKey:@"has_more"];
        return [NSString stringWithFormat:@"read lines %@–%@%@",([payload objectForKey:@"start_line"] ?: @"?"),([payload objectForKey:@"end_line"] ?: @"?"),more==nil ? @"; coverage unreported" : (([more boolValue] || [[payload objectForKey:@"byte_limited"] boolValue]) ? @"; partial coverage" : @"; scoped range")];
    }
    id bytes=[payload objectForKey:@"bytes_returned"]; if (bytes==nil) bytes=[payload objectForKey:@"raw_size_bytes"];
    id truncated=[payload objectForKey:@"truncated"], decoded=[payload objectForKey:@"decoded_from"];
    return [NSString stringWithFormat:@"read file; %@ bytes %@%@%@",(bytes ?: @"unknown"),decoded!=nil ? @"raw" : @"returned",truncated==nil ? @"; completeness unreported" : ([truncated boolValue] ? @"; truncated" : @"; not truncated within scope"),decoded!=nil ? @"; decoded representation" : @""];
}

/* CC-3: analysis identity uses the full argument object and only owner-supplied
   input fingerprints, never output/report digests. */
static BOOL PCOAnalysisTool(NSString *tool)
{
    return [tool isEqual:@"run_command"] || [tool hasPrefix:@"binary_lab_analyze_"] ||
        [tool hasPrefix:@"binary_lab_classify_"] || [tool hasPrefix:@"binary_lab_inspect_"] ||
        [tool hasPrefix:@"binary_lab_reconstruct_"];
}
static NSDictionary *PCOInputDigests(NSDictionary *payload)
{
    NSMutableDictionary *digests=[NSMutableDictionary dictionary];
    for (NSString *key in [payload allKeys]) {
        NSString *lower=[key lowercaseString];
        if (([lower hasSuffix:@"sha256"] || [lower hasSuffix:@"fingerprint"]) &&
            ![lower hasPrefix:@"report"] && ![lower hasPrefix:@"analysisresult"] &&
            ![lower hasPrefix:@"output"] && ![lower hasPrefix:@"test_origin"] &&
            [[payload objectForKey:key] isKindOfClass:[NSString class]] &&
            ([lower rangeOfString:@"kernel"].location!=NSNotFound || [lower rangeOfString:@"kext"].location!=NSNotFound ||
             [lower rangeOfString:@"input"].location!=NSNotFound || [lower rangeOfString:@"source"].location!=NSNotFound ||
             [lower rangeOfString:@"cache"].location!=NSNotFound || [lower rangeOfString:@"image"].location!=NSNotFound))
            [digests setObject:[payload objectForKey:key] forKey:key];
    }
    return digests;
}
static NSString *PCOAnalysisObserved(NSString *tool, NSDictionary *envelope, NSDictionary *payload)
{
    id outcome=[envelope objectForKey:@"outcome_class"]; if (![outcome isKindOfClass:[NSString class]]) outcome=[envelope objectForKey:@"outcomeClass"];
    if (![outcome isKindOfClass:[NSString class]] || [outcome length]==0U) outcome=([[envelope objectForKey:@"ok"] boolValue] ? @"APPLIED" : @"UNKNOWN");
    NSMutableArray *parts=[NSMutableArray arrayWithObject:outcome];
    if ([tool isEqual:@"run_command"]) {
        id status=[payload objectForKey:@"exit_status"]; if (status==nil) status=[envelope objectForKey:@"status"];
        if ([status isKindOfClass:[NSNumber class]]) [parts addObject:[NSString stringWithFormat:@"exit status %@",status]];
        else [parts addObject:@"command status unavailable"];
    } else {
        NSArray *keys=[NSArray arrayWithObjects:@"analysisStatus",@"reconstructionStatus",@"privateKPIDependencyAssessment",@"symbolClosureState",@"imageClosureState",@"classification",@"materializationStatus",@"status",nil];
        for (NSString *key in keys) { id v=[payload objectForKey:key]; if ([v isKindOfClass:[NSString class]] && [v length]>0U) { [parts addObject:PCOBounded(v,100U)]; break; } }
        if ([parts count]==1U) {
            for (NSString *key in [NSArray arrayWithObjects:@"instructionCount",@"symbolCount",@"imageCount",@"entryCount",@"fixupCount",nil]) {
                id value=[payload objectForKey:key]; if (PCONonnegativeInteger(value)) { [parts addObject:[NSString stringWithFormat:@"%@: %@",key,value]]; break; }
            }
            if ([parts count]==1U && PCOBoolean([payload objectForKey:@"complete"])) [parts addObject:([[payload objectForKey:@"complete"] boolValue] ? @"complete within scope" : @"incomplete")];
            if ([parts count]==1U) [parts addObject:@"details in retained result"];
        }
        id closure=[payload objectForKey:@"closureFullyEvaluated"];
        if (PCOBoolean(closure) && ![closure boolValue]) [parts addObject:@"closure not fully evaluated"];
        for (NSString *key in [NSArray arrayWithObjects:@"symbolClosureState",@"imageClosureState",nil]) { id v=[payload objectForKey:key]; if ([v isKindOfClass:[NSString class]] && [v rangeOfString:@"UNRESOLVED"].location!=NSNotFound && ![parts containsObject:v]) [parts addObject:v]; }
        for (NSString *key in [NSArray arrayWithObjects:@"unresolvedDependencies",@"unresolvedSymbols",@"coverage_limits_hit",nil]) {
            id value=[payload objectForKey:key]; if ([value isKindOfClass:[NSArray class]] && [value count]>0U) { [parts addObject:[NSString stringWithFormat:@"%@: %lu",key,(unsigned long)[value count]]]; break; }
        }
        for (NSString *key in [NSArray arrayWithObjects:@"resourceLimitHit",@"indirectSymbolsLimitation",@"cacheLocalSymbolsLimitation",@"limitation",nil]) {
            id value=[payload objectForKey:key]; if ([value isKindOfClass:[NSString class]] && [value length]>0U) { [parts addObject:PCOBounded(value,100U)]; break; }
        }
        if (PCOBoolean([payload objectForKey:@"complete"]) && ![[payload objectForKey:@"complete"] boolValue]) [parts addObject:@"incomplete"];
        id message=[envelope objectForKey:@"message"]; if (![message isKindOfClass:[NSString class]] || [message length]==0U) message=[payload objectForKey:@"limitation"];
        if ([message isKindOfClass:[NSString class]] && [message length]>0U) [parts addObject:PCOBounded(message,120U)];
    }
    return [parts componentsJoinedByString:@"; "];
}

static BOOL PCOValidEntry(id value, BOOL allowHistory)
{
    if (![value isKindOfClass:[NSDictionary class]]) return NO;
    NSArray *strings=[NSArray arrayWithObjects:@"subject",@"tool",@"handle",@"digest",@"observed",@"scope",nil];
    for (NSString *key in strings) if (![[value objectForKey:key] isKindOfClass:[NSString class]]) return NO;
    NSArray *numbers=[NSArray arrayWithObjects:@"turn",@"comparable",@"zero",@"failure",@"partial",nil];
    for (NSString *key in numbers) if (![[value objectForKey:key] isKindOfClass:[NSNumber class]]) return NO;
    id citation=[value objectForKey:@"citation_id"]; if (citation!=nil && ![citation isKindOfClass:[NSString class]]) return NO;
    id history=[value objectForKey:@"history"];
    if (history!=nil) { if (!allowHistory || ![history isKindOfClass:[NSArray class]] || [history count]>3U) return NO; for (id item in history) if (!PCOValidEntry(item,NO)) return NO; }
    id last=[value objectForKey:@"lastComparable"]; if (last!=nil && !PCOValidEntry(last,NO)) return NO;
    return YES;
}
static BOOL PCOValidRecord(id record)
{
    if (![record isKindOfClass:[NSDictionary class]]) return NO;
    id entries=[record objectForKey:@"entries"], calls=[record objectForKey:@"calls"], summary=[record objectForKey:@"summary"];
    if (![entries isKindOfClass:[NSDictionary class]] || [entries count]>64U || ![calls isKindOfClass:[NSArray class]] || [calls count]>32U || ![summary isKindOfClass:[NSDictionary class]]) return NO;
    for (id key in entries) if (![key isKindOfClass:[NSString class]] || !PCOValidEntry([entries objectForKey:key],YES)) return NO;
    for (id fact in calls) if (![fact isKindOfClass:[NSDictionary class]]) return NO;
    NSArray *numbers=[NSArray arrayWithObjects:@"turn",@"total",@"tracked",@"repeated",@"unchanged",@"changed",@"unknown",@"partial",nil];
    for (NSString *key in numbers) if (![[summary objectForKey:key] isKindOfClass:[NSNumber class]]) return NO;
    return [[summary objectForKey:@"subjects"] isKindOfClass:[NSDictionary class]];
}

@implementation PCConductorObservations
- (id)initWithOwner:(PCLineageOwner *)owner investigationIdentifier:(NSString *)identifier
{
    if ((self=[super init])) { _owner=[owner retain]; _identifier=[identifier copy]; _callsByTurn=[[NSMutableDictionary alloc] init]; _entries=[[NSMutableDictionary alloc] init]; _staged=[[NSMutableDictionary alloc] init]; _calls=[[NSMutableArray alloc] init]; _lastCalls=[[NSMutableArray alloc] init]; _summaries=[[NSMutableArray alloc] init]; _latestKeys=[[NSMutableArray alloc] init]; _rootIndex=[[NSMutableArray alloc] init]; _rootMarkers=[[NSMutableDictionary alloc] init]; _handleKeys=[[NSMutableDictionary alloc] init]; _handleEntries=[[NSMutableDictionary alloc] init]; _branchCounts=[[NSMutableDictionary alloc] init]; _indexes=[[NSMutableArray alloc] init]; for (int i=0; i<4; i++) [_indexes addObject:[NSMutableArray array]]; }
    return self;
}
- (void)dealloc { [_callsByTurn release]; [_owner release]; [_identifier release]; [_cachedRecall release]; [_cachedCitationSignature release]; [_entries release]; [_staged release]; [_calls release]; [_lastCalls release]; [_summaries release]; [_indexes release]; [_latestKeys release]; [_rootIndex release]; [_rootMarkers release]; [_handleKeys release]; [_handleEntries release]; [_branchCounts release]; [super dealloc]; }
- (unsigned int)categoryForEntry:(NSDictionary *)entry
{
    if ([[entry objectForKey:@"zero"] boolValue]) return 0U;
    if ([[entry objectForKey:@"failure"] boolValue]) return 1U;
    if ([[entry objectForKey:@"partial"] boolValue]) return 2U;
    return 3U;
}
- (NSString *)groupForSubject:(NSString *)subject
{
    NSArray *parts=[subject pathComponents];
    if ([subject hasPrefix:@"/"]) return [parts count]>2U ? [NSString pathWithComponents:[parts subarrayWithRange:NSMakeRange(0,3)]] : @"/";
    return [parts count]>0U ? [parts objectAtIndex:0] : @".";
}
- (void)applyEntries:(NSDictionary *)entries
{
    [_cachedRecall release]; _cachedRecall=nil;
    for (NSString *key in [[entries allKeys] sortedArrayUsingSelector:@selector(compare:)]) {
        NSDictionary *old=[_entries objectForKey:key], *entry=[entries objectForKey:key];
        if (old!=nil) {
            if ([[old objectForKey:@"zero"] boolValue] && _flagCounts[0]>0U) _flagCounts[0]--;
            if ([[old objectForKey:@"failure"] boolValue] && _flagCounts[1]>0U) _flagCounts[1]--;
            if ([[old objectForKey:@"partial"] boolValue] && _flagCounts[2]>0U) _flagCounts[2]--;
            NSMutableArray *oldIndex=[_indexes objectAtIndex:[self categoryForEntry:old]];
            NSUInteger lo=0U, hi=[oldIndex count];
            while (lo<hi) {
                NSUInteger mid=lo+(hi-lo)/2U; NSString *otherKey=[oldIndex objectAtIndex:mid]; NSDictionary *other=[_entries objectForKey:otherKey];
                unsigned int a=[[old objectForKey:@"turn"] unsignedIntValue], b=[[other objectForKey:@"turn"] unsignedIntValue];
                NSComparisonResult cmp=[[old objectForKey:@"subject"] compare:[other objectForKey:@"subject"]];
                if (a>b || (a==b && (cmp==NSOrderedAscending || (cmp==NSOrderedSame && [key compare:otherKey]==NSOrderedAscending)))) hi=mid;
                else if (a==b && cmp==NSOrderedSame && [key isEqual:otherKey]) { [oldIndex removeObjectAtIndex:mid]; break; }
                else lo=mid+1U;
            }
            if ([[_handleKeys objectForKey:[old objectForKey:@"handle"]] isEqual:key]) { [_handleKeys removeObjectForKey:[old objectForKey:@"handle"]]; [_handleEntries removeObjectForKey:[old objectForKey:@"handle"]]; }
            NSString *oldCitation=[old objectForKey:@"citation_id"]; if (oldCitation!=nil && [[_handleKeys objectForKey:oldCitation] isEqual:key] && [[[_handleEntries objectForKey:oldCitation] objectForKey:@"handle"] isEqual:[old objectForKey:@"handle"]]) { [_handleKeys removeObjectForKey:oldCitation]; [_handleEntries removeObjectForKey:oldCitation]; }
            for (NSDictionary *historical in [old objectForKey:@"history"]) { if ([[_handleKeys objectForKey:[historical objectForKey:@"handle"]] isEqual:key]) { [_handleKeys removeObjectForKey:[historical objectForKey:@"handle"]]; [_handleEntries removeObjectForKey:[historical objectForKey:@"handle"]]; } NSString *citation=[historical objectForKey:@"citation_id"]; if (citation!=nil && [[_handleKeys objectForKey:citation] isEqual:key] && [[[_handleEntries objectForKey:citation] objectForKey:@"handle"] isEqual:[historical objectForKey:@"handle"]]) { [_handleKeys removeObjectForKey:citation]; [_handleEntries removeObjectForKey:citation]; } }
            NSString *group=[self groupForSubject:[old objectForKey:@"subject"]]; NSUInteger count=[[_branchCounts objectForKey:group] unsignedIntegerValue];
            if (count>1U) [_branchCounts setObject:[NSNumber numberWithUnsignedInteger:count-1U] forKey:group]; else [_branchCounts removeObjectForKey:group];
        }
        if ([[entry objectForKey:@"zero"] boolValue]) _flagCounts[0]++;
        if ([[entry objectForKey:@"failure"] boolValue]) _flagCounts[1]++;
        if ([[entry objectForKey:@"partial"] boolValue]) _flagCounts[2]++;
        [_entries setObject:entry forKey:key]; [_handleKeys setObject:key forKey:[entry objectForKey:@"handle"]]; [_handleEntries setObject:entry forKey:[entry objectForKey:@"handle"]];
        for (NSDictionary *historical in [entry objectForKey:@"history"]) { if ([_handleKeys objectForKey:[historical objectForKey:@"handle"]]==nil) { [_handleKeys setObject:key forKey:[historical objectForKey:@"handle"]]; [_handleEntries setObject:historical forKey:[historical objectForKey:@"handle"]]; } NSString *citation=[historical objectForKey:@"citation_id"]; if (citation!=nil) { [_handleKeys setObject:key forKey:citation]; [_handleEntries setObject:historical forKey:citation]; } }
        NSString *citation=[entry objectForKey:@"citation_id"]; if (citation!=nil) { [_handleKeys setObject:key forKey:citation]; [_handleEntries setObject:entry forKey:citation]; }
        NSString *group=[self groupForSubject:[entry objectForKey:@"subject"]]; [_branchCounts setObject:[NSNumber numberWithUnsignedInteger:[[_branchCounts objectForKey:group] unsignedIntegerValue]+1U] forKey:group];
        NSString *tool=[entry objectForKey:@"tool"];
        if (([tool isEqual:@"list_directory"] || [tool isEqual:@"binary_lab_external_list"]) && ![[entry objectForKey:@"failure"] boolValue]) {
            NSDictionary *held=[_rootMarkers objectForKey:group], *previous=[held objectForKey:@"entry"];
            NSUInteger depth=[[[entry objectForKey:@"subject"] pathComponents] count], oldDepth=previous!=nil ? [[[previous objectForKey:@"subject"] pathComponents] count] : NSUIntegerMax;
            if (previous==nil || depth<oldDepth || (depth==oldDepth && [[entry objectForKey:@"turn"] unsignedIntValue]>[[previous objectForKey:@"turn"] unsignedIntValue])) {
                if (held==nil) { NSUInteger lo=0U, hi=[_rootIndex count]; while (lo<hi) { NSUInteger mid=lo+(hi-lo)/2U; if ([group compare:[_rootIndex objectAtIndex:mid]]==NSOrderedAscending) hi=mid; else lo=mid+1U; } [_rootIndex insertObject:group atIndex:lo]; }
                [_rootMarkers setObject:[NSDictionary dictionaryWithObjectsAndKeys:key,@"key",entry,@"entry",nil] forKey:group];
            }
        }
        NSMutableArray *index=[_indexes objectAtIndex:[self categoryForEntry:entry]];
        NSUInteger lo=0U, hi=[index count];
        while (lo<hi) {
            NSUInteger mid=lo+(hi-lo)/2U; NSDictionary *other=[_entries objectForKey:[index objectAtIndex:mid]];
            unsigned int a=[[entry objectForKey:@"turn"] unsignedIntValue], b=[[other objectForKey:@"turn"] unsignedIntValue];
            NSComparisonResult cmp=[[entry objectForKey:@"subject"] compare:[other objectForKey:@"subject"]];
            if (a>b || (a==b && (cmp==NSOrderedAscending || (cmp==NSOrderedSame && [key compare:[index objectAtIndex:mid]]==NSOrderedAscending)))) hi=mid; else lo=mid+1U;
        }
        [index insertObject:key atIndex:lo];
    }
}
- (NSArray *)latestKeysFromEntries:(NSDictionary *)entries
{
    NSMutableArray *keys=[NSMutableArray array];
    for (NSString *key in entries) if (![key hasPrefix:@"H:"]) [keys addObject:key];
    return keys;
}
- (void)clearProjection
{
    [_cachedRecall release]; _cachedRecall=nil; [_callsByTurn removeAllObjects];
    [_entries removeAllObjects]; [_handleKeys removeAllObjects]; [_handleEntries removeAllObjects]; [_branchCounts removeAllObjects]; [_latestKeys removeAllObjects]; [_rootMarkers removeAllObjects]; [_rootIndex removeAllObjects];
    _flagCounts[0]=_flagCounts[1]=_flagCounts[2]=0U;
    for (NSMutableArray *index in _indexes) [index removeAllObjects];
}
- (void)openAtCommittedCursor:(unsigned int)cursor
{
    @try {
    char dir[PC_LN_PATH_MAX]; NSString *root=nil, *logPath; BOOL damaged=NO, absent=NO; struct stat original, current; NSData *log;
    if (_owner==nil) { _partial=YES; return; }
    [self clearProjection]; [_staged removeAllObjects]; [_calls removeAllObjects]; [_lastCalls removeAllObjects]; [_summaries removeAllObjects]; _applied=0U; _partial=NO;
    if (pc_ln_lineage_subpath([[_owner historyRoot] fileSystemRepresentation],[[_owner lineageIdentifier] UTF8String],"conductor",dir,sizeof(dir)) != PC_LN_OK) { _partial=YES; [_owner release]; _owner=nil; return; }
    root=[NSString stringWithUTF8String:dir];
    logPath=[root stringByAppendingPathComponent:@"observations-log"];
    if (lstat([logPath fileSystemRepresentation],&original)!=0) {
        if (errno==ENOENT) absent=YES;
        else { _partial=YES; [_owner release]; _owner=nil; return; }
    } else if (!S_ISREG(original.st_mode) || original.st_nlink!=1) { _partial=YES; [_owner release]; _owner=nil; return; }
    log=(absent ? nil : PCOReadBound(logPath,96U*1024U*1024U,NULL));
    if (!absent && log==nil) damaged=YES;
    if (!absent && log!=nil && (lstat([logPath fileSystemRepresentation],&current)!=0 || !S_ISREG(current.st_mode) || current.st_nlink!=1 ||
        original.st_dev!=current.st_dev || original.st_ino!=current.st_ino || original.st_size!=current.st_size ||
        original.st_mtime!=current.st_mtime || original.st_ctime!=current.st_ctime)) {
        _partial=YES; [_owner release]; _owner=nil; return;
    }
    if (log != nil) {
        const unsigned char *p=[log bytes]; NSUInteger length=[log length], offset=0;
        while (offset < length) {
            NSUInteger end=offset; while (end<length && p[end]!='\n' && end-offset<128U) end++;
            if (end>=length || p[end]!='\n') { damaged=YES; break; }
            NSString *header=[[[NSString alloc] initWithBytes:p+offset length:end-offset encoding:NSASCIIStringEncoding] autorelease];
            unsigned long frameLength=0; char expected[65], actual[PC_SHA256_HEX]; expected[0]='\0';
            if (header==nil || sscanf([header UTF8String],"PCO1 %lu %64s",&frameLength,expected)!=2 || strlen(expected)!=64U || frameLength>1024U*1024U || frameLength>length-end-1U) { damaged=YES; break; }
            offset=end+1U; pc_sha256_hex(p+offset,(size_t)frameLength,actual);
            if (strcmp(expected,actual)!=0) { damaged=YES; break; }
            NSString *json=[[[NSString alloc] initWithBytes:p+offset length:(NSUInteger)frameLength encoding:NSUTF8StringEncoding] autorelease];
            id record=json!=nil ? [PCJSON parseJSONString:json error:NULL] : nil; offset+=(NSUInteger)frameLength;
            id summary=[record isKindOfClass:[NSDictionary class]] ? [record objectForKey:@"summary"] : nil;
            unsigned int turn=[summary isKindOfClass:[NSDictionary class]] ? [[summary objectForKey:@"turn"] unsignedIntValue] : 0U;
            if (![[record objectForKey:@"analysis_version"] isEqual:[NSNumber numberWithInt:1]] || !PCOValidRecord(record) || ![[record objectForKey:@"format"] isEqual:@"PCO1"] || ![[record objectForKey:@"investigation"] isEqual:_identifier] || ![summary isKindOfClass:[NSDictionary class]] || ![[record objectForKey:@"entries"] isKindOfClass:[NSDictionary class]] || ![[record objectForKey:@"calls"] isKindOfClass:[NSArray class]] || turn != _applied+1U) { damaged=YES; break; }
            if (turn > cursor) { damaged=YES; break; }
            [self applyEntries:[record objectForKey:@"entries"]]; [_latestKeys setArray:[self latestKeysFromEntries:[record objectForKey:@"entries"]]]; [_lastCalls setArray:[record objectForKey:@"calls"]]; PCORememberCalls(_callsByTurn,[record objectForKey:@"calls"],turn); [_summaries addObject:summary]; if ([[summary objectForKey:@"partial"] boolValue]) _partial=YES; if ([_summaries count]>30U) [_summaries removeObjectAtIndex:0]; _applied=turn;
        }
    }
    if (damaged) {
        [self clearProjection]; [_lastCalls removeAllObjects]; [_summaries removeAllObjects]; _applied=0U;
        if (!PCOReplayable(root,cursor) || lstat([logPath fileSystemRepresentation],&current)!=0 || !S_ISREG(current.st_mode) || current.st_nlink!=1 ||
            original.st_dev!=current.st_dev || original.st_ino!=current.st_ino || original.st_size!=current.st_size ||
            original.st_mtime!=current.st_mtime || original.st_ctime!=current.st_ctime ||
            pc_ln_write_record((const pc_ln_lease *)[_owner lineageLeaseHandle],"conductor","observations-log","",0U)!=PC_LN_OK) {
            _partial=YES; [_owner release]; _owner=nil; return;
        }
        if (lstat([logPath fileSystemRepresentation],&original)!=0 || !S_ISREG(original.st_mode) || original.st_nlink!=1 || original.st_size!=0) {
            _partial=YES; [_owner release]; _owner=nil; return;
        }
    }
    if (absent && cursor>0U && pc_ln_write_record_new((const pc_ln_lease *)[_owner lineageLeaseHandle],"conductor","observations-log","",0U)!=PC_LN_OK) {
        _partial=YES; [_owner release]; _owner=nil; return;
    }
    if (absent && cursor>0U && (lstat([logPath fileSystemRepresentation],&original)!=0 || !S_ISREG(original.st_mode) || original.st_nlink!=1 || original.st_size!=0)) {
        [self clearProjection]; [_lastCalls removeAllObjects]; [_summaries removeAllObjects]; _applied=0U; _partial=YES; [_owner release]; _owner=nil; return;
    }
    /* A missing or damaged projection is rebuilt once from cursor-committed originals. */
    for (unsigned int turn=_applied+1U; turn<=cursor; turn++) {
        NSAutoreleasePool *pool=[[NSAutoreleasePool alloc] init];
        NSDictionary *turnData=PCOReadTurn(root,turn);
        NSArray *calls=[turnData objectForKey:@"calls"], *results=[turnData objectForKey:@"results"];
        if (turnData==nil) {
            [pool drain]; [self clearProjection]; [_lastCalls removeAllObjects]; [_summaries removeAllObjects];
            _applied=0U; _partial=YES; [_owner release]; _owner=nil; return;
        }
        [self beginTurn:turn];
        for (NSUInteger i=0U; i<[calls count]; i++) {
            NSDictionary *call=[calls objectAtIndex:i];
            [self stageTool:[call objectForKey:@"name"] arguments:[call objectForKey:@"arguments"] result:[results objectAtIndex:i] outcome:nil handle:[NSString stringWithFormat:@"TR-%06u-%02lu",turn,(unsigned long)i]];
        }
        if (lstat([logPath fileSystemRepresentation],&current)!=0 || !S_ISREG(current.st_mode) || current.st_nlink!=1 ||
            original.st_dev!=current.st_dev || original.st_ino!=current.st_ino || original.st_size!=current.st_size ||
            original.st_mtime!=current.st_mtime || original.st_ctime!=current.st_ctime) {
            [pool drain]; [self clearProjection]; [_lastCalls removeAllObjects]; [_summaries removeAllObjects];
            _applied=0U; _partial=YES; [_owner release]; _owner=nil; return;
        }
        [self didCommitTurn:turn callCount:(unsigned int)[calls count]];
        [pool drain];
        if (_owner==nil) return;
        if (lstat([logPath fileSystemRepresentation],&current)!=0 || !S_ISREG(current.st_mode) || current.st_nlink!=1 ||
            original.st_dev!=current.st_dev || original.st_ino!=current.st_ino) {
            [self clearProjection]; [_lastCalls removeAllObjects]; [_summaries removeAllObjects]; _applied=0U; _partial=YES; [_owner release]; _owner=nil; return;
        }
        original=current;
    }
    } @catch (NSException *exception) { (void)exception; [self clearProjection]; [_summaries removeAllObjects]; [_lastCalls removeAllObjects]; _partial=YES; _applied=0U; [_owner release]; _owner=nil; }
}
- (void)markPartial { _partial=YES; [_cachedRecall release]; _cachedRecall=nil; }
- (void)noteUnavailableCall { _stagedPartial=YES; [_calls addObject:[NSDictionary dictionaryWithObject:[NSNumber numberWithBool:NO] forKey:@"tracked"]]; }
- (unsigned int)appliedTurn { return _applied; }
- (void)beginTurn:(unsigned int)turn { _turn=turn; _currentGap=NO; _stagedPartial=NO; [_staged removeAllObjects]; [_calls removeAllObjects]; }
- (NSDictionary *)stageTool:(NSString *)tool arguments:(NSDictionary *)arguments result:(NSDictionary *)envelope outcome:(NSDictionary *)outcome handle:(NSString *)handle
{
    if (_owner==nil) return [NSDictionary dictionaryWithObject:[NSNumber numberWithBool:NO] forKey:@"tracked"];
    /* CC-3: analyses are independent scoped observations, not listings. */
    if (PCOAnalysisTool(tool) && [arguments isKindOfClass:[NSDictionary class]] && [envelope isKindOfClass:[NSDictionary class]]) {
        NSDictionary *payload=[envelope objectForKey:@"result"]; if (![payload isKindOfClass:[NSDictionary class]]) payload=[NSDictionary dictionary];
        NSDictionary *identityArgs=arguments;
        if ([tool isEqual:@"run_command"]) identityArgs=[NSDictionary dictionaryWithObjectsAndKeys:([arguments objectForKey:@"executable"] ?: @""),@"executable",([arguments objectForKey:@"arguments"] ?: [NSArray array]),@"arguments",([arguments objectForKey:@"working_directory"] ?: @""),@"working_directory",nil];
        NSString *key=[@"A:" stringByAppendingString:PCODigest([NSArray arrayWithObjects:tool,identityArgs,PCOInputDigests(payload),nil])];
        NSDictionary *prior=[_staged objectForKey:key]; if (prior==nil) prior=[_entries objectForKey:key];
        NSString *subject=tool;
        if ([tool isEqual:@"run_command"] && [[arguments objectForKey:@"executable"] isKindOfClass:[NSString class]]) subject=[arguments objectForKey:@"executable"];
        NSString *scope=PCOScope(tool,identityArgs);
        NSString *observed=PCOBounded(PCOAnalysisObserved(tool,envelope,payload),300U);
        NSDictionary *entry=[NSDictionary dictionaryWithObjectsAndKeys:subject,@"subject",tool,@"tool",handle,@"handle",@"",@"digest",[NSNumber numberWithBool:NO],@"comparable",observed,@"observed",scope,@"scope",[NSNumber numberWithBool:NO],@"zero",[NSNumber numberWithBool:NO],@"failure",[NSNumber numberWithBool:NO],@"partial",[NSNumber numberWithUnsignedInt:_turn],@"turn",[NSNumber numberWithBool:YES],@"analysis",nil];
        NSMutableDictionary *facts=[NSMutableDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"tracked",[NSNumber numberWithBool:prior!=nil],@"repeat",@"UNKNOWN",@"comparison",subject,@"subject",handle,@"handle",scope,@"scope",observed,@"qualified_outcome",nil];
        if (prior!=nil) [facts setObject:[prior objectForKey:@"handle"] forKey:@"previous_handle"];
        [_staged setObject:entry forKey:key]; [_calls addObject:facts]; return facts;
    }
    NSArray *fields = PCOFields(tool); id payload = [envelope objectForKey:@"result"];
    if (fields == nil || ![arguments isKindOfClass:[NSDictionary class]] || ![envelope isKindOfClass:[NSDictionary class]]) {
        if (fields!=nil) _stagedPartial=YES;
        NSDictionary *facts = [NSDictionary dictionaryWithObject:[NSNumber numberWithBool:NO] forKey:@"tracked"];
        [_calls addObject:facts]; return facts;
    }
    if (![payload isKindOfClass:[NSDictionary class]]) payload=[NSDictionary dictionary];
    id subject = [payload objectForKey:[tool isEqual:@"binary_lab_external_info"] ? @"canonical_path" : @"path"];
    BOOL resolved=[subject isKindOfClass:[NSString class]] && [subject length]>0U;
    if (!resolved) subject=[arguments objectForKey:([tool hasPrefix:@"binary_lab_external_"] ? @"absolute_path" : @"path")];
    if (![subject isKindOfClass:[NSString class]] || [subject length] == 0U) {
        _stagedPartial=YES; NSDictionary *facts = [NSDictionary dictionaryWithObject:[NSNumber numberWithBool:NO] forKey:@"tracked"];
        [_calls addObject:facts]; return facts;
    }
    NSMutableArray *scope=[NSMutableArray arrayWithObjects:_identifier, tool, subject, nil];
    if ([tool isEqual:@"list_directory"]) [scope addObject:([arguments objectForKey:@"max_items"] ?: [NSNumber numberWithInt:200])];
    else if ([tool isEqual:@"read_file"]) [scope addObject:([arguments objectForKey:@"max_bytes"] ?: [NSNumber numberWithInt:65536])];
    else if ([tool isEqual:@"read_file_range"]) {
        [scope addObject:([arguments objectForKey:@"corpus"] ?: @"WORKSPACE")];
        [scope addObject:([[arguments objectForKey:@"from_end"] boolValue] ? [NSNumber numberWithInt:0] : ([arguments objectForKey:@"start_line"] ?: [NSNumber numberWithInt:1]))];
        [scope addObject:([arguments objectForKey:@"line_count"] ?: [NSNumber numberWithInt:120])];
        [scope addObject:([arguments objectForKey:@"from_end"] ?: [NSNumber numberWithBool:NO])];
    } else if ([tool isEqual:@"binary_lab_external_list"]) {
        int max = [[arguments objectForKey:@"max_entries"] intValue]; if ([arguments objectForKey:@"max_entries"] == nil) max=100;
        if (max < 1) max=1; if (max > 500) max=500; [scope addObject:[NSNumber numberWithInt:max]];
    }
    NSString *scopeText=@"";
    if ([tool isEqual:@"list_directory"]) scopeText=[NSString stringWithFormat:@"max_items=%@",[scope lastObject]];
    else if ([tool isEqual:@"read_file"]) scopeText=[NSString stringWithFormat:@"max_bytes=%@",[scope lastObject]];
    else if ([tool isEqual:@"read_file_range"]) scopeText=[NSString stringWithFormat:@"corpus=%@ start=%@ count=%@ from_end=%@",[scope objectAtIndex:3],[scope objectAtIndex:4],[scope objectAtIndex:5],[scope objectAtIndex:6]];
    else if ([tool isEqual:@"binary_lab_external_list"]) scopeText=[NSString stringWithFormat:@"max_entries=%@",[scope lastObject]];
    if (!resolved) [scope addObject:@"as requested; not resolved"];
    NSString *key=[PCJSON stringify:scope];
    NSDictionary *prior=[_staged objectForKey:key]; if (prior == nil) prior=[_entries objectForKey:key];
    if (!resolved && prior==nil && !(PCOBoolean([envelope objectForKey:@"ok"]) && ![[envelope objectForKey:@"ok"] boolValue])) { _stagedPartial=YES; NSDictionary *facts=[NSDictionary dictionaryWithObject:[NSNumber numberWithBool:NO] forKey:@"tracked"]; [_calls addObject:facts]; return facts; }
    NSMutableDictionary *values=[NSMutableDictionary dictionary];
    for (NSString *field in fields) { id value=[payload objectForKey:field]; if (value != nil) [values setObject:value forKey:field]; }
    /* Listing order is not an observed property. Canonicalise its entries before hashing. */
    NSString *listKey=[tool isEqual:@"list_directory"] ? @"items" : ([tool isEqual:@"binary_lab_external_list"] ? @"entries" : nil);
    if (listKey != nil && [[values objectForKey:listKey] isKindOfClass:[NSArray class]]) {
        NSMutableArray *entries=[NSMutableArray array];
        for (id item in [values objectForKey:listKey]) [entries addObject:PCOCanonical(item)];
        [values setObject:[entries sortedArrayUsingSelector:@selector(compare:)] forKey:listKey];
    }
    BOOL statusKnown=PCOBoolean([envelope objectForKey:@"ok"]);
    BOOL comparable=statusKnown && [[envelope objectForKey:@"ok"] boolValue];
    if ([tool isEqual:@"list_directory"]) comparable=comparable && [[payload objectForKey:@"items"] isKindOfClass:[NSArray class]] && PCONonnegativeInteger([payload objectForKey:@"total_items"]) && [[payload objectForKey:@"items"] count]<=[[payload objectForKey:@"total_items"] unsignedLongLongValue] && PCOBoolean([payload objectForKey:@"truncated"]) && ([[payload objectForKey:@"truncated"] boolValue] == ([[payload objectForKey:@"total_items"] unsignedLongLongValue] > [[payload objectForKey:@"items"] count])) && PCOListingItemsValid([payload objectForKey:@"items"],NO);
    else if ([tool isEqual:@"binary_lab_external_list"]) comparable=comparable && [[payload objectForKey:@"entries"] isKindOfClass:[NSArray class]] && PCOBoolean([payload objectForKey:@"truncated"]) && PCOListingItemsValid([payload objectForKey:@"entries"],YES);
    else if ([tool isEqual:@"file_info"]) comparable=comparable && [[payload objectForKey:@"type"] isKindOfClass:[NSString class]] && ([[payload objectForKey:@"type"] isEqual:@"file"] || [[payload objectForKey:@"type"] isEqual:@"directory"]) && PCONonnegativeInteger([payload objectForKey:@"size_bytes"]) && [[payload objectForKey:@"modified"] isKindOfClass:[NSString class]] && [[payload objectForKey:@"modified"] length]>0U && PCOBoolean([payload objectForKey:@"readable"]);
    else if ([tool isEqual:@"binary_lab_external_info"]) comparable=comparable && PCOBoolean([payload objectForKey:@"readable"]) && PCOBoolean([payload objectForKey:@"is_directory"]);
    else if ([tool isEqual:@"read_file"]) comparable=comparable && [[payload objectForKey:@"content"] isKindOfClass:[NSString class]] && PCOBoolean([payload objectForKey:@"truncated"]) && (PCONonnegativeInteger([payload objectForKey:@"bytes_returned"]) || PCONonnegativeInteger([payload objectForKey:@"raw_size_bytes"]));
    else if ([tool isEqual:@"read_file_range"]) comparable=comparable && [[payload objectForKey:@"content"] isKindOfClass:[NSString class]] && PCONonnegativeInteger([payload objectForKey:@"start_line"]) && PCONonnegativeInteger([payload objectForKey:@"end_line"]) && PCONonnegativeInteger([payload objectForKey:@"total_lines"]) && PCOBoolean([payload objectForKey:@"has_more"]);
    NSString *digest=comparable ? PCODigest(values) : nil;
    if (digest == nil) comparable=NO;
    NSString *comparison=@"UNKNOWN";
    NSDictionary *comparablePrior=([[prior objectForKey:@"comparable"] boolValue] ? prior : [prior objectForKey:@"lastComparable"]);
    if (comparablePrior != nil && comparable) comparison=[[comparablePrior objectForKey:@"digest"] isEqual:digest] ? @"UNCHANGED" : @"CHANGED";
    BOOL ok=statusKnown && [[envelope objectForKey:@"ok"] boolValue];
    id size=[payload objectForKey:@"size_bytes"]; if (size==nil) size=[payload objectForKey:@"size"];
    BOOL file=([tool isEqual:@"file_info"] && [[payload objectForKey:@"type"] isEqual:@"file"]) || ([tool isEqual:@"binary_lab_external_info"] && PCOBoolean([payload objectForKey:@"is_directory"]) && ![[payload objectForKey:@"is_directory"] boolValue]);
    BOOL zero=ok && file && PCONonnegativeInteger(size) && [size unsignedLongLongValue]==0ULL;
    BOOL partial=[[payload objectForKey:@"truncated"] boolValue] || [[payload objectForKey:@"has_more"] boolValue] || [[payload objectForKey:@"byte_limited"] boolValue] || [tool isEqual:@"read_file_range"] || !statusKnown || (ok && !comparable);
    if (!statusKnown || (ok && !comparable)) _stagedPartial=YES;
    NSString *observed=PCOObserved(tool,payload,ok);
    if (!statusKnown) observed=@"tool status unavailable; comparison unavailable";
    else if (!ok) {
        id message=nil, code=[envelope objectForKey:@"code"];
        for (NSDictionary *source in [NSArray arrayWithObjects:envelope,payload,nil]) {
            for (NSString *key in [NSArray arrayWithObjects:@"message",@"error",nil]) {
                id candidate=[source objectForKey:key];
                if ([candidate isKindOfClass:[NSString class]] && [candidate length]>0U) { message=candidate; break; }
            }
            if (message!=nil) break;
        }
        if (![code isKindOfClass:[NSString class]] || [code length]==0U) code=[payload objectForKey:@"code"];
        observed=[NSString stringWithFormat:@"failed (%@): %@",([code isKindOfClass:[NSString class]] && [code length]>0U ? code : @"unknown"),(message ?: @"diagnostic unavailable")];
    }
    if ([tool hasPrefix:@"binary_lab_external_"]) observed=[observed stringByAppendingString:@"; path identity only, volume identity unverified"];
    if (ok && !comparable) observed=[NSString stringWithFormat:@"%@; owner metadata incomplete; comparison unavailable",PCOBounded(observed,300U)];
    observed=PCOBounded(observed,384U);
    NSMutableArray *history=[NSMutableArray array];
    if (prior!=nil && ([[prior objectForKey:@"zero"] boolValue] || [[prior objectForKey:@"failure"] boolValue] || [[prior objectForKey:@"partial"] boolValue])) {
        NSString *valueKey=([[prior objectForKey:@"comparable"] boolValue] ? [prior objectForKey:@"digest"] : PCODigest([prior objectForKey:@"observed"]));
        NSString *markedKey=[NSString stringWithFormat:@"H:%@:%@",key,(valueKey ?: @"unknown")];
        /* Keep the earliest retained receipt for each distinct marked state, not every identical recheck. */
        if ([_staged objectForKey:markedKey]==nil && [_entries objectForKey:markedKey]==nil) {
            NSMutableDictionary *marked=[NSMutableDictionary dictionaryWithDictionary:prior]; [marked removeObjectForKey:@"history"]; [marked removeObjectForKey:@"lastComparable"];
            [_staged setObject:marked forKey:markedKey];
        }
    }
    if (prior!=nil) {
        NSArray *oldHistory=[prior objectForKey:@"history"]; if ([oldHistory isKindOfClass:[NSArray class]]) [history addObjectsFromArray:oldHistory];
        NSMutableDictionary *previous=[NSMutableDictionary dictionaryWithDictionary:prior]; [previous removeObjectForKey:@"history"]; [history addObject:previous];
        while ([history count]>3U) [history removeObjectAtIndex:0];
    }
    NSMutableDictionary *entry=[NSMutableDictionary dictionaryWithObjectsAndKeys:subject,@"subject",tool,@"tool",handle,@"handle",(digest ?: @""),@"digest",[NSNumber numberWithBool:comparable],@"comparable",observed,@"observed",scopeText,@"scope",[NSNumber numberWithBool:zero],@"zero",[NSNumber numberWithBool:(statusKnown && !ok)],@"failure",[NSNumber numberWithBool:partial],@"partial",[NSNumber numberWithUnsignedInt:_turn],@"turn",history,@"history",nil];
    if (!resolved) [entry setObject:[NSNumber numberWithBool:YES] forKey:@"unresolved_requested_path"];
    id citationID=[envelope objectForKey:@"binary_lab_evidence_identifier"]; if ([citationID isKindOfClass:[NSString class]] && [citationID length]>0U) [entry setObject:citationID forKey:@"citation_id"];
    if (!comparable && comparablePrior!=nil) { NSMutableDictionary *last=[NSMutableDictionary dictionaryWithDictionary:comparablePrior]; [last removeObjectForKey:@"history"]; [last removeObjectForKey:@"lastComparable"]; [entry setObject:last forKey:@"lastComparable"]; }
    (void)outcome;
    NSMutableDictionary *facts=[NSMutableDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"tracked",[NSNumber numberWithBool:prior!=nil],@"repeat",comparison,@"comparison",subject,@"subject",handle,@"handle",nil];
    [facts setObject:[NSString stringWithFormat:@"%@%@%@",PCOBounded(subject,256U),[scopeText length] ? @"; " : @"",scopeText] forKey:@"scope"]; [facts setObject:observed forKey:@"qualified_outcome"];
    if (prior != nil) [facts setObject:[(comparable && comparablePrior!=nil ? comparablePrior : prior) objectForKey:@"handle"] forKey:@"previous_handle"];
    [_staged setObject:entry forKey:key]; [_calls addObject:facts]; return facts;
}
- (void)didCommitTurn:(unsigned int)turn callCount:(unsigned int)count
{
    @try {
    unsigned int tracked=0, repeated=0, unchanged=0, changed=0, unknown=0;
    if (_owner==nil) { _partial=YES; return; }
    if (turn != _turn || turn <= _applied) return;
    for (NSDictionary *fact in _calls) if ([[fact objectForKey:@"tracked"] boolValue]) {
        tracked++;
        if ([[fact objectForKey:@"repeat"] boolValue]) {
            repeated++; NSString *comparison=[fact objectForKey:@"comparison"];
            if ([comparison isEqual:@"UNCHANGED"]) unchanged++;
            else if ([comparison isEqual:@"CHANGED"]) changed++;
            else unknown++;
        }
    }
    NSMutableDictionary *subjects=[NSMutableDictionary dictionary];
    for (NSDictionary *fact in _calls) if ([[fact objectForKey:@"comparison"] isEqual:@"UNCHANGED"]) {
        NSString *subject=[fact objectForKey:@"subject"]; if (subject!=nil) [subjects setObject:[NSNumber numberWithUnsignedInteger:[[subjects objectForKey:subject] unsignedIntegerValue]+1U] forKey:subject];
    }
    NSDictionary *summary=[NSDictionary dictionaryWithObjectsAndKeys:subjects,@"subjects",[NSNumber numberWithBool:(_partial || _stagedPartial)],@"partial",[NSNumber numberWithBool:_currentGap],@"gap",[NSNumber numberWithUnsignedInt:turn],@"turn",[NSNumber numberWithUnsignedInt:count],@"total",[NSNumber numberWithUnsignedInt:tracked],@"tracked",[NSNumber numberWithUnsignedInt:repeated],@"repeated",[NSNumber numberWithUnsignedInt:unchanged],@"unchanged",[NSNumber numberWithUnsignedInt:changed],@"changed",[NSNumber numberWithUnsignedInt:unknown],@"unknown",nil];
    if (_stagedPartial) _partial=YES;
    [self applyEntries:_staged]; [_latestKeys setArray:[self latestKeysFromEntries:_staged]]; [_lastCalls setArray:_calls]; [_summaries addObject:summary];
    PCORememberCalls(_callsByTurn,_calls,turn);
    if ([_summaries count] > 30U) [_summaries removeObjectAtIndex:0]; _applied=turn;
    NSDictionary *record=[NSDictionary dictionaryWithObjectsAndKeys:@"PCO1",@"format",_identifier,@"investigation",summary,@"summary",_staged,@"entries",_calls,@"calls",[NSNumber numberWithInt:1],@"analysis_version",nil];
    NSData *bytes=[[PCOCanonical(record) stringByAppendingString:@"\n"] dataUsingEncoding:NSUTF8StringEncoding];
    char hex[PC_SHA256_HEX]; if (bytes == nil || [bytes length] > 1024U*1024U) {
        [self clearProjection]; [_summaries removeAllObjects]; [_lastCalls removeAllObjects]; _applied=0U; _partial=YES; [_owner release]; _owner=nil; return;
    }
    pc_sha256_hex([bytes bytes],[bytes length],hex);
    NSString *header=[NSString stringWithFormat:@"PCO1 %lu %s\n",(unsigned long)[bytes length],hex];
    NSMutableData *frame=[NSMutableData dataWithData:[header dataUsingEncoding:NSUTF8StringEncoding]]; [frame appendData:bytes];
    if (pc_ln_append_record((const pc_ln_lease *)[_owner lineageLeaseHandle],"conductor","observations-log",[frame bytes],[frame length]) != PC_LN_OK) {
        [self clearProjection]; [_summaries removeAllObjects]; [_lastCalls removeAllObjects]; _applied=0U; _partial=YES; [_owner release]; _owner=nil;
    }
    } @catch (NSException *exception) { (void)exception; [self clearProjection]; [_summaries removeAllObjects]; [_lastCalls removeAllObjects]; _partial=YES; _applied=0U; [_owner release]; _owner=nil; }
}
- (NSDictionary *)committedCallFactsAtIndex:(unsigned int)index
{
    return index < [_lastCalls count] ? [_lastCalls objectAtIndex:index] : nil;
}

/* 15 Dec (cold restore): the complete facts committed for an earlier turn's call, exactly as that turn logged them
 * (the observations log frames, or their rebuild from committed originals).  nil when the projection is unavailable. */
- (NSDictionary *)committedCallFactsForTurn:(unsigned int)turn index:(unsigned int)index
{
    NSArray *calls;
    if (_owner==nil || turn==0U || turn>_applied) return nil;
    calls=[_callsByTurn objectForKey:[NSNumber numberWithUnsignedInt:turn]];
    return ([calls isKindOfClass:[NSArray class]] && index<[calls count]) ? [calls objectAtIndex:index] : nil;
}

- (NSString *)batchTextWithByteLimit:(size_t)limit
{
    NSDictionary *summary=[_summaries lastObject];
    NSMutableString *line;
    if ([[summary objectForKey:@"repeated"] unsignedIntValue]==0U) return nil;
    line=[NSMutableString stringWithFormat:@"Last batch: %@%@ calls; %@ tracked read/list/info checks; %@ repeated requests (%@ unchanged, %@ changed, %@ unknown).",([[summary objectForKey:@"partial"] boolValue] ? @"(partial coverage) " : @""),[summary objectForKey:@"total"],[summary objectForKey:@"tracked"],[summary objectForKey:@"repeated"],[summary objectForKey:@"unchanged"],[summary objectForKey:@"changed"],[summary objectForKey:@"unknown"]];
    if ([line lengthOfBytesUsingEncoding:NSUTF8StringEncoding]>limit) return nil;
    unsigned int examples=0;
    for (NSDictionary *fact in _lastCalls) if ([[fact objectForKey:@"repeat"] boolValue] && examples<3U) {
        NSString *extra=[NSString stringWithFormat:@" %@ (%@; %@).",PCOBounded([fact objectForKey:@"subject"],80U),[fact objectForKey:@"handle"],[fact objectForKey:@"comparison"]];
        if ([line lengthOfBytesUsingEncoding:NSUTF8StringEncoding]+[extra lengthOfBytesUsingEncoding:NSUTF8StringEncoding]>limit) break;
        [line appendString:extra]; examples++;
    }
    return line;
}
- (NSString *)rollingTextWithByteLimit:(size_t)limit
{
    unsigned long total=0, tracked=0, unchanged=0, gaps=0; NSMutableDictionary *subjects=[NSMutableDictionary dictionary]; BOOL partial=_partial;
    for (NSDictionary *summary in _summaries) {
        if ([[summary objectForKey:@"gap"] boolValue]) { gaps++; partial=YES; continue; }
        total+=[[summary objectForKey:@"total"] unsignedLongValue]; tracked+=[[summary objectForKey:@"tracked"] unsignedLongValue]; unchanged+=[[summary objectForKey:@"unchanged"] unsignedLongValue];
        if ([[summary objectForKey:@"partial"] boolValue]) partial=YES;
        NSDictionary *counts=[summary objectForKey:@"subjects"];
        for (NSString *subject in counts) [subjects setObject:[NSNumber numberWithUnsignedLong:[[subjects objectForKey:subject] unsignedLongValue]+[[counts objectForKey:subject] unsignedLongValue]] forKey:subject];
    }
    NSMutableString *line=[NSMutableString stringWithFormat:@"Last %lu committed decisions%@: %lu of %lu calls %@ were confirmed unchanged read/list/info repeats; %lu calls were tracked.",(unsigned long)[_summaries count],partial ? (gaps ? [NSString stringWithFormat:@" (partial coverage; %lu decision gaps)",gaps] : @" (partial coverage)") : @"",unchanged,total,total ? [NSString stringWithFormat:@"(%lu%%)",(100UL*unchanged)/total] : @"(percentage not applicable)",tracked];
    if ([line lengthOfBytesUsingEncoding:NSUTF8StringEncoding]>limit) return nil;
    NSMutableArray *keys=[NSMutableArray arrayWithArray:[subjects allKeys]];
    for (NSUInteger i=0; i<[keys count]; i++) for (NSUInteger j=i+1; j<[keys count]; j++) {
        NSString *a=[keys objectAtIndex:i], *b=[keys objectAtIndex:j]; unsigned long ca=[[subjects objectForKey:a] unsignedLongValue], cb=[[subjects objectForKey:b] unsignedLongValue];
        if (cb>ca || (cb==ca && [b compare:a]==NSOrderedAscending)) [keys exchangeObjectAtIndex:i withObjectAtIndex:j];
    }
    for (NSUInteger i=0; i<[keys count] && i<3U; i++) {
        NSString *extra=[NSString stringWithFormat:@" %@%@ (%@)",i==0 ? @"Most frequent unchanged checks:" : @",",PCOBounded([keys objectAtIndex:i],65U),[subjects objectForKey:[keys objectAtIndex:i]]];
        if ([line lengthOfBytesUsingEncoding:NSUTF8StringEncoding]+[extra lengthOfBytesUsingEncoding:NSUTF8StringEncoding]>limit) break; [line appendString:extra];
    }
    return line;
}

- (NSString *)rowForEntry:(NSDictionary *)entry
{
    return [NSString stringWithFormat:@"  %@%@ — %@%@%@ (%@)\n",PCOBounded([entry objectForKey:@"subject"],512U),([[entry objectForKey:@"unresolved_requested_path"] boolValue] ? @" (as requested; not resolved)" : @""),[entry objectForKey:@"observed"],[[entry objectForKey:@"scope"] length] ? @"; " : @"",[entry objectForKey:@"scope"],[entry objectForKey:@"handle"]];
}
- (void)selectKey:(NSString *)key selected:(NSMutableArray *)selected seen:(NSMutableSet *)seen cost:(NSUInteger *)cost ceiling:(NSUInteger)ceiling
{
    if (key==nil || [seen containsObject:key]) return; NSDictionary *entry=[_entries objectForKey:key]; if (entry==nil || [[entry objectForKey:@"analysis"] boolValue]) return;
    NSString *row=[self rowForEntry:entry]; NSString *group=[self groupForSubject:[entry objectForKey:@"subject"]];
    NSUInteger need=[row lengthOfBytesUsingEncoding:NSUTF8StringEncoding]+[group lengthOfBytesUsingEncoding:NSUTF8StringEncoding]+80U;
    if (*cost+need>ceiling) return; *cost+=need; [selected addObject:entry]; [seen addObject:key];
}
- (NSArray *)orderedRecallKeys:(NSArray *)keys handles:(BOOL)handles
{
    NSMutableArray *rows=[NSMutableArray array];
    for (NSString *key in keys) {
        NSDictionary *entry=handles ? [_handleEntries objectForKey:key] : [_entries objectForKey:key];
        if (entry!=nil) [rows addObject:[NSDictionary dictionaryWithObjectsAndKeys:key,@"key",[entry objectForKey:@"subject"],@"subject",[entry objectForKey:@"turn"],@"turn",nil]];
    }
    NSSortDescriptor *turn=[[[NSSortDescriptor alloc] initWithKey:@"turn" ascending:NO] autorelease];
    NSSortDescriptor *subject=[[[NSSortDescriptor alloc] initWithKey:@"subject" ascending:YES selector:@selector(compare:)] autorelease];
    NSSortDescriptor *key=[[[NSSortDescriptor alloc] initWithKey:@"key" ascending:YES selector:@selector(compare:)] autorelease];
    [rows sortUsingDescriptors:[NSArray arrayWithObjects:turn,subject,key,nil]];
    NSMutableArray *ordered=[NSMutableArray array]; for (NSDictionary *row in rows) [ordered addObject:[row objectForKey:@"key"]]; return ordered;
}
- (NSString *)recallTextWithNotebook:(const pc_notebook *)notebook byteLimit:(size_t)limit
{
    if (limit>12288U) limit=12288U;
    NSMutableArray *signatureParts=[NSMutableArray array];
    if (notebook!=NULL) {
        for (unsigned int i=0; i<notebook->n_avenues; i++) for (unsigned int j=0; j<notebook->avenues[i].n_evidence; j++) [signatureParts addObject:[NSString stringWithUTF8String:notebook->avenues[i].evidence[j]]];
        for (unsigned int i=0; i<notebook->n_interps; i++) [signatureParts addObject:[NSString stringWithUTF8String:notebook->interps[i].evidence_id]];
    }
    NSString *signature=PCOCanonical(signatureParts);
    if (_cachedRecall!=nil && _cachedLimit==limit && [_cachedCitationSignature isEqual:signature]) return _cachedRecall;
    NSString *heading=@"ALREADY EXAMINED — historical checks, not current or exhaustive coverage.\n";
    if (limit<[heading lengthOfBytesUsingEncoding:NSUTF8StringEncoding]+320U) {
        NSString *small=@"Already examined: partial view unavailable at this context budget.\n";
        if ([small lengthOfBytesUsingEncoding:NSUTF8StringEncoding]<=limit) return small;
        return limit>=16U ? @"Recall partial.\n" : @"";
    }
    NSMutableArray *selected=[NSMutableArray array], *citations=[NSMutableArray array]; NSMutableSet *seen=[NSMutableSet set]; NSUInteger cost=[heading lengthOfBytesUsingEncoding:NSUTF8StringEncoding], ceiling=limit-300U;
    /* CC-3: newest analysis rows have their own 6 KiB slice ahead of listings. */
    NSMutableArray *analysisRows=[NSMutableArray array], *analysisKeys=[NSMutableArray array];
    for (NSString *key in _entries) if ([[[_entries objectForKey:key] objectForKey:@"analysis"] boolValue]) [analysisKeys addObject:key];
    NSUInteger analysisCost=0U, analysisLimit=MIN((NSUInteger)6144U,ceiling-cost);
    for (NSString *key in [self orderedRecallKeys:analysisKeys handles:NO]) {
        NSDictionary *entry=[_entries objectForKey:key]; NSString *row=[self rowForEntry:entry]; NSUInteger n=[row lengthOfBytesUsingEncoding:NSUTF8StringEncoding];
        if (analysisCost+n>analysisLimit) break; [analysisRows addObject:entry]; analysisCost+=n;
    }
    cost+=analysisCost;
    if (notebook!=NULL) {
        for (unsigned int i=0; i<notebook->n_avenues; i++) for (unsigned int j=0; j<notebook->avenues[i].n_evidence; j++) {
            NSString *ref=[NSString stringWithUTF8String:notebook->avenues[i].evidence[j]]; if ([_handleEntries objectForKey:ref]!=nil && ![citations containsObject:ref]) [citations addObject:ref];
        }
        for (unsigned int i=0; i<notebook->n_interps; i++) { NSString *ref=[NSString stringWithUTF8String:notebook->interps[i].evidence_id]; if ([_handleEntries objectForKey:ref]!=nil && ![citations containsObject:ref]) [citations addObject:ref]; }
    }
    citations=[NSMutableArray arrayWithArray:[self orderedRecallKeys:citations handles:YES]];
    NSMutableArray *priorCitations=[NSMutableArray array]; NSMutableSet *shownCitations=[NSMutableSet set];
    for (NSString *ref in citations) {
        NSString *key=[_handleKeys objectForKey:ref]; NSDictionary *entry=[_handleEntries objectForKey:ref];
        if ([[entry objectForKey:@"analysis"] boolValue]) {
            /* CC-3: a cited analysis already rendered is not omitted. */
            if ([analysisRows containsObject:entry]) [shownCitations addObject:ref];
            continue;
        }
        if ([[[_entries objectForKey:key] objectForKey:@"handle"] isEqual:[entry objectForKey:@"handle"]]) {
            [self selectKey:key selected:selected seen:seen cost:&cost ceiling:ceiling]; if ([seen containsObject:key]) [shownCitations addObject:ref];
        } else {
            NSString *row=[self rowForEntry:entry]; NSUInteger need=[row lengthOfBytesUsingEncoding:NSUTF8StringEncoding]+48U;
            if (cost+need<=ceiling) { cost+=need; [priorCitations addObject:entry]; [shownCitations addObject:ref]; }
        }
    }
    for (unsigned int category=0; category<3U; category++) for (NSString *key in [_indexes objectAtIndex:category]) {
        if ([[[_entries objectForKey:key] objectForKey:@"analysis"] boolValue]) continue; NSUInteger before=cost; [self selectKey:key selected:selected seen:seen cost:&cost ceiling:ceiling]; if (before==cost && ![seen containsObject:key]) break;
    }
    for (NSString *key in [self orderedRecallKeys:_latestKeys handles:NO]) [self selectKey:key selected:selected seen:seen cost:&cost ceiling:ceiling];
    NSMutableArray *priorRootRows=[NSMutableArray array]; NSUInteger rootShown=0U;
    for (NSString *group in _rootIndex) {
        NSDictionary *marker=[_rootMarkers objectForKey:group], *entry=[marker objectForKey:@"entry"]; NSString *key=[marker objectForKey:@"key"];
        if ([[[_entries objectForKey:key] objectForKey:@"handle"] isEqual:[entry objectForKey:@"handle"]]) {
            if ([[[_entries objectForKey:key] objectForKey:@"analysis"] boolValue]) continue; NSUInteger before=cost; [self selectKey:key selected:selected seen:seen cost:&cost ceiling:ceiling]; if (before==cost && ![seen containsObject:key]) break; rootShown++;
        } else {
            NSString *row=[self rowForEntry:entry]; NSUInteger need=[row lengthOfBytesUsingEncoding:NSUTF8StringEncoding]+48U;
            if (cost+need>ceiling) break; cost+=need; [priorRootRows addObject:entry]; rootShown++;
        }
    }
    for (NSString *key in [_indexes objectAtIndex:3]) { if ([[[_entries objectForKey:key] objectForKey:@"analysis"] boolValue]) continue; NSUInteger before=cost; [self selectKey:key selected:selected seen:seen cost:&cost ceiling:ceiling]; if (before==cost && ![seen containsObject:key]) break; }
    NSSortDescriptor *order=[[[NSSortDescriptor alloc] initWithKey:@"subject" ascending:YES selector:@selector(compare:)] autorelease];
    [selected sortUsingDescriptors:[NSArray arrayWithObject:order]];
    NSMutableDictionary *shownByGroup=[NSMutableDictionary dictionary]; unsigned int shown[3]={0,0,0};
    for (NSDictionary *entry in selected) { NSString *group=[self groupForSubject:[entry objectForKey:@"subject"]]; [shownByGroup setObject:[NSNumber numberWithUnsignedInteger:[[shownByGroup objectForKey:group] unsignedIntegerValue]+1U] forKey:group]; if ([[entry objectForKey:@"zero"] boolValue]) shown[0]++; if ([[entry objectForKey:@"failure"] boolValue]) shown[1]++; if ([[entry objectForKey:@"partial"] boolValue]) shown[2]++; }
    NSMutableString *text=[NSMutableString stringWithString:heading]; NSString *last=nil;
    if ([analysisRows count]) { [text appendString:@"Analysis checks (newest first):\n"]; for (NSDictionary *entry in analysisRows) [text appendString:[self rowForEntry:entry]]; }
    if ([analysisKeys count]>[analysisRows count]) [text appendFormat:@"%lu analysis checks omitted; use read_tool_result DECISIONS-000001.\n",(unsigned long)([analysisKeys count]-[analysisRows count])];
    if ([priorCitations count]) { [text appendString:@"Cited earlier observations:\n"]; for (NSDictionary *entry in priorCitations) [text appendString:[self rowForEntry:entry]]; }
    if ([priorRootRows count]) { [text appendString:@"Earlier shallow listing markers:\n"]; for (NSDictionary *entry in priorRootRows) [text appendString:[self rowForEntry:entry]]; }
    for (NSDictionary *entry in selected) {
        NSString *group=[self groupForSubject:[entry objectForKey:@"subject"]];
        if (![group isEqual:last]) { NSUInteger all=[[_branchCounts objectForKey:group] unsignedIntegerValue], visible=[[shownByGroup objectForKey:group] unsignedIntegerValue]; [text appendFormat:@"%@/ (%lu scoped observations, %lu collapsed)\n",group,(unsigned long)all,(unsigned long)(all-visible)]; last=group; }
        [text appendString:[self rowForEntry:entry]];
    }
    NSUInteger citationOmitted=0, latestOmitted=0;
    for (NSString *ref in citations) if (![shownCitations containsObject:ref]) citationOmitted++;
    for (NSString *key in _latestKeys) if (![[[_entries objectForKey:key] objectForKey:@"analysis"] boolValue] && ![seen containsObject:key]) latestOmitted++;
    [text appendFormat:@"Collapsed %lu other scoped observations; %lu shallow listing markers omitted. Omitted marked checks: cited %lu, zero-size %lu, errors %lu, partial %lu, latest-batch %lu (categories may overlap).%@\n",(unsigned long)([_entries count]-[analysisKeys count]-[selected count]),(unsigned long)([_rootIndex count]-rootShown),(unsigned long)citationOmitted,(unsigned long)(_flagCounts[0]-shown[0]),(unsigned long)(_flagCounts[1]-shown[1]),(unsigned long)(_flagCounts[2]-shown[2]),(unsigned long)latestOmitted,_partial ? @" Recall is partial." : @""];
    if ([text lengthOfBytesUsingEncoding:NSUTF8StringEncoding]>limit) return @"Already examined: partial view unavailable at this context budget.\n";
    [_cachedRecall release]; _cachedRecall=[text copy]; [_cachedCitationSignature release]; _cachedCitationSignature=[signature copy]; _cachedLimit=limit;
    return _cachedRecall;
}

@end
