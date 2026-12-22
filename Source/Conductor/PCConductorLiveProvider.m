/*
 * PCConductorLiveProvider.m -- one provider-neutral decision, with two wire formats.
 * The conductor owns the loop.  This adapter accepts a complete regenerated context for one decision,
 * presents ONLY the tool names offered by the conductor using the canonical schema owner, and reports
 * an exact provider attempt to the canonical resource ledger before any HTTP request begins.
 * It does not implement agent state, evidence/transaction ownership, or tool dispatch.
 */
#import "PCConductorLiveProvider.h"
#include "PCContextBudget.h"
#include "PCConductorPaging.h"
#include <limits.h>
#include <CommonCrypto/CommonDigest.h>
#include <math.h>
#include <mach/mach_time.h>
#include "../Stage16/PCLineageCore.h"
#include "../Stage16/PCTransactionCore.h"
#include <errno.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
#include <stdlib.h>
#import "../Networking/PCHTTPClient.h"
#import "../Networking/PCChatCompletionsTransport.h"
#import "../Stage16/PCResourceLedger.h"
#import "../Stage16/PCLineageOwner.h"
#import "../Tools/PCCapabilityDefinitions.h"
#import "../JSON/PCJSON.h"

static const NSTimeInterval PCCCodingFirstReplySeconds = 60.0;   /* 13 Dec (owner): Development only, first attempt */
static NSString * const PCCMemoryInstruction = @"You are investigating through Pantheon Code. Use offered tools; do not claim unperformed experiments. Your context includes a bounded recent conversation, the optional notebook and carried scientific outcomes; an attributable model-authored handover may be supplied when available. A historical handover is not current verified truth. Older results and current records remain available through their existing retrieval tools. Use the optional notebook to carry findings, interpretations, open avenues and the next discriminating question, with references where useful; updating it is never a prerequisite for scientific work. Consult the Already examined view when planning a batch; it shows prior checks, and fresh verification remains available. Early in an investigation, consider listing your initial avenues in the notebook so the avenue reminder can carry them forward. When evidence changes an interpretation, or when you choose a useful experiment, explain the reason in proportion to the decision.";
static NSString * const PCCCodingInstruction = @"You are developing software through Pantheon Code. Inspect the workspace and project, use the offered tools, retain changes through Pantheon's editing tools, and report what you did. Code here runs on Mac OS X 10.5 Leopard (PowerPC and Intel) and is compiled by Apple GCC 4.0 unless the project says otherwise: use manual retain/release (balance every alloc, copy, new and retain with release or autorelease; release instance variables in dealloc and call [super dealloc]); use NSAutoreleasePool objects, not @autoreleasepool; do not use blocks, Objective-C literals (@[...], @{...}, @(...), @123), ARC, __weak, instancetype, Grand Central Dispatch or APIs introduced after 10.5; declare a method before it is used. Use find_symbol to see where a name is defined and what uses it before changing it. Do not build the project unless the user asks you to build, run or test it. After editing a source file, check it with check_file (syntax only, takes seconds, writes nothing) and fix what it reports; then finish and say it has not been built. After creating a source file that belongs in the Xcode project, add it with add_file_to_project. When the user asks for a build and it fails in a file you changed, inspect the diagnostics, fix the issue, and build again. If it fails only in files you did not change, do not fix those unless the user asked you to: report them and finish. Do not claim a build or test that did not succeed. Take line numbers from the numbered text that read_file and read_file_range return, never by counting lines; if a result says it is truncated, read the lines you need with read_file_range before citing them. Report every problem you found but did not fix with report_problems (after your edits and checks): one entry per problem with your own short ID, the file and line range, its kind, a full description and the suggested change; reuse an ID to update a finding, and list a finding as closed (fixed or withdrawn, with the reason) when it no longer applies, including findings you were asked to fix. Your answer may summarise them, but Problems shows only what you report with the tool. Before the final report on substantive edits, call list_task_changes with diffs, then summarise what changed, how it was validated, and what remains. When useful, maintain PROJECT-NOTES.md with design choices, features completed, known defects and how to continue; reference it from PANTHEON.md and label it model-authored history.";

static BOOL PCCLiveString(id s) { return [s isKindOfClass:[NSString class]] && [s length] > 0U; }

/* CC-9: capture a byte-splice recipe for the already frozen UTF-8 body.
 * PCJSON does not promise dictionary order, so re-encoding a parsed request
 * cannot establish which bytes were sent. */
static NSString *PCCCaptureHash(NSData *data)
{
    unsigned char hash[CC_SHA256_DIGEST_LENGTH]; NSMutableString *s=[NSMutableString string]; unsigned int i;
    if ([data length] > UINT_MAX) return nil;
    CC_SHA256([data bytes],(CC_LONG)[data length],hash);
    for(i=0;i<sizeof(hash);i++) [s appendFormat:@"%02x",hash[i]];
    return s;
}
static NSString *PCCCaptureName(NSString *hex)
{
    if (![hex isKindOfClass:[NSString class]] || [hex length]!=64U) return nil;
    return [NSString stringWithFormat:@"request-catalogue-%@-json",hex];
}
/* Find a literal only if it occurs once. Ambiguity falls back to the old full
 * capture, preserving evidence and avoiding a false reconstruction. */
static NSRange PCCCaptureUnique(NSString *body, NSString *literal)
{
    NSRange first=[body rangeOfString:literal options:NSLiteralSearch];
    if (first.location==NSNotFound || [body rangeOfString:literal options:NSLiteralSearch range:NSMakeRange(NSMaxRange(first),[body length]-NSMaxRange(first))].location!=NSNotFound) return NSMakeRange(NSNotFound,0);
    return first;
}
static BOOL PCCCaptureExisting(const pc_ln_lease *lease, NSString *name, NSDictionary *expected)
{
    char directory[PC_LN_PATH_MAX],path[PC_LN_PATH_MAX]; int dir=-1,fd=-1; struct stat st,parent,opened,after; NSMutableData *data=nil; BOOL ok=NO; ssize_t n; char buffer[8192];
    if (pc_ln_lineage_subpath(lease->history_root,lease->lineage_id,"conductor",directory,sizeof(directory))!=PC_LN_OK) return NO;
    if (snprintf(path,sizeof(path),"%s/%s",directory,[name UTF8String]) >= (int)sizeof(path) || lstat(directory,&parent)!=0 || !S_ISDIR(parent.st_mode) || parent.st_uid!=getuid()) return NO;
    dir=open(directory,O_RDONLY|O_NOFOLLOW|O_NONBLOCK); if(dir<0)return NO;
    if(fstat(dir,&opened)!=0 || opened.st_dev!=parent.st_dev || opened.st_ino!=parent.st_ino)goto done;
    fd=open(path,O_RDONLY|O_NOFOLLOW|O_NONBLOCK); if(fd<0)goto done;
    if(fstat(fd,&st)!=0 || !S_ISREG(st.st_mode) || st.st_uid!=getuid() || st.st_nlink!=1 || (st.st_mode & 077)!=0 || st.st_size<0 || st.st_size>16*1024*1024)goto done;
    data=[NSMutableData data]; while((n=read(fd,buffer,sizeof(buffer)))>0) [data appendBytes:buffer length:(NSUInteger)n];
    if(n<0 || lstat(path,&after)!=0 || after.st_dev!=st.st_dev || after.st_ino!=st.st_ino || lstat(directory,&after)!=0 || after.st_dev!=parent.st_dev || after.st_ino!=parent.st_ino || ![[PCJSON parseJSONData:data error:NULL] isEqual:expected])goto done;
    /* A previous publication may have returned IO_PUBLISHED. */
    if(fsync(fd)!=0 || fsync(dir)!=0)goto done;
    ok=YES;
done: if(fd>=0)close(fd); close(dir); return ok;
}
static NSData *PCCCaptureRecipe(NSData *wire, NSArray *tools, const pc_ln_lease *lease, NSString *systemInstruction)
{
    NSString *body=[[[NSString alloc] initWithData:wire encoding:NSUTF8StringEncoding] autorelease];
    NSString *instruction=[PCJSON stringify:systemInstruction], *toolText=([tools count] ? [PCJSON stringify:tools] : nil);
    NSRange ir,tr=NSMakeRange(NSNotFound,0); NSDictionary *catalogue; NSString *identity,*recordName,*bodyHash; NSData *catalogueData;
    NSMutableArray *parts=[NSMutableArray array]; NSUInteger pos=0U; NSRange first,second; NSString *firstName,*secondName;
    pc_ln_status status;
    if(body==nil || lease==NULL) return nil;
    ir=PCCCaptureUnique(body,instruction); if(ir.location==NSNotFound)return nil;
    if(toolText!=nil) { tr=PCCCaptureUnique(body,toolText); if(tr.location==NSNotFound || NSIntersectionRange(ir,tr).length!=0U)return nil; }
    catalogue=[NSDictionary dictionaryWithObjectsAndKeys:systemInstruction,@"instructions",(tools?:[NSArray array]),@"tools",
        instruction,@"instructions_json",(toolText?:@""),@"tools_json",nil];
    identity=PCCCaptureHash([[PCJSON stringify:[NSArray arrayWithObjects:instruction,(toolText?:@""),nil]] dataUsingEncoding:NSUTF8StringEncoding]);
    recordName=PCCCaptureName(identity); bodyHash=PCCCaptureHash(wire);
    catalogueData=[[PCJSON stringify:catalogue] dataUsingEncoding:NSUTF8StringEncoding];
    if(recordName==nil || bodyHash==nil || catalogueData==nil)return nil;
    status=pc_ln_write_private_record_new(lease,"conductor",[recordName UTF8String],[catalogueData bytes],[catalogueData length]);
    if(status!=PC_LN_OK && !(status==PC_LN_EXISTS && PCCCaptureExisting(lease,recordName,catalogue)))return nil;
    first=ir; firstName=@"instructions_json"; second=tr; secondName=@"tools_json";
    if(tr.location!=NSNotFound && tr.location<ir.location) { first=tr; firstName=@"tools_json"; second=ir; secondName=@"instructions_json"; }
    [parts addObject:[body substringWithRange:NSMakeRange(pos,first.location-pos)]]; [parts addObject:[NSDictionary dictionaryWithObject:firstName forKey:@"catalogue_field"]]; pos=NSMaxRange(first);
    if(second.location!=NSNotFound) { [parts addObject:[body substringWithRange:NSMakeRange(pos,second.location-pos)]]; [parts addObject:[NSDictionary dictionaryWithObject:secondName forKey:@"catalogue_field"]]; pos=NSMaxRange(second); }
    [parts addObject:[body substringFromIndex:pos]];
    return [[PCJSON stringify:[NSDictionary dictionaryWithObjectsAndKeys:@"wire-splice-v1",@"pantheon_capture_format",identity,@"pantheon_capture_ref",bodyHash,@"capture_body_sha256",parts,@"capture_body_parts",nil]] dataUsingEncoding:NSUTF8StringEncoding];
}

/* Usage accounting accepts only the exact JSON integer the provider reported. */
static NSDictionary *PCCLiveValidatedUsage(NSDictionary *usage, NSData *responseData)
{
    NSString *source;
    NSDictionary *tokens = nil;
    NSMutableDictionary *validated;
    NSArray *primary, *aliases;
    NSUInteger i;
    if (![usage isKindOfClass:[NSDictionary class]]) return nil;
    validated = [NSMutableDictionary dictionaryWithDictionary:usage];
    source = [[[NSString alloc] initWithData:responseData encoding:NSUTF8StringEncoding] autorelease];
    if (source != nil) (void)[PCJSON parseJSONString:source numericTokens:&tokens nonfinitePaths:NULL error:NULL];
    primary = [NSArray arrayWithObjects:@"input_tokens", @"output_tokens", @"total_tokens", nil];
    aliases = [NSArray arrayWithObjects:@"prompt_tokens", @"completion_tokens", [NSNull null], nil];
    for (i = 0U; i < [primary count]; i++) {
        NSString *key = [primary objectAtIndex:i];
        id alias = [aliases objectAtIndex:i];
        NSString *selected = ([usage objectForKey:key] != nil ? key : ([alias isKindOfClass:[NSString class]] ? alias : nil));
        NSString *token;
        long long value;
        if (selected == nil || [usage objectForKey:selected] == nil) continue;
        token = [tokens objectForKey:[NSArray arrayWithObjects:@"usage", selected, nil]];
        if (![token isKindOfClass:[NSString class]] || pc_tx_exact_integer([token UTF8String], &value, NULL) != PC_TX_NUM_WHOLE ||
            value < 0LL || value >= 9007199254740992LL) {
            [validated removeObjectForKey:key];
            if ([alias isKindOfClass:[NSString class]]) [validated removeObjectForKey:alias];
        } else {
            [validated setObject:[NSNumber numberWithLongLong:value] forKey:selected];
        }
    }
    return validated;
}

/* Reserve nesting for the retained decision and its argument wrappers.  This
 * scan establishes depth only; the JSON reader remains the syntax authority. */
#define PCC_DECISION_ENVELOPE_RESERVE 8U
static BOOL PCCLiveDepthExceeded(NSData *data)
{
    const unsigned char *bytes = [data bytes]; NSUInteger i, depth = 0U;
    BOOL quoted = NO, escaped = NO;
    for (i = 0U; i < [data length]; i++) {
        unsigned char c = bytes[i];
        if (quoted) {
            if (escaped) escaped = NO;
            else if (c == '\\') escaped = YES;
            else if (c == '"') quoted = NO;
        } else if (c == '"') quoted = YES;
        else if (c == '{' || c == '[') {
            if (++depth > PCJSON_MAX_NESTING - PCC_DECISION_ENVELOPE_RESERVE) return YES;
        } else if ((c == '}' || c == ']') && depth > 0U) depth--;
    }
    return NO;
}

/* Every tool-call argument is a JSON OBJECT; a malformed model decision is never treated as an empty argument set. */
static NSDictionary *PCCLiveArguments(id raw)
{
    id value = nil;
    if (![raw isKindOfClass:[NSString class]]) return nil;
    value = [PCJSON parseJSONString:(NSString *)raw error:NULL];
    return ([value isKindOfClass:[NSDictionary class]] ? (NSDictionary *)value : nil);
}

/* Re-check provider identities even though the conductor mints its own IDs. Duplicate provider IDs are protocol defects,
 * not permission for two possibly effectful calls with ambiguous accounting. */
static BOOL PCCLiveAddCall(NSMutableArray *calls, NSMutableSet *seen, id identifier, id name, id raw, BOOL enforceDepth, NSString **error)
{
    NSDictionary *args;
    if (!PCCLiveString(identifier) || !PCCLiveString(name) || [seen containsObject:identifier]) {
        if (error) *error = @"MODEL_TOOL_CALL_IDENTITY_INVALID_OR_DUPLICATE";
        return NO;
    }
    if (enforceDepth && [raw isKindOfClass:[NSString class]] && PCCLiveDepthExceeded([raw dataUsingEncoding:NSUTF8StringEncoding])) {
        if (error) *error = @"MODEL_TOOL_ARGUMENTS_NESTING_EXCEEDS_LIMIT";
        return NO;
    }
    args = PCCLiveArguments(raw);
    if (args == nil) {
        if (error) *error = @"MODEL_TOOL_ARGUMENTS_NOT_JSON_OBJECT";
        return NO;
    }
    [seen addObject:identifier];
    [calls addObject:[NSDictionary dictionaryWithObjectsAndKeys:name, @"name", args, @"arguments",
                      identifier, @"provider_call_id", nil]];
    return YES;
}

/* Hex carries the exact response bytes, including a UTF-8 BOM, in the
 * existing JSON decision record on the legacy Foundation runtime. */
static NSString *PCCLiveResponseHex(NSData *data)
{
    static const char digits[]="0123456789ABCDEF";
    const unsigned char *bytes=[data bytes]; size_t n=(size_t)[data length], i; char *out; NSString *text;
    if (n>(((size_t)-1)-1U)/2U) return nil;
    out=(char *)malloc(n*2U+1U); if (out==NULL) return nil;
    for(i=0U;i<n;i++){out[i*2U]=digits[bytes[i]>>4];out[i*2U+1U]=digits[bytes[i]&15U];}
    out[n*2U]='\0'; text=[NSString stringWithUTF8String:out]; free(out); return text;
}
static NSData *PCCLiveResponseDataFromHex(NSString *hex)
{
    const char *s; size_t n,i; NSMutableData *data; unsigned char *out;
    if (![hex isKindOfClass:[NSString class]]) return nil;
    s=[hex UTF8String]; if (s==NULL) return nil; n=strlen(s);
    if ((n&1U)!=0U || n!=[hex length]) return nil;
    data=[NSMutableData dataWithLength:n/2U]; out=[data mutableBytes];
    for(i=0U;i<n;i+=2U) {
        int a=(s[i]>='0' && s[i]<='9' ? s[i]-'0' : (s[i]>='A' && s[i]<='F' ? s[i]-'A'+10 : -1));
        int b=(s[i+1]>='0' && s[i+1]<='9' ? s[i+1]-'0' : (s[i+1]>='A' && s[i+1]<='F' ? s[i+1]-'A'+10 : -1));
        if(a<0 || b<0) return nil; out[i/2U]=(unsigned char)((a<<4)|b);
    }
    return data;
}

/* The response completed, but no part of this batch may execute. Keep the
 * native payload in the existing decision record and report the A1 cause. */
static NSDictionary *PCCLiveRejectedDecision(NSDictionary *response, NSString *text, NSString *reason)
{
    NSMutableDictionary *result = [NSMutableDictionary dictionaryWithObjectsAndKeys:(text != nil ? text : @""), @"text",
        [NSArray array], @"calls", reason, @"technical_rejection", nil];
    if (response != nil) [result setObject:response forKey:@"native_response"];
    return result;
}

/* Exact finite model decision; never silently accept incomplete, failed or tool-less empty responses. */
NSDictionary *PCCLiveParseDecision(NSDictionary *response, BOOL chat, BOOL enforceDepth, NSString **error)
{
    NSMutableArray *calls = [NSMutableArray array];
    NSMutableSet *seen = [NSMutableSet set];
    NSMutableString *text = [NSMutableString string];
    NSEnumerator *en;
    id item;
    NSString *batchRejection=nil;
    if (![response isKindOfClass:[NSDictionary class]]) { if (error) *error = @"MODEL_RESPONSE_NOT_OBJECT"; return nil; }
    if (chat) {
        NSArray *choices = [response objectForKey:@"choices"];
        NSDictionary *choice, *message;
        NSArray *toolCalls;
        if ([response objectForKey:@"error"] != nil && [response objectForKey:@"error"] != [NSNull null]) {
            if (error) *error = @"CHAT_ERROR";
            return nil;
        }
        if (![choices isKindOfClass:[NSArray class]] || [choices count] != 1U || ![[choices objectAtIndex:0] isKindOfClass:[NSDictionary class]]) {
            if (error) *error = @"CHAT_CHOICE_INVALID";
            return nil;
        }
        choice = [choices objectAtIndex:0];
        /* Reuse the existing transport's completion predicate rather than inventing a second one. */
        message = [choice objectForKey:@"message"];
        if (![message isKindOfClass:[NSDictionary class]] || ![[message objectForKey:@"role"] isEqual:@"assistant"]) {
            if (error) *error = @"CHAT_ASSISTANT_MESSAGE_MISSING";
            return nil;
        }
        if (PCCLiveString([message objectForKey:@"content"])) [text appendString:[message objectForKey:@"content"]];
        toolCalls = [message objectForKey:@"tool_calls"];
        {
            NSString *failure = [PCChatCompletionsTransport completedChoiceFailure:choice toolCalls:toolCalls];
            if (failure != nil) { if (error) *error = failure; return nil; }
        }
        en = ([toolCalls isKindOfClass:[NSArray class]] ? [toolCalls objectEnumerator] : nil);
        while ((item = [en nextObject]) != nil) {
            NSDictionary *f;
            if (![item isKindOfClass:[NSDictionary class]] || ![[item objectForKey:@"type"] isEqual:@"function"] ||
                ![[item objectForKey:@"function"] isKindOfClass:[NSDictionary class]]) {
                return PCCLiveRejectedDecision(response,text,@"CHAT_FUNCTION_CALL_INVALID");
            }
            f = [item objectForKey:@"function"];
            NSString *rejection=nil;
            if (!PCCLiveAddCall(calls, seen, [item objectForKey:@"id"], [f objectForKey:@"name"],
                                [f objectForKey:@"arguments"], enforceDepth, &rejection))
                return PCCLiveRejectedDecision(response,text,rejection);
        }
        if ([[choice objectForKey:@"finish_reason"] isEqual:@"tool_calls"] != ([calls count] > 0U)) {
            return PCCLiveRejectedDecision(response,text,@"CHAT_FINISH_REASON_MISMATCH");
        }
        if ([text length] == 0U && (toolCalls == nil || (id)toolCalls == [NSNull null] ||
            ([toolCalls isKindOfClass:[NSArray class]] && [toolCalls count] == 0U)) &&
            PCCLiveString([message objectForKey:@"refusal"]))
            [text appendString:[message objectForKey:@"refusal"]];
    } else {
        id status = [response objectForKey:@"status"];
        NSArray *output = [response objectForKey:@"output"];
        if ([response objectForKey:@"error"] != nil && [response objectForKey:@"error"] != [NSNull null]) {
            if (error) *error = @"RESPONSES_ERROR";
            return nil;
        }
        if (![@"completed" isEqual:status]) {
            if (error) *error = @"RESPONSES_NOT_COMPLETE";
            return nil;
        }
        if (![output isKindOfClass:[NSArray class]]) {
            if (error) *error = @"RESPONSES_OUTPUT_MISSING";
            return nil;
        }
        en = [output objectEnumerator];
        while ((item = [en nextObject]) != nil) {
            NSString *type;
            if (![item isKindOfClass:[NSDictionary class]]) continue;
            type = [item objectForKey:@"type"];
            if ([type isEqual:@"function_call"]) {
                if (batchRejection==nil) {
                    NSString *rejection=nil;
                    if (!PCCLiveAddCall(calls, seen, [item objectForKey:@"call_id"], [item objectForKey:@"name"],
                                        [item objectForKey:@"arguments"], enforceDepth, &rejection)) batchRejection=rejection;
                    else if ([calls count]>32U) batchRejection=@"MODEL_TOOL_CALL_COUNT_EXCEEDS_CONDUCTOR_LIMIT";
                }
            } else if ([type isEqual:@"message"]) {
                NSArray *content = [item objectForKey:@"content"];
                NSEnumerator *ce = ([content isKindOfClass:[NSArray class]] ? [content objectEnumerator] : nil);
                id part;
                while ((part = [ce nextObject]) != nil) {
                    if (![part isKindOfClass:[NSDictionary class]]) continue;
                    if ([[part objectForKey:@"type"] isEqual:@"refusal"]) {
                        id refusal = [part objectForKey:@"refusal"];
                        if (PCCLiveString(refusal)) { if ([text length] > 0U) [text appendString:@"\n"]; [text appendString:refusal]; }
                    } else if ([[part objectForKey:@"type"] isEqual:@"output_text"]) {
                        id txt = [part objectForKey:@"text"];
                        if (PCCLiveString(txt)) { if ([text length] > 0U) [text appendString:@"\n"]; [text appendString:txt]; }
                    }
                }
            }
        }
    }
    if (batchRejection!=nil) return PCCLiveRejectedDecision(response,text,batchRejection);
    if ([calls count] > 32U) return PCCLiveRejectedDecision(response,text,@"MODEL_TOOL_CALL_COUNT_EXCEEDS_CONDUCTOR_LIMIT");
    if ([calls count] == 0U && [text length] == 0U) return PCCLiveRejectedDecision(response,text,@"MODEL_EMPTY_DECISION");
    return [NSDictionary dictionaryWithObjectsAndKeys:text, @"text", calls, @"calls",
            response, @"native_response", nil];
}

@implementation PCConductorLiveProvider
- (void)setCodingTask:(BOOL)coding { _codingTask=coding; }
- (void)setAdditionalHeaders:(NSDictionary *)headers { NSDictionary *copy=[headers copy]; [_additionalHeaders release]; _additionalHeaders=copy; }

/* CC-8: these values are frozen for a run and may be restored from a committed anchor. */
- (void)setContextLimitTokens:(NSUInteger)tokens { _contextLimitTokens=tokens; }
- (NSUInteger)contextLimitTokens { return _contextLimitTokens; }
- (NSDictionary *)contextLimitMeasurement { return _contextLastMeasurement; }
- (NSUInteger)contextSoftHistoryLimit { pc_context_measurement b=pc_context_measure(_contextLastBytes,_contextLimitTokens,_contextLastBytes,_contextLastTokens,_contextLastHistory); return (_contextLimitTokens==0U || _contextLastBytes==0U || _contextUseDefault || b.use_default) ? 0U : b.soft_history_bytes; }
- (NSUInteger)contextHardHistoryLimit { pc_context_measurement b=pc_context_measure(_contextLastBytes,_contextLimitTokens,_contextLastBytes,_contextLastTokens,_contextLastHistory); return (_contextLimitTokens==0U || _contextLastBytes==0U || _contextUseDefault || b.use_default) ? 0U : b.hard_history_bytes; }
- (void)restoreContextLimitMeasurement:(NSDictionary *)measurement
{
    if (![measurement isKindOfClass:[NSDictionary class]]) return;
    id limit=[measurement objectForKey:@"context_limit_tokens"], bytes=[measurement objectForKey:@"request_bytes"], tokens=[measurement objectForKey:@"provider_input_tokens"], history=[measurement objectForKey:@"history_bytes"];
    if (![limit isKindOfClass:[NSNumber class]] || ![bytes isKindOfClass:[NSNumber class]] || ![tokens isKindOfClass:[NSNumber class]] || ![history isKindOfClass:[NSNumber class]]) return;
    _contextLimitTokens=[limit unsignedIntegerValue]; _contextLastBytes=[bytes unsignedIntegerValue]; _contextLastTokens=[tokens unsignedIntegerValue]; _contextLastHistory=[history unsignedIntegerValue]; _contextUseDefault=[[measurement objectForKey:@"default_history_budget"] boolValue]; _contextFallbackWarned=_contextUseDefault;
    [_contextLastMeasurement release]; _contextLastMeasurement=[measurement copy];
}
/* CC-8: keep the most recent bounded attempts, with an explicit omission count. */
- (void)appendContextAttempt:(NSDictionary *)attempt
{
    if (_contextAttempts==nil) _contextAttempts=[[NSMutableArray alloc] init];
    if ([_contextAttempts count]>=16U) { [_contextAttempts removeObjectAtIndex:0U]; if (_contextAttemptsOmitted!=(NSUInteger)-1) _contextAttemptsOmitted++; }
    [_contextAttempts addObject:attempt];
}
- (void)clearContextAttempts
{
    [_contextAttempts removeAllObjects]; _contextAttemptsOmitted=0U;
    [_contextRefusedDigest release]; _contextRefusedDigest=nil;
}
- (BOOL)resourceFenceCurrent
{
    const pc_ln_lease *lease=(_resourceOwner!=nil ? (const pc_ln_lease *)[_resourceOwner lineageLeaseHandle] : NULL);
    return (lease!=NULL && pc_ln_fence_check(lease)==PC_LN_OK);
}

- (BOOL)markResourceObservationUnavailable:(NSString **)reason
{
    const pc_ln_lease *lease=(_resourceOwner!=nil ? (const pc_ln_lease *)[_resourceOwner lineageLeaseHandle] : NULL);
    if (![self resourceFenceCurrent]) { if (reason) *reason=@"PROVIDER_LINEAGE_FENCE_LOST"; return NO; }
    _resourceDegraded=YES; _resourceObservationUnknown=YES; _resourceSegmentUnavailable=YES;
    /* A distinct fenced marker survives repair of the resource ledger. A
     * marker write failure cannot turn observational accounting into a gate. */
    if (pc_ln_write_record(lease,"C05/observation","RESOURCE_GAP","RESOURCE_OBSERVATION_UNKNOWN\n",29U)!=PC_LN_OK)
        (void)pc_ln_write_record(lease,"conductor","RESOURCE_GAP","RESOURCE_OBSERVATION_UNKNOWN\n",29U);
    if (_turn>0U) { char name[40]; sprintf(name,"resource-gap-%06u",_turn);
        (void)pc_ln_write_record(lease,"conductor",name,"RESOURCE_OBSERVATION_UNKNOWN\n",29U); }
    if (![self resourceFenceCurrent]) { if (reason) *reason=@"PROVIDER_LINEAGE_FENCE_LOST"; return NO; }
    return YES;
}

- (BOOL)hasRetainedResourceGap
{
    const pc_ln_lease *lease=(_resourceOwner!=nil ? (const pc_ln_lease *)[_resourceOwner lineageLeaseHandle] : NULL);
    char dir[PC_LN_PATH_MAX], path[PC_LN_PATH_MAX]; struct stat st; int i; pc_ln_cursor cursor; pc_ln_status cursorStatus; unsigned long turn=0UL;
    const char *dirs[2]={"C05/observation","conductor"};
    if (lease==NULL) return YES;
    for (i=0;i<2;i++) {
        if (pc_ln_lineage_subpath(lease->history_root,lease->lineage_id,dirs[i],dir,sizeof dir)!=PC_LN_OK ||
            snprintf(path,sizeof path,"%s/RESOURCE_GAP",dir)>=(int)sizeof path) return YES;
        if (lstat(path,&st)==0 || errno!=ENOENT) return YES;
    }
    cursorStatus=pc_ln_cursor_read(lease->history_root,lease->lineage_id,&cursor);
    if (cursorStatus==PC_LN_OK) turn=cursor.turn;
    else if (cursorStatus!=PC_LN_NOT_FOUND) return YES;
    if (pc_ln_lineage_subpath(lease->history_root,lease->lineage_id,"conductor",dir,sizeof dir)!=PC_LN_OK) return YES;
    for (i=0;i<2;i++) {
        if (turn==0UL && i==0) continue;
        if (snprintf(path,sizeof path,"%s/resource-gap-%06lu",dir,turn+(unsigned long)i)>=(int)sizeof path) return YES;
        if (lstat(path,&st)==0 || errno!=ENOENT) return YES;
    }
    return NO;
}

/* A segment is complete only if its own fenced, final resource receipt exists.
 * Absence, unreadability and malformed receipts mean unknown, never zero. */
- (BOOL)hasCompleteResourceSegment:(NSString *)segment
{
    const pc_ln_lease *lease=(_resourceOwner!=nil ? (const pc_ln_lease *)[_resourceOwner lineageLeaseHandle] : NULL);
    char dir[PC_LN_PATH_MAX],path[PC_LN_PATH_MAX],buf[64]; struct stat st; int fd; ssize_t n;
    const char *sid=[segment UTF8String], *proof="RESOURCE_OBSERVATION_COMPLETE\n";
    if (lease==NULL || sid==NULL || !pc_ln_identifier_valid(sid) ||
        pc_ln_lineage_subpath(lease->history_root,lease->lineage_id,"conductor",dir,sizeof dir)!=PC_LN_OK ||
        snprintf(path,sizeof path,"%s/resource-complete-%s",dir,sid)>=(int)sizeof path) return NO;
    fd=open(path,O_RDONLY|O_NOFOLLOW); if (fd<0) return NO;
    if (fstat(fd,&st)!=0 || !S_ISREG(st.st_mode)) { close(fd); return NO; }
    n=read(fd,buf,sizeof buf); close(fd);
    return n==(ssize_t)strlen(proof) && memcmp(buf,proof,(size_t)n)==0;
}

- (BOOL)noteRetainedResourceGap:(NSString **)reason { return [self markResourceObservationUnavailable:reason]; }

- (id)initWithEndpointURL:(NSURL *)url protocol:(NSString *)protocol model:(NSString *)model apiKey:(NSString *)apiKey
{
    return [self initWithEndpointURL:url protocol:protocol model:model apiKey:apiKey reasoningEffort:nil captureRequests:NO];
}

- (id)initWithEndpointURL:(NSURL *)url protocol:(NSString *)protocol model:(NSString *)model apiKey:(NSString *)apiKey
          reasoningEffort:(NSString *)effort captureRequests:(BOOL)capture
{
    NSString *scheme = [[url scheme] lowercaseString];
    NSString *basePath = [url path];
    NSNumber *pn = [url port];
    BOOL tls = [scheme isEqual:@"https"];
    self = [super init];
    if (self == nil) return nil;
    if (![scheme isEqual:@"http"] && !tls) { [self release]; return nil; }
    if (!PCCLiveString([url host]) || !PCCLiveString(model) ||
        [[model stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] length] == 0U || !PCCLiveString(protocol) ||
        (![protocol isEqual:@"responses"] && ![protocol isEqual:@"chat"])) { [self release]; return nil; }
    if (pn != nil && ([pn longLongValue] < 1 || [pn longLongValue] > 65535)) { [self release]; return nil; }
    _host = [[url host] copy];
    _tls = tls;
    _port = (pn != nil ? [pn intValue] : (tls ? 443 : 80));
    if (_port < 1 || _port > 65535) { [self release]; return nil; }
    if (basePath == nil) basePath = @"";
    while ([basePath hasSuffix:@"/"] && [basePath length] > 0U) basePath = [basePath substringToIndex:[basePath length] - 1U];
    _path = [[NSString stringWithFormat:@"%@%@", basePath,
              ([protocol isEqual:@"responses"] ? @"/responses" : @"/chat/completions")] copy];
    if (![_path hasPrefix:@"/"]) { NSString *fixed = [[@"/" stringByAppendingString:_path] copy]; [_path release]; _path = fixed; }
    _model = [model copy];
    _reasoningEffort=[effort copy];
    _captureRequests=capture;
    _pricingKey = [[PCResourceLedger pricingKeyForURL:url model:model] copy];
    _protocol = [protocol copy];
    _apiKey = [apiKey copy];
    _retryCondition=[[NSCondition alloc] init];
    if(_retryCondition==nil) { [self release]; return nil; }
    return self;
}

- (void)dealloc
{
    [self endBoundRun];
    [_host release]; [_path release]; [_model release]; [_pricingKey release]; [_protocol release]; [_apiKey release]; [_additionalHeaders release];
    [_reasoningEffort release]; [_contextLastMeasurement release]; [_contextRefusedDigest release]; [_contextAttempts release];
    [_continuationTurns release]; [_continuationPrefix release]; [_continuationCurrent release]; [_continuationFallback release]; [_continuationDelivery release];
    [_retryCondition release];
    [super dealloc];
}

- (BOOL)bindLineageOwner:(PCLineageOwner *)owner reason:(NSString **)reason
{
    [self endBoundRun];
    if (owner == nil || ![owner holdsLineageLease]) { if (reason) *reason = @"PROVIDER_LINEAGE_NOT_LEASED"; return NO; }
    _resourceOwner=[owner retain];
    _resourceObservationUnknown=[self hasRetainedResourceGap];
    /* Segment creation is already durable authority. An unfinished predecessor
     * proves that a resource gap may have gone unrecorded, even if every gap
     * marker write failed before a process cut. A reused current segment with
     * an existing final receipt is equally ambiguous. */
    _resourceSegmentUnavailable=[self hasCompleteResourceSegment:[owner segmentIdentifier]];
    if (([owner predecessorSegmentIdentifier]!=nil && ![self hasCompleteResourceSegment:[owner predecessorSegmentIdentifier]]) ||
        _resourceSegmentUnavailable) {
        const pc_ln_lease *lease=(const pc_ln_lease *)[owner lineageLeaseHandle];
        _resourceObservationUnknown=YES;
        /* Carry an inferred historic gap beyond this segment's own receipt. */
        if (pc_ln_write_record(lease,"C05/observation","RESOURCE_GAP","RESOURCE_OBSERVATION_UNKNOWN\n",29U)!=PC_LN_OK &&
            pc_ln_write_record(lease,"conductor","RESOURCE_GAP","RESOURCE_OBSERVATION_UNKNOWN\n",29U)!=PC_LN_OK)
            _resourceSegmentUnavailable=YES;
    }
    _ledger = [[PCResourceLedger alloc] initWithLineageOwner:owner reason:reason];
    if (_ledger == nil && ![self markResourceObservationUnavailable:reason]) { [self endBoundRun]; return NO; }
    _ownerToken = [[NSString stringWithFormat:@"PC-CONDUCTOR-%@-%@", [owner lineageIdentifier], [owner segmentIdentifier]] copy];
    if (reason) *reason=nil;
    return YES;
}

- (BOOL)beginActiveRun:(NSString **)reason
{
    unsigned long long nowMs;
    if (_resourceDegraded) {
        if (![self resourceFenceCurrent]) { if (reason) *reason=@"PROVIDER_LINEAGE_FENCE_LOST"; return NO; }
        /* Retry at a run boundary. Recovery closes any interrupted resource
         * interval as a lower bound; the sticky gap remains disclosed. */
        if (_ledger!=nil) { [_ledger close]; [_ledger release]; _ledger=nil; }
        _ledger=[[PCResourceLedger alloc] initWithLineageOwner:_resourceOwner reason:NULL];
        if (_ledger==nil) return YES;
        _resourceDegraded=NO;
    }
    if (_ledger==nil || ![_ledger currentTimeMs:&nowMs] || ![_ledger openActiveIntervalAt:nowMs]) return [self markResourceObservationUnavailable:reason];
    return YES;
}
- (NSDictionary *)resourceUsageSummary
{
    NSDictionary *known=[_ledger summary]; NSMutableDictionary *result;
    if (!_resourceObservationUnknown) return known;
    result=(known!=nil ? [NSMutableDictionary dictionaryWithDictionary:known] : [NSMutableDictionary dictionary]);
    [result setObject:[NSNumber numberWithBool:YES] forKey:@"resource_observation_unknown"];
    { NSDictionary *old=[result objectForKey:@"usage_is_lower_bound"];
      NSMutableDictionary *lower=([old isKindOfClass:[NSDictionary class]] ? [NSMutableDictionary dictionaryWithDictionary:old] : [NSMutableDictionary dictionary]);
      [lower setObject:[NSNumber numberWithBool:YES] forKey:@"tokens"];
      [lower setObject:[NSNumber numberWithBool:YES] forKey:@"cost_micros"];
      [lower setObject:[NSNumber numberWithBool:YES] forKey:@"active_ms"];
      [result setObject:lower forKey:@"usage_is_lower_bound"]; }
    [result setObject:@"Some resource observations are unavailable; retained token, time and expenditure figures are incomplete." forKey:@"usage_disclosure"];
    return result;
}
- (BOOL)checkpointActiveRun:(NSString **)reason
{
    unsigned long long nowMs;
    if (_resourceDegraded) return [self resourceFenceCurrent];
    if (_ledger==nil || ![_ledger currentTimeMs:&nowMs] || ![_ledger checkpointActiveIntervalAt:nowMs]) return [self markResourceObservationUnavailable:reason];
    return YES;
}
- (BOOL)endActiveRun:(NSString **)reason
{
    unsigned long long nowMs;
    if (_resourceDegraded) return [self resourceFenceCurrent];
    if (_ledger==nil || ![_ledger currentTimeMs:&nowMs] || ![_ledger closeActiveIntervalAt:nowMs]) { [_ledger markActiveIntervalUncertain]; return [self markResourceObservationUnavailable:reason]; }
    return YES;
}

- (NSDictionary *)providerIdentity
{
    return [NSDictionary dictionaryWithObjectsAndKeys:_host, @"host", _path, @"path", _model, @"model", _protocol, @"protocol",
            [NSNumber numberWithInt:_port], @"port", [NSNumber numberWithBool:_tls], @"tls", nil];
}

- (BOOL)setPreviousDecision:(NSDictionary *)decision resultJSONs:(NSArray *)results error:(NSString **)error
{
    NSArray *calls; NSEnumerator *en; id call; NSMutableSet *ids; NSDictionary *reparsed;
    [_previousDecision release]; _previousDecision = nil;
    [_previousResults release]; _previousResults = nil;
    if (![decision isKindOfClass:[NSDictionary class]] || ![[decision objectForKey:@"provider_identity"] isEqual:[self providerIdentity]]) return YES;
    calls = [decision objectForKey:@"calls"];
    if ([[decision objectForKey:@"technical_rejection"] isEqual:@"MODEL_RESPONSE_NESTING_EXCEEDS_LIMIT"] &&
        [decision objectForKey:@"native_response"] == nil && [[decision objectForKey:@"text"] isEqual:@""] && [calls isKindOfClass:[NSArray class]] && [calls count] == 0U &&
        [results isKindOfClass:[NSArray class]] && [results count] == 0U) {
        NSData *raw = PCCLiveResponseDataFromHex([decision objectForKey:@"native_response_raw_hex"]);
        if (raw != nil && [raw length] <= 16U * 1024U * 1024U && PCCLiveDepthExceeded(raw)) {
            return YES;
        }
    }
    if (![calls isKindOfClass:[NSArray class]] || ![results isKindOfClass:[NSArray class]] || [calls count] != [results count] ||
        ![[decision objectForKey:@"native_response"] isKindOfClass:[NSDictionary class]]) {
        if (error) *error = @"PREVIOUS_PROVIDER_CONTINUATION_MALFORMED"; return NO;
    }
    id rejected=[decision objectForKey:@"technical_rejection"];
    reparsed = PCCLiveParseDecision([decision objectForKey:@"native_response"], [_protocol isEqual:@"chat"], [rejected isEqual:@"MODEL_TOOL_ARGUMENTS_NESTING_EXCEEDS_LIMIT"], NULL);
    id reparsedRejection=[reparsed objectForKey:@"technical_rejection"];
    NSData *raw=PCCLiveResponseDataFromHex([decision objectForKey:@"native_response_raw_hex"]);
    if (reparsed == nil || ![[reparsed objectForKey:@"calls"] isEqual:calls] ||
        ![[reparsed objectForKey:@"text"] isEqual:[decision objectForKey:@"text"]] ||
        !((rejected==nil && reparsedRejection==nil) || [rejected isEqual:reparsedRejection]) ||
        (rejected!=nil && (raw==nil || ![[PCJSON parseJSONData:raw error:NULL] isEqual:[decision objectForKey:@"native_response"]]))) {
        if (error) *error = @"PREVIOUS_PROVIDER_RESPONSE_MISMATCH"; return NO;
    }
    ids = [NSMutableSet set]; en = [calls objectEnumerator];
    while ((call = [en nextObject]) != nil) {
        id identifier = ([call isKindOfClass:[NSDictionary class]] ? [call objectForKey:@"provider_call_id"] : nil);
        if (!PCCLiveString(identifier) || [ids containsObject:identifier]) { if (error) *error = @"PREVIOUS_PROVIDER_CALL_ID_INVALID"; return NO; }
        [ids addObject:identifier];
    }
    en = [results objectEnumerator]; while ((call = [en nextObject]) != nil)
        if (![call isKindOfClass:[NSString class]]) { if (error) *error = @"PREVIOUS_PROVIDER_RESULT_INVALID"; return NO; }
    _previousDecision = [decision retain]; _previousResults = [results copy];
    return YES;
}

/* CC-2: spans are producer-supplied UTF-8 byte ranges, never inferred from headings. */
static NSArray *PCCReplayValidatedSpans(NSDictionary *group)
{
    NSArray *updates=[group objectForKey:@"input_items"], *spans=[group objectForKey:@"replay_spans"];
    if (![updates isKindOfClass:[NSArray class]] || [updates count]!=1U || ![spans isKindOfClass:[NSArray class]]) return nil;
    id item=[updates objectAtIndex:0], content=([item isKindOfClass:[NSDictionary class]] ? [item objectForKey:@"content"] : nil);
    if (![content isKindOfClass:[NSString class]]) return nil;
    NSData *data=[content dataUsingEncoding:NSUTF8StringEncoding]; NSUInteger end=0U;
    for (id span in spans) {
        if (![span isKindOfClass:[NSDictionary class]]) return nil;
        id start=[span objectForKey:@"start"], length=[span objectForKey:@"length"], kind=[span objectForKey:@"kind"], heading=[span objectForKey:@"heading"];
        if (![start isKindOfClass:[NSNumber class]] || ![length isKindOfClass:[NSNumber class]] || !([kind isEqual:@"snapshot"] || [kind isEqual:@"turn"])) return nil;
        unsigned long long a=[start unsignedLongLongValue], n=[length unsignedLongLongValue];
        if (a<end || a>[data length] || n==0U || n>[data length]-a || ([kind isEqual:@"snapshot"] && (![heading isKindOfClass:[NSString class]] || [heading length]==0U))) return nil;
        end=(NSUInteger)(a+n);
    }
    return spans;
}
static void PCCReplayIndexAdd(NSDictionary *group, NSMutableSet *snapshots, NSMutableSet *turns)
{
    NSArray *spans=PCCReplayValidatedSpans(group); if (spans==nil) return;
    NSData *bytes=[[[[group objectForKey:@"input_items"] objectAtIndex:0] objectForKey:@"content"] dataUsingEncoding:NSUTF8StringEncoding];
    for (NSDictionary *span in spans) {
        if ([[span objectForKey:@"kind"] isEqual:@"snapshot"]) [snapshots addObject:[span objectForKey:@"heading"]];
        else [turns addObject:[bytes subdataWithRange:NSMakeRange([[span objectForKey:@"start"] unsignedIntegerValue],[[span objectForKey:@"length"] unsignedIntegerValue])]];
    }
}
static NSDictionary *PCCReplayGroup(NSDictionary *group, NSSet *snapshots, NSSet *turns)
{
    NSArray *spans=PCCReplayValidatedSpans(group); if (spans==nil || ([snapshots count]==0U && [turns count]==0U)) return group;
    NSDictionary *item=[[group objectForKey:@"input_items"] objectAtIndex:0]; NSData *bytes=[[item objectForKey:@"content"] dataUsingEncoding:NSUTF8StringEncoding];
    NSMutableData *out=[NSMutableData data]; NSUInteger previous=0U; BOOL changed=NO;
    for (NSDictionary *span in spans) {
        NSUInteger a=[[span objectForKey:@"start"] unsignedIntegerValue], n=[[span objectForKey:@"length"] unsignedIntegerValue];
        NSData *part=[bytes subdataWithRange:NSMakeRange(a,n)]; BOOL snapshot=[[span objectForKey:@"kind"] isEqual:@"snapshot"];
        BOOL replace=(snapshot ? [snapshots containsObject:[span objectForKey:@"heading"]] : [turns containsObject:part]);
        [out appendData:[bytes subdataWithRange:NSMakeRange(previous,a-previous)]];
        if (replace) { changed=YES; if (snapshot) [out appendData:[[NSString stringWithFormat:@"%@: superseded by the copy in a later turn.\n",[span objectForKey:@"heading"]] dataUsingEncoding:NSUTF8StringEncoding]]; }
        else [out appendData:part]; previous=a+n;
    }
    if (!changed) return group;
    [out appendData:[bytes subdataWithRange:NSMakeRange(previous,[bytes length]-previous)]];
    NSString *content=[[[NSString alloc] initWithData:out encoding:NSUTF8StringEncoding] autorelease]; if (content==nil) return group;
    NSMutableDictionary *newItem=[NSMutableDictionary dictionaryWithDictionary:item], *newGroup=[NSMutableDictionary dictionaryWithDictionary:group];
    [newItem setObject:content forKey:@"content"]; [newGroup setObject:[NSArray arrayWithObject:newItem] forKey:@"input_items"]; return newGroup;
}
/* Build protocol items from whole validated exchange groups; no provider item ID is required. */
- (NSArray *)continuationItemsForTurn:(NSDictionary *)group
{
    NSDictionary *decision=[group objectForKey:@"decision"]; NSArray *results=[group objectForKey:@"results"], *updates=[group objectForKey:@"input_items"];
    if (![updates isKindOfClass:[NSArray class]] || ![self setPreviousDecision:decision resultJSONs:results error:NULL] || _previousDecision==nil || [decision objectForKey:@"technical_rejection"]!=nil) return nil;
    NSMutableArray *items=[NSMutableArray array];
    for (id update in updates) { if (![update isKindOfClass:[NSDictionary class]]) return nil; id role=[update objectForKey:@"role"], content=[update objectForKey:@"content"]; if (!([role isEqual:@"user"] || [role isEqual:@"system"] || [role isEqual:@"developer"]) || ![content isKindOfClass:[NSString class]]) return nil; [items addObject:update]; }
    id native=[decision objectForKey:@"native_response"]; NSArray *calls=[decision objectForKey:@"calls"];
    if ([_protocol isEqual:@"chat"]) {
        id choices=[native objectForKey:@"choices"], choice=([choices isKindOfClass:[NSArray class]] && [choices count]==1U ? [choices objectAtIndex:0] : nil), message=[choice objectForKey:@"message"];
        if (![message isKindOfClass:[NSDictionary class]]) return nil; [items addObject:message];
        for (NSUInteger i=0U;i<[calls count];i++) [items addObject:[NSDictionary dictionaryWithObjectsAndKeys:@"tool",@"role",[[calls objectAtIndex:i] objectForKey:@"provider_call_id"],@"tool_call_id",[results objectAtIndex:i],@"content",nil]];
    } else {
        id output=[native objectForKey:@"output"]; if (![output isKindOfClass:[NSArray class]]) return nil;
        for (id item in output) { id type=([item isKindOfClass:[NSDictionary class]] ? [item objectForKey:@"type"] : nil); if (!([type isEqual:@"reasoning"] || [type isEqual:@"message"] || [type isEqual:@"function_call"])) return nil; [items addObject:item]; }
        for (NSUInteger i=0U;i<[calls count];i++) [items addObject:[NSDictionary dictionaryWithObjectsAndKeys:@"function_call_output",@"type",[[calls objectAtIndex:i] objectForKey:@"provider_call_id"],@"call_id",[results objectAtIndex:i],@"output",nil]];
    }
    return items;
}
- (NSDictionary *)prepareContinuationWithTurns:(NSArray *)turns byteBudget:(NSUInteger)budget error:(NSString **)error
{
    NSMutableArray *selected=[NSMutableArray array]; NSMutableSet *laterSnapshots=[NSMutableSet set], *laterTurns=[NSMutableSet set];
    NSUInteger requested=0U, admitted=0U, itemCount=0U; BOOL trimmed=NO; unsigned int following=0U;
    [_continuationTurns release]; _continuationTurns=nil; _continuationPrepared=YES;
    if (![turns isKindOfClass:[NSArray class]]) { if(error)*error=@"OPTIONAL_CONTINUATION_INVALID"; turns=[NSArray array]; }
    for (NSInteger i=(NSInteger)[turns count]-1;i>=0;i--) {
        NSAutoreleasePool *pool=[[NSAutoreleasePool alloc] init];
        id group=[turns objectAtIndex:(NSUInteger)i], turn=([group isKindOfClass:[NSDictionary class]] ? [group objectForKey:@"turn"] : nil); unsigned int number=([turn isKindOfClass:[NSNumber class]] ? [turn unsignedIntValue] : 0U);
        NSDictionary *replayed=([group isKindOfClass:[NSDictionary class]] ? PCCReplayGroup(group,laterSnapshots,laterTurns) : nil);
        NSArray *items=([turn isKindOfClass:[NSNumber class]] && number>0U && (following==0U || number+1U==following) ? [self continuationItemsForTurn:replayed] : nil);
        if (items==nil) { if(error)*error=@"OPTIONAL_CONTINUATION_INCOMPATIBLE"; [pool drain]; break; }
        NSString *serialized=[PCJSON stringify:items]; NSData *bytes=[serialized dataUsingEncoding:NSUTF8StringEncoding]; if(bytes==nil || [bytes length]<2U) { if(error)*error=@"OPTIONAL_CONTINUATION_UNSERIALIZABLE"; [pool drain]; break; }
        NSUInteger part=[bytes length]-2U, addition=part;
        if ([items count]>0U && itemCount>0U) { if(addition==(NSUInteger)-1) { trimmed=YES; requested=(NSUInteger)-1; [pool drain]; break; } addition++; }
        if (requested==0U) requested=2U;
        if (addition>(NSUInteger)-1-requested) { trimmed=YES; requested=(NSUInteger)-1; [pool drain]; break; }
        if ([items count]>(NSUInteger)-1-itemCount) { trimmed=YES; requested=(NSUInteger)-1; [pool drain]; break; }
        requested+=addition; itemCount+=[items count]; following=number;
        if (requested>budget) trimmed=YES;
        else if (!trimmed) { admitted=requested; [selected insertObject:replayed atIndex:0U]; }
        PCCReplayIndexAdd(group,laterSnapshots,laterTurns);
        [pool drain];
    }
    _continuationTurns=[selected copy]; _contextPendingHistory=admitted; (void)[self setPreviousDecision:nil resultJSONs:nil error:NULL];
    return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithUnsignedInt:([selected count] ? [[[selected objectAtIndex:0] objectForKey:@"turn"] unsignedIntValue] : 0U)],@"first_turn",[NSNumber numberWithUnsignedInt:([selected count] ? [[[selected lastObject] objectForKey:@"turn"] unsignedIntValue] : 0U)],@"last_turn",[NSNumber numberWithUnsignedInteger:[selected count]],@"turn_count",[NSNumber numberWithUnsignedInteger:admitted],@"native_bytes",[NSNumber numberWithUnsignedInteger:requested],@"requested_native_bytes",[NSNumber numberWithBool:trimmed],@"budget_trimmed",nil];
}
- (void)setContinuationContextPrefix:(NSString *)prefix currentContext:(NSString *)current portableFallbackContext:(NSString *)fallback delivery:(NSDictionary *)delivery
{
    [_continuationPrefix release]; _continuationPrefix=[prefix copy]; [_continuationCurrent release]; _continuationCurrent=[current copy]; [_continuationFallback release]; _continuationFallback=[fallback copy]; [_continuationDelivery release]; _continuationDelivery=[delivery copy];
}

- (void)resetScientificContinuation
{
    [_continuationTurns release]; _continuationTurns=nil; [_continuationPrefix release]; _continuationPrefix=nil; [_continuationCurrent release]; _continuationCurrent=nil; [_continuationFallback release]; _continuationFallback=nil; [_continuationDelivery release]; _continuationDelivery=nil; _continuationPrepared=NO;
    (void)[self setPreviousDecision:nil resultJSONs:nil error:NULL];
}

- (void)setCurrentTurn:(unsigned int)turn { if (_turn!=turn) [self clearContextAttempts]; _turn = turn; }

- (BOOL)recordCommittedTurn:(unsigned int)turn reason:(NSString **)reason
{
    if (_resourceDegraded) return [self resourceFenceCurrent];
    if (_ledger == nil || ![_ledger recordCommittedTurn:turn]) return [self markResourceObservationUnavailable:reason];
    return YES;
}

- (void)cancelActiveRequest
{
    [_retryCondition lock];
    @try {
        _retryCancelled=YES; [_retryCondition broadcast];
        if (_requestInFlight && _requestToken != nil) {
            if ([_protocol isEqual:@"chat"] && _tls) [PCChatCompletionsTransport cancelRequestForOwnerToken:_requestToken];
            else [PCHTTPClient cancelRequestForOwnerToken:_requestToken];
        }
    } @finally { [_retryCondition unlock]; }
}

- (void)sealResourceSegmentAndEndBoundRun
{
    BOOL observationUnknown;
    [self cancelActiveRequest];
    if (_ledger != nil) { [_ledger close]; [_ledger release]; _ledger = nil; }
    if (_resourceOwner!=nil && !_resourceSegmentUnavailable && !_resourceDegraded && [self resourceFenceCurrent]) {
        const pc_ln_lease *lease=(const pc_ln_lease *)[_resourceOwner lineageLeaseHandle];
        const char *sid=[[_resourceOwner segmentIdentifier] UTF8String]; char name[PC_LN_ID_MAX+32];
        const char *proof="RESOURCE_OBSERVATION_COMPLETE\n";
        if (sid==NULL || !pc_ln_identifier_valid(sid) || snprintf(name,sizeof name,"resource-complete-%s",sid)>=(int)sizeof name ||
            pc_ln_write_record_new(lease,"conductor",name,proof,strlen(proof))!=PC_LN_OK) {
            _resourceObservationUnknown=YES; _resourceSegmentUnavailable=YES;
            (void)[self markResourceObservationUnavailable:NULL];
        }
    }
    else if (_resourceOwner!=nil && ![self resourceFenceCurrent]) _resourceObservationUnknown=YES;
    observationUnknown=_resourceObservationUnknown;
    [self endBoundRun];
    _resourceObservationUnknown=observationUnknown;
}

- (void)endBoundRun
{
    [self cancelActiveRequest];
    if (_ledger != nil) { [_ledger close]; [_ledger release]; _ledger=nil; }
    [_resourceOwner release]; _resourceOwner=nil; _resourceDegraded=NO; _resourceObservationUnknown=NO; _resourceSegmentUnavailable=NO;
    [_retryCondition lock]; [_ownerToken release]; _ownerToken = nil; [_retryCondition unlock];
    [_previousDecision release]; _previousDecision = nil;
    [_previousResults release]; _previousResults = nil;
    _turn = 0U; [self clearContextAttempts];
    [_contextLastMeasurement release]; _contextLastMeasurement=nil; _contextLastBytes=0U; _contextLastTokens=0U; _contextLastHistory=0U; _contextPendingHistory=0U; _contextUseDefault=NO; _contextFallbackWarned=NO;
}

- (NSTimeInterval)retryMonotonicNow
{
    mach_timebase_info_data_t base;
    if (mach_timebase_info(&base)!=KERN_SUCCESS || base.numer==0U || base.denom==0U) return NAN;
    return ((NSTimeInterval)mach_absolute_time()*(NSTimeInterval)base.numer)/((NSTimeInterval)base.denom*1000000000.0);
}
- (void)retrySleepForInterval:(NSTimeInterval)interval { [NSThread sleepForTimeInterval:interval]; }
- (BOOL)waitForRetrySeconds:(NSTimeInterval)duration
{
    NSTimeInterval start=[self retryMonotonicNow], previous=start, now, elapsed;
    if (!isfinite(start)) return NO;
    for (;;) {
        BOOL cancelled;
        [_retryCondition lock]; cancelled=_retryCancelled; [_retryCondition unlock];
        if (cancelled) return NO;
        now=[self retryMonotonicNow];
        if (!isfinite(now) || now<previous) return NO;
        elapsed=now-start;
        if (!isfinite(elapsed)) return NO;
        previous=now;
        if (elapsed>=duration) return YES;
        [self retrySleepForInterval:MIN(0.05, duration-elapsed)];
    }
}
- (NSDate *)retryClockNow { return [NSDate date]; }
- (NSData *)sendFrozenRequestData:(NSData *)data headers:(NSDictionary *)headers status:(int *)status retryAfter:(NSString **)retryAfter failure:(PCHTTPFailure *)failure error:(NSString **)error
{
    if(failure!=NULL) *failure=PCHTTPFailureNone;
    if ([_protocol isEqual:@"chat"] && _tls) {
        [PCChatCompletionsTransport setCurrentThreadRequestOwnerToken:_requestToken];
        return [PCChatCompletionsTransport postJSONData:data toHost:_host port:_port path:_path bearerAPIKey:_apiKey headers:_additionalHeaders statusCode:status error:error retryAfter:retryAfter failure:failure];
    }
    [PCHTTPClient setCurrentThreadRequestOwnerToken:_requestToken];
    return [PCHTTPClient postToHost:_host port:_port path:_path headers:headers body:data useTLS:_tls statusCode:status error:error retryAfter:retryAfter failure:failure];
}
/* 21 Dec (owner): see the header.  The answer to a question about an ended investigation: no tools are offered, and a reply that
 * still names a call is refused rather than acted on, so this path can do no work of any kind. */
- (NSString *)answerWithoutToolsInstruction:(NSString *)instruction context:(NSString *)context usage:(NSDictionary **)usage error:(NSString **)error
{
    NSMutableDictionary *request, *headers;
    NSData *requestData=nil, *responseData=nil;
    NSDictionary *decision=nil, *validated=nil;
    id parsed=nil;
    NSString *json, *token, *text;
    int status=0;
    if (usage!=NULL) *usage=nil;
    if (error!=NULL) *error=nil;
    if (![instruction isKindOfClass:[NSString class]] || ![context isKindOfClass:[NSString class]] || [context length]==0U) { if (error) *error=@"The follow-up question could not be prepared."; return nil; }
    request=[NSMutableDictionary dictionaryWithObjectsAndKeys:_model,@"model",nil];
    if (_reasoningEffort!=nil) {
        if ([_protocol isEqual:@"chat"]) [request setObject:_reasoningEffort forKey:@"reasoning_effort"];
        else [request setObject:[NSDictionary dictionaryWithObject:_reasoningEffort forKey:@"effort"] forKey:@"reasoning"];
    }
    if ([_protocol isEqual:@"chat"])
        [request setObject:[NSArray arrayWithObjects:[NSDictionary dictionaryWithObjectsAndKeys:@"system",@"role",instruction,@"content",nil],
            [NSDictionary dictionaryWithObjectsAndKeys:@"user",@"role",context,@"content",nil],nil] forKey:@"messages"];
    else { [request setObject:instruction forKey:@"instructions"]; [request setObject:context forKey:@"input"]; }
    @try { json=[PCJSON stringify:request]; requestData=[json dataUsingEncoding:NSUTF8StringEncoding]; }
    @catch (NSException *exception) { (void)exception; requestData=nil; }
    if (requestData==nil) { if (error) *error=@"The follow-up question could not be encoded."; return nil; }
    headers=[NSMutableDictionary dictionary]; if (_additionalHeaders!=nil) [headers addEntriesFromDictionary:_additionalHeaders];
    [headers setObject:@"application/json" forKey:@"Content-Type"];
    if ([_apiKey length]>0U) [headers setObject:[@"Bearer " stringByAppendingString:_apiKey] forKey:@"Authorization"];
    {   /* a request identity of its own, so Stop (-cancelActiveRequest) can cancel it in flight */
        CFUUIDRef uuid=CFUUIDCreate(NULL);
        token=(uuid!=NULL ? [[(NSString *)CFUUIDCreateString(NULL,uuid) autorelease] stringByAppendingString:@"-follow-up"] : @"follow-up");
        if (uuid!=NULL) CFRelease(uuid);
    }
    /* one attempt (owner, 21 Dec): a question that is not answered says so and can simply be sent again */
    {
        NSString *retryAfter=nil, *networkError=nil, *parseError=nil;
        PCHTTPFailure failure=PCHTTPFailureNone;
        BOOL cancelled;
        /* the follow-up's provider is made for this one question, so a cancellation already recorded is its Stop: nothing is sent
         * (Astra W61-2) */
        [_retryCondition lock]; cancelled=_retryCancelled; if (!cancelled) { _requestToken=[token retain]; _requestInFlight=YES; } [_retryCondition unlock];
        if (cancelled) { if (error) *error=@"PROVIDER_REQUEST_CANCELLED"; return nil; }
        @try {
            @try { responseData=[self sendFrozenRequestData:requestData headers:headers status:&status retryAfter:&retryAfter failure:&failure error:&networkError]; }
            @catch (NSException *exception) { responseData=nil; networkError=[NSString stringWithFormat:@"PROVIDER_TRANSPORT_EXCEPTION (%@)",[exception name]]; }
        } @finally {
            [_retryCondition lock];
            @try {
                _requestInFlight=NO;
                if ([_protocol isEqual:@"chat"] && _tls) [PCChatCompletionsTransport retireCancelledRequestForOwnerToken:_requestToken];
                else [PCHTTPClient retireCancelledRequestForOwnerToken:_requestToken];
                [_requestToken release]; _requestToken=nil;
            } @finally { [_retryCondition unlock]; }
            [PCHTTPClient setCurrentThreadRequestOwnerToken:nil]; [PCChatCompletionsTransport setCurrentThreadRequestOwnerToken:nil];
        }
        [_retryCondition lock]; cancelled=_retryCancelled; [_retryCondition unlock];
        if (cancelled) { if (error) *error=@"PROVIDER_REQUEST_CANCELLED"; return nil; }
        if (responseData!=nil && status>=200 && status<300 && failure!=PCHTTPFailureNone) responseData=nil;
        parsed=(responseData!=nil && !PCCLiveDepthExceeded(responseData) ? [PCJSON parseJSONData:responseData error:&parseError] : nil);
        if (responseData==nil || status<200 || status>=300) {
            id providerError=([parsed isKindOfClass:[NSDictionary class]] ? [parsed objectForKey:@"error"] : nil);
            NSString *detail=([providerError isKindOfClass:[NSDictionary class]] ? [providerError objectForKey:@"message"] : providerError);
            if (error) *error=[NSString stringWithFormat:@"PROVIDER_HTTP_%d: %@",status,(PCCLiveString(detail) ? detail : (networkError ?: @"No successful HTTP response"))];
            return nil;
        }
    }
    if (![parsed isKindOfClass:[NSDictionary class]]) { if (error) *error=@"PROVIDER_RESPONSE_JSON_INVALID"; return nil; }
    decision=PCCLiveParseDecision(parsed,[_protocol isEqual:@"chat"],YES,error);
    if (decision==nil) return nil;
    if ([decision objectForKey:@"technical_rejection"]!=nil || [[decision objectForKey:@"calls"] count]>0U) {
        if (error) *error=@"The model tried to take an action instead of answering. An ended investigation only answers questions; nothing was done.";
        return nil;
    }
    text=[decision objectForKey:@"text"];
    if (![text isKindOfClass:[NSString class]] || [[text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] length]==0U) {
        if (error) *error=@"The model returned no answer.";
        return nil;
    }
    validated=PCCLiveValidatedUsage([parsed objectForKey:@"usage"],responseData);
    if (usage!=NULL) *usage=validated;
    return text;
}

- (NSDictionary *)decideWithContext:(NSString *)context toolNames:(NSArray *)toolNames error:(NSString **)error
{
    return [self decideWithContext:context toolNames:toolNames control:nil error:error];
}
- (NSDictionary *)decideWithContext:(NSString *)context toolNames:(NSArray *)toolNames control:(id<PCConductorProviderControl>)control error:(NSString **)error
{
    NSString *systemInstruction=(_codingTask ? PCCCodingInstruction : PCCMemoryInstruction);
    NSMutableArray *records = [NSMutableArray array];
    NSMutableDictionary *request;
    NSArray *tools;
    NSEnumerator *en;
    NSString *name, *json;
    NSData *requestData, *responseData = nil;
    NSString *attempt = nil, *networkError = nil, *captureName=nil;
    NSString *captureStatus=(_captureRequests ? @"failed" : @"disabled");
    NSMutableArray *captureAttempts=(_captureRequests ? [NSMutableArray array] : nil);
    int status = 0;
    id parsed;
    NSString *parseError = nil;
    BOOL transportException = NO, captureAttempted=NO, responseTooDeep=NO, nativeAttached=NO;
    NSDictionary *decision, *validatedUsage=nil;
    BOOL continuationNativeMode=NO; NSArray *sentUpdateItems=nil;
    if (_ownerToken == nil || _turn == 0U || ![self resourceFenceCurrent]) {
        if (error) *error = @"HOST_DEFECT:PROVIDER_UNBOUND_OR_TURN_UNKNOWN";
        return nil;
    }
    if (![context isKindOfClass:[NSString class]] || ![toolNames isKindOfClass:[NSArray class]]) {
        if (error) *error = @"HOST_DEFECT:MODEL_CONTEXT_OR_OFFER_MALFORMED";
        return nil;
    }
    en = [toolNames objectEnumerator];
    while ((name = [en nextObject]) != nil) {
        NSDictionary *r = ([name isKindOfClass:[NSString class]] ? [PCCapabilityDefinitions recordNamed:name] : nil);
        if (r == nil) { if (error) *error = @"HOST_DEFECT:OFFERED_TOOL_DEFINITION_MISSING"; return nil; }
        [records addObject:r];
    }
    @try { tools = [PCCapabilityDefinitions modelToolDefinitionsFromRecords:records chatShape:[_protocol isEqual:@"chat"]]; }
    @catch (NSException *ex) { if (error) *error = [NSString stringWithFormat:@"HOST_DEFECT:TOOL_DEFINITION_INVALID (%@)", [ex name]]; return nil; }
    if (_codingTask) tools=[PCCapabilityDefinitions codingNotebookToolDescriptions:tools chatShape:[_protocol isEqual:@"chat"]];
    if (tools == nil) { if (error) *error = @"HOST_DEFECT:TOOL_SCHEMA_MISSING"; return nil; }
    request = [NSMutableDictionary dictionaryWithObjectsAndKeys:_model, @"model", nil];
    if (_reasoningEffort!=nil) {
        if ([_protocol isEqual:@"chat"]) [request setObject:_reasoningEffort forKey:@"reasoning_effort"];
        else [request setObject:[NSDictionary dictionaryWithObject:_reasoningEffort forKey:@"effort"] forKey:@"reasoning"];
    }
    if ([tools count] > 0U) {
        [request setObject:tools forKey:@"tools"];
        [request setObject:@"auto" forKey:@"tool_choice"];
    }
    if ([_previousResults count]>0U) {
        BOOL consistent=NO;
        @try {
            id native=([_previousDecision isKindOfClass:[NSDictionary class]] ? [_previousDecision objectForKey:@"native_response"] : nil);
            id rejected=([_previousDecision isKindOfClass:[NSDictionary class]] ? [_previousDecision objectForKey:@"technical_rejection"] : nil);
            NSDictionary *parsedPrevious=PCCLiveParseDecision(native,[_protocol isEqual:@"chat"],[rejected isEqual:@"MODEL_TOOL_ARGUMENTS_NESTING_EXCEEDS_LIMIT"],NULL);
            id parsedRejection=[parsedPrevious objectForKey:@"technical_rejection"];
            consistent=(parsedPrevious!=nil && [[parsedPrevious objectForKey:@"calls"] isEqual:[_previousDecision objectForKey:@"calls"]] &&
                [[parsedPrevious objectForKey:@"text"] isEqual:[_previousDecision objectForKey:@"text"]] &&
                ((rejected==nil && parsedRejection==nil) || [rejected isEqual:parsedRejection]));
        } @catch (NSException *exception) { (void)exception; consistent=NO; }
        if (!consistent) (void)[self setPreviousDecision:nil resultJSONs:nil error:NULL];
    }
    if ([_protocol isEqual:@"chat"]) {
        NSMutableArray *messages = [NSMutableArray arrayWithObjects:
            [NSDictionary dictionaryWithObjectsAndKeys:@"system", @"role", systemInstruction, @"content", nil],
            [NSDictionary dictionaryWithObjectsAndKeys:@"user", @"role", context, @"content", nil], nil];
        if ([_previousResults count] > 0U) {
            id native=([_previousDecision isKindOfClass:[NSDictionary class]] ? [_previousDecision objectForKey:@"native_response"] : nil);
            id choices=([native isKindOfClass:[NSDictionary class]] ? [native objectForKey:@"choices"] : nil);
            id choice=([choices isKindOfClass:[NSArray class]] && [choices count]==1U ? [choices objectAtIndex:0] : nil);
            id message=([choice isKindOfClass:[NSDictionary class]] ? [choice objectForKey:@"message"] : nil);
            NSArray *calls=([_previousDecision isKindOfClass:[NSDictionary class]] ? [_previousDecision objectForKey:@"calls"] : nil); BOOL valid=[message isKindOfClass:[NSDictionary class]] && [calls isKindOfClass:[NSArray class]] && [calls count]==[_previousResults count];
            if (valid) for (id call in calls) if (![call isKindOfClass:[NSDictionary class]] || !PCCLiveString([call objectForKey:@"provider_call_id"])) { valid=NO; break; }
            if (valid) for (id result in _previousResults) if (![result isKindOfClass:[NSString class]]) { valid=NO; break; }
            if (!valid) (void)[self setPreviousDecision:nil resultJSONs:nil error:NULL];
            else {
                [messages addObject:message];
                for (NSUInteger i=0U;i<[calls count];i++) [messages addObject:[NSDictionary dictionaryWithObjectsAndKeys:@"tool",@"role",[[calls objectAtIndex:i] objectForKey:@"provider_call_id"],@"tool_call_id",[_previousResults objectAtIndex:i],@"content",nil]];
                nativeAttached=YES;
            }
        }
        [request setObject:messages forKey:@"messages"];
    } else {
        [request setObject:systemInstruction forKey:@"instructions"];
        if ([_previousResults count] > 0U) {
            id native=([_previousDecision isKindOfClass:[NSDictionary class]] ? [_previousDecision objectForKey:@"native_response"] : nil);
            id output=([native isKindOfClass:[NSDictionary class]] ? [native objectForKey:@"output"] : nil);
            NSArray *calls=([_previousDecision isKindOfClass:[NSDictionary class]] ? [_previousDecision objectForKey:@"calls"] : nil); BOOL valid=[output isKindOfClass:[NSArray class]] && [calls isKindOfClass:[NSArray class]] && [calls count]==[_previousResults count];
            if (valid) for (id item in output) if (![item isKindOfClass:[NSDictionary class]]) { valid=NO; break; }
            if (valid) for (id call in calls) if (![call isKindOfClass:[NSDictionary class]] || !PCCLiveString([call objectForKey:@"provider_call_id"])) { valid=NO; break; }
            if (valid) for (id result in _previousResults) if (![result isKindOfClass:[NSString class]]) { valid=NO; break; }
            if (!valid) { (void)[self setPreviousDecision:nil resultJSONs:nil error:NULL]; [request setObject:context forKey:@"input"]; }
            else {
                NSMutableArray *items=[NSMutableArray arrayWithObject:[NSDictionary dictionaryWithObjectsAndKeys:@"user",@"role",context,@"content",nil]];
                [items addObjectsFromArray:output];
                for (NSUInteger i=0U;i<[calls count];i++) [items addObject:[NSDictionary dictionaryWithObjectsAndKeys:@"function_call_output",@"type",[[calls objectAtIndex:i] objectForKey:@"provider_call_id"],@"call_id",[_previousResults objectAtIndex:i],@"output",nil]];
                [request setObject:items forKey:@"input"]; nativeAttached=YES;
            }
        } else [request setObject:context forKey:@"input"];
    }
    if (_continuationPrepared && [_continuationPrefix isKindOfClass:[NSString class]] && [_continuationCurrent isKindOfClass:[NSString class]] && [_continuationFallback isKindOfClass:[NSString class]]) {
        NSMutableArray *items=[NSMutableArray array]; BOOL valid=YES;
        if ([_protocol isEqual:@"chat"]) [items addObject:[NSDictionary dictionaryWithObjectsAndKeys:@"system",@"role",systemInstruction,@"content",nil]];
        if ([_continuationPrefix length]) [items addObject:[NSDictionary dictionaryWithObjectsAndKeys:@"user",@"role",_continuationPrefix,@"content",nil]];
        /* CC-2: use the exact rewritten groups already measured by selection. */
        for (NSDictionary *group in _continuationTurns) { NSArray *part=[self continuationItemsForTurn:group]; if(part==nil) { valid=NO; break; } [items addObjectsFromArray:part]; }
        if (valid && [_continuationCurrent length]) [items addObject:[NSDictionary dictionaryWithObjectsAndKeys:@"user",@"role",_continuationCurrent,@"content",nil]];
        if (!valid) { [items removeAllObjects]; if ([_protocol isEqual:@"chat"]) [items addObject:[NSDictionary dictionaryWithObjectsAndKeys:@"system",@"role",systemInstruction,@"content",nil]]; [items addObject:[NSDictionary dictionaryWithObjectsAndKeys:@"user",@"role",_continuationFallback,@"content",nil]]; }
        [request setObject:items forKey:([_protocol isEqual:@"chat"] ? @"messages" : @"input")]; nativeAttached=valid && [_continuationTurns count]>0U;
        continuationNativeMode=valid;
        if (valid) sentUpdateItems=([_continuationCurrent length] ? [NSArray arrayWithObject:[NSDictionary dictionaryWithObjectsAndKeys:@"user",@"role",_continuationCurrent,@"content",nil]] : [NSArray array]);
    }
    @try { json=[PCJSON stringify:request]; requestData=[json dataUsingEncoding:NSUTF8StringEncoding]; }
    @catch (NSException *exception) { (void)exception; requestData=nil; }
    if (requestData==nil && (nativeAttached || (continuationNativeMode && _continuationPrepared))) {
        (void)[self setPreviousDecision:nil resultJSONs:nil error:NULL];
        if (_continuationPrepared && _continuationFallback!=nil) {
            continuationNativeMode=NO; sentUpdateItems=nil;
            if ([_protocol isEqual:@"chat"]) [request setObject:[NSArray arrayWithObjects:[NSDictionary dictionaryWithObjectsAndKeys:@"system",@"role",systemInstruction,@"content",nil],[NSDictionary dictionaryWithObjectsAndKeys:@"user",@"role",_continuationFallback,@"content",nil],nil] forKey:@"messages"];
            else [request setObject:_continuationFallback forKey:@"input"];
        } else if ([_protocol isEqual:@"chat"]) {
            NSMutableArray *messages=[request objectForKey:@"messages"];
            [messages removeObjectsInRange:NSMakeRange(2U,[messages count]-2U)];
        } else [request setObject:context forKey:@"input"];
        @try { json=[PCJSON stringify:request]; requestData=[json dataUsingEncoding:NSUTF8StringEncoding]; }
        @catch (NSException *exception) { (void)exception; requestData=nil; }
    }
    if (requestData == nil) { if (error) *error = @"HOST_DEFECT:PROVIDER_REQUEST_NOT_UTF8"; return nil; }
    pc_context_measurement budget=pc_context_measure([requestData length],_contextLimitTokens,_contextLastBytes,_contextLastTokens,_contextLastHistory);
    if (_contextLimitTokens>0U && budget.use_default && !_contextFallbackWarned) { _contextUseDefault=YES; _contextFallbackWarned=YES; if (control!=nil) [control emitActivity:@"Context overhead reaches the selected limit's soft threshold; using Pantheon Default history budgets for this run."]; }
    if (_contextLimitTokens>0U && budget.over_hard) {
        [self appendContextAttempt:[NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithUnsignedInteger:budget.estimated_tokens],@"estimated_input_tokens",[NSNumber numberWithUnsignedInteger:0U],@"provider_input_tokens",[NSNumber numberWithBool:NO],@"provider_input_tokens_available",[NSNumber numberWithUnsignedInteger:[requestData length]],@"request_bytes",@"NOT_SENT_OVER_ESTIMATE",@"outcome",nil]];
        if (error) *error=@"CONTEXT_ESTIMATE_REBASE_REQUIRED"; return nil;
    }
    char requestDigest[PC_SHA256_HEX]; requestDigest[0]='\0';
    if (_contextRefusedDigest!=nil) { pc_sha256_hex([requestData bytes],[requestData length],requestDigest); if ([_contextRefusedDigest isEqual:[NSString stringWithUTF8String:requestDigest]]) { if(error) *error=@"CONTEXT_RETRY_UNCHANGED"; return nil; } }

    NSMutableDictionary *headers=[NSMutableDictionary dictionary]; if (_additionalHeaders!=nil) [headers addEntriesFromDictionary:_additionalHeaders];
    [headers setObject:@"application/json" forKey:@"Content-Type"];
    if([_apiKey length]>0U) [headers setObject:[@"Bearer " stringByAppendingString:_apiKey] forKey:@"Authorization"];
    [_retryCondition lock]; _retryCancelled=(control!=nil && [control gatewayStopRequested]); [_retryCondition unlock];
    for (unsigned int number=1U;number<=3U;number++) {
        NSString *retryAfter=nil; PCHTTPFailure wireFailure=PCHTTPFailureNone; attempt=nil; networkError=nil; responseData=nil; status=0; parseError=nil; transportException=NO;
        [_retryCondition lock]; BOOL cancelled=_retryCancelled || (control!=nil && [control gatewayStopRequested]); [_retryCondition unlock];
        if(cancelled) { if(error)*error=@"PROVIDER_REQUEST_CANCELLED"; return nil; }
        if(![self resourceFenceCurrent]) { if(error)*error=@"HOST_DEFECT:PROVIDER_LINEAGE_FENCE_LOST"; return nil; }
        [_retryCondition lock]; cancelled=_retryCancelled || (control!=nil && [control gatewayStopRequested]); if(!cancelled) { _requestToken=[_ownerToken retain]; _requestInFlight=YES; } [_retryCondition unlock];
        if(cancelled) { if(error)*error=@"PROVIDER_REQUEST_CANCELLED"; return nil; }
        @try {
        if (!_resourceDegraded && ![_ledger beginProviderAttemptForTurn:_turn attemptIdentifier:&attempt pricingKey:_pricingKey model:_model]) {
            NSString *reason=nil; if (![self markResourceObservationUnavailable:&reason]) { if(error)*error=[@"HOST_DEFECT:" stringByAppendingString:(reason?:@"PROVIDER_LINEAGE_FENCE_LOST")]; return nil; }
        }
        if (_captureRequests) {
            if (attempt!=nil) [captureAttempts addObject:attempt];
            if (captureName==nil) {
                NSString *identity=attempt;
                if (identity==nil) {
                    CFUUIDRef uuid=CFUUIDCreate(NULL);
                    if (uuid!=NULL) {
                        identity=[(NSString *)CFUUIDCreateString(NULL,uuid) autorelease];
                        CFRelease(uuid);
                    }
                }
                if (identity!=nil) captureName=[NSString stringWithFormat:@"request-%06u-%@-json",_turn,identity];
            }
            /* The same frozen body serves every transport retry in this invocation. */
            if (!captureAttempted && captureName!=nil) {
                captureAttempted=YES;
                const pc_ln_lease *lease=(const pc_ln_lease *)[_resourceOwner lineageLeaseHandle];
                NSData *captureData=nil;
                @try { captureData=PCCCaptureRecipe(requestData,tools,lease,systemInstruction); }
                @catch (NSException *exception) { (void)exception; captureData=nil; }
                /* Preserve the former full capture when safe deduplication is unavailable. */
                if (captureData==nil) captureData=requestData;
                pc_ln_status captureWrite=pc_ln_write_private_record_new(lease,"conductor",[captureName UTF8String],
                                                                        [captureData bytes],[captureData length]);
                if (captureWrite==PC_LN_OK) captureStatus=@"captured";
                else {
                    /* IO_PUBLISHED means visible with unconfirmed durability. Preserve
                     * that fact even when there is no later provider decision. */
                    const char *reason=pc_ln_status_name(captureWrite);
                    NSString *marker=[[captureName substringToIndex:[captureName length]-5U] stringByAppendingString:@"-capture-failed"];
                    if (!pc_ln_identifier_valid([marker UTF8String]))
                        marker=[[captureName substringToIndex:[captureName length]-5U] stringByAppendingString:@"-failed"];
                    (void)pc_ln_write_private_record_new(lease,"conductor",[marker UTF8String],reason,strlen(reason));
                    NSLog(@"Provider request capture failed for %@ (%s).",captureName,reason);
                    if (control!=nil) [control emitActivity:[NSString stringWithFormat:@"Provider request capture failed for %@.",captureName]];
                }
            }
        }
        /* 13 Dec (owner): in a Development task the first attempt waits at most PCCCodingFirstReplySeconds for the provider,
         * then retries as before; a retry has the usual 300 s, so a slow but working model still answers.  Investigations
         * keep 300 s throughout: a short wait could pause an Investigation while its user is away. */
        @try {
            [PCHTTPClient setCurrentThreadReplyLimitSeconds:((_codingTask && number==1U) ? PCCCodingFirstReplySeconds : 0.0)];
            responseData=[self sendFrozenRequestData:requestData headers:headers status:&status retryAfter:&retryAfter failure:&wireFailure error:&networkError];
        }
        @catch(NSException *ex) { transportException=YES; networkError=[NSString stringWithFormat:@"PROVIDER_TRANSPORT_EXCEPTION (%@)",[ex name]]; }
        @finally { [PCHTTPClient setCurrentThreadReplyLimitSeconds:0.0]; }
        } @finally {
            [_retryCondition lock];
            @try {
                _requestInFlight=NO;
                if ([_protocol isEqual:@"chat"] && _tls) [PCChatCompletionsTransport retireCancelledRequestForOwnerToken:_requestToken];
                else [PCHTTPClient retireCancelledRequestForOwnerToken:_requestToken];
                [_requestToken release]; _requestToken=nil;
            } @finally { [_retryCondition unlock]; }
            [PCHTTPClient setCurrentThreadRequestOwnerToken:nil]; [PCChatCompletionsTransport setCurrentThreadRequestOwnerToken:nil];
        }
        responseTooDeep=(responseData!=nil && status>=200 && status<300 && !transportException &&
                         wireFailure==PCHTTPFailureNone && PCCLiveDepthExceeded(responseData));
        parsed=(responseData!=nil && !responseTooDeep && !(status>=200 && status<300 && wireFailure!=PCHTTPFailureNone) ? [PCJSON parseJSONData:responseData error:&parseError] : nil);
        validatedUsage=([parsed isKindOfClass:[NSDictionary class]] ? PCCLiveValidatedUsage([parsed objectForKey:@"usage"],responseData) : nil);
        id attemptInput=[validatedUsage objectForKey:@"input_tokens"]; if (attemptInput==nil) attemptInput=[validatedUsage objectForKey:@"prompt_tokens"];
        [self appendContextAttempt:[NSMutableDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithUnsignedInteger:budget.estimated_tokens],@"estimated_input_tokens",([attemptInput isKindOfClass:[NSNumber class]] ? attemptInput : [NSNumber numberWithInt:0]),@"provider_input_tokens",[NSNumber numberWithBool:[attemptInput isKindOfClass:[NSNumber class]]],@"provider_input_tokens_available",[NSNumber numberWithUnsignedInteger:[requestData length]],@"request_bytes",[NSNumber numberWithInt:status],@"http_status",@"TRANSPORT_ATTEMPT",@"outcome",nil]];
        if (attempt!=nil && ![_ledger endProviderAttempt:attempt usage:validatedUsage httpStatus:status]) {
            NSString *reason=nil; if(![self markResourceObservationUnavailable:&reason]) { if(error)*error=[@"HOST_DEFECT:" stringByAppendingString:(reason?:@"PROVIDER_LINEAGE_FENCE_LOST")]; return nil; }
        }
        if(![self resourceFenceCurrent]) { if(error)*error=@"HOST_DEFECT:PROVIDER_LINEAGE_FENCE_LOST"; return nil; }
        if(transportException) { if(error)*error=networkError; return nil; }
        if (responseData != nil && status>=200 && status<300 && wireFailure != PCHTTPFailureNone) responseData = nil;
        /* CC-8: a structured context refusal is not a successful decision, even over HTTP 2xx. */
        if ([parsed isKindOfClass:[NSDictionary class]]) {
            id providerError=[parsed objectForKey:@"error"]; id code=([providerError isKindOfClass:[NSDictionary class]] ? [providerError objectForKey:@"code"] : nil);
            id message=([providerError isKindOfClass:[NSDictionary class]] ? [providerError objectForKey:@"message"] : providerError);
            NSString *lower=([message isKindOfClass:[NSString class]] ? [message lowercaseString] : @"");
            BOOL contextMessage=([lower rangeOfString:@"context"].location!=NSNotFound && ([lower rangeOfString:@"exceed"].location!=NSNotFound || [lower rangeOfString:@"too long"].location!=NSNotFound)) || [lower rangeOfString:@"prompt is too long"].location!=NSNotFound;
            if ([code isEqual:@"context_length_exceeded"] || [code isEqual:@"context_window_exceeded"] || [code isEqual:@"max_context_length_exceeded"] || ((status==400 || status==413) && contextMessage)) { [[_contextAttempts lastObject] setObject:@"PROVIDER_CONTEXT_REFUSAL" forKey:@"outcome"]; if (requestDigest[0]=='\0') pc_sha256_hex([requestData bytes],[requestData length],requestDigest); [_contextRefusedDigest release]; _contextRefusedDigest=[[NSString alloc] initWithUTF8String:requestDigest]; if (error) *error=@"CONTEXT_PROVIDER_REBASE_REQUIRED"; return nil; }
        }
        if(responseData!=nil && status>=200 && status<300) break; /* completed response wins the Stop handoff */
        [_retryCondition lock]; cancelled=_retryCancelled || (control!=nil && [control gatewayStopRequested]); [_retryCondition unlock];
        if(cancelled) { if(error)*error=@"PROVIDER_REQUEST_CANCELLED"; return nil; }
        BOOL retry=((status==0 && (wireFailure==PCHTTPFailureResolveTemporary || wireFailure==PCHTTPFailureConnect || wireFailure==PCHTTPFailureTimeout || wireFailure==PCHTTPFailureIO)) || status==408 || status==409 || status==429 || (status>=500 && status<=599));
        if(status==429 && [parsed isKindOfClass:[NSDictionary class]]) {
            id e=[parsed objectForKey:@"error"]; if([e isKindOfClass:[NSDictionary class]]) { NSSet *quota=[NSSet setWithObjects:@"insufficient_quota",@"quota_exceeded",@"billing_hard_limit_reached",nil]; if([quota containsObject:[e objectForKey:@"code"]?:@""] || [quota containsObject:[e objectForKey:@"type"]?:@""]) retry=NO; }
        }
        if(!retry || number==3U) {
            id providerError=([parsed isKindOfClass:[NSDictionary class]] ? [parsed objectForKey:@"error"] : nil);
            NSString *detail=([providerError isKindOfClass:[NSDictionary class]] ? [providerError objectForKey:@"message"] : providerError);
            if(error)*error=[NSString stringWithFormat:@"PROVIDER_HTTP_%d: %@",status,(PCCLiveString(detail) ? detail : (networkError?:@"No successful HTTP response"))];
            return nil;
        }
        unsigned long long seconds=(number==1U?10ULL:20ULL); NSString *trim=([retryAfter isKindOfClass:[NSString class]] ? [retryAfter stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] : nil);
        if([trim length]>0U) { const char *p=[trim UTF8String]; unsigned long long value=0ULL; BOOL valid=(p!=NULL && strlen(p)==[trim lengthOfBytesUsingEncoding:NSUTF8StringEncoding]); for(;valid && *p;p++) { unsigned int digit=(unsigned int)(*p-'0'); if(digit>9U || value>(ULLONG_MAX-digit)/10ULL) valid=NO; else value=value*10ULL+digit; } if(valid) seconds=value; else {
            NSDate *now=[self retryClockNow];
            NSArray *formats=[NSArray arrayWithObjects:@"EEE, dd MMM yyyy HH:mm:ss 'GMT'",@"EEEE, dd-MMM-yy HH:mm:ss 'GMT'",@"EEE MMM  d HH:mm:ss yyyy",@"EEE MMM dd HH:mm:ss yyyy",nil];
            for (NSString *format in formats) {
                NSDateFormatter *formatter=[[[NSDateFormatter alloc] init] autorelease];
                [formatter setLocale:[[[NSLocale alloc] initWithLocaleIdentifier:@"en_US_POSIX"] autorelease]];
                [formatter setTimeZone:[NSTimeZone timeZoneForSecondsFromGMT:0]]; [formatter setLenient:NO]; [formatter setDateFormat:format];
                if ([format hasPrefix:@"EEEE,"]) {
                    NSCalendar *calendar=[[[NSCalendar alloc] initWithCalendarIdentifier:NSGregorianCalendar] autorelease];
                    [calendar setTimeZone:[NSTimeZone timeZoneForSecondsFromGMT:0]];
                    NSDateComponents *years=[[[NSDateComponents alloc] init] autorelease]; [years setYear:-50];
                    [formatter setTwoDigitStartDate:[calendar dateByAddingComponents:years toDate:now options:0]];
                }
                NSDate *date=[formatter dateFromString:trim];
                if (date!=nil && [[formatter stringFromDate:date] isEqual:trim]) { NSTimeInterval delta=[date timeIntervalSinceDate:now]; seconds=(delta<=0 ? 0ULL : (unsigned long long)ceil(delta)); break; }
            }
        } }
        [_retryCondition lock]; cancelled=_retryCancelled || (control!=nil && [control gatewayStopRequested]); if(!cancelled) _retryWaiting=YES; [_retryCondition unlock];
        if(cancelled) { if(error)*error=@"PROVIDER_REQUEST_CANCELLED"; return nil; }
        BOOL waited=NO;
        @try {
            if(control!=nil) [control emitActivity:[NSString stringWithFormat:@"Retrying model request %u of 3 after HTTP %d in %llu seconds.",number+1U,status,seconds]];
            NSTimeInterval delay=(NSTimeInterval)seconds;
            if (delay < (NSTimeInterval)ULLONG_MAX && (unsigned long long)delay < seconds) delay=nextafter(delay,INFINITY);
            waited=[self waitForRetrySeconds:delay];
        } @finally {
            [_retryCondition lock]; _retryWaiting=NO; cancelled=_retryCancelled || (control!=nil && [control gatewayStopRequested]); [_retryCondition unlock];
        }
        if(!waited || cancelled) { if(error)*error=(cancelled ? @"PROVIDER_REQUEST_CANCELLED" : @"HOST_DEFECT:PROVIDER_RETRY_CLOCK_UNAVAILABLE"); return nil; }
    }
    if (!responseTooDeep && ![parsed isKindOfClass:[NSDictionary class]]) {
        if (error) *error = [NSString stringWithFormat:@"PROVIDER_RESPONSE_JSON_INVALID: %@",
                            (parseError != nil ? parseError : @"not an object")];
        return nil;
    }
    decision = (responseTooDeep ? PCCLiveRejectedDecision(nil, @"", @"MODEL_RESPONSE_NESTING_EXCEEDS_LIMIT") : PCCLiveParseDecision(parsed, [_protocol isEqual:@"chat"], YES, error));
    if (decision != nil) {
        [_contextRefusedDigest release]; _contextRefusedDigest=nil;
        NSMutableDictionary *identified = [NSMutableDictionary dictionaryWithDictionary:decision];
        [identified setObject:[self providerIdentity] forKey:@"provider_identity"];
        [identified setObject:(_reasoningEffort ?: @"provider_default") forKey:@"requested_reasoning_effort"];
        if (_continuationPrepared && _continuationFallback!=nil) {
            NSDictionary *branch=[_continuationDelivery objectForKey:(continuationNativeMode ? @"native" : @"portable")];
            NSMutableDictionary *delivery=([branch isKindOfClass:[NSDictionary class]] ? [NSMutableDictionary dictionaryWithDictionary:branch] : [NSMutableDictionary dictionary]);
            [delivery setObject:(continuationNativeMode ? @"native" : @"portable") forKey:@"mode"];
            [delivery setObject:[NSNumber numberWithUnsignedInt:(continuationNativeMode && [_continuationTurns count] ? [[[_continuationTurns objectAtIndex:0] objectForKey:@"turn"] unsignedIntValue] : 0U)] forKey:@"native_first_sent"];
            [delivery setObject:[NSNumber numberWithUnsignedInt:(continuationNativeMode && [_continuationTurns count] ? [[[_continuationTurns lastObject] objectForKey:@"turn"] unsignedIntValue] : 0U)] forKey:@"native_last_sent"];
            if (sentUpdateItems!=nil) [delivery setObject:sentUpdateItems forKey:@"sent_update_items"];
            [identified setObject:delivery forKey:@"_pc_delivery"];
        }
        {
            NSDictionary *usage=validatedUsage; id token=[usage objectForKey:@"input_tokens"]; if (token==nil) token=[usage objectForKey:@"prompt_tokens"];
            unsigned long long reported=([token isKindOfClass:[NSNumber class]] ? [token unsignedLongLongValue] : 0ULL);
            NSUInteger input=(reported>(unsigned long long)((NSUInteger)-1) ? (NSUInteger)-1 : (NSUInteger)reported);
            _contextLastBytes=[requestData length]; _contextLastTokens=input; _contextLastHistory=(continuationNativeMode ? _contextPendingHistory : 0U);
            [[_contextAttempts lastObject] setObject:@"ACCEPTED" forKey:@"outcome"];
            [_contextLastMeasurement release]; _contextLastMeasurement=[[NSDictionary alloc] initWithObjectsAndKeys:[NSNumber numberWithUnsignedInteger:_contextLimitTokens],@"context_limit_tokens",[NSNumber numberWithUnsignedInteger:budget.estimated_tokens],@"estimated_input_tokens",[NSNumber numberWithUnsignedInteger:input],@"provider_input_tokens",[NSNumber numberWithBool:[token isKindOfClass:[NSNumber class]]],@"provider_input_tokens_available",[NSNumber numberWithUnsignedInteger:_contextLastBytes],@"request_bytes",[NSNumber numberWithUnsignedInteger:_contextLastHistory],@"history_bytes",[NSNumber numberWithBool:_contextUseDefault],@"default_history_budget",[NSArray arrayWithArray:_contextAttempts],@"context_attempts",[NSNumber numberWithUnsignedInteger:_contextAttemptsOmitted],@"context_attempts_omitted",nil];
            [_contextAttempts removeAllObjects]; _contextAttemptsOmitted=0U;
            [identified setObject:_contextLastMeasurement forKey:@"_pc_context_measurement"];
        }
        [identified setObject:captureStatus forKey:@"provider_request_capture"];
        if (captureName!=nil) [identified setObject:captureName forKey:@"provider_request_id"];
        if ([captureAttempts count]>0U) [identified setObject:captureAttempts forKey:@"provider_attempt_ids"];
        if ([identified objectForKey:@"technical_rejection"]!=nil) {
            NSString *raw=PCCLiveResponseHex(responseData);
            if (raw==nil) { if (error) *error=@"HOST_DEFECT:PROVIDER_RESPONSE_RETENTION_ENCODING_FAILED"; return nil; }
            [identified setObject:raw forKey:@"native_response_raw_hex"];
        }
        decision = identified;
    }
    return decision;
}

@end
