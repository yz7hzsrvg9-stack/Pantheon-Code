#import "PCBinaryLabConcurrencyManager.h"
#import "PCConcurrencyAnalyzer.h"
#import "PCPPCSemanticAnalyzer.h"
#import "PCTargetABI.h"
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#import <CommonCrypto/CommonDigest.h>
#import "PCRefusalDeclaration.h"        /* G5C16 R3: the one constructor of a declared refusal */
#import "PCBoundedFileRead.h"           /* R2 F-READ: the one failure-classifying bounded reader */

/* G5C16 R3 / RD-6 (amend-provenance §3.2): the CONCURRENCY emitter family; the old untyped helper is deleted (G6). */
static NSDictionary *PCConcModelRefusal(NSString *code, int provenance, int disposition, NSString *message)
{
    return PCRefusalModel(@"CONCURRENCY", code, provenance, disposition, message);
}

static NSDictionary *PCConcHostFault(NSString *code, NSString *invariant, NSDictionary *facts, NSString *message)
{
    return PCRefusalHost(@"CONCURRENCY", code, invariant, facts, message);
}

static NSDictionary *PCConcStage(NSString *stage)
{
    return [NSDictionary dictionaryWithObject:(stage != nil ? stage : @"") forKey:@"stage"];
}

static NSDictionary *PCConcOK(NSString *action, NSDictionary *result)
{
    return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"ok",action,@"action",(result!=nil?result:[NSDictionary dictionary]),@"result",nil];
}

static NSString *PCConcSHA256Data(NSData *data)
{
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    NSMutableString *hex;
    unsigned int i;

    if (![data isKindOfClass:[NSData class]])
        return nil;

    CC_SHA256([data bytes], (CC_LONG)[data length], digest);
    hex = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2U];
    for (i = 0U; i < CC_SHA256_DIGEST_LENGTH; i++)
        [hex appendFormat:@"%02x", digest[i]];
    return hex;
}

/* R2 F-READ: the shared reader.  An over-bound file without truncation sets *resourceLimitHit (the caller reports it as a bounded
 * result); *failure (may be NULL) says why any other read failed, for PCBFRFailureRefusal. */
static NSData *PCConcReadBoundRegularFile(
    NSString *path,
    unsigned long maxBytes,
    BOOL allowTruncation,
    unsigned long long *fileSize,
    BOOL *truncated,
    BOOL *resourceLimitHit,
    pc_bfr_failure *failure)
{
    pc_bfr_failure readFailure = PC_BFR_OK;
    NSData *data = PCBFRReadData(path, 0ULL, 0ULL, (unsigned long long)maxBytes, allowTruncation, fileSize, truncated, &readFailure);
    if (resourceLimitHit != NULL) *resourceLimitHit = (data == nil && readFailure == PC_BFR_OVER_LIMIT && !allowTruncation);
    if (failure != NULL) *failure = readFailure;
    return data;
}

static BOOL PCConcDataContains(NSData *data, const char *needle)
{
    const unsigned char *bytes = (const unsigned char *)[data bytes];
    NSUInteger length = [data length];
    size_t nlen = strlen(needle);
    NSUInteger i;
    if (nlen == 0U || length < nlen) return NO;
    for (i = 0U; i + nlen <= length; i++) if (memcmp(bytes + i, needle, nlen) == 0) return YES;
    return NO;
}

static PCExecutionContext PCConcContextFromString(NSString *value)
{
    NSString *upper = [value uppercaseString];
    if ([upper isEqualToString:@"PRIMARY_INTERRUPT_CONTEXT"]) return PC_CONTEXT_PRIMARY_INTERRUPT;
    if ([upper isEqualToString:@"WORK_LOOP_SERIALIZED_CONTEXT"]) return PC_CONTEXT_WORK_LOOP;
    if ([upper isEqualToString:@"COMMAND_GATE_CONTEXT"]) return PC_CONTEXT_COMMAND_GATE;
    if ([upper isEqualToString:@"CLIENT_THREAD_CONTEXT"]) return PC_CONTEXT_CLIENT;
    if ([upper isEqualToString:@"POWER_LIFECYCLE_CONTEXT"]) return PC_CONTEXT_POWER;
    if ([upper isEqualToString:@"TERMINATION_CONTEXT"]) return PC_CONTEXT_TERMINATION;
    return PC_CONTEXT_UNKNOWN;
}

static PCLockKind PCConcLockKindFromString(NSString *value)
{
    NSString *upper = [value uppercaseString];
    if ([upper isEqualToString:@"SLEEPABLE"] || [upper isEqualToString:@"IOLOCK"]) return PC_LOCK_SLEEPABLE;
    if ([upper isEqualToString:@"SPIN"] || [upper isEqualToString:@"IOSIMPLELOCK"]) return PC_LOCK_SPIN;
    if ([upper isEqualToString:@"RECURSIVE"] || [upper isEqualToString:@"IORECURSIVELOCK"]) return PC_LOCK_RECURSIVE;
    if ([upper isEqualToString:@"RW"] || [upper isEqualToString:@"IORWLOCK"]) return PC_LOCK_RW;
    if ([upper isEqualToString:@"COMMAND_GATE"] || [upper isEqualToString:@"IOCOMMANDGATE"]) return PC_LOCK_COMMAND_GATE;
    return PC_LOCK_UNKNOWN;
}

static PCLockAction PCConcLockActionFromString(NSString *value)
{
    NSString *upper = [value uppercaseString];
    if ([upper isEqualToString:@"ACQUIRE"]) return PC_LOCK_ACQUIRE;
    if ([upper isEqualToString:@"RELEASE"]) return PC_LOCK_RELEASE;
    if ([upper isEqualToString:@"CALLBACK"]) return PC_LOCK_CALLBACK;
    if ([upper isEqualToString:@"WAIT"]) return PC_LOCK_WAIT;
    if ([upper isEqualToString:@"WAKE"]) return PC_LOCK_WAKE;
    return (PCLockAction)0;
}

static PCOrderingStage PCConcOrderingStageFromString(NSString *value)
{
    NSString *upper = [value uppercaseString];
    if ([upper isEqualToString:@"PREPARE"] || [upper isEqualToString:@"PREPARE_DESCRIPTOR"]) return PC_ORDER_PREPARE;
    if ([upper isEqualToString:@"PUBLISH"] || [upper isEqualToString:@"PUBLISH_STATE"]) return PC_ORDER_PUBLISH;
    if ([upper isEqualToString:@"CACHE_FLUSH"] || [upper isEqualToString:@"CACHE_COHERENCY_OPERATION"]) return PC_ORDER_CACHE_FLUSH;
    if ([upper isEqualToString:@"SYNC"] || [upper isEqualToString:@"FULL_MEMORY_BARRIER"]) return PC_ORDER_FULL_BARRIER;
    if ([upper isEqualToString:@"LWSYNC"] || [upper isEqualToString:@"LIGHTWEIGHT_MEMORY_BARRIER"]) return PC_ORDER_LIGHT_BARRIER;
    if ([upper isEqualToString:@"EIEIO"] || [upper isEqualToString:@"IO_BARRIER"]) return PC_ORDER_IO_BARRIER;
    if ([upper isEqualToString:@"MMIO"] || [upper isEqualToString:@"PROGRAM_MMIO"]) return PC_ORDER_MMIO_NOTIFY;
    if ([upper isEqualToString:@"TRANSFER_OWNERSHIP"]) return PC_ORDER_TRANSFER_OWNERSHIP;
    if ([upper isEqualToString:@"INTERRUPT"]) return PC_ORDER_INTERRUPT;
    if ([upper isEqualToString:@"ACKNOWLEDGE"]) return PC_ORDER_ACKNOWLEDGE;
    if ([upper isEqualToString:@"COMPLETE"]) return PC_ORDER_COMPLETE;
    if ([upper isEqualToString:@"DMA_SYNC"] || [upper isEqualToString:@"DMA_SYNC_OR_UNMAP"]) return PC_ORDER_DMA_SYNC;
    if ([upper isEqualToString:@"REUSE"]) return PC_ORDER_REUSE;
    return PC_ORDER_UNKNOWN;
}

static PCModelAction PCConcModelActionFromString(NSString *value)
{
    NSString *upper = [value uppercaseString];
    if ([upper isEqualToString:@"PUBLISH"]) return PC_MODEL_PUBLISH;
    if ([upper isEqualToString:@"NOTIFY_MMIO"]) return PC_MODEL_NOTIFY_MMIO;
    if ([upper isEqualToString:@"COMPLETE"]) return PC_MODEL_COMPLETE;
    if ([upper isEqualToString:@"RELEASE_RESOURCE"]) return PC_MODEL_RELEASE_RESOURCE;
    if ([upper isEqualToString:@"USE_RESOURCE"]) return PC_MODEL_USE_RESOURCE;
    return PC_MODEL_NOP;
}

/* VOCABULARY_FAIL_CLOSED: an unrecognised token must never be
 * coerced to a neutral value (0 / NOP / UNKNOWN), because two different
 * unrecognised tokens then compare equal and a misspelt action disappears. */
static NSString *PCConcUpperToken(id value)
{
    return ([value isKindOfClass:[NSString class]] ? [(NSString *)value uppercaseString] : nil);
}

static BOOL PCConcExplicitUnknown(NSString *upper)
{
    return ([upper isEqualToString:@"UNKNOWN"] || [upper isEqualToString:@"UNKNOWN_CONTEXT"] || [upper isEqualToString:@"UNKNOWN_LOCK_KIND"]);
}

@implementation PCBinaryLabConcurrencyManager

- (id)initWithWorkspaceRoot:(NSString *)workspaceRoot
{
    self = [super init];
    if (self) _workspaceRoot = [[workspaceRoot stringByStandardizingPath] copy];
    return self;
}

- (void)dealloc
{
    [_workspaceRoot release];
    [super dealloc];
}

- (NSDictionary *)analyzeConcurrencyTopologyAtAbsolutePath:(NSString *)absolutePath maxBytes:(unsigned long)maxBytes
{
    NSString *path;
    NSData *data;
    NSString *specimenHash;
    unsigned long long fileSize = 0ULL;
    BOOL truncated = NO;
    BOOL resourceLimitHit = NO;
    pc_bfr_failure readFailure = PC_BFR_OK;
    NSMutableArray *primitives = [NSMutableArray array];
    NSMutableArray *contexts = [NSMutableArray array];
    unsigned int barrierCandidates = 0U;
    NSUInteger i;
    if (![absolutePath isKindOfClass:[NSString class]] ||
        [absolutePath length] == 0U ||
        ![absolutePath isAbsolutePath])
        return PCConcModelRefusal(@"CONCURRENCY_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"absolute_path is required.");
    path = [absolutePath stringByStandardizingPath];
    if (maxBytes == 0UL) maxBytes = 64UL * 1024UL * 1024UL;
    data = PCConcReadBoundRegularFile(path, maxBytes, NO, &fileSize,
        &truncated, &resourceLimitHit, &readFailure);
    if (data == nil && resourceLimitHit)
        return PCConcOK(@"binary_lab_analyze_concurrency_topology",
            [NSDictionary dictionaryWithObjectsAndKeys:path,@"path",
                [NSNumber numberWithBool:NO],@"complete",
                [NSNumber numberWithBool:YES],@"truncated",
                @"RESOURCE_LIMIT_FILE_TOO_LARGE",@"resourceLimitHit",nil]);
    if (data == nil)   /* R2 F-READ: missing/not regular/unreadable is the model's; changed or failed I/O is ENVIRONMENT; exhaustion is HOST */
        return PCBFRFailureRefusal(@"CONCURRENCY", @"CONCURRENCY_ARGUMENT_INVALID", PC_DISP_MODEL_OBLIGATION, @"CONCURRENCY_HOST_OPERATION_FAILED",
            readFailure, path, @"Concurrency topology requires a stable regular binary/evidence file.");
    specimenHash = PCConcSHA256Data(data);
    if ([specimenHash length] == 0U)
        return PCConcHostFault(@"CONCURRENCY_HOST_OPERATION_FAILED", @"CONCURRENCY_TOPOLOGY_EVIDENCE_BYTES_COMPUTABLE", PCConcStage(@"analyzeConcurrencyTopologyAtAbsolutePath"), @"Could not bind concurrency topology evidence bytes.");

#define PC_ADD_PRIMITIVE(cname, objcname) if (PCConcDataContains(data, cname)) [primitives addObject:objcname]
    PC_ADD_PRIMITIVE("IOLock", @"IOLock:SLEEPABLE_LOCK");
    PC_ADD_PRIMITIVE("IORecursiveLock", @"IORecursiveLock:RECURSIVE_LOCK");
    PC_ADD_PRIMITIVE("IORWLock", @"IORWLock:RW_LOCK");
    PC_ADD_PRIMITIVE("IOSimpleLock", @"IOSimpleLock:SPIN_LOCK");
    PC_ADD_PRIMITIVE("IOWorkLoop", @"IOWorkLoop:SERIALIZATION_PRIMITIVE");
    PC_ADD_PRIMITIVE("IOCommandGate", @"IOCommandGate:SERIALIZATION_PRIMITIVE");
    PC_ADD_PRIMITIVE("IOInterruptEventSource", @"IOInterruptEventSource:DEFERRED_INTERRUPT_SOURCE");
    PC_ADD_PRIMITIVE("IOFilterInterruptEventSource", @"IOFilterInterruptEventSource:PRIMARY_INTERRUPT_FILTER");
    PC_ADD_PRIMITIVE("IOTimerEventSource", @"IOTimerEventSource:DEFERRED_TIMER_SOURCE");
    PC_ADD_PRIMITIVE("willTerminate", @"IOService::willTerminate:LIFECYCLE");
    PC_ADD_PRIMITIVE("didTerminate", @"IOService::didTerminate:LIFECYCLE");
    PC_ADD_PRIMITIVE("setPowerState", @"IOService::setPowerState:POWER_LIFECYCLE");
    PC_ADD_PRIMITIVE("powerStateDidChangeTo", @"IOService::powerStateDidChangeTo:POWER_LIFECYCLE");
    PC_ADD_PRIMITIVE("clientOpen", @"clientOpen:ARBITRATION");
    PC_ADD_PRIMITIVE("clientClose", @"clientClose:ARBITRATION");
#undef PC_ADD_PRIMITIVE

    if (PCConcDataContains(data, "IOFilterInterruptEventSource")) [contexts addObject:@"PRIMARY_INTERRUPT_CONTEXT"];
    if (PCConcDataContains(data, "IOWorkLoop") || PCConcDataContains(data, "IOInterruptEventSource")) [contexts addObject:@"WORK_LOOP_SERIALIZED_CONTEXT"];
    if (PCConcDataContains(data, "IOCommandGate")) [contexts addObject:@"COMMAND_GATE_CONTEXT"];
    if (PCConcDataContains(data, "clientOpen") || PCConcDataContains(data, "clientClose")) [contexts addObject:@"CLIENT_THREAD_CONTEXT"];
    if (PCConcDataContains(data, "setPowerState") || PCConcDataContains(data, "powerStateDidChangeTo")) [contexts addObject:@"POWER_LIFECYCLE_CONTEXT"];
    if (PCConcDataContains(data, "willTerminate") || PCConcDataContains(data, "didTerminate")) [contexts addObject:@"TERMINATION_CONTEXT"];
    if ([contexts count] == 0U) [contexts addObject:@"UNKNOWN_CONTEXT"];

    /* Ordering opcodes are only candidates until attributed to executable text. */
    {
        const unsigned char *bytes = (const unsigned char *)[data bytes];
        for (i = 0U; i + 4U <= [data length]; i += 4U) {
            PCPPCInstruction w = PCTargetReadBE32(bytes + i);
            PCPPCInstructionInfo info = PCPPCClassifyInstruction(w, PC_PPC_CPU_GENERIC);
            if (info.isOrderingSensitive) barrierCandidates++;
        }
    }
    return PCConcOK(@"binary_lab_analyze_concurrency_topology",
        [NSDictionary dictionaryWithObjectsAndKeys:path,@"path",specimenHash,@"specimenSHA256",
            [NSNumber numberWithUnsignedLongLong:fileSize],@"specimenSize",
            primitives,@"evidencedPrimitiveCandidates",contexts,@"executionContextCandidates",
            [NSNumber numberWithUnsignedInt:barrierCandidates],@"unscopedPPCOrderingOpcodeCandidates",
            @"BINARY_STRING_AND_UNSCOPED_WORD_DISCOVERY_ONLY_UNTIL_ATTRIBUTED",@"attributionBoundary",
            @"SEMANTIC_CORRESPONDENCE_DOES_NOT_ESTABLISH_CONCURRENCY_CORRESPONDENCE",@"invariant",
            [NSNumber numberWithBool:YES],@"complete",[NSNumber numberWithBool:NO],@"truncated",nil]);
}

- (NSDictionary *)analyzeLockOrderEvents:(NSArray *)events
{
    PCConcurrencyLockEvent *buffer;
    unsigned int count, i;
    PCConcurrencyLockAnalysis result;
    count = (unsigned int)[events count];
    if (count > 100000U) return PCRefusalEnvironment(@"CONCURRENCY", @"CONCURRENCY_CAPACITY_REACHED", PC_DISP_CAPABILITY_ADMISSIBILITY, @"Pantheon can analyze at most 100,000 lock-order events at once.", nil);
    buffer = (PCConcurrencyLockEvent *)calloc((count > 0U ? count : 1U), sizeof(PCConcurrencyLockEvent));
    if (buffer == NULL) return PCConcHostFault(@"CONCURRENCY_HOST_OPERATION_FAILED", @"HOST_MEMORY_AVAILABLE", PCConcStage(@"analyzeLockOrderEvents"), @"Could not allocate lock-order buffer.");
    for (i = 0U; i < count; i++) {
        NSDictionary *e = [events objectAtIndex:i];
        NSString *action, *kind, *context;
        if (![e isKindOfClass:[NSDictionary class]] ||
            ![[e objectForKey:@"context_id"] isKindOfClass:[NSNumber class]] ||
            ![[e objectForKey:@"lock_id"] isKindOfClass:[NSNumber class]]) {
            free(buffer);
            return PCConcModelRefusal(@"LOCK_EVENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, [NSString stringWithFormat:@"events[%u] requires numeric context_id and lock_id.", i]);
        }
        action = PCConcUpperToken([e objectForKey:@"action"]);
        kind = PCConcUpperToken([e objectForKey:@"lock_kind"]);
        context = PCConcUpperToken([e objectForKey:@"execution_context"]);
        buffer[i].contextIdentifier = [[e objectForKey:@"context_id"] unsignedIntValue];
        buffer[i].lockIdentifier = [[e objectForKey:@"lock_id"] unsignedIntValue];
        buffer[i].action = PCConcLockActionFromString(action);
        buffer[i].lockKind = PCConcLockKindFromString(kind);
        buffer[i].executionContext = PCConcContextFromString(context);
        if (action == nil || buffer[i].action == (PCLockAction)0 ||
            ([e objectForKey:@"lock_kind"] != nil && (kind == nil || (buffer[i].lockKind == PC_LOCK_UNKNOWN && !PCConcExplicitUnknown(kind)))) ||
            ([e objectForKey:@"execution_context"] != nil && (context == nil || (buffer[i].executionContext == PC_CONTEXT_UNKNOWN && !PCConcExplicitUnknown(context))))) {
            free(buffer);
            return PCConcModelRefusal(@"LOCK_EVENT_VOCABULARY_UNRECOGNISED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, [NSString stringWithFormat:@"events[%u] action/lock_kind/execution_context is not in the retained vocabulary (ACQUIRE, RELEASE, CALLBACK, WAIT, WAKE; SLEEPABLE/IOLOCK, SPIN/IOSIMPLELOCK, RECURSIVE/IORECURSIVELOCK, RW/IORWLOCK, COMMAND_GATE/IOCOMMANDGATE, UNKNOWN; *_CONTEXT names).", i]);
        }
    }
    result = PCConcurrencyAnalyzeLockOrder(buffer, count);
    free(buffer);
    return PCConcOK(@"binary_lab_analyze_lock_order",
        [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithUnsignedInt:result.lockCount],@"lockCount",[NSNumber numberWithUnsignedInt:result.acquisitionEdgeCount],@"acquisitionEdgeCount",[NSNumber numberWithBool:result.deadlockCycleDetected],@"possibleDeadlockCycle",[NSNumber numberWithBool:result.callbackWhileHoldingLock],@"callbackWhileHoldingLock",[NSNumber numberWithBool:result.interruptBlockingHazard],@"interruptContextBlockingHazard",[NSNumber numberWithBool:result.nonRecursiveReacquireHazard],@"nonRecursiveReacquireHazard",[NSNumber numberWithUnsignedInt:result.unmatchedReleaseCount],@"unmatchedReleaseCount",[NSNumber numberWithBool:result.complete],@"complete",[NSNumber numberWithUnsignedInt:result.unsupportedCount],@"unsupportedCount",[NSNumber numberWithUnsignedInt:result.lockKindConflictCount],@"lockKindConflictCount",nil]);
}

- (NSDictionary *)captureConcurrencyTraceAtAbsolutePath:(NSString *)absolutePath maxBytes:(unsigned long)maxBytes
{
    NSString *path;
    unsigned long long length = 0ULL;
    NSData *data;
    NSString *traceHash;
    NSString *text;
    NSArray *lines;
    BOOL dropped = NO;
    BOOL truncated = NO;
    BOOL resourceLimitHit = NO;
    pc_bfr_failure readFailure = PC_BFR_OK;
    if (![absolutePath isKindOfClass:[NSString class]] ||
        [absolutePath length] == 0U ||
        ![absolutePath isAbsolutePath])
        return PCConcModelRefusal(@"CONCURRENCY_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"absolute_path is required.");
    path = [absolutePath stringByStandardizingPath];
    if (maxBytes == 0UL || maxBytes > 32UL*1024UL*1024UL) maxBytes = 8UL*1024UL*1024UL;
    data = PCConcReadBoundRegularFile(path, maxBytes, YES, &length,
        &truncated, &resourceLimitHit, &readFailure);
    if (data == nil)   /* R2 F-READ */
        return PCBFRFailureRefusal(@"CONCURRENCY", @"CONCURRENCY_ARGUMENT_INVALID", PC_DISP_MODEL_OBLIGATION, @"CONCURRENCY_HOST_OPERATION_FAILED",
            readFailure, path, @"Concurrency trace path is not a stable regular readable file.");
    traceHash = PCConcSHA256Data(data);
    if ([traceHash length] == 0U)
        return PCConcHostFault(@"CONCURRENCY_HOST_OPERATION_FAILED", @"CAPTURED_CONCURRENCY_TRACE_BYTES_COMPUTABLE", PCConcStage(@"captureConcurrencyTraceAtAbsolutePath"), @"Could not bind captured concurrency trace bytes.");
    text = [[[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] autorelease];
    if (text == nil) text = [[[NSString alloc] initWithData:data encoding:NSMacOSRomanStringEncoding] autorelease];
    if (text == nil) text = @"";
    lines = [text componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]];
    {
        NSMutableArray *events=[NSMutableArray array];
        NSEnumerator *e=[lines objectEnumerator]; NSString *line=nil;
        while((line=[e nextObject])!=nil) if([line length]>0U) [events addObject:line];
        lines=events;
    }
    if ([text rangeOfString:@"DROPPED" options:NSCaseInsensitiveSearch].location != NSNotFound || [text rangeOfString:@"LOST" options:NSCaseInsensitiveSearch].location != NSNotFound) dropped = YES;
    return PCConcOK(@"binary_lab_capture_concurrency_trace",
        [NSDictionary dictionaryWithObjectsAndKeys:path,@"path",traceHash,@"capturedTraceSHA256",
            [NSNumber numberWithUnsignedLongLong:length],@"sourceSize",
            [NSNumber numberWithUnsignedInteger:[data length]],@"capturedBytes",
            lines,@"orderedEvents",[NSNumber numberWithUnsignedInt:[lines count]],@"eventCount",
            @"OBSERVED_ORDERED_ONLY",@"defaultOrderingAuthority",
            @"PROVED_ORDERED_BY_LOCK requires independent lock evidence",@"lockProofRule",
            @"PROVED_SERIALIZED_BY_COMMAND_GATE requires independent command-gate evidence",@"commandGateProofRule",
            @"POTENTIAL_RACE",@"unresolvedRaceVocabulary",
            @"CONFLICTING_UNORDERED_ACCESS",@"conflictVocabulary",
            [NSNumber numberWithBool:(!dropped && !truncated)],@"complete",
            [NSNumber numberWithBool:(dropped || truncated)],@"truncated",
            (dropped?@"TRACE_LOSS_PREVENTS_ABSENCE_CLAIM":(truncated?@"TRACE_TRUNCATED_AT_RESOURCE_BOUND":@"NO_OBSERVED_TRACE_LOSS")),@"lossRule",nil]);
}

- (NSDictionary *)analyzeMMIODMAOrderingWorking:(NSArray *)working failing:(NSArray *)failing
{
    PCOrderingStage *w, *f;
    unsigned int wc, fc, i;
    PCOrderingComparison result;
    wc = (unsigned int)[working count]; fc = (unsigned int)[failing count];
    if (wc > 1024U || fc > 1024U) return PCRefusalEnvironment(@"CONCURRENCY", @"CONCURRENCY_CAPACITY_REACHED", PC_DISP_CAPABILITY_ADMISSIBILITY, @"Pantheon can compare at most 1,024 MMIO/DMA ordering stages in each sequence.", nil);
    w = (PCOrderingStage *)calloc((wc?wc:1U),sizeof(PCOrderingStage));
    f = (PCOrderingStage *)calloc((fc?fc:1U),sizeof(PCOrderingStage));
    if (w == NULL || f == NULL) { free(w); free(f); return PCConcHostFault(@"CONCURRENCY_HOST_OPERATION_FAILED", @"HOST_MEMORY_AVAILABLE", PCConcStage(@"analyzeMMIODMAOrderingWorking"), @"Could not allocate ordering buffers."); }
    for (i=0U;i<wc+fc;i++) {
        BOOL isWorking=(i<wc);
        unsigned int index=(isWorking?i:i-wc);
        NSString *token=PCConcUpperToken([(isWorking?working:failing) objectAtIndex:index]);
        PCOrderingStage stage=(token!=nil?PCConcOrderingStageFromString(token):PC_ORDER_UNKNOWN);
        if (stage==PC_ORDER_UNKNOWN) {
            free(w); free(f);
            return PCConcModelRefusal(@"ORDERING_STAGE_VOCABULARY_UNRECOGNISED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, [NSString stringWithFormat:@"%@[%u] is not a retained ordering stage; unrecognised stages cannot be compared.", (isWorking?@"working":@"failing"), index]);
        }
        if (isWorking) w[index]=stage; else f[index]=stage;
    }
    result = PCConcurrencyCompareOrdering(w,wc,f,fc); free(w); free(f);
    return PCConcOK(@"binary_lab_analyze_mmio_dma_ordering",
        [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithUnsignedInt:result.firstDivergence],@"firstDivergence",[NSNumber numberWithBool:result.criticalDifference],@"criticalDifference",(result.criticalDifference?@"MEMORY_OR_HARDWARE_ORDERING_DIFFERENT":@"ORDERING_SEQUENCE_EQUIVALENT_WITHIN_RETAINED_MODEL"),@"classification",@"COMPARATIVE_WORKING_VS_FAILING_NO_UNIVERSAL_SEQUENCE_ASSUMED",@"authorityBoundary",[NSNumber numberWithBool:result.complete],@"complete",nil]);
}

- (NSDictionary *)modelCheckInterleavingsThreadOne:(NSArray *)threadOne threadTwo:(NSArray *)threadTwo maxInterleavings:(unsigned int)maxInterleavings
{
    PCModelAction *one,*two;
    unsigned int oneCount,twoCount,i;
    PCModelCheckResult result;
    oneCount=(unsigned int)[threadOne count]; twoCount=(unsigned int)[threadTwo count];
    if (oneCount>16U || twoCount>16U) return PCRefusalEnvironment(@"CONCURRENCY", @"CONCURRENCY_CAPACITY_REACHED", PC_DISP_CAPABILITY_ADMISSIBILITY, @"Pantheon can model at most 16 actions in each thread.", nil);
    if (maxInterleavings==0U || maxInterleavings>100000U) maxInterleavings=10000U;
    one=(PCModelAction *)calloc((oneCount?oneCount:1U),sizeof(PCModelAction)); two=(PCModelAction *)calloc((twoCount?twoCount:1U),sizeof(PCModelAction));
    if(one==NULL||two==NULL){free(one);free(two);return PCConcHostFault(@"CONCURRENCY_HOST_OPERATION_FAILED", @"HOST_MEMORY_AVAILABLE", PCConcStage(@"modelCheckInterleavingsThreadOne"), @"Could not allocate model buffers.");}
    for(i=0U;i<oneCount+twoCount;i++){
        BOOL first=(i<oneCount);
        unsigned int index=(first?i:i-oneCount);
        NSString *token=PCConcUpperToken([(first?threadOne:threadTwo) objectAtIndex:index]);
        PCModelAction action=(token!=nil?PCConcModelActionFromString(token):PC_MODEL_NOP);
        if(token==nil||(action==PC_MODEL_NOP&&![token isEqualToString:@"NOP"])){
            free(one);free(two);
            return PCConcModelRefusal(@"MODEL_ACTION_VOCABULARY_UNRECOGNISED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, [NSString stringWithFormat:@"%@[%u] is not PUBLISH, NOTIFY_MMIO, COMPLETE, RELEASE_RESOURCE, USE_RESOURCE or NOP.",(first?@"thread_one":@"thread_two"),index]);
        }
        if(first) one[index]=action; else two[index]=action;
    }
    result=PCConcurrencyModelCheckInterleavings(one,oneCount,two,twoCount,maxInterleavings); free(one);free(two);
    return PCConcOK(@"binary_lab_model_check_interleavings",
        [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithUnsignedInt:result.exploredInterleavings],@"exploredInterleavings",[NSNumber numberWithUnsignedInt:result.explorationBound],@"explorationBound",[NSNumber numberWithBool:result.truncated],@"truncated",[NSNumber numberWithBool:result.violationFound],@"violationFound",[NSNumber numberWithBool:result.notifyBeforePublishViolation],@"notifyBeforePublishViolation",[NSNumber numberWithBool:result.doubleCompletionViolation],@"doubleCompletionViolation",[NSNumber numberWithBool:result.useAfterReleaseViolation],@"useAfterReleaseViolation",[NSNumber numberWithBool:result.incompleteRequestViolation],@"incompleteRequestViolation",@"PASS_MEANS_NO_VIOLATION_IN_RETAINED_ABSTRACT_MODEL_WITHIN_BOUNDS",@"epistemicBoundary",[NSNumber numberWithBool:!result.truncated],@"complete",nil]);
}

@end
