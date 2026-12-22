/*
 * PCConductorGateway.m -- see PCConductorGateway.h.  UNVERIFIED Objective-C (syntax-checked against a mock Foundation only).
 * Ported from Rev6.5 Agent/PCAgentSession.m; each ported method names its source.  Where a helper lived in retiring code,
 * only its legitimate, non-management logic was copied here (marked "COPIED").
 */
#import "PCConductorGateway.h"
#import "../Application/PCPreferencesWindowController.h"
#import "../Tools/PCToolExecutor.h"
@interface PCToolExecutor (PCCommandReplayCustody)
- (BOOL)commandOwnerCustodySettled;
@end
#import "../Tools/PCPolicyEngine.h"
#import "../Tools/PCCapabilityDefinitions.h"
#import "../Tools/PCCapabilityRegistry.h"
#import "../Tools/PCRefusalDeclaration.h"
#import "../Stage16/PCTransactionAdapter.h"
@interface PCTransactionAdapter (PCCommandReplayProof)
+ (BOOL)commandPrelaunchRefusalProofValid:(NSDictionary *)source;
@end
#import "../Stage16/PCLineageOwner.h"
#import "../BinaryLab/PCBinaryLabManager.h"
#include "../BinaryLab/PCBinaryLabMutationSemantics.h"
#import "../JSON/PCJSON.h"
#include "../Stage16/PCTransactionCore.h"
#include "../Stage16/PCMutationJournal.h"
#include "../Tools/PCCapabilityAuthority.h"
#include "../Agent/PCSourceTreeFingerprint.h"
#include <CommonCrypto/CommonDigest.h>
#include <string.h>
#include <pthread.h>

/* Private synchronous owner proof; legacy route implementations remain valid. */
@interface NSObject (PCGWNotebookOwnerProof)
- (NSDictionary *)gatewayExecuteNotebookToolNamed:(NSString *)name arguments:(NSDictionary *)arguments turn:(unsigned int)turn defect:(NSString **)defect notebookOnlyUncertain:(BOOL *)notebookOnlyUncertain;
- (NSDictionary *)gatewayExecuteNotebookToolNamed:(NSString *)name arguments:(NSDictionary *)arguments turn:(unsigned int)turn defect:(NSString **)defect notebookOnlyUncertain:(BOOL *)notebookOnlyUncertain notebookScopePaths:(NSArray **)notebookScopePaths;
@end

/* ---------------------------------------------------------------------------------------------------- declared refusals
 * The Session's families (PCSessionModelRefusal etc.).  Emitter token "SESSION" is vocabulary known to the C02 adapter
 * (PCTransactionAdapter.m PCTXKnownEmitter) and to the registry rows; savepoint 2.3 keeps it for gateway refusals. */
static NSDictionary *PCGWModelRefusal(NSString *code, int provenance, int disposition, NSString *message)
{
    return PCRefusalModel(@"SESSION", code, provenance, disposition, message);
}
static NSDictionary *PCGWEnvironmentRefusal(NSString *code, int disposition, NSString *message, NSDictionary *facts)
{
    return PCRefusalEnvironment(@"SESSION", code, disposition, message, facts);
}
static NSDictionary *PCGWHostFaultUnknown(NSString *code, NSString *invariant, NSDictionary *facts, NSString *message)
{
    return PCRefusalHostWithMutation(@"SESSION", code, invariant, facts, PC_MUT_UNKNOWN, nil, message);
}

static BOOL PCGWUnsettledOwnerException(NSDictionary *result)
{
    id nested;
    if (![result isKindOfClass:[NSDictionary class]]) return NO;
    nested=[result objectForKey:@"kernel_result"];
    BOOL exception=([[result objectForKey:@"code"] isEqual:@"CAPABILITY_EXECUTION_EXCEPTION"] ||
        ([nested isKindOfClass:[NSDictionary class]] && [[nested objectForKey:@"code"] isEqual:@"CAPABILITY_EXECUTION_EXCEPTION"]));
    return exception && ([[result objectForKey:@"mutation"] isEqual:@"UNKNOWN"] ||
        ([nested isKindOfClass:[NSDictionary class]] && [[nested objectForKey:@"mutation"] isEqual:@"UNKNOWN"]));
}
/* Session: PCGatewayPolicyRefusal (amend-contract 10.4 rule 5): MODEL_CHOICE, CAPABILITY_ADMISSIBILITY_DENIAL, policy_code. */
static NSDictionary *PCGWPolicyRefusal(NSString *code, NSString *text)
{
    return PCRefusalWithExtras(PCGWModelRefusal(code, PC_PROV_MODEL_CHOICE, PC_DISP_CAPABILITY_ADMISSIBILITY, text),
                               [NSDictionary dictionaryWithObject:code forKey:@"policy_code"]);
}

/* COPIED (non-management): Session PCStableSHA256HexForObject. */
static NSString *PCGWStableSHA256Hex(id object)
{
    NSString *serialized = [PCJSON stringify:(object != nil ? object : [NSDictionary dictionary])];
    NSData *data = [serialized dataUsingEncoding:NSUTF8StringEncoding];
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    NSMutableString *hex = [NSMutableString string];
    unsigned int i;
    CC_SHA256([data bytes], (CC_LONG)[data length], digest);
    for (i = 0U; i < CC_SHA256_DIGEST_LENGTH; i++) [hex appendFormat:@"%02x", digest[i]];
    return hex;
}

/* amend-contract 1.6: {"$unparsed_arguments": <16-hex fingerprint of the raw text>}.  The Session used
 * PCLivenessArgumentFingerprint (retiring PCLivenessCore).  Only the identity is needed: this is the first 16 hex digits of
 * the SHA-256 of the raw text (a different, but equally stable and collision-resistant, 64-bit identity; C02 treats it as an
 * opaque string). */
static NSString *PCGWUnparsedFingerprint(id raw)
{
    NSString *text = ([raw isKindOfClass:[NSString class]] ? (NSString *)raw : (raw != nil ? [PCJSON stringify:raw] : @""));
    NSData *data = [(text != nil ? text : @"") dataUsingEncoding:NSUTF8StringEncoding];
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    NSMutableString *hex = [NSMutableString string];
    unsigned int i;
    CC_SHA256([data bytes], (CC_LONG)[data length], digest);
    for (i = 0U; i < 8U; i++) [hex appendFormat:@"%02x", digest[i]];
    return hex;
}

/* A local read refusal must come from an actual dispatched owner, survive C02 unchanged,
 * and carry no unresolved effect. Final operation settlement still overrides this result. */
static BOOL PCGWLocalHostRefusal(NSDictionary *original, NSDictionary *crossed, NSDictionary *context,
                                  NSString *tool, PCConductorGatewayOutcome *outcome, PCLineageOwner *owner)
{
    const PCCanonicalCapabilityAuthorityRow *row;
    const pc_ln_lease *lease;
    NSDictionary *source, *commit;
    id token, value;
    unsigned long before, after, depth;
    BOOL valid=YES, notebookRoute=NO; int mutation; NSString *rolledPath=nil;
    NSArray *ownerPaths=[context objectForKey:@"notebook_owner_scope_paths"];
    if (![tool isKindOfClass:[NSString class]] || ![original isKindOfClass:[NSDictionary class]] ||
        ![crossed isKindOfClass:[NSDictionary class]] || ![context isKindOfClass:[NSDictionary class]] ||
        [outcome hostDefect]!=nil || ![outcome evidenceRetained]) return NO;
    row=PCCanonicalCapabilityAuthorityLookup([tool UTF8String]);
    if (row==NULL) return NO;
    if (PCCanonicalCapabilityRouteIs([tool UTF8String],PCCAP_ROUTE_CONDUCTOR_NOTEBOOK)) {
        notebookRoute=YES;
    } else if (PCCanonicalCapabilityRouteIs([tool UTF8String],PCCAP_ROUTE_CONDUCTOR_RETAINED_RESULT)) {
        if (![[crossed objectForKey:@"code"] isEqual:@"TOOL_RESULT_READ_LIMIT"]) return NO;
    } else if (PCCanonicalCapabilityRouteIs([tool UTF8String],PCCAP_ROUTE_EXECUTOR_READ)) {
        if (row->effect_class!=PCLC_EFFECT_READ || row->journal_effect!=PCCAP_JOURNAL_EVIDENCE ||
            !(([[crossed objectForKey:@"code"] isEqual:@"WORKSPACE_READ_FAILED"] && [[crossed objectForKey:@"invariant"] isEqual:@"WORKSPACE_READABLE"]) ||
              ([[crossed objectForKey:@"code"] isEqual:@"WORKSPACE_BINARY_PLIST_READ_LIMIT"] && [[crossed objectForKey:@"invariant"] isEqual:@"BINARY_PLIST_WITHIN_DECODE_LIMIT"]))) return NO;
    } else if (PCCanonicalCapabilityRouteIs([tool UTF8String],PCCAP_ROUTE_CONDUCTOR_REFERENCE_PAGE)) {
        if (![[crossed objectForKey:@"code"] isEqual:@"REFERENCE_PAGE_REBUILD_NEEDED"] && ![[crossed objectForKey:@"code"] isEqual:@"NOTEBOOK_OVERFLOW_QUESTION_UNAVAILABLE"]) return NO;
    } else return NO;
    lease=(const pc_ln_lease *)[owner lineageLeaseHandle];
    if (lease==NULL || pc_ln_fence_check(lease)!=PC_LN_OK ||
        !PCRefusalJournalUnsigned([context objectForKey:@"journal_seq_before"],&before) ||
        !PCRefusalJournalUnsigned([context objectForKey:@"journal_seq_after"],&after) || after<before ||
        !PCRefusalJournalUnsigned([context objectForKey:@"journal_depth_after"],&depth) || depth!=0UL) return NO;
    if (ownerPaths!=nil) {
        char root[PC_LN_PATH_MAX], expectedCall[64]; unsigned int turn=0U,index=0U; int consumed=0;
        NSString *call=[context objectForKey:@"call_id"]; unsigned long statedTurn=0UL;
        const char *callBytes=([call isKindOfClass:[NSString class]] ? [call UTF8String] : NULL);
        if (!notebookRoute || ![tool isEqual:@"notebook_update"] || ![ownerPaths isKindOfClass:[NSArray class]] ||
            [ownerPaths count]==0U || [ownerPaths count]>3U || callBytes==NULL ||
            sscanf(callBytes,"t%uc%u%n",&turn,&index,&consumed)!=2 || consumed!=(int)strlen(callBytes) ||
            !PCRefusalJournalUnsigned([context objectForKey:@"turn"],&statedTurn) || statedTurn!=turn ||
            snprintf(expectedCall,sizeof(expectedCall),"t%uc%u",turn,index)<0 || ![call isEqual:[NSString stringWithUTF8String:expectedCall]] ||
            pc_ln_lineage_subpath(lease->history_root,lease->lineage_id,"conductor",root,sizeof(root))!=PC_LN_OK) return NO;
        NSString *directory=[NSString stringWithUTF8String:root];
        NSArray *names=[NSArray arrayWithObjects:@"notebook",[NSString stringWithFormat:@"nbpre-%06u-%02u-rec",turn,index],
            [NSString stringWithFormat:@"nbhistory-%06u-%02u-rec",turn,index],[NSString stringWithFormat:@"nbov-%06u-%02u-rec",turn,index],nil];
        for (id path in ownerPaths) if (![path isKindOfClass:[NSString class]] || ![[path stringByDeletingLastPathComponent] isEqual:directory] ||
            ![names containsObject:[path lastPathComponent]]) return NO;
    }
    token=[original objectForKey:@"c02_crossing_token"];
    source=([token isKindOfClass:[NSNumber class]] && [token unsignedLongValue]==PC_TX_CROSSING_TOKEN ? [original objectForKey:@"kernel_result"] : original);
    if (!PCRefusalDeclarationIsComplete(source,NULL) || !PCRefusalDeclarationIsComplete(crossed,NULL) ||
        PCRefusalProvenanceOf(source)!=PC_PROV_HOST ||
        ((mutation=PCRefusalMutationOf(source))!=PC_MUT_NONE && mutation!=PC_MUT_ROLLED_BACK &&
         !(notebookRoute && [tool isEqual:@"notebook_update"] && mutation==PC_MUT_UNKNOWN && [[context objectForKey:@"notebook_owner_scoped_uncertainty"] isEqual:[NSNumber numberWithBool:YES]])) ||
        PCRefusalHasPartialCommitFlags(source,&valid) || !valid || PCRefusalHasPartialCommitFlags(crossed,&valid) || !valid ||
        [source objectForKey:@"defect_record"]!=nil || [crossed objectForKey:@"defect_record"]!=nil ||
        [source objectForKey:@"binary_lab_evidence_failure"]!=nil || [crossed objectForKey:@"binary_lab_evidence_failure"]!=nil) return NO;
    if (mutation==PC_MUT_ROLLED_BACK) {
        NSArray *records=[source objectForKey:@"mutation_records"]; id proof=[[source objectForKey:@"host_facts"] objectForKey:@"rollback_proof"];
        if (!PCCanonicalCapabilityRouteIs([tool UTF8String],PCCAP_ROUTE_EXECUTOR_READ) || [records count]!=1U ||
            ![[records objectAtIndex:0] isKindOfClass:[NSString class]] || ![[records objectAtIndex:0] hasPrefix:@"/"]) return NO;
        rolledPath=[records objectAtIndex:0];
        id topProof=[source objectForKey:@"rollback_proof"], cleanup=[[source objectForKey:@"host_facts"] objectForKey:@"cleanup_proven"], outside=[[source objectForKey:@"host_facts"] objectForKey:@"written_outside_cleanup"];
        if ((topProof!=nil && ![topProof isEqual:proof]) || (cleanup!=nil && (![cleanup isKindOfClass:[NSNumber class]] || [cleanup doubleValue]!=1.0)) ||
            (outside!=nil && (![outside isKindOfClass:[NSNumber class]] || [outside doubleValue]!=0.0))) return NO;
        if (!(([proof isKindOfClass:[NSDictionary class]] && [[proof objectForKey:@"path"] isEqual:rolledPath] && [[proof objectForKey:@"lstat_after_remove"] isEqual:@"ENOENT"]) ||
              ([proof isKindOfClass:[NSString class]] && [proof isEqual:[NSString stringWithFormat:@"lstat(%@)=ENOENT after removal",rolledPath]]))) return NO;
    }
    for (NSString *key in [NSArray arrayWithObjects:@"code",@"provenance",@"disposition",@"mutation",@"mutation_records",@"invariant",@"host_facts",nil])
        if (![[source objectForKey:key] isEqual:[crossed objectForKey:key]]) return NO;
    id known=[source objectForKey:@"known_surviving_records"];
    if (known!=nil && ![known isEqual:[crossed objectForKey:@"known_surviving_records"]]) return NO;
    for (NSDictionary *object in [NSArray arrayWithObjects:source,original,crossed,nil]) {
        id defects=[object objectForKey:@"host_defects"], deps=[object objectForKey:@"dependencies"], pending=[object objectForKey:@"c02_dependencies_pending"], reconcile=[object objectForKey:@"reconciliation_required"];
        id facts=[object objectForKey:@"host_facts"];
        for (NSString *key in [NSArray arrayWithObjects:@"workspace_mutated",@"rebuild_required",@"evidence_retention_incomplete",@"operation_custody_failed",nil]) {
            id top=[object objectForKey:key], nested=([facts isKindOfClass:[NSDictionary class]] ? [facts objectForKey:key] : nil);
            if (top!=nil && (![top isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)top)!=CFBooleanGetTypeID() || [top boolValue])) return NO;
            if (nested!=nil && (![nested isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)nested)!=CFBooleanGetTypeID() || [nested boolValue])) return NO;
        }
        if (deps!=nil && (![deps isKindOfClass:[NSArray class]] || [deps count]!=0U)) return NO;
        if (pending!=nil && (![pending isKindOfClass:[NSNumber class]] || [pending boolValue] || [pending doubleValue]!=0.0)) return NO;
        if (reconcile!=nil && (![reconcile isKindOfClass:[NSNumber class]] || [reconcile boolValue] || [reconcile doubleValue]!=0.0)) return NO;
        if (defects!=nil && (![defects isKindOfClass:[NSArray class]] || [defects count]!=0U)) return NO;
        id surviving=[object objectForKey:@"known_surviving_records"];
        if (surviving!=nil && !(notebookRoute && mutation==PC_MUT_UNKNOWN &&
            [[context objectForKey:@"notebook_owner_scoped_uncertainty"] isEqual:[NSNumber numberWithBool:YES]] &&
            [ownerPaths isKindOfClass:[NSArray class]] && [surviving isKindOfClass:[NSArray class]] &&
            [surviving isEqual:[source objectForKey:@"known_surviving_records"]])) return NO;
        if (surviving!=nil) for (id path in surviving) if (![path isKindOfClass:[NSString class]] || ![ownerPaths containsObject:path]) return NO;
        if ([object objectForKey:@"mutation_journal"]!=nil || [object objectForKey:@"recovery_disclosure"]!=nil ||
            [object objectForKey:@"durable_scientific_commit"]!=nil ||
            [object objectForKey:@"binary_lab_evidence_failure"]!=nil || [object objectForKey:@"defect_record"]!=nil) return NO;
    }
    value=[crossed objectForKey:@"host_defects"];
    if (![value isKindOfClass:[NSArray class]] || [value count]!=0U) return NO;
    commit=[crossed objectForKey:@"scientific_commit"];
    if (![commit isKindOfClass:[NSDictionary class]] || [commit count]!=2U) return NO;
    value=[commit objectForKey:@"committed"];
    if (![value isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)value)!=CFBooleanGetTypeID() || [value boolValue] ||
        ![[commit objectForKey:@"record_ids"] isKindOfClass:[NSArray class]] || [[commit objectForKey:@"record_ids"] count]!=0U ||
        [commit objectForKey:@"mutation_journal"]!=nil || [commit objectForKey:@"owner_receipt_failed"]!=nil) return NO;
    commit=[source objectForKey:@"scientific_commit"];
    if (commit!=nil) {
        NSDictionary *journal;
        if (![commit isKindOfClass:[NSDictionary class]] || [commit count]>3U ||
            ![[commit objectForKey:@"committed"] isKindOfClass:[NSNumber class]] ||
            CFGetTypeID((CFTypeRef)[commit objectForKey:@"committed"])!=CFBooleanGetTypeID() || [[commit objectForKey:@"committed"] boolValue] ||
            ![[commit objectForKey:@"record_ids"] isKindOfClass:[NSArray class]] || [[commit objectForKey:@"record_ids"] count]!=0U ||
            [commit objectForKey:@"owner_receipt_failed"]!=nil) return NO;
        journal=[commit objectForKey:@"mutation_journal"];
        if (journal!=nil) {
            unsigned long n, seq;
            if ([commit count]!=3U || ![journal isKindOfClass:[NSDictionary class]] || [journal count]!=11U || !PCRefusalJournalUnsigned([journal objectForKey:@"seq"],&seq) ||
                before>=seq || seq!=after || after-before!=1UL || !PCRefusalJournalUnsigned([journal objectForKey:@"closed"],&n) || n!=1UL) return NO;
            for (NSString *key in [NSArray arrayWithObjects:@"aborted",@"overflow",@"levels_unwound",@"host_count",@"syncs_unlabelled_owner",@"syncs_unlabelled_host",nil])
                if (!PCRefusalJournalUnsigned([journal objectForKey:key],&n) || n!=0UL) return NO;
            NSArray *owners=[journal objectForKey:@"owner_entries"], *hosts=[journal objectForKey:@"host_entries"];
            if (![owners isKindOfClass:[NSArray class]] || ![hosts isKindOfClass:[NSArray class]] || [hosts count]!=0U ||
                !PCRefusalJournalUnsigned([journal objectForKey:@"owner_count"],&n) || n!=[owners count] ||
                (mutation==PC_MUT_NONE && n!=0UL) || (mutation==PC_MUT_UNKNOWN && n!=0UL && ![ownerPaths isKindOfClass:[NSArray class]]) ||
                PCTXMutationContradicted(source,journal,YES,NULL)) return NO;
            for (id entry in owners) if (![entry isKindOfClass:[NSDictionary class]] ||
                !((mutation==PC_MUT_UNKNOWN && [ownerPaths containsObject:[entry objectForKey:@"path"]]) || [[entry objectForKey:@"path"] isEqual:rolledPath]) ||
                ![[NSArray arrayWithObjects:@"WRITE",@"SYNC",@"STORE_WRITE",@"STORE_REMOVE",nil] containsObject:[entry objectForKey:@"kind"]]) return NO;
        } else if ([commit count]!=2U || before!=after) return NO;
    } else if (before!=after) return NO;
    return YES;
}

/* COPIED (pure string mapping, no authority): Session PCAgentLifecycleOwnerForResult. */
static NSString *PCGWLifecycleOwnerForResult(NSDictionary *result)
{
    NSString *emitter = [result objectForKey:@"emitter"];
    NSString *code = [result objectForKey:@"code"];
    if ([code isKindOfClass:[NSString class]] && [code hasPrefix:@"REFUSAL_"]) return @"C02";
    if (![emitter isKindOfClass:[NSString class]] || [emitter length] == 0U) return @"C02";
    if ([emitter isEqualToString:@"SESSION_EVIDENCE"] || [emitter hasPrefix:@"BINARY_LAB"] || [emitter hasPrefix:@"PCBL"] ||
        [emitter hasPrefix:@"EPISTEMIC"] || [emitter hasPrefix:@"ACQ"] || [emitter hasPrefix:@"RECONSTRUCTION"])
        return @"BINARY_LAB";
    if ([emitter hasPrefix:@"SESSION"] || [emitter isEqualToString:@"TASK_AUTHORITY"] || [emitter isEqualToString:@"TOOL_RESULT_STORE"])
        return @"SESSION";
    return @"TOOL";
}

@interface PCGatewayOperationCustody : NSObject
{
@public
    PCConductorGateway *gateway;
    PCTransactionAdapter *transaction;
    id routes;
    id executor;
    BOOL uncertain, completed;
    pc_ln_operation_token pendingToken;
}
- (id)initWithGateway:(PCConductorGateway *)gateway transaction:(PCTransactionAdapter *)transaction routes:(id)routes executor:(id)executor;
@end

@implementation PCGatewayOperationCustody
- (id)initWithGateway:(PCConductorGateway *)g transaction:(PCTransactionAdapter *)t routes:(id)r executor:(id)e
{
    self=[super init];
    if (self!=nil) {
        @try { gateway=[g retain]; transaction=[t retain]; routes=[r retain]; executor=[e retain]; }
        @catch (id exception) { [self release]; @throw; }
    }
    return self;
}
- (void)dealloc { [executor release]; [routes release]; [transaction release]; [gateway release]; [super dealloc]; }
@end

typedef struct { PCGatewayOperationCustody *custody; pc_ln_operation_token *token; int ownsLocal; } PCGatewayOperationCleanup;
@interface PCConductorGateway (OperationCleanup)
- (void)cancelPublishedOperation:(PCGatewayOperationCustody *)custody active:(BOOL)active;
@end
static void PCGatewayOperationCancelled(void *opaque)
{
    PCGatewayOperationCleanup *cleanup=(PCGatewayOperationCleanup *)opaque;
    PCGatewayOperationCustody *custody=(cleanup!=NULL ? cleanup->custody : nil);
    if (custody!=nil) {
        [custody->gateway cancelPublishedOperation:custody active:(cleanup->token!=NULL && cleanup->token->guard!=NULL)];
        if (cleanup->ownsLocal) { cleanup->ownsLocal=0; [custody release]; }
    }
}

/* ---------------------------------------------------------------------------------------------------------- the outcome */
@interface PCConductorGatewayOutcome (GatewayWrite)
- (void)setResult:(NSDictionary *)result;
- (void)setHostDefect:(NSString *)defect;
- (void)setEvidenceIdentifier:(NSString *)identifier;
- (void)setResourceBoundNote:(NSString *)note;
- (void)setDispatched:(BOOL)dispatched;
- (void)setEvidenceRetained:(BOOL)retained;
- (void)setSemanticallyReplayed:(BOOL)replayed;
- (void)setOwnerEstablishedObservation:(BOOL)established;
@end

@implementation PCConductorGatewayOutcome
- (id)init
{
    self = [super init];
    if (self != nil) _evidenceRetained = YES;   /* nothing required: nothing failed */
    return self;
}
- (void)dealloc
{
    [_result release]; [_hostDefect release]; [_evidenceIdentifier release]; [_resourceBoundNote release];
    [super dealloc];
}
- (NSDictionary *)result { return _result; }
- (NSString *)hostDefect { return _hostDefect; }
- (NSString *)evidenceIdentifier { return _evidenceIdentifier; }
- (NSString *)resourceBoundNote { return _resourceBoundNote; }
- (BOOL)evidenceRetained { return _evidenceRetained; }
- (BOOL)semanticallyReplayed { return _semanticallyReplayed; }
- (BOOL)ownerEstablishedObservation { return _ownerEstablishedObservation; }
- (void)setResult:(NSDictionary *)result { if (result != _result) { [_result release]; _result = [result retain]; } }
- (void)setHostDefect:(NSString *)defect { if (defect != _hostDefect) { [_hostDefect release]; _hostDefect = [defect copy]; } }
- (void)setEvidenceIdentifier:(NSString *)identifier { if (identifier != _evidenceIdentifier) { [_evidenceIdentifier release]; _evidenceIdentifier = [identifier copy]; } }
- (void)setResourceBoundNote:(NSString *)note { if (note != _resourceBoundNote) { [_resourceBoundNote release]; _resourceBoundNote = [note copy]; } }
- (void)setDispatched:(BOOL)dispatched { _dispatched = dispatched; }
- (void)setEvidenceRetained:(BOOL)retained { _evidenceRetained = retained; }
- (void)setSemanticallyReplayed:(BOOL)replayed { _semanticallyReplayed = replayed; }
- (void)setOwnerEstablishedObservation:(BOOL)established { _ownerEstablishedObservation = established; }
@end

/* ---------------------------------------------------------------------------------------------------------- the gateway */
@interface PCConductorGateway (Private)
- (void)noteLine:(NSString *)line;
- (NSDictionary *)crossResult:(NSDictionary *)result forTool:(id)toolName arguments:(NSDictionary *)arguments context:(NSDictionary *)context;
- (PCConductorGatewayOutcome *)finishOutcome:(PCConductorGatewayOutcome *)outcome crossing:(NSDictionary *)crossing tool:(id)toolName
                                   arguments:(NSDictionary *)arguments result:(NSDictionary *)result defect:(NSString *)defect;
- (NSDictionary *)containedDispatchOfTool:(NSString *)toolName arguments:(NSDictionary *)arguments turn:(unsigned int)turn
                                  outcome:(PCConductorGatewayOutcome *)outcome crossing:(NSMutableDictionary *)crossing
                     recoveredTransaction:(NSString *)recoveredTransaction expectedCall:(NSDictionary *)expectedCall operation:(const void *)operation;
- (PCConductorGatewayOutcome *)executeCallNamed:(NSString *)toolName rawArguments:(id)rawArguments turn:(unsigned int)turn
    callIdentifier:(NSString *)callIdentifier recoveredTransaction:(NSString *)recoveredTransaction journalHash:(NSString *)journalHash providerIdentity:(NSDictionary *)providerIdentity;
- (PCConductorGatewayOutcome *)executeCallBodyNamed:(NSString *)toolName rawArguments:(id)rawArguments turn:(unsigned int)turn
    callIdentifier:(NSString *)callIdentifier recoveredTransaction:(NSString *)recoveredTransaction journalHash:(NSString *)journalHash providerIdentity:(NSDictionary *)providerIdentity operation:(const void *)operation;
- (NSDictionary *)recordCapabilityExecutionException:(id)exception capability:(NSString *)capability arguments:(NSDictionary *)arguments
                                             journal:(const pc_mj_journal *)journal abandoned:(NSDictionary *)abandoned;
- (NSDictionary *)resultByRecordingEvidenceForTool:(NSString *)toolName arguments:(NSDictionary *)arguments result:(NSDictionary *)toolResult
                                           outcome:(PCConductorGatewayOutcome *)outcome;
@end

@implementation PCConductorGateway

- (void)cancelPublishedOperation:(PCGatewayOperationCustody *)custody active:(BOOL)active
{
    PCGatewayOperationCustody *published=nil;
    @synchronized(self) {
        if (!custody->completed && (active || custody->uncertain)) custody->uncertain=YES;
        else if (!custody->completed && _operationCustody==custody) {
            published=_operationCustody; _operationCustody=nil;
        }
    }
    [published release];
}

- (id)initWithWorkspaceRoot:(NSString *)workspaceRoot lineageOwner:(PCLineageOwner *)owner routes:(id)routes
{
    self = [super init];
    if (self != nil) {
        _workspaceRoot = [workspaceRoot copy];
        _owner = owner;
        _routes = routes;
        _policy = [[PCPolicyEngine alloc] initWithWorkspaceRoot:workspaceRoot];
        pc_cgw_policy_default(&_offerPolicy);
    }
    return self;
}

- (void)dealloc
{
    [self close];
    [_workspaceRoot release]; [_policy release]; [_investigationIdentifier release];
    [_prohibitedTools release]; [_offerAbsence release]; [_offeredNames release];
    [super dealloc];
}

- (void)noteLine:(NSString *)line
{
    if ([_routes respondsToSelector:@selector(gatewayNote:)]) [_routes gatewayNote:line];
}

- (void)setOfferPolicy:(const pc_cgw_policy *)policy
{
    if (policy == NULL) return;
    _offerPolicy = *policy;
    _offerPolicy.prohibited_tools = NULL;   /* the pointer would dangle; prohibitions come from setProhibitedTools: */
    _offerPolicy.n_prohibited = 0U;
}

/* The C policy borrows C strings; they are owned by an NSData-backed table that lives as long as the array. */
static const char **PCGWProhibitedTable(NSArray *names, NSMutableData *storage, size_t *count)
{
    NSUInteger i, n = [names count];
    const char **table;
    [storage setLength:(n + 1U) * sizeof(const char *)];
    table = (const char **)[storage mutableBytes];
    *count = 0U;
    for (i = 0U; i < n; i++) {
        id item = [names objectAtIndex:i];
        const char *utf8 = ([item isKindOfClass:[NSString class]] ? [(NSString *)item UTF8String] : NULL);
        if (utf8 != NULL) table[(*count)++] = utf8;
    }
    return table;
}

- (void)setProhibitedTools:(NSArray *)names
{
    if (names != _prohibitedTools) { [_prohibitedTools release]; _prohibitedTools = [names copy]; }
    /* Prohibitions are evaluated in ObjC (step 2) and passed to the C offer through a per-call table (see offer vector). */
}

- (BOOL)isProhibited:(id)name
{
    return ([_prohibitedTools isKindOfClass:[NSArray class]] && [name isKindOfClass:[NSString class]] && [_prohibitedTools containsObject:name]);
}

- (PCTransactionAdapter *)transaction { return _transaction; }

/* Session: adapter open + -registerDirectCapabilitiesFromCanonicalRecords: (G5C16 R6), once per engine open. */
- (BOOL)openTransactionReason:(NSString **)reason
{
    NSString *why = nil;
    if (_transaction != nil) { [_transaction close]; [_transaction release]; _transaction = nil; }
    _transaction = [[PCTransactionAdapter alloc] initWithLineageOwner:_owner reason:&why];
    if (_transaction == nil) {
        if (reason) *reason = [NSString stringWithFormat:@"Contract 02 open failed: %@", (why != nil ? why : @"unknown")];
        return NO;
    }
    why = nil;
    if (![_transaction registerDirectCapabilitiesFromCanonicalRecords:[PCCapabilityDefinitions allCanonicalRecords] reason:&why]) {
        if (reason) *reason = [NSString stringWithFormat:@"Contract 02 capability registration failed: %@", (why != nil ? why : @"unknown")];
        [_transaction close]; [_transaction release]; _transaction = nil;
        return NO;
    }
    /* A fresh engine has no installed offer in this object's view. */
    [_offerAbsence release]; _offerAbsence = nil;
    [_offeredNames release]; _offeredNames = nil;
    return YES;
}


- (BOOL)bindExecutor:(PCToolExecutor *)executor investigation:(NSString *)investigation reason:(NSString **)reason
{
    if (executor==nil || ![executor setTransactionAdapter:_transaction reason:reason]) return NO;
    _executor = executor;
    if (investigation != _investigationIdentifier) { [_investigationIdentifier release]; _investigationIdentifier = [investigation copy]; }
    [executor setLineageOwner:_owner];
    return YES;
}

/* ---------------------------------------------------------------------------------------- Session boundaries (R1) */

/* Session: -reconcileTransactionScopesAtBoundary:trace:reason: (C02 7.4/8): the single obligation-reconciliation choke point. */
- (BOOL)reconcileScopesAtBoundary:(NSString *)boundary reason:(NSString **)reason
{
    BOOL durable;
    if (reason != NULL) *reason = nil;
    if (_transaction == nil) {
        if (reason != NULL) *reason = @"Contract 02 transaction adapter is unavailable at the reconciliation boundary.";
        return NO;
    }
    durable = [_transaction reconcileScopesAtBoundary:boundary reason:reason];
    if (!durable) [self noteLine:[NSString stringWithFormat:@"C02 reconciliation at %@ failed durably; failing closed.", boundary]];
    return durable;
}

/* Session: -runTransactionTurnBoundary (C02 7.4 continuous reconciliation before every model turn). */
- (BOOL)runTransactionTurnBoundary:(NSString **)reason
{
    if (reason != NULL) *reason = nil;
    if (_transaction == nil) {
        if (reason != NULL) *reason = @"Contract 02 transaction adapter is unavailable at the model-turn boundary; failing closed.";
        return NO;
    }
    return [_transaction reconcileBeforeModelTurn:reason];
}

- (BOOL)accountCompletedModelDecisionForTurn:(unsigned long)turn reason:(NSString **)reason
{
    if (reason!=NULL) *reason=nil;
    if (_transaction==nil) { if(reason!=NULL)*reason=@"Contract 02 transaction adapter unavailable during model-decision accounting."; return NO; }
    return [_transaction modelDecisionCompletedForTurn:turn reason:reason];
}
- (NSDictionary *)lastBoundaryDefect { return [_transaction lastBoundaryDefect]; }

- (BOOL)pendingModelDecisionTurn:(unsigned long *)turn
{
    return (_transaction!=nil && [_transaction pendingModelDecisionTurn:turn]);
}

/* --------------------------------------------------------------------------------------------- the one dynamic offer */

/* Session: -installTurnOfferIntoTools:... (mechanisms 1.4 item 4).  ONE computation feeds C02 and the model-visible names. */
- (BOOL)installTurnOffer:(NSString **)reason
{
    unsigned count = PCCanonicalCapabilityAuthorityCount(), i;
    NSMutableData *vector = [NSMutableData dataWithLength:(NSUInteger)count];
    unsigned char *bytes = (unsigned char *)[vector mutableBytes];
    NSMutableArray *names = [NSMutableArray array];
    NSMutableData *prohibitedStorage = [NSMutableData data];
    pc_cgw_policy policy = _offerPolicy;
    BOOL current;
    if (reason != NULL) *reason = nil;
    if (_transaction == nil) {
        if (reason != NULL) *reason = @"The lineage transaction engine is not bound; the turn offer cannot be installed.";
        return NO;
    }
    NSMutableArray *prohibited = [NSMutableArray arrayWithArray:(_prohibitedTools != nil ? _prohibitedTools : [NSArray array])];
    if (![[NSUserDefaults standardUserDefaults] boolForKey:PCPharosEnabledDefaultsKey])
        [prohibited addObject:@"binary_lab_request_kext_decompilation"];
    policy.prohibited_tools = PCGWProhibitedTable(prohibited, prohibitedStorage, &policy.n_prohibited);
    /* S4: the owner exposure gate of the return-side acquisition repair capabilities is the OWNER's current answer, read every turn. */
    if (policy.connected.acquisition_route && _executor != nil)
        policy.authority.acquisition_repair_active = ([_executor binaryLabAcquisitionRepairStateActive] ? 1 : 0);
    if (pc_cgw_offer_vector(&policy, bytes, (size_t)count) != (size_t)count) {
        if (reason != NULL) *reason = @"The turn offer could not be computed.";
        return NO;
    }
    current = ([_transaction offerInstalled] && _offerAbsence != nil && [_offerAbsence isEqual:vector]);
    if (!current) {
        int installed = [_transaction setOfferRevision:([_transaction offerRevision] + 1UL) absence:vector];
        if (installed != 1) {
            if (reason != NULL)
                *reason = (installed == 0 ? @"The Contract 02 engine refused the turn offer."
                                          : @"The Contract 02 engine could not make the turn offer durable.");
            return NO;
        }
        _offerRevision = [_transaction offerRevision];
        [_offerAbsence release];
        _offerAbsence = [vector copy];
    }
    /* The model-visible names and the gateway's advertised set are the entries of the SAME installed vector (C14-01). */
    for (i = 0U; i < count; i++) {
        const char *cap = PCCanonicalCapabilityAuthorityNameAt(i);
        if (cap != NULL && bytes[i] == 0U) [names addObject:[NSString stringWithUTF8String:cap]];
    }
    [_offeredNames release];
    _offeredNames = [names copy];
    return YES;
}

- (BOOL)offerInstalled { return (_transaction != nil && [_transaction offerInstalled] && _offeredNames != nil); }
- (NSArray *)offeredToolNames { return _offeredNames; }
- (BOOL)isAdvertised:(NSString *)name { return ([name isKindOfClass:[NSString class]] && [_offeredNames containsObject:name]); }
- (int)offerAbsenceForCapability:(NSString *)name
{
    if (_transaction == nil || ![name isKindOfClass:[NSString class]]) return -1;
    return [_transaction offerAbsenceForCapability:name];
}

/* -------------------------------------------------------------------------------------------- the Contract 02 crossing */

/* Session: -canonicalToolResultForToolName:arguments:result:context: -- every result crosses exactly once; only the engine
 * issued crossing token proves that a dictionary already crossed.  The arbiter's dependency registration
 * (executionRegisterDependenciesFromEnvelope:) is NOT ported: the pending marker is stripped as the Session did.  S4: the conductor
 * has no arbiter index; it registers REFERENCES from the owner's own outstanding list (binaryLabOwnerOutstandingDependencies, the
 * owner's settlement reconciliation of exactly this crossing) after the turn's calls, so a pending operation the envelope announced
 * is found from the owner's record, not from this marker. */
- (NSDictionary *)crossResult:(NSDictionary *)toolResult forTool:(id)toolName arguments:(NSDictionary *)arguments context:(NSDictionary *)context
{
    NSDictionary *crossed;
    id token = [toolResult objectForKey:@"c02_crossing_token"];
    if ([token isKindOfClass:[NSNumber class]] && [token unsignedLongValue] == PC_TX_CROSSING_TOKEN) {
        if ([[toolResult objectForKey:@"c02_dependencies_pending"] boolValue]) {
            NSMutableDictionary *registered = [NSMutableDictionary dictionaryWithDictionary:toolResult];
            [registered removeObjectForKey:@"c02_dependencies_pending"];
            return registered;
        }
        return toolResult;
    }
    if (_transaction == nil)
        return PCRefusalWithExtras(PCRefusalHost(@"SESSION", @"TRANSACTION_ENGINE_UNAVAILABLE", @"TRANSACTION_ENGINE_AVAILABLE",
                [NSDictionary dictionaryWithObject:([toolName isKindOfClass:[NSString class]] ? toolName : @"") forKey:@"capability"],
                @"The lineage transaction engine is not bound; the call result was not admitted."),
            [NSDictionary dictionaryWithObjectsAndKeys:([toolName isKindOfClass:[NSString class]] ? toolName : @""), @"capability",
                @"HOST_INCONSISTENCY", @"outcome_class", @"HOST_INCONSISTENCY", @"outcomeClass", nil]);
    crossed = [_transaction envelopeForDirectCapability:toolName arguments:arguments result:toolResult context:context];
    /* The Session drained REGISTRY_GAP records into its task diagnostics; they never pause the run.  Keep them visible. */
    {
        NSArray *gaps = [_transaction drainHostDiagnostics];
        NSUInteger g;
        for (g = 0U; g < [gaps count]; g++) [self noteLine:[NSString stringWithFormat:@"C02 REGISTRY_GAP %@", [gaps objectAtIndex:g]]];
    }
    return crossed;
}

- (NSDictionary *)crossRecoveredBuildResult:(NSDictionary *)result toolName:(NSString *)toolName arguments:(NSDictionary *)arguments
{
    pc_ln_operation_token token; NSDictionary *crossed=nil; NSString *why=nil; int oldCancel;
    if (![toolName isEqual:@"build_project"] && ![toolName isEqual:@"clean_project"]) return nil;
    memset(&token,0,sizeof(token));
    if (pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&oldCancel)!=0) return nil;
    @try {
        @synchronized(self) {
            if (!_closing && _operationCustody==nil && _transaction!=nil && [_transaction beginLeaseOperation:&token reason:&why]) {
                @try { crossed=[self crossResult:result forTool:toolName arguments:arguments context:nil]; }
                @catch (id exception) { (void)[_transaction abandonLeaseOperation:&token reason:NULL]; @throw; }
                @finally { if (token.guard!=NULL && ![_transaction endLeaseOperation:&token reason:&why]) crossed=nil; }
            }
        }
    } @finally { (void)pthread_setcancelstate(oldCancel,NULL); }
    return crossed;
}

/* Crosses `result`, records it on the outcome, and classifies a HOST_INCONSISTENCY / RESOURCE_BOUND envelope.
 * Session: -hostControlPlaneIncidentForToolName:... (lifecycle_key "<OWNER>:<code>"); the arbiter that recorded it is
 * retiring, so the conductor receives the same key as its HOST_DEFECT detail and pauses at the safe boundary. */
- (PCConductorGatewayOutcome *)finishOutcome:(PCConductorGatewayOutcome *)outcome crossing:(NSDictionary *)crossing tool:(id)toolName
                                   arguments:(NSDictionary *)arguments result:(NSDictionary *)result defect:(NSString *)defect
{
    /* Admission and owner invocation are complete; do not leave transient
     * lexical facts attached while crossing or reporting the result. */
    if (_transaction!=nil) [_transaction setNumericIssues:nil];
    NSDictionary *adapterContext=crossing;
    if ([crossing objectForKey:@"notebook_owner_scoped_uncertainty"]!=nil) {
        NSMutableDictionary *withoutProof=[NSMutableDictionary dictionaryWithDictionary:crossing];
        [withoutProof removeObjectForKey:@"notebook_owner_scoped_uncertainty"];
        [withoutProof removeObjectForKey:@"notebook_owner_scope_paths"];
        adapterContext=withoutProof;
    }
    NSDictionary *crossed = [self crossResult:result forTool:toolName arguments:arguments context:adapterContext];
    NSString *outcomeClass = ([crossed isKindOfClass:[NSDictionary class]] ? [crossed objectForKey:@"outcome_class"] : nil);
    if ([toolName isEqual:@"run_command"] && [[crossed objectForKey:@"outcome_class"] isEqual:@"HOST_INCONSISTENCY"] &&
        [[crossed objectForKey:@"code"] isEqual:@"COMMAND_CUSTODY_UNAVAILABLE"] && [result isKindOfClass:[NSDictionary class]] &&
        [_executor commandOwnerCustodySettled] &&
        [crossing objectForKey:@"journal_seq_before"]!=nil && [crossing objectForKey:@"journal_seq_after"]!=nil && [crossing objectForKey:@"journal_depth_after"]!=nil) {
        NSMutableDictionary *source=[NSMutableDictionary dictionaryWithDictionary:result];
        [source setObject:[crossing objectForKey:@"journal_seq_before"] forKey:@"journal_seq_before"];
        [source setObject:[crossing objectForKey:@"journal_seq_after"] forKey:@"journal_seq_after"];
        [source setObject:[crossing objectForKey:@"journal_depth_after"] forKey:@"journal_depth_after"];
        if ([PCTransactionAdapter commandPrelaunchRefusalProofValid:source]) {
            NSMutableDictionary *withProof=[NSMutableDictionary dictionaryWithDictionary:crossed];
            [withProof setObject:source forKey:@"kernel_result"];
            crossed=withProof;
        }
    }
    /* The retained result carries the owner's positive provenance across an
     * interruption before turn accounting. Older results have no such fact. */
    if ([crossed isKindOfClass:[NSDictionary class]] && [[crossed objectForKey:@"ok"] boolValue] &&
        [outcome ownerEstablishedObservation] && ![outcome semanticallyReplayed] && [outcome evidenceRetained]) {
        NSMutableDictionary *marked=[NSMutableDictionary dictionaryWithDictionary:crossed];
        [marked setObject:@"OWNER_ESTABLISHED_V1" forKey:@"conductor_observation_provenance"];
        crossed=marked;
    }
    [outcome setResult:crossed];
    if (defect != nil) [outcome setHostDefect:defect];
    /* Incomplete operations (20 Dec 2026): an agent command that ended without confirmed settlement, complete capture or a durable audit is a recorded
     * outcome (failed, outcome unknown), not a host failure of the investigation.  The model receives it and continues; a
     * process still present is held by the command runner's own controls (busy until it ends; Stop terminates it). */
    BOOL incompleteCommand=([toolName isEqual:@"run_command"] && [[NSArray arrayWithObjects:@"COMMAND_PROCESS_SETTLEMENT_UNCONFIRMED",@"COMMAND_OUTPUT_CAPTURE_INCOMPLETE",@"COMMAND_HOST_OPERATION_FAILED",@"COMMAND_IDENTITY_RESERVATION_FAILED",nil] containsObject:[crossed objectForKey:@"code"]] &&
        [[crossed objectForKey:@"provenance"] isEqual:@"HOST"]);
    if (!incompleteCommand && [outcomeClass isKindOfClass:[NSString class]] && [outcomeClass isEqualToString:@"HOST_INCONSISTENCY"] && [outcome hostDefect] == nil && !PCGWLocalHostRefusal(result,crossed,crossing,toolName,outcome,_owner)) {
        NSString *code = [crossed objectForKey:@"code"];
        if (![code isKindOfClass:[NSString class]] || [code length] == 0U) code = [crossed objectForKey:@"policy_code"];
        if (![code isKindOfClass:[NSString class]] || [code length] == 0U) code = @"HOST_CONTROL_PLANE_INCIDENT";
        {
            NSString *key = nil;
            id record = [crossed objectForKey:@"defect_record"];
            if ([record isKindOfClass:[NSDictionary class]] && [[record objectForKey:@"lifecycle_key"] isKindOfClass:[NSString class]])
                key = [record objectForKey:@"lifecycle_key"];
            NSString *base=(key != nil ? key : [NSString stringWithFormat:@"%@:%@", PCGWLifecycleOwnerForResult(crossed), code]);
            id invariant=[crossed objectForKey:@"invariant"], facts=[crossed objectForKey:@"host_facts"], mutation=[crossed objectForKey:@"mutation"];
            NSString *factsJSON=([facts isKindOfClass:[NSDictionary class]] ? [PCTransactionAdapter canonicalStringForValue:facts] : nil);
            id ownerMessage=([[result objectForKey:@"provenance"] isEqual:@"HOST"] && [[result objectForKey:@"code"] isEqual:code] ? [result objectForKey:@"error"] : nil);
            [outcome setHostDefect:[NSString stringWithFormat:@"%@; operation %@; invariant %@; mutation %@; safe continuation is unresolved; owner reason %@; host facts %@", base,
                ([toolName isKindOfClass:[NSString class]] ? toolName : @"unavailable"),
                ([invariant isKindOfClass:[NSString class]] ? invariant : @"unavailable"),
                ([mutation isKindOfClass:[NSString class]] ? mutation : @"unavailable"), ([ownerMessage isKindOfClass:[NSString class]] ? ownerMessage : @"unavailable"), (factsJSON ?: @"unavailable")]];
        }
    } else if ([outcomeClass isKindOfClass:[NSString class]] && [outcomeClass isEqualToString:@"RESOURCE_BOUND"]) {
        /* The Session stopped at the safe boundary on RESOURCE_BOUND.  The conductor has no resource-bound lifecycle event of
         * its own (UNVERIFIED design gap, see the report): the fact is surfaced to the conductor, never hidden. */
        [outcome setResourceBoundNote:[NSString stringWithFormat:@"RESOURCE_BOUND crossed for %@", ([toolName isKindOfClass:[NSString class]] ? toolName : @"?")]];
    }
    if (_transaction != nil) { [_transaction setCurrentCallContext:nil]; [_transaction setNumericIssues:nil]; }
    return outcome;
}

/* ------------------------------------------------------------------------------------------------- exception facts */

/* Session: -recordCapabilityExecutionException:capability:arguments:journal:abandoned: (G5C16 R6, mechanisms 2.7).  The
 * Session's cancellation of active tool work (executionCancelActiveToolWork) is the five executor cancellations. */
- (NSDictionary *)recordCapabilityExecutionException:(id)exception capability:(NSString *)capability arguments:(NSDictionary *)arguments
                                             journal:(const pc_mj_journal *)journal abandoned:(NSDictionary *)abandoned
{
    NSMutableDictionary *facts = [NSMutableDictionary dictionaryWithDictionary:
        PCCapabilityExecutionExceptionFacts(exception, capability, arguments, @"GATEWAY")];
    id abandonedIdentifiers = [abandoned objectForKey:@"abandoned_record_ids"];
    [facts setObject:PCMutationJournalDictionary(journal) forKey:@"mutation_journal"];
    [facts setObject:([abandonedIdentifiers isKindOfClass:[NSArray class]] ? abandonedIdentifiers : [NSArray array])
              forKey:@"abandoned_record_ids"];
    if (_executor != nil) {
        [_executor cancelActiveBuild];
        [_executor cancelActiveCommand];
        [_executor terminateActiveRuntime];
        [_executor cancelActiveDebugger];
        [_executor cancelActiveBinaryLabProcesses];
    }
    [self noteLine:[NSString stringWithFormat:@"Capability execution exception contained at the gateway: %@ (%@)",
        ([facts objectForKey:@"exception_name"] != nil ? [facts objectForKey:@"exception_name"] : @"?"),
        (capability != nil ? capability : @"?")]];
    return PCRefusalWithExtras(PCGWHostFaultUnknown(@"CAPABILITY_EXECUTION_EXCEPTION", @"CAPABILITY_EXECUTION_EXCEPTION", facts,
            @"An exception was raised while executing an admitted capability call; the call's result was not admitted and the run pauses at the safe boundary."),
        [NSDictionary dictionaryWithObjectsAndKeys:@"HOST_INCONSISTENCY", @"outcome_class", @"HOST_INCONSISTENCY", @"outcomeClass", nil]);
}

/* Preserve only independently named effects; UNKNOWN remains absorbing when
 * retention cannot establish the rest of its outcome. */
static NSArray *PCGWKnownRetentionEffects(NSDictionary *result)
{
    NSMutableArray *records=[NSMutableArray array];
    id values=[result objectForKey:@"known_surviving_records"];
    if ([values isKindOfClass:[NSArray class]]) [records addObjectsFromArray:values];
    if (PCRefusalMutationOf(result)==PC_MUT_DECLARED) {
        values=[result objectForKey:@"mutation_records"];
        if ([values isKindOfClass:[NSArray class]]) [records addObjectsFromArray:values];
    }
    id scope=[result objectForKey:@"scientific_commit"];
    id committed=([scope isKindOfClass:[NSDictionary class]] ? [scope objectForKey:@"committed"] : nil);
    if ([committed isKindOfClass:[NSNumber class]] && [committed boolValue]) {
        values=[scope objectForKey:@"record_ids"];
        if ([values isKindOfClass:[NSArray class]]) [records addObjectsFromArray:values];
    }
    return records;
}

/* ----------------------------------------------------------------------------------------------- evidence retention */

/* Session: -toolResultByRecordingBinaryLabEvidenceForToolName:... (G5C16 R10 I1): evidence retention is never silent and the
 * host never replays.  Preserved repair: the owner-derived, result-dependent predicate +[PCBinaryLabManager
 * toolRequiresEvidenceRetention:result:] decides whether retention is required (a static registry flag misses tools such as
 * large_memory_compare); retention is not attempted for a result the owner says needs none.
 * Differences from the Session, deliberate: none in the typed failure; the caller gate on the predicate is the preserved repair. */
- (NSDictionary *)resultByRecordingEvidenceForTool:(NSString *)toolName arguments:(NSDictionary *)arguments result:(NSDictionary *)toolResult
                                           outcome:(PCConductorGatewayOutcome *)outcome
{
    NSDictionary *evidence = nil;
    BOOL toolExecutionSucceeded;
    if (![toolResult isKindOfClass:[NSDictionary class]]) return toolResult;
    if (![PCBinaryLabManager toolRequiresEvidenceRetention:toolName result:toolResult]) return toolResult;
    [outcome setEvidenceRetained:NO];
    evidence = [_executor recordBinaryLabEvidenceForToolName:toolName arguments:arguments result:toolResult];
    if (![evidence isKindOfClass:[NSDictionary class]]) {
        /* I1 item 3: no usable retention outcome while retention is required. */
        evidence = PCRefusalHostWithMutation(@"SESSION_EVIDENCE", @"BINARY_LAB_EVIDENCE_RETENTION_FAILED",
            @"EVIDENCE_RETENTION_OUTCOME_MISSING",
            [NSDictionary dictionaryWithObjectsAndKeys:@"RETENTION_OUTCOME_MISSING", @"stage",
                (toolName != nil ? toolName : @""), @"capability", nil],
            PC_MUT_UNKNOWN, nil,
            @"Evidence retention was required for this result but the retention owner returned no outcome.");
    }
    if ([[evidence objectForKey:@"ok"] boolValue] && [[evidence objectForKey:@"retention"] isEqual:@"NOT_APPLICABLE"]) {
        [outcome setEvidenceRetained:YES];
        return toolResult;
    }
    toolExecutionSucceeded = [[toolResult objectForKey:@"ok"] boolValue];
    if ([[evidence objectForKey:@"ok"] boolValue]) {
        NSMutableDictionary *decorated = [NSMutableDictionary dictionaryWithDictionary:toolResult];
        NSDictionary *payload = [evidence objectForKey:@"result"];
        NSString *identifier = ([payload isKindOfClass:[NSDictionary class]] ? [payload objectForKey:@"evidenceIdentifier"] : nil);
        if ([identifier isKindOfClass:[NSString class]] && [identifier length] > 0U) {
            [decorated setObject:identifier forKey:@"binary_lab_evidence_identifier"];
            [outcome setEvidenceIdentifier:identifier];
        }
        if ([payload isKindOfClass:[NSDictionary class]] && [[payload objectForKey:@"semanticallyReplayedEvidence"] boolValue]) {
            [decorated setObject:[NSNumber numberWithBool:YES] forKey:@"semantically_replayed_evidence"];
            [outcome setSemanticallyReplayed:YES];
        }
        if ([payload isKindOfClass:[NSDictionary class]] && [[payload objectForKey:@"ownerEstablishedObservation"] boolValue])
            [outcome setOwnerEstablishedObservation:YES];
        if ([payload isKindOfClass:[NSDictionary class]]) {
            id notes = [payload objectForKey:@"followOnAvenueNotes"];
            if (notes != nil) {
                BOOL valid = [notes isKindOfClass:[NSArray class]];
                if (valid) {
                    NSEnumerator *e = [notes objectEnumerator];
                    id note;
                    while ((note = [e nextObject]) != nil) if (![note isKindOfClass:[NSString class]]) { valid = NO; break; }
                }
                if (valid) [decorated setObject:notes forKey:@"followOnAvenueNotes"];
                else [decorated setObject:@"Invalid follow-on notes returned by evidence owner." forKey:@"followOnAvenueNotesDiagnostic"];
            }
        }
        [outcome setEvidenceRetained:YES];
        return decorated;
    }
    if (!toolExecutionSucceeded) {
        /* The tool itself refused: its own declared refusal stays the result; the retention failure is attached for audit.
         * No scientific progress can be earned from this call. */
        NSMutableDictionary *decorated = [NSMutableDictionary dictionaryWithDictionary:toolResult];
        [decorated setObject:@"BINARY_LAB_EVIDENCE_RETENTION_FAILED" forKey:@"binary_lab_evidence_code"];
        [decorated setObject:evidence forKey:@"binary_lab_evidence_failure"];
        if ([[evidence objectForKey:@"error"] isKindOfClass:[NSString class]])
            [decorated setObject:[evidence objectForKey:@"error"] forKey:@"binary_lab_evidence_error"];
        [outcome setEvidenceRetained:YES];   /* the original refusal stands */
        return PCRefusalAddingKnownEffects(decorated, PCGWKnownRetentionEffects(evidence),
            PCRefusalMutationOf(evidence)!=PC_MUT_NONE && PCRefusalMutationOf(evidence)!=PC_MUT_DECLARED);
    }
    {   /* I1 item 4: the result is withheld; the typed HOST failure replaces it (SESSION_EVIDENCE). */
        NSMutableDictionary *facts = [NSMutableDictionary dictionary];
        NSMutableDictionary *extras = [NSMutableDictionary dictionary];
        NSDictionary *innerFacts = [evidence objectForKey:@"host_facts"];
        NSString *invariant = [evidence objectForKey:@"invariant"];
        NSString *withheldFingerprint = PCGWStableSHA256Hex(toolResult);
        NSArray *truthKeys = [NSArray arrayWithObjects:@"authority_committed", @"partial_commit", @"reconciliation_required",
            @"partial_commit_stage", nil];
        NSEnumerator *truthEnumerator = [truthKeys objectEnumerator];
        NSString *truthKey = nil;
        NSString *evidenceIdentifier = [evidence objectForKey:@"evidence_identifier"];
        NSString *innerError = [evidence objectForKey:@"error"];
        NSArray *records = ([[evidence objectForKey:@"mutation_records"] isKindOfClass:[NSArray class]]
            ? [evidence objectForKey:@"mutation_records"] : [NSArray array]);
        NSDictionary *failure = nil;
        if ([innerFacts isKindOfClass:[NSDictionary class]]) [facts addEntriesFromDictionary:innerFacts];
        [facts setObject:(toolName != nil ? toolName : @"") forKey:@"capability"];
        [facts setObject:(withheldFingerprint != nil ? withheldFingerprint : @"") forKey:@"withheld_result_fingerprint"];
        if ([[evidence objectForKey:@"code"] isKindOfClass:[NSString class]])
            [facts setObject:[evidence objectForKey:@"code"] forKey:@"retention_code"];
        if ([facts objectForKey:@"stage"] == nil) [facts setObject:@"RETENTION" forKey:@"stage"];
        if (![invariant isKindOfClass:[NSString class]] || [invariant length] == 0U || [invariant isEqualToString:@"NONE"])
            invariant = @"EVIDENCE_RETENTION_REQUIRED";
        if ([records count] > 0U || [[evidence objectForKey:@"mutation"] isEqual:@"DECLARED"])
            failure = PCRefusalPartialCommit(@"SESSION_EVIDENCE", @"BINARY_LAB_EVIDENCE_RETENTION_FAILED", invariant, records, facts,
                ([innerError isKindOfClass:[NSString class]] && [innerError length] > 0U ? innerError
                    : @"The tool executed but its result could not be retained as Binary Lab evidence; the result is withheld."));
        else
            failure = PCRefusalHostWithMutation(@"SESSION_EVIDENCE", @"BINARY_LAB_EVIDENCE_RETENTION_FAILED", invariant, facts, PC_MUT_UNKNOWN, nil,
                ([innerError isKindOfClass:[NSString class]] && [innerError length] > 0U ? innerError
                    : @"The tool executed but its result could not be retained as Binary Lab evidence; the result is withheld."));
        [extras setObject:[NSNumber numberWithBool:YES] forKey:@"binary_lab_tool_execution_succeeded"];
        [extras setObject:@"BINARY_LAB_EVIDENCE_RETENTION_FAILED" forKey:@"binary_lab_evidence_code"];
        [extras setObject:(withheldFingerprint != nil ? withheldFingerprint : @"") forKey:@"withheld_result_fingerprint"];
        while ((truthKey = [truthEnumerator nextObject]) != nil) {
            id truthValue = [evidence objectForKey:truthKey];
            if (truthValue != nil) [extras setObject:truthValue forKey:truthKey];
        }
        if ([evidenceIdentifier isKindOfClass:[NSString class]] && [evidenceIdentifier length] > 0U)
            [extras setObject:evidenceIdentifier forKey:@"binary_lab_evidence_identifier"];
        [outcome setEvidenceRetained:NO];
        [outcome setHostDefect:[NSString stringWithFormat:@"BINARY_LAB_EVIDENCE_RETENTION_FAILED for %@", (toolName != nil ? toolName : @"?")]];
        failure=PCRefusalWithExtras(failure, extras);
        /* The original successful tool has already run; retention's records
         * alone do not account for the whole call. */
        NSMutableArray *known=[NSMutableArray arrayWithArray:PCGWKnownRetentionEffects(toolResult)];
        [known addObjectsFromArray:PCGWKnownRetentionEffects(evidence)];
        return PCRefusalAddingKnownEffects(failure, known, YES);
    }
}

/* ------------------------------------------------------------------------------------------------ contained dispatch */

/* Session: -executeContainedSessionToolNamed:... (the former @try/@catch of -executeSessionToolNamed:).  No return inside
 * @try: every exit assigns `result` and breaks out of the single do-while.  Returns the result BEFORE the crossing is applied
 * by the caller (the Session's canonicalToolResultForToolName: calls inside it are the same single crossing: here the caller
 * crosses once, which is equivalent because every path ends in exactly one crossing). */
- (NSDictionary *)containedDispatchOfTool:(NSString *)toolName arguments:(NSDictionary *)arguments turn:(unsigned int)turn
                                  outcome:(PCConductorGatewayOutcome *)outcome crossing:(NSMutableDictionary *)crossing
                     recoveredTransaction:(NSString *)recoveredTransaction expectedCall:(NSDictionary *)expectedCall operation:(const void *)operation
{
    NSDictionary * volatile result = nil;
    NSDictionary * volatile crossArguments = arguments;
    @try {
        do {
            NSDictionary *executed = nil;
            NSDictionary *decision = nil;
            const char *capability = [toolName UTF8String];
            BOOL stop = ([_routes gatewayStopRequested] ? YES : NO);
            const char *classCode = NULL, *classText = NULL;

            /* G-CONTRACT C0: the class gate is the offer's own predicate (defence: an unoffered name never reaches it). */
            if (pc_cgw_class_refusal(capability, &_offerPolicy, &classCode, &classText) != 0 && classCode != NULL) {
                NSString *code = [NSString stringWithUTF8String:classCode], *text = [NSString stringWithUTF8String:classText];
                if ([code isEqualToString:@"WEB_SEARCH_UNAVAILABLE"])
                    result = PCGWEnvironmentRefusal(code, PC_DISP_CAPABILITY_ADMISSIBILITY, text, nil);
                else
                    result = PCGWPolicyRefusal(code, text);
                break;
            }

            /* S6: the Ask-mode web approval follows the class gate (as in the retiring session): per call, the user's answer; unanswered is declined. */
            if (PCCanonicalCapabilityRequiresIntent(capability, "web_research") && [_routes respondsToSelector:@selector(gatewayWebResearchApprovedForToolNamed:arguments:)] &&
                ![(id)_routes gatewayWebResearchApprovedForToolNamed:toolName arguments:arguments]) {
                result = PCGWEnvironmentRefusal(@"WEB_RESEARCH_NOT_APPROVED", PC_DISP_CAPABILITY_ADMISSIBILITY, @"The user declined this Ask-mode external web research request.", nil);
                break;
            }

            /* Authority tiers (19 Dec 2026): a run_command that names target_paths outside the workspace is admitted per the tier
             * (High yes, Medium the user's answer for this call, Low no).  Asked for every run_command so the answer always belongs
             * to this call's dispatch. */
            if ([toolName isEqualToString:@"run_command"] && [_routes respondsToSelector:@selector(gatewayCommandTargetApprovedForToolNamed:arguments:)] &&
                ![(id)_routes gatewayCommandTargetApprovedForToolNamed:toolName arguments:arguments]) {
                result = PCGWEnvironmentRefusal(@"COMMAND_TARGET_NOT_APPROVED", PC_DISP_CAPABILITY_ADMISSIBILITY,
                    @"This command names target_paths outside the workspace and was not admitted: at Medium authority the user declined this command; at Low authority Pantheon investigates and recommends but does not change the machine (the user raises the authority setting to proceed). Commands without target_paths remain available.", nil);
                break;
            }

            decision = [_policy decisionForAgentToolNamed:toolName
                                                arguments:arguments
                                              allowWrites:(_offerPolicy.authority.allow_writes ? YES : NO)
                                    cancellationRequested:stop];
            if (![[decision objectForKey:@"allowed"] boolValue]) {
                NSMutableDictionary *refusal = [NSMutableDictionary dictionaryWithDictionary:decision];
                [refusal removeObjectForKey:@"allowed"];
                [refusal setObject:[NSNumber numberWithBool:NO] forKey:@"ok"];
                [refusal setObject:([decision objectForKey:@"message"] != nil ? [decision objectForKey:@"message"]
                                                                              : @"Action denied by policy.") forKey:@"error"];
                if ([decision objectForKey:@"code"] != nil) [refusal setObject:[decision objectForKey:@"code"] forKey:@"policy_code"];
                result = refusal;
                break;
            }

            /* LT (Haiku W1-04-006 ...): a Stop that landed since the policy sampled the flag is honoured immediately before
             * dispatch, with the policy's own cancellation refusal. */
            if ([_routes gatewayStopRequested]) {
                NSDictionary *stopDecision = [_policy decisionForAgentToolNamed:toolName arguments:arguments allowWrites:NO
                                                      cancellationRequested:YES];
                NSMutableDictionary *refusal = [NSMutableDictionary dictionaryWithDictionary:stopDecision];
                [refusal removeObjectForKey:@"allowed"];
                [refusal setObject:[NSNumber numberWithBool:NO] forKey:@"ok"];
                [refusal setObject:([stopDecision objectForKey:@"message"] != nil ? [stopDecision objectForKey:@"message"]
                                                                                  : @"USER_PAUSE_REQUESTED: no new tool action was started.") forKey:@"error"];
                if ([stopDecision objectForKey:@"code"] != nil) [refusal setObject:[stopDecision objectForKey:@"code"] forKey:@"policy_code"];
                result = refusal;
                break;
            }

            /* RD-14 S3(d) (amend-final M3.2): the call's own journal is bracketed by sequence number. */
            [crossing setObject:[NSNumber numberWithUnsignedLong:pc_mj_last_seq()] forKey:@"journal_seq_before"];
            BOOL stoppedAtAdmission=NO;
            if (![_routes gatewayBeginDispatchForTool:toolName policy:&_offerPolicy outcome:outcome stopped:&stoppedAtAdmission]) {
                if (stoppedAtAdmission) {
                    NSDictionary *stopDecision=[_policy decisionForAgentToolNamed:toolName arguments:arguments allowWrites:NO
                        cancellationRequested:YES];
                    NSMutableDictionary *refusal=[NSMutableDictionary dictionaryWithDictionary:stopDecision];
                    [refusal removeObjectForKey:@"allowed"];
                    [refusal setObject:[NSNumber numberWithBool:NO] forKey:@"ok"];
                    [refusal setObject:([stopDecision objectForKey:@"message"] ?: @"USER_PAUSE_REQUESTED: no new tool action was started.") forKey:@"error"];
                    if ([stopDecision objectForKey:@"code"]!=nil) [refusal setObject:[stopDecision objectForKey:@"code"] forKey:@"policy_code"];
                    result=refusal;
                } else result=PCGWEnvironmentRefusal(@"PERMISSION_REVOKED", PC_DISP_CAPABILITY_ADMISSIBILITY, @"The user changed permission after this call was offered; it was not started.", nil);
                break;
            }
            /* C14-07: the route is the authority row's implementation_route; no name list selects it. */
            if (recoveredTransaction!=nil) {
                NSString *why=nil;
                executed=[_transaction continueRecoveredReconciliation:recoveredTransaction expectedCall:expectedCall operation:operation reason:&why];
                if (executed==nil) {
                    executed=PCGWHostFaultUnknown((why!=nil?why:@"RECOVERED_TRANSACTION_UNAVAILABLE"), @"RECOVERED_TRANSACTION_PROVEN",
                        [NSDictionary dictionaryWithObject:toolName forKey:@"capability"], @"The interrupted scientific transaction could not safely continue.");
                    [outcome setHostDefect:(why!=nil?why:@"RECOVERED_TRANSACTION_UNAVAILABLE")];
                }
            } else if (PCCanonicalCapabilityRouteIs(capability, PCCAP_ROUTE_CONDUCTOR_NOTEBOOK)) {
                NSString *routeDefect = nil;
                BOOL notebookOnlyUncertain=NO; NSArray *notebookScopePaths=nil;
                if ([_routes respondsToSelector:@selector(gatewayExecuteNotebookToolNamed:arguments:turn:defect:notebookOnlyUncertain:notebookScopePaths:)])
                    executed = [(id)_routes gatewayExecuteNotebookToolNamed:toolName arguments:arguments turn:turn defect:&routeDefect notebookOnlyUncertain:&notebookOnlyUncertain notebookScopePaths:&notebookScopePaths];
                else if ([_routes respondsToSelector:@selector(gatewayExecuteNotebookToolNamed:arguments:turn:defect:notebookOnlyUncertain:)])
                    executed = [(id)_routes gatewayExecuteNotebookToolNamed:toolName arguments:arguments turn:turn defect:&routeDefect notebookOnlyUncertain:&notebookOnlyUncertain];
                else executed = [_routes gatewayExecuteNotebookToolNamed:toolName arguments:arguments turn:turn defect:&routeDefect];
                if (notebookOnlyUncertain) {
                    [crossing setObject:[NSNumber numberWithBool:YES] forKey:@"notebook_owner_scoped_uncertainty"];
                    if (notebookScopePaths!=nil) [crossing setObject:notebookScopePaths forKey:@"notebook_owner_scope_paths"];
                }
                if (routeDefect != nil) [outcome setHostDefect:routeDefect];
            } else if (PCCanonicalCapabilityRouteIs(capability, PCCAP_ROUTE_CONDUCTOR_RETAINED_RESULT) && _offerPolicy.connected.retained_result_read) {
                NSString *routeDefect = nil;
                executed = [_routes gatewayExecuteRetainedResultReadWithArguments:arguments turn:turn defect:&routeDefect];
                if (routeDefect != nil) [outcome setHostDefect:routeDefect];
            } else if (PCCanonicalCapabilityRouteIs(capability, PCCAP_ROUTE_CONDUCTOR_REFERENCE_PAGE) && _offerPolicy.connected.reference_page_read) {
                NSString *routeDefect = nil;
                executed = [_routes gatewayExecuteReferencePageReadWithArguments:arguments turn:turn defect:&routeDefect];
                if (routeDefect != nil) [outcome setHostDefect:routeDefect];
            } else if (PCCanonicalCapabilityRouteIs(capability, PCCAP_ROUTE_EXECUTOR_AGENT)) {
                executed = [_executor executeAgentToolNamed:toolName arguments:arguments];
            } else if (PCCanonicalCapabilityRouteIs(capability, PCCAP_ROUTE_EXECUTOR_READ)) {
                executed = [_executor executeReadOnlyToolNamed:toolName arguments:arguments];
            } else {
                /* A Session route or an unrecognised route: not connected. */
                result = PCRefusalWithExtras(PCGWHostFaultUnknown(@"CAPABILITY_ROUTE_NOT_CONNECTED", @"CAPABILITY_ROUTE_CONNECTED",
                    [NSDictionary dictionaryWithObject:toolName forKey:@"capability"],
                    @"The capability's implementation route is not connected through the conductor gateway; it was not dispatched."),
                    [NSDictionary dictionaryWithObjectsAndKeys:@"HOST_INCONSISTENCY", @"outcome_class", @"HOST_INCONSISTENCY", @"outcomeClass", nil]);
                [outcome setDispatched:NO];
                [outcome setHostDefect:@"CAPABILITY_ROUTE_NOT_CONNECTED"];
                break;
            }
            [crossing setObject:[NSNumber numberWithUnsignedLong:pc_mj_last_seq()] forKey:@"journal_seq_after"];
            [crossing setObject:[NSNumber numberWithUnsignedInt:pc_mj_depth()] forKey:@"journal_depth_after"];

            /* The canonical envelope is attached AFTER the evidence owner has retained the result; the mutation-journal
             * bracket above was sampled before retention. */
            /* S6: the build-project ledger step (a successful Build after retained edits can capture a post-Build source checkpoint) happens BEFORE the evidence owner
             * retains the result, as in the retiring session; the conductor owns the ledger. */
            if ([_routes respondsToSelector:@selector(gatewayDecorateExecutedResult:toolName:)])
                executed = [(id)_routes gatewayDecorateExecutedResult:executed toolName:toolName];
            /* The runtime owner can attest that it actually ran and captured a
             * fresh process. A new callback or retained evidence ID alone does
             * not establish a new scientific observation. */
            if (([toolName isEqualToString:@"binary_lab_capture_runtime_observation"] ||
                 [toolName isEqualToString:@"binary_lab_capture_network_evidence"]) && [[executed objectForKey:@"ok"] boolValue]) {
                id payload=[executed objectForKey:@"result"];
                if ([payload isKindOfClass:[NSDictionary class]] && [[payload objectForKey:@"ownerIndependentMeasurement"] boolValue])
                    [outcome setOwnerEstablishedObservation:YES];
            }
            executed = [self resultByRecordingEvidenceForTool:toolName arguments:arguments result:executed outcome:outcome];
            result = executed;
        } while (0);
    }
    @catch (id exception) {
        pc_mj_journal unwound;
        NSDictionary *abandoned = nil;
        memset(&unwound, 0, sizeof unwound);
        (void)pc_mj_unwind(0U, &unwound);
        abandoned = [_executor abandonScientificCommitScopeToDepth:0U];
        result = [self recordCapabilityExecutionException:exception capability:toolName arguments:crossArguments
                                                  journal:&unwound abandoned:abandoned];
        [outcome setHostDefect:@"CAPABILITY_EXECUTION_EXCEPTION"];
    }
    return result;
}

/* ------------------------------------------------------------------------------------------------------ THE gateway */

/* Session: -executeSessionToolNamed:rawArguments:parsedArguments:callIdentifier:turn:... (G5C16 THE gateway). */
- (PCConductorGatewayOutcome *)executeCallNamed:(NSString *)toolName rawArguments:(id)rawArguments turn:(unsigned int)turn
                                 callIdentifier:(NSString *)callIdentifier
{
    return [self executeCallNamed:toolName rawArguments:rawArguments turn:turn callIdentifier:callIdentifier recoveredTransaction:nil journalHash:nil providerIdentity:nil];
}

- (PCConductorGatewayOutcome *)executeCallNamed:(NSString *)toolName rawArguments:(id)rawArguments turn:(unsigned int)turn
                                 callIdentifier:(NSString *)callIdentifier journalHash:(NSString *)journalHash
{
    return [self executeCallNamed:toolName rawArguments:rawArguments turn:turn callIdentifier:callIdentifier recoveredTransaction:nil journalHash:journalHash providerIdentity:nil];
}

- (PCConductorGatewayOutcome *)continueRecoveredReconciliationNamed:(NSString *)toolName rawArguments:(id)rawArguments
    turn:(unsigned int)turn callIdentifier:(NSString *)callIdentifier transaction:(NSString *)transaction journalHash:(NSString *)journalHash
{
    return [self executeCallNamed:toolName rawArguments:rawArguments turn:turn callIdentifier:callIdentifier recoveredTransaction:transaction journalHash:journalHash providerIdentity:nil];
}

- (PCConductorGatewayOutcome *)executeCallNamed:(NSString *)toolName rawArguments:(id)rawArguments turn:(unsigned int)turn
    callIdentifier:(NSString *)callIdentifier journalHash:(NSString *)journalHash providerIdentity:(NSDictionary *)providerIdentity
{
    return [self executeCallNamed:toolName rawArguments:rawArguments turn:turn callIdentifier:callIdentifier recoveredTransaction:nil journalHash:journalHash providerIdentity:providerIdentity];
}
- (PCConductorGatewayOutcome *)continueRecoveredReconciliationNamed:(NSString *)toolName rawArguments:(id)rawArguments
    turn:(unsigned int)turn callIdentifier:(NSString *)callIdentifier transaction:(NSString *)transaction journalHash:(NSString *)journalHash providerIdentity:(NSDictionary *)providerIdentity
{
    return [self executeCallNamed:toolName rawArguments:rawArguments turn:turn callIdentifier:callIdentifier recoveredTransaction:transaction journalHash:journalHash providerIdentity:providerIdentity];
}

- (PCConductorGatewayOutcome *)executeCallNamed:(NSString *)toolName rawArguments:(id)rawArguments turn:(unsigned int)turn
    callIdentifier:(NSString *)callIdentifier recoveredTransaction:(NSString *)recoveredTransaction journalHash:(NSString *)journalHash providerIdentity:(NSDictionary *)providerIdentity
{
    PCGatewayOperationCustody *custody=nil, *published=nil;
    PCGatewayOperationCleanup cleanup;
    PCConductorGatewayOutcome *result=nil;
    pc_ln_operation_token token;
    NSString *why=nil;
    BOOL begun=NO;
    int oldCancel, finishCancel;
    memset(&token,0,sizeof(token)); memset(&cleanup,0,sizeof(cleanup));
    if (pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&oldCancel)!=0) return nil;
    @try {
        @synchronized(self) {
            if (!_closing && _operationCustody==nil && _transaction!=nil) {
                custody=[[PCGatewayOperationCustody alloc] initWithGateway:self transaction:_transaction routes:_routes executor:_executor];
                _operationCustody=[custody retain];
            }
        }
    } @catch (id exception) {
        @synchronized(self) { if (_operationCustody==custody) { published=_operationCustody; _operationCustody=nil; } }
        [published release]; [custody release];
        (void)pthread_setcancelstate(oldCancel,NULL);
        @throw;
    }
    cleanup.custody=custody; cleanup.token=&token; cleanup.ownsLocal=(custody!=nil);
    pthread_cleanup_push(PCGatewayOperationCancelled,&cleanup);
    @try {
        (void)pthread_setcancelstate(oldCancel,NULL);
        pthread_testcancel();
        if (custody==nil || ![custody->transaction beginLeaseOperation:&token reason:&why]) {
            result=[[[PCConductorGatewayOutcome alloc] init] autorelease];
            [result setResult:PCRefusalHost(@"SESSION",@"C02_OPERATION_NOT_AUTHORIZED",@"C02_OPERATION_AVAILABLE",nil,
                (why!=nil ? why : @"The transaction operation is unavailable; no new call was dispatched."))];
            [result setHostDefect:@"C02_OPERATION_NOT_AUTHORIZED"];
        } else {
            begun=YES;
            @try { result=[self executeCallBodyNamed:toolName rawArguments:rawArguments turn:turn callIdentifier:callIdentifier recoveredTransaction:recoveredTransaction journalHash:journalHash providerIdentity:providerIdentity operation:&token]; }
            @finally { [custody->transaction setCurrentCallContext:nil]; }
            if (PCGWUnsettledOwnerException([result result])) {
                custody->uncertain=YES;
                if ([custody->transaction restrictLeaseOperationToPublication:&token]) {
                    custody->pendingToken=token;
                    memset(&token,0,sizeof(token));
                } else (void)[custody->transaction abandonLeaseOperation:&token reason:NULL];
            }
            [custody->transaction setNumericIssues:nil];
        }
        if (pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&finishCancel)!=0) {
            finishCancel=oldCancel;
            if (custody!=nil && token.guard!=NULL) { custody->uncertain=YES; (void)[custody->transaction abandonLeaseOperation:&token reason:NULL]; }
        }
        if (begun && !custody->uncertain && token.guard!=NULL && ![custody->transaction endLeaseOperation:&token reason:&why]) custody->uncertain=YES;
        if (custody!=nil && !custody->uncertain) {
            @synchronized(self) { custody->completed=YES; if (_operationCustody==custody) { published=_operationCustody; _operationCustody=nil; } }
            [published release];
        }
    } @catch (id exception) {
        (void)pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,NULL);
        if (custody!=nil && (begun || token.guard!=NULL)) {
            custody->uncertain=YES;
            if (token.guard!=NULL) (void)[custody->transaction abandonLeaseOperation:&token reason:NULL];
        } else if (custody!=nil) [self cancelPublishedOperation:custody active:NO];
        if (cleanup.ownsLocal) { cleanup.ownsLocal=0; [custody release]; }
        cleanup.custody=nil;
        (void)pthread_setcancelstate(oldCancel,NULL);
        @throw;
    }
    pthread_cleanup_pop(0);
    if (custody!=nil && custody->uncertain) {
        if (!PCGWUnsettledOwnerException([result result])) {
            result=[[[PCConductorGatewayOutcome alloc] init] autorelease];
            [result setResult:PCGWHostFaultUnknown(@"C02_OPERATION_UNCERTAIN",@"C02_OPERATION_SETTLED",nil,
                (why!=nil ? why : @"The transaction operation did not settle; its effects may be unresolved."))];
        }
        [result setHostDefect:@"C02_OPERATION_UNCERTAIN"];
    }
    if (cleanup.ownsLocal) { cleanup.ownsLocal=0; [custody release]; }
    (void)pthread_setcancelstate(finishCancel,NULL);
    return result;
}

- (PCConductorGatewayOutcome *)executeCallBodyNamed:(NSString *)toolName rawArguments:(id)rawArguments turn:(unsigned int)turn
    callIdentifier:(NSString *)callIdentifier recoveredTransaction:(NSString *)recoveredTransaction journalHash:(NSString *)journalHash providerIdentity:(NSDictionary *)providerIdentity operation:(const void *)operation
{
    if (_transaction!=nil) [_transaction setNumericIssues:nil];
    PCConductorGatewayOutcome *outcome = [[[PCConductorGatewayOutcome alloc] init] autorelease];
    NSMutableDictionary *crossing = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithUnsignedInt:turn], @"turn",
        (callIdentifier != nil ? callIdentifier : @""), @"call_id",
        (_workspaceRoot != nil ? _workspaceRoot : @""), @"workspace_root",
        @PC_SOURCE_TREE_FINGERPRINT, @"source_tree_fingerprint", nil];
    if ([providerIdentity isKindOfClass:[NSDictionary class]]) [crossing setObject:providerIdentity forKey:@"provider_identity"];
    NSDictionary *modelArguments = nil, *identityArguments = nil, *arguments = nil;
    NSDictionary *numericTokens=nil, *numericIssues=nil;
    NSArray *nonfinitePaths=nil;
    NSString *argumentError = nil;
    BOOL named = [toolName isKindOfClass:[NSString class]];
    BOOL journaled = NO;

    /* The raw arguments are parsed once; no refusal is decided on them before the name (amend-contract 1.3 items 1-3). */
    if (rawArguments == nil || ([rawArguments isKindOfClass:[NSString class]] && [(NSString *)rawArguments length] == 0U)) {
        modelArguments = [NSDictionary dictionary];
    } else if ([rawArguments isKindOfClass:[NSDictionary class]]) {
        modelArguments = rawArguments;
    } else {
        id argumentObject = ([rawArguments isKindOfClass:[NSString class]]
            ? [PCJSON parseJSONString:rawArguments numericTokens:&numericTokens nonfinitePaths:&nonfinitePaths error:&argumentError] : nil);
        if ([argumentObject isKindOfClass:[NSDictionary class]]) modelArguments = argumentObject;
    }
    if (modelArguments!=nil && named) {
        NSDictionary *record=[PCCapabilityDefinitions recordNamed:toolName];
        NSDictionary *schema=[record objectForKey:@"parameters"];
        if ([schema isKindOfClass:[NSDictionary class]])
            modelArguments=[PCCapabilityRegistry argumentsByNormalisingIntegers:modelArguments schema:schema
                numericTokens:numericTokens strictCallLimits:PCToolDeclaresCallLimits(toolName) issues:&numericIssues];
    }
    /* A nonfinite parser placeholder is permitted only for a declared integer
     * whose exact-token issue will be refused by C02 before dispatch. */
    for (NSArray *path in nonfinitePaths) if ([numericIssues objectForKey:path]==nil) {
        modelArguments=nil; argumentError=@"Number out of range"; break;
    }
    if (_transaction!=nil) [_transaction setNumericIssues:numericIssues];
    /* A rejected exact-number issue may have a rounded Foundation value or a
     * nonfinite placeholder. Bind its raw input fingerprint instead of
     * recording that approximation as the model's numeric value. */
    if (modelArguments!=nil && [numericIssues count]>0U) {
        NSString *rawText=([rawArguments isKindOfClass:[NSString class]] ? rawArguments : [PCJSON stringify:rawArguments]);
        NSString *digest=[PCTransactionAdapter sha256ForString:rawText];
        if (digest==nil) {
            modelArguments=nil; argumentError=@"Numeric argument identity could not be encoded";
            identityArguments=[NSDictionary dictionaryWithObject:PCGWUnparsedFingerprint(rawArguments) forKey:@"$unparsed_arguments"];
        } else identityArguments=[NSDictionary dictionaryWithObject:digest forKey:@"$invalid_numeric_sha256"];
    } else identityArguments = (modelArguments != nil ? modelArguments
        : [NSDictionary dictionaryWithObject:PCGWUnparsedFingerprint(rawArguments) forKey:@"$unparsed_arguments"]);
    if (_transaction == nil || _executor == nil) {
        return [self finishOutcome:outcome crossing:crossing tool:toolName arguments:identityArguments
                            result:PCRefusalHost(@"SESSION", @"TRANSACTION_ENGINE_UNAVAILABLE", @"TRANSACTION_ENGINE_AVAILABLE",
                                [NSDictionary dictionaryWithObject:(named ? toolName : @"") forKey:@"capability"],
                                @"The lineage transaction engine is not bound; the call result was not admitted.")
                            defect:@"TRANSACTION_ENGINE_UNAVAILABLE"];
    }
    /* Preserve the actual model-side argument identity before reference and
     * sentinel resolution, so an interrupted call can be matched exactly. */
    NSString *originArguments=[PCTransactionAdapter canonicalStringForValue:identityArguments];
    if (originArguments!=nil) [crossing setObject:originArguments forKey:@"origin_arguments_json"];
    [crossing setObject:PCGWStableSHA256Hex(identityArguments) forKey:@"origin_arguments_sha256"];
    if (([toolName isEqualToString:@"binary_lab_revise_hypothesis"] ||
         (named && PCBinaryLabMutationSemanticsLookup([toolName UTF8String])!=NULL)) &&
        [journalHash isKindOfClass:[NSString class]] && [journalHash length]==64U)
        [crossing setObject:journalHash forKey:@"origin_arguments_sha256"];
    if (([toolName isEqualToString:@"run_tests"] || [toolName isEqualToString:@"run_command"] || [toolName isEqualToString:@"build_project"] || [toolName isEqualToString:@"clean_project"] || [toolName isEqualToString:@"binary_lab_request_capability"]) && [journalHash isKindOfClass:[NSString class]] && [journalHash length]==64U)
    {
        [crossing setObject:journalHash forKey:@"journal_hash"];
        if ([_owner lineageIdentifier]!=nil) [crossing setObject:[_owner lineageIdentifier] forKey:@"lineage_id"];
    }
    [_transaction setCurrentCallContext:[NSDictionary dictionaryWithDictionary:crossing]];   /* D2: turn/call_id for REGISTRY_GAP records */

    /* amend-final M3.3 item 5(a): GATEWAY_ENTRY.  No journal or commit scope may be open when a call enters. */
    {
        unsigned int journalDepth = pc_mj_depth();
        unsigned int scopeDepth = [_executor scientificCommitScopeDepth];
        if (journalDepth != 0U || scopeDepth != 0U) {
            NSDictionary *fault = [_executor hostFault:@"MUTATION_SCOPE_UNBALANCED" invariant:@"MUTATION_SCOPE_BALANCED"
                    facts:[NSDictionary dictionaryWithObjectsAndKeys:@"GATEWAY_ENTRY", @"stage",
                        [NSNumber numberWithUnsignedInt:journalDepth], @"journal_depth",
                        [NSNumber numberWithUnsignedInt:scopeDepth], @"commit_scope_depth",
                        (named ? toolName : @""), @"capability", nil]
                    message:@"A mutation scope was still open when a capability call entered the gateway; nothing was dispatched."];
            return [self finishOutcome:outcome crossing:crossing tool:toolName arguments:identityArguments result:fault
                                defect:@"MUTATION_SCOPE_UNBALANCED_AT_GATEWAY_ENTRY"];
        }
    }

    /* 1. TOOL_EXPLICITLY_PROHIBITED_BY_USER (amend-contract 1.3 item 1; emitter SESSION).  Empty in the conductor. */
    if ([self isProhibited:toolName]) {
        NSDictionary *refusal = PCRefusalWithExtras(PCGWModelRefusal(@"TOOL_EXPLICITLY_PROHIBITED_BY_USER", PC_PROV_MODEL_CHOICE,
                    PC_DISP_CAPABILITY_ADMISSIBILITY,
                    [NSString stringWithFormat:@"The user explicitly prohibited the '%@' operation for this task.", toolName]),
                [NSDictionary dictionaryWithObjectsAndKeys:@"TOOL_EXPLICITLY_PROHIBITED_BY_USER", @"policy_code",
                    [NSNumber numberWithUnsignedInt:(unsigned int)[toolName length]], @"requested_name_utf16_length", nil]);
        return [self finishOutcome:outcome crossing:crossing tool:toolName arguments:identityArguments result:refusal defect:nil];
    }

    /* 2. C14-01 / INV-6: only a capability offered in this model request can run (amend-contract 1.3 item 2). */
    if (!named || ![self isAdvertised:toolName] ||
        (recoveredTransaction == nil && [toolName isEqualToString:@"binary_lab_request_kext_decompilation"] &&
         ![[NSUserDefaults standardUserDefaults] boolForKey:PCPharosEnabledDefaultsKey])) {
        NSDictionary *refusal = PCRefusalWithExtras(PCGWModelRefusal(@"CAPABILITY_NOT_ADVERTISED", PC_PROV_MODEL_CHOICE,
                    PC_DISP_CAPABILITY_ADMISSIBILITY,
                    [NSString stringWithFormat:@"'%@' was not offered in this request; only an offered capability can be invoked.",
                        (named ? toolName : @"<unnamed>")]),
                [NSDictionary dictionaryWithObject:[NSNumber numberWithUnsignedInt:(unsigned int)(named ? [toolName length] : 0U)]
                                            forKey:@"requested_name_utf16_length"]);
        return [self finishOutcome:outcome crossing:crossing tool:(named ? toolName : @"") arguments:identityArguments result:refusal defect:nil];
    }

    /* 3. the arguments must parse to a JSON object (amend-contract 1.3 item 3). */
    if (modelArguments == nil) {
        NSDictionary *refusal = PCGWModelRefusal(@"CAPABILITY_ARGUMENTS_NOT_JSON", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION,
                (argumentError != nil ? argumentError : @"Tool arguments were not a JSON object."));
        return [self finishOutcome:outcome crossing:crossing tool:toolName arguments:identityArguments result:refusal defect:nil];
    }
    arguments = modelArguments;

    /* Establish the authority-backed storage location before any rebind (Session). */
    {
        NSString *adapterReason=nil;
        if (![_executor setTransactionAdapter:_transaction reason:&adapterReason]) {
            NSDictionary *fault=PCGWHostFaultUnknown(@"C02_ADAPTER_BINDING_UNAVAILABLE",@"C02_ADAPTER_BINDING_CURRENT",nil,
                (adapterReason!=nil ? adapterReason : @"The transaction binding could not be established."));
            return [self finishOutcome:outcome crossing:crossing tool:toolName arguments:identityArguments result:fault defect:@"C02_ADAPTER_BINDING_UNAVAILABLE"];
        }
    }
    [_executor setLineageOwner:_owner];
    if (_investigationIdentifier != nil) {
        /* G5C16 RD-3 S-3 (amend-provenance 2.3): the run-scoped bound identity is re-asserted first (equal value: no-op), then
         * the required investigation is re-activated.  A write-once violation or a failed re-activation is a host fault. */
        NSString *bindReason = nil;
        BOOL bound = [_executor bindBinaryLabRunInvestigationIdentifier:_investigationIdentifier reason:&bindReason];
        BOOL rebound = (bound ? [_executor setBinaryLabRequiredInvestigationIdentifier:_investigationIdentifier] : NO);
        if (!bound || !rebound) {
            NSString *runBound = [_executor binaryLabRunBoundInvestigationIdentifier];
            NSDictionary *fault = [_executor hostFault:@"CONTINUATION_BINARY_LAB_INVESTIGATION_BINDING_FAILED"
                invariant:([bindReason isEqualToString:@"RUN_BOUND_INVESTIGATION_WRITE_ONCE"]
                    ? @"RUN_BOUND_INVESTIGATION_WRITE_ONCE" : @"BOUND_INVESTIGATION_MANIFEST_VALID")
                facts:[NSDictionary dictionaryWithObjectsAndKeys:
                    (runBound != nil ? runBound : @""), @"run_bound_id",
                    _investigationIdentifier, @"conductor_bound_id",
                    @"PER_CALL_REBIND", @"stage",
                    (bindReason != nil ? bindReason : @""), @"bind_reason", nil]
                mutation:(bound ? [_executor binaryLabHostOpenMutation] : PC_MUT_NONE)
                message:@"Pantheon Code could not reopen the exact predecessor Binary Lab investigation under current retained workspace/lifecycle authority. Creation or use of another investigation is refused."];
            return [self finishOutcome:outcome crossing:crossing tool:toolName arguments:identityArguments result:fault
                                defect:@"CONTINUATION_BINARY_LAB_INVESTIGATION_BINDING_FAILED"];
        }
    }
    [_executor setAgentWritesAuthorized:NO];   /* the final synchronized grant sets this at dispatch */
    [_executor setBinaryLabTaskWebResearchAuthorized:(_offerPolicy.authority.allow_web_research ? YES : NO)
                                     toolsAvailable:YES searchProviderAvailable:(_offerPolicy.authority.web_tools_available ? YES : NO)]; /* fetch is independent of search configuration */

    /* 4. R6 typed admission of a direct capability before dispatch (mechanisms 2.2.4 step 3).  A MALFORMED (or host) envelope
     *    is returned at once: it carries the crossing token.  Journaled capabilities are validated by pc_tx_invoke; only the
     *    acquisition-route journaled capabilities are connected (pc_cgw_journaled_dispatch_allowed). */
    journaled = [PCCapabilityRegistry isJournaledCapability:toolName];
    if (journaled && !pc_cgw_journaled_dispatch_allowed([toolName UTF8String], &_offerPolicy.connected)) {
        NSDictionary *fault = PCRefusalWithExtras(PCGWHostFaultUnknown(@"JOURNALED_ROUTE_OUTSIDE_CONNECTED_SLICE", @"JOURNALED_ROUTE_CONNECTED",
            [NSDictionary dictionaryWithObject:toolName forKey:@"capability"],
            @"A journaled capability reached the gateway although its owner route is not connected; nothing was dispatched."),
            [NSDictionary dictionaryWithObjectsAndKeys:@"HOST_INCONSISTENCY", @"outcome_class", @"HOST_INCONSISTENCY", @"outcomeClass", nil]);
        return [self finishOutcome:outcome crossing:crossing tool:toolName arguments:modelArguments result:fault
                            defect:@"JOURNALED_ROUTE_OUTSIDE_CONNECTED_SLICE"];
    }
    if (![_transaction offerInstalled] || [_transaction offerAbsenceForCapability:toolName] != (int)PC_TX_ABSENT_NONE) {
        /* The gateway's advertised set and C02's installed vector are one computation; a disagreement is a host defect. */
        NSDictionary *fault = PCGWHostFaultUnknown(@"C02_TOOL_OFFER_NOT_INSTALLED_OR_CAPABILITY_NOT_OFFERED", @"OFFER_INSTALLED_AND_CONSISTENT",
            [NSDictionary dictionaryWithObject:toolName forKey:@"capability"],
            @"The capability was offered by the conductor but not by the bound Contract 02 engine.");
        return [self finishOutcome:outcome crossing:crossing tool:toolName arguments:modelArguments result:fault
                            defect:@"C02_TOOL_OFFER_NOT_INSTALLED_OR_CAPABILITY_NOT_OFFERED"];
    }
    if (!journaled) {
        NSDictionary *admissionArguments=modelArguments;
        /* Strict-schema sentinels encode absent optional fields. Preserve the
         * original identity above, and add only these absence values for C02
         * admission; the owner receives absent fields after sentinel resolution. */
        if ([toolName isEqualToString:@"binary_lab_record_conclusion"]) {
            NSMutableDictionary *normal=[NSMutableDictionary dictionaryWithDictionary:modelArguments];
            for (NSString *key in [NSArray arrayWithObjects:@"summary",@"direction_id",nil]) if ([normal objectForKey:key]==nil) [normal setObject:@"" forKey:key];
            for (NSString *key in [NSArray arrayWithObjects:@"evidence",@"open_questions",@"supersessions",nil])
                if ([normal objectForKey:key]==nil) [normal setObject:[NSArray array] forKey:key];
            for (NSString *arrayKey in [NSArray arrayWithObjects:@"evidence",@"open_questions",nil]) {
                id value=[normal objectForKey:arrayKey];
                if (![value isKindOfClass:[NSArray class]]) continue; /* malformed types still reach admission */
                NSMutableArray *items=[NSMutableArray array];
                for (id item in value) {
                    if (![item isKindOfClass:[NSDictionary class]]) { [items addObject:item]; continue; }
                    NSMutableDictionary *entry=[NSMutableDictionary dictionaryWithDictionary:item];
                    NSArray *keys=([arrayKey isEqual:@"evidence"] ? [NSArray arrayWithObjects:@"statement",@"role",@"claim_semantics",nil] : [NSArray arrayWithObjects:@"question",@"reason",@"assignment_scope_id",nil]);
                    for (NSString *key in keys) if ([entry objectForKey:key]==nil) [entry setObject:@"" forKey:key];
                    [items addObject:entry];
                }
                [normal setObject:items forKey:arrayKey];
            }
            admissionArguments=normal;
        }
        if (([toolName isEqualToString:@"run_tests"] || [toolName isEqualToString:@"binary_lab_request_user_test"]) && [admissionArguments objectForKey:@"direction_id"]==nil) {
            NSMutableDictionary *normal=[NSMutableDictionary dictionaryWithDictionary:admissionArguments];
            [normal setObject:@"" forKey:@"direction_id"]; admissionArguments=normal;
        }
        NSDictionary *admission = [_transaction admitDirectArguments:admissionArguments forCapability:toolName];
        NSDictionary *record;
        if (admission != nil) {
            /* A typed MALFORMED / host / resource envelope: already crossed, returned at once. */
            [self finishOutcome:outcome crossing:crossing tool:toolName arguments:modelArguments result:admission
                         defect:(PCRefusalProvenanceOf(admission)==PC_PROV_HOST && [[admission objectForKey:@"outcome_class"] isEqual:@"HOST_INCONSISTENCY"] ? @"C02_ADMISSION_HOST_FAILURE" : nil)];
            return outcome;
        }
        record = [PCCapabilityDefinitions recordNamed:toolName];
        if (record == nil) {
            NSDictionary *fault = PCGWHostFaultUnknown(@"CANONICAL_CAPABILITY_DEFINITION_MISSING", @"CANONICAL_DEFINITION_PRESENT",
                [NSDictionary dictionaryWithObject:toolName forKey:@"capability"], @"The canonical definition of an offered capability is missing.");
            return [self finishOutcome:outcome crossing:crossing tool:toolName arguments:modelArguments result:fault
                                defect:@"CANONICAL_CAPABILITY_DEFINITION_MISSING"];
        }
        /* the one place a declared sentinel becomes "absent" (mechanisms 2.3) */
        arguments = [PCCapabilityRegistry argumentsByResolvingSentinels:admissionArguments forCanonicalRecord:record];
        if (arguments == nil) {
            NSDictionary *fault = PCGWHostFaultUnknown(@"SENTINEL_RESOLUTION_FAILED", @"SENTINELS_RESOLVABLE",
                [NSDictionary dictionaryWithObject:toolName forKey:@"capability"], @"Declared sentinel resolution failed for an admitted call.");
            return [self finishOutcome:outcome crossing:crossing tool:toolName arguments:modelArguments result:fault
                                defect:@"SENTINEL_RESOLUTION_FAILED"];
        }
    }

    {   /* contained dispatch, then the one crossing */
        NSDictionary *expectedCall=nil;
        if (recoveredTransaction!=nil) {
            if (![toolName isEqualToString:@"binary_lab_revise_hypothesis"] || ![journalHash isKindOfClass:[NSString class]] ||
                [journalHash length]!=64U || originArguments==nil) {
                NSDictionary *fault=PCGWHostFaultUnknown(@"RECOVERED_CALL_IDENTITY_MISMATCH", @"RECOVERED_CALL_IDENTITY_PROVEN",nil,@"The interrupted call could not be bound to its durable decision.");
                return [self finishOutcome:outcome crossing:crossing tool:toolName arguments:arguments result:fault defect:@"RECOVERED_CALL_IDENTITY_MISMATCH"];
            }
            expectedCall=[NSDictionary dictionaryWithObjectsAndKeys:callIdentifier,@"call_id",[NSNumber numberWithUnsignedInt:turn],@"turn",
                originArguments,@"origin_arguments_json",journalHash,@"origin_arguments_sha256",nil];
        }
        NSDictionary *contained=nil;
        BOOL conclusionScope=([toolName isEqualToString:@"binary_lab_record_conclusion"] && [rawArguments isKindOfClass:[NSDictionary class]] &&
            [journalHash isKindOfClass:[NSString class]] && [journalHash length]==64U &&
            [[modelArguments objectForKey:@"direction_id"] isKindOfClass:[NSString class]] && [[modelArguments objectForKey:@"direction_id"] length]>0U);
        BOOL testScope=(([toolName isEqualToString:@"run_tests"] || [toolName isEqualToString:@"binary_lab_request_user_test"] || [toolName isEqualToString:@"binary_lab_request_capability"]) && [rawArguments isKindOfClass:[NSDictionary class]] &&
            [journalHash isKindOfClass:[NSString class]] && [journalHash length]==64U &&
            [[modelArguments objectForKey:@"direction_id"] isKindOfClass:[NSString class]] && [[modelArguments objectForKey:@"direction_id"] length]>0U);
        BOOL executionScope=(([toolName isEqualToString:@"run_tests"] || [toolName isEqualToString:@"run_command"]) && [crossing objectForKey:@"journal_hash"]!=nil);
        BOOL capabilityScope=(testScope && [toolName isEqualToString:@"binary_lab_request_capability"]);
        BOOL buildScope=(([toolName isEqualToString:@"build_project"] || [toolName isEqualToString:@"clean_project"]) && [crossing objectForKey:@"journal_hash"]!=nil);
        if (executionScope) [_executor resetTestExecutionWitness];
        if (executionScope || capabilityScope || buildScope) [_executor setTestExecutionCallContext:crossing];
        if (testScope) [_executor setTestAttributionContext:crossing];
        if (conclusionScope) {
            NSMutableDictionary *origin=[NSMutableDictionary dictionaryWithDictionary:crossing];
            [origin setObject:[modelArguments objectForKey:@"direction_id"] forKey:@"direction_id"];
            [origin setObject:journalHash forKey:@"origin_arguments_sha256"];
            [_executor setConclusionAttributionContext:origin];
        }
        @try { contained=[self containedDispatchOfTool:toolName arguments:arguments turn:turn outcome:outcome crossing:crossing
            recoveredTransaction:recoveredTransaction expectedCall:expectedCall operation:operation]; }
        @finally { if (conclusionScope) [_executor setConclusionAttributionContext:nil]; if (testScope) [_executor setTestAttributionContext:nil]; if (executionScope || capabilityScope || buildScope) [_executor setTestExecutionCallContext:nil]; }
        if (executionScope) {
            NSString *witness=[_executor testExecutionIdentifierForContext:crossing];
            if (witness!=nil) [crossing setObject:witness forKey:@"owner_test_command_id"];
            witness=[_executor testBuildExecutionIdentifierForContext:crossing];
            if (witness!=nil) [crossing setObject:witness forKey:@"owner_test_build_id"];
        }
        return [self finishOutcome:outcome crossing:crossing tool:toolName arguments:arguments result:contained defect:nil];
    }
}

- (void)close
{
    (void)[self closeChecked:NULL];
}

- (BOOL)prepareForTeardown:(NSString **)reason
{
    BOOL ready;
    @synchronized(self) {
        _closing=YES;
        ready=(_operationCustody==nil);
    }
    if (!ready && reason!=NULL) *reason=@"A gateway call is active or its outcome is uncertain; teardown is deferred.";
    return ready;
}

- (void)quarantineUncertainOperation
{
    PCGatewayOperationCustody *custody=nil;
    @synchronized(self) { if (_operationCustody!=nil && ((PCGatewayOperationCustody *)_operationCustody)->uncertain) custody=[_operationCustody retain]; }
    if (custody!=nil) {
        if (custody->pendingToken.guard!=NULL) (void)[custody->transaction abandonLeaseOperation:&custody->pendingToken reason:NULL];
        [custody release];
    }
}

- (BOOL)closeChecked:(NSString **)reason
{
    BOOL closed=YES;
    @synchronized(self) {
        _closing=YES;
        if (_operationCustody!=nil) {
            closed=NO;
            if (reason!=NULL) *reason=@"The gateway call is still active or its outcome is uncertain.";
        } else if (_transaction!=nil && ![_transaction closeChecked:reason]) closed=NO;
        if (closed) {
            [_transaction release]; _transaction=nil;
            [_offerAbsence release]; _offerAbsence=nil;
            [_offeredNames release]; _offeredNames=nil;
            _executor=nil;
        }
    }
    return closed;
}

@end
