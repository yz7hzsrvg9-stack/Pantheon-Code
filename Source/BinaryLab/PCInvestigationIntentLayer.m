#import "PCInvestigationIntentLayer.h"
#import "PCReferenceResolver.h"
#import "PCBinaryLabManager.h"
#import "PCBinaryLabNeedCanonical.h"
#import "../JSON/PCJSON.h"
#import "../Epistemic/PCEpistemicRecordStore.h"
#import "../Epistemic/PCEpistemicLedger.h"
#import "../Stage16/PCTransactionAdapter.h"
#include "../Stage16/PCTransactionCore.h"
#include "../Stage16/PCRefusalRouter.h"
#include "../Stage16/PCAcquisitionCore.h"
#include "../Stage16/PCAcquisitionReceipt.h"   /* S4: owner receipts (return disposition) */
#include "../Tools/PCCapabilityAuthority.h"
#include "PCBinaryLabMutationSemantics.h"
#import "PCBinaryLabExternalEvidenceManager.h"
#import "PCPharosContract.h"
#import "../Tools/PCRefusalDeclaration.h"
#import "../Tools/PCToolExecutor.h"   /* G5C16: PCMutationJournalDictionary, PCCapabilityExecutionExceptionFacts (one classifier) */
#include "../Stage16/PCMutationJournal.h"
#include "../Stage16/PCRefusalProvenance.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <limits.h>
#include <errno.h>
#include <sys/stat.h>

static int PCIILCanonicalTargetIdentity(const char *value, char *output, size_t capacity)
{
    NSString *text=(value!=NULL ? [NSString stringWithUTF8String:value] : nil);
    NSString *bounded=(text!=nil ? PCTXBoundedTargetIdentity(text) : nil);
    const char *utf8=[bounded UTF8String];
    if (utf8==NULL || strlen(utf8)>=capacity) return 0;
    memcpy(output,utf8,strlen(utf8)+1U);
    return 1;
}

@interface NSObject (PCReceiptSettledOrigin)
- (BOOL)receiptSettledOriginTransaction:(NSString *)transaction capability:(NSString *)capability origin:(NSDictionary *)receipt;
- (int)verifyPendingImportTransaction:(NSString *)transaction capability:(NSString *)capability receipt:(NSDictionary *)receipt;
@end
@interface PCBinaryLabManager (PCReceiptUnchangedTransition)
- (BOOL)receiptUnchangedTransitionInInvestigation:(NSString *)investigation transaction:(NSString *)transaction state:(NSString *)stateID status:(NSString *)status prestate:(NSString *)prestate;
- (BOOL)receiptSnapshotWasPrunedForTransaction:(NSString *)transaction;
- (BOOL)receiptRetainedImport:(NSDictionary *)result arguments:(NSDictionary *)arguments ledger:(PCEpistemicLedger *)ledger;
@end
@interface PCBinaryLabManager (PCFirstPrestateRecovery)
- (BOOL)prepareInterruptedFirstPrestateForTransaction:(NSString *)transaction;
@end

@interface PCBinaryLabManager (PCReceiptRead)
- (NSDictionary *)receiptScientificRecord:(NSString *)identifier;
- (BOOL)receiptRepairPacket:(NSDictionary *)result records:(NSArray *)records investigationPath:(NSString *)path identifier:(NSString *)investigation transaction:(NSString *)transaction;
- (NSString *)activeInvestigationPath;
- (NSString *)activeInvestigationIdentifier;
- (BOOL)receiptCapabilityRequest:(NSDictionary *)result records:(NSArray *)records transaction:(NSString *)transaction;
- (BOOL)receiptEvidenceTransition:(NSDictionary *)result records:(NSArray *)records transaction:(NSString *)transaction;
- (BOOL)receiptIndexedScientificResult:(NSDictionary *)result records:(NSArray *)records capability:(NSString *)capability transaction:(NSString *)transaction;
- (NSDictionary *)receiptUserTestRecord:(NSString *)identifier manifestIdentifier:(NSString **)manifestIdentifier;
- (BOOL)receiptAcquisitionReview:(NSDictionary *)result records:(NSArray *)records committed:(BOOL)committed transaction:(NSString *)transaction;
- (BOOL)receiptCompletedAcquisitionTransaction:(const pc_tx_txn *)transaction modelReview:(NSDictionary *)modelReview hostIssued:(BOOL)hostIssued;
- (BOOL)receiptPendingAcquisitionTransaction:(const pc_tx_txn *)transaction;
- (BOOL)receiptOptionalAcquisitionCompileRefusal:(NSDictionary *)refusal transaction:(const pc_tx_txn *)transaction;
@end
@interface NSObject (PCReconstructionReceiptRead)
- (NSDictionary *)receiptReconstructionRecord:(NSString *)identifier directory:(NSString *)directory;
@end


static BOOL PCIILNonEmptyString(id value)
{
    return ([value isKindOfClass:[NSString class]] && [(NSString *)value length] > 0U);
}

static NSArray *PCIILArray(id value)
{
    return ([value isKindOfClass:[NSArray class]] ? value : [NSArray array]);
}

static NSDictionary *PCIILDictionary(id value)
{
    return ([value isKindOfClass:[NSDictionary class]] ? value : [NSDictionary dictionary]);
}

static NSString *PCIILTrimmedString(id value)
{
    if (![value isKindOfClass:[NSString class]]) return @"";
    return [(NSString *)value stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
}

static BOOL PCIILActionableClassification(NSString *classification)
{
    NSString *upper=([classification isKindOfClass:[NSString class]] ? [classification uppercaseString] : @"");
    return ([upper isEqualToString:@"REQUIRED_NOW"] || [upper isEqualToString:@"HIGH_PROBABILITY_NEXT"] ||
            [upper isEqualToString:@"CHEAP_OPPORTUNISTIC"]);
}

/* An armed revision may be adopted only if its submitted question
 * dispositions are present in the retained successor, including a same-call
 * relist's retained statement.  Absence or ambiguity is not proof of commit. */
static BOOL PCIILRevisionDispositionsMatch(NSDictionary *record, NSDictionary *call, NSDictionary *previous)
{
    id submitted=[call objectForKey:@"open_question_dispositions"];
    if (submitted==nil) submitted=[NSArray array]; /* legacy call with no dispositions */
    if (![submitted isKindOfClass:[NSArray class]]) return NO;
    id entries=[record objectForKey:@"openQuestionEntries"];
    if (![entries isKindOfClass:[NSArray class]]) return NO;
    NSMutableSet *seen=[NSMutableSet set];
    for (id item in submitted) {
        if (![item isKindOfClass:[NSDictionary class]]) return NO;
        NSString *qid=[item objectForKey:@"open_question_id"];
        id refs=[item objectForKey:@"evidence_refs"];
        if (!PCIILNonEmptyString(qid) || [seen containsObject:qid] || ![refs isKindOfClass:[NSArray class]]) return NO;
        [seen addObject:qid];
        NSMutableArray *normalRefs=[NSMutableArray array];
        for (id ref in refs) {
            if (!PCIILNonEmptyString(ref)) return NO;
            if (![normalRefs containsObject:ref]) [normalRefs addObject:ref];
        }
        NSDictionary *entry=nil;
        for (id candidate in entries) {
            if (![candidate isKindOfClass:[NSDictionary class]]) return NO;
            if ([[candidate objectForKey:@"openQuestionIdentifier"] isEqual:qid]) {
                if (entry!=nil) return NO;
                entry=candidate;
            }
        }
        if (entry==nil) return NO;
        id history=[entry objectForKey:@"supersededDispositionStatement"];
        if (history!=nil && ![history isKindOfClass:[NSDictionary class]]) return NO;
        BOOL embedded=([[entry objectForKey:@"status"] isEqual:@"OPEN"] && history!=nil);
        id listed=[call objectForKey:@"open_questions"], question=[entry objectForKey:@"question"], order=[item objectForKey:@"statement_order"];
        BOOL wasListed=([listed isKindOfClass:[NSArray class]] && PCIILNonEmptyString(question) && [listed containsObject:question]);
        BOOL dispositionLast=([order isKindOfClass:[NSString class]] && [[order uppercaseString] isEqualToString:@"OPEN_THEN_DISPOSITION"]);
        if (wasListed && dispositionLast) {
            NSDictionary *open=[entry objectForKey:@"supersededOpenStatement"];
            if (embedded || ![open isKindOfClass:[NSDictionary class]] || ![[open objectForKey:@"question"] isEqual:question] ||
                ![[open objectForKey:@"openQuestionIdentifier"] isEqual:qid] || ![[open objectForKey:@"status"] isEqual:@"OPEN"] ||
                ![[open objectForKey:@"evidenceReferences"] isEqual:[NSArray array]] || ![[open objectForKey:@"rationale"] isEqual:@""]) return NO;
        } else if (wasListed && !embedded) return NO;
        NSDictionary *statement=(embedded ? history : entry);
        NSString *actual=[statement objectForKey:(embedded?@"disposition":@"status")];
        NSString *expected=[item objectForKey:@"disposition"];
        if (![actual isKindOfClass:[NSString class]] || ![expected isKindOfClass:[NSString class]] ||
            ![[actual uppercaseString] isEqual:[expected uppercaseString]] ||
            ![[statement objectForKey:@"evidenceReferences"] isEqual:normalRefs] ||
            ![[statement objectForKey:@"rationale"] isEqual:[item objectForKey:@"rationale"]] ||
            ![([statement objectForKey:@"resolutionGapIdentifier"]?:@"") isEqual:([item objectForKey:@"resolution_gap_id"]?:@"")]) return NO;
    }
    for (id entry in entries) {
        if (![entry isKindOfClass:[NSDictionary class]]) return NO;
        NSString *qid=[entry objectForKey:@"openQuestionIdentifier"], *status=[entry objectForKey:@"status"];
        if (!PCIILNonEmptyString(qid) || ![status isKindOfClass:[NSString class]]) return NO;
        if ([seen containsObject:qid]) continue;
        if ([entry objectForKey:@"supersededDispositionStatement"]!=nil) {
            NSDictionary *unchanged=nil;
            for (id candidate in [previous objectForKey:@"openQuestionEntries"]) {
                if (![candidate isKindOfClass:[NSDictionary class]]) return NO;
                if ([[candidate objectForKey:@"openQuestionIdentifier"] isEqual:qid]) {
                    if (unchanged!=nil) return NO;
                    unchanged=candidate;
                }
            }
            if (![entry isEqual:unchanged]) return NO;
            continue;
        }
        NSString *upper=[status uppercaseString];
        if ([upper isEqualToString:@"OPEN"]) {
            id question=[entry objectForKey:@"question"], listed=[call objectForKey:@"open_questions"];
            if (!PCIILNonEmptyString(question) || ![listed isKindOfClass:[NSArray class]] || ![listed containsObject:question]) return NO;
            continue;
        }
        if ([upper isEqualToString:@"CARRIED_AS_RESIDUAL"] && [[entry objectForKey:@"hostCarried"] boolValue]) continue;
        if ([upper isEqualToString:@"HYPOTHESIS_RETIRED"] &&
            ([[(NSString *)[call objectForKey:@"maturity"] uppercaseString] isEqualToString:@"DISPROVED"] ||
             [[(NSString *)[call objectForKey:@"maturity"] uppercaseString] isEqualToString:@"SUPERSEDED"])) continue;
        NSDictionary *old=nil;
        for (id candidate in [previous objectForKey:@"openQuestionEntries"]) {
            if (![candidate isKindOfClass:[NSDictionary class]]) return NO;
            if ([[candidate objectForKey:@"openQuestionIdentifier"] isEqual:qid]) {
                if (old!=nil) return NO;
                old=candidate;
            }
        }
        if (old==nil || ![[old objectForKey:@"status"] isEqual:status] ||
            ![[old objectForKey:@"evidenceReferences"] isEqual:[entry objectForKey:@"evidenceReferences"]] ||
            ![[old objectForKey:@"rationale"] isEqual:[entry objectForKey:@"rationale"]] ||
            ![([old objectForKey:@"resolutionGapIdentifier"]?:@"") isEqual:([entry objectForKey:@"resolutionGapIdentifier"]?:@"")]) return NO;
    }
    return YES;
}

static BOOL PCIILRevisionRecordMatchesResolvedCall(NSDictionary *record, NSDictionary *resolvedCall, NSString *preRevisionIdentifier, NSDictionary *previous)
{
    if (![record isKindOfClass:[NSDictionary class]] || ![resolvedCall isKindOfClass:[NSDictionary class]]) return NO;
    NSString *recordMaturity=[[[record objectForKey:@"maturity"] description] uppercaseString];
    NSString *callMaturity=[[[resolvedCall objectForKey:@"maturity"] description] uppercaseString];
    NSString *recordSupersedes=([record objectForKey:@"supersedesRevisionIdentifier"]!=nil ? [record objectForKey:@"supersedesRevisionIdentifier"] : @"");
    NSString *expectedSupersedes=(preRevisionIdentifier!=nil ? preRevisionIdentifier : @"");
    return ([[record objectForKey:@"hypothesisIdentifier"] isEqual:[resolvedCall objectForKey:@"hypothesis_id"]] &&
            [recordMaturity isEqualToString:callMaturity] &&
            [PCIILArray([record objectForKey:@"predictions"]) isEqual:PCIILArray([resolvedCall objectForKey:@"predictions"])] &&
            [PCIILArray([record objectForKey:@"falsifiers"]) isEqual:PCIILArray([resolvedCall objectForKey:@"falsifiers"])] &&
            [[record objectForKey:@"openQuestions"] isEqual:PCEpistemicRevisionQuestionProjection([resolvedCall objectForKey:@"open_questions"],([resolvedCall objectForKey:@"open_question_dispositions"]?:[NSArray array]),[previous objectForKey:@"openQuestionEntries"])] &&
            [[record objectForKey:@"evidenceReferences"] isEqual:PCEpistemicRevisionEvidenceProjection([resolvedCall objectForKey:@"evidence_refs"],([resolvedCall objectForKey:@"open_question_dispositions"]?:[NSArray array]))] &&
            [[record objectForKey:@"assessment"] isEqual:([resolvedCall objectForKey:@"assessment"]!=nil?[resolvedCall objectForKey:@"assessment"]:@"")] &&
            [[record objectForKey:@"reason"] isEqual:[resolvedCall objectForKey:@"reason"]] &&
            [[record objectForKey:@"successorHypothesisIdentifier"] isEqual:([resolvedCall objectForKey:@"successor_hypothesis_id"]!=nil?[resolvedCall objectForKey:@"successor_hypothesis_id"]:@"")] &&
            [recordSupersedes isEqualToString:expectedSupersedes] &&
            PCIILRevisionDispositionsMatch(record,resolvedCall,previous));
}

static BOOL PCIILCreatedHypothesisMatches(NSDictionary *record, NSDictionary *arguments);

static BOOL PCIILRetainedContainsSubmittedValue(id retained, id submitted)
{
    if ([submitted isKindOfClass:[NSDictionary class]]) {
        if (![retained isKindOfClass:[NSDictionary class]]) return NO;
        NSEnumerator *keys=[(NSDictionary *)submitted keyEnumerator]; id key=nil;
        while((key=[keys nextObject])!=nil) {
            if ([key isKindOfClass:[NSString class]] && [(NSString *)key hasPrefix:@"__pantheon_"]) continue;
            id expected=[(NSDictionary *)submitted objectForKey:key];
            id actual=[(NSDictionary *)retained objectForKey:key];
            if (actual==nil || !PCIILRetainedContainsSubmittedValue(actual,expected)) return NO;
        }
        return YES;
    }
    if ([submitted isKindOfClass:[NSArray class]]) {
        if (![retained isKindOfClass:[NSArray class]] || [(NSArray *)retained count] != [(NSArray *)submitted count]) return NO;
        unsigned int i=0U;
        for (i=0U;i<[(NSArray *)submitted count];i++)
            if (!PCIILRetainedContainsSubmittedValue([(NSArray *)retained objectAtIndex:i],[(NSArray *)submitted objectAtIndex:i])) return NO;
        return YES;
    }
    return (retained==submitted || [retained isEqual:submitted]);
}

static NSString *PCIILNormalizedProductVersionFamily(NSString *value)
{
    if (!PCIILNonEmptyString(value)) return nil;
    NSString *trimmed=[[value stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] lowercaseString];
    if ([trimmed rangeOfString:@"snow leopard"].location!=NSNotFound) return @"10.6";
    if ([trimmed rangeOfString:@"leopard"].location!=NSNotFound) return @"10.5";
    if ([trimmed rangeOfString:@"lion"].location!=NSNotFound && [trimmed rangeOfString:@"mountain lion"].location==NSNotFound) return @"10.7";
    NSRange ten=[trimmed rangeOfString:@"10."];
    if (ten.location==NSNotFound) return nil;
    unsigned int start=(unsigned int)(ten.location+ten.length), end=start;
    while(end<[trimmed length]) { unichar c=[trimmed characterAtIndex:end]; if(c<'0'||c>'9') break; end++; }
    if (end==start) return nil;
    return [NSString stringWithFormat:@"10.%@",[trimmed substringWithRange:NSMakeRange(start,end-start)]];
}

static NSString *PCIILNormalizedArchitecture(NSString *value)
{
    NSString *lower=(PCIILNonEmptyString(value)?[value lowercaseString]:@"");
    if ([lower rangeOfString:@"powerpc"].location!=NSNotFound || [lower rangeOfString:@"ppc"].location!=NSNotFound) return @"powerpc";
    if ([lower rangeOfString:@"i386"].location!=NSNotFound || [lower rangeOfString:@"intel"].location!=NSNotFound || [lower rangeOfString:@"x86"].location!=NSNotFound) return @"i386";
    return nil;
}


static BOOL PCIILPlanMatchesResolvedCall(NSDictionary *plan, NSDictionary *resolved, NSDictionary *snapshot)
{
    if (![plan isKindOfClass:[NSDictionary class]] || ![resolved isKindOfClass:[NSDictionary class]]) return NO;
    if (![[plan objectForKey:@"environment"] isEqual:[resolved objectForKey:@"environment"]] ||
        ![[plan objectForKey:@"objective"] isEqual:[resolved objectForKey:@"objective"]] ||
        ![[plan objectForKey:@"costClass"] isEqual:(PCIILNonEmptyString([resolved objectForKey:@"cost_class"])?[[resolved objectForKey:@"cost_class"] uppercaseString]:@"UNSPECIFIED")] ||
        ![[plan objectForKey:@"batchingRationale"] isEqual:(PCIILNonEmptyString([resolved objectForKey:@"batching_rationale"])?[resolved objectForKey:@"batching_rationale"]:@"One stated need.")]) return NO;
    NSArray *retainedItems=PCIILArray([plan objectForKey:@"evidenceItems"]), *submittedItems=PCIILArray([resolved objectForKey:@"evidence_items"]);
    if ([retainedItems count] != [submittedItems count]) return NO;
    unsigned int i=0U;
    for (i=0U;i<[submittedItems count];i++)
        if (!PCIILRetainedContainsSubmittedValue([retainedItems objectAtIndex:i],[submittedItems objectAtIndex:i])) return NO;

    NSString *reuseTarget=[resolved objectForKey:@"__pantheon_reuse_target_identity_id"];
    NSString *reuseProfile=[resolved objectForKey:@"__pantheon_reuse_target_platform_profile_id"];
    if (PCIILNonEmptyString(reuseTarget) || PCIILNonEmptyString(reuseProfile))
        return ([reuseTarget isEqual:[plan objectForKey:@"expectedTargetIdentityID"]] &&
                [reuseProfile isEqual:[plan objectForKey:@"targetPlatformProfileID"]]);

    if ([plan objectForKey:@"expectedTargetIdentityID"]==nil && [plan objectForKey:@"targetPlatformProfileID"]==nil &&
        [plan objectForKey:@"evidenceContractSetID"]==nil && [plan objectForKey:@"plannedEvidenceRequestIdentifier"]==nil &&
        [plan objectForKey:@"evidenceContractSetPath"]==nil) {
        NSArray *tupleKeys=[NSArray arrayWithObjects:@"target_os_family",@"target_architecture",@"target_product_version",@"target_build_version",@"target_hardware_model",@"target_toolchain_profile",nil];
        for (NSString *key in tupleKeys) { id value=[resolved objectForKey:key]; if (value!=nil && (![value isKindOfClass:[NSString class]] || PCIILNonEmptyString(value))) return NO; }
        return YES;
    }

    NSDictionary *identity=PCIILDictionary([snapshot objectForKey:@"currentExpectedTargetIdentity"]);
    NSDictionary *profile=PCIILDictionary([snapshot objectForKey:@"currentTargetPlatformProfile"]);
    if (![[identity objectForKey:@"identityID"] isEqual:[plan objectForKey:@"expectedTargetIdentityID"]] ||
        ![[profile objectForKey:@"profileID"] isEqual:[plan objectForKey:@"targetPlatformProfileID"]]) return NO;
    NSString *family=PCIILNormalizedProductVersionFamily([resolved objectForKey:@"target_os_family"]);
    if (!PCIILNonEmptyString(family)) family=PCIILNormalizedProductVersionFamily([resolved objectForKey:@"target_product_version"]);
    if (!PCIILNonEmptyString(family)) family=PCIILNormalizedProductVersionFamily([resolved objectForKey:@"environment"]);
    NSString *arch=PCIILNormalizedArchitecture([resolved objectForKey:@"target_architecture"]);
    if (!PCIILNonEmptyString(arch)) arch=PCIILNormalizedArchitecture([resolved objectForKey:@"environment"]);
    return ([[identity objectForKey:@"productVersionFamily"] isEqual:(family!=nil?family:@"UNKNOWN")] &&
            [[identity objectForKey:@"productVersion"] isEqual:([resolved objectForKey:@"target_product_version"]?:@"")] &&
            [[identity objectForKey:@"buildVersion"] isEqual:([resolved objectForKey:@"target_build_version"]?:@"")] &&
            [[identity objectForKey:@"architecture"] isEqual:(arch!=nil?arch:@"UNKNOWN")] &&
            [[identity objectForKey:@"hardwareModel"] isEqual:([resolved objectForKey:@"target_hardware_model"]?:@"")] &&
            [[profile objectForKey:@"toolchainProfile"] isEqual:([resolved objectForKey:@"target_toolchain_profile"]?:@"")]);
}

static BOOL PCIILRequestMatchesIntent(NSDictionary *request, NSDictionary *arguments, NSDictionary *plan, NSArray *requestedPaths)
{
    if (![request isKindOfClass:[NSDictionary class]] || ![plan isKindOfClass:[NSDictionary class]]) return NO;
    if (([request objectForKey:@"requestKind"]!=nil && ![[request objectForKey:@"requestKind"] isEqual:@"KEXT_FUNCTION_DECOMPILATION"]) ||
        ([plan objectForKey:@"requestKind"]!=nil && ![[plan objectForKey:@"requestKind"] isEqual:@"KEXT_FUNCTION_DECOMPILATION"])) return NO;
    if ([[request objectForKey:@"requestKind"] isEqual:@"KEXT_FUNCTION_DECOMPILATION"] ||
        [[plan objectForKey:@"requestKind"] isEqual:@"KEXT_FUNCTION_DECOMPILATION"])
        return ([[request objectForKey:@"requestKind"] isEqual:@"KEXT_FUNCTION_DECOMPILATION"] &&
                [[plan objectForKey:@"requestKind"] isEqual:@"KEXT_FUNCTION_DECOMPILATION"] &&
                [[request objectForKey:@"intervention_plan_id"] isEqual:[plan objectForKey:@"interventionPlanIdentifier"]] &&
                PCPharosRequestMatchesIntent([request objectForKey:@"pharosParameters"],[plan objectForKey:@"pharosParameters"],arguments));
    NSString *risk=[[[arguments objectForKey:@"solution_oracle_risk"] description] lowercaseString];
    if (!PCIILNonEmptyString(risk)) risk=@"unspecified";
    NSString *predecessor=[arguments objectForKey:@"supersedes_request_id"];
    if (PCIILNonEmptyString(predecessor) && ![[request objectForKey:@"supersedesRequestIdentifier"] isEqual:predecessor]) return NO;
    return ([[request objectForKey:@"intervention_plan_id"] isEqual:[plan objectForKey:@"interventionPlanIdentifier"]] &&
            [PCIILArray([request objectForKey:@"requested_paths"]) isEqual:PCIILArray(requestedPaths)] &&
            [[request objectForKey:@"reason"] isEqual:[arguments objectForKey:@"why_local_insufficient"]] &&
            [PCIILTrimmedString([request objectForKey:@"existence_basis"]) isEqualToString:PCIILTrimmedString([arguments objectForKey:@"existence_basis"])] &&
            [PCIILTrimmedString([request objectForKey:@"human_only_reason"]) isEqualToString:PCIILTrimmedString([arguments objectForKey:@"why_local_insufficient"])] &&
            [[request objectForKey:@"solution_oracle_risk"] isEqual:risk] &&
            [[request objectForKey:@"missing_fact"] isEqual:[arguments objectForKey:@"missing_fact"]] &&
            [[request objectForKey:@"evidence_origin_class"] isEqual:PCBLNeedOrigin([arguments objectForKey:@"evidence_origin_class"])] &&
            [PCIILArray([request objectForKey:@"local_methods_attempted"]) isEqual:PCIILArray([arguments objectForKey:@"local_methods_attempted"])] &&
            [[request objectForKey:@"derivation_status"] isEqual:PCBLNeedDerivation([arguments objectForKey:@"derivation_status"])] &&
            [[request objectForKey:@"external_environment"] isEqual:[plan objectForKey:@"environment"]] &&
            [[request objectForKey:@"external_acquisition_action"] isEqual:PCBLNeedAction([arguments objectForKey:@"external_acquisition_action"])] &&
            [[request objectForKey:@"forward_dependency_analysis"] isEqual:PCBLNeedOptionalText([arguments objectForKey:@"forward_dependency_analysis"])] &&
            [[request objectForKey:@"batching_rationale"] isEqual:PCBLNeedOptionalText([arguments objectForKey:@"batching_rationale"])]);
}

static BOOL PCIILReviewMatchesIntent(NSDictionary *review, NSDictionary *arguments)
{
    NSDictionary *channel=PCIILDictionary([arguments objectForKey:@"channel_review"]);
    if (![review isKindOfClass:[NSDictionary class]] || ![[review objectForKey:@"gapIdentifier"] isEqual:[arguments objectForKey:@"gap_id"]]) return NO;
    NSArray *pairs=[NSArray arrayWithObjects:
        [NSArray arrayWithObjects:@"localAnalysisDisposition",@"local_analysis_disposition",nil],
        [NSArray arrayWithObjects:@"productCapabilityDisposition",@"product_capability_disposition",nil],
        [NSArray arrayWithObjects:@"humanAcquisitionDisposition",@"human_acquisition_disposition",nil],
        [NSArray arrayWithObjects:@"publicWebDisposition",@"public_web_disposition",nil],
        [NSArray arrayWithObjects:@"externalEvidenceDisposition",@"external_evidence_disposition",nil],nil];
    NSEnumerator *e=[pairs objectEnumerator]; NSArray *pair=nil;
    while((pair=[e nextObject])!=nil) {
        NSString *submitted=[channel objectForKey:[pair objectAtIndex:1]];
        NSString *retainedValue=[[[review objectForKey:[pair objectAtIndex:0]] description] uppercaseString];
        NSString *submittedValue=[[submitted description] uppercaseString];
        if (![retainedValue isEqualToString:submittedValue]) return NO;
    }
    id retainedKind=[review objectForKey:@"publicWebNotApplicableMaterialKind"];
    id submittedKind=[channel objectForKey:@"public_web_material_kind"];
    id disposition=[channel objectForKey:@"public_web_disposition"];
    if ([PCBinaryLabManager publicWebMaterialKindRefusalForDisposition:disposition materialKind:retainedKind]!=nil) return NO;
    if ([[disposition description] caseInsensitiveCompare:@"NOT_APPLICABLE"]==NSOrderedSame &&
        (![retainedKind isKindOfClass:[NSString class]] || ![submittedKind isKindOfClass:[NSString class]] || [retainedKind caseInsensitiveCompare:submittedKind]!=NSOrderedSame)) return NO;
    NSString *observation=(PCIILNonEmptyString([channel objectForKey:@"human_discriminating_observation"])?[channel objectForKey:@"human_discriminating_observation"]:[arguments objectForKey:@"missing_fact"]);
    NSArray *outcomes=([[channel objectForKey:@"human_discriminating_outcomes"] isKindOfClass:[NSArray class]]?[channel objectForKey:@"human_discriminating_outcomes"]:[arguments objectForKey:@"discriminating_outcomes"]);
    return ([[review objectForKey:@"humanDiscriminatingObservation"] isEqual:PCBLNeedOptionalText(observation)] &&
            [PCIILArray([review objectForKey:@"humanDiscriminatingOutcomes"]) isEqual:PCIILArray(outcomes)] &&
            [PCIILArray([review objectForKey:@"evidenceRefs"]) isEqual:PCIILArray([channel objectForKey:@"evidence_refs"])] &&
            [[review objectForKey:@"humanAcquisitionRationale"] isEqual:PCBLNeedOptionalText([channel objectForKey:@"human_acquisition_rationale"])] &&
            [[review objectForKey:@"publicWebRationale"] isEqual:PCBLNeedOptionalText([channel objectForKey:@"public_web_rationale"])] &&
            [[review objectForKey:@"externalEvidenceRationale"] isEqual:PCBLNeedOptionalText([channel objectForKey:@"external_evidence_rationale"])] &&
            [[review objectForKey:@"rationale"] isEqual:([channel objectForKey:@"rationale"]?:@"")]);
}

/* ================================================================== *
 * the two G2 intent programs run on the one Contract 02
 * transaction engine (PCTransactionCore) through PCTransactionAdapter.
 * This file supplies ONLY the scientific step bodies and their recovery
 * predicates (kept from G2). Journal, validation, binding, amendment,
 * replay, decisions and obligations are the engine's (C02 §4–§7).
 * Removed: PCIntentJournal, first-error validators, byte-equality resume,
 * bare finalEnvelope replay (RC1 IN-01/02/03/05/06).
 * ================================================================== */

static NSString *const PCIILRevise=@"binary_lab_revise_hypothesis";
static NSString *const PCIILExternal=@"binary_lab_request_external_evidence";

static void PCIILCopy(char *dst, size_t cap, NSString *s)
{
    const char *u=[s isKindOfClass:[NSString class]] ? [s UTF8String] : "";
    if (cap==0U) return;
    strncpy(dst,(u!=NULL?u:""),cap-1U);
    dst[cap-1U]='\0';
}

static NSString *PCIILCode(NSDictionary *result, NSString *fallback)
{
    id code=[result objectForKey:@"code"];
    if (PCIILNonEmptyString(code)) return code;
    code=[result objectForKey:@"outcomeClass"];
    return PCIILNonEmptyString(code) ? code : fallback;
}

/* G5C16 R3 (provenance A.4.2, rewritten): the KERNEL classifies.  Every kernel, resolver and layer refusal carries the
 * emitter's declaration (provenance, disposition, mutation, mutation_records, invariant, host_facts, emitter) and the
 * crossing consumes it: a partial or authority commit is PARTIAL_COMMIT; a missing or invalid declaration is the host failure
 * REFUSAL_PROVENANCE_MISSING; a HOST declaration is a host failure with its invariant and facts; a MODEL or ENVIRONMENT
 * declaration is routed by its declared disposition, and the canonical guard authority only VERIFIES coverage and equality
 * (REFUSAL_CLASS_CONTRADICTION when it disagrees).  A code the authority does not cover for this capability continues as a
 * typed CAPABILITY_ADMISSIBILITY denial only when the D2 predicate (A.4.4) holds; otherwise it is a host defect.  There is no
 * MALFORMED special case: a kernel MALFORMED is MODEL_INPUT and takes the same route. */
@interface PCInvestigationIntentLayer (PCIILStepJournal)
- (unsigned long)stepJournalSeqBefore;
- (unsigned int)stepJournalDepthBase;
- (void)setStepJournalSeqBefore:(unsigned long)before depthBase:(unsigned int)depth;
- (NSString *)guardedBodyDependencyOwnerStateForLocalAccessReference:(NSString *)ownerReference adapter:(PCTransactionAdapter *)adapter;
- (NSString *)guardedBodyDependencyReceiptForLocalAccessReference:(NSString *)ownerReference adapter:(PCTransactionAdapter *)adapter;
- (BOOL)resumeLocalAccessForOpenTransactionsBody:(NSString **)reason adapter:(PCTransactionAdapter *)adapter;
- (BOOL)setTransactionAdapter:(PCTransactionAdapter *)adapter operation:(const void *)token reason:(NSString **)reason mutated:(BOOL *)mutated;
- (BOOL)setTransactionAdapterBody:(PCTransactionAdapter *)adapter operation:(const void *)token;
@end

static pc_tx_step_result PCIILHostFailure(pc_tx_step_io *io, NSString *code);
static pc_tx_step_result PCIILHostFailureWithFacts(pc_tx_step_io *io, NSString *code, NSString *invariant, NSDictionary *facts);
static pc_tx_step_result PCIILHostFailureMutation(pc_tx_step_io *io, NSString *code, NSString *invariant, NSDictionary *facts, int mutation);

/* G5C16 PD-8: the invariant each IIL host code names (site-class; refined where the proposal was not a statement). */
static NSString *PCIILInvariantForCode(NSString *code)
{
    static NSDictionary *map=nil;
    NSString *invariant;
    if (map==nil)
        map=[[NSDictionary alloc] initWithObjectsAndKeys:
            @"REVISION_RESULT_IDENTITY_PRESENT",@"REVISION_RESULT_IDENTITY_MISSING",
            @"KNOWN_STEP",@"UNKNOWN_STEP",
            @"INTENT_REVISION_RECOVERY_CONSISTENT",@"INTENT_REVISION_RECOVERY_CONFLICT",
            @"INTENT_PLAN_RECOVERY_CONSISTENT",@"INTENT_PLAN_RECOVERY_CONFLICT",
            @"INTENT_CHANNEL_REVIEW_RECOVERY_CONSISTENT",@"INTENT_CHANNEL_REVIEW_RECOVERY_CONFLICT",
            @"INTENT_REQUEST_RECOVERY_CONSISTENT",@"INTENT_REQUEST_RECOVERY_CONFLICT",
            @"HOST_INTENT_RECONCILIATION_OUTCOME_KNOWN",@"HOST_INTENT_RECONCILIATION_OUTCOME_UNKNOWN",
            @"LOCAL_MATERIAL_MEMORY_AVAILABLE",@"LOCAL_MATERIAL_OUT_OF_MEMORY",
            @"LOCAL_DISCOVERY_SUCCEEDS",@"LOCAL_DISCOVERY_FAILED",
            @"LOCAL_INSPECTION_RUNNER_BOUND",@"LOCAL_INSPECTION_RUNNER_UNBOUND",
            @"LOCAL_BOUNDARY_REACHED",@"LOCAL_BOUNDARY_NOT_REACHED",
            @"LOCAL_MATERIAL_MINT_SUCCEEDS",@"LOCAL_MATERIAL_MINT_FAILED",
            @"LOCAL_MATERIAL_DURABLE",@"LOCAL_MATERIAL_COMMIT_FAILED",
            @"LOCAL_MATERIAL_NEED_BOUND",@"LOCAL_MATERIAL_NEED_UNBOUND",
            @"LOCAL_MATERIAL_DETERMINATION_PRESENT",@"LOCAL_MATERIAL_DETERMINATION_MISSING",
            @"LOCAL_ASSESSMENT_SUCCEEDS",@"LOCAL_ASSESSMENT_FAILED",
            @"LOCAL_MATERIAL_FRESHNESS_AVAILABLE",@"LOCAL_MATERIAL_FRESHNESS_UNAVAILABLE",
            @"PLAN_RESULT_IDENTITY_PRESENT",@"PLAN_RESULT_IDENTITY_MISSING",
            @"REQUEST_RESULT_IDENTITY_PRESENT",@"REQUEST_RESULT_IDENTITY_MISSING",
            @"FINALISE_REQUEST_BOUND",@"FINALISE_REQUEST_UNBOUND",
            @"OWNER_MUTATION_SEMANTICS_PRESENT",@"OWNER_MUTATION_SEMANTICS_MISSING",
            @"OWNER_MUTATION_SCOPE_AVAILABLE",@"OWNER_MUTATION_SCOPE_UNAVAILABLE",
            @"OWNER_MUTATION_RUNNER_AVAILABLE",@"OWNER_MUTATION_RUNNER_UNAVAILABLE",
            @"SCIENTIFIC_COMMIT_DECLARATION_PRESENT",@"SCIENTIFIC_COMMIT_DECLARATION_MISSING",
            @"SCIENTIFIC_COMMIT_DECLARATION_PRESENT",@"SCIENTIFIC_COMMIT_DECLARATION_INVALID",
            @"OWNER_MUTATION_RECEIPT_SUCCEEDS",@"OWNER_MUTATION_RECEIPT_FAILED",
            @"SCIENTIFIC_COMMIT_RECORD_IDS_PRESENT",@"SCIENTIFIC_COMMIT_RECORD_IDS_MISSING",
            @"DEPENDENCY_DECLARATION_VALID",@"DEPENDENCY_DECLARATION_INVALID",
            @"DEPENDENCY_DECLARATION_VALID",@"DEPENDENCY_KIND_UNREGISTERED",
            @"OWNER_STATE_DURABLE",@"OWNER_STATE_NOT_DURABLE",
            @"OWNER_MUTATION_OUTCOME_ATTRIBUTED",@"OWNER_MUTATION_OUTCOME_UNATTRIBUTED",
            @"KERNEL_FAILURE_CODED",@"KERNEL_FAILURE_WITHOUT_CODE",
            @"TRANSACTION_ENGINE_AVAILABLE",@"TRANSACTION_ENGINE_UNAVAILABLE",
            nil];
    invariant=[map objectForKey:code];
    return (invariant!=nil ? invariant : (PCIILNonEmptyString(code) ? code : @"HOST_INVARIANT_UNNAMED"));
}

/* G5C13 R1 (F2/F6): the kernel's facts for the router, lossless: hostKnownValues plus any structured problems the kernel
 * reported (the resolver's problem set reaches the model as the obligation's facts, not only as the recorded kernel result). */
static NSString *PCIILRefusalFacts(NSDictionary *kernel)
{
    NSMutableDictionary *facts=[NSMutableDictionary dictionaryWithDictionary:
        PCIILDictionary([kernel objectForKey:@"hostKnownValues"])];
    if ([[kernel objectForKey:@"problems"] isKindOfClass:[NSArray class]])
        [facts setObject:[kernel objectForKey:@"problems"] forKey:@"problems"];
    if ([[kernel objectForKey:@"environment_facts"] isKindOfClass:[NSDictionary class]])
        [facts setObject:[kernel objectForKey:@"environment_facts"] forKey:@"environment_facts"];
    return [PCTransactionAdapter canonicalStringForValue:facts];
}

/* G5C16 RD-14 (amend-provenance §7.3 item 4): the refusing step's mutation journal, copied from the owner result's
 * scientific_commit.mutation_journal into the step io (the engine carries it into the envelope).  Returns the dictionary. */
static NSDictionary *PCIILCopyJournal(NSDictionary *kernel, pc_tx_step_io *io)
{
    NSDictionary *commit=PCIILDictionary([kernel objectForKey:@"scientific_commit"]);
    NSDictionary *journal=([[commit objectForKey:@"mutation_journal"] isKindOfClass:[NSDictionary class]] ? [commit objectForKey:@"mutation_journal"] : nil);
    NSArray *entries;
    if (journal==nil) return nil;
    for (NSString *key in [NSArray arrayWithObjects:@"seq",@"closed",@"aborted",@"levels_unwound",@"owner_count",@"syncs_unlabelled_owner",@"overflow",nil])
        if (!PCRefusalJournalUnsigned([journal objectForKey:key],NULL)) return journal;
    {
        unsigned long closed,aborted,overflow,unwound;
        if (!PCRefusalJournalUnsigned([journal objectForKey:@"closed"],&closed) || closed>1UL ||
            !PCRefusalJournalUnsigned([journal objectForKey:@"aborted"],&aborted) || aborted>1UL ||
            !PCRefusalJournalUnsigned([journal objectForKey:@"overflow"],&overflow) || overflow>1UL ||
            !PCRefusalJournalUnsigned([journal objectForKey:@"levels_unwound"],&unwound) || unwound>UINT_MAX) return journal;
    }
    io->mj_seq=[[journal objectForKey:@"seq"] unsignedLongValue];
    io->mj_closed=[[journal objectForKey:@"closed"] intValue];
    io->mj_aborted=[[journal objectForKey:@"aborted"] intValue];
    io->mj_levels_unwound=[[journal objectForKey:@"levels_unwound"] unsignedIntValue];
    io->mj_owner_count=[[journal objectForKey:@"owner_count"] unsignedLongValue];
    io->mj_syncs_unlabelled_owner=[[journal objectForKey:@"syncs_unlabelled_owner"] unsignedLongValue];
    io->mj_overflow=[[journal objectForKey:@"overflow"] intValue];
    entries=PCIILArray([journal objectForKey:@"owner_entries"]);
    if ([entries count]>0U) PCIILCopy(io->mj_first_path,sizeof(io->mj_first_path),[PCIILDictionary([entries objectAtIndex:0]) objectForKey:@"path"]);
    return journal;
}

/* A present journal is useful only when it is this step's complete closed
 * bracket. An omitted optional journal remains distinct from a bad one. */
static BOOL PCIILJournalUncertain(PCInvestigationIntentLayer *layer, NSDictionary *kernel, NSDictionary *journal, NSArray **unlisted)
{
    id raw=[PCIILDictionary([kernel objectForKey:@"scientific_commit"]) objectForKey:@"mutation_journal"];
    unsigned long seq, after, closed, aborted, overflow, unwound;
    unsigned int depth, base;
    if (unlisted!=NULL) *unlisted=nil;
    if (raw==nil) return NO;
    if (![raw isKindOfClass:[NSDictionary class]] || journal==nil) return YES;
    if (!PCRefusalJournalUnsigned([journal objectForKey:@"seq"],&seq) ||
        !PCRefusalJournalUnsigned([journal objectForKey:@"closed"],&closed) || closed!=1UL ||
        !PCRefusalJournalUnsigned([journal objectForKey:@"aborted"],&aborted) || aborted!=0UL ||
        !PCRefusalJournalUnsigned([journal objectForKey:@"overflow"],&overflow) || overflow!=0UL ||
        !PCRefusalJournalUnsigned([journal objectForKey:@"levels_unwound"],&unwound) || unwound!=0UL ||
        !PCRefusalJournalUnsigned([journal objectForKey:@"owner_count"],NULL) ||
        !PCRefusalJournalUnsigned([journal objectForKey:@"syncs_unlabelled_owner"],NULL)) return YES;
    after=pc_mj_last_seq(); depth=pc_mj_depth(); base=[layer stepJournalDepthBase];
    if (seq<=[layer stepJournalSeqBefore] || seq!=after || depth!=base) return YES;
    return PCTXMutationContradicted(kernel,journal,YES,unlisted);
}

static void PCIILCarryDeclaration(pc_tx_step_io *io, int provenance, int disposition, int mutation, NSString *invariant, NSDictionary *facts)
{
    const char *u=[[PCTransactionAdapter canonicalStringForValue:(facts!=nil?facts:[NSDictionary dictionary])] UTF8String];
    io->provenance=provenance;
    io->emitter_disposition=disposition;
    io->mutation=mutation;
    PCIILCopy(io->invariant,sizeof(io->invariant),(PCIILNonEmptyString(invariant)?invariant:@"NONE"));
    free(io->host_facts);
    io->host_facts=strdup(u!=NULL?u:"{}");
}

/* RC584 WO-12 (I-12.1): copy the owner's field deficiencies (PCRefusalWithDeficiency) into the step io, in the engine's existing deficiency
 * structure.  The engine renders io deficiencies for a model obligation (the same path the layer's own typed-input refusals use).  Bounded
 * by PC_TX_MAX_DEF; the owner's complete set is also kept in kernel_result (recordKernelResult above), so nothing is lost on overflow. */
static void PCIILCarryRefusalDeficiencies(pc_tx_step_io *io, NSDictionary *kernel)
{
    NSArray *list=PCRefusalDeficienciesOf(kernel);
    NSUInteger i;
    for (i=0U;i<[list count] && io->deficiency_count<PC_TX_MAX_DEF;i++) {
        NSDictionary *d=[list objectAtIndex:i];
        NSString *kind=([d isKindOfClass:[NSDictionary class]] ? [d objectForKey:@"kind"] : nil);
        pc_tx_deficiency *out;
        if (![kind isKindOfClass:[NSString class]] || !PCIILNonEmptyString([d objectForKey:@"field"])) continue;
        out=&io->deficiencies[io->deficiency_count++];
        memset(out,0,sizeof(*out));
        out->kind=([kind isEqualToString:@"MISSING"] ? PC_TX_DEF_MISSING : [kind isEqualToString:@"TYPE"] ? PC_TX_DEF_TYPE :
                   [kind isEqualToString:@"ENUM"] ? PC_TX_DEF_ENUM : [kind isEqualToString:@"CONFLICT"] ? PC_TX_DEF_CONFLICT : PC_TX_DEF_RANGE);
        PCIILCopy(out->field,sizeof(out->field),[d objectForKey:@"field"]);
        PCIILCopy(out->expected,sizeof(out->expected),[d objectForKey:@"expected"]);
        PCIILCopy(out->allowed,sizeof(out->allowed),[d objectForKey:@"allowed"]);
    }
}

/* R2 review fix (WO-12): the shared review validator (-reviewCompiledAcquisitionPacketIdentifier:...) names its fields from
 * binary_lab_review_repair_packet's top level ("contract_reviews[0].contract_id", "disposition", "rationale").  On
 * binary_lab_request_external_evidence the same answer sits under packet_review, so the carried field paths are re-rooted there before
 * they become the step's deficiencies (and the template's decision_answer_field_paths).  An entry with any other root
 * (acquisition_packet_id: host-supplied on this route, not a model field) is dropped rather than named at a path the schema lacks. */
static NSDictionary *PCIILPacketReviewRootedRefusal(NSDictionary *kernel)
{
    NSArray *list=PCRefusalDeficienciesOf(kernel);
    NSMutableArray *rooted;
    NSUInteger i;
    if ([list count]==0U) return kernel;
    rooted=[NSMutableArray arrayWithCapacity:[list count]];
    for (i=0U;i<[list count];i++) {
        NSDictionary *d=[list objectAtIndex:i];
        NSString *field=([d isKindOfClass:[NSDictionary class]] ? [d objectForKey:@"field"] : nil);
        NSMutableDictionary *m;
        if (!PCIILNonEmptyString(field)) continue;
        if (!([field hasPrefix:@"contract_reviews"] || [field isEqualToString:@"disposition"] || [field isEqualToString:@"rationale"])) continue;
        m=[NSMutableDictionary dictionaryWithDictionary:d];
        [m setObject:[@"packet_review." stringByAppendingString:field] forKey:@"field"];
        [rooted addObject:m];
    }
    return PCRefusalWithExtras(kernel,[NSDictionary dictionaryWithObject:rooted forKey:@"field_deficiencies"]);
}

/* Copy only the owner scope's typed, current-invocation scientific effects.  A host failure can carry these
 * even when its operation did not complete.  Missing legacy scope is distinct from a malformed present scope. */
static NSString *PCIILCarryScopedEffects(NSDictionary *kernel, pc_tx_step_io *io)
{
    id raw=[kernel objectForKey:@"scientific_commit"], committed, records;
    pc_tx_step_io *staged;
    NSUInteger i;
    if (raw==nil) return nil;
    if (![raw isKindOfClass:[NSDictionary class]]) return @"SCIENTIFIC_COMMIT_DECLARATION_INVALID";
    committed=[raw objectForKey:@"committed"]; records=[raw objectForKey:@"record_ids"];
    if (![committed isKindOfClass:[NSNumber class]] || !([committed doubleValue]==0.0 || [committed doubleValue]==1.0) || ![records isKindOfClass:[NSArray class]]) return @"SCIENTIFIC_COMMIT_DECLARATION_INVALID";
    if (![committed boolValue]) return ([records count]==0U ? nil : @"SCIENTIFIC_COMMIT_DECLARATION_INVALID");
    if ([records count]==0U) return @"SCIENTIFIC_COMMIT_RECORD_IDS_MISSING";
    if (io->scientific_commit || io->record_id[0]!='\0' || io->extra_record_count!=0 || io->extra_record_overflow!=NULL) return @"SCIENTIFIC_COMMIT_DECLARATION_INVALID";
    staged=(pc_tx_step_io *)calloc(1,sizeof(*staged));
    if (staged==NULL) return @"SCIENTIFIC_RECORD_IDENTITY_CAPACITY";
    for (i=0U;i<[records count];i++) {
        id record=[records objectAtIndex:i];
        const char *u=([record isKindOfClass:[NSString class]] ? [record UTF8String] : NULL);
        if (u==NULL || u[0]=='\0' || strlen(u)!=[(NSString *)record lengthOfBytesUsingEncoding:NSUTF8StringEncoding] || strlen(u)>=PC_CANONICAL_ID_CAP) {
            free(staged->extra_record_overflow); free(staged); return @"SCIENTIFIC_COMMIT_RECORD_IDS_MISSING";
        }
        if ((i==0U && !pc_id_copy(staged->record_id,sizeof(staged->record_id),u)) ||
            (i>0U && !pc_tx_step_io_add_extra_record(staged,u))) {
            free(staged->extra_record_overflow); free(staged); return @"SCIENTIFIC_RECORD_IDENTITY_CAPACITY";
        }
    }
    memcpy(io->record_id,staged->record_id,sizeof(io->record_id));
    memcpy(io->extra_record_ids,staged->extra_record_ids,sizeof(io->extra_record_ids));
    io->extra_record_count=staged->extra_record_count;
    io->extra_record_overflow=staged->extra_record_overflow;
    io->extra_record_overflow_capacity=staged->extra_record_overflow_capacity;
    io->scientific_commit=1;
    free(staged);
    return nil;
}

static pc_tx_step_result PCIILKernelRefusalBody(PCInvestigationIntentLayer *layer, NSDictionary *kernel, NSString *capability,
                                                const pc_tx_txn *t, int step, pc_tx_step_io *io);

/* V3 (C-01 family; the step-route twin of the direct route's rr_carry_direct): every HOST failure built from an emitter's refusal
 * (HOST provenance, missing or contradictory declaration, D2 defect) carries the emitter's own non-NONE mutation unchanged
 * (G5C16 R3), and a NONE that this call's own scope or mutation journal contradicts is UNKNOWN (RC578 A2, as the routed branch).
 * Before, each of them declared NONE, so a refusal declaring UNKNOWN after an owner effect (MUTATION_SCOPE_UNBALANCED, a contained
 * owner fault) reset the armed step to PENDING and the engine dispatched the owner a second time. */
static pc_tx_step_result PCIILKernelRefusal(PCInvestigationIntentLayer *layer, NSDictionary *kernel, NSString *capability,
                                            const pc_tx_txn *t, int step, pc_tx_step_io *io)
{
    pc_tx_step_result r=PCIILKernelRefusalBody(layer,kernel,capability,t,step,io);
    NSDictionary *publicationScope=PCIILDictionary([PCIILDictionary(kernel) objectForKey:@"scientific_commit"]);
    id publicationFailure=[publicationScope objectForKey:@"owner_receipt_failed"];
    if (r==PC_TX_STEP_REFUSE && publicationFailure!=nil &&
        (![publicationFailure isKindOfClass:[NSNumber class]] || [publicationFailure boolValue])) {
        /* Preserve the original kernel/journal and carry any scoped records
         * below, while unresolved receipt publication keeps this step ARMED. */
        r=PCIILHostFailureMutation(io,@"OWNER_MUTATION_RECEIPT_FAILED",nil,
            [NSDictionary dictionaryWithObject:PCIILCode(PCIILDictionary(kernel),@"KERNEL_REFUSED") forKey:@"owner_code"],PC_MUT_UNKNOWN);
    }
    if (r==PC_TX_STEP_PARTIAL) {
        NSDictionary *commit=PCIILDictionary([PCIILDictionary(kernel) objectForKey:@"scientific_commit"]);
        id receiptFailure=[commit objectForKey:@"owner_receipt_failed"];
        if (receiptFailure!=nil && (![receiptFailure isKindOfClass:[NSNumber class]] || [receiptFailure boolValue])) {
            io->mutation=PC_MUT_UNKNOWN;
            r=PC_TX_STEP_HOST_FAILURE;
        }
    }
    if (r==PC_TX_STEP_HOST_FAILURE) {
        NSDictionary *commit=PCIILDictionary([PCIILDictionary(kernel) objectForKey:@"scientific_commit"]);
        id rawJournal=[commit objectForKey:@"mutation_journal"];
        NSDictionary *journal=([rawJournal isKindOfClass:[NSDictionary class]] ? rawJournal : nil);
        NSString *effectFailure=nil;
        int declared=PCRefusalMutationOf(PCIILDictionary(kernel));
        if (!io->scientific_commit && io->record_id[0]=='\0') effectFailure=PCIILCarryScopedEffects(kernel,io);
        id receiptFailure=[commit objectForKey:@"owner_receipt_failed"];
        if (effectFailure!=nil || PCIILJournalUncertain(layer,kernel,journal,NULL) ||
            (receiptFailure!=nil && (![receiptFailure isKindOfClass:[NSNumber class]] || [receiptFailure boolValue])) || io->mj_overflow || io->mj_syncs_unlabelled_owner>0UL)
            io->mutation=PC_MUT_UNKNOWN;
        else {
            if (io->mutation==PC_MUT_NONE) {
                if (declared==PC_MUT_ROLLED_BACK || declared==PC_MUT_DECLARED || declared==PC_MUT_UNKNOWN) io->mutation=declared;
                else if (io->scientific_commit || [PCIILArray([commit objectForKey:@"record_ids"]) count]>0U || io->mj_owner_count>0UL) io->mutation=PC_MUT_UNKNOWN;
            }
            if (io->scientific_commit && (io->mutation==PC_MUT_NONE || io->mutation==PC_MUT_ROLLED_BACK)) io->mutation=PC_MUT_UNKNOWN;
        }
    }
    return r;
}

static pc_tx_step_result PCIILKernelRefusalBody(PCInvestigationIntentLayer *layer, NSDictionary *kernel, NSString *capability,
                                                const pc_tx_txn *t, int step, pc_tx_step_io *io)
{
    NSString *code=PCIILCode(PCIILDictionary(kernel),@"KERNEL_REFUSED");
    NSString *structured=[kernel objectForKey:@"code"];
    NSString *incomplete=nil, *facts, *emitter;
    NSDictionary *journal;
    pc_rr_declaration decl;
    pc_rr_verdict verdict, partialVerdict;
    NSString *hostFactsJSON;
    int provenance;
    BOOL partialFlags, flagsValid=YES;
    kernel=PCIILDictionary(kernel);
    partialFlags=PCRefusalHasPartialCommitFlags(kernel,&flagsValid);
    [layer recordKernelResult:kernel];
    PCIILCopy(io->code,sizeof(io->code),code);
    journal=PCIILCopyJournal(kernel,io);
    /* 7. no structured code: the producer defect it always was */
    if (!PCIILNonEmptyString(structured)) {
        NSString *effectFailure=PCIILCarryScopedEffects(kernel,io);
        NSDictionary *facts=[NSDictionary dictionaryWithObjectsAndKeys:(capability!=nil?capability:@""),@"capability",[NSNumber numberWithInt:step],@"step",(effectFailure!=nil?effectFailure:@""),@"effect_failure",nil];
        if (partialFlags || effectFailure!=nil || io->scientific_commit)
            return PCIILHostFailureMutation(io,@"KERNEL_FAILURE_WITHOUT_CODE",@"KERNEL_FAILURE_CODED",facts,PC_MUT_UNKNOWN);
        return PCIILHostFailureWithFacts(io,@"KERNEL_FAILURE_WITHOUT_CODE",@"KERNEL_FAILURE_CODED",facts);
    }
    /* 2. missing or invalid declaration */
    if (!PCRefusalDeclarationIsComplete(kernel,&incomplete)) {
        NSString *effectFailure=PCIILCarryScopedEffects(kernel,io);
        NSDictionary *facts=[NSDictionary dictionaryWithObjectsAndKeys:structured,@"code",(capability!=nil?capability:@""),@"capability",
                (incomplete!=nil?incomplete:@""),@"missing_field",[NSNumber numberWithInt:step],@"step",@"S1",@"failing_fact",(effectFailure!=nil?effectFailure:@""),@"effect_failure",nil];
        if (partialFlags || effectFailure!=nil || io->scientific_commit)
            return PCIILHostFailureMutation(io,@"REFUSAL_PROVENANCE_MISSING",@"REFUSAL_PROVENANCE_MISSING",facts,PC_MUT_UNKNOWN);
        return PCIILHostFailureWithFacts(io,@"REFUSAL_PROVENANCE_MISSING",@"REFUSAL_PROVENANCE_MISSING",facts);
    }
    provenance=PCRefusalProvenanceOf(kernel);
    partialVerdict=pc_rr_partial_verdict(flagsValid,partialFlags,provenance);
    if (partialVerdict==PC_RR_DECLARATION_MISSING) {
        NSString *effectFailure=PCIILCarryScopedEffects(kernel,io);
        return PCIILHostFailureMutation(io,@"REFUSAL_PROVENANCE_MISSING",@"REFUSAL_PROVENANCE_MISSING",
            [NSDictionary dictionaryWithObjectsAndKeys:structured,@"code",@"partial_commit or authority_committed",@"missing_field",
                (effectFailure!=nil?effectFailure:@""),@"effect_failure",nil],PC_MUT_UNKNOWN);
    }
    if (partialVerdict==PC_RR_CONTRADICTION) {
        NSString *effectFailure=PCIILCarryScopedEffects(kernel,io);
        return PCIILHostFailureMutation(io,@"REFUSAL_CLASS_CONTRADICTION",@"REFUSAL_CLASS_CONTRADICTION",
            [NSDictionary dictionaryWithObjectsAndKeys:structured,@"code",(capability!=nil?capability:@""),@"capability",
                [kernel objectForKey:@"emitter"],@"emitter",[kernel objectForKey:@"provenance"],@"emitter_provenance",
                [kernel objectForKey:@"disposition"],@"emitter_disposition",@"PARTIAL_COMMIT_NOT_HOST",@"stage",
                (effectFailure!=nil?effectFailure:@""),@"effect_failure",nil],PC_MUT_UNKNOWN);
    }
    /* Partial flags do not classify the emitter. Validate first, preserve scoped
     * effects, and refuse a non-HOST classification as a contradiction. */
    if (provenance==PC_PROV_HOST && PCRefusalMutationOf(kernel)!=PC_MUT_UNKNOWN) {
        NSArray *unlisted=nil;
        if (PCIILJournalUncertain(layer,kernel,journal,&unlisted)) {
            NSString *effectFailure=PCIILCarryScopedEffects(kernel,io);
            return PCIILHostFailureMutation(io,@"REFUSAL_MUTATION_UNCERTAIN",@"REFUSAL_MUTATION_UNCERTAIN",
                [NSDictionary dictionaryWithObjectsAndKeys:structured,@"code",(capability!=nil?capability:@""),@"capability",
                    (unlisted!=nil?unlisted:[NSArray array]),@"unlisted_paths",(effectFailure!=nil?effectFailure:@""),@"effect_failure",nil],PC_MUT_UNKNOWN);
        }
    }
    if (partialFlags) {
        NSString *effectFailure=PCIILCarryScopedEffects(kernel,io);
        if (effectFailure!=nil) return PCIILHostFailureMutation(io,effectFailure,nil,nil,PC_MUT_UNKNOWN);
        if (PCRefusalMutationOf(kernel)!=PC_MUT_DECLARED)
            return PCIILHostFailureMutation(io,@"REFUSAL_MUTATION_UNCERTAIN",@"REFUSAL_MUTATION_UNCERTAIN",
                [NSDictionary dictionaryWithObjectsAndKeys:structured,@"code",@"PARTIAL_COMMIT_NOT_DECLARED",@"stage",nil],PC_MUT_UNKNOWN);
        PCIILCarryDeclaration(io,PC_PROV_HOST,PC_DISP_HOST_INTERNAL,PC_MUT_DECLARED,
            [kernel objectForKey:@"invariant"],PCIILDictionary([kernel objectForKey:@"host_facts"]));
        return PC_TX_STEP_PARTIAL;
    }
    /* 3. HOST: the registry decides nothing */
    if (provenance==PC_PROV_HOST) {
        pc_tx_step_result host=PCIILHostFailureWithFacts(io,structured,[kernel objectForKey:@"invariant"],PCIILDictionary([kernel objectForKey:@"host_facts"]));
        NSString *effectFailure=PCIILCarryScopedEffects(kernel,io);
        if (effectFailure!=nil) return PCIILHostFailureMutation(io,effectFailure,nil,nil,PC_MUT_UNKNOWN);
        if (io->scientific_commit) {
            int mutation=PCRefusalMutationOf(kernel);
            io->mutation=(mutation==PC_MUT_DECLARED || mutation==PC_MUT_UNKNOWN ? mutation : PC_MUT_UNKNOWN);
        }
        return host;
    }
    /* 4./5. MODEL or ENVIRONMENT: routed by the declared disposition; the row verifies */
    facts=PCIILRefusalFacts(kernel);
    emitter=([[kernel objectForKey:@"emitter"] isKindOfClass:[NSString class]] ? [kernel objectForKey:@"emitter"] : @"BINARY_LAB");
    hostFactsJSON=[PCTransactionAdapter canonicalStringForValue:PCIILDictionary([kernel objectForKey:@"host_facts"])];
    memset(&decl,0,sizeof(decl));
    decl.provenance=provenance;
    decl.disposition=PCRefusalDispositionOf(kernel);
    decl.mutation=PCRefusalMutationOf(kernel);
    decl.invariant="NONE";
    decl.host_facts=[hostFactsJSON UTF8String];
    verdict=pc_rr_route_step_declared([capability UTF8String],t,step,[structured UTF8String],[emitter UTF8String],
                                      ([facts UTF8String]!=NULL?[facts UTF8String]:""),&decl,io);
    if (verdict==PC_RR_ROUTED) {
        NSArray *unlisted=nil;
        if (decl.mutation!=PC_MUT_UNKNOWN && PCIILJournalUncertain(layer,kernel,journal,&unlisted))
            return PCIILHostFailureMutation(io,@"REFUSAL_MUTATION_UNCERTAIN",@"REFUSAL_MUTATION_UNCERTAIN",
                [NSDictionary dictionaryWithObjectsAndKeys:structured,@"code",(capability!=nil?capability:@""),@"capability",
                    (unlisted!=nil?unlisted:[NSArray array]),@"unlisted_paths",nil],PC_MUT_UNKNOWN);
        /* RC578 A2: a NONE declaration whose own scientific commit reports committed records or record ids contradicts: the owner
         * committed durable records, so no proof of no effect exists (the refusal must be DECLARED or UNKNOWN). */
        NSDictionary *scopeCommit=PCIILDictionary([kernel objectForKey:@"scientific_commit"]);
        id scopeMarked=[scopeCommit objectForKey:@"committed"];
        if ((scopeMarked!=nil && (![scopeMarked isKindOfClass:[NSNumber class]] || !([scopeMarked doubleValue]==0.0 || [scopeMarked doubleValue]==1.0))) ||
            (decl.mutation==PC_MUT_NONE && ([scopeMarked boolValue] || [PCIILArray([scopeCommit objectForKey:@"record_ids"]) count]>0U)))
            return PCIILHostFailureMutation(io,@"REFUSAL_MUTATION_UNCERTAIN",@"REFUSAL_MUTATION_UNCERTAIN",
                [NSDictionary dictionaryWithObjectsAndKeys:structured,@"code",capability,@"capability",
                    PCIILArray([scopeCommit objectForKey:@"record_ids"]),@"record_ids",nil],PC_MUT_UNKNOWN);
        /* A.4.3 addition (amend-provenance §7.4): a NONE declaration whose own journal shows owner writes contradicts */
        if (journal!=nil && decl.mutation==PC_MUT_NONE &&
            ([[journal objectForKey:@"owner_count"] unsignedLongValue]>0UL || [[journal objectForKey:@"syncs_unlabelled_owner"] unsignedLongValue]>0UL))
            return PCIILHostFailureMutation(io,@"REFUSAL_MUTATION_UNCERTAIN",@"REFUSAL_MUTATION_UNCERTAIN",
                [NSDictionary dictionaryWithObjectsAndKeys:structured,@"code",capability,@"capability",
                    PCIILArray([journal objectForKey:@"owner_entries"]),@"owner_entries",nil],PC_MUT_UNKNOWN);
        PCIILCarryRefusalDeficiencies(io,kernel);   /* RC584 WO-12 (I-12.1): the owner's field channel -> the step's deficiencies */
        return PC_TX_STEP_REFUSE;
    }
    if (verdict==PC_RR_DECLARATION_MISSING)
        return PCIILHostFailureWithFacts(io,@"REFUSAL_PROVENANCE_MISSING",@"REFUSAL_PROVENANCE_MISSING",
            [NSDictionary dictionaryWithObjectsAndKeys:structured,@"code",capability,@"capability",@"S1",@"failing_fact",nil]);
    if (verdict==PC_RR_CONTRADICTION || verdict==PC_RR_SATISFIER_UNRESOLVED) {
        const PCCanonicalGuardAuthorityRow *g=PCCanonicalGuardAuthorityLookup([structured UTF8String]);
        return PCIILHostFailureWithFacts(io,@"REFUSAL_CLASS_CONTRADICTION",@"REFUSAL_CLASS_CONTRADICTION",
            [NSDictionary dictionaryWithObjectsAndKeys:structured,@"code",capability,@"capability",emitter,@"emitter",
                [kernel objectForKey:@"provenance"],@"emitter_provenance",[kernel objectForKey:@"disposition"],@"emitter_disposition",
                [NSNumber numberWithInt:(g!=NULL?g->disposition:0)],@"registry_disposition",
                (verdict==PC_RR_SATISFIER_UNRESOLVED?@"SATISFIER_UNRESOLVED":@"DISPOSITION_MISMATCH"),@"stage",nil]);
    }
    {   /* gap verdicts and REGISTRY_COVERAGE: the D2 predicate (A.4.4) on this step's own journal (amend-final M3.4) */
        NSString *sub=nil, *defect;
        NSString *transactionID=(t!=NULL?[NSString stringWithUTF8String:t->transaction_id]:@"");
        BOOL admitted=[[PCIILDictionary([kernel objectForKey:@"scientific_commit"]) objectForKey:@"committed"] boolValue];
        unsigned int depthNow=pc_mj_depth();
        unsigned long after=pc_mj_last_seq();
        NSString *gap=[NSString stringWithUTF8String:pc_rr_gap_name(verdict)];
        PCTransactionAdapter *adapter=[layer transactionAdapter];
        NSMutableDictionary *record;
        defect=[PCTransactionAdapter registryGapHostDefectForResult:kernel code:structured capability:capability verdict:(int)verdict
            admitted:admitted journal:journal haveBracket:YES before:[layer stepJournalSeqBefore] after:after
            depthAfter:(depthNow>[layer stepJournalDepthBase] ? (unsigned long)(depthNow-[layer stepJournalDepthBase]) : 0UL)
            subReason:&sub];
        record=[PCTransactionAdapter registryGapRecordForResult:kernel code:structured capability:capability
            gap:([gap length]>0U?gap:@"NOT_REFUSING_FOR_CAPABILITY") route:@"STEP" transaction:transactionID step:step
            arguments:(t!=NULL?[PCTransactionAdapter argumentsOfTransaction:t]:[NSDictionary dictionary]) journal:journal
            context:[adapter currentCallContext]];
        if (defect==nil) {
            pc_rr_registry_gap_step([structured UTF8String],([facts UTF8String]!=NULL?[facts UTF8String]:""),&decl,io);
            [adapter noteHostDiagnostic:record];
            return PC_TX_STEP_REFUSE;
        }
        [record setObject:([defect isEqualToString:@"REFUSAL_ADMISSION_UNCERTAIN"] ? @"S2"
            : ([defect isEqualToString:@"REFUSAL_MUTATION_UNCERTAIN"] ? @"S3"
            : (([defect isEqualToString:@"REFUSAL_NOT_MODEL_ATTRIBUTED"] || [defect isEqualToString:@"REFUSAL_PROVENANCE_MISSING"]) ? @"S1" : @"S4")))
                   forKey:@"failing_fact"];
        [record setObject:(sub!=nil?sub:@"") forKey:@"sub_reason"];
        [record setObject:[NSString stringWithUTF8String:pc_rr_verdict_name(verdict)] forKey:@"router_verdict"];
        return PCIILHostFailureWithFacts(io,defect,defect,record);
    }
}

/* G5C13 R1 (F2/F6) as rewritten by G5C16 A.4.2: a reference-resolution failure is the resolver's DECLARED refusal
 * (PCReferenceFailure carries provenance: MALFORMED is MODEL_INPUT; REFERENCE_SNAPSHOT_UNAVAILABLE is HOST) and takes exactly
 * the kernel route above, with the resolver as emitter. */
static pc_tx_step_result PCIILResolutionFailure(PCInvestigationIntentLayer *layer, NSString *capability,
                                                const pc_tx_txn *t, int step,
                                                NSDictionary *resolution, NSString *field, pc_tx_step_io *io)
{
    (void)field;
    return PCIILKernelRefusal(layer,PCIILDictionary(resolution),capability,t,step,io);
}

/* G5C16 R3: the layer's own host failure declares HOST, 2, NONE with its named invariant (site-class; PD-8). */
static pc_tx_step_result PCIILHostFailureWithFacts(pc_tx_step_io *io, NSString *code, NSString *invariant, NSDictionary *facts)
{
    PCIILCopy(io->code,sizeof(io->code),code);
    io->disposition=PC_TX_REFUSE_HOST_INTERNAL;
    PCIILCarryDeclaration(io,PC_PROV_HOST,PC_DISP_HOST_INTERNAL,PC_MUT_NONE,
        (PCIILNonEmptyString(invariant)&&![invariant isEqualToString:@"NONE"]?invariant:PCIILInvariantForCode(code)),facts);
    return PC_TX_STEP_HOST_FAILURE;
}

static pc_tx_step_result PCIILHostFailure(pc_tx_step_io *io, NSString *code)
{
    return PCIILHostFailureWithFacts(io,code,PCIILInvariantForCode(code),nil);
}

/* RC578 A2: a host failure whose effect is known to be unresolved carries the given mutation (UNKNOWN), never NONE. */
static pc_tx_step_result PCIILHostFailureMutation(pc_tx_step_io *io, NSString *code, NSString *invariant, NSDictionary *facts, int mutation)
{
    pc_tx_step_result r=PCIILHostFailureWithFacts(io,code,invariant,facts);
    io->mutation=mutation;
    return r;
}

static pc_tx_step_result PCIILOk(pc_tx_step_io *io, id blob, NSString *record, int scientific)
{
    if (PCIILNonEmptyString(record) && !pc_id_copy(io->record_id,
            sizeof(io->record_id), [record UTF8String])) {
        /* RC578 A2: a scientific record was already committed by the owner; the declaration cannot be NONE */
        if (scientific)
            return PCIILHostFailureMutation(io,@"SCIENTIFIC_RECORD_IDENTITY_CAPACITY",nil,nil,PC_MUT_UNKNOWN);
        return PCIILHostFailure(io,@"SCIENTIFIC_RECORD_IDENTITY_CAPACITY");
    }
    /* RC585 Rev5 (Haiku W1-17-009): an owner that reports a scientific commit without the record's identity is a host fault with
     * an UNKNOWN mutation (the record may be durable), never a silent downgrade to a non-scientific OK step whose commit no envelope,
     * receipt or recovery disclosure would name. */
    if (scientific && !PCIILNonEmptyString(record))
        return PCIILHostFailureMutation(io,@"SCIENTIFIC_COMMIT_RECORD_IDS_MISSING",nil,nil,PC_MUT_UNKNOWN);
    io->blob=[PCTransactionAdapter newBlobForValue:(blob!=nil?blob:[NSDictionary dictionary])];
    if (io->blob==NULL) {
        if (scientific || PCIILNonEmptyString(record))
            return PCIILHostFailureMutation(io,@"OWNER_RESULT_BLOB_UNAVAILABLE",nil,nil,PC_MUT_UNKNOWN);
        return PCIILHostFailure(io,@"OWNER_RESULT_BLOB_UNAVAILABLE");
    }
    io->scientific_commit=(scientific ? 1 : 0);
    return PC_TX_STEP_OK;
}

/* A successful owner call may have written a receipt or control record
 * even when it has no scientific record ID to put in the envelope. */
static pc_tx_step_result PCIILOkAfterOwner(pc_tx_step_io *io, id blob, NSString *record, int scientific)
{
    pc_tx_step_result result=PCIILOk(io,blob,record,scientific);
    if (result==PC_TX_STEP_HOST_FAILURE) io->mutation=PC_MUT_UNKNOWN;
    return result;
}

static pc_tx_reconcile_result PCIILAdopt(pc_tx_step_io *io, id blob, NSString *record)
{
    if (PCIILNonEmptyString(record) && !pc_id_copy(io->record_id,
            sizeof(io->record_id), [record UTF8String])) {
        PCIILCopy(io->code,sizeof(io->code),@"SCIENTIFIC_RECORD_IDENTITY_CAPACITY");
        PCIILCarryDeclaration(io,PC_PROV_HOST,PC_DISP_HOST_INTERNAL,PC_MUT_NONE,
            PCIILInvariantForCode(@"SCIENTIFIC_RECORD_IDENTITY_CAPACITY"),nil);
        return PC_TX_RECONCILE_DIVERGED;
    }
    io->blob=[PCTransactionAdapter newBlobForValue:(blob!=nil?blob:[NSDictionary dictionary])];
    if (io->blob==NULL) {
        PCIILCopy(io->code,sizeof(io->code),@"OWNER_RESULT_BLOB_UNAVAILABLE");
        PCIILCarryDeclaration(io,PC_PROV_HOST,PC_DISP_HOST_INTERNAL,PC_MUT_NONE,
            PCIILInvariantForCode(@"OWNER_RESULT_BLOB_UNAVAILABLE"),nil);
        return PC_TX_RECONCILE_DIVERGED;
    }
    return PC_TX_RECONCILE_ADOPT;
}

static pc_tx_reconcile_result PCIILDivergedFailure(pc_tx_step_io *io, NSString *code)
{
    PCIILCopy(io->code,sizeof(io->code),code);
    PCIILCarryDeclaration(io,PC_PROV_HOST,PC_DISP_HOST_INTERNAL,PC_MUT_NONE,PCIILInvariantForCode(code),nil);
    return PC_TX_RECONCILE_DIVERGED;
}

/* ---------------- revise_hypothesis: field classes and step table ---------------- */

enum { PCIIL_REV_RESOLVE=0, PCIIL_REV_COMMIT, PCIIL_REC_RESOLVE, PCIIL_REC_COMMIT, PCIIL_REV_STEPS };
#define PCIIL_REV_ALL 0xFU
#define PCIIL_REC_ALL ((1U<<PCIIL_REC_RESOLVE)|(1U<<PCIIL_REC_COMMIT))

/* G5C16 RD-4 (amend-contract §2.2-§2.6): the ONE structural owner of binary_lab_revise_hypothesis -- this field table plus the
 * presentation table below, transcribed once from the G5C15 hand-written Session schema (descriptions verbatim, ASCII).  Nested
 * rows inherit their parent's class and invalidated steps.  Not static: +[PCCapabilityRegistry journaledCanonicalRecordNamed:]
 * generates the model-facing JSON from both tables.  Differences from the G5C15 JSON (§2.6): successor_hypothesis_id is
 * required with the "" sentinel (§2.4 strict rollout; it was optional only because "" was MISSING); maturity and the
 * disposition enums are typed in the table (they were in the JSON already); reconciliation.impact is an open object WITH typed
 * child rows (additionalProperties YES in G5C15; G5C16 PD-13, owner decision "Option A": open_object on an object that has child
 * rows); the three presence-authoritative keys stay optional, the six hypotheses_* arrays take the [] sentinel. */
static const char *const PCIILMaturityValues[]={"PROVISIONAL","TESTABLE","ACTIVE","DISFAVOURED","SUPERSEDED","DISPROVED","REOPENED",NULL};
static const char *const PCIILOQDispositionValues[]={"RESOLVED_BY_THIS_EVIDENCE","SUPERSEDED_NOT_MATERIAL","CARRIED_AS_RESIDUAL",NULL};
static const char *const PCIILOQStatementOrderValues[]={"DISPOSITION_THEN_OPEN","OPEN_THEN_DISPOSITION",NULL};
const pc_tx_field_spec PCIILReviseFields[]={
    {"hypothesis_id",PC_TX_T_STRING,1,PC_TX_FIELD_IDENTITY,NULL,0U},
    {"maturity",PC_TX_T_STRING,1,PC_TX_FIELD_AMENDABLE,PCIILMaturityValues,PCIIL_REV_ALL},
    {"predictions",PC_TX_T_ARRAY,0,PC_TX_FIELD_AMENDABLE,NULL,PCIIL_REV_ALL},   /* SO-03 / C24: omitted = the host retains the prior set; [] clears */
    {"falsifiers",PC_TX_T_ARRAY,0,PC_TX_FIELD_AMENDABLE,NULL,PCIIL_REV_ALL},
    /* G5C15 R6 / G5C16 §2.4: required, "" = none (sentinel) */
    {"successor_hypothesis_id",PC_TX_T_STRING,1,PC_TX_FIELD_AMENDABLE,NULL,PCIIL_REV_ALL},
    {"open_question_delta",PC_TX_T_OBJECT,0,PC_TX_FIELD_AMENDABLE,NULL,PCIIL_REV_ALL},
    /* closed object (additionalProperties:false): declared children */
    {"open_question_delta.carry_ids",PC_TX_T_ARRAY,0,PC_TX_FIELD_AMENDABLE,NULL,PCIIL_REV_ALL},
    {"open_question_delta.add",PC_TX_T_ARRAY,0,PC_TX_FIELD_AMENDABLE,NULL,PCIIL_REV_ALL},
    {"open_question_delta.dispositions",PC_TX_T_ARRAY,0,PC_TX_FIELD_AMENDABLE,NULL,PCIIL_REV_ALL},
    {"open_question_delta.dispositions[].open_question_id",PC_TX_T_STRING,1,PC_TX_FIELD_AMENDABLE,NULL,PCIIL_REV_ALL},
    {"open_question_delta.dispositions[].disposition",PC_TX_T_STRING,1,PC_TX_FIELD_AMENDABLE,PCIILOQDispositionValues,PCIIL_REV_ALL},
    {"open_question_delta.dispositions[].rationale",PC_TX_T_STRING,1,PC_TX_FIELD_AMENDABLE,NULL,PCIIL_REV_ALL},
    {"open_question_delta.dispositions[].evidence_refs",PC_TX_T_ARRAY,1,PC_TX_FIELD_AMENDABLE,NULL,PCIIL_REV_ALL},
    {"open_question_delta.dispositions[].resolution_gap_id",PC_TX_T_STRING,1,PC_TX_FIELD_AMENDABLE,NULL,PCIIL_REV_ALL},
    {"open_question_delta.dispositions[].statement_order",PC_TX_T_STRING,0,PC_TX_FIELD_AMENDABLE,PCIILOQStatementOrderValues,PCIIL_REV_ALL},
    {"evidence_refs",PC_TX_T_ARRAY,1,PC_TX_FIELD_AMENDABLE,NULL,PCIIL_REV_ALL},
    {"assessment",PC_TX_T_STRING,1,PC_TX_FIELD_AMENDABLE,NULL,PCIIL_REV_ALL},
    {"reason",PC_TX_T_STRING,1,PC_TX_FIELD_AMENDABLE,NULL,PCIIL_REV_ALL},
    {"reconciliation",PC_TX_T_OBJECT,0,PC_TX_FIELD_AMENDABLE,NULL,PCIIL_REC_ALL},   /* SO-03 / C22: optional second owner step; its children are required only when it is supplied */
    {"reconciliation.impact",PC_TX_T_OBJECT,1,PC_TX_FIELD_AMENDABLE,NULL,PCIIL_REC_ALL},
    {"reconciliation.impact.hypotheses_strengthened",PC_TX_T_ARRAY,1,PC_TX_FIELD_AMENDABLE,NULL,PCIIL_REC_ALL},
    {"reconciliation.impact.hypotheses_weakened",PC_TX_T_ARRAY,1,PC_TX_FIELD_AMENDABLE,NULL,PCIIL_REC_ALL},
    {"reconciliation.impact.hypotheses_unchanged",PC_TX_T_ARRAY,1,PC_TX_FIELD_AMENDABLE,NULL,PCIIL_REC_ALL},
    {"reconciliation.impact.hypotheses_reopened",PC_TX_T_ARRAY,1,PC_TX_FIELD_AMENDABLE,NULL,PCIIL_REC_ALL},
    {"reconciliation.impact.hypotheses_superseded",PC_TX_T_ARRAY,1,PC_TX_FIELD_AMENDABLE,NULL,PCIIL_REC_ALL},
    {"reconciliation.impact.hypotheses_disproved",PC_TX_T_ARRAY,1,PC_TX_FIELD_AMENDABLE,NULL,PCIIL_REC_ALL},
    {"reconciliation.impact.critical_blockers",PC_TX_T_ARRAY,0,PC_TX_FIELD_AMENDABLE,NULL,PCIIL_REC_ALL},
    {"reconciliation.impact.unresolved_anomalies",PC_TX_T_ARRAY,0,PC_TX_FIELD_AMENDABLE,NULL,PCIIL_REC_ALL},
    {"reconciliation.impact.critical_blockers_clear_basis",PC_TX_T_ARRAY,0,PC_TX_FIELD_AMENDABLE,NULL,PCIIL_REC_ALL},
    {"reconciliation.framework_adequacy",PC_TX_T_STRING,1,PC_TX_FIELD_AMENDABLE,NULL,PCIIL_REC_ALL},
    {"reconciliation.next_frontier",PC_TX_T_ARRAY,1,PC_TX_FIELD_AMENDABLE,NULL,PCIIL_REC_ALL},
    {"reconciliation.next_frontier_classifications",PC_TX_T_ARRAY,1,PC_TX_FIELD_AMENDABLE,NULL,PCIIL_REC_ALL},
    {"reconciliation.next_frontier_classifications[].frontier_entry_id",PC_TX_T_STRING,1,PC_TX_FIELD_AMENDABLE,NULL,PCIIL_REC_ALL},
    {"reconciliation.next_frontier_classifications[].description",PC_TX_T_STRING,1,PC_TX_FIELD_AMENDABLE,NULL,PCIIL_REC_ALL},
    {"reconciliation.next_frontier_classifications[].classification",PC_TX_T_STRING,1,PC_TX_FIELD_AMENDABLE,NULL,PCIIL_REC_ALL},
    {"reconciliation.next_frontier_classifications[].accounted_by_ids",PC_TX_T_ARRAY,1,PC_TX_FIELD_AMENDABLE,NULL,PCIIL_REC_ALL},
    /* optional object (asked only when real): the sentinel rule does not apply below it (§2.4) */
    {"reconciliation.next_frontier_classifications[].demotion_basis",PC_TX_T_OBJECT,0,PC_TX_FIELD_AMENDABLE,NULL,PCIIL_REC_ALL},
    {"reconciliation.next_frontier_classifications[].demotion_basis.reason",PC_TX_T_STRING,1,PC_TX_FIELD_AMENDABLE,NULL,PCIIL_REC_ALL},
    {"reconciliation.next_frontier_classifications[].demotion_basis.evidence_refs",PC_TX_T_ARRAY,1,PC_TX_FIELD_AMENDABLE,NULL,PCIIL_REC_ALL},
    {"reconciliation.reason",PC_TX_T_STRING,1,PC_TX_FIELD_AMENDABLE,NULL,PCIIL_REC_ALL}
};
const int PCIILReviseFieldCount=(int)(sizeof(PCIILReviseFields)/sizeof(PCIILReviseFields[0]));

#define PCIIL_P(path,text) {path,text,0,0L,0L,PC_TX_T_ABSENT,0,PC_TX_SENTINEL_NONE,0L}
#define PCIIL_PITEMS(path,text) {path,text,0,0L,0L,PC_TX_T_STRING,0,PC_TX_SENTINEL_NONE,0L}
#define PCIIL_PSENT(path,text) {path,text,0,0L,0L,PC_TX_T_ABSENT,0,PC_TX_SENTINEL_EMPTY_STRING,0L}
#define PCIIL_POPEN(path,text) {path,text,0,0L,0L,PC_TX_T_ABSENT,1,PC_TX_SENTINEL_NONE,0L}
#define PCIIL_PITEMSARR(path,text) {path,text,0,0L,0L,PC_TX_T_STRING,0,PC_TX_SENTINEL_EMPTY_ARRAY,0L}
const pc_tx_field_presentation PCIILRevisePresentation[]={
    PCIIL_P("","Append a hypothesis revision. Omitted predictions and falsifiers retain their prior values; explicit empty arrays clear them. Reconciliation is optional. You author the scientific revision, OQ delta and any reconciliation assessment. When supplied, Pantheon reconciles the newly minted HREV-* and supplies that trigger identifier. Pantheon hydrates OQ text, mints/binds HREV-* identity, journals irreversible steps, and still runs the existing revise/reconcile kernel validators without bypass."),
    PCIIL_P("hypothesis_id","Stable HYP-* identifier. Hypothesis contracts may be revised append-only without changing this identifier."),
    PCIIL_P("maturity","Hypothesis maturity. PROVISIONAL may be incomplete; TESTABLE/ACTIVE may be recorded without predictions or falsifiers."),
    PCIIL_PITEMS("predictions","Predictions of this hypothesis. Omit to keep the prior set; [] clears it."),
    PCIIL_PITEMS("falsifiers","Falsifiers of this hypothesis. Omit to keep the prior set; [] clears it."),
    PCIIL_PSENT("successor_hypothesis_id","Exact existing, distinct HYP-* that replaces this hypothesis; required when maturity is SUPERSEDED and otherwise an empty string (\"\" = none). When a revision changes the maturity of a retired hypothesis, Pantheon records the required REOPENED step automatically. Whether evidence disproves, supersedes or reopens a hypothesis is your judgement; Pantheon checks cited evidence currentness and lifecycle rules."),
    PCIIL_P("open_question_delta","Delta over the current hypothesis open-question set. carry_ids contains exact retained OPEN/CARRIED OQ-* handles to preserve unchanged; add contains new or re-listed question text; dispositions lists {open_question_id, disposition, rationale, evidence_refs, resolution_gap_id} for retained questions. Pantheon hydrates retained text. When the same question is listed and dispositioned, optional statement_order selects OPEN_THEN_DISPOSITION or DISPOSITION_THEN_OPEN; if omitted, disposition then open is the canonical order. The later statement is current and the earlier statement is retained. To make a disposition current without a listed open statement, do not also list that question. Re-listing a terminal OQ-* in add returns it to OPEN and retains its prior disposition as information."),
    PCIIL_PITEMS("open_question_delta.carry_ids","Exact retained OPEN/CARRIED OQ-* handles to preserve unchanged."),
    PCIIL_PITEMS("open_question_delta.add","New open-question text or a terminal question to reopen by re-listing."),
    PCIIL_P("open_question_delta.dispositions","Dispositions of retained open questions of this hypothesis."),
    PCIIL_P("open_question_delta.dispositions[].open_question_id","Exact retained OQ-* handle of the open question being dispositioned."),
    PCIIL_P("open_question_delta.dispositions[].disposition","For RESOLVED_BY_THIS_EVIDENCE, evidence_refs may be empty; supplied references must be issued and current, and Pantheon adds them to the revision's evidence set. Supplied evidence_refs and resolution_gap_id must identify records issued in this investigation; resolution_gap_id is optional traceability."),
    PCIIL_P("open_question_delta.dispositions[].rationale","Why this disposition is justified."),
    PCIIL_PITEMS("open_question_delta.dispositions[].evidence_refs","This array may be empty. Every supplied EVD-* must have been issued in this investigation. For RESOLVED_BY_THIS_EVIDENCE, supplied references must also be current and are added to the revision's evidence set. For other dispositions, issued references are normalized and retained as information; currentness is not asserted."),
    PCIIL_PSENT("open_question_delta.dispositions[].resolution_gap_id","Optional traceability. Any supplied GAP-* must have been issued in this investigation. A registered historical GAP-AUTO-* suggestion may be traced without creating a current gap or resolution. For RESOLVED_BY_THIS_EVIDENCE, Pantheon refuses an actual gap whose resolution authority has been withdrawn. Use an empty string when none; SUPERSEDED_NOT_MATERIAL and CARRIED_AS_RESIDUAL may retain an issued GAP-* as information."),
    PCIIL_P("open_question_delta.dispositions[].statement_order","Optional order when this question is both listed and dispositioned. OPEN_THEN_DISPOSITION makes the disposition current; DISPOSITION_THEN_OPEN makes OPEN current. Omission selects DISPOSITION_THEN_OPEN."),
    PCIIL_PITEMS("evidence_refs","Concrete retained Binary Lab evidence references. Use the exact evidence identifier returned by Pantheon. Model-facing handles are never evidence authority by themselves."),
    PCIIL_P("assessment","Directional/model-authored assessment such as favoured, plausible, weak or unassessed. Do not invent numeric posterior probabilities without statistical basis."),
    PCIIL_P("reason","Explicit reason for creating or transitioning state. For challenge/reopening, explain why prior evidence may be incomplete, misinterpreted or no longer applicable."),
    PCIIL_P("reconciliation","Optional. Reconciliation records the assessment for the newly minted HREV-*; Pantheon supplies that trigger identifier. The revision commits without it."),
    PCIIL_POPEN("reconciliation.impact","Directional impact bookkeeping. Every key is a string array; the host reads hypotheses_* lists, critical_blockers, unresolved_anomalies and critical_blockers_clear_basis (G5C15 R3: typed; presence of the two optional keys is authority-relevant, so omit rather than send empty when preserving)."),
    PCIIL_PITEMSARR("reconciliation.impact.hypotheses_strengthened","HYP-* identifiers whose support this reconciliation strengthened. [] = none."),
    PCIIL_PITEMSARR("reconciliation.impact.hypotheses_weakened","HYP-* identifiers whose support this reconciliation weakened. [] = none."),
    PCIIL_PITEMSARR("reconciliation.impact.hypotheses_unchanged","HYP-* identifiers examined whose standing this reconciliation left unchanged. [] = none."),
    PCIIL_PITEMSARR("reconciliation.impact.hypotheses_reopened","HYP-* identifiers this reconciliation records as reopened. [] = none."),
    PCIIL_PITEMSARR("reconciliation.impact.hypotheses_superseded","HYP-* identifiers this reconciliation records as superseded. [] = none."),
    PCIIL_PITEMSARR("reconciliation.impact.hypotheses_disproved","HYP-* identifiers this reconciliation records as disproved. [] = none."),
    PCIIL_PITEMS("reconciliation.impact.critical_blockers","Current critical blockers (causal-closure obligations naming unresolved material breadth). Omit the key to preserve the prior declaration; supply [] to clear it (critical_blockers_clear_basis is optional)."),
    PCIIL_PITEMS("reconciliation.impact.unresolved_anomalies","Unresolved anomalies. Omit the key to preserve the prior retained set; supply an explicit array (including []) only when the anomaly assessment itself changed."),
    PCIIL_PITEMS("reconciliation.impact.critical_blockers_clear_basis","Optional retained evidence identifiers showing that the cleared critical blockers no longer hold; each supplied identifier must exist and be current. [] = none."),
    PCIIL_P("reconciliation.framework_adequacy","Current conceptual-framework assessment, e.g. ADEQUATE, INADEQUATE or RECONCEPTUALIZING. This governs stale qualification, not exploratory freedom."),
    PCIIL_PITEMS("reconciliation.next_frontier","The next investigation frontier as text. Exact retained NF-* handles are resolved to their retained descriptions; ordinary strings pass through as text, and exact duplicate strings collapse during storage normalization. Typed classifications are supplied separately and need not correspond one-to-one with these strings."),
    PCIIL_P("reconciliation.next_frontier_classifications","Supply an array; send [] when there are no typed entries. Entries are optional and need not correspond one-to-one with next_frontier strings. Supplied IDs, classifications, and citations are validated."),
    PCIIL_PSENT("reconciliation.next_frontier_classifications[].frontier_entry_id","Existing NF-* frontier_entry_id when disposing/updating a retained entry; empty string for a newly authored frontier item."),
    PCIIL_PSENT("reconciliation.next_frontier_classifications[].description","For an existing NF-* ID, an empty description preserves the retained description. For a new entry, provide the new description. Typed descriptions are stored separately from next_frontier text."),
    PCIIL_P("reconciliation.next_frontier_classifications[].classification","MATERIAL_CANDIDATE or OPTIONAL_FUTURE records materiality; ACCOUNTED_BY_RETAINED_WORK or SUPERSEDED_BY_EVIDENCE records a terminal disposition. These typed records update the retained entry but do not require matching or omitting any next_frontier text. A MATERIAL_CANDIDATE may be demoted to OPTIONAL_FUTURE with or without a demotion basis."),
    PCIIL_PITEMS("reconciliation.next_frontier_classifications[].accounted_by_ids","For ACCOUNTED_BY_RETAINED_WORK cite only retained closure-accounted material GAP-* / actionable PLAN-* identities. For SUPERSEDED_BY_EVIDENCE cite only retained, current EVD-* evidence. Citing is your choice ([] is allowed); every supplied identifier must exist and be of that type. New/non-terminal entries normally use []."),
    PCIIL_P("reconciliation.next_frontier_classifications[].demotion_basis","Optional reason and current evidence supporting a MATERIAL_CANDIDATE to OPTIONAL_FUTURE demotion. A valid first basis on a demotion is retained and included in terminal demotion listings; a later or otherwise inapplicable supplied basis may be kept as a note."),
    PCIIL_P("reconciliation.next_frontier_classifications[].demotion_basis.reason","Why this item is no longer material."),
    PCIIL_PITEMS("reconciliation.next_frontier_classifications[].demotion_basis.evidence_refs","Retained evidence identifiers supporting the demotion; at least one, every one current."),
    PCIIL_P("reconciliation.reason","Explicit reason for creating or transitioning state. For challenge/reopening, explain why prior evidence may be incomplete, misinterpreted or no longer applicable.")
};
const int PCIILRevisePresentationCount=(int)(sizeof(PCIILRevisePresentation)/sizeof(PCIILRevisePresentation[0]));
#undef PCIIL_P
#undef PCIIL_PITEMS
#undef PCIIL_PSENT
#undef PCIIL_POPEN
#undef PCIIL_PITEMSARR
static const pc_tx_step_spec PCIILReviseSteps[]={
    {"REVISION_RESOLVE",PC_TX_OWNER_HOST,PC_TX_EFFECT_NONE,0U,NULL,NULL,-1},
    {"REVISION",PC_TX_OWNER_KERNEL,PC_TX_EFFECT_SCIENTIFIC,0U,NULL,NULL,-1},
    {"RECONCILIATION_RESOLVE",PC_TX_OWNER_HOST,PC_TX_EFFECT_NONE,0U,NULL,NULL,-1},
    {"RECONCILIATION",PC_TX_OWNER_KERNEL,PC_TX_EFFECT_SCIENTIFIC,0U,NULL,NULL,-1}
};
static const char *const PCIILReviseLawful[]={"NEW_REVISION_IN_A_NEW_CALL_AFTER_RECONCILIATION","KEEP_COMMITTED_REVISION_ABANDON_AMENDMENT",NULL};

/* ---------------- callbacks (user = PCInvestigationIntentLayer) ---------------- */

static pc_tx_step_result PCIILReviseExecute(void *user, const pc_tx_txn *t, int step, pc_tx_step_io *io);
static pc_tx_reconcile_result PCIILReviseReconcile(void *user, const pc_tx_txn *t, int step, pc_tx_step_io *io);
static int PCIILReviseIdempotent(void *user, const pc_tx_txn *t);
static int PCIILReviseStillCurrent(void *user, const pc_tx_txn *t);
static char *PCIILReviseCompose(void *user, const pc_tx_txn *t);
static pc_tx_step_result PCIILExternalExecute(void *user, const pc_tx_txn *t, int step, pc_tx_step_io *io);
static pc_tx_reconcile_result PCIILExternalReconcile(void *user, const pc_tx_txn *t, int step, pc_tx_step_io *io);
static int PCIILExternalIdempotent(void *user, const pc_tx_txn *t);
static int PCIILExternalStillCurrent(void *user, const pc_tx_txn *t);
static int PCIILAcquisitionReplayHistoryAvailable(void *user, const pc_tx_txn *replay, const pc_tx_input *input);
static int PCIILExternalDecisionNeeded(void *user, const pc_tx_txn *t, int step, pc_tx_decision *d);
static char *PCIILExternalCompose(void *user, const pc_tx_txn *t);
/* G5C16 PD-11: the transaction's arguments as an owner reads them (declared sentinels absent, mechanisms §2.3) */
static NSDictionary *PCIILArguments(PCInvestigationIntentLayer *layer, const pc_tx_txn *t);
static pc_tx_step_result PCIILOwnerMutationExecute(void *user, const pc_tx_txn *t, int step, pc_tx_step_io *io);
static NSDictionary *PCIILCompletedOwnerRefusalOutcome(PCInvestigationIntentLayer *layer, const pc_tx_txn *t, int *status);
static int PCIILOwnerMutationCompletedRefusal(void *user, const pc_tx_txn *t, int step, pc_tx_step_io *io);
static BOOL PCIILUnknownIsolationOwner(const char *capability)
{
    return strcmp(capability,"binary_lab_record_hypothesis_contract")==0 || strcmp(capability,"binary_lab_request_user_test")==0 ||
        strcmp(capability,"binary_lab_import_external")==0 || strcmp(capability,"binary_lab_mount_image")==0 ||
        strcmp(capability,"binary_lab_unmount_image")==0;
}

static pc_tx_reconcile_result PCIILOwnerMutationReconcile(void *user, const pc_tx_txn *t, int step, pc_tx_step_io *io);
static int PCIILOwnerMutationIdempotent(void *user, const pc_tx_txn *t);
static int PCIILOwnerMutationDurableRecords(void *user, const pc_tx_txn *t, char ids[][PC_CANONICAL_ID_CAP], int max);
static int PCIILOwnerMutationStillCurrent(void *user, const pc_tx_txn *t);
static char *PCIILOwnerMutationCompose(void *user, const pc_tx_txn *t);

/* ---------------- G5C16 R6 / RD-14: the seven callback kinds run in exception-containing trampolines ----------------
 * mechanisms §2.7 item 2 as amended by amend-final M3.3 item 5(b) and amend-contract §10.4.  An Objective-C exception from an
 * owner callback would otherwise unwind through pc_tx_invoke / run_step with the engine busy (every later C02 call refused) and
 * leave the mutation journal and the executor / manager commit scope open.  Each trampoline records mjBase = pc_mj_depth() and
 * exBase = the executor scope depth, runs the real callback in @try (volatile result, single exit, no return inside
 * @try/@catch), and on an exception unwinds the journal to mjBase, abandons the commit scope to exBase and returns the
 * documented fail-closed value: a step returns PC_TX_STEP_HOST_FAILURE with CAPABILITY_EXECUTION_EXCEPTION (HOST, 2) and the
 * journal summary in the io (mj_seq, mj_aborted, mj_levels_unwound); reconcile returns DIVERGED with the same code;
 * owner/revision/acquisition still_current and idempotent -> -1 (unknown, never supersede or repeat), decision_needed -> 1 and
 * decision_answered -> 0 (Rev5 W1-17-011: ask the model again, never pass its decision), compose_result -> NULL; the mutation
 * declared is UNKNOWN when the unwound journal shows the callback wrote before throwing (NONE otherwise).  The C02 engine then
 * unwinds normally and the gateway's pause path follows.  When a trampoline runs inside an open outer scope only the levels
 * above it are popped; the outer scope closes normally. */
typedef pc_tx_step_result (*PCIILExecuteFn)(void *, const pc_tx_txn *, int, pc_tx_step_io *);
typedef pc_tx_reconcile_result (*PCIILReconcileFn)(void *, const pc_tx_txn *, int, pc_tx_step_io *);
typedef int (*PCIILPredicateFn)(void *, const pc_tx_txn *);
typedef int (*PCIILDecisionFn)(void *, const pc_tx_txn *, int, pc_tx_decision *);
typedef char *(*PCIILComposeFn)(void *, const pc_tx_txn *);

static unsigned int PCIILExecutorScopeDepth(PCInvestigationIntentLayer *layer)
{
    id runner=[layer inspectionRunner];
    return ([runner respondsToSelector:@selector(scientificCommitScopeDepth)] ? [runner scientificCommitScopeDepth] : 0U);
}

/* The one containment record of a kernel-callback exception: unwinds journal and scope, returns the R11 facts. */
static NSDictionary *PCIILContainException(PCInvestigationIntentLayer *layer, id exception, const char *callback,
                                           const pc_tx_txn *t, int step, unsigned int mjBase, unsigned int exBase,
                                           pc_tx_step_io *io)
{
    pc_mj_journal *journal=(pc_mj_journal *)calloc(1U,sizeof(pc_mj_journal));
    NSDictionary *abandoned=nil, *journalDictionary;
    NSMutableDictionary *facts;
    NSString *capability=(t!=NULL?[NSString stringWithUTF8String:t->capability_name]:@"");
    id runner=[layer inspectionRunner];
    (void)pc_mj_unwind(mjBase,journal);
    if ([runner respondsToSelector:@selector(abandonScientificCommitScopeToDepth:)])
        abandoned=[runner abandonScientificCommitScopeToDepth:exBase];
    journalDictionary=PCMutationJournalDictionary(journal);
    BOOL wroteBeforeThrow=(journal!=NULL && (journal->owner_count>0UL || journal->syncs_unlabelled_owner>0UL || journal->overflow));   /* Rev5 W1-17-011: owner-section writes (host cache excluded); overflow = cannot tell */
    if (io!=NULL && journal!=NULL) {
        io->mj_seq=journal->seq;
        io->mj_closed=0;
        io->mj_aborted=1;
        io->mj_levels_unwound=journal->levels_unwound;
        io->mj_owner_count=journal->owner_count;
        io->mj_syncs_unlabelled_owner=journal->syncs_unlabelled_owner;
        io->mj_overflow=journal->overflow;
        if (journal->n>0U) PCIILCopy(io->mj_first_path,sizeof(io->mj_first_path),[NSString stringWithUTF8String:journal->e[0].path]);
    }
    free(journal);
    facts=[NSMutableDictionary dictionaryWithDictionary:PCCapabilityExecutionExceptionFacts(exception,capability,
        (t!=NULL?[PCTransactionAdapter argumentsOfTransaction:t]:nil),@"KERNEL_CALLBACK")];
    [facts setObject:journalDictionary forKey:@"mutation_journal"];
    [facts setObject:[NSNumber numberWithBool:wroteBeforeThrow] forKey:@"wrote_before_exception"];
    [facts setObject:([[abandoned objectForKey:@"abandoned_record_ids"] isKindOfClass:[NSArray class]]
        ? [abandoned objectForKey:@"abandoned_record_ids"] : [NSArray array]) forKey:@"abandoned_record_ids"];
    [facts setObject:[NSString stringWithUTF8String:callback] forKey:@"callback"];
    [facts setObject:[NSNumber numberWithInt:step] forKey:@"step"];
    [facts setObject:(t!=NULL?[NSString stringWithUTF8String:t->transaction_id]:@"") forKey:@"transaction_id"];
    [facts setObject:[NSNumber numberWithUnsignedInt:exBase] forKey:@"executor_scope_base"];
    [layer recordKernelResult:[NSDictionary dictionaryWithObjectsAndKeys:@"CAPABILITY_EXECUTION_EXCEPTION",@"code",facts,@"host_facts",nil]];
    return facts;
}

static pc_tx_step_result PCIILTrampolineExecute(PCIILExecuteFn real, void *user, const pc_tx_txn *t, int step, pc_tx_step_io *io)
{
    PCInvestigationIntentLayer *layer=(PCInvestigationIntentLayer *)user;
    volatile pc_tx_step_result result=PC_TX_STEP_HOST_FAILURE;
    unsigned int mjBase=pc_mj_depth(), exBase=PCIILExecutorScopeDepth(layer);
    unsigned long savedBefore=[layer stepJournalSeqBefore];
    unsigned int savedBase=[layer stepJournalDepthBase];
    [layer setStepJournalSeqBefore:pc_mj_last_seq() depthBase:mjBase];
    @try {
        result=real(user,t,step,io);
    }
    @catch (id exception) {
        NSDictionary *facts=PCIILContainException(layer,exception,"execute",t,step,mjBase,exBase,io);
        /* These owner commits call the revision or reconciliation manager directly. They
         * has no enclosing mutation journal that proves absence of writes,
         * so even an apparently empty exception journal cannot establish
         * that the owner did not commit. Recover the armed step from owner
         * authority before attempting it again. */
        BOOL ownerMayHaveCommitted=(t!=NULL && (step==PCIIL_REV_COMMIT || step==PCIIL_REC_COMMIT) &&
            strcmp(t->capability_name,"binary_lab_revise_hypothesis")==0);
        result=PCIILHostFailureMutation(io,@"CAPABILITY_EXECUTION_EXCEPTION",@"CAPABILITY_EXECUTION_EXCEPTION",facts,
            ([[facts objectForKey:@"wrote_before_exception"] boolValue] || ownerMayHaveCommitted ? PC_MUT_UNKNOWN : PC_MUT_NONE));
    }
    @finally {
        [layer setStepJournalSeqBefore:savedBefore depthBase:savedBase];
    }
    return result;
}

static pc_tx_reconcile_result PCIILTrampolineReconcile(PCIILReconcileFn real, void *user, const pc_tx_txn *t, int step, pc_tx_step_io *io)
{
    PCInvestigationIntentLayer *layer=(PCInvestigationIntentLayer *)user;
    volatile pc_tx_reconcile_result result=PC_TX_RECONCILE_DIVERGED;
    unsigned int mjBase=pc_mj_depth(), exBase=PCIILExecutorScopeDepth(layer);
    @try {
        result=real(user,t,step,io);
    }
    @catch (id exception) {
        NSDictionary *facts=PCIILContainException(layer,exception,"reconcile_armed",t,step,mjBase,exBase,io);
        PCIILCopy(io->code,sizeof(io->code),@"CAPABILITY_EXECUTION_EXCEPTION");
        PCIILCarryDeclaration(io,PC_PROV_HOST,PC_DISP_HOST_INTERNAL,
            ([[facts objectForKey:@"wrote_before_exception"] boolValue] ? PC_MUT_UNKNOWN : PC_MUT_NONE),   /* Rev5 W1-17-011 */
            @"CAPABILITY_EXECUTION_EXCEPTION",facts);
        result=PC_TX_RECONCILE_DIVERGED;
    }
    return result;
}

static int PCIILTrampolinePredicate(PCIILPredicateFn real, const char *callback, int failClosed, void *user, const pc_tx_txn *t)
{
    PCInvestigationIntentLayer *layer=(PCInvestigationIntentLayer *)user;
    volatile int result=failClosed;
    unsigned int mjBase=pc_mj_depth(), exBase=PCIILExecutorScopeDepth(layer);
    @try {
        result=real(user,t);
    }
    @catch (id exception) {
        (void)PCIILContainException(layer,exception,callback,t,-1,mjBase,exBase,NULL);
        result=failClosed;
    }
    return result;
}

static int PCIILTrampolineDecision(PCIILDecisionFn real, void *user, const pc_tx_txn *t, int step, pc_tx_decision *d)
{
    PCInvestigationIntentLayer *layer=(PCInvestigationIntentLayer *)user;
    volatile int result=1;
    unsigned int mjBase=pc_mj_depth(), exBase=PCIILExecutorScopeDepth(layer);
    @try {
        result=real(user,t,step,d);
    }
    @catch (id exception) {
        (void)PCIILContainException(layer,exception,"decision_needed",t,step,mjBase,exBase,NULL);
        /* Rev5 (Haiku W1-17-011): fail CLOSED = the decision is needed.  0 ("not needed") let the engine pass the model's decision
         * (e.g. the packet ACCEPT/REVISE) and run the steps after it; 1 asks the model again and executes nothing. */
        result=1;
    }
    return result;
}

static char *PCIILTrampolineCompose(PCIILComposeFn real, void *user, const pc_tx_txn *t)
{
    PCInvestigationIntentLayer *layer=(PCInvestigationIntentLayer *)user;
    char * volatile result=NULL;
    unsigned int mjBase=pc_mj_depth(), exBase=PCIILExecutorScopeDepth(layer);
    @try {
        result=real(user,t);
    }
    @catch (id exception) {
        (void)PCIILContainException(layer,exception,"compose_result",t,-1,mjBase,exBase,NULL);
        result=NULL;
    }
    return result;
}

#define PCIIL_EXECUTE_TRAMPOLINE(name, real) \
    static pc_tx_step_result name(void *u, const pc_tx_txn *t, int s, pc_tx_step_io *io) { return PCIILTrampolineExecute(real, u, t, s, io); }
#define PCIIL_RECONCILE_TRAMPOLINE(name, real) \
    static pc_tx_reconcile_result name(void *u, const pc_tx_txn *t, int s, pc_tx_step_io *io) { return PCIILTrampolineReconcile(real, u, t, s, io); }
#define PCIIL_PREDICATE_TRAMPOLINE(name, real, kind, failClosed) \
    static int name(void *u, const pc_tx_txn *t) { return PCIILTrampolinePredicate(real, kind, failClosed, u, t); }
#define PCIIL_COMPOSE_TRAMPOLINE(name, real) \
    static char *name(void *u, const pc_tx_txn *t) { return PCIILTrampolineCompose(real, u, t); }

PCIIL_EXECUTE_TRAMPOLINE(PCIILTrampReviseExecute, PCIILReviseExecute)
PCIIL_RECONCILE_TRAMPOLINE(PCIILTrampReviseReconcile, PCIILReviseReconcile)
PCIIL_PREDICATE_TRAMPOLINE(PCIILTrampReviseIdempotent, PCIILReviseIdempotent, "idempotent", -1)
PCIIL_PREDICATE_TRAMPOLINE(PCIILTrampReviseStillCurrent, PCIILReviseStillCurrent, "still_current", -1)
PCIIL_COMPOSE_TRAMPOLINE(PCIILTrampReviseCompose, PCIILReviseCompose)
PCIIL_EXECUTE_TRAMPOLINE(PCIILTrampExternalExecute, PCIILExternalExecute)
PCIIL_RECONCILE_TRAMPOLINE(PCIILTrampExternalReconcile, PCIILExternalReconcile)
PCIIL_PREDICATE_TRAMPOLINE(PCIILTrampExternalIdempotent, PCIILExternalIdempotent, "idempotent", -1)
PCIIL_PREDICATE_TRAMPOLINE(PCIILTrampExternalStillCurrent, PCIILExternalStillCurrent, "still_current", -1)
PCIIL_COMPOSE_TRAMPOLINE(PCIILTrampExternalCompose, PCIILExternalCompose)
static int PCIILTrampExternalDecisionNeeded(void *u, const pc_tx_txn *t, int s, pc_tx_decision *d)
{
    return PCIILTrampolineDecision(PCIILExternalDecisionNeeded, u, t, s, d);
}
/* RC585-D02 (audit F-ACQ-02): packet_review.disposition REQUEST means "show me the compiled draft first" -- a request for the decision,
 * not an answer to it.  Only ACCEPT or REVISE answers PACKET_DECISION, so REQUEST is asked as the decision with the draft attached
 * (NEEDS_MODEL_DECISION), never refused as malformed input.  Every other step: present = answered (engine default). */
static int PCIILExternalDecisionAnswered(void *user, const pc_tx_txn *t, int step)
{
    PCInvestigationIntentLayer *layer=(PCInvestigationIntentLayer *)user;
    NSString *disposition;
    if (step!=PC_ACQ_STEP_PACKET_DECISION) return 1;
    disposition=[[PCIILTrimmedString([PCIILDictionary([PCIILArguments(layer,t) objectForKey:@"packet_review"]) objectForKey:@"disposition"]) description] uppercaseString];
    return ([disposition isEqualToString:@"ACCEPT"] || [disposition isEqualToString:@"REVISE"]) ? 1 : 0;
}
static int PCIILTrampExternalDecisionAnswered(void *u, const pc_tx_txn *t, int s)
{
    PCInvestigationIntentLayer *layer=(PCInvestigationIntentLayer *)u;
    volatile int result=0;
    unsigned int mjBase=pc_mj_depth(), exBase=PCIILExecutorScopeDepth(layer);
    @try { result=PCIILExternalDecisionAnswered(u,t,s); }
    @catch (id exception) {   /* Rev5 (Haiku W1-17-011): fail CLOSED = not answered (the decision is asked again; nothing runs) */
        (void)PCIILContainException(layer,exception,"decision_answered",t,s,mjBase,exBase,NULL); result=0; }
    return result;
}
PCIIL_EXECUTE_TRAMPOLINE(PCIILTrampOwnerMutationExecute, PCIILOwnerMutationExecute)
PCIIL_RECONCILE_TRAMPOLINE(PCIILTrampOwnerMutationReconcile, PCIILOwnerMutationReconcile)
PCIIL_PREDICATE_TRAMPOLINE(PCIILTrampOwnerMutationIdempotent, PCIILOwnerMutationIdempotent, "idempotent", -1)
PCIIL_PREDICATE_TRAMPOLINE(PCIILTrampOwnerMutationStillCurrent, PCIILOwnerMutationStillCurrent, "still_current", -1)
PCIIL_COMPOSE_TRAMPOLINE(PCIILTrampOwnerMutationCompose, PCIILOwnerMutationCompose)
static int PCIILTrampOwnerMutationCompletedRefusal(void *u, const pc_tx_txn *t, int s, pc_tx_step_io *io)
{
    PCInvestigationIntentLayer *layer=(PCInvestigationIntentLayer *)u;
    volatile int result=-1;
    unsigned int mjBase=pc_mj_depth(), exBase=PCIILExecutorScopeDepth(layer);
    @try { result=PCIILOwnerMutationCompletedRefusal(u,t,s,io); }
    @catch (id exception) {
        (void)PCIILContainException(layer,exception,"completed_refusal",t,s,mjBase,exBase,io);
        result=-1;
    }
    return result;
}

/* Contract 03 helpers used by the methods below (defined with the program). */
static NSDictionary *PCIILBindExternalArguments(PCInvestigationIntentLayer *layer, NSDictionary *arguments);

/* Both owner state and receipt use the exact issued "<transaction>/LOCAL_ACCESS" reference. */
static NSString *PCIILLocalAccessTransactionIdentifier(NSString *ownerReference)
{
    const char *reference=[ownerReference UTF8String];
    const char *marker="/LOCAL_ACCESS";
    size_t length, markerLength=strlen(marker);
    if (reference==NULL) return nil;
    length=strlen(reference);
    if (length!=[ownerReference lengthOfBytesUsingEncoding:NSUTF8StringEncoding] || length<=markerLength ||
        strcmp(reference+length-markerLength,marker)!=0) return nil;
    return [[[NSString alloc] initWithBytes:reference length:(NSUInteger)(length-markerLength) encoding:NSUTF8StringEncoding] autorelease];
}

@implementation PCInvestigationIntentLayer

/* Reuse the existing revision identity predicate before owner publication. */
+ (BOOL)prebindRevision:(NSDictionary *)record matchesResolved:(NSDictionary *)resolved previousIdentifier:(NSString *)identifier previous:(NSDictionary *)previous
{
    return PCIILRevisionRecordMatchesResolvedCall(record,resolved,identifier,previous);
}

+ (BOOL)prebindCreatedHypothesis:(NSDictionary *)record matchesArguments:(NSDictionary *)arguments
{
    return PCIILCreatedHypothesisMatches(record,arguments);
}

- (id)initWithBinaryLabManager:(PCBinaryLabManager *)manager referenceResolver:(PCReferenceResolver *)resolver
{
    self=[super init];
    if (self!=nil) {
        _manager=[manager retain];
        _resolver=[resolver retain];
        _adapter=nil;
        _inspectionRunner=nil;
        _modelCallDepth=0;
    }
    return self;
}

- (PCBinaryLabManager *)manager { return _manager; }
- (PCReferenceResolver *)resolver { return _resolver; }
- (id)inspectionRunner { return _inspectionRunner; }
- (void)setInspectionRunner:(id)runner { _inspectionRunner=runner; }
- (void)recordKernelResult:(NSDictionary *)kernelResult { [_adapter setLastKernelResult:kernelResult]; }
- (PCTransactionAdapter *)transactionAdapter { return _adapter; }

- (void)setTransactionAdapter:(PCTransactionAdapter *)adapter
{ (void)[self setTransactionAdapter:adapter reason:NULL]; }

- (BOOL)setTransactionAdapter:(PCTransactionAdapter *)adapter reason:(NSString **)reason
{
    PCTransactionAdapter *scoped=nil; pc_ln_operation_token token; BOOL unchanged=NO, invalid=NO, ok=NO, mutated=NO;
    memset(&token,0,sizeof(token));
    @synchronized(self) {
        if (_adapter==adapter) { unchanged=YES; ok=(adapter==nil || [_unregisteredCapabilities count]==0U); }
        else if (_adapter!=nil && adapter!=nil) invalid=YES;
        else scoped=[(_adapter!=nil ? _adapter : adapter) retain];
    }
    if (unchanged) { if (!ok && reason!=NULL) *reason=@"The intent-layer binding is incomplete."; return ok; }
    if (invalid || scoped==nil || ![scoped beginLeaseOperation:&token reason:reason]) {
        if (reason!=NULL && *reason==nil) *reason=@"The intent-layer transaction binding is unavailable.";
        [scoped release]; return NO;
    }
    @try { ok=[self setTransactionAdapter:adapter operation:&token reason:reason mutated:&mutated]; }
    @catch (id exception) { if (mutated) (void)[scoped abandonLeaseOperation:&token reason:NULL]; @throw; }
    @finally { if (token.guard!=NULL) { if (ok || !mutated) { if (![scoped endLeaseOperation:&token reason:reason]) ok=NO; } else (void)[scoped abandonLeaseOperation:&token reason:NULL]; } [scoped release]; }
    return ok;
}

- (BOOL)setTransactionAdapter:(PCTransactionAdapter *)adapter operation:(const void *)token reason:(NSString **)reason
{ return [self setTransactionAdapter:adapter operation:token reason:reason mutated:NULL]; }

- (BOOL)setTransactionAdapter:(PCTransactionAdapter *)adapter operation:(const void *)token reason:(NSString **)reason mutated:(BOOL *)mutated
{
    BOOL ok=NO;
    if (mutated!=NULL) *mutated=NO;
    @synchronized(self) {
        PCTransactionAdapter *scoped=(_adapter!=nil ? _adapter : adapter);
        if (_adapter==adapter) ok=(adapter==nil || [_unregisteredCapabilities count]==0U);
        else if (!(_adapter!=nil && adapter!=nil) && scoped!=nil && [scoped validateLeaseOperation:token allowTeardown:(adapter==nil)]) {
            pc_tx_engine *engine=(adapter!=nil ? (pc_tx_engine *)[adapter engine] : NULL);
            void *revisionOwner=(engine!=NULL ? pc_tx_capability_owner(engine,"binary_lab_revise_hypothesis") : NULL);
            void *acquisitionOwner=(engine!=NULL ? pc_tx_capability_owner(engine,PC_ACQ_CAPABILITY) : NULL);
            void *pharosOwner=(engine!=NULL ? pc_tx_capability_owner(engine,PC_PHAROS_CAPABILITY) : NULL);
            BOOL available=((revisionOwner==NULL || revisionOwner==(void *)self) && (acquisitionOwner==NULL || acquisitionOwner==(void *)self) && (pharosOwner==NULL || pharosOwner==(void *)self));
            unsigned index;
            for (index=0; available && engine!=NULL && index<PCBinaryLabMutationSemanticsCount(); index++) {
                const PCBinaryLabMutationSemanticsRow *row=PCBinaryLabMutationSemanticsAt(index);
                void *existing=pc_tx_capability_owner(engine,row->capability);
                if (existing!=NULL && existing!=(void *)self) available=NO;
            }
            if (available && (adapter==nil || [adapter reserveIntentBindingOwner:self operation:token])) {
                if (mutated!=NULL) *mutated=YES;
                ok=[self setTransactionAdapterBody:adapter operation:token];
                if (ok) ok=(_adapter==adapter && (adapter==nil || [_unregisteredCapabilities count]==0U));
            }
        }
    }
    if (!ok && reason!=NULL) *reason=@"The intent-layer transaction binding is busy, unauthorized or incomplete.";
    return ok;
}

- (BOOL)setTransactionAdapterBody:(PCTransactionAdapter *)adapter operation:(const void *)token
{
    pc_tx_engine *engine;
    pc_tx_capability capability;
    void *previousOwner;
    if (adapter==_adapter) return YES;
    if ([_adapter engine]!=NULL && !pc_tx_unbind_owner_checked((pc_tx_engine *)[_adapter engine],self)) return NO;
    if (_adapter!=nil && adapter==nil && ![_adapter clearIntentBindingOwner:self operation:token]) return NO;
    [_adapter release];
    _adapter=[adapter retain];
    [_unregisteredCapabilities release];
    _unregisteredCapabilities=[[NSMutableSet alloc] init];
    engine=(pc_tx_engine *)[_adapter engine];
    if (engine==NULL) return adapter==nil;
    /* One owner at a time: a new executor's intent layer takes the lineage
     * engine over explicitly, so no callback can reach a released owner. */
    previousOwner=pc_tx_capability_owner(engine,"binary_lab_revise_hypothesis");
    if (previousOwner!=NULL && previousOwner!=(void *)self) return NO;
    previousOwner=pc_tx_capability_owner(engine,PC_ACQ_CAPABILITY);
    if (previousOwner!=NULL && previousOwner!=(void *)self) return NO;
    previousOwner=pc_tx_capability_owner(engine,PC_PHAROS_CAPABILITY);
    if (previousOwner!=NULL && previousOwner!=(void *)self) return NO;

    memset(&capability,0,sizeof(capability));
    capability.name="binary_lab_revise_hypothesis";
    capability.journaled=1;
    capability.fields=PCIILReviseFields;
    capability.field_count=PCIILReviseFieldCount;
    capability.presentation=PCIILRevisePresentation;          /* G5C16 RD-4: the same owner's presentation (sentinel, items) */
    capability.presentation_count=PCIILRevisePresentationCount;
    capability.steps=PCIILReviseSteps;
    capability.step_count=PCIIL_REV_STEPS;
    capability.host_id_field="intent_id";
    capability.lawful_transitions=PCIILReviseLawful;
    capability.user=self;
    capability.execute=PCIILTrampReviseExecute;
    capability.reconcile_armed=PCIILTrampReviseReconcile;
    capability.idempotent=PCIILTrampReviseIdempotent;
    capability.still_current=PCIILTrampReviseStillCurrent;
    capability.compose_result=PCIILTrampReviseCompose;
    capability.canonical_target_identity=PCIILCanonicalTargetIdentity;
    capability.satisfies_direct_obligations=1;   /* G5C13 R2 (F1): a listed satisfier's success binds */
    if (!pc_tx_register_capability(engine,&capability))      /* G5C16 Group 2 (PD-19): the refusal is kept, never dropped */
        [_unregisteredCapabilities addObject:[NSString stringWithUTF8String:capability.name]];

    /* The Contract 03 program is data (PCAcquisitionCore): field classes, the 17-step table and the lawful
     * transitions.  The model never supplies or sees a transaction id, so there is no host id field. */
    memset(&capability,0,sizeof(capability));
    capability.name=PC_ACQ_CAPABILITY;
    capability.journaled=1;
    capability.fields=pc_acq_fields;
    capability.field_count=pc_acq_field_count;
#if defined(PC_ACQ_HAS_PRESENTATION) && PC_ACQ_HAS_PRESENTATION
    capability.presentation=pc_acq_presentation;              /* G5C16 RD-4 (PCAcquisitionCore owner table) */
    capability.presentation_count=pc_acq_presentation_count;
#endif   /* until PCAcquisitionCore.h carries PC_ACQ_HAS_PRESENTATION (requested, requests/COORDINATOR.md) */
    capability.steps=pc_acq_steps;
    capability.step_count=PC_ACQ_STEP_COUNT;
    capability.lawful_transitions=pc_acq_lawful_transitions;
    capability.user=self;
    capability.execute=PCIILTrampExternalExecute;
    capability.reconcile_armed=PCIILTrampExternalReconcile;
    capability.idempotent=PCIILTrampExternalIdempotent;
    capability.replay_archived=1;
    capability.replay_history_available=PCIILAcquisitionReplayHistoryAvailable;
    capability.still_current=PCIILTrampExternalStillCurrent;
    capability.decision_needed=PCIILTrampExternalDecisionNeeded;
    capability.decision_answered=PCIILTrampExternalDecisionAnswered;   /* RC585-D02 F-ACQ-02 */
    capability.compose_result=PCIILTrampExternalCompose;
    capability.canonical_target_identity=PCIILCanonicalTargetIdentity;
    capability.satisfies_direct_obligations=1;   /* G5C13 R2 (F1): a listed satisfier's success binds */
    if (!pc_tx_register_capability(engine,&capability))      /* G5C16 Group 2 (PD-19) */
        [_unregisteredCapabilities addObject:[NSString stringWithUTF8String:capability.name]];

    /* Same transaction program, but an independent, exact journal identity
     * and a typed source/selector schema for this acquisition family member. */
    capability.name=PC_PHAROS_CAPABILITY;
    capability.fields=pc_pharos_fields;
    capability.field_count=pc_pharos_field_count;
    capability.presentation=pc_pharos_presentation;
    capability.presentation_count=pc_pharos_presentation_count;
    if (!pc_tx_register_capability(engine,&capability))
        [_unregisteredCapabilities addObject:[NSString stringWithUTF8String:capability.name]];

    /* C14-02: every durable single-step Binary Lab mutation is a journaled two-row capability: OWNER_PRESTATE (host,
     * no effect: the owner's fingerprint of the state it will change, journaled before the effect) then OWNER_COMMIT
     * (the owner's mutation, ARMED before it runs).  The semantics are Binary Lab's (PCBinaryLabMutationSemantics). */
    {
        unsigned index;
        for (index=0; index<PCBinaryLabMutationSemanticsCount(); index++) {
            const PCBinaryLabMutationSemanticsRow *row=PCBinaryLabMutationSemanticsAt(index);
            previousOwner=pc_tx_capability_owner(engine,row->capability);
            if (previousOwner!=NULL && previousOwner!=(void *)self) return NO;
            memset(&capability,0,sizeof(capability));
            capability.name=row->capability;
            capability.unknown_isolation_supported=PCIILUnknownIsolationOwner(row->capability);
            capability.journaled=1;
            capability.fields=row->fields;
            capability.field_count=row->field_count;
#if defined(PCBLM_HAS_PRESENTATION) && PCBLM_HAS_PRESENTATION
            capability.presentation=row->presentation;            /* G5C16 RD-4 (PCBinaryLabMutationSemantics owner rows) */
            capability.presentation_count=row->presentation_count;
#endif   /* until the semantics row carries PCBLM_HAS_PRESENTATION (requested, requests/COORDINATOR.md) */
            capability.steps=PCBinaryLabMutationSteps(row);
            capability.step_count=PCBLM_STEP_COUNT;
            capability.user=self;
            capability.execute=PCIILTrampOwnerMutationExecute;
            capability.reconcile_armed=PCIILTrampOwnerMutationReconcile;
            capability.idempotent=PCIILTrampOwnerMutationIdempotent;
            capability.durable_records=PCIILOwnerMutationDurableRecords;   /* Rev5 R1 */
            capability.still_current=PCIILTrampOwnerMutationStillCurrent;
            capability.compose_result=PCIILTrampOwnerMutationCompose;
            capability.completed_refusal=PCIILTrampOwnerMutationCompletedRefusal;
            capability.canonical_target_identity=PCIILCanonicalTargetIdentity;
            capability.satisfies_direct_obligations=1;
            if (!pc_tx_register_capability(engine,&capability))   /* G5C16 Group 2 (PD-19) */
                [_unregisteredCapabilities addObject:[NSString stringWithUTF8String:capability.name]];
        }
    }
    return [_unregisteredCapabilities count]==0U;
}

- (unsigned long)stepJournalSeqBefore { return _stepJournalSeqBefore; }
- (unsigned int)stepJournalDepthBase { return _stepJournalDepthBase; }
- (void)setStepJournalSeqBefore:(unsigned long)before depthBase:(unsigned int)depth
{
    _stepJournalSeqBefore=before;
    _stepJournalDepthBase=depth;
}

- (BOOL)isOwnerJournaledMutation:(NSString *)capability
{
    return ([capability isKindOfClass:[NSString class]] &&
            PCBinaryLabMutationSemanticsLookup([capability UTF8String])!=NULL) ? YES : NO;
}

- (void)setExternalEvidenceOwner:(id)owner { _externalEvidenceOwner=owner; }
- (id)externalEvidenceOwner { return _externalEvidenceOwner; }

- (void)recordOwnerMutationResult:(NSDictionary *)result
{
    [_lastOwnerMutationResult release];
    _lastOwnerMutationResult=[result retain];
}

- (NSDictionary *)completedOwnerRefusalForTransaction:(const void *)transaction
                                       expectedCall:(NSDictionary *)expected reason:(NSString **)reason
{
    const pc_tx_txn *t=(const pc_tx_txn *)transaction;
    int status=0;
    if (reason!=NULL) *reason=nil;
    NSDictionary *result=PCIILCompletedOwnerRefusalOutcome(self,t,&status);
    if (status<0) { if (reason!=NULL) *reason=@"COMPLETED_REFUSAL_PROOF_UNAVAILABLE"; return nil; }
    if (result==nil) return nil;
    NSDictionary *pre=[PCTransactionAdapter resultOfTransaction:t step:PCBLM_STEP_OWNER_PRESTATE];
    NSDictionary *origin=[pre objectForKey:@"originCallContext"];
    if (![expected isKindOfClass:[NSDictionary class]] ||
        ![[origin objectForKey:@"call_id"] isEqual:[expected objectForKey:@"call_id"]] ||
        ![[origin objectForKey:@"turn"] isEqual:[expected objectForKey:@"turn"]] ||
        ![[origin objectForKey:@"origin_arguments_json"] isEqual:[expected objectForKey:@"origin_arguments_json"]] ||
        ![[origin objectForKey:@"origin_arguments_sha256"] isEqual:[expected objectForKey:@"origin_arguments_sha256"]]) {
        if (reason!=NULL) *reason=@"COMPLETED_REFUSAL_CALL_IDENTITY_MISMATCH";
        return nil;
    }
    return result;
}

- (NSString *)ownerMutationFingerprintForCapability:(NSString *)capability arguments:(NSDictionary *)arguments
{
    const PCBinaryLabMutationSemanticsRow *row=([capability isKindOfClass:[NSString class]]
        ? PCBinaryLabMutationSemanticsLookup([capability UTF8String]) : NULL);
    NSString *scope;
    if (row==NULL) return nil;
    scope=[NSString stringWithUTF8String:row->owner_scope];
    if (row->owner==PCBLM_OWNER_EXTERNAL_EVIDENCE)
        return ([_externalEvidenceOwner respondsToSelector:@selector(ownerMutationFingerprintForScope:)]
            ? [(PCBinaryLabExternalEvidenceManager *)_externalEvidenceOwner ownerMutationFingerprintForScope:scope] : nil);
    return [_manager ownerMutationFingerprintForScope:scope arguments:PCIILDictionary(arguments)];
}

/* RC582 PAUSE-1: every intent-layer envelope has already crossed inside the engine; its typed dependencies[] are marked for the
 * Session to register exactly once (C14-02).  Shared by owner mutations, external-evidence requests and hypothesis revision. */
static NSDictionary *PCIILDependenciesPending(NSDictionary *envelope)
{
    NSMutableDictionary *marked;
    if (![envelope isKindOfClass:[NSDictionary class]]) return envelope;
    if (![[envelope objectForKey:@"dependencies"] isKindOfClass:[NSArray class]] || [(NSArray *)[envelope objectForKey:@"dependencies"] count]==0U)
        return envelope;
    marked=[NSMutableDictionary dictionaryWithDictionary:envelope];
    [marked setObject:[NSNumber numberWithBool:YES] forKey:@"c02_dependencies_pending"];
    return marked;
}

- (NSDictionary *)executeOwnerMutation:(NSString *)capability arguments:(NSDictionary *)arguments
{
    NSDictionary *rendered=nil, *owner=nil;
    NSMutableDictionary *merged;
    _modelCallDepth++;
    [self recordOwnerMutationResult:nil];
    @try {
        rendered=[self invoke:capability arguments:arguments];
        owner=[[_lastOwnerMutationResult retain] autorelease];
    }
    @finally {
        [self recordOwnerMutationResult:nil];
        _modelCallDepth--;
    }
    merged=[NSMutableDictionary dictionaryWithDictionary:[PCTransactionAdapter envelope:rendered mergedWithOwnerResult:owner]];
    return PCIILDependenciesPending(merged);
}

- (NSDictionary *)executeReviseHypothesisIntent:(NSDictionary *)arguments
{
    return PCIILDependenciesPending([self invoke:PCIILRevise arguments:arguments]);
}

- (NSDictionary *)executeRequestExternalEvidenceIntent:(NSDictionary *)arguments
{
    NSDictionary *result=nil;
    NSDictionary *resolution=[_resolver resolveArguments:arguments forToolName:@"binary_lab_request_external_evidence"];
    if (![[resolution objectForKey:@"ok"] boolValue]) return resolution;
    arguments=[resolution objectForKey:@"arguments"];
    _modelCallDepth++;
    @try {
        result=[self invoke:PCIILExternal arguments:PCIILBindExternalArguments(self,arguments)];
    }
    @finally {
        _modelCallDepth--;
    }
    if ([[result objectForKey:@"replayed"] boolValue] && [[result objectForKey:@"result"] isKindOfClass:[NSDictionary class]]) {
        NSDictionary *payload=[result objectForKey:@"result"];
        NSDictionary *oldRequest=[payload objectForKey:@"evidenceRequest"], *updatedRequest=PCBinaryLabCurrentEvidenceRequestPresentation(oldRequest);
        NSDictionary *oldPlan=[payload objectForKey:@"plan"], *updatedPlan=PCBinaryLabCurrentAcquisitionPlanPresentation(oldPlan);
        BOOL changed=(oldRequest!=nil && ![oldRequest isEqual:updatedRequest]) || (oldPlan!=nil && ![oldPlan isEqual:updatedPlan]);
        if (changed) {
            NSMutableDictionary *shown=[NSMutableDictionary dictionaryWithDictionary:payload];
            if (updatedRequest!=nil) [shown setObject:updatedRequest forKey:@"evidenceRequest"];
            if (updatedPlan!=nil) [shown setObject:updatedPlan forKey:@"plan"];
            NSMutableDictionary *envelope=[NSMutableDictionary dictionaryWithDictionary:result];
            [envelope setObject:shown forKey:@"result"]; result=envelope;
        }
    }
    /* RC582 PAUSE-1: this envelope crossed inside the C02 engine (it carries the crossing token), so the Session's crossing short-cut
     * registers its typed dependencies only when they are marked pending.  Unmarked, the FINALISE step's EXTERNAL_EVIDENCE dependency
     * never reached C05: the arbiter had nothing to wait for and refused every yield after ACTION NEEDED (AGENTTASK-EF31C3D38DEA3160,
     * ACQ-SMBUTIL-DYLD-01: 16 refused yields, no DEP record in C05/lifecycle). */
    return PCIILDependenciesPending(result);
}

- (NSDictionary *)executeRequestPharosIntent:(NSDictionary *)arguments
{
    NSDictionary *resolution=[_resolver resolveArguments:arguments forToolName:@"binary_lab_request_kext_decompilation"], *result;
    if (![[resolution objectForKey:@"ok"] boolValue]) return resolution;
    _modelCallDepth++;
    @try { result=[self invoke:@"binary_lab_request_kext_decompilation" arguments:[resolution objectForKey:@"arguments"]]; }
    @finally { _modelCallDepth--; }
    return PCIILDependenciesPending(result);
}

/* YES only while a model call is executing.  Everything else (the continuation junction, owner re-runs) is
 * deterministic work with no new input, which must never end in MALFORMED: that would fail the lineage closed. */
- (BOOL)inModelCall { return _modelCallDepth>0; }

- (NSDictionary *)invoke:(NSString *)capability arguments:(NSDictionary *)arguments
{
    /* G5C16 Group 2 (PD-19; owner decision 9 Oct item 4): a capability whose registration was refused is a host defect (the tables are
     * static, so it fails the same way on every build); it is refused here as a HOST failure and never reaches the engine, where it
     * would be answered UNKNOWN_CAPABILITY, a model-input refusal.  Same code and invariant as the engine-unavailable refusal. */
    if (capability!=nil && [_unregisteredCapabilities containsObject:capability])
        return PCRefusalWithExtras(PCRefusalHost(@"INTENT_TRANSACTION",@"TRANSACTION_ENGINE_UNAVAILABLE",@"TRANSACTION_ENGINE_AVAILABLE",
                [NSDictionary dictionaryWithObjectsAndKeys:capability,@"capability",@"CAPABILITY_REGISTRATION_REFUSED",@"stage",nil],
                @"The lineage transaction engine refused to register this capability; nothing was executed."),
            [NSDictionary dictionaryWithObjectsAndKeys:capability,@"capability",capability,@"action",
                @"HOST_INCONSISTENCY",@"outcome_class",@"HOST_INCONSISTENCY",@"outcomeClass",nil]);
    if (_adapter==nil || [_adapter engine]==NULL)
        return PCRefusalWithExtras(PCRefusalHost(@"INTENT_TRANSACTION",@"TRANSACTION_ENGINE_UNAVAILABLE",@"TRANSACTION_ENGINE_AVAILABLE",
                [NSDictionary dictionaryWithObjectsAndKeys:(capability!=nil?capability:@""),@"capability",nil],
                @"No lineage transaction engine is bound to this task; nothing was executed."),
            [NSDictionary dictionaryWithObjectsAndKeys:(capability!=nil?capability:@""),@"capability",(capability!=nil?capability:@""),@"action",
                @"HOST_INCONSISTENCY",@"outcome_class",@"HOST_INCONSISTENCY",@"outcomeClass",nil]);
    return [_adapter invokeCapability:capability arguments:arguments];
}

/* E34: the user granted access and resumed.  The host re-runs the waiting local-material step with no model turn. */
- (BOOL)resumeLocalAccessForOpenTransactions:(NSString **)reason
{
    pc_ln_operation_token token; BOOL result=NO; PCTransactionAdapter *adapter;
    @synchronized(self) { adapter=[_adapter retain]; }
    if (adapter==nil) return YES;
    memset(&token,0,sizeof(token));
    if (![adapter beginLeaseOperation:&token reason:reason]) { [adapter release]; return NO; }
    @try { result=[self resumeLocalAccessForOpenTransactionsBody:reason adapter:adapter]; }
    @catch (id exception) { (void)[adapter abandonLeaseOperation:&token reason:NULL]; @throw; }
    @finally { if (token.guard!=NULL && ![adapter endLeaseOperation:&token reason:reason]) result=NO; [adapter release]; }
    return result;
}

- (BOOL)resumeLocalAccessForOpenTransactionsBody:(NSString **)reason adapter:(PCTransactionAdapter *)adapter
{
    pc_tx_engine *engine=(pc_tx_engine *)[adapter engine];
    int i;
    if (engine==NULL) return YES;
    for (i=0;i<pc_tx_transaction_count(engine);i++) {
        const pc_tx_txn *t=pc_tx_transaction_at(engine,i);
        int status;
        if (t==NULL || t->state!=PC_TX_TXN_OPEN || !pc_acq_is_family_capability(t->capability_name)) continue;
        if (!t->wait_dependency_active || t->wait_dependency_kind!=PC_TX_DEP_LOCAL_ACCESS) continue;
        status=pc_tx_reset_steps(engine,t->transaction_id,PC_ACQ_STEP_LOCAL_DISCOVER,PC_ACQ_STEP_LOCAL_BOUNDARY+1);
        if (status<0) {
            if (reason!=NULL) *reason=@"The LOCAL_ACCESS return could not be applied durably (C02_DURABLE_WRITE_FAILED).";
            return NO;
        }
        /* RC585 Rev5 (Haiku W1-17-014): 0 is the engine refusing to reopen a transaction that IS waiting on LOCAL_ACCESS (engine busy or
         * broken, or a step mid-commit).  Reporting the resume as applied would leave the wait in place while the user believes access
         * was resumed; it is reported instead. */
        if (status==0) {
            if (reason!=NULL) *reason=[NSString stringWithFormat:@"The LOCAL_ACCESS return was not applied: the transaction engine did not reopen %s (busy, broken or mid-commit).",t->transaction_id];
            return NO;
        }
    }
    return YES;
}

- (NSString *)dependencyOwnerStateForLocalAccessReference:(NSString *)ownerReference
{
    pc_ln_operation_token token; NSString *result=@"UNKNOWN"; PCTransactionAdapter *adapter;
    @synchronized(self) { adapter=[_adapter retain]; }
    if (adapter==nil) return @"UNKNOWN";
    memset(&token,0,sizeof(token));
    if (![adapter beginLeaseOperation:&token reason:NULL]) { [adapter release]; return @"UNKNOWN"; }
    @try { result=[self guardedBodyDependencyOwnerStateForLocalAccessReference:ownerReference adapter:adapter]; }
    @catch (id exception) { (void)[adapter abandonLeaseOperation:&token reason:NULL]; @throw; }
    @finally { if (token.guard!=NULL && ![adapter endLeaseOperation:&token reason:NULL]) result=@"UNKNOWN"; [adapter release]; }
    return result;
}

- (NSString *)guardedBodyDependencyOwnerStateForLocalAccessReference:(NSString *)ownerReference adapter:(PCTransactionAdapter *)adapter
{
    pc_tx_engine *engine=(pc_tx_engine *)[adapter engine];
    NSString *transactionIdentifier;
    const pc_tx_txn *t;
    if (!pc_tx_engine_healthy(engine) || !PCIILNonEmptyString(ownerReference)) return @"UNKNOWN";
    transactionIdentifier=PCIILLocalAccessTransactionIdentifier(ownerReference);
    if (transactionIdentifier==nil) return @"UNKNOWN";
    t=pc_tx_find_transaction(engine,[transactionIdentifier UTF8String]);
    if (t==NULL || !pc_acq_is_family_capability(t->capability_name)) return @"UNKNOWN";
    pc_tx_settlement settlement;
    if (!pc_tx_read_settlement(t,pc_tx_find_capability(engine,t->capability_name),&settlement)) return @"UNKNOWN";
    if (settlement.status==PC_TX_SETTLEMENT_SUPERSEDED) return @"RETIRED";
    if (settlement.status==PC_TX_SETTLEMENT_FINISHED) return @"RETURNED";
    /* Local discovery may have returned while the overall program is OPEN. */
    if ((t->wait_dependency_active && t->wait_dependency_kind==PC_TX_DEP_LOCAL_ACCESS) ||
        t->steps[PC_ACQ_STEP_LOCAL_DISCOVER].state!=PC_TX_STEP_APPLIED)
        return @"OUTSTANDING";
    return @"RETURNED";
}

/* S4: the OWNER's typed RETURN receipt for a LOCAL_ACCESS reference (PCAcquisitionReceipt.h), read from the same transaction record as
 * dependencyOwnerStateForLocalAccessReference: (the conductor cross-checks the two).  UNVERIFIED Objective-C; classification is the tested C
 * (pc_acqr_mint_local_access_return).  The transaction engine records no successor for a superseded transaction, so none is named. */
- (NSString *)dependencyReceiptForLocalAccessReference:(NSString *)ownerReference
{
    pc_ln_operation_token token; NSString *result=@""; PCTransactionAdapter *adapter;
    @synchronized(self) { adapter=[_adapter retain]; }
    if (adapter==nil) return @"";
    memset(&token,0,sizeof(token));
    if (![adapter beginLeaseOperation:&token reason:NULL]) { [adapter release]; return @""; }
    @try { result=[self guardedBodyDependencyReceiptForLocalAccessReference:ownerReference adapter:adapter]; }
    @catch (id exception) { (void)[adapter abandonLeaseOperation:&token reason:NULL]; @throw; }
    @finally { if (token.guard!=NULL && ![adapter endLeaseOperation:&token reason:NULL]) result=@""; [adapter release]; }
    return result;
}

- (NSString *)guardedBodyDependencyReceiptForLocalAccessReference:(NSString *)ownerReference adapter:(PCTransactionAdapter *)adapter
{
    pc_tx_engine *engine=(pc_tx_engine *)[adapter engine];
    pc_acqr_return_facts facts;
    pc_acqr_receipt receipt;
    char line[PC_ACQR_ENCODED_MAX];
    NSString *transactionIdentifier;
    const pc_tx_txn *t=NULL;
    if (!pc_tx_engine_healthy(engine) || !PCIILNonEmptyString(ownerReference)) return @"";
    memset(&facts,0,sizeof(facts));
    facts.subject=[ownerReference UTF8String];
    transactionIdentifier=PCIILLocalAccessTransactionIdentifier(ownerReference);
    if (transactionIdentifier!=nil) t=pc_tx_find_transaction(engine,[transactionIdentifier UTF8String]);
    facts.record_present=(t!=NULL && pc_acq_is_family_capability(t->capability_name) ? 1 : 0);
    if (facts.record_present) {
        pc_tx_settlement settlement;
        facts.record_valid=pc_tx_read_settlement(t,pc_tx_find_capability(engine,t->capability_name),&settlement);
        if (facts.record_valid) {
            if (settlement.status==PC_TX_SETTLEMENT_SUPERSEDED) facts.state="SUPERSEDED";
            else if (settlement.status==PC_TX_SETTLEMENT_FINISHED) facts.state="APPLIED";
            else if ((t->wait_dependency_active && t->wait_dependency_kind==PC_TX_DEP_LOCAL_ACCESS) ||
                     t->steps[PC_ACQ_STEP_LOCAL_DISCOVER].state!=PC_TX_STEP_APPLIED) facts.state="OUTSTANDING";
            else facts.state="APPLIED";
        }
    }
    (void)pc_acqr_mint_local_access_return(&facts,&receipt);
    if (pc_acqr_encode(&receipt,line,sizeof(line))==0U) return @"";
    return [NSString stringWithUTF8String:line];
}

- (void)dealloc
{
    if ([_adapter engine]!=NULL) pc_tx_unbind_owner((pc_tx_engine *)[_adapter engine],self);
    [_adapter release];
    [_manager release];
    [_resolver release];
    [_lastOwnerMutationResult release];
    [_unregisteredCapabilities release];
    [super dealloc];
}

@end

/* ================================================================== */
/* revise_hypothesis steps                                             */
/* ================================================================== */

static pc_tx_step_result PCIILReviseExecute(void *user, const pc_tx_txn *t, int step, pc_tx_step_io *io)
{
    PCInvestigationIntentLayer *layer=(PCInvestigationIntentLayer *)user;
    PCBinaryLabManager *manager=[layer manager];
    NSDictionary *arguments=PCIILArguments(layer,t);
    if (step==PCIIL_REV_RESOLVE) {
        NSDictionary *delta=PCIILDictionary([arguments objectForKey:@"open_question_delta"]);
        NSDictionary *direct, *resolution, *snapshot;
        NSString *preRevision;
        if ([arguments objectForKey:@"open_question_delta"]==nil) delta=nil;   /* SO-03 / C24: PCIILDictionary yields {} for an absent object */
        /* SO-03 / C24: a held field the call omits is retained by the host (the resolver hydrates it from the latest retained
         * revision), never blanked; an explicit [] clears.  Only the keys actually supplied are set (a nil in a varargs
         * dictionary literal would truncate the list). */
        direct=[NSMutableDictionary dictionary];
        [(NSMutableDictionary *)direct setObject:[arguments objectForKey:@"hypothesis_id"] forKey:@"hypothesis_id"];
        [(NSMutableDictionary *)direct setObject:[arguments objectForKey:@"maturity"] forKey:@"maturity"];
        if ([[arguments objectForKey:@"predictions"] isKindOfClass:[NSArray class]]) [(NSMutableDictionary *)direct setObject:[arguments objectForKey:@"predictions"] forKey:@"predictions"];
        if ([[arguments objectForKey:@"falsifiers"] isKindOfClass:[NSArray class]]) [(NSMutableDictionary *)direct setObject:[arguments objectForKey:@"falsifiers"] forKey:@"falsifiers"];
        if (delta!=nil && [[delta objectForKey:@"carry_ids"] isKindOfClass:[NSArray class]]) {
            [(NSMutableDictionary *)direct setObject:PCIILArray([delta objectForKey:@"carry_ids"]) forKey:@"__pantheon_carry_ids"];
            [(NSMutableDictionary *)direct setObject:PCIILArray([delta objectForKey:@"add"]) forKey:@"__pantheon_added_questions"];
        } else if (delta!=nil && [[delta objectForKey:@"add"] isKindOfClass:[NSArray class]]) {
            [(NSMutableDictionary *)direct setObject:PCIILArray([delta objectForKey:@"add"]) forKey:@"__pantheon_added_questions"];
            [(NSMutableDictionary *)direct setObject:[NSNumber numberWithBool:YES] forKey:@"__pantheon_carry_retained_open_questions"];
        } else {
            [(NSMutableDictionary *)direct setObject:[NSNumber numberWithBool:YES] forKey:@"__pantheon_carry_retained_open_questions"];
        }
        [(NSMutableDictionary *)direct setObject:PCIILArray([delta objectForKey:@"dispositions"]) forKey:@"open_question_dispositions"];
        [(NSMutableDictionary *)direct setObject:[arguments objectForKey:@"evidence_refs"] forKey:@"evidence_refs"];
        [(NSMutableDictionary *)direct setObject:([arguments objectForKey:@"successor_hypothesis_id"]!=nil?[arguments objectForKey:@"successor_hypothesis_id"]:@"") forKey:@"successor_hypothesis_id"];
        [(NSMutableDictionary *)direct setObject:([arguments objectForKey:@"assessment"]!=nil?[arguments objectForKey:@"assessment"]:@"") forKey:@"assessment"];
        [(NSMutableDictionary *)direct setObject:[arguments objectForKey:@"reason"] forKey:@"reason"];
        resolution=[[layer resolver] resolveArguments:direct forToolName:@"binary_lab_revise_hypothesis"];
        if (![[resolution objectForKey:@"ok"] boolValue]) return PCIILResolutionFailure(layer,PCIILRevise,t,step,resolution,@"hypothesis_id",io);
        snapshot=[manager referenceResolutionSnapshot];
        preRevision=[PCIILDictionary([snapshot objectForKey:@"latestRevisionByHypothesisIdentifier"]) objectForKey:[arguments objectForKey:@"hypothesis_id"]];
        if (![snapshot isKindOfClass:[NSDictionary class]] || !PCIILNonEmptyString(preRevision))
            return PCIILHostFailure(io,@"INTENT_REVISION_OWNER_UNAVAILABLE");
        NSMutableDictionary *prepared=[NSMutableDictionary dictionaryWithObjectsAndKeys:[resolution objectForKey:@"arguments"],@"resolvedCall",
            (preRevision!=nil?preRevision:@""),@"preRevisionIdentifier",nil];
        /* Bind the remaining authored work to the already-resolved input.  In
         * particular, a resumed reconciliation must not re-resolve aliases
         * against a later scientific state or trust a changed journal value. */
        if ([[arguments objectForKey:@"reconciliation"] isKindOfClass:[NSDictionary class]]) {
            NSString *resolvedArgumentsJSON=[PCTransactionAdapter canonicalStringForValue:[PCTransactionAdapter argumentsOfTransaction:t]];
            NSString *digest=[PCTransactionAdapter sha256ForString:resolvedArgumentsJSON];
            if (digest==nil) return PCIILHostFailure(io,@"INTENT_REVISION_ARGUMENTS_UNAVAILABLE");
            [prepared setObject:digest forKey:@"resolvedArgumentsSHA256"];
            [prepared setObject:[NSNumber numberWithInt:2] forKey:@"resolvedArgumentsWitnessVersion"];
        }
        NSDictionary *context=[[layer transactionAdapter] currentCallContext];
        if ([[context objectForKey:@"call_id"] isKindOfClass:[NSString class]] && [[context objectForKey:@"turn"] isKindOfClass:[NSNumber class]] &&
            [[context objectForKey:@"origin_arguments_json"] isKindOfClass:[NSString class]] && [[context objectForKey:@"origin_arguments_sha256"] isKindOfClass:[NSString class]])
        {
            NSMutableDictionary *origin=[NSMutableDictionary dictionaryWithObjectsAndKeys:[context objectForKey:@"call_id"],@"call_id",[context objectForKey:@"turn"],@"turn",
                [context objectForKey:@"origin_arguments_sha256"],@"origin_arguments_sha256",nil];
            if ([[arguments objectForKey:@"reconciliation"] isKindOfClass:[NSDictionary class]])
                [origin setObject:[PCTransactionAdapter sha256ForString:[context objectForKey:@"origin_arguments_json"]] forKey:@"origin_arguments_canonical_sha256"];
            else [origin setObject:[context objectForKey:@"origin_arguments_json"] forKey:@"origin_arguments_json"];
            [prepared setObject:origin forKey:@"originCallContext"];
        }
        return PCIILOk(io,prepared,nil,0);
    }
    if (step==PCIIL_REV_COMMIT) {
        NSDictionary *resolved=PCIILDictionary([PCIILDictionary([PCTransactionAdapter resultOfTransaction:t step:PCIIL_REV_RESOLVE]) objectForKey:@"resolvedCall"]);
        NSDictionary *kernel=nil;
        if (![manager setRevisionOwnerTransaction:[NSString stringWithUTF8String:t->transaction_id]])
            return PCIILHostFailure(io,@"INTENT_REVISION_OWNER_UNAVAILABLE");
        @try { [manager recordOwnerMutationResult:nil callContext:[[layer transactionAdapter] currentCallContext]];
            kernel=[manager reviseHypothesisContract:[resolved objectForKey:@"hypothesis_id"]
            maturity:[resolved objectForKey:@"maturity"] predictions:[resolved objectForKey:@"predictions"]
            falsifiers:[resolved objectForKey:@"falsifiers"] openQuestions:[resolved objectForKey:@"open_questions"]
            openQuestionDispositions:[resolved objectForKey:@"open_question_dispositions"] evidenceReferences:[resolved objectForKey:@"evidence_refs"]
            successorHypothesisIdentifier:[resolved objectForKey:@"successor_hypothesis_id"]
            assessment:[resolved objectForKey:@"assessment"] reason:[resolved objectForKey:@"reason"]]; }
        @finally { [manager recordOwnerMutationResult:nil callContext:nil]; (void)[manager setRevisionOwnerTransaction:nil]; }
        NSDictionary *payload;
        if (![[kernel objectForKey:@"ok"] boolValue]) return PCIILKernelRefusal(layer,kernel,PCIILRevise,t,step,io);
        payload=PCIILDictionary([kernel objectForKey:@"result"]);
        if (!PCIILNonEmptyString([payload objectForKey:@"revisionIdentifier"]))
            return PCIILHostFailureMutation(io,@"REVISION_RESULT_IDENTITY_MISSING",nil,nil,PC_MUT_UNKNOWN);   /* the kernel already committed: never NONE */
        return PCIILOk(io,payload,[payload objectForKey:@"revisionIdentifier"],1);
    }
    if ((step==PCIIL_REC_RESOLVE || step==PCIIL_REC_COMMIT) && ![[arguments objectForKey:@"reconciliation"] isKindOfClass:[NSDictionary class]]) {
        /* SO-03 / C22 (Charter: reconciliation is information, not a prerequisite): the revision is the transaction's whole scientific
         * act.  With no reconciliation supplied both steps are lawful no-ops that mint nothing (no record id, no scientific commit),
         * so a committed revision can never be reported as failed for want of one. */
        return PCIILOk(io,[NSDictionary dictionaryWithObjectsAndKeys:@"NOT_SUPPLIED",@"reconciliation",nil],nil,0);
    }
    if (step==PCIIL_REC_RESOLVE) {
        NSDictionary *reconciliation=PCIILDictionary([arguments objectForKey:@"reconciliation"]);
        NSDictionary *revisionPayload=PCIILDictionary([PCTransactionAdapter resultOfTransaction:t step:PCIIL_REV_COMMIT]);
        /* Gate 1 (Stage 2d): the host holds no pending trigger set; the reconciliation names the revision this transaction minted. */
        NSMutableArray *triggers=[NSMutableArray array];
        NSString *revisionIdentifier=[revisionPayload objectForKey:@"revisionIdentifier"];
        NSDictionary *direct, *resolution;
        if (PCIILNonEmptyString(revisionIdentifier) && ![triggers containsObject:revisionIdentifier]) [triggers addObject:revisionIdentifier];
        direct=[NSDictionary dictionaryWithObjectsAndKeys:triggers,@"trigger_ids",
            [reconciliation objectForKey:@"impact"],@"impact",[reconciliation objectForKey:@"framework_adequacy"],@"framework_adequacy",
            [reconciliation objectForKey:@"next_frontier"],@"next_frontier",[reconciliation objectForKey:@"next_frontier_classifications"],@"next_frontier_classifications",
            [reconciliation objectForKey:@"reason"],@"reason",nil];
        resolution=[[layer resolver] resolveArguments:direct forToolName:@"binary_lab_reconcile_epistemic_impact"];
        if (![[resolution objectForKey:@"ok"] boolValue]) return PCIILResolutionFailure(layer,PCIILRevise,t,step,resolution,@"reconciliation",io);
        return PCIILOk(io,[NSDictionary dictionaryWithObjectsAndKeys:[resolution objectForKey:@"arguments"],@"resolvedCall",
            (revisionIdentifier!=nil?revisionIdentifier:@""),@"revisionIdentifier",nil],nil,0);
    }
    if (step==PCIIL_REC_COMMIT) {
        NSDictionary *resolved=PCIILDictionary([PCIILDictionary([PCTransactionAdapter resultOfTransaction:t step:PCIIL_REC_RESOLVE]) objectForKey:@"resolvedCall"]);
        NSDictionary *kernel=nil;
        if (![manager setReconciliationOwnerTransaction:[NSString stringWithUTF8String:t->transaction_id]])
            return PCIILHostFailure(io,@"INTENT_RECONCILIATION_OWNER_UNAVAILABLE");
        @try { [manager recordOwnerMutationResult:nil callContext:[[layer transactionAdapter] currentCallContext]];
            kernel=[manager reconcileEpistemicImpact:[resolved objectForKey:@"trigger_ids"] impact:[resolved objectForKey:@"impact"]
            frameworkAdequacy:[resolved objectForKey:@"framework_adequacy"] nextFrontier:[resolved objectForKey:@"next_frontier"]
            nextFrontierClassifications:[resolved objectForKey:@"next_frontier_classifications"] reason:[resolved objectForKey:@"reason"]]; }
        @finally { [manager recordOwnerMutationResult:nil callContext:nil]; (void)[manager setReconciliationOwnerTransaction:nil]; }
        NSDictionary *payload;
        if (![[kernel objectForKey:@"ok"] boolValue]) {
            pc_tx_step_result refusal=PCIILKernelRefusal(layer,kernel,PCIILRevise,t,step,io);
            NSDictionary *facts=PCIILDictionary([kernel objectForKey:@"host_facts"]);
            if (refusal==PC_TX_STEP_HOST_FAILURE && t->steps[step].state==PC_TX_STEP_ARMED &&
                io->provenance==PC_PROV_HOST && io->emitter_disposition==PC_DISP_HOST_INTERNAL &&
                strcmp(io->code,"CURRENT_AUTHORITY_POINTER_NOT_PERSISTED")==0 && strcmp(io->invariant,"CURRENT_AUTHORITY_POINTER_DURABLE")==0 &&
                PCRefusalDeclarationIsComplete(kernel,NULL) && PCRefusalProvenanceOf(kernel)==PC_PROV_HOST && PCRefusalDispositionOf(kernel)==PC_DISP_HOST_INTERNAL && PCRefusalMutationOf(kernel)==PC_MUT_UNKNOWN &&
                [[kernel objectForKey:@"code"] isEqual:@"CURRENT_AUTHORITY_POINTER_NOT_PERSISTED"] &&
                [[kernel objectForKey:@"invariant"] isEqual:@"CURRENT_AUTHORITY_POINTER_DURABLE"] &&
                [[facts objectForKey:@"stage"] isEqual:@"RECONCILIATION_CONTROL_CHANGED"] &&
                [[facts objectForKey:@"known_identity_claim_paths"] isKindOfClass:[NSArray class]] && [[facts objectForKey:@"known_identity_claim_paths"] count]>0U) io->mutation=PC_MUT_UNKNOWN;
            return refusal;
        }
        payload=PCIILDictionary([kernel objectForKey:@"result"]);
        return PCIILOk(io,payload,[payload objectForKey:@"reconciliationIdentifier"],![[payload objectForKey:@"no_change"] boolValue]);
    }
    return PCIILHostFailure(io,@"UNKNOWN_STEP");
}

static pc_tx_reconcile_result PCIILReviseReconcile(void *user, const pc_tx_txn *t, int step, pc_tx_step_io *io)
{
    PCInvestigationIntentLayer *layer=(PCInvestigationIntentLayer *)user;
    NSDictionary *arguments=PCIILArguments(layer,t);
    if (step==PCIIL_REV_COMMIT) {
        /* G2 §REVISION recovery, unchanged: adopt only the exact commit. */
        NSDictionary *armed=PCIILDictionary([PCTransactionAdapter resultOfTransaction:t step:PCIIL_REV_RESOLVE]);
        NSDictionary *resolved=PCIILDictionary([armed objectForKey:@"resolvedCall"]);
        NSString *preRevision=([armed objectForKey:@"preRevisionIdentifier"]!=nil?[armed objectForKey:@"preRevisionIdentifier"]:@"");
        NSDictionary *snapshot=[[layer manager] referenceResolutionSnapshot];
        NSDictionary *currentRecord=[PCIILDictionary([snapshot objectForKey:@"latestHypothesisRecordsByIdentifier"]) objectForKey:[arguments objectForKey:@"hypothesis_id"]];
        NSString *currentRevision=[currentRecord objectForKey:@"revisionIdentifier"];
        if (![snapshot isKindOfClass:[NSDictionary class]] || !PCIILNonEmptyString(preRevision) || !PCIILNonEmptyString(currentRevision))
            return PCIILDivergedFailure(io,@"INTENT_REVISION_OWNER_UNAVAILABLE");
        if (PCIILNonEmptyString(currentRevision) && ![currentRevision isEqualToString:preRevision]) {
            if ([armed objectForKey:@"originCallContext"]!=nil && ![[currentRecord objectForKey:@"ownerTransactionIdentifier"] isEqual:[NSString stringWithUTF8String:t->transaction_id]])
                return PCIILDivergedFailure(io,@"INTENT_REVISION_RECOVERY_CONFLICT");
            NSDictionary *previous=[[layer manager] retainedHypothesisRevision:preRevision hypothesis:[arguments objectForKey:@"hypothesis_id"]];
            if ([armed objectForKey:@"originCallContext"]!=nil) {
                if (previous==nil || ![[previous objectForKey:@"revisionOrdinal"] isKindOfClass:[NSNumber class]] ||
                    ![[currentRecord objectForKey:@"revisionOrdinal"] isKindOfClass:[NSNumber class]] ||
                    [[currentRecord objectForKey:@"revisionOrdinal"] unsignedLongLongValue]!=[[previous objectForKey:@"revisionOrdinal"] unsignedLongLongValue]+1ULL)
                    return PCIILDivergedFailure(io,@"INTENT_REVISION_OWNER_UNAVAILABLE");
                NSArray *unchanged=[NSArray arrayWithObjects:@"claim",@"ledgerStateItemIdentifier",@"originEvidenceReferences",@"frameworkIdentifier",nil];
                for (NSString *key in unchanged)
                    if (![[previous objectForKey:key] isEqual:[currentRecord objectForKey:key]])
                        return PCIILDivergedFailure(io,@"INTENT_REVISION_RECOVERY_CONFLICT");
            }
            if (!PCIILRevisionRecordMatchesResolvedCall(currentRecord,resolved,preRevision,previous))
                return PCIILDivergedFailure(io,@"INTENT_REVISION_RECOVERY_CONFLICT");
            NSDictionary *projectionFailure=[[layer manager] reprojectHypothesisRevision:currentRevision hypothesis:[arguments objectForKey:@"hypothesis_id"]];
            if (projectionFailure!=nil) {
                NSMutableDictionary *adopted=[NSMutableDictionary dictionaryWithDictionary:currentRecord];
                NSDictionary *fact=[NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"authority_committed",
                    [NSNumber numberWithBool:YES],@"reconciliation_required",currentRevision,@"committed_identifier",
                    projectionFailure,@"failure",nil];
                [adopted setObject:fact forKey:@"projection_divergence"];
                return PCIILAdopt(io,adopted,currentRevision);
            }
            return PCIILAdopt(io,currentRecord,currentRevision);
        }
        return PC_TX_RECONCILE_NOT_COMMITTED;
    }
    if (step==PCIIL_REC_COMMIT) {
        if (![[arguments objectForKey:@"reconciliation"] isKindOfClass:[NSDictionary class]])
            return PC_TX_RECONCILE_NOT_COMMITTED;   /* this optional step was a no-op */
        /* G2 rule, kept: never replay a reconciliation that may already have committed; the commit window is ambiguous.  Gate 1
         * (Stage 2d): "may already have committed" is now read from the current reconciliation record (the pointer swing is its commit
         * marker): when it names the revision this transaction minted as a trigger, the outcome is unknown; otherwise the commit did
         * not happen and the step is safe to run.  (Before, the same fact was read as "the trigger is no longer pending".) */
        NSString *armedRevision=[PCIILDictionary([PCTransactionAdapter resultOfTransaction:t step:PCIIL_REC_RESOLVE]) objectForKey:@"revisionIdentifier"];
        NSDictionary *snapshot=[[layer manager] referenceResolutionSnapshot];
        NSArray *committedTriggers=PCIILArray([snapshot objectForKey:@"currentReconciliationTriggerIdentifiers"]);
        if (![snapshot isKindOfClass:[NSDictionary class]] || !PCIILNonEmptyString(armedRevision))
            return PCIILDivergedFailure(io,@"INTENT_RECONCILIATION_OWNER_UNAVAILABLE");
        if (PCIILNonEmptyString(armedRevision) && [committedTriggers containsObject:armedRevision]) {
            NSDictionary *prepared=PCIILDictionary([PCTransactionAdapter resultOfTransaction:t step:PCIIL_REV_RESOLVE]);
            NSDictionary *armed=PCIILDictionary([PCTransactionAdapter resultOfTransaction:t step:PCIIL_REC_RESOLVE]);
            NSDictionary *resolved=PCIILDictionary([armed objectForKey:@"resolvedCall"]);
            NSDictionary *transactionArguments=[PCTransactionAdapter argumentsOfTransaction:t];
            NSDictionary *origin=PCIILDictionary([prepared objectForKey:@"originCallContext"]);
            NSString *originalJSON=[origin objectForKey:@"origin_arguments_json"];
            id original=([originalJSON isKindOfClass:[NSString class]] ? [PCJSON parseJSONString:originalJSON error:NULL] : nil);
            BOOL boundArguments=([[origin objectForKey:@"call_id"] isKindOfClass:[NSString class]] && [[origin objectForKey:@"turn"] isKindOfClass:[NSNumber class]] &&
                [[origin objectForKey:@"origin_arguments_sha256"] isKindOfClass:[NSString class]] &&
                [PCTransactionAdapter revisionPreparation:prepared matchesResolvedArguments:transactionArguments originalArguments:original]);
            NSDictionary *receipt=[[layer manager] currentReconciliationReceiptForTransaction:[NSString stringWithUTF8String:t->transaction_id]];
            NSString *identifier=[receipt objectForKey:@"reconciliationIdentifier"];
            if (!boundArguments ||
                !PCIILNonEmptyString(identifier) || ![[receipt objectForKey:@"triggerIdentifiers"] isEqual:[resolved objectForKey:@"trigger_ids"]] ||
                ![[receipt objectForKey:@"impact"] isEqual:[resolved objectForKey:@"impact"]] || ![[resolved objectForKey:@"framework_adequacy"] isKindOfClass:[NSString class]] ||
                ![[receipt objectForKey:@"frameworkAdequacy"] isEqual:[[resolved objectForKey:@"framework_adequacy"] uppercaseString]] ||
                ![[receipt objectForKey:@"reason"] isEqual:[resolved objectForKey:@"reason"]])
                return PCIILDivergedFailure(io,@"HOST_INTENT_RECONCILIATION_OUTCOME_UNKNOWN");
            return PCIILAdopt(io,receipt,identifier);
        }
        /* A pointer that did not move is not proof of no write: the owner may
         * have retained its record before publication was interrupted. */
        int retained=[[layer manager] retainedReconciliationStateForTransaction:[NSString stringWithUTF8String:t->transaction_id]];
        if (retained!=0) return PCIILDivergedFailure(io,@"HOST_INTENT_RECONCILIATION_OUTCOME_UNKNOWN");
        return PC_TX_RECONCILE_NOT_COMMITTED;
    }
    return PC_TX_RECONCILE_NOT_COMMITTED;   /* resolve steps are read-only */
}

static int PCIILReviseIdempotent(void *user, const pc_tx_txn *t)
{
    /* The revision this transaction minted is still the hypothesis' latest. */
    PCInvestigationIntentLayer *layer=(PCInvestigationIntentLayer *)user;
    NSDictionary *arguments=PCIILArguments(layer,t);
    NSDictionary *snapshot=[[layer manager] referenceResolutionSnapshot];
    NSString *latest=[PCIILDictionary([snapshot objectForKey:@"latestRevisionByHypothesisIdentifier"]) objectForKey:[arguments objectForKey:@"hypothesis_id"]];
    if (![snapshot isKindOfClass:[NSDictionary class]] || !PCIILNonEmptyString(latest) || t->steps[PCIIL_REV_COMMIT].record_id[0]=='\0') return -1;
    return strcmp([latest UTF8String],t->steps[PCIIL_REV_COMMIT].record_id)==0 ? 1 : 0;
}

static int PCIILReviseStillCurrent(void *user, const pc_tx_txn *t)
{
    PCInvestigationIntentLayer *layer=(PCInvestigationIntentLayer *)user;
    NSDictionary *arguments=PCIILArguments(layer,t);
    NSString *hypothesis=[arguments objectForKey:@"hypothesis_id"];
    NSString *latest;
    NSDictionary *snapshot;
    /* Before this transaction has committed a revision there is no owner fact
     * proving it moot merely because another identity was invoked. */
    if (t->steps[PCIIL_REV_COMMIT].record_id[0]=='\0') return 1;
    snapshot=[[layer manager] referenceResolutionSnapshot];
    if (![snapshot isKindOfClass:[NSDictionary class]]) return -1;
    latest=[PCIILDictionary([snapshot objectForKey:@"latestRevisionByHypothesisIdentifier"])
        objectForKey:hypothesis];
    if (!PCIILNonEmptyString(latest)) return -1;
    return strcmp([latest UTF8String],t->steps[PCIIL_REV_COMMIT].record_id)==0 ? 1 : 0;
}

static char *PCIILReviseCompose(void *user, const pc_tx_txn *t)
{
    (void)user;
    NSDictionary *reconciliation=PCIILDictionary([PCTransactionAdapter resultOfTransaction:t step:PCIIL_REC_COMMIT]);
    BOOL reconciled=PCIILNonEmptyString([reconciliation objectForKey:@"reconciliationIdentifier"]);
    NSMutableDictionary *revision=[NSMutableDictionary dictionaryWithDictionary:PCIILDictionary([PCTransactionAdapter resultOfTransaction:t step:PCIIL_REV_COMMIT])];
    [revision removeObjectForKey:@"ownerTransactionIdentifier"];
    NSMutableDictionary *composed=[NSMutableDictionary dictionaryWithObjectsAndKeys:
        revision,@"revision",
        (reconciled ? @"REVISION_AND_RECONCILIATION_APPLIED" : @"REVISION_APPLIED"),@"disposition",nil];
    if (reconciled) [composed setObject:reconciliation forKey:@"reconciliation"];
    return [PCTransactionAdapter newBlobForValue:composed];
}

/* ================================================================== */
/* request_external_evidence: the Contract 03 program                  */
/*                                                                     */
/* The program (field classes, the 17-step table, the lawful          */
/* transitions) is data in PCAcquisitionCore. The model states the need; */
/* Binary Lab owns current technical validation and durable records. */
/* file supplies only the step bodies, the host hooks the core calls,  */
/* the recovery predicates and the layer-level identity pre-binding.   */
/* Nothing here matches by similarity: identity is exact equality,     */
/* a handle, or a decision context (C03 §5.4).                         */
/* ================================================================== */

#define PCIIL_CONTEXT_BUDGET 65536U

static const char *PCIILTV(const pc_tx_txn *t, const char *path)
{
    int i;
    if (t==NULL || path==NULL) return NULL;
    for (i=0;i<t->value_count;i++)
        if (strcmp(t->values[i].path,path)==0) return t->values[i].value;
    return NULL;
}

static NSString *PCIILString(const char *s)
{
    NSString *r=(s!=NULL ? [NSString stringWithUTF8String:s] : nil);
    return (r!=nil ? r : @"");
}

static pc_tx_engine *PCIILEngine(PCInvestigationIntentLayer *layer)
{
    return (pc_tx_engine *)[[layer transactionAdapter] engine];
}

/* G5C16 PD-11 (mechanisms §2.3, amend-contract §2.4): the one place a journaled owner's arguments are read.  The capability
 * registered in the engine carries the owner's presentation; every declared sentinel (top level and nested, "a.b", "a[].b")
 * reaches the owner as absent.  Without an engine (never during a step) the plain arguments are returned. */
static NSDictionary *PCIILArguments(PCInvestigationIntentLayer *layer, const pc_tx_txn *t)
{
    pc_tx_engine *engine=PCIILEngine(layer);
    const pc_tx_capability *cap=(engine!=NULL && t!=NULL ? pc_tx_find_capability(engine,t->capability_name) : NULL);
    return [PCTransactionAdapter argumentsOfTransaction:t capability:cap];
}

static NSString *PCIILText(id value)
{
    return PCIILNonEmptyString(value) ? (NSString *)value : @"";
}

static NSDictionary *PCIILBlob(const pc_tx_txn *t, int step)
{
    return PCIILDictionary([PCTransactionAdapter resultOfTransaction:t step:step]);
}

static BOOL PCIILStepApplied(const pc_tx_txn *t, int step)
{
    return (t!=NULL && step>=0 && step<PC_TX_MAX_STEPS && t->steps[step].state==PC_TX_STEP_APPLIED);
}

static NSString *PCIILActiveRequestIdentifier(PCInvestigationIntentLayer *layer)
{
    NSString *active=[[[layer manager] referenceResolutionSnapshot] objectForKey:@"activeEvidenceRequestIdentifier"];
    return (PCIILNonEmptyString(active) ? active : @"");
}

/* The current stated-need LOCAL_RECORD records the acquisition disposition. */
static NSString *PCIILLocalDisposition(const pc_tx_txn *t)
{
    NSString *d=[PCIILBlob(t,PC_ACQ_STEP_LOCAL_RECORD) objectForKey:@"disp"];
    return (PCIILNonEmptyString(d) ? d : @"");
}

/* Only a bounded canonical build spelling can prove two builds different;
 * descriptive or otherwise unknown strings retain replay uncertainty. */
static BOOL PCIILComparableTargetBuild(NSString *value)
{
    if (![value isKindOfClass:[NSString class]]) return NO;
    NSUInteger i=0U, n=[value length], digits=0U;
    while (i<n && [value characterAtIndex:i]>='0' && [value characterAtIndex:i]<='9') { i++; digits++; }
    if (digits==0U || digits>2U || (digits>1U && [value characterAtIndex:0]=='0') || i>=n || [value characterAtIndex:i]<'A' || [value characterAtIndex:i]>'Z') return NO;
    i++; NSUInteger buildStart=i; digits=0U;
    while (i<n && [value characterAtIndex:i]>='0' && [value characterAtIndex:i]<='9') { i++; digits++; }
    if (digits==0U || digits>5U || (digits>1U && [value characterAtIndex:buildStart]=='0')) return NO;
    if (i<n && [value characterAtIndex:i]>='A' && [value characterAtIndex:i]<='Z') i++;
    return i==n;
}

/* A PowerMac model identifier has two numeric components. Human-readable
 * product descriptions and ambiguous numeric spellings do not prove a
 * distinct model. */
static BOOL PCIILComparablePowerMacModel(NSString *value)
{
    if (![value isKindOfClass:[NSString class]] || ![value hasPrefix:@"POWERMAC"]) return NO;
    NSUInteger i=8U, n=[value length], start=i;
    while (i<n && [value characterAtIndex:i]>='0' && [value characterAtIndex:i]<='9') i++;
    if (i==start || i-start>3U || (i-start>1U && [value characterAtIndex:start]=='0') || i>=n || [value characterAtIndex:i]!=',') return NO;
    i++; start=i;
    while (i<n && [value characterAtIndex:i]>='0' && [value characterAtIndex:i]<='9') i++;
    return i==n && i>start && i-start<=3U && !(i-start>1U && [value characterAtIndex:start]=='0');
}

static BOOL PCIILVersionAgreesWithFamily(NSString *version, NSString *family)
{
    if ([version length]==0U || [version isEqual:family]) return YES;
    NSString *prefix=[family stringByAppendingString:@"."];
    if (![version hasPrefix:prefix]) return NO;
    NSUInteger start=[prefix length], n=[version length];
    if (n<=start || n-start>4U || (n-start>1U && [version characterAtIndex:start]=='0')) return NO;
    for (NSUInteger i=start; i<n; i++)
        if ([version characterAtIndex:i]<'0' || [version characterAtIndex:i]>'9') return NO;
    return YES;
}

/* A family-only product version overlaps its patch releases. Only complete,
 * numeric product versions can prove two version identities disjoint. */
static BOOL PCIILComparableExactProductVersion(NSString *version)
{
    if (![version isKindOfClass:[NSString class]]) return NO;
    NSUInteger i=0U, n=[version length];
    for (unsigned component=0U; component<3U; component++) {
        NSUInteger start=i;
        while (i<n && [version characterAtIndex:i]>='0' && [version characterAtIndex:i]<='9') i++;
        if (i==start || i-start>4U || (i-start>1U && [version characterAtIndex:start]=='0')) return NO;
        if (component<2U) { if (i>=n || [version characterAtIndex:i]!='.') return NO; i++; }
    }
    return i==n;
}

/* Verify the selected replay and the owner-witnessed competing histories.
 * A positively different retained request fact excludes a competing match;
 * missing or contradictory fact authority remains unknown. */
static int PCIILAcquisitionReplayHistoryAvailable(void *user, const pc_tx_txn *replay, const pc_tx_input *input)
{
    @try {
        PCInvestigationIntentLayer *layer=(PCInvestigationIntentLayer *)user;
        pc_tx_engine *engine=PCIILEngine(layer);
        if (engine==NULL) return -1;
        if (replay!=NULL && (!pc_acq_is_family_capability(replay->capability_name) || pc_tx_verify_retained_step_record(engine,replay->transaction_id,replay->capability_name,
                PC_ACQ_STEP_COMMIT_REQUEST,replay->steps[PC_ACQ_STEP_COMMIT_REQUEST].record_id)!=1)) return -1;
        NSArray *witnesses=[[layer manager] intentLayerOutstandingAcquisitionTransactionWitnesses];
        if (witnesses==nil) return -1;
        NSString *incomingFact=nil;
        if (input!=NULL) for (int i=0;i<input->count;i++) if (strcmp(input->items[i].path,"missing_fact")==0 && input->items[i].value!=NULL)
            incomingFact=[NSString stringWithUTF8String:input->items[i].value];
        for (NSDictionary *witness in witnesses) {
            NSString *transaction=[witness objectForKey:@"transaction"];
            if (transaction!=nil) {
                NSString *priorFact=[witness objectForKey:@"missing_fact"];
                /* For an already-proven selected replay, a different request fact
                 * positively excludes this owner from the same full call.
                 * New dispatch still requires every named history witness. */
                if (replay!=NULL && ![transaction isEqual:[NSString stringWithUTF8String:replay->transaction_id]] &&
                    [priorFact isKindOfClass:[NSString class]] && [priorFact length]>0U && [incomingFact length]>0U && ![priorFact isEqual:incomingFact]) continue;
                NSString *priorCapability=[witness objectForKey:@"capability"];
                const char *priorName=([priorCapability isKindOfClass:[NSString class]] ? [priorCapability UTF8String] : PC_ACQ_CAPABILITY);
                if (!pc_acq_is_family_capability(priorName) || pc_tx_verify_retained_step_record(engine,[transaction UTF8String],priorName,
                        PC_ACQ_STEP_COMMIT_REQUEST,[[witness objectForKey:@"request"] UTF8String])!=1) return -1;
            } else {
                NSString *priorFact=[witness objectForKey:@"missing_fact"];
                NSString *priorVersion=[witness objectForKey:@"product_version"], *incomingVersion=nil;
                NSString *priorFamily=[witness objectForKey:@"os_family"], *incomingFamily=nil;
                NSString *priorArchitecture=[witness objectForKey:@"architecture"], *incomingArchitecture=nil;
                NSString *priorBuild=[witness objectForKey:@"build_version"], *incomingBuild=nil;
                NSString *priorHardware=[witness objectForKey:@"hardware_model"], *incomingHardware=nil;
                /* A legacy plan can lack its transaction marker while the
                 * selected transaction itself proves this exact request. */
                if (replay!=NULL && [[witness objectForKey:@"request"] isEqual:[NSString stringWithUTF8String:replay->steps[PC_ACQ_STEP_COMMIT_REQUEST].record_id]]) continue;
                if (input!=NULL) for (int i=0;i<input->count;i++) {
                    if (strcmp(input->items[i].path,"target.product_version")==0 && input->items[i].value!=NULL)
                        incomingVersion=[NSString stringWithUTF8String:input->items[i].value];
                    if (strcmp(input->items[i].path,"target.os_family")==0 && input->items[i].value!=NULL)
                        incomingFamily=[NSString stringWithUTF8String:input->items[i].value];
                    if (strcmp(input->items[i].path,"target.architecture")==0 && input->items[i].value!=NULL)
                        incomingArchitecture=[NSString stringWithUTF8String:input->items[i].value];
                    if (strcmp(input->items[i].path,"target.build_version")==0 && input->items[i].value!=NULL)
                        incomingBuild=[NSString stringWithUTF8String:input->items[i].value];
                    if (strcmp(input->items[i].path,"target.hardware_model")==0 && input->items[i].value!=NULL)
                        incomingHardware=[NSString stringWithUTF8String:input->items[i].value];
                }
                /* A retained legacy request without a transaction witness may be the missing replay.
                 * Only a positively different identity component establishes this call is distinct. */
                BOOL factDiff=([priorFact isKindOfClass:[NSString class]] && [priorFact length]>0U && [incomingFact length]>0U && ![priorFact isEqual:incomingFact]);
                /* The resolver can retain an equivalent version after trimming
                 * and case folding; raw spelling differences do not prove a
                 * different transaction target. */
                NSString *oldVersion=([priorVersion isKindOfClass:[NSString class]]?[[priorVersion stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] uppercaseString]:@"");
                NSString *newVersion=([[incomingVersion stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] uppercaseString]?:@"");
                BOOL versionDiff=(PCIILComparableExactProductVersion(oldVersion) && PCIILComparableExactProductVersion(newVersion) && ![oldVersion isEqual:newVersion]);
                NSString *oldFamily=([priorFamily isKindOfClass:[NSString class]]?[[priorFamily stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] uppercaseString]:@"");
                NSString *newFamily=([[incomingFamily stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] uppercaseString]?:@"");
                NSSet *knownFamilies=[NSSet setWithObjects:@"10.5",@"10.6",@"10.7",nil];
                BOOL oldVersionConsistent=PCIILVersionAgreesWithFamily(oldVersion,oldFamily);
                BOOL newVersionConsistent=PCIILVersionAgreesWithFamily(newVersion,newFamily);
                BOOL familyDiff=([knownFamilies containsObject:oldFamily] && [knownFamilies containsObject:newFamily] && ![oldFamily isEqual:newFamily] && oldVersionConsistent && newVersionConsistent);
                /* Only the two exact, qualified architecture names prove a
                 * difference here. Aliases and other descriptions remain
                 * unknown rather than being mistaken for distinct targets. */
                NSString *oldArch=([priorArchitecture isKindOfClass:[NSString class]]?[[priorArchitecture stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] lowercaseString]:@"");
                NSString *newArch=([[incomingArchitecture stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] lowercaseString]?:@"");
                BOOL architectureDiff=(([oldArch isEqual:@"powerpc"] && [newArch isEqual:@"i386"]) || ([oldArch isEqual:@"i386"] && [newArch isEqual:@"powerpc"]));
                NSString *oldBuild=([priorBuild isKindOfClass:[NSString class]]?[[priorBuild stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] uppercaseString]:@"");
                NSString *newBuild=([[incomingBuild stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] uppercaseString]?:@"");
                BOOL buildDiff=(PCIILComparableTargetBuild(oldBuild) && PCIILComparableTargetBuild(newBuild) && ![oldBuild isEqual:newBuild]);
                NSString *oldHardware=([priorHardware isKindOfClass:[NSString class]]?[[priorHardware stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] uppercaseString]:@"");
                NSString *newHardware=([[incomingHardware stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] uppercaseString]?:@"");
                BOOL hardwareDiff=(PCIILComparablePowerMacModel(oldHardware) && PCIILComparablePowerMacModel(newHardware) && ![oldHardware isEqual:newHardware]);
                if (!factDiff && !versionDiff && !familyDiff && !architectureDiff && !buildDiff && !hardwareDiff) return -1;
            }
        }
        return 1;
    } @catch (id exception) { (void)exception; return -1; }
    /* GCC 4.0 does not recognize the exits inside @try. */
    return -1;
}

/* ---------------- complete deficiency sets (C02 §5.2: never first-error) ---------------- */

static void PCIILDef(NSMutableArray *defs, pc_tx_def_kind kind, NSString *field, NSString *expected, NSString *allowed)
{
    [defs addObject:[NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithInt:(int)kind],@"kindCode",
        PCIILString(pc_tx_def_kind_name(kind)),@"kind",(field!=nil?field:@""),@"field",
        (expected!=nil?expected:@""),@"expected",(allowed!=nil?allowed:@""),@"allowed",nil]];
}

/* The engine's envelope bounds a deficiency to PC_TX_NAME and the set to PC_TX_MAX_DEF.  The set is therefore also
 * recorded losslessly as the kernel result (with any further context the model needs to correct the call), so
 * nothing the model must correct is ever truncated. */
static pc_tx_step_result PCIILInvalidSetWithContext(PCInvestigationIntentLayer *layer, pc_tx_step_io *io, NSArray *defs, NSString *code,
                                                    NSDictionary *extra)
{
    NSMutableDictionary *context=[NSMutableDictionary dictionaryWithObjectsAndKeys:defs,@"deficiencies_complete",nil];
    unsigned int i;
    for (i=0U;i<[defs count] && io->deficiency_count<PC_TX_MAX_DEF;i++) {
        NSDictionary *d=[defs objectAtIndex:i];
        pc_tx_deficiency *out=&io->deficiencies[io->deficiency_count++];
        memset(out,0,sizeof(*out));
        out->kind=(pc_tx_def_kind)[[d objectForKey:@"kindCode"] intValue];
        PCIILCopy(out->field,sizeof(out->field),[d objectForKey:@"field"]);
        PCIILCopy(out->expected,sizeof(out->expected),[d objectForKey:@"expected"]);
        PCIILCopy(out->allowed,sizeof(out->allowed),[d objectForKey:@"allowed"]);
    }
    if (extra!=nil) [context addEntriesFromDictionary:extra];
    [layer recordKernelResult:context];
    PCIILCopy(io->code,sizeof(io->code),code);
    return PC_TX_STEP_INVALID;
}

/* The step needs the MODEL to change or add input.  Outside a model call (the continuation junction or an owner re-run,
 * which have no new input) it is a stall: the step waits, with no dependency, until the model's next call re-executes
 * it with that input.  A MALFORMED there would be re-executed forever and fail the lineage closed (pc_tx_continue_open
 * counts it as failed).
 *
 * G5C15 R1 (the turn-109 route): in a model call the layer's OWN typed-input deficiency is classified by the one guard
 * authority exactly as a kernel or resolver refusal is (G5C13 R1, C02 §7.2).  A registered code (every code this layer
 * emits on the model-call path is registered: REQUEST_EXTERNAL_EVIDENCE_STATE_INVALID, LOCAL_MATERIAL_IDENTITY_INVALID,
 * LOCAL_INSPECTION_CHOICE_INVALID, LOCAL_ASSESSMENT_INVALID, PACKET_REVISED) is a step-route refusal: the engine opens
 * the model obligation the row prescribes and the envelope carries the complete deficiency set, so the model's next
 * turn can correct the call and liveness attributes the retry to that obligation.  Before this repair the branch
 * returned PC_TX_STEP_INVALID: an obligation-less MALFORMED whose registered MODEL_OBLIGATION code the liveness J2/J10
 * contract must treat as a missing host fact (HOST_DEFECT_MISSING_FACT -> PAUSED/HOST_DEFECT) -- a model-authored
 * malformed request mistaken for host corruption.  An unregistered code keeps the fail-closed state-dependent
 * deficiency (C01 L10: a refusal the guard authority does not register IS a host defect). */
/* The continuation junction's need for the model's input (site-class IIL KERNEL_MODEL_INPUT_REQUIRED / REFERENCE_RESOLUTION_FAILED rows;
 * census NOT_A_CALL_CODE): the transaction waits for a model decision.  It is not a refusal crossing, so it carries no declaration and
 * its code is the kernel's own outcome, recorded as the obligation key (G5C16 BOUNDARY deviation 1). */
static pc_tx_step_result PCIILNeedsModelAtJunction(PCInvestigationIntentLayer *layer, pc_tx_step_io *io, NSArray *defs, NSString *code, NSDictionary *extra)
{
    (void)layer;
    (void)PCIILInvalidSetWithContext(layer,io,defs,code,extra);
    return PC_TX_STEP_NEEDS_MODEL_INPUT;
}

static pc_tx_step_result PCIILNeedsModel(PCInvestigationIntentLayer *layer, const pc_tx_txn *t, int step, pc_tx_step_io *io,
                                         NSArray *defs, NSString *code, NSDictionary *extra)
{
    if ([layer inModelCall]) {
        /* G5C16 R3: the layer's own typed-input refusal is DECLARED (MODEL_INPUT, 1; site-class INTENT_TRANSACTION rows) and
         * crosses exactly as a kernel refusal does: routed by the declared disposition, verified by the guard authority. */
        NSMutableDictionary *factsDictionary=[NSMutableDictionary dictionaryWithObjectsAndKeys:
            (defs!=nil?defs:[NSArray array]),@"deficiencies_complete",nil];
        NSDictionary *declared;
        (void)PCIILInvalidSetWithContext(layer,io,defs,code,extra);   /* io->code, io->deficiencies (complete set) */
        if (extra!=nil) [factsDictionary addEntriesFromDictionary:extra];
        declared=PCRefusalWithExtras(PCRefusalModel(@"INTENT_TRANSACTION",code,PC_PROV_MODEL_INPUT,PC_DISP_MODEL_OBLIGATION,
                                                    @"The call's input must be corrected; see the deficiencies."),
                                     [NSDictionary dictionaryWithObject:factsDictionary forKey:@"hostKnownValues"]);
        return PCIILKernelRefusal(layer,declared,(t!=NULL && strcmp(t->capability_name,PC_PHAROS_CAPABILITY)==0 ? @PC_PHAROS_CAPABILITY : PCIILExternal),t,step,io);
    }
    return PCIILNeedsModelAtJunction(layer,io,defs,code,extra);
}

/* A kernel-shaped refusal for a fact the layer reports on the kernel's behalf.  G5C16 R3: the layer DECLARES it (the
 * provenance and disposition are enum literals at each call site) and it crosses as every kernel refusal does. */
static pc_tx_step_result PCIILCustomRefusal(PCInvestigationIntentLayer *layer, const pc_tx_txn *t, int step, pc_tx_step_io *io,
                                            NSString *code, int provenance, int disposition, NSString *message, NSDictionary *facts)
{
    NSDictionary *kernel=PCRefusalWithExtras(PCRefusalModel(@"INTENT_TRANSACTION",code,provenance,disposition,message),
        [NSDictionary dictionaryWithObject:(facts!=nil?facts:[NSDictionary dictionary]) forKey:@"hostKnownValues"]);
    return PCIILKernelRefusal(layer,kernel,PCIILExternal,t,step,io);
}

/* The current investigation owner supplies availability. BOUND_INVALID and a
 * Session-run manager's NOT_ENGAGED are host faults; a manager driven without
 * a Session can report the existing model-choice denial. */
static pc_tx_step_result PCIILInvestigationNotActive(PCInvestigationIntentLayer *layer, const pc_tx_txn *t, int step, pc_tx_step_io *io)
{
    NSDictionary *hostFacts=nil;
    NSString *availability=[[layer manager] investigationAvailability:&hostFacts];
    NSMutableDictionary *facts=[NSMutableDictionary dictionaryWithDictionary:PCIILDictionary(hostFacts)];
    if ([availability isEqualToString:@"BOUND_INVALID"])
        return PCIILHostFailureWithFacts(io,@"BINARY_LAB_BOUND_INVESTIGATION_INVALID",@"BOUND_INVESTIGATION_MANIFEST_VALID",facts);
    if ([availability isEqualToString:@"NOT_ENGAGED"] && [[layer manager] isSessionRunManager]) {
        [facts setObject:@"RUN_BINDING_ABSENT" forKey:@"stage"];
        return PCIILHostFailureWithFacts(io,@"BINARY_LAB_BOUND_INVESTIGATION_INVALID",@"RUN_INVESTIGATION_BOUND",facts);
    }
    return PCIILCustomRefusal(layer,t,step,io,@"BINARY_LAB_INVESTIGATION_NOT_ACTIVE",PC_PROV_MODEL_CHOICE,PC_DISP_CAPABILITY_ADMISSIBILITY,
        @"No Binary Lab investigation is engaged, so no evidence need can be recorded.",nil);
}

/* The kernel's own refusal, routed through the guard authority; a kernel MALFORMED follows the same rule as any other
 * need for the model's input (see PCIILNeedsModel). */
static pc_tx_step_result PCIILExternalKernelRefusal(PCInvestigationIntentLayer *layer, NSDictionary *kernel, const pc_tx_txn *t, int step, pc_tx_step_io *io)
{
    if ([[kernel objectForKey:@"outcomeClass"] isEqual:@"MALFORMED"] && ![layer inModelCall]) {
        [layer recordKernelResult:PCIILDictionary(kernel)];
        return PCIILNeedsModelAtJunction(layer,io,[NSArray array],PCIILCode(PCIILDictionary(kernel),@"KERNEL_MODEL_INPUT_REQUIRED"),nil);
    }
    return PCIILKernelRefusal(layer,kernel,(t!=NULL && strcmp(t->capability_name,PC_PHAROS_CAPABILITY)==0 ? @PC_PHAROS_CAPABILITY : PCIILExternal),t,step,io);
}

static pc_tx_step_result PCIILExternalResolutionFailure(PCInvestigationIntentLayer *layer, const pc_tx_txn *t, int step, NSDictionary *resolution, NSString *field, pc_tx_step_io *io)
{
    if (![layer inModelCall]) {
        [layer recordKernelResult:PCIILDictionary(resolution)];
        {
            NSDictionary *d=[NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithInt:PC_TX_DEF_CONFLICT],@"kindCode",
                (field!=nil?field:@"reference"),@"field",PCIILCode(PCIILDictionary(resolution),@"REFERENCE_RESOLUTION_FAILED"),@"expected",@"",@"allowed",nil];
            return PCIILNeedsModelAtJunction(layer,io,[NSArray arrayWithObject:d],PCIILCode(PCIILDictionary(resolution),@"REFERENCE_RESOLUTION_FAILED"),nil);
        }
    }
    return PCIILResolutionFailure(layer,PCIILExternal,t,step,resolution,field,io);
}

/* ---------------- the decision text (≤ PC_TX_TEXT) and its lossless context ---------------- */

static void PCIILCopyEvidence(pc_tx_decision *d, NSString *text)
{
    static const char marker[]=" [more: see decision_context]";
    NSString *s=(text!=nil?text:@"");
    NSString *head;
    size_t room=sizeof(d->evidence)-1U-(sizeof(marker)-1U);
    const char *u=[s UTF8String];
    if (u!=NULL && strlen(u)<sizeof(d->evidence)) { PCIILCopy(d->evidence,sizeof(d->evidence),s); return; }
    head=([s length]>room ? [s substringToIndex:room] : s);
    while ([head length]>0U && strlen([head UTF8String])>room) head=[head substringToIndex:[head length]-1U];
    PCIILCopy(d->evidence,sizeof(d->evidence),[head stringByAppendingString:[NSString stringWithUTF8String:marker]]);
}

/* The model sees exactly what it is asked, losslessly: the envelope renders the kernel result beside the decision.
 * Nothing is recorded once the decision is answered. */
static void PCIILRecordDecisionContext(PCInvestigationIntentLayer *layer, const pc_tx_txn *t, int step, NSDictionary *context)
{
    const char *field=pc_acq_steps[step].decision_field;
    /* RC585-D02 F-ACQ-02: a present value that is not an answer (packet_review REQUEST) still needs the context (the draft) */
    if (field!=NULL && PCIILTV(t,field)!=NULL && PCIILExternalDecisionAnswered(layer,t,step)) return;
    [layer recordKernelResult:[NSDictionary dictionaryWithObjectsAndKeys:context,@"decision_context",nil]];
}

/* ---------------- step 2: DERIVE_NEED (pure) ---------------- */

static BOOL PCIILHasText(NSDictionary *d, NSString *key)
{
    return PCIILNonEmptyString([d objectForKey:key]) && [PCIILTrimmedString([d objectForKey:key]) length]>0U;
}

/* The evidence items with this gap bound to every actionable item (G2), the requested-path set derived from the
 * classification and path of each (C03 §5.1 step 2), and EVERY knowable deficiency at once. */
/* ================= Management Charter (DESIGN-01 §2, 26 Oct): acquisition admission on the model's stated need =================
 * the model owns the decision that target evidence is needed.  The request carries the stated need -- the missing fact, why the
 * target is needed (rationale), what each plausible result would mean (expected learning), the evidence items and the target --
 * and Pantheon checks only A1 (shape), A3 (a safe, technically valid packet for that target) and A5 (the user's control).  The
 * local-material phase, the batched acquisition decision, the resolution-channel review and the mandatory packet review are no
 * longer prerequisites: a cited gap is information (validated if cited), a channel review is recorded if the model supplies one, and
 * the packet review runs only when the model asks for it (packet_review.disposition REQUEST).  The old path is unreachable in this
 * tree was deleted at retirement (DESIGN-02 cut): this is the only acquisition path. */

/* why the target is needed: rationale, or the same statement in the fields the model already used for it */
static NSString *PCIILStatedRationale(NSDictionary *arguments)
{
    NSDictionary *acq=PCIILDictionary([arguments objectForKey:@"acquisition"]);
    NSDictionary *channel=PCIILDictionary([acq objectForKey:@"channel_review"]);
    if (PCIILHasText(arguments,@"rationale")) return [arguments objectForKey:@"rationale"];
    if (PCIILHasText(acq,@"why_local_insufficient")) return [acq objectForKey:@"why_local_insufficient"];
    if (PCIILHasText(channel,@"human_acquisition_rationale")) return [channel objectForKey:@"human_acquisition_rationale"];
    if (PCIILHasText(channel,@"external_evidence_rationale")) return [channel objectForKey:@"external_evidence_rationale"];
    return nil;
}

/* what each plausible result would mean: expected_learning, or the discriminating outcomes the model already stated */
static NSArray *PCIILStatedExpectedLearning(NSDictionary *arguments)
{
    NSDictionary *acq=PCIILDictionary([arguments objectForKey:@"acquisition"]);
    NSDictionary *channel=PCIILDictionary([acq objectForKey:@"channel_review"]);
    NSMutableArray *out=[NSMutableArray array];
    NSArray *sources=[NSArray arrayWithObjects:PCIILArray([acq objectForKey:@"discriminating_outcomes"]),
        PCIILArray([channel objectForKey:@"human_discriminating_outcomes"]),nil];
    unsigned int i, j;
    if (PCIILHasText(arguments,@"expected_learning")) [out addObject:[arguments objectForKey:@"expected_learning"]];
    for (i=0U;i<[sources count] && [out count]==0U;i++) {
        NSArray *list=[sources objectAtIndex:i];
        for (j=0U;j<[list count];j++) if (PCIILNonEmptyString([list objectAtIndex:j])) [out addObject:[list objectAtIndex:j]];
    }
    return out;
}

/* the target environment of a request that cites no gap: named from the target the model stated */
static NSString *PCIILStatedEnvironment(NSDictionary *arguments)
{
    NSDictionary *target=PCIILDictionary([arguments objectForKey:@"target"]);
    NSString *version=(PCIILHasText(target,@"product_version") ? [target objectForKey:@"product_version"] : [target objectForKey:@"os_family"]);
    NSString *arch=[target objectForKey:@"architecture"];
    if (PCIILHasText(arguments,@"environment")) return [arguments objectForKey:@"environment"];
    return [NSString stringWithFormat:@"Mac OS X %@ %@ target system",(PCIILNonEmptyString(version)?version:@"(version not stated)"),
        (PCIILNonEmptyString(arch)?arch:@"(architecture not stated)")];
}

/* the model asked to see and review the compiled packet before it is issued (or sent a review of a draft already shown) */
static BOOL PCIILPacketReviewRequested(NSDictionary *arguments)
{
    NSDictionary *review=PCIILDictionary([arguments objectForKey:@"packet_review"]);
    NSString *disposition=[[PCIILTrimmedString([review objectForKey:@"disposition"]) description] uppercaseString];
    return ([disposition isEqualToString:@"REQUEST"] || [disposition isEqualToString:@"ACCEPT"] || [disposition isEqualToString:@"REVISE"]);
}

static BOOL PCIILPacketDecisionIsModels(const pc_tx_txn *t, NSDictionary *arguments)
{
    (void)t;
    return PCIILPacketReviewRequested(arguments);
}

/* A replacement is an authored decision about an exact active request.
 * An unrelated new request does not itself select a predecessor. */
static BOOL PCIILSupersessionForActiveRequest(NSDictionary *acq, NSString *active, NSString *rationale, NSString **supersede, NSString **reason)
{
    *supersede=@"";
    *reason=nil;
    if (!PCIILHasText(acq,@"supersedes_request_id")) return YES;
    (void)active;
    *supersede=[acq objectForKey:@"supersedes_request_id"];
    if (PCIILHasText(acq,@"supersession_reason")) *reason=[acq objectForKey:@"supersession_reason"];
    else *reason=[@"Superseded by a new acquisition request on the model's stated need: " stringByAppendingString:
        (PCIILNonEmptyString(rationale) ? rationale : @"(no rationale stated)")];
    return YES;
}

static NSArray *PCIILNormalizedItems(NSDictionary *arguments, NSMutableArray *defs, NSMutableArray *requested, BOOL *carry, NSMutableArray *hostNormalizations)
{
    NSMutableArray *items=[NSMutableArray array];
    NSArray *raw=PCBLItemsWithHostBookkeeping(PCIILArray([arguments objectForKey:@"evidence_items"]),hostNormalizations);
    BOOL anyBad=NO;
    unsigned int i;
    *carry=NO;
    for (i=0U;i<[raw count];i++) {
        id entry=[raw objectAtIndex:i];
        NSMutableDictionary *copy;
        if (![entry isKindOfClass:[NSDictionary class]]) {
            PCIILDef(defs,PC_TX_DEF_TYPE,[NSString stringWithFormat:@"evidence_items[%u]",i],@"object",nil);
            anyBad=YES;
            continue;
        }
        copy=[NSMutableDictionary dictionaryWithDictionary:entry];
        if (PCIILHasText(copy,@"carry_forward_contract_id")) *carry=YES;     /* the machine-owned carry transition: no path of its own (G5C15 R2: "" is no carry) */
        else if (PCIILActionableClassification([copy objectForKey:@"classification"])) {
            NSString *path=[copy objectForKey:@"workspace_relative_path"];
            NSMutableArray *gapIDs=[NSMutableArray arrayWithArray:PCIILArray([copy objectForKey:@"evidence_gap_ids"])];
            id rawGapIDs=[copy objectForKey:@"evidence_gap_ids"];
            /* RC585 Rev5 (Haiku W1-12-002): a gap citation is optional information, but one that is given in the wrong shape is reported
             * (A1) instead of being silently dropped, so the plan never loses a binding the model thinks it made.  "" is no citation. */
            if (rawGapIDs!=nil && ![rawGapIDs isKindOfClass:[NSArray class]] && !([rawGapIDs isKindOfClass:[NSString class]] && [(NSString *)rawGapIDs length]==0U))
                PCIILDef(defs,PC_TX_DEF_TYPE,[NSString stringWithFormat:@"evidence_items[%u].evidence_gap_ids",i],@"an array of GAP identifiers (or omit it)",nil);
            if (![gapIDs containsObject:[arguments objectForKey:@"gap_id"]] && PCIILNonEmptyString([arguments objectForKey:@"gap_id"]))
                [gapIDs addObject:[arguments objectForKey:@"gap_id"]];   /* Management Charter: "" cites no gap */
            [copy setObject:gapIDs forKey:@"evidence_gap_ids"];
            if ([PCIILArray([copy objectForKey:@"satisfaction_elements"]) count]==0U &&
                ![[[copy objectForKey:@"requirement_level"] description] isEqualToString:@"OPTIONAL"]) {
                /* what would satisfy this item is what the model expects to learn from it (A1: derived, never demanded twice) */
                NSArray *learning=PCIILStatedExpectedLearning(arguments);
                if ([learning count]>0U) [copy setObject:learning forKey:@"satisfaction_elements"];
            }
            if (!PCIILHasText(copy,@"workspace_relative_path"))
                PCIILDef(defs,PC_TX_DEF_MISSING,[NSString stringWithFormat:@"evidence_items[%u].workspace_relative_path",i],@"workspace-relative path of the evidence",nil);
            else if (![requested containsObject:path]) [requested addObject:path];
        }
        [items addObject:copy];
    }
    if ([raw count]==0U)
        PCIILDef(defs,PC_TX_DEF_RANGE,@"evidence_items",@"at least one item",nil);
    else if ([requested count]==0U && !*carry && !anyBad) {
        NSDictionary *target=PCIILDictionary([arguments objectForKey:@"target"]);
        NSArray *keys=[NSArray arrayWithObjects:@"os_family",@"architecture",@"product_version",@"build_version",@"hardware_model",@"toolchain_profile",nil];
        BOOL typed=NO; for (NSString *key in keys) if (PCIILHasText(target,key)) { typed=YES; break; }
        /* A typed non-actionable proposal goes to the PLAN owner for its
         * construction-limit decision. Missing actionable paths remain A1. */
        if (!typed) PCIILDef(defs,PC_TX_DEF_RANGE,@"evidence_items",@"at least one REQUIRED_NOW, HIGH_PROBABILITY_NEXT or CHEAP_OPPORTUNISTIC item with a workspace_relative_path",nil);
    }
    return items;
}

/* Everything the plan derivation needs that is already known.  The acquisition judgements join it only when
 * they have been supplied: the first call carries the need definition alone (C03 §5.5). */
static NSMutableDictionary *PCIILPlanDirect(NSDictionary *arguments, NSArray *items)
{
    NSDictionary *acq=PCIILDictionary([arguments objectForKey:@"acquisition"]);
    NSDictionary *target=PCIILDictionary([arguments objectForKey:@"target"]);
    NSMutableDictionary *direct=[NSMutableDictionary dictionary];
    NSArray *keys=[NSArray arrayWithObjects:@"os_family",@"architecture",@"product_version",@"build_version",@"hardware_model",@"toolchain_profile",nil];
    unsigned int i;
    /* Management Charter: the stated target names the environment; a cited gap with a retained environment still binds it (resolver) */
    [direct setObject:PCIILStatedEnvironment(arguments) forKey:@"environment"];
    if ([arguments objectForKey:@"missing_fact"]!=nil) [direct setObject:[arguments objectForKey:@"missing_fact"] forKey:@"objective"];
    if (PCIILHasText(acq,@"cost_class")) [direct setObject:[acq objectForKey:@"cost_class"] forKey:@"cost_class"];
    if (PCIILHasText(acq,@"batching_rationale")) [direct setObject:[acq objectForKey:@"batching_rationale"] forKey:@"batching_rationale"];
    [direct setObject:items forKey:@"evidence_items"];
    for (i=0U;i<[keys count];i++) {
        NSString *key=[keys objectAtIndex:i], *v=[target objectForKey:key];
        [direct setObject:(PCIILNonEmptyString(v)?v:@"") forKey:[@"target_" stringByAppendingString:key]];
    }
    return direct;
}

static pc_tx_step_result PCIILStepDeriveNeed(PCInvestigationIntentLayer *layer, const pc_tx_txn *t, pc_tx_step_io *io)
{
    NSDictionary *arguments=PCIILArguments(layer,t);
    NSMutableArray *defs=[NSMutableArray array], *requested=[NSMutableArray array];
    NSArray *items;
    NSDictionary *resolution;
    BOOL carry=NO;
    if (![[[layer manager] investigationAvailability:NULL] isEqualToString:@"ACTIVE"])
        return PCIILInvestigationNotActive(layer,t,PC_ACQ_STEP_DERIVE_NEED,io);
    if (strcmp(t->capability_name,PC_PHAROS_CAPABILITY)==0) {
        NSString *diagnostic=nil; PCPharosPreparationOutcome outcome=PCPharosPreparationHostFailure;
        if (PCPharosNormalizeArgumentsWithOutcome(arguments,&diagnostic,&outcome)==nil) {
            if (outcome!=PCPharosPreparationInvalidInput) return PCIILHostFailure(io,@"PHAROS_NORMALIZATION_FAILED");
            NSString *field=@"functions", *path=[arguments objectForKey:@"kext_absolute_path"], *source=[arguments objectForKey:@"source_evidence_id"];
            if (![path isKindOfClass:[NSString class]] || ![path hasPrefix:@"/"]) field=@"kext_absolute_path";
            else if (![source isKindOfClass:[NSString class]] || [source length]==0U) field=@"source_evidence_id";
            else if (![[arguments objectForKey:@"slice_index"] isKindOfClass:[NSNumber class]] || [[arguments objectForKey:@"slice_index"] longLongValue]<-1LL || ([[arguments objectForKey:@"slice_index"] longLongValue]!=-1LL && [[arguments objectForKey:@"slice_index"] unsignedLongLongValue]>0xffffffffULL)) field=@"slice_index";
            PCIILDef(defs,PC_TX_DEF_RANGE,field,(diagnostic?:@"Valid Pharos source and selectors"),nil);
            return PCIILNeedsModel(layer,t,PC_ACQ_STEP_DERIVE_NEED,io,defs,@"PHAROS_ARGUMENTS_INVALID",nil);
        }
        return PCIILOk(io,[NSDictionary dictionaryWithObjectsAndKeys:[NSArray array],@"requestedPaths",@"PHAROS_SOURCE_BOUND",@"contract",nil],nil,0);
    }
    items=PCIILNormalizedItems(arguments,defs,requested,&carry,nil);
    /* A1: the stated need is complete */
    if (PCIILStatedRationale(arguments)==nil)
        PCIILDef(defs,PC_TX_DEF_MISSING,@"rationale",@"why the target is needed (one or two sentences)",nil);
    if ([PCIILStatedExpectedLearning(arguments) count]==0U)
        PCIILDef(defs,PC_TX_DEF_MISSING,@"expected_learning",@"what each plausible result would mean",nil);
    if ([defs count]>0U) return PCIILNeedsModel(layer,t,PC_ACQ_STEP_DERIVE_NEED,io,defs,@"REQUEST_EXTERNAL_EVIDENCE_STATE_INVALID",nil);
    resolution=[[layer resolver] resolveExternalInterventionPlanArguments:PCIILPlanDirect(arguments,items)];
    if (![[resolution objectForKey:@"ok"] boolValue]) return PCIILExternalResolutionFailure(layer,t,PC_ACQ_STEP_DERIVE_NEED,resolution,@"evidence_items",io);
    /* The acquisition follows the current stated-need contract. */
    return PCIILOk(io,[NSDictionary dictionaryWithObjectsAndKeys:requested,@"requestedPaths",@"STATED_NEED",@"contract",nil],nil,0);
}

/* ---------------- step 6: PREFLIGHT (pure, ZERO writes) ---------------- */

static NSDictionary *PCIILDeriveFromResolved(PCBinaryLabManager *manager, NSDictionary *resolved)
{
    return [manager deriveExternalInterventionPlanForEnvironment:[resolved objectForKey:@"environment"] objective:[resolved objectForKey:@"objective"]
        costClass:[resolved objectForKey:@"cost_class"] evidenceItems:[resolved objectForKey:@"evidence_items"] batchingRationale:[resolved objectForKey:@"batching_rationale"]
        targetOSFamily:[resolved objectForKey:@"target_os_family"] targetArchitecture:[resolved objectForKey:@"target_architecture"]
        targetProductVersion:[resolved objectForKey:@"target_product_version"] targetBuildVersion:[resolved objectForKey:@"target_build_version"]
        targetHardwareModel:[resolved objectForKey:@"target_hardware_model"] targetToolchainProfile:[resolved objectForKey:@"target_toolchain_profile"]
        reuseExpectedTargetIdentityID:[resolved objectForKey:@"__pantheon_reuse_target_identity_id"]
        reuseTargetPlatformProfileID:[resolved objectForKey:@"__pantheon_reuse_target_platform_profile_id"]
        environmentNotes:[resolved objectForKey:@"__pantheon_environment_notes"]];
}

/* The kernel arguments of the resolution-channel review and of the evidence request.  There is ONE construction of each: the PREFLIGHT (the
 * pure validators) and COMMIT_CHANNEL_REVIEW / COMMIT_REQUEST (the writers) are called with exactly the same values, so the preflight judges
 * what the commit will do and nothing else. */
static void PCIILPut(NSMutableDictionary *d, NSString *key, id value)
{
    if (value!=nil) [d setObject:value forKey:key];
}

static NSDictionary *PCIILChannelReviewArguments(NSDictionary *eff)
{
    NSDictionary *channel=PCIILDictionary([eff objectForKey:@"channel_review"]);
    NSMutableDictionary *a=[NSMutableDictionary dictionary];
    PCIILPut(a,@"gap",[eff objectForKey:@"gap_id"]);
    PCIILPut(a,@"local",[channel objectForKey:@"local_analysis_disposition"]);
    PCIILPut(a,@"product",[channel objectForKey:@"product_capability_disposition"]);
    PCIILPut(a,@"human",[channel objectForKey:@"human_acquisition_disposition"]);
    /* G5C15 R7: the same typed public-web form and compatibility rule as the specialist capability (G5C14b R-E1); before
     * this the kind was dropped here and NOT_APPLICABLE reached the review authority untyped, which refused it with
     * guidance naming a field this path never read. */
    PCIILPut(a,@"publicWeb",[PCBinaryLabManager typedPublicWebDisposition:[channel objectForKey:@"public_web_disposition"]
                                                              materialKind:[channel objectForKey:@"public_web_material_kind"]]);
    PCIILPut(a,@"publicWebKindRefusal",[PCBinaryLabManager publicWebMaterialKindRefusalForDisposition:[channel objectForKey:@"public_web_disposition"]
                                                                                          materialKind:[channel objectForKey:@"public_web_material_kind"]]);
    PCIILPut(a,@"external",[channel objectForKey:@"external_evidence_disposition"]);
    PCIILPut(a,@"observation",(PCIILNonEmptyString([channel objectForKey:@"human_discriminating_observation"])?[channel objectForKey:@"human_discriminating_observation"]:[eff objectForKey:@"missing_fact"]));
    PCIILPut(a,@"outcomes",([[channel objectForKey:@"human_discriminating_outcomes"] isKindOfClass:[NSArray class]]?[channel objectForKey:@"human_discriminating_outcomes"]:[eff objectForKey:@"discriminating_outcomes"]));
    PCIILPut(a,@"humanRationale",[channel objectForKey:@"human_acquisition_rationale"]);
    PCIILPut(a,@"webRationale",[channel objectForKey:@"public_web_rationale"]);
    PCIILPut(a,@"externalRationale",[channel objectForKey:@"external_evidence_rationale"]);
    PCIILPut(a,@"refs",PCIILArray([channel objectForKey:@"evidence_refs"]));
    PCIILPut(a,@"rationale",[channel objectForKey:@"rationale"]);
    return a;
}

/* the SAME Manager authority the specialist capability uses (C03 §6, E24): the pure validator (preflight) or the validator-then-writer entry */
static NSDictionary *PCIILCallChannelReview(PCBinaryLabManager *manager, NSDictionary *a, BOOL preflight)
{
    NSString *refusal=[a objectForKey:@"publicWebKindRefusal"];
    if (refusal!=nil) return PCRefusalModel(@"BINARY_LAB",@"BINARY_LAB_ARGUMENT_INVALID",PC_PROV_MODEL_INPUT,PC_DISP_MODEL_OBLIGATION,refusal);
    if (preflight)
        return [manager preflightResolutionChannelReviewForGapIdentifier:[a objectForKey:@"gap"]
            localAnalysisDisposition:[a objectForKey:@"local"] productCapabilityDisposition:[a objectForKey:@"product"]
            humanAcquisitionDisposition:[a objectForKey:@"human"] publicWebDisposition:[a objectForKey:@"publicWeb"]
            externalEvidenceDisposition:[a objectForKey:@"external"]
            humanDiscriminatingObservation:[a objectForKey:@"observation"] humanDiscriminatingOutcomes:[a objectForKey:@"outcomes"]
            humanAcquisitionRationale:[a objectForKey:@"humanRationale"] publicWebRationale:[a objectForKey:@"webRationale"]
            externalEvidenceRationale:[a objectForKey:@"externalRationale"] evidenceRefs:[a objectForKey:@"refs"] rationale:[a objectForKey:@"rationale"]];
    return [manager reviewResolutionChannelsForGapIdentifier:[a objectForKey:@"gap"]
        localAnalysisDisposition:[a objectForKey:@"local"] productCapabilityDisposition:[a objectForKey:@"product"]
        humanAcquisitionDisposition:[a objectForKey:@"human"] publicWebDisposition:[a objectForKey:@"publicWeb"]
        externalEvidenceDisposition:[a objectForKey:@"external"]
        humanDiscriminatingObservation:[a objectForKey:@"observation"] humanDiscriminatingOutcomes:[a objectForKey:@"outcomes"]
        humanAcquisitionRationale:[a objectForKey:@"humanRationale"] publicWebRationale:[a objectForKey:@"webRationale"]
        externalEvidenceRationale:[a objectForKey:@"externalRationale"] evidenceRefs:[a objectForKey:@"refs"] rationale:[a objectForKey:@"rationale"]];
}

/* `plan` is the plan the request is bound to: the committed plan (COMMIT_REQUEST) or the derived, not yet committed one (PREFLIGHT) */
static NSDictionary *PCIILRequestArguments(NSDictionary *eff, NSDictionary *plan, NSString *need)
{
    NSMutableArray *sameEnvironment=[NSMutableArray array];
    NSEnumerator *items=[PCIILArray([plan objectForKey:@"evidenceItems"]) objectEnumerator];
    NSDictionary *item;
    NSMutableDictionary *a=[NSMutableDictionary dictionary];
    while ((item=[items nextObject])!=nil) {
        NSString *contractID, *description;
        if (![item isKindOfClass:[NSDictionary class]] || !PCIILActionableClassification([item objectForKey:@"classification"])) continue;
        contractID=[item objectForKey:@"contract_id"];
        if (!PCIILNonEmptyString(contractID)) continue;
        description=[item objectForKey:@"description"];
        if (!PCIILNonEmptyString(description)) description=[item objectForKey:@"workspace_relative_path"];
        if (!PCIILNonEmptyString(description)) description=[item objectForKey:@"acquisition_action"];
        if (!PCIILNonEmptyString(description)) description=contractID;
        [sameEnvironment addObject:[NSDictionary dictionaryWithObjectsAndKeys:description,@"description",[NSArray arrayWithObject:contractID],@"evidence_contract_ids",nil]];
    }
    PCIILPut(a,@"reason",[eff objectForKey:@"why_local_insufficient"]);
    PCIILPut(a,@"paths",PCIILArray([plan objectForKey:@"requestedPaths"]));
    PCIILPut(a,@"existenceBasis",[eff objectForKey:@"existence_basis"]);
    PCIILPut(a,@"humanOnlyReason",[eff objectForKey:@"why_local_insufficient"]);
    PCIILPut(a,@"risk",[eff objectForKey:@"solution_oracle_risk"]);
    PCIILPut(a,@"missingFact",[eff objectForKey:@"missing_fact"]);
    PCIILPut(a,@"origin",[eff objectForKey:@"evidence_origin_class"]);
    PCIILPut(a,@"methods",[eff objectForKey:@"local_methods_attempted"]);
    PCIILPut(a,@"derivation",[eff objectForKey:@"derivation_status"]);
    PCIILPut(a,@"environment",[plan objectForKey:@"environment"]);
    PCIILPut(a,@"action",[eff objectForKey:@"external_acquisition_action"]);
    PCIILPut(a,@"forward",[eff objectForKey:@"forward_dependency_analysis"]);
    PCIILPut(a,@"same",sameEnvironment);
    PCIILPut(a,@"batching",[eff objectForKey:@"batching_rationale"]);
    PCIILPut(a,@"plan",[plan objectForKey:@"interventionPlanIdentifier"]);
    PCIILPut(a,@"need",need);
    return a;
}

/* the request kernel entry consumes the need's determination, performs no path-existence test of its own and assigns the K2 destination map
 * (C03 §4.4, §5.6): the pure validator (preflight, against the derived plan and channel review) or the validator-then-writer entry */
static NSDictionary *PCIILCallRequest(PCBinaryLabManager *manager, NSDictionary *a, NSDictionary *derivedPlan, NSDictionary *derivedReview, BOOL preflight)
{
    if (preflight)
        return [manager preflightEvidenceRequestWithReason:[a objectForKey:@"reason"] requestedPaths:[a objectForKey:@"paths"]
            existenceBasis:[a objectForKey:@"existenceBasis"] humanOnlyReason:[a objectForKey:@"humanOnlyReason"]
            solutionOracleRisk:[a objectForKey:@"risk"]
            missingFact:[a objectForKey:@"missingFact"] evidenceOriginClass:[a objectForKey:@"origin"]
            localMethodsAttempted:[a objectForKey:@"methods"] derivationStatus:[a objectForKey:@"derivation"]
            externalEnvironment:[a objectForKey:@"environment"] externalAcquisitionAction:[a objectForKey:@"action"]
            forwardDependencyAnalysis:[a objectForKey:@"forward"] sameEnvironmentRequests:[a objectForKey:@"same"]
            batchingRationale:[a objectForKey:@"batching"] interventionPlanIdentifier:[a objectForKey:@"plan"]
            batchComplete:YES localMaterialNeedIdentifier:[a objectForKey:@"need"]
            derivedPlan:derivedPlan derivedChannelReview:derivedReview];
    return [manager requestEvidenceWithReason:[a objectForKey:@"reason"] requestedPaths:[a objectForKey:@"paths"]
        existenceBasis:[a objectForKey:@"existenceBasis"] humanOnlyReason:[a objectForKey:@"humanOnlyReason"]
        solutionOracleRisk:[a objectForKey:@"risk"]
        missingFact:[a objectForKey:@"missingFact"] evidenceOriginClass:[a objectForKey:@"origin"]
        localMethodsAttempted:[a objectForKey:@"methods"] derivationStatus:[a objectForKey:@"derivation"]
        externalEnvironment:[a objectForKey:@"environment"] externalAcquisitionAction:[a objectForKey:@"action"]
        forwardDependencyAnalysis:[a objectForKey:@"forward"] sameEnvironmentRequests:[a objectForKey:@"same"]
        batchingRationale:[a objectForKey:@"batching"] interventionPlanIdentifier:[a objectForKey:@"plan"]
        batchComplete:YES localMaterialNeedIdentifier:[a objectForKey:@"need"]];
}

static pc_tx_step_result PCIILNotRequired(pc_tx_step_io *io)
{
    return PCIILOk(io,[NSDictionary dictionaryWithObject:@"NOT_REQUIRED" forKey:@"disposition"],nil,0);
}

/* Management Charter (DESIGN-01 §2): the PREFLIGHT of a request admitted on the model's stated need.  The same validators as before run
 * over the same derived plan -- plan derivation (typed contracts, target, paths), the request validator (in its stated-need form:
 * A1/A3/A5 and provenance only) and the packet preconditions -- plus the channel-review validator only when the model supplied a review.
 * No local-material determination is consumed and no acquisition decision is asked for. */
static pc_tx_step_result PCIILStepPreflightStatedNeed(PCInvestigationIntentLayer *layer, const pc_tx_txn *t, pc_tx_step_io *io)
{
    PCBinaryLabManager *manager=[layer manager];
    NSDictionary *arguments=PCIILArguments(layer,t);
    NSDictionary *acq=PCIILDictionary([arguments objectForKey:@"acquisition"]);
    NSString *active=PCIILActiveRequestIdentifier(layer), *supersede=@"", *supersessionReason=nil, *rationale=PCIILStatedRationale(arguments);
    NSArray *learning=PCIILStatedExpectedLearning(arguments), *items, *methods;
    NSMutableArray *defs=[NSMutableArray array], *requested=[NSMutableArray array], *refusals=[NSMutableArray array], *itemHostNormalizations=[NSMutableArray array];
    NSMutableDictionary *eff;
    NSDictionary *resolution, *derived=nil, *reviewPre=nil, *requestPre=nil, *snapshot, *suppliedReview;
    BOOL carry=NO, reviewPredecessorUnavailable=NO;
    NSString *preReviewIdentifier=@"";
    unsigned int i;
    if (strcmp(t->capability_name,PC_PHAROS_CAPABILITY)==0) {
        NSDictionary *prepared, *plan;
        prepared=[manager derivePharosInterventionPlanForArguments:arguments externalEvidenceOwner:[layer externalEvidenceOwner]];
        if (![[prepared objectForKey:@"ok"] boolValue]) return PCIILExternalKernelRefusal(layer,prepared,t,PC_ACQ_STEP_PREFLIGHT,io);
        plan=[[prepared objectForKey:@"result"] objectForKey:@"plan"];
        return PCIILOk(io,[NSDictionary dictionaryWithObjectsAndKeys:prepared,@"derived",[NSDictionary dictionary],@"effective",([[prepared objectForKey:@"result"] objectForKey:@"basisCurrentInterventionPlanIdentifier"]?:@""),@"prePlanIdentifier",@"",@"preReviewIdentifier",(active?:@""),@"preRequestIdentifier",@"",@"supersedeRequestIdentifier",[plan objectForKey:@"requestedPaths"],@"requestedPaths",@"",@"needId",[NSArray array],@"advisories",@"NONE",@"channelReview",[NSArray array],@"hostNormalizations",nil],nil,0);
    }
    items=PCIILNormalizedItems(arguments,defs,requested,&carry,itemHostNormalizations);
    if (rationale==nil) PCIILDef(defs,PC_TX_DEF_MISSING,@"rationale",@"why the target is needed (one or two sentences)",nil);
    if ([learning count]==0U) PCIILDef(defs,PC_TX_DEF_MISSING,@"expected_learning",@"what each plausible result would mean",nil);
    methods=PCIILArray([acq objectForKey:@"local_methods_attempted"]);
    for (i=0U;i<[methods count];i++)
        if (!PCIILNonEmptyString([methods objectAtIndex:i]))
            PCIILDef(defs,PC_TX_DEF_TYPE,[NSString stringWithFormat:@"acquisition.local_methods_attempted[%u]",i],@"non-empty string",nil);
    /* Validate an explicitly named predecessor without inferring one. */
    if (!PCIILSupersessionForActiveRequest(acq,active,rationale,&supersede,&supersessionReason))
        PCIILDef(defs,PC_TX_DEF_CONFLICT,@"acquisition.supersedes_request_id",active,nil);
    if ([defs count]>0U) return PCIILNeedsModel(layer,t,PC_ACQ_STEP_PREFLIGHT,io,defs,@"REQUEST_EXTERNAL_EVIDENCE_STATE_INVALID",nil);

    eff=[NSMutableDictionary dictionaryWithObjectsAndKeys:PCIILString(PCIILTV(t,"gap_id")),@"gap_id",PCIILString(PCIILTV(t,"missing_fact")),@"missing_fact",
        rationale,@"why_local_insufficient",rationale,@"rationale",learning,@"expected_learning",methods,@"local_methods_attempted",nil];
    {
        NSArray *copied=[NSArray arrayWithObjects:@"channel_review",@"discriminating_outcomes",@"cost_class",@"batching_rationale",@"existence_basis",
            @"evidence_origin_class",@"derivation_status",@"external_acquisition_action",@"forward_dependency_analysis",@"solution_oracle_risk",
            @"supersedes_request_id",@"supersession_reason",nil];
        for (i=0U;i<[copied count];i++) {
            id v=[acq objectForKey:[copied objectAtIndex:i]];
            if (v!=nil) [eff setObject:v forKey:[copied objectAtIndex:i]];
        }
    }
    if ([PCIILArray([eff objectForKey:@"discriminating_outcomes"]) count]==0U) [eff setObject:learning forKey:@"discriminating_outcomes"];
    if ([supersede length]>0U) {   /* COMMIT_SUPERSEDE uses the stated predecessor and reason. */
        [eff setObject:supersede forKey:@"supersedes_request_id"];
        [eff setObject:supersessionReason forKey:@"supersession_reason"];
    }
    suppliedReview=PCIILDictionary([acq objectForKey:@"channel_review"]);

    resolution=[[layer resolver] resolveExternalInterventionPlanArguments:PCIILPlanDirect(arguments,items)];
    if (![[resolution objectForKey:@"ok"] boolValue]) return PCIILExternalResolutionFailure(layer,t,PC_ACQ_STEP_PREFLIGHT,resolution,@"evidence_items",io);
    if ([supersede length]>0U) {
        NSDictionary *projection=[manager beginAcquisitionProjectionSupersedingRequestIdentifier:supersede reason:[eff objectForKey:@"supersession_reason"]];
        if (![[projection objectForKey:@"ok"] boolValue]) return PCIILExternalKernelRefusal(layer,projection,t,PC_ACQ_STEP_PREFLIGHT,io);
    }
    @try {
        derived=PCIILDeriveFromResolved(manager,PCIILDictionary([resolution objectForKey:@"arguments"]));
        if ([suppliedReview count]>0U && PCIILNonEmptyString([eff objectForKey:@"gap_id"])) {   /* recorded only if the model gave one */
            reviewPre=PCIILCallChannelReview(manager,PCIILChannelReviewArguments(eff),YES);
            if ([[reviewPre objectForKey:@"ok"] boolValue]) {
                BOOL uncertain=NO;
                NSDictionary *previous=[manager intentLayerCurrentResolutionChannelReviewForGapIdentifier:[eff objectForKey:@"gap_id"] uncertain:&uncertain];
                if (uncertain) { reviewPre=nil; reviewPredecessorUnavailable=YES; }
                else if (previous!=nil) preReviewIdentifier=[previous objectForKey:@"reviewIdentifier"];
            }
        }
        if ([[derived objectForKey:@"ok"] boolValue]) {
            NSDictionary *derivedPlan=PCIILDictionary([derived objectForKey:@"result"]);
            requestPre=PCIILCallRequest(manager,PCIILRequestArguments(eff,PCIILDictionary([derivedPlan objectForKey:@"plan"]),nil),derived,
                ([[reviewPre objectForKey:@"ok"] boolValue] ? PCIILDictionary([PCIILDictionary([reviewPre objectForKey:@"result"]) objectForKey:@"review"]) : nil),YES);
        }
    } @finally {
        [manager endAcquisitionProjection];
    }
    if (![[derived objectForKey:@"ok"] boolValue]) [refusals addObject:derived];
    /* DESIGN-02: the resolution-channel review is an OPTIONAL record. A malformed one must not invalidate an otherwise safe
     * acquisition request. requestPre (above) is already built with a nil review when reviewPre failed, so the request proceeds
     * and records no review; the malformed review is surfaced as a truthful non-blocking advisory in the result (not added to
     * refusals, and not reported as SUPPLIED/recorded). */
    if (requestPre!=nil && ![[requestPre objectForKey:@"ok"] boolValue]) [refusals addObject:requestPre];
    if ([refusals count]>0U)
        return PCIILExternalKernelRefusal(layer,([refusals count]==1U ? [refusals objectAtIndex:0U] : [manager acquisitionRefusalSetFromRefusals:refusals]),t,PC_ACQ_STEP_PREFLIGHT,io);
    snapshot=[manager referenceResolutionSnapshot];
    {
        NSString *prePlan=[snapshot objectForKey:@"currentInterventionPlanIdentifier"];
        NSDictionary *derivedResult=PCIILDictionary([derived objectForKey:@"result"]);
        NSArray *paths=PCIILArray([PCIILDictionary([derivedResult objectForKey:@"plan"]) objectForKey:@"requestedPaths"]);
        NSMutableArray *advisories=[NSMutableArray arrayWithArray:PCIILArray([PCIILDictionary([requestPre objectForKey:@"result"]) objectForKey:@"advisories"])];
        NSString *channelReviewStatus=@"NONE";
        if (reviewPredecessorUnavailable) [advisories addObject:@"The optional resolution-channel review could not be recorded because its prior state is unavailable. The acquisition request is unaffected."];
        if ([reviewPre isKindOfClass:[NSDictionary class]]) {
            if ([[reviewPre objectForKey:@"ok"] boolValue]) channelReviewStatus=@"SUPPLIED";
            else {   /* malformed optional review: truthful non-blocking feedback; it was NOT recorded */
                NSString *why=PCIILText([reviewPre objectForKey:@"error"]);   /* Rev5 (Haiku BL-001): the error is an NSString, not a C string */
                channelReviewStatus=@"NOT_RECORDED_MALFORMED";
                [advisories addObject:[NSString stringWithFormat:@"Your optional resolution-channel review was not recorded because it was malformed: %@ The acquisition request itself is unaffected; the review is optional and records your own assessment only once it is well formed.", (PCIILNonEmptyString(why)?why:@"it failed validation.")]];
            }
        }
        if ([paths count]==0U) paths=PCIILArray([derivedResult objectForKey:@"requestedPaths"]);
        char *derivedBlob=[PCTransactionAdapter newBlobForValue:derived];
        id roundTrip=(derivedBlob!=NULL ? [PCTransactionAdapter valueFromBlob:derivedBlob] : nil);
        NSString *originalCanonical=[PCTransactionAdapter canonicalStringForValue:derived];
        NSString *roundTripCanonical=[PCTransactionAdapter canonicalStringForValue:roundTrip];
        BOOL encodingOK=(originalCanonical!=nil && [originalCanonical isEqual:roundTripCanonical]);
        free(derivedBlob);
        if (!encodingOK) return PCIILHostFailure(io,@"ACQUISITION_PREPARATION_ENCODING_FAILED");
        return PCIILOk(io,[NSDictionary dictionaryWithObjectsAndKeys:derived,@"derived",PCIILDictionary([resolution objectForKey:@"arguments"]),@"resolvedCall",eff,@"effective",
            (prePlan!=nil?prePlan:@""),@"prePlanIdentifier",preReviewIdentifier,@"preReviewIdentifier",(active!=nil?active:@""),@"preRequestIdentifier",
            supersede,@"supersedeRequestIdentifier",paths,@"requestedPaths",@"",@"needId",advisories,@"advisories",
            channelReviewStatus,@"channelReview",itemHostNormalizations,@"hostNormalizations",nil],nil,0);
    }
}

/* ---------------- steps 7-10: the acquisition commits ---------------- */

static NSDictionary *PCIILEffective(const pc_tx_txn *t)
{
    return PCIILDictionary([PCIILBlob(t,PC_ACQ_STEP_PREFLIGHT) objectForKey:@"effective"]);
}

static NSDictionary *PCIILIdentityArguments(PCInvestigationIntentLayer *layer, const pc_tx_txn *t)
{
    return (t!=NULL && strcmp(t->capability_name,PC_PHAROS_CAPABILITY)==0 ? PCIILArguments(layer,t) : PCIILEffective(t));
}

static pc_tx_step_result PCIILStepCommitSupersede(PCInvestigationIntentLayer *layer, const pc_tx_txn *t, pc_tx_step_io *io)
{
    NSDictionary *pre=PCIILBlob(t,PC_ACQ_STEP_PREFLIGHT);
    NSString *supersede=[pre objectForKey:@"supersedeRequestIdentifier"];
    NSDictionary *abandon;
    if (!PCIILNonEmptyString(supersede)) return PCIILNotRequired(io);
    abandon=[[layer manager] evidenceRequestStatusWithAbandonReason:[PCIILEffective(t) objectForKey:@"supersession_reason"] requestIdentifier:supersede];
    if (![[abandon objectForKey:@"ok"] boolValue]) return PCIILExternalKernelRefusal(layer,abandon,t,PC_ACQ_STEP_COMMIT_SUPERSEDE,io);
    /* RC585 Rev5 (Haiku B2-009): the abandonment is durable before COMMIT_REQUEST runs.  The abandoned request is this step's record
     * (control-plane, not a scientific commit), so a later refusal in the same call still lists it in durable_record_ids and recovery
     * discloses it (current-call commit semantics), instead of an abandonment no envelope names. */
    return PCIILOk(io,[NSDictionary dictionaryWithObjectsAndKeys:supersede,@"supersededRequestIdentifier",abandon,@"result",nil],supersede,0);
}

static pc_tx_step_result PCIILStepCommitPlan(PCInvestigationIntentLayer *layer, const pc_tx_txn *t, pc_tx_step_io *io)
{
    PCBinaryLabManager *manager=[layer manager];
    NSDictionary *derived=[PCIILBlob(t,PC_ACQ_STEP_PREFLIGHT) objectForKey:@"derived"], *kernel, *payload;
    if (![derived isKindOfClass:[NSDictionary class]] || ![[derived objectForKey:@"ok"] boolValue]) return PCIILHostFailureMutation(io,@"ACQUISITION_SELECTED_GRAPH_UNAVAILABLE",nil,nil,PC_MUT_NONE);
    /* RC579.10 PLAN-SIBLING: the plan record names the transaction that minted it (the LOCAL_BOUNDARY minted_by_transaction pattern), so a
     * re-run after a crash between the plan record and its manifest binding adopts that record instead of minting a second plan and
     * leaving an unbound orphan that closure accounting would count as outstanding work. */
    {
        NSMutableDictionary *result=[NSMutableDictionary dictionaryWithDictionary:PCIILDictionary([derived objectForKey:@"result"])];
        NSMutableDictionary *stamped=[NSMutableDictionary dictionaryWithDictionary:derived];
        [result setObject:PCIILString(t->transaction_id) forKey:@"mintedByTransaction"];
        [stamped setObject:result forKey:@"result"];
        derived=stamped;
    }
    kernel=[manager commitDerivedExternalInterventionPlan:derived];
    if (![[kernel objectForKey:@"ok"] boolValue]) return PCIILExternalKernelRefusal(layer,kernel,t,PC_ACQ_STEP_COMMIT_PLAN,io);
    payload=PCIILDictionary([kernel objectForKey:@"result"]);
    if (!PCIILNonEmptyString([payload objectForKey:@"interventionPlanIdentifier"])) return PCIILHostFailureMutation(io,@"PLAN_RESULT_IDENTITY_MISSING",nil,nil,PC_MUT_UNKNOWN);   /* the plan is already committed */
    return PCIILOk(io,payload,[payload objectForKey:@"interventionPlanIdentifier"],1);
}

static pc_tx_step_result PCIILStepCommitChannelReview(PCInvestigationIntentLayer *layer, const pc_tx_txn *t, pc_tx_step_io *io)
{
    NSDictionary *eff=PCIILEffective(t);
    NSDictionary *kernel, *payload;
    if (![[PCIILBlob(t,PC_ACQ_STEP_PREFLIGHT) objectForKey:@"channelReview"] isEqual:@"SUPPLIED"])
        return PCIILNotRequired(io);   /* Management Charter: recorded only when the model supplied a review; never a prerequisite */
    if ([PCIILChannelReviewArguments(eff) objectForKey:@"publicWebKindRefusal"]!=nil) return PCIILNotRequired(io);
    {
        BOOL uncertain=NO;
        NSString *preReview=[PCIILBlob(t,PC_ACQ_STEP_PREFLIGHT) objectForKey:@"preReviewIdentifier"];
        NSDictionary *current=[[layer manager] intentLayerCurrentResolutionChannelReviewForGapIdentifier:[eff objectForKey:@"gap_id"] uncertain:&uncertain];
        if (uncertain || ![preReview isKindOfClass:[NSString class]] ||
            (PCIILNonEmptyString(preReview) ? ![[current objectForKey:@"reviewIdentifier"] isEqual:preReview] : current!=nil))
            return PCIILHostFailureMutation(io,@"INTENT_CHANNEL_REVIEW_OWNER_UNAVAILABLE",nil,nil,PC_MUT_NONE);
    }
    /* the SAME Manager authority the specialist capability uses (C03 §6, E24); the PREFLIGHT ran its validator over the same arguments */
    if (![[layer manager] setChannelReviewOwnerTransaction:PCIILString(t->transaction_id)])
        return PCIILHostFailureMutation(io,@"INTENT_CHANNEL_REVIEW_OWNER_UNAVAILABLE",nil,nil,PC_MUT_NONE);
    @try { kernel=PCIILCallChannelReview([layer manager],PCIILChannelReviewArguments(eff),NO); }
    @finally { (void)[[layer manager] setChannelReviewOwnerTransaction:nil]; }
    if (![[kernel objectForKey:@"ok"] boolValue]) return PCIILExternalKernelRefusal(layer,kernel,t,PC_ACQ_STEP_COMMIT_CHANNEL_REVIEW,io);
    payload=PCIILDictionary([kernel objectForKey:@"result"]);
    return PCIILOk(io,payload,[payload objectForKey:@"reviewIdentifier"],1);
}

static pc_tx_step_result PCIILStepCommitRequest(PCInvestigationIntentLayer *layer, const pc_tx_txn *t, pc_tx_step_io *io)
{
    NSDictionary *eff=PCIILEffective(t);
    NSDictionary *plan=PCIILBlob(t,PC_ACQ_STEP_COMMIT_PLAN);
    NSDictionary *kernel, *payload;
    NSDictionary *authored=PCIILDictionary([PCIILArguments(layer,t) objectForKey:@"acquisition"]);
    NSString *predecessor=[authored objectForKey:@"supersedes_request_id"];
    PCBinaryLabManager *manager=[layer manager];
    if (PCIILNonEmptyString(predecessor)) {
        NSString *preflight=[PCIILBlob(t,PC_ACQ_STEP_PREFLIGHT) objectForKey:@"supersedeRequestIdentifier"];
        NSString *committed=PCIILString(t->steps[PC_ACQ_STEP_COMMIT_SUPERSEDE].record_id);
        if (![predecessor isEqual:preflight] || ![predecessor isEqual:committed] ||
            ![manager beginExplicitAcquisitionPredecessor:predecessor reason:[eff objectForKey:@"supersession_reason"]])
            return PCIILHostFailureMutation(io,@"EXPLICIT_ACQUISITION_PREDECESSOR_UNVERIFIED",nil,nil,PC_MUT_NONE);
    }
    /* PREFLIGHT validated the same stated-need arguments against this plan;
     * the request owner commits the current identity and K2 destination map. */
    @try {
        if (strcmp(t->capability_name,PC_PHAROS_CAPABILITY)==0)
            kernel=[manager commitPharosEvidenceRequestForPlan:[plan objectForKey:@"interventionPlanIdentifier"] arguments:PCIILArguments(layer,t) externalEvidenceOwner:[layer externalEvidenceOwner]];
        else kernel=PCIILCallRequest(manager,PCIILRequestArguments(eff,plan,nil),nil,nil,NO);
    }
    @finally { [manager endExplicitAcquisitionPredecessor]; }
    if (![[kernel objectForKey:@"ok"] boolValue]) return PCIILExternalKernelRefusal(layer,kernel,t,PC_ACQ_STEP_COMMIT_REQUEST,io);
    payload=PCIILDictionary([kernel objectForKey:@"result"]);
    if (!PCIILNonEmptyString([payload objectForKey:@"requestIdentifier"])) return PCIILHostFailureMutation(io,@"REQUEST_RESULT_IDENTITY_MISSING",nil,nil,PC_MUT_UNKNOWN);   /* the request is already committed */
    return PCIILOk(io,payload,[payload objectForKey:@"requestIdentifier"],1);
}

/* ---------------- steps 11-13: the packet, its review and the dependency ---------------- */

static NSString *PCIILRequestIdentifier(const pc_tx_txn *t)
{
    return [PCIILBlob(t,PC_ACQ_STEP_COMMIT_REQUEST) objectForKey:@"requestIdentifier"];
}

static pc_tx_step_result PCIILStepPacketCompile(PCInvestigationIntentLayer *layer, const pc_tx_txn *t, pc_tx_step_io *io)
{
    NSDictionary *arguments=PCIILArguments(layer,t);
    NSDictionary *kernel;
    {
        BOOL uncertain=NO;
        NSDictionary *retained=[[layer manager] intentLayerRetainedExhaustionForRequestIdentifier:PCIILRequestIdentifier(t) uncertain:&uncertain];
        if (retained!=nil) return PCIILExternalKernelRefusal(layer,retained,t,PC_ACQ_STEP_PACKET_COMPILE,io);
        if (uncertain) return PCIILHostFailure(io,@"INTENT_EXHAUSTION_AUTHORITY_UNAVAILABLE");
    }
    PCBinaryLabManager *manager=[layer manager];
    if (strcmp(t->capability_name,PC_PHAROS_CAPABILITY)==0)
        kernel=[manager compilePharosAcquisitionForTransaction:PCIILString(t->transaction_id) request:PCIILRequestIdentifier(t) arguments:arguments externalEvidenceOwner:[layer externalEvidenceOwner]];
    else kernel=[manager compileIntentAcquisitionForTransaction:PCIILString(t->transaction_id)
        request:PCIILRequestIdentifier(t) notes:[arguments objectForKey:@"packet_notes"]];
    if (![[kernel objectForKey:@"ok"] boolValue]) {
        pc_tx_step_result routed=PCIILExternalKernelRefusal(layer,kernel,t,PC_ACQ_STEP_PACKET_COMPILE,io);
        NSArray *records=PCIILArray([kernel objectForKey:@"mutation_records"]); NSString *requestID=PCIILRequestIdentifier(t);
        if (routed==PC_TX_STEP_REFUSE && [[kernel objectForKey:@"terminalAcquisitionDisposition"] isEqual:@"ACQUISITION_CAPABILITY_EXHAUSTED"] && PCRefusalMutationOf(kernel)==PC_MUT_DECLARED && [records containsObject:requestID]) {
            if (!pc_id_copy(io->record_id,sizeof(io->record_id),[requestID UTF8String])) return PCIILHostFailureMutation(io,@"EXHAUSTION_COMMIT_RECORD_CAPACITY",nil,nil,PC_MUT_UNKNOWN);
            for (NSString *record in records) if (![record isEqual:requestID]) {
                if (!PCIILNonEmptyString(record) || !pc_tx_step_io_add_extra_record(io,[record UTF8String])) return PCIILHostFailureMutation(io,@"EXHAUSTION_COMMIT_RECORD_DISCLOSURE_UNAVAILABLE",nil,nil,PC_MUT_UNKNOWN);
            }
            io->scientific_commit=1;
        }
        return routed;
    }
    return PCIILOkAfterOwner(io,PCIILDictionary([kernel objectForKey:@"result"]),nil,0);
}

static BOOL PCIILLegacyIncompatibleReview(const pc_tx_txn *t)
{
    return ([[PCIILBlob(t,PC_ACQ_STEP_PREFLIGHT) objectForKey:@"channelReview"] isEqual:@"SUPPLIED"] &&
            [PCIILChannelReviewArguments(PCIILEffective(t)) objectForKey:@"publicWebKindRefusal"]!=nil);
}

static NSArray *PCIILReviewAdvisories(const pc_tx_txn *t, NSArray *base)
{
    NSString *notice=@"The optional channel review has incompatible public-web fields; no new review is written during recovery. A previously recorded review is left unchanged.";
    NSMutableArray *advisories=[NSMutableArray arrayWithArray:PCIILArray(base)];
    if (PCIILLegacyIncompatibleReview(t) && ![advisories containsObject:notice]) [advisories addObject:notice];
    for (id item in PCIILArray([PCIILBlob(t,PC_ACQ_STEP_COMMIT_CHANNEL_REVIEW) objectForKey:@"advisories"]))
        if ([item isKindOfClass:[NSString class]] && ![advisories containsObject:item]) [advisories addObject:item];
    return advisories;
}

/* Project only a compiler list bound to this exact packet; an adopted packet
 * has no list witness and remains authoritative without one. */
static NSArray *PCIILPacketCompilerNormalizations(const pc_tx_txn *t, NSDictionary *packet)
{
    NSDictionary *compiled=PCIILBlob(t,PC_ACQ_STEP_PACKET_COMPILE);
    NSString *packetID=[packet objectForKey:@"acquisitionPacketIdentifier"];
    if (!PCIILNonEmptyString(packetID) || ![packetID isEqual:[compiled objectForKey:@"acquisitionPacketIdentifier"]]) return nil;
    for (NSString *key in [NSArray arrayWithObjects:@"contractSetID",@"contractSetFingerprint",nil])
        if ([packet objectForKey:key]!=nil && ![[packet objectForKey:key] isEqual:[compiled objectForKey:key]]) return nil;
    id list=[compiled objectForKey:@"hostNormalizations"];
    if (![list isKindOfClass:[NSArray class]]) return nil;
    for (id entry in list) if (![entry isKindOfClass:[NSDictionary class]] || !PCIILNonEmptyString([entry objectForKey:@"code"]) ||
        ([entry objectForKey:@"contract_id"]!=nil && ![[entry objectForKey:@"contract_id"] isKindOfClass:[NSString class]]) ||
        ([[entry objectForKey:@"code"] isEqual:@"COLLECTION_PHASE_SINGLE_MOMENT"] &&
         (!PCIILNonEmptyString([entry objectForKey:@"contract_id"]) || !PCIILNonEmptyString([entry objectForKey:@"detail"])))) return nil;
    return list;
}

static NSDictionary *PCIILPacketReviewProjection(const pc_tx_txn *t, NSDictionary *packet)
{
    NSArray *normalizations=PCIILPacketCompilerNormalizations(t,packet);
    NSMutableDictionary *projection=[NSMutableDictionary dictionaryWithDictionary:packet];
    [projection setObject:(normalizations!=nil?@"AVAILABLE":@"UNAVAILABLE") forKey:@"compiler_normalizations_availability"];
    if (normalizations!=nil) [projection setObject:normalizations forKey:@"hostNormalizations"];
    else [projection setObject:@"Compiler normalisations not available after recovery or for this historical result; the packet remains authoritative." forKey:@"compiler_normalizations_note"];
    return projection;
}

static pc_tx_step_result PCIILStepPacketReview(PCInvestigationIntentLayer *layer, const pc_tx_txn *t, pc_tx_step_io *io)
{
    PCBinaryLabManager *manager=[layer manager];
    NSDictionary *arguments=PCIILArguments(layer,t);
    NSDictionary *review=PCIILDictionary([arguments objectForKey:@"packet_review"]);
    NSString *requestID=PCIILRequestIdentifier(t), *disposition=[[PCIILTrimmedString([review objectForKey:@"disposition"]) description] uppercaseString];
    NSDictionary *pending, *kernel, *payload;
    NSString *packetID;
    NSMutableArray *defs=[NSMutableArray array];
    if (!PCIILPacketDecisionIsModels(t,arguments)) {
        /* Management Charter Q1: issued without the model's review (it did not ask for one), through the same review authority with a host-
         * authored review; its technical checks still apply and a failure comes back as the packet's limitation */
        kernel=[manager issueCompiledAcquisitionPacketWithoutModelReviewForRequestIdentifier:requestID];
        if (![[kernel objectForKey:@"ok"] boolValue]) return PCIILExternalKernelRefusal(layer,PCIILPacketReviewRootedRefusal(kernel),t,PC_ACQ_STEP_PACKET_REVIEW,io);
        payload=PCIILDictionary([kernel objectForKey:@"result"]);
        return PCIILOk(io,payload,[payload objectForKey:@"reviewIdentifier"],1);
    }
    /* every knowable static deficiency of the review, together */
    if ([PCIILDictionary([arguments objectForKey:@"packet_review"]) count]==0U) PCIILDef(defs,PC_TX_DEF_MISSING,@"packet_review",@"the review of the compiled packet",nil);
    else {
        if ([disposition length]==0U) PCIILDef(defs,PC_TX_DEF_MISSING,@"packet_review.disposition",@"disposition",@"ACCEPT|REVISE");
        else if ([disposition isEqualToString:@"REQUEST"])   /* the model asked to see the draft first: here it is */
            PCIILDef(defs,PC_TX_DEF_CONFLICT,@"packet_review.disposition",@"ACCEPT or REVISE, after reviewing the draft",@"ACCEPT|REVISE");
        /* RC585 Rev5 A1 (R1 family 1, Charter Q1): contract_reviews is optional; what the model does not review the host fills
         * (verdict NOT_REVIEWED).  The completeness demand ("a review of every mandatory contract and every precommitted
         * satisfaction element") is retired with the retired acq model review contract reviews required refusal and its siblings. */
        if (!PCIILHasText(review,@"rationale")) PCIILDef(defs,PC_TX_DEF_MISSING,@"packet_review.rationale",@"the rationale for the disposition",nil);
    }
    pending=[manager intentLayerPendingAcquisitionPacketForRequestIdentifier:requestID];
    packetID=[pending objectForKey:@"acquisitionPacketIdentifier"];
    if (!PCIILNonEmptyString(packetID)) packetID=[PCIILBlob(t,PC_ACQ_STEP_PACKET_COMPILE) objectForKey:@"acquisitionPacketIdentifier"];
    if (!PCIILNonEmptyString(packetID) && [defs count]==0U)
        PCIILDef(defs,PC_TX_DEF_CONFLICT,@"packet_review",@"no compiled packet is awaiting review: the specification must be materially repaired in a new request",nil);
    if ([defs count]>0U) {
        /* A review the model sent before it could see any draft (the schema asks for the field, and an empty value is the
         * documented answer for what cannot be answered yet) is not an answer.  The draft awaiting review, with its CONTRACT-*
         * handles and satisfaction elements, travels with this refusal; without it the model is told to review something it
         * has never been shown (G5 21 Oct, AGENTTASK-BB980981077AFF77). */
        NSDictionary *draftContext=nil;
        if ([pending isKindOfClass:[NSDictionary class]] && PCIILNonEmptyString(packetID)) {
            NSMutableDictionary *dc=[NSMutableDictionary dictionaryWithObjectsAndKeys:@"packet_review",@"field",PCIILPacketReviewProjection(t,pending),@"packet",
                    [NSArray arrayWithObjects:@"ACCEPT",@"REVISE",nil],@"allowedDispositions",
                    @"Answer packet_review with {disposition, contract_reviews, rationale}: contract_reviews is optional: review the contracts and satisfaction elements you choose, by the CONTRACT-* handles it lists; Pantheon records anything you leave unreviewed as NOT_REVIEWED.",@"answer",nil];
            /* DESIGN-02: an OPTIONAL channel_review that was supplied with the request but was malformed is reported to the
             * model here as a non-blocking advisory (it was not recorded and did not gate the request).  The preflight carries
             * the status and the human-readable reason; surfacing them on this model-visible surface keeps the handling
             * truthful rather than silent (G5 INTEGRATION R5). */
            NSString *channelReview=[PCIILBlob(t,PC_ACQ_STEP_PREFLIGHT) objectForKey:@"channelReview"];
            NSArray *preAdvisories=PCIILReviewAdvisories(t,PCIILArray([PCIILBlob(t,PC_ACQ_STEP_PREFLIGHT) objectForKey:@"advisories"]));
            if (PCIILLegacyIncompatibleReview(t)) [dc setObject:@"NONE" forKey:@"channelReview"];
            else if ([channelReview isEqual:@"NOT_RECORDED_MALFORMED"]) [dc setObject:@"NOT_RECORDED_MALFORMED" forKey:@"channelReview"];
            if ([preAdvisories count]>0U) [dc setObject:preAdvisories forKey:@"advisories"];
            draftContext=[NSDictionary dictionaryWithObject:dc forKey:@"decision_context"];
        }
        return PCIILNeedsModel(layer,t,PC_ACQ_STEP_PACKET_REVIEW,io,defs,@"REQUEST_EXTERNAL_EVIDENCE_STATE_INVALID",draftContext);
    }
    kernel=[manager reviewCompiledAcquisitionPacketIdentifier:packetID disposition:disposition
        contractReviews:PCIILArray([review objectForKey:@"contract_reviews"]) rationale:[review objectForKey:@"rationale"]];
    if (![[kernel objectForKey:@"ok"] boolValue]) return PCIILExternalKernelRefusal(layer,PCIILPacketReviewRootedRefusal(kernel),t,PC_ACQ_STEP_PACKET_REVIEW,io);
    payload=PCIILDictionary([kernel objectForKey:@"result"]);
    /* REVISE is a completed review of a closed request, not an input error on
     * this still-open transaction. The next specification must start a new
     * transaction; retaining the review here also makes recovery journal it. */
    return PCIILOk(io,payload,[payload objectForKey:@"reviewIdentifier"],1);
}

static BOOL PCIILValidDestinationMap(id map)
{
    if (![map isKindOfClass:[NSArray class]]) return NO;
    for (id row in map) if (![row isKindOfClass:[NSDictionary class]] || !PCIILNonEmptyString([row objectForKey:@"requested"]) || !PCIILNonEmptyString([row objectForKey:@"landing"])) return NO;
    return YES;
}

static pc_tx_step_result PCIILStepFinalise(PCInvestigationIntentLayer *layer, const pc_tx_txn *t, pc_tx_step_io *io)
{
    NSString *requestID=PCIILRequestIdentifier(t);
    NSArray *map;
    if ([[PCIILBlob(t,PC_ACQ_STEP_PACKET_REVIEW) objectForKey:@"disposition"] isEqual:@"REVISE"])
        return PCIILNotRequired(io); /* the rejected request cannot be a return dependency */
    if (!PCIILNonEmptyString(requestID)) return PCIILHostFailure(io,@"FINALISE_REQUEST_UNBOUND");
    if (t->steps[PC_ACQ_STEP_COMMIT_REQUEST].record_id[0]!='\0' && ![requestID isEqual:PCIILString(t->steps[PC_ACQ_STEP_COMMIT_REQUEST].record_id)])
        return PCIILHostFailure(io,@"FINALISE_REQUEST_UNBOUND");
    map=[PCIILBlob(t,PC_ACQ_STEP_COMMIT_REQUEST) objectForKey:@"acquisitionDestinations"];
    if (!PCIILValidDestinationMap(map)) map=[[layer manager] destinationMapForRequestIdentifier:requestID];
    if (!PCIILValidDestinationMap(map)) map=nil;
    /* The one structured dependency signal (C02 §3; IA-1): registration never stops execution; the Contract 05
     * arbiter decides. */
    if (!pc_acq_external_dependency(&io->dependencies[0],[requestID UTF8String],NULL,PCIILTV(t,"gap_id")))
        return PCIILHostFailure(io,@"EXTERNAL_EVIDENCE_DEPENDENCY_IDENTITY_UNREPRESENTABLE");
    io->dependency_count=1;
    NSMutableDictionary *result=[NSMutableDictionary dictionaryWithObjectsAndKeys:requestID,@"requestIdentifier",@"",@"needId",
        (map!=nil?@"AVAILABLE":@"UNAVAILABLE"),@"destinationMapAvailability",
        PCIILReviewAdvisories(t,PCIILArray([PCIILBlob(t,PC_ACQ_STEP_PREFLIGHT) objectForKey:@"advisories"])),@"advisories",nil];
    if (map!=nil) [result setObject:map forKey:@"destinationMap"];
    return PCIILOk(io,result,nil,0);
}

static pc_tx_step_result PCIILStatedNeedLocal(pc_tx_step_io *io, BOOL record)
{
    return PCIILOk(io,(record ? [NSDictionary dictionaryWithObjectsAndKeys:@"PROCEED",@"disp",@"STATED_NEED",@"admission",nil]
                              : [NSDictionary dictionaryWithObjectsAndKeys:@"NOT_REQUIRED",@"disposition",@"STATED_NEED",@"admission",nil]),nil,0);
}

static pc_tx_step_result PCIILExternalExecute(void *user, const pc_tx_txn *t, int step, pc_tx_step_io *io)
{
    PCInvestigationIntentLayer *layer=(PCInvestigationIntentLayer *)user;
    switch (step) {
    case PC_ACQ_STEP_DERIVE_NEED: return PCIILStepDeriveNeed(layer,t,io);
    /* Fixed current journal slots: stated-need admission has no local-material
     * phase. These no-effect steps retain their existing recorded outputs. */
    case PC_ACQ_STEP_LOCAL_DISCOVER: return PCIILStatedNeedLocal(io,NO);
    case PC_ACQ_STEP_LOCAL_BOUNDARY: return PCIILStatedNeedLocal(io,NO);
    case PC_ACQ_STEP_LOCAL_RECORD: return PCIILStatedNeedLocal(io,YES);
    case PC_ACQ_STEP_PREFLIGHT: return PCIILStepPreflightStatedNeed(layer,t,io);
    case PC_ACQ_STEP_COMMIT_SUPERSEDE: return PCIILStepCommitSupersede(layer,t,io);
    case PC_ACQ_STEP_COMMIT_PLAN: return PCIILStepCommitPlan(layer,t,io);
    case PC_ACQ_STEP_COMMIT_CHANNEL_REVIEW: return PCIILStepCommitChannelReview(layer,t,io);
    case PC_ACQ_STEP_COMMIT_REQUEST: return PCIILStepCommitRequest(layer,t,io);
    case PC_ACQ_STEP_PACKET_COMPILE: return PCIILStepPacketCompile(layer,t,io);
    case PC_ACQ_STEP_PACKET_REVIEW: return PCIILStepPacketReview(layer,t,io);
    case PC_ACQ_STEP_FINALISE: return PCIILStepFinalise(layer,t,io);
    default: return PCIILHostFailure(io,@"UNKNOWN_STEP");   /* the model-decision steps are never executed */
    }
}

/* ---------------- the batched model decisions: each asked only when it becomes real ---------------- */

static int PCIILExternalDecisionNeeded(void *user, const pc_tx_txn *t, int step, pc_tx_decision *d)
{
    PCInvestigationIntentLayer *layer=(PCInvestigationIntentLayer *)user;
    PCBinaryLabManager *manager=[layer manager];
    /* Management Charter (DESIGN-01 §2, Q1): nothing is asked of the model except the packet decision when it is its (it asked to
     * review the packet). */
    if (step!=PC_ACQ_STEP_PACKET_DECISION || !PCIILPacketDecisionIsModels(t,PCIILArguments(layer,t))) return 0;
    if (step==PC_ACQ_STEP_PACKET_DECISION) {
        /* the compiled packet is new information: one review decision, never batched with anything earlier (§5.1) */
        NSDictionary *pending;
        if (![PCIILLocalDisposition(t) isEqualToString:@"PROCEED"] || !PCIILStepApplied(t,PC_ACQ_STEP_PACKET_COMPILE)) return 0;
        pending=[manager intentLayerPendingAcquisitionPacketForRequestIdentifier:PCIILRequestIdentifier(t)];
        if (![pending isKindOfClass:[NSDictionary class]]) return 0;             /* no draft awaits a review: nothing to decide */
        PCIILCopyEvidence(d,PCIILText([pending objectForKey:@"acquisitionPacketIdentifier"]));
        PCIILRecordDecisionContext(layer,t,step,[NSDictionary dictionaryWithObjectsAndKeys:@"packet_review",@"field",PCIILPacketReviewProjection(t,pending),@"packet",
            [NSArray arrayWithObjects:@"ACCEPT",@"REVISE",nil],@"allowedDispositions",
            @"Answer packet_review with {disposition, rationale} and, optionally, contract_reviews for the contracts and satisfaction elements you choose to review; anything left unreviewed is recorded as NOT_REVIEWED.",@"answer",nil]);
        return 1;
    }
    return 1;
}

/* ---------------- recovery of ARMED steps (G2 predicates, kept for the commit steps) ---------------- */

static pc_tx_reconcile_result PCIILExternalReconcile(void *user, const pc_tx_txn *t, int step, pc_tx_step_io *io)
{
    PCInvestigationIntentLayer *layer=(PCInvestigationIntentLayer *)user;
    PCBinaryLabManager *manager=[layer manager];
    NSDictionary *pre=PCIILBlob(t,PC_ACQ_STEP_PREFLIGHT);
    NSDictionary *eff=PCIILDictionary([pre objectForKey:@"effective"]);
    NSDictionary *snapshot=nil;
    NSDictionary *plan=PCIILBlob(t,PC_ACQ_STEP_COMMIT_PLAN);
    if (step==PC_ACQ_STEP_LOCAL_BOUNDARY || step==PC_ACQ_STEP_LOCAL_RECORD)
        return PC_TX_RECONCILE_NOT_COMMITTED;   /* current no-effect steps are safe to re-execute */
    snapshot=[manager referenceResolutionSnapshot];
    switch (step) {
    case PC_ACQ_STEP_COMMIT_SUPERSEDE: {
        NSString *supersede=[pre objectForKey:@"supersedeRequestIdentifier"];
        if (PCIILNonEmptyString(supersede) && ![snapshot isKindOfClass:[NSDictionary class]])
            return PCIILDivergedFailure(io,@"INTENT_ACQUISITION_OWNER_UNAVAILABLE");
        if (PCIILNonEmptyString(supersede)) {
            NSString *state=[manager dependencyOwnerStateForKind:@"EXTERNAL_EVIDENCE" ownerReference:supersede];
            if ([state isEqual:@"RETIRED"]) {
                BOOL matched=[manager beginExplicitAcquisitionPredecessor:supersede reason:[eff objectForKey:@"supersession_reason"]];
                [manager endExplicitAcquisitionPredecessor];
                if (!matched) return PCIILDivergedFailure(io,@"INTENT_SUPERSESSION_RECOVERY_CONFLICT");
                return PCIILAdopt(io,[NSDictionary dictionaryWithObject:supersede forKey:@"supersededRequestIdentifier"],supersede);
            }
            if (![state isEqual:@"OUTSTANDING"] && ![state isEqual:@"RETURNED"])
                return PCIILDivergedFailure(io,@"INTENT_SUPERSESSION_OWNER_UNAVAILABLE");
        }
        return PC_TX_RECONCILE_NOT_COMMITTED;
    }
    case PC_ACQ_STEP_COMMIT_PLAN: {
        NSString *prePlan=([pre objectForKey:@"prePlanIdentifier"]!=nil?[pre objectForKey:@"prePlanIdentifier"]:@"");
        NSString *currentPlanIdentifier=[snapshot objectForKey:@"currentInterventionPlanIdentifier"];
        NSDictionary *currentPlan=[snapshot objectForKey:@"currentInterventionPlan"];
        if (![snapshot isKindOfClass:[NSDictionary class]]) return PCIILDivergedFailure(io,@"INTENT_ACQUISITION_OWNER_UNAVAILABLE");
        if (PCIILNonEmptyString(currentPlanIdentifier) && ![currentPlanIdentifier isEqualToString:prePlan]) {
            if (strcmp(t->capability_name,PC_PHAROS_CAPABILITY)==0) {
                NSDictionary *expected=[[[pre objectForKey:@"derived"] objectForKey:@"result"] objectForKey:@"plan"];
                if (![[currentPlan objectForKey:@"mintedByTransaction"] isEqual:PCIILString(t->transaction_id)] ||
                    ![[currentPlan objectForKey:@"interventionPlanIdentifier"] isEqual:[expected objectForKey:@"interventionPlanIdentifier"]] ||
                    ![[currentPlan objectForKey:@"evidenceContractSetID"] isEqual:[expected objectForKey:@"evidenceContractSetID"]] ||
                    ![[currentPlan objectForKey:@"plannedEvidenceRequestIdentifier"] isEqual:[expected objectForKey:@"plannedEvidenceRequestIdentifier"]] ||
                    !PCPharosRequestMatchesIntent([currentPlan objectForKey:@"pharosParameters"],[expected objectForKey:@"pharosParameters"],PCIILIdentityArguments(layer,t)))
                    return PCIILDivergedFailure(io,@"INTENT_PLAN_RECOVERY_CONFLICT");
                return PCIILAdopt(io,currentPlan,currentPlanIdentifier);
            }
            if ([currentPlan objectForKey:@"expectedTargetIdentityID"]==nil &&
                ![[currentPlan objectForKey:@"mintedByTransaction"] isEqual:PCIILString(t->transaction_id)])
                return PCIILDivergedFailure(io,@"INTENT_PLAN_RECOVERY_CONFLICT");
            if (!PCIILPlanMatchesResolvedCall(currentPlan,PCIILDictionary([pre objectForKey:@"resolvedCall"]),snapshot))
                return PCIILDivergedFailure(io,@"INTENT_PLAN_RECOVERY_CONFLICT");
            return PCIILAdopt(io,currentPlan,currentPlanIdentifier);
        }
        return PC_TX_RECONCILE_NOT_COMMITTED;
    }
    case PC_ACQ_STEP_COMMIT_CHANNEL_REVIEW: {
        BOOL uncertain=NO;
        NSDictionary *retained;
        if (![[pre objectForKey:@"channelReview"] isEqual:@"SUPPLIED"] || [PCIILChannelReviewArguments(eff) objectForKey:@"publicWebKindRefusal"]!=nil) return PC_TX_RECONCILE_NOT_COMMITTED;
        retained=[manager intentLayerCurrentResolutionChannelReviewForGapIdentifier:[eff objectForKey:@"gap_id"] uncertain:&uncertain];
        if (uncertain) return PCIILDivergedFailure(io,@"INTENT_CHANNEL_REVIEW_OWNER_UNAVAILABLE");
        NSString *preReview=([pre objectForKey:@"preReviewIdentifier"]!=nil?[pre objectForKey:@"preReviewIdentifier"]:@"");
        NSString *retainedID=[retained objectForKey:@"reviewIdentifier"];
        if (![preReview isKindOfClass:[NSString class]]) return PCIILDivergedFailure(io,@"INTENT_CHANNEL_REVIEW_RECOVERY_CONFLICT");
        if (PCIILNonEmptyString(preReview)) {
            const char *bytes=[preReview UTF8String];
            if (bytes==NULL || ![preReview hasPrefix:@"RCR-"] || strlen(bytes)!=[preReview lengthOfBytesUsingEncoding:NSUTF8StringEncoding] || !pc_id_valid(bytes))
                return PCIILDivergedFailure(io,@"INTENT_CHANNEL_REVIEW_RECOVERY_CONFLICT");
        }
        if (PCIILNonEmptyString(preReview) && retained==nil) return PCIILDivergedFailure(io,@"INTENT_CHANNEL_REVIEW_OWNER_UNAVAILABLE");
        if ([retained isKindOfClass:[NSDictionary class]] && PCIILNonEmptyString(retainedID) && ![retainedID isEqualToString:preReview]) {
            if (![[retained objectForKey:@"ownerTransactionIdentifier"] isEqual:PCIILString(t->transaction_id)] ||
                !PCIILReviewMatchesIntent(retained,eff)) return PCIILDivergedFailure(io,@"INTENT_CHANNEL_REVIEW_RECOVERY_CONFLICT");
            return PCIILAdopt(io,retained,retainedID);
        }
        return PC_TX_RECONCILE_NOT_COMMITTED;
    }
    case PC_ACQ_STEP_COMMIT_REQUEST: {
        NSString *activeID=[snapshot objectForKey:@"activeEvidenceRequestIdentifier"];
        NSDictionary *activeRecord=[snapshot objectForKey:@"activeEvidenceRequest"];
        NSString *preRequest=([pre objectForKey:@"preRequestIdentifier"]!=nil?[pre objectForKey:@"preRequestIdentifier"]:@"");
        if (![snapshot isKindOfClass:[NSDictionary class]]) return PCIILDivergedFailure(io,@"INTENT_ACQUISITION_OWNER_UNAVAILABLE");
        if (PCIILNonEmptyString(activeID) && ![activeID isEqualToString:preRequest]) {
            if (!PCIILRequestMatchesIntent(activeRecord,PCIILIdentityArguments(layer,t),plan,PCIILArray([plan objectForKey:@"requestedPaths"])))
                return PCIILDivergedFailure(io,@"INTENT_REQUEST_RECOVERY_CONFLICT");
            return PCIILAdopt(io,activeRecord,activeID);
        }
        return PC_TX_RECONCILE_NOT_COMMITTED;
    }
    case PC_ACQ_STEP_PACKET_COMPILE: {
        if (strcmp(t->capability_name,PC_PHAROS_CAPABILITY)==0) {
            NSDictionary *recovered=[manager recoverPharosDraftForTransaction:PCIILString(t->transaction_id) request:PCIILRequestIdentifier(t) arguments:PCIILArguments(layer,t) externalEvidenceOwner:[layer externalEvidenceOwner]];
            if ([[recovered objectForKey:@"state"] isEqual:@"ADOPTED"]) return PCIILAdopt(io,[recovered objectForKey:@"packet"],nil);
            if ([[recovered objectForKey:@"state"] isEqual:@"NONE"]) return PC_TX_RECONCILE_NOT_COMMITTED;
            return PCIILDivergedFailure(io,@"INTENT_PACKET_OWNER_UNAVAILABLE");
        }
        BOOL uncertain=NO;
        NSDictionary *exhausted=[manager intentLayerRetainedExhaustionForRequestIdentifier:PCIILRequestIdentifier(t) uncertain:&uncertain];
        if (exhausted!=nil) {
            pc_tx_step_result routed=PCIILExternalKernelRefusal(layer,exhausted,t,step,io);
            NSArray *authorities=[exhausted objectForKey:@"capabilityExhaustionAuthorities"];
            if (!pc_id_copy(io->record_id,sizeof(io->record_id),[PCIILRequestIdentifier(t) UTF8String]))
                return PCIILDivergedFailure(io,@"INTENT_EXHAUSTION_REPLAY_RECORD_CAPACITY");
            for (NSDictionary *authority in authorities) {
                NSString *evidenceID=[authority objectForKey:@"evidenceIdentifier"];
                if (!pc_tx_step_io_add_extra_record(io,[evidenceID UTF8String]))
                    return PCIILDivergedFailure(io,@"INTENT_EXHAUSTION_REPLAY_RECORD_CAPACITY");
            }
            if (routed==PC_TX_STEP_REFUSE && io->disposition==PC_TX_REFUSE_CAPABILITY_ADMISSIBILITY && io->mutation==PC_MUT_NONE)
                return PC_TX_RECONCILE_REPLAY_COMMITTED_REFUSAL;
            return PCIILDivergedFailure(io,@"INTENT_EXHAUSTION_REPLAY_REFUSAL_INVALID");
        }
        if (uncertain) return PCIILDivergedFailure(io,@"INTENT_EXHAUSTION_AUTHORITY_UNAVAILABLE");
        NSDictionary *partial=[manager intentLayerPartialExhaustionEvidenceForRequestIdentifier:PCIILRequestIdentifier(t) transactionIdentifier:PCIILString(t->transaction_id)];
        if ([[partial objectForKey:@"state"] isEqual:@"TRANSACTION_BOUND_EVIDENCE_PRESENT"]) {
            NSArray *ids=PCIILArray([partial objectForKey:@"evidenceIdentifiers"]); NSDictionary *snapshot=[manager referenceResolutionSnapshot], *request=[snapshot objectForKey:@"activeEvidenceRequest"], *plan=PCIILBlob(t,PC_ACQ_STEP_COMMIT_PLAN);
            if ([ids count]==0U || [[partial objectForKey:@"expectedEvidenceCount"] unsignedIntegerValue]<[ids count] ||
                ![[snapshot objectForKey:@"activeEvidenceRequestIdentifier"] isEqual:PCIILRequestIdentifier(t)] || !PCIILRequestMatchesIntent(request,PCIILIdentityArguments(layer,t),plan,PCIILArray([plan objectForKey:@"requestedPaths"])))
                return PCIILDivergedFailure(io,@"INTENT_PARTIAL_EXHAUSTION_BINDING_UNAVAILABLE");
            for (NSUInteger i=0;i<[ids count];i++) {
                NSString *eid=[ids objectAtIndex:i];
                if (i==0U ? !pc_id_copy(io->record_id,sizeof(io->record_id),[eid UTF8String]) : !pc_tx_step_io_add_extra_record(io,[eid UTF8String]))
                    return PCIILDivergedFailure(io,@"INTENT_PARTIAL_EXHAUSTION_RECORD_CAPACITY");
            }
            io->mutation=PC_MUT_NONE;
            return PC_TX_RECONCILE_CONTINUE_ATTRIBUTED_EFFECT;
        }
        if ([manager intentLayerCanResumeReusedExhaustionForRequestIdentifier:PCIILRequestIdentifier(t) transactionIdentifier:PCIILString(t->transaction_id)]) {
            NSDictionary *snapshot=[manager referenceResolutionSnapshot], *request=[snapshot objectForKey:@"activeEvidenceRequest"], *plan=PCIILBlob(t,PC_ACQ_STEP_COMMIT_PLAN);
            if (![[snapshot objectForKey:@"activeEvidenceRequestIdentifier"] isEqual:PCIILRequestIdentifier(t)] || !PCIILRequestMatchesIntent(request,PCIILIdentityArguments(layer,t),plan,PCIILArray([plan objectForKey:@"requestedPaths"])))
                return PCIILDivergedFailure(io,@"INTENT_REUSED_EXHAUSTION_BINDING_UNAVAILABLE");
            io->mutation=PC_MUT_NONE;
            return PC_TX_RECONCILE_CONTINUE_PREPARED_REUSE;
        }
        NSDictionary *retained=[manager intentLayerPendingAcquisitionPacketForRequestIdentifier:PCIILRequestIdentifier(t) uncertain:&uncertain];
        if (uncertain) return PCIILDivergedFailure(io,@"INTENT_PACKET_OWNER_UNAVAILABLE");
        if ([retained isKindOfClass:[NSDictionary class]]) {
            retained=[manager confirmIntentLayerPendingAcquisitionPacketForRequestIdentifier:PCIILRequestIdentifier(t) uncertain:&uncertain];
            if (uncertain || retained==nil) return PCIILDivergedFailure(io,@"INTENT_PACKET_OWNER_UNAVAILABLE");
            return PCIILAdopt(io,retained,nil);
        }
        return PC_TX_RECONCILE_NOT_COMMITTED;
    }
    default:
        /* DERIVE_NEED, LOCAL_DISCOVER and PREFLIGHT are read-only; PACKET_REVIEW is replayed by the kernel (a review
         * already committed returns its recorded result); FINALISE registers a dependency only */
        return PC_TX_RECONCILE_NOT_COMMITTED;
    }
}

/* Current replay is governed by the exact request and its owner's current or
 * closed authority. No retired local-material record participates. */
static int PCIILExternalIdempotent(void *user, const pc_tx_txn *t)
{
    PCInvestigationIntentLayer *layer=(PCInvestigationIntentLayer *)user;
    const pc_tx_capability *cap=(t!=NULL ? pc_tx_find_capability(PCIILEngine(layer),t->capability_name) : NULL);
    BOOL complete=YES;
    if (t==NULL || cap==NULL || cap->steps!=pc_acq_steps || cap->step_count!=PC_ACQ_STEP_COUNT ||
        (strcmp(t->capability_name,PC_ACQ_CAPABILITY)!=0 && strcmp(t->capability_name,PC_PHAROS_CAPABILITY)!=0)) return -1;
    BOOL hasRequest=(t->steps[PC_ACQ_STEP_COMMIT_REQUEST].record_id[0]!='\0');
    if (!hasRequest) return -1;
    NSDictionary *authority=[[layer manager] intentLayerRequestReplayAuthorityForIdentifier:[NSString stringWithUTF8String:t->steps[PC_ACQ_STEP_COMMIT_REQUEST].record_id]];
    if (![[authority objectForKey:@"state"] isEqual:@"CURRENT"] && ![[authority objectForKey:@"state"] isEqual:@"CLOSED"]) return -1;
    NSDictionary *request=[authority objectForKey:@"record"], *plan=PCIILBlob(t,PC_ACQ_STEP_COMMIT_PLAN);
    if (!PCIILRequestMatchesIntent(request,PCIILIdentityArguments(layer,t),plan,PCIILArray([plan objectForKey:@"requestedPaths"]))) return -1;
    for (int i=0;i<cap->step_count;i++) if (t->steps[i].state!=PC_TX_STEP_APPLIED) { complete=NO; break; }
    /* Terminal settlement is deliberately separate from replay currency. A
     * completed REVISE is CLOSED and must still return 0 on later APPLIED
     * replay. The all-applied OPEN branch cannot fall through to CURRENT when
     * its exact retained packet/review proof fails. */
    if (t->rev5_recovered && t->state==PC_TX_TXN_OPEN && complete) {
        NSDictionary *committed=PCIILBlob(t,PC_ACQ_STEP_COMMIT_REQUEST), *final=PCIILBlob(t,PC_ACQ_STEP_FINALISE);
        NSDictionary *arguments=PCIILArguments(layer,t), *review=PCIILDictionary([arguments objectForKey:@"packet_review"]);
        NSString *requestID=PCIILString(t->steps[PC_ACQ_STEP_COMMIT_REQUEST].record_id);
        BOOL hostIssued=!PCIILPacketDecisionIsModels(t,arguments);
        if (!hostIssued && ![PCIILBlob(t,PC_ACQ_STEP_PACKET_DECISION) isEqual:review]) return -1;
        if (t->wait_dependency_active || t->steps[PC_ACQ_STEP_FINALISE].record_id[0]!='\0' ||
            ![[committed objectForKey:@"requestIdentifier"] isEqual:requestID] ||
            !PCIILRequestMatchesIntent(committed,PCIILIdentityArguments(layer,t),plan,PCIILArray([plan objectForKey:@"requestedPaths"])) ||
            ![[layer manager] scientificStoreWriteFenceHolds]) return -1;
        if ([[PCIILBlob(t,PC_ACQ_STEP_PACKET_REVIEW) objectForKey:@"disposition"] isEqual:@"REVISE"]) {
            if (hostIssued || ![final isEqual:[NSDictionary dictionaryWithObject:@"NOT_REQUIRED" forKey:@"disposition"]]) return -1;
        } else {
            id map=[committed objectForKey:@"acquisitionDestinations"];
            if (!PCIILValidDestinationMap(map)) map=[[layer manager] destinationMapForRequestIdentifier:requestID];
            if (!PCIILValidDestinationMap(map)) map=nil;
            NSDictionary *expected=[NSDictionary dictionaryWithObjectsAndKeys:requestID,@"requestIdentifier",@"",@"needId",
                (map!=nil?@"AVAILABLE":@"UNAVAILABLE"),@"destinationMapAvailability",
                PCIILReviewAdvisories(t,PCIILArray([PCIILBlob(t,PC_ACQ_STEP_PREFLIGHT) objectForKey:@"advisories"])),@"advisories",nil];
            NSMutableDictionary *bound=[NSMutableDictionary dictionaryWithDictionary:expected];
            if (map!=nil) [bound setObject:map forKey:@"destinationMap"];
            if (![final isEqual:bound]) return -1;
        }
        if (![[layer manager] receiptCompletedAcquisitionTransaction:t modelReview:review hostIssued:hostIssued] ||
            ![authority isEqual:[[layer manager] intentLayerRequestReplayAuthorityForIdentifier:requestID]] ||
            ![[layer manager] scientificStoreWriteFenceHolds]) return -1;
        return 1;
    }
    return ([[authority objectForKey:@"state"] isEqual:@"CURRENT"] ? 1 : 0);
}

static int PCIILExternalStillCurrent(void *user, const pc_tx_txn *t)
{
    PCInvestigationIntentLayer *layer=(PCInvestigationIntentLayer *)user;
    if (t->steps[PC_ACQ_STEP_COMMIT_REQUEST].record_id[0]!='\0') {
        NSDictionary *authority=[[layer manager] intentLayerRequestReplayAuthorityForIdentifier:[NSString stringWithUTF8String:t->steps[PC_ACQ_STEP_COMMIT_REQUEST].record_id]];
        if ([[authority objectForKey:@"state"] isEqual:@"CURRENT"] || [[authority objectForKey:@"state"] isEqual:@"CLOSED"]) {
            NSDictionary *plan=PCIILBlob(t,PC_ACQ_STEP_COMMIT_PLAN);
            if (!PCIILRequestMatchesIntent([authority objectForKey:@"record"],PCIILIdentityArguments(layer,t),plan,PCIILArray([plan objectForKey:@"requestedPaths"]))) return -1;
            return ([[authority objectForKey:@"state"] isEqual:@"CURRENT"] ? 1 : 0);
        }
        return -1;
    }
    if (PCIILStepApplied(t,PC_ACQ_STEP_LOCAL_DISCOVER) &&
        [[PCIILBlob(t,PC_ACQ_STEP_LOCAL_DISCOVER) objectForKey:@"admission"] isEqual:@"STATED_NEED"]) {
        if (t->rev5_recovered && PCIILStepApplied(t,PC_ACQ_STEP_PREFLIGHT) &&
            t->steps[PC_ACQ_STEP_COMMIT_REQUEST].record_id[0]=='\0') return 0;
        return 1;
    }
    /* Before the no-effect local phase, no owner fact makes this open
     * transaction moot. A boundary without the current admission marker is
     * still unknown rather than adopted from a retired store. */
    return (PCIILStepApplied(t,PC_ACQ_STEP_LOCAL_BOUNDARY) ? -1 : 1);
}

/* RC585 acqplan: a composed result with its advisories shown at the top level.  Unchanged (the same object) when there are none, so a
 * result without an advisory is exactly what it was. */
static NSDictionary *PCIILComposedWithAdvisories(NSDictionary *composed, NSArray *advisories)
{
    NSMutableDictionary *shown=nil;
    if (![composed isKindOfClass:[NSDictionary class]] || ![advisories isKindOfClass:[NSArray class]] || [advisories count]==0U) return composed;
    shown=[NSMutableDictionary dictionaryWithDictionary:composed];
    [shown setObject:advisories forKey:@"advisories"];
    return shown;
}

static char *PCIILExternalCompose(void *user, const pc_tx_txn *t)
{
    PCInvestigationIntentLayer *layer=(PCInvestigationIntentLayer *)user;
    if ([[PCIILBlob(t,PC_ACQ_STEP_PACKET_REVIEW) objectForKey:@"disposition"] isEqual:@"REVISE"]) {
        NSDictionary *review=PCIILBlob(t,PC_ACQ_STEP_PACKET_REVIEW);
        NSDictionary *retained=[[layer manager] intentLayerCompiledAcquisitionReviewForIdentifier:[review objectForKey:@"reviewIdentifier"]];
        NSString *requestID=PCIILRequestIdentifier(t);
        NSMutableDictionary *result=[NSMutableDictionary dictionaryWithObjectsAndKeys:@"PACKET_REVISED",@"disposition",review,@"review",
            @"The draft was rejected and its evidence request closed. To acquire evidence, call binary_lab_request_external_evidence with the specification you now want.",@"next_action",nil];
        if (PCIILNonEmptyString(requestID) && [requestID isEqual:[retained objectForKey:@"evidenceRequestIdentifier"]])
            [result setObject:requestID forKey:@"request_identifier"];
        return [PCTransactionAdapter newBlobForValue:result];
    }
    {
        /* DESIGN-02: the committed channel-review blob is empty when the OPTIONAL review was omitted or was malformed
         * (the malformed one is skipped at COMMIT_CHANNEL_REVIEW, never recorded).  Surface the preflight status
         * (NONE | SUPPLIED | NOT_RECORDED_MALFORMED) alongside it so the acceptance path cannot read as a silently
         * recorded review (G5 INTEGRATION R5). */
        NSString *channelReviewStatus=(PCIILLegacyIncompatibleReview(t)?@"NONE":[PCIILBlob(t,PC_ACQ_STEP_PREFLIGHT) objectForKey:@"channelReview"]);
        NSString *requestID=PCIILRequestIdentifier(t);
        BOOL bound=PCIILNonEmptyString(requestID) && (t->steps[PC_ACQ_STEP_COMMIT_REQUEST].record_id[0]=='\0' || [requestID isEqual:PCIILString(t->steps[PC_ACQ_STEP_COMMIT_REQUEST].record_id)]);
        id destinationMap=(bound ? [PCIILBlob(t,PC_ACQ_STEP_COMMIT_REQUEST) objectForKey:@"acquisitionDestinations"] : nil);
        if (!PCIILValidDestinationMap(destinationMap)) destinationMap=(bound && [requestID isEqual:[PCIILBlob(t,PC_ACQ_STEP_FINALISE) objectForKey:@"requestIdentifier"]] && [[PCIILBlob(t,PC_ACQ_STEP_FINALISE) objectForKey:@"destinationMapAvailability"] isEqual:@"AVAILABLE"] ? [PCIILBlob(t,PC_ACQ_STEP_FINALISE) objectForKey:@"destinationMap"] : nil);
        if (!PCIILValidDestinationMap(destinationMap)) destinationMap=nil;
        /* RC585 acqplan: the admission advisories (information, never conditions) were only inside evidenceRequest.admission_advisories,
         * one field among many in a large result; the finalise step already carries them, so they are also shown at the top level. */
        NSMutableDictionary *composed=[NSMutableDictionary dictionaryWithObjectsAndKeys:@"DEPENDS_ON_EXTERNAL_EVIDENCE",@"disposition",
            (PCIILRequestIdentifier(t)!=nil?PCIILRequestIdentifier(t):@""),@"request_identifier",
            @"",@"evidence_need_id",PCBinaryLabCurrentAcquisitionPlanPresentation(PCIILBlob(t,PC_ACQ_STEP_COMMIT_PLAN)),@"plan",(PCIILLegacyIncompatibleReview(t)?[NSDictionary dictionary]:PCIILBlob(t,PC_ACQ_STEP_COMMIT_CHANNEL_REVIEW)),@"channelReview",
            (PCIILNonEmptyString(channelReviewStatus)?channelReviewStatus:@"NONE"),@"channelReviewStatus",
            PCBinaryLabCurrentEvidenceRequestPresentation(PCIILBlob(t,PC_ACQ_STEP_COMMIT_REQUEST)),@"evidenceRequest",PCIILBlob(t,PC_ACQ_STEP_PACKET_REVIEW),@"acquisitionPacket",
            PCIILArray([PCIILBlob(t,PC_ACQ_STEP_PREFLIGHT) objectForKey:@"hostNormalizations"]),@"host_normalizations",nil];
        if (strcmp(t->capability_name,PC_PHAROS_CAPABILITY)==0) {
            /* The exact selector array remains in the journal and retained
             * owner records. Do not repeat it twice in the model envelope. */
            for (NSString *key in [NSArray arrayWithObjects:@"plan",@"evidenceRequest",nil]) {
                NSMutableDictionary *shown=[NSMutableDictionary dictionaryWithDictionary:PCIILDictionary([composed objectForKey:key])];
                NSDictionary *parameters=PCIILDictionary([shown objectForKey:@"pharosParameters"]);
                if ([parameters objectForKey:@"source_evidence_id"]!=nil) [shown setObject:[parameters objectForKey:@"source_evidence_id"] forKey:@"source_evidence_id"];
                if ([[parameters objectForKey:@"functions"] isKindOfClass:[NSArray class]]) [shown setObject:[NSNumber numberWithUnsignedInteger:[[parameters objectForKey:@"functions"] count]] forKey:@"function_count"];
                [shown removeObjectForKey:@"pharosParameters"]; [composed setObject:shown forKey:key];
            }
        }
        /* The applied step carries the actual compiler list.  A reconstructed
         * pending packet has no such witness; retain item facts but do not infer it. */
        NSArray *compilerNormalizations=PCIILPacketCompilerNormalizations(t,PCIILBlob(t,PC_ACQ_STEP_PACKET_REVIEW));
        BOOL compilerAvailable=(compilerNormalizations!=nil);
        NSMutableArray *normalizations=[NSMutableArray arrayWithArray:PCIILArray([composed objectForKey:@"host_normalizations"])];
        if (compilerAvailable) for (NSDictionary *entry in compilerNormalizations) {
            BOOL found=NO; NSString *code=[entry objectForKey:@"code"], *contract=[entry objectForKey:@"contract_id"];
            for (NSUInteger i=0U;i<[normalizations count];i++) {
                id existing=[normalizations objectAtIndex:i];
                if ([existing isKindOfClass:[NSDictionary class]] &&
                    ((contract!=nil && [[existing objectForKey:@"code"] isEqual:code] && [[existing objectForKey:@"contract_id"] isEqual:contract]) ||
                     (contract==nil && [existing isEqual:entry]))) {
                    NSMutableDictionary *merged=[NSMutableDictionary dictionaryWithDictionary:existing]; [merged addEntriesFromDictionary:entry];
                    [normalizations replaceObjectAtIndex:i withObject:merged]; found=YES; break;
                }
            }
            if (!found) [normalizations addObject:entry];
        }
        [composed setObject:normalizations forKey:@"host_normalizations"];
        [composed setObject:(compilerAvailable?@"AVAILABLE":@"UNAVAILABLE") forKey:@"compiler_normalizations_availability"];
        if (!compilerAvailable) [composed setObject:@"Compiler normalisations not available after recovery or for this historical result; the packet remains authoritative." forKey:@"compiler_normalizations_note"];
        [composed setObject:(destinationMap!=nil?@"AVAILABLE":@"UNAVAILABLE") forKey:@"destinationMapAvailability"];
        if (destinationMap!=nil) [composed setObject:destinationMap forKey:@"destinationMap"];
        return [PCTransactionAdapter newBlobForValue:PCIILComposedWithAdvisories(composed,
            PCIILReviewAdvisories(t,PCIILArray([PCIILBlob(t,PC_ACQ_STEP_FINALISE) objectForKey:@"advisories"])))];
    }
}

/* ---------------- identity pre-binding (C03 §5.4; the layer-level half of the identity protocol) ---------------- */

/* A bound answer binds from the decision context whatever its prose (E23c): a call that answers an outstanding decision of
 * exactly one open transaction on the same gap and target is that transaction's, and carries its statement.
 * Where several decisions could be answered Pantheon does not guess and the call proceeds as fresh. */
static NSDictionary *PCIILBindExternalArguments(PCInvestigationIntentLayer *layer, NSDictionary *arguments)
{
    pc_tx_engine *engine=PCIILEngine(layer);
    NSMutableDictionary *bound;
    NSString *gap, *fact, *target;
    pc_acq_open_decision *open;
    unsigned supplied=0U;
    int n=0, ambiguous=0, i, s;
    const char *bt;
    if (![arguments isKindOfClass:[NSDictionary class]] || engine==NULL) return arguments;
    /* REQUEST asks to see a draft; it does not answer a packet review.
       Other supplied decision fields can still answer their own pending step. */
    NSString *reviewDisposition=[PCIILTrimmedString([PCIILDictionary([arguments objectForKey:@"packet_review"]) objectForKey:@"disposition"]) uppercaseString];
    BOOL reviewAnswered=([reviewDisposition isEqualToString:@"ACCEPT"] || [reviewDisposition isEqualToString:@"REVISE"]);
    gap=[arguments objectForKey:@"gap_id"];
    fact=[arguments objectForKey:@"missing_fact"];
    if (!PCIILNonEmptyString(gap) || !PCIILNonEmptyString(fact) || ![[arguments objectForKey:@"target"] isKindOfClass:[NSDictionary class]]) return arguments;
    target=[PCTransactionAdapter canonicalStringForValue:[arguments objectForKey:@"target"]];
    if ([arguments objectForKey:@"identity_choice"]!=nil) supplied|=PC_ACQ_DF_IDENTITY_CHOICE;
    if ([arguments objectForKey:@"inspection_choices"]!=nil) supplied|=PC_ACQ_DF_INSPECTION_CHOICES;
    if ([arguments objectForKey:@"local_assessments"]!=nil) supplied|=PC_ACQ_DF_LOCAL_ASSESSMENTS;
    if ([arguments objectForKey:@"acquisition"]!=nil) supplied|=PC_ACQ_DF_ACQUISITION;
    if (reviewAnswered) supplied|=PC_ACQ_DF_PACKET_REVIEW;
    open=(pc_acq_open_decision *)calloc((size_t)PC_TX_MAX_TXNS,sizeof(pc_acq_open_decision));
    if (open==NULL) return arguments;
    for (i=0;i<pc_tx_transaction_count(engine) && n<PC_TX_MAX_TXNS;i++) {
        const pc_tx_txn *x=pc_tx_transaction_at(engine,i);
        unsigned outstanding=0U;
        if (x==NULL || x->state!=PC_TX_TXN_OPEN || !pc_acq_is_family_capability(x->capability_name)) continue;
        for (s=0;s<PC_ACQ_STEP_COUNT;s++) {
            pc_tx_decision scratch;
            if (pc_acq_steps[s].owner!=PC_TX_OWNER_MODEL_DECISION || x->steps[s].state==PC_TX_STEP_APPLIED) continue;
            memset(&scratch,0,sizeof(scratch));
            if (!PCIILExternalDecisionNeeded(layer,x,s,&scratch)) continue;
            outstanding=(s==PC_ACQ_STEP_NEED_IDENTITY ? PC_ACQ_DF_IDENTITY_CHOICE : s==PC_ACQ_STEP_INSPECTION_CHOICE ? PC_ACQ_DF_INSPECTION_CHOICES :
                s==PC_ACQ_STEP_LOCAL_ASSESS ? PC_ACQ_DF_LOCAL_ASSESSMENTS : s==PC_ACQ_STEP_ACQUISITION_DECISION ? PC_ACQ_DF_ACQUISITION : PC_ACQ_DF_PACKET_REVIEW);
            break;
        }
        if (outstanding==0U || PCIILTV(x,"gap_id")==NULL || PCIILTV(x,"target")==NULL || PCIILTV(x,"missing_fact")==NULL) continue;
        open[n].transaction_id=x->transaction_id; open[n].gap_id=PCIILTV(x,"gap_id"); open[n].target=PCIILTV(x,"target");
        open[n].missing_fact=PCIILTV(x,"missing_fact"); open[n].outstanding_decision_fields=outstanding;
        n++;
    }
    bound=nil;
    bt=pc_acq_bind_decision(open,n,[gap UTF8String],[target UTF8String],[fact UTF8String],supplied,&ambiguous);
    if (bt!=NULL) {
        const pc_tx_txn *x=pc_tx_find_transaction(engine,bt);
        if (x!=NULL && PCIILTV(x,"missing_fact")!=NULL && strcmp(PCIILTV(x,"missing_fact"),[fact UTF8String])!=0) {
            bound=[NSMutableDictionary dictionaryWithDictionary:arguments];
            [bound setObject:PCIILString(PCIILTV(x,"missing_fact")) forKey:@"missing_fact"];
        }
    }
    free(open);
    return (bound!=nil ? bound : arguments);
}

/* ================================================================== */
/* C14-02: Binary Lab durable single-step mutations                    */
/*                                                                     */
/* Identity, idempotence and reconciliation are Binary Lab's owner     */
/* semantics: the owner fingerprint of the mutated state (journaled    */
/* in OWNER_PRESTATE before the effect) and the owner's commit receipt */
/* (written by the owner inside the commit scope).  Nothing here       */
/* guesses: an interrupted commit the owner cannot attribute is        */
/* DIVERGED (HOST_INCONSISTENCY), never re-applied.                    */
/* ================================================================== */

static const PCBinaryLabMutationSemanticsRow *PCIILOwnerMutationRow(const pc_tx_txn *t)
{
    return (t!=NULL ? PCBinaryLabMutationSemanticsLookup(t->capability_name) : NULL);
}

/* Every further owner record is disclosed; allocation failure is a host
 * inconsistency, never a silently truncated commit. */
static BOOL PCIILOwnerMutationRecords(NSArray *records, pc_tx_step_io *io)
{
    NSUInteger i;
    for (i=1; i<[records count]; i++) {
        id record=[records objectAtIndex:i];
        if (!PCIILNonEmptyString(record) || !pc_tx_step_io_add_extra_record(io,[record UTF8String])) return NO;
    }
    return YES;
}

static NSArray *PCIILHypothesisCreationArray(id value)
{
    if (value==nil) return [NSArray array];
    if (![value isKindOfClass:[NSArray class]]) return nil;
    NSMutableArray *unique=[NSMutableArray array];
    for (id item in value) {
        if (!PCIILNonEmptyString(item)) return nil;
        if (![unique containsObject:item]) [unique addObject:item];
    }
    return unique;
}

static BOOL PCIILCreatedHypothesisMatches(NSDictionary *record, NSDictionary *arguments)
{
    if (![record isKindOfClass:[NSDictionary class]] || ![arguments isKindOfClass:[NSDictionary class]]) return NO;
    NSArray *keys=[NSArray arrayWithObjects:@"predictions",@"falsifiers",@"open_questions",@"evidence_refs",@"origin_evidence_refs",nil];
    NSArray *fields=[NSArray arrayWithObjects:@"predictions",@"falsifiers",@"openQuestions",@"evidenceReferences",@"originEvidenceReferences",nil];
    for (NSUInteger i=0;i<[keys count];i++) {
        NSArray *values=PCIILHypothesisCreationArray([arguments objectForKey:[keys objectAtIndex:i]]);
        if (values==nil || ![values isEqual:[record objectForKey:[fields objectAtIndex:i]]]) return NO;
    }
    NSString *maturity=[arguments objectForKey:@"maturity"];
    return ([maturity isKindOfClass:[NSString class]] && [[maturity uppercaseString] isEqual:[record objectForKey:@"maturity"]] &&
        [[record objectForKey:@"claim"] isEqual:[arguments objectForKey:@"claim"]] &&
        [[record objectForKey:@"reason"] isEqual:[arguments objectForKey:@"reason"]] &&
        [[record objectForKey:@"frameworkIdentifier"] isEqual:([arguments objectForKey:@"framework_id"]?:@"")] &&
        [[record objectForKey:@"assessment"] isEqual:([arguments objectForKey:@"assessment"]?:@"")]);
}

/* Keep owner values unchanged except dates, whose receipt representation is
 * produced by PCJSON.  The existing C02 argument serializer is not changed. */
static id PCIILOwnerResultDates(id value, BOOL *ok)
{
    if ([value isKindOfClass:[NSDate class]]) {
        NSString *json=[PCJSON stringify:[NSDictionary dictionaryWithObject:value forKey:@"date"]];
        id parsed=(json!=nil ? [PCJSON parseJSONString:json error:NULL] : nil);
        id date=([parsed isKindOfClass:[NSDictionary class]] ? [parsed objectForKey:@"date"] : nil);
        if (![date isKindOfClass:[NSString class]]) { *ok=NO; return nil; }
        return date;
    }
    if ([value isKindOfClass:[NSArray class]]) {
        NSMutableArray *copy=[NSMutableArray arrayWithCapacity:[value count]];
        for (id item in value) { id normalized=PCIILOwnerResultDates(item,ok); if (!*ok || normalized==nil) return nil; [copy addObject:normalized]; }
        return copy;
    }
    if ([value isKindOfClass:[NSDictionary class]]) {
        NSMutableDictionary *copy=[NSMutableDictionary dictionaryWithCapacity:[value count]];
        for (id key in value) { id normalized=PCIILOwnerResultDates([value objectForKey:key],ok); if (!*ok || normalized==nil) return nil; [copy setObject:normalized forKey:key]; }
        return copy;
    }
    return value;
}

static BOOL PCIILExactBoolean(id value, BOOL expected)
{
    return ([value isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)value)==CFBooleanGetTypeID() &&
            [value boolValue]==expected);
}

static BOOL PCIILCompletedScopeHasNoEffects(id scope)
{
    if (![scope isKindOfClass:[NSDictionary class]] || !PCIILExactBoolean([scope objectForKey:@"committed"],NO) ||
        ![[scope objectForKey:@"record_ids"] isKindOfClass:[NSArray class]] || [[scope objectForKey:@"record_ids"] count]!=0U ||
        [scope objectForKey:@"authority_read_failure"]!=nil) return NO;
    for (NSString *key in [NSArray arrayWithObjects:@"owner_receipt_failed",@"scope_unbalanced",nil])
        if ([scope objectForKey:key]!=nil && !PCIILExactBoolean([scope objectForKey:key],NO)) return NO;
    return YES;
}

/* Only this owner currently publishes a complete durable rollback witness.
 * Older/prose-only rollback declarations retain their existing recovery path. */
static BOOL PCIILCompletedImportRollbackProof(NSDictionary *owner, NSString *capability)
{
    NSDictionary *proof=[owner objectForKey:@"rollback_proof"];
    if (![capability isEqual:@"binary_lab_import_external"] || ![[owner objectForKey:@"emitter"] isEqual:@"EXTERNAL_EVIDENCE"] ||
        ![proof isKindOfClass:[NSDictionary class]] ||
        ![[proof objectForKey:@"kind"] isEqual:@"EXTERNAL_IMPORT_CONTAINER_REMOVED_V1"] ||
        ![[proof objectForKey:@"lstat_after_remove"] isEqual:@"ENOENT"]) return NO;
    for (NSString *key in [NSArray arrayWithObjects:@"parent_preexisting",@"identity_matched",@"removed",@"parent_synced",nil])
        if (!PCIILExactBoolean([proof objectForKey:key],YES)) return NO;
    NSString *container=[proof objectForKey:@"container"], *parent=[proof objectForKey:@"parent"], *identifier=[proof objectForKey:@"container_id"];
    if (!PCIILNonEmptyString(container) || ![container isAbsolutePath] || ![container isEqual:[container stringByStandardizingPath]] ||
        !PCIILNonEmptyString(parent) || ![parent isAbsolutePath] || ![parent isEqual:[parent stringByStandardizingPath]] ||
        !PCIILNonEmptyString(identifier) || ![identifier hasPrefix:@"IMPORT-"] || !pc_id_valid([identifier UTF8String]) ||
        ![[container stringByDeletingLastPathComponent] isEqual:parent] || ![[container lastPathComponent] isEqual:identifier]) return NO;
    id nestedProof=[PCIILDictionary([owner objectForKey:@"host_facts"]) objectForKey:@"rollback_proof"];
    if (nestedProof!=nil && ![nestedProof isEqual:proof]) return NO;
    return [[owner objectForKey:@"mutation_records"] isEqual:[NSArray arrayWithObjects:container,identifier,nil]];
}

/* Shared live/recovery proof. All state comparisons are facts captured by the
 * original attempt. Reading historical completion must not touch today's owner
 * store, resolve today's aliases, or ask the owner to run again. */
static NSDictionary *PCIILCompletedOwnerRefusalOutcome(PCInvestigationIntentLayer *layer, const pc_tx_txn *t, int *status)
{
    const PCBinaryLabMutationSemanticsRow *row=PCIILOwnerMutationRow(t);
    BOOL uncertain=NO, flagsValid=YES;
    if (status!=NULL) *status=0;
    if (row==NULL || t->steps[PCBLM_STEP_OWNER_PRESTATE].state!=PC_TX_STEP_APPLIED ||
        t->steps[PCBLM_STEP_OWNER_PRESTATE].record_id[0]!='\0' || t->steps[PCBLM_STEP_OWNER_COMMIT].record_id[0]!='\0' ||
        (t->state!=PC_TX_TXN_OPEN && t->state!=PC_TX_TXN_SUPERSEDED) ||
        (t->steps[PCBLM_STEP_OWNER_COMMIT].state!=PC_TX_STEP_ARMED &&
         t->steps[PCBLM_STEP_OWNER_COMMIT].state!=PC_TX_STEP_REFUSED && t->steps[PCBLM_STEP_OWNER_COMMIT].state!=PC_TX_STEP_PENDING)) return nil;
    NSDictionary *pre=[PCTransactionAdapter resultOfTransaction:t step:PCBLM_STEP_OWNER_PRESTATE];
    NSDictionary *origin=[pre objectForKey:@"originCallContext"];
    /* No upgrade invents an original call identity or a closed operation scope. */
    if (![origin isKindOfClass:[NSDictionary class]] || [pre objectForKey:@"resolved_arguments_json"]==nil) return nil;
    if (status!=NULL) *status=-1;
    if (![[layer manager] scientificStoreWriteFenceHolds]) return nil;
    NSString *transaction=[NSString stringWithUTF8String:t->transaction_id], *capability=[NSString stringWithUTF8String:t->capability_name];
    NSDictionary *receipt=[[layer manager] ownerMutationReceiptForTransaction:transaction uncertain:&uncertain];
    if (receipt==nil) { if (!uncertain && status!=NULL) *status=0; return nil; }
    if (![[receipt objectForKey:@"transaction"] isEqual:transaction] || ![[receipt objectForKey:@"capability"] isEqual:capability]) return nil;
    id raw=[receipt objectForKey:@"owner_result_json"];
    NSDictionary *owner=([raw isKindOfClass:[NSString class]] ? [PCJSON parseJSONString:raw error:NULL] : nil);
    if (![owner isKindOfClass:[NSDictionary class]]) return nil;
    if (PCIILExactBoolean([owner objectForKey:@"ok"],YES)) { if (status!=NULL) *status=0; return nil; }
    if (!PCIILExactBoolean([owner objectForKey:@"ok"],NO)) return nil;
    int mutation=PCRefusalMutationOf(owner), disposition=PCRefusalDispositionOf(owner);
    if (!PCRefusalDeclarationIsComplete(owner,NULL) || PCRefusalProvenanceOf(owner)==PC_PROV_HOST ||
        (disposition!=PC_DISP_SCIENTIFIC && disposition!=PC_DISP_CAPABILITY_ADMISSIBILITY && disposition!=PC_DISP_TASK_REQUIREMENT && disposition!=PC_DISP_MODEL_OBLIGATION) ||
        (mutation!=PC_MUT_NONE && mutation!=PC_MUT_ROLLED_BACK) || PCRefusalHasPartialCommitFlags(owner,&flagsValid) || !flagsValid) {
        if (status!=NULL) *status=0; return nil;
    }
    if (mutation==PC_MUT_ROLLED_BACK && !PCIILCompletedImportRollbackProof(owner,capability)) { if (status!=NULL) *status=0; return nil; }
    id scope=[receipt objectForKey:@"operation_scope"], deps=[owner objectForKey:@"dependencies"];
    if (scope==nil) { if (status!=NULL) *status=0; return nil; }
    if (!PCIILCompletedScopeHasNoEffects(scope) || !PCIILCompletedScopeHasNoEffects(receipt) ||
        (deps!=nil && (![deps isKindOfClass:[NSArray class]] || [deps count]!=0U))) return nil;
    id turn=[origin objectForKey:@"turn"];
    NSString *original=[origin objectForKey:@"origin_arguments_json"], *digest=[origin objectForKey:@"origin_arguments_sha256"];
    NSString *resolved=[PCTransactionAdapter canonicalStringForValue:PCIILArguments(layer,t)];
    if (!PCIILNonEmptyString([origin objectForKey:@"call_id"]) || ![turn isKindOfClass:[NSNumber class]] ||
        CFGetTypeID((CFTypeRef)turn)==CFBooleanGetTypeID() || CFNumberIsFloatType((CFNumberRef)turn) ||
        [turn unsignedLongLongValue]==0ULL || [turn unsignedLongLongValue]>(unsigned long long)UINT_MAX ||
        ![original isKindOfClass:[NSString class]] || ![[PCJSON parseJSONString:original error:NULL] isKindOfClass:[NSDictionary class]] ||
        ![digest isKindOfClass:[NSString class]] || [digest length]!=64U ||
        [digest rangeOfCharacterFromSet:[[NSCharacterSet characterSetWithCharactersInString:@"0123456789abcdef"] invertedSet]].location!=NSNotFound ||
        ![[receipt objectForKey:@"origin_call_id"] isEqual:[origin objectForKey:@"call_id"]] ||
        ![[receipt objectForKey:@"origin_turn"] isEqual:turn] || ![[receipt objectForKey:@"origin_arguments_json"] isEqual:original] ||
        ![[receipt objectForKey:@"origin_arguments_sha256"] isEqual:digest] ||
        resolved==nil || ![[pre objectForKey:@"resolved_arguments_json"] isEqual:resolved] ||
        ![[pre objectForKey:@"prestate"] isKindOfClass:[NSString class]] || ![[pre objectForKey:@"prestate"] isEqual:[receipt objectForKey:@"post_fingerprint"]]) return nil;
    NSDictionary *journal=[scope objectForKey:@"mutation_journal"];
    if (![journal isKindOfClass:[NSDictionary class]]) return nil;
    unsigned long seq, closed, aborted, overflow, unwound, unlabelled;
    if (!PCRefusalJournalUnsigned([journal objectForKey:@"seq"],&seq) || seq==0UL ||
        !PCRefusalJournalUnsigned([journal objectForKey:@"closed"],&closed) || closed!=1UL ||
        !PCRefusalJournalUnsigned([journal objectForKey:@"aborted"],&aborted) || aborted!=0UL ||
        !PCRefusalJournalUnsigned([journal objectForKey:@"overflow"],&overflow) || overflow!=0UL ||
        !PCRefusalJournalUnsigned([journal objectForKey:@"levels_unwound"],&unwound) || unwound!=0UL ||
        !PCRefusalJournalUnsigned([journal objectForKey:@"syncs_unlabelled_owner"],&unlabelled) || unlabelled!=0UL) return nil;
    NSMutableDictionary *full=[NSMutableDictionary dictionaryWithDictionary:owner];
    id own=[owner objectForKey:@"scientific_commit"];
    if (own!=nil) {
        if (!PCIILCompletedScopeHasNoEffects(own) ||
            ([own objectForKey:@"mutation_journal"]!=nil && ![[own objectForKey:@"mutation_journal"] isEqual:journal])) return nil;
        NSMutableDictionary *merged=[NSMutableDictionary dictionaryWithDictionary:own];
        [merged setObject:journal forKey:@"mutation_journal"];
        [full setObject:merged forKey:@"scientific_commit"];
    } else [full setObject:scope forKey:@"scientific_commit"];
    if (PCTXMutationContradicted(full,journal,YES,NULL) || ![[layer manager] scientificStoreWriteFenceHolds]) return nil;
    if (status!=NULL) *status=1;
    return full;
}

static int PCIILOwnerMutationCompletedRefusal(void *user, const pc_tx_txn *t, int step, pc_tx_step_io *io)
{
    PCInvestigationIntentLayer *layer=(PCInvestigationIntentLayer *)user;
    int status=0;
    if (step!=PCBLM_STEP_OWNER_COMMIT) return 0;
    NSDictionary *owner=PCIILCompletedOwnerRefusalOutcome(layer,t,&status);
    if (owner==nil) return status;
    if (t->state==PC_TX_TXN_OPEN) {
        NSString *transaction=[NSString stringWithUTF8String:t->transaction_id];
        NSDictionary *receipt=[[layer manager] ownerMutationReceiptForTransaction:transaction];
        if (![[layer manager] confirmOwnerMutationReceipt:receipt transaction:transaction]) return -1;
        NSDictionary *confirmed=PCIILCompletedOwnerRefusalOutcome(layer,t,&status);
        if (status!=1 || ![confirmed isEqual:owner]) return -1;
    }
    pc_rr_declaration declaration;
    memset(&declaration,0,sizeof(declaration));
    declaration.provenance=PCRefusalProvenanceOf(owner);
    declaration.disposition=PCRefusalDispositionOf(owner);
    declaration.mutation=PCRefusalMutationOf(owner);
    declaration.invariant="NONE";
    declaration.host_facts=[[PCTransactionAdapter canonicalStringForValue:PCIILDictionary([owner objectForKey:@"host_facts"])] UTF8String];
    if (pc_rr_route_step_declared(t->capability_name,t,step,[[owner objectForKey:@"code"] UTF8String],
            [[owner objectForKey:@"emitter"] UTF8String],[PCIILRefusalFacts(owner) UTF8String],&declaration,io)!=PC_RR_ROUTED) return 0;
    (void)PCIILCopyJournal(owner,io);
    PCIILCarryRefusalDeficiencies(io,owner);
    NSString *json=[PCTransactionAdapter canonicalStringForValue:owner];
    if (json==nil) return -1;
    io->blob=strdup([json UTF8String]);
    if (io->blob==NULL) return -1;
    return 1;
}

static pc_tx_step_result PCIILOwnerMutationExecute(void *user, const pc_tx_txn *t, int step, pc_tx_step_io *io)
{
    PCInvestigationIntentLayer *layer=(PCInvestigationIntentLayer *)user;
    const PCBinaryLabMutationSemanticsRow *row=PCIILOwnerMutationRow(t);
    NSString *capability, *fingerprint, *failure=nil;
    NSDictionary *arguments, *result, *commit, *receipt, *normalizedResult;
    NSArray *records;
    id runner;
    BOOL committed, normalizationOK=YES;
    if (row==NULL) return PCIILHostFailure(io,@"OWNER_MUTATION_SEMANTICS_MISSING");
    capability=[NSString stringWithUTF8String:t->capability_name];
    arguments=PCIILArguments(layer,t);
    if (step==PCBLM_STEP_OWNER_PRESTATE) {
        fingerprint=[layer ownerMutationFingerprintForCapability:capability arguments:arguments];
        if (fingerprint==nil) return PCIILHostFailure(io,@"OWNER_MUTATION_SCOPE_UNAVAILABLE");
        NSMutableDictionary *prepared=[NSMutableDictionary dictionaryWithObject:fingerprint forKey:@"prestate"];
        NSDictionary *context=[[layer transactionAdapter] currentCallContext];
        NSString *resolved=[PCTransactionAdapter canonicalStringForValue:arguments];
        if (resolved==nil) return PCIILHostFailure(io,@"OWNER_MUTATION_SCOPE_UNAVAILABLE");
        [prepared setObject:resolved forKey:@"resolved_arguments_json"];
        if (PCIILNonEmptyString([context objectForKey:@"call_id"]) &&
            [[context objectForKey:@"turn"] isKindOfClass:[NSNumber class]] &&
            [[context objectForKey:@"origin_arguments_json"] isKindOfClass:[NSString class]] &&
            [[context objectForKey:@"origin_arguments_sha256"] isKindOfClass:[NSString class]])
            [prepared setObject:[NSDictionary dictionaryWithObjectsAndKeys:
                [context objectForKey:@"call_id"],@"call_id",[context objectForKey:@"turn"],@"turn",
                [context objectForKey:@"origin_arguments_json"],@"origin_arguments_json",
                [context objectForKey:@"origin_arguments_sha256"],@"origin_arguments_sha256",nil] forKey:@"originCallContext"];
        /* C14-02 undo: the lineage stores are copied before any effect of this transaction (external stores are not undone) */
        if (row->owner!=PCBLM_OWNER_EXTERNAL_EVIDENCE &&
            ![[layer manager] snapshotOwnerStateForTransaction:[NSString stringWithUTF8String:t->transaction_id]])
            return PCIILHostFailure(io,@"OWNER_STATE_SNAPSHOT_FAILED");
        if (row->owner!=PCBLM_OWNER_EXTERNAL_EVIDENCE)
            return PCIILOkAfterOwner(io,prepared,nil,0);
        return PCIILOk(io,prepared,nil,0);
    }
    if (step!=PCBLM_STEP_OWNER_COMMIT) return PCIILHostFailure(io,@"UNKNOWN_STEP");
    /* C15 PER-BL-03: the one canonical S4 mutation route is fenced by the lineage execution epoch before the owner
     * runs; a stale or unbound writer commits nothing. */
    /* G5C16 PD-6: a stale lineage execution fence (another writer took the lineage) is ENVIRONMENT, 3, registered */
    if (![[layer manager] scientificStoreWriteFenceHolds])
        return PCIILKernelRefusal(layer,PCRefusalWithExtras(
            PCRefusalEnvironment(@"INTENT_TRANSACTION",@"LINEAGE_EXECUTION_FENCE_STALE",PC_DISP_SCIENTIFIC,
                @"The lineage execution fence is no longer held by this run; nothing was committed.",nil),
            [NSDictionary dictionaryWithObject:[NSDictionary dictionaryWithObjectsAndKeys:capability,@"capability",nil] forKey:@"hostKnownValues"]),
            capability,t,step,io);
    runner=[layer inspectionRunner];
    if (![runner respondsToSelector:@selector(runOwnerMutationNamed:arguments:transaction:)])
        return PCIILHostFailure(io,@"OWNER_MUTATION_RUNNER_UNAVAILABLE");
    result=PCIILDictionary([runner runOwnerMutationNamed:capability arguments:arguments
        transaction:[NSString stringWithUTF8String:t->transaction_id]]);
    [layer recordOwnerMutationResult:result];
    /* Rev5 txn C-01: from here the owner has run; every host failure below follows an effect that may be durable (UNKNOWN, never NONE),
     * and the engine leaves the step ARMED so reconcile, not a second dispatch, resolves it. */
    commit=[result objectForKey:@"scientific_commit"];
    if (![[result objectForKey:@"ok"] boolValue]) {
        pc_tx_step_result routed=PCIILKernelRefusal(layer,result,capability,t,step,io);
        if (routed==PC_TX_STEP_REFUSE && (io->mutation==PC_MUT_NONE || io->mutation==PC_MUT_ROLLED_BACK) &&
            (io->disposition==PC_TX_REFUSE_SCIENTIFIC || io->disposition==PC_TX_REFUSE_CAPABILITY_ADMISSIBILITY || io->disposition==PC_TX_REFUSE_TASK_REQUIREMENT || io->disposition==PC_TX_REFUSE_MODEL_OBLIGATION)) {
            /* Compare the whole live failure with its retained counterpart,
             * including diagnostics beyond the routing summary. PCJSON dates
             * use the same representation as the owner's receipt. */
            id complete=PCIILOwnerResultDates(result,&normalizationOK);
            NSString *json=(normalizationOK ? [PCTransactionAdapter canonicalStringForValue:complete] : nil);
            if (json==nil || (io->blob=strdup([json UTF8String]))==NULL)
                return PCIILHostFailureMutation(io,@"OWNER_RESULT_BLOB_UNAVAILABLE",nil,nil,PC_MUT_UNKNOWN);
        }
        return routed;
    }
    if (![commit isKindOfClass:[NSDictionary class]]) return PCIILHostFailureMutation(io,@"SCIENTIFIC_COMMIT_DECLARATION_MISSING",nil,nil,PC_MUT_UNKNOWN);
    if ([[commit objectForKey:@"owner_receipt_failed"] boolValue]) return PCIILHostFailureMutation(io,@"OWNER_MUTATION_RECEIPT_FAILED",nil,nil,PC_MUT_UNKNOWN);
    committed=[[commit objectForKey:@"committed"] boolValue];
    records=PCIILArray([commit objectForKey:@"record_ids"]);
    if (committed && [records count]==0U) return PCIILHostFailureMutation(io,@"SCIENTIFIC_COMMIT_RECORD_IDS_MISSING",nil,nil,PC_MUT_UNKNOWN);
    if (![PCTransactionAdapter copyOwnerDependenciesFromResult:result toStepIO:io failure:&failure])
        return PCIILHostFailureMutation(io,(failure!=nil?failure:@"DEPENDENCY_DECLARATION_INVALID"),nil,nil,PC_MUT_UNKNOWN);
    receipt=[[layer manager] ownerMutationReceiptForTransaction:[NSString stringWithUTF8String:t->transaction_id]];
    if (receipt==nil) return PCIILHostFailureMutation(io,@"OWNER_MUTATION_RECEIPT_FAILED",nil,nil,PC_MUT_UNKNOWN);
    if (!PCIILOwnerMutationRecords(records,io))
        return PCIILHostFailureMutation(io,@"SCIENTIFIC_RECORD_IDENTITY_CAPACITY",nil,nil,PC_MUT_UNKNOWN);
    /* The receipt captures this independently returned owner result using PCJSON.
     * Use the same date representation for the new owner-step blob, without
     * changing argument canonicalization or relaxing historical receipt checks. */
    normalizedResult=PCIILOwnerResultDates(([result objectForKey:@"result"]!=nil ? [result objectForKey:@"result"] : [NSDictionary dictionary]),&normalizationOK);
    if (!normalizationOK || ![normalizedResult isKindOfClass:[NSDictionary class]])
        return PCIILHostFailureMutation(io,@"OWNER_RESULT_BLOB_UNAVAILABLE",nil,nil,PC_MUT_UNKNOWN);
    return PCIILOkAfterOwner(io,[NSDictionary dictionaryWithObjectsAndKeys:
        normalizedResult,@"result",
        commit,@"scientific_commit",nil],
        ([records count]>0U?[records objectAtIndex:0]:nil),(committed?1:0));
}

/* F19: the owner's receipt is written once, atomically, after the owner has returned, from the records its stores declared
 * after their own durable writes.  A crash therefore leaves either no receipt (resolved below from the journaled pre-state)
 * or a complete one.  This single check confirms a receipt belongs to this transaction and agrees with any already-applied
 * journal step.  Capability-request record identities must also agree with the owner's retained result before adoption;
 * this consistency check does not re-derive or independently authenticate those owner records.
 * The returned outcome carries committed/record_ids and, when one exists, the owner's original result: the receipt's own
 * owner result, else the applied step's retained result (legacy receipts).  An armed step with neither has no result. */
/* Validate immutable, historical ledger effects without requiring that the
 * transition still be current. The ledger is the manager's existing scoped
 * authority reader; no owner operation is repeated. */
static BOOL PCIILHistoricalLedgerReceiptValid(PCInvestigationIntentLayer *layer, const pc_tx_txn *t, NSArray *records, NSDictionary *result, NSDictionary *receipt)
{
    NSString *capability=[NSString stringWithUTF8String:t->capability_name];
    NSString *transaction=[NSString stringWithUTF8String:t->transaction_id];
    PCBinaryLabManager *manager=[layer manager];
    PCEpistemicLedger *ledger;
    BOOL valid=NO;
    if (![capability isEqual:@"binary_lab_record_state"] && ![capability isEqual:@"binary_lab_transition_state"] &&
        ![capability isEqual:@"binary_lab_import"] && ![capability isEqual:@"binary_lab_qualify_verification_basis"]) return YES;
    ledger=[manager beginManagerAuthorityReadScope];
    if (ledger==nil) return NO;
    @try {
        if ([capability isEqual:@"binary_lab_import"] && ![[receipt objectForKey:@"committed"] boolValue] && [records count]==0U) {
            id marker=[result objectForKey:@"alreadyRetained"];
            NSDictionary *args=PCIILArguments(layer,t);
            valid=([marker isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)marker)==CFBooleanGetTypeID() && [marker boolValue] &&
                [manager receiptRetainedImport:result arguments:args ledger:ledger]);
            if (valid && t->steps[PCBLM_STEP_OWNER_COMMIT].state==PC_TX_STEP_APPLIED) {
                NSDictionary *step=[PCTransactionAdapter resultOfTransaction:t step:PCBLM_STEP_OWNER_COMMIT];
                id stepMarker=[[step objectForKey:@"result"] objectForKey:@"alreadyRetained"];
                valid=([stepMarker isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)stepMarker)==CFBooleanGetTypeID() && [stepMarker boolValue]);
            }
        } else if ([capability isEqual:@"binary_lab_import"] || [capability isEqual:@"binary_lab_qualify_verification_basis"]) {
            NSString *key=([capability isEqual:@"binary_lab_import"] ? @"evidenceIdentifier" : @"verification_basis_evidence_id");
            NSString *identifier=[result objectForKey:key];
            NSDictionary *evidence=([identifier isKindOfClass:[NSString class]] ? [ledger evidenceForIdentifier:identifier] : nil);
            NSString *kind=([capability isEqual:@"binary_lab_import"] ? @"ARTIFACT_IMPORT" : @"VERIFICATION_BASIS");
            id stamp=[evidence objectForKey:@"ownerMutationTransaction"], lineage=[evidence objectForKey:@"ownerMutationLineage"];
            valid=(!([capability isEqual:@"binary_lab_import"] && [[result objectForKey:@"alreadyRetained"] boolValue]) &&
                [records count]==1U && [[records objectAtIndex:0] isEqual:identifier] &&
                [[evidence objectForKey:@"evidenceIdentifier"] isEqual:identifier] && [[evidence objectForKey:@"kind"] isEqual:kind] &&
                (stamp==nil || [stamp isEqual:transaction]) && (lineage==nil || [lineage isEqual:[manager lineageIdentifier]]) &&
                [ledger evidenceRecordPassesIntegrity:evidence errorCode:NULL]);
            if (valid && [capability isEqual:@"binary_lab_import"])
                valid=([[evidence objectForKey:@"sha256"] isEqual:[result objectForKey:@"sha256"]] &&
                    [[evidence objectForKey:@"originRetainedPath"] isEqual:[result objectForKey:@"retainedPath"]]);
            if (valid && [capability isEqual:@"binary_lab_qualify_verification_basis"])
                valid=[[[evidence objectForKey:@"details"] objectForKey:@"proposition"] isEqual:[result objectForKey:@"proposition"]];
        } else if ([capability isEqual:@"binary_lab_transition_state"] && ![[receipt objectForKey:@"committed"] boolValue] && [records count]==0U) {
            NSDictionary *arguments=PCIILArguments(layer,t), *pre=[PCTransactionAdapter resultOfTransaction:t step:PCBLM_STEP_OWNER_PRESTATE];
            NSDictionary *view=[ledger readOnlyTransitionAuthoritySnapshot];
            NSString *stateID=[arguments objectForKey:@"state_item_id"], *before=[pre objectForKey:@"prestate"];
            id marker=[result objectForKey:@"unchanged"];
            valid=([marker isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)marker)==CFBooleanGetTypeID() && [marker boolValue] &&
                PCIILNonEmptyString(before) && [before isEqual:[receipt objectForKey:@"post_fingerprint"]] &&
                PCIILNonEmptyString(stateID) && [[result objectForKey:@"stateItemIdentifier"] isEqual:stateID] &&
                [result objectForKey:@"transitionIdentifier"]==nil && [[result objectForKey:@"status"] isEqual:[arguments objectForKey:@"to_status"]] &&
                view!=nil && [manager receiptUnchangedTransitionInInvestigation:[manager activeInvestigationIdentifier] transaction:transaction state:stateID status:[result objectForKey:@"status"] prestate:before] &&
                [ledger authorityReadFailure]==nil && [manager scientificStoreWriteFenceHolds]);
            if (valid && t->steps[PCBLM_STEP_OWNER_COMMIT].state==PC_TX_STEP_APPLIED) {
                NSDictionary *step=[PCTransactionAdapter resultOfTransaction:t step:PCBLM_STEP_OWNER_COMMIT];
                id stepMarker=[[step objectForKey:@"result"] objectForKey:@"unchanged"];
                valid=([stepMarker isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)stepMarker)==CFBooleanGetTypeID() && [stepMarker boolValue]);
            }
        } else {
            NSString *transitionID=[result objectForKey:@"transitionIdentifier"], *stateID=[result objectForKey:@"stateItemIdentifier"];
            NSDictionary *view=[ledger readOnlyTransitionAuthoritySnapshot], *match=nil, *row, *state;
            id stamp, lineage;
            NSUInteger found=0U;
            for (NSDictionary *pair in [view objectForKey:@"transitions"]) {
                NSDictionary *row=[pair objectForKey:@"transition"];
                if ([[row objectForKey:@"transitionIdentifier"] isEqual:transitionID]) { match=pair; found++; }
            }
            row=[match objectForKey:@"transition"]; state=[match objectForKey:@"state"];
            stamp=[row objectForKey:@"ownerMutationTransaction"]; lineage=[row objectForKey:@"ownerMutationLineage"];
            valid=(view!=nil && found==1U && PCIILNonEmptyString(transitionID) && PCIILNonEmptyString(stateID) &&
                [records containsObject:transitionID] && [[row objectForKey:@"stateItemIdentifier"] isEqual:stateID] &&
                (stamp==nil || [stamp isEqual:transaction]) && (lineage==nil || [lineage isEqual:[manager lineageIdentifier]]));
            if (valid && [capability isEqual:@"binary_lab_record_state"])
                valid=([[state objectForKey:@"claim"] isEqual:[result objectForKey:@"claim"]] &&
                    [[row objectForKey:@"toStatus"] isEqual:[result objectForKey:@"status"]]);
            if (valid && [capability isEqual:@"binary_lab_transition_state"]) {
                NSMutableDictionary *expected=[NSMutableDictionary dictionaryWithDictionary:result];
                NSString *encoded=[PCJSON stringify:row];
                id normalized=(encoded!=nil ? [PCJSON parseJSONString:encoded error:NULL] : nil);
                [expected removeObjectForKey:@"hostAppendedReopenTransitionIdentifier"];
                [expected removeObjectForKey:@"advisories"];
                valid=[normalized isEqual:expected];
            }
            if (valid) for (NSString *identifier in records) {
                if ([identifier isEqual:transitionID]) continue;
                if ([identifier hasPrefix:@"EVD-"]) {
                    NSDictionary *evidence=[ledger evidenceForIdentifier:identifier];
                    id stamp=[evidence objectForKey:@"ownerMutationTransaction"], lineage=[evidence objectForKey:@"ownerMutationLineage"];
                    if (evidence==nil || ![[evidence objectForKey:@"evidenceIdentifier"] isEqual:identifier] ||
                        (stamp!=nil && ![stamp isEqual:transaction]) || (lineage!=nil && ![lineage isEqual:[manager lineageIdentifier]]) ||
                        ![ledger evidenceRecordPassesIntegrity:evidence errorCode:NULL]) { valid=NO; break; }
                } else {
                    BOOL foundExtra=NO;
                    for (NSDictionary *pair in [view objectForKey:@"transitions"]) {
                        NSDictionary *extra=[pair objectForKey:@"transition"];
                        if ([[extra objectForKey:@"transitionIdentifier"] isEqual:identifier] &&
                            [[extra objectForKey:@"stateItemIdentifier"] isEqual:stateID] &&
                            [[extra objectForKey:@"ownerMutationTransaction"] isEqual:transaction] &&
                            [[extra objectForKey:@"ownerMutationLineage"] isEqual:[manager lineageIdentifier]]) foundExtra=YES;
                    }
                    if (!foundExtra) { valid=NO; break; }
                }
            }
        }
    } @finally { [manager endManagerAuthorityReadScope:ledger]; }
    return valid;
}

/* The transaction serializer uses NSDate description while the receipt writer
 * encodes the same owner timestamps as UTC ISO-8601. Compare only named owner
 * date fields this way; all other retained values remain exact. */
static BOOL PCIILReceiptValueEqual(id step, id owner, NSString *key)
{
    NSArray *dateKeys;
    if ([step isKindOfClass:[NSDictionary class]] && [owner isKindOfClass:[NSDictionary class]]) {
        if ([step count]!=[owner count]) return NO;
        for (id child in step) if (![child isKindOfClass:[NSString class]] || [owner objectForKey:child]==nil ||
            !PCIILReceiptValueEqual([step objectForKey:child],[owner objectForKey:child],child)) return NO;
        return YES;
    }
    if ([step isKindOfClass:[NSArray class]] && [owner isKindOfClass:[NSArray class]]) {
        NSUInteger i;
        if ([step count]!=[owner count]) return NO;
        for (i=0U;i<[step count];i++) if (!PCIILReceiptValueEqual([step objectAtIndex:i],[owner objectAtIndex:i],nil)) return NO;
        return YES;
    }
    if ([step isKindOfClass:[NSNumber class]] && [owner isKindOfClass:[NSNumber class]] &&
        (CFGetTypeID((CFTypeRef)step)==CFBooleanGetTypeID()) != (CFGetTypeID((CFTypeRef)owner)==CFBooleanGetTypeID())) return NO;
    if ([step isEqual:owner]) return YES;
    dateKeys=[NSArray arrayWithObjects:@"createdAt",@"updatedAt",@"recordedAt",@"importedAt",@"completedAt",@"modelReviewedAt",@"qualified_at",@"performed_at",nil];
    if ([dateKeys containsObject:key] && [step isKindOfClass:[NSString class]] && [owner isKindOfClass:[NSString class]] &&
        [owner length]==20U && [step length]==25U && [owner characterAtIndex:10]=='T' && [owner characterAtIndex:19]=='Z') {
        NSString *expected=[NSString stringWithFormat:@"%@ %@ +0000",[owner substringToIndex:10],[owner substringWithRange:NSMakeRange(11U,8U)]];
        return [step isEqual:expected];
    }
    return NO;
}

@interface PCInvestigationIntentLayer (PCReceiptHistoricalStep)
+ (BOOL)receiptHistoricalStepValue:(id)step matchesOwnerValue:(id)owner;
@end
@implementation PCInvestigationIntentLayer (PCReceiptHistoricalStep)
+ (BOOL)receiptHistoricalStepValue:(id)step matchesOwnerValue:(id)owner
{
    return PCIILReceiptValueEqual(step,owner,nil);
}
@end

/* A no-effect receipt must carry the owner's typed replay fact and the
 * transaction's unchanged before/after owner fingerprint. */
static BOOL PCIILReceiptNoEffect(const pc_tx_txn *t, NSDictionary *receipt, NSDictionary *result, NSString *capability)
{
    NSDictionary *pre=[PCTransactionAdapter resultOfTransaction:t step:PCBLM_STEP_OWNER_PRESTATE];
    id marker=[result objectForKey:([capability isEqual:@"binary_lab_review_repair_packet"] ? @"replayedFromRetainedReview" : @"no_change")];
    NSString *before=[pre objectForKey:@"prestate"], *after=[receipt objectForKey:@"post_fingerprint"];
    if (t->steps[PCBLM_STEP_OWNER_COMMIT].state==PC_TX_STEP_APPLIED) {
        NSDictionary *step=[PCTransactionAdapter resultOfTransaction:t step:PCBLM_STEP_OWNER_COMMIT];
        id stepMarker=[[step objectForKey:@"result"] objectForKey:([capability isEqual:@"binary_lab_review_repair_packet"] ? @"replayedFromRetainedReview" : @"no_change")];
        if (![stepMarker isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)stepMarker)!=CFBooleanGetTypeID() || ![stepMarker boolValue]) return NO;
    }
    return ([marker isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)marker)==CFBooleanGetTypeID() && [marker boolValue] &&
        PCIILNonEmptyString(before) && [before isEqual:after] &&
        (![capability isEqual:@"binary_lab_reconcile_investigation_breadth"] ||
         ([[result objectForKey:@"scientificPositionChange"] isEqual:@"UNCHANGED"] && [[result objectForKey:@"gap_resolution_development"] isEqual:@"SAME"])));
}

static NSDictionary *PCIILOwnerReceiptOutcome(PCInvestigationIntentLayer *layer, const pc_tx_txn *t, NSDictionary *receipt, NSString **failure)
{
    id committed, records, json, result=nil;
    NSMutableDictionary *outcome;
    BOOL noEffectReview=NO, noEffectBreadth=NO;
    if (failure!=NULL) *failure=@"OWNER_MUTATION_RECEIPT_INVALID";
    if (![receipt isKindOfClass:[NSDictionary class]]) return nil;
    committed=[receipt objectForKey:@"committed"]; records=[receipt objectForKey:@"record_ids"]; json=[receipt objectForKey:@"owner_result_json"];
    if (![[receipt objectForKey:@"transaction"] isEqual:[NSString stringWithUTF8String:t->transaction_id]] ||
        ![[receipt objectForKey:@"capability"] isEqual:[NSString stringWithUTF8String:t->capability_name]] ||
        ![committed isKindOfClass:[NSNumber class]] || ![records isKindOfClass:[NSArray class]] ||
        [committed boolValue]!=([records count]>0U)) return nil;
    for (id record in records) if (!PCIILNonEmptyString(record)) return nil;
    /* A user-test request is a tactical owner effect: it never declares a scientific commit. */
    if (strcmp(t->capability_name,"binary_lab_request_user_test")==0 && [committed boolValue]) return nil;
    if (t->steps[PCBLM_STEP_OWNER_COMMIT].state==PC_TX_STEP_APPLIED) {
        NSDictionary *step=PCIILDictionary([PCTransactionAdapter resultOfTransaction:t step:PCBLM_STEP_OWNER_COMMIT]);
        id commit=[step objectForKey:@"scientific_commit"];
        if (failure!=NULL) *failure=@"OWNER_MUTATION_RECORD_IDENTITY_INVALID";
        if (![commit isKindOfClass:[NSDictionary class]] || ![[commit objectForKey:@"committed"] isKindOfClass:[NSNumber class]] ||
            !PCIILReceiptValueEqual([commit objectForKey:@"committed"],committed,nil) || !PCIILReceiptValueEqual([commit objectForKey:@"record_ids"],records,nil))
            return nil;
        result=[step objectForKey:@"result"];
        if (![result isKindOfClass:[NSDictionary class]]) return nil;
    }
    if (json!=nil) {
        id owner=([json isKindOfClass:[NSString class]] ? [PCTransactionAdapter valueFromBlob:[json UTF8String]] : nil);
        if (failure!=NULL) *failure=@"OWNER_MUTATION_RECEIPT_RESULT_INVALID";
        if (![owner isKindOfClass:[NSDictionary class]] || ![[owner objectForKey:@"ok"] isKindOfClass:[NSNumber class]] ||
            CFGetTypeID((CFTypeRef)[owner objectForKey:@"ok"])!=CFBooleanGetTypeID() || ![[owner objectForKey:@"ok"] boolValue] ||
            ![[owner objectForKey:@"result"] isKindOfClass:[NSDictionary class]]) return nil;
        if (result!=nil) {
            NSString *stepJSON=[PCJSON stringify:result], *ownerJSON=[PCJSON stringify:[owner objectForKey:@"result"]];
            id stepValue=(stepJSON!=nil ? [PCJSON parseJSONString:stepJSON error:NULL] : nil);
            id ownerValue=(ownerJSON!=nil ? [PCJSON parseJSONString:ownerJSON error:NULL] : nil);
            if (stepValue==nil || ownerValue==nil || !PCIILReceiptValueEqual(stepValue,ownerValue,nil)) return nil;
        }
        result=[owner objectForKey:@"result"];
    }
    if (![committed boolValue] && [records count]==0U) {
        NSString *capability=[NSString stringWithUTF8String:t->capability_name];
        if ([capability isEqual:@"binary_lab_review_repair_packet"]) {
            noEffectReview=PCIILReceiptNoEffect(t,receipt,result,capability) &&
                [[result objectForKey:@"acquisitionPacketIdentifier"] isEqual:[PCIILArguments(layer,t) objectForKey:@"acquisition_packet_id"]];
        } else if ([capability isEqual:@"binary_lab_reconcile_investigation_breadth"]) {
            noEffectBreadth=PCIILReceiptNoEffect(t,receipt,result,capability);
        }
    }
    if ([result isKindOfClass:[NSDictionary class]]) {
        NSString *transaction=[NSString stringWithUTF8String:t->transaction_id];
        id stamp=[result objectForKey:@"ownerTransactionIdentifier"], mutation=[result objectForKey:@"ownerMutationTransaction"];
        id lineage=[result objectForKey:@"ownerMutationLineage"];
        if ((!noEffectReview && !noEffectBreadth && ((stamp!=nil && ![stamp isEqual:transaction]) || (mutation!=nil && ![mutation isEqual:transaction]))) ||
            (lineage!=nil && ![lineage isEqual:[[layer manager] lineageIdentifier]])) {
            if (failure!=NULL) *failure=@"OWNER_MUTATION_RECORD_IDENTITY_INVALID";
            return nil;
        }
    }
    if (strcmp(t->capability_name,"binary_lab_reconcile_investigation_breadth")==0 &&
        (!PCIILNonEmptyString([result objectForKey:@"breadthReconciliationIdentifier"]) ||
         (![records containsObject:[result objectForKey:@"breadthReconciliationIdentifier"]] && !noEffectBreadth))) {
        if (failure!=NULL) *failure=@"OWNER_MUTATION_RECORD_IDENTITY_INVALID";
        return nil;
    }
    if (strcmp(t->capability_name,"binary_lab_revalidate_test_contract")==0 ||
        strcmp(t->capability_name,"binary_lab_create_framework")==0 ||
        strcmp(t->capability_name,"binary_lab_record_test_contract")==0 ||
        strcmp(t->capability_name,"binary_lab_record_evidence_interpretation")==0 ||
        strcmp(t->capability_name,"binary_lab_reconcile_investigation_breadth")==0) {
        BOOL interpretation=(strcmp(t->capability_name,"binary_lab_record_evidence_interpretation")==0);
        BOOL breadth=(strcmp(t->capability_name,"binary_lab_reconcile_investigation_breadth")==0);
        NSString *identityKey=(strcmp(t->capability_name,"binary_lab_revalidate_test_contract")==0 ? @"revalidationIdentifier" :
            (strcmp(t->capability_name,"binary_lab_create_framework")==0 ? @"frameworkIdentifier" :
            (interpretation ? @"interpretationIdentifier" : (breadth ? @"breadthReconciliationIdentifier" : @"testIdentifier"))));
        NSString *identifier=[result objectForKey:identityKey];
        NSString *transaction=[NSString stringWithUTF8String:t->transaction_id];
        NSDictionary *retained=([[layer manager] receiptScientificRecord:identifier]);
        NSString *encoded=([retained isKindOfClass:[NSDictionary class]] ? [PCJSON stringify:retained] : nil);
        NSDictionary *normalized=(encoded!=nil ? [PCJSON parseJSONString:encoded error:NULL] : nil);
        id storedStamp=[normalized objectForKey:@"ownerTransactionIdentifier"], resultStamp=[result objectForKey:@"ownerTransactionIdentifier"];
        id storedMutation=[normalized objectForKey:@"ownerMutationTransaction"], resultMutation=[result objectForKey:@"ownerMutationTransaction"];
        NSMutableDictionary *storedValues=([normalized isKindOfClass:[NSDictionary class]] ? [NSMutableDictionary dictionaryWithDictionary:normalized] : nil);
        NSMutableDictionary *resultValues=([result isKindOfClass:[NSDictionary class]] ? [NSMutableDictionary dictionaryWithDictionary:result] : nil);
        [storedValues removeObjectForKey:@"ownerTransactionIdentifier"]; [resultValues removeObjectForKey:@"ownerTransactionIdentifier"];
        [storedValues removeObjectForKey:@"ownerMutationTransaction"]; [resultValues removeObjectForKey:@"ownerMutationTransaction"];
        if (interpretation || breadth) {
            NSMutableDictionary *common=[NSMutableDictionary dictionary];
            for (NSString *key in storedValues) { id value=[resultValues objectForKey:key]; if (value!=nil) [common setObject:value forKey:key]; }
            resultValues=common;
        }
        if (failure!=NULL) *failure=@"OWNER_MUTATION_RECORD_IDENTITY_INVALID";
        if (!PCIILNonEmptyString(identifier) || storedValues==nil || ![storedValues isEqual:resultValues] ||
            ([committed boolValue] && ([records count]!=1U || ![[records objectAtIndex:0] isEqual:identifier])) ||
            (![committed boolValue] && (!breadth || !noEffectBreadth)) ||
            (noEffectBreadth && ((resultStamp!=nil && ![resultStamp isEqual:storedStamp]) ||
                                 (resultMutation!=nil && ![resultMutation isEqual:storedMutation]))) ||
            ([committed boolValue] && storedStamp!=nil && ![storedStamp isEqual:transaction]) ||
            ([committed boolValue] && resultStamp!=nil && ![resultStamp isEqual:transaction]) ||
            ([committed boolValue] && storedMutation!=nil && ![storedMutation isEqual:transaction]) ||
            ([committed boolValue] && resultMutation!=nil && ![resultMutation isEqual:transaction])) return nil;
    }
    if (strcmp(t->capability_name,"binary_lab_review_repair_packet")==0) {
        if (failure!=NULL) *failure=@"OWNER_MUTATION_RECORD_IDENTITY_INVALID";
        if ((![committed boolValue] && !noEffectReview) || ![[layer manager] receiptAcquisitionReview:result records:records committed:[committed boolValue]
            transaction:[NSString stringWithUTF8String:t->transaction_id]]) return nil;
    }
    if (strcmp(t->capability_name,"binary_lab_record_user_test_result")==0) {
        NSString *identifier=[result objectForKey:@"requestIdentifier"], *manifestIdentifier=nil;
        NSDictionary *retained=[[layer manager] receiptUserTestRecord:identifier manifestIdentifier:&manifestIdentifier];
        NSString *encoded=([retained isKindOfClass:[NSDictionary class]] ? [PCJSON stringify:retained] : nil);
        NSDictionary *normalized=(encoded!=nil ? [PCJSON parseJSONString:encoded error:NULL] : nil);
        NSString *transaction=[NSString stringWithUTF8String:t->transaction_id];
        NSDictionary *arguments=PCIILArguments(layer,t);
        NSString *outcome=[arguments objectForKey:@"outcome"], *reason=[arguments objectForKey:@"observations"];
        id stamp=[normalized objectForKey:@"ownerTransactionIdentifier"], mutationStamp=[normalized objectForKey:@"ownerMutationTransaction"];
        if (failure!=NULL) *failure=@"OWNER_MUTATION_RECORD_IDENTITY_INVALID";
        if (![arguments isKindOfClass:[NSDictionary class]] ||
            ![PCTransactionAdapter revisionOrigin:receipt matchesCanonicalArguments:[PCTransactionAdapter canonicalStringForValue:arguments]] ||
            ![[arguments objectForKey:@"request_id"] isEqual:identifier] ||
            ![outcome isKindOfClass:[NSString class]] || ![[[outcome stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] uppercaseString] isEqual:@"WITHDRAWN"] ||
            ![reason isKindOfClass:[NSString class]] || ![[reason stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] isEqual:[normalized objectForKey:@"withdrawReason"]] ||
            (t->steps[PCBLM_STEP_OWNER_COMMIT].state==PC_TX_STEP_APPLIED && ![identifier isEqual:PCIILString(t->steps[PCBLM_STEP_OWNER_COMMIT].record_id)])) return nil;
        if (![committed boolValue] || [records count]!=2U || !PCIILNonEmptyString(identifier) ||
            ![[records objectAtIndex:0] isEqual:identifier] || ![[records objectAtIndex:1] isEqual:manifestIdentifier] ||
            ![[normalized objectForKey:@"state"] isEqual:@"WITHDRAWN"] ||
            ![[normalized objectForKey:@"outcomeAuthority"] isEqual:@"MODEL_WITHDRAWAL"] ||
            ![normalized isEqual:result] || (stamp!=nil && ![stamp isEqual:transaction]) ||
            (mutationStamp!=nil && ![mutationStamp isEqual:transaction])) return nil;
    }
    if (strcmp(t->capability_name,"binary_lab_plan_reconstruction")==0) {
        NSArray *keys=[NSArray arrayWithObjects:@"targetContractIdentifier",@"referenceArchitectureIdentifier",@"interfaceDeltaIdentifier",@"planIdentifier",nil];
        NSArray *directories=[NSArray arrayWithObjects:@"TargetContracts",@"ReferenceArchitectures",@"InterfaceDeltas",@"Plans",nil];
        NSArray *types=[NSArray arrayWithObjects:@"RECONSTRUCTION_TARGET_CONTRACT_V1",@"RECONSTRUCTION_REFERENCE_ARCHITECTURE_V1",@"RECONSTRUCTION_INTERFACE_DELTA_V1",@"RECONSTRUCTION_PLAN_V1",nil];
        NSArray *fingerprints=[NSArray arrayWithObjects:@"targetContractFingerprint",@"referenceArchitectureFingerprint",@"interfaceDeltaFingerprint",nil];
        NSString *transaction=[NSString stringWithUTF8String:t->transaction_id];
        id runner=[layer inspectionRunner];
        NSUInteger i;
        if (failure!=NULL) *failure=@"OWNER_MUTATION_RECORD_IDENTITY_INVALID";
        if (![committed boolValue] || [records count]!=4U || ![runner respondsToSelector:@selector(receiptReconstructionRecord:directory:)]) return nil;
        for (i=0U;i<4U;i++) {
            NSString *identifier=[result objectForKey:[keys objectAtIndex:i]];
            NSDictionary *row=[runner receiptReconstructionRecord:identifier directory:[directories objectAtIndex:i]];
            id stamp=[row objectForKey:@"ownerTransactionIdentifier"], mutationStamp=[row objectForKey:@"ownerMutationTransaction"];
            if (!PCIILNonEmptyString(identifier) || ![[records objectAtIndex:i] isEqual:identifier] ||
                ![[row objectForKey:[keys objectAtIndex:i]] isEqual:identifier] ||
                ![[row objectForKey:@"recordType"] isEqual:[types objectAtIndex:i]] ||
                (stamp!=nil && ![stamp isEqual:transaction]) || (mutationStamp!=nil && ![mutationStamp isEqual:transaction])) return nil;
            if (i<3U && (!PCIILNonEmptyString([row objectForKey:@"recordFingerprint"]) ||
                ![[row objectForKey:@"recordFingerprint"] isEqual:[result objectForKey:[fingerprints objectAtIndex:i]]])) return nil;
            if (i==3U) {
                NSString *encoded=[PCJSON stringify:row];
                NSDictionary *normalized=(encoded!=nil ? [PCJSON parseJSONString:encoded error:NULL] : nil);
                if (![normalized isEqual:result]) return nil;
            }
        }
    }
    if (strcmp(t->capability_name,"binary_lab_invalidate_evidence")==0) {
        if (failure!=NULL) *failure=@"OWNER_MUTATION_RECORD_IDENTITY_INVALID";
        if (![committed boolValue] || ![[layer manager] receiptEvidenceTransition:result records:records
            transaction:[NSString stringWithUTF8String:t->transaction_id]]) return nil;
    }
    if (strcmp(t->capability_name,"binary_lab_repair_acquisition_packet")==0) {
        PCBinaryLabManager *manager=[layer manager];
        if (failure!=NULL) *failure=@"OWNER_MUTATION_RECORD_IDENTITY_INVALID";
        if (![committed boolValue] || ![manager receiptRepairPacket:result records:records investigationPath:[manager activeInvestigationPath]
            identifier:[manager activeInvestigationIdentifier] transaction:[NSString stringWithUTF8String:t->transaction_id]]) return nil;
    }
    if (strcmp(t->capability_name,"binary_lab_record_experiment")==0 || strcmp(t->capability_name,"binary_lab_record_hypothesis_relation")==0) {
        if (failure!=NULL) *failure=@"OWNER_MUTATION_RECORD_IDENTITY_INVALID";
        if (![committed boolValue] || ![[layer manager] receiptIndexedScientificResult:result records:records
            capability:[NSString stringWithUTF8String:t->capability_name] transaction:[NSString stringWithUTF8String:t->transaction_id]]) return nil;
    }
    if (strcmp(t->capability_name,"binary_lab_record_hypothesis_contract")==0) {
        /* A receipt is not authority for another hypothesis or transition.
         * Verify its exact immutable records, including historic revisions. */
        PCBinaryLabManager *manager=[layer manager];
        NSString *revision=[result objectForKey:@"revisionIdentifier"], *hypothesis=[result objectForKey:@"hypothesisIdentifier"];
        NSString *state=[result objectForKey:@"ledgerStateItemIdentifier"];
        NSDictionary *retained=[manager retainedHypothesisRevision:revision hypothesis:hypothesis];
        NSString *encoded=([retained isKindOfClass:[NSDictionary class]] ? [PCJSON stringify:retained] : nil);
        NSDictionary *normalized=(encoded!=nil ? [PCJSON parseJSONString:encoded error:NULL] : nil);
        NSDictionary *ledgerResult=(PCIILNonEmptyString(state) ? [manager readLedgerItem:state] : nil);
        NSDictionary *ledger=([[ledgerResult objectForKey:@"ok"] boolValue] ? [ledgerResult objectForKey:@"result"] : nil);
        NSDictionary *metadata=[ledger objectForKey:@"claimMetadata"];
        NSArray *history=[ledger objectForKey:@"transitionHistory"];
        NSString *transaction=[NSString stringWithUTF8String:t->transaction_id], *lineage=[manager lineageIdentifier];
        NSUInteger matched=0U;
        if (failure!=NULL) *failure=@"OWNER_MUTATION_RECORD_IDENTITY_INVALID";
        if (![committed boolValue] || [records count]!=2U || !PCIILNonEmptyString(revision) || !PCIILNonEmptyString(hypothesis) ||
            !PCIILNonEmptyString(state) || ![[records objectAtIndex:1] isEqual:revision] || ![normalized isEqual:result] ||
            ![[retained objectForKey:@"ownerTransactionIdentifier"] isEqual:transaction] ||
            ![[retained objectForKey:@"revisionOrdinal"] isEqual:[NSNumber numberWithInt:1]] ||
            !PCIILCreatedHypothesisMatches(retained,PCIILArguments(layer,t)) ||
            ![[ledger objectForKey:@"stateItemIdentifier"] isEqual:state] ||
            ![[ledger objectForKey:@"claim"] isEqual:[retained objectForKey:@"claim"]] ||
            ![[metadata objectForKey:@"epistemic_contract_kind"] isEqual:@"HYPOTHESIS_CONTRACT"] ||
            ![[metadata objectForKey:@"hypothesis_identifier"] isEqual:hypothesis] ||
            ![history isKindOfClass:[NSArray class]] || !PCIILNonEmptyString(lineage)) return nil;
        for (id item in history) {
            if (![item isKindOfClass:[NSDictionary class]]) return nil;
            if ([[item objectForKey:@"transitionIdentifier"] isEqual:[records objectAtIndex:0]]) {
                if (![[item objectForKey:@"stateItemIdentifier"] isEqual:state] ||
                    ![[item objectForKey:@"transitionOrdinal"] isEqual:[NSNumber numberWithInt:1]] ||
                    ![[item objectForKey:@"fromStatus"] isEqual:@""] || ![[item objectForKey:@"toStatus"] isEqual:@"HYPOTHESIS"] ||
                    ![[item objectForKey:@"ownerMutationTransaction"] isEqual:transaction] ||
                    ![[item objectForKey:@"ownerMutationLineage"] isEqual:lineage] ||
                    ![[item objectForKey:@"ownerMutationWitnessVersion"] isEqual:[NSNumber numberWithInt:2]]) return nil;
                matched++;
            }
        }
        if (matched!=1U) return nil;
    }
    if (strcmp(t->capability_name,"binary_lab_request_capability")==0 &&
        ![[layer manager] receiptCapabilityRequest:result records:records transaction:[NSString stringWithUTF8String:t->transaction_id]]) {
        if (failure!=NULL) *failure=@"OWNER_MUTATION_RECORD_IDENTITY_INVALID";
        return nil;
    }
    if (strcmp(t->capability_name,"binary_lab_request_capability")==0 && [committed boolValue]) {
        /* A receipt may list only effects identified by this owner's result.
         * A retry or partial commit need not have written every such record. */
        NSMutableArray *allowed=[NSMutableArray array];
        for (NSString *key in [NSArray arrayWithObjects:@"requestIdentifier",@"evidenceIdentifier",@"capabilityRequestCommitEvidenceIdentifier",nil]) {
            id identifier=[result objectForKey:key];
            if (PCIILNonEmptyString(identifier)) [allowed addObject:identifier];
        }
        NSString *path=[result objectForKey:@"requestPath"], *request=[result objectForKey:@"requestIdentifier"];
        if ([path isKindOfClass:[NSString class]] && PCIILNonEmptyString(request) &&
            [[path lastPathComponent] isEqual:[request stringByAppendingPathExtension:@"plist"]] &&
            [[[path stringByDeletingLastPathComponent] lastPathComponent] isEqual:@"CapabilityRequests"]) {
            NSString *investigation=[[[path stringByDeletingLastPathComponent] stringByDeletingLastPathComponent] lastPathComponent];
            if ([investigation hasPrefix:@"INV-"]) [allowed addObject:[investigation stringByAppendingPathComponent:@"investigation.plist"]];
        }
        if (failure!=NULL) *failure=@"OWNER_MUTATION_RECORD_IDENTITY_INVALID";
        for (NSString *record in records) if (![allowed containsObject:record]) return nil;
    }
    /* The exact interrupted import is the already completed owner call.  Its
     * receipt, not a fresh reading of the source or retained bytes, is the
     * result authority until that call is published. */
    BOOL pendingImport=NO;
    if (t->rev5_recovered && (strcmp(t->capability_name,"binary_lab_import")==0 || strcmp(t->capability_name,"binary_lab_import_external")==0)) {
        NSString *capability=[NSString stringWithUTF8String:t->capability_name];
        NSString *transaction=[NSString stringWithUTF8String:t->transaction_id];
        id runner=[layer inspectionRunner];
        pendingImport=([runner respondsToSelector:@selector(verifyPendingImportTransaction:capability:receipt:)] &&
            [runner verifyPendingImportTransaction:transaction capability:capability receipt:receipt]==1);
        if (pendingImport) {
            NSDictionary *arguments=PCIILArguments(layer,t);
            id owner=[PCJSON parseJSONString:json error:NULL];
            NSString *pathKey=([capability isEqual:@"binary_lab_import"] ? @"workspaceRelativePath" : @"requestedSourcePath");
            NSString *argKey=([capability isEqual:@"binary_lab_import"] ? @"path" : @"absolute_path");
            id role=[arguments objectForKey:@"role"];
            BOOL retained=([capability isEqual:@"binary_lab_import"] && ![[receipt objectForKey:@"committed"] boolValue] &&
                [[result objectForKey:@"alreadyRetained"] boolValue] && [result objectForKey:pathKey]==nil);
            if (![role isKindOfClass:[NSString class]] || [role length]==0U) role=@"unspecified";
            if (![[owner objectForKey:@"action"] isEqual:capability] || (!retained && ![[result objectForKey:pathKey] isEqual:[arguments objectForKey:argKey]]) ||
                ![[result objectForKey:@"role"] isEqual:role]) return nil;
        }
    }
    if (!pendingImport && !PCIILHistoricalLedgerReceiptValid(layer,t,records,result,receipt)) {
        if (failure!=NULL) *failure=@"OWNER_MUTATION_RECORD_IDENTITY_INVALID";
        return nil;
    }
    if (failure!=NULL) *failure=nil;
    outcome=[NSMutableDictionary dictionaryWithObjectsAndKeys:committed,@"committed",records,@"record_ids",nil];
    if ([result isKindOfClass:[NSDictionary class]]) [outcome setObject:result forKey:@"result"];
    return outcome;
}

static BOOL PCIILReceiptRecordsFailedOwner(const pc_tx_txn *t, NSDictionary *receipt)
{
    id json=[receipt objectForKey:@"owner_result_json"], records=[receipt objectForKey:@"record_ids"];
    id owner=([json isKindOfClass:[NSString class]] ? [PCTransactionAdapter valueFromBlob:[json UTF8String]] : nil);
    return [receipt isKindOfClass:[NSDictionary class]] &&
        [[receipt objectForKey:@"transaction"] isEqual:[NSString stringWithUTF8String:t->transaction_id]] &&
        [[receipt objectForKey:@"capability"] isEqual:[NSString stringWithUTF8String:t->capability_name]] &&
        [[receipt objectForKey:@"committed"] isKindOfClass:[NSNumber class]] && ![[receipt objectForKey:@"committed"] boolValue] &&
        [records isKindOfClass:[NSArray class]] && [records count]==0U &&
        [owner isKindOfClass:[NSDictionary class]] && [[owner objectForKey:@"ok"] isKindOfClass:[NSNumber class]] &&
        ![[owner objectForKey:@"ok"] boolValue] && PCIILNonEmptyString([owner objectForKey:@"code"]) &&
        PCRefusalMutationOf(owner)!=PC_MUT_DECLARED;
}

static pc_tx_reconcile_result PCIILOwnerMutationReconcile(void *user, const pc_tx_txn *t, int step, pc_tx_step_io *io)
{
    PCInvestigationIntentLayer *layer=(PCInvestigationIntentLayer *)user;
    const PCBinaryLabMutationSemanticsRow *row=PCIILOwnerMutationRow(t);
    NSDictionary *receipt;
    NSString *prestate, *now;
    NSArray *records;
    BOOL receiptUncertain=NO;
    if (row==NULL) return PCIILDivergedFailure(io,@"OWNER_MUTATION_SEMANTICS_MISSING");
    if (step==PCBLM_STEP_OWNER_PRESTATE) {
        int i;
        if (row->owner==PCBLM_OWNER_EXTERNAL_EVIDENCE) return PC_TX_RECONCILE_NOT_COMMITTED;
        if (io->recovery_context!=PC_TX_RECONCILE_CONTEXT_BOUNDARY) return PC_TX_RECONCILE_UNKNOWN_ISOLATED;
        if (t->state!=PC_TX_TXN_OPEN || t->steps[step].state!=PC_TX_STEP_ARMED || t->steps[step].record_id[0]!='\0' ||
            (t->steps[step].blob!=NULL && t->steps[step].blob[0]!='\0') || t->wait_dependency_active ||
            ![[layer manager] scientificStoreWriteFenceHolds]) return PCIILDivergedFailure(io,@"OWNER_PRESTATE_RECOVERY_UNAVAILABLE");
        for (i=step+1; i<PC_TX_MAX_STEPS; i++)
            if (t->steps[i].state!=PC_TX_STEP_PENDING) return PCIILDivergedFailure(io,@"OWNER_PRESTATE_LATER_EFFECT_UNCERTAIN");
        receipt=[[layer manager] ownerMutationReceiptForTransaction:[NSString stringWithUTF8String:t->transaction_id] uncertain:&receiptUncertain];
        if (receiptUncertain || receipt!=nil ||
            [layer ownerMutationFingerprintForCapability:[NSString stringWithUTF8String:t->capability_name] arguments:PCIILArguments(layer,t)]==nil ||
            ![[layer manager] prepareInterruptedFirstPrestateForTransaction:[NSString stringWithUTF8String:t->transaction_id]])
            return PCIILDivergedFailure(io,@"OWNER_PRESTATE_RECOVERY_UNAVAILABLE");
        return PC_TX_RECONCILE_NOT_COMMITTED;
    }
    /* 1. the owner's commit receipt: the exact commit, adopted with its declared records */
    receipt=[[layer manager] ownerMutationReceiptForTransaction:[NSString stringWithUTF8String:t->transaction_id] uncertain:&receiptUncertain];
    if (receiptUncertain) return PCIILDivergedFailure(io,@"OWNER_MUTATION_RECEIPT_UNREADABLE");
    if (receipt==nil && strcmp(t->capability_name,"binary_lab_request_user_test")==0)
        receipt=[[layer manager] recoverUserTestPublicationForTransaction:[NSString stringWithUTF8String:t->transaction_id] arguments:PCIILArguments(layer,t)];
    if (receipt!=nil) {
        if (strcmp(t->capability_name,"binary_lab_invalidate_evidence")==0 && io->recovery_context==PC_TX_RECONCILE_CONTEXT_BOUNDARY) {
            NSDictionary *proof=[[layer manager] verifiedFailedInvalidationForTransaction:[NSString stringWithUTF8String:t->transaction_id]];
            if (proof!=nil && [[proof objectForKey:@"receipt"] isEqual:receipt]) {
                NSArray *committedRecords=[receipt objectForKey:@"record_ids"];
                if (!PCIILOwnerMutationRecords(committedRecords,io)) return PCIILDivergedFailure(io,@"SCIENTIFIC_RECORD_IDENTITY_CAPACITY");
                return PCIILAdopt(io,[NSDictionary dictionaryWithObjectsAndKeys:[proof objectForKey:@"transition"],@"result",
                    [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"committed",committedRecords,@"record_ids",nil],@"scientific_commit",
                    [proof objectForKey:@"result_sha256"],@"recovered_failed_invalidation",nil],[committedRecords objectAtIndex:0]);
            }
        }
        if (row->owner!=PCBLM_OWNER_EXTERNAL_EVIDENCE && PCIILUnknownIsolationOwner(t->capability_name) && PCIILReceiptRecordsFailedOwner(t,receipt)) {
            if (strcmp(t->capability_name,"binary_lab_request_user_test")==0 && io->recovery_context==PC_TX_RECONCILE_CONTEXT_BOUNDARY &&
                ![[layer manager] withdrawFailedUserTestPreparationForTransaction:[NSString stringWithUTF8String:t->transaction_id] receipt:receipt])
                return PCIILDivergedFailure(io,@"OWNER_MUTATION_RECEIPT_RESULT_INVALID");
            io->mutation=PC_MUT_UNKNOWN;
            return PC_TX_RECONCILE_UNKNOWN_ISOLATED;
        }
        NSString *failure=nil;
        NSDictionary *outcome=PCIILOwnerReceiptOutcome(layer,t,receipt,&failure);
        NSDictionary *ownerResult=[outcome objectForKey:@"result"];
        if (outcome==nil) return PCIILDivergedFailure(io,failure);
        /* An armed step has no applied journal result to fall back on.  Without the owner's own result there is nothing to
         * replay, and an empty result is never invented: the outcome stays unknown. */
        if (ownerResult==nil) return PCIILDivergedFailure(io,@"OWNER_MUTATION_RECEIPT_RESULT_INVALID");
        if (strcmp(t->capability_name,"binary_lab_record_hypothesis_contract")==0) {
            NSString *hypothesis=[ownerResult objectForKey:@"hypothesisIdentifier"];
            if ([[layer manager] completeHypothesisProjectionForTransaction:[NSString stringWithUTF8String:t->transaction_id] hypothesis:hypothesis state:[ownerResult objectForKey:@"ledgerStateItemIdentifier"]]!=1)
                return PCIILDivergedFailure(io,@"HYPOTHESIS_PUBLICATION_INCOMPLETE");
        }
        records=[outcome objectForKey:@"record_ids"];
        if (!PCIILOwnerMutationRecords(records,io))
            return PCIILDivergedFailure(io,@"SCIENTIFIC_RECORD_IDENTITY_CAPACITY");
        return PCIILAdopt(io,[NSDictionary dictionaryWithObjectsAndKeys:ownerResult,@"result",
            [NSDictionary dictionaryWithObjectsAndKeys:[outcome objectForKey:@"committed"],@"committed",records,@"record_ids",nil],
                @"scientific_commit",nil],
            ([records count]>0U?[records objectAtIndex:0]:nil));
    }
    /* 2. no receipt.  An owner that keeps this state only in process memory cannot say whether the effect happened. */
    if (!row->durable) {
        if (row->owner==PCBLM_OWNER_EXTERNAL_EVIDENCE) { io->mutation=PC_MUT_UNKNOWN; return PC_TX_RECONCILE_UNKNOWN_ISOLATED; }
        return PCIILDivergedFailure(io,@"OWNER_STATE_NOT_DURABLE");
    }
    /* 3. the owner's state is exactly the journaled pre-state: the effect never happened; re-run is exactly once. */
    prestate=[PCIILDictionary([PCTransactionAdapter resultOfTransaction:t step:PCBLM_STEP_OWNER_PRESTATE]) objectForKey:@"prestate"];
    now=[layer ownerMutationFingerprintForCapability:[NSString stringWithUTF8String:t->capability_name]
                                           arguments:PCIILArguments(layer,t)];
    if (prestate!=nil && now!=nil && [now isEqualToString:prestate]) {
        if (row->owner!=PCBLM_OWNER_EXTERNAL_EVIDENCE && ![[layer manager] ownerRestoreHasNoSurvivorsForTransaction:[NSString stringWithUTF8String:t->transaction_id]]) return PCIILDivergedFailure(io,@"OWNER_MUTATION_OUTCOME_UNATTRIBUTED");
        return PC_TX_RECONCILE_NOT_COMMITTED;
    }
    if (strcmp(t->capability_name,"binary_lab_record_hypothesis_contract")==0) {
        NSString *transaction=[NSString stringWithUTF8String:t->transaction_id];
        BOOL inlineRecovery=(io->recovery_context!=PC_TX_RECONCILE_CONTEXT_BOUNDARY);
        NSDictionary *retained=[[layer manager] hypothesisCreationForOwnerTransaction:transaction readOnly:inlineRecovery];
        if ([[retained objectForKey:@"status"] isEqual:@"NONE"]) {
            PCIILCopy(io->code,sizeof(io->code),@"HYPOTHESIS_CREATION_OUTCOME_UNKNOWN");
            io->mutation=PC_MUT_UNKNOWN;
            return PC_TX_RECONCILE_UNKNOWN_ISOLATED;
        }
        if (![[retained objectForKey:@"status"] isEqual:@"CREATED"]) return PCIILDivergedFailure(io,@"OWNER_MUTATION_OUTCOME_UNATTRIBUTED");
        NSDictionary *record=[retained objectForKey:@"record"];
        if (!PCIILCreatedHypothesisMatches(record,PCIILArguments(layer,t)))
            return PCIILDivergedFailure(io,@"OWNER_MUTATION_OUTCOME_UNATTRIBUTED");
        int complete=[[layer manager] hypothesisProjectionComplete:[record objectForKey:@"hypothesisIdentifier"]];
        if (complete!=1 && !inlineRecovery)
            complete=[[layer manager] completeHypothesisProjectionForTransaction:transaction hypothesis:[record objectForKey:@"hypothesisIdentifier"] state:[record objectForKey:@"ledgerStateItemIdentifier"]];
        if (complete!=1) return PCIILDivergedFailure(io,@"HYPOTHESIS_PUBLICATION_INCOMPLETE");
        retained=[[layer manager] hypothesisCreationForOwnerTransaction:transaction readOnly:inlineRecovery];
        NSArray *createdRecords=[retained objectForKey:@"record_ids"];
        if (![[retained objectForKey:@"status"] isEqual:@"CREATED"] || ![[retained objectForKey:@"record"] isEqual:record] ||
            [createdRecords count]!=2U || !pc_id_copy(io->record_id,sizeof(io->record_id),[[createdRecords objectAtIndex:0] UTF8String]) ||
            !PCIILOwnerMutationRecords(createdRecords,io))
            return PCIILDivergedFailure(io,@"OWNER_MUTATION_OUTCOME_UNATTRIBUTED");
        NSArray *transitions=[retained objectForKey:@"ledger_transitions"];
        for (NSUInteger i=1U; i<[transitions count]; i++)
            if (!pc_tx_step_io_add_extra_record(io,[[transitions objectAtIndex:i] UTF8String]))
                return PCIILDivergedFailure(io,@"SCIENTIFIC_RECORD_IDENTITY_CAPACITY");
        NSString *message=[NSString stringWithFormat:@"An earlier interrupted attempt of this exact request created hypothesis %@ (records listed). Its original call outcome is UNKNOWN and it was not run again. This call was not executed. These records are historical; read the hypothesis owner for its current state, which may include later revisions.",[record objectForKey:@"hypothesisIdentifier"]];
        NSDictionary *facts=[NSDictionary dictionaryWithObjectsAndKeys:transaction,@"transaction_id",[record objectForKey:@"hypothesisIdentifier"],@"hypothesis_identifier",[record objectForKey:@"revisionIdentifier"],@"hypothesis_revision",transitions,@"ledger_transitions",@"UNKNOWN",@"original_call_outcome",@"UNPROVEN",@"post_state_currency",@"hypothesis owner reads",@"current_state_source",message,@"message",nil];
        const char *encoded=[[PCTransactionAdapter canonicalStringForValue:facts] UTF8String];
        if (encoded==NULL || (io->denial_facts=strdup(encoded))==NULL) return PCIILDivergedFailure(io,@"OWNER_MUTATION_OUTCOME_UNATTRIBUTED");
        PCIILCopy(io->code,sizeof(io->code),@"HYPOTHESIS_CREATION_HISTORICAL_EFFECT");
        io->disposition=PC_TX_REFUSE_CAPABILITY_ADMISSIBILITY;
        PCIILCarryDeclaration(io,PC_PROV_UNKNOWN,PC_DISP_CAPABILITY_ADMISSIBILITY,PC_MUT_NONE,@"NONE",nil);
        return PC_TX_RECONCILE_REPLAY_COMMITTED_REFUSAL;
    }
    /* Packet export is preceded by durable intent inside the owner tree, but
     * the visible packet itself is outside the snapshot.  When the owner tree
     * has changed, restoring it could strand an already issued packet. */
    if (strcmp(t->capability_name,"binary_lab_review_repair_packet")==0 ||
        strcmp(t->capability_name,"binary_lab_repair_acquisition_packet")==0) {
        PCIILCopy(io->code,sizeof(io->code),@"OWNER_MUTATION_OUTCOME_UNATTRIBUTED");
        PCIILCarryDeclaration(io,PC_PROV_HOST,PC_DISP_HOST_INTERNAL,PC_MUT_UNKNOWN,PCIILInvariantForCode(@"OWNER_MUTATION_OUTCOME_UNATTRIBUTED"),nil);
        return PC_TX_RECONCILE_DIVERGED;
    }
    if (strcmp(t->capability_name,"binary_lab_request_user_test")==0) {
        /* An exact or damaged publication witness may name a request package
         * outside the owner snapshot. Restoring only BinaryLab would erase its
         * owner facts while leaving that package behind. Keep the outcome
         * unknown until the full call can be reconciled. This also covers a
         * missing or damaged witness: absence is not proof that no package
         * was created outside the owner snapshot. */
        PCIILCopy(io->code,sizeof(io->code),@"OWNER_MUTATION_OUTCOME_UNATTRIBUTED");
        PCIILCarryDeclaration(io,PC_PROV_HOST,PC_DISP_HOST_INTERNAL,PC_MUT_UNKNOWN,PCIILInvariantForCode(@"OWNER_MUTATION_OUTCOME_UNATTRIBUTED"),nil);
        return PC_TX_RECONCILE_DIVERGED;
    }
    /* 4. the owner state advanced but the owner did not record the commit.  C14-02: an effect confined to the lineage stores is
     * undone from this transaction's own copy, and only an exact restore of the journaled pre-state is re-run (exactly once).
     * Anything else stays unattributed and diverged. */
    if (row->owner!=PCBLM_OWNER_EXTERNAL_EVIDENCE && prestate!=nil &&
        [[layer manager] restoreOwnerStateForTransaction:[NSString stringWithUTF8String:t->transaction_id] expectedPrestate:prestate capability:[NSString stringWithUTF8String:t->capability_name] arguments:PCIILArguments(layer,t) fingerprintProvider:layer]) {
        return PC_TX_RECONCILE_NOT_COMMITTED;
    }
    if (row->owner==PCBLM_OWNER_EXTERNAL_EVIDENCE) { io->mutation=PC_MUT_UNKNOWN; return PC_TX_RECONCILE_UNKNOWN_ISOLATED; }
    return PCIILDivergedFailure(io,@"OWNER_MUTATION_OUTCOME_UNATTRIBUTED");
}

static BOOL PCIILPrunedNoEffectScopeAdvanced(PCInvestigationIntentLayer *layer, const pc_tx_txn *t, NSDictionary *receipt);

static int PCIILOwnerMutationDurableRecords(void *user, const pc_tx_txn *t, char ids[][PC_CANONICAL_ID_CAP], int max)
{
    /* Rev5 R1: the owner receipt lists every record of the commit (the engine step keeps only the first).  Disclosure is
     * historical: it does not need the original result, and later owner changes do not withdraw a committed record. */
    PCInvestigationIntentLayer *layer=(PCInvestigationIntentLayer *)user;
    int n=0;
    @try {
        if (strcmp(t->capability_name,"binary_lab_invalidate_evidence")==0) {
            NSDictionary *proof=[[layer manager] verifiedFailedInvalidationForTransaction:[NSString stringWithUTF8String:t->transaction_id]];
            if (proof!=nil) {
                NSArray *records=[[proof objectForKey:@"receipt"] objectForKey:@"record_ids"];
                if (max<1 || [records count]!=1U || !pc_id_copy(ids[0],sizeof(ids[0]),[[records objectAtIndex:0] UTF8String])) return -1;
                return 1;
            }
        }
        BOOL uncertain=NO;
        NSDictionary *receipt=[[layer manager] ownerMutationReceiptForTransaction:[NSString stringWithUTF8String:t->transaction_id] uncertain:&uncertain];
        if (receipt==nil && !uncertain && strcmp(t->capability_name,"binary_lab_record_hypothesis_contract")==0 &&
            t->steps[PCBLM_STEP_OWNER_COMMIT].state!=PC_TX_STEP_APPLIED) return 0;
        NSDictionary *outcome=PCIILOwnerReceiptOutcome(layer,t,receipt,NULL);
        NSArray *records=[outcome objectForKey:@"record_ids"];
        NSUInteger i;
        if (outcome==nil) return PCIILPrunedNoEffectScopeAdvanced(layer,t,receipt) ? 0 : -1;
        for (i=0; i<[records count] && n<max; i++) {
            if (!pc_id_copy(ids[n],sizeof(ids[0]),[[records objectAtIndex:i] UTF8String])) return -1;
            n++;
        }
    } @catch (id exception) { n=-1; }
    return n;
}

/* A settled no-effect result with an older pruned snapshot may establish that
 * its scope advanced, but cannot establish replay currency. Return 0 only
 * after the applied step, receipt and retained owner history agree. */
static BOOL PCIILPrunedNoEffectScopeAdvanced(PCInvestigationIntentLayer *layer, const pc_tx_txn *t, NSDictionary *receipt)
{
    NSString *transaction=[NSString stringWithUTF8String:t->transaction_id], *post, *before, *stateID, *status, *now;
    NSDictionary *step, *commit, *pre, *args, *owner, *result, *origin, *view;
    id marker, committed, ownerOK, json, originJSON, records;
    PCEpistemicLedger *ledger;
    BOOL found=NO;
    if (strcmp(t->capability_name,"binary_lab_transition_state")!=0 || t->state!=PC_TX_TXN_APPLIED ||
        t->steps[PCBLM_STEP_OWNER_COMMIT].state!=PC_TX_STEP_APPLIED || ![receipt isKindOfClass:[NSDictionary class]] ||
        ![[receipt objectForKey:@"transaction"] isEqual:transaction] || ![[receipt objectForKey:@"capability"] isEqual:@"binary_lab_transition_state"] ||
        ![[layer manager] receiptSnapshotWasPrunedForTransaction:transaction] ||
        ![[layer inspectionRunner] respondsToSelector:@selector(receiptSettledOriginTransaction:capability:origin:)] ||
        ![[layer inspectionRunner] receiptSettledOriginTransaction:transaction capability:@"binary_lab_transition_state" origin:receipt]) return NO;
    committed=[receipt objectForKey:@"committed"]; records=[receipt objectForKey:@"record_ids"]; json=[receipt objectForKey:@"owner_result_json"];
    if (![committed isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)committed)!=CFBooleanGetTypeID() || [committed boolValue] ||
        ![records isKindOfClass:[NSArray class]] || [records count]!=0U || ![json isKindOfClass:[NSString class]]) return NO;
    owner=[PCTransactionAdapter valueFromBlob:[json UTF8String]];
    if (![owner isKindOfClass:[NSDictionary class]]) return NO;
    ownerOK=[owner objectForKey:@"ok"]; result=[owner objectForKey:@"result"];
    step=[PCTransactionAdapter resultOfTransaction:t step:PCBLM_STEP_OWNER_COMMIT];
    pre=[PCTransactionAdapter resultOfTransaction:t step:PCBLM_STEP_OWNER_PRESTATE]; args=PCIILArguments(layer,t);
    originJSON=[receipt objectForKey:@"origin_arguments_json"];
    if (![result isKindOfClass:[NSDictionary class]] || ![step isKindOfClass:[NSDictionary class]] ||
        ![pre isKindOfClass:[NSDictionary class]] || ![args isKindOfClass:[NSDictionary class]] || ![originJSON isKindOfClass:[NSString class]]) return NO;
    commit=[step objectForKey:@"scientific_commit"];
    origin=[PCTransactionAdapter valueFromBlob:[originJSON UTF8String]];
    marker=[result objectForKey:@"unchanged"]; post=[receipt objectForKey:@"post_fingerprint"]; before=[pre objectForKey:@"prestate"];
    stateID=[args objectForKey:@"state_item_id"]; status=[args objectForKey:@"to_status"];
    if (![owner isKindOfClass:[NSDictionary class]] || ![ownerOK isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)ownerOK)!=CFBooleanGetTypeID() || ![ownerOK boolValue] ||
        ![result isKindOfClass:[NSDictionary class]] || ![step isKindOfClass:[NSDictionary class]] || ![commit isKindOfClass:[NSDictionary class]] ||
        !PCIILReceiptValueEqual([step objectForKey:@"result"],result,nil) || !PCIILReceiptValueEqual([commit objectForKey:@"committed"],committed,nil) ||
        !PCIILReceiptValueEqual([commit objectForKey:@"record_ids"],records,nil) || ![origin isKindOfClass:[NSDictionary class]] ||
        !PCIILReceiptValueEqual([origin objectForKey:@"state_item_id"],[args objectForKey:@"state_item_id"],nil) ||
        !PCIILReceiptValueEqual([origin objectForKey:@"to_status"],[args objectForKey:@"to_status"],nil) ||
        !PCIILReceiptValueEqual([origin objectForKey:@"reason"],[args objectForKey:@"reason"],nil) ||
        !PCIILReceiptValueEqual(([origin objectForKey:@"evidence_refs"]?:[NSArray array]),([args objectForKey:@"evidence_refs"]?:[NSArray array]),nil) ||
        !PCIILReceiptValueEqual(([origin objectForKey:@"successor_state_item_id"]?:@""),([args objectForKey:@"successor_state_item_id"]?:@""),nil) ||
        ![marker isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)marker)!=CFBooleanGetTypeID() || ![marker boolValue] ||
        !PCIILNonEmptyString(before) || ![before isEqual:post] || !PCIILNonEmptyString(stateID) || !PCIILNonEmptyString(status) ||
        ![[result objectForKey:@"stateItemIdentifier"] isEqual:stateID] || ![[result objectForKey:@"status"] isEqual:status] || [result objectForKey:@"transitionIdentifier"]!=nil) return NO;
    now=[layer ownerMutationFingerprintForCapability:@"binary_lab_transition_state" arguments:args];
    if (!PCIILNonEmptyString(now) || [now isEqual:post]) return NO;
    ledger=[[layer manager] beginManagerAuthorityReadScope];
    if (ledger==nil) return NO;
    @try {
        view=[ledger readOnlyTransitionAuthoritySnapshot];
        for (NSDictionary *pair in [view objectForKey:@"transitions"]) {
            NSDictionary *row=[pair objectForKey:@"transition"], *state=[pair objectForKey:@"state"];
            if ([[row objectForKey:@"stateItemIdentifier"] isEqual:stateID] && [[row objectForKey:@"toStatus"] isEqual:status] &&
                [[state objectForKey:@"stateItemIdentifier"] isEqual:stateID]) found=YES;
        }
        found=(found && view!=nil && [ledger authorityReadFailure]==nil && [[layer manager] scientificStoreWriteFenceHolds]);
    } @finally { [[layer manager] endManagerAuthorityReadScope:ledger]; }
    return found;
}

/* Only an established absent source makes a repeated import new work. Other lookup failures remain unknown. */
static BOOL PCIILImportSourceDefinitelyAbsent(PCBinaryLabManager *manager, NSString *capability, NSDictionary *arguments)
{
    NSString *path, *root, *prefix; const char *bytes; struct stat st;
    if ([capability isEqual:@"binary_lab_import"]) {
        id relative=[arguments objectForKey:@"path"];
        if (![relative isKindOfClass:[NSString class]] || [relative length]==0U || [relative hasPrefix:@"/"]) return NO;
        root=[[manager workspaceRoot] stringByStandardizingPath];
        if (![root isKindOfClass:[NSString class]] || [root length]==0U) return NO;
        prefix=([root hasSuffix:@"/"] ? root : [root stringByAppendingString:@"/"]);
        path=[[root stringByAppendingPathComponent:relative] stringByStandardizingPath];
        if (![path hasPrefix:prefix]) return NO;
    } else {
        path=[arguments objectForKey:@"absolute_path"];
        if (![path isKindOfClass:[NSString class]] || ![path hasPrefix:@"/"]) return NO;
        path=[path stringByStandardizingPath];
    }
    bytes=[path fileSystemRepresentation];
    if (bytes==NULL || strlen(bytes)>=PATH_MAX) return NO;
    return (stat(bytes,&st)!=0 && errno==ENOENT);
}

static int PCIILOwnerMutationIdempotent(void *user, const pc_tx_txn *t)
{
    /* The committed mutation is still the owner's current state for this scope: the owner's fingerprint now equals the
     * post-state its receipt recorded.  Any later owner change makes an identical call new work (C02 §4.4). */
    PCInvestigationIntentLayer *layer=(PCInvestigationIntentLayer *)user;
    if (strcmp(t->capability_name,"binary_lab_invalidate_evidence")==0 && t->steps[PCBLM_STEP_OWNER_COMMIT].state==PC_TX_STEP_APPLIED) {
        NSDictionary *step=[PCTransactionAdapter resultOfTransaction:t step:PCBLM_STEP_OWNER_COMMIT];
        if ([step objectForKey:@"recovered_failed_invalidation"]!=nil) {
            if (t->state!=PC_TX_TXN_OPEN) return 0; /* never replay a successful call for the original failed operation */
            NSDictionary *proof=[[layer manager] verifiedFailedInvalidationForTransaction:[NSString stringWithUTF8String:t->transaction_id]];
            return (proof!=nil && [[step objectForKey:@"recovered_failed_invalidation"] isEqual:[proof objectForKey:@"result_sha256"]] &&
                    [[step objectForKey:@"result"] isEqual:[proof objectForKey:@"transition"]] ? 1 : -1);
        }
    }
    NSDictionary *receipt=[[layer manager] ownerMutationReceiptForTransaction:[NSString stringWithUTF8String:t->transaction_id]];
    NSDictionary *outcome=PCIILOwnerReceiptOutcome(layer,t,receipt,NULL);
    NSString *post=(outcome!=nil ? [receipt objectForKey:@"post_fingerprint"] : nil), *now;
    if (outcome==nil && PCIILPrunedNoEffectScopeAdvanced(layer,t,receipt)) return 0;
    /* The last successful unmount leaves a legitimately empty in-memory
     * registry.  It is meaningful only in the process that performed it;
     * an empty legacy or reloaded receipt cannot prove current mount state. */
    if ([post isKindOfClass:[NSString class]] && [post length]==0U && !t->rev5_recovered &&
        t->steps[PCBLM_STEP_OWNER_COMMIT].state==PC_TX_STEP_APPLIED &&
        strcmp(t->capability_name,"binary_lab_unmount_image")==0) {
        now=[layer ownerMutationFingerprintForCapability:@"binary_lab_unmount_image" arguments:PCIILArguments(layer,t)];
        return (now==nil ? -1 : ([now length]==0U ? 1 : 0));
    }
    if (t->rev5_recovered && outcome!=nil &&
        (strcmp(t->capability_name,"binary_lab_import")==0 || strcmp(t->capability_name,"binary_lab_import_external")==0)) {
        NSString *transaction=[NSString stringWithUTF8String:t->transaction_id];
        NSString *capability=[NSString stringWithUTF8String:t->capability_name];
        id runner=[layer inspectionRunner];
        if ([runner respondsToSelector:@selector(verifyPendingImportTransaction:capability:receipt:)] &&
            [runner verifyPendingImportTransaction:transaction capability:capability receipt:receipt]==1) return 1;
    }
    if (![post isKindOfClass:[NSString class]] || [post length]==0U) return -1;
    now=[layer ownerMutationFingerprintForCapability:[NSString stringWithUTF8String:t->capability_name]
                                           arguments:PCIILArguments(layer,t)];
    if (now==nil) return -1;
    if (strcmp(t->capability_name,"binary_lab_import")==0 || strcmp(t->capability_name,"binary_lab_import_external")==0) {
        NSDictionary *args=PCIILArguments(layer,t);
        NSDictionary *identity=[[layer manager] ownerImportSourceIdentityForCapability:[NSString stringWithUTF8String:t->capability_name] arguments:args];
        if (identity==nil) {
            if (PCIILImportSourceDefinitelyAbsent([layer manager], [NSString stringWithUTF8String:t->capability_name], args)) return 0;
            NSString *key=(strcmp(t->capability_name,"binary_lab_import")==0 ? @"path" : @"absolute_path");
            id path=[args objectForKey:key];
            if (![path isKindOfClass:[NSString class]] || [path lengthOfBytesUsingEncoding:NSUTF8StringEncoding]>=PATH_MAX) path=@"(source path unavailable)";
            [layer recordKernelResult:[NSDictionary dictionaryWithObjectsAndKeys:@"OWNER_IDEMPOTENCE_UNAVAILABLE",@"code",
                @"The selected import source identity could not be established; no replay or new import was dispatched.",@"error",
                [NSDictionary dictionaryWithObjectsAndKeys:[NSString stringWithUTF8String:t->capability_name],@"operation",
                    ([path isKindOfClass:[NSString class]]?path:@""),@"source_path",nil],@"host_facts",nil]];
            return -1;   /* unavailable is not evidence of changed source */
        }
        now=[[layer manager] ownerImportFingerprint:now sourceIdentity:identity arguments:args];
        if (now==nil) return -1;
    }
    if ([[outcome objectForKey:@"committed"] boolValue] && strcmp(t->capability_name,"binary_lab_reconcile_investigation_breadth")==0) {
        /* A different current fingerprint means new work, including an unrelated retained write. */
        NSDictionary *result=[outcome objectForKey:@"result"];
        int recordState;
        if (t->steps[PCBLM_STEP_OWNER_COMMIT].state!=PC_TX_STEP_APPLIED || result==nil) return -1;
        recordState=[[layer manager] ownerBreadthReceiptRecordState:[outcome objectForKey:@"record_ids"] result:result];
        if (recordState<0) return -1;
        if (recordState==0) return 0;
        return ([now isEqualToString:post] ? 1 : 0);
    }
    return ([now isEqualToString:post] ? 1 : 0);
}

static int PCIILOwnerMutationStillCurrent(void *user, const pc_tx_txn *t)
{
    /* An OPEN (refused, uncommitted) owner mutation was requested against the owner state journaled in its pre-state.
     * It stays current only while that owner state is unchanged; once the owner state has moved on, the request is
     * moot (the host never applies a model's mutation to a state the model did not act on). */
    PCInvestigationIntentLayer *layer=(PCInvestigationIntentLayer *)user;
    if (strcmp(t->capability_name,"binary_lab_invalidate_evidence")==0 && t->steps[PCBLM_STEP_OWNER_COMMIT].state==PC_TX_STEP_APPLIED) {
        NSDictionary *step=[PCTransactionAdapter resultOfTransaction:t step:PCBLM_STEP_OWNER_COMMIT];
        if ([step objectForKey:@"recovered_failed_invalidation"]!=nil)
            return ([[layer manager] verifiedFailedInvalidationForTransaction:[NSString stringWithUTF8String:t->transaction_id]]!=nil ? 1 : -1);
    }
    NSString *prestate, *now;
    if (t->steps[PCBLM_STEP_OWNER_PRESTATE].state!=PC_TX_STEP_APPLIED) return 1;   /* nothing requested yet */
    prestate=[PCIILDictionary([PCTransactionAdapter resultOfTransaction:t step:PCBLM_STEP_OWNER_PRESTATE]) objectForKey:@"prestate"];
    now=[layer ownerMutationFingerprintForCapability:[NSString stringWithUTF8String:t->capability_name]
                                           arguments:PCIILArguments(layer,t)];
    if (![prestate isKindOfClass:[NSString class]] || ![now isKindOfClass:[NSString class]]) return -1;
    return [now isEqualToString:prestate] ? 1 : 0;
}

static char *PCIILOwnerMutationCompose(void *user, const pc_tx_txn *t)
{
    (void)user;
    return [PCTransactionAdapter newBlobForValue:
        [PCIILDictionary([PCTransactionAdapter resultOfTransaction:t step:PCBLM_STEP_OWNER_COMMIT]) objectForKey:@"result"]];
}

@implementation PCInvestigationIntentLayer (PCSettlementContinuation)
/* Read-only owner facts for the conductor's common readiness decision. A
 * legitimate model question is neither a completed transaction nor an unknown
 * applied effect. Declared step waits use their existing typed owner receipts
 * in the conductor instead of being inferred from PENDING here. */
- (BOOL)continuationIsProvenForTransaction:(const pc_tx_txn *)t retainedRefusal:(NSDictionary *)refusal
{
    pc_tx_engine *engine=PCIILEngine(self);
    const pc_tx_capability *cap=(engine!=NULL && t!=NULL ? pc_tx_find_capability(engine,t->capability_name) : NULL);
    int pending=-1;
    BOOL ownerRecord=NO, refused=NO;
    if (cap==NULL || cap->steps!=pc_acq_steps || cap->step_count!=PC_ACQ_STEP_COUNT ||
        !pc_acq_is_family_capability(t->capability_name) || t->state!=PC_TX_TXN_OPEN || t->wait_dependency_active ||
        ![[self manager] scientificStoreWriteFenceHolds]) return NO;
    for (int i=0;i<cap->step_count;i++) {
        if (t->steps[i].state==PC_TX_STEP_PENDING) { if (pending<0) pending=i; }
        else if (t->steps[i].state==PC_TX_STEP_REFUSED && pending<0) { pending=i; refused=YES; }
        else if (t->steps[i].state!=PC_TX_STEP_APPLIED || pending>=0) return NO;
        if (t->steps[i].record_id[0]!='\0') ownerRecord=YES;
    }
    if (pending<0) return NO; /* all-applied OPEN first needs finalization */
    /* run_step records REFUSED only for a routed scientific refusal.  At
     * preflight the ordered, record-free prefix proves no acquisition was
     * published, including after reopening when the envelope is unavailable. */
    if (refused && pending==PC_ACQ_STEP_PREFLIGHT && !ownerRecord)
        return [[self manager] scientificStoreWriteFenceHolds];
    if (!refused && pending<=PC_ACQ_STEP_COMMIT_SUPERSEDE && !ownerRecord)
        return [[self manager] scientificStoreWriteFenceHolds]; /* pure prefix */
    if (!refused && pending==PC_ACQ_STEP_COMMIT_REQUEST && strcmp(t->capability_name,PC_ACQ_CAPABILITY)==0) {
        NSDictionary *pre=PCIILBlob(t,PC_ACQ_STEP_PREFLIGHT), *eff=PCIILDictionary([pre objectForKey:@"effective"]);
        NSDictionary *journal=PCIILBlob(t,PC_ACQ_STEP_COMMIT_CHANNEL_REVIEW);
        NSString *record=PCIILString(t->steps[PC_ACQ_STEP_COMMIT_CHANNEL_REVIEW].record_id);
        BOOL uncertain=NO, datesOK=YES;
        NSDictionary *retained=[[self manager] intentLayerCurrentResolutionChannelReviewForGapIdentifier:[eff objectForKey:@"gap_id"] uncertain:&uncertain];
        if (uncertain || !PCIILNonEmptyString(record) || ![record isEqual:[retained objectForKey:@"reviewIdentifier"]] ||
            ![[retained objectForKey:@"ownerTransactionIdentifier"] isEqual:PCIILString(t->transaction_id)] ||
            ![PCInvestigationIntentLayer receiptHistoricalStepValue:journal matchesOwnerValue:PCIILOwnerResultDates(retained,&datesOK)] || !datesOK || !PCIILReviewMatchesIntent(retained,eff) ||
            pc_tx_verify_retained_step_record_guarded(engine,t->transaction_id,t->capability_name,PC_ACQ_STEP_COMMIT_CHANNEL_REVIEW,t->steps[PC_ACQ_STEP_COMMIT_CHANNEL_REVIEW].record_id)!=1) return NO;
        NSDictionary *again=[[self manager] intentLayerCurrentResolutionChannelReviewForGapIdentifier:[eff objectForKey:@"gap_id"] uncertain:&uncertain];
        return !uncertain && [retained isEqual:again] && [[self manager] scientificStoreWriteFenceHolds];
    }
    if (pending==PC_ACQ_STEP_PACKET_COMPILE && strcmp(t->capability_name,PC_ACQ_CAPABILITY)==0) {
        NSString *requestID=PCIILRequestIdentifier(t);
        NSDictionary *authority=[[self manager] intentLayerRequestReplayAuthorityForIdentifier:requestID];
        NSDictionary *plan=PCIILBlob(t,PC_ACQ_STEP_COMMIT_PLAN), *committed=PCIILBlob(t,PC_ACQ_STEP_COMMIT_REQUEST);
        BOOL uncertain=YES;
        if (![requestID isEqual:PCIILString(t->steps[PC_ACQ_STEP_COMMIT_REQUEST].record_id)] ||
            !PCIILRequestMatchesIntent([authority objectForKey:@"record"],PCIILIdentityArguments(self,t),plan,PCIILArray([plan objectForKey:@"requestedPaths"])) ||
            !PCIILRequestMatchesIntent(committed,PCIILIdentityArguments(self,t),plan,PCIILArray([plan objectForKey:@"requestedPaths"]))) return NO;
        if ([[authority objectForKey:@"state"] isEqual:@"CURRENT"]) {
            if (refusal==nil || ![[self manager] receiptOptionalAcquisitionCompileRefusal:refusal transaction:t]) return NO;
            return [authority isEqual:[[self manager] intentLayerRequestReplayAuthorityForIdentifier:requestID]] && [[self manager] scientificStoreWriteFenceHolds];
        }
        if (![[authority objectForKey:@"state"] isEqual:@"CLOSED"]) return NO;
        {   /* the owner lawfully closed this request (supersession by a later request, model abandonment, review rejection):
             * this unfinished attempt is moot, exactly as the owner's still_current predicate reports. */
            NSDictionary *closed=[authority objectForKey:@"record"];
            NSString *closure=[closed objectForKey:@"abandonReasonClass"];
            if ([[closed objectForKey:@"state"] isEqual:@"ABANDONED"] && PCIILNonEmptyString(closure) && ![closure isEqual:@"ACQUISITION_CAPABILITY_EXHAUSTED"])
                return [authority isEqual:[[self manager] intentLayerRequestReplayAuthorityForIdentifier:requestID]] && [[self manager] scientificStoreWriteFenceHolds];
        }
        if (refused) return NO;
        NSDictionary *exhausted=[[self manager] intentLayerRetainedExhaustionForRequestIdentifier:requestID uncertain:&uncertain];
        if (uncertain || exhausted==nil) return NO;
        NSDictionary *again=[[self manager] intentLayerRetainedExhaustionForRequestIdentifier:requestID uncertain:&uncertain];
        return !uncertain && [exhausted isEqual:again] &&
            [authority isEqual:[[self manager] intentLayerRequestReplayAuthorityForIdentifier:requestID]] && [[self manager] scientificStoreWriteFenceHolds];
    }
    if (refused && (pending!=PC_ACQ_STEP_PACKET_REVIEW ||
        ![[refusal objectForKey:@"code"] isEqual:@"ACQ_MODEL_REVIEW_DRAFT_PREDATES_PHASE_RULES"] ||
        PCRefusalProvenanceOf(refusal)!=PC_PROV_MODEL_INPUT || PCRefusalDispositionOf(refusal)!=PC_DISP_SCIENTIFIC ||
        PCRefusalMutationOf(refusal)!=PC_MUT_NONE)) return NO;
    if ((pending!=PC_ACQ_STEP_PACKET_DECISION && pending!=PC_ACQ_STEP_PACKET_REVIEW) ||
        !PCIILPacketDecisionIsModels(t,PCIILArguments(self,t))) return NO;
    NSDictionary *authority=[[self manager] intentLayerRequestReplayAuthorityForIdentifier:PCIILRequestIdentifier(t)];
    NSDictionary *plan=PCIILBlob(t,PC_ACQ_STEP_COMMIT_PLAN);
    if (![[authority objectForKey:@"state"] isEqual:@"CURRENT"] ||
        !PCIILRequestMatchesIntent([authority objectForKey:@"record"],PCIILIdentityArguments(self,t),plan,PCIILArray([plan objectForKey:@"requestedPaths"])) ||
        ![[self manager] receiptPendingAcquisitionTransaction:t]) return NO;
    return [authority isEqual:[[self manager] intentLayerRequestReplayAuthorityForIdentifier:PCIILRequestIdentifier(t)]] &&
        [[self manager] scientificStoreWriteFenceHolds];
}
@end
