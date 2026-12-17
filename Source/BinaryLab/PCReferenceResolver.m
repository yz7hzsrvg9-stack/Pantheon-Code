#import "PCReferenceResolver.h"
#import "PCBinaryLabManager.h"
#import "PCBinaryLabTargetProfileAuthority.h"
#import "../Tools/PCRefusalDeclaration.h"

static BOOL PCReferenceNonEmptyString(id value)
{
    return ([value isKindOfClass:[NSString class]] && [(NSString *)value length] > 0U);
}

static NSString *PCReferenceCanonicalSentinel(id value)
{
    if (![value isKindOfClass:[NSString class]]) return nil;
    NSString *trimmed=[(NSString *)value stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    NSString *lower=[trimmed lowercaseString];
    /* Gate 1 (Stage 2d): @pending and @latest_revision resolved against the host's pending reconciliation-trigger set, which no longer
     * exists (it was management state: nothing refused on it and nothing now writes it); they are not sentinels any more, and a
     * literal "@pending" in trigger_ids is an unknown identifier (A1) like any other. */
    if ([lower isEqualToString:@"@gap"] || [lower isEqualToString:@"@current"])
        return lower;
    return nil;
}

static NSString *PCReferenceStringOrEmpty(id value)
{
    return ([value isKindOfClass:[NSString class]] ? (NSString *)value : @"");
}

static NSString *PCReferenceUpperTrimmed(id value)
{
    if (![value isKindOfClass:[NSString class]]) return @"";
    return [[(NSString *)value stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] uppercaseString];
}

/* G5C16 provenance A.2 row PCReferenceFailure (amend-provenance §1.1, §3.2): the resolver's failure keeps its outcomeClass
 * and problems/hostKnownValues/resolvedCall/guidance fields, and **adds** an explicit provenance and disposition (enum
 * literals at every call site).  The declaration fields come from PCRefusalModel; emitter REFERENCE_RESOLVER. */
static NSDictionary *PCReferenceFailureExtras(NSString *outcomeClass, NSDictionary *declared, NSArray *problems,
                                              NSDictionary *hostKnownValues)
{
    NSString *error=[declared objectForKey:@"error"];
    return PCRefusalWithExtras(declared,[NSDictionary dictionaryWithObjectsAndKeys:
        @"binary_lab_reference_resolution",@"action",
        (PCReferenceNonEmptyString(outcomeClass)?outcomeClass:@"MALFORMED"),@"outcomeClass",
        ([problems isKindOfClass:[NSArray class]]?problems:[NSArray array]),@"problems",
        ([hostKnownValues isKindOfClass:[NSDictionary class]]?hostKnownValues:[NSDictionary dictionary]),@"hostKnownValues",
        [NSDictionary dictionary],@"resolvedCall",
        (PCReferenceNonEmptyString(error)?error:@"Reference resolution failed."),@"guidance",
        nil]);
}

static NSDictionary *PCReferenceFailure(NSString *outcomeClass,
                                     NSString *code,
                                     int provenance,
                                     int disposition,
                                     NSString *message,
                                     NSArray *problems,
                                     NSDictionary *hostKnownValues)
{
    return PCReferenceFailureExtras(outcomeClass,
        PCRefusalModel(@"REFERENCE_RESOLVER",(PCReferenceNonEmptyString(code)?code:@"REFERENCE_ARGUMENTS_MALFORMED"),
            provenance,disposition,(PCReferenceNonEmptyString(message)?message:@"Reference resolution failed.")),
        problems,hostKnownValues);
}

/* amend-provenance §1.1: the Host variant; provenance HOST, disposition 2, outcomeClass HOST_INCONSISTENCY. */
static NSDictionary *PCReferenceHostFault(NSString *code, NSString *invariant, NSDictionary *facts, NSString *message)
{
    return PCReferenceFailureExtras(@"HOST_INCONSISTENCY",PCRefusalHost(@"REFERENCE_RESOLVER",code,invariant,facts,message),
        nil,facts);
}

static void PCReferenceAddProblem(NSMutableArray *problems, NSString *code, NSString *field, NSString *message)
{
    NSMutableDictionary *problem=[NSMutableDictionary dictionaryWithObjectsAndKeys:
        (PCReferenceNonEmptyString(code)?code:@"REFERENCE_ARGUMENTS_MALFORMED"),@"code",
        (PCReferenceNonEmptyString(message)?message:@"Invalid reference."),@"message",nil];
    if (PCReferenceNonEmptyString(field)) [problem setObject:field forKey:@"field"];
    [problems addObject:problem];
}

static BOOL PCReferenceStringHasPrefix(id value, NSString *prefix)
{
    return ([value isKindOfClass:[NSString class]] && [(NSString *)value hasPrefix:prefix] && [(NSString *)value length] > [prefix length]);
}

/* Explicit capability/path inventory; components are compared separately so authored keys containing punctuation stay literal. */
static const char * const PCReferencePaths[][3]={
    {"binary_lab_reconstruction_status", "origin_gap_id", "GAP-"},
    {"binary_lab_plan_reconstruction", "origin_gap_id", "GAP-"},
    {"binary_lab_plan_reconstruction", "target_evidence_refs[]", "EVD-"},
    {"binary_lab_plan_reconstruction", "interface_delta_rows[].reference_evidence_refs[]", "EVD-"},
    {"binary_lab_plan_reconstruction", "interface_delta_rows[].target_evidence_refs[]", "EVD-"},
    {"binary_lab_plan_reconstruction", "interface_delta_rows[].incompatibility_evidence_refs[]", "EVD-"},
    {"binary_lab_plan_reconstruction", "reference_components[].evidence_refs[]", "EVD-"},
    {"binary_lab_validate_reconstruction_spec", "plan_id", "RPLAN-"},
    {"binary_lab_validate_reconstruction_spec", "transformation_units[].reference_behavior_evidence_refs[]", "EVD-"},
    {"binary_lab_validate_reconstruction_spec", "transformation_units[].target_requirement_evidence_refs[]", "EVD-"},
    {"binary_lab_validate_reconstruction_spec", "transformation_units[].incompatibility_evidence_refs[]", "EVD-"},
    {"binary_lab_validate_reconstruction_spec", "transformation_units[].interface_delta_row_ids[]", ""},
    {"binary_lab_construct_evidence_bound_candidate", "specification_id", "RSPEC-"},
    {"binary_lab_construct_evidence_bound_candidate", "source_files[].transformation_ids[]", ""},
    {"binary_lab_qualify_reconstructed_candidate", "candidate_id", "RCAND-"},
    {"binary_lab_qualify_reconstructed_candidate", "static_evidence_refs[]", "EVD-"},
    {"binary_lab_classify_kext_unsatisfied_symbols", "corroborating_evidence_id", "EVD-"},
    {"binary_lab_qualify_negative_claim", "concrete_evidence_refs[]", "EVD-"},
    {"binary_lab_qualify_negative_claim", "coverage_evidence_refs[]", "EVD-"},
    {"binary_lab_qualify_negative_claim", "candidate_dispositions[].evidence_refs[]", "EVD-"},
    {"binary_lab_qualify_verification_basis", "origin_gap_id", "GAP-"},
    {"binary_lab_qualify_verification_basis", "evidence_refs[]", "EVD-"},
    {"binary_lab_qualify_verification_basis", "verification_basis.concrete_evidence_refs[]", "EVD-"},
    {"binary_lab_record_state", "evidence_refs[]", "EVD-"},
    {"binary_lab_record_state", "verification_basis.concrete_evidence_refs[]", "EVD-"},
    {"binary_lab_transition_state", "evidence_refs[]", "EVD-"},
    {"binary_lab_transition_state", "verification_basis.concrete_evidence_refs[]", "EVD-"},
    {"binary_lab_qualify_verification_basis", "verification_basis.limitations[].accounted_by_ids[]", "GAP-"},
    {"binary_lab_record_state", "verification_basis.limitations[].accounted_by_ids[]", "GAP-"},
    {"binary_lab_transition_state", "verification_basis.limitations[].accounted_by_ids[]", "GAP-"},
    {"binary_lab_qualify_verification_basis", "verification_basis.hardware_profile_ids[]", ""},
    {"binary_lab_record_state", "verification_basis.hardware_profile_ids[]", ""},
    {"binary_lab_transition_state", "verification_basis.hardware_profile_ids[]", ""},
    {"binary_lab_request_capability", "origin_gap_id", "GAP-"},
    {"binary_lab_request_capability", "direction_id", "DIR-"},
    {"binary_lab_record_conclusion", "direction_id", "DIR-"},
    {"binary_lab_request_user_test", "direction_id", "DIR-"},
    {"binary_lab_record_conclusion", "evidence[].evidence_id", "EVD-"},
    {"binary_lab_record_conclusion", "open_questions[].assignment_scope_id", ""},
    {"binary_lab_record_conclusion", "supersessions[].deliverable_id", ""},
    {"binary_lab_record_conclusion", "supersessions[].alternative_request_id", ""},
    {"binary_lab_working_state", "relevant_state_item_ids[]", "STATE-"},
    {"binary_lab_create_framework", "evidence_refs[]", "EVD-"},
    {"binary_lab_record_hypothesis_contract", "origin_evidence_refs[]", "EVD-"},
    {"binary_lab_record_hypothesis_contract", "evidence_refs[]", "EVD-"},
    {"binary_lab_record_hypothesis_contract", "framework_id", "FRAME-"},
    {"binary_lab_record_evidence_interpretation", "framework_id", "FRAME-"},
    {"binary_lab_record_test_contract", "framework_id", "FRAME-"},
    {"binary_lab_revalidate_test_contract", "framework_id", "FRAME-"},
    {"binary_lab_record_hypothesis_relation", "source_hypothesis_id", "HYP-"},
    {"binary_lab_record_hypothesis_relation", "target_hypothesis_id", "HYP-"},
    {"binary_lab_record_hypothesis_relation", "supersedes_relation_id", "HREL-"},
    {"binary_lab_record_hypothesis_relation", "evidence_refs[]", "EVD-"},
    {"binary_lab_record_evidence_interpretation", "evidence_id", "EVD-"},
    {"binary_lab_record_evidence_interpretation", "affected_hypothesis_ids[]", "HYP-"},
    {"binary_lab_record_test_contract", "evidence_refs[]", "EVD-"},
    {"binary_lab_record_test_contract", "hypothesis_ids[]", "HYP-"},
    {"binary_lab_revalidate_test_contract", "test_id", "TEST-"},
    {"binary_lab_reconcile_investigation_breadth", "source_coverage[].id", "SRC-"},
    {"binary_lab_reconcile_investigation_breadth", "source_coverage[].framework_dimension_ids[]", "DIM-"},
    {"binary_lab_reconcile_investigation_breadth", "evidence_gaps[].framework_dimension_ids[]", "DIM-"},
    {"binary_lab_reconcile_investigation_breadth", "source_coverage[].evidence_refs[]", "EVD-"},
    {"binary_lab_reconcile_investigation_breadth", "source_coverage[].demotion_basis.evidence_refs[]", "EVD-"},
    {"binary_lab_reconcile_investigation_breadth", "disposition_statements[].evidence_refs[]", "EVD-"},
    {"binary_lab_reconcile_investigation_breadth", "evidence_gaps[].evidence_refs[]", "EVD-"},
    {"binary_lab_reconcile_investigation_breadth", "evidence_gaps[].demotion_basis.evidence_refs[]", "EVD-"},
    {"binary_lab_reconcile_investigation_breadth", "evidence_gaps[].resolution_basis.evidence_refs[]", "EVD-"},
    {"binary_lab_reconcile_investigation_breadth", "disposition_statements[].gap_ids[]", "GAP-"},
    {"binary_lab_reconcile_investigation_breadth", "evidence_gaps[].id", "GAP-"},
    {"binary_lab_reconcile_investigation_breadth", "evidence_gaps[].origin_gap_id", "GAP-"},
    {"binary_lab_reconcile_investigation_breadth", "evidence_gaps[].related_parent_gap_id", "GAP-"},
    {"binary_lab_reconcile_investigation_breadth", "evidence_gaps[].linked_successor_gap_id", "GAP-"},
    {"binary_lab_reconcile_investigation_breadth", "evidence_gaps[].resolution_basis.gap_id", "GAP-"},
    {"binary_lab_reconcile_investigation_breadth", "evidence_gaps[].hypothesis_ids[]", "HYP-"},
    {"binary_lab_reconcile_investigation_breadth", "evidence_gaps[].hypothesis_predictions[].hypothesis_id", "HYP-"},
    {"binary_lab_reconcile_investigation_breadth", "disposition_statements[].subject_id", "HYP-"},
    {"binary_lab_reconcile_investigation_breadth", "evidence_gaps[].material_avenue_ids[]", ""},
    {"binary_lab_record_state", "dependency_state_item_ids[]", "STATE-"},
    {"binary_lab_transition_state", "state_item_id", "STATE-"},
    {"binary_lab_transition_state", "successor_state_item_id", "STATE-"},
    {"binary_lab_record_experiment", "hypothesis_state_item_id", "STATE-"},
    {"binary_lab_record_experiment", "evidence_refs[]", "EVD-"},
    {"binary_lab_check_pathway", "state_item_ids[]", "STATE-"},
    {"binary_lab_read_ledger_item", "identifier", ""},
    {"binary_lab_invalidate_evidence", "evidence_id", "EVD-"},
    {"binary_lab_invalidate_evidence", "evidence_refs[]", "EVD-"},
    {"binary_lab_create_repair_candidate", "evidence_refs[]", "EVD-"},
    {"binary_lab_evidence_status", "evidence_request_id", "REQ-"},
    {"binary_lab_withdraw_evidence_request", "evidence_request_id", "REQ-"},
    {"binary_lab_repair_acquisition_packet", "evidence_request_id", "REQ-"},
    {"binary_lab_request_user_test", "test_contract_id", "TEST-"},
    {"binary_lab_request_user_test", "deliverable_id", ""},
    {"binary_lab_record_user_test_result", "request_id", "UTEST-"},
    {"binary_lab_capture_web_evidence", "research_scope_identifier", "GAP-"},
    {"binary_lab_classify_ppc_failure_observation", "crash_evidence_identifier", ""},
    {"binary_lab_revise_hypothesis", "hypothesis_id", "HYP-"},
    {"binary_lab_revise_hypothesis", "successor_hypothesis_id", "HYP-"},
    {"binary_lab_revise_hypothesis", "evidence_refs[]", "EVD-"},
    {"binary_lab_revise_hypothesis", "open_question_delta.carry_ids[]", "OQ-"},
    {"binary_lab_revise_hypothesis", "open_question_delta.dispositions[].open_question_id", "OQ-"},
    {"binary_lab_revise_hypothesis", "open_question_dispositions[].open_question_id", "OQ-"},
    {"binary_lab_revise_hypothesis", "open_question_delta.dispositions[].resolution_gap_id", "GAP-"},
    {"binary_lab_revise_hypothesis", "open_question_dispositions[].resolution_gap_id", "GAP-"},
    {"binary_lab_revise_hypothesis", "open_question_delta.dispositions[].evidence_refs[]", "EVD-"},
    {"binary_lab_revise_hypothesis", "open_question_dispositions[].evidence_refs[]", "EVD-"},
    {"binary_lab_reconcile_epistemic_impact", "impact.hypotheses_strengthened[]", "HYP-"},
    {"binary_lab_reconcile_epistemic_impact", "impact.hypotheses_weakened[]", "HYP-"},
    {"binary_lab_reconcile_epistemic_impact", "impact.hypotheses_disproved[]", "HYP-"},
    {"binary_lab_reconcile_epistemic_impact", "impact.hypotheses_reopened[]", "HYP-"},
    {"binary_lab_reconcile_epistemic_impact", "impact.hypotheses_superseded[]", "HYP-"},
    {"binary_lab_reconcile_epistemic_impact", "impact.hypotheses_unchanged[]", "HYP-"},
    {"binary_lab_reconcile_epistemic_impact", "impact.critical_blockers_clear_basis[]", "EVD-"},
    {"binary_lab_reconcile_epistemic_impact", "next_frontier_classifications[].demotion_basis.evidence_refs[]", "EVD-"},
    {"binary_lab_reconcile_epistemic_impact", "next_frontier_classifications[].frontier_entry_id", "NF-"},
    {"binary_lab_reconcile_epistemic_impact", "next_frontier_classifications[].accounted_by_ids[]", ""},
    {"binary_lab_review_repair_packet", "acquisition_packet_id", "ACQ2-"},
    {"binary_lab_review_repair_packet", "contract_reviews[].contract_id", "CONTRACT-"},
    {"binary_lab_review_repair_packet", "contract_reviews[].satisfaction_element_reviews[].satisfaction_element_id", "SAT-"},
    {"binary_lab_review_repair_packet", "contract_reviews[].satisfaction_element_reviews[].operation_ids[]", "OP-"},
    {"binary_lab_review_repair_packet", "contract_reviews[].satisfaction_element_reviews[].packet_guarantee_refs[]", ""},
    {"binary_lab_request_kext_decompilation", "source_evidence_id", "EVD-"},
    {"binary_lab_read_decompilation", "evidence_id", "EVD-"},
    {"binary_lab_request_external_evidence", "acquisition.channel_review.evidence_refs[]", "EVD-"},
    {"binary_lab_request_external_evidence", "acquisition.supersedes_request_id", ""},
    {"binary_lab_request_external_evidence", "gap_id", "GAP-"},
    {"binary_lab_request_external_evidence", "evidence_items[].evidence_gap_ids[]", "GAP-"},
    {"binary_lab_request_external_evidence", "evidence_items[].carry_forward_contract_id", "CONTRACT-"},
    {"binary_lab_request_external_evidence", "evidence_items[].equivalence_override.prior_specimen_contract_id", "CONTRACT-"},
    {"binary_lab_request_external_evidence", "evidence_items[].equivalence_override.current_specimen_contract_id", "CONTRACT-"},
    {"binary_lab_request_external_evidence", "evidence_items[].equivalence_override.prior_result_manifest_id", ""},
    {"binary_lab_request_external_evidence", "evidence_items[].equivalence_override.prior_specimen_result_manifest_id", ""},
    {"binary_lab_request_external_evidence", "evidence_items[].equivalence_override.current_specimen_result_manifest_id", ""},
    {"binary_lab_request_external_evidence", "evidence_items[].equivalence_override.state_change_result_manifest_id", ""},
    {"binary_lab_request_external_evidence", "evidence_need_id", ""},
    {"binary_lab_request_external_evidence", "packet_review.contract_reviews[].contract_id", ""},
    {"binary_lab_request_external_evidence", "packet_review.contract_reviews[].satisfaction_element_reviews[].satisfaction_element_id", ""},
    {"binary_lab_request_external_evidence", "packet_review.contract_reviews[].satisfaction_element_reviews[].operation_ids[]", ""},
    {"binary_lab_request_external_evidence", "packet_review.contract_reviews[].satisfaction_element_reviews[].packet_guarantee_refs[]", ""},
    {"__external_plan", "environment", ""},
    {"__external_plan", "evidence_items[].evidence_gap_ids[]", "GAP-"},
    {"binary_lab_revise_hypothesis", "__pantheon_carry_ids[]", "OQ-"},
    {NULL,NULL,NULL}
};
static NSArray *PCReferenceDeclarations(void)
{
    static NSArray *declarations=nil;
    @synchronized([PCReferenceResolver class]) {
        if (declarations==nil) {
            NSMutableArray *all=[NSMutableArray array]; unsigned int i;
            for (i=0U;PCReferencePaths[i][0]!=NULL;i++) {
                NSString *pattern=[[NSString stringWithUTF8String:PCReferencePaths[i][1]] stringByReplacingOccurrencesOfString:@"[]" withString:@".[]"];
                NSMutableArray *components=[NSMutableArray array];
                for (NSString *component in [pattern componentsSeparatedByString:@"."])
                    [components addObject:([component isEqual:@"[]"] ? (id)[NSNull null] : (id)component)];
                [all addObject:[NSArray arrayWithObjects:[NSString stringWithUTF8String:PCReferencePaths[i][0]],components,[NSString stringWithUTF8String:PCReferencePaths[i][2]],nil]];
            }
            declarations=[all copy];
        }
    }
    return declarations;
}
static BOOL PCReferenceMayContain(NSString *tool, NSArray *path)
{
    for (NSArray *row in PCReferenceDeclarations()) {
        NSArray *declared=[row objectAtIndex:1];
        if (![tool isEqual:[row objectAtIndex:0]] || [path count]>[declared count]) continue;
        BOOL matches=YES;
        for (NSUInteger i=0U;i<[path count];i++) if (![[path objectAtIndex:i] isEqual:[declared objectAtIndex:i]]) { matches=NO; break; }
        if (matches) return YES;
    }
    return NO;
}
static NSString *PCReferencePathPrefix(NSString *tool, NSArray *path, NSDictionary *parent)
{
    for (NSArray *row in PCReferenceDeclarations()) {
        if (![tool isEqual:[row objectAtIndex:0]] || ![path isEqual:[row objectAtIndex:1]]) continue;
        if ([tool isEqual:@"binary_lab_reconcile_investigation_breadth"] && [[path lastObject] isEqual:@"subject_id"] &&
            ![PCReferenceUpperTrimmed([parent objectForKey:@"subject_kind"]) isEqual:@"HYPOTHESIS"]) return nil;
        return [row objectAtIndex:2];
    }
    return nil;
}
static BOOL PCReferenceHasMarker(id object, NSString *tool, NSArray *path, NSDictionary *parent)
{
    if (!PCReferenceMayContain(tool,path)) return NO;
    if ([object isKindOfClass:[NSDictionary class]]) {
        for (id key in object) if ([key isKindOfClass:[NSString class]] &&
            PCReferenceHasMarker([object objectForKey:key],tool,[path arrayByAddingObject:key],object)) return YES;
    } else if ([object isKindOfClass:[NSArray class]]) {
        for (id child in object) if (PCReferenceHasMarker(child,tool,[path arrayByAddingObject:[NSNull null]],parent)) return YES;
    } else if (PCReferencePathPrefix(tool,path,parent)!=nil && PCReferenceCanonicalSentinel(object)!=nil) return YES;
    return NO;
}
static void PCReferenceCollectNamespaceProblems(id object, NSString *tool, NSArray *path, NSString *display, NSDictionary *parent, NSMutableArray *problems)
{
    if (!PCReferenceMayContain(tool,path)) return;
    if ([object isKindOfClass:[NSDictionary class]]) {
        for (id key in object) if ([key isKindOfClass:[NSString class]]) {
            NSString *shown=([tool isEqual:@"binary_lab_revise_hypothesis"] && [path count]==0U && [key isEqual:@"__pantheon_carry_ids"] ? @"open_question_delta.carry_ids" : key);
            PCReferenceCollectNamespaceProblems([object objectForKey:key],tool,[path arrayByAddingObject:key],([display length] ? [NSString stringWithFormat:@"%@.%@",display,shown] : shown),object,problems);
        }
    } else if ([object isKindOfClass:[NSArray class]]) {
        NSUInteger index=0U; for (id child in object) {
            PCReferenceCollectNamespaceProblems(child,tool,[path arrayByAddingObject:[NSNull null]],[NSString stringWithFormat:@"%@[%lu]",display,(unsigned long)index++],parent,problems);
        }
    } else {
        NSString *expected=PCReferencePathPrefix(tool,path,parent), *sentinel=PCReferenceCanonicalSentinel(object);
        if (expected==nil) return;
        if (sentinel!=nil) PCReferenceAddProblem(problems,@"REFERENCE_SENTINEL_UNSUPPORTED",display,@"This reference marker cannot be resolved for the named field.");
        else if ([expected length]>0U && [object isKindOfClass:[NSString class]] && [object length]>0U && !PCReferenceStringHasPrefix(object,expected))
            PCReferenceAddProblem(problems,@"REFERENCE_NAMESPACE_MISMATCH",display,[NSString stringWithFormat:@"%@ requires a %@ identity; received %@.",display,expected,object]);
    }
}

@interface PCReferenceResolver (Private)
- (id)resolvedObject:(id)object key:(NSString *)key tool:(NSString *)tool path:(NSArray *)path display:(NSString *)display parent:(NSDictionary *)parent snapshot:(NSDictionary *)snapshot substitutions:(NSMutableDictionary *)substitutions problems:(NSMutableArray *)problems;
- (NSDictionary *)resolvePlanArguments:(NSDictionary *)arguments snapshot:(NSDictionary *)snapshot substitutions:(NSMutableDictionary *)substitutions;
- (NSDictionary *)resolveArguments:(NSDictionary *)arguments forToolName:(NSString *)toolName externalInterventionPlan:(BOOL)externalInterventionPlan;
- (NSDictionary *)resolveHypothesisRevisionArguments:(NSDictionary *)arguments snapshot:(NSDictionary *)snapshot substitutions:(NSMutableDictionary *)substitutions;
- (NSDictionary *)resolveFrontierClassificationArguments:(NSDictionary *)arguments snapshot:(NSDictionary *)snapshot substitutions:(NSMutableDictionary *)substitutions;
@end

/* A3 R3 (G4, Charter "records are information"): the plan's target environment.  An environment the model states explicitly always
 * stands: a cited gap's retained environment never overwrites it and is only noted when it differs.  The host fills the
 * environment from the cited gaps when the model asked for it (@gap) or left it empty, and then only when they name exactly one
 * retained environment (host bookkeeping).  NO: @gap, or an omitted environment, with cited gaps naming several environments
 * (or, for @gap, none) -- there is nothing unambiguous to fill.  An omitted environment with no retained one is left empty for
 * the planner's own A1 field check. */
static BOOL PCReferencePlanEnvironment(NSString *submitted, BOOL asksGap, NSArray *gapEnvironments, NSString **environment, NSString **notes)
{
    NSUInteger i, n=[gapEnvironments count];
    *environment=nil; *notes=nil;
    if (!asksGap && [submitted isKindOfClass:[NSString class]] && [submitted length]>0U) {
        NSString *differing=nil;
        for (i=0U; i<n; i++) {
            NSString *retained=[gapEnvironments objectAtIndex:i];
            if ([retained isEqualToString:submitted]) continue;
            differing=(differing==nil ? retained : [[differing stringByAppendingString:@"; "] stringByAppendingString:retained]);
        }
        *environment=submitted;
        if (differing!=nil) *notes=[@"cited GAP retained environment: " stringByAppendingString:differing];
        return YES;
    }
    if (n==1U) { *environment=[gapEnvironments objectAtIndex:0U]; return YES; }
    return (n==0U && !asksGap);
}

@implementation PCReferenceResolver

- (id)initWithBinaryLabManager:(PCBinaryLabManager *)manager
{
    self=[super init];
    if (self) _manager=[manager retain];
    return self;
}

+ (BOOL)objectContainsSentinelMarker:(id)object
{
    if (PCReferenceCanonicalSentinel(object)!=nil) return YES;
    if ([object isKindOfClass:[NSDictionary class]]) {
        NSEnumerator *oe=[[(NSDictionary *)object allValues] objectEnumerator]; id child=nil;
        while((child=[oe nextObject])!=nil) if ([self objectContainsSentinelMarker:child]) return YES;
    } else if ([object isKindOfClass:[NSArray class]]) {
        NSEnumerator *oe=[(NSArray *)object objectEnumerator]; id child=nil;
        while((child=[oe nextObject])!=nil) if ([self objectContainsSentinelMarker:child]) return YES;
    }
    return NO;
}

- (id)resolvedObject:(id)object key:(NSString *)key tool:(NSString *)tool path:(NSArray *)path display:(NSString *)display parent:(NSDictionary *)parent snapshot:(NSDictionary *)snapshot substitutions:(NSMutableDictionary *)substitutions problems:(NSMutableArray *)problems
{
    if (!PCReferenceMayContain(tool,path)) return object;
    if ([object isKindOfClass:[NSDictionary class]]) {
        NSMutableDictionary *resolved=[NSMutableDictionary dictionary];
        for (id childKey in object) {
            id child=[object objectForKey:childKey];
            if (![childKey isKindOfClass:[NSString class]]) { [resolved setObject:child forKey:childKey]; continue; }
            NSString *shown=([tool isEqual:@"binary_lab_revise_hypothesis"] && [path count]==0U && [childKey isEqual:@"__pantheon_carry_ids"] ? @"open_question_delta.carry_ids" : childKey);
            NSString *name=([display length] ? [NSString stringWithFormat:@"%@.%@",display,shown] : shown);
            id value=[self resolvedObject:child key:childKey tool:tool path:[path arrayByAddingObject:childKey] display:name parent:object snapshot:snapshot substitutions:substitutions problems:problems];
            if (value!=nil) [resolved setObject:value forKey:childKey];
        }
        return resolved;
    }
    if ([object isKindOfClass:[NSArray class]]) {
        NSMutableArray *resolved=[NSMutableArray array]; NSUInteger index=0U;
        for (id child in object) {
            NSArray *childPath=[path arrayByAddingObject:[NSNull null]];
            NSString *sentinel=(PCReferencePathPrefix(tool,childPath,parent)!=nil ? PCReferenceCanonicalSentinel(child) : nil);
            id value=[self resolvedObject:child key:key tool:tool path:childPath display:[NSString stringWithFormat:@"%@[%lu]",display,(unsigned long)index++] parent:parent snapshot:snapshot substitutions:substitutions problems:problems];
            if (value!=nil && (sentinel==nil || [value isEqual:child] || ![resolved containsObject:value])) [resolved addObject:value];
        }
        return resolved;
    }
    if (![object isKindOfClass:[NSString class]] || PCReferencePathPrefix(tool,path,parent)==nil) return object;
    NSString *sentinel=PCReferenceCanonicalSentinel(object);
    if (sentinel==nil) return object;
    NSString *value=nil;
    if ([sentinel isEqualToString:@"@current"]) {
        if ([key isEqualToString:@"evidence_request_id"]) value=[snapshot objectForKey:@"activeEvidenceRequestIdentifier"];
        else if ([key isEqualToString:@"request_id"]) value=[snapshot objectForKey:@"activeUserTestRequestIdentifier"];
        else if ([key isEqualToString:@"framework_id"]) value=[snapshot objectForKey:@"currentFrameworkIdentifier"];
    }
    if (PCReferenceNonEmptyString(value)) {
        [substitutions setObject:value forKey:[NSString stringWithFormat:@"%@:%@",display,sentinel]];
        return value;
    }
    if (![sentinel isEqualToString:@"@gap"])
        PCReferenceAddProblem(problems,@"REFERENCE_CURRENT_UNAVAILABLE",display,[NSString stringWithFormat:@"%@ cannot be resolved for %@ from current retained host state.",sentinel,display]);
    return object;
}

- (NSDictionary *)resolvePlanArguments:(NSDictionary *)arguments snapshot:(NSDictionary *)snapshot substitutions:(NSMutableDictionary *)substitutions
{
    NSMutableDictionary *resolved=[NSMutableDictionary dictionaryWithDictionary:arguments];
    NSArray *items=[resolved objectForKey:@"evidence_items"];
    if (![items isKindOfClass:[NSArray class]]) return resolved;

    /* A3 R3 (G4): every GAP-* ever issued in the investigation; the current breadth record alone when an older snapshot has no list */
    NSArray *gapArray=([[snapshot objectForKey:@"retainedEvidenceGaps"] isKindOfClass:[NSArray class]] ? [snapshot objectForKey:@"retainedEvidenceGaps"]
        : ([[snapshot objectForKey:@"evidenceGaps"] isKindOfClass:[NSArray class]] ? [snapshot objectForKey:@"evidenceGaps"] : [NSArray array]));
    NSMutableDictionary *gapByID=[NSMutableDictionary dictionary];
    NSEnumerator *ge=[gapArray objectEnumerator]; NSDictionary *gap=nil;
    while((gap=[ge nextObject])!=nil) {
        NSString *gapID=[gap objectForKey:@"id"];
        if (PCReferenceNonEmptyString(gapID)) [gapByID setObject:gap forKey:gapID];
    }

    NSMutableArray *selectedGapIDs=[NSMutableArray array];
    NSEnumerator *ie=[items objectEnumerator]; NSDictionary *item=nil;
    while((item=[ie nextObject])!=nil) {
        NSArray *ids=([item isKindOfClass:[NSDictionary class]] && [[item objectForKey:@"evidence_gap_ids"] isKindOfClass:[NSArray class]]
            ? [item objectForKey:@"evidence_gap_ids"] : [NSArray array]);
        NSEnumerator *ide=[ids objectEnumerator]; NSString *gapID=nil;
        while((gapID=[ide nextObject])!=nil) if (![selectedGapIDs containsObject:gapID]) [selectedGapIDs addObject:gapID];
    }

    NSMutableArray *unknown=[NSMutableArray array];
    NSMutableArray *environments=[NSMutableArray array];
    NSEnumerator *se=[selectedGapIDs objectEnumerator]; NSString *selected=nil;
    while((selected=[se nextObject])!=nil) {
        NSDictionary *selectedGap=[gapByID objectForKey:selected];
        if (selectedGap==nil) { [unknown addObject:selected]; continue; }
        NSString *environment=[selectedGap objectForKey:@"environment"];
        if (PCReferenceNonEmptyString(environment) && ![environments containsObject:environment]) [environments addObject:environment];
    }
    /* A3 R3 (G4): a resolved, superseded or historical gap is a valid citation (traceability; the planner reports a citation it
     * cannot bind to current breadth as unbound_gap_citations).  Only an identifier never issued in this investigation is refused. */
    if ([unknown count]>0U)
        return PCReferenceFailure(@"SCIENTIFICALLY_REFUSED",@"REFERENCE_GAP_NOT_CURRENT",PC_PROV_MODEL_CHOICE,PC_DISP_MODEL_OBLIGATION,
            [NSString stringWithFormat:@"The plan names GAP identities that were never issued in this investigation: %@.",[unknown componentsJoinedByString:@", "]],
            [NSArray arrayWithObject:[NSDictionary dictionaryWithObjectsAndKeys:@"REFERENCE_GAP_NOT_CURRENT",@"code",unknown,@"gapIdentifiers",@"An evidence_gap_id must name a GAP-* issued in this investigation.",@"message",nil]],
            [NSDictionary dictionaryWithObject:[[gapByID allKeys] sortedArrayUsingSelector:@selector(compare:)] forKey:@"retainedGapIdentifiers"]);

    NSString *submittedEnvironment=[resolved objectForKey:@"environment"];
    BOOL asksGap=[[PCReferenceCanonicalSentinel(submittedEnvironment) description] isEqualToString:@"@gap"];
    if (asksGap || [selectedGapIDs count]>0U) {
        if ([selectedGapIDs count]==0U)
            return PCReferenceFailure(@"MALFORMED",@"REFERENCE_GAP_SCOPE_REQUIRED",PC_PROV_MODEL_INPUT,PC_DISP_MODEL_OBLIGATION,@"environment=@gap requires evidence_items that bind at least one exact current evidence_gap_id.",nil,nil);
        /* A3 R3 (G4, Charter DESIGN-01 2 "a cited gap is information"): the environment the model states is never overwritten by a
         * cited gap's (the former code replaced it and kept the model's own words only as a note); the gap's differing environment is
         * the note.  The host fills the environment from the gaps only for @gap or an omitted environment. */
        NSString *planEnvironment=nil, *environmentNotes=nil;
        if (!PCReferencePlanEnvironment(submittedEnvironment, asksGap, environments, &planEnvironment, &environmentNotes))
            return PCReferenceFailure(@"NEEDS_MODEL_DECISION",@"REFERENCE_GAP_ENVIRONMENT_AMBIGUOUS",PC_PROV_MODEL_INPUT,PC_DISP_MODEL_OBLIGATION,
                @"environment=@gap (or no environment) was given, and the cited GAPs do not name exactly one retained target environment for the host to fill in. State the target environment explicitly.",nil,
                [NSDictionary dictionaryWithObjectsAndKeys:selectedGapIDs,@"gapIdentifiers",environments,@"retainedEnvironments",nil]);
        if (PCReferenceNonEmptyString(environmentNotes)) {
            [resolved setObject:environmentNotes forKey:@"__pantheon_environment_notes"];
            [substitutions setObject:environmentNotes forKey:@"note:environment"];
        }
        if (PCReferenceNonEmptyString(planEnvironment) && ![planEnvironment isEqual:submittedEnvironment]) {
            [resolved setObject:planEnvironment forKey:@"environment"];
            [substitutions setObject:planEnvironment forKey:(asksGap ? @"environment:@gap" : @"environment")];
        }
    }

    NSDictionary *currentPlan=[snapshot objectForKey:@"currentInterventionPlan"];
    NSDictionary *currentTarget=[snapshot objectForKey:@"currentExpectedTargetIdentity"];
    NSDictionary *currentProfile=[snapshot objectForKey:@"currentTargetPlatformProfile"];
    NSString *targetID=[snapshot objectForKey:@"currentExpectedTargetIdentityIdentifier"];
    NSString *profileID=[snapshot objectForKey:@"currentTargetPlatformProfileIdentifier"];
    if ([currentPlan isKindOfClass:[NSDictionary class]] && [currentTarget isKindOfClass:[NSDictionary class]] &&
        [currentProfile isKindOfClass:[NSDictionary class]] && PCReferenceNonEmptyString(targetID) && PCReferenceNonEmptyString(profileID)) {
        NSMutableSet *currentPlanGapIDs=[NSMutableSet set];
        NSArray *currentItems=[currentPlan objectForKey:@"evidenceItems"];
        NSEnumerator *cie=[currentItems objectEnumerator]; NSDictionary *currentItem=nil;
        while((currentItem=[cie nextObject])!=nil) {
            NSArray *ids=([currentItem objectForKey:@"evidence_gap_ids"]?:[NSArray array]);
            if ([ids isKindOfClass:[NSArray class]]) [currentPlanGapIDs addObjectsFromArray:ids];
        }
        BOOL sameGapScope=NO;
        NSEnumerator *sgi=[selectedGapIDs objectEnumerator]; NSString *gid=nil;
        while((gid=[sgi nextObject])!=nil) if ([currentPlanGapIDs containsObject:gid]) { sameGapScope=YES; break; }

        NSArray *argumentKeys=[NSArray arrayWithObjects:@"target_os_family",@"target_product_version",@"target_build_version",@"target_architecture",@"target_hardware_model",@"target_toolchain_profile",nil];
        NSArray *retainedValues=[NSArray arrayWithObjects:
            PCReferenceStringOrEmpty([currentTarget objectForKey:@"productVersionFamily"]),
            PCReferenceStringOrEmpty([currentTarget objectForKey:@"productVersion"]),
            PCReferenceStringOrEmpty([currentTarget objectForKey:@"buildVersion"]),
            PCReferenceStringOrEmpty([currentTarget objectForKey:@"architecture"]),
            PCReferenceStringOrEmpty([currentTarget objectForKey:@"hardwareModel"]),
            PCReferenceStringOrEmpty([currentProfile objectForKey:@"toolchainProfile"]),nil];
        BOOL tupleConflict=NO;
        BOOL tupleComplete=YES;
        NSMutableArray *conflictingFields=[NSMutableArray array];
        NSMutableString *retainedConflictText=[NSMutableString string];
        unsigned int ti=0U;
        BOOL statedTupleDiffers=NO;   /* A3 R3 (G4): decided first, so a differing stated tuple is never completed from the gap's */
        for (ti=0U;ti<[argumentKeys count];ti++) {
            NSString *submitted=PCReferenceStringOrEmpty([resolved objectForKey:[argumentKeys objectAtIndex:ti]]);
            if ([submitted length]>0U && ![PCReferenceUpperTrimmed(submitted) isEqualToString:PCReferenceUpperTrimmed([retainedValues objectAtIndex:ti])])
                statedTupleDiffers=YES;
        }
        for (ti=0U;ti<[argumentKeys count];ti++) {
            NSString *argKey=[argumentKeys objectAtIndex:ti];
            NSString *submitted=PCReferenceStringOrEmpty([resolved objectForKey:argKey]);
            NSString *retained=[retainedValues objectAtIndex:ti];
            if ([submitted length]==0U && sameGapScope && !statedTupleDiffers) {
                /* Same retained GAP: host owns the existing target tuple. */
                [resolved setObject:retained forKey:argKey];
                continue;
            }
            if ([submitted length]==0U) {
                tupleComplete=NO;
                continue;
            }
            if (![PCReferenceUpperTrimmed(submitted) isEqualToString:PCReferenceUpperTrimmed(retained)]) {
                tupleConflict=YES; [conflictingFields addObject:argKey];
                /* RC579.3: say what the retained tuple IS (Task 9: three refusals, each answered by re-typing a different tuple) */
                [retainedConflictText appendFormat:@"%@%@='%@'",([retainedConflictText length]>0U?@"; ":@""),
                    [argKey hasPrefix:@"target_"]?[@"target." stringByAppendingString:[argKey substringFromIndex:7U]]:argKey,retained];
            } else {
                [resolved setObject:retained forKey:argKey];
            }
        }
        /* A3 R3 (G4): a cited gap already bound to another target tuple does not refuse the tuple the model states.  Its tuple is
         * authoritative: it is not reused from the gap's binding (below), so it follows the ordinary mint/validation path exactly as
         * an uncited request does, and the gap's retained tuple is reported as a note.  Nothing is silently retargeted: the
         * existing target identity is left untouched. */
        if (sameGapScope && tupleConflict)
            [substitutions setObject:[NSString stringWithFormat:@"cited GAP is bound to a different retained target tuple (%@; %@/%@); the stated tuple is used",
                retainedConflictText,targetID,profileID] forKey:@"note:target_identity"];
        /* Reuse only when authority proves identity: either the same retained
           GAP supplied/host-filled the tuple, or every submitted tuple field
           exactly matches the retained pair.  An incomplete unrelated tuple
           must follow the existing mint/validation path rather than guessing. */
        if (!tupleConflict && (sameGapScope || tupleComplete)) {
            if (!PCBLRetainedTargetProfileMatchesIdentity(currentProfile,currentTarget))
                return PCReferenceHostFault(@"REFERENCE_SNAPSHOT_UNAVAILABLE", @"CURRENT_TARGET_PROFILE_TUPLE_VALID",
                    [NSDictionary dictionaryWithObjectsAndKeys:targetID,@"target_identity_id",profileID,@"target_platform_profile_id",nil],
                    @"The retained target profile is malformed or inconsistent with its target identity; it cannot be reused to qualify this acquisition.");
            [resolved setObject:targetID forKey:@"__pantheon_reuse_target_identity_id"];
            [resolved setObject:profileID forKey:@"__pantheon_reuse_target_platform_profile_id"];
            [substitutions setObject:targetID forKey:@"target_identity:@current"];
            [substitutions setObject:profileID forKey:@"target_platform_profile:@current"];
        }
    }
    return resolved;
}

- (NSDictionary *)resolveHypothesisRevisionArguments:(NSDictionary *)arguments snapshot:(NSDictionary *)snapshot substitutions:(NSMutableDictionary *)substitutions
{
    NSMutableDictionary *resolved=[NSMutableDictionary dictionaryWithDictionary:arguments];
    NSString *hypothesisID=[resolved objectForKey:@"hypothesis_id"];
    NSDictionary *oqMap=[snapshot objectForKey:@"openQuestionsByIdentifier"];
    NSArray *carry=([[resolved objectForKey:@"__pantheon_carry_ids"] isKindOfClass:[NSArray class]] ? [resolved objectForKey:@"__pantheon_carry_ids"] : [NSArray array]);
    NSArray *added=([[resolved objectForKey:@"__pantheon_added_questions"] isKindOfClass:[NSArray class]] ? [resolved objectForKey:@"__pantheon_added_questions"] : [NSArray array]);
    NSMutableArray *submittedMutable=[NSMutableArray arrayWithArray:carry];
    [submittedMutable addObjectsFromArray:added];
    [resolved removeObjectForKey:@"__pantheon_carry_ids"]; [resolved removeObjectForKey:@"__pantheon_added_questions"];
    NSArray *submitted=submittedMutable;
    NSMutableArray *hydrated=[NSMutableArray array];
    {   /* SO-03 / C24: held fields the call omitted are retained by the host from the latest retained revision, never blanked.  An
         * explicit [] (key present) clears and is left alone.  Each retained field is reported as a note. */
        NSDictionary *latest=[[snapshot objectForKey:@"latestHypothesisRecordsByIdentifier"] objectForKey:hypothesisID];
        NSString *heldKeys[2]={@"predictions",@"falsifiers"};
        unsigned int hk;
        for (hk=0U; hk<2U; hk++) {
            NSArray *prior=[latest objectForKey:heldKeys[hk]];
            if ([resolved objectForKey:heldKeys[hk]]==nil && [prior isKindOfClass:[NSArray class]]) {
                [resolved setObject:prior forKey:heldKeys[hk]];
                [substitutions setObject:[NSString stringWithFormat:@"%@ omitted; the prior revision's %lu retained",heldKeys[hk],(unsigned long)[prior count]]
                                  forKey:[NSString stringWithFormat:@"note:%@",heldKeys[hk]]];
            } else if ([resolved objectForKey:heldKeys[hk]]==nil) {
                [resolved setObject:[NSArray array] forKey:heldKeys[hk]];
            }
        }
        if ([[resolved objectForKey:@"__pantheon_carry_retained_open_questions"] boolValue]) {
            NSMutableSet *named=[NSMutableSet set];
            NSEnumerator *dne=[([[resolved objectForKey:@"open_question_dispositions"] isKindOfClass:[NSArray class]]?[resolved objectForKey:@"open_question_dispositions"]:[NSArray array]) objectEnumerator];
            NSDictionary *dn=nil;
            NSArray *orderedIDs=[[oqMap allKeys] sortedArrayUsingSelector:@selector(compare:)];
            NSEnumerator *oie=[orderedIDs objectEnumerator]; NSString *carryID=nil;
            while((dn=[dne nextObject])!=nil) if ([dn isKindOfClass:[NSDictionary class]] && [[dn objectForKey:@"open_question_id"] isKindOfClass:[NSString class]]) [named addObject:[dn objectForKey:@"open_question_id"]];
            while((carryID=[oie nextObject])!=nil) {
                NSDictionary *rq=[oqMap objectForKey:carryID];
                NSString *rs=PCReferenceUpperTrimmed([rq objectForKey:@"status"]);
                if ([rs length]==0U) rs=@"OPEN";
                if ([[rq objectForKey:@"hypothesisIdentifier"] isEqualToString:hypothesisID] && ([rs isEqualToString:@"OPEN"] || [rs isEqualToString:@"CARRIED_AS_RESIDUAL"]) &&
                    ![named containsObject:carryID] && ![submittedMutable containsObject:carryID]) [submittedMutable addObject:carryID];
            }
        }
        [resolved removeObjectForKey:@"__pantheon_carry_retained_open_questions"];
    }
    NSMutableSet *keptIDs=[NSMutableSet set];
    NSMutableArray *newText=[NSMutableArray array];
    NSEnumerator *oe=[submitted objectEnumerator]; NSString *entry=nil;
    while((entry=[oe nextObject])!=nil) {
        NSDictionary *retained=([entry isKindOfClass:[NSString class]]?[oqMap objectForKey:entry]:nil);
        if ([retained isKindOfClass:[NSDictionary class]]) {
            NSString *owner=[retained objectForKey:@"hypothesisIdentifier"];
            NSString *question=[retained objectForKey:@"question"];
            NSString *status=PCReferenceUpperTrimmed([retained objectForKey:@"status"]);
            if ([status length]==0U) status=@"OPEN";
            if (PCReferenceNonEmptyString(hypothesisID) && ![owner isEqualToString:hypothesisID]) {
                /* A3 R3 (bookkeeping): an OQ-* of another hypothesis is imported by its retained text.  This hypothesis has no
                 * question with that identity, so the host mints a new OQ-* for the text; the source identity is reported as its
                 * link.  The other hypothesis's record is untouched. */
                if (PCReferenceNonEmptyString(question)) {
                    [hydrated addObject:question]; [newText addObject:question];
                    [substitutions setObject:question forKey:[NSString stringWithFormat:@"open_questions:%@",entry]];
                    [substitutions setObject:[NSString stringWithFormat:@"imported from %@ of %@ as a new open question of %@",entry,(owner?:@""),hypothesisID]
                                      forKey:[NSString stringWithFormat:@"note:open_questions:%@",entry]];
                }
                continue;
            }
            if (![status isEqualToString:@"OPEN"] && ![status isEqualToString:@"CARRIED_AS_RESIDUAL"])
                /* A3 R3 (bookkeeping): listing a terminal OQ-* is the model's statement that it is open again.  It is hydrated like any
                 * other; the orchestrator records it OPEN with reopenedFromStatus (the prior revision keeps the terminal status:
                 * append-only history).  Reported as a note. */
                [substitutions setObject:[NSString stringWithFormat:@"%@ was %@; listed again, it is reopened",entry,status]
                                  forKey:[NSString stringWithFormat:@"note:open_questions:%@",entry]];
            [keptIDs addObject:entry];
            /* W1-17-006: a retained question without text is neither hydrated nor substituted (setObject:nil raised). */
            if (PCReferenceNonEmptyString(question)) {
                [hydrated addObject:question];
                [substitutions setObject:question forKey:[NSString stringWithFormat:@"open_questions:%@",entry]];
            }
        } else {
            if ([entry isKindOfClass:[NSString class]] && [(NSString *)entry hasPrefix:@"OQ-"])
                return PCReferenceFailure(@"SCIENTIFICALLY_REFUSED",@"REFERENCE_OQ_NOT_FOUND",PC_PROV_MODEL_INPUT,PC_DISP_MODEL_OBLIGATION,
                    @"An OQ-* token in open_questions does not identify a retained open question in the current hypothesis snapshot; it cannot be treated as literal question text.",nil,
                    [NSDictionary dictionaryWithObject:entry forKey:@"openQuestionIdentifier"]);
            /* Items are typed string at the capability boundary (PCBinaryLabMutationSemantics open_questions: PC_TX_T_STRING), so a
             * non-string never reaches here; the guard only keeps this function total. */
            if ([entry isKindOfClass:[NSString class]]) [hydrated addObject:entry];
            if ([entry isKindOfClass:[NSString class]]) [newText addObject:entry];
        }
    }
    [resolved setObject:hydrated forKey:@"open_questions"];

    NSMutableSet *disposedIDs=[NSMutableSet set];
    NSArray *dispositions=([[resolved objectForKey:@"open_question_dispositions"] isKindOfClass:[NSArray class]]?[resolved objectForKey:@"open_question_dispositions"]:[NSArray array]);
    NSEnumerator *de=[dispositions objectEnumerator]; NSDictionary *disposition=nil;
    while((disposition=[de nextObject])!=nil) {
        NSString *oq=[disposition objectForKey:@"open_question_id"];
        if (PCReferenceNonEmptyString(oq)) [disposedIDs addObject:oq];
    }
    NSMutableArray *missing=[NSMutableArray array];
    NSEnumerator *qke=[oqMap keyEnumerator]; NSString *oqid=nil;
    while((oqid=[qke nextObject])!=nil) {
        NSDictionary *retained=[oqMap objectForKey:oqid];
        if (![[retained objectForKey:@"hypothesisIdentifier"] isEqualToString:hypothesisID]) continue;
        NSString *status=PCReferenceUpperTrimmed([retained objectForKey:@"status"]);
        if (![status isEqualToString:@"OPEN"] && ![status isEqualToString:@"CARRIED_AS_RESIDUAL"]) continue;
        NSString *question=[retained objectForKey:@"question"];
        if ([keptIDs containsObject:oqid] || [disposedIDs containsObject:oqid] || [hydrated containsObject:question]) continue;
        [missing addObject:[NSDictionary dictionaryWithObjectsAndKeys:oqid,@"openQuestionIdentifier",(question?:@""),@"question",nil]];
    }
    /* A3 R3 (bookkeeping): a retained open question omitted while new text appears is not a decision the model owes the host.  The
     * revision is accepted; the orchestrator keeps each omitted OQ-* open (CARRIED_AS_RESIDUAL, still disclosed under A6) and mints
     * a new OQ-* for each new text.  Both are reported, so a rewording can be dispositioned later if the model wants to. */
    if ([missing count]>0U && [newText count]>0U) {
        NSMutableString *note=[NSMutableString stringWithString:@"kept open as CARRIED_AS_RESIDUAL:"];
        NSEnumerator *me=[missing objectEnumerator]; NSDictionary *m=nil;
        while((m=[me nextObject])!=nil) [note appendFormat:@" %@",[m objectForKey:@"openQuestionIdentifier"]];
        [note appendFormat:@"; new open question(s) minted for %u new text(s)",(unsigned int)[newText count]];
        [substitutions setObject:note forKey:@"note:open_questions"];
    }
    return resolved;
}

- (NSDictionary *)resolveFrontierClassificationArguments:(NSDictionary *)arguments snapshot:(NSDictionary *)snapshot substitutions:(NSMutableDictionary *)substitutions
{
    NSMutableDictionary *resolved=[NSMutableDictionary dictionaryWithDictionary:arguments];
    NSArray *classifications=[resolved objectForKey:@"next_frontier_classifications"];
    NSDictionary *frontierMap=[snapshot objectForKey:@"frontierEntriesByIdentifier"];
    /* RC581 C: a next_frontier item may be the retained NF-* reference itself (its handle resolves inbound, whole-string, to the
     * canonical identifier); it is hydrated to that entry's immutable retained description, exactly as a classification with
     * description "" is.  So retained work is never re-typed (re-typed prose that drifts by one word was the refusal loop). */
    if ([[resolved objectForKey:@"next_frontier"] isKindOfClass:[NSArray class]] && [frontierMap isKindOfClass:[NSDictionary class]]) {
        NSMutableArray *frontierItems=[NSMutableArray array];
        NSEnumerator *fe=[[resolved objectForKey:@"next_frontier"] objectEnumerator]; id frontierItem=nil;
        while((frontierItem=[fe nextObject])!=nil) {
            NSDictionary *retainedEntry=([frontierItem isKindOfClass:[NSString class]] ? [frontierMap objectForKey:frontierItem] : nil);
            if ([retainedEntry isKindOfClass:[NSDictionary class]] && PCReferenceNonEmptyString([retainedEntry objectForKey:@"description"])) {
                [frontierItems addObject:[retainedEntry objectForKey:@"description"]];
                [substitutions setObject:[retainedEntry objectForKey:@"description"] forKey:[NSString stringWithFormat:@"next_frontier:%@",frontierItem]];
            } else {
                [frontierItems addObject:frontierItem];
            }
        }
        [resolved setObject:frontierItems forKey:@"next_frontier"];
    }
    if (![classifications isKindOfClass:[NSArray class]]) return resolved;
    NSMutableArray *hydrated=[NSMutableArray array];
    NSEnumerator *ce=[classifications objectEnumerator]; NSDictionary *item=nil;
    while((item=[ce nextObject])!=nil) {
        if (![item isKindOfClass:[NSDictionary class]]) { [hydrated addObject:item]; continue; }
        NSMutableDictionary *copy=[NSMutableDictionary dictionaryWithDictionary:item];
        NSString *identifier=[copy objectForKey:@"frontier_entry_id"];
        if (PCReferenceNonEmptyString(identifier)) {
            NSDictionary *retained=[frontierMap objectForKey:identifier];
            if (![retained isKindOfClass:[NSDictionary class]])
                return PCReferenceFailure(@"SCIENTIFICALLY_REFUSED",@"REFERENCE_FRONTIER_NOT_CURRENT",PC_PROV_MODEL_CHOICE,PC_DISP_MODEL_OBLIGATION,@"frontier_entry_id does not identify a current retained NF-* entry.",nil,nil);
            NSString *retainedDescription=[retained objectForKey:@"description"];
            NSString *submittedDescription=[copy objectForKey:@"description"];
            if (!PCReferenceNonEmptyString(submittedDescription)) {
                [copy setObject:(retainedDescription?:@"") forKey:@"description"];
                [substitutions setObject:(retainedDescription?:@"") forKey:[NSString stringWithFormat:@"next_frontier_classifications:%@",identifier]];
            } else if (![submittedDescription isEqualToString:retainedDescription]) {
                /* A3 R3 (bookkeeping): the NF-* id wins.  The immutable retained description is used; the differing prose is kept
                 * as a note in the resolved call, never refused (re-typed prose that drifted was a refusal loop). */
                [copy setObject:(retainedDescription?:@"") forKey:@"description"];
                [substitutions setObject:(retainedDescription?:@"") forKey:[NSString stringWithFormat:@"next_frontier_classifications:%@",identifier]];
                [substitutions setObject:[NSString stringWithFormat:@"%@ keeps its retained description; the submitted prose was: %@",identifier,submittedDescription]
                                  forKey:[NSString stringWithFormat:@"note:next_frontier_classifications:%@",identifier]];
            }
        }
        [hydrated addObject:copy];
    }
    [resolved setObject:hydrated forKey:@"next_frontier_classifications"];
    return resolved;
}

- (NSDictionary *)resolveArguments:(NSDictionary *)arguments forToolName:(NSString *)toolName
{
    return [self resolveArguments:arguments forToolName:toolName externalInterventionPlan:NO];
}

- (NSDictionary *)resolveExternalInterventionPlanArguments:(NSDictionary *)arguments
{
    return [self resolveArguments:arguments forToolName:nil externalInterventionPlan:YES];
}

- (NSDictionary *)resolveArguments:(NSDictionary *)arguments forToolName:(NSString *)toolName externalInterventionPlan:(BOOL)externalInterventionPlan
{
    if (![arguments isKindOfClass:[NSDictionary class]]) arguments=[NSDictionary dictionary];
    NSString *scope=(externalInterventionPlan ? @"__external_plan" : toolName);
    BOOL forced=(externalInterventionPlan || [toolName isEqual:@"binary_lab_revise_hypothesis"] || [toolName isEqual:@"binary_lab_reconcile_epistemic_impact"]);
    if (!forced && !PCReferenceHasMarker(arguments,scope,[NSArray array],nil))
        return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"ok",arguments,@"arguments",[NSDictionary dictionary],@"resolvedCall",nil];
    NSString *snapshotCause=nil;
    NSDictionary *managerFacts=nil;
    NSDictionary *snapshot=[_manager referenceResolutionSnapshotWithFailure:&snapshotCause hostFacts:&managerFacts];
    if (![snapshot isKindOfClass:[NSDictionary class]]) {
        /* G5C16 closures O4 / amend-provenance §1.1 (O-27, RD-2): no cause of a nil snapshot is model-attributable for an
         * offered Binary Lab tool, so the O-27 model branch is deleted.  Every cause is REFERENCE_SNAPSHOT_UNAVAILABLE,
         * HOST, 2, invariant REFERENCE_SNAPSHOT_INTEGRITY, with the cause sub-code in host_facts.cause (one of the six) and
         * host_facts {cause, run_bound_id, required_id, active_id, manifest_path} from the manager. */
        NSMutableDictionary *facts=[NSMutableDictionary dictionary];
        BOOL causeReported=([snapshotCause isEqualToString:@"INVESTIGATION_BINDING_LOST"] ||
            [snapshotCause isEqualToString:@"RUN_BINDING_ABSENT"] || [snapshotCause isEqualToString:@"BINDING_MISMATCH"] ||
            [snapshotCause isEqualToString:@"ORCHESTRATOR_UNAVAILABLE"] || [snapshotCause isEqualToString:@"CONTROL_UNREADABLE"] ||
            [snapshotCause isEqualToString:@"MANIFEST_INVALID"]);
        if ([managerFacts isKindOfClass:[NSDictionary class]]) [facts addEntriesFromDictionary:managerFacts];
        if (!causeReported) {
            /* The manager always names one of the six; should it not, the I2 discriminator still decides the binding
             * causes, and a nil snapshot on an ACTIVE investigation can only be the orchestrator's. */
            NSDictionary *availabilityFacts=nil;
            NSString *availability=[_manager investigationAvailability:&availabilityFacts];
            if ([availability isEqualToString:@"BOUND_INVALID"]) snapshotCause=@"INVESTIGATION_BINDING_LOST";
            else if ([availability isEqualToString:@"NOT_ENGAGED"]) snapshotCause=@"RUN_BINDING_ABSENT";
            else snapshotCause=@"ORCHESTRATOR_UNAVAILABLE";
            if ([availabilityFacts isKindOfClass:[NSDictionary class]]) [facts addEntriesFromDictionary:availabilityFacts];
            [facts setObject:[NSNumber numberWithBool:NO] forKey:@"cause_reported_by_manager"];
        }
        [facts setObject:snapshotCause forKey:@"cause"];
        if ([facts objectForKey:@"run_bound_id"]==nil) [facts setObject:@"" forKey:@"run_bound_id"];
        if ([facts objectForKey:@"required_id"]==nil) [facts setObject:@"" forKey:@"required_id"];
        if ([facts objectForKey:@"active_id"]==nil) [facts setObject:@"" forKey:@"active_id"];
        if ([facts objectForKey:@"manifest_path"]==nil) [facts setObject:@"" forKey:@"manifest_path"];
        return PCReferenceHostFault(@"REFERENCE_SNAPSHOT_UNAVAILABLE",@"REFERENCE_SNAPSHOT_INTEGRITY",facts,
            [NSString stringWithFormat:@"Pantheon could not reconstruct one authoritative current-state snapshot for reference resolution (REFERENCE_SNAPSHOT_UNAVAILABLE:%@).",snapshotCause]);
    }

    NSMutableDictionary *substitutions=[NSMutableDictionary dictionary];
    NSMutableArray *problems=[NSMutableArray array];
    id generic=[self resolvedObject:arguments key:nil tool:scope path:[NSArray array] display:@"" parent:nil snapshot:snapshot substitutions:substitutions problems:problems];
    if ([problems count]>0U)
        return PCReferenceFailure(@"MALFORMED",@"REFERENCE_ARGUMENTS_MALFORMED",PC_PROV_MODEL_INPUT,PC_DISP_MODEL_OBLIGATION,@"One or more sentinel references could not be resolved unambiguously.",problems,[NSDictionary dictionary]);
    NSDictionary *resolved=([generic isKindOfClass:[NSDictionary class]]?generic:arguments);
    /* Validate the original reference paths before a special projection can remove them. */
    NSMutableArray *preProblems=[NSMutableArray array];
    PCReferenceCollectNamespaceProblems(resolved,scope,[NSArray array],@"",nil,preProblems);
    for (NSDictionary *problem in preProblems) {
        if (externalInterventionPlan && [[problem objectForKey:@"field"] isEqual:@"environment"] &&
            [PCReferenceCanonicalSentinel([resolved objectForKey:@"environment"]) isEqual:@"@gap"]) continue;
        [problems addObject:problem];
    }
    if ([problems count]>0U) {
        NSString *code=[[problems objectAtIndex:0] objectForKey:@"code"];
        return PCReferenceFailure(@"MALFORMED",code,PC_PROV_MODEL_INPUT,PC_DISP_MODEL_OBLIGATION,@"One or more reference fields are unresolved or use the wrong namespace.",problems,[NSDictionary dictionary]);
    }

    if (externalInterventionPlan) {
        NSDictionary *plan=[self resolvePlanArguments:resolved snapshot:snapshot substitutions:substitutions];
        if (![[plan objectForKey:@"ok"] isKindOfClass:[NSNumber class]] || [[plan objectForKey:@"ok"] boolValue]) resolved=plan;
        else return plan;
    }
    if ([toolName isEqualToString:@"binary_lab_revise_hypothesis"]) {
        NSDictionary *revision=[self resolveHypothesisRevisionArguments:resolved snapshot:snapshot substitutions:substitutions];
        if (![[revision objectForKey:@"ok"] isKindOfClass:[NSNumber class]] || [[revision objectForKey:@"ok"] boolValue]) resolved=revision;
        else return revision;
    }
    if ([toolName isEqualToString:@"binary_lab_reconcile_epistemic_impact"]) {
        NSDictionary *frontier=[self resolveFrontierClassificationArguments:resolved snapshot:snapshot substitutions:substitutions];
        if (![[frontier objectForKey:@"ok"] isKindOfClass:[NSNumber class]] || [[frontier objectForKey:@"ok"] boolValue]) resolved=frontier;
        else return frontier;
    }

    problems=[NSMutableArray array];
    PCReferenceCollectNamespaceProblems(resolved,scope,[NSArray array],@"",nil,problems);
    if ([problems count]>0U)
        return PCReferenceFailure(@"MALFORMED",[[problems objectAtIndex:0] objectForKey:@"code"],PC_PROV_MODEL_INPUT,PC_DISP_MODEL_OBLIGATION,@"One or more reference fields are unresolved or use the wrong namespace.",problems,[NSDictionary dictionary]);

    return [NSDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:YES],@"ok",resolved,@"arguments",substitutions,@"resolvedCall",nil];
}

- (void)dealloc
{
    [_manager release];
    [super dealloc];
}

@end
