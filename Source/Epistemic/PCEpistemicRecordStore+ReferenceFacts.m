/* PCEpistemicRecordStore+ReferenceFacts.m -- see the header.  UNVERIFIED Objective-C (never executed). */
#import "PCEpistemicRecordStore+ReferenceFacts.h"
#import "PCEpistemicLedger.h"

/* Existing owner methods defined in PCEpistemicRecordStore.m (declared there in a private category); redeclared here with identical signatures. */
@interface PCEpistemicRecordStore (PCReferenceFactsOwnerReads)
- (void)invalidateInterpretationView;
- (NSDictionary *)contradictionInterpretationViewWithReason:(NSString **)reason;
- (NSDictionary *)interpretationRecordForProjectionIdentifier:(NSString *)identifier;
- (NSString *)rootNamed:(NSString *)name;
- (NSMutableDictionary *)loadControl;
- (NSArray *)plistRecordsAtRoot:(NSString *)root;
- (NSDictionary *)latestInterpretationsForFramework:(NSString *)frameworkIdentifier ambiguous:(BOOL *)ambiguous ambiguousEvidence:(NSMutableSet *)ambiguousEvidence;
- (NSDictionary *)latestInterpretationsForFramework:(NSString *)frameworkIdentifier records:(NSArray *)records ambiguous:(BOOL *)ambiguous ambiguousEvidence:(NSMutableSet *)ambiguousEvidence;
- (NSDictionary *)currentBreadthReconciliationRecord;
- (NSArray *)committedBreadthHistoryRecords;
- (NSString *)resolvedVerdictNameForGap:(NSDictionary *)gap;
@end

static NSDictionary *PCRFResult(NSString *state, NSString *reason, NSString *ownerRef, NSArray *facts)
{
    return [NSDictionary dictionaryWithObjectsAndKeys:state, @"state", (reason != nil ? reason : @""), @"reason",
        (ownerRef != nil ? ownerRef : @""), @"owner_ref", (facts != nil ? facts : [NSArray array]), @"facts", nil];
}

static NSDictionary *PCRFFact(NSString *ident, NSString *ref, BOOL live, NSString *linkRef)
{
    return [NSDictionary dictionaryWithObjectsAndKeys:ident, @"id", (ref != nil ? ref : @""), @"ref", (live ? @"LIVE" : @"CLOSED"), @"state",
        (linkRef != nil ? linkRef : @""), @"link_ref", nil];
}

/* "Significant" is the model's own recorded relevance on a CONTRADICTS interpretation:
 * CENTRAL or MATERIAL, not PERIPHERAL. This read-only projection reports that retained fact. */
static BOOL PCRFSignificantContradiction(NSString *effect, NSString *relevance)
{
    return [effect isEqualToString:@"CONTRADICTS"] && ([relevance isEqualToString:@"CENTRAL"] || [relevance isEqualToString:@"MATERIAL"]);
}

static BOOL PCRFNonEmpty(id s) { return [s isKindOfClass:[NSString class]] && [(NSString *)s length] > 0U; }

@implementation PCEpistemicRecordStore (PCReferenceFacts)

- (NSDictionary *)referenceProjectionContradictionFactsForProjectedIdentifiers:(NSArray *)projected
{
    NSMutableArray *facts = [NSMutableArray array];
    NSMutableSet *liveIds = [NSMutableSet set];
    NSDictionary *result = nil;
    if (_investigationPath == nil || _ledger == nil) return PCRFResult(@"UNAVAILABLE", @"NO_INVESTIGATION_BOUND", nil, nil);
    if ([self authorityReadFailure] != nil) { [self invalidateInterpretationView]; return PCRFResult(@"HOST_DEFECT", @"OWNER_READ_FAILURE_LATCHED", nil, nil); }
    [_ledger beginAuthorityReadScope];
    @try {
        NSMutableDictionary *control = [self loadControl];
        NSString *breadthId = [control objectForKey:@"currentBreadthReconciliationIdentifier"];
        NSMutableDictionary *latestByFramework=[NSMutableDictionary dictionary];
        BOOL gapUncertain=NO;
        if (control == nil) { result = PCRFResult(@"HOST_DEFECT", @"CONTROL_UNREADABLE", nil, nil); }
        else {
            /* A rebuild has no projected IDs to remind us of earlier
             * frameworks. Read the latest retained interpretations in each
             * framework, including frameworkless records. */
            NSString *interpretationReason=nil;
            NSDictionary *view=[self contradictionInterpretationViewWithReason:&interpretationReason];
            if (view==nil) result=PCRFResult(@"HOST_DEFECT", interpretationReason?:@"OWNER_READ_FAILURE_LATCHED", nil, nil);
            else [latestByFramework addEntriesFromDictionary:view];
            for (NSString *scope in [[latestByFramework allKeys] sortedArrayUsingSelector:@selector(compare:)]) {
                NSDictionary *latest=[latestByFramework objectForKey:scope];
                for (NSString *evidenceId in [[latest allKeys] sortedArrayUsingSelector:@selector(compare:)]) {
                    NSDictionary *rec=[latest objectForKey:evidenceId];
                    NSString *iid=[rec objectForKey:@"interpretationIdentifier"];
                    NSString *effect=[[[rec objectForKey:@"effect"] description] uppercaseString];
                    NSString *relevance=[[[rec objectForKey:@"relevance"] description] uppercaseString];
                    if (PCRFSignificantContradiction(effect,relevance)) {
                        NSString *fid=[@"ctr-" stringByAppendingString:iid];
                        [liveIds addObject:fid];
                        [facts addObject:PCRFFact(fid, [@"EvidenceInterpretations/" stringByAppendingString:iid], YES, nil)];
                    }
                }
            }
            /* (b) material gaps of the CURRENT breadth reconciliation whose retained resolution verdict is CONFLICT */
            if (result == nil && PCRFNonEmpty(breadthId)) {
                NSDictionary *breadth = [self currentBreadthReconciliationRecord];
                NSArray *gaps = [breadth objectForKey:@"evidenceGaps"];
                if (breadth == nil) result = PCRFResult(@"HOST_DEFECT", @"BREADTH_RECORD_UNREADABLE", nil, nil);
                else if ([gaps isKindOfClass:[NSArray class]]) {
                    NSUInteger gi;
                    for (gi = 0U; gi < [gaps count]; gi++) {
                        NSDictionary *gap = [gaps objectAtIndex:gi];
                        NSString *gid;
                        if (![gap isKindOfClass:[NSDictionary class]]) continue;
                        gid = [gap objectForKey:@"id"];
                        if ([[gap objectForKey:@"material"] boolValue] && PCEpistemicGapHasNoncanonicalTerminalRecord(gap))
                            gapUncertain=YES; /* retained missing basis cannot prove absence of a contradiction */
                        NSDictionary *basis=[gap objectForKey:@"resolution_basis"];
                        NSString *disposition=([basis isKindOfClass:[NSDictionary class]] ? [[basis objectForKey:@"disposition"] description] : @"");
                        if ([[disposition uppercaseString] isEqual:@"DISPOSITIVE_EVIDENCE"] && PCEpistemicGapHasResolutionRecord(gap) &&
                            (![[gap objectForKey:@"material"] boolValue] || ![self gapResolutionAuthorityCurrent:gap]))
                            gapUncertain=YES;
                        if (PCRFNonEmpty(gid) && [[self resolvedVerdictNameForGap:gap] isEqualToString:@"CONFLICT"]) {
                            NSString *fid = [@"ctr-gap-" stringByAppendingString:gid];
                            [liveIds addObject:fid];
                            [facts addObject:PCRFFact(fid, [NSString stringWithFormat:@"BreadthReconciliations/%@#%@", breadthId, gid], YES, nil)];
                        }
                    }
                }
            }
            /* Rebuilding loses projected identifiers. Walk committed history
             * newest first so a reopened gap cannot erase an unresolved past
             * conflict. A later decisive owner verdict settles earlier history. */
            if (result == nil && PCRFNonEmpty(breadthId)) {
                NSArray *history=[self committedBreadthHistoryRecords];
                NSMutableSet *decided=[NSMutableSet set];
                NSUInteger n=[history count], hi;
                for (hi=1U; hi<=n; hi++) {
                    NSDictionary *record=[history objectAtIndex:(hi<n ? hi : 0U)];
                    for (NSDictionary *gap in [record objectForKey:@"evidenceGaps"]) {
                        NSString *gid=[gap objectForKey:@"id"];
                        if (!PCRFNonEmpty(gid) || [decided containsObject:gid]) continue;
                        NSString *verdict=[self resolvedVerdictNameForGap:gap];
                        if ([verdict isEqual:@"AFFIRM"] || [verdict isEqual:@"FALSIFY"]) {
                            [decided addObject:gid];
                        } else if ([verdict isEqual:@"CONFLICT"]) {
                            if (![liveIds containsObject:[@"ctr-gap-" stringByAppendingString:gid]]) gapUncertain=YES;
                            [decided addObject:gid];
                        } else {
                            NSDictionary *basis=[gap objectForKey:@"resolution_basis"];
                            if (PCEpistemicGapHasResolutionRecord(gap) &&
                                [[[[basis objectForKey:@"disposition"] description] uppercaseString] isEqual:@"DISPOSITIVE_EVIDENCE"]) {
                                gapUncertain=YES;
                                [decided addObject:gid];
                            }
                        }
                    }
                }
            }
            /* CLOSED facts for the projected items the store no longer shows live: the later owner record is named, never inferred */
            if (result == nil) {
                NSUInteger pi;
                for (pi = 0U; pi < [projected count] && result == nil; pi++) {
                    NSString *pid = [projected objectAtIndex:pi];
                    if (!PCRFNonEmpty(pid) || [liveIds containsObject:pid]) continue;
                    if ([pid hasPrefix:@"ctr-gap-"]) {
                        NSString *gapID=[pid substringFromIndex:8U];
                        NSDictionary *breadth=(PCRFNonEmpty(breadthId) ? [self currentBreadthReconciliationRecord] : nil), *currentGap=nil;
                        for (NSDictionary *g in [breadth objectForKey:@"evidenceGaps"])
                            if ([[g objectForKey:@"id"] isEqual:gapID]) { currentGap=g; break; }
                        NSString *verdict=(currentGap!=nil ? [self resolvedVerdictNameForGap:currentGap] : nil);
                        if ([verdict isEqual:@"AFFIRM"] || [verdict isEqual:@"FALSIFY"])
                            [facts addObject:PCRFFact(pid, nil, NO, [NSString stringWithFormat:@"BreadthReconciliations/%@#%@",breadthId,gapID])];
                        else gapUncertain=YES; /* absent, withdrawn or non-verdict does not prove resolution */
                    } else if ([pid hasPrefix:@"ctr-"]) {
                        NSString *iid = [pid substringFromIndex:4U];
                        NSDictionary *found=[self interpretationRecordForProjectionIdentifier:iid];
                        if (found == nil) { result = PCRFResult(@"HOST_DEFECT", @"PROJECTED_OWNER_RECORD_MISSING", nil, nil); break; }
                        {
                            NSString *originalFramework=[found objectForKey:@"frameworkIdentifier"];
                            NSString *evidenceID=[found objectForKey:@"evidenceIdentifier"];
                            if (![originalFramework isKindOfClass:[NSString class]] || !PCRFNonEmpty(evidenceID)) {
                                result=PCRFResult(@"HOST_DEFECT", @"PROJECTED_OWNER_RECORD_MALFORMED", nil, nil); break;
                            }
                            NSDictionary *scopeLatest=[latestByFramework objectForKey:originalFramework];
                            NSDictionary *later=[scopeLatest objectForKey:evidenceID];
                            NSString *laterId=[later objectForKey:@"interpretationIdentifier"];
                            if (!PCRFNonEmpty(laterId)) {
                                result=PCRFResult(@"HOST_DEFECT", @"PROJECTED_OWNER_LATEST_UNAVAILABLE", nil, nil); break;
                            }
                            if ([laterId isEqual:iid]) {
                                [liveIds addObject:pid];
                                [facts addObject:PCRFFact(pid, [@"EvidenceInterpretations/" stringByAppendingString:iid], YES, nil)];
                            } else {
                                [facts addObject:PCRFFact(pid, nil, NO, [@"EvidenceInterpretations/" stringByAppendingString:laterId])];
                                NSString *nextID=[@"ctr-" stringByAppendingString:laterId];
                                if (PCRFSignificantContradiction([[[later objectForKey:@"effect"] description] uppercaseString],
                                        [[[later objectForKey:@"relevance"] description] uppercaseString]) && ![liveIds containsObject:nextID]) {
                                    [liveIds addObject:nextID];
                                    [facts addObject:PCRFFact(nextID, [@"EvidenceInterpretations/" stringByAppendingString:laterId], YES, nil)];
                                }
                            }
                        }
                    }
                }
            }
        }
        if ([self authorityReadFailure] != nil) { [self invalidateInterpretationView]; if (result == nil) result = PCRFResult(@"HOST_DEFECT", @"OWNER_READ_FAILURE_LATCHED", nil, nil); }
        if (result == nil && gapUncertain) result = PCRFResult(@"UNAVAILABLE", @"GAP_CONTRADICTION_RESOLUTION_UNAVAILABLE", @"interpretations-and-breadth-current", facts);
        if (result == nil) result = PCRFResult(@"VERIFIED", nil, @"interpretations-and-breadth-current", facts);
    }
    @finally {
        [_ledger endAuthorityReadScope];
    }
    return result;
}

@end
