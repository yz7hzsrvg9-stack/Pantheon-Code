/* PCBinaryLabManager+ReferenceFacts.m -- see the header.  UNVERIFIED Objective-C (never executed). */
#import "PCBinaryLabManager+ReferenceFacts.h"
#import "../Epistemic/PCEpistemicRecordStore+ReferenceFacts.h"

/* existing manager methods (defined in PCBinaryLabManager.m, declared there privately) */
@interface PCBinaryLabManager (PCReferenceFactsOwnerReads)
- (NSString *)activeInvestigationPath;
- (NSString *)activeEvidenceRequestPath;
- (NSString *)activeUserTestRequestPath;
- (NSDictionary *)ownerOutstandingDependenciesResult;
@end

static NSDictionary *PCBRFResult(NSString *state, NSString *reason, NSString *ownerRef, NSArray *facts)
{
    return [NSDictionary dictionaryWithObjectsAndKeys:state, @"state", (reason != nil ? reason : @""), @"reason",
        (ownerRef != nil ? ownerRef : @""), @"owner_ref", (facts != nil ? facts : [NSArray array]), @"facts", nil];
}

static NSDictionary *PCBRFFact(NSString *ident, NSString *ref, BOOL live, NSString *linkRef)
{
    return [NSDictionary dictionaryWithObjectsAndKeys:ident, @"id", (ref != nil ? ref : @""), @"ref", (live ? @"LIVE" : @"CLOSED"), @"state",
        (linkRef != nil ? linkRef : @""), @"link_ref", nil];
}

/* a request record that is PRESENT but cannot be read as a property list (the owner's outstanding list would treat it as absent) */
static BOOL PCBRFPresentButUnreadable(NSString *path)
{
    BOOL isDir = NO;
    if (path == nil || ![[NSFileManager defaultManager] fileExistsAtPath:path isDirectory:&isDir] || isDir) return NO;
    return [NSDictionary dictionaryWithContentsOfFile:path] == nil;
}

@implementation PCBinaryLabManager (PCReferenceFacts)

- (NSDictionary *)referenceProjectionFactsForKind:(NSString *)kind projected:(NSArray *)projected
{
    if ([kind isEqualToString:@"CHECKPOINT_HYPOTHESIS_REVISIONS"]) {
        NSString *failure=nil;
        NSDictionary *snapshot=[self referenceResolutionSnapshotWithFailure:&failure];
        NSDictionary *revisions=[snapshot objectForKey:@"latestRevisionByHypothesisIdentifier"];
        if (![revisions isKindOfClass:[NSDictionary class]]) return PCBRFResult(@"UNAVAILABLE",(failure?:@"HYPOTHESIS_OWNER_UNAVAILABLE"),@"hypothesis-revisions",nil);
        NSMutableArray *facts=[NSMutableArray array];
        for (id key in revisions) if (![key isKindOfClass:[NSString class]])
            return PCBRFResult(@"HOST_DEFECT",@"HYPOTHESIS_REVISION_INVALID",@"hypothesis-revisions",nil);
        for (NSString *hypothesis in [[revisions allKeys] sortedArrayUsingSelector:@selector(compare:)]) {
            NSString *revision=[revisions objectForKey:hypothesis];
            if (![hypothesis isKindOfClass:[NSString class]] || ![revision isKindOfClass:[NSString class]] || ![revision hasPrefix:@"HREV-"])
                return PCBRFResult(@"HOST_DEFECT",@"HYPOTHESIS_REVISION_INVALID",@"hypothesis-revisions",nil);
            [facts addObject:PCBRFFact(revision,revision,YES,nil)];
        }
        return PCBRFResult(@"VERIFIED",@"",@"hypothesis-revisions",facts);
    }
    if ([kind isEqualToString:@"QUESTION"]) {
        PCEpistemicRecordStore *owner=_epistemicRecordStore;
        NSString *failure=nil;
        if (owner==nil) return PCBRFResult(@"UNAVAILABLE", @"NO_RECORD_STORE_BOUND", nil, nil);
        NSDictionary *snapshot=[owner questionReferenceSnapshotWithFailure:&failure];
        NSDictionary *questions=[snapshot objectForKey:@"openQuestionsByIdentifier"];
        NSDictionary *revisions=[snapshot objectForKey:@"latestRevisionByHypothesisIdentifier"];
        NSDictionary *hypotheses=[snapshot objectForKey:@"latestHypothesisRecordsByIdentifier"];
        if (![questions isKindOfClass:[NSDictionary class]] || ![revisions isKindOfClass:[NSDictionary class]] || ![hypotheses isKindOfClass:[NSDictionary class]])
            return PCBRFResult(@"UNAVAILABLE", (failure?:@"QUESTION_OWNER_UNAVAILABLE"), @"hypothesis-questions", nil);
        NSMutableSet *seen=[NSMutableSet set];
        for (NSDictionary *hypothesisRecord in [hypotheses allValues]) {
            id entries=[hypothesisRecord objectForKey:@"openQuestionEntries"];
            if (![entries isKindOfClass:[NSArray class]]) return PCBRFResult(@"HOST_DEFECT", @"HYPOTHESIS_QUESTIONS_UNREADABLE", @"hypothesis-questions", nil);
            for (id entry in entries) {
                NSString *qid=([entry isKindOfClass:[NSDictionary class]] ? [entry objectForKey:@"openQuestionIdentifier"] : nil);
                NSString *text=([entry isKindOfClass:[NSDictionary class]] ? [entry objectForKey:@"question"] : nil);
                NSString *status=([entry isKindOfClass:[NSDictionary class]] ? [entry objectForKey:@"status"] : nil);
                if (![qid isKindOfClass:[NSString class]] || ![qid length] || [seen containsObject:qid] ||
                    ![text isKindOfClass:[NSString class]] || ![text length] || ![status isKindOfClass:[NSString class]] ||
                    ![[NSArray arrayWithObjects:@"OPEN", @"CARRIED_AS_RESIDUAL", @"RESOLVED_BY_THIS_EVIDENCE", @"SUPERSEDED_NOT_MATERIAL", @"HYPOTHESIS_RETIRED", nil] containsObject:[status uppercaseString]])
                    return PCBRFResult(@"HOST_DEFECT", @"HYPOTHESIS_QUESTION_MALFORMED", @"hypothesis-questions", nil);
                [seen addObject:qid];
            }
        }
        if ([seen count]!=[questions count]) return PCBRFResult(@"HOST_DEFECT", @"HYPOTHESIS_QUESTION_INCOMPLETE", @"hypothesis-questions", nil);
        NSMutableArray *facts=[NSMutableArray array];
        for (NSString *identifier in [[questions allKeys] sortedArrayUsingSelector:@selector(compare:)]) {
            NSDictionary *question=[questions objectForKey:identifier];
            NSString *hypothesis=[question objectForKey:@"hypothesisIdentifier"];
            NSString *revision=([hypothesis isKindOfClass:[NSString class]] ? [revisions objectForKey:hypothesis] : nil);
            NSString *status=[question objectForKey:@"status"];
            if (![identifier isKindOfClass:[NSString class]] || ![revision isKindOfClass:[NSString class]] || ![status isKindOfClass:[NSString class]])
                return PCBRFResult(@"HOST_DEFECT", @"HYPOTHESIS_QUESTION_MALFORMED", @"hypothesis-questions", nil);
            status=[status uppercaseString];
            BOOL live=([status isEqual:@"OPEN"] || [status isEqual:@"CARRIED_AS_RESIDUAL"]);
            NSString *origin=[NSString stringWithFormat:@"Hypothesis/%@#%@",hypothesis,identifier];
            NSString *disposition=[NSString stringWithFormat:@"EpistemicHypotheses/%@#%@",revision,identifier];
            [facts addObject:PCBRFFact(identifier, origin, live, disposition)];
        }
        return PCBRFResult(@"VERIFIED", nil, @"notebook-and-hypothesis-questions", facts);
    }
    if ([kind isEqualToString:@"CONTRADICTION"]) {
        NSMutableArray *ids = [NSMutableArray array];
        NSUInteger i;
        PCEpistemicRecordStore *owner = _epistemicRecordStore;
        if (owner == nil) return PCBRFResult(@"UNAVAILABLE", @"NO_RECORD_STORE_BOUND", nil, nil);
        for (i = 0U; i < [projected count]; i++) {
            id p = [projected objectAtIndex:i];
            if ([p isKindOfClass:[NSDictionary class]] && [[p objectForKey:@"id"] isKindOfClass:[NSString class]]) [ids addObject:[p objectForKey:@"id"]];
        }
        return [owner referenceProjectionContradictionFactsForProjectedIdentifiers:ids];
    }
    if ([kind isEqualToString:@"DEPENDENCY"]) {
        NSMutableArray *facts = [NSMutableArray array];
        NSMutableSet *live = [NSMutableSet set];
        NSDictionary *enumeration;
        NSArray *deps;
        NSUInteger i;
        BOOL unknown = NO;
        enumeration = [self ownerOutstandingDependenciesResult];
        if (![enumeration isKindOfClass:[NSDictionary class]]) return PCBRFResult(@"HOST_DEFECT", @"OWNER_DEPENDENCY_ENUMERATION_MALFORMED", nil, nil);
        {
            NSString *state=[enumeration objectForKey:@"state"];
            NSString *reason=[enumeration objectForKey:@"reason"];
            if ([state isEqualToString:@"NOT_APPLICABLE"])
                return PCBRFResult(@"NOT_APPLICABLE", ([reason isKindOfClass:[NSString class]]?reason:@""), @"binary-lab-dependency-owner", nil);
            if (![state isEqualToString:@"VERIFIED"])
                return PCBRFResult(([state isEqualToString:@"HOST_DEFECT"]?@"HOST_DEFECT":@"UNAVAILABLE"),
                    ([reason isKindOfClass:[NSString class]]?reason:@"OWNER_DEPENDENCY_ENUMERATION_UNAVAILABLE"), @"binary-lab-dependency-owner", nil);
        }
        if ([self activeInvestigationPath] == nil) return PCBRFResult(@"HOST_DEFECT", @"VERIFIED_ENUMERATION_WITHOUT_ACTIVE_INVESTIGATION", @"binary-lab-dependency-owner", nil);
        if (PCBRFPresentButUnreadable([self activeEvidenceRequestPath])) return PCBRFResult(@"HOST_DEFECT", @"ACTIVE_EVIDENCE_REQUEST_RECORD_UNREADABLE", nil, nil);
        if (PCBRFPresentButUnreadable([self activeUserTestRequestPath])) return PCBRFResult(@"HOST_DEFECT", @"ACTIVE_USER_TEST_RECORD_UNREADABLE", nil, nil);
        deps = [enumeration objectForKey:@"dependencies"];
        if (![deps isKindOfClass:[NSArray class]]) return PCBRFResult(@"HOST_DEFECT", @"OWNER_DEPENDENCY_ENUMERATION_MALFORMED", nil, nil);
        for (i = 0U; i < [deps count]; i++) {
            NSDictionary *d = [deps objectAtIndex:i];
            NSString *dk, *ref, *fid;
            if (![d isKindOfClass:[NSDictionary class]]) continue;
            dk = [d objectForKey:@"kind"]; ref = [d objectForKey:@"owner_ref"];
            if (![dk isKindOfClass:[NSString class]] || ![ref isKindOfClass:[NSString class]] || [ref length] == 0U) return PCBRFResult(@"HOST_DEFECT", @"OWNER_DEPENDENCY_ENTRY_MALFORMED", nil, nil);
            fid = [@"dep-" stringByAppendingString:ref];
            [live addObject:fid];
            [facts addObject:PCBRFFact(fid, [NSString stringWithFormat:@"%@/%@", ([dk isEqualToString:@"USER_TEST"] ? @"UserTest" : @"EvidenceRequest"), ref], YES, nil)];
        }
        /* projected items the owner no longer lists as outstanding: ask the owner's single state definition, never infer */
        for (i = 0U; i < [projected count]; i++) {
            NSDictionary *p = [projected objectAtIndex:i];
            NSString *pid, *origin, *ownerRef, *word;
            BOOL userTest;
            if (![p isKindOfClass:[NSDictionary class]]) continue;
            pid = [p objectForKey:@"id"]; origin = [p objectForKey:@"origin"];
            if (![pid isKindOfClass:[NSString class]] || ![pid hasPrefix:@"dep-"] || [live containsObject:pid]) continue;
            ownerRef = [pid substringFromIndex:4U];
            userTest = ([origin isKindOfClass:[NSString class]] && [origin hasPrefix:@"UserTest/"]);
            word = [self dependencyOwnerStateForKind:(userTest ? @"USER_TEST" : @"EXTERNAL_EVIDENCE") ownerReference:ownerRef];
            if ([word isEqualToString:@"RETURNED"] || [word isEqualToString:@"RETIRED"])
                [facts addObject:PCBRFFact(pid, nil, NO, [@"owner-state/" stringByAppendingString:word])];
            else if ([word isEqualToString:@"OUTSTANDING"])
                [facts addObject:PCBRFFact(pid, origin, YES, nil)];
            else unknown = YES;
        }
        if (unknown) return PCBRFResult(@"UNAVAILABLE", @"DEPENDENCY_OWNER_STATE_UNKNOWN", @"binary-lab-dependency-owner", facts);
        return PCBRFResult(@"VERIFIED", nil, @"binary-lab-dependency-owner", facts);
    }
    return PCBRFResult(@"UNAVAILABLE", @"KIND_HAS_NO_BINARY_LAB_OWNER_READ", nil, nil);
}

@end
