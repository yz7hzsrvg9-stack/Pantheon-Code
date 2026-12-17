#import "PCRefusalDeclaration.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>

/* G5C16 R3 / RD-6: see PCRefusalDeclaration.h.  Objective-C 1.0, GCC 4.0, Leopard Foundation only. */

NSString *const PCRefusalCodeClassContradiction = @"REFUSAL_CLASS_CONTRADICTION";
NSString *const PCRefusalInvariantClassDeclared = @"REFUSAL_CLASS_DECLARED";

static NSString *PCRDString(const char *s)
{
    return [NSString stringWithUTF8String:(s != NULL ? s : "")];
}

static NSString *PCRDErrorText(NSString *code, NSString *message)
{
    return [NSString stringWithFormat:@"%@: %@", code, (message != nil ? message : @"Tool refused the call.")];
}

static NSDictionary *PCRDBuild(NSString *emitter, NSString *code, int provenance, int disposition, int mutation,
                               NSArray *records, NSString *invariant, NSDictionary *facts, NSString *message)
{
    NSMutableDictionary *result = [NSMutableDictionary dictionaryWithCapacity:10U];
    if (![code isKindOfClass:[NSString class]] || [code length] == 0U) code = @"KERNEL_FAILURE_WITHOUT_CODE";
    [result setObject:[NSNumber numberWithBool:NO] forKey:@"ok"];
    [result setObject:code forKey:@"code"];
    [result setObject:PCRDErrorText(code, message) forKey:@"error"];
    [result setObject:PCRDString(pc_refusal_provenance_name(provenance)) forKey:@"provenance"];
    [result setObject:[NSNumber numberWithInt:disposition] forKey:@"disposition"];
    [result setObject:PCRDString(pc_refusal_mutation_name(mutation)) forKey:@"mutation"];
    [result setObject:([records isKindOfClass:[NSArray class]] ? records : [NSArray array]) forKey:@"mutation_records"];
    [result setObject:([invariant isKindOfClass:[NSString class]] && [invariant length] > 0U ? invariant : @"NONE")
               forKey:@"invariant"];
    [result setObject:([facts isKindOfClass:[NSDictionary class]] ? facts : [NSDictionary dictionary]) forKey:@"host_facts"];
    [result setObject:([emitter isKindOfClass:[NSString class]] && [emitter length] > 0U ? emitter : @"UNKNOWN_EMITTER")
               forKey:@"emitter"];
    return result;
}

/* The helper's own runtime check: a disposition outside allowed(provenance) is a contradiction of the emitter's
 * declaration, reported as a host fault naming both sides.  Unreachable in a qualified build (G2(d)). */
static NSDictionary *PCRDContradiction(NSString *emitter, NSString *code, int provenance, int disposition)
{
#if !defined(NDEBUG)
    NSLog(@"PCRefusalDeclaration: %@ declared disposition %d outside allowed(%s) for %@", emitter, disposition,
          pc_refusal_provenance_name(provenance), code);
#endif
    return PCRDBuild(emitter, PCRefusalCodeClassContradiction, PC_PROV_HOST, PC_DISP_HOST_INTERNAL, PC_MUT_NONE, nil,
        PCRefusalInvariantClassDeclared,
        [NSDictionary dictionaryWithObjectsAndKeys:
            (code != nil ? code : @""), @"code",
            (emitter != nil ? emitter : @""), @"emitter",
            PCRDString(pc_refusal_provenance_name(provenance)), @"emitter_provenance",
            [NSNumber numberWithInt:disposition], @"emitter_disposition",
            nil],
        @"The emitter declared a disposition its provenance does not allow.");
}

NSDictionary *PCRefusalModel(NSString *emitter, NSString *code, int provenance, int disposition, NSString *message)
{
    if (!pc_refusal_provenance_is_model(provenance) || !pc_refusal_disposition_allowed(provenance, disposition))
        return PCRDContradiction(emitter, code, provenance, disposition);
    return PCRDBuild(emitter, code, provenance, disposition, PC_MUT_NONE, nil, nil, nil, message);
}

NSDictionary *PCRefusalEnvironment(NSString *emitter, NSString *code, int disposition, NSString *message, NSDictionary *facts)
{
    NSDictionary *result;
    if (!pc_refusal_disposition_allowed(PC_PROV_ENVIRONMENT, disposition))
        return PCRDContradiction(emitter, code, PC_PROV_ENVIRONMENT, disposition);
    result = PCRDBuild(emitter, code, PC_PROV_ENVIRONMENT, disposition, PC_MUT_NONE, nil, nil, nil, message);
    /* Environment facts are diagnostics for the model and the export, not host_facts (which stay {} unless HOST). */
    if ([facts isKindOfClass:[NSDictionary class]] && [facts count] > 0U)
        result = PCRefusalWithExtras(result, [NSDictionary dictionaryWithObject:facts forKey:@"environment_facts"]);
    return result;
}

NSDictionary *PCRefusalUnknown(NSString *emitter, NSString *code, NSString *message)
{
    return PCRDBuild(emitter, code, PC_PROV_UNKNOWN, PC_DISP_CAPABILITY_ADMISSIBILITY, PC_MUT_NONE, nil, nil, nil, message);
}

NSDictionary *PCRefusalHost(NSString *emitter, NSString *code, NSString *invariant, NSDictionary *facts, NSString *message)
{
    return PCRDBuild(emitter, code, PC_PROV_HOST, PC_DISP_HOST_INTERNAL, PC_MUT_NONE, nil,
        ([invariant length] > 0U && ![invariant isEqualToString:@"NONE"] ? invariant : @"HOST_INVARIANT_UNNAMED"),
        facts, message);
}

NSDictionary *PCRefusalHostWithMutation(NSString *emitter, NSString *code, NSString *invariant, NSDictionary *facts,
                                        int mutation, NSArray *records, NSString *message)
{
    if (!pc_refusal_mutation_valid(mutation)) mutation = PC_MUT_UNKNOWN;
    if (mutation == PC_MUT_NONE || mutation == PC_MUT_UNKNOWN) records = nil;
    return PCRDBuild(emitter, code, PC_PROV_HOST, PC_DISP_HOST_INTERNAL, mutation, records,
        ([invariant length] > 0U && ![invariant isEqualToString:@"NONE"] ? invariant : @"HOST_INVARIANT_UNNAMED"),
        facts, message);
}

NSDictionary *PCRefusalDeclared(NSString *emitter, NSString *code, int provenance, int disposition, NSArray *records,
                                NSString *message)
{
    if (!pc_refusal_provenance_valid(provenance) || !pc_refusal_disposition_allowed(provenance, disposition))
        return PCRDContradiction(emitter, code, provenance, disposition);
    if (provenance == PC_PROV_HOST)
        return PCRDBuild(emitter, code, PC_PROV_HOST, PC_DISP_HOST_INTERNAL, PC_MUT_DECLARED, records,
                         @"HOST_INVARIANT_UNNAMED", nil, message);
    return PCRDBuild(emitter, code, provenance, disposition, PC_MUT_DECLARED, records, nil, nil, message);
}

NSDictionary *PCRefusalRolledBack(NSString *emitter, NSString *code, int provenance, int disposition, NSString *invariant,
                                  NSArray *records, NSDictionary *proof, NSDictionary *facts, NSString *message)
{
    BOOL proven = ([proof isKindOfClass:[NSDictionary class]] && [proof count] > 0U);
    int mutation = (proven ? PC_MUT_ROLLED_BACK : PC_MUT_UNKNOWN);
    if (!proven) records = nil;
    if (provenance == PC_PROV_HOST) {
        NSMutableDictionary *hostFacts = [NSMutableDictionary dictionaryWithDictionary:
            ([facts isKindOfClass:[NSDictionary class]] ? facts : [NSDictionary dictionary])];
        if (proven) [hostFacts setObject:proof forKey:@"rollback_proof"];
        return PCRDBuild(emitter, code, PC_PROV_HOST, PC_DISP_HOST_INTERNAL, mutation, records,
            ([invariant length] > 0U && ![invariant isEqualToString:@"NONE"] ? invariant : @"HOST_INVARIANT_UNNAMED"),
            hostFacts, message);
    }
    if (!pc_refusal_provenance_valid(provenance) || !pc_refusal_disposition_allowed(provenance, disposition))
        return PCRDContradiction(emitter, code, provenance, disposition);
    {
        NSDictionary *result = PCRDBuild(emitter, code, provenance, disposition, mutation, records, nil, nil, message);
        if (proven) result = PCRefusalWithExtras(result, [NSDictionary dictionaryWithObject:proof forKey:@"rollback_proof"]);
        return result;
    }
}

NSDictionary *PCRefusalPartialCommit(NSString *emitter, NSString *code, NSString *invariant, NSArray *records,
                                     NSDictionary *facts, NSString *message)
{
    NSDictionary *result = PCRDBuild(emitter, code, PC_PROV_HOST, PC_DISP_HOST_INTERNAL, PC_MUT_DECLARED, records,
        ([invariant length] > 0U ? invariant : @"POST_COMMIT_STAGE_COMPLETES"), facts, message);
    return PCRefusalWithExtras(result, [NSDictionary dictionaryWithObject:[NSNumber numberWithBool:YES] forKey:@"partial_commit"]);
}

static BOOL PCRDIsDeclarationKey(NSString *key)
{
    static NSSet *keys = nil;
    if (keys == nil)
        keys = [[NSSet alloc] initWithObjects:@"ok", @"code", @"provenance", @"disposition", @"mutation",
                @"mutation_records", @"invariant", @"host_facts", @"emitter", nil];
    return [keys containsObject:key];
}

NSDictionary *PCRefusalWithExtras(NSDictionary *refusal, NSDictionary *extras)
{
    NSMutableDictionary *result;
    NSEnumerator *keys;
    id key;
    if (![extras isKindOfClass:[NSDictionary class]] || [extras count] == 0U) return refusal;
    result = [NSMutableDictionary dictionaryWithDictionary:refusal];
    keys = [extras keyEnumerator];
    while ((key = [keys nextObject]) != nil) {
        if ([key isKindOfClass:[NSString class]] && PCRDIsDeclarationKey(key)) continue;
        [result setObject:[extras objectForKey:key] forKey:key];
    }
    return result;
}

BOOL PCRefusalJournalUnsigned(id value, unsigned long *out)
{
    const char *type, *text, *p; char *end; unsigned long number;
    if (![value isKindOfClass:[NSNumber class]]) return NO;
    type=[value objCType];
    if (type==NULL || type[0]=='\0' || type[1]!='\0' || strchr("cCsSiIlLqQ",type[0])==NULL) return NO;
    text=[[value stringValue] UTF8String];
    if (text==NULL || *text=='\0') return NO;
    for (p=text;*p!='\0';p++) if (*p<'0' || *p>'9') return NO;
    errno=0; number=strtoul(text,&end,10);
    if (errno==ERANGE || *end!='\0') return NO;
    if (out!=NULL) *out=number;
    return YES;
}

BOOL PCRefusalHasPartialCommitFlags(NSDictionary *result, BOOL *valid)
{
    id partial, authority;
    BOOL ok;
    if (![result isKindOfClass:[NSDictionary class]]) { if (valid!=NULL) *valid=NO; return YES; }
    partial=[result objectForKey:@"partial_commit"]; authority=[result objectForKey:@"authority_committed"];
    ok=(partial==nil || ([partial isKindOfClass:[NSNumber class]] && ([partial doubleValue]==0.0 || [partial doubleValue]==1.0))) &&
            (authority==nil || ([authority isKindOfClass:[NSNumber class]] && ([authority doubleValue]==0.0 || [authority doubleValue]==1.0)));
    if (valid!=NULL) *valid=ok;
    if (!ok) return YES;
    return ([partial boolValue] || [authority boolValue]);
}

NSDictionary *PCRefusalAddingKnownEffects(NSDictionary *refusal, NSArray *records, BOOL uncertain)
{
    NSMutableArray *known=[NSMutableArray array];
    NSMutableDictionary *result, *hostFacts=nil;
    NSArray *prior;
    id proof=nil, item;
    NSEnumerator *e;
    int mutation;
    BOOL scoped=NO;
    if (![refusal isKindOfClass:[NSDictionary class]] || !PCRefusalDeclarationIsComplete(refusal,NULL)) return refusal;
    if (![records isKindOfClass:[NSArray class]]) { records=[NSArray array]; uncertain=YES; }
    if ([refusal objectForKey:@"known_surviving_records"]!=nil) {
        id existing=[refusal objectForKey:@"known_surviving_records"];
        if (![existing isKindOfClass:[NSArray class]]) uncertain=YES;
        else {
            e=[existing objectEnumerator];
            while ((item=[e nextObject])!=nil) {
                if (![item isKindOfClass:[NSString class]] || [item length]==0U) { uncertain=YES; continue; }
                if (![known containsObject:item]) [known addObject:item];
            }
        }
    }
    e=[records objectEnumerator];
    while ((item=[e nextObject])!=nil) {
        if (![item isKindOfClass:[NSString class]] || [item length]==0U) { uncertain=YES; continue; }
        if (![known containsObject:item]) [known addObject:item];
    }
    if ([known count]==0U && !uncertain) return refusal;
    mutation=PCRefusalMutationOf(refusal);
    prior=[refusal objectForKey:@"mutation_records"];
    if (mutation==PC_MUT_DECLARED) {
        NSMutableArray *combined=[NSMutableArray array];
        e=[prior objectEnumerator];
        while ((item=[e nextObject])!=nil) {
            if (![item isKindOfClass:[NSString class]] || [item length]==0U) { uncertain=YES; continue; }
            if (![combined containsObject:item]) [combined addObject:item];
        }
        e=[known objectEnumerator]; while ((item=[e nextObject])!=nil) if (![combined containsObject:item]) [combined addObject:item];
        known=combined;
    }
    result=[NSMutableDictionary dictionaryWithDictionary:refusal];
    if (mutation==PC_MUT_ROLLED_BACK) {
        proof=[refusal objectForKey:@"rollback_proof"];
        if (proof==nil) proof=[[refusal objectForKey:@"host_facts"] objectForKey:@"rollback_proof"];
        /* A path-specific proof scopes only the single named undone object. */
        scoped=([prior count]==1U && [[prior objectAtIndex:0] isKindOfClass:[NSString class]] &&
                [[prior objectAtIndex:0] hasPrefix:@"/"] &&
                (([proof isKindOfClass:[NSDictionary class]] && [[proof objectForKey:@"path"] isEqual:[prior objectAtIndex:0]] &&
                  [[proof objectForKey:@"lstat_after_remove"] isEqual:@"ENOENT"]) ||
                 ([proof isKindOfClass:[NSString class]] && [proof isEqual:[NSString stringWithFormat:@"lstat(%@)=ENOENT after removal",[prior objectAtIndex:0]]])));
        {
            id hostProof=[[result objectForKey:@"host_facts"] objectForKey:@"rollback_proof"];
            id existing=[result objectForKey:@"rollback_history"];
            NSMutableArray *history=([existing isKindOfClass:[NSArray class]] ? [NSMutableArray arrayWithArray:existing] : [NSMutableArray array]);
            NSMutableDictionary *entry=[NSMutableDictionary dictionaryWithObject:prior forKey:@"records"];
            if (existing!=nil && ![existing isKindOfClass:[NSArray class]]) { uncertain=YES; [entry setObject:existing forKey:@"prior_history"]; }
            if (proof!=nil) [entry setObject:proof forKey:@"proof"];
            if (hostProof!=nil && proof!=hostProof && ![hostProof isEqual:proof]) { [entry setObject:hostProof forKey:@"host_proof"]; scoped=NO; }
            [history addObject:entry];
            [result setObject:history forKey:@"rollback_history"];
        }
        [result removeObjectForKey:@"rollback_proof"];
        if ([[result objectForKey:@"host_facts"] isKindOfClass:[NSDictionary class]]) {
            hostFacts=[NSMutableDictionary dictionaryWithDictionary:[result objectForKey:@"host_facts"]];
            [hostFacts removeObjectForKey:@"rollback_proof"];
            [result setObject:hostFacts forKey:@"host_facts"];
        }
        if (!scoped) uncertain=YES;
    }
    if (mutation!=PC_MUT_ROLLED_BACK) {
        id topProof=[result objectForKey:@"rollback_proof"];
        id hostProof=[[result objectForKey:@"host_facts"] objectForKey:@"rollback_proof"];
        if (topProof!=nil || hostProof!=nil) {
            id existing=[result objectForKey:@"rollback_history"];
            NSMutableArray *history=([existing isKindOfClass:[NSArray class]] ? [NSMutableArray arrayWithArray:existing] : [NSMutableArray array]);
            NSMutableDictionary *entry=[NSMutableDictionary dictionaryWithObject:[NSArray array] forKey:@"records"];
            if (topProof!=nil) [entry setObject:topProof forKey:@"proof"];
            if (hostProof!=nil) [entry setObject:hostProof forKey:@"host_proof"];
            if (existing!=nil && ![existing isKindOfClass:[NSArray class]]) [entry setObject:existing forKey:@"prior_history"];
            [history addObject:entry]; [result setObject:history forKey:@"rollback_history"];
            [result removeObjectForKey:@"rollback_proof"];
            if ([[result objectForKey:@"host_facts"] isKindOfClass:[NSDictionary class]]) {
                hostFacts=[NSMutableDictionary dictionaryWithDictionary:[result objectForKey:@"host_facts"]];
                [hostFacts removeObjectForKey:@"rollback_proof"]; [result setObject:hostFacts forKey:@"host_facts"];
            }
            uncertain=YES;
        }
    }
    if (mutation==PC_MUT_UNKNOWN) uncertain=YES;
    if (uncertain) {
        [result setObject:@"UNKNOWN" forKey:@"mutation"];
        [result setObject:[NSArray array] forKey:@"mutation_records"];
        if ([known count]>0U) [result setObject:known forKey:@"known_surviving_records"];
    } else {
        [result setObject:@"DECLARED" forKey:@"mutation"];
        [result setObject:known forKey:@"mutation_records"];
    }
    return result;
}

NSArray *PCRefusalDeficienciesOf(NSDictionary *refusal)
{
    id v = [refusal isKindOfClass:[NSDictionary class]] ? [refusal objectForKey:@"field_deficiencies"] : nil;
    return [v isKindOfClass:[NSArray class]] ? (NSArray *)v : [NSArray array];
}

NSDictionary *PCRefusalWithDeficiency(NSDictionary *refusal, NSString *kind, NSString *field, NSString *expected, NSArray *allowed)
{
    NSMutableArray *list;
    NSMutableDictionary *entry;
    if (![refusal isKindOfClass:[NSDictionary class]] || ![kind isKindOfClass:[NSString class]] || ![field isKindOfClass:[NSString class]] ||
        [field length] == 0U) return refusal;
    list = [NSMutableArray arrayWithArray:PCRefusalDeficienciesOf(refusal)];
    entry = [NSMutableDictionary dictionaryWithObjectsAndKeys:kind, @"kind", field, @"field",
        ([expected isKindOfClass:[NSString class]] ? expected : @""), @"expected", nil];
    if ([allowed isKindOfClass:[NSArray class]] && [allowed count] > 0U) [entry setObject:[allowed componentsJoinedByString:@"|"] forKey:@"allowed"];
    [list addObject:entry];
    return PCRefusalWithExtras(refusal, [NSDictionary dictionaryWithObject:list forKey:@"field_deficiencies"]);
}

int PCRefusalProvenanceOf(NSDictionary *result)
{
    id v = [result isKindOfClass:[NSDictionary class]] ? [result objectForKey:@"provenance"] : nil;
    if (![v isKindOfClass:[NSString class]]) return PC_PROV_ABSENT;
    return pc_refusal_provenance_from_name([v UTF8String]);
}

int PCRefusalDispositionOf(NSDictionary *result)
{
    id v = [result isKindOfClass:[NSDictionary class]] ? [result objectForKey:@"disposition"] : nil;
    int d;
    if (![v isKindOfClass:[NSNumber class]]) return PC_DISP_ABSENT;
    d = [v intValue];
    return (d == 1 || d == 2 || d == 3 || d == 4 || d == 6) ? d : PC_DISP_ABSENT;
}

int PCRefusalMutationOf(NSDictionary *result)
{
    id v = [result isKindOfClass:[NSDictionary class]] ? [result objectForKey:@"mutation"] : nil;
    if (![v isKindOfClass:[NSString class]]) return PC_MUT_ABSENT;
    return pc_refusal_mutation_from_name([v UTF8String]);
}

BOOL PCRefusalDeclarationIsComplete(NSDictionary *result, NSString **reason)
{
    int prov, disp, mut;
    id v;
    NSString *why = nil;
    if (![result isKindOfClass:[NSDictionary class]]) why = @"result";
    else if (![[result objectForKey:@"ok"] isKindOfClass:[NSNumber class]] || [[result objectForKey:@"ok"] boolValue]) why = @"ok";
    else if (![[result objectForKey:@"code"] isKindOfClass:[NSString class]] || [[result objectForKey:@"code"] length] == 0U) why = @"code";
    else if ((prov = PCRefusalProvenanceOf(result)) == PC_PROV_ABSENT) why = @"provenance";
    else if ((disp = PCRefusalDispositionOf(result)) == PC_DISP_ABSENT) why = @"disposition";
    else if (!pc_refusal_disposition_allowed(prov, disp)) why = @"disposition_not_allowed";
    else if ((mut = PCRefusalMutationOf(result)) == PC_MUT_ABSENT) why = @"mutation";
    else if (![(v = [result objectForKey:@"mutation_records"]) isKindOfClass:[NSArray class]]) why = @"mutation_records";
    else if ((mut == PC_MUT_NONE || mut == PC_MUT_UNKNOWN) && [v count] != 0U) why = @"mutation_records";
    else if (![(v = [result objectForKey:@"invariant"]) isKindOfClass:[NSString class]] || [v length] == 0U) why = @"invariant";
    else if (prov != PC_PROV_HOST && ![v isEqualToString:@"NONE"]) why = @"invariant";
    else if (prov == PC_PROV_HOST && [v isEqualToString:@"NONE"]) why = @"invariant";
    else if (![(v = [result objectForKey:@"host_facts"]) isKindOfClass:[NSDictionary class]]) why = @"host_facts";
    else if (prov != PC_PROV_HOST && [v count] != 0U) why = @"host_facts";
    else if (![(v = [result objectForKey:@"emitter"]) isKindOfClass:[NSString class]] || [v length] == 0U) why = @"emitter";
    if (reason != NULL) *reason = why;
    return why == nil;
}

static int PCRDSeverity(int provenance)
{
    switch (provenance) {
    case PC_PROV_HOST: return 4;
    case PC_PROV_ENVIRONMENT: return 2;
    case PC_PROV_UNKNOWN: return 3;
    case PC_PROV_MODEL_INPUT: case PC_PROV_MODEL_CHOICE: return 1;
    default: return 0;
    }
}

NSDictionary *PCRefusalMostSevereMember(NSArray *members)
{
    NSDictionary *best = nil;
    int bestSeverity = -1;
    unsigned int i;
    for (i = 0U; i < [members count]; i++) {
        NSDictionary *m = [members objectAtIndex:i];
        int s;
        if (![m isKindOfClass:[NSDictionary class]]) continue;
        s = PCRDSeverity(PCRefusalProvenanceOf(m));
        if (s > bestSeverity) { best = m; bestSeverity = s; }
    }
    return best;
}
