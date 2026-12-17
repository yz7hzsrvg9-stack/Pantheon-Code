#import "PCCapabilityRegistry.h"
#import "PCCapabilityAuthority.h"
#import "../Stage16/PCTransactionAdapter.h"   /* RC584 WO-01B: +value:isDeclaredSentinel:integer: (one sentinel rule) */
#include <string.h>
#include <stdlib.h>
#include "../BinaryLab/PCBinaryLabMutationSemantics.h"
#include "../Stage16/PCAcquisitionCore.h"
#import "../BinaryLab/PCInvestigationIntentLayer.h"

static NSString *PCStringFromUTF8(const char *value)
{
    if (value == 0 || value[0] == '\0') return @"";
    return [NSString stringWithUTF8String:value];
}

static NSString *PCFirstSentence(NSString *text)
{
    if (![text isKindOfClass:[NSString class]] || [text length] == 0U) return @"";
    NSRange r = [text rangeOfString:@"."];
    if (r.location == NSNotFound) return text;
    return [text substringToIndex:(r.location + 1U)];
}

/* G5C16 R6 (mechanisms §2.3): every internal `x-pantheon-*` annotation (the declared sentinel) is stripped from the
 * model-facing JSON; the canonical record keeps it for the C02 derivation and the gateway's sentinel resolution. */
static id PCSanitizeSchemaObject(id object)
{
    if ([object isKindOfClass:[NSDictionary class]]) {
        NSMutableDictionary *out = [NSMutableDictionary dictionary];
        NSEnumerator *keys = [(NSDictionary *)object keyEnumerator];
        id key = nil;
        while ((key = [keys nextObject]) != nil) {
            id value = [(NSDictionary *)object objectForKey:key];
            if ([key isKindOfClass:[NSString class]] && [(NSString *)key hasPrefix:@"x-pantheon-"]) continue;
            if ([key isKindOfClass:[NSString class]] && [(NSString *)key isEqualToString:@"description"] &&
                [value isKindOfClass:[NSString class]]) {
                NSString *clean = value;
                if ([clean length] > 0U) [out setObject:clean forKey:key];
                continue;
            }
            id sanitized = PCSanitizeSchemaObject(value);
            if (sanitized != nil) [out setObject:sanitized forKey:key];
        }
        /* A sentinel outside the owner's normal range must be expressible on
         * the wire without widening that range to admit other invalid values. */
        id sentinel=[(NSDictionary *)object objectForKey:@"x-pantheon-sentinel"];
        NSNumber *minimum=[out objectForKey:@"minimum"], *maximum=[out objectForKey:@"maximum"];
        NSArray *values=[out objectForKey:@"enum"];
        BOOL outside=([sentinel isKindOfClass:[NSNumber class]] &&
            (([minimum isKindOfClass:[NSNumber class]] && [sentinel compare:minimum]==NSOrderedAscending) ||
             ([maximum isKindOfClass:[NSNumber class]] && [sentinel compare:maximum]==NSOrderedDescending))) ||
            (sentinel!=nil && [values isKindOfClass:[NSArray class]] && ![values containsObject:sentinel]);
        if (outside) {
            NSMutableDictionary *normal=[NSMutableDictionary dictionary];
            for (NSString *key in [NSArray arrayWithObjects:@"minimum",@"maximum",@"enum",nil]) {
                id constraint=[out objectForKey:key];
                if (constraint!=nil) { [normal setObject:constraint forKey:key]; [out removeObjectForKey:key]; }
            }
            [out setObject:[NSArray arrayWithObjects:normal,[NSDictionary dictionaryWithObject:[NSArray arrayWithObject:sentinel] forKey:@"enum"],nil] forKey:@"anyOf"];
        }
        return out;
    }
    if ([object isKindOfClass:[NSArray class]]) {
        NSMutableArray *out = [NSMutableArray array];
        NSEnumerator *enumerator = [(NSArray *)object objectEnumerator];
        id value = nil;
        while ((value = [enumerator nextObject]) != nil) {
            id sanitized = PCSanitizeSchemaObject(value);
            if (sanitized != nil) [out addObject:sanitized];
        }
        return out;
    }
    return object;
}

static NSString *PCOutcomeForEffect(int effect)
{
    switch (effect) {
        case PCLC_EFFECT_READ: return @"Returns current typed state without scientific or workspace mutation.";
        case PCLC_EFFECT_OBSERVATION: return @"Returns a typed observation or evidence result.";
        case PCLC_EFFECT_SCIENTIFIC_MUTATION: return @"Commits a typed scientific record or scientific-state change when admitted.";
        case PCLC_EFFECT_CONTROL_MUTATION: return @"Commits host-control bookkeeping without changing scientific meaning.";
        case PCLC_EFFECT_ENGINEERING: return @"Performs the bounded engineering operation and returns its typed result.";
        default: return @"Returns a typed Pantheon result.";
    }
}

static NSString *PCBoundaryForAuthority(const PCCanonicalCapabilityAuthorityRow *row)
{
    if (row == 0) return @"Pantheon validates authority and policy at execution time.";
    if (row->host_invocable)
        return @"May be invoked by deterministic host work; the model does not own host-internal sequencing.";
    if (row->effect_class == PCLC_EFFECT_ENGINEERING)
        return @"Execution remains inside the task authority, policy, retention and rollback envelope.";
    if (row->effect_class == PCLC_EFFECT_SCIENTIFIC_MUTATION)
        return @"Record owners validate applicable identity and integrity constraints.";
    return @"Read/observation access does not itself establish scientific terminality or engineering success.";
}

/* J9 (Contract 00 A4): a precondition is shown on the capability that can REFUSE for it.
 * The guard record and the model-facing precondition are the same record; the satisfier
 * (the capability that resolves the requirement) is a different fact and is not used here. */
static NSArray *PCAdvertisedPreconditionsForCapability(NSString *capability)
{
    NSMutableArray *rows = [NSMutableArray array];
    unsigned i;
    for (i = 0U; i < PCCanonicalGuardAuthorityCount(); i++) {
        const PCCanonicalGuardAuthorityRow *guard = PCCanonicalGuardAuthorityAt(i);
        NSString *precondition;
        if (guard == 0 || guard->refusing_csv == 0 || strcmp(guard->refusing_csv, "*") == 0 ||
            !PCCanonicalGuardAdvertisedFor(guard, [capability UTF8String])) continue;
        precondition = PCStringFromUTF8(guard->precondition_text);
        if ([precondition length] == 0U) continue;
        [rows addObject:[NSDictionary dictionaryWithObjectsAndKeys:
            PCStringFromUTF8(guard->code), @"guard_code",
            precondition, @"precondition",
            nil]];
    }
    return rows;
}

/* Contract 03 §5 / E18 / E26: a capability whose map entry is declared in the capability record has its purpose,
 * use-when, provide/handles/asks/early-supply lists, outcome and prerequisite note generated from that record, never
 * from prose written at a call site.  Returns nil when the record declares no entry. */
static NSArray *PCItemsFromBarSeparated(const char *value)
{
    NSString *text = PCStringFromUTF8(value);
    NSMutableArray *items = [NSMutableArray array];
    NSEnumerator *enumerator;
    NSString *item = nil;
    if ([text length] == 0U) return items;
    enumerator = [[text componentsSeparatedByString:@"|"] objectEnumerator];
    while ((item = [enumerator nextObject]) != nil) {
        NSString *trimmed = [item stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        if ([trimmed length] > 0U) [items addObject:trimmed];
    }
    return items;
}

static NSString *PCSentence(NSString *text)
{
    NSString *trimmed = [text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if ([trimmed length] == 0U) return @"";
    if ([trimmed hasSuffix:@"."] || [trimmed hasSuffix:@"?"] || [trimmed hasSuffix:@"!"]) return trimmed;
    return [trimmed stringByAppendingString:@"."];
}

static NSDictionary *PCMapEntryForCapability(NSString *name)
{
    const PCCanonicalCapabilityMapEntryRow *entry = PCCanonicalCapabilityMapEntryLookup([name UTF8String]);
    NSMutableDictionary *record;
    NSString *notNeededBefore;
    if (entry == 0) return nil;
    record = [NSMutableDictionary dictionary];
    [record setObject:PCSentence(PCStringFromUTF8(entry->purpose)) forKey:@"purpose"];
    [record setObject:PCSentence(PCStringFromUTF8(entry->use_when)) forKey:@"use_when"];
    [record setObject:PCItemsFromBarSeparated(entry->provide_in_call) forKey:@"provide_in_call"];
    [record setObject:PCSentence(PCStringFromUTF8(entry->pantheon_handles)) forKey:@"pantheon_handles"];
    [record setObject:PCItemsFromBarSeparated(entry->asks_when_real) forKey:@"asks_when_real"];
    [record setObject:PCSentence(PCStringFromUTF8(entry->optional_early_supply)) forKey:@"optional_early_supply"];
    [record setObject:PCSentence(PCStringFromUTF8(entry->outcome)) forKey:@"entry_outcome"];
    notNeededBefore = PCStringFromUTF8(entry->not_needed_before);
    if ([notNeededBefore length] > 0U)
        [record setObject:PCSentence([NSString stringWithFormat:@"Not needed before %@, %@", notNeededBefore,
            PCStringFromUTF8(entry->not_needed_reason)]) forKey:@"not_a_prerequisite"];
    return record;
}

/* The single rendering of an entry's sections, used for both the tool description and the map text. */
static NSString *PCRenderEntrySections(NSDictionary *record)
{
    NSMutableString *text = [NSMutableString string];
    NSArray *provide = [record objectForKey:@"provide_in_call"];
    NSArray *asks = [record objectForKey:@"asks_when_real"];
    NSString *handles = [record objectForKey:@"pantheon_handles"];
    NSString *early = [record objectForKey:@"optional_early_supply"];
    NSString *notPrerequisite = [record objectForKey:@"not_a_prerequisite"];
    if ([provide count] > 0U)
        [text appendFormat:@" Provide in this call: %@.", [provide componentsJoinedByString:@"; "]];
    if ([handles length] > 0U)
        [text appendFormat:@" Pantheon handles: %@", handles];
    if ([asks count] > 0U)
        [text appendFormat:@" Pantheon asks you only when it becomes real: %@.", [asks componentsJoinedByString:@"; "]];
    if ([early length] > 0U)
        [text appendFormat:@" Optional early supply: %@", early];
    if ([notPrerequisite length] > 0U)
        [text appendFormat:@" %@", notPrerequisite];
    return text;
}

/* ---------------------------------------------------------------- G5C16 RD-4 / R6: schema owners (amend-contract §2) */

/* amend-contract §2.5 (C side, one lookup, no logic): the structural owner of a journaled capability.  Order: the 27
 * PCBinaryLabMutationSemantics rows; binary_lab_revise_hypothesis -> PCIILReviseFields / PCIILRevisePresentation;
 * PC_ACQ_CAPABILITY -> pc_acq_fields / pc_acq_presentation; else 0. */
typedef struct {
    const pc_tx_field_spec *fields; int field_count;
    const pc_tx_field_presentation *presentation; int presentation_count;
} PCJournaledSchemaSource;

static int PCJournaledSchemaSourceFor(const char *capability, PCJournaledSchemaSource *out)
{
    const PCBinaryLabMutationSemanticsRow *row;
    if (capability == NULL || out == NULL) return 0;
    memset(out, 0, sizeof *out);
    row = PCBinaryLabMutationSemanticsLookup(capability);
    if (row != NULL) {
        out->fields = row->fields; out->field_count = row->field_count;
#if defined(PCBLM_HAS_PRESENTATION) && PCBLM_HAS_PRESENTATION
        out->presentation = row->presentation; out->presentation_count = row->presentation_count;
#endif
        /* without the owner's presentation table the generator fails closed (TOOL_DESCRIPTION_MISSING): no schema is invented */
        return 1;
    }
    if (strcmp(capability, "binary_lab_revise_hypothesis") == 0) {
        out->fields = PCIILReviseFields; out->field_count = PCIILReviseFieldCount;
        out->presentation = PCIILRevisePresentation; out->presentation_count = PCIILRevisePresentationCount;
        return 1;
    }
    if (strcmp(capability, PC_ACQ_CAPABILITY) == 0) {
        out->fields = pc_acq_fields; out->field_count = pc_acq_field_count;
#if defined(PC_ACQ_HAS_PRESENTATION) && PC_ACQ_HAS_PRESENTATION
        out->presentation = pc_acq_presentation; out->presentation_count = pc_acq_presentation_count;
#endif
        return 1;
    }
    if (strcmp(capability, PC_PHAROS_CAPABILITY) == 0) {
        out->fields = pc_pharos_fields; out->field_count = pc_pharos_field_count;
        out->presentation = pc_pharos_presentation; out->presentation_count = pc_pharos_presentation_count;
        return 1;
    }
    return 0;
}

static const pc_tx_field_presentation *PCJSPresentationFor(const PCJournaledSchemaSource *src, const char *path)
{
    int i;
    for (i = 0; i < src->presentation_count; i++)
        if (src->presentation[i].path != NULL && strcmp(src->presentation[i].path, path) == 0) return &src->presentation[i];
    return NULL;
}

static const pc_tx_field_spec *PCJSFieldFor(const PCJournaledSchemaSource *src, const char *path)
{
    int i;
    for (i = 0; i < src->field_count; i++)
        if (src->fields[i].path != NULL && strcmp(src->fields[i].path, path) == 0) return &src->fields[i];
    return NULL;
}

/* G5C16 PD-13 (owner-approved Option A): does the presentation row of `path` (an OBJECT with child rows, or an ARRAY with "a[]."
 * child rows) carry open_object, i.e. typed children AND additionalProperties:true?  NULL-safe (S3 reports a missing row). */
static BOOL PCJSOpenWithChildren(const PCJournaledSchemaSource *src, const char *path)
{
    const pc_tx_field_presentation *p = PCJSPresentationFor(src, path);
    return (p != NULL && p->open_object) ? YES : NO;
}

static NSString *PCJSJSONType(pc_tx_type type, int hasRange)
{
    switch (type) {
        case PC_TX_T_STRING: return @"string";
        case PC_TX_T_NUMBER: return (hasRange ? @"integer" : @"number");
        case PC_TX_T_BOOL: return @"boolean";
        case PC_TX_T_ARRAY: return @"array";
        case PC_TX_T_OBJECT: return @"object";
        default: return nil;
    }
}

static BOOL PCJSFail(NSString **error, NSString *kind, const char *path)
{
    if (error != NULL) *error = [NSString stringWithFormat:@"%@ path=%s", kind, (path != NULL ? path : "")];
    return NO;
}

/* Splits `path` (amend-contract §2.3 grammar) into its parent key and whether the last step is an array element
 * ("a[].b": parent "a", element YES; "a.b": parent "a", element NO; "a": parent "", element NO). */
static void PCJSParentOf(const char *path, char *parent, size_t cap, BOOL *element)
{
    const char *dot = strrchr(path, '.');
    size_t n;
    *element = NO;
    parent[0] = '\0';
    if (dot == NULL) return;
    n = (size_t)(dot - path);
    if (n >= 2U && path[n - 1U] == ']' && path[n - 2U] == '[') { *element = YES; n -= 2U; }
    if (n >= cap) n = cap - 1U;
    memcpy(parent, path, n);
    parent[n] = '\0';
}

static id PCJSSentinelValue(const pc_tx_field_presentation *p)
{
    switch (p->sentinel) {
        case PC_TX_SENTINEL_EMPTY_STRING: return @"";
        case PC_TX_SENTINEL_EMPTY_ARRAY: return [NSArray array];
        case PC_TX_SENTINEL_FALSE: return [NSNumber numberWithBool:NO];
        case PC_TX_SENTINEL_INTEGER: return [NSNumber numberWithLong:p->sentinel_integer];
        default: return nil;
    }
}

/* amend-contract §2.3 / §2.4: G from the field table (structure) and the presentation table (description, range, scalar
 * items, open object, sentinel).  *strict = every object of G is closed and every property is required. */
static NSDictionary *PCJSBuildSchema(const PCJournaledSchemaSource *src, NSString **description, BOOL *strict,
                                     NSString **error)
{
    NSMutableDictionary *nodes = [NSMutableDictionary dictionary];          /* path -> property schema */
    NSMutableDictionary *children = [NSMutableDictionary dictionary];       /* path -> NSNumber child-row count */
    NSMutableArray *rootRequired = [NSMutableArray array];
    NSMutableDictionary *rootProperties = [NSMutableDictionary dictionary];
    const pc_tx_field_presentation *rootPresentation = PCJSPresentationFor(src, "");
    BOOL allStrict = YES;
    int i;

    if (rootPresentation == NULL || rootPresentation->description == NULL || rootPresentation->description[0] == '\0') {
        PCJSFail(error, @"TOOL_DESCRIPTION_MISSING", "");
        return nil;
    }
    for (i = 0; i < src->field_count; i++) {          /* pass 1: one property schema per field row */
        const pc_tx_field_spec *f = &src->fields[i];
        const pc_tx_field_presentation *p;
        NSMutableDictionary *node;
        NSString *type;
        size_t n;
        if (f->path == NULL || f->path[0] == '\0') { PCJSFail(error, @"PARENT_ROW_MISSING", ""); return nil; }
        n = strlen(f->path);
        if (n >= 2U && f->path[n - 1U] == ']' && f->path[n - 2U] == '[') {
            PCJSFail(error, @"ELEMENT_ROW_IN_FIELD_TABLE", f->path); return nil;
        }
        p = PCJSPresentationFor(src, f->path);
        if (p == NULL) { PCJSFail(error, @"FIELD_WITHOUT_PRESENTATION", f->path); return nil; }
        if (p->description == NULL || p->description[0] == '\0') { PCJSFail(error, @"EMPTY_DESCRIPTION", f->path); return nil; }
        if (p->has_range && f->type != PC_TX_T_NUMBER) { PCJSFail(error, @"RANGE_ON_NON_NUMBER", f->path); return nil; }
        type = PCJSJSONType(f->type, p->has_range);
        if (type == nil) { PCJSFail(error, @"FIELD_TYPE_NOT_REPRESENTABLE", f->path); return nil; }
        node = [NSMutableDictionary dictionaryWithObjectsAndKeys:
            type, @"type", [NSString stringWithUTF8String:p->description], @"description", nil];
        if (f->enum_values != NULL) {
            NSMutableArray *values = [NSMutableArray array];
            int k;
            for (k = 0; f->enum_values[k] != NULL; k++) [values addObject:[NSString stringWithUTF8String:f->enum_values[k]]];
            /* RC584 WO-01 (FAM-1, latent class): what the model is shown must admit what C02 admits.  A declared "" sentinel is
             * admissible whether or not the enum lists it (PCTransactionCore validate_static), so the shown enum gains "" exactly as a
             * direct tool's does in PCAgentStrictObjectSchema ("an enum gains \"\""). */
            if (p->sentinel == PC_TX_SENTINEL_EMPTY_STRING && ![values containsObject:@""]) [values addObject:@""];
            [node setObject:values forKey:@"enum"];
        }
        if (p->has_range) {
            [node setObject:[NSNumber numberWithLongLong:p->minimum] forKey:@"minimum"];
            [node setObject:[NSNumber numberWithLongLong:p->maximum] forKey:@"maximum"];
        }
        if (p->sentinel != PC_TX_SENTINEL_NONE) {
            BOOL matches = ((p->sentinel == PC_TX_SENTINEL_EMPTY_STRING && f->type == PC_TX_T_STRING) ||
                            (p->sentinel == PC_TX_SENTINEL_EMPTY_ARRAY && f->type == PC_TX_T_ARRAY) ||
                            (p->sentinel == PC_TX_SENTINEL_FALSE && f->type == PC_TX_T_BOOL) ||
                            (p->sentinel == PC_TX_SENTINEL_INTEGER && f->type == PC_TX_T_NUMBER));
            /* Optional strings may also use the empty sentinel: omission and an
             * explicit empty value must reach the owner as the same absence.
             * Other sentinel kinds retain the required-field invariant. */
            if (!f->required && p->sentinel != PC_TX_SENTINEL_EMPTY_STRING) { PCJSFail(error, @"SENTINEL_ON_OPTIONAL", f->path); return nil; }
            if (!matches) { PCJSFail(error, @"SENTINEL_TYPE_MISMATCH", f->path); return nil; }
            [node setObject:PCJSSentinelValue(p) forKey:@"x-pantheon-sentinel"];
        }
        if (p->items != PC_TX_T_ABSENT) {
            NSString *itemType = PCJSJSONType(p->items, 0);
            if (f->type != PC_TX_T_ARRAY || itemType == nil || p->items == PC_TX_T_ARRAY || p->items == PC_TX_T_OBJECT) {
                PCJSFail(error, @"ITEMS_CONFLICT", f->path); return nil;
            }
            [node setObject:[NSDictionary dictionaryWithObject:itemType forKey:@"type"] forKey:@"items"];
        }
        if (!f->required) allStrict = NO;
        [nodes setObject:node forKey:[NSString stringWithUTF8String:f->path]];
    }
    for (i = 0; i < src->field_count; i++) {          /* pass 2: attach each row to its parent (any depth) */
        const pc_tx_field_spec *f = &src->fields[i];
        NSString *key = [NSString stringWithUTF8String:f->path];
        NSMutableDictionary *node = [nodes objectForKey:key];
        char parent[PC_TX_NAME + 8];
        BOOL element = NO;
        const char *leaf = strrchr(f->path, '.');
        PCJSParentOf(f->path, parent, sizeof parent, &element);
        if (parent[0] == '\0') {
            [rootProperties setObject:node forKey:key];
            if (f->required) [rootRequired addObject:key];
        } else {
            const pc_tx_field_spec *pf = PCJSFieldFor(src, parent);
            NSString *parentKey = [NSString stringWithUTF8String:parent];
            NSMutableDictionary *parentNode = [nodes objectForKey:parentKey];
            NSMutableDictionary *container = nil;
            NSString *leafKey = [NSString stringWithUTF8String:(leaf != NULL ? leaf + 1 : f->path)];
            if (pf == NULL || parentNode == nil) { PCJSFail(error, @"PARENT_ROW_MISSING", f->path); return nil; }
            if (pf->cls != f->cls || pf->invalidates_steps != f->invalidates_steps) {
                PCJSFail(error, @"NESTED_ROW_CLASS_MISMATCH", f->path); return nil;
            }
            if (element) {
                if (pf->type != PC_TX_T_ARRAY) { PCJSFail(error, @"PARENT_ROW_MISSING", f->path); return nil; }
                if (PCJSPresentationFor(src, parent) != NULL && PCJSPresentationFor(src, parent)->items != PC_TX_T_ABSENT) {
                    PCJSFail(error, @"ITEMS_CONFLICT", parent); return nil;     /* scalar items and a[]. children */
                }
                container = [parentNode objectForKey:@"items"];
                if (container == nil) {
                    container = [NSMutableDictionary dictionaryWithObjectsAndKeys:@"object", @"type",
                        [NSMutableDictionary dictionary], @"properties", [NSNumber numberWithBool:PCJSOpenWithChildren(src, parent)],
                        @"additionalProperties", [NSMutableArray array], @"required", nil];   /* PD-13: open_object on the array row */
                    [parentNode setObject:container forKey:@"items"];
                }
            } else {
                if (pf->type != PC_TX_T_OBJECT) { PCJSFail(error, @"PARENT_ROW_MISSING", f->path); return nil; }
                container = parentNode;
                if ([container objectForKey:@"properties"] == nil) {
                    [container setObject:[NSMutableDictionary dictionary] forKey:@"properties"];
                    [container setObject:[NSNumber numberWithBool:PCJSOpenWithChildren(src, parent)] forKey:@"additionalProperties"];   /* PD-13 */
                    [container setObject:[NSMutableArray array] forKey:@"required"];
                }
            }
            [(NSMutableDictionary *)[container objectForKey:@"properties"] setObject:node forKey:leafKey];
            if (f->required) [(NSMutableArray *)[container objectForKey:@"required"] addObject:leafKey];
            [children setObject:[NSNumber numberWithInt:[[children objectForKey:parentKey] intValue] + 1] forKey:parentKey];
        }
    }
    for (i = 0; i < src->field_count; i++) {          /* pass 3: closed versus open objects (§2.3 rule 9) */
        const pc_tx_field_spec *f = &src->fields[i];
        if ((f->type == PC_TX_T_OBJECT || f->type == PC_TX_T_ARRAY) &&
            [[children objectForKey:[NSString stringWithUTF8String:f->path]] intValue] > 0) {
            /* G5C16 PD-13 (owner-approved Option A; amend-contract §2.3 rules 4/9 amendment): an OBJECT row with child rows, or an
             * ARRAY row with "a[]." child rows, whose presentation is open_object has typed children AND additionalProperties:true
             * (set where the container is created, above): an intentionally open object, so the capability is strict:false.
             * Which shapes may carry the flag is the closed list of g5c16_schema_owner_gate.py (S5), not this generator. */
            if (PCJSOpenWithChildren(src, f->path)) allStrict = NO;
            continue;
        }
        if (f->type != PC_TX_T_OBJECT) continue;
        if (!PCJSPresentationFor(src, f->path)->open_object) { PCJSFail(error, @"OBJECT_WITHOUT_SHAPE", f->path); return nil; }
        allStrict = NO;                               /* an intentionally open object: the capability is strict:false */
    }
    for (i = 0; i < src->field_count; i++) {          /* pass 3b (PD-11; REGISTRY generator point): an ARRAY row with neither
                                                       * presentation `items` nor "a[]." child rows is an array of open
                                                       * elements (G5C15 items additionalProperties:true): strict:false */
        const pc_tx_field_spec *f = &src->fields[i];
        if (f->type != PC_TX_T_ARRAY || PCJSPresentationFor(src, f->path)->items != PC_TX_T_ABSENT) continue;
        if ([[children objectForKey:[NSString stringWithUTF8String:f->path]] intValue] > 0) continue;   /* "a[].b" rows count
                                                                                                    * under parent "a" (pass 2) */
        allStrict = NO;
    }
    for (i = 0; i < src->presentation_count; i++) {   /* S3: every presentation row except "" names a field row */
        const char *path = src->presentation[i].path;
        if (path == NULL || path[0] == '\0') continue;
        if (PCJSFieldFor(src, path) == NULL) { PCJSFail(error, @"PRESENTATION_WITHOUT_FIELD", path); return nil; }
    }
    if (description != NULL) *description = [NSString stringWithUTF8String:rootPresentation->description];
    if (strict != NULL) *strict = allStrict;
    return [NSDictionary dictionaryWithObjectsAndKeys:@"object", @"type", rootProperties, @"properties",
        [NSNumber numberWithBool:NO], @"additionalProperties", rootRequired, @"required", nil];
}

/* ---- R6 derivation for DIRECT capabilities (mechanisms §2.2.1, amend-contract §2.5): one walk of the record's schema ---- */

static pc_tx_type PCDSType(NSString *jsonType)
{
    if (![jsonType isKindOfClass:[NSString class]]) return PC_TX_T_ABSENT;
    if ([jsonType isEqualToString:@"string"]) return PC_TX_T_STRING;
    if ([jsonType isEqualToString:@"integer"] || [jsonType isEqualToString:@"number"]) return PC_TX_T_NUMBER;
    if ([jsonType isEqualToString:@"boolean"]) return PC_TX_T_BOOL;
    if ([jsonType isEqualToString:@"array"]) return PC_TX_T_ARRAY;
    if ([jsonType isEqualToString:@"object"]) return PC_TX_T_OBJECT;
    return PC_TX_T_ABSENT;
}

static char *PCDSStrdup(NSString *text)
{
    const char *utf8 = ([text isKindOfClass:[NSString class]] ? [text UTF8String] : "");
    size_t n = strlen(utf8 != NULL ? utf8 : "");
    char *copy = (char *)malloc(n + 1U);
    if (copy != NULL) memcpy(copy, (utf8 != NULL ? utf8 : ""), n + 1U);
    return copy;
}

static BOOL PCDSClosedObject(NSDictionary *schema)
{
    id additional = [schema objectForKey:@"additionalProperties"];
    return ([[schema objectForKey:@"properties"] isKindOfClass:[NSDictionary class]] &&
            [additional isKindOfClass:[NSNumber class]] && ![additional boolValue]);
}

/* rows: NSMutableDictionary per field, in walk order; keys path type required enum cls description has_range minimum
 * maximum items open_object sentinel sentinel_integer */
static BOOL PCDSWalk(NSDictionary *objectSchema, NSString *prefix, BOOL element, NSString *identityKey,
                     NSMutableArray *rows, NSString **error)
{
    NSDictionary *properties = [objectSchema objectForKey:@"properties"];
    NSArray *required = ([[objectSchema objectForKey:@"required"] isKindOfClass:[NSArray class]]
        ? [objectSchema objectForKey:@"required"] : [NSArray array]);
    NSEnumerator *keys;
    NSString *key;
    if (![properties isKindOfClass:[NSDictionary class]]) return YES;
    keys = [[[properties allKeys] sortedArrayUsingSelector:@selector(compare:)] objectEnumerator];
    while ((key = [keys nextObject]) != nil) {
        NSDictionary *property = [properties objectForKey:key];
        NSString *path = ([prefix length] == 0U ? key
            : [NSString stringWithFormat:(element ? @"%@[].%@" : @"%@.%@"), prefix, key]);
        NSMutableDictionary *row;
        pc_tx_type type;
        id sentinel;
        if (![property isKindOfClass:[NSDictionary class]] ||
            (type = PCDSType([property objectForKey:@"type"])) == PC_TX_T_ABSENT) {
            if (error != NULL) *error = [NSString stringWithFormat:@"SCHEMA_TYPE_UNSUPPORTED path=%@", path];
            return NO;
        }
        if ([path lengthOfBytesUsingEncoding:NSUTF8StringEncoding] + 2U >= (NSUInteger)PC_TX_NAME) {
            if (error != NULL) *error = [NSString stringWithFormat:@"SCHEMA_PATH_TOO_LONG path=%@", path];
            return NO;
        }
        row = [NSMutableDictionary dictionaryWithObjectsAndKeys:path, @"path", [NSNumber numberWithInt:(int)type], @"type",
            [NSNumber numberWithBool:[required containsObject:key]], @"required",
            [NSNumber numberWithInt:(([prefix length] == 0U && [identityKey isEqualToString:key])
                ? (int)PC_TX_FIELD_IDENTITY : (int)PC_TX_FIELD_AMENDABLE)], @"cls",
            ([[property objectForKey:@"description"] isKindOfClass:[NSString class]] ? [property objectForKey:@"description"] : @""),
                @"description", nil];
        if ([[property objectForKey:@"enum"] isKindOfClass:[NSArray class]]) [row setObject:[property objectForKey:@"enum"] forKey:@"enum"];
        if ([[property objectForKey:@"type"] isEqualToString:@"integer"] &&
            [[property objectForKey:@"minimum"] isKindOfClass:[NSNumber class]] &&
            [[property objectForKey:@"maximum"] isKindOfClass:[NSNumber class]]) {
            [row setObject:[NSNumber numberWithBool:YES] forKey:@"has_range"];
            [row setObject:[property objectForKey:@"minimum"] forKey:@"minimum"];
            [row setObject:[property objectForKey:@"maximum"] forKey:@"maximum"];
        }
        sentinel = [property objectForKey:@"x-pantheon-sentinel"];
        if (sentinel != nil) {
            int kind = (int)PC_TX_SENTINEL_NONE;
            if (type == PC_TX_T_STRING && [sentinel isKindOfClass:[NSString class]]) kind = (int)PC_TX_SENTINEL_EMPTY_STRING;
            else if (type == PC_TX_T_ARRAY && [sentinel isKindOfClass:[NSArray class]]) kind = (int)PC_TX_SENTINEL_EMPTY_ARRAY;
            else if (type == PC_TX_T_BOOL && [sentinel isKindOfClass:[NSNumber class]]) kind = (int)PC_TX_SENTINEL_FALSE;
            else if (type == PC_TX_T_NUMBER && [sentinel isKindOfClass:[NSNumber class]]) {
                kind = (int)PC_TX_SENTINEL_INTEGER;
                [row setObject:sentinel forKey:@"sentinel_integer"];
            }
            if (kind == (int)PC_TX_SENTINEL_NONE) {
                if (error != NULL) *error = [NSString stringWithFormat:@"SENTINEL_TYPE_MISMATCH path=%@", path];
                return NO;
            }
            [row setObject:[NSNumber numberWithInt:kind] forKey:@"sentinel"];
        }
        [rows addObject:row];
        if (type == PC_TX_T_OBJECT) {
            if (PCDSClosedObject(property)) {
                if (!PCDSWalk(property, path, NO, nil, rows, error)) return NO;
            } else {
                [row setObject:[NSNumber numberWithBool:YES] forKey:@"open_object"];
            }
        } else if (type == PC_TX_T_ARRAY) {
            NSDictionary *items = [property objectForKey:@"items"];
            if ([items isKindOfClass:[NSDictionary class]]) {
                pc_tx_type itemType = PCDSType([items objectForKey:@"type"]);
                if (itemType == PC_TX_T_OBJECT && PCDSClosedObject(items)) {
                    if (!PCDSWalk(items, path, YES, nil, rows, error)) return NO;
                } else if (itemType != PC_TX_T_ABSENT && itemType != PC_TX_T_OBJECT && itemType != PC_TX_T_ARRAY) {
                    [row setObject:[NSNumber numberWithInt:(int)itemType] forKey:@"items"];
                }
            }
        }
    }
    return YES;
}

/* Process-lifetime C arrays for one derived capability (the C02 engine keeps the pointers; never freed). */
static BOOL PCDSMaterialise(NSArray *rows, NSString *toolDescription, pc_tx_field_spec **fieldsOut,
                            pc_tx_field_presentation **presentationOut)
{
    unsigned n = (unsigned)[rows count], i;
    pc_tx_field_spec *fields = (pc_tx_field_spec *)calloc((size_t)(n > 0U ? n : 1U), sizeof(pc_tx_field_spec));
    pc_tx_field_presentation *presentation = (pc_tx_field_presentation *)calloc((size_t)n + 1U, sizeof(pc_tx_field_presentation));
    if (fields == NULL || presentation == NULL) { free(fields); free(presentation); return NO; }
    presentation[0].path = "";
    presentation[0].description = PCDSStrdup(toolDescription);
    presentation[0].items = PC_TX_T_ABSENT;
    presentation[0].sentinel = PC_TX_SENTINEL_NONE;
    for (i = 0U; i < n; i++) {
        NSDictionary *row = [rows objectAtIndex:i];
        NSArray *values = [row objectForKey:@"enum"];
        char *path = PCDSStrdup([row objectForKey:@"path"]);
        pc_tx_field_presentation *p = &presentation[i + 1U];
        fields[i].path = path;
        fields[i].type = (pc_tx_type)[[row objectForKey:@"type"] intValue];
        fields[i].required = ([[row objectForKey:@"required"] boolValue] ? 1 : 0);
        fields[i].cls = (pc_tx_field_class)[[row objectForKey:@"cls"] intValue];
        fields[i].invalidates_steps = 0U;
        fields[i].enum_values = NULL;
        if ([values isKindOfClass:[NSArray class]]) {
            const char **list = (const char **)calloc((size_t)[values count] + 1U, sizeof(const char *));
            unsigned k;
            if (list != NULL) {
                for (k = 0U; k < (unsigned)[values count]; k++)
                    list[k] = PCDSStrdup([[values objectAtIndex:k] description]);
                fields[i].enum_values = list;
            }
        }
        p->path = path;
        p->description = PCDSStrdup([row objectForKey:@"description"]);
        p->has_range = ([[row objectForKey:@"has_range"] boolValue] ? 1 : 0);
        p->minimum = [[row objectForKey:@"minimum"] longLongValue];
        p->maximum = [[row objectForKey:@"maximum"] longLongValue];
        p->items = ([row objectForKey:@"items"] != nil ? (pc_tx_type)[[row objectForKey:@"items"] intValue] : PC_TX_T_ABSENT);
        p->open_object = ([[row objectForKey:@"open_object"] boolValue] ? 1 : 0);
        p->sentinel = ([row objectForKey:@"sentinel"] != nil ? (pc_tx_sentinel_kind)[[row objectForKey:@"sentinel"] intValue]
                                                              : PC_TX_SENTINEL_NONE);
        p->sentinel_integer = [[row objectForKey:@"sentinel_integer"] longValue];
    }
    *fieldsOut = fields;
    *presentationOut = presentation;
    return YES;
}

/* the schema's x-pantheon-sentinel object -> the engine's sentinel kind (the inverse of PCJSSentinelValue) */
static int PCDSSentinelKindOf(id sentinel)
{
    if ([sentinel isKindOfClass:[NSString class]]) return (int)PC_TX_SENTINEL_EMPTY_STRING;
    if ([sentinel isKindOfClass:[NSArray class]]) return (int)PC_TX_SENTINEL_EMPTY_ARRAY;
    if ([sentinel isKindOfClass:[NSNumber class]])
        return (CFGetTypeID((CFTypeRef)sentinel) == CFBooleanGetTypeID()) ? (int)PC_TX_SENTINEL_FALSE : (int)PC_TX_SENTINEL_INTEGER;
    return (int)PC_TX_SENTINEL_NONE;
}
static long PCDSSentinelIntegerOf(id sentinel)
{
    return ([sentinel isKindOfClass:[NSNumber class]] ? [sentinel longValue] : 0L);
}

static NSDictionary *PCDSResolveSentinels(NSDictionary *arguments, NSDictionary *objectSchema)
{
    NSDictionary *properties = [objectSchema objectForKey:@"properties"];
    NSMutableDictionary *resolved;
    NSEnumerator *keys;
    id key;
    if (![arguments isKindOfClass:[NSDictionary class]] || ![properties isKindOfClass:[NSDictionary class]]) return arguments;
    resolved = [NSMutableDictionary dictionaryWithCapacity:[arguments count]];
    keys = [arguments keyEnumerator];
    while ((key = [keys nextObject]) != nil) {
        id value = [arguments objectForKey:key];
        NSDictionary *property = [properties objectForKey:key];
        id sentinel = ([property isKindOfClass:[NSDictionary class]] ? [property objectForKey:@"x-pantheon-sentinel"] : nil);
        /* RC584 WO-01B: the declared sentinel means "absent", decided by C02's own predicate (a whitespace-only string is the empty-string
         * sentinel for the engine, so it is absent for the owner too; an exact-equality test here left it reaching the owner). */
        if (sentinel != nil &&
            [PCTransactionAdapter value:value isDeclaredSentinel:PCDSSentinelKindOf(sentinel) integer:PCDSSentinelIntegerOf(sentinel)])
            continue;
        if ([property isKindOfClass:[NSDictionary class]] && PCDSClosedObject(property) && [value isKindOfClass:[NSDictionary class]])
            value = PCDSResolveSentinels(value, property);
        else if ([property isKindOfClass:[NSDictionary class]] && [value isKindOfClass:[NSArray class]] &&
                 [[property objectForKey:@"items"] isKindOfClass:[NSDictionary class]] &&
                 PCDSClosedObject([property objectForKey:@"items"])) {
            /* G5C16 PD-11: "a[].b" sentinels of a closed element object are absent too (every listed path) */
            NSMutableArray *elements = [NSMutableArray arrayWithCapacity:[(NSArray *)value count]];
            NSUInteger k;
            for (k = 0U; k < [(NSArray *)value count]; k++)
                [elements addObject:PCDSResolveSentinels([(NSArray *)value objectAtIndex:k], [property objectForKey:@"items"])];
            value = elements;
        }
        [resolved setObject:value forKey:key];
    }
    return resolved;
}

/* This is a projection through the existing declared schema. Exact decimal
 * arithmetic is owned by C02; malformed/fractional facts remain for its
 * normal typed admission, keyed by decoded object/array paths. */
static id PCDSNormaliseIntegerTree(id value, NSDictionary *schema, NSArray *path, NSDictionary *tokens, BOOL strict, NSMutableDictionary *issues)
{
    NSString *type=[schema objectForKey:@"type"];
    if ([type isEqualToString:@"object"] && [value isKindOfClass:[NSDictionary class]]) {
        NSDictionary *properties=[schema objectForKey:@"properties"]; NSMutableDictionary *out=[NSMutableDictionary dictionaryWithDictionary:value];
        for (id key in [value allKeys]) {
            id childSchema=([properties isKindOfClass:[NSDictionary class]] ? [properties objectForKey:key] : nil);
            if ([key isKindOfClass:[NSString class]] && [childSchema isKindOfClass:[NSDictionary class]]) {
                id projected=PCDSNormaliseIntegerTree([value objectForKey:key],childSchema,[path arrayByAddingObject:key],tokens,strict,issues);
                if (projected!=nil) [out setObject:projected forKey:key];
            }
        }
        return out;
    }
    if ([type isEqualToString:@"array"] && [value isKindOfClass:[NSArray class]]) {
        id itemSchema=[schema objectForKey:@"items"]; NSMutableArray *out=[NSMutableArray arrayWithCapacity:[value count]]; NSUInteger i;
        for (i=0U;i<[value count];i++) {
            id item=[value objectAtIndex:i];
            id projected=([itemSchema isKindOfClass:[NSDictionary class]] ? PCDSNormaliseIntegerTree(item,itemSchema,[path arrayByAddingObject:[NSNumber numberWithUnsignedInteger:i]],tokens,strict,issues) : item);
            [out addObject:(projected!=nil?projected:item)];
        }
        return out;
    }
    if ([type isEqualToString:@"integer"] && [value isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)value)!=CFBooleanGetTypeID()) {
        NSString *token=[tokens objectForKey:path]; const char *encoding=[value objCType]; long long exact=0LL; int floating=0;
        BOOL strictField=(strict && [path count]==1U && ([[path objectAtIndex:0] isEqual:@"timeout_s"] || [[path objectAtIndex:0] isEqual:@"max_output_bytes"]));
        if (![token isKindOfClass:[NSString class]]) token=[value stringValue];
        pc_tx_numeric_status status=pc_tx_exact_integer([token UTF8String],&exact,&floating);
        if ([tokens objectForKey:path]==nil && encoding!=NULL && (encoding[0]=='d' || encoding[0]=='f')) floating=1;
        if ((strictField && floating) || status==PC_TX_NUM_FRACTION || status==PC_TX_NUM_INVALID)
            [issues setObject:[NSNumber numberWithInt:1] forKey:path];
        else if (status==PC_TX_NUM_OVERFLOW)
            [issues setObject:[NSNumber numberWithInt:2] forKey:path];
        else return [NSNumber numberWithLongLong:exact];
    }
    return value;
}

@implementation PCCapabilityRegistry

+ (NSDictionary *)argumentsByNormalisingIntegers:(NSDictionary *)arguments schema:(NSDictionary *)schema
                                    numericTokens:(NSDictionary *)tokens strictCallLimits:(BOOL)strict
                                           issues:(NSDictionary **)issues
{
    NSMutableDictionary *found=[NSMutableDictionary dictionary];
    id result=([arguments isKindOfClass:[NSDictionary class]] && [schema isKindOfClass:[NSDictionary class]]
        ? PCDSNormaliseIntegerTree(arguments,schema,[NSArray array],tokens,strict,found) : arguments);
    if (issues!=NULL) *issues=[NSDictionary dictionaryWithDictionary:found];
    return result;
}

+ (NSDictionary *)canonicalRecordNamed:(NSString *)name
                            description:(NSString *)description
                             parameters:(NSDictionary *)parameters
                                 strict:(BOOL)strict
{
    if (![name isKindOfClass:[NSString class]] || [name length] == 0U) return nil;
    const PCCanonicalCapabilityAuthorityRow *authority =
        PCCanonicalCapabilityAuthorityLookup([name UTF8String]);
    if (authority == 0) return nil;

    NSString *cleanDescription = (([description isKindOfClass:[NSString class]]) ? description : @"");
    NSString *purpose = PCFirstSentence(cleanDescription);
    if ([purpose length] == 0U)
        purpose = [NSString stringWithFormat:@"Perform the canonical %@ capability.", name];

    NSString *useWhen = [NSString stringWithFormat:
        @"Use when the task requires this purpose and its typed inputs and advertised preconditions are satisfied: %@",
        purpose];
    NSString *outcome = PCOutcomeForEffect(authority->effect_class);
    NSString *boundary = PCBoundaryForAuthority(authority);
    NSArray *preconditions = PCAdvertisedPreconditionsForCapability(name);
    NSDictionary *schema = (parameters != nil ? parameters : [NSDictionary dictionary]);
    NSString *modelDescription = [NSString stringWithFormat:@"%@ %@", cleanDescription, boundary];
    NSDictionary *entry = PCMapEntryForCapability(name);

    if (entry != nil) {
        /* The record declares this capability's entry: generate everything model-visible from it. */
        NSString *entryOutcome = [entry objectForKey:@"entry_outcome"];
        purpose = [entry objectForKey:@"purpose"];
        useWhen = [entry objectForKey:@"use_when"];
        if ([entryOutcome length] > 0U) outcome = entryOutcome;
        modelDescription = [NSString stringWithFormat:@"%@ Use when: %@%@ Outcome: %@ %@", purpose, useWhen,
            PCRenderEntrySections(entry), outcome, boundary];
    }

    NSMutableDictionary *canonical = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        name, @"capability",
        name, @"name",
        purpose, @"purpose",
        useWhen, @"use_when",
        preconditions, @"preconditions",
        outcome, @"outcome",
        boundary, @"boundary",
        schema, @"schema",
        schema, @"parameters",
        [NSNumber numberWithBool:strict], @"strict",
        [NSNumber numberWithInt:authority->effect_class], @"effect_class",
        PCStringFromUTF8(authority->normalizer_id), @"normalizer_id",
        PCStringFromUTF8(authority->implementation_route), @"implementation",
        [NSNumber numberWithInt:authority->inspector], @"inspector",
        [NSNumber numberWithInt:authority->host_invocable], @"host_invocable",
        modelDescription, @"description",
        @"TOPOLOGY_ROUTING", @"model_visible_classification",
        nil];
    if (entry != nil) {
        NSEnumerator *keys = [[NSArray arrayWithObjects:@"provide_in_call", @"pantheon_handles", @"asks_when_real",
            @"optional_early_supply", @"not_a_prerequisite", nil] objectEnumerator];
        NSString *key = nil;
        while ((key = [keys nextObject]) != nil)
            if ([entry objectForKey:key] != nil) [canonical setObject:[entry objectForKey:key] forKey:key];
    }
    return canonical;
}

+ (BOOL)validateCanonicalRecords:(NSArray *)records error:(NSString **)errorMessage
{
    if (![records isKindOfClass:[NSArray class]]) {
        if (errorMessage != NULL) *errorMessage = @"CAPABILITY_RECORDS_NOT_ARRAY";
        return NO;
    }
    NSMutableSet *seen = [NSMutableSet set];
    NSEnumerator *enumerator = [records objectEnumerator];
    NSDictionary *record = nil;
    while ((record = [enumerator nextObject]) != nil) {
        NSString *name = [record objectForKey:@"capability"];
        if (![name isKindOfClass:[NSString class]] || [name length] == 0U) {
            if (errorMessage != NULL) *errorMessage = @"CAPABILITY_RECORD_NAME_MISSING";
            return NO;
        }
        if ([seen containsObject:name]) {
            if (errorMessage != NULL) *errorMessage = [NSString stringWithFormat:@"DUPLICATE_CAPABILITY:%@", name];
            return NO;
        }
        [seen addObject:name];
        if (PCCanonicalCapabilityAuthorityLookup([name UTF8String]) == 0) {
            if (errorMessage != NULL) *errorMessage = [NSString stringWithFormat:@"CAPABILITY_AUTHORITY_MISSING:%@", name];
            return NO;
        }
        if (![[record objectForKey:@"implementation"] isKindOfClass:[NSString class]] ||
            [[record objectForKey:@"implementation"] length] == 0U) {
            if (errorMessage != NULL) *errorMessage = [NSString stringWithFormat:@"CAPABILITY_ROUTE_MISSING:%@", name];
            return NO;
        }
    }
    return YES;
}

+ (NSArray *)modelToolDefinitionsFromCanonicalRecords:(NSArray *)records
                                                error:(NSString **)errorMessage
{
    if (![self validateCanonicalRecords:records error:errorMessage]) return nil;
    NSMutableArray *tools = [NSMutableArray arrayWithCapacity:[records count]];
    NSEnumerator *enumerator = [records objectEnumerator];
    NSDictionary *record = nil;
    while ((record = [enumerator nextObject]) != nil) {
        NSDictionary *parameters = PCSanitizeSchemaObject([record objectForKey:@"schema"]);
        [tools addObject:[NSDictionary dictionaryWithObjectsAndKeys:
            @"function", @"type",
            [record objectForKey:@"capability"], @"name",
            [record objectForKey:@"description"], @"description",
            (parameters != nil ? parameters : [NSDictionary dictionary]), @"parameters",
            ([record objectForKey:@"strict"] != nil ? [record objectForKey:@"strict"] : [NSNumber numberWithBool:NO]), @"strict",
            nil]];
    }
    return tools;
}

/* ---------------------------------------------------------------- G5C16 RD-4 / R6 (amend-contract §2.5, mechanisms §2.2) */

+ (BOOL)isJournaledCapability:(NSString *)name
{
    PCJournaledSchemaSource source;
    return ([name isKindOfClass:[NSString class]] && PCJournaledSchemaSourceFor([name UTF8String], &source) != 0);
}

+ (NSDictionary *)journaledCanonicalRecordNamed:(NSString *)name error:(NSString **)error
{
    PCJournaledSchemaSource source;
    NSString *description = nil;
    NSDictionary *parameters;
    NSDictionary *record;
    BOOL strict = NO;
    if (error != NULL) *error = nil;
    if (![name isKindOfClass:[NSString class]] || PCJournaledSchemaSourceFor([name UTF8String], &source) == 0) {
        if (error != NULL) *error = [NSString stringWithFormat:@"NOT_JOURNALED capability=%@", name];
        return nil;
    }
    parameters = PCJSBuildSchema(&source, &description, &strict, error);
    if (parameters == nil) {
        if (error != NULL) *error = [NSString stringWithFormat:@"%@ capability=%@", (*error != nil ? *error : @"SCHEMA_INVALID"), name];
        return nil;
    }
    record = [self canonicalRecordNamed:name description:description parameters:parameters strict:strict];
    if (record == nil && error != NULL) *error = [NSString stringWithFormat:@"CAPABILITY_AUTHORITY_MISSING capability=%@", name];
    return record;
}

+ (const pc_tx_field_spec *)fieldSpecsForCanonicalRecord:(NSDictionary *)record
                                                    count:(int *)count
                                             presentation:(const pc_tx_field_presentation **)presentation
                                        presentationCount:(int *)presentationCount
                                                    error:(NSString **)error
{
    static NSMutableDictionary *cache = nil;       /* capability -> [schema, NSValue fields, count, NSValue presentation] */
    NSString *name = [record objectForKey:@"capability"];
    NSDictionary *schema = [record objectForKey:@"schema"];
    const PCCanonicalCapabilityAuthorityRow *authority;
    NSMutableArray *rows;
    pc_tx_field_spec *fields = NULL;
    pc_tx_field_presentation *derived = NULL;
    NSArray *entry;
    BOOL cached = NO;
    if (count != NULL) *count = 0;
    if (presentation != NULL) *presentation = NULL;
    if (presentationCount != NULL) *presentationCount = 0;
    if (error != NULL) *error = nil;
    if (![name isKindOfClass:[NSString class]] || ![schema isKindOfClass:[NSDictionary class]]) {
        if (error != NULL) *error = @"CAPABILITY_RECORD_INVALID";
        return NULL;
    }
    if ([self isJournaledCapability:name]) {
        if (error != NULL) *error = [NSString stringWithFormat:@"JOURNALED_CAPABILITY capability=%@", name];
        return NULL;
    }
    @synchronized([PCCapabilityRegistry class]) {
        if (cache == nil) cache = [[NSMutableDictionary alloc] init];
        entry = [cache objectForKey:name];
        if (entry != nil && [[entry objectAtIndex:0] isEqual:schema]) {
            fields = (pc_tx_field_spec *)[[entry objectAtIndex:1] pointerValue];
            derived = (pc_tx_field_presentation *)[[entry objectAtIndex:3] pointerValue];
            if (count != NULL) *count = [[entry objectAtIndex:2] intValue];
            if (presentation != NULL) *presentation = derived;
            if (presentationCount != NULL) *presentationCount = [[entry objectAtIndex:2] intValue] + 1;
            cached = YES;
        }
    }
    if (cached) return fields;   /* cache hit; returned outside @synchronized (GCC 4.0 hazard scan) */
    authority = PCCanonicalCapabilityAuthorityLookup([name UTF8String]);
    rows = [NSMutableArray array];
    if (!PCDSWalk(schema, @"", NO,
                  (authority != NULL && authority->canonical_target_argument != NULL
                      ? [NSString stringWithUTF8String:authority->canonical_target_argument] : nil),
                  rows, error))
        return NULL;
    if (!PCDSMaterialise(rows, [record objectForKey:@"description"], &fields, &derived)) {
        if (error != NULL) *error = @"SCHEMA_DERIVATION_ALLOCATION_FAILED";
        return NULL;
    }
    @synchronized([PCCapabilityRegistry class]) {
        /* A replaced entry's arrays are intentionally leaked: an engine registered earlier may still point at them. */
        [cache setObject:[NSArray arrayWithObjects:[[schema copy] autorelease], [NSValue valueWithPointer:fields],
            [NSNumber numberWithInt:(int)[rows count]], [NSValue valueWithPointer:derived], nil] forKey:name];
    }
    if (count != NULL) *count = (int)[rows count];
    if (presentation != NULL) *presentation = derived;
    if (presentationCount != NULL) *presentationCount = (int)[rows count] + 1;
    return fields;
}

+ (NSDictionary *)argumentsByResolvingSentinels:(NSDictionary *)arguments forCanonicalRecord:(NSDictionary *)record
{
    NSDictionary *schema = [record objectForKey:@"schema"];
    if (![schema isKindOfClass:[NSDictionary class]]) return arguments;
    return PCDSResolveSentinels(arguments, schema);
}

@end
