#import "PCPharosContract.h"
#import "../JSON/PCJSON.h"
#import <CommonCrypto/CommonDigest.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#import <CoreFoundation/CoreFoundation.h>

static BOOL PCPObject(id value, NSArray *keys) {
    NSEnumerator *e; id key;
    if (![value isKindOfClass:[NSDictionary class]] || [value count] != [keys count]) return NO;
    e = [keys objectEnumerator]; while ((key = [e nextObject]) != nil) if ([value objectForKey:key] == nil) return NO;
    return YES;
}
static BOOL PCPString(id value, BOOL nonempty) { return [value isKindOfClass:[NSString class]] && (!nonempty || [value length] > 0U); }
static BOOL PCPEqual(id a, id b) {
    NSData *x, *y;
    if (!PCPString(a, NO) || !PCPString(b, NO)) return NO;
    x = [a dataUsingEncoding:NSUTF8StringEncoding allowLossyConversion:NO]; y = [b dataUsingEncoding:NSUTF8StringEncoding allowLossyConversion:NO];
    return x != nil && y != nil && [x isEqualToData:y];
}
BOOL PCPharosIsPEFProfile(NSString *profile) {
    return PCPEqual(profile,@"pharos.ppc32be.pef.v1") || PCPEqual(profile,@"pharos.m68k.pef.v1");
}
NSData *PCPharosPEFMetadata(void) {
    return [@"<plist version=\"1.0\"><dict/></plist>\n" dataUsingEncoding:NSUTF8StringEncoding];
}
static NSDictionary *PCPProfile(NSString *profile) {
    if (PCPEqual(profile,@"pharos.ppc32be.pef.v1")) return [NSDictionary dictionaryWithObjectsAndKeys:@"PowerPC:BE:32:default",@"language",@"default",@"compiler",nil];
    if (PCPEqual(profile,@"pharos.m68k.pef.v1")) return [NSDictionary dictionaryWithObjectsAndKeys:@"68000:BE:32:default",@"language",@"default",@"compiler",nil];
    if (PCPEqual(profile,@"pharos.ppc32be.macosx.v1")) return [NSDictionary dictionaryWithObjectsAndKeys:@"PowerPC:BE:32:default",@"language",@"macosx",@"compiler",nil];
    if (PCPEqual(profile,@"pharos.ppc64be.macosx.v1")) return [NSDictionary dictionaryWithObjectsAndKeys:@"PowerPC:BE:64:default",@"language",@"macosx",@"compiler",nil];
    if (PCPEqual(profile,@"pharos.i386.macosx.v1")) return [NSDictionary dictionaryWithObjectsAndKeys:@"x86:LE:32:default",@"language",@"gcc",@"compiler",nil];
    if (PCPEqual(profile,@"pharos.x86_64.macosx.v1")) return [NSDictionary dictionaryWithObjectsAndKeys:@"x86:LE:64:default",@"language",@"gcc",@"compiler",nil];
    return nil;
}
BOOL PCPharosIsSupportedProfile(NSString *profile) { return PCPProfile(profile)!=nil; }
static BOOL PCPHex(id value, unsigned int maxDigits, BOOL emptyAllowed) {
    const char *p; size_t n, i;
    if (!PCPString(value, NO)) return NO; p = [value UTF8String]; if (p == NULL) return NO;
    n = strlen(p); if (n != [[value dataUsingEncoding:NSUTF8StringEncoding allowLossyConversion:NO] length]) return NO;
    if (n == 0U) return emptyAllowed;
    if (n < 3U || n > (size_t)maxDigits + 2U || p[0] != '0' || p[1] != 'x' || (n > 3U && p[2] == '0')) return NO;
    for (i=2U; i<n; i++) if (!((p[i]>='0' && p[i]<='9') || (p[i]>='a' && p[i]<='f'))) return NO;
    return YES;
}
static BOOL PCPHash(id value) {
    const char *p; size_t i;
    if (!PCPString(value, NO) || [value length] != 64U || (p = [value UTF8String]) == NULL || strlen(p) != 64U) return NO;
    for (i=0U; i<64U; i++) if (!((p[i]>='0' && p[i]<='9') || (p[i]>='a' && p[i]<='f'))) return NO;
    return YES;
}
static NSString *PCPDigest(NSData *bytes) {
    unsigned char digest[CC_SHA256_DIGEST_LENGTH]; char hex[CC_SHA256_DIGEST_LENGTH * 2U + 1U]; unsigned int i;
    if (bytes == nil || [bytes length] > 16U * 1024U * 1024U) return nil;
    CC_SHA256([bytes bytes], (CC_LONG)[bytes length], digest);
    for (i=0U; i<CC_SHA256_DIGEST_LENGTH; i++) sprintf(hex + i*2U, "%02x", digest[i]); hex[64] = 0;
    return [NSString stringWithUTF8String:hex];
}
static BOOL PCPNumber(NSDictionary *tokens, NSArray *path, unsigned long long min, unsigned long long max, unsigned long long *out) {
    NSString *token = [tokens objectForKey:path]; const char *p, *end; unsigned long long value;
    if (!PCPString(token, YES) || (p=[token UTF8String]) == NULL) return NO;
    end = p; while (*end >= '0' && *end <= '9') end++;
    if (*end != 0 || end == p) return NO;
    errno = 0; value = strtoull(p, NULL, 10); if (errno == ERANGE || value < min || value > max) return NO;
    if (out != NULL) *out = value; return YES;
}
static BOOL PCPSelector(id value) {
    NSDictionary *s; NSString *kind, *symbol, *va, *segment, *section, *offset;
    if (!PCPObject(value,[NSArray arrayWithObjects:@"kind",@"symbol",@"linked_va",@"segment",@"section",@"section_offset",nil])) return NO;
    s=value; kind=[s objectForKey:@"kind"]; symbol=[s objectForKey:@"symbol"]; va=[s objectForKey:@"linked_va"];
    segment=[s objectForKey:@"segment"]; section=[s objectForKey:@"section"]; offset=[s objectForKey:@"section_offset"];
    if (!PCPString(kind,YES) || !PCPString(symbol,NO) || !PCPString(va,NO) || !PCPString(segment,NO) || !PCPString(section,NO) || !PCPString(offset,NO)) return NO;
    if ([kind isEqualToString:@"SYMBOL"]) return [symbol length] > 0U && [va length] == 0U && [segment length] == 0U && [section length] == 0U && [offset length] == 0U;
    if ([kind isEqualToString:@"LINKED_VA"]) return [symbol length] == 0U && PCPHex(va,16,NO) && [segment length] == 0U && [section length] == 0U && [offset length] == 0U;
    if ([kind isEqualToString:@"SECTION_OFFSET"]) return [symbol length] == 0U && [va length] == 0U && [section length] > 0U && PCPHex(offset,16,NO);
    return NO;
}
static BOOL PCPSelectorForProfile(NSDictionary *selector, NSString *profile) {
    BOOL wide=PCPEqual(profile,@"pharos.ppc64be.macosx.v1") || PCPEqual(profile,@"pharos.x86_64.macosx.v1");
    if (!PCPSelector(selector) || PCPProfile(profile)==nil) return NO;
    if (PCPharosIsPEFProfile(profile)) {
        NSString *section=[selector objectForKey:@"section"];
        unsigned long n;
        if (!PCPEqual([selector objectForKey:@"kind"],@"SECTION_OFFSET") ||
            !PCPEqual([selector objectForKey:@"segment"],@"PEF") || [section length]>5U) return NO;
        n=strtoul([section UTF8String],NULL,10);
        return n>=1UL && n<=32767UL && PCPEqual(section,[NSString stringWithFormat:@"%lu",n]) && PCPHex([selector objectForKey:@"section_offset"],8,NO);
    }
    if (PCPEqual([selector objectForKey:@"kind"],@"LINKED_VA")) return PCPHex([selector objectForKey:@"linked_va"],wide ? 16 : 8,NO);
    if (PCPEqual([selector objectForKey:@"kind"],@"SECTION_OFFSET")) return PCPHex([selector objectForKey:@"section_offset"],wide ? 16 : 8,NO);
    return YES;
}
static BOOL PCPSelectorsEqual(NSDictionary *a, NSDictionary *b) {
    NSArray *keys=[NSArray arrayWithObjects:@"kind",@"symbol",@"linked_va",@"segment",@"section",@"section_offset",nil];
    NSEnumerator *e=[keys objectEnumerator]; NSString *key;
    while ((key=[e nextObject]) != nil) if (!PCPEqual([a objectForKey:key],[b objectForKey:key])) return NO;
    return YES;
}
static BOOL PCPArrayStrings(id value, BOOL nonempty) {
    NSEnumerator *e; id s;
    if (![value isKindOfClass:[NSArray class]] || (nonempty && [value count] == 0U)) return NO;
    e=[value objectEnumerator]; while ((s=[e nextObject]) != nil) if (!PCPString(s,YES)) return NO; return YES;
}

static BOOL PCPPlainString(id value, BOOL nonempty) {
    const char *bytes;
    return PCPString(value,nonempty) && (bytes=[value UTF8String]) != NULL && strlen(bytes)==[value lengthOfBytesUsingEncoding:NSUTF8StringEncoding];
}
static NSString *PCPNormalizeAddress(NSString *value) {
    const char *p; unsigned long long number=0; unsigned int base=10;
    if (!PCPPlainString(value,YES) || (p=[value UTF8String])==NULL) return nil;
    if (p[0]=='0' && (p[1]=='x' || p[1]=='X')) { base=16; p+=2; }
    if (*p=='\0') return nil;
    for (; *p!='\0'; p++) {
        unsigned int digit;
        if (*p>='0' && *p<='9') digit=(unsigned int)(*p-'0');
        else if (base==16 && *p>='a' && *p<='f') digit=(unsigned int)(*p-'a'+10);
        else if (base==16 && *p>='A' && *p<='F') digit=(unsigned int)(*p-'A'+10);
        else return nil;
        if (digit>=base || number>(ULLONG_MAX-digit)/base) return nil;
        number=number*base+digit;
    }
    return [NSString stringWithFormat:@"0x%llx",number];
}
static NSData *PCPSelectorIdentity(NSDictionary *selector) {
    NSMutableData *identity=[NSMutableData data]; NSEnumerator *e;
    NSString *key; NSArray *keys=[NSArray arrayWithObjects:@"kind",@"symbol",@"linked_va",@"segment",@"section",@"section_offset",nil];
    e=[keys objectEnumerator]; while ((key=[e nextObject])!=nil) {
        NSData *bytes=[[selector objectForKey:key] dataUsingEncoding:NSUTF8StringEncoding allowLossyConversion:NO];
        unsigned long long n=[bytes length]; unsigned char length[8]; int i;
        if (bytes==nil) return nil;
        for (i=7;i>=0;i--) { length[i]=(unsigned char)(n & 255U); n>>=8; }
        [identity appendBytes:length length:8U]; [identity appendData:bytes];
    }
    return identity;
}

NSDictionary *PCPharosNormalizeArgumentsWithOutcome(NSDictionary *arguments, NSString **diagnostic, PCPharosPreparationOutcome *outcome) {
    NSArray *fields=[NSArray arrayWithObjects:@"kext_absolute_path",@"source_evidence_id",@"slice_index",@"functions",nil];
    NSArray *selectorFields=[NSArray arrayWithObjects:@"kind",@"symbol",@"linked_va",@"segment",@"section",@"section_offset",nil];
    NSString *path, *evidence; NSNumber *slice; NSArray *functions; NSMutableArray *normal; NSMutableSet *seen; NSEnumerator *enumerator; id raw;
    if (diagnostic!=NULL) *diagnostic=nil;
    if (outcome!=NULL) *outcome=PCPharosPreparationInvalidInput;
    if (!PCPObject(arguments,fields)) goto invalid;
    path=[arguments objectForKey:@"kext_absolute_path"]; evidence=[arguments objectForKey:@"source_evidence_id"]; slice=[arguments objectForKey:@"slice_index"]; functions=[arguments objectForKey:@"functions"];
    if (!PCPPlainString(path,YES) || ![path hasPrefix:@"/"] || !PCPPlainString(evidence,YES) || ![slice isKindOfClass:[NSNumber class]] ||
        CFGetTypeID((CFTypeRef)slice)==CFBooleanGetTypeID() || strcmp([slice objCType],@encode(float))==0 || strcmp([slice objCType],@encode(double))==0 ||
        [slice compare:[NSNumber numberWithLongLong:-1LL]]==NSOrderedAscending ||
        [slice compare:[NSNumber numberWithUnsignedLongLong:0xffffffffULL]]==NSOrderedDescending || ![functions isKindOfClass:[NSArray class]] || [functions count]==0U) goto invalid;
    normal=[NSMutableArray array]; seen=[NSMutableSet set]; enumerator=[functions objectEnumerator];
    while ((raw=[enumerator nextObject])!=nil) {
        NSMutableDictionary *selector; NSString *kind, *address; NSData *identity; NSEnumerator *keys; NSString *key;
        if (!PCPObject(raw,selectorFields)) goto invalid;
        keys=[selectorFields objectEnumerator]; while ((key=[keys nextObject])!=nil) if (!PCPPlainString([raw objectForKey:key],NO)) goto invalid;
        selector=[NSMutableDictionary dictionaryWithDictionary:raw]; kind=[selector objectForKey:@"kind"];
        if ([kind isEqualToString:@"LINKED_VA"]) {
            address=PCPNormalizeAddress([selector objectForKey:@"linked_va"]); if (address==nil) goto invalid; [selector setObject:address forKey:@"linked_va"];
        } else if ([kind isEqualToString:@"SECTION_OFFSET"]) {
            address=PCPNormalizeAddress([selector objectForKey:@"section_offset"]); if (address==nil) goto invalid; [selector setObject:address forKey:@"section_offset"];
        }
        if (!PCPSelector(selector)) goto invalid;
        identity=PCPSelectorIdentity(selector); if (identity==nil) { if (outcome!=NULL) *outcome=PCPharosPreparationHostFailure; if (diagnostic!=NULL) *diagnostic=@"The normalized selector identity could not be encoded."; return nil; }
        if (![seen containsObject:identity]) { [seen addObject:identity]; [normal addObject:selector]; }
    }
    if (outcome!=NULL) *outcome=PCPharosPreparationOK;
    return [NSDictionary dictionaryWithObjectsAndKeys:path,@"kext_absolute_path",evidence,@"source_evidence_id",slice,@"slice_index",normal,@"functions",nil];
invalid:
    if (diagnostic!=NULL) *diagnostic=@"Specify a retained KEXT or imported PEF file, current source evidence, slice index and nonempty exact selectors with valid offsets or addresses.";
    return nil;
}
NSDictionary *PCPharosNormalizeArguments(NSDictionary *arguments, NSString **diagnostic) {
    return PCPharosNormalizeArgumentsWithOutcome(arguments,diagnostic,NULL);
}
#define PCP_REQUIRE(condition,message) do { if (!(condition)) { if (diagnostic != NULL) *diagnostic = (message); return nil; } } while (0)

BOOL PCPharosRequestMatchesIntent(NSDictionary *requestTuple, NSDictionary *planTuple, NSDictionary *arguments) {
    NSDictionary *normalized=PCPharosNormalizeArguments(arguments,NULL); NSArray *a, *b, *c; NSNumber *left, *right; NSUInteger i;
    NSArray *keys=[NSArray arrayWithObjects:@"source_evidence_id",@"executable_sha256",@"info_plist_sha256",@"profile_id",nil];
    if (normalized==nil || ![requestTuple isKindOfClass:[NSDictionary class]] || ![planTuple isKindOfClass:[NSDictionary class]]) return NO;
    for (i=0U;i<[keys count];i++) { NSString *key=[keys objectAtIndex:i]; if (!PCPEqual([requestTuple objectForKey:key],[planTuple objectForKey:key])) return NO; }
    if (!PCPEqual([requestTuple objectForKey:@"source_evidence_id"],[normalized objectForKey:@"source_evidence_id"]) ||
        !PCPHash([requestTuple objectForKey:@"executable_sha256"]) || !PCPHash([requestTuple objectForKey:@"info_plist_sha256"]) ||
        PCPProfile([requestTuple objectForKey:@"profile_id"])==nil) return NO;
    left=[requestTuple objectForKey:@"slice_index"]; right=[planTuple objectForKey:@"slice_index"];
    if (![left isKindOfClass:[NSNumber class]] || ![right isKindOfClass:[NSNumber class]] ||
        CFGetTypeID((CFTypeRef)left)==CFBooleanGetTypeID() || CFGetTypeID((CFTypeRef)right)==CFBooleanGetTypeID() ||
        CFNumberIsFloatType((CFNumberRef)left) || CFNumberIsFloatType((CFNumberRef)right) ||
        [left compare:[NSNumber numberWithInt:0]]==NSOrderedAscending || [left compare:[NSNumber numberWithUnsignedLongLong:0xffffffffULL]]==NSOrderedDescending ||
        ![left isEqual:right] || ([[normalized objectForKey:@"slice_index"] longLongValue]>=0LL && ![left isEqual:[normalized objectForKey:@"slice_index"]])) return NO;
    a=[requestTuple objectForKey:@"functions"]; b=[planTuple objectForKey:@"functions"]; c=[normalized objectForKey:@"functions"];
    if (![a isKindOfClass:[NSArray class]] || ![b isKindOfClass:[NSArray class]] || [a count]!=[b count] || [a count]!=[c count]) return NO;
    for (i=0U;i<[a count];i++) if (!PCPSelectorForProfile([a objectAtIndex:i],[requestTuple objectForKey:@"profile_id"]) || !PCPSelectorForProfile([b objectAtIndex:i],[requestTuple objectForKey:@"profile_id"]) ||
        !PCPSelectorsEqual([a objectAtIndex:i],[b objectAtIndex:i]) || !PCPSelectorsEqual([a objectAtIndex:i],[c objectAtIndex:i])) return NO;
    return YES;
}

NSData *PCPharosBuildRequestWithOutcome(NSDictionary *arguments, NSDictionary *sourceWitness, NSDictionary *owner,
                                        NSString *label, NSString **diagnostic, PCPharosPreparationOutcome *outcome) {
    PCPharosPreparationOutcome normalizedOutcome=PCPharosPreparationHostFailure;
    NSDictionary *normalized=PCPharosNormalizeArgumentsWithOutcome(arguments,diagnostic,&normalizedOutcome), *source, *request, *engine, *host;
    NSMutableArray *functions, *terminal; NSMutableDictionary *report, *input;
    NSArray *selectors; NSUInteger i; NSNumber *index, *fileType; NSString *json, *requestDigest, *profile; NSDictionary *profileSpec; NSData *bytes, *reportBytes;
    if (normalized==nil) { if (outcome!=NULL) *outcome=normalizedOutcome; return nil; }
    if (outcome!=NULL) *outcome=PCPharosPreparationHostFailure;
    index=[sourceWitness objectForKey:@"slice_index"]; fileType=[sourceWitness objectForKey:@"macho_file_type"];
    profile=([sourceWitness objectForKey:@"profile_id"] ?: @"pharos.ppc32be.macosx.v1"); profileSpec=PCPProfile(profile);
    if (profileSpec==nil) goto invalidRequest;
    if (!PCPEqual([normalized objectForKey:@"source_evidence_id"],[sourceWitness objectForKey:@"evidence_id"]) ||
        !PCPHash([sourceWitness objectForKey:@"executable_sha256"]) || !PCPHash([sourceWitness objectForKey:@"info_plist_sha256"]) ||
        ![index isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)index)==CFBooleanGetTypeID() || CFNumberIsFloatType((CFNumberRef)index) ||
        [index compare:[NSNumber numberWithInt:0]]==NSOrderedAscending || [index compare:[NSNumber numberWithUnsignedLongLong:0xffffffffULL]]==NSOrderedDescending ||
        ![fileType isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)fileType)==CFBooleanGetTypeID() || CFNumberIsFloatType((CFNumberRef)fileType) ||
        [fileType compare:[NSNumber numberWithInt:(PCPharosIsPEFProfile(profile) ? 0 : 1)]]==NSOrderedAscending || [fileType compare:[NSNumber numberWithUnsignedLongLong:0xffffffffULL]]==NSOrderedDescending ||
        ([[normalized objectForKey:@"slice_index"] longLongValue]>=0LL && ![[normalized objectForKey:@"slice_index"] isEqual:index]) ||
        !PCPPlainString([owner objectForKey:@"acquisitionPacketIdentifier"],YES) || !PCPPlainString([owner objectForKey:@"evidenceRequestIdentifier"],YES) ||
        !PCPPlainString([owner objectForKey:@"contractSetID"],YES) || !PCPPlainString(label,NO)) goto invalidRequest;
    if (PCPharosIsPEFProfile(profile) && ([fileType unsignedIntValue]!=0U || [index unsignedIntValue]!=0U ||
        !PCPEqual([sourceWitness objectForKey:@"info_plist_sha256"],PCPDigest(PCPharosPEFMetadata())))) goto invalidRequest;
    source=[NSDictionary dictionaryWithObjectsAndKeys:[sourceWitness objectForKey:@"evidence_id"],@"evidence_id",[sourceWitness objectForKey:@"executable_sha256"],@"executable_sha256",
        [sourceWitness objectForKey:@"info_plist_sha256"],@"info_plist_sha256",index,@"slice_index",nil];
    selectors=[normalized objectForKey:@"functions"]; functions=[NSMutableArray array]; terminal=[NSMutableArray array];
    for (i=0U;i<[selectors count];i++) {
        NSString *identifier=[NSString stringWithFormat:@"F-%04lu",(unsigned long)(i+1U)]; NSDictionary *selector=[selectors objectAtIndex:i];
        if (!PCPSelectorForProfile(selector,profile)) goto invalidRequest;
        [functions addObject:[NSDictionary dictionaryWithObjectsAndKeys:identifier,@"function_request_id",selector,@"selector",nil]];
        /* This is the longest terminal reservation the app can choose for
         * any one entry, including its unsupported-selector diagnostic. */
        [terminal addObject:[NSDictionary dictionaryWithObjectsAndKeys:identifier,@"function_request_id",selector,@"selector",[NSNull null],@"resolved_location",@"UNSUPPORTED",@"status",
            @"UNSUPPORTED_FILE_TYPE",@"reason_code",@"This selected file type or selector is not qualified for the fixed profile.",@"diagnostic",[NSArray array],@"limitations",@"",@"c",nil]];
    }
    request=[NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithInt:1],@"schema_version",@"KEXT_FUNCTION_DECOMPILATION",@"operation",
        [owner objectForKey:@"acquisitionPacketIdentifier"],@"acquisition_packet_id",[owner objectForKey:@"evidenceRequestIdentifier"],@"evidence_request_id",
        [owner objectForKey:@"contractSetID"],@"contract_set_id",profile,@"profile_id",label,@"specimen_label",source,@"source",functions,@"functions",nil];
    json=[PCJSON stringify:request]; bytes=[json dataUsingEncoding:NSUTF8StringEncoding allowLossyConversion:NO];
    if (bytes==nil) goto serializationFailure;
    if ([bytes length]>16U*1024U*1024U) goto oversized;
    /* Reserve the pinned engine identity and the bounded, JSON-encoded host
     * description used by the app, including for a cancelled terminal report. */
    engine=[NSDictionary dictionaryWithObjectsAndKeys:@"1",@"pharos_version",@"12.2",@"ghidra_version",@"8ca9077040cc43cd790babcfccf19475622a3e9a",@"ghidra_revision",@"temurin-25.0.5.1+2-macos-aarch64",@"runtime_id",@"25.0.5.1",@"java_version",@"aarch64",@"java_arch",[profileSpec objectForKey:@"language"],@"language_id",[profileSpec objectForKey:@"compiler"],@"compiler_spec",nil];
    host=[NSDictionary dictionaryWithObjectsAndKeys:[@"x" stringByPaddingToLength:256U withString:@"x" startingAtIndex:0U],@"macos_version",@"arm64",@"architecture",nil];
    input=[NSMutableDictionary dictionaryWithDictionary:source]; [input setObject:fileType forKey:@"macho_file_type"];
    requestDigest=PCPDigest(bytes); if (requestDigest==nil) goto serializationFailure;
    report=[NSMutableDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithInt:1],@"schema_version",@"KEXT_FUNCTION_DECOMPILATION",@"operation",
        [request objectForKey:@"acquisition_packet_id"],@"acquisition_packet_id",[request objectForKey:@"evidence_request_id"],@"evidence_request_id",
        [request objectForKey:@"contract_set_id"],@"contract_set_id",[request objectForKey:@"profile_id"],@"profile_id",requestDigest,@"request_sha256",
        input,@"input",engine,@"engine",host,@"analysis_host",terminal,@"results",nil];
    json=[PCJSON stringify:report];
    reportBytes=[json dataUsingEncoding:NSUTF8StringEncoding allowLossyConversion:NO];
    if (reportBytes==nil) goto serializationFailure;
    if ([reportBytes length]>16U*1024U*1024U) goto oversized;
    if (outcome!=NULL) *outcome=PCPharosPreparationOK;
    return bytes;
invalidRequest:
    if (diagnostic!=NULL) *diagnostic=@"The host source witness, owner identity or specimen label is invalid.";
    return nil;
oversized:
    if (outcome!=NULL) *outcome=PCPharosPreparationDocumentTooLarge;
    if (diagnostic!=NULL) *diagnostic=@"The request or complete minimal terminal report exceeds 16 MiB.";
    return nil;
serializationFailure:
    if (diagnostic!=NULL) *diagnostic=@"The request or complete minimal terminal report could not be serialized.";
    return nil;
}
NSData *PCPharosBuildRequest(NSDictionary *arguments, NSDictionary *sourceWitness, NSDictionary *owner,
                             NSString *label, NSString **diagnostic) {
    return PCPharosBuildRequestWithOutcome(arguments,sourceWitness,owner,label,diagnostic,NULL);
}

static unsigned int PCPReadBE32(const unsigned char *p) {
    return ((unsigned int)p[0]<<24)|((unsigned int)p[1]<<16)|((unsigned int)p[2]<<8)|(unsigned int)p[3];
}
static unsigned long long PCPReadInteger(const unsigned char *p, unsigned int width, BOOL be) {
    unsigned long long value=0ULL; unsigned int i;
    for (i=0U;i<width;i++) value=(value<<8)|(unsigned long long)p[be ? i : width-1U-i];
    return value;
}
static BOOL PCPHeaderCPU(const unsigned char *b, unsigned long long size, unsigned int *cpu) {
    unsigned int magic; BOOL be, wide;
    if (size<28ULL) return NO;
    magic=PCPReadBE32(b);
    if (magic==0xfeedfaceU) { be=YES; wide=NO; }
    else if (magic==0xcefaedfeU) { be=NO; wide=NO; }
    else if (magic==0xfeedfacfU) { be=YES; wide=YES; }
    else if (magic==0xcffaedfeU) { be=NO; wide=YES; }
    else return NO;
    if (wide && size<32ULL) return NO;
    *cpu=(unsigned int)PCPReadInteger(b+4,4,be); return YES;
}
static NSString *PCPProfileAt(const unsigned char *b, unsigned long long size) {
    unsigned int magic, cpu; BOOL be, wide;
    if (size<28ULL) return nil;
    magic=PCPReadBE32(b);
    if (magic==0xfeedfaceU) { be=YES; wide=NO; }
    else if (magic==0xcefaedfeU) { be=NO; wide=NO; }
    else if (magic==0xfeedfacfU) { be=YES; wide=YES; }
    else if (magic==0xcffaedfeU) { be=NO; wide=YES; }
    else return nil;
    if (wide && size<32ULL) return nil;
    cpu=(unsigned int)PCPReadInteger(b+4,4,be);
    if (cpu==18U && be && !wide) return @"pharos.ppc32be.macosx.v1";
    if (cpu==0x01000012U && be && wide) return @"pharos.ppc64be.macosx.v1";
    if (cpu==7U && !be && !wide) return @"pharos.i386.macosx.v1";
    if (cpu==0x01000007U && !be && wide) return @"pharos.x86_64.macosx.v1";
    return nil;
}
/* A PEF section number is one-based in selectors. Leave its loaded address
 * to the worker, which witnesses the actual file-backed Ghidra mapping. */
static NSString *PCPPEFSections(NSData *data, NSMutableArray *code) {
    const unsigned char *bytes=[data bytes]; NSUInteger length=[data length], i;
    unsigned int count, instantiated; unsigned long long totalMemory=0ULL;
    NSString *profile;
    if (length<40U || memcmp(bytes,"Joy!peff",8)!=0 || PCPReadBE32(bytes+12)!=1U) return nil;
    if (memcmp(bytes+8,"pwpc",4)==0) profile=@"pharos.ppc32be.pef.v1";
    else if (memcmp(bytes+8,"m68k",4)==0) profile=@"pharos.m68k.pef.v1";
    else return nil;
    count=(unsigned int)PCPReadInteger(bytes+32,2,YES);
    instantiated=(unsigned int)PCPReadInteger(bytes+34,2,YES);
    if (count==0U || count>32767U || instantiated>count || count>(length-40U)/28U) return nil;
    for (i=0U;i<count;i++) {
        const unsigned char *h=bytes+40U+i*28U;
        unsigned int total=PCPReadBE32(h+8), unpacked=PCPReadBE32(h+12), size=PCPReadBE32(h+16), offset=PCPReadBE32(h+20), kind=h[24];
        BOOL loaded=(kind<=3U || kind==6U);
        if (kind>8U || loaded!=(i<instantiated) || (size>0U && (offset>length || size>length-offset))) return nil;
        if (loaded) {
            totalMemory+=total;
            if (unpacked>total || totalMemory>1073741824ULL || (kind!=2U && size!=unpacked)) return nil;
        }
        if (code!=nil && (kind==0U || kind==6U) && size>0U)
            [code addObject:[NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithUnsignedInteger:i+1U],@"section_index",
                [NSNumber numberWithUnsignedInt:offset],@"file_offset",[NSNumber numberWithUnsignedInt:size],@"size",nil]];
    }
    return profile;
}
NSDictionary *PCPharosInspectPEF(NSData *data) {
    if ([data length]<8U || memcmp([data bytes],"Joy!peff",8)!=0) return nil;
    NSMutableArray *code=[NSMutableArray array];
    NSString *profile=PCPPEFSections(data,code);
    if (profile==nil) return [NSDictionary dictionaryWithObject:[NSNumber numberWithBool:NO] forKey:@"supported"];
    NSUInteger count=[code count];
    if (count>64U) [code removeObjectsInRange:NSMakeRange(64U,count-64U)];
    return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES],@"supported",profile,@"profile_id",code,@"code_sections",
        [NSNumber numberWithUnsignedInteger:count],@"code_section_count",nil];
}
NSDictionary *PCPharosSelectPhysicalSlice(NSData *data, long long index, NSString **diagnostic) {
    const unsigned char *b; unsigned long long length, offset=0ULL, size, tableEnd=0ULL, stride=0ULL;
    unsigned int magic, count=0U, i, selected=0U, found=0U, ppcCount=0U, ppcIndex=0U; BOOL fat=NO, be=YES, wide=NO;
    NSMutableArray *ranges=[NSMutableArray array]; NSString *profile;
    if (diagnostic!=NULL) *diagnostic=nil;
    if (![data isKindOfClass:[NSData class]] || [data length]<28U || index < -1LL || index > 0xffffffffLL) goto invalid;
    b=(const unsigned char *)[data bytes]; length=(unsigned long long)[data length]; size=length; magic=PCPReadBE32(b);
    if (memcmp(b,"Joy!peff",8)==0) {
        if ((index!=-1LL && index!=0LL) || PCPPEFSections(data,nil)==nil) goto invalid;
        return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithInt:0],@"slice_index",[NSNumber numberWithInt:0],@"offset",
            [NSNumber numberWithUnsignedLongLong:length],@"size",[NSNumber numberWithInt:0],@"macho_file_type",nil];
    }
    if (magic==0xcafebabeU || magic==0xbebafecaU || magic==0xcafebabfU || magic==0xbfbafecaU) {
        fat=YES; be=(magic==0xcafebabeU || magic==0xcafebabfU); wide=(magic==0xcafebabfU || magic==0xbfbafecaU); stride=wide ? 32ULL : 20ULL;
        count=(unsigned int)PCPReadInteger(b+4,4,be);
        if (count==0U || (unsigned long long)count>(length-8ULL)/stride || (index>=0 && (unsigned long long)index>=count)) goto invalid;
        tableEnd=8ULL+(unsigned long long)count*stride;
        for (i=0U;i<count;i++) {
            const unsigned char *entry=b+8ULL+(unsigned long long)i*stride; NSEnumerator *e; NSDictionary *range;
            unsigned long long candidateOffset=PCPReadInteger(entry+8,wide ? 8 : 4,be), candidateSize=PCPReadInteger(entry+(wide ? 16 : 12),wide ? 8 : 4,be);
            unsigned int cpu=(unsigned int)PCPReadInteger(entry,4,be), actual;
            if (candidateOffset<tableEnd || candidateOffset>length || candidateSize>length-candidateOffset || candidateSize<28ULL) goto invalid;
            e=[ranges objectEnumerator]; while ((range=[e nextObject])!=nil) {
                unsigned long long x=[[range objectForKey:@"start"] unsignedLongLongValue], y=[[range objectForKey:@"end"] unsignedLongLongValue];
                if (candidateOffset<y && x<candidateOffset+candidateSize) goto invalid;
            }
            [ranges addObject:[NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithUnsignedLongLong:candidateOffset],@"start",[NSNumber numberWithUnsignedLongLong:candidateOffset+candidateSize],@"end",nil]];
            if (!PCPHeaderCPU(b+candidateOffset,candidateSize,&actual) || actual!=cpu) goto invalid;
            profile=PCPProfileAt(b+candidateOffset,candidateSize);
            if (profile==nil) continue;
            if (PCPEqual(profile,@"pharos.ppc32be.macosx.v1")) { ppcCount++; ppcIndex=i; }
            if (index<0 || (unsigned long long)index==i) { selected=i; offset=candidateOffset; size=candidateSize; found++; }
        }
        /* Preserve the historic automatic PPC32 selection in a universal KEXT. */
        if (index<0 && found>1U && ppcCount==1U) {
            const unsigned char *entry=b+8ULL+(unsigned long long)ppcIndex*stride;
            selected=ppcIndex; offset=PCPReadInteger(entry+8,wide ? 8 : 4,be); size=PCPReadInteger(entry+(wide ? 16 : 12),wide ? 8 : 4,be); found=1U;
        }
        if (found!=1U) goto invalid;
    } else {
        if ((index!=-1LL && index!=0LL) || PCPProfileAt(b,length)==nil) goto invalid;
    }
    profile=PCPProfileAt(b+offset,size); if (profile==nil) goto invalid;
    { unsigned int type=(unsigned int)PCPReadInteger(b+offset+12,4,[profile hasPrefix:@"pharos.ppc"]);
      if (type==0U) goto invalid;
      return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithUnsignedInt:selected],@"slice_index",
        [NSNumber numberWithUnsignedLongLong:offset],@"offset",[NSNumber numberWithUnsignedLongLong:size],@"size",
        [NSNumber numberWithUnsignedInt:type],@"macho_file_type",nil]; }
invalid:
    (void)fat;
    if (diagnostic!=NULL) *diagnostic=@"The physical index is invalid, ambiguous, malformed or not a supported Mach-O slice or PEF file.";
    return nil;
}
NSString *PCPharosProfileForSlice(NSData *data, NSDictionary *slice) {
    NSDictionary *verified; unsigned long long offset, size;
    if (![slice isKindOfClass:[NSDictionary class]] || ![[slice objectForKey:@"slice_index"] isKindOfClass:[NSNumber class]]) return nil;
    verified=PCPharosSelectPhysicalSlice(data,[[slice objectForKey:@"slice_index"] longLongValue],NULL);
    if (![verified isEqual:slice]) return nil;
    offset=[[slice objectForKey:@"offset"] unsignedLongLongValue]; size=[[slice objectForKey:@"size"] unsignedLongLongValue];
    if ([[slice objectForKey:@"macho_file_type"] unsignedIntValue]==0U) return PCPPEFSections(data,nil);
    return PCPProfileAt((const unsigned char *)[data bytes]+offset,size);
}

static NSString *PCPFixedName(const unsigned char *p) {
    NSUInteger n=0U; while (n<16U && p[n]!=0U) n++;
    return [[[NSString alloc] initWithBytes:p length:n encoding:NSUTF8StringEncoding] autorelease];
}
static NSDictionary *PCPOriginalLocation(NSDictionary *section, NSUInteger ordinal, unsigned long long off, unsigned long long sliceSize, NSString *profile, unsigned int fileType) {
    unsigned long long size=[[section objectForKey:@"size"] unsignedLongLongValue];
    unsigned long long file=[[section objectForKey:@"file"] unsignedLongLongValue];
    unsigned long long address=[[section objectForKey:@"address"] unsignedLongLongValue];
    unsigned int flags=[[section objectForKey:@"flags"] unsignedIntValue], type=flags&0xffU;
    BOOL code=((flags&0x80000400U)!=0U || (PCPEqual([section objectForKey:@"segment"],@"__TEXT") && PCPEqual([section objectForKey:@"section"],@"__text")));
    BOOL ppc=[profile hasPrefix:@"pharos.ppc"]; unsigned long long minimum=ppc ? 4ULL : 1ULL;
    if (!code || type==1U || type==12U || type==18U || (ppc && (off&3ULL)!=0ULL) || off>=size || size-off<minimum || file>sliceSize || off>sliceSize-file || sliceSize-file-off<minimum || off>ULLONG_MAX-address) return nil;
    return [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithUnsignedInteger:ordinal+1U],@"section_index",
        [section objectForKey:@"segment"],@"segment",[section objectForKey:@"section"],@"section",
        [NSString stringWithFormat:@"0x%llx",off],@"section_offset",[NSString stringWithFormat:@"0x%llx",file+off],@"file_offset",(fileType==1U ? @"" : [NSString stringWithFormat:@"0x%llx",address+off]),@"linked_va",
        @"ram",@"analysis_address_space",[NSString stringWithFormat:@"0x%llx",address+off],@"analysis_entry",nil];
}
NSArray *PCPharosOriginalLocations(NSData *data, NSDictionary *slice, NSArray *selectors, NSString **diagnostic) {
    const unsigned char *b; unsigned long long length, start, size, end, pos, commandEnd, symoff=0ULL, nsyms=0ULL, stroff=0ULL, strsize=0ULL;
    unsigned int ncmd, i, fileType; BOOL sawSymbols=NO, be, wide; NSString *profile; NSMutableArray *sections, *result; NSDictionary *actual; NSMutableDictionary *symbolMatches;
    if (diagnostic!=NULL) *diagnostic=nil;
    if (![slice isKindOfClass:[NSDictionary class]] || ![[slice objectForKey:@"slice_index"] isKindOfClass:[NSNumber class]] || ![selectors isKindOfClass:[NSArray class]]) goto invalid;
    actual=PCPharosSelectPhysicalSlice(data,[[slice objectForKey:@"slice_index"] longLongValue],NULL);
    if (![actual isEqual:slice] || (profile=PCPharosProfileForSlice(data,slice))==nil) goto invalid;
    be=[profile hasPrefix:@"pharos.ppc"]; wide=PCPEqual(profile,@"pharos.ppc64be.macosx.v1") || PCPEqual(profile,@"pharos.x86_64.macosx.v1");
    fileType=[[actual objectForKey:@"macho_file_type"] unsignedIntValue];
    if (PCPharosIsPEFProfile(profile)) {
        NSMutableArray *code=[NSMutableArray array];
        NSMutableDictionary *byNumber=[NSMutableDictionary dictionary];
        NSNumber *key;
        if (PCPPEFSections(data,code)==nil) goto invalid;
        for (NSDictionary *section in code) [byNumber setObject:section forKey:[section objectForKey:@"section_index"]];
        result=[NSMutableArray arrayWithCapacity:[selectors count]];
        for (NSDictionary *selector in selectors) {
            if (!PCPSelectorForProfile(selector,profile)) goto invalid;
            key=[NSNumber numberWithInt:[[selector objectForKey:@"section"] intValue]];
            NSDictionary *section=[byNumber objectForKey:key];
            unsigned long long off=strtoull([[selector objectForKey:@"section_offset"] UTF8String],NULL,16);
            unsigned long long size=[[section objectForKey:@"size"] unsignedLongLongValue];
            unsigned long long width=be ? 4ULL : 2ULL;
            if (section==nil || off%width!=0ULL || off>size || size-off<width) { [result addObject:[NSNull null]]; continue; }
            [result addObject:[NSDictionary dictionaryWithObjectsAndKeys:key,@"section_index",@"PEF",@"segment",[selector objectForKey:@"section"],@"section",
                [selector objectForKey:@"section_offset"],@"section_offset",
                [NSString stringWithFormat:@"0x%llx",[[section objectForKey:@"file_offset"] unsignedLongLongValue]+off],@"file_offset",
                @"",@"linked_va",@"ram",@"analysis_address_space",nil]];
        }
        return result;
    }
    b=(const unsigned char *)[data bytes]; length=(unsigned long long)[data length]; start=[[slice objectForKey:@"offset"] unsignedLongLongValue]; size=[[slice objectForKey:@"size"] unsignedLongLongValue];
    if (start>length || size>length-start || size<28ULL) goto invalid;
    end=start+size; ncmd=(unsigned int)PCPReadInteger(b+start+16,4,be); pos=start+(wide ? 32ULL : 28ULL); commandEnd=pos+PCPReadInteger(b+start+20,4,be);
    if (commandEnd>end) goto invalid;
    sections=[NSMutableArray array];
    for (i=0U;i<ncmd;i++) {
        unsigned int cmd, cmdSize;
        if (pos>commandEnd || commandEnd-pos<8ULL) goto invalid;
        cmd=(unsigned int)PCPReadInteger(b+pos,4,be); cmdSize=(unsigned int)PCPReadInteger(b+pos+4,4,be);
        if (cmdSize<8U || (unsigned long long)cmdSize>commandEnd-pos) goto invalid;
        if (cmd==1U || cmd==0x19U) {
            BOOL is64=(cmd==0x19U); unsigned int base=is64 ? 72U : 56U, sectionBytes=is64 ? 80U : 68U;
            unsigned int count, j; unsigned long long segmentFile, segmentSize;
            if (is64!=wide || cmdSize<base) goto invalid;
            count=(unsigned int)PCPReadInteger(b+pos+(is64 ? 64 : 48),4,be); if ((unsigned long long)count>((unsigned long long)cmdSize-base)/sectionBytes) goto invalid;
            segmentFile=PCPReadInteger(b+pos+(is64 ? 40 : 32),is64 ? 8 : 4,be); segmentSize=PCPReadInteger(b+pos+(is64 ? 48 : 36),is64 ? 8 : 4,be);
            if (segmentFile>size || segmentSize>size-segmentFile) goto invalid;
            for (j=0U;j<count;j++) {
                const unsigned char *q=b+pos+base+(unsigned long long)j*sectionBytes;
                NSString *name=PCPFixedName(q), *segment=PCPFixedName(q+16);
                unsigned long long address=PCPReadInteger(q+32,is64 ? 8 : 4,be), sectionSize=PCPReadInteger(q+(is64 ? 40 : 36),is64 ? 8 : 4,be), file=PCPReadInteger(q+(is64 ? 48 : 40),4,be);
                unsigned int flags=(unsigned int)PCPReadInteger(q+(is64 ? 64 : 56),4,be), type=flags&0xffU;
                if (name==nil || segment==nil) goto invalid;
                if (sectionSize>0U && type!=1U && type!=12U && type!=18U &&
                    ((unsigned long long)file<segmentFile || (unsigned long long)file>segmentFile+segmentSize || (unsigned long long)sectionSize>segmentFile+segmentSize-file)) goto invalid;
                [sections addObject:[NSDictionary dictionaryWithObjectsAndKeys:name,@"section",segment,@"segment",
                    [NSNumber numberWithUnsignedLongLong:address],@"address",[NSNumber numberWithUnsignedLongLong:sectionSize],@"size",
                    [NSNumber numberWithUnsignedLongLong:file],@"file",[NSNumber numberWithUnsignedInt:flags],@"flags",nil]];
            }
        } else if (cmd==2U) {
            if (cmdSize<24U || sawSymbols) goto invalid;
            sawSymbols=YES; symoff=PCPReadInteger(b+pos+8,4,be); nsyms=PCPReadInteger(b+pos+12,4,be); stroff=PCPReadInteger(b+pos+16,4,be); strsize=PCPReadInteger(b+pos+20,4,be);
            if (symoff>size || nsyms>(size-symoff)/(wide ? 16ULL : 12ULL) || stroff>size || strsize>size-stroff) goto invalid;
        }
        pos+=(unsigned long long)cmdSize;
    }
    if (pos!=commandEnd) goto invalid;
    /* Scan the original symbol table once even for large selector batches. */
    symbolMatches=[NSMutableDictionary dictionary];
    for (i=0U;i<[selectors count];i++) {
        NSDictionary *selector=[selectors objectAtIndex:i]; NSData *key;
        if (!PCPSelector(selector)) goto invalid;
        if (!PCPEqual([selector objectForKey:@"kind"],@"SYMBOL")) continue;
        key=[[selector objectForKey:@"symbol"] dataUsingEncoding:NSUTF8StringEncoding allowLossyConversion:NO];
        if (key==nil) goto invalid;
        if ([symbolMatches objectForKey:key]==nil) [symbolMatches setObject:[NSMutableDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithUnsignedInt:0U],@"count",[NSNull null],@"location",nil] forKey:key];
    }
    if (sawSymbols && [symbolMatches count]>0U) {
        unsigned long long j64;
        for (j64=0ULL;j64<nsyms;j64++) {
            const unsigned char *q=b+start+symoff+j64*(wide ? 16ULL : 12ULL); unsigned int nameIndex=(unsigned int)PCPReadInteger(q,4,be), type=q[4], ordinal=q[5]; unsigned long long nameEnd, value; NSString *name; NSData *key; NSMutableDictionary *match; NSDictionary *s, *location;
            if ((type&0xe0U)!=0U || (type&0x0eU)!=0x0eU || ordinal==0U || ordinal>[sections count]) continue;
            if ((unsigned long long)nameIndex>=strsize) goto invalid;
            nameEnd=(unsigned long long)nameIndex; while (nameEnd<strsize && b[start+stroff+nameEnd]!=0U) nameEnd++;
            if (nameEnd==strsize) goto invalid;
            name=[[[NSString alloc] initWithBytes:b+start+stroff+nameIndex length:(NSUInteger)(nameEnd-nameIndex) encoding:NSUTF8StringEncoding] autorelease];
            if (name==nil) goto invalid;
            key=[NSData dataWithBytes:b+start+stroff+nameIndex length:(NSUInteger)(nameEnd-nameIndex)]; match=[symbolMatches objectForKey:key];
            if (match==nil) continue;
            s=[sections objectAtIndex:ordinal-1U]; value=PCPReadInteger(q+8,wide ? 8 : 4,be);
            if ((unsigned long long)value<[[s objectForKey:@"address"] unsignedLongLongValue]) goto invalid;
            location=PCPOriginalLocation(s,ordinal-1U,(unsigned long long)value-[[s objectForKey:@"address"] unsignedLongLongValue],size,profile,fileType);
            [match setObject:[NSNumber numberWithUnsignedLongLong:[[match objectForKey:@"count"] unsignedLongLongValue]+1ULL] forKey:@"count"];
            [match setObject:(location!=nil ? (id)location : (id)[NSNull null]) forKey:@"location"];
        }
    }
    result=[NSMutableArray array];
    for (i=0U;i<[selectors count];i++) {
        NSDictionary *selector=[selectors objectAtIndex:i], *found=nil; NSUInteger j, matches=0U;
        if (!PCPSelector(selector)) goto invalid;
        if (PCPEqual([selector objectForKey:@"kind"],@"SECTION_OFFSET")) {
            unsigned long long off=strtoull([[selector objectForKey:@"section_offset"] UTF8String],NULL,16);
            for (j=0U;j<[sections count];j++) { NSDictionary *s=[sections objectAtIndex:j];
                if (PCPEqual([s objectForKey:@"segment"],[selector objectForKey:@"segment"]) && PCPEqual([s objectForKey:@"section"],[selector objectForKey:@"section"])) { matches++; found=PCPOriginalLocation(s,j,off,size,profile,fileType); }
            }
        } else if (PCPEqual([selector objectForKey:@"kind"],@"LINKED_VA") && fileType!=1U) {
            unsigned long long va=strtoull([[selector objectForKey:@"linked_va"] UTF8String],NULL,16);
            for (j=0U;j<[sections count];j++) { NSDictionary *s=[sections objectAtIndex:j];
                unsigned long long base=[[s objectForKey:@"address"] unsignedLongLongValue], length=[[s objectForKey:@"size"] unsignedLongLongValue];
                if (va>=base && va-base<length) { matches++; found=PCPOriginalLocation(s,j,va-base,size,profile,fileType); }
            }
        } else if (PCPEqual([selector objectForKey:@"kind"],@"SYMBOL") && sawSymbols) {
            NSData *key=[[selector objectForKey:@"symbol"] dataUsingEncoding:NSUTF8StringEncoding allowLossyConversion:NO];
            NSDictionary *match=[symbolMatches objectForKey:key];
            matches=[[match objectForKey:@"count"] unsignedIntegerValue];
            if ([[match objectForKey:@"location"] isKindOfClass:[NSDictionary class]]) found=[match objectForKey:@"location"];
        }
        [result addObject:(matches==1U && found!=nil ? (id)found : (id)[NSNull null])];
    }
    return result;
invalid:
    if (diagnostic!=NULL) *diagnostic=@"The witnessed executable layout or exact selector is malformed or unsupported.";
    return nil;
}

NSDictionary *PCPharosValidateReturn(NSData *requestBytes, NSData *reportBytes, NSDictionary *owner, NSDictionary *witness, NSString **diagnostic) {
    NSDictionary *request, *report, *requestTokens=nil, *reportTokens=nil, *source, *input, *engine, *host;
    NSArray *functions, *results, *originals; NSMutableSet *ids; NSString *parseError=nil, *requestHash;
    unsigned long long number, fileType, requestIndex, resultIndex; NSUInteger i; BOOL engineQualified, hasCompleted=NO, importTaint=NO;
    NSArray *common=[NSArray arrayWithObjects:@"acquisition_packet_id",@"evidence_request_id",@"contract_set_id",@"profile_id",nil];
    NSDictionary *profileSpec; NSString *profile; BOOL powerPC, wide, pef;
    if (diagnostic != NULL) *diagnostic=nil;
    request=[PCJSON parseStrictJSONData:requestBytes numericTokens:&requestTokens error:&parseError];
    report=[PCJSON parseStrictJSONData:reportBytes numericTokens:&reportTokens error:&parseError];
    PCP_REQUIRE(PCPObject(request,[NSArray arrayWithObjects:@"schema_version",@"operation",@"acquisition_packet_id",@"evidence_request_id",@"contract_set_id",@"profile_id",@"specimen_label",@"source",@"functions",nil]) &&
                PCPObject(report,[NSArray arrayWithObjects:@"schema_version",@"operation",@"acquisition_packet_id",@"evidence_request_id",@"contract_set_id",@"profile_id",@"request_sha256",@"input",@"engine",@"analysis_host",@"results",nil]), @"Malformed Pharos request or report.");
    PCP_REQUIRE(PCPNumber(requestTokens,[NSArray arrayWithObject:@"schema_version"],1,1,NULL) && PCPNumber(reportTokens,[NSArray arrayWithObject:@"schema_version"],1,1,NULL) &&
                PCPEqual([request objectForKey:@"operation"],@"KEXT_FUNCTION_DECOMPILATION") && PCPEqual([report objectForKey:@"operation"],@"KEXT_FUNCTION_DECOMPILATION") &&
                PCPProfile([request objectForKey:@"profile_id"])!=nil, @"Unsupported Pharos operation or version.");
    profile=[request objectForKey:@"profile_id"]; profileSpec=PCPProfile(profile); powerPC=[profile hasPrefix:@"pharos.ppc"];
    pef=PCPharosIsPEFProfile(profile);
    wide=PCPEqual(profile,@"pharos.ppc64be.macosx.v1") || PCPEqual(profile,@"pharos.x86_64.macosx.v1");
    PCP_REQUIRE(PCPEqual(profile,([witness objectForKey:@"profile_id"] ?: @"pharos.ppc32be.macosx.v1")), @"Pharos architecture does not match the witnessed slice.");
    for (i=0U; i<[common count]; i++) { NSString *key=[common objectAtIndex:i]; PCP_REQUIRE(PCPString([request objectForKey:key],YES) && PCPEqual([request objectForKey:key],[report objectForKey:key]), @"Pharos owner identity mismatch."); }
    requestHash=PCPDigest(requestBytes);
    PCP_REQUIRE(PCPString([request objectForKey:@"specimen_label"],NO) && PCPHash([report objectForKey:@"request_sha256"]) && PCPEqual(requestHash,[report objectForKey:@"request_sha256"]) &&
                PCPEqual([owner objectForKey:@"packetSchema"],@"acquisition") && PCPEqual([owner objectForKey:@"requestKind"],@"KEXT_FUNCTION_DECOMPILATION") &&
                PCPEqual([owner objectForKey:@"pharosRequestSHA256"],requestHash) && PCPString([owner objectForKey:@"contractSetFingerprint"],YES) &&
                PCPEqual([owner objectForKey:@"acquisitionPacketIdentifier"],[request objectForKey:@"acquisition_packet_id"]) &&
                PCPEqual([owner objectForKey:@"evidenceRequestIdentifier"],[request objectForKey:@"evidence_request_id"]) &&
                PCPEqual([owner objectForKey:@"contractSetID"],[request objectForKey:@"contract_set_id"]), @"Pharos packet or exact request digest mismatch.");
    source=[request objectForKey:@"source"]; input=[report objectForKey:@"input"];
    PCP_REQUIRE(PCPObject(source,[NSArray arrayWithObjects:@"evidence_id",@"executable_sha256",@"info_plist_sha256",@"slice_index",nil]) &&
                PCPObject(input,[NSArray arrayWithObjects:@"evidence_id",@"executable_sha256",@"info_plist_sha256",@"slice_index",@"macho_file_type",nil]) &&
                PCPString([source objectForKey:@"evidence_id"],YES) && PCPHash([source objectForKey:@"executable_sha256"]) && PCPHash([source objectForKey:@"info_plist_sha256"]), @"Malformed Pharos source binding.");
    for (i=0U; i<3U; i++) { NSString *key=[[NSArray arrayWithObjects:@"evidence_id",@"executable_sha256",@"info_plist_sha256",nil] objectAtIndex:i];
        PCP_REQUIRE(PCPEqual([source objectForKey:key],[input objectForKey:key]) && PCPEqual([source objectForKey:key],[witness objectForKey:key]), @"Pharos source digest or evidence mismatch."); }
    PCP_REQUIRE(PCPNumber(requestTokens,[NSArray arrayWithObjects:@"source",@"slice_index",nil],0,0xffffffffULL,&requestIndex) &&
                PCPNumber(reportTokens,[NSArray arrayWithObjects:@"input",@"slice_index",nil],0,0xffffffffULL,&resultIndex) && requestIndex == resultIndex &&
                [[witness objectForKey:@"slice_index"] isKindOfClass:[NSNumber class]] && [[witness objectForKey:@"slice_index"] unsignedLongLongValue] == requestIndex &&
                PCPNumber(reportTokens,[NSArray arrayWithObjects:@"input",@"macho_file_type",nil],(pef ? 0 : 1),(pef ? 0 : 0xffffffffULL),&fileType) &&
                [[witness objectForKey:@"macho_file_type"] isKindOfClass:[NSNumber class]] && [[witness objectForKey:@"macho_file_type"] unsignedLongLongValue] == fileType, @"Pharos physical slice or file type mismatch.");
    if (pef) PCP_REQUIRE(requestIndex==0ULL && PCPEqual([source objectForKey:@"info_plist_sha256"],PCPDigest(PCPharosPEFMetadata())), @"Invalid PEF source metadata.");
    engine=[report objectForKey:@"engine"]; host=[report objectForKey:@"analysis_host"];
    PCP_REQUIRE(PCPObject(engine,[NSArray arrayWithObjects:@"pharos_version",@"ghidra_version",@"ghidra_revision",@"runtime_id",@"java_version",@"java_arch",@"language_id",@"compiler_spec",nil]) &&
                PCPObject(host,[NSArray arrayWithObjects:@"macos_version",@"architecture",nil]) && PCPString([engine objectForKey:@"pharos_version"],YES) &&
                PCPString([host objectForKey:@"macos_version"],YES) && PCPEqual([host objectForKey:@"architecture"],@"arm64"), @"Malformed Pharos engine or host identity.");
    { NSEnumerator *e=[engine objectEnumerator]; id value; while ((value=[e nextObject]) != nil) PCP_REQUIRE(PCPString(value,NO), @"Malformed Pharos engine identity."); }
    engineQualified=PCPEqual([engine objectForKey:@"ghidra_version"],@"12.2") && PCPEqual([engine objectForKey:@"ghidra_revision"],@"8ca9077040cc43cd790babcfccf19475622a3e9a") &&
        PCPEqual([engine objectForKey:@"runtime_id"],@"temurin-25.0.5.1+2-macos-aarch64") && PCPEqual([engine objectForKey:@"java_version"],@"25.0.5.1") &&
        PCPEqual([engine objectForKey:@"java_arch"],@"aarch64") && PCPEqual([engine objectForKey:@"language_id"],[profileSpec objectForKey:@"language"]) && PCPEqual([engine objectForKey:@"compiler_spec"],[profileSpec objectForKey:@"compiler"]);
    functions=[request objectForKey:@"functions"]; results=[report objectForKey:@"results"]; originals=[witness objectForKey:@"original_locations"];
    PCP_REQUIRE([functions isKindOfClass:[NSArray class]] && [functions count]>0U && [results isKindOfClass:[NSArray class]] && [results count]==[functions count] && [originals isKindOfClass:[NSArray class]] && [originals count]==[functions count], @"Pharos function coverage mismatch.");
    ids=[NSMutableSet set];
    for (i=0U; i<[functions count]; i++) {
        NSDictionary *requested=[functions objectAtIndex:i], *row=[results objectAtIndex:i], *selector, *location; id expected;
        NSString *functionID, *status, *reason, *detail, *c, *basis; NSArray *path; NSData *identity;
        PCP_REQUIRE(PCPObject(requested,[NSArray arrayWithObjects:@"function_request_id",@"selector",nil]) &&
                    PCPObject(row,[NSArray arrayWithObjects:@"function_request_id",@"selector",@"resolved_location",@"status",@"reason_code",@"diagnostic",@"limitations",@"c",nil]), @"Malformed Pharos function entry.");
        functionID=[requested objectForKey:@"function_request_id"]; selector=[requested objectForKey:@"selector"];
        PCP_REQUIRE(PCPString(functionID,YES) && PCPSelectorForProfile(selector,profile) && PCPSelectorForProfile([row objectForKey:@"selector"],profile) &&
                    PCPEqual(functionID,[row objectForKey:@"function_request_id"]) && PCPSelectorsEqual(selector,[row objectForKey:@"selector"]), @"Pharos function selector or identity mismatch.");
        identity=[functionID dataUsingEncoding:NSUTF8StringEncoding allowLossyConversion:NO]; PCP_REQUIRE(identity != nil && ![ids containsObject:identity], @"Duplicate Pharos function identity."); [ids addObject:identity];
        status=[row objectForKey:@"status"]; reason=[row objectForKey:@"reason_code"]; detail=[row objectForKey:@"diagnostic"]; c=[row objectForKey:@"c"];
        PCP_REQUIRE(PCPString(status,YES) && PCPString(reason,NO) && PCPString(detail,NO) && PCPString(c,NO) && PCPArrayStrings([row objectForKey:@"limitations"],NO), @"Malformed Pharos outcome.");
        if ([status isEqualToString:@"COMPLETED"]) { PCP_REQUIRE([c length]>0U && [reason length]==0U, @"Invalid completed Pharos outcome."); hasCompleted=YES; }
        else if ([status isEqualToString:@"INCOMPLETE"]) { PCP_REQUIRE([reason length]>0U && [detail length]>0U && PCPArrayStrings([row objectForKey:@"limitations"],YES), @"Incomplete Pharos outcome lacks its reason."); }
        else { PCP_REQUIRE(([[NSArray arrayWithObjects:@"FAILED",@"UNSUPPORTED",@"CANCELLED",@"NOT_RUN",nil] containsObject:status]) && [c length]==0U && [reason length]>0U && [detail length]>0U, @"Invalid terminal Pharos outcome."); }
        if ([reason isEqualToString:@"IMPORT_RELOCATION_UNRESOLVED"] || [reason isEqualToString:@"IMPORT_COVERAGE_UNKNOWN"]) importTaint=YES;
        if (!engineQualified) PCP_REQUIRE([c length]==0U && ([[NSArray arrayWithObjects:@"FAILED",@"UNSUPPORTED",@"CANCELLED",@"NOT_RUN",nil] containsObject:status]) &&
            ([[NSArray arrayWithObjects:@"ENGINE_UNAVAILABLE",@"ENGINE_FAILED",@"HOST_RESOURCE",@"UNSUPPORTED_PROFILE",@"UNSUPPORTED_FILE_TYPE",@"USER_CANCELLED",@"PRIOR_CANCELLATION",@"CANCELLED_BEFORE_START",@"INTERRUPTED",nil] containsObject:reason]), @"Unqualified engine cannot support this outcome.");
        expected=[originals objectAtIndex:i]; location=[row objectForKey:@"resolved_location"];
        if ((id)location == [NSNull null]) { PCP_REQUIRE([c length]==0U && ![status isEqualToString:@"COMPLETED"], @"C requires an exact resolved location."); continue; }
        PCP_REQUIRE(PCPObject(location,[NSArray arrayWithObjects:@"section_index",@"segment",@"section",@"section_offset",@"file_offset",@"linked_va",@"analysis_address_space",@"analysis_entry",@"boundary_basis",nil]) &&
                    [expected isKindOfClass:[NSDictionary class]], @"Pharos location is not bound to the retained slice.");
        path=[NSArray arrayWithObjects:@"results",[NSNumber numberWithUnsignedInteger:i],@"resolved_location",@"section_index",nil];
        PCP_REQUIRE(PCPNumber(reportTokens,path,1,0xffffffffULL,&number) && [[expected objectForKey:@"section_index"] isKindOfClass:[NSNumber class]] && [[expected objectForKey:@"section_index"] unsignedLongLongValue]==number &&
                    PCPString([location objectForKey:@"segment"],NO) && PCPString([location objectForKey:@"section"],YES) && PCPHex([location objectForKey:@"section_offset"],wide ? 16 : 8,NO) &&
                    PCPHex([location objectForKey:@"file_offset"],16,NO) && PCPHex([location objectForKey:@"linked_va"],wide ? 16 : 8,YES) && PCPString([location objectForKey:@"analysis_address_space"],YES) &&
                    PCPHex([location objectForKey:@"analysis_entry"],16,NO), @"Malformed Pharos resolved location.");
        { NSEnumerator *e=[[NSArray arrayWithObjects:@"segment",@"section",@"section_offset",@"file_offset",@"linked_va",@"analysis_address_space",@"analysis_entry",nil] objectEnumerator]; NSString *key;
          while ((key=[e nextObject]) != nil) if (!(pef && [key isEqual:@"analysis_entry"])) PCP_REQUIRE(PCPEqual([location objectForKey:key],[expected objectForKey:key]), @"Pharos original location mismatch."); }
        basis=[location objectForKey:@"boundary_basis"];
        PCP_REQUIRE(PCPString(basis,YES) && ([[NSArray arrayWithObjects:@"ghidra_analysis",@"created_at_requested_entry",@"unresolved",nil] containsObject:basis]) &&
                    ([c length]==0U || ![basis isEqualToString:@"unresolved"]) && (!powerPC || (strtoull([[location objectForKey:@"analysis_entry"] UTF8String],NULL,16) & 3ULL)==0ULL), @"Invalid Pharos function boundary.");
        if (pef) PCP_REQUIRE(PCPHex([location objectForKey:@"analysis_entry"],8,NO) &&
            (strtoull([[location objectForKey:@"analysis_entry"] UTF8String],NULL,16)&1ULL)==0ULL, @"Invalid PEF analysis entry.");
        if (fileType<=1U) PCP_REQUIRE([[location objectForKey:@"linked_va"] length]==0U, @"Object file cannot supply linked virtual address.");
        else PCP_REQUIRE(PCPHex([location objectForKey:@"linked_va"],wide ? 16 : 8,NO), @"Linked image must supply a linked virtual address.");
        if ([[selector objectForKey:@"kind"] isEqualToString:@"SECTION_OFFSET"]) PCP_REQUIRE(fileType<=1U && PCPEqual([selector objectForKey:@"segment"],[location objectForKey:@"segment"]) && PCPEqual([selector objectForKey:@"section"],[location objectForKey:@"section"]) && PCPEqual([selector objectForKey:@"section_offset"],[location objectForKey:@"section_offset"]), @"Pharos section selector mismatch.");
        if ([[selector objectForKey:@"kind"] isEqualToString:@"LINKED_VA"]) PCP_REQUIRE(fileType!=1U && PCPEqual([selector objectForKey:@"linked_va"],[location objectForKey:@"linked_va"]) && PCPEqual([location objectForKey:@"linked_va"],[location objectForKey:@"analysis_entry"]), @"Pharos linked address mismatch.");
    }
    PCP_REQUIRE(!(hasCompleted && (importTaint || [[witness objectForKey:@"known_import_taint"] boolValue] || !PCPEqual([witness objectForKey:@"import_coverage"],@"verified_complete"))), @"Unresolved or unverified import cannot be completed.");
    return report;
}

NSDictionary *PCPharosReadPage(NSDictionary *report, NSDictionary *context, NSString *functionID,
                              NSUInteger startLine, NSUInteger maxLines, NSString **diagnostic) {
    NSDictionary *row=nil; NSEnumerator *iterator; NSDictionary *candidate;
    NSMutableDictionary *page; NSMutableString *content; NSString *text, *encoded;
    NSUInteger position=0U, line=1U, count=0U, total;
    if (diagnostic!=NULL) *diagnostic=nil;
    if (![report isKindOfClass:[NSDictionary class]] || ![context isKindOfClass:[NSDictionary class]] ||
        !PCPPlainString(functionID,YES) || startLine<1U || maxLines<1U || maxLines>200U ||
        !PCPPlainString([context objectForKey:@"evidence_id"],YES) ||
        !PCPPlainString([context objectForKey:@"source_evidence_id"],YES) ||
        !PCPPlainString([context objectForKey:@"report_sha256"],YES) ||
        ![[context objectForKey:@"current"] isKindOfClass:[NSNumber class]] ||
        !PCPPlainString([context objectForKey:@"currentness_reason"],NO)) goto invalid;
    iterator=[[report objectForKey:@"results"] objectEnumerator];
    while ((candidate=[iterator nextObject])!=nil) if (PCPEqual([candidate objectForKey:@"function_request_id"],functionID)) {
        if (row!=nil) goto invalid;
        row=candidate;
    }
    if (row==nil || !PCPPlainString([row objectForKey:@"c"],NO) || !PCPPlainString([row objectForKey:@"status"],YES) ||
        !PCPPlainString([row objectForKey:@"reason_code"],NO) || !PCPPlainString([row objectForKey:@"diagnostic"],NO) ||
        !PCPArrayStrings([row objectForKey:@"limitations"],NO) || !PCPPlainString([report objectForKey:@"profile_id"],YES) ||
        ![[report objectForKey:@"engine"] isKindOfClass:[NSDictionary class]]) goto invalid;
    page=[NSMutableDictionary dictionaryWithDictionary:context];
    [page setObject:functionID forKey:@"function_request_id"];
    [page setObject:[row objectForKey:@"status"] forKey:@"status"];
    [page setObject:[row objectForKey:@"reason_code"] forKey:@"reason_code"];
    [page setObject:[row objectForKey:@"diagnostic"] forKey:@"diagnostic"];
    [page setObject:[row objectForKey:@"limitations"] forKey:@"limitations"];
    [page setObject:[report objectForKey:@"profile_id"] forKey:@"profile_id"];
    [page setObject:[report objectForKey:@"engine"] forKey:@"engine"];
    [page setObject:[NSNumber numberWithBool:NO] forKey:@"verification_eligible"];
    [page setObject:[NSNumber numberWithUnsignedInteger:startLine] forKey:@"start_line"];
    [page setObject:[NSNumber numberWithUnsignedInteger:0U] forKey:@"line_count"];
    [page setObject:[NSNull null] forKey:@"next_line"];
    [page setObject:@"" forKey:@"c"];
    encoded=[PCJSON stringify:page];
    if (encoded==nil || [[encoded dataUsingEncoding:NSUTF8StringEncoding] length]>65536U) goto overlarge;
    text=[row objectForKey:@"c"]; total=[text length];
    while (line<startLine && position<total) {
        NSRange next=[text rangeOfString:@"\n" options:0 range:NSMakeRange(position,total-position)];
        position=(next.location==NSNotFound ? total : NSMaxRange(next)); line++;
    }
    if (position>=total && total>0U) { if (diagnostic!=NULL) *diagnostic=@"The requested start line is beyond the retained C."; return nil; }
    content=[NSMutableString string];
    while (position<total && count<maxLines) {
        NSRange next=[text rangeOfString:@"\n" options:0 range:NSMakeRange(position,total-position)];
        NSUInteger end=(next.location==NSNotFound ? total : NSMaxRange(next));
        NSUInteger oldLength=[content length];
        [content appendString:[text substringWithRange:NSMakeRange(position,end-position)]];
        [page setObject:content forKey:@"c"];
        [page setObject:[NSNumber numberWithUnsignedInteger:count+1U] forKey:@"line_count"];
        [page setObject:(end<total ? (id)[NSNumber numberWithUnsignedInteger:startLine+count+1U] : (id)[NSNull null]) forKey:@"next_line"];
        encoded=[PCJSON stringify:page];
        if (encoded==nil || [[encoded dataUsingEncoding:NSUTF8StringEncoding] length]>65536U) {
            if (count==0U) goto overlarge;
            [content deleteCharactersInRange:NSMakeRange(oldLength,[content length]-oldLength)];
            [page setObject:[NSNumber numberWithUnsignedInteger:count] forKey:@"line_count"];
            [page setObject:[NSNumber numberWithUnsignedInteger:startLine+count] forKey:@"next_line"];
            break;
        }
        position=end; count++;
    }
    [page setObject:[NSString stringWithString:content] forKey:@"c"];
    return page;
invalid:
    if (diagnostic!=NULL) *diagnostic=@"The retained function, page range or trusted provenance is invalid.";
    return nil;
overlarge:
    if (diagnostic!=NULL) *diagnostic=@"The required provenance or a complete C line exceeds the 64 KiB page limit.";
    return nil;
}
