#import "PCInvestigationPanes.h"
#import "PCRegionalDate.h"
#import "../Workspace/PCWorkspaceIdentity.h"
#import "../BinaryLab/PCBinaryLabManager.h"
#include "../Conductor/PCConductorNotebook.h"
#include "../Stage16/PCLineageCore.h"
#import "../JSON/PCJSON.h"
#include <stdlib.h>
#include <sys/stat.h>

/* Store states in a snapshot: read, absent (an optional store that does not exist yet), or unreadable. */
#define PCIV_READ 0
#define PCIV_ABSENT 1
#define PCIV_FAILED 2

#define PCIV_MAX_FILES 4000U
/* A record is shown if the ledger itself would read it: this is the ledger's own authority-record limit
 * (PCEMaximumAuthorityPlistBytes in PCEpistemicLedger.m).  The view must never be stricter than the record it presents. */
#define PCIV_MAX_BYTES (32U*1024U*1024U)
/* Records up to this size are read whole; a larger one is streamed and only the fields the view shows are built. */
#define PCIV_FULL_READ_BYTES (256U*1024U)

/* ------------------------------------------------------------------ plain words ---------------------------------- */

/* A recorded value shown in plain words: the fixed table first, then a mechanical fallback (ACTIVE_HYPOTHESIS ->
 * "Active hypothesis").  This relabels; it never infers. */
static NSString *PCIVPlain(id raw)
{
    NSString *s, *lower;
    if (![raw isKindOfClass:[NSString class]] || [(NSString *)raw length]==0U) return @"";
    s=[(NSString *)raw stringByReplacingOccurrencesOfString:@"_" withString:@" "];
    lower=[s lowercaseString];
    return [[[lower substringToIndex:1U] uppercaseString] stringByAppendingString:[lower substringFromIndex:1U]];
}

static NSString *PCIVLabel(NSDictionary *table, id raw)
{
    NSString *label;
    if (![raw isKindOfClass:[NSString class]]) return @"";
    label=[table objectForKey:[(NSString *)raw uppercaseString]];
    return (label!=nil ? label : PCIVPlain(raw));
}

static NSDictionary *PCIVMaturityTable(void)
{
    return [NSDictionary dictionaryWithObjectsAndKeys:@"Provisional",@"PROVISIONAL",@"Testable",@"TESTABLE",@"Active",@"ACTIVE",
        @"Disfavoured",@"DISFAVOURED",@"Replaced",@"SUPERSEDED",@"Disproved",@"DISPROVED",@"Reopened",@"REOPENED",nil];
}

static NSDictionary *PCIVStatusTable(void)
{
    return [NSDictionary dictionaryWithObjectsAndKeys:@"Verified",@"VERIFIED",@"Supported",@"SUPPORTED",@"Hypothesis",@"HYPOTHESIS",
        @"Unknown",@"UNKNOWN",@"Disproved",@"DISPROVED",@"Replaced",@"SUPERSEDED",@"Reopened",@"REOPENED",nil];
}

static NSDictionary *PCIVEffectTable(void)
{
    return [NSDictionary dictionaryWithObjectsAndKeys:@"For",@"SUPPORTS",@"Against",@"CONTRADICTS",@"Neutral",@"NEUTRAL",
        @"Unexplained",@"UNEXPLAINED",nil];
}

static NSString *PCIVWarningText(id raw)
{
    if ([raw isEqual:@"STALE_DEPENDENCY"]) return @"depends on a claim that has since changed";
    if ([raw isEqual:@"CONTAMINATED_EVIDENCE"]) return @"cites evidence that is no longer valid";
    if ([raw isEqual:@"CONTAMINATED_DEPENDENCY"]) return @"depends on a claim whose evidence is no longer valid";
    return [PCIVPlain(raw) lowercaseString];
}

static NSString *PCIVString(id value)
{
    return ([value isKindOfClass:[NSString class]] ? (NSString *)value : @"");
}

static NSArray *PCIVStrings(id value)
{
    NSMutableArray *out=[NSMutableArray array];
    NSEnumerator *e; id item;
    if (![value isKindOfClass:[NSArray class]]) return out;
    e=[(NSArray *)value objectEnumerator];
    while ((item=[e nextObject])!=nil) {
        if ([item isKindOfClass:[NSString class]] && [(NSString *)item length]>0U) [out addObject:item];
        else if ([item isKindOfClass:[NSDictionary class]]) {
            NSString *text=PCIVString([item objectForKey:@"text"]);
            if ([text length]==0U) text=PCIVString([item objectForKey:@"question"]);
            if ([text length]>0U) [out addObject:text];
        }
    }
    return out;
}

static unsigned long PCIVOrdinal(id value)
{
    return ([value isKindOfClass:[NSNumber class]] ? [(NSNumber *)value unsignedLongValue] : 0UL);
}

/* ------------------------------------------------------------------ reading -------------------------------------- */

static NSDictionary *PCIVReadPlist(NSFileManager *fm, NSString *path)
{
    NSDictionary *attrs=[fm attributesOfItemAtPath:path error:NULL];
    id plist;
    if (attrs==nil || ![[attrs fileType] isEqual:NSFileTypeRegular] || [attrs fileSize]>PCIV_MAX_BYTES) return nil;
    plist=[NSDictionary dictionaryWithContentsOfFile:path];
    return ([plist isKindOfClass:[NSDictionary class]] ? plist : nil);
}

/* ---- Record fields (16 Dec, owner): the Overview presents the investigation; it does not reconstruct it. ----
 * Each kind of record is read for the few top-level fields the panes show.  A large record (a tool result keeps the
 * tool's whole output in `details`) is not decoded whole: its bytes are scanned for the top-level entries, the shown
 * fields are copied into a small property list and that is read by the same property-list reader as before, so the
 * values are decoded exactly as before.  Everything else is passed over by finding where it ends.  The ledger writes
 * its records as XML property lists; anything this scan does not recognise is read whole instead. */

static const char *PCIVSkipSpace(const char *p, const char *end)
{
    while (p<end && (*p==' ' || *p=='\t' || *p=='\n' || *p=='\r')) p++;
    return p;
}

static BOOL PCIVStartsWith(const char *p, const char *end, const char *text)
{
    size_t n=strlen(text);
    return (size_t)(end-p)>=n && memcmp(p,text,n)==0;
}

/* The start of the first `text` at or after p, or NULL. */
static const char *PCIVFind(const char *p, const char *end, const char *text)
{
    size_t n=strlen(text);
    while (p!=NULL && p<end && (size_t)(end-p)>=n) {
        const char *q=(const char *)memchr(p,text[0],(size_t)(end-p));
        if (q==NULL || (size_t)(end-q)<n) return NULL;
        if (memcmp(q,text,n)==0) return q;
        p=q+1;
    }
    return NULL;
}

/* One past the end of the property-list element that starts at p, or NULL.  Text never holds a raw '<', so every '<'
 * opens a tag; a <dict> or <array> ends at its matching close tag. */
static const char *PCIVElementEnd(const char *p, const char *end)
{
    const char *gt, *q;
    char close[16];
    size_t name;
    int depth;
    if (p>=end || *p!='<' || PCIVStartsWith(p,end,"<!") || PCIVStartsWith(p,end,"<?")) return NULL;
    gt=(const char *)memchr(p,'>',(size_t)(end-p));
    if (gt==NULL) return NULL;
    if (gt[-1]=='/') return gt+1;                       /* <true/>, <false/>, <string/>, <dict/>, <array/> */
    name=(size_t)(gt-p-1);
    if ((name==4U && memcmp(p+1,"dict",4U)==0) || (name==5U && memcmp(p+1,"array",5U)==0)) {
        depth=0;
        for (q=p; q<end; q=gt+1) {
            q=(const char *)memchr(q,'<',(size_t)(end-q));
            if (q==NULL || PCIVStartsWith(q,end,"<!") || PCIVStartsWith(q,end,"<?")) return NULL;
            gt=(const char *)memchr(q,'>',(size_t)(end-q));
            if (gt==NULL) return NULL;
            if (PCIVStartsWith(q,end,"<dict>") || PCIVStartsWith(q,end,"<array>")) depth++;
            else if (PCIVStartsWith(q,end,"</dict>") || PCIVStartsWith(q,end,"</array>")) { if (--depth==0) return gt+1; }
        }
        return NULL;
    }
    if (name==0U || name>8U) return NULL;
    snprintf(close,sizeof(close),"</%.*s>",(int)name,p+1);
    q=PCIVFind(gt+1,end,close);
    return (q!=NULL ? q+strlen(close) : NULL);
}

/* The shown top-level entries of an XML property-list dictionary, as a small property list of their own; nil if the
 * bytes are not laid out as expected. */
static NSData *PCIVShownEntries(NSData *data, NSSet *wanted)
{
    const char *p=(const char *)[data bytes], *end=p+[data length], *keyEnd, *valueEnd;
    NSMutableData *out=[NSMutableData data];
    const char *head="<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\">\n<dict>\n", *tail="</dict>\n</plist>\n";
    p=PCIVFind(p,end,"<plist");
    if (p==NULL || (p=(const char *)memchr(p,'>',(size_t)(end-p)))==NULL) return nil;
    p=PCIVSkipSpace(p+1,end);
    if (!PCIVStartsWith(p,end,"<dict>")) return nil;    /* a record is a non-empty dictionary */
    p+=6;
    [out appendBytes:head length:strlen(head)];
    for (;;) {
        NSString *key;
        const char *entry;
        p=PCIVSkipSpace(p,end);
        if (PCIVStartsWith(p,end,"</dict>")) break;
        if (!PCIVStartsWith(p,end,"<key>")) return nil;
        entry=p;
        keyEnd=PCIVFind(p+5,end,"</key>");
        if (keyEnd==NULL || memchr(p+5,'&',(size_t)(keyEnd-p-5))!=NULL) return nil;   /* an escaped key: read the record whole */
        key=[[[NSString alloc] initWithBytes:p+5 length:(NSUInteger)(keyEnd-p-5) encoding:NSUTF8StringEncoding] autorelease];
        p=PCIVSkipSpace(keyEnd+6,end);
        valueEnd=PCIVElementEnd(p,end);
        if (valueEnd==NULL) return nil;
        if (key!=nil && [wanted containsObject:key]) { [out appendBytes:entry length:(NSUInteger)(valueEnd-entry)]; [out appendBytes:"\n" length:1U]; }
        p=valueEnd;
    }
    [out appendBytes:tail length:strlen(tail)];
    return out;
}

/* The wanted top-level fields of one record, or nil if it cannot be read.  Small records are read whole as before;
 * both routes reduce the record to the same fields, so the panes are given exactly the same thing. */
static NSDictionary *PCIVReadRecordFields(NSFileManager *fm, NSString *path, NSSet *wanted)
{
    NSDictionary *attrs=[fm attributesOfItemAtPath:path error:NULL];
    NSMutableDictionary *fields;
    NSDictionary *record=nil;
    NSEnumerator *e; NSString *key;
    if (attrs==nil || ![[attrs fileType] isEqual:NSFileTypeRegular] || [attrs fileSize]>PCIV_MAX_BYTES) return nil;
    if ([attrs fileSize]>PCIV_FULL_READ_BYTES) {
        NSData *data=[NSData dataWithContentsOfMappedFile:path];
        NSData *shown=(data!=nil ? PCIVShownEntries(data,wanted) : nil);
        id plist=(shown!=nil ? [NSPropertyListSerialization propertyListFromData:shown mutabilityOption:NSPropertyListImmutable
                                                                           format:NULL errorDescription:NULL] : nil);
        if ([plist isKindOfClass:[NSDictionary class]]) record=plist;
        /* otherwise the record is read whole below, so the scan never hides a record */
    }
    if (record==nil) record=PCIVReadPlist(fm,path);
    if (record==nil) return nil;
    fields=[NSMutableDictionary dictionary];
    e=[wanted objectEnumerator];
    while ((key=[e nextObject])!=nil) if ([record objectForKey:key]!=nil) [fields setObject:[record objectForKey:key] forKey:key];
    return fields;
}

/* The wanted fields of every *.plist record in dir.  *state: READ, ABSENT (no directory) or FAILED (the directory
 * itself cannot be listed).  A record that cannot be read is left out and its identifier (the file name) added to
 * `unreadable`; it never hides the others (16 Dec, owner). */
static NSArray *PCIVReadDirectory(NSFileManager *fm, NSString *dir, NSSet *wanted, int *state, NSMutableArray *unreadable)
{
    NSMutableArray *records=[NSMutableArray array];
    BOOL isDir=NO;
    NSArray *names;
    NSEnumerator *e; NSString *name;
    *state=PCIV_READ;
    if (dir==nil || ![fm fileExistsAtPath:dir isDirectory:&isDir]) { *state=PCIV_ABSENT; return records; }
    if (!isDir) { *state=PCIV_FAILED; return records; }
    names=[fm contentsOfDirectoryAtPath:dir error:NULL];
    if (names==nil || [names count]>PCIV_MAX_FILES) { *state=PCIV_FAILED; return records; }
    e=[[names sortedArrayUsingSelector:@selector(compare:)] objectEnumerator];
    while ((name=[e nextObject])!=nil) {
        NSAutoreleasePool *pool;
        NSDictionary *record;
        if (![[name pathExtension] isEqual:@"plist"] || [name hasPrefix:@"."]) continue;
        pool=[[NSAutoreleasePool alloc] init];   /* a streamed record allocates while it is scanned */
        record=[PCIVReadRecordFields(fm,[dir stringByAppendingPathComponent:name],wanted) retain];
        [pool drain];
        if (record==nil) { [unreadable addObject:[name stringByDeletingPathExtension]]; continue; }
        [records addObject:record];
        [record release];
    }
    return records;
}

static NSSet *PCIVFieldSet(NSString *first, ...)
{
    NSMutableSet *set=[NSMutableSet set];
    va_list args; NSString *field;
    va_start(args,first);
    for (field=first; field!=nil; field=va_arg(args,NSString *)) [set addObject:field];
    va_end(args);
    return set;
}

static NSDictionary *PCIVReadNotebook(NSString *path)
{
    NSMutableDictionary *out=[NSMutableDictionary dictionary];
    NSMutableArray *hyps=[NSMutableArray array], *questions=[NSMutableArray array];
    pc_notebook *nb;
    pc_cond_io io;
    unsigned int i;
    if (path==nil) { [out setObject:[NSNumber numberWithInt:PCIV_ABSENT] forKey:@"state"]; return out; }
    nb=(pc_notebook *)calloc(1,sizeof(pc_notebook));
    if (nb==NULL) { [out setObject:[NSNumber numberWithInt:PCIV_FAILED] forKey:@"state"]; return out; }
    io=pc_nb_read([path fileSystemRepresentation],NULL,nb);   /* read-only: fopen "r", parse, no writes */
    if (io==PC_IO_MISSING) { free(nb); [out setObject:[NSNumber numberWithInt:PCIV_ABSENT] forKey:@"state"]; return out; }
    if (io!=PC_IO_OK) { free(nb); [out setObject:[NSNumber numberWithInt:PCIV_FAILED] forKey:@"state"]; return out; }
    for (i=0; i<nb->n_hyps && i<PC_NB_HYPS; i++) {
        NSString *text=[NSString stringWithUTF8String:nb->hyps[i].text];
        if ([text length]>0U) [hyps addObject:text];
    }
    for (i=0; i<nb->n_questions && i<PC_NB_QUESTIONS; i++) {
        NSString *text;
        if (nb->questions[i].closed) continue;
        text=[NSString stringWithUTF8String:nb->questions[i].text];
        if ([text length]>0U) [questions addObject:text];
    }
    {
        NSString *d=[NSString stringWithUTF8String:nb->focus.discriminator];
        NSString *w=[NSString stringWithUTF8String:nb->focus.why];
        NSString *f=[NSString stringWithUTF8String:nb->focus.falsifier];
        if ([d length]>0U) [out setObject:[NSDictionary dictionaryWithObjectsAndKeys:d,@"discriminator",(w?w:@""),@"why",(f?f:@""),@"falsifier",nil] forKey:@"focus"];
    }
    free(nb);
    [out setObject:hyps forKey:@"hypotheses"];
    [out setObject:questions forKey:@"questions"];
    [out setObject:[NSNumber numberWithInt:PCIV_READ] forKey:@"state"];
    return out;
}

static NSString *PCIVEvidenceLabel(NSDictionary *evidenceByKey, NSString *key)
{
    NSDictionary *row=[evidenceByKey objectForKey:key];
    if (row==nil) return @"Evidence not found in the ledger";
    return [row objectForKey:@"label"];
}

/* ------------------------------------------------------------------ Conclusion (16 Dec, owner) ------------------ */

/* The Conclusion pane and the investigation report only DISPLAY what Pantheon already keeps: the Binary Lab's terminal
 * conclusion (named by the investigation's own pointer), the lineage's original objective, and the report the model
 * sent with that conclusion, which the conductor keeps verbatim in its decision record for that turn.  The terminal
 * receipt names the conclusion and its turn, so a report sent with a refused or intermediate conclusion is never
 * taken for the final one.  Nothing here writes, locks or opens a store, and no check ever reads the report. */
#define PCIV_MAX_CONCLUSION_BYTES (50U*1024U*1024U)   /* the Binary Lab's retained-record limit is 48 MiB */
/* A model reply is at most 16 MiB (the HTTP client's response limit), so no report can be larger.  The live provider
 * keeps both the parsed call and the reply it came in, so the decision record holds the report twice: 40 MiB covers
 * any reply that can arrive.  Larger is said to be too large, never taken for "no report". */
#define PCIV_MAX_DECISION_BYTES (40U*1024U*1024U)
#define PCIV_MAX_REPORT_BYTES (16U*1024U*1024U)
#define PCIV_MAX_INTENT_BYTES (16U*1024U*1024U)

static NSData *PCIVReadRegularFileNotingSize(NSString *path, unsigned long long limit, BOOL *tooLarge)
{
    struct stat info;
    NSData *data;
    if (![path isKindOfClass:[NSString class]] || [path length]==0U) return nil;
    if (lstat([path fileSystemRepresentation],&info)!=0 || !S_ISREG(info.st_mode) || info.st_size<0) return nil;
    if ((unsigned long long)info.st_size>limit) { if (tooLarge) *tooLarge=YES; return nil; }
    data=[NSData dataWithContentsOfFile:path options:NSUncachedRead error:NULL];
    if ((unsigned long long)[data length]>limit) { if (tooLarge) *tooLarge=YES; return nil; }
    return data;
}
static NSData *PCIVReadRegularFile(NSString *path, unsigned long long limit)
{
    return PCIVReadRegularFileNotingSize(path,limit,NULL);
}

/* <lineage>/BinaryLab/Investigations/<id> -> <lineage>, or nil. */
static NSString *PCIVLineageRootForInvestigation(NSString *investigationPath)
{
    NSString *investigations, *lab;
    if (![investigationPath isKindOfClass:[NSString class]] || [investigationPath length]==0U) return nil;
    investigations=[investigationPath stringByDeletingLastPathComponent]; lab=[investigations stringByDeletingLastPathComponent];
    if (![[investigations lastPathComponent] isEqual:@"Investigations"] || ![[lab lastPathComponent] isEqual:@"BinaryLab"]) return nil;
    return [lab stringByDeletingLastPathComponent];
}

static BOOL PCIVSafeIdentifier(id value, NSString *prefix)
{
    NSUInteger i;
    if (![value isKindOfClass:[NSString class]] || ![(NSString *)value hasPrefix:prefix] || [(NSString *)value length]>128U) return NO;
    for (i=0; i<[(NSString *)value length]; i++) {
        unichar c=[(NSString *)value characterAtIndex:i];
        if (!((c>='A' && c<='Z') || (c>='0' && c<='9') || c=='-' || c=='_')) return NO;
    }
    return YES;
}

/* The lineage's original objective (intent revision 1), checked as the progress report checks it; nil if unreadable. */
static NSString *PCIVOriginalObjective(NSString *lineageRoot)
{
    NSData *data=PCIVReadRegularFile([[lineageRoot stringByAppendingPathComponent:@"intent"] stringByAppendingPathComponent:@"000001"],PCIV_MAX_INTENT_BYTES);
    NSString *text=(data!=nil ? [[[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] autorelease] : nil);
    NSRange divider=(text!=nil ? [text rangeOfString:@"\n\n"] : NSMakeRange(NSNotFound,0U));
    NSArray *headers; NSString *body, *lengthLine=nil; NSEnumerator *e; NSString *line; id intent, objective;
    if (divider.location==NSNotFound) return nil;
    headers=[[text substringToIndex:divider.location] componentsSeparatedByString:@"\n"];
    body=[text substringFromIndex:NSMaxRange(divider)];
    e=[headers objectEnumerator];
    while ((line=[e nextObject])!=nil) if ([line hasPrefix:@"length="]) lengthLine=line;
    if (![headers containsObject:@"schema_id=pantheon.stage16.lineage-intent.v1"] || ![headers containsObject:@"revision=1"] ||
        ![headers containsObject:@"state=COHERENT"] || ![headers containsObject:[@"lineage_id=" stringByAppendingString:[lineageRoot lastPathComponent]]] ||
        lengthLine==nil || (unsigned long long)[[lengthLine substringFromIndex:7U] longLongValue]!=(unsigned long long)[[body dataUsingEncoding:NSUTF8StringEncoding] length]) return nil;
    intent=[PCJSON parseJSONString:body error:NULL];
    objective=([intent isKindOfClass:[NSDictionary class]] ? [intent objectForKey:@"objective"] : nil);
    return ([objective isKindOfClass:[NSString class]] && [objective length]>0U ? objective : nil);
}

NSString *PCInvestigationConclusionReport(NSString *investigationPath, NSString *conclusionIdentifier, NSString **state)
{
    NSString *conductor=[PCIVLineageRootForInvestigation(investigationPath) stringByAppendingPathComponent:@"conductor"];
    NSData *receiptData, *decisionData;
    NSString *receipt, *basis=nil, *report=nil;
    NSArray *lines, *calls;
    NSEnumerator *e; NSString *line;
    unsigned long turn=0UL;
    NSUInteger i, conclusionCalls=0U, matched=0U;
    BOOL tooLarge=NO;
    id decision;
    if (state) *state=@"unreadable";   /* until the report, or its absence, is established */
    if (conductor==nil || !PCIVSafeIdentifier(conclusionIdentifier,@"CONCLUSION-")) return nil;
    /* The terminal receipt: which conclusion ended the run, and in which turn. */
    receiptData=PCIVReadRegularFile([conductor stringByAppendingPathComponent:@"terminal-rec"],4096U);
    receipt=(receiptData!=nil ? [[[NSString alloc] initWithData:receiptData encoding:NSUTF8StringEncoding] autorelease] : nil);
    lines=[receipt componentsSeparatedByString:@"\n"];
    if ([lines count]==0U || ![[lines objectAtIndex:0U] isEqual:@"TERMINAL v1"]) return nil;
    e=[lines objectEnumerator];
    while ((line=[e nextObject])!=nil) {
        if ([line hasPrefix:@"basis_record="]) basis=[line substringFromIndex:13U];
        else if ([line hasPrefix:@"turn="]) {
            NSString *digits=[line substringFromIndex:5U];
            if ([digits length]==0U || [digits length]>9U || [[digits stringByTrimmingCharactersInSet:[NSCharacterSet decimalDigitCharacterSet]] length]>0U) return nil;
            turn=(unsigned long)[digits longLongValue];
        }
    }
    if (turn==0UL || ![basis isEqual:conclusionIdentifier]) return nil;
    decisionData=PCIVReadRegularFileNotingSize([conductor stringByAppendingPathComponent:[NSString stringWithFormat:@"decision-%06lu-json",turn]],PCIV_MAX_DECISION_BYTES,&tooLarge);
    if (tooLarge) { if (state) *state=@"tooLarge"; return nil; }
    decision=(decisionData!=nil ? [PCJSON parseJSONData:decisionData error:NULL] : nil);
    calls=([decision isKindOfClass:[NSDictionary class]] ? [decision objectForKey:@"calls"] : nil);
    if (![calls isKindOfClass:[NSArray class]] || [calls count]>32U) return nil;
    for (i=0; i<[calls count]; i++) {
        NSDictionary *call=[calls objectAtIndex:i];
        if ([call isKindOfClass:[NSDictionary class]] && [[call objectForKey:@"name"] isEqual:@"binary_lab_record_conclusion"]) conclusionCalls++;
    }
    for (i=0; i<[calls count]; i++) {
        NSDictionary *call=[calls objectAtIndex:i], *arguments;
        NSData *resultData; id result, payload;
        if (![call isKindOfClass:[NSDictionary class]] || ![[call objectForKey:@"name"] isEqual:@"binary_lab_record_conclusion"]) continue;
        arguments=[call objectForKey:@"arguments"];
        if ([arguments isKindOfClass:[NSString class]]) arguments=[PCJSON parseJSONString:(NSString *)arguments error:NULL];
        if (![arguments isKindOfClass:[NSDictionary class]]) continue;
        /* The call whose retained result names this conclusion; with a single conclusion call in the receipt's turn,
         * that call is the one (its result may not be retained). */
        resultData=PCIVReadRegularFile([conductor stringByAppendingPathComponent:[NSString stringWithFormat:@"result-%06lu-%02lu-json",turn,(unsigned long)i]],PCIV_MAX_CONCLUSION_BYTES);
        result=(resultData!=nil ? [PCJSON parseJSONData:resultData error:NULL] : nil);
        payload=([result isKindOfClass:[NSDictionary class]] ? [result objectForKey:@"result"] : nil);
        if ([payload isKindOfClass:[NSDictionary class]] ? [[payload objectForKey:@"conclusionIdentifier"] isEqual:conclusionIdentifier] : (result==nil && conclusionCalls==1U)) {
            id text=[arguments objectForKey:@"report"];
            matched++;
            report=([text isKindOfClass:[NSString class]] ? text : nil);
        }
    }
    if (matched!=1U) return nil;
    if (report==nil || [[report stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] length]==0U) { if (state) *state=@"none"; return nil; }
    if ([report lengthOfBytesUsingEncoding:NSUTF8StringEncoding]>PCIV_MAX_REPORT_BYTES) { if (state) *state=@"tooLarge"; return nil; }
    if (state) *state=@"available";
    return report;
}

static NSString *PCIVOutcomeText(id outcome)
{
    if ([outcome isEqual:@"RESTORED"]) return @"Fixed: the problem was resolved.";
    if ([outcome isEqual:@"CANNOT_BE_DONE"]) return @"Cannot be fixed: not possible, or not with what is available.";
    if ([outcome isEqual:@"NOT_AT_THIS_TIME"]) return @"Not settled: the question could not be settled at this time.";
    return PCIVPlain(outcome);
}

/* What Pantheon itself recorded about the conclusion, in plain words.  Only what the record says; nothing is judged here. */
static NSArray *PCIVConclusionNotes(NSDictionary *record)
{
    NSMutableArray *notes=[NSMutableArray array];
    id accounting=[record objectForKey:@"completionAccounting"], conflicts=[record objectForKey:@"evidenceConflictInformation"], info=[record objectForKey:@"informationNotes"];
    if ([accounting isEqual:@"NO_CONTRADICTION_RECORDED"]) [notes addObject:@"Pantheon checked the claim that the work is complete against the requirements it holds and found nothing in its records that contradicts it."];
    else if ([accounting isEqual:@"UNKNOWN"]) [notes addObject:@"Pantheon could not check every requirement of the original request against its records, so it has not confirmed that the work is complete."];
    if ([[record objectForKey:@"boundedSearchCited"] boolValue]) [notes addObject:@"Part of this conclusion rests on a search of a defined scope. It shows what was not found there, not that it does not exist anywhere."];
    if ([conflicts isKindOfClass:[NSArray class]] && [conflicts count]>0U) [notes addObject:@"Some of Pantheon's records bear against part of the cited evidence. The conclusion was recorded as the model stated it."];
    if ([[record objectForKey:@"evidenceConflictInformationComplete"] isKindOfClass:[NSNumber class]] && ![[record objectForKey:@"evidenceConflictInformationComplete"] boolValue])
        [notes addObject:@"Pantheon could not fully establish whether other records bear against the cited evidence."];
    if ([info isKindOfClass:[NSArray class]]) { NSEnumerator *e=[info objectEnumerator]; id note; while ((note=[e nextObject])!=nil) if ([note isKindOfClass:[NSString class]] && [note length]>0U) [notes addObject:note]; }
    return notes;
}

NSDictionary *PCInvestigationReadConclusion(NSString *investigationPath)
{
    NSFileManager *fm=[[[NSFileManager alloc] init] autorelease];
    NSDictionary *manifest, *record;
    NSMutableDictionary *out;
    NSMutableArray *findings=[NSMutableArray array], *questions=[NSMutableArray array];
    NSString *identifier, *lineageRoot=PCIVLineageRootForInvestigation(investigationPath), *objective;
    NSData *data; NSEnumerator *e; id row;
    if (lineageRoot==nil) return nil;
    manifest=PCIVReadPlist(fm,[investigationPath stringByAppendingPathComponent:@"investigation.plist"]);
    if (manifest==nil) return nil;
    identifier=[manifest objectForKey:@"conclusionIdentifier"];
    if (![identifier isKindOfClass:[NSString class]] || [identifier length]==0U) return nil;   /* no terminal conclusion recorded */
    out=[NSMutableDictionary dictionaryWithObjectsAndKeys:@"unreadable",@"state",investigationPath,@"investigationPath",nil];
    if (!PCIVSafeIdentifier(identifier,@"CONCLUSION-")) return out;
    data=PCIVReadRegularFile([[investigationPath stringByAppendingPathComponent:@"Conclusions"] stringByAppendingPathComponent:[identifier stringByAppendingPathExtension:@"plist"]],PCIV_MAX_CONCLUSION_BYTES);
    record=(data!=nil ? [NSPropertyListSerialization propertyListFromData:data mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL] : nil);
    if (![record isKindOfClass:[NSDictionary class]] || ![[record objectForKey:@"conclusionIdentifier"] isEqual:identifier] ||
        ![[record objectForKey:@"terminal"] isKindOfClass:[NSNumber class]] || ![[record objectForKey:@"terminal"] boolValue]) return out;
    [out setObject:@"concluded" forKey:@"state"];
    [out setObject:identifier forKey:@"conclusionIdentifier"];
    [out setObject:PCIVString([record objectForKey:@"outcome"]) forKey:@"outcome"];
    [out setObject:PCIVOutcomeText([record objectForKey:@"outcome"]) forKey:@"outcomeText"];
    if ([[record objectForKey:@"recordedAt"] isKindOfClass:[NSDate class]]) [out setObject:[record objectForKey:@"recordedAt"] forKey:@"recordedAt"];
    [out setObject:PCIVString([record objectForKey:@"summary"]) forKey:@"summary"];
    e=([[record objectForKey:@"evidence"] isKindOfClass:[NSArray class]] ? [[record objectForKey:@"evidence"] objectEnumerator] : nil);
    while ((row=[e nextObject])!=nil) {
        NSString *statement=([row isKindOfClass:[NSDictionary class]] ? PCIVString([row objectForKey:@"statement"]) : @"");
        if ([statement length]>0U) [findings addObject:statement];
    }
    [out setObject:findings forKey:@"findings"];
    [out setObject:[NSNumber numberWithUnsignedInteger:([[record objectForKey:@"evidence"] isKindOfClass:[NSArray class]] ? [[record objectForKey:@"evidence"] count] : 0U)] forKey:@"evidenceCount"];
    e=([[record objectForKey:@"openQuestions"] isKindOfClass:[NSArray class]] ? [[record objectForKey:@"openQuestions"] objectEnumerator] : nil);
    while ((row=[e nextObject])!=nil) {
        NSString *question=([row isKindOfClass:[NSDictionary class]] ? PCIVString([row objectForKey:@"question"]) : @"");
        NSString *reason=([row isKindOfClass:[NSDictionary class]] ? PCIVString([row objectForKey:@"reason"]) : @"");
        if ([question length]>0U || [reason length]>0U) [questions addObject:[NSDictionary dictionaryWithObjectsAndKeys:question,@"question",reason,@"reason",nil]];
    }
    [out setObject:questions forKey:@"questions"];
    [out setObject:PCIVConclusionNotes(record) forKey:@"notes"];
    objective=PCIVOriginalObjective(lineageRoot);
    if (objective!=nil) [out setObject:objective forKey:@"objective"];
    {   NSString *reportState=nil;
        [out setObject:[NSNumber numberWithBool:(PCInvestigationConclusionReport(investigationPath,identifier,&reportState)!=nil)] forKey:@"reportAvailable"];
        [out setObject:reportState forKey:@"report"];
    }
    return out;
}

NSString *PCInvestigationReportDocument(NSDictionary *conclusion, NSString *report, NSString *title)
{
    NSMutableString *doc=[NSMutableString string];
    NSArray *notes=[conclusion objectForKey:@"notes"];
    NSString *objective=[conclusion objectForKey:@"objective"];
    NSEnumerator *e; NSString *note;
    [doc appendFormat:@"# Investigation report%@\n\n",([title length]>0U ? [@": " stringByAppendingString:title] : @"")];
    [doc appendFormat:@"**Recorded outcome:** %@\n\n",PCIVString([conclusion objectForKey:@"outcomeText"])];
    if ([[conclusion objectForKey:@"recordedAt"] isKindOfClass:[NSDate class]]) [doc appendFormat:@"**Recorded:** %@\n\n",PCRegionalDateTime([conclusion objectForKey:@"recordedAt"])];
    if ([notes count]>0U) {
        [doc appendString:@"**Pantheon's notes on this conclusion:**\n\n"];
        e=[notes objectEnumerator];
        while ((note=[e nextObject])!=nil) [doc appendFormat:@"- %@\n",note];
        [doc appendString:@"\n"];
    }
    [doc appendString:@"The report below was written by the model with its conclusion. The recorded outcome above is the one Pantheon holds.\n\n---\n\n"];
    [doc appendString:report];
    if (![report hasSuffix:@"\n"]) [doc appendString:@"\n"];
    if ([objective length]>0U) [doc appendFormat:@"\n---\n\n## Appendix: the original request\n\n%@\n",objective];
    return doc;
}

NSDictionary *PCInvestigationReadSnapshot(NSString *investigationPath, NSString *notebookPath)
{
    NSFileManager *fm=[[[NSFileManager alloc] init] autorelease];
    NSMutableDictionary *snapshot=[NSMutableDictionary dictionary];
    NSString *ledger=(investigationPath!=nil ? [investigationPath stringByAppendingPathComponent:@"Ledger"] : nil);
    int hrevState=PCIV_ABSENT, interpState=PCIV_ABSENT, reconState=PCIV_ABSENT, itemState=PCIV_ABSENT, evState=PCIV_ABSENT;
    /* Each box's records, read for the fields the panes show (16 Dec, owner).  Unreadable records are counted per box. */
    NSMutableArray *hrevUnreadable=[NSMutableArray array], *interpUnreadable=[NSMutableArray array], *reconUnreadable=[NSMutableArray array];
    NSMutableArray *itemUnreadable=[NSMutableArray array], *evUnreadable=[NSMutableArray array];
    NSArray *hrevs=PCIVReadDirectory(fm,(investigationPath?[investigationPath stringByAppendingPathComponent:@"EpistemicHypotheses"]:nil),
        PCIVFieldSet(@"hypothesisIdentifier",@"revisionOrdinal",@"claim",@"maturity",@"reason",@"predictions",@"falsifiers",@"openQuestions",
            @"evidenceReferences",@"originEvidenceReferences",@"createdAt",nil),&hrevState,hrevUnreadable);
    NSArray *interps=PCIVReadDirectory(fm,(investigationPath?[investigationPath stringByAppendingPathComponent:@"EvidenceInterpretations"]:nil),
        PCIVFieldSet(@"evidenceIdentifier",@"frameworkIdentifier",@"interpretationOrdinal",@"affectedHypothesisIdentifiers",@"effect",@"rationale",nil),
        &interpState,interpUnreadable);
    NSArray *recons=PCIVReadDirectory(fm,(investigationPath?[investigationPath stringByAppendingPathComponent:@"Reconciliations"]:nil),
        PCIVFieldSet(@"impact",@"impactNotYetRetained",@"reason",@"createdAt",nil),&reconState,reconUnreadable);
    NSArray *items=PCIVReadDirectory(fm,(ledger?[ledger stringByAppendingPathComponent:@"StateItems"]:nil),
        PCIVFieldSet(@"stateItemIdentifier",@"claim",@"category",@"dependencyStateItemIdentifiers",@"createdAt",nil),&itemState,itemUnreadable);
    NSArray *evidenceRecords=PCIVReadDirectory(fm,(ledger?[ledger stringByAppendingPathComponent:@"Evidence"]:nil),
        PCIVFieldSet(@"evidenceIdentifier",@"summary",@"kind",@"createdAt",@"originRetainedPath",@"subjectPath",nil),&evState,evUnreadable);
    NSDictionary *currentState=nil, *currentEvidence=nil;
    BOOL currentStateRead=NO, currentEvidenceRead=NO;
    NSMutableDictionary *evidenceByKey=[NSMutableDictionary dictionary];
    NSMutableArray *evidenceRows=[NSMutableArray array], *hypothesisRows=[NSMutableArray array], *findingRows=[NSMutableArray array];
    NSMutableDictionary *citedBy=[NSMutableDictionary dictionary];   /* evidence key -> { citing record key -> label } */
    NSDictionary *notebook=PCIVReadNotebook(notebookPath);
    NSEnumerator *e; NSDictionary *record;

    if (ledger!=nil && [fm fileExistsAtPath:[ledger stringByAppendingPathComponent:@"CurrentState.plist"]]) {
        currentState=PCIVReadPlist(fm,[ledger stringByAppendingPathComponent:@"CurrentState.plist"]); currentStateRead=(currentState!=nil);
    } else if (itemState==PCIV_READ && [items count]==0U && [itemUnreadable count]==0U) currentStateRead=YES;
    if (ledger!=nil && [fm fileExistsAtPath:[ledger stringByAppendingPathComponent:@"CurrentEvidenceState.plist"]]) {
        currentEvidence=PCIVReadPlist(fm,[ledger stringByAppendingPathComponent:@"CurrentEvidenceState.plist"]); currentEvidenceRead=(currentEvidence!=nil);
    } else if (evState==PCIV_READ && [evidenceRecords count]==0U && [evUnreadable count]==0U) currentEvidenceRead=YES;

    /* An evidence record that cannot be read still appears, under its identifier, with the date and validity the
     * ledger's own current-evidence state holds for it: the count is never short. */
    if ([evUnreadable count]>0U) {
        NSMutableArray *all=[NSMutableArray arrayWithArray:evidenceRecords];
        NSString *key;
        e=[evUnreadable objectEnumerator];
        while ((key=[e nextObject])!=nil) {
            NSDictionary *entry=[currentEvidence objectForKey:key];
            NSMutableDictionary *stand=[NSMutableDictionary dictionaryWithObjectsAndKeys:key,@"evidenceIdentifier",
                @"This evidence record could not be read for display",@"summary",[NSNumber numberWithBool:YES],@"unreadable",nil];
            if ([entry isKindOfClass:[NSDictionary class]] && [[entry objectForKey:@"createdAt"] isKindOfClass:[NSDate class]])
                [stand setObject:[entry objectForKey:@"createdAt"] forKey:@"createdAt"];
            [all addObject:stand];
        }
        evidenceRecords=all;
    }

    /* Evidence first: everything else refers to it. */
    e=[evidenceRecords objectEnumerator];
    while ((record=[e nextObject])!=nil) {
        NSString *key=PCIVString([record objectForKey:@"evidenceIdentifier"]);
        NSString *summary=PCIVString([record objectForKey:@"summary"]), *kind=PCIVPlain([record objectForKey:@"kind"]);
        NSDate *created=[record objectForKey:@"createdAt"];
        NSDictionary *validity=[currentEvidence objectForKey:key];
        NSString *validityLabel, *label;
        NSMutableDictionary *row;
        if ([key length]==0U) continue;
        if (![created isKindOfClass:[NSDate class]]) created=nil;
        if ([summary length]==0U) summary=([kind length]>0U ? [kind stringByAppendingString:@" evidence"] : @"Evidence without a summary");
        if (!currentEvidenceRead) validityLabel=@"Not available right now";
        else if (![validity isKindOfClass:[NSDictionary class]]) validityLabel=@"Not available";
        else validityLabel=PCIVLabel([NSDictionary dictionaryWithObjectsAndKeys:@"Valid",@"VALID",@"Invalidated",@"INVALIDATED",nil],[validity objectForKey:@"status"]);
        label=(created!=nil ? [NSString stringWithFormat:@"%@ (%@)",summary,PCRegionalDateTime(created)] : summary);
        row=[NSMutableDictionary dictionaryWithObjectsAndKeys:key,@"key",summary,@"summary",kind,@"kind",validityLabel,@"validity",label,@"label",nil];
        if (created!=nil) [row setObject:created forKey:@"date"];
        if ([[record objectForKey:@"unreadable"] boolValue]) [row setObject:[NSNumber numberWithBool:YES] forKey:@"unreadable"];
        if ([validity isKindOfClass:[NSDictionary class]] && [PCIVString([validity objectForKey:@"reason"]) length]>0U) [row setObject:[validity objectForKey:@"reason"] forKey:@"validityReason"];
        if ([PCIVString([record objectForKey:@"originRetainedPath"]) length]>0U) [row setObject:[record objectForKey:@"originRetainedPath"] forKey:@"source"];
        if ([PCIVString([record objectForKey:@"subjectPath"]) length]>0U) [row setObject:[record objectForKey:@"subjectPath"] forKey:@"subject"];
        [evidenceByKey setObject:row forKey:key];
        [evidenceRows addObject:row];
    }

    /* Structured hypotheses: the latest unambiguous revision of each. */
    {
        NSMutableDictionary *latest=[NSMutableDictionary dictionary], *ambiguous=[NSMutableDictionary dictionary];
        NSMutableDictionary *interpretationByPair=[NSMutableDictionary dictionary];
        NSMutableArray *order=[NSMutableArray array];
        e=[hrevs objectEnumerator];
        while ((record=[e nextObject])!=nil) {
            NSString *hyp=PCIVString([record objectForKey:@"hypothesisIdentifier"]);
            NSDictionary *prior;
            if ([hyp length]==0U) continue;
            prior=[latest objectForKey:hyp];
            if (prior==nil) { [latest setObject:record forKey:hyp]; [order addObject:hyp]; continue; }
            if (PCIVOrdinal([record objectForKey:@"revisionOrdinal"])>PCIVOrdinal([prior objectForKey:@"revisionOrdinal"])) { [latest setObject:record forKey:hyp]; [ambiguous removeObjectForKey:hyp]; }
            else if (PCIVOrdinal([record objectForKey:@"revisionOrdinal"])==PCIVOrdinal([prior objectForKey:@"revisionOrdinal"])) [ambiguous setObject:@"" forKey:hyp];
        }
        /* The current interpretation of each evidence item within each framework, then its targets. */
        e=[interps objectEnumerator];
        while ((record=[e nextObject])!=nil) {
            NSString *pair=[NSString stringWithFormat:@"%@|%@",PCIVString([record objectForKey:@"evidenceIdentifier"]),PCIVString([record objectForKey:@"frameworkIdentifier"])];
            NSDictionary *prior=[interpretationByPair objectForKey:pair];
            if (prior==nil || PCIVOrdinal([record objectForKey:@"interpretationOrdinal"])>PCIVOrdinal([prior objectForKey:@"interpretationOrdinal"]))
                [interpretationByPair setObject:record forKey:pair];
        }
        e=[order objectEnumerator];
        {
            NSString *hyp;
            while ((hyp=(NSString *)[e nextObject])!=nil) {
                /* One pool per hypothesis: the scans below allocate per interpretation and reconciliation, and this
                 * read now runs every turn (Sol, 15 Dec).  Everything kept is retained by the collections. */
                NSAutoreleasePool *hypPool=[[NSAutoreleasePool alloc] init];
                NSDictionary *rev=[latest objectForKey:hyp];
                NSMutableArray *evidence=[NSMutableArray array], *assessments=[NSMutableArray array];
                NSMutableSet *classified=[NSMutableSet set];
                NSEnumerator *ie=[interpretationByPair objectEnumerator]; NSDictionary *interp;
                NSEnumerator *re; NSString *ref; NSMutableArray *refs;
                NSString *claim=PCIVString([rev objectForKey:@"claim"]);
                NSMutableDictionary *row;
                while ((interp=[ie nextObject])!=nil) {
                    NSString *evKey;
                    if (![PCIVStrings([interp objectForKey:@"affectedHypothesisIdentifiers"]) containsObject:hyp]) continue;
                    evKey=PCIVString([interp objectForKey:@"evidenceIdentifier"]);
                    [classified addObject:evKey];
                    /* An unreadable interpretation may be the newer one for this pair: then no effect is shown as current (Sol r3 D1). */
                    [evidence addObject:[NSDictionary dictionaryWithObjectsAndKeys:([interpUnreadable count]>0U ? @"Not available" : PCIVLabel(PCIVEffectTable(),[interp objectForKey:@"effect"])),@"label",
                        evKey,@"key",PCIVString([interp objectForKey:@"rationale"]),@"rationale",nil]];
                    if ([evKey length]>0U) {
                        NSMutableDictionary *c=[citedBy objectForKey:evKey]; if (c==nil) { c=[NSMutableDictionary dictionary]; [citedBy setObject:c forKey:evKey]; }
                        [c setObject:[@"Hypothesis: " stringByAppendingString:claim] forKey:hyp];
                    }
                }
                refs=[NSMutableArray arrayWithArray:PCIVStrings([rev objectForKey:@"evidenceReferences"])];
                [refs addObjectsFromArray:PCIVStrings([rev objectForKey:@"originEvidenceReferences"])];
                re=[refs objectEnumerator];
                while ((ref=[re nextObject])!=nil) {
                    NSMutableDictionary *c;
                    if (![classified containsObject:ref]) { [classified addObject:ref]; [evidence addObject:[NSDictionary dictionaryWithObjectsAndKeys:@"Referenced",@"label",ref,@"key",@"",@"rationale",nil]]; }
                    c=[citedBy objectForKey:ref]; if (c==nil) { c=[NSMutableDictionary dictionary]; [citedBy setObject:c forKey:ref]; }
                    [c setObject:[@"Hypothesis: " stringByAppendingString:claim] forKey:hyp];
                }
                /* Reconciliation assessments: dated, separate from maturity; the reason belongs to the reconciliation. */
                re=[recons objectEnumerator];
                {
                    NSDictionary *recon;
                    while ((recon=[re nextObject])!=nil) {
                        NSDictionary *impact=[recon objectForKey:@"impact"];
                        NSArray *keys=[NSArray arrayWithObjects:@"hypotheses_strengthened",@"hypotheses_weakened",@"hypotheses_unchanged",@"hypotheses_reopened",@"hypotheses_superseded",@"hypotheses_disproved",nil];
                        NSArray *labels=[NSArray arrayWithObjects:@"Strengthened",@"Weakened",@"Unchanged",@"Reopened",@"Replaced",@"Disproved",nil];
                        NSUInteger k;
                        if (![impact isKindOfClass:[NSDictionary class]]) continue;
                        for (k=0; k<[keys count]; k++) {
                            BOOL mismatch=NO;
                            NSEnumerator *me; NSDictionary *m;
                            if (![PCIVStrings([impact objectForKey:[keys objectAtIndex:k]]) containsObject:hyp]) continue;
                            me=([[recon objectForKey:@"impactNotYetRetained"] isKindOfClass:[NSArray class]] ? [[recon objectForKey:@"impactNotYetRetained"] objectEnumerator] : nil);
                            while ((m=[me nextObject])!=nil)
                                if ([m isKindOfClass:[NSDictionary class]] && [[m objectForKey:@"hypothesis_id"] isEqual:hyp] && [[m objectForKey:@"impact"] isEqual:[keys objectAtIndex:k]]) mismatch=YES;
                            [assessments addObject:[NSDictionary dictionaryWithObjectsAndKeys:[labels objectAtIndex:k],@"label",
                                PCIVString([recon objectForKey:@"reason"]),@"reason",
                                ([[recon objectForKey:@"createdAt"] isKindOfClass:[NSDate class]] ? [recon objectForKey:@"createdAt"] : [NSDate distantPast]),@"date",
                                [NSNumber numberWithBool:mismatch],@"mismatch",nil]];
                        }
                    }
                }
                row=[NSMutableDictionary dictionaryWithObjectsAndKeys:hyp,@"key",claim,@"claim",
                    /* A revision that cannot be read may be the latest of any hypothesis (its file name does not say which), so no
                     * maturity is shown as current while one is unreadable (Sol r3 D1); the claims are still listed. */
                    ([ambiguous objectForKey:hyp]!=nil || [hrevUnreadable count]>0U ? @"Not available" : PCIVLabel(PCIVMaturityTable(),[rev objectForKey:@"maturity"])),@"maturity",
                    PCIVString([rev objectForKey:@"reason"]),@"reason",
                    PCIVStrings([rev objectForKey:@"predictions"]),@"predictions",PCIVStrings([rev objectForKey:@"falsifiers"]),@"falsifiers",
                    PCIVStrings([rev objectForKey:@"openQuestions"]),@"openQuestions",evidence,@"evidence",assessments,@"assessments",nil];
                if ([[rev objectForKey:@"createdAt"] isKindOfClass:[NSDate class]]) [row setObject:[rev objectForKey:@"createdAt"] forKey:@"date"];
                if ([hrevUnreadable count]>0U) [row setObject:[NSNumber numberWithBool:YES] forKey:@"latestUnknown"];   /* Sol r4: the date is the shown revision's */
                [hypothesisRows addObject:row];
                [hypPool drain];
            }
        }
    }

    /* Findings: recorded claims, excluding the items that mirror structured hypotheses. */
    {
        NSMutableDictionary *claimByKey=[NSMutableDictionary dictionary];
        NSMutableDictionary *referencedBy=[NSMutableDictionary dictionary];
        e=[items objectEnumerator];
        while ((record=[e nextObject])!=nil) {
            NSString *key=PCIVString([record objectForKey:@"stateItemIdentifier"]);
            if ([key length]>0U) [claimByKey setObject:PCIVString([record objectForKey:@"claim"]) forKey:key];
        }
        e=[items objectEnumerator];
        while ((record=[e nextObject])!=nil) {
            NSString *key=PCIVString([record objectForKey:@"stateItemIdentifier"]);
            NSEnumerator *de=[PCIVStrings([record objectForKey:@"dependencyStateItemIdentifiers"]) objectEnumerator]; NSString *dep;
            if ([key length]==0U || [[PCIVString([record objectForKey:@"category"]) uppercaseString] isEqual:@"ACTIVE_HYPOTHESIS"]) continue;
            while ((dep=[de nextObject])!=nil) {
                NSMutableArray *list=[referencedBy objectForKey:dep]; if (list==nil) { list=[NSMutableArray array]; [referencedBy setObject:list forKey:dep]; }
                [list addObject:PCIVString([record objectForKey:@"claim"])];
            }
        }
        e=[items objectEnumerator];
        while ((record=[e nextObject])!=nil) {
            NSString *key=PCIVString([record objectForKey:@"stateItemIdentifier"]);
            NSDictionary *current=[currentState objectForKey:key];
            NSString *status;
            NSArray *refs, *warnings;
            NSMutableArray *warningText=[NSMutableArray array];
            NSEnumerator *we, *re; id w; NSString *ref;
            NSMutableDictionary *row;
            if ([key length]==0U || [[PCIVString([record objectForKey:@"category"]) uppercaseString] isEqual:@"ACTIVE_HYPOTHESIS"]) continue;
            if (!currentStateRead) status=@"Not available right now";
            else if (![current isKindOfClass:[NSDictionary class]]) status=@"Not available";
            else status=PCIVLabel(PCIVStatusTable(),[current objectForKey:@"status"]);
            refs=([current isKindOfClass:[NSDictionary class]] ? PCIVStrings([current objectForKey:@"evidenceReferences"]) : [NSArray array]);
            warnings=([current isKindOfClass:[NSDictionary class]] ? PCIVStrings([current objectForKey:@"derivedWarnings"]) : [NSArray array]);
            we=[warnings objectEnumerator];
            while ((w=[we nextObject])!=nil) [warningText addObject:PCIVWarningText(w)];
            re=[refs objectEnumerator];
            while ((ref=[re nextObject])!=nil) {
                NSMutableDictionary *c=[citedBy objectForKey:ref]; if (c==nil) { c=[NSMutableDictionary dictionary]; [citedBy setObject:c forKey:ref]; }
                [c setObject:[@"Claim: " stringByAppendingString:PCIVString([record objectForKey:@"claim"])] forKey:key];
            }
            row=[NSMutableDictionary dictionaryWithObjectsAndKeys:key,@"key",PCIVString([record objectForKey:@"claim"]),@"claim",status,@"status",
                PCIVPlain([record objectForKey:@"category"]),@"kind",refs,@"evidence",warningText,@"warnings",
                ([referencedBy objectForKey:key]!=nil ? [referencedBy objectForKey:key] : [NSArray array]),@"referencedBy",nil];
            if ([[record objectForKey:@"createdAt"] isKindOfClass:[NSDate class]]) [row setObject:[record objectForKey:@"createdAt"] forKey:@"date"];
            [findingRows addObject:row];
        }
    }

    /* Cited by: one entry per citing record, never once per historical revision. */
    e=[evidenceRows objectEnumerator];
    {
        NSMutableDictionary *row;
        while ((row=(NSMutableDictionary *)[e nextObject])!=nil) {
            NSDictionary *c=[citedBy objectForKey:[row objectForKey:@"key"]];
            [row setObject:(c!=nil ? [[c allValues] sortedArrayUsingSelector:@selector(compare:)] : [NSArray array]) forKey:@"citedBy"];
        }
    }

    /* Newest first: a display order only. */
    {
        NSArray *byDate=[NSArray arrayWithObject:[[[NSSortDescriptor alloc] initWithKey:@"date" ascending:NO] autorelease]];
        [hypothesisRows sortUsingDescriptors:byDate]; [findingRows sortUsingDescriptors:byDate]; [evidenceRows sortUsingDescriptors:byDate];
    }
    [snapshot setObject:evidenceByKey forKey:@"evidenceByKey"];
    [snapshot setObject:hypothesisRows forKey:@"hypotheses"];
    [snapshot setObject:findingRows forKey:@"findings"];
    [snapshot setObject:evidenceRows forKey:@"evidence"];
    [snapshot setObject:[NSNumber numberWithInt:(hrevState==PCIV_FAILED || interpState==PCIV_FAILED || reconState==PCIV_FAILED ? PCIV_FAILED : hrevState)] forKey:@"hypothesesState"];
    [snapshot setObject:[NSNumber numberWithInt:(itemState==PCIV_FAILED ? PCIV_FAILED : itemState)] forKey:@"findingsState"];
    [snapshot setObject:[NSNumber numberWithInt:(evState==PCIV_FAILED ? PCIV_FAILED : evState)] forKey:@"evidenceState"];
    [snapshot setObject:[NSNumber numberWithUnsignedInteger:[hrevUnreadable count]+[interpUnreadable count]+[reconUnreadable count]] forKey:@"hypothesesUnreadable"];
    [snapshot setObject:[NSNumber numberWithUnsignedInteger:[itemUnreadable count]] forKey:@"findingsUnreadable"];
    [snapshot setObject:[NSNumber numberWithUnsignedInteger:[evUnreadable count]] forKey:@"evidenceUnreadable"];
    [snapshot setObject:[NSNumber numberWithBool:currentStateRead] forKey:@"statusRead"];
    [snapshot setObject:[NSNumber numberWithBool:currentEvidenceRead] forKey:@"validityRead"];
    [snapshot setObject:[notebook objectForKey:@"state"] forKey:@"notebookState"];
    if ([notebook objectForKey:@"hypotheses"]!=nil) [snapshot setObject:[notebook objectForKey:@"hypotheses"] forKey:@"notebookHypotheses"];
    if ([notebook objectForKey:@"questions"]!=nil) [snapshot setObject:[notebook objectForKey:@"questions"] forKey:@"questions"];
    if ([notebook objectForKey:@"focus"]!=nil) [snapshot setObject:[notebook objectForKey:@"focus"] forKey:@"focus"];
    {   NSDictionary *conclusion=PCInvestigationReadConclusion(investigationPath);   /* 16 Dec (owner): the Conclusion pane */
        if (conclusion!=nil) [snapshot setObject:conclusion forKey:@"conclusion"];
    }
    return snapshot;
}

NSDictionary *PCInvestigationLocate(NSString *workspaceRoot, NSString *lineageIdentifier)
{
    NSString *historyRoot;
    NSArray *choices;
    NSDictionary *choice=nil;
    NSEnumerator *e; NSDictionary *candidate;
    NSString *lineage, *identifier, *path;
    char buf[2048];
    NSString *notebook=nil;
    if ([workspaceRoot length]==0U) return nil;
    historyRoot=[PCWorkspaceIdentity historyRootForWorkspaceRoot:workspaceRoot error:NULL];   /* read-only lookup */
    if ([historyRoot length]==0U) return nil;
    choices=[PCBinaryLabManager retainedInvestigationChoicesForWorkspaceRoot:workspaceRoot error:NULL];   /* read-only, newest first */
    e=[choices objectEnumerator];
    while ((candidate=[e nextObject])!=nil)
        if ([lineageIdentifier length]>0U && [[candidate objectForKey:@"lineageIdentifier"] isEqual:lineageIdentifier]) { choice=candidate; break; }
    if (choice==nil) {
        /* No task selected: nothing to show.  A task without a Binary Lab investigation yet may still have a notebook. */
        if ([lineageIdentifier length]==0U) return nil;
        if (pc_ln_lineage_subpath([historyRoot fileSystemRepresentation],[lineageIdentifier UTF8String],"conductor",buf,sizeof(buf))==PC_LN_OK)
            notebook=[[NSString stringWithUTF8String:buf] stringByAppendingPathComponent:@"notebook"];
        return [NSDictionary dictionaryWithObjectsAndKeys:(notebook?notebook:@""),@"notebookPath",
            [@"lineage:" stringByAppendingString:lineageIdentifier],@"identity",nil];
    }
    lineage=[choice objectForKey:@"lineageIdentifier"];
    identifier=[choice objectForKey:@"investigationIdentifier"];
    path=[[[[[[historyRoot stringByAppendingPathComponent:@"Stage16"] stringByAppendingPathComponent:@"Lineages"]
        stringByAppendingPathComponent:lineage] stringByAppendingPathComponent:@"BinaryLab"]
        stringByAppendingPathComponent:@"Investigations"] stringByAppendingPathComponent:identifier];
    if (pc_ln_lineage_subpath([historyRoot fileSystemRepresentation],[lineage UTF8String],"conductor",buf,sizeof(buf))==PC_LN_OK)
        notebook=[[NSString stringWithUTF8String:buf] stringByAppendingPathComponent:@"notebook"];
    return [NSDictionary dictionaryWithObjectsAndKeys:path,@"investigationPath",(notebook?notebook:@""),@"notebookPath",
        ([[choice objectForKey:@"title"] isKindOfClass:[NSString class]] ? [choice objectForKey:@"title"] : @""),@"title",
        path,@"identity",nil];
}

/* ------------------------------------------------------------------ shared drawing helpers ---------------------- */

static NSDictionary *PCIVAttrs(NSFont *font, NSColor *color)
{
    NSMutableParagraphStyle *para=[[[NSParagraphStyle defaultParagraphStyle] mutableCopy] autorelease];
    [para setParagraphSpacing:2.0];
    [para setTabStops:[NSArray arrayWithObject:[[[NSTextTab alloc] initWithType:NSLeftTabStopType location:132.0] autorelease]]];
    [para setHeadIndent:0.0];
    return [NSDictionary dictionaryWithObjectsAndKeys:font,NSFontAttributeName,(color?color:[NSColor blackColor]),NSForegroundColorAttributeName,para,NSParagraphStyleAttributeName,nil];
}

static void PCIVAppend(NSMutableAttributedString *text, NSString *string, NSDictionary *attrs)
{
    if ([string length]==0U) return;
    [text appendAttributedString:[[[NSAttributedString alloc] initWithString:string attributes:attrs] autorelease]];
}

static void PCIVAppendLink(NSMutableAttributedString *text, NSString *string, NSString *link, NSDictionary *attrs)
{
    NSMutableDictionary *a=[NSMutableDictionary dictionaryWithDictionary:attrs];
    if ([string length]==0U) return;
    [a setObject:link forKey:NSLinkAttributeName];
    [a setObject:[NSColor colorWithCalibratedRed:0.10 green:0.33 blue:0.72 alpha:1.0] forKey:NSForegroundColorAttributeName];
    [text appendAttributedString:[[[NSAttributedString alloc] initWithString:string attributes:a] autorelease]];
}

static NSString *PCIVBounded(NSString *s, NSUInteger limit)
{
    if ([s length]<=limit) return s;
    return [[s substringToIndex:limit] stringByAppendingString:@"…"];
}

static NSString *PCIVCounts(NSArray *rows, NSString *field)
{
    NSMutableDictionary *counts=[NSMutableDictionary dictionary];
    NSMutableArray *order=[NSMutableArray array], *parts=[NSMutableArray array];
    NSEnumerator *e=[rows objectEnumerator]; NSDictionary *row; NSString *value;
    while ((row=[e nextObject])!=nil) {
        value=PCIVString([row objectForKey:field]);
        if ([value length]==0U) continue;
        if ([counts objectForKey:value]==nil) { [order addObject:value]; [counts setObject:[NSNumber numberWithUnsignedInt:0U] forKey:value]; }
        [counts setObject:[NSNumber numberWithUnsignedInt:[[counts objectForKey:value] unsignedIntValue]+1U] forKey:value];
    }
    e=[order objectEnumerator];
    while ((value=[e nextObject])!=nil) [parts addObject:[NSString stringWithFormat:@"%u %@",[[counts objectForKey:value] unsignedIntValue],value]];
    return [parts componentsJoinedByString:@" · "];
}

static NSTextField *PCIVHeaderField(NSRect frame)
{
    NSTextField *field=[[NSTextField alloc] initWithFrame:NSMakeRect(8,NSHeight(frame)-22,MAX(40.0,NSWidth(frame)-16.0),18)];
    [field setEditable:NO]; [field setSelectable:NO]; [field setBordered:NO]; [field setDrawsBackground:NO];
    [field setFont:[NSFont systemFontOfSize:[NSFont smallSystemFontSize]]];
    [[field cell] setLineBreakMode:NSLineBreakByTruncatingTail];
    [field setAutoresizingMask:NSViewWidthSizable|NSViewMinYMargin];
    return field;
}

static BOOL PCIVSame(id a, id b) { return (a==b || [a isEqual:b]); }

static NSTextView *PCIVTextView(NSScrollView *scroll)
{
    NSTextView *view=[[NSTextView alloc] initWithFrame:[[scroll contentView] bounds]];
    [view setEditable:NO]; [view setSelectable:YES]; [view setRichText:YES];
    [view setTextContainerInset:NSMakeSize(8.0,8.0)];
    [view setAutoresizingMask:NSViewWidthSizable];
    [view setLinkTextAttributes:[NSDictionary dictionaryWithObjectsAndKeys:[NSCursor pointingHandCursor],NSCursorAttributeName,nil]];
    [scroll setDocumentView:view];
    return view;
}

/* " · 1 record could not be read" for a box with records that could not be read, else "" (16 Dec, owner). */
static NSString *PCIVUnreadableNote(NSDictionary *snapshot, NSString *stateKey)
{
    NSString *countKey=[[stateKey substringToIndex:[stateKey length]-5U] stringByAppendingString:@"Unreadable"];   /* xState -> xUnreadable */
    unsigned long n=[[snapshot objectForKey:countKey] unsignedLongValue];
    if (n==0UL) return @"";
    return [NSString stringWithFormat:@" · %lu record%@ could not be read",n,(n==1UL?@"":@"s")];
}

static NSString *PCIVStoreNote(NSDictionary *snapshot, NSString *stateKey)
{
    int state=[[snapshot objectForKey:stateKey] intValue];
    NSString *unreadable=PCIVUnreadableNote(snapshot,stateKey);
    if (snapshot==nil) return @"Not read yet.";
    if (state==PCIV_FAILED) return @"Not available right now.";
    if ([unreadable length]>0U) return [[unreadable substringFromIndex:3U] stringByAppendingString:@"."];   /* "1 record could not be read." */
    return @"None recorded.";
}

/* ------------------------------------------------------------------ Overview ------------------------------------- */

/* A flipped plain view: the Overview's board and box contents are laid out top-down. */
@interface PCIVFlippedView : NSView
@end
@implementation PCIVFlippedView
- (BOOL)isFlipped { return YES; }
@end

/* A Leopard group box drawn here: a small bold title, then a softly filled, rounded, bordered panel.  Content is laid
 * out top-down in the box's own (flipped) coordinates, from PCIV_BOX_TOP down. */
#define PCIV_BOX_TOP 26.0
@interface PCIVGroupBox : PCIVFlippedView
{
    NSString *_title;
}
- (void)setTitle:(NSString *)title;
@end
@implementation PCIVGroupBox
- (void)dealloc { [_title release]; [super dealloc]; }
- (void)setTitle:(NSString *)title { [_title release]; _title=[title copy]; [self setNeedsDisplay:YES]; }
- (void)drawRect:(NSRect)dirty
{
    NSRect panel=NSMakeRect(0.5,18.5,NSWidth([self bounds])-1.0,NSHeight([self bounds])-19.0);
    NSBezierPath *path=[NSBezierPath bezierPathWithRoundedRect:panel xRadius:4.0 yRadius:4.0];
    (void)dirty;
    [[NSColor colorWithCalibratedWhite:0.0 alpha:0.045] set]; [path fill];
    [[NSColor colorWithCalibratedWhite:0.0 alpha:0.20] set]; [path setLineWidth:1.0]; [path stroke];
    [_title drawAtPoint:NSMakePoint(4.0,1.0) withAttributes:[NSDictionary dictionaryWithObjectsAndKeys:
        [NSFont boldSystemFontOfSize:[NSFont smallSystemFontSize]],NSFontAttributeName,[NSColor colorWithCalibratedWhite:0.15 alpha:1.0],NSForegroundColorAttributeName,nil]];
}
@end

@interface PCInvestigationOverviewPane (Private)
- (void)render;
- (void)boardResized:(NSNotification *)note;
- (void)openPane:(id)sender;
- (CGFloat)addText:(NSString *)string font:(NSFont *)font colour:(NSColor *)colour at:(NSPoint)at width:(CGFloat)w into:(NSView *)view;
- (void)addItem:(NSString *)string link:(NSString *)link at:(NSPoint)at width:(CGFloat)w into:(NSView *)view;
- (NSButton *)addButton:(NSString *)title link:(NSString *)link into:(NSView *)view;
- (NSView *)boxTitled:(NSString *)title summary:(NSString *)summary items:(NSArray *)items field:(NSString *)field
                pane:(NSString *)pane empty:(NSString *)empty width:(CGFloat)w;
- (NSView *)textBoxTitled:(NSString *)title lines:(NSArray *)lines width:(CGFloat)w;
@end

@implementation PCInvestigationOverviewPane

/* Owner, 15 Dec: the Overview is laid out like a Leopard window (titled group boxes, small push buttons), not a web
 * page.  The text view remains only for the "nothing to show" messages. */
- (id)initWithFrame:(NSRect)frame
{
    self=[super initWithFrame:frame];
    if (self) {
        NSScrollView *scroll;
        _expanded=[[NSMutableSet alloc] init];
        _headerField=PCIVHeaderField(frame); [self addSubview:_headerField];
        scroll=[[[NSScrollView alloc] initWithFrame:NSMakeRect(0,0,NSWidth(frame),MAX((CGFloat)1.0,NSHeight(frame)-26.0))] autorelease];
        [scroll setHasVerticalScroller:YES]; [scroll setHasHorizontalScroller:NO]; [scroll setAutohidesScrollers:YES];
        [scroll setBorderType:NSBezelBorder]; [scroll setAutoresizingMask:NSViewWidthSizable|NSViewHeightSizable];
        _textView=PCIVTextView(scroll); [_textView setDelegate:(id)self];
        [self addSubview:scroll];
        _boardScroll=[[NSScrollView alloc] initWithFrame:[scroll frame]];
        [_boardScroll setHasVerticalScroller:YES]; [_boardScroll setHasHorizontalScroller:NO]; [_boardScroll setAutohidesScrollers:YES];
        [_boardScroll setBorderType:NSBezelBorder]; [_boardScroll setAutoresizingMask:NSViewWidthSizable|NSViewHeightSizable];
        [_boardScroll setDrawsBackground:YES]; [_boardScroll setBackgroundColor:[NSColor colorWithCalibratedWhite:0.91 alpha:1.0]];
        _board=[[PCIVFlippedView alloc] initWithFrame:NSMakeRect(0,0,NSWidth([[_boardScroll contentView] bounds]),10)];
        [_board setAutoresizingMask:NSViewWidthSizable];
        [_boardScroll setDocumentView:_board]; [_boardScroll setHidden:YES];
        [[_boardScroll contentView] setPostsFrameChangedNotifications:YES];
        [[NSNotificationCenter defaultCenter] addObserver:self selector:@selector(boardResized:) name:NSViewFrameDidChangeNotification object:[_boardScroll contentView]];
        [self addSubview:_boardScroll];
        [self render];
    }
    return self;
}

- (void)dealloc
{
    [[NSNotificationCenter defaultCenter] removeObserver:self];
    [_headerField release]; [_textView release]; [_snapshot release]; [_state release];
    [_waiting release]; [_status release]; [_expanded release]; [_boardScroll release]; [_board release];
    [super dealloc];
}

- (void)setDelegate:(id)delegate { _delegate=delegate; }

- (void)setSnapshot:(NSDictionary *)snapshot state:(NSString *)state waiting:(NSString *)waiting status:(NSString *)status
{
    if (snapshot!=_snapshot) { [_snapshot release]; _snapshot=[snapshot retain]; }
    [_state release]; _state=[state copy];
    [_waiting release]; _waiting=[waiting copy];
    [_status release]; _status=[status copy];
    [self render];
}

- (void)boardResized:(NSNotification *)note
{
    (void)note;
    if (_snapshot!=nil && fabs(NSWidth([[_boardScroll contentView] bounds])-_boardWidth)>=1.0) [self render];
}

- (BOOL)textView:(NSTextView *)textView clickedOnLink:(id)link atIndex:(NSUInteger)charIndex
{
    (void)textView; (void)link; (void)charIndex;
    return NO;
}

/* Show All, and the items in each box: open that pane (and that item). */
- (void)openPane:(id)sender
{
    id link=[[sender cell] representedObject];
    if (![link isKindOfClass:[NSString class]]) return;
    if ([link hasPrefix:@"more:"]) {
        NSString *what=[link substringFromIndex:5U];
        if ([_expanded containsObject:what]) [_expanded removeObject:what]; else [_expanded addObject:what];
        [self render]; return;
    }
    if ([_delegate respondsToSelector:@selector(investigationPaneOpenLink:)]) [_delegate investigationPaneOpenLink:link];
}

/* A wrapping label at (x,y) in the flipped board, width w; returns its height. */
- (CGFloat)addText:(NSString *)string font:(NSFont *)font colour:(NSColor *)colour at:(NSPoint)at width:(CGFloat)w into:(NSView *)view
{
    NSTextField *field=[[[NSTextField alloc] initWithFrame:NSMakeRect(at.x,at.y,w,16)] autorelease];
    NSSize size;
    [field setEditable:NO]; [field setSelectable:YES]; [field setBordered:NO]; [field setDrawsBackground:NO];
    [field setFont:font]; [field setTextColor:(colour ?: [NSColor controlTextColor])]; [[field cell] setWraps:YES];
    [field setStringValue:(string ?: @"")];
    size=[[field cell] cellSizeForBounds:NSMakeRect(0,0,w,10000.0)];
    [field setFrame:NSMakeRect(at.x,at.y,w,ceil(size.height))];
    [view addSubview:field];
    return ceil(size.height);
}

/* One line that opens an item: plain text that behaves like a button (no web-style link colour). */
- (void)addItem:(NSString *)string link:(NSString *)link at:(NSPoint)at width:(CGFloat)w into:(NSView *)view
{
    NSButton *item=[[[NSButton alloc] initWithFrame:NSMakeRect(at.x,at.y,w,16)] autorelease];
    [item setButtonType:NSMomentaryChangeButton]; [item setBordered:NO]; [item setAlignment:NSLeftTextAlignment];
    [item setFont:[NSFont systemFontOfSize:[NSFont smallSystemFontSize]]]; [[item cell] setLineBreakMode:NSLineBreakByTruncatingTail];
    [item setTitle:[@"• " stringByAppendingString:(string ?: @"")]]; [item setToolTip:string];
    if (link==nil) {   /* nothing to open: plain text */
        NSTextField *field=[[[NSTextField alloc] initWithFrame:NSMakeRect(at.x+2.0,at.y,w-2.0,16)] autorelease];
        [field setEditable:NO]; [field setSelectable:YES]; [field setBordered:NO]; [field setDrawsBackground:NO];
        [field setFont:[item font]]; [[field cell] setLineBreakMode:NSLineBreakByTruncatingTail]; [field setStringValue:[item title]]; [field setToolTip:string];
        [view addSubview:field]; return;
    }
    [[item cell] setRepresentedObject:link]; [item setTarget:self]; [item setAction:@selector(openPane:)];
    [view addSubview:item];
}

- (NSButton *)addButton:(NSString *)title link:(NSString *)link into:(NSView *)view
{
    NSButton *button=[[[NSButton alloc] initWithFrame:NSMakeRect(0,0,80,22)] autorelease];
    [button setBezelStyle:NSRoundedBezelStyle]; [[button cell] setControlSize:NSSmallControlSize];
    [button setFont:[NSFont systemFontOfSize:[NSFont smallSystemFontSize]]]; [button setTitle:title]; [button sizeToFit];
    [[button cell] setRepresentedObject:link]; [button setTarget:self]; [button setAction:@selector(openPane:)];
    [view addSubview:button];
    return button;
}

/* The newest rows first: by recorded date where there is one, otherwise the most recently recorded. */
static NSArray *PCIVLatest(NSArray *rows, NSUInteger limit)
{
    NSMutableArray *dated=[NSMutableArray array], *plain=[NSMutableArray array], *out=[NSMutableArray array];
    NSEnumerator *e=[rows reverseObjectEnumerator]; NSDictionary *row;
    while ((row=[e nextObject])!=nil) { if ([[row objectForKey:@"date"] isKindOfClass:[NSDate class]]) [dated addObject:row]; else [plain addObject:row]; }
    [dated sortUsingDescriptors:[NSArray arrayWithObject:[[[NSSortDescriptor alloc] initWithKey:@"date" ascending:NO] autorelease]]];
    [out addObjectsFromArray:dated]; [out addObjectsFromArray:plain];
    return ([out count]>limit ? [out subarrayWithRange:NSMakeRange(0,limit)] : out);
}

/* One titled box: a summary line, up to three items, and Show All.  Returns the box (its height already set). */
- (NSView *)boxTitled:(NSString *)title summary:(NSString *)summary items:(NSArray *)items field:(NSString *)field
                pane:(NSString *)pane empty:(NSString *)empty width:(CGFloat)w
{
    PCIVGroupBox *box=[[[PCIVGroupBox alloc] initWithFrame:NSMakeRect(0,0,w,100)] autorelease];
    CGFloat y=PCIV_BOX_TOP, inner=w-20.0; NSUInteger i, shown=MIN((NSUInteger)3U,[items count]);
    BOOL open=[_expanded containsObject:pane];
    if (open) shown=[items count];
    [box setTitle:title];
    y+=[self addText:summary font:[NSFont systemFontOfSize:[NSFont smallSystemFontSize]] colour:[NSColor colorWithCalibratedWhite:0.30 alpha:1.0] at:NSMakePoint(10,y) width:inner into:box]+4.0;
    if ([items count]==0U && empty!=nil) y+=[self addText:empty font:[NSFont systemFontOfSize:[NSFont smallSystemFontSize]] colour:[NSColor colorWithCalibratedWhite:0.45 alpha:1.0] at:NSMakePoint(10,y) width:inner into:box]+2.0;
    for (i=0; i<shown; i++) {
        id item=[items objectAtIndex:i]; NSString *text, *link=nil;
        if ([item isKindOfClass:[NSDictionary class]]) {
            text=PCIVString([item objectForKey:field]);
            if ([PCIVString([item objectForKey:@"key"]) length]>0U && [pane length]>0U && ![pane isEqual:@"questions"]) link=[NSString stringWithFormat:@"%@/%@",pane,[item objectForKey:@"key"]];
        } else text=PCIVString(item);
        [self addItem:text link:link at:NSMakePoint(8,y) width:inner into:box]; y+=17.0;
    }
    {   NSButton *button=nil;
        if ([pane isEqual:@"questions"]) { if ([items count]>3U) button=[self addButton:(open ? @"Show Less" : [NSString stringWithFormat:@"Show All %lu",(unsigned long)[items count]]) link:@"more:questions" into:box]; }
        else if ([pane length]>0U) button=[self addButton:@"Show All" link:pane into:box];
        if (button!=nil) { y+=2.0; [button setFrameOrigin:NSMakePoint(w-8.0-NSWidth([button frame]),y)]; [button setAutoresizingMask:NSViewMinXMargin]; y+=NSHeight([button frame]); }
    }
    [box setFrameSize:NSMakeSize(w,y+8.0)];
    return box;
}

- (NSView *)textBoxTitled:(NSString *)title lines:(NSArray *)lines width:(CGFloat)w
{
    PCIVGroupBox *box=[[[PCIVGroupBox alloc] initWithFrame:NSMakeRect(0,0,w,60)] autorelease];
    CGFloat y=PCIV_BOX_TOP; NSEnumerator *e=[lines objectEnumerator]; NSString *line;
    [box setTitle:title];
    while ((line=[e nextObject])!=nil) y+=[self addText:line font:[NSFont systemFontOfSize:[NSFont smallSystemFontSize]] colour:nil at:NSMakePoint(10,y) width:w-20.0 into:box]+4.0;
    [box setFrameSize:NSMakeSize(w,y+6.0)];
    return box;
}

- (void)render
{
    NSDictionary *plain=PCIVAttrs([NSFont systemFontOfSize:[NSFont systemFontSize]],nil);
    NSFont *small=[NSFont systemFontOfSize:[NSFont smallSystemFontSize]];
    NSColor *grey=[NSColor colorWithCalibratedWhite:0.35 alpha:1.0];
    NSString *header;
    NSArray *hyps=[_snapshot objectForKey:@"hypotheses"], *findings=[_snapshot objectForKey:@"findings"], *evidence=[_snapshot objectForKey:@"evidence"];
    NSArray *notes=[_snapshot objectForKey:@"notebookHypotheses"], *questions=[_snapshot objectForKey:@"questions"];
    NSDictionary *focus=[_snapshot objectForKey:@"focus"];
    NSMutableArray *cautions=[NSMutableArray array], *boxes=[NSMutableArray array];
    NSEnumerator *e; NSDictionary *row; NSString *summary;
    NSView *board=_board; NSPoint origin=[[_boardScroll contentView] bounds].origin;
    CGFloat W, margin=12.0, gap=10.0, y, colW; NSUInteger invalid=0U, i;

    header=([_state length]>0U ? _state : @"Investigation overview");
    if ([_status length]>0U && _snapshot!=nil) header=[header stringByAppendingFormat:@" · %@",_status];   /* with nothing read, the status is the body */
    [_headerField setStringValue:header];

    if (_snapshot==nil) {
        NSMutableAttributedString *text=[[[NSMutableAttributedString alloc] init] autorelease];
        PCIVAppend(text,([_status length]>0U ? _status : @"No investigation open."),plain);
        [[_textView textStorage] setAttributedString:text];
        [[_textView enclosingScrollView] setHidden:NO]; [_boardScroll setHidden:YES];
        return;
    }
    [[_textView textStorage] setAttributedString:[[[NSAttributedString alloc] initWithString:@""] autorelease]];
    [[_textView enclosingScrollView] setHidden:YES]; [_boardScroll setHidden:NO];
    [[[[board subviews] copy] autorelease] makeObjectsPerformSelector:@selector(removeFromSuperview)];
    W=NSWidth([[_boardScroll contentView] bounds]); _boardWidth=W;
    y=margin;

    if ([_waiting length]>0U) {
        y+=[self addText:([_waiting hasPrefix:@"Waiting for"] ? PCIVBounded(_waiting,300U) : [@"Waiting for you. " stringByAppendingString:PCIVBounded(_waiting,300U)]) font:[NSFont boldSystemFontOfSize:[NSFont smallSystemFontSize]] colour:nil at:NSMakePoint(margin+2,y) width:W-2*margin-4 into:board];
        y+=[self addText:@"The buttons are in the bar above the conversation." font:small colour:grey at:NSMakePoint(margin+2,y) width:W-2*margin-4 into:board]+8.0;
    }

    /* The four record boxes. */
    if ([[_snapshot objectForKey:@"hypothesesState"] intValue]==PCIV_FAILED) summary=@"Not available right now";
    else {
        summary=[NSString stringWithFormat:@"%lu recorded",(unsigned long)[hyps count]];
        if ([hyps count]>0U) summary=[summary stringByAppendingFormat:@" · %@",PCIVCounts(hyps,@"maturity")];
        if ([notes count]>0U) summary=[summary stringByAppendingFormat:@" · %lu working note%@ in the notebook",(unsigned long)[notes count],([notes count]==1U?@"":@"s")];
        summary=[summary stringByAppendingString:PCIVUnreadableNote(_snapshot,@"hypothesesState")];
    }
    colW=(W>=560.0 ? floor((W-2*margin-gap)/2.0) : W-2*margin);
    [boxes addObject:[self boxTitled:@"Hypotheses" summary:summary items:PCIVLatest(hyps,3U) field:@"claim" pane:@"hypotheses" empty:nil width:colW]];
    if ([[_snapshot objectForKey:@"findingsState"] intValue]==PCIV_FAILED) summary=@"Not available right now";
    else {
        summary=[NSString stringWithFormat:@"%lu recorded claim%@",(unsigned long)[findings count],([findings count]==1U?@"":@"s")];
        if ([findings count]>0U) summary=[summary stringByAppendingFormat:@" · %@",PCIVCounts(findings,@"status")];
        summary=[summary stringByAppendingString:PCIVUnreadableNote(_snapshot,@"findingsState")];
    }
    [boxes addObject:[self boxTitled:@"Findings" summary:summary items:PCIVLatest(findings,3U) field:@"claim" pane:@"findings" empty:nil width:colW]];
    if ([[_snapshot objectForKey:@"evidenceState"] intValue]==PCIV_FAILED) summary=@"Not available right now";
    else {
        e=[evidence objectEnumerator];
        while ((row=[e nextObject])!=nil) if ([[row objectForKey:@"validity"] isEqual:@"Invalidated"]) {
            invalid++;
            [cautions addObject:[NSString stringWithFormat:@"Invalidated: %@%@",PCIVBounded([row objectForKey:@"summary"],120U),
                ([PCIVString([row objectForKey:@"validityReason"]) length]>0U ? [@" — " stringByAppendingString:PCIVBounded([row objectForKey:@"validityReason"],160U)] : @"")]];
        }
        summary=[NSString stringWithFormat:@"%lu recorded",(unsigned long)[evidence count]];
        if (![[_snapshot objectForKey:@"validityRead"] boolValue] && [evidence count]>0U) summary=[summary stringByAppendingString:@" · recorded validity not available right now"];
        else if (invalid>0U) summary=[summary stringByAppendingFormat:@" · %lu invalidated",(unsigned long)invalid];
        summary=[summary stringByAppendingString:PCIVUnreadableNote(_snapshot,@"evidenceState")];
    }
    [boxes addObject:[self boxTitled:@"Evidence" summary:summary items:PCIVLatest(evidence,3U) field:@"summary" pane:@"evidence" empty:nil width:colW]];
    {   /* 17 Dec (owner): the open questions recorded with each current hypothesis (the ledger) as well as the notebook's, so the box
         * shows the investigation's position even when the model keeps no notebook */
        NSMutableArray *open=[NSMutableArray arrayWithArray:(questions ?: [NSArray array])];
        NSUInteger withHypotheses=0U; BOOL notebookFailed=([[_snapshot objectForKey:@"notebookState"] intValue]==PCIV_FAILED);
        e=[hyps objectEnumerator];
        while ((row=[e nextObject])!=nil) {
            NSEnumerator *qe=[[row objectForKey:@"openQuestions"] objectEnumerator]; NSString *q;
            while ((q=[qe nextObject])!=nil) if ([q isKindOfClass:[NSString class]] && [q length]>0U && ![open containsObject:q]) { [open addObject:q]; withHypotheses++; }
        }
        if (notebookFailed) summary=(withHypotheses>0U ? [NSString stringWithFormat:@"%lu recorded with hypotheses · the notebook is not available right now",(unsigned long)withHypotheses] : @"Not available right now");
        else if (withHypotheses==0U) summary=[NSString stringWithFormat:@"%lu in the notebook",(unsigned long)[questions count]];
        else summary=[NSString stringWithFormat:@"%lu open · %lu recorded with hypotheses, %lu in the notebook",(unsigned long)[open count],(unsigned long)withHypotheses,(unsigned long)[questions count]];
        [boxes addObject:[self boxTitled:@"Open questions" summary:summary items:open field:nil pane:@"questions" empty:nil width:colW]];
    }
    for (i=0; i<[boxes count]; i++) {
        NSView *box=[boxes objectAtIndex:i];
        BOOL two=(colW<W-2*margin);
        if (two && i%2U==1U) continue;
        if (two && i+1U<[boxes count]) {
            NSView *right=[boxes objectAtIndex:i+1U]; CGFloat h=MAX(NSHeight([box frame]),NSHeight([right frame]));
            [box setFrame:NSMakeRect(margin,y,colW,h)]; [right setFrame:NSMakeRect(margin+colW+gap,y,colW,h)];
            [board addSubview:box]; [board addSubview:right]; y+=h+gap;
        } else { [box setFrameOrigin:NSMakePoint(margin,y)]; [board addSubview:box]; y+=NSHeight([box frame])+gap; }
    }

    /* Focus: the notebook's recorded discriminator, in full. */
    {   NSMutableArray *lines=[NSMutableArray array];
        if ([[_snapshot objectForKey:@"notebookState"] intValue]==PCIV_FAILED) [lines addObject:@"Not available right now."];   /* never "none" when unread */
        else if ([PCIVString([focus objectForKey:@"discriminator"]) length]==0U) [lines addObject:@"No focus recorded."];
        else {
            [lines addObject:PCIVString([focus objectForKey:@"discriminator"])];
            if ([PCIVString([focus objectForKey:@"why"]) length]>0U) [lines addObject:[@"Why it matters: " stringByAppendingString:PCIVString([focus objectForKey:@"why"])]];
            if ([PCIVString([focus objectForKey:@"falsifier"]) length]>0U) [lines addObject:[@"What would rule it out: " stringByAppendingString:PCIVString([focus objectForKey:@"falsifier"])]];
        }
        [boxes removeAllObjects];
        [boxes addObject:[self textBoxTitled:@"Focus" lines:lines width:W-2*margin]];
    }
    /* Cautions: recorded warnings and invalidations, always in view when there are any (they bear on the science). */
    e=[findings objectEnumerator];
    while ((row=[e nextObject])!=nil) {
        NSEnumerator *we=[[row objectForKey:@"warnings"] objectEnumerator]; NSString *w;
        while ((w=[we nextObject])!=nil) [cautions addObject:[NSString stringWithFormat:@"%@ — %@",PCIVBounded([row objectForKey:@"claim"],120U),w]];
    }
    if ([cautions count]>0U) {
        NSMutableArray *lines=[NSMutableArray array];   /* every caution, no Show All (Sol, 15 Dec: none may sit behind a click) */
        for (i=0; i<[cautions count]; i++) [lines addObject:[@"• " stringByAppendingString:[cautions objectAtIndex:i]]];
        [boxes addObject:[self textBoxTitled:@"Cautions" lines:lines width:W-2*margin]];
    }
    for (i=0; i<[boxes count]; i++) { NSView *box=[boxes objectAtIndex:i]; [box setFrameOrigin:NSMakePoint(margin,y)]; [board addSubview:box]; y+=NSHeight([box frame])+gap; }
    y+=[self addText:@"This shows what Pantheon has recorded. It checks nothing itself." font:small colour:grey at:NSMakePoint(margin+2,y) width:W-2*margin-4 into:board]+margin;
    [board setFrameSize:NSMakeSize(W,MAX(y,NSHeight([[_boardScroll contentView] bounds])))];
    [board scrollPoint:origin];   /* new records arrive during a run: the owner keeps their place */
}

@end

/* ------------------------------------------------------------------ Hypotheses / Findings / Evidence --------- */

@interface PCInvestigationListPane (Private)
- (void)reloadRows;
- (void)showDetail;
- (void)addColumn:(NSString *)identifier title:(NSString *)title width:(CGFloat)width;
@end

@implementation PCInvestigationListPane

- (id)initWithFrame:(NSRect)frame kind:(NSString *)kind
{
    self=[super initWithFrame:frame];
    if (self) {
        NSScrollView *tableScroll, *detailScroll;
        _kind=[kind copy];
        _rows=[[NSArray alloc] init];
        _headerField=PCIVHeaderField(frame); [self addSubview:_headerField];
        _split=[[NSSplitView alloc] initWithFrame:NSMakeRect(0,0,NSWidth(frame),MAX((CGFloat)1.0,NSHeight(frame)-26.0))];
        [_split setVertical:NO]; [_split setDividerStyle:NSSplitViewDividerStyleThin];
        [_split setAutoresizingMask:NSViewWidthSizable|NSViewHeightSizable];
        tableScroll=[[[NSScrollView alloc] initWithFrame:NSMakeRect(0,0,NSWidth(frame),120)] autorelease];
        [tableScroll setHasVerticalScroller:YES]; [tableScroll setHasHorizontalScroller:NO]; [tableScroll setAutohidesScrollers:YES];
        [tableScroll setBorderType:NSBezelBorder]; [tableScroll setAutoresizingMask:NSViewWidthSizable|NSViewHeightSizable];
        _tableView=[[NSTableView alloc] initWithFrame:[[tableScroll contentView] bounds]];
        [_tableView setRowHeight:20.0]; [_tableView setAllowsMultipleSelection:NO]; [_tableView setUsesAlternatingRowBackgroundColors:YES];
        [_tableView setColumnAutoresizingStyle:NSTableViewLastColumnOnlyAutoresizingStyle];
        if ([_kind isEqual:@"hypotheses"]) {
            [self addColumn:@"maturity" title:@"Recorded maturity" width:110.0];
            [self addColumn:@"date" title:@"Last revision" width:110.0];
            [self addColumn:@"claim" title:@"Hypothesis" width:240.0];
        } else if ([_kind isEqual:@"findings"]) {
            [self addColumn:@"status" title:@"Recorded status" width:104.0];
            [self addColumn:@"kind" title:@"Kind" width:110.0];
            [self addColumn:@"claim" title:@"Claim" width:260.0];
        } else {
            [self addColumn:@"validity" title:@"Recorded validity" width:104.0];
            [self addColumn:@"kind" title:@"Kind" width:110.0];
            [self addColumn:@"date" title:@"Recorded" width:110.0];
            [self addColumn:@"summary" title:@"Evidence" width:220.0];
        }
        [_tableView setDataSource:(id)self]; [_tableView setDelegate:(id)self];
        [tableScroll setDocumentView:_tableView];
        detailScroll=[[[NSScrollView alloc] initWithFrame:NSMakeRect(0,0,NSWidth(frame),120)] autorelease];
        [detailScroll setHasVerticalScroller:YES]; [detailScroll setHasHorizontalScroller:NO]; [detailScroll setAutohidesScrollers:YES];
        [detailScroll setBorderType:NSBezelBorder]; [detailScroll setAutoresizingMask:NSViewWidthSizable|NSViewHeightSizable];
        _detailView=PCIVTextView(detailScroll); [_detailView setDelegate:(id)self];
        [_split addSubview:tableScroll]; [_split addSubview:detailScroll];
        [_split adjustSubviews];
        [self addSubview:_split];
        [self reloadRows];
    }
    return self;
}

- (void)dealloc
{
    [_kind release]; [_headerField release]; [_split release]; [_tableView release]; [_detailView release];
    [_rows release]; [_notes release]; [_snapshot release]; [_status release]; [_selectedKey release];
    [super dealloc];
}

- (void)addColumn:(NSString *)identifier title:(NSString *)title width:(CGFloat)width
{
    NSTableColumn *column=[[[NSTableColumn alloc] initWithIdentifier:identifier] autorelease];
    [column setWidth:width]; [column setMinWidth:50.0];
    [[column headerCell] setStringValue:title];
    [[column dataCell] setLineBreakMode:NSLineBreakByTruncatingTail];
    /* 15 Dec (owner): click a column heading to sort by it.  Dates sort as dates; text ignores case. */
    [column setSortDescriptorPrototype:[[[NSSortDescriptor alloc] initWithKey:[@"sort_" stringByAppendingString:identifier] ascending:YES
        selector:([identifier isEqual:@"date"] ? @selector(compare:) : @selector(localizedCaseInsensitiveCompare:))] autorelease]];
    [_tableView addTableColumn:column];
}

- (void)setDelegate:(id)delegate { _delegate=delegate; }

- (void)viewDidMoveToWindow
{
    /* Once, when the pane first has its real size: list over detail at about 40/60.  The divider is the user's after. */
    if (!_positioned && [self window]!=nil && NSHeight([_split bounds])>100.0) {
        _positioned=YES;
        [_split setPosition:floor(NSHeight([_split bounds])*0.4) ofDividerAtIndex:0];
    }
}

- (void)setSnapshot:(NSDictionary *)snapshot status:(NSString *)status
{
    /* New records elsewhere (say, one more evidence item) leave this pane alone when its own rows, notes, store state
     * and status are unchanged: no reload, no date formatting on the main thread (Sol, 15 Dec). */
    NSString *stateKey=[_kind stringByAppendingString:@"State"];
    if (_snapshot!=nil && snapshot!=nil && (status==_status || [status isEqual:_status]) &&
        PCIVSame([_snapshot objectForKey:_kind],[snapshot objectForKey:_kind]) &&
        PCIVSame([_snapshot objectForKey:stateKey],[snapshot objectForKey:stateKey]) &&
        PCIVSame([_snapshot objectForKey:[_kind stringByAppendingString:@"Unreadable"]],[snapshot objectForKey:[_kind stringByAppendingString:@"Unreadable"]]) &&   /* Sol r3 D2 */
        (![_kind isEqual:@"hypotheses"] || PCIVSame([_snapshot objectForKey:@"notebookHypotheses"],[snapshot objectForKey:@"notebookHypotheses"]))) {
        /* The detail text also names cited evidence by its label: when only those labels changed (evidence recorded,
         * or the evidence store failing or recovering), redraw the detail alone and keep the reader's place
         * (Sol recheck, 15 Dec). */
        BOOL labels=!PCIVSame([_snapshot objectForKey:@"evidenceByKey"],[snapshot objectForKey:@"evidenceByKey"]);
        if (snapshot!=_snapshot) { [_snapshot release]; _snapshot=[snapshot retain]; }
        if (labels) {
            NSPoint origin=[[[_detailView enclosingScrollView] contentView] bounds].origin;
            [self showDetail];
            [_detailView scrollPoint:origin];
        }
        return;
    }
    if (snapshot!=_snapshot) { [_snapshot release]; _snapshot=[snapshot retain]; }
    [_status release]; _status=[status copy];
    [self reloadRows];
}


- (void)reloadRows
{
    NSArray *rows=[_snapshot objectForKey:_kind];
    NSMutableArray *display=[NSMutableArray array];
    NSString *header=nil;
    NSEnumerator *e; NSDictionary *row;
    NSUInteger count;
    NSString *keyBefore=[[_selectedKey copy] autorelease];
    NSPoint detailOrigin=[[[_detailView enclosingScrollView] contentView] bounds].origin;
    NSArray *sorting=[_tableView sortDescriptors];
    e=[rows objectEnumerator];
    while ((row=[e nextObject])!=nil) {
        NSMutableDictionary *d=[NSMutableDictionary dictionaryWithDictionary:row];
        NSEnumerator *ce=[[_tableView tableColumns] objectEnumerator]; NSTableColumn *column;
        BOOL dated=[[row objectForKey:@"date"] isKindOfClass:[NSDate class]];
        [d setObject:(dated ? PCRegionalDateTime([row objectForKey:@"date"]) : @"") forKey:@"dateText"];
        while ((column=[ce nextObject])!=nil) {
            NSString *identifier=[column identifier];
            if ([identifier isEqual:@"date"]) [d setObject:(dated ? [row objectForKey:@"date"] : [NSDate distantPast]) forKey:@"sort_date"];
            else [d setObject:PCIVString([row objectForKey:identifier]) forKey:[@"sort_" stringByAppendingString:identifier]];
        }
        [d setObject:[NSNumber numberWithUnsignedInteger:[display count]] forKey:@"sort_order"];
        [display addObject:d];
    }
    if ([sorting count]>0U)   /* the recorded order breaks ties; notebook notes below stay after the records */
        [display sortUsingDescriptors:[sorting arrayByAddingObject:[[[NSSortDescriptor alloc] initWithKey:@"sort_order" ascending:YES] autorelease]]];
    count=[display count];
    [_notes release]; _notes=nil;
    if ([_kind isEqual:@"hypotheses"]) {
        _notes=[[_snapshot objectForKey:@"notebookHypotheses"] retain];
        e=[_notes objectEnumerator];
        { NSString *n; while ((n=(NSString *)[e nextObject])!=nil) [display addObject:[NSDictionary dictionaryWithObjectsAndKeys:@"Working note",@"maturity",n,@"claim",@"",@"dateText",[@"note:" stringByAppendingString:n],@"key",nil]]; }
        header=[NSString stringWithFormat:@"%lu hypothes%@ recorded",(unsigned long)count,(count==1U?@"is":@"es")];
        if ([_notes count]>0U) header=[header stringByAppendingFormat:@", plus %lu working note%@ from the notebook",(unsigned long)[_notes count],([_notes count]==1U?@"":@"s")];
        header=[header stringByAppendingString:PCIVUnreadableNote(_snapshot,@"hypothesesState")];
        if ([[_snapshot objectForKey:@"hypothesesState"] intValue]==PCIV_FAILED) header=@"Hypotheses: not available right now";
    } else if ([_kind isEqual:@"findings"]) {
        header=[NSString stringWithFormat:@"%lu recorded claim%@ (hypotheses are listed under Hypotheses)",(unsigned long)count,(count==1U?@"":@"s")];
        header=[header stringByAppendingString:PCIVUnreadableNote(_snapshot,@"findingsState")];
        if ([[_snapshot objectForKey:@"findingsState"] intValue]==PCIV_FAILED) header=@"Findings: not available right now";
    } else {
        header=[NSString stringWithFormat:@"%lu evidence item%@ recorded",(unsigned long)count,(count==1U?@"":@"s")];
        header=[header stringByAppendingString:PCIVUnreadableNote(_snapshot,@"evidenceState")];
        if ([[_snapshot objectForKey:@"evidenceState"] intValue]==PCIV_FAILED) header=@"Evidence: not available right now";
    }
    if (_snapshot==nil) header=([_status length]>0U ? _status : @"No investigation open.");
    else if ([display count]>0U) header=[header stringByAppendingString:@" — click one to see more"];
    if ([_status length]>0U && _snapshot!=nil) header=[header stringByAppendingFormat:@" · %@",_status];
    [_headerField setStringValue:header];
    [_rows release]; _rows=[display retain];
    [_tableView reloadData];
    [_tableView sizeLastColumnToFit];
    {
        NSUInteger i, found=NSNotFound;
        for (i=0; i<[_rows count] && _selectedKey!=nil; i++) if ([[[_rows objectAtIndex:i] objectForKey:@"key"] isEqual:_selectedKey]) { found=i; break; }
        if (found==NSNotFound && [_rows count]>0U) found=0U;
        if (found!=NSNotFound) [_tableView selectRowIndexes:[NSIndexSet indexSetWithIndex:found] byExtendingSelection:NO];
        else [_tableView deselectAll:nil];
    }
    [self showDetail];
    if (keyBefore!=nil && [keyBefore isEqual:_selectedKey]) [_detailView scrollPoint:detailOrigin];   /* same item: keep the reader's place */
}

- (void)tableView:(NSTableView *)tableView sortDescriptorsDidChange:(NSArray *)oldDescriptors
{
    NSInteger row;
    (void)tableView; (void)oldDescriptors;
    [self reloadRows];
    row=[_tableView selectedRow];
    if (row>=0) [_tableView scrollRowToVisible:row];
}

- (void)selectItemWithKey:(NSString *)key
{
    NSUInteger i;
    for (i=0; i<[_rows count]; i++)
        if ([[[_rows objectAtIndex:i] objectForKey:@"key"] isEqual:key]) {
            [_tableView selectRowIndexes:[NSIndexSet indexSetWithIndex:i] byExtendingSelection:NO];
            [_tableView scrollRowToVisible:(NSInteger)i];
            return;
        }
}

- (NSInteger)numberOfRowsInTableView:(NSTableView *)tableView { (void)tableView; return (NSInteger)[_rows count]; }

- (id)tableView:(NSTableView *)tableView objectValueForTableColumn:(NSTableColumn *)column row:(NSInteger)row
{
    NSString *identifier=[column identifier];
    (void)tableView;
    if (row<0 || (NSUInteger)row>=[_rows count]) return @"";
    if ([identifier isEqual:@"date"]) identifier=@"dateText";
    return PCIVString([[_rows objectAtIndex:(NSUInteger)row] objectForKey:identifier]);
}

- (void)tableViewSelectionDidChange:(NSNotification *)notification
{
    NSInteger row=[_tableView selectedRow];
    (void)notification;
    [_selectedKey release];
    _selectedKey=(row>=0 && (NSUInteger)row<[_rows count] ? [[[_rows objectAtIndex:(NSUInteger)row] objectForKey:@"key"] copy] : nil);
    [self showDetail];
}

- (BOOL)textView:(NSTextView *)textView clickedOnLink:(id)link atIndex:(NSUInteger)charIndex
{
    NSString *s=([link isKindOfClass:[NSURL class]] ? [(NSURL *)link absoluteString] : link);
    (void)textView; (void)charIndex;
    if ([s isKindOfClass:[NSString class]] && [s hasPrefix:@"pc-inv:"] && [_delegate respondsToSelector:@selector(investigationPaneOpenLink:)]) {
        [_delegate investigationPaneOpenLink:[s substringFromIndex:7U]]; return YES;
    }
    return NO;
}

- (void)showDetail
{
    NSFont *bodyFont=[NSFont systemFontOfSize:[NSFont systemFontSize]];
    NSDictionary *plain=PCIVAttrs(bodyFont,nil);
    NSDictionary *bold=PCIVAttrs([NSFont boldSystemFontOfSize:[NSFont systemFontSize]],nil);
    NSDictionary *label=PCIVAttrs([NSFont boldSystemFontOfSize:[NSFont smallSystemFontSize]],[NSColor colorWithCalibratedWhite:0.30 alpha:1.0]);
    NSDictionary *note=PCIVAttrs([NSFont systemFontOfSize:[NSFont smallSystemFontSize]],[NSColor colorWithCalibratedWhite:0.35 alpha:1.0]);
    NSMutableAttributedString *text=[[[NSMutableAttributedString alloc] init] autorelease];
    NSDictionary *evidenceByKey=[_snapshot objectForKey:@"evidenceByKey"];
    NSInteger index=[_tableView selectedRow];
    NSDictionary *row=(index>=0 && (NSUInteger)index<[_rows count] ? [_rows objectAtIndex:(NSUInteger)index] : nil);
    NSEnumerator *e; id item;

    if (row==nil) {
        NSString *stateKey=([_kind isEqual:@"hypotheses"] ? @"hypothesesState" : ([_kind isEqual:@"findings"] ? @"findingsState" : @"evidenceState"));
        PCIVAppend(text,([_rows count]>0U ? @"Select an item to see more." : PCIVStoreNote(_snapshot,stateKey)),plain);
        [[_detailView textStorage] setAttributedString:text];
        return;
    }
    if ([_kind isEqual:@"hypotheses"]) {
        PCIVAppend(text,[PCIVString([row objectForKey:@"claim"]) stringByAppendingString:@"\n"],bold);
        if ([[row objectForKey:@"key"] hasPrefix:@"note:"]) {
            PCIVAppend(text,@"\nA working note in Pantheon's notebook. It has no recorded maturity, evidence or history.",note);
            [[_detailView textStorage] setAttributedString:text];
            return;
        }
        PCIVAppend(text,[NSString stringWithFormat:@"Recorded maturity: %@",[row objectForKey:@"maturity"]],plain);
        if ([[row objectForKey:@"dateText"] length]>0U)
            PCIVAppend(text,[NSString stringWithFormat:([[row objectForKey:@"latestUnknown"] boolValue] ? @" · revision shown recorded %@ (a later one may not be readable)" : @" · last revised %@"),
                [row objectForKey:@"dateText"]],plain);
        PCIVAppend(text,@"\n",plain);
        if ([PCIVString([row objectForKey:@"reason"]) length]>0U) { PCIVAppend(text,@"Reason recorded: ",bold); PCIVAppend(text,[[row objectForKey:@"reason"] stringByAppendingString:@"\n"],plain); }
        PCIVAppend(text,@"\nEVIDENCE\n",label);
        if ([[row objectForKey:@"evidence"] count]==0U) PCIVAppend(text,@"None recorded.\n",plain);
        e=[[row objectForKey:@"evidence"] objectEnumerator];
        while ((item=[e nextObject])!=nil) {
            PCIVAppend(text,[NSString stringWithFormat:@"%@: ",[item objectForKey:@"label"]],bold);
            PCIVAppendLink(text,PCIVEvidenceLabel(evidenceByKey,[item objectForKey:@"key"]),[@"pc-inv:evidence/" stringByAppendingString:[item objectForKey:@"key"]],plain);
            PCIVAppend(text,@"\n",plain);
            if ([PCIVString([item objectForKey:@"rationale"]) length]>0U) PCIVAppend(text,[NSString stringWithFormat:@"    %@\n",[item objectForKey:@"rationale"]],note);
        }
        PCIVAppend(text,@"\nPREDICTIONS\n",label);
        if ([[row objectForKey:@"predictions"] count]==0U) PCIVAppend(text,@"None recorded.\n",plain);
        e=[[row objectForKey:@"predictions"] objectEnumerator]; while ((item=[e nextObject])!=nil) PCIVAppend(text,[NSString stringWithFormat:@"• %@\n",item],plain);
        PCIVAppend(text,@"\nWOULD BE RULED OUT BY\n",label);
        if ([[row objectForKey:@"falsifiers"] count]==0U) PCIVAppend(text,@"None recorded.\n",plain);
        e=[[row objectForKey:@"falsifiers"] objectEnumerator]; while ((item=[e nextObject])!=nil) PCIVAppend(text,[NSString stringWithFormat:@"• %@\n",item],plain);
        if ([[row objectForKey:@"openQuestions"] count]>0U) {
            PCIVAppend(text,@"\nOPEN QUESTIONS\n",label);
            e=[[row objectForKey:@"openQuestions"] objectEnumerator]; while ((item=[e nextObject])!=nil) PCIVAppend(text,[NSString stringWithFormat:@"• %@\n",item],plain);
        }
        if ([[row objectForKey:@"assessments"] count]>0U) {
            NSArray *sorted=[[row objectForKey:@"assessments"] sortedArrayUsingDescriptors:[NSArray arrayWithObject:[[[NSSortDescriptor alloc] initWithKey:@"date" ascending:YES] autorelease]]];
            PCIVAppend(text,@"\nASSESSMENTS IN RECONCILIATIONS\n",label);
            e=[sorted objectEnumerator];
            while ((item=[e nextObject])!=nil) {
                PCIVAppend(text,[NSString stringWithFormat:@"%@ — %@",PCRegionalDateTime([item objectForKey:@"date"]),[item objectForKey:@"label"]],plain);
                if ([[item objectForKey:@"mismatch"] boolValue]) PCIVAppend(text,@" (the hypothesis record did not show this at the time)",note);
                PCIVAppend(text,@"\n",plain);
                if ([PCIVString([item objectForKey:@"reason"]) length]>0U) PCIVAppend(text,[NSString stringWithFormat:@"    Reconciliation's reason: %@\n",[item objectForKey:@"reason"]],note);
            }
        }
    } else if ([_kind isEqual:@"findings"]) {
        PCIVAppend(text,[PCIVString([row objectForKey:@"claim"]) stringByAppendingString:@"\n"],bold);
        PCIVAppend(text,[NSString stringWithFormat:@"Recorded status: %@ · %@",[row objectForKey:@"status"],[row objectForKey:@"kind"]],plain);
        if ([[row objectForKey:@"dateText"] length]>0U) PCIVAppend(text,[NSString stringWithFormat:@" · recorded %@",[row objectForKey:@"dateText"]],plain);
        PCIVAppend(text,@"\n",plain);
        if ([[row objectForKey:@"warnings"] count]>0U) {
            PCIVAppend(text,@"\nCAUTIONS\n",label);
            e=[[row objectForKey:@"warnings"] objectEnumerator]; while ((item=[e nextObject])!=nil) PCIVAppend(text,[NSString stringWithFormat:@"• This claim %@.\n",item],plain);
        }
        PCIVAppend(text,@"\nCITED EVIDENCE\n",label);
        if ([[row objectForKey:@"evidence"] count]==0U) PCIVAppend(text,@"None recorded.\n",plain);
        e=[[row objectForKey:@"evidence"] objectEnumerator];
        while ((item=[e nextObject])!=nil) { PCIVAppend(text,@"• ",plain); PCIVAppendLink(text,PCIVEvidenceLabel(evidenceByKey,item),[@"pc-inv:evidence/" stringByAppendingString:item],plain); PCIVAppend(text,@"\n",plain); }
        PCIVAppend(text,@"\nREFERENCED BY RECORDED CLAIMS\n",label);
        if ([[row objectForKey:@"referencedBy"] count]==0U) PCIVAppend(text,@"None recorded.\n",plain);
        e=[[row objectForKey:@"referencedBy"] objectEnumerator]; while ((item=[e nextObject])!=nil) PCIVAppend(text,[NSString stringWithFormat:@"• %@\n",item],plain);
    } else {
        PCIVAppend(text,[PCIVString([row objectForKey:@"summary"]) stringByAppendingString:@"\n"],bold);
        PCIVAppend(text,[NSString stringWithFormat:@"%@ · recorded %@\n",[row objectForKey:@"kind"],[row objectForKey:@"dateText"]],plain);
        PCIVAppend(text,[NSString stringWithFormat:@"Recorded validity: %@",[row objectForKey:@"validity"]],plain);
        if ([PCIVString([row objectForKey:@"validityReason"]) length]>0U) PCIVAppend(text,[@" — " stringByAppendingString:[row objectForKey:@"validityReason"]],plain);
        PCIVAppend(text,@"\n",plain);
        PCIVAppend(text,@"This is the saved state, not a fresh check of the source.\n",note);
        if ([PCIVString([row objectForKey:@"source"]) length]>0U || [PCIVString([row objectForKey:@"subject"]) length]>0U) {
            PCIVAppend(text,@"\nSOURCE\n",label);
            if ([PCIVString([row objectForKey:@"subject"]) length]>0U) { PCIVAppend(text,@"Examined: ",bold); PCIVAppend(text,[[row objectForKey:@"subject"] stringByAppendingString:@"\n"],plain); }
            if ([PCIVString([row objectForKey:@"source"]) length]>0U) { PCIVAppend(text,@"Retained copy: ",bold); PCIVAppend(text,[[row objectForKey:@"source"] stringByAppendingString:@"\n"],plain); }
        }
        PCIVAppend(text,@"\nCITED BY INDEXED RECORDS\n",label);
        if ([[row objectForKey:@"citedBy"] count]==0U) PCIVAppend(text,@"None recorded.\n",plain);
        e=[[row objectForKey:@"citedBy"] objectEnumerator]; while ((item=[e nextObject])!=nil) PCIVAppend(text,[NSString stringWithFormat:@"• %@\n",item],plain);
        PCIVAppend(text,@"Indexed: current claims, the latest hypothesis revisions and current interpretations.\n",note);
    }
    [[_detailView textStorage] setAttributedString:text];
}

@end

/* ------------------------------------------------------------------ Conclusion pane (16 Dec, owner) ------------- */

/* Always in the sidebar; it fills in once the model records the conclusion that ends the investigation.  At a glance:
 * the objective, the recorded outcome, the evidence it rests on, what was achieved, what is outstanding, Pantheon's own
 * notes on the conclusion, and the report.  The detailed account belongs in the exported report, not here. */

@interface PCInvestigationConclusionPane (Private)
- (void)render;
- (void)boardResized:(NSNotification *)note;
- (void)buttonPressed:(id)sender;
- (NSView *)boxTitled:(NSString *)title lines:(NSArray *)lines bullets:(BOOL)bullets more:(NSString *)more width:(CGFloat)w;
@end

static CGFloat PCIVAddLabel(NSString *string, NSFont *font, NSColor *colour, NSPoint at, CGFloat w, NSView *view)
{
    NSTextField *field=[[[NSTextField alloc] initWithFrame:NSMakeRect(at.x,at.y,w,16)] autorelease];
    NSSize size;
    [field setEditable:NO]; [field setSelectable:YES]; [field setBordered:NO]; [field setDrawsBackground:NO];
    [field setFont:font]; [field setTextColor:(colour ?: [NSColor controlTextColor])]; [[field cell] setWraps:YES];
    [field setStringValue:(string ?: @"")];
    size=[[field cell] cellSizeForBounds:NSMakeRect(0,0,w,100000.0)];
    [field setFrame:NSMakeRect(at.x,at.y,w,ceil(size.height))];
    [view addSubview:field];
    return ceil(size.height);
}

@implementation PCInvestigationConclusionPane

- (id)initWithFrame:(NSRect)frame
{
    self=[super initWithFrame:frame];
    if (self) {
        _expanded=[[NSMutableSet alloc] init];
        _headerField=PCIVHeaderField(frame); [self addSubview:_headerField];
        _boardScroll=[[NSScrollView alloc] initWithFrame:NSMakeRect(0,0,NSWidth(frame),MAX((CGFloat)1.0,NSHeight(frame)-26.0))];
        [_boardScroll setHasVerticalScroller:YES]; [_boardScroll setHasHorizontalScroller:NO]; [_boardScroll setAutohidesScrollers:YES];
        [_boardScroll setBorderType:NSBezelBorder]; [_boardScroll setAutoresizingMask:NSViewWidthSizable|NSViewHeightSizable];
        [_boardScroll setDrawsBackground:YES]; [_boardScroll setBackgroundColor:[NSColor colorWithCalibratedWhite:0.91 alpha:1.0]];
        _board=[[PCIVFlippedView alloc] initWithFrame:NSMakeRect(0,0,NSWidth([[_boardScroll contentView] bounds]),10)];
        [_board setAutoresizingMask:NSViewWidthSizable];
        [_boardScroll setDocumentView:_board];
        [[_boardScroll contentView] setPostsFrameChangedNotifications:YES];
        [[NSNotificationCenter defaultCenter] addObserver:self selector:@selector(boardResized:) name:NSViewFrameDidChangeNotification object:[_boardScroll contentView]];
        [self addSubview:_boardScroll];
        [self render];
    }
    return self;
}

- (void)dealloc
{
    [[NSNotificationCenter defaultCenter] removeObserver:self];
    [_headerField release]; [_boardScroll release]; [_board release]; [_conclusion release];
    [_state release]; [_status release]; [_expanded release];
    [super dealloc];
}

- (void)setDelegate:(id)delegate { _delegate=delegate; }

- (void)setSnapshot:(NSDictionary *)snapshot state:(NSString *)state ended:(BOOL)ended status:(NSString *)status
{
    NSDictionary *conclusion=[snapshot objectForKey:@"conclusion"];
    if (conclusion!=_conclusion) { [_conclusion release]; _conclusion=[conclusion retain]; }
    _haveSnapshot=(snapshot!=nil); _ended=ended;
    [_state release]; _state=[state copy];
    [_status release]; _status=[status copy];
    [self render];
}

- (BOOL)reportAvailable { return [[_conclusion objectForKey:@"reportAvailable"] boolValue]; }
- (NSDictionary *)conclusion { return [[_conclusion retain] autorelease]; }

- (void)boardResized:(NSNotification *)note
{
    (void)note;
    if (fabs(NSWidth([[_boardScroll contentView] bounds])-_boardWidth)>=1.0) [self render];
}

- (void)buttonPressed:(id)sender
{
    id link=[[sender cell] representedObject];
    if (![link isKindOfClass:[NSString class]]) return;
    if ([link hasPrefix:@"more:"]) {
        NSString *what=[link substringFromIndex:5U];
        if ([_expanded containsObject:what]) [_expanded removeObject:what]; else [_expanded addObject:what];
        [self render]; return;
    }
    if ([link isEqual:@"export"] && [_delegate respondsToSelector:@selector(investigationPaneExportReport)]) [_delegate investigationPaneExportReport];
}

/* A titled box of wrapping lines.  more: a key for Show All when a list is longer than five (nil: no list). */
- (NSView *)boxTitled:(NSString *)title lines:(NSArray *)lines bullets:(BOOL)bullets more:(NSString *)more width:(CGFloat)w
{
    PCIVGroupBox *box=[[[PCIVGroupBox alloc] initWithFrame:NSMakeRect(0,0,w,60)] autorelease];
    NSFont *small=[NSFont systemFontOfSize:[NSFont smallSystemFontSize]];
    CGFloat y=PCIV_BOX_TOP; NSUInteger i, shown=[lines count];
    BOOL open=(more!=nil && [_expanded containsObject:more]);
    if (more!=nil && !open && shown>5U) shown=5U;
    [box setTitle:title];
    for (i=0; i<shown; i++) {
        NSString *line=[lines objectAtIndex:i];
        y+=PCIVAddLabel((bullets ? [@"• " stringByAppendingString:line] : line),small,nil,NSMakePoint(10,y),w-20.0,box)+4.0;
    }
    if (more!=nil && [lines count]>5U) {
        NSButton *button=[[[NSButton alloc] initWithFrame:NSMakeRect(0,0,80,22)] autorelease];
        [button setBezelStyle:NSRoundedBezelStyle]; [[button cell] setControlSize:NSSmallControlSize]; [button setFont:small];
        [button setTitle:(open ? @"Show Less" : [NSString stringWithFormat:@"Show All %lu",(unsigned long)[lines count]])]; [button sizeToFit];
        [[button cell] setRepresentedObject:[@"more:" stringByAppendingString:more]]; [button setTarget:self]; [button setAction:@selector(buttonPressed:)];
        [button setFrameOrigin:NSMakePoint(w-8.0-NSWidth([button frame]),y)]; [button setAutoresizingMask:NSViewMinXMargin];
        [box addSubview:button]; y+=NSHeight([button frame])+2.0;
    }
    [box setFrameSize:NSMakeSize(w,y+6.0)];
    return box;
}

- (void)render
{
    NSFont *small=[NSFont systemFontOfSize:[NSFont smallSystemFontSize]], *regular=[NSFont systemFontOfSize:[NSFont systemFontSize]];
    NSColor *grey=[NSColor colorWithCalibratedWhite:0.35 alpha:1.0];
    NSView *board=_board; NSPoint origin=[[_boardScroll contentView] bounds].origin;
    CGFloat W, margin=12.0, gap=10.0, y, inner;
    NSMutableArray *boxes=[NSMutableArray array];
    NSString *header=([_state length]>0U ? _state : @"Conclusion"), *message=nil;
    NSUInteger i;

    if ([_status length]>0U && _haveSnapshot) header=[header stringByAppendingFormat:@" · %@",_status];
    [_headerField setStringValue:header];
    [[[[board subviews] copy] autorelease] makeObjectsPerformSelector:@selector(removeFromSuperview)];
    W=NSWidth([[_boardScroll contentView] bounds]); _boardWidth=W; inner=W-2*margin; y=margin;

    if (!_haveSnapshot) message=([_status length]>0U ? _status : @"No investigation open.");
    else if (_conclusion==nil) message=(_ended ? @"This investigation ended without a recorded conclusion."
                                               : @"No conclusion yet. This fills in when the model records the conclusion that ends the investigation.");
    else if (![[_conclusion objectForKey:@"state"] isEqual:@"concluded"]) message=@"A conclusion is recorded, but it could not be read right now.";
    if (message!=nil) {
        y+=PCIVAddLabel(message,regular,nil,NSMakePoint(margin+2,y),inner-4,board)+margin;
        [board setFrameSize:NSMakeSize(W,MAX(y,NSHeight([[_boardScroll contentView] bounds])))];
        return;
    }

    {   /* Objective: the opening of the original request; the whole of it is in the report's appendix. */
        NSString *objective=PCIVString([_conclusion objectForKey:@"objective"]);
        NSArray *paragraphs=[objective componentsSeparatedByString:@"\n"];
        NSMutableArray *kept=[NSMutableArray array]; NSUInteger used=0U;
        for (i=0; i<[paragraphs count] && [kept count]<4U && used<400U; i++) {
            NSString *p=[[paragraphs objectAtIndex:i] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
            if ([p length]==0U) continue;
            p=PCIVBounded(p,400U-used); used+=[p length]; [kept addObject:p];
        }
        if ([kept count]==0U) [kept addObject:@"The original request could not be read."];
        else if ([[kept componentsJoinedByString:@"\n"] length]+16U<[objective length]) [kept addObject:([self reportAvailable] ? @"(Shortened here. The full request is at the end of the report.)" : @"(Shortened here.)")];
        [boxes addObject:[self boxTitled:@"Objective" lines:kept bullets:NO more:nil width:inner]];
    }
    {   NSMutableArray *lines=[NSMutableArray arrayWithObject:PCIVString([_conclusion objectForKey:@"outcomeText"])];
        if ([[_conclusion objectForKey:@"recordedAt"] isKindOfClass:[NSDate class]]) [lines addObject:[@"Recorded " stringByAppendingString:PCRegionalDateTime([_conclusion objectForKey:@"recordedAt"])]];
        [boxes addObject:[self boxTitled:@"Outcome" lines:lines bullets:NO more:nil width:inner]];
    }
    {   NSArray *findings=[_conclusion objectForKey:@"findings"]; NSMutableArray *lines=[NSMutableArray array];
        unsigned long cited=[[_conclusion objectForKey:@"evidenceCount"] unsignedLongValue];
        for (i=0; i<[findings count]; i++) [lines addObject:PCIVBounded([findings objectAtIndex:i],400U)];
        if ([lines count]==0U) [lines addObject:(cited==0UL ? @"No evidence was cited with this conclusion." : @"The cited evidence carries no statements.")];
        [boxes addObject:[self boxTitled:[NSString stringWithFormat:@"Principal findings (%lu piece%@ of evidence cited)",cited,(cited==1UL?@"":@"s")] lines:lines bullets:([findings count]>0U) more:@"findings" width:inner]];
    }
    {   NSString *summary=PCIVString([_conclusion objectForKey:@"summary"]);
        [boxes addObject:[self boxTitled:@"What was achieved" lines:[NSArray arrayWithObject:([summary length]>0U ? PCIVBounded(summary,1500U) : @"No summary was recorded.")] bullets:NO more:nil width:inner]];
    }
    {   NSArray *questions=[_conclusion objectForKey:@"questions"]; NSMutableArray *lines=[NSMutableArray array];
        for (i=0; i<[questions count]; i++) {
            NSDictionary *q=[questions objectAtIndex:i]; NSString *question=PCIVString([q objectForKey:@"question"]), *reason=PCIVString([q objectForKey:@"reason"]);
            [lines addObject:PCIVBounded(([reason length]>0U ? [NSString stringWithFormat:@"%@ — %@",question,reason] : question),400U)];
        }
        if ([lines count]==0U) [lines addObject:@"Nothing was left open."];
        [boxes addObject:[self boxTitled:@"Outstanding issues and limitations" lines:lines bullets:([questions count]>0U) more:@"questions" width:inner]];
    }
    if ([[_conclusion objectForKey:@"notes"] count]>0U)
        [boxes addObject:[self boxTitled:@"Pantheon's notes on this conclusion" lines:[_conclusion objectForKey:@"notes"] bullets:YES more:nil width:inner]];
    {   PCIVGroupBox *box=[[[PCIVGroupBox alloc] initWithFrame:NSMakeRect(0,0,inner,60)] autorelease];
        NSButton *button=[[[NSButton alloc] initWithFrame:NSMakeRect(0,0,80,22)] autorelease];
        BOOL available=[self reportAvailable]; CGFloat by=PCIV_BOX_TOP;
        NSString *reportState=[_conclusion objectForKey:@"report"], *said;
        if (available) said=@"The model wrote an investigation report with its conclusion, for sharing or archiving.";
        else if ([reportState isEqual:@"none"]) said=@"No investigation report was produced by the model.";
        else if ([reportState isEqual:@"tooLarge"]) said=@"The model wrote a report with this conclusion, but it is too large for Pantheon to show or export.";
        else said=@"A report may have been written with this conclusion, but it could not be read from the investigation's records.";
        [box setTitle:@"Investigation report"];
        by+=PCIVAddLabel(said,small,(available ? nil : grey),NSMakePoint(10,by),inner-20.0,box)+4.0;
        [button setBezelStyle:NSRoundedBezelStyle]; [[button cell] setControlSize:NSSmallControlSize]; [button setFont:small];
        [button setTitle:@"Export Report…"]; [button sizeToFit]; [button setEnabled:available];
        [[button cell] setRepresentedObject:@"export"]; [button setTarget:self]; [button setAction:@selector(buttonPressed:)];
        [button setFrameOrigin:NSMakePoint(inner-8.0-NSWidth([button frame]),by)]; [button setAutoresizingMask:NSViewMinXMargin];
        [box addSubview:button]; by+=NSHeight([button frame])+2.0;
        [box setFrameSize:NSMakeSize(inner,by+6.0)];
        [boxes addObject:box];
    }
    for (i=0; i<[boxes count]; i++) { NSView *box=[boxes objectAtIndex:i]; [box setFrameOrigin:NSMakePoint(margin,y)]; [board addSubview:box]; y+=NSHeight([box frame])+gap; }
    y+=PCIVAddLabel(([self reportAvailable] ? @"This shows the conclusion Pantheon recorded. The full account is in the report." : @"This shows the conclusion Pantheon recorded."),small,grey,NSMakePoint(margin+2,y),inner-4,board)+margin;
    [board setFrameSize:NSMakeSize(W,MAX(y,NSHeight([[_boardScroll contentView] bounds])))];
    [board scrollPoint:origin];
}

@end
