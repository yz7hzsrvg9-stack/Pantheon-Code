#import "PCBuildSystemDiscovery.h"
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <unistd.h>


static int PCDiscoveryUnderlyingErrno(NSError *error)
{
    NSError *current=error;
    for (unsigned int i=0U;current!=nil && i<8U;i++) {
        if ([[current domain] isEqual:NSPOSIXErrorDomain]) return (int)[current code];
        id underlying=[[current userInfo] objectForKey:NSUnderlyingErrorKey];
        current=([underlying isKindOfClass:[NSError class]] ? underlying : nil);
    }
    return 0;
}

static NSData *PCBuildDiscoveryReadBoundRegularFile(NSString *path, NSError **error)
{
    struct stat before, opened, after;
    int descriptor;
    unsigned long long targetBytes, totalRead = 0ULL;
    NSMutableData *data;
    unsigned char buffer[64U * 1024U];

    if (error != NULL) *error = nil;
    if (![path isKindOfClass:[NSString class]] || [path length] == 0U) { if (error) *error=[NSError errorWithDomain:NSPOSIXErrorDomain code:EINVAL userInfo:nil]; return nil; }
    if (lstat([path fileSystemRepresentation], &before) != 0) { int e=errno; if(error)*error=[NSError errorWithDomain:NSPOSIXErrorDomain code:e userInfo:nil]; return nil; }
    if (!S_ISREG(before.st_mode)) { if(error)*error=[NSError errorWithDomain:NSPOSIXErrorDomain code:EINVAL userInfo:nil]; return nil; }
    descriptor = open([path fileSystemRepresentation], O_RDONLY | O_NONBLOCK | O_NOFOLLOW);
    if (descriptor < 0) { int e=errno; if(error)*error=[NSError errorWithDomain:NSPOSIXErrorDomain code:e userInfo:nil]; return nil; }
    if (fstat(descriptor, &opened) != 0) { int e=errno; (void)close(descriptor); if(error)*error=[NSError errorWithDomain:NSPOSIXErrorDomain code:e userInfo:nil]; return nil; }
    if (!S_ISREG(opened.st_mode) ||
        before.st_dev != opened.st_dev || before.st_ino != opened.st_ino || opened.st_size < 0 ||
        (unsigned long long)opened.st_size > (unsigned long long)NSUIntegerMax) {
        (void)close(descriptor);
        if(error)*error=[NSError errorWithDomain:NSPOSIXErrorDomain code:EIO userInfo:nil];
        return nil;
    }
    targetBytes = (unsigned long long)opened.st_size;
    data = [NSMutableData dataWithCapacity:(NSUInteger)targetBytes];
    while (totalRead < targetBytes) {
        size_t wanted = sizeof(buffer);
        unsigned long long remaining = targetBytes - totalRead;
        if (remaining < (unsigned long long)wanted) wanted = (size_t)remaining;
        ssize_t count = read(descriptor, buffer, wanted);
        if (count > 0) { [data appendBytes:buffer length:(NSUInteger)count]; totalRead += (unsigned long long)count; continue; }
        if (count == 0) break;
        if (errno == EINTR) continue;
        { int e=(count < 0 ? errno : EIO); (void)close(descriptor); if(error)*error=[NSError errorWithDomain:NSPOSIXErrorDomain code:e userInfo:nil]; }
        return nil;
    }
    if (fstat(descriptor, &after) != 0) { int e=errno; (void)close(descriptor); if(error)*error=[NSError errorWithDomain:NSPOSIXErrorDomain code:e userInfo:nil]; return nil; }
    if (!S_ISREG(after.st_mode) ||
        opened.st_dev != after.st_dev || opened.st_ino != after.st_ino ||
        opened.st_size != after.st_size || totalRead != targetBytes) {
        (void)close(descriptor);
        if(error)*error=[NSError errorWithDomain:NSPOSIXErrorDomain code:EIO userInfo:nil];
        return nil;
    }
    (void)close(descriptor);
    return [NSData dataWithData:data];
}

static NSString *PCBuildDiscoveryReadBoundTextFile(NSString *path, NSError **error)
{
    NSData *data = PCBuildDiscoveryReadBoundRegularFile(path, error);
    if (data == nil) return nil;
    NSString *text = [[[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] autorelease];
    if (text == nil)
        text = [[[NSString alloc] initWithData:data encoding:NSMacOSRomanStringEncoding] autorelease];
    return text;
}

static NSString *PCBuildDiscoveryNofollowPath(NSString *path, NSString *requiredType)
{
    if (![path isKindOfClass:[NSString class]] || [path length] == 0U || ![path isAbsolutePath]) return nil;
    NSString *standard = [path stringByStandardizingPath];
    NSDictionary *attributes = [[NSFileManager defaultManager] fileAttributesAtPath:standard traverseLink:NO];
    if (![[attributes objectForKey:NSFileType] isEqualToString:requiredType]) return nil;
    NSString *resolved = [[standard stringByResolvingSymlinksInPath] stringByStandardizingPath];
    return ([resolved isEqualToString:standard] ? standard : nil);
}

static NSString *PCBuildDiscoveryCanonicalWorkspaceRoot(NSString *workspaceRoot)
{
    if (![workspaceRoot isKindOfClass:[NSString class]] || [workspaceRoot length] == 0U) return nil;
    NSString *root = [[[workspaceRoot stringByStandardizingPath]
        stringByResolvingSymlinksInPath] stringByStandardizingPath];
    return PCBuildDiscoveryNofollowPath(root, NSFileTypeDirectory);
}

static NSString *PCBuildDiscoveryOwnedWorkspacePath(NSString *workspaceRoot, id value, NSString *requiredType)
{
    NSString *root = PCBuildDiscoveryCanonicalWorkspaceRoot(workspaceRoot);
    if ([root length] == 0U || ![value isKindOfClass:[NSString class]] ||
        [(NSString *)value length] == 0U || ![(NSString *)value isAbsolutePath]) return nil;
    NSString *candidate = [(NSString *)value stringByStandardizingPath];
    NSString *prefix = [root hasSuffix:@"/"] ? root : [root stringByAppendingString:@"/"];
    if (![candidate hasPrefix:prefix]) return nil;
    NSString *relative = [candidate substringFromIndex:[prefix length]];
    NSArray *components = [relative pathComponents];
    if ([components count] == 0U) return nil;
    NSString *cursor = root;
    NSUInteger index;
    for (index = 0U; index < [components count]; index++) {
        NSString *component = [components objectAtIndex:index];
        if ([component length] == 0U || [component isEqualToString:@"."] || [component isEqualToString:@".."] ||
            ![[component lastPathComponent] isEqualToString:component]) return nil;
        cursor = [cursor stringByAppendingPathComponent:component];
        NSDictionary *attributes = [[NSFileManager defaultManager] fileAttributesAtPath:cursor traverseLink:NO];
        if (attributes == nil) return nil;
        NSString *type = [attributes objectForKey:NSFileType];
        if (index + 1U < [components count]) {
            if (![type isEqualToString:NSFileTypeDirectory]) return nil;
        }
        else if (![type isEqualToString:requiredType]) return nil;
    }
    NSString *resolved = [[candidate stringByResolvingSymlinksInPath] stringByStandardizingPath];
    return ([resolved isEqualToString:candidate] ? candidate : nil);
}

static NSString *PCBuildDiscoveryProjectFile(NSString *projectPath)
{
    NSString *project = PCBuildDiscoveryNofollowPath(projectPath, NSFileTypeDirectory);
    if ([project length] == 0U || ![[[project pathExtension] lowercaseString] isEqualToString:@"xcodeproj"]) return nil;
    return PCBuildDiscoveryNofollowPath([project stringByAppendingPathComponent:@"project.pbxproj"], NSFileTypeRegular);
}

static NSString *PCBuildPreferredFromReport(NSDictionary *report)
{
    NSString *best=nil, *root=[report objectForKey:@"workspace_root"]; NSUInteger depth=(NSUInteger)-1;
    for (NSString *relative in [report objectForKey:@"xcode_projects"]) { NSUInteger n=[[relative pathComponents] count]; if(best==nil || n<depth || (n==depth && [relative compare:best]==NSOrderedAscending)) { best=relative; depth=n; } }
    return (best!=nil ? PCBuildDiscoveryOwnedWorkspacePath(root,[root stringByAppendingPathComponent:best],NSFileTypeDirectory) : nil);
}

/* Return every lexical assignment to a build setting, including quoted keys. */
static NSArray *PCBuildDiscoveryAssignments(NSString *text, NSString *key)
{
    NSMutableArray *values=[NSMutableArray array]; NSUInteger i=0U, length=[text length], k=[key length];
    NSCharacterSet *word=[NSCharacterSet characterSetWithCharactersInString:@"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_"];
    NSCharacterSet *space=[NSCharacterSet whitespaceAndNewlineCharacterSet];
    BOOL quote=NO, escape=NO, block=NO, line=NO;
    while(i<length) {
        unichar c=[text characterAtIndex:i], next=(i+1U<length ? [text characterAtIndex:i+1U] : 0);
        NSUInteger start=i, p; BOOL quotedKey=NO;
        if(block) { if(c=='*' && next=='/') { block=NO; i+=2U; } else i++; continue; }
        if(line) { if(c=='\n' || c=='\r') line=NO; i++; continue; }
        if(quote) { if(escape) escape=NO; else if(c=='\\') escape=YES; else if(c=='"') quote=NO; i++; continue; }
        if(c=='/' && next=='*') { block=YES; i+=2U; continue; }
        if(c=='/' && next=='/') { line=YES; i+=2U; continue; }
        if(c=='"') { quotedKey=YES; start=i+1U; }
        if(k==0U || k>length-start || [text compare:key options:0 range:NSMakeRange(start,k)]!=NSOrderedSame ||
           (start>0U && [word characterIsMember:[text characterAtIndex:start-1U]]) ||
           (start+k<length && [word characterIsMember:[text characterAtIndex:start+k]])) {
            if(c=='"') quote=YES; i++; continue;
        }
        p=start+k;
        if(p<length && [text characterAtIndex:p]=='[') return nil;
        if(quotedKey) { if(p>=length || [text characterAtIndex:p]!='"') { quote=YES; i++; continue; } p++; }
        while(p<length) {
            if([space characterIsMember:[text characterAtIndex:p]]) { p++; continue; }
            if(p+1U<length && [text characterAtIndex:p]=='/' && [text characterAtIndex:p+1U]=='*') {
                NSRange end=[text rangeOfString:@"*/" options:0 range:NSMakeRange(p+2U,length-p-2U)]; if(end.location==NSNotFound) return nil; p=NSMaxRange(end); continue;
            }
            if(p+1U<length && [text characterAtIndex:p]=='/' && [text characterAtIndex:p+1U]=='/') {
                NSRange end=[text rangeOfCharacterFromSet:[NSCharacterSet newlineCharacterSet] options:0 range:NSMakeRange(p+2U,length-p-2U)]; if(end.location==NSNotFound) return nil; p=NSMaxRange(end); continue;
            }
            break;
        }
        if(p<length && [text characterAtIndex:p]=='[') return nil;
        if(p>=length || [text characterAtIndex:p]!='=') { if(c=='"') quote=YES; i++; continue; }
        { NSUInteger valueStart=++p; BOOL valueQuote=NO, valueEscape=NO;
          while(p<length) { c=[text characterAtIndex:p]; if(valueQuote) { if(valueEscape) valueEscape=NO; else if(c=='\\') valueEscape=YES; else if(c=='"') valueQuote=NO; } else if(c=='"') valueQuote=YES; else if(c==';') break; p++; }
          if(p>=length || valueQuote) return nil;
          [values addObject:[text substringWithRange:NSMakeRange(valueStart,p-valueStart)]]; i=p+1U; }
    }
    if(quote || block) return nil;
    return values;
}

/* Split only on object terminators outside quoted values and comments. */
static NSArray *PCBuildPBXObjects(NSString *text, BOOL *complete)
{
    NSMutableArray *objects=[NSMutableArray array]; NSMutableString *part=[NSMutableString string];
    NSUInteger i, length=[text length], depth=0U; BOOL quote=NO, escape=NO, block=NO, line=NO, unbalanced=NO;
    if (complete!=NULL) *complete=YES;
    for (i=0U;i<length;i++) {
        unichar c=[text characterAtIndex:i], next=(i+1U<length ? [text characterAtIndex:i+1U] : 0);
        if (block) { if(c=='*' && next=='/') { block=NO; i++; [part appendString:@" "]; } continue; }
        if (line) { if(c=='\n' || c=='\r') { line=NO; [part appendString:@" "]; } continue; }
        if (quote) { [part appendFormat:@"%C",c]; if(escape) escape=NO; else if(c=='\\') escape=YES; else if(c=='"') quote=NO; continue; }
        if (c=='/' && next=='*') { block=YES; i++; continue; }
        if (c=='/' && next=='/') { line=YES; i++; continue; }
        if (c=='"') { quote=YES; [part appendFormat:@"%C",c]; continue; }
        if (c=='{') depth++;
        else if (c=='}') { if(depth==0U) unbalanced=YES; else depth--; }
        if (c=='}') {
            NSUInteger p=i+1U; NSCharacterSet *space=[NSCharacterSet whitespaceAndNewlineCharacterSet];
            while(p<length) {
                unichar a=[text characterAtIndex:p], b=(p+1U<length ? [text characterAtIndex:p+1U] : 0);
                if([space characterIsMember:a]) { p++; continue; }
                if(a=='/' && b=='*') { NSRange end=[text rangeOfString:@"*/" options:0 range:NSMakeRange(p+2U,length-p-2U)]; if(end.location==NSNotFound) { unbalanced=YES; break; } p=NSMaxRange(end); continue; }
                if(a=='/' && b=='/') { NSRange end=[text rangeOfCharacterFromSet:[NSCharacterSet newlineCharacterSet] options:0 range:NSMakeRange(p+2U,length-p-2U)]; if(end.location==NSNotFound) { p=length; break; } p=NSMaxRange(end); continue; }
                break;
            }
            if(p<length && [text characterAtIndex:p]==';') { [objects addObject:[NSString stringWithString:part]]; [part setString:@""]; i=p; continue; }
            if(depth>0U) { unbalanced=YES; [part setString:@""]; continue; }
        }
        [part appendFormat:@"%C",c];
    }
    if ((quote || block || escape || unbalanced || depth!=0U) && complete!=NULL) *complete=NO;
    return objects;
}

/* Parse one assignment without interpreting markers inside quoted text. */
static NSString *PCBuildPBXProperty(NSString *key, NSString *text, BOOL *invalid)
{
    NSUInteger i=0U, n=[text length], k=[key length]; BOOL quote=NO, escape=NO;
    NSCharacterSet *word=[NSCharacterSet characterSetWithCharactersInString:@"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_"];
    NSCharacterSet *space=[NSCharacterSet whitespaceAndNewlineCharacterSet];
    if (invalid!=NULL) *invalid=NO;
    if (k==0U || text==nil) return nil;
    while (i<n) {
        unichar c=[text characterAtIndex:i];
        if (quote) { if(escape) escape=NO; else if(c=='\\') escape=YES; else if(c=='"') quote=NO; i++; continue; }
        if (c=='"') {
            NSUInteger after=i+k+2U;
            if (k+2U<=n-i && [text compare:key options:0 range:NSMakeRange(i+1U,k)]==NSOrderedSame && [text characterAtIndex:i+k+1U]=='"') {
                while(after<n && [space characterIsMember:[text characterAtIndex:after]]) after++;
                if(after<n && [text characterAtIndex:after]=='=') i++;
                else { quote=YES; i++; continue; }
            } else { quote=YES; i++; continue; }
        }
        if (k<=n-i && [text compare:key options:0 range:NSMakeRange(i,k)]==NSOrderedSame &&
            (i==0U || ![word characterIsMember:[text characterAtIndex:i-1U]]) &&
            (i+k==n || ![word characterIsMember:[text characterAtIndex:i+k]])) {
            NSUInteger p=i+k, start; NSMutableString *value;
            if(p<n && [text characterAtIndex:p]=='"') p++;
            while(p<n && [space characterIsMember:[text characterAtIndex:p]]) p++;
            if(p>=n || [text characterAtIndex:p]!='=') { i+=k; continue; }
            p++; while(p<n && [space characterIsMember:[text characterAtIndex:p]]) p++;
            if(p>=n) { if(invalid)*invalid=YES; return nil; }
            if([text characterAtIndex:p]=='"') {
                BOOL closed=NO; value=[NSMutableString string]; p++;
                while(p<n) { c=[text characterAtIndex:p++]; if(c=='"') { closed=YES; break; }
                    if(c=='\\') { if(p>=n) break; c=[text characterAtIndex:p++];
                        if(c=='n') c='\n'; else if(c=='r') c='\r'; else if(c=='t') c='\t'; else if(c!='\\' && c!='"') { if(invalid)*invalid=YES; return nil; } }
                    [value appendFormat:@"%C",c]; }
                if(!closed) { if(invalid)*invalid=YES; return nil; }
                while(p<n && [space characterIsMember:[text characterAtIndex:p]]) p++;
                if(p>=n || [text characterAtIndex:p]!=';') { if(invalid)*invalid=YES; return nil; }
                return value;
            }
            start=p; while(p<n && [text characterAtIndex:p]!=';') p++;
            if(p>=n) { if(invalid)*invalid=YES; return nil; }
            { NSString *plain=[[text substringWithRange:NSMakeRange(start,p-start)] stringByTrimmingCharactersInSet:space];
              if([plain rangeOfCharacterFromSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]].location!=NSNotFound ||
                 [plain rangeOfCharacterFromSet:[NSCharacterSet characterSetWithCharactersInString:@"\\\"={}"]].location!=NSNotFound) { if(invalid)*invalid=YES; return nil; }
              return plain; }
        }
        i++;
    }
    return nil;
}

static NSArray *PCBuildPBXTargets(NSArray *objects, BOOL *partial)
{
    NSMutableArray *targets=[NSMutableArray array];
    for (NSString *object in objects) {
        BOOL invalid=NO;
        NSString *type=PCBuildPBXProperty(@"isa",object,&invalid), *name;
        if(invalid) { if(partial)*partial=YES; continue; }
        if (![type isEqual:@"PBXNativeTarget"] && ![type isEqual:@"PBXAggregateTarget"]) continue;
        name=PCBuildPBXProperty(@"name",object,&invalid);
        if(invalid || [name length]==0U) { if(partial)*partial=YES; continue; }
        if (![targets containsObject:name]) [targets addObject:name];
    }
    [targets sortUsingSelector:@selector(compare:)];
    return targets;
}

@interface PCBuildSystemDiscovery (PCDiscoveryPrivate)
+ (NSArray *)pcTargetNamesAtProject:(NSString *)projectPath error:(NSError **)error partial:(BOOL *)partial;
+ (NSArray *)pcTestTargetsAtProject:(NSString *)projectPath error:(NSError **)error partial:(BOOL *)partial;
+ (NSArray *)pcMakeTestTargetsAtPath:(NSString *)path error:(NSError **)error;
+ (NSDictionary *)pcDiscoverAtRoot:(NSString *)root error:(NSString **)error cause:(PCWorkspaceReadCause *)cause projectErrors:(NSDictionary **)projectErrors;
@end

@implementation PCBuildSystemDiscovery

+ (BOOL)shouldSkipDirectoryNamed:(NSString *)name
{
    if ([name length] == 0)
        return NO;

    return [name isEqualToString:@".git"] ||
           [name isEqualToString:@".svn"] ||
           [name isEqualToString:@"CVS"] ||
           [name isEqualToString:@"build"] ||
           [name isEqualToString:@"DerivedData"] ||
           [name isEqualToString:@"node_modules"];
}

+ (NSString *)cleanPBXValue:(NSString *)value
{
    if (![value isKindOfClass:[NSString class]])
        return nil;

    NSString *clean = [value stringByTrimmingCharactersInSet:
        [NSCharacterSet whitespaceAndNewlineCharacterSet]];

    if ([clean hasSuffix:@";"])
        clean = [clean substringToIndex:[clean length] - 1];

    clean = [clean stringByTrimmingCharactersInSet:
        [NSCharacterSet whitespaceAndNewlineCharacterSet]];

    if ([clean length] >= 2 && [clean hasPrefix:@"\""] && [clean hasSuffix:@"\""])
        clean = [clean substringWithRange:NSMakeRange(1, [clean length] - 2)];

    return clean;
}

+ (BOOL)isConservativeTestTargetName:(NSString *)name
{
    NSString *lower = [name lowercaseString];
    if ([lower length] == 0) return NO;
    if ([lower hasPrefix:@"test"]) return YES;
    /* LT (Haiku W1-23-011): "test"/"tests" ends a target name only as its own word -- after a separator or digit, or capitalised
     * (UnitTests, MyAppTest) -- never as the tail of an ordinary word ("Latest", "Contest"), which was then run as the test suite. */
    {
        NSUInteger len = [name length];
        NSUInteger suffix = ([lower hasSuffix:@"tests"] ? 5U : ([lower hasSuffix:@"test"] ? 4U : 0U));
        if (suffix > 0U && len > suffix) {
            unichar first = [name characterAtIndex:len - suffix];
            unichar before = [name characterAtIndex:len - suffix - 1U];
            BOOL beforeIsLetter = ((before >= 'a' && before <= 'z') || (before >= 'A' && before <= 'Z'));
            if (first == 'T' || !beforeIsLetter) return YES;
        }
    }
    if ([lower rangeOfString:@" test"].location != NSNotFound) return YES;
    if ([lower rangeOfString:@"_test"].location != NSNotFound) return YES;
    if ([lower rangeOfString:@"-test"].location != NSNotFound) return YES;
    return NO;
}

+ (NSString *)pbxPropertyValueForKey:(NSString *)key inObjectText:(NSString *)objectText
{
    return PCBuildPBXProperty(key,objectText,NULL);
}

+ (NSArray *)xcodeTargetNamesAtXcodeProjectPath:(NSString *)projectPath
{
    NSError *error=nil;
    NSArray *targets=[self pcTargetNamesAtProject:projectPath error:&error partial:NULL];
    if (targets==nil) { int e=PCDiscoveryUnderlyingErrno(error); errno=(e ? e : EIO); }
    return targets;
}

+ (NSArray *)pcTargetNamesAtProject:(NSString *)projectPath error:(NSError **)error partial:(BOOL *)partial
{
    NSString *pbxPath = PCBuildDiscoveryProjectFile(projectPath);
    NSString *text; BOOL complete=YES;
    NSArray *objects; BOOL incomplete;
    if ([pbxPath length] == 0U) { struct stat st; NSString *path=[projectPath stringByAppendingPathComponent:@"project.pbxproj"]; int e=(lstat([path fileSystemRepresentation],&st)!=0 ? errno : EIO); if(error)*error=[NSError errorWithDomain:NSPOSIXErrorDomain code:e userInfo:nil]; return nil; }
    text = PCBuildDiscoveryReadBoundTextFile(pbxPath, error);
    if (text == nil) return nil;

    objects = PCBuildPBXObjects(text,&complete);
    incomplete=!complete;
    { NSArray *targets=PCBuildPBXTargets(objects,&incomplete); if(partial!=NULL)*partial=incomplete; return targets; }
}

+ (NSArray *)applicationTargetNamesAtXcodeProjectPath:(NSString *)projectPath
{
    NSString *text=PCBuildDiscoveryReadBoundTextFile(PCBuildDiscoveryProjectFile(projectPath), NULL);
    BOOL complete=YES, partial=NO;
    NSArray *objects;
    NSMutableArray *names;
    if (text==nil) return nil;
    objects=PCBuildPBXObjects(text,&complete);
    names=[NSMutableArray array];
    (void)PCBuildPBXTargets(objects,&partial);
    if (!complete || partial) return nil;
    for (NSString *object in objects) {
        if (![PCBuildPBXProperty(@"isa",object,NULL) isEqual:@"PBXNativeTarget"]) continue;
        NSString *type=[self pbxPropertyValueForKey:@"productType" inObjectText:object];
        NSString *name=[self pbxPropertyValueForKey:@"name" inObjectText:object];
        if ([type length]==0 || [name length]==0) return nil;
        if ([type isEqual:@"com.apple.product-type.application"]) {
            if ([names containsObject:name]) return nil;
            [names addObject:name];
        }
    }
    return names;
}

+ (NSString *)defaultApplicationProductForTarget:(NSString *)target atXcodeProjectPath:(NSString *)projectPath
{
    NSString *text=PCBuildDiscoveryReadBoundTextFile(PCBuildDiscoveryProjectFile(projectPath), NULL);
    BOOL complete=YES, partial=NO;
    NSArray *objects=(text!=nil ? PCBuildPBXObjects(text,&complete) : nil);
    NSArray *targets=PCBuildPBXTargets(objects,&partial);
    if (text==nil || !complete || partial || ![targets containsObject:target]) return nil;
    NSArray *unsupported=[NSArray arrayWithObjects:@"SYMROOT",@"BUILD_DIR",@"BUILD_ROOT",@"CONFIGURATION_BUILD_DIR",@"TARGET_BUILD_DIR",@"BUILT_PRODUCTS_DIR",@"CONFIGURATION_TEMP_DIR",@"OBJROOT",@"DSTROOT",@"EXECUTABLE_NAME",@"WRAPPER_NAME",@"baseConfigurationReference",@".xcconfig",nil];
    for (NSString *key in unsupported) {
        if ([key isEqual:@".xcconfig"]) { if ([text rangeOfString:key].location!=NSNotFound) return nil; continue; }
        NSArray *assignments=PCBuildDiscoveryAssignments(text,key);
        if (assignments==nil || [assignments count]>0U) return nil;
    }
    NSString *reference=nil; NSUInteger count=0;
    for (NSString *object in objects) {
        if (![PCBuildPBXProperty(@"isa",object,NULL) isEqual:@"PBXNativeTarget"] || ![[self pbxPropertyValueForKey:@"name" inObjectText:object] isEqual:target]) continue;
        if (![[self pbxPropertyValueForKey:@"productType" inObjectText:object] isEqual:@"com.apple.product-type.application"]) return nil;
        reference=[self pbxPropertyValueForKey:@"productReference" inObjectText:object]; count++;
    }
    if (count!=1U || [reference length]==0U) return nil;
    NSString *product=nil; count=0;
    for (NSString *object in objects) {
        if (![PCBuildPBXProperty(@"isa",object,NULL) isEqual:@"PBXFileReference"]) continue;
        NSRange token=[object rangeOfString:reference];
        NSRange assignment=[object rangeOfString:@"= {"];
        if (token.location==NSNotFound || assignment.location==NSNotFound || token.location>=assignment.location) continue;
        NSCharacterSet *word=[NSCharacterSet alphanumericCharacterSet];
        if ((token.location>0 && [word characterIsMember:[object characterAtIndex:token.location-1]]) ||
            (NSMaxRange(token)<[object length] && [word characterIsMember:[object characterAtIndex:NSMaxRange(token)]])) continue;
        NSString *path=[self pbxPropertyValueForKey:@"path" inObjectText:object];
        NSString *tree=[self pbxPropertyValueForKey:@"sourceTree" inObjectText:object];
        if (![tree isEqual:@"BUILT_PRODUCTS_DIR"] || ![path isKindOfClass:[NSString class]] || ![[path lastPathComponent] isEqual:path] || [path rangeOfString:@"$"].location!=NSNotFound || ![[[path pathExtension] lowercaseString] isEqual:@"app"]) return nil;
        product=path; count++;
    }
    if (count!=1U) return nil;
    NSString *base=[product stringByDeletingPathExtension];
    NSArray *productSettings=PCBuildDiscoveryAssignments(text,@"PRODUCT_NAME");
    if (productSettings==nil) return nil;
    for (NSString *setting in productSettings) {
        NSString *value=[self cleanPBXValue:setting];
        if (![value isEqual:base] && !([value isEqual:@"$(TARGET_NAME)"] && [target isEqual:base])) return nil;
    }
    return product;
}

+ (NSArray *)testTargetNamesAtXcodeProjectPath:(NSString *)projectPath
{
    return [self pcTestTargetsAtProject:projectPath error:NULL partial:NULL];
}

+ (NSArray *)pcTestTargetsAtProject:(NSString *)projectPath error:(NSError **)error partial:(BOOL *)partial
{
    NSArray *allTargets = [self pcTargetNamesAtProject:projectPath error:error partial:partial];
    if(allTargets==nil) return nil;
    NSMutableArray *targets = [NSMutableArray array];
    NSEnumerator *enumerator = [allTargets objectEnumerator];
    NSString *name = nil;
    while ((name = [enumerator nextObject]) != nil) {
        if ([self isConservativeTestTargetName:name])
            [targets addObject:name];
    }
    return targets;
}

+ (NSArray *)makeTestTargetsAtPath:(NSString *)makefilePath
{
    return [self pcMakeTestTargetsAtPath:makefilePath error:NULL];
}

+ (NSArray *)pcMakeTestTargetsAtPath:(NSString *)makefilePath error:(NSError **)error
{
    NSString *safeMakefile = PCBuildDiscoveryNofollowPath(makefilePath, NSFileTypeRegular);
    NSString *text;
    if ([safeMakefile length] == 0U) { struct stat st; int e=(lstat([makefilePath fileSystemRepresentation],&st)!=0 ? errno : EIO); if(error)*error=[NSError errorWithDomain:NSPOSIXErrorDomain code:e userInfo:nil]; return nil; }
    text = PCBuildDiscoveryReadBoundTextFile(safeMakefile, error);
    if (text == nil) return nil;

    NSMutableArray *targets = [NSMutableArray array];
    NSEnumerator *enumerator = [[text componentsSeparatedByString:@"\n"] objectEnumerator];
    NSString *line = nil;

    while ((line = [enumerator nextObject]) != nil) {
        if ([line length] == 0 || [line characterAtIndex:0] == '\t')
            continue;

        NSString *trimmed = [line stringByTrimmingCharactersInSet:
            [NSCharacterSet whitespaceAndNewlineCharacterSet]];

        if ([trimmed hasPrefix:@"test:"] && ![targets containsObject:@"test"])
            [targets addObject:@"test"];
        else if ([trimmed hasPrefix:@"check:"] && ![targets containsObject:@"check"])
            [targets addObject:@"check"];
    }

    return targets;
}

+ (NSDictionary *)discoverAtWorkspaceRoot:(NSString *)workspaceRoot { return [self discoverAtWorkspaceRoot:workspaceRoot error:NULL cause:NULL]; }
+ (NSDictionary *)discoverAtWorkspaceRoot:(NSString *)workspaceRoot error:(NSString **)error cause:(PCWorkspaceReadCause *)cause
{
    return [self pcDiscoverAtRoot:workspaceRoot error:error cause:cause projectErrors:NULL];
}
+ (NSDictionary *)pcDiscoverAtRoot:(NSString *)workspaceRoot error:(NSString **)error cause:(PCWorkspaceReadCause *)cause projectErrors:(NSDictionary **)errorsOut
{
    if(error)*error=nil; if(cause)*cause=PCWorkspaceReadUnknown;
    if ([workspaceRoot length] == 0)
        return [NSDictionary dictionary];

    NSString *root = PCBuildDiscoveryCanonicalWorkspaceRoot(workspaceRoot);
    if ([root length] == 0U) { struct stat st; NSString *candidate=[[workspaceRoot stringByStandardizingPath] stringByResolvingSymlinksInPath]; int rc=lstat([candidate fileSystemRepresentation],&st), e=errno; if(cause)*cause=(rc!=0 && (e==EACCES || e==EPERM) ? PCWorkspaceReadEnvironment : PCWorkspaceReadHost); if(error)*error=[NSString stringWithFormat:@"Cannot bind workspace root %@ (%s)",candidate,(rc!=0 ? strerror(e) : "not an owned directory")]; return nil; }

    NSFileManager *fm = [NSFileManager defaultManager];
    NSMutableArray *xcodeProjects = [NSMutableArray array];
    NSMutableDictionary *projectErrors = [NSMutableDictionary dictionary];
    NSMutableArray *makefiles = [NSMutableArray array];
    NSMutableArray *configureScripts = [NSMutableArray array];
    NSMutableArray *cmakeFiles = [NSMutableArray array];
    NSMutableArray *jamFiles = [NSMutableArray array];
    NSMutableArray *buildScripts = [NSMutableArray array];
    NSMutableArray *documents = [NSMutableArray array];
    NSMutableArray *testScripts = [NSMutableArray array];

    NSMutableArray *pending=[NSMutableArray arrayWithObject:[NSDictionary dictionaryWithObject:@"" forKey:@"path"]];
    NSString *partialError=nil;
    PCWorkspaceReadCause partialCause=PCWorkspaceReadUnknown;
    while ([pending count]>0U) {
        NSDictionary *queued=[[[pending lastObject] retain] autorelease]; [pending removeLastObject]; NSString *directory=[queued objectForKey:@"path"];
        NSString *directoryPath=([directory length] ? [root stringByAppendingPathComponent:directory] : root);
        struct stat before,after;
        NSArray *inventories=[NSArray arrayWithObjects:xcodeProjects,makefiles,configureScripts,cmakeFiles,jamFiles,buildScripts,documents,testScripts,pending,nil];
        NSMutableArray *counts=[NSMutableArray array];
        for (NSMutableArray *inventory in inventories) [counts addObject:[NSNumber numberWithUnsignedInteger:[inventory count]]];
        if(lstat([directoryPath fileSystemRepresentation],&before)!=0 || !S_ISDIR(before.st_mode)) { int e=errno; if ([directory length]==0U) { if(cause)*cause=((e==EACCES || e==EPERM)?PCWorkspaceReadEnvironment:PCWorkspaceReadHost); if(error)*error=[NSString stringWithFormat:@"Cannot examine %@ (%s)",directoryPath,strerror(e)]; return nil; } if(partialError==nil) { partialError=[NSString stringWithFormat:@"Cannot examine %@ (%s)",directoryPath,strerror(e)]; partialCause=((e==EACCES || e==EPERM)?PCWorkspaceReadEnvironment:PCWorkspaceReadHost); } continue; }
        if ([queued objectForKey:@"dev"]!=nil && (before.st_dev!=(dev_t)[[queued objectForKey:@"dev"] unsignedLongLongValue] || before.st_ino!=(ino_t)[[queued objectForKey:@"ino"] unsignedLongLongValue])) { if(partialError==nil) { partialError=[NSString stringWithFormat:@"Directory changed before discovery: %@",directoryPath]; partialCause=PCWorkspaceReadHost; } continue; }
        NSError *listError=nil; NSArray *names=[fm contentsOfDirectoryAtPath:directoryPath error:&listError];
        if(names==nil) { int e=PCDiscoveryUnderlyingErrno(listError); NSString *message=[NSString stringWithFormat:@"Cannot list %@: %@",directoryPath,([listError localizedDescription] ?: @"unknown")]; if([directory length]==0U) { if(cause)*cause=((e==EACCES || e==EPERM)?PCWorkspaceReadEnvironment:PCWorkspaceReadHost); if(error)*error=message; return nil; } if(partialError==nil) { partialError=message; partialCause=((e==EACCES || e==EPERM)?PCWorkspaceReadEnvironment:PCWorkspaceReadHost); } continue; }
        if(lstat([directoryPath fileSystemRepresentation],&after)!=0 || !S_ISDIR(after.st_mode) || before.st_dev!=after.st_dev || before.st_ino!=after.st_ino || before.st_mtimespec.tv_sec!=after.st_mtimespec.tv_sec || before.st_mtimespec.tv_nsec!=after.st_mtimespec.tv_nsec || before.st_ctimespec.tv_sec!=after.st_ctimespec.tv_sec || before.st_ctimespec.tv_nsec!=after.st_ctimespec.tv_nsec) {
            NSString *message=[NSString stringWithFormat:@"Directory changed during discovery: %@",directoryPath];
            if([directory length]==0U) { if(error)*error=message; if(cause)*cause=PCWorkspaceReadHost; return nil; }
            if(partialError==nil) { partialError=message; partialCause=PCWorkspaceReadHost; } continue;
        }
        for (NSString *name in names) {
        NSString *relative=([directory length] ? [directory stringByAppendingPathComponent:name] : name);
        NSString *full=[root stringByAppendingPathComponent:relative]; struct stat entry;
        if(lstat([full fileSystemRepresentation],&entry)!=0) { int e=errno; if(partialError==nil) { partialError=[NSString stringWithFormat:@"Cannot examine %@ (%s)",full,strerror(e)]; partialCause=((e==EACCES || e==EPERM)?PCWorkspaceReadEnvironment:PCWorkspaceReadHost); } continue; }
        if(S_ISLNK(entry.st_mode)) continue;
        BOOL isDirectory=S_ISDIR(entry.st_mode);
        NSString *owned=PCBuildDiscoveryOwnedWorkspacePath(root,full,(isDirectory ? NSFileTypeDirectory : NSFileTypeRegular));
        if([owned length]==0U) { if(!S_ISREG(entry.st_mode) && !isDirectory) continue; if(partialError==nil) { partialError=[NSString stringWithFormat:@"Cannot bind %@",full]; partialCause=PCWorkspaceReadHost; } continue; }
        if(isDirectory) {
            if([self shouldSkipDirectoryNamed:name]) continue;
            if([[[name pathExtension] lowercaseString] isEqualToString:@"xcodeproj"]) {
                NSString *projectFile=PCBuildDiscoveryProjectFile(owned);
                if(projectFile!=nil) [xcodeProjects addObject:relative];
                else { struct stat metadata; NSString *path=[owned stringByAppendingPathComponent:@"project.pbxproj"]; if(lstat([path fileSystemRepresentation],&metadata)!=0) { int e=errno; if(e!=ENOENT && e!=ENOTDIR && partialError==nil) { partialError=[NSString stringWithFormat:@"Cannot examine %@ (%s)",path,strerror(e)]; partialCause=((e==EACCES || e==EPERM)?PCWorkspaceReadEnvironment:PCWorkspaceReadHost); } } }
            }
            else [pending addObject:[NSDictionary dictionaryWithObjectsAndKeys:relative,@"path",[NSNumber numberWithUnsignedLongLong:entry.st_dev],@"dev",[NSNumber numberWithUnsignedLongLong:entry.st_ino],@"ino",nil]];
            continue;
        }
        NSString *lowerName = [name lowercaseString];

        if ([name isEqualToString:@"Makefile"] ||
            [name isEqualToString:@"makefile"] ||
            [name isEqualToString:@"GNUmakefile"]) {
            [makefiles addObject:relative];
        }
        else if ([name isEqualToString:@"configure"]) {
            [configureScripts addObject:relative];
        }
        else if ([name isEqualToString:@"CMakeLists.txt"]) {
            [cmakeFiles addObject:relative];
        }
        else if ([name isEqualToString:@"Jamfile"] ||
                 [name isEqualToString:@"Jamroot"]) {
            [jamFiles addObject:relative];
        }
        else if ([name isEqualToString:@"build.sh"] ||
                 [name isEqualToString:@"Build.sh"]) {
            [buildScripts addObject:relative];
        }
        else if ([name isEqualToString:@"README"] ||
                 [name hasPrefix:@"README."] ||
                 [name isEqualToString:@"INSTALL"] ||
                 [name hasPrefix:@"INSTALL."]) {
            [documents addObject:relative];
        }

        if ([lowerName isEqualToString:@"test.sh"] ||
            [lowerName isEqualToString:@"tests.sh"] ||
            [lowerName isEqualToString:@"run_tests.sh"] ||
            [lowerName isEqualToString:@"run-tests.sh"] ||
            [lowerName isEqualToString:@"runtests.sh"]) {
            [testScripts addObject:relative];
        }
        }
        if(lstat([directoryPath fileSystemRepresentation],&after)!=0 || !S_ISDIR(after.st_mode) || before.st_dev!=after.st_dev || before.st_ino!=after.st_ino || before.st_mtimespec.tv_sec!=after.st_mtimespec.tv_sec || before.st_mtimespec.tv_nsec!=after.st_mtimespec.tv_nsec || before.st_ctimespec.tv_sec!=after.st_ctimespec.tv_sec || before.st_ctimespec.tv_nsec!=after.st_ctimespec.tv_nsec) { NSString *message=[NSString stringWithFormat:@"Directory changed during discovery: %@",directoryPath]; NSUInteger i; if([directory length]==0U) { if(error)*error=message; if(cause)*cause=PCWorkspaceReadHost; return nil; } for(i=0U;i<[inventories count];i++) { NSMutableArray *inventory=[inventories objectAtIndex:i]; NSUInteger n=[[counts objectAtIndex:i] unsignedIntegerValue]; if([inventory count]>n) [inventory removeObjectsInRange:NSMakeRange(n,[inventory count]-n)]; } if(partialError==nil) { partialError=message; partialCause=PCWorkspaceReadHost; } }
    }

    [xcodeProjects sortUsingSelector:@selector(compare:)];
    [makefiles sortUsingSelector:@selector(compare:)];
    [configureScripts sortUsingSelector:@selector(compare:)];
    [cmakeFiles sortUsingSelector:@selector(compare:)];
    [jamFiles sortUsingSelector:@selector(compare:)];
    [buildScripts sortUsingSelector:@selector(compare:)];
    [documents sortUsingSelector:@selector(compare:)];
    [testScripts sortUsingSelector:@selector(compare:)];

    NSMutableArray *xcodeTestTargets = [NSMutableArray array];
    NSEnumerator *projectEnumerator = [xcodeProjects objectEnumerator];
    NSString *projectRelative = nil;
    while ((projectRelative = [projectEnumerator nextObject]) != nil) {
        NSString *projectPath = [root stringByAppendingPathComponent:projectRelative];
        NSError *metadataError=nil;
        BOOL targetPartial=NO;
        NSArray *targetNames = [self pcTestTargetsAtProject:projectPath error:&metadataError partial:&targetPartial];
        if(targetPartial && partialError==nil) { partialError=[NSString stringWithFormat:@"Xcode target inventory is incomplete: %@",projectPath]; partialCause=PCWorkspaceReadHost; }
        if(targetNames==nil) { int e=PCDiscoveryUnderlyingErrno(metadataError); NSString *message=[NSString stringWithFormat:@"Cannot read Xcode project: %@",projectPath]; PCWorkspaceReadCause c=((e==EACCES || e==EPERM)?PCWorkspaceReadEnvironment:PCWorkspaceReadHost); [projectErrors setObject:[NSDictionary dictionaryWithObjectsAndKeys:message,@"error",[NSNumber numberWithInt:c],@"cause",nil] forKey:projectRelative]; if(partialError==nil) { partialError=message; partialCause=c; } continue; }
        NSEnumerator *targetEnumerator = [targetNames objectEnumerator];
        NSString *targetName = nil;
        while ((targetName = [targetEnumerator nextObject]) != nil) {
            [xcodeTestTargets addObject:[NSDictionary dictionaryWithObjectsAndKeys:
                projectRelative, @"project",
                targetName, @"target",
                nil]];
        }
    }

    NSMutableArray *makeTestTargets = [NSMutableArray array];
    NSEnumerator *makeEnumerator = [makefiles objectEnumerator];
    NSString *makeRelative = nil;
    while ((makeRelative = [makeEnumerator nextObject]) != nil) {
        NSString *makePath = [root stringByAppendingPathComponent:makeRelative];
        NSError *metadataError=nil;
        NSArray *targetNames = [self pcMakeTestTargetsAtPath:makePath error:&metadataError];
        if(targetNames==nil) { int e=PCDiscoveryUnderlyingErrno(metadataError); if(partialError==nil) { partialError=[NSString stringWithFormat:@"Cannot read makefile: %@",makePath]; partialCause=((e==EACCES || e==EPERM)?PCWorkspaceReadEnvironment:PCWorkspaceReadHost); } continue; }
        NSEnumerator *targetEnumerator = [targetNames objectEnumerator];
        NSString *targetName = nil;
        while ((targetName = [targetEnumerator nextObject]) != nil) {
            [makeTestTargets addObject:[NSDictionary dictionaryWithObjectsAndKeys:
                makeRelative, @"makefile",
                targetName, @"target",
                nil]];
        }
    }

    NSString *primary = @"none";

    if ([xcodeProjects count] > 0)
        primary = @"xcode";
    else if ([makefiles count] > 0)
        primary = @"make";
    else if ([configureScripts count] > 0)
        primary = @"configure";
    else if ([cmakeFiles count] > 0)
        primary = @"cmake";
    else if ([jamFiles count] > 0)
        primary = @"jam";

    if (error != NULL) *error=partialError;
    if (cause != NULL && partialError != nil) *cause=partialCause;
    if (errorsOut != NULL) *errorsOut=[NSDictionary dictionaryWithDictionary:projectErrors];
    return [NSDictionary dictionaryWithObjectsAndKeys:
        root, @"workspace_root",
        [NSNumber numberWithBool:(partialError==nil)], @"discovery_complete",
        (partialError ?: @""), @"discovery_error",
        (partialError != nil && [primary isEqual:@"none"] ? @"unavailable" : primary), @"primary_build_system",
        xcodeProjects, @"xcode_projects",
        makefiles, @"makefiles",
        configureScripts, @"configure_scripts",
        cmakeFiles, @"cmake_files",
        jamFiles, @"jam_files",
        buildScripts, @"build_scripts",
        documents, @"build_documents",
        xcodeTestTargets, @"xcode_test_targets",
        testScripts, @"test_scripts",
        makeTestTargets, @"make_test_targets",
        nil];
}

+ (NSString *)preferredXcodeProjectAtWorkspaceRoot:(NSString *)workspaceRoot error:(NSString **)error cause:(PCWorkspaceReadCause *)cause
{
    NSString *partialError=nil; PCWorkspaceReadCause partialCause=PCWorkspaceReadUnknown;
    NSDictionary *projectErrors=nil;
    NSDictionary *report = [self pcDiscoverAtRoot:workspaceRoot error:&partialError cause:&partialCause projectErrors:&projectErrors];
    NSString *preferred=PCBuildPreferredFromReport(report);
    if(error)*error=nil;
    if(report==nil) { if(error)*error=partialError; if(cause)*cause=partialCause; return nil; }
    if (preferred != nil) {
        NSString *root=[report objectForKey:@"workspace_root"];
        NSString *relative=[preferred substringFromIndex:[root length]+1U];
        NSDictionary *failed=[projectErrors objectForKey:relative];
        NSError *readError=nil; NSString *pbx=[preferred stringByAppendingPathComponent:@"project.pbxproj"];
        if(failed!=nil) { if(error)*error=[failed objectForKey:@"error"]; if(cause)*cause=(PCWorkspaceReadCause)[[failed objectForKey:@"cause"] intValue]; return nil; }
        if ([self pcTargetNamesAtProject:preferred error:&readError partial:NULL]==nil) {
            int e=PCDiscoveryUnderlyingErrno(readError); if(error)*error=[NSString stringWithFormat:@"Cannot read selected project: %@",pbx]; if(cause)*cause=((e==EACCES || e==EPERM)?PCWorkspaceReadEnvironment:PCWorkspaceReadHost); return nil;
        }
    } else if ([[report objectForKey:@"discovery_complete"] isEqual:[NSNumber numberWithBool:NO]]) {
        if(error)*error=partialError; if(cause)*cause=partialCause;
    } else if ([[report objectForKey:@"xcode_projects"] count]>0U) { if(error)*error=@"The selected project changed or became unavailable."; if(cause)*cause=PCWorkspaceReadUnknown; }
    return preferred;
}

+ (NSString *)ownedRegularFileAtWorkspaceRoot:(NSString *)workspaceRoot
                                 relativePath:(NSString *)relativePath
{
    NSString *root = PCBuildDiscoveryCanonicalWorkspaceRoot(workspaceRoot);
    if ([root length] == 0U || ![relativePath isKindOfClass:[NSString class]] ||
        [relativePath length] == 0U || [relativePath isAbsolutePath]) return nil;

    NSArray *components = [relativePath pathComponents];
    if ([components count] == 0U) return nil;

    NSEnumerator *enumerator = [components objectEnumerator];
    NSString *component = nil;
    while ((component = [enumerator nextObject]) != nil) {
        if ([component length] == 0U || [component isEqualToString:@"."] ||
            [component isEqualToString:@".."] ||
            ![[component lastPathComponent] isEqualToString:component]) return nil;
    }

    return PCBuildDiscoveryOwnedWorkspacePath(root,
        [root stringByAppendingPathComponent:relativePath], NSFileTypeRegular);
}

+ (NSDictionary *)preferredTestInvocationAtWorkspaceRoot:(NSString *)workspaceRoot error:(NSString **)error cause:(PCWorkspaceReadCause *)cause
{
    NSString *partialError=nil; PCWorkspaceReadCause partialCause=PCWorkspaceReadUnknown;
    NSDictionary *report = [self pcDiscoverAtRoot:workspaceRoot error:&partialError cause:&partialCause projectErrors:NULL];
    NSString *root = [report objectForKey:@"workspace_root"];
    if(error)*error=nil;
    if ([root length] == 0) { if(error)*error=partialError; if(cause)*cause=partialCause; return nil; }

    NSArray *xcodeTargets = [report objectForKey:@"xcode_test_targets"];
    NSString *preferredProject = PCBuildPreferredFromReport(report);
    NSString *preferredRelative = nil;
    if ([preferredProject length] > 0)
        preferredRelative = [preferredProject substringFromIndex:[root length] + 1];

    NSDictionary *selectedTarget = nil;
    NSEnumerator *targetEnumerator = [xcodeTargets objectEnumerator];
    NSDictionary *candidate = nil;
    while ((candidate = [targetEnumerator nextObject]) != nil) {
        if (preferredRelative != nil &&
            [[candidate objectForKey:@"project"] isEqualToString:preferredRelative]) {
            selectedTarget = candidate;
            break;
        }
        if (selectedTarget == nil)
            selectedTarget = candidate;
    }

    if (selectedTarget != nil) {
        NSString *selectedProject = PCBuildDiscoveryOwnedWorkspacePath(root,
            [root stringByAppendingPathComponent:[selectedTarget objectForKey:@"project"]],
            NSFileTypeDirectory);
        NSError *selectedError=nil;
        NSArray *selectedNames;
        if ([selectedProject length] == 0U) { if(error)*error=@"The selected test project is unavailable."; if(cause)*cause=PCWorkspaceReadUnknown; return nil; }
        selectedNames=[self pcTestTargetsAtProject:selectedProject error:&selectedError partial:NULL];
        if(selectedNames==nil || ![selectedNames containsObject:[selectedTarget objectForKey:@"target"]]) { int e=PCDiscoveryUnderlyingErrno(selectedError); if(error)*error=@"The selected test project metadata is unavailable or changed."; if(cause)*cause=((e==EACCES || e==EPERM)?PCWorkspaceReadEnvironment:PCWorkspaceReadHost); return nil; }
        return [NSDictionary dictionaryWithObjectsAndKeys:
            @"xcode_target", @"mechanism",
            selectedProject, @"project_path",
            [selectedTarget objectForKey:@"target"], @"target",
            @"Debug", @"configuration",
            @"Conservatively discovered Xcode test-like target; xcodebuild executes the project's own build/test phases.", @"evidence",
            nil];
    }

    NSArray *scripts = [report objectForKey:@"test_scripts"];
    if ([scripts count] > 0) {
        NSString *relativeScript = [scripts objectAtIndex:0];
        NSString *scriptPath = PCBuildDiscoveryOwnedWorkspacePath(root,
            [root stringByAppendingPathComponent:relativeScript], NSFileTypeRegular);
        if ([scriptPath length] == 0U) { if(error)*error=@"The selected test script is unavailable."; if(cause)*cause=PCWorkspaceReadUnknown; return nil; }
        return [NSDictionary dictionaryWithObjectsAndKeys:
            @"shell_script", @"mechanism",
            @"/bin/sh", @"executable",
            [NSArray arrayWithObject:scriptPath], @"arguments",
            [scriptPath stringByDeletingLastPathComponent], @"working_directory",
            relativeScript, @"script",
            @"Conservatively discovered project test script by conventional test filename.", @"evidence",
            nil];
    }

    NSArray *makeTargets = [report objectForKey:@"make_test_targets"];
    if ([makeTargets count] > 0) {
        NSDictionary *makeTest = [makeTargets objectAtIndex:0];
        NSString *makefileRelative = [makeTest objectForKey:@"makefile"];
        NSString *makefilePath = PCBuildDiscoveryOwnedWorkspacePath(root,
            [root stringByAppendingPathComponent:makefileRelative], NSFileTypeRegular);
        /* RC584 WO-16 (I-16.1): a root Makefile's directory IS the canonical root, which PCBuildDiscoveryOwnedWorkspacePath (strict
         * "root/" prefix, at least one component) must keep refusing for every other caller.  The Makefile path above has
         * just passed the full per-component, no-symlink, type check, so its parent is either the root itself (canonical and
         * no-follow by construction of `root`) or a directory that check already walked. */
        NSString *makeParent = [makefilePath stringByDeletingLastPathComponent];
        NSString *canonicalRoot = PCBuildDiscoveryCanonicalWorkspaceRoot(root);
        NSString *makeDirectory = ([canonicalRoot length] > 0U && [makeParent isEqualToString:canonicalRoot] ? canonicalRoot :
            PCBuildDiscoveryOwnedWorkspacePath(root, makeParent, NSFileTypeDirectory));
        NSError *selectedError=nil; NSArray *selectedNames;
        if ([makefilePath length] == 0U || [makeDirectory length] == 0U) { if(error)*error=@"The selected test makefile is unavailable."; if(cause)*cause=PCWorkspaceReadUnknown; return nil; }
        selectedNames=[self pcMakeTestTargetsAtPath:makefilePath error:&selectedError];
        if(selectedNames==nil || ![selectedNames containsObject:[makeTest objectForKey:@"target"]]) { int e=PCDiscoveryUnderlyingErrno(selectedError); if(error)*error=@"The selected test makefile metadata is unavailable or changed."; if(cause)*cause=((e==EACCES || e==EPERM)?PCWorkspaceReadEnvironment:PCWorkspaceReadHost); return nil; }
        return [NSDictionary dictionaryWithObjectsAndKeys:
            @"make_target", @"mechanism",
            @"/usr/bin/make", @"executable",
            [NSArray arrayWithObjects:@"-f", [makefilePath lastPathComponent], [makeTest objectForKey:@"target"], nil], @"arguments",
            makeDirectory, @"working_directory",
            makefileRelative, @"makefile",
            [makeTest objectForKey:@"target"], @"target",
            @"Conservatively discovered Makefile test/check target.", @"evidence",
            nil];
    }

    if ([[report objectForKey:@"discovery_complete"] isEqual:[NSNumber numberWithBool:NO]]) {
        if(error)*error=partialError; if(cause)*cause=partialCause;
    }
    return nil;
}

@end
