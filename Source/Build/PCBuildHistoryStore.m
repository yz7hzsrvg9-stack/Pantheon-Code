#import "PCBuildHistoryStore.h"
#import "../Stage16/PCIdentityBridge.h"
#import "../Workspace/PCWorkspaceIdentity.h"
#import <CommonCrypto/CommonDigest.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include "../Workspace/PCTextStreamCore.h"
#include "../Changes/PCDurableFile.h"   /* G5C9 WP-2: the one durable writer for retained state */

static NSString *PCBuildHistoryErrorDomain = @"PantheonCode.BuildHistory";

static NSError *PCBuildHistoryError(NSInteger code, NSString *message)
{
    return [NSError errorWithDomain:PCBuildHistoryErrorDomain
                               code:code
                           userInfo:[NSDictionary dictionaryWithObject:
        (message != nil ? message : @"Build history error.")
                                                      forKey:NSLocalizedDescriptionKey]];
}

/* Distinguish an absent Builds child from a history that cannot be proved. */
static NSString *PCBuildHistoryReadableRoot(NSString *workspaceRoot, NSInteger absentCode, NSError **error)
{
    NSError *ownerError=nil;
    NSString *root=[PCWorkspaceIdentity ownedHistoryDirectoryForWorkspaceRoot:workspaceRoot childName:@"Builds" createIfMissing:NO error:&ownerError];
    if ([root length]>0U) return root;
    if (ownerError!=nil) { if(error) *error=PCBuildHistoryError(15,[ownerError localizedDescription]); return nil; }
    NSError *historyError=nil;
    NSString *history=[PCWorkspaceIdentity historyRootForWorkspaceRoot:workspaceRoot error:&historyError];
    struct stat st;
    if ([history length]>0U && lstat([[history stringByAppendingPathComponent:@"Builds"] fileSystemRepresentation],&st)!=0 && errno==ENOENT) {
        if(error) *error=PCBuildHistoryError(absentCode,@"No owned build history is available for this workspace.");
    } else if(error) *error=PCBuildHistoryError(15,(historyError!=nil?[historyError localizedDescription]:@"The durable build history is unavailable or not an owned directory."));
    return nil;
}

static NSString *PCBuildHistoryExistingContainedPath(NSString *root, id value)
{
    return PCWorkspaceIdentityExistingRegularDescendant(root,value);
}

static NSString *PCBuildHistoryOwnedRegularChild(NSString *root, id name, BOOL allowMissing)
{
    return PCWorkspaceIdentityRegularChild(root,name,allowMissing);
}

static BOOL PCBuildHistoryTypedTrue(NSDictionary *record, NSString *key)
{
    id value = [record objectForKey:key];
    return ([value isKindOfClass:[NSNumber class]] && [value boolValue]);
}

static BOOL PCBuildHistoryTypedFalse(NSDictionary *record, NSString *key)
{
    id value = [record objectForKey:key];
    return ([value isKindOfClass:[NSNumber class]] && ![value boolValue]);
}

static BOOL PCBuildHistoryHexSHA256(id value)
{
    if (![value isKindOfClass:[NSString class]] || [(NSString *)value length] != 64U) return NO;
    NSString *lower = [(NSString *)value lowercaseString];
    NSCharacterSet *invalid = [[NSCharacterSet characterSetWithCharactersInString:@"0123456789abcdef"] invertedSet];
    return ([lower rangeOfCharacterFromSet:invalid].location == NSNotFound);
}


static NSData *PCBuildHistoryReadBoundTail(NSString *path, NSUInteger maxBytes, BOOL *truncated)
{
    struct stat before, opened, after, named; int descriptor; unsigned long long length,start,readStart,target,totalRead=0ULL; NSMutableData *data; unsigned char buffer[65536];
    if (truncated != NULL) *truncated=NO; if (![path isKindOfClass:[NSString class]] || [path length]==0U) return nil; if (maxBytes==0U) maxBytes=131072U;
    if (lstat([path fileSystemRepresentation], &before)!=0 || !S_ISREG(before.st_mode)) return nil; descriptor=open([path fileSystemRepresentation], O_RDONLY|O_NOFOLLOW|O_NONBLOCK); if (descriptor<0) return nil;
    if (fstat(descriptor, &opened)!=0 || !S_ISREG(opened.st_mode) || before.st_dev != opened.st_dev || before.st_ino != opened.st_ino || opened.st_size<0) { (void)close(descriptor); return nil; }
    length=(unsigned long long)opened.st_size; start=(length>(unsigned long long)maxBytes ? length-(unsigned long long)maxBytes : 0ULL); readStart=(start>3ULL ? start-3ULL : 0ULL); target=length-readStart; if (truncated != NULL) *truncated=(start>0ULL);
    if (target>(unsigned long long)NSUIntegerMax || lseek(descriptor, (off_t)readStart, SEEK_SET)<0) { (void)close(descriptor); return nil; } data=[NSMutableData dataWithCapacity:(NSUInteger)target];
    while (totalRead<target) { size_t wanted=sizeof(buffer); unsigned long long remaining=target-totalRead; if (remaining<(unsigned long long)wanted) wanted=(size_t)remaining; ssize_t count=read(descriptor,buffer,wanted); if (count>0) { [data appendBytes:buffer length:(NSUInteger)count]; totalRead+=(unsigned long long)count; continue; } if (count==0) break; if (errno==EINTR) continue; (void)close(descriptor); return nil; }
    if (fstat(descriptor, &after)!=0 || !S_ISREG(after.st_mode) || opened.st_dev != after.st_dev || opened.st_ino != after.st_ino || opened.st_size != after.st_size || totalRead != target || lstat([path fileSystemRepresentation],&named)!=0 || !S_ISREG(named.st_mode) || named.st_dev!=opened.st_dev || named.st_ino!=opened.st_ino || named.st_size!=opened.st_size) { (void)close(descriptor); return nil; } (void)close(descriptor); { NSUInteger cut=pc_ts_utf8_safe_tail_start([data bytes],[data length],(size_t)(start-readStart)); return [data subdataWithRange:NSMakeRange(cut,[data length]-cut)]; }
}

static NSDictionary *PCBuildHistoryReadBoundDictionaryPropertyList(NSString *path)
{
    BOOL truncated = NO;
    NSData *data = PCBuildHistoryReadBoundTail(path, NSUIntegerMax, &truncated);
    if (data == nil || truncated) return nil;
    id value = [NSPropertyListSerialization propertyListFromData:data
        mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL];
    return ([value isKindOfClass:[NSDictionary class]] ? value : nil);
}

static NSString *PCBuildHistorySHA256ForRegularFile(NSString *path)
{
    struct stat before;
    struct stat opened;
    struct stat after;
    int descriptor;
    CC_SHA256_CTX context;
    unsigned char buffer[64U * 1024U];
    unsigned long long totalRead = 0ULL;
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    NSMutableString *hex;
    unsigned int i;

    if (![path isKindOfClass:[NSString class]] || [path length] == 0U) return nil;
    if (lstat([path fileSystemRepresentation], &before) != 0 ||
        !S_ISREG(before.st_mode)) return nil;

    descriptor = open([path fileSystemRepresentation], O_RDONLY);
    if (descriptor < 0) return nil;
    if (fstat(descriptor, &opened) != 0 ||
        !S_ISREG(opened.st_mode) ||
        before.st_dev != opened.st_dev ||
        before.st_ino != opened.st_ino ||
        opened.st_size < 0) {
        (void)close(descriptor);
        return nil;
    }

    CC_SHA256_Init(&context);
    while (YES) {
        ssize_t count = read(descriptor, buffer, sizeof(buffer));
        if (count > 0) {
            CC_SHA256_Update(&context, buffer, (CC_LONG)count);
            totalRead += (unsigned long long)count;
            continue;
        }
        if (count == 0) break;
        if (errno == EINTR) continue;
        (void)close(descriptor);
        return nil;
    }

    if (fstat(descriptor, &after) != 0 ||
        !S_ISREG(after.st_mode) ||
        opened.st_dev != after.st_dev ||
        opened.st_ino != after.st_ino ||
        opened.st_size != after.st_size ||
        totalRead != (unsigned long long)opened.st_size) {
        (void)close(descriptor);
        return nil;
    }
    (void)close(descriptor);

    CC_SHA256_Final(digest, &context);
    hex = [NSMutableString stringWithCapacity:(CC_SHA256_DIGEST_LENGTH * 2U)];
    for (i = 0U; i < CC_SHA256_DIGEST_LENGTH; i++) [hex appendFormat:@"%02x", digest[i]];
    return hex;
}

static NSString *PCBuildHistoryCanonicalWorkspace(NSString *workspaceRoot)
{
    if (![workspaceRoot isKindOfClass:[NSString class]] || [workspaceRoot length] == 0U) return nil;
    NSString *canonical = [PCWorkspaceIdentity canonicalWorkspaceRoot:workspaceRoot];
    NSDictionary *attributes = [[NSFileManager defaultManager] fileAttributesAtPath:canonical traverseLink:NO];
    if (![[attributes objectForKey:NSFileType] isEqualToString:NSFileTypeDirectory]) return nil;
    return canonical;
}

static NSString *PCBuildHistoryBuildRoot(NSString *workspaceRoot, BOOL allowMissing)
{
    NSString *canonical = PCBuildHistoryCanonicalWorkspace(workspaceRoot);
    if ([canonical length] == 0U) return nil;
    NSString *buildRoot = [[canonical stringByAppendingPathComponent:@"build"] stringByStandardizingPath];
    NSDictionary *attributes = [[NSFileManager defaultManager] fileAttributesAtPath:buildRoot traverseLink:NO];
    if (attributes == nil) return (allowMissing ? buildRoot : nil);
    if (![[attributes objectForKey:NSFileType] isEqualToString:NSFileTypeDirectory]) return nil;
    NSString *resolved = [[buildRoot stringByResolvingSymlinksInPath] stringByStandardizingPath];
    return ([resolved isEqualToString:buildRoot] ? buildRoot : nil);
}

static NSString *PCBuildHistoryQualifiedBuildPath(NSString *workspaceRoot, id value, NSString *requiredType)
{
    if (![value isKindOfClass:[NSString class]] || [(NSString *)value length] == 0U ||
        ![(NSString *)value isAbsolutePath]) return nil;
    NSString *buildRoot = PCBuildHistoryBuildRoot(workspaceRoot, NO);
    if ([buildRoot length] == 0U) return nil;
    NSString *candidate = [(NSString *)value stringByStandardizingPath];
    NSString *prefix = [buildRoot hasSuffix:@"/"] ? buildRoot : [buildRoot stringByAppendingString:@"/"];
    if (![candidate hasPrefix:prefix]) return nil;
    NSString *relative = [candidate substringFromIndex:[prefix length]];
    NSArray *components = [relative pathComponents];
    if ([components count] == 0U) return nil;
    NSString *cursor = buildRoot;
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

/* Confirm the exact surviving receipt before it can grant authority. */
static BOOL PCBuildHistoryConfirmRecordAtRoot(NSDictionary *record, NSString *root)
{
    NSString *identifier=[record objectForKey:@"build_identifier"];
    if (![identifier isKindOfClass:[NSString class]] || ![[identifier lastPathComponent] isEqual:identifier]) return NO;
    NSString *path=PCBuildHistoryOwnedRegularChild(root,[identifier stringByAppendingPathExtension:@"plist"],NO);
    if (path==nil) return NO;
    int fd=open([path fileSystemRepresentation],O_RDONLY | O_NOFOLLOW); struct stat before, after, named;
    BOOL ok=(fd>=0 && fstat(fd,&before)==0 && S_ISREG(before.st_mode) && fsync(fd)==0 &&
        pc_df_sync_parent_directory([path fileSystemRepresentation])==0 && fstat(fd,&after)==0 &&
        lstat([path fileSystemRepresentation],&named)==0 && before.st_dev==after.st_dev && before.st_ino==after.st_ino &&
        before.st_dev==named.st_dev && before.st_ino==named.st_ino && before.st_size==after.st_size);
    if (fd>=0) close(fd);
    return ok && [record isEqual:PCBuildHistoryReadBoundDictionaryPropertyList(path)];
}

static BOOL PCBuildHistoryConfirmRecord(NSDictionary *record, NSString *workspaceRoot)
{
    return PCBuildHistoryConfirmRecordAtRoot(record,PCBuildHistoryReadableRoot(workspaceRoot,11,NULL));
}

/* Relocation changes the containing owner paths, never the retained receipt. */
static NSDictionary *PCBuildHistoryResolvedRecord(NSDictionary *record, NSString *workspaceRoot)
{
    NSString *oldRoot=[record objectForKey:@"workspace_root"];
    if (![oldRoot isKindOfClass:[NSString class]] || ![oldRoot isAbsolutePath] ||
        ![oldRoot isEqualToString:[oldRoot stringByStandardizingPath]]) return nil;
    if ([oldRoot isEqualToString:workspaceRoot]) return record;
    if (!PCBuildHistoryConfirmRecord(record,workspaceRoot)) return nil;
    NSString *failure=nil;
    NSArray *previous=[PCWorkspaceIdentity previousWorkspaceRootsForWorkspaceRoot:workspaceRoot failure:&failure];
    BOOL matched=NO;
    for (NSDictionary *entry in previous)
        if ([[entry objectForKey:@"canonicalWorkspaceRoot"] isEqualToString:oldRoot]) matched=YES;
    if (previous==nil || failure!=nil || !matched) return nil;
    NSString *history=[PCWorkspaceIdentity historyRootForWorkspaceRoot:workspaceRoot error:NULL];
    NSString *location=[PCWorkspaceIdentity locationIdentifierForWorkspaceRoot:oldRoot];
    if ([history length]==0U || [location length]==0U) return nil;
    NSString *workspaces=[[[history stringByDeletingLastPathComponent] stringByDeletingLastPathComponent] stringByDeletingLastPathComponent];
    NSString *oldHistory=[[[workspaces stringByAppendingPathComponent:location] stringByAppendingPathComponent:@"Incarnations"] stringByAppendingPathComponent:[history lastPathComponent]];
    NSString *oldLogs=[oldHistory stringByAppendingPathComponent:@"BuildLogs"];
    NSString *newLogs=[PCWorkspaceIdentity ownedHistoryDirectoryForWorkspaceRoot:workspaceRoot childName:@"BuildLogs" createIfMissing:NO error:NULL];
    NSString *identifier=[record objectForKey:@"build_identifier"];
    if (![identifier isKindOfClass:[NSString class]] || !pc_id_valid([identifier UTF8String])) return nil;
    NSMutableDictionary *view=[NSMutableDictionary dictionaryWithDictionary:record];
    [view setObject:workspaceRoot forKey:@"workspace_root"];
    NSArray *logKeys=[NSArray arrayWithObjects:@"log_path",@"stdout_log_path",@"stderr_log_path",nil];
    NSString *base=[NSString stringWithFormat:@"build-%@.log",identifier];
    NSArray *logNames=[NSArray arrayWithObjects:base,[base stringByAppendingString:@".stdout"],[base stringByAppendingString:@".stderr"],nil];
    for (NSUInteger i=0U;i<[logKeys count];i++) {
        id path=[record objectForKey:[logKeys objectAtIndex:i]];
        if (path==nil) continue;
        if (![path isKindOfClass:[NSString class]] || ![path isEqual:[oldLogs stringByAppendingPathComponent:[logNames objectAtIndex:i]]] ||
            [newLogs length]==0U) return nil;
        [view setObject:[newLogs stringByAppendingPathComponent:[logNames objectAtIndex:i]] forKey:[logKeys objectAtIndex:i]];
    }
    NSArray *pathKeys=[NSArray arrayWithObjects:@"project_path",@"test_project_path",@"output_application_path",@"output_executable_path",nil];
    NSString *prefix=([oldRoot isEqual:@"/"] ? oldRoot : [oldRoot stringByAppendingString:@"/"]);
    for (NSString *key in pathKeys) {
        id path=[record objectForKey:key];
        if (path==nil) continue;
        if (![path isKindOfClass:[NSString class]] || ![path isEqual:[path stringByStandardizingPath]] || ![path hasPrefix:prefix]) return nil;
        [view setObject:[workspaceRoot stringByAppendingPathComponent:[path substringFromIndex:[prefix length]]] forKey:key];
    }
    return view;
}

static BOOL PCBuildHistoryConfirmView(NSDictionary *record, NSString *workspaceRoot)
{
    id identifier=[record objectForKey:@"build_identifier"];
    if (![identifier isKindOfClass:[NSString class]] || ![[identifier lastPathComponent] isEqual:identifier]) return NO;
    NSString *root=PCBuildHistoryReadableRoot(workspaceRoot,11,NULL);
    NSString *path=PCBuildHistoryOwnedRegularChild(root,[identifier stringByAppendingPathExtension:@"plist"],NO);
    NSDictionary *raw=(path!=nil ? PCBuildHistoryReadBoundDictionaryPropertyList(path) : nil);
    if (raw==nil || !PCBuildHistoryConfirmRecord(raw,workspaceRoot)) return NO;
    NSDictionary *view=PCBuildHistoryResolvedRecord(raw,workspaceRoot);
    return (view!=nil && [view isEqual:record]);
}

static BOOL PCBuildHistoryReceiptVersionOne(id value)
{
    return ([value isKindOfClass:[NSNumber class]] && CFGetTypeID((CFTypeRef)value)==CFNumberGetTypeID() &&
        !CFNumberIsFloatType((CFNumberRef)value) && [(NSNumber *)value longLongValue]==1LL);
}

static BOOL PCBuildHistoryConfirmRequiredLogs(NSDictionary *record, NSString *workspaceRoot)
{
    NSString *identifier=[record objectForKey:@"build_identifier"];
    NSString *root=[PCWorkspaceIdentity ownedHistoryDirectoryForWorkspaceRoot:workspaceRoot childName:@"BuildLogs" createIfMissing:NO error:NULL];
    NSString *base=[NSString stringWithFormat:@"build-%@.log",identifier];
    NSArray *keys=[NSArray arrayWithObjects:@"log_path",@"stdout_log_path",@"stderr_log_path",nil];
    NSArray *names=[NSArray arrayWithObjects:base,[base stringByAppendingString:@".stdout"],[base stringByAppendingString:@".stderr"],nil];
    for (NSUInteger i=0U;i<[keys count];i++) {
        NSString *path=[record objectForKey:[keys objectAtIndex:i]];
        if (![path isKindOfClass:[NSString class]] || ![[path lastPathComponent] isEqual:[names objectAtIndex:i]] ||
            PCBuildHistoryExistingContainedPath(root,path)==nil) return NO;
        int fd=open([path fileSystemRepresentation],O_RDONLY | O_NOFOLLOW); struct stat st;
        BOOL ok=(fd>=0 && fstat(fd,&st)==0 && S_ISREG(st.st_mode) && fsync(fd)==0 &&
            pc_df_sync_parent_directory([path fileSystemRepresentation])==0);
        if (fd>=0) close(fd);
        if (!ok) return NO;
    }
    return YES;
}

static NSString *PCBuildHistoryProjectRoot(NSDictionary *record, NSString *workspaceRoot)
{
    id path=[record objectForKey:@"project_path"];
    if (![path isKindOfClass:[NSString class]] || ![path isAbsolutePath] || ![[[path pathExtension] lowercaseString] isEqual:@"xcodeproj"]) return nil;
    NSString *standard=[path stringByStandardizingPath];
    NSString *root=PCBuildHistoryCanonicalWorkspace(workspaceRoot);
    NSString *prefix=([root isEqual:@"/"] ? root : [root stringByAppendingString:@"/"]);
    if (![standard isEqual:path] || ![standard hasPrefix:prefix] || ![[[standard stringByResolvingSymlinksInPath] stringByStandardizingPath] isEqual:standard]) return nil;
    struct stat st; if (lstat([standard fileSystemRepresentation],&st)!=0 || !S_ISDIR(st.st_mode)) return nil;
    return [standard stringByDeletingLastPathComponent];
}

static BOOL PCBuildHistoryConfirmDiagnosticLogsAtRoot(NSDictionary *record, NSString *root)
{
    NSString *source=[record objectForKey:@"diagnostic_capture_source"];
    NSArray *keys=nil, *flags=nil;
    if ([source isEqual:@"combined"]) { keys=[NSArray arrayWithObject:@"log_path"]; flags=[NSArray arrayWithObject:@"combined_log_complete"]; }
    else if ([source isEqual:@"separate_streams"]) { keys=[NSArray arrayWithObjects:@"stdout_log_path",@"stderr_log_path",nil]; flags=[NSArray arrayWithObjects:@"stdout_log_complete",@"stderr_log_complete",nil]; }
    else return NO;
    id bytes=[record objectForKey:@"log_bytes"];
    if (![bytes isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)bytes)!=CFNumberGetTypeID() || CFNumberIsFloatType((CFNumberRef)bytes) || [bytes longLongValue]<0) return NO;
    NSString *base=[NSString stringWithFormat:@"build-%@.log",[record objectForKey:@"build_identifier"]];
    unsigned long long total=0;
    for (NSUInteger i=0;i<[keys count];i++) {
        id flag=[record objectForKey:[flags objectAtIndex:i]];
        if (![flag isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)flag)!=CFBooleanGetTypeID() || ![flag boolValue]) return NO;
        NSString *path=[record objectForKey:[keys objectAtIndex:i]];
        NSString *name=([source isEqual:@"combined"] ? base : [base stringByAppendingString:(i==0 ? @".stdout" : @".stderr")]);
        if (![path isKindOfClass:[NSString class]] || ![[path lastPathComponent] isEqual:name] || PCBuildHistoryExistingContainedPath(root,path)==nil) return NO;
        int fd=open([path fileSystemRepresentation],O_RDONLY|O_NOFOLLOW|O_NONBLOCK); struct stat st, after, named;
        BOOL ok=(fd>=0 && fstat(fd,&st)==0 && S_ISREG(st.st_mode) && st.st_size>=0 && fsync(fd)==0 &&
            pc_df_confirm_parent_directory([path fileSystemRepresentation])==0 && fstat(fd,&after)==0 &&
            lstat([path fileSystemRepresentation],&named)==0 && S_ISREG(named.st_mode) &&
            st.st_dev==after.st_dev && st.st_ino==after.st_ino && st.st_size==after.st_size &&
            st.st_dev==named.st_dev && st.st_ino==named.st_ino && st.st_size==named.st_size);
        if (fd>=0 && close(fd)!=0) ok=NO;
        if (!ok || ULLONG_MAX-total<(unsigned long long)st.st_size) return NO;
        total+=(unsigned long long)st.st_size;
    }
    return total==[bytes unsignedLongLongValue];
}

static BOOL PCBuildHistoryConfirmDiagnosticLogs(NSDictionary *record, NSString *workspaceRoot)
{
    return PCBuildHistoryConfirmDiagnosticLogsAtRoot(record,[PCWorkspaceIdentity ownedHistoryDirectoryForWorkspaceRoot:workspaceRoot childName:@"BuildLogs" createIfMissing:NO error:NULL]);
}

static BOOL PCBuildHistoryAuthoritativeRecord(NSDictionary *record, NSString *workspaceRoot)
{
    if (![record isKindOfClass:[NSDictionary class]] ||
        ![[record objectForKey:@"build_truth_state"] isKindOfClass:[NSString class]] ||
        ![[record objectForKey:@"build_truth_state"] isEqualToString:@"SUCCEEDED"]) return NO;
    if (!PCBuildHistoryConfirmView(record,workspaceRoot)) return NO;
    if (!PCBuildHistoryReceiptVersionOne([record objectForKey:@"owner_receipt_version"]) ||
        !PCBuildHistoryConfirmDiagnosticLogs(record,workspaceRoot) || PCBuildHistoryProjectRoot(record,workspaceRoot)==nil) return NO;
    NSString *canonical = PCBuildHistoryCanonicalWorkspace(workspaceRoot);
    id recordWorkspace = [record objectForKey:@"workspace_root"];
    if (![recordWorkspace isKindOfClass:[NSString class]] || [(NSString *)recordWorkspace length] == 0U) return NO;
    NSString *recordCanonical = [PCWorkspaceIdentity canonicalWorkspaceRoot:(NSString *)recordWorkspace];
    if ([canonical length] == 0U || ![recordCanonical isEqualToString:canonical]) return NO;
    id buildIdentifier = [record objectForKey:@"build_identifier"];
    if (![buildIdentifier isKindOfClass:[NSString class]] || [(NSString *)buildIdentifier length] == 0U) return NO;
    if (![[record objectForKey:@"recorded_at"] isKindOfClass:[NSDate class]]) return NO;
    if (!PCBuildHistoryTypedTrue(record, @"build_succeeded") ||
        !PCBuildHistoryTypedTrue(record, @"build_history_persisted") ||
        !PCBuildHistoryTypedTrue(record, @"process_exit_succeeded") ||
        !PCBuildHistoryTypedTrue(record, @"diagnostic_capture_complete") ||
        !PCBuildHistoryTypedFalse(record, @"build_truth_conflict") ||
        !PCBuildHistoryTypedFalse(record, @"cancelled")) return NO;
    if (![[record objectForKey:@"action"] isKindOfClass:[NSString class]] ||
        ![[record objectForKey:@"action"] isEqualToString:@"build"]) return NO;
    id status = [record objectForKey:@"status"];
    if (![status isKindOfClass:[NSNumber class]] || [status intValue] != 0) return NO;
    if (![[record objectForKey:@"output_artifact_state"] isKindOfClass:[NSString class]] ||
        ![[record objectForKey:@"output_artifact_state"] isEqualToString:@"IDENTIFIED"]) return NO;
    id proof = [record objectForKey:@"output_artifact_proof"];
    if (![proof isEqual:@"OBSERVED_PRODUCT_CREATE_OR_UPDATE"]) return NO;
    id app = [record objectForKey:@"output_application_path"];
    id executable = [record objectForKey:@"output_executable_path"];
    if (![app isKindOfClass:[NSString class]] || [(NSString *)app length] == 0U ||
        ![executable isKindOfClass:[NSString class]] || [(NSString *)executable length] == 0U ||
        !PCBuildHistoryHexSHA256([record objectForKey:@"output_executable_sha256"])) return NO;
    return YES;
}

static NSInteger PCBuildHistoryCompareRecords(id left, id right, void *context)
{
    NSDate *leftDate = [left objectForKey:@"recorded_at"];
    NSDate *rightDate = [right objectForKey:@"recorded_at"];
    if (leftDate == nil && rightDate == nil) return NSOrderedSame;
    if (leftDate == nil) return NSOrderedDescending;
    if (rightDate == nil) return NSOrderedAscending;
    return [rightDate compare:leftDate];
}

@interface PCWorkspaceIdentity (PCBuildRecoveryInventory)
+ (NSString *)applicationSupportWorkspacesRoot;
@end

@interface PCBuildHistoryStore (Private)
- (NSString *)buildsRoot;
@end

/* Bind the checked publication to the same retained owner and exact prior
 * receipt. A scan cannot authorize replacing a later final publication. */
static int PCBuildHistoryBeforeReceiptRename(const char *path, void *opaque)
{
    NSDictionary *context=(NSDictionary *)opaque;
    PCBuildHistoryStore *store=[context objectForKey:@"store"];
    NSString *root=[context objectForKey:@"root"], *name=[context objectForKey:@"name"];
    NSString *bound=PCWorkspaceIdentityRegularChild(root,name,YES);
    id expected=[context objectForKey:@"expected"];
    NSDictionary *now;
    struct stat st;
    (void)path;
    if (![[store buildsRoot] isEqual:root] || bound==nil) return -1;
    if (expected==[NSNull null]) return (lstat([bound fileSystemRepresentation],&st)!=0 && errno==ENOENT ? 0 : -1);
    now=PCBuildHistoryReadBoundDictionaryPropertyList(bound);
    return ([now isEqual:expected] ? 0 : -1);
}

static BOOL PCBuildHistoryCanonicalReceiptName(NSString *name)
{
    if (![name isKindOfClass:[NSString class]] || ![[name pathExtension] isEqual:@"plist"]) return NO;
    NSString *identifier=[name stringByDeletingPathExtension];
    if (![identifier hasPrefix:@"BUILD-"] || [identifier length]!=22U) return NO;
    NSString *suffix=[identifier substringFromIndex:6U];
    return [suffix rangeOfCharacterFromSet:[[NSCharacterSet characterSetWithCharactersInString:@"0123456789ABCDEF"] invertedSet]].location==NSNotFound;
}

@implementation PCBuildHistoryStore

- (id)initWithWorkspaceRoot:(NSString *)workspaceRoot
{
    self = [super init];
    if (self) {
        _workspaceRoot = [[[[workspaceRoot stringByStandardizingPath]
            stringByResolvingSymlinksInPath] stringByStandardizingPath] copy];
        {
            NSString *identifier=[PCWorkspaceIdentity incarnationIdentifierForWorkspaceRoot:_workspaceRoot error:NULL];
            NSString *history=[PCWorkspaceIdentity historyRootForWorkspaceRoot:_workspaceRoot error:NULL];
            struct stat st;
            if ([identifier length]>0U && [history length]>0U && lstat([history fileSystemRepresentation],&st)==0 && S_ISDIR(st.st_mode))
                _workspaceIdentifier=[[NSString alloc] initWithFormat:@"%@|%llu|%llu",identifier,(unsigned long long)st.st_dev,(unsigned long long)st.st_ino];
        }
    }
    return self;
}


- (NSString *)buildsRoot
{
    NSArray *parts=[_workspaceIdentifier componentsSeparatedByString:@"|"];
    NSString *current, *matched=nil;
    struct stat st;
    NSError *error=nil;
    unsigned long long dev, ino;
    if ([parts count]!=3U) return nil;
    dev=[[parts objectAtIndex:1] longLongValue]; ino=[[parts objectAtIndex:2] longLongValue];
    current=[PCWorkspaceIdentity historyRootForWorkspaceRoot:_workspaceRoot error:NULL];
    if ([current length]>0U && lstat([current fileSystemRepresentation],&st)==0 && S_ISDIR(st.st_mode) &&
        (unsigned long long)st.st_dev==dev && (unsigned long long)st.st_ino==ino)
        return [PCWorkspaceIdentity ownedHistoryDirectoryForWorkspaceRoot:_workspaceRoot childName:@"Builds" createIfMissing:YES error:NULL];
    for (NSDictionary *choice in [PCWorkspaceIdentity retainedHistoryChoicesForWorkspaceRoot:_workspaceRoot error:&error]) {
        NSString *root=[choice objectForKey:@"historyRoot"], *manifest;
        NSDictionary *identity;
        if (![root isKindOfClass:[NSString class]] || lstat([root fileSystemRepresentation],&st)!=0 || !S_ISDIR(st.st_mode) ||
            (unsigned long long)st.st_dev!=dev || (unsigned long long)st.st_ino!=ino) continue;
        manifest=PCWorkspaceIdentityRegularChild(root,@"identity.plist",NO);
        identity=(manifest!=nil ? PCBuildHistoryReadBoundDictionaryPropertyList(manifest) : nil);
        if (![[identity objectForKey:@"incarnationIdentifier"] isEqual:[parts objectAtIndex:0]] || matched!=nil) return nil;
        matched=root;
    }
    if (error!=nil || matched==nil) return nil;
    return PCWorkspaceIdentityResolvedDirectory(matched,@"Builds",NO);
}

- (NSString *)reserveBuildIdentifierWithError:(NSError **)error
{
    NSString *root=[self buildsRoot];
    NSString *identifier=([root length]>0U ? PCIdentityMintAtRoot(@"BUILD",root) : nil);
    if (identifier==nil && error!=NULL)
        *error=PCBuildHistoryError(3,@"Could not durably reserve a build identifier.");
    return identifier;
}

- (BOOL)recordBuildResult:(NSDictionary *)result error:(NSError **)error
{
    NSDictionary *prior, *guard; struct stat priorStat; BOOL priorExists; NSData *encoded; int written;
    if (![result isKindOfClass:[NSDictionary class]]) {
        if (error != NULL) *error = PCBuildHistoryError(1, @"No build result was supplied.");
        return NO;
    }

    NSString *root = [self buildsRoot];
    if ([root length] == 0U) return NO;

    NSMutableDictionary *record = [NSMutableDictionary dictionaryWithDictionary:result];
    if ([record objectForKey:@"recorded_at"] == nil)
        [record setObject:[NSDate date] forKey:@"recorded_at"];
    if ([[record objectForKey:@"build_identifier"] length] == 0) {
        NSString *reserved=[self reserveBuildIdentifierWithError:error];
        if (reserved==nil) return NO;
        [record setObject:reserved forKey:@"build_identifier"];
    }
    [record setObject:_workspaceRoot forKey:@"workspace_root"];

    /* The record filename is an authoritative representation of the exact
     * build_identifier. Invalid input refuses; a second filename identity
     * would make history retrieval and mutation declarations disagree. */
    NSString *identifier = [record objectForKey:@"build_identifier"];
    if (![identifier isKindOfClass:[NSString class]] || [identifier length] == 0U || [identifier length] >= PC_CANONICAL_ID_CAP ||
        [identifier rangeOfCharacterFromSet:[[NSCharacterSet characterSetWithCharactersInString:
            @"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"] invertedSet]].location != NSNotFound) {
        if (error != NULL) *error=PCBuildHistoryError(4,@"Invalid build identifier; no history record was written.");
        return NO;
    }
    NSString *recordName = [NSString stringWithFormat:@"%@.plist", identifier];
    NSString *path = PCBuildHistoryOwnedRegularChild(root, recordName, YES);
    if ([path length] == 0U) {
        if (error != NULL) *error = PCBuildHistoryError(2, @"Unable to persist the build history record.");
        return NO;
    }
    /* Re-read the exact prior record and bind that same owner and bytes at the
     * checked writer's rename boundary. */
    prior=PCBuildHistoryReadBoundDictionaryPropertyList(path);
    priorExists=(lstat([path fileSystemRepresentation],&priorStat)==0);
    if ((priorExists && prior==nil) || (!priorExists && errno!=ENOENT)) return NO;
    encoded=[NSPropertyListSerialization dataFromPropertyList:record format:NSPropertyListXMLFormat_v1_0 errorDescription:NULL];
    if (encoded==nil) return NO;
    if (prior!=nil && [[prior objectForKey:@"build_history_persisted"] boolValue]) {
        NSDictionary *normalized=[NSPropertyListSerialization propertyListFromData:encoded mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL];
        NSMutableDictionary *withoutClosure=([normalized isKindOfClass:[NSDictionary class]] ? [NSMutableDictionary dictionaryWithDictionary:normalized] : nil);
        NSDictionary *closure=[normalized objectForKey:@"custody_closure"];
        [withoutClosure removeObjectForKey:@"custody_closure"];
        if (![normalized isEqual:prior] && !([withoutClosure isEqual:prior] &&
            [[closure objectForKey:@"build_identifier"] isEqual:identifier] && [[closure objectForKey:@"group_empty"] boolValue])) return NO;
    }
    guard=[NSDictionary dictionaryWithObjectsAndKeys:self,@"store",root,@"root",recordName,@"name",((id)prior?:[NSNull null]),@"expected",nil];
    written=pc_df_write_file_checked([path fileSystemRepresentation],[encoded bytes],[encoded length],-1,PCBuildHistoryBeforeReceiptRename,guard);
    if (written == -2 && pc_df_sync_parent_directory([path fileSystemRepresentation]) == 0) written = 0;
    if (written != 0 || PCBuildHistoryOwnedRegularChild(root, recordName, NO) == nil) {
        if (error != NULL) *error = PCBuildHistoryError(2, @"Unable to persist the build history record.");
        return NO;
    }
    return YES;
}

- (NSString *)publicationStateForRecord:(NSDictionary *)record
{
    NSString *identifier=[record objectForKey:@"build_identifier"];
    if (![identifier isKindOfClass:[NSString class]] || ![[identifier lastPathComponent] isEqual:identifier]) return @"UNKNOWN";
    NSString *root=[self buildsRoot], *name=[identifier stringByAppendingPathExtension:@"plist"];
    NSString *candidate=[root stringByAppendingPathComponent:name]; struct stat st;
    if (lstat([candidate fileSystemRepresentation],&st)!=0 && errno==ENOENT) return @"ABSENT";
    NSString *path=PCBuildHistoryOwnedRegularChild(root,name,NO);
    NSDictionary *actual=(path!=nil ? PCBuildHistoryReadBoundDictionaryPropertyList(path) : nil);
    NSMutableDictionary *expectedRecord=[NSMutableDictionary dictionaryWithDictionary:record];
    [expectedRecord setObject:_workspaceRoot forKey:@"workspace_root"];
    NSData *bytes=[NSPropertyListSerialization dataFromPropertyList:expectedRecord format:NSPropertyListXMLFormat_v1_0 errorDescription:NULL];
    id expected=(bytes!=nil ? [NSPropertyListSerialization propertyListFromData:bytes mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL] : nil);
    if (actual==nil || expected==nil) return @"UNKNOWN";
    return ([actual isEqual:expected] ? @"VISIBLE_MATCH_UNCONFIRMED" : @"DIFFERENT_RECORD");
}

/* Exact owner-bound record and existing captured streams for a test-target crossing. */
- (NSDictionary *)localRetainedRecordForIdentifier:(NSString *)buildIdentifier
{
    if (![buildIdentifier isKindOfClass:[NSString class]] || ![buildIdentifier hasPrefix:@"BUILD-"] ||
        !pc_id_valid([buildIdentifier UTF8String])) return nil;
    NSString *root=PCBuildHistoryReadableRoot(_workspaceRoot,11,NULL);
    NSString *path=([root length]>0U ? PCBuildHistoryOwnedRegularChild(root,[buildIdentifier stringByAppendingPathExtension:@"plist"],NO) : nil);
    NSDictionary *record=([path length]>0U ? PCBuildHistoryReadBoundDictionaryPropertyList(path) : nil);
    if (![record isKindOfClass:[NSDictionary class]] || ![[record objectForKey:@"build_identifier"] isEqual:buildIdentifier] ||
        !PCBuildHistoryConfirmRecord(record,_workspaceRoot)) return nil;
    record=PCBuildHistoryResolvedRecord(record,_workspaceRoot);
    if (record==nil) return nil;
    NSString *logRoot=[PCWorkspaceIdentity ownedHistoryDirectoryForWorkspaceRoot:_workspaceRoot childName:@"BuildLogs" createIfMissing:NO error:NULL];
    NSString *base=[NSString stringWithFormat:@"build-%@.log",buildIdentifier];
    NSArray *keys=[NSArray arrayWithObjects:@"log_path",@"stdout_log_path",@"stderr_log_path",nil];
    NSArray *names=[NSArray arrayWithObjects:base,[base stringByAppendingString:@".stdout"],[base stringByAppendingString:@".stderr"],nil];
    for (NSUInteger i=0U;i<[keys count];i++) {
        id value=[record objectForKey:[keys objectAtIndex:i]];
        if (![value isKindOfClass:[NSString class]] || ![[value lastPathComponent] isEqual:[names objectAtIndex:i]] ||
            PCBuildHistoryExistingContainedPath(logRoot,value)==nil) return nil;
    }
    if (!PCBuildHistoryReceiptVersionOne([record objectForKey:@"owner_receipt_version"]) || !PCBuildHistoryConfirmRequiredLogs(record,_workspaceRoot)) return nil;
    return record;
}

/* Discover descendant build owners from the existing workspace identity
 * manifests, not from the capped build UI or from present project files. */
+ (NSArray *)buildOwnerRootsUnderWorkspaceRoot:(NSString *)workspaceRoot failure:(NSString **)failure
{
    if (failure!=NULL) *failure=nil;
    NSString *root=[PCWorkspaceIdentity canonicalWorkspaceRoot:workspaceRoot];
    NSString *prefix=([root isEqual:@"/"] ? root : [root stringByAppendingString:@"/"]);
    NSString *locations=[PCWorkspaceIdentity applicationSupportWorkspacesRoot];
    struct stat inventoryStat;
    if (lstat([locations fileSystemRepresentation],&inventoryStat)!=0) {
        if (errno==ENOENT) return [NSArray array];
        if (failure!=NULL) *failure=@"BUILD_OWNER_INVENTORY_UNAVAILABLE"; return nil;
    }
    if (!S_ISDIR(inventoryStat.st_mode)) { if (failure!=NULL) *failure=@"BUILD_OWNER_INVENTORY_UNAVAILABLE"; return nil; }
    NSArray *names=[[NSFileManager defaultManager] contentsOfDirectoryAtPath:locations error:NULL];
    if (names==nil) { if (failure!=NULL) *failure=@"BUILD_OWNER_INVENTORY_UNAVAILABLE"; return nil; }
    NSMutableSet *roots=[NSMutableSet set];
    NSString *rootLocation=[PCWorkspaceIdentity locationIdentifierForWorkspaceRoot:root];
    NSString *currentIncarnation=[PCWorkspaceIdentity incarnationIdentifierForWorkspaceRoot:root error:NULL];
    for (NSString *name in names) {
        if ([name length]!=24U || [name rangeOfCharacterFromSet:[[NSCharacterSet characterSetWithCharactersInString:@"0123456789abcdef"] invertedSet]].location!=NSNotFound) continue;
        NSString *location=[locations stringByAppendingPathComponent:name];
        NSDictionary *locationAttr=[[NSFileManager defaultManager] fileAttributesAtPath:location traverseLink:NO];
        if (![[locationAttr objectForKey:NSFileType] isEqual:NSFileTypeDirectory]) {
            if ([name isEqual:rootLocation]) { if (failure!=NULL) *failure=@"BUILD_OWNER_INVENTORY_INVALID"; return nil; }
            continue;
        }
        NSString *incarnations=[location stringByAppendingPathComponent:@"Incarnations"];
        NSDictionary *incAttr=[[NSFileManager defaultManager] fileAttributesAtPath:incarnations traverseLink:NO];
        if (![[incAttr objectForKey:NSFileType] isEqual:NSFileTypeDirectory]) {
            if ([name isEqual:rootLocation]) { if (failure!=NULL) *failure=@"BUILD_OWNER_INVENTORY_INVALID"; return nil; }
            continue;
        }
        NSArray *children=[[NSFileManager defaultManager] contentsOfDirectoryAtPath:incarnations error:NULL];
        if (children==nil) { if (failure!=NULL) *failure=@"BUILD_OWNER_INVENTORY_UNREADABLE"; return nil; }
        for (NSString *child in children) {
            NSString *candidate=[incarnations stringByAppendingPathComponent:child];
            NSDictionary *attr=[[NSFileManager defaultManager] fileAttributesAtPath:candidate traverseLink:NO];
            if (![[attr objectForKey:NSFileType] isEqual:NSFileTypeDirectory]) {
                if ([name isEqual:rootLocation] && [child isEqual:currentIncarnation]) { if (failure!=NULL) *failure=@"BUILD_OWNER_IDENTITY_INVALID"; return nil; }
                continue;
            }
            NSString *manifest=[candidate stringByAppendingPathComponent:@"identity.plist"];
            NSDictionary *identity=PCBuildHistoryReadBoundDictionaryPropertyList(manifest);
            NSString *path=[identity objectForKey:@"canonicalWorkspaceRoot"];
            if (![path isKindOfClass:[NSString class]]) {
                if ([name isEqual:rootLocation]) { if (failure!=NULL) *failure=@"BUILD_OWNER_IDENTITY_UNREADABLE"; return nil; }
                continue;
            }
            if (!([path isEqual:root] || [path hasPrefix:prefix])) continue;
            NSError *error=nil;
            NSString *current=[PCWorkspaceIdentity historyRootForWorkspaceRoot:path error:&error];
            if (current==nil) { if (failure!=NULL) *failure=@"BUILD_DESCENDANT_OWNER_UNAVAILABLE"; return nil; }
            if ([[current stringByStandardizingPath] isEqual:[candidate stringByStandardizingPath]]) [roots addObject:path];
        }
    }
    return [roots allObjects];
}

+ (NSArray *)unresolvedReceiptsUnderWorkspaceRoot:(NSString *)workspaceRoot failure:(NSString **)failure
{
    NSArray *roots=[self buildOwnerRootsUnderWorkspaceRoot:workspaceRoot failure:failure];
    if (roots==nil) return nil;
    NSMutableArray *unresolved=[NSMutableArray array];
    for (NSString *ownerRoot in roots) {
        PCBuildHistoryStore *store=[[[PCBuildHistoryStore alloc] initWithWorkspaceRoot:ownerRoot] autorelease];
        NSString *reason=nil; NSArray *records=[store unresolvedReceiptsWithFailure:&reason];
        if (records==nil) { if (failure!=NULL) *failure=(reason!=nil ? reason : @"BUILD_HISTORY_RECOVERY_UNAVAILABLE"); return nil; }
        [unresolved addObjectsFromArray:records];
    }
    return unresolved;
}

/* Exact historical lookup uses the existing owner inventory; it never promotes
 * a nested record to current workspace authority. */
- (NSDictionary *)retainedRecordForIdentifier:(NSString *)buildIdentifier
{
    if (![buildIdentifier isKindOfClass:[NSString class]] || ![buildIdentifier hasPrefix:@"BUILD-"] || !pc_id_valid([buildIdentifier UTF8String])) return nil;
    NSString *failure=nil;
    NSArray *roots=[[self class] buildOwnerRootsUnderWorkspaceRoot:_workspaceRoot failure:&failure];
    if (roots==nil || failure!=nil) return nil;
    NSDictionary *match=nil;
    for (NSString *owner in roots) {
        NSError *rootError=nil;
        NSString *builds=PCBuildHistoryReadableRoot(owner,11,&rootError);
        if (builds==nil) { if ([rootError code]==11) continue; return nil; }
        NSString *path=[builds stringByAppendingPathComponent:[buildIdentifier stringByAppendingPathExtension:@"plist"]];
        struct stat st;
        if (lstat([path fileSystemRepresentation],&st)!=0) { if (errno==ENOENT) continue; return nil; }
        if (!S_ISREG(st.st_mode)) return nil;
        NSDictionary *record=PCBuildHistoryReadBoundDictionaryPropertyList(path);
        if (![record isKindOfClass:[NSDictionary class]] || ![[record objectForKey:@"build_identifier"] isEqual:buildIdentifier] || !PCBuildHistoryConfirmRecord(record,owner) || match!=nil) return nil;
        record=PCBuildHistoryResolvedRecord(record,owner);
        if (record==nil) return nil;
        if ([owner isEqual:_workspaceRoot]) {
            PCBuildHistoryStore *store=[[[PCBuildHistoryStore alloc] initWithWorkspaceRoot:owner] autorelease];
            record=[store localRetainedRecordForIdentifier:buildIdentifier];
            if (record==nil) return nil;
        }
        match=record;
    }
    return match;
}

/* Read-only recovery of the selected lineage's exact physical history owner. */
- (NSDictionary *)settledRecordForHistoryRoot:(NSString *)history action:(NSString *)action lineage:(NSString *)lineage call:(NSString *)call turn:(unsigned int)turn argumentsHash:(NSString *)hash failure:(NSString **)failure
{
    NSError *error=nil; NSArray *choices, *names; NSDictionary *identity, *match=nil; NSString *identityPath, *root, *logs; BOOL chosen=NO; struct stat before, after;
    if (failure!=NULL) *failure=nil;
    if ((! [action isEqual:@"build"] && ![action isEqual:@"clean"]) || [lineage length]==0U || [call length]==0U || turn==0U || [hash length]!=64U || ![history isKindOfClass:[NSString class]]) { if(failure)*failure=@"BUILD_ORIGIN_INVALID"; return nil; }
    chosen=[history isEqual:[PCWorkspaceIdentity historyRootForWorkspaceRoot:_workspaceRoot error:NULL]];
    if (!chosen) {
        choices=[PCWorkspaceIdentity retainedHistoryChoicesForWorkspaceRoot:_workspaceRoot error:&error];
        if (error!=nil || choices==nil) { if(failure)*failure=@"BUILD_OWNER_INVENTORY_UNAVAILABLE"; return nil; }
        for (NSDictionary *choice in choices) if ([[choice objectForKey:@"historyRoot"] isEqual:history]) chosen=YES;
    }
    identityPath=(chosen ? PCWorkspaceIdentityRegularChild(history,@"identity.plist",NO) : nil);
    identity=(identityPath!=nil ? PCBuildHistoryReadBoundDictionaryPropertyList(identityPath) : nil);
    if (![identity isKindOfClass:[NSDictionary class]] || ![[identity objectForKey:@"locationIdentifier"] isEqual:[PCWorkspaceIdentity locationIdentifierForWorkspaceRoot:_workspaceRoot]] ||
        ![[identity objectForKey:@"canonicalWorkspaceRoot"] isEqual:[PCWorkspaceIdentity canonicalWorkspaceRoot:_workspaceRoot]]) { if(failure)*failure=@"BUILD_SELECTED_OWNER_UNAVAILABLE"; return nil; }
    root=PCWorkspaceIdentityResolvedDirectory(history,@"Builds",NO); logs=PCWorkspaceIdentityResolvedDirectory(history,@"BuildLogs",NO);
    if (root==nil || logs==nil || lstat([root fileSystemRepresentation],&before)!=0 || !S_ISDIR(before.st_mode)) { if(failure)*failure=@"BUILD_RECEIPT_INVENTORY_UNAVAILABLE"; return nil; }
    names=[[NSFileManager defaultManager] contentsOfDirectoryAtPath:root error:NULL];
    if (names==nil) { if(failure)*failure=@"BUILD_RECEIPT_INVENTORY_UNAVAILABLE"; return nil; }
    for (NSString *name in names) {
        NSString *path; NSDictionary *record; id value;
        if ([name hasPrefix:@"."] || ![[name pathExtension] isEqual:@"plist"]) continue;
        path=PCBuildHistoryOwnedRegularChild(root,name,NO);
        record=(path!=nil ? PCBuildHistoryReadBoundDictionaryPropertyList(path) : nil);
        if (![record isKindOfClass:[NSDictionary class]] || ![[record objectForKey:@"build_identifier"] isKindOfClass:[NSString class]] ||
            ![[[record objectForKey:@"build_identifier"] stringByAppendingPathExtension:@"plist"] isEqual:name]) { if(failure)*failure=@"BUILD_RECEIPT_INVENTORY_UNAVAILABLE"; return nil; }
        if (![[record objectForKey:@"workspace_root"] isEqual:[PCWorkspaceIdentity canonicalWorkspaceRoot:_workspaceRoot]]) {
            NSString *why=nil; NSArray *previous=[PCWorkspaceIdentity previousWorkspaceRootsForWorkspaceRoot:_workspaceRoot failure:&why]; BOOL matched=NO;
            for (NSDictionary *prior in previous) if ([[prior objectForKey:@"canonicalWorkspaceRoot"] isEqual:[record objectForKey:@"workspace_root"]]) matched=YES;
            if (previous==nil || why!=nil || !matched) { if(failure)*failure=@"BUILD_RECEIPT_INVENTORY_UNAVAILABLE"; return nil; }
        }
        value=[record objectForKey:@"test_origin_turn"];
        if ((value!=nil || [record objectForKey:@"test_origin_lineage_id"]!=nil || [record objectForKey:@"test_origin_call_id"]!=nil || [record objectForKey:@"test_origin_arguments_sha256"]!=nil) &&
            (![value isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)value)!=CFNumberGetTypeID() || CFNumberIsFloatType((CFNumberRef)value) ||
             ![[record objectForKey:@"test_origin_lineage_id"] isKindOfClass:[NSString class]] || ![[record objectForKey:@"test_origin_call_id"] isKindOfClass:[NSString class]] ||
             ![[record objectForKey:@"test_origin_arguments_sha256"] isKindOfClass:[NSString class]] || [[record objectForKey:@"test_origin_arguments_sha256"] length]!=64U ||
             (![[record objectForKey:@"action"] isEqual:@"build"] && ![[record objectForKey:@"action"] isEqual:@"clean"] && ![[record objectForKey:@"action"] isEqual:@"test"]))) {
            if(failure)*failure=@"BUILD_RECEIPT_ORIGIN_UNCLASSIFIABLE"; return nil;
        }
        if (![[record objectForKey:@"action"] isEqual:action] || ![[record objectForKey:@"test_origin_lineage_id"] isEqual:lineage] ||
            ![[record objectForKey:@"test_origin_call_id"] isEqual:call] || ![value isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)value)!=CFNumberGetTypeID() ||
            CFNumberIsFloatType((CFNumberRef)value) || [value unsignedLongLongValue]!=(unsigned long long)turn || ![[record objectForKey:@"test_origin_arguments_sha256"] isEqual:hash]) continue;
        if ([record objectForKey:@"test_requested_target"]!=nil || [record objectForKey:@"test_project_path"]!=nil) {
            if (![[record objectForKey:@"test_requested_target"] isKindOfClass:[NSString class]] || ![[record objectForKey:@"test_project_path"] isKindOfClass:[NSString class]]) {
                if(failure)*failure=@"BUILD_TEST_ACTION_UNCLASSIFIABLE"; return nil;
            }
            continue; /* A target build inside run_tests is not the ordinary Build action. */
        }
        if (match!=nil) { if(failure)*failure=@"BUILD_ORIGIN_AMBIGUOUS"; return nil; }
        if (!PCBuildHistoryConfirmRecordAtRoot(record,root) || [[self class] qualificationSettlementState:record]!=1) { if(failure)*failure=@"BUILD_EXACT_RECEIPT_UNCONFIRMED"; return nil; }
        if (![[record objectForKey:@"workspace_root"] isEqual:[PCWorkspaceIdentity canonicalWorkspaceRoot:_workspaceRoot]]) {
            if (![history isEqual:[PCWorkspaceIdentity historyRootForWorkspaceRoot:_workspaceRoot error:NULL]]) { if(failure)*failure=@"BUILD_RELOCATED_OWNER_UNAVAILABLE"; return nil; }
            match=PCBuildHistoryResolvedRecord(record,_workspaceRoot);
        } else match=record;
        if (match==nil || !PCBuildHistoryConfirmDiagnosticLogsAtRoot(match,logs)) { if(failure)*failure=@"BUILD_EXACT_LOGS_UNCONFIRMED"; return nil; }
    }
    if (lstat([root fileSystemRepresentation],&after)!=0 || before.st_dev!=after.st_dev || before.st_ino!=after.st_ino ||
        before.st_mtimespec.tv_sec!=after.st_mtimespec.tv_sec || before.st_mtimespec.tv_nsec!=after.st_mtimespec.tv_nsec ||
        ![identity isEqual:PCBuildHistoryReadBoundDictionaryPropertyList(identityPath)]) { if(failure)*failure=@"BUILD_RECEIPT_INVENTORY_CHANGED"; return nil; }
    return match;
}

/* Inspect records once on reopen. Unreadable records are reported without mutation. */
+ (int)qualificationSettlementState:(NSDictionary *)record
{
    id closure=[record objectForKey:@"custody_closure"];
    if (!PCBuildHistoryReceiptVersionOne([record objectForKey:@"owner_receipt_version"]) ||
        !(PCBuildHistoryTypedTrue(record,@"build_history_persisted") || PCBuildHistoryTypedFalse(record,@"build_history_persisted")) ||
        !(PCBuildHistoryTypedTrue(record,@"launched") || PCBuildHistoryTypedFalse(record,@"launched")) ||
        !(PCBuildHistoryTypedTrue(record,@"wait_status_lost") || PCBuildHistoryTypedFalse(record,@"wait_status_lost")) ||
        !(PCBuildHistoryTypedTrue(record,@"termination_failed") || PCBuildHistoryTypedFalse(record,@"termination_failed")) ||
        !(PCBuildHistoryTypedTrue(record,@"process_tree_terminated") || PCBuildHistoryTypedFalse(record,@"process_tree_terminated")) ||
        !(PCBuildHistoryTypedTrue(record,@"process_group_residual") || PCBuildHistoryTypedFalse(record,@"process_group_residual"))) return -1;
    if (!PCBuildHistoryTypedTrue(record,@"build_history_persisted") || !PCBuildHistoryTypedTrue(record,@"launched")) return -1;
    if (PCBuildHistoryTypedTrue(record,@"process_group_residual") && PCBuildHistoryTypedTrue(record,@"process_tree_terminated")) return -1;
    if (closure!=nil) {
        id empty=([closure isKindOfClass:[NSDictionary class]] ? [closure objectForKey:@"group_empty"] : nil);
        if (![empty isKindOfClass:[NSNumber class]] || CFGetTypeID((CFTypeRef)empty)!=CFBooleanGetTypeID() || ![empty boolValue] ||
            ![[record objectForKey:@"build_identifier"] isKindOfClass:[NSString class]] || [[record objectForKey:@"build_identifier"] length]==0U || ![[record objectForKey:@"build_identifier"] isEqual:[closure objectForKey:@"build_identifier"]] ||
            ![[record objectForKey:@"workspace_root"] isKindOfClass:[NSString class]] || ![[record objectForKey:@"workspace_root"] isAbsolutePath] || ![[record objectForKey:@"workspace_root"] isEqual:[closure objectForKey:@"workspace_root"]] ||
            ![[record objectForKey:@"project_path"] isKindOfClass:[NSString class]] || ![[record objectForKey:@"project_path"] isAbsolutePath] || ![[record objectForKey:@"project_path"] isEqual:[closure objectForKey:@"project_path"]] ||
            ![[record objectForKey:@"recorded_at"] isKindOfClass:[NSDate class]] || ![[record objectForKey:@"recorded_at"] isEqual:[closure objectForKey:@"recorded_at"]] ||
            !PCBuildHistoryTypedTrue(record,@"process_group_residual") || !PCBuildHistoryTypedFalse(record,@"process_tree_terminated") ||
            !PCBuildHistoryTypedFalse(record,@"wait_status_lost") || !PCBuildHistoryTypedFalse(record,@"termination_failed") ||
            !PCBuildHistoryTypedFalse(record,@"pipes_abandoned_after_leader_exit") ||
            !PCBuildHistoryTypedTrue(record,@"stdout_log_complete") || !PCBuildHistoryTypedTrue(record,@"stderr_log_complete") ||
            !PCBuildHistoryTypedTrue(record,@"combined_log_complete")) return -1;
        return 1;
    }
    if (PCBuildHistoryTypedTrue(record,@"wait_status_lost") || PCBuildHistoryTypedTrue(record,@"termination_failed") || PCBuildHistoryTypedTrue(record,@"process_group_residual") ||
        PCBuildHistoryTypedFalse(record,@"process_tree_terminated")) return 0;
    return 1;
}

- (NSArray *)unresolvedReceiptsWithFailure:(NSString **)failure
{
    if (failure) *failure=nil;
    NSError *rootError=nil;
    NSString *root=PCBuildHistoryReadableRoot(_workspaceRoot,11,&rootError);
    if (root==nil && [rootError code]==11) return [NSArray array];
    NSArray *names=([root length] ? [[NSFileManager defaultManager] contentsOfDirectoryAtPath:root error:NULL] : nil);
    if (names==nil) { if (failure) *failure=@"BUILD_HISTORY_UNREADABLE"; return nil; }
    NSMutableArray *records=[NSMutableArray array];
    for (NSString *name in names) {
        if (!PCBuildHistoryCanonicalReceiptName(name)) continue;
        NSString *path=PCBuildHistoryOwnedRegularChild(root,name,NO);
        NSDictionary *raw=(path ? PCBuildHistoryReadBoundDictionaryPropertyList(path) : nil);
        NSDictionary *record=raw;
        NSString *identifier=[name stringByDeletingPathExtension];
        if ([record isKindOfClass:[NSDictionary class]]) record=PCBuildHistoryResolvedRecord(record,_workspaceRoot);
        if (![record isKindOfClass:[NSDictionary class]] || ![[record objectForKey:@"build_identifier"] isEqual:identifier] ||
            ![[record objectForKey:@"workspace_root"] isEqual:_workspaceRoot]) {
            [records addObject:[NSDictionary dictionaryWithObjectsAndKeys:identifier,@"build_identifier",_workspaceRoot,@"workspace_root",[NSNumber numberWithBool:YES],@"unreadable",nil]];
            continue;
        }
        /* Reconciliation may update an unfinished current receipt.  An old
         * relocated receipt is immutable, so keep that operation unavailable. */
        if (![[raw objectForKey:@"workspace_root"] isEqual:_workspaceRoot] &&
            ![[raw objectForKey:@"build_history_persisted"] boolValue]) {
            [records addObject:[NSDictionary dictionaryWithObjectsAndKeys:identifier,@"build_identifier",_workspaceRoot,@"workspace_root",[NSNumber numberWithBool:YES],@"unreadable",nil]];
            continue;
        }
        NSArray *unconfirmed=[NSArray arrayWithObjects:@"MAY_HAVE_STARTED",@"WAIT_STATUS_LOST",@"PROCESS_GROUP_RESIDUAL",@"INCOMPLETE_DIAGNOSTIC_CAPTURE",@"AMBIGUOUS_DIAGNOSTIC_CONFLICT",nil];
        NSString *truth=[record objectForKey:@"build_truth_state"];
        if ([record objectForKey:@"custody_closure"]!=nil) {
            int settlement=[[self class] qualificationSettlementState:raw];
            /* A visible replacement can have failed its directory barrier.
             * Confirm that barrier and re-read the same receipt before using it. */
            if (settlement==1 && (pc_df_sync_parent_directory([path fileSystemRepresentation])!=0 ||
                ![raw isEqual:PCBuildHistoryReadBoundDictionaryPropertyList(path)])) settlement=-1;
            if (settlement<0) [records addObject:[NSDictionary dictionaryWithObjectsAndKeys:identifier,@"build_identifier",_workspaceRoot,@"workspace_root",[NSNumber numberWithBool:YES],@"unreadable",nil]];
            else if (settlement==0) [records addObject:record];
        } else if ([truth isEqual:@"INCOMPLETE_DIAGNOSTIC_CAPTURE"] || [truth isEqual:@"AMBIGUOUS_DIAGNOSTIC_CONFLICT"]) {
            int settlement=[[self class] qualificationSettlementState:raw];
            if (settlement<0) [records addObject:[NSDictionary dictionaryWithObjectsAndKeys:identifier,@"build_identifier",_workspaceRoot,@"workspace_root",[NSNumber numberWithBool:YES],@"unreadable",nil]];
            else if (settlement==0) [records addObject:record];
        } else if ([unconfirmed containsObject:truth]) [records addObject:record];
        else if (PCBuildHistoryReceiptVersionOne([record objectForKey:@"owner_receipt_version"]) && PCBuildHistoryTypedTrue(record,@"launched")) {
            int settlement=[[self class] qualificationSettlementState:raw];
            if (settlement<0) [records addObject:[NSDictionary dictionaryWithObjectsAndKeys:identifier,@"build_identifier",_workspaceRoot,@"workspace_root",[NSNumber numberWithBool:YES],@"unreadable",nil]];
            else if (settlement==0) [records addObject:record];
        }
    }
    return records;
}


/* Rev5 P11-03 (same rule as the Tasks pane, W1-29-005): nil with *failure set when the history cannot be read, so the pane never
 * presents an unreadable history as "no builds".  The Builds directory is created when missing, so a nil root is a real failure. */
- (NSArray *)recentBuildsWithLimit:(NSUInteger)limit failure:(NSString **)failure
{
    NSString *root = [self buildsRoot];
    NSError *listError = nil;
    NSArray *names = nil;
    if (failure != NULL) *failure = nil;
    if ([root length] == 0U) {
        if (failure != NULL) *failure = @"the build history location could not be opened";
        return nil;
    }
    names = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:root error:&listError];
    if (names == nil) {
        if (failure != NULL) *failure = [NSString stringWithFormat:@"the build history cannot be listed (%@)",
            (listError != nil ? [listError localizedDescription] : @"unknown error")];
        return nil;
    }
    NSMutableArray *records = [NSMutableArray array];
    NSEnumerator *enumerator = [names objectEnumerator];
    NSString *name = nil;

    while ((name = [enumerator nextObject]) != nil) {
        if (![[[name pathExtension] lowercaseString] isEqualToString:@"plist"] || [name hasPrefix:@"."]) continue;
        NSString *recordPath=PCBuildHistoryOwnedRegularChild(root,name,NO);
        if ([recordPath length] == 0U) { if (failure!=NULL) *failure=[NSString stringWithFormat:@"build record path unavailable: %@",name]; return nil; }
        NSDictionary *record=PCBuildHistoryReadBoundDictionaryPropertyList(recordPath);
        if (![record isKindOfClass:[NSDictionary class]] ||
            ![[record objectForKey:@"recorded_at"] isKindOfClass:[NSDate class]] ||
            ![[record objectForKey:@"workspace_root"] isKindOfClass:[NSString class]] || ![[record objectForKey:@"workspace_root"] isAbsolutePath] ||
            ![[record objectForKey:@"build_identifier"] isKindOfClass:[NSString class]] ||
            ![[[record objectForKey:@"build_identifier"] stringByAppendingPathExtension:@"plist"] isEqual:name]) { if (failure!=NULL) *failure=[NSString stringWithFormat:@"build record unreadable or unclassifiable: %@",recordPath]; return nil; }
        NSDictionary *view=PCBuildHistoryResolvedRecord(record,_workspaceRoot);
        if (view!=nil) [records addObject:view];
    }

    [records sortUsingFunction:PCBuildHistoryCompareRecords context:NULL];
    if (limit > 0 && [records count] > limit)
        return [records subarrayWithRange:NSMakeRange(0, limit)];
    return records;
}

- (NSString *)ownedLogPathForBuildRecord:(NSDictionary *)record
{
    if (![record isKindOfClass:[NSDictionary class]]) return nil;
    NSString *logRoot=[PCWorkspaceIdentity
        ownedHistoryDirectoryForWorkspaceRoot:_workspaceRoot
                                     childName:@"BuildLogs"
                                createIfMissing:NO
                                         error:NULL];
    NSString *identifier=[record objectForKey:@"build_identifier"];
    NSString *recorded=[record objectForKey:@"log_path"];
    NSString *name, *path;
    if (![identifier isKindOfClass:[NSString class]] || ![identifier hasPrefix:@"BUILD-"] || !pc_id_valid([identifier UTF8String]) || ![recorded isKindOfClass:[NSString class]] ||
        ![recorded isEqualToString:[recorded stringByStandardizingPath]]) return nil;
    name=[NSString stringWithFormat:@"build-%@.log",identifier];
    path=PCBuildHistoryOwnedRegularChild(logRoot,name,NO);
    return ([path length]>0U && [[recorded stringByStandardizingPath] isEqual:path] ? path : nil);
}

- (NSString *)logTextForBuildRecord:(NSDictionary *)record
                           maxBytes:(NSUInteger)maxBytes
                          truncated:(BOOL *)truncated
{
    if (truncated != NULL) *truncated = NO;
    NSString *path=[self ownedLogPathForBuildRecord:record];
    if (path==nil) return nil;
    NSData *selected = PCBuildHistoryReadBoundTail(path, maxBytes, truncated);
    if (selected == nil) return nil;
    NSString *text = [[[NSString alloc] initWithData:selected encoding:NSUTF8StringEncoding] autorelease];
    if (text == nil) {
        NSString *fallback=[[[NSString alloc] initWithData:selected encoding:NSISOLatin1StringEncoding] autorelease];
        if (fallback != nil) text=[@"[Log is not valid UTF-8; showing a Latin-1 interpretation]\n\n" stringByAppendingString:fallback];
    }
    return text;
}

- (NSDictionary *)authoritativeSuccessfulBuildRecordWithIdentifier:(NSString *)buildIdentifier
                                                               error:(NSError **)error
{
    if (![buildIdentifier isKindOfClass:[NSString class]] || [buildIdentifier length] == 0U) {
        if (error != NULL) *error = PCBuildHistoryError(10, @"A durable build identifier is required for launch authority.");
        return nil;
    }
    NSString *root = PCBuildHistoryReadableRoot(_workspaceRoot,11,error);
    if ([root length] == 0U) {
        return nil;
    }
    NSError *listError=nil;
    NSArray *names = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:root error:&listError];
    if (names==nil) { if(error) *error=PCBuildHistoryError(15,(listError!=nil?[listError localizedDescription]:@"The durable build history cannot be listed.")); return nil; }
    NSEnumerator *enumerator = [names objectEnumerator];
    NSString *name = nil;
    NSDictionary *match = nil;
    NSUInteger matchingRecords = 0U;
    BOOL invalidMatch = NO;
    while ((name = [enumerator nextObject]) != nil) {
        if (![[[name pathExtension] lowercaseString] isEqualToString:@"plist"]) continue;
        NSString *path = PCBuildHistoryOwnedRegularChild(root, name, NO);
        NSDictionary *record = ([path length]>0U ? PCBuildHistoryReadBoundDictionaryPropertyList(path) : nil);
        if (![record isKindOfClass:[NSDictionary class]]) { if(error) *error=PCBuildHistoryError(15,@"A retained build history record cannot be read or parsed."); return nil; }
        record=PCBuildHistoryResolvedRecord(record,_workspaceRoot);
        if (record==nil) { if(error) *error=PCBuildHistoryError(15,@"A retained build history record cannot be bound to this workspace."); return nil; }
        id retainedIdentifier = [record objectForKey:@"build_identifier"];
        if (![retainedIdentifier isKindOfClass:[NSString class]] ||
            ![(NSString *)retainedIdentifier isEqualToString:buildIdentifier]) continue;
        matchingRecords++;
        if (!PCBuildHistoryAuthoritativeRecord(record, _workspaceRoot)) {
            invalidMatch = YES;
            continue;
        }
        match = record;
    }
    if (matchingRecords > 1U) { if(error) *error=PCBuildHistoryError(15,@"The durable build history contains duplicate records for this build identifier."); return nil; }
    if (matchingRecords != 1U || invalidMatch || match == nil) {
        if (error != NULL) *error = PCBuildHistoryError(12,
            @"Product currency is not established; rebuild or select explicitly.");
        return nil;
    }
    return match;
}

- (NSDictionary *)latestAuthoritativeSuccessfulBuildRecordWithError:(NSError **)error
{
    NSString *root = PCBuildHistoryReadableRoot(_workspaceRoot,13,error);
    if ([root length] == 0U) {
        return nil;
    }
    NSArray *names = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:root error:NULL];
    NSMutableArray *records = [NSMutableArray array];
    NSEnumerator *enumerator = [names objectEnumerator];
    NSString *name = nil;
    if (names == nil) {   /* G5C9 CD-26: an unlistable build history is never "no newer build" */
        if (error != NULL) *error = PCBuildHistoryError(15, @"The durable build history cannot be listed; no retained build is launch authority until it is reconciled.");
        return nil;
    }
    while ((name = [enumerator nextObject]) != nil) {
        if (![[[name pathExtension] lowercaseString] isEqualToString:@"plist"] || [name hasPrefix:@"."]) continue;
        NSString *path = PCBuildHistoryOwnedRegularChild(root, name, NO);
        NSDictionary *record = ([path length] > 0U ? PCBuildHistoryReadBoundDictionaryPropertyList(path) : nil);
        if (![record isKindOfClass:[NSDictionary class]]) {
            /* G5C9 CD-26: a damaged record may be the newest build; an older build is never promoted past it */
            if (error != NULL) *error = PCBuildHistoryError(15, [NSString stringWithFormat:
                @"Build history record %@ is damaged; no retained build is launch authority until it is reconciled.", name]);
            return nil;
        }
        record=PCBuildHistoryResolvedRecord(record,_workspaceRoot);
        if (record==nil) { if(error) *error=PCBuildHistoryError(15,@"A retained build history record cannot be bound to this workspace."); return nil; }
        if (PCBuildHistoryAuthoritativeRecord(record, _workspaceRoot)) [records addObject:record];
    }
    if ([records count]!=1U) {
        if (error!=NULL) *error=PCBuildHistoryError(14,([records count]>1U ? @"Current Build identity is unavailable; select a retained Build explicitly or rebuild." : @"Product currency is not established; rebuild or select explicitly."));
        return nil;
    }
    NSDictionary *candidate=[records objectAtIndex:0];
    NSDictionary *bound=[self authoritativeSuccessfulBuildRecordWithIdentifier:[candidate objectForKey:@"build_identifier"] error:error];
    if (bound==nil || ![bound isEqual:candidate] || [PCBuildHistoryStore revalidatedLaunchArtifactForBuildRecord:bound workspaceRoot:_workspaceRoot error:error]==nil) return nil;
    return bound;
}

/* G5C16 amend-contract §7.2 (fact F of the VERIFIED_BUILD provider, as amended by amend-final M1.2): read-only.  The newest
 * record, in PCBuildHistoryCompareRecords order, with action == "build", build_history_persisted typed true and cancelled
 * typed false, whatever its outcome.  A damaged or unlistable history returns nil with the error, exactly as
 * -latestAuthoritativeSuccessfulBuildRecordWithError: does (G5C9 CD-26): a damaged record may be the newest build. */

+ (BOOL)preflightBuildRootForWorkspaceRoot:(NSString *)workspaceRoot
                                     error:(NSError **)error
{
    NSString *canonical = PCBuildHistoryCanonicalWorkspace(workspaceRoot);
    if ([canonical length] == 0U) {
        if (error != NULL) *error = PCBuildHistoryError(20, @"The workspace root is not an authoritative directory.");
        return NO;
    }
    NSString *buildRoot = [[canonical stringByAppendingPathComponent:@"build"] stringByStandardizingPath];
    NSDictionary *attributes = [[NSFileManager defaultManager] fileAttributesAtPath:buildRoot traverseLink:NO];
    if (attributes == nil) return YES;
    if (![[attributes objectForKey:NSFileType] isEqualToString:NSFileTypeDirectory] ||
        ![[[buildRoot stringByResolvingSymlinksInPath] stringByStandardizingPath] isEqualToString:buildRoot]) {
        if (error != NULL) *error = PCBuildHistoryError(21,
            @"The workspace build root is a symlink or non-directory entry; build mutation is refused.");
        return NO;
    }
    return YES;
}

+ (NSString *)qualifiedBuildDirectoryPath:(NSString *)path
                             workspaceRoot:(NSString *)workspaceRoot
                                     error:(NSError **)error
{
    NSString *qualified = PCBuildHistoryQualifiedBuildPath(workspaceRoot, path, NSFileTypeDirectory);
    if ([qualified length] == 0U && error != NULL)
        *error = PCBuildHistoryError(22, @"The build directory is not a nofollow directory beneath the owned workspace build root.");
    return qualified;
}

+ (NSString *)qualifiedBuildRegularFilePath:(NSString *)path
                               workspaceRoot:(NSString *)workspaceRoot
                                       error:(NSError **)error
{
    NSString *qualified = PCBuildHistoryQualifiedBuildPath(workspaceRoot, path, NSFileTypeRegular);
    if ([qualified length] == 0U && error != NULL)
        *error = PCBuildHistoryError(23, @"The build file is not a nofollow regular file beneath the owned workspace build root.");
    return qualified;
}

+ (NSDictionary *)revalidatedLaunchArtifactForBuildRecord:(NSDictionary *)record
                                             workspaceRoot:(NSString *)workspaceRoot
                                                     error:(NSError **)error
{
    if (!PCBuildHistoryAuthoritativeRecord(record, workspaceRoot)) {
        if (error != NULL) *error = PCBuildHistoryError(24, @"The retained build record does not satisfy current successful-build authority rules.");
        return nil;
    }
    NSString *projectRoot=PCBuildHistoryProjectRoot(record,workspaceRoot);
    NSString *applicationPath = [self qualifiedBuildDirectoryPath:
        [record objectForKey:@"output_application_path"] workspaceRoot:projectRoot error:NULL];
    if ([applicationPath length] == 0U ||
        ![[[applicationPath pathExtension] lowercaseString] isEqualToString:@"app"]) {
        if (error != NULL) *error = PCBuildHistoryError(25, @"The retained application path is no longer an owned .app directory.");
        return nil;
    }
    NSString *contentsPath = [self qualifiedBuildDirectoryPath:
        [applicationPath stringByAppendingPathComponent:@"Contents"] workspaceRoot:projectRoot error:NULL];
    NSString *macOSPath = [self qualifiedBuildDirectoryPath:
        [contentsPath stringByAppendingPathComponent:@"MacOS"] workspaceRoot:projectRoot error:NULL];
    NSString *executablePath = [self qualifiedBuildRegularFilePath:
        [record objectForKey:@"output_executable_path"] workspaceRoot:projectRoot error:NULL];
    NSString *executablePrefix = ([macOSPath length] > 0U
        ? ([macOSPath hasSuffix:@"/"] ? macOSPath : [macOSPath stringByAppendingString:@"/"]) : nil);
    if ([contentsPath length] == 0U || [macOSPath length] == 0U ||
        [executablePath length] == 0U || ![executablePath hasPrefix:executablePrefix]) {
        if (error != NULL) *error = PCBuildHistoryError(26, @"The retained executable is no longer a directly owned executable beneath the application Contents/MacOS directory.");
        return nil;
    }
    NSString *expectedHash = [[record objectForKey:@"output_executable_sha256"] lowercaseString];
    NSString *actualHash = PCBuildHistorySHA256ForRegularFile(executablePath);
    if ([actualHash length] == 0U) {
        if (error != NULL) *error = PCBuildHistoryError(28, @"The executable cannot be read for verification.");
        return nil;
    }
    if (![[NSFileManager defaultManager] isExecutableFileAtPath:executablePath]) {
        if (error != NULL) *error = PCBuildHistoryError(26, @"The retained executable is no longer executable beneath the application Contents/MacOS directory.");
        return nil;
    }
    if (![actualHash isEqualToString:expectedHash]) {
        if (error != NULL) *error = PCBuildHistoryError(27, @"The built executable has changed since its durable successful-build record was retained. Rebuild before launch or debug.");
        return nil;
    }
    return [NSDictionary dictionaryWithObjectsAndKeys:
        applicationPath, @"application_path",
        executablePath, @"executable_path",
        actualHash, @"executable_sha256",
        [record objectForKey:@"build_identifier"], @"build_identifier",
        record, @"build_record", nil];
}

- (void)dealloc
{
    [_workspaceRoot release];
    [_workspaceIdentifier release];
    [super dealloc];
}
@end
