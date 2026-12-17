#import "PCRuntimeScenarioStore.h"
#import "../Workspace/PCWorkspaceIdentity.h"
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <unistd.h>
#include "../Changes/PCDurableFile.h"   /* G5C9 WP-2: the one durable writer for retained state */

static id PCRuntimeScenarioReadBoundPropertyList(NSString *path)
{
    struct stat before, opened, after, named;
    int descriptor;
    unsigned long long targetBytes, totalRead = 0ULL;
    NSMutableData *data;
    unsigned char buffer[64U * 1024U];

    if (![path isKindOfClass:[NSString class]] || [path length] == 0U) return nil;
    if (lstat([path fileSystemRepresentation], &before) != 0 || !S_ISREG(before.st_mode)) return nil;
    descriptor = open([path fileSystemRepresentation], O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (descriptor < 0) return nil;
    if (fstat(descriptor, &opened) != 0 || !S_ISREG(opened.st_mode) ||
        before.st_dev != opened.st_dev || before.st_ino != opened.st_ino || opened.st_size < 0 ||
        (unsigned long long)opened.st_size > (unsigned long long)~(NSUInteger)0) {
        (void)close(descriptor);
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
        (void)close(descriptor);
        return nil;
    }
    if (fstat(descriptor, &after) != 0 || !S_ISREG(after.st_mode) ||
        opened.st_dev != after.st_dev || opened.st_ino != after.st_ino ||
        opened.st_size != after.st_size || totalRead != targetBytes ||
        lstat([path fileSystemRepresentation], &named)!=0 || !S_ISREG(named.st_mode) ||
        opened.st_dev!=named.st_dev || opened.st_ino!=named.st_ino || opened.st_size!=named.st_size) {
        (void)close(descriptor);
        return nil;
    }
    (void)close(descriptor);
    return [NSPropertyListSerialization propertyListFromData:[NSData dataWithData:data]
        mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL];
}

static NSString *PCRuntimeScenarioErrorDomain =
    @"PantheonCode.RuntimeScenario";

static BOOL PCRuntimeScenarioSafeIdentifier(id value)
{
    if (![value isKindOfClass:[NSString class]] || [(NSString *)value length] == 0U) return NO;
    NSString *identifier=(NSString *)value;
    return (![identifier hasPrefix:@"."] && [[identifier lastPathComponent] isEqualToString:identifier]);
}

static NSString *PCRuntimeScenarioOwnedRegularChild(NSString *root, id name, BOOL allowMissing)
{
    return PCWorkspaceIdentityRegularChild(root,name,allowMissing);
}

@implementation PCRuntimeScenarioStore

+ (NSString *)scenarioRootForWorkspaceRoot:(NSString *)workspaceRoot
                                     error:(NSError **)error
{
    return [PCWorkspaceIdentity
        ownedHistoryDirectoryForWorkspaceRoot:workspaceRoot
                                     childName:@"RuntimeScenarios"
                                createIfMissing:YES
                                         error:error];
}

+ (BOOL)persistScenarioRecord:(NSDictionary *)record
                        error:(NSError **)error
{
    NSString *identifier = [record objectForKey:@"scenario_identifier"];
    NSString *workspaceRoot = [record objectForKey:@"workspace_root"];

    if (!PCRuntimeScenarioSafeIdentifier(identifier) ||
        ![workspaceRoot isKindOfClass:[NSString class]] || [workspaceRoot length] == 0) {
        if (error != NULL) {
            *error = [NSError errorWithDomain:PCRuntimeScenarioErrorDomain
                                         code:1
                                     userInfo:[NSDictionary dictionaryWithObject:
                                         @"Runtime Scenario records require a scenario identifier and workspace root."
                                         forKey:NSLocalizedDescriptionKey]];
        }
        return NO;
    }

    NSString *root = [self scenarioRootForWorkspaceRoot:workspaceRoot
                                                   error:error];
    if ([root length] == 0)
        return NO;

    NSString *recordName = [identifier stringByAppendingPathExtension:@"plist"];
    NSString *path = PCRuntimeScenarioOwnedRegularChild(root, recordName, YES);
    if ([path length] == 0U) return NO;

    BOOL wrote = PCDurableWriteRecordObject(record, path);   /* P4-05 */
    if (!wrote || PCRuntimeScenarioOwnedRegularChild(root,recordName,NO) == nil)
        return NO;
    NSData *encoded=[NSPropertyListSerialization dataFromPropertyList:record format:NSPropertyListXMLFormat_v1_0 errorDescription:NULL];
    id expected=[NSPropertyListSerialization propertyListFromData:encoded mutabilityOption:NSPropertyListImmutable format:NULL errorDescription:NULL];
    if (expected==nil || ![expected isEqual:PCRuntimeScenarioReadBoundPropertyList(path)]) {
        if (error!=NULL) *error=[NSError errorWithDomain:PCRuntimeScenarioErrorDomain code:3 userInfo:[NSDictionary dictionaryWithObject:@"The retained record could not be confirmed after writing." forKey:NSLocalizedDescriptionKey]];
        return NO;
    }
    return YES;
}

+ (NSArray *)scenariosForWorkspaceRoot:(NSString *)workspaceRoot
{
    NSString *root = [self scenarioRootForWorkspaceRoot:workspaceRoot
                                                   error:NULL];
    if ([root length] == 0)
        return nil;

    NSArray *names = [[NSFileManager defaultManager]
        contentsOfDirectoryAtPath:root error:NULL];
    NSMutableArray *records = [NSMutableArray array];
    BOOL incomplete=NO;
    NSEnumerator *enumerator;
    if (names==nil) return nil;
    enumerator = [names objectEnumerator];
    NSString *name = nil;

    while ((name = [enumerator nextObject]) != nil) {
        if (![[name pathExtension] isEqualToString:@"plist"])
            continue;
        NSString *recordPath=PCRuntimeScenarioOwnedRegularChild(root,name,NO);
        if ([recordPath length] == 0U) { incomplete=YES; continue; }
        NSDictionary *record=(NSDictionary *)PCRuntimeScenarioReadBoundPropertyList(recordPath);
        if (![record isKindOfClass:[NSDictionary class]]) { incomplete=YES; continue; }
        id identifier=[record objectForKey:@"scenario_identifier"];
        id recordWorkspace=[record objectForKey:@"workspace_root"];
        id createdAt=[record objectForKey:@"created_at"];
        if (!PCRuntimeScenarioSafeIdentifier(identifier) ||
            ![[[(NSString *)identifier stringByAppendingPathExtension:@"plist"] description] isEqualToString:name] ||
            ![recordWorkspace isKindOfClass:[NSString class]] || ![createdAt isKindOfClass:[NSDate class]]) { incomplete=YES; continue; }
        NSString *recordCanonical=[[[(NSString *)recordWorkspace stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
        NSString *workspaceCanonical=[[[workspaceRoot stringByStandardizingPath] stringByResolvingSymlinksInPath] stringByStandardizingPath];
        if ([workspaceCanonical isEqualToString:recordCanonical]) [records addObject:record];
    }

    NSSortDescriptor *sort = [[[NSSortDescriptor alloc]
        initWithKey:@"created_at" ascending:NO] autorelease];
    [records sortUsingDescriptors:[NSArray arrayWithObject:sort]];
    if (incomplete) [records addObject:[NSDictionary dictionaryWithObjectsAndKeys:@"UNAVAILABLE",@"result",@"Some retained scenarios are unavailable.",@"title",@"Some scenario records could not be read or verified.",@"message",nil]];
    return records;
}


@end
