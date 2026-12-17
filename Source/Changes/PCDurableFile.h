#ifndef PC_DURABLE_FILE_H
#define PC_DURABLE_FILE_H
/* IR1 R-04: durable writes for user source and the Change Ledger's retained state.
 * There is exactly one durability primitive in Pantheon Code: pc_ln_durable_sync() (PCLineageCore.h; F_FULLFSYNC on Mac OS X,
 * fsync(2) only where F_FULLFSYNC is unsupported).  These helpers compose it; they define no second durability policy.
 * Every function returns 0 on success and -1 on failure with errno set; on -1 the final path is untouched.
 * G5C9 DH-2: pc_df_write_file returns -2 when the rename happened (the new bytes ARE in place) but the directory sync failed:
 * callers that compare with 0 still fail closed, and a caller that must know whether the path changed can tell. */
#include <stddef.h>
#include <sys/types.h>
#include <errno.h>

/* temp file in the destination directory + pc_ln_durable_sync + rename(2) + pc_ln_durable_sync of the directory.
 * mode < 0: keep the existing file's permission bits (0644 when the file does not exist); otherwise use `mode`. */
int pc_df_write_file(const char *path, const void *data, size_t len, int mode);
int pc_df_write_file_checked(const char *path, const void *data, size_t len, int mode, int (*beforeRename)(const char *path, void *context), void *context);
/* Publish only if absent, atomically; -2 means published but directory sync failed. */
int pc_df_write_file_new(const char *path, const void *data, size_t len, int mode);
/* Rev5 W2-P4 (P4-05): pc_df_write_file for a retained RECORD whose caller reports success or refusal from the write.  A -2 (record in
 * place, directory sync failed) has the directory sync retried once.  If it still fails and this write CREATED the file, the record is
 * withdrawn (unlinked, directory sync attempted) so a refused write leaves no record owned by the live incarnation and a record
 * reported not persisted does not exist on disk.  If the write replaced an existing record the previous record is already gone, so the
 * new one is left in place.  Returns 0 (durable) or -1 (not durable; errno set). */
int pc_df_write_file_record(const char *path, const void *data, size_t len, int mode);
/* pc_ln_durable_sync of an existing regular file (opened read-only). */
int pc_df_sync_file(const char *path);
/* pc_ln_durable_sync of the directory containing `path` (makes a create/rename of `path` durable). */
int pc_df_sync_parent_directory(const char *path);
/* Confirm the parent of already-visible, separately bound bytes.  This is a
 * read-side durability barrier, not an owner write; callers must compare the
 * exact bound bytes on both sides and account for any write independently. */
int pc_df_confirm_parent_directory(const char *path);
/* pc_ln_durable_sync of every regular file under `root` (a retained-original tree), then of every directory, deepest
 * first.  Symbolic links are neither followed nor synced.  A file or directory that cannot be opened fails the call. */
int pc_df_sync_tree(const char *root);

#ifdef __OBJC__
#import <Foundation/Foundation.h>
/* G5C9 WP-2 (durable-state audit DH-4/DH-5/DH-8/DH-16, CD-7/CD-8/CD-21/CD-23): the one durable Objective-C writer for retained
 * state.  -[NSDictionary writeToFile:atomically:] renames a temporary into place without F_FULLFSYNC and without syncing the
 * directory, so after a power loss the previous version (or a zero-length file) can stand at the final name.  These compose
 * pc_df_write_file (temp + pc_ln_durable_sync + rename + directory sync); they define no second durability policy.
 * Property lists are written in the XML format -writeToFile:atomically: uses, so every existing reader is unchanged. */
static inline BOOL PCDurableWriteData(NSData *data, NSString *path)
{
    if (![data isKindOfClass:[NSData class]] || ![path isKindOfClass:[NSString class]] || [path length] == 0U) return NO;
    return pc_df_write_file([path fileSystemRepresentation], [data bytes], (size_t)[data length], -1) == 0 ? YES : NO;
}

/* Rev5 (Haiku W1-20-001): the writer's three outcomes for callers that must act differently on them.  0 = durable; -1 = the
 * final name was not replaced (nothing new is visible); -2 = the new bytes ARE in place but the directory sync failed (visible, not
 * proven durable).  A caller that rolls back related state on failure must not treat -2 as -1. */
static inline int PCDurableWriteObjectStatus(id object, NSString *path)
{
    NSData *data = nil;
    if (![path isKindOfClass:[NSString class]] || [path length] == 0U) return -1;
    if ([object isKindOfClass:[NSData class]]) data = (NSData *)object;
    else if ([object isKindOfClass:[NSString class]]) data = [(NSString *)object dataUsingEncoding:NSUTF8StringEncoding];
    else if ([object isKindOfClass:[NSDictionary class]] || [object isKindOfClass:[NSArray class]])
        data = [NSPropertyListSerialization dataFromPropertyList:object format:NSPropertyListXMLFormat_v1_0 errorDescription:NULL];
    if (![data isKindOfClass:[NSData class]]) return -1;
    return pc_df_write_file([path fileSystemRepresentation], [data bytes], (size_t)[data length], -1);
}

/* Rev5 W2-P4 (P4-05): the one handling of the -2 outcome for a retained RECORD (see pc_df_write_file_record). */
static inline BOOL PCDurableWriteRecordObject(id object, NSString *path)
{
    NSData *data = nil;
    if (![path isKindOfClass:[NSString class]] || [path length] == 0U) return NO;
    if ([object isKindOfClass:[NSData class]]) data = (NSData *)object;
    else if ([object isKindOfClass:[NSString class]]) data = [(NSString *)object dataUsingEncoding:NSUTF8StringEncoding];
    else if ([object isKindOfClass:[NSDictionary class]] || [object isKindOfClass:[NSArray class]])
        data = [NSPropertyListSerialization dataFromPropertyList:object format:NSPropertyListXMLFormat_v1_0 errorDescription:NULL];
    if (![data isKindOfClass:[NSData class]]) return NO;
    return pc_df_write_file_record([path fileSystemRepresentation], [data bytes], (size_t)[data length], -1) == 0 ? YES : NO;
}

static inline BOOL PCDurableWriteObject(id object, NSString *path)
{
    NSData *data = nil;
    if ([object isKindOfClass:[NSData class]]) return PCDurableWriteData((NSData *)object, path);
    if ([object isKindOfClass:[NSString class]])
        return PCDurableWriteData([(NSString *)object dataUsingEncoding:NSUTF8StringEncoding], path);
    if (![object isKindOfClass:[NSDictionary class]] && ![object isKindOfClass:[NSArray class]]) return NO;
    data = [NSPropertyListSerialization dataFromPropertyList:object format:NSPropertyListXMLFormat_v1_0 errorDescription:NULL];
    return PCDurableWriteData(data, path);
}

static inline BOOL PCDurableWriteString(NSString *string, NSString *path, NSStringEncoding encoding, NSError **error)
{
    NSData *data = ([string isKindOfClass:[NSString class]] ? [string dataUsingEncoding:encoding] : nil);
    BOOL ok = (data != nil && PCDurableWriteData(data, path));
    if (error != NULL) *error = (ok ? nil : [NSError errorWithDomain:NSPOSIXErrorDomain code:(errno != 0 ? errno : EIO) userInfo:nil]);
    return ok;
}
#endif
#endif
