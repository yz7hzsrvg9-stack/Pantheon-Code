#import "PCFileTransaction.h"
#include "PCDurableFile.h"
#include "../Stage16/PCFaultPoint.h"
#import "PCChangeLedger.h"
#import "PCPatchMatcher.h"
#import "PCWorkspace.h"
#import "PCRefusalDeclaration.h"
#import <CommonCrypto/CommonDigest.h>
#include <stdio.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <unistd.h>

static NSData *PCFileTransactionReadBoundRegularFile(NSString *path)
{
    struct stat before, opened, after;
    int descriptor;
    NSMutableData *data;
    unsigned long long targetBytes, totalRead = 0ULL;
    unsigned char buffer[64U * 1024U];

    if (![path isKindOfClass:[NSString class]] || [path length] == 0U) return nil;
    if (lstat([path fileSystemRepresentation], &before) != 0 || !S_ISREG(before.st_mode)) return nil;
    descriptor = open([path fileSystemRepresentation], O_RDONLY);
    if (descriptor < 0) return nil;
    if (fstat(descriptor, &opened) != 0 || !S_ISREG(opened.st_mode) ||
        before.st_dev != opened.st_dev || before.st_ino != opened.st_ino ||
        opened.st_size < 0 ||
        (unsigned long long)opened.st_size > (unsigned long long)NSUIntegerMax) {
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
        if (count > 0) {
            [data appendBytes:buffer length:(NSUInteger)count];
            totalRead += (unsigned long long)count;
            continue;
        }
        if (count == 0) break;
        if (errno == EINTR) continue;
        (void)close(descriptor);
        return nil;
    }
    if (fstat(descriptor, &after) != 0 || !S_ISREG(after.st_mode) ||
        opened.st_dev != after.st_dev || opened.st_ino != after.st_ino ||
        opened.st_size != after.st_size || totalRead != targetBytes) {
        (void)close(descriptor);
        return nil;
    }
    (void)close(descriptor);
    return [NSData dataWithData:data];
}

static NSString *PCFileTransactionErrorDomain =
    @"PantheonCode.FileTransaction";

static NSError *PCTransactionError(NSInteger code, NSString *message)
{
    return [NSError errorWithDomain:PCFileTransactionErrorDomain
                               code:code
                           userInfo:[NSDictionary dictionaryWithObject:
                               (message != nil ? message :
                                   @"Transactional file edit failed.")
                                                                  forKey:NSLocalizedDescriptionKey]];
}

static NSError *PCTransactionPartialCommitError(NSInteger code, NSString *message)
{
    NSDictionary *info = [NSDictionary dictionaryWithObjectsAndKeys:
        (message != nil ? message : @"Source mutation committed without a provable complete transaction."),
            NSLocalizedDescriptionKey,
        [NSNumber numberWithBool:YES], @"workspace_mutated",
        [NSNumber numberWithBool:YES], @"reconciliation_required",
        [NSNumber numberWithBool:YES], @"rebuild_required",
        @"PARTIAL_COMMIT_REBUILD_REQUIRED", @"transaction_truth_state",
        nil];
    return [NSError errorWithDomain:PCFileTransactionErrorDomain
                               code:code
                           userInfo:info];
}

/* the workspace provably did not change, but edit authority could not
 * be brought back into agreement with it. */
static NSError *PCTransactionLedgerDivergenceError(NSInteger code, NSString *message)
{
    NSDictionary *info = [NSDictionary dictionaryWithObjectsAndKeys:
        message, NSLocalizedDescriptionKey,
        [NSNumber numberWithBool:NO], @"workspace_mutated",
        [NSNumber numberWithBool:YES], @"reconciliation_required",
        [NSNumber numberWithBool:NO], @"rebuild_required",
        @"LEDGER_RECONCILIATION_REQUIRED", @"transaction_truth_state",
        nil];
    return [NSError errorWithDomain:PCFileTransactionErrorDomain
                               code:code
                           userInfo:info];
}

/* G5C16 A.3 truth keys: the same error with extra userInfo facts (edit_identifier, edit_retained, rollback_proof). */
static NSError *PCTransactionErrorWithTruth(NSError *error, NSDictionary *truth)
{
    NSMutableDictionary *info;
    if (error == nil || [truth count] == 0U) return error;
    info = [NSMutableDictionary dictionaryWithDictionary:([error userInfo] != nil ? [error userInfo] : [NSDictionary dictionary])];
    [info addEntriesFromDictionary:truth];
    return [NSError errorWithDomain:[error domain] code:[error code] userInfo:info];
}

/* G5C16 A.3: ROLLED_BACK is legal only with a re-read of the durable location after the undo that finds the pre-call
 * state.  Returns the proof (path, expected and re-read SHA-256) or nil when the re-read does not prove it. */
static NSDictionary *PCTransactionRollbackProof(NSString *path, NSString *originalHash, NSString *stage)
{
    NSString *reread = [PCFileTransaction sha256ForFileAtPath:path];
    if (reread == nil || originalHash == nil || [reread caseInsensitiveCompare:originalHash] != NSOrderedSame) return nil;
    return [NSDictionary dictionaryWithObjectsAndKeys:
        path, @"path", originalHash, @"expected_sha256", reread, @"reread_sha256", stage, @"stage", nil];
}

static NSDictionary *PCTransactionRolledBackTruth(NSString *editID, NSDictionary *proof)
{
    return [NSDictionary dictionaryWithObjectsAndKeys:
        editID, @"edit_identifier", proof, @"rollback_proof", nil];
}

@interface PCFileTransaction (Private)
+ (NSString *)preferredLineEndingForText:(NSString *)text;
+ (NSString *)replacementText:(NSString *)replacement
           adaptedForLineEnding:(NSString *)lineEnding;
+ (NSString *)simpleDiffForPath:(NSString *)path
                        oldText:(NSString *)oldText
                        newText:(NSString *)newText
                       strategy:(NSString *)strategy;
@end

/* LT (W1-18-012): the Change Ledger's reserved created-file marker suffix (PCChangeLedger.m before/ tree). */
static BOOL PCFileTransactionNameIsLedgerReserved(NSString *path)
{
    return [path isKindOfClass:[NSString class]] && [path hasSuffix:@".pantheon-code-created-file"];
}

/* Audit DEV-01: the one STALE_SOURCE refusal for a patch this transaction never wrote (the pre-write recheck and the check made
 * immediately before the rename both use it).  The retained edit is withdrawn without touching the file, whatever it now holds. */
static NSError *PCFileTransactionStaleSourceRefusal(PCChangeLedger *ledger, NSString *editID, NSString *path, NSString *originalHash,
                                                    NSString *expectedSHA256, NSString *liveHash, NSString *stage)
{
    NSError *result = nil;
    NSError **error = &result;
    NSError *staleWithdrawError = nil;
    BOOL staleWithdrawn = [ledger abandonNeverWrittenEditIdentifier:editID error:&staleWithdrawError];   /* audit DEV-04: this transaction never wrote */
    if (error != NULL) {
        NSError *stale = PCTransactionError(8,
            [NSString stringWithFormat:
                @"STALE_SOURCE: expected SHA-256 %@ but current file is %@. "
                 "Reread the file before editing.",
                 expectedSHA256, (liveHash != nil ? liveHash : @"unreadable")]);
        if (staleWithdrawn)
            *error = PCTransactionErrorWithTruth(stale,
                PCTransactionRolledBackTruth(editID, [NSDictionary dictionaryWithObjectsAndKeys:
                    path, @"path", originalHash, @"expected_sha256", stage, @"stage", nil]));
        else {
            NSMutableArray *records=[NSMutableArray array];
            id existing=[[staleWithdrawError userInfo] objectForKey:@"mutation_records"];
            if ([existing isKindOfClass:[NSArray class]]) [records addObjectsFromArray:existing];
            if (![records containsObject:editID]) [records addObject:editID];
            NSString *journal=[[ledger currentTaskPath] stringByAppendingPathComponent:@"active-edits.plist"];
            if (journal!=nil && ![records containsObject:journal]) [records addObject:journal];
            *error = PCTransactionErrorWithTruth((staleWithdrawError?:stale),
                [NSDictionary dictionaryWithObjectsAndKeys:editID,@"edit_identifier",records,@"mutation_records",[NSString stringWithFormat:@"%@ %@",[(staleWithdrawError?:stale) localizedDescription],[stale localizedDescription]],NSLocalizedDescriptionKey,nil]);
        }
    }
    return result;
}

/* Audit DEV-01: run by the durable writer after the staged file is synced and immediately before its rename; a file changed since
 * the pre-write recheck (an editor's save during staging) refuses the rename, so that save is never overwritten. */
typedef struct { NSString *originalHash; NSString *liveHash; BOOL refused; } PCFileTransactionPublishCheck;
static int PCFileTransactionBeforePublish(const char *fsPath, void *context)
{
    PCFileTransactionPublishCheck *check = (PCFileTransactionPublishCheck *)context;
    NSString *live = [PCFileTransaction sha256ForFileAtPath:[[NSFileManager defaultManager] stringWithFileSystemRepresentation:fsPath length:strlen(fsPath)]];
    if (live != nil && [live caseInsensitiveCompare:check->originalHash] == NSOrderedSame) return 0;
    check->liveHash = live; check->refused = YES; errno = ESTALE;
    return -1;
}

@implementation PCFileTransaction

+ (NSString *)sha256ForData:(NSData *)data
{
    if (data == nil)
        return nil;

    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    char hex[(CC_SHA256_DIGEST_LENGTH * 2) + 1];
    unsigned int i;

    CC_SHA256([data bytes], (CC_LONG)[data length], digest);

    for (i = 0; i < CC_SHA256_DIGEST_LENGTH; i++)
        sprintf(hex + (i * 2), "%02x", digest[i]);

    hex[CC_SHA256_DIGEST_LENGTH * 2] = '\0';
    return [NSString stringWithUTF8String:hex];
}

/* F-14: the hash of the content with purely cosmetic differences removed -- line-ending style (CRLF/CR -> LF), trailing spaces and
 * tabs on a line, and blank lines or the missing/extra newline at the end of the file.  Indentation and every other byte stay,
 * so a change that could alter meaning is never folded.  Engineering progress is credited on this hash, not on the raw bytes. */
+ (NSString *)canonicalSha256ForData:(NSData *)data
{
    const unsigned char *in;
    NSUInteger n, i, o = 0U, lineStart = 0U;
    NSMutableData *out;
    unsigned char *buf;
    if (data == nil) return nil;
    in = (const unsigned char *)[data bytes];
    n = [data length];
    out = [NSMutableData dataWithLength:n + 1U];
    buf = (unsigned char *)[out mutableBytes];
    for (i = 0U; i < n; i++) {
        unsigned char c = in[i];
        if (c == '\r') { if (i + 1U < n && in[i + 1U] == '\n') i++; c = '\n'; }
        if (c == '\n') {
            while (o > lineStart && (buf[o - 1U] == ' ' || buf[o - 1U] == '\t')) o--;
            buf[o++] = '\n';
            lineStart = o;
        } else buf[o++] = c;
    }
    while (o > lineStart && (buf[o - 1U] == ' ' || buf[o - 1U] == '\t')) o--;   /* trailing blanks of an unterminated last line */
    while (o > 0U && buf[o - 1U] == '\n') o--;                                    /* trailing blank lines and the final newline */
    return [self sha256ForData:[NSData dataWithBytes:buf length:o]];
}

+ (NSString *)sha256ForFileAtPath:(NSString *)path
{
    if (path == nil)
        return nil;

    return [self sha256ForData:PCFileTransactionReadBoundRegularFile(path)];
}

+ (NSString *)preferredLineEndingForText:(NSString *)text
{
    if (text == nil || [text length] == 0)
        return @"\n";

    NSUInteger crlf = 0;
    NSUInteger lf = 0;
    NSUInteger cr = 0;
    NSUInteger i;
    NSUInteger length = [text length];

    for (i = 0; i < length; i++) {
        unichar c = [text characterAtIndex:i];

        if (c == '\r') {
            if (i + 1 < length &&
                [text characterAtIndex:i + 1] == '\n') {
                crlf++;
                i++;
            } else {
                cr++;
            }
        } else if (c == '\n') {
            lf++;
        }
    }

    if (crlf >= lf && crlf >= cr && crlf > 0)
        return @"\r\n";

    if (cr > lf && cr > 0)
        return @"\r";

    return @"\n";
}

+ (NSString *)replacementText:(NSString *)replacement
           adaptedForLineEnding:(NSString *)lineEnding
{
    if (replacement == nil)
        return nil;

    NSMutableString *normalized =
        [[replacement mutableCopy] autorelease];

    [normalized replaceOccurrencesOfString:@"\r\n"
                                withString:@"\n"
                                   options:0
                                     range:NSMakeRange(0, [normalized length])];

    [normalized replaceOccurrencesOfString:@"\r"
                                withString:@"\n"
                                   options:0
                                     range:NSMakeRange(0, [normalized length])];

    if (lineEnding != nil &&
        ![lineEnding isEqualToString:@"\n"]) {
        [normalized replaceOccurrencesOfString:@"\n"
                                    withString:lineEnding
                                       options:0
                                         range:NSMakeRange(0, [normalized length])];
    }

    return normalized;
}

+ (NSString *)simpleDiffForPath:(NSString *)path
                        oldText:(NSString *)oldText
                        newText:(NSString *)newText
                       strategy:(NSString *)strategy
{
    NSMutableString *diff = [NSMutableString string];

    [diff appendFormat:@"--- %@ (before)\n", path];
    [diff appendFormat:@"+++ %@ (after)\n", path];
    [diff appendFormat:@"@@ %@ replacement @@\n",
        (strategy != nil ? strategy : @"transactional")];

    NSString *oldDisplay =
        [oldText stringByReplacingOccurrencesOfString:@"\r\n"
                                           withString:@"\n"];
    oldDisplay =
        [oldDisplay stringByReplacingOccurrencesOfString:@"\r"
                                              withString:@"\n"];

    NSString *newDisplay =
        [newText stringByReplacingOccurrencesOfString:@"\r\n"
                                           withString:@"\n"];
    newDisplay =
        [newDisplay stringByReplacingOccurrencesOfString:@"\r"
                                              withString:@"\n"];

    NSArray *oldLines = [oldDisplay componentsSeparatedByString:@"\n"];
    NSEnumerator *oldEnumerator = [oldLines objectEnumerator];
    NSString *line = nil;

    while ((line = [oldEnumerator nextObject]) != nil)
        [diff appendFormat:@"-%@\n", line];

    NSArray *newLines = [newDisplay componentsSeparatedByString:@"\n"];
    NSEnumerator *newEnumerator = [newLines objectEnumerator];

    while ((line = [newEnumerator nextObject]) != nil)
        [diff appendFormat:@"+%@\n", line];

    return diff;
}

+ (NSDictionary *)createTextFileAtPath:(NSString *)path content:(NSString *)content ledger:(PCChangeLedger *)ledger error:(NSError **)error
{
    struct stat st;
    if (![path isKindOfClass:[NSString class]] || ![content isKindOfClass:[NSString class]] || ledger==nil || PCFileTransactionNameIsLedgerReserved(path)) {
        if(error)*error=PCTransactionError(4,@"create_file requires a valid path and UTF-8 content."); return nil;
    }
    if (lstat([path fileSystemRepresentation],&st)==0 || errno!=ENOENT) { if(error)*error=PCTransactionError(6,@"create_file requires a path that does not exist."); return nil; }
    NSData *data=[content dataUsingEncoding:NSUTF8StringEncoding allowLossyConversion:NO];
    if (data==nil) { if(error)*error=PCTransactionError(11,@"The file content cannot be encoded as UTF-8."); return nil; }
    NSString *hash=[self sha256ForData:data];
    NSString *edit=[ledger retainFileForEditAtPath:path originalHash:nil intendedResultHash:hash error:error];
    if (edit==nil) return nil;
    if (![ledger requireCurrentExecutionEpoch:error]) { if(error)*error=PCTransactionErrorWithTruth(*error,[NSDictionary dictionaryWithObjectsAndKeys:edit,@"edit_identifier",[NSNumber numberWithBool:YES],@"edit_retained",nil]); return nil; }
    int written=pc_df_write_file_new([path fileSystemRepresentation],[data bytes],[data length],0644);
    int writeErrno=errno;
    if (written!=0) {
        if (written==-1 && writeErrno==EEXIST && [ledger abandonNeverWrittenEditIdentifier:edit error:NULL]) {
            /* audit DEV-04 (create twin): the exclusive link refused because someone else created the file meanwhile; this
             * transaction published nothing, and their file is left exactly as it is. */
            if(error)*error=PCTransactionError(6,@"create_file requires a path that does not exist; another program created it meanwhile and it was left unchanged.");
        } else if (written==-1 && lstat([path fileSystemRepresentation],&st)!=0 && errno==ENOENT && [ledger abandonUnappliedEditIdentifier:edit error:NULL]) {
            if(error)*error=PCTransactionError(12,@"The file could not be created; no file was written.");
        } else if(error) *error=PCTransactionErrorWithTruth(PCTransactionLedgerDivergenceError(20,@"The create outcome requires Change Ledger reconciliation."),[NSDictionary dictionaryWithObject:edit forKey:@"edit_identifier"]);
        return nil;
    }
    if (![[self sha256ForFileAtPath:path] isEqual:hash] || ![ledger recordEditIdentifier:edit path:path originalHash:nil resultHash:hash diff:@"" error:error]) {
        if(error)*error=PCTransactionErrorWithTruth(PCTransactionPartialCommitError(18,@"The file was created but edit recording or verification failed; reconciliation is required."),[NSDictionary dictionaryWithObject:edit forKey:@"edit_identifier"]);
        return nil;
    }
    return [NSDictionary dictionaryWithObjectsAndKeys:[ledger relativePathForWorkspaceFile:path],@"path",@"",@"original_sha256",hash,@"result_sha256",edit,@"edit_identifier",nil];
}

+ (NSDictionary *)applyTextPatchAtPath:(NSString *)path
                             expectedSHA256:(NSString *)expectedSHA256
                                    oldText:(NSString *)oldText
                                    newText:(NSString *)newText
                                     ledger:(PCChangeLedger *)ledger
                                      error:(NSError **)error
{
    if (path == nil || expectedSHA256 == nil ||
        oldText == nil || newText == nil || ledger == nil) {
        if (error != NULL)
            *error = PCTransactionError(4,
                @"apply_patch requires path, expected hash, old text and new text.");
        return nil;
    }

    if ([oldText length] == 0) {
        if (error != NULL)
            *error = PCTransactionError(5,
                @"apply_patch refuses an empty old_text match.");
        return nil;
    }

    NSFileManager *fm = [NSFileManager defaultManager];
    BOOL isDirectory = NO;

    if (![fm fileExistsAtPath:path isDirectory:&isDirectory] ||
        isDirectory) {
        if (error != NULL)
            *error = PCTransactionError(6,
                @"apply_patch requires an existing regular file.");
        return nil;
    }

    /* LT (Haiku W1-18-012, A1): the Change Ledger names a created file's task-start marker "<name>.pantheon-code-created-file" in
     * the same before/ tree as task-start copies, so a workspace file that itself ends in that suffix was retained under a marker
     * name: revert then deleted "<name>" (which may have existed at task start) and never restored the file.  Such a name is
     * reserved and refused before anything is retained. */
    if (PCFileTransactionNameIsLedgerReserved(path)) {
        if (error != NULL)
            *error = PCTransactionError(6,
                @"apply_patch refuses a file whose name ends in the Change Ledger's reserved suffix .pantheon-code-created-file (rename it first).");
        return nil;
    }

    NSData *originalData = PCFileTransactionReadBoundRegularFile(path);

    if (originalData == nil) {
        if (error != NULL)
            *error = PCTransactionError(7,
                @"Unable to read the current file before editing.");
        return nil;
    }

    if ([originalData length] >= 8U && memcmp([originalData bytes], "bplist00", 8U) == 0) {
        /* IR1 T-06: read_file shows a binary property list only as a decoded, read-only XML view.  That view is never
         * an edit base, and the binary bytes are not text: refuse before any retention or write. */
        if (error != NULL)
            /* B-15: facts {binary_plist:true, path} travel with the refusal (MODEL_CHOICE, 3; mutation NONE). */
            *error = PCTransactionErrorWithTruth(PCTransactionError(30,
                @"BINARY_PLIST_NOT_PATCHABLE: the file is a binary property list; read_file returns a decoded read-only view and apply_patch cannot edit it."),
                [NSDictionary dictionaryWithObjectsAndKeys:[NSNumber numberWithBool:YES], @"binary_plist", path, @"path", nil]);
        return nil;
    }

    NSString *originalHash = [self sha256ForData:originalData];

    if ([originalHash caseInsensitiveCompare:expectedSHA256] !=
        NSOrderedSame) {
        if (error != NULL)
            *error = PCTransactionError(8,
                [NSString stringWithFormat:
                    @"STALE_SOURCE: expected SHA-256 %@ but current file is %@. "
                     "Reread the file before editing.",
                     expectedSHA256, originalHash]);
        return nil;
    }

    /* Audit DEV-02: decode exactly as the workspace reader and the editor do (UTF-8, then MacRoman), so the text the model read
     * is the text it patches.  A UTF-16 file keeps its byte-order mark and byte order: the mark is set aside, the rest decoded with
     * the explicit byte order, and both restored when the patched text is encoded. */
    NSStringEncoding encoding = NSUTF8StringEncoding;
    NSData *byteOrderMark = nil, *textData = originalData;
    NSString *originalText = nil;
    {
        const unsigned char *b = (const unsigned char *)[originalData bytes];
        NSUInteger n = [originalData length];
        if (n >= 2U && ((b[0] == 0xFFU && b[1] == 0xFEU) || (b[0] == 0xFEU && b[1] == 0xFFU))) {
            encoding = (b[0] == 0xFFU ? NSUTF16LittleEndianStringEncoding : NSUTF16BigEndianStringEncoding);
            byteOrderMark = [originalData subdataWithRange:NSMakeRange(0U, 2U)];
            textData = [originalData subdataWithRange:NSMakeRange(2U, n - 2U)];
            originalText = [[[NSString alloc] initWithData:textData encoding:encoding] autorelease];
        } else {
            originalText = [PCWorkspace sourceStringFromData:originalData encoding:&encoding];
        }
    }

    if (originalText == nil) {
        if (error != NULL)
            *error = PCTransactionError(9,
                @"apply_patch only edits text the workspace can read: UTF-8, UTF-16 with a byte-order mark, or MacRoman.");
        return nil;
    }

    /*
     * IMPORTANT: the stale hash guard above is authoritative. Only after the
     * exact file identity has been verified do we permit conservative fuzzy
     * block matching to compensate for model quoting errors.
     */
    NSString *matchError = nil;
    NSDictionary *match =
        [PCPatchMatcher matchOldText:oldText
                              inText:originalText
                               error:&matchError];

    if (match == nil) {
        if (error != NULL)
            *error = PCTransactionError(10,
                (matchError != nil ? matchError :
                    @"apply_patch could not find a unique safe match."));
        return nil;
    }

    NSRange replacementRange =
        [[match objectForKey:@"range"] rangeValue];

    NSString *strategy =
        [match objectForKey:@"strategy"];

    NSNumber *confidence =
        [match objectForKey:@"confidence"];

    NSString *lineEnding =
        [self preferredLineEndingForText:originalText];

    NSString *adaptedNewText =
        [self replacementText:newText
           adaptedForLineEnding:lineEnding];

    NSMutableString *patchedText =
        [[originalText mutableCopy] autorelease];

    [patchedText replaceCharactersInRange:replacementRange
                               withString:adaptedNewText];

    NSData *patchedData =
        [patchedText dataUsingEncoding:encoding
                   allowLossyConversion:NO];
    if (patchedData != nil && byteOrderMark != nil) {   /* audit DEV-02: the original mark, then the text in its byte order */
        NSMutableData *withMark = [NSMutableData dataWithData:byteOrderMark];
        [withMark appendData:patchedData];
        patchedData = withMark;
    }

    if (patchedData == nil) {
        if (error != NULL)
            *error = PCTransactionError(11,
                @"The patched text cannot be encoded using the file's original encoding.");
        return nil;
    }

    NSDictionary *attributes =
        [fm attributesOfItemAtPath:path error:NULL];

    NSNumber *permissions =
        [attributes objectForKey:NSFilePosixPermissions];

    /* PENDING_EDIT_INTENT: retention records the exact result this
     * transaction intends to write, so any later rollback/recovery of the
     * pending edit is bound to {original, intended} and never overwrites
     * bytes this transaction cannot explain. */
    NSString *intendedResultHash = [self sha256ForData:patchedData];
    NSString *editID =
        [ledger retainFileForEditAtPath:path
                           originalHash:originalHash
                     intendedResultHash:intendedResultHash
                                  error:error];

    if (editID == nil) {
        return nil;
    }

    /* the workspace write is itself a mutation. Re-check the
     * installed epoch immediately before it so a writer whose lease ended
     * after retention is rejected before any workspace byte changes. The
     * retained-but-unapplied edit stays pending; reconciliation withdraws it
     * (original bytes remain). */
    if (![ledger requireCurrentExecutionEpoch:error]) {
        /* G5C16 A.3: the retention records are durable and stay pending (reconciliation withdraws them): DECLARED. */
        if (error != NULL)
            *error = PCTransactionErrorWithTruth(*error, [NSDictionary dictionaryWithObjectsAndKeys:
                editID, @"edit_identifier", [NSNumber numberWithBool:YES], @"edit_retained", nil]);
        return nil;
    }

    /* Rev5 W3G1-09 / H-02: the hash check above and the retention copy precede this point.  Re-verify the live file
     * immediately before the rename: a writer that changed it since is not overwritten silently and the retained pre-image
     * (which would no longer match the file) is withdrawn.  Same STALE_SOURCE refusal as the entry check. */
    {
        NSString *liveHash = [self sha256ForFileAtPath:path];
        if (liveHash == nil || [liveHash caseInsensitiveCompare:originalHash] != NSOrderedSame) {
            NSError *stale = PCFileTransactionStaleSourceRefusal(ledger, editID, path, originalHash, expectedSHA256, liveHash, @"PRE_WRITE_RECHECK");
            if (error != NULL) *error = stale;
            return nil;
        }
    }

    /*
     * IR1 R-04: durable atomic writer (temp + pc_ln_durable_sync + rename + directory sync; see PCDurableFile.h).
     * Retention, also durable, has already happened before this point.  On failure the final path is untouched, so the
     * existing failure branches below classify it exactly as before.  The file's permission bits are kept (mode -1);
     * the explicit restoration below is unchanged.
     */
    PCFileTransactionPublishCheck publishCheck;
    publishCheck.originalHash = originalHash; publishCheck.liveHash = nil; publishCheck.refused = NO;
    if ((PC_FAULT_POINT("R04.PATCH_RETAINED_BEFORE_WORKSPACE_WRITE"),   /* Debug-only; ((void)0) in Release */
         pc_df_write_file_checked([path fileSystemRepresentation], [patchedData bytes], (size_t)[patchedData length], -1,
                                  PCFileTransactionBeforePublish, &publishCheck)) != 0) {
        if (publishCheck.refused) {   /* audit DEV-01: refused before the rename; the other writer's bytes are untouched */
            NSError *stale = PCFileTransactionStaleSourceRefusal(ledger, editID, path, originalHash, expectedSHA256, publishCheck.liveHash, @"BEFORE_PUBLISH_RECHECK");
            if (error != NULL) *error = stale;
            return nil;
        }
        /* failure does not imply "no mutation", and "no mutation"
         * must not leave mutation authority behind.  Establish which. */
        NSString *afterFailureHash = [self sha256ForFileAtPath:path];
        if (afterFailureHash != nil &&
            [afterFailureHash caseInsensitiveCompare:originalHash] == NSOrderedSame) {
            NSError *withdrawError = nil;
            BOOL withdrawn = [ledger abandonUnappliedEditIdentifier:editID error:&withdrawError];
            if (error != NULL) {
                if (withdrawn)
                    /* G5C16 A.3: the file was re-read equal to its original (above) and the retention was withdrawn. */
                    *error = PCTransactionErrorWithTruth(PCTransactionError(12,
                        @"The atomic patched file write failed; the workspace was not changed and no edit remains retained."),
                        PCTransactionRolledBackTruth(editID, [NSDictionary dictionaryWithObjectsAndKeys:
                            path, @"path", originalHash, @"expected_sha256", afterFailureHash, @"reread_sha256",
                            @"WORKSPACE_WRITE", @"stage", nil]));
                else if ([[withdrawError domain] isEqualToString:@"PantheonCode.ChangeLedger"] && [withdrawError code] == 126)
                    /* G5C16 F37-06: the journal withdrew the edit but its annotation is not durable: partial commit. */
                    *error = withdrawError;
                else
                    *error = PCTransactionErrorWithTruth(PCTransactionLedgerDivergenceError(20,
                        @"The atomic patched file write failed and the workspace was not changed, but the retained edit could not be withdrawn from the active-edit journal. Reconcile the Change Ledger before reverting."),
                        [NSDictionary dictionaryWithObject:editID forKey:@"edit_identifier"]);
            }
        } else if (error != NULL) {
            *error = PCTransactionErrorWithTruth(PCTransactionPartialCommitError(19,
                @"The atomic patched file write reported failure, but the file no longer matches its verified original. The workspace may have changed; reconciliation plus rebuild are required."),
                [NSDictionary dictionaryWithObject:editID forKey:@"edit_identifier"]);
        }
        return nil;
    }

    if (permissions != nil) {
        NSError *permissionError = nil;
        if (![fm setAttributes:
                [NSDictionary dictionaryWithObject:permissions
                                            forKey:NSFilePosixPermissions]
              ofItemAtPath:path
                     error:&permissionError]) {
            NSError *rollbackError = nil;
            BOOL rolledBack = [ledger revertLastEdit:&rollbackError];
            NSDictionary *proof = (rolledBack ? PCTransactionRollbackProof(path, originalHash, @"PERMISSION_RESTORE") : nil);
            if (error != NULL) {
                *error = (proof != nil
                    ? PCTransactionErrorWithTruth(PCTransactionError(14,
                        @"The patched bytes were written but original file permissions could not be restored; the retained original was restored."),
                        PCTransactionRolledBackTruth(editID, proof))
                    : PCTransactionErrorWithTruth(PCTransactionPartialCommitError(15,
                        @"The patched bytes were written and permission restoration failed; rollback could not be proven. The workspace changed and reconciliation plus rebuild are required."),
                        [NSDictionary dictionaryWithObject:editID forKey:@"edit_identifier"]));
            }
            return nil;
        }
    }

    NSData *writtenData = PCFileTransactionReadBoundRegularFile(path);
    NSString *resultHash = [self sha256ForData:writtenData];
    NSString *expectedResultHash = [self sha256ForData:patchedData];

    if (resultHash == nil ||
        [resultHash caseInsensitiveCompare:expectedResultHash] !=
            NSOrderedSame) {
        NSError *rollbackError = nil;
        BOOL rolledBack = [ledger revertLastEdit:&rollbackError];
        NSDictionary *proof = (rolledBack ? PCTransactionRollbackProof(path, originalHash, @"POST_WRITE_VERIFY") : nil);
        if (error != NULL) {
            *error = (proof != nil
                ? PCTransactionErrorWithTruth(PCTransactionError(13,
                    @"Post-write verification failed; the retained original was restored."),
                    PCTransactionRolledBackTruth(editID, proof))
                : PCTransactionErrorWithTruth(PCTransactionPartialCommitError(16,
                    @"Post-write verification failed after the source changed, and rollback could not be proven. The workspace changed and reconciliation plus rebuild are required."),
                    [NSDictionary dictionaryWithObject:editID forKey:@"edit_identifier"]));
        }
        return nil;
    }

    NSString *relative = [ledger relativePathForWorkspaceFile:path];
    NSString *matchedOldText =
        [originalText substringWithRange:replacementRange];

    NSString *diff =
        [self simpleDiffForPath:
            (relative != nil ? relative : path)
                         oldText:matchedOldText
                         newText:adaptedNewText
                        strategy:strategy];

    NSError *recordError = nil;
    if (![ledger recordEditIdentifier:editID
                                 path:path
                         originalHash:originalHash
                           resultHash:resultHash
                                 diff:diff
                                error:&recordError]) {
        NSError *rollbackError = nil;
        BOOL rolledBack = [ledger revertLastEdit:&rollbackError];
        NSDictionary *proof = (rolledBack ? PCTransactionRollbackProof(path, originalHash, @"EDIT_RECORD") : nil);
        if (error != NULL) {
            /* G5C16 A.3: the recording failure keeps its own (ledger) classification; the proven rollback is its mutation. */
            *error = (proof != nil
                ? PCTransactionErrorWithTruth((recordError != nil ? recordError :
                    PCTransactionError(17,
                        @"Edit authority could not be retained; the source mutation was rolled back.")),
                    PCTransactionRolledBackTruth(editID, proof))
                : PCTransactionErrorWithTruth(PCTransactionPartialCommitError(18,
                    @"The source changed but edit authority could not be retained, and rollback could not be proven. The workspace changed and reconciliation plus rebuild are required."),
                    [NSDictionary dictionaryWithObject:editID forKey:@"edit_identifier"]));
        }
        return nil;
    }

    return [NSDictionary dictionaryWithObjectsAndKeys:
        (relative != nil ? relative : path), @"path",
        originalHash, @"original_sha256",
        resultHash, @"result_sha256",
        [self canonicalSha256ForData:originalData], @"original_canonical_sha256",
        [self canonicalSha256ForData:writtenData], @"result_canonical_sha256",
        editID, @"edit_identifier",
        ([ledger currentTaskIdentifier] != nil
            ? [ledger currentTaskIdentifier] : @""), @"task_identifier",
        diff, @"diff",
        [NSNumber numberWithUnsignedInt:(unsigned int)[originalData length]],
            @"original_bytes",
        [NSNumber numberWithUnsignedInt:(unsigned int)[patchedData length]],
            @"result_bytes",
        (strategy != nil ? strategy : @"unknown"), @"match_strategy",
        (confidence != nil ? confidence :
            [NSNumber numberWithDouble:0.0]), @"match_confidence",
        nil];
}

/* ---------------------------------------------------------------------------------------------------------------------
 * G5C16 change-error classification: ONE explicit table (provenance A.2 row; amend-provenance §3.2, §8 finding 27; G3).
 *
 * Every PCTransactionError(n,...), PCTransactionPartialCommitError(n,...), PCTransactionLedgerDivergenceError(n,...),
 * PCLedgerError(n,...), PCLedgerDivergenceError(n,...), PCLedgerPartialCommitError(n,...) and named-constant error number
 * in Changes/ has exactly one row here.  The lookup is a scan of this table: there is no switch and no default: arm on
 * error numbers.  Per row: the apply_patch classification, the revert_* classification, and the HOST invariant (used by
 * whichever column is HOST).
 *   PCCE_PLAIN      the row's columns apply, unless the error carries reconciliation_required (then as RECONCILE);
 *   PCCE_RECONCILE  a reconciliation/partial-commit builder: the code is resolved from the truth keys -
 *                   workspace_mutated or authority_committed -> *_PARTIAL_COMMIT (HOST, 2, DECLARED, invariant
 *                   CHANGE_TRANSACTION_COMPLETE, host_facts.stage = the number), otherwise *_RECONCILIATION_REQUIRED (HOST,
 *                   2, UNKNOWN, invariant CHANGE_LEDGER_AUTHORITY_AGREES_WITH_WORKSPACE).
 * Two rows are keyed on something other than the number: the foreign-domain row (domain neither FileTransaction nor
 * ChangeLedger, including a nil error) and the truth-state row (change_ledger_truth_state PENDING_EDIT_DIVERGENT).
 * R4 rows: FT 30 (binary plist, B-15), ledger 12 (nothing to revert, B-16), 15 (./ .. component, B-17), 37 (retained path
 * escapes through a symlink, B-18: the caller-supplied path is prechecked by the executor with the exported predicates).
 * ------------------------------------------------------------------------------------------------------------------- */
enum { PCCE_DOMAIN_FILE_TRANSACTION = 1, PCCE_DOMAIN_CHANGE_LEDGER = 2 };
enum { PCCE_PLAIN = 1, PCCE_RECONCILE = 2 };

typedef struct {
    int domain;
    int number;
    int kind;
    NSString *patchCode;  int patchProvenance;  int patchDisposition;
    NSString *revertCode; int revertProvenance; int revertDisposition;
    NSString *invariant;
} PCChangeErrorRow;

static const PCChangeErrorRow PCChangeErrorTable[] = {
    { PCCE_DOMAIN_FILE_TRANSACTION, 4, PCCE_PLAIN, @"PATCH_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"FILE_TRANSACTION_ERROR_ONLY_IN_APPLY_PATCH" },
    { PCCE_DOMAIN_FILE_TRANSACTION, 5, PCCE_PLAIN, @"PATCH_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"FILE_TRANSACTION_ERROR_ONLY_IN_APPLY_PATCH" },
    { PCCE_DOMAIN_FILE_TRANSACTION, 6, PCCE_PLAIN, @"PATCH_PATH_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"FILE_TRANSACTION_ERROR_ONLY_IN_APPLY_PATCH" },
    { PCCE_DOMAIN_FILE_TRANSACTION, 7, PCCE_PLAIN, @"PATCH_WRITE_FAILED", PC_PROV_ENVIRONMENT, PC_DISP_SCIENTIFIC, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"FILE_TRANSACTION_ERROR_ONLY_IN_APPLY_PATCH" },
    { PCCE_DOMAIN_FILE_TRANSACTION, 8, PCCE_PLAIN, @"PATCH_STALE_SOURCE", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"FILE_TRANSACTION_ERROR_ONLY_IN_APPLY_PATCH" },
    { PCCE_DOMAIN_FILE_TRANSACTION, 9, PCCE_PLAIN, @"PATCH_ENCODING_UNSUPPORTED", PC_PROV_MODEL_CHOICE, PC_DISP_SCIENTIFIC, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"FILE_TRANSACTION_ERROR_ONLY_IN_APPLY_PATCH" },
    { PCCE_DOMAIN_FILE_TRANSACTION, 10, PCCE_PLAIN, @"PATCH_MATCH_FAILED", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"FILE_TRANSACTION_ERROR_ONLY_IN_APPLY_PATCH" },
    { PCCE_DOMAIN_FILE_TRANSACTION, 11, PCCE_PLAIN, @"PATCH_NEW_TEXT_UNENCODABLE", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"FILE_TRANSACTION_ERROR_ONLY_IN_APPLY_PATCH" },
    { PCCE_DOMAIN_FILE_TRANSACTION, 12, PCCE_PLAIN, @"PATCH_WRITE_FAILED", PC_PROV_ENVIRONMENT, PC_DISP_SCIENTIFIC, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"FILE_TRANSACTION_ERROR_ONLY_IN_APPLY_PATCH" },
    { PCCE_DOMAIN_FILE_TRANSACTION, 13, PCCE_PLAIN, @"PATCH_WRITE_FAILED", PC_PROV_ENVIRONMENT, PC_DISP_SCIENTIFIC, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"FILE_TRANSACTION_ERROR_ONLY_IN_APPLY_PATCH" },
    { PCCE_DOMAIN_FILE_TRANSACTION, 14, PCCE_PLAIN, @"PATCH_WRITE_FAILED", PC_PROV_ENVIRONMENT, PC_DISP_SCIENTIFIC, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"FILE_TRANSACTION_ERROR_ONLY_IN_APPLY_PATCH" },
    { PCCE_DOMAIN_FILE_TRANSACTION, 15, PCCE_RECONCILE, @"PATCH_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHANGE_TRANSACTION_COMPLETE" },
    { PCCE_DOMAIN_FILE_TRANSACTION, 16, PCCE_RECONCILE, @"PATCH_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHANGE_TRANSACTION_COMPLETE" },
    { PCCE_DOMAIN_FILE_TRANSACTION, 17, PCCE_PLAIN, @"PATCH_WRITE_FAILED", PC_PROV_ENVIRONMENT, PC_DISP_SCIENTIFIC, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"FILE_TRANSACTION_ERROR_ONLY_IN_APPLY_PATCH" },
    { PCCE_DOMAIN_FILE_TRANSACTION, 18, PCCE_RECONCILE, @"PATCH_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHANGE_TRANSACTION_COMPLETE" },
    { PCCE_DOMAIN_FILE_TRANSACTION, 19, PCCE_RECONCILE, @"PATCH_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHANGE_TRANSACTION_COMPLETE" },
    { PCCE_DOMAIN_FILE_TRANSACTION, 20, PCCE_RECONCILE, @"PATCH_RECONCILIATION_REQUIRED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_RECONCILIATION_REQUIRED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHANGE_LEDGER_AUTHORITY_AGREES_WITH_WORKSPACE" },
    { PCCE_DOMAIN_FILE_TRANSACTION, 30, PCCE_PLAIN, @"PATCH_ENCODING_UNSUPPORTED", PC_PROV_MODEL_CHOICE, PC_DISP_SCIENTIFIC, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"FILE_TRANSACTION_ERROR_ONLY_IN_APPLY_PATCH" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 2, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"WORKSPACE_HISTORY_MANIFEST_DURABLE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 3, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"TASK_MANIFEST_DURABLE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 4, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"RETAINED_FILE_WITHIN_WORKSPACE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 5, PCCE_PLAIN, @"PATCH_PATH_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"REVERT_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"NONE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 6, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"RETAINED_EDIT_METADATA_DURABLE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 7, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"ACTIVE_RETAINED_EDIT_EXISTS" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 8, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"EDIT_METADATA_DURABLE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 9, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"ACTIVE_EDIT_JOURNAL_DURABLE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 10, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"RETAINED_DATA_AVAILABLE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 11, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"RETAINED_DATA_RESTORABLE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 12, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_NOTHING_TO_REVERT", PC_PROV_MODEL_CHOICE, PC_DISP_SCIENTIFIC, @"REVERT_PRECONDITION_NOT_IN_APPLY_PATCH" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 13, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_CONFLICT", PC_PROV_ENVIRONMENT, PC_DISP_SCIENTIFIC, @"REVERT_PRECONDITION_NOT_IN_APPLY_PATCH" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 14, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_NOTHING_TO_REVERT", PC_PROV_MODEL_CHOICE, PC_DISP_SCIENTIFIC, @"REVERT_PRECONDITION_NOT_IN_APPLY_PATCH" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 15, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"REVERT_PRECONDITION_NOT_IN_APPLY_PATCH" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 16, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_NOTHING_TO_REVERT", PC_PROV_MODEL_CHOICE, PC_DISP_SCIENTIFIC, @"REVERT_PRECONDITION_NOT_IN_APPLY_PATCH" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 17, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_NOTHING_TO_REVERT", PC_PROV_MODEL_CHOICE, PC_DISP_SCIENTIFIC, @"REVERT_PRECONDITION_NOT_IN_APPLY_PATCH" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 18, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_CONFLICT", PC_PROV_ENVIRONMENT, PC_DISP_SCIENTIFIC, @"REVERT_PRECONDITION_NOT_IN_APPLY_PATCH" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 19, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_CONFLICT", PC_PROV_ENVIRONMENT, PC_DISP_SCIENTIFIC, @"REVERT_PRECONDITION_NOT_IN_APPLY_PATCH" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 20, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_CONFLICT", PC_PROV_ENVIRONMENT, PC_DISP_SCIENTIFIC, @"REVERT_PRECONDITION_NOT_IN_APPLY_PATCH" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 21, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"TASK_MANIFEST_UPDATED" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 22, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"TASK_IDENTIFIER_SUPPLIED_VALID" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 26, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"BUILD_CHECKPOINT_DURABLE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 27, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHECKPOINT_IDENTIFIER_SUPPLIED" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 28, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHECKPOINT_BOUND_TO_TASK" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 29, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHECKPOINT_ON_CURRENT_EDIT_PATH" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 31, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"TASK_OPERATION_AUDIT_DURABLE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 33, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"TASK_MANIFEST_VALID" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 34, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"TASK_MANIFEST_AUTHORITY_VALID" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 35, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"EDIT_METADATA_VALID" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 36, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"WORKSPACE_RELATIVE_PATH_SAFE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 37, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"RETAINED_EDIT_PATH_WITHIN_WORKSPACE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 38, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"RETAINED_TASK_PATH_AVAILABLE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 39, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"ACTIVE_EDIT_JOURNAL_VALID" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 40, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"ACTIVE_EDIT_JOURNAL_IDENTIFIERS_VALID" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 41, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"ACTIVE_EDIT_JOURNAL_AUTHORITY_CONSISTENT" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 42, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"ACTIVE_EDIT_CACHE_MATCHES_JOURNAL" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 43, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHANGE_LEDGER_TASK_AUTHORITY_AVAILABLE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 44, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHANGE_LEDGER_TASK_CACHE_CURRENT" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 45, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHANGE_LEDGER_TASK_IDENTIFIER_VALID" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 47, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"ACTIVE_EDIT_AUTHORITY_PATH_VALID" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 48, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"ACTIVE_EDIT_AUTHORITY_IDENTIFIERS_VALID" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 49, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"ACTIVE_EDIT_METADATA_VALID" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 50, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERTED_EDIT_METADATA_DURABLE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 51, PCCE_RECONCILE, @"PATCH_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHANGE_TRANSACTION_COMPLETE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 52, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"EDIT_IDENTIFIER_LIST_VALID" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 53, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"EDIT_IDENTIFIER_LIST_AUTHORITY_VALID" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 54, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"EDIT_METADATA_CONSISTENT" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 55, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERTED_EDIT_METADATA_DURABLE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 56, PCCE_RECONCILE, @"PATCH_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHANGE_TRANSACTION_COMPLETE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 57, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"ROLLBACK_ROOT_VALID" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 58, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"ROLLBACK_ROOT_VALID" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 59, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"ROLLBACK_REMOVAL_VERIFIED" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 60, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"ROLLBACK_RESTORATION_VERIFIED" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 61, PCCE_RECONCILE, @"PATCH_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHANGE_TRANSACTION_COMPLETE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 62, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHECKPOINT_OPERATION_SUMMARY_DURABLE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 63, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHECKPOINT_ROLLBACK_IDENTIFIERS_VALID" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 64, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHECKPOINT_ROLLBACK_AUTHORITY_VALID" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 65, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHECKPOINT_ROLLBACK_DATA_PRESENT" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 66, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"ROLLBACK_OPERATION_IDENTIFIER_CREATED" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 67, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHECKPOINT_RESTORE_SUCCEEDS" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 68, PCCE_RECONCILE, @"PATCH_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHANGE_TRANSACTION_COMPLETE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 69, PCCE_RECONCILE, @"PATCH_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHANGE_TRANSACTION_COMPLETE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 70, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"ACTIVE_EDIT_AUTHORITY_PERSISTED" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 71, PCCE_RECONCILE, @"PATCH_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHANGE_TRANSACTION_COMPLETE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 72, PCCE_RECONCILE, @"PATCH_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHANGE_TRANSACTION_COMPLETE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 73, PCCE_RECONCILE, @"PATCH_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHANGE_TRANSACTION_COMPLETE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 74, PCCE_RECONCILE, @"PATCH_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHANGE_TRANSACTION_COMPLETE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 75, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_OPERATION_IDENTIFIER_CREATED" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 76, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERTED_FILE_REMOVAL_VERIFIED" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 77, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"PRE_EDIT_DATA_RESTORED" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 78, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERTED_FILE_RESTORATION_VERIFIED" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 79, PCCE_RECONCILE, @"PATCH_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHANGE_TRANSACTION_COMPLETE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 80, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_METADATA_DURABLE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 81, PCCE_RECONCILE, @"PATCH_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHANGE_TRANSACTION_COMPLETE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 82, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"ACTIVE_EDIT_JOURNAL_DURABLE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 83, PCCE_RECONCILE, @"PATCH_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHANGE_TRANSACTION_COMPLETE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 84, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"ACTIVE_EDIT_METADATA_PRESENT" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 85, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_NOTHING_TO_REVERT", PC_PROV_MODEL_CHOICE, PC_DISP_SCIENTIFIC, @"REVERT_PRECONDITION_NOT_IN_APPLY_PATCH" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 86, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_OPERATION_IDENTIFIER_CREATED" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 87, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"TASK_START_FILE_REMOVAL_VERIFIED" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 88, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"TASK_START_FILE_RESTORATION_VERIFIED" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 89, PCCE_RECONCILE, @"PATCH_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHANGE_TRANSACTION_COMPLETE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 90, PCCE_RECONCILE, @"PATCH_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHANGE_TRANSACTION_COMPLETE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 91, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"ACTIVE_EDIT_JOURNAL_DURABLE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 92, PCCE_RECONCILE, @"PATCH_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHANGE_TRANSACTION_COMPLETE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 93, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"TASK_ROLLBACK_PATHS_SAFE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 94, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"TASK_ROLLBACK_METADATA_PRESENT" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 95, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"TASK_REVERT_OPERATION_IDENTIFIER_CREATED" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 96, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"TASK_ROLLBACK_REMOVAL_VERIFIED" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 97, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"TASK_ROLLBACK_RESTORATION_VERIFIED" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 98, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"TASK_ROLLBACK_SUCCEEDS" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 99, PCCE_RECONCILE, @"PATCH_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHANGE_TRANSACTION_COMPLETE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 100, PCCE_RECONCILE, @"PATCH_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHANGE_TRANSACTION_COMPLETE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 101, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"ACTIVE_EDIT_JOURNAL_DURABLE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 102, PCCE_RECONCILE, @"PATCH_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHANGE_TRANSACTION_COMPLETE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 103, PCCE_RECONCILE, @"PATCH_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHANGE_TRANSACTION_COMPLETE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 104, PCCE_RECONCILE, @"PATCH_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHANGE_TRANSACTION_COMPLETE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 105, PCCE_PLAIN, @"PATCH_PATH_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"REVERT_ARGUMENT_INVALID", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"NONE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 106, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHECKPOINT_EDIT_PATH_AUTHORITY_VALID" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 110, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"TASK_START_COPY_RETAINED" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 111, PCCE_PLAIN, @"PATCH_STALE_SOURCE", PC_PROV_MODEL_INPUT, PC_DISP_MODEL_OBLIGATION, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"RETENTION_ERROR_ONLY_IN_APPLY_PATCH" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 112, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"MOST_RECENT_EDIT_WITHDRAWN_ONLY" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 113, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"WITHDRAWN_EDIT_NOT_APPLIED" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 114, PCCE_RECONCILE, @"PATCH_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHANGE_TRANSACTION_COMPLETE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 115, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"NOT_APPLIED_EDIT_WITHDRAWN" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 116, PCCE_RECONCILE, @"PATCH_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHANGE_TRANSACTION_COMPLETE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 117, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"RETAINED_PRE_EDIT_COPY_INTACT" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 118, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"TASK_START_RETENTION_INTEGRITY_RECORDED" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 119, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"TASK_START_SNAPSHOT_INTEGRITY_DURABLE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 120, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"TASK_START_RETENTION_INTEGRITY_READABLE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 121, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"TASK_START_COPY_INTACT" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 122, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"PRE_OPERATION_ROLLBACK_COPY_VERIFIED" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 123, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_RECOVERY_INTENT_DURABLE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 124, PCCE_PLAIN, @"CHANGE_LEDGER_EPOCH_STALE", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHANGE_LEDGER_EPOCH_STALE", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHANGE_LEDGER_EXECUTION_EPOCH_CURRENT" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 125, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"ROLLBACK_STATE_DURABLE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 126, PCCE_PLAIN, @"PATCH_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"EDIT_WITHDRAWAL_ANNOTATION_NOT_DURABLE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 127, PCCE_RECONCILE, @"PATCH_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHANGE_TRANSACTION_COMPLETE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 128, PCCE_RECONCILE, @"PATCH_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_PARTIAL_COMMIT", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHANGE_TRANSACTION_COMPLETE" },
    { PCCE_DOMAIN_CHANGE_LEDGER, 129, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"RETAINED_ORIGINAL_DURABLE" },
    /* Rev5 closure S5 (W1-18-008): record-identifier reservation failed before any mutation (was 126, a partial-commit row). */
    { PCCE_DOMAIN_CHANGE_LEDGER, 130, PCCE_PLAIN, @"PATCH_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"REVERT_HOST_OPERATION_FAILED", PC_PROV_HOST, PC_DISP_HOST_INTERNAL, @"CHANGE_LEDGER_RECORD_IDENTIFIER_RESERVED" },
};

static NSString *const PCChangeErrorForeignPatchCode = @"PATCH_HOST_OPERATION_FAILED";    /* foreign-domain row */
static NSString *const PCChangeErrorForeignRevertCode = @"REVERT_HOST_OPERATION_FAILED";
static NSString *const PCChangeErrorForeignInvariant = @"CHANGE_ERROR_DOMAIN_KNOWN";
static NSString *const PCChangeErrorDivergentCode = @"CHANGE_LEDGER_PENDING_EDIT_DIVERGENT";   /* truth-state row */
static NSString *const PCChangeErrorDivergentInvariant = @"CHANGE_LEDGER_PENDING_EDIT_RECONCILED";

static BOOL PCChangeErrorTruth(NSDictionary *userInfo, NSString *key)
{
    id value = [userInfo objectForKey:key];
    return ([value isKindOfClass:[NSNumber class]] && [value boolValue]) ? YES : NO;
}

/* A.3 / provenance A.2 row: the mutation of the failed call from the userInfo truth keys only. */
static int PCChangeErrorMutation(NSDictionary *userInfo)
{
    if (PCChangeErrorTruth(userInfo, @"workspace_mutated") || PCChangeErrorTruth(userInfo, @"authority_committed"))
        return PC_MUT_DECLARED;
    if (PCChangeErrorTruth(userInfo, @"reconciliation_required")) return PC_MUT_UNKNOWN;
    if ([[userInfo objectForKey:@"rollback_proof"] isKindOfClass:[NSDictionary class]]) return PC_MUT_ROLLED_BACK;
    if (PCChangeErrorTruth(userInfo, @"edit_retained")) return PC_MUT_DECLARED;
    return PC_MUT_NONE;
}

static NSArray *PCChangeErrorRecords(NSDictionary *userInfo)
{
    id records = [userInfo objectForKey:@"mutation_records"];
    id edit = [userInfo objectForKey:@"edit_identifier"];
    if ([records isKindOfClass:[NSArray class]] && [records count] > 0U) return records;
    if ([edit isKindOfClass:[NSString class]] && [edit length] > 0U) return [NSArray arrayWithObject:edit];
    return [NSArray array];
}

static NSString *PCChangeErrorEmitter(NSString *code)
{
    return [code hasPrefix:@"PATCH_"] ? @"FILE_TRANSACTION" : @"CHANGE_LEDGER";
}

+ (PCChangeErrorClass)refusalCodeForChangeError:(NSError *)error capability:(NSString *)capability
{
    PCChangeErrorClass c;
    BOOL patch = ([capability isEqualToString:@"apply_patch"] || [capability isEqualToString:@"create_file"]);
    NSString *domain = [error domain];
    NSInteger number = [error code];
    NSDictionary *userInfo = [error userInfo];
    int domainKey = 0;
    unsigned int i, n = (unsigned int)(sizeof(PCChangeErrorTable) / sizeof(PCChangeErrorTable[0]));
    const PCChangeErrorRow *row = NULL;

    c.mutation = PCChangeErrorMutation(userInfo);
    if ([domain isEqualToString:PCFileTransactionErrorDomain]) domainKey = PCCE_DOMAIN_FILE_TRANSACTION;
    else if ([domain isEqualToString:@"PantheonCode.ChangeLedger"]) domainKey = PCCE_DOMAIN_CHANGE_LEDGER;

    if (error == nil || domainKey == 0) {
        /* The foreign-domain row (replaces the G5C15 fall-through return). */
        c.code = (patch ? PCChangeErrorForeignPatchCode : PCChangeErrorForeignRevertCode);
        c.provenance = PC_PROV_HOST; c.disposition = PC_DISP_HOST_INTERNAL;
        c.invariant = PCChangeErrorForeignInvariant;
        c.emitter = PCChangeErrorEmitter(c.code);
        return c;
    }
    if ([[userInfo objectForKey:@"change_ledger_truth_state"] isEqual:@"PENDING_EDIT_DIVERGENT"]) {
        c.code = PCChangeErrorDivergentCode;
        c.provenance = PC_PROV_HOST; c.disposition = PC_DISP_HOST_INTERNAL;
        c.invariant = PCChangeErrorDivergentInvariant;
        c.emitter = @"CHANGE_LEDGER";
        return c;
    }
    for (i = 0U; i < n && row == NULL; i++)
        if (PCChangeErrorTable[i].domain == domainKey && (NSInteger)PCChangeErrorTable[i].number == number)
            row = &PCChangeErrorTable[i];
    if (row == NULL) {
        /* Not a default arm: G3 makes every emitted number a row, so an untabulated number is a host invariant breach. */
        c.code = (patch ? PCChangeErrorForeignPatchCode : PCChangeErrorForeignRevertCode);
        c.provenance = PC_PROV_HOST; c.disposition = PC_DISP_HOST_INTERNAL;
        c.invariant = @"CHANGE_ERROR_NUMBER_TABULATED";
        c.emitter = PCChangeErrorEmitter(c.code);
        return c;
    }
    if (row->kind == PCCE_RECONCILE || PCChangeErrorTruth(userInfo, @"reconciliation_required")) {
        BOOL committed = (PCChangeErrorTruth(userInfo, @"workspace_mutated") ||
                          PCChangeErrorTruth(userInfo, @"authority_committed"));
        c.code = committed ? (patch ? @"PATCH_PARTIAL_COMMIT" : @"REVERT_PARTIAL_COMMIT")
                           : (patch ? @"PATCH_RECONCILIATION_REQUIRED" : @"REVERT_RECONCILIATION_REQUIRED");
        c.provenance = PC_PROV_HOST; c.disposition = PC_DISP_HOST_INTERNAL;
        c.mutation = committed ? PC_MUT_DECLARED : PC_MUT_UNKNOWN;
        c.invariant = committed ? @"CHANGE_TRANSACTION_COMPLETE" : @"CHANGE_LEDGER_AUTHORITY_AGREES_WITH_WORKSPACE";
        c.emitter = PCChangeErrorEmitter(c.code);
        return c;
    }
    c.code = patch ? row->patchCode : row->revertCode;
    c.provenance = patch ? row->patchProvenance : row->revertProvenance;
    c.disposition = patch ? row->patchDisposition : row->revertDisposition;
    c.invariant = (c.provenance == PC_PROV_HOST) ? row->invariant : @"NONE";
    c.emitter = PCChangeErrorEmitter(c.code);
    /* A HOST row reached without a durable change keeps NONE; a model or environment row cannot carry a commit. */
    return c;
}

+ (NSDictionary *)changeRefusalForError:(NSError *)error capability:(NSString *)capability
{
    PCChangeErrorClass c = [self refusalCodeForChangeError:error capability:capability];
    NSDictionary *userInfo = [error userInfo];
    NSString *message = ([error localizedDescription] != nil ? [error localizedDescription] : @"Source change failed.");
    NSArray *records = PCChangeErrorRecords(userInfo);
    NSMutableDictionary *facts = [NSMutableDictionary dictionary];
    NSMutableDictionary *extras = [NSMutableDictionary dictionary];
    NSDictionary *result;
    NSArray *truthKeys = [NSArray arrayWithObjects:@"workspace_mutated", @"reconciliation_required", @"rebuild_required",
        @"transaction_truth_state", @"change_ledger_truth_state", @"authority_committed", @"edit_identifier", @"path",
        @"rollback_proof", @"unrecoverable_operations", @"binary_plist", @"task_identifier", @"binding_record_path", @"landed", @"withdrawn", nil];
    NSEnumerator *keys = [truthKeys objectEnumerator];
    NSString *key;

    [facts setObject:([error domain] != nil ? [error domain] : @"") forKey:@"domain"];
    [facts setObject:[NSNumber numberWithInteger:(error != nil ? [error code] : 0)] forKey:@"code"];
    if (error != nil) {
        [extras setObject:[error domain] forKey:@"error_domain"];
        [extras setObject:[NSNumber numberWithInteger:[error code]] forKey:@"error_code"];
    }
    while ((key = [keys nextObject]) != nil) {
        id value = [userInfo objectForKey:key];
        if (value != nil) [extras setObject:value forKey:key];
    }
    if ([[userInfo objectForKey:@"edit_identifier"] isKindOfClass:[NSString class]])
        [facts setObject:[userInfo objectForKey:@"edit_identifier"] forKey:@"edit_identifier"];
    if ([[userInfo objectForKey:@"path"] isKindOfClass:[NSString class]])
        [facts setObject:[userInfo objectForKey:@"path"] forKey:@"path"];
    if ([[userInfo objectForKey:@"task_identifier"] isKindOfClass:[NSString class]])
        [facts setObject:[userInfo objectForKey:@"task_identifier"] forKey:@"task_identifier"];
    if ([[userInfo objectForKey:@"binding_record_path"] isKindOfClass:[NSString class]])
        [facts setObject:[userInfo objectForKey:@"binding_record_path"] forKey:@"binding_record_path"];

    if (c.provenance == PC_PROV_HOST) {
        if ([c.code hasSuffix:@"_PARTIAL_COMMIT"]) {
            [facts setObject:[NSNumber numberWithInteger:[error code]] forKey:@"stage"];
            result = PCRefusalPartialCommit(c.emitter, c.code, c.invariant, records, facts, message);
        } else if (c.mutation == PC_MUT_ROLLED_BACK) {
            result = PCRefusalRolledBack(c.emitter, c.code, PC_PROV_HOST, PC_DISP_HOST_INTERNAL, c.invariant, records,
                                         [userInfo objectForKey:@"rollback_proof"], facts, message);
        } else {
            result = PCRefusalHostWithMutation(c.emitter, c.code, c.invariant, facts, c.mutation,
                                               (c.mutation == PC_MUT_DECLARED ? records : nil), message);
        }
    } else if (c.mutation == PC_MUT_ROLLED_BACK) {
        result = PCRefusalRolledBack(c.emitter, c.code, c.provenance, c.disposition, nil, records,
                                     [userInfo objectForKey:@"rollback_proof"], nil, message);
    } else if (c.mutation == PC_MUT_DECLARED) {
        result = PCRefusalDeclared(c.emitter, c.code, c.provenance, c.disposition, records, message);
    } else if (c.provenance == PC_PROV_ENVIRONMENT) {
        result = PCRefusalEnvironment(c.emitter, c.code, c.disposition, message, nil);
    } else {
        /* MODEL_*: NONE (UNKNOWN is never reached here: reconciliation is HOST). */
        result = PCRefusalModel(c.emitter, c.code, c.provenance, c.disposition, message);
    }
    id known=[userInfo objectForKey:@"mutation_records"];
    if ([known isKindOfClass:[NSArray class]] && [known count]>0U) result=PCRefusalAddingKnownEffects(result,known,(c.mutation==PC_MUT_UNKNOWN));
    return PCRefusalWithExtras(result, extras);
}

@end
