/*
 * PCBoundedFileRead.h - the ONE bounded, failure-classifying reader of a file Pantheon did not write (Charter: "duplication-audit
 * fixes (bounded readers)"; refusal adjudication R2 family F-READ).
 *
 * Why this unit exists.  Each Binary Lab manager carried its own copy of "lstat, open, fstat, read, fstat again" and returned a bare
 * nil on any failure; the caller then declared the model's input wrong (MODEL_INPUT, MODEL_OBLIGATION) even when the file changed
 * under the read, the disk returned EIO, or Pantheon ran out of descriptors or memory.  This reader says WHY it failed, so every
 * caller can route the failure to its real owner:
 *
 *   NOT_REGULAR, UNREADABLE, OVER_LIMIT, RANGE   a property of the path or range the model chose (A1)      -> the site's own code, MODEL_INPUT
 *   UNSTABLE, IO                                 the file changed or could not be read (an external fact)  -> EXTERNAL_SPECIMEN_UNSTABLE, ENVIRONMENT, 3
 *   HOST_RESOURCE                                Pantheon's own descriptors or memory                       -> the emitter's *_HOST_OPERATION_FAILED, HOST
 *
 * It is the same split as rules HF/KDread (amend-provenance §4.4.1) and the dyld analyser's O-13 classes, now in one place.
 * Portable C99 (GCC 4.0 on Leopard); no policy, no state.  The Objective-C helpers below (PCBFRReadData, PCBFRFailureRefusal) are the
 * only adapters the managers use; define PC_BFR_NO_OBJC_HELPERS to include the C part alone.
 */
#ifndef PC_BOUNDED_FILE_READ_H
#define PC_BOUNDED_FILE_READ_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    PC_BFR_OK = 0,
    PC_BFR_NOT_REGULAR = 1,      /* lstat ENOENT/ENOTDIR/ELOOP/ENAMETOOLONG, or not a regular file */
    PC_BFR_UNREADABLE = 2,       /* open EACCES/EPERM */
    PC_BFR_UNSTABLE = 3,         /* dev/ino/size/type changed between lstat, fstat and the end of the read; short read; vanished after lstat */
    PC_BFR_IO = 4,               /* fstat, lseek or read failed; any other errno */
    PC_BFR_HOST_RESOURCE = 5,    /* EMFILE/ENFILE/ENOMEM, or the read buffer could not be allocated */
    PC_BFR_OVER_LIMIT = 6,       /* larger than the caller's bound (and truncation not allowed), or not representable in memory */
    PC_BFR_RANGE = 7,            /* the requested [offset, offset+length) does not lie inside the file */
    PC_BFR_HOST_SIZE_LIMIT = 8   /* a whole-file read cannot be represented by this process */
} pc_bfr_failure;

/* 1 when the failure is a property of what the model chose (A1); 1 for an environment fact; exactly one of the three holds for a failure. */
int pc_bfr_failure_is_environment(pc_bfr_failure failure);
int pc_bfr_failure_is_host(pc_bfr_failure failure);
pc_bfr_failure pc_bfr_failure_for_lstat_errno(int error);
pc_bfr_failure pc_bfr_failure_for_open_errno(int error);
const char *pc_bfr_failure_name(pc_bfr_failure failure);

/* Read a regular file, bound to the identity lstat saw.
 *   length > 0   exactly [offset, offset+length); RANGE when it does not lie inside the file; OVER_LIMIT when maximum > 0 and length > maximum.
 *   length == 0  [offset, end of file); when maximum > 0 and that is longer: the first maximum bytes with *truncated_out = 1 if
 *                allow_truncation, else OVER_LIMIT.  maximum == 0 is unbounded (the caller's own documented choice).
 * On PC_BFR_OK *bytes_out is a malloc'd buffer (never NULL, even for zero bytes) the caller frees, and *length_out its length.
 * On failure *bytes_out is NULL.  *file_size_out (optional) is the file's size whenever it was learned (also on OVER_LIMIT/RANGE). */
pc_bfr_failure pc_bfr_read(const char *path, uint64_t offset, uint64_t length, uint64_t maximum, int allow_truncation,
                           unsigned char **bytes_out, size_t *length_out, uint64_t *file_size_out, int *truncated_out);

#ifdef PC_BFR_TESTING
/* Test-only seam (never defined by the Xcode build): called with the open descriptor after the identity check and before the
 * first read, so a test can change the file under the read deterministically. */
extern void (*pc_bfr_test_before_read)(int descriptor, const char *path);
#endif

#ifdef __cplusplus
}
#endif

#if defined(__OBJC__) && !defined(PC_BFR_NO_OBJC_HELPERS)
#import <Foundation/Foundation.h>
#import "PCRefusalDeclaration.h"

/* NSData over pc_bfr_read.  failure (optional) receives the class; an empty or non-string path is NOT_REGULAR. */
static inline NSData *PCBFRReadData(NSString *path, unsigned long long offset, unsigned long long length, unsigned long long maximum,
                                    BOOL allowTruncation, unsigned long long *fileSize, BOOL *truncated, pc_bfr_failure *failure)
{
    unsigned char *bytes = NULL;
    size_t count = 0U;
    uint64_t size = 0U;
    int cut = 0;
    pc_bfr_failure result;
    NSData *data;
    if (fileSize != NULL) *fileSize = 0ULL;
    if (truncated != NULL) *truncated = NO;
    if (![path isKindOfClass:[NSString class]] || [path length] == 0U) result = PC_BFR_NOT_REGULAR;
    else result = pc_bfr_read([path fileSystemRepresentation], (uint64_t)offset, (uint64_t)length, (uint64_t)maximum,
                              (allowTruncation ? 1 : 0), &bytes, &count, &size, &cut);
    if (fileSize != NULL) *fileSize = (unsigned long long)size;
    if (result != PC_BFR_OK) {
        if (failure != NULL) *failure = result;
        return nil;
    }
    data = [NSData dataWithBytesNoCopy:bytes length:(NSUInteger)count freeWhenDone:YES];
    if (data == nil) {
        free(bytes);
        if (failure != NULL) *failure = PC_BFR_HOST_RESOURCE;
        return nil;
    }
    if (truncated != NULL) *truncated = (cut ? YES : NO);
    if (failure != NULL) *failure = PC_BFR_OK;
    return data;
}

/* The one routing of a read failure to its owner (see the table above).  modelCode/modelDisposition are the site's own A1 code;
 * hostCode is the emitter's HOST code.  The environment code is EXTERNAL_SPECIMEN_UNSTABLE for every emitter. */
static inline NSDictionary *PCBFRFailureRefusal(NSString *emitter, NSString *modelCode, int modelDisposition, NSString *hostCode,
                                                pc_bfr_failure failure, NSString *path, NSString *message)
{
    NSDictionary *facts = [NSDictionary dictionaryWithObjectsAndKeys:
        ([path isKindOfClass:[NSString class]] ? path : @""), @"path",
        [NSString stringWithUTF8String:pc_bfr_failure_name(failure)], @"read_failure",
        (modelCode != nil ? modelCode : @""), @"site_code", nil];
    if (failure == PC_BFR_HOST_SIZE_LIMIT)
        return PCRefusalHost(emitter, hostCode, @"HOST_FILE_SIZE_REPRESENTABLE", facts,
            @"The whole file cannot be represented in this host process; no evidence was derived.");
    if (pc_bfr_failure_is_host(failure))
        return PCRefusalHost(emitter, hostCode, @"HOST_FILE_DESCRIPTORS_AVAILABLE", facts,
            @"Pantheon Code ran out of file descriptors or memory while opening or reading a specimen.");
    if (pc_bfr_failure_is_environment(failure))
        return PCRefusalEnvironment(emitter, @"EXTERNAL_SPECIMEN_UNSTABLE", PC_DISP_SCIENTIFIC,
            @"The specimen changed or could not be read completely while it was being read or bound; no evidence was derived. Repeat against a stable specimen.",
            facts);
    return PCRefusalModel(emitter, modelCode, PC_PROV_MODEL_INPUT, modelDisposition, message);
}
#endif

#endif
