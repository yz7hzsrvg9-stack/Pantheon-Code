/*
 * PCBoundedFileRead.c - see PCBoundedFileRead.h.  Portable C99; the only I/O is the one read it is asked for.
 */
#include "PCBoundedFileRead.h"

#include <sys/types.h>
#include <sys/stat.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>

#ifdef PC_BFR_TESTING
void (*pc_bfr_test_before_read)(int descriptor, const char *path) = NULL;
#endif


int pc_bfr_failure_is_environment(pc_bfr_failure failure)
{
    return failure == PC_BFR_UNSTABLE || failure == PC_BFR_IO;
}

int pc_bfr_failure_is_host(pc_bfr_failure failure)
{
    return failure == PC_BFR_HOST_RESOURCE || failure == PC_BFR_HOST_SIZE_LIMIT;
}

pc_bfr_failure pc_bfr_failure_for_lstat_errno(int error)
{
    if (error == ENOENT || error == ENOTDIR || error == ELOOP || error == ENAMETOOLONG) return PC_BFR_NOT_REGULAR;
    if (error == EACCES || error == EPERM) return PC_BFR_UNREADABLE;   /* a search permission on the model-chosen path */
    if (error == ENOMEM) return PC_BFR_HOST_RESOURCE;
    return PC_BFR_IO;
}

pc_bfr_failure pc_bfr_failure_for_open_errno(int error)
{
    if (error == EACCES || error == EPERM) return PC_BFR_UNREADABLE;
    if (error == EMFILE || error == ENFILE || error == ENOMEM) return PC_BFR_HOST_RESOURCE;
    return PC_BFR_IO;
}

const char *pc_bfr_failure_name(pc_bfr_failure failure)
{
    switch (failure) {
    case PC_BFR_OK: return "NONE";
    case PC_BFR_NOT_REGULAR: return "NOT_REGULAR";
    case PC_BFR_UNREADABLE: return "UNREADABLE";
    case PC_BFR_UNSTABLE: return "UNSTABLE";
    case PC_BFR_IO: return "IO";
    case PC_BFR_HOST_RESOURCE: return "HOST_RESOURCE";
    case PC_BFR_OVER_LIMIT: return "OVER_LIMIT";
    case PC_BFR_RANGE: return "RANGE";
    case PC_BFR_HOST_SIZE_LIMIT: return "HOST_SIZE_LIMIT";
    }
    return "NONE";
}

static pc_bfr_failure bfr_fail(int descriptor, unsigned char *buffer, pc_bfr_failure failure)
{
    if (descriptor >= 0) (void)close(descriptor);
    free(buffer);
    return failure;
}

pc_bfr_failure pc_bfr_read(const char *path, uint64_t offset, uint64_t length, uint64_t maximum, int allow_truncation,
                           unsigned char **bytes_out, size_t *length_out, uint64_t *file_size_out, int *truncated_out)
{
    struct stat before, opened, after;
    int descriptor, openErrno;
    uint64_t size, wanted;
    unsigned char *buffer = NULL;
    size_t done = 0U;

    if (bytes_out != NULL) *bytes_out = NULL;
    if (length_out != NULL) *length_out = 0U;
    if (file_size_out != NULL) *file_size_out = 0U;
    if (truncated_out != NULL) *truncated_out = 0;
    if (bytes_out == NULL || path == NULL || path[0] == '\0') return PC_BFR_NOT_REGULAR;

    if (lstat(path, &before) != 0) return pc_bfr_failure_for_lstat_errno(errno);
    if (!S_ISREG(before.st_mode)) return PC_BFR_NOT_REGULAR;
    descriptor = open(path, O_RDONLY);
    if (descriptor < 0) {
        openErrno = errno;
        /* lstat just saw a regular file here: a node that is now missing or replaced changed under the read */
        if (openErrno == ENOENT || openErrno == ENOTDIR || openErrno == ELOOP) return PC_BFR_UNSTABLE;
        return pc_bfr_failure_for_open_errno(openErrno);
    }
    if (fstat(descriptor, &opened) != 0) return bfr_fail(descriptor, NULL, PC_BFR_IO);
    if (!S_ISREG(opened.st_mode) || before.st_dev != opened.st_dev || before.st_ino != opened.st_ino || opened.st_size < 0)
        return bfr_fail(descriptor, NULL, PC_BFR_UNSTABLE);
    size = (uint64_t)opened.st_size;
    if (file_size_out != NULL) *file_size_out = size;

    if (offset > size) return bfr_fail(descriptor, NULL, PC_BFR_RANGE);
    if (length > 0U) {
        if (length > size - offset) return bfr_fail(descriptor, NULL, PC_BFR_RANGE);
        if (maximum > 0U && length > maximum) return bfr_fail(descriptor, NULL, PC_BFR_OVER_LIMIT);
        wanted = length;
    } else {
        wanted = size - offset;
        if (maximum > 0U && wanted > maximum) {
            if (!allow_truncation) return bfr_fail(descriptor, NULL, PC_BFR_OVER_LIMIT);
            wanted = maximum;
            if (truncated_out != NULL) *truncated_out = 1;
        }
    }
    if (wanted >= (uint64_t)(size_t)-1) return bfr_fail(descriptor, NULL, PC_BFR_OVER_LIMIT);   /* not representable in this process */
#if defined(PC_BFR_TESTING) && defined(PC_BFR_TEST_SIZE_MAX)
    if (wanted >= (uint64_t)PC_BFR_TEST_SIZE_MAX) return bfr_fail(descriptor, NULL, PC_BFR_OVER_LIMIT);
#endif
    if (offset > 0U) {
        off_t position = (off_t)offset;
        if (position < 0 || (uint64_t)position != offset) return bfr_fail(descriptor, NULL, PC_BFR_RANGE);
        if (lseek(descriptor, position, SEEK_SET) != position) return bfr_fail(descriptor, NULL, PC_BFR_IO);
    }
    buffer = (unsigned char *)malloc(wanted > 0U ? (size_t)wanted : 1U);
    if (buffer == NULL) return bfr_fail(descriptor, NULL, PC_BFR_HOST_RESOURCE);
#ifdef PC_BFR_TESTING
    if (pc_bfr_test_before_read != NULL) pc_bfr_test_before_read(descriptor, path);
#endif
    while ((uint64_t)done < wanted) {
        ssize_t count = read(descriptor, buffer + done, (size_t)wanted - done);
        if (count > 0) { done += (size_t)count; continue; }
        if (count < 0 && errno == EINTR) continue;
        if (count == 0) return bfr_fail(descriptor, buffer, PC_BFR_UNSTABLE);   /* the file ended early: it shrank under the read */
        return bfr_fail(descriptor, buffer, (errno == ENOMEM ? PC_BFR_HOST_RESOURCE : PC_BFR_IO));
    }
    if (fstat(descriptor, &after) != 0) return bfr_fail(descriptor, buffer, PC_BFR_IO);
    if (!S_ISREG(after.st_mode) || opened.st_dev != after.st_dev || opened.st_ino != after.st_ino || opened.st_size != after.st_size)
        return bfr_fail(descriptor, buffer, PC_BFR_UNSTABLE);
    (void)close(descriptor);
    *bytes_out = buffer;
    if (length_out != NULL) *length_out = done;
    return PC_BFR_OK;
}
