/* Rev6.1 (G5 quick check): a test that includes this file after the system headers already has _POSIX_C_SOURCE from <sys/cdefs.h>
 * (Mac OS X 10.5 GCC 4.0: a redefinition is an error under -Werror).  Defined here only when nothing defined it first; the Xcode build
 * compiles this file on its own, where nothing has, so the production translation unit is unchanged. */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "PCDyldSharedCacheAnalyzer.h"
#include "../Stage16/PCLineageCore.h"
#include "../Stage16/PCMutationJournal.h"
#include "../Changes/PCDurableFile.h"

#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define PCDYLD_CACHE_MAPPING_SIZE 32U
#define PCDYLD_CACHE_IMAGE_SIZE 32U
#define PCDYLD_MACH_HEADER_SIZE 28U
#define PCDYLD_SEGMENT_COMMAND_SIZE 56U
#define PCDYLD_SECTION_SIZE 68U
#define PCDYLD_MAX_MAPPINGS 128U
#define PCDYLD_MAX_IMAGES 100000U
#define PCDYLD_MAX_COMMANDS 4096U
#define PCDYLD_MAX_COMMAND_BYTES (4U * 1024U * 1024U)
#define PCDYLD_MAX_SEGMENTS 64U
#define PCDYLD_MAX_OUTPUT_BYTES (512ULL * 1024ULL * 1024ULL)
#define PCDYLD_PATH_BUFFER 4096U
#define PCDYLD_COPY_BUFFER (1024U * 1024U)
#define PCDYLD_PAGE_SIZE 4096ULL

#define PCDYLD_CPU_TYPE_POWERPC 18U
#define PCDYLD_MH_MAGIC 0xfeedfaceU
#define PCDYLD_MH_DYLIB_IN_CACHE 0x80000000U

#define PCDYLD_LC_SEGMENT 0x1U
#define PCDYLD_LC_SYMTAB 0x2U
#define PCDYLD_LC_DYSYMTAB 0xbU
#define PCDYLD_LC_TWOLEVEL_HINTS 0x16U
#define PCDYLD_LC_CODE_SIGNATURE 0x1dU
#define PCDYLD_LC_SEGMENT_SPLIT_INFO 0x1eU
#define PCDYLD_LC_DYLD_INFO 0x22U
#define PCDYLD_LC_DYLD_INFO_ONLY 0x80000022U
#define PCDYLD_LC_FUNCTION_STARTS 0x26U
#define PCDYLD_LC_DATA_IN_CODE 0x29U
#define PCDYLD_LC_DYLIB_CODE_SIGN_DRS 0x2bU

struct PCDyldMapping {
    uint64_t address;
    uint64_t size;
    uint64_t fileOffset;
    uint32_t maxProt;
    uint32_t initProt;
};

struct PCDyldSegment {
    char name[17];
    uint32_t vmaddr;
    uint32_t vmsize;
    uint32_t originalFileOffset;
    uint32_t fileSize;
    uint32_t sectionCount;
    uint32_t commandOffset;
    uint64_t sourceOffset;
    uint64_t outputOffset;
};

static uint32_t PCDyldReadU32(const unsigned char *p, int bigEndian)
{
    if (bigEndian) {
        return ((uint32_t)p[0] << 24) |
               ((uint32_t)p[1] << 16) |
               ((uint32_t)p[2] << 8) |
               (uint32_t)p[3];
    }
    return ((uint32_t)p[3] << 24) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[1] << 8) |
           (uint32_t)p[0];
}

static uint64_t PCDyldReadU64(const unsigned char *p, int bigEndian)
{
    uint64_t hi;
    uint64_t lo;
    if (bigEndian) {
        hi = (uint64_t)PCDyldReadU32(p, 1);
        lo = (uint64_t)PCDyldReadU32(p + 4, 1);
    }
    else {
        lo = (uint64_t)PCDyldReadU32(p, 0);
        hi = (uint64_t)PCDyldReadU32(p + 4, 0);
    }
    return (hi << 32) | lo;
}

static void PCDyldWriteU32(unsigned char *p, uint32_t value, int bigEndian)
{
    if (bigEndian) {
        p[0] = (unsigned char)((value >> 24) & 0xffU);
        p[1] = (unsigned char)((value >> 16) & 0xffU);
        p[2] = (unsigned char)((value >> 8) & 0xffU);
        p[3] = (unsigned char)(value & 0xffU);
    }
    else {
        p[0] = (unsigned char)(value & 0xffU);
        p[1] = (unsigned char)((value >> 8) & 0xffU);
        p[2] = (unsigned char)((value >> 16) & 0xffU);
        p[3] = (unsigned char)((value >> 24) & 0xffU);
    }
}

static void PCDyldSetError(PCDyldSharedCacheReconstructionResult *result,
                           int failureClass,
                           const char *message)
{
    if (result == NULL) return;
    result->failureClass = failureClass;
    if (message == NULL) message = "Unknown dyld shared-cache analysis error.";
    strncpy(result->errorMessage, message, sizeof(result->errorMessage) - 1U);
    result->errorMessage[sizeof(result->errorMessage) - 1U] = '\0';
}

static FILE *PCDyldOpenExclusiveOutputStream(const char *path)
{
    struct stat opened;
    int descriptor;
    FILE *stream;

    if (path == NULL || path[0] == '\0') return NULL;
    descriptor = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (descriptor < 0) return NULL;
    if (fstat(descriptor, &opened) != 0 || !S_ISREG(opened.st_mode)) {
        close(descriptor);
        return NULL;
    }
    stream = fdopen(descriptor, "w");
    if (stream == NULL) {
        close(descriptor);
        return NULL;
    }
    return stream;
}

/* G5C16 O-13: classify a failed open of a model-chosen source by errno (the PCBLEXHashFailure split of
 * amend-provenance §4.4.1 applied to the analyser): a stable property of the chosen path is INPUT, a host descriptor
 * or memory resource is ALLOCATION (HOST), and an I/O failure or a source that changed between lstat and fstat is
 * INPUT_IO (ENVIRONMENT). */
static int PCDyldPathErrnoClass(int error)
{
    switch (error) {
    case ENOENT: case ENOTDIR: case ELOOP: case ENAMETOOLONG: case EACCES: case EPERM:
        return PC_DYLD_FAIL_INPUT;
    case EMFILE: case ENFILE: case ENOMEM:
        return PC_DYLD_FAIL_ALLOCATION;
    default:
        return PC_DYLD_FAIL_INPUT_IO;
    }
}

static int PCDyldOpenBoundRegularFile(const char *path,
                                        uint64_t minimumSize,
                                        int *descriptorOut,
                                        uint64_t *sizeOut,
                                        int *failureClass)
{
    struct stat before;
    struct stat opened;
    int descriptor;
    int openErrno;

    if (descriptorOut != NULL) *descriptorOut = -1;
    if (sizeOut != NULL) *sizeOut = 0ULL;
    if (failureClass != NULL) *failureClass = PC_DYLD_FAIL_INPUT;
    if (path == NULL || descriptorOut == NULL || sizeOut == NULL)
        return 0;
    if (lstat(path, &before) != 0) {
        if (failureClass != NULL) *failureClass = PCDyldPathErrnoClass(errno);
        return 0;
    }
    if (!S_ISREG(before.st_mode) || before.st_size < 0)
        return 0;
    if ((uint64_t)before.st_size < minimumSize ||
        (uint64_t)before.st_size > (uint64_t)LONG_MAX)
        return 0;

    descriptor = open(path, O_RDONLY);
    if (descriptor < 0) {
        openErrno = errno;
        if (failureClass != NULL)
            *failureClass = (openErrno == ENOENT || openErrno == ENOTDIR || openErrno == ELOOP)
                ? PC_DYLD_FAIL_INPUT_IO   /* the node vanished or was replaced after lstat */
                : PCDyldPathErrnoClass(openErrno);
        return 0;
    }
    if (fstat(descriptor, &opened) != 0 ||
        !S_ISREG(opened.st_mode) ||
        before.st_dev != opened.st_dev ||
        before.st_ino != opened.st_ino ||
        before.st_size != opened.st_size ||
        opened.st_size < 0) {
        close(descriptor);
        if (failureClass != NULL) *failureClass = PC_DYLD_FAIL_INPUT_IO;
        return 0;
    }

    *descriptorOut = descriptor;
    *sizeOut = (uint64_t)opened.st_size;
    if (failureClass != NULL) *failureClass = PC_DYLD_FAIL_ABSENT;
    return 1;
}

static int PCDyldOpenBoundRegularFileMatching(const char *path,
                                                uint64_t minimumSize,
                                                dev_t expectedDevice,
                                                ino_t expectedInode,
                                                int *descriptorOut,
                                                uint64_t *sizeOut)
{
    struct stat opened;
    int descriptor;
    uint64_t size;

    if (descriptorOut != NULL) *descriptorOut = -1;
    if (sizeOut != NULL) *sizeOut = 0ULL;
    if (descriptorOut == NULL || sizeOut == NULL)
        return 0;
    if (!PCDyldOpenBoundRegularFile(path, minimumSize, &descriptor, &size, NULL))
        return 0;
    if (fstat(descriptor, &opened) != 0 ||
        opened.st_dev != expectedDevice ||
        opened.st_ino != expectedInode) {
        close(descriptor);
        return 0;
    }
    *descriptorOut = descriptor;
    *sizeOut = size;
    return 1;
}

/* W3G5-13 / W1-16-013 / F3b-013: cachePath and imagePath are written with %s into line-oriented reports that the planner
 * reads back line by line; a newline (or any control character) in either would forge report lines such as packed_range[...].
 * Every public entry point that writes them refuses such a path (a real filesystem path never needs a control character here). */
static int PCDyldPathHasControlChar(const char *path)
{
    const unsigned char *p = (const unsigned char *)path;
    if (p == NULL) return 0;
    for (; *p != 0U; p++) if (*p < 0x20U || *p == 0x7fU) return 1;
    return 0;
}

static int PCDyldSeekRead(int fd,
                          uint64_t offset,
                          void *buffer,
                          size_t length,
                          uint64_t fileSize)
{
    size_t done;
    unsigned char *p;
    ssize_t count;
    if (offset > fileSize || (uint64_t)length > (fileSize - offset))
        return 0;
    if (offset > (uint64_t)LONG_MAX)
        return 0;
    if (lseek(fd, (off_t)offset, SEEK_SET) < 0)
        return 0;
    done = 0U;
    p = (unsigned char *)buffer;
    while (done < length) {
        count = read(fd, p + done, length - done);
        if (count > 0) {
            done += (size_t)count;
            continue;
        }
        if (count < 0 && errno == EINTR)
            continue;
        return 0;
    }
    return 1;
}

static int PCDyldSeekWrite(int fd,
                           uint64_t offset,
                           const void *buffer,
                           size_t length)
{
    size_t done;
    const unsigned char *p;
    ssize_t count;
    if (offset > (uint64_t)LONG_MAX)
        return 0;
    if (lseek(fd, (off_t)offset, SEEK_SET) < 0)
        return 0;
    done = 0U;
    p = (const unsigned char *)buffer;
    while (done < length) {
        count = write(fd, p + done, length - done);
        if (count > 0) {
            done += (size_t)count;
            continue;
        }
        if (count < 0 && errno == EINTR)
            continue;
        return 0;
    }
    return 1;
}

static int PCDyldOpenBoundRegularFileReadWrite(const char *path,
                                                 uint64_t minimumSize,
                                                 int *descriptorOut,
                                                 uint64_t *sizeOut)
{
    struct stat before;
    struct stat opened;
    int descriptor;

    if (descriptorOut != NULL) *descriptorOut = -1;
    if (sizeOut != NULL) *sizeOut = 0ULL;
    if (path == NULL || descriptorOut == NULL || sizeOut == NULL)
        return 0;
    if (lstat(path, &before) != 0 || !S_ISREG(before.st_mode) || before.st_size < 0)
        return 0;
    if ((uint64_t)before.st_size < minimumSize ||
        (uint64_t)before.st_size > (uint64_t)LONG_MAX)
        return 0;
    descriptor = open(path, O_RDWR);
    if (descriptor < 0) return 0;
    if (fstat(descriptor, &opened) != 0 || !S_ISREG(opened.st_mode) ||
        before.st_dev != opened.st_dev || before.st_ino != opened.st_ino ||
        before.st_size != opened.st_size || opened.st_size < 0) {
        close(descriptor);
        return 0;
    }
    *descriptorOut = descriptor;
    *sizeOut = (uint64_t)opened.st_size;
    return 1;
}

static uint64_t PCDyldAlignPage(uint64_t value)
{
    return (value + (PCDYLD_PAGE_SIZE - 1ULL)) & ~(PCDYLD_PAGE_SIZE - 1ULL);
}

static int PCDyldHeaderCandidateValid(const unsigned char *header,
                                      uint64_t fileSize,
                                      int bigEndian,
                                      uint32_t *mappingOffset,
                                      uint32_t *mappingCount,
                                      uint32_t *imagesOffset,
                                      uint32_t *imagesCount)
{
    uint32_t mo;
    uint32_t mc;
    uint32_t io;
    uint32_t ic;
    uint64_t mappingEnd;
    uint64_t imageEnd;

    mo = PCDyldReadU32(header + 16, bigEndian);
    mc = PCDyldReadU32(header + 20, bigEndian);
    io = PCDyldReadU32(header + 24, bigEndian);
    ic = PCDyldReadU32(header + 28, bigEndian);

    if (mo < 32U || mc == 0U || mc > PCDYLD_MAX_MAPPINGS)
        return 0;
    if (io < 32U || ic == 0U || ic > PCDYLD_MAX_IMAGES)
        return 0;

    mappingEnd = (uint64_t)mo + ((uint64_t)mc * PCDYLD_CACHE_MAPPING_SIZE);
    imageEnd = (uint64_t)io + ((uint64_t)ic * PCDYLD_CACHE_IMAGE_SIZE);
    if (mappingEnd > fileSize || imageEnd > fileSize)
        return 0;

    if (mappingOffset != NULL) *mappingOffset = mo;
    if (mappingCount != NULL) *mappingCount = mc;
    if (imagesOffset != NULL) *imagesOffset = io;
    if (imagesCount != NULL) *imagesCount = ic;
    return 1;
}

static int PCDyldReadCStringAt(int fd,
                               uint64_t offset,
                               uint64_t fileSize,
                               char *buffer,
                               size_t capacity, PCDyldFailureClass *failure)
{
    size_t i;
    unsigned char c;
    if (failure!=NULL) *failure=PC_DYLD_FAIL_ABSENT;
    if (capacity == 0U || offset >= fileSize)
        return 0;
    i = 0U;
    while (i + 1U < capacity && offset + (uint64_t)i < fileSize) {
        if (!PCDyldSeekRead(fd, offset + (uint64_t)i, &c, 1U, fileSize)) {
            if (failure!=NULL) *failure=PC_DYLD_FAIL_INPUT_IO;
            return 0;
        }
        buffer[i++] = (char)c;
        if (c == 0U)
            return 1;
    }
    buffer[capacity - 1U] = '\0';
    return 0;
}

static int PCDyldMapVMToFile(const struct PCDyldMapping *mappings,
                             uint32_t mappingCount,
                             uint64_t address,
                             uint64_t *fileOffset)
{
    uint32_t i;
    for (i = 0U; i < mappingCount; i++) {
        uint64_t end = mappings[i].address + mappings[i].size;
        if (address >= mappings[i].address && address < end) {
            if (fileOffset != NULL)
                *fileOffset = mappings[i].fileOffset + (address - mappings[i].address);
            return 1;
        }
    }
    return 0;
}

/* W2P6-03: a remapped LINKEDIT/section/relocation reference is resolved only when its whole span (not merely its first byte)
 * lies inside one reconstructed segment.  byteSpan is quantity * element size; a span the segment cannot hold is unresolved. */
static int PCDyldRemapOffset(uint32_t oldOffset,
                             uint64_t byteSpan,
                             const struct PCDyldSegment *segments,
                             uint32_t segmentCount,
                             uint32_t *newOffset)
{
    uint32_t i;
    uint64_t old64;
    uint64_t mapped;
    if (oldOffset == 0U) {
        if (newOffset != NULL) *newOffset = 0U;
        return 1;
    }
    old64 = (uint64_t)oldOffset;
    for (i = 0U; i < segmentCount; i++) {
        uint64_t end = segments[i].sourceOffset + (uint64_t)segments[i].fileSize;
        if (old64 >= segments[i].sourceOffset && old64 < end) {
            if (byteSpan > end - old64)
                return 0;
            mapped = segments[i].outputOffset + (old64 - segments[i].sourceOffset);
            if (mapped > 0xffffffffULL)
                return 0;
            if (newOffset != NULL) *newOffset = (uint32_t)mapped;
            return 1;
        }
    }
    return 0;
}

static void PCDyldRemapField(unsigned char *command,
                             uint32_t offsetField,
                             uint32_t sizeOrCountField,
                             uint32_t elementSize,
                             int bigEndian,
                             const struct PCDyldSegment *segments,
                             uint32_t segmentCount,
                             uint32_t *unresolvedCount)
{
    uint32_t oldOffset;
    uint32_t quantity;
    uint32_t newOffset;
    oldOffset = PCDyldReadU32(command + offsetField, bigEndian);
    quantity = PCDyldReadU32(command + sizeOrCountField, bigEndian);
    if (quantity == 0U)
        return;
    if (oldOffset != 0U &&
        PCDyldRemapOffset(oldOffset, (uint64_t)quantity * (uint64_t)elementSize, segments, segmentCount, &newOffset)) {
        PCDyldWriteU32(command + offsetField, newOffset, bigEndian);
    }
    else {
        (*unresolvedCount)++;
    }
}

/* W2P6-01: choose where a segment's bytes come from.  A segment whose own file offset is 0 takes the image header offset when
 * it is __TEXT and otherwise the cache file offset its vmaddr maps to; a vmaddr that no mapping covers has NO source, so a
 * file-backed such segment is unresolvable (it must not silently read the cache header at file offset 0).  The fallback from an
 * out-of-range file offset to the mapped offset likewise requires a real mapping. */
static int PCDyldResolveSegmentSource(const struct PCDyldMapping *mappings,
                                      uint32_t mappingCount,
                                      const struct PCDyldSegment *seg,
                                      uint64_t imageCacheOffset,
                                      uint64_t cacheSize,
                                      uint64_t *sourceOut)
{
    uint64_t mappedOffset = 0ULL;
    uint64_t sourceOffset;
    int mapped = PCDyldMapVMToFile(mappings, mappingCount, (uint64_t)seg->vmaddr, &mappedOffset);
    if (!mapped)
        mappedOffset = 0ULL;
    if (seg->originalFileOffset == 0U) {
        if (strcmp(seg->name, "__TEXT") == 0)
            sourceOffset = imageCacheOffset;
        else {
            if (!mapped && seg->fileSize > 0U)
                return 0;
            sourceOffset = mappedOffset;
        }
    }
    else {
        sourceOffset = (uint64_t)seg->originalFileOffset;
    }
    if (seg->fileSize > 0U &&
        (sourceOffset > cacheSize || (uint64_t)seg->fileSize > cacheSize - sourceOffset)) {
        if (mapped && mappedOffset <= cacheSize && (uint64_t)seg->fileSize <= cacheSize - mappedOffset)
            sourceOffset = mappedOffset;
        else
            return 0;
    }
    *sourceOut = sourceOffset;
    return 1;
}

static int PCDyldCopyRange(int sourceFD,
                           int outputFD,
                           uint64_t sourceOffset,
                           uint64_t outputOffset,
                           uint64_t byteCount,
                           uint64_t sourceSize,
                           int *failureClass)
{
    unsigned char *buffer;
    uint64_t remaining;
    size_t chunk;
    /* G5C16 O-13: the side of a failed copy decides the class (source read: INPUT_IO; host output write: OUTPUT_IO). */
    if (failureClass != NULL) *failureClass = PC_DYLD_FAIL_ABSENT;
    buffer = (unsigned char *)malloc(PCDYLD_COPY_BUFFER);
    if (buffer == NULL) {
        if (failureClass != NULL) *failureClass = PC_DYLD_FAIL_ALLOCATION;
        return 0;
    }
    remaining = byteCount;
    while (remaining > 0ULL) {
        chunk = (remaining > (uint64_t)PCDYLD_COPY_BUFFER)
            ? PCDYLD_COPY_BUFFER : (size_t)remaining;
        if (!PCDyldSeekRead(sourceFD, sourceOffset, buffer, chunk, sourceSize)) {
            free(buffer);
            if (failureClass != NULL) *failureClass = PC_DYLD_FAIL_INPUT_IO;
            return 0;
        }
        if (!PCDyldSeekWrite(outputFD, outputOffset, buffer, chunk)) {
            free(buffer);
            if (failureClass != NULL) *failureClass = PC_DYLD_FAIL_OUTPUT_IO;
            return 0;
        }
        sourceOffset += (uint64_t)chunk;
        outputOffset += (uint64_t)chunk;
        remaining -= (uint64_t)chunk;
    }
    free(buffer);
    return 1;
}

/* Label the actual output whose still-open descriptor is synchronized. */
static int PCDyldSyncOutput(int fd, const char *path)
{
    int status, saved;
    pc_mj_labelled_enter();
    pc_mj_note(PC_MJ_SYNC,path);
    status=pc_ln_durable_sync(fd); saved=errno;
    pc_mj_labelled_leave(); errno=saved;
    return status==0;
}

/* A stream may retain an earlier write error even if flush and close succeed. */
static int PCDyldFinalizeReport(FILE *report, const char *path)
{
    int ok = !ferror(report);
    if (fflush(report) != 0) ok = 0;
    if (ok && !PCDyldSyncOutput(fileno(report),path)) ok = 0;
    if (fclose(report) != 0) ok = 0;
    return ok;
}

/* A visible rename is not a durable publication until its parent is synced. */
static int PCDyldPublishOutput(const char *temporary, const char *destination)
{
    if (rename(temporary,destination)!=0) return 0;
    return pc_df_sync_parent_directory(destination)==0 ? 1 : -1;
}

static const char *PCDyldPublicationError(int status, const char *fallback)
{
    return status<0 ? "Output was renamed, but its parent directory sync was not confirmed." : fallback;
}

static void PCDyldUnlinkMatchingOutput(const char *path, uint64_t device, uint64_t inode)
{
    struct stat current;
    if (lstat(path,&current)==0 && S_ISREG(current.st_mode) &&
        (uint64_t)current.st_dev==device && (uint64_t)current.st_ino==inode) unlink(path);
}

static int PCDyldWriteReport(const char *path,
                             const PCDyldSharedCacheReconstructionResult *result,
                             const char *cachePath,
                             const char *imagePath,
                             const struct PCDyldSegment *segments,
                             uint32_t segmentCount)
{
    FILE *f;
    uint32_t i;
    f = PCDyldOpenExclusiveOutputStream(path);
    if (f == NULL) return 0;
    fprintf(f, "Pantheon Code Binary Lab dyld shared-cache structural reconstruction\n");
    fprintf(f, "reconstruction_status=STRUCTURAL_ONLY_NOT_STANDALONE\n");
    fprintf(f, "standalone_validated=NO\n");
    fprintf(f, "candidate_created=NO\n");
    fprintf(f, "source_cache=%s\n", cachePath);
    fprintf(f, "image_path=%s\n", imagePath);
    fprintf(f, "cache_magic=%s\n", result->cacheMagic);
    fprintf(f, "cache_endian=%s\n", result->cacheBigEndian ? "big" : "little");
    fprintf(f, "image_address=0x%llx\n", (unsigned long long)result->imageAddress);
    fprintf(f, "image_cache_offset=0x%llx\n", (unsigned long long)result->imageCacheOffset);
    fprintf(f, "cpu_type=%u\n", result->cpuType);
    fprintf(f, "cpu_subtype=%u\n", result->cpuSubtype);
    fprintf(f, "segment_count=%u\n", result->segmentCount);
    fprintf(f, "unresolved_linkedit_offsets=%u\n", result->unresolvedOffsetCount);
    fprintf(f, "output_size=%llu\n", (unsigned long long)result->outputSize);
    fprintf(f, "warning=This reconstruction is analysis evidence only. Shared-cache LINKEDIT, local-symbol, Objective-C uniquing, rebasing and binding semantics have not been proven standalone-safe.\n");
    for (i = 0U; i < segmentCount; i++) {
        fprintf(f,
            "segment[%u]=%s source=0x%llx output=0x%llx filesize=0x%x vmaddr=0x%x vmsize=0x%x\n",
            i, segments[i].name,
            (unsigned long long)segments[i].sourceOffset,
            (unsigned long long)segments[i].outputOffset,
            segments[i].fileSize,
            segments[i].vmaddr,
            segments[i].vmsize);
    }
    if (!PCDyldFinalizeReport(f,path))
        return 0;
    return 1;
}

static int PCDyldSharedCacheReconstructImageBound(
    const char *cachePath,
    const char *imagePath,
    const char *outputMachOPath,
    const char *reportPath,
    PCDyldSharedCacheReconstructionResult *result,
    int *witnessValid)
{
    int publication=0;
    int openClass = PC_DYLD_FAIL_ABSENT;
    int copyClass = PC_DYLD_FAIL_ABSENT;
    int sourceFD;
    int outputFD;
    unsigned char cacheHeader[32];
    uint64_t cacheSize;
    uint32_t mappingOffset;
    uint32_t mappingCount;
    uint32_t imagesOffset;
    uint32_t imagesCount;
    int bigValid;
    int littleValid;
    int bigEndian;
    struct PCDyldMapping *mappings;
    uint32_t i;
    unsigned char record[PCDYLD_CACHE_IMAGE_SIZE];
    char discoveredPath[PCDYLD_PATH_BUFFER];
    uint64_t imageAddress;
    uint64_t imageCacheOffset;
    int imageFound;
    unsigned char machHeader[PCDYLD_MACH_HEADER_SIZE];
    uint32_t magic;
    uint32_t cpuType;
    uint32_t cpuSubtype;
    uint32_t fileType;
    uint32_t commandCount;
    uint32_t commandBytes;
    uint32_t flags;
    unsigned char *commands;
    struct PCDyldSegment segments[PCDYLD_MAX_SEGMENTS];
    uint32_t segmentCount;
    uint32_t commandIndex;
    uint32_t cursor;
    uint64_t currentOutput;
    uint64_t outputSize;
    char outputTemp[PATH_MAX];
    char reportTemp[PATH_MAX];
    unsigned char zeroByte;
    uint32_t unresolvedCount;
    uint32_t unresolvedSectionCount;
    int ok;

    if (witnessValid != NULL) *witnessValid=0;
    if (result == NULL)
        return -1;
    memset(result, 0, sizeof(*result));
    result->standaloneValidated = 0;

    if (cachePath == NULL || imagePath == NULL || outputMachOPath == NULL || reportPath == NULL) {
        PCDyldSetError(result, PC_DYLD_FAIL_OUTPUT_IO, "Cache path, image path, output path and report path are required.");
        return -1;
    }
    if (imagePath[0] != '/') {
        PCDyldSetError(result, PC_DYLD_FAIL_INPUT, "An exact absolute dyld-cache image install path is required.");
        return -1;
    }
    if (PCDyldPathHasControlChar(cachePath) || PCDyldPathHasControlChar(imagePath)) {
        PCDyldSetError(result, PC_DYLD_FAIL_INPUT, "Cache and image paths must not contain control characters (report-line injection).");
        return -1;
    }
    if (!PCDyldOpenBoundRegularFile(cachePath, 32ULL, &sourceFD, &cacheSize, &openClass)) {
        PCDyldSetError(result, openClass, "The dyld shared-cache source is not a stable readable regular file within the bounded host file-offset range.");
        return -1;
    }
    if (!PCDyldSeekRead(sourceFD, 0ULL, cacheHeader, sizeof(cacheHeader), cacheSize)) {
        close(sourceFD);
        PCDyldSetError(result, PC_DYLD_FAIL_INPUT_IO, "Could not read the dyld shared-cache header.");
        return -1;
    }
    memcpy(result->cacheMagic, cacheHeader, 16U);
    result->cacheMagic[16] = '\0';
    if (strncmp(result->cacheMagic, "dyld_v", 6U) != 0 || strstr(result->cacheMagic, "ppc") == NULL) {
        close(sourceFD);
        PCDyldSetError(result, PC_DYLD_FAIL_INPUT, "reconstruction currently accepts only classic PowerPC dyld shared caches.");
        return -1;
    }

    bigValid = PCDyldHeaderCandidateValid(cacheHeader, cacheSize, 1,
        &mappingOffset, &mappingCount, &imagesOffset, &imagesCount);
    littleValid = PCDyldHeaderCandidateValid(cacheHeader, cacheSize, 0,
        NULL, NULL, NULL, NULL);
    if (!bigValid && !littleValid) {
        close(sourceFD);
        PCDyldSetError(result, PC_DYLD_FAIL_INPUT, "The dyld shared-cache mapping/image tables are outside bounded file ranges.");
        return -1;
    }
    bigEndian = bigValid ? 1 : 0;
    if (!bigEndian) {
        (void)PCDyldHeaderCandidateValid(cacheHeader, cacheSize, 0,
            &mappingOffset, &mappingCount, &imagesOffset, &imagesCount);
    }
    result->cacheBigEndian = bigEndian;
    result->mappingCount = mappingCount;
    result->imageCount = imagesCount;

    mappings = (struct PCDyldMapping *)calloc(mappingCount, sizeof(struct PCDyldMapping));
    if (mappings == NULL) {
        close(sourceFD);
        PCDyldSetError(result, PC_DYLD_FAIL_ALLOCATION, "Insufficient memory for the bounded dyld cache mapping table.");
        return -1;
    }
    for (i = 0U; i < mappingCount; i++) {
        unsigned char mappingBytes[PCDYLD_CACHE_MAPPING_SIZE];
        uint64_t at = (uint64_t)mappingOffset + ((uint64_t)i * PCDYLD_CACHE_MAPPING_SIZE);
        if (!PCDyldSeekRead(sourceFD, at, mappingBytes, sizeof(mappingBytes), cacheSize)) {
            free(mappings); close(sourceFD);
            PCDyldSetError(result, PC_DYLD_FAIL_INPUT_IO, "Could not read a bounded dyld cache mapping entry.");
            return -1;
        }
        mappings[i].address = PCDyldReadU64(mappingBytes + 0, bigEndian);
        mappings[i].size = PCDyldReadU64(mappingBytes + 8, bigEndian);
        mappings[i].fileOffset = PCDyldReadU64(mappingBytes + 16, bigEndian);
        mappings[i].maxProt = PCDyldReadU32(mappingBytes + 24, bigEndian);
        mappings[i].initProt = PCDyldReadU32(mappingBytes + 28, bigEndian);
        if (mappings[i].fileOffset > cacheSize || mappings[i].size > cacheSize ||
            mappings[i].fileOffset + mappings[i].size > cacheSize) {
            free(mappings); close(sourceFD);
            PCDyldSetError(result, PC_DYLD_FAIL_INPUT, "A dyld cache mapping extends beyond the source file.");
            return -1;
        }
    }

    imageFound = 0;
    imageAddress = 0ULL;
    for (i = 0U; i < imagesCount; i++) {
        uint64_t at = (uint64_t)imagesOffset + ((uint64_t)i * PCDYLD_CACHE_IMAGE_SIZE);
        uint32_t pathOffset;
        if (!PCDyldSeekRead(sourceFD, at, record, sizeof(record), cacheSize)) {
            free(mappings); close(sourceFD);
            PCDyldSetError(result, PC_DYLD_FAIL_INPUT_IO, "Could not read a bounded dyld cache image entry.");
            return -1;
        }
        pathOffset = PCDyldReadU32(record + 24, bigEndian);
        if ((uint64_t)pathOffset >= cacheSize)
            continue;
        {
            PCDyldFailureClass pathFailure=PC_DYLD_FAIL_ABSENT;
            if (!PCDyldReadCStringAt(sourceFD, (uint64_t)pathOffset, cacheSize, discoveredPath, sizeof(discoveredPath), &pathFailure)) {
                if (pathFailure==PC_DYLD_FAIL_INPUT_IO) { free(mappings); close(sourceFD); PCDyldSetError(result,pathFailure,"Could not read a dyld image path."); return -1; }
                continue;
            }
        }
        if (strcmp(discoveredPath, imagePath) == 0) {
            imageAddress = PCDyldReadU64(record + 0, bigEndian);
            imageFound = 1;
            break;
        }
    }
    if (!imageFound) {
        free(mappings); close(sourceFD);
        PCDyldSetError(result, PC_DYLD_FAIL_INPUT, "The exact requested image install path is not present in this dyld shared cache.");
        return -1;
    }
    if (!PCDyldMapVMToFile(mappings, mappingCount, imageAddress, &imageCacheOffset)) {
        free(mappings); close(sourceFD);
        PCDyldSetError(result, PC_DYLD_FAIL_INPUT, "The requested image address is not covered by a dyld cache mapping.");
        return -1;
    }
    result->imageAddress = imageAddress;
    result->imageCacheOffset = imageCacheOffset;

    if (!PCDyldSeekRead(sourceFD, imageCacheOffset, machHeader, sizeof(machHeader), cacheSize)) {
        free(mappings); close(sourceFD);
        PCDyldSetError(result, PC_DYLD_FAIL_INPUT_IO, "Could not read the requested image Mach-O header from the cache.");
        return -1;
    }
    magic = PCDyldReadU32(machHeader + 0, bigEndian);
    cpuType = PCDyldReadU32(machHeader + 4, bigEndian);
    cpuSubtype = PCDyldReadU32(machHeader + 8, bigEndian);
    fileType = PCDyldReadU32(machHeader + 12, bigEndian);
    commandCount = PCDyldReadU32(machHeader + 16, bigEndian);
    commandBytes = PCDyldReadU32(machHeader + 20, bigEndian);
    flags = PCDyldReadU32(machHeader + 24, bigEndian);

    result->cpuType = cpuType;
    result->cpuSubtype = cpuSubtype;
    result->fileType = fileType;
    result->commandCount = commandCount;
    result->commandBytes = commandBytes;

    if (magic != PCDYLD_MH_MAGIC) {
        free(mappings); close(sourceFD);
        PCDyldSetError(result, PC_DYLD_FAIL_INPUT, "The requested cached image is not a 32-bit Mach-O with the cache's byte order.");
        return -1;
    }
    if (cpuType != PCDYLD_CPU_TYPE_POWERPC) {
        free(mappings); close(sourceFD);
        PCDyldSetError(result, PC_DYLD_FAIL_INPUT, "The requested cached image is not 32-bit PowerPC and cannot be reconstructed by the PPC path.");
        return -1;
    }
    if (commandCount == 0U || commandCount > PCDYLD_MAX_COMMANDS ||
        commandBytes == 0U || commandBytes > PCDYLD_MAX_COMMAND_BYTES ||
        imageCacheOffset + PCDYLD_MACH_HEADER_SIZE + (uint64_t)commandBytes > cacheSize) {
        free(mappings); close(sourceFD);
        PCDyldSetError(result, PC_DYLD_FAIL_INPUT, "The requested Mach-O load-command envelope is outside safety bounds.");
        return -1;
    }

    commands = (unsigned char *)malloc(commandBytes);
    if (commands == NULL) {
        free(mappings); close(sourceFD);
        PCDyldSetError(result, PC_DYLD_FAIL_ALLOCATION, "Insufficient memory for bounded Mach-O load commands.");
        return -1;
    }
    if (!PCDyldSeekRead(sourceFD, imageCacheOffset + PCDYLD_MACH_HEADER_SIZE,
                        commands, commandBytes, cacheSize)) {
        free(commands); free(mappings); close(sourceFD);
        PCDyldSetError(result, PC_DYLD_FAIL_INPUT_IO, "Could not read the requested Mach-O load commands.");
        return -1;
    }

    memset(segments, 0, sizeof(segments));
    segmentCount = 0U;
    cursor = 0U;
    for (commandIndex = 0U; commandIndex < commandCount; commandIndex++) {
        uint32_t cmd;
        uint32_t cmdsize;
        unsigned char *command;
        if (cursor + 8U > commandBytes) {
            free(commands); free(mappings); close(sourceFD);
            PCDyldSetError(result, PC_DYLD_FAIL_INPUT, "Mach-O load commands ended before ncmds was satisfied.");
            return -1;
        }
        command = commands + cursor;
        cmd = PCDyldReadU32(command + 0, bigEndian);
        cmdsize = PCDyldReadU32(command + 4, bigEndian);
        if (cmdsize < 8U || cmdsize > commandBytes - cursor) { /* W1-16-001: subtraction form; cursor+8<=commandBytes holds here, so no uint32 wrap */
            free(commands); free(mappings); close(sourceFD);
            PCDyldSetError(result, PC_DYLD_FAIL_INPUT, "A Mach-O load command has an invalid bounded size.");
            return -1;
        }
        if (cmd == PCDYLD_LC_SEGMENT) {
            struct PCDyldSegment *seg;
            uint64_t sourceOffset;
            uint32_t nsects;
            if (cmdsize < PCDYLD_SEGMENT_COMMAND_SIZE || segmentCount >= PCDYLD_MAX_SEGMENTS) {
                free(commands); free(mappings); close(sourceFD);
                PCDyldSetError(result, PC_DYLD_FAIL_INPUT, "A 32-bit segment command exceeds structural bounds.");
                return -1;
            }
            nsects = PCDyldReadU32(command + 48, bigEndian);
            if ((uint64_t)PCDYLD_SEGMENT_COMMAND_SIZE + ((uint64_t)nsects * PCDYLD_SECTION_SIZE) > (uint64_t)cmdsize) {
                free(commands); free(mappings); close(sourceFD);
                PCDyldSetError(result, PC_DYLD_FAIL_INPUT, "A segment's section table exceeds its Mach-O command.");
                return -1;
            }
            seg = &segments[segmentCount];
            memcpy(seg->name, command + 8, 16U);
            seg->name[16] = '\0';
            seg->vmaddr = PCDyldReadU32(command + 24, bigEndian);
            seg->vmsize = PCDyldReadU32(command + 28, bigEndian);
            seg->originalFileOffset = PCDyldReadU32(command + 32, bigEndian);
            seg->fileSize = PCDyldReadU32(command + 36, bigEndian);
            seg->sectionCount = nsects;
            seg->commandOffset = cursor;

            if (!PCDyldResolveSegmentSource(mappings, mappingCount, seg, imageCacheOffset, cacheSize, &sourceOffset)) {
                free(commands); free(mappings); close(sourceFD);
                PCDyldSetError(result, PC_DYLD_FAIL_INPUT, "A cached Mach-O segment has no source in the cache (unmapped vmaddr) or extends beyond the source cache.");
                return -1;
            }
            seg->sourceOffset = sourceOffset;
            segmentCount++;
        }
        cursor += cmdsize;
    }
    if (segmentCount == 0U || strcmp(segments[0].name, "__TEXT") != 0 ||
        segments[0].sourceOffset != imageCacheOffset) {
        free(commands); free(mappings); close(sourceFD);
        PCDyldSetError(result, PC_DYLD_FAIL_INPUT, "requires the cached image's first reconstructable segment to be __TEXT at the image header.");
        return -1;
    }

    currentOutput = 0ULL;
    for (i = 0U; i < segmentCount; i++) {
        if (i == 0U)
            segments[i].outputOffset = 0ULL;
        else
            segments[i].outputOffset = PCDyldAlignPage(currentOutput);
        currentOutput = segments[i].outputOffset + (uint64_t)segments[i].fileSize;
        if (currentOutput > PCDYLD_MAX_OUTPUT_BYTES || currentOutput > (uint64_t)LONG_MAX) {
            free(commands); free(mappings); close(sourceFD);
            PCDyldSetError(result, PC_DYLD_FAIL_INPUT, "Structural reconstruction exceeds the bounded output envelope.");
            return -1;
        }
    }
    outputSize = PCDyldAlignPage(currentOutput);
    if (outputSize == 0ULL) {
        free(commands); free(mappings); close(sourceFD);
        PCDyldSetError(result, PC_DYLD_FAIL_INPUT, "Structural reconstruction produced no file-backed segment bytes.");
        return -1;
    }
    result->segmentCount = segmentCount;
    result->outputSize = outputSize;

    if (strlen(outputMachOPath) + 40U >= sizeof(outputTemp) ||
        strlen(reportPath) + 40U >= sizeof(reportTemp)) {
        free(commands); free(mappings); close(sourceFD);
        PCDyldSetError(result, PC_DYLD_FAIL_OUTPUT_IO, "output path exceeds the bounded path buffer.");
        return -1;
    }
    sprintf(outputTemp, "%s.tmp-%ld", outputMachOPath, (long)getpid());
    sprintf(reportTemp, "%s.tmp-%ld", reportPath, (long)getpid());
    unlink(outputTemp);
    unlink(reportTemp);
    outputFD = open(outputTemp, O_CREAT | O_EXCL | O_WRONLY, 0644);
    if (outputFD < 0) {
        free(commands); free(mappings); close(sourceFD);
        PCDyldSetError(result, PC_DYLD_FAIL_OUTPUT_IO, "Could not create the workspace structural reconstruction output.");
        return -1;
    }

    zeroByte = 0U;
    ok = PCDyldSeekWrite(outputFD, outputSize - 1ULL, &zeroByte, 1U);
    copyClass = (ok ? PC_DYLD_FAIL_ABSENT : PC_DYLD_FAIL_OUTPUT_IO);
    for (i = 0U; ok && i < segmentCount; i++) {
        if (segments[i].fileSize == 0U)
            continue;
        ok = PCDyldCopyRange(sourceFD, outputFD,
            segments[i].sourceOffset, segments[i].outputOffset,
            (uint64_t)segments[i].fileSize, cacheSize, &copyClass);
    }
    if (!ok) {
        close(outputFD); unlink(outputTemp);
        free(commands); free(mappings); close(sourceFD);
        PCDyldSetError(result, (copyClass != PC_DYLD_FAIL_ABSENT ? copyClass : PC_DYLD_FAIL_OUTPUT_IO), "Could not copy a bounded cached Mach-O segment into the workspace reconstruction.");
        return -1;
    }

    /* Clear MH_DYLIB_IN_CACHE in the reconstructed header. */
    flags &= ~PCDYLD_MH_DYLIB_IN_CACHE;
    PCDyldWriteU32(machHeader + 24, flags, bigEndian);

    unresolvedCount = 0U;
    unresolvedSectionCount = 0U;
    cursor = 0U;
    for (commandIndex = 0U; commandIndex < commandCount; commandIndex++) {
        uint32_t cmd;
        uint32_t cmdsize;
        unsigned char *command = commands + cursor;
        cmd = PCDyldReadU32(command + 0, bigEndian);
        cmdsize = PCDyldReadU32(command + 4, bigEndian);

        if (cmd == PCDYLD_LC_SEGMENT) {
            uint32_t s;
            struct PCDyldSegment *seg = NULL;
            for (s = 0U; s < segmentCount; s++) {
                if (segments[s].commandOffset == cursor) {
                    seg = &segments[s];
                    break;
                }
            }
            if (seg != NULL) {
                PCDyldWriteU32(command + 32, (uint32_t)seg->outputOffset, bigEndian);
                for (s = 0U; s < seg->sectionCount; s++) {
                    unsigned char *section = command + PCDYLD_SEGMENT_COMMAND_SIZE + (s * PCDYLD_SECTION_SIZE);
                    uint32_t sectionAddress = PCDyldReadU32(section + 32, bigEndian);
                    uint32_t sectionSize = PCDyldReadU32(section + 36, bigEndian);
                    uint32_t sectionOffset = PCDyldReadU32(section + 40, bigEndian);
                    uint32_t relocationOffset = PCDyldReadU32(section + 48, bigEndian);
                    uint32_t relocationCount = PCDyldReadU32(section + 52, bigEndian);
                    uint32_t sectionType = PCDyldReadU32(section + 56, bigEndian) & 0xffU;
                    int zeroFill = (sectionType == 0x01U || sectionType == 0x0cU || sectionType == 0x12U);
                    /* W2P6-03: a file-backed section (offset != 0) is accounted whether or not it is remapped: an address outside its
                     * segment, or a span the segment's file bytes cannot hold, leaves a stale cache offset and is unresolved. */
                    if (sectionOffset != 0U && !zeroFill) {
                        if (sectionAddress >= seg->vmaddr &&
                            (uint64_t)(sectionAddress - seg->vmaddr) < (uint64_t)seg->fileSize &&
                            (uint64_t)sectionSize <= (uint64_t)seg->fileSize - (uint64_t)(sectionAddress - seg->vmaddr)) {
                            uint64_t local = seg->outputOffset + (uint64_t)(sectionAddress - seg->vmaddr);
                            if (local <= 0xffffffffULL)
                                PCDyldWriteU32(section + 40, (uint32_t)local, bigEndian);
                            else {
                                unresolvedCount++; unresolvedSectionCount++;
                            }
                        }
                        else {
                            unresolvedCount++; unresolvedSectionCount++;
                        }
                    }
                    if (relocationCount > 0U) {
                        uint32_t localReloc;
                        if (relocationOffset != 0U &&
                            PCDyldRemapOffset(relocationOffset, (uint64_t)relocationCount * 8ULL, segments, segmentCount, &localReloc))
                            PCDyldWriteU32(section + 48, localReloc, bigEndian);
                        else {
                            unresolvedCount++; unresolvedSectionCount++;
                        }
                    }
                }
            }
        }
        else if (cmd == PCDYLD_LC_SYMTAB && cmdsize >= 24U) {
            PCDyldRemapField(command, 8U, 12U, 12U, bigEndian, segments, segmentCount, &unresolvedCount);
            PCDyldRemapField(command, 16U, 20U, 1U, bigEndian, segments, segmentCount, &unresolvedCount);
        }
        else if (cmd == PCDYLD_LC_DYSYMTAB && cmdsize >= 80U) {
            PCDyldRemapField(command, 32U, 36U, 8U, bigEndian, segments, segmentCount, &unresolvedCount);
            PCDyldRemapField(command, 40U, 44U, 52U, bigEndian, segments, segmentCount, &unresolvedCount);
            PCDyldRemapField(command, 48U, 52U, 4U, bigEndian, segments, segmentCount, &unresolvedCount);
            PCDyldRemapField(command, 56U, 60U, 4U, bigEndian, segments, segmentCount, &unresolvedCount);
            PCDyldRemapField(command, 64U, 68U, 8U, bigEndian, segments, segmentCount, &unresolvedCount);
            PCDyldRemapField(command, 72U, 76U, 8U, bigEndian, segments, segmentCount, &unresolvedCount);
        }
        else if (cmd == PCDYLD_LC_TWOLEVEL_HINTS && cmdsize >= 16U) {
            PCDyldRemapField(command, 8U, 12U, 4U, bigEndian, segments, segmentCount, &unresolvedCount);
        }
        else if ((cmd == PCDYLD_LC_DYLD_INFO || cmd == PCDYLD_LC_DYLD_INFO_ONLY) && cmdsize >= 48U) {
            PCDyldRemapField(command, 8U, 12U, 1U, bigEndian, segments, segmentCount, &unresolvedCount);
            PCDyldRemapField(command, 16U, 20U, 1U, bigEndian, segments, segmentCount, &unresolvedCount);
            PCDyldRemapField(command, 24U, 28U, 1U, bigEndian, segments, segmentCount, &unresolvedCount);
            PCDyldRemapField(command, 32U, 36U, 1U, bigEndian, segments, segmentCount, &unresolvedCount);
            PCDyldRemapField(command, 40U, 44U, 1U, bigEndian, segments, segmentCount, &unresolvedCount);
        }
        else if ((cmd == PCDYLD_LC_CODE_SIGNATURE ||
                  cmd == PCDYLD_LC_SEGMENT_SPLIT_INFO ||
                  cmd == PCDYLD_LC_FUNCTION_STARTS ||
                  cmd == PCDYLD_LC_DATA_IN_CODE ||
                  cmd == PCDYLD_LC_DYLIB_CODE_SIGN_DRS) && cmdsize >= 16U) {
            PCDyldRemapField(command, 8U, 12U, 1U, bigEndian, segments, segmentCount, &unresolvedCount);
        }

        cursor += cmdsize;
    }

    if (!PCDyldSeekWrite(outputFD, 0ULL, machHeader, sizeof(machHeader)) ||
        !PCDyldSeekWrite(outputFD, PCDYLD_MACH_HEADER_SIZE, commands, commandBytes)) {
        close(outputFD); unlink(outputTemp);
        free(commands); free(mappings); close(sourceFD);
        PCDyldSetError(result, PC_DYLD_FAIL_OUTPUT_IO, "Could not persist reconstructed Mach-O load-command adjustments.");
        return -1;
    }
    {
        struct stat outputIdentity;
        int identityOK=(fstat(outputFD,&outputIdentity)==0 && S_ISREG(outputIdentity.st_mode));
        int outputSynced=PCDyldSyncOutput(outputFD,outputTemp);
        int outputClosed=close(outputFD);
        if (!identityOK || !outputSynced || outputClosed!=0) {
        unlink(outputTemp);
        free(commands); free(mappings); close(sourceFD);
        PCDyldSetError(result, PC_DYLD_FAIL_OUTPUT_IO, "Could not bind, synchronize or close the reconstructed Mach-O safely.");
        return -1;
        }
        result->outputDevice=(uint64_t)outputIdentity.st_dev;
        result->outputInode=(uint64_t)outputIdentity.st_ino;
        if (witnessValid != NULL) *witnessValid=1;
    }

    result->unresolvedOffsetCount = unresolvedCount;
    result->unresolvedSectionOffsetCount = unresolvedSectionCount;
    result->standaloneValidated = 0;

    if (!PCDyldWriteReport(reportTemp, result, cachePath, imagePath, segments, segmentCount)) {
        unlink(outputTemp); unlink(reportTemp);
        free(commands); free(mappings); close(sourceFD);
        PCDyldSetError(result, PC_DYLD_FAIL_OUTPUT_IO, "Could not persist the dyld cache reconstruction report.");
        return -1;
    }
    if ((publication=PCDyldPublishOutput(outputTemp, outputMachOPath))!=1) {
        unlink(outputTemp); unlink(reportTemp);
        free(commands); free(mappings); close(sourceFD);
        PCDyldSetError(result, PC_DYLD_FAIL_OUTPUT_IO, PCDyldPublicationError(publication,"Could not atomically publish the structural Mach-O reconstruction."));
        return -1;
    }
    if ((publication=PCDyldPublishOutput(reportTemp, reportPath))!=1) {
        PCDyldUnlinkMatchingOutput(outputMachOPath,result->outputDevice,result->outputInode); unlink(reportTemp);
        free(commands); free(mappings); close(sourceFD);
        PCDyldSetError(result, PC_DYLD_FAIL_OUTPUT_IO, PCDyldPublicationError(publication,"Could not atomically publish the reconstruction report."));
        return -1;
    }
    result->structuralValid = 1; /* W1-16-005: valid only once the Mach-O and its report are published */

    free(commands);
    free(mappings);
    close(sourceFD);
    return 0;
}

int PCDyldSharedCacheReconstructImage(const char *cachePath, const char *imagePath,
                                      const char *outputMachOPath, const char *reportPath,
                                      PCDyldSharedCacheReconstructionResult *result)
{
    return PCDyldSharedCacheReconstructImageBound(cachePath,imagePath,outputMachOPath,reportPath,result,NULL);
}

#define PCDYLD_MAX_LINKEDIT_REFERENCES 8192U
#define PCDYLD_MAX_LINKEDIT_CLOSURE_RANGES 8192U

struct PCDyldLinkeditReference {
    uint32_t commandIndex;
    char commandName[32];
    char fieldName[48];
    uint32_t cachedOffset;
    uint32_t quantity;
    uint32_t elementSize;
    uint64_t byteSpan;
    int cacheValid;
    int resolved;
    int zeroUnused;
    uint32_t standaloneOffset;
    char segmentName[17];
    char reason[64];
};

struct PCDyldLinkeditRangeCandidate {
    uint64_t start;
    uint64_t end;
};

struct PCDyldLinkeditClosureRange {
    uint64_t start;
    uint64_t end;
    uint32_t consumerCount;
    int resolved;
    uint32_t standaloneStart;
    char segmentName[17];
};

static void PCDyldSetLinkeditError(PCDyldSharedCacheLinkeditAnalysisResult *result,
                                   int failureClass,
                                   const char *message)
{
    if (result == NULL) return;
    result->failureClass = failureClass;
    if (message == NULL) message = "Unknown dyld shared-cache LINKEDIT analysis error.";
    strncpy(result->errorMessage, message, sizeof(result->errorMessage) - 1U);
    result->errorMessage[sizeof(result->errorMessage) - 1U] = '\0';
}

static const char *PCDyldCommandName(uint32_t cmd)
{
    if (cmd == PCDYLD_LC_SEGMENT) return "LC_SEGMENT";
    if (cmd == PCDYLD_LC_SYMTAB) return "LC_SYMTAB";
    if (cmd == PCDYLD_LC_DYSYMTAB) return "LC_DYSYMTAB";
    if (cmd == PCDYLD_LC_TWOLEVEL_HINTS) return "LC_TWOLEVEL_HINTS";
    if (cmd == PCDYLD_LC_CODE_SIGNATURE) return "LC_CODE_SIGNATURE";
    if (cmd == PCDYLD_LC_SEGMENT_SPLIT_INFO) return "LC_SEGMENT_SPLIT_INFO";
    if (cmd == PCDYLD_LC_DYLD_INFO) return "LC_DYLD_INFO";
    if (cmd == PCDYLD_LC_DYLD_INFO_ONLY) return "LC_DYLD_INFO_ONLY";
    if (cmd == PCDYLD_LC_FUNCTION_STARTS) return "LC_FUNCTION_STARTS";
    if (cmd == PCDYLD_LC_DATA_IN_CODE) return "LC_DATA_IN_CODE";
    if (cmd == PCDYLD_LC_DYLIB_CODE_SIGN_DRS) return "LC_DYLIB_CODE_SIGN_DRS";
    return "UNKNOWN";
}

static int PCDyldRemapSpan(uint32_t oldOffset,
                           uint64_t byteSpan,
                           const struct PCDyldSegment *segments,
                           uint32_t segmentCount,
                           uint32_t *newOffset,
                           const char **segmentName)
{
    uint32_t i;
    uint64_t old64;
    uint64_t mapped;
    uint64_t segmentEnd;
    if (byteSpan == 0ULL)
        return 0;
    old64 = (uint64_t)oldOffset;
    for (i = 0U; i < segmentCount; i++) {
        segmentEnd = segments[i].sourceOffset + (uint64_t)segments[i].fileSize;
        if (old64 >= segments[i].sourceOffset &&
            old64 < segmentEnd &&
            byteSpan <= segmentEnd - old64) {
            mapped = segments[i].outputOffset + (old64 - segments[i].sourceOffset);
            if (mapped > 0xffffffffULL)
                return 0;
            if (newOffset != NULL) *newOffset = (uint32_t)mapped;
            if (segmentName != NULL) *segmentName = segments[i].name;
            return 1;
        }
    }
    return 0;
}

static int PCDyldAddLinkeditReference(
    struct PCDyldLinkeditReference *references,
    uint32_t *referenceCount,
    uint32_t commandIndex,
    const char *commandName,
    const char *fieldName,
    uint32_t cachedOffset,
    uint32_t quantity,
    uint32_t elementSize,
    uint64_t cacheSize,
    const struct PCDyldSegment *segments,
    uint32_t segmentCount,
    uint32_t *resolvedCount,
    uint32_t *unresolvedCount,
    uint32_t *zeroCount)
{
    struct PCDyldLinkeditReference *ref;
    uint64_t span;
    uint64_t end;
    uint32_t standalone;
    const char *segmentName;

    if (*referenceCount >= PCDYLD_MAX_LINKEDIT_REFERENCES)
        return 0;
    ref = &references[*referenceCount];
    memset(ref, 0, sizeof(*ref));
    ref->commandIndex = commandIndex;
    strncpy(ref->commandName, commandName, sizeof(ref->commandName) - 1U);
    strncpy(ref->fieldName, fieldName, sizeof(ref->fieldName) - 1U);
    ref->cachedOffset = cachedOffset;
    ref->quantity = quantity;
    ref->elementSize = elementSize;

    if (quantity == 0U) {
        ref->zeroUnused = 1;
        strcpy(ref->reason, "ZERO_QUANTITY");
        (*zeroCount)++;
        (*referenceCount)++;
        return 1;
    }
    if (elementSize == 0U) {
        strcpy(ref->reason, "ELEMENT_SIZE_ZERO");
        (*unresolvedCount)++;
        (*referenceCount)++;
        return 1;
    }
    span = (uint64_t)quantity * (uint64_t)elementSize;
    ref->byteSpan = span;
    if (cachedOffset == 0U) {
        strcpy(ref->reason, "NONZERO_QUANTITY_ZERO_OFFSET");
        (*unresolvedCount)++;
        (*referenceCount)++;
        return 1;
    }
    if ((uint64_t)cachedOffset > cacheSize || span > cacheSize - (uint64_t)cachedOffset) {
        strcpy(ref->reason, "SPAN_OUTSIDE_CACHE");
        (*unresolvedCount)++;
        (*referenceCount)++;
        return 1;
    }
    end = (uint64_t)cachedOffset + span;
    if (end < (uint64_t)cachedOffset) {
        strcpy(ref->reason, "SPAN_ARITHMETIC_OVERFLOW");
        (*unresolvedCount)++;
        (*referenceCount)++;
        return 1;
    }
    ref->cacheValid = 1;
    standalone = 0U;
    segmentName = NULL;
    if (PCDyldRemapSpan(cachedOffset, span, segments, segmentCount,
                        &standalone, &segmentName)) {
        ref->resolved = 1;
        ref->standaloneOffset = standalone;
        if (segmentName != NULL) {
            strncpy(ref->segmentName, segmentName, sizeof(ref->segmentName) - 1U);
        }
        strcpy(ref->reason, "SEGMENT_SOURCE_TO_STRUCTURAL_OUTPUT");
        (*resolvedCount)++;
    }
    else {
        strcpy(ref->reason, "SPAN_NOT_OWNED_BY_IMAGE_SEGMENT");
        (*unresolvedCount)++;
    }
    (*referenceCount)++;
    return 1;
}

static int PCDyldRangeCandidateCompare(const void *a, const void *b)
{
    const struct PCDyldLinkeditRangeCandidate *ra;
    const struct PCDyldLinkeditRangeCandidate *rb;
    ra = (const struct PCDyldLinkeditRangeCandidate *)a;
    rb = (const struct PCDyldLinkeditRangeCandidate *)b;
    if (ra->start < rb->start) return -1;
    if (ra->start > rb->start) return 1;
    if (ra->end < rb->end) return -1;
    if (ra->end > rb->end) return 1;
    return 0;
}

static uint32_t PCDyldBuildLinkeditClosure(
    const struct PCDyldLinkeditReference *references,
    uint32_t referenceCount,
    const struct PCDyldSegment *segments,
    uint32_t segmentCount,
    struct PCDyldLinkeditClosureRange *closure,
    struct PCDyldLinkeditRangeCandidate *candidates)
{
    uint32_t candidateCount;
    uint32_t closureCount;
    uint32_t i;
    const char *segmentName;
    uint32_t standalone;

    candidateCount = 0U;
    for (i = 0U; i < referenceCount; i++) {
        const struct PCDyldLinkeditReference *ref = &references[i];
        if (ref->zeroUnused || !ref->cacheValid || ref->byteSpan == 0ULL)
            continue;
        if (candidateCount >= PCDYLD_MAX_LINKEDIT_CLOSURE_RANGES)
            break;
        candidates[candidateCount].start = (uint64_t)ref->cachedOffset;
        candidates[candidateCount].end = (uint64_t)ref->cachedOffset + ref->byteSpan;
        candidateCount++;
    }
    if (candidateCount == 0U)
        return 0U;

    qsort(candidates, candidateCount, sizeof(candidates[0]), PCDyldRangeCandidateCompare);
    memset(closure, 0, sizeof(closure[0]) * PCDYLD_MAX_LINKEDIT_CLOSURE_RANGES);
    closureCount = 0U;
    for (i = 0U; i < candidateCount; i++) {
        struct PCDyldLinkeditClosureRange *current;
        if (closureCount == 0U || candidates[i].start > closure[closureCount - 1U].end) {
            current = &closure[closureCount++];
            current->start = candidates[i].start;
            current->end = candidates[i].end;
            current->consumerCount = 1U;
        }
        else {
            current = &closure[closureCount - 1U];
            if (candidates[i].end > current->end)
                current->end = candidates[i].end;
            current->consumerCount++;
        }
    }

    for (i = 0U; i < closureCount; i++) {
        uint64_t length = closure[i].end - closure[i].start;
        if (closure[i].start <= 0xffffffffULL && length > 0ULL) {
            standalone = 0U;
            segmentName = NULL;
            if (PCDyldRemapSpan((uint32_t)closure[i].start, length,
                                segments, segmentCount,
                                &standalone, &segmentName)) {
                closure[i].resolved = 1;
                closure[i].standaloneStart = standalone;
                if (segmentName != NULL)
                    strncpy(closure[i].segmentName, segmentName,
                            sizeof(closure[i].segmentName) - 1U);
            }
        }
    }
    return closureCount;
}

static int PCDyldWriteLinkeditAnalysisReport(
    const char *path,
    const PCDyldSharedCacheLinkeditAnalysisResult *result,
    const char *cachePath,
    const char *imagePath,
    const struct PCDyldSegment *segments,
    uint32_t segmentCount,
    const struct PCDyldLinkeditReference *references,
    uint32_t referenceCount,
    const struct PCDyldLinkeditClosureRange *closure,
    uint32_t closureCount)
{
    FILE *f;
    uint32_t i;
    f = PCDyldOpenExclusiveOutputStream(path);
    if (f == NULL) return 0;
    fprintf(f, "Pantheon Code Binary Lab PPC Mach-O LINKEDIT semantic analysis\n");
    fprintf(f, "analysis_status=LINKEDIT_ANALYSIS_ONLY_NO_CANDIDATE\n");
    fprintf(f, "candidate_created=NO\n");
    fprintf(f, "source_cache_modified=NO\n");
    fprintf(f, "source_cache=%s\n", cachePath);
    fprintf(f, "image_path=%s\n", imagePath);
    fprintf(f, "cache_magic=%s\n", result->cacheMagic);
    fprintf(f, "cache_endian=%s\n", result->cacheBigEndian ? "big" : "little");
    fprintf(f, "image_address=0x%llx\n", (unsigned long long)result->imageAddress);
    fprintf(f, "image_cache_offset=0x%llx\n", (unsigned long long)result->imageCacheOffset);
    fprintf(f, "cpu_type=%u\n", result->cpuType);
    fprintf(f, "cpu_subtype=%u\n", result->cpuSubtype);
    fprintf(f, "segment_count=%u\n", result->segmentCount);
    fprintf(f, "reference_count=%u\n", result->referenceCount);
    fprintf(f, "resolved_reference_count=%u\n", result->resolvedReferenceCount);
    fprintf(f, "unresolved_reference_count=%u\n", result->unresolvedReferenceCount);
    fprintf(f, "zero_reference_count=%u\n", result->zeroReferenceCount);
    fprintf(f, "closure_range_count=%u\n", result->closureRangeCount);
    fprintf(f, "warning=Standalone packing policy is not invented. standalone_offset is emitted only where the existing PPC image segment mapping deterministically proves it.\n");

    for (i = 0U; i < segmentCount; i++) {
        fprintf(f,
            "segment[%u]=%s source=0x%llx output=0x%llx filesize=0x%x vmaddr=0x%x vmsize=0x%x\n",
            i, segments[i].name,
            (unsigned long long)segments[i].sourceOffset,
            (unsigned long long)segments[i].outputOffset,
            segments[i].fileSize,
            segments[i].vmaddr,
            segments[i].vmsize);
    }

    for (i = 0U; i < referenceCount; i++) {
        const struct PCDyldLinkeditReference *ref = &references[i];
        fprintf(f,
            "reference[%u]=command_index=%u command=%s field=%s cached_offset=0x%x quantity=%u element_size=%u byte_span=%llu cache_valid=%s segment=%s ",
            i, ref->commandIndex, ref->commandName, ref->fieldName,
            ref->cachedOffset, ref->quantity, ref->elementSize,
            (unsigned long long)ref->byteSpan,
            ref->cacheValid ? "YES" : "NO",
            ref->segmentName[0] != '\0' ? ref->segmentName : "NONE");
        if (ref->resolved) {
            fprintf(f, "standalone_offset=0x%x status=RESOLVED_SEGMENT_MAPPING reason=%s\n",
                    ref->standaloneOffset, ref->reason);
        }
        else if (ref->zeroUnused) {
            fprintf(f, "standalone_offset=NONE status=ZERO_UNUSED reason=%s\n",
                    ref->reason);
        }
        else {
            fprintf(f, "standalone_offset=NONE status=UNRESOLVED reason=%s\n",
                    ref->reason);
        }
    }

    for (i = 0U; i < closureCount; i++) {
        uint64_t length = closure[i].end - closure[i].start;
        fprintf(f,
            "closure[%u]=source_start=0x%llx source_end=0x%llx byte_length=%llu consumer_count=%u segment=%s ",
            i,
            (unsigned long long)closure[i].start,
            (unsigned long long)closure[i].end,
            (unsigned long long)length,
            closure[i].consumerCount,
            closure[i].segmentName[0] != '\0' ? closure[i].segmentName : "NONE");
        if (closure[i].resolved) {
            fprintf(f, "standalone_start=0x%x status=RESOLVED_SEGMENT_MAPPING\n",
                    closure[i].standaloneStart);
        }
        else {
            fprintf(f, "standalone_start=NONE status=UNRESOLVED\n");
        }
    }

    return PCDyldFinalizeReport(f,path);
}

static int PCDyldSharedCacheAnalyzeLinkeditBound(
    const char *cachePath,
    const char *imagePath,
    const char *reportPath,
    PCDyldSharedCacheLinkeditAnalysisResult *result,
    dev_t *publishedDeviceOut,
    ino_t *publishedInodeOut)
{
    int publication=0;
    int openClass = PC_DYLD_FAIL_ABSENT;
    int sourceFD;
    unsigned char cacheHeader[32];
    uint64_t cacheSize;
    uint32_t mappingOffset;
    uint32_t mappingCount;
    uint32_t imagesOffset;
    uint32_t imagesCount;
    int bigValid;
    int littleValid;
    int bigEndian;
    struct PCDyldMapping *mappings;
    uint32_t i;
    unsigned char record[PCDYLD_CACHE_IMAGE_SIZE];
    char discoveredPath[PCDYLD_PATH_BUFFER];
    uint64_t imageAddress;
    uint64_t imageCacheOffset;
    int imageFound;
    unsigned char machHeader[PCDYLD_MACH_HEADER_SIZE];
    uint32_t magic;
    uint32_t cpuType;
    uint32_t cpuSubtype;
    uint32_t fileType;
    uint32_t commandCount;
    uint32_t commandBytes;
    unsigned char *commands;
    struct PCDyldSegment segments[PCDYLD_MAX_SEGMENTS];
    uint32_t segmentCount;
    uint32_t commandIndex;
    uint32_t cursor;
    uint64_t currentOutput;
    struct PCDyldLinkeditReference *references;
    struct PCDyldLinkeditRangeCandidate *candidates;
    struct PCDyldLinkeditClosureRange *closure;
    uint32_t referenceCount;
    uint32_t resolvedCount;
    uint32_t unresolvedCount;
    uint32_t zeroCount;
    uint32_t closureCount;
    char reportTemp[PATH_MAX];
    struct stat publishedBefore;
    struct stat publishedAfter;
    int ok;

    if (publishedDeviceOut != NULL) *publishedDeviceOut = (dev_t)0;
    if (publishedInodeOut != NULL) *publishedInodeOut = (ino_t)0;
    if (result == NULL)
        return -1;
    memset(result, 0, sizeof(*result));

    if (cachePath == NULL || imagePath == NULL || reportPath == NULL) {
        PCDyldSetLinkeditError(result, PC_DYLD_FAIL_OUTPUT_IO, "Cache path, image path and report path are required.");
        return -1;
    }
    if (imagePath[0] != '/') {
        PCDyldSetLinkeditError(result, PC_DYLD_FAIL_INPUT, "An exact absolute dyld-cache image install path is required.");
        return -1;
    }
    if (PCDyldPathHasControlChar(cachePath) || PCDyldPathHasControlChar(imagePath)) {
        PCDyldSetLinkeditError(result, PC_DYLD_FAIL_INPUT, "Cache and image paths must not contain control characters (report-line injection).");
        return -1;
    }
    if (!PCDyldOpenBoundRegularFile(cachePath, 32ULL, &sourceFD, &cacheSize, &openClass)) {
        PCDyldSetLinkeditError(result, openClass, "The dyld shared-cache source is not a stable readable regular file within the bounded host file-offset range.");
        return -1;
    }
    if (!PCDyldSeekRead(sourceFD, 0ULL, cacheHeader, sizeof(cacheHeader), cacheSize)) {
        close(sourceFD);
        PCDyldSetLinkeditError(result, PC_DYLD_FAIL_INPUT_IO, "Could not read the dyld shared-cache header.");
        return -1;
    }
    memcpy(result->cacheMagic, cacheHeader, 16U);
    result->cacheMagic[16] = '\0';
    if (strncmp(result->cacheMagic, "dyld_v", 6U) != 0 || strstr(result->cacheMagic, "ppc") == NULL) {
        close(sourceFD);
        PCDyldSetLinkeditError(result, PC_DYLD_FAIL_INPUT, "LINKEDIT analysis accepts only classic PowerPC dyld shared caches.");
        return -1;
    }

    bigValid = PCDyldHeaderCandidateValid(cacheHeader, cacheSize, 1,
        &mappingOffset, &mappingCount, &imagesOffset, &imagesCount);
    littleValid = PCDyldHeaderCandidateValid(cacheHeader, cacheSize, 0,
        NULL, NULL, NULL, NULL);
    if (!bigValid && !littleValid) {
        close(sourceFD);
        PCDyldSetLinkeditError(result, PC_DYLD_FAIL_INPUT, "The dyld shared-cache mapping/image tables are outside bounded file ranges.");
        return -1;
    }
    bigEndian = bigValid ? 1 : 0;
    if (!bigEndian) {
        (void)PCDyldHeaderCandidateValid(cacheHeader, cacheSize, 0,
            &mappingOffset, &mappingCount, &imagesOffset, &imagesCount);
    }
    result->cacheBigEndian = bigEndian;
    result->mappingCount = mappingCount;
    result->imageCount = imagesCount;

    mappings = (struct PCDyldMapping *)calloc(mappingCount, sizeof(struct PCDyldMapping));
    if (mappings == NULL) {
        close(sourceFD);
        PCDyldSetLinkeditError(result, PC_DYLD_FAIL_ALLOCATION, "Insufficient memory for the bounded dyld cache mapping table.");
        return -1;
    }
    for (i = 0U; i < mappingCount; i++) {
        unsigned char mappingBytes[PCDYLD_CACHE_MAPPING_SIZE];
        uint64_t at = (uint64_t)mappingOffset + ((uint64_t)i * PCDYLD_CACHE_MAPPING_SIZE);
        if (!PCDyldSeekRead(sourceFD, at, mappingBytes, sizeof(mappingBytes), cacheSize)) {
            free(mappings); close(sourceFD);
            PCDyldSetLinkeditError(result, PC_DYLD_FAIL_INPUT_IO, "Could not read a bounded dyld cache mapping entry.");
            return -1;
        }
        mappings[i].address = PCDyldReadU64(mappingBytes + 0, bigEndian);
        mappings[i].size = PCDyldReadU64(mappingBytes + 8, bigEndian);
        mappings[i].fileOffset = PCDyldReadU64(mappingBytes + 16, bigEndian);
        mappings[i].maxProt = PCDyldReadU32(mappingBytes + 24, bigEndian);
        mappings[i].initProt = PCDyldReadU32(mappingBytes + 28, bigEndian);
        if (mappings[i].fileOffset > cacheSize || mappings[i].size > cacheSize ||
            mappings[i].fileOffset + mappings[i].size > cacheSize) {
            free(mappings); close(sourceFD);
            PCDyldSetLinkeditError(result, PC_DYLD_FAIL_INPUT, "A dyld cache mapping extends beyond the source file.");
            return -1;
        }
    }

    imageFound = 0;
    imageAddress = 0ULL;
    for (i = 0U; i < imagesCount; i++) {
        uint64_t at = (uint64_t)imagesOffset + ((uint64_t)i * PCDYLD_CACHE_IMAGE_SIZE);
        uint32_t pathOffset;
        if (!PCDyldSeekRead(sourceFD, at, record, sizeof(record), cacheSize)) {
            free(mappings); close(sourceFD);
            PCDyldSetLinkeditError(result, PC_DYLD_FAIL_INPUT_IO, "Could not read a bounded dyld cache image entry.");
            return -1;
        }
        pathOffset = PCDyldReadU32(record + 24, bigEndian);
        if ((uint64_t)pathOffset >= cacheSize)
            continue;
        {
            PCDyldFailureClass pathFailure=PC_DYLD_FAIL_ABSENT;
            if (!PCDyldReadCStringAt(sourceFD, (uint64_t)pathOffset, cacheSize, discoveredPath, sizeof(discoveredPath), &pathFailure)) {
                if (pathFailure==PC_DYLD_FAIL_INPUT_IO) { free(mappings); close(sourceFD); PCDyldSetLinkeditError(result,pathFailure,"Could not read a dyld image path."); return -1; }
                continue;
            }
        }
        if (strcmp(discoveredPath, imagePath) == 0) {
            imageAddress = PCDyldReadU64(record + 0, bigEndian);
            imageFound = 1;
            break;
        }
    }
    if (!imageFound) {
        free(mappings); close(sourceFD);
        PCDyldSetLinkeditError(result, PC_DYLD_FAIL_INPUT, "The exact requested image install path is not present in this dyld shared cache.");
        return -1;
    }
    if (!PCDyldMapVMToFile(mappings, mappingCount, imageAddress, &imageCacheOffset)) {
        free(mappings); close(sourceFD);
        PCDyldSetLinkeditError(result, PC_DYLD_FAIL_INPUT, "The requested image address is not covered by a dyld cache mapping.");
        return -1;
    }
    result->imageAddress = imageAddress;
    result->imageCacheOffset = imageCacheOffset;

    if (!PCDyldSeekRead(sourceFD, imageCacheOffset, machHeader, sizeof(machHeader), cacheSize)) {
        free(mappings); close(sourceFD);
        PCDyldSetLinkeditError(result, PC_DYLD_FAIL_INPUT_IO, "Could not read the requested image Mach-O header from the cache.");
        return -1;
    }
    magic = PCDyldReadU32(machHeader + 0, bigEndian);
    cpuType = PCDyldReadU32(machHeader + 4, bigEndian);
    cpuSubtype = PCDyldReadU32(machHeader + 8, bigEndian);
    fileType = PCDyldReadU32(machHeader + 12, bigEndian);
    commandCount = PCDyldReadU32(machHeader + 16, bigEndian);
    commandBytes = PCDyldReadU32(machHeader + 20, bigEndian);
    result->cpuType = cpuType;
    result->cpuSubtype = cpuSubtype;
    result->fileType = fileType;
    result->commandCount = commandCount;
    result->commandBytes = commandBytes;

    if (magic != PCDYLD_MH_MAGIC) {
        free(mappings); close(sourceFD);
        PCDyldSetLinkeditError(result, PC_DYLD_FAIL_INPUT, "The requested cached image is not a 32-bit Mach-O with the cache's byte order.");
        return -1;
    }
    if (cpuType != PCDYLD_CPU_TYPE_POWERPC) {
        free(mappings); close(sourceFD);
        PCDyldSetLinkeditError(result, PC_DYLD_FAIL_INPUT, "The requested cached image is not 32-bit PowerPC and cannot be analysed by the PPC LINKEDIT path.");
        return -1;
    }
    if (commandCount == 0U || commandCount > PCDYLD_MAX_COMMANDS ||
        commandBytes == 0U || commandBytes > PCDYLD_MAX_COMMAND_BYTES ||
        imageCacheOffset + PCDYLD_MACH_HEADER_SIZE + (uint64_t)commandBytes > cacheSize) {
        free(mappings); close(sourceFD);
        PCDyldSetLinkeditError(result, PC_DYLD_FAIL_INPUT, "The requested Mach-O load-command envelope is outside safety bounds.");
        return -1;
    }

    commands = (unsigned char *)malloc(commandBytes);
    if (commands == NULL) {
        free(mappings); close(sourceFD);
        PCDyldSetLinkeditError(result, PC_DYLD_FAIL_ALLOCATION, "Insufficient memory for bounded Mach-O load commands.");
        return -1;
    }
    if (!PCDyldSeekRead(sourceFD, imageCacheOffset + PCDYLD_MACH_HEADER_SIZE,
                        commands, commandBytes, cacheSize)) {
        free(commands); free(mappings); close(sourceFD);
        PCDyldSetLinkeditError(result, PC_DYLD_FAIL_INPUT_IO, "Could not read the requested Mach-O load commands.");
        return -1;
    }

    memset(segments, 0, sizeof(segments));
    segmentCount = 0U;
    cursor = 0U;
    for (commandIndex = 0U; commandIndex < commandCount; commandIndex++) {
        uint32_t cmd;
        uint32_t cmdsize;
        unsigned char *command;
        if (cursor + 8U > commandBytes) {
            free(commands); free(mappings); close(sourceFD);
            PCDyldSetLinkeditError(result, PC_DYLD_FAIL_INPUT, "Mach-O load commands ended before ncmds was satisfied.");
            return -1;
        }
        command = commands + cursor;
        cmd = PCDyldReadU32(command + 0, bigEndian);
        cmdsize = PCDyldReadU32(command + 4, bigEndian);
        if (cmdsize < 8U || cmdsize > commandBytes - cursor) { /* W1-16-001: subtraction form; cursor+8<=commandBytes holds here, so no uint32 wrap */
            free(commands); free(mappings); close(sourceFD);
            PCDyldSetLinkeditError(result, PC_DYLD_FAIL_INPUT, "A Mach-O load command has an invalid bounded size.");
            return -1;
        }
        if (cmd == PCDYLD_LC_SEGMENT) {
            struct PCDyldSegment *seg;
            uint64_t sourceOffset;
            uint32_t nsects;
            if (cmdsize < PCDYLD_SEGMENT_COMMAND_SIZE || segmentCount >= PCDYLD_MAX_SEGMENTS) {
                free(commands); free(mappings); close(sourceFD);
                PCDyldSetLinkeditError(result, PC_DYLD_FAIL_INPUT, "A 32-bit segment command exceeds structural bounds.");
                return -1;
            }
            nsects = PCDyldReadU32(command + 48, bigEndian);
            if ((uint64_t)PCDYLD_SEGMENT_COMMAND_SIZE + ((uint64_t)nsects * PCDYLD_SECTION_SIZE) > (uint64_t)cmdsize) {
                free(commands); free(mappings); close(sourceFD);
                PCDyldSetLinkeditError(result, PC_DYLD_FAIL_INPUT, "A segment's section table exceeds its Mach-O command.");
                return -1;
            }
            seg = &segments[segmentCount];
            memcpy(seg->name, command + 8, 16U);
            seg->name[16] = '\0';
            seg->vmaddr = PCDyldReadU32(command + 24, bigEndian);
            seg->vmsize = PCDyldReadU32(command + 28, bigEndian);
            seg->originalFileOffset = PCDyldReadU32(command + 32, bigEndian);
            seg->fileSize = PCDyldReadU32(command + 36, bigEndian);
            seg->sectionCount = nsects;
            seg->commandOffset = cursor;
            if (!PCDyldResolveSegmentSource(mappings, mappingCount, seg, imageCacheOffset, cacheSize, &sourceOffset)) {
                free(commands); free(mappings); close(sourceFD);
                PCDyldSetLinkeditError(result, PC_DYLD_FAIL_INPUT, "A cached Mach-O segment has no source in the cache (unmapped vmaddr) or extends beyond the source cache.");
                return -1;
            }
            seg->sourceOffset = sourceOffset;
            segmentCount++;
        }
        cursor += cmdsize;
    }
    if (segmentCount == 0U || strcmp(segments[0].name, "__TEXT") != 0 ||
        segments[0].sourceOffset != imageCacheOffset) {
        free(commands); free(mappings); close(sourceFD);
        PCDyldSetLinkeditError(result, PC_DYLD_FAIL_INPUT, "requires the cached image's first reconstructable segment to be __TEXT at the image header.");
        return -1;
    }

    currentOutput = 0ULL;
    for (i = 0U; i < segmentCount; i++) {
        if (i == 0U)
            segments[i].outputOffset = 0ULL;
        else
            segments[i].outputOffset = PCDyldAlignPage(currentOutput);
        currentOutput = segments[i].outputOffset + (uint64_t)segments[i].fileSize;
        if (currentOutput > PCDYLD_MAX_OUTPUT_BYTES || currentOutput > (uint64_t)LONG_MAX) {
            free(commands); free(mappings); close(sourceFD);
            PCDyldSetLinkeditError(result, PC_DYLD_FAIL_INPUT, "LINKEDIT analysis exceeds the bounded structural output envelope.");
            return -1;
        }
    }
    result->segmentCount = segmentCount;

    references = (struct PCDyldLinkeditReference *)calloc(
        PCDYLD_MAX_LINKEDIT_REFERENCES, sizeof(struct PCDyldLinkeditReference));
    candidates = (struct PCDyldLinkeditRangeCandidate *)calloc(
        PCDYLD_MAX_LINKEDIT_CLOSURE_RANGES, sizeof(struct PCDyldLinkeditRangeCandidate));
    closure = (struct PCDyldLinkeditClosureRange *)calloc(
        PCDYLD_MAX_LINKEDIT_CLOSURE_RANGES, sizeof(struct PCDyldLinkeditClosureRange));
    if (references == NULL || candidates == NULL || closure == NULL) {
        free(references); free(candidates); free(closure);
        free(commands); free(mappings); close(sourceFD);
        PCDyldSetLinkeditError(result, PC_DYLD_FAIL_ALLOCATION, "Insufficient memory for bounded LINKEDIT reference analysis.");
        return -1;
    }

    referenceCount = 0U;
    resolvedCount = 0U;
    unresolvedCount = 0U;
    zeroCount = 0U;
    ok = 1;
    cursor = 0U;
    for (commandIndex = 0U; commandIndex < commandCount && ok; commandIndex++) {
        uint32_t cmd;
        uint32_t cmdsize;
        unsigned char *command = commands + cursor;
        const char *commandName;
        cmd = PCDyldReadU32(command + 0, bigEndian);
        cmdsize = PCDyldReadU32(command + 4, bigEndian);
        commandName = PCDyldCommandName(cmd);

        if (cmd == PCDYLD_LC_SEGMENT && cmdsize >= PCDYLD_SEGMENT_COMMAND_SIZE) {
            uint32_t nsects = PCDyldReadU32(command + 48, bigEndian);
            uint32_t s;
            for (s = 0U; s < nsects && ok; s++) {
                unsigned char *section = command + PCDYLD_SEGMENT_COMMAND_SIZE + (s * PCDYLD_SECTION_SIZE);
                uint32_t reloff = PCDyldReadU32(section + 48, bigEndian);
                uint32_t nreloc = PCDyldReadU32(section + 52, bigEndian);
                char fieldName[48];
                sprintf(fieldName, "section[%u].reloff", s);
                ok = PCDyldAddLinkeditReference(references, &referenceCount,
                    commandIndex, commandName, fieldName,
                    reloff, nreloc, 8U, cacheSize,
                    segments, segmentCount, &resolvedCount, &unresolvedCount, &zeroCount);
            }
        }
        else if (cmd == PCDYLD_LC_SYMTAB && cmdsize >= 24U) {
            ok = PCDyldAddLinkeditReference(references, &referenceCount,
                commandIndex, commandName, "symoff",
                PCDyldReadU32(command + 8, bigEndian),
                PCDyldReadU32(command + 12, bigEndian), 12U,
                cacheSize, segments, segmentCount,
                &resolvedCount, &unresolvedCount, &zeroCount);
            if (ok) ok = PCDyldAddLinkeditReference(references, &referenceCount,
                commandIndex, commandName, "stroff",
                PCDyldReadU32(command + 16, bigEndian),
                PCDyldReadU32(command + 20, bigEndian), 1U,
                cacheSize, segments, segmentCount,
                &resolvedCount, &unresolvedCount, &zeroCount);
        }
        else if (cmd == PCDYLD_LC_DYSYMTAB && cmdsize >= 80U) {
            static const uint32_t offsets[6] = { 32U, 40U, 48U, 56U, 64U, 72U };
            static const uint32_t counts[6] = { 36U, 44U, 52U, 60U, 68U, 76U };
            static const uint32_t sizes[6] = { 8U, 52U, 4U, 4U, 8U, 8U };
            static const char *names[6] = {
                "tocoff", "modtaboff", "extrefsymoff",
                "indirectsymoff", "extreloff", "locreloff"
            };
            uint32_t d;
            for (d = 0U; d < 6U && ok; d++) {
                ok = PCDyldAddLinkeditReference(references, &referenceCount,
                    commandIndex, commandName, names[d],
                    PCDyldReadU32(command + offsets[d], bigEndian),
                    PCDyldReadU32(command + counts[d], bigEndian), sizes[d],
                    cacheSize, segments, segmentCount,
                    &resolvedCount, &unresolvedCount, &zeroCount);
            }
        }
        else if (cmd == PCDYLD_LC_TWOLEVEL_HINTS && cmdsize >= 16U) {
            ok = PCDyldAddLinkeditReference(references, &referenceCount,
                commandIndex, commandName, "offset",
                PCDyldReadU32(command + 8, bigEndian),
                PCDyldReadU32(command + 12, bigEndian), 4U,
                cacheSize, segments, segmentCount,
                &resolvedCount, &unresolvedCount, &zeroCount);
        }
        else if ((cmd == PCDYLD_LC_DYLD_INFO || cmd == PCDYLD_LC_DYLD_INFO_ONLY) && cmdsize >= 48U) {
            static const uint32_t offsets[5] = { 8U, 16U, 24U, 32U, 40U };
            static const uint32_t sizesAt[5] = { 12U, 20U, 28U, 36U, 44U };
            static const char *names[5] = {
                "rebase_off", "bind_off", "weak_bind_off", "lazy_bind_off", "export_off"
            };
            uint32_t d;
            for (d = 0U; d < 5U && ok; d++) {
                ok = PCDyldAddLinkeditReference(references, &referenceCount,
                    commandIndex, commandName, names[d],
                    PCDyldReadU32(command + offsets[d], bigEndian),
                    PCDyldReadU32(command + sizesAt[d], bigEndian), 1U,
                    cacheSize, segments, segmentCount,
                    &resolvedCount, &unresolvedCount, &zeroCount);
            }
        }
        else if ((cmd == PCDYLD_LC_CODE_SIGNATURE ||
                  cmd == PCDYLD_LC_SEGMENT_SPLIT_INFO ||
                  cmd == PCDYLD_LC_FUNCTION_STARTS ||
                  cmd == PCDYLD_LC_DATA_IN_CODE ||
                  cmd == PCDYLD_LC_DYLIB_CODE_SIGN_DRS) && cmdsize >= 16U) {
            ok = PCDyldAddLinkeditReference(references, &referenceCount,
                commandIndex, commandName, "dataoff",
                PCDyldReadU32(command + 8, bigEndian),
                PCDyldReadU32(command + 12, bigEndian), 1U,
                cacheSize, segments, segmentCount,
                &resolvedCount, &unresolvedCount, &zeroCount);
        }
        cursor += cmdsize;
    }
    if (!ok) {
        free(references); free(candidates); free(closure);
        free(commands); free(mappings); close(sourceFD);
        PCDyldSetLinkeditError(result, PC_DYLD_FAIL_INPUT, "LINKEDIT reference count exceeded the bounded analysis envelope.");
        return -1;
    }

    closureCount = PCDyldBuildLinkeditClosure(references, referenceCount,
        segments, segmentCount, closure, candidates);
    result->referenceCount = referenceCount;
    result->resolvedReferenceCount = resolvedCount;
    result->unresolvedReferenceCount = unresolvedCount;
    result->zeroReferenceCount = zeroCount;
    result->closureRangeCount = closureCount;

    if (strlen(reportPath) + 40U >= sizeof(reportTemp)) {
        free(references); free(candidates); free(closure);
        free(commands); free(mappings); close(sourceFD);
        PCDyldSetLinkeditError(result, PC_DYLD_FAIL_OUTPUT_IO, "report path exceeds the bounded path buffer.");
        return -1;
    }
    sprintf(reportTemp, "%s.tmp-%ld", reportPath, (long)getpid());
    unlink(reportTemp);
    if (!PCDyldWriteLinkeditAnalysisReport(reportTemp, result, cachePath, imagePath,
        segments, segmentCount, references, referenceCount, closure, closureCount)) {
        unlink(reportTemp);
        free(references); free(candidates); free(closure);
        free(commands); free(mappings); close(sourceFD);
        PCDyldSetLinkeditError(result, PC_DYLD_FAIL_OUTPUT_IO, "Could not persist the LINKEDIT semantic analysis report.");
        return -1;
    }
    if (lstat(reportTemp, &publishedBefore) != 0 || !S_ISREG(publishedBefore.st_mode)) {
        unlink(reportTemp);
        free(references); free(candidates); free(closure);
        free(commands); free(mappings); close(sourceFD);
        PCDyldSetLinkeditError(result, PC_DYLD_FAIL_OUTPUT_IO, "Could not bind the LINKEDIT semantic analysis report before publication.");
        return -1;
    }
    if ((publication=PCDyldPublishOutput(reportTemp, reportPath))!=1) {
        unlink(reportTemp);
        free(references); free(candidates); free(closure);
        free(commands); free(mappings); close(sourceFD);
        PCDyldSetLinkeditError(result, PC_DYLD_FAIL_OUTPUT_IO, PCDyldPublicationError(publication,"Could not atomically publish the LINKEDIT semantic analysis report."));
        return -1;
    }
    if (lstat(reportPath, &publishedAfter) != 0 ||
        !S_ISREG(publishedAfter.st_mode) ||
        publishedBefore.st_dev != publishedAfter.st_dev ||
        publishedBefore.st_ino != publishedAfter.st_ino) {
        free(references); free(candidates); free(closure);
        free(commands); free(mappings); close(sourceFD);
        PCDyldSetLinkeditError(result, PC_DYLD_FAIL_OUTPUT_IO, "The published LINKEDIT semantic analysis report identity changed before handoff.");
        return -1;
    }
    result->analysisValid = 1; /* W1-16-005: valid only once the report is published and bound */
    if (publishedDeviceOut != NULL) *publishedDeviceOut = publishedAfter.st_dev;
    if (publishedInodeOut != NULL) *publishedInodeOut = publishedAfter.st_ino;

    free(references);
    free(candidates);
    free(closure);
    free(commands);
    free(mappings);
    close(sourceFD);
    return 0;
}

int PCDyldSharedCacheAnalyzeLinkedit(
    const char *cachePath,
    const char *imagePath,
    const char *reportPath,
    PCDyldSharedCacheLinkeditAnalysisResult *result)
{
    return PCDyldSharedCacheAnalyzeLinkeditBound(
        cachePath, imagePath, reportPath, result, NULL, NULL);
}

#define PCDYLD_STANDALONE_PACK_ALIGNMENT 4U
#define PCDYLD_MAX_STANDALONE_PLAN_REFS PCDYLD_MAX_LINKEDIT_REFERENCES
#define PCDYLD_MAX_STANDALONE_PLAN_RANGES PCDYLD_MAX_LINKEDIT_CLOSURE_RANGES
#define PCDYLD_CSMAGIC_EMBEDDED_SIGNATURE 0xfade0cc0U
#define PCDYLD_SPLIT_INFO_V2_FORMAT 0x7fU

struct PCDyldStandalonePlanReference {
    char commandName[32];
    char fieldName[48];
    uint32_t cachedOffset;
    uint64_t byteSpan;
    int cacheValid;
    int resolved;
    int zeroUnused;
    uint32_t structuralOffset;
};

struct PCDyldStandalonePlanRange {
    uint64_t sourceStart;
    uint64_t sourceEnd;
    uint64_t standaloneStart;
};

static void PCDyldSetStandalonePlanError(
    PCDyldSharedCacheStandaloneLinkeditPlanResult *result,
    int failureClass,
    const char *message)
{
    if (result == NULL) return;
    result->failureClass = failureClass;
    if (message == NULL) message = "Unknown dyld standalone LINKEDIT planning error.";
    strncpy(result->errorMessage, message, sizeof(result->errorMessage) - 1U);
    result->errorMessage[sizeof(result->errorMessage) - 1U] = '\0';
}

static uint64_t PCDyldAlignValue(uint64_t value, uint32_t alignment)
{
    uint64_t mask;
    if (alignment <= 1U) return value;
    mask = (uint64_t)alignment - 1ULL;
    return (value + mask) & ~mask;
}

static int PCDyldStandaloneRangeCompare(const void *a, const void *b)
{
    const struct PCDyldStandalonePlanRange *ra;
    const struct PCDyldStandalonePlanRange *rb;
    ra = (const struct PCDyldStandalonePlanRange *)a;
    rb = (const struct PCDyldStandalonePlanRange *)b;
    if (ra->sourceStart < rb->sourceStart) return -1;
    if (ra->sourceStart > rb->sourceStart) return 1;
    if (ra->sourceEnd < rb->sourceEnd) return -1;
    if (ra->sourceEnd > rb->sourceEnd) return 1;
    return 0;
}

static int PCDyldParseR84ReferenceLine(
    const char *line,
    struct PCDyldStandalonePlanReference *ref)
{
    unsigned int indexValue;
    unsigned int commandIndex;
    unsigned int cachedOffset;
    unsigned int quantity;
    unsigned int elementSize;
    unsigned long long byteSpan;
    char cacheValid[8];
    char segmentName[24];
    char *offsetText;
    unsigned int structuralOffset;
    int count;

    memset(ref, 0, sizeof(*ref));
    count = sscanf(line,
        "reference[%u]=command_index=%u command=%31s field=%47s cached_offset=0x%x quantity=%u element_size=%u byte_span=%llu cache_valid=%7s segment=%23s",
        &indexValue, &commandIndex, ref->commandName, ref->fieldName,
        &cachedOffset, &quantity, &elementSize, &byteSpan,
        cacheValid, segmentName);
    if (count != 10)
        return 0;
    (void)indexValue;
    (void)commandIndex;
    (void)quantity;
    (void)elementSize;
    ref->cachedOffset = (uint32_t)cachedOffset;
    ref->byteSpan = (uint64_t)byteSpan;
    ref->cacheValid = (strcmp(cacheValid, "YES") == 0);
    ref->resolved = (strstr(line, "status=RESOLVED_SEGMENT_MAPPING") != NULL);
    ref->zeroUnused = (strstr(line, "status=ZERO_UNUSED") != NULL);
    if (ref->resolved) {
        offsetText = strstr((char *)line, "standalone_offset=0x");
        if (offsetText != NULL && sscanf(offsetText, "standalone_offset=0x%x", &structuralOffset) == 1)
            ref->structuralOffset = (uint32_t)structuralOffset;
    }
    return 1;
}

static int PCDyldReadULEB128Bounded(const unsigned char *bytes,
                                    uint64_t length,
                                    uint64_t *cursor,
                                    uint64_t *value)
{
    uint64_t result;
    unsigned int shift;
    unsigned char byte;
    result = 0ULL;
    shift = 0U;
    while (*cursor < length && shift <= 63U) {
        byte = bytes[*cursor];
        (*cursor)++;
        result |= ((uint64_t)(byte & 0x7fU)) << shift;
        if ((byte & 0x80U) == 0U) {
            *value = result;
            return 1;
        }
        shift += 7U;
    }
    return 0;
}

static int PCDyldValidateSplitInfoV2(const unsigned char *bytes,
                                     uint64_t length)
{
    uint64_t cursor;
    uint64_t pairCount;
    uint64_t pairIndex;
    uint64_t toCount;
    uint64_t toIndex;
    uint64_t fromGroupCount;
    uint64_t fromGroupIndex;
    uint64_t fromCount;
    uint64_t fromIndex;
    uint64_t ignored;

    if (length < 2ULL || bytes[0] != PCDYLD_SPLIT_INFO_V2_FORMAT)
        return 0;
    cursor = 1ULL;
    if (!PCDyldReadULEB128Bounded(bytes, length, &cursor, &pairCount))
        return 0;
    if (pairCount > length)
        return 0;
    for (pairIndex = 0ULL; pairIndex < pairCount; pairIndex++) {
        if (!PCDyldReadULEB128Bounded(bytes, length, &cursor, &ignored)) return 0;
        if (!PCDyldReadULEB128Bounded(bytes, length, &cursor, &ignored)) return 0;
        if (!PCDyldReadULEB128Bounded(bytes, length, &cursor, &toCount)) return 0;
        if (toCount > length) return 0;
        for (toIndex = 0ULL; toIndex < toCount; toIndex++) {
            if (!PCDyldReadULEB128Bounded(bytes, length, &cursor, &ignored)) return 0;
            if (!PCDyldReadULEB128Bounded(bytes, length, &cursor, &fromGroupCount)) return 0;
            if (fromGroupCount > length) return 0;
            for (fromGroupIndex = 0ULL; fromGroupIndex < fromGroupCount; fromGroupIndex++) {
                if (!PCDyldReadULEB128Bounded(bytes, length, &cursor, &ignored)) return 0;
                if (!PCDyldReadULEB128Bounded(bytes, length, &cursor, &fromCount)) return 0;
                if (fromCount > length) return 0;
                for (fromIndex = 0ULL; fromIndex < fromCount; fromIndex++) {
                    if (!PCDyldReadULEB128Bounded(bytes, length, &cursor, &ignored)) return 0;
                }
            }
        }
    }
    while (cursor < length) {
        if (bytes[cursor++] != 0U)
            return 0;
    }
    return 1;
}

static int PCDyldInspectSplitInfoPayload(int fd,
                                         uint64_t cacheSize,
                                         uint32_t offset,
                                         uint64_t span,
                                         char *presence,
                                         size_t presenceSize,
                                         char *format,
                                         size_t formatSize)
{
    unsigned char *bytes;
    if (offset == 0U || (uint64_t)offset > cacheSize || span == 0ULL || span > cacheSize - (uint64_t)offset) {
        strncpy(presence, "INVALID_OR_UNBOUNDED", presenceSize - 1U);
        presence[presenceSize - 1U] = '\0';
        strncpy(format, "UNKNOWN", formatSize - 1U);
        format[formatSize - 1U] = '\0';
        return 1;
    }
    if (span > (16ULL * 1024ULL * 1024ULL)) {
        strncpy(presence, "BOUNDED_TOO_LARGE_TO_PARSE", presenceSize - 1U);
        presence[presenceSize - 1U] = '\0';
        strncpy(format, "UNKNOWN", formatSize - 1U);
        format[formatSize - 1U] = '\0';
        return 1;
    }
    bytes = (unsigned char *)malloc((size_t)span);
    if (bytes == NULL) return 0;
    if (!PCDyldSeekRead(fd, (uint64_t)offset, bytes, (size_t)span, cacheSize)) {
        free(bytes);
        return 0;
    }
    strncpy(presence, "PRESENT_BOUNDED", presenceSize - 1U);
    presence[presenceSize - 1U] = '\0';
    if (bytes[0] == PCDYLD_SPLIT_INFO_V2_FORMAT) {
        if (PCDyldValidateSplitInfoV2(bytes, span))
            strncpy(format, "SPLIT_INFO_V2", formatSize - 1U);
        else
            strncpy(format, "SPLIT_INFO_V2_UNPARSED", formatSize - 1U);
    }
    else {
        strncpy(format, "SPLIT_INFO_V1_OR_LEGACY", formatSize - 1U);
    }
    format[formatSize - 1U] = '\0';
    free(bytes);
    return 1;
}

static int PCDyldInspectCodeSignaturePayload(int fd,
                                             uint64_t cacheSize,
                                             uint32_t offset,
                                             uint64_t span,
                                             char *presence,
                                             size_t presenceSize,
                                             char *format,
                                             size_t formatSize,
                                             uint32_t *declaredLength,
                                             uint32_t *blobCount)
{
    unsigned char header[12];
    uint32_t magic;
    uint32_t length;
    uint32_t count;
    uint32_t i;
    unsigned char indexBytes[8];
    unsigned char blobHeader[8];
    uint32_t blobOffset;
    uint32_t childLength;

    *declaredLength = 0U;
    *blobCount = 0U;
    if (offset == 0U || (uint64_t)offset > cacheSize || span < 12ULL || span > cacheSize - (uint64_t)offset) {
        strncpy(presence, "INVALID_OR_UNBOUNDED", presenceSize - 1U);
        presence[presenceSize - 1U] = '\0';
        strncpy(format, "UNKNOWN", formatSize - 1U);
        format[formatSize - 1U] = '\0';
        return 1;
    }
    if (!PCDyldSeekRead(fd, (uint64_t)offset, header, sizeof(header), cacheSize))
        return 0;
    magic = PCDyldReadU32(header + 0, 1);
    length = PCDyldReadU32(header + 4, 1);
    count = PCDyldReadU32(header + 8, 1);
    *declaredLength = length;
    *blobCount = count;
    if (magic != PCDYLD_CSMAGIC_EMBEDDED_SIGNATURE || length < 12U ||
        (uint64_t)length > span || count > (length - 12U) / 8U) {
        strncpy(presence, "PRESENT_UNRECOGNIZED", presenceSize - 1U);
        presence[presenceSize - 1U] = '\0';
        strncpy(format, "NOT_EMBEDDED_SIGNATURE_SUPERBLOB", formatSize - 1U);
        format[formatSize - 1U] = '\0';
        return 1;
    }
    for (i = 0U; i < count; i++) {
        uint64_t indexAt = (uint64_t)offset + 12ULL + ((uint64_t)i * 8ULL);
        if (!PCDyldSeekRead(fd, indexAt, indexBytes, sizeof(indexBytes), cacheSize))
            return 0;
        blobOffset = PCDyldReadU32(indexBytes + 4, 1);
        if (blobOffset > length || length - blobOffset < 8U) {
            strncpy(presence, "PRESENT_UNRECOGNIZED", presenceSize - 1U);
            presence[presenceSize - 1U] = '\0';
            strncpy(format, "MALFORMED_EMBEDDED_SIGNATURE_SUPERBLOB", formatSize - 1U);
            format[formatSize - 1U] = '\0';
            return 1;
        }
        if (!PCDyldSeekRead(fd, (uint64_t)offset + (uint64_t)blobOffset,
                            blobHeader, sizeof(blobHeader), cacheSize))
            return 0;
        childLength = PCDyldReadU32(blobHeader + 4, 1);
        if (childLength < 8U || childLength > length - blobOffset) {
            strncpy(presence, "PRESENT_UNRECOGNIZED", presenceSize - 1U);
            presence[presenceSize - 1U] = '\0';
            strncpy(format, "MALFORMED_EMBEDDED_SIGNATURE_SUPERBLOB", formatSize - 1U);
            format[formatSize - 1U] = '\0';
            return 1;
        }
    }
    strncpy(presence, "PRESENT_VALID", presenceSize - 1U);
    presence[presenceSize - 1U] = '\0';
    strncpy(format, "CSMAGIC_EMBEDDED_SIGNATURE", formatSize - 1U);
    format[formatSize - 1U] = '\0';
    return 1;
}

static int PCDyldFindPackedOffset(const struct PCDyldStandalonePlanRange *ranges,
                                  uint32_t rangeCount,
                                  uint32_t sourceOffset,
                                  uint64_t byteSpan,
                                  uint64_t *packedOffset)
{
    uint32_t i;
    uint64_t source = (uint64_t)sourceOffset;
    for (i = 0U; i < rangeCount; i++) {
        if (source >= ranges[i].sourceStart && source < ranges[i].sourceEnd &&
            byteSpan <= ranges[i].sourceEnd - source) {
            *packedOffset = ranges[i].standaloneStart + (source - ranges[i].sourceStart);
            return 1;
        }
    }
    return 0;
}

/* W3G5-14: as the LINKEDIT analysis, the plan publishes the identity of the report it wrote, so the materialiser re-reads exactly that
 * inode (PCDyldOpenBoundRegularFileMatching) instead of whatever file has the stage name by then. */
static int PCDyldSharedCachePlanStandaloneLinkeditBound(
    const char *cachePath,
    const char *imagePath,
    const char *reportPath,
    PCDyldSharedCacheStandaloneLinkeditPlanResult *result,
    dev_t *publishedDeviceOut,
    ino_t *publishedInodeOut)
{
    int publication=0;
    int openClass = PC_DYLD_FAIL_ABSENT;
    struct stat publishedBefore, publishedAfter;
    char inventoryPath[PATH_MAX];
    char reportTemp[PATH_MAX];
    PCDyldSharedCacheLinkeditAnalysisResult inventoryResult;
    FILE *inventory;
    FILE *report;
    char line[2048];
    struct PCDyldStandalonePlanReference *refs;
    struct PCDyldStandalonePlanRange *candidates;
    struct PCDyldStandalonePlanRange *packed;
    uint32_t refCount;
    uint32_t candidateCount;
    uint32_t packedCount;
    uint32_t i;
    uint64_t linkeditBase;
    uint64_t cursor;
    uint64_t cacheSize;
    uint64_t inventorySize;
    dev_t inventoryDevice;
    ino_t inventoryInode;
    int sourceFD;
    int inventoryFD;
    int haveLinkedit;
    int packingComplete;
    uint32_t splitRefIndex;
    uint32_t codeSigRefIndex;
    int haveSplit;
    int haveCodeSig;
    char splitPresence[40];
    char splitFormat[48];
    char codePresence[40];
    char codeFormat[64];
    uint32_t codeLength;
    uint32_t codeBlobCount;
    int ok;

    if (result == NULL) return -1;
    memset(result, 0, sizeof(*result));
    result->packingAlignment = PCDYLD_STANDALONE_PACK_ALIGNMENT;
    if (cachePath == NULL || imagePath == NULL || reportPath == NULL) {
        PCDyldSetStandalonePlanError(result, PC_DYLD_FAIL_OUTPUT_IO, "Cache path, image path and report path are required.");
        return -1;
    }
    if (strlen(reportPath) + 48U >= sizeof(inventoryPath) ||
        strlen(reportPath) + 40U >= sizeof(reportTemp)) {
        PCDyldSetStandalonePlanError(result, PC_DYLD_FAIL_OUTPUT_IO, "report path exceeds the bounded path buffer.");
        return -1;
    }
    sprintf(inventoryPath, "%s.r84-inventory.tmp", reportPath);
    unlink(inventoryPath);
    memset(&inventoryResult, 0, sizeof(inventoryResult));
    inventoryDevice = (dev_t)0;
    inventoryInode = (ino_t)0;
    if (PCDyldSharedCacheAnalyzeLinkeditBound(
            cachePath, imagePath, inventoryPath, &inventoryResult,
            &inventoryDevice, &inventoryInode) != 0) {
        PCDyldSetStandalonePlanError(result, inventoryResult.failureClass, inventoryResult.errorMessage);
        unlink(inventoryPath);
        return -1;
    }
    result->cacheBigEndian = inventoryResult.cacheBigEndian;
    result->sourceReferenceCount = inventoryResult.referenceCount;

    if (!PCDyldOpenBoundRegularFile(cachePath, 1ULL, &sourceFD, &cacheSize, &openClass)) {
        PCDyldSetStandalonePlanError(result, openClass, "The source cache  is not a stable readable regular file during standalone planning.");
        unlink(inventoryPath);
        return -1;
    }

    refs = (struct PCDyldStandalonePlanReference *)calloc(
        PCDYLD_MAX_STANDALONE_PLAN_REFS, sizeof(struct PCDyldStandalonePlanReference));
    candidates = (struct PCDyldStandalonePlanRange *)calloc(
        PCDYLD_MAX_STANDALONE_PLAN_RANGES, sizeof(struct PCDyldStandalonePlanRange));
    packed = (struct PCDyldStandalonePlanRange *)calloc(
        PCDYLD_MAX_STANDALONE_PLAN_RANGES, sizeof(struct PCDyldStandalonePlanRange));
    if (refs == NULL || candidates == NULL || packed == NULL) {
        free(refs); free(candidates); free(packed); close(sourceFD); unlink(inventoryPath);
        PCDyldSetStandalonePlanError(result, PC_DYLD_FAIL_ALLOCATION, "Insufficient memory for bounded standalone LINKEDIT planning.");
        return -1;
    }

    inventoryFD = -1;
    inventorySize = 0ULL;
    if (!PCDyldOpenBoundRegularFileMatching(inventoryPath, 1ULL,
            inventoryDevice, inventoryInode, &inventoryFD, &inventorySize)) {
        free(refs); free(candidates); free(packed); close(sourceFD); unlink(inventoryPath);
        PCDyldSetStandalonePlanError(result, PC_DYLD_FAIL_OUTPUT_IO, "Could not bind the LINKEDIT inventory report to one regular file.");
        return -1;
    }
    (void)inventorySize;
    inventory = fdopen(inventoryFD, "r");
    if (inventory == NULL) {
        close(inventoryFD);
        free(refs); free(candidates); free(packed); close(sourceFD); unlink(inventoryPath);
        PCDyldSetStandalonePlanError(result, PC_DYLD_FAIL_OUTPUT_IO, "Could not stream the bound LINKEDIT inventory report.");
        return -1;
    }
    refCount = 0U;
    linkeditBase = 0ULL;
    haveLinkedit = 0;
    haveSplit = 0;
    haveCodeSig = 0;
    splitRefIndex = 0U;
    codeSigRefIndex = 0U;
    while (fgets(line, sizeof(line), inventory) != NULL) {
        if (strncmp(line, "segment[", 8U) == 0) {
            unsigned int segmentIndex;
            char segmentName[24];
            unsigned long long sourceValue;
            unsigned long long outputValue;
            unsigned int fileSizeValue;
            if (sscanf(line, "segment[%u]=%23s source=0x%llx output=0x%llx filesize=0x%x",
                       &segmentIndex, segmentName, &sourceValue, &outputValue, &fileSizeValue) == 5) {
                (void)segmentIndex; (void)sourceValue; (void)fileSizeValue;
                if (strcmp(segmentName, "__LINKEDIT") == 0) {
                    linkeditBase = (uint64_t)outputValue;
                    haveLinkedit = 1;
                }
            }
        }
        else if (strncmp(line, "reference[", 10U) == 0) {
            if (refCount >= PCDYLD_MAX_STANDALONE_PLAN_REFS ||
                !PCDyldParseR84ReferenceLine(line, &refs[refCount])) {
                fclose(inventory); free(refs); free(candidates); free(packed);
                close(sourceFD); unlink(inventoryPath);
                PCDyldSetStandalonePlanError(result, PC_DYLD_FAIL_OUTPUT_IO, "Could not parse the bounded LINKEDIT reference inventory.");
                return -1;
            }
            if (strcmp(refs[refCount].commandName, "LC_SEGMENT_SPLIT_INFO") == 0 &&
                strcmp(refs[refCount].fieldName, "dataoff") == 0 && !refs[refCount].zeroUnused) {
                haveSplit = 1;
                splitRefIndex = refCount;
            }
            if (strcmp(refs[refCount].commandName, "LC_CODE_SIGNATURE") == 0 &&
                strcmp(refs[refCount].fieldName, "dataoff") == 0 && !refs[refCount].zeroUnused) {
                haveCodeSig = 1;
                codeSigRefIndex = refCount;
            }
            refCount++;
        }
    }
    {
        int clean = !ferror(inventory) && feof(inventory);
        int closed = fclose(inventory);
        unlink(inventoryPath);
        if (!clean || closed != 0 || refCount != inventoryResult.referenceCount) {
            free(refs); free(candidates); free(packed); close(sourceFD);
            PCDyldSetStandalonePlanError(result, PC_DYLD_FAIL_OUTPUT_IO, "LINKEDIT inventory was incomplete or unreadable.");
            return -1;
        }
    }
    if (!haveLinkedit) {
        free(refs); free(candidates); free(packed); close(sourceFD);
        PCDyldSetStandalonePlanError(result, PC_DYLD_FAIL_INPUT, "inventory did not identify a standalone __LINKEDIT output base.");
        return -1;
    }

    candidateCount = 0U;
    packingComplete = 1;
    for (i = 0U; i < refCount; i++) {
        struct PCDyldStandalonePlanReference *ref = &refs[i];
        if (ref->zeroUnused || ref->byteSpan == 0ULL)
            continue;
        if (strcmp(ref->commandName, "LC_SEGMENT_SPLIT_INFO") == 0 ||
            strcmp(ref->commandName, "LC_CODE_SIGNATURE") == 0)
            continue;
        if (!ref->resolved || !ref->cacheValid) {
            result->unresolvedOtherCount++;
            packingComplete = 0;
            continue;
        }
        if (candidateCount >= PCDYLD_MAX_STANDALONE_PLAN_RANGES) {
            free(refs); free(candidates); free(packed); close(sourceFD);
            PCDyldSetStandalonePlanError(result, PC_DYLD_FAIL_INPUT, "Preserved LINKEDIT range count exceeded the bounded envelope.");
            return -1;
        }
        candidates[candidateCount].sourceStart = (uint64_t)ref->cachedOffset;
        candidates[candidateCount].sourceEnd = (uint64_t)ref->cachedOffset + ref->byteSpan;
        candidateCount++;
    }
    qsort(candidates, candidateCount, sizeof(candidates[0]), PCDyldStandaloneRangeCompare);
    packedCount = 0U;
    for (i = 0U; i < candidateCount; i++) {
        if (packedCount == 0U || candidates[i].sourceStart > packed[packedCount - 1U].sourceEnd) {
            packed[packedCount] = candidates[i];
            packedCount++;
        }
        else if (candidates[i].sourceEnd > packed[packedCount - 1U].sourceEnd) {
            packed[packedCount - 1U].sourceEnd = candidates[i].sourceEnd;
        }
    }
    cursor = PCDyldAlignValue(linkeditBase, PCDYLD_STANDALONE_PACK_ALIGNMENT);
    for (i = 0U; i < packedCount; i++) {
        cursor = PCDyldAlignValue(cursor, PCDYLD_STANDALONE_PACK_ALIGNMENT);
        packed[i].standaloneStart = cursor;
        cursor += packed[i].sourceEnd - packed[i].sourceStart;
    }
    result->preservedRangeCount = packedCount;
    result->linkeditOutputBase = linkeditBase;
    result->packedDataEnd = cursor;

    strcpy(splitPresence, "NOT_PRESENT");
    strcpy(splitFormat, "NONE");
    if (haveSplit) {
        result->omittedRangeCount = 1U;
        result->deferredRewriteCount++;
        if (!PCDyldInspectSplitInfoPayload(sourceFD, cacheSize,
                refs[splitRefIndex].cachedOffset, refs[splitRefIndex].byteSpan,
                splitPresence, sizeof(splitPresence), splitFormat, sizeof(splitFormat))) {
            free(refs); free(candidates); free(packed); close(sourceFD);
            PCDyldSetStandalonePlanError(result, PC_DYLD_FAIL_INPUT_IO, "Could not inspect the bounded split-segment-info payload.");
            return -1;
        }
    }

    strcpy(codePresence, "NOT_PRESENT");
    strcpy(codeFormat, "NONE");
    codeLength = 0U;
    codeBlobCount = 0U;
    if (haveCodeSig) {
        result->regeneratedRangeCount = 1U;
        result->deferredRewriteCount++;
        if (!PCDyldInspectCodeSignaturePayload(sourceFD, cacheSize,
                refs[codeSigRefIndex].cachedOffset, refs[codeSigRefIndex].byteSpan,
                codePresence, sizeof(codePresence), codeFormat, sizeof(codeFormat),
                &codeLength, &codeBlobCount)) {
            free(refs); free(candidates); free(packed); close(sourceFD);
            PCDyldSetStandalonePlanError(result, PC_DYLD_FAIL_INPUT_IO, "Could not inspect the bounded code-signature payload.");
            return -1;
        }
    }
    close(sourceFD);

    sprintf(reportTemp, "%s.tmp-%ld", reportPath, (long)getpid());
    unlink(reportTemp);
    report = PCDyldOpenExclusiveOutputStream(reportTemp);
    if (report == NULL) {
        free(refs); free(candidates); free(packed);
        PCDyldSetStandalonePlanError(result, PC_DYLD_FAIL_OUTPUT_IO, "Could not create the standalone LINKEDIT planning report.");
        return -1;
    }
    fprintf(report, "Pantheon Code Binary Lab PPC standalone LINKEDIT planning analysis\n");
    fprintf(report, "plan_status=LINKEDIT_STANDALONE_PLAN_ONLY_NO_CANDIDATE\n");
    fprintf(report, "candidate_created=NO\n");
    fprintf(report, "source_cache_modified=NO\n");
    fprintf(report, "source_cache=%s\n", cachePath);
    fprintf(report, "image_path=%s\n", imagePath);
    fprintf(report, "packing_alignment=%u\n", PCDYLD_STANDALONE_PACK_ALIGNMENT);
    fprintf(report, "linkedit_output_base=0x%llx\n", (unsigned long long)linkeditBase);
    fprintf(report, "preserved_range_count=%u\n", packedCount);
    fprintf(report, "omitted_range_count=%u\n", result->omittedRangeCount);
    fprintf(report, "regenerated_range_count=%u\n", result->regeneratedRangeCount);
    fprintf(report, "unresolved_other_count=%u\n", result->unresolvedOtherCount);
    fprintf(report, "packing_complete=%s\n", packingComplete ? "YES" : "NO");
    fprintf(report, "warning=No candidate bytes were created or modified; load-command edits and signing remain separate authorised steps.\n");

    if (haveSplit) {
        fprintf(report,
            "payload=command=LC_SEGMENT_SPLIT_INFO field=dataoff cached_offset=0x%x byte_span=%llu payload_presence=%s payload_format=%s payload_action=OMIT payload_identity=UNPROVEN_UNOWNED_CACHE_BYTES reason=SPLIT_SEGMENT_INFO_IS_SHARED_CACHE_CONSTRUCTION_METADATA_NOT_RUNTIME_STANDALONE_LINKEDIT\n",
            refs[splitRefIndex].cachedOffset,
            (unsigned long long)refs[splitRefIndex].byteSpan,
            splitPresence, splitFormat);
    }
    if (haveCodeSig) {
        fprintf(report,
            "payload=command=LC_CODE_SIGNATURE field=dataoff cached_offset=0x%x byte_span=%llu payload_presence=%s payload_format=%s payload_action=REGENERATE_AFTER_FINAL_PACKING declared_length=%u blob_count=%u payload_identity=UNPROVEN_UNOWNED_CACHE_BYTES reason=SIGNATURE_BINDS_A_SPECIFIC_FILE_REPRESENTATION_AND_CANNOT_SURVIVE_REPACKING\n",
            refs[codeSigRefIndex].cachedOffset,
            (unsigned long long)refs[codeSigRefIndex].byteSpan,
            codePresence, codeFormat, codeLength, codeBlobCount);
    }

    for (i = 0U; i < packedCount; i++) {
        fprintf(report,
            "packed_range[%u]=source_start=0x%llx source_end=0x%llx byte_length=%llu standalone_start=0x%llx action=COPY_PRESERVED_BYTES\n",
            i,
            (unsigned long long)packed[i].sourceStart,
            (unsigned long long)packed[i].sourceEnd,
            (unsigned long long)(packed[i].sourceEnd - packed[i].sourceStart),
            (unsigned long long)packed[i].standaloneStart);
    }

    result->rewriteCount = 0U;
    for (i = 0U; i < refCount; i++) {
        uint64_t proposed;
        struct PCDyldStandalonePlanReference *ref = &refs[i];
        if (ref->zeroUnused || ref->byteSpan == 0ULL)
            continue;
        result->rewriteCount++;
        if (strcmp(ref->commandName, "LC_SEGMENT_SPLIT_INFO") == 0) {
            fprintf(report,
                "rewrite=command=%s field=%s cached_offset=0x%x proposed_offset=NONE action=OMIT_PAYLOAD_CANDIDATE_COMMAND_EDIT_DEFERRED\n",
                ref->commandName, ref->fieldName, ref->cachedOffset);
        }
        else if (strcmp(ref->commandName, "LC_CODE_SIGNATURE") == 0) {
            fprintf(report,
                "rewrite=command=%s field=%s cached_offset=0x%x proposed_offset=DEFERRED action=REGENERATE_AFTER_FINAL_PACKING\n",
                ref->commandName, ref->fieldName, ref->cachedOffset);
        }
        else if (PCDyldFindPackedOffset(packed, packedCount,
                                        ref->cachedOffset, ref->byteSpan, &proposed)) {
            fprintf(report,
                "rewrite=command=%s field=%s cached_offset=0x%x proposed_offset=0x%llx action=PACK_PRESERVED_RANGE structural_offset=0x%x\n",
                ref->commandName, ref->fieldName, ref->cachedOffset,
                (unsigned long long)proposed, ref->structuralOffset);
        }
        else {
            fprintf(report,
                "rewrite=command=%s field=%s cached_offset=0x%x proposed_offset=UNRESOLVED action=ADDITIONAL_ANALYSIS_REQUIRED\n",
                ref->commandName, ref->fieldName, ref->cachedOffset);
        }
    }
    ok = !ferror(report);
    if (fflush(report) != 0) ok = 0;
    if (fstat(fileno(report), &publishedBefore) != 0) ok = 0;
    if (ok && !PCDyldSyncOutput(fileno(report),reportTemp)) ok = 0;
    if (fclose(report) != 0) ok = 0;
    if (!ok || (publication=PCDyldPublishOutput(reportTemp, reportPath))!=1) {
        unlink(reportTemp);
        free(refs); free(candidates); free(packed);
        PCDyldSetStandalonePlanError(result, PC_DYLD_FAIL_OUTPUT_IO, PCDyldPublicationError(publication,"Could not atomically publish the standalone LINKEDIT planning report."));
        return -1;
    }
    if (lstat(reportPath, &publishedAfter) != 0 || !S_ISREG(publishedAfter.st_mode) ||
        publishedBefore.st_dev != publishedAfter.st_dev || publishedBefore.st_ino != publishedAfter.st_ino) {
        free(refs); free(candidates); free(packed);
        PCDyldSetStandalonePlanError(result, PC_DYLD_FAIL_OUTPUT_IO, "The published standalone LINKEDIT planning report identity changed before handoff.");
        return -1;
    }

    result->planValid = 1;
    result->packingComplete = packingComplete;
    if (publishedDeviceOut != NULL) *publishedDeviceOut = publishedAfter.st_dev;
    if (publishedInodeOut != NULL) *publishedInodeOut = publishedAfter.st_ino;
    free(refs);
    free(candidates);
    free(packed);
    return 0;
}

int PCDyldSharedCachePlanStandaloneLinkedit(
    const char *cachePath,
    const char *imagePath,
    const char *reportPath,
    PCDyldSharedCacheStandaloneLinkeditPlanResult *result)
{
    return PCDyldSharedCachePlanStandaloneLinkeditBound(cachePath, imagePath, reportPath, result, NULL, NULL);
}

/* evidence-only PPC de-sharing analyzers. */
#define PCDYLD_R85_MAX_SECTIONS 1024U
#define PCDYLD_R85_MAX_SYMBOLS 200000U
#define PCDYLD_R85_MAX_INDIRECT 1000000U
#define PCDYLD_R85_MAX_RELOCS 1000000U
#define PCDYLD_R85_MAX_STREAM_BYTES (16U * 1024U * 1024U)
#define PCDYLD_R85_MAX_FIXUP_ACTIONS 1000000U
#define PCDYLD_R85_NAME_BUFFER 512U
#define PCDYLD_R85_INDIRECT_LOCAL 0x80000000U
#define PCDYLD_R85_INDIRECT_ABS 0x40000000U

struct PCDyldR85Section {
    char name[17];
    char segmentName[17];
    uint32_t address;
    uint32_t size;
    uint32_t fileOffset;
    uint32_t relocationOffset;
    uint32_t relocationCount;
    uint32_t flags;
    uint32_t reserved1;
    uint32_t reserved2;
    uint64_t sourceOffset;
    int sourceValid;
};

struct PCDyldR85Context {
    int fd;
    uint64_t cacheSize;
    int bigEndian;
    uint32_t mappingOffset;
    uint32_t mappingCount;
    uint32_t imagesOffset;
    uint32_t imageCount;
    struct PCDyldMapping *mappings;
    uint64_t imageAddress;
    uint64_t imageCacheOffset;
    uint32_t cpuType;
    uint32_t cpuSubtype;
    uint32_t fileType;
    uint32_t commandCount;
    uint32_t commandBytes;
    unsigned char *commands;
    struct PCDyldSegment segments[PCDYLD_MAX_SEGMENTS];
    uint32_t segmentCount;
    struct PCDyldR85Section sections[PCDYLD_R85_MAX_SECTIONS];
    uint32_t sectionCount;
    int haveSymtab;
    uint32_t symoff;
    uint32_t nsyms;
    uint32_t stroff;
    uint32_t strsize;
    int haveDysymtab;
    uint32_t ilocalsym;
    uint32_t nlocalsym;
    uint32_t iextdefsym;
    uint32_t nextdefsym;
    uint32_t iundefsym;
    uint32_t nundefsym;
    uint32_t indirectsymoff;
    uint32_t nindirectsyms;
    uint32_t extreloff;
    uint32_t nextrel;
    uint32_t locreloff;
    uint32_t nlocrel;
    int haveDyldInfo;
    uint32_t rebaseOff;
    uint32_t rebaseSize;
    uint32_t bindOff;
    uint32_t bindSize;
    uint32_t weakBindOff;
    uint32_t weakBindSize;
    uint32_t lazyBindOff;
    uint32_t lazyBindSize;
    uint32_t exportOff;
    uint32_t exportSize;
};

static uint16_t PCDyldR85ReadU16(const unsigned char *p, int bigEndian)
{
    if (bigEndian)
        return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
    return (uint16_t)(((uint16_t)p[1] << 8) | (uint16_t)p[0]);
}

/* G5C16 O-13: every R85 message carries its failure class into *classOut (the caller's result->failureClass, or the
 * open-context out-parameter that the caller then propagates unchanged). */
static void PCDyldR85SetMessage(char *buffer, size_t size, int *classOut, int failureClass, const char *message)
{
    if (classOut != NULL) *classOut = failureClass;
    if (buffer == NULL || size == 0U) return;
    if (message == NULL) message = "Unknown analyzer error.";
    strncpy(buffer, message, size - 1U);
    buffer[size - 1U] = '\0';
}

/* W1-16-006: a failure detected inside a helper keeps the class the helper set (allocation, input read); the
 * caller's generic message fills the class only when no helper set one, so no failed call returns class ABSENT. */
static void PCDyldR85FailIfUnset(char *buffer, size_t size, int *classOut, int failureClass, const char *message)
{
    if (classOut != NULL && *classOut != PC_DYLD_FAIL_ABSENT) return;
    PCDyldR85SetMessage(buffer, size, classOut, failureClass, message);
}

/* F3b-003/W1-16-003: a fixup table or opcode stream that was not decoded to its end is disclosed in the report and
 * in the result (streamParseIncomplete, abandonedStreamCount, abandonedStreamByteCount); it is never a silent
 * success.  The analysis remains valid as an account of what was decoded; completeness is reported, not judged. */
static void PCDyldR85NoteAbandoned(FILE *report, const char *stream, const char *reason, uint64_t unparsedBytes,
                                   int *incomplete, uint32_t *count, uint64_t *bytes)
{
    if (report != NULL) fprintf(report, "stream_abandoned=stream=%s reason=%s unparsed_bytes=%llu\n",
                                stream != NULL ? stream : "<unnamed>", reason, (unsigned long long)unparsedBytes);
    *incomplete = 1; (*count)++; *bytes += unparsedBytes;
}
#define PCDYLD_R85_ABANDON(rep, name, why, n) PCDyldR85NoteAbandoned((rep), (name), (why), (uint64_t)(n), &result->streamParseIncomplete, &result->abandonedStreamCount, &result->abandonedStreamByteCount)

static void PCDyldR85CloseContext(struct PCDyldR85Context *ctx)
{
    if (ctx == NULL) return;
    if (ctx->fd >= 0) close(ctx->fd);
    free(ctx->mappings);
    free(ctx->commands);
    ctx->fd = -1;
    ctx->mappings = NULL;
    ctx->commands = NULL;
}

static int PCDyldR85SpanValid(uint64_t offset, uint64_t length, uint64_t fileSize)
{
    return offset <= fileSize && length <= fileSize - offset;
}

/* DY-03 / W3G5-01 / W4DYLD-01: a file-offset field of a LINKEDIT-style table (symtab, string table, indirect table,
 * relocations, dyld-info streams) that is zero with a nonzero length does not name a table: offset 0 is the Mach-O header.
 * The LINEAGE inventory (NONZERO_QUANTITY_ZERO_OFFSET) and the reconstruct rewrite already refuse it; this makes the analysers agree.
 * PCDyldR85SpanValid stays a pure bounds test because mapping/header spans legitimately start at file offset 0. */
static int PCDyldR85TableSpanValid(uint64_t offset, uint64_t length, uint64_t fileSize)
{
    if (length != 0ULL && offset == 0ULL) return 0;
    return PCDyldR85SpanValid(offset, length, fileSize);
}

static int PCDyldR85ImageOwnsAddress(const struct PCDyldR85Context *ctx, uint32_t address)
{
    uint32_t i;
    uint64_t a = (uint64_t)address;
    for (i = 0U; i < ctx->segmentCount; i++) {
        uint64_t start = (uint64_t)ctx->segments[i].vmaddr;
        uint64_t end = start + (uint64_t)ctx->segments[i].vmsize;
        if (a >= start && a < end) return 1;
    }
    return 0;
}

static int PCDyldR85CacheOwnsAddress(const struct PCDyldR85Context *ctx, uint32_t address)
{
    uint64_t ignored;
    return PCDyldMapVMToFile(ctx->mappings, ctx->mappingCount, (uint64_t)address, &ignored);
}

static int PCDyldR85ReadCStringWithin(int fd, uint64_t offset, uint64_t end,
                                     char *buffer, size_t capacity,
                                     uint64_t fileSize, PCDyldFailureClass *failure)
{
    size_t i;
    unsigned char c;
    if (failure!=NULL) *failure=PC_DYLD_FAIL_ABSENT;
    if (buffer == NULL || capacity == 0U || offset >= end || end > fileSize)
        return 0;
    i = 0U;
    while (offset + (uint64_t)i < end && i + 1U < capacity) {
        if (!PCDyldSeekRead(fd, offset + (uint64_t)i, &c, 1U, fileSize)) { if (failure!=NULL) *failure=PC_DYLD_FAIL_INPUT_IO; return 0; }
        if (c == 0U) {
            buffer[i] = '\0';
            return 1;
        }
        if (c < 0x20U || c > 0x7eU || c == '=' || c == '\\')
            buffer[i] = '?';
        else
            buffer[i] = (char)c;
        i++;
    }
    buffer[(i < capacity) ? i : capacity - 1U] = '\0';
    return 0;
}

static int PCDyldR85OpenContext(const char *cachePath, const char *imagePath,
                                struct PCDyldR85Context *ctx,
                                char *error, size_t errorSize, int *errorClass)
{
    int openClass = PC_DYLD_FAIL_ABSENT;
    unsigned char header[112];
    char openMagic[17];
    uint32_t mappingOffset, mappingCount, imagesOffset, imagesCount;
    int bigValid, littleValid;
    uint32_t i, commandIndex, cursor;
    unsigned char rec[PCDYLD_CACHE_IMAGE_SIZE];
    char discovered[PCDYLD_PATH_BUFFER];
    int found;
    unsigned char mh[PCDYLD_MACH_HEADER_SIZE];

    memset(ctx, 0, sizeof(*ctx));
    ctx->fd = -1;
    if (cachePath == NULL || imagePath == NULL || imagePath[0] != '/') {
        PCDyldR85SetMessage(error, errorSize, errorClass, PC_DYLD_FAIL_INPUT, "Exact cache and absolute image paths are required.");
        return 0;
    }
    if (PCDyldPathHasControlChar(cachePath) || PCDyldPathHasControlChar(imagePath)) {
        PCDyldR85SetMessage(error, errorSize, errorClass, PC_DYLD_FAIL_INPUT, "Cache and image paths must not contain control characters (report-line injection).");
        return 0;
    }
    if (!PCDyldOpenBoundRegularFile(cachePath, 1ULL, &ctx->fd, &ctx->cacheSize, &openClass)) {
        PCDyldR85SetMessage(error, errorSize, errorClass, openClass, "The dyld cache is not a stable readable regular file within the bounded host file-offset range.");
        return 0;
    }
    memset(header, 0, sizeof(header));
    if (!PCDyldSeekRead(ctx->fd, 0ULL, header, 32U, ctx->cacheSize)) {
        PCDyldR85SetMessage(error, errorSize, errorClass, PC_DYLD_FAIL_INPUT_IO, "Could not read the dyld cache header.");
        PCDyldR85CloseContext(ctx); return 0;
    }
    bigValid = PCDyldHeaderCandidateValid(header, ctx->cacheSize, 1,
        &mappingOffset, &mappingCount, &imagesOffset, &imagesCount);
    littleValid = PCDyldHeaderCandidateValid(header, ctx->cacheSize, 0,
        NULL, NULL, NULL, NULL);
    memcpy(openMagic, header, 16U); openMagic[16] = '\0';   /* W2P6-04: the magic is the first 16 bytes only, and must begin "dyld_v" */
    if (!bigValid || littleValid || strncmp(openMagic, "dyld_v", 6U) != 0 || strstr(openMagic, "ppc") == NULL) {
        PCDyldR85SetMessage(error, errorSize, errorClass, PC_DYLD_FAIL_INPUT, "accepts only an unambiguous classic big-endian PowerPC dyld cache.");
        PCDyldR85CloseContext(ctx); return 0;
    }
    ctx->bigEndian = 1;
    ctx->mappingOffset = mappingOffset;
    ctx->mappingCount = mappingCount;
    ctx->imagesOffset = imagesOffset;
    ctx->imageCount = imagesCount;
    ctx->mappings = (struct PCDyldMapping *)calloc(mappingCount, sizeof(struct PCDyldMapping));
    if (ctx->mappings == NULL) {
        PCDyldR85SetMessage(error, errorSize, errorClass, PC_DYLD_FAIL_ALLOCATION, "Insufficient memory for bounded dyld mappings.");
        PCDyldR85CloseContext(ctx); return 0;
    }
    for (i = 0U; i < mappingCount; i++) {
        unsigned char maprec[PCDYLD_CACHE_MAPPING_SIZE];
        uint64_t at = (uint64_t)mappingOffset + (uint64_t)i * PCDYLD_CACHE_MAPPING_SIZE;
        if (!PCDyldSeekRead(ctx->fd, at, maprec, sizeof(maprec), ctx->cacheSize)) {
            PCDyldR85SetMessage(error, errorSize, errorClass, PC_DYLD_FAIL_INPUT_IO, "Could not read a dyld mapping record.");
            PCDyldR85CloseContext(ctx); return 0;
        }
        ctx->mappings[i].address = PCDyldReadU64(maprec + 0, 1);
        ctx->mappings[i].size = PCDyldReadU64(maprec + 8, 1);
        ctx->mappings[i].fileOffset = PCDyldReadU64(maprec + 16, 1);
        ctx->mappings[i].maxProt = PCDyldReadU32(maprec + 24, 1);
        ctx->mappings[i].initProt = PCDyldReadU32(maprec + 28, 1);
        if (!PCDyldR85SpanValid(ctx->mappings[i].fileOffset, ctx->mappings[i].size, ctx->cacheSize)) {
            PCDyldR85SetMessage(error, errorSize, errorClass, PC_DYLD_FAIL_INPUT, "A dyld cache mapping extends beyond the cache file.");
            PCDyldR85CloseContext(ctx); return 0;
        }
    }
    found = 0;
    for (i = 0U; i < imagesCount; i++) {
        uint64_t at = (uint64_t)imagesOffset + (uint64_t)i * PCDYLD_CACHE_IMAGE_SIZE;
        uint32_t pathOffset;
        if (!PCDyldSeekRead(ctx->fd, at, rec, sizeof(rec), ctx->cacheSize)) {
            PCDyldR85SetMessage(error, errorSize, errorClass, PC_DYLD_FAIL_INPUT_IO, "Could not read a dyld image record.");
            PCDyldR85CloseContext(ctx); return 0;
        }
        pathOffset = PCDyldReadU32(rec + 24, 1);
        {
            PCDyldFailureClass pathFailure=PC_DYLD_FAIL_ABSENT;
            if (!PCDyldReadCStringAt(ctx->fd, (uint64_t)pathOffset, ctx->cacheSize, discovered, sizeof(discovered), &pathFailure)) {
                if (pathFailure==PC_DYLD_FAIL_INPUT_IO) { PCDyldR85SetMessage(error,errorSize,errorClass,pathFailure,"Could not read a dyld image path."); PCDyldR85CloseContext(ctx); return 0; }
                continue;
            }
        }
        if (strcmp(discovered, imagePath) == 0) {
            ctx->imageAddress = PCDyldReadU64(rec + 0, 1);
            if (!PCDyldMapVMToFile(ctx->mappings, mappingCount, ctx->imageAddress,
                                  &ctx->imageCacheOffset)) {
                PCDyldR85SetMessage(error, errorSize, errorClass, PC_DYLD_FAIL_INPUT, "The requested image address is not mapped by the cache.");
                PCDyldR85CloseContext(ctx); return 0;
            }
            found = 1; break;
        }
    }
    if (!found) {
        PCDyldR85SetMessage(error, errorSize, errorClass, PC_DYLD_FAIL_INPUT, "The exact requested image path is not present in the cache.");
        PCDyldR85CloseContext(ctx); return 0;
    }
    if (!PCDyldSeekRead(ctx->fd, ctx->imageCacheOffset, mh, sizeof(mh), ctx->cacheSize)) {
        PCDyldR85SetMessage(error, errorSize, errorClass, PC_DYLD_FAIL_INPUT_IO, "Could not read the cached Mach-O header.");
        PCDyldR85CloseContext(ctx); return 0;
    }
    if (PCDyldReadU32(mh + 0, 1) != PCDYLD_MH_MAGIC ||
        PCDyldReadU32(mh + 4, 1) != PCDYLD_CPU_TYPE_POWERPC) {
        PCDyldR85SetMessage(error, errorSize, errorClass, PC_DYLD_FAIL_INPUT, "The requested image is not a 32-bit big-endian PowerPC Mach-O.");
        PCDyldR85CloseContext(ctx); return 0;
    }
    ctx->cpuType = PCDyldReadU32(mh + 4, 1);
    ctx->cpuSubtype = PCDyldReadU32(mh + 8, 1);
    ctx->fileType = PCDyldReadU32(mh + 12, 1);
    ctx->commandCount = PCDyldReadU32(mh + 16, 1);
    ctx->commandBytes = PCDyldReadU32(mh + 20, 1);
    if (ctx->commandCount == 0U || ctx->commandCount > PCDYLD_MAX_COMMANDS ||
        ctx->commandBytes == 0U || ctx->commandBytes > PCDYLD_MAX_COMMAND_BYTES ||
        !PCDyldR85SpanValid(ctx->imageCacheOffset + PCDYLD_MACH_HEADER_SIZE,
                            ctx->commandBytes, ctx->cacheSize)) {
        PCDyldR85SetMessage(error, errorSize, errorClass, PC_DYLD_FAIL_INPUT, "The cached Mach-O load-command envelope exceeds bounds.");
        PCDyldR85CloseContext(ctx); return 0;
    }
    ctx->commands = (unsigned char *)malloc(ctx->commandBytes);
    if (ctx->commands == NULL ||
        !PCDyldSeekRead(ctx->fd, ctx->imageCacheOffset + PCDYLD_MACH_HEADER_SIZE,
                        ctx->commands, ctx->commandBytes, ctx->cacheSize)) {
        PCDyldR85SetMessage(error, errorSize, errorClass, PC_DYLD_FAIL_INPUT_IO, "Could not read bounded Mach-O load commands.");
        PCDyldR85CloseContext(ctx); return 0;
    }
    cursor = 0U;
    for (commandIndex = 0U; commandIndex < ctx->commandCount; commandIndex++) {
        unsigned char *cmd;
        uint32_t kind, cmdsize;
        if (cursor + 8U > ctx->commandBytes) {
            PCDyldR85SetMessage(error, errorSize, errorClass, PC_DYLD_FAIL_INPUT, "Mach-O load commands ended before ncmds.");
            PCDyldR85CloseContext(ctx); return 0;
        }
        cmd = ctx->commands + cursor;
        kind = PCDyldReadU32(cmd + 0, 1);
        cmdsize = PCDyldReadU32(cmd + 4, 1);
        if (cmdsize < 8U || cmdsize > ctx->commandBytes - cursor) {
            PCDyldR85SetMessage(error, errorSize, errorClass, PC_DYLD_FAIL_INPUT, "A Mach-O load command has an invalid bounded size.");
            PCDyldR85CloseContext(ctx); return 0;
        }
        if (kind == PCDYLD_LC_SEGMENT && cmdsize >= PCDYLD_SEGMENT_COMMAND_SIZE) {
            uint32_t nsects = PCDyldReadU32(cmd + 48, 1);
            uint32_t s;
            struct PCDyldSegment *seg;
            if (ctx->segmentCount >= PCDYLD_MAX_SEGMENTS ||
                (uint64_t)PCDYLD_SEGMENT_COMMAND_SIZE + (uint64_t)nsects * PCDYLD_SECTION_SIZE > cmdsize) {
                PCDyldR85SetMessage(error, errorSize, errorClass, PC_DYLD_FAIL_INPUT, "A segment or section table exceeds bounds.");
                PCDyldR85CloseContext(ctx); return 0;
            }
            seg = &ctx->segments[ctx->segmentCount++];
            memset(seg, 0, sizeof(*seg));
            memcpy(seg->name, cmd + 8, 16U); seg->name[16] = '\0';
            seg->vmaddr = PCDyldReadU32(cmd + 24, 1);
            seg->vmsize = PCDyldReadU32(cmd + 28, 1);
            seg->originalFileOffset = PCDyldReadU32(cmd + 32, 1);
            seg->fileSize = PCDyldReadU32(cmd + 36, 1);
            seg->sectionCount = nsects;
            seg->commandOffset = cursor;
            if (!PCDyldMapVMToFile(ctx->mappings, mappingCount, (uint64_t)seg->vmaddr, &seg->sourceOffset))
                seg->sourceOffset = (uint64_t)seg->originalFileOffset;
            for (s = 0U; s < nsects; s++) {
                unsigned char *sp = cmd + PCDYLD_SEGMENT_COMMAND_SIZE + s * PCDYLD_SECTION_SIZE;
                struct PCDyldR85Section *sec;
                uint64_t source;
                if (ctx->sectionCount >= PCDYLD_R85_MAX_SECTIONS) {
                    PCDyldR85SetMessage(error, errorSize, errorClass, PC_DYLD_FAIL_INPUT, "Objective/fixup section inventory exceeds bounds.");
                    PCDyldR85CloseContext(ctx); return 0;
                }
                sec = &ctx->sections[ctx->sectionCount++];
                memset(sec, 0, sizeof(*sec));
                memcpy(sec->name, sp + 0, 16U); sec->name[16] = '\0';
                memcpy(sec->segmentName, sp + 16, 16U); sec->segmentName[16] = '\0';
                sec->address = PCDyldReadU32(sp + 32, 1);
                sec->size = PCDyldReadU32(sp + 36, 1);
                sec->fileOffset = PCDyldReadU32(sp + 40, 1);
                sec->relocationOffset = PCDyldReadU32(sp + 48, 1);
                sec->relocationCount = PCDyldReadU32(sp + 52, 1);
                sec->flags = PCDyldReadU32(sp + 56, 1);
                sec->reserved1 = PCDyldReadU32(sp + 60, 1);
                sec->reserved2 = PCDyldReadU32(sp + 64, 1);
                if (sec->size == 0U) sec->sourceValid = 1;
                else if (PCDyldMapVMToFile(ctx->mappings, mappingCount, (uint64_t)sec->address, &source) &&
                         PCDyldR85SpanValid(source, (uint64_t)sec->size, ctx->cacheSize)) {
                    sec->sourceOffset = source; sec->sourceValid = 1;
                }
            }
        }
        else if (kind == PCDYLD_LC_SYMTAB && cmdsize >= 24U) {
            ctx->haveSymtab = 1;
            ctx->symoff = PCDyldReadU32(cmd + 8, 1);
            ctx->nsyms = PCDyldReadU32(cmd + 12, 1);
            ctx->stroff = PCDyldReadU32(cmd + 16, 1);
            ctx->strsize = PCDyldReadU32(cmd + 20, 1);
        }
        else if (kind == PCDYLD_LC_DYSYMTAB && cmdsize >= 80U) {
            ctx->haveDysymtab = 1;
            ctx->ilocalsym = PCDyldReadU32(cmd + 8, 1); ctx->nlocalsym = PCDyldReadU32(cmd + 12, 1);
            ctx->iextdefsym = PCDyldReadU32(cmd + 16, 1); ctx->nextdefsym = PCDyldReadU32(cmd + 20, 1);
            ctx->iundefsym = PCDyldReadU32(cmd + 24, 1); ctx->nundefsym = PCDyldReadU32(cmd + 28, 1);
            ctx->indirectsymoff = PCDyldReadU32(cmd + 56, 1); ctx->nindirectsyms = PCDyldReadU32(cmd + 60, 1);
            ctx->extreloff = PCDyldReadU32(cmd + 64, 1); ctx->nextrel = PCDyldReadU32(cmd + 68, 1);
            ctx->locreloff = PCDyldReadU32(cmd + 72, 1); ctx->nlocrel = PCDyldReadU32(cmd + 76, 1);
        }
        else if ((kind == PCDYLD_LC_DYLD_INFO || kind == PCDYLD_LC_DYLD_INFO_ONLY) && cmdsize >= 48U) {
            ctx->haveDyldInfo = 1;
            ctx->rebaseOff = PCDyldReadU32(cmd + 8, 1); ctx->rebaseSize = PCDyldReadU32(cmd + 12, 1);
            ctx->bindOff = PCDyldReadU32(cmd + 16, 1); ctx->bindSize = PCDyldReadU32(cmd + 20, 1);
            ctx->weakBindOff = PCDyldReadU32(cmd + 24, 1); ctx->weakBindSize = PCDyldReadU32(cmd + 28, 1);
            ctx->lazyBindOff = PCDyldReadU32(cmd + 32, 1); ctx->lazyBindSize = PCDyldReadU32(cmd + 36, 1);
            ctx->exportOff = PCDyldReadU32(cmd + 40, 1); ctx->exportSize = PCDyldReadU32(cmd + 44, 1);
        }
        cursor += cmdsize;
    }
    if (ctx->segmentCount == 0U) {
        PCDyldR85SetMessage(error, errorSize, errorClass, PC_DYLD_FAIL_INPUT, "The cached image has no bounded segments.");
        PCDyldR85CloseContext(ctx); return 0;
    }
    return 1;
}

/* W2P6-05: a LINKEDIT table offset of a fat donor's PPC slice is slice-relative.  It is stored as an absolute file offset only when
 * it names a byte of the slice and the absolute offset fits the 32-bit context field; otherwise 0 is stored, which (with a nonzero
 * length) every table reader already rejects (PCDyldR85TableSpanValid, DY-03).  Offset 0 keeps its meaning (no table) instead of
 * becoming the slice start.  The context's readable extent is the slice (see the caller), so no table can reach another
 * architecture's bytes or the fat header. */
static uint32_t PCDyldR852SliceTableOffset(uint64_t sliceOffset, uint64_t sliceSize, uint32_t relative)
{
    uint64_t absolute;
    if (relative == 0U || (uint64_t)relative >= sliceSize) return 0U;
    absolute = sliceOffset + (uint64_t)relative;
    if (absolute > 0xffffffffULL) return 0U;
    return (uint32_t)absolute;
}

static int PCDyldR852OpenStandaloneContext(const char *path,
                                             struct PCDyldR85Context *ctx,
                                             char *error, size_t errorSize, int *errorClass)
{
    int openClass = PC_DYLD_FAIL_ABSENT;
    unsigned char head[28];
    unsigned char fat[8];
    uint64_t sliceOffset = 0ULL;
    uint64_t sliceSize = 0ULL;
    uint32_t magic, nfat, i, ppcCount = 0U;
    uint32_t cursor, commandIndex;

    memset(ctx, 0, sizeof(*ctx));
    ctx->fd = -1;
    if (!PCDyldOpenBoundRegularFile(path, 1ULL, &ctx->fd, &ctx->cacheSize, &openClass)) {
        PCDyldR85SetMessage(error,errorSize,errorClass,openClass,"Standalone PPC donor must be one stable readable regular file within the bounded host file-offset range.");
        return 0;
    }
    if(!PCDyldSeekRead(ctx->fd,0ULL,fat,sizeof(fat),ctx->cacheSize)){PCDyldR85SetMessage(error,errorSize,errorClass, PC_DYLD_FAIL_INPUT_IO, "Could not read standalone donor header.");PCDyldR85CloseContext(ctx);return 0;}
    magic=PCDyldReadU32(fat,1);
    if(magic==0xcafebabeU){
        nfat=PCDyldReadU32(fat+4,1);
        if(nfat==0U||nfat>64U||!PCDyldR85SpanValid(8ULL,(uint64_t)nfat*20ULL,ctx->cacheSize)){PCDyldR85SetMessage(error,errorSize,errorClass, PC_DYLD_FAIL_INPUT, "Fat donor architecture table is invalid or unbounded.");PCDyldR85CloseContext(ctx);return 0;}
        for(i=0U;i<nfat;i++){
            unsigned char ar[20];uint32_t cpu,off,sz;
            if(!PCDyldSeekRead(ctx->fd,8ULL+(uint64_t)i*20ULL,ar,sizeof(ar),ctx->cacheSize)){PCDyldR85SetMessage(error,errorSize,errorClass, PC_DYLD_FAIL_INPUT_IO, "Could not read fat donor architecture record.");PCDyldR85CloseContext(ctx);return 0;}
            cpu=PCDyldReadU32(ar,1);off=PCDyldReadU32(ar+8,1);sz=PCDyldReadU32(ar+12,1);
            if(cpu==PCDYLD_CPU_TYPE_POWERPC){if(!PCDyldR85SpanValid(off,sz,ctx->cacheSize)){PCDyldR85SetMessage(error,errorSize,errorClass, PC_DYLD_FAIL_INPUT, "PPC fat slice lies outside donor file.");PCDyldR85CloseContext(ctx);return 0;}sliceOffset=off;sliceSize=sz;ppcCount++;}
        }
        if(ppcCount!=1U){PCDyldR85SetMessage(error,errorSize,errorClass, PC_DYLD_FAIL_INPUT, "Standalone donor must contain exactly one 32-bit PowerPC slice.");PCDyldR85CloseContext(ctx);return 0;}
    } else {
        sliceOffset=0ULL;sliceSize=ctx->cacheSize;
    }
    if(sliceSize<28ULL||!PCDyldSeekRead(ctx->fd,sliceOffset,head,sizeof(head),ctx->cacheSize)){PCDyldR85SetMessage(error,errorSize,errorClass, PC_DYLD_FAIL_INPUT_IO, "Could not read standalone PPC Mach-O header.");PCDyldR85CloseContext(ctx);return 0;}
    if(PCDyldReadU32(head,1)!=PCDYLD_MH_MAGIC||PCDyldReadU32(head+4,1)!=PCDYLD_CPU_TYPE_POWERPC){PCDyldR85SetMessage(error,errorSize,errorClass, PC_DYLD_FAIL_INPUT, "Standalone donor is not a 32-bit big-endian PowerPC Mach-O.");PCDyldR85CloseContext(ctx);return 0;}
    ctx->bigEndian=1;ctx->imageCacheOffset=sliceOffset;ctx->cpuType=PCDyldReadU32(head+4,1);ctx->cpuSubtype=PCDyldReadU32(head+8,1);ctx->fileType=PCDyldReadU32(head+12,1);ctx->commandCount=PCDyldReadU32(head+16,1);ctx->commandBytes=PCDyldReadU32(head+20,1);
    if(ctx->commandCount==0U||ctx->commandCount>PCDYLD_MAX_COMMANDS||ctx->commandBytes==0U||ctx->commandBytes>PCDYLD_MAX_COMMAND_BYTES||!PCDyldR85SpanValid(sliceOffset+28ULL,ctx->commandBytes,ctx->cacheSize)||sliceOffset+28ULL+(uint64_t)ctx->commandBytes>sliceOffset+sliceSize){PCDyldR85SetMessage(error,errorSize,errorClass, PC_DYLD_FAIL_INPUT, "Standalone donor load-command envelope exceeds bounded PPC slice.");PCDyldR85CloseContext(ctx);return 0;}
    ctx->commands=(unsigned char*)malloc(ctx->commandBytes);
    if(ctx->commands==NULL||!PCDyldSeekRead(ctx->fd,sliceOffset+28ULL,ctx->commands,ctx->commandBytes,ctx->cacheSize)){PCDyldR85SetMessage(error,errorSize,errorClass, PC_DYLD_FAIL_INPUT_IO, "Could not read standalone donor load commands.");PCDyldR85CloseContext(ctx);return 0;}
    ctx->cacheSize=sliceOffset+sliceSize;   /* W2P6-05: every later read of this donor is bounded by the PPC slice, not the whole fat file */
    cursor=0U;
    for(commandIndex=0U;commandIndex<ctx->commandCount;commandIndex++){
        unsigned char *cmd;uint32_t kind,cmdsize;
        if(cursor+8U>ctx->commandBytes){PCDyldR85SetMessage(error,errorSize,errorClass, PC_DYLD_FAIL_INPUT, "Standalone donor commands ended before ncmds.");PCDyldR85CloseContext(ctx);return 0;}
        cmd=ctx->commands+cursor;kind=PCDyldReadU32(cmd,1);cmdsize=PCDyldReadU32(cmd+4,1);
        if(cmdsize<8U||cmdsize>ctx->commandBytes-cursor){PCDyldR85SetMessage(error,errorSize,errorClass, PC_DYLD_FAIL_INPUT, "Standalone donor load command has invalid size.");PCDyldR85CloseContext(ctx);return 0;}
        if(kind==PCDYLD_LC_SEGMENT&&cmdsize>=PCDYLD_SEGMENT_COMMAND_SIZE){
            uint32_t nsects=PCDyldReadU32(cmd+48,1),j;struct PCDyldSegment *seg;
            if(ctx->segmentCount>=PCDYLD_MAX_SEGMENTS||(uint64_t)PCDYLD_SEGMENT_COMMAND_SIZE+(uint64_t)nsects*PCDYLD_SECTION_SIZE>cmdsize){PCDyldR85SetMessage(error,errorSize,errorClass, PC_DYLD_FAIL_INPUT, "Standalone donor segment/section table exceeds bounds.");PCDyldR85CloseContext(ctx);return 0;}
            seg=&ctx->segments[ctx->segmentCount++];memset(seg,0,sizeof(*seg));memcpy(seg->name,cmd+8,16U);seg->name[16]='\0';seg->vmaddr=PCDyldReadU32(cmd+24,1);seg->vmsize=PCDyldReadU32(cmd+28,1);seg->originalFileOffset=PCDyldReadU32(cmd+32,1);seg->fileSize=PCDyldReadU32(cmd+36,1);seg->sectionCount=nsects;seg->commandOffset=cursor;seg->sourceOffset=sliceOffset+(uint64_t)seg->originalFileOffset;
            if(ctx->segmentCount==1U||strcmp(seg->name,"__TEXT")==0)ctx->imageAddress=seg->vmaddr;
            for(j=0U;j<nsects;j++){
                unsigned char *sp=cmd+PCDYLD_SEGMENT_COMMAND_SIZE+j*PCDYLD_SECTION_SIZE;struct PCDyldR85Section *sec;uint64_t so;
                if(ctx->sectionCount>=PCDYLD_R85_MAX_SECTIONS){PCDyldR85SetMessage(error,errorSize,errorClass, PC_DYLD_FAIL_INPUT, "Standalone donor section inventory exceeds bounds.");PCDyldR85CloseContext(ctx);return 0;}
                sec=&ctx->sections[ctx->sectionCount++];memset(sec,0,sizeof(*sec));memcpy(sec->name,sp,16U);sec->name[16]='\0';memcpy(sec->segmentName,sp+16,16U);sec->segmentName[16]='\0';sec->address=PCDyldReadU32(sp+32,1);sec->size=PCDyldReadU32(sp+36,1);sec->fileOffset=PCDyldReadU32(sp+40,1);sec->relocationOffset=PCDyldReadU32(sp+48,1);sec->relocationCount=PCDyldReadU32(sp+52,1);sec->flags=PCDyldReadU32(sp+56,1);sec->reserved1=PCDyldReadU32(sp+60,1);sec->reserved2=PCDyldReadU32(sp+64,1);so=sliceOffset+(uint64_t)sec->fileOffset;if(sec->size==0U)sec->sourceValid=1;else if(sec->fileOffset!=0U&&PCDyldR85SpanValid(so,sec->size,ctx->cacheSize)&&so+(uint64_t)sec->size<=sliceOffset+sliceSize){sec->sourceOffset=so;sec->sourceValid=1;}
            }
        } else if(kind==PCDYLD_LC_SYMTAB&&cmdsize>=24U){ctx->haveSymtab=1;ctx->symoff=PCDyldR852SliceTableOffset(sliceOffset,sliceSize,PCDyldReadU32(cmd+8,1));ctx->nsyms=PCDyldReadU32(cmd+12,1);ctx->stroff=PCDyldR852SliceTableOffset(sliceOffset,sliceSize,PCDyldReadU32(cmd+16,1));ctx->strsize=PCDyldReadU32(cmd+20,1);
        } else if(kind==PCDYLD_LC_DYSYMTAB&&cmdsize>=80U){ctx->haveDysymtab=1;ctx->ilocalsym=PCDyldReadU32(cmd+8,1);ctx->nlocalsym=PCDyldReadU32(cmd+12,1);ctx->iextdefsym=PCDyldReadU32(cmd+16,1);ctx->nextdefsym=PCDyldReadU32(cmd+20,1);ctx->iundefsym=PCDyldReadU32(cmd+24,1);ctx->nundefsym=PCDyldReadU32(cmd+28,1);ctx->indirectsymoff=PCDyldR852SliceTableOffset(sliceOffset,sliceSize,PCDyldReadU32(cmd+56,1));ctx->nindirectsyms=PCDyldReadU32(cmd+60,1);ctx->extreloff=PCDyldR852SliceTableOffset(sliceOffset,sliceSize,PCDyldReadU32(cmd+64,1));ctx->nextrel=PCDyldReadU32(cmd+68,1);ctx->locreloff=PCDyldR852SliceTableOffset(sliceOffset,sliceSize,PCDyldReadU32(cmd+72,1));ctx->nlocrel=PCDyldReadU32(cmd+76,1);
        } else if((kind==PCDYLD_LC_DYLD_INFO||kind==PCDYLD_LC_DYLD_INFO_ONLY)&&cmdsize>=48U){ctx->haveDyldInfo=1;ctx->rebaseOff=PCDyldR852SliceTableOffset(sliceOffset,sliceSize,PCDyldReadU32(cmd+8,1));ctx->rebaseSize=PCDyldReadU32(cmd+12,1);ctx->bindOff=PCDyldR852SliceTableOffset(sliceOffset,sliceSize,PCDyldReadU32(cmd+16,1));ctx->bindSize=PCDyldReadU32(cmd+20,1);ctx->weakBindOff=PCDyldR852SliceTableOffset(sliceOffset,sliceSize,PCDyldReadU32(cmd+24,1));ctx->weakBindSize=PCDyldReadU32(cmd+28,1);ctx->lazyBindOff=PCDyldR852SliceTableOffset(sliceOffset,sliceSize,PCDyldReadU32(cmd+32,1));ctx->lazyBindSize=PCDyldReadU32(cmd+36,1);ctx->exportOff=PCDyldR852SliceTableOffset(sliceOffset,sliceSize,PCDyldReadU32(cmd+40,1));ctx->exportSize=PCDyldReadU32(cmd+44,1);}
        cursor+=cmdsize;
    }
    if(ctx->segmentCount==0U){PCDyldR85SetMessage(error,errorSize,errorClass, PC_DYLD_FAIL_INPUT, "Standalone donor has no bounded segments.");PCDyldR85CloseContext(ctx);return 0;}
    return 1;
}

static const char *PCDyldR85SymbolRole(const struct PCDyldR85Context *ctx, uint32_t index)
{
    if (ctx->haveDysymtab) {
        if (index >= ctx->ilocalsym && index - ctx->ilocalsym < ctx->nlocalsym) return "LOCAL";
        if (index >= ctx->iextdefsym && index - ctx->iextdefsym < ctx->nextdefsym) return "EXTERNAL_DEFINED";
        if (index >= ctx->iundefsym && index - ctx->iundefsym < ctx->nundefsym) return "UNDEFINED";
    }
    return "INVALID_OR_UNPARTITIONED";
}

static int PCDyldR85ReadMachOSymbol(const struct PCDyldR85Context *ctx, uint32_t index,
                                    uint32_t *strx, unsigned char *type, unsigned char *sect,
                                    uint16_t *desc, uint32_t *value,
                                    char *name, size_t nameSize, int *nameValid, PCDyldFailureClass *failure)
{
    unsigned char n[12];
    uint64_t at;
    uint32_t sx;
    if (failure!=NULL) *failure=PC_DYLD_FAIL_ABSENT;
    if (!ctx->haveSymtab || index >= ctx->nsyms || ctx->symoff == 0U) return 0;
    at = (uint64_t)ctx->symoff + (uint64_t)index * 12ULL;
    if (!PCDyldR85SpanValid(at, 12ULL, ctx->cacheSize)) return 0;
    if (!PCDyldSeekRead(ctx->fd, at, n, sizeof(n), ctx->cacheSize)) { if (failure!=NULL) *failure=PC_DYLD_FAIL_INPUT_IO; return 0; }
    sx = PCDyldReadU32(n + 0, 1);
    if (strx) *strx = sx;
    if (type) *type = n[4];
    if (sect) *sect = n[5];
    if (desc) *desc = PCDyldR85ReadU16(n + 6, 1);
    if (value) *value = PCDyldReadU32(n + 8, 1);
    if (nameValid) *nameValid = 0;
    if (name && nameSize) name[0] = '\0';
    if (sx < ctx->strsize && PCDyldR85TableSpanValid((uint64_t)ctx->stroff, ctx->strsize, ctx->cacheSize) &&
        PCDyldR85ReadCStringWithin(ctx->fd, (uint64_t)ctx->stroff + sx,
                                  (uint64_t)ctx->stroff + ctx->strsize,
                                  name, nameSize, ctx->cacheSize, failure)) {
        if (nameValid) *nameValid = 1;
    }
    if (failure!=NULL && *failure==PC_DYLD_FAIL_INPUT_IO) return 0;
    return 1;
}

int PCDyldSharedCacheAnalyzeSymbols(const char *cachePath, const char *imagePath,
                                    const char *reportPath,
                                    PCDyldSharedCacheSymbolAnalysisResult *result)
{
    int publication=0;
    PCDyldFailureClass readFailure=PC_DYLD_FAIL_ABSENT;
    struct PCDyldR85Context ctx;
    FILE *report;
    char temp[PATH_MAX];
    uint32_t i;
    char error[256];
    if (result == NULL) return -1;
    memset(result, 0, sizeof(*result));
    if (reportPath == NULL || strlen(reportPath) + 40U >= sizeof(temp)) {
        PCDyldR85SetMessage(result->errorMessage, sizeof(result->errorMessage), &result->failureClass, PC_DYLD_FAIL_OUTPUT_IO, "symbol report path is invalid or too long."); return -1;
    }
    error[0] = '\0';
    if (!PCDyldR85OpenContext(cachePath, imagePath, &ctx, error, sizeof(error), &result->failureClass)) {
        PCDyldR85SetMessage(result->errorMessage, sizeof(result->errorMessage), &result->failureClass, result->failureClass, error); return -1;
    }
    if (!ctx.haveSymtab || !PCDyldR85TableSpanValid(ctx.symoff, (uint64_t)ctx.nsyms * 12ULL, ctx.cacheSize) ||
        !PCDyldR85TableSpanValid(ctx.stroff, ctx.strsize, ctx.cacheSize) || ctx.nsyms > PCDYLD_R85_MAX_SYMBOLS) {
        PCDyldR85SetMessage(result->errorMessage, sizeof(result->errorMessage), &result->failureClass, PC_DYLD_FAIL_INPUT, "The retained PPC symbol table is absent or exceeds bounded cache ranges.");
        PCDyldR85CloseContext(&ctx); return -1;
    }
    sprintf(temp, "%s.tmp-%ld", reportPath, (long)getpid()); unlink(temp);
    report = PCDyldOpenExclusiveOutputStream(temp);
    if (!report) { PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass, PC_DYLD_FAIL_OUTPUT_IO, "Could not create the symbol report."); PCDyldR85CloseContext(&ctx); return -1; }
    fprintf(report, "Pantheon Code Binary Lab PPC symbol/local-symbol analysis\nanalysis_status=SYMBOL_ANALYSIS_ONLY_NO_CANDIDATE\ncandidate_created=NO\nsource_cache_modified=NO\nsource_cache=%s\nimage_path=%s\n", cachePath, imagePath);
    result->indirectSymbolsComplete=ctx.haveDysymtab && ctx.nindirectsyms==0U;
    if (!ctx.haveDysymtab) strcpy(result->indirectSymbolsLimitation,"Indirect-symbol metadata is absent.");
    else if (ctx.nindirectsyms>0U) strcpy(result->indirectSymbolsLimitation,"Indirect-symbol table was not completely inspected.");
    strcpy(result->cacheLocalSymbolsLimitation,"Cache header does not expose local-symbol metadata.");
    result->cacheBigEndian = ctx.bigEndian; result->symbolCount = ctx.nsyms;
    result->imageAddress = ctx.imageAddress; result->imageCacheOffset = ctx.imageCacheOffset;
    fprintf(report, "symbol_count=%u symoff=0x%x stroff=0x%x strsize=%u\n",ctx.nsyms,ctx.symoff,ctx.stroff,ctx.strsize);
    for (i = 0U; i < ctx.nsyms; i++) {
        uint32_t strx, value; unsigned char type, sect; uint16_t desc; char name[PCDYLD_R85_NAME_BUFFER]; int nameValid;
        const char *role;
        if (!PCDyldR85ReadMachOSymbol(&ctx,i,&strx,&type,&sect,&desc,&value,name,sizeof(name),&nameValid,&readFailure)) {
            if (readFailure==PC_DYLD_FAIL_INPUT_IO) goto symbol_input_io;
            fprintf(report,"symbol[%u]=read_status=INVALID\n",i); result->invalidNameCount++; continue;
        }
        role = PCDyldR85SymbolRole(&ctx,i);
        if (strcmp(role,"LOCAL")==0) result->localSymbolCount++;
        else if (strcmp(role,"EXTERNAL_DEFINED")==0) result->externalDefinedCount++;
        else if (strcmp(role,"UNDEFINED")==0) result->undefinedCount++;
        else result->unpartitionedCount++;
        if (nameValid) result->validNameCount++; else result->invalidNameCount++;
        fprintf(report,"symbol[%u]=role=%s strx=%u name_status=%s name=%s type=0x%02x sect=%u desc=0x%04x value=0x%x\n",
            i,role,strx,nameValid?"VALID":"INVALID",nameValid?name:"<invalid>",(unsigned int)type,(unsigned int)sect,(unsigned int)desc,value);
    }
    if (ctx.haveDysymtab && ctx.nindirectsyms > 0U && ctx.nindirectsyms <= PCDYLD_R85_MAX_INDIRECT &&
        PCDyldR85TableSpanValid(ctx.indirectsymoff,(uint64_t)ctx.nindirectsyms*4ULL,ctx.cacheSize)) {
        result->indirectSymbolCount = ctx.nindirectsyms;
        result->indirectSymbolsComplete=1; result->indirectSymbolsLimitation[0]='\0';
        for (i=0U;i<ctx.nindirectsyms;i++) {
            unsigned char b[4]; uint32_t v; const char *kind; char name[PCDYLD_R85_NAME_BUFFER]; int nv;
            if(!PCDyldSeekRead(ctx.fd,(uint64_t)ctx.indirectsymoff+(uint64_t)i*4ULL,b,4,ctx.cacheSize)){fclose(report);unlink(temp);PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass,PC_DYLD_FAIL_INPUT_IO,"Could not read a retained symbol-analysis record.");PCDyldR85CloseContext(&ctx);return -1;} v=PCDyldReadU32(b,1); nv=0; name[0]='\0';
            if (v & PCDYLD_R85_INDIRECT_LOCAL) {kind="LOCAL"; result->indirectLocalCount++;}
            else if (v & PCDYLD_R85_INDIRECT_ABS) {kind="ABSOLUTE"; result->indirectAbsoluteCount++;}
            else if (v < ctx.nsyms) {uint32_t sx,val;unsigned char ty,se;uint16_t de;kind="SYMBOL";result->indirectExternalCount++;PCDyldR85ReadMachOSymbol(&ctx,v,&sx,&ty,&se,&de,&val,name,sizeof(name),&nv,&readFailure);if(readFailure==PC_DYLD_FAIL_INPUT_IO)goto symbol_input_io;}
            else {kind="INVALID_INDEX";result->indirectInvalidCount++;}
            fprintf(report,"indirect[%u]=value=0x%x indirect_kind=%s name=%s\n",i,v,kind,(nv?name:"<none>"));
        }
    }
    else if (ctx.haveDysymtab && ctx.nindirectsyms > 0U) {
        result->indirectInvalidCount = ctx.nindirectsyms;
        strcpy(result->indirectSymbolsLimitation,"Indirect-symbol table exceeds the bounded cache range.");
        fprintf(report,"indirect_status=OUTSIDE_BOUNDS count=%u\n",ctx.nindirectsyms);
    }
    /* Classic dyld cache local-symbol chunk, present only when the cache header is large enough. */
    if (ctx.mappingOffset >= 88U) {
        unsigned char ext[88];
        if (!PCDyldSeekRead(ctx.fd,0ULL,ext,sizeof(ext),ctx.cacheSize)) goto symbol_input_io;
        {
            uint64_t localOff=PCDyldReadU64(ext+72,1), localSize=PCDyldReadU64(ext+80,1);
            if (localOff==0ULL && localSize==0ULL) { result->cacheLocalSymbolsComplete=1; result->cacheLocalSymbolsLimitation[0]='\0'; }
            else strcpy(result->cacheLocalSymbolsLimitation,"Cache local-symbol metadata is malformed or outside its bounded chunk.");
            if (localOff != 0ULL && localSize >= 24ULL && PCDyldR85SpanValid(localOff,localSize,ctx.cacheSize)) {
                unsigned char info[24];
                if (!PCDyldSeekRead(ctx.fd,localOff,info,sizeof(info),ctx.cacheSize)) goto symbol_input_io;
                {
                    uint32_t no=PCDyldReadU32(info+0,1), nc=PCDyldReadU32(info+4,1), so=PCDyldReadU32(info+8,1), ss=PCDyldReadU32(info+12,1), eo=PCDyldReadU32(info+16,1), ec=PCDyldReadU32(info+20,1);
                    uint64_t nend=(uint64_t)no+(uint64_t)nc*12ULL, send=(uint64_t)so+ss, eend=(uint64_t)eo+(uint64_t)ec*12ULL;
                    if (nc<=PCDYLD_R85_MAX_SYMBOLS && ec<=PCDYLD_MAX_IMAGES && nend<=localSize && send<=localSize && eend<=localSize) {
                        result->cacheLocalSymbolsPresent=1; result->cacheLocalSymbolsEntryCount=ec;
                        result->cacheLocalSymbolsComplete=1; result->cacheLocalSymbolsLimitation[0]='\0';
                        fprintf(report,"cache_local_symbols=present offset=0x%llx size=%llu nlist_count=%u entries_count=%u\n",(unsigned long long)localOff,(unsigned long long)localSize,nc,ec);
                        for(i=0U;i<ec;i++) {
                            unsigned char er[12]; uint32_t dylibOff,start,count,j;
                            if(!PCDyldSeekRead(ctx.fd,localOff+eo+(uint64_t)i*12ULL,er,12,ctx.cacheSize)){fclose(report);unlink(temp);PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass,PC_DYLD_FAIL_INPUT_IO,"Could not read a retained symbol-analysis record.");PCDyldR85CloseContext(&ctx);return -1;} dylibOff=PCDyldReadU32(er,1);start=PCDyldReadU32(er+4,1);count=PCDyldReadU32(er+8,1);
                            fprintf(report,"cache_local_entry[%u]=dylib_offset=0x%x start=%u count=%u attributed=%s\n",i,dylibOff,start,count,((uint64_t)dylibOff==ctx.imageCacheOffset)?"YES":"NO");
                            if ((uint64_t)dylibOff==ctx.imageCacheOffset && (start>nc || count>nc-start)) {
                                result->cacheLocalSymbolsComplete=0;
                                strcpy(result->cacheLocalSymbolsLimitation,"An image-local symbol range exceeds the bounded table.");
                            }
                            if ((uint64_t)dylibOff==ctx.imageCacheOffset && start<=nc && count<=nc-start) {
                                for(j=0U;j<count;j++) {
                                    unsigned char nr[12]; uint32_t sx; char name[PCDYLD_R85_NAME_BUFFER]; int nv=0;
                                    if(!PCDyldSeekRead(ctx.fd,localOff+no+(uint64_t)(start+j)*12ULL,nr,12,ctx.cacheSize)){fclose(report);unlink(temp);PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass,PC_DYLD_FAIL_INPUT_IO,"Could not read a retained symbol-analysis record.");PCDyldR85CloseContext(&ctx);return -1;} sx=PCDyldReadU32(nr,1); name[0]='\0';
                                    if(sx<ss) { nv=PCDyldR85ReadCStringWithin(ctx.fd,localOff+so+sx,localOff+so+ss,name,sizeof(name),ctx.cacheSize,&readFailure); if(readFailure==PC_DYLD_FAIL_INPUT_IO) goto symbol_input_io; }
                                    result->cacheLocalSymbolsAttributedCount++; if(nv) result->cacheLocalSymbolsValidNameCount++;
                                    fprintf(report,"cache_local_symbol[%u]=name_status=%s name=%s strx=%u value=0x%x\n",j,nv?"VALID":"INVALID",nv?name:"<invalid>",sx,PCDyldReadU32(nr+8,1));
                                }
                            }
                        }
                    }
                    else fprintf(report,"cache_local_symbols=malformed_or_outside_chunk\n");
                }
            }
            else fprintf(report,"cache_local_symbols=not_present\n");
        }
    }
    else fprintf(report,"cache_local_symbols=header_does_not_expose_local_symbol_fields\n");
    if(!PCDyldFinalizeReport(report,temp) || (publication=PCDyldPublishOutput(temp,reportPath))!=1){unlink(temp);PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass, PC_DYLD_FAIL_OUTPUT_IO, PCDyldPublicationError(publication,"Could not atomically publish the symbol report."));PCDyldR85CloseContext(&ctx);return -1;}
    result->analysisValid=1; /* W1-16-005 */
    PCDyldR85CloseContext(&ctx); return 0;
symbol_input_io:
    fclose(report); unlink(temp); PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass,PC_DYLD_FAIL_INPUT_IO,"Could not read a retained symbol-analysis record."); PCDyldR85CloseContext(&ctx); return -1;
}

static int PCDyldR85IsObjCSection(const struct PCDyldR85Section *sec)
{
    if (strcmp(sec->segmentName, "__OBJC") == 0) return 1;
    if (strncmp(sec->name, "__objc_", 7) == 0) return 1;
    if (strcmp(sec->name, "__message_refs") == 0 || strcmp(sec->name, "__cls_refs") == 0 ||
        strcmp(sec->name, "__protocol_refs") == 0 || strcmp(sec->name, "__module_info") == 0 ||
        strcmp(sec->name, "__class") == 0 || strcmp(sec->name, "__meta_class") == 0 ||
        strcmp(sec->name, "__category") == 0 || strcmp(sec->name, "__protocol") == 0 ||
        strcmp(sec->name, "__inst_meth") == 0 || strcmp(sec->name, "__cls_meth") == 0)
        return 1;
    return 0;
}

static int PCDyldR85ObjCPointerTableKind(const char *name, int *selectorCanonicalization)
{
    *selectorCanonicalization = 0;
    if (strcmp(name, "__objc_selrefs") == 0 || strcmp(name, "__message_refs") == 0) {
        *selectorCanonicalization = 1; return 1;
    }
    if (strcmp(name, "__objc_classrefs") == 0 || strcmp(name, "__objc_superrefs") == 0 ||
        strcmp(name, "__objc_protorefs") == 0 || strcmp(name, "__objc_classlist") == 0 ||
        strcmp(name, "__objc_nlclslist") == 0 || strcmp(name, "__objc_catlist") == 0 ||
        strcmp(name, "__objc_nlcatlist") == 0 || strcmp(name, "__objc_protolist") == 0 ||
        strcmp(name, "__cls_refs") == 0 || strcmp(name, "__protocol_refs") == 0)
        return 1;
    return 0;
}

static const char *PCDyldR85PointerOwnership(const struct PCDyldR85Context *ctx, uint32_t value)
{
    if (value == 0U) return "ZERO";
    if (PCDyldR85ImageOwnsAddress(ctx, value)) return "IMAGE_OWNED";
    if (PCDyldR85CacheOwnsAddress(ctx, value)) return "CACHE_EXTERNAL";
    return "OUTSIDE_CACHE";
}

int PCDyldSharedCacheAnalyzeObjCUniquing(const char *cachePath, const char *imagePath,
                                         const char *reportPath,
                                         PCDyldSharedCacheObjCUniquingAnalysisResult *result)
{
    int publication=0;
    struct PCDyldR85Context ctx;
    char error[256];
    char temp[PATH_MAX];
    FILE *report;
    uint32_t i;
    if (result == NULL) return -1;
    memset(result, 0, sizeof(*result));
    if (reportPath == NULL || strlen(reportPath) + 40U >= sizeof(temp)) {
        PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass, PC_DYLD_FAIL_OUTPUT_IO, "Objective-C report path is invalid or too long."); return -1;
    }
    error[0]='\0';
    if (!PCDyldR85OpenContext(cachePath,imagePath,&ctx,error,sizeof(error),&result->failureClass)) {
        PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass,result->failureClass,error); return -1;
    }
    sprintf(temp,"%s.tmp-%ld",reportPath,(long)getpid()); unlink(temp);
    report=PCDyldOpenExclusiveOutputStream(temp);
    if(!report){PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass, PC_DYLD_FAIL_OUTPUT_IO, "Could not create the Objective-C report.");PCDyldR85CloseContext(&ctx);return -1;}
    fprintf(report,"Pantheon Code Binary Lab PPC Objective-C cache-uniquing analysis\nanalysis_status=OBJC_UNIQUING_ANALYSIS_ONLY_NO_CANDIDATE\ncandidate_created=NO\nsource_cache_modified=NO\nsource_cache=%s\nimage_path=%s\n",cachePath,imagePath);
    result->cacheBigEndian=ctx.bigEndian; result->imageAddress=ctx.imageAddress; result->imageCacheOffset=ctx.imageCacheOffset;
    for(i=0U;i<ctx.sectionCount;i++) {
        const struct PCDyldR85Section *sec=&ctx.sections[i];
        int selectorUniquing, pointerTable;
        uint32_t words,j;
        if(!PCDyldR85IsObjCSection(sec)) continue;
        result->objcSectionCount++;
        pointerTable=PCDyldR85ObjCPointerTableKind(sec->name,&selectorUniquing);
        fprintf(report,"objc_section[%u]=segment=%s section=%s vmaddr=0x%x size=%u source_status=%s semantic_kind=%s\n",
            i,sec->segmentName,sec->name,sec->address,sec->size,sec->sourceValid?"VALID":"UNAVAILABLE",pointerTable?"POINTER_TABLE":"STRUCTURED_OR_OPAQUE");
        if(!sec->sourceValid || (uint64_t)sec->size > PCDYLD_MAX_OUTPUT_BYTES) {result->malformedSectionCount++;continue;}
        words=sec->size/4U;
        if(pointerTable) {
            result->pointerTableSectionCount++;
            if((sec->size%4U)!=0U) result->malformedSectionCount++;
            for(j=0U;j<words;j++) {
                unsigned char b[4]; uint32_t v; const char *own; const char *canon;
                if(!PCDyldSeekRead(ctx.fd,sec->sourceOffset+(uint64_t)j*4ULL,b,4,ctx.cacheSize)){fclose(report);unlink(temp);PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass,PC_DYLD_FAIL_INPUT_IO,"Could not read a retained Objective-C section.");PCDyldR85CloseContext(&ctx);return -1;}
                v=PCDyldReadU32(b,1); own=PCDyldR85PointerOwnership(&ctx,v); result->pointerSlotCount++;
                if(strcmp(own,"ZERO")==0) result->zeroPointerCount++;
                else if(strcmp(own,"IMAGE_OWNED")==0) result->imageOwnedPointerCount++;
                else if(strcmp(own,"CACHE_EXTERNAL")==0) result->cacheExternalPointerCount++;
                else result->outsideCachePointerCount++;
                if(selectorUniquing && strcmp(own,"CACHE_EXTERNAL")==0) {canon="PROVED_POINTER_TABLE_EXTERNAL";result->provedUniquedPointerCount++;}
                else if(strcmp(own,"CACHE_EXTERNAL")==0) canon="EXTERNAL_POINTER_NOT_PROVEN_UNIQUING";
                else canon="NO_CACHE_EXTERNAL_CANONICALIZATION";
                fprintf(report,"pointer_slot=section=%s slot=%u address=0x%x value=0x%x ownership=%s canonicalization=%s\n",
                    sec->name,j,sec->address+j*4U,v,own,canon);
            }
        }
        else {
            for(j=0U;j<words;j++) {
                unsigned char b[4]; uint32_t v; const char *own;
                if(!PCDyldSeekRead(ctx.fd,sec->sourceOffset+(uint64_t)j*4ULL,b,4,ctx.cacheSize)){fclose(report);unlink(temp);PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass,PC_DYLD_FAIL_INPUT_IO,"Could not read a retained Objective-C section.");PCDyldR85CloseContext(&ctx);return -1;}
                v=PCDyldReadU32(b,1); if(v==0U)continue; own=PCDyldR85PointerOwnership(&ctx,v);
                if(strcmp(own,"IMAGE_OWNED")==0 || strcmp(own,"CACHE_EXTERNAL")==0) {
                    result->structuredCandidatePointerCount++;
                    fprintf(report,"structured_candidate=section=%s word=%u address=0x%x value=0x%x ownership=%s canonicalization=NOT_PROVED_STRUCTURED_WORD\n",
                        sec->name,j,sec->address+j*4U,v,own);
                }
            }
        }
    }
    fprintf(report,"summary=objc_sections=%u pointer_tables=%u pointer_slots=%u image_owned=%u cache_external=%u outside_cache=%u zero=%u proved_uniqued=%u structured_candidates=%u malformed_sections=%u\n",
        result->objcSectionCount,result->pointerTableSectionCount,result->pointerSlotCount,result->imageOwnedPointerCount,result->cacheExternalPointerCount,result->outsideCachePointerCount,result->zeroPointerCount,result->provedUniquedPointerCount,result->structuredCandidatePointerCount,result->malformedSectionCount);
    if(!PCDyldFinalizeReport(report,temp) || (publication=PCDyldPublishOutput(temp,reportPath))!=1){unlink(temp);PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass, PC_DYLD_FAIL_OUTPUT_IO, PCDyldPublicationError(publication,"Could not atomically publish the Objective-C report."));PCDyldR85CloseContext(&ctx);return -1;}
    result->analysisValid=1; /* W1-16-005 */
    PCDyldR85CloseContext(&ctx); return 0;
}

static int PCDyldR85ReadSLEB128Bounded(const unsigned char *bytes, uint64_t length,
                                       uint64_t *cursor, int64_t *value)
{
    /* LT (F3b-004/W1-16-004): accumulate in uint64_t; a signed shift into bit 63 was undefined behaviour. */
    uint64_t result = 0U;
    unsigned int shift = 0U;
    unsigned char byte = 0U;
    while (*cursor < length && shift < 64U) {
        byte = bytes[*cursor]; (*cursor)++;
        result |= ((uint64_t)(byte & 0x7fU)) << shift;
        shift += 7U;
        if ((byte & 0x80U) == 0U) {
            if (shift < 64U && (byte & 0x40U)) result |= (~(uint64_t)0) << shift;
            memcpy(value, &result, sizeof *value);   /* two's-complement bit pattern, no implementation-defined conversion */
            return 1;
        }
    }
    return 0;
}

static int PCDyldR85ReadStreamCString(const unsigned char *bytes, uint64_t length,
                                      uint64_t *cursor, char *out, size_t outSize)
{
    size_t i=0U;
    if(outSize==0U)return 0;
    while(*cursor<length && i+1U<outSize){unsigned char c=bytes[*cursor];(*cursor)++;if(c==0U){out[i]='\0';return 1;}out[i++]=(c>=0x20U&&c<=0x7eU)?(char)c:'?';}
    out[(i<outSize)?i:outSize-1U]='\0'; return 0;
}

static void PCDyldR85DecodeRelocationWord(uint32_t word, uint32_t *symbolnum,
                                         uint32_t *pcrel, uint32_t *length,
                                         uint32_t *isExtern, uint32_t *type)
{
    if(symbolnum)*symbolnum=(word>>8)&0x00ffffffU;
    if(pcrel)*pcrel=(word>>7)&1U;
    if(length)*length=(word>>5)&3U;
    if(isExtern)*isExtern=(word>>4)&1U;
    if(type)*type=word&0x0fU;
}

static int PCDyldR85RelocationOffsetIsDysymtabOwned(const struct PCDyldR85Context *ctx,
                                                      uint64_t recordOffset)
{
    uint64_t extEnd = (uint64_t)ctx->extreloff + (uint64_t)ctx->nextrel * 8ULL;
    uint64_t locEnd = (uint64_t)ctx->locreloff + (uint64_t)ctx->nlocrel * 8ULL;
    if (!ctx->haveDysymtab) return 0;
    if (ctx->nextrel > 0U && recordOffset >= (uint64_t)ctx->extreloff && recordOffset < extEnd) return 1;
    if (ctx->nlocrel > 0U && recordOffset >= (uint64_t)ctx->locreloff && recordOffset < locEnd) return 1;
    return 0;
}

static int PCDyldR85ReportRelocations(const struct PCDyldR85Context *ctx, FILE *report,
                                      uint32_t offset, uint32_t count, const char *source,
                                      int skipDysymtabAliasedRecords,
                                      uint64_t *unclaimedFileBytes,
                                      PCDyldSharedCacheFixupAnalysisResult *result)
{
    PCDyldFailureClass readFailure=PC_DYLD_FAIL_ABSENT;
    uint32_t i;
    if(count==0U)return 1;
    if(count>PCDYLD_R85_MAX_RELOCS || !PCDyldR85TableSpanValid(offset,(uint64_t)count*8ULL,ctx->cacheSize)){result->unsupportedOrUnresolvedCount+=count;fprintf(report,"relocation_source=%s status=OUTSIDE_BOUNDS count=%u\n",source,count);PCDYLD_R85_ABANDON(report,source,"OUTSIDE_BOUNDS",(uint64_t)count*8ULL);return 1;}
    /* DY-01 / W1-16-010 (A1 input validity, not a budget): the relocation tables of one image are distinct regions of the file (a
     * section table that aliases the LC_DYSYMTAB records is the one sharing the format allows, and it is far smaller than the file),
     * so together they cannot exceed the file.  Tables that would are re-pointing at the same bytes (10 sections x 40000 records of
     * one table re-emitted 400000 report lines); such a table is accounted as unresolved, not re-reported.  The report and the work
     * stay linear in the input. */
    if(unclaimedFileBytes!=NULL){if((uint64_t)count*8ULL>*unclaimedFileBytes){result->unsupportedOrUnresolvedCount+=count;fprintf(report,"relocation_source=%s status=OVERLAPS_OTHER_RELOCATION_TABLES count=%u\n",source,count);PCDYLD_R85_ABANDON(report,source,"OVERLAPS_OTHER_RELOCATION_TABLES",(uint64_t)count*8ULL);return 1;}*unclaimedFileBytes-=(uint64_t)count*8ULL;}
    for(i=0U;i<count;i++){
        uint64_t recordOffset=(uint64_t)offset+(uint64_t)i*8ULL;
        unsigned char r[8];uint32_t addr,word,sym,pcrel,len,ext,type;char name[PCDYLD_R85_NAME_BUFFER];int nv=0;
        if(skipDysymtabAliasedRecords && PCDyldR85RelocationOffsetIsDysymtabOwned(ctx,recordOffset)){
            fprintf(report,"relocation_alias=source=%s index=%u cache_offset=0x%llx alias_of=LC_DYSYMTAB status=NOT_DOUBLE_COUNTED\n",source,i,(unsigned long long)recordOffset);
            continue;
        }
        if(!PCDyldSeekRead(ctx->fd,recordOffset,r,8,ctx->cacheSize)){PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass,PC_DYLD_FAIL_INPUT_IO,"Could not read a retained relocation record.");return 0;}
        addr=PCDyldReadU32(r,1);word=PCDyldReadU32(r+4,1);PCDyldR85DecodeRelocationWord(word,&sym,&pcrel,&len,&ext,&type);result->relocationRecordCount++;
        name[0]='\0';
        if(ext){uint32_t sx,val;unsigned char ty,se;uint16_t de;result->externalRelocationBindingCount++;if(sym<ctx->nsyms){PCDyldR85ReadMachOSymbol(ctx,sym,&sx,&ty,&se,&de,&val,name,sizeof(name),&nv,&readFailure);if(readFailure==PC_DYLD_FAIL_INPUT_IO){PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass,readFailure,"Could not read a relocation symbol.");return 0;}}}
        else result->localRelocationRebaseCount++;
        if(ext && (!nv || name[0]=='\0')) {
            result->unsupportedOrUnresolvedCount++;
            fprintf(report,"relocation_identity=source=%s index=%u status=UNRESOLVED reason=%s\n",source,i,
                (!ctx->haveSymtab ? "SYMBOL_TABLE_UNAVAILABLE" : (sym>=ctx->nsyms ? "SYMBOL_INDEX_OUTSIDE_TABLE" : "SYMBOL_NAME_UNAVAILABLE_OR_EMPTY")));
        }
        fprintf(report,"relocation=source=%s index=%u r_address=0x%x symbol_or_section=%u pcrel=%u length=%u extern=%u ppc_type=%u fixup_class=%s name=%s\n",source,i,addr,sym,pcrel,len,ext,type,ext?((nv && name[0]!='\0')?"EXTERNAL_BINDING":"EXTERNAL_BINDING_UNRESOLVED"):"INTERNAL_REBASE",(nv && name[0]!='\0')?name:"<none>");
    }
    return 1;
}

/* DY-01 / W3G5-02 (A1 input validity, not a budget): an indirect-pointer or stub section's slot j names indirect-table entry
 * reserved1+j, so only the first PCDyldR85IndirectSlotsInTable slots can name an entry at all; the remaining slots are invalid by
 * construction and are accounted arithmetically (the counters are exactly those of the former per-slot loop, which ran up to 2^32
 * iterations for a 4 GiB section size claimed by a 12 KiB file).  In a well-formed image the sections' slot ranges partition the
 * indirect table, so their in-table slots cannot together exceed nindirectsyms; a section that would is overlapping another's
 * entries and is reported as such rather than re-reported (the overlap is what let one table be re-emitted per section). */
static uint64_t PCDyldR85IndirectSlotsInTable(const struct PCDyldR85Context *ctx, const struct PCDyldR85Section *sec, uint64_t slots)
{
    uint64_t inTable;
    if ((uint64_t)sec->reserved1 >= (uint64_t)ctx->nindirectsyms) return 0ULL;
    inTable = (uint64_t)ctx->nindirectsyms - (uint64_t)sec->reserved1;
    return (inTable < slots) ? inTable : slots;
}

static int PCDyldR85ReportIndirectSites(const struct PCDyldR85Context *ctx, FILE *report,
                                        PCDyldSharedCacheFixupAnalysisResult *result)
{
    PCDyldFailureClass readFailure=PC_DYLD_FAIL_ABSENT;
    uint32_t i;
    uint64_t unclaimedEntries;
    if(!ctx->haveDysymtab||ctx->nindirectsyms==0U)return 1;
    if(ctx->nindirectsyms>PCDYLD_R85_MAX_INDIRECT||!PCDyldR85TableSpanValid(ctx->indirectsymoff,(uint64_t)ctx->nindirectsyms*4ULL,ctx->cacheSize)){result->unsupportedOrUnresolvedCount+=ctx->nindirectsyms;fprintf(report,"indirect_table status=OUTSIDE_BOUNDS count=%u\n",ctx->nindirectsyms);PCDYLD_R85_ABANDON(report,"LC_DYSYMTAB.indirectsym","OUTSIDE_BOUNDS",(uint64_t)ctx->nindirectsyms*4ULL);return 1;}
    unclaimedEntries=(uint64_t)ctx->nindirectsyms;
    for(i=0U;i<ctx->sectionCount;i++){
        const struct PCDyldR85Section *sec=&ctx->sections[i];uint32_t kind=sec->flags&0xffU;uint32_t unit,count,j;uint64_t inTable,beyond;
        if(kind!=0x6U&&kind!=0x7U&&kind!=0x8U)continue;
        unit=(kind==0x8U)?sec->reserved2:4U;if(unit==0U){result->unsupportedOrUnresolvedCount++;continue;}count=sec->size/unit;
        inTable=PCDyldR85IndirectSlotsInTable(ctx,sec,(uint64_t)count);beyond=(uint64_t)count-inTable;   /* DY-01 */
        if(beyond>0ULL){result->indirectSiteCount+=beyond;result->indirectInvalidCount+=beyond;result->unsupportedOrUnresolvedCount+=beyond;
            fprintf(report,"indirect_section=section=%s status=SLOTS_BEYOND_INDIRECT_TABLE slots=%llu\n",sec->name,(unsigned long long)beyond);}
        if(inTable>unclaimedEntries){result->indirectSiteCount+=inTable;result->indirectInvalidCount+=inTable;result->unsupportedOrUnresolvedCount+=inTable;
            fprintf(report,"indirect_section=section=%s status=OVERLAPS_INDIRECT_ENTRIES_OF_ANOTHER_SECTION slots=%llu\n",sec->name,(unsigned long long)inTable);continue;}
        unclaimedEntries-=inTable;
        for(j=0U;(uint64_t)j<inTable;j++){
            uint64_t idx64=(uint64_t)sec->reserved1+(uint64_t)j;uint32_t idx;unsigned char b[4];uint32_t v;const char*ik;char name[PCDYLD_R85_NAME_BUFFER];int nv=0; /* W1-16-011: no uint32 wrap */
            result->indirectSiteCount++;
            idx=(uint32_t)idx64;
            if (!PCDyldSeekRead(ctx->fd, (uint64_t)ctx->indirectsymoff + (uint64_t)idx * 4ULL, b, 4, ctx->cacheSize)) {PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass,PC_DYLD_FAIL_INPUT_IO,"Could not read a retained indirect-symbol entry.");return 0;}
            v = PCDyldReadU32(b, 1);
            name[0] = '\0';
            if(v&PCDYLD_R85_INDIRECT_LOCAL){ik="LOCAL";result->indirectLocalCount++;}
            else if(v&PCDYLD_R85_INDIRECT_ABS){ik="ABSOLUTE";result->indirectAbsoluteCount++;}
            else if(v<ctx->nsyms){uint32_t sx,val;unsigned char ty,se;uint16_t de;ik="EXTERNAL_SYMBOL";result->indirectExternalBindingCount++;PCDyldR85ReadMachOSymbol(ctx,v,&sx,&ty,&se,&de,&val,name,sizeof(name),&nv,&readFailure);if(readFailure==PC_DYLD_FAIL_INPUT_IO){PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass,readFailure,"Could not read an indirect symbol.");return 0;}}
            else{ik="INVALID_INDEX";result->indirectInvalidCount++;result->unsupportedOrUnresolvedCount++;}
            fprintf(report,"indirect_site=section=%s address=0x%x indirect_index=%u value=0x%x indirect_kind=%s fixup_class=%s name=%s\n",sec->name,sec->address+j*unit,idx,v,ik,(strcmp(ik,"EXTERNAL_SYMBOL")==0)?"EXTERNAL_BINDING":((strcmp(ik,"LOCAL")==0)?"INTERNAL_REBASE":"NO_DYNAMIC_BIND"),nv?name:"<none>");
        }
    }
    return 1;
}

/* W2P6-02: segment offsets accumulate untrusted ULEB128 values.  The add saturates (a saturated offset never fits any segment), and
 * the fit test is written so that neither the 4-byte slot nor the offset can wrap at 2^64 or be truncated to 32 bits. */
static void PCDyldR85SegAdd(uint64_t *segOff, uint64_t add)
{
    if (add > 0xffffffffffffffffULL - *segOff) *segOff = 0xffffffffffffffffULL;
    else *segOff += add;
}
static int PCDyldR85SegFits(uint64_t segOff, uint32_t vmsize)
{
    return segOff <= (uint64_t)vmsize && (uint64_t)vmsize - segOff >= 4ULL;
}

static int PCDyldR85ParseRebaseStream(const struct PCDyldR85Context *ctx, FILE *report,
                                      uint32_t offset, uint32_t size,
                                      PCDyldSharedCacheFixupAnalysisResult *result)
{
    unsigned char *bytes;uint64_t c=0ULL;uint32_t seg=0U;uint64_t segOff=0ULL;uint32_t type=0U;uint32_t actions=0U;int abandoned=0;
    if (size == 0U) return 1;
    if (size > PCDYLD_R85_MAX_STREAM_BYTES || !PCDyldR85TableSpanValid(offset, size, ctx->cacheSize)) {
        result->unsupportedOrUnresolvedCount++;
        PCDYLD_R85_ABANDON(report,"REBASE","OUTSIDE_BOUNDS_OR_OVERSIZE",size);
        return 1;
    }
    bytes=(unsigned char*)malloc(size);if(!bytes){PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass,PC_DYLD_FAIL_ALLOCATION,"Could not allocate the bounded rebase stream buffer.");return 0;}if(!PCDyldSeekRead(ctx->fd,offset,bytes,size,ctx->cacheSize)){free(bytes);PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass,PC_DYLD_FAIL_INPUT_IO,"Could not read the retained rebase stream.");return 0;}
    while(c<size){unsigned char op=bytes[c++],code=op&0xf0U,imm=op&0x0fU;uint64_t u=0ULL,u2=0ULL,n=0ULL,k;
        if(code==0x00U)break;
        else if(code==0x10U)type=imm;
        else if(code==0x20U){seg=imm;if(!PCDyldReadULEB128Bounded(bytes,size,&c,&segOff)){result->unsupportedOrUnresolvedCount++;abandoned=1;break;}}
        else if(code==0x30U){if(!PCDyldReadULEB128Bounded(bytes,size,&c,&u)){result->unsupportedOrUnresolvedCount++;abandoned=1;break;}PCDyldR85SegAdd(&segOff,u);}
        else if(code==0x40U)PCDyldR85SegAdd(&segOff,(uint64_t)imm*4ULL);
        else if(code==0x50U)n=imm;
        else if(code==0x60U){if(!PCDyldReadULEB128Bounded(bytes,size,&c,&n)){result->unsupportedOrUnresolvedCount++;abandoned=1;break;}}
        else if(code==0x70U){n=1;if(!PCDyldReadULEB128Bounded(bytes,size,&c,&u)){result->unsupportedOrUnresolvedCount++;abandoned=1;break;}u2=u;}
        else if(code==0x80U){if(!PCDyldReadULEB128Bounded(bytes,size,&c,&n)||!PCDyldReadULEB128Bounded(bytes,size,&c,&u)){result->unsupportedOrUnresolvedCount++;abandoned=1;break;}u2=u;}
        else{result->unsupportedOrUnresolvedCount++;abandoned=1;break;}
        if(n>0ULL){if(n>PCDYLD_R85_MAX_FIXUP_ACTIONS-actions){result->unsupportedOrUnresolvedCount++;abandoned=1;break;}for(k=0ULL;k<n;k++){if(seg>=ctx->segmentCount||!PCDyldR85SegFits(segOff,ctx->segments[seg].vmsize)){result->unsupportedOrUnresolvedCount++;}else{fprintf(report,"dyld_rebase=segment=%u address=0x%llx type=%u fixup_class=INTERNAL_REBASE\n",seg,(unsigned long long)((uint64_t)ctx->segments[seg].vmaddr+segOff),type);result->dyldRebaseActionCount++;}actions++;PCDyldR85SegAdd(&segOff,4ULL);if(code==0x80U)PCDyldR85SegAdd(&segOff,u2);}if(code==0x70U)PCDyldR85SegAdd(&segOff,u2);}
    }
    if(abandoned)PCDYLD_R85_ABANDON(report,"REBASE","UNDECODABLE_OPCODE_OR_BUDGET",(uint64_t)size-c);
    free(bytes);return 1;
}

static int PCDyldR85ParseBindStream(const struct PCDyldR85Context *ctx, FILE *report,
                                    uint32_t offset,uint32_t size,const char *streamName,
                                    uint32_t *actionCounter,
                                    PCDyldSharedCacheFixupAnalysisResult *result,int lazy)
{
    unsigned char *bytes;uint64_t c=0ULL;uint32_t seg=0U;uint64_t segOff=0ULL;int ordinal=0;uint32_t type=1U;int64_t addend=0;char symbol[PCDYLD_R85_NAME_BUFFER];uint32_t actions=0U;
    int abandoned=0;symbol[0]='\0';if(size==0U)return 1;if(size>PCDYLD_R85_MAX_STREAM_BYTES||!PCDyldR85TableSpanValid(offset,size,ctx->cacheSize)){result->unsupportedOrUnresolvedCount++;PCDYLD_R85_ABANDON(report,streamName,"OUTSIDE_BOUNDS_OR_OVERSIZE",size);return 1;}bytes=(unsigned char*)malloc(size);if(!bytes){PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass,PC_DYLD_FAIL_ALLOCATION,"Could not allocate the bounded bind stream buffer.");return 0;}if(!PCDyldSeekRead(ctx->fd,offset,bytes,size,ctx->cacheSize)){free(bytes);PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass,PC_DYLD_FAIL_INPUT_IO,"Could not read the retained bind stream.");return 0;}
    while(c<size){unsigned char op=bytes[c++],code=op&0xf0U,imm=op&0x0fU;uint64_t u=0ULL,n=0ULL,skip=0ULL,k;int64_t sv;
        if(code==0x00U){if(lazy&&c<size){seg=0;segOff=0;ordinal=0;type=1;addend=0;symbol[0]='\0';continue;}break;}
        else if(code==0x10U)ordinal=(int)imm;
        else if(code==0x20U){if(!PCDyldReadULEB128Bounded(bytes,size,&c,&u)){result->unsupportedOrUnresolvedCount++;abandoned=1;break;}ordinal=(int)u;}
        else if(code==0x30U)ordinal=(imm==0U)?0:(int)(int8_t)(0xf0U|imm);
        else if(code==0x40U){if(!PCDyldR85ReadStreamCString(bytes,size,&c,symbol,sizeof(symbol))){result->unsupportedOrUnresolvedCount++;abandoned=1;break;}}
        else if(code==0x50U)type=imm;
        else if(code==0x60U){if(!PCDyldR85ReadSLEB128Bounded(bytes,size,&c,&sv)){result->unsupportedOrUnresolvedCount++;abandoned=1;break;}addend=sv;}
        else if(code==0x70U){seg=imm;if(!PCDyldReadULEB128Bounded(bytes,size,&c,&segOff)){result->unsupportedOrUnresolvedCount++;abandoned=1;break;}}
        else if(code==0x80U){if(!PCDyldReadULEB128Bounded(bytes,size,&c,&u)){result->unsupportedOrUnresolvedCount++;abandoned=1;break;}PCDyldR85SegAdd(&segOff,u);}
        else if(code==0x90U)n=1ULL;
        else if(code==0xa0U){n=1ULL;if(!PCDyldReadULEB128Bounded(bytes,size,&c,&u)){result->unsupportedOrUnresolvedCount++;abandoned=1;break;}skip=u;}
        else if(code==0xb0U){n=1ULL;skip=(uint64_t)imm*4ULL;}
        else if(code==0xc0U){if(!PCDyldReadULEB128Bounded(bytes,size,&c,&n)||!PCDyldReadULEB128Bounded(bytes,size,&c,&skip)){result->unsupportedOrUnresolvedCount++;abandoned=1;break;}}
        else{result->unsupportedOrUnresolvedCount++;abandoned=1;break;}
        if(n>0ULL){if(n>PCDYLD_R85_MAX_FIXUP_ACTIONS-actions){result->unsupportedOrUnresolvedCount++;abandoned=1;break;}for(k=0ULL;k<n;k++){if(seg>=ctx->segmentCount||!PCDyldR85SegFits(segOff,ctx->segments[seg].vmsize)||symbol[0]=='\0'){result->unsupportedOrUnresolvedCount++;}else{fprintf(report,"dyld_bind=stream=%s segment=%u address=0x%llx ordinal=%d symbol=%s type=%u addend=%lld fixup_class=EXTERNAL_BINDING\n",streamName,seg,(unsigned long long)((uint64_t)ctx->segments[seg].vmaddr+segOff),ordinal,symbol,type,(long long)addend);(*actionCounter)++;}actions++;PCDyldR85SegAdd(&segOff,4ULL+skip);}}
    }
    if(abandoned)PCDYLD_R85_ABANDON(report,streamName,"UNDECODABLE_OPCODE_OR_BUDGET",(uint64_t)size-c);
    free(bytes);return 1;
}

int PCDyldSharedCacheAnalyzeFixups(const char *cachePath,const char *imagePath,
                                   const char *reportPath,
                                   PCDyldSharedCacheFixupAnalysisResult *result)
{
    int publication=0;
    struct PCDyldR85Context ctx;char error[256],temp[PATH_MAX];FILE*report;uint32_t i;uint64_t unclaimedRelocationBytes;
    if (result == NULL) return -1;
    memset(result, 0, sizeof(*result));
    if (reportPath == NULL || strlen(reportPath) + 40U >= sizeof(temp)) {
        PCDyldR85SetMessage(result->errorMessage, sizeof(result->errorMessage), &result->failureClass, PC_DYLD_FAIL_OUTPUT_IO, "fixup report path is invalid or too long.");
        return -1;
    }
    error[0]='\0';if(!PCDyldR85OpenContext(cachePath,imagePath,&ctx,error,sizeof(error),&result->failureClass)){PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass,result->failureClass,error);return -1;}
    sprintf(temp,"%s.tmp-%ld",reportPath,(long)getpid());unlink(temp);report=PCDyldOpenExclusiveOutputStream(temp);if(!report){PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass,PC_DYLD_FAIL_OUTPUT_IO,"Could not create the fixup report.");PCDyldR85CloseContext(&ctx);return -1;}
    fprintf(report,"Pantheon Code Binary Lab PPC rebase/binding fixup analysis\nanalysis_status=FIXUP_ANALYSIS_ONLY_NO_CANDIDATE\ncandidate_created=NO\nsource_cache_modified=NO\nsource_cache=%s\nimage_path=%s\n",cachePath,imagePath);result->cacheBigEndian=ctx.bigEndian;result->imageAddress=ctx.imageAddress;result->imageCacheOffset=ctx.imageCacheOffset;
    unclaimedRelocationBytes=ctx.cacheSize;   /* DY-01 */
    if(ctx.haveDysymtab){if(!PCDyldR85ReportRelocations(&ctx,report,ctx.extreloff,ctx.nextrel,"LC_DYSYMTAB.extrel",0,&unclaimedRelocationBytes,result)||!PCDyldR85ReportRelocations(&ctx,report,ctx.locreloff,ctx.nlocrel,"LC_DYSYMTAB.locrel",0,&unclaimedRelocationBytes,result)){fclose(report);unlink(temp);PCDyldR85CloseContext(&ctx);PCDyldR85FailIfUnset(result->errorMessage,sizeof(result->errorMessage),&result->failureClass,PC_DYLD_FAIL_INPUT,"Could not decode the retained fixup evidence.");return -1;}}
    for(i=0U;i<ctx.sectionCount;i++){if(ctx.sections[i].relocationCount>0U&&!PCDyldR85ReportRelocations(&ctx,report,ctx.sections[i].relocationOffset,ctx.sections[i].relocationCount,ctx.sections[i].name,1,&unclaimedRelocationBytes,result)){fclose(report);unlink(temp);PCDyldR85CloseContext(&ctx);PCDyldR85FailIfUnset(result->errorMessage,sizeof(result->errorMessage),&result->failureClass,PC_DYLD_FAIL_INPUT,"Could not decode the retained fixup evidence.");return -1;}}
    if(!PCDyldR85ReportIndirectSites(&ctx,report,result)){fclose(report);unlink(temp);PCDyldR85CloseContext(&ctx);PCDyldR85FailIfUnset(result->errorMessage,sizeof(result->errorMessage),&result->failureClass,PC_DYLD_FAIL_INPUT,"Could not decode the retained fixup evidence.");return -1;}
    if(ctx.haveDyldInfo){if(!PCDyldR85ParseRebaseStream(&ctx,report,ctx.rebaseOff,ctx.rebaseSize,result)||!PCDyldR85ParseBindStream(&ctx,report,ctx.bindOff,ctx.bindSize,"BIND",&result->dyldBindActionCount,result,0)||!PCDyldR85ParseBindStream(&ctx,report,ctx.weakBindOff,ctx.weakBindSize,"WEAK_BIND",&result->dyldWeakBindActionCount,result,0)||!PCDyldR85ParseBindStream(&ctx,report,ctx.lazyBindOff,ctx.lazyBindSize,"LAZY_BIND",&result->dyldLazyBindActionCount,result,1)){fclose(report);unlink(temp);PCDyldR85CloseContext(&ctx);PCDyldR85FailIfUnset(result->errorMessage,sizeof(result->errorMessage),&result->failureClass,PC_DYLD_FAIL_INPUT,"Could not decode the retained fixup evidence.");return -1;}}
    fprintf(report,"summary=relocations=%u external_relocation_bindings=%u local_relocation_rebases=%u indirect_sites=%llu indirect_external=%llu indirect_local=%llu indirect_absolute=%llu dyld_rebases=%u dyld_binds=%u weak_binds=%u lazy_binds=%u unsupported_or_unresolved=%llu stream_parse_incomplete=%s abandoned_streams=%u abandoned_bytes=%llu\n",result->relocationRecordCount,result->externalRelocationBindingCount,result->localRelocationRebaseCount,(unsigned long long)result->indirectSiteCount,(unsigned long long)result->indirectExternalBindingCount,(unsigned long long)result->indirectLocalCount,(unsigned long long)result->indirectAbsoluteCount,result->dyldRebaseActionCount,result->dyldBindActionCount,result->dyldWeakBindActionCount,result->dyldLazyBindActionCount,(unsigned long long)result->unsupportedOrUnresolvedCount,result->streamParseIncomplete?"YES":"NO",result->abandonedStreamCount,(unsigned long long)result->abandonedStreamByteCount);
    if(!PCDyldFinalizeReport(report,temp)||(publication=PCDyldPublishOutput(temp,reportPath))!=1){unlink(temp);PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass, PC_DYLD_FAIL_OUTPUT_IO, PCDyldPublicationError(publication,"Could not atomically publish the fixup report."));PCDyldR85CloseContext(&ctx);return -1;}
    result->analysisValid=1; /* W1-16-005: valid only once the report is published */
    PCDyldR85CloseContext(&ctx);return 0;
}

/* strict PPC-to-PPC metadata correspondence/recovery. */
#define PCDYLD_R851_MAX_SECTION_BYTES (64U * 1024U * 1024U)
#define PCDYLD_R851_CLASS_NONE 0
#define PCDYLD_R851_CLASS_STRONG 1
#define PCDYLD_R851_CLASS_EXACT 2
#define PCDYLD_R852_CLASS_ANCHORED 3
/* W1-16-012: one place says what each byte class may claim. */
static const char *PCDyldR851ClassName(int cls)
{ return cls==PCDYLD_R851_CLASS_EXACT?"EXACT_BYTES":(cls==PCDYLD_R851_CLASS_STRONG?"STRONG_SAME_OFFSET":(cls==PCDYLD_R852_CLASS_ANCHORED?"UNIQUE_LOCAL_SITE":"NOT_CORRESPONDING")); }
static int PCDyldR851SameLayout(int cls) { return cls==PCDYLD_R851_CLASS_EXACT||cls==PCDYLD_R851_CLASS_STRONG; }
static void PCDyldR851ClassifyText(int cls,PCDyldSharedCacheMetadataCorrespondenceResult *result)
{
    if(cls==PCDYLD_R851_CLASS_EXACT) result->implementationCorrespondenceEstablished=1;
    else if(cls==PCDYLD_R851_CLASS_STRONG||cls==PCDYLD_R852_CLASS_ANCHORED) result->heuristicCorrespondenceObserved=1;
}
static void PCDyldR851ReportCorrespondence(FILE *report,const PCDyldSharedCacheMetadataCorrespondenceResult *result)
{
    fprintf(report,"implementation_correspondence=%s\n",result->implementationCorrespondenceEstablished?"ESTABLISHED":(result->heuristicCorrespondenceObserved?"HEURISTIC_ONLY":"NOT_ESTABLISHED"));
    if(!result->implementationCorrespondenceEstablished&&result->heuristicCorrespondenceObserved)
        fprintf(report,"correspondence_basis=__text is not byte-identical; recovered metadata below rests on heuristic correspondence and each line names its class\n");
}

struct PCDyldR851SectionPair {
    uint32_t targetIndex;
    uint32_t sourceIndex;
    int byteClass;
    uint32_t exactAnchors;
};

static int PCDyldR851SectionExecutable(const struct PCDyldR85Section *sec)
{
    uint32_t kind;
    if (sec == NULL) return 0;
    kind = sec->flags & 0xffU;
    if ((sec->flags & 0x80000000U) != 0U || (sec->flags & 0x00000400U) != 0U)
        return 1;
    if (kind == 0x8U || strcmp(sec->name, "__text") == 0 || strcmp(sec->name, "__stubs") == 0)
        return 1;
    return 0;
}

static int PCDyldR851ReadSection(const struct PCDyldR85Context *ctx,
                                 const struct PCDyldR85Section *sec,
                                 unsigned char **bytes)
{
    unsigned char *b;
    *bytes = NULL;
    if (sec->size == 0U) return 1;
    if (!sec->sourceValid || sec->size > PCDYLD_R851_MAX_SECTION_BYTES ||
        !PCDyldR85SpanValid(sec->sourceOffset, sec->size, ctx->cacheSize))
        return 0;
    b = (unsigned char *)malloc(sec->size);
    if (b == NULL) return 0;
    if (!PCDyldSeekRead(ctx->fd, sec->sourceOffset, b, sec->size, ctx->cacheSize)) {
        free(b); return 0;
    }
    *bytes = b;
    return 1;
}

static int PCDyldR851CompareSectionBytes(const struct PCDyldR85Context *target,
                                         const struct PCDyldR85Section *targetSec,
                                         const struct PCDyldR85Context *source,
                                         const struct PCDyldR85Section *sourceSec,
                                         uint32_t *anchorsOut, int *availableOut)
{
    unsigned char *tb = NULL, *sb = NULL;
    uint32_t i, words, matchedWords, anchors, quarterMask;
    int exact;
    if (anchorsOut) *anchorsOut = 0U;
    if (availableOut) *availableOut = 0;
    if (targetSec->size != sourceSec->size) return PCDYLD_R851_CLASS_NONE;
    if (targetSec->size == 0U) { if (availableOut) *availableOut = 1; return PCDYLD_R851_CLASS_EXACT; }
    if (!PCDyldR851ReadSection(target,targetSec,&tb) || !PCDyldR851ReadSection(source,sourceSec,&sb)) {
        free(tb); free(sb); return PCDYLD_R851_CLASS_NONE;
    }
    if (availableOut) *availableOut = 1;
    exact = (memcmp(tb,sb,targetSec->size) == 0);
    anchors = 0U; quarterMask = 0U;
    if (targetSec->size >= 16U) {
        for (i=0U; i+16U<=targetSec->size; i+=16U) {
            if (memcmp(tb+i,sb+i,16U)==0) {
                uint32_t q = (uint32_t)(((uint64_t)i * 4ULL) / (uint64_t)targetSec->size);
                if (q > 3U) q = 3U;
                anchors++; quarterMask |= (1U << q);
            }
        }
    }
    if (anchorsOut) *anchorsOut = anchors;
    if (exact) { free(tb); free(sb); return PCDYLD_R851_CLASS_EXACT; }
    words = targetSec->size / 4U; matchedWords = 0U;
    for (i=0U; i<words; i++) if (memcmp(tb+i*4U,sb+i*4U,4U)==0) matchedWords++;
    free(tb); free(sb);
    if (targetSec->size >= 64U && words > 0U &&
        (uint64_t)matchedWords * 100ULL >= (uint64_t)words * 90ULL &&
        anchors >= 4U &&
        ((quarterMask & 1U)!=0U) + ((quarterMask & 2U)!=0U) +
        ((quarterMask & 4U)!=0U) + ((quarterMask & 8U)!=0U) >= 3)
        return PCDYLD_R851_CLASS_STRONG;
    return PCDYLD_R851_CLASS_NONE;
}

static uint32_t PCDyldR851BuildPairs(const struct PCDyldR85Context *target,
                                     const struct PCDyldR85Context *source,
                                     struct PCDyldR851SectionPair *pairs,
                                     uint32_t pairCapacity,
                                     PCDyldSharedCacheMetadataCorrespondenceResult *result,
                                     FILE *report)
{
    uint32_t ti, si, count=0U;
    for (ti=0U; ti<target->sectionCount && count<pairCapacity; ti++) {
        const struct PCDyldR85Section *ts=&target->sections[ti];
        uint32_t matches=0U, selected=0U, anchors=0U;
        int cls, available=0;
        for (si=0U; si<source->sectionCount; si++) {
            const struct PCDyldR85Section *ss=&source->sections[si];
            if (strcmp(ts->segmentName,ss->segmentName)==0 && strcmp(ts->name,ss->name)==0 && ts->size==ss->size) {
                matches++; selected=si;
            }
        }
        if (matches != 1U) continue;
        cls=PCDyldR851CompareSectionBytes(target,ts,source,&source->sections[selected],&anchors,&available);
        if (!available) {
            result->ambiguousOrUnsupportedCount++;
            fprintf(report,"section_pair=segment=%.16s section=%.16s status=SECTION_BYTES_UNAVAILABLE\n",ts->segmentName,ts->name);
            continue;
        }
        pairs[count].targetIndex=ti; pairs[count].sourceIndex=selected; pairs[count].byteClass=cls; pairs[count].exactAnchors=anchors;
        result->pairedSectionCount++;
        if (PCDyldR851SectionExecutable(ts)) {
            if (cls!=PCDYLD_R851_CLASS_NONE) result->correspondingExecutableSectionCount++;
            else result->nonCorrespondingExecutableSectionCount++;
        }
        result->exactAnchorCount += anchors;
        fprintf(report,"section_pair=segment=%s section=%s size=%u byte_correspondence=%s exact_anchors=%u\n",
            ts->segmentName,ts->name,ts->size,
            cls==PCDYLD_R851_CLASS_EXACT?"EXACT_BYTES":(cls==PCDYLD_R851_CLASS_STRONG?"STRONG_SAME_OFFSET":"NOT_CORRESPONDING"),anchors);
        count++;
    }
    return count;
}

static int PCDyldR852CompareAnchoredSection(const struct PCDyldR85Context *target,
                                              const struct PCDyldR85Section *ts,
                                              const struct PCDyldR85Context *source,
                                              const struct PCDyldR85Section *ss,
                                              uint32_t *anchorsOut, int *availableOut)
{
    unsigned char *tb=NULL,*sb=NULL;uint32_t window=32U,step=32U,pos,anchors=0U,qmask=0U,last=0U,ordered=0U;int haveLast=0;
    if(anchorsOut)*anchorsOut=0U;
    if(availableOut)*availableOut=0;
    if(!PCDyldR851ReadSection(target,ts,&tb)||!PCDyldR851ReadSection(source,ss,&sb)){free(tb);free(sb);return PCDYLD_R851_CLASS_NONE;}
    if(availableOut)*availableOut=1;
    if(!PCDyldR851SectionExecutable(ts)||!PCDyldR851SectionExecutable(ss)||ss->size<32U||ts->size<32U){free(tb);free(sb);return PCDYLD_R851_CLASS_NONE;}
    for(pos=0U;pos+window<=ss->size;pos+=step){uint32_t tp,matches=0U,where=0U;for(tp=0U;tp+window<=ts->size;tp+=4U){if(memcmp(sb+pos,tb+tp,window)==0){matches++;where=tp;if(matches>1U)break;}}if(matches==1U){uint32_t q=(uint32_t)(((uint64_t)pos*4ULL)/(uint64_t)ss->size);if(q>3U)q=3U;anchors++;qmask|=(1U<<q);if(!haveLast||where>last)ordered++;last=where;haveLast=1;}}
    free(tb);free(sb);if(anchorsOut)*anchorsOut=anchors;
    if(anchors>=8U&&ordered*4U>=anchors*3U&&(((qmask&1U)!=0U)+((qmask&2U)!=0U)+((qmask&4U)!=0U)+((qmask&8U)!=0U))>=3)return PCDYLD_R852_CLASS_ANCHORED;
    return PCDYLD_R851_CLASS_NONE;
}

static uint32_t PCDyldR852BuildPairs(const struct PCDyldR85Context *target,
                                     const struct PCDyldR85Context *source,
                                     struct PCDyldR851SectionPair *pairs,uint32_t cap,
                                     PCDyldSharedCacheMetadataCorrespondenceResult *result,FILE *report)
{
    uint32_t ti,si,count=0U;
    for(ti=0U;ti<target->sectionCount && count<cap;ti++) {
        const struct PCDyldR85Section *ts=&target->sections[ti];
        uint32_t matches=0U,selected=0U,anchors=0U; int cls=PCDYLD_R851_CLASS_NONE,available=1;
        for(si=0U;si<source->sectionCount;si++) {
            const struct PCDyldR85Section *ss=&source->sections[si];
            if(strcmp(ts->segmentName,ss->segmentName)==0 && strcmp(ts->name,ss->name)==0){matches++;selected=si;}
        }
        if(matches!=1U)continue;
        if(ts->size==source->sections[selected].size)
            cls=PCDyldR851CompareSectionBytes(target,ts,source,&source->sections[selected],&anchors,&available);
        if(available && cls==PCDYLD_R851_CLASS_NONE) {
            if(ts->size!=source->sections[selected].size ||
               (ts->size>=32U && PCDyldR851SectionExecutable(ts) && PCDyldR851SectionExecutable(&source->sections[selected])))
                cls=PCDyldR852CompareAnchoredSection(target,ts,source,&source->sections[selected],&anchors,&available);
            else anchors=0U;
        }
        if(!available) {
            result->ambiguousOrUnsupportedCount++;
            fprintf(report,"section_pair=segment=%.16s section=%.16s status=SECTION_BYTES_UNAVAILABLE\n",ts->segmentName,ts->name);
            continue;
        }
        pairs[count].targetIndex=ti; pairs[count].sourceIndex=selected; pairs[count].byteClass=cls; pairs[count].exactAnchors=anchors;
        result->pairedSectionCount++;
        if(PCDyldR851SectionExecutable(ts)) {
            if(cls!=PCDYLD_R851_CLASS_NONE)result->correspondingExecutableSectionCount++;
            else result->nonCorrespondingExecutableSectionCount++;
        }
        result->exactAnchorCount+=anchors;
        fprintf(report,"section_pair=segment=%s section=%s target_size=%u source_size=%u byte_correspondence=%s unique_anchors=%u\n",ts->segmentName,ts->name,ts->size,source->sections[selected].size,cls==PCDYLD_R851_CLASS_EXACT?"EXACT_BYTES":(cls==PCDYLD_R851_CLASS_STRONG?"STRONG_SAME_OFFSET":(cls==PCDYLD_R852_CLASS_ANCHORED?"UNIQUE_EXECUTABLE_ANCHORS":"NOT_CORRESPONDING")),anchors);
        count++;
    }
    return count;
}

static int PCDyldR852MapLocalSite(const struct PCDyldR85Context *target,const struct PCDyldR85Section *ts,const struct PCDyldR85Context *source,const struct PCDyldR85Section *ss,uint32_t sourceRel,uint32_t *targetRel)
{
    unsigned char *tb=NULL,*sb=NULL;uint32_t before,after,tp,matches=0U,where=0U;if(sourceRel>=ss->size)return 0;if(!PCDyldR851ReadSection(target,ts,&tb)||!PCDyldR851ReadSection(source,ss,&sb)){free(tb);free(sb);return 0;}before=sourceRel<16U?sourceRel:16U;after=(ss->size>sourceRel+4U)?ss->size-(sourceRel+4U):0U;if(after>16U)after=16U;if(before+after<16U){free(tb);free(sb);return 0;}for(tp=0U;tp<ts->size;tp+=4U){if(tp<before||tp+4U+after>ts->size)continue;if(memcmp(sb+sourceRel-before,tb+tp-before,before)==0&&memcmp(sb+sourceRel+4U,tb+tp+4U,after)==0){matches++;where=tp;if(matches>1U)break;}}free(tb);free(sb);if(matches!=1U)return 0;if(targetRel)*targetRel=where;return 1;
}

static const struct PCDyldR851SectionPair *PCDyldR851PairForSourceIndex(const struct PCDyldR851SectionPair *pairs,
                                                                        uint32_t pairCount,
                                                                        uint32_t sourceIndex)
{
    uint32_t i;
    for (i=0U;i<pairCount;i++) if (pairs[i].sourceIndex==sourceIndex) return &pairs[i];
    return NULL;
}

static int PCDyldR851FindSectionContaining(const struct PCDyldR85Context *ctx,
                                           uint32_t address, uint32_t *indexOut,
                                           uint32_t *relativeOut)
{
    uint32_t i, found=0U, idx=0U, rel=0U;
    for (i=0U;i<ctx->sectionCount;i++) {
        uint64_t start=(uint64_t)ctx->sections[i].address;
        uint64_t end=start+(uint64_t)ctx->sections[i].size;
        if ((uint64_t)address>=start && (uint64_t)address<end) {
            found++; idx=i; rel=address-ctx->sections[i].address;
        }
    }
    if (found!=1U) return 0;
    if (indexOut) *indexOut = idx;
    if (relativeOut) *relativeOut = rel;
    return 1;
}

static int PCDyldR851ReadIndirect(const struct PCDyldR85Context *ctx,
                                  const struct PCDyldR85Section *sec,
                                  uint32_t slot, uint32_t *valueOut, PCDyldFailureClass *failure)
{
    uint32_t kind=sec->flags&0xffU, unit, count, index;
    unsigned char b[4];
    if (failure!=NULL) *failure=PC_DYLD_FAIL_ABSENT;
    if (!ctx->haveDysymtab || ctx->nindirectsyms==0U || ctx->indirectsymoff==0U) return 0;
    unit=(kind==0x8U)?sec->reserved2:4U;
    if (unit == 0U) return 0;
    count = sec->size / unit;
    if (slot >= count) return 0;
    if((uint64_t)sec->reserved1+(uint64_t)slot>=(uint64_t)ctx->nindirectsyms)return 0; /* W1-16-011: no uint32 wrap */
    index=sec->reserved1+slot;
    if (!PCDyldR85SpanValid((uint64_t)ctx->indirectsymoff+(uint64_t)index*4ULL,4ULL,ctx->cacheSize)) return 0;
    if(!PCDyldSeekRead(ctx->fd,(uint64_t)ctx->indirectsymoff+(uint64_t)index*4ULL,b,4,ctx->cacheSize)){if(failure!=NULL)*failure=PC_DYLD_FAIL_INPUT_IO;return 0;}
    if (valueOut) *valueOut = PCDyldReadU32(b,1);
    return 1;
}

static int PCDyldR851SourceSymbolName(const struct PCDyldR85Context *source,
                                      uint32_t symbolIndex,
                                      char *name,size_t nameSize, PCDyldFailureClass *failure)
{
    uint32_t sx,val;unsigned char ty,se;uint16_t de;int nv=0;
    if(symbolIndex>=source->nsyms)return 0;
    if(!PCDyldR85ReadMachOSymbol(source,symbolIndex,&sx,&ty,&se,&de,&val,name,nameSize,&nv,failure))return 0;
    return nv && name[0]!='\0';
}

static int PCDyldR851FindCorrespondingStubPair(const struct PCDyldR85Context *target,
                                                const struct PCDyldR85Context *source,
                                                const struct PCDyldR851SectionPair *pairs,
                                                uint32_t pairCount,
                                                uint32_t slotCount,
                                                const struct PCDyldR851SectionPair **pairOut)
{
    uint32_t i;
    const struct PCDyldR851SectionPair *found=NULL;
    for(i=0U;i<pairCount;i++) {
        const struct PCDyldR85Section *ss=&source->sections[pairs[i].sourceIndex];
        const struct PCDyldR85Section *ts=&target->sections[pairs[i].targetIndex];
        uint32_t kind=ss->flags&0xffU,unit,count;
        if(kind!=0x8U || !PCDyldR851SameLayout(pairs[i].byteClass))continue;   /* W1-16-012: slot j maps to j only when layout is identical */
        unit=ss->reserved2;if(unit==0U||ts->reserved2!=unit)continue;count=ss->size/unit;
        if(count!=slotCount)continue;
        if (found != NULL) return 0;
        found = &pairs[i];
    }
    if (found == NULL) return 0;
    if (pairOut) *pairOut = found;
    return 1;
}

static int PCDyldR851LazySequenceCorroborated(const struct PCDyldR85Context *target,
                                               const struct PCDyldR85Context *source,
                                               const struct PCDyldR851SectionPair *pairs,
                                               uint32_t pairCount,
                                               const struct PCDyldR851SectionPair *lazyPair, PCDyldFailureClass *failure)
{
    const struct PCDyldR85Section *lazy=&source->sections[lazyPair->sourceIndex];
    const struct PCDyldR851SectionPair *stubPair=NULL;
    const struct PCDyldR85Section *stub;
    uint32_t slots=lazy->size/4U,i,a,b;
    (void)target;
    if(failure!=NULL)*failure=PC_DYLD_FAIL_ABSENT;
    if(!PCDyldR851FindCorrespondingStubPair(target,source,pairs,pairCount,slots,&stubPair))return 0;
    stub=&source->sections[stubPair->sourceIndex];
    for(i=0U;i<slots;i++) {
        if(!PCDyldR851ReadIndirect(source,lazy,i,&a,failure)||!PCDyldR851ReadIndirect(source,stub,i,&b,failure)||a!=b)return 0;
    }
    return 1;
}

static int PCDyldR851PairLocation(const struct PCDyldR85Context *target,
                                  const struct PCDyldR85Context *source,
                                  const struct PCDyldR851SectionPair *pairs,
                                  uint32_t pairCount,
                                  uint32_t sourceAddress,
                                  uint32_t *targetAddress,
                                  const struct PCDyldR851SectionPair **pairOut,
                                  uint32_t *relativeOut)
{
    uint32_t si,rel;const struct PCDyldR851SectionPair *pair;
    if(!PCDyldR851FindSectionContaining(source,sourceAddress,&si,&rel))return 0;
    pair=PCDyldR851PairForSourceIndex(pairs,pairCount,si);if(pair==NULL)return 0;
    if(pair->byteClass==PCDYLD_R852_CLASS_ANCHORED || pair->byteClass==PCDYLD_R851_CLASS_STRONG){uint32_t mapped=0U;if(!PCDyldR852MapLocalSite(target,&target->sections[pair->targetIndex],source,&source->sections[si],rel,&mapped))return 0;rel=mapped;}
    if(rel>=target->sections[pair->targetIndex].size)return 0;
    if(targetAddress)*targetAddress=target->sections[pair->targetIndex].address+rel;
    if (pairOut) *pairOut = pair;
    if (relativeOut) *relativeOut = rel;
    return 1;
}

static int PCDyldR851PairFixupLocationAllowed(const struct PCDyldR85Context *target,
                                               const struct PCDyldR85Context *source,
                                               const struct PCDyldR851SectionPair *pairs,
                                               uint32_t pairCount,
                                               const struct PCDyldR851SectionPair *pair, PCDyldFailureClass *failure)
{
    const struct PCDyldR85Section *ss=&source->sections[pair->sourceIndex];
    uint32_t kind=ss->flags&0xffU;
    if(failure!=NULL)*failure=PC_DYLD_FAIL_ABSENT;
    if(pair->byteClass!=PCDYLD_R851_CLASS_NONE)return 1;
    if(kind==0x7U && PCDyldR851LazySequenceCorroborated(target,source,pairs,pairCount,pair,failure))return 1;
    return 0;
}

static int PCDyldR851RecoverDefinedSymbols(const struct PCDyldR85Context *target,
                                             const struct PCDyldR85Context *source,
                                             const struct PCDyldR851SectionPair *pairs,
                                             uint32_t pairCount,FILE *report,
                                             PCDyldSharedCacheMetadataCorrespondenceResult *result)
{
    PCDyldFailureClass readFailure=PC_DYLD_FAIL_ABSENT;
    uint32_t i,readable=0U;
    if(!source->haveSymtab)return 1;
    /* DY-01 (A1 input validity, not a budget): a symbol whose 12-byte record lies outside the file cannot be read; the former loop
     * still visited every one of nsyms (up to 2^32 for a 12 KiB donor, minutes of CPU) and dropped them silently.  Only the records
     * the file holds are visited; the rest are disclosed and counted unsupported. */
    if(source->symoff!=0U&&(uint64_t)source->symoff<source->cacheSize){uint64_t fit=(source->cacheSize-(uint64_t)source->symoff)/12ULL;readable=(fit<(uint64_t)source->nsyms)?(uint32_t)fit:source->nsyms;}
    if(readable<source->nsyms){result->ambiguousOrUnsupportedCount+=source->nsyms-readable;fprintf(report,"source_symbol_table status=RECORDS_OUTSIDE_FILE count=%u readable=%u\n",source->nsyms-readable,readable);}
    for(i=0U;i<readable;i++) {
        uint32_t sx,val,si,rel,targetValue,targetRel;unsigned char ty,se;uint16_t de;char name[PCDYLD_R85_NAME_BUFFER];int nv=0;const char*role;const struct PCDyldR851SectionPair *pair;
        if(!PCDyldR85ReadMachOSymbol(source,i,&sx,&ty,&se,&de,&val,name,sizeof(name),&nv,&readFailure)){if(readFailure==PC_DYLD_FAIL_INPUT_IO){result->failureClass=readFailure;return 0;}continue;}
        role=PCDyldR85SymbolRole(source,i);
        if(!nv||name[0]=='\0'||val==0U||(strcmp(role,"LOCAL")!=0&&strcmp(role,"EXTERNAL_DEFINED")!=0))continue;
        if(!PCDyldR851FindSectionContaining(source,val,&si,&rel)){result->ambiguousOrUnsupportedCount++;continue;}
        if(!PCDyldR851PairLocation(target,source,pairs,pairCount,val,&targetValue,&pair,&targetRel)||pair==NULL||pair->byteClass==PCDYLD_R851_CLASS_NONE){result->ambiguousOrUnsupportedCount++;continue;}
        fprintf(report,"recovered_symbol=source_index=%u name=%s role=%s source_value=0x%x source_section=%s,%s section_relative=0x%x target_value=0x%x correspondence=%s\n",i,name,role,val,source->sections[si].segmentName,source->sections[si].name,targetRel,targetValue,pair->byteClass==PCDYLD_R851_CLASS_EXACT?PCDyldR851ClassName(pair->byteClass):"UNIQUE_LOCAL_SITE");
        result->recoveredDefinedSymbolCount++;
    }
    return 1;
}

static int PCDyldR851RecoverCacheLocalSymbols(const struct PCDyldR85Context *target,
                                                   const struct PCDyldR85Context *source,
                                                   const struct PCDyldR851SectionPair *pairs,
                                                   uint32_t pairCount, FILE *report,
                                                   PCDyldSharedCacheMetadataCorrespondenceResult *result)
{
    PCDyldFailureClass readFailure=PC_DYLD_FAIL_ABSENT;
    unsigned char ext[88];
    uint64_t localOff, localSize;
    unsigned char info[24];
    uint32_t no,nc,so,ss,eo,ec,i,unclaimedLocals;
    uint64_t nend,send,eend;
    if (source->mappingOffset < 88U) {
        fprintf(report,"source_cache_local_symbols=HEADER_DOES_NOT_EXPOSE_FIELDS\n");
        return 1;
    }
    if (!PCDyldSeekRead(source->fd,0ULL,ext,sizeof(ext),source->cacheSize)) {
        result->failureClass=PC_DYLD_FAIL_INPUT_IO;
        return 0;
    }
    localOff=PCDyldReadU64(ext+72,1); localSize=PCDyldReadU64(ext+80,1);
    if (localOff==0ULL || localSize<24ULL || !PCDyldR85SpanValid(localOff,localSize,source->cacheSize)) {
        fprintf(report,"source_cache_local_symbols=NOT_PRESENT\n");
        return 1;
    }
    if (!PCDyldSeekRead(source->fd,localOff,info,sizeof(info),source->cacheSize)) {
        result->failureClass=PC_DYLD_FAIL_INPUT_IO;
        return 0;
    }
    no=PCDyldReadU32(info+0,1); nc=PCDyldReadU32(info+4,1); so=PCDyldReadU32(info+8,1);
    ss=PCDyldReadU32(info+12,1); eo=PCDyldReadU32(info+16,1); ec=PCDyldReadU32(info+20,1);
    nend=(uint64_t)no+(uint64_t)nc*12ULL; send=(uint64_t)so+(uint64_t)ss; eend=(uint64_t)eo+(uint64_t)ec*12ULL;
    if (nc>PCDYLD_R85_MAX_SYMBOLS || ec>PCDYLD_MAX_IMAGES || nend>localSize || send>localSize || eend>localSize) {
        fprintf(report,"source_cache_local_symbols=MALFORMED_OR_OUTSIDE_CHUNK\n");
        result->ambiguousOrUnsupportedCount++;
        return 1;
    }
    fprintf(report,"source_cache_local_symbols=PRESENT offset=0x%llx size=%llu nlist_count=%u entries_count=%u\n",
        (unsigned long long)localOff,(unsigned long long)localSize,nc,ec);
    unclaimedLocals=nc;
    for(i=0U;i<ec;i++) {
        unsigned char er[12]; uint32_t dylibOff,start,count,j;
        if(!PCDyldSeekRead(source->fd,localOff+eo+(uint64_t)i*12ULL,er,12,source->cacheSize)){result->failureClass=PC_DYLD_FAIL_INPUT_IO;return 0;}
        dylibOff=PCDyldReadU32(er,1);start=PCDyldReadU32(er+4,1);count=PCDyldReadU32(er+8,1);
        if((uint64_t)dylibOff!=source->imageCacheOffset)continue;
        if(start>nc||count>nc-start){result->ambiguousOrUnsupportedCount+=count;continue;}
        /* DY-01: the cache's per-dylib entries partition the local nlist array; entries that together claim more than it holds re-point
         * at the same records (one array re-emitted per entry) and are counted, not re-reported */
        if(count>unclaimedLocals){result->ambiguousOrUnsupportedCount+=count;fprintf(report,"source_cache_local_entry=index=%u status=OVERLAPS_ANOTHER_ENTRY count=%u\n",i,count);continue;}
        unclaimedLocals-=count;
        for(j=0U;j<count;j++) {
            unsigned char nr[12]; uint32_t sx,val,si,rel,targetValue; char name[PCDYLD_R85_NAME_BUFFER]; int nv=0; const struct PCDyldR851SectionPair *pair;
            if(!PCDyldSeekRead(source->fd,localOff+no+(uint64_t)(start+j)*12ULL,nr,12,source->cacheSize)){result->failureClass=PC_DYLD_FAIL_INPUT_IO;return 0;}
            sx=PCDyldReadU32(nr,1);val=PCDyldReadU32(nr+8,1);name[0]='\0';
            if(sx<ss){nv=PCDyldR85ReadCStringWithin(source->fd,localOff+so+(uint64_t)sx,localOff+so+(uint64_t)ss,name,sizeof(name),source->cacheSize,&readFailure);if(readFailure==PC_DYLD_FAIL_INPUT_IO){result->failureClass=readFailure;return 0;}}
            if(!nv||name[0]=='\0'||val==0U||!PCDyldR851FindSectionContaining(source,val,&si,&rel)){result->ambiguousOrUnsupportedCount++;continue;}
            pair=PCDyldR851PairForSourceIndex(pairs,pairCount,si);
            if(pair==NULL||pair->byteClass==PCDYLD_R851_CLASS_NONE){result->ambiguousOrUnsupportedCount++;continue;}
            /* Non-exact correspondence requires a unique local site. */
            if(pair->byteClass==PCDYLD_R852_CLASS_ANCHORED || pair->byteClass==PCDYLD_R851_CLASS_STRONG){uint32_t mapped=0U;if(!PCDyldR852MapLocalSite(target,&target->sections[pair->targetIndex],source,&source->sections[si],rel,&mapped)){result->ambiguousOrUnsupportedCount++;continue;}rel=mapped;}
            if(rel>=target->sections[pair->targetIndex].size){result->ambiguousOrUnsupportedCount++;continue;}
            targetValue=target->sections[pair->targetIndex].address+rel;
            fprintf(report,"recovered_cache_local_symbol=entry=%u source_index=%u name=%s source_value=0x%x source_section=%s,%s section_relative=0x%x target_value=0x%x correspondence=%s\n",
                i,start+j,name,val,source->sections[si].segmentName,source->sections[si].name,rel,targetValue,
                pair->byteClass==PCDYLD_R851_CLASS_EXACT?PCDyldR851ClassName(pair->byteClass):"UNIQUE_LOCAL_SITE");
            result->recoveredCacheLocalSymbolCount++;
        }
    }
    return 1;
}

static int PCDyldR851RecoverIndirect(const struct PCDyldR85Context *target,
                                       const struct PCDyldR85Context *source,
                                       const struct PCDyldR851SectionPair *pairs,
                                       uint32_t pairCount,FILE *report,
                                       PCDyldSharedCacheMetadataCorrespondenceResult *result)
{
    PCDyldFailureClass readFailure=PC_DYLD_FAIL_ABSENT;
    uint32_t i;
    for(i=0U;i<pairCount;i++) {
        const struct PCDyldR85Section *ss=&source->sections[pairs[i].sourceIndex];
        const struct PCDyldR85Section *ts=&target->sections[pairs[i].targetIndex];
        uint32_t kind=ss->flags&0xffU,unit,count,j,sym;uint64_t inTable;
        int allowed=0;
        if(kind!=0x7U&&kind!=0x8U&&kind!=0x6U)continue;
        unit=(kind==0x8U)?ss->reserved2:4U;if(unit==0U)continue;count=ss->size/unit;
        if(kind==0x8U && PCDyldR851SameLayout(pairs[i].byteClass))allowed=1;   /* W1-16-012 */
        else if(kind==0x7U) { allowed=PCDyldR851LazySequenceCorroborated(target,source,pairs,pairCount,&pairs[i],&readFailure); if(readFailure==PC_DYLD_FAIL_INPUT_IO){result->failureClass=readFailure;return 0;} }
        if(!allowed){fprintf(report,"indirect_section=segment=%s section=%s status=STRUCTURAL_ONLY_NOT_RECOVERED slots=%u\n",ss->segmentName,ss->name,count);result->ambiguousOrUnsupportedCount+=count;continue;}
        /* DY-01: slots past the indirect table cannot be read (PCDyldR851ReadIndirect); they are counted, not visited one by one */
        inTable=(source->haveDysymtab&&source->indirectsymoff!=0U)?PCDyldR85IndirectSlotsInTable(source,ss,(uint64_t)count):0ULL;
        if(inTable<(uint64_t)count){result->ambiguousOrUnsupportedCount+=(uint32_t)((uint64_t)count-inTable);fprintf(report,"indirect_section=segment=%s section=%s status=SLOTS_BEYOND_INDIRECT_TABLE slots=%llu\n",ss->segmentName,ss->name,(unsigned long long)((uint64_t)count-inTable));}
        for(j=0U;(uint64_t)j<inTable;j++) {
            char name[PCDYLD_R85_NAME_BUFFER]; uint32_t targetRel=j*unit;
            if(!PCDyldR851ReadIndirect(source,ss,j,&sym,&readFailure)){if(readFailure==PC_DYLD_FAIL_INPUT_IO){result->failureClass=readFailure;return 0;}result->ambiguousOrUnsupportedCount++;continue;}
            if(!PCDyldR851SourceSymbolName(source,sym,name,sizeof(name),&readFailure)){if(readFailure==PC_DYLD_FAIL_INPUT_IO){result->failureClass=readFailure;return 0;}result->ambiguousOrUnsupportedCount++;continue;}
            if(kind==0x8U && pairs[i].byteClass==PCDYLD_R851_CLASS_STRONG &&
               (!PCDyldR852MapLocalSite(target,ts,source,ss,targetRel,&targetRel) ||
                ts->reserved2!=unit || targetRel%unit!=0U || targetRel>ts->size || unit>ts->size-targetRel ||
                (uint64_t)ts->address+(uint64_t)targetRel>0xffffffffULL)) { result->ambiguousOrUnsupportedCount++; continue; }
            fprintf(report,"recovered_indirect_binding=section=%s source_slot=%u source_symbol_index=%u name=%s target_address=0x%x evidence=%s\n",ss->name,j,sym,name,ts->address+targetRel,kind==0x8U?"CORRESPONDING_EXECUTABLE_STUB":"STUB_CORROBORATED_LAZY_POINTER");
            result->recoveredIndirectBindingCount++;
        }
    }
    return 1;
}

static int PCDyldR851RecoverRelocationTable(const struct PCDyldR85Context *target,
                                              const struct PCDyldR85Context *source,
                                              const struct PCDyldR851SectionPair *pairs,
                                              uint32_t pairCount,uint32_t offset,uint32_t count,
                                              const char *owner,FILE *report,
                                              PCDyldSharedCacheMetadataCorrespondenceResult *result)
{
    PCDyldFailureClass readFailure=PC_DYLD_FAIL_ABSENT;
    uint32_t i;
    if(count==0U)return 1;
    if(count>PCDYLD_R85_MAX_RELOCS||!PCDyldR85TableSpanValid(offset,(uint64_t)count*8ULL,source->cacheSize)){result->ambiguousOrUnsupportedCount+=count;PCDYLD_R85_ABANDON(report,owner,"OUTSIDE_BOUNDS",(uint64_t)count*8ULL);return 1;}
    for(i=0U;i<count;i++) {
        unsigned char r[8];uint32_t addr,word,sym,pcrel,len,ext,type,sourceVM,targetVM;const struct PCDyldR851SectionPair*pair=NULL;char name[PCDYLD_R85_NAME_BUFFER];int nv=0;
        if(!PCDyldSeekRead(source->fd,(uint64_t)offset+(uint64_t)i*8ULL,r,8,source->cacheSize)){result->failureClass=PC_DYLD_FAIL_INPUT_IO;return 0;}
        addr=PCDyldReadU32(r,1);word=PCDyldReadU32(r+4,1);PCDyldR85DecodeRelocationWord(word,&sym,&pcrel,&len,&ext,&type);
        sourceVM=(uint32_t)((uint64_t)source->imageAddress+(uint64_t)addr);
        if(!PCDyldR851PairLocation(target,source,pairs,pairCount,sourceVM,&targetVM,&pair,NULL)){result->ambiguousOrUnsupportedCount++;continue;}
        if(!PCDyldR851PairFixupLocationAllowed(target,source,pairs,pairCount,pair,&readFailure)){if(readFailure==PC_DYLD_FAIL_INPUT_IO){result->failureClass=readFailure;return 0;}result->ambiguousOrUnsupportedCount++;continue;}
        name[0]='\0';if(ext&&sym<source->nsyms){uint32_t sx,val;unsigned char ty,se;uint16_t de;PCDyldR85ReadMachOSymbol(source,sym,&sx,&ty,&se,&de,&val,name,sizeof(name),&nv,&readFailure);if(readFailure==PC_DYLD_FAIL_INPUT_IO){result->failureClass=readFailure;return 0;}if(!nv){result->ambiguousOrUnsupportedCount++;continue;}}
        fprintf(report,"recovered_relocation=owner=%s index=%u source_r_address=0x%x target_address=0x%x symbol_or_section=%u pcrel=%u length=%u extern=%u ppc_type=%u name=%s\n",owner,i,addr,targetVM,sym,pcrel,len,ext,type,nv?name:"<internal>");
        result->recoveredRelocationCount++;
    }
    return 1;
}

static int PCDyldR851RecoverRebaseStream(const struct PCDyldR85Context *target,
                                          const struct PCDyldR85Context *source,
                                          const struct PCDyldR851SectionPair *pairs,uint32_t pairCount,
                                          FILE *report,PCDyldSharedCacheMetadataCorrespondenceResult *result)
{
    PCDyldFailureClass readFailure=PC_DYLD_FAIL_ABSENT;
    unsigned char *bytes;uint64_t c=0ULL;uint32_t seg=0U;uint64_t segOff=0ULL;uint32_t type=0U;uint32_t actions=0U;int abandoned=0;
    if(!source->haveDyldInfo||source->rebaseSize==0U)return 1;
    if(source->rebaseSize>PCDYLD_R85_MAX_STREAM_BYTES||!PCDyldR85TableSpanValid(source->rebaseOff,source->rebaseSize,source->cacheSize)){result->ambiguousOrUnsupportedCount++;PCDYLD_R85_ABANDON(report,"REBASE","OUTSIDE_BOUNDS_OR_OVERSIZE",source->rebaseSize);return 1;}
    bytes=(unsigned char*)malloc(source->rebaseSize);if(!bytes){PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass,PC_DYLD_FAIL_ALLOCATION,"Could not allocate the bounded donor rebase stream buffer.");return 0;}if(!PCDyldSeekRead(source->fd,source->rebaseOff,bytes,source->rebaseSize,source->cacheSize)){free(bytes);PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass,PC_DYLD_FAIL_INPUT_IO,"Could not read the donor rebase stream.");return 0;}
    while(c<source->rebaseSize){unsigned char op=bytes[c++],code=op&0xf0U,imm=op&0x0fU;uint64_t u=0ULL,u2=0ULL,n=0ULL,k;
        if(code==0x00U)break;else if(code==0x10U)type=imm;else if(code==0x20U){seg=imm;if(!PCDyldReadULEB128Bounded(bytes,source->rebaseSize,&c,&segOff)){result->ambiguousOrUnsupportedCount++;abandoned=1;break;}}
        else if(code==0x30U){if(!PCDyldReadULEB128Bounded(bytes,source->rebaseSize,&c,&u)){result->ambiguousOrUnsupportedCount++;abandoned=1;break;}PCDyldR85SegAdd(&segOff,u);}else if(code==0x40U)PCDyldR85SegAdd(&segOff,(uint64_t)imm*4ULL);else if(code==0x50U)n=imm;else if(code==0x60U){if(!PCDyldReadULEB128Bounded(bytes,source->rebaseSize,&c,&n)){result->ambiguousOrUnsupportedCount++;abandoned=1;break;}}
        else if(code==0x70U){n=1ULL;if(!PCDyldReadULEB128Bounded(bytes,source->rebaseSize,&c,&u)){result->ambiguousOrUnsupportedCount++;abandoned=1;break;}u2=u;}else if(code==0x80U){if(!PCDyldReadULEB128Bounded(bytes,source->rebaseSize,&c,&n)||!PCDyldReadULEB128Bounded(bytes,source->rebaseSize,&c,&u)){result->ambiguousOrUnsupportedCount++;abandoned=1;break;}u2=u;}else{result->ambiguousOrUnsupportedCount++;abandoned=1;break;}
        if(n>0ULL){if(n>PCDYLD_R85_MAX_FIXUP_ACTIONS-actions){result->ambiguousOrUnsupportedCount++;abandoned=1;break;}for(k=0ULL;k<n;k++){uint32_t svm,tvm;const struct PCDyldR851SectionPair*pair=NULL;if(seg>=source->segmentCount||!PCDyldR85SegFits(segOff,source->segments[seg].vmsize)){result->ambiguousOrUnsupportedCount++;}else{svm=source->segments[seg].vmaddr+(uint32_t)segOff;if(PCDyldR851PairLocation(target,source,pairs,pairCount,svm,&tvm,&pair,NULL)&&PCDyldR851PairFixupLocationAllowed(target,source,pairs,pairCount,pair,&readFailure)){fprintf(report,"recovered_dyld_rebase=source_segment=%u source_address=0x%x target_address=0x%x type=%u\n",seg,svm,tvm,type);result->recoveredDyldRebaseCount++;}else {if(readFailure==PC_DYLD_FAIL_INPUT_IO){free(bytes);PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass,readFailure,"Could not read indirect symbols for donor fixup corroboration.");return 0;}result->ambiguousOrUnsupportedCount++;}}actions++;PCDyldR85SegAdd(&segOff,4ULL);if(code==0x80U)PCDyldR85SegAdd(&segOff,u2);}if(code==0x70U)PCDyldR85SegAdd(&segOff,u2);}
    }
    if(abandoned)PCDYLD_R85_ABANDON(report,"REBASE","UNDECODABLE_OPCODE_OR_BUDGET",(uint64_t)source->rebaseSize-c);
    free(bytes);return 1;
}

static int PCDyldR851RecoverBindStream(const struct PCDyldR85Context *target,
                                        const struct PCDyldR85Context *source,
                                        const struct PCDyldR851SectionPair *pairs,uint32_t pairCount,
                                        uint32_t offset,uint32_t size,const char*streamName,int lazy,
                                        FILE*report,PCDyldSharedCacheMetadataCorrespondenceResult*result)
{
    PCDyldFailureClass readFailure=PC_DYLD_FAIL_ABSENT;
    unsigned char*bytes;uint64_t c=0ULL;uint32_t seg=0U;uint64_t segOff=0ULL;int ordinal=0;uint32_t type=1U;int64_t addend=0;char symbol[PCDYLD_R85_NAME_BUFFER];uint32_t actions=0U;
    int abandoned=0;symbol[0]='\0';if(size==0U)return 1;if(size>PCDYLD_R85_MAX_STREAM_BYTES||!PCDyldR85TableSpanValid(offset,size,source->cacheSize)){result->ambiguousOrUnsupportedCount++;PCDYLD_R85_ABANDON(report,streamName,"OUTSIDE_BOUNDS_OR_OVERSIZE",size);return 1;}bytes=(unsigned char*)malloc(size);if(!bytes){PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass,PC_DYLD_FAIL_ALLOCATION,"Could not allocate the bounded donor bind stream buffer.");return 0;}if(!PCDyldSeekRead(source->fd,offset,bytes,size,source->cacheSize)){free(bytes);PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass,PC_DYLD_FAIL_INPUT_IO,"Could not read the donor bind stream.");return 0;}
    while(c<size){unsigned char op=bytes[c++],code=op&0xf0U,imm=op&0x0fU;uint64_t u=0ULL,n=0ULL,skip=0ULL,k;int64_t sv;
        if(code==0x00U){if(lazy&&c<size){seg=0U;segOff=0ULL;ordinal=0;type=1U;addend=0;symbol[0]='\0';continue;}break;}else if(code==0x10U)ordinal=(int)imm;else if(code==0x20U){if(!PCDyldReadULEB128Bounded(bytes,size,&c,&u)){result->ambiguousOrUnsupportedCount++;abandoned=1;break;}ordinal=(int)u;}else if(code==0x30U)ordinal=(imm==0U)?0:(int)(int8_t)(0xf0U|imm);
        else if(code==0x40U){if(!PCDyldR85ReadStreamCString(bytes,size,&c,symbol,sizeof(symbol))){result->ambiguousOrUnsupportedCount++;abandoned=1;break;}}else if(code==0x50U)type=imm;else if(code==0x60U){if(!PCDyldR85ReadSLEB128Bounded(bytes,size,&c,&sv)){result->ambiguousOrUnsupportedCount++;abandoned=1;break;}addend=sv;}else if(code==0x70U){seg=imm;if(!PCDyldReadULEB128Bounded(bytes,size,&c,&segOff)){result->ambiguousOrUnsupportedCount++;abandoned=1;break;}}else if(code==0x80U){if(!PCDyldReadULEB128Bounded(bytes,size,&c,&u)){result->ambiguousOrUnsupportedCount++;abandoned=1;break;}PCDyldR85SegAdd(&segOff,u);}else if(code==0x90U)n=1ULL;else if(code==0xa0U){n=1ULL;if(!PCDyldReadULEB128Bounded(bytes,size,&c,&u)){result->ambiguousOrUnsupportedCount++;abandoned=1;break;}skip=u;}else if(code==0xb0U){n=1ULL;skip=(uint64_t)imm*4ULL;}else if(code==0xc0U){if(!PCDyldReadULEB128Bounded(bytes,size,&c,&n)||!PCDyldReadULEB128Bounded(bytes,size,&c,&skip)){result->ambiguousOrUnsupportedCount++;abandoned=1;break;}}else{result->ambiguousOrUnsupportedCount++;abandoned=1;break;}
        if(n>0ULL){if(n>PCDYLD_R85_MAX_FIXUP_ACTIONS-actions){result->ambiguousOrUnsupportedCount++;abandoned=1;break;}for(k=0ULL;k<n;k++){uint32_t svm,tvm;const struct PCDyldR851SectionPair*pair=NULL;if(seg>=source->segmentCount||!PCDyldR85SegFits(segOff,source->segments[seg].vmsize)||symbol[0]=='\0'||ordinal==0){result->ambiguousOrUnsupportedCount++;}else{svm=source->segments[seg].vmaddr+(uint32_t)segOff;if(PCDyldR851PairLocation(target,source,pairs,pairCount,svm,&tvm,&pair,NULL)&&PCDyldR851PairFixupLocationAllowed(target,source,pairs,pairCount,pair,&readFailure)){fprintf(report,"recovered_dyld_bind=stream=%s source_address=0x%x target_address=0x%x ordinal=%d symbol=%s type=%u addend=%lld\n",streamName,svm,tvm,ordinal,symbol,type,(long long)addend);result->recoveredDyldBindCount++;}else {if(readFailure==PC_DYLD_FAIL_INPUT_IO){free(bytes);PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass,readFailure,"Could not read indirect symbols for donor fixup corroboration.");return 0;}result->ambiguousOrUnsupportedCount++;}}actions++;PCDyldR85SegAdd(&segOff,4ULL+skip);}}
    }
    if(abandoned)PCDYLD_R85_ABANDON(report,streamName,"UNDECODABLE_OPCODE_OR_BUDGET",(uint64_t)size-c);
    free(bytes);return 1;
}

int PCDyldSharedCacheAnalyzeMetadataCorrespondence(const char *targetCachePath,
                                                     const char *targetImagePath,
                                                     const char *sourceCachePath,
                                                     const char *sourceImagePath,
                                                     const char *reportPath,
                                                     PCDyldSharedCacheMetadataCorrespondenceResult *result)
{
    int publication=0;
    struct PCDyldR85Context target,source;
    struct PCDyldR851SectionPair pairs[PCDYLD_R85_MAX_SECTIONS];
    uint32_t pairCount,i;
    char targetError[256],sourceError[256],temp[PATH_MAX];
    FILE *report;
    int textFound=0;
    if (result == NULL) return -1;
    memset(result, 0, sizeof(*result));
    if(reportPath==NULL||strlen(reportPath)+40U>=sizeof(temp)){PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass, PC_DYLD_FAIL_OUTPUT_IO, "correspondence report path is invalid or too long.");return -1;}
    targetError[0]='\0';sourceError[0]='\0';
    if(!PCDyldR85OpenContext(targetCachePath,targetImagePath,&target,targetError,sizeof(targetError),&result->failureClass)){PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass,result->failureClass,targetError);return -1;}
    if(!PCDyldR85OpenContext(sourceCachePath,sourceImagePath,&source,sourceError,sizeof(sourceError),&result->failureClass)){PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass,result->failureClass,sourceError);PCDyldR85CloseContext(&target);return -1;}
    sprintf(temp,"%s.tmp-%ld",reportPath,(long)getpid());unlink(temp);report=PCDyldOpenExclusiveOutputStream(temp);if(!report){PCDyldR85CloseContext(&target);PCDyldR85CloseContext(&source);PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass,PC_DYLD_FAIL_OUTPUT_IO,"Could not create the correspondence report.");return -1;}
    fprintf(report,"Pantheon Code Binary Lab PPC metadata correspondence/recovery analysis\nanalysis_status=PPC_METADATA_CORRESPONDENCE_ONLY_NO_CANDIDATE\ncandidate_created=NO\ntarget_cache_modified=NO\nsource_cache_modified=NO\ntarget_cache=%s\ntarget_image_path=%s\nsource_cache=%s\nsource_image_path=%s\ncorrespondence_rule=names/addresses alone are insufficient; executable implementation bytes must establish correspondence\n",targetCachePath,targetImagePath,sourceCachePath,sourceImagePath);
    fprintf(report,"source_acquisition_independence=NOT_ESTABLISHED\nanalysis_valid_scope=REPORT_PUBLISHED_NOT_ALL_SECTIONS_COMPARED\n");
    result->targetImageAddress=target.imageAddress;result->sourceImageAddress=source.imageAddress;
    pairCount=PCDyldR851BuildPairs(&target,&source,pairs,PCDYLD_R85_MAX_SECTIONS,result,report);
    for(i=0U;i<pairCount;i++) {
        const struct PCDyldR85Section *ts=&target.sections[pairs[i].targetIndex];
        const struct PCDyldR85Section *ss=&source.sections[pairs[i].sourceIndex];
        if(strcmp(ts->segmentName,"__TEXT")==0&&strcmp(ts->name,"__text")==0&&strcmp(ss->segmentName,"__TEXT")==0&&strcmp(ss->name,"__text")==0) {
            textFound=1;
            /* Zero implementation bytes cannot establish implementation
             * correspondence: an empty __text trivially compares EXACT. */
            /* W1-16-012: only exact implementation bytes establish correspondence; STRONG (>=90% same-offset words) and
             * ANCHORED (unique executable windows) are heuristic observations, reported as such. */
            if(ts->size>0U && ss->size>0U) PCDyldR851ClassifyText(pairs[i].byteClass,result);
        }
    }
    PCDyldR851ReportCorrespondence(report,result);
    if(!textFound)fprintf(report,"correspondence_boundary=TARGET_OR_SOURCE_TEXT_SECTION_NOT_PAIRED\n");
    if(result->implementationCorrespondenceEstablished||result->heuristicCorrespondenceObserved) {
        if (!PCDyldR851RecoverDefinedSymbols(&target,&source,pairs,pairCount,report,result) ||
            !PCDyldR851RecoverCacheLocalSymbols(&target,&source,pairs,pairCount,report,result) ||
            !PCDyldR851RecoverIndirect(&target,&source,pairs,pairCount,report,result) ||
            (source.haveDysymtab && (!PCDyldR851RecoverRelocationTable(&target,&source,pairs,pairCount,source.extreloff,source.nextrel,"LC_DYSYMTAB.extrel",report,result) ||
             !PCDyldR851RecoverRelocationTable(&target,&source,pairs,pairCount,source.locreloff,source.nlocrel,"LC_DYSYMTAB.locrel",report,result)))) {
            fclose(report);unlink(temp);PCDyldR85CloseContext(&target);PCDyldR85CloseContext(&source);PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass,PC_DYLD_FAIL_INPUT_IO,"Could not read donor correspondence metadata.");return -1;
        }
        if(!PCDyldR851RecoverRebaseStream(&target,&source,pairs,pairCount,report,result) ||
           !PCDyldR851RecoverBindStream(&target,&source,pairs,pairCount,source.bindOff,source.bindSize,"BIND",0,report,result) ||
           !PCDyldR851RecoverBindStream(&target,&source,pairs,pairCount,source.weakBindOff,source.weakBindSize,"WEAK_BIND",0,report,result) ||
           !PCDyldR851RecoverBindStream(&target,&source,pairs,pairCount,source.lazyBindOff,source.lazyBindSize,"LAZY_BIND",1,report,result)) {
            fclose(report);unlink(temp);PCDyldR85CloseContext(&target);PCDyldR85CloseContext(&source);PCDyldR85FailIfUnset(result->errorMessage,sizeof(result->errorMessage),&result->failureClass, PC_DYLD_FAIL_INPUT, "Could not decode bounded source fixup streams during correspondence analysis.");return -1;
        }
    } else {
        fprintf(report,"metadata_recovery=BLOCKED_BY_IMPLEMENTATION_CORRESPONDENCE\n");
    }
    fprintf(report,"summary=paired_sections=%u corresponding_executable_sections=%u noncorresponding_executable_sections=%u exact_anchors=%u recovered_defined_symbols=%u recovered_cache_local_symbols=%u recovered_indirect_bindings=%u recovered_relocations=%u recovered_dyld_rebases=%u recovered_dyld_binds=%u ambiguous_or_unsupported=%u stream_parse_incomplete=%s abandoned_streams=%u abandoned_bytes=%llu\n",result->pairedSectionCount,result->correspondingExecutableSectionCount,result->nonCorrespondingExecutableSectionCount,result->exactAnchorCount,result->recoveredDefinedSymbolCount,result->recoveredCacheLocalSymbolCount,result->recoveredIndirectBindingCount,result->recoveredRelocationCount,result->recoveredDyldRebaseCount,result->recoveredDyldBindCount,result->ambiguousOrUnsupportedCount,result->streamParseIncomplete?"YES":"NO",result->abandonedStreamCount,(unsigned long long)result->abandonedStreamByteCount);
    if(!PCDyldFinalizeReport(report,temp)||(publication=PCDyldPublishOutput(temp,reportPath))!=1){unlink(temp);PCDyldR85CloseContext(&target);PCDyldR85CloseContext(&source);PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass, PC_DYLD_FAIL_OUTPUT_IO, PCDyldPublicationError(publication,"Could not atomically publish the correspondence report."));return -1;}
    result->analysisValid=1; /* Report published; individual section comparisons may be unavailable. */
    PCDyldR85CloseContext(&target);PCDyldR85CloseContext(&source);return 0;
}


int PCDyldSharedCacheAnalyzeStandaloneMetadataCorrespondence(const char *targetCachePath,
                                                               const char *targetImagePath,
                                                               const char *sourceMachOPath,
                                                               const char *reportPath,
                                                               PCDyldStandaloneMetadataCorrespondenceResult *result)
{
    int publication=0;
    struct PCDyldR85Context target,source;struct PCDyldR851SectionPair pairs[PCDYLD_R85_MAX_SECTIONS];uint32_t pairCount,i;char te[256],se[256],temp[PATH_MAX];FILE*report;int textFound=0;
    if(result==NULL) return -1;
    memset(result,0,sizeof(*result));
    if(reportPath==NULL||strlen(reportPath)+40U>=sizeof(temp)){PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass, PC_DYLD_FAIL_OUTPUT_IO, "standalone correspondence report path is invalid or too long.");return -1;}
    te[0]='\0';se[0]='\0';
    if(!PCDyldR85OpenContext(targetCachePath,targetImagePath,&target,te,sizeof(te),&result->failureClass)){PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass,result->failureClass,te);return -1;}
    if(!PCDyldR852OpenStandaloneContext(sourceMachOPath,&source,se,sizeof(se),&result->failureClass)){PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass,result->failureClass,se);PCDyldR85CloseContext(&target);return -1;}
    sprintf(temp,"%s.tmp-%ld",reportPath,(long)getpid());unlink(temp);report=PCDyldOpenExclusiveOutputStream(temp);if(!report){PCDyldR85CloseContext(&target);PCDyldR85CloseContext(&source);PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass,PC_DYLD_FAIL_OUTPUT_IO,"Could not create the correspondence report.");return -1;}
    fprintf(report,"Pantheon Code Binary Lab PPC standalone/KDK metadata correspondence analysis\nanalysis_status=PPC_STANDALONE_METADATA_CORRESPONDENCE_ONLY_NO_CANDIDATE\ncandidate_created=NO\ntarget_cache_modified=NO\nsource_macho_modified=NO\ntarget_cache=%s\ntarget_image_path=%s\nsource_macho=%s\ncorrespondence_rule=standalone/KDK names, addresses and section topology are insufficient; executable bytes plus local-site evidence are required\n",targetCachePath,targetImagePath,sourceMachOPath);
    fprintf(report,"source_acquisition_independence=NOT_ESTABLISHED\nanalysis_valid_scope=REPORT_PUBLISHED_NOT_ALL_SECTIONS_COMPARED\n");
    result->targetImageAddress=target.imageAddress;result->sourceImageAddress=source.imageAddress;pairCount=PCDyldR852BuildPairs(&target,&source,pairs,PCDYLD_R85_MAX_SECTIONS,result,report);
    for(i=0U;i<pairCount;i++){const struct PCDyldR85Section*ts=&target.sections[pairs[i].targetIndex];const struct PCDyldR85Section*ss=&source.sections[pairs[i].sourceIndex];if(strcmp(ts->segmentName,"__TEXT")==0&&strcmp(ts->name,"__text")==0&&strcmp(ss->segmentName,"__TEXT")==0&&strcmp(ss->name,"__text")==0){textFound=1;if(ts->size>0U&&ss->size>0U)PCDyldR851ClassifyText(pairs[i].byteClass,result);}}
    PCDyldR851ReportCorrespondence(report,result);if(!textFound)fprintf(report,"correspondence_boundary=TARGET_OR_SOURCE_TEXT_SECTION_NOT_PAIRED\n");
    if(result->implementationCorrespondenceEstablished||result->heuristicCorrespondenceObserved){if(!PCDyldR851RecoverDefinedSymbols(&target,&source,pairs,pairCount,report,result)){fclose(report);unlink(temp);PCDyldR85CloseContext(&target);PCDyldR85CloseContext(&source);PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass,PC_DYLD_FAIL_INPUT_IO,"Could not read donor correspondence metadata.");return -1;}fprintf(report,"source_cache_local_symbols=NOT_APPLICABLE_STANDALONE_DONOR\n");if(!PCDyldR851RecoverIndirect(&target,&source,pairs,pairCount,report,result)||(source.haveDysymtab&&(!PCDyldR851RecoverRelocationTable(&target,&source,pairs,pairCount,source.extreloff,source.nextrel,"LC_DYSYMTAB.extrel",report,result)||!PCDyldR851RecoverRelocationTable(&target,&source,pairs,pairCount,source.locreloff,source.nlocrel,"LC_DYSYMTAB.locrel",report,result)))){fclose(report);unlink(temp);PCDyldR85CloseContext(&target);PCDyldR85CloseContext(&source);PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass,PC_DYLD_FAIL_INPUT_IO,"Could not read donor correspondence metadata.");return -1;}if(!PCDyldR851RecoverRebaseStream(&target,&source,pairs,pairCount,report,result)||!PCDyldR851RecoverBindStream(&target,&source,pairs,pairCount,source.bindOff,source.bindSize,"BIND",0,report,result)||!PCDyldR851RecoverBindStream(&target,&source,pairs,pairCount,source.weakBindOff,source.weakBindSize,"WEAK_BIND",0,report,result)||!PCDyldR851RecoverBindStream(&target,&source,pairs,pairCount,source.lazyBindOff,source.lazyBindSize,"LAZY_BIND",1,report,result)){fclose(report);unlink(temp);PCDyldR85CloseContext(&target);PCDyldR85CloseContext(&source);PCDyldR85FailIfUnset(result->errorMessage,sizeof(result->errorMessage),&result->failureClass, PC_DYLD_FAIL_INPUT, "Could not decode bounded standalone donor fixup streams.");return -1;}}
    else fprintf(report,"metadata_recovery=BLOCKED_BY_IMPLEMENTATION_CORRESPONDENCE\n");
    fprintf(report,"summary=paired_sections=%u corresponding_executable_sections=%u noncorresponding_executable_sections=%u exact_or_unique_anchors=%u recovered_defined_symbols=%u recovered_indirect_bindings=%u recovered_relocations=%u recovered_dyld_rebases=%u recovered_dyld_binds=%u ambiguous_or_unsupported=%u stream_parse_incomplete=%s abandoned_streams=%u abandoned_bytes=%llu\n",result->pairedSectionCount,result->correspondingExecutableSectionCount,result->nonCorrespondingExecutableSectionCount,result->exactAnchorCount,result->recoveredDefinedSymbolCount,result->recoveredIndirectBindingCount,result->recoveredRelocationCount,result->recoveredDyldRebaseCount,result->recoveredDyldBindCount,result->ambiguousOrUnsupportedCount,result->streamParseIncomplete?"YES":"NO",result->abandonedStreamCount,(unsigned long long)result->abandonedStreamByteCount);
    if(!PCDyldFinalizeReport(report,temp)||(publication=PCDyldPublishOutput(temp,reportPath))!=1){unlink(temp);PCDyldR85CloseContext(&target);PCDyldR85CloseContext(&source);PCDyldR85SetMessage(result->errorMessage,sizeof(result->errorMessage),&result->failureClass, PC_DYLD_FAIL_OUTPUT_IO, PCDyldPublicationError(publication,"Could not atomically publish standalone correspondence report."));return -1;}
    result->analysisValid=1; /* Report published; individual section comparisons may be unavailable. */
    PCDyldR85CloseContext(&target);PCDyldR85CloseContext(&source);return 0;
}

/* — validated standalone analysis materialization.  This is deliberately
 * appended after the evidence-only analyzers so it can compose their already
 * qualified semantics without duplicating their scientific classification. */
#define PCDYLD_MATERIALIZE_MAX_RANGES 8192U
#define PCDYLD_MATERIALIZE_MAX_REWRITES 8192U
#define PCDYLD_MATERIALIZE_MAX_REFERENCES 8192U

struct PCDyldMaterializeRange {
    uint64_t sourceStart;
    uint64_t sourceEnd;
    uint64_t standaloneStart;
};

struct PCDyldMaterializeReference {
    uint32_t commandIndex;
    char commandName[32];
    char fieldName[48];
    uint32_t cachedOffset;
};

struct PCDyldMaterializeRewrite {
    uint32_t commandIndex;
    char commandName[32];
    char fieldName[48];
    uint32_t cachedOffset;
    uint64_t proposedOffset;
    int kind; /* 1=pack, 2=omit, 3=omit analysis signature */
};

static void PCDyldSetStandaloneMaterializationError(
    PCDyldSharedCacheStandaloneMaterializationResult *result,
    int failureClass,
    const char *message)
{
    if (result == NULL) return;
    result->failureClass = failureClass;
    if (message == NULL) message = "Unknown standalone materialization error.";
    strncpy(result->errorMessage, message, sizeof(result->errorMessage) - 1U);
    result->errorMessage[sizeof(result->errorMessage) - 1U] = '\0';
}

static int PCDyldMaterializeParseReference(const char *line,
                                            struct PCDyldMaterializeReference *ref)
{
    unsigned int indexValue;
    unsigned int commandIndex;
    unsigned int cachedOffset;
    unsigned int quantity;
    unsigned int elementSize;
    unsigned long long byteSpan;
    char cacheValid[8];
    char segmentName[24];
    int count;
    if (line == NULL || ref == NULL) return 0;
    memset(ref, 0, sizeof(*ref));
    count = sscanf(line,
        "reference[%u]=command_index=%u command=%31s field=%47s cached_offset=0x%x quantity=%u element_size=%u byte_span=%llu cache_valid=%7s segment=%23s",
        &indexValue, &commandIndex, ref->commandName, ref->fieldName,
        &cachedOffset, &quantity, &elementSize, &byteSpan, cacheValid, segmentName);
    if (count != 10) return 0;
    (void)indexValue; (void)quantity; (void)elementSize; (void)byteSpan;
    (void)cacheValid; (void)segmentName;
    ref->commandIndex = (uint32_t)commandIndex;
    ref->cachedOffset = (uint32_t)cachedOffset;
    return 1;
}

static int PCDyldMaterializeFindReference(
    const struct PCDyldMaterializeReference *refs,
    uint32_t refCount,
    const char *commandName,
    const char *fieldName,
    uint32_t cachedOffset,
    uint32_t *commandIndex)
{
    uint32_t i;
    if (refs == NULL || commandName == NULL || fieldName == NULL || commandIndex == NULL) return 0;
    for (i = 0U; i < refCount; i++) {
        if (refs[i].cachedOffset == cachedOffset &&
            strcmp(refs[i].commandName, commandName) == 0 &&
            strcmp(refs[i].fieldName, fieldName) == 0) {
            *commandIndex = refs[i].commandIndex;
            return 1;
        }
    }
    return 0;
}

static int PCDyldMaterializeFieldOffsetUnbounded(uint32_t cmd,
                                        const char *fieldName,
                                        uint32_t cmdsize,
                                        uint32_t *fieldOffset)
{
    unsigned int sectionIndex;
    if (fieldOffset == NULL || fieldName == NULL) return 0;
    if (cmd == PCDYLD_LC_SEGMENT) {
        if (sscanf(fieldName, "section[%u].reloff", &sectionIndex) == 1) {
            uint64_t offset = (uint64_t)PCDYLD_SEGMENT_COMMAND_SIZE +
                ((uint64_t)sectionIndex * (uint64_t)PCDYLD_SECTION_SIZE) + 48ULL;
            if (offset + 4ULL <= (uint64_t)cmdsize && offset <= 0xffffffffULL) {
                *fieldOffset = (uint32_t)offset; return 1;
            }
        }
        return 0;
    }
    if (cmd == PCDYLD_LC_SYMTAB) {
        if (strcmp(fieldName,"symoff")==0) { *fieldOffset=8U; return 1; }
        if (strcmp(fieldName,"stroff")==0) { *fieldOffset=16U; return 1; }
    }
    if (cmd == PCDYLD_LC_DYSYMTAB) {
        if (strcmp(fieldName,"tocoff")==0) { *fieldOffset=32U; return 1; }
        if (strcmp(fieldName,"modtaboff")==0) { *fieldOffset=40U; return 1; }
        if (strcmp(fieldName,"extrefsymoff")==0) { *fieldOffset=48U; return 1; }
        if (strcmp(fieldName,"indirectsymoff")==0) { *fieldOffset=56U; return 1; }
        if (strcmp(fieldName,"extreloff")==0) { *fieldOffset=64U; return 1; }
        if (strcmp(fieldName,"locreloff")==0) { *fieldOffset=72U; return 1; }
    }
    if (cmd == PCDYLD_LC_TWOLEVEL_HINTS && strcmp(fieldName,"offset")==0) { *fieldOffset=8U; return 1; }
    if (cmd == PCDYLD_LC_DYLD_INFO || cmd == PCDYLD_LC_DYLD_INFO_ONLY) {
        if (strcmp(fieldName,"rebase_off")==0) { *fieldOffset=8U; return 1; }
        if (strcmp(fieldName,"bind_off")==0) { *fieldOffset=16U; return 1; }
        if (strcmp(fieldName,"weak_bind_off")==0) { *fieldOffset=24U; return 1; }
        if (strcmp(fieldName,"lazy_bind_off")==0) { *fieldOffset=32U; return 1; }
        if (strcmp(fieldName,"export_off")==0) { *fieldOffset=40U; return 1; }
    }
    if ((cmd == PCDYLD_LC_CODE_SIGNATURE || cmd == PCDYLD_LC_SEGMENT_SPLIT_INFO ||
         cmd == PCDYLD_LC_FUNCTION_STARTS || cmd == PCDYLD_LC_DATA_IN_CODE ||
         cmd == PCDYLD_LC_DYLIB_CODE_SIGN_DRS) && strcmp(fieldName,"dataoff")==0) {
        *fieldOffset=8U; return 1;
    }
    return 0;
}

/* W1-16-002/F3b-002: every rewritten field (offset plus its 4-byte value) lies inside its own load command, whose
 * cmdsize the rewrite walk has already bounded by commandBytes, so a write can never leave the command buffer. */
static int PCDyldMaterializeFieldOffset(uint32_t cmd, const char *fieldName, uint32_t cmdsize, uint32_t *fieldOffset)
{
    uint32_t off = 0U;
    if (!PCDyldMaterializeFieldOffsetUnbounded(cmd, fieldName, cmdsize, &off)) return 0;
    if (cmdsize < 4U || off > cmdsize - 4U) return 0;
    *fieldOffset = off; return 1;
}

int PCDyldSharedCacheMaterializeStandaloneImage(
    const char *cachePath,
    const char *imagePath,
    const char *outputMachOPath,
    const char *reportPath,
    PCDyldSharedCacheStandaloneMaterializationResult *result)
{
    int structuralWitnessValid=0;
    struct stat reopenedIdentity;
    int publication=0;
    int openClass = PC_DYLD_FAIL_ABSENT;
    int copyClass = PC_DYLD_FAIL_ABSENT;
    PCDyldSharedCacheReconstructionResult structural;
    PCDyldSharedCacheLinkeditAnalysisResult linkedit;
    PCDyldSharedCacheStandaloneLinkeditPlanResult plan;
    PCDyldSharedCacheFixupAnalysisResult fixups;
    char outputTemp[PATH_MAX], structuralReport[PATH_MAX], linkeditReport[PATH_MAX];
    char planReport[PATH_MAX], fixupReport[PATH_MAX], reportTemp[PATH_MAX];
    struct PCDyldMaterializeRange *ranges;
    struct PCDyldMaterializeReference *refs;
    struct PCDyldMaterializeRewrite *rewrites;
    uint32_t rangeCount, refCount, rewriteCount;
    FILE *stream;
    char line[2048];
    unsigned int ri;
    int sourceFD, outputFD, reportFD;
    uint64_t cacheSize, targetSize, reportSize, outputBoundSize;
    unsigned char zeroByte;
    unsigned char machHeader[PCDYLD_MACH_HEADER_SIZE];
    unsigned char *commands;
    uint32_t commandCount, commandBytes, cursor, commandIndex;
    int bigEndian, ok;
    dev_t linkeditDevice, planDevice;
    ino_t linkeditInode, planInode;

    if (result == NULL) return -1;
    memset(result,0,sizeof(*result));
    if (cachePath==NULL || imagePath==NULL || outputMachOPath==NULL || reportPath==NULL) {
        PCDyldSetStandaloneMaterializationError(result,PC_DYLD_FAIL_OUTPUT_IO, "Cache, image, output and report paths are required."); return -1;
    }
    if (strlen(outputMachOPath)+64U>=sizeof(outputTemp) || strlen(reportPath)+64U>=sizeof(reportTemp)) {
        PCDyldSetStandaloneMaterializationError(result,PC_DYLD_FAIL_OUTPUT_IO, "Standalone materialization path exceeds bounded path storage."); return -1;
    }
    sprintf(outputTemp,"%s.materialize-stage-%ld",outputMachOPath,(long)getpid());
    sprintf(structuralReport,"%s.structural-stage-%ld",reportPath,(long)getpid());
    sprintf(linkeditReport,"%s.linkedit-stage-%ld",reportPath,(long)getpid());
    sprintf(planReport,"%s.plan-stage-%ld",reportPath,(long)getpid());
    sprintf(fixupReport,"%s.fixup-stage-%ld",reportPath,(long)getpid());
    sprintf(reportTemp,"%s.tmp-%ld",reportPath,(long)getpid());
    unlink(outputTemp); unlink(structuralReport); unlink(linkeditReport); unlink(planReport); unlink(fixupReport); unlink(reportTemp);

    memset(&structural,0,sizeof(structural));
    if (PCDyldSharedCacheReconstructImageBound(cachePath,imagePath,outputTemp,structuralReport,&structural,&structuralWitnessValid)!=0 || !structural.structuralValid) {
        PCDyldSetStandaloneMaterializationError(result, structural.failureClass, structural.errorMessage); goto fail;
    }
    if (structural.unresolvedSectionOffsetCount!=0U) {
        /* W2P6-03: stale section/relocation offsets the reconstruction could not remap are not rewritten by the LINKEDIT plan. */
        result->unresolvedLinkeditReferenceCount=structural.unresolvedSectionOffsetCount;
        PCDyldSetStandaloneMaterializationError(result,PC_DYLD_FAIL_INPUT, "STANDALONE_LINKEDIT_UNRESOLVED: structural reconstruction left section or relocation offsets unresolved."); goto fail;
    }
    bigEndian=structural.cacheBigEndian;
    result->cacheBigEndian=bigEndian;

    memset(&linkedit,0,sizeof(linkedit));
    linkeditDevice=(dev_t)0; linkeditInode=(ino_t)0;   /* W3G5-14: bind the stage report to the identity its producer wrote (as the planner does) */
    if (PCDyldSharedCacheAnalyzeLinkeditBound(cachePath,imagePath,linkeditReport,&linkedit,&linkeditDevice,&linkeditInode)!=0 || !linkedit.analysisValid) {
        PCDyldSetStandaloneMaterializationError(result, linkedit.failureClass, linkedit.errorMessage); goto fail;
    }
    memset(&plan,0,sizeof(plan));
    planDevice=(dev_t)0; planInode=(ino_t)0;   /* W3G5-14: the plan stage report is bound to its producer's identity too */
    if (PCDyldSharedCachePlanStandaloneLinkeditBound(cachePath,imagePath,planReport,&plan,&planDevice,&planInode)!=0 || !plan.planValid) {
        PCDyldSetStandaloneMaterializationError(result,plan.failureClass,plan.errorMessage); goto fail;
    }
    if (!plan.packingComplete || plan.unresolvedOtherCount!=0U) {
        result->unresolvedLinkeditReferenceCount=plan.unresolvedOtherCount;
        PCDyldSetStandaloneMaterializationError(result,PC_DYLD_FAIL_INPUT, "STANDALONE_LINKEDIT_UNRESOLVED: standalone LINKEDIT plan contains unresolved non-signature payloads."); goto fail;
    }
    memset(&fixups,0,sizeof(fixups));
    if (PCDyldSharedCacheAnalyzeFixups(cachePath,imagePath,fixupReport,&fixups)!=0 || !fixups.analysisValid) {
        PCDyldSetStandaloneMaterializationError(result, fixups.failureClass, fixups.errorMessage); goto fail;
    }
    result->unsupportedFixupCount=fixups.unsupportedOrUnresolvedCount;
    if (fixups.unsupportedOrUnresolvedCount!=0U) {
        PCDyldSetStandaloneMaterializationError(result,PC_DYLD_FAIL_INPUT, "STANDALONE_FIXUPS_UNRESOLVED: PPC fixup inventory contains unsupported or unresolved records."); goto fail;
    }

    ranges=(struct PCDyldMaterializeRange *)calloc(PCDYLD_MATERIALIZE_MAX_RANGES,sizeof(*ranges));
    refs=(struct PCDyldMaterializeReference *)calloc(PCDYLD_MATERIALIZE_MAX_REFERENCES,sizeof(*refs));
    rewrites=(struct PCDyldMaterializeRewrite *)calloc(PCDYLD_MATERIALIZE_MAX_REWRITES,sizeof(*rewrites));
    if (ranges==NULL || refs==NULL || rewrites==NULL) {
        free(ranges); free(refs); free(rewrites);
        PCDyldSetStandaloneMaterializationError(result,PC_DYLD_FAIL_ALLOCATION, "Insufficient memory for bounded standalone materialization metadata."); goto fail;
    }
    rangeCount=0U; refCount=0U; rewriteCount=0U;

    reportFD=-1; reportSize=0ULL;
    if (!PCDyldOpenBoundRegularFileMatching(linkeditReport,1ULL,linkeditDevice,linkeditInode,&reportFD,&reportSize)) {
        free(ranges); free(refs); free(rewrites); PCDyldSetStandaloneMaterializationError(result,PC_DYLD_FAIL_OUTPUT_IO, "Could not bind retained LINKEDIT analysis to one regular inode."); goto fail;
    }
    stream=fdopen(reportFD,"r");
    if (stream==NULL) { close(reportFD); free(ranges); free(refs); free(rewrites); PCDyldSetStandaloneMaterializationError(result,PC_DYLD_FAIL_OUTPUT_IO, "Could not open bound LINKEDIT analysis stream."); goto fail; }
    while (fgets(line,sizeof(line),stream)!=NULL) {
        if (strncmp(line,"reference[",10U)==0) {
            if (refCount>=PCDYLD_MATERIALIZE_MAX_REFERENCES || !PCDyldMaterializeParseReference(line,&refs[refCount])) {
                fclose(stream); free(ranges); free(refs); free(rewrites); PCDyldSetStandaloneMaterializationError(result,PC_DYLD_FAIL_OUTPUT_IO, "Malformed or excessive LINKEDIT reference inventory."); goto fail;
            }
            refCount++;
        }
    }
    {
        int clean=!ferror(stream) && feof(stream);
        int closed=fclose(stream);
        if (!clean || closed!=0 || refCount!=linkedit.referenceCount) {
            free(ranges); free(refs); free(rewrites); PCDyldSetStandaloneMaterializationError(result,PC_DYLD_FAIL_OUTPUT_IO, "LINKEDIT reference inventory was incomplete or unreadable."); goto fail;
        }
    }

    reportFD=-1; reportSize=0ULL;
    if (!PCDyldOpenBoundRegularFileMatching(planReport,1ULL,planDevice,planInode,&reportFD,&reportSize)) {
        free(ranges); free(refs); free(rewrites); PCDyldSetStandaloneMaterializationError(result,PC_DYLD_FAIL_OUTPUT_IO, "Could not bind standalone LINKEDIT plan to one regular inode."); goto fail;
    }
    stream=fdopen(reportFD,"r");
    if (stream==NULL) { close(reportFD); free(ranges); free(refs); free(rewrites); PCDyldSetStandaloneMaterializationError(result,PC_DYLD_FAIL_OUTPUT_IO, "Could not open bound standalone LINKEDIT plan stream."); goto fail; }
    while (fgets(line,sizeof(line),stream)!=NULL) {
        if (strncmp(line,"packed_range[",13U)==0) {
            unsigned int idx; unsigned long long ss,se,ds,ln;
            if (rangeCount>=PCDYLD_MATERIALIZE_MAX_RANGES ||
                sscanf(line,"packed_range[%u]=source_start=0x%llx source_end=0x%llx byte_length=%llu standalone_start=0x%llx",
                    &idx,&ss,&se,&ln,&ds)!=5) {
                fclose(stream); free(ranges); free(refs); free(rewrites); PCDyldSetStandaloneMaterializationError(result,PC_DYLD_FAIL_OUTPUT_IO, "Malformed standalone packed-range plan."); goto fail;
            }
            (void)idx; (void)ln;
            ranges[rangeCount].sourceStart=(uint64_t)ss; ranges[rangeCount].sourceEnd=(uint64_t)se; ranges[rangeCount].standaloneStart=(uint64_t)ds; rangeCount++;
        } else if (strncmp(line,"rewrite=",8U)==0) {
            char commandName[32], fieldName[48], action[96], offsetToken[64]; unsigned int cached; unsigned long long proposed;
            uint32_t refCommandIndex=0U; int parsed=0;
            proposed=0ULL; action[0]='\0';
            if (sscanf(line,"rewrite=command=%31s field=%47s cached_offset=0x%x proposed_offset=%63s action=%95s",
                    commandName,fieldName,&cached,offsetToken,action)==5) {
                char trailing;
                if (strcmp(action,"PACK_PRESERVED_RANGE")==0)
                    parsed=(sscanf(offsetToken,"0x%llx%c",&proposed,&trailing)==1);
                else if (strcmp(action,"OMIT_PAYLOAD_CANDIDATE_COMMAND_EDIT_DEFERRED")==0)
                    parsed=(strcmp(offsetToken,"NONE")==0);
                else if (strcmp(action,"REGENERATE_AFTER_FINAL_PACKING")==0)
                    parsed=(strcmp(offsetToken,"DEFERRED")==0);
            }
            if (!parsed || rewriteCount>=PCDYLD_MATERIALIZE_MAX_REWRITES ||
                !PCDyldMaterializeFindReference(refs,refCount,commandName,fieldName,(uint32_t)cached,&refCommandIndex)) {
                fclose(stream); free(ranges); free(refs); free(rewrites); PCDyldSetStandaloneMaterializationError(result,PC_DYLD_FAIL_OUTPUT_IO, "Standalone rewrite could not be rebound to its exact LINKEDIT consumer."); goto fail;
            }
            rewrites[rewriteCount].commandIndex=refCommandIndex;
            strncpy(rewrites[rewriteCount].commandName,commandName,sizeof(rewrites[rewriteCount].commandName)-1U);
            strncpy(rewrites[rewriteCount].fieldName,fieldName,sizeof(rewrites[rewriteCount].fieldName)-1U);
            rewrites[rewriteCount].cachedOffset=(uint32_t)cached;
            rewrites[rewriteCount].proposedOffset=(uint64_t)proposed;
            if (strcmp(action,"PACK_PRESERVED_RANGE")==0) rewrites[rewriteCount].kind=1;
            else if (strcmp(action,"OMIT_PAYLOAD_CANDIDATE_COMMAND_EDIT_DEFERRED")==0) rewrites[rewriteCount].kind=2;
            else if (strcmp(action,"REGENERATE_AFTER_FINAL_PACKING")==0) rewrites[rewriteCount].kind=3;
            else { fclose(stream); free(ranges); free(refs); free(rewrites); PCDyldSetStandaloneMaterializationError(result,PC_DYLD_FAIL_OUTPUT_IO, "Standalone rewrite plan contains an invalid action."); goto fail; }
            rewriteCount++;
        }
    }
    {
        int clean=!ferror(stream) && feof(stream);
        int closed=fclose(stream);
        if (!clean || closed!=0 || rangeCount!=plan.preservedRangeCount || rewriteCount!=plan.rewriteCount) {
            free(ranges); free(refs); free(rewrites); PCDyldSetStandaloneMaterializationError(result,PC_DYLD_FAIL_OUTPUT_IO, "Standalone LINKEDIT plan was incomplete or unreadable."); goto fail;
        }
    }

    if (!PCDyldOpenBoundRegularFile(cachePath,32ULL,&sourceFD,&cacheSize,&openClass)) {
        free(ranges); free(refs); free(rewrites); PCDyldSetStandaloneMaterializationError(result,(openClass==PC_DYLD_FAIL_ALLOCATION?PC_DYLD_FAIL_ALLOCATION:PC_DYLD_FAIL_INPUT_IO), "Could not reopen stable source cache for standalone range copy."); goto fail;
    }
    outputBoundSize=0ULL; outputFD=-1;
    if (!PCDyldOpenBoundRegularFileReadWrite(outputTemp,1ULL,&outputFD,&outputBoundSize) ||
        fstat(outputFD,&reopenedIdentity)!=0 || !S_ISREG(reopenedIdentity.st_mode) ||
        (uint64_t)reopenedIdentity.st_dev!=structural.outputDevice || (uint64_t)reopenedIdentity.st_ino!=structural.outputInode ||
        outputBoundSize!=structural.outputSize) {
        if(outputFD>=0) close(outputFD);
        close(sourceFD); free(ranges); free(refs); free(rewrites); PCDyldSetStandaloneMaterializationError(result,PC_DYLD_FAIL_OUTPUT_IO, "Could not rebind the exact structural image inode for bounded standalone rewrite."); goto fail;
    }
    if (!PCDyldSeekRead(outputFD,0ULL,machHeader,sizeof(machHeader),structural.outputSize)) {
        close(outputFD); close(sourceFD); free(ranges); free(refs); free(rewrites); PCDyldSetStandaloneMaterializationError(result,PC_DYLD_FAIL_OUTPUT_IO, "Could not read structural Mach-O header before standalone rewrite."); goto fail;
    }
    commandCount=PCDyldReadU32(machHeader+16,bigEndian);
    commandBytes=PCDyldReadU32(machHeader+20,bigEndian);
    if (commandCount==0U || commandCount>PCDYLD_MAX_COMMANDS || commandBytes==0U || commandBytes>PCDYLD_MAX_COMMAND_BYTES) {
        close(outputFD); close(sourceFD); free(ranges); free(refs); free(rewrites); PCDyldSetStandaloneMaterializationError(result,PC_DYLD_FAIL_OUTPUT_IO, "Structural Mach-O command envelope changed before standalone rewrite."); goto fail;
    }
    commands=(unsigned char *)malloc(commandBytes);
    if (commands==NULL || !PCDyldSeekRead(outputFD,PCDYLD_MACH_HEADER_SIZE,commands,commandBytes,structural.outputSize)) {
        free(commands); close(outputFD); close(sourceFD); free(ranges); free(refs); free(rewrites); PCDyldSetStandaloneMaterializationError(result,PC_DYLD_FAIL_OUTPUT_IO, "Could not read structural Mach-O commands before standalone rewrite."); goto fail;
    }

    targetSize=PCDyldAlignPage(plan.packedDataEnd);
    if (targetSize < structural.outputSize) targetSize=structural.outputSize;
    if (targetSize==0ULL || targetSize>PCDYLD_MAX_OUTPUT_BYTES || targetSize>(uint64_t)LONG_MAX) {
        free(commands); close(outputFD); close(sourceFD); free(ranges); free(refs); free(rewrites); PCDyldSetStandaloneMaterializationError(result,PC_DYLD_FAIL_INPUT, "Standalone materialization exceeds bounded output size."); goto fail;
    }
    if (targetSize>structural.outputSize) {
        zeroByte=0U;
        if (!PCDyldSeekWrite(outputFD,targetSize-1ULL,&zeroByte,1U)) {
            free(commands); close(outputFD); close(sourceFD); free(ranges); free(refs); free(rewrites); PCDyldSetStandaloneMaterializationError(result,PC_DYLD_FAIL_OUTPUT_IO, "Could not extend bounded standalone analysis image."); goto fail;
        }
    }
    ok=1;
    for (ri=0U; ok && ri<rangeCount; ri++) {
        uint64_t length=ranges[ri].sourceEnd-ranges[ri].sourceStart;
        if (ranges[ri].sourceEnd<ranges[ri].sourceStart || ranges[ri].standaloneStart>targetSize || length>targetSize-ranges[ri].standaloneStart) ok=0;
        else ok=PCDyldCopyRange(sourceFD,outputFD,ranges[ri].sourceStart,ranges[ri].standaloneStart,length,cacheSize,&copyClass);
    }
    if (!ok) {
        free(commands); close(outputFD); close(sourceFD); free(ranges); free(refs); free(rewrites); PCDyldSetStandaloneMaterializationError(result,(copyClass!=PC_DYLD_FAIL_ABSENT?copyClass:PC_DYLD_FAIL_OUTPUT_IO), "Could not copy a planned LINKEDIT range into standalone analysis image."); goto fail;
    }

    for (ri=0U; ri<rewriteCount; ri++) {
        uint32_t c=0U; uint32_t cmd=0U,cmdsize=0U,fieldOffset=0U; unsigned char *command=NULL;
        for (commandIndex=0U; commandIndex<commandCount; commandIndex++) {
            if (c+8U>commandBytes) break;
            command=commands+c; cmd=PCDyldReadU32(command,bigEndian); cmdsize=PCDyldReadU32(command+4,bigEndian);
            if (cmdsize<8U || c+8U>commandBytes || cmdsize>commandBytes-c) break; /* W1-16-001 */
            if (commandIndex==rewrites[ri].commandIndex) break;
            c+=cmdsize;
        }
        if (commandIndex!=rewrites[ri].commandIndex || command==NULL || !PCDyldMaterializeFieldOffset(cmd,rewrites[ri].fieldName,cmdsize,&fieldOffset)) {
            free(commands); close(outputFD); close(sourceFD); free(ranges); free(refs); free(rewrites); PCDyldSetStandaloneMaterializationError(result,PC_DYLD_FAIL_OUTPUT_IO, "Standalone rewrite lost exact load-command field identity."); goto fail;
        }
        if (rewrites[ri].kind==1) {
            if (rewrites[ri].proposedOffset>0xffffffffULL) {
                free(commands); close(outputFD); close(sourceFD); free(ranges); free(refs); free(rewrites); PCDyldSetStandaloneMaterializationError(result,PC_DYLD_FAIL_INPUT, "Standalone LINKEDIT offset exceeds 32-bit Mach-O field width."); goto fail;
            }
            PCDyldWriteU32(command+fieldOffset,(uint32_t)rewrites[ri].proposedOffset,bigEndian);
        } else {
            PCDyldWriteU32(command+fieldOffset,0U,bigEndian);
            if (fieldOffset+8U<=cmdsize) PCDyldWriteU32(command+fieldOffset+4U,0U,bigEndian);
        }
    }

    /* Extend the structural __LINKEDIT segment to cover the deterministic packed
     * ranges.  The file remains analysis-only: fixups are inventoried, not applied. */
    cursor=0U;
    for (commandIndex=0U; commandIndex<commandCount; commandIndex++) {
        unsigned char *command; uint32_t cmd,cmdsize;
        if (cursor+8U>commandBytes) break;
        command=commands+cursor; cmd=PCDyldReadU32(command,bigEndian); cmdsize=PCDyldReadU32(command+4,bigEndian);
        if (cmdsize<8U || cmdsize>commandBytes-cursor) break; /* W1-16-001 */
        if (cmd==PCDYLD_LC_SEGMENT && cmdsize>=PCDYLD_SEGMENT_COMMAND_SIZE && memcmp(command+8,"__LINKEDIT",10U)==0) {
            uint32_t fileoff=PCDyldReadU32(command+32,bigEndian);
            uint32_t oldVMSize=PCDyldReadU32(command+28,bigEndian);
            uint64_t newFileSize=(plan.packedDataEnd>(uint64_t)fileoff?plan.packedDataEnd-(uint64_t)fileoff:0ULL);
            uint64_t newVMSize=PCDyldAlignPage(newFileSize);
            if (newFileSize>0xffffffffULL || newVMSize>0xffffffffULL) {
                free(commands); close(outputFD); close(sourceFD); free(ranges); free(refs); free(rewrites); PCDyldSetStandaloneMaterializationError(result,PC_DYLD_FAIL_INPUT, "Standalone __LINKEDIT extent exceeds 32-bit Mach-O bounds."); goto fail;
            }
            PCDyldWriteU32(command+36,(uint32_t)newFileSize,bigEndian);
            if (newVMSize>(uint64_t)oldVMSize) PCDyldWriteU32(command+28,(uint32_t)newVMSize,bigEndian);
        }
        cursor+=cmdsize;
    }

    if (!PCDyldSeekWrite(outputFD,PCDYLD_MACH_HEADER_SIZE,commands,commandBytes)) {
        free(commands); close(outputFD); close(sourceFD); free(ranges); free(refs); free(rewrites); PCDyldSetStandaloneMaterializationError(result,PC_DYLD_FAIL_OUTPUT_IO, "Could not persist standalone load-command rewrites."); goto fail;
    }
    free(commands);
    {
        int outputSynced=PCDyldSyncOutput(outputFD,outputTemp);
        int outputClosed=close(outputFD);
        close(sourceFD); free(ranges); free(refs); free(rewrites);
        if (!outputSynced || outputClosed!=0) { PCDyldSetStandaloneMaterializationError(result,PC_DYLD_FAIL_OUTPUT_IO, "Could not synchronize or close rewritten standalone output."); goto fail; }
    }

    stream=PCDyldOpenExclusiveOutputStream(reportTemp);
    if (stream==NULL) { PCDyldSetStandaloneMaterializationError(result,PC_DYLD_FAIL_OUTPUT_IO, "Could not create standalone materialization report."); goto fail; }
    fprintf(stream,"Pantheon Code Binary Lab validated PPC dyld-cache standalone analysis materialization\n");
    fprintf(stream,"materialization_status=STANDALONE_ANALYSIS_VALIDATED\n");
    fprintf(stream,"safety_boundary=NOT_INSTALLABLE_NOT_A_REPAIR_CANDIDATE\n");
    fprintf(stream,"runtime_load_validated=NO\ninstallable=NO\nrepair_candidate=NO\nsource_cache_modified=NO\n");
    fprintf(stream,"source_cache=%s\nimage_path=%s\n",cachePath,imagePath);
    fprintf(stream,"preserved_range_count=%u\nrewrite_count=%u\nunresolved_linkedit_reference_count=%u\nunsupported_fixup_count=%llu\n",
        rangeCount,rewriteCount,plan.unresolvedOtherCount,(unsigned long long)fixups.unsupportedOrUnresolvedCount);
    fprintf(stream,"code_signature_action=OMIT_FOR_ANALYSIS_IMAGE_REGENERATE_IF_RUNTIME_USE_IS_EVER_SEPARATELY_AUTHORISED\n");
    fprintf(stream,"split_segment_info_action=OMIT_SHARED_CACHE_CONSTRUCTION_METADATA\nfixups_applied=NO\nfixups_fully_accounted=YES\n");
    if (!PCDyldFinalizeReport(stream,reportTemp)) { unlink(reportTemp); PCDyldSetStandaloneMaterializationError(result,PC_DYLD_FAIL_OUTPUT_IO, "Could not finalize standalone materialization report."); goto fail; }

    if ((publication=PCDyldPublishOutput(outputTemp, outputMachOPath))!=1) { unlink(reportTemp); PCDyldSetStandaloneMaterializationError(result,PC_DYLD_FAIL_OUTPUT_IO, PCDyldPublicationError(publication,"Could not atomically publish standalone analysis image.")); goto fail; }
    if ((publication=PCDyldPublishOutput(reportTemp,reportPath))!=1) { PCDyldUnlinkMatchingOutput(outputMachOPath,structural.outputDevice,structural.outputInode); PCDyldSetStandaloneMaterializationError(result,PC_DYLD_FAIL_OUTPUT_IO, PCDyldPublicationError(publication,"Could not atomically publish standalone analysis report.")); goto fail; }
    unlink(structuralReport); unlink(linkeditReport); unlink(planReport); unlink(fixupReport);
    result->preservedRangeCount=rangeCount;
    result->rewriteCount=rewriteCount;
    result->unresolvedLinkeditReferenceCount=0U;
    result->unsupportedFixupCount=0U;
    result->outputSize=targetSize;
    result->materializationValid=1;
    result->standaloneValidated=1;
    result->runtimeLoadValidated=0;
    result->installable=0;
    return 0;

fail:
    if (structuralWitnessValid) PCDyldUnlinkMatchingOutput(outputTemp,structural.outputDevice,structural.outputInode);
    unlink(structuralReport); unlink(linkeditReport); unlink(planReport); unlink(fixupReport); unlink(reportTemp);
    return -1;
}

/* G5C16 rule NM (amend-provenance §4.4.2): the host-observable discriminator that separates "the model chose a file
 * that has no 32-bit PowerPC code" (MODEL_INPUT) from "nm failed on a PPC Mach-O" (ENVIRONMENT).  Thin files must be
 * MH_MAGIC (big-endian 0xfeedface) with cputype 18; fat files (0xcafebabe) must carry a cputype-18 slice inside the
 * file.  Bounded, read-only, no allocation. */
int PCMachOFileHasPowerPCSlice(const char *path, int *error)
{
    unsigned char head[8];
    unsigned char arch[20];
    int descriptor;
    uint64_t size;
    uint32_t magic;
    uint32_t nfat;
    uint32_t i;
    int found;
    int failureClass;

    if (error != NULL) *error = 0;
    if (path == NULL || path[0] == '\0') {
        if (error != NULL) *error = EINVAL;
        return 0;
    }
    descriptor = -1;
    size = 0ULL;
    failureClass = PC_DYLD_FAIL_ABSENT;
    errno = 0;
    if (!PCDyldOpenBoundRegularFile(path, 8ULL, &descriptor, &size, &failureClass)) {
        if (error != NULL) *error = (errno != 0 ? errno : EINVAL);
        return 0;
    }
    errno = 0;
    if (!PCDyldSeekRead(descriptor, 0ULL, head, sizeof(head), size)) {
        if (error != NULL) *error = (errno != 0 ? errno : EIO);
        close(descriptor);
        return 0;
    }
    magic = PCDyldReadU32(head, 1);
    found = 0;
    if (magic == PCDYLD_MH_MAGIC) {
        found = (PCDyldReadU32(head + 4, 1) == PCDYLD_CPU_TYPE_POWERPC);
    }
    else if (magic == 0xcafebabeU) {
        nfat = PCDyldReadU32(head + 4, 1);
        if (nfat > 0U && nfat <= 64U && 8ULL + (uint64_t)nfat * 20ULL <= size) {
            for (i = 0U; i < nfat && !found; i++) {
                errno = 0;
                if (!PCDyldSeekRead(descriptor, 8ULL + (uint64_t)i * 20ULL, arch, sizeof(arch), size)) {
                    if (error != NULL) *error = (errno != 0 ? errno : EIO);
                    break;
                }
                if (PCDyldReadU32(arch, 1) == PCDYLD_CPU_TYPE_POWERPC) {
                    uint64_t offset = (uint64_t)PCDyldReadU32(arch + 8, 1);
                    uint64_t length = (uint64_t)PCDyldReadU32(arch + 12, 1);
                    if (offset <= size && length <= size - offset) found = 1;
                }
            }
        }
    }
    close(descriptor);
    return found;
}
