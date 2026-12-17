/*
 * PCConductorPaging.h -- portable C (C89, GCC 4.0): bounded, byte-exact, digest-bound paged retrieval of retained results, SHA-256,
 * CRC-32, counted bounded file reads and a crash-safe atomic file replace.  Adds no authority and decides nothing scientific.
 *
 * WHAT A PAGE IS
 *   A page is a run of WHOLE UTF-8 units of the original bytes.  A unit is one strictly valid UTF-8 sequence (1-4 bytes; no overlongs,
 *   no surrogates, nothing above U+10FFFF) or ONE byte that is not part of a valid sequence.  A page never ends inside a valid
 *   sequence.  Invalid bytes are returned verbatim (the original is never repaired, re-encoded or substituted) and are FLAGGED.
 *   Concatenating the pages from offset 0 reproduces the original byte-for-byte.
 *
 * HONESTY RULES (enforced and tested)
 *   - `complete` is 1 only when this single page is the entire payload (offset 0 and nothing follows).  Any page that does not
 *     cover the whole payload has complete == 0 and carries total_bytes, offset, next_offset and (when more follows) a cursor.
 *   - Digest binding: every call streams the WHOLE payload once, hashing it, and the returned page bytes come from that same pass.
 *     If `expected_sha256` is given and does not match, NO content is returned.  If it is NULL the payload is an unbound LEGACY record:
 *     the computed digest is reported but digest_status is PC_DIGEST_UNBOUND_LEGACY, never "verified".
 *   - A cursor is bound to (offset, total size, digest prefix).  A cursor against a changed payload is PC_PAGE_E_CURSOR_STALE; one whose
 *     offset is not a unit boundary or whose checksum fails is PC_PAGE_E_CURSOR_INVALID.
 *   - Cost of one call is O(payload size) streamed in fixed 64 KiB chunks (bounded memory), never O(history).  That is the price of
 *     checking the digest on every call without trusting a cache; callers reading a large payload
 *     sequentially should use large pages (up to 64 KiB) rather than 512-byte pages.
 */
#ifndef PC_CONDUCTOR_PAGING_H
#define PC_CONDUCTOR_PAGING_H
#include <stddef.h>

#define PC_PAGE_MAX_PAYLOAD (16UL * 1024UL * 1024UL)  /* whole-buffer helper bound; RANGE itself streams */
#define PC_PAGE_MAX_BYTES 65536U                      /* hard page ceiling; larger requests are clamped and flagged */
#define PC_PAGE_MIN_BYTES 4U                          /* a page must be able to hold one maximal UTF-8 unit */
#define PC_PAGE_CURSOR_MAX 96
#define PC_SHA256_HEX 65

typedef enum {
    PC_PAGE_OK = 0,
    PC_PAGE_E_ARG,                 /* NULL/too-small buffer, max_bytes < PC_PAGE_MIN_BYTES, malformed expected digest */
    PC_PAGE_E_OPEN,                /* missing, not a regular file, symlink, multiply-linked, or unreadable */
    PC_PAGE_E_TOO_LARGE,           /* file size is not representable by the cursor's unsigned-long offsets */
    PC_PAGE_E_RACE,                /* the file changed while it was read */
    PC_PAGE_E_DIGEST_MISMATCH,     /* bound digest does not match the bytes: nothing is returned */
    PC_PAGE_E_CURSOR_INVALID,
    PC_PAGE_E_CURSOR_STALE,
    PC_PAGE_E_IO
} pc_page_status;

#define PC_PAGE_F_INVALID_UTF8_IN_PAGE 1U  /* this page contains at least one byte that is not part of a valid UTF-8 sequence */
#define PC_PAGE_F_MULTIBYTE_IN_PAGE 2U     /* this page contains at least one valid multibyte sequence */
#define PC_PAGE_F_PAYLOAD_INVALID_UTF8 4U  /* somewhere in the whole payload there is invalid UTF-8 */
#define PC_PAGE_F_CLAMPED 8U               /* the caller asked for more than PC_PAGE_MAX_BYTES / its buffer; the page is shorter */

typedef enum { PC_DIGEST_VERIFIED = 1, PC_DIGEST_UNBOUND_LEGACY = 2 } pc_digest_status;

typedef struct {
    unsigned long total_bytes;       /* explicit total size of the original */
    unsigned long offset;            /* first byte of this page */
    unsigned long length;            /* bytes in this page */
    unsigned long next_offset;       /* offset + length */
    int has_more;
    int complete;                    /* see HONESTY RULES */
    unsigned int flags;
    pc_digest_status digest_status;
    char sha256[PC_SHA256_HEX];      /* hex of the whole payload as read */
    char next_cursor[PC_PAGE_CURSOR_MAX];  /* "" when !has_more */
} pc_page_info;

/* Read one page.  cursor: NULL or "" for the first page, otherwise a next_cursor from this payload.  out must have room for
 * max_bytes + 1; the page is NUL-terminated for convenience but `info->length` is authoritative (payloads may contain NUL).
 * On any non-OK status out[0] == '\0' and info->length == 0 (when out/info are usable). */
pc_page_status pc_page_read(const char *path, const char *expected_sha256, const char *cursor, size_t max_bytes,
                            char *out, size_t out_cap, pc_page_info *info);
/* Page bytes already read and validated by their existing owner; shares cursor and UTF-8 handling with file paging. */
pc_page_status pc_page_read_memory(const void *data, size_t length, const char *expected_sha256, const char *cursor, size_t max_bytes,
                                   char *out, size_t out_cap, pc_page_info *info);
/* Legacy refusal fallback after a full pager UTF-8/digest verification. The
 * selective result is only a bounded display projection; original bytes stay
 * authoritative. Input is rehashed during this scan and must match exactly. */
pc_page_status pc_page_legacy_refusal(const char *path, const char *expected_sha256, unsigned long length,
                                      char *out, size_t out_cap);
const char *pc_page_status_name(pc_page_status s);

/* Text for the context/tool reply that accompanies a page: handle, total bytes, digest status, range shown, and an explicit
 * statement that the payload is NOT complete when it is not.  Returns bytes written (NUL-terminated), 0 if cap too small. */
size_t pc_page_describe(const char *handle, const pc_page_info *info, char *out, size_t cap);

/* Validity of a whole in-memory buffer: returns 1 if strictly valid UTF-8. */
int pc_utf8_valid(const char *s, size_t n);

/* Durable retention writer: temp file in the same directory, fsync, rename, fsync the directory.  Digest of the exact bytes is
 * returned.  ORDER FOR CALLERS: retain the payload (this call) BEFORE committing the owner record that names its digest; a crash
 * in between leaves an unreferenced payload (harmless), never a committed record that names missing bytes. */

/* ---- primitives shared with PCConductorRefs.c / PCConductorCheckpoint.c ---- */
void pc_sha256_hex(const void *data, size_t len, char out[PC_SHA256_HEX]);
unsigned long pc_crc32(unsigned long crc, const void *data, size_t len);   /* start with 0 */
/* Atomic replace: write path.tmp, flush, rename over path, flush the directory.  Returns 0 or -1.  A crash leaves either the old
 * file intact or the new file complete (a stale path.tmp may remain and is ignored/overwritten). */
int pc_fs_atomic_replace(const char *path, const void *data, size_t len);
/* Bounded read of a whole regular file (no symlink, nlink 1).  *buf is malloc'ed (NUL-terminated), free() it.  Returns 0 ok, 1 missing,
 * 2 too large (*len = file size, or SIZE_MAX if unrepresentable or not safely allocatable; no buffer), 3 other failure. */
int pc_fs_read_bounded(const char *path, size_t max, char **buf, size_t *len);

/* Instrumentation (not authority, not thread-safe): what the I/O primitives above touched since the last reset. */
typedef struct { unsigned long files_opened, bytes_read, bytes_hashed, bytes_written; } pc_io_counters;
extern pc_io_counters pc_io_stats;

#ifdef PC_CONDUCTOR_TESTING
/* Crash injection for pc_fs_atomic_replace: 0 none; 1 stop after a complete tmp (before rename); 2 stop after a HALF-written tmp;
 * 3 stop after rename (before directory flush).  The call returns -1 without cleanup, as a crash would leave things. */
extern int pc_fs_test_crash_stage;
#endif
#endif
