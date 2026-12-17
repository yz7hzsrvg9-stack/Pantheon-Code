#ifndef PC_TEXT_STREAM_CORE_H
#define PC_TEXT_STREAM_CORE_H
/* IR1 T-02 / T-01: bounded streaming access to large text files (logs, build output, saved otool dumps).
 * Memory is bounded by one PC_TS_CHUNK read buffer, one line buffer of at most PC_TS_LINE_WINDOW bytes, the output
 * buffer (caller's max_bytes) and a sparse line-offset index (one 8-byte offset per PC_TS_INDEX_STRIDE lines).
 * Line model (identical to read_file_range's in-memory model): lines are separated by '\n'; a trailing '\r' is not part
 * of the line; total_lines = number of '\n' + 1 (a file ending in '\n' has an empty last line).
 * Read-only: nothing here writes, and nothing here is authority.  Portable C (c99 / gnu89, GCC 4.0, Linux host). */
#include <stddef.h>
#include <sys/stat.h>

/* Byte-only presentation boundary helpers; invalid interior bytes stay unchanged. */
size_t pc_ts_utf8_safe_prefix_length(const unsigned char *bytes, size_t length);
size_t pc_ts_utf8_safe_tail_start(const unsigned char *bytes, size_t length, size_t start);

#define PC_TS_RANGE_STREAM_THRESHOLD (4ULL * 1024ULL * 1024ULL)
#define PC_TS_CHUNK          65536
#define PC_TS_LINE_WINDOW    65536
#define PC_TS_INDEX_STRIDE   64
#define PC_TS_DISPLAY_CAP    500
#define PC_TS_ROW_CAP        4000U   /* read_range: longer lines are cut with " ...[line truncated]" */

typedef struct {
    char *text;                     /* "N: line\n" rows, NUL-terminated; free with pc_ts_range_free */
    size_t text_len;
    unsigned long start_line, end_line, total_lines;
    int has_more;                   /* lines exist after end_line */
    int byte_limited;               /* output stopped at max_bytes before line_count lines */
    int index_reused;               /* the line index came from the cache (diagnostic) */
    int byte_lf_escaped;             /* qualified byte/LF presentation, not an edit base */
} pc_ts_range;

typedef struct {
    unsigned long long bytes_scanned;
    unsigned long lines_scanned;
    int stopped_early;              /* the callback asked to stop */
    int ascii_compatible, logical_lines_compatible;
} pc_ts_search_stats;

/* 1 when the first 8192 bytes contain NUL (the workspace's binary rule), 0 when not, -1 on read failure. */
int pc_ts_looks_binary(const char *path);

/* start_line is 1-based.  from_end != 0: the LAST line_count lines (start_line ignored).  max_bytes bounds `text`.
 * Returns 0, or -1 with a message in err (start beyond the file, unreadable, not a regular file, out of memory). */
/* Checked workspace range outcomes; successful calls do not declare a failure. */
#define PC_TS_CAUSE_UNKNOWN 0
#define PC_TS_CAUSE_INPUT 1
#define PC_TS_CAUSE_ENVIRONMENT 2
#define PC_TS_CAUSE_HOST 3
int pc_ts_read_range_checked(const char *path, const struct stat *before, unsigned long start_line,
                            unsigned long line_count, int from_end, size_t max_bytes, pc_ts_range *out,
                            char *err, size_t errcap, int *cause);
void pc_ts_range_free(pc_ts_range *r);

/* Literal search, one result per matching line (like search_text).  ascii_ci: ASCII case-insensitive.  A line longer than
 * PC_TS_LINE_WINDOW is searched in windows that overlap by needle_len-1 bytes, so no match is lost at a window or chunk
 * boundary.  fn receives the 1-based line number and up to PC_TS_DISPLAY_CAP bytes of the line (CR stripped); it returns
 * 0 to stop.  Returns 0, or -1 on read failure (stats then describe what was scanned before the failure). */
typedef int (*pc_ts_match_fn)(void *user, unsigned long line, const char *text, size_t len, int text_truncated);
int pc_ts_search(const char *path, const struct stat *selected, unsigned long long ceiling,
                 const char *needle, size_t needle_len, int ascii_ci,
                 pc_ts_match_fn fn, void *user, pc_ts_search_stats *stats);

/* IR1 T-05: fixed read-only Leopard reference corpora.  The table is closed; no caller can name another root.
 * pc_ts_corpus_root returns the fixed absolute root for a corpus name, or NULL (WORKSPACE and unknown names). */
#define PC_TS_CORPUS_COUNT 4
const char *pc_ts_corpus_name(int index);     /* 0..PC_TS_CORPUS_COUNT-1, else NULL */
const char *pc_ts_corpus_root(const char *name);

/* Confines `relative` (never absolute, no ".." component) to `root` after resolving every symbolic link of both.
 * PC_TS_CONFINE_OK: `out` holds the resolved absolute path, inside the resolved root (or equal to it). */
enum { PC_TS_CONFINE_OK = 0, PC_TS_CONFINE_ROOT_UNAVAILABLE = 1, PC_TS_CONFINE_ESCAPE = 2, PC_TS_CONFINE_NOT_FOUND = 3 };
int pc_ts_confine(const char *root, const char *relative, char *out, size_t cap);

/* Index cache control (tests): drop every cached line index. */
#endif
