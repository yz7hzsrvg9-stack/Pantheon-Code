/*
 * PCStage16Record.h — flat owner-record text for the
 * lineage-level stores of Contract 01 (liveness attribution) and Contract 05
 * (resource ledger, lifecycle facts).
 *
 * A record is "key=value\n" lines; the first line is always schema_id.
 * Values are escaped (\\, \n, \r) so one value never spans lines. Records
 * are written only through the lineage owner's fenced atomic primitive
 * (pc_ln_write_record); this unit only formats, parses and lists them.
 *
 * Portable C (GCC 4.0 / Mac OS X 10.5; no ObjC, no blocks, no I/O policy).
 */
#ifndef PC_STAGE16_RECORD_H
#define PC_STAGE16_RECORD_H

#include <stddef.h>
#include "PCLineageCore.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    char *data;
    size_t length;
    size_t capacity;
    int failed;
} pc_rec_builder;

typedef struct {
    int count;
    int capacity;
    char **keys;
    char **values;
    int field_error;   /* C15 PER-MA-01: set by pc_rec_ull on a missing or non-canonical numeric field */
} pc_rec;

void pc_rec_builder_init(pc_rec_builder *b, const char *schema_id);
void pc_rec_put(pc_rec_builder *b, const char *key, const char *value);
void pc_rec_put_ull(pc_rec_builder *b, const char *key, unsigned long long value);
void pc_rec_builder_free(pc_rec_builder *b);

/* Parses one record file. Returns 0 on any malformed line. */
int pc_rec_parse_file(const char *path, pc_rec *out);
int pc_rec_parse_text(const char *text, size_t length, pc_rec *out);
void pc_rec_free(pc_rec *r);
const char *pc_rec_get(const pc_rec *r, const char *key);
/* Strict: a missing key, an empty value, a non-digit or an overflow sets r->field_error and returns 0.
 * Every loader rejects a record whose field_error is set (C15 PER-MA-01: no silent defaults). */
unsigned long long pc_rec_ull(const pc_rec *r, const char *key);
int pc_rec_field_error(const pc_rec *r);
/* 1 if the first line is schema_id=<schema>. */
int pc_rec_schema_is(const pc_rec *r, const char *schema);

/* Sorted names of every record in a lineage sub-directory (absent => 0
 * names). The caller frees with pc_rec_names_free. */
pc_ln_status pc_rec_list(const char *history_root, const char *lineage_id,
                         const char *relative_dir, char ***names_out,
                         int *count_out);
void pc_rec_names_free(char **names, int count);
/* Absolute path of a record (read-only). */
pc_ln_status pc_rec_path(const char *history_root, const char *lineage_id,
                         const char *relative_dir, const char *name,
                         char *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* PC_STAGE16_RECORD_H */
