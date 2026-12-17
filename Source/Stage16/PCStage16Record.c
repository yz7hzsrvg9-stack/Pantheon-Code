/*
 * PCStage16Record.c — . See PCStage16Record.h.
 */
#include "PCStage16Record.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <errno.h>

static void pc_rec_reserve(pc_rec_builder *b, size_t extra)
{
    size_t need;
    char *p;
    if (b->failed) return;
    need = b->length + extra + 1U;
    if (need <= b->capacity) return;
    while (b->capacity < need) b->capacity = (b->capacity == 0U ? 256U : b->capacity * 2U);
    p = (char *)realloc(b->data, b->capacity);
    if (p == NULL) { b->failed = 1; return; }
    b->data = p;
}

static void pc_rec_append(pc_rec_builder *b, const char *s, size_t n)
{
    pc_rec_reserve(b, n);
    if (b->failed) return;
    memcpy(b->data + b->length, s, n);
    b->length += n;
    b->data[b->length] = '\0';
}

void pc_rec_builder_init(pc_rec_builder *b, const char *schema_id)
{
    memset(b, 0, sizeof(*b));
    pc_rec_put(b, "schema_id", schema_id);
}

void pc_rec_put(pc_rec_builder *b, const char *key, const char *value)
{
    const char *v = (value != NULL ? value : "");
    const unsigned char *cursor = (const unsigned char *)key;
    /* Persisted keys are part of the parser grammar: never write a key that
       could introduce a second field, delimiter or line. */
    if (key == NULL || *key == '\0') { b->failed = 1; return; }
    while (*cursor != '\0') {
        unsigned char c = *cursor++;
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '.' ||
              c == '%' || c == '-')) { b->failed = 1; return; }
    }
    pc_rec_append(b, key, strlen(key));
    pc_rec_append(b, "=", 1U);
    for (; *v != '\0'; v++) {
        if (*v == '\\') pc_rec_append(b, "\\\\", 2U);
        else if (*v == '\n') pc_rec_append(b, "\\n", 2U);
        else if (*v == '\r') pc_rec_append(b, "\\r", 2U);
        else pc_rec_append(b, v, 1U);
    }
    pc_rec_append(b, "\n", 1U);
}

void pc_rec_put_ull(pc_rec_builder *b, const char *key, unsigned long long value)
{
    char text[32];
    sprintf(text, "%llu", value);
    pc_rec_put(b, key, text);
}

void pc_rec_builder_free(pc_rec_builder *b)
{
    free(b->data);
    memset(b, 0, sizeof(*b));
}

static int pc_rec_add(pc_rec *r, const char *key, size_t klen, const char *value, size_t vlen)
{
    char *k, *v;
    size_t i, j;
    if (r->count == r->capacity) {
        int nc = (r->capacity == 0 ? 16 : r->capacity * 2);
        char **nk = (char **)realloc(r->keys, (size_t)nc * sizeof(char *));
        char **nv;
        if (nk == NULL) return 0;
        r->keys = nk;
        nv = (char **)realloc(r->values, (size_t)nc * sizeof(char *));
        if (nv == NULL) return 0;
        r->values = nv;
        r->capacity = nc;
    }
    k = (char *)malloc(klen + 1U);
    v = (char *)malloc(vlen + 1U);
    if (k == NULL || v == NULL) { free(k); free(v); return 0; }
    memcpy(k, key, klen); k[klen] = '\0';
    for (i = 0U, j = 0U; i < vlen; i++) {
        if (value[i] == '\\' && i + 1U < vlen) {
            i++;
            if (value[i] == 'n') v[j++] = '\n';
            else if (value[i] == 'r') v[j++] = '\r';
            else if (value[i] == '\\') v[j++] = '\\';
            else { free(k); free(v); return 0; }
        } else if (value[i] == '\\') {
            free(k); free(v); return 0;
        } else {
            v[j++] = value[i];
        }
    }
    v[j] = '\0';
    r->keys[r->count] = k;
    r->values[r->count] = v;
    r->count++;
    return 1;
}

int pc_rec_parse_text(const char *text, size_t length, pc_rec *out)
{
    size_t start = 0U, i;
    memset(out, 0, sizeof(*out));
    if (text == NULL) return 0;
    for (i = 0U; i < length; i++) {
        if (text[i] == '\0') { pc_rec_free(out); return 0; }
        if (text[i] == '\n') {
            const char *line = text + start;
            size_t n = i - start;
            const char *eq = (const char *)memchr(line, '=', n);
            if (eq == NULL || eq == line || !pc_rec_add(out, line, (size_t)(eq - line), eq + 1, n - (size_t)(eq - line) - 1U)) {
                pc_rec_free(out);
                return 0;
            }
            start = i + 1U;
        }
    }
    if (start != length || out->count == 0 || strcmp(out->keys[0], "schema_id") != 0) {
        pc_rec_free(out);
        return 0;
    }
    return 1;
}

int pc_rec_parse_file(const char *path, pc_rec *out)
{
    FILE *f;
    long size;
    char *text;
    int ok;
    memset(out, 0, sizeof(*out));
    f = fopen(path, "rb");
    if (f == NULL) return 0;
    if (fseek(f, 0L, SEEK_END) != 0 || (size = ftell(f)) < 0L || fseek(f, 0L, SEEK_SET) != 0) {
        fclose(f);
        return 0;
    }
    text = (char *)malloc((size_t)size + 1U);
    if (text == NULL) { fclose(f); return 0; }
    if (size > 0L && fread(text, 1U, (size_t)size, f) != (size_t)size) {
        free(text);
        fclose(f);
        return 0;
    }
    fclose(f);
    text[size] = '\0';
    ok = pc_rec_parse_text(text, (size_t)size, out);
    free(text);
    return ok;
}

void pc_rec_free(pc_rec *r)
{
    int i;
    for (i = 0; i < r->count; i++) { free(r->keys[i]); free(r->values[i]); }
    free(r->keys);
    free(r->values);
    memset(r, 0, sizeof(*r));
}

const char *pc_rec_get(const pc_rec *r, const char *key)
{
    int i;
    for (i = 0; i < r->count; i++)
        if (strcmp(r->keys[i], key) == 0) return r->values[i];
    return NULL;
}

unsigned long long pc_rec_ull(const pc_rec *r, const char *key)
{
    const char *v = pc_rec_get(r, key);
    unsigned long long n = 0ULL;
    if (v == NULL || *v == '\0') { ((pc_rec *)r)->field_error = 1; return 0ULL; }
    for (; *v != '\0'; v++) {
        if (*v < '0' || *v > '9' || n > (~0ULL - (unsigned long long)(*v - '0')) / 10ULL) { ((pc_rec *)r)->field_error = 1; return 0ULL; }
        n = n * 10ULL + (unsigned long long)(*v - '0');
    }
    return n;
}

int pc_rec_field_error(const pc_rec *r)
{
    return (r != NULL && r->field_error != 0);
}

int pc_rec_schema_is(const pc_rec *r, const char *schema)
{
    return (r->count > 0 && strcmp(r->keys[0], "schema_id") == 0 &&
            strcmp(r->values[0], schema) == 0);
}

static int pc_rec_name_compare(const void *a, const void *b)
{
    return strcmp(*(char * const *)a, *(char * const *)b);
}

pc_ln_status pc_rec_list(const char *history_root, const char *lineage_id,
                         const char *relative_dir, char ***names_out,
                         int *count_out)
{
    char dir[PC_LN_PATH_MAX];
    DIR *d;
    struct dirent *ent;
    char **names = NULL;
    int count = 0, capacity = 0;
    pc_ln_status st;

    *names_out = NULL;
    *count_out = 0;
    st = pc_ln_lineage_subpath(history_root, lineage_id, relative_dir, dir, sizeof(dir));
    if (st != PC_LN_OK) return st;
    d = opendir(dir);
    /* C15 PER-BL-02: only a store that does not exist is empty. Any other failure (EACCES, EMFILE, EIO,
     * ENOTDIR, ...) is an I/O failure and never an empty store. */
    if (d == NULL) return (errno == ENOENT ? PC_LN_OK : PC_LN_IO_ERROR);
    while ((ent = readdir(d)) != NULL) {
        char *copy;
        /* Interrupted atomic-write temporaries are dot-prefixed and are not records. */
        if (ent->d_name[0] == '.') continue;
        if (!pc_ln_identifier_valid(ent->d_name)) {
            /* C15 PER-MI-05: a foreign entry in a canonical store is rejected, never ignored. */
            closedir(d);
            pc_rec_names_free(names, count);
            return PC_LN_SCHEMA_REJECTED;
        }
        if (count == capacity) {
            int nc = (capacity == 0 ? 32 : capacity * 2);
            char **p = (char **)realloc(names, (size_t)nc * sizeof(char *));
            if (p == NULL) { closedir(d); pc_rec_names_free(names, count); return PC_LN_IO_ERROR; }
            names = p;
            capacity = nc;
        }
        copy = (char *)malloc(strlen(ent->d_name) + 1U);
        if (copy == NULL) { closedir(d); pc_rec_names_free(names, count); return PC_LN_IO_ERROR; }
        strcpy(copy, ent->d_name);
        names[count++] = copy;
    }
    closedir(d);
    if (count > 1) qsort(names, (size_t)count, sizeof(char *), pc_rec_name_compare);
    *names_out = names;
    *count_out = count;
    return PC_LN_OK;
}

void pc_rec_names_free(char **names, int count)
{
    int i;
    for (i = 0; i < count; i++) free(names[i]);
    free(names);
}

pc_ln_status pc_rec_path(const char *history_root, const char *lineage_id,
                         const char *relative_dir, const char *name,
                         char *out, size_t cap)
{
    char dir[PC_LN_PATH_MAX];
    pc_ln_status st = pc_ln_lineage_subpath(history_root, lineage_id, relative_dir, dir, sizeof(dir));
    if (st != PC_LN_OK) return st;
    if ((size_t)snprintf(out, cap, "%s/%s", dir, name) >= cap) return PC_LN_INVALID_ARGUMENT;
    return PC_LN_OK;
}
