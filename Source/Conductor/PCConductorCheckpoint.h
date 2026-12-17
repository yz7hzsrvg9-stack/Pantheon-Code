/*
 * PCConductorCheckpoint.h -- portable C (C89): the compact continuity checkpoint PAYLOAD (Charter "Renewable runway"): serializer,
 * strict fail-closed parser, and crash-safe file replace/read.  It only carries REFERENCES (refs, digests, counts, handles); it copies
 * no evidence and confers no validity.  Boundary detection (every 30 eligible completed model decisions) belongs to the conductor core,
 * not here.  A checkpoint is a renewal of working context, never a lifetime limit, permission renewal, or reset of accounting.
 *
 * Format "PCK2" adds explicit amendment and scoped hypothesis-revision totals; legacy PCK1 has unknown totals. Fixed-order text lines carry a CRC-32 over everything before the "crc" line and a final "end" line. The parser accepts
 * exactly this grammar: any missing, duplicated, reordered, unknown, over-long, over-count or trailing content, any bad checksum and
 * any truncation (every strict prefix of a valid payload) is an error and yields a zeroed payload.  An unknown version is
 * PC_CKPT_E_VERSION, not a best-effort read.  Optional fields are written as "-" (explicitly none), never omitted.
 */
#ifndef PC_CONDUCTOR_CHECKPOINT_H
#define PC_CONDUCTOR_CHECKPOINT_H
#include <stddef.h>

#define PC_CKPT_VERSION 2
#define PC_CKPT_REF_MAX 112
#define PC_CKPT_ID_MAX 48
#define PC_CKPT_MAX_REVISIONS 32
#define PC_CKPT_MAX_RETRIEVAL 32
#define PC_CKPT_MAX_SCI 32
#define PC_CKPT_MAX_UNASSIMILATED 32
#define PC_CKPT_MAX_BYTES 32768
#define PC_CKPT_SHA_MAX 65

typedef struct { char ref[PC_CKPT_REF_MAX]; char sha256[PC_CKPT_SHA_MAX]; } pc_ckpt_digested_ref;   /* sha256 "" = none */
typedef enum { PC_CKPT_SOURCE_UNKNOWN=0, PC_CKPT_SOURCE_VERIFIED=1, PC_CKPT_SOURCE_UNAVAILABLE=2, PC_CKPT_SOURCE_PARTIAL=3, PC_CKPT_SOURCE_PRESENT=4 } pc_ckpt_source_state;

typedef struct {
    char investigation_id[PC_CKPT_ID_MAX];
    unsigned long decision_count;         /* eligible completed model decisions at this boundary (accounting is NOT reset by it) */
    unsigned long committed_turn;
    pc_ckpt_digested_ref commission;      /* the ORIGINAL commission record in PCLineageOwner (required) */
    unsigned int n_revisions;
    char revisions[PC_CKPT_MAX_REVISIONS][PC_CKPT_REF_MAX];            /* authorised commission revisions (references) */
    unsigned long revision_total;         /* total amendments at boundary; known flag distinguishes legacy/unknown */
    int revision_total_known;
    pc_ckpt_digested_ref brief;           /* optional working brief; ref "" = none */
    pc_ckpt_source_state brief_source;     /* PRESENT means bytes were read and hashed, not scientific validation */
    unsigned int n_retrieval;
    char retrieval[PC_CKPT_MAX_RETRIEVAL][PC_CKPT_REF_MAX];            /* retained-result retrieval handles (e.g. TR-12-0) */
    unsigned int n_sci;
    char sci[PC_CKPT_MAX_SCI][PC_CKPT_REF_MAX];                        /* relevant scientific revision identities (owner IDs) */
    unsigned long hypothesis_revision_total;
    int hypothesis_revision_total_known;   /* only current hypothesis revisions; other scientific owners are not implied */
    unsigned long refs_processed_seq;     /* reference projection cursor at this boundary */
    pc_ckpt_source_state refs_source;     /* VERIFIED only when all requested source receipts are verified */
    unsigned long open_questions, open_requirements, open_dependencies, open_contradictions;   /* counts at this boundary */
    char refs_handle[PC_CKPT_REF_MAX];    /* continuation handle for the first unresolved page; "" = none */
    unsigned int n_unassimilated;
    pc_ckpt_digested_ref unassimilated[PC_CKPT_MAX_UNASSIMILATED];     /* pending/unassimilated results (not proof of assimilation) */
    char repetition_ref[PC_CKPT_REF_MAX];       /* repetition signal/episode state record, "" = none */
    char intervention_ref[PC_CKPT_REF_MAX];     /* intervention state record, "" = none */
    char accounting_ref[PC_CKPT_REF_MAX];       /* actual execution/accounting state record (required) */
} pc_ckpt_payload;

typedef enum {
    PC_CKPT_OK = 0,
    PC_CKPT_E_ARG,
    PC_CKPT_E_TOO_SMALL,      /* serializer: *needed says how much; nothing is truncated */
    PC_CKPT_E_INVALID,        /* serializer: a field violates the token policy, a required field is empty, or a count exceeds its limit */
    PC_CKPT_E_VERSION,
    PC_CKPT_E_MALFORMED,
    PC_CKPT_E_CHECKSUM,
    PC_CKPT_E_TRUNCATED,
    PC_CKPT_E_IO,
    PC_CKPT_E_MISSING         /* file absent */
} pc_ckpt_status;

pc_ckpt_status pc_ckpt_serialize(const pc_ckpt_payload *p, char *out, size_t cap, size_t *needed);
pc_ckpt_status pc_ckpt_parse(const char *buf, size_t len, pc_ckpt_payload *p);
/* Durable: temp, flush, rename over, flush directory (pc_fs_atomic_replace).  A crash leaves the previous checkpoint or the new one. */
pc_ckpt_status pc_ckpt_read_file(const char *path, pc_ckpt_payload *p);
const char *pc_ckpt_status_name(pc_ckpt_status s);

#endif
