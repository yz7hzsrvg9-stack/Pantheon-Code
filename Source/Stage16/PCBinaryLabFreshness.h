/*
 * PCBinaryLabFreshness.h — Binary Lab lineage-level freshness epochs (C13 D-01, decision B; S4 sub-record).
 *
 * Store: Stage16/Lineages/<id>/BinaryLab/freshness/<CHANNEL> (current epoch + last observation fingerprint) and
 *        .../freshness-events/<CHANNEL>-<epoch> (the typed, evidenced event that produced each epoch).
 * Temporal authority (public-web closure, corpus-bound negative claims, exhaustion reviews that relied on them) records the
 * channel epoch under which it was established, and is current iff that epoch is the channel's current epoch.
 * There is NO time-to-live: an epoch advances only on a typed owner event carrying an evidence reference.  Task identity
 * plays no part.  Evaluation runs in Contract 04 continuation step 4 (owner-controlled refresh) and at the owner's own
 * observation points.  Portable C (GCC 4.0).
 */
#ifndef PC_BINARY_LAB_FRESHNESS_H
#define PC_BINARY_LAB_FRESHNESS_H
#include <stddef.h>
#include "PCLineageCore.h"
#ifdef __cplusplus
extern "C" {
#endif

#define PC_BLF_SCHEMA "pantheon.stage16.s4.binary-lab-freshness.v1"
#define PC_BLF_EVENT_SCHEMA "pantheon.stage16.s4.binary-lab-freshness-event.v1"

typedef enum { PC_BLF_PUBLIC_WEB = 0, PC_BLF_EXTERNAL_CORPUS = 1, PC_BLF_CHANNEL_COUNT = 2 } pc_blf_channel;
typedef enum {
    PC_BLF_EV_AVAILABILITY_CHANGED = 0,   /* public-web/research availability materially changed */
    PC_BLF_EV_AUTHORISATION_CHANGED,      /* web-research authorisation materially changed */
    PC_BLF_EV_CORPUS_FRONTIER_CHANGED,    /* the external corpus / filesystem frontier materially changed */
    PC_BLF_EV_OWNER_INVALIDATION          /* another explicit Binary Lab owner event that invalidates prior authority */
} pc_blf_event;
typedef enum { PC_BLF_OK = 0, PC_BLF_UNCHANGED, PC_BLF_INVALID, PC_BLF_FENCED, PC_BLF_IO, PC_BLF_SCHEMA_REJECTED } pc_blf_status;

/* Current epoch of a channel (0 when never observed).  Read-only. */
pc_blf_status pc_blf_current(const char *history_root, const char *lineage_id, pc_blf_channel ch,
                             unsigned long long *epoch, char *fingerprint, size_t fp_cap);
/* Owner observation (step 4 / observation points): compares `fingerprint` (the canonical observed state of the channel:
 * availability+authorisation for PUBLIC_WEB, the corpus frontier digest for EXTERNAL_CORPUS) with the recorded one.
 * First observation records epoch 1 with no event.  A material change advances the epoch with `event` and `evidence_ref`
 * (both required) and returns PC_BLF_OK; no change returns PC_BLF_UNCHANGED and writes nothing. */
pc_blf_status pc_blf_observe(const pc_ln_lease *lineage, pc_blf_channel ch, const char *fingerprint,
                             pc_blf_event event, const char *evidence_ref, unsigned long long *epoch_out);
/* Explicit owner invalidation (PC_BLF_EV_OWNER_INVALIDATION or another typed event) without a fingerprint change. */
pc_blf_status pc_blf_invalidate(const pc_ln_lease *lineage, pc_blf_channel ch, pc_blf_event event,
                                const char *evidence_ref, unsigned long long *epoch_out);
/* 1 iff authority established under `established_epoch` is current for the channel. */
/* RC579.1: establish the PUBLIC_WEB channel for a lineage whose FIRST execution entry is a new lineage (the entry-time observation
 * in PCAgentSession is skipped for PCExecutionEntryNewLineage, so without this the channel stays at epoch 0 for the whole run and no
 * public-web evidence can ever be current).  Idempotent and establish-only:
 *   - `configured` == 0, or web not both authorised and available -> nothing is written (PC_BLF_UNCHANGED, *epoch_out = current epoch);
 *   - a channel already at epoch >= 1 -> nothing is written (PC_BLF_UNCHANGED, *epoch_out = that epoch); material change on re-entry
 *     remains the business of pc_blf_observe, never of this function;
 *   - epoch 0 -> the first observation (epoch 1, no event), fingerprint "available=%d;authorised=%d" (the same canonical state as the
 *     entry-time observation);
 *   - a damaged / unreadable channel record is returned as the reader's status (never treated as epoch 0, never reset). */
pc_blf_status pc_blf_establish_public_web(const pc_ln_lease *lineage, int configured, int tools_available, int authorised,
                                          unsigned long long *epoch_out);
const char *pc_blf_channel_name(pc_blf_channel ch);
const char *pc_blf_event_name(pc_blf_event ev);

#ifdef __cplusplus
}
#endif
#endif
