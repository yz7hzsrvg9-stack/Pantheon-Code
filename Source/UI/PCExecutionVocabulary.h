/*
 * PCExecutionVocabulary.h -- the display vocabulary of a task's execution state.
 *
 * RE-HOMED (Charter "Migration rules" 2 and 4; savepoint 2.4): these enumerations and cause bits were declared in the retired
 * Stage16/PCExecutionCore.h (the Contract 05 execution-state core, now deleted).  They survive only as the NUMERIC vocabulary
 * that UI/PCExecutionPresentation.c formats and that the window controller supplies; names and values are unchanged so a
 * retained record or fixture that carries one still reads the same.  Nothing here decides a state: the single conductor owns
 * the lifecycle, and its record states/pause reasons are mapped to these codes by the caller (see
 * UI/PCExecutionPresentation.h).  Portable C.
 */
#ifndef PC_EXECUTION_VOCABULARY_H
#define PC_EXECUTION_VOCABULARY_H

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    PC_EX_NONE = 0,          /* no state yet (before preflight binding) */
    PC_EX_RUNNING,
    PC_EX_WAITING,
    PC_EX_PAUSED,
    PC_EX_INTERRUPTED,
    PC_EX_ENDED
} pc_ex_state;

/* Pending-cause bits. A lower-ranked pending fact is never lost (C05 §3.3). */
#define PC_EX_CAUSE_HOST_DEFECT      0x01u
#define PC_EX_CAUSE_USER_REQUESTED   0x02u
#define PC_EX_CAUSE_STAGNATION       0x04u
#define PC_EX_CAUSE_PROVIDER_FAILURE 0x10u
#define PC_EX_CAUSE_CONTINUE_REQUIRED 0x20u  /* S19-09: host intake settled the lineage runnable; only an explicit user Resume continues */
#define PC_EX_CAUSE_RESOURCE_BOUND   0x40u  /* G5C16 R7 (mechanisms §3.3): a classified capacity is exhausted; Resume is the recovery */
#define PC_EX_CAUSE_USER_END         0x80u  /* F8-007: the user ended the investigation (A5); never a scientific conclusion */

/* MODEL_STAGNATION sub-causes (carried with the STAGNATION cause). */
#define PC_EX_STAG_REPETITION           0x01u
#define PC_EX_STAG_CYCLE                0x02u
#define PC_EX_STAG_NO_PROGRESS          0x04u
#define PC_EX_STAG_NO_SCIENTIFIC_COMMIT 0x08u
#define PC_EX_STAG_CONTINUITY           0x10u   /* Management Charter: ignored continuity reminders; the user decides.  No rule change: any cause is MODEL_STAGNATION */

typedef enum {
    PC_EX_PRIMARY_NONE = 0,
    PC_EX_PRIMARY_HOST_DEFECT,
    PC_EX_PRIMARY_USER_REQUESTED,
    PC_EX_PRIMARY_MODEL_STAGNATION,
    PC_EX_PRIMARY_PROVIDER_FAILURE = 5,  /* the INTERRUPTED(kind) */
    PC_EX_PRIMARY_CONTINUE_REQUIRED, /* S19-09: PAUSED, ready to continue; cleared only by user Resume */
    PC_EX_PRIMARY_RESOURCE_BOUND     /* G5C16 R7: PAUSED (value 7); rank 10, after USER_REQUESTED, before MODEL_STAGNATION */
} pc_ex_primary;

typedef enum {
    PC_EX_INT_NONE = 0,
    PC_EX_INT_PROCESS_DEATH,
    PC_EX_INT_PROVIDER_FAILURE
} pc_ex_interruption;

#ifdef __cplusplus
}
#endif
#endif /* PC_EXECUTION_VOCABULARY_H */
