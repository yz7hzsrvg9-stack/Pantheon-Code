/*
 * PCBinaryLabInvocationCatalogue.h — RC580: the qualified invocation catalogue behind the QUALIFIED_PROCEDURE evidence type.
 * Portable C (c99 -pedantic and gnu89 clean; GCC 4.0 on Leopard PowerPC).
 *
 * One table (pc_bic_catalogue) is the single owner of every executable Pantheon may run on a target for a model-designed
 * procedure.  Each entry is a qualified invocation contract: the absolute release-native tool, the argv template Pantheon renders
 * (the model never writes command text), the typed parameters the model may supply, the fixed environment, the execution mode,
 * the cleanup obligation, the exit statuses that mean "the tool rejected its invocation", and one assurance statement per
 * property, each labelled ENFORCED, QUALIFIED, DETECTED or ADVISORY (never one blanket label per entry).
 *
 * The per-tuple native qualification (which exact binaries, by SHA-256, the contract has been proven against) lives in a separate
 * data unit (PCBinaryLabInvocationQualification.c, pc_bic_qualification_table).  An entry with no qualified binary for the
 * target tuple is PENDING: the compiler refuses it as a qualification gap and the runner never executes an unlisted binary.
 *
 * Bounded by construction (version 1): a procedure is a fixed sequence of at most PC_BIC_MAX_STEPS steps; a step may be made
 * conditional only on the EXIT STATUS of an earlier step; argument values are typed literals or references to operator-typed
 * runtime inputs.  There is no grammar by which captured output can reach a later command or argument.
 */
#ifndef PC_BINARY_LAB_INVOCATION_CATALOGUE_H
#define PC_BINARY_LAB_INVOCATION_CATALOGUE_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PC_BIC_MAX_STEPS 12
#define PC_BIC_MAX_ARGS 6          /* model-supplied arguments per step */
#define PC_BIC_MAX_INPUTS 8        /* runtime inputs per evidence item (the D7 bound) */
#define PC_BIC_MAX_TOKENS 12       /* argv tokens after the tool */
#define PC_BIC_MAX_SEGMENTS 8      /* literal / parameter segments in one rendered token */
#define PC_BIC_MAX_INTERACTIVE 2   /* INTERACTIVE_AUTH steps per procedure */
#define PC_BIC_ID 48
#define PC_BIC_STEP_ID 17          /* [A-Z][A-Z0-9_]{0,15} + NUL */
#define PC_BIC_NAME 33             /* parameter / runtime-input names: [A-Z][A-Z0-9_]{0,31} + NUL */
#define PC_BIC_VALUE 254           /* longest literal value (HOST 253) + NUL */
#define PC_BIC_PURPOSE 121         /* 1..120 printable ASCII + NUL */
#define PC_BIC_DETAIL 192

typedef enum {
    PC_BIC_P_NONE = 0,
    PC_BIC_P_HOST,                 /* DNS name or IPv4 literal: [A-Za-z0-9.-], 1..253, first character alphanumeric, no ".." */
    PC_BIC_P_SMB_SHARE,            /* [A-Za-z0-9._-], 1..80, first character alphanumeric (no '$' admin shares in v1) */
    PC_BIC_P_SMB_USER,             /* [A-Za-z0-9._-], 1..64, first character alphanumeric */
    PC_BIC_P_PORT,                 /* 1..65535, decimal, no leading zero */
    PC_BIC_P_COUNT,                /* 1..10 */
    PC_BIC_P_MINUTES,              /* 1..120 */
    PC_BIC_P_RUNNER_MOUNT_POINT    /* Pantheon-owned scratch mount point; never supplied by the model */
} pc_bic_param_type;

typedef enum { PC_BIC_MODE_STANDARD = 1, PC_BIC_MODE_INTERACTIVE_AUTH } pc_bic_mode;
typedef enum { PC_BIC_CLEANUP_NONE = 1, PC_BIC_CLEANUP_MOUNT_POINT } pc_bic_cleanup;
typedef enum { PC_BIC_ENFORCED = 1, PC_BIC_QUALIFIED, PC_BIC_DETECTED, PC_BIC_ADVISORY } pc_bic_assurance;

typedef struct { const char *name; pc_bic_param_type type; } pc_bic_param;

/* One assured property of an invocation.  `property` is one of the closed names below; `evidence` names what establishes it
 * (for QUALIFIED: the native qualification scope; "PENDING:..." while it has not yet been established natively). */
typedef struct { const char *property; pc_bic_assurance level; const char *statement; const char *evidence; } pc_bic_property;

typedef struct {
    const char *id;                      /* catalogue entry id, [A-Z][A-Z0-9_]* (the table is sorted by id) */
    const char *operator_text;           /* plain-English line shown to the operator; {PARAM} is filled in */
    const char *tool;                    /* absolute path of the release-native executable */
    int setuid_root;                     /* 1: the binary is setuid root by design (checked before the run); 0: neither setuid nor setgid */
    const char *const *argv;             /* NULL-terminated template tokens after the tool; {PARAM} slots inside tokens */
    const pc_bic_param *params; int nparams;
    pc_bic_mode mode;
    pc_bic_cleanup cleanup;
    unsigned timeout_seconds;
    const int *usage_exit_codes; int nusage;   /* statuses meaning "the tool rejected its invocation" (EXECUTION_FAILED) */
    const char *network_param;           /* the only host parameter this invocation contacts, or NULL */
    const char *network_effect;          /* plain statement of every network effect ("none" when none) */
    const char *const *environment;      /* NULL-terminated fixed NAME=VALUE pairs added to the cleared environment */
    const pc_bic_property *properties; int nproperties;
} pc_bic_entry;

/* the closed property names every entry states (the C test checks each entry states all of them exactly once) */
#define PC_BIC_PROP_EXECUTABLE   "AUTHORITY.EXECUTABLE"
#define PC_BIC_PROP_PRIVILEGE    "AUTHORITY.PRIVILEGE"
#define PC_BIC_PROP_ARGUMENTS    "AUTHORITY.ARGUMENTS"
#define PC_BIC_PROP_ENVIRONMENT  "AUTHORITY.ENVIRONMENT"
#define PC_BIC_PROP_FILESYSTEM   "EFFECT.FILESYSTEM"
#define PC_BIC_PROP_NETWORK      "EFFECT.NETWORK"
#define PC_BIC_PROP_SUBPROCESSES "EFFECT.SUBPROCESSES"
#define PC_BIC_PROP_PERSISTENT   "EFFECT.PERSISTENT"
#define PC_BIC_PROP_CREDENTIALS  "CREDENTIALS"
#define PC_BIC_PROP_COUNT 9

extern const pc_bic_entry pc_bic_catalogue[];
extern const int pc_bic_catalogue_count;

/* per-tuple native qualification (data unit) */
typedef struct { const char *entry_id; const char *os_family; const char *architecture; const char *sha256; const char *evidence; } pc_bic_qualification;
extern const pc_bic_qualification pc_bic_qualification_table[];
extern const int pc_bic_qualification_count;

const pc_bic_entry *pc_bic_find(const char *id);
const char *pc_bic_param_type_name(pc_bic_param_type t);
const char *pc_bic_assurance_name(pc_bic_assurance a);
const char *pc_bic_mode_name(pc_bic_mode m);
const char *pc_bic_cleanup_name(pc_bic_cleanup c);

/* 1 when `value` is a valid literal of type t (RUNNER_MOUNT_POINT: never valid as a model value) */
int pc_bic_value_valid(pc_bic_param_type t, const char *value);
/* the POSIX sh `case` pattern list that REJECTS an invalid value of type t (RUN ME re-prompts), and the maximum length;
 * NULL for RUNNER_MOUNT_POINT.  The patterns are exactly as strict as pc_bic_value_valid (the C test checks both directions on
 * a corpus). */
const char *pc_bic_type_reject_pattern(pc_bic_param_type t);
const char *pc_bic_type_accept_extra_check(pc_bic_param_type t);   /* "" or an arithmetic range check for PORT/COUNT/MINUTES */
unsigned pc_bic_type_max_length(pc_bic_param_type t);

/* the qualified SHA-256 values of `entry_id` for a tuple in `table` (out: pointers into the table); returns the count */
int pc_bic_qualified_hashes_in(const pc_bic_qualification *table, int n, const char *entry_id, const char *os_family,
                               const char *architecture, const char **out, int cap);
int pc_bic_qualified_hashes(const char *entry_id, const char *os_family, const char *architecture, const char **out, int cap);

/* ---- one model-authored procedure ---- */
typedef enum { PC_BIC_RUN_ALWAYS = 0, PC_BIC_RUN_IF_EXIT_ZERO, PC_BIC_RUN_IF_EXIT_NONZERO } pc_bic_condition;

typedef struct {
    char step_id[PC_BIC_STEP_ID];
    char invocation[PC_BIC_ID];
    int nargs;
    char arg_name[PC_BIC_MAX_ARGS][PC_BIC_NAME];
    char arg_value[PC_BIC_MAX_ARGS][PC_BIC_VALUE];
    pc_bic_condition condition;
    char condition_step[PC_BIC_STEP_ID];
    char purpose[PC_BIC_PURPOSE];
} pc_bic_step;

/* Parse one "NAME=VALUE" argument string and one run_if string ("" | "<STEP>:EXIT_ZERO" | "<STEP>:EXIT_NONZERO").
 * Return 1 on success, 0 when malformed (the caller refuses with the code from pc_bic_validate's vocabulary). */
int pc_bic_parse_argument(const char *text, char name[PC_BIC_NAME], char value[PC_BIC_VALUE]);
int pc_bic_parse_run_if(const char *text, pc_bic_condition *condition, char step[PC_BIC_STEP_ID]);

typedef struct {
    const char *code;                  /* NULL = valid; else a refusal code (PCCapabilityAuthority registry) */
    int step_index;                    /* offending step (0-based), -1 when not step-specific */
    char detail[PC_BIC_DETAIL];        /* model-facing explanation */
    int ninputs;
    pc_bic_param_type input_type[PC_BIC_MAX_INPUTS];   /* the type each declared runtime input takes (by declaration order) */
    int interactive_steps;
} pc_bic_validation;

/* Validate a procedure against the catalogue and the item's declared runtime input names (already validated by the D7 rule).
 * Every referenced input is used with one parameter type.  A declared input no step references is valid and reported with
 * input_type[k] == PC_BIC_P_NONE (A3 R3: the caller drops it).  Returns 1 when valid. */
int pc_bic_validate(const pc_bic_step *steps, int n, const char *const *input_names, int ninputs, pc_bic_validation *out);

/* ---- rendering (Pantheon owns every byte of the command) ---- */
typedef enum { PC_BIC_SEG_LITERAL = 1, PC_BIC_SEG_INPUT, PC_BIC_SEG_MOUNT_POINT } pc_bic_segment_kind;
typedef struct { pc_bic_segment_kind kind; char text[PC_BIC_VALUE]; } pc_bic_segment;   /* LITERAL: bytes; INPUT: input name */
typedef struct { int nsegments; pc_bic_segment segments[PC_BIC_MAX_SEGMENTS]; } pc_bic_token;
typedef struct {
    const pc_bic_entry *entry;
    int ntokens;
    pc_bic_token tokens[PC_BIC_MAX_TOKENS];
    pc_bic_token display;              /* operator_text rendered the same way (segments) */
} pc_bic_rendered;

/* Render a VALID step (pc_bic_validate returned 1).  Returns 1 on success. */
int pc_bic_render(const pc_bic_step *step, pc_bic_rendered *out);

/* Canonical text of the whole catalogue and of the qualification table (for the catalogue fingerprint the compiler binds into
 * every operation's backend observation revision).  Returns the length written (excluding NUL) or the length needed when
 * buf is too small (then buf holds a truncated, NUL-terminated prefix). */
size_t pc_bic_canonical_text(char *buf, size_t cap);

#ifdef __cplusplus
}
#endif
#endif
