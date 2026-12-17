#import <Cocoa/Cocoa.h>
#include "PCRefusalProvenance.h"

@class PCChangeLedger;

@interface PCFileTransaction : NSObject

+ (NSString *)sha256ForData:(NSData *)data;
+ (NSString *)canonicalSha256ForData:(NSData *)data;   /* F-14: cosmetic differences removed */
+ (NSString *)sha256ForFileAtPath:(NSString *)path;
+ (NSDictionary *)createTextFileAtPath:(NSString *)path content:(NSString *)content ledger:(PCChangeLedger *)ledger error:(NSError **)error;

/*
 * canonical existing-file edit.
 *
 * Safety sequence:
 * read -> hash check -> safe block match -> retain -> patch in memory ->
 * atomic write -> verify -> ledger record.
 *
 * Stale-source verification always happens before any fuzzy matching.
 */
+ (NSDictionary *)applyTextPatchAtPath:(NSString *)path
                       expectedSHA256:(NSString *)expectedSHA256
                              oldText:(NSString *)oldText
                              newText:(NSString *)newText
                               ledger:(PCChangeLedger *)ledger
                                error:(NSError **)error;

/*
 * G5C16 change-error classification (provenance A.2 row, amend-provenance §3.2 and §8 finding 27, G3).
 *
 * The owner of the PantheonCode.FileTransaction / PantheonCode.ChangeLedger domains classifies a failed source edit
 * (apply_patch) or revert (revert_last_edit, revert_file, revert_task) from ONE explicit table keyed on (domain, error
 * number): every PCTransactionError(n,...) / PCLedgerError(n,...) / divergence / partial-commit literal in Changes/ has a
 * row; there is no default: arm on numbers; one foreign-domain row (any other domain, including a nil error) gives
 * PATCH_HOST_OPERATION_FAILED / REVERT_HOST_OPERATION_FAILED, HOST, 2, invariant CHANGE_ERROR_DOMAIN_KNOWN,
 * host_facts {domain, code}.  The message is never read.
 *
 * mutation is read from the userInfo truth keys only:
 *   workspace_mutated or authority_committed true      -> DECLARED (records: mutation_records, else edit_identifier)
 *   reconciliation_required true (neither of the above) -> UNKNOWN
 *   rollback_proof present (re-read after the undo)     -> ROLLED_BACK (records: edit_identifier)   (provenance A.3)
 *   edit_retained true (retention committed, pending)   -> DECLARED (records: edit_identifier)
 *   otherwise                                           -> NONE
 */
typedef struct {
    NSString *code;        /* string literal from the table (never built at runtime, G1) */
    int provenance;        /* pc_refusal_provenance */
    int disposition;       /* pc_refusal_disposition (always 2 for HOST) */
    int mutation;          /* pc_refusal_mutation */
    NSString *invariant;   /* @"NONE" unless provenance == PC_PROV_HOST */
    NSString *emitter;     /* guards.tsv authority: FILE_TRANSACTION (PATCH_*) or CHANGE_LEDGER (REVERT_*, CHANGE_LEDGER_*) */
} PCChangeErrorClass;

/* The quadruple {code, provenance, disposition, mutation} (plus invariant and emitter) of a failed change. */
+ (PCChangeErrorClass)refusalCodeForChangeError:(NSError *)error capability:(NSString *)capability;

/* The complete declared refusal (PCRefusalDeclaration constructors) for that classification: ok, code,
 * error ("CODE: <localizedDescription>"), provenance, disposition, mutation, mutation_records, invariant, host_facts
 * (HOST: {domain, code, stage?, edit_identifier?, path?}), emitter; extras error_domain, error_code and every present
 * truth key (workspace_mutated, reconciliation_required, rebuild_required, transaction_truth_state,
 * change_ledger_truth_state, authority_committed, edit_identifier, path, rollback_proof). */
+ (NSDictionary *)changeRefusalForError:(NSError *)error capability:(NSString *)capability;

@end
