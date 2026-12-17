#import <Cocoa/Cocoa.h>
#include "../Stage16/PCTransactionCore.h"

/* G5C16 RD-4 (amend-contract §2.2): the structural owner tables of binary_lab_revise_hypothesis (field table + presentation
 * table, same owner file), read by +[PCCapabilityRegistry journaledCanonicalRecordNamed:error:]. */
extern const pc_tx_field_spec PCIILReviseFields[];
extern const int PCIILReviseFieldCount;
extern const pc_tx_field_presentation PCIILRevisePresentation[];
extern const int PCIILRevisePresentationCount;

@class PCBinaryLabManager;
@class PCReferenceResolver;
@class PCTransactionAdapter;

/* Executor-owned bridge for current durable owner mutations and commit-scope
 * unwind. The layer holds it without retaining it; the executor owns the layer. */
@interface NSObject (PCLocalMaterialInspectionRunner)
/* C14-02: runs the owner of ONE durable single-step Binary Lab mutation inside a scientific-commit scope bound to the
   journaled transaction `transaction` (so the owner writes its commit receipt).  Returns the owner's own result,
   with its owner-declared scientific_commit.  The runner dispatches; it decides no transaction semantics. */
- (NSDictionary *)runOwnerMutationNamed:(NSString *)capability arguments:(NSDictionary *)arguments
                            transaction:(NSString *)transaction;
/* G5C16 RD-14 (amend-final M3.3 item 5(b)): the trampolines' exBase and their unwind.  Answered by the executor. */
- (unsigned int)scientificCommitScopeDepth;
- (NSDictionary *)abandonScientificCommitScopeToDepth:(unsigned int)base;
@end

/*
 * Binary Lab intent programs on the Stage 16 Contract 02 engine.
 *
 * revise_hypothesis and request_external_evidence are journaled Contract 02
 * transactions. This class supplies only their scientific step bodies and
 * crash-recovery predicates; the transaction engine (PCTransactionCore via
 * PCTransactionAdapter) owns validation, journal, binding, amendment, replay,
 * decisions and obligations. The existing kernel remains authoritative.
 *
 * request_external_evidence is the Contract 03 program (PCAcquisitionCore): the
 * current stated-need path to external acquisition. The model states why the
 * target evidence is needed; Binary Lab owns technical validation, current
 * request/packet records and their replay authority.
 */
@interface PCInvestigationIntentLayer : NSObject
{
    PCBinaryLabManager *_manager;
    PCReferenceResolver *_resolver;
    PCTransactionAdapter *_adapter;
    id _inspectionRunner;                    /* assign: the executor owns the layer */
    int _modelCallDepth;                     /* > 0 only while a model call executes (see -inModelCall) */
    id _externalEvidenceOwner;               /* assign: PCBinaryLabExternalEvidenceManager, owned by the executor */
    NSDictionary *_lastOwnerMutationResult;  /* the owner's own result of the call now crossing (C14-02) */
    unsigned long _stepJournalSeqBefore;     /* G5C16 RD-14 S3(d): pc_mj_last_seq() at the running callback's entry */
    unsigned int _stepJournalDepthBase;      /* G5C16 RD-14: pc_mj_depth() at the running callback's entry (mjBase) */
    NSMutableSet *_unregisteredCapabilities; /* G5C16 Group 2 (PD-19): capabilities pc_tx_register_capability refused at the last bind */
}

- (id)initWithBinaryLabManager:(PCBinaryLabManager *)manager
             referenceResolver:(PCReferenceResolver *)resolver;

/* Binds the lineage transaction engine and registers both capabilities. */
- (void)setTransactionAdapter:(PCTransactionAdapter *)adapter;
- (BOOL)setTransactionAdapter:(PCTransactionAdapter *)adapter reason:(NSString **)reason;
- (BOOL)setTransactionAdapter:(PCTransactionAdapter *)adapter operation:(const void *)token reason:(NSString **)reason;
- (PCTransactionAdapter *)transactionAdapter;
/* G5C16 Group 2 (PD-19): a capability whose registration was refused is refused as a HOST
 * failure (TRANSACTION_ENGINE_UNAVAILABLE) by the layer's one invoke path, never forwarded to the engine, where the unregistered
 * name would be answered as UNKNOWN_CAPABILITY, a model-input refusal for a host defect. */
- (NSDictionary *)executeReviseHypothesisIntent:(NSDictionary *)arguments;
/* Applies the layer-level identity pre-binding (Contract 03 §5.4: a bound answer binds from the decision
   context whatever its prose), then invokes the engine.
   There is no fuzzy or semantic matching. */
- (NSDictionary *)executeRequestExternalEvidenceIntent:(NSDictionary *)arguments;
- (NSDictionary *)executeRequestPharosIntent:(NSDictionary *)arguments;
/* C14-02: Binary Lab's durable single-step mutations (PCBinaryLabMutationSemantics) are journaled Contract 02
   capabilities.  Their identity, idempotence and reconciliation predicates are Binary Lab's owner semantics: the
   owner scope fingerprint (pre-state, recorded before the effect) and the owner's commit receipt. */
- (BOOL)isOwnerJournaledMutation:(NSString *)capability;
- (NSDictionary *)executeOwnerMutation:(NSString *)capability arguments:(NSDictionary *)arguments;
- (void)setExternalEvidenceOwner:(id)owner;
- (id)externalEvidenceOwner;
/* The owner fingerprint of the state `capability` mutates (the Binary Lab manager or the external evidence manager,
   by the semantics row's owner); nil when the owner cannot name it. */
- (NSString *)ownerMutationFingerprintForCapability:(NSString *)capability arguments:(NSDictionary *)arguments;
- (void)recordOwnerMutationResult:(NSDictionary *)result;
/* Read the exact completed failure. This proves retained operation facts;
 * it neither executes the owner nor compares historical state with today. */
- (NSDictionary *)completedOwnerRefusalForTransaction:(const void *)transaction
                                       expectedCall:(NSDictionary *)expected reason:(NSString **)reason;

/* Retained? no: assign (the executor owns the layer).  The runner is the tool executor; the layer asks it only for its
   scientific commit scope (-scientificCommitScopeDepth, -abandonScientificCommitScopeToDepth:) when containing a callback
   exception.  Rev5 (Haiku W3-R1-F02): no inspection selector is answered -- the earlier note naming one described a method
   that does not exist; host local-material inspection is not driven from the Session (stated-need path, Charter). */
- (void)setInspectionRunner:(id)runner;
/* Host return intake for LOCAL_ACCESS (E34): resets the waiting local-material step of every OPEN transaction
   that registered a LOCAL_ACCESS dependency, so the continuation junction re-runs it with no model turn. */
- (BOOL)resumeLocalAccessForOpenTransactions:(NSString **)reason;
/* "OUTSTANDING" while the owning transaction is OPEN and its local-material step is waiting; "RETURNED" once it
   completed; "RETIRED" if the transaction was superseded; "UNKNOWN" for a reference that names no transaction. */
- (NSString *)dependencyOwnerStateForLocalAccessReference:(NSString *)ownerReference;
/* S4: the owner's typed RETURN receipt (encoded line, PCAcquisitionReceipt.h) for the same reference; @"" when unusable. */
- (NSString *)dependencyReceiptForLocalAccessReference:(NSString *)ownerReference;

/* step-callback support */
- (PCBinaryLabManager *)manager;
- (PCReferenceResolver *)resolver;
- (id)inspectionRunner;
/* YES only while a model call is executing: the continuation junction and owner re-runs have no new input, so a step
   that needs the model's input stalls there instead of returning MALFORMED (which would fail the lineage closed). */
- (BOOL)inModelCall;
- (void)recordKernelResult:(NSDictionary *)kernelResult;
- (NSDictionary *)invoke:(NSString *)capability arguments:(NSDictionary *)arguments;

@end
