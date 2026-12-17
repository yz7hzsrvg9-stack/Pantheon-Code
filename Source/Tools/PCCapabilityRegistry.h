#import <Foundation/Foundation.h>
#include "../Stage16/PCTransactionCore.h"

@interface PCCapabilityRegistry : NSObject

+ (NSDictionary *)canonicalRecordNamed:(NSString *)name
                            description:(NSString *)description
                             parameters:(NSDictionary *)parameters
                                 strict:(BOOL)strict;

+ (BOOL)validateCanonicalRecords:(NSArray *)records error:(NSString **)errorMessage;
+ (NSArray *)modelToolDefinitionsFromCanonicalRecords:(NSArray *)records
                                                error:(NSString **)errorMessage;
/* G5C16 RD-4 (amend-contract §2.5): the 29 journaled capabilities have ONE structural owner, the C field-spec table plus the
 * presentation table of the same owner file (PCBinaryLabMutationSemantics.c rows, PCIILReviseFields, pc_acq_fields).  Their
 * model-facing JSON is generated from those two tables by §2.3 / §2.4; no hand-written Session schema exists for them.
 * journaledCanonicalRecordNamed:error: returns +canonicalRecordNamed:description:parameters:strict: of the generated schema,
 * or nil with *error naming the table inconsistency and its path. */
+ (BOOL)isJournaledCapability:(NSString *)name;
+ (NSDictionary *)journaledCanonicalRecordNamed:(NSString *)name error:(NSString **)error;
/* Project mathematically whole integer values exactly before identity and
 * dispatch; issues are transient, keyed by decoded key/index paths. */
+ (NSDictionary *)argumentsByNormalisingIntegers:(NSDictionary *)arguments schema:(NSDictionary *)schema
                                    numericTokens:(NSDictionary *)tokens strictCallLimits:(BOOL)strict
                                           issues:(NSDictionary **)issues;

/* G5C16 R6 (mechanisms §2.2.1, amend-contract §2.5): the C02 field specs and presentation of a DIRECT capability, derived
 * mechanically from its canonical record's schema in one walk (no field list is written by hand).  The arrays are
 * process-lifetime (the C02 engine keeps the pointers); they are rebuilt only if the record's schema changes.  NULL with
 * *error on a schema the walk cannot represent (an unknown type).  A journaled capability returns NULL (error
 * "JOURNALED_CAPABILITY"): its owner tables are registered by the intent layer. */
+ (const pc_tx_field_spec *)fieldSpecsForCanonicalRecord:(NSDictionary *)record
                                                    count:(int *)count
                                             presentation:(const pc_tx_field_presentation **)presentation
                                        presentationCount:(int *)presentationCount
                                                    error:(NSString **)error;

/* G5C16 R6 (mechanisms §2.2.4, §2.3): the one place a declared sentinel of a DIRECT capability becomes "absent".  Admission
 * validates the model's raw arguments (sentinels included); the gateway then dispatches these arguments, in which every
 * property whose value equals its declared `x-pantheon-sentinel` (top level and inside closed nested objects) is removed. */
+ (NSDictionary *)argumentsByResolvingSentinels:(NSDictionary *)arguments forCanonicalRecord:(NSDictionary *)record;

@end
