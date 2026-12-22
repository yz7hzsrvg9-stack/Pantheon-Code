#import <Foundation/Foundation.h>

/* Validates a Pharos v1 return against the retained packet owner and the
 * host-witnessed input. original_locations must be derived from the retained
 * selected slice, in request order; it is never taken from the return. */
NSDictionary *PCPharosValidateReturn(NSData *requestBytes, NSData *reportBytes,
                                    NSDictionary *owner, NSDictionary *witness,
                                    NSString **diagnostic);
/* Pure public-boundary validation and canonical selector normalisation. */
typedef enum { PCPharosPreparationOK=0, PCPharosPreparationInvalidInput, PCPharosPreparationDocumentTooLarge, PCPharosPreparationHostFailure } PCPharosPreparationOutcome;
NSDictionary *PCPharosNormalizeArgumentsWithOutcome(NSDictionary *arguments, NSString **diagnostic, PCPharosPreparationOutcome *outcome);
NSDictionary *PCPharosNormalizeArguments(NSDictionary *arguments, NSString **diagnostic);
/* Mint request-local function IDs from normalized scientific arguments and
 * host-derived owner/source values. The returned bytes are the hash input. */
NSData *PCPharosBuildRequest(NSDictionary *arguments, NSDictionary *sourceWitness, NSDictionary *owner,
                             NSString *specimenLabel, NSString **diagnostic);
NSData *PCPharosBuildRequestWithOutcome(NSDictionary *arguments, NSDictionary *sourceWitness, NSDictionary *owner,
                                        NSString *specimenLabel, NSString **diagnostic, PCPharosPreparationOutcome *outcome);
/* Exact replay identity: both host tuples and the normalized user selectors
 * must describe the same source, slice, profile and ordered functions. */
BOOL PCPharosRequestMatchesIntent(NSDictionary *requestTuple, NSDictionary *planTuple, NSDictionary *arguments);
/* Physical index and bounds in the exact previously witnessed executable. */
NSDictionary *PCPharosSelectPhysicalSlice(NSData *executable, long long requestedIndex, NSString **diagnostic);
NSString *PCPharosProfileForSlice(NSData *executable, NSDictionary *slice);
/* Independently derive original locations from witnessed Mach-O or PEF bytes;
 * an unresolved selector is NSNull, while malformed input fails the batch. */
NSArray *PCPharosOriginalLocations(NSData *executable, NSDictionary *slice, NSArray *selectors, NSString **diagnostic);
/* The caller must first authenticate the retained report and establish the
 * currentness fields; this function only formats a bounded read-only page. */
NSDictionary *PCPharosReadPage(NSDictionary *authenticatedReport, NSDictionary *context,
                              NSString *functionID, NSUInteger startLine,
                              NSUInteger maxLines, NSString **diagnostic);

BOOL PCPharosIsPEFProfile(NSString *profile);
BOOL PCPharosIsSupportedProfile(NSString *profile);
NSData *PCPharosPEFMetadata(void);
NSDictionary *PCPharosInspectPEF(NSData *data);
