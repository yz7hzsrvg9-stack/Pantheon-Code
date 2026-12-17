/*
 * PCBinaryLabManager+ReferenceFacts.h -- READ-ONLY owner facts for the conductor's reference projection of DEPENDENCIES and
 * CONTRADICTIONS (blueprint S3 "Reuse existing owner manifests/record IDs first").  UNVERIFIED Objective-C (never executed).
 *
 * A category of the existing Binary Lab owner in its own file.  It adds no record, no write, no authority and no veto: it reports what
 * the owner's own records and its own single state definition (-dependencyOwnerStateForKind:ownerReference:, -ownerOutstandingDependencies)
 * say, consuming the same four-state enumeration result as settlement and returning:
 *   { state: "VERIFIED" | "NOT_APPLICABLE" | "UNAVAILABLE" | "HOST_DEFECT", reason, owner_ref, facts: [{ id, ref, state: "LIVE"|"CLOSED", link_ref }] }
 *   kind "DEPENDENCY":    id "dep-<owner_ref>", ref "EvidenceRequest/<id>" | "UserTest/<id>".  LIVE = the owner holds it OUTSTANDING.
 *                         CLOSED = the owner states RETURNED or RETIRED for a projected item (link_ref "owner-state/<WORD>").  An owner state
 *                         of UNKNOWN for a projected item makes the read UNAVAILABLE ("DEPENDENCY_OWNER_STATE_UNKNOWN"): never "none", never closed.
 *                         A present-but-unreadable active request record is a HOST_DEFECT. NOT_APPLICABLE means this run never engaged Binary Lab.
 *   kind "CONTRADICTION": delegated to the record store (PCEpistemicRecordStore+ReferenceFacts.h).
 * `projected` is an array of { id, origin } the projection currently holds OPEN for that kind (may be empty).
 */
#import "PCBinaryLabManager.h"

@interface PCBinaryLabManager (PCReferenceFacts)
- (NSDictionary *)referenceProjectionFactsForKind:(NSString *)kind projected:(NSArray *)projected;
@end
