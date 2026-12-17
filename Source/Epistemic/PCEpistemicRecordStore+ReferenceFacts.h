/*
 * PCEpistemicRecordStore+ReferenceFacts.h -- READ-ONLY owner facts for the conductor's reference projection (blueprint S3, Charter
 * "Lightweight scientific continuity": "significant recorded contradictions ... remain retrievable from durable originals").
 * UNVERIFIED: Objective-C is not compiled or executed in this environment (mock-SDK syntax check only).
 *
 * This is a category of the existing record store, in its own file so the verbatim-extraction check of the store stays meaningful.
 * It adds NO record, NO write, NO authority, NO veto and NO scientific judgement.  It states, from the store's own retained records
 * and with the store's own predicates (the CENTRAL/MATERIAL relevance the model recorded, resolvedVerdictNameForGap:), which retained facts
 * POSITIVELY contradict:
 *   (a) an evidence item whose latest interpretation in any retained framework has effect CONTRADICTS at material relevance
 *       (the model's own recorded interpretation: id "ctr-<interpretationIdentifier>", ref "EvidenceInterpretations/<id>");
 *   (b) a material evidence gap in the CURRENT breadth reconciliation whose resolution verdict is CONFLICT
 *       (id "ctr-gap-<gapIdentifier>", ref "BreadthReconciliations/<breadth id>#<gap id>").
 * It does NOT identify contradictions hidden in prose, and it never judges whether enough has been done.  A contradiction here is a
 * fact about two retained records; whether it matters scientifically stays with the model.
 *
 * RESULT: { state: "VERIFIED" | "UNAVAILABLE" | "HOST_DEFECT", reason: token ("" when VERIFIED), owner_ref: token,
 *           facts: [{ id, ref, state: "LIVE" | "CLOSED", link_ref }] }
 *   VERIFIED     every sub-source was read; an empty `facts` is then "verified none" for these two sources.
 *   UNAVAILABLE  the store is not bound to an investigation.  Never a veto.
 *   HOST_DEFECT  a retained record is present but unreadable, the owner's own ordinal data is ambiguous, an owner read failure is latched,
 *                or a PROJECTED item's owner record is missing.  The facts of such a read must not be used.
 * `projected` is the array of contradiction ids the projection currently holds open: for each one the store no longer shows as live it
 * states a CLOSED fact for an interpretation only when its owning framework has a later interpretation; a framework switch alone does not close it.
 * Gap-derived facts follow the gap's own records. The conductor never infers a closure itself.
 * Cost: interpretation records are read for each retained framework -- called at bind/restart, at explicit rebuild, and after
 * an owner change of these records; never per ordinary decision.
 */
#import "PCEpistemicRecordStore.h"

@interface PCEpistemicRecordStore (PCReferenceFacts)
- (NSDictionary *)referenceProjectionContradictionFactsForProjectedIdentifiers:(NSArray *)projected;
@end
