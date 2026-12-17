#import <Cocoa/Cocoa.h>

@class PCBinaryLabManager;

/*
 * Model-reference resolver.
 *
 * This object may resolve host-owned pointers and immutable retained text, but
 * it owns no scientific authority.  It never writes retained state and never
 * weakens a Binary Lab kernel predicate.  All resolved arguments are still
 * passed through the existing manager/orchestrator validation paths.
 */
@interface PCReferenceResolver : NSObject
{
    PCBinaryLabManager *_manager;
}

- (id)initWithBinaryLabManager:(PCBinaryLabManager *)manager;

/* Returns { ok, arguments, resolvedCall } on success.  A failure is already a
   typed outcome envelope (MALFORMED,
   NEEDS_MODEL_DECISION, SCIENTIFICALLY_REFUSED or HOST_INCONSISTENCY). */
- (NSDictionary *)resolveArguments:(NSDictionary *)arguments
                       forToolName:(NSString *)toolName;

/* The PLAN stage of the one external-evidence transaction (Contract 03 section 5.1, steps 2 and 6) has no capability of
   its own: its arguments (environment, evidence_items, the typed target tuple) are resolved here.  The same generic
   sentinel resolution as resolveArguments:forToolName:, plus the plan-specific resolution (@gap environment scope and
   exact-tuple reuse of the current retained target authority).  Returns { ok, arguments, resolvedCall } or a typed
   failure outcome. */
- (NSDictionary *)resolveExternalInterventionPlanArguments:(NSDictionary *)arguments;

+ (BOOL)objectContainsSentinelMarker:(id)object;

@end
