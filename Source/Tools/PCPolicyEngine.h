#import <Cocoa/Cocoa.h>

@interface PCPolicyEngine : NSObject
{
    NSString *_workspaceRoot;
}

- (id)initWithWorkspaceRoot:(NSString *)workspaceRoot;


/*
 * deterministic agent-action policy.
 *
 * Returned dictionary keys:
 *   allowed          NSNumber BOOL
 *   code             stable machine-readable policy code
 *   message          human/model-readable explanation (denials)
 *   cancelled        NSNumber BOOL when cancellation caused denial
 *   G5C16 R3: a denial also carries the declared refusal fields (ok = NO, error, provenance, disposition, mutation,
 *   mutation_records, invariant, host_facts, emitter POLICY_ENGINE) - provenance A.2.
 */
- (NSDictionary *)decisionForAgentToolNamed:(NSString *)toolName
                                  arguments:(NSDictionary *)arguments
                                allowWrites:(BOOL)allowWrites
                      cancellationRequested:(BOOL)cancellationRequested;

- (BOOL)isAgentWriteToolName:(NSString *)toolName;
- (BOOL)isProtectedTestInventoryRelativePath:(NSString *)relativePath;

@end
