#import "PCPolicyEngine.h"
#include "PCCapabilityAuthority.h"
#import "PCRefusalDeclaration.h"

@interface PCPolicyEngine (Private)
- (NSDictionary *)allowDecision;
- (NSDictionary *)modelDenial:(NSString *)code provenance:(int)provenance disposition:(int)disposition
                     message:(NSString *)message;
- (NSDictionary *)environmentDenial:(NSString *)code disposition:(int)disposition message:(NSString *)message
                         cancelled:(BOOL)cancelled;
- (NSDictionary *)hostDenial:(NSString *)code invariant:(NSString *)invariant facts:(NSDictionary *)facts
                    message:(NSString *)message;
- (NSDictionary *)decision:(NSDictionary *)refusal message:(NSString *)message cancelled:(BOOL)cancelled;
@end

@implementation PCPolicyEngine

- (id)initWithWorkspaceRoot:(NSString *)workspaceRoot
{
    self = [super init];
    if (self) {
        _workspaceRoot =
            [[[[workspaceRoot stringByStandardizingPath]
                stringByResolvingSymlinksInPath]
                stringByStandardizingPath] copy];
    }
    return self;
}

- (BOOL)isAgentWriteToolName:(NSString *)toolName
{
    /* C14 R-02: a source write is a capability whose authority row requires the edit or revert task capability. */
    if (![toolName isKindOfClass:[NSString class]]) return NO;
    return (PCCanonicalCapabilityRequiresIntent([toolName UTF8String], "edit") ||
            PCCanonicalCapabilityRequiresIntent([toolName UTF8String], "revert")) ? YES : NO;
}

- (BOOL)isProtectedTestInventoryRelativePath:(NSString *)relativePath
{
    if (![relativePath isKindOfClass:[NSString class]])
        return NO;

    /* D18-02: the canonical test inventory is user-maintained admission state. */
    NSString *name = [[relativePath lastPathComponent] lowercaseString];
    if ([name isEqualToString:@"pantheontestinventory.sha256"])
        return YES;

    /* The executor patches the resolved target, so an alias of the inventory
     * must be judged by the name it resolves to as well. */
    if ([relativePath length] > 0U && [_workspaceRoot length] > 0U) {
        NSString *joined = ([relativePath hasPrefix:@"/"] ? relativePath
                            : [_workspaceRoot stringByAppendingPathComponent:relativePath]);
        NSString *target = [[[joined stringByStandardizingPath] stringByResolvingSymlinksInPath] lastPathComponent];
        name = [target lowercaseString];
        return [name isEqualToString:@"pantheontestinventory.sha256"];
    }
    return NO;
}

- (NSDictionary *)allowDecision
{
    return [NSDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:YES], @"allowed",
        @"ALLOW", @"code",
        nil];
}

/* G5C16 R3 (provenance A.2 row "PCPolicyEngine and PCCommandPolicy decisions"): a denial is a declared refusal
 * (emitter POLICY_ENGINE; provenance, disposition, mutation NONE, mutation_records [], invariant, host_facts) built by
 * the declaration constructors, plus the decision keys allowed = NO, code, message and cancelled. */
- (NSDictionary *)decision:(NSDictionary *)refusal message:(NSString *)message cancelled:(BOOL)cancelled
{
    NSMutableDictionary *extras = [NSMutableDictionary dictionaryWithObjectsAndKeys:
        [NSNumber numberWithBool:NO], @"allowed",
        (message != nil ? message : @"Action denied by policy."), @"message",
        nil];
    if (cancelled)
        [extras setObject:[NSNumber numberWithBool:YES] forKey:@"cancelled"];
    return PCRefusalWithExtras(refusal, extras);
}

- (NSDictionary *)modelDenial:(NSString *)code provenance:(int)provenance disposition:(int)disposition
                     message:(NSString *)message
{
    return [self decision:PCRefusalModel(@"POLICY_ENGINE", code, provenance, disposition, message) message:message cancelled:NO];
}

- (NSDictionary *)environmentDenial:(NSString *)code disposition:(int)disposition message:(NSString *)message
                         cancelled:(BOOL)cancelled
{
    return [self decision:PCRefusalEnvironment(@"POLICY_ENGINE", code, disposition, message, nil) message:message cancelled:cancelled];
}

- (NSDictionary *)hostDenial:(NSString *)code invariant:(NSString *)invariant facts:(NSDictionary *)facts
                    message:(NSString *)message
{
    return [self decision:PCRefusalHost(@"POLICY_ENGINE", code, invariant, facts, message) message:message cancelled:NO];
}

- (NSDictionary *)decisionForAgentToolNamed:(NSString *)toolName
                                  arguments:(NSDictionary *)arguments
                                allowWrites:(BOOL)allowWrites
                      cancellationRequested:(BOOL)cancellationRequested
{
    if (toolName == nil) {
        /* PD-4 / PD-3(a): unreachable from a model call (the gateway admits only an offered, non-empty capability
         * name, R6); its only cause is the host's own caller.  Every site of the code is HOST: HOST, 2. */
        return [self hostDenial:@"POLICY_INVALID_TOOL" invariant:@"POLICY_TOOL_NAME_SUPPLIED"
                          facts:[NSDictionary dictionaryWithObject:@"DECISION_FOR_AGENT_TOOL" forKey:@"stage"]
                        message:@"No tool name was supplied."];
    }

    if (arguments == nil)
        arguments = [NSDictionary dictionary];

    /* Cancellation has highest precedence: no new action may begin. */
    if (cancellationRequested) {
        /* The user's pause is outside model and host control (ENVIRONMENT, 6). */
        return [self environmentDenial:@"USER_PAUSE_REQUESTED" disposition:PC_DISP_CAPABILITY_ADMISSIBILITY
                               message:@"USER_PAUSE_REQUESTED: no new tool action was started."
                             cancelled:YES];
    }

    /* Source mutation/revert requires explicit write intent. */
    if ([self isAgentWriteToolName:toolName] && !allowWrites) {
        return [self modelDenial:@"POLICY_WRITE_NOT_AUTHORIZED" provenance:PC_PROV_MODEL_CHOICE
                     disposition:PC_DISP_CAPABILITY_ADMISSIBILITY
                         message:@"POLICY_WRITE_NOT_AUTHORIZED: this request did not authorise source modification."];
    }

    if ([toolName isEqualToString:@"apply_patch"] || [toolName isEqualToString:@"create_file"]) {
        NSString *relativePath = [arguments objectForKey:@"path"];

        /* The canonical test inventory is maintained by the user. */
        if ([self isProtectedTestInventoryRelativePath:relativePath]) {
            return [self modelDenial:@"POLICY_PROJECT_FILE_PROTECTED" provenance:PC_PROV_MODEL_INPUT
                         disposition:PC_DISP_MODEL_OBLIGATION
                             message:@"POLICY_PROJECT_FILE_PROTECTED: the user-maintained canonical test inventory (PantheonTestInventory.sha256) is not editable by the Agent."];
        }
    }

    return [self allowDecision];
}

- (void)dealloc
{
    [_workspaceRoot release];
    [super dealloc];
}

@end
