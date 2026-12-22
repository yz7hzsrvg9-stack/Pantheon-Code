/* PCConductorPermission.c -- see PCConductorPermission.h.  Portable C89. */
#include "PCConductorPermission.h"
#include <string.h>

static const char *const pc_perm_classes[PC_PCLASS_COUNT] = {
    "edit", "build", "command", "test", "runtime_action", "observe_runtime", "debug", "binary_lab", "web_research"
};

pc_perm_mode pc_perm_mode_from_name(const char *n)
{
    if (n == NULL) return PC_PERM_UNSET;
    if (strcmp(n, "LOW") == 0) return PC_PERM_LOW;
    if (strcmp(n, "MEDIUM") == 0) return PC_PERM_MEDIUM;
    if (strcmp(n, "HIGH") == 0) return PC_PERM_HIGH;
    return PC_PERM_UNSET;
}

const char *pc_perm_mode_name(pc_perm_mode m)
{
    return m == PC_PERM_LOW ? "LOW" : m == PC_PERM_MEDIUM ? "MEDIUM" : m == PC_PERM_HIGH ? "HIGH" : "UNSET";
}

int pc_perm_class_from_name(const char *name)
{
    int i;
    if (name == NULL) return -1;
    for (i = 0; i < (int)PC_PCLASS_COUNT; i++)
        if (strcmp(name, pc_perm_classes[i]) == 0) return i;
    if (strcmp(name, "revert") == 0) return (int)PC_PCLASS_EDIT;
    if (strcmp(name, "run_tests") == 0) return (int)PC_PCLASS_TEST;
    if (strcmp(name, "launch") == 0 || strcmp(name, "terminate") == 0) return (int)PC_PCLASS_RUNTIME_ACTION;
    return -1;
}

const char *pc_perm_class_name(int cls)
{
    return (cls >= 0 && cls < (int)PC_PCLASS_COUNT) ? pc_perm_classes[cls] : "";
}

int pc_perm_grants(pc_perm_mode m, int cls)
{
    if (cls < 0 || cls >= (int)PC_PCLASS_COUNT || m == PC_PERM_UNSET) return 0;
    /* Authority tiers (owner decision, 19 Dec 2026).  Investigation is granted in every tier: observation, web research, the
     * Binary Lab, the debugger and run_command (whose Low form is the read-only allowlist; see PCToolExecutor's command scope). */
    if (cls == (int)PC_PCLASS_OBSERVE_RUNTIME || cls == (int)PC_PCLASS_WEB_RESEARCH || cls == (int)PC_PCLASS_BINARY_LAB ||
        cls == (int)PC_PCLASS_DEBUG || cls == (int)PC_PCLASS_COMMAND) return 1;
    /* High and Medium develop: edit, build, test and runtime actions.  Medium's veto is per call, on a command that names
     * target_paths outside the workspace (the conductor's gatewayCommandTargetApprovedForToolNamed:arguments:). */
    if (m == PC_PERM_HIGH || m == PC_PERM_MEDIUM) return 1;
    /* Low is investigative: it recommends and explains changes but cannot implement them.  It is never offered an approval
     * to do so; the user raises the authority setting to proceed. */
    return 0;
}

int pc_perm_apply(pc_perm_mode m, unsigned int approved, pc_cgw_authority *a)
{
    if (a == NULL || m == PC_PERM_UNSET) return 0;
    a->known_user_ceiling = 1;
#define PC_PERM_OK(c) (pc_perm_grants(m, (int)(c)) || (approved & (1U << (int)(c))) != 0U)
    a->allow_writes = PC_PERM_OK(PC_PCLASS_EDIT) ? 1 : 0;
    a->allow_builds = PC_PERM_OK(PC_PCLASS_BUILD) ? 1 : 0;
    a->allow_commands = PC_PERM_OK(PC_PCLASS_COMMAND) ? 1 : 0;
    a->allow_tests = PC_PERM_OK(PC_PCLASS_TEST) ? 1 : 0;
    a->allow_runtime_actions = PC_PERM_OK(PC_PCLASS_RUNTIME_ACTION) ? 1 : 0;
    a->allow_runtime_observation = PC_PERM_OK(PC_PCLASS_OBSERVE_RUNTIME) ? 1 : 0;
    a->allow_debugger = PC_PERM_OK(PC_PCLASS_DEBUG) ? 1 : 0;
    a->allow_binary_lab = PC_PERM_OK(PC_PCLASS_BINARY_LAB) ? 1 : 0;
    a->allow_web_research = PC_PERM_OK(PC_PCLASS_WEB_RESEARCH) ? 1 : 0;
#undef PC_PERM_OK
    return 1;
}
