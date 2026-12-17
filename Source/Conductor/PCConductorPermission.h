/*
 * PCConductorPermission.h -- portable (C89) permission-mode ceiling of the conductor.
 *
 * PORT NOTE.  Faithful port of the retiring session's D18-08 grant table (PCPermissionModeGrantsCapabilityClass in PCAgentSession.m):
 *   LOW     observe_runtime and web_research; other Session classes need approval.
 *   MEDIUM  all Session classes except debug and binary_lab; those need approval.
 *   HIGH    every class.
 * Two conductor-specific decisions, stated rather than hidden:
 *   (1) binary_lab is admitted in every mode; setting a mode connects workspace, evidence and external routes.
 *       Individual capabilities retain their own authority and destination rules, including retained investigation storage.
 *   (2) Mode UNSET (the default) leaves the conductor's pre-existing ceiling untouched, so nothing changes until a host sets a mode.
 * The mode only moves the CEILING; an eligible capability is still withheld unless its owner route is connected (PCConductorGatewayCore.h).
 * A class the mode does not grant is admitted only through an explicit user approval (approved_mask), never by prompt interpretation.
 * UNVERIFIED on the native toolchain; the C is tested on Linux.
 */
#ifndef PC_CONDUCTOR_PERMISSION_H
#define PC_CONDUCTOR_PERMISSION_H

#include "PCConductorGatewayCore.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum { PC_PERM_UNSET = 0, PC_PERM_LOW, PC_PERM_MEDIUM, PC_PERM_HIGH } pc_perm_mode;

typedef enum {
    PC_PCLASS_EDIT = 0, PC_PCLASS_BUILD, PC_PCLASS_COMMAND, PC_PCLASS_TEST, PC_PCLASS_RUNTIME_ACTION,
    PC_PCLASS_OBSERVE_RUNTIME, PC_PCLASS_DEBUG, PC_PCLASS_BINARY_LAB, PC_PCLASS_WEB_RESEARCH, PC_PCLASS_COUNT
} pc_perm_class;

/* The user's typed words "LOW" / "MEDIUM" / "HIGH" (as PCConductorAuthorityLow/Medium/High); anything else (including NULL, other case) is UNSET. */
pc_perm_mode pc_perm_mode_from_name(const char *name);
const char *pc_perm_mode_name(pc_perm_mode m);
/* Class names as the Session / approval prompt spell them ("edit","build","command","run_tests"->test,"launch"->runtime_action ...); -1 if unknown. */
int pc_perm_class_from_name(const char *name);
const char *pc_perm_class_name(int cls);
/* 1 when the mode grants the class without approval.  UNSET grants nothing here (callers do not consult it for UNSET). */
int pc_perm_grants(pc_perm_mode m, int cls);
/* Apply the ceiling for `m` and the approved classes (bit 1<<cls) to the authority.  UNSET: untouched and returns 0.  Only the allow_* flags of the
 * nine classes are written; web_tools_available and the owner-state fields are never touched.  Returns 1 when applied. */
int pc_perm_apply(pc_perm_mode m, unsigned int approved_mask, pc_cgw_authority *a);

#ifdef __cplusplus
}
#endif
#endif
