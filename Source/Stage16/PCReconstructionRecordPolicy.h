#ifndef PC_RECONSTRUCTION_RECORD_POLICY_H
#define PC_RECONSTRUCTION_RECORD_POLICY_H
/* Authoritative persisted reconstruction record state vocabulary. C89/Leopard compatible. */
#ifdef __cplusplus
extern "C" {
#endif
int pc_rc_record_state_valid(const char *record_type, const char *state);
#ifdef __cplusplus
}
#endif
#endif
