/*
 * PCBinaryLabInvocationCatalogue.c — RC580.  See PCBinaryLabInvocationCatalogue.h.  Portable C (c99 -pedantic, gnu89 clean).
 */
#include "PCBinaryLabInvocationCatalogue.h"

#include <stdio.h>
#include <string.h>

/* ================================================================== */
/* shared assurance statements                                         */
/* ================================================================== */

#define PC_BIC_EVIDENCE_PENDING "PENDING:RC580 native qualification (G5 kit step 2 catalogue survey, step 3 procedure run) on 10.5 and 10.6 PowerPC"
#define PC_BIC_EVIDENCE_RUNNER  "Pantheon runner mechanics (RC580 rig fixture, executed under sh)"

#define PC_BIC_P_EXECUTABLE \
    { PC_BIC_PROP_EXECUTABLE, PC_BIC_ENFORCED, \
      "Only this exact absolute path runs, and only when its SHA-256 is listed as natively qualified for the target tuple and its setuid/setgid bits match the catalogue; anything else stops the run before any step (EXECUTION_INCOMPATIBLE).", \
      PC_BIC_EVIDENCE_RUNNER }
#define PC_BIC_P_PRIVILEGE_USER \
    { PC_BIC_PROP_PRIVILEGE, PC_BIC_ENFORCED, \
      "Runs as the operator's own account. The runner never elevates for a procedure step, clears any cached administrator authorisation (sudo -k) before the first procedure step and runs procedure steps only outside live-observation windows, and no catalogue invocation can start sudo or su. Expected: not setuid, not setgid (checked before the run).", \
      PC_BIC_EVIDENCE_RUNNER }
#define PC_BIC_P_PRIVILEGE_SETUID_ROOT \
    { PC_BIC_PROP_PRIVILEGE, PC_BIC_QUALIFIED, \
      "Runs as the operator's own account; the runner never elevates. The binary itself is setuid root by design (it needs a raw network socket), so its own root authority is confined to that binary's qualified behaviour. Expected: setuid root (checked before the run).", \
      PC_BIC_EVIDENCE_PENDING }
#define PC_BIC_P_ARGUMENTS \
    { PC_BIC_PROP_ARGUMENTS, PC_BIC_ENFORCED, \
      "Pantheon renders every argument from this catalogue template; each model value is a typed literal or an operator-typed runtime input validated against the same type, and fills one slot inside one argument. No shell ever parses a value.", \
      PC_BIC_EVIDENCE_RUNNER }
#define PC_BIC_P_ENVIRONMENT \
    { PC_BIC_PROP_ENVIRONMENT, PC_BIC_ENFORCED, \
      "Started with a cleared environment (env -i) holding only PATH, HOME, USER, LOGNAME and LANG=C; nothing is inherited (no DYLD_* or SUDO_* variables).", \
      PC_BIC_EVIDENCE_RUNNER }
#define PC_BIC_P_FS_NONE \
    { PC_BIC_PROP_FILESYSTEM, PC_BIC_QUALIFIED, \
      "Writes no file; its standard output and standard error are captured by the runner into the Results folder.", \
      PC_BIC_EVIDENCE_PENDING }
#define PC_BIC_P_FS_MOUNT \
    { PC_BIC_PROP_FILESYSTEM, PC_BIC_QUALIFIED, \
      "Creates one network mount on a Pantheon-owned empty folder in a private temporary folder on this Mac's local disk (never in the acquisition folder); writes nothing to the share and nothing else on this Mac.", \
      PC_BIC_EVIDENCE_PENDING }
#define PC_BIC_P_NET_NONE \
    { PC_BIC_PROP_NETWORK, PC_BIC_QUALIFIED, "No network traffic.", PC_BIC_EVIDENCE_PENDING }
#define PC_BIC_P_NET_HOST \
    { PC_BIC_PROP_NETWORK, PC_BIC_QUALIFIED, \
      "Contacts only the host given as HOST (and the configured name servers to resolve it). The host value is recorded in the Results (DETECTED).", \
      PC_BIC_EVIDENCE_PENDING }
#define PC_BIC_P_NET_RESOLVER \
    { PC_BIC_PROP_NETWORK, PC_BIC_QUALIFIED, \
      "Queries only this Mac's configured name services for HOST; it does not contact HOST itself. The host value is recorded in the Results (DETECTED).", \
      PC_BIC_EVIDENCE_PENDING }
#define PC_BIC_P_SUBPROCESSES \
    { PC_BIC_PROP_SUBPROCESSES, PC_BIC_QUALIFIED, \
      "Starts no process that outlives it. Any descendant left behind in the runner's process group is DETECTED after the step, stopped (repeatedly, so the children of a stopped process are stopped too), and fails the step (a process that leaves the group with setsid is outside this detection).", \
      PC_BIC_EVIDENCE_PENDING }
#define PC_BIC_P_PERSISTENT_NONE \
    { PC_BIC_PROP_PERSISTENT, PC_BIC_QUALIFIED, "Leaves nothing behind.", PC_BIC_EVIDENCE_PENDING }
#define PC_BIC_P_PERSISTENT_MOUNT \
    { PC_BIC_PROP_PERSISTENT, PC_BIC_DETECTED, \
      "The runner removes the mount after the step and on any interruption (umount, then rmdir of the empty folder; never a recursive delete) and re-checks the mount table and the folder; a leftover fails the step and is reported to the operator.", \
      PC_BIC_EVIDENCE_RUNNER }
#define PC_BIC_P_CRED_NONE \
    { PC_BIC_PROP_CREDENTIALS, PC_BIC_ENFORCED, \
      "Takes no credential: standard input is /dev/null, and a runtime input named like a password is refused.", \
      PC_BIC_EVIDENCE_RUNNER }
#define PC_BIC_P_CRED_INTERACTIVE \
    { PC_BIC_PROP_CREDENTIALS, PC_BIC_QUALIFIED, \
      "If the server needs a password, the tool asks for it itself on the terminal (/dev/tty) with typing hidden. The runner never reads, passes, stores or records it: it is never in an argument, the environment, a runtime input, a captured stream or the Results.", \
      PC_BIC_EVIDENCE_PENDING }

#define PC_BIC_STD_PROPS(NET) \
    PC_BIC_P_EXECUTABLE, PC_BIC_P_PRIVILEGE_USER, PC_BIC_P_ARGUMENTS, PC_BIC_P_ENVIRONMENT, PC_BIC_P_FS_NONE, NET, \
    PC_BIC_P_SUBPROCESSES, PC_BIC_P_PERSISTENT_NONE, PC_BIC_P_CRED_NONE

/* ================================================================== */
/* the catalogue (sorted by id)                                        */
/* ================================================================== */

static const char *const pc_bic_no_env[] = { NULL };
static const int pc_bic_ping_usage[] = { 64 };

static const pc_bic_param pc_bic_params_host[] = { { "HOST", PC_BIC_P_HOST } };
static const pc_bic_param pc_bic_params_host_count[] = { { "HOST", PC_BIC_P_HOST }, { "COUNT", PC_BIC_P_COUNT } };
static const pc_bic_param pc_bic_params_host_port[] = { { "HOST", PC_BIC_P_HOST }, { "PORT", PC_BIC_P_PORT } };
static const pc_bic_param pc_bic_params_minutes[] = { { "MINUTES", PC_BIC_P_MINUTES } };
static const pc_bic_param pc_bic_params_smb_view[] = { { "HOST", PC_BIC_P_HOST }, { "SMB_USER", PC_BIC_P_SMB_USER } };
static const pc_bic_param pc_bic_params_smb_mount[] = { { "HOST", PC_BIC_P_HOST }, { "SMB_USER", PC_BIC_P_SMB_USER },
                                                        { "SMB_SHARE", PC_BIC_P_SMB_SHARE },
                                                        { "MOUNT_POINT", PC_BIC_P_RUNNER_MOUNT_POINT } };

static const char *const pc_bic_argv_dns[] = { "--dns", NULL };
static const char *const pc_bic_argv_icmp[] = { "-c", "{COUNT}", "{HOST}", NULL };
static const char *const pc_bic_argv_ifconfig[] = { "-a", NULL };
static const char *const pc_bic_argv_mount_table[] = { NULL };
static const char *const pc_bic_argv_launchd[] = { "list", NULL };
static const char *const pc_bic_argv_guest[] = { "view", "-N", "//guest@{HOST}", NULL };
static const char *const pc_bic_argv_lookup[] = { "-q", "host", "-a", "name", "{HOST}", NULL };
static const char *const pc_bic_argv_netbios[] = { "status", "{HOST}", NULL };   /* RC580 R1/M4: asks HOST itself (lookup would broadcast a name) */
static const char *const pc_bic_argv_routes[] = { "-rn", NULL };
static const char *const pc_bic_argv_smb_mount[] = { "//{SMB_USER}@{HOST}/{SMB_SHARE}", "{MOUNT_POINT}", NULL };
static const char *const pc_bic_argv_smb_view[] = { "view", "//{SMB_USER}@{HOST}", NULL };
static const char *const pc_bic_argv_syslog[] = { "-k", "Time", "ge", "-{MINUTES}m", NULL };
static const char *const pc_bic_argv_tcp[] = { "-z", "-w", "5", "{HOST}", "{PORT}", NULL };

/* Wholly unqualified entries retain their pending evidence. */
static const pc_bic_property pc_bic_props_std_host[] = { PC_BIC_STD_PROPS(PC_BIC_P_NET_HOST) };
static const pc_bic_property pc_bic_props_smb_view[] = {
    PC_BIC_P_EXECUTABLE, PC_BIC_P_PRIVILEGE_USER, PC_BIC_P_ARGUMENTS, PC_BIC_P_ENVIRONMENT, PC_BIC_P_FS_NONE,
    PC_BIC_P_NET_HOST, PC_BIC_P_SUBPROCESSES, PC_BIC_P_PERSISTENT_NONE, PC_BIC_P_CRED_INTERACTIVE };
static const pc_bic_property pc_bic_props_smb_mount[] = {
    PC_BIC_P_EXECUTABLE, PC_BIC_P_PRIVILEGE_USER, PC_BIC_P_ARGUMENTS, PC_BIC_P_ENVIRONMENT, PC_BIC_P_FS_MOUNT,
    PC_BIC_P_NET_HOST, PC_BIC_P_SUBPROCESSES, PC_BIC_P_PERSISTENT_MOUNT, PC_BIC_P_CRED_INTERACTIVE };

/* Qualification is exact-tuple and exact-binary. Row evidence identifies each returned file and digest. */
#undef PC_BIC_EVIDENCE_PENDING
#define PC_BIC_EVIDENCE_PENDING "W31 G5 survey: 10.5 and 10.6 powerpc only, exact binaries and evidence in qualification rows; all other tuples pending."
static const pc_bic_property pc_bic_props_g5_both_none[] = { PC_BIC_STD_PROPS(PC_BIC_P_NET_NONE) };
#undef PC_BIC_EVIDENCE_PENDING
#define PC_BIC_EVIDENCE_PENDING "W31 G5 survey: 10.5 and 10.6 powerpc only, exact binaries and evidence in qualification rows; all other tuples pending. Network boundary is fixed argv and validated HOST, not a packet trace."
static const pc_bic_property pc_bic_props_g5_both_host[] = { PC_BIC_STD_PROPS(PC_BIC_P_NET_HOST) };
static const pc_bic_property pc_bic_props_g5_both_resolver[] = { PC_BIC_STD_PROPS(PC_BIC_P_NET_RESOLVER) };
#undef PC_BIC_EVIDENCE_PENDING
#define PC_BIC_EVIDENCE_PENDING "W31 G5 survey: 10.5 powerpc only, exact binary and evidence in qualification row; all other tuples pending. Network boundary is fixed argv and validated HOST, not a packet trace."
static const pc_bic_property pc_bic_props_g5_105_icmp[] = {
    PC_BIC_P_EXECUTABLE, PC_BIC_P_PRIVILEGE_SETUID_ROOT, PC_BIC_P_ARGUMENTS, PC_BIC_P_ENVIRONMENT, PC_BIC_P_FS_NONE,
    PC_BIC_P_NET_HOST, PC_BIC_P_SUBPROCESSES, PC_BIC_P_PERSISTENT_NONE, PC_BIC_P_CRED_NONE };
#undef PC_BIC_EVIDENCE_PENDING
#define PC_BIC_EVIDENCE_PENDING "W31 G5 survey: 10.6 powerpc only, exact binary and evidence in qualification row; all other tuples pending."
static const pc_bic_property pc_bic_props_g5_106_none[] = { PC_BIC_STD_PROPS(PC_BIC_P_NET_NONE) };

#define PC_BIC_N(a) ((int)(sizeof(a) / sizeof((a)[0])))

const pc_bic_entry pc_bic_catalogue[] = {
    { "DNS_CONFIGURATION", "Show this Mac's name-server (DNS) settings",
      "/usr/sbin/scutil", 0, pc_bic_argv_dns, NULL, 0, PC_BIC_MODE_STANDARD, PC_BIC_CLEANUP_NONE, 20U, NULL, 0,
      NULL, "none", pc_bic_no_env, pc_bic_props_g5_both_none, PC_BIC_N(pc_bic_props_g5_both_none) },
    { "ICMP_ECHO", "Send {COUNT} test packets (ping) to {HOST}",
      "/sbin/ping", 1, pc_bic_argv_icmp, pc_bic_params_host_count, PC_BIC_N(pc_bic_params_host_count), PC_BIC_MODE_STANDARD,
      PC_BIC_CLEANUP_NONE, 60U, pc_bic_ping_usage, PC_BIC_N(pc_bic_ping_usage),
      "HOST", "ICMP echo requests to HOST only", pc_bic_no_env, pc_bic_props_g5_105_icmp, PC_BIC_N(pc_bic_props_g5_105_icmp) },
    { "LAUNCHD_JOBS", "List the background jobs launchd is running for this session",
      "/bin/launchctl", 0, pc_bic_argv_launchd, NULL, 0, PC_BIC_MODE_STANDARD, PC_BIC_CLEANUP_NONE, 20U, NULL, 0,
      NULL, "none", pc_bic_no_env, pc_bic_props_g5_both_none, PC_BIC_N(pc_bic_props_g5_both_none) },
    { "LOADED_KEXTS", "List the kernel extensions loaded on this Mac",
      "/usr/sbin/kextstat", 0, pc_bic_argv_mount_table, NULL, 0, PC_BIC_MODE_STANDARD, PC_BIC_CLEANUP_NONE, 20U, NULL, 0,
      NULL, "none", pc_bic_no_env, pc_bic_props_g5_both_none, PC_BIC_N(pc_bic_props_g5_both_none) },
    { "MOUNT_TABLE", "List the disks and network shares connected to this Mac",
      "/sbin/mount", 0, pc_bic_argv_mount_table, NULL, 0, PC_BIC_MODE_STANDARD, PC_BIC_CLEANUP_NONE, 20U, NULL, 0,
      NULL, "none", pc_bic_no_env, pc_bic_props_g5_both_none, PC_BIC_N(pc_bic_props_g5_both_none) },
    { "NAME_LOOKUP", "Look up the address of {HOST} the way this Mac's applications do",
      "/usr/bin/dscacheutil", 0, pc_bic_argv_lookup, pc_bic_params_host, PC_BIC_N(pc_bic_params_host), PC_BIC_MODE_STANDARD,
      PC_BIC_CLEANUP_NONE, 30U, NULL, 0,
      NULL, "queries this Mac's configured name services for HOST", pc_bic_no_env, pc_bic_props_g5_both_resolver, PC_BIC_N(pc_bic_props_g5_both_resolver) },
    { "NETBIOS_NAME_LOOKUP", "Ask {HOST} for its Windows-network (NetBIOS) name and workgroup",
      "/usr/bin/smbutil", 0, pc_bic_argv_netbios, pc_bic_params_host, PC_BIC_N(pc_bic_params_host), PC_BIC_MODE_STANDARD,
      PC_BIC_CLEANUP_NONE, 30U, NULL, 0,
      "HOST", "a NetBIOS node-status query to HOST only (UDP 137)", pc_bic_no_env, pc_bic_props_g5_both_host, PC_BIC_N(pc_bic_props_g5_both_host) },
    { "NETWORK_INTERFACES", "List this Mac's network interfaces and their addresses",
      "/sbin/ifconfig", 0, pc_bic_argv_ifconfig, NULL, 0, PC_BIC_MODE_STANDARD, PC_BIC_CLEANUP_NONE, 20U, NULL, 0,
      NULL, "none", pc_bic_no_env, pc_bic_props_g5_both_none, PC_BIC_N(pc_bic_props_g5_both_none) },
    { "NETWORK_ROUTES", "List this Mac's network routes",
      "/usr/sbin/netstat", 0, pc_bic_argv_routes, NULL, 0, PC_BIC_MODE_STANDARD, PC_BIC_CLEANUP_NONE, 20U, NULL, 0,
      NULL, "none", pc_bic_no_env, pc_bic_props_g5_106_none, PC_BIC_N(pc_bic_props_g5_106_none) },
    { "SMB_MOUNT_ATTEMPT", "Try to connect the shared folder {SMB_SHARE} on {HOST} as {SMB_USER}, then disconnect it again (it may ask for that user's password)",
      "/sbin/mount_smbfs", 0, pc_bic_argv_smb_mount, pc_bic_params_smb_mount, PC_BIC_N(pc_bic_params_smb_mount),
      PC_BIC_MODE_INTERACTIVE_AUTH, PC_BIC_CLEANUP_MOUNT_POINT, 120U, NULL, 0,
      "HOST", "an SMB session to HOST only", pc_bic_no_env, pc_bic_props_smb_mount, PC_BIC_N(pc_bic_props_smb_mount) },
    { "SMB_SHARE_LIST", "Ask {HOST} which shared folders it offers to the user {SMB_USER} (it may ask for that user's password)",
      "/usr/bin/smbutil", 0, pc_bic_argv_smb_view, pc_bic_params_smb_view, PC_BIC_N(pc_bic_params_smb_view),
      PC_BIC_MODE_INTERACTIVE_AUTH, PC_BIC_CLEANUP_NONE, 120U, NULL, 0,
      "HOST", "an SMB session to HOST only", pc_bic_no_env, pc_bic_props_smb_view, PC_BIC_N(pc_bic_props_smb_view) },
    { "SMB_SHARE_LIST_GUEST", "Ask {HOST} which shared folders it offers to a guest",
      "/usr/bin/smbutil", 0, pc_bic_argv_guest, pc_bic_params_host, PC_BIC_N(pc_bic_params_host), PC_BIC_MODE_STANDARD,
      PC_BIC_CLEANUP_NONE, 120U, NULL, 0,
      "HOST", "an SMB session to HOST only", pc_bic_no_env, pc_bic_props_g5_both_host, PC_BIC_N(pc_bic_props_g5_both_host) },
    { "SYSTEM_LOG_RECENT", "Copy the last {MINUTES} minutes of this Mac's system log",
      "/usr/bin/syslog", 0, pc_bic_argv_syslog, pc_bic_params_minutes, PC_BIC_N(pc_bic_params_minutes), PC_BIC_MODE_STANDARD,
      PC_BIC_CLEANUP_NONE, 60U, NULL, 0,
      NULL, "none", pc_bic_no_env, pc_bic_props_g5_both_none, PC_BIC_N(pc_bic_props_g5_both_none) },
    { "TCP_PORT_REACHABILITY", "Check whether {HOST} accepts connections on port {PORT}",
      "/usr/bin/nc", 0, pc_bic_argv_tcp, pc_bic_params_host_port, PC_BIC_N(pc_bic_params_host_port), PC_BIC_MODE_STANDARD,
      PC_BIC_CLEANUP_NONE, 30U, NULL, 0,
      "HOST", "one TCP connection attempt to HOST:PORT only (no data sent)", pc_bic_no_env, pc_bic_props_std_host, PC_BIC_N(pc_bic_props_std_host) }
};
const int pc_bic_catalogue_count = PC_BIC_N(pc_bic_catalogue);

/* ================================================================== */
/* lookups and names                                                   */
/* ================================================================== */

const pc_bic_entry *pc_bic_find(const char *id)
{
    int i;
    if (id == NULL) return NULL;
    for (i = 0; i < pc_bic_catalogue_count; i++)
        if (strcmp(pc_bic_catalogue[i].id, id) == 0) return &pc_bic_catalogue[i];
    return NULL;
}

const char *pc_bic_param_type_name(pc_bic_param_type t)
{
    switch (t) {
    case PC_BIC_P_HOST: return "HOST";
    case PC_BIC_P_SMB_SHARE: return "SMB_SHARE";
    case PC_BIC_P_SMB_USER: return "SMB_USER";
    case PC_BIC_P_PORT: return "PORT";
    case PC_BIC_P_COUNT: return "COUNT";
    case PC_BIC_P_MINUTES: return "MINUTES";
    case PC_BIC_P_RUNNER_MOUNT_POINT: return "RUNNER_MOUNT_POINT";
    default: return "NONE";
    }
}

const char *pc_bic_assurance_name(pc_bic_assurance a)
{
    switch (a) {
    case PC_BIC_ENFORCED: return "ENFORCED";
    case PC_BIC_QUALIFIED: return "QUALIFIED";
    case PC_BIC_DETECTED: return "DETECTED";
    case PC_BIC_ADVISORY: return "ADVISORY";
    default: return "UNKNOWN";
    }
}

const char *pc_bic_mode_name(pc_bic_mode m) { return m == PC_BIC_MODE_INTERACTIVE_AUTH ? "INTERACTIVE_AUTH" : "STANDARD"; }
const char *pc_bic_cleanup_name(pc_bic_cleanup c) { return c == PC_BIC_CLEANUP_MOUNT_POINT ? "MOUNT_POINT" : "NONE"; }

/* ================================================================== */
/* typed values                                                        */
/* ================================================================== */

static int pc_bic_alnum(char c) { return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'); }
static int pc_bic_digit(char c) { return c >= '0' && c <= '9'; }

static int pc_bic_decimal_in(const char *v, unsigned maxlen, long lo, long hi)
{
    size_t n = strlen(v), i;
    long x = 0;
    if (n == 0 || n > maxlen || v[0] == '0') return 0;
    for (i = 0; i < n; i++) { if (!pc_bic_digit(v[i])) return 0; x = x * 10 + (v[i] - '0'); }
    return x >= lo && x <= hi;
}

int pc_bic_value_valid(pc_bic_param_type t, const char *v)
{
    size_t n, i;
    if (v == NULL) return 0;
    n = strlen(v);
    switch (t) {
    case PC_BIC_P_HOST:
        if (n == 0 || n > 253 || !pc_bic_alnum(v[0])) return 0;
        for (i = 0; i < n; i++) {
            if (!(pc_bic_alnum(v[i]) || v[i] == '.' || v[i] == '-')) return 0;
            if (v[i] == '.' && i + 1 < n && v[i + 1] == '.') return 0;
        }
        return 1;
    case PC_BIC_P_SMB_SHARE:
        if (n == 0 || n > 80 || !pc_bic_alnum(v[0])) return 0;   /* RC580 R1/L3: first character alphanumeric (no '-', '.', '..') */
        for (i = 0; i < n; i++) if (!(pc_bic_alnum(v[i]) || v[i] == '.' || v[i] == '_' || v[i] == '-')) return 0;
        return 1;
    case PC_BIC_P_SMB_USER:
        if (n == 0 || n > 64 || !pc_bic_alnum(v[0])) return 0;
        for (i = 0; i < n; i++) if (!(pc_bic_alnum(v[i]) || v[i] == '.' || v[i] == '_' || v[i] == '-')) return 0;
        return 1;
    case PC_BIC_P_PORT: return pc_bic_decimal_in(v, 5U, 1L, 65535L);
    case PC_BIC_P_COUNT: return pc_bic_decimal_in(v, 2U, 1L, 10L);
    case PC_BIC_P_MINUTES: return pc_bic_decimal_in(v, 3U, 1L, 120L);
    default: return 0;
    }
}

const char *pc_bic_type_reject_pattern(pc_bic_param_type t)
{
    switch (t) {
    case PC_BIC_P_HOST: return "''|[!A-Za-z0-9]*|*[!A-Za-z0-9.-]*|*..*";
    case PC_BIC_P_SMB_SHARE: return "''|[!A-Za-z0-9]*|*[!A-Za-z0-9._-]*";
    case PC_BIC_P_SMB_USER: return "''|[!A-Za-z0-9]*|*[!A-Za-z0-9._-]*";
    case PC_BIC_P_PORT: case PC_BIC_P_COUNT: case PC_BIC_P_MINUTES: return "''|0*|*[!0-9]*";
    default: return NULL;
    }
}

const char *pc_bic_type_accept_extra_check(pc_bic_param_type t)
{
    switch (t) {
    case PC_BIC_P_PORT: return "-le 65535";
    case PC_BIC_P_COUNT: return "-le 10";
    case PC_BIC_P_MINUTES: return "-le 120";
    default: return "";
    }
}

unsigned pc_bic_type_max_length(pc_bic_param_type t)
{
    switch (t) {
    case PC_BIC_P_HOST: return 253U;
    case PC_BIC_P_SMB_SHARE: return 80U;
    case PC_BIC_P_SMB_USER: return 64U;
    case PC_BIC_P_PORT: return 5U;
    case PC_BIC_P_COUNT: return 2U;
    case PC_BIC_P_MINUTES: return 3U;
    default: return 0U;
    }
}

/* ================================================================== */
/* qualification lookup                                                */
/* ================================================================== */

int pc_bic_qualified_hashes_in(const pc_bic_qualification *table, int n, const char *entry_id, const char *os_family,
                               const char *architecture, const char **out, int cap)
{
    int i, count = 0;
    if (table == NULL || entry_id == NULL || os_family == NULL || architecture == NULL) return 0;
    for (i = 0; i < n; i++) {
        if (table[i].entry_id == NULL || table[i].sha256 == NULL) continue;
        if (strcmp(table[i].entry_id, entry_id) != 0 || strcmp(table[i].os_family, os_family) != 0 ||
            strcmp(table[i].architecture, architecture) != 0) continue;
        if (out != NULL && count < cap) out[count] = table[i].sha256;
        count++;
    }
    return count;
}

int pc_bic_qualified_hashes(const char *entry_id, const char *os_family, const char *architecture, const char **out, int cap)
{
    return pc_bic_qualified_hashes_in(pc_bic_qualification_table, pc_bic_qualification_count, entry_id, os_family, architecture, out, cap);
}

/* ================================================================== */
/* parsing one step's strings                                          */
/* ================================================================== */

static int pc_bic_name_valid(const char *s, size_t maxlen)
{
    size_t n, i;
    if (s == NULL) return 0;
    n = strlen(s);
    if (n == 0 || n > maxlen || !(s[0] >= 'A' && s[0] <= 'Z')) return 0;
    for (i = 1; i < n; i++) if (!((s[i] >= 'A' && s[i] <= 'Z') || pc_bic_digit(s[i]) || s[i] == '_')) return 0;
    return 1;
}

int pc_bic_parse_argument(const char *text, char name[PC_BIC_NAME], char value[PC_BIC_VALUE])
{
    const char *eq;
    size_t nlen, vlen;
    if (text == NULL) return 0;
    eq = strchr(text, '=');
    if (eq == NULL) return 0;
    nlen = (size_t)(eq - text);
    vlen = strlen(eq + 1);
    if (nlen == 0 || nlen >= PC_BIC_NAME || vlen == 0 || vlen >= PC_BIC_VALUE) return 0;
    memcpy(name, text, nlen); name[nlen] = '\0';
    if (!pc_bic_name_valid(name, PC_BIC_NAME - 1)) return 0;
    memcpy(value, eq + 1, vlen + 1);
    return 1;
}

int pc_bic_parse_run_if(const char *text, pc_bic_condition *condition, char step[PC_BIC_STEP_ID])
{
    const char *colon;
    size_t slen;
    *condition = PC_BIC_RUN_ALWAYS; step[0] = '\0';
    if (text == NULL || text[0] == '\0') return 1;
    colon = strchr(text, ':');
    if (colon == NULL) return 0;
    slen = (size_t)(colon - text);
    if (slen == 0 || slen >= PC_BIC_STEP_ID) return 0;
    memcpy(step, text, slen); step[slen] = '\0';
    if (!pc_bic_name_valid(step, PC_BIC_STEP_ID - 1)) { step[0] = '\0'; return 0; }
    if (strcmp(colon + 1, "EXIT_ZERO") == 0) *condition = PC_BIC_RUN_IF_EXIT_ZERO;
    else if (strcmp(colon + 1, "EXIT_NONZERO") == 0) *condition = PC_BIC_RUN_IF_EXIT_NONZERO;
    else { step[0] = '\0'; return 0; }
    return 1;
}

/* "${NAME}" -> 1 and the name; anything else containing "${" or '$' is malformed (2); a plain literal -> 0 */
static int pc_bic_reference(const char *value, char name[PC_BIC_NAME])
{
    size_t n = strlen(value);
    if (strchr(value, '$') == NULL) return 0;
    if (n < 4 || value[0] != '$' || value[1] != '{' || value[n - 1] != '}' || n - 3 >= PC_BIC_NAME) return 2;
    memcpy(name, value + 2, n - 3); name[n - 3] = '\0';
    if (!pc_bic_name_valid(name, PC_BIC_NAME - 1)) return 2;
    return 1;
}

/* ================================================================== */
/* validation                                                          */
/* ================================================================== */

static int pc_bic_fail(pc_bic_validation *out, const char *code, int step, const char *detail)
{
    out->code = code; out->step_index = step;
    snprintf(out->detail, sizeof out->detail, "%s", detail);
    return 0;
}

static const pc_bic_param *pc_bic_param_named(const pc_bic_entry *e, const char *name)
{
    int i;
    for (i = 0; i < e->nparams; i++) if (strcmp(e->params[i].name, name) == 0) return &e->params[i];
    return NULL;
}

static int pc_bic_purpose_valid(const char *p)
{
    size_t n = strlen(p), i;
    if (n == 0 || n >= PC_BIC_PURPOSE) return 0;
    /* RC580 R1/H2: printable ASCII without '\\' (an echo on the target could interpret it as an escape; the runner prints with
     * printf '%s' as well, so this is defence in depth) */
    for (i = 0; i < n; i++) if ((unsigned char)p[i] < 0x20 || (unsigned char)p[i] > 0x7e || p[i] == '\\') return 0;
    return 1;
}

int pc_bic_validate(const pc_bic_step *steps, int n, const char *const *input_names, int ninputs, pc_bic_validation *out)
{
    int i, j, k, used[PC_BIC_MAX_INPUTS];
    char detail[PC_BIC_DETAIL];
    memset(out, 0, sizeof *out);
    out->step_index = -1;
    if (ninputs < 0 || ninputs > PC_BIC_MAX_INPUTS) return pc_bic_fail(out, "ACQ_RUNTIME_INPUTS_INVALID", -1, "At most eight runtime_inputs per evidence item.");
    out->ninputs = ninputs;
    for (k = 0; k < ninputs; k++) { used[k] = 0; out->input_type[k] = PC_BIC_P_NONE; }
    if (steps == NULL || n < 1 || n > PC_BIC_MAX_STEPS)
        return pc_bic_fail(out, "QUALIFIED_PROCEDURE_STEPS_REQUIRED", -1, "A QUALIFIED_PROCEDURE needs procedure_steps: one to twelve steps.");
    for (i = 0; i < n; i++) {
        const pc_bic_step *s = &steps[i];
        const pc_bic_entry *e;
        int supplied[PC_BIC_MAX_ARGS > 8 ? PC_BIC_MAX_ARGS : 8];
        if (!pc_bic_name_valid(s->step_id, PC_BIC_STEP_ID - 1))
            return pc_bic_fail(out, "QUALIFIED_PROCEDURE_STEP_ID_INVALID", i, "step_id must match [A-Z][A-Z0-9_]* and be at most 16 characters (for example S1).");
        for (j = 0; j < i; j++)
            if (strcmp(steps[j].step_id, s->step_id) == 0)
                return pc_bic_fail(out, "QUALIFIED_PROCEDURE_STEP_ID_INVALID", i, "step_id values must be unique within the procedure.");
        e = pc_bic_find(s->invocation);
        if (e == NULL) {
            snprintf(detail, sizeof detail, "invocation \"%.48s\" is not in Pantheon's qualified invocation catalogue.", s->invocation);
            return pc_bic_fail(out, "QUALIFIED_PROCEDURE_INVOCATION_UNKNOWN", i, detail);
        }
        if (e->mode == PC_BIC_MODE_INTERACTIVE_AUTH) out->interactive_steps++;
        if (s->nargs < 0 || s->nargs > PC_BIC_MAX_ARGS)
            return pc_bic_fail(out, "QUALIFIED_PROCEDURE_ARGUMENT_INVALID", i, "At most six arguments per step.");
        for (k = 0; k < e->nparams && k < 8; k++) supplied[k] = 0;
        for (j = 0; j < s->nargs; j++) {
            const pc_bic_param *p = pc_bic_param_named(e, s->arg_name[j]);
            char ref[PC_BIC_NAME];
            int kind, m, input_index = -1;
            if (p == NULL) {
                snprintf(detail, sizeof detail, "%.48s takes no argument named %.32s.", e->id, s->arg_name[j]);
                return pc_bic_fail(out, "QUALIFIED_PROCEDURE_ARGUMENT_INVALID", i, detail);
            }
            if (p->type == PC_BIC_P_RUNNER_MOUNT_POINT)
                return pc_bic_fail(out, "QUALIFIED_PROCEDURE_ARGUMENT_INVALID", i, "MOUNT_POINT is owned by Pantheon (a runner-created empty folder); do not supply it.");
            m = (int)(p - e->params);
            if (supplied[m]) {
                snprintf(detail, sizeof detail, "argument %.32s is given more than once.", p->name);
                return pc_bic_fail(out, "QUALIFIED_PROCEDURE_ARGUMENT_INVALID", i, detail);
            }
            supplied[m] = 1;
            kind = pc_bic_reference(s->arg_value[j], ref);
            if (kind == 2) {
                snprintf(detail, sizeof detail, "argument %.32s: a runtime input is referenced as the whole value ${NAME}; '$' is not allowed otherwise.", p->name);
                return pc_bic_fail(out, "QUALIFIED_PROCEDURE_VALUE_INVALID", i, detail);
            }
            if (kind == 1) {
                for (k = 0; k < ninputs; k++) if (input_names[k] != NULL && strcmp(input_names[k], ref) == 0) { input_index = k; break; }
                if (input_index < 0) {
                    snprintf(detail, sizeof detail, "argument %.32s references ${%.32s}, which is not a declared runtime input.", p->name, ref);
                    return pc_bic_fail(out, "QUALIFIED_PROCEDURE_INPUT_UNDECLARED", i, detail);
                }
                if (out->input_type[input_index] != PC_BIC_P_NONE && out->input_type[input_index] != p->type) {
                    snprintf(detail, sizeof detail, "runtime input %.32s is used as both %s and %s; use one input per kind of value.", ref,
                             pc_bic_param_type_name(out->input_type[input_index]), pc_bic_param_type_name(p->type));
                    return pc_bic_fail(out, "QUALIFIED_PROCEDURE_INPUT_TYPE_CONFLICT", i, detail);
                }
                out->input_type[input_index] = p->type;
                used[input_index] = 1;
            } else if (!pc_bic_value_valid(p->type, s->arg_value[j])) {
                snprintf(detail, sizeof detail, "argument %.32s is not a valid %s value.", p->name, pc_bic_param_type_name(p->type));
                return pc_bic_fail(out, "QUALIFIED_PROCEDURE_VALUE_INVALID", i, detail);
            }
        }
        for (k = 0; k < e->nparams && k < 8; k++)
            if (!supplied[k] && e->params[k].type != PC_BIC_P_RUNNER_MOUNT_POINT) {
                snprintf(detail, sizeof detail, "%.48s requires argument %.32s (%s).", e->id, e->params[k].name, pc_bic_param_type_name(e->params[k].type));
                return pc_bic_fail(out, "QUALIFIED_PROCEDURE_ARGUMENT_INVALID", i, detail);
            }
        if (s->condition != PC_BIC_RUN_ALWAYS) {
            int found = 0;
            for (j = 0; j < i; j++) if (strcmp(steps[j].step_id, s->condition_step) == 0) { found = 1; break; }
            if (!found)
                return pc_bic_fail(out, "QUALIFIED_PROCEDURE_CONDITION_INVALID", i, "run_if may name only an EARLIER step of the same procedure, as \"<STEP>:EXIT_ZERO\" or \"<STEP>:EXIT_NONZERO\".");
        } else if (s->condition_step[0] != '\0') {
            return pc_bic_fail(out, "QUALIFIED_PROCEDURE_CONDITION_INVALID", i, "run_if is \"\" (always) or \"<STEP>:EXIT_ZERO\" / \"<STEP>:EXIT_NONZERO\".");
        }
        if (!pc_bic_purpose_valid(s->purpose))
            return pc_bic_fail(out, "QUALIFIED_PROCEDURE_PURPOSE_INVALID", i, "purpose is one line of 1 to 120 printable ASCII characters (no backslash) saying why the step is needed.");
    }
    if (out->interactive_steps > PC_BIC_MAX_INTERACTIVE)
        return pc_bic_fail(out, "QUALIFIED_PROCEDURE_TOO_MANY_INTERACTIVE", -1, "At most two steps per procedure may ask the operator for a password.");
    /* A3 R3 (bookkeeping): a declared input no step uses is not refused; it keeps input_type PC_BIC_P_NONE, and the caller drops
     * it from the packet so the operator is never prompted for it. */
    (void)used;
    return 1;
}

/* ================================================================== */
/* rendering                                                           */
/* ================================================================== */

static const char *pc_bic_supplied_value(const pc_bic_step *s, const char *name)
{
    int j;
    for (j = 0; j < s->nargs; j++) if (strcmp(s->arg_name[j], name) == 0) return s->arg_value[j];
    return NULL;
}

static int pc_bic_add_segment(pc_bic_token *t, pc_bic_segment_kind kind, const char *text, size_t len)
{
    if (len == 0 && kind == PC_BIC_SEG_LITERAL) return 1;
    if (t->nsegments >= PC_BIC_MAX_SEGMENTS || len >= PC_BIC_VALUE) return 0;
    if (kind == PC_BIC_SEG_LITERAL && t->nsegments > 0 && t->segments[t->nsegments - 1].kind == PC_BIC_SEG_LITERAL) {
        size_t have = strlen(t->segments[t->nsegments - 1].text);
        if (have + len >= PC_BIC_VALUE) return 0;
        memcpy(t->segments[t->nsegments - 1].text + have, text, len);
        t->segments[t->nsegments - 1].text[have + len] = '\0';
        return 1;
    }
    t->segments[t->nsegments].kind = kind;
    memcpy(t->segments[t->nsegments].text, text, len);
    t->segments[t->nsegments].text[len] = '\0';
    t->nsegments++;
    return 1;
}

static int pc_bic_render_template(const pc_bic_step *s, const pc_bic_entry *e, const char *tmpl, pc_bic_token *t)
{
    const char *p = tmpl;
    memset(t, 0, sizeof *t);
    while (*p) {
        const char *open = strchr(p, '{');
        const char *close;
        char name[PC_BIC_NAME];
        const pc_bic_param *param;
        const char *value;
        char ref[PC_BIC_NAME];
        size_t nlen;
        if (open == NULL) return pc_bic_add_segment(t, PC_BIC_SEG_LITERAL, p, strlen(p));
        if (!pc_bic_add_segment(t, PC_BIC_SEG_LITERAL, p, (size_t)(open - p))) return 0;
        close = strchr(open, '}');
        if (close == NULL) return 0;
        nlen = (size_t)(close - open - 1);
        if (nlen == 0 || nlen >= PC_BIC_NAME) return 0;
        memcpy(name, open + 1, nlen); name[nlen] = '\0';
        param = pc_bic_param_named(e, name);
        if (param == NULL) return 0;
        if (param->type == PC_BIC_P_RUNNER_MOUNT_POINT) {
            if (!pc_bic_add_segment(t, PC_BIC_SEG_MOUNT_POINT, "", 0)) return 0;
        } else {
            value = pc_bic_supplied_value(s, name);
            if (value == NULL) return 0;
            if (pc_bic_reference(value, ref) == 1) { if (!pc_bic_add_segment(t, PC_BIC_SEG_INPUT, ref, strlen(ref))) return 0; }
            else if (!pc_bic_add_segment(t, PC_BIC_SEG_LITERAL, value, strlen(value))) return 0;
        }
        p = close + 1;
    }
    return 1;
}

int pc_bic_render(const pc_bic_step *step, pc_bic_rendered *out)
{
    const pc_bic_entry *e;
    int i;
    memset(out, 0, sizeof *out);
    if (step == NULL) return 0;
    e = pc_bic_find(step->invocation);
    if (e == NULL) return 0;
    out->entry = e;
    for (i = 0; e->argv[i] != NULL; i++) {
        if (i >= PC_BIC_MAX_TOKENS) return 0;
        if (!pc_bic_render_template(step, e, e->argv[i], &out->tokens[i])) return 0;
    }
    out->ntokens = i;
    return pc_bic_render_template(step, e, e->operator_text, &out->display);
}

/* ================================================================== */
/* canonical text (catalogue fingerprint input)                        */
/* ================================================================== */

typedef struct { char *buf; size_t cap, len; } pc_bic_sink;

static void pc_bic_put(pc_bic_sink *k, const char *s)
{
    size_t n = strlen(s);
    if (k->buf != NULL && k->cap > 0 && k->len < k->cap - 1) {
        size_t room = k->cap - 1 - k->len, take = n < room ? n : room;
        memcpy(k->buf + k->len, s, take);
        k->buf[k->len + take] = '\0';
    }
    k->len += n;
}

size_t pc_bic_canonical_text(char *buf, size_t cap)
{
    pc_bic_sink k;
    char num[32];
    int i, j;
    k.buf = buf; k.cap = cap; k.len = 0;
    if (buf != NULL && cap > 0) buf[0] = '\0';
    pc_bic_put(&k, "PANTHEON_QUALIFIED_INVOCATION_CATALOGUE_V1\n");
    for (i = 0; i < pc_bic_catalogue_count; i++) {
        const pc_bic_entry *e = &pc_bic_catalogue[i];
        pc_bic_put(&k, "ENTRY\t"); pc_bic_put(&k, e->id);
        pc_bic_put(&k, "\tTOOL\t"); pc_bic_put(&k, e->tool);
        pc_bic_put(&k, e->setuid_root ? "\tSETUID_ROOT\t1" : "\tSETUID_ROOT\t0");
        pc_bic_put(&k, "\tMODE\t"); pc_bic_put(&k, pc_bic_mode_name(e->mode));
        pc_bic_put(&k, "\tCLEANUP\t"); pc_bic_put(&k, pc_bic_cleanup_name(e->cleanup));
        snprintf(num, sizeof num, "\tTIMEOUT\t%u", e->timeout_seconds); pc_bic_put(&k, num);
        pc_bic_put(&k, "\tTEXT\t"); pc_bic_put(&k, e->operator_text);
        pc_bic_put(&k, "\n");
        for (j = 0; e->argv[j] != NULL; j++) { pc_bic_put(&k, "ARGV\t"); pc_bic_put(&k, e->argv[j]); pc_bic_put(&k, "\n"); }
        for (j = 0; j < e->nparams; j++) {
            pc_bic_put(&k, "PARAM\t"); pc_bic_put(&k, e->params[j].name); pc_bic_put(&k, "\t");
            pc_bic_put(&k, pc_bic_param_type_name(e->params[j].type)); pc_bic_put(&k, "\n");
        }
        for (j = 0; j < e->nusage; j++) { snprintf(num, sizeof num, "USAGE_EXIT\t%d\n", e->usage_exit_codes[j]); pc_bic_put(&k, num); }
        for (j = 0; e->environment[j] != NULL; j++) { pc_bic_put(&k, "ENV\t"); pc_bic_put(&k, e->environment[j]); pc_bic_put(&k, "\n"); }
        pc_bic_put(&k, "NETWORK\t"); pc_bic_put(&k, e->network_param ? e->network_param : "-"); pc_bic_put(&k, "\t");
        pc_bic_put(&k, e->network_effect); pc_bic_put(&k, "\n");
        for (j = 0; j < e->nproperties; j++) {
            pc_bic_put(&k, "PROPERTY\t"); pc_bic_put(&k, e->properties[j].property); pc_bic_put(&k, "\t");
            pc_bic_put(&k, pc_bic_assurance_name(e->properties[j].level)); pc_bic_put(&k, "\t");
            pc_bic_put(&k, e->properties[j].statement); pc_bic_put(&k, "\t"); pc_bic_put(&k, e->properties[j].evidence); pc_bic_put(&k, "\n");
        }
    }
    for (i = 0; i < pc_bic_qualification_count; i++) {
        const pc_bic_qualification *q = &pc_bic_qualification_table[i];
        if (q->entry_id == NULL) continue;
        pc_bic_put(&k, "QUALIFIED\t"); pc_bic_put(&k, q->entry_id); pc_bic_put(&k, "\t"); pc_bic_put(&k, q->os_family);
        pc_bic_put(&k, "\t"); pc_bic_put(&k, q->architecture); pc_bic_put(&k, "\t"); pc_bic_put(&k, q->sha256);
        pc_bic_put(&k, "\t"); pc_bic_put(&k, q->evidence ? q->evidence : ""); pc_bic_put(&k, "\n");
    }
    return k.len;
}
