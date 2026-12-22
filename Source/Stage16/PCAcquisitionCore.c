/*
 * PCAcquisitionCore.c — . See PCAcquisitionCore.h. Portable C (c99 -pedantic and gnu89 clean).
 */
#include "PCAcquisitionCore.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <limits.h>

/* G5C16 RD-4 (amend-contract §2.6): the presentation descriptions are the G5C15 model-facing prose transcribed verbatim; some
 * exceed ISO C99's minimum translation limit for a string literal (4095), which every supported compiler exceeds.  The strict
 * host build (c99 -pedantic) would report that limit only, so it is silenced here (GCC >= 4.2 / clang; GCC 4.0 does not warn). */
#if defined(__GNUC__) && (__GNUC__ > 4 || (__GNUC__ == 4 && __GNUC_MINOR__ >= 2))
#pragma GCC diagnostic ignored "-Woverlength-strings"
#endif

/* ================================================================== */
/* the declarative transaction                                         */
/* ================================================================== */

/* amendments reset steps FROM the first step they invalidate. */
#define PC_ACQ_ALL PC_ACQ_FROM(PC_ACQ_STEP_DERIVE_NEED)
#define PC_ACQ_DEC_A PC_ACQ_FROM(PC_ACQ_STEP_PREFLIGHT)
#define PC_ACQ_LOCAL_REV PC_ACQ_BETWEEN(PC_ACQ_STEP_LOCAL_ASSESS, PC_ACQ_STEP_ACQUISITION_DECISION)
#define PC_ACQ_PKT_NOTES PC_ACQ_BETWEEN(PC_ACQ_STEP_PACKET_COMPILE, PC_ACQ_STEP_PACKET_DECISION)
#define PC_ACQ_PKT_REV PC_ACQ_BETWEEN(PC_ACQ_STEP_PACKET_DECISION, PC_ACQ_STEP_FINALISE)

static const char *const pc_acq_review_dispositions[] = { "ACCEPT", "REVISE", "REQUEST", NULL };   /* Management Charter Q1: REQUEST = show me the draft first */

static const char *const pc_pharos_selector_kinds[] = { "SYMBOL", "LINKED_VA", "SECTION_OFFSET", NULL };
const pc_tx_field_spec pc_pharos_fields[] = {
    {"kext_absolute_path", PC_TX_T_STRING, 1, PC_TX_FIELD_IDENTITY, NULL, 0U},
    {"source_evidence_id", PC_TX_T_STRING, 1, PC_TX_FIELD_IDENTITY, NULL, 0U},
    {"slice_index", PC_TX_T_NUMBER, 1, PC_TX_FIELD_IDENTITY, NULL, 0U},
    {"functions", PC_TX_T_ARRAY, 1, PC_TX_FIELD_IDENTITY, NULL, 0U},
    {"functions[].kind", PC_TX_T_STRING, 1, PC_TX_FIELD_IDENTITY, pc_pharos_selector_kinds, 0U},
    {"functions[].symbol", PC_TX_T_STRING, 1, PC_TX_FIELD_IDENTITY, NULL, 0U},
    {"functions[].linked_va", PC_TX_T_STRING, 1, PC_TX_FIELD_IDENTITY, NULL, 0U},
    {"functions[].segment", PC_TX_T_STRING, 1, PC_TX_FIELD_IDENTITY, NULL, 0U},
    {"functions[].section", PC_TX_T_STRING, 1, PC_TX_FIELD_IDENTITY, NULL, 0U},
    {"functions[].section_offset", PC_TX_T_STRING, 1, PC_TX_FIELD_IDENTITY, NULL, 0U}
};
const int pc_pharos_field_count = (int)(sizeof(pc_pharos_fields) / sizeof(pc_pharos_fields[0]));
const pc_tx_field_presentation pc_pharos_presentation[] = {
    {"", "Request offline experimental decompilation of exact selected functions in one retained Mach-O KEXT slice or standalone PowerPC or CFM-68K PEF file. Pantheon issues a Pharos acquisition and waits for its bound return.", 0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"kext_absolute_path", "Absolute path to the retained KEXT bundle or imported standalone PEF file bound to the source evidence.", 0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"source_evidence_id", "Current evidence identifier for the retained KEXT, its exact executable, or the standalone PEF imported with binary_lab_import.", 0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"slice_index", "Physical universal-file table index. A thin executable or PEF has index 0. -1 selects the unique supported slice, or the unique PPC32 slice when several supported slices are present; specify an index to select another architecture.", 1, -1LL, 4294967295LL, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"functions", "Nonempty ordered array of exact selectors from this executable and slice. Every selector includes every field; unused strings are empty.", 0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"functions[].kind", "SYMBOL, LINKED_VA or SECTION_OFFSET. For PEF use SECTION_OFFSET in a stored code section.", 0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"functions[].symbol", "Exact original defined symbol for SYMBOL; otherwise empty.", 0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"functions[].linked_va", "Preferred linked address in unsigned decimal or hexadecimal for LINKED_VA; otherwise empty.", 0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"functions[].segment", "Exact Mach-O segment name for SECTION_OFFSET, or PEF for a PEF file. Otherwise empty.", 0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"functions[].section", "Exact Mach-O section name, or the decimal one-based PEF section number from binary_lab_inspect_debug_material. Otherwise empty.", 0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"functions[].section_offset", "Unsigned section-relative byte offset in decimal or hexadecimal for SECTION_OFFSET; otherwise empty.", 0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L}
};
const int pc_pharos_presentation_count = (int)(sizeof(pc_pharos_presentation) / sizeof(pc_pharos_presentation[0]));
int pc_acq_is_family_capability(const char *capability) {
    return capability != NULL && (strcmp(capability, PC_ACQ_CAPABILITY) == 0 || strcmp(capability, PC_PHAROS_CAPABILITY) == 0);
}

/* G5C16 RD-4 (amend-contract §2.2-§2.6): pc_acq_fields is the ONE structural owner of binary_lab_request_external_evidence's
 * model-facing schema and pc_acq_presentation (same paths; "" = the tool description) its prose, item types, open-object flags
 * and sentinels; +[PCCapabilityRegistry journaledCanonicalRecordNamed:error:] generates the JSON from both.  Transcribed once
 * from the G5C15 hand-written Session schema (descriptions verbatim, ASCII; impl/tmp/REGISTRY/transcribe.py).  Strict rollout
 * (§2.4): the children of the required object `target` and the top-level DECISION scalars/arrays (identity_choice,
 * inspection_choices, local_assessments, packet_notes) and evidence_need_id are required with
 * the sentinel of their type ("" / [] = not answered in this call, the same as absent in C03 §5.5); the optional DECISION
 * objects `acquisition` and `packet_review` and everything below them stay optional.  Nested rows inherit their parent's
 * class and invalidated steps (target.* are IDENTITY like `target`, whose canonical value already contains them).
 * evidence_items elements and acquisition.channel_review are open shapes WITH typed child rows (G5C15 additionalProperties true;
 * G5C16 PD-13, owner decision "Option A": open_object on a row that has child rows => additionalProperties:true).  evidence_items[]
 * keeps exactly the five G5C15 required keys (no sentinel: they were required already); its other keys, and everything below the
 * optional `acquisition`, keep G5C15 optionality. */
static const char *const pc_acq_enum_evidence_items_classification[] = { "REQUIRED_NOW", "HIGH_PROBABILITY_NEXT", "CHEAP_OPPORTUNISTIC", "CONTINGENT", "LOCALLY_RESOLVABLE", "ALREADY_HELD", NULL };
static const char *const pc_acq_enum_acquisition_channel_review_public_web_material_kind[] = { "NONE", "TARGET_FILESYSTEM_PATH", "KEXT", "CACHE", "DUMP", "LOG", "DEVICE_PROFILE", "", NULL };   /* RC584 WO-01: "" = none, as in the standalone review table (pcblm_enum_public_web_material_kind) */
static const char *const pc_acq_enum_evidence_items_collection_phase[] = { "PRE", "POST", NULL };   /* RC579.12 D6 */
/* RC580: the qualified invocation catalogue ids (PCBinaryLabInvocationCatalogue.c owns the contracts; the C test proves this list is
 * exactly the catalogue's, in order). */
const char *const pc_acq_enum_procedure_invocation[] = { "DNS_CONFIGURATION", "ICMP_ECHO", "MOUNT_TABLE", "NAME_LOOKUP",
    "NETBIOS_NAME_LOOKUP", "NETWORK_INTERFACES", "NETWORK_ROUTES", "SMB_MOUNT_ATTEMPT", "SMB_SHARE_LIST", "SYSTEM_LOG_RECENT",
    "TCP_PORT_REACHABILITY", NULL };
const pc_tx_field_spec pc_acq_fields[] = {
    /* need-definition: asked in the first call (§5.5). IDENTITY = the exact (gap, target, statement). */
    {"gap_id", PC_TX_T_STRING, 1, PC_TX_FIELD_IDENTITY, NULL, 0U},   /* Management Charter: an optional citation, "" = none (sentinel) */
    {"target", PC_TX_T_OBJECT, 1, PC_TX_FIELD_IDENTITY, NULL, 0U},
    {"target.os_family", PC_TX_T_STRING, 1, PC_TX_FIELD_IDENTITY, NULL, 0U},
    {"target.architecture", PC_TX_T_STRING, 1, PC_TX_FIELD_IDENTITY, NULL, 0U},
    {"target.product_version", PC_TX_T_STRING, 1, PC_TX_FIELD_IDENTITY, NULL, 0U},
    {"target.build_version", PC_TX_T_STRING, 1, PC_TX_FIELD_IDENTITY, NULL, 0U},
    {"target.hardware_model", PC_TX_T_STRING, 1, PC_TX_FIELD_IDENTITY, NULL, 0U},
    {"target.toolchain_profile", PC_TX_T_STRING, 1, PC_TX_FIELD_IDENTITY, NULL, 0U},
    {"missing_fact", PC_TX_T_STRING, 1, PC_TX_FIELD_IDENTITY, NULL, 0U},
    /* Management Charter (DESIGN-01 2): the rest of the model's stated need.  Optional at the schema level because the same statements
     * may already be in acquisition.why_local_insufficient / acquisition.discriminating_outcomes; required in content (A1). */
    {"rationale", PC_TX_T_STRING, 0, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    {"expected_learning", PC_TX_T_STRING, 0, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    {"evidence_items", PC_TX_T_ARRAY, 1, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    {"evidence_items[].fact", PC_TX_T_STRING, 1, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    {"evidence_items[].classification", PC_TX_T_STRING, 1, PC_TX_FIELD_AMENDABLE, pc_acq_enum_evidence_items_classification, PC_ACQ_ALL},
    {"evidence_items[].why_foreseeable", PC_TX_T_STRING, 1, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    {"evidence_items[].workspace_relative_path", PC_TX_T_STRING, 1, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    {"evidence_items[].acquisition_action", PC_TX_T_STRING, 1, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    {"evidence_items[].evidence_type", PC_TX_T_STRING, 0, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    {"evidence_items[].evidence_gap_ids", PC_TX_T_ARRAY, 0, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    {"evidence_items[].acceptable_alternatives", PC_TX_T_ARRAY, 0, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    {"evidence_items[].target_path", PC_TX_T_STRING, 0, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    /* I2: conditional execution is optional and makes no new precondition for existing acquisitions. */
    {"evidence_items[].collect_if", PC_TX_T_STRING, 0, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    {"evidence_items[].observation_paths", PC_TX_T_ARRAY, 0, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    {"evidence_items[].target_path_role", PC_TX_T_STRING, 0, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    {"evidence_items[].network_peer_address", PC_TX_T_STRING, 0, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    {"evidence_items[].launch_arguments", PC_TX_T_ARRAY, 0, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    {"evidence_items[].automated_trigger", PC_TX_T_BOOL, 0, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    {"evidence_items[].operator_steps", PC_TX_T_ARRAY, 0, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    {"evidence_items[].operation_process_markers", PC_TX_T_ARRAY, 0, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    {"evidence_items[].collection_phase", PC_TX_T_STRING, 0, PC_TX_FIELD_AMENDABLE, pc_acq_enum_evidence_items_collection_phase, PC_ACQ_ALL},   /* RC579.12 D6 */
    {"evidence_items[].runtime_inputs", PC_TX_T_ARRAY, 0, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},   /* RC579.12 D7 */
    {"evidence_items[].runtime_inputs[].name", PC_TX_T_STRING, 1, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    {"evidence_items[].runtime_inputs[].prompt", PC_TX_T_STRING, 1, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    {"evidence_items[].procedure_steps", PC_TX_T_ARRAY, 0, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},   /* RC580 QUALIFIED_PROCEDURE */
    {"evidence_items[].procedure_steps[].step_id", PC_TX_T_STRING, 1, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    {"evidence_items[].procedure_steps[].invocation", PC_TX_T_STRING, 1, PC_TX_FIELD_AMENDABLE, pc_acq_enum_procedure_invocation, PC_ACQ_ALL},
    {"evidence_items[].procedure_steps[].arguments", PC_TX_T_ARRAY, 1, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    {"evidence_items[].procedure_steps[].run_if", PC_TX_T_STRING, 1, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    {"evidence_items[].procedure_steps[].purpose", PC_TX_T_STRING, 1, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    {"evidence_items[].requirement_level", PC_TX_T_STRING, 0, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    {"evidence_items[].satisfaction_elements", PC_TX_T_ARRAY, 0, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    {"evidence_items[].equivalence_override", PC_TX_T_OBJECT, 0, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    {"evidence_items[].equivalence_override.reason", PC_TX_T_STRING, 0, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    {"evidence_items[].equivalence_override.prior_result_manifest_id", PC_TX_T_STRING, 0, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    {"evidence_items[].equivalence_override.temporal_hypothesis", PC_TX_T_STRING, 0, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    {"evidence_items[].equivalence_override.comparison_criterion", PC_TX_T_STRING, 0, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    {"evidence_items[].equivalence_override.missing_binding_field", PC_TX_T_STRING, 0, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    {"evidence_items[].equivalence_override.prior_specimen_result_manifest_id", PC_TX_T_STRING, 0, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    {"evidence_items[].equivalence_override.prior_specimen_contract_id", PC_TX_T_STRING, 0, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    {"evidence_items[].equivalence_override.current_specimen_result_manifest_id", PC_TX_T_STRING, 0, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    {"evidence_items[].equivalence_override.current_specimen_contract_id", PC_TX_T_STRING, 0, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    {"evidence_items[].equivalence_override.state_change_result_manifest_id", PC_TX_T_STRING, 0, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    {"evidence_items[].carry_forward_contract_id", PC_TX_T_STRING, 0, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_ALL},
    /* optional scientific handle: identity, never continuity bookkeeping (§5.4) */
    {"evidence_need_id", PC_TX_T_STRING, 1, PC_TX_FIELD_AMENDABLE, NULL, 0U},
    /* the acquisition decision: optional early, otherwise asked once after LOCAL_INSUFFICIENT / NO_CANDIDATES (§5.5) */
    {"acquisition", PC_TX_T_OBJECT, 0, PC_TX_FIELD_DECISION, NULL, PC_ACQ_DEC_A},
    {"acquisition.channel_review", PC_TX_T_OBJECT, 0, PC_TX_FIELD_DECISION, NULL, PC_ACQ_DEC_A},
    {"acquisition.channel_review.local_analysis_disposition", PC_TX_T_STRING, 0, PC_TX_FIELD_DECISION, NULL, PC_ACQ_DEC_A},
    {"acquisition.channel_review.product_capability_disposition", PC_TX_T_STRING, 0, PC_TX_FIELD_DECISION, NULL, PC_ACQ_DEC_A},
    {"acquisition.channel_review.human_acquisition_disposition", PC_TX_T_STRING, 0, PC_TX_FIELD_DECISION, NULL, PC_ACQ_DEC_A},
    {"acquisition.channel_review.public_web_disposition", PC_TX_T_STRING, 0, PC_TX_FIELD_DECISION, NULL, PC_ACQ_DEC_A},
    {"acquisition.channel_review.public_web_material_kind", PC_TX_T_STRING, 0, PC_TX_FIELD_DECISION, pc_acq_enum_acquisition_channel_review_public_web_material_kind, PC_ACQ_DEC_A},
    {"acquisition.channel_review.external_evidence_disposition", PC_TX_T_STRING, 0, PC_TX_FIELD_DECISION, NULL, PC_ACQ_DEC_A},
    {"acquisition.channel_review.human_discriminating_observation", PC_TX_T_STRING, 0, PC_TX_FIELD_DECISION, NULL, PC_ACQ_DEC_A},
    {"acquisition.channel_review.human_discriminating_outcomes", PC_TX_T_ARRAY, 0, PC_TX_FIELD_DECISION, NULL, PC_ACQ_DEC_A},
    {"acquisition.channel_review.human_acquisition_rationale", PC_TX_T_STRING, 0, PC_TX_FIELD_DECISION, NULL, PC_ACQ_DEC_A},
    {"acquisition.channel_review.public_web_rationale", PC_TX_T_STRING, 0, PC_TX_FIELD_DECISION, NULL, PC_ACQ_DEC_A},
    {"acquisition.channel_review.external_evidence_rationale", PC_TX_T_STRING, 0, PC_TX_FIELD_DECISION, NULL, PC_ACQ_DEC_A},
    {"acquisition.channel_review.evidence_refs", PC_TX_T_ARRAY, 0, PC_TX_FIELD_DECISION, NULL, PC_ACQ_DEC_A},
    {"acquisition.channel_review.rationale", PC_TX_T_STRING, 0, PC_TX_FIELD_DECISION, NULL, PC_ACQ_DEC_A},
    {"acquisition.discriminating_outcomes", PC_TX_T_ARRAY, 0, PC_TX_FIELD_DECISION, NULL, PC_ACQ_DEC_A},
    {"acquisition.cost_class", PC_TX_T_STRING, 0, PC_TX_FIELD_DECISION, NULL, PC_ACQ_DEC_A},
    {"acquisition.batching_rationale", PC_TX_T_STRING, 0, PC_TX_FIELD_DECISION, NULL, PC_ACQ_DEC_A},
    {"acquisition.existence_basis", PC_TX_T_STRING, 0, PC_TX_FIELD_DECISION, NULL, PC_ACQ_DEC_A},
    {"acquisition.evidence_origin_class", PC_TX_T_STRING, 0, PC_TX_FIELD_DECISION, NULL, PC_ACQ_DEC_A},
    {"acquisition.derivation_status", PC_TX_T_STRING, 0, PC_TX_FIELD_DECISION, NULL, PC_ACQ_DEC_A},
    {"acquisition.external_acquisition_action", PC_TX_T_STRING, 0, PC_TX_FIELD_DECISION, NULL, PC_ACQ_DEC_A},
    {"acquisition.forward_dependency_analysis", PC_TX_T_STRING, 0, PC_TX_FIELD_DECISION, NULL, PC_ACQ_DEC_A},
    {"acquisition.solution_oracle_risk", PC_TX_T_STRING, 0, PC_TX_FIELD_DECISION, NULL, PC_ACQ_DEC_A},
    {"acquisition.supersedes_request_id", PC_TX_T_STRING, 0, PC_TX_FIELD_DECISION, NULL, PC_ACQ_DEC_A},
    {"acquisition.supersession_reason", PC_TX_T_STRING, 0, PC_TX_FIELD_DECISION, NULL, PC_ACQ_DEC_A},
    /* host-derived where possible; the model's own addition (a method that left no tool record) is used (§5.5) */
    {"acquisition.local_methods_attempted", PC_TX_T_ARRAY, 0, PC_TX_FIELD_DECISION, NULL, PC_ACQ_DEC_A},
    {"acquisition.why_local_insufficient", PC_TX_T_STRING, 0, PC_TX_FIELD_DECISION, NULL, PC_ACQ_DEC_A},
    /* batched model decisions, each asked only when it becomes real */
    {"identity_choice", PC_TX_T_STRING, 1, PC_TX_FIELD_DECISION, NULL, 0U},
    {"inspection_choices", PC_TX_T_ARRAY, 1, PC_TX_FIELD_DECISION, NULL, 0U},
    {"inspection_choices[].path", PC_TX_T_STRING, 1, PC_TX_FIELD_DECISION, NULL, 0U},
    {"inspection_choices[].inspector", PC_TX_T_STRING, 1, PC_TX_FIELD_DECISION, NULL, 0U},
    {"inspection_choices[].arguments", PC_TX_T_OBJECT, 0, PC_TX_FIELD_DECISION, NULL, 0U},
    {"local_assessments", PC_TX_T_ARRAY, 1, PC_TX_FIELD_DECISION, NULL, PC_ACQ_LOCAL_REV},
    {"local_assessments[].path", PC_TX_T_STRING, 1, PC_TX_FIELD_DECISION, NULL, PC_ACQ_LOCAL_REV},
    {"local_assessments[].disposition", PC_TX_T_STRING, 1, PC_TX_FIELD_DECISION, NULL, PC_ACQ_LOCAL_REV},
    {"local_assessments[].rationale", PC_TX_T_STRING, 1, PC_TX_FIELD_DECISION, NULL, PC_ACQ_LOCAL_REV},
    {"packet_review", PC_TX_T_OBJECT, 0, PC_TX_FIELD_DECISION, NULL, PC_ACQ_PKT_REV},
    {"packet_review.disposition", PC_TX_T_STRING, 0, PC_TX_FIELD_DECISION, pc_acq_review_dispositions, PC_ACQ_PKT_REV},
    {"packet_review.contract_reviews", PC_TX_T_ARRAY, 0, PC_TX_FIELD_DECISION, NULL, PC_ACQ_PKT_REV},
    {"packet_review.contract_reviews[].contract_id", PC_TX_T_STRING, 1, PC_TX_FIELD_DECISION, NULL, PC_ACQ_PKT_REV},
    {"packet_review.contract_reviews[].satisfaction_element_reviews", PC_TX_T_ARRAY, 0, PC_TX_FIELD_DECISION, NULL, PC_ACQ_PKT_REV},
    {"packet_review.contract_reviews[].satisfaction_element_reviews[].satisfaction_element_id", PC_TX_T_STRING, 1, PC_TX_FIELD_DECISION, NULL, PC_ACQ_PKT_REV},
    {"packet_review.contract_reviews[].satisfaction_element_reviews[].operation_ids", PC_TX_T_ARRAY, 0, PC_TX_FIELD_DECISION, NULL, PC_ACQ_PKT_REV},
    {"packet_review.contract_reviews[].satisfaction_element_reviews[].packet_guarantee_refs", PC_TX_T_ARRAY, 0, PC_TX_FIELD_DECISION, NULL, PC_ACQ_PKT_REV},
    {"packet_review.contract_reviews[].satisfaction_element_reviews[].verdict", PC_TX_T_STRING, 1, PC_TX_FIELD_DECISION, NULL, PC_ACQ_PKT_REV},
    {"packet_review.contract_reviews[].satisfaction_element_reviews[].finding", PC_TX_T_STRING, 0, PC_TX_FIELD_DECISION, NULL, PC_ACQ_PKT_REV},
    {"packet_review.contract_reviews[].satisfaction_element_reviews[].required_repair", PC_TX_T_STRING, 0, PC_TX_FIELD_DECISION, NULL, PC_ACQ_PKT_REV},
    {"packet_review.rationale", PC_TX_T_STRING, 0, PC_TX_FIELD_DECISION, NULL, PC_ACQ_PKT_REV},
    {"packet_notes", PC_TX_T_STRING, 1, PC_TX_FIELD_AMENDABLE, NULL, PC_ACQ_PKT_NOTES}
};
const int pc_acq_field_count = (int)(sizeof(pc_acq_fields) / sizeof(pc_acq_fields[0]));
const pc_tx_field_presentation pc_acq_presentation[] = {
    {"",
     "Ask the user to collect evidence from the target machine (or another machine Pantheon cannot reach). Use it when you judge that a fact you need can only be observed there. Before requesting, consider the immediate need, likely follow-on observations under plausible outcomes, previously identified unresolved external evidence gaps, and inexpensive useful context from the same visit. Bundle useful items where appropriate; this is advice, not a gate, and a scientifically justified single item remains valid. State the need: the missing fact, why the target is needed (rationale) and what each plausible result would mean (expected_learning), with the target and the evidence sought. The legacy alternative is acquisition.discriminating_outcomes, not a top-level discriminating_outcomes. Citing a GAP is optional (gap_id \"\" for none). Nothing has to come first: no channel review, breadth record, local search or reconciliation. Pantheon plans the acquisition, builds and exports the packet on this call (unless you ask to review it with packet_review.disposition REQUEST), and validates the results the user returns. Advisories in the result are information, never conditions; a refusal names exactly what is wrong with the request itself. To answer something Pantheon has asked for, or to correct a refusal, call this tool again: when a reply includes decision_answer_template, copy it unchanged, never reword gap_id, target or missing_fact, and add or change only what the reply asks; otherwise correct the deficiencies in the refused call. When using a template, omit optional fields not in it; in particular omit rationale and expected_learning to retain their committed values. Only fields with a declared sentinel may use that sentinel; do not send an empty string for rationale or expected_learning. Committed values are never replaced: a different value for one is refused as an amendment of a committed record. A separate request leaves outstanding requests intact. To replace an outstanding request, name its REQ-* in acquisition.supersedes_request_id; the named request need not be the currently selected one.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"gap_id",
     "Optional citation: the GAP-* handle of a gap this request addresses, exactly as Pantheon exposes it, or \"\" for none. It records what the evidence is for; it is not a condition of the request. An unissued or altered handle is refused.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_EMPTY_STRING, 0L},
    {"target",
     "The scientific target of the evidence: the system the fact must be observed on (for example Snow Leopard 10.6.8 on PowerPC). Pantheon itself runs on the Leopard 10.5.8 host, so what it reads or runs locally is host evidence, never a target-native observation.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"target.os_family",
     "Authoritative Mac OS X compatibility family such as 10.5, 10.6 or 10.7. Point updates such as 10.6.3 versus 10.6.8 are normally provenance only, not a pass/fail gate. \"\" = none.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_EMPTY_STRING, 0L},
    {"target.architecture",
     "Qualified target architecture such as powerpc or i386. Architecture qualification does not transfer primitive qualification across OS families. \"\" = none.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_EMPTY_STRING, 0L},
    {"target.product_version",
     "Optional exact observed/expected point release such as 10.6.8. Retained as provenance; it is not the normal compatibility gate unless an individual contract explicitly makes it material. \"\" = none.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_EMPTY_STRING, 0L},
    {"target.build_version",
     "Optional exact OS build such as 10K549. Retained as provenance and investigative evidence; not an automatic execution blocker unless explicitly material to a contract. \"\" = none.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_EMPTY_STRING, 0L},
    {"target.hardware_model",
     "Optional exact hardware model when material to qualification, for example PowerMac11,2. \"\" = none.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_EMPTY_STRING, 0L},
    {"target.toolchain_profile",
     "Optional retained toolchain profile. Pantheon defaults to software shipped with the original OS release; a newer/non-default component is exceptional and requires technical justification plus explicit user disclosure before installation/update. \"\" = none.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_EMPTY_STRING, 0L},
    {"missing_fact",
     "The exact observation/fact that is unavailable, not the filename you would like the user to manufacture. Attribution, comparison, synthesis, diagnosis and resolution from held evidence are Pantheon work, not external facts.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"rationale",
     "Why the target machine is needed: what only the target can show. One or two sentences. May be omitted when acquisition.why_local_insufficient already states it. On a continuation, omit this field to retain its committed value; an empty string is not a sentinel.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"expected_learning",
     "What each plausible result would mean for the investigation. It also becomes what would satisfy each mandatory item when you give no satisfaction_elements. May be omitted when acquisition.discriminating_outcomes already states it. On a continuation, omit this field to retain its committed value; an empty string is not a sentinel.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items",
     "Forward-planned evidence items. An item's fields state WHAT must be observed; Pantheon alone chooses HOW (commands and mechanism). For typed V2 target plans, actionable items additionally require evidence_type; evidence_gap_ids is an optional citation (bind the item to specific retained GAP-* if you wish, or omit it; the contract binds to the request). A synchronized live acquisition may either use exact operator_steps for an unavoidable human action OR exactly one DYLD_DIRECT_LAUNCH_TRACE item with automated_trigger=true; in the latter case Pantheon owns the trigger execution and live observer items must not duplicate it in operator_steps. A LIVE_OPERATION_FS_TRACE packet requires operation_process_markers; a proposal may retain them for later construction. A MANDATORY item without satisfaction_elements takes expected_learning as its criteria; committed criteria are immutable. Contracts specified in an earlier request of this investigation and never collected are information, not part of this plan: the result lists them (nonCarriedSpecificationCarryForwards), and you may specify the same evidence differently or not at all. To reuse one unchanged, add an item containing only carry_forward_contract_id (its exact CONTRACT handle); any other fields on such an item are ignored, and a carried contract cannot share its artifact path with a different contract in the same plan. [] = not restated in this call: use it when you answer a later decision (the packet review, an assessment) and the evidence items are already committed in this request; the committed items are kept. A first call needs at least one item. A DIFFERENT non-empty list after the request is committed is refused as an amendment of a committed record. Only the evidence items you explicitly select are collected. Include bundle metadata or a directory manifest as separate items if you want them.",
     0, 0L, 0L, PC_TX_T_ABSENT, 1, PC_TX_SENTINEL_EMPTY_ARRAY, 0L},
    {"evidence_items[].fact",
     "The exact scientific fact this evidence would establish.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].classification",
     "REQUIRED_NOW, HIGH_PROBABILITY_NEXT, and CHEAP_OPPORTUNISTIC are actionable classifications acquired on this visit. CONTINGENT, LOCALLY_RESOLVABLE, and ALREADY_HELD are recorded but not acquired. The classification records the model's stated request; it does not require planning evidence for each possible outcome.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].why_foreseeable",
     "Why this evidence need is foreseeable now from the retained hypotheses and gaps.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].workspace_relative_path",
     "The requested path and its generated landing path each have a limit of 1023 UTF-8 bytes. Required for an actionable item (otherwise an empty string): the safe workspace-relative path the acquired evidence would occupy, for example <material-root>/Endpoints/<target absolute path>. It is the plan item's identity, the path Pantheon searches for already-present local material, and the destination Pantheon maps the return onto. Send \"\" and Pantheon derives it deterministically from evidence_type, target_path and collection_phase (an EXACT_FILE_SET of /a/b lands at 99-Working/TargetNative/a/b) and reports the path it chose in the result (WORKSPACE_PATH_DERIVED); state one only when you want a specific location.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].acquisition_action",
     "Narrative of how the evidence would be acquired. It has no acquisition-mechanism authority; Pantheon chooses the mechanism. For the read-only types EXACT_FILE_SET, DIRECTORY_MANIFEST, MACHO_IDENTITY, SYSTEM_IDENTITY, KEXT_NOLOAD_DIAGNOSTIC and PROCESS_SNAPSHOT send \"\" and Pantheon supplies it; for an operation that launches, traces or captures, describe the operation.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].evidence_type",
     "For typed V2 external intervention items, the closed scientific evidence requirement: NETWORK_PACKET_CAPTURE, DYLD_DIRECT_LAUNCH_TRACE, HOST_MEDIATED_MODULE_TRACE, LIVE_OPERATION_FS_TRACE, EXACT_FILE_SET, DIRECTORY_MANIFEST (names, types, sizes, modes and link targets of the immediate entries of one exact directory; bounded; target_path is the directory), PROCESS_SNAPSHOT, KEXT_NOLOAD_DIAGNOSTIC, SYSTEM_IDENTITY, MACHO_IDENTITY or QUALIFIED_PROCEDURE (a model-designed sequence of qualified invocations: see procedure_steps). LIVE_OPERATION_FS_TRACE and NETWORK_PACKET_CAPTURE require local administrator authorization to arm their observers; sudo may prompt the operator for a local administrator password. Declining prevents the observation from running. This is separate from any remote or SMB credential. HUMAN_ATTESTATION is not an ACQ evidence primitive: unavoidable human actions are correlated mechanically through Pantheon-owned operation boundaries.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].evidence_gap_ids",
     "One or more retained GAP-* identifiers this typed EvidenceContract answers. Contract binding is by identifier, never array position.",
     0, 0L, 0L, PC_TX_T_STRING, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].acceptable_alternatives",
     "Explicit typed alternatives that genuinely establish the same fact. Empty means no substitute; never use a scalar fidelity ranking.",
     0, 0L, 0L, PC_TX_T_STRING, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].target_path",
     "At most 2048 UTF-16 units; DIRECTORY_MANIFEST is additionally limited to 1024 UTF-8 bytes. Required exact absolute target-side subject path for EXACT_FILE_SET, KEXT_NOLOAD_DIAGNOSTIC, MACHO_IDENTITY, DYLD_DIRECT_LAUNCH_TRACE, HOST_MEDIATED_MODULE_TRACE and LIVE_OPERATION_FS_TRACE. For DYLD_DIRECT_LAUNCH_TRACE this is the executable Pantheon launches directly; put its exact post-executable argv tokens in launch_arguments rather than embedding arguments or shell syntax in target_path. For KEXT_NOLOAD_DIAGNOSTIC, target_path must be the exact .kext bundle root, not its Contents/MacOS executable; if the exact executable specimen is also required, use a separate EXACT_FILE_SET item for that regular file. For LIVE_OPERATION_FS_TRACE, target_path is the model-selected primary observed subject path (alternatives: observation_paths). Pantheon performs observer readiness checks independently of subject existence and never invents the scientific target. Omit target_path only for evidence types that do not observe one specific target-side subject.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].observation_paths",
     "For LIVE_OPERATION_FS_TRACE only: optional ANY_OF set of unique safe absolute observed subject paths. Pantheon includes target_path automatically. A matching process-name column must appear on a line naming one of these exact paths (or a descendant) inside the bounded operation window. SATISFIED establishes only this bounded trace predicate, not intended-actor identity; matching is case-insensitive and may use a truncated prefix. Do not use observation_paths on other EvidenceContract types, and do not encode shell syntax, globs or prose alternatives in this array.",
     0, 0L, 0L, PC_TX_T_STRING, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].target_path_role",
     "Optional host-owned canonical platform-artifact role. Currently DYLD_SHARED_CACHE is qualified for Snow Leopard PowerPC and resolves mechanically to /var/db/dyld/dyld_shared_cache_ppc from the target tuple. When supplied, Pantheon owns the concrete target path and ignores conflicting model filesystem lore; target_path may be omitted. Do not use a role for scientific probe targets whose pathname is itself part of the model's investigative choice.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].network_peer_address",
     "For NETWORK_PACKET_CAPTURE only: exact numeric IPv4 address of the remote peer whose SMB/NetBIOS exchange must be correlated. Do not place shell syntax, host expressions or commands here.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].launch_arguments",
     "For DYLD_DIRECT_LAUNCH_TRACE only: at most 64 arguments, 4096 UTF-8 bytes per argument and 32768 bytes total. The exact argv tokens to pass after target_path when Pantheon directly launches the executable under DYLD observation. Each array element is one literal process argument; use [] for no arguments. Do not provide a combined command line, shell quoting, pipes, redirection, variable expansion or a shell wrapper. Spaces and shell metacharacters inside an element are literal argv data, and an empty-string element is a real empty argument. Pantheon quotes/executes the retained vector mechanically and validates returned TARGET/LAUNCH_ARGC/LAUNCH_ARG_n proof before the contract can be SATISFIED. Do not put passwords, tokens or other secrets in launch_arguments: the exact argv is retained in the contract/packet and returned operation proof. Safety (A3): shells, interpreters, launchers, privilege, destructive, system-configuration, process and network-transfer programs are never launched. Listed smbutil diagnostic subcommands (help/lookup/status/view/identity/statshares/dfs) run directly and do not intentionally edit server files, but may contact a server, activate services or request a driver load. DYLD tracing records image loads and program output, not every system call or internal loader step; any other program or argv runs only if the operator, shown the exact command by RUN ME, types RUN; otherwise it is not run and the returned result records that the operator did not allow it. The launch runs in its own process group without a terminal (a program that asks for a password cannot ask) under its time limit and a 16 MiB output cap; a run Pantheon had to stop, or that left processes behind, is returned as an INCOMPLETE observation (readable in Results, never evidence), while a settled numeric status can be a completed observation; the numeric status alone cannot distinguish a normal high exit, signal encoding or helper outcome.",
     0, 0L, 0L, PC_TX_T_STRING, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].automated_trigger",
     "For DYLD_DIRECT_LAUNCH_TRACE only: true means this exact typed direct launch is the single experiment trigger for the packet's synchronized live observers. Pantheon will arm and verify the observers first, execute this launch exactly once itself, then close the observation window automatically. Use only when the DYLD launch and the live observer evidence must describe the same operation. Do not set this on an unrelated DYLD observation and do not duplicate the command in operator_steps.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].operator_steps",
     "For synchronized live acquisitions only: exact human steps to perform after Pantheon says OPERATION START and before pressing Return to close the window. State the concrete UI action or command, target/share/object and expected visible stopping point. Do not use conceptual instructions such as 'perform a browse attempt'. These steps are printed verbatim in the ACQ packet for the operator; they do not grant shell/mechanism authority to the model.",
     0, 0L, 0L, PC_TX_T_STRING, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].operation_process_markers",
     "For LIVE_OPERATION_FS_TRACE only: one to eight literal process-name markers expected in fs_usage for the user-triggered operation, for example smbutil, Finder or mount_smbfs. Use process tokens only (letters, digits, dot, underscore or hyphen), never shell syntax. Pantheon requires a matching process-name column on a line naming one of the exact observation_paths (or target_path when no set is supplied) inside the bounded operation window before the contract may be SATISFIED. Matching is case-insensitive and may use a truncated prefix; SATISFIED establishes this bounded trace predicate, not intended-actor identity.",
     0, 0L, 0L, PC_TX_T_STRING, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].collect_if",
     "Optional for a read-only EXACT_FILE_SET or DIRECTORY_MANIFEST item: PATH_PRESENT:/absolute/path or PATH_ABSENT:/absolute/path. The packet observes that subject before collecting the item; unreadable or failed probes cannot establish either condition. Omit for unconditional collection. The condition does not change the stated requirement level.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].collection_phase",
     "For EXACT_FILE_SET and QUALIFIED_PROCEDURE only. REQUIRED on every such item when the acquisition has a live operation window (LIVE_OPERATION_FS_TRACE or NETWORK_PACKET_CAPTURE); Pantheon never chooses it for you. PRE runs before the observers are armed, so it can contain nothing the operation writes (a baseline). POST runs after the window closes and every observer is finalised, so it is the after-state, including what the operation wrote (for example a log that must show the attempt). It must agree with the item's own text: an item whose acquisition_action, fact or satisfaction_elements speak of the attempt's records or of collecting after the attempt is POST. Without a window, omit it (everything runs PRE). Two EXACT_FILE_SET items may name the same path to capture both states (one PRE, one POST, distinct workspace_relative_path).",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].runtime_inputs",
     "For live operations with operator_steps, and for a QUALIFIED_PROCEDURE: up to eight values the operator must supply on the target (for example the SMB server name or share), which Pantheon cannot know. RUN ME asks the operator for each value before anything runs and records them with the Results. In operator_steps refer to a value as <NAME>; every <NAME> in operator_steps must be declared here. In a QUALIFIED_PROCEDURE refer to it as the whole argument value ${NAME}; it then takes that parameter's type and RUN ME accepts only a valid value of that type. Every declared input must be used. Live-operation values are restricted to letters, digits, dot, underscore, hyphen, colon, slash and @. Never declare a password or other secret: macOS asks for those itself and they must never be recorded.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].runtime_inputs[].name",
     "Upper-case name matching [A-Z][A-Z0-9_]*, at most 32 characters, used in operator_steps as <NAME>. Certain secret-like names or prompts cause the value in RUNTIME-INPUTS.txt to be redacted; matching is lexical and does not identify all secrets.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].runtime_inputs[].prompt",
     "One plain-language line (printable ASCII, no quotes or backslashes) that RUN ME shows as a note under Pantheon's own question for the value, for example: the SMB server as shown in Finder. Some name or prompt matches redact only RUNTIME-INPUTS.txt; values may appear in resolved steps or operation output.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].procedure_steps",
     "Use operations or qualified procedures for observations; in a user test, steps cover anything else. For evidence_type QUALIFIED_PROCEDURE only: the experiment as an ordered list of 1 to 12 steps that Pantheon runs itself on the target, each one invocation from Pantheon's qualified invocation catalogue. You decide the science (which checks, in which order, with which values); Pantheon owns every command, the exact executable, its environment and privileges, the cleanup and the execution record, and the operator only double-clicks RUN ME and answers the runtime_inputs questions. No step can use the output of another step; a step may depend only on an earlier step's exit status, through run_if. Parameter types: HOST = server name or IPv4 address (letters, digits, dots and hyphens, starting with a letter or digit); SMB_SHARE = share name (letters, digits, dot, underscore, hyphen, starting with a letter or digit; no spaces or slashes); SMB_USER = account name (letters, digits, dot, underscore, hyphen); PORT = 1 to 65535; COUNT = 1 to 10; MINUTES = 1 to 120. Catalogue (id: parameters: what it does): LOADED_KEXTS: none: loaded kernel extensions. LAUNCHD_JOBS: none: launchd jobs for this session. SMB_SHARE_LIST_GUEST: HOST: list shares available to a guest without a password prompt. NETWORK_INTERFACES: none: interfaces and addresses. NETWORK_ROUTES: none: the routing table. DNS_CONFIGURATION: none: name-server settings. MOUNT_TABLE: none: connected disks and shares. NAME_LOOKUP: HOST: resolve HOST through the system resolver. ICMP_ECHO: HOST, COUNT: ping HOST. TCP_PORT_REACHABILITY: HOST, PORT: one TCP connection attempt, no data sent. NETBIOS_NAME_LOOKUP: HOST: ask HOST for its NetBIOS name and workgroup (node status). SMB_SHARE_LIST: HOST, SMB_USER: list the shares offered to the account (the server may ask the operator for the password, typed hidden in the RUN ME window). SMB_MOUNT_ATTEMPT: HOST, SMB_USER, SMB_SHARE: mount the share on an empty Pantheon-owned private folder on the target's local disk, record the result, then unmount it and remove the folder (may ask for the password; nothing is written to the share). SYSTEM_LOG_RECENT: MINUTES: the last MINUTES minutes of the system log. At most two password-capable steps per procedure. Every step's exit status, standard output and standard error are returned and classified: EXECUTED (an observation: a refused mount or an unanswered ping is a result, not a failure), NOT_RUN_CONDITION_UNMET, or EXECUTION_FAILED with a cause (never evidence). An invocation is usable only once Pantheon has natively qualified its exact binary for the target OS release and architecture; otherwise the request is blocked as a qualification gap (QUALIFIED_INVOCATION_NATIVE_QUALIFICATION_REQUIRED). Qualification is limited to the exact entry, target tuple and binary recorded in the current catalogue.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].procedure_steps[].step_id",
     "Unique id of the step within the procedure: [A-Z][A-Z0-9_]*, at most 16 characters, for example S1.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].procedure_steps[].invocation",
     "One id from the qualified invocation catalogue (listed in the procedure_steps description).",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].procedure_steps[].arguments",
     "The invocation's parameters as \"NAME=VALUE\" strings, each parameter once, [] when it has none. VALUE is a literal of the parameter's type, or exactly ${INPUT} naming one of this item's runtime_inputs (never anything else containing '$'). MOUNT_POINT is Pantheon-owned and never supplied.",
     0, 0L, 0L, PC_TX_T_STRING, 0, PC_TX_SENTINEL_EMPTY_ARRAY, 0L},
    {"evidence_items[].procedure_steps[].run_if",
     "\"\" = always run. Otherwise \"<STEP>:EXIT_ZERO\" or \"<STEP>:EXIT_NONZERO\" naming an EARLIER step: this step runs only if that step was EXECUTED with that exit status; otherwise it is recorded as not run.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_EMPTY_STRING, 0L},
    {"evidence_items[].procedure_steps[].purpose",
     "One plain line (1 to 120 printable ASCII characters, no backslash) saying why this step is needed; the operator sees it next to Pantheon's own description of the step.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].requirement_level",
     "Contract authority level: MANDATORY or OPTIONAL. If omitted, CHEAP_OPPORTUNISTIC defaults to OPTIONAL and other actionable priorities to MANDATORY. An explicit level is independent of priority.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].satisfaction_elements",
     "Scientific acceptance criteria committed by the model during PLAN, before Pantheon compiles any acquisition mechanics. For a MANDATORY typed EvidenceContract give one or more precise, independently judgeable elements (omitted, Pantheon uses expected_learning); keep separable facts as separate elements rather than combining them into one broad catch-all. Pantheon mints stable satisfactionElementID values when the PLAN is retained. The later review may judge those exact elements only; it may not create, merge, weaken, rename or delete them.",
     0, 0L, 0L, PC_TX_T_STRING, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].equivalence_override",
     "Optional typed override for an intentional repeat of semantically equivalent validated evidence. Omit for ordinary acquisitions. Pantheon validates the named prior result and reason-specific retained references; free-prose waiver is not accepted.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].equivalence_override.reason",
     "Closed legitimate-repeat reason: SPECIMEN_CHANGED, TARGET_STATE_CHANGED, REPRODUCIBILITY_TEMPORAL or TARGET_BINDING_REQUIRED.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].equivalence_override.prior_result_manifest_id",
     "Exact prior ResultManifest identifier whose SATISFIED operation would otherwise make this acquisition ALREADY_HELD.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].equivalence_override.temporal_hypothesis",
     "For REPRODUCIBILITY_TEMPORAL: explicit time/drift/determinism hypothesis that makes repetition itself the evidence.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].equivalence_override.comparison_criterion",
     "For REPRODUCIBILITY_TEMPORAL: precommitted comparison criterion against the named prior result.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].equivalence_override.missing_binding_field",
     "For TARGET_BINDING_REQUIRED: exact target-identity field absent from the named prior result.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].equivalence_override.prior_specimen_result_manifest_id",
     "For SPECIMEN_CHANGED: validated prior EXACT_FILE_SET ResultManifest identifier.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].equivalence_override.prior_specimen_contract_id",
     "For SPECIMEN_CHANGED: validated prior EXACT_FILE_SET contract identifier.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].equivalence_override.current_specimen_result_manifest_id",
     "For SPECIMEN_CHANGED: validated current EXACT_FILE_SET ResultManifest identifier.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].equivalence_override.current_specimen_contract_id",
     "For SPECIMEN_CHANGED: validated current EXACT_FILE_SET contract identifier.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].equivalence_override.state_change_result_manifest_id",
     "For TARGET_STATE_CHANGED: retained UTEST ResultManifest identifier proving a mechanically verified target install after the prior acquisition.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_items[].carry_forward_contract_id",
     "Optional. Exact CONTRACT handle of a contract from an earlier request for this target that you want in this plan again. Pantheon copies that retained contract into this plan unchanged (new CONTRACT id, lineage retained); every other field on this item is ignored (send empty strings for the item's required keys). Earlier contracts are never added unless you name them here; omit it, or send an empty string, on every ordinary item.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"evidence_need_id",
     "Optional exact retained evidence-need handle, when you are referring to an existing scientific need. \"\" = none.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_EMPTY_STRING, 0L},
    {"acquisition",
     "The one acquisition decision. Optional in the first call: supply what you already know and Pantheon holds and uses it, never demanding it early. Every call needs target, missing_fact and evidence_items; gap_id is an optional citation (\"\" = none, see gap_id). The acquisition fields become required only when Pantheon asks for the acquisition decision, and that reply lists every field still missing at once.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"acquisition.channel_review",
     "Optional advisory channel assessment for the GAP-* supplied with this request. It does not authorize acquisition or determine whether a conclusion may be recorded.",
     0, 0L, 0L, PC_TX_T_ABSENT, 1, PC_TX_SENTINEL_NONE, 0L},
    {"acquisition.channel_review.local_analysis_disposition",
     "NOT_MATERIAL, UNAVAILABLE or AVAILABLE.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"acquisition.channel_review.product_capability_disposition",
     "UNAVAILABLE, NOT_MATERIAL or AVAILABLE.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"acquisition.channel_review.human_acquisition_disposition",
     "EXHAUSTED, IMPOSSIBLE, UNAVAILABLE, REQUEST or CAPABILITY_BOUNDED.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"acquisition.channel_review.public_web_disposition",
     "UNAVAILABLE, NONDISCRIMINATING, NOT_MATERIAL_WITH_EVIDENCE, AVAILABLE or NOT_APPLICABLE (NOT_APPLICABLE needs public_web_material_kind).",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"acquisition.channel_review.public_web_material_kind",
     "NONE unless public_web_disposition is NOT_APPLICABLE; then the target-machine artefact kind. \"\" = none.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"acquisition.channel_review.external_evidence_disposition",
     "EXHAUSTED, UNAVAILABLE, AVAILABLE or CAPABILITY_BOUNDED.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"acquisition.channel_review.human_discriminating_observation",
     "For REQUEST, the exact observable fact a human/target acquisition should discriminate; defaults to this intent's missing_fact.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"acquisition.channel_review.human_discriminating_outcomes",
     "For REQUEST, the observable outcomes of the human/target acquisition that would discriminate between the hypotheses: a non-empty array of non-empty strings; defaults to acquisition.discriminating_outcomes.",
     0, 0L, 0L, PC_TX_T_STRING, 0, PC_TX_SENTINEL_NONE, 0L},
    {"acquisition.channel_review.human_acquisition_rationale",
     "Why human/target acquisition is requested, or the evidence-backed reason it is closed.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"acquisition.channel_review.public_web_rationale",
     "Evidence-backed rationale for the public-web disposition.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"acquisition.channel_review.external_evidence_rationale",
     "Evidence-backed rationale for the external-evidence disposition.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"acquisition.channel_review.evidence_refs",
     "Concrete retained Binary Lab evidence references. Use the exact evidence identifier returned by Pantheon. Model-facing handles are never evidence authority by themselves.",
     0, 0L, 0L, PC_TX_T_STRING, 0, PC_TX_SENTINEL_NONE, 0L},
    {"acquisition.channel_review.rationale",
     "Overall rationale for the review.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"acquisition.discriminating_outcomes",
     "The outcomes of the requested evidence that would discriminate between the hypotheses.",
     0, 0L, 0L, PC_TX_T_STRING, 0, PC_TX_SENTINEL_NONE, 0L},
    {"acquisition.cost_class",
     "External intervention cost class: LOCAL_IMAGE_MOUNT, OTHER_LOCAL_VOLUME, REBOOT_SAME_MACHINE, SECOND_PHYSICAL_HOST, REMOTE_HUMAN_SESSION or IRREVERSIBLE_ACTION.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"acquisition.batching_rationale",
     "Forward dependency analysis and batching rationale are optional planning context. The request is compiled from the stated need.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"acquisition.existence_basis",
     "Concrete basis for believing the requested artifact actually exists or is plausibly obtainable. Do not merely state that it would be useful.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"acquisition.evidence_origin_class",
     "Genuinely external origin class: EXTERNAL_LIVE_OBSERVATION, EXTERNAL_EXISTING_ARTIFACT, or EXTERNAL_HUMAN_ATTESTATION. Derived/local analysis is not an external origin class.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"acquisition.derivation_status",
     "Derivation assessment: NOT_DERIVABLE_FROM_CURRENT_EVIDENCE, DERIVATION_ATTEMPTED_INSUFFICIENT, or NOT_APPLICABLE_EXTERNAL_SPECIMEN.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"acquisition.external_acquisition_action",
     "Exact narrative description of the observation/acquisition action required in that external environment. It must describe a concrete operation rather than only an objective, but it is not execution authority. For unavoidable human actions, synchronized live EvidenceContracts carry exact operator_steps; when the operation is a qualified DYLD direct launch that must be observed by live instruments, mark that typed launch automated_trigger=true so Pantheon executes it once itself after the observers are armed. Do not ask the human to author an analytical conclusion.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"acquisition.forward_dependency_analysis",
     "Forward dependency analysis and batching rationale are optional planning context. The request is compiled from the stated need.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"acquisition.solution_oracle_risk",
     "Exact risk classification: none, low, medium or high. Use high when the request effectively asks for a known-good instance of the missing/broken implementation being reconstructed.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"acquisition.supersedes_request_id",
     "Optional: the outstanding REQ-* this request explicitly replaces. Omit it to preserve other outstanding requests. The named request can be any outstanding request, including one that is not currently selected.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"acquisition.supersession_reason",
     "Optional: why this request replaces the named outstanding request; if omitted, Pantheon records your rationale.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"acquisition.local_methods_attempted",
     "Optional: the local acquisition/analysis methods you tried or ruled out, one non-empty string each.",
     0, 0L, 0L, PC_TX_T_STRING, 0, PC_TX_SENTINEL_NONE, 0L},
    {"acquisition.why_local_insufficient",
     "Why local material cannot establish the missing fact, only where Pantheon cannot derive it from your per-candidate assessments and the local-method record.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"identity_choice",
     "Only when Pantheon asks: REUSE or NEW SCIENTIFIC NEED, for the evidence need this call may duplicate. \"\" = not answered in this call.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_EMPTY_STRING, 0L},
    {"inspection_choices",
     "Asked only when Pantheon cannot choose how to inspect a candidate itself: one batched choice for every such candidate. [] = not answered in this call.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_EMPTY_ARRAY, 0L},
    {"inspection_choices[].path",
     "Exact workspace-relative path of the local candidate Pantheon returned. \"\" = not answered in this call.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_EMPTY_STRING, 0L},
    {"inspection_choices[].inspector",
     "The inspector to run on that candidate, chosen from the options Pantheon offered. \"\" = not answered in this call.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_EMPTY_STRING, 0L},
    {"inspection_choices[].arguments",
     "Explicit inspector arguments, only when the inspector needs them.",
     0, 0L, 0L, PC_TX_T_ABSENT, 1, PC_TX_SENTINEL_NONE, 0L},
    {"local_assessments",
     "Local inspection and assessment notes are optional context for this stated need.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_EMPTY_ARRAY, 0L},
    {"local_assessments[].path",
     "Exact workspace-relative path of the inspected local candidate. \"\" = not answered in this call.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_EMPTY_STRING, 0L},
    {"local_assessments[].disposition",
     "SATISFIES_MISSING_FACT or DOES_NOT_SATISFY_MISSING_FACT. \"\" = not answered in this call.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_EMPTY_STRING, 0L},
    {"local_assessments[].rationale",
     "Why the candidate does or does not satisfy the missing fact. \"\" = not answered in this call.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_EMPTY_STRING, 0L},
    {"packet_review",
     "Your review of the compiled draft packet, asked once when the packet exists, only if you asked to review it. ACCEPT issues it (any element you judged INSUFFICIENT is recorded as a limitation you accepted); REVISE withdraws it so you can plan again. Review as much or as little as you choose.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"packet_review.disposition",
     "REQUEST to see and review the compiled packet before it is issued (by default it is issued without your review). Then ACCEPT (issue it) or REVISE (withdraw it and plan again). Which to choose is your scientific judgement; Pantheon records the element verdicts you give.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"packet_review.contract_reviews",
     "Optional. The EvidenceContracts you choose to review against the compiled acquisition summary. A contract or satisfaction element you do not review is recorded by Pantheon as NOT_REVIEWED (never as your judgement). Pantheon derives each contract verdict and retains exclusive authority over mechanics.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"packet_review.contract_reviews[].contract_id",
     "Exact task-local handle (CONTRACT-*) from the compiled draft Pantheon returned with the packet-review decision. Pantheon resolves it to the hidden canonical EvidenceContract.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"packet_review.contract_reviews[].satisfaction_element_reviews",
     "Optional. Your verdicts on the satisfaction elements committed during PLAN for this contract, each at most once; elements you leave out are recorded as NOT_REVIEWED. Contract sufficiency is derived mechanically from the element verdicts; there is no model-supplied overall contract verdict.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"packet_review.contract_reviews[].satisfaction_element_reviews[].satisfaction_element_id",
     "Exact task-local handle (SAT-*) for the precommitted satisfaction element from this EvidenceContract's compiled-acquisition summary Pantheon returned with the packet-review decision. Pantheon owns the hidden canonical identity; review may not invent or substitute criteria.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"packet_review.contract_reviews[].satisfaction_element_reviews[].operation_ids",
     "Optional. Exact task-local handles (OP-*) from this current pending draft that mechanically support this satisfaction element; omitted, Pantheon cites the operations compiled for this contract. Pantheon resolves each handle canonically and rejects operations from another draft or EvidenceContract.",
     0, 0L, 0L, PC_TX_T_STRING, 0, PC_TX_SENTINEL_NONE, 0L},
    {"packet_review.contract_reviews[].satisfaction_element_reviews[].packet_guarantee_refs",
     "Optional. Exact typed pre-execution packet guarantee references exposed in this current draft's compiled summary, for example TARGET_IDENTITY.HARDWARE_MODEL. These are guarantees about what the packet will capture/validate before READY, not observed target values. Arbitrary packet files are not eligible.",
     0, 0L, 0L, PC_TX_T_STRING, 0, PC_TX_SENTINEL_NONE, 0L},
    {"packet_review.contract_reviews[].satisfaction_element_reviews[].verdict",
     "Semantic adequacy verdict for this exact precommitted criterion: SUFFICIENT or INSUFFICIENT. Judge sufficiency only against the immutable current-draft operation facts and typed packet guarantees supplied by Pantheon.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"packet_review.contract_reviews[].satisfaction_element_reviews[].finding",
     "Optional. Your scientific rationale for this verdict. Pantheon supplies the mechanical facts immutably from operation_ids and packet_guarantee_refs.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"packet_review.contract_reviews[].satisfaction_element_reviews[].required_repair",
     "Optional. For INSUFFICIENT, the structured EvidenceContract/specification change you want, if any. Never request edits to compiled shell/commands here.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"packet_review.rationale",
     "Overall scientific rationale for ACCEPT or REVISE. For REVISE, summarize why the current structured specification is inadequate; this does not replace the per-contract required_repair fields.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_NONE, 0L},
    {"packet_notes",
     "Model-independent takeover notes. The structured Verified Working State is embedded automatically; notes should add concise immediate context, unresolved questions or human decisions only. \"\" = none.",
     0, 0L, 0L, PC_TX_T_ABSENT, 0, PC_TX_SENTINEL_EMPTY_STRING, 0L},
};
const int pc_acq_presentation_count = (int)(sizeof(pc_acq_presentation) / sizeof(pc_acq_presentation[0]));

/* The current local steps have no effect. Their established CONTROL declarations
 * and fixed positions remain part of the current journal contract. Acquisition
 * commits retain their existing effect classes and recovery obligations. */
const pc_tx_step_spec pc_acq_steps[] = {
    {"DERIVE_NEED", PC_TX_OWNER_HOST, PC_TX_EFFECT_NONE, 0U, NULL, NULL, -1},
    {"NEED_IDENTITY", PC_TX_OWNER_MODEL_DECISION, PC_TX_EFFECT_NONE, 0U, "identity_choice", NULL, -1},
    {"LOCAL_DISCOVER", PC_TX_OWNER_HOST, PC_TX_EFFECT_NONE, 0U, NULL, NULL, -1},
    {"INSPECTION_CHOICE", PC_TX_OWNER_MODEL_DECISION, PC_TX_EFFECT_NONE, 0U, "inspection_choices", NULL, -1},
    {"LOCAL_BOUNDARY", PC_TX_OWNER_KERNEL, PC_TX_EFFECT_CONTROL, 0U, NULL, NULL, -1},
    {"LOCAL_ASSESS", PC_TX_OWNER_MODEL_DECISION, PC_TX_EFFECT_NONE, 0U, "local_assessments", NULL, -1},
    {"LOCAL_RECORD", PC_TX_OWNER_KERNEL, PC_TX_EFFECT_CONTROL, 0U, NULL, NULL, -1},
    {"ACQUISITION_DECISION", PC_TX_OWNER_MODEL_DECISION, PC_TX_EFFECT_NONE, 0U, "acquisition", NULL, -1},
    {"PREFLIGHT", PC_TX_OWNER_HOST, PC_TX_EFFECT_NONE, 0U, NULL, NULL, -1},
    {"COMMIT_SUPERSEDE", PC_TX_OWNER_KERNEL, PC_TX_EFFECT_SCIENTIFIC, 0U, NULL, NULL, -1},
    {"COMMIT_PLAN", PC_TX_OWNER_KERNEL, PC_TX_EFFECT_SCIENTIFIC, 0U, NULL, NULL, -1},
    {"COMMIT_CHANNEL_REVIEW", PC_TX_OWNER_KERNEL, PC_TX_EFFECT_SCIENTIFIC, 0U, NULL, NULL, -1},
    {"COMMIT_REQUEST", PC_TX_OWNER_KERNEL, PC_TX_EFFECT_SCIENTIFIC, 0U, NULL, NULL, -1},
    {"PACKET_COMPILE", PC_TX_OWNER_KERNEL, PC_TX_EFFECT_CONTROL, 0U, NULL, NULL, -1},
    {"PACKET_DECISION", PC_TX_OWNER_MODEL_DECISION, PC_TX_EFFECT_NONE, 0U, "packet_review", pc_acq_review_dispositions, -1},
    {"PACKET_REVIEW", PC_TX_OWNER_KERNEL, PC_TX_EFFECT_SCIENTIFIC, 0U, NULL, NULL, -1},
    {"FINALISE", PC_TX_OWNER_KERNEL, PC_TX_EFFECT_SCIENTIFIC, 0U, NULL, NULL, -1}
};

const char *const pc_acq_lawful_transitions[] = { "SUPERSEDE_ACTIVE_REQUEST_IN_A_NEW_CALL", "KEEP_COMMITTED_RECORD_ABANDON_AMENDMENT", NULL };
const char *const pc_acq_identity_choice_values[] = { "REUSE", "NEW SCIENTIFIC NEED", NULL };
const char *const pc_acq_packet_review_values[] = { "ACCEPT", "REVISE", NULL };

/* ------------------------------------------------------------------ decision-context binding */

const char *pc_acq_bind_decision(const pc_acq_open_decision *open, int n, const char *gap_id, const char *target,
                                 const char *missing_fact, unsigned supplied_decision_fields, int *ambiguous)
{
    int i, count = 0, exact = 0;
    const char *first = NULL, *first_exact = NULL;
    if (ambiguous != NULL) *ambiguous = 0;
    if (supplied_decision_fields == 0U || gap_id == NULL || target == NULL) return NULL;
    for (i = 0; i < n; i++) {
        if (open[i].gap_id == NULL || open[i].target == NULL || strcmp(open[i].gap_id, gap_id) != 0 || strcmp(open[i].target, target) != 0) continue;
        if ((open[i].outstanding_decision_fields & supplied_decision_fields) == 0U) continue;
        if (first == NULL) first = open[i].transaction_id;
        count++;
        if (missing_fact != NULL && open[i].missing_fact != NULL && strcmp(open[i].missing_fact, missing_fact) == 0) {
            if (first_exact == NULL) first_exact = open[i].transaction_id;
            exact++;
        }
    }
    if (count == 1) return first;
    if (count > 1 && exact == 1) return first_exact;
    if (count > 1 && ambiguous != NULL) *ambiguous = 1;                      /* several answerable decisions: never guess */
    return NULL;
}

/* ------------------------------------------------------------------ K2 */


int pc_acq_map_destinations_at(const char *request_id, const char *const *requested, int n,
                               int (*exists)(void *user, const char *path), void *user, pc_acq_destination *out,
                               int *failed_index)
{
    int i;
    char base[PC_ACQ_PATH];
    if (failed_index != NULL) *failed_index = -1;
    if (request_id == NULL || request_id[0] == '\0' || strchr(request_id, '/') != NULL || n < 0 || (n > 0 && (requested == NULL || out == NULL)))
        return PC_ACQ_MAP_INVALID_REQUEST;
    for (i = 0; i < n; i++) {
        const char *slash = strrchr(requested[i], '/');
        const char *leaf = (slash != NULL ? slash + 1 : requested[i]);
        char candidate[PC_ACQ_PATH * 2];
        int suffix = 0, written;
        if (failed_index != NULL) *failed_index = i;
        if (strlen(requested[i]) >= PC_ACQ_PATH) return PC_ACQ_MAP_REQUESTED_TOO_LONG;   /* host representation capacity */
        if (leaf[0] == '\0' || strcmp(leaf, ".") == 0 || strcmp(leaf, "..") == 0) return PC_ACQ_MAP_INVALID_REQUEST;
        strncpy(base, leaf, sizeof(base) - 1U);
        base[sizeof(base) - 1U] = '\0';
        for (;;) {
            if (suffix == 0) written = snprintf(candidate, sizeof(candidate), "99-Working/AcquisitionReturns/%s/%03d-%s", request_id, i + 1, base);
            else written = snprintf(candidate, sizeof(candidate), "99-Working/AcquisitionReturns/%s/%03d-%s.%d", request_id, i + 1, base, suffix);
            if (written < 0 || written >= (int)PC_ACQ_PATH) return PC_ACQ_MAP_LANDING_TOO_LONG;   /* host representation capacity */
            if (exists == NULL || !exists(user, candidate)) break;       /* an existing file is never a landing path */
            if (++suffix > 1000) return PC_ACQ_MAP_SUFFIX_EXHAUSTED;   /* G5C16 B-2: HOST (workspace occupancy) */
        }
        memset(&out[i], 0, sizeof(out[i]));
        strcpy(out[i].requested, requested[i]);
        strcpy(out[i].landing, candidate);
    }
    if (failed_index != NULL) *failed_index = -1;
    return n;
}

/* ------------------------------------------------------------------ dependency descriptors */


int pc_acq_external_dependency(pc_tx_dependency *out, const char *request_id, const char *need_id, const char *gap_id)
{
    int n;
    if (out == NULL) return 0;
    memset(out, 0, sizeof(*out));
    if (request_id == NULL || request_id[0] == '\0' || strlen(request_id) >= sizeof out->owner_ref) return 0;
    /* Management Charter (DESIGN-01 2): a request admitted on the model's stated need has no local-material need and may cite no
     * gap.  Its dependency scope is then the request itself ("<REQ>@<REQ>", or "<REQ>@<gap>" when a gap is cited): the same
     * canonical "<need>@<gap>" shape, so every reader that splits on the last '@' is unchanged. */
    if (need_id == NULL || need_id[0] == '\0') need_id = request_id;
    if (gap_id == NULL || gap_id[0] == '\0') gap_id = request_id;
    n = snprintf(out->dependent_scope, sizeof out->dependent_scope, "%s@%s", need_id, gap_id);
    if (n < 0 || (size_t)n >= sizeof out->dependent_scope) {
        memset(out, 0, sizeof(*out));
        return 0;
    }
    out->kind = PC_TX_DEP_EXTERNAL_EVIDENCE;
    if (!pc_id_copy(out->owner, sizeof(out->owner), "BINARY_LAB") ||
        !pc_id_copy(out->owner_ref, sizeof(out->owner_ref), request_id)) {
        memset(out, 0, sizeof(*out));
        return 0;
    }
    return 1;
}

/* ---- A3 acquisition safety (Management Charter) ---- */
/* A3 direct-launch policy.  DYLD_DIRECT_LAUNCH_TRACE launches the subject program on the target as the operator, so the program
 * itself is the safety question: a shell or interpreter turns literal argv into arbitrary code, a launcher/privilege tool runs a
 * second unchecked program, and a destructive tool acts irreversibly.  Investigation subjects (smbutil, mount_smbfs, the
 * program under study) remain launchable.  Exact names, then prefixes (python2.5, perl5.8, newfs_hfs, ...). */
/* RC585-D02 re-audit round 2: HFS+ ignores some code points when it looks up a name (TN1150: U+200C-200F, U+202A-202E,
 * U+206A-206F, U+FEFF), so "/bin/s<U+200C>h" opens /bin/sh.  A path containing any of them (or a C1 control) is not a canonical
 * spelling and is refused by both the launch classifier and the credential check.  UTF-8 byte patterns. */
static int pc_acq_has_ignorable_utf8(const char *p)
{
    const unsigned char *u = (const unsigned char *)p;
    for (; *u != 0U; u++) {
        if (u[0] == 0xC2U && u[1] >= 0x80U && u[1] <= 0x9FU) return 1;                         /* C1 controls */
        if (u[0] == 0xE2U && u[1] == 0x80U && u[2] >= 0x8BU && u[2] <= 0x8FU) return 1;        /* U+200B-200F */
        if (u[0] == 0xE2U && u[1] == 0x80U && u[2] >= 0xAAU && u[2] <= 0xAEU) return 1;        /* U+202A-202E */
        if (u[0] == 0xE2U && u[1] == 0x81U && u[2] >= 0xA0U && u[2] <= 0xAFU) return 1;        /* U+2060-206F */
        if (u[0] == 0xEFU && u[1] == 0xBBU && u[2] == 0xBFU) return 1;                          /* U+FEFF */
    }
    return 0;
}

static const char *const pc_acq_launch_refused_exact[] = {
    /* shells and interpreters */
    "sh", "bash", "zsh", "csh", "tcsh", "ksh", "dash", "fish", "rbash", "awk", "gawk", "nawk", "mawk", "osascript", "osacompile",
    "php", "tclsh", "wish", "expect", "lua", "node", "jsc", "bc", "dc", "m4", "make", "gdb", "lldb", "dtrace", "sqlite3",
    /* run another program / change identity or privilege */
    "env", "xargs", "nohup", "nice", "renice", "time", "timeout", "exec", "command", "sudo", "su", "login", "sudoedit",
    "launchctl", "open", "at", "batch", "crontab", "chroot", "arch", "script", "watch", "caffeinate", "authopen",
    /* delete, overwrite, move or change permissions */
    "rm", "rmdir", "srm", "unlink", "mv", "cp", "ditto", "dd", "ln", "install", "tee", "truncate", "shred", "touch", "mkfile",
    "chmod", "chown", "chgrp", "chflags", "xattr", "setfile", "patch", "sed", "perl", "find", "rsync", "tar", "gnutar", "pax",
    "cpio", "zip", "unzip", "gzip", "gunzip", "bzip2", "bunzip2", "xz", "compress", "uncompress",
    /* disks, volumes, system configuration, software */
    "diskutil", "hdiutil", "fdisk", "pdisk", "gpt", "asr", "bless", "nvram", "systemsetup", "networksetup", "scutil", "defaults",
    "dscl", "dseditgroup", "pwpolicy", "security", "spctl", "csrutil", "pmset", "installer", "softwareupdate", "pkgutil",
    "kextload", "kextunload", "kextutil", "kextcache", "update_dyld_shared_cache", "mount", "umount", "fsck", "tmutil",
    "srm", "vsdbutil", "mdutil", "systemkeychain", "periodic", "sysctl",
    /* processes and power */
    "kill", "killall", "pkill", "shutdown", "reboot", "halt",
    /* editors, pagers and tools that can run a shell command from argv */
    "vi", "vim", "view", "ex", "ed", "emacs", "nano", "pico", "less", "more", "man", "git", "svn", "hg", "cvs", "java",
    "screen", "tmux",
    /* re-audit R5: further launchers, interpreters, build drivers, editors and tools that change state */
    "gnumake", "gmake", "bsdmake", "xcodebuild", "xcrun", "sandbox-exec", "ssh-agent", "dtruss", "jrunscript", "jjs", "irb",
    "plistbuddy", "plutil", "gem", "gem1.8", "easy_install", "pip", "pip2", "pip3", 
    /* rev 3 (Fable F3-09): other spellings and members of the same classes -- a remote shell, a terminal, an archiver, a packet capture
     * that runs a command (-z), mail transport, workflow runner, and tools that rewrite binaries in place */
    "slogin", "bsdtar", "xterm", "terminal", "tcpdump", "sendmail", "automator", "strip", "install_name_tool", "codesign", "ssh-keygen", "ssh-add", "prove", "rake", "twistd", "erb", "cpan", "sips", "mkdir", "kdestroy", "cpmac",
    /* re-audit P3-8: disk tools, a command runner, account editors that open an editor, and tools that rewrite or write files */
    "disktool", "hdid", "apply", "chpass", "chsh", "chfn", "vipw", "visudo", "redo_prebinding", "update_prebinding", "ranlib", "ar", "uudecode", "launchd", "passwd", "dsenableroot", "ifconfig", "route", "ipfw", "pfctl",
    /* network transfer */
    "curl", "wget", "ftp", "sftp", "scp", "ssh", "telnet", "nc", "netcat", "socat",
    NULL
};
static const char *const pc_acq_launch_refused_prefix[] = { "python", "perl", "ruby", "php", "tclsh", "wish", "newfs", "fsck_",
    /* re-audit R5: versioned or variant names of refused programs (zsh-4.3.4, bash-3.2, vimdiff, irb1.8, easy_install-2.5, pip2) */
    "zsh", "bash", "ksh", "tcsh", "vim", "emacs", "irb", "easy_install", "jrunscript", "gdb", NULL };   /* gdb-powerpc-apple-darwin (rev 3) */

int pc_acq_direct_launch_target_allowed(const char *absolute_path, const char **reason)
{
    char base[256];
    const char *slash, *name;
    size_t n, i;
    if (reason != NULL) *reason = "";
    if (absolute_path == NULL || absolute_path[0] != '/') { if (reason) *reason = "the launch target is not an absolute path"; return 0; }
    if (pc_acq_has_ignorable_utf8(absolute_path)) { if (reason) *reason = "the path contains characters the Mac file system ignores, so it is not the name it appears to be"; return 0; }
    {   /* rev 3 (Fable F3-09): a path whose last component is "." or empty names no program */
        size_t len = strlen(absolute_path);
        if (absolute_path[len - 1U] == '/' || (len >= 2U && absolute_path[len - 1U] == '.' && absolute_path[len - 2U] == '/') ||
            (len >= 3U && absolute_path[len - 1U] == '.' && absolute_path[len - 2U] == '.' && absolute_path[len - 3U] == '/')) {
            if (reason) *reason = "the launch target does not name a program";
            return 0;
        }
    }
    slash = strrchr(absolute_path, '/');
    name = (slash != NULL ? slash + 1 : absolute_path);
    n = strlen(name);
    if (n == 0U || n >= sizeof base) { if (reason) *reason = "the launch target has no program name"; return 0; }
    for (i = 0U; i < n; i++) base[i] = (char)((name[i] >= 'A' && name[i] <= 'Z') ? name[i] - 'A' + 'a' : name[i]);
    base[n] = '\0';
    for (i = 0U; pc_acq_launch_refused_exact[i] != NULL; i++)
        if (strcmp(base, pc_acq_launch_refused_exact[i]) == 0) {
            if (reason) *reason = "it is a shell, interpreter, launcher, privilege, destructive, system-configuration, process or network-transfer program";
            return 0;
        }
    for (i = 0U; pc_acq_launch_refused_prefix[i] != NULL; i++)
        if (strncmp(base, pc_acq_launch_refused_prefix[i], strlen(pc_acq_launch_refused_prefix[i])) == 0) {
            if (reason) *reason = "it is an interpreter or a disk-formatting/repair program";
            return 0;
        }
    return 1;
}

/* Established-safe direct launches: exact path (compared case-insensitively: HFS+) and, where the program has mutating modes, the
 * read-only subcommands it may be given as its first argument.  Kept deliberately small; anything else asks the operator. */
typedef struct { const char *path; const char *const *first_args; } pc_acq_safe_launch;
static const char *const pc_acq_smbutil_readonly[] = { "help", "lookup", "status", "view", "identity", "statshares", "dfs", NULL };
static const pc_acq_safe_launch pc_acq_safe_launches[] = {
    { "/usr/bin/smbutil", pc_acq_smbutil_readonly },   /* SMB client diagnostics: read-only subcommands only */
    /* re-audit R5: nmblookup is no longer SAFE with any argv (-l writes log files, -s reads another configuration); it asks */
    { NULL, NULL }
};

static int pc_acq_ieq(const char *a, const char *b)
{
    for (; *a != '\0' && *b != '\0'; a++, b++) {
        char x = (char)((*a >= 'A' && *a <= 'Z') ? *a - 'A' + 'a' : *a), y = (char)((*b >= 'A' && *b <= 'Z') ? *b - 'A' + 'a' : *b);
        if (x != y) return 0;
    }
    return *a == *b;
}

pc_acq_launch_class pc_acq_direct_launch_classify(const char *absolute_path, const char *const *argv, int argc, const char **reason)
{
    int i, j;
    if (!pc_acq_direct_launch_target_allowed(absolute_path, reason)) return PC_ACQ_LAUNCH_REFUSED;
    if (argc < 0 || (argc > 0 && argv == NULL)) { if (reason) *reason = "the launch arguments are malformed"; return PC_ACQ_LAUNCH_REFUSED; }
    for (i = 0; pc_acq_safe_launches[i].path != NULL; i++) {
        if (!pc_acq_ieq(absolute_path, pc_acq_safe_launches[i].path)) continue;
        if (pc_acq_safe_launches[i].first_args == NULL || argc == 0) { if (reason) *reason = ""; return PC_ACQ_LAUNCH_SAFE; }
        for (j = 0; pc_acq_safe_launches[i].first_args[j] != NULL; j++)
            if (argv[0] != NULL && strcmp(argv[0], pc_acq_safe_launches[i].first_args[j]) == 0) { if (reason) *reason = ""; return PC_ACQ_LAUNCH_SAFE; }
        if (reason) *reason = "the program is a known diagnostic but this subcommand is not one of its read-only modes";
        return PC_ACQ_LAUNCH_NEEDS_CONSENT;
    }
    if (reason) *reason = "Pantheon cannot establish that this program and these arguments are read-only";
    return PC_ACQ_LAUNCH_NEEDS_CONSENT;
}

/* ---- Rev6.5 I1: host-owned bookkeeping for acquisition items (see the header) ---- */
static const char *const pc_acq_item_types[] = { "NETWORK_PACKET_CAPTURE", "DYLD_DIRECT_LAUNCH_TRACE", "HOST_MEDIATED_MODULE_TRACE",
    "LIVE_OPERATION_FS_TRACE", "EXACT_FILE_SET", "PROCESS_SNAPSHOT", "KEXT_NOLOAD_DIAGNOSTIC", "SYSTEM_IDENTITY", "FILE_METADATA",
    "MACHO_IDENTITY", "QUALIFIED_PROCEDURE", "DIRECTORY_MANIFEST", NULL };
static const struct { const char *type; const char *action; } pc_acq_read_only_actions[] = {
    { "EXACT_FILE_SET",         "Read-only copy of the exact target file, with its size, SHA-256 and target identity; Pantheon chooses the mechanism. A live log such as /private/var/log/system.log grows while copied and will usually fail exact verification; request it as OPTIONAL or collect a historical log from a mounted image instead." },
    { "DIRECTORY_MANIFEST",     "Read-only manifest of the exact target directory (immediate entries only: names, types, sizes, modes and link targets; at most 256 entries listed; each listed entry is lstat'ed and never opened or traversed, so links are reported and not followed; the directory path itself is resolved by the target OS and the snapshot is not atomic); Pantheon chooses the mechanism." },
    { "FILE_METADATA",          "Read-only metadata of the exact target path (type, size, mode, owner, times, link target); Pantheon chooses the mechanism." },
    { "MACHO_IDENTITY",         "Read-only Mach-O identity of the exact target file (architectures, load commands, linked libraries); Pantheon chooses the mechanism." },
    { "SYSTEM_IDENTITY",        "Read-only identity of the target system (product and build version, kernel, hardware model); Pantheon chooses the mechanism." },
    { "KEXT_NOLOAD_DIAGNOSTIC", "Diagnose the exact kext bundle without loading it; Pantheon chooses the mechanism." },
    { "PROCESS_SNAPSHOT",       "Read-only snapshot of the processes running on the target; Pantheon chooses the mechanism." },
    { NULL, NULL } };

static int pc_acq_is_item_type(const char *t)
{
    int i;
    if (t == NULL) return 0;
    for (i = 0; pc_acq_item_types[i] != NULL; i++) if (strcmp(pc_acq_item_types[i], t) == 0) return 1;
    return 0;
}

static int pc_acq_safe_absolute(const char *p)
{
    const char *s;
    if (p == NULL || p[0] != '/' || p[1] == '\0') return 0;
    for (s = p; *s; s++) if ((unsigned char)*s < 0x20 || *s == 0x7f || *s == '\\') return 0;
    s = p;
    while (*s == '/') {                       /* every component: non-empty, not "." or ".." */
        const char *e = s + 1;
        size_t n;
        while (*e && *e != '/') e++;
        n = (size_t)(e - (s + 1));
        if (n == 0) return 0;                 /* "//" or a trailing "/" */
        if ((n == 1 && s[1] == '.') || (n == 2 && s[1] == '.' && s[2] == '.')) return 0;
        s = e;
    }
    return 1;
}

const char *pc_acq_default_acquisition_action(const char *evidence_type)
{
    int i;
    if (evidence_type == NULL) return NULL;
    for (i = 0; pc_acq_read_only_actions[i].type != NULL; i++)
        if (strcmp(pc_acq_read_only_actions[i].type, evidence_type) == 0) return pc_acq_read_only_actions[i].action;
    return NULL;
}

int pc_acq_derive_item_workspace_path(const char *evidence_type, const char *target_path, const char *collection_phase,
                                      unsigned ordinal, char *out, size_t cap)
{
    const int post = (collection_phase != NULL && strcmp(collection_phase, "POST") == 0);
    const int has_target = (target_path != NULL && target_path[0] != '\0');
    char suffix[16];
    char lower[64];
    size_t i;
    int n;
    if (out == NULL || cap == 0) return 0;
    out[0] = '\0';
    if (!pc_acq_is_item_type(evidence_type)) return 0;
    if (has_target && !pc_acq_safe_absolute(target_path)) return 0;
    suffix[0] = '\0';
    if (ordinal >= 2U) snprintf(suffix, sizeof suffix, "-%u", ordinal);
    if (has_target && strcmp(evidence_type, "EXACT_FILE_SET") == 0)
        n = snprintf(out, cap, "99-Working/TargetNative%s%s%s", post ? "/POST" : "", target_path, suffix);
    else if (has_target && strcmp(evidence_type, "DIRECTORY_MANIFEST") == 0)   /* I3B: a manifest FILE named after its directory; the suffix keeps /a and /a/b from colliding as file and folder */
        n = snprintf(out, cap, "99-Working/TargetObservations%s/%s%s%s.manifest.txt", post ? "/POST" : "", evidence_type, target_path, suffix);
    else if (has_target)
        n = snprintf(out, cap, "99-Working/TargetObservations%s/%s%s%s", post ? "/POST" : "", evidence_type, target_path, suffix);
    else {
        for (i = 0; evidence_type[i] && i + 1 < sizeof lower; i++)
            lower[i] = (char)((evidence_type[i] >= 'A' && evidence_type[i] <= 'Z') ? evidence_type[i] + 32 : evidence_type[i]);
        lower[i] = '\0';
        n = snprintf(out, cap, "99-Working/TargetObservations%s/%s/%s%s.txt", post ? "/POST" : "", evidence_type, lower, suffix);
    }
    if (n < 0 || (size_t)n >= cap) { out[0] = '\0'; return 0; }
    return 1;
}

/* Rev 6.5 I2A. Pure interpretation of a previously authenticated lstat outcome.
 * The subject must agree byte-for-byte with the typed condition. A positive
 * success means only that this condition allows the operation to run, not that
 * a later copy/diagnostic succeeded. UNREADABLE and PROBE_FAILED cannot satisfy
 * either condition, and must never be recorded as negative target evidence. */
pc_acq_condition_result pc_acq_evaluate_path_condition(const char *collect_if,
    const char *observed_subject_path, pc_acq_probe_kind observed)
{
    const char *subject;
    int want_present;
    if (collect_if == NULL || collect_if[0] == '\0') return PC_ACQ_CONDITION_RUN;
    if (strncmp(collect_if, "PATH_PRESENT:", 13) == 0) {
        want_present = 1;
        subject = collect_if + 13;
    } else if (strncmp(collect_if, "PATH_ABSENT:", 12) == 0) {
        want_present = 0;
        subject = collect_if + 12;
    } else return PC_ACQ_CONDITION_INVALID;
    if (!pc_acq_safe_absolute(subject) || observed_subject_path == NULL ||
        strcmp(subject, observed_subject_path) != 0) return PC_ACQ_CONDITION_INVALID;
    if (observed == PC_ACQ_PROBE_UNREADABLE || observed == PC_ACQ_PROBE_FAILED)
        return PC_ACQ_CONDITION_UNDETERMINED;
    if (observed == PC_ACQ_PROBE_ABSENT_PROVEN)
        return want_present ? PC_ACQ_CONDITION_UNMET : PC_ACQ_CONDITION_RUN;
    if (observed == PC_ACQ_PROBE_PRESENT_REGULAR ||
        observed == PC_ACQ_PROBE_PRESENT_DIRECTORY ||
        observed == PC_ACQ_PROBE_PRESENT_OTHER)
        return want_present ? PC_ACQ_CONDITION_RUN : PC_ACQ_CONDITION_UNMET;
    return PC_ACQ_CONDITION_INVALID;
}

/* I2B: bounded, strict parser for the target-produced probe record.
 * All six lines must occur once, in canonical order, without extensions.
 * A probe failure must never be reclassified as observed absence. */
static int pc_acq_hex_digit(unsigned char c)
{
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
    return -1;
}

static int pc_acq_uint_canonical(const char *s, unsigned long *out)
{
    unsigned long v=0UL;
    const unsigned char *p=(const unsigned char *)s;
    if (p==NULL || *p==0 || (p[0]=='0' && p[1]!=0)) return 0;
    for (; *p; p++) {
        unsigned long digit;
        if (*p<'0' || *p>'9') return 0;
        digit=(unsigned long)(*p-'0');
        if (v>(~0UL-digit)/10UL) return 0;
        v=v*10UL+digit;
    }
    *out=v; return 1;
}

/* Probe SIZE_BYTES is generated from os.lstat().st_size and can exceed
 * ULONG_MAX on 32-bit PowerPC. Do not narrow it through unsigned long.
 * The value is validated, not used as an allocation or copy-size authority. */
static int pc_acq_size_canonical(const char *s)
{
    unsigned long long value=0ULL;
    const unsigned char *p=(const unsigned char *)s;
    if (p==NULL || *p==0 || (p[0]=='0' && p[1]!=0)) return 0;
    for (; *p; p++) {
        unsigned long long digit;
        if (*p<'0' || *p>'9') return 0;
        digit=(unsigned long long)(*p-'0');
        if (value>(ULLONG_MAX-digit)/10ULL) return 0;
        value=value*10ULL+digit;
    }
    return 1;
}

int pc_acq_collect_if_valid(const char *collect_if)
{
    const char *path;
    if (collect_if==NULL || collect_if[0]==0) return 1;
    if (strncmp(collect_if,"PATH_PRESENT:",13)==0) path=collect_if+13;
    else if (strncmp(collect_if,"PATH_ABSENT:",12)==0) path=collect_if+12;
    else return 0;
    /* TARGET_PATH_HEX consumes two bytes per input byte in a 2048-byte
     * parser line, including its 16-byte label. Reject unrepresentable
     * conditions at A1 rather than issuing a packet that must fail intake. */
    if (strlen(path) > (2048U - (sizeof("TARGET_PATH_HEX=") - 1U)) / 2U) return 0;
    return pc_acq_safe_absolute(path);
}

int pc_acq_probe_record_parse(const char *record, size_t length,
                              const char *expected_path, pc_acq_probe_kind *out_kind)
{
    static const char *const labels[6]={"PROBE_VERSION=","TARGET_PATH_HEX=","RESULT=","ERRNO=","MODE_OCTAL=","SIZE_BYTES="};
    char lines[6][2049];
    unsigned int i=0U, j=0U;
    const unsigned char *p=(const unsigned char *)record;
    const char *pathhex, *kind, *errno_text, *mode, *size;
    size_t n, k;
    unsigned long eno=0UL;
    pc_acq_probe_kind observed;
    if (out_kind!=NULL) *out_kind=PC_ACQ_PROBE_FAILED;
    if (record==NULL || out_kind==NULL || expected_path==NULL || !pc_acq_safe_absolute(expected_path) ||
        length==0U || length>4096U || p[length-1]!='\n') return 0;
    memset(lines,0,sizeof lines);
    for (n=0U;n<length;n++) {
        if (p[n]=='\n') {
            if (i>=6U || j==0U) return 0;
            lines[i][j]=0; i++; j=0U;
        } else {
            if (i>=6U || j>=2048U || p[n]<32U || p[n]>126U) return 0;
            lines[i][j++]=(char)p[n];
        }
    }
    if (i!=6U || j!=0U) return 0;
    for (i=0U;i<6U;i++) {
        if (strncmp(lines[i],labels[i],strlen(labels[i]))!=0) return 0;
    }
    if (strcmp(lines[0]+strlen(labels[0]),"PANTHEON_PATH_PROBE_V1")!=0) return 0;
    pathhex=lines[1]+strlen(labels[1]);
    n=strlen(expected_path);
    if (n>1024U || strlen(pathhex)!=2U*n) return 0;
    for (k=0U;k<n;k++) {
        int h=pc_acq_hex_digit((unsigned char)pathhex[k*2U]);
        int l=pc_acq_hex_digit((unsigned char)pathhex[k*2U+1U]);
        if (h<0 || l<0 || (unsigned char)((h<<4)|l)!=(unsigned char)expected_path[k]) return 0;
    }
    kind=lines[2]+strlen(labels[2]);
    errno_text=lines[3]+strlen(labels[3]);
    mode=lines[4]+strlen(labels[4]);
    size=lines[5]+strlen(labels[5]);
    if (strcmp(kind,"PRESENT_REGULAR")==0) observed=PC_ACQ_PROBE_PRESENT_REGULAR;
    else if (strcmp(kind,"PRESENT_DIRECTORY")==0) observed=PC_ACQ_PROBE_PRESENT_DIRECTORY;
    else if (strcmp(kind,"PRESENT_OTHER")==0) observed=PC_ACQ_PROBE_PRESENT_OTHER;
    else if (strcmp(kind,"ABSENT_PROVEN")==0) observed=PC_ACQ_PROBE_ABSENT_PROVEN;
    else if (strcmp(kind,"UNREADABLE")==0) observed=PC_ACQ_PROBE_UNREADABLE;
    else if (strcmp(kind,"PROBE_FAILED")==0) observed=PC_ACQ_PROBE_FAILED;
    else return 0;
    if (observed<=PC_ACQ_PROBE_PRESENT_OTHER) {
        const unsigned char *q=(const unsigned char *)mode;
        if (strcmp(errno_text,"0")!=0 || *q==0 || strlen(mode)>4U ||
            strcmp(size,"-")==0 || !pc_acq_size_canonical(size)) return 0;
        for (;*q;q++) if (*q<'0' || *q>'7') return 0;
    } else {
        if (strcmp(mode,"-")!=0 || strcmp(size,"-")!=0) return 0;
        if (strcmp(errno_text,"-")!=0 && !pc_acq_uint_canonical(errno_text,&eno)) return 0;
        if (observed==PC_ACQ_PROBE_ABSENT_PROVEN && !(eno==(unsigned long)ENOENT || eno==(unsigned long)ENOTDIR)) return 0;
        if (observed==PC_ACQ_PROBE_UNREADABLE && !(eno==(unsigned long)EACCES || eno==(unsigned long)EPERM)) return 0;
        if (observed==PC_ACQ_PROBE_FAILED && (eno==(unsigned long)ENOENT || eno==(unsigned long)ENOTDIR ||
              eno==(unsigned long)EACCES || eno==(unsigned long)EPERM || strcmp(errno_text,"0")==0)) return 0;
    }
    *out_kind=observed; return 1;
}

pc_acq_condition_result pc_acq_probe_record_condition(const char *collect_if,
    const char *record, size_t length)
{
    pc_acq_probe_kind kind;
    const char *path;
    if (collect_if==NULL || collect_if[0]=='\0') return PC_ACQ_CONDITION_RUN;
    if (!pc_acq_collect_if_valid(collect_if)) return PC_ACQ_CONDITION_INVALID;
    path=(strncmp(collect_if,"PATH_PRESENT:",13)==0)?collect_if+13:collect_if+12;
    if (!pc_acq_probe_record_parse(record,length,path,&kind)) return PC_ACQ_CONDITION_INVALID;
    return pc_acq_evaluate_path_condition(collect_if,path,kind);
}

/* Rev6.5 I2C: the rule by which a returned conditional outcome is PROVEN by the return itself.
 *   RUN / UNMET   need a clean bounded probe (exit 0, no timeout, truncation or surviving descendants) AND a digest-bound, well-typed
 *                 record that parses to the same decision.  Nothing less may start or skip an item on the strength of a record.
 *   UNDETERMINED  is the only lawful claim when the probe process did not complete cleanly: the runner records it, nothing is
 *                 inferred from whatever the process wrote (a killed probe may leave a partial line), and the observation is later
 *                 reported as incomplete, never as an absence.  A probe file that does not match its recorded digest is corruption and
 *                 is refused whatever the process did.  When the process WAS clean, UNDETERMINED is lawful only for a digest-bound,
 *                 well-typed record that itself says UNREADABLE or PROBE_FAILED: a clean process that left a malformed or missing record,
 *                 or a decisive one, cannot be inconclusive.
 * Refusing an honestly incomplete optional probe would discard the MANDATORY evidence returned beside it (a validation error blocks
 * every admission of the return), so only a contradiction is refused. */
int pc_acq_condition_outcome_proven(pc_acq_condition_result claimed,
    pc_acq_condition_result parsed, int probe_present, int digest_valid,
    unsigned long long probe_bytes, unsigned int process_exit,
    int timed_out, int truncated, int descendants)
{
    const int clean=(process_exit==0U && timed_out==0 && truncated==0 && descendants==0);
    (void)probe_bytes;
    if (process_exit>255U || (timed_out!=0 && timed_out!=1) ||
        (truncated!=0 && truncated!=1) || (descendants!=0 && descendants!=1)) return 0;
    if (probe_present!=0 && probe_present!=1) return 0;
    if (digest_valid!=0 && digest_valid!=1) return 0;
    if (digest_valid && !probe_present) return 0;
    if (claimed==PC_ACQ_CONDITION_RUN || claimed==PC_ACQ_CONDITION_UNMET)
        return clean && digest_valid && parsed==claimed;
    if (claimed!=PC_ACQ_CONDITION_UNDETERMINED) return 0;
    if (probe_present && !digest_valid) return 0;
    if (!clean) return 1;
    return digest_valid && parsed==PC_ACQ_CONDITION_UNDETERMINED;
}

/* Rev6.5 I2C: did the runner complete this conditional item?  The runner appends the item's COND row first and then either runs the
 * copy (its operation row is written when the copy ends) or writes the skip's operation row at once; the probe file may exist
 * before the COND row.  So:
 *   1   COND row and operation row both exist: judge them with the proof rule above;
 *   0   nothing completed the item: no operation row, whether or not a probe, COND row or partial output exists.  The
 *       run stopped before the item finished (a crash, a closed Terminal, an earlier fatal stop).  That is an incomplete return, not
 *       a contradiction: the optional item was not completed;
 *  -1   an operation row without a COND row: the return contradicts itself. */
int pc_acq_condition_reached(int cond_row_present, int op_row_present, int output_present)
{
    (void)output_present; /* Partial output can precede the operation row. */
    if (!op_row_present) return 0;
    return cond_row_present ? 1 : -1;
}

/* R65-01: a terminal-success packet must contain a completed COND+OP pair for every declared
 * conditional item. Incomplete/crashed returns remain incomplete in the base helper. */
int pc_acq_condition_reached_terminal(int cond_row_present, int op_row_present, int output_present, int terminal_success)
{
    int reached=pc_acq_condition_reached(cond_row_present,op_row_present,output_present);
    return (reached==0 && terminal_success) ? -1 : reached;
}

/* ---- Rev6.5 I3B: bounded single-directory manifest record (see the header) ----
 * The target-side observer (PCAcquisitionDirectoryManifest.inc) writes one fixed-form ASCII record.  This strict parser proves the
 * record is complete, well formed, sorted, bounded and bound to the expected directory.  It never reads the filesystem and never
 * decides anything about the science: it states what the record says, and refuses to let an unreadable, failed, capped or otherwise
 * incomplete observation read as a proven absence or a complete listing. */
static int pc_acq_ml_next(const char *b, size_t len, size_t *pos, const char **s, size_t *n)
{
    size_t i=*pos;
    if (i>=len) return 0;
    *s=b+i;
    while (i<len && b[i]!='\n') i++;
    if (i>=len) return 0;   /* the final line must be newline-terminated */
    *n=(size_t)((b+i)-*s);
    *pos=i+1U;
    return 1;
}
static int pc_acq_ml_label(const char *s, size_t n, const char *label, char *val, size_t valcap)
{
    size_t k=strlen(label);
    if (n<k || memcmp(s,label,k)!=0 || n-k>=valcap) return 0;
    memcpy(val,s+k,n-k); val[n-k]=0;
    return 1;
}
static int pc_acq_ml_hex(const char *h, size_t maxbytes, size_t *outlen, unsigned char *out)
{
    size_t n=strlen(h), k;
    if (n==0U || (n&1U) || n/2U>maxbytes) return 0;
    for (k=0U;k<n/2U;k++) {
        int hi=pc_acq_hex_digit((unsigned char)h[2U*k]), lo=pc_acq_hex_digit((unsigned char)h[2U*k+1U]);
        if (hi<0 || lo<0) return 0;
        out[k]=(unsigned char)((hi<<4)|lo);
    }
    if (outlen) *outlen=n/2U;
    return 1;
}
static int pc_acq_ml_mode_octal(const char *m)
{
    const unsigned char *q=(const unsigned char *)m;
    if (*q==0 || strlen(m)>4U) return 0;
    for (;*q;q++) if (*q<'0' || *q>'7') return 0;
    return 1;
}

int pc_acq_manifest_parse(const char *record, size_t length, const char *expected_dir, pc_acq_manifest_summary *out)
{
    static const char *const hdr[] = { "PANTHEON_DIR_MANIFEST_V1", NULL };
    pc_acq_manifest_summary sum;
    const char *s=NULL; size_t n=0U, pos=0U, i;
    char val[2U * PC_ACQ_MANIFEST_PATH_MAX + 1U];
    unsigned long u=0UL;
    unsigned char dir[PC_ACQ_MANIFEST_PATH_MAX+1U], prev[PC_ACQ_MANIFEST_NAME_MAX+1U], cur[PC_ACQ_MANIFEST_NAME_MAX+1U];
    size_t dirlen=0U, prevlen=0U, curlen=0U, explen;
    int havePrev=0, endSeen=0;
    unsigned long listedDeclared=0UL, totalDeclared=0UL, truncDeclared=0UL;
    int totalKnown=0;
    memset(&sum,0,sizeof sum);
    if (out) memset(out,0,sizeof *out);
    if (record==NULL || out==NULL || expected_dir==NULL || length==0U || length>PC_ACQ_MANIFEST_MAX_BYTES) return 0;
    for (i=0U;i<length;i++) {   /* printable ASCII, newline and TAB only: no NUL, CR, escape or high byte anywhere */
        unsigned char c=(unsigned char)record[i];
        if (!(c=='\n' || c=='\t' || (c>=0x20 && c<0x7f))) return 0;
    }
    if (!pc_acq_ml_next(record,length,&pos,&s,&n) || n!=strlen(hdr[0]) || memcmp(s,hdr[0],n)!=0) return 0;
    /* DIR_HEX: exactly the expected directory */
    if (!pc_acq_ml_next(record,length,&pos,&s,&n) || !pc_acq_ml_label(s,n,"DIR_HEX=",val,sizeof val)) return 0;
    explen=strlen(expected_dir);
    if (explen==0U || explen>PC_ACQ_MANIFEST_PATH_MAX || !pc_acq_ml_hex(val,PC_ACQ_MANIFEST_PATH_MAX,&dirlen,dir) ||
        dirlen!=explen || memcmp(dir,expected_dir,explen)!=0) return 0;
    if (!pc_acq_ml_next(record,length,&pos,&s,&n) || !pc_acq_ml_label(s,n,"STATE=",val,sizeof val)) return 0;
    if (strcmp(val,"LISTED")==0) sum.state=PC_ACQ_MANIFEST_LISTED;
    else if (strcmp(val,"ABSENT_PROVEN")==0) sum.state=PC_ACQ_MANIFEST_ABSENT_PROVEN;
    else if (strcmp(val,"NOT_DIRECTORY")==0) sum.state=PC_ACQ_MANIFEST_NOT_DIRECTORY;
    else if (strcmp(val,"UNREADABLE")==0) sum.state=PC_ACQ_MANIFEST_UNREADABLE;
    else if (strcmp(val,"PROBE_FAILED")==0) sum.state=PC_ACQ_MANIFEST_FAILED;
    else return 0;
    if (!pc_acq_ml_next(record,length,&pos,&s,&n) || !pc_acq_ml_label(s,n,"ERRNO=",val,sizeof val)) return 0;
    if (strcmp(val,"-")==0) sum.errno_value=-1L;
    else if (pc_acq_uint_canonical(val,&u) && u<=100000UL) sum.errno_value=(long)u;
    else if (val[0]==0) return 0;
    else return 0;
    if (!pc_acq_ml_next(record,length,&pos,&s,&n) || !pc_acq_ml_label(s,n,"TOTAL=",val,sizeof val)) return 0;
    if (strcmp(val,"-")==0) totalKnown=0; else if (pc_acq_uint_canonical(val,&totalDeclared) && totalDeclared<=10000000UL) totalKnown=1; else return 0;
    if (!pc_acq_ml_next(record,length,&pos,&s,&n) || !pc_acq_ml_label(s,n,"LISTED=",val,sizeof val) ||
        !pc_acq_uint_canonical(val,&listedDeclared) || listedDeclared>PC_ACQ_MANIFEST_MAX_ENTRIES) return 0;
    if (!pc_acq_ml_next(record,length,&pos,&s,&n) || !pc_acq_ml_label(s,n,"TRUNCATED=",val,sizeof val) ||
        !pc_acq_uint_canonical(val,&truncDeclared) || truncDeclared>1UL) return 0;
    /* entries */
    for (;;) {
        char *f[8]; int nf=0; size_t k;
        char line[1200];
        if (!pc_acq_ml_next(record,length,&pos,&s,&n)) return 0;
        if (n==3U && memcmp(s,"END",3)==0) { endSeen=1; break; }
        if (n==0U || n>=sizeof line || s[0]!='E' || n<2U || s[1]!='\t') return 0;
        if (sum.listed>=PC_ACQ_MANIFEST_MAX_ENTRIES) return 0;
        memcpy(line,s,n); line[n]=0;
        f[nf++]=line;
        for (k=0U;k<n;k++) if (line[k]=='\t') { line[k]=0; if (nf>=8) return 0; f[nf++]=line+k+1U; }
        if (nf!=7 || strcmp(f[0],"E")!=0) return 0;
        if (!pc_acq_ml_hex(f[1],PC_ACQ_MANIFEST_NAME_MAX,&curlen,cur)) return 0;
        for (k=0U;k<curlen;k++) if (cur[k]=='/' || cur[k]==0) return 0;
        if (havePrev) {   /* strictly ascending byte order: sorted and duplicate-free */
            size_t m=(prevlen<curlen?prevlen:curlen);
            int c=memcmp(prev,cur,m);
            if (c>0 || (c==0 && prevlen>=curlen)) return 0;
        }
        memcpy(prev,cur,curlen); prevlen=curlen; havePrev=1;
        if (strcmp(f[2],"X")==0) {
            if (strcmp(f[3],"-")!=0 || strcmp(f[4],"-")!=0 || strcmp(f[5],"-")!=0 || strcmp(f[6],"-")!=0) return 0;
            sum.unstatable++;
        } else {
            if (strlen(f[2])!=1U || !strchr("FDLO",f[2][0])) return 0;
            if (!pc_acq_size_canonical(f[3]) || !pc_acq_ml_mode_octal(f[4])) return 0;
            if (f[2][0]=='L') {
                if (strcmp(f[5],"-")!=0) {
                    unsigned char tg[PC_ACQ_MANIFEST_LINK_MAX+1U]; size_t tl=0U;
                    if (!pc_acq_ml_hex(f[5],PC_ACQ_MANIFEST_LINK_MAX,&tl,tg)) return 0;
                    if (strcmp(f[6],"0")!=0 && strcmp(f[6],"1")!=0) return 0;
                    if (strcmp(f[6],"1")==0 && tl!=PC_ACQ_MANIFEST_LINK_MAX) return 0;   /* a cut target is exactly the cap */
                } else if (strcmp(f[6],"0")!=0) return 0;   /* '-' target means an empty target, never cut */
                sum.links++;
            } else {
                if (strcmp(f[5],"-")!=0 || strcmp(f[6],"-")!=0) return 0;
                if (f[2][0]=='F') sum.files++; else if (f[2][0]=='D') sum.directories++; else sum.others++;
            }
        }
        sum.listed++;
    }
    if (!endSeen || pos!=length) return 0;   /* nothing after END */
    /* state-specific consistency */
    if (sum.listed!=listedDeclared) return 0;
    sum.truncated=(int)truncDeclared;
    if (sum.state==PC_ACQ_MANIFEST_LISTED) {
        if (!totalKnown || sum.errno_value!=0L || totalDeclared<sum.listed) return 0;
        if (sum.truncated!=(totalDeclared>sum.listed ? 1 : 0)) return 0;
        if (totalDeclared>PC_ACQ_MANIFEST_MAX_ENTRIES && sum.listed!=PC_ACQ_MANIFEST_MAX_ENTRIES) return 0;
        if (totalDeclared<=PC_ACQ_MANIFEST_MAX_ENTRIES && sum.listed!=totalDeclared) return 0;
        sum.total=(long)totalDeclared;
    } else {
        if (totalKnown || sum.listed!=0U || sum.truncated!=0) return 0;
        sum.total=-1L;
        if (sum.state==PC_ACQ_MANIFEST_ABSENT_PROVEN && !(sum.errno_value==(long)ENOENT || sum.errno_value==(long)ENOTDIR)) return 0;
        if (sum.state==PC_ACQ_MANIFEST_UNREADABLE && !(sum.errno_value==(long)EACCES || sum.errno_value==(long)EPERM)) return 0;
        if (sum.state==PC_ACQ_MANIFEST_NOT_DIRECTORY && sum.errno_value!=0L) return 0;
        if (sum.state==PC_ACQ_MANIFEST_FAILED && (sum.errno_value==(long)EACCES || sum.errno_value==(long)EPERM || sum.errno_value==0L)) return 0;
    }
    *out=sum;
    return 1;
}

/* A complete listing: every name of the directory is in the record (not capped, none unstatable-hidden). */
int pc_acq_manifest_listing_complete(const pc_acq_manifest_summary *m)
{
    return (m!=NULL && m->state==PC_ACQ_MANIFEST_LISTED && !m->truncated) ? 1 : 0;
}
/* The only state that proves absence.  Unreadable, failed, not-a-directory and capped observations never do. */
int pc_acq_manifest_absence_proven(const pc_acq_manifest_summary *m)
{
    return (m!=NULL && m->state==PC_ACQ_MANIFEST_ABSENT_PROVEN) ? 1 : 0;
}
