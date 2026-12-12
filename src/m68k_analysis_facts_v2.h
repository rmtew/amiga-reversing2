#ifndef M68K_ANALYSIS_FACTS_V2_H
#define M68K_ANALYSIS_FACTS_V2_H

#include "m68k_diagnostics.h"
#include "m68k_ir.h"
#include "m68k_object.h"
#include "m68k_render_plan.h"
#include "m68k_source_export.h"

#include <stdint.h>
#include "m68k_fact_ir.h"
#include "m68k_control_graph.h"

/* Opt-in review prototype: explicit current definitions, not a native cache.
 * No bytes, render rows, queue state or pointers survive serialization. */
typedef struct M68kDefinitionSpan {
  uint32_t section_index, offset, size;
} M68kDefinitionSpan;
typedef int (*M68kDefinitionSink)(const M68kFactIR *, const M68kDefinitionSpan *, size_t,
  const M68kLabelRequest *, size_t, void *);
struct M68kRenderSourceSelection;
struct M68kRoutineDependency;
typedef int (*M68kDefinitionSourceSelectionSink)(const struct M68kRenderSourceSelection *, void *);
/* Complete region contribution emitted with the exact fact/request arrays.
 * Occurrence ordinals, not sets or incidental origins, retain multiplicity.
 * The canonical owner/input/engine binding is the enclosing definition IO. */
typedef struct M68kDefinitionOutputOwnership {
  uint32_t version, complete, section, start, end;
  size_t fact_count, label_request_count;
} M68kDefinitionOutputOwnership;
typedef int (*M68kDefinitionOwnershipSink)(const M68kDefinitionOutputOwnership *,void *);
typedef struct M68kDefinitionIO {
  const M68kFactIR *facts;
  const M68kDefinitionSpan *spans;
  size_t span_count;
  const M68kLabelRequest *labels;
  size_t label_count;
  M68kDefinitionSink capture;
  void *user;
  int (*dependencies)(void *, const struct M68kRoutineDependency *);
  uint8_t reconcile_control; /* Explicit root change; never ordinary reopen. */
  uint8_t data_only; /* No executable entry: current data owner, not a guessed root. */
  uint8_t control_output_owned; /* Authenticated unchanged imported control contribution. */
  M68kDefinitionOwnershipSink capture_ownership;
} M68kDefinitionIO;



#define M68K_FACTS_V2_RELOCATION_FAILURE_NONE 0U
#define M68K_FACTS_V2_RELOCATION_FAILURE_INVALID_FIXUP 1U
#define M68K_FACTS_V2_RELOCATION_FAILURE_BAD_WIDTH 2U
#define M68K_FACTS_V2_RELOCATION_FAILURE_PAYLOAD_OUT_OF_DATA 3U
#define M68K_FACTS_V2_RELOCATION_FAILURE_UNSUPPORTED_KIND 4U
#define M68K_FACTS_V2_RELOCATION_FAILURE_TARGET_OUT_OF_RANGE 5U
#define M68K_FACTS_V2_RELOCATION_ANCHOR_NONE 0U
#define M68K_FACTS_V2_RELOCATION_ANCHOR_POSITIVE 1U
#define M68K_FACTS_V2_RELOCATION_ANCHOR_NEGATIVE 2U
#define M68K_FACTS_V2_RELOCATION_ANCHOR_CONTEXT_NONE 0U
#define M68K_FACTS_V2_RELOCATION_ANCHOR_CONTEXT_INSTRUCTION_BYTES 1U
#define M68K_FACTS_V2_RELOCATION_ANCHOR_CONTEXT_DATA_PAYLOAD 2U
#define M68K_FACTS_V2_RELOCATION_ANCHOR_CONTEXT_UNKNOWN 3U
#define M68K_FACTS_V2_RELOCATION_ANCHOR_CONTEXT_BASE_REGISTER 4U
#define M68K_FACTS_V2_CODE_START_REASON_UNKNOWN 0U
#define M68K_FACTS_V2_CODE_START_REASON_SECTION_ENTRY 1U
#define M68K_FACTS_V2_CODE_START_REASON_POLICY_ENTRY_OFFSET 2U
#define M68K_FACTS_V2_CODE_START_REASON_POLICY_ENTRY_POINT 3U
#define M68K_FACTS_V2_CODE_START_REASON_CONTROL_TARGET 4U
#define M68K_FACTS_V2_CODE_START_REASON_FALLTHROUGH 5U
#define M68K_FACTS_V2_CODE_START_REASON_INLINE_RESUME 6U
#define M68K_FACTS_V2_CODE_START_REASON_RUNTIME_VIEW_ENTRY 7U
#define M68K_FACTS_V2_CODE_START_REASON_LINKAGE_API_ENTRY 8U
#define M68K_FACTS_V2_CODE_START_REASON_PLATFORM_LOADSEG_ENTRY 9U
#define M68K_FACTS_V2_CODE_START_REASON_STACK_CONTINUATION 10U
#define M68K_FACTS_V2_CODE_START_REASON_BOUNDARY_API_ENTRY 11U

typedef struct M68kFactsV2Profile {
  double decode_seconds;
  double seed_seconds;
  double fixed_point_seconds;
  double fixed_point_reachable_seconds;
  double fixed_point_reachable_decode_seconds;
  double fixed_point_reachable_validate_seconds;
  double fixed_point_reachable_accept_seconds;
  double fixed_point_reachable_target_seconds;
  double fixed_point_reachable_relocation_seconds;
  double fixed_point_reachable_fallthrough_seconds;
  double fixed_point_index_seconds;
  double fixed_point_required_label_conflict_seconds;
  double fixed_point_opcode_relocation_conflict_seconds;
  double fixed_point_rebuild_accepted_seconds;
  double fixed_point_relocation_anchor_seconds;
  double fixed_point_materialize_labels_seconds;
  double fixed_point_runtime_address_ref_seconds;
  double fixed_point_required_label_materialize_seconds;
  double fixed_point_data_span_seconds;
  double fixed_point_invariant_seconds;
  double render_ir_seconds;
  double render_ir_lookup_seconds;
  double platform_analysis_pass_seconds;
  double platform_analysis_base_slot_seconds;
  double platform_analysis_call_summary_seconds;
  double platform_analysis_typed_ref_seconds;
  double platform_analysis_typed_summary_seconds;
  double platform_analysis_typed_graph_seconds;
  double platform_analysis_typed_flow_seconds;
  double platform_analysis_typed_callback_seconds;
  double source_analysis_typed_target_seconds;
  double source_analysis_build_seconds;
  double source_analysis_finalize_seconds;
  double platform_analysis_call_comment_seconds;
  double platform_analysis_app_slot_seconds;
  double platform_analysis_runtime_data_seconds;
  double platform_analysis_hardware_data_seconds;
  double platform_analysis_generic_data_seconds;
  double render_ir_header_seconds;
  double render_ir_walk_seconds;
  double render_ir_footer_seconds;
  double source_render_seconds;
  uint32_t decoded_candidates;
  uint32_t accepted_instructions;
  uint32_t data_spans;
  uint32_t labels_created;
  uint32_t labels_referenced;
  uint32_t unresolved_labels;
  uint32_t interior_conflicts;
  uint32_t interior_conflicts_resolved_by_demote;
  uint32_t interior_conflicts_unresolved;
  uint32_t relocation_failures;
  uint32_t first_relocation_failure_reason;
  uint32_t first_relocation_failure_section;
  uint32_t first_relocation_failure_offset;
  uint32_t first_relocation_failure_target_section;
  uint32_t first_relocation_failure_width;
  uint32_t first_relocation_failure_raw_value;
  int64_t first_relocation_failure_computed_target;
  uint32_t relocation_anchors;
  uint32_t first_relocation_anchor_kind;
  uint32_t first_relocation_anchor_section;
  uint32_t first_relocation_anchor_offset;
  uint32_t first_relocation_anchor_target_section;
  uint32_t first_relocation_anchor_width;
  uint32_t first_relocation_anchor_platform_record_kind;
  uint32_t first_relocation_anchor_raw_value;
  int64_t first_relocation_anchor_addend;
  uint32_t relocation_anchor_instruction_bytes;
  uint32_t relocation_anchor_data_payloads;
  uint32_t relocation_anchor_unknown_contexts;
  uint32_t unassemblable_hunk_data_relocations;
  uint32_t unassemblable_hunk_base_register_relocations;
  uint32_t first_relocation_anchor_context;
  uint32_t first_relocation_anchor_instruction_offset;
  uint32_t code_start_facts;
  uint32_t code_start_section_entries;
  uint32_t code_start_policy_entry_offsets;
  uint32_t code_start_policy_entry_points;
  uint32_t code_start_control_targets;
  uint32_t code_start_fallthroughs;
  uint32_t code_start_inline_resumes;
  uint32_t code_start_linkage_api_entries;
  uint32_t code_start_platform_loadseg_entries;
  uint32_t code_start_stack_continuations;
  uint32_t code_start_boundary_api_entries;
  uint32_t platform_loadseg_segment_link_accesses;
  uint32_t platform_loadseg_segment_link_bptr_loads;
  uint32_t platform_loadseg_segment_link_resolved_targets;
  uint32_t first_platform_loadseg_segment_link_section;
  uint32_t first_platform_loadseg_segment_link_offset;
  uint32_t first_platform_loadseg_segment_link_target_section;
  uint32_t runtime_address_ranges;
  uint32_t runtime_address_range_conflicts;
  uint32_t table_target_set_limit_hits;
  uint32_t first_table_target_set_limit_section;
  uint32_t first_table_target_set_limit_offset;
  uint32_t first_table_target_set_limit_capacity;
  uint32_t source_quality_diagnostics;
  uint32_t source_quality_blockers;
  uint32_t first_source_quality_diagnostic_kind;
  uint32_t first_source_quality_diagnostic_section;
  uint32_t first_source_quality_diagnostic_offset;
  uint32_t runtime_address_view_starts;
  uint32_t required_instruction_failures;
  uint32_t unsupported_instruction_demotes;
  uint32_t first_required_instruction_failure_section;
  uint32_t first_required_instruction_failure_offset;
  uint32_t first_required_instruction_failure_reason;
  uint32_t first_required_instruction_failure_source_section;
  uint32_t first_required_instruction_failure_source_offset;
  uint32_t first_unsupported_instruction_demote_section;
  uint32_t first_unsupported_instruction_demote_offset;
  uint32_t first_unsupported_instruction_demote_reason;
  uint32_t first_unsupported_instruction_demote_source_section;
  uint32_t first_unsupported_instruction_demote_source_offset;
  uint32_t opcode_relocation_conflicts_resolved_by_demote;
  uint32_t first_opcode_relocation_conflict_section;
  uint32_t first_opcode_relocation_conflict_offset;
  uint32_t first_opcode_relocation_conflict_aux_offset;
  uint32_t queue_iterations;
  uint32_t workflow_arena_peak_used;
  uint32_t workflow_arena_total_blocks;
  uint32_t render_ir_statements;
  uint32_t render_ir_labels;
  uint32_t render_ir_instructions;
  uint32_t render_ir_data_spans;
  uint64_t render_ir_hash;
  uint32_t preview_source_enabled;
  uint32_t preview_source_bytes;
  uint64_t preview_source_hash;
  uint32_t asm_source_enabled;
  uint32_t asm_source_refused;
  uint32_t asm_source_bytes;
  uint32_t asm_source_lines;
  uint32_t asm_source_plan_rows;
  uint32_t asm_source_plan_lines;
  uint32_t asm_source_plan_bytes;
  uint32_t asm_source_relocation_exprs;
  uint32_t asm_source_symbolic_instructions;
  uint32_t asm_source_numeric_runtime_refs;
  uint32_t asm_source_first_numeric_runtime_ref_section;
  uint32_t asm_source_first_numeric_runtime_ref_offset;
  uint32_t asm_source_first_numeric_runtime_ref_target_section;
  uint32_t asm_source_first_numeric_runtime_ref_target_offset;
  uint32_t asm_source_first_numeric_runtime_ref_runtime_address;
  uint32_t platform_base_slot_count;
  uint32_t platform_call_count;
  uint32_t platform_effect_count;
  uint32_t asm_source_lossy_numeric_hunk_relocations;
  uint32_t asm_source_instruction_render_failures;
  uint32_t asm_source_instruction_byte_mismatches;
  uint32_t asm_source_instruction_relocation_failures;
  uint32_t asm_source_relocation_anchor_refusals;
  uint32_t asm_source_unassemblable_hunk_data_relocation_refusals;
  uint32_t asm_source_unassemblable_hunk_base_register_relocation_refusals;
  M68kSourceExportFailureKind asm_source_first_failure_kind;
  uint32_t asm_source_first_failure_section;
  uint32_t asm_source_first_failure_offset;
  uint32_t asm_source_first_failure_aux_offset;
  uint64_t asm_source_hash;
  /* CPU seconds; proof collection is nested within successful discovery. */
  double control_discovery_seconds;
  double control_read_proof_seconds;
  uint32_t control_read_proof_passes;
  uint64_t control_root_provenance_edge_reads;
  uint64_t control_graph_builds;
  uint64_t control_graph_sort_comparisons;
  M68kControlGraphWork control_graph;
  uint64_t control_read_pointer_proofs;
  uint64_t control_read_selector_proofs;
} M68kFactsV2Profile;

typedef int (*M68kFactsV2SourceAnalysisSink)(const M68kSourceAnalysisIR *analysis,
  const M68kRenderEvidenceIR *render_evidence, const M68kFactsV2Profile *profile, void *user);


void m68k_facts_v2_profile_init(M68kFactsV2Profile *profile);
int m68k_facts_v2_collect_profile(const M68kObject *object, const M68kAnalysisPolicy *policy,
  M68kFactsV2Profile *out_profile, M68kDiagSink diagnostics);
int m68k_facts_v2_collect_direct_rebuild_profile(const M68kObject *object, const M68kAnalysisPolicy *policy,
  M68kFactsV2Profile *out_profile, M68kDiagSink diagnostics);
int m68k_facts_v2_render_asm_source_alloc(const M68kObject *object, const M68kAnalysisPolicy *policy,
  char **out_source, M68kFactsV2Profile *out_profile, M68kDiagSink diagnostics);
int m68k_facts_v2_render_asm_source_analysis_profile_alloc(const M68kObject *object,
  const M68kAnalysisPolicy *policy, char **out_source, M68kFactsV2Profile *out_profile,
    M68kSourceAnalysisIR *out_source_analysis, uint8_t fail_on_refused, M68kDiagSink diagnostics);
int m68k_facts_v2_render_asm_source_plan_analysis_profile_alloc(const M68kObject *object,
    const M68kAnalysisPolicy *policy, char **out_source, M68kRenderPlan *out_source_plan,
    M68kFactsV2Profile *out_profile, M68kSourceAnalysisIR *out_source_analysis, uint8_t fail_on_refused,
    M68kDiagSink diagnostics);
int m68k_facts_v2_render_asm_source_plan_analysis_profile_evidence_alloc(const M68kObject *object,
    const M68kAnalysisPolicy *policy, char **out_source, M68kRenderPlan *out_source_plan,
    M68kFactsV2Profile *out_profile, M68kSourceAnalysisIR *out_source_analysis,
    M68kRenderEvidenceIR *out_render_evidence, uint8_t fail_on_refused, M68kDiagSink diagnostics);
/* Finalized semantic layout only: no rendered rows, listing index, or source text. */
int m68k_facts_v2_collect_semantic_render_layout_profile_alloc(const M68kObject *object,
    const M68kAnalysisPolicy *policy, M68kRenderPlan *out_layout, M68kFactsV2Profile *out_profile,
    M68kSourceAnalysisIR *out_source_analysis, M68kRenderEvidenceIR *out_render_evidence,
    uint8_t fail_on_refused, M68kDiagSink diagnostics);
int m68k_facts_v2_visit_asm_source_rows_profile(const M68kObject *object, const M68kAnalysisPolicy *policy,
    M68kFactsV2Profile *out_profile, M68kSourceAnalysisIR *out_source_analysis,
    M68kRenderTransientRowSink sink, void *sink_user, uint8_t fail_on_refused, M68kDiagSink diagnostics);
int m68k_facts_v2_visit_asm_source_rows_with_analysis_profile(const M68kObject *object,
    const M68kAnalysisPolicy *policy, M68kFactsV2Profile *out_profile,
    M68kSourceAnalysisIR *out_source_analysis, M68kFactsV2SourceAnalysisSink analysis_sink,
    void *analysis_sink_user, M68kRenderTransientRowSink row_sink, void *row_sink_user,
    uint8_t fail_on_refused, M68kDiagSink diagnostics);
int m68k_facts_v2_collect_source_analysis_profile(const M68kObject *object,
  const M68kAnalysisPolicy *policy, M68kFactsV2Profile *out_profile,
  M68kSourceAnalysisIR *out_source_analysis, M68kDiagSink diagnostics);
void m68k_facts_v2_free_text(char *text);

int m68k_facts_v2_definition_plan_alloc(const M68kObject *, const M68kAnalysisPolicy *,
  M68kRenderPlan *, M68kFactsV2Profile *, M68kSourceAnalysisIR *, M68kRenderEvidenceIR *,
  const M68kDefinitionIO *, M68kDiagSink);


/* Review-only admission capture through the shared source-selection interface.
 * IO consumers and saved subjects bind the exact native backend identity. */
int m68k_facts_v2_definition_plan_with_selection_sink_alloc(const M68kObject *, const M68kAnalysisPolicy *,
  M68kRenderPlan *, M68kFactsV2Profile *, M68kSourceAnalysisIR *, M68kRenderEvidenceIR *,
  const M68kDefinitionIO *, M68kDefinitionSourceSelectionSink, M68kDiagSink);

/* Recompute source decisions over saved accepted boundaries, without listing
 * text. Explicit reconcile_control additionally replaces root contributions
 * and admits new direct code using the existing queue; unknown effects refuse. */
int m68k_facts_v2_reconcile_definition_plan_alloc(const M68kObject *, const M68kAnalysisPolicy *,
  M68kRenderPlan *, M68kFactsV2Profile *, M68kSourceAnalysisIR *, M68kRenderEvidenceIR *,
  const M68kDefinitionIO *, M68kDefinitionSourceSelectionSink, M68kDiagSink);

typedef struct M68kAcceptedControlBoundary {
  uint32_t version, phase, begin, end, source_entry, runtime_address;
} M68kAcceptedControlBoundary;
int m68k_facts_v2_selected_control(const M68kObject *,const M68kAnalysisPolicy *,
  const M68kDefinitionIO *,uint32_t,uint32_t,const M68kAcceptedControlBoundary *,M68kFactsV2Profile *,uint32_t *,M68kDiagSink);

#endif
