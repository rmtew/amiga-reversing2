#include "m68k_analysis_facts_v2.h"

#include "m68k_decode_ir.h"
#include "m68k_assembler.h"
#include "m68k_bitset.h"
#include "m68k_fact_ir.h"
#include "m68k_ir_codec.h"
#include "m68k_instruction_spec.h"
#include "m68k_parse_util.h"
#include "m68k_render_ir.h"
#include "m68k_render_lookup_internal.h"
#include "m68k_simulator.h"
#include "m68k_source_quality.h"
#include "platform_common.h"
#include "generated/atari_st_vector_runtime.h"
#include "generated/amiga_os_runtime.h"
#include "generated/m68k_cpu_runtime.h"
#include "util_arena.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#define M68K_FACTS_V2_TRACE_UNKNOWN 0U
#define M68K_FACTS_V2_TRACE_CONSTANT 1U
#define M68K_FACTS_V2_TRACE_SOURCE_OFFSET 2U
#define M68K_FACTS_V2_TRACE_RUNTIME_ADDRESS 3U
#define M68K_FACTS_V2_TRACE_TARGET_SET 4U
#define M68K_FACTS_V2_TRACE_WORD_RELATIVE_TABLE 5U
#define M68K_FACTS_V2_TRACE_KEYED_LONG_RELATIVE_TABLE 6U
#define M68K_FACTS_V2_TRACE_LONG_TARGET_TABLE 7U
#define M68K_FACT_RUNTIME_ADDRESS_REF_NO_OPERAND UINT32_MAX
#define M68K_FACTS_V2_TRACE_ABSOLUTE_SLOT_LIMIT 16U
#define M68K_FACTS_V2_TRACE_STACK_SLOT_LIMIT 8U
#define M68K_FACTS_V2_TRACE_STATE_VARIANT_LIMIT 2U

#define M68K_FACTS_V2_TRACE_INDIRECT_STATE_VARIANT_LIMIT 8U
#define M68K_FACTS_V2_TRACE_CONTINUATION_VARIANT 2U
#define M68K_FACTS_V2_TRACE_CONTROL_INPUT_VARIANT 3U
/* Word-relative dispatches may fan out across a large routine cluster; each
   entry is still required to map to an even in-section control target. */
#define M68K_FACTS_V2_WORD_DISPATCH_LOCAL_LIMIT 0x2000
#define M68K_FACTS_V2_WORD_DISPATCH_FAR_BOUNDARY_MIN 0x1000
#define M68K_FACTS_V2_EXTERNAL_RUNTIME_ADDRESS_MIN 0x1000U

static void address_value_table_terminal(M68kAddressValueIR *value, uint8_t terminal_kind,
    const char *reason) {
  if (value == NULL) return;
  value->resolution = terminal_kind == M68K_ADDRESS_VALUE_TERMINAL_INVALID ?
    M68K_ADDRESS_VALUE_RESOLUTION_INVALID_TARGET : M68K_ADDRESS_VALUE_RESOLUTION_UNKNOWN_TARGET;
  value->terminal_kind = terminal_kind;
  value->render_outcome = terminal_kind == M68K_ADDRESS_VALUE_TERMINAL_INVALID ?
    M68K_ADDRESS_VALUE_RENDER_INVALID : M68K_ADDRESS_VALUE_RENDER_NON_SOURCE;
  value->has_target = 0U;
  value->candidate_target_count = 0U;
  if (value->table_origin.has_origin != 0U) {
    value->table_origin.selection_kind = M68K_ADDRESS_VALUE_TABLE_SELECTION_TERMINAL;
    value->table_origin.terminal_kind = terminal_kind;
  }
  if (reason != NULL) snprintf(value->terminal_reason, sizeof(value->terminal_reason), "%s", reason);
}

static M68kSectionAnalysisIR *find_source_analysis_section(M68kSourceAnalysisIR *analysis,
    uint32_t section_index) {
  size_t index;
  if (analysis == NULL) return NULL;
  for (index = 0U; index < analysis->section_count; ++index)
    if (analysis->sections[index].section_index == section_index) return &analysis->sections[index];
  return NULL;
}

static M68kTableDescriptorIR *find_table_descriptor_for_address_value(M68kSourceAnalysisIR *analysis,
    const M68kAddressValueTableOriginIR *origin) {
  size_t descriptor_index;
  M68kTableDescriptorIR *match = NULL;
  M68kSectionAnalysisIR *section;
  if (analysis == NULL || origin == NULL || origin->has_origin == 0U) return NULL;
  section = find_source_analysis_section(analysis, origin->table_section_index);
  if (section == NULL) return NULL;
  for (descriptor_index = 0U; descriptor_index < section->table_descriptor_count; ++descriptor_index) {
    M68kTableDescriptorIR *descriptor = &section->table_descriptors[descriptor_index];
    if (descriptor->start_offset != origin->table_start_offset ||
        descriptor->consumer_section_index != origin->consumer_section_index ||
        descriptor->consumer_offset != origin->consumer_offset) continue;
    if (match != NULL) return NULL;
    match = descriptor;
  }
  return match;
}

M68kTableEntryIR *m68k_source_analysis_table_entry_for_origin(M68kSourceAnalysisIR *analysis,
    const M68kAddressValueTableOriginIR *origin, uint32_t entry_index) {
  size_t entry_cursor;
  M68kSectionAnalysisIR *section;
  if (analysis == NULL || origin == NULL) return NULL;
  section = find_source_analysis_section(analysis, origin->table_section_index);
  if (section == NULL) return NULL;
  for (entry_cursor = 0U; entry_cursor < section->table_entry_count; ++entry_cursor) {
    M68kTableEntryIR *entry = &section->table_entries[entry_cursor];
    if (entry->table_start_offset == origin->table_start_offset && entry->entry_index == entry_index)
      return entry;
  }
  return NULL;
}

static const M68kDataReferenceIR *find_table_entry_data_reference(M68kSourceAnalysisIR *analysis,
    const M68kAddressValueTableOriginIR *origin, const M68kTableEntryIR *entry) {
  size_t reference_index;
  M68kSectionAnalysisIR *section;
  if (analysis == NULL || origin == NULL || entry == NULL) return NULL;
  section = find_source_analysis_section(analysis, origin->table_section_index);
  if (section == NULL) return NULL;
  for (reference_index = 0U; reference_index < section->data_reference_count; ++reference_index) {
    const M68kDataReferenceIR *reference = &section->data_references[reference_index];
    if (reference->source_kind == M68K_DATA_REFERENCE_SOURCE_TABLE_ENTRY &&
        reference->table_start_offset == origin->table_start_offset &&
        reference->table_entry_index == entry->entry_index &&
        reference->source_offset == entry->entry_offset) return reference;
  }
  return NULL;
}

static int table_entries_have_compatible_pointee_contract(M68kSourceAnalysisIR *analysis,
    const M68kAddressValueTableOriginIR *origin, const M68kTableEntryIR *first,
    const M68kTableEntryIR *candidate) {
  const M68kDataReferenceIR *first_reference;
  const M68kDataReferenceIR *candidate_reference;
  if (first == NULL || candidate == NULL) return 0;
  if (first->table_kind_id != candidate->table_kind_id ||
      first->source_pattern_id != candidate->source_pattern_id) return 0;
  first_reference = find_table_entry_data_reference(analysis, origin, first);
  candidate_reference = find_table_entry_data_reference(analysis, origin, candidate);
  if ((first_reference == NULL) != (candidate_reference == NULL)) return 0;
  if (first_reference != NULL && candidate_reference != NULL &&
      (first_reference->target_kind != candidate_reference->target_kind ||
       first_reference->target_role_flags != candidate_reference->target_role_flags ||
       first_reference->target_table_kind_id != candidate_reference->target_table_kind_id ||
       first_reference->target_source_pattern_id != candidate_reference->target_source_pattern_id)) return 0;
  return 1;
}

static M68kAddressValueIR *find_address_value_by_id(M68kSectionAnalysisIR *section,
    uint32_t id) {
  size_t index;
  if (section == NULL || id == 0U) return NULL;
  for (index = 0U; index < section->address_value_count; ++index)
    if (section->address_values[index].id == id) return &section->address_values[index];
  return NULL;
}

static M68kAddressExpressionIR *find_indexed_table_expression_for_descriptor(
    M68kSourceAnalysisIR *analysis, const M68kTableDescriptorIR *descriptor,
    uint32_t table_section_index, uint8_t operand_index) {
  size_t expression_index;
  M68kAddressExpressionIR *match = NULL;
  M68kSectionAnalysisIR *section;
  if (analysis == NULL || descriptor == NULL || descriptor->consumer_section_index == UINT32_MAX)
    return NULL;
  section = find_source_analysis_section(analysis, descriptor->consumer_section_index);
  if (section == NULL) return NULL;
  for (expression_index = 0U; expression_index < section->address_expression_count;
      ++expression_index) {
    M68kAddressExpressionIR *expression = &section->address_expressions[expression_index];
    if (expression->kind == M68K_ADDRESS_EXPRESSION_INDEXED_TABLE &&
        expression->consumer_section_index == descriptor->consumer_section_index &&
        expression->consumer_offset == descriptor->consumer_offset &&
        expression->base_section_index == table_section_index &&
        expression->base_offset == descriptor->start_offset &&
        expression->operand_index == operand_index) {
      if (match != NULL) return NULL;
      match = expression;
    }
  }
  return match;
}


/* Use the same canonical source-record view as register transfer. Compact
 * packed arrays are intentional typed owners, not contradictory scalar leaves. */
int m68k_source_analysis_entry_pointee_contract(M68kSourceAnalysisIR *analysis,
    const M68kTableEntryIR *entry, const char *type_name, uint16_t *out_type, const char **reason) {
  const char *unused_reason = NULL;
  if (out_type) *out_type = AMIGA_OS_STRUCT_ID_NONE;
  if (!analysis || !entry || !type_name || !type_name[0]) return 0;
  if (!reason) reason = &unused_reason;
  const M68kAnalysisPolicy *policy = &analysis->policy;
  M68kSectionAnalysisIR *section = find_source_analysis_section(analysis, entry->target_section_index);
  const M68kAnalysisCustomStruct *actual, *parent;
  uint16_t conflict, id;
  int32_t cursor;
  *reason = "missing, conflicting or interior source-record view";
  id = m68k_policy_source_struct_at(policy, entry->target_section_index, entry->target_offset,
    NULL, NULL, &cursor, &conflict);
  if (conflict != AMIGA_OS_STRUCT_ID_NONE || cursor || id < M68K_ANALYSIS_CUSTOM_STRUCT_ID_BASE ||
      (uint32_t)id - M68K_ANALYSIS_CUSTOM_STRUCT_ID_BASE >= policy->custom_struct_count) return 0;
  actual = &policy->custom_structs[id - M68K_ANALYSIS_CUSTOM_STRUCT_ID_BASE];
  *reason = "source-record view exceeds the source image";
  if (!section || !actual->size || entry->target_offset > section->section_size ||
      actual->size > section->section_size - entry->target_offset) return 0;
  *reason = "source-record view overlaps code or a conflict";
  for (size_t i = 0U; i < section->range_ownership_count; ++i) {
    const M68kRangeOwnershipIR *range = &section->range_ownerships[i];
    if (range->start_offset < entry->target_offset + actual->size && range->end_offset > entry->target_offset &&
        (range->conflict_state || (range->status == M68K_RANGE_OWNERSHIP_STATUS_ACCEPTED &&
          range->kind == M68K_RANGE_OWNERSHIP_CODE))) return 0;
  }
  *reason = "source-record type is incompatible with the pointee contract";
  parent = actual;
  for (uint16_t depth = 0U; parent && depth <= policy->custom_struct_count; ++depth) {
    if (!strcmp(parent->name, type_name)) { if (out_type) *out_type = id; return 1; }
    /* Validated custom inheritance keeps the parent at record offset zero.
     * base_offset bounds the child's own fields; it does not displace the
     * inherited prefix. */
    parent = m68k_analysis_policy_custom_struct_parent(policy, parent);
  }
  return 0;
}

/* A native loop envelope resolves a type domain independently of numeric
 * pointer packets. Every entry in the envelope is validated; no prefix is
 * retained and the exact-candidate limit is untouched. */
static int bind_source_pointer_loop_type_domain(M68kSourceAnalysisIR *analysis,
    M68kAddressValueIR *value, const M68kTableDescriptorIR *descriptor) {
  uint32_t minimum, maximum;
  if (value->table_origin.selection_kind != M68K_ADDRESS_VALUE_TABLE_SELECTION_SINGLETON ||
      value->table_origin.entry_index != UINT32_MAX || value->table_origin.address_expression_id ||
      !value->pointee_struct_name[0] || value->resolution == M68K_ADDRESS_VALUE_RESOLUTION_TYPE_CONFLICT ||
      value->resolution == M68K_ADDRESS_VALUE_RESOLUTION_CANDIDATE_OVERFLOW || descriptor->status != M68K_RANGE_OWNERSHIP_STATUS_ACCEPTED ||
      !m68k_ir_source_analysis_pointer_loop_domain(analysis, value, &minimum, &maximum)) return 0;
  if (maximum / 4U >= descriptor->entry_count) {
    address_value_table_terminal(value, M68K_ADDRESS_VALUE_TERMINAL_INVALID,
      "source cursor envelope exceeds the table owner");
    return 1;
  }
  for (uint32_t index = minimum / 4U; index <= maximum / 4U; ++index) {
    const M68kTableEntryIR *entry = m68k_source_analysis_table_entry_for_origin(analysis, &value->table_origin, index);
    const char *reason = "null, unresolved or unowned table entry";
    if (!entry || !entry->raw_value || !entry->has_target || entry->conflict_state ||
        entry->target_status != M68K_TABLE_ENTRY_TARGET_STATUS_ACCEPTED_TARGET ||
        !m68k_source_analysis_entry_pointee_contract(analysis, entry, value->pointee_struct_name, NULL, &reason)) {
      address_value_table_terminal(value, M68K_ADDRESS_VALUE_TERMINAL_NO_PROVEN_TRANSFER_CONTRACT, NULL);
      snprintf(value->terminal_reason, sizeof(value->terminal_reason), "source cursor entry %u: %s", index, reason);
      return 1;
    }
  }
  value->table_origin.selection_kind = M68K_ADDRESS_VALUE_TABLE_SELECTION_BOUNDED_SOURCE_CURSOR;
  value->table_origin.index_min = minimum; value->table_origin.index_max = maximum;
  value->table_origin.terminal_kind = M68K_ADDRESS_VALUE_TERMINAL_TYPE_DOMAIN;
  value->resolution = M68K_ADDRESS_VALUE_RESOLUTION_TYPE_DOMAIN;
  value->terminal_kind = M68K_ADDRESS_VALUE_TERMINAL_TYPE_DOMAIN;
  value->has_target = value->has_source_expression = value->candidate_target_count = 0U;
  memset(value->candidate_source_values, 0, sizeof(value->candidate_source_values));
  memset(value->candidate_target_section_indices, 0, sizeof(value->candidate_target_section_indices));
  memset(value->candidate_target_offsets, 0, sizeof(value->candidate_target_offsets));
  value->render_outcome = M68K_ADDRESS_VALUE_RENDER_NON_SOURCE;
  value->review_class = M68K_ADDRESS_VALUE_REVIEW_FIXTURE_POSITIVE;
  snprintf(value->terminal_reason, sizeof(value->terminal_reason), "%s",
    "validated source cursor type domain; numeric selection not resolved");
  return 1;
}

int m68k_source_analysis_bind_address_value_table_contracts(M68kSourceAnalysisIR *analysis) {
  size_t section_index, value_index;
  if (analysis == NULL) return 0;
  for (section_index = 0U; section_index < analysis->section_count; ++section_index) {
    M68kSectionAnalysisIR *section = &analysis->sections[section_index];
    for (value_index = 0U; value_index < section->address_value_count; ++value_index) {
      M68kAddressValueIR *value = &section->address_values[value_index];
      M68kTableDescriptorIR *descriptor;
      M68kAddressExpressionIR *expression;
      uint32_t entry_index, first_index, last_index;
      uint32_t entry_stride = 4U;
      uint32_t candidate_count = 0U;
      if (value->table_origin.has_origin == 0U) continue;
      /* Callback contracts share table identity, but do not represent a
       * pointer-table selection for the renderer.  Their callable summary
       * owns entry validation and effect intersection. */
      if (value->table_origin.selection_kind == M68K_ADDRESS_VALUE_TABLE_SELECTION_NONE)
        continue;
      descriptor = find_table_descriptor_for_address_value(analysis, &value->table_origin);
      if (descriptor == NULL || descriptor->table_kind_id != M68K_ANALYSIS_TABLE_KIND_POINTER ||
          descriptor->entry_size != 4U || descriptor->entry_count == 0U || descriptor->conflict_state != 0U) {
        address_value_table_terminal(value, M68K_ADDRESS_VALUE_TERMINAL_NO_PROVEN_TRANSFER_CONTRACT,
          "table descriptor contract is missing or incompatible");
        continue;
      }
      if (bind_source_pointer_loop_type_domain(analysis, value, descriptor)) continue;
      if (value->table_origin.selection_kind == M68K_ADDRESS_VALUE_TABLE_SELECTION_FINITE) {
        expression = find_indexed_table_expression_for_descriptor(analysis, descriptor,
          value->table_origin.table_section_index, value->producer_operand_index);
        if (expression == NULL || expression->element_stride == 0U ||
            (value->table_origin.address_expression_id != 0U &&
             value->table_origin.address_expression_id != expression->id)) {
          address_value_table_terminal(value, M68K_ADDRESS_VALUE_TERMINAL_NO_PROVEN_TRANSFER_CONTRACT,
            "table origin does not identify one exact indexed expression");
          continue;
        }
        value->table_origin.address_expression_id = expression->id;
        entry_stride = expression->element_stride;
      } else if (value->table_origin.address_expression_id != 0U) {
        expression = find_indexed_table_expression_for_descriptor(analysis, descriptor,
          value->table_origin.table_section_index, value->producer_operand_index);
        if (expression == NULL || expression->id != value->table_origin.address_expression_id ||
            expression->element_stride == 0U) {
          address_value_table_terminal(value, M68K_ADDRESS_VALUE_TERMINAL_NO_PROVEN_TRANSFER_CONTRACT,
            "table origin has a mismatched indexed expression identity");
          continue;
        }
        entry_stride = expression->element_stride;
      }
      if (value->table_origin.selection_kind == M68K_ADDRESS_VALUE_TABLE_SELECTION_SINGLETON) {
        entry_index = value->table_origin.entry_index;
        if (entry_index == UINT32_MAX || entry_index >= descriptor->entry_count) {
          address_value_table_terminal(value, M68K_ADDRESS_VALUE_TERMINAL_INVALID,
            "table singleton is outside the proven descriptor bounds");
          continue;
        }
        {
          M68kTableEntryIR *entry = m68k_source_analysis_table_entry_for_origin(analysis, &value->table_origin, entry_index);
          if (entry == NULL || entry->raw_value == 0U || entry->has_target == 0U ||
              entry->target_status != M68K_TABLE_ENTRY_TARGET_STATUS_ACCEPTED_TARGET) {
            address_value_table_terminal(value, entry != NULL && entry->raw_value == 0U ?
              M68K_ADDRESS_VALUE_TERMINAL_INVALID : M68K_ADDRESS_VALUE_TERMINAL_NO_PROVEN_TRANSFER_CONTRACT,
              entry != NULL && entry->raw_value == 0U ? "table entry is null" :
              "table singleton target is not source-owned");
            continue;
          }
          value->has_target = 1U;
          value->target_section_index = entry->target_section_index;
          value->target_offset = entry->target_offset;
          value->candidate_target_count = 1U;
          value->candidate_source_values[0] = entry->raw_value;
          value->candidate_target_section_indices[0] = entry->target_section_index;
          value->candidate_target_offsets[0] = entry->target_offset;
          value->resolution = M68K_ADDRESS_VALUE_RESOLUTION_RESOLVED;
          value->terminal_kind = M68K_ADDRESS_VALUE_TERMINAL_RESOLVED;
          value->table_origin.terminal_kind = M68K_ADDRESS_VALUE_TERMINAL_RESOLVED;
          /* Resolving the loaded value does not put that value literally in
           * a register-indirect producer operand. Its directory entry remains
           * symbolic data; only a proven producer/indexed expression is an
           * inline source-expression obligation for this address value. */
          value->has_source_expression = value->table_origin.address_expression_id != 0U ||
            value->origin_kind == M68K_PLATFORM_TYPE_PROVENANCE_IMMEDIATE;
          value->render_outcome = value->has_source_expression ?
            M68K_ADDRESS_VALUE_RENDER_SYMBOLIC : M68K_ADDRESS_VALUE_RENDER_NON_SOURCE;
          value->review_class = M68K_ADDRESS_VALUE_REVIEW_FIXTURE_POSITIVE;
          snprintf(value->terminal_reason, sizeof(value->terminal_reason), "%s",
            value->has_source_expression ? "validated table singleton access" :
              "validated table singleton; no inline value operand");
        }
      } else if (value->table_origin.selection_kind == M68K_ADDRESS_VALUE_TABLE_SELECTION_FINITE) {
        if (value->table_origin.index_max < value->table_origin.index_min ||
            value->table_origin.index_min % entry_stride != 0U ||
            value->table_origin.index_max % entry_stride != 0U) {
          address_value_table_terminal(value, M68K_ADDRESS_VALUE_TERMINAL_INVALID,
            "table selection domain is not representable at the declared entry stride");
          continue;
        }
        first_index = value->table_origin.index_min / entry_stride;
        last_index = value->table_origin.index_max / entry_stride;
        if (last_index < first_index || last_index >= descriptor->entry_count ||
            last_index - first_index + 1U > M68K_ADDRESS_VALUE_CANDIDATE_LIMIT) {
          address_value_table_terminal(value, M68K_ADDRESS_VALUE_TERMINAL_UNREPRESENTABLE,
            "table selection exceeds the bounded candidate representation");
          continue;
        }
        M68kTableEntryIR *first_entry = NULL;
        uint32_t existing_candidate_count = value->candidate_target_count;
        if (existing_candidate_count > last_index - first_index + 1U) {
          address_value_table_terminal(value, M68K_ADDRESS_VALUE_TERMINAL_NO_PROVEN_TRANSFER_CONTRACT,
            "table candidate facts exceed the canonical selection");
          continue;
        }
        for (entry_index = first_index; entry_index <= last_index; ++entry_index) {
          M68kTableEntryIR *entry = m68k_source_analysis_table_entry_for_origin(analysis, &value->table_origin, entry_index);
          if (entry == NULL || entry->raw_value == 0U || entry->has_target == 0U ||
              entry->target_status != M68K_TABLE_ENTRY_TARGET_STATUS_ACCEPTED_TARGET) {
            address_value_table_terminal(value, entry != NULL && entry->raw_value == 0U ?
              M68K_ADDRESS_VALUE_TERMINAL_INVALID : M68K_ADDRESS_VALUE_TERMINAL_NO_PROVEN_TRANSFER_CONTRACT,
              entry != NULL && entry->raw_value == 0U ? "table selection contains a null entry" :
              "table selection contains an unowned or unresolved entry");
            break;
          }
          if (first_entry == NULL) first_entry = entry;
          else if (!table_entries_have_compatible_pointee_contract(analysis, &value->table_origin,
              first_entry, entry)) {
            address_value_table_terminal(value, M68K_ADDRESS_VALUE_TERMINAL_AMBIGUOUS,
              "table selection contains heterogeneous pointee contracts");
            break;
          }
          if (candidate_count < existing_candidate_count) {
            if (value->candidate_source_values[candidate_count] != entry->raw_value) {
              address_value_table_terminal(value, M68K_ADDRESS_VALUE_TERMINAL_NO_PROVEN_TRANSFER_CONTRACT,
                "table candidate raw value disagrees with the canonical entry fact");
              break;
            }
            value->candidate_target_section_indices[candidate_count] = entry->target_section_index;
            value->candidate_target_offsets[candidate_count] = entry->target_offset;
          } else {
            value->candidate_source_values[candidate_count] = entry->raw_value;
          }
          value->candidate_target_section_indices[candidate_count] = entry->target_section_index;
          value->candidate_target_offsets[candidate_count] = entry->target_offset;
          ++candidate_count;
        }
        if (candidate_count == last_index - first_index + 1U) {
          value->candidate_target_count = (uint8_t)candidate_count;
          value->resolution = candidate_count > 1U ? M68K_ADDRESS_VALUE_RESOLUTION_FINITE_CANDIDATE_TARGETS :
            M68K_ADDRESS_VALUE_RESOLUTION_RESOLVED;
          value->terminal_kind = candidate_count > 1U ? M68K_ADDRESS_VALUE_TERMINAL_AMBIGUOUS :
            M68K_ADDRESS_VALUE_TERMINAL_RESOLVED;
          value->table_origin.terminal_kind = value->terminal_kind;
          value->has_source_expression = 1U;
          value->render_outcome = M68K_ADDRESS_VALUE_RENDER_SYMBOLIC;
          value->review_class = M68K_ADDRESS_VALUE_REVIEW_FIXTURE_POSITIVE;
          snprintf(value->terminal_reason, sizeof(value->terminal_reason), "%s",
            candidate_count > 1U ? "validated finite homogeneous table access" :
            "validated table access");
        }
      }
    }
  }
  return 0;
}

typedef struct M68kFactsV2TraceValue {
  uint8_t kind;
  uint8_t has_table_base_address;
  uint8_t has_origin;
  uint8_t is_continuation;
  uint16_t origin_operand_index;
  uint8_t word_sign_extended; /* occupies existing alignment padding */
  size_t section_index;
  uint32_t value;
  uint32_t table_base_address;
  size_t origin_section_index;
  uint32_t origin_offset;
  uint32_t code_start_reason;
  uint32_t target_count;
  const uint32_t *targets;
} M68kFactsV2TraceValue;

typedef struct M68kFactsV2AbsoluteSlot {
  uint8_t used;
  uint8_t reserved[3];
  uint32_t address;
  M68kFactsV2TraceValue value;
} M68kFactsV2AbsoluteSlot;

typedef struct M68kFactsV2StackSlot {
  uint8_t used;
  uint8_t reserved[3];
  uint32_t displacement;
  M68kFactsV2TraceValue value;
} M68kFactsV2StackSlot;

#define M68K_RECEIVER_VALUE_LIMIT M68K_CONTROL_POINTER_READ_CELL_LIMIT
typedef struct M68kRuntimeAddressSpace M68kRuntimeAddressSpace;
typedef struct M68kReceiverContext M68kReceiverContext;
typedef struct M68kReceiverValues { uint32_t count, offsets[M68K_RECEIVER_VALUE_LIMIT], definitions[M68K_RECEIVER_VALUE_LIMIT]; } M68kReceiverValues;
static M68kReceiverContext *receiver_context_create(const M68kDecodeSectionIR *, const M68kFactIR *,
  const M68kRuntimeAddressSpace *, const M68kAnalysisPolicy *, const uint8_t *, Arena *);
static void receiver_context_set_source_reads(M68kReceiverContext *,const M68kControlPointerReadProof *,size_t,const M68kControlWordSelectorProof *,size_t);
static int receiver_field_slots(M68kReceiverContext *, const M68kDecodeCandidate *, size_t, M68kReceiverValues *);
static int receiver_value_not_locally_contradicted(M68kReceiverContext *,const uint8_t *,const M68kDecodeCandidate *,uint32_t,uint32_t);
static int receiver_field_slot_entry_witness(M68kReceiverContext *,const M68kDecodeCandidate *,size_t,M68kReceiverValues *);
static int receiver_proven_source_slots(M68kReceiverContext *,const M68kDecodeCandidate *,size_t,M68kReceiverValues *);
static int receiver_control_slots(M68kReceiverContext *, const M68kDecodeCandidate *, M68kReceiverValues *);
static int receiver_store_values(M68kReceiverContext *, const M68kDecodeCandidate *, M68kReceiverValues *);
static int receiver_value_owner_slots(M68kReceiverContext *, const M68kDecodeCandidate *, uint32_t, M68kReceiverValues *);

typedef struct M68kFactsV2CallbackFieldTarget {
  size_t section_index;
  uint32_t store_offset;
  uint32_t storage_offset;
  uint8_t has_runtime_address;
  uint32_t runtime_address;
  M68kFactsV2TraceValue target;
} M68kFactsV2CallbackFieldTarget;

typedef struct M68kCallbackConsumedCell {size_t section_index;uint32_t offset;} M68kCallbackConsumedCell;

typedef struct M68kFactsV2CallbackFieldTargets {
  M68kFactsV2CallbackFieldTarget *items;
  size_t count;
  size_t capacity;
  uint8_t **entry_boundaries;
  M68kReceiverContext **receivers;
  const M68kAnalysisPolicy *policy;
  M68kCallbackConsumedCell *consumed;
  size_t consumed_count,consumed_capacity;
} M68kFactsV2CallbackFieldTargets;

typedef struct M68kFactsV2TraceState {
  /* Entry lineage only: not a guarantee that copied memory remains intact. */
  uint8_t established_entry_lineage;
  /* Legacy values surviving a call are not proved callback inputs. */
  uint8_t call_exposed_address_registers;
  uint8_t call_exposed_data_registers;
  /* Controller configuration is scalar memory state, never handler registers. */
  uint8_t vector_selection_known;
  uint8_t vector_selection;
  M68kFactsV2TraceValue d[8];
  M68kFactsV2TraceValue a[8];
  uint32_t d_low16_known;
  uint32_t d_low16_has_origin;
  uint16_t d_low16[8];
  uint32_t d_low16_origin_offset[8];
  M68kFactsV2AbsoluteSlot absolute_slots[M68K_FACTS_V2_TRACE_ABSOLUTE_SLOT_LIMIT];
  M68kFactsV2StackSlot stack_slots[M68K_FACTS_V2_TRACE_STACK_SLOT_LIMIT];
  uint8_t reglist_copy_valid;
  uint8_t reglist_copy_width;
  uint16_t reglist_copy_mask;
  size_t reglist_copy_section_index;
  uint32_t reglist_copy_offset;
  uint32_t reglist_copy_size;
  uint8_t copied_entry_valid;
  uint8_t copied_entry_dest_reg;
  size_t copied_entry_section_index;
  uint32_t copied_entry_source_offset;
  uint32_t copied_entry_size;
} M68kFactsV2TraceState;

typedef struct M68kFactsV2WorkItem {
  size_t section_index;
  uint32_t offset;
  uint32_t reason;
  size_t source_section_index;
  uint32_t source_offset;
  uint8_t confidence;
  uint8_t has_runtime_address;
  uint8_t allow_trace_variant;
  uint8_t reserved[1];
  uint32_t runtime_address;
  M68kFactsV2TraceState trace_state;
} M68kFactsV2WorkItem;

typedef struct M68kFactsV2WorkQueue {
  Arena *arena;
  uint8_t owns_arena;
  M68kFactsV2WorkItem *items;
  size_t *stateful_next;
  size_t count;
  size_t capacity;
  size_t stateful_next_capacity;
  size_t cursor;
  size_t section_count;
  uint8_t **queued_confidence;
  size_t **stateful_heads;
  uint32_t *extents;
} M68kFactsV2WorkQueue;

typedef struct M68kFactsV2RelocationFailure {
  uint32_t reason;
  uint32_t anchor_kind;
  uint32_t section;
  uint32_t offset;
  uint32_t target_section;
  uint32_t width;
  uint32_t platform_record_kind;
  uint32_t raw_value;
  int64_t computed_target;
} M68kFactsV2RelocationFailure;

typedef struct M68kFactsV2TableBaseRef {
  uint8_t valid;
  uint8_t has_origin;
  size_t origin_section_index;
  uint32_t origin_offset;
  size_t origin_operand_index;
  uint32_t table_offset;
  uint32_t base_runtime_address;
} M68kFactsV2TableBaseRef;

typedef struct M68kFactsV2RelocationLookup {
  size_t section_count;
  size_t **indices;
  uint32_t *extents;
} M68kFactsV2RelocationLookup;

typedef struct M68kFactsV2LabelLookup {
  Arena *arena;
  size_t section_count;
  uint8_t **labels;
  uint8_t **confidences;
  uint32_t *extents;
  M68kAnalysisLabelPoint *points;
  size_t point_count;
  size_t point_capacity;
} M68kFactsV2LabelLookup;

typedef struct M68kAcceptedSectionIndex {
  const M68kDecodeCandidate **candidates;
  size_t count;
} M68kAcceptedSectionIndex;

typedef struct M68kAcceptedCandidateIndex {
  Arena *arena;
  ArenaMark mark;
  uint8_t has_mark;
  uint8_t reserved[7];
  M68kAcceptedSectionIndex *sections;
  size_t section_count;
} M68kAcceptedCandidateIndex;

typedef struct M68kRuntimeAddressRange {
  size_t section_index;
  uint32_t source_offset;
  uint32_t runtime_address;
  uint32_t size;
  uint8_t kind;
  uint8_t confidence;
  uint8_t reserved[2];
} M68kRuntimeAddressRange;

typedef struct M68kRuntimeAddressSpace {
  Arena *arena;
  M68kRuntimeAddressRange *ranges;
  size_t count;
  size_t capacity;
} M68kRuntimeAddressSpace;

typedef struct M68kFactsV2Workflow {
  Arena *arena;
  M68kRenderIRPreview *render_preview;
} M68kFactsV2Workflow;

static int append_violation_fact(M68kFactIR *facts, size_t section_index, uint32_t source_offset,
  uint32_t target_offset);
static int append_violation_fact_with_reason(M68kFactIR *facts, size_t section_index, uint32_t source_offset,
  uint32_t target_offset, uint32_t reason, size_t reason_source_section_index, uint32_t reason_source_offset);
static int append_runtime_address_ref_fact(M68kFactIR *facts, size_t section_index, uint32_t source_offset,
  size_t operand_index, uint32_t target_offset, uint32_t runtime_address, uint8_t confidence);
static int append_runtime_address_ref_fact_with_sink(M68kFactIR *facts, size_t section_index,
  uint32_t source_offset, size_t operand_index, uint32_t target_offset, uint32_t runtime_address,
  uint32_t sink_address, uint8_t confidence);
static int append_external_runtime_address_ref_fact(M68kFactIR *facts, size_t section_index,
  uint32_t source_offset, size_t operand_index, uint32_t runtime_address, uint32_t sink_address,
  size_t sink_source_section_index, uint32_t sink_source_offset, uint8_t confidence);
static int append_platform_media_transfer_fact(M68kFactIR *facts, size_t section_index, uint32_t offset,
  size_t path_section_index, uint32_t path_offset, uint32_t destination_address, uint32_t source_size,
  uint8_t source_kind, uint8_t confidence);
static int append_relocation_anchor_fact(M68kFactIR *facts, const M68kFixup *fixup,
  const M68kFactsV2RelocationFailure *anchor);
static void trace_value_set_unknown(M68kFactsV2TraceValue *value);
static void trace_value_set_constant(M68kFactsV2TraceValue *value, uint32_t constant);
static void trace_value_set_constant_with_origin(M68kFactsV2TraceValue *value, uint32_t constant,
  size_t section_index, uint32_t offset, size_t operand_index);
static void trace_value_set_source_offset_with_reason(M68kFactsV2TraceValue *value, size_t section_index,
  uint32_t offset, uint32_t code_start_reason);
static int trace_value_from_candidate_source(size_t section_index, const M68kDecodeSectionIR *section,
  const M68kDecodeCandidate *candidate, size_t operand_index, const M68kFactsV2TraceState *state,
  M68kFactsV2TraceValue *out_value);
static int trace_value_to_table_storage_offset(const M68kFactsV2TraceValue *value,
  const M68kRuntimeAddressSpace *runtime_addresses, size_t section_index, uint32_t section_size,
  uint32_t *out_offset);
static int trace_state_operand_storage_offset(const M68kRuntimeAddressSpace *runtime_addresses,
  size_t section_index, const M68kDecodeSectionIR *section, const M68kDecodeCandidate *candidate,
  const M68kFactsV2TraceState *state, size_t operand_index, uint32_t *out_offset);
static int candidate_operand_data_target_offset(const M68kDecodeCandidate *candidate, size_t operand_index,
  size_t section_index, uint32_t *out_offset);
#define M68K_RECORD_DISPATCH_LIMIT 128U
typedef struct M68kRecordDispatchProbe {
  uint32_t table_offset, table_size, entry_count, entry_size;
  uint8_t refusal_reason, counted;
  uint32_t targets[M68K_RECORD_DISPATCH_LIMIT];
  uint32_t runtime_targets[M68K_RECORD_DISPATCH_LIMIT];
} M68kRecordDispatchProbe;
typedef struct M68kStagedRecordProbe {
  M68kRecordDispatchProbe initial;
  uint32_t producer, staging_slot, writer, record_root, record_modulus, record_field;
} M68kStagedRecordProbe;
static int probe_staged_record_dispatch(M68kDecodeIR *, const M68kAnalysisPolicy *,
  const M68kRuntimeAddressSpace *, uint8_t **, uint8_t **, size_t,
  const M68kDecodeCandidate *, uint8_t, M68kStagedRecordProbe *);
static int probe_initial_record_dispatch(M68kDecodeIR *, const M68kAnalysisPolicy *, const M68kRuntimeAddressSpace *,
  uint8_t **, uint8_t **, size_t, const M68kDecodeCandidate *, uint8_t, M68kRecordDispatchProbe *);
static int candidate_reencodes_exactly(const M68kDecodeSectionIR *, const M68kDecodeCandidate *);
static int probe_initial_pointer_prefix(M68kDecodeIR *, const M68kAnalysisPolicy *,
  const M68kRuntimeAddressSpace *, uint8_t **, uint8_t **, size_t,
  const M68kDecodeCandidate *, uint8_t, M68kRecordDispatchProbe *);


static int scan_interleaved_indexed_key_stub_table(M68kDecodeIR *decode, uint8_t max_cpu, size_t section_index,
  const M68kDecodeSectionIR *section, const M68kDecodeCandidate *site_candidate, uint8_t **accepted_start,
  uint8_t **accepted_bytes, uint32_t *out_entries, uint32_t entry_limit, uint32_t *out_entry_count,
  uint32_t *out_stub_table_offset, uint32_t *out_stride);
static int indexed_control_operand_base_is_inside_instruction(const M68kDecodeCandidate *candidate,
  uint32_t operand_base_offset);
static int indexed_control_post_instruction_table_start(const M68kDecodeSectionIR *section,
  const M68kDecodeCandidate *candidate, uint32_t operand_base_offset, uint32_t *out_table_offset);
static int scan_indexed_direct_variable_stub_entries(M68kDecodeIR *decode, uint8_t max_cpu,
  size_t section_index, const M68kDecodeSectionIR *section, uint32_t table_offset, uint8_t **accepted_start,
  uint8_t **accepted_bytes, uint32_t *out_entries, uint32_t entry_limit, uint32_t *out_entry_count);
static int enqueue_long_target_table_for_indirect_site(M68kDecodeIR *decode, M68kFactIR *facts,
  M68kFactsV2WorkQueue *queue, uint8_t **accepted_start, uint8_t **accepted_bytes,
  M68kFactsV2Profile *profile, uint8_t max_cpu, size_t section_index,
  const M68kDecodeCandidate *site_candidate, const M68kFactsV2TraceValue *table,
  const M68kRuntimeAddressSpace *runtime_addresses, const M68kDecodeSectionIR *section,
  const M68kFactsV2TraceState *trace_state);
static int enqueue_biased_word_relative_targets_for_indexed_operand(M68kDecodeIR *decode, M68kFactIR *facts,
  M68kFactsV2WorkQueue *queue, uint8_t **accepted_start, uint8_t **accepted_bytes,
  M68kFactsV2Profile *profile, uint8_t max_cpu, size_t section_index,
  const M68kDecodeCandidate *candidate, size_t operand_index,
  const M68kRuntimeAddressSpace *runtime_addresses, const M68kFactsV2TraceValue *table_value,
  const M68kFactsV2TraceState *trace_state, int *out_enqueued);
static int enqueue_word_relative_table_targets_for_indirect_site(M68kDecodeIR *decode, M68kFactIR *facts,
  M68kFactsV2WorkQueue *queue, uint8_t **accepted_start, uint8_t **accepted_bytes,
  M68kFactsV2Profile *profile, uint8_t max_cpu, size_t section_index,
  const M68kDecodeCandidate *site_candidate, const M68kRuntimeAddressSpace *runtime_addresses,
  const M68kDecodeSectionIR *section, uint32_t table_offset, uint32_t base_address,
  uint8_t skip_zero_displacement, const M68kFactsV2TraceState *trace_state,
    const M68kFactsV2TraceValue *table_origin, int *out_enqueued);
static int candidate_target_has_existing_code_proof(const M68kFactIR *facts,
  const M68kDecodeSectionIR *section, const uint8_t *accepted_start, uint32_t target_offset);
static int enqueue_code_start_runtime(M68kFactIR *facts, M68kFactsV2WorkQueue *queue,
  M68kFactsV2Profile *profile, size_t section_index, uint32_t offset, uint8_t confidence,
  uint32_t reason, size_t source_section_index, uint32_t source_offset, uint8_t has_runtime_address,
  uint32_t runtime_address, const M68kFactsV2TraceState *trace_state);
static int candidate_is_long_immediate_to_data_register(const M68kDecodeCandidate *candidate, uint8_t *out_reg,
  uint32_t *out_value);
static int candidate_lea_pc_relative_data_target(const M68kDecodeCandidate *candidate, size_t section_index,
  uint32_t section_size, uint8_t *out_reg, uint32_t *out_offset);
static int candidate_lea_platform_section_anchor(const M68kDecodeCandidate *candidate, uint8_t platform_kind,
  uint8_t *out_reg, uint32_t *out_base_offset, int32_t *out_addend);
static int candidate_lea_absolute_address(const M68kDecodeCandidate *candidate, uint8_t *out_reg,
  uint32_t *out_address);
static int candidate_lea_relocated_address(const M68kFactsV2RelocationLookup *relocation_lookup,
  const M68kFactIR *facts, size_t section_index, const M68kDecodeCandidate *candidate, uint8_t *out_reg,
  size_t *out_target_section, uint32_t *out_target_offset);
static int candidate_moves_relocated_address_to_address_register(
  const M68kFactsV2RelocationLookup *relocation_lookup, const M68kFactIR *facts, size_t section_index,
  const M68kDecodeCandidate *candidate, uint8_t *out_reg, size_t *out_target_section,
  uint32_t *out_target_offset);
static int runtime_address_space_add(M68kRuntimeAddressSpace *space, size_t section_index,
  uint32_t source_offset, uint32_t runtime_address, uint32_t size, uint8_t kind, uint8_t confidence,
  M68kFactIR *facts, M68kFactsV2Profile *profile);
static int runtime_address_space_translate(const M68kRuntimeAddressSpace *space, size_t section_index,
  uint32_t runtime_address, uint32_t section_size, uint32_t *out_source_offset);
static int runtime_address_space_section_has_range(const M68kRuntimeAddressSpace *space, size_t section_index);
static int runtime_address_space_source_to_runtime_near(const M68kRuntimeAddressSpace *space, size_t section_index,
  uint32_t source_offset, uint8_t has_current_runtime, uint32_t current_runtime,
  uint32_t *out_runtime_address);
static int resolve_runtime_or_section_target(const M68kRuntimeAddressSpace *space, size_t section_index,
  uint32_t runtime_address, uint32_t section_size, uint32_t *out_source_offset);
static int append_xref_fact(M68kFactIR *facts, size_t section_index, uint32_t source_offset,
  uint32_t target_offset, uint8_t confidence);
static int append_indirect_table_base_runtime_ref(M68kFactIR *facts, size_t section_index,
  const M68kFactsV2TableBaseRef *base_ref);

static int policy_structured_item_matches_section(const M68kAnalysisStructuredDataItem *item,
    size_t section_index) {
  if (item == NULL) return 0;
  if (item->has_section_index) return item->section_index == (uint32_t)section_index;
  return section_index == 0U;
}

static int policy_structured_data_overlaps_range(const M68kAnalysisPolicy *policy, size_t section_index,
    uint32_t start, uint32_t size, uint32_t *out_structured_offset) {
  uint16_t index;
  uint32_t end;
  if (out_structured_offset != NULL) *out_structured_offset = 0U;
  if (policy == NULL || size == 0U || UINT32_MAX - start < size) return 0;
  end = start + size;
  for (index = 0U; index < policy->structured_data_item_count &&
       index < M68K_ANALYSIS_STRUCTURED_DATA_ITEM_LIMIT; ++index) {
    const M68kAnalysisStructuredDataItem *item = &policy->structured_data_items[index];
    uint32_t item_end;
    if (item->size == 0U || !policy_structured_item_matches_section(item, section_index)) continue;
    if (UINT32_MAX - item->offset < item->size) continue;
    item_end = item->offset + item->size;
    if (start < item_end && end > item->offset) {
      if (out_structured_offset != NULL) *out_structured_offset = item->offset;
      return 1;
    }
  }
  return 0;
}

static double elapsed_seconds_local(clock_t start, clock_t end) {
  return ((double)(end - start)) / (double)CLOCKS_PER_SEC;
}

static void trace_source_finalize_stage_local(const char *stage, clock_t start) {
  const char *trace = getenv("AMIGA_REVERSING_PROFILE_SOURCE_QUALITY");
  if (trace && strcmp(trace, "1") == 0)
    fprintf(stderr, "source_finalize_stage %s %.6f\n", stage, elapsed_seconds_local(start, clock()));
}

static void add_elapsed_seconds_local(double *total, clock_t start, clock_t end) {
  if (total != NULL) *total += elapsed_seconds_local(start, end);
}

static clock_t profile_phase_start_local(int enabled) {
  return enabled ? clock() : (clock_t)0;
}

static void profile_phase_add_local(int enabled, double *total, clock_t start) {
  if (enabled) add_elapsed_seconds_local(total, start, clock());
}

static int preview_source_enabled_local(void) {
  const char *value = getenv("AMIGA_REVERSING_FACTS_V2_PREVIEW_SOURCE");
  return value != NULL && strcmp(value, "1") == 0;
}

static int asm_source_enabled_local(void) {
  const char *value = getenv("AMIGA_REVERSING_FACTS_V2_ASM_SOURCE");
  return value != NULL && strcmp(value, "1") == 0;
}

static int reachable_profile_enabled_local(void) {
  const char *value = getenv("AMIGA_REVERSING_FACTS_V2_REACHABLE_PROFILE");
  return value != NULL && strcmp(value, "1") == 0;
}

static int facts_v2_workflow_create(M68kFactsV2Workflow *workflow) {
  if (workflow == NULL) return -1;
  memset(workflow, 0, sizeof(*workflow));
  workflow->arena = arena_create(4096U);
  if (workflow->arena == NULL) return -1;
  workflow->render_preview = (M68kRenderIRPreview *)arena_calloc(workflow->arena, 1U,
    sizeof(*workflow->render_preview));
  if (workflow->render_preview == NULL) return -1;
  m68k_render_ir_preview_init(workflow->render_preview);
  return 0;
}

static void facts_v2_workflow_destroy(M68kFactsV2Workflow *workflow) {
  if (workflow == NULL) return;
  if (workflow->render_preview != NULL) m68k_render_ir_preview_destroy(workflow->render_preview);
  arena_destroy(workflow->arena);
  memset(workflow, 0, sizeof(*workflow));
}

static void work_queue_destroy(M68kFactsV2WorkQueue *queue) {
  if (queue == NULL) return;
  if (queue->owns_arena) arena_destroy(queue->arena);
  memset(queue, 0, sizeof(*queue));
}

static int work_queue_init_for_decode(M68kFactsV2WorkQueue *queue, const M68kDecodeIR *decode) {
  size_t section_index;
  if (queue == NULL || decode == NULL) return -1;
  memset(queue, 0, sizeof(*queue));
  /* The fixed-point queue owns large trace-state variants.  They are only
   * needed while reachability is being solved, so keeping them in the
   * workflow arena unnecessarily overlaps them with source analysis and
   * rendering. */
  queue->arena = arena_create(4096U);
  if (queue->arena == NULL) return -1;
  queue->owns_arena = 1U;
  queue->section_count = decode->section_count;
  queue->queued_confidence = (uint8_t **)arena_calloc(queue->arena, decode->section_count != 0U ? decode->section_count : 1U,
    sizeof(*queue->queued_confidence));
  queue->stateful_heads = (size_t **)arena_calloc(queue->arena, decode->section_count != 0U ? decode->section_count : 1U,
    sizeof(*queue->stateful_heads));
  queue->extents = (uint32_t *)arena_calloc(queue->arena, decode->section_count != 0U ? decode->section_count : 1U,
    sizeof(*queue->extents));
  if (queue->queued_confidence == NULL || queue->stateful_heads == NULL || queue->extents == NULL) goto fail;
  for (section_index = 0U; section_index < decode->section_count; ++section_index) {
    uint32_t extent = decode->sections[section_index].size;
    queue->extents[section_index] = extent;
    if (extent == 0U) continue;
    queue->queued_confidence[section_index] = (uint8_t *)arena_calloc(queue->arena, extent,
      sizeof(*queue->queued_confidence[section_index]));
    if (queue->queued_confidence[section_index] == NULL) goto fail;
  }
  return 0;
fail:
  work_queue_destroy(queue);
  return -1;
}

static void trace_state_init_unknown(M68kFactsV2TraceState *state) {
  if (state == NULL) return;
  memset(state, 0, sizeof(*state));
}

static int trace_reglist_mask_contains_register(uint16_t mask, uint8_t is_address, uint8_t reg) {
  uint8_t slot;
  if (reg >= 8U) return 0;
  slot = is_address ? (uint8_t)(8U + reg) : reg;
  return (mask & (uint16_t)(1U << slot)) != 0U;
}

static void trace_state_clear_data_register(M68kFactsV2TraceState *state, uint8_t reg) {
  if (state == NULL || reg >= 8U) return;
  trace_value_set_unknown(&state->d[reg]);
  m68k_bitset_u32_clear(&state->d_low16_known, reg);
  m68k_bitset_u32_clear(&state->d_low16_has_origin, reg);
}

static void trace_state_set_data_register_constant(M68kFactsV2TraceState *state, uint8_t reg,
    uint32_t value) {
  if (state == NULL || reg >= 8U) return;
  trace_value_set_constant(&state->d[reg], value);
  m68k_bitset_u32_set(&state->d_low16_known, reg);
  m68k_bitset_u32_clear(&state->d_low16_has_origin, reg);
  state->d_low16[reg] = (uint16_t)(value & 0xFFFFU);
}

static void trace_state_set_data_register_constant_with_origin(M68kFactsV2TraceState *state, uint8_t reg,
    uint32_t value, size_t section_index, uint32_t offset, size_t operand_index) {
  if (state == NULL || reg >= 8U) return;
  trace_value_set_constant_with_origin(&state->d[reg], value, section_index, offset, operand_index);
  m68k_bitset_u32_set(&state->d_low16_known, reg);
  m68k_bitset_u32_set(&state->d_low16_has_origin, reg);
  state->d_low16[reg] = (uint16_t)(value & 0xFFFFU);
  state->d_low16_origin_offset[reg] = offset;
}

static void trace_state_set_data_register_low16(M68kFactsV2TraceState *state, uint8_t reg,
    uint16_t value, uint32_t origin_offset) {
  if (state == NULL || reg >= 8U) return;
  trace_value_set_unknown(&state->d[reg]);
  m68k_bitset_u32_set(&state->d_low16_known, reg);
  m68k_bitset_u32_set(&state->d_low16_has_origin, reg);
  state->d_low16[reg] = value;
  state->d_low16_origin_offset[reg] = origin_offset;
}

static int trace_value_equal(const M68kFactsV2TraceValue *lhs, const M68kFactsV2TraceValue *rhs) {
  uint32_t index;
  if (lhs == NULL || rhs == NULL) return lhs == rhs;
  if (lhs->kind != rhs->kind ||
      lhs->is_continuation != rhs->is_continuation ||
      lhs->has_table_base_address != rhs->has_table_base_address ||
      lhs->has_origin != rhs->has_origin ||
      lhs->word_sign_extended != rhs->word_sign_extended ||
      lhs->origin_operand_index != rhs->origin_operand_index ||
      lhs->section_index != rhs->section_index ||
      lhs->value != rhs->value ||
      lhs->table_base_address != rhs->table_base_address ||
      lhs->origin_section_index != rhs->origin_section_index ||
      lhs->origin_offset != rhs->origin_offset ||
      lhs->code_start_reason != rhs->code_start_reason ||
      lhs->target_count != rhs->target_count) {
    return 0;
  }
  if (lhs->target_count == 0U) return 1;
  if (lhs->targets == rhs->targets) return 1;
  if (lhs->targets == NULL || rhs->targets == NULL) return 0;
  for (index = 0U; index < lhs->target_count; ++index) {
    if (lhs->targets[index] != rhs->targets[index]) return 0;
  }
  return 1;
}

static int trace_state_equal(const M68kFactsV2TraceState *lhs, const M68kFactsV2TraceState *rhs) {
  size_t index;
  if (lhs == NULL || rhs == NULL) return lhs == rhs;
  if (lhs->vector_selection_known != rhs->vector_selection_known ||
      (lhs->vector_selection_known && lhs->vector_selection != rhs->vector_selection)) return 0;
  for (index = 0U; index < 8U; ++index) {
    if (!trace_value_equal(&lhs->d[index], &rhs->d[index]) ||
        !trace_value_equal(&lhs->a[index], &rhs->a[index])) {
      return 0;
    }
  }
  if (lhs->established_entry_lineage != rhs->established_entry_lineage ||
      lhs->call_exposed_address_registers != rhs->call_exposed_address_registers ||
      lhs->call_exposed_data_registers != rhs->call_exposed_data_registers ||
      lhs->d_low16_known != rhs->d_low16_known ||
      lhs->d_low16_has_origin != rhs->d_low16_has_origin ||
      memcmp(lhs->d_low16, rhs->d_low16, sizeof(lhs->d_low16)) != 0 ||
      memcmp(lhs->d_low16_origin_offset, rhs->d_low16_origin_offset,
        sizeof(lhs->d_low16_origin_offset)) != 0 ||
      lhs->reglist_copy_valid != rhs->reglist_copy_valid ||
      lhs->reglist_copy_width != rhs->reglist_copy_width ||
      lhs->reglist_copy_mask != rhs->reglist_copy_mask ||
      lhs->reglist_copy_section_index != rhs->reglist_copy_section_index ||
      lhs->reglist_copy_offset != rhs->reglist_copy_offset ||
      lhs->reglist_copy_size != rhs->reglist_copy_size ||
      lhs->copied_entry_valid != rhs->copied_entry_valid ||
      lhs->copied_entry_dest_reg != rhs->copied_entry_dest_reg ||
      lhs->copied_entry_section_index != rhs->copied_entry_section_index ||
      lhs->copied_entry_source_offset != rhs->copied_entry_source_offset ||
      lhs->copied_entry_size != rhs->copied_entry_size) {
    return 0;
  }
  for (index = 0U; index < M68K_FACTS_V2_TRACE_ABSOLUTE_SLOT_LIMIT; ++index) {
    if (lhs->absolute_slots[index].used != rhs->absolute_slots[index].used ||
        lhs->absolute_slots[index].address != rhs->absolute_slots[index].address ||
        !trace_value_equal(&lhs->absolute_slots[index].value, &rhs->absolute_slots[index].value)) {
      return 0;
    }
  }
  for (index = 0U; index < M68K_FACTS_V2_TRACE_STACK_SLOT_LIMIT; ++index) {
    if (lhs->stack_slots[index].used != rhs->stack_slots[index].used ||
        lhs->stack_slots[index].displacement != rhs->stack_slots[index].displacement ||
        !trace_value_equal(&lhs->stack_slots[index].value, &rhs->stack_slots[index].value)) {
      return 0;
    }
  }
  return 1;
}

static int trace_state_matches_queued(const M68kFactsV2TraceState *queued,
    const M68kFactsV2TraceState *incoming) {
  M68kFactsV2TraceState unknown;
  if (queued == NULL) return incoming == NULL;
  if (incoming != NULL) return trace_state_equal(queued, incoming);
  trace_state_init_unknown(&unknown);
  return trace_state_equal(queued, &unknown);
}

static size_t *work_queue_stateful_head_slot(M68kFactsV2WorkQueue *queue, size_t section_index,
    uint32_t offset) {
  if (queue == NULL || section_index >= queue->section_count || queue->stateful_heads == NULL ||
      queue->extents == NULL || offset >= queue->extents[section_index]) {
    return NULL;
  }
  if (queue->stateful_heads[section_index] == NULL) {
    uint32_t extent = queue->extents[section_index];
    queue->stateful_heads[section_index] = (size_t *)arena_calloc(queue->arena, extent != 0U ? extent : 1U,
      sizeof(*queue->stateful_heads[section_index]));
  }
  if (queue->stateful_heads[section_index] == NULL) return NULL;
  return &queue->stateful_heads[section_index][offset];
}

static int work_queue_grow_items(M68kFactsV2WorkQueue *queue, size_t next_capacity) {
  M68kFactsV2WorkItem *grown_items;
  size_t *grown_next;
  size_t old_capacity;
  if (queue == NULL || next_capacity <= queue->capacity) return 0;
  old_capacity = queue->capacity;
  grown_items = (M68kFactsV2WorkItem *)arena_realloc_copy(queue->arena, queue->items,
    old_capacity * sizeof(*queue->items), next_capacity * sizeof(*grown_items));
  if (grown_items == NULL) return -1;
  queue->items = grown_items;
  grown_next = (size_t *)arena_realloc_copy(queue->arena, queue->stateful_next,
    old_capacity * sizeof(*queue->stateful_next), next_capacity * sizeof(*grown_next));
  if (grown_next == NULL) return -1;
  queue->stateful_next = grown_next;
  memset(queue->stateful_next + old_capacity, 0, (next_capacity - old_capacity) * sizeof(*queue->stateful_next));
  queue->capacity = next_capacity;
  queue->stateful_next_capacity = next_capacity;
  return 0;
}

static int work_queue_existing_stateful_item_matches(const M68kFactsV2WorkItem *item, size_t section_index,
    uint32_t offset, uint8_t confidence, uint8_t has_runtime_address, uint32_t runtime_address) {
  if (item == NULL || item->section_index != section_index || item->offset != offset ||
      item->has_runtime_address != has_runtime_address || item->confidence < confidence) {
    return 0;
  }
  return has_runtime_address == 0U || item->runtime_address == runtime_address;
}

static int trace_value_is_target_set(const M68kFactsV2TraceValue *value) {
  return value != NULL && value->kind == M68K_FACTS_V2_TRACE_TARGET_SET && value->target_count != 0U;
}

static int trace_value_can_drive_indirect_control(const M68kFactsV2TraceValue *value) {
  if (value == NULL) return 0;
  return value->kind == M68K_FACTS_V2_TRACE_SOURCE_OFFSET ||
    value->kind == M68K_FACTS_V2_TRACE_TARGET_SET ||
    value->kind == M68K_FACTS_V2_TRACE_LONG_TARGET_TABLE ||
    value->kind == M68K_FACTS_V2_TRACE_WORD_RELATIVE_TABLE ||
    value->kind == M68K_FACTS_V2_TRACE_KEYED_LONG_RELATIVE_TABLE;
}

static int trace_state_can_drive_indirect_control(const M68kFactsV2TraceState *state) {
  uint8_t reg;
  if (state == NULL) return 0;
  if (state->copied_entry_valid) return 1;
  for (reg = 0U; reg < 8U; ++reg) {
    if (trace_value_can_drive_indirect_control(&state->a[reg])) return 1;
    if (trace_value_is_target_set(&state->d[reg]) ||
        (state->d[reg].is_continuation && trace_value_can_drive_indirect_control(&state->d[reg])) ||
        state->d[reg].kind == M68K_FACTS_V2_TRACE_LONG_TARGET_TABLE ||
        state->d[reg].kind == M68K_FACTS_V2_TRACE_WORD_RELATIVE_TABLE ||
        state->d[reg].kind == M68K_FACTS_V2_TRACE_KEYED_LONG_RELATIVE_TABLE) {
      return 1;
    }
  }
  return 0;
}

static int trace_state_has_continuation_input(const M68kFactsV2TraceState *state) {
  uint8_t reg;
  if (state == NULL) return 0;
  for (reg = 0U; reg < 8U; ++reg) {
    if (state->a[reg].is_continuation || state->d[reg].is_continuation) return 1;
  }
  return 0;
}

/* LEA resume,An; BRA/JMP shared; resume: ... is an explicit inline return
 * producer. The tag grants bounded propagation, not target-set completeness. */
static int trace_state_mark_inline_resume(const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *candidate, M68kFactsV2TraceState *state) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  uint32_t resume;
  uint8_t reg;
  int marked = 0;
  if (section == NULL || candidate == NULL || state == NULL ||
      candidate->offset > UINT32_MAX - candidate->byte_count ||
      m68k_decode_candidate_to_instruction(candidate, &instruction) != 0) return 0;
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (metadata == NULL || metadata->flow_conditional ||
      (metadata->flow_kind != M68K_SIM_FLOW_JUMP && metadata->flow_kind != M68K_SIM_FLOW_BRANCH)) return 0;
  resume = candidate->offset + candidate->byte_count;
  if (resume >= section->size) return 0;
  for (reg = 0U; reg < 8U; ++reg) {
    M68kFactsV2TraceValue *value = &state->a[reg];
    if (value->kind == M68K_FACTS_V2_TRACE_SOURCE_OFFSET && value->section_index == section->section_index &&
        value->value == resume && !value->is_continuation) {
      value->is_continuation = 1U;
      marked = 1;
    }
  }
  return marked;
}

static int trace_value_can_drive_runtime_sink(uint8_t platform_kind, const M68kFactsV2TraceValue *value) {
  uint32_t displacement;
  if (value == NULL ||
      (value->kind != M68K_FACTS_V2_TRACE_RUNTIME_ADDRESS && value->kind != M68K_FACTS_V2_TRACE_CONSTANT)) {
    return 0;
  }
  for (displacement = 0U; displacement <= 0x1FEU; displacement += 2U) {
    if (value->value <= UINT32_MAX - displacement &&
        platform_facts_v2_is_runtime_address_sink(platform_kind, value->value + displacement)) {
      return 1;
    }
  }
  return 0;
}

static int trace_state_can_drive_runtime_sink(uint8_t platform_kind, const M68kFactsV2TraceState *state) {
  uint8_t reg;
  if (state == NULL) return 0;
  for (reg = 0U; reg < 8U; ++reg) {
    if (trace_value_can_drive_runtime_sink(platform_kind, &state->a[reg])) return 1;
  }
  return 0;
}

/* Discovery's legacy runtime/data trace is not a callee preservation proof.
 * Do not extend source/table target provenance past an opaque call merely
 * because its return lies on a longer continuation worklist path. */
static void trace_state_drop_call_provenance(M68kFactsV2TraceState *state) {
  uint8_t lineage;
  if (state == NULL) return;
  lineage = state->established_entry_lineage;
  trace_state_init_unknown(state);
  state->established_entry_lineage = lineage;
}

static int work_queue_push(M68kFactsV2WorkQueue *queue, size_t section_index, uint32_t offset,
    uint8_t confidence, uint32_t reason, size_t source_section_index, uint32_t source_offset,
    uint8_t has_runtime_address, uint32_t runtime_address, const M68kFactsV2TraceState *trace_state,
    uint8_t allow_trace_variant) {
  size_t item_index;
  size_t state_variant_count = 0U;
  size_t state_variant_limit;
  uint8_t saw_branch_merge_variant_anchor = 0U;
  uint8_t saw_entry_lineage_upgrade = 0U;
  size_t *stateful_head_slot = NULL;
  int is_stateful;
  int carries_indirect_control_state;
  if (queue == NULL) return -1;
  carries_indirect_control_state = trace_state_can_drive_indirect_control(trace_state);
  is_stateful = has_runtime_address != 0U || allow_trace_variant;
  state_variant_limit = allow_trace_variant == M68K_FACTS_V2_TRACE_CONTINUATION_VARIANT ||
    (allow_trace_variant && carries_indirect_control_state)
    ? M68K_FACTS_V2_TRACE_INDIRECT_STATE_VARIANT_LIMIT
    : M68K_FACTS_V2_TRACE_STATE_VARIANT_LIMIT;
  if (!is_stateful && section_index < queue->section_count && queue->queued_confidence != NULL &&
      queue->extents != NULL && queue->queued_confidence[section_index] != NULL &&
      offset < queue->extents[section_index]) {
    if (queue->queued_confidence[section_index][offset] >= confidence) return 0;
    queue->queued_confidence[section_index][offset] = confidence;
  }
  if (is_stateful) {
    stateful_head_slot = work_queue_stateful_head_slot(queue, section_index, offset);
    if (stateful_head_slot == NULL) return -1;
    for (item_index = *stateful_head_slot; item_index != 0U; item_index = queue->stateful_next[item_index - 1U]) {
      const M68kFactsV2WorkItem *item = &queue->items[item_index - 1U];
      if (!work_queue_existing_stateful_item_matches(item, section_index, offset, confidence,
          has_runtime_address, runtime_address)) continue;
      /* A confidence upgrade may queue the exact same full context again.
       * Keep both work items (and their admission strengths), but charge the
       * variant budget once. Do not project registers or erase provenance;
       * replay modes and runtime-address domains must still match exactly. */
      int duplicate_variant = 0;
      for (size_t prior = *stateful_head_slot; prior != item_index;
          prior = queue->stateful_next[prior - 1U]) {
        const M68kFactsV2WorkItem *other = &queue->items[prior - 1U];
        if (work_queue_existing_stateful_item_matches(other, section_index, offset,
              confidence, has_runtime_address, runtime_address) &&
            other->allow_trace_variant == item->allow_trace_variant &&
            trace_state_equal(&other->trace_state, &item->trace_state)) {
          duplicate_variant = 1;
          break;
        }
      }
      if (!duplicate_variant) ++state_variant_count;
      if (trace_state != NULL && trace_state->established_entry_lineage &&
          !item->trace_state.established_entry_lineage)
        saw_entry_lineage_upgrade = 1U;
      if (trace_state_matches_queued(&item->trace_state, trace_state) &&
          (allow_trace_variant != M68K_FACTS_V2_TRACE_CONTINUATION_VARIANT ||
           item->allow_trace_variant == M68K_FACTS_V2_TRACE_CONTINUATION_VARIANT) &&
          (allow_trace_variant != M68K_FACTS_V2_TRACE_CONTROL_INPUT_VARIANT ||
           item->allow_trace_variant == M68K_FACTS_V2_TRACE_CONTROL_INPUT_VARIANT ||
           item->allow_trace_variant == M68K_FACTS_V2_TRACE_CONTINUATION_VARIANT)) return 0;
      if ((reason == M68K_FACT_CODE_START_REASON_FALLTHROUGH &&
           item->reason == M68K_FACT_CODE_START_REASON_CONTROL_TARGET) ||
          (reason == M68K_FACT_CODE_START_REASON_CONTROL_TARGET &&
           item->reason == M68K_FACT_CODE_START_REASON_FALLTHROUGH)) {
        uint32_t source_delta = source_offset > item->source_offset
          ? source_offset - item->source_offset
          : item->source_offset - source_offset;
        if (source_section_index == item->source_section_index && source_delta <= 32U)
          saw_branch_merge_variant_anchor = 1U;
      }
    }
    if (state_variant_count != 0U && !saw_branch_merge_variant_anchor && !saw_entry_lineage_upgrade &&
        !(allow_trace_variant == M68K_FACTS_V2_TRACE_CONTINUATION_VARIANT ||
          (allow_trace_variant && carries_indirect_control_state)))
      return 0;
    if (state_variant_count >= state_variant_limit) return 0;
  }
  if (queue->count == queue->capacity) {
    size_t next_capacity = queue->capacity == 0U ? 64U : queue->capacity * 2U;
    if (work_queue_grow_items(queue, next_capacity) != 0) return -1;
  }
  queue->items[queue->count].section_index = section_index;
  queue->items[queue->count].offset = offset;
  queue->items[queue->count].reason = reason;
  queue->items[queue->count].source_section_index = source_section_index;
  queue->items[queue->count].source_offset = source_offset;
  queue->items[queue->count].confidence = confidence;
  queue->items[queue->count].has_runtime_address = has_runtime_address;
  queue->items[queue->count].allow_trace_variant = allow_trace_variant;
  queue->items[queue->count].runtime_address = runtime_address;
  if (trace_state != NULL) queue->items[queue->count].trace_state = *trace_state;
  else trace_state_init_unknown(&queue->items[queue->count].trace_state);
  if (is_stateful) {
    if (stateful_head_slot == NULL) return -1;
    queue->stateful_next[queue->count] = *stateful_head_slot;
    *stateful_head_slot = queue->count + 1U;
  } else if (queue->stateful_next != NULL && queue->count < queue->stateful_next_capacity) {
    queue->stateful_next[queue->count] = 0U;
  }
  ++queue->count;
  return 0;
}

static int work_queue_pop(M68kFactsV2WorkQueue *queue, M68kFactsV2WorkItem *out_item) {
  if (queue == NULL || out_item == NULL || queue->cursor >= queue->count) return 0;
  *out_item = queue->items[queue->cursor++];
  return 1;
}

static void relocation_lookup_destroy(M68kFactsV2RelocationLookup *lookup) {
  if (lookup == NULL) return;
  memset(lookup, 0, sizeof(*lookup));
}

static int relocation_lookup_build(M68kFactsV2RelocationLookup *lookup, const M68kDecodeIR *decode,
    const M68kFactIR *facts, Arena *arena) {
  size_t section_index;
  size_t fact_index;
  if (lookup == NULL || decode == NULL || facts == NULL || arena == NULL) return -1;
  memset(lookup, 0, sizeof(*lookup));
  lookup->section_count = decode->section_count;
  lookup->indices = (size_t **)arena_calloc(arena, decode->section_count != 0U ? decode->section_count : 1U,
    sizeof(*lookup->indices));
  lookup->extents = (uint32_t *)arena_calloc(arena, decode->section_count != 0U ? decode->section_count : 1U,
    sizeof(*lookup->extents));
  if (lookup->indices == NULL || lookup->extents == NULL) goto fail;
  for (section_index = 0U; section_index < decode->section_count; ++section_index) {
    const M68kDecodeSectionIR *section = &decode->sections[section_index];
    uint32_t extent = section->size;
    uint32_t offset;
    lookup->extents[section_index] = extent;
    if (extent == 0U) continue;
    lookup->indices[section_index] = (size_t *)arena_alloc(arena,
      (size_t)extent * sizeof(*lookup->indices[section_index]));
    if (lookup->indices[section_index] == NULL) goto fail;
    for (offset = 0U; offset < extent; ++offset) lookup->indices[section_index][offset] = SIZE_MAX;
  }
  for (fact_index = 0U; fact_index < facts->fact_count; ++fact_index) {
    const M68kFact *fact = &facts->facts[fact_index];
    if (fact->kind != M68K_FACT_RELOCATION_REF || fact->section_index >= decode->section_count) continue;
    if (fact->offset >= lookup->extents[fact->section_index] ||
        lookup->indices[fact->section_index] == NULL) continue;
    if (lookup->indices[fact->section_index][fact->offset] == SIZE_MAX)
      lookup->indices[fact->section_index][fact->offset] = fact_index;
  }
  return 0;
fail:
  relocation_lookup_destroy(lookup);
  return -1;
}

static const M68kFact *relocation_lookup_ref_at(const M68kFactsV2RelocationLookup *lookup,
    const M68kFactIR *facts, size_t section_index, uint32_t offset) {
  size_t fact_index;
  if (lookup == NULL || facts == NULL || section_index >= lookup->section_count ||
      lookup->indices == NULL || lookup->extents == NULL || offset >= lookup->extents[section_index] ||
      lookup->indices[section_index] == NULL) {
    return NULL;
  }
  fact_index = lookup->indices[section_index][offset];
  if (fact_index == SIZE_MAX || fact_index >= facts->fact_count) return NULL;
  return &facts->facts[fact_index];
}

static uint32_t decode_section_extent_local(const M68kDecodeSectionIR *section) {
  if (section == NULL) return 0U;
  return section->allocation_size > section->size ? section->allocation_size : section->size;
}

static void label_lookup_destroy(M68kFactsV2LabelLookup *lookup) {
  if (lookup == NULL) return;
  memset(lookup, 0, sizeof(*lookup));
}

static int label_lookup_build(M68kFactsV2LabelLookup *lookup, const M68kDecodeIR *decode, Arena *arena) {
  size_t section_index;
  if (lookup == NULL || decode == NULL || arena == NULL) return -1;
  memset(lookup, 0, sizeof(*lookup));
  lookup->arena = arena;
  lookup->section_count = decode->section_count;
  lookup->labels = (uint8_t **)arena_calloc(arena, decode->section_count != 0U ? decode->section_count : 1U,
    sizeof(*lookup->labels));
  lookup->confidences = (uint8_t **)arena_calloc(arena, decode->section_count != 0U ? decode->section_count : 1U,
    sizeof(*lookup->confidences));
  lookup->extents = (uint32_t *)arena_calloc(arena, decode->section_count != 0U ? decode->section_count : 1U,
    sizeof(*lookup->extents));
  if (lookup->labels == NULL || lookup->confidences == NULL || lookup->extents == NULL) goto fail;
  for (section_index = 0U; section_index < decode->section_count; ++section_index) {
    uint32_t extent = decode_section_extent_local(&decode->sections[section_index]);
    lookup->extents[section_index] = extent;
    lookup->labels[section_index] = (uint8_t *)arena_calloc(arena, (size_t)extent + 1U,
      sizeof(*lookup->labels[section_index]));
    lookup->confidences[section_index] = (uint8_t *)arena_calloc(arena, (size_t)extent + 1U,
      sizeof(*lookup->confidences[section_index]));
    if (lookup->labels[section_index] == NULL || lookup->confidences[section_index] == NULL) goto fail;
  }
  return 0;
fail:
  label_lookup_destroy(lookup);
  return -1;
}

static int label_lookup_has_label(const M68kFactsV2LabelLookup *lookup, size_t section_index, uint32_t offset) {
  if (lookup != NULL && section_index < lookup->section_count && lookup->labels != NULL &&
      lookup->extents != NULL && lookup->labels[section_index] != NULL &&
      offset <= lookup->extents[section_index]) {
    return lookup->labels[section_index][offset] != 0U;
  }
  return 0;
}

static int label_lookup_append_point(M68kFactsV2LabelLookup *lookup, size_t section_index, uint32_t offset,
    uint8_t confidence) {
  M68kAnalysisLabelPoint *grown;
  size_t next_capacity;
  if (lookup == NULL || lookup->arena == NULL) return -1;
  if (lookup->point_count == lookup->point_capacity) {
    next_capacity = lookup->point_capacity == 0U ? 64U : lookup->point_capacity * 2U;
    grown = (M68kAnalysisLabelPoint *)arena_realloc_copy(lookup->arena, lookup->points,
      lookup->point_capacity * sizeof(*grown), next_capacity * sizeof(*grown));
    if (grown == NULL) return -1;
    lookup->points = grown;
    lookup->point_capacity = next_capacity;
  }
  lookup->points[lookup->point_count].section_index = section_index;
  lookup->points[lookup->point_count].offset = offset;
  lookup->points[lookup->point_count].confidence = confidence;
  ++lookup->point_count;
  return 0;
}

static int label_lookup_create_label(M68kFactsV2LabelLookup *lookup,
    size_t section_index, uint32_t offset, uint8_t confidence) {
  if (label_lookup_has_label(lookup, section_index, offset)) return 0;
  if (lookup != NULL && section_index < lookup->section_count && lookup->labels != NULL &&
      lookup->confidences != NULL && lookup->extents != NULL && lookup->labels[section_index] != NULL &&
      lookup->confidences[section_index] != NULL &&
      offset <= lookup->extents[section_index]) {
    lookup->labels[section_index][offset] = 1U;
    lookup->confidences[section_index][offset] = confidence;
    return label_lookup_append_point(lookup, section_index, offset, confidence);
  }
  return -1;
}


static int source_analysis_has_structured_data_anchor_label(const M68kSourceAnalysisIR *source_analysis,
    size_t section_index, uint32_t offset) {
  size_t item_index;
  if (source_analysis == NULL) return 0;
  for (item_index = 0U; item_index < source_analysis->structured_data_item_count; ++item_index) {
    const M68kAnalysisStructuredDataItem *item = &source_analysis->structured_data_items[item_index];
    if (item->has_section_index && item->section_index == section_index && item->offset == offset &&
        item->size != 0U) {
      return 1;
    }
  }
  return 0;
}

static int append_symbol_facts_from_label_lookup(const M68kDecodeIR *decode,
    const M68kFactsV2LabelLookup *label_lookup, const M68kRenderLookup *lookup,
    M68kSourceAnalysisIR *source_analysis) {
  size_t section_index;
  if (decode == NULL || label_lookup == NULL || lookup == NULL || source_analysis == NULL) return -1;
  for (section_index = 0U;
      section_index < decode->section_count && section_index < source_analysis->section_count &&
      section_index < label_lookup->section_count;
      ++section_index) {
    uint32_t offset;
    M68kSectionAnalysisIR *section_analysis = &source_analysis->sections[section_index];
    uint32_t extent = label_lookup->extents != NULL ? label_lookup->extents[section_index] : 0U;
    if (label_lookup->labels == NULL || label_lookup->confidences == NULL ||
        label_lookup->labels[section_index] == NULL || label_lookup->confidences[section_index] == NULL) {
      continue;
    }
    for (offset = 0U; offset <= extent; ++offset) {
      char symbol_name[M68K_IR_SYMBOL_NAME_SIZE];
      M68kSymbolOriginIR origin;
      if (label_lookup->labels[section_index][offset] == 0U) continue;
      symbol_name[0] = '\0';
      format_lookup_asm_label_with_generation(lookup, symbol_name, sizeof(symbol_name), section_index, offset);
      if (symbol_name[0] == '\0') continue;
      memset(&origin, 0, sizeof(origin));
      origin.symbol_name = symbol_name;
      origin.offset = offset;
      origin.source_section_index = (uint32_t)section_index;
      origin.source_offset = offset;
      origin.origin_kind = M68K_SYMBOL_ORIGIN_ANALYSIS_LABEL;
      origin.confidence = label_lookup->confidences[section_index][offset];
      if (m68k_ir_section_analysis_append_symbol_origin(section_analysis, &origin) != 0) return -1;
      if (source_analysis_has_structured_data_anchor_label(source_analysis, section_index, offset)) {
        origin.origin_kind = M68K_SYMBOL_ORIGIN_STRUCTURED_DATA;
        if (m68k_ir_section_analysis_append_symbol_origin(section_analysis, &origin) != 0) return -1;
      }
    }
  }
  return 0;
}

static const M68kDecodeCandidate *ensure_candidate_at_offset(M68kDecodeIR *decode,
    const M68kDecodeSectionIR *section, uint32_t offset, uint8_t max_cpu) {
  const M68kDecodeCandidate *candidate = NULL;
  if (decode == NULL || section == NULL) return NULL;
  if (m68k_decode_ir_ensure_candidate_at(decode, section->section_index, offset, max_cpu, &candidate,
      m68k_diag_sink(NULL)) != 0) {
    return NULL;
  }
  return candidate;
}

static int accepted_offset_is_interior(const M68kDecodeSectionIR *section, const uint8_t *accepted_start,
    const uint8_t *accepted_bytes, uint32_t offset) {
  if (section == NULL || accepted_start == NULL || accepted_bytes == NULL || offset >= section->size)
    return 0;
  return accepted_bytes[offset] != 0U && accepted_start[offset] == 0U;
}

static int accepted_range_has_code_byte_local(const uint8_t *accepted_bytes, uint32_t section_size,
    uint32_t offset, uint32_t size) {
  uint32_t cursor;
  if (accepted_bytes == NULL || size == 0U || offset > section_size || size > section_size - offset) return 1;
  for (cursor = 0U; cursor < size; ++cursor) {
    if (accepted_bytes[offset + cursor] != 0U) return 1;
  }
  return 0;
}

static void accepted_candidate_index_destroy(M68kAcceptedCandidateIndex *index) {
  if (index == NULL) return;
  if (index->has_mark && index->arena != NULL) arena_rewind(index->arena, index->mark);
  memset(index, 0, sizeof(*index));
}

static int accepted_candidate_index_build(M68kAcceptedCandidateIndex *index, const M68kDecodeIR *decode,
    uint8_t **accepted_start, Arena *arena) {
  size_t section_index;
  if (index == NULL || decode == NULL || accepted_start == NULL || arena == NULL) return -1;
  accepted_candidate_index_destroy(index);
  index->arena = arena;
  index->mark = arena_mark(arena);
  index->has_mark = 1U;
  index->section_count = decode->section_count;
  index->sections = (M68kAcceptedSectionIndex *)arena_calloc(arena,
    decode->section_count != 0U ? decode->section_count : 1U,
    sizeof(*index->sections));
  if (index->sections == NULL) goto fail;
  for (section_index = 0U; section_index < decode->section_count; ++section_index) {
    const M68kDecodeSectionIR *section = &decode->sections[section_index];
    M68kAcceptedSectionIndex *section_indexed = &index->sections[section_index];
    size_t candidate_index;
    size_t accepted_count = 0U;
    if (accepted_start[section_index] == NULL) continue;
    for (candidate_index = 0U; candidate_index < section->candidate_count; ++candidate_index) {
      const M68kDecodeCandidate *candidate = &section->candidates[candidate_index];
      if (candidate->offset < section->size && accepted_start[section_index][candidate->offset])
        ++accepted_count;
    }
    if (accepted_count == 0U) continue;
    section_indexed->candidates = (const M68kDecodeCandidate **)arena_alloc(arena,
      accepted_count * sizeof(*section_indexed->candidates));
    if (section_indexed->candidates == NULL) goto fail;
    for (candidate_index = 0U; candidate_index < section->candidate_count; ++candidate_index) {
      const M68kDecodeCandidate *candidate = &section->candidates[candidate_index];
      if (candidate->offset < section->size && accepted_start[section_index][candidate->offset])
        section_indexed->candidates[section_indexed->count++] = candidate;
    }
  }
  return 0;
fail:
  accepted_candidate_index_destroy(index);
  return -1;
}

static const M68kDecodeCandidate *accepted_candidate_index_covering(const M68kAcceptedCandidateIndex *index,
    const uint8_t *accepted_start,
    size_t section_index, uint32_t offset, int interior_only) {
  const M68kAcceptedSectionIndex *section_indexed;
  const M68kDecodeCandidate *candidate;
  size_t lo = 0U;
  size_t hi;
  uint32_t candidate_end;
  if (index == NULL || accepted_start == NULL || section_index >= index->section_count ||
      index->sections == NULL) {
    return NULL;
  }
  section_indexed = &index->sections[section_index];
  if (section_indexed->candidates == NULL || section_indexed->count == 0U) return NULL;
  hi = section_indexed->count;
  while (lo < hi) {
    size_t mid = lo + ((hi - lo) / 2U);
    if (section_indexed->candidates[mid]->offset <= offset) lo = mid + 1U;
    else hi = mid;
  }
  if (lo == 0U) return NULL;
  candidate = section_indexed->candidates[lo - 1U];
  if (candidate == NULL || !accepted_start[candidate->offset]) return NULL;
  if (candidate->byte_count == 0U || candidate->offset > UINT32_MAX - candidate->byte_count) return NULL;
  candidate_end = candidate->offset + candidate->byte_count;
  if (offset < candidate->offset || offset >= candidate_end) return NULL;
  if (interior_only && offset <= candidate->offset) return NULL;
  return candidate;
}

static void profile_record_code_start(M68kFactsV2Profile *profile, uint32_t reason) {
  if (profile == NULL) return;
  ++profile->code_start_facts;
  switch (reason) {
    case M68K_FACT_CODE_START_REASON_SECTION_ENTRY:
      ++profile->code_start_section_entries;
      break;
    case M68K_FACT_CODE_START_REASON_POLICY_ENTRY_OFFSET:
      ++profile->code_start_policy_entry_offsets;
      break;
    case M68K_FACT_CODE_START_REASON_POLICY_ENTRY_POINT:
      ++profile->code_start_policy_entry_points;
      break;
    case M68K_FACT_CODE_START_REASON_CONTROL_TARGET:
      ++profile->code_start_control_targets;
      break;
    case M68K_FACT_CODE_START_REASON_FALLTHROUGH:
      ++profile->code_start_fallthroughs;
      break;
    case M68K_FACT_CODE_START_REASON_INLINE_RESUME:
      ++profile->code_start_inline_resumes;
      break;
    case M68K_FACT_CODE_START_REASON_LINKAGE_API_ENTRY:
      ++profile->code_start_linkage_api_entries;
      break;
    case M68K_FACT_CODE_START_REASON_PLATFORM_LOADSEG_ENTRY:
      ++profile->code_start_platform_loadseg_entries;
      break;
    case M68K_FACT_CODE_START_REASON_STACK_CONTINUATION:
      ++profile->code_start_stack_continuations;
      break;
    case M68K_FACT_CODE_START_REASON_BOUNDARY_API_ENTRY:
      ++profile->code_start_boundary_api_entries;
      break;
    default:
      break;
  }
}

static void profile_record_platform_loadseg_segment_link_access(M68kFactsV2Profile *profile,
    size_t section_index, uint32_t offset, uint8_t resolved_target, size_t target_section_index) {
  if (profile == NULL) return;
  if (profile->platform_loadseg_segment_link_accesses == 0U) {
    profile->first_platform_loadseg_segment_link_section = (uint32_t)section_index;
    profile->first_platform_loadseg_segment_link_offset = offset;
    profile->first_platform_loadseg_segment_link_target_section = resolved_target
      ? (uint32_t)target_section_index
      : UINT32_MAX;
  }
  ++profile->platform_loadseg_segment_link_accesses;
  ++profile->platform_loadseg_segment_link_bptr_loads;
  if (resolved_target) ++profile->platform_loadseg_segment_link_resolved_targets;
}

static uint32_t code_start_evidence_from_reason_local(uint32_t reason) {
  switch (reason) {
    case M68K_FACT_CODE_START_REASON_SECTION_ENTRY:
      return M68K_CODE_ORIGIN_EVIDENCE_SECTION_ENTRY;
    case M68K_FACT_CODE_START_REASON_POLICY_ENTRY_OFFSET:
      return M68K_CODE_ORIGIN_EVIDENCE_POLICY_ENTRY_OFFSET;
    case M68K_FACT_CODE_START_REASON_POLICY_ENTRY_POINT:
      return M68K_CODE_ORIGIN_EVIDENCE_POLICY_ENTRY_POINT;
    case M68K_FACT_CODE_START_REASON_CONTROL_TARGET:
      return M68K_CODE_ORIGIN_EVIDENCE_UNKNOWN;
    case M68K_FACT_CODE_START_REASON_FALLTHROUGH:
      return M68K_CODE_ORIGIN_EVIDENCE_FALLTHROUGH;
    case M68K_FACT_CODE_START_REASON_INLINE_RESUME:
      return M68K_CODE_ORIGIN_EVIDENCE_INLINE_RESUME;
    case M68K_FACT_CODE_START_REASON_RUNTIME_VIEW_ENTRY:
      return M68K_CODE_ORIGIN_EVIDENCE_RUNTIME_VIEW_ENTRY;
    case M68K_FACT_CODE_START_REASON_LINKAGE_API_ENTRY:
      return M68K_CODE_ORIGIN_EVIDENCE_LINKAGE_API_ENTRY;
    case M68K_FACT_CODE_START_REASON_PLATFORM_LOADSEG_ENTRY:
      return M68K_CODE_ORIGIN_EVIDENCE_PLATFORM_LOADSEG_ENTRY;
    case M68K_FACT_CODE_START_REASON_STACK_CONTINUATION:
      return M68K_CODE_ORIGIN_EVIDENCE_STACK_CONTINUATION;
    case M68K_FACT_CODE_START_REASON_BOUNDARY_API_ENTRY:
      return M68K_CODE_ORIGIN_EVIDENCE_BOUNDARY_API_ENTRY;
    default:
      return M68K_CODE_ORIGIN_EVIDENCE_UNKNOWN;
  }
}

static uint32_t code_start_evidence_from_entry_point_provenance_local(uint8_t provenance) {
  switch (provenance) {
    case M68K_ANALYSIS_ENTRY_POINT_PROVENANCE_MANUAL_ACTION_LOG:
      return M68K_CODE_ORIGIN_EVIDENCE_MANUAL_ACTION_LOG_ENTRY_POINT;
    case M68K_ANALYSIS_ENTRY_POINT_PROVENANCE_DECISION_JOURNAL:
      return M68K_CODE_ORIGIN_EVIDENCE_DECISION_JOURNAL_ENTRY_POINT;
    case M68K_ANALYSIS_ENTRY_POINT_PROVENANCE_RAW_IMAGE:
      return M68K_CODE_ORIGIN_EVIDENCE_RAW_IMAGE_ENTRY;
    default:
      return M68K_CODE_ORIGIN_EVIDENCE_POLICY_ENTRY_POINT;
  }
}

static int append_code_start_fact_with_evidence(M68kFactIR *facts, size_t section_index, uint32_t offset,
    uint8_t confidence, uint32_t reason, uint32_t evidence_kind, size_t source_section_index,
    uint32_t source_offset, uint8_t has_runtime_address, uint32_t runtime_address) {
  M68kFact fact;
  memset(&fact, 0, sizeof(fact));
  fact.kind = M68K_FACT_CODE_START;
  fact.confidence = confidence;
  fact.section_index = section_index;
  fact.offset = offset;
  fact.reason = reason;
  fact.code_start_evidence_kind = evidence_kind != M68K_CODE_ORIGIN_EVIDENCE_UNKNOWN
    ? evidence_kind
    : code_start_evidence_from_reason_local(reason);
  fact.has_runtime_address = has_runtime_address;
  fact.runtime_address = runtime_address;
  fact.source_section_index = source_section_index;
  fact.source_offset = source_offset;
  return m68k_fact_ir_append(facts, &fact);
}

static int append_code_start_fact(M68kFactIR *facts, size_t section_index, uint32_t offset, uint8_t confidence,
    uint32_t reason, size_t source_section_index, uint32_t source_offset, uint8_t has_runtime_address,
    uint32_t runtime_address) {
  return append_code_start_fact_with_evidence(facts, section_index, offset, confidence, reason,
    M68K_CODE_ORIGIN_EVIDENCE_UNKNOWN, source_section_index, source_offset, has_runtime_address, runtime_address);
}

static int enqueue_code_start(M68kFactIR *facts, M68kFactsV2WorkQueue *queue, M68kFactsV2Profile *profile,
    size_t section_index, uint32_t offset, uint8_t confidence, uint32_t reason,
    size_t source_section_index, uint32_t source_offset) {
  return enqueue_code_start_runtime(facts, queue, profile, section_index, offset, confidence, reason,
    source_section_index, source_offset, 0U, 0U, NULL);
}

static int enqueue_code_start_runtime_ex(M68kFactIR *facts, M68kFactsV2WorkQueue *queue,
    M68kFactsV2Profile *profile, size_t section_index, uint32_t offset, uint8_t confidence,
    uint32_t reason, size_t source_section_index, uint32_t source_offset, uint8_t has_runtime_address,
    uint32_t runtime_address, const M68kFactsV2TraceState *trace_state, uint8_t allow_trace_variant) {
  if (append_code_start_fact(facts, section_index, offset, confidence, reason, source_section_index,
      source_offset, has_runtime_address, runtime_address) != 0) {
    return -1;
  }
  profile_record_code_start(profile, reason);
  if (profile != NULL && has_runtime_address) ++profile->runtime_address_view_starts;
  return work_queue_push(queue, section_index, offset, confidence, reason, source_section_index,
    source_offset, has_runtime_address, runtime_address, trace_state, allow_trace_variant);
}

static int enqueue_code_start_runtime(M68kFactIR *facts, M68kFactsV2WorkQueue *queue,
    M68kFactsV2Profile *profile, size_t section_index, uint32_t offset, uint8_t confidence,
    uint32_t reason, size_t source_section_index, uint32_t source_offset, uint8_t has_runtime_address,
    uint32_t runtime_address, const M68kFactsV2TraceState *trace_state) {
  return enqueue_code_start_runtime_ex(facts, queue, profile, section_index, offset, confidence, reason,
    source_section_index, source_offset, has_runtime_address, runtime_address, trace_state, 0U);
}

static int enqueue_code_start_runtime_evidence_ex(M68kFactIR *facts, M68kFactsV2WorkQueue *queue,
    M68kFactsV2Profile *profile, size_t section_index, uint32_t offset, uint8_t confidence,
    uint32_t reason, uint32_t evidence_kind, size_t source_section_index, uint32_t source_offset,
    uint8_t has_runtime_address, uint32_t runtime_address, const M68kFactsV2TraceState *trace_state,
    uint8_t allow_trace_variant) {
  if (append_code_start_fact_with_evidence(facts, section_index, offset, confidence, reason, evidence_kind,
      source_section_index, source_offset, has_runtime_address, runtime_address) != 0) {
    return -1;
  }
  profile_record_code_start(profile, reason);
  if (profile != NULL && has_runtime_address) ++profile->runtime_address_view_starts;
  return work_queue_push(queue, section_index, offset, confidence, reason, source_section_index,
    source_offset, has_runtime_address, runtime_address, trace_state, allow_trace_variant);
}

static uint32_t fixup_width_bytes_local(const M68kFixup *fixup) {
  if (fixup == NULL) return 0U;
  switch (fixup->width) {
    case M68K_FIXUP_WIDTH_8: return 1U;
    case M68K_FIXUP_WIDTH_16: return 2U;
    case M68K_FIXUP_WIDTH_32: return 4U;
    default: return 0U;
  }
}

static int fixup_payload_fits_section_data_local(const M68kSection *section, const M68kFixup *fixup) {
  uint32_t width = fixup_width_bytes_local(fixup);
  if (section == NULL || fixup == NULL || width == 0U) return 0;
  if (fixup->offset > section->data_size) return 0;
  return width <= section->data_size - fixup->offset;
}

static int read_fixup_payload_raw_local(const M68kSection *section, const M68kFixup *fixup,
    uint32_t *out_raw_value) {
  uint32_t width;
  if (out_raw_value != NULL) *out_raw_value = 0U;
  if (section == NULL || fixup == NULL || out_raw_value == NULL) return 0;
  width = fixup_width_bytes_local(fixup);
  if (width == 0U || !fixup_payload_fits_section_data_local(section, fixup)) return 0;
  if (width == 1U) *out_raw_value = section->data[fixup->offset];
  else if (width == 2U) *out_raw_value = m68k_read_u16be(section->data + fixup->offset);
  else *out_raw_value = m68k_read_u32be(section->data + fixup->offset);
  return 1;
}

static void relocation_failure_init(M68kFactsV2RelocationFailure *failure, const M68kFixup *fixup) {
  if (failure == NULL) return;
  memset(failure, 0, sizeof(*failure));
  failure->computed_target = -1;
  if (fixup == NULL) return;
  failure->section = (uint32_t)fixup->section_index;
  failure->offset = fixup->offset;
  failure->target_section = (uint32_t)fixup->target_section_index;
  failure->width = fixup_width_bytes_local(fixup);
  failure->platform_record_kind = fixup->platform_relocation_record_kind;
}

static void relocation_failure_set(M68kFactsV2RelocationFailure *failure, uint32_t reason,
    uint32_t raw_value, int64_t computed_target) {
  if (failure == NULL) return;
  failure->reason = reason;
  failure->raw_value = raw_value;
  failure->computed_target = computed_target;
}

static void profile_record_relocation_failure(M68kFactsV2Profile *profile,
    const M68kFactsV2RelocationFailure *failure) {
  if (profile == NULL) return;
  if (profile->relocation_failures == 0U && failure != NULL) {
    profile->first_relocation_failure_reason = failure->reason;
    profile->first_relocation_failure_section = failure->section;
    profile->first_relocation_failure_offset = failure->offset;
    profile->first_relocation_failure_target_section = failure->target_section;
    profile->first_relocation_failure_width = failure->width;
    profile->first_relocation_failure_raw_value = failure->raw_value;
    profile->first_relocation_failure_computed_target = failure->computed_target;
  }
  ++profile->relocation_failures;
}

static void profile_record_relocation_anchor(M68kFactsV2Profile *profile,
    const M68kFactsV2RelocationFailure *anchor) {
  if (profile == NULL) return;
  if (profile->relocation_anchors == 0U && anchor != NULL) {
    profile->first_relocation_anchor_kind = anchor->anchor_kind;
    profile->first_relocation_anchor_section = anchor->section;
    profile->first_relocation_anchor_offset = anchor->offset;
    profile->first_relocation_anchor_target_section = anchor->target_section;
    profile->first_relocation_anchor_width = anchor->width;
    profile->first_relocation_anchor_platform_record_kind = anchor->platform_record_kind;
    profile->first_relocation_anchor_raw_value = anchor->raw_value;
    profile->first_relocation_anchor_addend = anchor->computed_target;
  }
  ++profile->relocation_anchors;
}

static uint32_t classify_out_of_range_relocation_anchor(const M68kObject *object,
    const M68kFixup *fixup, uint32_t width, uint32_t raw_value) {
  uint32_t platform_anchor;
  if (object == NULL || fixup == NULL) return M68K_FACTS_V2_RELOCATION_ANCHOR_NONE;
  platform_anchor = platform_facts_v2_relocation_anchor_kind(object->platform_backend_kind,
    object->platform_file_kind, fixup->kind, width, raw_value);
  switch (platform_anchor) {
  case PLATFORM_FACTS_V2_RELOCATION_ANCHOR_NEGATIVE:
    return M68K_FACTS_V2_RELOCATION_ANCHOR_NEGATIVE;
  case PLATFORM_FACTS_V2_RELOCATION_ANCHOR_POSITIVE:
    return M68K_FACTS_V2_RELOCATION_ANCHOR_POSITIVE;
  default:
    return M68K_FACTS_V2_RELOCATION_ANCHOR_NONE;
  }
}

static int facts_v2_fixup_addend_is_platform_normalized_target(const M68kObject *object,
    const M68kFixup *fixup, uint32_t width, uint32_t target_extent, uint32_t *out_offset) {
  if (object == NULL || fixup == NULL || out_offset == NULL) return 0;
  return platform_facts_v2_fixup_addend_is_normalized_target(object->platform_backend_kind,
    object->platform_file_kind, fixup->kind, fixup->has_target_section != 0, fixup->addend, width, target_extent,
    out_offset);
}

static int facts_v2_first_section_of_kind(const M68kObject *object, M68kSectionKind kind,
    size_t *out_index, const M68kSection **out_section) {
  size_t index;
  if (object == NULL) return 0;
  for (index = 0U; index < object->section_count; ++index) {
    if (object->sections[index].kind != kind) continue;
    if (out_index != NULL) *out_index = index;
    if (out_section != NULL) *out_section = &object->sections[index];
    return 1;
  }
  return 0;
}

static int facts_v2_platform_image_offset_target(const M68kObject *object, const M68kFixup *fixup,
    uint32_t raw_value, size_t *out_section_index, uint32_t *out_offset) {
  size_t text_index = 0U;
  size_t data_index = 0U;
  size_t bss_index = 0U;
  const M68kSection *text_section = NULL;
  const M68kSection *data_section = NULL;
  const M68kSection *bss_section = NULL;
  uint8_t target_kind = PLATFORM_FACTS_V2_IMAGE_OFFSET_TARGET_NONE;
  uint32_t target_offset = 0U;
  if (object == NULL || fixup == NULL || out_section_index == NULL || out_offset == NULL) return 0;
  if (!facts_v2_first_section_of_kind(object, M68K_SECTION_CODE, &text_index, &text_section) ||
      !facts_v2_first_section_of_kind(object, M68K_SECTION_DATA, &data_index, &data_section)) {
    return 0;
  }
  (void)facts_v2_first_section_of_kind(object, M68K_SECTION_BSS, &bss_index, &bss_section);
  if (!platform_facts_v2_image_offset_target(object->platform_backend_kind, object->platform_file_kind,
      fixup->kind, fixup_width_bytes_local(fixup), raw_value, text_section->size, data_section->size,
      bss_section != NULL, bss_section != NULL ? bss_section->size : 0U, &target_kind, &target_offset)) {
    return 0;
  }
  switch (target_kind) {
  case PLATFORM_FACTS_V2_IMAGE_OFFSET_TARGET_CODE:
    *out_section_index = text_index;
    *out_offset = target_offset;
    return 1;
  case PLATFORM_FACTS_V2_IMAGE_OFFSET_TARGET_DATA:
    *out_section_index = data_index;
    *out_offset = target_offset;
    return 1;
  case PLATFORM_FACTS_V2_IMAGE_OFFSET_TARGET_BSS:
    if (bss_section == NULL) return 0;
    *out_section_index = bss_index;
    *out_offset = target_offset;
    return 1;
  default:
    return 0;
  }
}

static int seed_runtime_address_space_from_policy(const M68kObject *object, const M68kAnalysisPolicy *policy,
    M68kRuntimeAddressSpace *runtime_addresses, M68kFactIR *facts, M68kFactsV2Profile *profile) {
  uint16_t range_index;
  if (object == NULL || policy == NULL || runtime_addresses == NULL) return -1;
  for (range_index = 0U; range_index < policy->runtime_range_count &&
       range_index < M68K_ANALYSIS_RUNTIME_RANGE_LIMIT; ++range_index) {
    const M68kAnalysisRuntimeRange *range = &policy->runtime_ranges[range_index];
    size_t section_index = range->has_section_index ? range->section_index : 0U;
    const M68kSection *section;
    uint32_t extent;
    uint32_t size;
    if (section_index >= object->section_count ||
        (range->use_mask != M68K_ANALYSIS_RUNTIME_RANGE_USE_DEFAULT &&
         (range->use_mask & M68K_ANALYSIS_RUNTIME_RANGE_USE_CONTROL_FLOW) == 0U)) continue;
    section = &object->sections[section_index];
    extent = section->size != 0U ? section->size : section->data_size;
    if (range->offset >= extent) continue;
    size = range->size != 0U && range->size <= extent - range->offset ? range->size : extent - range->offset;
    if (runtime_address_space_add(runtime_addresses, section_index, range->offset, range->runtime_address,
        size, M68K_FACT_RUNTIME_RANGE_KIND_POLICY, M68K_FACT_CONFIDENCE_REQUIRED, facts, profile) != 0) {
      return -1;
    }
  }
  return 0;
}

static int facts_v2_fixup_target_offset(const M68kObject *object, const M68kFixup *fixup,
    uint32_t *out_offset, M68kFactsV2RelocationFailure *out_failure) {
  const M68kSection *source_section;
  const M68kSection *target_section;
  uint32_t target_extent, width, target;
  uint32_t raw_value = 0U;
  int32_t signed_value = 0;
  int64_t computed_target = -1;
  relocation_failure_init(out_failure, fixup);
  if (object == NULL || fixup == NULL || out_offset == NULL || !fixup->has_target_section ||
      fixup->section_index >= object->section_count || fixup->target_section_index >= object->section_count) {
    relocation_failure_set(out_failure, M68K_FACTS_V2_RELOCATION_FAILURE_INVALID_FIXUP, 0U, -1);
    return 0;
  }
  source_section = &object->sections[fixup->section_index];
  target_section = &object->sections[fixup->target_section_index];
  target_extent = target_section->size != 0U ? target_section->size : target_section->data_size;
  width = fixup_width_bytes_local(fixup);
  if (width == 0U) {
    relocation_failure_set(out_failure, M68K_FACTS_V2_RELOCATION_FAILURE_BAD_WIDTH, 0U, -1);
    return 0;
  }
  if (!fixup_payload_fits_section_data_local(source_section, fixup)) {
    relocation_failure_set(out_failure, M68K_FACTS_V2_RELOCATION_FAILURE_PAYLOAD_OUT_OF_DATA, 0U, -1);
    return 0;
  }
  if (width == 1U) {
    raw_value = source_section->data[fixup->offset];
    signed_value = (int8_t)raw_value;
  } else if (width == 2U) {
    raw_value = m68k_read_u16be(source_section->data + fixup->offset);
    signed_value = (int16_t)raw_value;
  } else {
    raw_value = m68k_read_u32be(source_section->data + fixup->offset);
    signed_value = (int32_t)raw_value;
  }
  if (fixup->kind == M68K_FIXUP_PC_REL) computed_target = (int64_t)fixup->offset + (int64_t)signed_value;
  else if (fixup->kind == M68K_FIXUP_ABS || fixup->kind == M68K_FIXUP_SECTION_REL) computed_target = raw_value;
  else {
    relocation_failure_set(out_failure, M68K_FACTS_V2_RELOCATION_FAILURE_UNSUPPORTED_KIND, raw_value, -1);
    return 0;
  }
  if (computed_target >= 0 && computed_target <= UINT32_MAX) target = (uint32_t)computed_target;
  else target = UINT32_MAX;
  if (target > target_extent) {
    if (facts_v2_fixup_addend_is_platform_normalized_target(object, fixup, width, target_extent, &target)) {
      *out_offset = target;
      return 1;
    }
    uint32_t anchor_kind = classify_out_of_range_relocation_anchor(object, fixup, width, raw_value);
    if (out_failure != NULL) out_failure->anchor_kind = anchor_kind;
    if (anchor_kind != M68K_FACTS_V2_RELOCATION_ANCHOR_NONE) {
      int64_t addend = anchor_kind == M68K_FACTS_V2_RELOCATION_ANCHOR_NEGATIVE
        ? (int64_t)(int32_t)raw_value
        : computed_target;
      relocation_failure_set(out_failure, M68K_FACTS_V2_RELOCATION_FAILURE_NONE, raw_value, addend);
    } else {
      relocation_failure_set(out_failure, M68K_FACTS_V2_RELOCATION_FAILURE_TARGET_OUT_OF_RANGE, raw_value,
        computed_target);
    }
    return 0;
  }
  *out_offset = target;
  return 1;
}

/* Policy ranges here already exclude pointer-only observations. Source roots
   do not acquire entry lineage from a numeric source-to-runtime fallback. */
static int runtime_policy_entry_is_unique(const M68kRuntimeAddressSpace *space,
    size_t section_index, uint32_t address, int runtime_domain, uint32_t *out_offset) {
  size_t index; int found = 0, has_policy = 0; uint32_t selected = 0U;
  for (index = 0U; index < space->count; ++index) {
    const M68kRuntimeAddressRange *range = &space->ranges[index];
    uint32_t base, delta, value;
    if (range->section_index != section_index || range->kind != M68K_FACT_RUNTIME_RANGE_KIND_POLICY) continue;
    has_policy = 1;
    base = runtime_domain ? range->runtime_address : range->source_offset;
    if (address < base || (delta = address - base) >= range->size) continue;
    value = runtime_domain ? range->source_offset + delta : range->runtime_address - range->source_offset;
    if (found && selected != value) return 0;
    selected = value; found = 1;
  }
  if (!has_policy) { if (out_offset != NULL) *out_offset = address; return 1; }
  if (found && out_offset != NULL) *out_offset = selected;
  return found;
}

static int runtime_unphased_absolute_control(const M68kRuntimeAddressSpace *space,
    size_t section_index, const M68kFactsV2TraceState *state) {
  size_t index;
  if (state != NULL && state->established_entry_lineage) return 0;
  for (index = 0U; index < space->count; ++index) {
    const M68kRuntimeAddressRange *range = &space->ranges[index];
    if (range->section_index == section_index && range->kind == M68K_FACT_RUNTIME_RANGE_KIND_POLICY &&
        range->runtime_address != range->source_offset) return 1;
  }
  return 0;
}

/* Full and selected declaration output share this exact source-label
 * producer. Declared names are not executable roots or value assumptions. */
int m68k_facts_v2_visit_named_labels(const M68kObject *object,const M68kAnalysisPolicy *policy,
    int (*sink)(void *,uint32_t,uint32_t,uint8_t),void *user) {
  if(!object || !policy || !sink)return -1;
  for(size_t n=0;n<policy->named_label_count;++n) {
    const M68kAnalysisNamedLabel *label=policy->named_labels+n;
    size_t section=label->has_section_index?label->section_index:0;
    if(label->domain==M68K_ANALYSIS_LABEL_DOMAIN_RUNTIME || section>=object->section_count)continue;
    if(sink(user,(uint32_t)section,label->offset,M68K_FACT_CONFIDENCE_REQUIRED))return -1;
  }
  return 0;
}
static int named_label_lookup_sink(void *user,uint32_t section,uint32_t offset,uint8_t confidence) {
  return label_lookup_create_label(user,section,offset,confidence);
}

/* Rebuild the final label table from complete contributions, in the same
 * precedence as admission: independent roots, authored names, then requests.
 * Requests remain a multiset; this is the existing label table reducer. */
int m68k_facts_v2_join_source_labels(const M68kObject *object,const M68kDecodeIR *decode,
    const M68kAnalysisPolicy *policy,const M68kFactIR *facts,M68kFactIR *output) {
  if(!object || !decode || !policy || !facts || !output || !output->arena)return -1;
  M68kFactsV2LabelLookup lookup={0};
  if(label_lookup_build(&lookup,decode,output->arena))return -1;
  for(size_t n=0;n<facts->fact_count;++n) {
    const M68kFact *f=facts->facts+n;
    if(f->kind==M68K_FACT_CODE_START && f->reason<M68K_FACT_CODE_START_REASON_CONTROL_TARGET &&
        label_lookup_create_label(&lookup,f->section_index,f->offset,f->confidence))return -1;
  }
  if(m68k_facts_v2_visit_named_labels(object,policy,named_label_lookup_sink,&lookup))return -1;
  for(size_t n=0;n<facts->label_request_count;++n) {
    const M68kLabelRequest *r=facts->label_requests+n;
    if(label_lookup_create_label(&lookup,r->section_index,r->offset,r->confidence))return -1;
  }
  for(size_t n=0;n<lookup.point_count;++n) {
    const M68kAnalysisLabelPoint *p=lookup.points+n;
    if(m68k_fact_ir_append_label_request(output,p->section_index,p->offset,p->confidence))return -1;
  }
  return 0;
}

static int seed_facts_from_object(const M68kObject *object, const M68kAnalysisPolicy *policy,
    M68kFactIR *facts, M68kFactsV2LabelLookup *label_lookup, M68kFactsV2WorkQueue *queue,
    M68kRuntimeAddressSpace *runtime_addresses, M68kFactsV2Profile *profile) {
  size_t section_index, fixup_index, entry_index, symbol_index;
  size_t implicit_entry_section = (size_t)-1;
  if (object == NULL || policy == NULL || facts == NULL || label_lookup == NULL ||
      queue == NULL || runtime_addresses == NULL || profile == NULL)
    return -1;
  if (seed_runtime_address_space_from_policy(object, policy, runtime_addresses, facts, profile) != 0) return -1;
  /* A normal implicit executable entry belongs to the first section only. Later
     code sections need explicit policy, metadata, or analysis-discovered flow. */
  if (!policy->disable_implicit_entry_points && !policy->has_entry_offset &&
      object->section_count != 0U) {
    const M68kSection *entry_section = &object->sections[0];
    if (entry_section->kind == M68K_SECTION_CODE && entry_section->data_size != 0U)
      implicit_entry_section = 0U;
  }
  for (section_index = 0U; section_index < object->section_count; ++section_index) {
    const M68kSection *section = &object->sections[section_index];
    M68kFact fact;
    memset(&fact, 0, sizeof(fact));
    if (section->kind == M68K_SECTION_CODE && section->data_size != 0U &&
        section_index == implicit_entry_section) {
      M68kFactsV2TraceState entry_state;
      trace_state_init_unknown(&entry_state);
      entry_state.established_entry_lineage = (uint8_t)runtime_policy_entry_is_unique(
        runtime_addresses, section_index, 0U, 0, NULL);
      if (enqueue_code_start_runtime(facts, queue, profile, section_index, 0U, M68K_FACT_CONFIDENCE_REQUIRED,
          M68K_FACT_CODE_START_REASON_SECTION_ENTRY, section_index, 0U, 0U, 0U, &entry_state) != 0) return -1;
      if (label_lookup_create_label(label_lookup, section_index, 0U,
          M68K_FACT_CONFIDENCE_REQUIRED) != 0) return -1;
    } else if (section->data_size != 0U || section->size != 0U) {
      fact.kind = M68K_FACT_DATA_SPAN;
      fact.confidence = M68K_FACT_CONFIDENCE_REQUIRED;
      fact.section_index = section_index;
      fact.size = section->data_size != 0U ? section->data_size : section->size;
      if (m68k_fact_ir_append(facts, &fact) != 0) return -1;
    }
  }
  if (policy->has_entry_offset && object->section_count != 0U) {
    const M68kSection *section = &object->sections[0];
    uint32_t extent = section->size != 0U ? section->size : section->data_size;
    if (policy->entry_offset <= extent) {
      M68kFactsV2TraceState entry_state;
      trace_state_init_unknown(&entry_state);
      entry_state.established_entry_lineage = (uint8_t)runtime_policy_entry_is_unique(
        runtime_addresses, 0U, policy->entry_offset, 0, NULL);
      if (enqueue_code_start_runtime(facts, queue, profile, 0U, policy->entry_offset, M68K_FACT_CONFIDENCE_REQUIRED,
          M68K_FACT_CODE_START_REASON_POLICY_ENTRY_OFFSET, 0U, policy->entry_offset, 0U, 0U, &entry_state) != 0) return -1;
      if (label_lookup_create_label(label_lookup, 0U, policy->entry_offset,
          M68K_FACT_CONFIDENCE_REQUIRED) != 0)
        return -1;
    }
  }
  for (entry_index = 0U; entry_index < policy->entry_point_count; ++entry_index) {
    const M68kAnalysisEntryPoint *entry = &policy->entry_points[entry_index];
    size_t target_section = entry->has_section_index ? entry->section_index : 0U;
    if (target_section >= object->section_count) continue;
    if (enqueue_code_start_runtime_evidence_ex(facts, queue, profile, target_section, entry->offset,
        M68K_FACT_CONFIDENCE_REQUIRED, M68K_FACT_CODE_START_REASON_POLICY_ENTRY_POINT,
        code_start_evidence_from_entry_point_provenance_local(entry->provenance),
        target_section, entry->offset, 0U, 0U, NULL, 0U) != 0) return -1;
    if (label_lookup_create_label(label_lookup, target_section, entry->offset,
        M68K_FACT_CONFIDENCE_REQUIRED) != 0) return -1;
  }
  for (entry_index = 0U; entry_index < policy->runtime_entry_point_count &&
       entry_index < M68K_ANALYSIS_RUNTIME_ENTRY_POINT_LIMIT; ++entry_index) {
    const M68kAnalysisRuntimeEntryPoint *entry = &policy->runtime_entry_points[entry_index];
    size_t target_section = entry->has_section_index ? entry->section_index : 0U;
    const M68kSection *section;
    M68kFactsV2TraceState trace_state;
    uint32_t target_offset = 0U;
    if (target_section >= object->section_count) continue;
    section = &object->sections[target_section];
    if (!runtime_policy_entry_is_unique(runtime_addresses, target_section, entry->runtime_address, 1,
        &target_offset) || target_offset >= (section->size != 0U ? section->size : section->data_size)) {
      continue;
    }
    trace_state_init_unknown(&trace_state);
    trace_state.established_entry_lineage = 1U;
    if (enqueue_code_start_runtime_evidence_ex(facts, queue, profile, target_section, target_offset,
        M68K_FACT_CONFIDENCE_REQUIRED, M68K_FACT_CODE_START_REASON_POLICY_ENTRY_POINT,
        code_start_evidence_from_entry_point_provenance_local(entry->provenance),
        target_section, target_offset, 1U, entry->runtime_address, &trace_state, 0U) != 0) return -1;
    if (label_lookup_create_label(label_lookup, target_section, target_offset,
        M68K_FACT_CONFIDENCE_REQUIRED) != 0) return -1;
  }
  if(m68k_facts_v2_visit_named_labels(object,policy,named_label_lookup_sink,label_lookup))return -1;
  for (symbol_index = 0U; symbol_index < object->symbol_count; ++symbol_index) {
    const M68kSymbol *symbol = &object->symbols[symbol_index];
    const M68kSection *section;
    uint32_t extent;
    if (!symbol->defined || symbol->section_index >= object->section_count) continue;
    section = &object->sections[symbol->section_index];
    extent = section->size != 0U ? section->size : section->data_size;
    if (symbol->value > extent) continue;
    if (label_lookup_create_label(label_lookup, symbol->section_index, symbol->value,
        M68K_FACT_CONFIDENCE_REQUIRED) != 0) return -1;
  }
  for (fixup_index = 0U; fixup_index < object->fixup_count; ++fixup_index) {
    const M68kFixup *fixup = &object->fixups[fixup_index];
    M68kFactsV2RelocationFailure failure;
    M68kFact fact;
    uint32_t target_offset = 0U;
    uint32_t raw_value = 0U;
    int has_raw_value = 0;
    int has_target_section = fixup->has_target_section;
    size_t target_section_index = fixup->target_section_index;
    memset(&fact, 0, sizeof(fact));
    memset(&failure, 0, sizeof(failure));
    if (fixup->section_index < object->section_count)
      has_raw_value = read_fixup_payload_raw_local(&object->sections[fixup->section_index], fixup, &raw_value);
    if (fixup->has_target_section && !facts_v2_fixup_target_offset(object, fixup, &target_offset, &failure)) {
      if (failure.anchor_kind != M68K_FACTS_V2_RELOCATION_ANCHOR_NONE) {
        if (append_relocation_anchor_fact(facts, fixup, &failure) != 0) return -1;
        profile_record_relocation_anchor(profile, &failure);
        continue;
      }
      if (append_violation_fact(facts, fixup->section_index, fixup->offset, 0U) != 0) return -1;
      profile_record_relocation_failure(profile, &failure);
      continue;
    }
    if (!has_target_section && has_raw_value &&
        facts_v2_platform_image_offset_target(object, fixup, raw_value, &target_section_index, &target_offset)) {
      has_target_section = 1;
    }
    if (!has_target_section) {
      relocation_failure_init(&failure, fixup);
      relocation_failure_set(&failure, M68K_FACTS_V2_RELOCATION_FAILURE_TARGET_OUT_OF_RANGE, raw_value,
        (int64_t)raw_value);
      if (append_violation_fact(facts, fixup->section_index, fixup->offset, raw_value) != 0) return -1;
      profile_record_relocation_failure(profile, &failure);
      continue;
    }
    fact.kind = M68K_FACT_RELOCATION_REF;
    fact.confidence = M68K_FACT_CONFIDENCE_REQUIRED;
    fact.section_index = fixup->section_index;
    fact.offset = fixup->offset;
    fact.target_section_index = target_section_index;
    fact.target_offset = target_offset;
    if (has_raw_value && (fixup->kind == M68K_FIXUP_ABS || fixup->kind == M68K_FIXUP_SECTION_REL))
      fact.target_addend = raw_value;
    fact.size = fixup_width_bytes_local(fixup);
    fact.platform_record_kind = fixup->platform_relocation_record_kind;
    if (m68k_fact_ir_append(facts, &fact) != 0) return -1;
    if (has_target_section) {
      if (m68k_fact_ir_append_label_request(facts, target_section_index, fact.target_offset,
          M68K_FACT_CONFIDENCE_REQUIRED) != 0) return -1;
      if (label_lookup_create_label(label_lookup, target_section_index, fact.target_offset,
          M68K_FACT_CONFIDENCE_REQUIRED) != 0) return -1;
    }
  }
  return 0;
}

static int candidate_has_generated_conditional_branch_flow(const M68kDecodeCandidate *candidate) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  if (candidate == NULL || m68k_decode_candidate_to_instruction(candidate, &instruction) != 0) return 0;
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  return metadata != NULL && metadata->flow_kind == M68K_SIM_FLOW_BRANCH && metadata->flow_conditional != 0U;
}

static int candidate_has_normal_fallthrough(const M68kDecodeCandidate *candidate) {
  M68kInstructionIR instruction;
  if (candidate == NULL) return 0;
  if (m68k_decode_candidate_to_instruction(candidate, &instruction) != 0) return 1;
  return platform_instruction_has_normal_fallthrough(&instruction);
}

static int is_code_target_invalid_for_section(const M68kDecodeSectionIR *section,
    const M68kDecodeTarget *target) {
  if (section == NULL || target == NULL || !target->has_section) return 0;
  if (target->section_index != section->section_index) return 0;
  return target->offset >= section->size || (target->offset & 1U) != 0U;
}

static int candidate_has_invalid_code_target(const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *candidate, uint32_t *out_target_offset) {
  size_t target_index;
  if (section == NULL || candidate == NULL) return 0;
  for (target_index = 0U; target_index < candidate->target_count; ++target_index) {
    const M68kDecodeTarget *target = &candidate->targets[target_index];
    if (target->kind != M68K_DECODE_TARGET_BRANCH && target->kind != M68K_DECODE_TARGET_CALL &&
        target->kind != M68K_DECODE_TARGET_JUMP) {
      continue;
    }
    if (!is_code_target_invalid_for_section(section, target)) continue;
    if (out_target_offset != NULL) *out_target_offset = target->offset;
    return 1;
  }
  return 0;
}

static int operand_is_address_register_direct(const M68kAsmOperandValue *operand, uint8_t *out_reg) {
  if (operand == NULL) return 0;
  if (operand->kind == M68K_ASM_OPERAND_AN) {
    if (out_reg != NULL) *out_reg = operand->reg;
    return 1;
  }
  if (operand->kind == M68K_ASM_OPERAND_RN && operand->reg_is_address) {
    if (out_reg != NULL) *out_reg = operand->reg;
    return 1;
  }
  if (operand->kind == M68K_ASM_OPERAND_EA && operand->ea_mode == 1U) {
    if (out_reg != NULL) *out_reg = operand->ea_reg;
    return 1;
  }
  return 0;
}

static int operand_is_data_register_direct(const M68kAsmOperandValue *operand, uint8_t *out_reg) {
  if (operand == NULL) return 0;
  if (operand->kind == M68K_ASM_OPERAND_DN) {
    if (out_reg != NULL) *out_reg = operand->reg;
    return 1;
  }
  if (operand->kind == M68K_ASM_OPERAND_RN && !operand->reg_is_address) {
    if (out_reg != NULL) *out_reg = operand->reg;
    return 1;
  }
  if (operand->kind == M68K_ASM_OPERAND_EA && operand->ea_mode == 0U) {
    if (out_reg != NULL) *out_reg = operand->ea_reg;
    return 1;
  }
  return 0;
}

static int operand_is_stack_predecrement(const M68kAsmOperandValue *operand) {
  return operand != NULL && operand->kind == M68K_ASM_OPERAND_EA &&
    operand->ea_mode == 4U && operand->ea_reg == 7U;
}

static int operand_is_stack_postincrement(const M68kAsmOperandValue *operand) {
  return operand != NULL && operand->kind == M68K_ASM_OPERAND_EA &&
    operand->ea_mode == 3U && operand->ea_reg == 7U;
}

static int operand_is_stack_displacement(const M68kAsmOperandValue *operand, uint32_t displacement) {
  return operand != NULL && operand->kind == M68K_ASM_OPERAND_EA &&
    operand->ea_mode == 5U && operand->ea_reg == 7U && operand->value == displacement;
}

static int operand_stack_displacement_value(const M68kAsmOperandValue *operand, uint32_t *out_displacement) {
  if (out_displacement != NULL) *out_displacement = 0U;
  if (operand == NULL || operand->kind != M68K_ASM_OPERAND_EA ||
      operand->ea_mode != 5U || operand->ea_reg != 7U) {
    return 0;
  }
  if (out_displacement != NULL) *out_displacement = operand->value;
  return 1;
}

static int operand_is_postincrement_address_register(uint8_t kind, const M68kAsmOperandValue *operand,
    uint8_t *out_reg) {
  if (operand == NULL) return 0;
  if (kind == M68K_ASM_OPERAND_POSTINC) {
    if (out_reg != NULL) *out_reg = operand->reg;
    return 1;
  }
  if (operand->kind == M68K_ASM_OPERAND_EA && operand->ea_mode == 3U) {
    if (out_reg != NULL) *out_reg = operand->ea_reg;
    return 1;
  }
  return 0;
}

static int operand_is_plain_address_register_indirect(uint8_t kind, const M68kAsmOperandValue *operand,
    uint8_t *out_reg) {
  if (operand == NULL) return 0;
  if (kind == M68K_ASM_OPERAND_IND) {
    if (out_reg != NULL) *out_reg = operand->reg;
    return operand->reg < 8U;
  }
  if (operand->kind == M68K_ASM_OPERAND_EA && operand->ea_mode == 2U && operand->ea_reg < 8U) {
    if (out_reg != NULL) *out_reg = operand->ea_reg;
    return 1;
  }
  return 0;
}

static int operand_is_control_address_register_indirect(uint8_t kind, const M68kAsmOperandValue *operand,
    uint8_t *out_reg) {
  if (operand == NULL) return 0;
  if (kind == M68K_ASM_OPERAND_IND || kind == M68K_ASM_OPERAND_POSTINC ||
      kind == M68K_ASM_OPERAND_PREDEC) {
    if (operand->reg >= 8U) return 0;
    if (out_reg != NULL) *out_reg = operand->reg;
    return 1;
  }
  return operand_is_plain_address_register_indirect(kind, operand, out_reg);
}

static int operand_immediate_value(uint8_t kind, const M68kAsmOperandValue *operand, uint32_t *out_value) {
  if (operand == NULL || out_value == NULL) return 0;
  if (kind == M68K_ASM_OPERAND_IMM || operand->kind == M68K_ASM_OPERAND_IMM ||
      (operand->kind == M68K_ASM_OPERAND_EA && operand->ea_mode == 7U && operand->ea_reg == 4U)) {
    *out_value = operand->value;
    return 1;
  }
  return 0;
}

static int candidate_operand_runtime_address_value(const M68kDecodeCandidate *candidate, size_t operand_index,
    uint8_t platform_kind, uint32_t *out_value) {
  uint32_t value = 0U;
  if (candidate == NULL || operand_index >= candidate->operand_count || out_value == NULL) return 0;
  if (m68k_asm_operand_absolute_value(candidate->operand_kinds[operand_index], &candidate->operands[operand_index],
      &value)) {
    *out_value = value;
    return 1;
  }
  if (!operand_immediate_value(candidate->operand_kinds[operand_index], &candidate->operands[operand_index],
      &value)) {
    return 0;
  }
  if (operand_index == 0U && candidate->mnemonic_id == M68K_ASM_MNEMONIC_MOVEA &&
      candidate->operand_count == 2U) {
    uint8_t dest_reg = 0U;
    if (operand_is_address_register_direct(&candidate->operands[1], &dest_reg)) {
      *out_value = value;
      return 1;
    }
  }
  if (operand_index == 0U && candidate->mnemonic_id == M68K_ASM_MNEMONIC_MOVE &&
      candidate->size_suffix == 'l' && candidate->operand_count == 2U) {
    uint32_t dest_address = 0U;
    if (m68k_asm_operand_absolute_value(candidate->operand_kinds[1], &candidate->operands[1], &dest_address) &&
        (platform_facts_v2_is_callback_vector_slot(platform_kind, dest_address) ||
         platform_facts_v2_is_runtime_address_sink(platform_kind, dest_address))) {
      *out_value = value;
      return 1;
    }
  }
  *out_value = value;
  return 0;
}

static int candidate_immediate_operand_is_address_domain(const M68kDecodeCandidate *candidate, size_t operand_index) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  size_t other_index;
  if (candidate == NULL || operand_index >= candidate->operand_count ||
      m68k_decode_candidate_to_instruction(candidate, &instruction) != 0) {
    return 0;
  }
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (metadata == NULL || operand_index >= instruction.operand_count || operand_index >= 4U) return 0;
  if (metadata->operand_access_kinds[operand_index] == M68K_SIM_ACCESS_BRANCH_TARGET ||
      metadata->operand_access_kinds[operand_index] == M68K_SIM_ACCESS_COMPUTE_ADDRESS ||
      metadata->operand_result_kinds[operand_index] == M68K_SIM_RESULT_ADDRESS ||
      metadata->operand_result_kinds[operand_index] == M68K_SIM_RESULT_CONTROL_TARGET) {
    return 1;
  }
  if (metadata->operation_type != M68K_SIM_OP_COMPARE ||
      metadata->source_operand_index != operand_index) {
    return 0;
  }
  for (other_index = 0U; other_index < candidate->operand_count && other_index < 4U &&
       other_index < instruction.operand_count; ++other_index) {
    uint8_t reg = 0U;
    if (other_index == operand_index) continue;
    if (metadata->operand_access_kinds[other_index] != M68K_SIM_ACCESS_REGISTER_READ) continue;
    if (operand_is_address_register_direct(&candidate->operands[other_index], &reg)) return 1;
  }
  return 0;
}

static int candidate_operand_feeds_runtime_address_sink(const M68kDecodeCandidate *candidate,
    size_t operand_index, uint8_t platform_kind) {
  uint32_t dest_address = 0U;
  if (candidate == NULL || operand_index >= candidate->operand_count) return 0;
  if (operand_index == 0U && candidate->mnemonic_id == M68K_ASM_MNEMONIC_MOVE &&
      candidate->size_suffix == 'l' && candidate->operand_count == 2U &&
      m68k_asm_operand_absolute_value(candidate->operand_kinds[1], &candidate->operands[1], &dest_address)) {
    return platform_facts_v2_is_runtime_address_sink(platform_kind, dest_address);
  }
  return 0;
}

static int candidate_operand_is_control_runtime_ref(const M68kDecodeCandidate *candidate, size_t operand_index) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  if (candidate == NULL || operand_index >= candidate->operand_count) return 0;
  if (m68k_decode_candidate_to_instruction(candidate, &instruction) != 0) return 0;
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (metadata == NULL || operand_index >= instruction.operand_count) return 0;
  return metadata->operand_access_kinds[operand_index] == M68K_SIM_ACCESS_BRANCH_TARGET &&
    metadata->operand_result_kinds[operand_index] == M68K_SIM_RESULT_CONTROL_TARGET;
}

static int operand_uses_address_register_as_address(uint8_t kind, const M68kAsmOperandValue *operand, uint8_t reg) {
  if (operand == NULL || reg >= 8U) return 0;
  if ((kind == M68K_ASM_OPERAND_IND || kind == M68K_ASM_OPERAND_POSTINC ||
       kind == M68K_ASM_OPERAND_PREDEC) &&
      operand->reg == reg) {
    return 1;
  }
  if (operand->kind != M68K_ASM_OPERAND_EA) return 0;
  if (operand->ea_mode >= 2U && operand->ea_mode <= 6U && operand->ea_reg == reg) return 1;
  return 0;
}

static int candidate_uses_address_register_as_pointer(const M68kDecodeCandidate *candidate, uint8_t reg) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  size_t operand_index;
  if (candidate == NULL || reg >= 8U || m68k_decode_candidate_to_instruction(candidate, &instruction) != 0)
    return 0;
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (metadata == NULL) return 0;
  for (operand_index = 0U; operand_index < candidate->operand_count && operand_index < 4U; ++operand_index) {
    uint8_t access = metadata->operand_access_kinds[operand_index];
    if (access != M68K_SIM_ACCESS_MEMORY_READ && access != M68K_SIM_ACCESS_MEMORY_WRITE &&
        access != M68K_SIM_ACCESS_COMPUTE_ADDRESS && access != M68K_SIM_ACCESS_BRANCH_TARGET) {
      continue;
    }
    if (operand_uses_address_register_as_address(candidate->operand_kinds[operand_index],
        &candidate->operands[operand_index], reg)) {
      return 1;
    }
  }
  return 0;
}

static int candidate_pointer_arithmetic_updates_address_register(const M68kDecodeCandidate *candidate, uint8_t reg) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  size_t dest_index;
  uint8_t dest_reg = 0U;
  if (candidate == NULL || reg >= 8U || m68k_decode_candidate_to_instruction(candidate, &instruction) != 0)
    return 0;
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (metadata == NULL ||
      (metadata->operation_type != M68K_SIM_OP_ADD && metadata->operation_type != M68K_SIM_OP_SUB) ||
      metadata->dest_operand_index >= candidate->operand_count) {
    return 0;
  }
  dest_index = metadata->dest_operand_index;
  return operand_is_address_register_direct(&candidate->operands[dest_index], &dest_reg) && dest_reg == reg;
}

static int candidate_clobbers_address_register(const M68kDecodeCandidate *candidate, uint8_t reg) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  size_t operand_index;
  if (candidate == NULL || reg >= 8U || m68k_decode_candidate_to_instruction(candidate, &instruction) != 0)
    return 1;
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (metadata == NULL) return 1;
  if (candidate_pointer_arithmetic_updates_address_register(candidate, reg)) return 0;
  for (operand_index = 0U; operand_index < candidate->operand_count && operand_index < 4U; ++operand_index) {
    uint8_t written_reg = 0U;
    uint8_t access = metadata->operand_access_kinds[operand_index];
    if (access != M68K_SIM_ACCESS_REGISTER_WRITE && access != M68K_SIM_ACCESS_REGISTER_LIST_WRITE) continue;
    if (operand_is_address_register_direct(&candidate->operands[operand_index], &written_reg) && written_reg == reg)
      return 1;
  }
  return 0;
}

static const M68kDecodeCandidate *section_candidate_at_offset(const M68kDecodeSectionIR *section, uint32_t offset) {
  size_t index;
  if (section == NULL) return NULL;
  for (index = 0U; index < section->candidate_count; ++index) {
    if (section->candidates[index].offset == offset) return &section->candidates[index];
  }
  return NULL;
}

static int following_pointer_use_proves_runtime_address_label(const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *candidate, const uint8_t *accepted_start, uint8_t reg) {
  uint32_t cursor;
  uint32_t step;
  if (section == NULL || candidate == NULL || accepted_start == NULL || reg >= 8U ||
      candidate->byte_count == 0U || candidate->offset > UINT32_MAX - candidate->byte_count) {
    return 0;
  }
  cursor = candidate->offset + candidate->byte_count;
  for (step = 0U; step < 16U && cursor < section->size && cursor - candidate->offset <= 96U; ++step) {
    const M68kDecodeCandidate *next = section_candidate_at_offset(section, cursor);
    if (next == NULL || !accepted_start[cursor] || next->byte_count == 0U) return 0;
    if (candidate_uses_address_register_as_pointer(next, reg)) return 1;
    if (candidate_clobbers_address_register(next, reg)) return 0;
    if (!candidate_has_normal_fallthrough(next)) return 0;
    if (next->offset > UINT32_MAX - next->byte_count) return 0;
    cursor = next->offset + next->byte_count;
  }
  return 0;
}

static int runtime_address_space_target_is_discovered_copy(const M68kRuntimeAddressSpace *space,
    size_t section_index, uint32_t runtime_address, uint32_t target_offset) {
  size_t index;
  if (space == NULL) return 0;
  for (index = space->count; index > 0U; --index) {
    const M68kRuntimeAddressRange *map = &space->ranges[index - 1U];
    uint32_t delta;
    if (map->kind != M68K_FACT_RUNTIME_RANGE_KIND_DISCOVERED_COPY ||
        map->section_index != section_index || runtime_address < map->runtime_address) {
      continue;
    }
    delta = runtime_address - map->runtime_address;
    if (delta < map->size && map->source_offset <= UINT32_MAX - delta &&
        map->source_offset + delta == target_offset) {
      return 1;
    }
  }
  return 0;
}

static int runtime_address_ref_needs_target_label(const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *candidate, size_t operand_index, uint8_t platform_kind,
    const M68kRuntimeAddressSpace *runtime_addresses, const uint8_t *accepted_start, uint32_t target_offset,
    uint32_t runtime_address) {
  uint8_t dest_reg = 0U;
  if (runtime_address == target_offset) return 1;
  if (candidate_operand_is_control_runtime_ref(candidate, operand_index)) return 1;
  if (candidate_operand_feeds_runtime_address_sink(candidate, operand_index, platform_kind)) return 1;
  if (candidate != NULL && operand_index == 0U && candidate->mnemonic_id == M68K_ASM_MNEMONIC_MOVEA &&
      candidate->operand_count == 2U &&
      operand_is_address_register_direct(&candidate->operands[1], &dest_reg)) {
    if (section != NULL && accepted_start != NULL && target_offset < section->size &&
        accepted_start[target_offset] != 0U) {
      return 1;
    }
    return runtime_address_space_target_is_discovered_copy(runtime_addresses,
        section != NULL ? section->section_index : 0U, runtime_address, target_offset) &&
      following_pointer_use_proves_runtime_address_label(section, candidate, accepted_start, dest_reg);
  }
  return 1;
}

static int ir_operand_direct_data_register(const M68kOperandIR *operand, uint8_t *out_reg) {
  if (operand == NULL) return 0;
  if (operand->kind == M68K_ASM_OPERAND_DN) {
    if (out_reg != NULL) *out_reg = operand->value.reg;
    return 1;
  }
  if (operand->kind == M68K_ASM_OPERAND_RN && !operand->value.reg_is_address) {
    if (out_reg != NULL) *out_reg = operand->value.reg;
    return 1;
  }
  if (operand->kind == M68K_ASM_OPERAND_EA && operand->value.ea_mode == 0U) {
    if (out_reg != NULL) *out_reg = operand->value.ea_reg;
    return 1;
  }
  return 0;
}

static int ir_operand_direct_address_register(const M68kOperandIR *operand, uint8_t *out_reg) {
  if (operand == NULL) return 0;
  if (operand->kind == M68K_ASM_OPERAND_AN) {
    if (out_reg != NULL) *out_reg = operand->value.reg;
    return 1;
  }
  if (operand->kind == M68K_ASM_OPERAND_RN && operand->value.reg_is_address) {
    if (out_reg != NULL) *out_reg = operand->value.reg;
    return 1;
  }
  if (operand->kind == M68K_ASM_OPERAND_EA && operand->value.ea_mode == 1U) {
    if (out_reg != NULL) *out_reg = operand->value.ea_reg;
    return 1;
  }
  return 0;
}

static void trace_value_set_unknown(M68kFactsV2TraceValue *value) {
  if (value == NULL) return;
  memset(value, 0, sizeof(*value));
}

static void trace_value_set_constant(M68kFactsV2TraceValue *value, uint32_t constant) {
  if (value == NULL) return;
  memset(value, 0, sizeof(*value));
  value->kind = M68K_FACTS_V2_TRACE_CONSTANT;
  value->value = constant;
}

static void trace_value_set_constant_with_origin(M68kFactsV2TraceValue *value, uint32_t constant,
    size_t section_index, uint32_t offset, size_t operand_index) {
  trace_value_set_constant(value, constant);
  if (value == NULL || operand_index > UINT16_MAX) return;
  value->has_origin = 1U;
  value->origin_section_index = section_index;
  value->origin_offset = offset;
  value->origin_operand_index = (uint16_t)operand_index;
}

static void trace_value_set_source_offset(M68kFactsV2TraceValue *value, size_t section_index, uint32_t offset) {
  if (value == NULL) return;
  memset(value, 0, sizeof(*value));
  value->kind = M68K_FACTS_V2_TRACE_SOURCE_OFFSET;
  value->section_index = section_index;
  value->value = offset;
}

static void trace_value_set_source_offset_with_origin(M68kFactsV2TraceValue *value, size_t section_index,
    uint32_t offset, size_t origin_section_index, uint32_t origin_offset, size_t operand_index) {
  trace_value_set_source_offset(value, section_index, offset);
  if (value == NULL || operand_index > UINT16_MAX) return;
  value->has_origin = 1U;
  value->origin_section_index = origin_section_index;
  value->origin_offset = origin_offset;
  value->origin_operand_index = (uint16_t)operand_index;
}

static void trace_value_set_source_offset_with_reason(M68kFactsV2TraceValue *value, size_t section_index,
    uint32_t offset, uint32_t code_start_reason) {
  trace_value_set_source_offset(value, section_index, offset);
  if (value != NULL) value->code_start_reason = code_start_reason;
}

static void trace_value_set_runtime_address(M68kFactsV2TraceValue *value, uint32_t address) {
  if (value == NULL) return;
  memset(value, 0, sizeof(*value));
  value->kind = M68K_FACTS_V2_TRACE_RUNTIME_ADDRESS;
  value->value = address;
}

static void trace_value_set_runtime_address_with_origin(M68kFactsV2TraceValue *value, uint32_t address,
    size_t section_index, uint32_t offset, size_t operand_index) {
  trace_value_set_runtime_address(value, address);
  if (value == NULL || operand_index > UINT16_MAX) return;
  value->has_origin = 1U;
  value->origin_section_index = section_index;
  value->origin_offset = offset;
  value->origin_operand_index = (uint16_t)operand_index;
}

static int trace_value_set_target_set(M68kFactsV2TraceValue *value, Arena *arena, size_t section_index,
    const uint32_t *targets, uint32_t target_count) {
  uint32_t index;
  uint32_t *copied_targets;
  if (value == NULL) return -1;
  memset(value, 0, sizeof(*value));
  value->kind = M68K_FACTS_V2_TRACE_TARGET_SET;
  value->section_index = section_index;
  if (targets == NULL || target_count == 0U) return 0;
  if (arena == NULL || target_count > SIZE_MAX / sizeof(*copied_targets)) {
    trace_value_set_unknown(value);
    return -1;
  }
  copied_targets = (uint32_t *)arena_alloc(arena, (size_t)target_count * sizeof(*copied_targets));
  if (copied_targets == NULL) {
    trace_value_set_unknown(value);
    return -1;
  }
  value->target_count = target_count;
  value->targets = copied_targets;
  for (index = 0U; index < target_count; ++index) copied_targets[index] = targets[index];
  return 0;
}

static void trace_value_set_long_target_table(M68kFactsV2TraceValue *value, size_t section_index,
    uint32_t table_offset) {
  if (value == NULL) return;
  memset(value, 0, sizeof(*value));
  value->kind = M68K_FACTS_V2_TRACE_LONG_TARGET_TABLE;
  value->section_index = section_index;
  value->value = table_offset;
}

static void trace_value_set_word_relative_table(M68kFactsV2TraceValue *value, size_t section_index,
    uint32_t table_offset) {
  if (value == NULL) return;
  memset(value, 0, sizeof(*value));
  value->kind = M68K_FACTS_V2_TRACE_WORD_RELATIVE_TABLE;
  value->section_index = section_index;
  value->value = table_offset;
}

static void trace_value_set_word_relative_table_with_base(M68kFactsV2TraceValue *value, size_t section_index,
    uint32_t table_offset, uint32_t base_address) {
  trace_value_set_word_relative_table(value, section_index, table_offset);
  if (value == NULL) return;
  value->has_table_base_address = 1U;
  value->table_base_address = base_address;
}

static void trace_value_set_keyed_long_relative_table(M68kFactsV2TraceValue *value, size_t section_index,
    uint32_t table_offset) {
  if (value == NULL) return;
  memset(value, 0, sizeof(*value));
  value->kind = M68K_FACTS_V2_TRACE_KEYED_LONG_RELATIVE_TABLE;
  value->section_index = section_index;
  value->value = table_offset;
}

static int trace_value_advance(M68kFactsV2TraceValue *value, uint32_t delta) {
  if (value == NULL || value->kind == M68K_FACTS_V2_TRACE_UNKNOWN) return 0;
  if (value->kind == M68K_FACTS_V2_TRACE_TARGET_SET ||
      value->kind == M68K_FACTS_V2_TRACE_LONG_TARGET_TABLE ||
      value->kind == M68K_FACTS_V2_TRACE_WORD_RELATIVE_TABLE ||
      value->kind == M68K_FACTS_V2_TRACE_KEYED_LONG_RELATIVE_TABLE) {
    trace_value_set_unknown(value);
    return 0;
  }
  if (value->value > UINT32_MAX - delta) {
    trace_value_set_unknown(value);
    return 0;
  }
  value->value += delta;
  return 1;
}

static M68kFactsV2AbsoluteSlot *trace_state_find_absolute_slot(M68kFactsV2TraceState *state,
    uint32_t address) {
  size_t index;
  if (state == NULL) return NULL;
  for (index = 0U; index < M68K_FACTS_V2_TRACE_ABSOLUTE_SLOT_LIMIT; ++index) {
    if (state->absolute_slots[index].used && state->absolute_slots[index].address == address)
      return &state->absolute_slots[index];
  }
  return NULL;
}

static const M68kFactsV2AbsoluteSlot *trace_state_find_absolute_slot_const(const M68kFactsV2TraceState *state,
    uint32_t address) {
  size_t index;
  if (state == NULL) return NULL;
  for (index = 0U; index < M68K_FACTS_V2_TRACE_ABSOLUTE_SLOT_LIMIT; ++index) {
    if (state->absolute_slots[index].used && state->absolute_slots[index].address == address)
      return &state->absolute_slots[index];
  }
  return NULL;
}

static void trace_state_clear_absolute_slot(M68kFactsV2TraceState *state, uint32_t address) {
  M68kFactsV2AbsoluteSlot *slot = trace_state_find_absolute_slot(state, address);
  if (slot != NULL) memset(slot, 0, sizeof(*slot));
}

static void trace_state_set_absolute_slot(M68kFactsV2TraceState *state, uint32_t address,
    const M68kFactsV2TraceValue *value) {
  M68kFactsV2AbsoluteSlot *slot;
  size_t index;
  if (state == NULL || value == NULL) return;
  slot = trace_state_find_absolute_slot(state, address);
  if (slot == NULL) {
    for (index = 0U; index < M68K_FACTS_V2_TRACE_ABSOLUTE_SLOT_LIMIT; ++index) {
      if (!state->absolute_slots[index].used) {
        slot = &state->absolute_slots[index];
        break;
      }
    }
  }
  if (slot == NULL) return;
  memset(slot, 0, sizeof(*slot));
  slot->used = 1U;
  slot->address = address;
  slot->value = *value;
}

static M68kFactsV2StackSlot *trace_state_find_stack_slot(M68kFactsV2TraceState *state,
    uint32_t displacement) {
  size_t index;
  if (state == NULL) return NULL;
  for (index = 0U; index < M68K_FACTS_V2_TRACE_STACK_SLOT_LIMIT; ++index) {
    if (state->stack_slots[index].used && state->stack_slots[index].displacement == displacement)
      return &state->stack_slots[index];
  }
  return NULL;
}

static const M68kFactsV2StackSlot *trace_state_find_stack_slot_const(const M68kFactsV2TraceState *state,
    uint32_t displacement) {
  size_t index;
  if (state == NULL) return NULL;
  for (index = 0U; index < M68K_FACTS_V2_TRACE_STACK_SLOT_LIMIT; ++index) {
    if (state->stack_slots[index].used && state->stack_slots[index].displacement == displacement)
      return &state->stack_slots[index];
  }
  return NULL;
}

static void trace_state_set_stack_slot(M68kFactsV2TraceState *state, uint32_t displacement,
    const M68kFactsV2TraceValue *value) {
  M68kFactsV2StackSlot *slot;
  size_t index;
  if (state == NULL || value == NULL) return;
  slot = trace_state_find_stack_slot(state, displacement);
  if (slot == NULL) {
    for (index = 0U; index < M68K_FACTS_V2_TRACE_STACK_SLOT_LIMIT; ++index) {
      if (!state->stack_slots[index].used) {
        slot = &state->stack_slots[index];
        break;
      }
    }
  }
  if (slot == NULL) return;
  memset(slot, 0, sizeof(*slot));
  slot->used = 1U;
  slot->displacement = displacement;
  slot->value = *value;
}

static void trace_state_clear_stack_slots(M68kFactsV2TraceState *state) {
  if (state == NULL) return;
  memset(state->stack_slots, 0, sizeof(state->stack_slots));
}

static void trace_state_shift_stack_slots(M68kFactsV2TraceState *state, int32_t sp_delta) {
  size_t index;
  if (state == NULL) return;
  for (index = 0U; index < M68K_FACTS_V2_TRACE_STACK_SLOT_LIMIT; ++index) {
    M68kFactsV2StackSlot *slot = &state->stack_slots[index];
    int64_t displacement;
    if (!slot->used) continue;
    displacement = (int64_t)slot->displacement - (int64_t)sp_delta;
    if (displacement < 0 || displacement > 0xFFFF) {
      memset(slot, 0, sizeof(*slot));
      continue;
    }
    slot->displacement = (uint32_t)displacement;
  }
}

static void trace_state_push_stack_value(M68kFactsV2TraceState *state, const M68kFactsV2TraceValue *value) {
  if (state == NULL || value == NULL) return;
  trace_state_shift_stack_slots(state, -4);
  trace_state_set_stack_slot(state, 0U, value);
}

static void trace_state_pop_stack_long(M68kFactsV2TraceState *state) {
  M68kFactsV2StackSlot *slot;
  if (state == NULL) return;
  slot = trace_state_find_stack_slot(state, 0U);
  if (slot != NULL) memset(slot, 0, sizeof(*slot));
  trace_state_shift_stack_slots(state, 4);
}

static void trace_state_kill_register_writes(const M68kDecodeCandidate *candidate,
    M68kFactsV2TraceState *state) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  size_t operand_index;
  if (candidate == NULL || state == NULL) return;
  if (m68k_decode_candidate_to_instruction(candidate, &instruction) != 0) return;
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (metadata == NULL) return;
  for (operand_index = 0U; operand_index < instruction.operand_count && operand_index < 4U; ++operand_index) {
    uint8_t access = metadata->operand_access_kinds[operand_index];
    uint8_t reg = 0U;
    if (access != M68K_SIM_ACCESS_REGISTER_WRITE && access != M68K_SIM_ACCESS_REGISTER_LIST_WRITE)
      continue;
    if (ir_operand_direct_data_register(&instruction.operands[operand_index], &reg)) {
      if (state->reglist_copy_valid &&
          trace_reglist_mask_contains_register(state->reglist_copy_mask, 0U, reg)) {
        state->reglist_copy_valid = 0U;
      }
      trace_state_clear_data_register(state, reg);
    } else if (ir_operand_direct_address_register(&instruction.operands[operand_index], &reg)) {
      if (state->reglist_copy_valid &&
          trace_reglist_mask_contains_register(state->reglist_copy_mask, 1U, reg)) {
        state->reglist_copy_valid = 0U;
      }
      if (state->copied_entry_valid && state->copied_entry_dest_reg == reg)
        state->copied_entry_valid = 0U;
      trace_value_set_unknown(&state->a[reg]);
    } else {
      state->reglist_copy_valid = 0U;
      state->copied_entry_valid = 0U;
    }
  }
}

static uint8_t trace_candidate_transfer_width(const M68kDecodeCandidate *candidate) {
  if (candidate == NULL) return 0U;
  if (candidate->size_suffix == 'b') return 1U;
  if (candidate->size_suffix == 'w') return 2U;
  if (candidate->size_suffix == 'l') return 4U;
  return 0U;
}

static int trace_candidate_reglist_operand(const M68kDecodeCandidate *candidate,
    const M68kSimFormMetadata *metadata, size_t *out_operand_index, uint16_t *out_mask) {
  size_t operand_index;
  if (out_operand_index != NULL) *out_operand_index = 0U;
  if (out_mask != NULL) *out_mask = 0U;
  if (candidate == NULL || metadata == NULL || out_operand_index == NULL || out_mask == NULL) return 0;
  if (metadata->reglist_operand_index < candidate->operand_count &&
      candidate->operand_kinds[metadata->reglist_operand_index] == M68K_ASM_OPERAND_REGLIST) {
    *out_operand_index = metadata->reglist_operand_index;
    *out_mask = (uint16_t)candidate->operands[metadata->reglist_operand_index].value;
    return *out_mask != 0U;
  }
  for (operand_index = 0U; operand_index < candidate->operand_count && operand_index < 4U; ++operand_index) {
    uint8_t access = metadata->operand_access_kinds[operand_index];
    if (access != M68K_SIM_ACCESS_REGISTER_LIST_READ && access != M68K_SIM_ACCESS_REGISTER_LIST_WRITE) continue;
    if (candidate->operand_kinds[operand_index] != M68K_ASM_OPERAND_REGLIST) continue;
    *out_operand_index = operand_index;
    *out_mask = (uint16_t)candidate->operands[operand_index].value;
    return *out_mask != 0U;
  }
  return 0;
}

static int operand_is_predecrement_address_register(uint8_t kind, const M68kAsmOperandValue *operand,
    uint8_t *out_reg) {
  if (operand == NULL) return 0;
  if (kind == M68K_ASM_OPERAND_PREDEC) {
    if (out_reg != NULL) *out_reg = operand->reg;
    return 1;
  }
  if (operand->kind == M68K_ASM_OPERAND_EA && operand->ea_mode == 4U) {
    if (out_reg != NULL) *out_reg = operand->ea_reg;
    return 1;
  }
  return 0;
}

static int trace_candidate_memory_operand_index(const M68kDecodeCandidate *candidate,
    const M68kSimFormMetadata *metadata, uint8_t access_kind, size_t *out_operand_index) {
  size_t operand_index;
  if (out_operand_index != NULL) *out_operand_index = 0U;
  if (candidate == NULL || metadata == NULL || out_operand_index == NULL) return 0;
  if (metadata->address_operand_index < candidate->operand_count &&
      metadata->operand_access_kinds[metadata->address_operand_index] == access_kind) {
    *out_operand_index = metadata->address_operand_index;
    return 1;
  }
  for (operand_index = 0U; operand_index < candidate->operand_count && operand_index < 4U; ++operand_index) {
    if (metadata->operand_access_kinds[operand_index] == access_kind) {
      *out_operand_index = operand_index;
      return 1;
    }
  }
  return 0;
}

static int trace_state_operand_runtime_address(const M68kFactsV2TraceState *state,
    const M68kDecodeCandidate *candidate, size_t operand_index, uint32_t *out_address) {
  const M68kAsmOperandValue *operand;
  uint32_t absolute = 0U;
  uint8_t reg = 0U;
  int64_t address;
  int32_t displacement = 0;
  if (out_address != NULL) *out_address = 0U;
  if (state == NULL || candidate == NULL || out_address == NULL || operand_index >= candidate->operand_count)
    return 0;
  if (m68k_asm_operand_absolute_value(candidate->operand_kinds[operand_index], &candidate->operands[operand_index],
      &absolute)) {
    *out_address = absolute;
    return 1;
  }
  operand = &candidate->operands[operand_index];
  if (candidate->operand_kinds[operand_index] != M68K_ASM_OPERAND_EA || operand->ea_reg >= 8U)
    return 0;
  if (operand->ea_mode != 2U && operand->ea_mode != 5U) return 0;
  reg = operand->ea_reg;
  if (state->a[reg].kind != M68K_FACTS_V2_TRACE_RUNTIME_ADDRESS &&
      state->a[reg].kind != M68K_FACTS_V2_TRACE_CONSTANT) {
    return 0;
  }
  if (operand->ea_mode == 5U) displacement = (int32_t)(int16_t)(operand->value & 0xFFFFU);
  address = (int64_t)(uint64_t)state->a[reg].value + (int64_t)displacement;
  if (address < 0 || address > (int64_t)(uint64_t)UINT32_MAX) return 0;
  *out_address = (uint32_t)address;
  return 1;
}

static int candidate_operand_base_field_slot(const M68kDecodeCandidate *candidate, size_t operand_index,
    uint8_t *out_base_reg, int32_t *out_displacement) {
  const M68kAsmOperandValue *operand;
  if (out_base_reg != NULL) *out_base_reg = 0U;
  if (out_displacement != NULL) *out_displacement = 0;
  if (candidate == NULL || out_base_reg == NULL || out_displacement == NULL ||
      operand_index >= candidate->operand_count) {
    return 0;
  }
  operand = &candidate->operands[operand_index];
  if (candidate->operand_kinds[operand_index] != M68K_ASM_OPERAND_EA || operand->ea_reg >= 7U)
    return 0;
  if (operand->ea_mode == 2U) {
    *out_base_reg = operand->ea_reg;
    *out_displacement = 0;
    return 1;
  }
  if (operand->ea_mode == 5U) {
    *out_base_reg = operand->ea_reg;
    *out_displacement = (int32_t)(int16_t)(operand->value & 0xFFFFU);
    return 1;
  }
  return 0;
}

static void trace_state_apply_reglist_memory_read(size_t section_index, const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *candidate, const M68kRuntimeAddressSpace *runtime_addresses,
    M68kFactsV2TraceState *state) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  size_t reglist_operand = 0U, memory_operand = 0U;
  uint16_t mask = 0U;
  uint8_t width;
  uint32_t source_offset = 0U, size;
  if (section == NULL || candidate == NULL || runtime_addresses == NULL || state == NULL ||
      m68k_decode_candidate_to_instruction(candidate, &instruction) != 0) {
    return;
  }
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (metadata == NULL || metadata->operation_type != M68K_SIM_OP_MOVE_MULTIPLE ||
      metadata->multi_transfer_direction != M68K_SIM_MULTI_MEMORY_TO_REGISTER) {
    return;
  }
  width = trace_candidate_transfer_width(candidate);
  if (width == 0U ||
      !trace_candidate_reglist_operand(candidate, metadata, &reglist_operand, &mask) ||
      !trace_candidate_memory_operand_index(candidate, metadata, M68K_SIM_ACCESS_MEMORY_READ,
        &memory_operand) ||
      !trace_state_operand_storage_offset(runtime_addresses, section_index, section, candidate, state,
        memory_operand, &source_offset)) {
    return;
  }
  size = (uint32_t)m68k_popcount16(mask) * (uint32_t)width;
  if (size == 0U || source_offset > section->size || size > section->size - source_offset) return;
  (void)reglist_operand;
  state->reglist_copy_valid = 1U;
  state->reglist_copy_width = width;
  state->reglist_copy_mask = mask;
  state->reglist_copy_section_index = section_index;
  state->reglist_copy_offset = source_offset;
  state->reglist_copy_size = size;
}

static int trace_state_record_reglist_runtime_copy(M68kRuntimeAddressSpace *space, M68kFactIR *facts,
    M68kFactsV2Profile *profile, size_t section_index, const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *candidate, const M68kFactsV2TraceState *state) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  size_t reglist_operand = 0U;
  size_t memory_operand = 0U;
  uint16_t mask = 0U;
  uint8_t width;
  uint32_t runtime_address = 0U;
  (void)section_index;
  if (space == NULL || section == NULL || candidate == NULL || state == NULL || !state->reglist_copy_valid ||
      m68k_decode_candidate_to_instruction(candidate, &instruction) != 0) {
    return 0;
  }
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (metadata == NULL || metadata->operation_type != M68K_SIM_OP_MOVE_MULTIPLE ||
      metadata->multi_transfer_direction != M68K_SIM_MULTI_REGISTER_TO_MEMORY) {
    return 0;
  }
  width = trace_candidate_transfer_width(candidate);
  if (width == 0U || width != state->reglist_copy_width ||
      !trace_candidate_reglist_operand(candidate, metadata, &reglist_operand, &mask) ||
      mask != state->reglist_copy_mask ||
      !trace_candidate_memory_operand_index(candidate, metadata, M68K_SIM_ACCESS_MEMORY_WRITE,
        &memory_operand) ||
      !trace_state_operand_runtime_address(state, candidate, memory_operand, &runtime_address)) {
    return 0;
  }
  (void)reglist_operand;
  return runtime_address_space_add(space, state->reglist_copy_section_index,
    state->reglist_copy_offset, runtime_address, state->reglist_copy_size,
    M68K_FACT_RUNTIME_RANGE_KIND_DISCOVERED_COPY, M68K_FACT_CONFIDENCE_TOOL_INFERRED,
    facts, profile);
}

static void trace_state_apply_predecrement_copy_entry(size_t section_index, const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *candidate, const M68kFactsV2TraceState *before,
    M68kFactsV2TraceState *after) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  uint8_t source_reg = 0U, dest_reg = 0U, width;
  uint32_t count, size, source_start;
  if (section == NULL || candidate == NULL || before == NULL || after == NULL ||
      m68k_decode_candidate_to_instruction(candidate, &instruction) != 0) {
    return;
  }
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (metadata == NULL || metadata->operation_type != M68K_SIM_OP_MOVE || candidate->operand_count != 2U)
    return;
  width = trace_candidate_transfer_width(candidate);
  if (width == 0U ||
      !operand_is_predecrement_address_register(candidate->operand_kinds[0], &candidate->operands[0],
        &source_reg) ||
      !operand_is_predecrement_address_register(candidate->operand_kinds[1], &candidate->operands[1],
        &dest_reg) ||
      before->a[source_reg].kind != M68K_FACTS_V2_TRACE_SOURCE_OFFSET ||
      before->a[source_reg].section_index != section_index ||
      before->a[source_reg].value > section->size ||
      !m68k_bitset_u32_has(before->d_low16_known, 0U)) {
    return;
  }
  count = (uint32_t)before->d_low16[0] + 1U;
  if (count == 0U || count > UINT32_MAX / (uint32_t)width) return;
  size = count * (uint32_t)width;
  if (size == 0U || size > before->a[source_reg].value) return;
  source_start = before->a[source_reg].value - size;
  if (source_start >= section->size || size > section->size - source_start) return;
  after->copied_entry_valid = 1U;
  after->copied_entry_dest_reg = dest_reg;
  after->copied_entry_section_index = section_index;
  after->copied_entry_source_offset = source_start;
  after->copied_entry_size = size;
}

static int trace_state_move_copy_source_is_tracked_value(const M68kDecodeCandidate *candidate,
    size_t operand_index, const M68kFactsV2TraceState *state) {
  uint8_t reg = 0U;
  uint32_t value = 0U;
  if (candidate == NULL || state == NULL || operand_index >= candidate->operand_count) return 0;
  if (operand_is_data_register_direct(&candidate->operands[operand_index], &reg) ||
      operand_is_address_register_direct(&candidate->operands[operand_index], &reg) ||
      operand_is_stack_postincrement(&candidate->operands[operand_index])) {
    return 1;
  }
  if (operand_immediate_value(candidate->operand_kinds[operand_index], &candidate->operands[operand_index],
      &value)) {
    return 1;
  }
  return m68k_asm_operand_absolute_value(candidate->operand_kinds[operand_index], &candidate->operands[operand_index],
      &value) && trace_state_find_absolute_slot_const(state, value) != NULL;
}

static int trace_state_move_source_low16(size_t section_index, const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *candidate, size_t operand_index, const M68kFactsV2TraceState *state,
    uint16_t *out_value) {
  M68kFactsV2TraceValue value;
  uint8_t reg = 0U;
  uint32_t immediate = 0U;
  if (out_value != NULL) *out_value = 0U;
  if (candidate == NULL || state == NULL || out_value == NULL || operand_index >= candidate->operand_count) return 0;
  if (operand_is_data_register_direct(&candidate->operands[operand_index], &reg) &&
      m68k_bitset_u32_has(state->d_low16_known, reg)) {
    *out_value = state->d_low16[reg];
    return 1;
  }
  if (operand_immediate_value(candidate->operand_kinds[operand_index], &candidate->operands[operand_index],
      &immediate)) {
    *out_value = (uint16_t)(immediate & 0xFFFFU);
    return 1;
  }
  if (trace_value_from_candidate_source(section_index, section, candidate, operand_index, state, &value) &&
      (value.kind == M68K_FACTS_V2_TRACE_CONSTANT ||
       value.kind == M68K_FACTS_V2_TRACE_RUNTIME_ADDRESS)) {
    /* A source-coordinate address is not the WORD stored at that address. */
    *out_value = (uint16_t)(value.value & 0xFFFFU);
    return 1;
  }
  return 0;
}

static void trace_state_apply_value_transport(size_t section_index, const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *candidate, const M68kFactsV2TraceState *before,
    M68kFactsV2TraceState *after) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  M68kFactsV2TraceValue value;
  uint16_t low16 = 0U;
  uint8_t reg = 0U;
  if (section == NULL || candidate == NULL || before == NULL || after == NULL ||
      m68k_decode_candidate_to_instruction(candidate, &instruction) != 0) {
    return;
  }
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (metadata != NULL && metadata->operation_type == M68K_SIM_OP_SIGN_EXTEND &&
      candidate->mnemonic_id == M68K_ASM_MNEMONIC_EXT && candidate->size_suffix == 'l' &&
      candidate->operand_count == 1U && operand_is_data_register_direct(&candidate->operands[0], &reg) &&
      before->d[reg].kind == M68K_FACTS_V2_TRACE_WORD_RELATIVE_TABLE &&
      !before->d[reg].has_table_base_address) {
    after->d[reg] = before->d[reg]; after->d[reg].word_sign_extended = 1U;
    return;
  }
  if (metadata == NULL || metadata->operation_type != M68K_SIM_OP_MOVE ||
      metadata->source_operand_index >= candidate->operand_count ||
      metadata->dest_operand_index >= candidate->operand_count) {
    return;
  }
  if (candidate->size_suffix == 'w' &&
      trace_state_move_copy_source_is_tracked_value(candidate, metadata->source_operand_index, before) &&
      trace_value_from_candidate_source(section_index, section, candidate, metadata->source_operand_index,
        before, &value) && value.kind == M68K_FACTS_V2_TRACE_WORD_RELATIVE_TABLE &&
      !value.has_table_base_address) {
    if (operand_is_data_register_direct(&candidate->operands[metadata->dest_operand_index], &reg)) {
      after->d[reg] = value; after->d[reg].word_sign_extended = 0U;
      return;
    }
    if (operand_is_address_register_direct(&candidate->operands[metadata->dest_operand_index], &reg) && reg != 7U) {
      after->a[reg] = value; after->a[reg].word_sign_extended = 1U;
      return;
    }
  }
  if (operand_is_data_register_direct(&candidate->operands[metadata->dest_operand_index], &reg)) {
    if (candidate->size_suffix != 'l') {
      trace_state_clear_data_register(after, reg);
      if (candidate->size_suffix == 'w' &&
          trace_state_move_source_low16(section_index, section, candidate, metadata->source_operand_index,
            before, &low16)) {
        trace_state_set_data_register_low16(after, reg, low16, candidate->offset);
      }
      return;
    }
    if (!trace_state_move_copy_source_is_tracked_value(candidate, metadata->source_operand_index, before) ||
        !trace_value_from_candidate_source(section_index, section, candidate, metadata->source_operand_index,
          before, &value)) {
      trace_state_clear_data_register(after, reg);
      return;
    }
    after->d[reg] = value;
    if (value.kind == M68K_FACTS_V2_TRACE_CONSTANT) {
      m68k_bitset_u32_set(&after->d_low16_known, reg);
      m68k_bitset_u32_set(&after->d_low16_has_origin, reg);
      after->d_low16[reg] = (uint16_t)(value.value & 0xFFFFU);
      after->d_low16_origin_offset[reg] = candidate->offset;
    } else {
      uint8_t source_reg = 0U;
      if (operand_is_data_register_direct(&candidate->operands[metadata->source_operand_index], &source_reg) &&
          m68k_bitset_u32_has(before->d_low16_known, source_reg)) {
        m68k_bitset_u32_set(&after->d_low16_known, reg);
        m68k_bitset_u32_set(&after->d_low16_has_origin, reg);
        after->d_low16[reg] = before->d_low16[source_reg];
        after->d_low16_origin_offset[reg] = candidate->offset;
      } else {
        m68k_bitset_u32_clear(&after->d_low16_known, reg);
        m68k_bitset_u32_clear(&after->d_low16_has_origin, reg);
      }
    }
  } else if (operand_is_address_register_direct(&candidate->operands[metadata->dest_operand_index], &reg) &&
             reg != 7U) {
    if (candidate->size_suffix != 'l' ||
        !trace_state_move_copy_source_is_tracked_value(candidate, metadata->source_operand_index, before) ||
        !trace_value_from_candidate_source(section_index, section, candidate, metadata->source_operand_index,
          before, &value)) {
      trace_value_set_unknown(&after->a[reg]);
      return;
    }
    after->a[reg] = value;
  }
}

static int candidate_dbcc_counter_register_for_loop(const M68kDecodeCandidate *candidate,
    size_t section_index, uint32_t loop_member_offset, uint8_t *out_reg) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  size_t target_index;
  uint8_t reg = 0U;
  if (candidate == NULL || out_reg == NULL ||
      m68k_decode_candidate_to_instruction(candidate, &instruction) != 0) {
    return 0;
  }
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (metadata == NULL || metadata->operation_type != M68K_SIM_OP_DBCC ||
      metadata->source_operand_index >= candidate->operand_count ||
      !operand_is_data_register_direct(&candidate->operands[metadata->source_operand_index], &reg)) {
    return 0;
  }
  for (target_index = 0U; target_index < candidate->target_count; ++target_index) {
    const M68kDecodeTarget *target = &candidate->targets[target_index];
    if (target->kind == M68K_DECODE_TARGET_BRANCH && target->has_section &&
        target->section_index == section_index && target->offset <= loop_member_offset) {
      *out_reg = reg;
      return 1;
    }
  }
  return 0;
}

static int following_dbcc_loop_counter_register(M68kDecodeIR *decode, size_t section_index,
    const M68kDecodeSectionIR *section, const M68kDecodeCandidate *candidate, uint8_t max_cpu,
    uint8_t *out_reg) {
  uint32_t cursor;
  uint32_t step;
  if (decode == NULL || section == NULL || candidate == NULL || out_reg == NULL ||
      candidate->byte_count == 0U || candidate->offset > UINT32_MAX - candidate->byte_count) {
    return 0;
  }
  cursor = candidate->offset + candidate->byte_count;
  for (step = 0U; step < 6U && cursor < section->size && cursor - candidate->offset <= 24U; ++step) {
    const M68kDecodeCandidate *next = NULL;
    if (m68k_decode_ir_ensure_candidate_at(decode, section_index, cursor, max_cpu, &next,
        m68k_diag_sink(NULL)) != 0 || next == NULL || next->byte_count == 0U) {
      return 0;
    }
    if (candidate_dbcc_counter_register_for_loop(next, section_index, candidate->offset, out_reg)) return 1;
    if (!candidate_has_normal_fallthrough(next) || next->offset > UINT32_MAX - next->byte_count) return 0;
    cursor = next->offset + next->byte_count;
  }
  return 0;
}

static int candidate_branches_back_to_loop_member(const M68kDecodeCandidate *candidate,
    size_t section_index, uint32_t loop_member_offset) {
  size_t target_index;
  if (candidate == NULL) return 0;
  for (target_index = 0U; target_index < candidate->target_count; ++target_index) {
    const M68kDecodeTarget *target = &candidate->targets[target_index];
    if (target->kind == M68K_DECODE_TARGET_BRANCH && target->has_section &&
        target->section_index == section_index && target->offset <= loop_member_offset) {
      return 1;
    }
  }
  return 0;
}

static int candidate_decrements_data_register_by_one(const M68kDecodeCandidate *candidate, uint8_t *out_reg,
    uint32_t *out_width) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  uint8_t reg = 0U;
  uint32_t value = 0U;
  if (out_width != NULL) *out_width = 0U;
  if (candidate == NULL || out_reg == NULL || out_width == NULL ||
      m68k_decode_candidate_to_instruction(candidate, &instruction) != 0) {
    return 0;
  }
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (metadata == NULL || metadata->operation_type != M68K_SIM_OP_SUB ||
      metadata->source_operand_index >= candidate->operand_count ||
      metadata->dest_operand_index >= candidate->operand_count ||
      !operand_immediate_value(candidate->operand_kinds[metadata->source_operand_index],
        &candidate->operands[metadata->source_operand_index], &value) ||
      value != 1U ||
      !operand_is_data_register_direct(&candidate->operands[metadata->dest_operand_index], &reg)) {
    return 0;
  }
  *out_reg = reg;
  if (candidate->size_suffix == 'b') *out_width = 1U;
  else if (candidate->size_suffix == 'w') *out_width = 2U;
  else if (candidate->size_suffix == 'l') *out_width = 4U;
  else return 0;
  return 1;
}

static int following_decrement_branch_loop_counter_register(M68kDecodeIR *decode, size_t section_index,
    const M68kDecodeSectionIR *section, const M68kDecodeCandidate *candidate, uint8_t max_cpu,
    uint8_t *out_reg, uint8_t *out_use_full_counter) {
  uint32_t cursor;
  uint32_t step;
  uint8_t reg = 0U;
  uint32_t counter_width = 0U;
  int saw_decrement = 0;
  if (out_use_full_counter != NULL) *out_use_full_counter = 0U;
  if (decode == NULL || section == NULL || candidate == NULL || out_reg == NULL ||
      out_use_full_counter == NULL || candidate->byte_count == 0U ||
      candidate->offset > UINT32_MAX - candidate->byte_count) {
    return 0;
  }
  cursor = candidate->offset + candidate->byte_count;
  for (step = 0U; step < 6U && cursor < section->size && cursor - candidate->offset <= 24U; ++step) {
    const M68kDecodeCandidate *next = NULL;
    if (m68k_decode_ir_ensure_candidate_at(decode, section_index, cursor, max_cpu, &next,
        m68k_diag_sink(NULL)) != 0 || next == NULL || next->byte_count == 0U) {
      return 0;
    }
    if (!saw_decrement) {
      if (candidate_decrements_data_register_by_one(next, &reg, &counter_width)) {
        saw_decrement = 1;
      } else if (!candidate_has_normal_fallthrough(next)) {
        return 0;
      }
    } else if (candidate_branches_back_to_loop_member(next, section_index, candidate->offset)) {
      *out_reg = reg;
      *out_use_full_counter = counter_width == 4U ? 1U : 0U;
      return 1;
    } else if (!candidate_has_normal_fallthrough(next)) {
      return 0;
    }
    if (next->offset > UINT32_MAX - next->byte_count) return 0;
    cursor = next->offset + next->byte_count;
  }
  return 0;
}

static uint32_t trace_copy_size_from_counter_register(const M68kFactsV2TraceState *state, uint8_t reg,
    uint32_t width, uint32_t fallback_size, uint8_t inclusive_counter, uint8_t use_full_counter) {
  uint32_t count;
  uint32_t size;
  if (state == NULL || reg >= 8U || width == 0U ||
      !m68k_bitset_u32_has(state->d_low16_known, reg)) return fallback_size;
  if (use_full_counter && state->d[reg].kind == M68K_FACTS_V2_TRACE_CONSTANT) {
    count = state->d[reg].value;
  } else {
    count = (uint32_t)state->d_low16[reg] + (inclusive_counter ? 1U : 0U);
  }
  if (count != 0U && count <= UINT32_MAX / width) {
    size = count * width;
    if (size != 0U && size < fallback_size) return size;
  }
  return fallback_size;
}

static uint32_t trace_copy_size_from_state(const M68kFactsV2TraceState *state, uint32_t width,
    uint32_t candidate_offset, uint8_t has_loop_counter_reg, uint8_t loop_counter_reg,
    uint8_t loop_counter_is_inclusive, uint8_t loop_counter_uses_full_value, uint32_t fallback_size) {
  uint32_t count;
  uint32_t size;
  if (state == NULL || width == 0U) return fallback_size;
  if (has_loop_counter_reg) {
    return trace_copy_size_from_counter_register(state, loop_counter_reg, width, fallback_size,
      loop_counter_is_inclusive, loop_counter_uses_full_value);
  }
  if (m68k_bitset_u32_has(state->d_low16_known, 0U) &&
      m68k_bitset_u32_has(state->d_low16_has_origin, 0U) &&
      state->d_low16_origin_offset[0] < candidate_offset &&
      candidate_offset - state->d_low16_origin_offset[0] <= 8U) {
    count = (uint32_t)state->d_low16[0] + 1U;
    if (count != 0U && count <= UINT32_MAX / width) {
      size = count * width;
      if (size != 0U && size < fallback_size) return size;
    }
  }
  if (state->d[0].kind != M68K_FACTS_V2_TRACE_CONSTANT || state->d[0].value == UINT32_MAX) return fallback_size;
  count = state->d[0].value + 1U;
  if (count != 0U && count <= UINT32_MAX / width) {
    size = count * width;
    if (size != 0U && size < fallback_size) return size;
  }
  return fallback_size;
}

static int trace_state_record_runtime_copy(M68kDecodeIR *decode, M68kRuntimeAddressSpace *space, M68kFactIR *facts,
    M68kFactsV2Profile *profile, size_t section_index, const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *candidate, const M68kFactsV2TraceState *state, uint8_t max_cpu) {
  uint8_t source_reg = 0U, dest_reg = 0U, loop_counter_reg = 0U, has_loop_counter_reg = 0U;
  uint8_t loop_counter_is_inclusive = 0U;
  uint8_t loop_counter_uses_full_value = 0U;
  uint32_t width = 0U, fallback_size, copy_size;
  if (space == NULL || section == NULL || candidate == NULL || state == NULL) return 0;
  if (trace_state_record_reglist_runtime_copy(space, facts, profile, section_index, section, candidate,
      state) != 0) {
    return -1;
  }
  if (candidate->mnemonic_id != M68K_ASM_MNEMONIC_MOVE || candidate->operand_count != 2U)
    return 0;
  if (candidate->size_suffix == 'b') width = 1U;
  else if (candidate->size_suffix == 'w') width = 2U;
  else if (candidate->size_suffix == 'l') width = 4U;
  if (width == 0U) return 0;
  if (!operand_is_postincrement_address_register(candidate->operand_kinds[0], &candidate->operands[0],
      &source_reg) ||
      !operand_is_postincrement_address_register(candidate->operand_kinds[1], &candidate->operands[1],
      &dest_reg)) {
    return 0;
  }
  if (state->a[source_reg].kind != M68K_FACTS_V2_TRACE_SOURCE_OFFSET ||
      state->a[dest_reg].kind != M68K_FACTS_V2_TRACE_RUNTIME_ADDRESS ||
      state->a[source_reg].section_index != section_index ||
      state->a[source_reg].value >= section->size) {
    return 0;
  }
  fallback_size = section->size - state->a[source_reg].value;
  if (following_dbcc_loop_counter_register(decode, section_index, section, candidate, max_cpu, &loop_counter_reg)) {
    has_loop_counter_reg = 1U;
    loop_counter_is_inclusive = 1U;
  } else if (following_decrement_branch_loop_counter_register(decode, section_index, section, candidate, max_cpu,
      &loop_counter_reg, &loop_counter_uses_full_value)) {
    has_loop_counter_reg = 1U;
    loop_counter_is_inclusive = 0U;
  }
  copy_size = trace_copy_size_from_state(state, width, candidate->offset, has_loop_counter_reg, loop_counter_reg,
    loop_counter_is_inclusive, loop_counter_uses_full_value, fallback_size);
  if (copy_size > fallback_size) copy_size = fallback_size;
  return runtime_address_space_add(space, section_index, state->a[source_reg].value,
    state->a[dest_reg].value, copy_size, M68K_FACT_RUNTIME_RANGE_KIND_DISCOVERED_COPY,
    M68K_FACT_CONFIDENCE_TOOL_INFERRED, facts, profile);
}

static int trace_value_resolve_runtime_ref_target(const M68kRuntimeAddressSpace *runtime_addresses,
    size_t section_index, const M68kDecodeSectionIR *section, const M68kFactsV2TraceValue *value,
    uint32_t *out_target_offset, uint32_t *out_runtime_address) {
  uint32_t target_offset = 0U;
  uint32_t runtime_address = 0U;
  if (runtime_addresses == NULL || section == NULL || value == NULL || out_target_offset == NULL ||
      out_runtime_address == NULL) {
    return 0;
  }
  if (value->kind == M68K_FACTS_V2_TRACE_SOURCE_OFFSET) {
    if (value->section_index != section_index || value->value >= section->size) return 0;
    target_offset = value->value;
    if (!runtime_address_space_source_to_runtime_near(runtime_addresses, section_index, target_offset,
        0U, 0U, &runtime_address)) {
      runtime_address = target_offset;
    }
  } else if (value->kind == M68K_FACTS_V2_TRACE_RUNTIME_ADDRESS ||
             value->kind == M68K_FACTS_V2_TRACE_CONSTANT) {
    runtime_address = value->value;
    if (!runtime_address_space_translate(runtime_addresses, section_index, runtime_address, section->size,
        &target_offset)) {
      return 0;
    }
  } else {
    return 0;
  }
  *out_target_offset = target_offset;
  *out_runtime_address = runtime_address;
  return 1;
}

static int trace_state_record_runtime_sink_ref(const M68kRuntimeAddressSpace *runtime_addresses,
    M68kFactIR *facts, uint8_t platform_kind, size_t section_index, const M68kDecodeSectionIR *section,
    uint8_t *accepted_start, uint8_t *accepted_bytes, const M68kDecodeCandidate *candidate,
    const M68kFactsV2TraceState *state) {
  uint32_t sink_address = 0U;
  uint32_t target_offset = 0U;
  uint32_t runtime_address = 0U;
  uint8_t reg = 0U;
  const M68kFactsV2TraceValue *value = NULL;
  int ref_result;
  if (runtime_addresses == NULL || facts == NULL || section == NULL || accepted_start == NULL ||
      accepted_bytes == NULL || candidate == NULL || state == NULL) {
    return 0;
  }
  if (candidate->mnemonic_id != M68K_ASM_MNEMONIC_MOVE || candidate->size_suffix != 'l' ||
      candidate->operand_count != 2U) {
    return 0;
  }
  if (!trace_state_operand_runtime_address(state, candidate, 1U, &sink_address) ||
      !platform_facts_v2_is_runtime_address_sink(platform_kind, sink_address)) {
    return 0;
  }
  if (operand_is_data_register_direct(&candidate->operands[0], &reg)) {
    value = &state->d[reg];
  } else if (operand_is_address_register_direct(&candidate->operands[0], &reg)) {
    value = &state->a[reg];
  } else {
    return 0;
  }
  if (!trace_value_resolve_runtime_ref_target(runtime_addresses, section_index, section, value,
      &target_offset, &runtime_address)) {
    if (value->kind == M68K_FACTS_V2_TRACE_RUNTIME_ADDRESS ||
        value->kind == M68K_FACTS_V2_TRACE_CONSTANT) {
      ref_result = append_external_runtime_address_ref_fact(facts, section_index, candidate->offset,
        M68K_FACT_RUNTIME_ADDRESS_REF_NO_OPERAND, value->value, sink_address,
        (size_t)-1, 0U, M68K_FACT_CONFIDENCE_TOOL_INFERRED);
      if (ref_result < 0) return -1;
      if (value->has_origin) {
        ref_result = append_external_runtime_address_ref_fact(facts, value->origin_section_index,
          value->origin_offset, value->origin_operand_index, value->value, sink_address,
          (size_t)-1, 0U, M68K_FACT_CONFIDENCE_TOOL_INFERRED);
        if (ref_result < 0) return -1;
      }
    }
    return 0;
  }
  if (accepted_offset_is_interior(section, accepted_start, accepted_bytes, target_offset)) return 0;
  ref_result = append_runtime_address_ref_fact_with_sink(facts, section_index, candidate->offset,
    M68K_FACT_RUNTIME_ADDRESS_REF_NO_OPERAND, target_offset, runtime_address, sink_address,
    M68K_FACT_CONFIDENCE_TOOL_INFERRED);
  if (ref_result < 0) return -1;
  if (value->has_origin && value->origin_section_index == section_index) {
    const M68kDecodeCandidate *origin_candidate = m68k_decode_ir_find_candidate_at_offset(section,
      value->origin_offset);
    if (origin_candidate != NULL && origin_candidate->mnemonic_id == M68K_ASM_MNEMONIC_MOVEA) {
      int origin_ref_result = append_runtime_address_ref_fact_with_sink(facts, value->origin_section_index,
        value->origin_offset, value->origin_operand_index, target_offset, runtime_address, sink_address,
        M68K_FACT_CONFIDENCE_TOOL_INFERRED);
      if (origin_ref_result < 0) return -1;
    }
  }
  if (ref_result == 0) return 0;
  if (append_xref_fact(facts, section_index, candidate->offset, target_offset,
      M68K_FACT_CONFIDENCE_TOOL_INFERRED) != 0) {
    return -1;
  }
  return m68k_fact_ir_append_label_request(facts, section_index, target_offset,
    M68K_FACT_CONFIDENCE_TOOL_INFERRED);
}

static int trace_state_operand_storage_offset(const M68kRuntimeAddressSpace *runtime_addresses,
    size_t section_index, const M68kDecodeSectionIR *section, const M68kDecodeCandidate *candidate,
    const M68kFactsV2TraceState *state, size_t operand_index, uint32_t *out_offset) {
  const M68kAsmOperandValue *operand;
  uint32_t base = 0U;
  int32_t displacement = 0;
  int64_t target;
  if (out_offset != NULL) *out_offset = 0U;
  if (runtime_addresses == NULL || section == NULL || candidate == NULL || state == NULL ||
      out_offset == NULL || operand_index >= candidate->operand_count) {
    return 0;
  }
  if (candidate_operand_data_target_offset(candidate, operand_index, section_index, out_offset)) return 1;
  operand = &candidate->operands[operand_index];
  if (candidate->operand_kinds[operand_index] != M68K_ASM_OPERAND_EA || operand->ea_reg >= 8U) return 0;
  if (operand->ea_mode != 2U && operand->ea_mode != 5U) return 0;
  if (!trace_value_to_table_storage_offset(&state->a[operand->ea_reg], runtime_addresses, section_index,
      section->size, &base)) {
    return 0;
  }
  if (operand->ea_mode == 5U) displacement = (int32_t)(int16_t)(operand->value & 0xFFFFU);
  target = (int64_t)(uint64_t)base + (int64_t)displacement;
  if (target < 0 || target >= (int64_t)(uint64_t)section->size) return 0;
  *out_offset = (uint32_t)target;
  return 1;
}

static int trace_state_record_runtime_storage_sink_ref(const M68kRuntimeAddressSpace *runtime_addresses,
    M68kFactIR *facts, uint8_t platform_kind, size_t section_index, const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *candidate, const M68kFactsV2TraceState *state) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  M68kFactsV2TraceValue value;
  uint32_t sink_offset = 0U;
  uint8_t source_index;
  uint8_t dest_index;
  int ref_result;
  if (runtime_addresses == NULL || facts == NULL || section == NULL || candidate == NULL || state == NULL) return 0;
  if (m68k_decode_candidate_to_instruction(candidate, &instruction) != 0) return 0;
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (metadata == NULL) return 0;
  source_index = metadata->source_operand_index;
  dest_index = metadata->dest_operand_index;
  if (source_index >= candidate->operand_count || dest_index >= candidate->operand_count) return 0;
  if (metadata->operand_access_kinds[dest_index] != M68K_SIM_ACCESS_MEMORY_WRITE) return 0;
  if (!trace_state_operand_storage_offset(runtime_addresses, section_index, section, candidate, state,
      dest_index, &sink_offset)) {
    return 0;
  }
  if (platform_facts_v2_runtime_address_storage_sink_data_class_flags(platform_kind, section->data, section->size,
      sink_offset) == 0U) {
    return 0;
  }
  if (!trace_value_from_candidate_source(section_index, section, candidate, source_index, state, &value)) return 0;
  if ((value.kind != M68K_FACTS_V2_TRACE_RUNTIME_ADDRESS && value.kind != M68K_FACTS_V2_TRACE_CONSTANT) ||
      !value.has_origin) {
    return 0;
  }
  if (value.value < M68K_FACTS_V2_EXTERNAL_RUNTIME_ADDRESS_MIN) return 0;
  ref_result = append_external_runtime_address_ref_fact(facts, value.origin_section_index, value.origin_offset,
    value.origin_operand_index, value.value, 0U, section_index, sink_offset, M68K_FACT_CONFIDENCE_TOOL_INFERRED);
  return ref_result < 0 ? -1 : 0;
}

static int trace_value_from_candidate_source(size_t section_index, const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *candidate, size_t operand_index, const M68kFactsV2TraceState *state,
    M68kFactsV2TraceValue *out_value) {
  uint8_t reg = 0U;
  uint32_t value = 0U;
  const M68kFactsV2AbsoluteSlot *slot;
  const M68kFactsV2StackSlot *stack_slot;
  if (out_value != NULL) trace_value_set_unknown(out_value);
  if (section == NULL || candidate == NULL || state == NULL || out_value == NULL ||
      operand_index >= candidate->operand_count) {
    return 0;
  }
  if (operand_is_data_register_direct(&candidate->operands[operand_index], &reg)) {
    *out_value = state->d[reg];
    return out_value->kind != M68K_FACTS_V2_TRACE_UNKNOWN;
  }
  if (operand_is_address_register_direct(&candidate->operands[operand_index], &reg)) {
    *out_value = state->a[reg];
    return out_value->kind != M68K_FACTS_V2_TRACE_UNKNOWN;
  }
  if (m68k_asm_operand_absolute_value(candidate->operand_kinds[operand_index], &candidate->operands[operand_index],
      &value)) {
    slot = trace_state_find_absolute_slot_const(state, value);
    if (slot != NULL) {
      *out_value = slot->value;
      return out_value->kind != M68K_FACTS_V2_TRACE_UNKNOWN;
    }
    /* An absolute memory operand names storage, not the value read from it.
     * Only a proved slot content may flow here. Effective-address operations
     * use trace_value_from_candidate_address_operand instead; do not turn an
     * untracked read into either a source pointer or an invented code target. */
  }
  if (operand_is_stack_postincrement(&candidate->operands[operand_index])) {
    stack_slot = trace_state_find_stack_slot_const(state, 0U);
    if (stack_slot != NULL) {
      *out_value = stack_slot->value;
      return out_value->kind != M68K_FACTS_V2_TRACE_UNKNOWN;
    }
  }
  if (operand_immediate_value(candidate->operand_kinds[operand_index], &candidate->operands[operand_index],
      &value)) {
    if (candidate->size_suffix != 'l') return 0;
    trace_value_set_runtime_address_with_origin(out_value, value, section_index, candidate->offset, operand_index);
    return 1;
  }
  return 0;
}

static int trace_value_from_candidate_address_operand(size_t section_index, const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *candidate, size_t operand_index, M68kFactsV2TraceValue *out_value) {
  uint32_t value = 0U;
  if (out_value != NULL) trace_value_set_unknown(out_value);
  if (section == NULL || candidate == NULL || out_value == NULL || operand_index >= candidate->operand_count)
    return 0;
  if (candidate_operand_data_target_offset(candidate, operand_index, section_index, &value)) {
    trace_value_set_source_offset_with_origin(out_value, section_index, value, section_index, candidate->offset,
      operand_index);
    return 1;
  }
  if (m68k_asm_operand_absolute_value(candidate->operand_kinds[operand_index], &candidate->operands[operand_index],
      &value)) {
    trace_value_set_runtime_address_with_origin(out_value, value, section_index, candidate->offset, operand_index);
    return 1;
  }
  return 0;
}

static int control_address_to_section_offset(const M68kRuntimeAddressSpace *runtime_addresses,
    size_t section_index, uint32_t section_size, uint32_t address, uint32_t *out_offset) {
  uint32_t mapped_offset = 0U;
  if (out_offset != NULL) *out_offset = 0U;
  if (out_offset == NULL) return 0;
  if (runtime_address_space_translate(runtime_addresses, section_index, address, section_size,
      &mapped_offset)) {
    *out_offset = mapped_offset;
    return 1;
  }
  if (address < section_size) {
    *out_offset = address;
    return 1;
  }
  return 0;
}

static int trace_value_to_table_storage_offset(const M68kFactsV2TraceValue *value,
    const M68kRuntimeAddressSpace *runtime_addresses, size_t section_index, uint32_t section_size,
    uint32_t *out_offset) {
  uint32_t mapped_offset = 0U;
  if (out_offset != NULL) *out_offset = 0U;
  if (value == NULL || out_offset == NULL) return 0;
  if (value->kind == M68K_FACTS_V2_TRACE_SOURCE_OFFSET) {
    if (value->section_index != section_index || value->value >= section_size) return 0;
    *out_offset = value->value;
    return 1;
  }
  if (value->kind == M68K_FACTS_V2_TRACE_RUNTIME_ADDRESS ||
      value->kind == M68K_FACTS_V2_TRACE_CONSTANT) {
    if (!control_address_to_section_offset(runtime_addresses, section_index, section_size,
        value->value, &mapped_offset)) {
      return 0;
    }
    *out_offset = mapped_offset;
    return 1;
  }
  return 0;
}

static int trace_value_to_table_base_address(const M68kFactsV2TraceValue *value, size_t section_index,
    uint32_t section_size, uint32_t *out_address) {
  if (out_address != NULL) *out_address = 0U;
  if (value == NULL || out_address == NULL) return 0;
  if (value->kind == M68K_FACTS_V2_TRACE_SOURCE_OFFSET) {
    if (value->section_index != section_index || value->value >= section_size) return 0;
    *out_address = value->value;
    return 1;
  }
  if (value->kind == M68K_FACTS_V2_TRACE_RUNTIME_ADDRESS ||
      value->kind == M68K_FACTS_V2_TRACE_CONSTANT) {
    *out_address = value->value;
    return 1;
  }
  return 0;
}

static int candidate_operand_data_target_offset(const M68kDecodeCandidate *candidate, size_t operand_index,
    size_t section_index, uint32_t *out_offset) {
  size_t target_index;
  if (out_offset != NULL) *out_offset = 0U;
  if (candidate == NULL || out_offset == NULL) return 0;
  for (target_index = 0U; target_index < candidate->target_count; ++target_index) {
    const M68kDecodeTarget *target = &candidate->targets[target_index];
    if (target->kind == M68K_DECODE_TARGET_DATA && target->has_operand &&
        target->operand_index == operand_index && target->has_section &&
        target->section_index == section_index) {
      *out_offset = target->offset;
      return 1;
    }
  }
  return 0;
}

static int trace_state_indexed_table_base_offset(const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *candidate, size_t operand_index, const M68kFactsV2TraceState *state,
    const M68kRuntimeAddressSpace *runtime_addresses, uint32_t *out_offset) {
  const M68kAsmOperandValue *operand;
  uint32_t base = 0U;
  int32_t displacement = 0;
  int64_t target;
  if (out_offset != NULL) *out_offset = 0U;
  if (section == NULL || candidate == NULL || state == NULL || out_offset == NULL ||
      operand_index >= candidate->operand_count) {
    return 0;
  }
  if (candidate_operand_data_target_offset(candidate, operand_index, section->section_index, out_offset))
    return 1;
  operand = &candidate->operands[operand_index];
  if (candidate->operand_kinds[operand_index] != M68K_ASM_OPERAND_EA || operand->ea_reg >= 8U) return 0;
  if (!trace_value_to_table_storage_offset(&state->a[operand->ea_reg], runtime_addresses,
      section->section_index, section->size, &base))
    return 0;
  displacement = (int32_t)operand->value;
  target = (int64_t)(uint64_t)base + (int64_t)displacement;
  if (target < 0 || target >= (int64_t)(uint64_t)section->size) return 0;
  *out_offset = (uint32_t)target;
  return 1;
}

static int facts_v2_ea_shape_is_indexed_or_pc_indexed(uint8_t shape) {
  return shape == M68K_SIM_EA_SHAPE_INDEX || shape == M68K_SIM_EA_SHAPE_PC_INDEX;
}

static int facts_v2_instruction_operand_is_indexed_or_pc_indexed(const M68kInstructionIR *instruction,
    size_t operand_index) {
  if (instruction == NULL || operand_index >= instruction->operand_count) return 0;
  return facts_v2_ea_shape_is_indexed_or_pc_indexed(
    m68k_instruction_operand_decoded_ea_shape(&instruction->operands[operand_index]));
}

static int facts_v2_asm_operand_is_indexed_or_pc_indexed(const M68kAsmOperandValue *operand) {
  M68kOperandIR ir_operand;
  if (operand == NULL || operand->kind != M68K_ASM_OPERAND_EA) return 0;
  memset(&ir_operand, 0, sizeof(ir_operand));
  ir_operand.kind = M68K_ASM_OPERAND_EA;
  ir_operand.value = *operand;
  return facts_v2_ea_shape_is_indexed_or_pc_indexed(
    m68k_instruction_operand_decoded_ea_shape(&ir_operand));
}

static int control_target_starts_in_zero_padding(const M68kDecodeSectionIR *section, uint32_t target_offset) {
  enum { ZERO_PADDING_TARGET_MIN = 16U };
  uint32_t index;
  if (section == NULL || section->data == NULL || target_offset > section->size ||
      section->size - target_offset < ZERO_PADDING_TARGET_MIN) {
    return 0;
  }
  for (index = 0U; index < ZERO_PADDING_TARGET_MIN; ++index) {
    if (section->data[target_offset + index] != 0U) return 0;
  }
  return 1;
}

static int control_target_address_starts_in_zero_padding(const M68kDecodeSectionIR *section,
    const M68kRuntimeAddressSpace *runtime_addresses, size_t section_index, uint32_t target_address) {
  uint32_t target_offset = 0U;
  if (section == NULL) return 0;
  if (runtime_address_space_translate(runtime_addresses, section_index, target_address, section->size,
      &target_offset)) {
    return control_target_starts_in_zero_padding(section, target_offset);
  }
  if (target_address < section->size) return control_target_starts_in_zero_padding(section, target_address);
  return 0;
}

static void profile_record_table_target_set_limit_hit(M68kFactsV2Profile *profile,
    size_t section_index, uint32_t table_offset, uint32_t capacity) {
  if (profile == NULL) return;
  if (profile->table_target_set_limit_hits == 0U) {
    profile->first_table_target_set_limit_section = (uint32_t)section_index;
    profile->first_table_target_set_limit_offset = table_offset;
    profile->first_table_target_set_limit_capacity = capacity;
  }
  ++profile->table_target_set_limit_hits;
}

static uint32_t scan_long_control_target_table(const M68kDecodeSectionIR *section,
    const M68kRuntimeAddressSpace *runtime_addresses, const uint8_t *accepted_bytes, uint32_t table_offset,
    uint32_t *targets, uint32_t target_limit, M68kFactsV2Profile *profile) {
  uint32_t cursor;
  uint32_t target_count = 0U;
  if (section == NULL || section->data == NULL || (targets != NULL && target_limit == 0U) ||
      table_offset >= section->size) {
    return 0U;
  }
  for (cursor = table_offset; cursor + 4U <= section->size; cursor += 4U) {
    uint32_t target = m68k_read_u32be(section->data + cursor);
    uint32_t target_offset = 0U;
    if (accepted_range_has_code_byte_local(accepted_bytes, section->size, cursor, 4U)) break;
    if (target == 0U) continue;
    if ((target & 1U) != 0U || !control_address_to_section_offset(runtime_addresses,
        section->section_index, section->size, target, &target_offset)) {
      break;
    }
    if (control_target_starts_in_zero_padding(section, target_offset)) break;
    if (targets != NULL) {
      if (target_count >= target_limit) {
        profile_record_table_target_set_limit_hit(profile, section->section_index, table_offset, target_limit);
        return 0U;
      }
      targets[target_count] = target;
    }
    ++target_count;
  }
  return target_count >= 2U ? target_count : 0U;
}

static uint32_t scan_word_relative_control_target_table(const M68kDecodeSectionIR *section,
    const M68kRuntimeAddressSpace *runtime_addresses, const uint8_t *accepted_start,
    const uint8_t *accepted_bytes, uint32_t table_offset, uint32_t base_address, uint32_t *targets,
    uint32_t target_limit, uint8_t skip_zero_displacement, M68kFactsV2Profile *profile) {
  uint32_t cursor;
  uint32_t target_count = 0U;
  uint32_t first_forward_target = UINT32_MAX;
  uint32_t base_source_offset = 0U;
  uint8_t saw_far_displacement = 0U;
  if (section == NULL || section->data == NULL || (targets != NULL && target_limit == 0U) ||
      table_offset >= section->size || !control_address_to_section_offset(runtime_addresses,
        section->section_index, section->size, base_address, &base_source_offset)) {
    return 0U;
  }
  for (cursor = table_offset; cursor + 2U <= section->size; cursor += 2U) {
    int32_t displacement = (int32_t)(int16_t)m68k_read_u16be(section->data + cursor);
    int64_t target64 = (int64_t)(uint64_t)base_address + (int64_t)displacement;
    uint32_t target_address;
    uint32_t target_offset = 0U;
    if (accepted_range_has_code_byte_local(accepted_bytes, section->size, cursor, 2U)) break;
    if (skip_zero_displacement && displacement == 0) continue;
    if (target_count >= 2U && cursor == base_source_offset && displacement == 0) break;
    if (saw_far_displacement && target_count >= 2U && cursor != table_offset && displacement == 0 &&
        cursor + 4U <= section->size && m68k_read_u16be(section->data + cursor + 2U) == 0U) {
      break;
    }

    if (displacement < -M68K_FACTS_V2_WORD_DISPATCH_FAR_BOUNDARY_MIN ||
        displacement > M68K_FACTS_V2_WORD_DISPATCH_FAR_BOUNDARY_MIN) {
      saw_far_displacement = 1U;
    }
    if (target64 < 0 || target64 > (int64_t)(uint64_t)UINT32_MAX) break;
    target_address = (uint32_t)target64;
    if ((target_address & 1U) != 0U || !control_address_to_section_offset(runtime_addresses,
        section->section_index, section->size, target_address, &target_offset)) {
      break;
    }
    /* Already consumed table words are data, not another inferred handler.
     * In particular a following mask/padding zero must not add the table base
     * as a fictitious target. A distinct code base with a zero entry is valid. */
    if (target_offset >= table_offset && target_offset < cursor + 2U) break;
    /* Keep scan and enqueue admission identical: far WORD displacements
     * require independent accepted-entry evidence, never an opcode guess. */
    if ((displacement < -M68K_FACTS_V2_WORD_DISPATCH_LOCAL_LIMIT ||
         displacement > M68K_FACTS_V2_WORD_DISPATCH_LOCAL_LIMIT) &&
        (accepted_start == NULL || accepted_start[target_offset] == 0U)) break;
    if (control_target_starts_in_zero_padding(section, target_offset)) break;
    if (accepted_offset_is_interior(section, accepted_start, accepted_bytes, target_offset)) break;
    if (targets != NULL) {
      if (target_count >= target_limit) {
        profile_record_table_target_set_limit_hit(profile, section->section_index, table_offset, target_limit);
        return 0U;
      }
      targets[target_count] = target_address;
    }
    ++target_count;
    if (target_offset > table_offset && target_offset < first_forward_target)
      first_forward_target = target_offset;
    if (target_count >= 2U && first_forward_target != UINT32_MAX && cursor + 2U >= first_forward_target) break;
  }
  return target_count >= 2U ? target_count : 0U;
}

static uint32_t scan_keyed_long_relative_control_target_table(const M68kDecodeSectionIR *section,
    const M68kRuntimeAddressSpace *runtime_addresses, const uint8_t *accepted_start,
    const uint8_t *accepted_bytes, uint32_t table_offset, uint32_t base_address, uint32_t *targets,
    uint32_t target_limit, M68kFactsV2Profile *profile) {
  uint32_t cursor;
  uint32_t target_count = 0U;
  uint32_t first_forward_target = UINT32_MAX;
  if (section == NULL || section->data == NULL || runtime_addresses == NULL || accepted_start == NULL ||
      accepted_bytes == NULL || (targets != NULL && target_limit == 0U) || table_offset >= section->size) {
    return 0U;
  }
  for (cursor = table_offset; cursor + 4U <= section->size; cursor += 4U) {
    uint32_t entry = m68k_read_u32be(section->data + cursor);
    int32_t displacement;
    int64_t target64;
    uint32_t target_address;
    uint32_t target_offset = 0U;
    if (accepted_range_has_code_byte_local(accepted_bytes, section->size, cursor, 4U)) break;
    if (entry == 0U) break;
    displacement = (int32_t)(int16_t)((entry >> 16U) & 0xFFFFU);
    if (displacement < -M68K_FACTS_V2_WORD_DISPATCH_LOCAL_LIMIT ||
        displacement > M68K_FACTS_V2_WORD_DISPATCH_LOCAL_LIMIT) break;
    target64 = (int64_t)(uint64_t)base_address + (int64_t)displacement;
    if (target64 < 0 || target64 > (int64_t)(uint64_t)UINT32_MAX) break;
    target_address = (uint32_t)target64;
    if ((target_address & 1U) != 0U || !control_address_to_section_offset(runtime_addresses,
        section->section_index, section->size, target_address, &target_offset)) {
      break;
    }
    if (control_target_starts_in_zero_padding(section, target_offset)) break;
    if (accepted_offset_is_interior(section, accepted_start, accepted_bytes, target_offset)) break;
    if (targets != NULL) {
      if (target_count >= target_limit) {
        profile_record_table_target_set_limit_hit(profile, section->section_index, table_offset, target_limit);
        return 0U;
      }
      targets[target_count] = target_address;
    }
    ++target_count;
    if (target_offset > table_offset && target_offset < first_forward_target)
      first_forward_target = target_offset;
    if (target_count >= 2U && first_forward_target != UINT32_MAX && cursor + 4U >= first_forward_target)
      break;
  }
  return target_count >= 2U ? target_count : 0U;
}

static int trace_state_candidate_loads_long_target_table(const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *candidate, const M68kFactsV2TraceState *before,
    const M68kRuntimeAddressSpace *runtime_addresses, const uint8_t *accepted_bytes, uint8_t *out_dest_reg,
    M68kFactsV2TraceValue *out_value, M68kFactsV2TableBaseRef *out_base_ref, M68kFactsV2Profile *profile) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  uint8_t dest_reg = 0U;
  uint8_t base_reg = 0U;
  uint32_t table_offset = 0U;
  uint32_t scan_offset = 0U;
  uint32_t target_count;
  size_t source_index = (size_t)-1;
  size_t dest_index = (size_t)-1;
  size_t operand_index;
  if (out_dest_reg != NULL) *out_dest_reg = 0U;
  if (out_value != NULL) trace_value_set_unknown(out_value);
  if (out_base_ref != NULL) memset(out_base_ref, 0, sizeof(*out_base_ref));
  if (section == NULL || candidate == NULL || before == NULL || out_dest_reg == NULL || out_value == NULL ||
      m68k_decode_candidate_to_instruction(candidate, &instruction) != 0) {
    return 0;
  }
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (metadata == NULL) return 0;
  if (metadata->source_operand_index < candidate->operand_count)
    source_index = metadata->source_operand_index;
  if (metadata->dest_operand_index < candidate->operand_count)
    dest_index = metadata->dest_operand_index;
  for (operand_index = 0U; operand_index < candidate->operand_count && operand_index < 4U; ++operand_index) {
    if (source_index == (size_t)-1 &&
        metadata->operand_access_kinds[operand_index] == M68K_SIM_ACCESS_MEMORY_READ &&
        metadata->operand_ea_uses_index[operand_index]) {
      source_index = operand_index;
    }
    if (dest_index == (size_t)-1 &&
        metadata->operand_access_kinds[operand_index] == M68K_SIM_ACCESS_REGISTER_WRITE &&
        operand_is_address_register_direct(&candidate->operands[operand_index], &dest_reg)) {
      dest_index = operand_index;
    }
  }
  if ((source_index == (size_t)-1 || dest_index == (size_t)-1) && candidate->operand_count == 2U &&
      operand_is_address_register_direct(&candidate->operands[1], &dest_reg) &&
      candidate->operand_kinds[0] == M68K_ASM_OPERAND_EA &&
      facts_v2_instruction_operand_is_indexed_or_pc_indexed(&instruction, 0U)) {
    source_index = 0U;
    dest_index = 1U;
  }
  if (source_index >= candidate->operand_count || dest_index >= candidate->operand_count ||
      source_index >= instruction.operand_count || dest_index >= instruction.operand_count) {
    return 0;
  }
  if (!operand_is_address_register_direct(&candidate->operands[dest_index], &dest_reg)) return 0;
  if (!(metadata->operand_ea_uses_index[source_index] ||
        facts_v2_instruction_operand_is_indexed_or_pc_indexed(&instruction, source_index))) {
    return 0;
  }
  if (candidate->operand_kinds[source_index] == M68K_ASM_OPERAND_EA &&
      candidate->operands[source_index].ea_reg < 8U) {
    base_reg = candidate->operands[source_index].ea_reg;
  }
  if (!trace_state_indexed_table_base_offset(section, candidate, source_index, before,
      runtime_addresses, &table_offset))
    return 0;
  scan_offset = table_offset;
  (void)profile;
  target_count = scan_long_control_target_table(section, runtime_addresses, accepted_bytes, table_offset, NULL,
    0U, NULL);
  if (target_count == 0U && table_offset <= UINT32_MAX - 4U &&
      accepted_range_has_code_byte_local(accepted_bytes, section->size, table_offset, 4U)) {
    scan_offset = table_offset + 4U;
    target_count = scan_long_control_target_table(section, runtime_addresses, accepted_bytes, scan_offset, NULL,
      0U, NULL);
  }
  if (target_count == 0U) return 0;
  if (out_base_ref != NULL && base_reg < 8U && before->a[base_reg].kind == M68K_FACTS_V2_TRACE_RUNTIME_ADDRESS) {
    out_base_ref->valid = 1U;
    out_base_ref->has_origin = before->a[base_reg].has_origin;
    out_base_ref->origin_section_index = before->a[base_reg].origin_section_index;
    out_base_ref->origin_offset = before->a[base_reg].origin_offset;
    out_base_ref->origin_operand_index = before->a[base_reg].origin_operand_index;
    out_base_ref->table_offset = scan_offset;
    out_base_ref->base_runtime_address = before->a[base_reg].value;
  }
  *out_dest_reg = dest_reg;
  trace_value_set_long_target_table(out_value, section->section_index, scan_offset);
  return 1;
}

static int trace_state_candidate_adds_word_target_table(const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *candidate, const M68kFactsV2TraceState *before,
    const M68kRuntimeAddressSpace *runtime_addresses, const uint8_t *accepted_start,
    const uint8_t *accepted_bytes, uint8_t *out_dest_reg, M68kFactsV2TraceValue *out_value,
    M68kFactsV2Profile *profile) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  uint8_t dest_reg = 0U;
  uint32_t table_offset = 0U;
  uint32_t base_address = 0U;
  uint32_t target_count;
  size_t source_index = (size_t)-1;
  size_t dest_index = (size_t)-1;
  size_t operand_index;
  if (out_dest_reg != NULL) *out_dest_reg = 0U;
  if (out_value != NULL) trace_value_set_unknown(out_value);
  if (section == NULL || candidate == NULL || before == NULL || out_dest_reg == NULL || out_value == NULL ||
      accepted_start == NULL || accepted_bytes == NULL ||
      candidate->size_suffix != 'w' || m68k_decode_candidate_to_instruction(candidate, &instruction) != 0) {
    return 0;
  }
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (metadata == NULL || metadata->operation_type != M68K_SIM_OP_ADD) return 0;
  if (metadata->source_operand_index < candidate->operand_count)
    source_index = metadata->source_operand_index;
  if (metadata->dest_operand_index < candidate->operand_count)
    dest_index = metadata->dest_operand_index;
  for (operand_index = 0U; operand_index < candidate->operand_count && operand_index < 4U; ++operand_index) {
    if (source_index == (size_t)-1 &&
        metadata->operand_access_kinds[operand_index] == M68K_SIM_ACCESS_MEMORY_READ &&
        metadata->operand_ea_uses_index[operand_index]) {
      source_index = operand_index;
    }
    if (dest_index == (size_t)-1 &&
        metadata->operand_access_kinds[operand_index] == M68K_SIM_ACCESS_REGISTER_WRITE &&
        operand_is_address_register_direct(&candidate->operands[operand_index], &dest_reg)) {
      dest_index = operand_index;
    }
  }
  if (source_index >= candidate->operand_count || dest_index >= candidate->operand_count ||
      source_index >= instruction.operand_count || dest_index >= instruction.operand_count) {
    return 0;
  }
  if (!operand_is_address_register_direct(&candidate->operands[dest_index], &dest_reg)) return 0;
  if (!(metadata->operand_ea_uses_index[source_index] ||
        facts_v2_instruction_operand_is_indexed_or_pc_indexed(&instruction, source_index))) {
    return 0;
  }
  if (!trace_value_to_table_base_address(&before->a[dest_reg], section->section_index, section->size,
      &base_address))
    return 0;
  if (!trace_state_indexed_table_base_offset(section, candidate, source_index, before,
      runtime_addresses, &table_offset))
    return 0;
  target_count = scan_word_relative_control_target_table(section, runtime_addresses, accepted_start, accepted_bytes,
    table_offset, base_address, NULL, 0U, 0U, NULL);
  (void)profile;
  if (target_count == 0U) return 0;
  *out_dest_reg = dest_reg;
  trace_value_set_word_relative_table_with_base(out_value, section->section_index, table_offset, base_address);
  if (out_value != NULL && source_index <= UINT16_MAX) {
    out_value->has_origin = 1U;
    out_value->origin_section_index = section->section_index;
    out_value->origin_offset = candidate->offset;
    out_value->origin_operand_index = (uint16_t)source_index;
  }
  return 1;
}

static int trace_state_candidate_loads_word_relative_target_table(const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *candidate, const M68kFactsV2TraceState *before,
    const M68kRuntimeAddressSpace *runtime_addresses, const uint8_t *accepted_start,
    const uint8_t *accepted_bytes, uint8_t *out_dest_reg, uint8_t *out_dest_is_address,
    M68kFactsV2TraceValue *out_value) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  uint8_t dest_reg = 0U;
  uint32_t table_offset = 0U;
  size_t source_index = (size_t)-1;
  size_t dest_index = (size_t)-1;
  size_t operand_index;
  if (out_dest_reg != NULL) *out_dest_reg = 0U;
  if (out_dest_is_address != NULL) *out_dest_is_address = 0U;
  if (out_value != NULL) trace_value_set_unknown(out_value);
  (void)accepted_start;
  (void)accepted_bytes;
  if (section == NULL || candidate == NULL || before == NULL || out_dest_reg == NULL ||
      out_dest_is_address == NULL || out_value == NULL || accepted_start == NULL || accepted_bytes == NULL ||
      candidate->size_suffix != 'w' || m68k_decode_candidate_to_instruction(candidate, &instruction) != 0) {
    return 0;
  }
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (metadata == NULL || metadata->operation_type != M68K_SIM_OP_MOVE) return 0;
  if (metadata->source_operand_index < candidate->operand_count)
    source_index = metadata->source_operand_index;
  if (metadata->dest_operand_index < candidate->operand_count)
    dest_index = metadata->dest_operand_index;
  for (operand_index = 0U; operand_index < candidate->operand_count && operand_index < 4U; ++operand_index) {
    if (source_index == (size_t)-1 &&
        metadata->operand_access_kinds[operand_index] == M68K_SIM_ACCESS_MEMORY_READ &&
        metadata->operand_ea_uses_index[operand_index]) {
      source_index = operand_index;
    }
    if (dest_index == (size_t)-1 &&
        metadata->operand_access_kinds[operand_index] == M68K_SIM_ACCESS_REGISTER_WRITE &&
        (operand_is_data_register_direct(&candidate->operands[operand_index], &dest_reg) ||
         operand_is_address_register_direct(&candidate->operands[operand_index], &dest_reg))) {
      dest_index = operand_index;
    }
  }
  if (source_index >= candidate->operand_count || dest_index >= candidate->operand_count ||
      source_index >= instruction.operand_count || dest_index >= instruction.operand_count) {
    return 0;
  }
  if (operand_is_address_register_direct(&candidate->operands[dest_index], &dest_reg)) {
    *out_dest_is_address = 1U;
  } else if (!operand_is_data_register_direct(&candidate->operands[dest_index], &dest_reg)) {
    return 0;
  }
  if (!(metadata->operand_ea_uses_index[source_index] ||
        facts_v2_instruction_operand_is_indexed_or_pc_indexed(&instruction, source_index))) {
    return 0;
  }
  if (!trace_state_indexed_table_base_offset(section, candidate, source_index, before,
      runtime_addresses, &table_offset))
    return 0;
  *out_dest_reg = dest_reg;
  trace_value_set_word_relative_table(out_value, section->section_index, table_offset);
  out_value->word_sign_extended = *out_dest_is_address;
  out_value->has_origin = 1U;
  out_value->origin_section_index = section->section_index;
  out_value->origin_offset = candidate->offset;
  out_value->origin_operand_index = (uint16_t)source_index;
  return 1;
}

static int trace_state_candidate_loads_keyed_long_relative_table_entry(const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *candidate, const M68kFactsV2TraceState *before,
    const M68kRuntimeAddressSpace *runtime_addresses, uint8_t *out_dest_reg,
    M68kFactsV2TraceValue *out_value) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  uint8_t source_reg = 0U;
  uint8_t dest_reg = 0U;
  uint32_t table_offset = 0U;
  size_t source_index = (size_t)-1;
  size_t dest_index = (size_t)-1;
  if (out_dest_reg != NULL) *out_dest_reg = 0U;
  if (out_value != NULL) trace_value_set_unknown(out_value);
  if (section == NULL || candidate == NULL || before == NULL || runtime_addresses == NULL ||
      out_dest_reg == NULL || out_value == NULL || candidate->size_suffix != 'l' ||
      m68k_decode_candidate_to_instruction(candidate, &instruction) != 0) {
    return 0;
  }
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (metadata == NULL || metadata->operation_type != M68K_SIM_OP_MOVE) return 0;
  if (metadata->source_operand_index < candidate->operand_count)
    source_index = metadata->source_operand_index;
  if (metadata->dest_operand_index < candidate->operand_count)
    dest_index = metadata->dest_operand_index;
  if (source_index >= candidate->operand_count || dest_index >= candidate->operand_count ||
      source_index >= instruction.operand_count || dest_index >= instruction.operand_count) {
    return 0;
  }
  if (!operand_is_postincrement_address_register(candidate->operand_kinds[source_index],
      &candidate->operands[source_index], &source_reg) ||
      !operand_is_data_register_direct(&candidate->operands[dest_index], &dest_reg) ||
      !trace_value_to_table_storage_offset(&before->a[source_reg], runtime_addresses,
        section->section_index, section->size, &table_offset)) {
    return 0;
  }
  *out_dest_reg = dest_reg;
  trace_value_set_keyed_long_relative_table(out_value, section->section_index, table_offset);
  return 1;
}

static int trace_state_candidate_swaps_keyed_long_relative_table_entry(const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *candidate, const M68kFactsV2TraceState *before,
    const M68kRuntimeAddressSpace *runtime_addresses, const uint8_t *accepted_start,
    const uint8_t *accepted_bytes, uint8_t *out_dest_reg, M68kFactsV2TraceValue *out_value,
    Arena *arena, M68kFactsV2Profile *profile) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  uint8_t reg = 0U;
  uint32_t table_offset = 0U;
  uint32_t base_address = 0U;
  uint32_t *targets;
  uint32_t target_count;
  if (out_dest_reg != NULL) *out_dest_reg = 0U;
  if (out_value != NULL) trace_value_set_unknown(out_value);
  if (section == NULL || candidate == NULL || before == NULL || runtime_addresses == NULL ||
      accepted_start == NULL || accepted_bytes == NULL || out_dest_reg == NULL || out_value == NULL ||
      candidate->operand_count != 1U || m68k_decode_candidate_to_instruction(candidate, &instruction) != 0) {
    return 0;
  }
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (metadata == NULL || metadata->operation_type != M68K_SIM_OP_SWAP_WORDS ||
      !operand_is_data_register_direct(&candidate->operands[0], &reg) ||
      before->d[reg].kind != M68K_FACTS_V2_TRACE_KEYED_LONG_RELATIVE_TABLE ||
      before->d[reg].section_index != section->section_index) {
    return 0;
  }
  table_offset = before->d[reg].value;
  base_address = table_offset;
  (void)runtime_address_space_source_to_runtime_near(runtime_addresses, section->section_index, table_offset,
    0U, 0U, &base_address);
  target_count = scan_keyed_long_relative_control_target_table(section, runtime_addresses, accepted_start,
    accepted_bytes, table_offset, base_address, NULL, 0U, NULL);
  if (target_count == 0U) return 0;
  if (arena == NULL || target_count > SIZE_MAX / sizeof(*targets)) return 0;
  targets = (uint32_t *)arena_alloc(arena, (size_t)target_count * sizeof(*targets));
  if (targets == NULL) return -1;
  if (scan_keyed_long_relative_control_target_table(section, runtime_addresses, accepted_start, accepted_bytes,
      table_offset, base_address, targets, target_count, profile) != target_count) {
    return 0;
  }
  *out_dest_reg = reg;
  if (trace_value_set_target_set(out_value, arena, section->section_index, targets, target_count) != 0)
    return -1;
  return 1;
}

static void trace_state_apply_pc_indexed_lea(size_t section_index,
    const M68kDecodeSectionIR *section, const M68kDecodeCandidate *candidate,
    const M68kRuntimeAddressSpace *runtime_addresses, const M68kFactsV2TraceState *before,
    M68kFactsV2TraceState *after) {
  M68kInstructionIR instruction;
  const M68kAsmOperandValue *operand;
  const M68kFactsV2TraceValue *index;
  uint8_t dest_reg;
  uint32_t base_offset, base_address, scale;
  int64_t displacement, target;
  if (section == NULL || candidate == NULL || before == NULL || after == NULL) return;
  if (candidate->mnemonic_id != M68K_ASM_MNEMONIC_LEA || candidate->operand_count != 2U ||
      !facts_v2_asm_operand_is_indexed_or_pc_indexed(&candidate->operands[0]) ||
      !operand_is_address_register_direct(&candidate->operands[1], &dest_reg)) return;
  /* Unknown index is not zero. Discard any generic base-only interpretation. */
  trace_value_set_unknown(&after->a[dest_reg]);
  if (m68k_decode_candidate_to_instruction(candidate, &instruction) != 0 ||
      m68k_instruction_operand_decoded_ea_shape(&instruction.operands[0]) != M68K_SIM_EA_SHAPE_PC_INDEX)
    return;
  operand = &candidate->operands[0];
  if (operand->index_reg >= 8U ||
      operand->full_ext_base_suppress || operand->full_ext_index_suppress ||
      operand->full_ext_iis || operand->full_ext_outer_disp_size ||
      !candidate_operand_data_target_offset(candidate, 0U, section_index, &base_offset)) return;
  scale = operand->scale != 0U ? operand->scale : 1U;
  index = operand->index_is_address ? &before->a[operand->index_reg] : &before->d[operand->index_reg];
  if ((!operand->index_long || index->word_sign_extended) && scale == 1U &&
      index->kind == M68K_FACTS_V2_TRACE_WORD_RELATIVE_TABLE && !index->has_table_base_address &&
      index->section_index == section_index) {
    base_address = base_offset;
    (void)runtime_address_space_source_to_runtime_near(runtime_addresses, section_index,
      base_offset, 0U, 0U, &base_address);
    trace_value_set_word_relative_table_with_base(&after->a[dest_reg], section_index,
      index->value, base_address);
    after->a[dest_reg].has_origin = index->has_origin;
    after->a[dest_reg].origin_section_index = index->origin_section_index;
    after->a[dest_reg].origin_offset = index->origin_offset;
    after->a[dest_reg].origin_operand_index = index->origin_operand_index;
    return;
  }
  if (!operand->index_is_address && !operand->index_long &&
      m68k_bitset_u32_has(before->d_low16_known, operand->index_reg))
    displacement = (int32_t)m68k_sign_extend32(before->d_low16[operand->index_reg], 16U);
  else if (index->kind == M68K_FACTS_V2_TRACE_CONSTANT)
    displacement = operand->index_long ? (int32_t)index->value :
      (int32_t)m68k_sign_extend32(index->value, 16U);
  else return;
  target = (int64_t)base_offset + displacement * scale;
  if (target < 0 || target >= (int64_t)section->size) return;
  trace_value_set_source_offset_with_origin(&after->a[dest_reg], section_index,
    (uint32_t)target, section_index, candidate->offset, 0U);
}

static void trace_state_apply_known_effects(size_t section_index, const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *candidate, const M68kFactsV2RelocationLookup *relocation_lookup,
    const M68kFactIR *facts, M68kFactsV2TraceState *state) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata = NULL;
  uint8_t reg = 0U;
  uint32_t value = 0U;
  size_t target_section = 0U;
  uint32_t target_offset = 0U;
  int handled_stack_update = 0;
  int handled_relocated_address = 0;
  if (candidate == NULL || state == NULL) return;
  if (m68k_decode_candidate_to_instruction(candidate, &instruction) == 0)
    metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (metadata != NULL) {
    size_t i;
    for (i = 0U; i < candidate->operand_count; ++i) {
      uint32_t address, scalar = 0U;
      uint8_t source_reg;
      int known = 0;
      if (metadata->operand_access_kinds[i] != M68K_SIM_ACCESS_MEMORY_WRITE ||
          !m68k_asm_operand_absolute_value(candidate->operand_kinds[i], &candidate->operands[i], &address) ||
          address != ATARI_ST_MFP_VECTOR_REGISTER_ADDRESS) continue;
      if (candidate->mnemonic_id == M68K_ASM_MNEMONIC_MOVE && candidate->size_suffix == 'b' && i == 1U) {
        known = operand_immediate_value(candidate->operand_kinds[0], &candidate->operands[0], &scalar);
        if (!known && operand_is_data_register_direct(&candidate->operands[0], &source_reg) &&
            state->d[source_reg].kind == M68K_FACTS_V2_TRACE_CONSTANT) {
          known = 1; scalar = state->d[source_reg].value;
        }
      }
      state->vector_selection_known = known ? 1U : 0U;
      state->vector_selection = known ? (uint8_t)scalar : 0U;
    }
  }
  if (metadata != NULL && metadata->operation_type == M68K_SIM_OP_PUSH_EA &&
      metadata->source_operand_index < candidate->operand_count) {
    M68kFactsV2TraceValue pushed_value;
    if (trace_value_from_candidate_address_operand(section_index, section, candidate,
        metadata->source_operand_index, &pushed_value)) {
      trace_state_push_stack_value(state, &pushed_value);
      handled_stack_update = 1;
    }
  }
  if (candidate_is_long_immediate_to_data_register(candidate, &reg, &value)) {
    if (candidate->mnemonic_id == M68K_ASM_MNEMONIC_MOVEQ) {
      value = m68k_sign_extend32(value, 8U);
      trace_state_set_data_register_constant(state, reg, value);
    } else {
      trace_state_set_data_register_constant_with_origin(state, reg, value, section_index, candidate->offset, 0U);
    }
  } else if (candidate->mnemonic_id == M68K_ASM_MNEMONIC_MOVE && candidate->size_suffix == 'w' &&
      candidate->operand_count == 2U &&
      operand_immediate_value(candidate->operand_kinds[0], &candidate->operands[0], &value) &&
      operand_is_data_register_direct(&candidate->operands[1], &reg)) {
    trace_state_set_data_register_low16(state, reg, (uint16_t)(value & 0xFFFFU), candidate->offset);
  }
  if (candidate_is_long_immediate_to_data_register(candidate, &reg, &value) ||
      (candidate->mnemonic_id == M68K_ASM_MNEMONIC_MOVE && candidate->size_suffix == 'w' &&
       candidate->operand_count == 2U &&
       operand_immediate_value(candidate->operand_kinds[0], &candidate->operands[0], &value) &&
       operand_is_data_register_direct(&candidate->operands[1], &reg)))
    state->call_exposed_data_registers &= (uint8_t)~(1U << reg);
  if (candidate_lea_pc_relative_data_target(candidate, section_index,
      section != NULL && section->size <= UINT32_MAX ? (uint32_t)section->size : 0U, &reg, &value)) {
    trace_value_set_source_offset(&state->a[reg], section_index, value);
    state->call_exposed_address_registers &= (uint8_t)~(1U << reg);
  } else if (candidate_lea_relocated_address(relocation_lookup, facts, section_index, candidate, &reg,
      &target_section, &target_offset)) {
    trace_value_set_source_offset(&state->a[reg], target_section, target_offset);
    handled_relocated_address = 1;
    state->call_exposed_address_registers &= (uint8_t)~(1U << reg);
  } else if (candidate_moves_relocated_address_to_address_register(relocation_lookup, facts, section_index,
      candidate, &reg, &target_section, &target_offset)) {
    trace_value_set_source_offset(&state->a[reg], target_section, target_offset);
    handled_relocated_address = 1;
    state->call_exposed_address_registers &= (uint8_t)~(1U << reg);
  } else if (candidate_lea_absolute_address(candidate, &reg, &value)) {
    trace_value_set_runtime_address_with_origin(&state->a[reg], value, section_index, candidate->offset, 0U);
    state->call_exposed_address_registers &= (uint8_t)~(1U << reg);
  }
  if (!handled_relocated_address && candidate->mnemonic_id == M68K_ASM_MNEMONIC_MOVEA &&
      candidate->operand_count == 2U &&
      operand_immediate_value(candidate->operand_kinds[0], &candidate->operands[0], &value) &&
      operand_is_address_register_direct(&candidate->operands[1], &reg)) {
    trace_value_set_runtime_address_with_origin(&state->a[reg], value, section_index, candidate->offset, 0U);
    state->call_exposed_address_registers &= (uint8_t)~(1U << reg);
  } else if (candidate->mnemonic_id == M68K_ASM_MNEMONIC_MOVEA && candidate->size_suffix == 'l' &&
      candidate->operand_count == 2U &&
      m68k_asm_operand_absolute_value(candidate->operand_kinds[0], &candidate->operands[0], &value) &&
      operand_is_address_register_direct(&candidate->operands[1], &reg)) {
    const M68kFactsV2AbsoluteSlot *slot = trace_state_find_absolute_slot_const(state, value);
    if (slot != NULL) state->a[reg] = slot->value;
  }
  if (candidate->mnemonic_id == M68K_ASM_MNEMONIC_MOVE && candidate->operand_count == 2U) {
    uint8_t source_reg = 0U;
    uint8_t dest_reg = 0U;
    uint32_t width = 0U;
    uint32_t dest_address = 0U;
    if (candidate->size_suffix == 'b') width = 1U;
    else if (candidate->size_suffix == 'w') width = 2U;
    else if (candidate->size_suffix == 'l') width = 4U;
    if (width != 0U &&
        operand_is_postincrement_address_register(candidate->operand_kinds[0], &candidate->operands[0],
          &source_reg) &&
        operand_is_postincrement_address_register(candidate->operand_kinds[1], &candidate->operands[1],
          &dest_reg)) {
      trace_value_advance(&state->a[source_reg], width);
      trace_value_advance(&state->a[dest_reg], width);
    }
    if (m68k_asm_operand_absolute_value(candidate->operand_kinds[1], &candidate->operands[1], &dest_address)) {
      M68kFactsV2TraceValue stored_value;
      if (width == 4U && trace_value_from_candidate_source(section_index, section, candidate, 0U, state,
          &stored_value)) {
        trace_state_set_absolute_slot(state, dest_address, &stored_value);
      } else {
        trace_state_clear_absolute_slot(state, dest_address);
      }
    }
    if (width == 4U && operand_is_stack_predecrement(&candidate->operands[1])) {
      M68kFactsV2TraceValue pushed_value;
      if (trace_value_from_candidate_source(section_index, section, candidate, 0U, state, &pushed_value))
        trace_state_push_stack_value(state, &pushed_value);
      else trace_state_clear_stack_slots(state);
      handled_stack_update = 1;
    } else if (width == 4U && operand_is_stack_postincrement(&candidate->operands[0])) {
      trace_state_pop_stack_long(state);
      handled_stack_update = 1;
    }
  }
  if (!handled_stack_update && metadata != NULL) {
    size_t operand_index;
    if (metadata->sp_effect_count != 0U) {
      trace_state_clear_stack_slots(state);
      return;
    }
    for (operand_index = 0U; operand_index < candidate->operand_count && operand_index < 4U; ++operand_index) {
      if (metadata->operand_access_kinds[operand_index] == M68K_SIM_ACCESS_REGISTER_WRITE &&
          operand_is_address_register_direct(&candidate->operands[operand_index], &reg) && reg == 7U) {
        trace_state_clear_stack_slots(state);
        return;
      }
      if (metadata->operand_ea_register_updates[operand_index] != M68K_SIM_EA_UPDATE_NONE &&
          candidate->operands[operand_index].kind == M68K_ASM_OPERAND_EA &&
          candidate->operands[operand_index].ea_reg == 7U) {
        trace_state_clear_stack_slots(state);
        return;
      }
    }
  }
}

static int trace_state_after_candidate(size_t section_index, const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *candidate, const M68kFactsV2TraceState *before,
    const M68kFactsV2RelocationLookup *relocation_lookup, const M68kFactIR *facts,
    const M68kRuntimeAddressSpace *runtime_addresses, const uint8_t *accepted_start, const uint8_t *accepted_bytes,
    M68kFactsV2TraceState *after, Arena *arena, M68kFactsV2Profile *profile) {
  uint8_t table_dest_reg = 0U;
  uint8_t table_targets_are_data = 0U;
  uint8_t table_targets_are_address = 0U;
  M68kFactsV2TraceValue table_targets;
  uint8_t keyed_table_dest_reg = 0U;
  M68kFactsV2TraceValue keyed_table_value;
  int has_table_targets = 0;
  int has_keyed_table_value = 0;
  if (after == NULL) return 0;
  trace_value_set_unknown(&table_targets);
  trace_value_set_unknown(&keyed_table_value);
  has_table_targets = trace_state_candidate_loads_long_target_table(section, candidate, before, runtime_addresses,
    accepted_bytes, &table_dest_reg, &table_targets, NULL, profile);
  if (!has_table_targets) {
    has_table_targets = trace_state_candidate_adds_word_target_table(section, candidate, before,
      runtime_addresses, accepted_start, accepted_bytes, &table_dest_reg, &table_targets, profile);
  }
  if (!has_table_targets) {
    has_table_targets = trace_state_candidate_loads_word_relative_target_table(section, candidate, before,
      runtime_addresses, accepted_start, accepted_bytes, &table_dest_reg, &table_targets_are_address,
      &table_targets);
    table_targets_are_data = has_table_targets && !table_targets_are_address ? 1U : 0U;
  }
  if (!has_table_targets) {
    int swap_result = trace_state_candidate_swaps_keyed_long_relative_table_entry(section, candidate, before,
      runtime_addresses, accepted_start, accepted_bytes, &table_dest_reg, &table_targets, arena, profile);
    if (swap_result < 0) return -1;
    has_table_targets = swap_result;
    table_targets_are_data = has_table_targets ? 1U : table_targets_are_data;
  }
  has_keyed_table_value = trace_state_candidate_loads_keyed_long_relative_table_entry(section, candidate, before,
    runtime_addresses, &keyed_table_dest_reg, &keyed_table_value);
  if (before != NULL) *after = *before;
  else trace_state_init_unknown(after);
  trace_state_kill_register_writes(candidate, after);
  trace_state_apply_value_transport(section_index, section, candidate, before, after);
  trace_state_apply_known_effects(section_index, section, candidate, relocation_lookup, facts, after);
  trace_state_apply_reglist_memory_read(section_index, section, candidate, runtime_addresses, after);
  trace_state_apply_predecrement_copy_entry(section_index, section, candidate, before, after);
  if (has_table_targets && table_dest_reg < 8U) {
    if (table_targets_are_data) after->d[table_dest_reg] = table_targets;
    else after->a[table_dest_reg] = table_targets;
  }
  if (has_keyed_table_value && keyed_table_dest_reg < 8U) {
    after->d[keyed_table_dest_reg] = keyed_table_value;
  }
  trace_state_apply_pc_indexed_lea(section_index, section, candidate, runtime_addresses, before, after);
  return 0;
}

static int candidate_moves_word_data_reg_to_data_reg(const M68kDecodeCandidate *candidate,
    uint8_t *out_source_reg, uint8_t *out_dest_reg) {
  uint8_t source_reg = 0U;
  uint8_t dest_reg = 0U;
  if (candidate == NULL || candidate->mnemonic_id != M68K_ASM_MNEMONIC_MOVE ||
      candidate->size_suffix != 'w' || candidate->operand_count != 2U) {
    return 0;
  }
  if (!operand_is_data_register_direct(&candidate->operands[0], &source_reg) ||
      !operand_is_data_register_direct(&candidate->operands[1], &dest_reg)) {
    return 0;
  }
  if (out_source_reg != NULL) *out_source_reg = source_reg;
  if (out_dest_reg != NULL) *out_dest_reg = dest_reg;
  return 1;
}

static int candidate_moves_long_indirect_address_reg_to_same_reg(const M68kDecodeCandidate *candidate,
    uint8_t reg) {
  uint8_t source_reg = 0U;
  uint8_t dest_reg = 0U;
  return candidate != NULL && candidate->mnemonic_id == M68K_ASM_MNEMONIC_MOVEA &&
    candidate->size_suffix == 'l' && candidate->operand_count == 2U &&
    operand_is_plain_address_register_indirect(candidate->operand_kinds[0], &candidate->operands[0],
      &source_reg) &&
    operand_is_address_register_direct(&candidate->operands[1], &dest_reg) &&
    source_reg == reg && dest_reg == reg;
}

static int candidate_moves_long_address_reg_slot_to_same_reg(const M68kDecodeCandidate *candidate,
    uint8_t reg, int32_t displacement) {
  uint8_t source_reg = 0U;
  uint8_t dest_reg = 0U;
  int32_t slot_displacement = 0;
  return candidate != NULL && candidate->mnemonic_id == M68K_ASM_MNEMONIC_MOVEA &&
    candidate->size_suffix == 'l' && candidate->operand_count == 2U &&
    candidate_operand_base_field_slot(candidate, 0U, &source_reg, &slot_displacement) &&
    operand_is_address_register_direct(&candidate->operands[1], &dest_reg) &&
    source_reg == reg && dest_reg == reg && slot_displacement == displacement;
}

static int candidate_adds_address_reg_to_same_reg(const M68kDecodeCandidate *candidate, uint8_t reg) {
  uint8_t source_reg = 0U;
  uint8_t dest_reg = 0U;
  return candidate != NULL && candidate->mnemonic_id == M68K_ASM_MNEMONIC_ADDA &&
    candidate->size_suffix == 'l' && candidate->operand_count == 2U &&
    operand_is_address_register_direct(&candidate->operands[0], &source_reg) &&
    operand_is_address_register_direct(&candidate->operands[1], &dest_reg) &&
    source_reg == reg && dest_reg == reg;
}

static int candidate_dbcc_branches_to_offset_with_reg(const M68kDecodeCandidate *candidate, uint8_t reg,
    uint32_t target_offset) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  size_t target_index;
  uint8_t db_reg = 0U;
  if (candidate == NULL || m68k_decode_candidate_to_instruction(candidate, &instruction) != 0) return 0;
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (metadata == NULL || metadata->operation_type != M68K_SIM_OP_DBCC ||
      metadata->source_operand_index >= candidate->operand_count ||
      !operand_is_data_register_direct(&candidate->operands[metadata->source_operand_index], &db_reg) ||
      db_reg != reg) {
    return 0;
  }
  for (target_index = 0U; target_index < candidate->target_count; ++target_index) {
    const M68kDecodeTarget *target = &candidate->targets[target_index];
    if (target->kind == M68K_DECODE_TARGET_BRANCH && target->has_section &&
        target->offset == target_offset) {
      return 1;
    }
  }
  return 0;
}

static int candidate_addq_long_to_address_reg(const M68kDecodeCandidate *candidate, uint8_t reg,
    uint32_t expected_value) {
  uint8_t dest_reg = 0U;
  uint32_t value = 0U;
  if (candidate == NULL || candidate->mnemonic_id != M68K_ASM_MNEMONIC_ADDQ ||
      candidate->size_suffix != 'l' || candidate->operand_count != 2U) {
    return 0;
  }
  if (!operand_immediate_value(candidate->operand_kinds[0], &candidate->operands[0], &value) ||
      value != expected_value ||
      !operand_is_address_register_direct(&candidate->operands[1], &dest_reg) || dest_reg != reg) {
    return 0;
  }
  return 1;
}

static int candidate_is_rts(const M68kDecodeCandidate *candidate) {
  return candidate != NULL && candidate->mnemonic_id == M68K_ASM_MNEMONIC_RTS;
}

static int resolve_platform_loadseg_helper_summary(M68kDecodeIR *decode, uint8_t platform_kind,
    size_t section_index, const M68kDecodeSectionIR *section, uint32_t target_offset, uint8_t max_cpu,
    uint8_t *out_count_reg, uint8_t *out_result_reg, size_t *out_anchor_section_index) {
  const M68kDecodeCandidate *candidate;
  uint32_t cursor;
  uint32_t loop_offset;
  uint8_t count_reg = 0U;
  uint8_t loop_reg = 0U;
  uint8_t result_reg = 0U;
  uint32_t base_offset = 0U;
  int32_t addend = 0;
  if (out_count_reg != NULL) *out_count_reg = 0U;
  if (out_result_reg != NULL) *out_result_reg = 0U;
  if (out_anchor_section_index != NULL) *out_anchor_section_index = 0U;
  if (decode == NULL || section == NULL || out_count_reg == NULL || out_result_reg == NULL ||
      out_anchor_section_index == NULL || target_offset >= section->size) {
    return 0;
  }
  candidate = ensure_candidate_at_offset(decode, section, target_offset, max_cpu);
  if (!candidate_moves_word_data_reg_to_data_reg(candidate, &count_reg, &loop_reg) ||
      candidate->offset > UINT32_MAX - candidate->byte_count) {
    return 0;
  }
  cursor = candidate->offset + candidate->byte_count;
  candidate = ensure_candidate_at_offset(decode, section, cursor, max_cpu);
  if (candidate == NULL || candidate->offset > UINT32_MAX - candidate->byte_count) {
    return 0;
  }
  if (candidate_lea_platform_section_anchor(candidate, platform_kind, &result_reg, &base_offset, &addend)) {
    if (base_offset != 0U || addend != -4) return 0;
  } else if (candidate_lea_pc_relative_data_target(candidate, section_index, section->size, &result_reg,
      &base_offset)) {
    if (base_offset != 0U) return 0;
    addend = 0;
  } else {
    return 0;
  }
  cursor = candidate->offset + candidate->byte_count;
  loop_offset = cursor;
  candidate = ensure_candidate_at_offset(decode, section, cursor, max_cpu);
  if (!((addend == -4 && candidate_moves_long_indirect_address_reg_to_same_reg(candidate, result_reg)) ||
        (addend == 0 && candidate_moves_long_address_reg_slot_to_same_reg(candidate, result_reg, -4))) ||
      candidate->offset > UINT32_MAX - candidate->byte_count) {
    return 0;
  }
  cursor = candidate->offset + candidate->byte_count;
  candidate = ensure_candidate_at_offset(decode, section, cursor, max_cpu);
  if (!candidate_adds_address_reg_to_same_reg(candidate, result_reg) ||
      candidate->offset > UINT32_MAX - candidate->byte_count) {
    return 0;
  }
  cursor = candidate->offset + candidate->byte_count;
  candidate = ensure_candidate_at_offset(decode, section, cursor, max_cpu);
  if (!candidate_adds_address_reg_to_same_reg(candidate, result_reg) ||
      candidate->offset > UINT32_MAX - candidate->byte_count) {
    return 0;
  }
  cursor = candidate->offset + candidate->byte_count;
  candidate = ensure_candidate_at_offset(decode, section, cursor, max_cpu);
  if (!candidate_dbcc_branches_to_offset_with_reg(candidate, loop_reg, loop_offset) ||
      candidate->offset > UINT32_MAX - candidate->byte_count) {
    return 0;
  }
  cursor = candidate->offset + candidate->byte_count;
  candidate = ensure_candidate_at_offset(decode, section, cursor, max_cpu);
  if (!candidate_addq_long_to_address_reg(candidate, result_reg, 4U) ||
      candidate->offset > UINT32_MAX - candidate->byte_count) {
    return 0;
  }
  cursor = candidate->offset + candidate->byte_count;
  candidate = ensure_candidate_at_offset(decode, section, cursor, max_cpu);
  if (!candidate_is_rts(candidate)) return 0;
  *out_count_reg = count_reg;
  *out_result_reg = result_reg;
  *out_anchor_section_index = section_index;
  return 1;
}

static int trace_state_apply_platform_loadseg_helper_call(M68kDecodeIR *decode, uint8_t platform_kind,
    size_t section_index, const M68kDecodeSectionIR *section, const M68kDecodeCandidate *candidate,
    const M68kFactsV2TraceState *before, uint8_t max_cpu, M68kFactsV2TraceState *after) {
  size_t target_index;
  if (decode == NULL || section == NULL || candidate == NULL || before == NULL || after == NULL ||
      (candidate->mnemonic_id != M68K_ASM_MNEMONIC_BSR && candidate->mnemonic_id != M68K_ASM_MNEMONIC_JSR)) {
    return 0;
  }
  if (!platform_facts_v2_supports_loadseg_segment_chain(platform_kind)) return 0;
  for (target_index = 0U; target_index < candidate->target_count; ++target_index) {
    const M68kDecodeTarget *target = &candidate->targets[target_index];
    uint8_t count_reg = 0U;
    uint8_t result_reg = 0U;
    size_t anchor_section_index = 0U;
    uint32_t link_hops = 0U;
    size_t body_section_index = 0U;
    if (target->kind != M68K_DECODE_TARGET_CALL || !target->has_section ||
        target->section_index != section_index) {
      continue;
    }
    if (!resolve_platform_loadseg_helper_summary(decode, platform_kind, section_index, section, target->offset,
        max_cpu, &count_reg, &result_reg, &anchor_section_index)) {
      continue;
    }
    if (!m68k_bitset_u32_has(before->d_low16_known, count_reg)) continue;
    link_hops = (uint32_t)before->d_low16[count_reg] + 1U;
    if (!platform_facts_v2_loadseg_segment_body_for_hops(platform_kind, decode->section_count,
        anchor_section_index, link_hops, &body_section_index) ||
        body_section_index >= decode->section_count ||
        decode->sections[body_section_index].kind != M68K_SECTION_CODE ||
        decode->sections[body_section_index].size == 0U) {
      continue;
    }
    trace_value_set_source_offset_with_reason(&after->a[result_reg], body_section_index, 0U,
      M68K_FACT_CODE_START_REASON_PLATFORM_LOADSEG_ENTRY);
    return 1;
  }
  return 0;
}

static int trace_state_candidate_loads_platform_loadseg_segment_link(M68kDecodeIR *decode, uint8_t platform_kind,
    const M68kDecodeCandidate *candidate, const M68kFactsV2TraceState *before,
    size_t *out_target_section_index) {
  uint8_t reg;
  size_t target_section_index = 0U;
  const M68kFactsV2TraceValue *base;
  if (out_target_section_index != NULL) *out_target_section_index = (size_t)-1;
  if (decode == NULL || candidate == NULL || before == NULL ||
      !platform_facts_v2_supports_loadseg_segment_chain(platform_kind)) {
    return 0;
  }
  for (reg = 0U; reg < 8U; ++reg) {
    if (!candidate_moves_long_address_reg_slot_to_same_reg(candidate, reg, -4)) continue;
    base = &before->a[reg];
    if (base->kind != M68K_FACTS_V2_TRACE_SOURCE_OFFSET || base->value != 0U) continue;
    if (platform_facts_v2_loadseg_segment_body_for_hops(platform_kind, decode->section_count,
        base->section_index, 1U, &target_section_index) &&
        target_section_index < decode->section_count) {
      if (out_target_section_index != NULL) *out_target_section_index = target_section_index;
    }
    return 1;
  }
  return 0;
}

static int candidate_pushes_address_reg_to_stack(const M68kDecodeCandidate *candidate, uint8_t *out_reg) {
  uint8_t reg = 0U;
  if (candidate == NULL || candidate->mnemonic_id != M68K_ASM_MNEMONIC_MOVE ||
      candidate->size_suffix != 'l' || candidate->operand_count != 2U) {
    return 0;
  }
  if (!operand_is_address_register_direct(&candidate->operands[0], &reg)) return 0;
  if (!operand_is_stack_predecrement(&candidate->operands[1])) return 0;
  if (out_reg != NULL) *out_reg = reg;
  return 1;
}

static int candidate_loads_return_slot_to_address_reg(const M68kDecodeCandidate *candidate, uint8_t reg) {
  uint8_t dest_reg = 0U;
  return candidate != NULL && candidate->mnemonic_id == M68K_ASM_MNEMONIC_MOVEA &&
    candidate->size_suffix == 'l' && candidate->operand_count == 2U &&
    operand_is_stack_displacement(&candidate->operands[0], 4U) &&
    operand_is_address_register_direct(&candidate->operands[1], &dest_reg) && dest_reg == reg;
}

static int candidate_stores_address_reg_to_return_slot(const M68kDecodeCandidate *candidate, uint8_t reg) {
  uint8_t source_reg = 0U;
  return candidate != NULL && candidate->mnemonic_id == M68K_ASM_MNEMONIC_MOVE &&
    candidate->size_suffix == 'l' && candidate->operand_count == 2U &&
    operand_is_address_register_direct(&candidate->operands[0], &source_reg) && source_reg == reg &&
    operand_is_stack_displacement(&candidate->operands[1], 4U);
}

static int candidate_loads_stack_slot_to_address_reg(const M68kDecodeCandidate *candidate, uint8_t *out_reg,
    uint32_t *out_displacement) {
  uint8_t dest_reg = 0U;
  uint32_t displacement = 0U;
  if (candidate == NULL || candidate->mnemonic_id != M68K_ASM_MNEMONIC_MOVEA ||
      candidate->size_suffix != 'l' || candidate->operand_count != 2U ||
      !operand_stack_displacement_value(&candidate->operands[0], &displacement) ||
      !operand_is_address_register_direct(&candidate->operands[1], &dest_reg)) {
    return 0;
  }
  if (out_reg != NULL) *out_reg = dest_reg;
  if (out_displacement != NULL) *out_displacement = displacement;
  return 1;
}

static int candidate_reads_inline_word_from_address_reg(const M68kDecodeCandidate *candidate, uint8_t reg) {
  uint8_t source_reg = 0U;
  return candidate != NULL && candidate->mnemonic_id == M68K_ASM_MNEMONIC_MOVE &&
    candidate->size_suffix == 'w' && candidate->operand_count >= 1U &&
    operand_is_postincrement_address_register(candidate->operand_kinds[0], &candidate->operands[0],
      &source_reg) && source_reg == reg;
}

static int candidate_stores_address_reg_to_stack_slot(const M68kDecodeCandidate *candidate, uint8_t reg,
    uint32_t displacement) {
  uint8_t source_reg = 0U;
  return candidate != NULL && candidate->mnemonic_id == M68K_ASM_MNEMONIC_MOVE &&
    candidate->size_suffix == 'l' && candidate->operand_count == 2U &&
    operand_is_address_register_direct(&candidate->operands[0], &source_reg) && source_reg == reg &&
    operand_is_stack_displacement(&candidate->operands[1], displacement);
}

static int candidate_pops_address_reg_from_stack(const M68kDecodeCandidate *candidate, uint8_t reg) {
  uint8_t dest_reg = 0U;
  return candidate != NULL && candidate->mnemonic_id == M68K_ASM_MNEMONIC_MOVEA &&
    candidate->size_suffix == 'l' && candidate->operand_count == 2U &&
    operand_is_stack_postincrement(&candidate->operands[0]) &&
    operand_is_address_register_direct(&candidate->operands[1], &dest_reg) && dest_reg == reg;
}

static int callee_rewrites_return_address_from_string_cursor(M68kDecodeIR *decode,
    const M68kDecodeSectionIR *section, uint32_t target_offset, uint8_t max_cpu) {
  const M68kDecodeCandidate *candidate;
  uint8_t reg = 0U;
  uint32_t offset;
  uint32_t scan_end;
  int saw_store = 0;
  int saw_pop = 0;
  if (section == NULL || target_offset >= section->size || (target_offset & 1U) != 0U) return 0;
  candidate = ensure_candidate_at_offset(decode, section, target_offset, max_cpu);
  if (!candidate_pushes_address_reg_to_stack(candidate, &reg)) return 0;
  offset = candidate->offset + candidate->byte_count;
  candidate = ensure_candidate_at_offset(decode, section, offset, max_cpu);
  if (!candidate_loads_return_slot_to_address_reg(candidate, reg)) return 0;
  offset = candidate->offset + candidate->byte_count;
  scan_end = target_offset + 160U;
  if (scan_end < target_offset || scan_end > section->size) scan_end = section->size;
  while (offset < scan_end) {
    candidate = ensure_candidate_at_offset(decode, section, offset, max_cpu);
    if (candidate == NULL || candidate->byte_count == 0U) return 0;
    if (candidate_stores_address_reg_to_return_slot(candidate, reg)) saw_store = 1;
    else if (candidate_pops_address_reg_from_stack(candidate, reg)) saw_pop = 1;
    else if (candidate->mnemonic_id == M68K_ASM_MNEMONIC_RTS) return saw_store && saw_pop;
    offset = candidate->offset + candidate->byte_count;
  }
  return 0;
}

static int callee_rewrites_return_address_after_inline_word(M68kDecodeIR *decode,
    const M68kDecodeSectionIR *section, uint32_t target_offset, uint8_t max_cpu) {
  const M68kDecodeCandidate *candidate;
  uint8_t reg = 0U;
  uint32_t displacement = 0U;
  uint32_t offset;
  uint32_t scan_end;
  int saw_load = 0;
  int saw_read = 0;
  if (section == NULL || target_offset >= section->size || (target_offset & 1U) != 0U) return 0;
  offset = target_offset;
  scan_end = target_offset + 96U;
  if (scan_end < target_offset || scan_end > section->size) scan_end = section->size;
  while (offset < scan_end) {
    candidate = ensure_candidate_at_offset(decode, section, offset, max_cpu);
    if (candidate == NULL || candidate->byte_count == 0U) return 0;
    if (!saw_load) {
      if (candidate_loads_stack_slot_to_address_reg(candidate, &reg, &displacement)) saw_load = 1;
    } else if (!saw_read) {
      if (candidate_reads_inline_word_from_address_reg(candidate, reg)) {
        saw_read = 1;
      } else if (candidate_clobbers_address_register(candidate, reg)) {
        return 0;
      }
    } else if (candidate_stores_address_reg_to_stack_slot(candidate, reg, displacement)) {
      return 1;
    } else if (candidate_clobbers_address_register(candidate, reg)) {
      return 0;
    }
    if (candidate_is_rts(candidate)) return 0;
    if (candidate->offset > UINT32_MAX - candidate->byte_count) return 0;
    offset = candidate->offset + candidate->byte_count;
  }
  return 0;
}

static int is_inline_string_byte(uint8_t value) {
  return (value >= 0x20U && value <= 0x7EU) || value == '\r' || value == '\n' || value == '\t';
}

static int find_inline_string_payload_end(const M68kDecodeSectionIR *section, uint32_t offset,
    uint32_t *out_end) {
  uint32_t cursor;
  uint32_t scan_end;
  uint32_t string_bytes = 0U;
  if (section == NULL || section->data == NULL || out_end == NULL || offset >= section->size) return 0;
  cursor = offset;
  scan_end = offset + 2048U;
  if (scan_end < offset || scan_end > section->size) scan_end = section->size;
  while (cursor < scan_end) {
    uint8_t value = section->data[cursor++];
    if (value == 0U) {
      uint32_t end = cursor;
      if (string_bytes < 3U) return 0;
      if ((end & 1U) != 0U) ++end;
      if (end > section->size) return 0;
      *out_end = end;
      return 1;
    }
    if (!is_inline_string_byte(value)) return 0;
    ++string_bytes;
  }
  return 0;
}

static int call_consumes_inline_string_payload(M68kDecodeIR *decode, const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *candidate, uint32_t fallthrough, uint32_t *out_resume_offset, uint8_t max_cpu) {
  size_t target_index;
  if (section == NULL || candidate == NULL || out_resume_offset == NULL) return 0;
  if (candidate->mnemonic_id != M68K_ASM_MNEMONIC_BSR && candidate->mnemonic_id != M68K_ASM_MNEMONIC_JSR) return 0;
  for (target_index = 0U; target_index < candidate->target_count; ++target_index) {
    const M68kDecodeTarget *target = &candidate->targets[target_index];
    if (target->kind != M68K_DECODE_TARGET_CALL || !target->has_section ||
        target->section_index != section->section_index) {
      continue;
    }
    if (!callee_rewrites_return_address_from_string_cursor(decode, section, target->offset, max_cpu)) continue;
    if (find_inline_string_payload_end(section, fallthrough, out_resume_offset)) return 1;
  }
  return 0;
}

static int call_consumes_inline_word_payload(M68kDecodeIR *decode, const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *candidate, uint32_t fallthrough, uint32_t *out_resume_offset, uint8_t max_cpu) {
  size_t target_index;
  if (section == NULL || candidate == NULL || out_resume_offset == NULL ||
      fallthrough > section->size || section->size - fallthrough < 2U) {
    return 0;
  }
  if (candidate->mnemonic_id != M68K_ASM_MNEMONIC_BSR && candidate->mnemonic_id != M68K_ASM_MNEMONIC_JSR) return 0;
  for (target_index = 0U; target_index < candidate->target_count; ++target_index) {
    const M68kDecodeTarget *target = &candidate->targets[target_index];
    if (target->kind != M68K_DECODE_TARGET_CALL || !target->has_section ||
        target->section_index != section->section_index) {
      continue;
    }
    if (!callee_rewrites_return_address_after_inline_word(decode, section, target->offset, max_cpu)) continue;
    *out_resume_offset = fallthrough + 2U;
    return 1;
  }
  return 0;
}

static int append_xref_fact(M68kFactIR *facts, size_t section_index, uint32_t source_offset,
    uint32_t target_offset, uint8_t confidence) {
  M68kFact fact;
  size_t fact_index;
  if (facts == NULL) return -1;
  for (fact_index = 0U; fact_index < facts->fact_count; ++fact_index) {
    const M68kFact *existing = &facts->facts[fact_index];
    if (existing->kind == M68K_FACT_XREF && existing->section_index == section_index &&
        existing->offset == source_offset && existing->target_section_index == section_index &&
        existing->target_offset == target_offset) {
      return 0;
    }
  }
  memset(&fact, 0, sizeof(fact));
  fact.kind = M68K_FACT_XREF;
  fact.confidence = confidence;
  fact.section_index = section_index;
  fact.offset = source_offset;
  fact.target_section_index = section_index;
  fact.target_offset = target_offset;
  return m68k_fact_ir_append(facts, &fact);
}

static int append_runtime_address_ref_fact(M68kFactIR *facts, size_t section_index, uint32_t source_offset,
    size_t operand_index, uint32_t target_offset, uint32_t runtime_address, uint8_t confidence) {
  return append_runtime_address_ref_fact_with_sink(facts, section_index, source_offset, operand_index,
    target_offset, runtime_address, 0U, confidence);
}

static int append_runtime_address_ref_fact_with_sink(M68kFactIR *facts, size_t section_index,
    uint32_t source_offset, size_t operand_index, uint32_t target_offset, uint32_t runtime_address,
    uint32_t sink_address, uint8_t confidence) {
  M68kFact fact;
  size_t fact_index;
  if (facts == NULL || operand_index > UINT32_MAX) return -1;
  for (fact_index = 0U; fact_index < facts->fact_count; ++fact_index) {
    const M68kFact *existing = &facts->facts[fact_index];
    if (existing->kind == M68K_FACT_RUNTIME_ADDRESS_REF && existing->section_index == section_index &&
        existing->offset == source_offset && existing->reason == (uint32_t)operand_index &&
        existing->target_section_index == section_index && existing->target_offset == target_offset &&
        existing->has_runtime_address && existing->runtime_address == runtime_address &&
        existing->has_sink_address == (sink_address != 0U ? 1U : 0U) &&
        existing->sink_address == sink_address) {
      return 0;
    }
  }
  memset(&fact, 0, sizeof(fact));
  fact.kind = M68K_FACT_RUNTIME_ADDRESS_REF;
  fact.confidence = confidence;
  fact.section_index = section_index;
  fact.offset = source_offset;
  fact.reason = (uint32_t)operand_index;
  fact.has_runtime_address = 1U;
  fact.runtime_address = runtime_address;
  if (sink_address != 0U) {
    fact.has_sink_address = 1U;
    fact.sink_address = sink_address;
  }
  fact.target_section_index = section_index;
  fact.target_offset = target_offset;
  return m68k_fact_ir_append(facts, &fact) == 0 ? 1 : -1;
}

static int append_external_runtime_address_ref_fact(M68kFactIR *facts, size_t section_index,
    uint32_t source_offset, size_t operand_index, uint32_t runtime_address, uint32_t sink_address,
    size_t sink_source_section_index, uint32_t sink_source_offset, uint8_t confidence) {
  M68kFact fact;
  size_t fact_index;
  if (facts == NULL || operand_index > UINT32_MAX) return -1;
  for (fact_index = 0U; fact_index < facts->fact_count; ++fact_index) {
    const M68kFact *existing = &facts->facts[fact_index];
    if (existing->kind == M68K_FACT_RUNTIME_ADDRESS_REF && existing->section_index == section_index &&
        existing->offset == source_offset && existing->reason == (uint32_t)operand_index &&
        existing->target_section_index == (size_t)-1 && existing->has_runtime_address &&
        existing->runtime_address == runtime_address && existing->target_offset == sink_address &&
        existing->has_sink_address && existing->sink_address == sink_address &&
        existing->source_section_index == sink_source_section_index &&
        existing->source_offset == sink_source_offset) {
      return 0;
    }
  }
  memset(&fact, 0, sizeof(fact));
  fact.kind = M68K_FACT_RUNTIME_ADDRESS_REF;
  fact.confidence = confidence;
  fact.section_index = section_index;
  fact.offset = source_offset;
  fact.reason = (uint32_t)operand_index;
  fact.has_runtime_address = 1U;
  fact.runtime_address = runtime_address;
  fact.has_sink_address = 1U;
  fact.sink_address = sink_address;
  fact.target_section_index = (size_t)-1;
  fact.target_offset = sink_address;
  fact.source_section_index = sink_source_section_index;
  fact.source_offset = sink_source_offset;
  return m68k_fact_ir_append(facts, &fact) == 0 ? 1 : -1;
}

static int append_platform_media_transfer_fact(M68kFactIR *facts, size_t section_index, uint32_t offset,
    size_t path_section_index, uint32_t path_offset, uint32_t destination_address, uint32_t source_size,
    uint8_t source_kind, uint8_t confidence) {
  M68kFact fact;
  size_t fact_index;
  if (facts == NULL) return -1;
  if (m68k_recovered_platform_transfer_source_kind_name(source_kind) == NULL) return -1;
  for (fact_index = 0U; fact_index < facts->fact_count; ++fact_index) {
    const M68kFact *existing = &facts->facts[fact_index];
    if (existing->kind == M68K_FACT_PLATFORM_MEDIA_TRANSFER &&
        existing->section_index == section_index &&
        existing->offset == offset &&
        existing->source_section_index == path_section_index &&
        existing->source_offset == path_offset &&
        existing->has_runtime_address &&
        existing->runtime_address == destination_address &&
        existing->size == source_size &&
        existing->reason == source_kind) {
      return 0;
    }
  }
  memset(&fact, 0, sizeof(fact));
  fact.kind = M68K_FACT_PLATFORM_MEDIA_TRANSFER;
  fact.confidence = confidence;
  fact.section_index = section_index;
  fact.offset = offset;
  fact.source_section_index = path_section_index;
  fact.source_offset = path_offset;
  fact.has_runtime_address = 1U;
  fact.runtime_address = destination_address;
  fact.size = source_size;
  fact.reason = source_kind;
  return m68k_fact_ir_append(facts, &fact) == 0 ? 1 : -1;
}

static int append_runtime_address_range_fact(M68kFactIR *facts, size_t section_index, uint32_t source_offset,
    uint32_t runtime_address, uint32_t size, uint8_t kind, uint8_t confidence) {
  M68kFact fact;
  size_t fact_index;
  if (facts == NULL || size == 0U) return -1;
  for (fact_index = 0U; fact_index < facts->fact_count; ++fact_index) {
    const M68kFact *existing = &facts->facts[fact_index];
    if (existing->kind == M68K_FACT_RUNTIME_ADDRESS_RANGE &&
        existing->section_index == section_index &&
        existing->offset == source_offset &&
        existing->runtime_address == runtime_address &&
        existing->size == size &&
        existing->runtime_kind == kind) {
      return 0;
    }
  }
  memset(&fact, 0, sizeof(fact));
  fact.kind = M68K_FACT_RUNTIME_ADDRESS_RANGE;
  fact.confidence = confidence;
  fact.section_index = section_index;
  fact.offset = source_offset;
  fact.has_runtime_address = 1U;
  fact.runtime_kind = kind;
  fact.runtime_address = runtime_address;
  fact.source_section_index = section_index;
  fact.source_offset = source_offset;
  fact.size = size;
  return m68k_fact_ir_append(facts, &fact);
}

static int append_cross_section_xref_fact(M68kFactIR *facts, size_t source_section_index, uint32_t source_offset,
    size_t target_section_index, uint32_t target_offset, uint8_t confidence) {
  M68kFact fact;
  memset(&fact, 0, sizeof(fact));
  fact.kind = M68K_FACT_XREF;
  fact.confidence = confidence;
  fact.section_index = source_section_index;
  fact.offset = source_offset;
  fact.target_section_index = target_section_index;
  fact.target_offset = target_offset;
  return m68k_fact_ir_append(facts, &fact);
}

static int append_violation_fact(M68kFactIR *facts, size_t section_index, uint32_t source_offset,
    uint32_t target_offset) {
  return append_violation_fact_with_reason(facts, section_index, source_offset, target_offset,
    M68K_FACT_CODE_START_REASON_UNKNOWN, section_index, source_offset);
}

static int append_violation_fact_with_reason(M68kFactIR *facts, size_t section_index, uint32_t source_offset,
    uint32_t target_offset, uint32_t reason, size_t reason_source_section_index, uint32_t reason_source_offset) {
  M68kFact fact;
  memset(&fact, 0, sizeof(fact));
  fact.kind = M68K_FACT_VIOLATION;
  fact.confidence = M68K_FACT_CONFIDENCE_TOOL_INFERRED;
  fact.section_index = section_index;
  fact.offset = source_offset;
  fact.reason = reason;
  fact.source_section_index = reason_source_section_index;
  fact.source_offset = reason_source_offset;
  fact.target_section_index = section_index;
  fact.target_offset = target_offset;
  return m68k_fact_ir_append(facts, &fact);
}

static int candidate_is_absolute_control_transfer(const M68kDecodeCandidate *candidate) {
  M68kAsmOperandValue operand;
  if (candidate == NULL || candidate->operand_count != 1U) return 0;
  if (candidate->mnemonic_id != M68K_ASM_MNEMONIC_JSR && candidate->mnemonic_id != M68K_ASM_MNEMONIC_JMP)
    return 0;
  operand = candidate->operands[0];
  operand.kind = candidate->operand_kinds[0];
  if (operand.kind == M68K_ASM_OPERAND_ABSL) return 1;
  return operand.kind == M68K_ASM_OPERAND_EA && operand.ea_mode == 7U &&
    (operand.ea_reg == 0U || operand.ea_reg == 1U);
}

static int decode_target_is_control_transfer(const M68kDecodeTarget *target) {
  return target != NULL &&
    (target->kind == M68K_DECODE_TARGET_BRANCH ||
     target->kind == M68K_DECODE_TARGET_CALL ||
     target->kind == M68K_DECODE_TARGET_JUMP);
}

static int relocation_ref_exactly_covers_span(const M68kFact *relocation,
    size_t section_index, uint32_t span_start, uint32_t span_size) {
  uint32_t span_end;
  uint32_t relocation_end;
  if (relocation == NULL || relocation->kind != M68K_FACT_RELOCATION_REF ||
      relocation->section_index != section_index || relocation->size == 0U || span_size == 0U) {
    return 0;
  }
  if (span_start > UINT32_MAX - span_size || relocation->offset > UINT32_MAX - relocation->size) return 0;
  span_end = span_start + span_size;
  relocation_end = relocation->offset + relocation->size;
  return relocation->offset == span_start && relocation_end == span_end;
}

static int candidate_operand_has_relocation_ref(const M68kFactsV2RelocationLookup *relocation_lookup,
    const M68kFactIR *facts, size_t section_index, const M68kDecodeCandidate *candidate,
    size_t operand_index) {
  uint32_t span_start = 0U;
  uint32_t span_size = 0U;
  const M68kFact *relocation;
  if (relocation_lookup == NULL || facts == NULL || candidate == NULL) return 0;
  if (!m68k_decode_candidate_operand_storage_span(candidate, operand_index, &span_start, &span_size)) return 0;
  relocation = relocation_lookup_ref_at(relocation_lookup, facts, section_index, span_start);
  return relocation_ref_exactly_covers_span(relocation, section_index, span_start, span_size);
}

static int candidate_operand_is_direct_control_transfer(const M68kDecodeCandidate *candidate,
    size_t operand_index) {
  size_t target_index;
  if (candidate == NULL) return 0;
  if (operand_index == 0U && candidate_is_absolute_control_transfer(candidate)) return 1;
  for (target_index = 0U; target_index < candidate->target_count; ++target_index) {
    const M68kDecodeTarget *target = &candidate->targets[target_index];
    if (decode_target_is_control_transfer(target) && target->has_operand &&
        target->operand_index == operand_index) {
      return 1;
    }
  }
  return 0;
}

static int candidate_can_have_relocated_control_target(const M68kDecodeCandidate *candidate) {
  size_t target_index;
  if (candidate == NULL) return 0;
  if (candidate_is_absolute_control_transfer(candidate)) return 1;
  for (target_index = 0U; target_index < candidate->target_count; ++target_index) {
    const M68kDecodeTarget *target = &candidate->targets[target_index];
    if (decode_target_is_control_transfer(target) && target->has_operand) return 1;
  }
  return 0;
}

static int candidate_absolute_control_address(const M68kDecodeCandidate *candidate, uint32_t *out_address) {
  if (candidate == NULL || (candidate->mnemonic_id != M68K_ASM_MNEMONIC_JMP &&
      candidate->mnemonic_id != M68K_ASM_MNEMONIC_JSR) || candidate->operand_count != 1U ||
      out_address == NULL)
    return 0;
  return m68k_asm_operand_absolute_value(candidate->operand_kinds[0], &candidate->operands[0], out_address);
}

static void runtime_address_space_destroy(M68kRuntimeAddressSpace *space) {
  if (space == NULL) return;
  memset(space, 0, sizeof(*space));
}

static void runtime_address_space_init(M68kRuntimeAddressSpace *space, Arena *arena) {
  if (space == NULL) return;
  memset(space, 0, sizeof(*space));
  space->arena = arena;
}

static int runtime_address_space_append_range(M68kRuntimeAddressSpace *space, size_t section_index,
    uint32_t source_offset, uint32_t runtime_address, uint32_t size, uint8_t kind, uint8_t confidence) {
  M68kRuntimeAddressRange *grown;
  size_t next_capacity;
  if (space == NULL || size == 0U) return 0;
  if (space->count == space->capacity) {
    next_capacity = space->capacity == 0U ? 16U : space->capacity * 2U;
    grown = (M68kRuntimeAddressRange *)arena_realloc_copy(space->arena, space->ranges,
      space->capacity * sizeof(*space->ranges), next_capacity * sizeof(*grown));
    if (grown == NULL) return -1;
    space->ranges = grown;
    space->capacity = next_capacity;
  }
  memset(&space->ranges[space->count], 0, sizeof(space->ranges[space->count]));
  space->ranges[space->count].section_index = section_index;
  space->ranges[space->count].source_offset = source_offset;
  space->ranges[space->count].runtime_address = runtime_address;
  space->ranges[space->count].size = size;
  space->ranges[space->count].kind = kind;
  space->ranges[space->count].confidence = confidence;
  ++space->count;
  return 0;
}

static int runtime_address_conflict_is_temporal_overlay(const M68kRuntimeAddressRange *existing,
    size_t section_index, uint32_t source_offset, uint32_t runtime_address, uint32_t size, uint8_t kind) {
  uint64_t existing_start, existing_end, new_start, new_end;
  if (existing == NULL || existing->kind != M68K_FACT_RUNTIME_RANGE_KIND_POLICY ||
      existing->section_index != section_index || source_offset != 0U ||
      existing->source_offset != 0U || size == 0U ||
      (kind != M68K_FACT_RUNTIME_RANGE_KIND_DISCOVERED_COPY && kind != M68K_FACT_RUNTIME_RANGE_KIND_POLICY)) {
    return 0;
  }
  /* A source-zero policy view can explicitly confirm a later self-copy which
     overlays an initial loader view.  Both describe valid, distinct temporal
     states; the normal overlap rule still rejects arbitrary source remaps. */
  existing_start = existing->runtime_address;
  existing_end = existing_start + existing->size;
  new_start = runtime_address;
  new_end = new_start + size;
  return existing_start < new_end && new_start < existing_end;
}

static int runtime_address_space_add(M68kRuntimeAddressSpace *space, size_t section_index, uint32_t source_offset,
    uint32_t runtime_address, uint32_t size, uint8_t kind, uint8_t confidence, M68kFactIR *facts,
    M68kFactsV2Profile *profile) {
  size_t index;
  if (space == NULL || facts == NULL || size == 0U) return 0;
  for (index = 0U; index < space->count; ++index) {
    M68kRuntimeAddressRange *existing = &space->ranges[index];
    uint64_t existing_start = existing->runtime_address;
    uint64_t existing_end = existing_start + existing->size;
    uint64_t new_start = runtime_address;
    uint64_t new_end = new_start + size;
    if (existing->section_index == section_index && existing->source_offset == source_offset &&
        existing->runtime_address == runtime_address) {
      if (size > existing->size) {
        existing->size = size;
        if (append_runtime_address_range_fact(facts, section_index, source_offset, runtime_address, size, kind,
            confidence) != 0) {
          return -1;
        }
      }
      if (confidence > existing->confidence) existing->confidence = confidence;
      return 0;
    }
    if (existing->section_index == section_index && existing_start < new_end && new_start < existing_end) {
      uint64_t overlap_start = existing_start > new_start ? existing_start : new_start;
      uint64_t existing_source = (uint64_t)existing->source_offset + (overlap_start - existing_start);
      uint64_t new_source = (uint64_t)source_offset + (overlap_start - new_start);
      if (existing_source != new_source) {
        if (runtime_address_conflict_is_temporal_overlay(existing, section_index, source_offset, runtime_address,
            size, kind)) {
          continue;
        }
        if (profile != NULL) ++profile->runtime_address_range_conflicts;
        if (existing->confidence < M68K_FACT_CONFIDENCE_REQUIRED ||
            confidence < M68K_FACT_CONFIDENCE_REQUIRED) {
          if (kind == M68K_FACT_RUNTIME_RANGE_KIND_DISCOVERED_COPY &&
              confidence < M68K_FACT_CONFIDENCE_REQUIRED) {
            if (append_runtime_address_range_fact(facts, section_index, source_offset, runtime_address, size,
                M68K_FACT_RUNTIME_RANGE_KIND_CONFLICTING_DISCOVERED_COPY, confidence) != 0 ||
                runtime_address_space_append_range(space, section_index, source_offset, runtime_address, size,
                  M68K_FACT_RUNTIME_RANGE_KIND_CONFLICTING_DISCOVERED_COPY, confidence) != 0) {
              return -1;
            }
          }
          return 0;
        }
        return -1;
      }
    }
  }
  if (runtime_address_space_append_range(space, section_index, source_offset, runtime_address, size, kind,
      confidence) != 0) {
    return -1;
  }
  if (profile != NULL) ++profile->runtime_address_ranges;
  return append_runtime_address_range_fact(facts, section_index, source_offset, runtime_address, size, kind,
    confidence);
}

/* Rejected copy candidates remain in the address space for diagnostics, not
 * as address identities. Neither translation direction may select one over a
 * policy or accepted copy mapping merely because its extent is smaller. */
static int runtime_address_space_translate(const M68kRuntimeAddressSpace *space, size_t section_index,
    uint32_t runtime_address, uint32_t section_size, uint32_t *out_source_offset) {
  size_t index;
  uint32_t best_source_offset = 0U;
  uint32_t best_size = UINT32_MAX;
  int found = 0;
  if (space == NULL || out_source_offset == NULL) return 0;
  for (index = space->count; index > 0U; --index) {
    const M68kRuntimeAddressRange *map = &space->ranges[index - 1U];
    uint32_t delta;
    if (map->kind == M68K_FACT_RUNTIME_RANGE_KIND_CONFLICTING_DISCOVERED_COPY ||
        map->section_index != section_index) continue;
    if (runtime_address < map->runtime_address) continue;
    delta = runtime_address - map->runtime_address;
    if (delta >= map->size) continue;
    if (map->source_offset > UINT32_MAX - delta) continue;
    if (map->source_offset + delta >= section_size) continue;
    if (!found || map->size < best_size) {
      best_source_offset = map->source_offset + delta;
      best_size = map->size;
      found = 1;
    }
  }
  if (!found) return 0;
  *out_source_offset = best_source_offset;
  return 1;
}

static int runtime_address_space_section_has_range(const M68kRuntimeAddressSpace *space, size_t section_index) {
  size_t index;
  if (space == NULL) return 0;
  for (index = 0U; index < space->count; ++index) {
    if (space->ranges[index].kind != M68K_FACT_RUNTIME_RANGE_KIND_CONFLICTING_DISCOVERED_COPY &&
        space->ranges[index].section_index == section_index && space->ranges[index].size != 0U) return 1;
  }
  return 0;
}

static int runtime_address_space_source_to_runtime_near(const M68kRuntimeAddressSpace *space, size_t section_index,
    uint32_t source_offset, uint8_t has_current_runtime, uint32_t current_runtime, uint32_t *out_runtime_address) {
  size_t index;
  if (space == NULL || out_runtime_address == NULL) return 0;
  if (has_current_runtime) {
    for (index = space->count; index > 0U; --index) {
      const M68kRuntimeAddressRange *map = &space->ranges[index - 1U];
      uint32_t current_delta;
      uint32_t target_delta;
      if (map->kind == M68K_FACT_RUNTIME_RANGE_KIND_CONFLICTING_DISCOVERED_COPY ||
          map->section_index != section_index) continue;
      if (current_runtime < map->runtime_address) continue;
      current_delta = current_runtime - map->runtime_address;
      if (current_delta >= map->size) continue;
      if (source_offset < map->source_offset) continue;
      target_delta = source_offset - map->source_offset;
      if (target_delta >= map->size || map->runtime_address > UINT32_MAX - target_delta) continue;
      *out_runtime_address = map->runtime_address + target_delta;
      return 1;
    }
  }
  for (index = space->count; index > 0U; --index) {
    const M68kRuntimeAddressRange *map = &space->ranges[index - 1U];
    uint32_t target_delta;
    if (map->kind == M68K_FACT_RUNTIME_RANGE_KIND_CONFLICTING_DISCOVERED_COPY ||
        map->section_index != section_index || source_offset < map->source_offset) continue;
    target_delta = source_offset - map->source_offset;
    if (target_delta >= map->size || map->runtime_address > UINT32_MAX - target_delta) continue;
    *out_runtime_address = map->runtime_address + target_delta;
    return 1;
  }
  return 0;
}

static int resolve_runtime_or_section_target(const M68kRuntimeAddressSpace *space, size_t section_index,
    uint32_t runtime_address, uint32_t section_size, uint32_t *out_source_offset) {
  if (out_source_offset == NULL) return 0;
  if (runtime_address_space_translate(space, section_index, runtime_address, section_size, out_source_offset))
    return 1;
  if (runtime_address < section_size) {
    *out_source_offset = runtime_address;
    return 1;
  }
  return 0;
}

static int append_runtime_address_refs_for_accepted(const M68kDecodeIR *decode, uint8_t platform_kind,
    const M68kRuntimeAddressSpace *runtime_addresses, uint8_t **accepted_start, uint8_t **accepted_bytes,
    M68kFactIR *facts) {
  size_t section_index;
  if (decode == NULL || runtime_addresses == NULL || accepted_start == NULL || accepted_bytes == NULL ||
      facts == NULL) {
    return -1;
  }
  for (section_index = 0U; section_index < decode->section_count; ++section_index) {
    const M68kDecodeSectionIR *section = &decode->sections[section_index];
    size_t candidate_index;
    if (accepted_start[section_index] == NULL || accepted_bytes[section_index] == NULL) return -1;
    for (candidate_index = 0U; candidate_index < section->candidate_count; ++candidate_index) {
      const M68kDecodeCandidate *candidate = &section->candidates[candidate_index];
      size_t operand_index;
      if (!accepted_start[section_index][candidate->offset]) continue;
      for (operand_index = 0U; operand_index < candidate->operand_count; ++operand_index) {
        uint32_t runtime_address = 0U;
        uint32_t target_offset = 0U;
        int ref_result;
        if (!candidate_operand_runtime_address_value(candidate, operand_index, platform_kind, &runtime_address))
          continue;
        if (!runtime_address_space_translate(runtime_addresses, section_index, runtime_address, section->size,
            &target_offset)) {
          if (candidate_operand_feeds_runtime_address_sink(candidate, operand_index, platform_kind)) {
            uint32_t sink_address = 0U;
            (void)m68k_asm_operand_absolute_value(candidate->operand_kinds[1], &candidate->operands[1], &sink_address);
            ref_result = append_external_runtime_address_ref_fact(facts, section_index, candidate->offset,
              operand_index, runtime_address, sink_address, (size_t)-1, 0U,
              M68K_FACT_CONFIDENCE_TOOL_INFERRED);
            if (ref_result < 0) return -1;
          }
          continue;
        }
        if (accepted_offset_is_interior(section, accepted_start[section_index], accepted_bytes[section_index],
            target_offset)) {
          continue;
        }
        if (!runtime_address_ref_needs_target_label(section, candidate, operand_index, platform_kind,
            runtime_addresses, accepted_start[section_index], target_offset, runtime_address)) {
          continue;
        }
        {
          uint32_t sink_address = 0U;
          if (candidate_operand_feeds_runtime_address_sink(candidate, operand_index, platform_kind)) {
            (void)m68k_asm_operand_absolute_value(candidate->operand_kinds[1], &candidate->operands[1], &sink_address);
          }
          ref_result = append_runtime_address_ref_fact_with_sink(facts, section_index, candidate->offset,
            operand_index, target_offset, runtime_address, sink_address, M68K_FACT_CONFIDENCE_TOOL_INFERRED);
        }
        if (ref_result < 0) return -1;
        if (ref_result == 0) continue;
        if (append_xref_fact(facts, section_index, candidate->offset, target_offset,
            M68K_FACT_CONFIDENCE_TOOL_INFERRED) != 0) {
          return -1;
        }
        if (m68k_fact_ir_append_label_request(facts, section_index, target_offset,
              M68K_FACT_CONFIDENCE_TOOL_INFERRED) != 0) {
          return -1;
        }
      }
    }
  }
  return 0;
}

static int facts_v2_absolute_ref_access_kind(uint8_t access_kind) {
  return access_kind == M68K_SIM_ACCESS_MEMORY_READ ||
    access_kind == M68K_SIM_ACCESS_MEMORY_WRITE ||
    access_kind == M68K_SIM_ACCESS_COMPUTE_ADDRESS ||
    access_kind == M68K_SIM_ACCESS_BRANCH_TARGET;
}

static const M68kFact *facts_v2_operand_relocation_ref(const M68kFactsV2RelocationLookup *relocation_lookup,
    const M68kFactIR *facts, size_t section_index, const M68kDecodeCandidate *candidate,
    size_t operand_index) {
  M68kAsmOperandValue operands[M68K_DECODE_IR_MAX_OPERANDS];
  size_t index;
  size_t begin;
  size_t end;
  uint32_t cursor;
  if (relocation_lookup == NULL || facts == NULL || candidate == NULL ||
      operand_index >= candidate->operand_count || candidate->operand_count > M68K_DECODE_IR_MAX_OPERANDS) {
    return NULL;
  }
  for (index = 0U; index < candidate->operand_count; ++index) {
    operands[index] = candidate->operands[index];
    operands[index].kind = candidate->operand_kinds[index];
  }
  begin = m68k_asm_operand_relative_base_offset(candidate->asm_form_index, operands, candidate->operand_count,
    candidate->size_suffix, operand_index, 0);
  end = m68k_asm_operand_relative_base_offset(candidate->asm_form_index, operands, candidate->operand_count,
    candidate->size_suffix, operand_index, 1);
  if (begin > end || begin > UINT32_MAX - candidate->offset || end > UINT32_MAX - candidate->offset) return NULL;
  for (cursor = candidate->offset + (uint32_t)begin; cursor < candidate->offset + (uint32_t)end; ++cursor) {
    const M68kFact *relocation = relocation_lookup_ref_at(relocation_lookup, facts, section_index, cursor);
    if (relocation != NULL) return relocation;
  }
  return NULL;
}

static uint32_t facts_v2_instruction_access_width(const M68kInstructionIR *instruction, uint8_t access_kind) {
  if (instruction == NULL || access_kind == M68K_SIM_ACCESS_COMPUTE_ADDRESS ||
      access_kind == M68K_SIM_ACCESS_BRANCH_TARGET) {
    return 0U;
  }
  if (instruction->size_suffix == 'b') return 1U;
  if (instruction->size_suffix == 'w') return 2U;
  if (instruction->size_suffix == 'l') return 4U;
  return 0U;
}

static int facts_v2_access_overlaps_accepted_code(const uint8_t *accepted_bytes, uint32_t section_size,
    uint32_t offset, uint32_t width, uint8_t access_kind) {
  uint32_t cursor;
  uint32_t end;
  if (accepted_bytes == NULL || offset >= section_size ||
      (access_kind != M68K_SIM_ACCESS_MEMORY_READ && access_kind != M68K_SIM_ACCESS_MEMORY_WRITE)) {
    return 0;
  }
  if (width == 0U) width = 1U;
  end = section_size - offset < width ? section_size : offset + width;
  for (cursor = offset; cursor < end; ++cursor) {
    if (accepted_bytes[cursor] != 0U) return 1;
  }
  return 0;
}

static void facts_v2_classify_absolute_operand_observation(uint8_t platform_kind,
    const M68kRuntimeAddressSpace *runtime_addresses, size_t section_index, uint32_t section_size,
    uint32_t address, M68kAddressObservationIR *observation) {
  const M68kCpuExceptionVectorInfo *vector = m68k_cpu_find_exception_vector_by_address(address);
  uint8_t platform_owner_kind = M68K_ABSOLUTE_MEMORY_OWNER_UNKNOWN;
  uint32_t platform_owner_offset = 0U;
  if (observation == NULL) return;
  observation->owner_kind = M68K_ABSOLUTE_MEMORY_OWNER_ABSOLUTE_MEMORY;
  observation->owner_offset = address;
  if (platform_facts_v2_absolute_memory_owner(platform_kind, address, &platform_owner_kind,
      &platform_owner_offset)) {
    observation->owner_kind = platform_owner_kind;
    observation->owner_offset = platform_owner_offset;
    return;
  }
  if (vector != NULL) {
    observation->owner_kind = M68K_ABSOLUTE_MEMORY_OWNER_CPU_VECTOR;
    observation->owner_offset = 0U;
    return;
  }
  if (runtime_address_space_translate(runtime_addresses, section_index, address, section_size,
      &observation->owner_offset)) {
    observation->owner_kind = M68K_ABSOLUTE_MEMORY_OWNER_RUNTIME_RANGE;
    return;
  }
  if (!runtime_address_space_section_has_range(runtime_addresses, section_index) && address < section_size) {
    observation->owner_kind = M68K_ABSOLUTE_MEMORY_OWNER_SECTION_STORAGE;
    observation->owner_offset = address;
  }
}

static int append_address_observations_for_accepted(const M68kDecodeIR *decode, const M68kFactIR *facts,
    const M68kFactsV2RelocationLookup *relocation_lookup, uint8_t platform_kind,
    const M68kRuntimeAddressSpace *runtime_addresses, uint8_t **accepted_start,
    uint8_t **accepted_bytes, M68kSourceAnalysisIR *source_analysis) {
  size_t section_index;
  if (decode == NULL || runtime_addresses == NULL || accepted_start == NULL || accepted_bytes == NULL ||
      source_analysis == NULL || source_analysis->section_count < decode->section_count) {
    return -1;
  }
  for (section_index = 0U; section_index < decode->section_count; ++section_index) {
    const M68kDecodeSectionIR *section = &decode->sections[section_index];
    M68kSectionAnalysisIR *section_analysis = &source_analysis->sections[section_index];
    size_t candidate_index;
    if (accepted_start[section_index] == NULL || accepted_bytes[section_index] == NULL) return -1;
    for (candidate_index = 0U; candidate_index < section->candidate_count; ++candidate_index) {
      const M68kDecodeCandidate *candidate = &section->candidates[candidate_index];
      M68kInstructionIR instruction;
      const M68kSimFormMetadata *metadata;
      size_t operand_index;
      if (!accepted_start[section_index][candidate->offset]) continue;
      if (m68k_decode_candidate_to_instruction(candidate, &instruction) != 0) continue;
      metadata = m68k_sim_metadata_for_instruction(&instruction);
      if (metadata == NULL) continue;
      for (operand_index = 0U; operand_index < candidate->operand_count && operand_index < 4U &&
           operand_index < instruction.operand_count; ++operand_index) {
        uint32_t address = 0U;
        uint8_t access_kind = metadata->operand_access_kinds[operand_index];
        int has_absolute_operand;
        int has_address_immediate;
        const M68kFact *relocation;
        size_t owner_section_index = section_index;
        M68kAddressObservationIR observation;
        has_absolute_operand = m68k_asm_operand_absolute_value(candidate->operand_kinds[operand_index],
          &candidate->operands[operand_index], &address);
        has_address_immediate = !has_absolute_operand &&
          candidate_immediate_operand_is_address_domain(candidate, operand_index) &&
          operand_immediate_value(candidate->operand_kinds[operand_index], &candidate->operands[operand_index],
            &address);
        if ((!has_absolute_operand || !facts_v2_absolute_ref_access_kind(access_kind)) &&
            !has_address_immediate) {
          continue;
        }
        memset(&observation, 0, sizeof(observation));
        observation.offset = candidate->offset;
        observation.operand_index = (uint32_t)operand_index;
        observation.raw_value = address;
        observation.address = address;
        observation.access_width = has_absolute_operand && facts_v2_absolute_ref_access_kind(access_kind)
          ? facts_v2_instruction_access_width(&instruction, access_kind)
          : 0U;
        observation.access_kind = access_kind;
        observation.operand_is_immediate = (uint8_t)has_address_immediate;
        observation.source = M68K_ADDRESS_OBSERVATION_SOURCE_ABSOLUTE_OPERAND;
        observation.has_address = 1U;
        observation.confidence = (uint8_t)M68K_FACT_CONFIDENCE_TOOL_INFERRED;
        relocation = facts_v2_operand_relocation_ref(relocation_lookup, facts, section_index, candidate,
          operand_index);
        if (relocation != NULL && relocation->target_section_index < decode->section_count) {
          owner_section_index = relocation->target_section_index;
          observation.owner_kind = M68K_ABSOLUTE_MEMORY_OWNER_SECTION_STORAGE;
          observation.owner_offset = relocation->target_offset;
          observation.target_section_index = relocation->target_section_index > UINT32_MAX ? UINT32_MAX :
            (uint32_t)relocation->target_section_index;
          observation.target_offset = relocation->target_offset;
          observation.has_target = 1U;
        } else {
          facts_v2_classify_absolute_operand_observation(platform_kind, runtime_addresses, section_index,
            section->size,
            address, &observation);
        }
        observation.conflicted = owner_section_index < decode->section_count ?
          (uint8_t)facts_v2_access_overlaps_accepted_code(accepted_bytes[owner_section_index],
            decode->sections[owner_section_index].size, observation.owner_offset, observation.access_width,
            access_kind) : 0U;
        observation.conflict_state = observation.conflicted ? M68K_ANALYSIS_CONFLICT_STATE_CODE_OVERLAP :
          M68K_ANALYSIS_CONFLICT_STATE_CLEAN;
        if (m68k_ir_section_analysis_append_address_observation(section_analysis, &observation) != 0) return -1;
      }
    }
  }
  return 0;
}

static int facts_v2_copy_c_string_from_section(const M68kDecodeIR *decode, size_t section_index,
    uint32_t offset, char *buffer, size_t buffer_size) {
  const M68kDecodeSectionIR *section;
  size_t cursor;
  if (buffer != NULL && buffer_size != 0U) buffer[0] = '\0';
  if (decode == NULL || buffer == NULL || buffer_size < 2U || section_index >= decode->section_count)
    return 0;
  section = &decode->sections[section_index];
  if (offset >= section->size || section->data == NULL) return 0;
  for (cursor = 0U; offset + cursor < section->size && cursor + 1U < buffer_size; ++cursor) {
    uint8_t value = section->data[offset + cursor];
    if (value == 0U) {
      buffer[cursor] = '\0';
      return cursor != 0U;
    }
    if (value < 0x20U || value > 0x7eU) return 0;
    buffer[cursor] = (char)value;
  }
  buffer[0] = '\0';
  return 0;
}

static int append_platform_media_transfers_from_facts(const M68kDecodeIR *decode, const M68kFactIR *facts,
    M68kSourceAnalysisIR *source_analysis) {
  size_t fact_index;
  if (decode == NULL || facts == NULL || source_analysis == NULL ||
      source_analysis->section_count < decode->section_count) {
    return -1;
  }
  for (fact_index = 0U; fact_index < facts->fact_count; ++fact_index) {
    const M68kFact *fact = &facts->facts[fact_index];
    char path[256];
    M68kSectionAnalysisIR *section_analysis;
    if (fact->kind != M68K_FACT_PLATFORM_MEDIA_TRANSFER || fact->section_index >= source_analysis->section_count ||
        !fact->has_runtime_address) {
      continue;
    }
    if (!facts_v2_copy_c_string_from_section(decode, fact->source_section_index, fact->source_offset,
        path, sizeof(path))) {
      continue;
    }
    section_analysis = &source_analysis->sections[fact->section_index];
    if (m68k_ir_section_analysis_append_recovered_platform_media_transfer(section_analysis, fact->offset,
        fact->source_section_index, fact->source_offset, fact->runtime_address, fact->size, path, NULL,
        (uint8_t)fact->reason) != 0) {
      return -1;
    }
  }
  return 0;
}

static int append_platform_storage_layouts_from_object(const M68kObject *object,
    M68kSourceAnalysisIR *source_analysis) {
  size_t index;
  if (object == NULL || source_analysis == NULL) return -1;
  for (index = 0U; index < object->platform_storage_layout_count; ++index)
    if (m68k_ir_source_analysis_append_platform_storage_layout(source_analysis,
        &object->platform_storage_layouts[index]) != 0)
      return -1;
  return 0;
}

static int candidate_lea_absolute_address(const M68kDecodeCandidate *candidate, uint8_t *out_reg,
    uint32_t *out_address) {
  uint8_t dest_reg = 0U;
  uint32_t address = 0U;
  M68kAsmOperandValue dest_operand;
  if (candidate == NULL || candidate->mnemonic_id != M68K_ASM_MNEMONIC_LEA ||
      candidate->operand_count != 2U)
    return 0;
  if (!m68k_asm_operand_absolute_value(candidate->operand_kinds[0], &candidate->operands[0], &address)) return 0;
  dest_operand = candidate->operands[1];
  dest_operand.kind = candidate->operand_kinds[1];
  if (!operand_is_address_register_direct(&dest_operand, &dest_reg)) return 0;
  if (out_reg != NULL) *out_reg = dest_reg;
  if (out_address != NULL) *out_address = address;
  return 1;
}

static int candidate_lea_relocated_address(const M68kFactsV2RelocationLookup *relocation_lookup,
    const M68kFactIR *facts, size_t section_index, const M68kDecodeCandidate *candidate, uint8_t *out_reg,
    size_t *out_target_section, uint32_t *out_target_offset) {
  uint8_t dest_reg = 0U;
  uint32_t ignored_address = 0U;
  uint32_t cursor;
  uint32_t end;
  M68kAsmOperandValue dest_operand;
  if (out_reg != NULL) *out_reg = 0U;
  if (out_target_section != NULL) *out_target_section = 0U;
  if (out_target_offset != NULL) *out_target_offset = 0U;
  if (relocation_lookup == NULL || facts == NULL || candidate == NULL || out_reg == NULL ||
      out_target_section == NULL || out_target_offset == NULL ||
      candidate->mnemonic_id != M68K_ASM_MNEMONIC_LEA || candidate->operand_count != 2U ||
      !m68k_asm_operand_absolute_value(candidate->operand_kinds[0], &candidate->operands[0], &ignored_address) ||
      candidate->byte_count > UINT32_MAX - candidate->offset) {
    return 0;
  }
  dest_operand = candidate->operands[1];
  dest_operand.kind = candidate->operand_kinds[1];
  if (!operand_is_address_register_direct(&dest_operand, &dest_reg)) return 0;
  end = candidate->offset + candidate->byte_count;
  for (cursor = candidate->offset + 2U; cursor < end; ++cursor) {
    const M68kFact *relocation = relocation_lookup_ref_at(relocation_lookup, facts, section_index, cursor);
    if (relocation == NULL || relocation->size != 4U) continue;
    *out_reg = dest_reg;
    *out_target_section = relocation->target_section_index;
    *out_target_offset = relocation->target_offset;
    return 1;
  }
  return 0;
}

static int candidate_moves_relocated_address_to_address_register(
    const M68kFactsV2RelocationLookup *relocation_lookup, const M68kFactIR *facts, size_t section_index,
    const M68kDecodeCandidate *candidate, uint8_t *out_reg, size_t *out_target_section,
    uint32_t *out_target_offset) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  uint8_t dest_reg = 0U;
  uint32_t ignored_value = 0U;
  uint32_t cursor;
  uint32_t end;
  M68kAsmOperandValue dest_operand;
  if (out_reg != NULL) *out_reg = 0U;
  if (out_target_section != NULL) *out_target_section = 0U;
  if (out_target_offset != NULL) *out_target_offset = 0U;
  if (relocation_lookup == NULL || facts == NULL || candidate == NULL || out_reg == NULL ||
      out_target_section == NULL || out_target_offset == NULL ||
      m68k_decode_candidate_to_instruction(candidate, &instruction) != 0 ||
      candidate->byte_count > UINT32_MAX - candidate->offset) {
    return 0;
  }
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (metadata == NULL || metadata->operation_type != M68K_SIM_OP_MOVE ||
      metadata->source_operand_index >= candidate->operand_count ||
      metadata->dest_operand_index >= candidate->operand_count ||
      !operand_immediate_value(candidate->operand_kinds[metadata->source_operand_index],
        &candidate->operands[metadata->source_operand_index], &ignored_value)) {
    return 0;
  }
  dest_operand = candidate->operands[metadata->dest_operand_index];
  dest_operand.kind = candidate->operand_kinds[metadata->dest_operand_index];
  if (!operand_is_address_register_direct(&dest_operand, &dest_reg) || dest_reg == 7U) return 0;
  end = candidate->offset + candidate->byte_count;
  for (cursor = candidate->offset + 2U; cursor < end; ++cursor) {
    const M68kFact *relocation = relocation_lookup_ref_at(relocation_lookup, facts, section_index, cursor);
    if (relocation == NULL || relocation->size != 4U) continue;
    *out_reg = dest_reg;
    *out_target_section = relocation->target_section_index;
    *out_target_offset = relocation->target_offset;
    return 1;
  }
  return 0;
}

static int candidate_lea_pc_relative_data_target(const M68kDecodeCandidate *candidate, size_t section_index,
    uint32_t section_size, uint8_t *out_reg, uint32_t *out_offset) {
  size_t target_index;
  uint8_t dest_reg = 0U;
  M68kInstructionIR instruction;
  M68kAsmOperandValue layout_operands[M68K_DECODE_IR_MAX_OPERANDS];
  uint8_t shape;
  size_t relative_base;
  uint32_t pc_base;
  uint32_t target_offset;
  uint32_t target_limit;
  M68kAsmOperandValue dest_operand;
  if (candidate == NULL || candidate->mnemonic_id != M68K_ASM_MNEMONIC_LEA ||
      candidate->operand_count != 2U)
    return 0;
  dest_operand = candidate->operands[1];
  dest_operand.kind = candidate->operand_kinds[1];
  if (!operand_is_address_register_direct(&dest_operand, &dest_reg)) return 0;
  if (m68k_decode_candidate_to_instruction(candidate, &instruction) != 0 ||
      facts_v2_instruction_operand_is_indexed_or_pc_indexed(&instruction, 0U)) return 0;
  for (target_index = 0U; target_index < candidate->target_count; ++target_index) {
    const M68kDecodeTarget *target = &candidate->targets[target_index];
    if (target->kind != M68K_DECODE_TARGET_DATA || !target->has_operand || target->operand_index != 0U ||
        !target->has_section || target->section_index != section_index)
      continue;
    if (out_reg != NULL) *out_reg = dest_reg;
    if (out_offset != NULL) *out_offset = target->offset;
    return 1;
  }
  if (m68k_decode_candidate_to_instruction(candidate, &instruction) == 0 && instruction.operand_count >= 1U) {
    size_t operand_index;
    for (operand_index = 0U; operand_index < candidate->operand_count; ++operand_index) {
      layout_operands[operand_index] = candidate->operands[operand_index];
      layout_operands[operand_index].kind = candidate->operand_kinds[operand_index];
    }
    shape = m68k_instruction_operand_decoded_ea_shape(&instruction.operands[0]);
    relative_base = m68k_asm_operand_relative_base_offset(candidate->asm_form_index, layout_operands,
      candidate->operand_count, candidate->size_suffix, 0U, 0);
    if (relative_base <= UINT32_MAX - candidate->offset) {
      pc_base = candidate->offset + (uint32_t)relative_base;
      target_limit = section_size < UINT32_MAX ? section_size + 1U : section_size;
      if (m68k_instruction_decoded_ea_target_kind(&instruction.operands[0], shape, 1) == 2U &&
          m68k_instruction_decoded_ea_target(&instruction.operands[0], shape, pc_base, target_limit, 1,
            &target_offset)) {
        if (out_reg != NULL) *out_reg = dest_reg;
        if (out_offset != NULL) *out_offset = target_offset;
        return 1;
      }
    }
  }
  return 0;
}

static int candidate_lea_platform_section_anchor(const M68kDecodeCandidate *candidate, uint8_t platform_kind,
    uint8_t *out_reg, uint32_t *out_base_offset, int32_t *out_addend) {
  M68kInstructionIR instruction;
  M68kAsmOperandValue asm_operands[M68K_DECODE_IR_MAX_OPERANDS];
  M68kAsmOperandValue dest_operand;
  uint8_t dest_reg = 0U;
  size_t operand_index;
  size_t relative_base;
  int64_t target;
  uint32_t base_offset = 0U;
  int32_t addend = 0;
  if (out_reg != NULL) *out_reg = 0U;
  if (out_base_offset != NULL) *out_base_offset = 0U;
  if (out_addend != NULL) *out_addend = 0;
  if (candidate == NULL || candidate->mnemonic_id != M68K_ASM_MNEMONIC_LEA ||
      candidate->operand_count != 2U || m68k_decode_candidate_to_instruction(candidate, &instruction) != 0 ||
      instruction.operand_count < 1U) {
    return 0;
  }
  dest_operand = candidate->operands[1];
  dest_operand.kind = candidate->operand_kinds[1];
  if (!operand_is_address_register_direct(&dest_operand, &dest_reg)) return 0;
  if (candidate->operand_kinds[0] != M68K_ASM_OPERAND_EA ||
      candidate->operands[0].ea_mode != 7U || candidate->operands[0].ea_reg != 2U) {
    return 0;
  }
  for (operand_index = 0U; operand_index < candidate->operand_count; ++operand_index) {
    asm_operands[operand_index] = candidate->operands[operand_index];
    asm_operands[operand_index].kind = candidate->operand_kinds[operand_index];
  }
  relative_base = m68k_asm_operand_relative_base_offset(candidate->asm_form_index, asm_operands,
    candidate->operand_count, candidate->size_suffix, 0U, 0);
  target = (int64_t)candidate->offset + (int64_t)relative_base +
    (int64_t)(int32_t)m68k_sign_extend32(candidate->operands[0].value, 16U);
  if (!platform_facts_v2_pc_relative_section_anchor_for_target(platform_kind, target, &base_offset, &addend, NULL))
    return 0;
  if (out_reg != NULL) *out_reg = dest_reg;
  if (out_base_offset != NULL) *out_base_offset = base_offset;
  if (out_addend != NULL) *out_addend = addend;
  return 1;
}

static int candidate_is_long_immediate_to_data_register(const M68kDecodeCandidate *candidate, uint8_t *out_reg,
    uint32_t *out_value) {
  uint8_t dest_reg = 0U;
  uint32_t value = 0U;
  if (candidate == NULL || candidate->operand_count != 2U) return 0;
  if (candidate->mnemonic_id != M68K_ASM_MNEMONIC_MOVE && candidate->mnemonic_id != M68K_ASM_MNEMONIC_MOVEQ)
    return 0;
  if (candidate->mnemonic_id == M68K_ASM_MNEMONIC_MOVE && candidate->size_suffix != 'l') return 0;
  if (!operand_immediate_value(candidate->operand_kinds[0], &candidate->operands[0], &value)) return 0;
  if (!operand_is_data_register_direct(&candidate->operands[1], &dest_reg)) return 0;
  if (out_reg != NULL) *out_reg = dest_reg;
  if (out_value != NULL) *out_value = value;
  return 1;
}

static int candidate_is_long_data_register_postincrement_store(const M68kDecodeCandidate *candidate,
    uint8_t *out_source_reg, uint8_t *out_dest_reg) {
  uint8_t source_reg = 0U;
  uint8_t dest_reg = 0U;
  if (candidate == NULL || candidate->mnemonic_id != M68K_ASM_MNEMONIC_MOVE ||
      candidate->size_suffix != 'l' || candidate->operand_count != 2U)
    return 0;
  if (!operand_is_data_register_direct(&candidate->operands[0], &source_reg)) return 0;
  if (!operand_is_postincrement_address_register(candidate->operand_kinds[1], &candidate->operands[1],
      &dest_reg))
    return 0;
  if (out_source_reg != NULL) *out_source_reg = source_reg;
  if (out_dest_reg != NULL) *out_dest_reg = dest_reg;
  return 1;
}

/* Shared strict address identity proof, also used by established JMPs. */
static const char *source_control_binding(const M68kRuntimeAddressSpace *space,
    size_t section_index, uint32_t source_offset, uint32_t address, uint32_t *out_offset);

static int candidate_stores_immediate_to_interrupt_vector(const M68kDecodeCandidate *candidate,
    uint8_t platform_kind, const M68kFactsV2TraceState *trace_state, uint32_t *out_target_address) {
  uint32_t vector_address = 0U;
  uint32_t target_address = 0U;
  if (candidate == NULL || candidate->mnemonic_id != M68K_ASM_MNEMONIC_MOVE ||
      candidate->size_suffix != 'l' || candidate->operand_count != 2U || out_target_address == NULL)
    return 0;
  if (!operand_immediate_value(candidate->operand_kinds[0], &candidate->operands[0], &target_address)) return 0;
  if (!m68k_asm_operand_absolute_value(candidate->operand_kinds[1], &candidate->operands[1], &vector_address)) return 0;
  if (!platform_facts_v2_is_callback_vector_slot_with_selection(platform_kind, vector_address,
      trace_state != NULL ? trace_state->vector_selection_known : 0U, trace_state != NULL ? trace_state->vector_selection : 0U)) return 0;
  *out_target_address = target_address;
  return 1;
}

static int trace_value_is_same_section_control_address(const M68kFactsV2TraceValue *value, size_t section_index) {
  if (value == NULL) return 0;
  if (value->kind == M68K_FACTS_V2_TRACE_SOURCE_OFFSET) return value->section_index == section_index;
  return value->kind == M68K_FACTS_V2_TRACE_RUNTIME_ADDRESS || value->kind == M68K_FACTS_V2_TRACE_CONSTANT;
}

static int candidate_stores_trace_to_callback_vector(size_t section_index, const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *store_candidate, uint8_t platform_kind, const M68kFactsV2TraceState *trace_state,
    M68kFactsV2TraceValue *out_target_value) {
  M68kFactsV2TraceValue source_value;
  uint8_t data_reg = 0U;
  uint8_t address_reg = 0U;
  if (out_target_value != NULL) trace_value_set_unknown(out_target_value);
  if (store_candidate == NULL || trace_state == NULL || out_target_value == NULL)
    return 0;
  if (store_candidate->mnemonic_id == M68K_ASM_MNEMONIC_MOVE && store_candidate->size_suffix == 'l' &&
      store_candidate->operand_count == 2U) {
    uint32_t vector_address = 0U;
    if (m68k_asm_operand_absolute_value(store_candidate->operand_kinds[1], &store_candidate->operands[1],
        &vector_address)) {
      int is_vector = platform_facts_v2_is_callback_vector_slot_with_selection(platform_kind, vector_address,
      trace_state != NULL ? trace_state->vector_selection_known : 0U, trace_state != NULL ? trace_state->vector_selection : 0U);
      uint8_t reg;
      int direct = operand_is_data_register_direct(&store_candidate->operands[0], &reg) ||
        operand_is_address_register_direct(&store_candidate->operands[0], &reg);
      uint32_t source_address;
      int proven_memory = (operand_is_stack_postincrement(&store_candidate->operands[0]) &&
          trace_state_find_stack_slot_const(trace_state, 0U) != NULL) ||
        (m68k_asm_operand_absolute_value(store_candidate->operand_kinds[0], &store_candidate->operands[0],
          &source_address) && trace_state_find_absolute_slot_const(trace_state, source_address) != NULL);
      int has_source = (direct || proven_memory) && trace_value_from_candidate_source(section_index, section,
        store_candidate, 0U, trace_state, &source_value);
      if (is_vector && has_source && trace_value_is_same_section_control_address(&source_value, section_index)) {
        *out_target_value = source_value;
        return 1;
      }
    }
  }
  if (!candidate_is_long_data_register_postincrement_store(store_candidate, &data_reg, &address_reg)) return 0;
  if (!trace_value_is_same_section_control_address(&trace_state->d[data_reg], section_index) ||
      trace_state->a[address_reg].kind != M68K_FACTS_V2_TRACE_RUNTIME_ADDRESS) {
    return 0;
  }
  if (!platform_facts_v2_is_callback_vector_slot_with_selection(platform_kind, trace_state->a[address_reg].value,
      trace_state->vector_selection_known, trace_state->vector_selection)) return 0;
  *out_target_value = trace_state->d[data_reg];
  return 1;
}

static int enqueue_same_section_control_resolved_target_from_offset(M68kDecodeIR *decode, M68kFactIR *facts,
    M68kFactsV2WorkQueue *queue, uint8_t **accepted_start, uint8_t **accepted_bytes,
    M68kFactsV2Profile *profile, uint8_t max_cpu, size_t section_index,
    uint32_t source_offset, uint32_t target_offset, uint8_t target_has_runtime_address,
    uint32_t runtime_address, uint8_t confidence, uint32_t code_start_reason,
    uint32_t evidence_kind, const M68kFactsV2TraceState *trace_state) {
  const M68kDecodeSectionIR *section;
  const M68kDecodeCandidate *target_candidate = NULL;
  if (decode == NULL || facts == NULL || queue == NULL || accepted_start == NULL || accepted_bytes == NULL ||
      profile == NULL || section_index >= decode->section_count)
    return 0;
  section = &decode->sections[section_index];
  if (target_offset >= section->size) return 0;
  if ((target_offset & 1U) != 0U) return 0;
  if (accepted_offset_is_interior(section, accepted_start[section_index], accepted_bytes[section_index],
      target_offset)) {
    if (append_violation_fact(facts, section_index, source_offset, target_offset) != 0) return -1;
    return 0;
  }
  if (m68k_decode_ir_ensure_candidate_at(decode, section_index, target_offset, max_cpu, &target_candidate,
      m68k_diag_sink(NULL)) != 0)
    return -1;
  if (target_candidate == NULL) return 0;
  if (append_xref_fact(facts, section_index, source_offset, target_offset, confidence) != 0)
    return -1;
  if (m68k_fact_ir_append_label_request(facts, section_index, target_offset, confidence) != 0)
    return -1;
  if (accepted_start[section_index][target_offset] && trace_state == NULL && !target_has_runtime_address &&
      evidence_kind != M68K_CODE_ORIGIN_EVIDENCE_VECTOR_STORE_CONTROL_TARGET) return 0;
  {
    uint32_t reason = code_start_reason != 0U ? code_start_reason : M68K_FACT_CODE_START_REASON_CONTROL_TARGET;
    uint32_t resolved_evidence_kind = evidence_kind;
    if (reason == M68K_FACT_CODE_START_REASON_CONTROL_TARGET) {
      if (resolved_evidence_kind == M68K_CODE_ORIGIN_EVIDENCE_UNKNOWN) {
        resolved_evidence_kind = target_has_runtime_address
          ? M68K_CODE_ORIGIN_EVIDENCE_RUNTIME_CONTROL_TARGET
          : M68K_CODE_ORIGIN_EVIDENCE_DIRECT_CONTROL_TARGET;
      }
    }
    return enqueue_code_start_runtime_evidence_ex(facts, queue, profile, section_index, target_offset,
      confidence, reason, resolved_evidence_kind, section_index, source_offset, target_has_runtime_address,
      runtime_address, trace_state, trace_state_has_continuation_input(trace_state)
        ? M68K_FACTS_V2_TRACE_CONTINUATION_VARIANT : 0U);
  }
}

static int enqueue_same_section_control_resolved_target(M68kDecodeIR *decode, M68kFactIR *facts,
    M68kFactsV2WorkQueue *queue, uint8_t **accepted_start, uint8_t **accepted_bytes,
    M68kFactsV2Profile *profile, uint8_t max_cpu, size_t section_index,
    const M68kDecodeCandidate *candidate, uint32_t target_offset, uint8_t target_has_runtime_address,
    uint32_t runtime_address, uint8_t confidence, uint32_t evidence_kind,
    const M68kFactsV2TraceState *trace_state) {
  if (candidate == NULL) return 0;
  return enqueue_same_section_control_resolved_target_from_offset(decode, facts, queue, accepted_start,
    accepted_bytes, profile, max_cpu, section_index, candidate->offset, target_offset,
    target_has_runtime_address, runtime_address, confidence, M68K_FACT_CODE_START_REASON_CONTROL_TARGET,
    evidence_kind, trace_state);
}

static int enqueue_same_section_control_target_from_offset(M68kDecodeIR *decode, M68kFactIR *facts,
    M68kFactsV2WorkQueue *queue, uint8_t **accepted_start, uint8_t **accepted_bytes,
    M68kFactsV2Profile *profile, uint8_t max_cpu, size_t section_index,
    uint32_t source_offset, uint32_t target_address, uint8_t confidence,
    const M68kRuntimeAddressSpace *runtime_addresses, uint32_t evidence_kind,
    const M68kFactsV2TraceState *trace_state) {
  const M68kDecodeSectionIR *section;
  uint32_t target_offset = 0U;
  uint8_t target_has_runtime_address = 0U;
  if (decode == NULL || facts == NULL || queue == NULL || accepted_start == NULL || accepted_bytes == NULL ||
      profile == NULL || section_index >= decode->section_count)
    return 0;
  section = &decode->sections[section_index];
  if (runtime_address_space_translate(runtime_addresses, section_index, target_address, section->size,
      &target_offset)) {
    target_has_runtime_address = 1U;
  } else if (target_address < section->size) {
    target_offset = target_address;
  } else {
    return 0;
  }
  return enqueue_same_section_control_resolved_target_from_offset(decode, facts, queue, accepted_start, accepted_bytes,
    profile, max_cpu, section_index, source_offset, target_offset, target_has_runtime_address, target_address,
    confidence, M68K_FACT_CODE_START_REASON_CONTROL_TARGET, evidence_kind, trace_state);
}

static int enqueue_same_section_control_target(M68kDecodeIR *decode, M68kFactIR *facts,
    M68kFactsV2WorkQueue *queue, uint8_t **accepted_start, uint8_t **accepted_bytes,
    M68kFactsV2Profile *profile, uint8_t max_cpu, size_t section_index,
    const M68kDecodeCandidate *candidate, uint32_t target_address, uint8_t confidence,
    const M68kRuntimeAddressSpace *runtime_addresses, uint32_t evidence_kind,
    const M68kFactsV2TraceState *trace_state) {
  if (candidate == NULL) return 0;
  return enqueue_same_section_control_target_from_offset(decode, facts, queue, accepted_start, accepted_bytes,
    profile, max_cpu, section_index, candidate->offset, target_address, confidence, runtime_addresses,
    evidence_kind, trace_state);
}

static int enqueue_cross_section_control_resolved_target_from_offset(M68kDecodeIR *decode, M68kFactIR *facts,
    M68kFactsV2WorkQueue *queue, uint8_t **accepted_start, uint8_t **accepted_bytes,
    M68kFactsV2Profile *profile, uint8_t max_cpu, size_t source_section_index, uint32_t source_offset,
    size_t target_section_index, uint32_t target_offset, uint8_t confidence, uint32_t code_start_reason,
    uint32_t evidence_kind) {
  const M68kDecodeSectionIR *target_section;
  const M68kDecodeCandidate *target_candidate = NULL;
  if (decode == NULL || facts == NULL || queue == NULL || accepted_start == NULL || accepted_bytes == NULL ||
      profile == NULL || source_section_index >= decode->section_count ||
      target_section_index >= decode->section_count || accepted_start[target_section_index] == NULL ||
      accepted_bytes[target_section_index] == NULL) {
    return 0;
  }
  target_section = &decode->sections[target_section_index];
  if (target_section->kind != M68K_SECTION_CODE || target_offset >= target_section->size ||
      (target_offset & 1U) != 0U) {
    return 0;
  }
  if (accepted_offset_is_interior(target_section, accepted_start[target_section_index],
      accepted_bytes[target_section_index], target_offset)) {
    if (append_violation_fact_with_reason(facts, target_section_index, target_offset, target_offset,
        M68K_FACT_CODE_START_REASON_CONTROL_TARGET, source_section_index, source_offset) != 0) {
      return -1;
    }
    return 0;
  }
  if (m68k_decode_ir_ensure_candidate_at(decode, target_section_index, target_offset, max_cpu,
      &target_candidate, m68k_diag_sink(NULL)) != 0) {
    return -1;
  }
  if (target_candidate == NULL) return 0;
  if (append_cross_section_xref_fact(facts, source_section_index, source_offset, target_section_index,
      target_offset, confidence) != 0) {
    return -1;
  }
  if (m68k_fact_ir_append_label_request(facts, target_section_index, target_offset, confidence) != 0) return -1;
  if (accepted_start[target_section_index][target_offset]) return 0;
  return enqueue_code_start_runtime_evidence_ex(facts, queue, profile, target_section_index, target_offset,
    confidence, code_start_reason != 0U ? code_start_reason : M68K_FACT_CODE_START_REASON_CONTROL_TARGET,
    evidence_kind, source_section_index, source_offset, 0U, 0U, NULL, 0U);
}

static int enqueue_same_section_control_trace_target(M68kDecodeIR *decode, M68kFactIR *facts,
    M68kFactsV2WorkQueue *queue, uint8_t **accepted_start, uint8_t **accepted_bytes,
    M68kFactsV2Profile *profile, uint8_t max_cpu, size_t section_index,
    const M68kDecodeCandidate *candidate, const M68kFactsV2TraceValue *target_value, uint8_t confidence,
    const M68kRuntimeAddressSpace *runtime_addresses, uint32_t evidence_kind,
    const M68kFactsV2TraceState *trace_state) {
  const M68kDecodeSectionIR *section;
  if (decode == NULL || target_value == NULL || section_index >= decode->section_count) return 0;
  section = &decode->sections[section_index];
  if (target_value->kind == M68K_FACTS_V2_TRACE_SOURCE_OFFSET) {
    if (target_value->section_index != section_index) {
      if (candidate == NULL) return 0;
      return enqueue_cross_section_control_resolved_target_from_offset(decode, facts, queue, accepted_start,
        accepted_bytes, profile, max_cpu, section_index, candidate->offset, target_value->section_index,
        target_value->value, confidence, target_value->code_start_reason, evidence_kind);
    }
    if (target_value->value >= section->size) return 0;
    return enqueue_same_section_control_resolved_target(decode, facts, queue, accepted_start, accepted_bytes,
      profile, max_cpu, section_index, candidate, target_value->value, 0U, 0U, confidence, evidence_kind,
      trace_state);
  }
  if (target_value->kind == M68K_FACTS_V2_TRACE_RUNTIME_ADDRESS ||
      target_value->kind == M68K_FACTS_V2_TRACE_CONSTANT) {
    if (runtime_unphased_absolute_control(runtime_addresses, section_index, trace_state)) return 0;
    return enqueue_same_section_control_target(decode, facts, queue, accepted_start, accepted_bytes,
      profile, max_cpu, section_index, candidate, target_value->value, confidence, runtime_addresses,
      evidence_kind, trace_state);
  }
  return 0;
}

static int append_trace_origin_runtime_control_ref(M68kDecodeIR *decode, M68kFactIR *facts,
    uint8_t **accepted_start, uint8_t **accepted_bytes, uint8_t max_cpu, size_t section_index,
    const M68kFactsV2TraceValue *target_value, const M68kRuntimeAddressSpace *runtime_addresses,
    uint8_t confidence) {
  const M68kDecodeSectionIR *section;
  const M68kDecodeCandidate *target_candidate = NULL;
  uint32_t target_offset = 0U;
  uint32_t runtime_address = 0U;
  int ref_result;
  if (decode == NULL || facts == NULL || accepted_start == NULL || accepted_bytes == NULL ||
      target_value == NULL || !target_value->has_origin || section_index >= decode->section_count ||
      target_value->origin_section_index != section_index) {
    return 0;
  }
  section = &decode->sections[section_index];
  if (target_value->kind == M68K_FACTS_V2_TRACE_SOURCE_OFFSET) {
    if (target_value->section_index != section_index) return 0;
    target_offset = target_value->value;
    runtime_address = target_offset;
    (void)runtime_address_space_source_to_runtime_near(runtime_addresses, section_index, target_offset, 0U, 0U,
      &runtime_address);
  } else if (target_value->kind == M68K_FACTS_V2_TRACE_RUNTIME_ADDRESS ||
      target_value->kind == M68K_FACTS_V2_TRACE_CONSTANT) {
    runtime_address = target_value->value;
    if (!runtime_address_space_translate(runtime_addresses, section_index, runtime_address, section->size,
        &target_offset)) {
      if (runtime_address >= section->size) return 0;
      target_offset = runtime_address;
    }
  } else {
    return 0;
  }
  if (target_offset >= section->size || (target_offset & 1U) != 0U ||
      accepted_offset_is_interior(section, accepted_start[section_index], accepted_bytes[section_index],
        target_offset)) {
    return 0;
  }
  if (m68k_decode_ir_ensure_candidate_at(decode, section_index, target_offset, max_cpu, &target_candidate,
      m68k_diag_sink(NULL)) != 0) {
    return -1;
  }
  if (target_candidate == NULL) return 0;
  ref_result = append_runtime_address_ref_fact(facts, section_index, target_value->origin_offset,
    target_value->origin_operand_index, target_offset, runtime_address, confidence);
  if (ref_result < 0) return -1;
  if (append_xref_fact(facts, section_index, target_value->origin_offset, target_offset, confidence) != 0)
    return -1;
  return m68k_fact_ir_append_label_request(facts, section_index, target_offset, confidence);
}

static int enqueue_interrupt_vector_store_target(M68kDecodeIR *decode, M68kFactIR *facts,
    M68kFactsV2WorkQueue *queue, uint8_t **accepted_start, uint8_t **accepted_bytes,
    M68kFactsV2Profile *profile, uint8_t max_cpu, uint8_t platform_kind, size_t section_index,
    const M68kDecodeCandidate *candidate, const M68kRuntimeAddressSpace *runtime_addresses,
    const M68kFactsV2TraceState *trace_state) {
  uint32_t target_address = 0U;
  M68kFactsV2TraceValue target_value;
  if (decode == NULL || facts == NULL || queue == NULL || accepted_start == NULL || accepted_bytes == NULL ||
      profile == NULL || candidate == NULL || section_index >= decode->section_count)
    return 0;
  /* Installation identifies a future asynchronous entry, not a call with the
   * installer's registers. Resolve the stored address from the current trace,
   * but start handler analysis with unknown incoming register values. */
  if (candidate_stores_immediate_to_interrupt_vector(candidate, platform_kind, trace_state, &target_address)) {
    trace_value_set_unknown(&target_value);
    target_value.kind = M68K_FACTS_V2_TRACE_RUNTIME_ADDRESS;
    target_value.value = target_address;
  } else if (!candidate_stores_trace_to_callback_vector(section_index, &decode->sections[section_index],
      candidate, platform_kind, trace_state, &target_value)) {
    return 0;
  }
  if ((target_value.kind == M68K_FACTS_V2_TRACE_RUNTIME_ADDRESS ||
       target_value.kind == M68K_FACTS_V2_TRACE_CONSTANT) &&
      runtime_unphased_absolute_control(runtime_addresses, section_index, NULL)) {
    uint32_t bound_offset;
    if (source_control_binding(runtime_addresses, section_index, candidate->offset,
        target_value.value, &bound_offset) != NULL) return 0;
  }
  if (target_value.has_origin && append_trace_origin_runtime_control_ref(decode, facts, accepted_start,
      accepted_bytes, max_cpu, section_index, &target_value, runtime_addresses,
      M68K_FACT_CONFIDENCE_TOOL_INFERRED) != 0) return -1;
  if (target_value.kind == M68K_FACTS_V2_TRACE_RUNTIME_ADDRESS ||
      target_value.kind == M68K_FACTS_V2_TRACE_CONSTANT) {
    uint32_t target_offset;
    if (!runtime_unphased_absolute_control(runtime_addresses, section_index, NULL))
      return enqueue_same_section_control_target(decode, facts, queue, accepted_start, accepted_bytes,
        profile, max_cpu, section_index, candidate, target_value.value, M68K_FACT_CONFIDENCE_TOOL_INFERRED,
        runtime_addresses, M68K_CODE_ORIGIN_EVIDENCE_VECTOR_STORE_CONTROL_TARGET, NULL);
    if (source_control_binding(runtime_addresses, section_index, candidate->offset,
        target_value.value, &target_offset) != NULL) return 0;
    return enqueue_same_section_control_resolved_target(decode, facts, queue, accepted_start, accepted_bytes,
      profile, max_cpu, section_index, candidate, target_offset, 1U, target_value.value,
      M68K_FACT_CONFIDENCE_TOOL_INFERRED, M68K_CODE_ORIGIN_EVIDENCE_VECTOR_STORE_CONTROL_TARGET, NULL);
  }
  return enqueue_same_section_control_trace_target(decode, facts, queue, accepted_start, accepted_bytes,
    profile, max_cpu, section_index, candidate, &target_value, M68K_FACT_CONFIDENCE_TOOL_INFERRED,
    runtime_addresses, M68K_CODE_ORIGIN_EVIDENCE_VECTOR_STORE_CONTROL_TARGET, NULL);
}

static int facts_runtime_ref_targets_range_start(const M68kDecodeIR *decode, const M68kFactIR *facts,
    const M68kRuntimeAddressRange *range, size_t *out_source_section_index, uint32_t *out_source_offset) {
  size_t fact_index;
  if (decode == NULL || facts == NULL || range == NULL) return 0;
  for (fact_index = 0U; fact_index < facts->fact_count; ++fact_index) {
    const M68kFact *fact = &facts->facts[fact_index];
    const M68kDecodeSectionIR *source_section;
    const M68kDecodeCandidate *source_candidate;
    M68kInstructionIR source_instruction;
    const M68kSimFormMetadata *source_metadata;
    size_t operand_index;
    int is_control_target = 0;
    if (fact->kind != M68K_FACT_RUNTIME_ADDRESS_REF ||
        fact->confidence < M68K_FACT_CONFIDENCE_TOOL_INFERRED ||
        fact->target_section_index != range->section_index ||
        fact->target_offset != range->source_offset ||
        !fact->has_runtime_address ||
        fact->runtime_address != range->runtime_address) {
      continue;
    }
    if (fact->section_index >= decode->section_count || fact->reason == M68K_FACT_RUNTIME_ADDRESS_REF_NO_OPERAND)
      continue;
    source_section = &decode->sections[fact->section_index];
    source_candidate = m68k_decode_ir_find_candidate_at_offset(source_section, fact->offset);
    operand_index = (size_t)fact->reason;
    if (source_candidate == NULL || operand_index >= source_candidate->operand_count) {
      continue;
    }
    if (m68k_decode_candidate_to_instruction(source_candidate, &source_instruction) == 0 &&
        operand_index < source_instruction.operand_count) {
      source_metadata = m68k_sim_metadata_for_instruction(&source_instruction);
      is_control_target = source_metadata != NULL &&
        source_metadata->operand_access_kinds[operand_index] == M68K_SIM_ACCESS_BRANCH_TARGET &&
        source_metadata->operand_result_kinds[operand_index] == M68K_SIM_RESULT_CONTROL_TARGET;
    }
    if (!is_control_target) {
      continue;
    }
    if (out_source_section_index != NULL) *out_source_section_index = fact->section_index;
    if (out_source_offset != NULL) *out_source_offset = fact->offset;
    return 1;
  }
  return 0;
}

static int seed_runtime_ref_target_discovered_copy_entries(M68kDecodeIR *decode, M68kFactIR *facts,
    M68kFactsV2WorkQueue *queue, const M68kRuntimeAddressSpace *runtime_addresses,
    uint8_t **accepted_start, uint8_t **accepted_bytes, M68kFactsV2Profile *profile,
    uint8_t max_cpu, uint32_t *out_seed_count) {
  size_t range_index;
  uint32_t seed_count = 0U;
  if (out_seed_count != NULL) *out_seed_count = 0U;
  if (decode == NULL || facts == NULL || queue == NULL || runtime_addresses == NULL ||
      accepted_start == NULL || accepted_bytes == NULL || profile == NULL) {
    return -1;
  }
  for (range_index = 0U; range_index < runtime_addresses->count; ++range_index) {
    const M68kRuntimeAddressRange *range = &runtime_addresses->ranges[range_index];
    const M68kDecodeSectionIR *section;
    const M68kDecodeCandidate *candidate = NULL;
    M68kFactsV2TraceState trace_state;
    size_t source_section_index = range->section_index;
    uint32_t source_offset = range->source_offset;
    if (range->kind != M68K_FACT_RUNTIME_RANGE_KIND_DISCOVERED_COPY ||
        range->confidence < M68K_FACT_CONFIDENCE_TOOL_INFERRED ||
        range->section_index >= decode->section_count || (range->source_offset & 1U) != 0U) {
      continue;
    }
    section = &decode->sections[range->section_index];
    if (range->source_offset >= section->size ||
        accepted_start[range->section_index][range->source_offset] ||
        accepted_offset_is_interior(section, accepted_start[range->section_index],
          accepted_bytes[range->section_index], range->source_offset) ||
        !facts_runtime_ref_targets_range_start(decode, facts, range, &source_section_index, &source_offset)) {
      continue;
    }
    if (m68k_decode_ir_ensure_candidate_at(decode, range->section_index, range->source_offset, max_cpu,
        &candidate, m68k_diag_sink(NULL)) != 0) {
      return -1;
    }
    if (candidate == NULL) continue;
    trace_state_init_unknown(&trace_state);
    if (m68k_fact_ir_append_label_request(facts, range->section_index, range->source_offset,
        M68K_FACT_CONFIDENCE_TOOL_INFERRED) != 0) {
      return -1;
    }
    if (enqueue_code_start_runtime(facts, queue, profile, range->section_index, range->source_offset,
        M68K_FACT_CONFIDENCE_TOOL_INFERRED, M68K_FACT_CODE_START_REASON_RUNTIME_VIEW_ENTRY,
        source_section_index, source_offset, 1U, range->runtime_address, &trace_state) != 0) {
      return -1;
    }
    ++seed_count;
  }
  if (out_seed_count != NULL) *out_seed_count = seed_count;
  return 0;
}

static int enqueue_runtime_alias_absolute_control_target(M68kDecodeIR *decode, M68kFactIR *facts,
    M68kFactsV2WorkQueue *queue, uint8_t **accepted_start, uint8_t **accepted_bytes,
    M68kFactsV2Profile *profile, uint8_t max_cpu, size_t section_index,
    const M68kDecodeCandidate *candidate, const M68kRuntimeAddressSpace *runtime_addresses,
    const M68kFactsV2TraceState *trace_state) {
  const M68kDecodeSectionIR *section;
  uint32_t runtime_address = 0U;
  uint32_t source_offset = 0U;
  if (decode == NULL || section_index >= decode->section_count || runtime_addresses == NULL) return 0;
  section = &decode->sections[section_index];
  if (!candidate_absolute_control_address(candidate, &runtime_address)) return 0;
  if (runtime_unphased_absolute_control(runtime_addresses, section_index, trace_state)) return 0;
  if (!runtime_address_space_translate(runtime_addresses, section_index, runtime_address, section->size,
      &source_offset))
    return 0;
  (void)source_offset;
  return enqueue_same_section_control_target(decode, facts, queue, accepted_start, accepted_bytes,
    profile, max_cpu, section_index, candidate, runtime_address, M68K_FACT_CONFIDENCE_TOOL_INFERRED,
    runtime_addresses, M68K_CODE_ORIGIN_EVIDENCE_RUNTIME_CONTROL_TARGET, trace_state);
}

static int trace_value_as_control_target_address(const M68kFactsV2TraceValue *value,
    size_t section_index, uint32_t *out_address) {
  if (out_address != NULL) *out_address = 0U;
  if (value == NULL || out_address == NULL) return 0;
  if (value->kind == M68K_FACTS_V2_TRACE_SOURCE_OFFSET) {
    if (value->section_index != section_index) return 0;
    *out_address = value->value;
    return 1;
  }
  if (value->kind == M68K_FACTS_V2_TRACE_RUNTIME_ADDRESS ||
      value->kind == M68K_FACTS_V2_TRACE_CONSTANT) {
    *out_address = value->value;
    return 1;
  }
  return 0;
}

static int trace_state_control_target_operand_address(const M68kDecodeCandidate *candidate,
    size_t operand_index, size_t section_index, const M68kFactsV2TraceState *trace_state,
    uint32_t *out_address) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  const M68kAsmOperandValue *operand;
  M68kFactsV2TraceValue value;
  uint8_t reg = 0U;
  if (out_address != NULL) *out_address = 0U;
  if (candidate == NULL || trace_state == NULL || out_address == NULL ||
      operand_index >= candidate->operand_count ||
      m68k_decode_candidate_to_instruction(candidate, &instruction) != 0) {
    return 0;
  }
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (metadata == NULL || operand_index >= instruction.operand_count ||
      metadata->operand_access_kinds[operand_index] != M68K_SIM_ACCESS_BRANCH_TARGET ||
      metadata->operand_result_kinds[operand_index] != M68K_SIM_RESULT_CONTROL_TARGET) {
    return 0;
  }
  operand = &candidate->operands[operand_index];
  if (candidate->operand_kinds[operand_index] == M68K_ASM_OPERAND_EA && operand->ea_reg < 8U &&
      (operand->ea_mode == 2U || operand->ea_mode == 5U) &&
      trace_state_operand_runtime_address(trace_state, candidate, operand_index, out_address)) {
    return 1;
  }
  if (!operand_is_control_address_register_indirect(candidate->operand_kinds[operand_index], operand, &reg)) return 0;
  if (operand->kind == M68K_ASM_OPERAND_EA &&
      (metadata->operand_ea_uses_index[operand_index] || metadata->operand_ea_uses_displacement[operand_index])) {
    return 0;
  }
  value = trace_state->a[reg];
  return trace_value_as_control_target_address(&value, section_index, out_address);
}

static int indexed_control_operand_index_reg(const M68kDecodeCandidate *candidate, size_t operand_index,
    uint8_t want_address_index, uint8_t *out_reg) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  const M68kAsmOperandValue *operand;
  int decoded_index_form;
  if (out_reg != NULL) *out_reg = 0U;
  if (candidate == NULL || out_reg == NULL || operand_index >= candidate->operand_count ||
      m68k_decode_candidate_to_instruction(candidate, &instruction) != 0) {
    return 0;
  }
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (metadata == NULL || operand_index >= instruction.operand_count ||
      metadata->operand_access_kinds[operand_index] != M68K_SIM_ACCESS_BRANCH_TARGET ||
      metadata->operand_result_kinds[operand_index] != M68K_SIM_RESULT_CONTROL_TARGET) {
    return 0;
  }
  operand = &candidate->operands[operand_index];
  decoded_index_form = candidate->operand_kinds[operand_index] == M68K_ASM_OPERAND_EA &&
    facts_v2_instruction_operand_is_indexed_or_pc_indexed(&instruction, operand_index);
  if (!metadata->operand_ea_uses_index[operand_index] && !decoded_index_form) return 0;
  if (candidate->operand_kinds[operand_index] != M68K_ASM_OPERAND_EA ||
      operand->index_is_address != want_address_index || operand->index_reg >= 8U) {
    return 0;
  }
  *out_reg = operand->index_reg;
  return 1;
}

static int indexed_control_operand_data_index_reg(const M68kDecodeCandidate *candidate, size_t operand_index,
    uint8_t *out_reg) {
  return indexed_control_operand_index_reg(candidate, operand_index, 0U, out_reg);
}

static int indexed_control_operand_address_index_reg(const M68kDecodeCandidate *candidate, size_t operand_index,
    uint8_t *out_reg) {
  return indexed_control_operand_index_reg(candidate, operand_index, 1U, out_reg);
}

static int indexed_control_operand_base_ref(const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *candidate, size_t operand_index, const M68kRuntimeAddressSpace *runtime_addresses,
    const M68kFactsV2TraceState *trace_state, uint32_t *out_offset, uint32_t *out_address) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  const M68kAsmOperandValue *operand;
  uint32_t base_offset = 0U;
  uint32_t base_address = 0U;
  int32_t displacement = 0;
  int64_t target_address64;
  if (out_offset != NULL) *out_offset = 0U;
  if (out_address != NULL) *out_address = 0U;
  if (section == NULL || candidate == NULL || runtime_addresses == NULL || trace_state == NULL ||
      out_offset == NULL || out_address == NULL || operand_index >= candidate->operand_count ||
      m68k_decode_candidate_to_instruction(candidate, &instruction) != 0) {
    return 0;
  }
  if (candidate_operand_data_target_offset(candidate, operand_index, section->section_index, &base_offset)) {
    base_address = base_offset;
    (void)runtime_address_space_source_to_runtime_near(runtime_addresses, section->section_index,
      base_offset, 0U, 0U, &base_address);
    *out_offset = base_offset;
    *out_address = base_address;
    return 1;
  }
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (metadata == NULL || operand_index >= instruction.operand_count ||
      metadata->operand_access_kinds[operand_index] != M68K_SIM_ACCESS_BRANCH_TARGET ||
      metadata->operand_result_kinds[operand_index] != M68K_SIM_RESULT_CONTROL_TARGET ||
      !facts_v2_instruction_operand_is_indexed_or_pc_indexed(&instruction, operand_index)) {
    return 0;
  }
  operand = &candidate->operands[operand_index];
  if (candidate->operand_kinds[operand_index] != M68K_ASM_OPERAND_EA || operand->ea_reg >= 8U)
    return 0;
  if (!trace_value_to_table_storage_offset(&trace_state->a[operand->ea_reg], runtime_addresses,
      section->section_index, section->size, &base_offset) ||
      !trace_value_to_table_base_address(&trace_state->a[operand->ea_reg], section->section_index,
        section->size, &base_address)) {
    return 0;
  }
  displacement = (int32_t)operand->value;
  target_address64 = (int64_t)(uint64_t)base_address + (int64_t)displacement;
  if (target_address64 < 0 || target_address64 > (int64_t)(uint64_t)UINT32_MAX) return 0;
  if (displacement < 0 && (uint32_t)(-displacement) > base_offset) return 0;
  if (displacement > 0 && base_offset > UINT32_MAX - (uint32_t)displacement) return 0;
  base_offset = (uint32_t)((int64_t)(uint64_t)base_offset + (int64_t)displacement);
  if (base_offset >= section->size) return 0;
  *out_offset = base_offset;
  *out_address = (uint32_t)target_address64;
  return 1;
}

static int enqueue_word_relative_table_targets_for_indirect_site(M68kDecodeIR *decode, M68kFactIR *facts,
    M68kFactsV2WorkQueue *queue, uint8_t **accepted_start, uint8_t **accepted_bytes,
    M68kFactsV2Profile *profile, uint8_t max_cpu, size_t section_index,
    const M68kDecodeCandidate *site_candidate, const M68kRuntimeAddressSpace *runtime_addresses,
    const M68kDecodeSectionIR *section, uint32_t table_offset, uint32_t base_address,
    uint8_t skip_zero_displacement, const M68kFactsV2TraceState *trace_state,
    const M68kFactsV2TraceValue *table_origin, int *out_enqueued) {
  M68kFactsV2TraceState unknown_state;
  uint32_t target_count;
  uint32_t emitted_target_count = 0U;
  uint32_t first_forward_target = UINT32_MAX;
  uint32_t cursor;
  uint32_t validated_end = table_offset;
  uint8_t saw_far_displacement = 0U, skipped_zero_entry = 0U;
  if (out_enqueued != NULL) *out_enqueued = 0;
  if (decode == NULL || facts == NULL || queue == NULL || accepted_start == NULL || accepted_bytes == NULL ||
      profile == NULL || site_candidate == NULL || runtime_addresses == NULL || section == NULL ||
      out_enqueued == NULL || section_index >= decode->section_count || section->data == NULL ||
      table_offset >= section->size) {
    return 0;
  }
  target_count = scan_word_relative_control_target_table(section, runtime_addresses, accepted_start[section_index],
    accepted_bytes[section_index], table_offset, base_address, NULL, 0U, skip_zero_displacement, NULL);
  if (target_count == 0U) return 0;
  trace_state_init_unknown(&unknown_state);
  /* Never let the enqueue replay continue past the validated scan count. */
  for (cursor = table_offset; cursor + 2U <= section->size && emitted_target_count < target_count;
      cursor += 2U) {
    int32_t displacement = (int32_t)(int16_t)m68k_read_u16be(section->data + cursor);
    int64_t target64 = (int64_t)(uint64_t)base_address + (int64_t)displacement;
    uint32_t target_address;
    uint32_t target_offset = 0U;
    if (accepted_range_has_code_byte_local(accepted_bytes[section_index], section->size, cursor, 2U)) break;
    if (skip_zero_displacement && displacement == 0) { skipped_zero_entry = 1U; continue; }
    {
      uint32_t base_source_offset = 0U;
      if (control_address_to_section_offset(runtime_addresses, section->section_index, section->size,
          base_address, &base_source_offset) &&
          emitted_target_count >= 2U && cursor == base_source_offset && displacement == 0) {
        break;
      }
    }
    if (saw_far_displacement && emitted_target_count >= 2U && cursor != table_offset && displacement == 0 &&
        cursor + 4U <= section->size && m68k_read_u16be(section->data + cursor + 2U) == 0U) {
      break;
    }

    if (displacement < -M68K_FACTS_V2_WORD_DISPATCH_FAR_BOUNDARY_MIN ||
        displacement > M68K_FACTS_V2_WORD_DISPATCH_FAR_BOUNDARY_MIN) {
      saw_far_displacement = 1U;
    }
    if (target64 < 0 || target64 > (int64_t)(uint64_t)UINT32_MAX) break;
    target_address = (uint32_t)target64;
    if ((target_address & 1U) != 0U || !control_address_to_section_offset(runtime_addresses,
        section->section_index, section->size, target_address, &target_offset)) {
      break;
    }
    /* Keep scan and enqueue admission identical: far WORD displacements
     * require independent accepted-entry evidence, never an opcode guess. */
    if ((displacement < -M68K_FACTS_V2_WORD_DISPATCH_LOCAL_LIMIT ||
         displacement > M68K_FACTS_V2_WORD_DISPATCH_LOCAL_LIMIT) &&
        (accepted_start[section_index] == NULL || accepted_start[section_index][target_offset] == 0U)) break;
    if (control_target_starts_in_zero_padding(section, target_offset)) break;
    if (accepted_offset_is_interior(section, accepted_start[section_index], accepted_bytes[section_index],
        target_offset))
      break;
    if (enqueue_same_section_control_target_from_offset(decode, facts, queue, accepted_start, accepted_bytes,
        profile, max_cpu, section_index, site_candidate->offset, target_address, M68K_FACT_CONFIDENCE_TOOL_INFERRED,
        runtime_addresses, M68K_CODE_ORIGIN_EVIDENCE_DISPATCH_TABLE_CONTROL_TARGET,
        trace_state != NULL ? trace_state : &unknown_state) != 0) {
      return -1;
    }
    ++emitted_target_count;
    validated_end = cursor + 2U;
    if (target_offset > table_offset && target_offset < first_forward_target)
      first_forward_target = target_offset;
    if (emitted_target_count >= 2U && first_forward_target != UINT32_MAX &&
        cursor + 2U >= first_forward_target) {
      break;
    }
    *out_enqueued = 1;
  }
  if (emitted_target_count >= 2U && !skipped_zero_entry && table_origin != NULL) {
    M68kRelativeDispatchFact fact;
    uint32_t base_offset = 0U;
    if (control_address_to_section_offset(runtime_addresses, section->section_index, section->size,
        base_address, &base_offset)) {
      memset(&fact, 0, sizeof(fact));
      fact.table_section_index = section->section_index;
      fact.table_offset = table_offset; fact.table_size = validated_end - table_offset;
      fact.base_section_index = section->section_index; fact.base_offset = base_offset;
      fact.consumer_section_index = section_index; fact.consumer_offset = site_candidate->offset;
      fact.has_producer = table_origin->has_origin;
      fact.producer_section_index = table_origin->origin_section_index;
      fact.producer_offset = table_origin->origin_offset;
      fact.producer_operand_index = table_origin->origin_operand_index;
      fact.entry_size = 2U;
      if (m68k_fact_ir_append_relative_dispatch(facts, &fact) != 0) return -1;
    }
  }
  return 0;
}

static uint8_t candidate_beq_branches_past_offset(const M68kDecodeCandidate *candidate, size_t section_index,
    uint32_t offset) {
  size_t target_index;
  if (candidate == NULL || candidate->mnemonic_id != M68K_ASM_MNEMONIC_BEQ) return 0U;
  for (target_index = 0U; target_index < candidate->target_count; ++target_index) {
    const M68kDecodeTarget *target = &candidate->targets[target_index];
    if (target->kind == M68K_DECODE_TARGET_BRANCH && target->has_section &&
        target->section_index == section_index && target->offset > offset) {
      return 1U;
    }
  }
  return 0U;
}

static uint8_t word_relative_table_zero_entries_excluded_by_beq_guard(M68kDecodeIR *decode,
    const M68kDecodeSectionIR *section, const M68kDecodeCandidate *site_candidate,
    const M68kFactsV2TraceValue *table_value, uint8_t max_cpu) {
  const M68kDecodeCandidate *origin_candidate;
  const M68kDecodeCandidate *next_candidate = NULL;
  uint32_t next_offset;
  size_t candidate_index;
  if (decode == NULL || section == NULL || site_candidate == NULL || table_value == NULL) {
    return 0U;
  }
  if (table_value->has_origin && table_value->origin_section_index == section->section_index) {
    origin_candidate = ensure_candidate_at_offset(decode, section, table_value->origin_offset, max_cpu);
    if (origin_candidate != NULL && origin_candidate->byte_count != 0U &&
        origin_candidate->offset <= UINT32_MAX - origin_candidate->byte_count) {
      next_offset = origin_candidate->offset + origin_candidate->byte_count;
      if (next_offset < section->size &&
          m68k_decode_ir_ensure_candidate_at(decode, section->section_index, next_offset, max_cpu, &next_candidate,
            m68k_diag_sink(NULL)) == 0 &&
          candidate_beq_branches_past_offset(next_candidate, section->section_index, site_candidate->offset)) {
        return 1U;
      }
    }
  }
  for (candidate_index = 0U; candidate_index < section->candidate_count; ++candidate_index) {
    const M68kDecodeCandidate *candidate = &section->candidates[candidate_index];
    if (candidate->offset >= site_candidate->offset || site_candidate->offset - candidate->offset > 16U) continue;
    if (candidate_beq_branches_past_offset(candidate, section->section_index, site_candidate->offset)) return 1U;
  }
  return 0U;
}

static int enqueue_biased_word_relative_targets_for_indexed_operand(M68kDecodeIR *decode, M68kFactIR *facts,
    M68kFactsV2WorkQueue *queue, uint8_t **accepted_start, uint8_t **accepted_bytes,
    M68kFactsV2Profile *profile, uint8_t max_cpu, size_t section_index,
    const M68kDecodeCandidate *candidate, size_t operand_index,
    const M68kRuntimeAddressSpace *runtime_addresses, const M68kFactsV2TraceValue *table_value,
    const M68kFactsV2TraceState *trace_state, int *out_enqueued) {
  const M68kDecodeSectionIR *section;
  uint32_t target_base_offset = 0U;
  uint32_t target_base_address = 0U;
  uint32_t table_offset;
  uint8_t skip_zero_displacement;
  int enqueued = 0;
  if (out_enqueued != NULL) *out_enqueued = 0;
  if (decode == NULL || table_value == NULL || trace_state == NULL || out_enqueued == NULL ||
      section_index >= decode->section_count || table_value->kind != M68K_FACTS_V2_TRACE_WORD_RELATIVE_TABLE ||
      table_value->section_index != section_index) {
    return 0;
  }
  section = &decode->sections[section_index];
  if (operand_index >= candidate->operand_count || table_value->has_table_base_address ||
      (candidate->operands[operand_index].index_long && !table_value->word_sign_extended) ||
      (candidate->operands[operand_index].scale != 0U && candidate->operands[operand_index].scale != 1U)) return 0;
  if (!indexed_control_operand_base_ref(section, candidate, operand_index, runtime_addresses, trace_state,
      &target_base_offset, &target_base_address) ||
      target_base_offset < table_value->value || ((target_base_offset - table_value->value) & 1U) != 0U) {
    return 0;
  }
  table_offset = table_value->value;
  skip_zero_displacement = word_relative_table_zero_entries_excluded_by_beq_guard(decode, section, candidate,
    table_value, max_cpu);
  while (table_offset < target_base_offset && table_offset + 2U <= section->size &&
      m68k_read_u16be(section->data + table_offset) == 0U) {
    table_offset += 2U;
  }
  if (enqueue_word_relative_table_targets_for_indirect_site(decode, facts, queue, accepted_start, accepted_bytes,
      profile, max_cpu, section_index, candidate, runtime_addresses, section, table_offset, target_base_address,
      skip_zero_displacement, trace_state, table_value, &enqueued) != 0)
    return -1;
  if (!enqueued && table_offset < target_base_offset) {
    if (enqueue_word_relative_table_targets_for_indirect_site(decode, facts, queue, accepted_start, accepted_bytes,
        profile, max_cpu, section_index, candidate, runtime_addresses, section, target_base_offset,
        target_base_address, skip_zero_displacement, trace_state, table_value, &enqueued) != 0)
      return -1;
  }
  if (enqueued) *out_enqueued = 1;
  return 0;
}

static int enqueue_trace_target_set_control_targets(M68kDecodeIR *decode, M68kFactIR *facts,
    M68kFactsV2WorkQueue *queue, uint8_t **accepted_start, uint8_t **accepted_bytes,
    M68kFactsV2Profile *profile, uint8_t max_cpu, size_t section_index,
    const M68kDecodeCandidate *candidate, const M68kRuntimeAddressSpace *runtime_addresses,
    const M68kFactsV2TraceState *trace_state, const M68kFactsV2TraceValue *value, int *out_enqueued) {
  uint32_t target_index;
  if (out_enqueued != NULL) *out_enqueued = 0;
  if (decode == NULL || facts == NULL || queue == NULL || accepted_start == NULL || accepted_bytes == NULL ||
      profile == NULL || candidate == NULL || value == NULL ||
      value->kind != M68K_FACTS_V2_TRACE_TARGET_SET || value->section_index != section_index) {
    return 0;
  }
  for (target_index = 0U; target_index < value->target_count; ++target_index) {
    if (control_target_address_starts_in_zero_padding(&decode->sections[section_index], runtime_addresses,
        section_index, value->targets[target_index])) {
      continue;
    }
    if (enqueue_same_section_control_target(decode, facts, queue, accepted_start, accepted_bytes,
        profile, max_cpu, section_index, candidate, value->targets[target_index],
        M68K_FACT_CONFIDENCE_TOOL_INFERRED, runtime_addresses,
        M68K_CODE_ORIGIN_EVIDENCE_TRACED_INDIRECT_CONTROL_TARGET, trace_state) != 0) {
      return -1;
    }
    if (out_enqueued != NULL) *out_enqueued = 1;
  }
  return 0;
}

static int candidate_has_decoded_direct_control_target(const M68kDecodeCandidate *candidate) {
  size_t target_index;
  if (candidate == NULL) return 0;
  for (target_index = 0U; target_index < candidate->target_count; ++target_index) {
    const M68kDecodeTarget *target = &candidate->targets[target_index];
    if (target->kind == M68K_DECODE_TARGET_BRANCH || target->kind == M68K_DECODE_TARGET_CALL ||
        target->kind == M68K_DECODE_TARGET_JUMP) {
      return 1;
    }
  }
  return 0;
}

static int trace_value_origin_is_direct_stack_address_push(M68kDecodeIR *decode,
    const M68kFactsV2TraceValue *value, uint8_t max_cpu) {
  const M68kDecodeSectionIR *origin_section;
  const M68kDecodeCandidate *origin_candidate;
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  if (decode == NULL || value == NULL || !value->has_origin ||
      value->origin_section_index >= decode->section_count) {
    return 0;
  }
  origin_section = &decode->sections[value->origin_section_index];
  origin_candidate = ensure_candidate_at_offset(decode, origin_section, value->origin_offset, max_cpu);
  if (origin_candidate == NULL || value->origin_operand_index >= origin_candidate->operand_count) return 0;
  if (m68k_decode_candidate_to_instruction(origin_candidate, &instruction) != 0) return 0;
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (metadata != NULL && metadata->operation_type == M68K_SIM_OP_PUSH_EA &&
      metadata->source_operand_index == value->origin_operand_index) {
    return 1;
  }
  return origin_candidate->mnemonic_id == M68K_ASM_MNEMONIC_MOVE && origin_candidate->size_suffix == 'l' &&
    origin_candidate->operand_count == 2U && value->origin_operand_index == 0U &&
    operand_is_stack_predecrement(&origin_candidate->operands[1]);
}

static int enqueue_stack_continuation_for_terminal_indirect_jump(M68kDecodeIR *decode, M68kFactIR *facts,
    M68kFactsV2WorkQueue *queue, uint8_t **accepted_start, uint8_t **accepted_bytes,
    M68kFactsV2Profile *profile, uint8_t max_cpu, size_t section_index,
    const M68kDecodeCandidate *candidate, const M68kSimFormMetadata *metadata,
    const M68kRuntimeAddressSpace *runtime_addresses, const M68kFactsV2TraceState *trace_state,
    int resolved_indirect_target) {
  const M68kDecodeSectionIR *section;
  const M68kFactsV2StackSlot *slot;
  const M68kFactsV2TraceValue *value;
  uint32_t target_offset = 0U;
  uint32_t runtime_address = 0U;
  uint8_t has_runtime_address = 0U;
  if (decode == NULL || facts == NULL || queue == NULL || accepted_start == NULL || accepted_bytes == NULL ||
      profile == NULL || candidate == NULL || metadata == NULL || trace_state == NULL ||
      section_index >= decode->section_count || !resolved_indirect_target ||
      metadata->flow_kind != M68K_SIM_FLOW_JUMP ||
      candidate_has_normal_fallthrough(candidate) || candidate_has_decoded_direct_control_target(candidate)) {
    return 0;
  }
  section = &decode->sections[section_index];
  slot = trace_state_find_stack_slot_const(trace_state, 0U);
  if (slot == NULL) return 0;
  value = &slot->value;
  if (!trace_value_origin_is_direct_stack_address_push(decode, value, max_cpu)) return 0;
  if (value->kind == M68K_FACTS_V2_TRACE_SOURCE_OFFSET) {
    if (value->section_index != section_index) return 0;
    target_offset = value->value;
  } else if (value->kind == M68K_FACTS_V2_TRACE_RUNTIME_ADDRESS ||
      value->kind == M68K_FACTS_V2_TRACE_CONSTANT) {
    runtime_address = value->value;
    if (runtime_address_space_translate(runtime_addresses, section_index, runtime_address, section->size,
        &target_offset)) {
      has_runtime_address = 1U;
    } else if (runtime_address < section->size) {
      target_offset = runtime_address;
    } else {
      return 0;
    }
  } else {
    return 0;
  }
  if (target_offset <= candidate->offset) return 0;
  return enqueue_same_section_control_resolved_target_from_offset(decode, facts, queue, accepted_start,
    accepted_bytes, profile, max_cpu, section_index, candidate->offset, target_offset, has_runtime_address,
    runtime_address, M68K_FACT_CONFIDENCE_TOOL_INFERRED, M68K_FACT_CODE_START_REASON_STACK_CONTINUATION,
    M68K_CODE_ORIGIN_EVIDENCE_UNKNOWN, trace_state);
}

static int enqueue_traced_indirect_control_target(M68kDecodeIR *decode, M68kFactIR *facts,
    M68kFactsV2WorkQueue *queue, uint8_t **accepted_start, uint8_t **accepted_bytes,
    M68kFactsV2Profile *profile, uint8_t max_cpu, size_t section_index,
    const M68kDecodeCandidate *candidate, const M68kRuntimeAddressSpace *runtime_addresses,
    const M68kFactsV2TraceState *trace_state) {
  M68kDecodeCandidate candidate_copy;
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  uint32_t target_address = 0U;
  size_t operand_index;
  int enqueued = 0;
  if (decode == NULL || facts == NULL || queue == NULL || accepted_start == NULL || accepted_bytes == NULL ||
      profile == NULL || candidate == NULL || trace_state == NULL ||
      m68k_decode_candidate_to_instruction(candidate, &instruction) != 0) {
    return 0;
  }
  candidate_copy = *candidate;
  candidate = &candidate_copy;
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (metadata == NULL ||
      (metadata->flow_kind != M68K_SIM_FLOW_CALL && metadata->flow_kind != M68K_SIM_FLOW_JUMP)) {
    return 0;
  }
  for (operand_index = 0U; operand_index < candidate->operand_count && operand_index < 4U; ++operand_index) {
    uint8_t reg = 0U;
    if (operand_index >= instruction.operand_count ||
        metadata->operand_access_kinds[operand_index] != M68K_SIM_ACCESS_BRANCH_TARGET ||
        metadata->operand_result_kinds[operand_index] != M68K_SIM_RESULT_CONTROL_TARGET) {
      continue;
    }
    if (!trace_state_control_target_operand_address(candidate, operand_index, section_index, trace_state,
        &target_address)) {
      const M68kAsmOperandValue *operand = &candidate->operands[operand_index];
      const M68kFactsV2TraceValue *value = NULL;
      if (indexed_control_operand_data_index_reg(candidate, operand_index, &reg)) {
        value = &trace_state->d[reg];
        if (value->kind == M68K_FACTS_V2_TRACE_WORD_RELATIVE_TABLE) {
          int target_set_enqueued = 0;
          if (enqueue_biased_word_relative_targets_for_indexed_operand(decode, facts, queue, accepted_start,
              accepted_bytes, profile, max_cpu, section_index, candidate, operand_index, runtime_addresses,
              value, trace_state, &target_set_enqueued) != 0)
            return -1;
          if (target_set_enqueued) enqueued = 1;
          continue;
        }
      } else if (indexed_control_operand_address_index_reg(candidate, operand_index, &reg)) {
        value = &trace_state->a[reg];
        if (value->kind == M68K_FACTS_V2_TRACE_WORD_RELATIVE_TABLE) {
          int target_set_enqueued = 0;
          if (enqueue_biased_word_relative_targets_for_indexed_operand(decode, facts, queue, accepted_start,
              accepted_bytes, profile, max_cpu, section_index, candidate, operand_index, runtime_addresses,
              value, trace_state, &target_set_enqueued) != 0)
            return -1;
          if (target_set_enqueued) enqueued = 1;
          continue;
        }
      } else {
        if (!operand_is_control_address_register_indirect(candidate->operand_kinds[operand_index], operand, &reg))
          continue;
        value = &trace_state->a[reg];
      }
      if (value != NULL && value->kind == M68K_FACTS_V2_TRACE_SOURCE_OFFSET) {
        if (enqueue_same_section_control_trace_target(decode, facts, queue, accepted_start, accepted_bytes,
            profile, max_cpu, section_index, candidate, value, M68K_FACT_CONFIDENCE_TOOL_INFERRED,
            runtime_addresses, M68K_CODE_ORIGIN_EVIDENCE_TRACED_INDIRECT_CONTROL_TARGET, trace_state) != 0) {
          return -1;
        }
        enqueued = 1;
        continue;
      }
      if (value != NULL && value->kind == M68K_FACTS_V2_TRACE_LONG_TARGET_TABLE &&
          value->section_index == section_index) {
        if (enqueue_long_target_table_for_indirect_site(decode, facts, queue, accepted_start, accepted_bytes,
            profile, max_cpu, section_index, candidate, value, runtime_addresses, &decode->sections[section_index],
            trace_state) != 0) {
          return -1;
        }
        enqueued = 1;
        continue;
      }
      if (value != NULL && value->kind == M68K_FACTS_V2_TRACE_WORD_RELATIVE_TABLE &&
          value->section_index == section_index && value->has_table_base_address) {
        int word_table_enqueued = 0;
        if (enqueue_word_relative_table_targets_for_indirect_site(decode, facts, queue, accepted_start,
            accepted_bytes, profile, max_cpu, section_index, candidate, runtime_addresses,
            &decode->sections[section_index], value->value, value->table_base_address, 0U, trace_state, value,
            &word_table_enqueued) != 0) {
          return -1;
        }
        if (word_table_enqueued) enqueued = 1;
        continue;
      }
      {
        int target_set_enqueued = 0;
        if (enqueue_trace_target_set_control_targets(decode, facts, queue, accepted_start, accepted_bytes,
            profile, max_cpu, section_index, candidate, runtime_addresses, trace_state, value,
            &target_set_enqueued) != 0)
          return -1;
        if (target_set_enqueued) enqueued = 1;
      }
      continue;
    }
    if (operand_is_control_address_register_indirect(candidate->operand_kinds[operand_index],
        &candidate->operands[operand_index], &reg) &&
        trace_state->a[reg].kind == M68K_FACTS_V2_TRACE_SOURCE_OFFSET) {
      if (enqueue_same_section_control_trace_target(decode, facts, queue, accepted_start, accepted_bytes,
          profile, max_cpu, section_index, candidate, &trace_state->a[reg],
          M68K_FACT_CONFIDENCE_TOOL_INFERRED, runtime_addresses,
          M68K_CODE_ORIGIN_EVIDENCE_TRACED_INDIRECT_CONTROL_TARGET, trace_state) != 0) return -1;
      enqueued = 1;
      continue;
    }
    if (runtime_unphased_absolute_control(runtime_addresses, section_index, trace_state)) continue;
    if (control_target_address_starts_in_zero_padding(&decode->sections[section_index], runtime_addresses,
        section_index, target_address)) {
      continue;
    }
    if (enqueue_same_section_control_target(decode, facts, queue, accepted_start, accepted_bytes,
        profile, max_cpu, section_index, candidate, target_address, M68K_FACT_CONFIDENCE_TOOL_INFERRED,
        runtime_addresses, M68K_CODE_ORIGIN_EVIDENCE_TRACED_INDIRECT_CONTROL_TARGET, trace_state) != 0) {
      return -1;
    }
    enqueued = 1;
  }
  (void)enqueued;
  if (enqueue_stack_continuation_for_terminal_indirect_jump(decode, facts, queue, accepted_start, accepted_bytes,
      profile, max_cpu, section_index, candidate, metadata, runtime_addresses, trace_state, enqueued) != 0) {
    return -1;
  }
  return 0;
}

static int enqueue_traced_copied_entry_control_target(M68kDecodeIR *decode, M68kFactIR *facts,
    M68kFactsV2WorkQueue *queue, uint8_t **accepted_start, uint8_t **accepted_bytes,
    M68kFactsV2Profile *profile, uint8_t max_cpu, size_t section_index,
    const M68kDecodeCandidate *candidate, const M68kFactsV2TraceState *trace_state) {
  M68kDecodeCandidate candidate_copy;
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  size_t operand_index;
  if (decode == NULL || facts == NULL || queue == NULL || accepted_start == NULL || accepted_bytes == NULL ||
      profile == NULL || candidate == NULL || trace_state == NULL || !trace_state->copied_entry_valid ||
      trace_state->copied_entry_section_index != section_index ||
      m68k_decode_candidate_to_instruction(candidate, &instruction) != 0) {
    return 0;
  }
  candidate_copy = *candidate;
  candidate = &candidate_copy;
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (metadata == NULL ||
      (metadata->flow_kind != M68K_SIM_FLOW_CALL && metadata->flow_kind != M68K_SIM_FLOW_JUMP)) {
    return 0;
  }
  for (operand_index = 0U; operand_index < candidate->operand_count && operand_index < 4U; ++operand_index) {
    const M68kAsmOperandValue *operand;
    uint8_t reg = 0U;
    if (operand_index >= instruction.operand_count ||
        metadata->operand_access_kinds[operand_index] != M68K_SIM_ACCESS_BRANCH_TARGET ||
        metadata->operand_result_kinds[operand_index] != M68K_SIM_RESULT_CONTROL_TARGET) {
      continue;
    }
    operand = &candidate->operands[operand_index];
    if (!operand_is_control_address_register_indirect(candidate->operand_kinds[operand_index], operand, &reg)) continue;
    if (reg != trace_state->copied_entry_dest_reg) continue;
    return enqueue_same_section_control_resolved_target(decode, facts, queue, accepted_start, accepted_bytes,
      profile, max_cpu, section_index, candidate, trace_state->copied_entry_source_offset, 0U, 0U,
      M68K_FACT_CONFIDENCE_TOOL_INFERRED, M68K_CODE_ORIGIN_EVIDENCE_RUNTIME_COPY_CONTROL_TARGET, trace_state);
  }
  return 0;
}

static uint8_t recovered_indirect_flow_kind_from_metadata(const M68kSimFormMetadata *metadata) {
  if (metadata == NULL) return 0U;
  if (metadata->flow_kind == M68K_SIM_FLOW_CALL) return M68K_RECOVERED_INDIRECT_FLOW_CALL;
  if (metadata->flow_kind == M68K_SIM_FLOW_JUMP) return M68K_RECOVERED_INDIRECT_FLOW_JUMP;
  return 0U;
}

static int decode_target_is_indexed_control_operand_base(const M68kDecodeCandidate *candidate,
    const M68kDecodeTarget *target) {
  size_t operand_index;
  if (candidate == NULL || target == NULL ||
      (target->kind != M68K_DECODE_TARGET_BRANCH && target->kind != M68K_DECODE_TARGET_CALL &&
       target->kind != M68K_DECODE_TARGET_JUMP)) {
    return 0;
  }
  if (target->has_operand && target->operand_index < candidate->operand_count &&
      facts_v2_asm_operand_is_indexed_or_pc_indexed(&candidate->operands[target->operand_index])) {
    return 1;
  }
  if (!target->has_section) return 0;
  for (operand_index = 0U; operand_index < candidate->operand_count; ++operand_index) {
    uint32_t base_offset = 0U;
    if (facts_v2_asm_operand_is_indexed_or_pc_indexed(&candidate->operands[operand_index]) &&
        candidate_operand_data_target_offset(candidate, operand_index, target->section_index, &base_offset) &&
        base_offset == target->offset) {
      return 1;
    }
  }
  return 0;
}

static uint8_t recovered_indirect_shape_for_operand(const M68kDecodeCandidate *candidate,
    const M68kSimFormMetadata *metadata, size_t operand_index) {
  const M68kAsmOperandValue *operand;
  int uses_index;
  int uses_displacement;
  int decoded_index_form;
  if (candidate == NULL || metadata == NULL || operand_index >= candidate->operand_count ||
      operand_index >= 4U) {
    return 0U;
  }
  operand = &candidate->operands[operand_index];
  if (candidate->operand_kinds[operand_index] == M68K_ASM_OPERAND_IND ||
      candidate->operand_kinds[operand_index] == M68K_ASM_OPERAND_POSTINC ||
      candidate->operand_kinds[operand_index] == M68K_ASM_OPERAND_PREDEC) {
    return M68K_RECOVERED_INDIRECT_SHAPE_IND;
  }
  if (operand->kind != M68K_ASM_OPERAND_EA || operand->ea_reg >= 8U) return 0U;
  if (operand->ea_mode == 7U && (operand->ea_reg == 0U || operand->ea_reg == 1U)) return 0U;
  decoded_index_form = facts_v2_asm_operand_is_indexed_or_pc_indexed(operand);
  uses_index = metadata->operand_ea_uses_index[operand_index] != 0U || decoded_index_form;
  uses_displacement = metadata->operand_ea_uses_displacement[operand_index] != 0U || decoded_index_form;
  if (!uses_index && !uses_displacement) return M68K_RECOVERED_INDIRECT_SHAPE_IND;
  if (!uses_index && uses_displacement) return M68K_RECOVERED_INDIRECT_SHAPE_DISP;
  if (operand->full_ext_iis != 0U) return M68K_RECOVERED_INDIRECT_SHAPE_INDEX_MEMIND;
  if (operand->full_ext_base_disp_size != M68K_ASM_FULL_EXT_BD_RESERVED ||
      operand->full_ext_outer_disp_size != 0U || operand->full_ext_base_suppress != 0U ||
      operand->full_ext_index_suppress != 0U) {
    return M68K_RECOVERED_INDIRECT_SHAPE_INDEX_FULL;
  }
  return M68K_RECOVERED_INDIRECT_SHAPE_INDEX_BRIEF;
}

static int candidate_single_direct_nonfallthrough_control_target(const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *candidate, uint8_t *out_target_kind, uint32_t *out_target_offset);

static int candidate_is_nonfallthrough_stub_entry(const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *candidate, uint8_t *out_target_kind, uint32_t *out_target_offset) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  uint8_t target_kind = 0U;
  uint32_t target_offset = 0U;
  if (out_target_kind != NULL) *out_target_kind = 0U;
  if (out_target_offset != NULL) *out_target_offset = 0U;
  if (candidate == NULL) return 0;
  if (candidate_single_direct_nonfallthrough_control_target(section, candidate, &target_kind, &target_offset) &&
      (target_kind == M68K_DECODE_TARGET_BRANCH || target_kind == M68K_DECODE_TARGET_JUMP)) {
    if (out_target_kind != NULL) *out_target_kind = target_kind;
    if (out_target_offset != NULL) *out_target_offset = target_offset;
    return 1;
  }
  if (m68k_decode_candidate_to_instruction(candidate, &instruction) != 0) return 0;
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (metadata == NULL || candidate_has_normal_fallthrough(candidate)) return 0;
  return metadata->flow_kind == M68K_SIM_FLOW_RETURN || metadata->flow_kind == M68K_SIM_FLOW_TRAP;
}

static void recovered_indirect_site_set_table_base_status(M68kRecoveredIndirectSiteIR *site,
    uint32_t table_offset, uint8_t status) {
  if (site == NULL) return;
  site->has_table_base = 1U;
  site->table_offset = table_offset;
  site->table_bounds_status = status;
}

static void recovered_indirect_site_apply_expression_base(const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *candidate, M68kRecoveredIndirectSiteIR *site) {
  uint32_t expression_base_offset = 0U;
  if (section == NULL || candidate == NULL || site == NULL ||
      site->operand_index >= candidate->operand_count ||
      !candidate_operand_data_target_offset(candidate, site->operand_index, section->section_index,
        &expression_base_offset)) {
    return;
  }
  site->has_expression_base = 1U;
  site->expression_base_offset = expression_base_offset;
}

static void recovered_indirect_site_apply_direct_stub_table_bounds(M68kDecodeIR *decode,
    size_t section_index, const M68kDecodeSectionIR *section, const M68kDecodeCandidate *site_candidate,
    uint8_t max_cpu, uint8_t **accepted_start, uint8_t **accepted_bytes,
    M68kRecoveredIndirectSiteIR *site) {
  const uint32_t scan_limit = 64U;
  uint32_t table_offset = 0U;
  uint32_t cursor;
  uint32_t stride = 0U;
  uint32_t entry_count = 0U;
  uint32_t first_forward_target = UINT32_MAX;
  if (decode == NULL || section == NULL || site_candidate == NULL || accepted_start == NULL ||
      accepted_bytes == NULL || site == NULL || section_index >= decode->section_count ||
      site->operand_index >= site_candidate->operand_count ||
      !candidate_operand_data_target_offset(site_candidate, site->operand_index, section->section_index,
        &table_offset)) {
    return;
  }
  if (table_offset < site_candidate->offset ||
      table_offset - site_candidate->offset < site_candidate->byte_count) {
    return;
  }
  recovered_indirect_site_set_table_base_status(site, table_offset,
    M68K_RECOVERED_INDIRECT_TABLE_BOUNDS_NONE);
  cursor = table_offset;
  while (cursor < section->size && entry_count < scan_limit) {
    const M68kDecodeCandidate *candidate = NULL;
    uint8_t target_kind = 0U;
    uint32_t target_offset = 0U;
    if (accepted_offset_is_interior(section, accepted_start[section_index], accepted_bytes[section_index], cursor))
      break;
    if (m68k_decode_ir_ensure_candidate_at(decode, section_index, cursor, max_cpu, &candidate,
        m68k_diag_sink(NULL)) != 0) {
      break;
    }
    if (candidate == NULL) {
      if (entry_count == 0U) {
        site->has_table_bounds = 1U;
        site->table_bounds_status = M68K_RECOVERED_INDIRECT_TABLE_BOUNDS_REJECTED_UNDECODED_ENTRY;
        site->table_entry_size = 0U;
        site->table_entry_count = 0U;
        site->table_size = 0U;
      }
      break;
    }
    if (!candidate_is_nonfallthrough_stub_entry(section, candidate, &target_kind, &target_offset)) {
      if (entry_count == 0U) {
        site->has_table_bounds = 1U;
        site->table_bounds_status = M68K_RECOVERED_INDIRECT_TABLE_BOUNDS_REJECTED_UNSUPPORTED_ENTRY_SHAPE;
        site->table_entry_size = candidate->byte_count;
        site->table_entry_count = 1U;
        site->table_size = candidate->byte_count;
      }
      break;
    }
    if (accepted_range_has_code_byte_local(accepted_bytes[section_index], section->size, cursor,
        candidate->byte_count)) {
      site->has_table_base = 1U;
      site->has_table_bounds = 1U;
      site->table_bounds_status = M68K_RECOVERED_INDIRECT_TABLE_BOUNDS_REJECTED_CODE_OVERLAP;
      site->table_offset = table_offset;
      site->table_entry_size = candidate->byte_count;
      site->table_entry_count = 1U;
      site->table_size = candidate->byte_count;
      return;
    }
    if (stride == 0U) {
      stride = candidate->byte_count;
      if (stride == 0U) break;
    } else if (candidate->byte_count != stride) {
      break;
    }
    if (target_offset > table_offset && target_offset < first_forward_target)
      first_forward_target = target_offset;
    ++entry_count;
    if (cursor > UINT32_MAX - stride) break;
    cursor += stride;
    if (entry_count >= 2U && first_forward_target != UINT32_MAX && cursor >= first_forward_target)
      break;
  }
  if (entry_count == 0U || entry_count >= 2U || stride == 0U) return;
  {
    uint32_t entries[64];
    uint32_t interleaved_count = 0U;
    uint32_t interleaved_table = 0U;
    uint32_t interleaved_stride = 0U;
    if (scan_interleaved_indexed_key_stub_table(decode, max_cpu, section_index, section, site_candidate,
        accepted_start, accepted_bytes, entries, 64U, &interleaved_count, &interleaved_table,
        &interleaved_stride)) {
      site->has_table_base = 1U;
      site->has_table_bounds = 1U;
      site->table_bounds_status = M68K_RECOVERED_INDIRECT_TABLE_BOUNDS_NONE;
      site->table_offset = interleaved_table;
      site->table_entry_size = interleaved_stride;
      site->table_entry_count = interleaved_count;
      site->table_size = interleaved_stride * interleaved_count;
      return;
    }
  }
  site->has_table_base = 1U;
  site->has_table_bounds = 1U;
  site->table_bounds_status = M68K_RECOVERED_INDIRECT_TABLE_BOUNDS_REJECTED_INSUFFICIENT_ENTRIES;
  site->table_offset = table_offset;
  site->table_entry_size = stride;
  site->table_entry_count = entry_count;
  site->table_size = stride * entry_count;
}

static void recovered_indirect_site_apply_code_start_refs(M68kRecoveredIndirectSiteIR *site,
    const M68kSectionAnalysisIR *section_analysis) {
  size_t index;
  uint32_t count = 0U;
  uint32_t first_target = 0U;
  int all_traced_producers = 0, has_callback_storage = 0, has_staged_record = 0;
  if (site == NULL || section_analysis == NULL) return;
  all_traced_producers = site->shape == M68K_RECOVERED_INDIRECT_SHAPE_IND;
  for (index = 0U; index < section_analysis->code_start_ref_count; ++index) {
    const M68kCodeStartRefIR *ref = &section_analysis->code_start_refs[index];
    if (ref->source_section_index != section_analysis->section_index ||
        ref->source_offset != site->offset ||
        ref->reason != M68K_FACT_CODE_START_REASON_CONTROL_TARGET) {
      continue;
    }
    if (ref->evidence_kind == M68K_CODE_ORIGIN_EVIDENCE_CALLBACK_FIELD_CONTROL_TARGET) has_callback_storage = 1;
    if (ref->evidence_kind == M68K_CODE_ORIGIN_EVIDENCE_STAGED_RECORD_CONTROL_TARGET) has_staged_record = 1;
    if (count == 0U) first_target = ref->offset;
    if (ref->evidence_kind != M68K_CODE_ORIGIN_EVIDENCE_TRACED_INDIRECT_CONTROL_TARGET)
      all_traced_producers = 0;
    if (count != UINT32_MAX) ++count;
  }
  if (count == 0U) return;
  site->has_target = 1U;
  site->target = first_target;
  site->has_target_count = 1U;
  site->target_count = count;
  if (has_staged_record) {
    site->status = M68K_RECOVERED_INDIRECT_STATUS_UNRESOLVED; /* reprobe attaches the chain witness */
    return;
  }
  if (has_callback_storage) {
    site->status = M68K_RECOVERED_INDIRECT_STATUS_CALLBACK_STORAGE_CANDIDATES;
    site->detail = "storage-linked callback candidates; runtime writes and aliases are not closed";
    return;
  }
  /* A union of traced producer contexts is not itself a jump-table proof. */
  site->status = count > 1U ? (all_traced_producers ? M68K_RECOVERED_INDIRECT_STATUS_PER_CALLER :
    M68K_RECOVERED_INDIRECT_STATUS_JUMP_TABLE) :
    M68K_RECOVERED_INDIRECT_STATUS_BACKWARD_SLICE;
  site->detail = count > 1U ? (all_traced_producers ? "accepted traced targets from multiple producer contexts" :
    "accepted indirect jump table targets") :
    "accepted traced indirect control target";
}

static void recovered_indirect_site_finalize_table_candidate(M68kRecoveredIndirectSiteIR *site) {
  if (site == NULL) return;
  site->source_pattern_id = m68k_recovered_indirect_source_pattern_id(site->shape);
  site->conflict_state = M68K_ANALYSIS_CONFLICT_STATE_UNRESOLVED;
  if (site->status == M68K_RECOVERED_INDIRECT_STATUS_JUMP_TABLE ||
      site->status == M68K_RECOVERED_INDIRECT_STATUS_RESOLVED_RUNTIME ||
      site->status == M68K_RECOVERED_INDIRECT_STATUS_RUNTIME ||
      site->status == M68K_RECOVERED_INDIRECT_STATUS_EXTERNAL) {
    site->is_table_candidate = 0U;
    return;
  }
  site->is_table_candidate = (uint8_t)(site->has_table_base != 0U || site->has_table_bounds != 0U ||
    site->has_expression_base != 0U || site->table_bounds_status != M68K_RECOVERED_INDIRECT_TABLE_BOUNDS_NONE);
}

static int candidate_indexed_control_table_offset(const M68kDecodeCandidate *candidate, size_t section_index,
    uint32_t *out_table_offset) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  size_t operand_index;
  if (out_table_offset != NULL) *out_table_offset = 0U;
  if (candidate == NULL || out_table_offset == NULL ||
      m68k_decode_candidate_to_instruction(candidate, &instruction) != 0) {
    return 0;
  }
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (metadata == NULL ||
      (metadata->flow_kind != M68K_SIM_FLOW_CALL && metadata->flow_kind != M68K_SIM_FLOW_JUMP)) {
    return 0;
  }
  for (operand_index = 0U; operand_index < candidate->operand_count && operand_index < 4U &&
       operand_index < instruction.operand_count; ++operand_index) {
    if (metadata->operand_access_kinds[operand_index] != M68K_SIM_ACCESS_BRANCH_TARGET ||
        metadata->operand_result_kinds[operand_index] != M68K_SIM_RESULT_CONTROL_TARGET ||
        !facts_v2_instruction_operand_is_indexed_or_pc_indexed(&instruction, operand_index)) {
      continue;
    }
    if (candidate_operand_data_target_offset(candidate, operand_index, section_index, out_table_offset))
      return 1;
  }
  return 0;
}

static int candidate_indexed_control_table_offset_and_index_reg(const M68kDecodeCandidate *candidate,
    size_t section_index, uint32_t *out_table_offset, uint8_t *out_index_reg) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  size_t operand_index;
  if (out_table_offset != NULL) *out_table_offset = 0U;
  if (out_index_reg != NULL) *out_index_reg = 0U;
  if (candidate == NULL || out_table_offset == NULL || out_index_reg == NULL ||
      m68k_decode_candidate_to_instruction(candidate, &instruction) != 0) {
    return 0;
  }
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (metadata == NULL ||
      (metadata->flow_kind != M68K_SIM_FLOW_CALL && metadata->flow_kind != M68K_SIM_FLOW_JUMP)) {
    return 0;
  }
  for (operand_index = 0U; operand_index < candidate->operand_count && operand_index < 4U &&
       operand_index < instruction.operand_count; ++operand_index) {
    const M68kAsmOperandValue *operand = &candidate->operands[operand_index];
    if (metadata->operand_access_kinds[operand_index] != M68K_SIM_ACCESS_BRANCH_TARGET ||
        metadata->operand_result_kinds[operand_index] != M68K_SIM_RESULT_CONTROL_TARGET ||
        !facts_v2_instruction_operand_is_indexed_or_pc_indexed(&instruction, operand_index) ||
        candidate->operand_kinds[operand_index] != M68K_ASM_OPERAND_EA ||
        operand->index_is_address || operand->index_reg >= 8U) {
      continue;
    }
    if (candidate_operand_data_target_offset(candidate, operand_index, section_index, out_table_offset)) {
      *out_index_reg = operand->index_reg;
      return 1;
    }
  }
  return 0;
}

static int candidate_indexed_data_read_table_offset_and_width(const M68kDecodeCandidate *candidate,
    size_t section_index, uint8_t index_reg, uint32_t *out_table_offset, uint32_t *out_width) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  size_t operand_index;
  if (out_table_offset != NULL) *out_table_offset = 0U;
  if (out_width != NULL) *out_width = 0U;
  if (candidate == NULL || out_table_offset == NULL || out_width == NULL ||
      m68k_decode_candidate_to_instruction(candidate, &instruction) != 0) {
    return 0;
  }
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (metadata == NULL) return 0;
  for (operand_index = 0U; operand_index < candidate->operand_count && operand_index < 4U &&
       operand_index < instruction.operand_count; ++operand_index) {
    const M68kAsmOperandValue *operand = &candidate->operands[operand_index];
    uint32_t table_offset = 0U;
    if (metadata->operand_access_kinds[operand_index] != M68K_SIM_ACCESS_MEMORY_READ ||
        !facts_v2_instruction_operand_is_indexed_or_pc_indexed(&instruction, operand_index) ||
        candidate->operand_kinds[operand_index] != M68K_ASM_OPERAND_EA ||
        operand->index_is_address || operand->index_reg != index_reg) {
      continue;
    }
    if (!candidate_operand_data_target_offset(candidate, operand_index, section_index, &table_offset))
      continue;
    *out_table_offset = table_offset;
    *out_width = facts_v2_instruction_access_width(&instruction, M68K_SIM_ACCESS_MEMORY_READ);
    return *out_width != 0U;
  }
  return 0;
}

static int find_nearby_indexed_key_table_for_control(const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *site_candidate, const uint8_t *accepted_start, uint8_t index_reg,
    uint32_t stub_table_offset, uint32_t *out_key_table_offset, uint32_t *out_key_width) {
  const uint32_t lookback_limit = 12U;
  size_t candidate_index;
  uint32_t best_offset = 0U;
  uint32_t best_table_offset = 0U;
  uint32_t best_width = 0U;
  if (out_key_table_offset != NULL) *out_key_table_offset = 0U;
  if (out_key_width != NULL) *out_key_width = 0U;
  if (section == NULL || site_candidate == NULL || accepted_start == NULL ||
      out_key_table_offset == NULL || out_key_width == NULL) {
    return 0;
  }
  for (candidate_index = 0U; candidate_index < section->candidate_count; ++candidate_index) {
    const M68kDecodeCandidate *candidate = &section->candidates[candidate_index];
    uint32_t key_table_offset = 0U;
    uint32_t key_width = 0U;
    if (candidate->offset >= site_candidate->offset || accepted_start[candidate->offset] == 0U ||
        candidate->byte_count > site_candidate->offset - candidate->offset ||
        site_candidate->offset - (candidate->offset + candidate->byte_count) > lookback_limit) {
      continue;
    }
    if (!candidate_indexed_data_read_table_offset_and_width(candidate, section->section_index, index_reg,
        &key_table_offset, &key_width)) {
      continue;
    }
    if (key_width == 0U || key_table_offset > UINT32_MAX - key_width ||
        key_table_offset + key_width != stub_table_offset) {
      continue;
    }
    if (best_width == 0U || candidate->offset > best_offset) {
      best_offset = candidate->offset;
      best_table_offset = key_table_offset;
      best_width = key_width;
    }
  }
  if (best_width == 0U) return 0;
  *out_key_table_offset = best_table_offset;
  *out_key_width = best_width;
  return 1;
}

static int scan_interleaved_indexed_key_stub_table(M68kDecodeIR *decode, uint8_t max_cpu, size_t section_index,
    const M68kDecodeSectionIR *section, const M68kDecodeCandidate *site_candidate, uint8_t **accepted_start,
    uint8_t **accepted_bytes, uint32_t *out_entries, uint32_t entry_limit, uint32_t *out_entry_count,
    uint32_t *out_stub_table_offset, uint32_t *out_stride) {
  uint32_t stub_table_offset = 0U;
  uint32_t key_table_offset = 0U;
  uint32_t key_width = 0U;
  uint32_t cursor;
  uint32_t stride = 0U;
  uint32_t entry_count = 0U;
  uint32_t stub_width = 0U;
  uint32_t first_forward_target = UINT32_MAX;
  uint8_t index_reg = 0U;
  if (out_entry_count != NULL) *out_entry_count = 0U;
  if (out_stub_table_offset != NULL) *out_stub_table_offset = 0U;
  if (out_stride != NULL) *out_stride = 0U;
  if (decode == NULL || section == NULL || site_candidate == NULL || accepted_start == NULL ||
      accepted_bytes == NULL || out_entries == NULL || out_entry_count == NULL ||
      out_stub_table_offset == NULL || out_stride == NULL || entry_limit == 0U ||
      section_index >= decode->section_count ||
      !candidate_indexed_control_table_offset_and_index_reg(site_candidate, section->section_index,
        &stub_table_offset, &index_reg) ||
      !find_nearby_indexed_key_table_for_control(section, site_candidate, accepted_start[section_index],
        index_reg, stub_table_offset, &key_table_offset, &key_width)) {
    return 0;
  }
  cursor = stub_table_offset;
  while (cursor < section->size && entry_count < entry_limit) {
    const M68kDecodeCandidate *candidate = NULL;
    uint8_t target_kind = 0U;
    uint32_t target_offset = 0U;
    uint32_t key_offset = key_table_offset;
    if (entry_count != 0U) {
      uint32_t key_delta;
      if (stride == 0U || entry_count > UINT32_MAX / stride) break;
      key_delta = entry_count * stride;
      if (key_table_offset > UINT32_MAX - key_delta) break;
      key_offset = key_table_offset + key_delta;
    }
    if (key_offset > UINT32_MAX - key_width) break;
    if (accepted_range_has_code_byte_local(accepted_bytes[section_index], section->size, key_offset, key_width))
      break;
    if (accepted_offset_is_interior(section, accepted_start[section_index], accepted_bytes[section_index], cursor))
      break;
    if (m68k_decode_ir_ensure_candidate_at(decode, section_index, cursor, max_cpu, &candidate,
        m68k_diag_sink(NULL)) != 0) {
      return -1;
    }
    if (candidate == NULL || !candidate_single_direct_nonfallthrough_control_target(section, candidate,
        &target_kind, &target_offset) || target_kind != M68K_DECODE_TARGET_BRANCH) {
      break;
    }
    if (stub_width == 0U) {
      stub_width = candidate->byte_count;
      if (stub_width == 0U || key_width > UINT32_MAX - stub_width) break;
      stride = key_width + stub_width;
    } else if (candidate->byte_count != stub_width) {
      break;
    }
    if (target_offset > stub_table_offset && target_offset < first_forward_target)
      first_forward_target = target_offset;
    out_entries[entry_count++] = cursor;
    if (cursor > UINT32_MAX - stride) break;
    cursor += stride;
    if (entry_count >= 2U && first_forward_target != UINT32_MAX && cursor >= first_forward_target)
      break;
  }
  if (entry_count < 2U || stride == 0U) return 0;
  *out_entry_count = entry_count;
  *out_stub_table_offset = stub_table_offset;
  *out_stride = stride;
  return 1;
}

static int enqueue_direct_indexed_stub_entries(M68kDecodeIR *decode, M68kFactIR *facts,
    M68kFactsV2WorkQueue *queue, uint8_t **accepted_start, uint8_t **accepted_bytes,
    M68kFactsV2Profile *profile, uint8_t max_cpu, size_t section_index,
    const M68kDecodeSectionIR *section, const M68kDecodeCandidate *site_candidate,
    const M68kRuntimeAddressSpace *runtime_addresses) {
  enum { STUB_ENTRY_LIMIT = 64 };
  uint32_t entries[STUB_ENTRY_LIMIT];
  uint32_t table_offset = 0U;
  uint32_t cursor;
  uint32_t stride = 0U;
  uint32_t entry_count = 0U;
  uint32_t index;
  M68kFactsV2TraceState unknown_state;
  if (decode == NULL || facts == NULL || queue == NULL || accepted_start == NULL || accepted_bytes == NULL ||
      profile == NULL || section == NULL || site_candidate == NULL || runtime_addresses == NULL ||
      section_index >= decode->section_count ||
      !candidate_indexed_control_table_offset(site_candidate, section->section_index, &table_offset)) {
    return 0;
  }
  if (indexed_control_operand_base_is_inside_instruction(site_candidate, table_offset) &&
      !indexed_control_post_instruction_table_start(section, site_candidate, table_offset, &table_offset)) {
    return 0;
  }
  cursor = table_offset;
  while (cursor < section->size && entry_count < STUB_ENTRY_LIMIT) {
    const M68kDecodeCandidate *candidate = NULL;
    if (accepted_offset_is_interior(section, accepted_start[section_index], accepted_bytes[section_index], cursor))
      break;
    if (m68k_decode_ir_ensure_candidate_at(decode, section_index, cursor, max_cpu, &candidate,
        m68k_diag_sink(NULL)) != 0)
      return -1;
    if (candidate == NULL || !candidate_is_nonfallthrough_stub_entry(section, candidate, NULL, NULL))
      break;
    if (stride == 0U) {
      stride = candidate->byte_count;
      if (stride == 0U) break;
    } else if (candidate->byte_count != stride) {
      break;
    }
    entries[entry_count++] = cursor;
    if (cursor > UINT32_MAX - stride) break;
    cursor += stride;
  }
  if (entry_count < 2U) {
    int scan_result = 0;
    uint32_t operand_base_offset = 0U;
    uint32_t post_instruction_table_offset = 0U;
    if (candidate_indexed_control_table_offset(site_candidate, section->section_index, &operand_base_offset) &&
        indexed_control_post_instruction_table_start(section, site_candidate, operand_base_offset,
          &post_instruction_table_offset)) {
      scan_result = scan_indexed_direct_variable_stub_entries(decode, max_cpu, section_index, section,
        post_instruction_table_offset, accepted_start, accepted_bytes, entries, STUB_ENTRY_LIMIT, &entry_count);
      if (scan_result < 0) return -1;
    }
    if (scan_result == 0 &&
        !scan_interleaved_indexed_key_stub_table(decode, max_cpu, section_index, section, site_candidate,
          accepted_start, accepted_bytes, entries, STUB_ENTRY_LIMIT, &entry_count, &table_offset, &stride)) {
      return 0;
    }
  }
  trace_state_init_unknown(&unknown_state);
  for (index = 0U; index < entry_count; ++index) {
    uint32_t runtime = 0U;
    uint8_t mapped = runtime_address_space_source_to_runtime_near(runtime_addresses, section_index,
      entries[index], 0U, 0U, &runtime) != 0;
    /* The scanners return source offsets, including when their numeric values
     * overlap a load view. Do not feed them through runtime translation. */
    if (enqueue_same_section_control_resolved_target_from_offset(decode, facts, queue, accepted_start, accepted_bytes,
        profile, max_cpu, section_index, site_candidate->offset, entries[index], mapped, runtime,
        M68K_FACT_CONFIDENCE_TOOL_INFERRED, M68K_FACT_CODE_START_REASON_CONTROL_TARGET,
        M68K_CODE_ORIGIN_EVIDENCE_DISPATCH_TABLE_CONTROL_TARGET, &unknown_state) != 0) {
      return -1;
    }
  }
  return 0;
}

static int section_analysis_has_platform_call_at_offset(const M68kSectionAnalysisIR *section_analysis,
    uint32_t offset) {
  size_t index;
  if (section_analysis == NULL) return 0;
  for (index = 0U; index < section_analysis->recovered_platform_call_count; ++index) {
    if (section_analysis->recovered_platform_calls[index].offset == offset) return 1;
  }
  return 0;
}

static int append_recovered_indirect_sites_for_accepted(M68kDecodeIR *decode,
    uint8_t **accepted_start, uint8_t **accepted_bytes, M68kSourceAnalysisIR *source_analysis, uint8_t max_cpu,
    const M68kRuntimeAddressSpace *runtime_addresses, const M68kAnalysisPolicy *policy) {
  size_t section_index;
  if (decode == NULL || accepted_start == NULL || accepted_bytes == NULL || source_analysis == NULL ||
      source_analysis->section_count < decode->section_count) {
    return 0;
  }
  for (section_index = 0U; section_index < decode->section_count; ++section_index) {
    const M68kDecodeSectionIR *section = &decode->sections[section_index];
    size_t candidate_index;
    for (candidate_index = 0U; candidate_index < section->candidate_count; ++candidate_index) {
      const M68kDecodeCandidate *candidate = &section->candidates[candidate_index];
      M68kInstructionIR instruction;
      const M68kSimFormMetadata *metadata;
      uint8_t flow_kind;
      size_t operand_index;
      if (candidate->offset >= section->size || accepted_start[section_index][candidate->offset] == 0U)
        continue;
      if (candidate_has_decoded_direct_control_target(candidate)) continue;
      if (m68k_decode_candidate_to_instruction(candidate, &instruction) != 0) continue;
      metadata = m68k_sim_metadata_for_instruction(&instruction);
      flow_kind = recovered_indirect_flow_kind_from_metadata(metadata);
      if (flow_kind == 0U) continue;
      for (operand_index = 0U; operand_index < candidate->operand_count && operand_index < 4U &&
           operand_index < instruction.operand_count; ++operand_index) {
        M68kRecoveredIndirectSiteIR site;
        uint8_t shape;
        if (metadata->operand_access_kinds[operand_index] != M68K_SIM_ACCESS_BRANCH_TARGET ||
            metadata->operand_result_kinds[operand_index] != M68K_SIM_RESULT_CONTROL_TARGET) {
          continue;
        }
        if (section_analysis_has_platform_call_at_offset(&source_analysis->sections[section_index],
            candidate->offset)) {
          continue;
        }
        shape = recovered_indirect_shape_for_operand(candidate, metadata, operand_index);
        if (shape == 0U) continue;
        memset(&site, 0, sizeof(site));
        site.offset = candidate->offset;
        site.flow_kind = flow_kind;
        site.shape = shape;
        site.status = M68K_RECOVERED_INDIRECT_STATUS_UNRESOLVED;
        site.operand_index = (uint8_t)operand_index;
        site.source_size = candidate->byte_count;
        site.detail = "accepted indirect control target";
        recovered_indirect_site_apply_expression_base(section, candidate, &site);
        recovered_indirect_site_apply_code_start_refs(&site, &source_analysis->sections[section_index]);
        if (site.status == M68K_RECOVERED_INDIRECT_STATUS_UNRESOLVED) {
          recovered_indirect_site_apply_direct_stub_table_bounds(decode, section_index, section, candidate,
            max_cpu, accepted_start, accepted_bytes, &site);
        }
        {
          M68kRecordDispatchProbe probe;
          int pointer_prefix = 0;
          int found = probe_initial_record_dispatch(decode, policy, runtime_addresses, accepted_start, accepted_bytes,
              section_index, candidate, max_cpu, &probe);
          if (!found && !probe.refusal_reason) {
            found = probe_initial_pointer_prefix(decode, policy, runtime_addresses, accepted_start, accepted_bytes,
              section_index, candidate, max_cpu, &probe);
            pointer_prefix = found;
          }
          if (found) {
            uint32_t n, unique = 0U;
            for (n = 0U; n < probe.entry_count; ++n) {
              uint32_t previous;
              for (previous = 0U; previous < n && probe.targets[previous] != probe.targets[n]; ++previous) {}
              if (previous == n) ++unique;
            }
            site.status = pointer_prefix ? M68K_RECOVERED_INDIRECT_STATUS_INITIAL_POINTER_CANDIDATES :
              M68K_RECOVERED_INDIRECT_STATUS_INITIAL_RECORD_CANDIDATES;
            site.has_target = site.has_target_count = site.has_table_base = site.has_table_bounds = 1U;
            site.target = probe.targets[0]; site.target_count = unique;
            site.table_offset = probe.table_offset; site.table_size = probe.table_size;
            site.table_entry_count = probe.entry_count; site.table_entry_size = probe.entry_size;
            site.table_bounds_status = M68K_RECOVERED_INDIRECT_TABLE_BOUNDS_NONE;
            site.detail = pointer_prefix ?
              "initial pointer prefix bounded by forward handler; selector and runtime writes are not closed" :
              probe.counted ?
              "initial-image counted-record handlers; runtime writes and incoming aliases are not closed" :
              "initial-image record handlers; runtime writes and incoming aliases are not closed";
          } else if (probe.refusal_reason) {
            site.has_table_base = 1U; site.table_offset = probe.table_offset;
            site.table_bounds_status = probe.refusal_reason;
            site.detail = "initial-record scan refused; no partial handler collection was promoted";
          }
        }
        if (site.status == M68K_RECOVERED_INDIRECT_STATUS_UNRESOLVED) {
          M68kStagedRecordProbe probe;
          candidate = m68k_decode_ir_find_candidate_at_offset(section, site.offset);
          if (probe_staged_record_dispatch(decode, policy, runtime_addresses, accepted_start,
              accepted_bytes, section_index, candidate, max_cpu, &probe)) {
            site.status = M68K_RECOVERED_INDIRECT_STATUS_STAGED_RECORD_CANDIDATES;
            site.has_target = site.has_target_count = site.has_table_base = site.has_table_bounds = 1U;
            site.target = probe.initial.targets[0];
            site.target_count = 0U;
            for (uint32_t n = 0U; n < probe.initial.entry_count; ++n) {
              uint32_t previous;
              for (previous = 0U; previous < n && probe.initial.targets[previous] != probe.initial.targets[n]; ++previous) {}
              if (previous == n) ++site.target_count;
            }
            site.table_offset = probe.initial.table_offset; site.table_size = probe.initial.table_size;
            site.table_entry_count = probe.initial.entry_count; site.table_entry_size = probe.initial.entry_size;
            site.pointer_producer = probe.producer; site.staging_slot = probe.staging_slot;
            site.record_writer = probe.writer; site.record_root = probe.record_root;
            site.record_modulus = probe.record_modulus; site.record_field = probe.record_field;
            site.detail = "staged pointer / anchored record-field candidates; runtime writers and aliases are not closed";
          }
        }
        /* Probing may materialize decode candidates and move their storage. */
        candidate = m68k_decode_ir_find_candidate_at_offset(section, site.offset);
        recovered_indirect_site_finalize_table_candidate(&site);
        if (m68k_ir_section_analysis_append_recovered_indirect_site(&source_analysis->sections[section_index],
            &site) != 0) {
          return -1;
        }
      }
    }
  }
  return 0;
}

static int candidate_indirect_control_uses_address_reg(const M68kDecodeCandidate *candidate, uint8_t reg) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  size_t operand_index;
  if (candidate == NULL || reg >= 8U || m68k_decode_candidate_to_instruction(candidate, &instruction) != 0)
    return 0;
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (metadata == NULL ||
      (metadata->flow_kind != M68K_SIM_FLOW_CALL && metadata->flow_kind != M68K_SIM_FLOW_JUMP)) {
    return 0;
  }
  for (operand_index = 0U; operand_index < candidate->operand_count && operand_index < 4U &&
       operand_index < instruction.operand_count; ++operand_index) {
    const M68kAsmOperandValue *operand = &candidate->operands[operand_index];
    if (metadata->operand_access_kinds[operand_index] != M68K_SIM_ACCESS_BRANCH_TARGET ||
        metadata->operand_result_kinds[operand_index] != M68K_SIM_RESULT_CONTROL_TARGET) {
      continue;
    }
    if ((candidate->operand_kinds[operand_index] == M68K_ASM_OPERAND_IND ||
         candidate->operand_kinds[operand_index] == M68K_ASM_OPERAND_POSTINC ||
         candidate->operand_kinds[operand_index] == M68K_ASM_OPERAND_PREDEC) &&
        operand->reg == reg) {
      return 1;
    }
    {
      uint8_t indirect_reg = 0U;
      if (operand_is_plain_address_register_indirect(candidate->operand_kinds[operand_index],
          operand, &indirect_reg) && indirect_reg == reg) {
        return 1;
      }
    }
  }
  return 0;
}

static int enqueue_immediate_indirect_target_set(M68kDecodeIR *decode, M68kFactIR *facts,
    M68kFactsV2WorkQueue *queue, uint8_t **accepted_start, uint8_t **accepted_bytes,
    M68kFactsV2Profile *profile, uint8_t max_cpu, size_t section_index,
    const M68kDecodeSectionIR *section, const M68kDecodeCandidate *candidate,
    const M68kRuntimeAddressSpace *runtime_addresses, const M68kFactsV2TraceState *trace_state) {
  uint32_t next_offset;
  const M68kDecodeCandidate *next_candidate = NULL;
  M68kDecodeCandidate next_candidate_copy;
  uint8_t reg;
  if (decode == NULL || facts == NULL || queue == NULL || section == NULL || candidate == NULL ||
      trace_state == NULL || !candidate_has_normal_fallthrough(candidate) ||
      candidate->byte_count > UINT32_MAX - candidate->offset) {
    return 0;
  }
  next_offset = candidate->offset + candidate->byte_count;
  if (next_offset >= section->size) return 0;
  if (m68k_decode_ir_ensure_candidate_at(decode, section_index, next_offset, max_cpu, &next_candidate,
      m68k_diag_sink(NULL)) != 0)
    return -1;
  if (next_candidate == NULL) return 0;
  next_candidate_copy = *next_candidate;
  next_candidate = &next_candidate_copy;
  for (reg = 0U; reg < 8U; ++reg) {
    uint32_t target_index;
    const M68kFactsV2TraceValue *value = &trace_state->a[reg];
    if (!candidate_indirect_control_uses_address_reg(next_candidate, reg)) {
      continue;
    }
    if (value->kind == M68K_FACTS_V2_TRACE_SOURCE_OFFSET) {
      if (enqueue_same_section_control_trace_target(decode, facts, queue, accepted_start, accepted_bytes,
          profile, max_cpu, section_index, next_candidate, value, M68K_FACT_CONFIDENCE_TOOL_INFERRED,
          runtime_addresses, M68K_CODE_ORIGIN_EVIDENCE_TRACED_INDIRECT_CONTROL_TARGET, trace_state) != 0) {
        return -1;
      }
      continue;
    }
    if (value->kind == M68K_FACTS_V2_TRACE_LONG_TARGET_TABLE && value->section_index == section_index) {
      if (enqueue_long_target_table_for_indirect_site(decode, facts, queue, accepted_start, accepted_bytes,
          profile, max_cpu, section_index, next_candidate, value, runtime_addresses, section, trace_state) != 0) {
        return -1;
      }
      continue;
    }
    if (value->kind == M68K_FACTS_V2_TRACE_WORD_RELATIVE_TABLE && value->section_index == section_index &&
        value->has_table_base_address) {
      int enqueued = 0;
      if (enqueue_word_relative_table_targets_for_indirect_site(decode, facts, queue, accepted_start,
          accepted_bytes, profile, max_cpu, section_index, next_candidate, runtime_addresses, section,
          value->value, value->table_base_address, 0U, trace_state, value, &enqueued) != 0) {
        return -1;
      }
      continue;
    }
    if (!trace_value_is_target_set(value) || value->section_index != section_index) continue;
    for (target_index = 0U; target_index < value->target_count; ++target_index) {
      if (enqueue_same_section_control_target_from_offset(decode, facts, queue, accepted_start, accepted_bytes,
          profile, max_cpu, section_index, next_candidate->offset, value->targets[target_index],
          M68K_FACT_CONFIDENCE_TOOL_INFERRED, runtime_addresses,
          M68K_CODE_ORIGIN_EVIDENCE_TRACED_INDIRECT_CONTROL_TARGET, trace_state_has_continuation_input(trace_state) ? trace_state : NULL) != 0) {
        return -1;
      }
    }
  }
  return 0;
}

static const M68kDecodeCandidate *find_accepted_candidate_ending_at(const M68kDecodeSectionIR *section,
    const uint8_t *accepted_start, uint32_t end_offset) {
  size_t candidate_index;
  if (section == NULL || accepted_start == NULL) return NULL;
  for (candidate_index = 0U; candidate_index < section->candidate_count; ++candidate_index) {
    const M68kDecodeCandidate *candidate = &section->candidates[candidate_index];
    if (candidate->offset > end_offset || candidate->byte_count > end_offset - candidate->offset) continue;
    if (candidate->offset + candidate->byte_count == end_offset && accepted_start[candidate->offset])
      return candidate;
  }
  return NULL;
}

static int append_source_bound_memory_operands(const M68kRuntimeAddressSpace *space,
    const M68kFactsV2RelocationLookup *relocations, M68kFactIR *facts,
    const M68kDecodeSectionIR *section, const M68kDecodeCandidate *candidate,
    const uint8_t *accepted_start, const uint8_t *accepted_bytes) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *m;
  if (m68k_decode_candidate_to_instruction(candidate, &instruction) != 0 ||
      !(m = m68k_sim_metadata_for_instruction(&instruction))) return 0;
  for (size_t op = 0U; op < candidate->operand_count; ++op) {
    uint32_t address, target;
    uint8_t access = m->operand_access_kinds[op];
    uint8_t width = m68k_sim_operand_width_bytes(&instruction, (uint8_t)op);
    if ((access != M68K_SIM_ACCESS_MEMORY_READ && access != M68K_SIM_ACCESS_MEMORY_WRITE &&
         access != M68K_SIM_ACCESS_COMPUTE_ADDRESS) ||
        !m68k_asm_operand_absolute_value(candidate->operand_kinds[op], &candidate->operands[op], &address) ||
        candidate_operand_has_relocation_ref(relocations, facts, section->section_index, candidate, op) ||
        source_control_binding(space, section->section_index, candidate->offset, address, &target) ||
        target >= section->size || (width && width > section->size - target) ||
        accepted_offset_is_interior(section, accepted_start, accepted_bytes, target)) continue;
    /* This binds an encoded memory/address operand, not a numeric immediate,
     * code entry, live pointer value or runtime execution lineage. */
    if (append_runtime_address_ref_fact(facts, section->section_index, candidate->offset, op,
        target, address, M68K_FACT_CONFIDENCE_TOOL_INFERRED) < 0 ||
        append_xref_fact(facts, section->section_index, candidate->offset, target,
          M68K_FACT_CONFIDENCE_TOOL_INFERRED) != 0 ||
        m68k_fact_ir_append_label_request(facts, section->section_index, target,
          M68K_FACT_CONFIDENCE_TOOL_INFERRED) != 0) return -1;
  }
  return 0;
}

static int candidate_indirect_control_address_register(const M68kDecodeCandidate *candidate, uint8_t *out_reg) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  size_t operand_index;
  if (out_reg != NULL) *out_reg = 0U;
  if (candidate == NULL || out_reg == NULL || m68k_decode_candidate_to_instruction(candidate, &instruction) != 0)
    return 0;
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (metadata == NULL ||
      (metadata->flow_kind != M68K_SIM_FLOW_CALL && metadata->flow_kind != M68K_SIM_FLOW_JUMP)) {
    return 0;
  }
  for (operand_index = 0U; operand_index < candidate->operand_count && operand_index < 4U &&
       operand_index < instruction.operand_count; ++operand_index) {
    const M68kAsmOperandValue *operand = &candidate->operands[operand_index];
    if (metadata->operand_access_kinds[operand_index] != M68K_SIM_ACCESS_BRANCH_TARGET ||
        metadata->operand_result_kinds[operand_index] != M68K_SIM_RESULT_CONTROL_TARGET) {
      continue;
    }
    if (operand_is_control_address_register_indirect(candidate->operand_kinds[operand_index], operand, out_reg))
      return 1;
  }
  return 0;
}

static int candidate_indirect_control_base_register(const M68kDecodeCandidate *candidate, uint8_t *out_reg) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  size_t operand_index;
  if (out_reg != NULL) *out_reg = 0U;
  if (candidate == NULL || out_reg == NULL || m68k_decode_candidate_to_instruction(candidate, &instruction) != 0)
    return 0;
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (metadata == NULL ||
      (metadata->flow_kind != M68K_SIM_FLOW_CALL && metadata->flow_kind != M68K_SIM_FLOW_JUMP)) {
    return 0;
  }
  for (operand_index = 0U; operand_index < candidate->operand_count && operand_index < 4U &&
       operand_index < instruction.operand_count; ++operand_index) {
    uint8_t base_reg = 0U;
    int32_t displacement = 0;
    const M68kAsmOperandValue *operand = &candidate->operands[operand_index];
    if (metadata->operand_access_kinds[operand_index] != M68K_SIM_ACCESS_BRANCH_TARGET ||
        metadata->operand_result_kinds[operand_index] != M68K_SIM_RESULT_CONTROL_TARGET) {
      continue;
    }
    if (operand_is_control_address_register_indirect(candidate->operand_kinds[operand_index], operand, out_reg))
      return 1;
    if (candidate_operand_base_field_slot(candidate, operand_index, &base_reg, &displacement) &&
        displacement == 0) {
      *out_reg = base_reg;
      return 1;
    }
  }
  return 0;
}

#include "m68k_record_dispatch.inc"
#include "m68k_pointer_dispatch.inc"

static int enqueue_target_set_for_indirect_site(M68kDecodeIR *decode, M68kFactIR *facts,
    M68kFactsV2WorkQueue *queue, uint8_t **accepted_start, uint8_t **accepted_bytes,
    M68kFactsV2Profile *profile, uint8_t max_cpu, size_t section_index,
    const M68kDecodeCandidate *site_candidate, const M68kFactsV2TraceValue *targets,
    const M68kRuntimeAddressSpace *runtime_addresses, const M68kDecodeSectionIR *section) {
  M68kFactsV2TraceState unknown_state;
  uint32_t index;
  uint32_t source_offset;
  if (site_candidate == NULL || targets == NULL) return 0;
  if (targets->kind == M68K_FACTS_V2_TRACE_LONG_TARGET_TABLE) {
    return enqueue_long_target_table_for_indirect_site(decode, facts, queue, accepted_start, accepted_bytes,
      profile, max_cpu, section_index, site_candidate, targets, runtime_addresses, section, NULL);
  }
  if (targets->kind == M68K_FACTS_V2_TRACE_WORD_RELATIVE_TABLE && targets->has_table_base_address) {
    int enqueued = 0;
    return enqueue_word_relative_table_targets_for_indirect_site(decode, facts, queue, accepted_start,
      accepted_bytes, profile, max_cpu, section_index, site_candidate, runtime_addresses, section,
      targets->value, targets->table_base_address, 0U, NULL, targets, &enqueued);
  }
  if (!trace_value_is_target_set(targets)) return 0;
  source_offset = site_candidate->offset;
  trace_state_init_unknown(&unknown_state);
  for (index = 0U; index < targets->target_count; ++index) {
    if (control_target_address_starts_in_zero_padding(section, runtime_addresses, section_index,
        targets->targets[index])) {
      continue;
    }
    if (enqueue_same_section_control_target_from_offset(decode, facts, queue, accepted_start, accepted_bytes,
        profile, max_cpu, section_index, source_offset, targets->targets[index],
        M68K_FACT_CONFIDENCE_TOOL_INFERRED, runtime_addresses,
        M68K_CODE_ORIGIN_EVIDENCE_TRACED_INDIRECT_CONTROL_TARGET, &unknown_state) != 0) {
      return -1;
    }
  }
  return 0;
}

static int enqueue_long_target_table_for_indirect_site(M68kDecodeIR *decode, M68kFactIR *facts,
    M68kFactsV2WorkQueue *queue, uint8_t **accepted_start, uint8_t **accepted_bytes,
    M68kFactsV2Profile *profile, uint8_t max_cpu, size_t section_index,
    const M68kDecodeCandidate *site_candidate, const M68kFactsV2TraceValue *table,
    const M68kRuntimeAddressSpace *runtime_addresses, const M68kDecodeSectionIR *section,
    const M68kFactsV2TraceState *trace_state) {
  M68kFactsV2TraceState unknown_state;
  uint32_t cursor;
  uint32_t target_count = 0U;
  uint32_t source_offset;
  if (site_candidate == NULL || table == NULL || table->kind != M68K_FACTS_V2_TRACE_LONG_TARGET_TABLE ||
      table->section_index != section_index || section == NULL || section->data == NULL ||
      table->value >= section->size) {
    return 0;
  }
  source_offset = site_candidate->offset;
  trace_state_init_unknown(&unknown_state);
  for (cursor = table->value; cursor + 4U <= section->size; cursor += 4U) {
    uint32_t target = m68k_read_u32be(section->data + cursor);
    uint32_t target_offset = 0U;
    if (accepted_range_has_code_byte_local(accepted_bytes[section_index], section->size, cursor, 4U)) break;
    if (target == 0U) continue;
    if ((target & 1U) != 0U || !control_address_to_section_offset(runtime_addresses,
        section->section_index, section->size, target, &target_offset)) {
      break;
    }
    if (control_target_starts_in_zero_padding(section, target_offset)) break;
    ++target_count;
    if (enqueue_same_section_control_target_from_offset(decode, facts, queue, accepted_start, accepted_bytes,
        profile, max_cpu, section_index, source_offset, target, M68K_FACT_CONFIDENCE_TOOL_INFERRED,
        runtime_addresses, M68K_CODE_ORIGIN_EVIDENCE_DISPATCH_TABLE_CONTROL_TARGET,
        trace_state != NULL ? trace_state : &unknown_state) != 0) {
      return -1;
    }
  }
  (void)target_count;
  return 0;
}

static int callback_field_targets_append(Arena *arena, M68kFactsV2CallbackFieldTargets *targets,
    const M68kFactsV2CallbackFieldTarget *target) {
  size_t index;
  if (arena == NULL || targets == NULL || target == NULL) return -1;
  for (index = 0U; index < targets->count; ++index) {
    const M68kFactsV2CallbackFieldTarget *existing = &targets->items[index];
    if (existing->section_index == target->section_index &&
        existing->storage_offset == target->storage_offset && existing->target.kind == target->target.kind &&
        existing->target.section_index == target->target.section_index &&
        existing->target.value == target->target.value) {
      return 0;
    }
  }
  if (targets->count == targets->capacity) {
    size_t next_capacity = targets->capacity != 0U ? targets->capacity * 2U : 16U;
    size_t old_size = targets->capacity * sizeof(*targets->items);
    size_t new_size = next_capacity * sizeof(*targets->items);
    M68kFactsV2CallbackFieldTarget *grown =
      (M68kFactsV2CallbackFieldTarget *)arena_realloc_copy(arena, targets->items, old_size, new_size);
    if (grown == NULL) return -1;
    targets->items = grown;
    targets->capacity = next_capacity;
  }
  targets->items[targets->count++] = *target;
  return 0;
}

static int callback_field_target_resolves_to_decode(M68kDecodeIR *decode,
    const M68kRuntimeAddressSpace *runtime_addresses, uint8_t **accepted_start, uint8_t **accepted_bytes,
    uint8_t max_cpu, size_t section_index, const M68kDecodeSectionIR *section,
    const M68kFactsV2TraceValue *target, uint32_t *out_offset) {
  uint32_t target_offset = 0U;
  const M68kDecodeCandidate *target_candidate = NULL;
  if (decode == NULL || runtime_addresses == NULL || accepted_start == NULL || accepted_bytes == NULL ||
      section == NULL || target == NULL || section_index >= decode->section_count) {
    return 0;
  }
  if (!trace_value_is_same_section_control_address(target, section_index)) return 0;
  if (target->kind == M68K_FACTS_V2_TRACE_SOURCE_OFFSET) {
    if (target->section_index != section_index || target->value >= section->size) return 0;
    target_offset = target->value;
  } else {
    if (control_target_address_starts_in_zero_padding(section, runtime_addresses, section_index,
        target->value)) {
      return 0;
    }
    if (!record_absolute_pointer_source(runtime_addresses, section_index, section->size,
        target->value, &target_offset)) {
      return 0;
    }
  }
  if ((target_offset & 1U) != 0U || target_offset >= section->size) return 0;
  if (accepted_offset_is_interior(section, accepted_start[section_index], accepted_bytes[section_index],
      target_offset)) {
    return 0;
  }
  if (m68k_decode_ir_ensure_candidate_at(decode, section_index, target_offset, max_cpu, &target_candidate,
      m68k_diag_sink(NULL)) != 0) {
    return -1;
  }
  if (!target_candidate) return 0;
  *out_offset = target_offset;
  return 1;
}

/* Same register spelling is not object identity. Resolve the complete LONG
 * storage slot, requiring unambiguous active views for numeric addresses. */
static int callback_storage_offset(const M68kRuntimeAddressSpace *runtime,
    size_t section_index, const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *candidate, size_t operand_index,
    const M68kFactsV2TraceState *state, uint32_t *out) {
  uint8_t reg; int32_t displacement; uint32_t base;
  const M68kFactsV2TraceValue *value;
  int64_t slot;
  if (!candidate_operand_base_field_slot(candidate, operand_index, &reg, &displacement)) return 0;
  value = &state->a[reg];
  if (value->kind == M68K_FACTS_V2_TRACE_SOURCE_OFFSET && value->section_index == section_index) base = value->value;
  else if ((value->kind != M68K_FACTS_V2_TRACE_RUNTIME_ADDRESS && value->kind != M68K_FACTS_V2_TRACE_CONSTANT) ||
      !record_absolute_pointer_source(runtime, section_index, section->size, value->value, &base)) return 0;
  slot = (int64_t)base + displacement;
  if (slot < 0 || (uint64_t)slot + 4U > section->size) return 0;
  *out = (uint32_t)slot;
  return 1;
}

static int trace_callback_site_linear_state(const M68kFactsV2RelocationLookup *,
    const M68kRuntimeAddressSpace *, uint8_t **, uint8_t **, size_t,
    const M68kDecodeSectionIR *, const M68kDecodeCandidate *, const uint8_t *,
    Arena *, M68kFactsV2TraceState *);

static int collect_callback_fragment_targets(Arena *,M68kFactsV2CallbackFieldTargets *,
    size_t,const M68kDecodeCandidate *,const M68kFactsV2RelocationLookup *,uint8_t **,uint8_t **);

static int collect_receiver_callback_targets(M68kDecodeIR *decode, const M68kRuntimeAddressSpace *runtime,
    Arena *arena, M68kFactsV2CallbackFieldTargets *targets, uint8_t **accepted_start, uint8_t **accepted_bytes,
    uint8_t cpu, size_t section_index, const M68kDecodeCandidate *input) {
  M68kDecodeCandidate store=*input;
  M68kReceiverValues slots, values;
  M68kReceiverContext *ctx=targets->receivers[section_index];
  const M68kDecodeSectionIR *s=&decode->sections[section_index];
  if(store.mnemonic_id!=M68K_ASM_MNEMONIC_MOVE || store.size_suffix!='l' || store.operand_count!=2U) return 0;
  int destination_witness=0;
  if(!receiver_field_slots(ctx,&store,1U,&slots)) {
    M68kReceiverValues proven_source;
    if(!receiver_proven_source_slots(ctx,&store,0U,&proven_source) ||
        !receiver_field_slot_entry_witness(ctx,&store,1U,&slots)) return 0;
    destination_witness=1;
  }
  uint8_t source_reg;uint32_t immediate;
  int register_source=operand_is_address_register_direct(&store.operands[0],&source_reg);
  int immediate_source=operand_immediate_value(store.operand_kinds[0],&store.operands[0],&immediate);
  int initial_resolved=receiver_store_values(ctx,&store,&values);
  if(!initial_resolved) memset(&values,0,sizeof(values));
  if(!register_source && !immediate_source) {
    M68kReceiverValues from;
    if(slots.count!=1U) return 0;
    int source_slots=receiver_proven_source_slots(ctx,&store,0U,&from);
    if(!source_slots) source_slots=receiver_field_slots(ctx,&store,0U,&from);
    /* Mutable source cells also carry independently validated stored values.
     * Neither these nor initial-image candidates imply writer order/constness. */
    if(source_slots) for(uint32_t n=0U;n<from.count;++n) for(size_t v=0U;v<targets->count;++v) {
      const M68kFactsV2CallbackFieldTarget *known=&targets->items[v];
      if(known->section_index==section_index && known->storage_offset==from.offsets[n] &&
          known->target.kind==M68K_FACTS_V2_TRACE_SOURCE_OFFSET &&
          receiver_value_not_locally_contradicted(ctx,targets->entry_boundaries[section_index],
            &store,from.offsets[n],known->target.value)) {
        uint32_t at=known->target.value,k;
        for(k=0U;k<values.count && values.offsets[k]!=at;++k) {}
        if(k<values.count) continue;
        if(values.count==M68K_RECEIVER_VALUE_LIMIT) return 0;
        values.offsets[values.count]=at;values.definitions[values.count++]=store.offset;
      }
    }
  }
  if(!values.count) return 0;
  /* Validate the complete selected initial set before adding any store links. */
  for(uint32_t n=0U;n<values.count;++n) {
    uint32_t at=values.offsets[n],conflict;
    M68kFactsV2TraceValue value;trace_value_set_unknown(&value);
    value.kind=M68K_FACTS_V2_TRACE_SOURCE_OFFSET;value.section_index=section_index;value.value=at;
    uint32_t resolved;
    int result=callback_field_target_resolves_to_decode(decode,runtime,accepted_start,accepted_bytes,
      cpu,section_index,s,&value,&resolved);
    if(result<0) return -1;
    const M68kDecodeCandidate *c=m68k_decode_ir_find_candidate_at_offset(s,at);
    if(!result || !c || control_target_starts_in_zero_padding(s,at) ||
        record_target_enters_direct_instruction(s,accepted_start[section_index],at) ||
        !candidate_reencodes_exactly(s,c) || policy_structured_data_overlaps_range(targets->policy,
          section_index,at,c->byte_count,&conflict)) return 0;
  }
  for(uint32_t n=0U;n<values.count;++n) {
    M68kReceiverValues owners;
    if(destination_witness) {
      if(values.definitions[n]!=store.offset) continue;
      owners=slots;
    } else if(!receiver_value_owner_slots(ctx,&store,values.definitions[n],&owners)) continue;
    for(uint32_t k=0U;k<owners.count;++k) {
      if((owners.offsets[k]&1U) || owners.offsets[k]>s->size || s->size-owners.offsets[k]<4U) continue;
      M68kFactsV2CallbackFieldTarget target;memset(&target,0,sizeof(target));
      target.section_index=section_index;target.store_offset=store.offset;target.storage_offset=owners.offsets[k];
      trace_value_set_unknown(&target.target);target.target.kind=M68K_FACTS_V2_TRACE_SOURCE_OFFSET;
      target.target.section_index=section_index;target.target.value=values.offsets[n];
      if(callback_field_targets_append(arena,targets,&target)!=0) return -1;
    }
  }
  return 0;
}

static int collect_callback_field_target_from_store(M68kDecodeIR *decode,
    const M68kFactsV2RelocationLookup *relocation_lookup, const M68kRuntimeAddressSpace *runtime_addresses,
    Arena *arena, M68kFactsV2CallbackFieldTargets *targets, uint8_t **accepted_start,
    uint8_t **accepted_bytes, uint8_t max_cpu, size_t section_index, const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *store_candidate) {
  if (!store_candidate) return 0;
  if(collect_callback_fragment_targets(arena,targets,section_index,store_candidate,
      relocation_lookup,accepted_start,accepted_bytes)!=0) return -1;
  M68kDecodeCandidate stable=*store_candidate;
  store_candidate=&stable;
  if(collect_receiver_callback_targets(decode,runtime_addresses,arena,targets,accepted_start,accepted_bytes,
      max_cpu,section_index,store_candidate)!=0) return -1;
  M68kFactsV2TraceState state;
  M68kFactsV2TraceValue stored_value;
  M68kFactsV2CallbackFieldTarget target;
  uint32_t slot, store_offset, target_offset;
  uint8_t base_reg = 0U;
  int32_t displacement = 0;
  int resolve_result;
  if (decode == NULL || relocation_lookup == NULL || runtime_addresses == NULL || arena == NULL ||
      targets == NULL || accepted_start == NULL || accepted_bytes == NULL || section == NULL ||
      store_candidate == NULL || store_candidate->mnemonic_id != M68K_ASM_MNEMONIC_MOVE ||
      store_candidate->size_suffix != 'l' || store_candidate->operand_count != 2U ||
      !candidate_operand_base_field_slot(store_candidate, 1U, &base_reg, &displacement)) {
    return 0;
  }
  store_offset = store_candidate->offset;
  int traced = trace_callback_site_linear_state(relocation_lookup, runtime_addresses, accepted_start, accepted_bytes,
      section_index, section, store_candidate, targets->entry_boundaries[section_index], arena, &state);
  int slotted = callback_storage_offset(runtime_addresses, section_index, section, store_candidate, 1U, &state, &slot);
  if (!traced || !slotted) return 0;
  if (!trace_value_from_candidate_source(section_index, section, store_candidate, 0U, &state, &stored_value))
    return 0;
  resolve_result = callback_field_target_resolves_to_decode(decode, runtime_addresses, accepted_start,
    accepted_bytes, max_cpu, section_index, section, &stored_value, &target_offset);
  if (resolve_result < 0) return -1;
  if (resolve_result == 0) {
    return 0;
  }
  memset(&target, 0, sizeof(target));
  target.section_index = section_index;
  target.store_offset = store_offset;
  target.storage_offset = slot;
  target.target = stored_value;
  target.has_runtime_address = stored_value.kind == M68K_FACTS_V2_TRACE_RUNTIME_ADDRESS ||
    stored_value.kind == M68K_FACTS_V2_TRACE_CONSTANT;
  target.runtime_address = stored_value.value;
  target.target.kind = M68K_FACTS_V2_TRACE_SOURCE_OFFSET;
  target.target.section_index = section_index;
  target.target.value = target_offset;
  return callback_field_targets_append(arena, targets, &target);
}

static int collect_callback_field_targets_for_accepted(M68kDecodeIR *decode, const M68kFactIR *facts,
    const M68kAnalysisPolicy *policy,
    const M68kFactsV2RelocationLookup *relocation_lookup, const M68kRuntimeAddressSpace *runtime_addresses,
    Arena *arena, uint8_t **accepted_start, uint8_t **accepted_bytes, uint8_t max_cpu,
    const M68kControlPointerReadProof *source_reads,size_t source_read_count,
    const M68kControlWordSelectorProof *selectors,size_t selector_count,M68kFactsV2CallbackFieldTargets *out_targets) {
  size_t section_index;
  if (decode == NULL || relocation_lookup == NULL || runtime_addresses == NULL || arena == NULL ||
      accepted_start == NULL || accepted_bytes == NULL || out_targets == NULL) {
    return -1;
  }
  memset(out_targets, 0, sizeof(*out_targets));
  out_targets->policy = policy;
  out_targets->receivers = arena_calloc(arena, decode->section_count ? decode->section_count : 1U,
    sizeof(*out_targets->receivers));
  if (!out_targets->receivers) return -1;
  out_targets->entry_boundaries = arena_calloc(arena, decode->section_count ? decode->section_count : 1U,
    sizeof(*out_targets->entry_boundaries));
  if (!out_targets->entry_boundaries) return -1;
  for (section_index = 0U; section_index < decode->section_count; ++section_index) {
    uint32_t size = decode->sections[section_index].size;
    out_targets->receivers[section_index] = receiver_context_create(&decode->sections[section_index], facts,
      runtime_addresses, policy, accepted_start[section_index], arena);
    if (!out_targets->receivers[section_index]) return -1;
    receiver_context_set_source_reads(out_targets->receivers[section_index],source_reads,source_read_count,selectors,selector_count);
    out_targets->entry_boundaries[section_index] = arena_calloc(arena, size ? size : 1U, 1U);
    if (!out_targets->entry_boundaries[section_index]) return -1;
  }
  for (size_t n = 0U; n < facts->fact_count; ++n) {
    const M68kFact *f = &facts->facts[n];
    if (f->kind == M68K_FACT_CODE_START && f->reason != M68K_FACT_CODE_START_REASON_FALLTHROUGH &&
        f->section_index < decode->section_count && f->offset < decode->sections[f->section_index].size)
      out_targets->entry_boundaries[f->section_index][f->offset] = 1U;
  }
  /* Copy demands come only from accepted indirect-control receivers. A
   * copied field is not invented merely because another integer looks like a
   * pointer. Aggregate sites dynamically; the per-query bound is unchanged. */
  for(section_index=0U;section_index<decode->section_count;++section_index) {
    const M68kDecodeSectionIR *section=&decode->sections[section_index];
    for(size_t n=0U;n<section->candidate_count;++n) {
      const M68kDecodeCandidate *c=&section->candidates[n];M68kReceiverValues cells;
      if(!accepted_start[section_index][c->offset] ||
          !receiver_control_slots(out_targets->receivers[section_index],c,&cells)) continue;
      for(uint32_t k=0U;k<cells.count;++k) {
        size_t d;
        for(d=0U;d<out_targets->consumed_count;++d)
          if(out_targets->consumed[d].section_index==section_index && out_targets->consumed[d].offset==cells.offsets[k]) break;
        if(d<out_targets->consumed_count) continue;
        if(out_targets->consumed_count==out_targets->consumed_capacity) {
          size_t capacity=out_targets->consumed_capacity ? 2U*out_targets->consumed_capacity : 16U;
          if(capacity<out_targets->consumed_capacity || capacity>SIZE_MAX/sizeof(*out_targets->consumed)) return -1;
          M68kCallbackConsumedCell *grown=arena_realloc_copy(arena,out_targets->consumed,
            out_targets->consumed_capacity*sizeof(*grown),capacity*sizeof(*grown));
          if(!grown) return -1;
          out_targets->consumed=grown;out_targets->consumed_capacity=capacity;
        }
        out_targets->consumed[out_targets->consumed_count++]=(M68kCallbackConsumedCell){section_index,cells.offsets[k]};
      }
    }
  }
  /* Append deduplicates (section, storage cell, complete target). The
   * accepted store/copy sites and in-image cells/targets are finite, so this
   * monotone set has a fixed point. A pass count is not a value-flow proof. */
  for (;;) {
    size_t previous=out_targets->count;
    for (section_index = 0U; section_index < decode->section_count; ++section_index) {
      const M68kDecodeSectionIR *section = &decode->sections[section_index];
      size_t candidate_index;
      if (accepted_start[section_index] == NULL || accepted_bytes[section_index] == NULL) return -1;
      for (candidate_index = 0U; candidate_index < section->candidate_count; ++candidate_index) {
        const M68kDecodeCandidate *candidate = &section->candidates[candidate_index];
        if (candidate->offset >= section->size || !accepted_start[section_index][candidate->offset]) continue;
        if (collect_callback_field_target_from_store(decode, relocation_lookup, runtime_addresses, arena,
            out_targets, accepted_start, accepted_bytes, max_cpu, section_index, section, candidate) != 0) {
          return -1;
        }
      }
    }
    if (out_targets->count==previous) break;
  }
  return 0;
}

static int candidate_loads_callback_field_to_control_register(const M68kDecodeCandidate *candidate,
    uint8_t control_reg, uint8_t *out_base_reg, int32_t *out_displacement) {
  uint8_t dest_reg = 0U;
  if (out_base_reg != NULL) *out_base_reg = 0U;
  if (out_displacement != NULL) *out_displacement = 0;
  if (candidate == NULL || candidate->mnemonic_id != M68K_ASM_MNEMONIC_MOVEA ||
      candidate->size_suffix != 'l' || candidate->operand_count != 2U ||
      !operand_is_address_register_direct(&candidate->operands[1], &dest_reg) || dest_reg != control_reg) {
    return 0;
  }
  return candidate_operand_base_field_slot(candidate, 0U, out_base_reg, out_displacement);
}

static int trace_callback_site_linear_state(const M68kFactsV2RelocationLookup *relocation_lookup,
    const M68kRuntimeAddressSpace *runtime_addresses, uint8_t **accepted_start, uint8_t **accepted_bytes,
    size_t section_index, const M68kDecodeSectionIR *section, const M68kDecodeCandidate *site_candidate,
    const uint8_t *entry_boundaries, Arena *arena, M68kFactsV2TraceState *out_state) {
  enum { BACKWARD_SLICE_LIMIT = 48 };
  const M68kDecodeCandidate *previous[BACKWARD_SLICE_LIMIT];
  const M68kDecodeCandidate *cursor_candidate;
  uint32_t cursor;
  size_t count = 0U;
  size_t index;
  if (out_state != NULL) trace_state_init_unknown(out_state);
  if (relocation_lookup == NULL || runtime_addresses == NULL || accepted_start == NULL ||
      accepted_bytes == NULL || section == NULL || site_candidate == NULL || out_state == NULL ||
      accepted_start[section_index] == NULL || accepted_bytes[section_index] == NULL) {
    return 0;
  }
  cursor = site_candidate->offset;
  while (count < BACKWARD_SLICE_LIMIT) {
    M68kInstructionIR instruction;
    const M68kSimFormMetadata *metadata;
    if (entry_boundaries[cursor]) break;
    cursor_candidate = find_accepted_candidate_ending_at(section, accepted_start[section_index], cursor);
    if (!cursor_candidate || m68k_decode_candidate_to_instruction(cursor_candidate, &instruction) != 0 ||
        !(metadata = m68k_sim_metadata_for_instruction(&instruction)) || metadata->flow_kind != M68K_SIM_FLOW_SEQUENTIAL) break;
    previous[count++] = cursor_candidate;
    cursor = cursor_candidate->offset;
  }
  trace_state_init_unknown(out_state);
  for (index = count; index > 0U; --index) {
    const M68kDecodeCandidate *candidate = previous[index - 1U];
    M68kFactsV2TraceState next_state;
    if (trace_state_after_candidate(section_index, section, candidate, out_state, relocation_lookup, NULL,
        runtime_addresses, accepted_start[section_index], accepted_bytes[section_index], &next_state, arena,
        NULL) != 0)
      return 0;
    *out_state = next_state;
  }
  return count != 0U;
}

static int enqueue_callback_field_indirect_targets(M68kDecodeIR *decode, M68kFactIR *facts,
    M68kFactsV2WorkQueue *queue, uint8_t **accepted_start, uint8_t **accepted_bytes,
    M68kFactsV2Profile *profile, uint8_t max_cpu, const M68kRuntimeAddressSpace *runtime_addresses,
    const M68kFactsV2RelocationLookup *relocation_lookup,
    const M68kFactsV2CallbackFieldTargets *targets, size_t section_index,
    const M68kDecodeCandidate *site_candidate) {
  const M68kDecodeSectionIR *section;
  const M68kDecodeCandidate *load_candidate;
  M68kFactsV2TraceState unknown_state, load_state;
  uint32_t slot, cursor, site_offset;
  uint8_t control_reg = 0U;
  uint8_t base_reg = 0U;
  int32_t displacement = 0;
  size_t index;
  if (decode == NULL || facts == NULL || queue == NULL || accepted_start == NULL || accepted_bytes == NULL ||
      profile == NULL || runtime_addresses == NULL || relocation_lookup == NULL || targets == NULL ||
      site_candidate == NULL || section_index >= decode->section_count ||
      !candidate_indirect_control_base_register(site_candidate, &control_reg)) {
    return 0;
  }
  section = &decode->sections[section_index];
  site_offset = cursor = site_candidate->offset;
  load_candidate = NULL;
  for (unsigned gap = 0U; gap < 48U && !targets->entry_boundaries[section_index][cursor]; ++gap) {
    const M68kDecodeCandidate *c = find_accepted_candidate_ending_at(section, accepted_start[section_index], cursor);
    M68kInstructionIR instruction; const M68kSimFormMetadata *metadata;
    if (!c || m68k_decode_candidate_to_instruction(c, &instruction) != 0 ||
        !(metadata = m68k_sim_metadata_for_instruction(&instruction)) || metadata->flow_kind != M68K_SIM_FLOW_SEQUENTIAL) break;
    if (candidate_loads_callback_field_to_control_register(c, control_reg, &base_reg, &displacement)) {
      load_candidate = c; break;
    }
    if (record_writes_reg(c, 1U, control_reg)) break;
    cursor = c->offset;
  }
  M68kReceiverValues receiver_slots;
  int receiver_resolved=receiver_control_slots(targets->receivers[section_index],site_candidate,&receiver_slots);
  int legacy_resolved=load_candidate &&
      trace_callback_site_linear_state(relocation_lookup, runtime_addresses, accepted_start, accepted_bytes,
        section_index, section, load_candidate, targets->entry_boundaries[section_index], queue->arena, &load_state) &&
      callback_storage_offset(runtime_addresses, section_index, section, load_candidate, 0U, &load_state, &slot);
  if(!receiver_resolved && !legacy_resolved) return 0;
  /* Store-linked candidates do not establish writer order, future stores or
   * a callee ABI. Keep discovery separate from ordinary proven value flow. */
  trace_state_init_unknown(&unknown_state);
  for (index = 0U; index < targets->count; ++index) {
    const M68kFactsV2CallbackFieldTarget *target = &targets->items[index];
    int matched=legacy_resolved && target->storage_offset==slot;
    if(receiver_resolved) for(uint32_t n=0U;n<receiver_slots.count;++n)
      if(receiver_slots.offsets[n]==target->storage_offset) matched=1;
    if (target->section_index != section_index || !matched) continue;
    if(load_candidate && !receiver_value_not_locally_contradicted(targets->receivers[section_index],
        targets->entry_boundaries[section_index],load_candidate,target->storage_offset,target->target.value)) continue;
    if (enqueue_same_section_control_resolved_target_from_offset(decode, facts, queue, accepted_start, accepted_bytes,
        profile, max_cpu, section_index, site_offset, target->target.value,
        target->has_runtime_address, target->runtime_address, M68K_FACT_CONFIDENCE_TOOL_INFERRED,
        M68K_FACT_CODE_START_REASON_CONTROL_TARGET,
        M68K_CODE_ORIGIN_EVIDENCE_CALLBACK_FIELD_CONTROL_TARGET, &unknown_state) != 0) {
      return -1;
    }
  }
  return 0;
}

static int seed_callback_field_indirect_targets(M68kDecodeIR *decode, const M68kAnalysisPolicy *policy, M68kFactIR *facts,
    const M68kFactsV2RelocationLookup *relocation_lookup, M68kFactsV2WorkQueue *queue,
    const M68kRuntimeAddressSpace *runtime_addresses, Arena *scratch_arena,
    uint8_t **accepted_start, uint8_t **accepted_bytes, M68kFactsV2Profile *profile,
    uint8_t max_cpu,const M68kControlPointerReadProof *source_reads,size_t source_read_count,
    const M68kControlWordSelectorProof *selectors,size_t selector_count,uint32_t *out_seeded_count) {
  ArenaMark mark;
  M68kFactsV2CallbackFieldTargets targets;
  size_t section_index;
  size_t before_queue_cursor;
  if (out_seeded_count != NULL) *out_seeded_count = 0U;
  if (decode == NULL || facts == NULL || relocation_lookup == NULL || queue == NULL ||
      runtime_addresses == NULL || scratch_arena == NULL || accepted_start == NULL ||
      accepted_bytes == NULL || profile == NULL) {
    return -1;
  }
  before_queue_cursor = (uint32_t)queue->count;
  mark = arena_mark(scratch_arena);
  if (collect_callback_field_targets_for_accepted(decode, facts, policy, relocation_lookup, runtime_addresses,
      scratch_arena, accepted_start, accepted_bytes, max_cpu, source_reads, source_read_count, selectors,selector_count,&targets) != 0) {
    arena_rewind(scratch_arena, mark);
    return -1;
  }
  if (targets.count == 0U) {
    arena_rewind(scratch_arena, mark);
    return 0;
  }
  for (section_index = 0U; section_index < decode->section_count; ++section_index) {
    const M68kDecodeSectionIR *section = &decode->sections[section_index];
    size_t candidate_index;
    for (candidate_index = 0U; candidate_index < section->candidate_count; ++candidate_index) {
      const M68kDecodeCandidate *candidate = &section->candidates[candidate_index];
      if (candidate->offset >= section->size || !accepted_start[section_index][candidate->offset]) continue;
      if (candidate_has_decoded_direct_control_target(candidate)) continue;
      if (enqueue_callback_field_indirect_targets(decode, facts, queue, accepted_start, accepted_bytes,
          profile, max_cpu, runtime_addresses, relocation_lookup, &targets, section_index, candidate) != 0) {
        arena_rewind(scratch_arena, mark);
        return -1;
      }
    }
  }
  if (out_seeded_count != NULL && queue->count > before_queue_cursor)
    *out_seeded_count = (uint32_t)(queue->count - before_queue_cursor);
  arena_rewind(scratch_arena, mark);
  return 0;
}

static int enqueue_backward_sliced_indirect_table_targets(M68kDecodeIR *decode, M68kFactIR *facts,
    const M68kFactsV2RelocationLookup *relocation_lookup, M68kFactsV2WorkQueue *queue,
    uint8_t **accepted_start, uint8_t **accepted_bytes, M68kFactsV2Profile *profile,
    uint8_t max_cpu, size_t section_index, const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *site_candidate, const M68kRuntimeAddressSpace *runtime_addresses) {
  enum { BACKWARD_SLICE_LIMIT = 6 };
  const M68kDecodeCandidate *previous[BACKWARD_SLICE_LIMIT];
  const M68kDecodeCandidate *cursor_candidate;
  M68kFactsV2TraceState state;
  M68kFactsV2TraceValue targets;
  M68kFactsV2TableBaseRef base_ref;
  uint32_t cursor;
  uint8_t control_reg = 0U;
  size_t count = 0U;
  size_t candidate_index;
  if (decode == NULL || facts == NULL || queue == NULL || accepted_start == NULL || accepted_bytes == NULL ||
      profile == NULL || section == NULL || site_candidate == NULL || runtime_addresses == NULL ||
      !candidate_indirect_control_address_register(site_candidate, &control_reg)) {
    return 0;
  }
  cursor = site_candidate->offset;
  while (count < BACKWARD_SLICE_LIMIT) {
    cursor_candidate = find_accepted_candidate_ending_at(section, accepted_start[section_index], cursor);
    if (cursor_candidate == NULL) break;
    previous[count++] = cursor_candidate;
    cursor = cursor_candidate->offset;
    if (cursor == 0U) break;
  }
  if (count == 0U) return 0;
  for (candidate_index = 0U; candidate_index < count; ++candidate_index) {
    size_t replay_index;
    size_t gap_index;
    uint8_t dest_reg = 0U;
    uint8_t gap_preserves_control_reg = 1U;
    for (gap_index = 0U; gap_index < candidate_index; ++gap_index) {
      const M68kDecodeCandidate *gap_candidate = previous[gap_index];
      if (!candidate_has_normal_fallthrough(gap_candidate) ||
          candidate_clobbers_address_register(gap_candidate, control_reg)) {
        gap_preserves_control_reg = 0U;
        break;
      }
    }
    if (!gap_preserves_control_reg) break;
    trace_state_init_unknown(&state);
    for (replay_index = count; replay_index > candidate_index + 1U; --replay_index) {
      const M68kDecodeCandidate *candidate = previous[replay_index - 1U];
      M68kFactsV2TraceState next_state;
      if (trace_state_after_candidate(section_index, section, candidate, &state, relocation_lookup, facts,
          runtime_addresses, accepted_start[section_index], accepted_bytes[section_index], &next_state, queue->arena,
          profile) != 0)
        return -1;
      state = next_state;
    }
    trace_value_set_unknown(&targets);
    memset(&base_ref, 0, sizeof(base_ref));
    cursor_candidate = previous[candidate_index];
    if (trace_state_candidate_loads_long_target_table(section, cursor_candidate, &state, runtime_addresses,
        accepted_bytes[section_index], &dest_reg, &targets, &base_ref, profile) && dest_reg == control_reg) {
      if (append_indirect_table_base_runtime_ref(facts, section_index, &base_ref) != 0) return -1;
      return enqueue_target_set_for_indirect_site(decode, facts, queue, accepted_start, accepted_bytes,
        profile, max_cpu, section_index, site_candidate, &targets, runtime_addresses, section);
    }
    if (trace_state_candidate_adds_word_target_table(section, cursor_candidate, &state, runtime_addresses,
        accepted_start[section_index], accepted_bytes[section_index], &dest_reg, &targets, profile) &&
        dest_reg == control_reg) {
      return enqueue_target_set_for_indirect_site(decode, facts, queue, accepted_start, accepted_bytes,
        profile, max_cpu, section_index, site_candidate, &targets, runtime_addresses, section);
    }
  }
  return 0;
}

static int append_indirect_table_base_runtime_ref(M68kFactIR *facts, size_t section_index,
    const M68kFactsV2TableBaseRef *base_ref) {
  int ref_result;
  if (facts == NULL || base_ref == NULL || !base_ref->valid || !base_ref->has_origin ||
      base_ref->origin_section_index != section_index) {
    return 0;
  }
  ref_result = append_runtime_address_ref_fact(facts, section_index, base_ref->origin_offset,
    base_ref->origin_operand_index, base_ref->table_offset, base_ref->base_runtime_address,
    M68K_FACT_CONFIDENCE_TOOL_INFERRED);
  if (ref_result < 0) return -1;
  if (ref_result == 0) return 0;
  if (append_xref_fact(facts, section_index, base_ref->origin_offset, base_ref->table_offset,
      M68K_FACT_CONFIDENCE_TOOL_INFERRED) != 0) {
    return -1;
  }
  if (m68k_fact_ir_append_label_request(facts, section_index, base_ref->table_offset,
      M68K_FACT_CONFIDENCE_TOOL_INFERRED) != 0) {
    return -1;
  }
  return 0;
}

static int append_backward_sliced_indirect_table_targets_for_accepted(M68kDecodeIR *decode, M68kFactIR *facts,
    const M68kFactsV2RelocationLookup *relocation_lookup, M68kFactsV2WorkQueue *queue,
    uint8_t **accepted_start, uint8_t **accepted_bytes, M68kFactsV2Profile *profile,
    uint8_t max_cpu, const M68kRuntimeAddressSpace *runtime_addresses) {
  size_t section_index;
  if (decode == NULL || facts == NULL || relocation_lookup == NULL || queue == NULL || accepted_start == NULL ||
      accepted_bytes == NULL || profile == NULL || runtime_addresses == NULL) {
    return -1;
  }
  for (section_index = 0U; section_index < decode->section_count; ++section_index) {
    const M68kDecodeSectionIR *section = &decode->sections[section_index];
    size_t candidate_index;
    for (candidate_index = 0U; candidate_index < section->candidate_count; ++candidate_index) {
      const M68kDecodeCandidate *candidate = &section->candidates[candidate_index];
      if (candidate->offset >= section->size || accepted_start[section_index][candidate->offset] == 0U)
        continue;
      if (candidate_has_decoded_direct_control_target(candidate)) continue;
      if (enqueue_backward_sliced_indirect_table_targets(decode, facts, relocation_lookup, queue, accepted_start,
          accepted_bytes, profile, max_cpu, section_index, section, candidate, runtime_addresses) != 0) {
        return -1;
      }
    }
  }
  return 0;
}

static int enqueue_relocated_control_target(M68kDecodeIR *decode, M68kFactIR *facts,
    const M68kFactsV2RelocationLookup *relocation_lookup, M68kFactsV2WorkQueue *queue,
    uint8_t **accepted_start, uint8_t **accepted_bytes,
    M68kFactsV2Profile *profile, uint8_t max_cpu, size_t source_section_index,
    const M68kDecodeCandidate *candidate) {
  uint32_t offset;
  uint32_t end;
  if (decode == NULL || facts == NULL || queue == NULL || accepted_start == NULL || accepted_bytes == NULL ||
      profile == NULL || candidate == NULL || !candidate_can_have_relocated_control_target(candidate)) {
    return 0;
  }
  end = candidate->offset + candidate->byte_count;
  for (offset = candidate->offset + 2U; offset < end; ++offset) {
    const M68kFact *relocation = relocation_lookup_ref_at(relocation_lookup, facts, source_section_index, offset);
    const M68kDecodeSectionIR *target_section;
    const M68kDecodeCandidate *target_candidate = NULL;
    size_t operand_index = 0U;
    if (relocation == NULL) continue;
    if (!find_unique_relocation_operand(candidate, relocation, &operand_index)) continue;
    if (!candidate_operand_is_direct_control_transfer(candidate, operand_index)) continue;
    if (relocation->target_section_index >= decode->section_count) continue;
    target_section = &decode->sections[relocation->target_section_index];
    if (target_section->kind != M68K_SECTION_CODE) continue;
    if (relocation->target_offset >= target_section->size || (relocation->target_offset & 1U) != 0U) continue;
    if (accepted_start[relocation->target_section_index][relocation->target_offset]) continue;
    if (accepted_offset_is_interior(target_section, accepted_start[relocation->target_section_index],
        accepted_bytes[relocation->target_section_index], relocation->target_offset)) {
      if (append_violation_fact(facts, source_section_index, candidate->offset, relocation->target_offset) != 0)
        return -1;
      continue;
    }
    if (m68k_decode_ir_ensure_candidate_at(decode, relocation->target_section_index, relocation->target_offset,
        max_cpu, &target_candidate, m68k_diag_sink(NULL)) != 0) return -1;
    if (target_candidate == NULL) continue;
    if (append_cross_section_xref_fact(facts, source_section_index, candidate->offset,
        relocation->target_section_index, relocation->target_offset, M68K_FACT_CONFIDENCE_TOOL_INFERRED) != 0)
      return -1;
    if (enqueue_code_start_runtime_evidence_ex(facts, queue, profile, relocation->target_section_index,
        relocation->target_offset,
        M68K_FACT_CONFIDENCE_TOOL_INFERRED, M68K_FACT_CODE_START_REASON_CONTROL_TARGET,
        M68K_CODE_ORIGIN_EVIDENCE_RELOCATION_CONTROL_TARGET, source_section_index, candidate->offset,
        0U, 0U, NULL, 0U) != 0) return -1;
  }
  return 0;
}

static int candidate_is_nonfallthrough_jump_template(const M68kDecodeCandidate *candidate) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  if (candidate == NULL || m68k_decode_candidate_to_instruction(candidate, &instruction) != 0) return 0;
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  return metadata != NULL && metadata->flow_kind == M68K_SIM_FLOW_JUMP && metadata->flow_conditional == 0U;
}

static int candidate_relocated_jump_template_target(M68kDecodeIR *decode, M68kFactIR *facts,
    const M68kFactsV2RelocationLookup *relocation_lookup, uint8_t **accepted_start, uint8_t **accepted_bytes,
    uint8_t max_cpu, size_t section_index, const M68kDecodeCandidate *candidate,
    size_t *out_target_section_index, uint32_t *out_target_offset) {
  uint32_t cursor;
  uint32_t end;
  if (out_target_section_index != NULL) *out_target_section_index = 0U;
  if (out_target_offset != NULL) *out_target_offset = 0U;
  if (decode == NULL || facts == NULL || relocation_lookup == NULL || candidate == NULL ||
      out_target_section_index == NULL || out_target_offset == NULL || section_index >= decode->section_count ||
      candidate->byte_count > UINT32_MAX - candidate->offset || !candidate_is_nonfallthrough_jump_template(candidate)) {
    return 0;
  }
  end = candidate->offset + candidate->byte_count;
  for (cursor = candidate->offset; cursor < end; ++cursor) {
    const M68kFact *relocation = relocation_lookup_ref_at(relocation_lookup, facts, section_index, cursor);
    const M68kDecodeSectionIR *target_section;
    const M68kDecodeCandidate *target_candidate = NULL;
    if (relocation == NULL || relocation->size != 4U || relocation->target_section_index >= decode->section_count)
      continue;
    target_section = &decode->sections[relocation->target_section_index];
    if (target_section->kind != M68K_SECTION_CODE ||
        relocation->target_offset >= target_section->size || (relocation->target_offset & 1U) != 0U) {
      continue;
    }
    if (accepted_start != NULL && accepted_bytes != NULL &&
        accepted_start[relocation->target_section_index] != NULL &&
        accepted_bytes[relocation->target_section_index] != NULL &&
        accepted_offset_is_interior(target_section, accepted_start[relocation->target_section_index],
          accepted_bytes[relocation->target_section_index], relocation->target_offset)) {
      continue;
    }
    if (m68k_decode_ir_ensure_candidate_at(decode, relocation->target_section_index, relocation->target_offset,
        max_cpu, &target_candidate, m68k_diag_sink(NULL)) != 0) {
      return -1;
    }
    if (target_candidate == NULL) continue;
    *out_target_section_index = relocation->target_section_index;
    *out_target_offset = relocation->target_offset;
    return 1;
  }
  return 0;
}

static int relocation_ref_is_valid_jump_template(M68kDecodeIR *decode, M68kFactIR *facts,
    const M68kFactsV2RelocationLookup *relocation_lookup, uint8_t **accepted_start, uint8_t **accepted_bytes,
    uint8_t max_cpu, const M68kFact *relocation, const M68kDecodeCandidate **out_candidate,
    size_t *out_target_section_index, uint32_t *out_target_offset) {
  const M68kDecodeSectionIR *section;
  uint32_t lower;
  uint32_t start;
  uint32_t fixup_end;
  if (out_candidate != NULL) *out_candidate = NULL;
  if (out_target_section_index != NULL) *out_target_section_index = 0U;
  if (out_target_offset != NULL) *out_target_offset = 0U;
  if (decode == NULL || facts == NULL || relocation_lookup == NULL || accepted_start == NULL ||
      accepted_bytes == NULL || relocation == NULL || out_candidate == NULL ||
      relocation->kind != M68K_FACT_RELOCATION_REF || relocation->section_index >= decode->section_count ||
      relocation->size == 0U || relocation->offset > UINT32_MAX - relocation->size) {
    return 0;
  }
  section = &decode->sections[relocation->section_index];
  fixup_end = relocation->offset + relocation->size;
  if (relocation->offset >= section->size || fixup_end > section->size ||
      accepted_start[relocation->section_index] == NULL || accepted_bytes[relocation->section_index] == NULL) {
    return 0;
  }
  lower = relocation->offset > M68K_STATEMENT_SOURCE_BYTES_MAX
    ? relocation->offset - M68K_STATEMENT_SOURCE_BYTES_MAX
    : 0U;
  for (start = lower; start <= relocation->offset; ++start) {
    const M68kDecodeCandidate *candidate = NULL;
    size_t target_section_index = 0U;
    uint32_t target_offset = 0U;
    int target_result;
    if (m68k_decode_ir_ensure_candidate_at(decode, relocation->section_index, start, max_cpu,
        &candidate, m68k_diag_sink(NULL)) != 0) {
      return -1;
    }
    if (candidate == NULL || candidate->offset > relocation->offset ||
        candidate->byte_count < relocation->size || candidate->offset > UINT32_MAX - candidate->byte_count ||
        candidate->offset + candidate->byte_count < fixup_end ||
        accepted_range_has_code_byte_local(accepted_bytes[relocation->section_index], section->size,
          candidate->offset, candidate->byte_count) ||
        accepted_offset_is_interior(section, accepted_start[relocation->section_index],
          accepted_bytes[relocation->section_index], candidate->offset)) {
      continue;
    }
    target_result = candidate_relocated_jump_template_target(decode, facts, relocation_lookup, accepted_start,
      accepted_bytes, max_cpu, relocation->section_index, candidate, &target_section_index, &target_offset);
    if (target_result < 0) return -1;
    if (target_result == 0) continue;
    *out_candidate = candidate;
    if (out_target_section_index != NULL) *out_target_section_index = target_section_index;
    if (out_target_offset != NULL) *out_target_offset = target_offset;
    return 1;
  }
  return 0;
}

static int candidate_has_nearby_relocated_jump_template(M68kDecodeIR *decode, M68kFactIR *facts,
    const M68kFactsV2RelocationLookup *relocation_lookup, uint8_t **accepted_start, uint8_t **accepted_bytes,
    uint8_t max_cpu, size_t section_index, const M68kDecodeCandidate *candidate) {
  const uint32_t scan_window = 128U;
  size_t fact_index;
  uint32_t lower;
  uint32_t upper;
  if (facts == NULL || candidate == NULL) return 0;
  lower = candidate->offset > scan_window ? candidate->offset - scan_window : 0U;
  upper = candidate->offset <= UINT32_MAX - scan_window ? candidate->offset + scan_window : UINT32_MAX;
  for (fact_index = 0U; fact_index < facts->fact_count; ++fact_index) {
    const M68kFact *relocation = &facts->facts[fact_index];
    const M68kDecodeCandidate *other = NULL;
    int valid;
    if (relocation->kind != M68K_FACT_RELOCATION_REF || relocation->section_index != section_index ||
        relocation->offset < lower || relocation->offset > upper) {
      continue;
    }
    valid = relocation_ref_is_valid_jump_template(decode, facts, relocation_lookup, accepted_start,
      accepted_bytes, max_cpu, relocation, &other, NULL, NULL);
    if (valid < 0) return -1;
    if (valid == 0 || other == NULL || other->offset == candidate->offset) continue;
    return 1;
  }
  return 0;
}

static int seed_relocation_backed_jump_template_tables(M68kDecodeIR *decode, M68kFactIR *facts,
    const M68kFactsV2RelocationLookup *relocation_lookup, M68kFactsV2WorkQueue *queue,
    uint8_t **accepted_start, uint8_t **accepted_bytes, M68kFactsV2Profile *profile, uint8_t max_cpu) {
  size_t fact_index;
  if (decode == NULL || facts == NULL || relocation_lookup == NULL || queue == NULL ||
      accepted_start == NULL || accepted_bytes == NULL || profile == NULL) {
    return -1;
  }
  for (fact_index = 0U; fact_index < facts->fact_count; ++fact_index) {
    const M68kFact *relocation = &facts->facts[fact_index];
    const M68kDecodeCandidate *candidate = NULL;
    size_t target_section_index = 0U;
    uint32_t target_offset = 0U;
    int valid;
    valid = relocation_ref_is_valid_jump_template(decode, facts, relocation_lookup, accepted_start,
      accepted_bytes, max_cpu, relocation, &candidate, &target_section_index, &target_offset);
    if (valid < 0) return -1;
    if (valid == 0 || candidate == NULL) continue;
    if (accepted_start[relocation->section_index][candidate->offset]) continue;
    valid = candidate_has_nearby_relocated_jump_template(decode, facts, relocation_lookup, accepted_start,
      accepted_bytes, max_cpu, relocation->section_index, candidate);
    if (valid < 0) return -1;
    if (valid == 0) continue;
    if (target_section_index == relocation->section_index &&
        !candidate_target_has_existing_code_proof(facts, &decode->sections[target_section_index],
          accepted_start[target_section_index], target_offset)) {
      continue;
    }
    if (enqueue_code_start_runtime_evidence_ex(facts, queue, profile, relocation->section_index,
        candidate->offset,
        M68K_FACT_CONFIDENCE_TOOL_INFERRED, M68K_FACT_CODE_START_REASON_CONTROL_TARGET,
        M68K_CODE_ORIGIN_EVIDENCE_RELOCATION_CONTROL_TARGET, relocation->section_index, candidate->offset,
        0U, 0U, NULL, 0U) != 0) {
      return -1;
    }
    if (target_section_index < decode->section_count && target_offset < decode->sections[target_section_index].size &&
        accepted_start[target_section_index] != NULL && !accepted_start[target_section_index][target_offset] &&
        !accepted_offset_is_interior(&decode->sections[target_section_index], accepted_start[target_section_index],
          accepted_bytes[target_section_index], target_offset) &&
        enqueue_code_start_runtime_evidence_ex(facts, queue, profile, target_section_index, target_offset,
          M68K_FACT_CONFIDENCE_TOOL_INFERRED, M68K_FACT_CODE_START_REASON_CONTROL_TARGET,
          M68K_CODE_ORIGIN_EVIDENCE_RELOCATION_CONTROL_TARGET, relocation->section_index, candidate->offset,
          0U, 0U, NULL, 0U) != 0) {
      return -1;
    }
  }
  return 0;
}

static int append_relocation_anchor_fact(M68kFactIR *facts, const M68kFixup *fixup,
    const M68kFactsV2RelocationFailure *anchor) {
  M68kFact fact;
  if (facts == NULL || fixup == NULL || anchor == NULL) return -1;
  memset(&fact, 0, sizeof(fact));
  fact.kind = M68K_FACT_RELOCATION_ANCHOR;
  fact.confidence = M68K_FACT_CONFIDENCE_REQUIRED;
  fact.section_index = fixup->section_index;
  fact.offset = fixup->offset;
  fact.target_section_index = fixup->target_section_index;
  fact.target_offset = anchor->raw_value;
  fact.target_addend = anchor->computed_target;
  fact.size = fixup_width_bytes_local(fixup);
  fact.platform_record_kind = anchor->platform_record_kind;
  fact.anchor_kind = anchor->anchor_kind;
  return m68k_fact_ir_append(facts, &fact);
}

static int mark_accepted_bytes(uint8_t *accepted_bytes, const M68kDecodeCandidate *candidate,
    uint32_t section_size) {
  uint32_t index;
  if (accepted_bytes == NULL || candidate == NULL || candidate->offset + candidate->byte_count > section_size)
    return -1;
  for (index = 0U; index < candidate->byte_count; ++index) accepted_bytes[candidate->offset + index] = 1U;
  return 0;
}

static int candidate_overlaps_accepted_bytes(const uint8_t *accepted_bytes,
    const M68kDecodeCandidate *candidate, uint32_t section_size) {
  uint32_t index;
  if (accepted_bytes == NULL || candidate == NULL || candidate->offset + candidate->byte_count > section_size)
    return 1;
  for (index = 0U; index < candidate->byte_count; ++index) {
    if (accepted_bytes[candidate->offset + index] != 0U) return 1;
  }
  return 0;
}

static const M68kFact *find_accepted_code_fact(const M68kFactIR *facts, size_t section_index,
    uint32_t offset) {
  size_t fact_index;
  if (facts == NULL) return NULL;
  for (fact_index = facts->fact_count; fact_index > 0U; --fact_index) {
    const M68kFact *fact = &facts->facts[fact_index - 1U];
    if (fact->kind == M68K_FACT_CODE_ACCEPTED && fact->section_index == section_index &&
        fact->offset == offset) {
      return fact;
    }
  }
  return NULL;
}

static void clear_accepted_candidate(uint8_t *accepted_start, uint8_t *accepted_bytes,
    const M68kDecodeCandidate *candidate, uint32_t *accepted_count) {
  uint32_t byte_index;
  if (accepted_start == NULL || accepted_bytes == NULL || candidate == NULL) return;
  if (!accepted_start[candidate->offset]) return;
  accepted_start[candidate->offset] = 0U;
  for (byte_index = 0U; byte_index < candidate->byte_count; ++byte_index)
    accepted_bytes[candidate->offset + byte_index] = 0U;
  if (accepted_count != NULL && *accepted_count != 0U) --*accepted_count;
}

typedef struct M68kAcceptedReachabilityNode {
  size_t section_index;
  uint32_t offset;
} M68kAcceptedReachabilityNode;

typedef struct M68kAcceptedReachabilityQueue {
  M68kAcceptedReachabilityNode *items;
  size_t count;
  size_t capacity;
  size_t cursor;
} M68kAcceptedReachabilityQueue;

static int code_start_reason_is_executable_seed(uint32_t reason) {
  switch (reason) {
    case M68K_FACT_CODE_START_REASON_SECTION_ENTRY:
    case M68K_FACT_CODE_START_REASON_POLICY_ENTRY_OFFSET:
    case M68K_FACT_CODE_START_REASON_POLICY_ENTRY_POINT:
    case M68K_FACT_CODE_START_REASON_CONTROL_TARGET:
    case M68K_FACT_CODE_START_REASON_INLINE_RESUME:
    case M68K_FACT_CODE_START_REASON_RUNTIME_VIEW_ENTRY:
    case M68K_FACT_CODE_START_REASON_LINKAGE_API_ENTRY:
    case M68K_FACT_CODE_START_REASON_PLATFORM_LOADSEG_ENTRY:
    case M68K_FACT_CODE_START_REASON_STACK_CONTINUATION:
    case M68K_FACT_CODE_START_REASON_BOUNDARY_API_ENTRY:
      return 1;
    default:
      return 0;
  }
}

static int accepted_reachability_enqueue(Arena *arena, M68kAcceptedReachabilityQueue *queue,
    uint8_t **reachable_start, uint8_t **accepted_start, const M68kDecodeIR *decode,
    size_t section_index, uint32_t offset) {
  if (arena == NULL || queue == NULL || reachable_start == NULL || accepted_start == NULL || decode == NULL ||
      section_index >= decode->section_count || offset >= decode->sections[section_index].size ||
      accepted_start[section_index] == NULL || reachable_start[section_index] == NULL ||
      accepted_start[section_index][offset] == 0U || reachable_start[section_index][offset] != 0U) {
    return 0;
  }
  if (queue->count == queue->capacity) {
    size_t next_capacity = queue->capacity != 0U ? queue->capacity * 2U : 64U;
    size_t old_size = queue->capacity * sizeof(*queue->items);
    size_t new_size = next_capacity * sizeof(*queue->items);
    M68kAcceptedReachabilityNode *grown =
      (M68kAcceptedReachabilityNode *)arena_realloc_copy(arena, queue->items, old_size, new_size);
    if (grown == NULL) return -1;
    queue->items = grown;
    queue->capacity = next_capacity;
  }
  reachable_start[section_index][offset] = 1U;
  queue->items[queue->count].section_index = section_index;
  queue->items[queue->count].offset = offset;
  ++queue->count;
  return 0;
}

static int prune_unqualified_accepted_code(M68kDecodeIR *decode, const M68kFactIR *facts,
    uint8_t **accepted_start, uint8_t **accepted_bytes, uint32_t *accepted_count, Arena *arena, uint8_t max_cpu) {
  ArenaMark mark;
  uint8_t **reachable_start;
  M68kAcceptedReachabilityQueue queue;
  size_t section_index;
  size_t fact_index;
  if (decode == NULL || facts == NULL || accepted_start == NULL || accepted_bytes == NULL || arena == NULL)
    return -1;
  mark = arena_mark(arena);
  memset(&queue, 0, sizeof(queue));
  reachable_start = (uint8_t **)arena_calloc(arena, decode->section_count != 0U ? decode->section_count : 1U,
    sizeof(*reachable_start));
  if (reachable_start == NULL) goto fail;
  for (section_index = 0U; section_index < decode->section_count; ++section_index) {
    uint32_t section_size = decode->sections[section_index].size;
    reachable_start[section_index] = (uint8_t *)arena_calloc(arena, section_size != 0U ? section_size : 1U, 1U);
    if (reachable_start[section_index] == NULL) goto fail;
  }
  for (fact_index = 0U; fact_index < facts->fact_count; ++fact_index) {
    const M68kFact *fact = &facts->facts[fact_index];
    if ((fact->kind != M68K_FACT_CODE_ACCEPTED && fact->kind != M68K_FACT_CODE_START) ||
        !code_start_reason_is_executable_seed(fact->reason)) {
      continue;
    }
    if (accepted_reachability_enqueue(arena, &queue, reachable_start, accepted_start, decode,
        fact->section_index, fact->offset) != 0) {
      goto fail;
    }
  }
  while (queue.cursor < queue.count) {
    M68kAcceptedReachabilityNode node = queue.items[queue.cursor++];
    const M68kDecodeSectionIR *section;
    const M68kDecodeCandidate *candidate = NULL;
    size_t target_index;
    if (node.section_index >= decode->section_count) continue;
    section = &decode->sections[node.section_index];
    if (node.offset >= section->size || accepted_start[node.section_index][node.offset] == 0U) continue;
    if (m68k_decode_ir_ensure_candidate_at(decode, node.section_index, node.offset, max_cpu, &candidate,
        m68k_diag_sink(NULL)) != 0) {
      goto fail;
    }
    if (candidate == NULL) continue;
    for (target_index = 0U; target_index < candidate->target_count; ++target_index) {
      const M68kDecodeTarget *target = &candidate->targets[target_index];
      if (!target->has_section || target->kind == M68K_DECODE_TARGET_DATA) continue;
      if (accepted_reachability_enqueue(arena, &queue, reachable_start, accepted_start, decode,
          target->section_index, target->offset) != 0) {
        goto fail;
      }
    }
    if (candidate_has_normal_fallthrough(candidate) &&
        candidate->byte_count <= UINT32_MAX - candidate->offset) {
      uint32_t fallthrough = candidate->offset + candidate->byte_count;
      if (accepted_reachability_enqueue(arena, &queue, reachable_start, accepted_start, decode,
          node.section_index, fallthrough) != 0) {
        goto fail;
      }
    }
  }
  for (section_index = 0U; section_index < decode->section_count; ++section_index) {
    const M68kDecodeSectionIR *section = &decode->sections[section_index];
    uint32_t offset;
    if (accepted_start[section_index] == NULL || accepted_bytes[section_index] == NULL) continue;
    for (offset = 0U; offset < section->size; ++offset) {
      const M68kDecodeCandidate *candidate = NULL;
      if (accepted_start[section_index][offset] == 0U || reachable_start[section_index][offset] != 0U) continue;
      if (m68k_decode_ir_ensure_candidate_at(decode, section_index, offset, max_cpu, &candidate,
          m68k_diag_sink(NULL)) != 0) {
        goto fail;
      }
      if (candidate != NULL) {
        clear_accepted_candidate(accepted_start[section_index], accepted_bytes[section_index], candidate,
          accepted_count);
      } else {
        accepted_start[section_index][offset] = 0U;
        accepted_bytes[section_index][offset] = 0U;
        if (offset + 1U < section->size) accepted_bytes[section_index][offset + 1U] = 0U;
        if (accepted_count != NULL && *accepted_count != 0U) --*accepted_count;
      }
    }
  }
  arena_rewind(arena, mark);
  return 0;

fail:
  arena_rewind(arena, mark);
  return -1;
}

static int definition_direct_control(const M68kDecodeCandidate *candidate);
static int definition_control_fact_supported(const M68kFact *f);
static int definition_control_edge_proved(const M68kFact *,const M68kDecodeIR *,const M68kRuntimeAddressSpace *);

/* In-place heapsort: no libc qsort scratch allocation hidden from ownership. */
static uint64_t control_points_sort(uint64_t *points,size_t count) {
  uint64_t comparisons=0;
  for(size_t step=count/2+count;step>0;step--) {
    size_t root,end;
    if(step>count) {root=step-count-1;end=count;}
    else {
      end=step;
      if(end==count)continue;
      uint64_t swap=points[0];points[0]=points[end];points[end]=swap;root=0;
    }
    uint64_t value=points[root];
    while(root<end/2) {
      size_t child=2*root+1;
      if(child+1<end) {++comparisons;if(points[child]<points[child+1])++child;}
      ++comparisons;if(value>=points[child])break;
      points[root]=points[child];root=child;
    }
    points[root]=value;
  }
  return comparisons;
}
static void record_control_graph(M68kFactsV2Profile *p,const M68kControlGraphWork *w) {
  M68kControlGraphWork *d=&p->control_graph;
#define CONTROL_ADD(field) d->field+=w->field
  CONTROL_ADD(nodes);CONTROL_ADD(edges);CONTROL_ADD(roots);CONTROL_ADD(fact_visits);CONTROL_ADD(lookup_steps);
  CONTROL_ADD(visited_nodes);CONTROL_ADD(visited_edges);CONTROL_ADD(allocation_calls);CONTROL_ADD(requested_bytes);
  CONTROL_ADD(copied_bytes);CONTROL_ADD(initialized_bytes);
#undef CONTROL_ADD
  if(w->reserved_peak_bytes>d->reserved_peak_bytes)d->reserved_peak_bytes=w->reserved_peak_bytes;
  if(w->live_peak_bytes>d->live_peak_bytes)d->live_peak_bytes=w->live_peak_bytes;
}
/* This is a transient index over the canonical accepted facts, not another
 * source of accepted code. Stable point IDs survive traversal/order changes;
 * CSR slots and scratch exist only for this native call. Root contributions
 * remain explicit, and shared/cyclic reachability is recomputed as a union,
 * never withdrawn by a guessed single producer or a reference count. */
static int direct_control_graph(M68kDecodeIR *decode,const M68kObject *object,const M68kFactIR *facts,
    const M68kRuntimeAddressSpace *runtime,uint8_t **starts,uint8_t **bytes,uint32_t *accepted_count,
    M68kFactsV2Profile *profile,int validate_only) {
  if(decode->section_count!=1 || object->fixup_count || object->symbol_count || facts->relative_dispatch_count)return 1;
  for(size_t n=0;n<facts->fact_count;n++) {
    ++profile->control_graph.fact_visits;
    if(!definition_control_fact_supported(facts->facts+n) || !definition_control_edge_proved(facts->facts+n,decode,runtime))return 1;
  }
  size_t count=0;const M68kDecodeSectionIR *section=decode->sections;
  for(size_t n=0;n<section->candidate_count;n++) {
    const M68kDecodeCandidate *c=section->candidates+n;M68kInstructionIR ins;
    if(!starts[0][c->offset])continue;
    if(m68k_decode_candidate_to_instruction(c,&ins))return 1;
    const M68kSimFormMetadata *m=m68k_sim_metadata_for_instruction(&ins);
    if(!m || ((m->flow_kind==M68K_SIM_FLOW_CALL || m->flow_kind==M68K_SIM_FLOW_JUMP) && !definition_direct_control(c)))return 1;
    ++count;
  }
  if(count>SIZE_MAX/sizeof(uint64_t))return -1;
  uint64_t *points=malloc((count?count:1)*sizeof(*points));if(!points)return -1;
  size_t at=0;
  for(size_t n=0;n<section->candidate_count;n++)if(starts[0][section->candidates[n].offset])points[at++]=section->candidates[n].offset;
  profile->control_graph_sort_comparisons+=control_points_sort(points,count);
  M68kControlGraph graph={0};M68kControlWalk walk={0};
  int status=m68k_control_graph_build(&graph,points,count,facts->facts,facts->fact_count);++profile->control_graph_builds;
  graph.work.allocation_calls++;graph.work.requested_bytes+=(count?count:1)*sizeof(*points);
  graph.work.reserved_peak_bytes+=(count?count:1)*sizeof(*points);
  graph.work.live_peak_bytes+=(count?count:1)*sizeof(*points);
  free(points);
  if(status)goto done;
  if(m68k_control_graph_walk(&graph,NULL,0,&walk)) {status=-1;goto done;}
  if(validate_only) {if(walk.count!=count)status=-1;goto done;}
  for(size_t n=0;n<count;n++)if(!walk.reachable[n]) {
    const M68kDecodeCandidate *c=m68k_decode_ir_find_candidate_at_offset(section,(uint32_t)graph.points[n]);
    if(!c) {status=-1;goto done;}
    clear_accepted_candidate(starts[0],bytes[0],c,accepted_count);
  }
done:
  /* Old counter now reports actual traversed provenance edges, not all facts
   * rescanned per visited instruction. Build/validation reads remain separate. */
  if(validate_only)profile->control_root_provenance_edge_reads+=graph.work.visited_edges;
  record_control_graph(profile,&graph.work);
  m68k_control_walk_destroy(&walk);m68k_control_graph_destroy(&graph);return status;
}
static int prune_unreachable_accepted_code(M68kDecodeIR *decode,const M68kObject *object,const M68kFactIR *facts,
    const M68kRuntimeAddressSpace *runtime,uint8_t **starts,uint8_t **bytes,uint32_t *count,Arena *arena,
    uint8_t cpu,M68kFactsV2Profile *profile) {
  int result=direct_control_graph(decode,object,facts,runtime,starts,bytes,count,profile,0);
  if(result!=1)return result;
  /* Unknown/relocated producer classes have not acquired this closed contract.
   * Keep their existing broad admission behavior; imported unknowns still refuse. */
  return prune_unqualified_accepted_code(decode,facts,starts,bytes,count,arena,cpu);
}

static int fallthrough_candidate_should_replace_overlap(const M68kFactIR *facts,
    const M68kFactsV2WorkItem *item, const M68kDecodeCandidate *candidate,
    const M68kDecodeCandidate *existing) {
  const M68kFact *existing_fact;
  if (facts == NULL || item == NULL || candidate == NULL || existing == NULL) return 0;
  if (item->reason != M68K_FACT_CODE_START_REASON_FALLTHROUGH) return 0;
  if (candidate->offset >= existing->offset) return 0;
  if (candidate->target_cpu > existing->target_cpu) return 0;
  existing_fact = find_accepted_code_fact(facts, item->section_index, existing->offset);
  if (existing_fact == NULL) return 0;
  if (existing_fact->confidence >= M68K_FACT_CONFIDENCE_REQUIRED) return 0;
  return existing_fact->reason == M68K_FACT_CODE_START_REASON_CONTROL_TARGET;
}

static int replace_overlapping_inferred_targets_if_preferred(M68kFactIR *facts,
    const M68kFactsV2WorkItem *item, const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *candidate, uint8_t **accepted_start, uint8_t **accepted_bytes,
    uint32_t *accepted_count) {
  uint32_t offset;
  uint32_t end;
  int replaced = 0;
  if (facts == NULL || item == NULL || section == NULL || candidate == NULL || accepted_start == NULL ||
      accepted_bytes == NULL || accepted_count == NULL) {
    return 0;
  }
  if (candidate->offset > section->size || candidate->byte_count > section->size - candidate->offset)
    return 0;
  end = candidate->offset + candidate->byte_count;
  for (offset = candidate->offset; offset < end; ++offset) {
    const M68kDecodeCandidate *existing;
    if (accepted_start[item->section_index][offset] == 0U) continue;
    existing = m68k_decode_ir_find_candidate_at_offset(section, offset);
    if (existing == NULL) return 0;
    if (!fallthrough_candidate_should_replace_overlap(facts, item, candidate, existing)) return 0;
  }
  for (offset = candidate->offset; offset < end; ++offset) {
    const M68kDecodeCandidate *existing;
    if (accepted_start[item->section_index][offset] == 0U) continue;
    existing = m68k_decode_ir_find_candidate_at_offset(section, offset);
    if (existing == NULL) return -1;
    clear_accepted_candidate(accepted_start[item->section_index], accepted_bytes[item->section_index],
      existing, accepted_count);
    replaced = 1;
  }
  return replaced;
}

static int rebuild_accepted_bytes_from_starts(const M68kDecodeIR *decode, uint8_t **accepted_start,
    uint8_t **accepted_bytes, uint32_t *out_accepted_count) {
  size_t section_index;
  uint32_t accepted_count = 0U;
  if (decode == NULL || accepted_start == NULL || accepted_bytes == NULL || out_accepted_count == NULL)
    return -1;
  for (section_index = 0U; section_index < decode->section_count; ++section_index) {
    const M68kDecodeSectionIR *section = &decode->sections[section_index];
    size_t candidate_index;
    if (accepted_bytes[section_index] == NULL || accepted_start[section_index] == NULL) return -1;
    memset(accepted_bytes[section_index], 0, section->size);
    for (candidate_index = 0U; candidate_index < section->candidate_count; ++candidate_index) {
      const M68kDecodeCandidate *candidate = &section->candidates[candidate_index];
      if (!accepted_start[section_index][candidate->offset]) continue;
      if (candidate_overlaps_accepted_bytes(accepted_bytes[section_index], candidate, section->size)) return -1;
      if (mark_accepted_bytes(accepted_bytes[section_index], candidate, section->size) != 0) return -1;
      ++accepted_count;
    }
  }
  *out_accepted_count = accepted_count;
  return 0;
}

static int candidate_reencodes_exactly(const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *candidate) {
  M68kInstructionIR instruction;
  M68kIrEncodeResult encoded;
  uint8_t encoded_bytes[32];
  if (section == NULL || candidate == NULL || candidate->byte_count > sizeof(encoded_bytes)) return 0;
  if (candidate->offset > section->size || candidate->byte_count > section->size - candidate->offset) return 0;
  if (m68k_decode_candidate_to_instruction(candidate, &instruction) != 0) return 0;
  encoded = m68k_ir_encode_one(&instruction, encoded_bytes, sizeof(encoded_bytes), m68k_diag_sink(NULL));
  return encoded.byte_count == candidate->byte_count &&
    memcmp(encoded_bytes, section->data + candidate->offset, candidate->byte_count) == 0;
}

static int operand_has_reserved_full_extension(const M68kAsmOperandValue *operand) {
  if (operand == NULL) return 0;
  if (operand->full_ext_base_disp_size != M68K_ASM_FULL_EXT_BD_RESERVED) return 0;
  if (operand->full_ext_base_suppress == 0U && operand->full_ext_index_suppress == 0U &&
      operand->full_ext_outer_disp_size == 0U && operand->full_ext_iis == 0U) {
    return 0;
  }
  return facts_v2_asm_operand_is_indexed_or_pc_indexed(operand);
}

static int candidate_has_reserved_full_extension(const M68kDecodeCandidate *candidate) {
  size_t operand_index;
  if (candidate == NULL) return 0;
  for (operand_index = 0U; operand_index < candidate->operand_count; ++operand_index) {
    if (candidate->operand_kinds[operand_index] != M68K_ASM_OPERAND_EA &&
        candidate->operand_kinds[operand_index] != M68K_ASM_OPERAND_BF_EA) {
      continue;
    }
    if (operand_has_reserved_full_extension(&candidate->operands[operand_index])) return 1;
  }
  return 0;
}

static void facts_v2_record_required_instruction_failure(M68kFactsV2Profile *profile,
    const M68kFactsV2WorkItem *item) {
  if (profile == NULL || item == NULL) return;
  if (profile->required_instruction_failures == 0U) {
    profile->first_required_instruction_failure_section = (uint32_t)item->section_index;
    profile->first_required_instruction_failure_offset = item->offset;
    profile->first_required_instruction_failure_reason = item->reason;
    profile->first_required_instruction_failure_source_section = (uint32_t)item->source_section_index;
    profile->first_required_instruction_failure_source_offset = item->source_offset;
  }
  ++profile->required_instruction_failures;
}

static int reject_or_demote_unsafe_candidate(M68kFactIR *facts, const M68kFactsV2WorkItem *item,
    M68kFactsV2Profile *profile) {
  if (facts == NULL || item == NULL || profile == NULL) return -1;
  if (append_violation_fact_with_reason(facts, item->section_index, item->offset, item->offset,
      item->reason, item->source_section_index, item->source_offset) != 0) return -1;
  if (item->confidence >= M68K_FACT_CONFIDENCE_REQUIRED) {
    facts_v2_record_required_instruction_failure(profile, item);
    return 0;
  }
  if (profile->unsupported_instruction_demotes == 0U) {
    profile->first_unsupported_instruction_demote_section = (uint32_t)item->section_index;
    profile->first_unsupported_instruction_demote_offset = item->offset;
    profile->first_unsupported_instruction_demote_reason = item->reason;
    profile->first_unsupported_instruction_demote_source_section = (uint32_t)item->source_section_index;
    profile->first_unsupported_instruction_demote_source_offset = item->source_offset;
  }
  ++profile->unsupported_instruction_demotes;
  return 1;
}

/* A source-only root is not a runtime entry. It can nevertheless bind a direct
 * absolute edge when one policy view covers both endpoints and every active
 * view agrees. Rejected copy candidates are diagnostics, not aliases. Do not
 * use the smallest-range runtime heuristic for this proof. Accepted discovered
 * aliases of either endpoint make the unphased binding ambiguous. */
static const char *source_control_binding(const M68kRuntimeAddressSpace *space,
    size_t section_index, uint32_t source_offset, uint32_t address, uint32_t *out_offset) {
  size_t i;
  uint32_t bias = 0U, target = 0U;
  int found = 0;
  for (i = 0U; i < space->count; ++i) {
    const M68kRuntimeAddressRange *r = &space->ranges[i];
    uint32_t delta;
    if (r->section_index != section_index || r->kind != M68K_FACT_RUNTIME_RANGE_KIND_POLICY ||
        source_offset < r->source_offset || source_offset - r->source_offset >= r->size ||
        address < r->runtime_address || (delta = address - r->runtime_address) >= r->size) continue;
    if (found && (bias != r->runtime_address - r->source_offset || target != r->source_offset + delta))
      return "ambiguous policy binding";
    bias = r->runtime_address - r->source_offset;
    target = r->source_offset + delta;
    found = 1;
  }
  if (!found) return "no policy view covers both endpoints";
  for (i = 0U; i < space->count; ++i) {
    const M68kRuntimeAddressRange *r = &space->ranges[i];
    if (r->section_index != section_index ||
        r->kind == M68K_FACT_RUNTIME_RANGE_KIND_CONFLICTING_DISCOVERED_COPY) continue;
    if ((source_offset >= r->source_offset && source_offset - r->source_offset < r->size &&
         bias != r->runtime_address - r->source_offset) ||
        (target >= r->source_offset && target - r->source_offset < r->size &&
         bias != r->runtime_address - r->source_offset) ||
        (address >= r->runtime_address && address - r->runtime_address < r->size &&
         target != r->source_offset + (address - r->runtime_address)))
      return "competing address view";
  }
  *out_offset = target;
  return NULL;
}

/* This weaker discovery path requires a complete valid linear prefix ending
 * at a transfer or existing code. A decodable first word in opaque/transformed
 * storage is insufficient. Ordinary acceptance still performs its own guards. */
static const char *source_control_prefix(M68kDecodeIR *decode, const M68kAnalysisPolicy *policy,
    uint8_t **accepted_start, uint8_t **accepted_bytes, size_t section_index,
    uint32_t offset, uint8_t max_cpu) {
  const M68kDecodeSectionIR *section = &decode->sections[section_index];
  unsigned int steps;
  for (steps = 0U; steps < 64U; ++steps) {
    const M68kDecodeCandidate *candidate = NULL;
    uint32_t conflict = 0U;
    if (offset >= section->size || (offset & 1U)) return "unaligned or outside source";
    if (accepted_offset_is_interior(section, accepted_start[section_index], accepted_bytes[section_index], offset))
      return "instruction interior";
    if (accepted_start[section_index][offset]) return NULL;
    if (m68k_decode_ir_ensure_candidate_at(decode, section_index, offset, max_cpu, &candidate,
        m68k_diag_sink(NULL)) != 0 || candidate == NULL) return "undecodable prefix";
    if (policy_structured_data_overlaps_range(policy, section_index, offset, candidate->byte_count, &conflict))
      return "structured data ownership";
    if (candidate_has_invalid_code_target(section, candidate, &conflict)) return "invalid prefix control target";
    if (candidate_has_reserved_full_extension(candidate) || !candidate_reencodes_exactly(section, candidate))
      return "unsafe prefix encoding";
    if (candidate_overlaps_accepted_bytes(accepted_bytes[section_index], candidate, section->size))
      return "instruction overlap";
    /* A direct call or conditional branch ends a complete basic block too.
     * Requiring the whole fallthrough function to fit this budget silently
     * refuses long valid routines whose first instruction is already a call. */
    if (candidate_has_decoded_direct_control_target(candidate) ||
        !candidate_has_normal_fallthrough(candidate)) return NULL;
    offset += candidate->byte_count;
  }
  return "prefix proof budget exhausted";
}

#include "m68k_conditional_control.inc"

static int enqueue_source_bound_absolute_control_target(M68kDecodeIR *decode, const M68kAnalysisPolicy *policy,
    const M68kRuntimeAddressSpace *space, M68kFactIR *facts, M68kFactsV2WorkQueue *queue,
    uint8_t **accepted_start, uint8_t **accepted_bytes, M68kFactsV2Profile *profile,
    size_t section_index, const M68kDecodeCandidate *candidate, const M68kFactsV2TraceState *state,
    uint8_t max_cpu, M68kDiagSink diagnostics) {
  uint32_t address = 0U, offset = 0U;
  M68kFactsV2TraceState source_state;
  M68kDecodeCandidate stable;
  const char *refusal;
  if (!runtime_unphased_absolute_control(space, section_index, state) ||
      !candidate_absolute_control_address(candidate, &address)) return 0;
  stable = *candidate;
  candidate = &stable;
  refusal = source_control_binding(space, section_index, candidate->offset, address, &offset);
  if (refusal == NULL) refusal = source_control_prefix(decode, policy, accepted_start, accepted_bytes,
    section_index, offset, max_cpu);
  if (refusal != NULL) {
    m68k_diag_addf(diagnostics, M68K_DIAG_SEVERITY_INFO, M68K_DIAG_CODE_NONE,
      "source control %u:%08X -> %08X refused: %s", (unsigned)section_index,
      (unsigned)candidate->offset, (unsigned)address, refusal);
    return 0;
  }
  /* Binding is code identity, not runtime reachability or register evidence. */
  if (append_runtime_address_ref_fact(facts, section_index, candidate->offset, 0U,
      offset, address, M68K_FACT_CONFIDENCE_TOOL_INFERRED) < 0) return -1;
  trace_state_init_unknown(&source_state);
  return enqueue_same_section_control_resolved_target(decode, facts, queue, accepted_start, accepted_bytes,
    profile, max_cpu, section_index, candidate, offset, 0U, 0U, M68K_FACT_CONFIDENCE_TOOL_INFERRED,
    M68K_CODE_ORIGIN_EVIDENCE_DIRECT_CONTROL_TARGET, &source_state);
}

#include "m68k_staged_record_flow.inc"
#include "m68k_callback_receiver.inc"
#include "m68k_callback_fragments.inc"

static int validate_reachable_candidate_for_acceptance(const M68kAnalysisPolicy *policy, M68kFactIR *facts,
    const M68kFactsV2WorkItem *item, const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *candidate, uint8_t **accepted_start, uint8_t **accepted_bytes,
    uint32_t *accepted_count, M68kFactsV2Profile *profile) {
  uint32_t structured_offset = 0U;
  uint32_t invalid_target_offset = 0U;
  int reject_result;
  if (policy_structured_data_overlaps_range(policy, item->section_index, candidate->offset,
      candidate->byte_count, &structured_offset)) {
    if (append_violation_fact(facts, item->section_index, item->offset, structured_offset) != 0) return -1;
    return 1;
  }
  if (candidate_has_invalid_code_target(section, candidate, &invalid_target_offset)) {
    if (append_violation_fact(facts, item->section_index, item->offset, invalid_target_offset) != 0) return -1;
    reject_result = reject_or_demote_unsafe_candidate(facts, item, profile);
    if (reject_result < 0) return -1;
    if (reject_result > 0) return 1;
  }
  if (candidate_has_reserved_full_extension(candidate) || !candidate_reencodes_exactly(section, candidate)) {
    reject_result = reject_or_demote_unsafe_candidate(facts, item, profile);
    if (reject_result < 0) return -1;
    if (reject_result > 0) return 1;
  }
  if (candidate_overlaps_accepted_bytes(accepted_bytes[item->section_index], candidate, section->size)) {
    int replace_result = replace_overlapping_inferred_targets_if_preferred(facts, item, section, candidate,
      accepted_start, accepted_bytes, accepted_count);
    if (replace_result < 0) return -1;
    if (replace_result > 0) return 0;
    reject_result = reject_or_demote_unsafe_candidate(facts, item, profile);
    if (reject_result < 0) return -1;
    if (reject_result > 0) return 1;
  }
  return 0;
}

static uint32_t count_data_spans_and_append_facts(const M68kDecodeIR *decode, uint8_t **accepted_bytes,
    M68kFactIR *facts) {
  size_t section_index;
  uint32_t span_count = 0U;
  if (decode == NULL || accepted_bytes == NULL || facts == NULL) return 0U;
  for (section_index = 0U; section_index < decode->section_count; ++section_index) {
    const M68kDecodeSectionIR *section = &decode->sections[section_index];
    uint32_t offset = 0U;
    while (offset < section->size) {
      uint32_t start;
      while (offset < section->size && accepted_bytes[section_index][offset]) ++offset;
      if (offset >= section->size) break;
      start = offset;
      while (offset < section->size && !accepted_bytes[section_index][offset]) ++offset;
      {
        M68kFact fact;
        memset(&fact, 0, sizeof(fact));
        fact.kind = M68K_FACT_DATA_SPAN;
        fact.confidence = M68K_FACT_CONFIDENCE_TOOL_INFERRED;
        fact.section_index = section->section_index;
        fact.offset = start;
        fact.size = offset - start;
        if (m68k_fact_ir_append(facts, &fact) != 0) return span_count;
      }
      ++span_count;
    }
  }
  return span_count;
}

static int demote_required_label_conflicts(const M68kDecodeIR *decode,
    const M68kAcceptedCandidateIndex *accepted_index, uint8_t **accepted_start,
    uint8_t **accepted_bytes, M68kFactIR *facts, M68kFactsV2LabelLookup *label_lookup,
    uint32_t *accepted_count, uint32_t *out_interior_conflicts) {
  size_t request_index;
  uint32_t interior = 0U;
  if (decode == NULL || accepted_index == NULL || accepted_start == NULL || accepted_bytes == NULL ||
      facts == NULL || label_lookup == NULL || accepted_count == NULL || out_interior_conflicts == NULL) {
    return -1;
  }
  for (request_index = 0U; request_index < facts->label_request_count; ++request_index) {
    const M68kLabelRequest *request = &facts->label_requests[request_index];
    const M68kDecodeSectionIR *section;
    const M68kDecodeCandidate *candidate;
    if (request->confidence < M68K_FACT_CONFIDENCE_REQUIRED ||
        request->section_index >= decode->section_count)
      continue;
    section = &decode->sections[request->section_index];
    if (!accepted_offset_is_interior(section, accepted_start[request->section_index],
        accepted_bytes[request->section_index], request->offset)) {
      continue;
    }
    candidate = accepted_candidate_index_covering(accepted_index, accepted_start[request->section_index],
      request->section_index, request->offset, 1);
    if (candidate == NULL) continue;
    clear_accepted_candidate(accepted_start[request->section_index], accepted_bytes[request->section_index],
      candidate, accepted_count);
    if (label_lookup_create_label(label_lookup, request->section_index, request->offset,
        request->confidence) != 0) return -1;
    if (append_violation_fact(facts, request->section_index, candidate->offset, request->offset) != 0) return -1;
    ++interior;
  }
  *out_interior_conflicts = interior;
  return 0;
}

static int demote_opcode_relocation_conflicts(const M68kDecodeIR *decode,
    const M68kAcceptedCandidateIndex *accepted_index, uint8_t **accepted_start,
    uint8_t **accepted_bytes, M68kFactIR *facts, uint32_t *accepted_count, M68kFactsV2Profile *profile) {
  size_t fact_index;
  if (decode == NULL || accepted_index == NULL || accepted_start == NULL || accepted_bytes == NULL ||
      facts == NULL || accepted_count == NULL || profile == NULL) {
    return -1;
  }
  for (fact_index = 0U; fact_index < facts->fact_count; ++fact_index) {
    const M68kFact *fact = &facts->facts[fact_index];
    const M68kDecodeSectionIR *section;
    const M68kDecodeCandidate *candidate;
    uint32_t relocation_end;
    uint32_t offset;
    if (fact->kind != M68K_FACT_RELOCATION_REF || fact->section_index >= decode->section_count) continue;
    if (fact->size == 0U || fact->offset > UINT32_MAX - fact->size) continue;
    section = &decode->sections[fact->section_index];
    relocation_end = fact->offset + fact->size;
    for (offset = fact->offset; offset < relocation_end && offset < section->size; ++offset) {
      uint32_t candidate_end;
      candidate = accepted_candidate_index_covering(accepted_index, accepted_start[fact->section_index],
        fact->section_index, offset, 0);
      if (candidate == NULL || !accepted_start[fact->section_index][candidate->offset]) continue;
      if (candidate->offset < fact->offset && candidate->byte_count <= UINT32_MAX - candidate->offset) {
        candidate_end = candidate->offset + candidate->byte_count;
        if (candidate_end >= relocation_end) continue;
      }
      clear_accepted_candidate(accepted_start[fact->section_index], accepted_bytes[fact->section_index],
        candidate, accepted_count);
      if (append_violation_fact(facts, fact->section_index, candidate->offset, fact->offset) != 0) return -1;
      if (profile->opcode_relocation_conflicts_resolved_by_demote == 0U) {
        profile->first_opcode_relocation_conflict_section = (uint32_t)fact->section_index;
        profile->first_opcode_relocation_conflict_offset = candidate->offset;
        profile->first_opcode_relocation_conflict_aux_offset = fact->offset;
      }
      ++profile->opcode_relocation_conflicts_resolved_by_demote;
    }
  }
  return 0;
}

static int candidate_is_hunk_base_register_anchor(const M68kDecodeCandidate *candidate,
    const M68kFact *fact) {
  uint8_t dest_reg = 0U;
  const M68kAsmOperandValue *source;
  if (candidate == NULL || fact == NULL) return 0;
  if (candidate->mnemonic_id != M68K_ASM_MNEMONIC_LEA || candidate->size_suffix != 'l' ||
      candidate->operand_count != 2U) {
    return 0;
  }
  if (fact->size != 4U || fact->offset != candidate->offset + 2U) return 0;
  source = &candidate->operands[0];
  if (source->kind != M68K_ASM_OPERAND_EA || source->ea_mode != 7U || source->ea_reg != 1U)
    return 0;
  if (source->value != fact->target_offset) return 0;
  return operand_is_address_register_direct(&candidate->operands[1], &dest_reg);
}

static uint32_t classify_relocation_anchor_context(const M68kDecodeIR *decode,
    const M68kAcceptedCandidateIndex *accepted_index, uint8_t **accepted_start, uint8_t **accepted_bytes,
    const M68kFact *fact, uint32_t *out_instruction_offset) {
  const M68kDecodeSectionIR *section;
  const M68kDecodeCandidate *candidate;
  if (out_instruction_offset != NULL) *out_instruction_offset = 0U;
  if (decode == NULL || accepted_index == NULL || accepted_start == NULL || accepted_bytes == NULL || fact == NULL ||
      fact->section_index >= decode->section_count) {
    return M68K_FACTS_V2_RELOCATION_ANCHOR_CONTEXT_UNKNOWN;
  }
  section = &decode->sections[fact->section_index];
  candidate = accepted_candidate_index_covering(accepted_index, accepted_start[fact->section_index],
    fact->section_index, fact->offset, 0);
  if (candidate != NULL) {
    if (out_instruction_offset != NULL) *out_instruction_offset = candidate->offset;
    if (candidate_is_hunk_base_register_anchor(candidate, fact))
      return M68K_FACTS_V2_RELOCATION_ANCHOR_CONTEXT_BASE_REGISTER;
    return M68K_FACTS_V2_RELOCATION_ANCHOR_CONTEXT_INSTRUCTION_BYTES;
  }
  if (fact->offset < section->size && accepted_bytes[fact->section_index] != NULL &&
      accepted_bytes[fact->section_index][fact->offset] == 0U) {
    return M68K_FACTS_V2_RELOCATION_ANCHOR_CONTEXT_DATA_PAYLOAD;
  }
  return M68K_FACTS_V2_RELOCATION_ANCHOR_CONTEXT_UNKNOWN;
}

static int classify_relocation_anchor_contexts(const M68kDecodeIR *decode,
    const M68kAcceptedCandidateIndex *accepted_index, uint8_t **accepted_start,
    uint8_t **accepted_bytes, const M68kFactIR *facts, M68kFactsV2Profile *profile) {
  size_t fact_index;
  uint32_t anchor_index = 0U;
  if (decode == NULL || accepted_index == NULL || accepted_start == NULL || accepted_bytes == NULL ||
      facts == NULL || profile == NULL)
    return -1;
  for (fact_index = 0U; fact_index < facts->fact_count; ++fact_index) {
    const M68kFact *fact = &facts->facts[fact_index];
    uint32_t instruction_offset = 0U;
    uint32_t context;
    if (fact->kind != M68K_FACT_RELOCATION_ANCHOR) continue;
    context = classify_relocation_anchor_context(decode, accepted_index, accepted_start, accepted_bytes, fact,
      &instruction_offset);
    if (anchor_index == 0U) {
      profile->first_relocation_anchor_context = context;
      profile->first_relocation_anchor_instruction_offset = instruction_offset;
    }
    switch (context) {
      case M68K_FACTS_V2_RELOCATION_ANCHOR_CONTEXT_INSTRUCTION_BYTES:
        ++profile->relocation_anchor_instruction_bytes;
        break;
      case M68K_FACTS_V2_RELOCATION_ANCHOR_CONTEXT_DATA_PAYLOAD:
        ++profile->relocation_anchor_data_payloads;
        ++profile->unassemblable_hunk_data_relocations;
        break;
      case M68K_FACTS_V2_RELOCATION_ANCHOR_CONTEXT_BASE_REGISTER:
        ++profile->unassemblable_hunk_base_register_relocations;
        break;
      default:
        ++profile->relocation_anchor_unknown_contexts;
        break;
    }
    ++anchor_index;
  }
  return 0;
}

static int materialize_safe_required_labels(const M68kDecodeIR *decode, uint8_t **accepted_start,
    uint8_t **accepted_bytes, M68kFactIR *facts, M68kFactsV2LabelLookup *label_lookup) {
  size_t request_index;
  if (decode == NULL || accepted_start == NULL || accepted_bytes == NULL || facts == NULL ||
      label_lookup == NULL) return -1;
  for (request_index = 0U; request_index < facts->label_request_count; ++request_index) {
    const M68kLabelRequest *request = &facts->label_requests[request_index];
    const M68kDecodeSectionIR *section;
    uint32_t extent;
    if (request->section_index >= decode->section_count) continue;
    section = &decode->sections[request->section_index];
    extent = decode_section_extent_local(section);
    if (request->offset > extent) continue;
    if (accepted_offset_is_interior(section, accepted_start[request->section_index],
        accepted_bytes[request->section_index], request->offset)) {
      continue;
    }
    if (label_lookup_create_label(label_lookup, request->section_index, request->offset,
        request->confidence) != 0) return -1;
  }
  return 0;
}

static int materialize_pc_relative_interior_data_anchors(const M68kDecodeIR *decode,
    const M68kAcceptedCandidateIndex *accepted_index, uint8_t **accepted_start, uint8_t **accepted_bytes,
    M68kFactIR *facts, M68kFactsV2LabelLookup *label_lookup) {
  size_t section_index;
  if (decode == NULL || accepted_index == NULL || accepted_start == NULL || accepted_bytes == NULL ||
      facts == NULL || label_lookup == NULL) {
    return -1;
  }
  for (section_index = 0U; section_index < decode->section_count; ++section_index) {
    const M68kDecodeSectionIR *section = &decode->sections[section_index];
    size_t candidate_index;
    if (accepted_start[section_index] == NULL || accepted_bytes[section_index] == NULL) return -1;
    for (candidate_index = 0U; candidate_index < section->candidate_count; ++candidate_index) {
      const M68kDecodeCandidate *candidate = &section->candidates[candidate_index];
      size_t target_index;
      if (candidate->offset >= section->size || !accepted_start[section_index][candidate->offset]) continue;
      for (target_index = 0U; target_index < candidate->target_count; ++target_index) {
        const M68kDecodeTarget *target = &candidate->targets[target_index];
        const M68kDecodeCandidate *anchor;
        if (target->kind != M68K_DECODE_TARGET_DATA || !target->has_section ||
            target->section_index != section_index || !target->has_operand ||
            target->operand_index >= candidate->operand_count ||
            (candidate->operand_kinds[target->operand_index] != M68K_ASM_OPERAND_EA &&
              candidate->operand_kinds[target->operand_index] != M68K_ASM_OPERAND_BF_EA) ||
            candidate->operands[target->operand_index].ea_mode != 7U ||
            candidate->operands[target->operand_index].ea_reg != 2U ||
            !accepted_offset_is_interior(section, accepted_start[section_index], accepted_bytes[section_index],
              target->offset)) {
          continue;
        }
        anchor = accepted_candidate_index_covering(accepted_index, accepted_start[section_index],
          section_index, target->offset, 1);
        if (anchor == NULL || anchor->offset >= target->offset) continue;
        if (label_lookup_create_label(label_lookup, section_index, anchor->offset,
            M68K_FACT_CONFIDENCE_TOOL_INFERRED) != 0) {
          return -1;
        }
      }
    }
  }
  return 0;
}

static int labelled_entry_decodes_terminal_api_wrapper(M68kDecodeIR *decode, const M68kDecodeSectionIR *section,
    uint8_t platform_kind, uint8_t **accepted_bytes, uint32_t offset, uint8_t max_cpu) {
  uint32_t cursor = offset;
  uint32_t instruction_count = 0U;
  int has_api_call = 0;
  if (decode == NULL || section == NULL || accepted_bytes == NULL || section->section_index >= decode->section_count ||
      offset >= section->size) {
    return 0;
  }
  while (cursor < section->size && instruction_count < 8U) {
    const M68kDecodeCandidate *candidate = ensure_candidate_at_offset(decode, section, cursor, max_cpu);
    int16_t lvo = 0;
    if (candidate == NULL || candidate->byte_count == 0U || candidate->byte_count > section->size - cursor)
      return 0;
    if (accepted_range_has_code_byte_local(accepted_bytes[section->section_index], section->size, cursor,
        candidate->byte_count)) {
      return 0;
    }
    ++instruction_count;
    if (candidate_calls_a6_lvo(candidate, &lvo) && platform_facts_v2_lvo_is_api(platform_kind, lvo))
      has_api_call = 1;
    if (!candidate_has_normal_fallthrough(candidate))
      return has_api_call && instruction_count >= 3U;
    cursor += candidate->byte_count;
  }
  return 0;
}

static int candidate_contains_relocation_ref(const M68kFactsV2RelocationLookup *relocation_lookup,
    const M68kFactIR *facts, size_t section_index, const M68kDecodeCandidate *candidate) {
  uint32_t cursor;
  uint32_t end;
  if (relocation_lookup == NULL || facts == NULL || candidate == NULL || candidate->byte_count == 0U ||
      candidate->offset > UINT32_MAX - candidate->byte_count) {
    return 0;
  }
  end = candidate->offset + candidate->byte_count;
  for (cursor = candidate->offset; cursor < end; ++cursor) {
    const M68kFact *relocation = relocation_lookup_ref_at(relocation_lookup, facts, section_index, cursor);
    if (relocation != NULL && relocation->kind == M68K_FACT_RELOCATION_REF &&
        relocation->offset >= candidate->offset && relocation->size <= end - relocation->offset) {
      return 1;
    }
  }
  return 0;
}

static int boundary_entry_decodes_relocation_backed_terminal_api_wrapper(M68kDecodeIR *decode,
    const M68kDecodeSectionIR *section, const M68kFactsV2RelocationLookup *relocation_lookup,
    const M68kFactIR *facts, uint8_t platform_kind, uint8_t **accepted_bytes, uint32_t offset,
    uint8_t max_cpu) {
  uint32_t cursor = offset;
  uint32_t instruction_count = 0U;
  int has_api_call = 0;
  int has_relocation_ref = 0;
  if (decode == NULL || section == NULL || relocation_lookup == NULL || facts == NULL || accepted_bytes == NULL ||
      section->section_index >= decode->section_count || offset >= section->size) {
    return 0;
  }
  while (cursor < section->size && instruction_count < 8U) {
    const M68kDecodeCandidate *candidate = ensure_candidate_at_offset(decode, section, cursor, max_cpu);
    int16_t lvo = 0;
    if (candidate == NULL || candidate->byte_count == 0U || candidate->byte_count > section->size - cursor)
      return 0;
    if (accepted_range_has_code_byte_local(accepted_bytes[section->section_index], section->size, cursor,
        candidate->byte_count)) {
      return 0;
    }
    ++instruction_count;
    if (candidate_contains_relocation_ref(relocation_lookup, facts, section->section_index, candidate))
      has_relocation_ref = 1;
    if (candidate_calls_a6_lvo(candidate, &lvo) && platform_facts_v2_lvo_is_api(platform_kind, lvo))
      has_api_call = 1;
    if (!candidate_has_normal_fallthrough(candidate))
      return has_relocation_ref && has_api_call && instruction_count >= 3U;
    cursor += candidate->byte_count;
  }
  return 0;
}

static int seed_linkage_api_entry_labels(M68kDecodeIR *decode, M68kFactIR *facts,
    const M68kFactsV2LabelLookup *label_lookup, M68kFactsV2WorkQueue *queue,
    uint8_t platform_kind, uint8_t **accepted_start, uint8_t **accepted_bytes, M68kFactsV2Profile *profile,
    uint8_t max_cpu, uint32_t *out_seeded) {
  size_t fact_index;
  uint32_t seeded = 0U;
  if (decode == NULL || facts == NULL || label_lookup == NULL || queue == NULL || accepted_start == NULL ||
      accepted_bytes == NULL || out_seeded == NULL) {
    return -1;
  }
  if (!platform_facts_v2_supports_linkage_api_entry_labels(platform_kind)) {
    *out_seeded = 0U;
    return 0;
  }
  for (fact_index = 0U; fact_index < facts->label_request_count; ++fact_index) {
    const M68kLabelRequest *request = &facts->label_requests[fact_index];
    const M68kDecodeSectionIR *section;
    if (request->confidence < M68K_FACT_CONFIDENCE_REQUIRED ||
        request->section_index >= decode->section_count) {
      continue;
    }
    section = &decode->sections[request->section_index];
    if (section->kind != M68K_SECTION_CODE || request->offset >= section->size ||
        accepted_start[request->section_index][request->offset] ||
        accepted_bytes[request->section_index][request->offset] ||
        !label_lookup_has_label(label_lookup, request->section_index, request->offset) ||
        !labelled_entry_decodes_terminal_api_wrapper(decode, section, platform_kind, accepted_bytes, request->offset,
          max_cpu)) {
      continue;
    }
    if (enqueue_code_start_runtime(facts, queue, profile, request->section_index, request->offset,
        M68K_FACT_CONFIDENCE_TOOL_INFERRED,
        M68K_FACT_CODE_START_REASON_LINKAGE_API_ENTRY, request->section_index, request->offset, 0U, 0U, NULL) != 0) {
      return -1;
    }
    ++seeded;
  }
  *out_seeded = seeded;
  return 0;
}

static int seed_boundary_api_entries(M68kDecodeIR *decode, M68kFactIR *facts,
    const M68kFactsV2RelocationLookup *relocation_lookup, M68kFactsV2WorkQueue *queue,
    uint8_t platform_kind, uint8_t **accepted_start, uint8_t **accepted_bytes, M68kFactsV2Profile *profile,
    uint8_t max_cpu, uint32_t *out_seeded) {
  size_t section_index;
  uint32_t seeded = 0U;
  if (decode == NULL || facts == NULL || relocation_lookup == NULL || queue == NULL || accepted_start == NULL ||
      accepted_bytes == NULL || out_seeded == NULL) {
    return -1;
  }
  *out_seeded = 0U;
  for (section_index = 0U; section_index < decode->section_count; ++section_index) {
    const M68kDecodeSectionIR *section = &decode->sections[section_index];
    uint32_t offset;
    if (section->kind != M68K_SECTION_CODE || accepted_start[section_index] == NULL ||
        accepted_bytes[section_index] == NULL) {
      continue;
    }
    for (offset = 2U; offset < section->size; offset += 2U) {
      if (!accepted_bytes[section_index][offset - 1U] || accepted_start[section_index][offset] ||
          accepted_bytes[section_index][offset] ||
          accepted_offset_is_interior(section, accepted_start[section_index], accepted_bytes[section_index],
            offset) ||
          !boundary_entry_decodes_relocation_backed_terminal_api_wrapper(decode, section, relocation_lookup, facts,
            platform_kind, accepted_bytes, offset, max_cpu)) {
        continue;
      }
      if (enqueue_code_start(facts, queue, profile, section_index, offset,
          M68K_FACT_CONFIDENCE_TOOL_INFERRED, M68K_FACT_CODE_START_REASON_BOUNDARY_API_ENTRY,
          section_index, offset) != 0) {
        return -1;
      }
      ++seeded;
    }
  }
  *out_seeded = seeded;
  return 0;
}

static size_t platform_api_entry_seed_pass_limit(const M68kDecodeIR *decode) {
  size_t section_index;
  size_t limit = 1U;
  if (decode == NULL) return limit;
  for (section_index = 0U; section_index < decode->section_count; ++section_index) {
    const M68kDecodeSectionIR *section = &decode->sections[section_index];
    size_t section_limit;
    if (section->kind != M68K_SECTION_CODE) continue;
    section_limit = ((size_t)section->size / 2U) + 1U;
    if (section_limit > ((size_t)-1) - limit) return (size_t)-1;
    limit += section_limit;
  }
  return limit;
}

static uint32_t resolve_required_label_invariants(const M68kDecodeIR *decode, uint8_t **accepted_start,
    uint8_t **accepted_bytes, const M68kFactIR *facts, M68kFactIR *out_facts,
    const M68kFactsV2LabelLookup *label_lookup, uint32_t *out_interior_conflicts) {
  size_t request_index;
  uint32_t unresolved = 0U;
  uint32_t interior = 0U;
  if (decode == NULL || accepted_start == NULL || accepted_bytes == NULL || facts == NULL ||
      label_lookup == NULL || out_facts == NULL || out_interior_conflicts == NULL) {
    return 0U;
  }
  for (request_index = 0U; request_index < facts->label_request_count; ++request_index) {
    const M68kLabelRequest *request = &facts->label_requests[request_index];
    const M68kDecodeSectionIR *section;
    if (request->confidence < M68K_FACT_CONFIDENCE_REQUIRED ||
        request->section_index >= decode->section_count)
      continue;
    section = &decode->sections[request->section_index];
    if (label_lookup_has_label(label_lookup, request->section_index, request->offset)) continue;
    ++unresolved;
    if (accepted_offset_is_interior(section, accepted_start[request->section_index],
        accepted_bytes[request->section_index], request->offset)) {
      if (append_violation_fact(out_facts, request->section_index, request->offset, request->offset) == 0) ++interior;
    }
  }
  *out_interior_conflicts = interior;
  return unresolved;
}

static int candidate_has_control_target_local(const M68kDecodeCandidate *candidate) {
  size_t target_index;
  if (candidate == NULL) return 0;
  for (target_index = 0U; target_index < candidate->target_count; ++target_index) {
    const M68kDecodeTarget *target = &candidate->targets[target_index];
    if (target->kind == M68K_DECODE_TARGET_BRANCH || target->kind == M68K_DECODE_TARGET_CALL ||
        target->kind == M68K_DECODE_TARGET_JUMP) {
      return 1;
    }
  }
  return 0;
}

static int candidate_single_direct_nonfallthrough_control_target(const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *candidate, uint8_t *out_kind, uint32_t *out_target_offset) {
  size_t target_index;
  const M68kDecodeTarget *direct_target = NULL;
  if (out_kind != NULL) *out_kind = 0U;
  if (out_target_offset != NULL) *out_target_offset = 0U;
  if (section == NULL || candidate == NULL || candidate->byte_count == 0U ||
      candidate_has_normal_fallthrough(candidate)) {
    return 0;
  }
  for (target_index = 0U; target_index < candidate->target_count; ++target_index) {
    const M68kDecodeTarget *target = &candidate->targets[target_index];
    if (target->kind != M68K_DECODE_TARGET_BRANCH && target->kind != M68K_DECODE_TARGET_CALL &&
        target->kind != M68K_DECODE_TARGET_JUMP) {
      continue;
    }
    if (!target->has_section || target->section_index != section->section_index ||
        target->offset >= section->size || (target->offset & 1U) != 0U) {
      return 0;
    }
    if (direct_target != NULL) return 0;
    direct_target = target;
  }
  if (direct_target == NULL) return 0;
  if (out_kind != NULL) *out_kind = direct_target->kind;
  if (out_target_offset != NULL) *out_target_offset = direct_target->offset;
  return 1;
}

static int candidate_target_has_existing_code_proof(const M68kFactIR *facts, const M68kDecodeSectionIR *section,
    const uint8_t *accepted_start, uint32_t target_offset) {
  size_t fact_index;
  if (section == NULL || target_offset >= section->size || (target_offset & 1U) != 0U) return 0;
  if (accepted_start != NULL && accepted_start[target_offset] != 0U) return 1;
  if (facts == NULL) return 0;
  for (fact_index = 0U; fact_index < facts->fact_count; ++fact_index) {
    const M68kFact *fact = &facts->facts[fact_index];
    if ((fact->kind == M68K_FACT_CODE_START || fact->kind == M68K_FACT_CODE_ACCEPTED) &&
        fact->section_index == section->section_index && fact->offset == target_offset &&
        code_start_reason_is_executable_seed(fact->reason)) {
      return 1;
    }
  }
  return 0;
}

static int candidate_matches_direct_control_stub_table_entry(const M68kFactIR *facts,
    const M68kDecodeSectionIR *section, const uint8_t *accepted_start, const M68kDecodeCandidate *anchor,
    const M68kDecodeCandidate *candidate, uint8_t anchor_target_kind, uint8_t require_existing_target_proof) {
  uint8_t target_kind = 0U;
  uint32_t target_offset = 0U;
  if (section == NULL || anchor == NULL || candidate == NULL || candidate->byte_count != anchor->byte_count)
    return 0;
  if (!candidate_single_direct_nonfallthrough_control_target(section, candidate, &target_kind, &target_offset))
    return 0;
  if (target_kind != anchor_target_kind) return 0;
  if (!require_existing_target_proof) return 1;
  return
    candidate_target_has_existing_code_proof(facts, section, accepted_start, target_offset);
}

static int candidate_has_relocated_absolute_control_target(const M68kDecodeIR *decode, const M68kFactIR *facts,
    const M68kFactsV2RelocationLookup *relocation_lookup, size_t section_index,
    const M68kDecodeCandidate *candidate, uint8_t **accepted_start) {
  uint32_t cursor;
  uint32_t end;
  if (decode == NULL || facts == NULL || relocation_lookup == NULL || candidate == NULL ||
      section_index >= decode->section_count || !candidate_is_absolute_control_transfer(candidate) ||
      candidate->byte_count > UINT32_MAX - candidate->offset) {
    return 0;
  }
  end = candidate->offset + candidate->byte_count;
  for (cursor = candidate->offset + 2U; cursor < end; ++cursor) {
    const M68kFact *relocation = relocation_lookup_ref_at(relocation_lookup, facts, section_index, cursor);
    const M68kDecodeSectionIR *target_section;
    if (relocation == NULL || relocation->size != 4U ||
        relocation->target_section_index >= decode->section_count) {
      continue;
    }
    target_section = &decode->sections[relocation->target_section_index];
    if (target_section->kind != M68K_SECTION_CODE ||
        relocation->target_offset >= target_section->size || (relocation->target_offset & 1U) != 0U) {
      continue;
    }
    if (relocation->target_section_index == section_index &&
        (accepted_start == NULL || accepted_start[relocation->target_section_index] == NULL ||
          !accepted_start[relocation->target_section_index][relocation->target_offset])) {
      continue;
    }
    return 1;
  }
  return 0;
}

static int enqueue_adjacent_direct_control_stub_table_entries(M68kDecodeIR *decode, M68kFactIR *facts,
    const M68kFactsV2RelocationLookup *relocation_lookup, M68kFactsV2WorkQueue *queue,
    uint8_t **accepted_start, uint8_t **accepted_bytes, M68kFactsV2Profile *profile, uint8_t max_cpu,
    size_t section_index, const M68kDecodeSectionIR *section, const M68kDecodeCandidate *anchor,
    const M68kRuntimeAddressSpace *runtime_addresses) {
  uint8_t anchor_target_kind = 0U, require_relocated_absolute_target = 0U;
  uint32_t anchor_target_offset = 0U;
  uint32_t stride, direction;
  if (decode == NULL || facts == NULL || relocation_lookup == NULL || queue == NULL ||
      accepted_start == NULL || accepted_bytes == NULL || profile == NULL || section == NULL ||
      anchor == NULL || runtime_addresses == NULL || section_index >= decode->section_count) {
    return -1;
  }
  if (!candidate_single_direct_nonfallthrough_control_target(section, anchor, &anchor_target_kind,
      &anchor_target_offset)) {
    return 0;
  }
  (void)anchor_target_offset;
  if (anchor_target_kind != M68K_DECODE_TARGET_BRANCH) {
    if (anchor_target_kind != M68K_DECODE_TARGET_CALL && anchor_target_kind != M68K_DECODE_TARGET_JUMP) return 0;
    if (!candidate_has_relocated_absolute_control_target(decode, facts, relocation_lookup, section_index,
        anchor, accepted_start)) {
      return 0;
    }
    require_relocated_absolute_target = 1U;
  }
  stride = anchor->byte_count;
  if (stride == 0U) return 0;
  for (direction = 0U; direction < 2U; ++direction) {
    const uint32_t scan_limit = 16U;
    uint32_t cursor = anchor->offset;
    uint32_t scanned;
    for (scanned = 0U; scanned < scan_limit; ++scanned) {
      const M68kDecodeCandidate *candidate = NULL;
      uint32_t entry_runtime = 0U;
      uint8_t has_entry_runtime = 0U;
      if (direction == 0U) {
        if (cursor < stride) break;
        cursor -= stride;
      } else {
        if (cursor > UINT32_MAX - stride) break;
        cursor += stride;
        if (cursor >= section->size) break;
      }
      if (accepted_offset_is_interior(section, accepted_start[section_index], accepted_bytes[section_index],
          cursor)) {
        break;
      }
      if (m68k_decode_ir_ensure_candidate_at(decode, section_index, cursor, max_cpu, &candidate,
          m68k_diag_sink(NULL)) != 0) {
        return -1;
      }
      if (candidate == NULL) break;
      if (!candidate_matches_direct_control_stub_table_entry(facts, section, accepted_start[section_index],
          anchor, candidate, anchor_target_kind, 1U)) {
        if (!require_relocated_absolute_target ||
            !candidate_matches_direct_control_stub_table_entry(facts, section, accepted_start[section_index],
              anchor, candidate, anchor_target_kind, 0U) ||
            !candidate_has_relocated_absolute_control_target(decode, facts, relocation_lookup, section_index,
              candidate, accepted_start)) {
          break;
        }
      } else if (require_relocated_absolute_target &&
          !candidate_has_relocated_absolute_control_target(decode, facts, relocation_lookup, section_index,
            candidate, accepted_start)) {
        break;
      }
      if (accepted_start[section_index][cursor]) continue;
      if (runtime_address_space_source_to_runtime_near(runtime_addresses, section_index, cursor, 0U, 0U,
          &entry_runtime)) {
        has_entry_runtime = 1U;
      }
      if (m68k_fact_ir_append_label_request(facts, section_index, cursor,
          M68K_FACT_CONFIDENCE_TOOL_INFERRED) != 0) {
        return -1;
      }
      if (enqueue_code_start_runtime_evidence_ex(facts, queue, profile, section_index, cursor,
          M68K_FACT_CONFIDENCE_TOOL_INFERRED, M68K_FACT_CODE_START_REASON_CONTROL_TARGET,
          M68K_CODE_ORIGIN_EVIDENCE_DISPATCH_TABLE_CONTROL_TARGET, section_index, anchor->offset,
          has_entry_runtime, entry_runtime, NULL, 0U) != 0) {
        return -1;
      }
    }
  }
  return 0;
}

static int candidate_indexed_control_table_base_offset(const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *candidate, uint32_t *out_table_offset) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  size_t operand_index;
  if (out_table_offset != NULL) *out_table_offset = 0U;
  if (section == NULL || candidate == NULL || out_table_offset == NULL ||
      m68k_decode_candidate_to_instruction(candidate, &instruction) != 0) {
    return 0;
  }
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (metadata == NULL ||
      (metadata->flow_kind != M68K_SIM_FLOW_CALL && metadata->flow_kind != M68K_SIM_FLOW_JUMP)) {
    return 0;
  }
  for (operand_index = 0U; operand_index < candidate->operand_count && operand_index < instruction.operand_count &&
       operand_index < 4U; ++operand_index) {
    if (metadata->operand_access_kinds[operand_index] != M68K_SIM_ACCESS_BRANCH_TARGET ||
        metadata->operand_result_kinds[operand_index] != M68K_SIM_RESULT_CONTROL_TARGET) {
      continue;
    }
    if (candidate_operand_data_target_offset(candidate, operand_index, section->section_index, out_table_offset))
      return 1;
  }
  return 0;
}

/* An indexed branch may name its table through a traced source address rather
 * than a PC-relative operand. Keep unknown, runtime-only and memory-indirect
 * bases out of structural table discovery; this does not close the index set. */
static int candidate_traced_indexed_control_table_base_offset(const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *candidate, const M68kFactsV2TraceState *state, uint32_t *out_offset) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  size_t index;
  if (!section || !candidate || !state || !out_offset ||
      m68k_decode_candidate_to_instruction(candidate, &instruction) != 0) return 0;
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (!metadata || (metadata->flow_kind != M68K_SIM_FLOW_CALL &&
      metadata->flow_kind != M68K_SIM_FLOW_JUMP)) return 0;
  for (index = 0U; index < instruction.operand_count; ++index) {
    const M68kOperandIR *operand = &instruction.operands[index];
    const M68kFactsV2TraceValue *base;
    int32_t displacement;
    int64_t offset;
    if (metadata->operand_access_kinds[index] != M68K_SIM_ACCESS_BRANCH_TARGET ||
        metadata->operand_result_kinds[index] != M68K_SIM_RESULT_CONTROL_TARGET ||
        !m68k_ir_operand_brief_index_displacement(operand, &displacement) || operand->value.ea_reg >= 8U)
      continue;
    base = &state->a[operand->value.ea_reg];
    if (base->kind != M68K_FACTS_V2_TRACE_SOURCE_OFFSET || base->section_index != section->section_index)
      continue;
    offset = (int64_t)base->value + displacement;
    if (offset < 0 || (uint64_t)offset >= section->size) continue;
    *out_offset = (uint32_t)offset;
    return 1;
  }
  return 0;
}

static int indexed_control_operand_base_is_inside_instruction(const M68kDecodeCandidate *candidate,
    uint32_t operand_base_offset) {
  if (candidate == NULL || candidate->byte_count == 0U ||
      candidate->offset > UINT32_MAX - candidate->byte_count) {
    return 0;
  }
  return operand_base_offset >= candidate->offset &&
    operand_base_offset < candidate->offset + candidate->byte_count;
}

static int indexed_control_post_instruction_table_start(const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *candidate, uint32_t operand_base_offset, uint32_t *out_table_offset) {
  uint32_t table_offset;
  if (out_table_offset != NULL) *out_table_offset = 0U;
  if (section == NULL || candidate == NULL || out_table_offset == NULL ||
      !indexed_control_operand_base_is_inside_instruction(candidate, operand_base_offset) ||
      candidate->offset > UINT32_MAX - candidate->byte_count) {
    return 0;
  }
  table_offset = candidate->offset + candidate->byte_count;
  if (table_offset >= section->size) return 0;
  *out_table_offset = table_offset;
  return 1;
}

static int scan_indexed_backward_inline_tail_entries(M68kDecodeIR *decode, uint8_t max_cpu, size_t section_index,
  const M68kDecodeSectionIR *section, const M68kDecodeCandidate *site_candidate, uint8_t **accepted_start,
  uint8_t **accepted_bytes, uint32_t *out_entries, uint32_t entry_limit, uint32_t *out_entry_count);
static int scan_indexed_forward_inline_tail_entries(M68kDecodeIR *decode, uint8_t max_cpu, size_t section_index,
  const M68kDecodeSectionIR *section, const M68kDecodeCandidate *site_candidate, uint8_t **accepted_start,
  uint8_t **accepted_bytes, uint32_t *out_entries, uint32_t entry_limit, uint32_t *out_entry_count);
static int scan_indexed_forward_branch_terminated_stub_entries(M68kDecodeIR *decode, uint8_t max_cpu,
  size_t section_index, const M68kDecodeSectionIR *section, const M68kDecodeCandidate *site_candidate,
  uint8_t **accepted_start, uint8_t **accepted_bytes, uint32_t *out_entries, uint32_t entry_limit,
  uint32_t *out_entry_count);

static int enqueue_indexed_direct_control_stub_table_entries(M68kDecodeIR *decode, M68kFactIR *facts,
    M68kFactsV2WorkQueue *queue, uint8_t **accepted_start, uint8_t **accepted_bytes,
    M68kFactsV2Profile *profile, uint8_t max_cpu, size_t section_index, const M68kDecodeSectionIR *section,
    const M68kDecodeCandidate *site_candidate, const M68kRuntimeAddressSpace *runtime_addresses,
    const M68kFactsV2TraceState *trace_state) {
  const uint32_t scan_limit = 64U;
  uint32_t entries[64];
  uint32_t table_offset = 0U, cursor, stride = 0U;
  uint32_t entry_count = 0U, first_forward_target = UINT32_MAX, entry_index;
  if (decode == NULL || facts == NULL || queue == NULL || accepted_start == NULL || accepted_bytes == NULL ||
      profile == NULL || section == NULL || site_candidate == NULL || runtime_addresses == NULL ||
      section_index >= decode->section_count ||
      (!candidate_indexed_control_table_base_offset(section, site_candidate, &table_offset) &&
       !candidate_traced_indexed_control_table_base_offset(section, site_candidate, trace_state, &table_offset))) {
    return 0;
  }
  if (indexed_control_operand_base_is_inside_instruction(site_candidate, table_offset) &&
      !indexed_control_post_instruction_table_start(section, site_candidate, table_offset, &table_offset)) {
    return 0;
  }
  cursor = table_offset;
  while (cursor < section->size && entry_count < scan_limit) {
    const M68kDecodeCandidate *candidate = NULL;
    uint8_t target_kind = 0U;
    uint32_t target_offset = 0U;
    if (accepted_offset_is_interior(section, accepted_start[section_index], accepted_bytes[section_index], cursor))
      break;
    if (m68k_decode_ir_ensure_candidate_at(decode, section_index, cursor, max_cpu, &candidate,
        m68k_diag_sink(NULL)) != 0) {
      return -1;
    }
    if (candidate == NULL || !candidate_single_direct_nonfallthrough_control_target(section, candidate,
        &target_kind, &target_offset) || target_kind != M68K_DECODE_TARGET_BRANCH) {
      break;
    }
    if (stride == 0U) {
      stride = candidate->byte_count;
      if (stride == 0U) break;
    } else if (candidate->byte_count != stride) {
      break;
    }
    if (target_offset > table_offset && target_offset < first_forward_target)
      first_forward_target = target_offset;
    entries[entry_count] = cursor;
    ++entry_count;
    if (cursor > UINT32_MAX - stride) break;
    cursor += stride;
    if (entry_count >= 2U && first_forward_target != UINT32_MAX && cursor >= first_forward_target)
      break;
  }
  if (entry_count < 2U || stride == 0U) {
    int scan_result = scan_indexed_backward_inline_tail_entries(decode, max_cpu, section_index, section,
      site_candidate, accepted_start, accepted_bytes, entries, scan_limit, &entry_count);
    if (scan_result < 0) return -1;
    if (scan_result == 0) {
      scan_result = scan_indexed_forward_inline_tail_entries(decode, max_cpu, section_index, section,
        site_candidate, accepted_start, accepted_bytes, entries, scan_limit, &entry_count);
      if (scan_result < 0) return -1;
    }
    if (scan_result == 0) {
      uint32_t post_instruction_table_offset = 0U;
      uint32_t operand_base_offset = 0U;
      if (candidate_indexed_control_table_base_offset(section, site_candidate, &operand_base_offset) &&
          indexed_control_post_instruction_table_start(section, site_candidate, operand_base_offset,
            &post_instruction_table_offset)) {
        scan_result = scan_indexed_direct_variable_stub_entries(decode, max_cpu, section_index, section,
          post_instruction_table_offset, accepted_start, accepted_bytes, entries, scan_limit, &entry_count);
        if (scan_result < 0) return -1;
      }
    }
    if (scan_result == 0) {
      scan_result = scan_indexed_forward_branch_terminated_stub_entries(decode, max_cpu, section_index,
        section, site_candidate, accepted_start, accepted_bytes, entries, scan_limit, &entry_count);
      if (scan_result < 0) return -1;
    }
    if (scan_result == 0) {
      return 0;
    }
  }
  for (entry_index = 0U; entry_index < entry_count; ++entry_index) {
    uint32_t entry_runtime = 0U;
    uint8_t has_entry_runtime = 0U;
    cursor = entries[entry_index];
    if (accepted_start[section_index][cursor]) continue;
    if (runtime_address_space_source_to_runtime_near(runtime_addresses, section_index, cursor, 0U, 0U,
        &entry_runtime)) {
      has_entry_runtime = 1U;
    }
    if (append_xref_fact(facts, section_index, site_candidate->offset, cursor,
        M68K_FACT_CONFIDENCE_TOOL_INFERRED) != 0) {
      return -1;
    }
    if (m68k_fact_ir_append_label_request(facts, section_index, cursor, M68K_FACT_CONFIDENCE_TOOL_INFERRED) != 0)
      return -1;
    if (enqueue_code_start_runtime_evidence_ex(facts, queue, profile, section_index, cursor,
        M68K_FACT_CONFIDENCE_TOOL_INFERRED, M68K_FACT_CODE_START_REASON_CONTROL_TARGET,
        M68K_CODE_ORIGIN_EVIDENCE_DISPATCH_TABLE_CONTROL_TARGET, section_index, site_candidate->offset,
        has_entry_runtime, entry_runtime, NULL, 0U) != 0) {
      return -1;
    }
  }
  return 0;
}

static int candidate_has_branch_target_in_range(const M68kDecodeCandidate *candidate, size_t section_index,
    uint32_t start, uint32_t end) {
  size_t target_index;
  if (candidate == NULL) return 0;
  for (target_index = 0U; target_index < candidate->target_count; ++target_index) {
    const M68kDecodeTarget *target = &candidate->targets[target_index];
    if (target->kind == M68K_DECODE_TARGET_BRANCH && target->has_section &&
        target->section_index == section_index &&
        target->offset >= start && target->offset < end) {
      return 1;
    }
  }
  return 0;
}

static int scan_indexed_direct_variable_stub_entries(M68kDecodeIR *decode, uint8_t max_cpu, size_t section_index,
    const M68kDecodeSectionIR *section, uint32_t table_offset, uint8_t **accepted_start, uint8_t **accepted_bytes,
    uint32_t *out_entries, uint32_t entry_limit, uint32_t *out_entry_count) {
  uint32_t cursor;
  uint32_t first_forward_target = UINT32_MAX;
  if (out_entry_count != NULL) *out_entry_count = 0U;
  if (decode == NULL || section == NULL || accepted_start == NULL || accepted_bytes == NULL ||
      out_entries == NULL || out_entry_count == NULL || entry_limit == 0U ||
      section_index >= decode->section_count || table_offset >= section->size) {
    return 0;
  }
  cursor = table_offset;
  while (cursor < section->size && *out_entry_count < entry_limit) {
    const M68kDecodeCandidate *candidate = NULL;
    uint8_t target_kind = 0U;
    uint32_t target_offset = 0U;
    if (accepted_offset_is_interior(section, accepted_start[section_index], accepted_bytes[section_index], cursor))
      break;
    if (m68k_decode_ir_ensure_candidate_at(decode, section_index, cursor, max_cpu, &candidate,
        m68k_diag_sink(NULL)) != 0) {
      return -1;
    }
    if (candidate == NULL || !candidate_single_direct_nonfallthrough_control_target(section, candidate,
        &target_kind, &target_offset) || target_kind != M68K_DECODE_TARGET_BRANCH ||
        candidate->byte_count == 0U) {
      break;
    }
    if (target_offset > table_offset && target_offset < first_forward_target)
      first_forward_target = target_offset;
    out_entries[(*out_entry_count)++] = cursor;
    if (cursor > UINT32_MAX - candidate->byte_count) break;
    cursor += candidate->byte_count;
    if (*out_entry_count >= 2U && first_forward_target != UINT32_MAX && cursor >= first_forward_target)
      break;
  }
  return *out_entry_count >= 2U;
}

static int scan_indexed_backward_inline_tail_entries(M68kDecodeIR *decode, uint8_t max_cpu, size_t section_index,
    const M68kDecodeSectionIR *section, const M68kDecodeCandidate *site_candidate, uint8_t **accepted_start,
    uint8_t **accepted_bytes, uint32_t *out_entries, uint32_t entry_limit, uint32_t *out_entry_count) {
  const uint32_t scan_limit = 64U;
  uint32_t table_offset = 0U;
  uint32_t run_start;
  uint32_t cursor;
  uint32_t stride = 0U;
  uint32_t run_count = 0U;
  const M68kDecodeCandidate *first = NULL;
  const M68kDecodeCandidate *base = NULL;
  if (out_entry_count != NULL) *out_entry_count = 0U;
  if (decode == NULL || section == NULL || site_candidate == NULL || accepted_start == NULL ||
      accepted_bytes == NULL || out_entries == NULL || out_entry_count == NULL || entry_limit == 0U ||
      section_index >= decode->section_count || site_candidate->byte_count == 0U ||
      site_candidate->offset > UINT32_MAX - site_candidate->byte_count ||
      !candidate_indexed_control_table_base_offset(section, site_candidate, &table_offset)) {
    return 0;
  }
  run_start = site_candidate->offset + site_candidate->byte_count;
  if (table_offset <= run_start || table_offset - run_start > scan_limit) return 0;
  if (m68k_decode_ir_ensure_candidate_at(decode, section_index, table_offset, max_cpu, &base,
      m68k_diag_sink(NULL)) != 0) {
    return -1;
  }
  if (base == NULL || !candidate_has_branch_target_in_range(base, section->section_index, run_start,
      table_offset)) {
    return 0;
  }
  if (accepted_range_has_code_byte_local(accepted_bytes[section_index], section->size, table_offset,
      base->byte_count)) {
    return 0;
  }
  cursor = run_start;
  while (cursor < table_offset && run_count < entry_limit) {
    const M68kDecodeCandidate *candidate = NULL;
    if (accepted_offset_is_interior(section, accepted_start[section_index], accepted_bytes[section_index], cursor))
      return 0;
    if (m68k_decode_ir_ensure_candidate_at(decode, section_index, cursor, max_cpu, &candidate,
        m68k_diag_sink(NULL)) != 0) {
      return -1;
    }
    if (candidate == NULL || candidate->byte_count == 0U || cursor > UINT32_MAX - candidate->byte_count)
      return 0;
    if (accepted_range_has_code_byte_local(accepted_bytes[section_index], section->size, cursor,
        candidate->byte_count)) {
      return 0;
    }
    if (first == NULL) {
      first = candidate;
      stride = candidate->byte_count;
    } else if (candidate->byte_count != stride || candidate->asm_form_index != first->asm_form_index ||
        candidate->disasm_form_index != first->disasm_form_index) {
      return 0;
    }
    ++run_count;
    cursor += candidate->byte_count;
  }
  if (cursor != table_offset || run_count < 2U || stride == 0U || run_count > entry_limit) return 0;
  cursor = run_start + stride;
  *out_entry_count = 0U;
  while (cursor <= table_offset && *out_entry_count < entry_limit) {
    out_entries[(*out_entry_count)++] = cursor;
    if (cursor > UINT32_MAX - stride) break;
    cursor += stride;
  }
  return *out_entry_count >= 2U;
}

static int scan_indexed_forward_inline_tail_entries(M68kDecodeIR *decode, uint8_t max_cpu, size_t section_index,
    const M68kDecodeSectionIR *section, const M68kDecodeCandidate *site_candidate, uint8_t **accepted_start,
    uint8_t **accepted_bytes, uint32_t *out_entries, uint32_t entry_limit, uint32_t *out_entry_count) {
  const uint32_t scan_limit = 64U;
  uint32_t table_offset = 0U;
  uint32_t cursor;
  uint32_t stride = 0U;
  uint32_t run_count = 0U;
  const M68kDecodeCandidate *first = NULL;
  if (out_entry_count != NULL) *out_entry_count = 0U;
  if (decode == NULL || section == NULL || site_candidate == NULL || accepted_start == NULL ||
      accepted_bytes == NULL || out_entries == NULL || out_entry_count == NULL || entry_limit == 0U ||
      section_index >= decode->section_count || site_candidate->byte_count == 0U ||
      site_candidate->offset > UINT32_MAX - site_candidate->byte_count ||
      !candidate_indexed_control_table_base_offset(section, site_candidate, &table_offset)) {
    return 0;
  }
  if (table_offset != site_candidate->offset + site_candidate->byte_count || table_offset >= section->size)
    return 0;
  cursor = table_offset;
  *out_entry_count = 0U;
  while (cursor < section->size && cursor - table_offset <= scan_limit && *out_entry_count < entry_limit) {
    const M68kDecodeCandidate *candidate = NULL;
    if (accepted_offset_is_interior(section, accepted_start[section_index], accepted_bytes[section_index], cursor))
      return 0;
    if (m68k_decode_ir_ensure_candidate_at(decode, section_index, cursor, max_cpu, &candidate,
        m68k_diag_sink(NULL)) != 0) {
      return -1;
    }
    if (candidate == NULL || candidate->byte_count == 0U || cursor > UINT32_MAX - candidate->byte_count)
      return 0;
    if (accepted_range_has_code_byte_local(accepted_bytes[section_index], section->size, cursor,
        candidate->byte_count)) {
      return 0;
    }
    if (candidate_has_branch_target_in_range(candidate, section->section_index, table_offset, cursor)) {
      out_entries[(*out_entry_count)++] = cursor;
      return run_count >= 2U && *out_entry_count >= 2U;
    }
    if (first == NULL) {
      first = candidate;
      stride = candidate->byte_count;
    } else if (candidate->byte_count != stride || candidate->asm_form_index != first->asm_form_index ||
        candidate->disasm_form_index != first->disasm_form_index) {
      return 0;
    }
    if (run_count != 0U) {
      out_entries[(*out_entry_count)++] = cursor;
    }
    ++run_count;
    cursor += candidate->byte_count;
  }
  return 0;
}

static int scan_forward_branch_terminated_stub_entry(M68kDecodeIR *decode, uint8_t max_cpu,
    size_t section_index, const M68kDecodeSectionIR *section, uint8_t **accepted_start,
    uint8_t **accepted_bytes, uint32_t entry_start, uint32_t entry_limit, uint32_t *out_entry_end,
    uint32_t *out_branch_relative_offset, uint32_t *out_target_offset) {
  uint32_t cursor;
  if (out_entry_end != NULL) *out_entry_end = 0U;
  if (out_branch_relative_offset != NULL) *out_branch_relative_offset = 0U;
  if (out_target_offset != NULL) *out_target_offset = 0U;
  if (decode == NULL || section == NULL || accepted_start == NULL || accepted_bytes == NULL ||
      out_entry_end == NULL || out_branch_relative_offset == NULL || out_target_offset == NULL ||
      section_index >= decode->section_count || entry_start >= section->size || entry_limit == 0U) {
    return 0;
  }
  cursor = entry_start;
  while (cursor < section->size && cursor - entry_start <= entry_limit) {
    const M68kDecodeCandidate *candidate = NULL;
    uint8_t target_kind = 0U;
    uint32_t target_offset = 0U;
    if (accepted_offset_is_interior(section, accepted_start[section_index], accepted_bytes[section_index], cursor))
      return 0;
    if (m68k_decode_ir_ensure_candidate_at(decode, section_index, cursor, max_cpu, &candidate,
        m68k_diag_sink(NULL)) != 0) {
      return -1;
    }
    if (candidate == NULL || candidate->byte_count == 0U || cursor > UINT32_MAX - candidate->byte_count)
      return 0;
    if (accepted_range_has_code_byte_local(accepted_bytes[section_index], section->size, cursor,
        candidate->byte_count)) {
      return 0;
    }
    if (candidate_single_direct_nonfallthrough_control_target(section, candidate, &target_kind,
        &target_offset)) {
      if (target_kind != M68K_DECODE_TARGET_BRANCH || target_offset <= cursor + candidate->byte_count)
        return 0;
      *out_entry_end = cursor + candidate->byte_count;
      *out_branch_relative_offset = cursor - entry_start;
      *out_target_offset = target_offset;
      return 1;
    }
    if (candidate_has_decoded_direct_control_target(candidate) || !candidate_has_normal_fallthrough(candidate))
      return 0;
    cursor += candidate->byte_count;
  }
  return 0;
}

static int scan_indexed_forward_branch_terminated_stub_entries(M68kDecodeIR *decode, uint8_t max_cpu,
    size_t section_index, const M68kDecodeSectionIR *section, const M68kDecodeCandidate *site_candidate,
    uint8_t **accepted_start, uint8_t **accepted_bytes, uint32_t *out_entries, uint32_t entry_limit,
    uint32_t *out_entry_count) {
  const uint32_t max_entry_size = 32U;
  uint32_t table_offset = 0U;
  uint32_t first_end = 0U;
  uint32_t branch_relative_offset = 0U;
  uint32_t common_target = 0U;
  uint32_t stride;
  uint32_t cursor;
  if (out_entry_count != NULL) *out_entry_count = 0U;
  if (decode == NULL || section == NULL || site_candidate == NULL || accepted_start == NULL ||
      accepted_bytes == NULL || out_entries == NULL || out_entry_count == NULL || entry_limit == 0U ||
      section_index >= decode->section_count || site_candidate->byte_count == 0U ||
      site_candidate->offset > UINT32_MAX - site_candidate->byte_count ||
      !candidate_indexed_control_table_base_offset(section, site_candidate, &table_offset)) {
    return 0;
  }
  if (table_offset != site_candidate->offset + site_candidate->byte_count || table_offset >= section->size)
    return 0;
  if (scan_forward_branch_terminated_stub_entry(decode, max_cpu, section_index, section, accepted_start,
      accepted_bytes, table_offset, max_entry_size, &first_end, &branch_relative_offset, &common_target) < 1) {
    return 0;
  }
  if (first_end <= table_offset || first_end > common_target) return 0;
  stride = first_end - table_offset;
  if (stride == 0U || stride > max_entry_size) return 0;
  cursor = table_offset;
  *out_entry_count = 0U;
  while (cursor < common_target && *out_entry_count < entry_limit) {
    uint32_t entry_end = 0U;
    uint32_t entry_branch_relative_offset = 0U;
    uint32_t target_offset = 0U;
    int scan_result = scan_forward_branch_terminated_stub_entry(decode, max_cpu, section_index, section,
      accepted_start, accepted_bytes, cursor, max_entry_size, &entry_end, &entry_branch_relative_offset,
      &target_offset);
    if (scan_result < 0) return -1;
    if (scan_result == 0 || entry_end != cursor + stride ||
        entry_branch_relative_offset != branch_relative_offset || target_offset != common_target) {
      break;
    }
    out_entries[(*out_entry_count)++] = cursor;
    if (cursor > UINT32_MAX - stride) break;
    cursor += stride;
  }
  return *out_entry_count >= 2U;
}

static int replay_runtime_sink_provenance_fallthrough(const M68kObject *object, M68kDecodeIR *decode,
    const M68kFactsV2RelocationLookup *relocation_lookup, M68kRuntimeAddressSpace *runtime_addresses,
    M68kFactIR *facts, M68kFactsV2WorkQueue *queue, M68kFactsV2Profile *profile, size_t section_index,
    uint32_t offset, const M68kFactsV2TraceState *initial_state, uint8_t **accepted_start,
    uint8_t **accepted_bytes, uint8_t max_cpu) {
  const uint32_t replay_limit = 8U;
  const M68kDecodeSectionIR *section;
  M68kFactsV2TraceState state;
  uint32_t cursor = offset;
  uint32_t step;
  if (object == NULL || decode == NULL || runtime_addresses == NULL || facts == NULL || profile == NULL ||
      initial_state == NULL || accepted_start == NULL || accepted_bytes == NULL ||
      section_index >= decode->section_count) {
    return -1;
  }
  section = &decode->sections[section_index];
  state = *initial_state;
  for (step = 0U; step < replay_limit && cursor < section->size; ++step) {
    const M68kDecodeCandidate *candidate = NULL;
    M68kDecodeCandidate candidate_copy;
    M68kFactsV2TraceState next_state;
    uint32_t next_cursor;
    if (!accepted_start[section_index][cursor]) return 0;
    if (m68k_decode_ir_ensure_candidate_at(decode, section_index, cursor, max_cpu, &candidate,
        m68k_diag_sink(NULL)) != 0) {
      return -1;
    }
    if (candidate == NULL) return 0;
    candidate_copy = *candidate;
    candidate = &candidate_copy;
    if (queue != NULL && trace_state_mark_inline_resume(section, candidate, &state)) {
      uint32_t runtime = 0U;
      uint8_t has_runtime = (uint8_t)runtime_address_space_source_to_runtime_near(runtime_addresses,
        section_index, cursor, 0U, 0U, &runtime);
      return enqueue_code_start_runtime_ex(facts, queue, profile, section_index, cursor,
        M68K_FACT_CONFIDENCE_TOOL_INFERRED, M68K_FACT_CODE_START_REASON_FALLTHROUGH,
        section_index, offset, has_runtime, runtime, &state, M68K_FACTS_V2_TRACE_CONTINUATION_VARIANT);
    }
    if (trace_state_record_runtime_copy(decode, runtime_addresses, facts, profile, section_index, section, candidate,
        &state, max_cpu) != 0) {
      return -1;
    }
    if (trace_state_record_runtime_sink_ref(runtime_addresses, facts, object->platform_backend_kind,
        section_index, section, accepted_start[section_index], accepted_bytes[section_index],
        candidate, &state) != 0) {
      return -1;
    }
    if (trace_state_record_runtime_storage_sink_ref(runtime_addresses, facts, object->platform_backend_kind,
        section_index, section, candidate, &state) != 0) {
      return -1;
    }
    if (trace_state_after_candidate(section_index, section, candidate, &state, relocation_lookup, facts,
        runtime_addresses, accepted_start[section_index], accepted_bytes[section_index], &next_state,
        queue != NULL ? queue->arena : NULL, profile) != 0)
      return -1;
    if (queue != NULL && trace_state_can_drive_indirect_control(&state)) {
      if (enqueue_immediate_indirect_target_set(decode, facts, queue, accepted_start, accepted_bytes, profile,
          max_cpu, section_index, section, candidate, runtime_addresses, &next_state) != 0)
        return -1;
      if (enqueue_traced_indirect_control_target(decode, facts, queue, accepted_start, accepted_bytes,
          profile, max_cpu, section_index, candidate, runtime_addresses, &state) != 0)
        return -1;
      if (enqueue_traced_copied_entry_control_target(decode, facts, queue, accepted_start, accepted_bytes,
          profile, max_cpu, section_index, candidate, &state) != 0)
        return -1;
    }
    if (!candidate_has_normal_fallthrough(candidate) || candidate_has_control_target_local(candidate))
      return 0;
    if (candidate->byte_count > UINT32_MAX - cursor) return 0;
    next_cursor = cursor + candidate->byte_count;
    if (next_cursor <= cursor) return 0;
    if (next_cursor >= section->size) return 0;
    if (!accepted_start[section_index][next_cursor]) {
      uint32_t fallthrough_runtime = 0U;
      uint8_t fallthrough_has_runtime = (uint8_t)runtime_address_space_source_to_runtime_near(runtime_addresses,
        section_index, next_cursor, 0U, 0U, &fallthrough_runtime);
      uint8_t fallthrough_confidence = candidate_has_generated_conditional_branch_flow(candidate)
        ? M68K_FACT_CONFIDENCE_TOOL_INFERRED : M68K_FACT_CONFIDENCE_SPECULATIVE;
      if (queue != NULL && trace_state_can_drive_indirect_control(&next_state)) {
        if (enqueue_code_start_runtime_ex(facts, queue, profile, section_index, next_cursor,
            fallthrough_confidence, M68K_FACT_CODE_START_REASON_FALLTHROUGH, section_index, cursor,
            fallthrough_has_runtime, fallthrough_runtime, &next_state, 1U) != 0)
          return -1;
      }
      return 0;
    }
    cursor = next_cursor;
    state = next_state;
  }
  return 0;
}

static int candidate_preserves_trace_state_across_jump(const M68kDecodeCandidate *candidate) {
  M68kInstructionIR instruction;
  const M68kSimFormMetadata *metadata;
  size_t operand_index;
  if (candidate == NULL || m68k_decode_candidate_to_instruction(candidate, &instruction) != 0) return 0;
  metadata = m68k_sim_metadata_for_instruction(&instruction);
  if (metadata == NULL || metadata->flow_kind != M68K_SIM_FLOW_JUMP ||
      metadata->sp_effect_count != 0U) {
    return 0;
  }
  for (operand_index = 0U; operand_index < instruction.operand_count && operand_index < 4U; ++operand_index) {
    uint8_t access = metadata->operand_access_kinds[operand_index];
    if (access == M68K_SIM_ACCESS_REGISTER_WRITE || access == M68K_SIM_ACCESS_REGISTER_LIST_WRITE) return 0;
  }
  return 1;
}

static int candidate_is_trap_instruction(const M68kDecodeCandidate *candidate) {
  uint32_t vector = 0U;
  return candidate != NULL &&
    candidate->mnemonic_id == M68K_ASM_MNEMONIC_TRAP &&
    candidate->operand_count == 1U &&
    operand_immediate_value(candidate->operand_kinds[0], &candidate->operands[0], &vector) &&
    vector <= 15U;
}

static int trace_state_record_target_loader_file_transfer(const M68kObject *object,
    const M68kAnalysisPolicy *policy, M68kFactIR *facts, size_t section_index,
    const M68kDecodeCandidate *candidate, const M68kFactsV2TraceState *state) {
  const M68kFactsV2TraceValue *path;
  const M68kFactsV2TraceValue *destination;
  int append_result;
  if (object == NULL || policy == NULL || facts == NULL || candidate == NULL || state == NULL) return -1;
  if (object->platform_backend_kind != M68K_PLATFORM_BACKEND_AMIGA_HUNK) return 0;
  if (strcmp(policy->source_context_kind, "disk_entry") != 0 || policy->source_context_disk_path[0] == '\0')
    return 0;
  if (!candidate_is_trap_instruction(candidate)) return 0;
  path = &state->a[0];
  destination = &state->a[1];
  if (path->kind != M68K_FACTS_V2_TRACE_SOURCE_OFFSET) return 0;
  if (destination->kind != M68K_FACTS_V2_TRACE_RUNTIME_ADDRESS &&
      destination->kind != M68K_FACTS_V2_TRACE_CONSTANT) {
    return 0;
  }
  append_result = append_platform_media_transfer_fact(facts, section_index, candidate->offset,
    path->section_index, path->value, destination->value, 0U,
    M68K_RECOVERED_PLATFORM_TRANSFER_SOURCE_TARGET_LOADER_FILE,
    M68K_FACT_CONFIDENCE_TOOL_INFERRED);
  return append_result < 0 ? -1 : 0;
}

static int target_prefix_uses_trace_indirect_control(M68kDecodeIR *decode, size_t section_index,
    uint32_t target_offset, const M68kFactsV2TraceState *trace_state, uint8_t max_cpu) {
  /* Scheduling demand only: follow a bounded local CFG to an indirect use of
   * an incoming address register. Acceptance, ownership and full value transfer
   * remain in the ordinary worklist. Unknown calls are not preservation proofs. */
  enum { SCAN_LIMIT = 64 };
  struct { uint32_t offset; uint8_t live; } pending[SCAN_LIMIT];
  size_t count = 0U, next = 0U;
  uint8_t live = 0U;
  const M68kDecodeSectionIR *section;
  if (decode == NULL || trace_state == NULL || section_index >= decode->section_count)
    return 0;
  for (uint8_t reg = 0U; reg < 8U; ++reg)
    if (!(trace_state->call_exposed_address_registers & (1U << reg)) &&
        trace_value_can_drive_indirect_control(&trace_state->a[reg])) live |= (uint8_t)(1U << reg);
  if (!live) return 0;
  section = &decode->sections[section_index];
  pending[count].offset = target_offset; pending[count++].live = live;
  while (next < count) {
    const M68kDecodeCandidate *candidate = NULL;
    M68kInstructionIR instruction;
    const M68kSimFormMetadata *metadata;
    M68kFactsV2TraceState survivors;
    uint32_t cursor = pending[next].offset;
    uint8_t mask = pending[next++].live;
    uint32_t successors[M68K_DECODE_IR_MAX_TARGETS + 1U];
    size_t successor_count = 0U;
    if (cursor >= section->size || !mask) continue;
    if (m68k_decode_ir_ensure_candidate_at(decode, section_index, cursor, max_cpu, &candidate,
        m68k_diag_sink(NULL)) != 0 || candidate == NULL ||
        m68k_decode_candidate_to_instruction(candidate, &instruction) != 0) continue;
    metadata = m68k_sim_metadata_for_instruction(&instruction);
    if (metadata == NULL) continue;
    if (metadata->flow_kind == M68K_SIM_FLOW_CALL || metadata->flow_kind == M68K_SIM_FLOW_JUMP) {
      for (size_t op = 0U; op < candidate->operand_count && op < instruction.operand_count && op < 4U; ++op) {
        uint8_t reg = 0U;
        if (metadata->operand_access_kinds[op] == M68K_SIM_ACCESS_BRANCH_TARGET &&
            metadata->operand_result_kinds[op] == M68K_SIM_RESULT_CONTROL_TARGET &&
            operand_is_control_address_register_indirect(candidate->operand_kinds[op],
              &candidate->operands[op], &reg) && reg < 8U && (mask & (1U << reg))) return 1;
      }
    }
    if (metadata->flow_kind == M68K_SIM_FLOW_CALL || metadata->flow_kind == M68K_SIM_FLOW_TRAP) continue;
    trace_state_init_unknown(&survivors);
    for (uint8_t reg = 0U; reg < 8U; ++reg)
      if (mask & (1U << reg)) survivors.a[reg] = trace_state->a[reg];
    trace_state_kill_register_writes(candidate, &survivors);
    for (uint8_t reg = 0U; reg < 8U; ++reg)
      if (!trace_value_can_drive_indirect_control(&survivors.a[reg])) mask &= (uint8_t)~(1U << reg);
    if (!mask) continue;
    for (size_t i = 0U; i < candidate->target_count; ++i) {
      const M68kDecodeTarget *target = &candidate->targets[i];
      if (target->kind != M68K_DECODE_TARGET_DATA && target->has_section &&
          target->section_index == section_index && target->offset < section->size)
        successors[successor_count++] = target->offset;
    }
    if (candidate_has_normal_fallthrough(candidate) && candidate->byte_count &&
        candidate->byte_count <= UINT32_MAX - cursor)
      successors[successor_count++] = cursor + candidate->byte_count;
    for (size_t i = 0U; i < successor_count; ++i) {
      size_t seen;
      for (seen = 0U; seen < count; ++seen)
        if (pending[seen].offset == successors[i] && pending[seen].live == mask) break;
      if (seen != count || count == SCAN_LIMIT) continue;
      pending[count].offset = successors[i]; pending[count++].live = mask;
    }
  }
  return 0;
}

static int target_prefix_uses_trace_runtime_sink(M68kDecodeIR *decode, const M68kFactsV2RelocationLookup *relocation_lookup,
    const M68kRuntimeAddressSpace *runtime_addresses, M68kFactIR *facts, uint8_t platform_kind,
    uint8_t **accepted_start, uint8_t **accepted_bytes, size_t section_index, uint32_t target_offset,
    const M68kFactsV2TraceState *trace_state, Arena *arena, uint8_t max_cpu) {
  const uint32_t scan_limit = 8U;
  const M68kDecodeSectionIR *section;
  M68kFactsV2TraceState state;
  uint32_t cursor = target_offset;
  uint32_t step;
  if (decode == NULL || relocation_lookup == NULL || runtime_addresses == NULL || facts == NULL ||
      accepted_start == NULL || accepted_bytes == NULL || trace_state == NULL ||
      section_index >= decode->section_count || !trace_state_can_drive_runtime_sink(platform_kind, trace_state)) {
    return 0;
  }
  section = &decode->sections[section_index];
  state = *trace_state;
  for (step = 0U; step < scan_limit && cursor < section->size; ++step) {
    const M68kDecodeCandidate *candidate = NULL;
    M68kFactsV2TraceState next_state;
    uint32_t sink_address = 0U;
    if (m68k_decode_ir_ensure_candidate_at(decode, section_index, cursor, max_cpu, &candidate,
        m68k_diag_sink(NULL)) != 0 || candidate == NULL) {
      return 0;
    }
    if (candidate->mnemonic_id == M68K_ASM_MNEMONIC_MOVE && candidate->size_suffix == 'l' &&
        candidate->operand_count == 2U &&
        (operand_is_data_register_direct(&candidate->operands[0], NULL) ||
         operand_is_address_register_direct(&candidate->operands[0], NULL)) &&
        trace_state_operand_runtime_address(&state, candidate, 1U, &sink_address) &&
        platform_facts_v2_is_runtime_address_sink(platform_kind, sink_address)) {
      return 1;
    }
    if (trace_state_after_candidate(section_index, section, candidate, &state, relocation_lookup, facts,
        runtime_addresses, accepted_start[section_index], accepted_bytes[section_index], &next_state, arena,
        NULL) != 0)
      return 0;
    state = next_state;
    if (!candidate_has_normal_fallthrough(candidate) || candidate_has_control_target_local(candidate)) return 0;
    if (candidate->byte_count == 0U || candidate->byte_count > UINT32_MAX - cursor) return 0;
    cursor += candidate->byte_count;
  }
  return 0;
}

static int accept_platform_opcode_call(const M68kObject *object, const M68kDecodeSectionIR *section,
    M68kFactIR *facts, M68kFactsV2WorkQueue *queue, M68kFactsV2Profile *profile,
    const M68kFactsV2WorkItem *item, uint8_t **accepted_start, uint8_t **accepted_bytes) {
  PlatformFactsV2ResolvedCall call_info;
  M68kFact fact;
  uint32_t fallthrough;
  uint16_t opcode;
  if (object == NULL || section == NULL || facts == NULL || queue == NULL || item == NULL ||
      accepted_start == NULL || accepted_bytes == NULL || section->data == NULL ||
      item->offset + 2U > section->size) {
    return 0;
  }
  opcode = m68k_read_u16be(section->data + item->offset);
  if (!platform_facts_v2_resolve_opcode_call(object->platform_backend_kind, opcode, &call_info)) return 0;
  accepted_start[item->section_index][item->offset] = 1U;
  accepted_bytes[item->section_index][item->offset] = 1U;
  accepted_bytes[item->section_index][item->offset + 1U] = 1U;
  memset(&fact, 0, sizeof(fact));
  fact.kind = M68K_FACT_CODE_ACCEPTED;
  fact.confidence = item->confidence;
  fact.section_index = item->section_index;
  fact.offset = item->offset;
  fact.reason = item->reason;
  fact.has_runtime_address = item->has_runtime_address;
  fact.runtime_address = item->runtime_address;
  fact.source_section_index = item->source_section_index;
  fact.source_offset = item->source_offset;
  fact.size = 2U;
  fact.platform_record_kind = opcode;
  if (m68k_fact_ir_append(facts, &fact) != 0) return -1;
  if (profile != NULL) ++profile->platform_call_count;
  fallthrough = item->offset + 2U;
  if (fallthrough < section->size) {
    uint8_t has_runtime = item->has_runtime_address;
    uint32_t runtime = item->runtime_address;
    if (has_runtime && runtime <= UINT32_MAX - 2U) runtime += 2U;
    if (enqueue_code_start_runtime(facts, queue, profile, item->section_index, fallthrough,
        M68K_FACT_CONFIDENCE_TOOL_INFERRED, M68K_FACT_CODE_START_REASON_LINKAGE_API_ENTRY,
        item->section_index, item->offset, has_runtime, runtime, &item->trace_state) != 0) {
      return -1;
    }
  }
  return 1;
}

static int run_reachable_fixed_point(const M68kObject *object, M68kDecodeIR *decode, M68kFactIR *facts,
    const M68kAnalysisPolicy *policy,
    const M68kFactsV2RelocationLookup *relocation_lookup, M68kFactsV2WorkQueue *queue,
    M68kRuntimeAddressSpace *runtime_addresses,
    uint8_t **accepted_start, uint8_t **accepted_bytes,
    uint32_t *out_accepted_count, M68kFactsV2Profile *profile, uint8_t max_cpu,
    M68kDiagSink diagnostics) {
  M68kFactsV2WorkItem item;
  uint32_t accepted_count = 0U;
  int profile_reachable_phases = reachable_profile_enabled_local();
  if (object == NULL || decode == NULL || facts == NULL || queue == NULL || runtime_addresses == NULL ||
      accepted_start == NULL || accepted_bytes == NULL || out_accepted_count == NULL || profile == NULL) {
    m68k_diag_add(diagnostics, M68K_DIAG_SEVERITY_ERROR, M68K_DIAG_CODE_RENDER_FAILED,
      "reachable fixed point received invalid arguments");
    return -1;
  }
  while (work_queue_pop(queue, &item)) {
    const M68kDecodeSectionIR *section;
    const M68kDecodeCandidate *candidate;
    M68kDecodeCandidate candidate_copy;
    M68kFactsV2TraceState next_trace_state;
    size_t target_index;
    clock_t phase_start;
    int validation_result;
    int already_accepted;
    if (item.section_index >= decode->section_count) continue;
    section = &decode->sections[item.section_index];
    if (item.offset >= section->size) continue;
    already_accepted = accepted_start[item.section_index][item.offset] != 0U;
    phase_start = profile_phase_start_local(profile_reachable_phases);
    if (m68k_decode_ir_ensure_candidate_at(decode, item.section_index, item.offset, max_cpu, &candidate,
        m68k_diag_sink(NULL)) != 0) {
      profile_phase_add_local(profile_reachable_phases, &profile->fixed_point_reachable_decode_seconds,
        phase_start);
      m68k_diag_addf(diagnostics, M68K_DIAG_SEVERITY_ERROR, M68K_DIAG_CODE_DECODE_FAILED,
        "reachable fixed point decode failed at %u:%08X", (unsigned)item.section_index, (unsigned)item.offset);
      return -1;
    }
    profile_phase_add_local(profile_reachable_phases, &profile->fixed_point_reachable_decode_seconds,
      phase_start);
    if (candidate == NULL) {
      int platform_opcode_result = accept_platform_opcode_call(object, section, facts, queue, profile, &item,
        accepted_start, accepted_bytes);
      if (platform_opcode_result < 0) return -1;
      if (platform_opcode_result > 0) continue;
      int appended_violation = 0;
      if (accepted_offset_is_interior(section, accepted_start[item.section_index],
          accepted_bytes[item.section_index], item.offset)) {
        if (append_violation_fact(facts, item.section_index, item.offset, item.offset) != 0) return -1;
        appended_violation = 1;
      }
      if (item.confidence >= M68K_FACT_CONFIDENCE_REQUIRED) {
        if (!appended_violation &&
            append_violation_fact(facts, item.section_index, item.offset, item.offset) != 0) return -1;
        facts_v2_record_required_instruction_failure(profile, &item);
      }
      continue;
    }
    candidate_copy = *candidate;
    candidate = &candidate_copy;
    if (trace_state_mark_inline_resume(section, candidate, &item.trace_state))
      item.allow_trace_variant = M68K_FACTS_V2_TRACE_CONTINUATION_VARIANT;
    /* Continuation-bearing states use the normal bounded work queue even when
     * code is already accepted. A short linear replay loses values before a
     * distant selector or at its intervening branches. Acceptance is separate
     * from propagation: never count or classify these instructions twice. */
    /* Source-only discovery may accept a bridge before a real entry path
     * reaches it. That later lineage must traverse its control edges too;
     * the short sink replay stops at branches and absolute tail jumps.
     * Queue identity/variant bounds still limit replay; acceptance is not
     * counted again, and unphased roots keep their existing refusal. */
    /* A demanded incoming control value must cross accepted branch edges via
     * the same bounded queue; linear replay stops before a branching dispatcher. */
    if (already_accepted && item.allow_trace_variant != M68K_FACTS_V2_TRACE_CONTINUATION_VARIANT &&
        !(item.allow_trace_variant == M68K_FACTS_V2_TRACE_CONTROL_INPUT_VARIANT &&
          trace_state_can_drive_indirect_control(&item.trace_state)) &&
        !item.trace_state.established_entry_lineage) {
      if (item.has_runtime_address || item.allow_trace_variant) {
        if (replay_runtime_sink_provenance_fallthrough(object, decode, relocation_lookup, runtime_addresses, facts,
            queue, profile, item.section_index, item.offset, &item.trace_state, accepted_start, accepted_bytes,
            max_cpu) != 0) {
          return -1;
        }
      }
      if (enqueue_backward_sliced_indirect_table_targets(decode, facts, relocation_lookup, queue, accepted_start,
          accepted_bytes, profile, max_cpu, item.section_index, section, candidate, runtime_addresses) != 0) {
        return -1;
      }
      continue;
    }
    if (!already_accepted) {
      phase_start = profile_phase_start_local(profile_reachable_phases);
      validation_result = validate_reachable_candidate_for_acceptance(policy, facts, &item, section, candidate,
        accepted_start, accepted_bytes, &accepted_count, profile);
      profile_phase_add_local(profile_reachable_phases, &profile->fixed_point_reachable_validate_seconds,
        phase_start);
      if (validation_result < 0) {
        m68k_diag_addf(diagnostics, M68K_DIAG_SEVERITY_ERROR, M68K_DIAG_CODE_RENDER_FAILED,
          "reachable fixed point validation failed at %u:%08X", (unsigned)item.section_index,
          (unsigned)item.offset);
        return -1;
      }
      if (validation_result > 0) continue;
      phase_start = profile_phase_start_local(profile_reachable_phases);
      if (mark_accepted_bytes(accepted_bytes[item.section_index], candidate, section->size) != 0) {
        m68k_diag_addf(diagnostics, M68K_DIAG_SEVERITY_ERROR, M68K_DIAG_CODE_RENDER_FAILED,
          "reachable fixed point accepted-byte marking failed at %u:%08X", (unsigned)item.section_index,
          (unsigned)item.offset);
        return -1;
      }
      accepted_start[item.section_index][item.offset] = 1U;
      {
        M68kFact fact;
        memset(&fact, 0, sizeof(fact));
        fact.kind = M68K_FACT_CODE_ACCEPTED;
        fact.confidence = item.confidence;
        fact.section_index = item.section_index;
        fact.offset = item.offset;
        fact.reason = item.reason;
        fact.has_runtime_address = item.has_runtime_address;
        fact.runtime_address = item.runtime_address;
        fact.source_section_index = item.source_section_index;
        fact.source_offset = item.source_offset;
        fact.size = candidate->byte_count;
        if (m68k_fact_ir_append(facts, &fact) != 0) {
          m68k_diag_addf(diagnostics, M68K_DIAG_SEVERITY_ERROR, M68K_DIAG_CODE_RENDER_FAILED,
            "reachable fixed point code fact append failed at %u:%08X", (unsigned)item.section_index,
            (unsigned)item.offset);
          return -1;
        }
      }
      ++accepted_count;
      profile_phase_add_local(profile_reachable_phases, &profile->fixed_point_reachable_accept_seconds,
        phase_start);
    }
    if (trace_state_record_runtime_copy(decode, runtime_addresses, facts, profile, item.section_index, section,
        candidate, &item.trace_state, max_cpu) != 0)
    {
      m68k_diag_addf(diagnostics, M68K_DIAG_SEVERITY_ERROR, M68K_DIAG_CODE_RENDER_FAILED,
        "reachable fixed point runtime-copy recording failed at %u:%08X", (unsigned)item.section_index,
        (unsigned)item.offset);
      return -1;
    }
    if (trace_state_record_runtime_sink_ref(runtime_addresses, facts, object->platform_backend_kind,
        item.section_index, section, accepted_start[item.section_index], accepted_bytes[item.section_index],
        candidate, &item.trace_state) != 0) {
      return -1;
    }
    if (trace_state_record_runtime_storage_sink_ref(runtime_addresses, facts, object->platform_backend_kind,
        item.section_index, section, candidate, &item.trace_state) != 0) {
      return -1;
    }
    if (trace_state_record_target_loader_file_transfer(object, policy, facts, item.section_index, candidate,
        &item.trace_state) != 0) {
      return -1;
    }
    {
      size_t segment_link_target_section = (size_t)-1;
      if (trace_state_candidate_loads_platform_loadseg_segment_link(decode, object->platform_backend_kind,
          candidate, &item.trace_state, &segment_link_target_section)) {
        profile_record_platform_loadseg_segment_link_access(profile, item.section_index, item.offset,
          segment_link_target_section < decode->section_count ? 1U : 0U, segment_link_target_section);
      }
    }
    if (trace_state_after_candidate(item.section_index, section, candidate, &item.trace_state, relocation_lookup,
        facts, runtime_addresses, accepted_start[item.section_index], accepted_bytes[item.section_index],
        &next_trace_state, queue->arena, profile) != 0)
      return -1;
    (void)trace_state_apply_platform_loadseg_helper_call(decode, object->platform_backend_kind,
      item.section_index, section, candidate, &item.trace_state, max_cpu, &next_trace_state);
    if (enqueue_immediate_indirect_target_set(decode, facts, queue, accepted_start, accepted_bytes, profile,
        max_cpu, item.section_index, section, candidate, runtime_addresses, &next_trace_state) != 0)
      return -1;
    if (enqueue_indexed_direct_control_stub_table_entries(decode, facts, queue, accepted_start, accepted_bytes,
        profile, max_cpu, item.section_index, section, candidate, runtime_addresses, &item.trace_state) != 0)
      return -1;
    phase_start = profile_phase_start_local(profile_reachable_phases);
    for (target_index = 0U; target_index < candidate->target_count; ++target_index) {
      const M68kDecodeTarget *target = &candidate->targets[target_index];
      uint32_t target_offset = target->offset;
      uint8_t target_has_runtime = 0U;
      uint32_t target_runtime = 0U;
      if (!target->has_section) continue;
      if (target->has_operand && candidate_operand_has_relocation_ref(relocation_lookup, facts,
          item.section_index, candidate, target->operand_index)) {
        continue;
      }
      if (target->kind != M68K_DECODE_TARGET_DATA) {
        uint32_t runtime_address = 0U;
        uint32_t mapped_offset = 0U;
        if (candidate_absolute_control_address(candidate, &runtime_address)) {
          if (runtime_unphased_absolute_control(runtime_addresses, item.section_index, &item.trace_state)) continue;
          if (!runtime_address_space_translate(runtime_addresses, item.section_index, runtime_address,
              section->size, &mapped_offset)) {
            continue;
          }
          target_offset = mapped_offset;
          target_has_runtime = 1U;
          target_runtime = runtime_address;
        } else if (runtime_address_space_source_to_runtime_near(runtime_addresses, item.section_index,
            target_offset, item.has_runtime_address, item.runtime_address, &target_runtime)) {
          target_has_runtime = 1U;
        }
      }
      if (target_offset >= section->size) continue;
      if (append_xref_fact(facts, item.section_index, item.offset, target_offset,
          M68K_FACT_CONFIDENCE_TOOL_INFERRED) != 0) return -1;
      if (accepted_offset_is_interior(section, accepted_start[item.section_index],
          accepted_bytes[item.section_index], target_offset)) {
        if (append_violation_fact(facts, item.section_index, item.offset, target_offset) != 0) return -1;
        continue;
      }
      if (m68k_fact_ir_append_label_request(facts, item.section_index, target_offset,
          M68K_FACT_CONFIDENCE_TOOL_INFERRED) != 0) return -1;
      if (target->kind == M68K_DECODE_TARGET_DATA ||
          decode_target_is_indexed_control_operand_base(candidate, target)) {
        continue;
      }
      {
        const M68kDecodeCandidate *target_candidate = NULL;
        const M68kFactsV2TraceState *target_trace_state = &next_trace_state;
        M68kFactsV2TraceState proved_call_inputs;
        uint8_t allow_trace_variant = 0U;
        if (candidate_preserves_trace_state_across_jump(candidate)) {
          target_trace_state = &item.trace_state;
        }
        if (m68k_decode_ir_ensure_candidate_at(decode, item.section_index, target_offset, max_cpu,
            &target_candidate, m68k_diag_sink(NULL)) != 0) return -1;
        if (target_candidate == NULL) continue;
        if (item.allow_trace_variant == M68K_FACTS_V2_TRACE_CONTINUATION_VARIANT ||
            trace_state_has_continuation_input(target_trace_state)) {
          allow_trace_variant = M68K_FACTS_V2_TRACE_CONTINUATION_VARIANT;
        } else if (item.allow_trace_variant == M68K_FACTS_V2_TRACE_CONTROL_INPUT_VARIANT &&
            target->kind != M68K_DECODE_TARGET_CALL &&
            trace_state_can_drive_indirect_control(target_trace_state)) {
          allow_trace_variant = M68K_FACTS_V2_TRACE_CONTROL_INPUT_VARIANT;
        } else if (target_prefix_uses_trace_indirect_control(decode, item.section_index, target_offset,
            target_trace_state, max_cpu)) {
          allow_trace_variant = M68K_FACTS_V2_TRACE_CONTROL_INPUT_VARIANT;
          /* The legacy trace may retain values and memory slots across calls
           * for other analysis lanes. A new control context carries only
           * proved register inputs, never those unproved cached side effects. */
          trace_state_init_unknown(&proved_call_inputs);
          proved_call_inputs.established_entry_lineage = target_trace_state->established_entry_lineage;
          proved_call_inputs.call_exposed_address_registers = target_trace_state->call_exposed_address_registers;
          proved_call_inputs.call_exposed_data_registers = target_trace_state->call_exposed_data_registers;
          for (uint8_t reg = 0U; reg < 8U; ++reg) {
            if (!(target_trace_state->call_exposed_address_registers & (1U << reg)))
              proved_call_inputs.a[reg] = target_trace_state->a[reg];
            if (!(target_trace_state->call_exposed_data_registers & (1U << reg))) {
              proved_call_inputs.d[reg] = target_trace_state->d[reg];
              proved_call_inputs.d_low16_known |= target_trace_state->d_low16_known & (1U << reg);
              proved_call_inputs.d_low16_has_origin |= target_trace_state->d_low16_has_origin & (1U << reg);
              proved_call_inputs.d_low16[reg] = target_trace_state->d_low16[reg];
              proved_call_inputs.d_low16_origin_offset[reg] = target_trace_state->d_low16_origin_offset[reg];
            }
          }
          target_trace_state = &proved_call_inputs;
        }
        if (target_prefix_uses_trace_runtime_sink(decode, relocation_lookup, runtime_addresses, facts,
            object->platform_backend_kind, accepted_start, accepted_bytes, item.section_index, target_offset,
            target_trace_state, queue->arena, max_cpu) && allow_trace_variant == 0U) {
          allow_trace_variant = 1U;
        }
        if (target_has_runtime) {
          if (enqueue_code_start_runtime_evidence_ex(facts, queue, profile, item.section_index, target_offset,
              M68K_FACT_CONFIDENCE_TOOL_INFERRED, M68K_FACT_CODE_START_REASON_CONTROL_TARGET,
              M68K_CODE_ORIGIN_EVIDENCE_RUNTIME_CONTROL_TARGET, item.section_index, item.offset, 1U,
              target_runtime, target_trace_state, allow_trace_variant) != 0) return -1;
        } else {
          if (enqueue_code_start_runtime_evidence_ex(facts, queue, profile, item.section_index, target_offset,
              M68K_FACT_CONFIDENCE_TOOL_INFERRED, M68K_FACT_CODE_START_REASON_CONTROL_TARGET,
              M68K_CODE_ORIGIN_EVIDENCE_DIRECT_CONTROL_TARGET, item.section_index, item.offset, 0U, 0U,
              target_trace_state, allow_trace_variant) != 0) return -1;
        }
      }
    }
    profile_phase_add_local(profile_reachable_phases, &profile->fixed_point_reachable_target_seconds,
      phase_start);
    if (item.reason == M68K_FACT_CODE_START_REASON_CONTROL_TARGET &&
        enqueue_adjacent_direct_control_stub_table_entries(decode, facts, relocation_lookup, queue,
          accepted_start, accepted_bytes, profile, max_cpu, item.section_index, section, candidate,
          runtime_addresses) != 0) {
      return -1;
    }
    phase_start = profile_phase_start_local(profile_reachable_phases);
    if (enqueue_relocated_control_target(decode, facts, relocation_lookup, queue, accepted_start, accepted_bytes,
        profile, max_cpu, item.section_index, candidate) != 0) return -1;
    if (enqueue_runtime_alias_absolute_control_target(decode, facts, queue, accepted_start, accepted_bytes,
        profile, max_cpu, item.section_index, candidate, runtime_addresses, &next_trace_state) != 0) return -1;
    if (enqueue_source_bound_absolute_control_target(decode, policy, runtime_addresses, facts, queue,
        accepted_start, accepted_bytes, profile, item.section_index, candidate, &item.trace_state,
        max_cpu, diagnostics) != 0) return -1;
    if (enqueue_traced_indirect_control_target(decode, facts, queue, accepted_start, accepted_bytes,
        profile, max_cpu, item.section_index, candidate, runtime_addresses, &item.trace_state) != 0) return -1;
    if (enqueue_traced_copied_entry_control_target(decode, facts, queue, accepted_start, accepted_bytes,
        profile, max_cpu, item.section_index, candidate, &item.trace_state) != 0) return -1;
    if (enqueue_direct_indexed_stub_entries(decode, facts, queue, accepted_start, accepted_bytes,
        profile, max_cpu, item.section_index, section, candidate, runtime_addresses) != 0) {
      return -1;
    }
    if (enqueue_backward_sliced_indirect_table_targets(decode, facts, relocation_lookup, queue, accepted_start,
        accepted_bytes, profile, max_cpu, item.section_index, section, candidate, runtime_addresses) != 0) {
      return -1;
    }
    if (enqueue_interrupt_vector_store_target(decode, facts, queue, accepted_start, accepted_bytes,
        profile, max_cpu, object->platform_backend_kind, item.section_index, candidate, runtime_addresses,
        &item.trace_state) != 0) return -1;
    profile_phase_add_local(profile_reachable_phases, &profile->fixed_point_reachable_relocation_seconds,
      phase_start);
    phase_start = profile_phase_start_local(profile_reachable_phases);
    if (candidate_has_normal_fallthrough(candidate)) {
      M68kInstructionIR flow_instruction;
      const M68kSimFormMetadata *flow_metadata = NULL;
      if (m68k_decode_candidate_to_instruction(candidate, &flow_instruction) == 0)
        flow_metadata = m68k_sim_metadata_for_instruction(&flow_instruction);
      if (flow_metadata != NULL && (flow_metadata->flow_kind == M68K_SIM_FLOW_CALL ||
          flow_metadata->flow_kind == M68K_SIM_FLOW_TRAP)) {
        next_trace_state.call_exposed_address_registers = UINT8_MAX;
        next_trace_state.call_exposed_data_registers = UINT8_MAX;
        if (item.allow_trace_variant == M68K_FACTS_V2_TRACE_CONTINUATION_VARIANT ||
            item.allow_trace_variant == M68K_FACTS_V2_TRACE_CONTROL_INPUT_VARIANT)
          trace_state_drop_call_provenance(&next_trace_state);
        /* This recognizer supplies an explicit, independently checked result,
         * rather than preserving incoming continuation registers. */
        (void)trace_state_apply_platform_loadseg_helper_call(decode, object->platform_backend_kind,
          item.section_index, section, candidate, &item.trace_state, max_cpu, &next_trace_state);
      }
      uint32_t fallthrough = candidate->offset + candidate->byte_count;
      if (fallthrough < section->size) {
        uint32_t inline_resume = 0U;
        uint8_t fallthrough_has_runtime = 0U;
        uint32_t fallthrough_runtime = 0U;
        uint8_t fallthrough_allow_trace_variant =
          item.allow_trace_variant == M68K_FACTS_V2_TRACE_CONTINUATION_VARIANT ||
          item.allow_trace_variant == M68K_FACTS_V2_TRACE_CONTROL_INPUT_VARIANT
            ? item.allow_trace_variant
            : (uint8_t)(item.allow_trace_variant &&
                (trace_state_can_drive_indirect_control(&next_trace_state) ||
                 trace_state_can_drive_runtime_sink(object->platform_backend_kind, &next_trace_state)));
        uint8_t fallthrough_confidence = candidate_has_generated_conditional_branch_flow(candidate)
          ? M68K_FACT_CONFIDENCE_TOOL_INFERRED : M68K_FACT_CONFIDENCE_SPECULATIVE;
        if (item.has_runtime_address && item.runtime_address <= UINT32_MAX - candidate->byte_count) {
          fallthrough_has_runtime = 1U;
          fallthrough_runtime = item.runtime_address + candidate->byte_count;
        } else if (runtime_address_space_source_to_runtime_near(runtime_addresses, item.section_index, fallthrough,
            item.has_runtime_address, item.runtime_address, &fallthrough_runtime)) {
          fallthrough_has_runtime = 1U;
        }
        if (call_consumes_inline_string_payload(decode, section, candidate, fallthrough, &inline_resume, max_cpu)) {
          if (inline_resume < section->size) {
            if (fallthrough_has_runtime) {
              uint32_t inline_runtime = fallthrough_runtime;
              if (inline_resume >= fallthrough && inline_runtime <= UINT32_MAX - (inline_resume - fallthrough))
                inline_runtime += inline_resume - fallthrough;
              if (enqueue_code_start_runtime(facts, queue, profile, item.section_index, inline_resume,
                  M68K_FACT_CONFIDENCE_TOOL_INFERRED, M68K_FACT_CODE_START_REASON_INLINE_RESUME,
                  item.section_index, item.offset, 1U, inline_runtime, &next_trace_state) != 0) return -1;
            } else {
              if (enqueue_code_start_runtime_ex(facts, queue, profile, item.section_index, inline_resume,
                  M68K_FACT_CONFIDENCE_TOOL_INFERRED, M68K_FACT_CODE_START_REASON_INLINE_RESUME,
                  item.section_index, item.offset, 0U, 0U, &next_trace_state,
                  fallthrough_allow_trace_variant) != 0) return -1;
            }
          }
          profile_phase_add_local(profile_reachable_phases, &profile->fixed_point_reachable_fallthrough_seconds,
            phase_start);
          continue;
        }
        if (call_consumes_inline_word_payload(decode, section, candidate, fallthrough, &inline_resume, max_cpu)) {
          if (inline_resume < section->size) {
            if (fallthrough_has_runtime) {
              uint32_t inline_runtime = fallthrough_runtime;
              if (inline_resume >= fallthrough && inline_runtime <= UINT32_MAX - (inline_resume - fallthrough))
                inline_runtime += inline_resume - fallthrough;
              if (enqueue_code_start_runtime(facts, queue, profile, item.section_index, inline_resume,
                  M68K_FACT_CONFIDENCE_TOOL_INFERRED, M68K_FACT_CODE_START_REASON_INLINE_RESUME,
                  item.section_index, item.offset, 1U, inline_runtime, &next_trace_state) != 0) return -1;
            } else {
              if (enqueue_code_start_runtime_ex(facts, queue, profile, item.section_index, inline_resume,
                  M68K_FACT_CONFIDENCE_TOOL_INFERRED, M68K_FACT_CODE_START_REASON_INLINE_RESUME,
                  item.section_index, item.offset, 0U, 0U, &next_trace_state,
                  fallthrough_allow_trace_variant) != 0) return -1;
            }
          }
          profile_phase_add_local(profile_reachable_phases, &profile->fixed_point_reachable_fallthrough_seconds,
            phase_start);
          continue;
        }
        if (fallthrough_has_runtime) {
          if (enqueue_code_start_runtime_ex(facts, queue, profile, item.section_index, fallthrough,
              fallthrough_confidence, M68K_FACT_CODE_START_REASON_FALLTHROUGH,
              item.section_index, item.offset, 1U, fallthrough_runtime, &next_trace_state,
              fallthrough_allow_trace_variant) != 0) return -1;
        } else {
          if (enqueue_code_start_runtime_ex(facts, queue, profile, item.section_index, fallthrough,
              fallthrough_confidence, M68K_FACT_CODE_START_REASON_FALLTHROUGH,
              item.section_index, item.offset, 0U, 0U, &next_trace_state,
              fallthrough_allow_trace_variant) != 0) return -1;
        }
      }
    }
    profile_phase_add_local(profile_reachable_phases, &profile->fixed_point_reachable_fallthrough_seconds,
      phase_start);
  }
  *out_accepted_count = accepted_count;
  return 0;
}

static int allocate_section_maps(const M68kDecodeIR *decode, Arena *arena, uint8_t ***out_start,
    uint8_t ***out_bytes) {
  uint8_t **starts;
  uint8_t **bytes;
  size_t section_index;
  if (decode == NULL || arena == NULL || out_start == NULL || out_bytes == NULL) return -1;
  starts = (uint8_t **)arena_calloc(arena, decode->section_count != 0U ? decode->section_count : 1U,
    sizeof(*starts));
  bytes = (uint8_t **)arena_calloc(arena, decode->section_count != 0U ? decode->section_count : 1U,
    sizeof(*bytes));
  if (starts == NULL || bytes == NULL) return -1;
  for (section_index = 0U; section_index < decode->section_count; ++section_index) {
    uint32_t size = decode->sections[section_index].size;
    starts[section_index] = (uint8_t *)arena_calloc(arena, size != 0U ? size : 1U, 1U);
    bytes[section_index] = (uint8_t *)arena_calloc(arena, size != 0U ? size : 1U, 1U);
    if (starts[section_index] == NULL || bytes[section_index] == NULL) return -1;
  }
  *out_start = starts;
  *out_bytes = bytes;
  return 0;
}

static void free_section_maps(const M68kDecodeIR *decode, uint8_t **starts, uint8_t **bytes) {
  (void)decode;
  (void)starts;
  (void)bytes;
}

void m68k_facts_v2_profile_init(M68kFactsV2Profile *profile) {
  if (profile == NULL) return;
  memset(profile, 0, sizeof(*profile));
}

static int facts_v2_has_hard_failures(const M68kFactsV2Profile *profile) {
  return profile != NULL && (profile->unresolved_labels != 0U ||
    profile->interior_conflicts_unresolved != 0U || profile->relocation_failures != 0U ||
    profile->relocation_anchor_instruction_bytes != 0U ||
    profile->relocation_anchor_unknown_contexts != 0U ||
    profile->table_target_set_limit_hits != 0U ||
    profile->required_instruction_failures != 0U);
}

static int facts_v2_has_source_blockers(const M68kFactsV2Profile *profile) {
  return facts_v2_has_hard_failures(profile) || (profile != NULL && profile->source_quality_blockers != 0U);
}

static void facts_v2_record_source_blocker_first_failure(M68kFactsV2Profile *profile) {
  M68kSourceExportFailureKind kind = M68K_SOURCE_EXPORT_FAILURE_NONE;
  uint32_t section = 0U;
  uint32_t offset = 0U;
  uint32_t aux_offset = 0U;
  if (profile == NULL ||
      profile->asm_source_first_failure_kind != M68K_SOURCE_EXPORT_FAILURE_NONE)
    return;
  if (profile->unresolved_labels != 0U) {
    kind = M68K_SOURCE_EXPORT_FAILURE_UNRESOLVED_LABEL;
  } else if (profile->interior_conflicts_unresolved != 0U) {
    kind = M68K_SOURCE_EXPORT_FAILURE_INTERIOR_CONFLICT;
  } else if (profile->relocation_failures != 0U) {
    kind = M68K_SOURCE_EXPORT_FAILURE_RELOCATION;
    section = profile->first_relocation_failure_section;
    offset = profile->first_relocation_failure_offset;
    aux_offset = profile->first_relocation_failure_target_section;
  } else if (profile->relocation_anchor_instruction_bytes != 0U ||
      profile->relocation_anchor_unknown_contexts != 0U) {
    section = profile->first_relocation_anchor_section;
    offset = profile->first_relocation_anchor_offset;
    aux_offset = profile->first_relocation_anchor_target_section;
    kind = M68K_SOURCE_EXPORT_FAILURE_RELOCATION_ANCHOR;
  } else if (profile->table_target_set_limit_hits != 0U) {
    kind = M68K_SOURCE_EXPORT_FAILURE_TABLE_TARGET_SET_LIMIT;
    section = profile->first_table_target_set_limit_section;
    offset = profile->first_table_target_set_limit_offset;
    aux_offset = profile->first_table_target_set_limit_capacity;
  } else if (profile->required_instruction_failures != 0U) {
    kind = M68K_SOURCE_EXPORT_FAILURE_REQUIRED_INSTRUCTION;
    section = profile->first_required_instruction_failure_section;
    offset = profile->first_required_instruction_failure_offset;
  } else if (profile->source_quality_blockers != 0U) {
    kind = M68K_SOURCE_EXPORT_FAILURE_SOURCE_QUALITY;
    section = profile->first_source_quality_diagnostic_section;
    offset = profile->first_source_quality_diagnostic_offset;
    aux_offset = profile->first_source_quality_diagnostic_kind;
  }
  profile->asm_source_first_failure_kind = kind;
  profile->asm_source_first_failure_section = section;
  profile->asm_source_first_failure_offset = offset;
  profile->asm_source_first_failure_aux_offset = aux_offset;
}

static int facts_v2_append_incomplete_analysis_from_profile(const M68kFactsV2Profile *profile,
    M68kSourceAnalysisIR *source_analysis) {
  M68kIncompleteAnalysisIR incomplete;
  M68kSourceQualityDiagnosticIR diagnostic;
  if (profile == NULL || source_analysis == NULL) return 0;
  if (profile->table_target_set_limit_hits == 0U) return 0;
  memset(&incomplete, 0, sizeof(incomplete));
  incomplete.kind = M68K_INCOMPLETE_ANALYSIS_CAPACITY_EXHAUSTED;
  incomplete.source_kind = M68K_INCOMPLETE_ANALYSIS_SOURCE_TABLE_TARGET_SET;
  incomplete.section_index = profile->first_table_target_set_limit_section;
  incomplete.offset = profile->first_table_target_set_limit_offset;
  incomplete.capacity = profile->first_table_target_set_limit_capacity;
  incomplete.hit_count = profile->table_target_set_limit_hits;
  if (m68k_ir_source_analysis_append_incomplete_analysis(source_analysis, &incomplete) != 0) return -1;
  memset(&diagnostic, 0, sizeof(diagnostic));
  diagnostic.kind = M68K_SOURCE_QUALITY_DIAGNOSTIC_TABLE_TARGET_SET_LIMIT;
  diagnostic.severity = M68K_SOURCE_QUALITY_DIAGNOSTIC_SEVERITY_ERROR;
  diagnostic.blocker = 1U;
  diagnostic.origin = M68K_SOURCE_QUALITY_DIAGNOSTIC_ORIGIN_AUTO_ANALYSIS;
  diagnostic.has_section_index = 1U;
  diagnostic.section_index = profile->first_table_target_set_limit_section;
  diagnostic.has_offset = 1U;
  diagnostic.offset = profile->first_table_target_set_limit_offset;
  diagnostic.capacity = profile->first_table_target_set_limit_capacity;
  diagnostic.hit_count = profile->table_target_set_limit_hits;
  diagnostic.summary = "indirect table target set exceeded analysis capacity";
  diagnostic.evidence_source = "table_target_set";
  return m68k_ir_source_analysis_append_source_quality_diagnostic(source_analysis, &diagnostic);
}

static void facts_v2_record_source_quality_diagnostic(M68kFactsV2Profile *profile,
    const M68kSourceQualityDiagnosticIR *diagnostic) {
  if (profile == NULL || diagnostic == NULL || diagnostic->kind == M68K_SOURCE_QUALITY_DIAGNOSTIC_UNKNOWN) return;
  ++profile->source_quality_diagnostics;
  if (diagnostic->blocker) {
    if (profile->source_quality_blockers == 0U) {
      profile->first_source_quality_diagnostic_kind = diagnostic->kind;
      profile->first_source_quality_diagnostic_section =
        diagnostic->has_section_index ? diagnostic->section_index : UINT32_MAX;
      profile->first_source_quality_diagnostic_offset = diagnostic->has_offset ? diagnostic->offset : UINT32_MAX;
    }
    ++profile->source_quality_blockers;
  }
}

static void facts_v2_record_source_quality_diagnostics_from_analysis(M68kFactsV2Profile *profile,
    const M68kSourceAnalysisIR *source_analysis) {
  size_t index, section_index;
  if (profile == NULL || source_analysis == NULL) return;
  profile->source_quality_diagnostics = 0U;
  profile->source_quality_blockers = 0U;
  profile->first_source_quality_diagnostic_kind = 0U;
  profile->first_source_quality_diagnostic_section = 0U;
  profile->first_source_quality_diagnostic_offset = 0U;
  for (index = 0U; index < source_analysis->source_quality_diagnostic_count; ++index) {
    facts_v2_record_source_quality_diagnostic(profile, &source_analysis->source_quality_diagnostics[index]);
  }
  for (section_index = 0U; section_index < source_analysis->section_count; ++section_index) {
    const M68kSectionAnalysisIR *section = &source_analysis->sections[section_index];
    for (index = 0U; index < section->source_quality_diagnostic_count; ++index) {
      facts_v2_record_source_quality_diagnostic(profile, &section->source_quality_diagnostics[index]);
    }
  }
}

typedef struct FactsV2PreparedAnalysisState {
  M68kSourceAnalysisIR *analysis;
  M68kFactsV2Profile *profile;
  M68kFactsV2SourceAnalysisSink sink;
  void *sink_user;
  uint8_t emitted;
} FactsV2PreparedAnalysisState;

static int facts_v2_emit_prepared_analysis(M68kRenderIRPreview *preview, void *user) {
  FactsV2PreparedAnalysisState *state = (FactsV2PreparedAnalysisState *)user;
  (void)preview;
  if (state == NULL || state->analysis == NULL || state->profile == NULL || state->sink == NULL) return -1;
  if (m68k_source_quality_analyze_rendered_symbol_accesses(state->analysis,
      preview->render_evidence) != 0) return -1;
  facts_v2_record_source_quality_diagnostics_from_analysis(state->profile, state->analysis);
  /* This callback is the analysis-before-rows boundary.  A rendered-symbol
   * blocker cannot be repaired by the subsequent row walk, so reject before
   * a streaming consumer builds unpublished navigation state from rows that
   * will never be accepted. */
  if (facts_v2_has_source_blockers(state->profile)) return -1;
  if (state->sink(state->analysis, preview->render_evidence, state->profile, state->sink_user) != 0) return -1;
  state->emitted = 1U;
  return 0;
}

static const M68kSourceQualityDiagnosticIR *facts_v2_first_source_quality_blocker_for_profile(
    const M68kFactsV2Profile *profile, const M68kSourceAnalysisIR *source_analysis) {
  size_t index, section_index;
  const M68kSourceQualityDiagnosticIR *fallback = NULL;
  if (profile == NULL || source_analysis == NULL) return NULL;
  for (index = 0U; index < source_analysis->source_quality_diagnostic_count; ++index) {
    const M68kSourceQualityDiagnosticIR *diagnostic = &source_analysis->source_quality_diagnostics[index];
    if (!diagnostic->blocker) continue;
    if (fallback == NULL) fallback = diagnostic;
    if (diagnostic->kind == profile->first_source_quality_diagnostic_kind &&
        (!diagnostic->has_section_index ||
          diagnostic->section_index == profile->first_source_quality_diagnostic_section) &&
        (!diagnostic->has_offset || diagnostic->offset == profile->first_source_quality_diagnostic_offset)) {
      return diagnostic;
    }
  }
  for (section_index = 0U; section_index < source_analysis->section_count; ++section_index) {
    const M68kSectionAnalysisIR *section = &source_analysis->sections[section_index];
    for (index = 0U; index < section->source_quality_diagnostic_count; ++index) {
      const M68kSourceQualityDiagnosticIR *diagnostic = &section->source_quality_diagnostics[index];
      if (!diagnostic->blocker) continue;
      if (fallback == NULL) fallback = diagnostic;
      if (diagnostic->kind == profile->first_source_quality_diagnostic_kind &&
          (!diagnostic->has_section_index ||
            diagnostic->section_index == profile->first_source_quality_diagnostic_section) &&
          (!diagnostic->has_offset || diagnostic->offset == profile->first_source_quality_diagnostic_offset)) {
        return diagnostic;
      }
    }
  }
  return fallback;
}

static void facts_v2_add_source_quality_failure_diagnostic(M68kDiagSink diagnostics,
    const char *prefix, const M68kFactsV2Profile *profile, const M68kSourceAnalysisIR *source_analysis) {
  const M68kSourceQualityDiagnosticIR *diagnostic =
    facts_v2_first_source_quality_blocker_for_profile(profile, source_analysis);
  if (profile == NULL) return;
  if (diagnostic != NULL) {
    m68k_diag_addf(diagnostics, M68K_DIAG_SEVERITY_ERROR, M68K_DIAG_CODE_RENDER_FAILED,
      "%s: kind=%u(%s) section=%u offset=%u aux=%u summary=\"%s\" evidence=\"%s\"",
      prefix,
      (unsigned)profile->asm_source_first_failure_kind,
      m68k_source_quality_diagnostic_kind_name(diagnostic->kind),
      (unsigned)profile->asm_source_first_failure_section,
      (unsigned)profile->asm_source_first_failure_offset,
      (unsigned)profile->asm_source_first_failure_aux_offset,
      diagnostic->summary != NULL ? diagnostic->summary : "",
      diagnostic->evidence_source != NULL ? diagnostic->evidence_source : "");
    return;
  }
  m68k_diag_addf(diagnostics, M68K_DIAG_SEVERITY_ERROR, M68K_DIAG_CODE_RENDER_FAILED,
    "%s: kind=%u section=%u offset=%u aux=%u",
    prefix,
    (unsigned)profile->asm_source_first_failure_kind,
    (unsigned)profile->asm_source_first_failure_section,
    (unsigned)profile->asm_source_first_failure_offset,
    (unsigned)profile->asm_source_first_failure_aux_offset);
}

static int facts_v2_has_asm_source_failures(const M68kFactsV2Profile *profile) {
  return profile != NULL && (profile->asm_source_instruction_render_failures != 0U ||
    profile->asm_source_instruction_byte_mismatches != 0U ||
    profile->asm_source_instruction_relocation_failures != 0U ||
    profile->source_quality_blockers != 0U);
}

static int collect_control_read_proofs(const M68kObject *object,const M68kDecodeIR *decode,
    const M68kFactIR *facts,const M68kAnalysisPolicy *policy,uint8_t **accepted_start,uint8_t **accepted_bytes,
    const M68kAnalysisLabelPoint *labels,size_t label_count,M68kControlPointerReadProof **out,size_t *count,
    M68kControlWordSelectorProof **words,size_t *word_count) {
  int eligible=0,indexed=0,indirect=0;*out=NULL;*count=0U;*words=NULL;*word_count=0U;
  /* Eligibility is only a cost gate. Bounds and source-cell ownership must
   * still be independently established by the shared native analysis. */
  if(policy) for(size_t n=0U;n<policy->custom_struct_count;++n) {
    const M68kAnalysisCustomStruct *r=&policy->custom_structs[n];
    if(r->size==4U && r->field_count==1U && !strcmp(r->fields[0].type_name,"APTR") &&
        r->fields[0].value_kind==M68K_ANALYSIS_STRUCT_FIELD_VALUE_TARGET_POINTER &&
        r->fields[0].pointer_address_domain==M68K_ANALYSIS_POINTER_DOMAIN_MAPPED_SOURCE) eligible=1;
  }
  if(!eligible) for(size_t s=0U;s<decode->section_count;++s) for(size_t n=0U;n<decode->sections[s].candidate_count;++n) {
    const M68kDecodeCandidate *c=&decode->sections[s].candidates[n];uint8_t reg;
    if(!accepted_start[s][c->offset]) continue;
    if(candidate_indirect_control_address_register(c,&reg)) indirect=1;
    if(c->size_suffix=='l' && (c->mnemonic_id==M68K_ASM_MNEMONIC_MOVE || c->mnemonic_id==M68K_ASM_MNEMONIC_MOVEA)) {
      M68kInstructionIR i;int32_t displacement;
      if(m68k_decode_candidate_to_instruction(c,&i)==0)
        for(size_t op=0U;op<i.operand_count;++op)
          if(m68k_ir_operand_brief_index_displacement(&i.operands[op],&displacement)) indexed=1;
    }
  }
  if(!eligible && !(indexed && indirect)) return 0;
  M68kRenderLookup lookup;memset(&lookup,0,sizeof(lookup));
  int result=m68k_render_lookup_build(&lookup,object,decode,facts,policy,accepted_start,labels,label_count);
  if(!result) result=m68k_analysis_render_lookup_run_platform_passes(&lookup,decode,accepted_start,accepted_bytes,NULL);
  if(!result) result=m68k_analysis_render_lookup_collect_control_pointer_reads(&lookup,decode,out,count);
  if(!result && lookup.control_word_selector_count) {
    if(lookup.control_word_selector_count>SIZE_MAX/sizeof(**words)) result=-1;
    else {
      *words=malloc(lookup.control_word_selector_count*sizeof(**words));
      if(!*words) result=-1;
      else {memcpy(*words,lookup.control_word_selectors,lookup.control_word_selector_count*sizeof(**words));
        *word_count=lookup.control_word_selector_count;}
    }
  }
  m68k_render_lookup_destroy(&lookup);
  if(result) {free(*out);free(*words);*out=NULL;*words=NULL;*count=*word_count=0U;}
  return result;
}

/* Current roots replace historical root evidence. Existing direct control
 * provenance is pruned by the same reachability pass used by a clean run;
 * only newly reachable instructions enter the ordinary discovery queue.
 * Dynamic/relocated ownership needs a stronger boundary and refuses here. */
/* A literal absolute CALL/JMP is direct even before a runtime mapping owns
 * its destination. Keeping that call does not claim a target or empty effects. */
static int definition_direct_control(const M68kDecodeCandidate *candidate) {
  uint32_t address;
  return candidate_has_decoded_direct_control_target(candidate) ||
    candidate_absolute_control_address(candidate,&address);
}

static int definition_control_fact_supported(const M68kFact *f) {
  if (f->section_index != 0) return 0;
  switch (f->kind) {
  case M68K_FACT_CODE_START:
    if(f->reason==M68K_FACT_CODE_START_REASON_CONTROL_TARGET &&
        f->code_start_evidence_kind!=M68K_CODE_ORIGIN_EVIDENCE_DIRECT_CONTROL_TARGET &&
        f->code_start_evidence_kind!=M68K_CODE_ORIGIN_EVIDENCE_RUNTIME_CONTROL_TARGET) return 0;
    return f->reason >= M68K_FACT_CODE_START_REASON_SECTION_ENTRY &&
      f->reason <= M68K_FACT_CODE_START_REASON_FALLTHROUGH;
  case M68K_FACT_CODE_ACCEPTED:
    return f->reason >= M68K_FACT_CODE_START_REASON_SECTION_ENTRY &&
      f->reason <= M68K_FACT_CODE_START_REASON_FALLTHROUGH;
  case M68K_FACT_XREF:
    return f->target_section_index == 0;
  case M68K_FACT_RUNTIME_ADDRESS_REF:
    return !f->has_sink_address && f->target_section_index == 0;
  case M68K_FACT_RUNTIME_ADDRESS_RANGE:
    return f->runtime_kind == M68K_FACT_RUNTIME_RANGE_KIND_POLICY;
  case M68K_FACT_DATA_SPAN:
    return 1;
  default: return 0;
  }
}

/* Reproduce an edge through the existing decoder and address translator.
 * Runtime-origin spelling is insufficient: the actual source must have a
 * direct target (or ordinary fallthrough) at these same coordinates. */
static int definition_control_edge_proved(const M68kFact *f, const M68kDecodeIR *decode,
    const M68kRuntimeAddressSpace *runtime) {
  if(f->kind!=M68K_FACT_CODE_START || f->reason<=M68K_FACT_CODE_START_REASON_POLICY_ENTRY_POINT) return 1;
  if(f->source_section_index!=0 || f->section_index!=0) return 0;
  const M68kDecodeCandidate *c=find_candidate_at_offset_local(&decode->sections[0],f->source_offset);
  if(!c) return 0;
  if(f->reason==M68K_FACT_CODE_START_REASON_FALLTHROUGH)
    return candidate_has_normal_fallthrough(c) && c->offset+c->byte_count==f->offset;
  uint32_t address=0,offset=0;
  if(candidate_absolute_control_address(c,&address))
    return runtime_address_space_translate(runtime,0,address,decode->sections[0].size,&offset) && offset==f->offset;
  for(size_t n=0;n<c->target_count;n++) {
    const M68kDecodeTarget *t=&c->targets[n];
    if(t->has_section && t->section_index==0 && t->kind!=M68K_DECODE_TARGET_DATA && t->offset==f->offset) return 1;
  }
  return 0;
}

/* A current owner is the contribution/replacement unit for explicit root
 * edits. Accepted facts are the previous output, never independent supports for
 * a new fixed point. Validate their provenance, then reuse decoded candidates
 * and the SAME seed/reachability/reference/label producer as initial analysis.
 * This is deliberately broad owner-local work; no history or remigration. */
static int definition_control_prepare_replacement(const M68kObject *object,M68kDecodeIR *decode,
    M68kFactIR *facts,M68kRuntimeAddressSpace *runtime,uint8_t **starts,uint8_t **bytes,
    M68kFactsV2Profile *profile,const char **stage) {
  *stage="control-root reconciliation refused: single unrelocated source owner";
  if(decode->section_count!=1 || object->fixup_count || object->symbol_count || facts->relative_dispatch_count) return -1;
  *stage="control-root reconciliation refused: existing acceptance lacks root reachability or direct control provenance";
  if(direct_control_graph(decode,object,facts,runtime,starts,bytes,NULL,profile,1)) return -1;
  m68k_fact_ir_destroy(facts);m68k_fact_ir_init(facts);
  memset(starts[0],0,decode->sections[0].size);memset(bytes[0],0,decode->sections[0].size);
  runtime->count=0;
  return 0;
}

static int definition_control_mapping_supported(const M68kDecodeIR *decode,const M68kRuntimeAddressSpace *runtime,int views) {
  if(!views) return runtime->count==1 && runtime->ranges[0].section_index==0 &&
    runtime->ranges[0].source_offset==0 && runtime->ranges[0].size==decode->sections[0].size;
  int complete=0;
  for(size_t n=0;n<runtime->count;n++) {
    const M68kRuntimeAddressRange *r=runtime->ranges+n;
    if(r->section_index || r->source_offset>decode->sections[0].size || r->size>decode->sections[0].size-r->source_offset) return 0;
    if(!r->source_offset && r->size==decode->sections[0].size) complete=1;
  }
  return complete;
}

static const char *definition_control_result_refusal(const M68kDecodeIR *decode,const M68kFactIR *facts,
    const M68kRuntimeAddressSpace *runtime,const M68kFactsV2LabelLookup *labels,uint8_t **starts,uint8_t **bytes) {
  if(facts->relative_dispatch_count) return "wider control analysis required: relative dispatch ownership";
  for(size_t n=0;n<decode->sections[0].candidate_count;n++) {
    const M68kDecodeCandidate *c=decode->sections[0].candidates+n;M68kInstructionIR ins;
    if(!starts[0][c->offset]) continue;
    if(m68k_decode_candidate_to_instruction(c,&ins)) return "wider control analysis required: undecodable accepted instruction";
    const M68kSimFormMetadata *m=m68k_sim_metadata_for_instruction(&ins);
    if(!m) return "wider control analysis required: unknown instruction flow";
    if((m->flow_kind==M68K_SIM_FLOW_CALL || m->flow_kind==M68K_SIM_FLOW_JUMP) && !definition_direct_control(c))
      return "wider control analysis required: indirect control dependency";
  }
  for(size_t n=0;n<facts->fact_count;n++)
    if(!definition_control_fact_supported(facts->facts+n) || !definition_control_edge_proved(facts->facts+n,decode,runtime))
      return "wider control analysis required: unsupported fact or unproved edge ownership";
  for(size_t n=0;n<labels->point_count;n++)
    if(accepted_offset_is_interior(&decode->sections[0],starts[0],bytes[0],labels->points[n].offset)) return "wider control analysis required: interior label ownership";
  return NULL;
}

static int facts_v2_collect_profile_internal(const M68kObject *object, const M68kAnalysisPolicy *policy,
    M68kFactsV2Profile *out_profile, int force_asm_source, int collect_asm_source_text,
    int allow_env_asm_source, int fail_on_asm_refused, int mark_source_blockers, char **out_asm_source,
    M68kSourceAnalysisIR *out_source_analysis, M68kRenderPlan *out_asm_source_plan,
    M68kRenderEvidenceIR *out_render_evidence, M68kRenderTransientRowSink transient_row_sink,
    void *transient_row_sink_user, M68kFactsV2SourceAnalysisSink analysis_sink,
    void *analysis_sink_user, M68kDiagSink diagnostics, const M68kDefinitionIO *definitions, M68kDefinitionSourceSelectionSink source_selection_capture) {
  M68kDecodeIR decode;
  M68kFactIR facts;
  M68kFactsV2WorkQueue queue;
  M68kFactsV2RelocationLookup relocation_lookup;
  M68kFactsV2LabelLookup label_lookup;
  M68kAcceptedCandidateIndex accepted_index;
  M68kRuntimeAddressSpace runtime_addresses;
  M68kFactsV2Workflow workflow;
  M68kSourceAnalysisIR *local_source_analysis = NULL;
  M68kSourceAnalysisIR *source_analysis = out_source_analysis;
  M68kRenderIRPreview *render_preview = NULL;
  M68kRenderLookup render_lookup;
  M68kSourceAnalysisBuildStats source_analysis_stats;
  M68kPlatformAnalysisPassStats platform_analysis_stats;
  FactsV2PreparedAnalysisState prepared_analysis = {0};
  int render_text_preview;
  int render_asm_source;
  int source_analysis_required;
  int source_analysis_live = 0;
  int source_analysis_owned_by_caller = out_source_analysis != NULL;
  int render_lookup_live = 0;
  uint8_t **accepted_start = NULL;
  uint8_t **accepted_bytes = NULL;
  clock_t start, end, control_started=0;
  int control_replacement=0;
  uint8_t max_cpu;
  const char *fail_stage = "initialization";
  if (object == NULL || policy == NULL || out_profile == NULL) return -1;
  if (out_asm_source != NULL) *out_asm_source = NULL;
  if (out_source_analysis != NULL) memset(out_source_analysis, 0, sizeof(*out_source_analysis));
  if (out_asm_source_plan != NULL) m68k_render_plan_init(out_asm_source_plan);
  m68k_facts_v2_profile_init(out_profile);
  m68k_decode_ir_init(&decode);
  m68k_fact_ir_init(&facts);
  memset(&workflow, 0, sizeof(workflow));
  memset(&source_analysis_stats, 0, sizeof(source_analysis_stats));
  memset(&platform_analysis_stats, 0, sizeof(platform_analysis_stats));
  if (facts_v2_workflow_create(&workflow) != 0) {
    m68k_diag_add(diagnostics, M68K_DIAG_SEVERITY_ERROR, M68K_DIAG_CODE_OUT_OF_MEMORY, "out of memory");
    goto fail;
  }
  render_preview = workflow.render_preview;
  memset(&render_lookup, 0, sizeof(render_lookup));
  memset(&queue, 0, sizeof(queue));
  memset(&relocation_lookup, 0, sizeof(relocation_lookup));
  memset(&label_lookup, 0, sizeof(label_lookup));
  memset(&accepted_index, 0, sizeof(accepted_index));
  runtime_address_space_init(&runtime_addresses, workflow.arena);
  render_text_preview = definitions && definitions->facts && !collect_asm_source_text && out_asm_source_plan
    ? 0 : preview_source_enabled_local();
  render_asm_source = force_asm_source || (allow_env_asm_source && asm_source_enabled_local());
  source_analysis_required = source_analysis != NULL || render_asm_source || mark_source_blockers;
  if (source_analysis == NULL && source_analysis_required) {
    local_source_analysis = (M68kSourceAnalysisIR *)calloc(1U, sizeof(*local_source_analysis));
    if (local_source_analysis == NULL) goto fail;
    source_analysis = local_source_analysis;
  }
  max_cpu = policy->max_cpu != 0U ? policy->max_cpu : M68K_ASM_CPU_68060;
  if (source_analysis != NULL) {
    fail_stage = "source analysis initialization";
    if (m68k_ir_source_analysis_create(source_analysis) != 0) goto fail;
    source_analysis_live = 1;
    source_analysis->file_kind = object->platform_file_kind;
    source_analysis->platform_backend_kind = object->platform_backend_kind;
    if (m68k_ir_source_analysis_set_policy(source_analysis, policy) != 0) goto fail;
  }
  start = clock();
  fail_stage = "decode";
  if (m68k_decode_ir_build_object_sections(&decode, object, diagnostics) != 0) goto fail;
  end = clock();
  out_profile->decode_seconds = elapsed_seconds_local(start, end);
  fail_stage = "work queue initialization";
  if (work_queue_init_for_decode(&queue, &decode) != 0) goto fail;
  fail_stage = "accepted map allocation";
  if (allocate_section_maps(&decode, workflow.arena, &accepted_start, &accepted_bytes) != 0) goto fail;
  start = clock();
  fail_stage = "label lookup build";
  if (label_lookup_build(&label_lookup, &decode, workflow.arena) != 0) goto fail;
  if (definitions && definitions->facts) {
    fail_stage = "definition import";
    for (size_t n=0;n<definitions->facts->fact_count;n++)
      if (m68k_fact_ir_append(&facts,&definitions->facts->facts[n])) goto fail;
    for (size_t n=0;!definitions->reconcile_control && n<definitions->facts->label_request_count;n++) {
      const M68kLabelRequest *r=&definitions->facts->label_requests[n];
      if (m68k_fact_ir_append_label_request(&facts,r->section_index,r->offset,r->confidence)) goto fail;
    }
    for (size_t n=0;n<definitions->facts->relative_dispatch_count;n++)
      if (m68k_fact_ir_append_relative_dispatch(&facts,&definitions->facts->relative_dispatches[n])) goto fail;
    for (size_t n=0;n<definitions->span_count;n++) {
      const M68kDefinitionSpan *r=&definitions->spans[n];
      if (r->section_index>=decode.section_count || !r->size ||
          r->offset>decode.sections[r->section_index].size ||
          r->size>decode.sections[r->section_index].size-r->offset) goto fail;
      const M68kDecodeCandidate *c=NULL;
      /* Decode only the saved instruction boundary, never seed reachability. */
      if(m68k_decode_ir_ensure_candidate_at(&decode,r->section_index,r->offset,max_cpu,&c,diagnostics) ||
          !c || c->byte_count!=r->size) goto fail;
      if (!collect_asm_source_text && out_asm_source_plan) {
        M68kInstructionIR instruction;
        if (m68k_decode_candidate_to_instruction(c, &instruction)) goto fail;
        const M68kSimFormMetadata *metadata = m68k_sim_metadata_for_instruction(&instruction);
        /* Reconciliation imports the accepted CFG, not its discovery proof.
         * A changed type may expose new indirect targets. Until their input
         * dependency closure is admitted, require ordinary wider analysis. */
        if (!metadata || ((metadata->flow_kind == M68K_SIM_FLOW_CALL ||
            metadata->flow_kind == M68K_SIM_FLOW_JUMP) &&
            !definition_direct_control(c))) {
          fail_stage = "wider analysis required: indirect control dependency";
          goto fail;
        }
      }
      for(uint32_t k=0;k<r->size;k++) if(accepted_bytes[r->section_index][r->offset+k]) goto fail;
      accepted_start[r->section_index][r->offset]=1;
      memset(accepted_bytes[r->section_index]+r->offset,1,r->size);
    }
    for(size_t n=0;!definitions->reconcile_control && n<definitions->label_count;n++) {
      const M68kLabelRequest *r=&definitions->labels[n];
      if(r->section_index>=decode.section_count || r->offset>decode.sections[r->section_index].size ||
          label_lookup_create_label(&label_lookup,r->section_index,r->offset,r->confidence)) goto fail;
      if(r->offset<decode.sections[r->section_index].size && accepted_bytes[r->section_index][r->offset] &&
          !accepted_start[r->section_index][r->offset]) goto fail;
    }
    /* The current runtime map is a projection of explicit range facts. A
     * later enlargement updates its existing slot; rejected copies retain
     * their distinct diagnostic kind and never become executable mappings. */
    for(size_t n=0;n<facts.fact_count;n++) {
      const M68kFact *f=&facts.facts[n];
      if(f->kind!=M68K_FACT_RUNTIME_ADDRESS_RANGE || !f->has_runtime_address || !f->size)continue;
      size_t k=0;
      for(;k<runtime_addresses.count;k++) {
        M68kRuntimeAddressRange *r=&runtime_addresses.ranges[k];
        if(r->section_index==f->section_index && r->source_offset==f->offset && r->runtime_address==f->runtime_address) {
          if(f->size>r->size)r->size=f->size;
          if(f->confidence>r->confidence)r->confidence=f->confidence;
          break;
        }
      }
      if(k==runtime_addresses.count && runtime_address_space_append_range(&runtime_addresses,
          f->section_index,f->offset,f->runtime_address,f->size,f->runtime_kind,f->confidence))goto fail;
    }
    if(definitions->reconcile_control) {
      fail_stage="wider control analysis required: unsupported prior ownership";
      control_started=clock();
      if(definition_control_prepare_replacement(object,&decode,&facts,&runtime_addresses,accepted_start,accepted_bytes,
          out_profile,&fail_stage)) goto fail;
      control_replacement=1;
      goto seed_current_owner;
    }
    if(relocation_lookup_build(&relocation_lookup,&decode,&facts,workflow.arena))goto fail;
    out_profile->accepted_instructions=(uint32_t)definitions->span_count;
    out_profile->data_spans=facts.data_span_count;
    goto definitions_ready;
  }
seed_current_owner:
  fail_stage = "fact seeding";
  if (seed_facts_from_object(object, policy, &facts, &label_lookup, &queue, &runtime_addresses,
      out_profile) != 0) goto fail;
  if(control_replacement && !definition_control_mapping_supported(&decode,&runtime_addresses,definitions->reconcile_control==2)) {
    fail_stage="wider control analysis required: unsupported current runtime mapping";goto fail;
  }
  fail_stage = "relocation lookup build";
  if (relocation_lookup_build(&relocation_lookup, &decode, &facts, workflow.arena) != 0) goto fail;
  fail_stage = "relocation-backed jump template seeding";
  if (seed_relocation_backed_jump_template_tables(&decode, &facts, &relocation_lookup, &queue,
      accepted_start, accepted_bytes, out_profile, max_cpu) != 0) goto fail;
  end = clock();
  out_profile->seed_seconds = elapsed_seconds_local(start, end);
  start = clock();
  fail_stage = "reachable fixed point";
  if (run_reachable_fixed_point(object, &decode, &facts, policy, &relocation_lookup, &queue, &runtime_addresses,
      accepted_start, accepted_bytes, &out_profile->accepted_instructions, out_profile, max_cpu,
      diagnostics) != 0) goto fail;
  end = clock();
  add_elapsed_seconds_local(&out_profile->fixed_point_reachable_seconds, start, end);
  out_profile->decoded_candidates = decode.decoded_candidate_count;
  start = clock();
  fail_stage = "accepted index build";
  if (accepted_candidate_index_build(&accepted_index, &decode, accepted_start, workflow.arena) != 0) goto fail;
  end = clock();
  add_elapsed_seconds_local(&out_profile->fixed_point_index_seconds, start, end);
  {
    uint32_t demoted_interior_conflicts = 0U;
    start = clock();
    fail_stage = "required label conflict demotion";
    if (demote_required_label_conflicts(&decode, &accepted_index, accepted_start, accepted_bytes, &facts,
        &label_lookup, &out_profile->accepted_instructions, &demoted_interior_conflicts) != 0) goto fail;
    end = clock();
    add_elapsed_seconds_local(&out_profile->fixed_point_required_label_conflict_seconds, start, end);
    out_profile->interior_conflicts_resolved_by_demote = demoted_interior_conflicts;
  }
  {
    start = clock();
    fail_stage = "opcode relocation conflict demotion";
    if (demote_opcode_relocation_conflicts(&decode, &accepted_index, accepted_start, accepted_bytes, &facts,
        &out_profile->accepted_instructions, out_profile) != 0) goto fail;
    end = clock();
    add_elapsed_seconds_local(&out_profile->fixed_point_opcode_relocation_conflict_seconds, start, end);
  }
  accepted_candidate_index_destroy(&accepted_index);
  start = clock();
  fail_stage = "accepted byte rebuild";
  if (rebuild_accepted_bytes_from_starts(&decode, accepted_start, accepted_bytes,
      &out_profile->accepted_instructions) != 0) goto fail;
  end = clock();
  add_elapsed_seconds_local(&out_profile->fixed_point_rebuild_accepted_seconds, start, end);
  start = clock();
  fail_stage = "accepted index rebuild";
  if (accepted_candidate_index_build(&accepted_index, &decode, accepted_start, workflow.arena) != 0) goto fail;
  end = clock();
  add_elapsed_seconds_local(&out_profile->fixed_point_index_seconds, start, end);
  start = clock();
  fail_stage = "relocation anchor classification";
  if (classify_relocation_anchor_contexts(&decode, &accepted_index, accepted_start, accepted_bytes, &facts,
      out_profile) != 0) goto fail;
  end = clock();
  add_elapsed_seconds_local(&out_profile->fixed_point_relocation_anchor_seconds, start, end);
  accepted_candidate_index_destroy(&accepted_index);
  start = clock();
  fail_stage = "runtime address reference append";
  if (append_runtime_address_refs_for_accepted(&decode, object->platform_backend_kind, &runtime_addresses,
      accepted_start, accepted_bytes, &facts) != 0) {
    goto fail;
  }
  {
    uint32_t runtime_view_entry_seeds = 0U;
    uint32_t runtime_view_accepted = 0U;
    fail_stage = "runtime view entry seeding";
    if (seed_runtime_ref_target_discovered_copy_entries(&decode, &facts, &queue, &runtime_addresses,
        accepted_start, accepted_bytes, out_profile, max_cpu, &runtime_view_entry_seeds) != 0) {
      goto fail;
    }
    if (runtime_view_entry_seeds != 0U) {
      fail_stage = "runtime view entry reachable fixed point";
      if (run_reachable_fixed_point(object, &decode, &facts, policy, &relocation_lookup, &queue,
          &runtime_addresses, accepted_start, accepted_bytes, &runtime_view_accepted, out_profile, max_cpu,
          diagnostics) != 0) {
        goto fail;
      }
      out_profile->accepted_instructions += runtime_view_accepted;
      fail_stage = "runtime view entry accepted byte rebuild";
      if (rebuild_accepted_bytes_from_starts(&decode, accepted_start, accepted_bytes,
          &out_profile->accepted_instructions) != 0) {
        goto fail;
      }
      fail_stage = "runtime view entry runtime address reference append";
      if (append_runtime_address_refs_for_accepted(&decode, object->platform_backend_kind, &runtime_addresses,
          accepted_start, accepted_bytes, &facts) != 0) {
        goto fail;
      }
    }
  }
  end = clock();
  add_elapsed_seconds_local(&out_profile->fixed_point_runtime_address_ref_seconds, start, end);
  {
    size_t backward_table_queue_count = queue.count;
    uint32_t backward_table_accepted = 0U;
    fail_stage = "backward sliced indirect table append";
    if (append_backward_sliced_indirect_table_targets_for_accepted(&decode, &facts, &relocation_lookup, &queue,
        accepted_start, accepted_bytes, out_profile, max_cpu, &runtime_addresses) != 0) {
      goto fail;
    }
    if (queue.count > backward_table_queue_count) {
      fail_stage = "backward sliced indirect table reachable fixed point";
      if (run_reachable_fixed_point(object, &decode, &facts, policy, &relocation_lookup, &queue,
          &runtime_addresses, accepted_start, accepted_bytes, &backward_table_accepted, out_profile, max_cpu,
          diagnostics) != 0) {
        goto fail;
      }
      out_profile->accepted_instructions += backward_table_accepted;
      fail_stage = "backward sliced indirect table accepted byte rebuild";
      if (rebuild_accepted_bytes_from_starts(&decode, accepted_start, accepted_bytes,
          &out_profile->accepted_instructions) != 0) {
        goto fail;
      }
    }
  }
  for (;;) {
    size_t previous_queue = queue.count;
    uint32_t record_accepted = 0U;
    fail_stage = "initial record dispatch discovery";
    if (seed_initial_record_dispatches(&decode, &facts, &queue, &runtime_addresses,
        policy, accepted_start, accepted_bytes, out_profile, max_cpu) != 0) goto fail;
    if (seed_initial_pointer_prefixes(&decode, policy, &facts, &queue, &runtime_addresses,
        accepted_start, accepted_bytes, out_profile, max_cpu) != 0) goto fail;
    if (seed_staged_record_dispatches(&decode, policy, &runtime_addresses, &facts, &queue,
        accepted_start, accepted_bytes, out_profile, max_cpu) != 0) goto fail;
    if (queue.count == previous_queue) break;
    if (run_reachable_fixed_point(object, &decode, &facts, policy, &relocation_lookup, &queue,
        &runtime_addresses, accepted_start, accepted_bytes, &record_accepted, out_profile, max_cpu,
        diagnostics) != 0) goto fail;
    out_profile->accepted_instructions += record_accepted;
    if (rebuild_accepted_bytes_from_starts(&decode, accepted_start, accepted_bytes,
        &out_profile->accepted_instructions) != 0) goto fail;
  }
  {
  clock_t control_discovery_start = clock();
  for (;;) {
    uint32_t callback_field_entry_seeds = 0U;
    uint32_t callback_field_accepted = 0U;
    M68kControlPointerReadProof *reads=NULL;size_t read_count=0U;
    M68kControlWordSelectorProof *selectors=NULL;size_t selector_count=0U;
    fail_stage="converged control selector proofs";
    clock_t proof_start = clock();
    int proof_result = collect_control_read_proofs(object,&decode,&facts,policy,accepted_start,accepted_bytes,
        label_lookup.points,label_lookup.point_count,&reads,&read_count,&selectors,&selector_count);
    out_profile->control_read_proof_seconds += (double)(clock() - proof_start) / CLOCKS_PER_SEC;
    out_profile->control_read_proof_passes++;
    if (proof_result != 0) goto fail;
    out_profile->control_read_pointer_proofs += read_count;
    out_profile->control_read_selector_proofs += selector_count;
    fail_stage="callback field indirect target seeding";
    int seeded=seed_callback_field_indirect_targets(&decode,policy,&facts,&relocation_lookup,&queue,
      &runtime_addresses,workflow.arena,accepted_start,accepted_bytes,out_profile,max_cpu,
      reads,read_count,selectors,selector_count,&callback_field_entry_seeds);
    free(reads);free(selectors);
    if(seeded!=0) goto fail;
    if (!callback_field_entry_seeds) break;
    if (callback_field_entry_seeds != 0U) {
      fail_stage = "callback field indirect target reachable fixed point";
      if (run_reachable_fixed_point(object, &decode, &facts, policy, &relocation_lookup, &queue,
          &runtime_addresses, accepted_start, accepted_bytes, &callback_field_accepted, out_profile, max_cpu,
          diagnostics) != 0) {
        goto fail;
      }
      out_profile->accepted_instructions += callback_field_accepted;
      fail_stage = "callback field accepted byte rebuild";
      if (rebuild_accepted_bytes_from_starts(&decode, accepted_start, accepted_bytes,
          &out_profile->accepted_instructions) != 0) {
        goto fail;
      }
      fail_stage = "callback field runtime address reference append";
      if (append_runtime_address_refs_for_accepted(&decode, object->platform_backend_kind, &runtime_addresses,
          accepted_start, accepted_bytes, &facts) != 0) {
        goto fail;
      }
    }
  }
  out_profile->control_discovery_seconds +=
    (double)(clock() - control_discovery_start) / CLOCKS_PER_SEC;
  }
  start = clock();
  fail_stage = "required label materialization";
  if (accepted_candidate_index_build(&accepted_index, &decode, accepted_start, workflow.arena) != 0) goto fail;
  if (materialize_pc_relative_interior_data_anchors(&decode, &accepted_index, accepted_start, accepted_bytes,
      &facts, &label_lookup) != 0) {
    goto fail;
  }
  accepted_candidate_index_destroy(&accepted_index);
  if (materialize_safe_required_labels(&decode, accepted_start, accepted_bytes, &facts, &label_lookup) != 0)
    goto fail;
  {
    size_t api_entry_seed_pass;
    size_t api_entry_seed_pass_limit = platform_api_entry_seed_pass_limit(&decode);
    for (api_entry_seed_pass = 0U; api_entry_seed_pass < api_entry_seed_pass_limit; ++api_entry_seed_pass) {
      uint32_t linkage_api_entry_seeds = 0U;
      uint32_t boundary_api_entry_seeds = 0U;
      uint32_t api_entry_accepted = 0U;
      fail_stage = "platform API entry seeding";
      if (seed_linkage_api_entry_labels(&decode, &facts, &label_lookup, &queue, object->platform_backend_kind,
          accepted_start, accepted_bytes, out_profile, max_cpu, &linkage_api_entry_seeds) != 0) {
        goto fail;
      }
      if (seed_boundary_api_entries(&decode, &facts, &relocation_lookup, &queue, object->platform_backend_kind,
          accepted_start, accepted_bytes, out_profile, max_cpu, &boundary_api_entry_seeds) != 0) {
        goto fail;
      }
      if (linkage_api_entry_seeds == 0U && boundary_api_entry_seeds == 0U) break;
      fail_stage = "platform API entry reachable fixed point";
      if (run_reachable_fixed_point(object, &decode, &facts, policy, &relocation_lookup, &queue,
          &runtime_addresses, accepted_start, accepted_bytes, &api_entry_accepted, out_profile, max_cpu,
          diagnostics) != 0) {
        goto fail;
      }
      out_profile->accepted_instructions += api_entry_accepted;
      fail_stage = "platform API entry accepted byte rebuild";
      if (rebuild_accepted_bytes_from_starts(&decode, accepted_start, accepted_bytes,
          &out_profile->accepted_instructions) != 0) {
        goto fail;
      }
      fail_stage = "platform API entry runtime address reference append";
      if (append_runtime_address_refs_for_accepted(&decode, object->platform_backend_kind, &runtime_addresses,
          accepted_start, accepted_bytes, &facts) != 0) {
        goto fail;
      }
      if (api_entry_accepted == 0U) break;
    }
  }
  /* Address-only projection is independent of execution-state traces and must
   * not create code-entry evidence. Visit each final accepted instruction once. */
  fail_stage = "source-bound memory operand projection";
  for (size_t section_index = 0U; section_index < decode.section_count; ++section_index) {
    const M68kDecodeSectionIR *section = &decode.sections[section_index];
    for (size_t n = 0U; n < section->candidate_count; ++n) {
      const M68kDecodeCandidate *candidate = &section->candidates[n];
      if (accepted_start[section_index][candidate->offset] &&
          append_source_bound_memory_operands(&runtime_addresses, &relocation_lookup, &facts,
            section, candidate, accepted_start[section_index], accepted_bytes[section_index]) != 0) goto fail;
    }
  }
  if (materialize_safe_required_labels(&decode, accepted_start, accepted_bytes, &facts, &label_lookup) != 0) goto fail;
  end = clock();
  add_elapsed_seconds_local(&out_profile->fixed_point_required_label_materialize_seconds, start, end);
  out_profile->fixed_point_materialize_labels_seconds =
    out_profile->fixed_point_runtime_address_ref_seconds +
    out_profile->fixed_point_required_label_materialize_seconds;
  start = clock();
  fail_stage = "accepted code reachability prune";
  if (prune_unreachable_accepted_code(&decode, object, &facts, &runtime_addresses, accepted_start, accepted_bytes,
      &out_profile->accepted_instructions, workflow.arena, max_cpu, out_profile) != 0) {
    goto fail;
  }
  end = clock();
  add_elapsed_seconds_local(&out_profile->fixed_point_rebuild_accepted_seconds, start, end);
  start = clock();
  fail_stage = "data span classification";
  out_profile->data_spans = count_data_spans_and_append_facts(&decode, accepted_bytes, &facts);
  end = clock();
  add_elapsed_seconds_local(&out_profile->fixed_point_data_span_seconds, start, end);
  out_profile->fixed_point_seconds =
    out_profile->fixed_point_reachable_seconds +
    out_profile->fixed_point_index_seconds +
    out_profile->fixed_point_required_label_conflict_seconds +
    out_profile->fixed_point_opcode_relocation_conflict_seconds +
    out_profile->fixed_point_rebuild_accepted_seconds +
    out_profile->fixed_point_relocation_anchor_seconds +
    out_profile->fixed_point_materialize_labels_seconds +
    out_profile->fixed_point_data_span_seconds;
  {
    uint32_t invariant_interior_conflicts = 0U;
    start = clock();
    fail_stage = "required label invariant resolution";
    out_profile->unresolved_labels = resolve_required_label_invariants(&decode, accepted_start, accepted_bytes,
      &facts, &facts, &label_lookup, &invariant_interior_conflicts);
    end = clock();
    add_elapsed_seconds_local(&out_profile->fixed_point_invariant_seconds, start, end);
    out_profile->interior_conflicts_unresolved = invariant_interior_conflicts;
    out_profile->interior_conflicts = out_profile->interior_conflicts_resolved_by_demote +
      out_profile->interior_conflicts_unresolved;
  }
  out_profile->queue_iterations = (uint32_t)queue.cursor;
  if(control_replacement) {
    const char *control_refusal=definition_control_result_refusal(&decode,&facts,&runtime_addresses,&label_lookup,accepted_start,accepted_bytes);
    if(control_refusal) {fail_stage=control_refusal;goto fail;}
    out_profile->control_discovery_seconds=elapsed_seconds_local(control_started,clock());
  }
definitions_ready:
  if(definitions && definitions->capture) {
    size_t count=0;
    for(size_t n=0;n<decode.section_count;n++) for(size_t k=0;k<decode.sections[n].candidate_count;k++)
      if(accepted_start[n][decode.sections[n].candidates[k].offset]) count++;
    M68kDefinitionSpan *spans=calloc(count?count:1,sizeof(*spans));
    M68kLabelRequest *labels=calloc(label_lookup.point_count?label_lookup.point_count:1,sizeof(*labels));
    if(!spans || !labels) {free(spans);free(labels);goto fail;}
    size_t j=0;
    for(size_t n=0;n<decode.section_count;n++) for(size_t k=0;k<decode.sections[n].candidate_count;k++) {
      const M68kDecodeCandidate *c=&decode.sections[n].candidates[k];
      if(accepted_start[n][c->offset]) spans[j++]=(M68kDefinitionSpan){(uint32_t)n,c->offset,c->byte_count};
    }
    for(size_t n=0;n<label_lookup.point_count;n++) labels[n]=(M68kLabelRequest){label_lookup.points[n].section_index,
      label_lookup.points[n].offset,label_lookup.points[n].confidence};
    int status=definitions->capture(&facts,spans,count,labels,label_lookup.point_count,definitions->user);
    if(!status && definitions->capture_ownership) {
      M68kDefinitionOutputOwnership ownership={0};ownership.version=1;
      /* This collector owns a COMPLETE owner region, not a guessed root/site.
       * Imported control is preserved only with an authenticated input claim.
       * Regional typed producers do not overwrite this contribution. */
      ownership.complete=decode.section_count==1 && !object->fixup_count && !object->symbol_count &&
        (!definitions->facts || definitions->reconcile_control || definitions->control_output_owned);
      ownership.end=decode.section_count==1?decode.sections[0].size:0;
      ownership.fact_count=facts.fact_count;ownership.label_request_count=facts.label_request_count;
      status=definitions->capture_ownership(&ownership,definitions->user);
    }
    free(spans);free(labels);if(status) goto fail;
  }
  /* No later source-analysis or rendering stage consults reachability queue
   * state.  Release its trace variants before those independently large
   * products are built. */
  work_queue_destroy(&queue);
  start = clock();
  fail_stage = "render lookup build";
  m68k_render_ir_preview_init(render_preview);
  m68k_render_ir_preview_set_transient_row_sink(render_preview, transient_row_sink, transient_row_sink_user);
  if (analysis_sink != NULL && source_analysis != NULL) {
    prepared_analysis.analysis = source_analysis;
    prepared_analysis.profile = out_profile;
    prepared_analysis.sink = analysis_sink;
    prepared_analysis.sink_user = analysis_sink_user;
    m68k_render_ir_preview_set_prepared_sink(render_preview, facts_v2_emit_prepared_analysis, &prepared_analysis);
  }
  render_preview->platform_backend_kind = object->platform_backend_kind;
  if (m68k_render_lookup_build(&render_lookup, object, &decode, &facts, policy, accepted_start,
      label_lookup.points, label_lookup.point_count) != 0) goto fail;
  render_lookup_live = 1;
  if (definitions) {
    render_lookup.definition_dependencies = definitions->dependencies;
    render_lookup.definition_dependencies_user = definitions->user;
  }
  end = clock();
  render_preview->lookup_seconds = elapsed_seconds_local(start, end);
  start = clock();
  fail_stage = "render platform analysis passes";
  if ((render_asm_source || source_analysis != NULL) &&
      m68k_analysis_render_lookup_run_platform_passes(&render_lookup, &decode, accepted_start, accepted_bytes,
        &platform_analysis_stats) != 0) {
    goto fail;
  }
  m68k_render_lookup_materialize_relocation_target_labels(&render_lookup);
  end = clock();
  platform_analysis_stats.pass_seconds = elapsed_seconds_local(start, end);
  start = clock();
  if (m68k_analysis_render_lookup_materialize_typed_address_targets(&render_lookup, &decode, accepted_start,
      accepted_bytes) != 0) {
    m68k_diag_add(diagnostics, M68K_DIAG_SEVERITY_ERROR, M68K_DIAG_CODE_RENDER_FAILED,
      "facts_v2 pointer-store target materialization failed");
    goto fail;
  }
  out_profile->source_analysis_typed_target_seconds = elapsed_seconds_local(start, clock());
source_analysis_projection:
  start = clock();
  if (source_analysis != NULL &&
      m68k_analysis_render_lookup_build_source_analysis(&render_lookup, &decode, policy,
        accepted_start, accepted_bytes, source_analysis, &source_analysis_stats) != 0) {
    m68k_diag_add(diagnostics, M68K_DIAG_SEVERITY_ERROR, M68K_DIAG_CODE_RENDER_FAILED,
      "facts_v2 source analysis build failed");
    goto fail;
  }
  add_elapsed_seconds_local(&out_profile->source_analysis_build_seconds, start, clock());
  start = clock();
  clock_t finalize_part_start = start;
  if (source_analysis != NULL &&
      append_symbol_facts_from_label_lookup(&decode, &label_lookup, &render_lookup, source_analysis) != 0) {
    m68k_diag_add(diagnostics, M68K_DIAG_SEVERITY_ERROR, M68K_DIAG_CODE_RENDER_FAILED,
      "facts_v2 symbol fact append failed");
    goto fail;
  }
  if (source_analysis != NULL && append_platform_storage_layouts_from_object(object, source_analysis) != 0) {
    m68k_diag_add(diagnostics, M68K_DIAG_SEVERITY_ERROR, M68K_DIAG_CODE_RENDER_FAILED,
      "facts_v2 platform storage layout append failed");
    goto fail;
  }
  if (source_analysis != NULL &&
      facts_v2_append_incomplete_analysis_from_profile(out_profile, source_analysis) != 0) {
    m68k_diag_add(diagnostics, M68K_DIAG_SEVERITY_ERROR, M68K_DIAG_CODE_RENDER_FAILED,
      "facts_v2 incomplete analysis append failed");
    goto fail;
  }
  if (source_analysis != NULL) {
    if (append_recovered_indirect_sites_for_accepted(&decode, accepted_start, accepted_bytes, source_analysis,
        max_cpu, &runtime_addresses, policy) != 0) {
      m68k_diag_add(diagnostics, M68K_DIAG_SEVERITY_ERROR, M68K_DIAG_CODE_RENDER_FAILED,
        "facts_v2 accepted indirect site append failed");
      goto fail;
    }
    if (append_address_observations_for_accepted(&decode, &facts, &relocation_lookup, object->platform_backend_kind,
        &runtime_addresses, accepted_start, accepted_bytes, source_analysis) != 0) {
      m68k_diag_add(diagnostics, M68K_DIAG_SEVERITY_ERROR, M68K_DIAG_CODE_RENDER_FAILED,
        "facts_v2 address observation append failed");
      goto fail;
    }
    if (append_conditional_controls_for_accepted(&decode, &facts, policy, &runtime_addresses, &relocation_lookup,
        accepted_start, accepted_bytes, workflow.arena, out_profile, source_analysis) != 0) goto fail;
    if (append_platform_media_transfers_from_facts(&decode, &facts, source_analysis) != 0) {
      m68k_diag_add(diagnostics, M68K_DIAG_SEVERITY_ERROR, M68K_DIAG_CODE_RENDER_FAILED,
        "facts_v2 platform media transfer append failed");
      goto fail;
    }
    trace_source_finalize_stage_local("annotations", finalize_part_start);
    finalize_part_start = clock();
    if (m68k_source_quality_analyze_with_policy(source_analysis, &decode, &facts,
        accepted_start, accepted_bytes, policy) != 0) {
      m68k_diag_add(diagnostics, M68K_DIAG_SEVERITY_ERROR, M68K_DIAG_CODE_RENDER_FAILED,
        "facts_v2 source quality analysis failed");
      goto fail;
    }
    trace_source_finalize_stage_local("source_quality", finalize_part_start);
    finalize_part_start = clock();
    facts_v2_record_source_quality_diagnostics_from_analysis(out_profile, source_analysis);
    if (out_profile->source_quality_blockers != 0U &&
        out_profile->asm_source_first_failure_kind == M68K_SOURCE_EXPORT_FAILURE_NONE) {
      out_profile->asm_source_first_failure_kind = M68K_SOURCE_EXPORT_FAILURE_SOURCE_QUALITY;
      out_profile->asm_source_first_failure_section = out_profile->first_source_quality_diagnostic_section;
      out_profile->asm_source_first_failure_offset = out_profile->first_source_quality_diagnostic_offset;
      out_profile->asm_source_first_failure_aux_offset = out_profile->first_source_quality_diagnostic_kind;
    }
    m68k_ir_source_analysis_finalize_table_conflicts(source_analysis);
    m68k_ir_source_analysis_finalize_base_layout_conflicts(source_analysis);
    /* Finalization can add the descriptor projection for a table consumer.
     * Bind exactly once after all table facts are final and before the render
     * lookup imports them. */
    if (m68k_source_analysis_bind_address_value_table_contracts(source_analysis) != 0) {
      m68k_diag_add(diagnostics, M68K_DIAG_SEVERITY_ERROR, M68K_DIAG_CODE_RENDER_FAILED,
        "facts_v2 table-contract binding failed");
      goto fail;
    }
    /* Structural/source domains are now canonical. Feed them to the existing
     * typed graph once; refinement cannot introduce new declarations or code.
     * Rebuild the derived projection, not decode/reachability or policy replay.
     * The second binding must independently retain every consumed domain. */
    trace_source_finalize_stage_local("table_contracts", finalize_part_start);
    finalize_part_start = clock();
    int refined = m68k_analysis_render_lookup_refine_source_domains(&render_lookup, &decode,
      accepted_start, source_analysis);
    trace_source_finalize_stage_local(refined > 0 ? "source_domain_refinement_changed" :
      "source_domain_refinement_stable", finalize_part_start);
    finalize_part_start = clock();
    if (refined < 0) {
      m68k_diag_add(diagnostics, M68K_DIAG_SEVERITY_ERROR, M68K_DIAG_CODE_RENDER_FAILED,
        "facts_v2 validated source-domain refinement failed");
      goto fail;
    }
    if (refined > 0) {
      add_elapsed_seconds_local(&out_profile->source_analysis_finalize_seconds, start, clock());
      m68k_ir_source_analysis_destroy(source_analysis); source_analysis_live = 0;
      if (m68k_ir_source_analysis_create(source_analysis) != 0) goto fail;
      source_analysis_live = 1;
      source_analysis->file_kind = object->platform_file_kind;
      source_analysis->platform_backend_kind = object->platform_backend_kind;
      if (m68k_ir_source_analysis_set_policy(source_analysis, policy) != 0 ||
          m68k_analysis_render_lookup_materialize_typed_address_targets(&render_lookup, &decode,
            accepted_start, accepted_bytes) != 0) goto fail;
      goto source_analysis_projection;
    }
    if (render_asm_source &&
        m68k_analysis_render_lookup_import_source_analysis_structured_data(&render_lookup, source_analysis) != 0) {
      m68k_diag_add(diagnostics, M68K_DIAG_SEVERITY_ERROR, M68K_DIAG_CODE_RENDER_FAILED,
        "facts_v2 source-analysis structured data import failed");
      goto fail;
    }
    m68k_analysis_render_lookup_reconcile_typed_table_contracts(&render_lookup, source_analysis);
    if (render_asm_source) m68k_render_lookup_materialize_relocation_target_labels(&render_lookup);
    trace_source_finalize_stage_local("structured_import", finalize_part_start);
  }
  if ((render_asm_source || mark_source_blockers) && facts_v2_has_source_blockers(out_profile)) {
    out_profile->asm_source_enabled = render_asm_source ? 1U : 0U;
    out_profile->asm_source_refused = 1U;
    out_profile->asm_source_relocation_anchor_refusals =
      out_profile->relocation_anchor_instruction_bytes + out_profile->relocation_anchor_unknown_contexts;
    out_profile->asm_source_unassemblable_hunk_data_relocation_refusals =
      out_profile->unassemblable_hunk_data_relocations;
    out_profile->asm_source_unassemblable_hunk_base_register_relocation_refusals =
      out_profile->unassemblable_hunk_base_register_relocations;
    facts_v2_record_source_blocker_first_failure(out_profile);
    render_asm_source = 0;
    if (fail_on_asm_refused && force_asm_source) {
      facts_v2_add_source_quality_failure_diagnostic(diagnostics,
        "facts_v2 asm source refused because structural invariants failed",
        out_profile, source_analysis);
      goto fail;
    }
  }
  add_elapsed_seconds_local(&out_profile->source_analysis_finalize_seconds, start, clock());
  out_profile->labels_created = (uint32_t)label_lookup.point_count;
  out_profile->labels_referenced = (uint32_t)facts.label_request_count;
  start = clock();
  fail_stage = "render preview build";
  if (definitions && source_selection_capture)
    m68k_render_ir_preview_set_source_selection_sink(render_preview, source_selection_capture, definitions->user);
  if (m68k_render_ir_preview_emit_prepared(object, &decode, &render_lookup, policy, accepted_start, accepted_bytes,
      render_text_preview, render_asm_source, collect_asm_source_text, out_asm_source != NULL, render_preview,
      source_analysis) != 0) {
    if (render_preview->memory_layout.reason != NULL) {
      m68k_diag_addf(diagnostics, M68K_DIAG_SEVERITY_ERROR, M68K_DIAG_CODE_RENDER_FAILED,
        "facts_v2 memory layout source refused: %s", render_preview->memory_layout.reason);
    } else if (render_preview->asm_source_first_failure_kind != M68K_SOURCE_EXPORT_FAILURE_NONE) {
      out_profile->asm_source_enabled = render_asm_source ? 1U : 0U;
      out_profile->asm_source_refused = 1U;
      out_profile->asm_source_first_failure_kind = render_preview->asm_source_first_failure_kind;
      out_profile->asm_source_first_failure_section = render_preview->asm_source_first_failure_section;
      out_profile->asm_source_first_failure_offset = render_preview->asm_source_first_failure_offset;
      out_profile->asm_source_first_failure_aux_offset = render_preview->asm_source_first_failure_aux_offset;
      m68k_diag_addf(diagnostics, M68K_DIAG_SEVERITY_ERROR, M68K_DIAG_CODE_RENDER_FAILED,
        "facts_v2 render preview build refused asm source: kind=%u section=%u offset=%u aux=%u",
        (unsigned)out_profile->asm_source_first_failure_kind,
        (unsigned)out_profile->asm_source_first_failure_section,
        (unsigned)out_profile->asm_source_first_failure_offset,
        (unsigned)out_profile->asm_source_first_failure_aux_offset);
    } else if (facts_v2_has_source_blockers(out_profile)) {
      facts_v2_add_source_quality_failure_diagnostic(diagnostics,
        "facts_v2 render preview build refused because source rendering invariants failed",
        out_profile, source_analysis);
    } else {
      m68k_diag_add(diagnostics, M68K_DIAG_SEVERITY_ERROR, M68K_DIAG_CODE_RENDER_FAILED,
        "facts_v2 render preview build failed");
    }
    goto fail;
  }
  end = clock();
  out_profile->render_ir_seconds = elapsed_seconds_local(start, end);
  out_profile->render_ir_lookup_seconds = render_preview->lookup_seconds;
  out_profile->platform_analysis_pass_seconds = platform_analysis_stats.pass_seconds;
  out_profile->platform_analysis_base_slot_seconds = platform_analysis_stats.base_slot_seconds;
  out_profile->platform_analysis_call_summary_seconds = platform_analysis_stats.call_summary_seconds;
  out_profile->platform_analysis_typed_ref_seconds = platform_analysis_stats.typed_ref_seconds;
  out_profile->platform_analysis_typed_summary_seconds = platform_analysis_stats.typed_summary_seconds;
  out_profile->platform_analysis_typed_graph_seconds = platform_analysis_stats.typed_graph_seconds;
  out_profile->platform_analysis_typed_flow_seconds = platform_analysis_stats.typed_flow_seconds;
  out_profile->platform_analysis_typed_callback_seconds = platform_analysis_stats.typed_callback_seconds;
  out_profile->platform_analysis_call_comment_seconds = platform_analysis_stats.call_comment_seconds;
  out_profile->platform_analysis_app_slot_seconds = platform_analysis_stats.app_slot_seconds;
  out_profile->platform_analysis_runtime_data_seconds = platform_analysis_stats.runtime_data_seconds;
  out_profile->platform_analysis_hardware_data_seconds = platform_analysis_stats.hardware_data_seconds;
  out_profile->platform_analysis_generic_data_seconds = platform_analysis_stats.generic_data_seconds;
  out_profile->render_ir_header_seconds = render_preview->header_seconds;
  out_profile->render_ir_walk_seconds = render_preview->walk_seconds;
  out_profile->render_ir_footer_seconds = render_preview->footer_seconds;
  out_profile->render_ir_statements = render_preview->statement_count;
  out_profile->render_ir_labels = render_preview->label_statement_count;
  out_profile->render_ir_instructions = render_preview->instruction_statement_count;
  out_profile->render_ir_data_spans = render_preview->data_statement_count;
  out_profile->render_ir_hash = render_preview->structural_hash;
  out_profile->preview_source_enabled = render_text_preview ? 1U : 0U;
  out_profile->preview_source_bytes = render_preview->text_bytes;
  out_profile->preview_source_hash = render_preview->text_hash;
  if (out_profile->asm_source_refused == 0U) out_profile->asm_source_enabled = render_asm_source ? 1U : 0U;
  out_profile->asm_source_bytes = render_preview->asm_source_bytes;
  out_profile->asm_source_lines = render_preview->asm_source_lines;
  out_profile->asm_source_plan_rows = render_preview->asm_source_plan_rows;
  out_profile->asm_source_plan_lines = render_preview->asm_source_plan_lines;
  out_profile->asm_source_plan_bytes = render_preview->asm_source_plan_bytes;
  out_profile->asm_source_relocation_exprs = render_preview->asm_source_relocation_exprs;
  out_profile->asm_source_symbolic_instructions = render_preview->asm_source_symbolic_instructions;
  out_profile->asm_source_numeric_runtime_refs = render_preview->asm_source_numeric_runtime_refs;
  out_profile->asm_source_first_numeric_runtime_ref_section =
    render_preview->asm_source_first_numeric_runtime_ref_section;
  out_profile->asm_source_first_numeric_runtime_ref_offset =
    render_preview->asm_source_first_numeric_runtime_ref_offset;
  out_profile->asm_source_first_numeric_runtime_ref_target_section =
    render_preview->asm_source_first_numeric_runtime_ref_target_section;
  out_profile->asm_source_first_numeric_runtime_ref_target_offset =
    render_preview->asm_source_first_numeric_runtime_ref_target_offset;
  out_profile->asm_source_first_numeric_runtime_ref_runtime_address =
    render_preview->asm_source_first_numeric_runtime_ref_runtime_address;
  out_profile->platform_base_slot_count = source_analysis_stats.platform_base_slot_count;
  out_profile->platform_call_count = source_analysis_stats.platform_call_count;
  out_profile->platform_effect_count = source_analysis_stats.platform_effect_count;
  out_profile->asm_source_lossy_numeric_hunk_relocations =
    render_preview->asm_source_lossy_numeric_hunk_relocations;
  out_profile->asm_source_instruction_render_failures = render_preview->asm_source_instruction_render_failures;
  out_profile->asm_source_instruction_byte_mismatches = render_preview->asm_source_instruction_byte_mismatches;
  out_profile->asm_source_instruction_relocation_failures =
    render_preview->asm_source_instruction_relocation_failures;
  if (out_profile->asm_source_first_failure_kind == M68K_SOURCE_EXPORT_FAILURE_NONE) {
    out_profile->asm_source_first_failure_kind = render_preview->asm_source_first_failure_kind;
    out_profile->asm_source_first_failure_section = render_preview->asm_source_first_failure_section;
    out_profile->asm_source_first_failure_offset = render_preview->asm_source_first_failure_offset;
    out_profile->asm_source_first_failure_aux_offset = render_preview->asm_source_first_failure_aux_offset;
  }
  if (source_analysis != NULL && render_asm_source && !prepared_analysis.emitted) {
    if (m68k_source_quality_analyze_rendered_symbol_accesses(source_analysis,
        render_preview->render_evidence) != 0) {
      m68k_diag_add(diagnostics, M68K_DIAG_SEVERITY_ERROR, M68K_DIAG_CODE_RENDER_FAILED,
        "facts_v2 rendered symbol access analysis failed");
      goto fail;
    }
    facts_v2_record_source_quality_diagnostics_from_analysis(out_profile, source_analysis);
    if (out_profile->source_quality_blockers != 0U &&
        out_profile->asm_source_first_failure_kind == M68K_SOURCE_EXPORT_FAILURE_NONE) {
      out_profile->asm_source_first_failure_kind = M68K_SOURCE_EXPORT_FAILURE_SOURCE_QUALITY;
      out_profile->asm_source_first_failure_section = out_profile->first_source_quality_diagnostic_section;
      out_profile->asm_source_first_failure_offset = out_profile->first_source_quality_diagnostic_offset;
      out_profile->asm_source_first_failure_aux_offset = out_profile->first_source_quality_diagnostic_kind;
    }
  }
  out_profile->asm_source_hash = render_preview->asm_source_hash;
  if (render_asm_source && (out_profile->relocation_anchor_instruction_bytes != 0U ||
      out_profile->relocation_anchor_unknown_contexts != 0U)) {
    out_profile->asm_source_enabled = 1U;
    out_profile->asm_source_refused = 1U;
    out_profile->asm_source_relocation_anchor_refusals =
      out_profile->relocation_anchor_instruction_bytes + out_profile->relocation_anchor_unknown_contexts;
    facts_v2_record_source_blocker_first_failure(out_profile);
  }
  if (render_asm_source && facts_v2_has_asm_source_failures(out_profile)) {
    out_profile->asm_source_enabled = 1U;
    out_profile->asm_source_refused = 1U;
    if (fail_on_asm_refused) {
      facts_v2_add_source_quality_failure_diagnostic(diagnostics,
        "facts_v2 asm source refused because source rendering invariants failed",
        out_profile, source_analysis);
      goto fail;
    }
  }
  if (out_asm_source != NULL && !facts_v2_has_asm_source_failures(out_profile) &&
      render_preview->asm_source_text != NULL) {
    *out_asm_source = render_preview->asm_source_text;
    render_preview->asm_source_text = NULL;
  }
  if (out_asm_source_plan != NULL && !facts_v2_has_asm_source_failures(out_profile)) {
    m68k_render_plan_move(out_asm_source_plan, &render_preview->asm_source_plan);
  }
  if (out_render_evidence != NULL && !facts_v2_has_asm_source_failures(out_profile) &&
      render_preview->render_evidence != NULL) {
    if (m68k_ir_render_evidence_append_all(out_render_evidence, render_preview->render_evidence) != 0) {
      m68k_diag_add(diagnostics, M68K_DIAG_SEVERITY_ERROR, M68K_DIAG_CODE_RENDER_FAILED,
        "facts_v2 render evidence export failed");
      goto fail;
    }
  }
  {
    ArenaStats workflow_stats = arena_stats(workflow.arena);
    out_profile->workflow_arena_peak_used =
      workflow_stats.peak_used > UINT32_MAX ? UINT32_MAX : (uint32_t)workflow_stats.peak_used;
    out_profile->workflow_arena_total_blocks =
      workflow_stats.total_block_count > UINT32_MAX ? UINT32_MAX : (uint32_t)workflow_stats.total_block_count;
  }
  accepted_candidate_index_destroy(&accepted_index);
  if (render_lookup_live) m68k_render_lookup_destroy(&render_lookup);
  free_section_maps(&decode, accepted_start, accepted_bytes);
  label_lookup_destroy(&label_lookup);
  relocation_lookup_destroy(&relocation_lookup);
  runtime_address_space_destroy(&runtime_addresses);
  work_queue_destroy(&queue);
  if (source_analysis_live && !source_analysis_owned_by_caller) m68k_ir_source_analysis_destroy(source_analysis);
  free(local_source_analysis);
  facts_v2_workflow_destroy(&workflow);
  m68k_fact_ir_destroy(&facts);
  m68k_decode_ir_destroy(&decode);
  return 0;
fail:
  if (!m68k_diag_has_errors(diagnostics.list)) {
    m68k_diag_addf(diagnostics, M68K_DIAG_SEVERITY_ERROR, M68K_DIAG_CODE_RENDER_FAILED,
      "facts_v2 failed during %s", fail_stage);
  }
  if (source_analysis_live) m68k_ir_source_analysis_destroy(source_analysis);
  free(local_source_analysis);
  accepted_candidate_index_destroy(&accepted_index);
  if (render_lookup_live) m68k_render_lookup_destroy(&render_lookup);
  free_section_maps(&decode, accepted_start, accepted_bytes);
  label_lookup_destroy(&label_lookup);
  relocation_lookup_destroy(&relocation_lookup);
  runtime_address_space_destroy(&runtime_addresses);
  work_queue_destroy(&queue);
  facts_v2_workflow_destroy(&workflow);
  m68k_fact_ir_destroy(&facts);
  m68k_decode_ir_destroy(&decode);
  return -1;
}

int m68k_facts_v2_collect_profile(const M68kObject *object, const M68kAnalysisPolicy *policy,
    M68kFactsV2Profile *out_profile, M68kDiagSink diagnostics) {
  return facts_v2_collect_profile_internal(object, policy, out_profile, 0, 0, 1, 0, 0, NULL, NULL, NULL, NULL, NULL, NULL,
    NULL, NULL, diagnostics, NULL, NULL);
}

int m68k_facts_v2_collect_direct_rebuild_profile(const M68kObject *object, const M68kAnalysisPolicy *policy,
    M68kFactsV2Profile *out_profile, M68kDiagSink diagnostics) {
  return facts_v2_collect_profile_internal(object, policy, out_profile, 0, 0, 1, 0, 1, NULL, NULL, NULL, NULL, NULL, NULL,
    NULL, NULL, diagnostics, NULL, NULL);
}

int m68k_facts_v2_render_asm_source_alloc(const M68kObject *object, const M68kAnalysisPolicy *policy,
    char **out_source, M68kFactsV2Profile *out_profile, M68kDiagSink diagnostics) {
  M68kFactsV2Profile local_profile;
  M68kFactsV2Profile *profile = out_profile != NULL ? out_profile : &local_profile;
  if (out_source == NULL) return -1;
  *out_source = NULL;
  return facts_v2_collect_profile_internal(object, policy, profile, 1, 1, 1, 1, 0, out_source, NULL, NULL, NULL, NULL, NULL,
    NULL, NULL, diagnostics, NULL, NULL);
}

int m68k_facts_v2_render_asm_source_analysis_profile_alloc(const M68kObject *object,
    const M68kAnalysisPolicy *policy, char **out_source, M68kFactsV2Profile *out_profile,
    M68kSourceAnalysisIR *out_source_analysis, uint8_t fail_on_refused, M68kDiagSink diagnostics) {
  M68kFactsV2Profile local_profile;
  M68kFactsV2Profile *profile = out_profile != NULL ? out_profile : &local_profile;
  if (out_source == NULL || out_source_analysis == NULL) return -1;
  *out_source = NULL;
  memset(out_source_analysis, 0, sizeof(*out_source_analysis));
  return facts_v2_collect_profile_internal(object, policy, profile, 1, 1, 1, fail_on_refused != 0U, 0,
    out_source, out_source_analysis, NULL, NULL, NULL, NULL, NULL, NULL, diagnostics, NULL, NULL);
}

int m68k_facts_v2_render_asm_source_plan_analysis_profile_alloc(const M68kObject *object,
    const M68kAnalysisPolicy *policy, char **out_source, M68kRenderPlan *out_source_plan,
    M68kFactsV2Profile *out_profile, M68kSourceAnalysisIR *out_source_analysis, uint8_t fail_on_refused,
    M68kDiagSink diagnostics) {
  return m68k_facts_v2_render_asm_source_plan_analysis_profile_evidence_alloc(object, policy, out_source,
    out_source_plan, out_profile, out_source_analysis, NULL, fail_on_refused, diagnostics);
}

int m68k_facts_v2_render_asm_source_plan_analysis_profile_evidence_alloc(const M68kObject *object,
    const M68kAnalysisPolicy *policy, char **out_source, M68kRenderPlan *out_source_plan,
    M68kFactsV2Profile *out_profile, M68kSourceAnalysisIR *out_source_analysis,
    M68kRenderEvidenceIR *out_render_evidence, uint8_t fail_on_refused, M68kDiagSink diagnostics) {
  M68kFactsV2Profile local_profile;
  M68kFactsV2Profile *profile = out_profile != NULL ? out_profile : &local_profile;
  int result;
  if (out_source_plan == NULL || out_source_analysis == NULL) return -1;
  if (out_source != NULL) *out_source = NULL;
  memset(out_source_analysis, 0, sizeof(*out_source_analysis));
  m68k_render_plan_init(out_source_plan);
  if (out_render_evidence != NULL && m68k_ir_render_evidence_create(out_render_evidence) != 0) return -1;
  result = facts_v2_collect_profile_internal(object, policy, profile, 1, 1, 1, fail_on_refused != 0U, 0,
    out_source, out_source_analysis, out_source_plan, out_render_evidence, NULL, NULL, NULL, NULL, diagnostics, NULL, NULL);
  if (result != 0 && out_render_evidence != NULL) m68k_ir_render_evidence_destroy(out_render_evidence);
  return result;
}

int m68k_facts_v2_collect_semantic_render_layout_profile_alloc(const M68kObject *object,
    const M68kAnalysisPolicy *policy, M68kRenderPlan *out_layout, M68kFactsV2Profile *out_profile,
    M68kSourceAnalysisIR *out_source_analysis, M68kRenderEvidenceIR *out_render_evidence,
    uint8_t fail_on_refused, M68kDiagSink diagnostics) {
  M68kFactsV2Profile local_profile;
  M68kFactsV2Profile *profile = out_profile != NULL ? out_profile : &local_profile;
  int result;
  if (out_layout == NULL || out_source_analysis == NULL) return -1;
  memset(out_source_analysis, 0, sizeof(*out_source_analysis));
  m68k_render_plan_init(out_layout);
  if (out_render_evidence != NULL && m68k_ir_render_evidence_create(out_render_evidence) != 0) return -1;
  result = facts_v2_collect_profile_internal(object, policy, profile, 1, 0, 1, fail_on_refused != 0U, 0,
    NULL, out_source_analysis, out_layout, out_render_evidence, NULL, NULL, NULL, NULL, diagnostics, NULL, NULL);
  if (result != 0 && out_render_evidence != NULL) m68k_ir_render_evidence_destroy(out_render_evidence);
  return result;
}

int m68k_facts_v2_visit_asm_source_rows_profile(const M68kObject *object, const M68kAnalysisPolicy *policy,
    M68kFactsV2Profile *out_profile, M68kSourceAnalysisIR *out_source_analysis,
    M68kRenderTransientRowSink sink, void *sink_user, uint8_t fail_on_refused, M68kDiagSink diagnostics) {
  if (sink == NULL || out_profile == NULL || out_source_analysis == NULL) return -1;
  return m68k_facts_v2_visit_asm_source_rows_with_analysis_profile(object, policy, out_profile,
    out_source_analysis, NULL, NULL, sink, sink_user, fail_on_refused, diagnostics);
}

int m68k_facts_v2_visit_asm_source_rows_with_analysis_profile(const M68kObject *object,
    const M68kAnalysisPolicy *policy, M68kFactsV2Profile *out_profile,
    M68kSourceAnalysisIR *out_source_analysis, M68kFactsV2SourceAnalysisSink analysis_sink,
    void *analysis_sink_user, M68kRenderTransientRowSink row_sink, void *row_sink_user,
    uint8_t fail_on_refused, M68kDiagSink diagnostics) {
  if (row_sink == NULL || out_profile == NULL || out_source_analysis == NULL) return -1;
  return facts_v2_collect_profile_internal(object, policy, out_profile, 1, 1, 1, fail_on_refused != 0U, 0,
    NULL, out_source_analysis, NULL, NULL, row_sink, row_sink_user, analysis_sink, analysis_sink_user, diagnostics, NULL, NULL);
}

int m68k_facts_v2_collect_source_analysis_profile(const M68kObject *object,
    const M68kAnalysisPolicy *policy, M68kFactsV2Profile *out_profile,
    M68kSourceAnalysisIR *out_source_analysis, M68kDiagSink diagnostics) {
  M68kFactsV2Profile local_profile;
  M68kFactsV2Profile *profile = out_profile != NULL ? out_profile : &local_profile;
  if (out_source_analysis == NULL) return -1;
  memset(out_source_analysis, 0, sizeof(*out_source_analysis));
  return facts_v2_collect_profile_internal(object, policy, profile, 0, 0, 0, 0, 0, NULL,
    out_source_analysis, NULL, NULL, NULL, NULL, NULL, NULL, diagnostics, NULL, NULL);
}

void m68k_facts_v2_free_text(char *text) {
  free(text);
}

int m68k_facts_v2_definition_plan_with_selection_sink_alloc(const M68kObject *object,const M68kAnalysisPolicy *policy,
    M68kRenderPlan *plan,M68kFactsV2Profile *profile,M68kSourceAnalysisIR *analysis,
    M68kRenderEvidenceIR *evidence,const M68kDefinitionIO *definitions,M68kDefinitionSourceSelectionSink source_selection_capture,M68kDiagSink diagnostics) {
  if(!definitions || (!definitions->facts && !definitions->capture)) return -1;
  memset(analysis,0,sizeof(*analysis));m68k_render_plan_init(plan);
  if(m68k_ir_render_evidence_create(evidence)) return -1;
  int status=facts_v2_collect_profile_internal(object,policy,profile,1,1,1,1,0,NULL,analysis,plan,evidence,
    NULL,NULL,NULL,NULL,diagnostics,definitions,source_selection_capture);
  if(status)m68k_ir_render_evidence_destroy(evidence);
  return status;
}
int m68k_facts_v2_definition_plan_alloc(const M68kObject *object,const M68kAnalysisPolicy *policy,
    M68kRenderPlan *plan,M68kFactsV2Profile *profile,M68kSourceAnalysisIR *analysis,
    M68kRenderEvidenceIR *evidence,const M68kDefinitionIO *definitions,M68kDiagSink diagnostics) {
  return m68k_facts_v2_definition_plan_with_selection_sink_alloc(object,policy,plan,profile,analysis,evidence,
    definitions,NULL,diagnostics);
}

int m68k_facts_v2_reconcile_definition_plan_alloc(const M68kObject *object,const M68kAnalysisPolicy *policy,
    M68kRenderPlan *plan,M68kFactsV2Profile *profile,M68kSourceAnalysisIR *analysis,
    M68kRenderEvidenceIR *evidence,const M68kDefinitionIO *definitions,
    M68kDefinitionSourceSelectionSink selection,M68kDiagSink diagnostics) {
  /* The same producer exports complete contributions for fresh roots and
   * accepted-CFG reuse. Reuse may capture only with an authenticated imported
   * control contribution and its ownership sink; it never asserts fresh reachability. */
  if(!definitions || !definitions->facts || !selection ||
      (!definitions->reconcile_control && definitions->capture &&
       (!definitions->control_output_owned || !definitions->capture_ownership))) return -1;
  memset(analysis,0,sizeof(*analysis));m68k_render_plan_init(plan);
  if(m68k_ir_render_evidence_create(evidence)) return -1;
  int status=facts_v2_collect_profile_internal(object,policy,profile,1,0,0,1,0,NULL,analysis,plan,evidence,
    NULL,NULL,NULL,NULL,diagnostics,definitions,selection);
  if(status)m68k_ir_render_evidence_destroy(evidence);
  return status;
}

/* Selected replacement for a closed, already accepted read-only leaf. The
 * source coordinates and boundary facts are authenticated by the caller. This
 * uses the ordinary decoder, root producer, queue and transfer; unknown closure
 * is a refusal, never an empty external effect. */
int m68k_facts_v2_selected_control(const M68kObject *object,const M68kAnalysisPolicy *policy,
    const M68kDefinitionIO *io,uint32_t begin,uint32_t end,const M68kAcceptedControlBoundary *boundary,M68kFactsV2Profile *profile,uint32_t *outside_queue,M68kDiagSink diagnostics) {
  if(outside_queue)*outside_queue=0;
  if(!outside_queue || !object || !policy || !io || !io->facts || !io->capture || !io->control_output_owned ||
      object->section_count!=1 || object->fixup_count || object->symbol_count ||
      begin>=end || end>4096 || end>object->sections[0].data_size || io->span_count>1024 || io->facts->fact_count>8192 || io->facts->relative_dispatch_count)return -1;
  M68kDecodeIR decode;M68kFactIR facts,runtime_facts;M68kFactsV2WorkQueue queue={0};
  M68kFactsV2RelocationLookup reloc={0};M68kRuntimeAddressSpace runtime={0};
  M68kControlGraph graph={0};M68kControlWalk walk={0};uint8_t **starts=NULL,**bytes=NULL;
  const char *stage="decode/body";uint64_t *points=NULL;uint32_t *roots=NULL;int rc=-1;size_t selected=0;
  m68k_decode_ir_init(&decode);m68k_fact_ir_init(&facts);m68k_fact_ir_init(&runtime_facts);m68k_facts_v2_profile_init(profile);
  if(m68k_decode_ir_build_object_sections(&decode,object,diagnostics))goto done;
  /* Dense presence is explicitly bounded by the admitted prefix, not input
   * length. No source is rebased. Larger/escaped prefixes use the broad path. */
  decode.sections[0].size=end;
  points=malloc((io->span_count?io->span_count:1)*sizeof(*points));
  if(!points || allocate_section_maps(&decode,decode.arena,&starts,&bytes))goto done;
  uint32_t cursor=begin;stage="decode accepted coordinates";
  for(size_t n=0;n<io->span_count;n++) {
    const M68kDefinitionSpan *s=io->spans+n;const M68kDecodeCandidate *c=NULL;
    if(s->section_index || s->offset>=end || !s->size || s->size>end-s->offset ||
        (n && s->offset<=io->spans[n-1].offset) ||
        m68k_decode_ir_ensure_candidate_at(&decode,0,s->offset,policy->max_cpu,&c,diagnostics) || !c || c->byte_count!=s->size)goto done;
    stage="decode accepted coordinates";points[n]=s->offset;
    if(s->offset<begin)continue;
    stage="selected body geometry";M68kInstructionIR ins;
    if(s->offset!=cursor || m68k_decode_candidate_to_instruction(c,&ins))goto done;
    const M68kSimFormMetadata *m=m68k_sim_metadata_for_instruction(&ins);
    stage="selected flow metadata";
    if(!m || c->target_count || (s->offset+s->size==end ? m->flow_kind!=M68K_SIM_FLOW_RETURN : !candidate_has_normal_fallthrough(c)))goto done;
    if(m->flow_kind==M68K_SIM_FLOW_RETURN && c->mnemonic_id!=M68K_ASM_MNEMONIC_RTS)goto done;
    if(m->flow_kind==M68K_SIM_FLOW_CALL || m->flow_kind==M68K_SIM_FLOW_JUMP || m->flow_kind==M68K_SIM_FLOW_BRANCH)goto done;
    stage="read-only scalar result";
    if(m->flow_kind!=M68K_SIM_FLOW_RETURN) {
      if(m->operation_type!=M68K_SIM_OP_MOVE || m->dest_operand_index>=c->operand_count ||
          !operand_is_data_register_direct(&c->operands[m->dest_operand_index],NULL)) {
        m68k_diag_addf(diagnostics,M68K_DIAG_SEVERITY_ERROR,M68K_DIAG_CODE_RENDER_FAILED,
          "selected scalar result unknown at %u: op=%u dest=%u count=%u",c->offset,m->operation_type,m->dest_operand_index,c->operand_count);
        goto done;
      }
    }
    if(m->flow_kind!=M68K_SIM_FLOW_RETURN)for(size_t op=0;op<ins.operand_count;op++) {
      if(op==m->dest_operand_index)continue; /* Actual Dn, not generic EA write. */
      stage="typed entry memory base";
      if(m->operand_access_kinds[op]==M68K_SIM_ACCESS_MEMORY_READ) {
        int bound=0;
        for(uint8_t reg=0;reg<8;reg++)if(operand_uses_address_register_as_address(c->operand_kinds[op],&c->operands[op],reg)) {
          for(size_t k=0;k<policy->register_seed_count;k++) {
            const M68kAnalysisRegisterSeed *r=policy->register_seeds+k;
            if(r->has_entry_offset && r->entry_offset==begin && r->reg_kind==M68K_ANALYSIS_REGISTER_ADDRESS &&
                r->reg_index==reg && r->kind==M68K_ANALYSIS_REGISTER_SEED_STRUCT_PTR) {
              for(size_t t=0;t<policy->custom_struct_count;t++) {
                const M68kAnalysisCustomStruct *type=policy->custom_structs+t;
                if(strcmp(type->name,r->type_name))continue;
                int scalar=!type->base_struct[0] && !type->has_tag_guard;
                for(size_t field=0;field<type->field_count;field++) {
                  const M68kAnalysisCustomStructField *f=type->fields+field;
                  if(f->value_kind!=M68K_ANALYSIS_STRUCT_FIELD_VALUE_SCALAR || f->struct_name[0] ||
                      f->pointer_struct[0] || f->named_base[0] || f->pointer_symbol_group[0] ||
                      f->equate_group[0] || !strcmp(f->type_name,"APTR"))scalar=0;
                }
                if(scalar)bound=1;
              }
            }
          }
        }
        if(!bound)goto done;
      }
      stage="address escape/write";
      if(operand_is_postincrement_address_register(c->operand_kinds[op],&c->operands[op],NULL) ||
          operand_is_predecrement_address_register(c->operand_kinds[op],&c->operands[op],NULL))goto done;
      if(m->operand_ea_register_updates[op] || m->operand_ea_uses_index[op] ||
          m->operand_access_kinds[op]==M68K_SIM_ACCESS_MEMORY_WRITE ||
          m->operand_ea_base_kinds[op]==M68K_SIM_EA_BASE_PC ||
          m->operand_ea_base_kinds[op]==M68K_SIM_EA_BASE_ABSOLUTE)goto done;
    }
    cursor+=s->size;++selected;
  }
  if(cursor!=end || !selected)goto done;
  stage="canonical entry phase";
  runtime_address_space_init(&runtime,decode.arena);
  if(seed_runtime_address_space_from_policy(object,policy,&runtime,&runtime_facts,profile) || runtime.count!=1 ||
      runtime.ranges[0].source_offset || runtime.ranges[0].size!=object->sections[0].data_size)goto done;
  stage="authenticated edges";
  for(size_t n=0;n<io->facts->fact_count;n++) {
    const M68kFact *f=io->facts->facts+n;
    /* Imported arrivals still use actual authenticated instruction bytes at
     * their original source coordinates. The boundary imports phase, never
     * guessed control edges or concrete register values. */
    if(boundary && f->kind==M68K_FACT_CODE_START && f->reason>=M68K_FACT_CODE_START_REASON_CONTROL_TARGET) {
      const M68kDecodeCandidate *source=NULL;
      if(f->source_offset>=end || m68k_decode_ir_ensure_candidate_at(&decode,0,f->source_offset,policy->max_cpu,&source,diagnostics) || !source)goto done;
    }
    if(!definition_control_fact_supported(f) || !definition_control_edge_proved(f,&decode,&runtime))goto done;
    if(f->kind==M68K_FACT_CODE_START && f->offset>=begin && f->offset<end &&
        f->reason>=M68K_FACT_CODE_START_REASON_CONTROL_TARGET && f->source_offset<begin && f->offset!=begin)goto done;
  }
  if(boundary) {
    stage="authenticated entry boundary";
    if(boundary->version!=1 || boundary->phase!=1 || boundary->begin!=begin || boundary->end!=end ||
        boundary->source_entry || boundary->runtime_address!=runtime.ranges[0].runtime_address)goto done;
  } else {
  stage="independent support";
  if(m68k_control_graph_build(&graph,points,io->span_count,io->facts->facts,io->facts->fact_count))goto done;
  roots=malloc((graph.root_count?graph.root_count:1)*sizeof(*roots));if(!roots)goto done;
  size_t nr=0;
  for(size_t n=0;n<graph.root_count;n++) {
    const M68kControlRoot *r=graph.roots+n;
    if(r->point==begin)continue;
    if(r->point || r->reason<M68K_FACT_CODE_START_REASON_SECTION_ENTRY || r->reason>M68K_FACT_CODE_START_REASON_POLICY_ENTRY_POINT)goto done;
    const M68kFact *origin=io->facts->facts+r->fact_index;
    if(origin->has_runtime_address && origin->runtime_address==runtime.ranges[0].runtime_address)
      roots[nr++]=(uint32_t)n;
  }
  if(!nr || m68k_control_graph_walk(&graph,roots,nr,&walk))goto done;
  for(size_t n=0;n<graph.node_count;n++)if(!walk.reachable[n])goto done;
  }
  stage="runtime/queue";
  if(work_queue_init_for_decode(&queue,&decode))goto done;
  /* Root order is the ordinary producer's order: explicit entries are queued
   * before independently reachable incoming calls. The unchanged outside
   * collector never executes here. */
  if(policy->entry_point_count>1)goto done;
  for(size_t n=0;n<policy->entry_point_count;n++) {
    const M68kAnalysisEntryPoint *r=policy->entry_points+n;
    if((r->has_section_index && r->section_index) || r->offset!=begin ||
        enqueue_code_start_runtime_evidence_ex(&facts,&queue,profile,0,begin,M68K_FACT_CONFIDENCE_REQUIRED,
          M68K_FACT_CODE_START_REASON_POLICY_ENTRY_POINT,code_start_evidence_from_entry_point_provenance_local(r->provenance),
          0,begin,0,0,NULL,0))goto done;
  }
  size_t incoming=0;
  for(size_t n=0;n<io->facts->fact_count;n++) {
    const M68kFact *f=io->facts->facts+n;
    if(f->kind!=M68K_FACT_CODE_START || f->offset!=begin || f->reason!=M68K_FACT_CODE_START_REASON_CONTROL_TARGET || f->source_offset>=begin)continue;
    if(!f->has_runtime_address || f->runtime_address!=runtime.ranges[0].runtime_address+begin)goto done;
    M68kFactsV2TraceState imported;
    trace_state_init_unknown(&imported);
    /* Unlike register values, entry phase is proven by the independent walk
     * from the authenticated runtime-bound source-zero entry. Losing it would
     * silently change the ordinary accepted-state replay/request multiplicity. */
    imported.established_entry_lineage=1;
    if(enqueue_code_start_runtime_evidence_ex(&facts,&queue,profile,0,begin,f->confidence,f->reason,f->code_start_evidence_kind,
        f->source_section_index,f->source_offset,f->has_runtime_address,f->runtime_address,&imported,0))goto done;
    ++incoming;
  }
  if(!incoming)goto done;
  stage="selected transfer/output";
  uint32_t accepted=0;
  if(run_reachable_fixed_point(object,&decode,&facts,policy,&reloc,&queue,&runtime,starts,bytes,&accepted,profile,policy->max_cpu,diagnostics) || accepted!=selected || facts.label_request_count || facts.relative_dispatch_count)goto done;
  profile->queue_iterations=(uint32_t)queue.cursor;
  for(size_t n=0;n<queue.count;n++)if(queue.items[n].offset<begin || queue.items[n].offset>=end)++*outside_queue;
  if(*outside_queue)goto done;
  for(size_t n=0;n<facts.fact_count;n++)if(facts.facts[n].kind!=M68K_FACT_CODE_START && facts.facts[n].kind!=M68K_FACT_CODE_ACCEPTED)goto done;
  if(io->capture(&facts,NULL,0,NULL,0,io->user))goto done;
  if(io->capture_ownership) {
    M68kDefinitionOutputOwnership own={.version=1,.complete=1,.section=0,.start=begin,.end=end,.fact_count=facts.fact_count};
    if(io->capture_ownership(&own,io->user))goto done;
  }
  profile->accepted_instructions=accepted;profile->decoded_candidates=decode.decoded_candidate_count;
  record_control_graph(profile,&graph.work);rc=0;
done:
  if(rc)m68k_diag_addf(diagnostics,M68K_DIAG_SEVERITY_ERROR,M68K_DIAG_CODE_RENDER_FAILED,"selected control refused: %s",stage);
  free(points);free(roots);m68k_control_walk_destroy(&walk);m68k_control_graph_destroy(&graph);
  work_queue_destroy(&queue);m68k_fact_ir_destroy(&runtime_facts);m68k_fact_ir_destroy(&facts);m68k_decode_ir_destroy(&decode);return rc;
}
