/* Accepted source definitions -> existing emitter decisions. This rebuilds
 * only byte-local decode and cheap decorations; no target or analysis owner,
 * inferred lookup, fact solver, source package, listing text, or history. */
#include "m68k_render_ir.h"
#include "m68k_ir_codec.h"
#include "m68k_instruction_spec.h"

#include <string.h>

static void extract_decoration(M68kAcceptedOperandDecoration *out, const M68kOperandIR *operand) {
  memset(out, 0, sizeof(*out));
  out->operand_kind = operand->kind;
  out->manual_representation_style_id = operand->manual_representation_style_id;
  out->symbol_ref = operand->symbol_ref;
}

static int apply_decoration(M68kOperandIR *operand, const M68kAcceptedOperandDecoration *decoration) {
  if (!memchr(decoration->symbol_ref.name, '\0', sizeof(decoration->symbol_ref.name)) ||
      !memchr(decoration->symbol_ref.symbolic_addend_name, '\0', sizeof(decoration->symbol_ref.symbolic_addend_name)) ||
      operand->kind != decoration->operand_kind) return 0;
  operand->manual_representation_style_id = decoration->manual_representation_style_id;
  operand->symbol_ref = decoration->symbol_ref;
  return 1;
}

int m68k_render_instruction_definition_materialize(const M68kDecodeSectionIR *section,
    const M68kAcceptedInstructionDefinition *definition, M68kRenderPlannedInstruction *planned) {
  M68kDiagList diagnostics;
  if (!section || !section->data || !definition || !planned ||
      section->section_index != definition->source_section_index ||
      !definition->source_size || definition->source_offset > section->size ||
      definition->source_size > section->size - definition->source_offset ||
      definition->encoding_operand_count > 4U || definition->display_operand_count > 4U ||
      definition->symbol_access_count > 4U ||
      !memchr(definition->comment, '\0', sizeof(definition->comment))) return 0;
  for (size_t i = 0U; i < definition->symbol_access_count; ++i)
    if (!memchr(definition->symbol_accesses[i].symbol_name, '\0', sizeof(definition->symbol_accesses[i].symbol_name))) return 0;
  M68kRenderPlannedInstruction result;
  memset(&result, 0, sizeof(result));
  m68k_diag_list_reset(&diagnostics);
  result.instruction = m68k_ir_decode_one(section->data + definition->source_offset,
    definition->source_size, definition->target_cpu, m68k_diag_sink(&diagnostics));
  if (m68k_diag_has_errors(&diagnostics) || result.instruction.byte_count != definition->source_size ||
      result.instruction.operand_count != definition->encoding_operand_count) return 0;
  result.has_noncanonical_byte_immediate = (uint8_t)m68k_render_instruction_prepare_source_encoding(
    &result.instruction, section->data + definition->source_offset, definition->source_size);
  for (size_t i = 0U; i < result.instruction.operand_count; ++i)
    if (!apply_decoration(&result.instruction.operands[i], &definition->encoding_operands[i])) return 0;
  result.render_instruction = result.instruction;
  if (m68k_instruction_is_fpu_id_alias_instruction(&result.instruction) &&
      !m68k_instruction_make_fpu_id_render_instruction(&result.instruction, &result.render_instruction)) return 0;
  if (result.render_instruction.operand_count != definition->display_operand_count) return 0;
  for (size_t i = 0U; i < result.render_instruction.operand_count; ++i)
    if (!apply_decoration(&result.render_instruction.operands[i], &definition->display_operands[i])) return 0;
  result.source_section_index = definition->source_section_index;
  result.source_offset = definition->source_offset;
  if (!result.has_noncanonical_byte_immediate) {
    M68kRenderPolicy policy;
    m68k_render_policy_init_default(&policy);
    m68k_diag_list_reset(&diagnostics);
    M68kIrRenderResult rendered = m68k_ir_render_one_at_with_policy(&result.render_instruction,
      definition->source_offset, &policy, m68k_diag_sink(&diagnostics));
    if (m68k_diag_has_errors(&diagnostics) || !rendered.text[0]) return 0;
    result.rendered_operand_symbol_mask = rendered.rendered_operand_symbol_mask;
  }
  result.symbol_access_count = definition->symbol_access_count;
  memcpy(result.symbol_accesses, definition->symbol_accesses, sizeof(result.symbol_accesses));
  memcpy(result.comment, definition->comment, sizeof(result.comment));
  *planned = result;
  return 1;
}

/* Compare explicit form identity and the same existing codec's source
 * representation. Padding bytes/native struct images are never identities.
 * This check is an admission operation, not an ordinary reopen/export phase. */
static int same_instruction_representation(const M68kInstructionIR *left,
    const M68kInstructionIR *right, uint32_t offset, int raw_encoding) {
  if (left->asm_form_index != right->asm_form_index || left->canonical_form_id != right->canonical_form_id ||
      left->mnemonic_id != right->mnemonic_id || left->target_cpu != right->target_cpu ||
      left->has_coprocessor_id != right->has_coprocessor_id || left->coprocessor_id != right->coprocessor_id ||
      left->size_suffix != right->size_suffix || left->operand_count != right->operand_count ||
      left->byte_count != right->byte_count) return 0;
  M68kDiagList left_diagnostics, right_diagnostics;
  if (!raw_encoding) {
    M68kRenderPolicy policy;
    m68k_render_policy_init_default(&policy);
    m68k_diag_list_reset(&left_diagnostics); m68k_diag_list_reset(&right_diagnostics);
    M68kIrRenderResult a = m68k_ir_render_one_at_with_policy(left, offset, &policy, m68k_diag_sink(&left_diagnostics));
    M68kIrRenderResult b = m68k_ir_render_one_at_with_policy(right, offset, &policy, m68k_diag_sink(&right_diagnostics));
    if (m68k_diag_has_errors(&left_diagnostics) || m68k_diag_has_errors(&right_diagnostics) ||
        !a.text[0] || strcmp(a.text, b.text) || a.rendered_operand_symbol_mask != b.rendered_operand_symbol_mask) return 0;
  }
  uint8_t left_bytes[32], right_bytes[32];
  m68k_diag_list_reset(&left_diagnostics); m68k_diag_list_reset(&right_diagnostics);
  M68kIrEncodeResult encoded_left = m68k_ir_encode_one(left, left_bytes, sizeof(left_bytes), m68k_diag_sink(&left_diagnostics));
  M68kIrEncodeResult encoded_right = m68k_ir_encode_one(right, right_bytes, sizeof(right_bytes), m68k_diag_sink(&right_diagnostics));
  return !m68k_diag_has_errors(&left_diagnostics) && !m68k_diag_has_errors(&right_diagnostics) &&
    encoded_left.byte_count == encoded_right.byte_count && encoded_left.byte_count == left->byte_count &&
    encoded_left.byte_count <= sizeof(left_bytes) && !memcmp(left_bytes, right_bytes, encoded_left.byte_count);
}

int m68k_render_instruction_definition_extract(const M68kDecodeSectionIR *section,
    const M68kRenderPlannedInstruction *planned, M68kAcceptedInstructionDefinition *definition) {
  if (!section || !planned || !definition ||
      planned->instruction.operand_count > 4U || planned->render_instruction.operand_count > 4U ||
      planned->symbol_access_count > 4U || planned->has_bootstrap_variant ||
      planned->address_frame_active || planned->address_frame_region_index_plus_one ||
      planned->instruction.byte_count > UINT32_MAX) return 0;
  M68kAcceptedInstructionDefinition result;
  memset(&result, 0, sizeof(result));
  result.source_section_index = planned->source_section_index;
  result.source_offset = planned->source_offset;
  result.source_size = (uint32_t)planned->instruction.byte_count;
  result.target_cpu = planned->instruction.target_cpu;
  result.encoding_operand_count = (uint8_t)planned->instruction.operand_count;
  result.display_operand_count = (uint8_t)planned->render_instruction.operand_count;
  result.symbol_access_count = planned->symbol_access_count;
  memcpy(result.symbol_accesses, planned->symbol_accesses, sizeof(result.symbol_accesses));
  memcpy(result.comment, planned->comment, sizeof(result.comment));
  for (size_t i = 0U; i < result.encoding_operand_count; ++i)
    extract_decoration(&result.encoding_operands[i], &planned->instruction.operands[i]);
  for (size_t i = 0U; i < result.display_operand_count; ++i)
    extract_decoration(&result.display_operands[i], &planned->render_instruction.operands[i]);
  M68kRenderPlannedInstruction restored;
  if (!m68k_render_instruction_definition_materialize(section, &result, &restored) ||
      planned->has_noncanonical_byte_immediate != restored.has_noncanonical_byte_immediate ||
      planned->rendered_operand_symbol_mask != restored.rendered_operand_symbol_mask ||
      !same_instruction_representation(&planned->instruction, &restored.instruction, planned->source_offset, restored.has_noncanonical_byte_immediate) ||
      !same_instruction_representation(&planned->render_instruction, &restored.render_instruction, planned->source_offset, restored.has_noncanonical_byte_immediate)) return 0;
  *definition = result;
  return 1;
}

#include "json_builder.h"

/* Sparse named records are a schema, never memcpy/native arena images.
 * Original numeric payloads remain source references; type constants, bounds,
 * source coordinates and accepted symbol expressions are semantic fields. */
static int number(JsonBuilder *json, const char *name, uint64_t value) {
  return !value ? 0 : json_builder_appendf(json, ",\"%s\":%llu", name, (unsigned long long)value);
}
static int signed_number(JsonBuilder *json, const char *name, int64_t value) {
  return !value ? 0 : json_builder_appendf(json, ",\"%s\":%lld", name, (long long)value);
}
static int text_field(JsonBuilder *json, const char *name, const char *value, size_t length) {
  if (!length) return 0;
  return json_builder_appendf(json, ",\"%s\":", name) || json_builder_append_json_string_len(json, value, length);
}
#define DEF_U(object, field) do {if (number(json, #field, (object)->field)) return -1;} while (0)
#define DEF_S(object, field) do {if (signed_number(json, #field, (object)->field)) return -1;} while (0)
#define DEF_TEXT(object, field) do {if (text_field(json, #field, (object)->field, strlen((object)->field))) return -1;} while (0)

static int symbol_json(JsonBuilder *json, const M68kSymbolRefIR *symbol) {
  if (json_builder_append(json, "{\"kind\":") || json_builder_appendf(json, "%u", symbol->kind)) return -1;
  DEF_U(symbol, has_name); DEF_U(symbol, name_is_generated); DEF_U(symbol, has_symbolic_addend);
  DEF_U(symbol, name_provenance); DEF_U(symbol, symbolic_addend_provenance);
  DEF_U(symbol, render_pc_relative_displacement_expr); DEF_U(symbol, force_word_displacement);
  DEF_U(symbol, pc_relative_displacement_base_offset); DEF_U(symbol, has_symbol);
  DEF_U(symbol, has_section); DEF_U(symbol, has_section_offset);
  if (symbol->has_symbol) DEF_U(symbol, symbol_index);
  if (symbol->has_section) DEF_U(symbol, section_index);
  if (symbol->has_section_offset) DEF_U(symbol, section_offset);
  if (symbol->has_name || symbol->has_symbol || symbol->has_section || symbol->has_section_offset ||
      symbol->has_symbolic_addend) DEF_S(symbol, addend);
  if (symbol->has_name) DEF_TEXT(symbol, name);
  if (symbol->has_symbolic_addend) {DEF_S(symbol, symbolic_addend_value); DEF_TEXT(symbol, symbolic_addend_name);}
  return json_builder_append(json, "}");
}

static int decorations_json(JsonBuilder *json, const M68kAcceptedOperandDecoration *operands, size_t count) {
  if (json_builder_append(json, "[")) return -1;
  for (size_t i = 0U; i < count; ++i) {
    const M68kAcceptedOperandDecoration *operand = &operands[i];
    if ((i && json_builder_append(json, ",")) || json_builder_appendf(json,
        "{\"operand_kind\":%u", operand->operand_kind)) return -1;
    DEF_U(operand, manual_representation_style_id);
    if (json_builder_append(json, ",\"symbol_ref\":") || symbol_json(json, &operand->symbol_ref) ||
        json_builder_append(json, "}")) return -1;
  }
  return json_builder_append(json, "]");
}

static int instruction_definition_json(JsonBuilder *json, const M68kAcceptedInstructionDefinition *definition) {
  if (json_builder_appendf(json, "{\"source_section_index\":%u,\"source_offset\":%u,\"source_size\":%u,"
      "\"target_cpu\":%u,\"encoding_operands\":", definition->source_section_index, definition->source_offset,
      definition->source_size, definition->target_cpu) ||
      decorations_json(json, definition->encoding_operands, definition->encoding_operand_count) ||
      json_builder_append(json, ",\"display_operands\":") ||
      decorations_json(json, definition->display_operands, definition->display_operand_count)) return -1;
  DEF_TEXT(definition, comment);
  if (json_builder_append(json, ",\"symbol_accesses\":[")) return -1;
  for (size_t i = 0U; i < definition->symbol_access_count; ++i) {
    const M68kRenderPlannedSymbolAccess *access = &definition->symbol_accesses[i];
    if ((i && json_builder_append(json, ",")) || json_builder_appendf(json, "{\"access_kind\":%u", access->access_kind)) return -1;
    DEF_U(access, target_section_index); DEF_U(access, target_offset); DEF_U(access, operand_index);
    DEF_U(access, has_target); DEF_U(access, comment_only); DEF_TEXT(access, symbol_name);
    if (json_builder_append(json, "}")) return -1;
  }
  return json_builder_append(json, "]}");
}

static const char *data_kind(uint8_t kind) {
  switch (kind) {
    case M68K_ANALYSIS_STRUCTURED_DATA_BYTES: return "bytes";
    case M68K_ANALYSIS_STRUCTURED_DATA_WORDS: return "words";
    case M68K_ANALYSIS_STRUCTURED_DATA_LONGS: return "longs";
    case M68K_ANALYSIS_STRUCTURED_DATA_STRING: return "string";
    default: return NULL;
  }
}

static int owner_json(JsonBuilder *json, const M68kAnalysisStructuredDataItem *owner) {
  const char *kind = data_kind(owner->kind);
  if (!kind || json_builder_append(json, "{\"kind\":") || json_builder_append_json_string(json, kind)) return -1;
  DEF_U(owner, has_section_index); DEF_U(owner, section_index); DEF_U(owner, offset); DEF_U(owner, size);
  DEF_U(owner, is_pointer); DEF_U(owner, has_target);
  if (owner->has_target) {DEF_U(owner, target_section); DEF_U(owner, target_offset);}
  DEF_U(owner, has_constant_value);
  if (owner->has_constant_value) DEF_S(owner, constant_value);
  DEF_U(owner, metadata_precedence); DEF_U(owner, has_consumer);
  if (owner->has_consumer) {DEF_U(owner, consumer_section); DEF_U(owner, consumer_offset);}
  DEF_U(owner, has_index_register);
  if (owner->has_index_register) {DEF_U(owner, index_register_kind); DEF_U(owner, index_register);}
  DEF_U(owner, has_target_register);
  if (owner->has_target_register) {DEF_U(owner, target_register_kind); DEF_U(owner, target_register);}
  DEF_U(owner, platform_kind_id); DEF_U(owner, platform_field_id);
  DEF_U(owner, table_conflicted); DEF_U(owner, table_conflict_state);
  DEF_U(owner, entry_count_proof_id); DEF_U(owner, table_stop_reason_id);
  DEF_U(owner, has_index_mask_domain);
  if (owner->has_index_mask_domain) {DEF_U(owner, index_mask_min); DEF_U(owner, index_mask_max);}
  DEF_U(owner, has_index_compare_domain);
  if (owner->has_index_compare_domain) {
    DEF_U(owner, index_compare_min); DEF_U(owner, index_compare_max); DEF_U(owner, index_domain_branch_mnemonic_id);
  }
  DEF_U(owner, has_index_loop_domain);
  if (owner->has_index_loop_domain) {DEF_U(owner, index_loop_mnemonic_id); DEF_U(owner, index_loop_min); DEF_U(owner, index_loop_max);}
  DEF_U(owner, semantic_role_flags); DEF_U(owner, pointer_address_domain); DEF_TEXT(owner, pointer_symbol_group);
  DEF_U(owner, has_source_owner_span);
  if (owner->has_source_owner_span) {DEF_U(owner, source_owner_start); DEF_U(owner, source_owner_size);}
  /* Custom type/field IDs and text lengths are disposable interning/index
   * products. Stable names and source coordinates below carry their meaning. */
  const char *names[] = {"label", "struct_name", "field_name", "field_type", "c_type", "pointer_struct",
    "value_domain", "constant_name", "semantic_role", "source_pattern", "comment"};
  for (uint8_t i = 0U; i < sizeof(names) / sizeof(names[0]); ++i) {
    size_t length = 0U;
    const char *value = m68k_analysis_structured_data_item_text(owner, i, &length);
    if (value && text_field(json, names[i], value, length)) return -1;
  }
  const char *table_kind = m68k_analysis_table_kind_name(owner->table_kind_id);
  const char *base_expression = m68k_analysis_table_base_expression_name(owner->table_base_expression_id);
  const char *pattern = m68k_analysis_structured_data_source_pattern_name(owner->source_pattern_id);
  if ((table_kind && text_field(json, "table_kind", table_kind, strlen(table_kind))) ||
      (base_expression && text_field(json, "table_base_expression", base_expression, strlen(base_expression))) ||
      (pattern && text_field(json, "source_pattern_kind", pattern, strlen(pattern)))) return -1;
  return json_builder_append(json, "}");
}

static int relocation_json(JsonBuilder *json, const M68kFact *fact) {
  if (json_builder_appendf(json, "{\"kind\":%u", fact->kind)) return -1;
  DEF_U(fact, confidence); DEF_U(fact, section_index); DEF_U(fact, offset); DEF_U(fact, reason);
  DEF_U(fact, code_start_evidence_kind); DEF_U(fact, has_runtime_address); DEF_U(fact, has_sink_address);
  DEF_U(fact, runtime_kind); DEF_U(fact, runtime_address); DEF_U(fact, sink_address);
  DEF_U(fact, source_section_index); DEF_U(fact, source_offset); DEF_U(fact, target_section_index);
  DEF_U(fact, target_offset); DEF_S(fact, target_addend); DEF_U(fact, size);
  DEF_U(fact, platform_record_kind); DEF_U(fact, anchor_kind);
  return json_builder_append(json, "}");
}
#undef DEF_U
#undef DEF_S
#undef DEF_TEXT

int m68k_render_source_selection_json_alloc(const M68kRenderSourceSelection *selection, char **out_json) {
  if (!out_json) return -1;
  *out_json = NULL;
  if (!selection || !selection->source_size || selection->kind < M68K_SOURCE_SELECTION_INSTRUCTION ||
      selection->kind > M68K_SOURCE_SELECTION_RESERVE ||
      (selection->kind == M68K_SOURCE_SELECTION_STRUCTURED_DATA && (!selection->structured_owner ||
       selection->structured_owner->offset != selection->source_offset ||
       selection->structured_owner->size != selection->source_size ||
       (selection->structured_owner->has_section_index &&
        selection->structured_owner->section_index != selection->section_index))) ||
      ((selection->kind == M68K_SOURCE_SELECTION_RELOCATION_ANCHOR ||
        selection->kind == M68K_SOURCE_SELECTION_RELOCATION) && (!selection->relocation ||
       selection->relocation->section_index != selection->section_index ||
       selection->relocation->offset != selection->source_offset ||
       selection->relocation->size != selection->source_size))) return -1;
  const char *kinds[] = {"", "instruction", "platform_opcode", "relocation_anchor", "relocation",
    "structured_data", "string", "bytes", "reserve"};
  JsonBuilder builder = {0};
  JsonBuilder *json = &builder;
  if (json_builder_create(json) || json_builder_appendf(json,
      "{\"schema\":\"restore-source-selection-review-v1\",\"complete_source_definition\":false,"
      "\"kind\":\"%s\",\"section_index\":%u,\"source_offset\":%u,\"source_size\":%u",
      kinds[selection->kind], selection->section_index, selection->source_offset, selection->source_size)) goto failed;
  if (selection->structured_owner && (json_builder_append(json,
      selection->kind == M68K_SOURCE_SELECTION_STRUCTURED_DATA ? ",\"selected_owner\":" : ",\"fragment_context_owner\":") ||
      owner_json(json, selection->structured_owner))) goto failed;
  if (selection->relocation && (json_builder_append(json, ",\"relocation\":") || relocation_json(json, selection->relocation))) goto failed;
  if (selection->kind == M68K_SOURCE_SELECTION_INSTRUCTION) {
    M68kAcceptedInstructionDefinition definition;
    if (selection->instruction && selection->source_section &&
        m68k_render_instruction_definition_extract(selection->source_section, selection->instruction, &definition)) {
      if (json_builder_append(json, ",\"instruction_definition\":") || instruction_definition_json(json, &definition)) goto failed;
    } else if (json_builder_append(json, ",\"instruction_definition\":null,\"unsupported\":\"instruction_definition_not_lossless\"")) goto failed;
  }
  if (json_builder_append(json, "}")) goto failed;
  *out_json = json_builder_build(json);
  json_builder_destroy(json);
  return *out_json ? 0 : -1;
failed:
  json_builder_destroy(json);
  return -1;
}
