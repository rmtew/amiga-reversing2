/* Accepted source definitions -> existing emitter decisions. This rebuilds
 * only byte-local decode and cheap decorations; no target or analysis owner,
 * inferred lookup, fact solver, source package, listing text, or history. */
#include "m68k_render_ir.h"
#include "m68k_ir_codec.h"
#include "m68k_instruction_spec.h"

#include <string.h>
#include <stdlib.h>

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

int m68k_render_source_owner_definitions_equal(const M68kAnalysisStructuredDataItem *left,
    const M68kAnalysisStructuredDataItem *right) {
  if (!left || !right) return 0;
  JsonBuilder a = {0}, b = {0};
  int same = 0;
  if (!json_builder_create(&a) && !json_builder_create(&b) &&
      !owner_json(&a, left) && !owner_json(&b, right)) {
    char *x = json_builder_build(&a), *y = json_builder_build(&b);
    same = x && y && !strcmp(x, y);
    free(x); free(y);
  }
  json_builder_destroy(&a); json_builder_destroy(&b);
  return same;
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

/* Identifier contributions for a deliberately small source-record domain.
 * These inspect the accepted render IR, never tokenise generated text or
 * rediscover control flow. Unknown is not a complete empty contribution. */
static int simple_source_name(const char *s) {
  if (!s || !((*s>='A'&&*s<='Z')||(*s>='a'&&*s<='z')||*s=='_')) return 0;
  for (++s;*s;++s) if (!((*s>='A'&&*s<='Z')||(*s>='a'&&*s<='z')||(*s>='0'&&*s<='9')||*s=='_')) return 0;
  return 1;
}
static int identifier_instruction_json(JsonBuilder *json, const M68kRenderPlannedInstruction *p) {
  int complete=p && !p->has_noncanonical_byte_immediate;
  if (p) for (size_t i=0;i<p->render_instruction.operand_count;++i) {
    const M68kOperandIR *o=&p->render_instruction.operands[i];
    const M68kSymbolRefIR *s=&o->symbol_ref;
    if (o->manual_representation_style_id || s->has_symbolic_addend || s->symbolic_addend_name[0]) complete=0;
    if (s->has_name && (!(p->rendered_operand_symbol_mask&(1U<<i)) || !s->has_section ||
        !s->has_section_offset || s->section_index!=p->source_section_index || s->name_provenance ||
        !simple_source_name(s->name))) complete=0;
    if (!s->has_name && (p->rendered_operand_symbol_mask&(1U<<i))) complete=0;
  }
  if (json_builder_appendf(json,"{\"schema\":\"native-source-identifiers-v1\",\"state\":\"%s\",\"uses\":[",complete?"complete":"unknown")) return -1;
  size_t count=0;
  if (complete) for (size_t i=0;i<p->render_instruction.operand_count;++i) {
    const M68kSymbolRefIR *s=&p->render_instruction.operands[i].symbol_ref;
    if (!s->has_name) continue;
    if ((count++ && json_builder_append(json,",")) || json_builder_appendf(json,
        "{\"owner\":\"self\",\"namespace\":\"source-global\",\"operand_index\":%u,\"symbol_id\":[\"source-label\",%u,%u],\"spelling\":",
        (unsigned)i,(unsigned)s->section_index,s->section_offset) || json_builder_append_json_string(json,s->name) || json_builder_append(json,"}")) return -1;
  }
  return json_builder_append(json,complete?"]}":"],\"reason\":\"unqualified-source-record\"}");
}
static int identifier_label_json(JsonBuilder *json, const M68kRenderPlannedLabel *l) {
  int complete=l && !l->has_storage_label && simple_source_name(l->name);
  if (json_builder_appendf(json,"{\"schema\":\"native-source-identifiers-v1\",\"state\":\"%s\",\"owner\":\"self\",\"namespace\":",complete?"complete":"unknown")) return -1;
  if (complete) {
    if (json_builder_appendf(json,"\"source-global\",\"symbol_id\":[\"source-label\",%u,%u]",l->source_section_index,l->source_offset)) return -1;
  } else if (json_builder_append(json,"null,\"symbol_id\":null")) return -1;
  if (json_builder_append(json,",\"spelling\":") || json_builder_append_json_string(json,l->name)) return -1;
  return json_builder_append(json,complete?"}":",\"reason\":\"unqualified-label-domain\"}");
}

int m68k_render_source_instruction_identifiers_json_alloc(const uint8_t *source, uint32_t size,
    const M68kAcceptedInstructionDefinition *d, char **out, size_t *profile) {
  if (!source || !d || !out) return -1;
  *out=NULL;
  M68kDecodeSectionIR section={0};section.section_index=d->source_section_index;section.data=source;section.size=size;
  M68kRenderPlannedInstruction p;
  if (!m68k_render_instruction_definition_materialize(&section,d,&p)) return -1;
  JsonBuilder b={0};int status=-1;
  if (!json_builder_create(&b) && !identifier_instruction_json(&b,&p)) {
    if (profile) {profile[0]=arena_owned_requested_bytes(b.arena);profile[1]=b.size+1U;profile[2]=sizeof(p);profile[3]=p.render_instruction.operand_count;profile[4]=arena_stats(b.arena).current_block_count;}
    *out=json_builder_build(&b);status=*out?0:-1;
  }
  json_builder_destroy(&b);return status;
}
int m68k_render_source_label_identifier_json_alloc(const M68kRenderPlannedLabel *l, char **out) {
  if (!l || !out) return -1;
  *out=NULL;
  if (!memchr(l->name,'\0',sizeof(l->name)) || !memchr(l->storage_name,'\0',sizeof(l->storage_name))) return -1;
  JsonBuilder b={0};int status=-1;
  if (!json_builder_create(&b) && !identifier_label_json(&b,l)) {*out=json_builder_build(&b);status=*out?0:-1;}
  json_builder_destroy(&b);return status;
}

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
  int identifier_supported=0;
  if (selection->kind == M68K_SOURCE_SELECTION_INSTRUCTION) {
    M68kAcceptedInstructionDefinition definition;
    if (selection->instruction && selection->source_section &&
        m68k_render_instruction_definition_extract(selection->source_section, selection->instruction, &definition)) {
      identifier_supported=1;
      if (json_builder_append(json, ",\"instruction_definition\":") || instruction_definition_json(json, &definition)) goto failed;
    } else if (json_builder_append(json, ",\"instruction_definition\":null,\"unsupported\":\"instruction_definition_not_lossless\"")) goto failed;
  }
  if (json_builder_append(json, ",\"identifier_contribution\":") ||
      identifier_instruction_json(json, identifier_supported?selection->instruction:NULL)) goto failed;
  if (json_builder_append(json, "}")) goto failed;
  *out_json = json_builder_build(json);
  json_builder_destroy(json);
  return *out_json ? 0 : -1;
failed:
  json_builder_destroy(json);
  return -1;
}

/* Current, source-visible global decisions. Solver graph IDs deliberately do
 * not cross this boundary: physical source/target coordinates and expression
 * domains do. Rows and decoded numeric payloads are not definitions. */
int m68k_render_global_definitions_json_alloc(const M68kRenderPlan *plan, char **out_json) {
  if (!out_json) return -1;
  *out_json = NULL;
  if (!plan) return -1;
  JsonBuilder builder = {0};
  JsonBuilder *json = &builder;
  if (json_builder_create(json) || json_builder_append(json,
      "{\"schema\":\"accepted-source-globals-v1\",\"expressions\":[")) goto failed;
  for (size_t i = 0; i < plan->expression_count; ++i) {
    const M68kRenderPlannedExpression *e = &plan->expressions[i];
    if ((i && json_builder_append(json, ",")) || json_builder_appendf(json,
        "{\"kind\":%u", e->kind)) goto failed;
    if (number(json, "source_section_index", e->source_section_index) ||
        number(json, "source_offset", e->source_offset) ||
        number(json, "operand_index", e->operand_index) ||
        number(json, "outcome", e->outcome) ||
        number(json, "has_target", e->has_target) ||
        number(json, "has_base_target", e->has_base_target) ||
        number(json, "has_base_addend", e->has_base_addend) ||
        number(json, "requires_declaration", e->requires_declaration) ||
        number(json, "has_relative_key", e->has_relative_key) ||
        number(json, "pointer_address_domain", e->pointer_address_domain) ||
        number(json, "pointer_width", e->pointer_width) ||
        number(json, "pointer_value_part", e->pointer_value_part) ||
        number(json, "logical_address", e->logical_address) ||
        signed_number(json, "addend", e->addend) ||
        text_field(json, "expression", e->expression, strlen(e->expression)) ||
        text_field(json, "reason", e->reason, strlen(e->reason)) ||
        /* A nominal EQU access has no source target. Its symbol is still
         * required by the accepted emitter and reference consumer. */
        text_field(json, "target_symbol", e->target_symbol, strlen(e->target_symbol)) ||
        text_field(json, "base_symbol", e->base_symbol, strlen(e->base_symbol))) goto failed;
    if (e->has_target && (number(json, "target_section_index", e->target_section_index) ||
        number(json, "target_offset", e->target_offset))) goto failed;
    if (e->has_base_target && (number(json, "base_section_index", e->base_section_index) ||
        number(json, "base_offset", e->base_offset))) goto failed;
    if (json_builder_append(json, "}")) goto failed;
  }
  if (json_builder_append(json, "],\"declarations\":[")) goto failed;
  for (size_t i = 0; i < plan->declaration_count; ++i) {
    const M68kRenderPlannedDeclaration *d = &plan->declarations[i];
    if ((i && json_builder_append(json, ",")) || json_builder_appendf(json,
        "{\"kind\":%u", d->kind)) goto failed;
    if (number(json, "section_index", d->section_index) || number(json, "offset", d->offset) ||
        number(json, "logical_address", d->logical_address) ||
        number(json, "runtime_address", d->runtime_address) ||
        number(json, "has_source_target", d->has_source_target) ||
        number(json, "has_runtime_target", d->has_runtime_target) ||
        number(json, "emits_header_text", d->emits_header_text) ||
        number(json, "layout_region_index_plus_one", d->layout_region_index_plus_one) ||
        text_field(json, "name", d->name, strlen(d->name)) ||
        text_field(json, "expression", d->expression, strlen(d->expression)) ||
        json_builder_append(json, "}")) goto failed;
  }
  if (json_builder_append(json, "],\"labels\":[")) goto failed;
  for (size_t i = 0; i < plan->label_count; ++i) {
    const M68kRenderPlannedLabel *l = &plan->labels[i];
    if ((i && json_builder_append(json, ",")) || json_builder_append(json, "{")) goto failed;
    /* The leading field is explicit even when section zero. */
    if (json_builder_appendf(json, "\"source_section_index\":%u", l->source_section_index) ||
        number(json, "source_offset", l->source_offset) ||
        number(json, "runtime_address", l->runtime_address) ||
        number(json, "has_runtime_address", l->has_runtime_address) ||
        number(json, "has_storage_label", l->has_storage_label) ||
        number(json, "name_is_generated", l->name_is_generated) ||
        text_field(json, "name", l->name, strlen(l->name)) ||
        text_field(json, "storage_name", l->storage_name, strlen(l->storage_name)) ||
        json_builder_append(json, ",\"identifier_definition\":") || identifier_label_json(json,l) ||
        json_builder_append(json, "}")) goto failed;
  }
  if (json_builder_append(json, "],\"runtime_aliases\":[")) goto failed;
  for (size_t i = 0; i < plan->runtime_alias_count; ++i) {
    const M68kRenderPlannedRuntimeAlias *a = &plan->runtime_aliases[i];
    if ((i && json_builder_append(json, ",")) || json_builder_appendf(json,
        "{\"source_section_index\":%u", a->source_section_index) ||
        number(json, "source_offset", a->source_offset) ||
        number(json, "runtime_address", a->runtime_address) ||
        text_field(json, "name", a->name, strlen(a->name)) || json_builder_append(json, "}")) goto failed;
  }
  if (json_builder_append(json, "],\"identifier_contract\":{\"schema\":\"native-source-identifiers-v1\",\"coverage\":\"partial\",\"scope\":\"base-source-records\",\"unqualified\":[\"expressions\",\"declarations\",\"runtime_aliases\",\"packaging\"]}}")) goto failed;
  *out_json = json_builder_build(json);
  json_builder_destroy(json);
  return *out_json ? 0 : -1;
failed:
  json_builder_destroy(json);
  return -1;
}

static int source_position_valid(const uint32_t *extents, size_t count, uint32_t section, uint32_t offset) {
  return extents && section < count && offset <= extents[section];
}
static int definition_name_valid(const char *value, size_t capacity) {
  return memchr(value, 0, capacity) != NULL;
}
int m68k_render_global_definitions_import(const M68kAcceptedSourceGlobals *d,
    const uint32_t *extents, size_t section_count, M68kRenderPlan *out) {
  if (!d || !out || out->row_count || out->expression_count || out->declaration_count ||
      out->instruction_count || out->label_count || out->runtime_alias_count || out->finalized ||
      (d->expression_count && !d->expressions) || (d->declaration_count && !d->declarations) ||
      (d->label_count && !d->labels) || (d->runtime_alias_count && !d->runtime_aliases)) return -1;
  M68kRenderPlan plan;
  m68k_render_plan_init(&plan);
  for (size_t i = 0; i < d->expression_count; ++i) {
    const M68kRenderPlannedExpression *e = d->expressions + i;
    if (!source_position_valid(extents, section_count, e->source_section_index, e->source_offset) ||
        e->kind < M68K_RENDER_PLANNED_EXPRESSION_INSTRUCTION_OPERAND ||
        e->kind > M68K_RENDER_PLANNED_EXPRESSION_EQUATE ||
        e->outcome < M68K_RENDER_PLANNED_EXPRESSION_SYMBOLIC ||
        e->outcome > M68K_RENDER_PLANNED_EXPRESSION_INVALID ||
        e->has_address_value || e->has_address_expression || e->address_value_id ||
        e->address_expression_id || e->address_value_section_index || e->address_expression_section_index ||
        !definition_name_valid(e->expression, sizeof(e->expression)) ||
        !definition_name_valid(e->target_symbol, sizeof(e->target_symbol)) ||
        !definition_name_valid(e->base_symbol, sizeof(e->base_symbol)) ||
        !definition_name_valid(e->reason, sizeof(e->reason)) ||
        (e->has_target && !source_position_valid(extents, section_count, e->target_section_index, e->target_offset)) ||
        (e->has_base_target && !source_position_valid(extents, section_count, e->base_section_index, e->base_offset)) ||
        m68k_render_plan_append_expression(&plan, e)) goto failed;
  }
  for (size_t i = 0; i < d->declaration_count; ++i) {
    const M68kRenderPlannedDeclaration *v = d->declarations + i;
    if (v->kind < M68K_RENDER_PLANNED_DECLARATION_LABEL || v->kind > M68K_RENDER_PLANNED_DECLARATION_INCLUDE ||
        !definition_name_valid(v->name, sizeof(v->name)) || !definition_name_valid(v->expression, sizeof(v->expression)) ||
        (v->has_source_target && !source_position_valid(extents, section_count, v->section_index, v->offset)) ||
        m68k_render_plan_append_declaration(&plan, v)) goto failed;
  }
  for (size_t i = 0; i < d->label_count; ++i) {
    const M68kRenderPlannedLabel *v = d->labels + i;
    if (!source_position_valid(extents, section_count, v->source_section_index, v->source_offset) ||
        !definition_name_valid(v->name, sizeof(v->name)) || !definition_name_valid(v->storage_name, sizeof(v->storage_name)) ||
        !v->name[0] || m68k_render_plan_append_label(&plan, v)) goto failed;
  }
  for (size_t i = 0; i < d->runtime_alias_count; ++i) {
    const M68kRenderPlannedRuntimeAlias *v = d->runtime_aliases + i;
    if (!source_position_valid(extents, section_count, v->source_section_index, v->source_offset) ||
        !definition_name_valid(v->name, sizeof(v->name)) || !v->name[0] ||
        m68k_render_plan_append_runtime_alias(&plan, v)) goto failed;
  }
  m68k_render_plan_move(out, &plan);
  return 0;
failed:
  m68k_render_plan_destroy(&plan);
  return -1;
}

/* A row query is a consumer, not an analysis-artifact open. Only the requested
 * instruction is decoded and checked against its accepted width/bindings. */
int m68k_render_instruction_definition_text_alloc(const uint8_t *source, uint32_t source_size,
    const M68kAcceptedInstructionDefinition *definition, const char *lexical_scope, char **out_text) {
  if (!out_text) return -1;
  *out_text = NULL;
  if (!source || !definition || !lexical_scope || strlen(lexical_scope) >= 64) return -1;
  M68kDecodeSectionIR section = {0};
  section.section_index = definition->source_section_index;
  section.data = source; section.size = source_size;
  M68kRenderPlannedInstruction instruction;
  if (!m68k_render_instruction_definition_materialize(&section, definition, &instruction)) return -1;
  M68kRenderIRPreview preview;
  m68k_render_ir_preview_init(&preview);
  preview.collect_asm_source_text = 1;
  strcpy(preview.asm_lexical_scope, lexical_scope);
  M68kAcceptedInstructionEmission decision = {&instruction, 0, NULL};
  M68kRenderPlanRow *row = NULL;
  int status = -1;
  if (!m68k_render_plan_row_builder_begin(&preview.asm_source_row_builder, &preview.asm_source_rows,
      M68K_RENDER_PLAN_ROW_INSTRUCTION, definition->source_section_index) &&
      m68k_render_ir_emit_accepted_instruction(&preview, &section, &decision, NULL) &&
      !m68k_render_plan_row_builder_commit(&preview.asm_source_row_builder, &row) && row && row->text) {
    size_t length = strlen(row->text);
    *out_text = malloc(length + 1);
    if (*out_text) {memcpy(*out_text, row->text, length + 1); status = 0;}
  }
  m68k_render_ir_preview_destroy(&preview);
  return status;
}

int m68k_render_base_layout_definition_json_alloc(const M68kAcceptedBaseLayoutEmission *d, char **out_json) {
  if (!out_json) return -1;
  *out_json = NULL;
  if (!d || (d->slot_count && !d->slots) || (d->group_count && !d->groups)) return -1;
  JsonBuilder b = {0};
  if (json_builder_create(&b) || json_builder_appendf(&b,
      "{\"base_offset\":%d,\"app_sizeof_value\":%d,\"has_resident_context\":%u,\"has_app_sizeof_value\":%u,\"slots\":[",
      d->base_offset, d->app_sizeof_value, d->has_resident_context, d->has_app_sizeof_value)) goto failed;
  for (size_t i = 0; i < d->slot_count; ++i) {
    const M68kBaseLayoutSlot *s = d->slots + i;
    if ((i && json_builder_append(&b, ",")) || json_builder_appendf(&b,
        "{\"displacement\":%d,\"size\":%d,\"alias_of_displacement\":%d,\"alias\":%u,\"has_alias_of\":%u,"
        "\"has_source\":%u,\"value_kind\":%u,\"source_kind\":%u,\"layout_kind\":%u,\"base_kind\":%u,\"storage_kind\":%u,"
        "\"source_section_index\":%llu,\"source_offset\":%u",
        s->displacement, s->size, s->alias_of_displacement, s->alias, s->has_alias_of, s->has_source,
        s->value_kind, s->source_kind, s->layout_kind, s->base_kind, s->storage_kind,
        (unsigned long long)s->source_section_index, s->source_offset)) goto failed;
    const char *names[] = {"layout_name", "base_symbol", "sizeof_symbol", "name", "owner_struct_name", "alias_of_name"};
    const char *values[] = {s->layout_name,s->base_symbol,s->sizeof_symbol,s->name,s->owner_struct_name,s->alias_of_name};
    for (size_t j = 0; j < 6; ++j) if (text_field(&b, names[j], values[j], strlen(values[j]))) goto failed;
    if (json_builder_append(&b, "}")) goto failed;
  }
  if (json_builder_append(&b, "],\"groups\":[")) goto failed;
  for (size_t i = 0; i < d->group_count; ++i) {
    const M68kBaseLayoutGroup *g = d->groups + i;
    if ((i && json_builder_append(&b, ",")) || json_builder_appendf(&b,
        "{\"start_index\":%llu,\"end_index\":%llu,\"base_offset\":%d,\"sizeof_value\":%d,\"layout_kind\":%u,\"uses_lib_size\":%u",
        (unsigned long long)g->start_index, (unsigned long long)g->end_index, g->base_offset, g->sizeof_value, g->layout_kind, g->uses_lib_size) ||
        text_field(&b,"sizeof_symbol",g->sizeof_symbol,strlen(g->sizeof_symbol)) || json_builder_append(&b,"}")) goto failed;
  }
  if (json_builder_append(&b,"]}")) goto failed;
  *out_json=json_builder_build(&b);json_builder_destroy(&b);return *out_json ? 0 : -1;
failed:json_builder_destroy(&b);return -1;
}

int m68k_render_source_presentation_json_alloc(const M68kRenderPlan *plan,
    const M68kSourceAnalysisIR *analysis, uint8_t backend, char **out_json) {
  if (!out_json) return -1;
  *out_json = NULL;
  if (!plan || !plan->accepted_base_layout_json || !analysis || analysis->section_count != 1) return -1;
  M68kTargetPlatformSummary summary;
  if (m68k_target_platform_summary_build(analysis, backend, &summary) ||
      summary.os_compatibility.status != M68K_TARGET_OS_COMPATIBILITY_NO_OS_CALLS ||
      summary.os_compatibility.call_count) return -1;
  JsonBuilder b = {0};
  if (json_builder_create(&b) || json_builder_append(&b,
      "{\"schema\":\"accepted-source-presentation-v1\",\"base_layout\":") ||
      json_builder_append(&b, plan->accepted_base_layout_json) ||
      json_builder_append(&b, ",\"os_summary\":{\"status\":0,\"call_count\":0},\"absolute_ranges\":[")) goto failed;
  for (size_t i=0; i<analysis->absolute_address_range_count; ++i) {
    const M68kAbsoluteAddressRangeIR *r=analysis->absolute_address_ranges+i;
    if ((i && json_builder_append(&b,",")) || json_builder_appendf(&b,
        "{\"start_address\":%u,\"range_size\":%u,\"source_section_index\":%u,\"source_offset\":%u,"
        "\"observation_count\":%u,\"read_count\":%u,\"write_count\":%u,\"access_count\":%u,"
        "\"owner_kind\":%u,\"status\":%u,\"access_kind\":%u",
        r->start_address,r->range_size,r->source_section_index,r->source_offset,r->observation_count,
        r->read_count,r->write_count,r->access_count,r->owner_kind,r->status,r->access_kind) ||
        (r->symbol_name && text_field(&b,"symbol_name",r->symbol_name,strlen(r->symbol_name))) ||
        json_builder_append(&b,"}")) goto failed;
  }
  if (json_builder_append(&b,"],\"semantic_uses\":[")) goto failed;
  const M68kSectionAnalysisIR *section=analysis->sections;
  for (size_t i=0;i<section->platform_semantic_use_count;++i) {
    const M68kPlatformSemanticUseIR *u=section->platform_semantic_uses+i;
    if ((i && json_builder_append(&b,",")) || json_builder_appendf(&b,
        "{\"offset\":%u,\"size\":%u,\"operand_index\":%u,\"target_section_index\":%u,\"target_offset\":%u,"
        "\"secondary_target_section_index\":%u,\"secondary_target_offset\":%u,\"runtime_address\":%u,\"role_flags\":%u,"
        "\"kind\":%u,\"source_pattern_id\":%u,\"confidence\":%u,\"has_target\":%u,\"has_secondary_target\":%u,"
        "\"has_operand_expr\":%u,\"has_runtime_address\":%u,\"runtime_address_part\":%u",
        u->offset,u->size,u->operand_index,u->target_section_index,u->target_offset,u->secondary_target_section_index,
        u->secondary_target_offset,u->runtime_address,u->role_flags,u->kind,u->source_pattern_id,u->confidence,
        u->has_target,u->has_secondary_target,u->has_operand_expr,u->has_runtime_address,u->runtime_address_part) ||
        (u->note_text && text_field(&b,"note_text",u->note_text,strlen(u->note_text))) ||
        (u->operand_expr && text_field(&b,"operand_expr",u->operand_expr,strlen(u->operand_expr))) ||
        json_builder_append(&b,"}")) goto failed;
  }
  if (json_builder_append(&b,"]}")) goto failed;
  *out_json=json_builder_build(&b);json_builder_destroy(&b);return *out_json ? 0 : -1;
failed:json_builder_destroy(&b);return -1;
}
