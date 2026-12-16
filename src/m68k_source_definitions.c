/* Accepted source definitions -> existing emitter decisions. This rebuilds
 * only byte-local decode and cheap decorations; no target or analysis owner,
 * inferred lookup, fact solver, source package, listing text, or history. */
#include "m68k_render_ir.h"
#include "m68k_ir_codec.h"
#include "m68k_instruction_spec.h"

#include <string.h>
#include <stdlib.h>
#include <stdio.h>

/* Fail before crossing the FFI with an older, byte-authentic operand layout. */
size_t m68k_render_source_instruction_size_v3(void) {return sizeof(M68kAcceptedInstructionDefinition);}

static void extract_decoration(M68kAcceptedOperandDecoration *out, const M68kOperandIR *operand) {
  memset(out, 0, sizeof(*out));
  out->operand_kind = operand->kind;
  out->manual_representation_style_id = operand->manual_representation_style_id;
  out->symbol_ref = operand->symbol_ref;
}

static int apply_decoration(M68kOperandIR *operand, const M68kAcceptedOperandDecoration *decoration) {
  if (!memchr(decoration->symbol_ref.name, '\0', sizeof(decoration->symbol_ref.name)) ||
      !memchr(decoration->symbol_ref.symbolic_addend_name, '\0', sizeof(decoration->symbol_ref.symbolic_addend_name)) ||
      operand->kind != decoration->operand_kind ||
      (decoration->symbol_ref.symbolic_addend_multiplier && !decoration->symbol_ref.has_symbolic_addend)) return 0;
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
  if (symbol->has_symbolic_addend) {DEF_S(symbol, symbolic_addend_value); DEF_TEXT(symbol, symbolic_addend_name);
    if(symbol->symbolic_addend_multiplier) DEF_U(symbol, symbolic_addend_multiplier);}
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

int m68k_render_source_selection_json_append(JsonBuilder *json,const M68kRenderSourceSelection *selection) {
  if(!json)return -1;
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
  if (json_builder_appendf(json,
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
  return 0;
failed:return -1;
}

int m68k_render_source_selection_json_alloc(const M68kRenderSourceSelection *selection,char **out_json) {
  if(!out_json)return -1;
  *out_json=NULL;JsonBuilder json={0};int status=-1;
  if(!json_builder_create(&json) && !m68k_render_source_selection_json_append(&json,selection)) {
    *out_json=json_builder_build(&json);status=*out_json?0:-1;
  }
  json_builder_destroy(&json);return status;
}

/* One typed body serializer for canonical and legacy/admission consumers.
 * Append directly into the caller's builder; no per-body output allocation. */
static int source_bodies_json_append(JsonBuilder *b,const M68kSourceBodySet *bodies) {
  if(!b || !bodies || bodies->complete!=1)return -1;
  if(json_builder_appendf(b,"\"body_scope\":{\"schema\":\"accepted-source-bodies-v1\",\"complete\":true,\"section\":%u,\"start\":%u,\"end\":%u},\"body_units\":[",bodies->section_index,bodies->start,bodies->end))return -1;
  for(size_t n=0;n<bodies->count;n++) {
    const M68kSourceBodyCell *c=bodies->cells+n;
    if(c->owner_plus_one>bodies->owner_count || c->relocation_plus_one>bodies->relocation_count)return -1;
    M68kRenderSourceSelection selection={.section_index=c->section_index,.source_offset=c->source_offset,
      .source_size=c->source_size,.kind=c->kind,
      .structured_owner=c->owner_plus_one?bodies->owners+c->owner_plus_one-1:NULL,
      .relocation=c->relocation_plus_one?bodies->relocations+c->relocation_plus_one-1:NULL};
    if((n&&json_builder_append(b,",")) || m68k_render_source_selection_json_append(b,&selection))return -1;
  }
  return json_builder_append(b,"]");
}
int m68k_render_source_bodies_json_alloc(const M68kSourceBodySet *bodies,char **out) {
  if(!out)return -1;
  *out=NULL;JsonBuilder b={0};int status=-1;
  if(!json_builder_create(&b) && !json_builder_append(&b,"{") &&
      !source_bodies_json_append(&b,bodies) && !json_builder_append(&b,"}")) {
    *out=json_builder_build(&b);status=*out?0:-1;
  }
  json_builder_destroy(&b);return status;
}

/* Current, source-visible global decisions. Solver graph IDs deliberately do
 * not cross this boundary: physical source/target coordinates and expression
 * domains do. Rows and decoded numeric payloads are not definitions. */
static int global_definitions_json_append_mode(JsonBuilder *json,const M68kRenderPlan *plan,int identifiers) {
  if (!json || !plan) return -1;
  if (json_builder_append(json,
      "{\"schema\":\"accepted-source-globals-v1\",\"expressions\":[")) goto failed;
  for (size_t i = 0; i < plan->expression_count; ++i) {
    const M68kRenderPlannedExpression *e = &plan->expressions[i];
    if ((i && json_builder_append(json, ",")) || json_builder_appendf(json,
        "{\"kind\":%u", e->kind)) goto failed;
    /* Same source-site producer contract as generation_producer_v2. The row
     * number is emission order only; it is not the identity of the producer.
     * Instruction slots already carry their source/operand identity. */
    if (e->kind != M68K_RENDER_PLANNED_EXPRESSION_INSTRUCTION_OPERAND &&
        json_builder_appendf(json,
          ",\"source_symbol_row\":%zu,\"source_producer\":[%u,%u,%u,%u]",
          i,e->source_section_index,e->source_offset,e->kind,e->operand_index)) goto failed;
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
        number(json, "nominal_type_plus_one", d->nominal_type_plus_one) ||
        number(json, "nominal_field_plus_one", d->nominal_field_plus_one) ||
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
        (identifiers && (json_builder_append(json, ",\"identifier_definition\":") || identifier_label_json(json,l))) ||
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
  if (identifiers ? json_builder_append(json, "],\"identifier_contract\":{\"schema\":\"native-source-identifiers-v1\",\"coverage\":\"partial\",\"scope\":\"base-source-records\",\"unqualified\":[\"expressions\",\"declarations\",\"runtime_aliases\",\"packaging\"]}}") : json_builder_append(json,"]}")) goto failed;
  return 0;
failed:return -1;
}

int m68k_render_global_definitions_json_append(JsonBuilder *json,const M68kRenderPlan *plan) {
  return global_definitions_json_append_mode(json,plan,1);
}
static int global_definitions_json_alloc_mode(const M68kRenderPlan *plan,char **out_json,int identifiers) {
  if(!out_json)return -1;
  *out_json=NULL;JsonBuilder b={0};int status=-1;
  if(!json_builder_create(&b) && !global_definitions_json_append_mode(&b,plan,identifiers)) {
    *out_json=json_builder_build(&b);status=*out_json?0:-1;
  }
  json_builder_destroy(&b);return status;
}
int m68k_render_global_definitions_json_alloc(const M68kRenderPlan *plan,char **out_json) {
  return global_definitions_json_alloc_mode(plan,out_json,1);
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

/* Closed canonical source-program slice. These are typed native fields, not a
 * scan/tokenisation of generated listing text. Unsupported expression grammar,
 * external names and runtime aliases refuse admission. The caller retains the
 * old broad representation for those producers. */
static int source_symbol_compare(const void *a,const void *b) {
  return strcmp(((const M68kAcceptedSourceSymbol *)a)->name,((const M68kAcceptedSourceSymbol *)b)->name);
}
static int source_symbol_identity_equal(const M68kAcceptedSourceSymbol *a,const M68kAcceptedSourceSymbol *b) {
  return a->origin==b->origin && a->section==b->section && a->offset==b->offset &&
    a->declaration_kind==b->declaration_kind && a->declaration_ordinal==b->declaration_ordinal;
}
/* Names carry an explicit grammar role. Qualified source names must join
 * an earlier physical defining owner; INCLUDE paths never become identifiers. */
static int source_qualified_name(const char *s) {
  const char *q=strchr(s,'\\');
  if(!q)return simple_source_name(s);
  char owner[128];size_t n=(size_t)(q-s);
  if(!n||n>=sizeof(owner)||q[1]!='.'||!simple_source_name(q+2))return 0;
  memcpy(owner,s,n);owner[n]=0;return simple_source_name(owner);
}
static int source_include_path(const char *s) {
  if(!s||!*s||*s=='/')return 0;
  const char *part=s;
  for(const char *p=s;;++p) {
    if(!*p||*p=='/') {
      size_t n=(size_t)(p-part);
      if(!n||(n==1&&*part=='.')||(n==2&&part[0]=='.'&&part[1]=='.'))return 0;
      if(!*p)return 1;
      part=p+1;
    } else if(!((*p>='a'&&*p<='z')||(*p>='A'&&*p<='Z')||(*p>='0'&&*p<='9')||*p=='_'||*p=='-'||*p=='.'))return 0;
  }
}
static int source_symbol_name(const M68kAcceptedSourceSymbol *s) {
  return s->origin==2&&s->declaration_kind==M68K_RENDER_PLANNED_DECLARATION_INCLUDE?
    source_include_path(s->name):source_qualified_name(s->name);
}
static const M68kAcceptedSourceSymbol *source_scope_owner(const M68kAcceptedSourceSymbol *s,
    const M68kAcceptedSourceSymbol *symbols,size_t count) {
  const char *q=strchr(s->name,'\\');if(!q)return NULL;
  M68kAcceptedSourceSymbol key={0};size_t n=(size_t)(q-s->name);
  if(n>=sizeof(key.name))return NULL;
  memcpy(key.name,s->name,n);
  const M68kAcceptedSourceSymbol *owner=bsearch(&key,symbols,count,sizeof(*symbols),source_symbol_compare);
  return owner&&owner->origin==1&&s->origin==1&&owner->section==s->section&&owner->offset<s->offset?owner:NULL;
}
static int source_scalar_literal(const char *s) {
  if(*s=='-') ++s;
  int hex=*s=='$',binary=*s=='%';if(hex||binary) ++s;
  if(!*s) return 0;
  for(;*s;++s) if(!((*s>='0'&&*s<=(binary?'1':'9')) || (hex&&((*s>='a'&&*s<='f')||(*s>='A'&&*s<='F'))))) return 0;
  return 1;
}
static char *source_symbol_slot(M68kAcceptedSourceGlobals *g,M68kAcceptedInstructionDefinition *ins,size_t ni,
    const M68kAcceptedSourceSymbolUse *u,size_t *capacity) {
  if(u->kind==1 && u->row<g->expression_count && !u->operand) {
    M68kRenderPlannedExpression *e=(M68kRenderPlannedExpression *)g->expressions+u->row;
    if(u->field==0){*capacity=sizeof(e->expression);return e->expression;}
    if(u->field==1){*capacity=sizeof(e->target_symbol);return e->target_symbol;}
    if(u->field==2){*capacity=sizeof(e->base_symbol);return e->base_symbol;}
  }
  if(u->kind==2 && u->row<g->declaration_count && !u->operand) {
    M68kRenderPlannedDeclaration *d=(M68kRenderPlannedDeclaration *)g->declarations+u->row;
    if(u->field==0){*capacity=sizeof(d->name);return d->name;}
    if(u->field==1){*capacity=sizeof(d->expression);return d->expression;}
  }
  if(u->kind==3 && u->row<g->label_count && !u->operand) {
    M68kRenderPlannedLabel *l=(M68kRenderPlannedLabel *)g->labels+u->row;
    if(u->field==0){*capacity=sizeof(l->name);return l->name;}
    if(u->field==1 && l->has_storage_label){*capacity=sizeof(l->storage_name);return l->storage_name;}
  }
  if(u->kind==4 && u->row<ni) {
    M68kAcceptedInstructionDefinition *d=ins+u->row;
    M68kSymbolRefIR *s=NULL;
    if(u->field==0 && u->operand<d->encoding_operand_count)s=&d->encoding_operands[u->operand].symbol_ref;
    if(u->field==1 && u->operand<d->display_operand_count)s=&d->display_operands[u->operand].symbol_ref;
    if(s && s->has_name){*capacity=sizeof(s->name);return s->name;}
    if((u->field==3 && u->operand<d->encoding_operand_count) || (u->field==4 && u->operand<d->display_operand_count)) {
      s=u->field==3?&d->encoding_operands[u->operand].symbol_ref:&d->display_operands[u->operand].symbol_ref;
      if(s->has_symbolic_addend){*capacity=sizeof(s->symbolic_addend_name);return s->symbolic_addend_name;}
    }
    if(u->field==2 && u->operand<d->symbol_access_count){*capacity=sizeof(d->symbol_accesses[0].symbol_name);return d->symbol_accesses[u->operand].symbol_name;}
  }
  return NULL;
}
static int source_symbol_origin_matches(const M68kAcceptedSourceGlobals *g,
    const M68kAcceptedInstructionDefinition *ins,const M68kAcceptedSourceSymbolUse *u,const M68kAcceptedSourceSymbol *s) {
  uint32_t section=0,offset=0;int physical=0;
  if(u->kind==1) {
    const M68kRenderPlannedExpression *e=g->expressions+u->row;
    if((u->field==0 || u->field==1)&&e->has_target){physical=1;section=e->target_section_index;offset=e->target_offset;}
    if(u->field==2&&e->has_base_target){physical=1;section=e->base_section_index;offset=e->base_offset;}
  } else if(u->kind==2 && u->field==0) {
    const M68kRenderPlannedDeclaration *d=g->declarations+u->row;
    if(d->has_source_target){physical=1;section=d->section_index;offset=d->offset;}
    else return s->origin==2 && s->declaration_kind==d->kind && s->declaration_ordinal==u->row && s->section==d->nominal_type_plus_one && s->offset==d->nominal_field_plus_one;
  } else if(u->kind==3) {
    const M68kRenderPlannedLabel *l=g->labels+u->row;physical=1;section=l->source_section_index;offset=l->source_offset;
  } else if(u->kind==4) {
    const M68kAcceptedInstructionDefinition *d=ins+u->row;
    if(u->field<2){const M68kSymbolRefIR *r=u->field?&d->display_operands[u->operand].symbol_ref:&d->encoding_operands[u->operand].symbol_ref;
      if(r->has_section && r->has_section_offset){physical=1;section=(uint32_t)r->section_index;offset=r->section_offset;}}
    else if(u->field==2){const M68kRenderPlannedSymbolAccess *r=d->symbol_accesses+u->operand;
      if(r->has_target){physical=1;section=r->target_section_index;offset=r->target_offset;}}
  }
  return !physical || (s->origin==1 && s->section==section && s->offset==offset);
}
/* The field offset and record-stride term are separate references. Authenticate
 * their common nominal producer, never infer it from matching name prefixes. */
static int source_symbol_addends_match(const M68kAcceptedInstructionDefinition *ins,size_t ni,
    const M68kAcceptedSourceSymbol *symbols,size_t ns,const M68kAcceptedSourceSymbolUse *uses,size_t nu) {
  for(size_t i=0;i<ni;++i)for(uint32_t field=0;field<2;++field) {
    const M68kAcceptedOperandDecoration *operands=field?ins[i].display_operands:ins[i].encoding_operands;
    size_t count=field?ins[i].display_operand_count:ins[i].encoding_operand_count;
    for(size_t j=0;j<count;++j)
      if(operands[j].symbol_ref.symbolic_addend_multiplier && !operands[j].symbol_ref.has_symbolic_addend)return 0;
    for(size_t j=0;j<count;++j)if(operands[j].symbol_ref.has_symbolic_addend) {
      const M68kAcceptedSourceSymbol *base=NULL,*stride=NULL;
      for(size_t k=0;k<nu;++k)if(uses[k].kind==4 && uses[k].row==i && uses[k].operand==j) {
        if(uses[k].symbol>=ns)return 0;
        if(uses[k].field==field){if(base)return 0;base=symbols+uses[k].symbol;}
        if(uses[k].field==field+3){if(stride)return 0;stride=symbols+uses[k].symbol;}
      }
      if(!operands[j].symbol_ref.has_name || !base || !stride || base->origin!=2 || stride->origin!=2 ||
          base->declaration_kind!=M68K_RENDER_PLANNED_DECLARATION_LAYOUT ||
          stride->declaration_kind!=M68K_RENDER_PLANNED_DECLARATION_LAYOUT ||
          !base->section || base->section!=stride->section || !base->offset || stride->offset)return 0;
    }
  }
  return 1;
}
static int source_symbols_resolve_mode(M68kAcceptedSourceGlobals *g,M68kAcceptedInstructionDefinition *ins,size_t ni,
    const M68kAcceptedSourceSymbol *symbols,size_t ns,const M68kAcceptedSourceSymbolUse *uses,size_t nu,int closed) {
  if(!g || (ni&&!ins) || (ns&&!symbols) || (nu&&!uses) || g->runtime_alias_count || ns>UINT32_MAX) return -1;
  if((g->expression_count&&!g->expressions)||(g->declaration_count&&!g->declarations)||(g->label_count&&!g->labels) ||
      ni>UINT32_MAX || g->expression_count>UINT32_MAX || g->declaration_count>UINT32_MAX || g->label_count>UINT32_MAX ||
      ns>SIZE_MAX/sizeof(M68kAcceptedSourceSymbol))return -1;
  for(size_t i=0;i<ni;++i)if(ins[i].encoding_operand_count>4 || ins[i].display_operand_count>4 || ins[i].symbol_access_count>4)return -1;
  /* Canonical records cannot carry an alternative named spelling. Only
   * literal constants may occupy a non-reference expression slot. */
  for(uint32_t kind=1;kind<=4;++kind){size_t n=kind==1?g->expression_count:kind==2?g->declaration_count:kind==3?g->label_count:ni;
    for(size_t row=0;row<n;++row)for(uint32_t field=0;field<(kind==4?5U:kind==1?3U:2U);++field)
      for(uint32_t operand=0;operand<(kind==4?4U:1U);++operand){
        M68kAcceptedSourceSymbolUse u={kind,(uint32_t)row,field,operand,0};size_t cap=0;
        char *slot=source_symbol_slot(g,ins,ni,&u,&cap);
        if(slot && (!memchr(slot,0,cap) || (*slot && !(((kind==1&&field==0)||(kind==2&&field==1))&&source_scalar_literal(slot)))))return -1;
      }
  }
  M68kAcceptedSourceSymbol *sorted=ns?malloc(ns*sizeof(*sorted)):NULL;
  if(ns&&!sorted)return -1;
  for(size_t i=0;i<ns;++i) {
    const M68kAcceptedSourceSymbol *s=symbols+i;
    if(!memchr(s->name,0,sizeof(s->name)) || !source_symbol_name(s) || (s->origin!=1 && s->origin!=2)) {free(sorted);return -1;}
    sorted[i]=*s;
  }
  if(ns)qsort(sorted,ns,sizeof(*sorted),source_symbol_compare);
  for(size_t i=1;i<ns;++i)if(!strcmp(sorted[i-1].name,sorted[i].name)){free(sorted);return -1;}
  for(size_t i=0;i<ns;++i)if(strchr(sorted[i].name,'\\')&&!source_scope_owner(sorted+i,sorted,ns)){free(sorted);return -1;}
  for(size_t i=0;i<ns;++i)sorted[i].declaration_ordinal=0;
  for(size_t i=0;i<nu;++i){const M68kAcceptedSourceSymbolUse *u=uses+i;size_t cap=0;
    char *slot=source_symbol_slot(g,ins,ni,u,&cap);
    if(!slot || *slot || u->symbol>=ns || strlen(symbols[u->symbol].name)>=cap ||
        !source_symbol_origin_matches(g,ins,u,symbols+u->symbol))goto failed;
    memcpy(slot,symbols[u->symbol].name,strlen(symbols[u->symbol].name)+1);
    if(u->kind==3 || (u->kind==2&&u->field==0))sorted[u->symbol].declaration_ordinal=1;
  }
  /* Required symbolic slots must not degrade silently to numeric output if a
   * producer/reference was omitted. Literal constants remain literal. */
  if(!source_symbol_addends_match(ins,ni,symbols,ns,uses,nu))goto failed;
  for(size_t i=0;i<g->expression_count;++i){const M68kRenderPlannedExpression *e=g->expressions+i;
    if(e->outcome==M68K_RENDER_PLANNED_EXPRESSION_SYMBOLIC && !e->expression[0])goto failed;}
  for(size_t i=0;i<g->declaration_count;++i)if(!g->declarations[i].name[0])goto failed;
  for(size_t i=0;i<g->label_count;++i)if(!g->labels[i].name[0] || (g->labels[i].has_storage_label&&!g->labels[i].storage_name[0]))goto failed;
  for(size_t i=0;i<ni;++i){const M68kAcceptedInstructionDefinition *d=ins+i;
    if(d->encoding_operand_count>4 || d->display_operand_count>4 || d->symbol_access_count>4)goto failed;
    for(size_t k=0;k<2;++k){const M68kAcceptedOperandDecoration *o=k?d->display_operands:d->encoding_operands;size_t n=k?d->display_operand_count:d->encoding_operand_count;
      for(size_t j=0;j<n;++j)if(o[j].symbol_ref.has_name&&!o[j].symbol_ref.name[0])goto failed;}
    for(size_t j=0;j<d->symbol_access_count;++j)if(!d->symbol_accesses[j].symbol_name[0])goto failed;
  }
  if(closed)for(size_t i=0;i<ns;++i)if(!sorted[i].declaration_ordinal)goto failed;
  free(sorted);return 0;
 failed:free(sorted);return -1;
}

int m68k_render_source_symbols_resolve(M68kAcceptedSourceGlobals *g,M68kAcceptedInstructionDefinition *ins,size_t ni,
    const M68kAcceptedSourceSymbol *symbols,size_t ns,const M68kAcceptedSourceSymbolUse *uses,size_t nu) {
  return source_symbols_resolve_mode(g,ins,ni,symbols,ns,uses,nu,1);
}
/* An authenticated selected source record imports only its referenced symbol
 * definitions. Definition membership is certified by the component root;
 * native slot, origin, width and missing-reference checks remain identical. */
int m68k_render_source_symbol_slots_resolve(M68kAcceptedSourceGlobals *g,M68kAcceptedInstructionDefinition *ins,size_t ni,
    const M68kAcceptedSourceSymbol *symbols,size_t ns,const M68kAcceptedSourceSymbolUse *uses,size_t nu) {
  return source_symbols_resolve_mode(g,ins,ni,symbols,ns,uses,nu,0);
}
int m68k_render_instruction_definition_json_alloc(const M68kAcceptedInstructionDefinition *d,char **out) {
  if(!d||!out||d->encoding_operand_count>4||d->display_operand_count>4||d->symbol_access_count>4)return -1;
  *out=NULL;JsonBuilder b={0};int rc=-1;
  if(!json_builder_create(&b)&&!instruction_definition_json(&b,d)){*out=json_builder_build(&b);rc=*out?0:-1;}
  json_builder_destroy(&b);return rc;
}

/* The ordinary reader/solver consumes the same resolved accepted DTOs as the
 * emitter. This is serialization of authenticated decisions, not discovery. */
int m68k_render_source_program_json_alloc(const M68kAcceptedSourceGlobals *g,
    const M68kAcceptedInstructionDefinition *ins,size_t ni,char **out) {
  if(!g||!out||(ni&&!ins))return -1;
  *out=NULL;JsonBuilder b={0};int status=-1;
  M68kRenderPlan plan={0};
  plan.expressions=(M68kRenderPlannedExpression *)g->expressions;plan.expression_count=g->expression_count;
  plan.declarations=(M68kRenderPlannedDeclaration *)g->declarations;plan.declaration_count=g->declaration_count;
  plan.labels=(M68kRenderPlannedLabel *)g->labels;plan.label_count=g->label_count;
  plan.runtime_aliases=(M68kRenderPlannedRuntimeAlias *)g->runtime_aliases;plan.runtime_alias_count=g->runtime_alias_count;
  if(json_builder_create(&b)||
      json_builder_append(&b,"{\"globals\":")||global_definitions_json_append_mode(&b,&plan,0)||
      json_builder_append(&b,",\"instructions\":["))goto done;
  for(size_t i=0;i<ni;++i)if((i&&json_builder_append(&b,","))||instruction_definition_json(&b,ins+i))goto done;
  if(json_builder_append(&b,"]}"))goto done;
  *out=json_builder_build(&b);status=*out?0:-1;
 done:json_builder_destroy(&b);return status;
}

static const M68kAcceptedInstructionDefinition *source_generation_instruction(
    const M68kAcceptedInstructionDefinition *instructions,size_t count,uint32_t section,uint32_t offset) {
  size_t lo=0,hi=count;
  while(lo<hi) {
    size_t mid=lo+(hi-lo)/2;
    const M68kAcceptedInstructionDefinition *d=instructions+mid;
    if(d->source_section_index<section || (d->source_section_index==section && d->source_offset<offset))lo=mid+1;
    else hi=mid;
  }
  return lo<count && instructions[lo].source_section_index==section && instructions[lo].source_offset==offset ? instructions+lo : NULL;
}

/* Certify one complete range as a merge of instruction and typed body cells.
 * Coverage does not replace payload checks: owner/relocation indices and exact
 * semantic coordinates are checked independently, including raw fragments. */
int m68k_render_source_bodies_validate(const M68kSourceBodySet *b,const void *instructions,size_t ni,M68kSourceBodySiteReader read_site) {
  if(!b || (ni && (!instructions || !read_site)))return -1;
  if(!b->complete)return b->count || b->owner_count || b->relocation_count ? -1 : 0;
  if(b->complete!=1 || b->start>=b->end || b->count>b->capacity || b->owner_count>b->owner_capacity ||
      b->relocation_count>b->relocation_capacity || (b->count&&!b->cells) ||
      (b->owner_count&&!b->owners) || (b->relocation_count&&!b->relocations))return -1;
  size_t owners=0,relocations=0;
  for(size_t i=0;i<b->count;++i) {
    const M68kSourceBodyCell *c=b->cells+i;
    if(c->kind<2 || c->kind>8 || c->section_index!=b->section_index || !c->source_size ||
        c->source_offset<b->start || c->source_offset>=b->end || c->source_size>b->end-c->source_offset ||
        (i && (uint64_t)b->cells[i-1].source_offset+b->cells[i-1].source_size>c->source_offset))return -1;
    const M68kAnalysisStructuredDataItem *owner=NULL;const M68kFact *relocation=NULL;
    if(c->owner_plus_one) {
      if(c->owner_plus_one!=++owners || owners>b->owner_count)return -1;
      owner=b->owners+owners-1;
      if(owner->has_section_index && owner->section_index!=c->section_index)return -1;
      if(owner->size>UINT32_MAX-owner->offset)return -1;
    }
    if(c->relocation_plus_one) {
      if(c->relocation_plus_one!=++relocations || relocations>b->relocation_count)return -1;
      relocation=b->relocations+relocations-1;
    }
    if(c->kind==5 && (!owner || owner->offset!=c->source_offset || owner->size!=c->source_size))return -1;
    if((c->kind==3 || c->kind==4) && (!relocation || relocation->section_index!=c->section_index ||
        relocation->offset!=c->source_offset || relocation->size!=c->source_size))return -1;
    if(relocation && ((c->kind!=3 && c->kind!=4) ||
        (c->kind==3 && relocation->kind!=M68K_FACT_RELOCATION_ANCHOR) ||
        (c->kind==4 && relocation->kind!=M68K_FACT_RELOCATION_REF)))return -1;
  }
  if(owners!=b->owner_count || relocations!=b->relocation_count)return -1;
  size_t i=0,j=0;uint32_t cursor=b->start;M68kAcceptedSourceProducer site={0};
  if(i<ni)read_site(instructions,i,&site);
  while(i<ni || j<b->count) {
    int instruction=i<ni && (j==b->count || site.offset<b->cells[j].source_offset);
    uint32_t section=instruction?site.section:b->cells[j].section_index;
    uint32_t offset=instruction?site.offset:b->cells[j].source_offset;
    uint32_t size=instruction?site.size:b->cells[j].source_size;
    if(section!=b->section_index || offset!=cursor || !size || size>b->end-cursor)return -1;
    cursor+=size;
    if(instruction){++i;if(i<ni)read_site(instructions,i,&site);}else ++j;
  }
  return cursor==b->end?0:-1;
}

static void source_accepted_body_site(const void *items,size_t n,M68kAcceptedSourceProducer *out) {
  const M68kAcceptedInstructionDefinition *d=(const M68kAcceptedInstructionDefinition *)items+n;
  *out=(M68kAcceptedSourceProducer){d->source_section_index,d->source_offset,d->source_size,4,0};
}

typedef struct SourceInstructionOwnership {
  M68kAcceptedInstructionDefinition **take;
  size_t copied_bytes;
  int adopted;
} SourceInstructionOwnership;
static int source_generation_create(const M68kAcceptedSourceGlobals *in,
    const M68kAcceptedInstructionDefinition *instructions,size_t ni,uint32_t owned_domains,Arena *storage,M68kAcceptedSourceGeneration *out,
    SourceInstructionOwnership *ownership) {
  if(ownership && ownership->take && (storage || *ownership->take!=instructions))return -1;
  if(!in||!out||!owned_domains||(owned_domains&~M68K_SOURCE_DOMAIN_ALL)||(ni&&!instructions)||in->runtime_alias_count || ni>UINT32_MAX ||
      in->label_count>UINT32_MAX/2 || in->declaration_count>UINT32_MAX || in->expression_count>UINT32_MAX) return -1;
  /* A live descriptor cannot be overwritten: callers must release it first.
   * Failed construction leaves the zero descriptor safely destructible. */
  if(out->storage_arena || out->state || out->owned_domains || out->instructions || out->symbols || out->uses ||
      out->globals.expressions || out->globals.declarations || out->globals.labels)return -1;
  if((in->expression_count&&!in->expressions)||(in->declaration_count&&!in->declarations)||(in->label_count&&!in->labels))return -1;
  for(size_t i=0;i<ni;++i) {
    const M68kAcceptedInstructionDefinition *d=instructions+i;
    if(!d->source_size || d->source_size>UINT32_MAX-d->source_offset ||
        d->encoding_operand_count>4 || d->display_operand_count>4 || d->symbol_access_count>4)return -1;
    if(i && (instructions[i-1].source_section_index>d->source_section_index ||
        (instructions[i-1].source_section_index==d->source_section_index &&
         (uint64_t)instructions[i-1].source_offset+instructions[i-1].source_size>d->source_offset)))return -1;
  }
  /* A selected producer may import labels/declarations, but it cannot claim
   * source expressions whose site is outside its complete instruction set. */
  if(owned_domains==(M68K_SOURCE_DOMAIN_INSTRUCTIONS|M68K_SOURCE_DOMAIN_EXPRESSIONS))
    for(size_t i=0;i<in->expression_count;++i) {
      const M68kRenderPlannedExpression *e=in->expressions+i;
      if(e->kind!=M68K_RENDER_PLANNED_EXPRESSION_INSTRUCTION_OPERAND ||
          !source_generation_instruction(instructions,ni,e->source_section_index,e->source_offset))return -1;
    }
  if(m68k_render_source_bodies_validate(&in->source_bodies,instructions,ni,source_accepted_body_site))return -1;
  if(!(owned_domains&15u) && !in->source_bodies.complete)return -1;
  owned_domains=(owned_domains&~M68K_SOURCE_DOMAIN_BODIES) |
    (in->source_bodies.complete?M68K_SOURCE_DOMAIN_BODIES:0);
  size_t cap=in->label_count*2+in->declaration_count,ns=0,nu=0;
  if(cap>SIZE_MAX/sizeof(M68kAcceptedSourceSymbol) || ni>SIZE_MAX/sizeof(*instructions))return -1;
  if(in->expression_count>SIZE_MAX/3 || in->declaration_count>(SIZE_MAX-in->expression_count*3)/2 ||
      in->label_count>(SIZE_MAX-in->expression_count*3-in->declaration_count*2)/2)return -1;
  size_t maxuses=in->expression_count*3+in->declaration_count*2+in->label_count*2;
  for(size_t i=0;i<ni;++i) {
    if(maxuses>SIZE_MAX-20)return -1;
    maxuses+=instructions[i].symbol_access_count;
    for(size_t k=0;k<2;++k) {
      const M68kAcceptedOperandDecoration *o=k?instructions[i].display_operands:instructions[i].encoding_operands;
      size_t n=k?instructions[i].display_operand_count:instructions[i].encoding_operand_count;
      for(size_t j=0;j<n;++j)maxuses+=!!o[j].symbol_ref.has_name+!!o[j].symbol_ref.has_symbolic_addend;
    }
  }
  if(maxuses>SIZE_MAX/sizeof(M68kAcceptedSourceSymbolUse))return -1;
  /* One ownership policy, shared by full and selected capture. Arena loans
   * remove per-column heap lifetimes; all canonicalization still happens on
   * private arrays, never on accepted/imported input. */
#define SOURCE_ARRAY(type,n) ((type *)(storage?arena_alloc(storage,((n)?(n):1)*sizeof(type)):malloc(((n)?(n):1)*sizeof(type))))
  M68kAcceptedSourceSymbol *symbols=SOURCE_ARRAY(M68kAcceptedSourceSymbol,cap);
  M68kAcceptedSourceSymbolUse *uses=SOURCE_ARRAY(M68kAcceptedSourceSymbolUse,maxuses);
  M68kRenderPlannedExpression *e=SOURCE_ARRAY(M68kRenderPlannedExpression,in->expression_count);
  M68kRenderPlannedDeclaration *d=SOURCE_ARRAY(M68kRenderPlannedDeclaration,in->declaration_count);
  M68kRenderPlannedLabel *l=SOURCE_ARRAY(M68kRenderPlannedLabel,in->label_count);
  /* The plan capture owns its freshly extracted array exclusively. Transfer
   * it into the SAME canonicalizer; public borrowed/arena callers still copy.
   * Null the old owner before any later failure can run either destructor. */
  int adopt=ownership && ownership->take;
  M68kAcceptedInstructionDefinition *ins=adopt?*ownership->take:SOURCE_ARRAY(M68kAcceptedInstructionDefinition,ni);
  if(adopt){*ownership->take=NULL;ownership->adopted=1;}
#undef SOURCE_ARRAY
  if(!symbols||!uses||!e||!d||!l||!ins)goto done;
  memset(symbols,0,(cap?cap:1)*sizeof(*symbols));
  memset(uses,0,(maxuses?maxuses:1)*sizeof(*uses));
  if(in->expression_count)memcpy(e,in->expressions,in->expression_count*sizeof(*e));
  if(in->declaration_count)memcpy(d,in->declarations,in->declaration_count*sizeof(*d));
  if(in->label_count)memcpy(l,in->labels,in->label_count*sizeof(*l));
  if(ni && !adopt){memcpy(ins,instructions,ni*sizeof(*ins));if(ownership)ownership->copied_bytes+=ni*sizeof(*ins);}
  M68kAcceptedSourceGlobals g={e,in->expression_count,d,in->declaration_count,l,in->label_count,NULL,0};
  for(size_t i=0;i<g.label_count;++i)for(size_t k=0;k<(l[i].has_storage_label?2U:1U);++k){
    M68kAcceptedSourceSymbol s={0};s.origin=1;s.section=l[i].source_section_index;s.offset=l[i].source_offset;
    const char *name=k?l[i].storage_name:l[i].name;
    if(!source_qualified_name(name))goto done;
    snprintf(s.name,sizeof(s.name),"%s",name);symbols[ns++]=s;
  }
  for(size_t i=0;i<g.declaration_count;++i){
    if(!(d[i].kind==M68K_RENDER_PLANNED_DECLARATION_INCLUDE?source_include_path(d[i].name):source_qualified_name(d[i].name)) || d[i].has_runtime_target)goto done;
    M68kAcceptedSourceSymbol s={0};s.origin=d[i].has_source_target?1:2;
    if(s.origin==1){s.section=d[i].section_index;s.offset=d[i].offset;}
    else{s.declaration_kind=d[i].kind;s.declaration_ordinal=(uint32_t)i;
      s.section=d[i].nominal_type_plus_one;s.offset=d[i].nominal_field_plus_one;
    }
    snprintf(s.name,sizeof(s.name),"%s",d[i].name);symbols[ns++]=s;
  }
  qsort(symbols,ns,sizeof(*symbols),source_symbol_compare);
  size_t unique=0;
  for(size_t i=0;i<ns;++i){if(unique&&!strcmp(symbols[unique-1].name,symbols[i].name)){
      if(!source_symbol_identity_equal(symbols+unique-1,symbols+i))goto done;
    }else symbols[unique++]=symbols[i];}ns=unique;
  for(size_t i=0;i<ns;++i)if(strchr(symbols[i].name,'\\')&&!source_scope_owner(symbols+i,symbols,ns))goto done;
  /* Enumerate exactly the native fields consumed by this closed grammar. */
  for(uint32_t kind=1;kind<=4;++kind){size_t n=kind==1?g.expression_count:kind==2?g.declaration_count:kind==3?g.label_count:ni;
    for(size_t row=0;row<n;++row)for(uint32_t field=0;field<(kind==4?5U:kind==1?3U:2U);++field)
      for(uint32_t operand=0;operand<(kind==4?4U:1U);++operand){
        M68kAcceptedSourceSymbolUse u={kind,(uint32_t)row,field,operand,0};size_t length=0;
        char *slot=source_symbol_slot(&g,ins,ni,&u,&length);
        if(!slot||!*slot)continue;
        M68kAcceptedSourceSymbol key={0};if(strlen(slot)>=sizeof(key.name))goto done;strcpy(key.name,slot);
        M68kAcceptedSourceSymbol *symbol=bsearch(&key,symbols,ns,sizeof(*symbols),source_symbol_compare);
        if(!symbol){if((kind==1&&field==0)||(kind==2&&field==1)){if(source_scalar_literal(slot))continue;}goto done;}
        if(nu>=maxuses || !source_symbol_origin_matches(&g,ins,&u,symbol))goto done;
        u.symbol=(uint32_t)(symbol-symbols);uses[nu++]=u;*slot=0;
      }
  }
  for(size_t i=0;i<ni;++i)for(size_t k=0;k<2;++k){M68kAcceptedOperandDecoration *o=k?ins[i].display_operands:ins[i].encoding_operands;
    size_t n=k?ins[i].display_operand_count:ins[i].encoding_operand_count;
    if(n>4)goto done;
    for(size_t j=0;j<n;++j)if(o[j].manual_representation_style_id)goto done;
  }
  if(!source_symbol_addends_match(ins,ni,symbols,ns,uses,nu))goto done;
  size_t owned=(cap?cap:1)*sizeof(*symbols)+(maxuses?maxuses:1)*sizeof(*uses)+
    (g.expression_count?g.expression_count:1)*sizeof(*e)+(g.declaration_count?g.declaration_count:1)*sizeof(*d)+
    (g.label_count?g.label_count:1)*sizeof(*l)+(ni?ni:1)*sizeof(*ins);
  if(m68k_source_bodies_copy(&g.source_bodies,&in->source_bodies))goto done;
  owned+=m68k_source_bodies_owned_bytes(&g.source_bodies);
  *out=(M68kAcceptedSourceGeneration){.globals=g,.instructions=ins,.instruction_count=ni,
    .symbols=symbols,.symbol_count=ns,.uses=uses,.use_count=nu,.owned_array_bytes=owned,.owned_domains=owned_domains,
    .storage_arena=storage,.state=((owned_domains&M68K_SOURCE_DOMAIN_INSTRUCTIONS && ni) ||
      (owned_domains&M68K_SOURCE_DOMAIN_EXPRESSIONS && g.expression_count) ||
      (owned_domains&M68K_SOURCE_DOMAIN_DECLARATIONS && g.declaration_count) ||
      (owned_domains&M68K_SOURCE_DOMAIN_LABELS && g.label_count) ||
      (owned_domains&M68K_SOURCE_DOMAIN_BODIES && g.source_bodies.count))?M68K_SOURCE_OUTPUT_PRESENT:M68K_SOURCE_OUTPUT_COMPLETE_EMPTY};
  return 0;
 done:if(!storage){free(symbols);free(uses);free(e);free(d);free(l);free(ins);}return -1;
}
int m68k_render_source_generation_create_v2(const M68kAcceptedSourceGlobals *in,
    const M68kAcceptedInstructionDefinition *instructions,size_t ni,uint32_t domains,M68kAcceptedSourceGeneration *out) {
  return source_generation_create(in,instructions,ni,domains,NULL,out,NULL);
}
int m68k_render_source_generation_create_arena(const M68kAcceptedSourceGlobals *in,
    const M68kAcceptedInstructionDefinition *instructions,size_t ni,uint32_t domains,Arena *arena,M68kAcceptedSourceGeneration *out) {
  if(!arena)return -1;
  return source_generation_create(in,instructions,ni,domains,arena,out,NULL);
}

void m68k_render_source_generation_destroy_v2(M68kAcceptedSourceGeneration *generation) {
  if(!generation)return;
  m68k_source_bodies_destroy(&generation->globals.source_bodies);
  if(!generation->storage_arena) {
    free((void *)generation->globals.expressions);free((void *)generation->globals.declarations);
    free((void *)generation->globals.labels);free(generation->instructions);
    free(generation->symbols);free(generation->uses);
  }
  memset(generation,0,sizeof(*generation));
}

uint32_t m68k_render_source_generation_state_v2(const M68kAcceptedSourceGeneration *generation,uint32_t domain) {
  if(!generation || generation->state==M68K_SOURCE_OUTPUT_UNKNOWN ||
      !(generation->owned_domains&domain))return M68K_SOURCE_OUTPUT_UNKNOWN;
  size_t count;
  switch(domain) {
    case M68K_SOURCE_DOMAIN_EXPRESSIONS:count=generation->globals.expression_count;break;
    case M68K_SOURCE_DOMAIN_DECLARATIONS:count=generation->globals.declaration_count;break;
    case M68K_SOURCE_DOMAIN_LABELS:count=generation->globals.label_count;break;
    case M68K_SOURCE_DOMAIN_INSTRUCTIONS:count=generation->instruction_count;break;
    case M68K_SOURCE_DOMAIN_BODIES:count=generation->globals.source_bodies.count;break;
    default:return M68K_SOURCE_OUTPUT_UNKNOWN;
  }
  return count?M68K_SOURCE_OUTPUT_PRESENT:M68K_SOURCE_OUTPUT_COMPLETE_EMPTY;
}

int m68k_render_source_generation_producer_v2(const M68kAcceptedSourceGeneration *generation,
    uint32_t domain,size_t row,M68kAcceptedSourceProducer *out) {
  if(!out || m68k_render_source_generation_state_v2(generation,domain)!=M68K_SOURCE_OUTPUT_PRESENT)return -1;
  if(domain==M68K_SOURCE_DOMAIN_INSTRUCTIONS && row<generation->instruction_count) {
    const M68kAcceptedInstructionDefinition *d=generation->instructions+row;
    *out=(M68kAcceptedSourceProducer){d->source_section_index,d->source_offset,d->source_size,4,0};return 0;
  }
  if(domain==M68K_SOURCE_DOMAIN_BODIES && row<generation->globals.source_bodies.count) {
    const M68kSourceBodyCell *c=generation->globals.source_bodies.cells+row;
    *out=(M68kAcceptedSourceProducer){c->section_index,c->source_offset,c->source_size,c->kind,0};return 0;
  }
  if(domain==M68K_SOURCE_DOMAIN_EXPRESSIONS && row<generation->globals.expression_count) {
    const M68kRenderPlannedExpression *e=generation->globals.expressions+row;
    *out=(M68kAcceptedSourceProducer){e->source_section_index,e->source_offset,0,e->kind,e->operand_index};return 0;
  }
  return -1;
}

/* Typed body import slots from the SAME owned plan, not rendered names.
 * Payload/format ownership is independent of whether all naming imports are
 * classified. Unknown fields remain explicit and cannot authorize rename. */
static int source_body_bindings_json(JsonBuilder *b,const M68kAcceptedSourceGeneration *generation) {
  const M68kSourceBodySet *bodies=&generation->globals.source_bodies;
  if(!bodies->count)return 0; /* existing body_scope proves complete-empty */
  if(json_builder_append(b,",\"body_bindings\":{\"schema\":\"native-source-body-bindings-v1\",\"rows\":["))return -1;
  for(size_t n=0;n<bodies->count;++n) {
    const M68kSourceBodyCell *cell=bodies->cells+n;
    const M68kAnalysisStructuredDataItem *owner=cell->owner_plus_one?bodies->owners+cell->owner_plus_one-1:NULL;
    int complete=1;const M68kAcceptedSourceSymbol *symbol=NULL;
    if(owner) {
      if(owner->struct_name[0]||owner->field_name[0]||owner->c_type[0]||owner->pointer_struct[0]||
          owner->value_domain[0]||owner->constant_name[0]||owner->pointer_symbol_group[0]||
          (owner->field_type[0]&&strcmp(owner->field_type,"byte")&&strcmp(owner->field_type,"word")&&
           strcmp(owner->field_type,"long")&&strcmp(owner->field_type,"pointer")))complete=0;
      if(owner->label[0]) {
        M68kAcceptedSourceSymbol wanted={0};
        if(strlen(owner->label)>=sizeof(wanted.name))return -1;
        strcpy(wanted.name,owner->label);
        symbol=bsearch(&wanted,generation->symbols,generation->symbol_count,sizeof(*symbol),source_symbol_compare);
        uint32_t start=owner->has_source_owner_span?owner->source_owner_start:cell->source_offset;
        if(!symbol||symbol->origin!=1||symbol->section!=cell->section_index||symbol->offset!=start){complete=0;symbol=NULL;}
      }
    }
    if((n&&json_builder_append(b,","))||json_builder_appendf(b,
        "{\"section\":%u,\"offset\":%u,\"size\":%u,\"state\":\"%s\",\"uses\":[",cell->section_index,cell->source_offset,cell->source_size,complete?"complete":"unknown"))return -1;
    if(symbol&&json_builder_appendf(b,"{\"field\":0,\"symbol\":%zu}",(size_t)(symbol-generation->symbols)))return -1;
    if(json_builder_append(b,"]}"))return -1;
  }
  return json_builder_append(b,"]}");
}

static int source_bindings_json(JsonBuilder *b,const M68kAcceptedSourceGeneration *g) {
  if(json_builder_append(b,",\"source_bindings\":{\"schema\":\"native-source-bindings-v1\",\"rows\":["))return -1;
  size_t written=0;
  for(size_t n=0;n<g->symbol_count;++n) {
    const M68kAcceptedSourceSymbol *s=g->symbols+n;
    const M68kAcceptedSourceSymbol *owner=source_scope_owner(s,g->symbols,g->symbol_count);
    int include=s->origin==2&&s->declaration_kind==M68K_RENDER_PLANNED_DECLARATION_INCLUDE;
    if(!owner&&!include)continue;
    if((written++&&json_builder_append(b,","))||json_builder_appendf(b,"{\"symbol\":%zu,\"kind\":\"%s\"",n,include?"include":"local"))return -1;
    if(owner&&json_builder_appendf(b,",\"owner_symbol\":%zu",(size_t)(owner-g->symbols)))return -1;
    if(json_builder_append(b,"}"))return -1;
  }
  return json_builder_append(b,"]}");
}

static int source_generation_json_append(JsonBuilder *b,const M68kAcceptedSourceGeneration *generation,
    const M68kRenderPlan *identifiers,const SourceInstructionOwnership *ownership) {
  if(!generation||!b||!generation->owned_domains||generation->state==M68K_SOURCE_OUTPUT_UNKNOWN)return -1;
  M68kAcceptedSourceGlobals g=generation->globals;
  const M68kRenderPlannedExpression *e=g.expressions;
  const M68kRenderPlannedDeclaration *d=g.declarations;
  const M68kRenderPlannedLabel *l=g.labels;
  const M68kAcceptedInstructionDefinition *ins=generation->instructions;
  const M68kAcceptedSourceSymbol *symbols=generation->symbols;
  const M68kAcceptedSourceSymbolUse *uses=generation->uses;
  size_t ni=generation->instruction_count,ns=generation->symbol_count,nu=generation->use_count;
  if(json_builder_append(b,"{\"symbols\":["))goto done;
  for(size_t i=0;i<ns;++i){const M68kAcceptedSourceSymbol *s=symbols+i;
    if((i&&json_builder_append(b,","))||json_builder_appendf(b,"{\"origin\":%u,\"section\":%u,\"offset\":%u,\"declaration_kind\":%u,\"declaration_ordinal\":%u,\"name\":",s->origin,s->section,s->offset,s->declaration_kind,s->declaration_ordinal)||json_builder_append_json_string(b,s->name)||json_builder_append(b,"}"))goto done;
  }
  if(json_builder_append(b,"],\"uses\":["))goto done;
  for(size_t i=0;i<nu;++i){const M68kAcceptedSourceSymbolUse *u=uses+i;
    if((i&&json_builder_append(b,","))||json_builder_appendf(b,"{\"kind\":%u,\"row\":%u,\"field\":%u,\"operand\":%u,\"symbol\":%u}",u->kind,u->row,u->field,u->operand,u->symbol))goto done;
  }
  M68kRenderPlan plan={0};plan.expressions=e;plan.expression_count=g.expression_count;
  plan.declarations=d;plan.declaration_count=g.declaration_count;plan.labels=l;plan.label_count=g.label_count;
  if(json_builder_append(b,"],\"globals\":")||global_definitions_json_append_mode(b,&plan,0)||json_builder_append(b,",\"instructions\":["))goto done;
  for(size_t i=0;i<ni;++i)if((i&&json_builder_append(b,","))||instruction_definition_json(b,ins+i))goto done;
  if(json_builder_append(b,"]"))goto done;
  if(identifiers) {
    if(identifiers->instruction_count!=ni || identifiers->label_count!=g.label_count ||
        json_builder_append(b,",\"instruction_identifiers\":["))goto done;
    for(size_t n=0;n<ni;++n)
      if((n && json_builder_append(b,",")) || identifier_instruction_json(b,identifiers->instructions+n))goto done;
    if(json_builder_append(b,"],\"label_identifiers\":["))goto done;
    for(size_t n=0;n<g.label_count;++n)
      if((n && json_builder_append(b,",")) || identifier_label_json(b,identifiers->labels+n))goto done;
    if(json_builder_append(b,"]"))goto done;
  }
  const M68kSourceBodySet *bodies=&generation->globals.source_bodies;
  if((generation->owned_domains&M68K_SOURCE_DOMAIN_BODIES) &&
      (json_builder_append(b,",") || source_bodies_json_append(b,bodies)))goto done;
  if(source_body_bindings_json(b,generation)||source_bindings_json(b,generation))goto done;
  size_t owned=generation->owned_array_bytes;
  size_t arrays=6+(bodies->count!=0)+(bodies->owner_count!=0)+(bodies->relocation_count!=0);
  if(json_builder_appendf(b,",\"work\":{\"owned_array_requested_bytes\":%zu,\"symbols\":%zu,\"uses\":%zu,\"arrays\":%zu",owned,ns,nu,arrays))goto done;
  if(ownership && json_builder_appendf(b,",\"instruction_array_clone_bytes\":%zu,\"instruction_array_adopted\":%d,\"instruction_array_owned_bytes\":%zu",
      ownership->copied_bytes,ownership->adopted,(ni?ni:1)*sizeof(*ins)))goto done;
  if((generation->owned_domains&M68K_SOURCE_DOMAIN_BODIES) && json_builder_appendf(b,
      ",\"body_cells\":%zu,\"body_owner_rows\":%zu,\"body_relocation_rows\":%zu,\"body_array_owned_bytes\":%zu,\"body_snapshot_copy_bytes\":%zu",
      bodies->count,bodies->owner_count,bodies->relocation_count,m68k_source_bodies_owned_bytes(bodies),m68k_source_bodies_owned_bytes(bodies)))goto done;
  if(json_builder_append(b,"}}"))goto done;
  return 0;
 done:return -1;
}

int m68k_render_source_generation_json_append_v2(JsonBuilder *b,const M68kAcceptedSourceGeneration *generation) {
  return source_generation_json_append(b,generation,NULL,NULL);
}
static int source_generation_json_alloc(const M68kAcceptedSourceGeneration *generation,
    const M68kRenderPlan *identifiers,char **out,const SourceInstructionOwnership *ownership) {
  if(!out)return -1;
  *out=NULL;JsonBuilder b={0};int status=-1;
  if(!json_builder_create(&b) && !source_generation_json_append(&b,generation,identifiers,ownership)) {
    *out=json_builder_build(&b);status=*out?0:-1;
  }
  json_builder_destroy(&b);return status;
}

int m68k_render_source_generation_json_alloc_v2(const M68kAcceptedSourceGeneration *generation,char **out) {
  return source_generation_json_alloc(generation,NULL,out,NULL);
}

/* A body class proof over the SAME typed program consumed by the emitter.
 * No text scan or second decoder. This says only that the requested byte unit
 * has no hidden source-name slots; ownership/old coverage are publisher duties. */
int m68k_render_source_numeric_body_contract_v2(const M68kAcceptedSourceProgram *p,uint32_t start,uint32_t size) {
  if(!p || !size || size>UINT32_MAX-start || p->globals.runtime_alias_count || p->semantic_use_count)return -1;
  int found=0;
  for(size_t n=0;n<p->unit_count;n++) {
    const M68kAcceptedSourceUnit *u=p->units+n;
    if(u->source_offset!=start || u->source_size!=size)continue;
    if(u->kind!=7 || u->owner || u->comment)return -1;
    ++found;
  }
  if(found!=1)return -1;
  for(size_t n=0;n<p->globals.expression_count;n++) {
    const M68kRenderPlannedExpression *e=p->globals.expressions+n;
    if(e->source_section_index==0 && e->source_offset>=start && e->source_offset-start<size)return -1;
  }
  return 0;
}

/* Full and selected producers hand their actual typed plan to one capture.
 * No source JSON or whole candidate is reconstructed in this handoff. */
int m68k_render_source_plan_generation_json_alloc_v2(const M68kObject *object,const M68kRenderPlan *p,
    int named_metadata,char **out) {
  if(!object || !p || !out || p->instruction_count>SIZE_MAX/sizeof(M68kAcceptedInstructionDefinition))return -1;
  *out=NULL;int rc=-1;
  M68kAcceptedInstructionDefinition *instructions=calloc(p->instruction_count?p->instruction_count:1,sizeof(*instructions));
  if(!instructions)return -1;
  for(size_t n=0;n<p->instruction_count;++n) {
    const M68kRenderPlannedInstruction *row=p->instructions+n;
    if(row->source_section_index>=object->section_count)goto done;
    const M68kSection *source=object->sections+row->source_section_index;
    M68kDecodeSectionIR section={0};section.section_index=row->source_section_index;section.data=source->data;section.size=source->data_size;
    if(!m68k_render_instruction_definition_extract(&section,row,instructions+n))goto done;
  }
  M68kAcceptedSourceGlobals globals={p->expressions,p->expression_count,p->declarations,p->declaration_count,
    p->labels,p->label_count,p->runtime_aliases,p->runtime_alias_count};
  globals.source_bodies=p->source_bodies;
  M68kAcceptedSourceGeneration generation={0};
  SourceInstructionOwnership ownership={.take=&instructions};
  if(!source_generation_create(&globals,instructions,p->instruction_count,M68K_SOURCE_DOMAIN_ALL,NULL,&generation,&ownership)) {
    rc=source_generation_json_alloc(&generation,named_metadata?p:NULL,out,&ownership);
    m68k_render_source_generation_destroy_v2(&generation);
  }
done:free(instructions);return rc;
}
