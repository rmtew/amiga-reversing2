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
