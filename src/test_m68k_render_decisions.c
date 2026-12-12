#include "m68k_c_unit_test.h"
#include "m68k_render_ir.h"
#include "m68k_ir_codec.h"
#include <stdlib.h>

/* These call the consumption side with no object, lookup, policy, fact IR,
 * source analysis, or discovery artifact. The ordinary renderer calls the
 * same function after planning, so these do not introduce a second emitter. */
static int emit_fixture(const uint8_t *bytes, size_t size, M68kRenderPlannedInstruction *instruction,
    uint32_t section_index, uint32_t anchor_count, const char *anchor_comment,
    M68kRenderIRPreview *preview) {
  M68kDecodeSectionIR section;
  M68kAcceptedInstructionEmission decision;
  memset(&section, 0, sizeof(section));
  section.section_index = section_index;
  section.data = bytes;
  section.size = (uint32_t)size;
  decision.instruction = instruction;
  decision.anchor_count = anchor_count;
  decision.anchor_comment = anchor_comment;
  m68k_render_ir_preview_init(preview);
  preview->collect_asm_source_text = 1U;
  if (m68k_render_plan_row_builder_begin(&preview->asm_source_row_builder,
      &preview->asm_source_rows, M68K_RENDER_PLAN_ROW_INSTRUCTION, 0U)) return 0;
  return m68k_render_ir_emit_accepted_instruction(preview, &section, &decision, NULL);
}

static void plan_fixture(M68kRenderPlannedInstruction *instruction, const uint8_t *bytes, size_t size) {
  memset(instruction, 0, sizeof(*instruction));
  instruction->instruction = m68k_ir_decode_one(bytes, size, M68K_ASM_CPU_68000, m68k_diag_sink(NULL));
  instruction->render_instruction = instruction->instruction;
}

static int test_accepted_instruction_formats_without_analysis(void) {
  const uint8_t bytes[] = {0x30, 0x3C, 0, 1};
  M68kRenderPlannedInstruction instruction;
  M68kRenderIRPreview preview;
  M68kRenderPlanRow *row;
  M68kRenderPolicy policy;
  M68kIrRenderResult rendered;
  char expected[1024];
  plan_fixture(&instruction, bytes, sizeof(bytes));
  strcpy(instruction.comment, "accepted field meaning");
  m68k_render_policy_init_default(&policy);
  rendered = m68k_ir_render_one_at_with_policy(&instruction.render_instruction, 0U, &policy, m68k_diag_sink(NULL));
  snprintf(expected, sizeof(expected), "\t%s\t; accepted field meaning; retained relocation\n", rendered.text);
  M68K_C_ASSERT_INT(1, emit_fixture(bytes, sizeof(bytes), &instruction, 0U, 2U, "retained relocation", &preview));
  M68K_C_ASSERT_INT(0, m68k_render_plan_row_builder_commit(&preview.asm_source_row_builder, &row));
  M68K_C_ASSERT_STR(expected, row->text);
  M68K_C_ASSERT_U32(2U, preview.asm_source_lossy_numeric_hunk_relocations);
  M68K_C_ASSERT_U32(1U, preview.asm_source_symbolic_instructions);
  M68K_C_ASSERT_U32(0U, preview.asm_source_instruction_byte_mismatches);
  m68k_render_ir_preview_destroy(&preview);
  return 0;
}

static int test_accepted_instruction_rejects_source_and_binding_mismatch(void) {
  uint8_t bytes[] = {0x30, 0x3C, 0, 1};
  M68kRenderPlannedInstruction instruction;
  M68kRenderIRPreview preview;
  plan_fixture(&instruction, bytes, sizeof(bytes));
  bytes[3] = 2;
  M68K_C_ASSERT_INT(0, emit_fixture(bytes, sizeof(bytes), &instruction, 0U, 0U, NULL, &preview));
  M68K_C_ASSERT_U32(1U, preview.asm_source_instruction_byte_mismatches);
  m68k_render_ir_preview_destroy(&preview);
  bytes[3] = 1;
  /* The encoding IR still matches, but a stale decorated operand does not. */
  const uint8_t other[] = {0x30, 0x3C, 0, 3};
  instruction.render_instruction = m68k_ir_decode_one(other, sizeof(other), M68K_ASM_CPU_68000, m68k_diag_sink(NULL));
  M68K_C_ASSERT_INT(0, emit_fixture(bytes, sizeof(bytes), &instruction, 0U, 0U, NULL, &preview));
  M68K_C_ASSERT_U32(1U, preview.asm_source_instruction_byte_mismatches);
  m68k_render_ir_preview_destroy(&preview);
  return 0;
}

static int test_accepted_instruction_rejects_wrong_owner_extent_and_annotation(void) {
  const uint8_t bytes[] = {0x30, 0x3C, 0, 1};
  M68kRenderPlannedInstruction instruction;
  M68kRenderIRPreview preview;
  plan_fixture(&instruction, bytes, sizeof(bytes));
  M68K_C_ASSERT_INT(0, emit_fixture(bytes, sizeof(bytes), &instruction, 1U, 0U, NULL, &preview));
  m68k_render_ir_preview_destroy(&preview);
  M68K_C_ASSERT_INT(0, emit_fixture(bytes, 3U, &instruction, 0U, 0U, NULL, &preview));
  m68k_render_ir_preview_destroy(&preview);
  M68K_C_ASSERT_INT(0, emit_fixture(bytes, sizeof(bytes), &instruction, 0U, 1U, NULL, &preview));
  m68k_render_ir_preview_destroy(&preview);
  instruction.source_offset = UINT32_MAX;
  M68K_C_ASSERT_INT(0, emit_fixture(bytes, sizeof(bytes), &instruction, 0U, 0U, NULL, &preview));
  m68k_render_ir_preview_destroy(&preview);
  return 0;
}

static int test_accepted_noncanonical_encoding_remains_source_bound(void) {
  const uint8_t bytes[] = {0x10, 0x3C, 0x12, 0x01};
  M68kRenderPlannedInstruction instruction;
  M68kRenderIRPreview preview;
  M68kRenderPlanRow *row;
  plan_fixture(&instruction, bytes, sizeof(bytes));
  instruction.has_noncanonical_byte_immediate = 1U;
  M68K_C_ASSERT_INT(1, emit_fixture(bytes, sizeof(bytes), &instruction, 0U, 0U, NULL, &preview));
  M68K_C_ASSERT_INT(0, m68k_render_plan_row_builder_commit(&preview.asm_source_row_builder, &row));
  M68K_C_ASSERT_STR("\tdc.w $103C,$1201\t; non-canonical byte-immediate encoding\n", row->text);
  m68k_render_ir_preview_destroy(&preview);
  return 0;
}

static int test_accepted_literals_use_original_source_and_existing_spelling(void) {
  const uint8_t bytes[] = {0x41, 0x42, 0, 0xFF};
  const char *expected[] = {
    "\tdc.b $41,$42,$00,$FF\t; leaf\n",
    "\tdc.w $4142,$00FF\t; leaf\n",
    "\tdc.l $414200FF\t; leaf\n",
    "\tdc.b \"AB\",$00,$FF\t; leaf\n",
    "\tdc.b %01000001,%01000010,%00000000,%11111111\t; leaf\n",
    "\tdc.b 'A','B',$00,$FF\t; leaf\n",
    "\tdc.b $41,\"B\",$00,$FF\t; leaf\n"
  };
  M68kDecodeSectionIR section;
  memset(&section, 0, sizeof(section));
  section.data = bytes; section.size = sizeof(bytes);
  for (uint8_t kind = 1U; kind <= 7U; ++kind) {
    M68kRenderIRPreview preview;
    M68kRenderPlanRow *row;
    M68kAcceptedLiteralEmission decision = {0U, 0U, sizeof(bytes), kind, "leaf"};
    m68k_render_ir_preview_init(&preview);
    preview.collect_asm_source_text = 1U;
    M68K_C_ASSERT_INT(0, m68k_render_plan_row_builder_begin(&preview.asm_source_row_builder,
      &preview.asm_source_rows, M68K_RENDER_PLAN_ROW_DATA, 0U));
    M68K_C_ASSERT_INT(1, m68k_render_ir_emit_accepted_literal(&preview, &section, &decision));
    M68K_C_ASSERT_INT(0, m68k_render_plan_row_builder_commit(&preview.asm_source_row_builder, &row));
    M68K_C_ASSERT_STR(expected[kind - 1U], row->text);
    m68k_render_ir_preview_destroy(&preview);
  }
  return 0;
}

static int test_accepted_literals_reject_wrong_owner_span_and_kind(void) {
  const uint8_t bytes[] = {0x41, 0x42, 0, 0xFF};
  M68kDecodeSectionIR section;
  M68kRenderIRPreview preview;
  M68kAcceptedLiteralEmission decision = {1U, 0U, sizeof(bytes), M68K_LITERAL_EMIT_BYTES, NULL};
  memset(&section, 0, sizeof(section));
  section.data = bytes; section.size = sizeof(bytes);
  m68k_render_ir_preview_init(&preview);
  M68K_C_ASSERT_INT(0, m68k_render_ir_emit_accepted_literal(&preview, &section, &decision));
  decision.source_section_index = 0U;
  decision.source_offset = UINT32_MAX;
  M68K_C_ASSERT_INT(0, m68k_render_ir_emit_accepted_literal(&preview, &section, &decision));
  decision.source_offset = 1U;
  M68K_C_ASSERT_INT(0, m68k_render_ir_emit_accepted_literal(&preview, &section, &decision));
  decision.source_offset = 0U; decision.kind = 255U;
  M68K_C_ASSERT_INT(0, m68k_render_ir_emit_accepted_literal(&preview, &section, &decision));
  M68K_C_ASSERT_U32(0U, preview.asm_source_bytes);
  m68k_render_ir_preview_destroy(&preview);
  return 0;
}

static int test_accepted_layout_preserves_fields_aliases_and_extent(void) {
  M68kBaseLayoutSlot slots[3];
  M68kBaseLayoutGroup group;
  M68kRenderIRPreview preview;
  M68kRenderPlanRow *row;
  memset(slots, 0, sizeof(slots)); memset(&group, 0, sizeof(group));
  slots[0].size = 2; strcpy(slots[0].name, "first");
  slots[1].displacement = 2; slots[1].size = 4; strcpy(slots[1].name, "second");
  slots[2].size = 1; slots[2].alias = 1U; strcpy(slots[2].name, "firstByte");
  group.end_index = 3U; group.sizeof_value = 8; strcpy(group.sizeof_symbol, "Fixture_SIZEOF");
  M68kAcceptedBaseLayoutEmission decision = {slots, 3U, &group, 1U, 0, 0, 0U, 0U};
  m68k_render_ir_preview_init(&preview);
  preview.collect_asm_source_text = 1U;
  M68K_C_ASSERT_INT(0, m68k_render_plan_row_builder_begin(&preview.asm_source_row_builder,
    &preview.asm_source_rows, M68K_RENDER_PLAN_ROW_RSSET, 0U));
  M68K_C_ASSERT_INT(1, m68k_render_ir_emit_accepted_base_layout(&preview, &decision));
  M68K_C_ASSERT_INT(0, m68k_render_plan_row_builder_commit(&preview.asm_source_row_builder, &row));
  M68K_C_ASSERT_STR("    RSSET 0\nfirst RS.W 1\nsecond RS.L 1\n    RSSET $0000\nfirstByte RS.B 1\n"
    "    RSSET $0006\n    RS.B 2\nFixture_SIZEOF EQU __RS\n\n", row->text);
  m68k_render_ir_preview_destroy(&preview);
  return 0;
}

static int test_accepted_layout_rejects_missing_or_overlapping_groups(void) {
  M68kBaseLayoutSlot slots[2]; M68kBaseLayoutGroup groups[2];
  M68kRenderIRPreview preview;
  memset(slots, 0, sizeof(slots)); memset(groups, 0, sizeof(groups));
  slots[0].size = slots[1].size = 2;
  groups[0].end_index = 1U;
  M68kAcceptedBaseLayoutEmission decision = {slots, 2U, groups, 1U, 0, 0, 0U, 0U};
  m68k_render_ir_preview_init(&preview);
  M68K_C_ASSERT_INT(0, m68k_render_ir_emit_accepted_base_layout(&preview, &decision));
  groups[1].end_index = 2U; decision.group_count = 2U;
  M68K_C_ASSERT_INT(0, m68k_render_ir_emit_accepted_base_layout(&preview, &decision));
  M68K_C_ASSERT_U32(0U, preview.asm_source_bytes);
  m68k_render_ir_preview_destroy(&preview);
  return 0;
}

static int test_accepted_label_preserves_storage_runtime_and_record_annotation(void) {
  M68kRenderIRPreview preview;
  M68kRenderPlanRow *row;
  M68kRenderPlannedLabel label;
  M68kAcceptedLabelEmission decision;
  uint32_t pc = 0U;
  memset(&label, 0, sizeof(label)); memset(&decision, 0, sizeof(decision));
  label.source_offset = 4U; label.runtime_address = 0x1004U;
  label.has_storage_label = label.has_runtime_address = 1U;
  strcpy(label.name, "rows"); strcpy(label.storage_name, "rows_storage");
  decision.label = &label; decision.record_name = "Record";
  decision.record_count = 3U; decision.annotation_kind = M68K_LABEL_ANNOTATION_ARRAY;
  m68k_render_ir_preview_init(&preview); preview.collect_asm_source_text = 1U;
  M68K_C_ASSERT_INT(0, m68k_render_plan_row_builder_begin(&preview.asm_source_row_builder,
    &preview.asm_source_rows, M68K_RENDER_PLAN_ROW_LABEL, 0U));
  M68K_C_ASSERT_INT(1, m68k_render_ir_emit_accepted_label(&preview, &decision, &pc));
  M68K_C_ASSERT_INT(0, m68k_render_plan_row_builder_commit(&preview.asm_source_row_builder, &row));
  M68K_C_ASSERT_STR("    ORG $4\nrows_storage:\n    ORG $1004\nrows:\t; ARRAY Record[3]\n", row->text);
  M68K_C_ASSERT_U32(0x1004U, pc);
  M68K_C_ASSERT_U32(10U, row->label_line_mask);
  M68K_C_ASSERT_U32(5U, row->directive_line_mask);
  m68k_render_ir_preview_destroy(&preview);
  return 0;
}

static int test_accepted_label_restores_logical_pc_after_explicit_runtime_alias(void) {
  M68kRenderIRPreview preview;
  M68kRenderPlanRow *row;
  M68kRenderPlannedLabel label;
  M68kRenderPlannedRuntimeAlias alias;
  M68kAcceptedLabelEmission decision;
  uint32_t pc = 0U;
  memset(&label, 0, sizeof(label)); memset(&alias, 0, sizeof(alias)); memset(&decision, 0, sizeof(decision));
  label.source_offset = alias.source_offset = 4U;
  label.has_runtime_address = 1U; label.runtime_address = 0x1004U;
  alias.runtime_address = 0x2004U;
  strcpy(label.name, "rows"); strcpy(alias.name, "otherView");
  decision.label = &label; decision.desired_logical_pc = 0x1004U;
  decision.logical_pc_is_runtime = 1U;
  m68k_render_ir_preview_init(&preview); preview.collect_asm_source_text = 1U;
  M68K_C_ASSERT_INT(0, m68k_render_plan_append_runtime_alias(&preview.asm_source_plan, &alias));
  M68K_C_ASSERT_INT(0, m68k_render_plan_row_builder_begin(&preview.asm_source_row_builder,
    &preview.asm_source_rows, M68K_RENDER_PLAN_ROW_LABEL, 0U));
  M68K_C_ASSERT_INT(1, m68k_render_ir_emit_accepted_label(&preview, &decision, &pc));
  M68K_C_ASSERT_INT(0, m68k_render_plan_row_builder_commit(&preview.asm_source_row_builder, &row));
  M68K_C_ASSERT_STR("    ORG $1004\n    ORG $2004\notherView:\n    ORG $1004\nrows:\n", row->text);
  M68K_C_ASSERT_U32(0x1004U, pc);
  m68k_render_ir_preview_destroy(&preview);
  return 0;
}

static int test_accepted_label_refuses_incomplete_annotation_before_emitting(void) {
  M68kRenderIRPreview preview;
  M68kRenderPlannedLabel label;
  M68kAcceptedLabelEmission decision;
  memset(&label, 0, sizeof(label)); memset(&decision, 0, sizeof(decision));
  strcpy(label.name, "rows"); decision.label = &label;
  decision.annotation_kind = M68K_LABEL_ANNOTATION_ARRAY;
  decision.record_name = "Record";
  m68k_render_ir_preview_init(&preview);
  M68K_C_ASSERT_INT(0, m68k_render_ir_emit_accepted_label(&preview, &decision, NULL));
  M68K_C_ASSERT_U32(0U, preview.asm_source_bytes);
  m68k_render_ir_preview_destroy(&preview);
  return 0;
}

static int test_instruction_definition_redecodes_source_and_preserves_typed_binding(void) {
  const uint8_t bytes[] = {0x30, 0x28, 0, 0x1A};
  M68kDecodeSectionIR section;
  M68kRenderPlannedInstruction original, restored;
  M68kAcceptedInstructionDefinition definition;
  M68kRenderIRPreview preview;
  M68kRenderPlanRow *row;
  memset(&section, 0, sizeof(section)); section.data = bytes; section.size = sizeof(bytes);
  plan_fixture(&original, bytes, sizeof(bytes));
  original.instruction.operands[0].symbol_ref.has_name = 1U;
  strcpy(original.instruction.operands[0].symbol_ref.name, "Voice_period");
  original.render_instruction = original.instruction;
  original.rendered_operand_symbol_mask = 1U;
  strcpy(original.comment, "accepted period field");
  M68K_C_ASSERT_INT(1, m68k_render_instruction_definition_extract(&section, &original, &definition));
  M68K_C_ASSERT_STR("Voice_period", definition.encoding_operands[0].symbol_ref.name);
  /* No retained instruction/arena is needed to consume the definition. */
  memset(&original, 0xA5, sizeof(original));
  M68K_C_ASSERT_INT(1, m68k_render_instruction_definition_materialize(&section, &definition, &restored));
  M68K_C_ASSERT_INT(1, emit_fixture(bytes, sizeof(bytes), &restored, 0U, 0U, NULL, &preview));
  M68K_C_ASSERT_INT(0, m68k_render_plan_row_builder_commit(&preview.asm_source_row_builder, &row));
  M68K_C_ASSERT(strstr(row->text, "Voice_period(a0),d0") != NULL);
  M68K_C_ASSERT(strstr(row->text, "; accepted period field") != NULL);
  m68k_render_ir_preview_destroy(&preview);
  return 0;
}

static int test_instruction_definition_refuses_unrepresented_transformation(void) {
  const uint8_t bytes[] = {0x30, 0x28, 0, 0x1A}, other[] = {0x32, 0x28, 0, 0x1A};
  M68kDecodeSectionIR section;
  M68kRenderPlannedInstruction original;
  M68kAcceptedInstructionDefinition definition;
  memset(&section, 0, sizeof(section)); section.data = bytes; section.size = sizeof(bytes);
  plan_fixture(&original, bytes, sizeof(bytes));
  original.render_instruction = m68k_ir_decode_one(other, sizeof(other), M68K_ASM_CPU_68000, m68k_diag_sink(NULL));
  M68K_C_ASSERT_INT(0, m68k_render_instruction_definition_extract(&section, &original, &definition));
  original.render_instruction = original.instruction;
  original.has_bootstrap_variant = 1U;
  M68K_C_ASSERT_INT(0, m68k_render_instruction_definition_extract(&section, &original, &definition));
  original.has_bootstrap_variant = 0U; original.address_frame_active = 1U;
  M68K_C_ASSERT_INT(0, m68k_render_instruction_definition_extract(&section, &original, &definition));
  return 0;
}

static int test_instruction_definition_refuses_wrong_shape_and_unterminated_binding(void) {
  const uint8_t bytes[] = {0x30, 0x28, 0, 0x1A};
  M68kDecodeSectionIR section;
  M68kRenderPlannedInstruction original, restored;
  M68kAcceptedInstructionDefinition definition;
  memset(&section, 0, sizeof(section)); section.data = bytes; section.size = sizeof(bytes);
  plan_fixture(&original, bytes, sizeof(bytes));
  M68K_C_ASSERT_INT(1, m68k_render_instruction_definition_extract(&section, &original, &definition));
  definition.source_section_index = 1U;
  M68K_C_ASSERT_INT(0, m68k_render_instruction_definition_materialize(&section, &definition, &restored));
  definition.source_section_index = 0U; definition.source_size = 3U;
  M68K_C_ASSERT_INT(0, m68k_render_instruction_definition_materialize(&section, &definition, &restored));
  definition.source_size = sizeof(bytes); definition.encoding_operand_count = 4U;
  M68K_C_ASSERT_INT(0, m68k_render_instruction_definition_materialize(&section, &definition, &restored));
  definition.encoding_operand_count = (uint8_t)original.instruction.operand_count;
  memset(definition.encoding_operands[0].symbol_ref.name, 'A', sizeof(definition.encoding_operands[0].symbol_ref.name));
  M68K_C_ASSERT_INT(0, m68k_render_instruction_definition_materialize(&section, &definition, &restored));
  return 0;
}

static int test_accepted_tables_consume_only_frozen_expressions_and_source(void) {
  const uint8_t bytes[] = {0, 0, 0, 4};
  M68kDecodeSectionIR section;
  memset(&section, 0, sizeof(section)); section.data = bytes; section.size = sizeof(bytes);
  const char *expected[] = {
    "\tdc.l destination\t; table\n",
    "\tdc.w destination-origin,$0004\t; table\n",
    "\tdc.w destination-origin\t; table\n\tdc.w $0004\n"
  };
  for (uint8_t kind = 1U; kind <= 3U; ++kind) {
    M68kRenderIRPreview preview;
    M68kRenderPlannedExpression expression;
    M68kRenderPlanRow *row;
    M68kAcceptedTableEmission decision = {0U, 0U, sizeof(bytes), kind, "table"};
    memset(&expression, 0, sizeof(expression));
    expression.operand_index = UINT32_MAX;
    expression.outcome = M68K_RENDER_PLANNED_EXPRESSION_SYMBOLIC;
    expression.kind = kind == 1U ? M68K_RENDER_PLANNED_EXPRESSION_TABLE_ENTRY : M68K_RENDER_PLANNED_EXPRESSION_RELATIVE;
    strcpy(expression.target_symbol, "destination"); expression.has_target = 1U;
    if (kind == 1U) strcpy(expression.expression, "destination");
    else {
      strcpy(expression.base_symbol, "origin"); expression.has_base_target = 1U;
      strcpy(expression.expression, kind == 2U ? "destination-origin,$0004" : "destination-origin");
      expression.has_relative_key = (uint8_t)(kind == 2U);
    }
    m68k_render_ir_preview_init(&preview); preview.collect_asm_source_text = 1U;
    M68K_C_ASSERT_INT(0, m68k_render_plan_append_expression(&preview.asm_source_plan, &expression));
    M68K_C_ASSERT_INT(0, m68k_render_plan_row_builder_begin(&preview.asm_source_row_builder,
      &preview.asm_source_rows, M68K_RENDER_PLAN_ROW_DATA, 0U));
    M68K_C_ASSERT_INT(1, m68k_render_ir_emit_accepted_table(&preview, &section, &decision));
    M68K_C_ASSERT_INT(0, m68k_render_plan_row_builder_commit(&preview.asm_source_row_builder, &row));
    M68K_C_ASSERT_STR(expected[kind - 1U], row->text);
    m68k_render_ir_preview_destroy(&preview);
  }
  return 0;
}

static int test_accepted_table_refuses_owner_width_and_extent(void) {
  const uint8_t bytes[] = {0, 0, 0, 4};
  M68kDecodeSectionIR section;
  M68kRenderIRPreview preview;
  M68kAcceptedTableEmission decision = {1U, 0U, sizeof(bytes), M68K_TABLE_EMIT_ABSOLUTE_LONGS, NULL};
  memset(&section, 0, sizeof(section)); section.data = bytes; section.size = sizeof(bytes);
  m68k_render_ir_preview_init(&preview);
  M68K_C_ASSERT_INT(0, m68k_render_ir_emit_accepted_table(&preview, &section, &decision));
  decision.source_section_index = 0U; decision.source_size = 3U;
  M68K_C_ASSERT_INT(0, m68k_render_ir_emit_accepted_table(&preview, &section, &decision));
  decision.source_size = sizeof(bytes); decision.source_offset = 1U;
  M68K_C_ASSERT_INT(0, m68k_render_ir_emit_accepted_table(&preview, &section, &decision));
  decision.source_offset = 0U; decision.kind = 255U;
  M68K_C_ASSERT_INT(0, m68k_render_ir_emit_accepted_table(&preview, &section, &decision));
  M68K_C_ASSERT_U32(0U, preview.asm_source_bytes);
  m68k_render_ir_preview_destroy(&preview);
  return 0;
}

static int test_accepted_copper_command_uses_explicit_value_and_notes(void) {
  const uint8_t bytes[] = {0x01, 0x80, 0x01, 0x23};
  M68kDecodeSectionIR section;
  M68kRenderPlannedExpression expression;
  M68kRenderIRPreview preview;
  M68kRenderPlanRow *row;
  memset(&section, 0, sizeof(section)); section.data = bytes; section.size = sizeof(bytes);
  memset(&expression, 0, sizeof(expression));
  expression.kind = M68K_RENDER_PLANNED_EXPRESSION_EQUATE;
  expression.outcome = M68K_RENDER_PLANNED_EXPRESSION_SYMBOLIC;
  strcpy(expression.expression, "paletteEntry");
  M68kAcceptedCopperCommandEmission decision = {0U, 0U, &expression, "palette", "accepted colour"};
  m68k_render_ir_preview_init(&preview); preview.collect_asm_source_text = 1U;
  M68K_C_ASSERT_INT(0, m68k_render_plan_row_builder_begin(&preview.asm_source_row_builder,
    &preview.asm_source_rows, M68K_RENDER_PLAN_ROW_DATA, 0U));
  M68K_C_ASSERT_INT(1, m68k_render_ir_emit_accepted_copper_command(&preview, &section, &decision));
  M68K_C_ASSERT_INT(0, m68k_render_plan_row_builder_commit(&preview.asm_source_row_builder, &row));
  M68K_C_ASSERT_STR("\tdc.w $0180,paletteEntry\t; palette; accepted colour\n", row->text);
  m68k_render_ir_preview_destroy(&preview);
  return 0;
}

static int test_accepted_copper_register_symbol_preserves_complete_word(void) {
  const uint8_t bytes[][4] = {{0x00,0x0E,0x00,0x00}, {0x10,0x0E,0x00,0x00}};
  const char *expected[] = {"\tdc.w clxdat,$0000\n", "\tdc.w $100E,$0000\n"};
  for (unsigned i = 0U; i < 2U; ++i) {
    M68kDecodeSectionIR section;
    M68kRenderIRPreview preview;
    M68kRenderPlanRow *row;
    memset(&section, 0, sizeof(section)); section.data = bytes[i]; section.size = 4U;
    M68kAcceptedCopperCommandEmission decision = {0U,0U,NULL,NULL,NULL};
    m68k_render_ir_preview_init(&preview); preview.collect_asm_source_text = 1U;
    preview.platform_backend_kind = M68K_PLATFORM_BACKEND_AMIGA_HUNK;
    M68K_C_ASSERT_INT(0, m68k_render_plan_row_builder_begin(&preview.asm_source_row_builder,
      &preview.asm_source_rows, M68K_RENDER_PLAN_ROW_DATA, 0U));
    M68K_C_ASSERT_INT(1, m68k_render_ir_emit_accepted_copper_command(&preview, &section, &decision));
    M68K_C_ASSERT_INT(0, m68k_render_plan_row_builder_commit(&preview.asm_source_row_builder, &row));
    M68K_C_ASSERT_STR(expected[i], row->text);
    m68k_render_ir_preview_destroy(&preview);
  }
  return 0;
}

static int test_accepted_copper_command_refuses_wrong_source_or_binding(void) {
  const uint8_t bytes[] = {0x01, 0x80, 0x01, 0x23};
  M68kDecodeSectionIR section;
  M68kRenderPlannedExpression expression;
  M68kRenderIRPreview preview;
  memset(&section, 0, sizeof(section)); section.data = bytes; section.size = sizeof(bytes);
  memset(&expression, 0, sizeof(expression));
  expression.kind = M68K_RENDER_PLANNED_EXPRESSION_EQUATE;
  expression.outcome = M68K_RENDER_PLANNED_EXPRESSION_SYMBOLIC;
  expression.source_offset = 2U;
  M68kAcceptedCopperCommandEmission decision = {0U, 0U, &expression, NULL, NULL};
  m68k_render_ir_preview_init(&preview);
  M68K_C_ASSERT_INT(0, m68k_render_ir_emit_accepted_copper_command(&preview, &section, &decision));
  decision.value_expression = NULL; decision.source_offset = 1U;
  M68K_C_ASSERT_INT(0, m68k_render_ir_emit_accepted_copper_command(&preview, &section, &decision));
  decision.source_offset = 0U; decision.source_section_index = 1U;
  M68K_C_ASSERT_INT(0, m68k_render_ir_emit_accepted_copper_command(&preview, &section, &decision));
  M68K_C_ASSERT_U32(0U, preview.asm_source_bytes);
  m68k_render_ir_preview_destroy(&preview);
  return 0;
}

static int test_instruction_definition_derives_noncanonical_payload_from_source(void) {
  const uint8_t bytes[] = {0x10, 0x3C, 0x12, 0x01};
  M68kDecodeSectionIR section;
  M68kRenderPlannedInstruction original, restored;
  M68kAcceptedInstructionDefinition definition;
  M68kRenderIRPreview preview;
  M68kRenderPlanRow *row;
  memset(&section, 0, sizeof(section)); section.data = bytes; section.size = sizeof(bytes);
  plan_fixture(&original, bytes, sizeof(bytes));
  original.has_noncanonical_byte_immediate = (uint8_t)m68k_render_instruction_prepare_source_encoding(
    &original.instruction, bytes, sizeof(bytes));
  original.render_instruction = original.instruction;
  M68K_C_ASSERT_INT(1, m68k_render_instruction_definition_extract(&section, &original, &definition));
  memset(&original, 0xA5, sizeof(original));
  M68K_C_ASSERT_INT(1, m68k_render_instruction_definition_materialize(&section, &definition, &restored));
  M68K_C_ASSERT_U32(1U, restored.has_noncanonical_byte_immediate);
  M68K_C_ASSERT_INT(1, emit_fixture(bytes, sizeof(bytes), &restored, 0U, 0U, NULL, &preview));
  M68K_C_ASSERT_INT(0, m68k_render_plan_row_builder_commit(&preview.asm_source_row_builder, &row));
  M68K_C_ASSERT_STR("\tdc.w $103C,$1201\t; non-canonical byte-immediate encoding\n", row->text);
  m68k_render_ir_preview_destroy(&preview);
  return 0;
}


static int test_global_definitions_import_without_analysis_and_preserve_asset_dependencies(void) {
  uint32_t extents[] = {32};
  M68kRenderPlannedExpression expression = {0};
  expression.kind = M68K_RENDER_PLANNED_EXPRESSION_DATA_POINTER;
  expression.outcome = M68K_RENDER_PLANNED_EXPRESSION_SYMBOLIC;
  expression.source_offset = 4; expression.has_target = 1; expression.target_offset = 16;
  expression.pointer_width = 4; expression.requires_declaration = 1;
  strcpy(expression.expression, "sample"); strcpy(expression.target_symbol, "sample");
  M68kRenderPlannedDeclaration declaration = {0};
  declaration.kind = M68K_RENDER_PLANNED_DECLARATION_LABEL;
  declaration.has_source_target = 1; declaration.offset = 16;
  strcpy(declaration.name, "sample");
  M68kRenderPlannedLabel label = {0}; label.source_offset = 16; strcpy(label.name, "sample");
  M68kAcceptedSourceGlobals globals = {&expression, 1, &declaration, 1, &label, 1, NULL, 0};
  M68kRenderPlan plan; m68k_render_plan_init(&plan);
  M68K_C_ASSERT_INT(0, m68k_render_global_definitions_import(&globals, extents, 1, &plan));
  M68K_C_ASSERT_U32(1, plan.expression_count);
  M68K_C_ASSERT_U32(1, plan.declaration_count);
  M68K_C_ASSERT_U32(1, plan.label_count);
  M68K_C_ASSERT_U32(0, plan.row_count);
  M68K_C_ASSERT_STR("sample", plan.expressions[0].target_symbol);
  char *json = NULL;
  M68K_C_ASSERT_INT(0, m68k_render_global_definitions_json_alloc(&plan, &json));
  M68K_C_ASSERT(strstr(json, "target_offset") != NULL);
  M68K_C_ASSERT(strstr(json, "address_value_id") == NULL);
  M68K_C_ASSERT(strstr(json, "source_bytes") == NULL);
  M68K_C_ASSERT(strstr(json, "rows") == NULL);
  free(json); m68k_render_plan_destroy(&plan);
  return 0;
}

static int test_global_definitions_import_refuses_stale_graph_bounds_and_collisions_atomically(void) {
  uint32_t extents[] = {32};
  M68kRenderPlannedExpression e = {0};
  e.kind = M68K_RENDER_PLANNED_EXPRESSION_DATA_POINTER;
  e.outcome = M68K_RENDER_PLANNED_EXPRESSION_SYMBOLIC;
  M68kAcceptedSourceGlobals globals = {&e, 1, NULL, 0, NULL, 0, NULL, 0};
  M68kRenderPlan plan; m68k_render_plan_init(&plan);
  e.source_offset = 33;
  M68K_C_ASSERT_INT(-1, m68k_render_global_definitions_import(&globals, extents, 1, &plan));
  M68K_C_ASSERT_U32(0, plan.expression_count);
  e.source_offset = 0; e.address_value_id = 4;
  M68K_C_ASSERT_INT(-1, m68k_render_global_definitions_import(&globals, extents, 1, &plan));
  e.address_value_id = 0; memset(e.expression, 'x', sizeof(e.expression));
  M68K_C_ASSERT_INT(-1, m68k_render_global_definitions_import(&globals, extents, 1, &plan));
  memset(e.expression, 0, sizeof(e.expression));
  M68kRenderPlannedLabel labels[2] = {0};
  strcpy(labels[0].name, "first"); strcpy(labels[1].name, "different");
  globals.labels = labels; globals.label_count = 2;
  M68K_C_ASSERT_INT(-1, m68k_render_global_definitions_import(&globals, extents, 1, &plan));
  M68K_C_ASSERT_U32(0, plan.expression_count);
  M68K_C_ASSERT_U32(0, plan.label_count);
  m68k_render_plan_destroy(&plan);
  return 0;
}

int m68k_c_render_decision_tests(void) {
  static const M68kCTestCase cases[] = {
    {"global_definitions_import_without_analysis_and_preserve_asset_dependencies", test_global_definitions_import_without_analysis_and_preserve_asset_dependencies},
    {"global_definitions_import_refuses_stale_graph_bounds_and_collisions_atomically", test_global_definitions_import_refuses_stale_graph_bounds_and_collisions_atomically},
    {"instruction_definition_derives_noncanonical_payload_from_source", test_instruction_definition_derives_noncanonical_payload_from_source},
    {"accepted_copper_command_uses_explicit_value_and_notes", test_accepted_copper_command_uses_explicit_value_and_notes},
    {"accepted_copper_register_symbol_preserves_complete_word", test_accepted_copper_register_symbol_preserves_complete_word},
    {"accepted_copper_command_refuses_wrong_source_or_binding", test_accepted_copper_command_refuses_wrong_source_or_binding},
    {"accepted_tables_consume_only_frozen_expressions_and_source", test_accepted_tables_consume_only_frozen_expressions_and_source},
    {"accepted_table_refuses_owner_width_and_extent", test_accepted_table_refuses_owner_width_and_extent},
    {"instruction_definition_redecodes_source_and_preserves_typed_binding", test_instruction_definition_redecodes_source_and_preserves_typed_binding},
    {"instruction_definition_refuses_unrepresented_transformation", test_instruction_definition_refuses_unrepresented_transformation},
    {"instruction_definition_refuses_wrong_shape_and_unterminated_binding", test_instruction_definition_refuses_wrong_shape_and_unterminated_binding},
    {"accepted_label_preserves_storage_runtime_and_record_annotation", test_accepted_label_preserves_storage_runtime_and_record_annotation},
    {"accepted_label_restores_logical_pc_after_explicit_runtime_alias", test_accepted_label_restores_logical_pc_after_explicit_runtime_alias},
    {"accepted_label_refuses_incomplete_annotation_before_emitting", test_accepted_label_refuses_incomplete_annotation_before_emitting},
    {"accepted_layout_preserves_fields_aliases_and_extent", test_accepted_layout_preserves_fields_aliases_and_extent},
    {"accepted_layout_rejects_missing_or_overlapping_groups", test_accepted_layout_rejects_missing_or_overlapping_groups},
    {"accepted_literals_use_original_source_and_existing_spelling", test_accepted_literals_use_original_source_and_existing_spelling},
    {"accepted_literals_reject_wrong_owner_span_and_kind", test_accepted_literals_reject_wrong_owner_span_and_kind},
    {"accepted_instruction_formats_without_analysis", test_accepted_instruction_formats_without_analysis},
    {"accepted_instruction_rejects_source_and_binding_mismatch", test_accepted_instruction_rejects_source_and_binding_mismatch},
    {"accepted_instruction_rejects_wrong_owner_extent_and_annotation", test_accepted_instruction_rejects_wrong_owner_extent_and_annotation},
    {"accepted_noncanonical_encoding_remains_source_bound", test_accepted_noncanonical_encoding_remains_source_bound}
  };
  return m68k_c_test_run_suite("m68k_render_decisions", cases, sizeof(cases) / sizeof(cases[0]));
}
