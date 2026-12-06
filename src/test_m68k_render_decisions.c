#include "m68k_c_unit_test.h"
#include "m68k_render_ir.h"
#include "m68k_ir_codec.h"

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

int m68k_c_render_decision_tests(void) {
  static const M68kCTestCase cases[] = {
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
