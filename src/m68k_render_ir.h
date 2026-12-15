/* Ordered render-preview IR for facts_v2 analysis. */
#ifndef M68K_RENDER_IR_H
#define M68K_RENDER_IR_H

#include "m68k_decode_ir.h"
#include "m68k_fact_ir.h"
#include "m68k_render_plan.h"
#include "m68k_source_export.h"
#include "m68k_memory_layout.h"

#include <stddef.h>
#include <stdint.h>

typedef struct Arena Arena;
typedef struct M68kAnalysisPolicy M68kAnalysisPolicy;
typedef struct M68kRenderEvidenceIR M68kRenderEvidenceIR;
typedef struct M68kSourceAnalysisIR M68kSourceAnalysisIR;
typedef struct M68kRenderIRPreview M68kRenderIRPreview;

typedef enum M68kRenderSourceSelectionKind {
  M68K_SOURCE_SELECTION_INSTRUCTION = 1,
  M68K_SOURCE_SELECTION_PLATFORM_OPCODE = 2,
  M68K_SOURCE_SELECTION_RELOCATION_ANCHOR = 3,
  M68K_SOURCE_SELECTION_RELOCATION = 4,
  M68K_SOURCE_SELECTION_STRUCTURED_DATA = 5,
  M68K_SOURCE_SELECTION_STRING = 6,
  M68K_SOURCE_SELECTION_BYTES = 7,
  M68K_SOURCE_SELECTION_RESERVE = 8
} M68kRenderSourceSelectionKind;

/* An admitted statement boundary, not a generated row or byte payload.
 * Borrowed source/semantic context is valid only during the callback. No
 * pointer, arena identity, source text or payload is a checkpoint field. */
typedef struct M68kRenderSourceSelection {
  uint32_t section_index, source_offset, source_size;
  uint8_t kind;
  const M68kAnalysisStructuredDataItem *structured_owner;
  const M68kFact *relocation;
  const M68kDecodeSectionIR *source_section;
  const M68kRenderPlannedInstruction *instruction;
} M68kRenderSourceSelection;
/* Admission-only semantic record; not a complete export checkpoint. */
/* Internal consumers append to their operation-owned result. Failure may leave
 * a partial builder; destroy the whole operation, never publish that prefix. */
struct JsonBuilder;
int m68k_render_source_selection_json_append(struct JsonBuilder *,const M68kRenderSourceSelection *);
int m68k_render_global_definitions_json_append(struct JsonBuilder *,const M68kRenderPlan *);
int m68k_render_source_selection_json_alloc(const M68kRenderSourceSelection *selection, char **out_json);
/* Borrowed named semantic tables; no row text, solver graph, or native arena.
 * Import copies into the ordinary plan. This is deliberately not an analysis
 * artifact constructor or an admission bypass for changed definitions. */
typedef struct M68kAcceptedSourceGlobals {
  const M68kRenderPlannedExpression *expressions;
  size_t expression_count;
  const M68kRenderPlannedDeclaration *declarations;
  size_t declaration_count;
  const M68kRenderPlannedLabel *labels;
  size_t label_count;
  const M68kRenderPlannedRuntimeAlias *runtime_aliases;
  size_t runtime_alias_count;
  M68kSourceBodySet source_bodies;
} M68kAcceptedSourceGlobals;
int m68k_render_global_definitions_import(const M68kAcceptedSourceGlobals *definitions,
  const uint32_t *source_extents, size_t section_count, M68kRenderPlan *out_plan);
int m68k_render_source_owner_definitions_equal(const M68kAnalysisStructuredDataItem *,
  const M68kAnalysisStructuredDataItem *);
int m68k_render_source_presentation_json_alloc(const M68kRenderPlan *, const M68kSourceAnalysisIR *, uint8_t, char **);
int m68k_render_global_definitions_json_alloc(const M68kRenderPlan *plan, char **out_json);
typedef int (*M68kRenderSourceSelectionSink)(const M68kRenderSourceSelection *, void *);

typedef int (*M68kRenderIRPreparedSink)(M68kRenderIRPreview *preview, void *user);

struct M68kRenderIRPreview {
  uint32_t statement_count;
  uint32_t label_statement_count;
  uint32_t instruction_statement_count;
  uint32_t data_statement_count;
  double lookup_seconds;
  double header_seconds;
  double walk_seconds;
  double footer_seconds;
  uint64_t structural_hash;
  uint64_t text_hash;
  uint32_t text_bytes;
  uint64_t asm_source_hash;
  uint32_t asm_source_bytes;
  uint32_t asm_source_lines;
  /* Output spelling only; planned symbols retain canonical owner\\.name IDs. */
  char asm_lexical_scope[64];
  char asm_lexical_quote;
  uint8_t asm_lexical_comment;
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
  uint32_t asm_source_lossy_numeric_hunk_relocations;
  uint32_t asm_source_instruction_render_failures;
  uint32_t asm_source_instruction_byte_mismatches;
  uint32_t asm_source_instruction_relocation_failures;
  M68kSourceExportFailureKind asm_source_first_failure_kind;
  uint32_t asm_source_first_failure_section;
  uint32_t asm_source_first_failure_offset;
  uint32_t asm_source_first_failure_aux_offset;
  char *asm_source_text;
  size_t asm_source_text_capacity;
  /* Immutable rendering decisions, separate from temporary emitted rows. */
  M68kRenderPlan asm_source_plan;
  M68kRenderPlan asm_source_rows;
  M68kRenderPlanRowBuilder asm_source_row_builder;
  M68kRenderPlanRow transient_row;
  M68kRenderEvidenceIR *render_evidence;
  Arena *scratch_arena;
  uint32_t asm_source_body_start_byte;
  uint8_t platform_backend_kind;
  const M68kAnalysisPolicy *analysis_policy;
  uint8_t memory_layout_enabled;
  M68kResolvedMemoryLayout memory_layout;
  const M68kBootstrapContractIR *bootstrap_contract;
  uint8_t bootstrap_forward_disjoint;
  uint8_t bootstrap_source_helper;
  M68kRenderTransientRowSink transient_row_sink;
  void *transient_row_sink_user;
  M68kRenderIRPreparedSink prepared_sink;
  void *prepared_sink_user;
  uint8_t transient_row_live;
  uint8_t precomputing_planned_evidence;
  uint8_t planned_evidence_precomputed;
  uint8_t collect_asm_source_text;
  uint8_t collect_asm_source_hash;
  uint8_t asm_source_allocation_failed;
  uint32_t planned_evidence_next_order;
  M68kRenderSourceSelectionSink source_selection_sink;
  void *source_selection_sink_user;
  const M68kDecodeIR *source_selection_decode;
};

/* Portable instruction definitions retain accepted operand/reference spelling,
 * not the decoded opcode/immediate payload. Known-width decode is rebuilt from
 * authenticated original bytes. This is not a discovery or inference result
 * arena and contains no native pointers or encoded instruction bytes. */
typedef struct M68kAcceptedOperandDecoration {
  uint8_t operand_kind;
  uint8_t manual_representation_style_id;
  M68kSymbolRefIR symbol_ref;
} M68kAcceptedOperandDecoration;

typedef struct M68kAcceptedInstructionDefinition {
  uint32_t source_section_index;
  uint32_t source_offset;
  uint32_t source_size;
  uint8_t target_cpu;
  uint8_t encoding_operand_count;
  uint8_t display_operand_count;
  uint8_t symbol_access_count;
  M68kAcceptedOperandDecoration encoding_operands[4];
  M68kAcceptedOperandDecoration display_operands[4];
  M68kRenderPlannedSymbolAccess symbol_accesses[4];
  char comment[640];
} M68kAcceptedInstructionDefinition;

/* Unsupported source transformations refuse extraction; the caller retains
 * the full-analysis path. These routines never discover control flow. */
/* Same record classifier at capture and authenticated publication/import.
 * Optional profile: JSON arena owned bytes, output bytes, planned-record size,
 * display operands visited, and arena block count. No retained solver state. */
int m68k_render_source_instruction_identifiers_json_alloc(const uint8_t *, uint32_t,
  const M68kAcceptedInstructionDefinition *, char **, size_t *);
int m68k_render_source_label_identifier_json_alloc(const M68kRenderPlannedLabel *, char **);
int m68k_render_instruction_definition_text_alloc(const uint8_t *source, uint32_t source_size,
  const M68kAcceptedInstructionDefinition *definition, const char *lexical_scope, char **out_text);
int m68k_render_instruction_definition_extract(const M68kDecodeSectionIR *section,
  const M68kRenderPlannedInstruction *planned, M68kAcceptedInstructionDefinition *definition);
int m68k_render_instruction_definition_materialize(const M68kDecodeSectionIR *section,
  const M68kAcceptedInstructionDefinition *definition, M68kRenderPlannedInstruction *planned);

/* Reconstruct source-derived byte-immediate spelling using the same generated
 * operand/extension metadata as the ordinary planner. Return the raw-word
 * representation decision; no encoded payload belongs in a definition. */
int m68k_render_instruction_prepare_source_encoding(M68kInstructionIR *instruction,
  const uint8_t *source_bytes, size_t source_size);

/* Explicit accepted source decisions, consumed independently of inference.
 * Encoding comes from the authenticated source, never retained source text.
 * anchor_comment is an admitted relocation annotation, not a rendered row. */
typedef struct M68kAcceptedInstructionEmission {
  const M68kRenderPlannedInstruction *instruction;
  uint32_t anchor_count;
  const char *anchor_comment;
} M68kAcceptedInstructionEmission;

int m68k_render_ir_emit_accepted_instruction(M68kRenderIRPreview *preview,
  const M68kDecodeSectionIR *section, const M68kAcceptedInstructionEmission *decision,
  M68kInstructionIR *out_listing_instruction);

typedef enum M68kLabelAnnotationKind {
  M68K_LABEL_ANNOTATION_NONE = 0,
  M68K_LABEL_ANNOTATION_ARRAY = 1,
  M68K_LABEL_ANNOTATION_STRUCT = 2
} M68kLabelAnnotationKind;

typedef struct M68kAcceptedLabelEmission {
  const M68kRenderPlannedLabel *label;
  uint32_t desired_logical_pc;
  uint32_t record_count;
  uint8_t logical_pc_is_runtime;
  uint8_t annotation_kind;
  const char *record_name;
  const char *field_symbol;
  const char *constant_symbol;
} M68kAcceptedLabelEmission;

int m68k_render_ir_emit_accepted_label(M68kRenderIRPreview *preview,
  const M68kAcceptedLabelEmission *decision, uint32_t *io_logical_pc);

/* Literal payloads remain source references. The selected representation is
 * accepted source state; numeric/quoted contents are read from original bytes
 * by the existing emitter. This boundary does not select or admit an owner. */
typedef enum M68kLiteralEmissionKind {
  M68K_LITERAL_EMIT_BYTES = 1,
  M68K_LITERAL_EMIT_WORDS = 2,
  M68K_LITERAL_EMIT_LONGS = 3,
  M68K_LITERAL_EMIT_STRING = 4,
  M68K_LITERAL_EMIT_BINARY = 5,
  M68K_LITERAL_EMIT_CHARACTERS = 6,
  M68K_LITERAL_EMIT_LENGTH_PREFIXED_STRING = 7
} M68kLiteralEmissionKind;

typedef struct M68kAcceptedLiteralEmission {
  uint32_t source_section_index;
  uint32_t source_offset;
  uint32_t source_size;
  uint8_t kind;
  const char *comment;
} M68kAcceptedLiteralEmission;

int m68k_render_ir_emit_accepted_literal(M68kRenderIRPreview *preview,
  const M68kDecodeSectionIR *section, const M68kAcceptedLiteralEmission *decision);

typedef enum M68kTableEmissionKind {
  M68K_TABLE_EMIT_ABSOLUTE_LONGS = 1,
  M68K_TABLE_EMIT_KEYED_RELATIVE_WORD_PAIRS = 2,
  M68K_TABLE_EMIT_RELATIVE_WORDS = 3
} M68kTableEmissionKind;

typedef struct M68kAcceptedTableEmission {
  uint32_t source_section_index;
  uint32_t source_offset;
  uint32_t source_size;
  uint8_t kind;
  const char *comment;
} M68kAcceptedTableEmission;

/* Expressions are accepted plan entries, not inferred from numeric values. */
int m68k_render_ir_emit_accepted_table(M68kRenderIRPreview *preview,
  const M68kDecodeSectionIR *section, const M68kAcceptedTableEmission *decision);

typedef struct M68kAcceptedCopperCommandEmission {
  uint32_t source_section_index;
  uint32_t source_offset;
  const M68kRenderPlannedExpression *value_expression;
  const char *comment;
  const char *semantic_note;
} M68kAcceptedCopperCommandEmission;

/* The declared Copper role selects this local formatter. Register/mask
 * spelling uses the pinned platform knowledge and original command words;
 * inferred value bindings and notes arrive as explicit accepted decisions. */
int m68k_render_ir_emit_accepted_copper_command(M68kRenderIRPreview *preview,
  const M68kDecodeSectionIR *section, const M68kAcceptedCopperCommandEmission *decision);

typedef struct M68kBaseLayoutSlot {
  int32_t displacement;
  int32_t size;
  int32_t alias_of_displacement;
  uint8_t alias;
  uint8_t has_alias_of;
  uint8_t has_source;
  uint8_t value_kind;
  uint8_t source_kind;
  uint8_t layout_kind;
  uint8_t base_kind;
  uint8_t storage_kind;
  size_t source_section_index;
  uint32_t source_offset;
  char layout_name[32];
  char base_symbol[64];
  char sizeof_symbol[64];
  char name[64];
  char owner_struct_name[64];
  char alias_of_name[64];
} M68kBaseLayoutSlot;

typedef struct M68kBaseLayoutGroup {
  size_t start_index;
  size_t end_index;
  int32_t base_offset;
  int32_t sizeof_value;
  uint8_t layout_kind;
  uint8_t uses_lib_size;
  char sizeof_symbol[64];
} M68kBaseLayoutGroup;

/* Alias selection and owner grouping belong to admission, not emission. */
typedef struct M68kAcceptedBaseLayoutEmission {
  const M68kBaseLayoutSlot *slots;
  size_t slot_count;
  const M68kBaseLayoutGroup *groups;
  size_t group_count;
  int32_t base_offset;
  int32_t app_sizeof_value;
  uint8_t has_resident_context;
  uint8_t has_app_sizeof_value;
} M68kAcceptedBaseLayoutEmission;

int m68k_render_base_layout_definition_json_alloc(const M68kAcceptedBaseLayoutEmission *, char **);
int m68k_render_ir_emit_accepted_base_layout(M68kRenderIRPreview *preview,
  const M68kAcceptedBaseLayoutEmission *decision);

/* Review-only flat source consumer. Every byte belongs to one admitted unit;
 * all arrays are named current definitions and borrowed only during emission. */
typedef struct M68kAcceptedSourceUnit {
  uint32_t source_offset, source_size;
  uint8_t kind;
  const M68kAnalysisStructuredDataItem *owner;
  const char *comment;
} M68kAcceptedSourceUnit;
typedef struct M68kAcceptedSourceProgram {
  M68kAcceptedSourceGlobals globals;
  const M68kAcceptedInstructionDefinition *instructions;
  size_t instruction_count;
  const M68kAcceptedSourceUnit *units;
  size_t unit_count;
  const M68kAcceptedBaseLayoutEmission *base_layout;
  const M68kAbsoluteAddressRangeIR *absolute_ranges;
  size_t absolute_range_count;
  const M68kPlatformSemanticUseIR *semantic_uses;
  size_t semantic_use_count;
  const M68kTargetOsCompatibilitySummary *os_summary;
} M68kAcceptedSourceProgram;
/* Exact numeric-byte body class, consumed by owned replacement admission. */
int m68k_render_source_numeric_body_contract_v2(const M68kAcceptedSourceProgram *,uint32_t,uint32_t);
int m68k_render_ir_preview_emit_source_definitions(const M68kObject *object,
  const M68kAnalysisPolicy *policy, const M68kFactIR *facts,
  const M68kAcceptedSourceProgram *program, M68kRenderIRPreview *preview);

int m68k_render_entry_comment_text_alloc(const char *,char **);

/* Apply the same lexical spelling as the primary renderer; out needs strlen(text)+1. */
void m68k_render_ir_scoped_spelling(const char *scope, const char *text, char *out);
void m68k_render_ir_preview_init(M68kRenderIRPreview *preview);
void m68k_render_ir_preview_destroy(M68kRenderIRPreview *preview);
void m68k_render_ir_preview_set_transient_row_sink(M68kRenderIRPreview *preview,
  M68kRenderTransientRowSink sink, void *user);
void m68k_render_ir_preview_set_source_selection_sink(M68kRenderIRPreview *preview,
  M68kRenderSourceSelectionSink sink, void *user);
void m68k_render_ir_preview_set_prepared_sink(M68kRenderIRPreview *preview,
  M68kRenderIRPreparedSink sink, void *user);
int candidate_calls_a6_lvo(const M68kDecodeCandidate *candidate, int16_t *out_lvo);

/* Portable, owner/revision-relative symbol definitions and typed reference
 * slots. Names live once here; the ordinary plan receives resolved transient
 * strings. This closed slice does not grant whole-program rename coverage. */
typedef struct M68kAcceptedSourceSymbol {
  uint32_t origin, section, offset, declaration_kind, declaration_ordinal;
  char name[256];
} M68kAcceptedSourceSymbol;
typedef struct M68kAcceptedSourceSymbolUse {
  uint32_t kind, row, field, operand, symbol;
} M68kAcceptedSourceSymbolUse;
/* One operation-owned accepted output generation. Full and regional producers
 * share this boundary before serialization. Arrays are canonical typed output,
 * not an arena cache: every coordinate remains the original source coordinate.
 * No pointer outlives destroy; imported policy/proofs are deliberately separate.
 * Create requires a zero descriptor and refuses overwriting a live one.
 * Creation owns six array allocations; the caller owns the descriptor. Counts describe live
 * rows; owned_array_bytes describes requested capacity, not a measured peak. */
enum {
  M68K_SOURCE_DOMAIN_EXPRESSIONS=1u, M68K_SOURCE_DOMAIN_DECLARATIONS=2u,
  M68K_SOURCE_DOMAIN_LABELS=4u, M68K_SOURCE_DOMAIN_INSTRUCTIONS=8u,
  M68K_SOURCE_DOMAIN_BODIES=16u, M68K_SOURCE_DOMAIN_ALL=31u
};
enum { M68K_SOURCE_OUTPUT_UNKNOWN=0, M68K_SOURCE_OUTPUT_COMPLETE_EMPTY=1,
       M68K_SOURCE_OUTPUT_PRESENT=2 };
typedef struct M68kAcceptedSourceGeneration {
  M68kAcceptedSourceGlobals globals;
  M68kAcceptedInstructionDefinition *instructions;
  size_t instruction_count;
  M68kAcceptedSourceSymbol *symbols;
  size_t symbol_count;
  M68kAcceptedSourceSymbolUse *uses;
  size_t use_count;
  size_t owned_array_bytes;
  uint32_t owned_domains;
  uint32_t state;
  Arena *storage_arena; /* NULL: individually owned; otherwise operation loan. */
} M68kAcceptedSourceGeneration;
int m68k_render_source_generation_create_v2(const M68kAcceptedSourceGlobals *,
  const M68kAcceptedInstructionDefinition *,size_t,uint32_t,M68kAcceptedSourceGeneration *);
/* Same capture semantics; arrays live until the caller rewinds its operation
 * arena. Destroy releases sparse body ownership and clears the loan. */
int m68k_render_source_generation_create_arena(const M68kAcceptedSourceGlobals *,
  const M68kAcceptedInstructionDefinition *,size_t,uint32_t,Arena *,M68kAcceptedSourceGeneration *);
void m68k_render_source_generation_destroy_v2(M68kAcceptedSourceGeneration *);
uint32_t m68k_render_source_generation_state_v2(const M68kAcceptedSourceGeneration *,uint32_t);
/* Source producer IDs are coordinates, never the emission row passed here.
 * A caller prefixes this ID with its authenticated canonical owner/namespace.
 * Equal IDs retain occurrence multiplicity in their contribution vector.
 * Declaration identity is supplied by the existing semantic declaration model;
 * it is deliberately not guessed from an emission ordinal here. */
typedef struct M68kAcceptedSourceProducer {
  uint32_t section, offset, size, kind, operand;
} M68kAcceptedSourceProducer;
int m68k_render_source_generation_producer_v2(const M68kAcceptedSourceGeneration *,
  uint32_t,size_t,M68kAcceptedSourceProducer *);
/* Read accepted or planned instruction coordinates without a whole-array
 * conversion. Both admission and regional output use this payload validator. */
typedef void (*M68kSourceBodySiteReader)(const void *,size_t,M68kAcceptedSourceProducer *);
int m68k_render_source_bodies_validate(const M68kSourceBodySet *,const void *,size_t,M68kSourceBodySiteReader);
int m68k_render_source_generation_json_append_v2(struct JsonBuilder *,const M68kAcceptedSourceGeneration *);
int m68k_render_source_generation_json_alloc_v2(const M68kAcceptedSourceGeneration *,char **);
int m68k_render_source_bodies_json_alloc(const M68kSourceBodySet *,char **);

int m68k_render_source_program_json_alloc(const M68kAcceptedSourceGlobals *,
  const M68kAcceptedInstructionDefinition *, size_t, char **);
int m68k_render_source_symbols_resolve(M68kAcceptedSourceGlobals *,
  M68kAcceptedInstructionDefinition *, size_t, const M68kAcceptedSourceSymbol *, size_t,
  const M68kAcceptedSourceSymbolUse *, size_t);

int m68k_render_source_symbol_slots_resolve(M68kAcceptedSourceGlobals *,
  M68kAcceptedInstructionDefinition *, size_t, const M68kAcceptedSourceSymbol *, size_t,
  const M68kAcceptedSourceSymbolUse *, size_t);
int m68k_render_instruction_definition_json_alloc(const M68kAcceptedInstructionDefinition *,char **);

#endif
