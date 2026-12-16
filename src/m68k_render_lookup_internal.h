#ifndef M68K_RENDER_LOOKUP_INTERNAL_H
#define M68K_RENDER_LOOKUP_INTERNAL_H

#include "m68k_render_ir.h"

#include "m68k_assembler.h"
#include "m68k_instruction_spec.h"
#include "m68k_ir_codec.h"
#include "m68k_parse_util.h"
#include "m68k_plain_parse.h"
#include "m68k_simulator.h"
#include "m68k_source_pipeline.h"
#include "m68k_source_text_util.h"
#include "platform_atari_st.h"
#include "platform_common.h"
#include "generated/amiga_hunk_file_runtime.h"
#include "generated/m68k_cpu_runtime.h"
#include "generated/amiga_os_runtime.h"

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct M68kRenderLookup M68kRenderLookup;
typedef struct M68kDefinitionIO M68kDefinitionIO;

typedef enum M68kRenderPointerCandidateMergeResult {
  M68K_RENDER_POINTER_CANDIDATE_MERGE_NONE = 0,
  M68K_RENDER_POINTER_CANDIDATE_MERGE_EXACT = 1,
  M68K_RENDER_POINTER_CANDIDATE_MERGE_OVERFLOW = 2
} M68kRenderPointerCandidateMergeResult;

M68kRenderPointerCandidateMergeResult m68k_render_pointer_candidates_merge(
  uint8_t *dest_known, uint8_t *dest_count, uint32_t *dest_value, uint32_t dest_candidates[4],
  uint8_t source_known, uint8_t source_count, uint32_t source_value, const uint32_t source_candidates[4]);

typedef struct M68kAnalysisLabelPoint {
  size_t section_index;
  uint32_t offset;
  uint8_t confidence;
} M68kAnalysisLabelPoint;

typedef enum M68kRenderRangeStructuredItemSource {
  M68K_RENDER_RANGE_STRUCTURED_ITEM_NONE = 0,
  M68K_RENDER_RANGE_STRUCTURED_ITEM_POLICY = 1,
  M68K_RENDER_RANGE_STRUCTURED_ITEM_AUTO = 2
} M68kRenderRangeStructuredItemSource;

typedef struct M68kRenderRangeOwnershipView {
  size_t section_index;
  uint32_t start_offset;
  uint32_t end_offset;
  uint8_t kind;
  uint8_t status;
  uint8_t structured_item_source;
  uint32_t positive_evidence_flags;
  size_t structured_item_index;
  const M68kAnalysisStructuredDataItem *structured_item;
} M68kRenderRangeOwnershipView;

typedef struct M68kRenderPlatformLocalBaseSlot {
  uint8_t valid;
  uint8_t base_reg;
  uint16_t base_id;
  int16_t displacement;
  char library_name[64];
} M68kRenderPlatformLocalBaseSlot;

/* Closed low-WORD values: finite sets, known bits and optional modular bounds.
 * Zero count/mask/has_bounds is top. The finite cap is unchanged.
 * Relative hardware sets never assert a single absolute register identity. */
#define M68K_HARDWARE_VALUE_LIMIT M68K_WORD_INDEX_VALUE_LIMIT
typedef struct M68kHardwareWordSet {
  uint16_t values[M68K_HARDWARE_VALUE_LIMIT];
  uint8_t count;
  uint8_t requires_input_contract;
  uint16_t known_bits_mask, known_bits_value;
  uint16_t lower_bound, upper_bound;
  uint8_t has_bounds;
  /* Presentation only: one-based explicit scalar EQU identity. No new value,
   * address or type proof. Joins keep it only when every path agrees. */
  uint16_t scalar_symbol_equate;
} M68kHardwareWordSet;

typedef struct M68kControlWordSelectorProof {
  size_t section_index;
  uint32_t offset;
  uint8_t operand_index,index_reg;
  M68kHardwareWordSet words;
} M68kControlWordSelectorProof;

typedef struct M68kHardwareRelativeBase {
  M68kHardwareWordSet offsets;
  uint16_t base_id;
} M68kHardwareRelativeBase;

typedef struct M68kRenderPlatformState {
  M68kHardwareWordSet word_values[8];
  M68kHardwareRelativeBase relative_hardware[8];
  uint32_t data_base_known;
  uint16_t data_base_id[8];
  char data_base_library[8][64];
  uint32_t address_base_known;
  uint16_t address_base_id[8];
  char address_base_library[8][64];
  uint32_t address_hardware_base_known;
  uint16_t address_hardware_base_id[8];
  uint32_t data_hardware_base_known;
  uint16_t data_hardware_base_id[8];
  uint32_t data_app_base_known;
  uint32_t address_app_base_known;
  uint32_t data_layout_base_known;
  char data_layout_base_symbol[8][64];
  uint32_t address_layout_base_known;
  char address_layout_base_symbol[8][64];
  uint32_t data_lvo_known;
  int16_t data_lvo[8];
  M68kRenderPlatformLocalBaseSlot local_base_slots[32];
} M68kRenderPlatformState;

typedef struct M68kRenderHardwareAddressUse {
  size_t section_index;
  M68kPlatformAddressUseIR use;
} M68kRenderHardwareAddressUse;

typedef struct M68kRenderAmigaVectorResolution {
  const AmigaOsLibraryVectorInfo *platform_vector;
  const AmigaOsLibraryVectorInfo *immediate_vector;
  const AmigaOsLibraryVectorInfo *wrapper_call_vector;
  const AmigaOsLibraryVectorInfo *direct_wrapper_vector;
  const AmigaOsLibraryVectorInfo *helper_call_vector;
  const AmigaOsLibraryVectorInfo *chosen_vector;
  uint8_t chosen_kind;
  uint8_t chosen_note_kind;
} M68kRenderAmigaVectorResolution;

typedef struct M68kRenderGlobalBaseSlot {
  size_t section_index;
  uint32_t offset;
  size_t source_section_index;
  uint32_t source_offset;
  uint8_t has_source;
  uint8_t has_library_id;
  uint16_t library_id;
  char library_name[64];
  uint8_t conflicted;
} M68kRenderGlobalBaseSlot;

typedef struct M68kRenderGlobalBaseObservation {
  size_t section_index;
  uint32_t offset;
  uint8_t index_reg;
  int16_t lvos[32];
  size_t lvo_count;
} M68kRenderGlobalBaseObservation;

typedef struct M68kRenderBaseFieldSlot {
  char owner_name[64];
  int16_t displacement;
  size_t source_section_index;
  uint32_t source_offset;
  uint8_t has_source;
  uint8_t has_library_id;
  uint16_t library_id;
  char library_name[64];
  char symbol_name[64];
  uint8_t value_kind;
  uint8_t owner_kind;
  uint8_t observed_access_size;
  uint8_t conflicted;
} M68kRenderBaseFieldSlot;

/* A CFG-proved use of an existing canonical RSSET field. This is render
 * projection, not a new owner, policy input, or address-value domain. */
typedef struct M68kRenderLayoutFieldUse {
  size_t section_index;
  uint32_t offset;
  uint16_t region_index;
  uint8_t operand_index;
  uint8_t base_reg;
  int16_t displacement;
} M68kRenderLayoutFieldUse;

#define M68K_APP_LAYOUT_NAME "app"

#define M68K_RENDER_BASE_FIELD_SLOT_LIBRARY_BASE 0U
#define M68K_RENDER_BASE_FIELD_SLOT_IOREQUEST 1U
#define M68K_RENDER_BASE_FIELD_SLOT_NAMED_VALUE 2U
#define M68K_RENDER_BASE_FIELD_SLOT_APP_ACCESS 3U
#define M68K_RENDER_BASE_FIELD_SLOT_DEVICE_BASE 4U

#define M68K_RENDER_BASE_FIELD_SLOT_OWNER_NAMED 0U
#define M68K_RENDER_BASE_FIELD_SLOT_OWNER_APP_BASE 1U

static inline int render_base_field_slot_owner_is_app_base(const M68kRenderBaseFieldSlot *slot) {
  return slot != NULL && slot->owner_kind == M68K_RENDER_BASE_FIELD_SLOT_OWNER_APP_BASE;
}

static inline int render_amiga_constant_value_by_symbol_id(uint16_t symbol_id, int32_t *out_value) {
  if (out_value == NULL) return 0;
  return amiga_os_find_constant_value_by_id(symbol_id, out_value);
}

typedef struct M68kRenderIndexedVectorWrapper {
  size_t section_index;
  uint32_t offset;
  uint8_t index_reg;
  uint8_t has_library_id;
  uint16_t library_id;
  char library_name[64];
} M68kRenderIndexedVectorWrapper;

typedef struct M68kRenderRecoveredFunctionArg {
  size_t section_index;
  uint32_t function_offset;
  uint16_t stack_offset;
  uint8_t reg_kind;
  uint8_t reg_index;
  uint8_t input_valid;
  PlatformFactsV2CallInput input;
} M68kRenderRecoveredFunctionArg;

/* Transient derivation evidence only.  Durable output is a common function
 * summary result in source analysis. */
typedef struct M68kRenderPlatformDerivedSummary {
  size_t section_index;
  uint32_t target_offset;
  const AmigaOsLibraryVectorInfo *vector;
} M68kRenderPlatformDerivedSummary;

/* Derived after typed-flow convergence and before source-analysis export.
 * These are callable-owned facts, not target-policy inputs. */
typedef struct M68kAcceptedCallCodeInput {
  uint32_t section, offset, size;
  uint8_t accepted, target_cpu;
} M68kAcceptedCallCodeInput;
typedef struct M68kAcceptedCallReadSet {
  const M68kAcceptedCallCodeInput *sites;
  size_t count, scratch_bytes;
  uint8_t complete;
} M68kAcceptedCallReadSet;
int source_function_summary_to_json(const M68kFunctionSummaryIR *,char **);

typedef struct M68kRenderInferredFunctionSummary {
  M68kAnalysisFunctionSummary summary;
  M68kAcceptedCallReadSet accepted_inputs;
  uint8_t terminal_reason;
  uint32_t terminal_offset; /* Diagnostic source site; not a new effect proof. */
  uint32_t direct_scc_anchor_section_index;
  uint32_t direct_scc_anchor_entry_offset;
  uint32_t direct_scc_size;
  uint32_t direct_scc_ordinal;
  uint8_t reserved;
} M68kRenderInferredFunctionSummary;

/* A callback-table identity observed by completed typed flow.  It is kept
 * separate from source-analysis uses because discovery runs during the CFG
 * fixed point; the post-flow collector owns durable summary/use emission. */
typedef struct M68kRenderObservedCallbackTable {
  size_t section_index;
  uint32_t table_offset;
} M68kRenderObservedCallbackTable;

typedef struct M68kRenderTypedSlotEffect {
  size_t section_index;
  uint32_t offset;
  int16_t displacement;
  /* Optional producer-owned memory type; uses existing alignment padding. */
  uint16_t struct_id;
  const AmigaOsCallOutputInfo *output;
} M68kRenderTypedSlotEffect;

typedef struct M68kRenderAppSlotRef {
  size_t section_index;
  M68kAppSlotRefIR ref;
  char symbol_name[64];
} M68kRenderAppSlotRef;

typedef struct M68kRenderDeviceInstance {
  int16_t iorequest_displacement;
  uint8_t conflicted;
  char device_name[64];
} M68kRenderDeviceInstance;

typedef struct M68kRenderDeviceCall {
  size_t section_index;
  uint32_t offset;
  char device_name[64];
} M68kRenderDeviceCall;

typedef struct M68kRenderRuntimeAddressRef {
  const M68kFact *fact;
} M68kRenderRuntimeAddressRef;

typedef struct M68kRenderRuntimeAddressRefIndex {
  const M68kFact *operand_refs[M68K_DECODE_IR_MAX_OPERANDS];
  const M68kFact *external_ref;
} M68kRenderRuntimeAddressRefIndex;

typedef struct M68kRenderInferredRuntimeAddressRef {
  size_t section_index;
  M68kRuntimeAddressRefIR ref;
  uint32_t data_class_flags;
  char data_class[64];
} M68kRenderInferredRuntimeAddressRef;

typedef struct M68kRenderRuntimeAddressRange {
  const M68kFact *fact;
  uint8_t materialization_cached;
  uint8_t materialized;
  uint8_t materialization_reason;
  uint8_t reserved0;
  M68kRuntimeViewRelationshipIR relationship;
} M68kRenderRuntimeAddressRange;

typedef struct M68kRenderCodeStartRef {
  const M68kFact *fact;
} M68kRenderCodeStartRef;

typedef struct M68kRenderViolationRef {
  const M68kFact *fact;
} M68kRenderViolationRef;

typedef struct M68kRenderXref {
  size_t section_index;
  uint32_t offset;
  size_t target_section_index;
  uint32_t target_offset;
} M68kRenderXref;

enum {
  M68K_RENDER_TYPED_ORIGIN_NONE = 0,
  M68K_RENDER_TYPED_ORIGIN_STACK_SLOT = 1,
  M68K_RENDER_TYPED_ORIGIN_BASE_SLOT = 2,
  M68K_RENDER_TYPED_ORIGIN_LOOKUP_STORAGE = 3
};

typedef struct M68kRenderTypedStorageOrigin {
  uint8_t kind;
  uint8_t storage_kind;
  uint8_t base_reg;
  uint8_t summary_lookup; /* Query dependency, not a causal value origin. */
  size_t section_index;
  int32_t displacement;
  uint32_t address;
} M68kRenderTypedStorageOrigin;

typedef struct M68kRenderTypedProvenance {
  uint8_t kind;
  uint8_t producer_operand_index;
  uint8_t transfer_count;
  uint8_t transfer_truncated;
  /* A join erased the origin. A later stack/base read must not manufacture a
   * fresh origin for this same value and restart provenance propagation. */
  uint8_t merge_conflicted;
  size_t section_index;
  uint32_t offset;
  M68kAddressValueTransferIR transfers[8];
} M68kRenderTypedProvenance;

typedef struct M68kRenderTypedRegValue {
  uint8_t known;
  uint8_t type_conflicted;
  uint8_t pointer_value_known;
  uint8_t pointer_candidate_count;
  uint8_t raw_long_value_known;
  uint8_t raw_long_candidate_count;
  uint8_t address_value_candidate_overflow;
  uint8_t pointer_target_known;
  uint32_t pointer_value;
  uint32_t pointer_candidates[4];
  uint32_t raw_long_value;
  uint32_t raw_long_candidates[4];
  const AmigaOsCallOutputInfo *output;
  uint16_t struct_id;
  uint16_t conflict_struct_id;
  uint16_t array_element_count;
  uint16_t array_element_index;
  int32_t byte_cursor;
  /* Exact unmodified runtime layout base. 0 unknown, 1 app, otherwise the
   * canonical RSSET region index + 2; artifact-local, never a guest address. */
  uint16_t layout_base_id;
  uint16_t read_relation; /* Interned read projection: even record, odd scalar; zero unknown. */
  uint32_t entry_value_id; /* Orthogonal affine entry identity; never a guest address. */
  M68kRenderTypedStorageOrigin origin;
  M68kAddressValueTableOriginIR table_origin;
  size_t pointer_target_section_index;
  uint32_t pointer_target_offset;
  M68kRenderTypedProvenance provenance;
} M68kRenderTypedRegValue;

typedef struct M68kRenderTypedMemoryBaseValue {
  uint8_t known;
  size_t section_index;
  uint32_t offset;
  /* Immutable origin plus accumulated delta are the CFG-owned affine value.
   * offset is retained as the resolved current address for existing typed-flow
   * clients; it must always equal origin + signed_addend when affine_known. */
  uint8_t affine_known;
  uint8_t reserved_affine[3];
  size_t affine_origin_section_index;
  uint32_t affine_origin_offset;
  int32_t affine_signed_addend;
  /* A homogeneous pointer table remains a useful type source when a loop
   * merges several concrete cursor positions.  Keep its declared range
   * separately from the exact address, which is intentionally cleared at
   * such a merge. */
  uint8_t pointer_table_known;
  uint16_t pointer_table_struct_id;
  size_t pointer_table_section_index;
  uint32_t pointer_table_offset;
  uint32_t pointer_table_size;
} M68kRenderTypedMemoryBaseValue;

typedef struct M68kRenderAffineAddressUse {
  size_t section_index;
  uint32_t offset;
  size_t origin_section_index;
  uint32_t origin_offset;
  size_t target_section_index;
  uint32_t target_offset;
  int32_t signed_addend;
  uint8_t operand_index;
  uint8_t base_register;
  M68kAffineLoopDomainIR loop_domain;
} M68kRenderAffineAddressUse;

typedef struct M68kRenderTypedStoredValue {
  uint8_t known;
  uint8_t pointer_value_known;
  uint8_t pointer_candidate_count;
  uint8_t raw_long_value_known;
  uint8_t raw_long_candidate_count;
  uint8_t address_value_candidate_overflow;
  uint8_t pointer_target_known;
  uint8_t app_base_evidence_kind;
  uint32_t pointer_value;
  uint32_t pointer_candidates[4];
  uint32_t raw_long_value;
  uint32_t raw_long_candidates[4];
  const AmigaOsCallOutputInfo *output;
  uint16_t struct_id;
  uint16_t array_element_count;
  uint16_t array_element_index;
  uint16_t layout_base_id;
  int32_t byte_cursor;
  uint32_t entry_value_id;
  uint8_t app_address_known;
  int16_t app_displacement;
  uint16_t read_relation;
  M68kAddressValueTableOriginIR table_origin;
  size_t pointer_target_section_index;
  uint32_t pointer_target_offset;
  M68kRenderTypedProvenance provenance;
} M68kRenderTypedStoredValue;

typedef struct M68kRenderTypedAppAddressValue {
  uint8_t known;
  uint8_t base_evidence_kind;
  int16_t displacement;
} M68kRenderTypedAppAddressValue;

typedef struct M68kRenderIoRequestSetupValue {
  uint8_t known;
  uint32_t value;
  uint32_t source_offset;
} M68kRenderIoRequestSetupValue;

typedef struct M68kRenderIoRequestSetup {
  M68kRenderIoRequestSetupValue command;
  M68kRenderIoRequestSetupValue disk_offset;
  M68kRenderIoRequestSetupValue byte_length;
  M68kRenderIoRequestSetupValue destination;
} M68kRenderIoRequestSetup;

typedef struct M68kRenderTypedStackSlot {
  uint8_t known;
  /* A value explicitly pushed by the caller is restored relative to the
   * caller's stack pointer after a call returns. Fixed stack-frame slots are
   * not given that ABI guarantee. */
  uint8_t caller_save_temporary;
  /* The ABI role of a non-temporary slot.  Keeping this distinct from its
   * displacement prevents a caller argument from satisfying a result or
   * cleanup contract at the same stack offset. */
  uint8_t abi_stack_convention;
  int16_t displacement;
  M68kRenderTypedStoredValue value;
  M68kRenderTypedMemoryBaseValue memory_base;
} M68kRenderTypedStackSlot;

typedef struct M68kRenderTypedBaseSlot {
  uint8_t known;
  uint8_t base_reg;
  int16_t displacement;
  /* 0 for register-relative cells; otherwise canonical storage index + 1.
   * Uses existing alignment padding. Canonical app/absolute cells use base_reg=UINT8_MAX. */
  uint32_t storage_id;
  M68kRenderTypedStoredValue value;
  uint16_t scalar_word_value, scalar_word_mask; /* Local first WORD, known bits only. */
} M68kRenderTypedBaseSlot;

/* A field slot is local control-flow state, not a global alias claim.  Its
 * base register remains the object-identity contract; clearing or merging that
 * register drops the value rather than conflating equal-typed objects. */
typedef struct M68kRenderTypedFieldSlot {
  uint8_t known;
  uint8_t base_reg;
  uint16_t struct_id;
  int32_t displacement;
  M68kRenderTypedStoredValue value;
} M68kRenderTypedFieldSlot;

#define M68K_RENDER_TYPED_STACK_SLOT_LIMIT 32U
#define M68K_RENDER_TYPED_BASE_SLOT_LIMIT 32U
#define M68K_RENDER_TYPED_FIELD_SLOT_LIMIT 32U

#define M68K_TYPED_SOURCE_CONTEXT_IMAGE 1U
#define M68K_TYPED_SOURCE_CONTEXT_INITIAL_PREFIX 2U

/* Full-register aliases retain packed roots and modular deltas. Memory-write
 * barriers prevent resurrecting global summaries after local writes/calls.
 * source_snapshot_entry is a must-context flag; CCR.Z retains a scalar relation
 * and WORD comparison value even when there are no live cell spans. */
#define M68K_TYPED_STATE_CORE_FIELDS \
  M68kRenderTypedRegValue data_regs[8]; \
  M68kRenderTypedRegValue addr_regs[8]; \
  M68kRenderTypedAppAddressValue data_app_addr_regs[8]; \
  M68kRenderTypedAppAddressValue app_addr_regs[8]; \
  M68kRenderTypedMemoryBaseValue data_memory_base_regs[8]; \
  M68kRenderTypedMemoryBaseValue memory_base_regs[8]; \
  M68kRenderIoRequestSetup io_request_setups[8]; \
  uint32_t register_alias_known; \
  uint8_t register_alias_sources[8]; \
  uint32_t register_alias_offsets[16]; \
  uint8_t memory_write_barriers; \
  uint8_t source_snapshot_entry; \
  uint16_t zero_read_relation; \
  uint16_t zero_read_compare_value;
typedef struct M68kTypedStateCore { M68K_TYPED_STATE_CORE_FIELDS } M68kTypedStateCore;
/* Primary value: the semantic core and counted spans are independent of
 * backing storage. Existing graph callers bind fixed backing; owned callers
 * reserve one bounded block. Neither transfer nor join converts representations. */
typedef struct M68kRenderTypedState {
  union { M68kTypedStateCore core; struct { M68K_TYPED_STATE_CORE_FIELDS }; };
  M68kRenderTypedStackSlot *stack_slots;
  M68kRenderTypedBaseSlot *base_slots;
  M68kRenderTypedFieldSlot *field_slots;
  union { struct { size_t stack_slot_count, base_slot_count, field_slot_count; }; size_t counts[3]; };
  size_t capacities[3];
  unsigned mutation_failed, writable, fixed_backing, temporary;
  struct M68kTypedOwnedState *storage_owner;
  struct M68kTypedSlotPool *slot_pool;
  struct M68kTypedSlotFrame *slot_frame;
} M68kRenderTypedState;
#undef M68K_TYPED_STATE_CORE_FIELDS

typedef struct M68kTypedFixedBacking {
  M68kRenderTypedStackSlot stack_slots[M68K_RENDER_TYPED_STACK_SLOT_LIMIT];
  M68kRenderTypedBaseSlot base_slots[M68K_RENDER_TYPED_BASE_SLOT_LIMIT];
  M68kRenderTypedFieldSlot field_slots[M68K_RENDER_TYPED_FIELD_SLOT_LIMIT];
} M68kTypedFixedBacking;

static inline void m68k_typed_rebind_fixed(M68kRenderTypedState *s,M68kTypedFixedBacking *backing) {
  s->stack_slots=backing->stack_slots;s->base_slots=backing->base_slots;s->field_slots=backing->field_slots;
  s->capacities[0]=M68K_RENDER_TYPED_STACK_SLOT_LIMIT;s->capacities[1]=M68K_RENDER_TYPED_BASE_SLOT_LIMIT;
  s->capacities[2]=M68K_RENDER_TYPED_FIELD_SLOT_LIMIT;s->writable=s->fixed_backing=1;s->storage_owner=NULL;
  s->slot_pool=NULL;s->slot_frame=NULL;s->temporary=0;
}
static inline void m68k_typed_bind_fixed(M68kRenderTypedState *s,M68kTypedFixedBacking *backing) {
  *s=(M68kRenderTypedState){0};m68k_typed_rebind_fixed(s,backing);
}
/* Standalone diagnostic/unit storage only; normal graph values and temporaries
 * use operation-owned slots. This binds storage, never converts a value. */
#define M68K_TYPED_FIXED_LOCAL(name) M68kTypedFixedBacking name##_backing; \
  M68kRenderTypedState name; m68k_typed_bind_fixed(&name,&name##_backing)


typedef struct M68kAcceptedCallUse {
  const char *identity; /* Borrowed from a durable-in-this-solve policy/summary. */
  uint32_t target_section, target;
  uint16_t state;
  uint8_t target_known;
  const M68kAnalysisFunctionSummary *effect_definition; /* Immutable checked lookup owner, final epoch only. */
} M68kAcceptedCallUse;
typedef struct M68kRenderTypedFlowNode {
  const M68kDecodeCandidate *candidate;
  M68kRenderTypedState *typed_in, *typed_out; /* Stable operation slots; routing may move. */
  M68kRenderPlatformState platform_in;
  M68kRenderPlatformState platform_out;
  size_t *successors; /* One compact graph-owned edge pool, not a fixed fanout. */
  size_t call_target; /* Sparse CALL edge; SIZE_MAX when absent. */
  size_t successor_count;
  uint8_t is_root;
  uint8_t has_in;
  uint8_t has_out;
  uint8_t word_proof_ready; /* Converged scalar inputs/outputs occupy existing platform packets. */
  M68kHardwareRelativeBase definition_relative_inputs[8]; /* Optional diagnostic snapshot; never fed into transfer. */
  uint8_t source_snapshot_root; /* Canonical snapshot/RAW-image bits; never an arbitrary code seed. */
  uint8_t accepted_subject_complete;
  uint8_t participant_subject_complete;
  M68kAcceptedCallUse *captured_call; /* Cold final output, graph-array owned; never merged as a value. */
} M68kRenderTypedFlowNode;

/* A synchronous region transaction owns this exact-sized contiguous buffer.
 * Only capacity is reused between epochs; no values, edges or policy pointers
 * survive the reset. It is never attached to a listing or saved revision. */
typedef struct M68kRegionPipeline M68kRegionPipeline;
typedef struct M68kRoutineNodeWorkspace {
  M68kRenderTypedFlowNode *nodes;
  size_t capacity, allocations, initialized_bytes, peak_arena_capacity;
  size_t node_owned_bytes;
  uint8_t borrowed;
  Arena *solve_arena; /* Operation-owned scratch; no facts survive a solve. */
  uint8_t reuse_solve_arena;
  size_t policy_parse_passes,policy_view_copy_bytes;
  Arena *value_arena; /* no typed slot identity survives a solve */
  M68kRegionPipeline *pipeline; /* one borrowed-input/owned-scratch transaction */
} M68kRoutineNodeWorkspace;

typedef struct M68kRenderTypedAccess {
  M68kRecordProjectionEvidence record_projection;
  M68kRecordCursorLoopIR cursor_loop;
  M68kWordIndexAccessIR word_index;
  uint16_t index_symbol_equate;
  size_t section_index;
  uint32_t offset;
  uint8_t operand_index;
  uint8_t base_reg;
  int16_t displacement;
  int16_t field_offset;
  uint16_t struct_size;
  uint16_t field_size;
  uint16_t field_byte_offset;
  int16_t array_element_addend;
  int32_t base_cursor;
  uint8_t inherited;
  uint8_t nested;
  M68kRenderTypedProvenance provenance;
  M68kAddressValueTableOriginIR table_origin;
  char root_struct_name[64];
  char owner_struct_name[64];
  char field_name[64];
  char field_expr[M68K_IR_SYMBOL_NAME_SIZE];
} M68kRenderTypedAccess;

/* Immutable facts copied from converged native typed/WORD analysis before
 * control discovery resumes. These are source-cell identities, never current
 * memory contents, callable-set closure or a rendering dependency. */
#define M68K_CONTROL_POINTER_READ_CELL_LIMIT 64U
typedef struct M68kControlPointerReadProof {
  size_t section_index;
  uint32_t offset, source_owner_start, source_owner_size;
  uint8_t operand_index, cell_count;
  uint32_t cells[M68K_CONTROL_POINTER_READ_CELL_LIMIT];
} M68kControlPointerReadProof;

typedef struct M68kRenderUnresolvedTypedAccess {
  M68kRecordProjectionEvidence record_projection;
  size_t section_index;
  uint32_t offset;
  uint8_t operand_index;
  uint8_t base_reg;
  int32_t displacement;
  uint16_t struct_size;
  uint8_t access_size;
  uint8_t classification;
  uint8_t source_zero_write;
  uint8_t access_kind; /* Generated operand role; NONE means unavailable. */
  uint16_t container_candidate_count;
  uint8_t refinement_applied;
  M68kRenderTypedProvenance provenance;
  char root_struct_name[64];
  char container_struct_name[64];
  char container_field_expr[96];
  char refined_struct_name[64];
} M68kRenderUnresolvedTypedAccess;

typedef struct M68kRenderTypedAppSlot {
  int16_t displacement;
  uint16_t struct_id;
  uint8_t conflicted;
  uint8_t inline_region;
  size_t source_section_index;
  uint32_t source_offset;
} M68kRenderTypedAppSlot;

typedef struct M68kRenderBootblockDiskRead {
  size_t section_index;
  uint32_t offset;
  uint32_t command_value;
  uint32_t disk_offset;
  uint32_t byte_length;
  uint32_t destination_addr;
  char command_name[32];
  uint8_t source_kind;
} M68kRenderBootblockDiskRead;

typedef struct M68kRenderBootblockRuntimeCopy {
  size_t section_index;
  uint32_t offset;
  uint32_t source_addr;
  uint32_t destination_addr;
  uint32_t byte_length;
  uint32_t handoff_addr;
  uint8_t source_kind;
} M68kRenderBootblockRuntimeCopy;

enum {
  M68K_RENDER_TYPED_STORAGE_APP_SLOT = 1,
  M68K_RENDER_TYPED_STORAGE_ABSOLUTE = 2,
  M68K_RENDER_TYPED_STORAGE_BASE_SLOT = 3
};

typedef struct M68kRenderTypedStorageSlot {
  uint8_t scalar_word_cell; /* Discovered bounded scalar writer, never a value/type summary. */
  uint8_t kind;
  uint8_t conflicted;
  size_t section_index;
  int32_t displacement;
  uint32_t address;
  size_t source_section_index;
  uint32_t source_offset;
  M68kRenderTypedStoredValue value;
} M68kRenderTypedStorageSlot;

/* Pre-render observation of a typed address consumer. The public consumer
 * record carries the contract; the optional storage record carries only the
 * destination-specific detail. The transient value is resolved once through
 * the common source-address machinery before canonical analysis facts exist. */
typedef struct M68kRenderTypedAddressConsumer {
  M68kAddressValueConsumerIR fact;
  M68kPointerStoreIR storage;
  M68kRenderTypedStoredValue value;
  M68kRenderTypedProvenance provenance;
  size_t section_index;
  size_t target_section_index;
  size_t candidate_target_section_indices[4];
  uint32_t source_value;
  uint32_t target_offset;
  uint32_t candidate_source_values[4];
  uint32_t candidate_target_offsets[4];
  uint8_t resolution;
  uint8_t has_target;
  uint8_t candidate_target_count;
  uint8_t has_storage;
} M68kRenderTypedAddressConsumer;

void m68k_render_typed_address_consumer_mark_candidate_overflow(
  M68kRenderTypedAddressConsumer *consumer);

typedef struct M68kRenderDataPointerValue {
  uint8_t known;
  uint8_t exact;
  uint8_t dynamic_offset_known;
  size_t section_index;
  uint32_t offset;
  size_t dynamic_offset_section_index;
  uint32_t dynamic_offset_offset;
} M68kRenderDataPointerValue;

typedef struct M68kRenderDataScalarValue {
  uint8_t known;
  uint32_t value;
} M68kRenderDataScalarValue;

typedef struct M68kRenderDataPointerState {
  M68kRenderDataPointerValue data_regs[8];
  M68kRenderDataPointerValue addr_regs[8];
  M68kRenderDataScalarValue data_scalars[8];
} M68kRenderDataPointerState;

typedef struct M68kRenderStringSpan {
  size_t section_index;
  uint32_t offset;
  uint32_t size;
} M68kRenderStringSpan;

typedef struct M68kRenderInstructionComment {
  size_t section_index;
  uint32_t offset;
  char comment[384];
} M68kRenderInstructionComment;

typedef struct M68kRenderTraceRegName {
  uint8_t known;
  uint16_t base_id;
  char name[64];
} M68kRenderTraceRegName;

typedef struct M68kRenderTraceTarget {
  uint8_t known;
  size_t section_index;
  uint32_t offset;
} M68kRenderTraceTarget;

typedef struct M68kRenderTraceLocalSlot {
  uint8_t valid;
  uint8_t base_reg;
  uint16_t base_id;
  int16_t displacement;
  char library_name[64];
} M68kRenderTraceLocalSlot;

typedef struct M68kRenderTraceAppAddress {
  uint8_t known;
  int16_t displacement;
} M68kRenderTraceAppAddress;

typedef struct M68kRenderTraceStackValue {
  uint8_t has_library_name;
  char library_name[64];
} M68kRenderTraceStackValue;

typedef struct M68kRenderBaseTraceState {
  M68kRenderTraceRegName data_regs[8];
  M68kRenderTraceRegName addr_regs[8];
  M68kRenderTraceTarget addr_targets[8];
  M68kRenderTraceAppAddress app_addresses[8];
  M68kRenderTraceLocalSlot local_slots[32];
  M68kRenderTraceStackValue stack_values[16];
  size_t stack_value_count;
} M68kRenderBaseTraceState;

typedef enum M68kRenderBoundaryFlag {
  M68K_RENDER_BOUNDARY_NONE = 0,
  M68K_RENDER_BOUNDARY_LABEL = 1U << 0,
  M68K_RENDER_BOUNDARY_RELOCATION = 1U << 1,
  M68K_RENDER_BOUNDARY_ANCHOR = 1U << 2,
  M68K_RENDER_BOUNDARY_BLOCK_START = 1U << 3,
  M68K_RENDER_BOUNDARY_COMMENT = 1U << 4,
  M68K_RENDER_BOUNDARY_STRUCTURED_DATA = 1U << 5,
  M68K_RENDER_BOUNDARY_STRING_SPAN = 1U << 6,
  M68K_RENDER_BOUNDARY_LONG_TABLE_TARGET = 1U << 7
} M68kRenderBoundaryFlag;

/* A validated view of existing scalar leaf declarations under one canonical
 * source owner. Values keep using the shared array/cursor state below. */
typedef struct M68kRenderStaticRecordArray {
  size_t section_index;
  uint32_t offset;
  uint32_t size;
  uint16_t struct_id;
  uint16_t element_count;
  uint16_t source_owner_count;
  uint8_t compact_only;
} M68kRenderStaticRecordArray;

/* Sparse immutable descriptors. Handles travel in the existing value packets;
 * a repeated dynamic read kills earlier projections of the same descriptor. */
typedef struct M68kRenderScalarReadRelation {
  size_t section_index;
  uint32_t offset;
  int32_t field_cursor;
  uint32_t source_domain_id;
  uint16_t zero_type, nonzero_type;
  uint32_t roots[4], values[4];
  uint16_t types[4];
  uint8_t count;
  /* 0 = source domain, 1 = writable tag read, 2 = guarded field view.
   * Views retain the base type; dropping the handle drops every refinement. */
  uint8_t tag_kind;
  uint16_t base_type, view_type;
  uint32_t element_index;
} M68kRenderScalarReadRelation;

/* Transient projections of the canonical binder's accepted source domain.
 * They preserve source coordinates/types; no numeric candidate cap is expanded. */
typedef struct M68kRenderSourceDomainMember {
  size_t section_index;
  uint32_t offset, address, size;
  uint16_t struct_id;
} M68kRenderSourceDomainMember;

typedef struct M68kRenderSourceDomain {
  M68kRenderTypedProvenance producer;
  M68kAddressValueTableOriginIR origin;
  uint16_t struct_id;
  M68kRenderSourceDomainMember *members;
  size_t member_count;
  uint32_t address_min;
  uint64_t address_end;
} M68kRenderSourceDomain;

typedef struct M68kRenderSourceReadRequest {
  M68kRenderTypedProvenance producer;
  M68kAddressValueTableOriginIR origin;
  uint16_t struct_id;
  int32_t field_cursor;
} M68kRenderSourceReadRequest;

/* Callable control closure borrows the validated trace relation and uses the
 * existing finite WORD domain. It is not a second selector/value engine. */
typedef struct M68kRenderClosedDispatch {
  M68kRelativeDispatchFact relation;
  M68kHardwareWordSet indices;
  uint32_t *targets; /* Sized by a proved source-table domain, not the finite-value cap. */
  size_t count;
} M68kRenderClosedDispatch;

/* Review-only named routine entry facts. Unknown cells/stack/platform are
 * explicit; this is not a serialized typed-state packet or a new resolver.
 * The owner must authenticate the definition revision before invoking solve.
 * This first provider imports independent declared pointer roles, not arbitrary
 * inferred caller packets. Table-derived provenance and known shared/stack
 * cells remain unsupported. Origin coordinates never imply original contents. */
typedef struct M68kRoutineRegisterInput {
  uint8_t address_register;
  const char *struct_name;
  uint16_t array_count, array_index;
  int32_t byte_cursor;
  uint8_t has_source_origin;
  uint32_t source_section, source_offset;
  int8_t alias_of; /* -1: independent unknown relation; otherwise earlier A0-A6. */
} M68kRoutineRegisterInput;
/* Named current-context cell facts, not a memory image or global pointer
 * declaration. Coordinates require one unique source/runtime mapping. */
typedef struct M68kRoutineCellInput {
  uint32_t source_section, source_offset;
  uint32_t target_section, target_offset;
  const char *struct_name;
} M68kRoutineCellInput;
/* Region exports describe possible writer/type contributions, not RAM values.
 * No row means absent; unknown writes survive even with no useful type. */
typedef enum M68kRegionCellState {
  M68K_REGION_CELL_ABSENT=0, M68K_REGION_CELL_KNOWN, M68K_REGION_CELL_UNKNOWN,
  M68K_REGION_CELL_CONFLICTING
} M68kRegionCellState;
typedef struct M68kRegionStorageCell {
  uint32_t source_section, source_offset;
  uint16_t struct_id, array_count, array_index;
  int32_t byte_cursor;
  uint8_t known_write, unknown_write, conflicted;
} M68kRegionStorageCell;
typedef struct M68kRegionStorage {
  Arena *arena;
  M68kRegionStorageCell *cells;
  size_t count, capacity, recorded_writes;
  uint8_t unknown_effect;
} M68kRegionStorage;
/* Request-owned, source-site ordered MODEL effects; never a RAM image.
 * Unknown partitions retain their kill scope. Absent means no contribution,
 * not a known empty or an unknown domain. No native pointers are exported. */
typedef enum M68kRegionEffectState {
  M68K_REGION_EFFECT_ABSENT=0, M68K_REGION_EFFECT_KNOWN,
  M68K_REGION_EFFECT_UNKNOWN, M68K_REGION_EFFECT_UNBOUNDED
} M68kRegionEffectState;
typedef enum M68kRegionEffectDomain {
  M68K_REGION_EFFECT_MEMORY=1, M68K_REGION_EFFECT_ESCAPE,
  M68K_REGION_EFFECT_STACK, M68K_REGION_EFFECT_HARDWARE
} M68kRegionEffectDomain;
typedef enum M68kRegionEffectOperation {
  M68K_REGION_EFFECT_NONE=0, M68K_REGION_EFFECT_BARRIER_ABSOLUTE,
  M68K_REGION_EFFECT_KILL_CANONICAL, M68K_REGION_EFFECT_WRITE,
  /* Declared may-read identity; width zero does not claim a byte extent/value. */
  M68K_REGION_EFFECT_READ_SUBJECT
} M68kRegionEffectOperation;
typedef struct M68kRegionEffect {
  uint32_t section,site,target_section,target,width;
  uint8_t domain,state,operation,operand;
} M68kRegionEffect;
typedef struct M68kRegionEffects {
  Arena *arena;
  M68kRegionEffect *rows;
  size_t count,capacity,direct_writes;
  uint32_t start,end;
  uint8_t unbounded;
} M68kRegionEffects;
void m68k_region_effects_destroy(M68kRegionEffects *);
int m68k_region_effects_record(M68kRegionEffects *,const M68kRegionEffect *);
int m68k_region_effects_equal(const M68kRegionEffects *,const M68kRegionEffects *);
struct JsonBuilder;
int m68k_region_effects_json_append(struct JsonBuilder *,const M68kRegionEffects *);
int m68k_region_storage_json_append(struct JsonBuilder *,const M68kRegionStorage *,const M68kAnalysisPolicy *);
int m68k_region_effects_export(const M68kRegionEffects *,char **);
/* An accepted nominal interpretation has no target or numeric bytes. It uses
 * ordinary sparse-cell kills/joins after entry, never global writer revival. */
typedef struct M68kRoutineTypeImport {
  uint32_t source_section, source_offset;
  uint8_t state;
  const char *struct_name;
  uint16_t array_count, array_index;
  int32_t byte_cursor;
} M68kRoutineTypeImport;
void m68k_region_storage_destroy(M68kRegionStorage *);
M68kRegionCellState m68k_region_storage_cell_state(const M68kRegionStorageCell *);
int m68k_region_storage_join(M68kRegionStorage *,const M68kRegionStorage *const *,size_t);
int m68k_region_storage_export(const M68kRegionStorage *,const M68kAnalysisPolicy *,char **);
typedef struct M68kRoutineAcceptedCall {
  uint32_t section, entry;
  const char *function_summary_id; /* Borrowed checked native definition. */
} M68kRoutineAcceptedCall;
typedef struct M68kRoutineParticipant {
  uint32_t start, end;
  const char *identity;
  uint8_t independent_entry;
  const M68kRoutineRegisterInput *registers;
  size_t register_count;
} M68kRoutineParticipant;
typedef struct M68kRoutineInputDefinition {
  const char *identity; /* Immutable definition identity, supplied by owner. */
  const M68kRoutineRegisterInput *registers;
  size_t register_count;
  uint8_t memory_unknown, stack_unknown, platform_unknown;
  const M68kRoutineCellInput *cells;
  size_t cell_count; /* All other memory remains unknown. */
  const M68kRoutineTypeImport *type_imports;
  size_t type_import_count;
  /* Authenticated accepted heads outside the owned region. Presence proves
   * direct control identity, never an empty callable effect or body closure. */
  const M68kAcceptedInstructionDefinition *call_targets;
  size_t call_target_count;
  const M68kRoutineParticipant *participants;
  size_t participant_count;
} M68kRoutineInputDefinition;
typedef enum M68kRoutineDependencyKind {
  M68K_ROUTINE_INPUT=1, M68K_ROUTINE_SOURCE_TYPE, M68K_ROUTINE_FIELD,
  M68K_ROUTINE_CONTROL_EDGE, M68K_ROUTINE_CALL, M68K_ROUTINE_MEMORY_ACCESS,
  M68K_ROUTINE_POINTER_FIELD, M68K_ROUTINE_EXIT_REGISTER,
  M68K_ROUTINE_CLOSED_SOURCE_SUBJECT, M68K_ROUTINE_SOURCE_MEMORY_ROOT,
  M68K_ROUTINE_OBSERVED_ADDRESS_INPUT, M68K_ROUTINE_STORAGE_ACCESS, M68K_ROUTINE_CALL_EFFECT,
  M68K_ROUTINE_TYPE_IMPORT, M68K_ROUTINE_STORAGE_SUMMARY_READ, M68K_ROUTINE_ACCEPTED_CALL,
  M68K_ROUTINE_ACCEPTED_CALL_USE, M68K_ROUTINE_ACCEPTED_PROGRAM
} M68kRoutineDependencyKind;
typedef struct M68kRoutineDependency {
  uint8_t kind; /* MEMORY_ACCESS is a site, not a complete cell/alias read set. */
  uint32_t section, consumer, target_section, target;
  uint16_t width, resolved_type;
  int32_t displacement;
  const char *name; /* Query definition name; borrowed only for callback. */
  uint16_t array_count, array_index;
  int32_t byte_cursor;
  const char *result_name; /* NULL for misses; borrowed. */
  uint8_t base_register, register_index, field_value_kind;
  uint16_t field_size;
  uint8_t origin_kind, origin_base_register, provenance_kind;
  int32_t origin_displacement;
  uint32_t producer_offset;
  uint8_t has_source_root;
  uint8_t pointer_value_known;
  uint8_t hardware_input_available;
  const char *hardware_inputs_json; /* Converged platform domain; callback-borrowed. */
  const char *semantic_inputs_json; /* Optional observed cell/effect, not a closure proof. */
} M68kRoutineDependency;
typedef int (*M68kRoutineInputProvider)(void *,uint32_t,uint32_t,M68kRoutineInputDefinition *);
typedef int (*M68kRoutineDependencySink)(void *,const M68kRoutineDependency *);
typedef struct M68kRoutineInputs {
  void *user;
  M68kRoutineInputProvider provide;
  M68kRoutineDependencySink record;
  uint32_t consumer_section, consumer_offset;
  uint8_t failed;
  const uint32_t *exit_targets; /* Explicit admitted source-code boundaries. */
  size_t exit_target_count;
  M68kRegionStorage *storage_output; /* Disposable contribution, not publication permission. */
  M68kRegionEffects *effect_output;
  const M68kRegionEffects *effect_import; /* Borrowed prior partition, same region. */
  M68kRoutineNodeWorkspace *node_workspace; /* Optional operation-owned capacity, never solver facts. */
  const M68kRoutineAcceptedCall *accepted_calls;
  size_t accepted_call_count;
  const M68kRoutineParticipant *participants;
  size_t participant_count;
} M68kRoutineInputs;
typedef struct M68kRoutineSolveReport {
  size_t nodes, visits, recorded_nodes, entry_reads;
  size_t node_bytes, offset_index_bytes, presence_heap_bytes, graph_arena_owned_bytes;
  size_t word_scratch_owned_bytes, word_scratch_peak_bytes, word_scratch_uses;
  size_t node_state_capacity_bytes, node_state_live_bytes;
  size_t typed_state_copy_calls, typed_state_copy_bytes, typed_state_copy_capacity_bytes;
  size_t typed_state_clear_calls, typed_state_clear_bytes, typed_state_clear_capacity_bytes;
  size_t fixed_state_copy_calls, fixed_state_copy_bytes;
  size_t owned_state_copy_calls, owned_state_copy_bytes, owned_state_reserve_copy_bytes, scalar_word_copy_bytes;
  size_t slot_requested_bytes,slot_live_bytes,slot_peak_bytes,slot_reservations,slot_reuses;
  size_t slot_arena_owned_bytes,slot_arena_peak_capacity;
  double cpu_seconds;
  const char *reason;
} M68kRoutineSolveReport;
int m68k_render_lookup_build_region(M68kRenderLookup *,const M68kObject *,const M68kDecodeIR *,const M68kFactIR *,const M68kAnalysisPolicy *,uint8_t **);
int m68k_render_lookup_build_region_borrowed(M68kRenderLookup *,const M68kObject *,const M68kDecodeIR *,const M68kFactIR *,const M68kAnalysisPolicy *,uint8_t **,Arena *);
void m68k_routine_workspace_destroy(M68kRoutineNodeWorkspace *);
Arena *m68k_region_pipeline_views(M68kRoutineNodeWorkspace *,const void *,uint32_t,uint32_t);
int m68k_facts_v2_visit_named_labels(const M68kObject *,const M68kAnalysisPolicy *,
 int (*)(void *,uint32_t,uint32_t,uint8_t),void *);
int m68k_facts_v2_join_source_labels(const M68kObject *,const M68kDecodeIR *,
 const M68kAnalysisPolicy *,const M68kFactIR *,M68kFactIR *);
int m68k_render_accepted_region_program(const uint8_t *,uint32_t,uint32_t,
 const M68kAcceptedInstructionDefinition *,size_t,const M68kDefinitionIO *,uint32_t,uint32_t,
 const M68kAnalysisPolicy *,const M68kAnalysisPolicy *,const M68kRoutineAcceptedCall *,size_t,
 M68kRoutineDependencySink,void *,M68kRoutineDependencySink,void *,char **);
void *m68k_accepted_region_input_create(const uint8_t *,uint32_t,uint32_t,
 const M68kAcceptedInstructionDefinition *,size_t,const M68kDefinitionIO *,uint32_t,uint32_t);
int m68k_accepted_region_input_coverage(void *,uint32_t);
void m68k_accepted_region_input_destroy(void *);
int m68k_render_accepted_region_program_update(void *,const M68kAnalysisPolicy *,
    const M68kRoutineAcceptedCall *,size_t,M68kRoutineDependencySink,void *,char **);
int m68k_render_accepted_region_program_prepared(void *,const M68kAnalysisPolicy *,const M68kAnalysisPolicy *,
 const M68kRoutineAcceptedCall *,size_t,M68kRoutineDependencySink,void *,M68kRoutineDependencySink,void *,char **);
int m68k_render_ir_preview_emit_prepared_range(const M68kObject *,const M68kDecodeIR *,M68kRenderLookup *,
 const M68kAnalysisPolicy *,uint8_t **,uint8_t **,uint32_t,uint32_t,M68kRenderIRPreview *,const M68kSourceAnalysisIR *);
int m68k_render_source_plan_generation_json_alloc_v2(const M68kObject *,const M68kRenderPlan *,int,char **);
int m68k_analysis_render_lookup_accepted_calls(const M68kRenderLookup *,size_t,uint32_t,const char *);
int m68k_render_region_bundle(const uint8_t *,uint32_t,const M68kAcceptedInstructionDefinition *,size_t,
 const M68kAnalysisPolicy *,const M68kAnalysisPolicy *,uint32_t,uint32_t,uint32_t,
 const M68kRoutineInputDefinition *,const M68kRoutineInputDefinition *,
 M68kRoutineDependencySink,void *,M68kRoutineDependencySink,void *,const M68kAcceptedSourceGlobals *,const uint32_t *,size_t,const M68kRoutineAcceptedCall *,size_t,char **);
int m68k_render_region_bundle_shared(const uint8_t *,uint32_t,const M68kAcceptedInstructionDefinition *,size_t,
 const M68kAnalysisPolicy *,const M68kAnalysisPolicy *,uint32_t,uint32_t,uint32_t,
 const M68kRoutineInputDefinition *,const M68kRoutineInputDefinition *,
 M68kRoutineDependencySink,void *,M68kRoutineDependencySink,void *,const M68kAcceptedSourceGlobals *,const uint32_t *,size_t,const M68kRoutineAcceptedCall *,size_t,char **,M68kRoutineNodeWorkspace *,uint32_t);
int m68k_render_routine_source_definitions(const uint8_t *,uint32_t,
  const M68kAcceptedInstructionDefinition *,size_t,const M68kAnalysisPolicy *,uint32_t,uint32_t,
  const M68kRoutineRegisterInput *,size_t,const M68kRoutineRegisterInput *,size_t,char **);
int m68k_render_routine_layout_definitions(const uint8_t *,uint32_t,
  const M68kAcceptedInstructionDefinition *,size_t,const M68kAnalysisPolicy *,const M68kAnalysisPolicy *,
  uint32_t,uint32_t,const M68kRoutineRegisterInput *,size_t,const M68kRoutineRegisterInput *,size_t,char **);
int m68k_render_call_source_context(const uint8_t *,uint32_t,
  const M68kAcceptedInstructionDefinition *,size_t,const M68kAnalysisPolicy *,uint32_t,uint32_t,
  const M68kRoutineInputDefinition *,uint32_t,char **);
int m68k_render_call_source_inputs(const uint8_t *,uint32_t,
  const M68kAcceptedInstructionDefinition *,size_t,const M68kAnalysisPolicy *,uint32_t,uint32_t,
  const M68kRoutineRegisterInput *,size_t,char **);
int m68k_analysis_render_lookup_solve_source_region(M68kRenderLookup *,const M68kDecodeIR *,
  uint8_t **,uint32_t,uint32_t,M68kRoutineInputs *,M68kRoutineSolveReport *);
int m68k_analysis_render_lookup_solve_routine(M68kRenderLookup *,const M68kDecodeIR *,
  uint8_t **,uint32_t,uint32_t,M68kRoutineInputs *,M68kRoutineSolveReport *);

struct M68kRenderLookup {
  const M68kRoutineAcceptedCall *accepted_calls; /* borrowed checked input; no retained solver state */
  size_t accepted_call_count;

  M68kRoutineInputs *routine_inputs; /* Borrowed during a bounded solve only. */
  M68kRoutineNodeWorkspace *operation_workspace; /* storage only, never entry meanings */
  /* Observe converged source dependencies without supplying entry state or
   * changing the ordinary solver's root/call policy. */
  M68kRoutineDependencySink definition_dependencies;
  void *definition_dependencies_user;
  const M68kFactIR *control_facts; /* Borrowed for this source-analysis lifetime. */
  M68kRenderClosedDispatch *dispatch_requests; /* Non-admitting snapshots before loop storage loans. */
  size_t dispatch_request_count, dispatch_request_capacity;
  M68kRenderClosedDispatch *closed_dispatches;
  size_t closed_dispatch_count, closed_dispatch_capacity;
  struct M68kRenderTypedFlowWorkflow *pending_source_flow;
  uint8_t retain_edit_flow; /* Review-only transient candidate, never persisted. */
  M68kRenderSourceReadRequest *source_read_requests;
  size_t source_read_request_count, source_read_request_capacity;
  M68kRenderSourceDomain *source_domains;
  size_t source_domain_count, source_domain_capacity;
  uint8_t source_domain_pass_done, source_domain_error;
  uint32_t selected_source_extent; /* exact operation loan, not raw extent */
  uint16_t *tagged_layout_ids; /* Sparse policy index, shared by every flow state. */
  size_t tagged_layout_count;
  M68kRenderScalarReadRelation *scalar_read_relations;
  size_t scalar_read_relation_count, scalar_read_relation_capacity;
  size_t *scalar_read_index;
  size_t scalar_read_index_capacity;
  M68kRenderStaticRecordArray *static_record_arrays;
  size_t static_record_array_count;
  Arena *arena;
  uint8_t borrowed_arena;
  struct M68kTypedSlotPool *typed_values;
  struct M68kAffineEntryContext *affine_entry_context;
  uint8_t suppress_address_value_observations; /* Intermediate CFG states are non-admitting. */
  M68kIncompleteAnalysisIR *typed_flow_incomplete;
  size_t typed_flow_incomplete_count;
  size_t typed_flow_incomplete_capacity;
  /* Rendering-only bootstrap replacement. Original analysis views stay intact;
   * helper bytes are emitted in their containing image/storage view. */
  const M68kBootstrapContractIR *render_in_place_helper_contract;
  uint8_t **labels;
  uint8_t **label_target_refs;
  uint8_t **label_statement_refs;
  uint8_t **storage_label_target_refs;
  const char ***object_symbol_labels;
  const M68kFact ***relocations;
  const M68kFact ***anchors;
  uint8_t **block_starts;
  uint32_t **block_start_before_or_at;
  uint16_t **render_boundary_flags;
  uint32_t *label_extents;
  uint32_t *label_target_ref_extents;
  uint32_t *label_statement_ref_extents;
  uint32_t *storage_label_target_ref_extents;
  uint32_t *object_symbol_label_extents;
  uint32_t *relocation_extents;
  uint32_t *anchor_extents;
  uint32_t *block_start_extents;
  uint32_t *block_start_before_or_at_extents;
  uint32_t *render_boundary_extents;
  size_t section_count;
  const M68kObject *object;
  const M68kAnalysisPolicy *policy;
  uint8_t build_complete;
  uint8_t reserved0[7];
  M68kRenderGlobalBaseSlot *global_base_slots;
  size_t global_base_slot_count;
  size_t global_base_slot_capacity;
  M68kRenderBaseFieldSlot *base_field_slots;
  size_t base_field_slot_count;
  size_t base_field_slot_capacity;
  M68kRenderAppSlotRef *app_slot_refs;
  size_t app_slot_ref_count;
  size_t app_slot_ref_capacity;
  /* Frozen, source-ordered view of converged access facts; canonical order is unchanged. */
  const M68kRenderAppSlotRef **app_slot_ref_index;
  M68kRenderLayoutFieldUse *layout_field_uses;
  size_t layout_field_use_count;
  size_t layout_field_use_capacity;
  M68kRenderDeviceInstance *device_instances;
  size_t device_instance_count;
  size_t device_instance_capacity;
  M68kRenderDeviceCall *device_calls;
  size_t device_call_count;
  size_t device_call_capacity;
  M68kRenderRuntimeAddressRef *runtime_address_refs;
  size_t runtime_address_ref_count;
  size_t runtime_address_ref_capacity;
  M68kRenderRuntimeAddressRefIndex **runtime_address_ref_indices;
  uint32_t *runtime_address_ref_index_extents;
  M68kRenderInferredRuntimeAddressRef *inferred_runtime_address_refs;
  size_t inferred_runtime_address_ref_count;
  size_t inferred_runtime_address_ref_capacity;
  M68kRenderRuntimeAddressRange *runtime_address_ranges;
  size_t runtime_address_range_count;
  size_t runtime_address_range_capacity;
  M68kRenderCodeStartRef *code_start_refs;
  size_t code_start_ref_count;
  size_t code_start_ref_capacity;
  M68kRenderViolationRef *violation_refs;
  size_t violation_ref_count;
  size_t violation_ref_capacity;
  M68kRenderXref *xrefs;
  size_t xref_count;
  size_t xref_capacity;
  M68kRenderIndexedVectorWrapper *indexed_vector_wrappers;
  size_t indexed_vector_wrapper_count;
  size_t indexed_vector_wrapper_capacity;
  M68kRenderRecoveredFunctionArg *recovered_function_args;
  size_t recovered_function_arg_count;
  size_t recovered_function_arg_capacity;
  M68kRenderPlatformDerivedSummary *platform_derived_summaries;
  size_t platform_derived_summary_count;
  size_t platform_derived_summary_capacity;
  M68kRenderInferredFunctionSummary *inferred_function_summaries;
  size_t inferred_function_summary_count;
  size_t inferred_function_summary_capacity;
  uint8_t inferred_function_summaries_ready;
  M68kRenderObservedCallbackTable *observed_callback_tables;
  size_t observed_callback_table_count;
  size_t observed_callback_table_capacity;
  M68kRenderTypedSlotEffect *typed_slot_effects;
  size_t typed_slot_effect_count;
  size_t typed_slot_effect_capacity;
  M68kControlWordSelectorProof *control_word_selectors;
  size_t control_word_selector_count;
  M68kRenderTypedAccess *typed_accesses;
  size_t typed_access_count;
  size_t typed_access_capacity;
  M68kRenderHardwareAddressUse *hardware_address_uses;
  size_t hardware_address_use_count;
  size_t hardware_address_use_capacity;
  M68kRenderAffineAddressUse *affine_address_uses;
  size_t affine_address_use_count;
  size_t affine_address_use_capacity;
  M68kRenderUnresolvedTypedAccess *unresolved_typed_accesses;
  size_t unresolved_typed_access_count;
  size_t unresolved_typed_access_capacity;
  M68kRenderTypedAddressConsumer *address_value_consumers;
  size_t address_value_consumer_count;
  size_t address_value_consumer_capacity;
  M68kFunctionSummaryUseIR *function_summary_uses;
  size_t function_summary_use_count;
  size_t function_summary_use_capacity;
  M68kPlatformCallThunkIR *platform_call_thunks;
  size_t platform_call_thunk_count;
  size_t platform_call_thunk_capacity;
  M68kRenderBootblockDiskRead *bootblock_disk_reads;
  size_t bootblock_disk_read_count;
  size_t bootblock_disk_read_capacity;
  M68kRenderBootblockRuntimeCopy *bootblock_runtime_copies;
  size_t bootblock_runtime_copy_count;
  size_t bootblock_runtime_copy_capacity;
  M68kRenderTypedAppSlot *typed_app_slots;
  size_t typed_app_slot_count;
  size_t typed_app_slot_capacity;
  uint8_t record_region_storage, region_only;
  M68kRenderTypedStorageSlot *typed_storage_slots;
  size_t typed_storage_slot_count;
  size_t typed_storage_slot_capacity;
  M68kRenderInstructionComment *instruction_comments;
  size_t instruction_comment_count;
  size_t instruction_comment_capacity;
  M68kRenderStringSpan *string_spans;
  size_t string_span_count;
  size_t string_span_capacity;
  M68kRenderRangeOwnershipView *range_ownerships;
  size_t range_ownership_count;
  size_t range_ownership_capacity;
  M68kAnalysisStructuredDataItem *auto_structured_data_items;
  size_t auto_structured_data_item_count;
  size_t auto_structured_data_item_capacity;
  size_t **instruction_comment_indices;
  uint32_t *instruction_comment_extents;
  size_t **auto_structured_data_item_indices;
  uint32_t *auto_structured_data_item_index_extents;
  size_t **string_span_indices;
  uint32_t *string_span_index_extents;
};

Arena *render_lookup_arena(M68kRenderLookup *lookup);
void *render_lookup_calloc(M68kRenderLookup *lookup, size_t count, size_t size);
void *render_lookup_grow_array(M68kRenderLookup *lookup, const void *old_items, size_t old_count,
  size_t item_size, size_t new_capacity);
void render_lookup_mark_boundary_flag(M68kRenderLookup *lookup, size_t section_index, uint32_t offset,
  uint16_t flag);
uint16_t render_lookup_boundary_flags(const M68kRenderLookup *lookup, size_t section_index, uint32_t offset);
void render_lookup_mark_label_target_ref(M68kRenderLookup *lookup, size_t section_index, uint32_t offset);
void render_lookup_mark_label_statement_ref(M68kRenderLookup *lookup, size_t section_index, uint32_t offset);
void render_lookup_mark_storage_label_target_ref(M68kRenderLookup *lookup, size_t section_index, uint32_t offset);

void format_numeric_value(char *buffer, size_t buffer_size, uint32_t size, uint32_t value);
uint8_t format_lookup_asm_label_with_generation(const M68kRenderLookup *lookup, char *buf, size_t buf_size,
    size_t section_index, uint32_t offset);
const M68kAnalysisStructuredDataItem *lookup_structured_data_item_at_offset(const M68kRenderLookup *lookup,
    size_t section_index, uint32_t offset);
const M68kAnalysisStructuredDataItem *lookup_structured_data_item_covering_offset(const M68kRenderLookup *lookup,
    size_t section_index, uint32_t offset);
int lookup_range_ownership_at_offset(const M68kRenderLookup *lookup, size_t section_index, uint32_t offset,
    M68kRenderRangeOwnershipView *out_range);
int lookup_range_ownership_covering_offset(const M68kRenderLookup *lookup, size_t section_index, uint32_t offset,
    M68kRenderRangeOwnershipView *out_range);
int lookup_range_ownership_at_index(const M68kRenderLookup *lookup, size_t index,
    M68kRenderRangeOwnershipView *out_range);
int render_lookup_add_range_ownership_for_structured_item(M68kRenderLookup *lookup, size_t section_index,
    uint8_t structured_item_source, size_t structured_item_index, const M68kAnalysisStructuredDataItem *item);
int structured_data_item_comment(const M68kAnalysisStructuredDataItem *item, char *comment,
    size_t comment_size);
int structured_data_item_render_comment(const M68kAnalysisPolicy *policy, const M68kDecodeSectionIR *section,
    const M68kAnalysisStructuredDataItem *item, char *comment, size_t comment_size);
int structured_data_item_symbolic_operand_expr(const M68kAnalysisPolicy *policy, const M68kDecodeSectionIR *section,
    const M68kAnalysisStructuredDataItem *item, char *expr, size_t expr_size);
void record_source_export_failure(M68kRenderIRPreview *preview, M68kSourceExportFailureKind kind, size_t section_index,
    uint32_t offset, uint32_t aux_offset);
void record_numeric_runtime_ref(M68kRenderIRPreview *preview, const M68kFact *fact);
int lookup_offset_is_inside_relocation_payload(const M68kRenderLookup *lookup, size_t section_index,
    uint32_t offset);
int lookup_has_label(const M68kRenderLookup *lookup, size_t section_index, uint32_t offset);
int lookup_has_renderable_label(const M68kRenderLookup *lookup, size_t section_index, uint32_t offset);
int lookup_structured_long_table_targets_offset(const M68kRenderLookup *lookup, size_t section_index,
    uint32_t offset);
int lookup_label_has_explicit_name(const M68kRenderLookup *lookup, size_t section_index, uint32_t offset);
int lookup_structured_field_has_explicit_label(const M68kRenderLookup *lookup,
    const M68kAnalysisStructuredDataItem *item, size_t section_index, uint32_t offset);
int lookup_label_statement_ref_is_semantic_runtime_data(const M68kRenderLookup *lookup,
  size_t section_index, uint32_t offset);
int lookup_label_has_statement_ref(const M68kRenderLookup *lookup, size_t section_index, uint32_t offset);
int lookup_should_emit_label_statement(const M68kRenderLookup *lookup, const M68kDecodeSectionIR *section,
    const uint8_t *accepted_start, size_t section_index, uint32_t offset);
uint32_t lookup_code_block_start_before_or_at(const M68kRenderLookup *lookup, size_t section_index,
  uint32_t offset);
int lookup_source_runtime_address(const M68kRenderLookup *lookup, size_t section_index,
  uint32_t source_offset, uint32_t *out_runtime_address);
int lookup_runtime_unique_source_point(const M68kRenderLookup *,uint32_t,size_t *,uint32_t *);
int lookup_source_unique_runtime_span(const M68kRenderLookup *lookup, size_t section_index,
  uint32_t source_offset, uint32_t width, uint32_t *out_runtime_address);
int lookup_runtime_range_materialization(const M68kRenderLookup *lookup, const M68kFact *range,
  uint8_t *out_materialized, uint8_t *out_reason, M68kRuntimeViewRelationshipIR *out_relationship);
int lookup_source_has_materialized_runtime_address(const M68kRenderLookup *lookup, size_t section_index,
  uint32_t source_offset, uint32_t runtime_address);
int lookup_source_should_render_runtime_label(const M68kRenderLookup *lookup, size_t section_index,
  uint32_t source_offset, uint32_t *out_runtime_address);
int lookup_source_offset_is_materialized_runtime_range_start(const M68kRenderLookup *lookup, size_t section_index,
  uint32_t source_offset);
int lookup_source_logical_address(const M68kRenderLookup *lookup, size_t section_index,
  uint32_t source_offset, uint32_t *out_logical_address);
const char *lookup_global_base_slot_library(const M68kRenderLookup *lookup, size_t section_index,
    uint32_t offset);
const char *lookup_base_field_slot_library(const M68kRenderLookup *lookup, const char *owner_name,
    int16_t displacement);
const char *lookup_app_base_field_slot_library(const M68kRenderLookup *lookup, int16_t displacement);
int library_base_can_use_app_extension_slot(const char *owner_name, int16_t displacement);
int lookup_base_field_slot_symbol_name(const M68kRenderLookup *lookup, const char *owner_name,
    int16_t displacement, char *symbol_name, size_t symbol_name_size);
int lookup_app_base_field_slot_symbol_name(const M68kRenderLookup *lookup, int16_t displacement,
    char *symbol_name, size_t symbol_name_size);
int lookup_typed_app_slot_field_symbol_name(const M68kRenderLookup *lookup, int16_t displacement,
  char *base_symbol, size_t base_symbol_size, char *field_expr, size_t field_expr_size,
  int32_t *out_field_offset);
const char *lookup_indexed_vector_wrapper_library(const M68kRenderLookup *lookup, size_t section_index,
    uint32_t offset);
void render_asm_base_layout_rs(M68kRenderIRPreview *preview, const M68kRenderLookup *lookup,
  const M68kDecodeIR *decode);
size_t base_layout_slot_capacity_for_lookup(const M68kRenderLookup *lookup);
int base_layout_collect_slots(const M68kRenderLookup *lookup,
  const M68kDecodeIR *decode, M68kBaseLayoutSlot *slots, size_t slot_capacity, size_t *out_slot_count,
  int *out_has_resident_context, int *out_has_app_sizeof_value, int32_t *out_base_offset,
  int32_t *out_app_sizeof_value);
size_t base_layout_prepare_groups(M68kBaseLayoutSlot *slots, size_t slot_count,
  M68kBaseLayoutGroup *layouts, size_t layout_capacity, int32_t app_base_offset,
  int has_resident_context, int has_app_sizeof_value, int32_t app_sizeof_value);
void render_asm_org(M68kRenderIRPreview *preview, uint32_t logical_address);
void render_asm_sync_logical_pc(M68kRenderIRPreview *preview, const M68kRenderLookup *lookup,
  size_t section_index, uint32_t source_offset, uint32_t *io_logical_pc);
void platform_state_clear_data_lvo(M68kRenderPlatformState *state, uint8_t reg_index);
int platform_state_name_is_app_base(const char *name);
int platform_state_set_named_base_value(M68kRenderPlatformState *state, const M68kAnalysisPolicy *policy,
    uint8_t register_kind, uint8_t register_index, const char *base_symbol);
void platform_state_set_register_library(M68kRenderPlatformState *state, uint8_t reg_index,
  const char *library_name);
int operand_is_address_displacement_local(const M68kOperandIR *operand, uint8_t *out_reg,
  int16_t *out_displacement);
int operand_is_address_memory_local(const M68kOperandIR *operand, uint8_t *out_reg,
  int16_t *out_displacement);
int operand_is_address_register_local(const M68kOperandIR *operand, uint8_t reg_index);
int operand_is_absolute_address_local(const M68kOperandIR *operand, uint32_t address);
int operand_absolute_offset_local(const M68kOperandIR *operand, uint32_t *out_offset);
int operand_is_postinc_a7_local(const M68kOperandIR *operand);
int operand_is_data_register_local(const M68kOperandIR *operand, uint8_t *out_reg);
int operand_address_register_index_local(const M68kOperandIR *operand, uint8_t *out_reg);
uint8_t app_slot_access_kind_from_instruction(const M68kInstructionIR *instruction, size_t operand_index);
uint8_t app_slot_access_size_from_instruction(const M68kInstructionIR *instruction, size_t operand_index, uint8_t access_kind);
uint8_t render_app_base_evidence_kind(const M68kRenderLookup *lookup,
  const M68kRenderPlatformState *state, uint8_t base_reg, int16_t displacement, uint8_t access_size);
void hardware_relative_transfer_linear(M68kRenderPlatformState *state, const M68kRenderPlatformState *before,
  const M68kInstructionIR *instruction);
int render_state_operand_uses_app_base(const M68kRenderPlatformState *state, uint8_t base_reg,
  int16_t displacement);
int candidate_lea_known_amiga_name_to_address_reg(const M68kRenderLookup *lookup,
  const M68kDecodeSectionIR *section, const M68kDecodeCandidate *candidate, uint8_t *out_reg, char *out_name,
  size_t out_size);
int reglist_contains_data_register_local(const M68kOperandIR *operand, uint8_t reg_index);
int reglist_contains_address_register_local(const M68kOperandIR *operand, uint8_t reg_index);
int accepted_start_at(const M68kDecodeSectionIR *section, const uint8_t *accepted_start, uint32_t offset);
int candidate_direct_target(const M68kDecodeCandidate *candidate, size_t *out_section_index,
  uint32_t *out_target);
int candidate_direct_control_target(const M68kRenderLookup *lookup, size_t source_section_index,
  const M68kDecodeCandidate *candidate, size_t *out_section_index, uint32_t *out_target);
int candidate_direct_same_section_target(const M68kDecodeCandidate *candidate, size_t section_index,
  uint32_t *out_target);
int candidate_terminates_a6_state(const M68kDecodeCandidate *candidate);
int render_lookup_add_indexed_vector_wrapper(M68kRenderLookup *lookup, size_t section_index, uint32_t offset,
  uint8_t index_reg, const char *library_name);
int render_lookup_add_runtime_address_ref(M68kRenderLookup *lookup, const M68kFact *fact);
int render_lookup_add_runtime_address_range(M68kRenderLookup *lookup, const M68kFact *fact);
int render_lookup_add_code_start_ref(M68kRenderLookup *lookup, const M68kFact *fact);
int render_lookup_add_violation_ref(M68kRenderLookup *lookup, const M68kFact *fact);
int render_lookup_add_storage_xref(M68kRenderLookup *lookup, size_t section_index, uint32_t offset,
  size_t target_section_index, uint32_t target_offset);
int render_lookup_add_pc_relative_xrefs(M68kRenderLookup *lookup, const M68kDecodeIR *decode,
  uint8_t **accepted_start);
uint8_t symbol_ref_kind_for_operand(const M68kOperandIR *operand);
int render_lookup_add_instruction_comment(M68kRenderLookup *lookup, size_t section_index, uint32_t offset,
  const char *comment);
int render_lookup_add_recovered_function_arg(M68kRenderLookup *lookup, size_t section_index,
  uint32_t function_offset, uint16_t stack_offset, uint8_t reg_kind, uint8_t reg_index,
  const PlatformFactsV2CallInput *input);
int render_lookup_add_platform_derived_summary(M68kRenderLookup *lookup, size_t section_index,
    uint32_t target_offset, const AmigaOsLibraryVectorInfo *vector);
int render_lookup_add_function_summary_use(M68kRenderLookup *lookup, const M68kFunctionSummaryUseIR *use);
int render_lookup_add_typed_slot_effect(M68kRenderLookup *lookup, size_t section_index, uint32_t offset,
  int16_t displacement, const AmigaOsCallOutputInfo *output);
int render_lookup_add_typed_app_slot(M68kRenderLookup *lookup, int16_t displacement, uint16_t struct_id,
    size_t source_section_index, uint32_t source_offset, int *out_added);
int render_lookup_add_typed_app_slot_region(M68kRenderLookup *lookup, int16_t displacement, uint16_t struct_id,
    size_t source_section_index, uint32_t source_offset, int *out_added);
int render_lookup_add_typed_storage_slot(M68kRenderLookup *lookup, uint8_t kind, size_t section_index,
  int32_t displacement, uint32_t address, const M68kRenderTypedStoredValue *value,
  size_t source_section_index, uint32_t source_offset, int *out_added);
int render_lookup_conflict_typed_storage_slot(M68kRenderLookup *lookup, uint8_t kind, size_t section_index,
  int32_t displacement, uint32_t address, size_t source_section_index, uint32_t source_offset, int *out_added);
/* Shared read-only inline-object projection; never a pointer-cell insertion. */
size_t render_lookup_inline_app_region_count(const M68kRenderLookup *lookup);
int render_lookup_inline_app_region_at(const M68kRenderLookup *lookup, size_t index,
    int16_t *displacement, uint16_t *struct_id, const char **symbol);
uint16_t render_lookup_struct_id(const M68kRenderLookup *lookup, const char *name);
uint16_t render_lookup_struct_size(const M68kRenderLookup *lookup, uint16_t struct_id);
const char *render_lookup_struct_name(const M68kRenderLookup *lookup, uint16_t struct_id);
int render_lookup_struct_field_expression(const M68kRenderLookup *lookup, uint16_t struct_id,
    int16_t displacement, char *expression, size_t expression_size);
int render_lookup_add_typed_access(M68kRenderLookup *lookup, size_t section_index, uint32_t offset,
    uint8_t operand_index, uint8_t base_reg, int16_t displacement, uint16_t root_struct_id,
    const AmigaOsResolvedStructFieldInfo *field, const char *field_expr,
    const M68kRenderTypedProvenance *provenance);
int render_lookup_add_unresolved_typed_access(M68kRenderLookup *lookup, size_t section_index, uint32_t offset,
  uint8_t operand_index, uint8_t base_reg, int32_t displacement, uint16_t root_struct_id, uint16_t struct_size,
  uint8_t access_size, uint8_t refinement_applied, uint16_t refined_struct_id,
  const M68kRenderTypedProvenance *provenance);
const char *render_lookup_device_name_for_call(const M68kRenderLookup *lookup, size_t section_index,
  uint32_t offset);
int render_lookup_add_string_span(M68kRenderLookup *lookup, size_t section_index, uint32_t offset,
  uint32_t size);
const char *lookup_instruction_comment(const M68kRenderLookup *lookup, size_t section_index, uint32_t offset);
const M68kAnalysisManualRepresentation *lookup_manual_operand_representation(
    const M68kRenderLookup *lookup, size_t section_index, uint32_t offset, size_t operand_index);
const M68kRenderStringSpan *lookup_string_span_at_offset(const M68kRenderLookup *lookup, size_t section_index,
  uint32_t offset);
int append_comment_part_local(char *comment, size_t comment_size, const char *part);
const AmigaOsLibraryVectorInfo *resolve_amiga_direct_wrapper_vector_at(const M68kRenderLookup *lookup,
  const M68kDecodeIR *decode, uint8_t **accepted_start, size_t section_index, uint32_t wrapper_offset,
  unsigned depth);
const AmigaOsLibraryVectorInfo *resolve_amiga_direct_wrapper_call_vector_depth(const M68kRenderLookup *lookup,
  const M68kDecodeIR *decode, uint8_t **accepted_start, size_t source_section_index,
  const M68kDecodeCandidate *candidate, unsigned depth);
const AmigaOsLibraryVectorInfo *resolve_amiga_direct_wrapper_call_vector(const M68kRenderLookup *lookup,
  const M68kDecodeIR *decode, uint8_t **accepted_start, size_t source_section_index,
  const M68kDecodeCandidate *candidate);
const AmigaOsLibraryVectorInfo *resolve_amiga_local_helper_call_vector_depth(const M68kRenderLookup *lookup,
  const M68kDecodeIR *decode, uint8_t **accepted_start, size_t source_section_index,
  const M68kDecodeCandidate *candidate, unsigned depth);
const AmigaOsLibraryVectorInfo *resolve_amiga_local_helper_call_vector(const M68kRenderLookup *lookup,
  const M68kDecodeIR *decode, uint8_t **accepted_start, size_t source_section_index,
  const M68kDecodeCandidate *candidate);
void attach_known_instruction_relocations(const M68kRenderLookup *lookup, size_t section_index,
  const M68kDecodeCandidate *candidate, M68kInstructionIR *instruction);

char ascii_lower_local(char c);
int ascii_char_is_symbol_local(char c, int first);
int asm_symbol_name_is_safe_local(const char *name);
int ascii_contains_case_local(const char *text, const char *needle);
int amiga_unknown_base_register_owner_name(uint8_t base_reg, char *buf, size_t buf_size);
int amiga_vector_call_input_by_register(const AmigaOsLibraryVectorInfo *vector,
  uint8_t reg_kind, uint8_t reg_index, PlatformFactsV2CallInput *out_input);
const AmigaOsLibraryVectorInfo *attach_amiga_lvo_symbol_if_known(const M68kRenderLookup *lookup, const M68kRenderPlatformState *state,
  M68kInstructionIR *instruction);
const AmigaOsLibraryVectorInfo *attach_amiga_lvo_immediate_if_known(const M68kRenderLookup *lookup,
  const M68kDecodeSectionIR *section, const uint8_t *accepted_start, const M68kDecodeCandidate *candidate,
  M68kInstructionIR *instruction);
int base_field_slot_is_base_pointer(const M68kRenderBaseFieldSlot *slot);
int candidate_calls_a6_lvo(const M68kDecodeCandidate *candidate, int16_t *out_lvo);
int candidate_calls_a6_data_indexed_vector(const M68kDecodeCandidate *candidate, uint8_t *out_index_reg);
int candidate_has_local_helper_summary_fallthrough(const M68kDecodeCandidate *candidate);
int candidate_has_non_call_control_target(const M68kDecodeCandidate *candidate);
int candidate_is_accepted_start(const M68kDecodeSectionIR *section, const uint8_t *accepted_start,
  const M68kDecodeCandidate *candidate);
int candidate_loads_data_lvo_immediate(const M68kDecodeCandidate *candidate, uint8_t *out_reg,
  int16_t *out_lvo);
int candidate_loads_relocated_global_slot_to_a6(const M68kRenderLookup *lookup, size_t section_index,
  const M68kDecodeCandidate *candidate, size_t *out_target_section, uint32_t *out_target_offset);
int candidate_writes_a6_unknown(const M68kDecodeCandidate *candidate);
const M68kDecodeCandidate *find_candidate_at_offset_local(const M68kDecodeSectionIR *section, uint32_t offset);
int find_unique_relocation_operand(const M68kDecodeCandidate *candidate, const M68kFact *relocation,
  size_t *out_operand_index);
int instruction_is_local_wrapper_cleanup(const M68kInstructionIR *instruction);
uint16_t render_base_field_slot_pointer_struct_id(const M68kRenderBaseFieldSlot *slot);
uint16_t lookup_app_base_field_slot_struct_id(const M68kRenderLookup *lookup, int16_t displacement);
uint16_t lookup_base_field_slot_struct_id(const M68kRenderLookup *lookup, const char *owner_name,
  int16_t displacement);
int lookup_has_amiga_resident_library_context(const M68kRenderLookup *lookup);
const M68kFact *lookup_relocation_at(const M68kRenderLookup *lookup, size_t section_index, uint32_t offset);
void platform_state_apply_policy_register_seeds(M68kRenderPlatformState *state, const M68kAnalysisPolicy *policy,
  size_t section_index, uint32_t offset);
void platform_state_update_data_lvo_after_instruction(M68kRenderPlatformState *state,
  const M68kInstructionIR *instruction);
void platform_state_update_after_instruction(M68kRenderPlatformState *state, const M68kRenderLookup *lookup,
  const M68kInstructionIR *instruction);
void platform_state_note_call_result_after_instruction(M68kRenderPlatformState *state,
  const M68kInstructionIR *instruction, const AmigaOsLibraryVectorInfo *vector);
uint32_t render_section_extent(const M68kDecodeSectionIR *section);
uint32_t render_source_metadata_extent(const M68kDecodeSectionIR *section);
int render_lookup_require_source_offset(const M68kRenderLookup *,size_t,uint32_t);
int render_cfg_candidate_has_fallthrough(const M68kDecodeCandidate *candidate);
int render_lookup_add_indexed_vector_wrapper_branch_aliases(M68kRenderLookup *lookup,
  const M68kDecodeSectionIR *section, const uint8_t *accepted_start, uint32_t indexed_entry,
  uint8_t index_reg, const char *library_name);
const AmigaOsLibraryVectorInfo *resolve_amiga_indexed_wrapper_call_vector(const M68kRenderLookup *lookup,
  const M68kRenderPlatformState *state, const M68kDecodeSectionIR *section, const M68kDecodeCandidate *candidate);
void attach_operand_label_symbol(const M68kRenderLookup *lookup, M68kInstructionIR *instruction,
  size_t operand_index, size_t source_section_index, uint32_t source_offset, size_t target_section_index,
  uint32_t target_offset);
typedef struct M68kSourceAnalysisBuildStats {
  uint32_t platform_base_slot_count;
  uint32_t platform_call_count;
  uint32_t platform_effect_count;
} M68kSourceAnalysisBuildStats;

typedef struct M68kPlatformAnalysisPassStats {
  double pass_seconds;
  double base_slot_seconds;
  double call_summary_seconds;
  double typed_ref_seconds;
  double typed_summary_seconds;
  double typed_graph_seconds;
  double typed_flow_seconds;
  double typed_callback_seconds;
  double call_comment_seconds;
  double app_slot_seconds;
  double runtime_data_seconds;
  double hardware_data_seconds;
  double generic_data_seconds;
} M68kPlatformAnalysisPassStats;

typedef struct M68kTypedCallContractReport {
  uint32_t entry,stop_offset;
  uint8_t present,declared,invalid,terminal_reason,register_state,memory_state,escape_state;
  uint8_t input_count,memory_effect_count,escape_count,closed_no_effect;
  uint8_t first_memory_subject_kind,first_memory_input_index;
  uint32_t first_memory_section,first_memory_offset;
} M68kTypedCallContractReport;
typedef struct M68kTypedRegionRecompute {
  size_t graph_nodes, selected_nodes, selected_bytes, source_reads, source_misses;
  size_t seed_frontiers, effect_frontiers, memory_frontiers, withdrawn_resolved, withdrawn_unresolved, withdrawn_affine, node_visits, record_visits;
  double dependency_seconds, recompute_seconds, planner_seconds;
  size_t ordinary_nodes,ordinary_bytes,incoming_calls,outgoing_calls;
  uint32_t first_incoming_caller,first_incoming_entry,first_outgoing_caller,first_outgoing_target;
  uint8_t first_outgoing_has_declared_contract;
  uint32_t first_effect_offset;
  size_t constructed_contracts;
  size_t ordinary_edge_walks,call_edge_walks,loop_dependency_walks,source_probe_nodes,retained_packets;
  uint32_t first_expansion_from,first_expansion_to;
  double contract_cpu_seconds;
  M68kTypedCallContractReport incoming_contract,outgoing_contract;
  const char *reason;
} M68kTypedRegionRecompute;
/* Mutates an isolated candidate only. 0=recomputed, 1=explicit wider fallback,
 * -1=discard candidate. Caller freezes input/CFG/entry roots and supplies compatible
 * record/input-contract changes;
 * this lower boundary does not authenticate/commit a portable revision. */
int m68k_analysis_render_lookup_recompute_record_region(M68kRenderLookup *,
  const M68kDecodeIR *, uint8_t **, size_t, uint32_t, uint32_t, const char *, M68kTypedRegionRecompute *);

typedef struct M68kTypedIncrementalReport {
  size_t graph_nodes,components,source_reads,source_misses,root_components;
  size_t recomputed_components,recomputed_nodes,node_visits,changed_outputs;
  size_t reused_components,edge_walks,record_visits;
  uint32_t refusal_offset;
  double dependency_seconds,recompute_seconds,record_seconds,planner_seconds;
  const char *reason,*effect_input_reason;
  double accepted_decode_seconds;
  M68kPlatformAnalysisPassStats preparation_stats;
  /* Bounded named evidence at the first refused write; no native image,
   * admission claim, payload buffer or pointers. Empty means unavailable. */
  char storage_effect_inputs_json[8192];
  char dependency_frontier_json[2048];
} M68kTypedIncrementalReport;
/* Named immutable producer inputs, derivable from accepted instruction bytes
 * and materialized mapping facts. Not a register packet or solver checkpoint. */
typedef struct M68kLiteralPcAddressInput {
  size_t section_index,target_section_index;
  uint32_t producer_offset,instruction_size,target_offset;
  uint32_t instruction_runtime,target_runtime,relative_base_offset;
  int32_t displacement;
  uint8_t destination_register;
} M68kLiteralPcAddressInput;
int m68k_analysis_literal_pc_address_input(const M68kRenderLookup *,size_t,
  const M68kDecodeCandidate *,M68kLiteralPcAddressInput *);
/* Review-only: same immutable policy except an existing source owner's binding,
 * accepted CFG and converged scalar/summary/storage inputs. Candidate is discarded
 * on refusal. No commit, portable authentication or broader policy admission. */
typedef int (*M68kRecordTrialSink)(uint32_t,const M68kRenderIRPreview *,const M68kSourceAnalysisIR *,const M68kTypedIncrementalReport *,void *);
/* Review admission/export of semantic call definitions, without typed flow. */
int m68k_analysis_render_lookup_call_boundaries(M68kRenderLookup *,const M68kDecodeIR *,uint8_t **,
  const uint32_t *,size_t,M68kSourceAnalysisIR *,char **);
const M68kAnalysisFunctionSummary *lookup_configured_direct_function_summary(
  const M68kRenderLookup *,size_t,uint32_t);
int m68k_analysis_call_effect_probe(const M68kAnalysisPolicy *,const M68kAnalysisFunctionSummary *,char **);
int m68k_render_ir_call_boundaries(const M68kObject *,M68kAnalysisPolicy *,const M68kFactIR *,
  const M68kAcceptedSourceProgram *,const uint32_t *,size_t,M68kSourceAnalysisIR *,char **);
/* Review-only resident semantic session. Authoritative input remains portable
 * definitions; these disposable packets are never serialized. */
typedef struct M68kRecordEditSession M68kRecordEditSession;
int m68k_record_edit_session_create(const M68kObject *,M68kAnalysisPolicy *,const M68kFactIR *,
  const M68kAcceptedSourceProgram *,M68kRecordEditSession **);
void m68k_record_edit_session_destroy(M68kRecordEditSession *);
const M68kTypedIncrementalReport *m68k_record_edit_session_report(const M68kRecordEditSession *);
int m68k_record_edit_session_project(M68kRecordEditSession *,uint32_t,uint32_t,const char *,int,
  M68kRecordTrialSink,M68kRenderSourceSelectionSink,void *,double *);
int m68k_render_ir_probe_record_roundtrip(const M68kObject *,M68kAnalysisPolicy *,const M68kFactIR *,
  const M68kAcceptedSourceProgram *,uint32_t,uint32_t,M68kRecordTrialSink,M68kRenderSourceSelectionSink,void *);
int m68k_render_ir_probe_record_update(const M68kObject *,M68kAnalysisPolicy *,const M68kFactIR *,
  const M68kAcceptedSourceProgram *,uint32_t,uint32_t,M68kTypedIncrementalReport *,double *);
int m68k_analysis_render_lookup_record_updated_inputs(M68kRenderLookup *,const M68kDecodeIR *,uint8_t **);
/* Producer input projection only: retain the SAME conservative write effect,
 * not an alias/lifetime proof or permission to skip the normal transfer. */
int m68k_analysis_render_lookup_same_scalar_write_effect(const M68kRenderLookup *,const M68kInstructionIR *,
  const M68kRenderTypedState *,const M68kRenderTypedState *,const M68kRenderPlatformState *,const M68kRenderPlatformState *);
/* Explicit accepted source-input view, not a value-flow seed. The caller proves
 * local producer/extent closure; normalization and decoration are shared with
 * ordinary typed source planning. Only immediate or data-register scalar stores. */
int m68k_render_record_store_definition(const uint8_t *,uint32_t,
  const M68kAcceptedInstructionDefinition *,const M68kAnalysisPolicy *,const char *,
  const M68kRecordProjectionInput *,uint8_t,char **);
int m68k_analysis_render_lookup_update_record_inputs(M68kRenderLookup *,const M68kDecodeIR *,
  uint8_t **,uint32_t,uint32_t,M68kTypedIncrementalReport *);

int m68k_analysis_render_lookup_prepare_record_scope(M68kRenderLookup *,const M68kDecodeIR *,
  uint8_t **,uint32_t,uint32_t,const char *,M68kTypedRegionRecompute *);
int m68k_render_ir_record_scope_from_definitions(const M68kObject *,const M68kAnalysisPolicy *,
  const M68kFactIR *,const M68kAcceptedSourceProgram *,uint32_t,uint32_t,const char *,M68kTypedRegionRecompute *);
int m68k_analysis_render_lookup_run_platform_passes(M68kRenderLookup *lookup, const M68kDecodeIR *decode,
  uint8_t **accepted_start, uint8_t **accepted_bytes, M68kPlatformAnalysisPassStats *stats);
int m68k_render_lookup_build(M68kRenderLookup *lookup, const M68kObject *object, const M68kDecodeIR *decode,
  const M68kFactIR *facts, const M68kAnalysisPolicy *policy, uint8_t **accepted_start,
  const M68kAnalysisLabelPoint *analysis_labels, size_t analysis_label_count);
int m68k_analysis_render_lookup_collect_control_pointer_reads(const M68kRenderLookup *,
  const M68kDecodeIR *, M68kControlPointerReadProof **, size_t *);
void m68k_analysis_render_lookup_release_source_flow(M68kRenderLookup *lookup);
void m68k_analysis_render_lookup_release_typed_values(M68kRenderLookup *lookup);
/* 1: canonical domains changed typed input; 0: no eligible input; -1: failure. */
int m68k_analysis_render_lookup_refine_source_domains(M68kRenderLookup *lookup,
  const M68kDecodeIR *decode, uint8_t **accepted_start, M68kSourceAnalysisIR *source_analysis);
void m68k_render_lookup_destroy(M68kRenderLookup *lookup);
void m68k_render_lookup_materialize_relocation_target_labels(M68kRenderLookup *lookup);
int m68k_analysis_render_lookup_import_source_analysis_structured_data(M68kRenderLookup *lookup,
  const M68kSourceAnalysisIR *source_analysis);
int m68k_analysis_render_lookup_materialize_typed_address_targets(M68kRenderLookup *lookup,
  const M68kDecodeIR *decode, uint8_t **accepted_start, uint8_t **accepted_bytes);
int m68k_analysis_render_lookup_append_base_layout_fields(Arena *scratch_arena,
  const M68kRenderLookup *lookup, const M68kDecodeIR *decode, M68kSourceAnalysisIR *source_analysis);
int m68k_analysis_render_lookup_build_source_analysis(M68kRenderLookup *lookup,
  const M68kDecodeIR *decode, const M68kAnalysisPolicy *policy, uint8_t **accepted_start,
  uint8_t **accepted_bytes, M68kSourceAnalysisIR *source_analysis, M68kSourceAnalysisBuildStats *out_stats);
/* The renderer may tentatively propagate a pointee type before the canonical
 * source-analysis table-entry binder has validated the selection.  Remove
 * only table-derived renderer facts whose final durable address value is not
 * a unique symbolic contract. */
/* Shared source-record view used by transfer and final canonical binding.
 * Packed arrays, source-field interiors and conflicting declarations retain
 * the same semantics in both consumers. No values are read from raw bytes. */
uint16_t m68k_policy_source_struct_at(const M68kAnalysisPolicy *policy, size_t section_index,
    uint32_t offset, uint16_t *out_array_count, uint16_t *out_array_index,
    int32_t *out_cursor, uint16_t *out_conflict_struct_id);
void m68k_analysis_render_lookup_reconcile_typed_table_contracts(M68kRenderLookup *lookup,
  M68kSourceAnalysisIR *source_analysis);
void m68k_analysis_render_lookup_resolve_amiga_instruction_platform_vectors(const M68kRenderLookup *lookup,
  const M68kRenderPlatformState *platform_state, const M68kDecodeIR *decode, uint8_t **accepted_start_all,
  const M68kDecodeSectionIR *section, const uint8_t *accepted_start, const M68kDecodeCandidate *candidate,
  M68kInstructionIR *instruction, M68kRenderAmigaVectorResolution *resolution);
int m68k_analysis_render_lookup_append_platform_call_facts_for_section(M68kSourceAnalysisBuildStats *stats,
  M68kRenderLookup *lookup, M68kRenderPlatformState *platform_state, const M68kDecodeIR *decode,
  const M68kAnalysisPolicy *policy, uint8_t **accepted_start_all, size_t section_array_index,
  const M68kDecodeSectionIR *section, M68kSectionAnalysisIR *section_analysis);
/* Isolated native candidate: shared region solve, then a fresh ordinary source
 * plan. No old expression/declaration overlay survives the planner epoch.
 * This does not perform portable revision admission or durable publication. */
int m68k_render_ir_preview_recompute_record_region(M68kRenderLookup *, const M68kDecodeIR *,
  uint8_t **, uint8_t **, uint32_t, uint32_t, const char *, M68kTypedRegionRecompute *, M68kRenderIRPreview *);
int m68k_render_ir_preview_emit_prepared(const M68kObject *object, const M68kDecodeIR *decode,
  M68kRenderLookup *prepared_lookup, const M68kAnalysisPolicy *policy, uint8_t **accepted_start,
  uint8_t **accepted_bytes, int render_text_preview, int render_asm_source, int collect_asm_source_text,
  int emit_asm_source_text, M68kRenderIRPreview *out_preview, const M68kSourceAnalysisIR *source_analysis);
int m68k_analysis_render_lookup_append_cfg_for_section(const M68kRenderLookup *lookup,
  const M68kDecodeSectionIR *section, const uint8_t *accepted_start, const uint8_t *accepted_bytes,
  Arena *scratch_arena, M68kSectionAnalysisIR *section_analysis);
int m68k_analysis_render_lookup_append_labels_for_section(const M68kRenderLookup *lookup,
  const M68kDecodeSectionIR *section, const uint8_t *accepted_start,
  M68kSectionAnalysisIR *section_analysis);
int m68k_analysis_render_lookup_append_orphan_code_signals_for_section(const M68kRenderLookup *lookup,
  const M68kDecodeSectionIR *section, const uint8_t *accepted_start, const uint8_t *accepted_bytes,
  M68kSectionAnalysisIR *section_analysis);
int m68k_analysis_render_lookup_append_section(M68kRenderLookup *lookup, const M68kDecodeIR *decode,
  M68kSectionAnalysisIR *section_analysis);
int instruction_operand_writes_register_from_metadata(const M68kInstructionIR *instruction,
  size_t operand_index);
/* Rebuild only after the platform collectors have completed. */
int render_lookup_index_app_accesses(M68kRenderLookup *lookup);

#endif
