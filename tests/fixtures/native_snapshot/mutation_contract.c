/* Actual shared native entry/transfer/effect kernels; no second interpreter. */
#include "m68k_analysis_render_lookup.c"
#include <assert.h>
#include <stdio.h>

typedef struct FaultAllocator {size_t calls,requested,live,peak,fail_at;M68kTypedOwnedState *invalidate;} FaultAllocator;
static void *fault_alloc(void *user,size_t bytes) {
  FaultAllocator *p=user;++p->calls;p->requested+=bytes;
  if(p->invalidate) {
    M68kTypedStateEdit edit;assert(!typed_owned_edit(p->invalidate,&edit));
    assert(!typed_owned_finish(&edit));p->invalidate=NULL;
  }
  if(p->calls==p->fail_at)return NULL;
  void *v=malloc(bytes);if(v){p->live+=bytes;if(p->peak<p->live)p->peak=p->live;}return v;
}
static void fault_free(void *user,void *v,size_t bytes) {
  FaultAllocator *p=user;if(v){assert(p->live>=bytes);p->live-=bytes;free(v);}
}
static void fill_value(M68kRenderTypedState *s,size_t n) {
  typed_state_clear_all(s);assert(!s->mutation_failed);
  s->addr_regs[0].known=1;s->addr_regs[0].struct_id=AMIGA_OS_STRUCT_ID_LIB;
  s->addr_regs[0].pointer_value_known=1;s->addr_regs[0].pointer_value=0x2000;
  M68kRenderTypedStoredValue v={0};v.known=v.raw_long_value_known=1;v.raw_long_value=7;
  for(size_t i=0;i<n;++i) {
    assert(!typed_state_set_stack_slot(s,(int16_t)(i*4),1,0,&v,NULL));
    assert(!typed_state_set_memory_cell(s,(uint32_t)i+1,&v));
    assert(!typed_state_set_field_slot(s,2,AMIGA_OS_STRUCT_ID_LIB,(int32_t)i*4,&v));
  }
}
typedef struct TransferInput {
  M68kRenderLookup *lookup;M68kDecodeIR *decode;const uint32_t *offsets;
  const M68kRenderTypedState *before;M68kAnalysisFunctionSummary *summary;
  int late_failure,force_cell,failed_value;size_t entry_runs,transfer_runs,effect_runs,full_calls,full_completed;
} TransferInput;
static int transfer_actual(M68kRenderTypedState *draft,void *user) {
  TransferInput *p=user;M68kRenderTypedFlowNode node={0}; /* Explicit incoming value, no unused graph slots. */
  node.is_root=node.has_in=1;node.successor_count=1;
  node.candidate=m68k_decode_ir_find_candidate_at_offset(&p->decode->sections[0],0);
  M68kRenderPlatformState platform={0};
  if(typed_flow_instruction_input(p->lookup,&p->decode->sections[0],&node,p->before,draft,&platform))return -1;
  ++p->entry_runs;
  for(size_t i=0;i<4;++i) {
    const M68kDecodeCandidate *c=m68k_decode_ir_find_candidate_at_offset(&p->decode->sections[0],p->offsets[i]);
    M68kInstructionIR instruction;assert(c&&!m68k_decode_candidate_to_instruction(c,&instruction));
    int call=instruction_has_call_flow_local(&instruction);
    if(typed_state_update_after_instruction(draft,p->lookup,&platform,0,&instruction,c,call?p->summary:NULL,c->offset,0,NULL))return -1;
    ++p->transfer_runs;
    if(call) {
      if(typed_region_apply_call_memory(p->lookup,draft,0,c->offset,0,p->summary->entry_offset,p->summary,0))return -1;
      ++p->effect_runs;
    }
  }
  if(p->force_cell) {
    M68kRenderTypedStoredValue v={0};v.known=v.raw_long_value_known=1;v.raw_long_value=99;
    draft->data_regs[5].known=1;draft->data_regs[5].raw_long_value_known=1;draft->data_regs[5].raw_long_value=99;
    return typed_state_set_memory_cell(draft,999,&v);
  }
  return p->late_failure?-1:0;
}
static int transfer_full_call(M68kRenderTypedState *draft,void *user) {
  TransferInput *p=user;M68kRenderTypedFlowNode node={0}; /* Explicit incoming value, no unused graph slots. */
  node.has_in=node.is_root=1;node.successor_count=1;
  node.candidate=m68k_decode_ir_find_candidate_at_offset(&p->decode->sections[0],p->offsets[3]);
  uint8_t accepted_bytes[256]={0};uint8_t *accepted[1]={accepted_bytes};
  accepted_bytes[p->offsets[3]]=1;accepted_bytes[p->summary->entry_offset]=1;
  M68kRenderPlatformState platform={0};
  ++p->full_calls;
  /* The operation owns scratch before lending any transfer borrows. */
  M68kTypedOwnedState scratch;typed_owned_init(&scratch,typed_value_allocator(draft));
  size_t scratch_capacity[3]={0,0,0};M68kTypedStateEdit scratch_edit;
  if(typed_owned_reserve(&scratch,scratch_capacity)||typed_owned_edit(&scratch,&scratch_edit)) {
    typed_owned_destroy(&scratch);typed_state_mutation_fail(draft);p->failed_value=1;return -1;
  }
  int rc=typed_flow_process_node_impl(p->lookup,p->decode,accepted,&p->decode->sections[0],&node,p->before,0,0,draft,&platform,NULL,scratch_edit.value);
  if(typed_owned_finish(&scratch_edit))rc=-1;
  typed_owned_destroy(&scratch);
  if(rc){p->failed_value=draft->mutation_failed;return rc;}
  ++p->full_completed;
  assert(draft->addr_regs[0].known&&draft->addr_regs[0].pointer_value_known&&draft->addr_regs[0].pointer_value==0x2000);
  return p->late_failure?-1:0;
}
static int empty_unknown_entry(void *user,uint32_t section,uint32_t offset,M68kRoutineInputDefinition *d) {
  (void)user;(void)section;(void)offset;*d=(M68kRoutineInputDefinition){0};
  d->identity="owned-unknown-entry";d->memory_unknown=d->stack_unknown=d->platform_unknown=1;return 1;
}
static int provided_entry_actual(M68kRenderTypedState *draft,void *user) {
  TransferInput *p=user;M68kRenderPlatformState platform={0};
  int rc=typed_flow_provided_entry(p->lookup,&p->decode->sections[0],0,draft,&platform);
  return rc<0?-1:0;
}
static int write_actual(M68kRenderTypedState *draft,void *user) {
  size_t domain=*(size_t *)user;M68kRenderTypedStoredValue value={.known=1,.raw_long_value_known=1,.raw_long_value=99};
  draft->data_regs[5].known=1;
  if(domain==0)return typed_state_set_stack_slot(draft,12,1,0,&value,NULL);
  if(domain==1)return typed_state_set_base_slot(draft,2,12,&value);
  if(domain==2)return typed_state_set_field_slot(draft,2,AMIGA_OS_STRUCT_ID_LIB,12,&value);
  return typed_state_set_memory_cell(draft,77,&value);
}
int main(int argc,char **argv) {
  setvbuf(stdout,NULL,_IOLBF,0);
  assert(argc==2);FILE *f=fopen(argv[1],"rb");assert(f);uint8_t bytes[256];size_t size=fread(bytes,1,sizeof(bytes),f);fclose(f);assert(size>0&&size<sizeof(bytes));
  M68kObject object;assert(!m68k_object_create(&object));object.platform_backend_kind=M68K_PLATFORM_BACKEND_AMIGA_HUNK;
  M68kSection section={.kind=M68K_SECTION_CODE,.data=bytes,.size=(uint32_t)size,.data_size=(uint32_t)size};
  assert(m68k_object_add_section(&object,&section).ok);
  M68kDecodeIR decode;m68k_decode_ir_init(&decode);assert(!m68k_decode_ir_build_object_sections(&decode,&object,m68k_diag_sink(NULL)));
  uint32_t offsets[4],at=0;
  for(size_t i=0;i<5;++i){assert(!m68k_decode_ir_ensure_candidate_at(&decode,0,at,M68K_ASM_CPU_68000,NULL,m68k_diag_sink(NULL)));const M68kDecodeCandidate *c=m68k_decode_ir_find_candidate_at_offset(&decode.sections[0],at);assert(c);if(i<4)offsets[i]=at;at+=c->byte_count;}
  M68kAnalysisFunctionSummary summary={0};summary.callable_kind=M68K_ANALYSIS_FUNCTION_SUMMARY_CALLABLE_DIRECT;summary.has_section_index=1;summary.entry_offset=(uint32_t)size-2;
  strcpy(summary.function_summary_id,"owned-contract-callee");
  function_summary_set_register_partition(&summary,0xff,0xfe);
  M68kAnalysisPolicy policy={0};policy.function_summaries=&summary;policy.function_summary_count=1;
  M68kRenderLookup lookup={0};lookup.object=&object;lookup.policy=&policy;lookup.arena=arena_create(4096);assert(lookup.arena);
  const size_t densities[]={0,1,8,31,32};
  for(size_t d=0;d<5;++d)for(int memory=0;memory<2;++memory)for(int escape=0;escape<2;++escape) {
    size_t n=densities[d];M68K_TYPED_FIXED_LOCAL(before);M68K_TYPED_FIXED_LOCAL(reference);
    fill_value(&before,n);assert(!typed_state_copy(&reference,&before));
    summary.memory_effect_state=memory?0:M68K_FUNCTION_SUMMARY_EFFECT_COMPONENT_EXPLICIT;
    summary.escape_effect_state=escape?0:M68K_FUNCTION_SUMMARY_EFFECT_COMPONENT_EXPLICIT;
    FaultAllocator probe={0};M68kTypedStateAllocator allocator={&probe,fault_alloc,fault_free};
    M68kTypedOwnedState accepted;typed_owned_init(&accepted,allocator);M68kTypedStateRead original=typed_dense_read(&before);
    assert(!typed_owned_assign(&accepted,&original));
    M68kTypedStateRead held=typed_owned_read(&accepted);size_t capacity[3]={n<32?n+1:32,n,n};
    TransferInput input={.lookup=&lookup,.decode=&decode,.offsets=offsets,.before=typed_owned_value(&accepted),.summary=&summary};
    TransferInput oracle=input;oracle.before=&before;
    assert(!transfer_actual(&reference,&oracle));
    /* A preparation allocation fault happens before any producer runs. */
    probe.fail_at=probe.calls+1;assert(typed_owned_transaction(&accepted,capacity,transfer_actual,&input)<0);
    assert(!input.entry_runs&&typed_state_read_valid(&held));
    M68kTypedStateRead unchanged=typed_owned_read(&accepted);assert(typed_state_equal_views(&held,&unchanged));
    probe.fail_at=0;
    /* A late failure after real entry/instruction/call effects discards draft. */
    input.late_failure=1;assert(typed_owned_transaction(&accepted,capacity,transfer_actual,&input)<0);
    unchanged=typed_owned_read(&accepted);assert(typed_state_read_valid(&held)&&typed_state_equal_views(&held,&unchanged));
    input.late_failure=0;
    M68kTypedStateCopyWork work={0};typed_state_copy_work=&work;
    assert(!typed_owned_transaction(&accepted,capacity,transfer_actual,&input));
    typed_state_copy_work=NULL;
    M68kTypedStateRead result=typed_owned_read(&accepted),expected=typed_dense_read(&reference);
    assert(typed_state_equal_views(&result,&expected));assert(!work.fixed_copy_calls);
    assert(input.entry_runs==2&&input.transfer_runs==8&&input.effect_runs==2);
    if(memory||escape)assert(!typed_owned_value(&accepted)->base_slot_count&&typed_owned_value(&accepted)->memory_write_barriers==M68K_CELL_WRITTEN_ALL);
    /* Append distinguishes actual saturation from missing storage. */
    M68kTypedStateRead source=typed_dense_read(&before);assert(!typed_owned_assign(&accepted,&source));
    size_t append_capacity[3]={n<32?n+1:32,n<32?n+1:32,n<32?n+1:32};
    assert(!typed_owned_reserve(&accepted,append_capacity));
    M68kTypedStateEdit edit;assert(!typed_owned_edit(&accepted,&edit));
    M68kRenderTypedStoredValue value={.known=1,.raw_long_value_known=1,.raw_long_value=9};
    int saturated=typed_state_set_field_slot(edit.value,2,AMIGA_OS_STRUCT_ID_LIB,999,&value);
    assert(saturated==(n==32?M68K_TYPED_MUTATION_SATURATED:M68K_TYPED_MUTATION_OK));
    assert(!typed_owned_finish(&edit));
    printf("{\"owner_control_bytes\":%zu,\"accepted_reserved_bytes\":%zu,\"accepted_active_bytes\":%zu,\"cells\":%zu,\"unknown_memory\":%d,\"unknown_escape\":%d,\"parity\":true,\"fixed_expansion_copies\":%zu,\"active_copied_bytes\":%zu,\"owned_copy_bytes\":%zu,\"owned_reserve_copy_bytes\":%zu,\"allocation_attempts\":%zu,\"requested_bytes\":%zu,\"owned_live_bytes\":%zu,\"owned_peak_bytes\":%zu}\n",sizeof(accepted),typed_state_reserved_bytes(typed_owned_value(&accepted)),typed_state_live_bytes(typed_owned_value(&accepted)),n,memory,escape,work.fixed_copy_calls,work.bytes,work.owned_copy_bytes,work.owned_reserve_copy_bytes,probe.calls,probe.requested,probe.live,probe.peak);
    typed_owned_destroy(&accepted);assert(!probe.live);
  }
  /* Exact small reservation: real register work followed by failed cell write
   * must not corrupt an accepted value or invalidate its held reader. */
  M68K_TYPED_FIXED_LOCAL(empty);fill_value(&empty,0);FaultAllocator fail={0};
  M68kTypedOwnedState accepted;typed_owned_init(&accepted,(M68kTypedStateAllocator){&fail,fault_alloc,fault_free});
  M68kTypedStateRead source=typed_dense_read(&empty);assert(!typed_owned_assign(&accepted,&source));
  M68kTypedStateRead held=typed_owned_read(&accepted);size_t small[3]={1,0,0};
  TransferInput input={.lookup=&lookup,.decode=&decode,.offsets=offsets,.before=typed_owned_value(&accepted),.summary=&summary,.force_cell=1};
  assert(typed_owned_transaction(&accepted,small,transfer_actual,&input)<0);
  M68kTypedStateRead now=typed_owned_read(&accepted);assert(typed_state_read_valid(&held)&&typed_state_equal_views(&held,&now));
  /* A commit allocation failure after real producers ran is also atomic. */
  small[1]=1;fail.fail_at=fail.calls+3;
  assert(typed_owned_transaction(&accepted,small,transfer_actual,&input)<0);
  now=typed_owned_read(&accepted);assert(typed_state_read_valid(&held)&&typed_state_equal_views(&held,&now));
  fail.fail_at=0;
  /* Each real constructor fails on an unreserved span after other draft
   * state changed, without publishing those changes or invalidating readers. */
  size_t none[3]={0,0,0};
  for(size_t domain=0;domain<4;++domain) {
    assert(typed_owned_transaction(&accepted,none,write_actual,&domain)<0);
    now=typed_owned_read(&accepted);assert(typed_state_read_valid(&held)&&typed_state_equal_views(&held,&now));
  }
  M68kRenderTypedStoredValue forbidden={.known=1,.raw_long_value_known=1};
  assert(typed_state_set_memory_cell(typed_owned_value(&accepted),7,&forbidden)<0);
  typed_state_clear_all(typed_owned_value(&accepted));
  assert(typed_state_read_valid(&held));
  /* Real provided-entry import retains unknown even with no cell payload. */
  M68kRoutineInputs imports={.provide=empty_unknown_entry};lookup.routine_inputs=&imports;
  assert(!typed_owned_transaction(&accepted,none,provided_entry_actual,&input));
  assert(typed_owned_value(&accepted)->memory_write_barriers==M68K_CELL_WRITTEN_ALL);
  assert(!typed_owned_value(&accepted)->addr_regs[0].known);
  lookup.routine_inputs=NULL;assert(!typed_owned_assign(&accepted,&source));
  /* Full configured call consumes an independently owned pre-call identity. */
  summary.input_count=summary.result_count=1;summary.inputs[0].seed_kind=M68K_ANALYSIS_REGISTER_SEED_ABI_POINTER;
  summary.inputs[0].location=(M68kFunctionSummaryAbiLocation){.kind=M68K_FUNCTION_SUMMARY_ABI_LOCATION_REGISTER,.width=4,.register_count=1,.registers={{M68K_ANALYSIS_REGISTER_ADDRESS,0}}};
  summary.results[0].location=summary.inputs[0].location;summary.results[0].kind=M68K_ANALYSIS_FUNCTION_SUMMARY_RESULT_IDENTITY_INPUT;
  size_t capacity[3]={0,0,0};input.force_cell=0;input.before=typed_owned_value(&accepted);
  assert(!typed_owned_transaction(&accepted,capacity,transfer_full_call,&input));
  /* Fail caller scratch reservation before transfer, without publishing the draft. */
  held=typed_owned_read(&accepted);input.before=typed_owned_value(&accepted);
  size_t completed=input.full_completed;
  fail.fail_at=fail.calls+2;assert(typed_owned_transaction(&accepted,capacity,transfer_full_call,&input)<0);
  assert(input.full_calls==2&&input.full_completed==completed&&input.failed_value);
  now=typed_owned_read(&accepted);assert(typed_state_read_valid(&held)&&typed_state_equal_views(&held,&now));
  fail.fail_at=0;typed_owned_destroy(&accepted);assert(!fail.live);
  /* Allocation-side source epoch change refuses even identical payload. */
  M68K_TYPED_FIXED_LOCAL(one);fill_value(&one,1);
  FaultAllocator reentrant={0};M68kTypedStateAllocator reentrant_allocator={&reentrant,fault_alloc,fault_free};
  M68kTypedOwnedState source_owner,target_owner;typed_owned_init(&source_owner,reentrant_allocator);typed_owned_init(&target_owner,reentrant_allocator);
  M68kTypedStateRead one_read=typed_dense_read(&one),empty_read=typed_dense_read(&empty);
  assert(!typed_owned_assign(&source_owner,&one_read)&&!typed_owned_assign(&target_owner,&empty_read));
  M68kTypedStateRead exact_source=typed_owned_read(&source_owner),held_target=typed_owned_read(&target_owner);
  reentrant.invalidate=&source_owner;assert(typed_owned_assign(&target_owner,&exact_source)<0);
  assert(!typed_state_read_valid(&exact_source)&&typed_state_read_valid(&held_target));
  now=typed_owned_read(&target_owner);assert(typed_state_equal_views(&now,&held_target));
  typed_owned_destroy(&target_owner);typed_owned_destroy(&source_owner);assert(!reentrant.live);
  size_t slot_owned[5],slot_peak[5],slot_requested[5],slot_copies[5];
  for(size_t d=0;d<5;++d) {
    M68kRenderLookup isolated=lookup;isolated.arena=arena_create(4096);isolated.typed_values=NULL;assert(isolated.arena);
    M68kTypedSlotPool *slots=typed_lookup_slots(&isolated);
    M68kRenderTypedFlowNode live;M68kTypedNodeSnapshot frozen={0};assert(typed_flow_node_initialize(&live,slots));
    fill_value(live.typed_in,densities[d]);assert(!typed_slot_compact(live.typed_in));
    M68K_TYPED_FIXED_LOCAL(dense_expected);
    size_t saved_results=summary.result_count;summary.result_count=0;
    TransferInput direct={.lookup=&isolated,.decode=&decode,.offsets=offsets,.before=live.typed_in,.summary=&summary};
    assert(!transfer_actual(&dense_expected,&direct));
    assert(!transfer_actual(live.typed_out,&direct));
    assert(typed_state_equal(live.typed_out,&dense_expected));summary.result_count=saved_results;
    assert(typed_slot_payload_capacity(live.typed_in)==typed_state_live_bytes(live.typed_in));
    assert(!typed_flow_snapshot_node(&frozen,&live,slots));
    fill_value(live.typed_in,0);assert(frozen.node.typed_in->base_slot_count==densities[d]);
    assert(!typed_flow_restore_node(&live,&frozen.node));
    assert(live.typed_in->base_slot_count==densities[d]);
    M68kTypedOwnedState held_old;typed_owned_init(&held_old,(M68kTypedStateAllocator){0});
    M68kTypedStateRead old_read=typed_dense_read(frozen.node.typed_in);
    assert(!typed_owned_freeze(&held_old,&old_read));
    slot_owned[d]=arena_owned_requested_bytes(slots->arena);slot_peak[d]=arena_stats(slots->arena).peak_capacity;
    slot_requested[d]=slots->requested_bytes;slot_copies[d]=slots->reserve_copy_bytes;
    typed_flow_discard_snapshot(&frozen);
    M68kRenderTypedFlowWorkflow scope={.values=slots,.value_owner=&isolated};++slots->flows;
    typed_flow_workflow_destroy(&scope);assert(!isolated.typed_values);
    M68kTypedStateRead surviving=typed_owned_read(&held_old);
    assert(typed_state_read_valid(&surviving)&&surviving.base_slot_count==densities[d]);
    typed_owned_destroy(&held_old);arena_destroy(isolated.arena);
  }
  /* Stable values survive routing relocation and unrelated scratch rewind.
   * Frozen old generations cannot be changed through real mutators. */
  M68kTypedSlotPool *pool=typed_lookup_slots(&lookup);
  M68kRenderTypedFlowNode original_node,moved_node;M68kTypedNodeSnapshot old_node={0};
  assert(typed_flow_node_initialize(&original_node,pool));fill_value(original_node.typed_in,1);
  assert(!typed_flow_snapshot_node(&old_node,&original_node,pool));
  original_node.typed_in->base_slots[0].value.raw_long_value=100;
  assert(old_node.node.typed_in->base_slots[0].value.raw_long_value==7);
  M68kRenderTypedState bad_alias=*old_node.node.typed_in;bad_alias.writable=1;
  assert(typed_state_copy(&bad_alias,old_node.node.typed_in)<0);
  assert(old_node.node.typed_in->base_slots[0].value.raw_long_value==7);
  moved_node=original_node;assert(moved_node.typed_in==original_node.typed_in);
  Arena *scratch=arena_create(4096);assert(scratch);ArenaMark mark=arena_mark(scratch);
  assert(arena_alloc(scratch,10000));arena_rewind(scratch,mark);arena_destroy(scratch);
  assert(moved_node.typed_in->base_slots[0].value.raw_long_value==100);
  assert(typed_state_set_memory_cell(old_node.node.typed_in,90,&forbidden)<0);
  assert(!typed_flow_restore_node(&moved_node,&old_node.node));
  assert(moved_node.typed_in->base_slots[0].value.raw_long_value==7);
  /* Real transfer returns into its caller's still-live value. Ending the
   * nested call scratch frame must not recycle that output's cells. */
  original_node.candidate=m68k_decode_ir_find_candidate_at_offset(&decode.sections[0],offsets[1]);
  original_node.is_root=original_node.has_in=1;original_node.successor_count=1;
  typed_state_clear_all(original_node.typed_in);
  original_node.typed_in->data_regs[0]=(M68kRenderTypedRegValue){.known=1,.raw_long_value_known=1,.raw_long_value=7};
  uint8_t starts[256]={0};uint8_t *accepted_starts[]={starts};starts[offsets[1]]=1;
  M68kTypedSlotFrame caller_frame;typed_slot_frame_begin(&caller_frame,pool);
  M68K_TYPED_SLOT_LOCAL(returned,pool);M68kRenderPlatformState returned_platform={0};
  assert(!typed_flow_process_node(&lookup,&decode,accepted_starts,&decode.sections[0],&original_node,0,0,&returned,&returned_platform,NULL));
  assert(returned.stack_slot_count==1&&returned.stack_slots[0].value.raw_long_value==7);
  assert(!typed_state_copy(original_node.typed_out,&returned));
  typed_slot_frame_end(&caller_frame);
  assert(original_node.typed_out->stack_slot_count==1&&original_node.typed_out->stack_slots[0].value.raw_long_value==7);
  /* Real append reserve fails after another mutation in a separate candidate;
   * immutable preimage stays valid and the failed generation is discarded. */
  M68kRenderTypedFlowNode candidate_node;assert(typed_flow_node_initialize(&candidate_node,pool));
  assert(!typed_state_copy(candidate_node.typed_in,old_node.node.typed_in));
  pool->fail_at=pool->reservations+1;
  candidate_node.typed_in->data_regs[5].known=1;
  assert(typed_state_set_memory_cell(candidate_node.typed_in,90,&forbidden)<0);
  assert(candidate_node.typed_in->mutation_failed&&old_node.node.typed_in->base_slot_count==1);
  pool->fail_at=0;pool->failed=0;
  printf("{\"controls\":true,\"full_call_runs\":%zu,\"full_call_completed\":%zu,\"scratch_failed_draft\":%d,\"live_after_release\":%zu,\"slot_owned_bytes\":[%zu,%zu,%zu,%zu,%zu],\"slot_peak_capacity\":[%zu,%zu,%zu,%zu,%zu],\"slot_requested_bytes\":[%zu,%zu,%zu,%zu,%zu],\"slot_reserve_copied_bytes\":[%zu,%zu,%zu,%zu,%zu],\"external_snapshot_header_bytes\":%zu}\n",input.full_calls,input.full_completed,input.failed_value,fail.live,slot_owned[0],slot_owned[1],slot_owned[2],slot_owned[3],slot_owned[4],slot_peak[0],slot_peak[1],slot_peak[2],slot_peak[3],slot_peak[4],slot_requested[0],slot_requested[1],slot_requested[2],slot_requested[3],slot_requested[4],slot_copies[0],slot_copies[1],slot_copies[2],slot_copies[3],slot_copies[4],sizeof(M68kRenderTypedState)*2);
  typed_flow_discard_snapshot(&old_node);
  m68k_analysis_render_lookup_release_typed_values(&lookup);assert(!lookup.typed_values);arena_destroy(lookup.arena);m68k_decode_ir_destroy(&decode);m68k_object_destroy(&object);return 0;
}
