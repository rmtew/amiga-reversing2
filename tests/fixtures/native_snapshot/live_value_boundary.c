/* Test-only boundary falsifier. All semantic joins and kills below are the
 * actual native implementation, not a second transfer model. */
#include "m68k_analysis_render_lookup.c"
#include "util_allocation_scope.h"
#include <assert.h>
#include <stdio.h>

typedef struct LiveValue {
  size_t counts[3];
  unsigned char bytes[];
} LiveValue;
typedef struct MoveWork {size_t calls,bytes;} MoveWork;
static size_t live_size(const M68kRenderTypedState *s) {return typed_state_live_bytes(s);}
static LiveValue *capture(const M68kRenderTypedState *s,MoveWork *work) {
  size_t prefix=offsetof(M68kRenderTypedState,stack_slots),bytes=live_size(s);
  LiveValue *v=malloc(bytes);assert(v);
  v->counts[0]=s->stack_slot_count;v->counts[1]=s->base_slot_count;v->counts[2]=s->field_slot_count;
  unsigned char *p=v->bytes;memcpy(p,s,prefix);p+=prefix;
#define CAPTURE(member,count) do {size_t n=s->count*sizeof(s->member[0]);memcpy(p,s->member,n);p+=n;} while(0)
  CAPTURE(stack_slots,stack_slot_count);CAPTURE(base_slots,base_slot_count);CAPTURE(field_slots,field_slot_count);
#undef CAPTURE
  assert((size_t)(p-(unsigned char *)v)==bytes);++work->calls;work->bytes+=bytes;return v;
}
static void expand(const LiveValue *v,M68kRenderTypedState *s,MoveWork *work) {
  size_t prefix=offsetof(M68kRenderTypedState,stack_slots);const unsigned char *p=v->bytes;
  memcpy(s,p,prefix);p+=prefix;
#define EXPAND(member,count,index) do {s->count=v->counts[index];size_t n=s->count*sizeof(s->member[0]);memcpy(s->member,p,n);p+=n;} while(0)
  EXPAND(stack_slots,stack_slot_count,0);EXPAND(base_slots,base_slot_count,1);EXPAND(field_slots,field_slot_count,2);
#undef EXPAND
  ++work->calls;work->bytes+=(size_t)(p-(const unsigned char *)v);
}
static void fill(M68kRenderTypedState *s,size_t count) {
  typed_state_zero_live(s);s->stack_slot_count=s->base_slot_count=s->field_slot_count=count;
  s->addr_regs[2].known=1;s->addr_regs[2].struct_id=3;s->addr_regs[2].pointer_value_known=1;s->addr_regs[2].pointer_value=0x1000;
  s->source_snapshot_entry=M68K_TYPED_SOURCE_CONTEXT_IMAGE|M68K_TYPED_SOURCE_CONTEXT_INITIAL_PREFIX;
  for(size_t n=0;n<count;++n) {
    memset(s->stack_slots+n,0,sizeof(*s->stack_slots));
    memset(s->base_slots+n,0,sizeof(*s->base_slots));
    memset(s->field_slots+n,0,sizeof(*s->field_slots));
    M68kRenderTypedStoredValue value={0};value.known=1;value.struct_id=3;
    value.raw_long_value_known=1;value.raw_long_value=(uint32_t)n;
    s->stack_slots[n].known=1;s->stack_slots[n].caller_save_temporary=(n%2)==0;
    s->stack_slots[n].displacement=(int16_t)(n*4);s->stack_slots[n].value=value;
    s->base_slots[n].known=1;s->base_slots[n].base_reg=UINT8_MAX;s->base_slots[n].storage_id=(uint32_t)n+1;
    s->base_slots[n].value=value;s->field_slots[n].known=1;s->field_slots[n].base_reg=2;
    s->field_slots[n].struct_id=3;s->field_slots[n].displacement=(int32_t)n*4;s->field_slots[n].value=value;
  }
  /* Unused capacity is deliberately not a zero-value contract. */
  memset(s->stack_slots+count,0xa5,(32-count)*sizeof(*s->stack_slots));
  memset(s->base_slots+count,0x5a,(32-count)*sizeof(*s->base_slots));
  memset(s->field_slots+count,0xcd,(32-count)*sizeof(*s->field_slots));
}
static void actual_effect(M68kRenderTypedState *s,int unknown_memory,int unknown_escape) {
  M68kRenderLookup lookup={0};M68kAnalysisFunctionSummary summary={0};
  summary.callable_kind=M68K_ANALYSIS_FUNCTION_SUMMARY_CALLABLE_DIRECT;
  summary.memory_effect_state=unknown_memory?0:M68K_FUNCTION_SUMMARY_EFFECT_COMPONENT_EXPLICIT;
  summary.escape_effect_state=unknown_escape?0:M68K_FUNCTION_SUMMARY_EFFECT_COMPONENT_EXPLICIT;
  assert(!typed_region_apply_call_memory(&lookup,s,0,4,0,8,&summary,0));
  if(unknown_memory||unknown_escape) {
    assert(s->memory_write_barriers==M68K_CELL_WRITTEN_ALL);
    assert(!s->base_slot_count);
    typed_state_invalidate_opaque_memory_effects(s);
    assert(!s->field_slot_count);
    /* Independent nominal register partition is not a fabricated memory value. */
    assert(s->addr_regs[2].struct_id==3);
  } else assert(s->memory_write_barriers==M68K_CELL_WRITTEN_ABSOLUTE);
}
int main(void) {
  typedef int (*LiveJoin)(LiveValue *,const LiveValue *,const M68kAnalysisPolicy *);
  int direct=_Generic(&typed_state_merge_into,LiveJoin:1,default:0);
  assert(!direct); /* Required direct live-value interface is not implemented. */
  size_t sizes[]={0,1,8,31,32};
  for(size_t d=0;d<5;++d)for(int memory=0;memory<2;++memory)for(int escape=0;escape<2;++escape) {
    M68kAllocationCounts before=m68k_allocation_counts();
    M68kRenderTypedState *dense=malloc(4*sizeof(*dense));assert(dense);
    M68kTypedFixedBacking *dense_backing=malloc(4*sizeof(*dense_backing));assert(dense_backing);
    for(size_t i=0;i<4;++i)m68k_typed_bind_fixed(dense+i,dense_backing+i);
    M68kRenderTypedState *bridge=malloc(2*sizeof(*bridge));assert(bridge);
    M68kTypedFixedBacking *bridge_backing=malloc(2*sizeof(*bridge_backing));assert(bridge_backing);
    for(size_t i=0;i<2;++i)m68k_typed_bind_fixed(bridge+i,bridge_backing+i);
    fill(dense,sizes[d]);fill(dense+1,sizes[d]);
    if(sizes[d])dense[1].base_slots[sizes[d]-1].value.raw_long_value^=1;
    M68kTypedStateCopyWork copies={0};typed_state_copy_work=&copies;
    typed_state_copy(dense+2,dense); /* Retained old state. */
    typed_state_copy(dense+3,dense); /* First predecessor -> mutable node input. */
    (void)typed_state_merge_into(dense+3,dense+1,NULL);
    actual_effect(dense+3,memory,escape);
    typed_state_copy(dense,dense+3); /* Commit resulting output. */
    typed_state_copy(dense+3,dense+2); /* Restore nested retained state. */
    assert(typed_state_equal(dense+3,dense+2));typed_state_copy_work=NULL;
    /* Start from exactly the same before values, then use the real kernels. */
    MoveWork moved={0};LiveValue *left=capture(dense+2,&moved),*right=capture(dense+1,&moved);
    moved=(MoveWork){0};
    LiveValue *snapshot=malloc(live_size(dense+2));assert(snapshot);
    memcpy(snapshot,left,live_size(dense+2));++moved.calls;moved.bytes+=live_size(dense+2);
    expand(left,bridge,&moved);expand(right,bridge+1,&moved);
    (void)typed_state_merge_into(bridge,bridge+1,NULL);actual_effect(bridge,memory,escape);
    assert(typed_state_equal(bridge,dense));
    LiveValue *output=capture(bridge,&moved);
    size_t owned=live_size(dense+2)+live_size(dense+1)+live_size(dense+2)+live_size(bridge);
    expand(snapshot,bridge,&moved);assert(typed_state_equal(bridge,dense+2));
    /* A shallow handle assignment cannot preserve today's by-value snapshot
     * isolation. Do not adopt it or treat the alias as a second owned value. */
    LiveValue *alias=snapshot;size_t barrier=offsetof(M68kRenderTypedState,memory_write_barriers);
    unsigned char old=snapshot->bytes[barrier];alias->bytes[barrier]^=M68K_CELL_WRITTEN_ALL;
    MoveWork alias_control={0};expand(snapshot,bridge+1,&alias_control);
    assert(!typed_state_equal(bridge+1,dense+2)); /* Actual semantic snapshot changed. */
    alias->bytes[barrier]=old;expand(snapshot,bridge+1,&alias_control);
    assert(typed_state_equal(bridge+1,dense+2));
    M68kAllocationCounts after=m68k_allocation_counts();
    assert(after.enabled && moved.bytes>copies.bytes);
    printf("{\"cells_per_domain\":%zu,\"unknown_memory\":%d,\"unknown_escape\":%d,\"semantic_parity\":true,\"direct_join_supported\":false,\"dense_state_capacity\":%zu,\"dense_live_state_bytes\":%zu,\"dense_node_capacity\":%zu,\"dense_four_states_owned\":%zu,\"compact_four_states_owned\":%zu,\"compatibility_scratch_owned\":%zu,\"dense_moved_bytes\":%zu,\"compact_boundary_moved_bytes\":%zu,\"alias_control_moved_bytes\":%zu,\"actual_test_allocation_requests\":%zu,\"actual_test_requested_bytes\":%zu}\n",
      sizes[d],memory,escape,typed_state_reserved_bytes(dense),live_size(dense+2),sizeof(M68kRenderTypedFlowNode),
      4*typed_state_reserved_bytes(dense),owned,2*typed_state_reserved_bytes(bridge),copies.bytes,moved.bytes,alias_control.bytes,after.calls-before.calls,after.requested_bytes-before.requested_bytes);
    free(output);free(snapshot);free(left);free(right);free(bridge_backing);free(dense_backing);free(bridge);free(dense);
  }
}
