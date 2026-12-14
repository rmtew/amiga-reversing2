#define main rejected_v35_main
#include "live_value_boundary.c"
#undef main
#include "frozen_state_kernels.inc"

typedef struct AllocationProbe {size_t calls,attempted,requested,live,peak,failed;int fail;} AllocationProbe;
static void *probe_allocate(void *user,size_t bytes) {
  AllocationProbe *p=user;++p->calls;p->attempted+=bytes;
  if(p->fail){++p->failed;return NULL;}
  void *data=malloc(bytes);if(data){p->requested+=bytes;p->live+=bytes;if(p->live>p->peak)p->peak=p->live;}return data;
}
static void probe_free(void *user,void *data,size_t bytes) {AllocationProbe *p=user;if(data){assert(p->live>=bytes);p->live-=bytes;free(data);}}
int main(void) {
  size_t sizes[]={0,1,8,31,32};
  for(size_t d=0;d<5;++d)for(int memory=0;memory<2;++memory)for(int escape=0;escape<2;++escape) {
    M68kRenderTypedState *dense=malloc(4*sizeof(*dense));assert(dense);
    M68kTypedFixedBacking *backing=malloc(4*sizeof(*backing));assert(backing);
    for(size_t i=0;i<4;++i)m68k_typed_bind_fixed(dense+i,backing+i);
    fill(dense,sizes[d]);fill(dense+1,sizes[d]);
    if(sizes[d])dense[1].base_slots[sizes[d]-1].value.raw_long_value^=1;
    actual_effect(dense+1,memory,escape);
    AllocationProbe allocations={0};M68kTypedStateAllocator allocator={&allocations,probe_allocate,probe_free};
    M68kTypedOwnedState left,right,snapshot,out;typed_owned_init(&left,allocator);typed_owned_init(&right,allocator);
    typed_owned_init(&snapshot,allocator);typed_owned_init(&out,allocator);
    M68kTypedStateCopyWork packet_work={0};typed_state_copy_work=&packet_work;
    M68kTypedStateRead a=typed_dense_read(dense),b=typed_dense_read(dense+1);
    assert(!typed_owned_assign(&left,&a));assert(!typed_owned_assign(&right,&b));
    size_t input_moved=left.moved_bytes+right.moved_bytes;
    M68kTypedStateRead before=typed_owned_read(&left);
    assert(!typed_owned_freeze(&snapshot,&before));
    M68kTypedStateEdit forbidden;assert(typed_owned_edit(&snapshot,&forbidden));
    assert(!typed_owned_assign(&out,&before));
    M68kTypedStateRead held=typed_owned_read(&snapshot),old=typed_owned_read(&out);
    allocations.fail=1;
    size_t capacities[]={32,32,32};
    if(sizes[d]<32) {
      assert(typed_owned_reserve(&out,capacities));
      assert(typed_state_read_valid(&old));assert(typed_state_equal_views(&old,&held));
    }
    allocations.fail=0;
    size_t oversized[]={33,0,0},calls_before=allocations.calls;
    assert(typed_owned_reserve(&out,oversized));assert(allocations.calls==calls_before);
    M68kTypedStateRead forged=held;forged.base_slots=(const M68kRenderTypedBaseSlot *)out.storage;
    assert(!typed_state_read_valid(&forged));
    M68kTypedStateEdit edit;assert(!typed_owned_edit(&out,&edit));
    assert(!typed_state_read_valid(&old)); /* Granting mutation expires old borrows. */
    M68kTypedStateRead source=typed_owned_read(&right);
    size_t calls_at_join=allocations.calls;
    int changed=typed_state_merge_views(&edit,&source,NULL);assert(changed>=0);
    assert(allocations.calls==calls_at_join);
    assert(typed_owned_freeze(&left,&source)); /* Frozen/active ownership cannot be overwritten. */
    assert(!typed_owned_finish(&edit));
    typed_state_copy_work=NULL; /* Frozen dense oracle work is separate. */
    typed_state_copy(dense+2,dense);
    int expected=baseline_typed_state_merge_into(dense+2,dense+1,NULL);assert(changed==expected);
    typed_state_copy_work=&packet_work;
    M68kTypedStateRead result=typed_owned_read(&out),oracle=typed_dense_read(dense+2);
    assert(typed_state_equal_views(&result,&oracle));assert(typed_state_equal_views(&held,&a));
    assert(!typed_owned_assign(&left,&result)); /* Same committed output as v35, no omitted copy. */
    M68kTypedStateRead committed=typed_owned_read(&left);assert(typed_state_equal_views(&committed,&oracle));
    /* Freeze owns a different core, including zero-cell unknown barriers. */
    assert(!typed_owned_edit(&out,&edit));edit.core->memory_write_barriers=held.core->memory_write_barriers^M68K_CELL_WRITTEN_ALL;
    assert(!typed_owned_finish(&edit));result=typed_owned_read(&out);
    assert(!typed_state_equal_views(&result,&held));
    assert(!typed_owned_restore(&out,&held));result=typed_owned_read(&out);assert(typed_state_equal_views(&result,&held));
    /* Non-movable ownership record refuses a raw by-value alias. */
    M68kTypedOwnedState alias=out;assert(!typed_state_read_valid(&(M68kTypedStateRead){0}));
    assert(typed_owned_edit(&alias,&edit));
    assert(!packet_work.calls&&!packet_work.clear_calls);
    printf("{\"cells_per_domain\":%zu,\"unknown_memory\":%d,\"unknown_escape\":%d,\"direct_parity\":true,\"dense_packet_copy_bytes\":%zu,\"input_moved_bytes\":%zu,\"operation_moved_bytes\":%zu,\"owned_requested_live_bytes\":%zu,\"owned_requested_peak_bytes\":%zu,\"allocation_requests\":%zu,\"failed_reserve_requests\":%zu,\"successful_allocation_requested_bytes\":%zu,\"all_allocation_requested_bytes\":%zu,\"owner_control_bytes\":%zu}\n",sizes[d],memory,escape,packet_work.bytes+packet_work.clear_bytes,input_moved,
      left.moved_bytes+right.moved_bytes+snapshot.moved_bytes+out.moved_bytes-input_moved,allocations.live,allocations.peak,allocations.calls,allocations.failed,allocations.requested,allocations.attempted,4*sizeof(M68kTypedOwnedState));
    /* Successful growth preserves the value, expires borrows and does not
     * mutate a retained frozen reader. Kept outside the measured sequence. */
    if(sizes[d]<32) {
      M68kTypedStateRead prior=typed_owned_read(&out);
      assert(!typed_owned_reserve(&out,capacities));
      assert(!typed_state_read_valid(&prior));
      M68kTypedStateRead grown=typed_owned_read(&out);
      assert(typed_state_equal_views(&grown,&held));
      assert(typed_state_read_valid(&held));
    }
    typed_owned_destroy(&out);typed_owned_destroy(&snapshot);typed_owned_destroy(&right);typed_owned_destroy(&left);
    assert(!allocations.live);typed_state_copy_work=NULL;free(backing);free(dense);
  }
}
