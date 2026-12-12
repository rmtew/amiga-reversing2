#include <stdio.h>
#include <time.h>
#include "m68k_analysis_render_lookup.c"
#include "flow_snapshot_candidate.h"
static volatile unsigned long sink;
static void exercise(M68kRenderTypedFlowNode *n,const M68kRenderTypedState *join) {
  (void)typed_state_merge_into(&n->typed_in,join,NULL);
  M68kRenderTypedStoredValue value={0};value.known=1;value.raw_long_value_known=1;value.raw_long_value=7;
  typed_state_set_stack_slot(&n->typed_in,4,0,0,&value,NULL);
}
int main(void) {
  enum {N=32,ITER=100};size_t densities[]={0,1,8,31,32};
  M68kRenderTypedFlowNode *nodes=calloc(N,sizeof(*nodes)),*old=malloc(N*sizeof(*old)),scratch;
  for(size_t d=0;d<5;++d) {
    memset(nodes,0,N*sizeof(*nodes));size_t cells=densities[d];
    for(size_t n=0;n<N;++n) {
      M68kRenderTypedState *states[]={&nodes[n].typed_in,&nodes[n].typed_out};
      for(size_t k=0;k<2;++k) {
        states[k]->stack_slot_count=states[k]->base_slot_count=states[k]->field_slot_count=cells;
        for(size_t j=0;j<cells;++j) {
          states[k]->stack_slots[j].known=1;states[k]->stack_slots[j].displacement=(int16_t)(4+j*4);
          states[k]->base_slots[j].known=1;states[k]->base_slots[j].base_reg=0;states[k]->base_slots[j].displacement=(int16_t)(4+j*4);
          states[k]->field_slots[j].known=1;states[k]->field_slots[j].base_reg=0;states[k]->field_slots[j].displacement=(int32_t)(4+j*4);
          states[k]->stack_slots[j].value.known=states[k]->base_slots[j].value.known=states[k]->field_slots[j].value.known=1;
          states[k]->stack_slots[j].value.raw_long_value_known=states[k]->base_slots[j].value.raw_long_value_known=states[k]->field_slots[j].value.raw_long_value_known=1;
        }
      }
    }
    M68kRenderTypedState join;typed_state_copy(&join,&nodes[0].typed_in);
    M68kFlowSnapshot snapshot={0};assert(!flow_snapshot_capture(&snapshot,nodes,N,NULL,N));
    for(size_t trial=0;trial<5;++trial) for(size_t phase=0;phase<2;++phase) {
      int compact=(trial+phase)%2;size_t writes=snapshot.write_bytes,reads=snapshot.restore_bytes;
      size_t directory=snapshot.directory_move_bytes,identity=snapshot.validation_bytes;
      M68kAllocationCounts allocation_before=m68k_allocation_counts();
      clock_t began=clock();struct timespec a,b;clock_gettime(CLOCK_MONOTONIC,&a);
      for(size_t i=0;i<ITER;++i) {
        if(compact) assert(!flow_snapshot_capture(&snapshot,nodes,N,NULL,N));else memcpy(old,nodes,N*sizeof(*nodes));
        for(size_t n=0;n<N;++n) {
          exercise(nodes+n,&join);
          const M68kRenderTypedFlowNode *v=compact?flow_snapshot_view(&snapshot,nodes,n,&scratch):old+n;
          assert(v);sink+=v->typed_in.stack_slot_count;
        }
        if(compact) assert(!flow_snapshot_restore(&snapshot,nodes));else memcpy(nodes,old,N*sizeof(*nodes));
      }
      clock_gettime(CLOCK_MONOTONIC,&b);
      M68kAllocationCounts allocation_after=m68k_allocation_counts();
      for(size_t n=0;n<N;++n) assert(typed_state_first_changed_byte(&nodes[n].typed_in,&join)==sizeof(join));
      printf("%zu %d %zu %.9f %.9f %zu %zu %zu %zu %zu %zu %zu\n",cells,compact,trial,(double)(clock()-began)/CLOCKS_PER_SEC,
        (double)(b.tv_sec-a.tv_sec)+(double)(b.tv_nsec-a.tv_nsec)/1e9,
        compact?(snapshot.write_bytes-writes+snapshot.restore_bytes-reads):(size_t)ITER*N*sizeof(*nodes)*2,
        compact?snapshot.capacity:(size_t)N*sizeof(*nodes),compact?snapshot.allocations:1,compact?snapshot.directory_move_bytes-directory:0,
        compact?snapshot.validation_bytes-identity:0,
        allocation_after.calls-allocation_before.calls,allocation_after.requested_bytes-allocation_before.requested_bytes);
    }
    flow_snapshot_destroy(&snapshot);
  }
  free(nodes);free(old);return sink==0;
}
