/* REJECTED experimental snapshot layout. Test fixture only; never admission or solver authority. */
#ifndef REJECTED_M68K_FLOW_SNAPSHOT_CANDIDATE_H
#define REJECTED_M68K_FLOW_SNAPSHOT_CANDIDATE_H
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "m68k_render_lookup_internal.h"
#include "m68k_typed_state_packet.h"

/* Disposable, graph-bound value ownership. One aligned allocation contains an
 * ordered directory and live value records. No pointer into a mutable packet
 * is retained. Borrowed lookup identities keep their existing graph lifetime.
 * Saturated records naturally equal the working node's layout, permitting a
 * zero-copy const view; other views require explicit caller-owned scratch. */
typedef struct M68kFlowSnapshotEntry {size_t node,offset;uint32_t bytes;uint8_t dense;} M68kFlowSnapshotEntry;
typedef struct M68kFlowSnapshot {
  unsigned char *data;
  size_t capacity,size,count,node_count;
  const M68kRenderTypedFlowNode *subject;
  size_t allocations,write_bytes,restore_bytes,validation_bytes,dense_views,sparse_views;
  size_t directory_comparisons,directory_move_bytes;
} M68kFlowSnapshot;

static size_t flow_snapshot_state_size(const M68kRenderTypedState *s) {
  if(s->stack_slot_count>M68K_RENDER_TYPED_STACK_SLOT_LIMIT ||
     s->base_slot_count>M68K_RENDER_TYPED_BASE_SLOT_LIMIT ||
     s->field_slot_count>M68K_RENDER_TYPED_FIELD_SLOT_LIMIT) return 0;
  return typed_state_live_bytes(s);
}
static size_t flow_snapshot_node_size(const M68kRenderTypedFlowNode *n) {
  size_t a=flow_snapshot_state_size(&n->typed_in),b=flow_snapshot_state_size(&n->typed_out);
  return a && b ? sizeof(*n)-2*sizeof(M68kRenderTypedState)+a+b : 0;
}
static unsigned char *flow_snapshot_write_state(unsigned char *p,const M68kRenderTypedState *s) {
  size_t prefix=offsetof(M68kRenderTypedState,stack_slots);
  memcpy(p,s,prefix);p+=prefix;
#define SNAP_WRITE(member,count) do { \
  size_t bytes=s->count*sizeof(s->member[0]);memcpy(p,s->member,bytes);p+=bytes; \
  memcpy(p,&s->count,sizeof(s->count));p+=sizeof(s->count); \
} while(0)
  SNAP_WRITE(stack_slots,stack_slot_count);SNAP_WRITE(base_slots,base_slot_count);SNAP_WRITE(field_slots,field_slot_count);
#undef SNAP_WRITE
  return p;
}
/* Sizes are read from the end of each live span. The directory and values are
 * private immutable output of capture; callers cannot edit or deserialize it. */
static const unsigned char *flow_snapshot_read_state(const unsigned char *p,M68kRenderTypedState *s,
    const size_t counts[3]) {
  size_t prefix=offsetof(M68kRenderTypedState,stack_slots);memcpy(s,p,prefix);p+=prefix;
#define SNAP_READ(member,count,index) do { \
  size_t bytes=counts[index]*sizeof(s->member[0]);memcpy(s->member,p,bytes);p+=bytes; \
  memcpy(&s->count,p,sizeof(s->count));p+=sizeof(s->count); \
} while(0)
  SNAP_READ(stack_slots,stack_slot_count,0);SNAP_READ(base_slots,base_slot_count,1);SNAP_READ(field_slots,field_slot_count,2);
#undef SNAP_READ
  return p;
}
/* A small counted header makes all non-dense records directly decodable;
 * saturated records omit it and remain byte-identical working nodes. */
typedef struct M68kFlowSnapshotCounts {size_t counts[6];} M68kFlowSnapshotCounts;
static void flow_snapshot_sift(M68kFlowSnapshot *s,M68kFlowSnapshotEntry *e,size_t root,size_t count) {
  while(root<count/2) {
    size_t child=root*2+1;
    if(child+1<count) {++s->directory_comparisons;if(e[child].node<e[child+1].node) ++child;}
    ++s->directory_comparisons;if(e[root].node>=e[child].node) break;
    M68kFlowSnapshotEntry tmp=e[root];e[root]=e[child];e[child]=tmp;s->directory_move_bytes+=3*sizeof(tmp);root=child;
  }
}
static void flow_snapshot_sort(M68kFlowSnapshot *s,M68kFlowSnapshotEntry *e,size_t count) {
  int ordered=1;for(size_t i=1;i<count;++i) {++s->directory_comparisons;if(e[i-1].node>e[i].node) ordered=0;}
  if(ordered) return;
  for(size_t i=count/2;i>0;--i) flow_snapshot_sift(s,e,i-1,count);
  for(size_t i=count;i>1;--i) {
    M68kFlowSnapshotEntry tmp=e[0];e[0]=e[i-1];e[i-1]=tmp;s->directory_move_bytes+=3*sizeof(tmp);
    flow_snapshot_sift(s,e,0,i-1);
  }
}
static void flow_snapshot_destroy(M68kFlowSnapshot *s) {free(s->data);memset(s,0,sizeof(*s));}
static int flow_snapshot_capture(M68kFlowSnapshot *s,const M68kRenderTypedFlowNode *nodes,
    size_t node_count,const size_t *selected,size_t count) {
  if(!s) return -1;
  s->count=0;s->subject=NULL;
  if(!nodes || !count || count>node_count || count>SIZE_MAX/sizeof(M68kFlowSnapshotEntry)) return -1;
  size_t bytes=count*sizeof(M68kFlowSnapshotEntry);
  for(size_t i=0;i<count;++i) {
    size_t n=selected ? selected[i] : i;if(n>=node_count) return -1;
    size_t record=flow_snapshot_node_size(nodes+n);if(!record) return -1;
    if(record!=sizeof(*nodes)) record+=sizeof(M68kFlowSnapshotCounts);
    if(record>UINT32_MAX || record>SIZE_MAX-bytes) return -1;bytes+=record;
  }
  if(bytes>s->capacity) {
    void *data=realloc(s->data,bytes);if(!data) return -1;
    s->data=data;s->capacity=bytes;++s->allocations;
  }
  M68kFlowSnapshotEntry *entries=(M68kFlowSnapshotEntry *)s->data;
  for(size_t i=0;i<count;++i) entries[i]=(M68kFlowSnapshotEntry){.node=selected?selected[i]:i};
  s->directory_move_bytes+=count*sizeof(*entries);
  flow_snapshot_sort(s,entries,count);
  for(size_t i=1;i<count;++i) if(entries[i-1].node==entries[i].node) {s->count=0;return -1;}
  size_t offset=count*sizeof(*entries);
  for(size_t i=0;i<count;++i) {
    const M68kRenderTypedFlowNode *n=nodes+entries[i].node;size_t size=flow_snapshot_node_size(n);
    entries[i].offset=offset;entries[i].dense=size==sizeof(*n);
    entries[i].bytes=(uint32_t)(size+(entries[i].dense?0:sizeof(M68kFlowSnapshotCounts)));
    unsigned char *p=s->data+offset;
    if(entries[i].dense) {memcpy(p,n,size);offset+=size;continue;}
    M68kFlowSnapshotCounts c={{n->typed_in.stack_slot_count,n->typed_in.base_slot_count,n->typed_in.field_slot_count,
      n->typed_out.stack_slot_count,n->typed_out.base_slot_count,n->typed_out.field_slot_count}};
    memcpy(p,&c,sizeof(c));p+=sizeof(c);
    size_t prefix=offsetof(M68kRenderTypedFlowNode,typed_in),tail=offsetof(M68kRenderTypedFlowNode,platform_in);
    memcpy(p,n,prefix);p+=prefix;p=flow_snapshot_write_state(p,&n->typed_in);p=flow_snapshot_write_state(p,&n->typed_out);
    memcpy(p,(const unsigned char *)n+tail,sizeof(*n)-tail);offset+=size+sizeof(c);
  }
  s->size=offset;s->count=count;s->subject=nodes;s->node_count=node_count;s->write_bytes+=offset-count*sizeof(*entries);return 0;
}
static const M68kFlowSnapshotEntry *flow_snapshot_find(const M68kFlowSnapshot *s,size_t node) {
  const M68kFlowSnapshotEntry *entries=(const M68kFlowSnapshotEntry *)s->data;
  size_t lo=0,hi=s->count;while(lo<hi) {size_t m=lo+(hi-lo)/2;if(entries[m].node<node) lo=m+1;else hi=m;}
  return lo<s->count && entries[lo].node==node ? entries+lo : NULL;
}
static const M68kRenderTypedFlowNode *flow_snapshot_view(M68kFlowSnapshot *s,
    const M68kRenderTypedFlowNode *subject,size_t node,M68kRenderTypedFlowNode *scratch) {
  if(subject!=s->subject || node>=s->node_count) return NULL;
  const M68kFlowSnapshotEntry *e=flow_snapshot_find(s,node);if(!e) return NULL;
  size_t size=e->bytes;
  const unsigned char *p=s->data+e->offset;
  if(e->dense) {++s->dense_views;return (const M68kRenderTypedFlowNode *)p;}
  if(!scratch) return NULL;
  M68kFlowSnapshotCounts counts;memcpy(&counts,p,sizeof(counts));p+=sizeof(counts);
  size_t prefix=offsetof(M68kRenderTypedFlowNode,typed_in),tail=offsetof(M68kRenderTypedFlowNode,platform_in);
  memcpy(scratch,p,prefix);p+=prefix;p=flow_snapshot_read_state(p,&scratch->typed_in,counts.counts);
  p=flow_snapshot_read_state(p,&scratch->typed_out,counts.counts+3);
  memcpy((unsigned char *)scratch+tail,p,sizeof(*scratch)-tail);
  s->restore_bytes+=size;++s->sparse_views;return scratch;
}
static int flow_snapshot_restore(M68kFlowSnapshot *s,M68kRenderTypedFlowNode *nodes) {
  if(nodes!=s->subject) return -1;
  const M68kFlowSnapshotEntry *entries=(const M68kFlowSnapshotEntry *)s->data;
  /* Validate every destination before writing any: wrong graph/identity must
   * never restore a partial body and leave a mixed solver epoch. */
  for(size_t i=0;i<s->count;++i) {
    const M68kDecodeCandidate *candidate=NULL;
    memcpy(&candidate,s->data+entries[i].offset+(entries[i].dense?0:sizeof(M68kFlowSnapshotCounts)),sizeof(candidate));
    s->validation_bytes+=sizeof(candidate);
    if(candidate!=nodes[entries[i].node].candidate) return -1;
  }
  for(size_t i=0;i<s->count;++i) {
    M68kRenderTypedFlowNode *out=nodes+entries[i].node;
    const M68kRenderTypedFlowNode *v=flow_snapshot_view(s,nodes,entries[i].node,out);
    if(v!=out) {*out=*v;s->restore_bytes+=sizeof(*out);}
  }
  return 0;
}
#endif
