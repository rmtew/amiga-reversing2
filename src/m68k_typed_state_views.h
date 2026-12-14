#ifndef M68K_TYPED_STATE_VIEWS_H
#define M68K_TYPED_STATE_VIEWS_H
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <assert.h>

_Static_assert(sizeof(M68kTypedStateCore)%_Alignof(M68kRenderTypedStackSlot)==0,"stack span alignment");
_Static_assert(sizeof(M68kRenderTypedStackSlot)%_Alignof(M68kRenderTypedBaseSlot)==0,"base span alignment");
_Static_assert(sizeof(M68kRenderTypedBaseSlot)%_Alignof(M68kRenderTypedFieldSlot)==0,"field span alignment");

/* A single borrowed representation for dense and owned storage. Normal dense
 * callers lend their real fields; no state or cells are materialized here.
 * Owned records are non-movable and operation-scoped. A mutable lease expires
 * prior borrows and must finish before read/freeze/restore. Freeze deep-owns
 * active values; it never shares writable core/cells. */
typedef struct M68kTypedStateAllocator {
  void *user;
  void *(*allocate)(void *,size_t);
  void (*release)(void *,void *,size_t);
} M68kTypedStateAllocator;
typedef struct M68kTypedOwnedState {
  struct M68kTypedOwnedState *self;
  void *storage;
  size_t bytes,counts[3],capacities[3],generation,moved_bytes;
  M68kTypedStateAllocator allocator;
  unsigned frozen,editing;
} M68kTypedOwnedState;
typedef struct M68kTypedStateRead {
  const M68kTypedStateCore *core;
  const M68kRenderTypedStackSlot *stack_slots;size_t stack_slot_count;
  const M68kRenderTypedBaseSlot *base_slots;size_t base_slot_count;
  const M68kRenderTypedFieldSlot *field_slots;size_t field_slot_count;
  const M68kTypedOwnedState *owner;size_t generation;
} M68kTypedStateRead;
typedef struct M68kTypedStateEdit {
  M68kTypedStateCore *core;
  M68kRenderTypedStackSlot *stack_slots;size_t *stack_slot_count;
  M68kRenderTypedBaseSlot *base_slots;size_t *base_slot_count;
  M68kRenderTypedFieldSlot *field_slots;size_t *field_slot_count;
  M68kTypedOwnedState *owner;size_t generation;
} M68kTypedStateEdit;
static inline M68kTypedStateRead typed_dense_read(const M68kRenderTypedState *s) {
  if(!s)return (M68kTypedStateRead){0};
  return (M68kTypedStateRead){.core=&s->core,.stack_slots=s->stack_slots,.stack_slot_count=s->stack_slot_count,
    .base_slots=s->base_slots,.base_slot_count=s->base_slot_count,.field_slots=s->field_slots,.field_slot_count=s->field_slot_count};
}
static inline M68kTypedStateEdit typed_dense_edit(M68kRenderTypedState *s) {
  if(!s)return (M68kTypedStateEdit){0};
  return (M68kTypedStateEdit){.core=&s->core,.stack_slots=s->stack_slots,.stack_slot_count=&s->stack_slot_count,
    .base_slots=s->base_slots,.base_slot_count=&s->base_slot_count,.field_slots=s->field_slots,.field_slot_count=&s->field_slot_count};
}
static inline int typed_owned_valid(const M68kTypedOwnedState *s) {return s && s->self==s;}
static inline void typed_owned_init(M68kTypedOwnedState *s,M68kTypedStateAllocator allocator) {
  assert((allocator.allocate==NULL)==(allocator.release==NULL));
  memset(s,0,sizeof(*s));s->self=s;s->generation=1;s->allocator=allocator;
}
static inline M68kTypedStateRead typed_owned_read(const M68kTypedOwnedState *s) {
  if(!typed_owned_valid(s)||!s->storage||s->editing)return (M68kTypedStateRead){0};
  const unsigned char *p=s->storage;
  M68kTypedStateRead r={.core=(const M68kTypedStateCore *)p,.owner=s,.generation=s->generation,
    .stack_slot_count=s->counts[0],.base_slot_count=s->counts[1],.field_slot_count=s->counts[2]};
  p+=sizeof(*r.core);r.stack_slots=(const M68kRenderTypedStackSlot *)p;p+=s->capacities[0]*sizeof(*r.stack_slots);
  r.base_slots=(const M68kRenderTypedBaseSlot *)p;p+=s->capacities[1]*sizeof(*r.base_slots);r.field_slots=(const M68kRenderTypedFieldSlot *)p;
  return r;
}
static inline int typed_state_read_valid(const M68kTypedStateRead *r) {
  if(!r||!r->core||r->stack_slot_count>32||r->base_slot_count>32||r->field_slot_count>32||
     (r->stack_slot_count&&!r->stack_slots)||(r->base_slot_count&&!r->base_slots)||(r->field_slot_count&&!r->field_slots))return 0;
  if(!r->owner)return 1;
  const M68kTypedOwnedState *o=r->owner;
  if(!typed_owned_valid(o)||o->editing||o->storage!=r->core||o->generation!=r->generation)return 0;
  const unsigned char *p=o->storage;p+=sizeof(*r->core);
  if((const void *)r->stack_slots!=p)return 0;
  p+=o->capacities[0]*sizeof(*r->stack_slots);
  if((const void *)r->base_slots!=p)return 0;
  p+=o->capacities[1]*sizeof(*r->base_slots);
  if((const void *)r->field_slots!=p)return 0;
  return o->counts[0]==r->stack_slot_count&&o->counts[1]==r->base_slot_count&&o->counts[2]==r->field_slot_count&&
    o->counts[0]<=o->capacities[0]&&o->counts[1]<=o->capacities[1]&&o->counts[2]<=o->capacities[2];
}
static inline int typed_state_edit_valid(const M68kTypedStateEdit *r) {
  if(!r||!r->core||!r->stack_slot_count||!r->base_slot_count||!r->field_slot_count||
    *r->stack_slot_count>32||*r->base_slot_count>32||*r->field_slot_count>32)return 0;
  if((*r->stack_slot_count&&!r->stack_slots)||(*r->base_slot_count&&!r->base_slots)||(*r->field_slot_count&&!r->field_slots))return 0;
  if(!r->owner)return 1;
  M68kTypedOwnedState *o=r->owner;
  if(!typed_owned_valid(o)||!o->editing||o->frozen||o->storage!=r->core||o->generation!=r->generation)return 0;
  const unsigned char *p=o->storage;p+=sizeof(*r->core);
  if((const void *)r->stack_slots!=p)return 0;
  p+=o->capacities[0]*sizeof(*r->stack_slots);
  if((const void *)r->base_slots!=p)return 0;
  p+=o->capacities[1]*sizeof(*r->base_slots);
  return (const void *)r->field_slots==p&&r->stack_slot_count==&o->counts[0]&&r->base_slot_count==&o->counts[1]&&r->field_slot_count==&o->counts[2]&&
    o->counts[0]<=o->capacities[0]&&o->counts[1]<=o->capacities[1]&&o->counts[2]<=o->capacities[2];
}
static inline void *typed_owned_allocate(M68kTypedOwnedState *s,size_t bytes) {
  return s->allocator.allocate?s->allocator.allocate(s->allocator.user,bytes):malloc(bytes);
}
static inline void typed_owned_release(M68kTypedOwnedState *s,void *data,size_t bytes) {
  if(s->allocator.release)s->allocator.release(s->allocator.user,data,bytes);else free(data);
}
static inline int typed_owned_reserve(M68kTypedOwnedState *s,const size_t wanted[3]) {
  if(!typed_owned_valid(s)||s->frozen||s->editing||!wanted)return -1;
  size_t caps[3];int changed=!s->storage;
  for(size_t n=0;n<3;++n){if(wanted[n]>32)return -1;caps[n]=wanted[n]>s->capacities[n]?wanted[n]:s->capacities[n];changed|=caps[n]!=s->capacities[n];}
  if(!changed)return 0;
  size_t bytes=sizeof(M68kTypedStateCore)+caps[0]*sizeof(M68kRenderTypedStackSlot)+caps[1]*sizeof(M68kRenderTypedBaseSlot)+caps[2]*sizeof(M68kRenderTypedFieldSlot);
  void *storage=typed_owned_allocate(s,bytes);if(!storage)return -1;
  M68kTypedOwnedState next=*s;next.self=&next;next.storage=storage;next.bytes=bytes;memcpy(next.capacities,caps,sizeof(caps));
  M68kTypedStateRead after=typed_owned_read(&next);
  if(s->storage) {
    M68kTypedStateRead before=typed_owned_read(s);memcpy(storage,before.core,sizeof(*before.core));s->moved_bytes+=sizeof(*before.core);
#define STATE_MOVE(member,index) do{size_t n=s->counts[index]*sizeof(*before.member);memcpy((void *)after.member,before.member,n);s->moved_bytes+=n;}while(0)
    STATE_MOVE(stack_slots,0);STATE_MOVE(base_slots,1);STATE_MOVE(field_slots,2);
#undef STATE_MOVE
  } else memset(storage,0,sizeof(M68kTypedStateCore));
  void *old=s->storage;size_t old_bytes=s->bytes;
  s->storage=storage;s->bytes=bytes;memcpy(s->capacities,caps,sizeof(caps));++s->generation;
  if(old)typed_owned_release(s,old,old_bytes);
  return 0;
}
static inline int typed_owned_edit(M68kTypedOwnedState *s,M68kTypedStateEdit *out) {
  if(!out)return -1;
  *out=(M68kTypedStateEdit){0};
  if(!typed_owned_valid(s)||!s->storage||s->frozen||s->editing)return -1;
  M68kTypedStateRead r=typed_owned_read(s);s->editing=1;++s->generation;
  *out=(M68kTypedStateEdit){.core=(M68kTypedStateCore *)r.core,.stack_slots=(M68kRenderTypedStackSlot *)r.stack_slots,.stack_slot_count=&s->counts[0],
    .base_slots=(M68kRenderTypedBaseSlot *)r.base_slots,.base_slot_count=&s->counts[1],.field_slots=(M68kRenderTypedFieldSlot *)r.field_slots,.field_slot_count=&s->counts[2],.owner=s,.generation=s->generation};return 0;
}
static inline int typed_owned_finish(M68kTypedStateEdit *edit) {
  if(!edit||!edit->owner||!typed_state_edit_valid(edit))return -1;
  edit->owner->editing=0;*edit=(M68kTypedStateEdit){0};return 0;
}
static inline int typed_owned_assign(M68kTypedOwnedState *s,const M68kTypedStateRead *r) {
  if(!typed_owned_valid(s)||s->editing||s->frozen||!typed_state_read_valid(r)||r->owner==s)return -1;
  size_t counts[]={r->stack_slot_count,r->base_slot_count,r->field_slot_count},caps[3];
  int growing=!s->storage;
  for(size_t n=0;n<3;++n){caps[n]=counts[n]>s->capacities[n]?counts[n]:s->capacities[n];growing|=caps[n]!=s->capacities[n];}
  size_t bytes=sizeof(M68kTypedStateCore)+caps[0]*sizeof(M68kRenderTypedStackSlot)+caps[1]*sizeof(M68kRenderTypedBaseSlot)+caps[2]*sizeof(M68kRenderTypedFieldSlot);
  void *storage=growing?typed_owned_allocate(s,bytes):s->storage;
  if(!storage)return -1;
  /* A full replacement copies only the source, not an old value and then the
   * source again. Allocation and source validation precede target mutation. */
  if(!typed_state_read_valid(r)){if(growing)typed_owned_release(s,storage,bytes);return -1;}
  M68kTypedOwnedState next=*s;next.self=&next;next.storage=storage;next.bytes=bytes;
  memcpy(next.capacities,caps,sizeof(caps));memcpy(next.counts,counts,sizeof(counts));
  M68kTypedStateRead target=typed_owned_read(&next);
  memcpy(storage,r->core,sizeof(*r->core));s->moved_bytes+=sizeof(*r->core)+sizeof(counts);
#define STATE_ASSIGN(member,index) do{size_t n=counts[index]*sizeof(*r->member);memcpy((void *)target.member,r->member,n);s->moved_bytes+=n;}while(0)
  STATE_ASSIGN(stack_slots,0);STATE_ASSIGN(base_slots,1);STATE_ASSIGN(field_slots,2);
#undef STATE_ASSIGN
  void *old=s->storage;size_t old_bytes=s->bytes;
  s->storage=storage;s->bytes=bytes;memcpy(s->counts,counts,sizeof(counts));memcpy(s->capacities,caps,sizeof(caps));++s->generation;
  if(growing&&old)typed_owned_release(s,old,old_bytes);
  return 0;
}
static inline int typed_owned_freeze(M68kTypedOwnedState *s,const M68kTypedStateRead *r) {
  if(!typed_owned_valid(s)||s->storage)return -1;
  if(typed_owned_assign(s,r))return -1;
  s->frozen=1;return 0;
}
static inline int typed_owned_restore(M68kTypedOwnedState *s,const M68kTypedStateRead *r) {return typed_owned_assign(s,r);}
static inline void typed_owned_destroy(M68kTypedOwnedState *s) {
  if(!typed_owned_valid(s)||s->editing)return;
  if(s->storage)typed_owned_release(s,s->storage,s->bytes);
  s->storage=NULL;s->bytes=0;memset(s->counts,0,sizeof(s->counts));memset(s->capacities,0,sizeof(s->capacities));++s->generation;s->frozen=0;
}
static inline const M68kRenderTypedBaseSlot *typed_view_base(const M68kTypedStateRead *s,uint8_t reg,int16_t displacement) {
  if(reg>=8)return NULL;
  for(size_t n=0;n<s->base_slot_count;++n){const M68kRenderTypedBaseSlot *v=s->base_slots+n;if(v->known&&v->base_reg==reg&&v->displacement==displacement)return v;}return NULL;
}
static inline const M68kRenderTypedBaseSlot *typed_view_memory(const M68kTypedStateRead *s,uint32_t id) {
  if(!id)return NULL;
  for(size_t n=0;n<s->base_slot_count;++n)if(s->base_slots[n].known&&s->base_slots[n].storage_id==id)return s->base_slots+n;return NULL;
}
static inline const M68kRenderTypedFieldSlot *typed_view_field(const M68kTypedStateRead *s,uint8_t reg,uint16_t type,int32_t displacement) {
  if(reg>=8||type==AMIGA_OS_STRUCT_ID_NONE)return NULL;
  for(size_t n=0;n<s->field_slot_count;++n){const M68kRenderTypedFieldSlot *v=s->field_slots+n;if(v->known&&v->base_reg==reg&&v->struct_id==type&&v->displacement==displacement)return v;}return NULL;
}
#endif
