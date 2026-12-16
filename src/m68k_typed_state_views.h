#ifndef M68K_TYPED_STATE_VIEWS_H
#define M68K_TYPED_STATE_VIEWS_H
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <assert.h>

_Static_assert(sizeof(M68kRenderTypedState)%_Alignof(M68kRenderTypedStackSlot)==0,"stack alignment");
_Static_assert(sizeof(M68kRenderTypedStackSlot)%_Alignof(M68kRenderTypedBaseSlot)==0,"base alignment");
_Static_assert(sizeof(M68kRenderTypedBaseSlot)%_Alignof(M68kRenderTypedFieldSlot)==0,"field alignment");
typedef struct M68kTypedStateAllocator {
  void *user;void *(*allocate)(void *,size_t);void (*release)(void *,void *,size_t);
} M68kTypedStateAllocator;
typedef struct M68kTypedOwnedState {
  struct M68kTypedOwnedState *self;
  void *storage;
  size_t bytes,generation,moved_bytes;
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
  M68kRenderTypedState *value;
} M68kTypedStateEdit;
static inline M68kTypedStateRead typed_dense_read(const M68kRenderTypedState *s) {
  if(!s||s->mutation_failed||!typed_state_storage_valid(s))return (M68kTypedStateRead){0};
  return (M68kTypedStateRead){.core=&s->core,.stack_slots=s->stack_slots,.stack_slot_count=s->stack_slot_count,
    .base_slots=s->base_slots,.base_slot_count=s->base_slot_count,.field_slots=s->field_slots,.field_slot_count=s->field_slot_count};
}
static inline M68kTypedStateEdit typed_dense_edit(M68kRenderTypedState *s) {
  if(!s)return (M68kTypedStateEdit){0};
  return (M68kTypedStateEdit){.core=&s->core,.stack_slots=s->stack_slots,.stack_slot_count=&s->stack_slot_count,
    .base_slots=s->base_slots,.base_slot_count=&s->base_slot_count,.field_slots=s->field_slots,
    .field_slot_count=&s->field_slot_count,.value=s};
}
static inline int typed_owned_valid(const M68kTypedOwnedState *s) {return s&&s->self==s;}
static inline M68kRenderTypedState *typed_owned_value(const M68kTypedOwnedState *s) {
  return typed_owned_valid(s)?(M68kRenderTypedState *)s->storage:NULL;
}
static inline void typed_owned_init(M68kTypedOwnedState *s,M68kTypedStateAllocator allocator) {
  assert((allocator.allocate==NULL)==(allocator.release==NULL));
  memset(s,0,sizeof(*s));s->self=s;s->generation=1;s->allocator=allocator;
}
static inline M68kTypedStateRead typed_owned_read(const M68kTypedOwnedState *s) {
  if(!typed_owned_valid(s)||!s->storage||s->editing)return (M68kTypedStateRead){0};
  M68kTypedStateRead r=typed_dense_read(typed_owned_value(s));r.owner=s;r.generation=s->generation;return r;
}
static inline int typed_state_read_valid(const M68kTypedStateRead *r) {
  if(!r||!r->core||r->stack_slot_count>32||r->base_slot_count>32||r->field_slot_count>32||
     (r->stack_slot_count&&!r->stack_slots)||(r->base_slot_count&&!r->base_slots)||(r->field_slot_count&&!r->field_slots))return 0;
  if(!r->owner)return 1;
  const M68kTypedOwnedState *o=r->owner;M68kRenderTypedState *v=typed_owned_value(o);
  return v&&!o->editing&&o->generation==r->generation&&r->core==&v->core&&
    r->stack_slots==v->stack_slots&&r->base_slots==v->base_slots&&r->field_slots==v->field_slots&&
    r->stack_slot_count==v->stack_slot_count&&r->base_slot_count==v->base_slot_count&&
    r->field_slot_count==v->field_slot_count&&!v->mutation_failed&&!v->writable&&typed_state_storage_valid(v);
}
static inline int typed_state_edit_valid(const M68kTypedStateEdit *r) {
  if(!r||!r->value||!r->value->writable||!typed_state_storage_valid(r->value))return 0;
  M68kRenderTypedState *v=r->value;
  if(r->core!=&v->core||r->stack_slots!=v->stack_slots||r->base_slots!=v->base_slots||r->field_slots!=v->field_slots||
     r->stack_slot_count!=&v->stack_slot_count||r->base_slot_count!=&v->base_slot_count||r->field_slot_count!=&v->field_slot_count)return 0;
  return !r->owner||(typed_owned_value(r->owner)==v&&r->owner->editing&&!r->owner->frozen&&r->generation==r->owner->generation);
}
static inline void *typed_owned_allocate(M68kTypedOwnedState *s,size_t bytes) {
  return s->allocator.allocate?s->allocator.allocate(s->allocator.user,bytes):malloc(bytes);
}
static inline void typed_owned_release(M68kTypedOwnedState *s,void *data,size_t bytes) {
  if(s->allocator.release)s->allocator.release(s->allocator.user,data,bytes);else free(data);
}
/* One primary header followed by independently counted contiguous spans. No
 * pointer into a prior allocation is retained on a successful reservation. */
static inline void typed_owned_bind(M68kRenderTypedState *v,const size_t caps[3]) {
  /* Core is initialized exactly once by replacement/preservation below. */
  memset((unsigned char *)v+sizeof(v->core),0,sizeof(*v)-sizeof(v->core));
  memcpy(v->capacities,caps,sizeof(v->capacities));
  unsigned char *p=(unsigned char *)(v+1);
  v->stack_slots=(M68kRenderTypedStackSlot *)p;p+=caps[0]*sizeof(*v->stack_slots);
  v->base_slots=(M68kRenderTypedBaseSlot *)p;p+=caps[1]*sizeof(*v->base_slots);
  v->field_slots=(M68kRenderTypedFieldSlot *)p;
}
static inline size_t typed_owned_bytes(const size_t caps[3]) {
  return sizeof(M68kRenderTypedState)+caps[0]*sizeof(M68kRenderTypedStackSlot)+
    caps[1]*sizeof(M68kRenderTypedBaseSlot)+caps[2]*sizeof(M68kRenderTypedFieldSlot);
}
static inline int typed_owned_replace(M68kTypedOwnedState *s,const M68kTypedStateRead *r,const size_t wanted[3]) {
  if(!typed_owned_valid(s)||s->editing||s->frozen||!wanted||(r&&(!typed_state_read_valid(r)||r->owner==s)))return -1;
  M68kRenderTypedState *old=typed_owned_value(s);
  if(old&&old->mutation_failed)return -1;
  size_t caps[3];int grow=!old;
  for(size_t n=0;n<3;++n){if(wanted[n]>typed_state_domain_limit(n))return -1;caps[n]=old&&old->capacities[n]>wanted[n]?old->capacities[n]:wanted[n];grow|=!old||caps[n]!=old->capacities[n];}
  size_t bytes=typed_owned_bytes(caps),generation=s->generation;
  M68kTypedStateAllocator allocator=s->allocator;
  M68kRenderTypedState *next=grow?typed_owned_allocate(s,bytes):old;
  if(!next)return -1;
  /* Allocation can call user code. Keep both source and target lease identity
   * exact across it, even if the payload happens to remain byte-identical. */
  if(!typed_owned_valid(s)||s->generation!=generation||s->storage!=old||s->editing||s->frozen||
      (r&&!typed_state_read_valid(r))) {
    if(grow){if(allocator.release)allocator.release(allocator.user,next,bytes);else free(next);}
    return -1;
  }
  if(grow)typed_owned_bind(next,caps);
  if(r) {
    memcpy(&next->core,r->core,sizeof(next->core));
#define OWN_COPY(member,count) do{size_t bytes_=r->count*sizeof(*r->member);if(bytes_)memcpy(next->member,r->member,bytes_);next->count=r->count;}while(0)
    OWN_COPY(stack_slots,stack_slot_count);OWN_COPY(base_slots,base_slot_count);OWN_COPY(field_slots,field_slot_count);
#undef OWN_COPY
    size_t moved=sizeof(next->core)+sizeof(next->counts)+r->stack_slot_count*sizeof(*r->stack_slots)+r->base_slot_count*sizeof(*r->base_slots)+r->field_slot_count*sizeof(*r->field_slots);
    s->moved_bytes+=moved;
    if(typed_state_copy_work){++typed_state_copy_work->owned_copy_calls;typed_state_copy_work->owned_copy_bytes+=moved;}
  } else if(grow&&old) {
    next->core=old->core;memcpy(next->counts,old->counts,sizeof(next->counts));
#define OWN_PRESERVE(member,count) do{size_t bytes_=old->count*sizeof(*old->member);if(bytes_)memcpy(next->member,old->member,bytes_);}while(0)
    OWN_PRESERVE(stack_slots,stack_slot_count);OWN_PRESERVE(base_slots,base_slot_count);OWN_PRESERVE(field_slots,field_slot_count);
#undef OWN_PRESERVE
    s->moved_bytes+=typed_state_live_bytes(old);
    if(typed_state_copy_work)typed_state_copy_work->owned_reserve_copy_bytes+=typed_state_live_bytes(old);
  } else if(grow) memset(&next->core,0,sizeof(next->core));
  size_t old_bytes=s->bytes;s->storage=next;s->bytes=bytes;++s->generation;
  next->writable=0;next->storage_owner=s;
  if(grow&&old)typed_owned_release(s,old,old_bytes);
  return 0;
}
static inline int typed_owned_reserve(M68kTypedOwnedState *s,const size_t wanted[3]) {
  M68kRenderTypedState *v=typed_owned_value(s);
  if(v&&v->mutation_failed)return -1;
  if(v&&wanted&&wanted[0]<=v->capacities[0]&&wanted[1]<=v->capacities[1]&&wanted[2]<=v->capacities[2])
    return s->frozen||s->editing?-1:0;
  return typed_owned_replace(s,NULL,wanted);
}
static inline int typed_owned_assign(M68kTypedOwnedState *s,const M68kTypedStateRead *r) {
  if(!typed_state_read_valid(r))return -1;
  size_t counts[]={r->stack_slot_count,r->base_slot_count,r->field_slot_count};
  return typed_owned_replace(s,r,counts);
}
static inline int typed_owned_edit(M68kTypedOwnedState *s,M68kTypedStateEdit *out) {
  if(!out)return -1;*out=(M68kTypedStateEdit){0};
  M68kRenderTypedState *v=typed_owned_value(s);
  if(!v||s->editing||s->frozen||v->mutation_failed)return -1;
  s->editing=1;++s->generation;v->writable=1;
  *out=typed_dense_edit(v);out->owner=s;out->generation=s->generation;return 0;
}
static inline int typed_owned_finish(M68kTypedStateEdit *edit) {
  if(!edit||!edit->owner||!typed_state_edit_valid(edit))return -1;
  int failed=edit->value->mutation_failed;edit->value->writable=0;edit->owner->editing=0;
  *edit=(M68kTypedStateEdit){0};return failed?-1:0;
}
static inline int typed_owned_freeze(M68kTypedOwnedState *s,const M68kTypedStateRead *r) {
  if(!typed_owned_valid(s)||s->storage||typed_owned_assign(s,r))return -1;
  s->frozen=1;return 0;
}
static inline int typed_owned_restore(M68kTypedOwnedState *s,const M68kTypedStateRead *r) {return typed_owned_assign(s,r);}
static inline void typed_owned_destroy(M68kTypedOwnedState *s) {
  if(!typed_owned_valid(s)||s->editing)return;
  if(s->storage)typed_owned_release(s,s->storage,s->bytes);
  s->storage=NULL;s->bytes=0;++s->generation;s->frozen=0;
}
static inline M68kTypedStateAllocator typed_value_allocator(const M68kRenderTypedState *v) {
  return v&&typed_owned_valid(v->storage_owner)?v->storage_owner->allocator:(M68kTypedStateAllocator){0};
}
/* The callback mutates only a reserved draft. Even a late semantic/capture or
 * storage failure leaves the accepted value and all held reads unchanged. */
typedef int (*M68kTypedMutationCallback)(M68kRenderTypedState *,void *);
static inline int typed_owned_transaction(M68kTypedOwnedState *accepted,const size_t capacity[3],
    M68kTypedMutationCallback apply,void *user) {
  if(!typed_owned_valid(accepted)||!apply)return -1;
  M68kTypedStateRead before=typed_owned_read(accepted);
  if(!typed_state_read_valid(&before))return -1;
  M68kTypedOwnedState draft;typed_owned_init(&draft,accepted->allocator);int rc=-1;
  if(typed_owned_assign(&draft,&before)||typed_owned_reserve(&draft,capacity))goto done;
  M68kTypedStateEdit edit;
  if(typed_owned_edit(&draft,&edit))goto done;
  int result=apply(edit.value,user),finish=typed_owned_finish(&edit);
  if(result<0||finish)goto done;
  M68kTypedStateRead after=typed_owned_read(&draft);rc=typed_owned_assign(accepted,&after);
done:typed_owned_destroy(&draft);return rc;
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
