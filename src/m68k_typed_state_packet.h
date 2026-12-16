#ifndef M68K_TYPED_STATE_PACKET_H
#define M68K_TYPED_STATE_PACKET_H
#include <stddef.h>
#include <string.h>
#include <assert.h>
#include <stdint.h>

/* A reservation is a storage capability, not a semantic fact. Mutation never
 * reallocates a span while operand/slot borrows exist. Callers reserve before
 * editing; an exhausted reservation poisons the draft, whereas the established
 * 32-cell semantic limit retains its existing conservative saturation behavior. */
typedef enum M68kTypedMutationStatus {
  M68K_TYPED_MUTATION_FAILED=-1, M68K_TYPED_MUTATION_OK=0,
  M68K_TYPED_MUTATION_SATURATED=1
} M68kTypedMutationStatus;
typedef struct M68kTypedStateCopyWork {
  size_t calls, bytes, capacity_bytes;
  size_t fixed_copy_calls,fixed_copy_bytes;
  size_t owned_copy_calls,owned_copy_bytes,owned_reserve_copy_bytes,scalar_copy_bytes;
  size_t clear_calls, clear_bytes, clear_capacity_bytes;
} M68kTypedStateCopyWork;
static _Thread_local M68kTypedStateCopyWork *typed_state_copy_work;
static int typed_slot_reserve(M68kRenderTypedState *,size_t,size_t);
static int typed_slot_grow(M68kRenderTypedState *,size_t,size_t);

static size_t typed_state_live_bytes(const M68kRenderTypedState *s) {
  return sizeof(s->core)+sizeof(s->counts)+
    s->stack_slot_count*sizeof(*s->stack_slots)+s->base_slot_count*sizeof(*s->base_slots)+
    s->field_slot_count*sizeof(*s->field_slots);
}
static size_t typed_state_reserved_bytes(const M68kRenderTypedState *s) {
  return sizeof(*s)+s->capacities[0]*sizeof(*s->stack_slots)+
    s->capacities[1]*sizeof(*s->base_slots)+s->capacities[2]*sizeof(*s->field_slots);
}
static int typed_state_storage_valid(const M68kRenderTypedState *s) {
  return s && s->stack_slot_count<=s->capacities[0] && s->base_slot_count<=s->capacities[1] &&
    s->field_slot_count<=s->capacities[2] && s->capacities[0]<=M68K_RENDER_TYPED_STACK_SLOT_LIMIT &&
    s->capacities[1]<=M68K_RENDER_TYPED_BASE_SLOT_LIMIT && s->capacities[2]<=M68K_RENDER_TYPED_FIELD_SLOT_LIMIT &&
    (!s->capacities[0]||s->stack_slots) && (!s->capacities[1]||s->base_slots) && (!s->capacities[2]||s->field_slots);
}
static int typed_state_mutation_fail(M68kRenderTypedState *s) {
  if(s&&s->writable)s->mutation_failed=1;
  return M68K_TYPED_MUTATION_FAILED;
}
static size_t typed_state_domain_limit(size_t domain) {
  return domain==0?M68K_RENDER_TYPED_STACK_SLOT_LIMIT:domain==1?M68K_RENDER_TYPED_BASE_SLOT_LIMIT:M68K_RENDER_TYPED_FIELD_SLOT_LIMIT;
}
static int typed_state_request_cell(M68kRenderTypedState *s,size_t domain) {
  if(!typed_state_storage_valid(s)||!s->writable||s->mutation_failed||domain>=3)
    return typed_state_mutation_fail(s);
  if(s->counts[domain]==typed_state_domain_limit(domain))return M68K_TYPED_MUTATION_SATURATED;
  if(s->counts[domain]>=s->capacities[domain] &&
      (!s->slot_pool||typed_slot_grow(s,domain,s->counts[domain]+1)))return typed_state_mutation_fail(s);
  return M68K_TYPED_MUTATION_OK;
}
static void typed_state_zero_live(M68kRenderTypedState *s) {
  if(!s||!s->writable){typed_state_mutation_fail(s);return;}
  memset(&s->core,0,sizeof(s->core));memset(s->counts,0,sizeof(s->counts));
  if(typed_state_copy_work) {
    ++typed_state_copy_work->clear_calls;typed_state_copy_work->clear_bytes+=typed_state_live_bytes(s);
    typed_state_copy_work->clear_capacity_bytes+=typed_state_reserved_bytes(s);
  }
}
/* Two primary headers are not two writable owners when their spans alias.
 * Reject an accidental shallow descriptor copy before any payload is changed. */
static int typed_state_copy_overlaps(const M68kRenderTypedState *dest,const M68kRenderTypedState *source) {
  const void *d[]={dest->stack_slots,dest->base_slots,dest->field_slots};
  const void *r[]={source->stack_slots,source->base_slots,source->field_slots};
  const size_t sizes[]={sizeof(*dest->stack_slots),sizeof(*dest->base_slots),sizeof(*dest->field_slots)};
  for(size_t i=0;i<3;++i)for(size_t j=0;j<3;++j) {
    size_t a=dest->capacities[i]*sizes[i],b=source->counts[j]*sizes[j];
    if(!a||!b)continue;
    uintptr_t x=(uintptr_t)d[i],y=(uintptr_t)r[j];
    if(x>UINTPTR_MAX-a||y>UINTPTR_MAX-b|| (x<y+b&&y<x+a))return 1;
  }
  return 0;
}
/* Full replacement validates every span before the first payload write. It
 * does not copy pointers, storage authority, failure state or inactive tails. */
static int typed_state_copy(M68kRenderTypedState *dest,const M68kRenderTypedState *source) {
  if(dest==source)return source && !source->mutation_failed ? 0 : -1;
  if(!typed_state_storage_valid(source)||source->mutation_failed||!dest||!typed_state_storage_valid(dest)||!dest->writable||dest->mutation_failed)
    return typed_state_mutation_fail(dest);
  if(typed_state_copy_overlaps(dest,source))return typed_state_mutation_fail(dest);
  for(size_t n=0;n<3;++n)if(source->counts[n]>dest->capacities[n] &&
      (!dest->slot_pool||typed_slot_reserve(dest,n,source->counts[n])))return typed_state_mutation_fail(dest);
  if(typed_state_copy_overlaps(dest,source))return typed_state_mutation_fail(dest);
  memcpy(&dest->core,&source->core,sizeof(dest->core));
#define TYPED_COPY(member,count) do {if(source->count)memcpy(dest->member,source->member,source->count*sizeof(*source->member));}while(0)
  TYPED_COPY(stack_slots,stack_slot_count);TYPED_COPY(base_slots,base_slot_count);TYPED_COPY(field_slots,field_slot_count);
#undef TYPED_COPY
  memcpy(dest->counts,source->counts,sizeof(dest->counts));
  if(typed_state_copy_work) {
    if(dest->fixed_backing) {++typed_state_copy_work->calls;typed_state_copy_work->bytes+=typed_state_live_bytes(source);}
    else {++typed_state_copy_work->owned_copy_calls;typed_state_copy_work->owned_copy_bytes+=typed_state_live_bytes(source);}
    if(dest->fixed_backing){++typed_state_copy_work->fixed_copy_calls;typed_state_copy_work->fixed_copy_bytes+=typed_state_live_bytes(source);}
    if(dest->fixed_backing)typed_state_copy_work->capacity_bytes+=typed_state_reserved_bytes(dest);
  }
  return M68K_TYPED_MUTATION_OK;
}
static size_t typed_state_first_changed_byte(const M68kRenderTypedState *a,const M68kRenderTypedState *b) {
  const unsigned char *x=(const unsigned char *)&a->core,*y=(const unsigned char *)&b->core;
  for(size_t n=0;n<sizeof(a->core);++n)if(x[n]!=y[n])return n;
  size_t base=sizeof(a->core);
#define TYPED_FIRST(member,count) do {if(a->count!=b->count)return base; \
  x=(const unsigned char *)a->member;y=(const unsigned char *)b->member; \
  for(size_t n=0;n<a->count*sizeof(*a->member);++n)if(x[n]!=y[n])return base+n; \
  base+=a->count*sizeof(*a->member);}while(0)
  TYPED_FIRST(stack_slots,stack_slot_count);TYPED_FIRST(base_slots,base_slot_count);TYPED_FIRST(field_slots,field_slot_count);
#undef TYPED_FIRST
  return sizeof(M68kRenderTypedState)+sizeof(M68kTypedFixedBacking);
}
#endif
