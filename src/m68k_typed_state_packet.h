#ifndef M68K_TYPED_STATE_PACKET_H
#define M68K_TYPED_STATE_PACKET_H
#include <stddef.h>
#include <string.h>
#include <assert.h>

/* Internal value packet: only the counted prefixes of the three cell arrays
 * participate in transfer/join. No pointer sharing or allocation is introduced.
 * Inactive tails are unspecified and must never be examined, including by
 * optional diagnostics. Slot constructors publish complete cells before another transfer or copy
 * can consume the packet. Packets remain non-owning value objects: output/KB
 * identities are borrowed under the existing graph/lookup lifetime.
 * The fixed reservation and its existing capacity/refusal limits are unchanged.
 */
typedef struct M68kTypedStateCopyWork {
  size_t calls, bytes, capacity_bytes;
  size_t clear_calls, clear_bytes, clear_capacity_bytes;
} M68kTypedStateCopyWork;
static _Thread_local M68kTypedStateCopyWork *typed_state_copy_work;

static size_t typed_state_live_bytes(const M68kRenderTypedState *s) {
  return offsetof(M68kRenderTypedState, stack_slots) +
    s->stack_slot_count * sizeof(s->stack_slots[0]) + sizeof(s->stack_slot_count) +
    s->base_slot_count * sizeof(s->base_slots[0]) + sizeof(s->base_slot_count) +
    s->field_slot_count * sizeof(s->field_slots[0]) + sizeof(s->field_slot_count);
}

/* Reset the live packet, not reserved inactive cells. Every slot constructor
 * initializes the complete new cell before increasing its published count. */
static void typed_state_zero_live(M68kRenderTypedState *state) {
  memset(state,0,offsetof(M68kRenderTypedState,stack_slots));
  state->stack_slot_count=state->base_slot_count=state->field_slot_count=0;
  if(typed_state_copy_work) {
    ++typed_state_copy_work->clear_calls;
    typed_state_copy_work->clear_bytes+=typed_state_live_bytes(state);
    typed_state_copy_work->clear_capacity_bytes+=sizeof(*state);
  }
}

static void typed_state_copy(M68kRenderTypedState *dest, const M68kRenderTypedState *source) {
  if (dest == source) return;
  assert(source->stack_slot_count <= M68K_RENDER_TYPED_STACK_SLOT_LIMIT);
  assert(source->base_slot_count <= M68K_RENDER_TYPED_BASE_SLOT_LIMIT);
  assert(source->field_slot_count <= M68K_RENDER_TYPED_FIELD_SLOT_LIMIT);
  memcpy(dest, source, offsetof(M68kRenderTypedState, stack_slots));
  memcpy(dest->stack_slots, source->stack_slots, source->stack_slot_count * sizeof(source->stack_slots[0]));
  dest->stack_slot_count = source->stack_slot_count;
  memcpy(dest->base_slots, source->base_slots, source->base_slot_count * sizeof(source->base_slots[0]));
  dest->base_slot_count = source->base_slot_count;
  memcpy(dest->field_slots, source->field_slots, source->field_slot_count * sizeof(source->field_slots[0]));
  dest->field_slot_count = source->field_slot_count;
  if (typed_state_copy_work) {
    ++typed_state_copy_work->calls;
    typed_state_copy_work->bytes += typed_state_live_bytes(source);
    typed_state_copy_work->capacity_bytes += sizeof(*dest);
  }
}

/* Diagnostic byte attribution also honors the same active-prefix contract. */
static size_t typed_state_first_changed_byte(const M68kRenderTypedState *a, const M68kRenderTypedState *b) {
  const unsigned char *x=(const unsigned char *)a,*y=(const unsigned char *)b;
  for(size_t n=0;n<offsetof(M68kRenderTypedState,stack_slots);++n) if(x[n]!=y[n]) return n;
#define TYPED_FIRST(member,count) do { \
  if(a->count!=b->count) return offsetof(M68kRenderTypedState,count); \
  size_t base=offsetof(M68kRenderTypedState,member); \
  for(size_t n=0;n<a->count*sizeof(a->member[0]);++n) if(x[base+n]!=y[base+n]) return base+n; \
} while(0)
  TYPED_FIRST(stack_slots,stack_slot_count);
  TYPED_FIRST(base_slots,base_slot_count);
  TYPED_FIRST(field_slots,field_slot_count);
#undef TYPED_FIRST
  return sizeof(*a);
}
#endif
