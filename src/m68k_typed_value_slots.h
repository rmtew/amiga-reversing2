#ifndef M68K_TYPED_VALUE_SLOTS_H
#define M68K_TYPED_VALUE_SLOTS_H
/* Operation-local storage, never a saved authority or a solve-arena allocation.
 * Routing nodes borrow stable headers. Cell setters reserve before publishing
 * a new cell; retained snapshots own their own spans. */
typedef struct M68kTypedSlotBlock {
  struct M68kTypedSlotBlock *next,*temporary_next;
  struct M68kTypedSlotFrame *frame;
  size_t bytes,domain,count;
  unsigned live;
  max_align_t alignment;
} M68kTypedSlotBlock;
typedef struct M68kTypedSlotPool {
  Arena *arena;
  M68kTypedSlotBlock *free[3][33];
  struct M68kTypedSlotFrame *frame;
  size_t requested_bytes,live_bytes,peak_bytes,reservations,reuses,reserve_copy_bytes;
  size_t fail_at,flows,stable_values;
  unsigned failed,borrowed_arena;
} M68kTypedSlotPool;
typedef struct M68kTypedSlotFrame {
  M68kTypedSlotPool *pool;
  struct M68kTypedSlotFrame *previous;
  M68kTypedSlotBlock *blocks;
} M68kTypedSlotFrame;
static M68kTypedSlotPool *typed_lookup_slots(const M68kRenderLookup *lookup) {
  if(!lookup)return NULL;
  M68kRenderLookup *owner=(M68kRenderLookup *)lookup;
  if(!owner->typed_values) {
    M68kRoutineNodeWorkspace *workspace=lookup->routine_inputs?lookup->routine_inputs->node_workspace:lookup->operation_workspace;
    unsigned borrowed=workspace&&workspace->reuse_solve_arena;
    if(borrowed&&!workspace->value_arena)workspace->value_arena=arena_create(16384);
    Arena *arena=borrowed?workspace->value_arena:arena_create(16384);
    M68kTypedSlotPool *p=arena?arena_calloc(arena,1,sizeof(*p)):NULL;
    if(!p){if(!borrowed)arena_destroy(arena);owner->source_domain_error=1;return NULL;}
    p->arena=arena;p->borrowed_arena=borrowed;owner->typed_values=p;
  }
  return owner->typed_values;
}
void m68k_analysis_render_lookup_release_typed_values(M68kRenderLookup *lookup) {
  if(!lookup||!lookup->typed_values)return;
  M68kTypedSlotPool *p=lookup->typed_values;
  assert(!p->flows&&!p->frame);
  Arena *arena=p->arena;unsigned borrowed=p->borrowed_arena;lookup->typed_values=NULL;
  if(borrowed)arena_reset_reuse(arena);else arena_destroy(arena);
}
static void typed_slot_init(M68kRenderTypedState *s,M68kTypedSlotPool *p) {
  *s=(M68kRenderTypedState){0};s->slot_pool=p;s->writable=1;
  if(!p)s->mutation_failed=1;
}
#define M68K_TYPED_SLOT_LOCAL(name,pool) M68kRenderTypedState name; \
  typed_slot_init(&name,(pool));name.temporary=1;name.slot_frame=name.slot_pool?name.slot_pool->frame:NULL
static M68kRenderTypedState *typed_slot_values(M68kTypedSlotPool *p,size_t count) {
  if(!p||count>SIZE_MAX/sizeof(M68kRenderTypedState))return NULL;
  M68kRenderTypedState *values=arena_alloc(p->arena,count*sizeof(*values));
  if(!values){p->failed=1;return NULL;}
  p->stable_values+=count;
  p->requested_bytes+=count*sizeof(*values);p->live_bytes+=count*sizeof(*values);
  if(p->peak_bytes<p->live_bytes)p->peak_bytes=p->live_bytes;
  for(size_t n=0;n<count;++n)typed_slot_init(values+n,p);
  return values;
}
static void typed_slot_frame_begin(M68kTypedSlotFrame *f,M68kTypedSlotPool *p) {
  *f=(M68kTypedSlotFrame){.pool=p,.previous=p?p->frame:NULL};if(p)p->frame=f;
}
static void typed_slot_block_release(M68kTypedSlotPool *p,M68kTypedSlotBlock *b) {
  if(!b||!b->live)return;
  b->live=0;p->live_bytes-=b->bytes;
  /* A temporary block is quarantined until all borrows in its frame expire. */
  if(!b->frame){b->next=p->free[b->domain][b->count];p->free[b->domain][b->count]=b;}
}
static void typed_slot_frame_end(M68kTypedSlotFrame *f) {
  M68kTypedSlotPool *p=f->pool;if(!p)return;
  assert(p->frame==f);
  M68kTypedSlotBlock *b=f->blocks;
  while(b){M68kTypedSlotBlock *next=b->temporary_next;
    typed_slot_block_release(p,b);b->frame=NULL;
    b->next=p->free[b->domain][b->count];p->free[b->domain][b->count]=b;b=next;}
  p->frame=f->previous;
}
static void typed_slot_frame_clear(M68kTypedSlotPool *p) {
  if(!p||!p->frame)return;
  M68kTypedSlotFrame *f=p->frame;typed_slot_frame_end(f);typed_slot_frame_begin(f,p);
}
static void *typed_slot_domain(M68kRenderTypedState *s,size_t domain) {
  return domain==0?(void *)s->stack_slots:domain==1?(void *)s->base_slots:(void *)s->field_slots;
}
static void typed_slot_set_domain(M68kRenderTypedState *s,size_t domain,void *span) {
  if(domain==0)s->stack_slots=span;else if(domain==1)s->base_slots=span;else s->field_slots=span;
}
static int typed_slot_reserve(M68kRenderTypedState *s,size_t domain,size_t count) {
  if(!s||!s->slot_pool||!s->writable||s->mutation_failed||domain>=3||count>32)return -1;
  if(s->capacities[domain]==count)return 0;
  M68kTypedSlotPool *p=s->slot_pool;void *span=typed_slot_domain(s,domain);
  size_t width=domain==0?sizeof(*s->stack_slots):domain==1?sizeof(*s->base_slots):sizeof(*s->field_slots);
  M68kTypedSlotBlock *old=span?(M68kTypedSlotBlock *)span-1:NULL,*b=NULL;
  if(count) {
    if(++p->reservations==p->fail_at){p->failed=1;return typed_state_mutation_fail(s);}
    b=p->free[domain][count];
    if(b){p->free[domain][count]=b->next;++p->reuses;}
    else {
      b=arena_alloc(p->arena,sizeof(*b)+count*width);
      if(!b){p->failed=1;return typed_state_mutation_fail(s);}
      p->requested_bytes+=sizeof(*b)+count*width;
    }
    *b=(M68kTypedSlotBlock){.bytes=count*width,.domain=domain,.count=count,.live=1};
    if(s->temporary&&s->slot_frame){b->frame=s->slot_frame;b->temporary_next=s->slot_frame->blocks;s->slot_frame->blocks=b;}
    p->live_bytes+=b->bytes;if(p->peak_bytes<p->live_bytes)p->peak_bytes=p->live_bytes;
    size_t live=s->counts[domain]<count?s->counts[domain]:count;
    if(live)memcpy(b+1,span,live*width);
    p->reserve_copy_bytes+=live*width;
    if(typed_state_copy_work)typed_state_copy_work->owned_reserve_copy_bytes+=live*width;
  }
  typed_slot_set_domain(s,domain,b?(void *)(b+1):NULL);s->capacities[domain]=count;
  typed_slot_block_release(p,old);return 0;
}
static void typed_slot_drop(M68kRenderTypedState *s) {
  if(!s||!s->slot_pool)return;
  for(size_t d=0;d<3;++d) {
    void *span=typed_slot_domain(s,d);
    if(span)typed_slot_block_release(s->slot_pool,(M68kTypedSlotBlock *)span-1);
    typed_slot_set_domain(s,d,NULL);s->counts[d]=s->capacities[d]=0;
  }
}
static int typed_slot_grow(M68kRenderTypedState *s,size_t domain,size_t needed) {
  size_t capacity=s->capacities[domain]?2*s->capacities[domain]:1;
  if(capacity<needed)capacity=needed;if(capacity>32)capacity=32;
  return typed_slot_reserve(s,domain,capacity);
}
static int typed_slot_compact(M68kRenderTypedState *s) {
  if(!s||!s->slot_pool)return 0;
  for(size_t d=0;d<3;++d)if(typed_slot_reserve(s,d,s->counts[d]))return -1;
  return 0;
}
static size_t typed_slot_payload_capacity(const M68kRenderTypedState *s) {
  return sizeof(s->core)+sizeof(s->counts)+s->capacities[0]*sizeof(*s->stack_slots)+
    s->capacities[1]*sizeof(*s->base_slots)+s->capacities[2]*sizeof(*s->field_slots);
}
#endif
