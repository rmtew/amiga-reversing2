#include "util_allocation_scope.h"
#include <stdint.h>
#undef malloc
#undef calloc
#undef realloc
static _Thread_local size_t allocation_calls, allocation_requests;
M68kAllocationCounts m68k_allocation_counts(void) {
#ifdef M68K_TRACK_ALLOCATIONS
  return (M68kAllocationCounts){1,allocation_calls,allocation_requests};
#else
  return (M68kAllocationCounts){0,0,0};
#endif
}
void *m68k_counted_malloc(size_t n) {
  void *p=malloc(n);if(p) {++allocation_calls;allocation_requests+=n;}return p;
}
void *m68k_counted_calloc(size_t n,size_t s) {
  void *p=calloc(n,s);if(p && (!s || n<=SIZE_MAX/s)) {++allocation_calls;allocation_requests+=n*s;}return p;
}
void *m68k_counted_realloc(void *old,size_t n) {
  void *p=realloc(old,n);if(p) {++allocation_calls;allocation_requests+=n;}return p;
}
