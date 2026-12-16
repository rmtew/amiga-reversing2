#include "util_allocation_scope.h"
#include <stdint.h>
#include <errno.h>
#undef malloc
#undef calloc
#undef realloc
static _Thread_local size_t allocation_calls, allocation_requests;
static _Thread_local size_t allocation_fault_countdown;
static _Thread_local unsigned allocation_failed;
/* Review-build fault control, thread-local and never consulted for authority. */
void m68k_allocation_fail_after(size_t count) {
#ifdef M68K_TRACK_ALLOCATIONS
  allocation_fault_countdown=count;
#else
  (void)count;
#endif
}
void m68k_allocation_clear_failure(void) {allocation_failed=0;}
unsigned m68k_allocation_failed(void) {return allocation_failed;}
static int allocation_fault(void) {
  if(allocation_fault_countdown && !--allocation_fault_countdown) {
    allocation_failed=1;errno=ENOMEM;return 1;
  }
  return 0;
}
M68kAllocationCounts m68k_allocation_counts(void) {
#ifdef M68K_TRACK_ALLOCATIONS
  return (M68kAllocationCounts){1,allocation_calls,allocation_requests};
#else
  return (M68kAllocationCounts){0,0,0};
#endif
}
void *m68k_counted_malloc(size_t n) {
  if(allocation_fault())return NULL;
  void *p=malloc(n);if(!p&&n)allocation_failed=1;if(p) {++allocation_calls;allocation_requests+=n;}return p;
}
void *m68k_counted_calloc(size_t n,size_t s) {
  if(allocation_fault())return NULL;
  void *p=calloc(n,s);if(!p&&n&&s)allocation_failed=1;if(p && (!s || n<=SIZE_MAX/s)) {++allocation_calls;allocation_requests+=n*s;}return p;
}
void *m68k_counted_realloc(void *old,size_t n) {
  if(allocation_fault())return NULL;
  void *p=realloc(old,n);if(!p&&n)allocation_failed=1;if(p) {++allocation_calls;allocation_requests+=n;}return p;
}
