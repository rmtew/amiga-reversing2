#ifndef UTIL_ALLOCATION_SCOPE_H
#define UTIL_ALLOCATION_SCOPE_H
#include <stddef.h>
#include <stdlib.h>
typedef struct M68kAllocationCounts { size_t enabled, calls, requested_bytes; } M68kAllocationCounts;
M68kAllocationCounts m68k_allocation_counts(void);
void m68k_allocation_fail_after(size_t);
void m68k_allocation_clear_failure(void);
unsigned m68k_allocation_failed(void);
void *m68k_counted_malloc(size_t);
void *m68k_counted_calloc(size_t,size_t);
void *m68k_counted_realloc(void *,size_t);
/* Explicit review-build instrumentation. Same allocator, no pointer headers,
 * allocation ledger, cache, ownership change or dependency on host hooks. */
#ifdef M68K_TRACK_ALLOCATIONS
#define malloc(n) m68k_counted_malloc(n)
#define calloc(n,s) m68k_counted_calloc(n,s)
#define realloc(p,n) m68k_counted_realloc(p,n)
#endif
#endif
