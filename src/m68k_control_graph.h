/* Disposable accepted-control index. Facts and authenticated source coordinates,
 * not this index, are authoritative. No values, text, or binary bytes live here. */
#ifndef M68K_CONTROL_GRAPH_H
#define M68K_CONTROL_GRAPH_H
#include "m68k_fact_ir.h"
#include <stdint.h>

typedef struct M68kControlRoot {
  uint64_t point;             /* Stable (section << 32) | source offset. */
  uint32_t reason;
  uint32_t fact_index;        /* Exact contribution, including duplicates. */
} M68kControlRoot;
typedef struct M68kControlEdge {
  uint32_t target;            /* Transient dense slot, never portable identity. */
  uint32_t fact_index;
} M68kControlEdge;
typedef struct M68kControlGraphWork {
  uint64_t nodes, edges, roots, fact_visits, lookup_steps;
  uint64_t visited_nodes, visited_edges, allocation_calls, requested_bytes;
  uint64_t reserved_peak_bytes, live_peak_bytes, copied_bytes, initialized_bytes;
} M68kControlGraphWork;
typedef struct M68kControlGraph {
  void *storage;
  uint64_t *points;
  uint32_t *starts;
  M68kControlEdge *edges;
  M68kControlRoot *roots;
  uint32_t node_count, edge_count, root_count;
  size_t storage_bytes;
  M68kControlGraphWork work;
} M68kControlGraph;
typedef struct M68kControlWalk {
  void *storage;
  uint8_t *reachable;
  uint32_t *queue;
  uint32_t count;
  size_t storage_bytes;
} M68kControlWalk;

/* graph must be zero-initialized or destroyed. Input points must be sorted,
 * unique accepted instruction boundaries. Return
 * 1 for an unclosed/unsupported contribution, -1 for invalid input/allocation.
 * No unknown/external edge becomes an empty effect. */
int m68k_control_graph_build(M68kControlGraph *graph,const uint64_t *points,size_t count,
  const M68kFact *facts,size_t fact_count);
void m68k_control_graph_destroy(M68kControlGraph *graph);
/* NULL root_indices selects every root. Otherwise select exact contribution
 * indices, allowing removal/rejoin without incidental origin/refcounts. Loops
 * and overlap are visited once per walk. Scratch is reused, not per visit. */
int m68k_control_graph_walk(M68kControlGraph *graph,const uint32_t *root_indices,size_t count,
  M68kControlWalk *walk);
void m68k_control_walk_destroy(M68kControlWalk *walk);
#endif
