#include "m68k_control_graph.h"
#include <stdlib.h>
#include <string.h>
#include <limits.h>

#define NONE UINT32_MAX
static uint32_t slot(M68kControlGraph *g,uint64_t point) {
  uint32_t lo=0,hi=g->node_count;
  while(lo<hi) {uint32_t m=lo+(hi-lo)/2; ++g->work.lookup_steps;
    if(g->points[m]<point)lo=m+1;else hi=m;}
  return lo<g->node_count && g->points[lo]==point ? lo:NONE;
}
static int point(size_t section,uint32_t offset,uint64_t *out) {
  if(section>UINT32_MAX)return -1;
  *out=((uint64_t)section<<32)|offset;return 0;
}
static int contribution(M68kControlGraph *g,const M68kFact *f,uint32_t *from,uint32_t *to) {
  uint64_t key;
  if(f->kind!=M68K_FACT_CODE_START)return 0;
  if(point(f->section_index,f->offset,&key))return -1;
  *to=slot(g,key);
  if(f->reason>=M68K_FACT_CODE_START_REASON_SECTION_ENTRY && f->reason<=M68K_FACT_CODE_START_REASON_POLICY_ENTRY_POINT)
    return *to==NONE?0:1;
  if(f->reason!=M68K_FACT_CODE_START_REASON_CONTROL_TARGET && f->reason!=M68K_FACT_CODE_START_REASON_FALLTHROUGH)return -1;
  if(point(f->source_section_index,f->source_offset,&key))return -1;
  *from=slot(g,key);
  if(*from==NONE)return 0; /* A demoted producer contributes no accepted edge. */
  return *to==NONE?-1:2; /* An accepted producer's unclosed edge is not empty. */
}
void m68k_control_graph_destroy(M68kControlGraph *g) {if(g){free(g->storage);memset(g,0,sizeof(*g));}}
void m68k_control_walk_destroy(M68kControlWalk *w) {if(w){free(w->storage);memset(w,0,sizeof(*w));}}
static size_t aligned(size_t n) {return (n+7U)&~(size_t)7U;}
int m68k_control_graph_build(M68kControlGraph *g,const uint64_t *points,size_t count,const M68kFact *facts,size_t fact_count) {
  uint32_t *cursor=NULL;
  if(!g)return -1;
  memset(g,0,sizeof(*g));
  if((fact_count&&!facts) || (count&&!points) || count>=UINT32_MAX || fact_count>=UINT32_MAX || count>SIZE_MAX/32 || fact_count>SIZE_MAX/32)return -1;
  for(size_t n=1;n<count;n++)if(points[n]<=points[n-1])return -1;
  g->points=(uint64_t *)points;g->node_count=(uint32_t)count;g->work.nodes=count;
  for(size_t n=0;n<fact_count;n++) {
    uint32_t a=0,b=0;int kind=contribution(g,facts+n,&a,&b);++g->work.fact_visits;
    if(kind<0)return 1;
    if(kind==1)++g->root_count;
    if(kind==2)++g->edge_count;
  }
  g->work.edges=g->edge_count;g->work.roots=g->root_count;
  /* Four contiguous arrays; no per-node/edge allocation or payload pointer. */
  uint64_t need=aligned(count*sizeof(uint64_t))+aligned((count+1)*sizeof(uint32_t))+
    aligned((size_t)g->edge_count*sizeof(M68kControlEdge))+(uint64_t)g->root_count*sizeof(M68kControlRoot);
  if(need>SIZE_MAX-8)return -1;
  g->storage_bytes=need?(size_t)need:8;
  g->storage=malloc(g->storage_bytes);++g->work.allocation_calls;g->work.requested_bytes+=g->storage_bytes;
  if(!g->storage)return -1;
  unsigned char *p=g->storage;g->points=(uint64_t *)p;
  if(count)memcpy(g->points,points,count*sizeof(*points));
  g->work.copied_bytes+=count*sizeof(*points);
  p+=aligned(count*sizeof(*points));g->starts=(uint32_t *)p;
  memset(g->starts,0,(count+1)*sizeof(*g->starts));
  g->work.initialized_bytes+=(count+1)*sizeof(*g->starts);
  p+=aligned((count+1)*sizeof(*g->starts));g->edges=(M68kControlEdge *)p;
  p+=aligned((size_t)g->edge_count*sizeof(*g->edges));g->roots=(M68kControlRoot *)p;
  uint32_t root=0;
  for(size_t n=0;n<fact_count;n++) {
    uint32_t a=0,b=0;int kind=contribution(g,facts+n,&a,&b);++g->work.fact_visits;
    if(kind==1)g->roots[root++]=(M68kControlRoot){g->points[b],facts[n].reason,(uint32_t)n};
    if(kind==2)++g->starts[a+1];
  }
  for(size_t n=1;n<=count;n++)g->starts[n]+=g->starts[n-1];
  size_t scratch=count*sizeof(*cursor);
  if(count) {
    cursor=malloc(scratch);++g->work.allocation_calls;g->work.requested_bytes+=scratch;
    if(!cursor)return -1;
    memcpy(cursor,g->starts,scratch);g->work.copied_bytes+=scratch;
  }
  for(size_t n=0;n<fact_count;n++) {
    uint32_t a=0,b=0;int kind=contribution(g,facts+n,&a,&b);++g->work.fact_visits;
    if(kind==2)g->edges[cursor[a]++]=(M68kControlEdge){b,(uint32_t)n};
  }
  free(cursor);
  g->work.reserved_peak_bytes=g->storage_bytes+scratch;
  g->work.live_peak_bytes=count*sizeof(uint64_t)+(count+1)*sizeof(uint32_t)+
    (size_t)g->edge_count*sizeof(M68kControlEdge)+(size_t)g->root_count*sizeof(M68kControlRoot)+scratch;
  return 0;
}
int m68k_control_graph_walk(M68kControlGraph *g,const uint32_t *roots,size_t count,M68kControlWalk *w) {
  if(!g||!g->storage||!w)return -1;
  if(!roots)count=g->root_count;
  for(size_t n=0;n<count;n++)if((roots?roots[n]:n)>=g->root_count)return -1;
  size_t bytes=aligned(g->node_count)+(size_t)g->node_count*sizeof(uint32_t);
  if(!w->storage || w->storage_bytes<bytes) {
    void *grown=realloc(w->storage,bytes?bytes:8);++g->work.allocation_calls;g->work.requested_bytes+=bytes?bytes:8;
    if(!grown)return -1;
    w->storage=grown;w->storage_bytes=bytes?bytes:8;
  }
  w->reachable=w->storage;w->queue=(uint32_t *)((unsigned char *)w->storage+aligned(g->node_count));
  memset(w->reachable,0,g->node_count);g->work.initialized_bytes+=g->node_count;w->count=0;
  g->work.visited_nodes=g->work.visited_edges=0;
  for(size_t n=0;n<count;n++) {
    uint32_t target=slot(g,g->roots[roots?roots[n]:n].point);
    if(target==NONE)return -1;
    if(!w->reachable[target]) {w->reachable[target]=1;w->queue[w->count++]=target;}
  }
  for(uint32_t n=0;n<w->count;n++) {
    uint32_t from=w->queue[n];++g->work.visited_nodes;
    for(uint32_t e=g->starts[from];e<g->starts[from+1];e++) {
      uint32_t target=g->edges[e].target;++g->work.visited_edges;
      if(!w->reachable[target]) {w->reachable[target]=1;w->queue[w->count++]=target;}
    }
  }
  size_t peak=g->storage_bytes+w->storage_bytes;
  if(peak>g->work.reserved_peak_bytes)g->work.reserved_peak_bytes=peak;
  size_t live=(size_t)g->node_count*sizeof(uint64_t)+(g->node_count+1ULL)*sizeof(uint32_t)+
    (size_t)g->edge_count*sizeof(M68kControlEdge)+(size_t)g->root_count*sizeof(M68kControlRoot)+
    g->node_count+(size_t)w->count*sizeof(uint32_t);
  if(live>g->work.live_peak_bytes)g->work.live_peak_bytes=live;
  return 0;
}
