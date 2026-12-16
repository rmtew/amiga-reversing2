/* A region is replaced as a unit. Collect only converged source-site transfers;
 * intermediate worklist values must never become durable writer supports.
 * This first boundary carries nominal source types, not constants or pointees. */
void m68k_region_storage_destroy(M68kRegionStorage *storage) {
  if(!storage) return;
  arena_destroy(storage->arena);memset(storage,0,sizeof(*storage));
}

M68kRegionCellState m68k_region_storage_cell_state(const M68kRegionStorageCell *cell) {
  if(!cell) return M68K_REGION_CELL_ABSENT;
  if(cell->conflicted) return M68K_REGION_CELL_CONFLICTING;
  if(cell->unknown_write) return M68K_REGION_CELL_UNKNOWN;
  return cell->known_write ? M68K_REGION_CELL_KNOWN : M68K_REGION_CELL_ABSENT;
}

static M68kRegionStorageCell *region_storage_cell(M68kRegionStorage *storage,uint32_t section,uint32_t offset) {
  size_t at=0;
  while(at<storage->count && (storage->cells[at].source_section<section ||
    (storage->cells[at].source_section==section && storage->cells[at].source_offset<offset))) ++at;
  if(at<storage->count && storage->cells[at].source_section==section && storage->cells[at].source_offset==offset)
    return &storage->cells[at];
  /* Distinct overlapping LONGs are not independent summary keys. Widen,
   * rather than make both interpretations available after a partial clobber. */
  if((at && storage->cells[at-1].source_section==section &&
        (uint64_t)storage->cells[at-1].source_offset+4>offset) ||
      (at<storage->count && storage->cells[at].source_section==section &&
        (uint64_t)offset+4>storage->cells[at].source_offset)) storage->unknown_effect=1;
  if(storage->count==storage->capacity) {
    size_t capacity=storage->capacity ? storage->capacity*2 : 4;
    if(capacity<storage->capacity || capacity>SIZE_MAX/sizeof(*storage->cells)) return NULL;
    M68kRegionStorageCell *cells=arena_calloc(storage->arena,capacity,sizeof(*cells));
    if(!cells) return NULL;
    if(storage->count) memcpy(cells,storage->cells,storage->count*sizeof(*cells));
    storage->cells=cells;storage->capacity=capacity;
  }
  memmove(storage->cells+at+1,storage->cells+at,(storage->count-at)*sizeof(*storage->cells));
  memset(&storage->cells[at],0,sizeof(*storage->cells));++storage->count;
  storage->cells[at].source_section=section;storage->cells[at].source_offset=offset;
  return &storage->cells[at];
}

static void region_storage_merge_cell(M68kRegionStorageCell *into,const M68kRegionStorageCell *from) {
  into->unknown_write|=from->unknown_write;
  if(from->conflicted || into->conflicted) {
    into->conflicted=1;into->known_write|=from->known_write;
    into->struct_id=into->array_count=into->array_index=0;into->byte_cursor=0;return;
  }
  if(!from->known_write) return;
  if(!into->known_write) {
    into->known_write=1;into->struct_id=from->struct_id;
    into->array_count=from->array_count;into->array_index=from->array_index;into->byte_cursor=from->byte_cursor;
    return;
  }
  M68kRenderTypedStorageSlot slot={0};M68kRenderTypedStoredValue incoming={0};
  slot.value.known=incoming.known=1;
  slot.value.struct_id=into->struct_id;incoming.struct_id=from->struct_id;
  slot.value.array_element_count=into->array_count;incoming.array_element_count=from->array_count;
  slot.value.array_element_index=into->array_index;incoming.array_element_index=from->array_index;
  slot.value.byte_cursor=into->byte_cursor;incoming.byte_cursor=from->byte_cursor;
  (void)typed_storage_merge_value(&slot,&incoming);
  into->conflicted=slot.conflicted;
  into->struct_id=slot.conflicted ? 0 : slot.value.struct_id;
  into->array_count=slot.conflicted ? 0 : slot.value.array_element_count;
  into->array_index=slot.conflicted ? 0 : slot.value.array_element_index;
  into->byte_cursor=slot.conflicted ? 0 : slot.value.byte_cursor;
}

int m68k_region_storage_join(M68kRegionStorage *out,const M68kRegionStorage *const *regions,size_t count) {
  if(!out || (count && !regions)) return -1;
  for(size_t n=0;n<count;++n) if(!regions[n] || regions[n]==out || (out->arena && out->arena==regions[n]->arena)) return -1;
  m68k_region_storage_destroy(out);out->arena=arena_create(512);if(!out->arena) return -1;
  for(size_t n=0;n<count;++n) {
    const M68kRegionStorage *source=regions[n];out->unknown_effect|=source->unknown_effect;
    if(source->count && !source->cells) goto fail;
    for(size_t k=0;k<source->count;++k) {
      const M68kRegionStorageCell *cell=&source->cells[k];
      if(m68k_region_storage_cell_state(cell)==M68K_REGION_CELL_ABSENT) continue;
      M68kRegionStorageCell *dest=region_storage_cell(out,cell->source_section,cell->source_offset);
      if(!dest) goto fail;
      region_storage_merge_cell(dest,cell);
    }
  }
  return 0;
fail:
  m68k_region_storage_destroy(out);return -1;
}

static int typed_region_record_store(M68kRenderLookup *lookup,uint32_t section,uint32_t offset,
    const M68kRenderTypedStoredValue *value) {
  M68kRegionStorage *storage=lookup->routine_inputs->storage_output;
  M68kRegionStorageCell write={.source_section=section,.source_offset=offset};
  ++storage->recorded_writes;
  /* Only a nominal type is exported. Exact bits, table selection, layouts and
   * pointer targets cannot leak through this source-interpretation boundary. */
  if(value && value->struct_id!=AMIGA_OS_STRUCT_ID_NONE) {
    write.known_write=1;write.struct_id=value->struct_id;
    write.array_count=value->array_element_count;write.array_index=value->array_element_index;
    write.byte_cursor=value->byte_cursor;
  } else write.unknown_write=1;
  M68kRegionStorageCell *cell=region_storage_cell(storage,section,offset);
  if(!cell) return -1;
  region_storage_merge_cell(cell,&write);return 0;
}

/* The operation owns the output sink. Standalone export below is only an
 * owning wrapper around this SAME typed serializer. Partial output is never
 * an accepted result; the caller discards its complete operation on failure. */
int m68k_region_storage_json_append(struct JsonBuilder *json,const M68kRegionStorage *storage,const M68kAnalysisPolicy *policy) {
  if(!storage || !policy || !json)return -1;
  static const char *states[]={"absent","known","unknown","conflicting"};
  if(json_builder_appendf(json,
      "{\"complete\":%s,\"recorded_writes\":%zu,\"cell_count\":%zu,\"cell_record_bytes\":%zu,\"arena_owned_bytes\":%zu,\"cells\":[",
      storage->unknown_effect ? "false" : "true",storage->recorded_writes,storage->count,
      sizeof(M68kRegionStorageCell),arena_owned_requested_bytes(storage->arena))) return -1;
  for(size_t n=0;n<storage->count;++n) {
    const M68kRegionStorageCell *cell=&storage->cells[n];M68kRegionCellState state=m68k_region_storage_cell_state(cell);
    const char *name=cell->known_write && !cell->conflicted ? lookup_policy_struct_name_by_id(policy,cell->struct_id) : NULL;
    if((n && json_builder_append(json,",")) || json_builder_appendf(json,
        "{\"source_section\":%u,\"source_offset\":%u,\"state\":\"%s\",\"known_write\":%s,\"unknown_write\":%s,\"struct_id\":%u,\"array_count\":%u,\"array_index\":%u,\"byte_cursor\":%d,\"struct_name\":",
        cell->source_section,cell->source_offset,states[state],cell->known_write ? "true" : "false",
        cell->unknown_write ? "true" : "false",cell->struct_id,cell->array_count,cell->array_index,cell->byte_cursor) ||
        json_builder_append_json_string(json,state==M68K_REGION_CELL_KNOWN && name ? name : "") ||
        json_builder_append(json,",\"known_struct_name\":") || json_builder_append_json_string(json,name ? name : "") ||
        json_builder_append(json,"}")) return -1;
  }
  if(json_builder_append(json,"]}")) return -1;

  return 0;
}
int m68k_region_storage_export(const M68kRegionStorage *storage,const M68kAnalysisPolicy *policy,char **out) {
  if(!storage || !policy || !out)return -1;*out=NULL;JsonBuilder b={0};int rc=-1;
  if(!json_builder_create(&b) && !m68k_region_storage_json_append(&b,storage,policy)) {
    *out=json_builder_build(&b);rc=*out?0:-1;
  }
  json_builder_destroy(&b);return rc;
}

/* Compact hot records in one geometrically grown arena vector. Identity is
 * (section, source site, domain, operand), not traversal/allocator order.
 * CFG transfer still executes kills/writes in program order; these records
 * describe that program and its invalidation set, never replay writes. */
void m68k_region_effects_destroy(M68kRegionEffects *v) {
  if(v) {arena_destroy(v->arena);memset(v,0,sizeof(*v));}
}
int m68k_region_effects_record(M68kRegionEffects *v,const M68kRegionEffect *row) {
  if(!v) return 0;
  if(!row || row->domain<1 || row->domain>4 || row->state>M68K_REGION_EFFECT_UNBOUNDED ||
      row->operation>M68K_REGION_EFFECT_READ_SUBJECT ||
      (row->operation==M68K_REGION_EFFECT_READ_SUBJECT ?
        (!row->operand || row->operand>M68K_ANALYSIS_FUNCTION_SUMMARY_MEMORY_EFFECT_LIMIT) : row->operand>3) ||
      row->site<v->start || row->site>=v->end) return -1;
  size_t at=0;
  for(;at<v->count;++at) {
    M68kRegionEffect *old=v->rows+at;
    if(old->section==row->section && old->site==row->site && old->domain==row->domain && old->operand==row->operand) {
      if(memcmp(old,row,sizeof(*row))) v->unbounded=1;
      return 0;
    }
    if(old->section>row->section || (old->section==row->section &&
        (old->site>row->site || (old->site==row->site &&
          (old->domain>row->domain || (old->domain==row->domain && old->operand>row->operand)))))) break;
  }
  if(!v->arena) {v->arena=arena_create(512);if(!v->arena) return -1;}
  if(v->count==v->capacity) {
    size_t capacity=v->capacity ? 2*v->capacity : 4;
    if(capacity<v->capacity || capacity>SIZE_MAX/sizeof(*v->rows)) return -1;
    M68kRegionEffect *rows=arena_alloc(v->arena,capacity*sizeof(*rows));if(!rows) return -1;
    if(v->count) memcpy(rows,v->rows,v->count*sizeof(*rows));v->rows=rows;v->capacity=capacity;
  }
  memmove(v->rows+at+1,v->rows+at,(v->count-at)*sizeof(*v->rows));v->rows[at]=*row;++v->count;
  v->direct_writes+=row->operation==M68K_REGION_EFFECT_WRITE;
  v->unbounded|=row->state==M68K_REGION_EFFECT_UNBOUNDED;
  return 0;
}
int m68k_region_effects_equal(const M68kRegionEffects *a,const M68kRegionEffects *b) {
  return a && b && !a->unbounded && !b->unbounded && !a->direct_writes && !b->direct_writes && a->start==b->start && a->end==b->end &&
    a->count==b->count && (!a->count || !memcmp(a->rows,b->rows,a->count*sizeof(*a->rows)));
}
/* The operation owns the output sink. Standalone export below is only an
 * owning wrapper around this SAME typed serializer. Partial output is never
 * an accepted result; the caller discards its complete operation on failure. */
int m68k_region_effects_json_append(struct JsonBuilder *json,const M68kRegionEffects *v) {
  if(!v || !json)return -1;
  static const char *states[]={"absent","known","unknown","unbounded"};
  static const char *domains[]={"invalid","canonical_memory","escape","stack","hardware"};
  if(json_builder_appendf(json,
      "{\"schema\":\"native-region-effects-v1\",\"section\":0,\"start\":%u,\"end\":%u,\"unbounded\":%s,\"direct_writes\":%zu,\"record_bytes\":%zu,\"capacity_bytes\":%zu,\"arena_owned_bytes\":%zu,\"rows\":[",
      v->start,v->end,v->unbounded?"true":"false",v->direct_writes,sizeof(M68kRegionEffect),v->capacity*sizeof(*v->rows),arena_owned_requested_bytes(v->arena))) return -1;
  for(size_t n=0;n<v->count;++n) {
    const M68kRegionEffect *e=v->rows+n;
    if((n && json_builder_append(json,",")) || json_builder_appendf(json,
       "{\"section\":%u,\"site\":%u,\"domain\":\"%s\",\"state\":\"%s\",\"operation\":%u,\"operand\":%u,\"target_section\":%u,\"target\":%u,\"width\":%u}",
       e->section,e->site,domains[e->domain],states[e->state],e->operation,e->operand,e->target_section,e->target,e->width)) return -1;
  }
  if(json_builder_append(json,"]}")) return -1;
  return 0;
}
int m68k_region_effects_export(const M68kRegionEffects *v,char **out) {
  if(!v || !out)return -1;*out=NULL;JsonBuilder b={0};int rc=-1;
  if(!json_builder_create(&b) && !m68k_region_effects_json_append(&b,v)) {
    *out=json_builder_build(&b);rc=*out?0:-1;
  }
  json_builder_destroy(&b);return rc;
}
