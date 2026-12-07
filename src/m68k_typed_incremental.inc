/* A transient dependency schedule over the existing typed-flow transfer.
 * Producer packets, direct-call inputs and loop-cell exits form one DAG of
 * SCCs. Reset an affected SCC before solving: a removal cannot keep its own
 * old cyclic proof alive. Stable exterior packets remain constructive inputs.
 * The existing direct-call SCC implementation supplies the generic schedule;
 * no replacement resolver, transfer or portable solver database lives here. */
/* Reuse a scalar shared-store effect only when the SAME resolver proves all
 * memory identities, access widths and scalar register packets unchanged.
 * Pointer-width writes and unresolved aliases still need producer retraction.
 * This does not infer that memory contents or hardware behavior are constant. */
/* A plain scalar MOVE has two constructive inputs: its source value and the
 * destination identity. Unrelated register packets are not store inputs. Keep
 * the old wider check for other forms; never use this for RMW, bulk, implicit
 * status/register sources, memory sources or pointer-width writes. */
static int typed_incremental_same_scalar_register(const M68kRenderTypedState *ta,
    const M68kRenderTypedState *tb,const M68kRenderPlatformState *pa,
    const M68kRenderPlatformState *pb,const M68kOperandIR *source,char width,const char **why) {
  uint8_t reg;
  if(!operand_is_data_register_local(source,&reg) || reg>=8) return 0;
  if(why) *why="source scalar packet changed";
  M68kHardwareWordSet wa=pa->word_values[reg],wb=pb->word_values[reg];
  wa.scalar_symbol_equate=wb.scalar_symbol_equate=0; /* presentation only */
  if(memcmp(&wa,&wb,sizeof(wa))) return 0;
  M68kRenderTypedStoredValue va=typed_stored_value_for_operand(ta,source),vb=typed_stored_value_for_operand(tb,source);
  typed_stored_value_normalize_write(&va,width);typed_stored_value_normalize_write(&vb,width);
  if(why) *why="normalized source stored payload changed";
  return !(typed_stored_value_has_useful_info(&va) || typed_stored_value_has_useful_info(&vb)) || !memcmp(&va,&vb,sizeof(va));
}

static int typed_incremental_move_effect_inputs(const M68kRenderLookup *lookup,
    const M68kInstructionIR *ins,
    const M68kRenderTypedState *ta,const M68kRenderTypedState *tb,
    const M68kRenderPlatformState *pa,const M68kRenderPlatformState *pb,const char **why) {
  if(why) *why="non-plain scalar MOVE";
  const M68kSimFormMetadata *m=m68k_sim_metadata_for_instruction(ins);
  if((ins->size_suffix!='b' && ins->size_suffix!='w') || !m || m->operation_type!=M68K_SIM_OP_MOVE ||
      m->flow_kind!=M68K_SIM_FLOW_SEQUENTIAL || ins->operand_count!=2 || m->sp_effect_count ||
      m->source_operand_index>=2 || m->dest_operand_index>=2 || m->source_operand_index==m->dest_operand_index) return 0;
  const M68kOperandIR *source=&ins->operands[m->source_operand_index],*dest=&ins->operands[m->dest_operand_index];
  uint8_t reg;
  if(operand_is_data_register_local(source,&reg)) {
    if(!typed_incremental_same_scalar_register(ta,tb,pa,pb,source,ins->size_suffix,why)) return 0;
  } else {
    uint32_t immediate;
    if(why) *why="source is neither a scalar register nor an immediate";
    if(!m68k_ir_operand_immediate_value(source,&immediate)) return 0;
  }
  uint8_t role=m->operand_access_kinds[m->dest_operand_index];
  if(role!=M68K_SIM_ACCESS_MEMORY_WRITE) return 0;
  uint8_t ka,kb;size_t sa,sb;int32_t da,db;uint32_t aa,ab;
  int ak=typed_storage_key_for_lookup_memory_operand(lookup,ta,pa,0,dest,role,&ka,&sa,&da,&aa);
  int bk=typed_storage_key_for_lookup_memory_operand(lookup,tb,pb,0,dest,role,&kb,&sb,&db,&ab);
  if(why) *why="destination storage identity changed";
  if(ak || bk) return ak && bk && ka==kb && sa==sb && da==db && aa==ab;
  /* Both key lookups failed. Keep the existing opaque write/kill effect;
   * this does NOT turn an unknown address into a RAM identity or a no-write.
   * A frozen literal has no changing address input. For a simple An EA compare
   * every carrier used by the existing storage/span constructors. Indexed EAs
   * and changed aliases still require wider analysis. */
  uint32_t address;int16_t displacement;
  if(operand_absolute_offset_local(dest,&address)) return 1;
  if(why) *why="opaque destination address carrier changed or is indexed";
  if(!operand_is_address_memory_local(dest,&reg,&displacement) || reg>=8 ||
      memcmp(&ta->addr_regs[reg],&tb->addr_regs[reg],sizeof(ta->addr_regs[reg])) ||
      !typed_app_addresses_equal(&ta->app_addr_regs[reg],&tb->app_addr_regs[reg]) ||
      !typed_memory_bases_equal(&ta->memory_base_regs[reg],&tb->memory_base_regs[reg])) return 0;
  if(why) *why="opaque destination platform carrier changed";
  uint32_t mask=1U<<reg;
  return !((pa->address_base_known^pb->address_base_known)&mask) &&
    !((pa->address_hardware_base_known^pb->address_hardware_base_known)&mask) &&
    !((pa->address_app_base_known^pb->address_app_base_known)&mask) &&
    !((pa->address_layout_base_known^pb->address_layout_base_known)&mask) &&
    pa->address_base_id[reg]==pb->address_base_id[reg] &&
    pa->address_hardware_base_id[reg]==pb->address_hardware_base_id[reg] &&
    !memcmp(pa->address_base_library[reg],pb->address_base_library[reg],sizeof(pa->address_base_library[reg])) &&
    !memcmp(pa->address_layout_base_symbol[reg],pb->address_layout_base_symbol[reg],sizeof(pa->address_layout_base_symbol[reg])) &&
    !memcmp(pa->local_base_slots,pb->local_base_slots,sizeof(pa->local_base_slots));
}



/* Scalar RMW has no pointer/value producer to retract. Its modeled
 * reads and destructive footprint must remain identical, including UNKNOWN's
 * all-cells kill. Different domains/values remain a visible wider fallback. */
static int typed_incremental_same_rmw_effect(const M68kRenderLookup *lookup,const M68kInstructionIR *ins,
    const M68kRenderTypedState *a,const M68kRenderTypedState *b,
    const M68kRenderPlatformState *pa,const M68kRenderPlatformState *pb,const char **why) {
  const M68kSimFormMetadata *m=m68k_sim_metadata_for_instruction(ins);uint8_t dest,reg;int16_t displacement;
  if(!m || m->flow_kind!=M68K_SIM_FLOW_SEQUENTIAL || m->sp_effect_count ||
      (ins->size_suffix!='b' && ins->size_suffix!='w')) return 0;
  if(m->operation_type==M68K_SIM_OP_ADD || m->operation_type==M68K_SIM_OP_SUB) {
    uint32_t immediate;
    if(ins->operand_count!=2 || m->source_operand_index>=2) return 0;
    const M68kOperandIR *source=&ins->operands[m->source_operand_index];
    if(!m68k_ir_operand_immediate_value(source,&immediate) &&
        !typed_incremental_same_scalar_register(a,b,pa,pb,source,ins->size_suffix,why)) return 0;
  } else if(m->operation_type==M68K_SIM_OP_CLEAR || m->operation_type==M68K_SIM_OP_NOT) {
    if(ins->operand_count!=1) return 0;
  } else return 0;
  dest=m->dest_operand_index;
  if(dest>=ins->operand_count || platform_operand_memory_access(ins,dest)!=M68K_SIM_ACCESS_MEMORY_WRITE ||
      !operand_is_address_memory_local(&ins->operands[dest],&reg,&displacement) || reg>=7) return 0;
  if(why) *why="RMW original-image scalar context requires wider input proof";
  if(a->source_snapshot_entry || b->source_snapshot_entry) return 0;
  if(why) *why="RMW canonical/scalar cell inputs changed";
  if(a->base_slot_count!=b->base_slot_count ||
      memcmp(a->base_slots,b->base_slots,a->base_slot_count*sizeof(*a->base_slots))) return 0;
  if(why) *why="RMW typed field cell inputs changed";
  if(a->field_slot_count!=b->field_slot_count ||
      memcmp(a->field_slots,b->field_slots,a->field_slot_count*sizeof(*a->field_slots))) return 0;
  M68kRenderTypedStoredValue va,vb;typed_stored_value_clear(&va);typed_stored_value_clear(&vb);
  int ra=typed_value_for_memory_read_operand(lookup,a,pa,0,&ins->operands[dest],M68K_SIM_ACCESS_MEMORY_READ,&va,NULL);
  int rb=typed_value_for_memory_read_operand(lookup,b,pb,0,&ins->operands[dest],M68K_SIM_ACCESS_MEMORY_READ,&vb,NULL);
  if(why) *why="RMW modeled read value changed";
  if(ra!=rb || (ra && memcmp(&va,&vb,sizeof(va)))) return 0;
  if(why) *why="RMW destructive footprint changed";
  M68kTypedWriteFootprint ea,eb;uint8_t width=m68k_sim_operand_width_bytes(ins,dest);
  if(width!=(ins->size_suffix=='b' ? 1 : 2)) return 0;
  typed_storage_write_footprint(a,lookup,pa,0,ins,dest,width,&ea);
  typed_storage_write_footprint(b,lookup,pb,0,ins,dest,width,&eb);
  if(memcmp(&ea,&eb,sizeof(ea)) || ea.kind==TYPED_WRITE_HARDWARE) return 0;
  /* Keep hardware address interpretations out of an opaque-RAM equivalence. */
  if(why) *why="RMW hardware address carrier changed";
  uint32_t mask=1U<<reg;
  return !((pa->address_hardware_base_known^pb->address_hardware_base_known)&mask) &&
    pa->address_hardware_base_id[reg]==pb->address_hardware_base_id[reg];
}

static int typed_effect_side_json(JsonBuilder *j,const M68kRenderLookup *lookup,
    const M68kInstructionIR *ins,uint8_t operand,const M68kRenderTypedState *s,
    const M68kRenderPlatformState *p) {
  uint8_t reg,kind=0;int16_t delta;size_t section=0;int32_t displacement=0;uint32_t address=0;
  if(!operand_is_address_memory_local(&ins->operands[operand],&reg,&delta) || reg>=8) return -1;
  uint8_t width=m68k_sim_operand_width_bytes(ins,operand);
  M68kTypedWriteFootprint effect;typed_storage_write_footprint(s,lookup,p,0,ins,operand,width,&effect);
  int key=typed_storage_key_for_lookup_memory_operand(lookup,s,p,0,&ins->operands[operand],
    M68K_SIM_ACCESS_MEMORY_WRITE,&kind,&section,&displacement,&address);
  const M68kRenderTypedRegValue *v=&s->addr_regs[reg];
  const M68kRenderTypedMemoryBaseValue *base=&s->memory_base_regs[reg];
  const char *name=lookup_policy_struct_name_by_id(lookup->policy,v->struct_id);
  M68kRenderTypedStoredValue read;typed_stored_value_clear(&read);
  int read_known=typed_value_for_memory_read_operand(lookup,s,p,0,&ins->operands[operand],M68K_SIM_ACCESS_MEMORY_READ,&read,NULL);
  if(json_builder_appendf(j,"{\"base_register\":%u,\"operand_displacement\":%d,\"width\":%u,\"footprint\":{\"kind\":%u,\"width\":%u,\"app_displacement\":%d,\"spans\":[",
      reg,delta,width,effect.kind,effect.width,effect.displacement)) return -1;
  for(uint8_t i=0;i<effect.count;++i) if(json_builder_appendf(j,"%s[%u,%u]",i?",":"",effect.lo[i],effect.hi[i])) return -1;
  if(json_builder_appendf(j,
      "]},\"canonical_key\":{\"known\":%d,\"kind\":%u,\"section\":%zu,\"displacement\":%d,\"address\":%u},"
      "\"source_base\":{\"known\":%u,\"section\":%zu,\"offset\":%u,\"affine_known\":%u,\"origin_section\":%zu,\"origin_offset\":%u,\"addend\":%d},"
      "\"type\":{\"known\":%u,\"conflicted\":%u,\"name\":",
      key,kind,section,displacement,address,base->known,base->section_index,base->offset,
      base->affine_known,base->affine_origin_section_index,base->affine_origin_offset,base->affine_signed_addend,
      v->known,v->type_conflicted) || json_builder_append_json_string(j,name?name:"")) return -1;
  if(json_builder_appendf(j,
      ",\"count\":%u,\"index\":%u,\"cursor\":%d,\"provenance\":{\"kind\":%u,\"section\":%zu,\"offset\":%u,\"merged\":%u,\"truncated\":%u}},"
      "\"snapshot_context\":%u,\"base_cells\":%u,\"field_cells\":%u,\"read\":{\"known\":%d,\"useful\":%d,\"raw_scalar_known\":%u,\"raw_scalar\":%u},"
      "\"app_base\":{\"known\":%u,\"displacement\":%d},\"runtime_base_candidates\":[",
      v->array_element_count,v->array_element_index,v->byte_cursor,v->provenance.kind,v->provenance.section_index,
      v->provenance.offset,v->provenance.merge_conflicted,v->provenance.transfer_truncated,
      s->source_snapshot_entry,(unsigned)s->base_slot_count,(unsigned)s->field_slot_count,read_known,
      typed_stored_value_has_useful_info(&read),read.raw_long_value_known,read.raw_long_value,
      s->app_addr_regs[reg].known,s->app_addr_regs[reg].displacement)) return -1;
  uint32_t values[4];uint8_t count=typed_runtime_address_candidates(v,values);
  for(uint8_t i=0;i<count;++i) if(json_builder_appendf(j,"%s%u",i?",":"",values[i])) return -1;
  return json_builder_appendf(j,"],\"candidate_overflow\":%u}",v->address_value_candidate_overflow);
}

static void typed_capture_refused_effect(const M68kRenderLookup *lookup,const M68kDecodeSectionIR *section,
    const M68kRenderTypedFlowNode *a,const M68kRenderTypedFlowNode *b,const M68kInstructionIR *ins,
    uint8_t operand,M68kTypedIncrementalReport *report) {
  M68kRenderTypedState ta,tb;M68kRenderPlatformState pa,pb;JsonBuilder j={0};char *text=NULL;
  typed_flow_instruction_input(lookup,section,a,&ta,&pa);typed_flow_instruction_input(lookup,section,b,&tb,&pb);
  if(!json_builder_create(&j) && !json_builder_append(&j,"{\"scope\":\"diagnostic_storage_effect_inputs\",\"admission\":false,\"before\":") &&
      !typed_effect_side_json(&j,lookup,ins,operand,&ta,&pa) && !json_builder_append(&j,",\"after\":") &&
      !typed_effect_side_json(&j,lookup,ins,operand,&tb,&pb) && !json_builder_append(&j,"}")) text=json_builder_build(&j);
  if(text && strlen(text)<sizeof(report->storage_effect_inputs_json)) strcpy(report->storage_effect_inputs_json,text);
  free(text);json_builder_destroy(&j);
}

int m68k_analysis_render_lookup_same_scalar_write_effect(const M68kRenderLookup *lookup,
    const M68kInstructionIR *ins,const M68kRenderTypedState *ta,const M68kRenderTypedState *tb,
    const M68kRenderPlatformState *pa,const M68kRenderPlatformState *pb) {
  return typed_incremental_move_effect_inputs(lookup,ins,ta,tb,pa,pb,NULL) ||
    typed_incremental_same_rmw_effect(lookup,ins,ta,tb,pa,pb,NULL);
}

static int typed_incremental_same_scalar_store(const M68kRenderLookup *lookup,
    const M68kDecodeSectionIR *section,const M68kRenderTypedFlowNode *a,
    const M68kRenderTypedFlowNode *b,const M68kInstructionIR *ins,const char **why) {
  if(why) *why="non-scalar or unclosed storage inputs";
  if(ins->size_suffix!='b' && ins->size_suffix!='w') return 0;
  M68kRenderTypedState ta,tb;M68kRenderPlatformState pa,pb;
  typed_flow_instruction_input(lookup,section,a,&ta,&pa);
  typed_flow_instruction_input(lookup,section,b,&tb,&pb);
  if(a->has_in && b->has_in && typed_incremental_move_effect_inputs(lookup,ins,&ta,&tb,&pa,&pb,why)) return 1;
  if(a->has_in && b->has_in && typed_incremental_same_rmw_effect(lookup,ins,&ta,&tb,&pa,&pb,why)) return 1;
  if(memcmp(pa.word_values,pb.word_values,sizeof(pa.word_values))) return 0;
  int stores=0;
  for(uint8_t j=0;j<ins->operand_count && j<4;++j) {
    uint8_t access=platform_operand_memory_access(ins,j);
    if(access==M68K_SIM_ACCESS_MEMORY_WRITE) ++stores;
    if(access!=M68K_SIM_ACCESS_NONE) {
      uint8_t ka,kb;size_t sa,sb;int32_t da,db;uint32_t aa,ab;
      uint8_t role=m68k_sim_metadata_for_instruction(ins)->operand_access_kinds[j];
      if(!typed_storage_key_for_lookup_memory_operand(lookup,&ta,&pa,0,&ins->operands[j],role,&ka,&sa,&da,&aa) ||
         !typed_storage_key_for_lookup_memory_operand(lookup,&tb,&pb,0,&ins->operands[j],role,&kb,&sb,&db,&ab) ||
         ka!=kb || sa!=sb || da!=db || aa!=ab) return 0;
    } else {
      M68kRenderTypedStoredValue va=typed_stored_value_for_operand(&ta,&ins->operands[j]);
      M68kRenderTypedStoredValue vb=typed_stored_value_for_operand(&tb,&ins->operands[j]);
      if(memcmp(&va,&vb,sizeof(va))) return 0;
    }
  }
  return stores!=0;
}

int m68k_analysis_render_lookup_update_record_inputs(M68kRenderLookup *lookup,
    const M68kDecodeIR *decode,uint8_t **accepted,uint32_t start,uint32_t end,
    M68kTypedIncrementalReport *report) {
  M68kRenderTypedFlowWorkflow *flow;
  M68kRenderTypedFlowGraph *g;
  M68kDirectCallGraph deps={0};
  uint8_t *dirty=NULL,*active=NULL;
  size_t *members=NULL,*offsets=NULL,*cursor=NULL;
  M68kRenderTypedFlowNode *old=NULL;
  int status=1;
  clock_t began=clock(),solve_started=0;
  if(!report) return -1;
  memset(report,0,sizeof(*report));report->refusal_offset=UINT32_MAX;
  report->reason="missing compatible converged transient input packets";
  if(!lookup || !lookup->retain_edit_flow || !(flow=lookup->pending_source_flow) ||
      !decode || !accepted || decode->section_count!=1 || flow->section_count!=1 ||
      start>=end || end>decode->sections[0].size) return 1;
  g=&flow->graphs[0];report->graph_nodes=g->node_count;
  /* A prepared but unsolved CFG (portable record-scope) cannot masquerade as
   * an input/output checkpoint. This API does not invent empty entry packets. */
  for(size_t n=0;n<g->node_count;++n) if(g->nodes[n].is_root && !g->nodes[n].has_out) return 1;
  report->reason="source binding overlaps accepted executable ownership";
  for(size_t n=0;n<g->node_count;++n) {
    const M68kDecodeCandidate *c=g->nodes[n].candidate;
    if(c->offset<end && (uint64_t)c->offset+c->byte_count>start) return 1;
  }
  deps.count=g->node_count;
  deps.offsets=calloc(deps.count+1,sizeof(*deps.offsets));
  if(!deps.offsets) {status=-1;goto done;}
  for(size_t n=0;n<g->node_count;++n) {
    const M68kRenderTypedFlowNode *node=&g->nodes[n];
    deps.offsets[n]=deps.edge_count;
    for(size_t j=0;j<node->successor_count;++j)
      if(direct_call_graph_append(&deps,node->successors[j])) {status=-1;goto done;}
    if(g->call_inputs_enabled && node->call_target<g->node_count &&
        direct_call_graph_append(&deps,node->call_target)) {status=-1;goto done;}
    for(size_t j=typed_flow_loop_cell_dependency_start(g,n);
        j<g->loop_cell_dependency_count && g->loop_cell_dependencies[j].entry==n;++j)
      if(direct_call_graph_append(&deps,g->loop_cell_dependencies[j].exit)) {status=-1;goto done;}
  }
  deps.offsets[deps.count]=deps.edge_count;
  if(direct_call_graph_components(&deps)) {status=-1;goto done;}
  report->components=deps.component_count;
  dirty=calloc(deps.component_count?deps.component_count:1,1);
  active=calloc(g->node_count?g->node_count:1,1);
  size_t largest=0;
  offsets=calloc(deps.component_count+1,sizeof(*offsets));
  cursor=calloc(deps.component_count?deps.component_count:1,sizeof(*cursor));
  members=calloc(g->node_count?g->node_count:1,sizeof(*members));
  if(!offsets || !cursor || !members) {status=-1;goto done;}
  for(size_t c=0;c<deps.component_count;++c) {
    offsets[c+1]=offsets[c]+deps.component_size[c];
    if(deps.component_size[c]>largest) largest=deps.component_size[c];
    cursor[c]=offsets[c];
  }
  for(size_t n=0;n<g->node_count;++n) members[cursor[deps.component[n]]++]=n;
  old=calloc(largest?largest:1,sizeof(*old));
  if(!dirty || !active || !old) {status=-1;goto done;}
  for(size_t n=0;n<g->node_count;++n) {
    const M68kDecodeCandidate *c=g->nodes[n].candidate;
    M68kInstructionIR ins;size_t section;uint32_t target;uint8_t reg;
    if(m68k_decode_candidate_to_instruction(c,&ins)) {status=-1;goto done;}
    /* Negative static-type reads are dependencies too. Unchanged register
     * seeds are not automatically edit roots for an owner-only change. */
    if(!typed_operand_is_runtime_only(lookup,0,c->offset,0) &&
       (candidate_loads_data_target_to_address_reg(c,&ins,&section,&target,&reg) ||
        candidate_loads_runtime_address_ref_target_to_address_reg(lookup,0,c,&ins,&section,&target,&reg)) &&
        !section && target>=start && target<end) {
      ++report->source_reads;
      report->source_misses+=lookup_policy_struct_id_for_static_data_target(lookup,section,target,
        NULL,NULL,NULL,NULL)==AMIGA_OS_STRUCT_ID_NONE;
      if(!dirty[deps.component[n]]) ++report->root_components;
      dirty[deps.component[n]]=1;
    }
  }
  report->dependency_seconds=elapsed_seconds_local(began,clock());
  solve_started=clock();
  if(render_lookup_build_static_record_arrays(lookup)) {status=-1;goto done;}
  /* SCC IDs are producer-before-consumer. Only a changed modeled packet can
   * dirty the next component. Opaque call summaries are never re-proved here;
   * unchanged conservative results remain conservative results. */
  for(size_t component=0;component<deps.component_count;++component) {
    if(!dirty[component]) {++report->reused_components;continue;}
    memset(active,0,g->node_count);
    for(size_t k=offsets[component];k<offsets[component+1];++k) {
      size_t n=members[k];active[n]=1;old[k-offsets[component]]=g->nodes[n];++report->recomputed_nodes;
    }
    size_t visits=0;int shared_changed=0;
    if(typed_flow_solve_region_mode(lookup,decode,accepted,&decode->sections[0],g,
        0,&shared_changed,flow->arena,active,&visits,NULL,1)) {status=-1;goto done;}
    report->node_visits+=visits;++report->recomputed_components;
    if(shared_changed) {report->reason="changed shared constructor output requires wider invalidation";goto done;}
    if(lookup->typed_flow_incomplete_count) {
      report->reason="incremental SCC did not converge; discard candidate";goto done;
    }
    for(size_t k=offsets[component];k<offsets[component+1];++k) {
      size_t n=members[k];const M68kRenderTypedFlowNode *a=&old[k-offsets[component]],*b=&g->nodes[n];
      int input_changed=a->has_in!=b->has_in || !typed_state_equal(&a->typed_in,&b->typed_in) ||
        !platform_states_equal(&a->platform_in,&b->platform_in);
      int output_changed=a->has_out!=b->has_out || !typed_state_equal(&a->typed_out,&b->typed_out) ||
        !platform_states_equal(&a->platform_out,&b->platform_out);
      M68kInstructionIR ins;
      if(m68k_decode_candidate_to_instruction(b->candidate,&ins)) {status=-1;goto done;}
      /* A changed shared-memory producer requires a separate retraction
       * domain, not a monotonic update to the old summary. Refuse before any
       * result is made authoritative. An unchanged opaque producer is reused. */
      if(input_changed) for(uint8_t j=0;j<ins.operand_count && j<4;++j)
        if(platform_operand_memory_access(&ins,j)==M68K_SIM_ACCESS_MEMORY_WRITE &&
            !typed_incremental_same_scalar_store(lookup,&decode->sections[0],a,b,&ins,&report->effect_input_reason)) {
          report->refusal_offset=b->candidate->offset;
          typed_capture_refused_effect(lookup,&decode->sections[0],a,b,&ins,j,report);
          report->reason="changed shared-memory producer input needs effect retraction";goto done;
        }
      size_t cs;uint32_t ct;
      if(input_changed && instruction_has_call_flow_local(&ins) &&
          !typed_flow_local_call_target(lookup,b->candidate,&cs,&ct)) {
        report->refusal_offset=b->candidate->offset;
        report->reason="changed opaque-call input lacks a closed dependency contract";goto done;
      }
      const M68kSimFormMetadata *control=m68k_sim_metadata_for_instruction(&ins);
      if(input_changed && control &&
          ((control->flow_kind==M68K_SIM_FLOW_JUMP &&
            !typed_flow_local_absolute_jump_target(lookup,b->candidate,&cs,&ct)) ||
           control->flow_kind==M68K_SIM_FLOW_TRAP)) {
        report->refusal_offset=b->candidate->offset;
        report->reason="changed opaque control input requires wider discovery/effect proof";goto done;
      }
      report->changed_outputs+=output_changed;
      for(size_t e=deps.offsets[n];e<deps.offsets[n+1];++e) {
        size_t next=deps.targets[e],nc=deps.component[next];++report->edge_walks;
        if(nc==component) continue;
        if(nc<component) {status=-1;goto done;}
        int changed=output_changed;
        if(g->call_inputs_enabled && next==b->call_target &&
            e==deps.offsets[n]+b->successor_count) {
          M68kRenderTypedState ta,tb;M68kRenderPlatformState pa,pb;
          typed_flow_call_entry_input(lookup,&decode->sections[0],a,&ta,&pa);
          typed_flow_call_entry_input(lookup,&decode->sections[0],b,&tb,&pb);
          changed=a->has_in!=b->has_in || !typed_state_equal(&ta,&tb) || !platform_states_equal(&pa,&pb);
        }
        if(changed) dirty[nc]=1;
      }
    }
  }
  report->reason="transient typed packets updated; source recording and durable admission still required";
  status=0;
done:
  if(solve_started) report->recompute_seconds=elapsed_seconds_local(solve_started,clock());
  else report->dependency_seconds=elapsed_seconds_local(began,clock());
  free(dirty);free(active);free(old);free(members);free(offsets);free(cursor);direct_call_graph_destroy(&deps);return status;
}

/* Deliberately separate from edit latency. Rebuild recording products through
 * the existing final recording epoch, not patched declarations/expressions.
 * This remains a candidate-only oracle until the caller qualifies full parity. */
int m68k_analysis_render_lookup_record_updated_inputs(M68kRenderLookup *lookup,
    const M68kDecodeIR *decode,uint8_t **accepted) {
  if(!lookup || !lookup->pending_source_flow) return -1;
  return typed_flow_record_final_accesses(lookup,decode,accepted,lookup->pending_source_flow);
}
