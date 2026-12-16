#include <assert.h>
#include "util_allocation_scope.h"
#include "m68k_analysis_facts_v2.h"
/* Whole selected-region source output, using the ordinary operand projector.
 * It never serializes a native state packet or generates a second listing. */
/* One transaction owns capacity; none of these pointers is accepted output.
 * Object/mapping borrow fixed authenticated bytes. Decode/presence, lookup,
 * policy views and capture plans are reset between their exclusive loans.
 * JSON results detach into independently owned buffers before any reset. */
static _Thread_local uint64_t region_pipeline_created,region_pipeline_destroyed,region_pipeline_live;
void m68k_region_pipeline_lifetimes(uint64_t out[3]) {
  if(out){out[0]=region_pipeline_created;out[1]=region_pipeline_destroyed;out[2]=region_pipeline_live;}
}
struct M68kRegionPipeline {
  const uint8_t *raw;uint32_t size,load;
  M68kObject object;M68kFactIR facts;
  Arena *decode,*lookup,*capture,*views;
  size_t uses;
};
static void region_pipeline_destroy(M68kRegionPipeline *p) {
  if(!p)return;
  ++region_pipeline_destroyed;assert(region_pipeline_live);--region_pipeline_live;
  arena_destroy(p->decode);arena_destroy(p->lookup);arena_destroy(p->capture);arena_destroy(p->views);
  m68k_fact_ir_destroy(&p->facts);m68k_object_destroy(&p->object);free(p);
}
void m68k_routine_workspace_destroy(M68kRoutineNodeWorkspace *workspace) {
  if(!workspace)return;assert(!workspace->borrowed);
  region_pipeline_destroy(workspace->pipeline);free(workspace->nodes);
  arena_destroy(workspace->solve_arena);arena_destroy(workspace->value_arena);
  memset(workspace,0,sizeof(*workspace));
}
static M68kRegionPipeline *region_pipeline(M68kRoutineNodeWorkspace *workspace,
    const void *raw,uint32_t size,uint32_t load) {
  M68kRegionPipeline *p=workspace->pipeline;
  if(p)return p->raw==raw&&p->size==size&&p->load==load?p:NULL;
  p=calloc(1,sizeof(*p));if(!p)return NULL;
  ++region_pipeline_created;++region_pipeline_live;
  p->raw=raw;p->size=size;p->load=load;
  if(m68k_object_create(&p->object))goto fail;
  p->object.platform_backend_kind=M68K_PLATFORM_BACKEND_AMIGA_HUNK;
  M68kSection section={.kind=M68K_SECTION_CODE,.size=size};
  if(!m68k_object_add_section(&p->object,&section).ok)goto fail;
  p->object.sections[0].data=(uint8_t *)raw;p->object.sections[0].data_size=size;
  m68k_fact_ir_init(&p->facts);if(!p->facts.arena)goto fail;
  M68kFact mapping={.kind=M68K_FACT_RUNTIME_ADDRESS_RANGE,.confidence=M68K_FACT_CONFIDENCE_REQUIRED,
    .size=size,.has_runtime_address=1,.runtime_kind=M68K_FACT_RUNTIME_RANGE_KIND_POLICY,.runtime_address=load};
  if(m68k_fact_ir_append(&p->facts,&mapping))goto fail;
  p->decode=arena_create(4096U);p->lookup=arena_create(16384U);p->capture=arena_create(4096U);
  if(!p->decode||!p->lookup||!p->capture)goto fail;
  workspace->pipeline=p;return p;
fail:region_pipeline_destroy(p);return NULL;
}
Arena *m68k_region_pipeline_views(M68kRoutineNodeWorkspace *workspace,const void *raw,uint32_t size,uint32_t load) {
  M68kRegionPipeline *p=region_pipeline(workspace,raw,size,load);if(!p)return NULL;
  if(!p->views)p->views=arena_create(4096U);
  return p->views;
}
static size_t region_pipeline_owned(const M68kRoutineNodeWorkspace *w) {
  const M68kRegionPipeline *p=w->pipeline;if(!p)return 0;
  return sizeof(*p)+arena_owned_requested_bytes(p->object.arena)+arena_owned_requested_bytes(p->facts.arena)+
    arena_owned_requested_bytes(p->decode)+arena_owned_requested_bytes(p->lookup)+arena_owned_requested_bytes(p->capture)+
    arena_owned_requested_bytes(p->views)+arena_owned_requested_bytes(w->value_arena);
}
static void region_capture_begin(M68kRenderIRPreview *preview,Arena *scratch) {
  arena_reset_reuse(scratch);m68k_render_ir_preview_init(preview);
  preview->scratch_arena=scratch;preview->asm_source_plan.builder_arena=scratch;
}
static void region_capture_end(M68kRenderIRPreview *preview,Arena *scratch) {
  /* Detach the explicit loan before the ordinary owning destructor. */
  preview->scratch_arena=NULL;preview->asm_source_plan.builder_arena=NULL;
  m68k_render_ir_preview_destroy(preview);arena_reset_reuse(scratch);
}
typedef struct RegionBundleEntry {
  const M68kRoutineInputDefinition *entry;
  uint32_t start;
  M68kRoutineDependencySink sink;void *user;
} RegionBundleEntry;
static int region_bundle_provide(void *user,uint32_t section,uint32_t offset,M68kRoutineInputDefinition *out) {
  RegionBundleEntry *v=user;if(section)return 0;
  if(v->entry->participant_count) {
    for(size_t n=0;n<v->entry->participant_count;++n) {
      const M68kRoutineParticipant *p=v->entry->participants+n;
      if(p->start==offset && p->independent_entry) {
        *out=*v->entry;out->identity=p->identity;out->registers=p->registers;out->register_count=p->register_count;return 1;
      }
    }
    return 0;
  }
  if(offset!=v->start) return 0;
  *out=*v->entry;return 1;
}
static int region_bundle_record(void *user,const M68kRoutineDependency *d) {
  RegionBundleEntry *v=user;M68kRoutineDependency copy=*d;
  /* These flags are capture diagnostics, not a change to the ordinary model. */
  if(d->kind==M68K_ROUTINE_OBSERVED_ADDRESS_INPUT) copy.semantic_inputs_json=NULL;
  return v->sink ? v->sink(v->user,&copy) : 0;
}
/* One expression producer for named admission and canonical handoff. */
static int region_bundle_globals(const M68kRenderLookup *view,const M68kAcceptedSourceGlobals *imports,
    const M68kAcceptedInstructionDefinition *definitions,size_t count,M68kRenderIRPreview *globals) {
  if(imports) for(size_t i=0;i<imports->expression_count;++i) {
    const M68kRenderPlannedExpression *e=imports->expressions+i;
    size_t n=0;for(;n<count;++n)if(definitions[n].source_offset==e->source_offset)break;
    if(n==count || e->source_section_index || !e->has_target ||
        e->kind!=M68K_RENDER_PLANNED_EXPRESSION_INSTRUCTION_OPERAND)return -1;
    for(size_t j=0;j<view->typed_access_count;++j)
      if(view->typed_accesses[j].offset==e->source_offset && view->typed_accesses[j].operand_index==e->operand_index)return -1;
    if(m68k_render_plan_append_expression(&globals->asm_source_plan,e))return -1;
  }
  for(size_t n=0;n<view->typed_access_count;++n) {
    const M68kRenderTypedAccess *a=view->typed_accesses+n;M68kRenderPlannedExpression e={0};
    e.kind=M68K_RENDER_PLANNED_EXPRESSION_INSTRUCTION_OPERAND;e.outcome=M68K_RENDER_PLANNED_EXPRESSION_SYMBOLIC;
    e.source_offset=a->offset;e.operand_index=a->operand_index;
    size_t length=strlen(a->field_expr);if(length>=sizeof(e.expression)) return -1;
    memcpy(e.expression,a->field_expr,length+1);
    if(m68k_render_plan_append_expression(&globals->asm_source_plan,&e)) return -1;
  }
  return 0;
}
/* Compare only live policy records, not the maximum field-array capacity.
 * Exact POD equality is conservative: differing padding can only force a new
 * declaration contribution, never prove a changed definition unchanged. */
static int region_nominal_definitions_equal(const M68kAnalysisPolicy *a,const M68kAnalysisPolicy *b) {
  if(a->custom_struct_count!=b->custom_struct_count) return 0;
  for(size_t i=0;i<a->custom_struct_count;++i) {
    const M68kAnalysisCustomStruct *x=a->custom_structs+i,*y=b->custom_structs+i;
    size_t tail=offsetof(M68kAnalysisCustomStruct,base_struct);
    if(x->field_count>M68K_ANALYSIS_CUSTOM_STRUCT_FIELD_LIMIT || y->field_count!=x->field_count ||
        memcmp(x,y,offsetof(M68kAnalysisCustomStruct,fields)) ||
        memcmp(x->fields,y->fields,x->field_count*sizeof(*x->fields)) ||
        memcmp((const char *)x+tail,(const char *)y+tail,sizeof(*x)-tail)) return 0;
  }
  return 1;
}
static int region_nominal_id_compare(const void *a,const void *b) {
  uint16_t x=*(const uint16_t *)a,y=*(const uint16_t *)b;
  return (x>y)-(x<y);
}
/* Declaration ownership is independent of code ownership. Both regional and
 * declaration-only output use this native globals/emitter entry. */
static int region_type_globals_json(JsonBuilder *result,const M68kAnalysisPolicy *policy,
    const M68kRenderLookup *view,const M68kAcceptedSourceGlobals *imports,
    const M68kAcceptedInstructionDefinition *definitions,size_t count,Arena *scratch) {
  M68kRenderIRPreview globals;if(scratch)region_capture_begin(&globals,scratch);else m68k_render_ir_preview_init(&globals);
  int failed=!render_asm_declare_custom_struct_layouts(&globals,policy) ||
    (view && region_bundle_globals(view,imports,definitions,count,&globals)) ||
    m68k_render_global_definitions_json_append(result,&globals.asm_source_plan);
  if(scratch)region_capture_end(&globals,scratch);else m68k_render_ir_preview_destroy(&globals);return failed;
}
static int region_empty_entry(const M68kRoutineInputDefinition *entry) {
  return entry && !entry->register_count && !entry->cell_count &&
    !entry->type_import_count && !entry->call_target_count;
}
static int region_declaration_generation(const M68kAnalysisPolicy *before,const M68kAnalysisPolicy *after,char **out) {
  JsonBuilder result={0};int rc=-1;
  if(json_builder_create(&result))return -1;
  if(json_builder_append(&result,"{\"schema\":\"accepted-type-declarations-v1\",\"code_contribution\":{\"state\":\"complete_empty\",\"count\":0},\"instructions\":[],\"baseline_dependencies\":[],\"candidate_dependencies\":[],\"baseline_globals\":") ||
      region_type_globals_json(&result,before,NULL,NULL,NULL,0,NULL) ||
      json_builder_append(&result,",\"candidate_globals\":") ||
      region_type_globals_json(&result,after,NULL,NULL,NULL,0,NULL) || json_builder_append(&result,"}"))goto done;
  *out=json_builder_build(&result);rc=*out?0:-1;
done:json_builder_destroy(&result);return rc;
}
int m68k_render_region_bundle_shared(const uint8_t *raw,uint32_t size,
    const M68kAcceptedInstructionDefinition *definitions,size_t count,
    const M68kAnalysisPolicy *before_policy,const M68kAnalysisPolicy *after_policy,
    uint32_t load,uint32_t start,uint32_t end,const M68kRoutineInputDefinition *before_entry,
    const M68kRoutineInputDefinition *after_entry,M68kRoutineDependencySink before_sink,void *before_user,
    M68kRoutineDependencySink after_sink,void *after_user,const M68kAcceptedSourceGlobals *source_imports,
    const uint32_t *nominal_ids,size_t nominal_count,const M68kRoutineAcceptedCall *accepted_calls,size_t accepted_call_count,char **out,M68kRoutineNodeWorkspace *shared_workspace,uint32_t output_domains) {
  if(output_domains && output_domains!=(M68K_SOURCE_DOMAIN_INSTRUCTIONS|M68K_SOURCE_DOMAIN_EXPRESSIONS))return -1;
  if(!count) {
    if(!raw || !size || start || end || !before_policy || !after_policy || !out || source_imports ||
        nominal_count || accepted_call_count || !region_empty_entry(before_entry) || !region_empty_entry(after_entry))return -1;
    *out=NULL;return region_declaration_generation(before_policy,after_policy,out);
  }
  if(!raw || !definitions || count>512 || !before_policy || !after_policy ||
      !before_entry || !after_entry || !out || start>=end || end>size || end-start>4096 || load>UINT32_MAX-size) return -1;
  if(source_imports && ((source_imports->expression_count && !source_imports->expressions) ||
      (source_imports->declaration_count && !source_imports->declarations) ||
      (source_imports->label_count && !source_imports->labels) || source_imports->runtime_alias_count)) return -1;
  *out=NULL;int rc=-1;M68kObject object;M68kSection section={0};M68kDecodeIR decode;M68kFactIR facts;
  M68kRenderLookup lookup={0},old={0};M68kRenderTypedAccess *old_accesses=NULL;
  M68kRegionStorage storage={0};M68kRegionEffects effects[2]={{0}};M68kRoutineSolveReport report[2]={{0}};
  JsonBuilder result={0};
  M68kRoutineNodeWorkspace local_workspace={0};
  M68kRoutineNodeWorkspace *workspace=shared_workspace?shared_workspace:&local_workspace;
  size_t initial_allocations=workspace->allocations,initial_initialized=workspace->initialized_bytes;
  M68kAcceptedInstructionDefinition *projected=NULL;size_t capture_bytes[2]={0};size_t materializations=0,lookup_bytes=0,lookup_extents=0;
  M68kAllocationCounts input_begin=m68k_allocation_counts(),input_end={0},lookups[2]={{0}},solves[2]={{0}},output_begin={0},output_end={0};
  M68kRegionPipeline *pipeline=region_pipeline(workspace,raw,size,load);
  if(!pipeline)return -1;
  workspace->reuse_solve_arena=1;++pipeline->uses;
  object=pipeline->object;facts=pipeline->facts;
  decode=(M68kDecodeIR){.arena=pipeline->decode,.borrowed_arena=1};
  if(json_builder_create(&result) || m68k_decode_ir_build_object_sections(&decode,&object,m68k_diag_sink(NULL)))goto done;
  decode.sections[0].selected_decode=1;uint8_t token=1,*accepted[]={&token};uint32_t cursor=start;
  size_t np=before_entry->participant_count,part=0;
  if(np!=after_entry->participant_count || (np && (!before_entry->participants || !after_entry->participants)))goto done;
  for(size_t n=0;n<np;++n) {
    const M68kRoutineParticipant *a=before_entry->participants+n,*b=after_entry->participants+n;
    if(a->start!=b->start || a->end!=b->end || a->independent_entry!=b->independent_entry ||
        !a->identity || !b->identity || strcmp(a->identity,b->identity) || a->start>=a->end ||
        (n && before_entry->participants[n-1].end>a->start) || a->end>size)goto done;
  }
  if(np && (before_entry->participants[0].start!=start || before_entry->participants[np-1].end!=end))goto done;
  for(size_t n=0;n<count;++n) {
    const M68kAcceptedInstructionDefinition *d=&definitions[n];M68kRenderPlannedInstruction planned;
    if(np && cursor==before_entry->participants[part].end) {
      if(++part>=np)goto done;cursor=before_entry->participants[part].start;
    }
    if(d->source_section_index || d->source_offset!=cursor || !d->source_size || d->source_size>end-cursor ||
        (np && d->source_size>before_entry->participants[part].end-cursor) ||
        !m68k_render_instruction_definition_materialize(&decode.sections[0],d,&planned) ||
        m68k_decode_ir_ensure_candidate_at(&decode,0,cursor,d->target_cpu,NULL,m68k_diag_sink(NULL))) goto done;
    cursor+=d->source_size;
  }
  if(cursor!=end || (np && part+1!=np) || before_entry->call_target_count!=after_entry->call_target_count ||
      (before_entry->call_target_count && (!before_entry->call_targets || !after_entry->call_targets)) ||
      before_entry->call_target_count>count) goto done;
  for(size_t n=0;n<before_entry->call_target_count;++n) {
    const M68kAcceptedInstructionDefinition *d=before_entry->call_targets+n;
    M68kRenderPlannedInstruction planned;
    if(memcmp(d,after_entry->call_targets+n,sizeof(*d)) || d->source_section_index ||
        ((uint64_t)d->source_offset<end && (uint64_t)d->source_offset+d->source_size>start) || !d->source_size ||
        d->source_offset>size || d->source_size>size-d->source_offset ||
        (n && before_entry->call_targets[n-1].source_offset+before_entry->call_targets[n-1].source_size>d->source_offset) ||
        !m68k_render_instruction_definition_materialize(&decode.sections[0],d,&planned) ||
        m68k_decode_ir_ensure_candidate_at(&decode,0,d->source_offset,d->target_cpu,NULL,m68k_diag_sink(NULL))) goto done;
  }
  if(m68k_decode_ir_freeze_selection(&decode.sections[0],&token)) goto done;
  input_end=m68k_allocation_counts();
  const M68kAnalysisPolicy *policies[]={before_policy,after_policy};
  const M68kRoutineInputDefinition *entries[]={before_entry,after_entry};
  M68kRoutineDependencySink sinks[]={before_sink,after_sink};void *users[]={before_user,after_user};
  for(size_t phase=0;phase<2;++phase) {
    M68kAllocationCounts stage=m68k_allocation_counts();
    m68k_render_lookup_destroy(&lookup);
    if(m68k_render_lookup_build_region_borrowed(&lookup,&object,&decode,&facts,policies[phase],accepted,pipeline->lookup)) goto done;
    M68kAllocationCounts now=m68k_allocation_counts();
    lookups[phase]=(M68kAllocationCounts){now.enabled,now.calls-stage.calls,now.requested_bytes-stage.requested_bytes};
    lookup.accepted_calls=accepted_calls;lookup.accepted_call_count=accepted_call_count;
    RegionBundleEntry provider={entries[phase],start,sinks[phase],users[phase]};
    if(accepted_call_count && !accepted_calls)goto done;
    for(size_t n=0;n<accepted_call_count;++n) {
      const M68kRoutineAcceptedCall *input=accepted_calls+n;
      const M68kAnalysisFunctionSummary *summary=lookup_configured_direct_function_summary(&lookup,input->section,input->entry);
      if(!summary || !input->function_summary_id || strcmp(summary->function_summary_id,input->function_summary_id))goto done;
      for(size_t k=0;k<n;++k)if(accepted_calls[k].section==input->section && accepted_calls[k].entry==input->entry)goto done;
    }
    M68kRoutineInputs inputs={.user=&provider,.provide=region_bundle_provide,.record=region_bundle_record,.storage_output=&storage,.effect_output=&effects[phase],.effect_import=phase?&effects[0]:NULL,.node_workspace=workspace,
      .accepted_calls=accepted_calls,.accepted_call_count=accepted_call_count,
      .participants=entries[phase]->participants,.participant_count=entries[phase]->participant_count};
    lookup.definition_dependencies=region_bundle_record;lookup.definition_dependencies_user=&provider;
    stage=m68k_allocation_counts();
    if(m68k_analysis_render_lookup_solve_routine(&lookup,&decode,accepted,start,end,&inputs,&report[phase]) ||
        report[phase].recorded_nodes!=count) goto done;
    now=m68k_allocation_counts();solves[phase]=(M68kAllocationCounts){now.enabled,now.calls-stage.calls,now.requested_bytes-stage.requested_bytes};
    for(size_t s=0;s<lookup.section_count;++s)
      lookup_extents+=lookup.label_extents[s]+lookup.relocation_extents[s];
    size_t owned=arena_owned_requested_bytes(lookup.arena);if(owned>lookup_bytes) lookup_bytes=owned;
    if(!phase) {
      size_t bytes=lookup.typed_access_count*sizeof(*old_accesses);
      /* The before-access view and projected after definitions live only until
       * this region's owned JSON has detached. Decode storage is operation-owned
       * and is not reset while either phase/capture borrows these records. */
      old_accesses=arena_alloc(pipeline->decode,bytes ? bytes : 1);if(!old_accesses) goto done;
      if(bytes) memcpy(old_accesses,lookup.typed_accesses,bytes);
      old.policy=before_policy;old.typed_accesses=old_accesses;old.typed_access_count=lookup.typed_access_count;
    }
  }
  output_begin=m68k_allocation_counts();
  /* The same imported source records feed both storage forms. A non-NULL
   * nominal map additionally requests canonical identifier generations; NULL
   * preserves resolved accepted cells without inventing a symbol authority. */
  if(source_imports && (nominal_ids || output_domains)) {

    if(nominal_ids) {
    /* Portable type identity belongs to accepted definitions, not the ordinal
     * in a selected policy array. Both phases use this same explicit mapping. */
    if(nominal_count>M68K_ANALYSIS_CUSTOM_STRUCT_LIMIT || nominal_count!=before_policy->custom_struct_count || nominal_count!=after_policy->custom_struct_count ||
        (nominal_count&&!nominal_ids)) goto done;
    uint16_t sorted_ids[M68K_ANALYSIS_CUSTOM_STRUCT_LIMIT];
    for(size_t i=0;i<nominal_count;++i) {
      if(!nominal_ids[i] || nominal_ids[i]>UINT16_MAX || strcmp(before_policy->custom_structs[i].name,after_policy->custom_structs[i].name)) goto done;
      sorted_ids[i]=(uint16_t)nominal_ids[i];
    }
    qsort(sorted_ids,nominal_count,sizeof(*sorted_ids),region_nominal_id_compare);
    for(size_t i=1;i<nominal_count;++i) if(sorted_ids[i-1]==sorted_ids[i]) goto done;
    uint8_t imported_types[M68K_ANALYSIS_CUSTOM_STRUCT_LIMIT]={0};
    for(size_t i=0;i<source_imports->declaration_count;++i) {
      const M68kRenderPlannedDeclaration *d=source_imports->declarations+i;
      uint16_t id=d->nominal_type_plus_one;
      const uint16_t *found=bsearch(&id,sorted_ids,nominal_count,sizeof(*sorted_ids),region_nominal_id_compare);
      if(d->kind!=3 || !found) goto done;
      if(!d->nominal_field_plus_one) {
        size_t at=(size_t)(found-sorted_ids);
        if(imported_types[at]) goto done;
        imported_types[at]=1;
      }
    }
    for(size_t i=0;i<nominal_count;++i) if(!imported_types[i]) goto done;
    }
    int same_nominal_definitions=region_nominal_definitions_equal(before_policy,after_policy);
    /* One affected-set array. No named JSON -> Python -> C round trip. The
     * common capture owns its temporary canonical copies, never this buffer. */
    if(source_imports->runtime_alias_count ||
        count>SIZE_MAX/sizeof(*projected)) goto done;
    projected=arena_alloc(pipeline->decode,count*sizeof(*projected));if(!projected) goto done;
    if(json_builder_append(&result,"{\"instructions\":["))goto done;
    for(size_t n=0;n<count;++n) {
      M68kRenderPlannedInstruction planned;M68kRenderPolicy policy;M68kDiagList diagnostics;
      if(routine_source_plan(&decode.sections[0],definitions+n,&old,&lookup,1,&materializations,&planned)) goto done;
      m68k_render_policy_init_default(&policy);m68k_diag_list_reset(&diagnostics);
      M68kIrRenderResult rendered=m68k_ir_render_one_at_with_policy(&planned.render_instruction,
        definitions[n].source_offset,&policy,m68k_diag_sink(&diagnostics));
      if(m68k_diag_has_errors(&diagnostics) || !rendered.text[0]) goto done;
      planned.rendered_operand_symbol_mask=rendered.rendered_operand_symbol_mask;
      if(!m68k_render_instruction_definition_extract(&decode.sections[0],&planned,projected+n)) goto done;
      /* The ordinary source metadata is a view of this same projected record;
       * it never travels back through Python/FFI to become accepted output. */
      if((n && json_builder_append(&result,",")) ||
          (!nominal_ids ? render_accepted_instruction_selection_append(&decode.sections[0],definitions+n,&planned,&result) :
          json_builder_appendf(&result,"{\"section_index\":0,\"source_offset\":%u,\"source_size\":%u}",definitions[n].source_offset,definitions[n].source_size)))goto done;
    }
    if(json_builder_append(&result,"]")) goto done;
    const M68kRenderLookup *views[]={&old,&lookup};
    for(size_t phase=0;phase<2;++phase) {
      M68kRenderIRPreview globals;region_capture_begin(&globals,pipeline->capture);int failed=0;
      /* Accepted physical source expressions and derived nominal expressions
       * are different contributions at the SAME source-site boundary. Never
       * keep a nominal result from the old phase as an import. The portable
       * caller resolves and authenticates physical identities; native capture
       * checks their namespace and exact selected instruction coordinates. */
      /* Before definitions are the authenticated imported contribution. An
       * unchanged after contribution is the same input, not a second emitter. */
      int new_declarations=!nominal_ids || (phase && !same_nominal_definitions);
      if(new_declarations) {
        failed=failed || !render_asm_declare_custom_struct_layouts(&globals,policies[phase]);
        for(size_t n=0;nominal_ids && n<globals.asm_source_plan.declaration_count && !failed;++n) {
          M68kRenderPlannedDeclaration *d=globals.asm_source_plan.declarations+n;
          if(d->kind!=3 || !d->nominal_type_plus_one || d->nominal_type_plus_one>nominal_count) failed=1;
          else d->nominal_type_plus_one=nominal_ids[d->nominal_type_plus_one-1];
        }
      }
      failed=failed || region_bundle_globals(views[phase],source_imports,definitions,count,&globals);
      M68kAcceptedSourceGlobals input=*source_imports;
      if(new_declarations) {
        input.declarations=globals.asm_source_plan.declarations;
        input.declaration_count=globals.asm_source_plan.declaration_count;
      }
      input.expressions=globals.asm_source_plan.expressions;input.expression_count=globals.asm_source_plan.expression_count;
      /* Selected source owns this exact instruction-only range. Imported
       * global body coverage is never inherited as an output contribution. */
      input.source_bodies=(M68kSourceBodySet){.section_index=0,.start=start,.end=end,.complete=np?0:1};
      M68kAcceptedSourceGeneration generation={0};
      /* Detach before globals before opening the paired-program array. The
       * after globals detach after closing it, while their own arena is live.
       * One sink, existing flat wire fields, no intermediate JSON ownership. */
      if(!phase) {
        if(!nominal_ids)failed=failed || json_builder_append(&result,",\"baseline_globals\":") ||
          m68k_render_global_definitions_json_append(&result,&globals.asm_source_plan);
        failed=failed || json_builder_append(&result,",\"canonical_programs\":[");
      } else failed=failed || json_builder_append(&result,",");
      int capture_rc=m68k_render_source_generation_create_arena(&input,phase?projected:definitions,count,
        M68K_SOURCE_DOMAIN_INSTRUCTIONS|M68K_SOURCE_DOMAIN_EXPRESSIONS,pipeline->capture,&generation);
      failed=failed || capture_rc;
      size_t output_begin=result.size;
      if(!failed)failed=m68k_render_source_generation_json_append_v2(&result,&generation);
      capture_bytes[phase]=result.size-output_begin;
      if(phase) {
        failed=failed || json_builder_append(&result,"]");
        if(!nominal_ids)failed=failed || json_builder_append(&result,",\"candidate_globals\":") ||
          m68k_render_global_definitions_json_append(&result,&globals.asm_source_plan);
      }
      m68k_render_source_generation_destroy_v2(&generation);
      region_capture_end(&globals,pipeline->capture);if(failed) goto done;
    }
  } else {
  if(json_builder_append(&result,"{\"instructions\":[")) goto done;
  for(size_t n=0;n<count;++n) {
    if((n && json_builder_append(&result,",")) || routine_source_projection(&decode.sections[0],&definitions[n],&old,&lookup,1,&materializations,&result)) goto done;
  }
  if(json_builder_append(&result,"]")) goto done;
  const M68kRenderLookup *views[]={&old,&lookup};
  for(size_t phase=0;phase<2;++phase) {
    if(json_builder_append(&result,phase ? ",\"candidate_globals\":" : ",\"baseline_globals\":") ||
      region_type_globals_json(&result,policies[phase],views[phase],source_imports,definitions,count,pipeline->capture))goto done;
  }
  }
  if(source_imports && (nominal_ids || output_domains) && json_builder_appendf(&result,",\"capture_serialized_bytes\":[%zu,%zu],\"projected_definition_buffer_bytes\":%zu,\"named_output_repack_bytes\":0",
      capture_bytes[0],capture_bytes[1],count*sizeof(*projected))) goto done;
  if(np) {
    if(json_builder_append(&result,",\"participant_regions\":["))goto done;
    for(size_t n=0;n<np;++n) {
      const M68kRoutineParticipant *p=before_entry->participants+n;
      if(json_builder_appendf(&result,"%s{\"start\":%u,\"end\":%u,\"independent_entry\":%s,\"identity\":",n?",":"",p->start,p->end,p->independent_entry?"true":"false") ||
          json_builder_append_json_string(&result,p->identity) || json_builder_append(&result,"}"))goto done;
    }
    if(json_builder_append(&result,"]"))goto done;
  }
  if(json_builder_append(&result,",\"effect_contract\":{\"schema\":\"paired-region-effects-v1\",\"before\":")) goto done;
  for(size_t phase=0;phase<2;++phase) {
    if((phase && json_builder_append(&result,",\"after\":")) ||
      m68k_region_effects_json_append(&result,&effects[phase]))goto done;
  }
  int same=m68k_region_effects_equal(&effects[0],&effects[1]);
  int reusable=same && !effects[0].direct_writes && !effects[1].direct_writes;
  if(json_builder_appendf(&result,",\"unchanged\":%s,\"reusable_opaque\":%s,\"invalidate_memory_readers\":%s,\"invalidate_escape_readers\":%s,\"modeled_input_dependencies\":\"constant canonical-cell kill/barrier partitions; register transfer remains ordinary\",\"order\":\"source-site identities; CFG executes transfers, not write replay\",\"runtime_closure\":\"unknown\"}",
      same?"true":"false",reusable?"true":"false",same?"false":"true",same?"false":"true")) goto done;
  if(json_builder_append(&result,",\"storage\":") ||
      m68k_region_storage_json_append(&result,&storage,after_policy) || json_builder_appendf(&result,
      ",\"nodes\":%zu,\"visits\":%zu,\"lookup_extent_bytes\":%zu,\"decode_arena_owned_bytes\":%zu,\"object_arena_owned_bytes\":%zu,\"fact_arena_owned_bytes\":%zu,\"lookup_arena_owned_bytes\":%zu,\"graph_arena_owned_bytes\":%zu,\"old_access_request_bytes\":%zu,\"definition_materializations\":%zu,\"typed_state_copy_calls\":%zu,\"typed_state_copy_bytes\":%zu,\"typed_state_copy_capacity_bytes\":%zu,\"node_state_capacity_bytes\":%zu,\"node_state_live_bytes\":%zu,\"original_copy_bytes\":0",
      report[1].nodes,report[0].visits+report[1].visits,lookup_extents,arena_owned_requested_bytes(decode.arena),arena_owned_requested_bytes(object.arena),
      arena_owned_requested_bytes(facts.arena),lookup_bytes,report[0].graph_arena_owned_bytes>report[1].graph_arena_owned_bytes ? report[0].graph_arena_owned_bytes : report[1].graph_arena_owned_bytes,
      old.typed_access_count*sizeof(*old_accesses),materializations,
      report[0].typed_state_copy_calls+report[1].typed_state_copy_calls,
      report[0].typed_state_copy_bytes+report[1].typed_state_copy_bytes,
      report[0].typed_state_copy_capacity_bytes+report[1].typed_state_copy_capacity_bytes,
      report[1].node_state_capacity_bytes,report[1].node_state_live_bytes)) goto done;
  if(json_builder_appendf(&result,",\"fixed_state_copy_calls\":%zu,\"fixed_state_copy_bytes\":%zu,\"owned_state_copy_calls\":%zu,\"owned_state_copy_bytes\":%zu,\"owned_state_reserve_copy_bytes\":%zu,\"scalar_word_copy_bytes\":%zu",
      report[0].fixed_state_copy_calls+report[1].fixed_state_copy_calls,
      report[0].fixed_state_copy_bytes+report[1].fixed_state_copy_bytes,
      report[0].owned_state_copy_calls+report[1].owned_state_copy_calls,
      report[0].owned_state_copy_bytes+report[1].owned_state_copy_bytes,
      report[0].owned_state_reserve_copy_bytes+report[1].owned_state_reserve_copy_bytes,
      report[0].scalar_word_copy_bytes+report[1].scalar_word_copy_bytes))goto done;
  if(json_builder_appendf(&result,",\"slot_requested_bytes\":%zu,\"slot_live_bytes\":%zu,\"slot_peak_bytes\":%zu,\"slot_reservations\":%zu,\"slot_reuses\":%zu",
      report[1].slot_requested_bytes,report[1].slot_live_bytes,report[1].slot_peak_bytes,
      report[1].slot_reservations,report[1].slot_reuses))goto done;
  if(json_builder_appendf(&result,",\"slot_arena_owned_bytes\":%zu,\"slot_arena_peak_capacity\":%zu",
      report[1].slot_arena_owned_bytes,report[1].slot_arena_peak_capacity))goto done;
  if(json_builder_appendf(&result,",\"word_scratch_owned_bytes\":%zu,\"word_scratch_peak_bytes\":%zu,\"word_scratch_uses\":%zu",
      report[0].word_scratch_owned_bytes>report[1].word_scratch_owned_bytes ? report[0].word_scratch_owned_bytes : report[1].word_scratch_owned_bytes,
      report[0].word_scratch_peak_bytes>report[1].word_scratch_peak_bytes ? report[0].word_scratch_peak_bytes : report[1].word_scratch_peak_bytes,
      report[0].word_scratch_uses+report[1].word_scratch_uses))goto done;
  if(json_builder_appendf(&result,",\"pipeline_input_builds\":%zu,\"pipeline_epoch\":%zu,\"pipeline_owned_bytes\":%zu,\"pipeline_capture_capacity\":%zu,\"pipeline_lookup_capacity\":%zu,\"pipeline_decode_capacity\":%zu",
    (size_t)(pipeline->uses==1),pipeline->uses,region_pipeline_owned(workspace),
    arena_stats(pipeline->capture).current_capacity,arena_stats(pipeline->lookup).current_capacity,arena_stats(pipeline->decode).current_capacity))goto done;
  output_end=m68k_allocation_counts();
  if(json_builder_appendf(&result,",\"pipeline_allocations\":{\"input_decode\":[%zu,%zu],\"lookups\":[%zu,%zu],\"solves\":[%zu,%zu],\"capture_export\":[%zu,%zu]}",
    input_end.calls-input_begin.calls,input_end.requested_bytes-input_begin.requested_bytes,
    lookups[0].calls+lookups[1].calls,lookups[0].requested_bytes+lookups[1].requested_bytes,
    solves[0].calls+solves[1].calls,solves[0].requested_bytes+solves[1].requested_bytes,
    output_end.calls-output_begin.calls,output_end.requested_bytes-output_begin.requested_bytes))goto done;
  /* Owned capacity and actual solve intervals, not arena used bytes or RSS. */
  if(json_builder_appendf(&result,",\"phase_solves\":2,\"node_workspace_allocations\":%zu,\"node_workspace_owned_bytes\":%zu,\"node_initialized_bytes\":%zu,\"solve_cpu_seconds\":[%.9f,%.9f],\"typed_state_clear_calls\":%zu,\"typed_state_clear_bytes\":%zu,\"typed_state_clear_capacity_bytes\":%zu,\"graph_retained_owned_bytes\":%zu,\"graph_peak_capacity_bytes\":%zu,\"generation_policy_parse_passes\":%zu,\"policy_view_copy_bytes\":%zu}",
      workspace->allocations-initial_allocations,workspace->capacity*sizeof(*workspace->nodes),workspace->initialized_bytes-initial_initialized,
      report[0].cpu_seconds,report[1].cpu_seconds,
      report[0].typed_state_clear_calls+report[1].typed_state_clear_calls,
      report[0].typed_state_clear_bytes+report[1].typed_state_clear_bytes,
      report[0].typed_state_clear_capacity_bytes+report[1].typed_state_clear_capacity_bytes,
      workspace->capacity*sizeof(*workspace->nodes)+(report[0].graph_arena_owned_bytes>report[1].graph_arena_owned_bytes ? report[0].graph_arena_owned_bytes : report[1].graph_arena_owned_bytes)+report[1].slot_arena_owned_bytes+(report[0].word_scratch_owned_bytes>report[1].word_scratch_owned_bytes ? report[0].word_scratch_owned_bytes : report[1].word_scratch_owned_bytes),
      workspace->capacity*sizeof(*workspace->nodes)+workspace->peak_arena_capacity+(report[0].slot_arena_peak_capacity>report[1].slot_arena_peak_capacity ? report[0].slot_arena_peak_capacity : report[1].slot_arena_peak_capacity)+(report[0].word_scratch_peak_bytes>report[1].word_scratch_peak_bytes ? report[0].word_scratch_peak_bytes : report[1].word_scratch_peak_bytes),shared_workspace?workspace->policy_parse_passes:2,workspace->policy_view_copy_bytes)) goto done;
  *out=json_builder_build(&result);rc=*out ? 0 : -1;
done:
  m68k_region_effects_destroy(&effects[0]);m68k_region_effects_destroy(&effects[1]);
  assert(!workspace->borrowed);

  m68k_region_storage_destroy(&storage);json_builder_destroy(&result);
  m68k_render_lookup_destroy(&lookup);m68k_decode_ir_destroy(&decode);
  if(!shared_workspace)m68k_routine_workspace_destroy(workspace);return rc;
}

int m68k_render_region_bundle(const uint8_t *raw,uint32_t size,
    const M68kAcceptedInstructionDefinition *definitions,size_t count,
    const M68kAnalysisPolicy *before_policy,const M68kAnalysisPolicy *after_policy,
    uint32_t load,uint32_t start,uint32_t end,const M68kRoutineInputDefinition *before_entry,
    const M68kRoutineInputDefinition *after_entry,M68kRoutineDependencySink before_sink,void *before_user,
    M68kRoutineDependencySink after_sink,void *after_user,const M68kAcceptedSourceGlobals *source_imports,
    const uint32_t *nominal_ids,size_t nominal_count,const M68kRoutineAcceptedCall *accepted_calls,size_t accepted_call_count,char **out) {
  return m68k_render_region_bundle_shared(raw,size,definitions,count,before_policy,after_policy,load,start,end,
    before_entry,after_entry,before_sink,before_user,after_sink,after_user,source_imports,nominal_ids,nominal_count,
    accepted_calls,accepted_call_count,out,NULL,0);
}

static int region_program_selection(const M68kRenderSourceSelection *selection,void *user) {
  (void)selection;(void)user;return 0;
}
/* Complete accepted-region generation. Both full and regional execution use
 * ordinary platform transfer and the call-entry join, never a nominally
 * reconstructed helper state. The source walk owns its range before capture. */
typedef struct M68kAcceptedProgramInput {
  M68kObject object;M68kDecodeIR decode;M68kFactIR facts;
  uint8_t *code_start,*code_byte;
  uint32_t size,begin,end;size_t count,uses;
  Arena *lookup_arena,*capture_arena;
  M68kRoutineNodeWorkspace workspace;
  unsigned busy;
} M68kAcceptedProgramInput;
static int render_lookup_build_mode(M68kRenderLookup *,const M68kObject *,const M68kDecodeIR *,
    const M68kFactIR *,const M68kAnalysisPolicy *,uint8_t **,const M68kAnalysisLabelPoint *,size_t,int,Arena *);
static _Thread_local uint64_t accepted_input_created,accepted_input_destroyed,accepted_input_live;
void m68k_accepted_region_input_lifetimes(uint64_t out[3]) {
  if(out){out[0]=accepted_input_created;out[1]=accepted_input_destroyed;out[2]=accepted_input_live;}
}
void m68k_accepted_region_input_destroy(void *handle) {
  M68kAcceptedProgramInput *p=handle;if(!p)return;assert(!p->busy);
  ++accepted_input_destroyed;assert(accepted_input_live);--accepted_input_live;
  free(p->code_start);free(p->code_byte);
  m68k_routine_workspace_destroy(&p->workspace);
  arena_destroy(p->lookup_arena);arena_destroy(p->capture_arena);
  m68k_fact_ir_destroy(&p->facts);m68k_decode_ir_destroy(&p->decode);
  if(p->object.sections)p->object.sections[0].data=NULL;
  m68k_object_destroy(&p->object);free(p);
}
void *m68k_accepted_region_input_create(const uint8_t *raw,uint32_t size,uint32_t load,
    const M68kAcceptedInstructionDefinition *definitions,size_t count,const M68kDefinitionIO *io,uint32_t begin,uint32_t end) {
  if(!raw || !count || !definitions || !io || !io->facts || begin>=end || end>size || load>UINT32_MAX-size)return NULL;
  M68kAcceptedProgramInput *p=calloc(1,sizeof(*p));if(!p)return NULL;
  ++accepted_input_created;++accepted_input_live;
  p->size=size;p->begin=begin;p->end=end;p->count=count;p->workspace.reuse_solve_arena=1;
  M68kObject object;M68kSection section={0};M68kDecodeIR decode;M68kFactIR facts;
  uint8_t *code_start=NULL,*code_byte=NULL;
  m68k_object_create(&object);m68k_decode_ir_init(&decode);m68k_fact_ir_init(&facts);
  object.platform_backend_kind=M68K_PLATFORM_BACKEND_AMIGA_HUNK;object.platform_file_kind=M68K_PLATFORM_FILE_EXECUTABLE;
  section.kind=M68K_SECTION_CODE;section.size=section.data_size=size;
  if(!m68k_object_add_section(&object,&section).ok)goto done;
  object.sections[0].data=(uint8_t *)raw;
  for(size_t n=0;n<io->facts->fact_count;++n)if(m68k_fact_ir_append(&facts,io->facts->facts+n))goto done;
  for(size_t n=0;n<io->facts->label_request_count;++n) {
    const M68kLabelRequest *r=io->facts->label_requests+n;
    if(m68k_fact_ir_append_label_request(&facts,r->section_index,r->offset,r->confidence))goto done;
  }
  if(m68k_decode_ir_build_object_sections(&decode,&object,m68k_diag_sink(NULL)))goto done;
  decode.sections[0].selected_decode=1;
  for(size_t n=0;n<count;++n) {
    const M68kAcceptedInstructionDefinition *d=definitions+n;M68kRenderPlannedInstruction planned;
    if(d->source_section_index || d->source_offset<begin || d->source_offset>=end ||
        (n && definitions[n-1].source_offset+definitions[n-1].source_size>d->source_offset) ||
        !m68k_render_instruction_definition_materialize(decode.sections,d,&planned) ||
        m68k_decode_ir_ensure_candidate_at(&decode,0,d->source_offset,d->target_cpu,NULL,m68k_diag_sink(NULL)))goto done;
  }
  /* Source analysis still owns a dense code-map ABI. Never pass the solver's
   * one-byte presence token into that ABI: it copies the complete byte map.
   * This cost is explicit below and must not be called bounded projection. */
  code_start=calloc(size?size:1,1);code_byte=calloc(size?size:1,1);
  if(!code_start || !code_byte)goto done;
  for(size_t n=0;n<count;++n) {
    const M68kAcceptedInstructionDefinition *d=definitions+n;
    code_start[d->source_offset]=1;memset(code_byte+d->source_offset,1,d->source_size);
  }
  if(m68k_decode_ir_freeze_selection(decode.sections,code_start))goto done;
  p->lookup_arena=arena_create(16384);p->capture_arena=arena_create(4096);
  if(!p->lookup_arena || !p->capture_arena)goto done;
  p->object=object;p->decode=decode;p->facts=facts;p->code_start=code_start;p->code_byte=code_byte;
  return p;
done:
  p->object=object;p->decode=decode;p->facts=facts;p->code_start=code_start;p->code_byte=code_byte;
  m68k_accepted_region_input_destroy(p);return NULL;
}
int m68k_accepted_region_input_coverage(void *handle,uint32_t extent) {
  M68kAcceptedProgramInput *p=handle;
  if(!p || p->busy || p->uses || extent<p->end || extent>p->size || !extent)return -1;
  for(size_t n=0;n<p->decode.sections[0].candidate_count;++n) {
    const M68kDecodeCandidate *c=p->decode.sections[0].candidates+n;
    if(c->offset>=extent || c->byte_count>extent-c->offset)return -1;
  }
  /* Source fact origins and requested labels belong to the same coverage.
   * Runtime mapping facts describe the whole byte object, not metadata. */
  for(size_t n=0;n<p->facts.fact_count;++n) {
    const M68kFact *f=p->facts.facts+n;
    if(f->kind!=M68K_FACT_RUNTIME_ADDRESS_RANGE && (f->section_index || f->offset>=extent))return -1;
  }
  for(size_t n=0;n<p->facts.label_request_count;++n)
    if(p->facts.label_requests[n].section_index || p->facts.label_requests[n].offset>extent)return -1;
  p->decode.sections[0].selected_source_extent=extent;return 0;
}
static int render_accepted_region_program_prepared(void *handle,const M68kAnalysisPolicy *before,const M68kAnalysisPolicy *after,
    const M68kRoutineAcceptedCall *calls,size_t ncalls,M68kRoutineDependencySink sink0,void *user0,
    M68kRoutineDependencySink sink1,void *user1,char **out) {
  M68kAcceptedProgramInput *p=handle;
  if(!p || p->busy || !after || !out || (ncalls&&!calls))return -1;
  p->busy=1;++p->uses;*out=NULL;int rc=-1;
  M68kObject object=p->object;M68kDecodeIR decode=p->decode;M68kFactIR facts=p->facts;
  uint32_t size=p->size,begin=p->begin,end=p->end;size_t count=p->count;
  uint8_t *presence[]={p->code_start},*bytes[]={p->code_byte};
  JsonBuilder result={0};M68kRenderLookup lookup={0};M68kAnalysisLabelPoint *points=NULL;
  if(json_builder_create(&result) || json_builder_append(&result,"{\"programs\":["))goto done;
  const M68kAnalysisPolicy *policies[]={before,after};
  M68kRoutineDependencySink sinks[]={sink0,sink1};void *users[]={user0,user1};
  size_t first=before?0:1;
  for(size_t phase=first;phase<2;++phase) {
    M68kRenderIRPreview preview;M68kSourceAnalysisIR analysis;
    M68kPlatformAnalysisPassStats stats={0};M68kFactIR labels;char *program=NULL;
    /* The ordinary plan finalizer consumes its owning builder arena. Only
     * preview scratch is borrowed here; the finalized output owns itself. */
    arena_reset_reuse(p->capture_arena);m68k_render_ir_preview_init(&preview);preview.scratch_arena=p->capture_arena;
    memset(&analysis,0,sizeof(analysis));m68k_fact_ir_init(&labels);
    int failed=0;
    uint32_t extent=decode.sections[0].selected_source_extent;
    if(extent) {
      for(size_t n=0;n<policies[phase]->named_label_count;++n) {
        const M68kAnalysisNamedLabel *l=policies[phase]->named_labels+n;
        if(l->domain==M68K_ANALYSIS_LABEL_DOMAIN_SOURCE &&
            ((l->has_section_index && l->section_index) || l->offset>extent))failed=1;
      }
      for(size_t n=0;n<policies[phase]->structured_data_item_count;++n) {
        const M68kAnalysisStructuredDataItem *d=policies[phase]->structured_data_items+n;
        if((d->has_section_index && d->section_index) || d->offset>extent || d->size>extent-d->offset)failed=1;
      }
    }
    failed=failed || m68k_facts_v2_join_source_labels(&object,&decode,policies[phase],&facts,&labels);
    free(points);points=malloc((labels.label_request_count?labels.label_request_count:1)*sizeof(*points));
    if(!points)failed=1;
    if(!failed)for(size_t n=0;n<labels.label_request_count;++n)points[n]=(M68kAnalysisLabelPoint){labels.label_requests[n].section_index,labels.label_requests[n].offset,labels.label_requests[n].confidence};
    failed=failed || render_lookup_build_mode(&lookup,&object,&decode,&facts,policies[phase],presence,points,labels.label_request_count,0,p->lookup_arena);
    lookup.operation_workspace=&p->workspace;
    lookup.accepted_calls=calls;lookup.accepted_call_count=ncalls;
    lookup.definition_dependencies=sinks[phase];lookup.definition_dependencies_user=users[phase];
    for(size_t n=0;n<ncalls && !failed;++n) {
      const M68kAnalysisFunctionSummary *c=lookup_configured_direct_function_summary(&lookup,calls[n].section,calls[n].entry);
      if(!c || !calls[n].function_summary_id || strcmp(c->function_summary_id,calls[n].function_summary_id))failed=1;
    }
    rc=-2;
    failed=failed || m68k_analysis_render_lookup_run_platform_passes(&lookup,&decode,presence,bytes,&stats) ||
      lookup.typed_flow_incomplete_count || lookup.source_domain_error || m68k_ir_source_analysis_create(&analysis) ||
      !preview.render_evidence || m68k_ir_source_analysis_set_policy(&analysis,policies[phase]) ||
      m68k_analysis_render_lookup_build_source_analysis(&lookup,&decode,policies[phase],presence,bytes,&analysis,NULL);
    analysis.platform_backend_kind=object.platform_backend_kind;
    analysis.file_kind=object.platform_file_kind;
    m68k_render_ir_preview_set_source_selection_sink(&preview,region_program_selection,NULL);
    if(!failed) {
      rc=-3;
      failed=m68k_render_ir_preview_emit_prepared_range(&object,&decode,&lookup,policies[phase],presence,bytes,
        begin,end,&preview,&analysis) || lookup.source_domain_error;
    }
    if(!failed) {
      rc=-4;
      failed=m68k_render_source_plan_generation_json_alloc_v2(&object,&preview.asm_source_plan,1,&program);
    }
    if(!failed) {
      failed=failed || (phase!=first && json_builder_append(&result,",")) || json_builder_append(&result,"{\"generation\":") ||
        json_builder_append(&result,program) || json_builder_appendf(&result,",\"source_rows_built\":%zu,\"source_text_bytes\":%zu,\"labels\":[",preview.asm_source_plan.row_count,preview.asm_source_text?strlen(preview.asm_source_text):0);
      for(size_t n=0;n<labels.label_request_count && !failed;++n) {
        const M68kLabelRequest *r=labels.label_requests+n;
        failed=(n && json_builder_append(&result,",")) || json_builder_appendf(&result,
          "{\"section_index\":%zu,\"offset\":%u,\"confidence\":%u}",r->section_index,r->offset,r->confidence);
      }
      failed=failed || json_builder_append(&result,"]}");
    }
    free(program);m68k_fact_ir_destroy(&labels);preview.scratch_arena=NULL;
    m68k_render_ir_preview_destroy(&preview);arena_reset_reuse(p->capture_arena);
    m68k_ir_source_analysis_destroy(&analysis);m68k_render_lookup_destroy(&lookup);
    if(failed)goto done;
  }
  if(json_builder_appendf(&result,"],\"semantic_runs\":%zu,\"nodes\":%zu,\"source_range\":[%u,%u],\"projection_code_map_bytes\":%zu",2-first,count,begin,end,(size_t)size*2))goto done;
  if(json_builder_appendf(&result,",\"native_working_set\":{\"lookup_extent\":%u,\"original_extent\":%u,\"coverage\":\"%s\",\"code_map_extent\":%u}",
      render_source_metadata_extent(p->decode.sections),size,p->decode.sections[0].selected_source_extent?"certified-prefix":"full",size))goto done;
  if(json_builder_appendf(&result,",\"input_preparation\":{\"uses\":%zu,\"workspace_allocations\":%zu,\"owned_requested_bytes\":%zu}",p->uses,p->workspace.allocations,
      sizeof(*p)+(size_t)size*2+p->workspace.node_owned_bytes+
      arena_owned_requested_bytes(p->object.arena)+arena_owned_requested_bytes(p->decode.arena)+arena_owned_requested_bytes(p->facts.arena)+
      arena_owned_requested_bytes(p->lookup_arena)+arena_owned_requested_bytes(p->capture_arena)+arena_owned_requested_bytes(p->workspace.solve_arena)+arena_owned_requested_bytes(p->workspace.value_arena)) || json_builder_append(&result,"}"))goto done;
  *out=json_builder_build(&result);rc=*out?0:-1;
done:
  free(points);json_builder_destroy(&result);m68k_render_lookup_destroy(&lookup);p->busy=0;return rc;
}
int m68k_render_accepted_region_program_prepared(void *handle,const M68kAnalysisPolicy *before,const M68kAnalysisPolicy *after,
    const M68kRoutineAcceptedCall *calls,size_t ncalls,M68kRoutineDependencySink sink0,void *user0,
    M68kRoutineDependencySink sink1,void *user1,char **out) {
  if(!before)return -1;
  return render_accepted_region_program_prepared(handle,before,after,calls,ncalls,sink0,user0,sink1,user1,out);
}
int m68k_render_accepted_region_program_update(void *handle,const M68kAnalysisPolicy *after,
    const M68kRoutineAcceptedCall *calls,size_t ncalls,M68kRoutineDependencySink sink,void *user,char **out) {
  return render_accepted_region_program_prepared(handle,NULL,after,calls,ncalls,NULL,NULL,sink,user,out);
}
int m68k_render_accepted_region_program(const uint8_t *raw,uint32_t size,uint32_t load,
    const M68kAcceptedInstructionDefinition *definitions,size_t count,const M68kDefinitionIO *io,
    uint32_t begin,uint32_t end,const M68kAnalysisPolicy *before,const M68kAnalysisPolicy *after,
    const M68kRoutineAcceptedCall *calls,size_t ncalls,M68kRoutineDependencySink sink0,void *user0,
    M68kRoutineDependencySink sink1,void *user1,char **out) {
  void *input=m68k_accepted_region_input_create(raw,size,load,definitions,count,io,begin,end);if(!input)return -1;
  int rc=m68k_render_accepted_region_program_prepared(input,before,after,calls,ncalls,sink0,user0,sink1,user1,out);
  m68k_accepted_region_input_destroy(input);return rc;
}
