/* Explicit first-use initialization, then revision-scoped disposable packets.
 * Refusal poisons the session: a partially recomputed candidate is never a new
 * baseline. The caller must retain the object/policy/facts for this lifetime. */
struct M68kRecordEditSession {
  const M68kObject *object;
  M68kAnalysisPolicy *policy;
  M68kDecodeIR decode;
  M68kRenderLookup lookup;
  uint8_t *starts[1],*bytes[1];
  uint8_t prepared,poisoned;
  double accepted_decode_seconds;
  M68kPlatformAnalysisPassStats preparation_stats;
  M68kTypedIncrementalReport last_report;
};

void m68k_record_edit_session_destroy(M68kRecordEditSession *s) {
  if(!s) return;
  m68k_render_lookup_destroy(&s->lookup);m68k_decode_ir_destroy(&s->decode);
  free(s->starts[0]);free(s->bytes[0]);free(s);
}

int m68k_record_edit_session_create(const M68kObject *object,M68kAnalysisPolicy *policy,
    const M68kFactIR *facts,const M68kAcceptedSourceProgram *program,M68kRecordEditSession **out) {
  if(!out) return -1;*out=NULL;
  M68kRecordEditSession *s=calloc(1,sizeof(*s));if(!s) return -1;
  m68k_decode_ir_init(&s->decode);s->object=object;s->policy=policy;
  clock_t decoding=clock();
  if(source_definitions_prepare(object,policy,facts,program,&s->decode,&s->lookup,s->starts,s->bytes,0)) {
    m68k_record_edit_session_destroy(s);return -1;
  }
  s->accepted_decode_seconds=elapsed_seconds_local(decoding,clock());
  *out=s;return 0;
}

int m68k_record_edit_session_project(M68kRecordEditSession *s,uint32_t start,uint32_t end,
    const char *name,int enabled,M68kRecordTrialSink sink,M68kRenderSourceSelectionSink selections,
    void *user,double *preparation) {
  if(preparation) *preparation=0;
  if(!s || s->poisoned || !sink || !name || !preparation ||
      start>=end || end>s->decode.sections[0].size || enabled < -1 || enabled>1) return -1;
  M68kAnalysisStructuredDataItem *item=NULL;
  for(size_t n=0;n<s->policy->structured_data_item_count;++n) {
    M68kAnalysisStructuredDataItem *c=&s->policy->structured_data_items[n];
    if(c->has_section_index && !c->section_index && c->offset==start && !strcmp(c->struct_name,name)) {
      if(item) return -1;item=c;
    }
  }
  if(!item || (item->has_source_owner_span &&
      (item->source_owner_start!=start || item->source_owner_size!=end-start))) return -1;
  if(!s->prepared) {
    clock_t t=clock();s->lookup.retain_edit_flow=1;
    if(m68k_analysis_render_lookup_run_platform_passes(&s->lookup,&s->decode,s->starts,s->bytes,&s->preparation_stats)) {
      s->poisoned=1;return -1;
    }
    *preparation=elapsed_seconds_local(t,clock());s->prepared=1;
  }
  M68kTypedIncrementalReport r={0};
  if(enabled>=0) {
    if(item->has_source_owner_span==(enabled!=0)) return -1;
    item->has_source_owner_span=enabled!=0;item->source_owner_start=enabled ? start : 0;
    item->source_owner_size=enabled ? end-start : 0;
    if(m68k_analysis_render_lookup_update_record_inputs(&s->lookup,&s->decode,s->starts,start,end,&r)) {
      r.accepted_decode_seconds=s->accepted_decode_seconds;r.preparation_stats=s->preparation_stats;
      s->last_report=r;s->poisoned=1;return 1;
    }
    s->last_report=r;
    clock_t t=clock();
    if(m68k_analysis_render_lookup_record_updated_inputs(&s->lookup,&s->decode,s->starts)) {
      s->poisoned=1;return -1;
    }
    r.record_seconds=elapsed_seconds_local(t,clock());
  }
  r.accepted_decode_seconds=s->accepted_decode_seconds;r.preparation_stats=s->preparation_stats;
  clock_t planned=clock();M68kSourceAnalysisIR a;M68kRenderIRPreview p;
  if(m68k_analysis_render_lookup_materialize_typed_address_targets(&s->lookup,&s->decode,s->starts,s->bytes) ||
      m68k_ir_source_analysis_create(&a)) {s->poisoned=1;return -1;}
  a.platform_backend_kind=s->object->platform_backend_kind;a.file_kind=s->object->platform_file_kind;
  m68k_render_ir_preview_init(&p);m68k_render_ir_preview_set_source_selection_sink(&p,selections,user);
  int rc=m68k_ir_source_analysis_set_policy(&a,s->policy) ||
    m68k_analysis_render_lookup_build_source_analysis(&s->lookup,&s->decode,s->policy,s->starts,s->bytes,&a,NULL) ||
    m68k_render_ir_preview_emit_prepared(s->object,&s->decode,&s->lookup,s->policy,s->starts,s->bytes,0,1,1,1,&p,&a);
  r.planner_seconds=elapsed_seconds_local(planned,clock());
  if(!rc) rc=sink(0,&p,&a,&r,user);
  m68k_render_ir_preview_destroy(&p);m68k_ir_source_analysis_destroy(&a);
  if(rc) s->poisoned=1;
  return rc ? -1 : 0;
}

const M68kTypedIncrementalReport *m68k_record_edit_session_report(const M68kRecordEditSession *s) {
  return s ? &s->last_report : NULL;
}
