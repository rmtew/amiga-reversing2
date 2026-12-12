"""Selected accepted-control replacement beneath the ordinary semantic writer.

The first closed class is an independently reachable linear read-only leaf.
Native root/queue production certifies both preimage and replacement. No Python
instruction semantics, guessed request ownership, alternate store or writer.
"""
import ctypes as C
import json
import tempfile
import time
from collections import Counter
from pathlib import Path

from . import definition_checkpoint as dc, definition_components as cc
from . import source_symbol_program as symbols, definition_type_scopes as scopes
from .definition_record_view import _rows
from .definition_revisions import _pin_decoder
from amiga_reversing.disasm.manual_action_catalog import target_catalog_manual_payload
from amiga_reversing.disasm.behaviour_validation import LoadedSource

LOADED_SOURCE=LoadedSource(__file__)


class NativeBoundary(C.Structure):
    _fields_=[(key,dc.U32) for key in ('version','phase','begin','end','source_entry','runtime_address')]


def project(current,spans,facts,policy,start,end,*,boundary=None):
    return _project(current.raw,current.manifest['header']['context']['load_address'],
        current.manifest['header']['backend_sha256'],spans,facts,policy,start,end,boundary=boundary)


def _project(raw,load,backend,spans,facts,policy,start,end,*,boundary=None):
    """Existing native collector over exact stable-coordinate boundary input."""
    LOADED_SOURCE.require_current()
    dll, _ = _pin_decoder(backend)
    rows = dc._array(dc.Fact, facts); units = dc._array(dc.Span, spans)
    f = dc.Facts(facts=rows, fact_count=len(rows))
    captured = {}
    @dc.Sink
    def capture(pointer, _spans, _count, _labels, _label_count, _user):
        v = pointer.contents
        captured['facts'] = dc.records(v.facts,v.fact_count,dc.Fact)
        captured['requests'] = dc.records(v.label_requests,v.label_request_count,dc.Label)
        return 0
    @dc.OwnershipSink
    def ownership(pointer,_user):
        v=pointer.contents
        captured['ownership']={key:int(getattr(v,key)) for key,_ in dc.OutputOwnership._fields_}
        return 0
    io = dc.IO(facts=C.pointer(f),spans=units,span_count=len(units),capture=capture,
               control_output_owned=1,capture_ownership=ownership)
    function=dll.platform_file_selected_control_raw
    function.argtypes=[C.c_void_p,dc.U32,dc.U32,C.c_char_p,C.POINTER(dc.IO),dc.U32,dc.U32,C.POINTER(NativeBoundary),C.POINTER(C.c_void_p),C.POINTER(C.c_void_p)]
    function.restype=C.c_int
    output,error=C.c_void_p(),C.c_void_p()
    imported=NativeBoundary(**boundary) if boundary is not None else None
    from amiga_reversing.disasm.target_metadata import TargetMetadata,target_metadata_json_payload
    metadata=target_metadata_json_payload(TargetMetadata.from_dict({**json.loads(dc.canonical(target_metadata_json_payload(TargetMetadata(target_type='raw',entry_register_seeds=())))),**policy}))
    before=scopes.native_allocation_snapshot(dll)
    try:
        with tempfile.TemporaryDirectory(prefix='selected-control-') as temp:
            path=Path(temp)/'metadata.json';path.write_bytes(dc.canonical(metadata))
            status=function(raw,len(raw),load,str(path).encode(),C.byref(io),start,end,C.byref(imported) if imported is not None else None,C.byref(output),C.byref(error))
        if status:raise scopes.WiderAnalysisRequired(C.string_at(error).decode() if error.value else 'selected native control refused')
        captured['work']=json.loads(C.string_at(output).decode())
    finally:
        if output.value:dll.platform_file_free_text(output)
        if error.value:dll.platform_file_free_text(error)
    after=scopes.native_allocation_snapshot(dll)
    captured['work']['native_allocator']={'calls':after.calls-before.calls,'requested_bytes':after.requested_bytes-before.requested_bytes}
    if captured['requests'] or captured.get('ownership')!={'version':1,'complete':1,'section':0,'start':start,'end':end,'fact_count':len(captured['facts']),'label_request_count':0}:
        raise scopes.WiderAnalysisRequired('selected output incomplete or request producer not closed')
    return captured


def admit_boundaries(root,document,raw,groups):
    """Full/admission producer exports exact phase imports into existing owners.

    This is cold native production, not a normal edit scan or a cached arena.
    Primary control cells are the sole source of facts/spans; the boundary owns
    the authenticated read set needed to reuse the established entry phase.
    """
    from .definition_region_storage import binding as owner_binding
    changes={};binding=owner_binding(document)
    for name,group in groups.items():
        if not name.startswith(scopes.ROUTINES):continue
        key=name[len(scopes.ROUTINES):]
        record=cc._read(root,group['object'])
        start,end=record['start'],record['end']
        if not record.get('closed') or not 0<start<end<=4096:continue
        if any(groups[n].get('row_identity')!=cc.CONTROL_SITES for n in ('definitions/facts','definitions/spans')):continue
        roles=[r for r in document['policy'].get('entry_register_seeds',[]) if r.get('entry_offset') is not None and start<=r['entry_offset']<end]
        if not roles:continue
        policy={'target_type':'raw','entry_register_seeds':roles,'custom_structs':document['policy'].get('custom_structs',[]),
            'seeded_code_entrypoints':[r for r in document['policy'].get('seeded_code_entrypoints',[]) if (r.get('hunk') or 0)==0 and start<=r['addr']<end]}
        inputs={family:[r for r in document['definitions'][family] if r['section_index']==0 and r['offset']<end] for family in ('facts','spans')}
        try:output=_project(raw,binding['context']['load_address'],binding['backend_sha256'],inputs['spans'],inputs['facts'],policy,start,end)
        except scopes.WiderAnalysisRequired as refusal:
            changes[name]=cc._group(root,['source_routine_boundaries',key],{**record,'control_import_refusal':str(refusal)})
            continue
        owned=[r for r in inputs['facts'] if start<=r['offset']<end and r['kind'] in (1,2)]
        if Counter(map(dc.canonical,owned))!=Counter(map(dc.canonical,output['facts'])):
            changes[name]=cc._group(root,['source_routine_boundaries',key],{**record,'control_import_refusal':'native boundary preimage differs'})
            continue
        reads={}
        for family in ('facts','spans'):
            name='definitions/'+family
            keys={f"00000000:{r['offset']:08x}" for r in inputs[family] if r['offset']<start}
            reads[name]={k:groups[name]['chunks'][k] for k in sorted(keys)}
        native={'version':1,'phase':1,'begin':start,'end':end,'source_entry':0,'runtime_address':binding['context']['load_address']}
        imported={'schema':'accepted-control-boundary-v1','binding':binding,'native':native,'reads':reads,'read_counts':{n:len(refs) for n,refs in reads.items()},
            'meaning':'known established entry phase; register/memory values remain unknown',
            'producer':'native control independent-runtime-entry walk'}
        name=scopes.ROUTINES+key
        changes[name]=cc._group(root,['source_routine_boundaries',key],{**record,'control_import':imported})
    return changes


def require_boundary(current,boundary,start,end,*,authenticate=True):
    imported=boundary.get('control_import')
    from .definition_region_storage import binding as owner_binding
    binding=owner_binding(current.manifest['header'])
    if not isinstance(imported,dict) or imported.get('schema')!='accepted-control-boundary-v1' or imported.get('binding')!=binding:
        raise scopes.WiderAnalysisRequired('control phase needs explicit native boundary admission')
    native=imported['native']
    if native!={'version':1,'phase':1,'begin':start,'end':end,'source_entry':0,'runtime_address':binding['context']['load_address']}:
        raise scopes.WiderAnalysisRequired('control phase is absent, unknown or changed')
    if set(imported['reads'])!={'definitions/facts','definitions/spans'} or any(not refs for refs in imported['reads'].values()):
        raise scopes.WiderAnalysisRequired('control boundary dependencies omitted')
    for name,refs in imported['reads'].items():
        if imported.get('read_counts',{}).get(name)!=len(refs):raise scopes.WiderAnalysisRequired('control boundary dependency omitted')
        group=current.manifest['groups'][name]
        if group.get('row_identity')!=cc.CONTROL_SITES:raise scopes.WiderAnalysisRequired('control sites need explicit admission')
        if any(group['chunks'].get(k)!=v for k,v in refs.items()):raise scopes.WiderAnalysisRequired('control boundary inputs changed')
        if authenticate:
            for descriptor in refs.values():cc._read(current.store.root,descriptor,parse=False)
    return imported


def save(current,directory,source,intents,comments,pending):
    LOADED_SOURCE.require_current()
    if len(intents)!=1 or comments or intents[0][0] not in {'target.code.seed','target.seed.remove'}:
        raise scopes.WiderAnalysisRequired('not a selected root transaction')
    if symbols.GROUP not in current.manifest['groups']:
        raise scopes.WiderAnalysisRequired('selected control needs admitted canonical source')
    from amiga_reversing.disasm import restoration_definition_intents as definitions
    from .source_definition_records import require_accepted_owner,require_control_output_header
    from . import definition_routine_inputs as routines
    require_accepted_owner(current)
    context=current.manifest['header']['context']
    if context.get('entry_address')!=context.get('load_address'):
        raise scopes.WiderAnalysisRequired('selected imported prefix needs the authenticated source-zero entry')
    if any(n in current.manifest['groups'] for n in ('source_record_views','source_routine_inputs','source_expression_ownership')):
        raise scopes.WiderAnalysisRequired('root has an overlapping source interpretation')
    began=time.perf_counter();command,parameters=intents[0]
    with cc.object_access(current.store.root) as objects:
        objects.observe_rows=True
        scoped=symbols.policy_inputs(current)
        if scoped.whole:raise scopes.WiderAnalysisRequired('unknown source-policy coverage')
        # Reuse the actual shared reducer. Its global policy list is metadata,
        # not accepted code or solver state; its remaining scale is reported.
        roots=current._borrow_value('policy/seeded_code_entrypoints')
        from amiga_reversing.disasm.target_metadata import TargetMetadata,target_metadata_json_payload
        before={**json.loads(dc.canonical(target_metadata_json_payload(TargetMetadata(target_type='raw',entry_register_seeds=())))),**scoped.before,'seeded_code_entrypoints':roots}
        header=current.manifest['groups'][symbols.GROUP]['header']
        from . import definition_policy_records as policies
        primary_roots=policies.require(current,['seeded_code_entrypoints'])
        if not primary_roots and header.get('policy_binding',{}).get('fields',{}).get('seeded_code_entrypoints')!=dc.sha(dc.canonical(roots)):
            raise ValueError('selected root policy binding is stale or omitted')
        if command=='target.code.seed':
            payload=parameters.payload if isinstance(parameters,definitions.SelectedSeed) else target_catalog_manual_payload(command,parameters)[1]
            start=payload['seed']['addr']
        else:
            _,payload=target_catalog_manual_payload(command,parameters)
            found=[r for r in roots if r.get('source_locator')=='ManualSeed:'+payload['seed_id']]
            if len(found)!=1:raise scopes.WiderAnalysisRequired('root removal is not one current entry')
            start=found[0]['addr']
        key=scopes.ROUTINES+f'{start:08x}'
        if key not in current.manifest['groups']:raise scopes.WiderAnalysisRequired('root has no accepted leaf boundary')
        boundary=current._borrow_value(key);end=boundary['end']
        if (not boundary.get('closed') or boundary.get('binding')!={k:current.manifest['header'][k] for k in ('input','backend_sha256','context')} or not 0<start<end<=4096):
            raise scopes.WiderAnalysisRequired('root boundary unknown or outside admitted prefix class')
        label,_=symbols.label_at(current,start)
        claims=[r for r in before.get('seeded_code_labels',[]) if r.get('hunk',0)==0 and r['addr']==start]
        if len(claims)!=1 or label.get('has_storage_label'):
            raise scopes.WiderAnalysisRequired('root name may change source namespace')
        if any(before.get(k) for k in ('absolute_code_labels','data_block_layouts','suppressed_seeded_items')):
            raise scopes.WiderAnalysisRequired('root has competing alias/owner semantics')
        # The admitted boundary supplies exact external dependencies/phase.
        # Read only old owned source sites; no prefix scan on ordinary edits.
        imported=require_boundary(current,boundary,start,end)
        spans=[r for r in _rows(current,'definitions/spans',start,end) if r['section_index']==0 and r['offset']<end]
        spans.sort(key=lambda r:r['offset'])
        facts=[r for r in _rows(current,'definitions/facts',start,end) if r['section_index']==0 and r['offset']<end]
        own=current._borrow_value('definitions/output_ownership')
        require_control_output_header(own,len(current.raw),(current.manifest['groups']['definitions/facts']['count'],current.manifest['groups']['definitions/label_requests'].get('count',0)))
        def source_rows(owner):
            return sorted((u for u in _rows(owner,'source_selections',start,end) if start<=u['source_offset']<end),key=lambda u:u['source_offset'])
        units=source_rows(current)
        if len(units)>32 or any(u['kind']!='instruction' for u in units):raise scopes.WiderAnalysisRequired('root body is not accepted instructions')
        fields,details=definitions.reduce(directory,before,command,parameters,source=source,
            identity='current_definition:'+current.revision,spans=spans,size=len(current.raw))
        if set(fields)!={'seeded_code_entrypoints'}:raise scopes.WiderAnalysisRequired('root reducer changed another definition family')
        after={**before,**fields}
        roles=scopes.seed_rows(current,start,end)
        if not roles:raise scopes.WiderAnalysisRequired('unknown typed boundary input')
        types=current._borrow_value('policy/custom_structs')
        views=current._borrow_value('policy/execution_views')
        canonical=(0,len(current.raw),current.manifest['header']['context']['load_address'])
        if len(views)>1 or any((r['source_start'],r['source_end'],r['base_addr'])!=canonical or r.get('runtime_view_provenance') not in (None,'configured') for r in views):
            raise scopes.WiderAnalysisRequired('selected control runtime scope is not canonical')
        for field in ('runtime_observation_views','runtime_data_ranges','memory_regions'):
            if 'policy/'+field in current.manifest['groups'] and current._borrow_value('policy/'+field):raise scopes.WiderAnalysisRequired('selected control runtime scope is not canonical')
        policy=lambda p:{'target_type':p['target_type'],'entry_register_seeds':roles,'custom_structs':types,
            'seeded_code_entrypoints':[r for r in p['seeded_code_entrypoints'] if (r.get('hunk') or 0)==0 and start<=r['addr']<end]}
        # The same selected typed source producer must reproduce every owned
        # operand/reference, including complete-empty reservations. A control
        # proof alone is never permission to retain guessed source output.
        from .source_definition_records import AcceptedRegionInput
        binding={k:current.manifest['header'][k] for k in ('member','input','context','backend_sha256')}
        # Reuse one selected source producer without lowering unrelated root
        # definitions into its policy. Global policy fingerprints remain a
        # separately measured Python/publication dependency, not native work.
        def source_policy(p):
            result=json.loads(dc.canonical(target_metadata_json_payload(TargetMetadata(target_type=p['target_type'],entry_register_seeds=()))))
            result.update(custom_structs=types,entry_register_seeds=roles,
                seeded_code_entrypoints=policy(p)['seeded_code_entrypoints'],
                seeded_code_labels=[r for r in p.get('seeded_code_labels',[]) if (r.get('hunk') or 0)==0 and start<=r['addr']<end])
            return result
        bp,ap=source_policy(before),source_policy(after)
        nominal=scopes.nominal_inputs(roles,start)
        region={'source_owner':binding['member'],'start':start,'end':end,'policy':bp}
        dll,_=_pin_decoder(binding['backend_sha256'])
        bundle=AcceptedRegionInput(binding,region,current.raw,units,bp,ap,nominal,nominal,[],[],view=current).solve(dll)
        source_output=bundle.canonical(current)
        if (source_output['instructions']!=[u['instruction_definition'] for u in units] or
            source_output['baseline_expressions']!=source_output['candidate_expressions'] or
            source_output['use_delta'] or source_output['removed_uses'] or
            bundle.native['baseline_dependencies']!=bundle.native['candidate_dependencies']):
            raise scopes.WiderAnalysisRequired('root input changes owned source or typed boundary observations')
        programs=bundle.native['canonical_programs']
        if any(programs[0][k]!=programs[1][k] for k in ('globals','instructions','symbols','uses')):
            raise scopes.WiderAnalysisRequired('root changes accepted native source claims')
        if any(current.manifest['groups'][symbols.GROUP]['chunks'].get(k)!=v for k,v in source_output['uses'].items()):
            raise scopes.WiderAnalysisRequired('root changes canonical reference slots')
        from . import definition_owned_program as primary
        primary_source=primary.present(current)
        expression_cells={}
        expressions=None if primary_source else current.manifest['groups']['source_globals/expressions']
        for unit in units:
            cell=f"field:00000000:{unit['source_offset']:08x}";descriptor=primary.source_site(current,0,unit['source_offset']) if primary_source else expressions['chunks'].get(cell)
            expression_cells[cell]=descriptor
            actual=(primary.site_expressions(current,descriptor) if primary_source else current._chunk('source_globals/expressions',descriptor)) if descriptor is not None else []
            expected_rows=[r for r in source_output['baseline_expressions'] if r['source_offset']==unit['source_offset']]
            if actual!=expected_rows:raise scopes.WiderAnalysisRequired('root has an unaccounted source expression producer')
        from .definition_region_storage import _model,_equal
        model=bundle.native['baseline_dependencies'];model_cells={}
        dependencies=current.manifest['groups'][primary.PROOFS] if primary_source else current.manifest['groups']['source_dependency_rows']
        for u in units:
            if primary_source:
                cell=primary.key(0,u['source_offset']);descriptor=dependencies['chunks'].get(cell)
                if descriptor is None and dependencies.get('complete') is not True:raise scopes.WiderAnalysisRequired('unknown source dependency contribution')
                model_cells[cell]=descriptor;actual=primary.observations(current,descriptor) if descriptor is not None else []
            else:
                prefix=f"00000000:{u['source_offset']:08x}:"
                actual=[]
                for occurrence in range(9):
                    cell=prefix+str(occurrence);descriptor=dependencies['chunks'].get(cell)
                    model_cells[cell]=descriptor
                    if occurrence==8 and descriptor is not None:raise scopes.WiderAnalysisRequired('unbounded observation contributions')
                    if descriptor is not None:actual.extend(current._chunk('source_dependency_rows',descriptor))
            if not _equal(_model(actual,start,end),[r for r in _model(model,start,end) if r['consumer']==u['source_offset']]):
                raise scopes.WiderAnalysisRequired('native boundary observations do not reproduce current source facts')
        a=project(current,spans,facts,policy(before),start,end,boundary=imported['native'])
        b=project(current,spans,facts,policy(after),start,end,boundary=imported['native'])
        owned=lambda r: start<=r['offset']<end and r['kind'] in (1,2)
        old=[r for r in facts if owned(r)]
        if Counter(map(dc.canonical,old))!=Counter(map(dc.canonical,a['facts'])):
            raise scopes.WiderAnalysisRequired('native preimage differs: typed/unknown incoming control needs broader imports')
        if a['work']['nodes']!=len(units) or b['work']['nodes']!=len(units):raise scopes.WiderAnalysisRequired('root changes reachability')
        name='definitions/facts';group=current.manifest['groups'][name]
        # Complete source-site replacement, not global ordinal surgery. IDs
        # belong to the canonical site/producer. Removing an old contribution
        # cannot renumber or read any unrelated source site.
        cells={};removed=[];old_count=new_count=0
        for offset in sorted({r['offset'] for r in a['facts']}|{r['offset'] for r in b['facts']}):
            cell=f'00000000:{offset:08x}';descriptor=group['chunks'].get(cell)
            rows=current._chunk(name,descriptor) if descriptor is not None else []
            before_rows=[r for r in a['facts'] if r['offset']==offset]
            if rows!=cc.control_site_rows(before_rows):raise scopes.WiderAnalysisRequired('control site has an unowned contribution')
            after_rows=[r for r in b['facts'] if r['offset']==offset]
            old_count+=len(rows);new_count+=len(after_rows)
            if after_rows:
                cells[cell]={**cc._put(current.store.root,cc.control_site_rows(after_rows)),
                    'start':offset,'end':max(offset+max(1,r.get('size',1)) for r in after_rows),'count':len(after_rows)}
            else:removed.append(cell)
        count=group['count']-old_count+new_count
        changes={name:{**group,'count':count,'chunks':group['chunks'].changed(cells,removed)}}
        changes['definitions/output_ownership']=cc._group(current.store.root,['definitions','output_ownership'],{**own,'facts':count})
        changes['policy/seeded_code_entrypoints']=cc._group(current.store.root,['policy','seeded_code_entrypoints'],after['seeded_code_entrypoints'])
        sg=current.manifest['groups'][symbols.GROUP]
        from . import definition_policy_records as policies
        header=symbols.policy_header(sg['header'],{k:v for k,v in fields.items() if k not in policies.FAMILIES}) if policies.require(current) else symbols.policy_header(sg['header'],fields)
        if policies.require(current):header=policies.changed_header(header,changes)
        changes[symbols.GROUP]={**sg,'header':header}
        if 'source_dependencies' in current.manifest['groups']:
            diagnostic=dict(current._borrow_value('source_dependencies'))
            diagnostic.update(policy_sha256=None,component_bound=True,
                scope_epoch_identity=dc.sha(dc.canonical(current.manifest['groups']['source_scope_epoch'])))
            changes['source_dependencies']=cc._group(current.store.root,['source_dependencies'],diagnostic)
        expected={**scoped.expected,'policy/seeded_code_entrypoints':current.manifest['groups']['policy/seeded_code_entrypoints'],
                  key:current.manifest['groups'][key],symbols.GROUP:sg,
                  **{n:current.manifest['groups'].get(n) for n in ('definitions/output_ownership','policy/entry_register_seeds','policy/custom_structs','policy/execution_views','policy/runtime_observation_views','policy/runtime_data_ranges','policy/memory_regions','source_scope_epoch','source_dependencies','definitions/label_requests','definitions/labels','definitions/relative_dispatches','source_globals/runtime_aliases')}}
        # No assertion that old whole-control permissions have been refreshed.
        # They become stale under changed fact roots and may be re-proved on use.
        selected_spans={f'00000000:{r["offset"]:08x}':current.manifest['groups']['definitions/spans']['chunks'][f'00000000:{r["offset"]:08x}'] for r in spans}
        def guard(_base,live):
            LOADED_SOURCE.require_current()
            if live.manifest['header']!=current.manifest['header']:raise cc.DefinitionDependencyConflict(['selected control owner'])
            if any(live.manifest['groups'].get(n)!=d for n,d in expected.items()):raise cc.DefinitionDependencyConflict(['selected control imports/source'])
            if any(live.manifest['groups'][primary.PROOFS if primary_source else 'source_dependency_rows']['chunks'].get(k)!=v for k,v in model_cells.items()):raise cc.DefinitionDependencyConflict(['selected observations'])
            if primary_source:primary.verify_sites(live,expression_cells)
            elif any(live.manifest['groups']['source_globals/expressions']['chunks'].get(k)!=v for k,v in expression_cells.items()):raise cc.DefinitionDependencyConflict(['selected expressions'])
            if require_boundary(live,boundary,start,end,authenticate=False)!=imported:raise cc.DefinitionDependencyConflict(['control boundary'])
            if any(live.manifest['groups']['definitions/facts']['chunks'].get(k)!=group['chunks'].get(k) for k in cells.keys()|set(removed)):raise cc.DefinitionDependencyConflict(['owned control sites'])
            if any(live.manifest['groups']['definitions/spans']['chunks'].get(k)!=v for k,v in selected_spans.items()):raise cc.DefinitionDependencyConflict(['selected spans'])
            if source_rows(live)!=units:raise cc.DefinitionDependencyConflict(['selected source output'])
        guard.publication_inputs=('selected-native-control-v1',start,end,a,b,expected,units,model_cells,expression_cells)
        proof=symbols._SelectedSourceProof(current,changes,expected,guard)
        materialized=sum(read['rows'] for (family,_),read in objects.row_reads.items()
            if family in ('source_selections',primary.GROUP) or family.startswith('definitions/') and family!='definitions/output_ownership')
        profile={'scope':'selected_native_control','owned_output':{'scope':'certified-region','region':{'start':start,'end':end},
                    'before':a['ownership'],'after':b['ownership'],'source':'complete unchanged accepted leaf; authored label and source slots retained',
                    'label_requests':'unchanged; both native contributions complete-empty','source_capture':source_output['native_capture_work']},
                 'ordinary_work':{'whole_owner_document_materialized':False,'materialized_definition_rows':materialized,
                    'native_input_fact_rows':len(facts),'native_input_span_rows':len(spans),
                    'packed_fact_bytes':2*len(facts)*C.sizeof(dc.Fact),'packed_span_bytes':2*len(spans)*C.sizeof(dc.Span),
                    'staged_fact_rows':new_count,
                    'staged_fact_json_bytes':sum(d['size'] for d in cells.values()),
                    'source_selections_replanned':0,'source_selections_preserved':len(units),
                    'affected_nodes':len(units),'native_work':[a['work'],b['work']],'source_native_work':{k:v for k,v in bundle.native.items() if k in ('nodes','visits','native_allocator','serialized_output_bytes','policy_serialized_bytes','borrowed_ffi_bytes','source_import_ffi_bytes')}, 'outside_queue_items':a['work']['outside_queue_items']+b['work']['outside_queue_items'],
                    'metadata_limit':'global root-policy/type bindings and index ancestors remain measured separately', 'boundary_import':'authenticated accepted entry phase; unknown values', 'boundary_auth_objects':sum(len(r) for r in imported['reads'].values()), 'boundary_auth_bytes':sum(d['size'] for r in imported['reads'].values() for d in r.values())},
                 'proof_permissions':'prior whole-control proofs are not refreshed', 'control_work':{'admitted':0,'retracted':0}}
        pending.update(reconciliation=profile,scope=profile['scope'])
        changed=cc.ScopedComponentUpdate(current,changes,expected,objects=objects,reconcile=guard,_source_proof=proof).commit()
        changed.intent_details=[details];pending.update(outcome='accepted',result_revision=changed.revision,seconds=time.perf_counter()-began,
            reconciled_components=changed.commit_profile['reconciled_components'])
        return changed
