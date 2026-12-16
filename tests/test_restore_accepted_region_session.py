"""One accepted program must support the existing producer/outside-reader session."""
import copy
from unittest.mock import patch
import pytest
from amiga_reversing.tools import definition_components as cc,source_symbol_program as symbols,definition_checkpoint as dc
from tests.restore_workflow.fixture import ROOT,project_fixture,real_server,fresh_server
from tests.restore_workflow.cases import mutate,undo,source,clean_reopen_agreement
from tests.test_restore_caller_session import shared_storage_subsystem,MemberSession,normal_current


def test_canonical_region_input_change_retracts_and_rejoins_outside_reader(tmp_path):
    from amiga_reversing.disasm.manual_action_catalog import target_catalog_manual_payload
    text,metadata,start,_=shared_storage_subsystem(0,0,cyclic=True,outside=True,call_first=True)
    for entity in metadata['seeded_entities']:
        if 'data_unit' in entity:entity['unit']=entity.pop('data_unit')
    # The reused assembly explicitly owns these prefix data/code extents. Admit
    # them as such, rather than asking canonical capture to interpret raw tails.
    for lo,hi,unit,name in ((30,38,'word','records'),(42,46,'pointer','receiver')):
        metadata['seeded_entities'].append({'hunk':0,'addr':lo,'end':hi,'name':name,
            'subtype':'pointer_table' if unit=='pointer' else 'raw','unit':unit,'type':'data',
            'seed_origin':'manual_analysis','review_status':'seeded','citation':'Exact pre-existing public assembly extent.'})
    metadata['seeded_code_entrypoints'].append({'hunk':0,'addr':38,'name':'candidate',
        'seed_origin':'manual_analysis','review_status':'seeded','citation':'Exact public assembly entry.'})
    metadata['seeded_entities'].sort(key=lambda r:r['addr'])
    path=tmp_path/'accepted_region.s';path.write_text(text)
    with project_fixture(source_path=path,metadata_fields=metadata) as f,real_server() as origin:
        c=MemberSession(origin,f);c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2')
        old=normal_current(f);doc=old.document()
        try:captured=symbols.capture(doc)
        except ValueError as error:
            error.add_note(str([(u['source_offset'],u['kind'],u.get('selected_owner')) for u in doc['source_selections'] if u['kind']!='instruction']))
            raise
        current=cc.import_current(old.store,captured,old.original,expected_parent=old.revision)
        base=current.revision;before=source(c)
        assert current._borrow_value('source_routine_boundaries/'+f'{start:08x}').get('region_storage')
        for offset in (start+26,start+44):assert 'Pair_second(a2)' in str(c.call('inspect',source_offset=offset))
        _,payload=target_catalog_manual_payload('target.code.register_seed.add',{'hunk':0,'addr':start,'register':'A1','struct_name':'Pair'})
        def forbidden(*a,**kw):raise AssertionError('local region transaction materialized a whole owner')
        from amiga_reversing.tools import definition_routine_inputs as routines
        with patch.object(cc.CurrentDefinitions,'document',forbidden),patch.object(symbols,'project',forbidden),patch.object(routines,'_units',forbidden),patch.object(symbols,'_selected_native',forbidden):
            removed=mutate(c,'target.code.register_seed.remove',{'register_seed_id':payload['register_seed']['register_seed_id']})
        for offset in (start+26,start+44):assert 'Pair_second(a2)' not in str(c.call('inspect',source_offset=offset))
        with fresh_server() as (server,_):
            other=MemberSession(server,f)
            assert other.ready()['revision']==removed['revision']
            assert 'Pair_second(a2)' not in str(other.call('inspect',source_offset=start+44))
        clean_reopen_agreement(c,dependency_kinds=(9,10,11,12,13,15))
        restored=mutate(c,'target.code.register_seed.add',{'hunk':0,'addr':start,'register':'A1','struct_name':'Pair'})
        for offset in (start+26,start+44):assert 'Pair_second(a2)' in str(c.call('inspect',source_offset=offset))
        undo(c,restored['action']);undo(c,removed['action'])
        assert c.ready()['revision']==base and source(c)==before


async def live_region_session(origin,f,start,base,remove):
    import asyncio,time
    from threading import Event
    from tests.restore_workflow.persistent_session import connected,request
    from tests.restore_workflow.scope import measured,set_phase
    from amiga_reversing.tools import definition_type_scopes as scopes,definition_resources as resources
    requests=[];entered,release=Event(),Event();calls=[];native=scopes.region_bundle
    def gate(*a,**kw):
        if a[1][0]['source_offset']==start and not calls:
            calls.append(1);entered.set();assert release.wait(30)
        return native(*a,**kw)
    async with connected(origin,normal_cli=True) as (session,startup):
        async def call(op,**kw):return await request(session,requests,'restoration_'+op,{'project':f['target'],**({'member_id':'main'} if 'media_paths' in f else {}),**kw})
        async def finish(value):
            if not value.get('pending'):return value
            state=await call('state',state_scope='job',job_id=value['job']['job_id'],wait_seconds=10)
            assert state['current_evidence'] is False and state['job']['status']=='completed',state['job'].get('error',state)
            assert state['job']['discarded_work']==state['job']['retried_work']==0
            return {**state['job']['result'],'reconciliation':state['job'].get('reconciliation')}
        async def edit(revision,command,params,offset,*,kind=None):
            row=await call('inspect',expected_revision=revision,source_offset=offset,**({'row_kind':kind} if kind else {}))
            context=(row.get('target_context',{'kind':'target'}) if command.startswith('target.') else row['commands']['context'])
            if command=='label.rename':context=next(r for r in row['commands']['commands'] if r['command_id']==command)['target_context']
            return await call('interpret',expected_revision=revision,command_id=command,context=context,parameters=params,
                question='Interpret this admitted public region?',reason='Complete source-site, imported type and region contribution contract.',
                source_evidence_status='analysis_proven',source_evidence_refs=[row['locator']['row_key']])
        memory_before=resources.memory_status();set_phase('accepted_region_remove');began=time.perf_counter()
        with measured(read_sets=True,allocation_counts=True) as work,patch.object(scopes,'region_bundle',gate):
            pending=await edit(base,'target.code.register_seed.remove',remove,start)
            assert await asyncio.to_thread(entered.wait,30)
            try:
                view=await call('inspect',expected_revision=base,source_offset=start+44)
                assert 'Pair_second(a2)' in str(view) and not release.is_set()
                note=await finish(await edit(base,'comment.edit',{'text':'Independent live region note.'},start+44))
                assert not release.is_set()
            finally:release.set()
            removed=await finish(pending)
        removed_seconds=time.perf_counter()-began;memory_after=resources.memory_status()
        assert len(calls)==1
        view=await call('inspect',expected_revision=removed['revision'],source_offset=start+44)
        assert 'Pair_second(a2)' not in str(view) and 'Independent live region note.' in str(view)
        renamed=await finish(await edit(removed['revision'],'label.rename',{'name':'renamed_helper'},24,kind='label'))
        assert 'renamed_helper' in str(await call('inspect',expected_revision=renamed['revision'],source_offset=14))
        rejoined=await finish(await edit(renamed['revision'],'target.code.register_seed.add',{'hunk':0,'addr':start,'register':'A1','struct_name':'Pair'},start))
        for offset in (start+26,start+44):assert 'Pair_second(a2)' in str(await call('inspect',expected_revision=rejoined['revision'],source_offset=offset))
        # A second genuinely overlapping semantic save may finish while the
        # original is gated, but the original must then refuse explicitly.
        entered.clear();release.clear();calls.clear()
        with patch.object(scopes,'region_bundle',gate):
            stale=await edit(rejoined['revision'],'target.code.register_seed.remove',remove,start)
            assert await asyncio.to_thread(entered.wait,30)
            try:
                competing=await finish(await edit(rejoined['revision'],'target.code.register_seed.remove',remove,start))
                assert not release.is_set()
            finally:release.set()
            conflict=await call('state',state_scope='job',job_id=stale['job']['job_id'],wait_seconds=10)
            assert conflict['job']['status']=='failed' and conflict['job']['outcome']=='conflict',conflict['job']
            assert conflict['job']['discarded_work']==1 and conflict['job']['retried_work']==0
        assert (await call('rollback',expected_revision=competing['revision'],action_id=competing['action']['action_id']))['revision']==rejoined['revision']
        # Caller invokes untimed clean oracle at the final state, then reverses
        # these exact accepted transactions after fresh reopen.
        return {'startup_seconds':startup,'remove_seconds':removed_seconds,'memory_before':memory_before,'memory_after':memory_after,
            'work':work,'requests':len(requests),'conflict':conflict['job'],'note':note,'removed':removed,'renamed':renamed,'rejoined':rejoined}


@pytest.mark.parametrize('extra,storage',[(0,0),(64,0),(0,64)])
def test_normal_live_accepted_region_work_is_bounded(tmp_path,extra,storage,record_property):
    import asyncio,json,os
    from pathlib import Path
    from amiga_reversing.disasm.manual_action_catalog import target_catalog_manual_payload
    text,metadata,start,_=shared_storage_subsystem(extra,storage,cyclic=True,outside=True,call_first=True)
    for e in metadata['seeded_entities']:
        if 'data_unit' in e:e['unit']=e.pop('data_unit')
    for lo,hi,unit,name in ((30,38,'word','records'),(42,46,'pointer','receiver')):
        metadata['seeded_entities'].append({'hunk':0,'addr':lo,'end':hi,'name':name,'unit':unit,'type':'data',
            'subtype':'pointer_table' if unit=='pointer' else 'raw','seed_origin':'manual_analysis','review_status':'seeded','citation':'Existing exact public assembly extent.'})
    metadata['seeded_code_entrypoints'].append({'hunk':0,'addr':38,'name':'candidate','seed_origin':'manual_analysis','review_status':'seeded','citation':'Existing public entry.'})
    metadata['seeded_entities'].sort(key=lambda r:r['addr'])
    path=tmp_path/'live_region.s';path.write_text(text)
    with project_fixture(source_path=path,metadata_fields=metadata) as f,real_server() as origin:
        c=MemberSession(origin,f);c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2')
        old=normal_current(f);current=cc.import_current(old.store,symbols.capture(old.document()),old.original,expected_parent=old.revision)
        base=current.revision;before=source(c)
        _,payload=target_catalog_manual_payload('target.code.register_seed.add',{'hunk':0,'addr':start,'register':'A1','struct_name':'Pair'})
        result=asyncio.run(live_region_session(origin,f,start,base,{'register_seed_id':payload['register_seed']['register_seed_id']}))
        profile=result['removed']['commit_profile'];assert profile['reconciled_components']>0
        ordinary=result['removed']['reconciliation']['ordinary_work']
        assert ordinary['affected_region_nodes']==ordinary['affected_definition_rows']==14
        assert ordinary['unrelated_region_nodes']==ordinary['unrelated_definition_rows']==0
        assert ordinary['whole_owner_document_materialized'] is False
        assert ordinary['native_lookup_extent_bytes']==0
        assert ordinary['native_allocation_instrumentation']
        # Fixed 11-node writer plus3-node outside reader, four complete native
        # canonical captures and six nominal imports per output. These are the
        # frozen affected-set counts, not a budget scaled by unrelated code.
        assert ordinary['native_allocation_calls']<=448
        assert ordinary['native_allocation_requested_bytes']<4_109_331
        assert ordinary['copied_definition_bytes']<60_000
        assert len(ordinary['canonical_capture_work'])==4
        assert all(r['arrays']==6 and r['native_handoff'] is True and r['borrowed_ffi_bytes']==0 and r['serialized_output_bytes']>0 for r in ordinary['canonical_capture_work'])
        assert all(r['named_output_repack_bytes']==0 and r['projected_definition_buffer_bytes']>0 for r in ordinary['native_work'])
        for row in ordinary['native_work']:
            assert row['original_copy_bytes']==0 and row['borrowed_ffi_bytes']>0
            assert row['node_state_live_bytes']<=row['node_state_capacity_bytes']
        assert sum(r['nodes'] for r in ordinary['native_work'])==14
        workers=[v for k,v in result['work'].items() if k.endswith(':semantic_job')]
        assert len(workers)==1 and workers[0]['native_allocation_counting_qualified']==1
        assert workers[0]['native_allocation_calls']<=448
        assert workers[0]['native_allocation_requested_bytes']<4_109_331


        # Every requested owner, converged output, source and reference agrees
        # with independent full same-engine analysis; comparisons are untimed.
        clean_reopen_agreement(c,dependency_kinds=(9,10,11,12,13,15))
        if extra==storage==0 and os.environ.get('RESTORE_ACCEPTED_REGION_VERIFY')=='1':
            from tests.restore_workflow.cases import independent_rebuild
            result['frozen_bytes']=independent_rebuild(c,review=False)
        with fresh_server() as (server,_):
            fresh=MemberSession(server,f)
            assert fresh.ready()['revision']==result['rejoined']['revision']
            for name in ('rejoined','renamed','removed','note'):undo(fresh,result[name]['action'])
            assert fresh.ready()['revision']==base and source(fresh)==before
        result.update(extra=extra,storage=storage,exact_inverse=True,clean_oracle=True)
        if dest:=os.environ.get('RESTORE_ACCEPTED_REGION_RECEIPTS'):
            p=Path(dest);p.mkdir(parents=True,exist_ok=True);(p/f'{extra}-{storage}.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
        record_property('accepted_region_session',result)


@pytest.mark.parametrize('damage',['source-site','contribution'])
def test_owned_region_bundle_omission_refuses_before_publication(tmp_path,damage):
    from amiga_reversing.tools import definition_type_scopes as scopes,source_definition_records as sr
    binding={'member':'owner','input':{'sha256':'a'*64,'size':4},'backend_sha256':'b'*64,'context':{}}
    region={'source_owner':'owner','start':0,'end':4}
    units=[{'section_index':0,'source_offset':0,'source_size':4}]
    native={'instructions':[] if damage=='source-site' else units,
            'storage':{'complete':damage!='contribution'}}
    with pytest.raises(ValueError,match='incomplete region'):
        sr.AcceptedRegionResult(binding,region,units,native,[],[{'state':'unknown'}])


def test_stable_expression_binding_refuses_omitted_or_foreign_owner():
    from amiga_reversing.tools import source_definition_records as sr
    group={'header':{'schema':symbols.SCHEMA,'owner':'other','namespace':'source-global','policy_binding':{}}}
    with pytest.raises(ValueError,match='owner/namespace/schema'):symbols.require_header(group)
    # The full resolver checks stable source IDs before constructing native
    # use arrays; an omitted expression owner cannot become another ordinal.
    document={'symbol_program':{'schema':symbols.SCHEMA,'owner':'self','namespace':'source-global',
        'symbols':[],'uses':[{'kind':1,'row':9,'symbol':0,'field':0,'operand':0}],'policy_binding':{}},'expressions':[]}
    with pytest.raises(ValueError,match='omitted accepted expression owner'):
        symbols.resolve(None,sr.Globals(),[],document)


def test_previous_source_form_requires_explicit_admission_and_keeps_exact_output(tmp_path,monkeypatch):
    from tests.test_current_rename_mixed_universe import mixed_owner
    from amiga_reversing.tools import definition_type_scopes as scopes
    with mixed_owner(tmp_path) as (c,f,original,document,base,before):
        old=cc.import_current(original.store,symbols.project(document,schema=symbols.PREVIOUS_SCHEMA),original.original,expected_parent=base)
        assert source(c)==before and c.ready()['revision']==old.revision
        c.call('inspect',source_offset=0,expected_revision=old.revision)
        assert c.ready()['revision']==old.revision # Reading never upgrades/rebinds.
        capture=scopes.capture;solves=[]
        def derive(*a,**kw):solves.append(True);return capture(*a,**kw)
        def forbidden(*a,**kw):raise AssertionError('encoding migration ran whole-member discovery/history')
        with patch.object(scopes,'capture',derive),patch.object(dc,'migrate',forbidden),patch.object(dc,'reconcile_artifact',forbidden):
            admitted=cc.import_current(old.store,symbols.capture(symbols.resolved(old.document())),old.original,expected_parent=old.revision)
        assert solves and admitted.manifest['groups'][symbols.GROUP]['header']['schema']==symbols.SCHEMA
        assert source(c)==before
        # The old immutable subject is still readable; it was not overwritten.
        assert old.store.path(old.revision).exists() and symbols.resolved(old.document())['source_selections']
        with fresh_server() as (origin,_):
            reopened=MemberSession(origin,f)
            assert reopened.ready()['revision']==admitted.revision and source(reopened)==before
        # Canonical delta compatibility is not silently awarded by ignoring
        # the changed representation; its existing unsupported query refuses.
        from tests.restore_workflow.cases import OperationRefusal
        with pytest.raises(OperationRefusal,match='not yet qualified|schema|migration'):
            c.call('query',kind='source_diff',base_revision=old.revision,revision=admitted.revision)


@pytest.mark.parametrize('nodes',[14,128])
def test_native_region_handoff_matches_existing_capture_at_broader_scope(tmp_path,nodes,record_property):
    """Compare the removed round trip as an untimed oracle, not a normal lane."""
    import ctypes as C,time
    from amiga_reversing.tools import definition_type_scopes as scopes,source_definition_records as sr
    from amiga_reversing.tools.definition_revisions import _pin_decoder
    from tests.restore_workflow.fixture import nominal_pair_metadata
    path=tmp_path/'broader.s';path.write_text(' SECTION code,code\n ORG $1000\nfixture_entry:\n'+(' move.w 2(a0),d0\n'*(nodes-1))+' rts\n')
    with project_fixture(source_path=path,metadata_fields=nominal_pair_metadata()) as f,real_server() as origin:
        c=MemberSession(origin,f);c.call('state',migrate_current_definitions=True)
        current=normal_current(f);doc=current.document();dll,_=_pin_decoder(doc['backend_sha256'])
        units=[u for u in doc['source_selections'] if u['kind']=='instruction'];assert len(units)==nodes
        policy=doc['policy'];roles=[{'register':'A0','struct_name':'Pair'}]
        binding={k:doc[k] for k in ('member','input','context','backend_sha256')}
        imports={**doc['source_globals'],'expressions':[]};g,keep=sr.borrow_source_globals(imports)
        defs=(sr.Instruction*len(units))(*(sr.instruction(u['instruction_definition']) for u in units))
        before=scopes.native_allocation_snapshot(dll);began=time.perf_counter()
        named=scopes.region_bundle(current.raw,units,policy,policy,roles,[],[],[],dll,doc['context']['load_address'],definitions=defs)
        expected=[symbols._selected_native({**named[stage+'_globals'],'declarations':imports['declarations'],'labels':imports['labels']},
            units if stage=='baseline' else named['instructions'],dll,binding=binding,definitions=defs if stage=='baseline' else None)
            for stage in ('baseline','candidate')]
        prior_seconds=time.perf_counter()-began;after=scopes.native_allocation_snapshot(dll)
        first=scopes.native_allocation_snapshot(dll);began=time.perf_counter()
        direct=scopes.region_bundle(current.raw,units,policy,policy,roles,[],[],[],dll,doc['context']['load_address'],definitions=defs,source_imports=g)
        direct_seconds=time.perf_counter()-began;last=scopes.native_allocation_snapshot(dll)
        strip=lambda program:{k:v for k,v in program.items() if k!='work'}
        assert [strip(p) for p in direct['canonical_programs']]==[strip(p) for p in expected]
        assert direct['storage']==named['storage']
        for key in ('visits','nodes','typed_state_copy_bytes','node_state_capacity_bytes','node_state_live_bytes'):
            assert direct[key]==named[key]
        assert direct['named_output_repack_bytes']==0 and direct['projected_definition_buffer_bytes']==nodes*C.sizeof(sr.Instruction)
        assert last.calls-first.calls<after.calls-before.calls
        # Larger scopes may spend more on the one contiguous result buffer;
        # measured absolute requests and stage clocks are kept, not inferred.
        row={'nodes':nodes,'prior':{'calls':after.calls-before.calls,'requested_bytes':after.requested_bytes-before.requested_bytes,'seconds':prior_seconds},
             'direct':{'calls':last.calls-first.calls,'requested_bytes':last.requested_bytes-first.requested_bytes,'seconds':direct_seconds},
             'owned':{k:direct[k] for k in ('graph_arena_owned_bytes','lookup_arena_owned_bytes','node_state_capacity_bytes','node_state_live_bytes','projected_definition_buffer_bytes','typed_state_copy_bytes')},
             'exact_capture_parity':True,'native_peak':'not measured; capacities are not summed as peak'}
        record_property('region_handoff_comparison',row)
        empty,empty_keep=sr.borrow_source_globals({'expressions':[],'declarations':[],'labels':[]})
        with pytest.raises(scopes.WiderAnalysisRequired):
            scopes.region_bundle(current.raw,units,policy,policy,roles,[],[],[],dll,doc['context']['load_address'],definitions=defs,source_imports=empty)


def region_total_work_violations(samples):
    """Separate architectural red gate; native boundedness cannot mask it."""
    workers=[]
    for sample in samples:
        rows=[v for k,v in sample['work'].items() if k.endswith(':semantic_job')]
        if len(rows)!=1 or rows[0].get('native_allocation_counting_qualified')!=1:
            return ['missing complete worker instrumentation']
        workers.append(rows[0])
    keys=('object_hash_bytes','object_json_bytes_parsed','index_node_lookups')
    missing=[k for k in keys if any(k not in row for row in workers)]
    if missing:return ['missing work counters: '+','.join(missing)]
    return [k for k in keys if len({row[k] for row in workers})!=1]


def test_total_work_red_control_detects_growth_and_missing_instrumentation():
    def sample(hash_bytes,parsed_bytes,visits):
        return {'work':{'gate:semantic_job':{'native_allocation_counting_qualified':1,
            'object_hash_bytes':hash_bytes,'object_json_bytes_parsed':parsed_bytes,
            'index_node_lookups':visits}}}
    a=sample(100,100,2)
    assert region_total_work_violations([a,a])==[]
    assert set(region_total_work_violations([a,sample(101,102,3)]))=={
        'object_hash_bytes','object_json_bytes_parsed','index_node_lookups'}
    assert region_total_work_violations([{'work':{}}])==['missing complete worker instrumentation']
