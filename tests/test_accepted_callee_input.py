"""The measured caller consumes its actual native admission effect, not purity."""
import copy
import json
import pytest
from amiga_reversing.tools import definition_call_boundaries as calls,definition_type_scopes as scopes,definition_checkpoint as dc
from tests.test_restoration_owner_composition import subject


def test_actual_callee_inputs_feed_the_same_selected_transfer(subject,record_property):
    fixture,source,base,a,b,clean=subject
    admitted=calls.AcceptedCallImport(base,24)
    native=admitted.records[24]['native']
    assert native['complete'] and native['configured_summary_id'] is None
    assert [(r['offset'],r['size']) for r in native['code']]==[(24,4),(28,2)]
    effects=native['contract']['effects']
    assert effects['memory']=={'state':'explicit','effects':[]}
    assert effects['escapes']=={'state':'explicit','escapes':[]}
    assert any(r['location']['register']=='D1' and r['effect']=='clobbered' for r in effects['registers']['locations'])
    assert any(r['location']['register']=='A0' and r['effect']=='preserved' for r in effects['registers']['locations'])
    # Same original binding/callee and negative lookup survive another owner's
    # accepted definition. No digest or observation is refreshed.
    assert admitted.require_current(a).identity==admitted.identity
    units=[u for u in base['source_selections'] if u['kind']=='instruction' and u['source_offset']<24]
    head=[u for u in base['source_selections'] if u['kind']=='instruction' and u['source_offset']==24]
    with pytest.raises(scopes.WiderAnalysisRequired):
        scopes.region_bundle(fixture['original'].read_bytes(),units,base['policy'],a['policy'],[],[],[],[],
            dc.cb._platform_file_dll(dc.ROOT),4096,call_targets=head)
    result=scopes.region_bundle(fixture['original'].read_bytes(),units,admitted.policy(base['policy']),admitted.policy(a['policy']),
        [],[],[],[],dc.cb._platform_file_dll(dc.ROOT),4096,call_targets=head)
    assert result['nodes']==7 and result['visits']>0 and result['storage']['complete'] is True
    assert result['baseline_globals']['expressions']==[]
    assert result['candidate_globals']['expressions']==[r for r in a['source_globals']['expressions']
        if r.get('source_offset')==20]
    record_property('accepted_callee_input',{'entry':24,'native':native,'nodes':result['nodes'],'visits':result['visits'],
        'actual_effect_reused':True,'same_transfer':True,'ordinary_binding_work_gate':'still red; helper entry/body/control publication not integrated'})


@pytest.mark.parametrize('change',['missing','wrong_owner','stale_engine','omitted_code','code_kind','code_cpu','declared','unknown'])
def test_callee_import_fails_closed_on_actual_inputs(subject,change):
    _,_,base,*_=subject;doc=copy.deepcopy(base)
    row=next(r for r in doc['source_dependencies']['rows'] if r['kind']==16)
    wrapper=json.loads(row['semantic_inputs_json'])
    if change=='missing':doc['source_dependencies']['rows'].remove(row)
    elif change=='wrong_owner':wrapper['binding']['member']='another_owner'
    elif change=='stale_engine':wrapper['binding']['backend_sha256']='0'*64
    elif change=='omitted_code':wrapper['native']['code'].pop()
    elif change=='code_kind':next(u for u in doc['source_selections'] if u['source_offset']==28)['kind']='bytes'
    elif change=='code_cpu':next(u for u in doc['source_selections'] if u['source_offset']==28)['instruction_definition']['target_cpu']=1
    elif change=='declared':doc['policy']['function_summaries']=[{'callable_kind':'direct','entry_offset':24}]
    else:wrapper['native']['complete']=False
    if change!='missing':row['semantic_inputs_json']=dc.canonical(wrapper).decode()
    with pytest.raises(ValueError):calls.AcceptedCallImport(doc,24)


def test_normal_saved_definition_is_shared_region_input(tmp_path,record_property):
    from unittest.mock import patch
    from tests.test_restore_semantic_composition import subsystem
    from tests.restore_workflow.fixture import real_server,ROOT
    from tests.restore_workflow.run import Session
    from tests.restore_workflow.concurrency import prepare_owner_jobs
    from amiga_reversing.disasm import restoration_current as normal
    from amiga_reversing.tools import definition_components as cc,definition_region_storage as regions
    with subsystem(tmp_path) as f,real_server() as origin:
        client=Session(origin,f);client.call('state',migrate_current_definitions=True);prepare_owner_jobs(client)
        current=normal.open_current(f['root'],project_root=ROOT)
        # Only admission/reference setup uses the portable full projection.
        document=current.document()
        from amiga_reversing.disasm.binary_source import resolve_target_binary_source
        fixture_source=resolve_target_binary_source(f['root'],ROOT)
        from amiga_reversing.disasm import restoration_owner_definitions as owners
        candidate=owners.apply(document,f['root'],fixture_source,'target.data_block.element.set',
            {'layout_id':'pairs','offset':0,'width':8,'kind':'array','array_count':2,'array_stride':4,
             'binding_kind':'custom_struct','type_id':'Pair'},intent_identity='current_definition:'+current.revision)
        imported=calls.AcceptedCallImport(current,24)
        helper_input=next(r for r in document['source_dependencies']['rows']
            if r['kind']==11 and r['consumer']==24 and r['register_index']==0)
        helper_root=next(r for r in document['source_dependencies']['rows']
            if r['kind']==10 and r['consumer']==24)
        assert helper_root['has_source_root'] and helper_root['target']==30
        assert helper_input['result_name'] is None and not helper_input['has_source_root']
        # An affine address base (kind 10) is not the typed value's concrete
        # pointee (kind 11). The entry import must preserve this distinction.
        units=regions.selected_units(current,0,24)
        region={'start':0,'end':24,'source_owner':document['member'],'policy':document['policy'],
            'native_call_inputs':{'24':imported.identity}}
        def forbidden(*a,**kw):raise AssertionError('selected callee import hydrated an owner')
        with patch.object(cc.CurrentDefinitions,'document',forbidden):
            try:
                result=regions.evaluate(current.manifest['header'],current.raw,region,units,document['policy'],candidate['policy'],
                    [],[],[],[],dc.cb._platform_file_dll(ROOT),accepted_subject=current)
            except Exception as error:
                error.add_note(repr([r for r in document['source_dependencies']['rows'] if r['kind']==17]))
                raise
        assert result.native['nodes']==7 and result.call_inputs[0].identity==imported.identity
        assert any(r['expression']=='Pair_first' for r in result.native['candidate_globals']['expressions'])
        uses=[r for r in result.native['candidate_dependencies'] if r['kind']==17]
        assert len(uses)==1 and uses[0]['resolved_type']==1 and uses[0]['target']==24
        # This is not permission to commit only the caller while keeping its
        # changed data-owner/body and required label stale.
        with pytest.raises(ValueError,match='authenticated source preimage'):
            result.source_generations(current)
        # Even a usable ordinary declared transfer cannot conceal an omitted
        # persisted call use. This is checked against actual native output,
        # not inferred from an empty list returned by the cold reader.
        from amiga_reversing.tools import source_definition_records as sr
        read=sr.dependency_rows_at
        def missing_use(*args):return [r for r in read(*args) if r['kind']!=17]
        with patch.object(sr,'dependency_rows_at',missing_use),patch.object(cc.CurrentDefinitions,'document',forbidden):
            with pytest.raises(scopes.WiderAnalysisRequired,match='call-use contribution is missing or changed'):
                regions.evaluate(current.manifest['header'],current.raw,{**region,'native_call_inputs':{}},units,
                    imported.policy(document['policy']),imported.policy(candidate['policy']),
                    [],[],[],[],dc.cb._platform_file_dll(ROOT),accepted_subject=current)
        # A consumed immutable object is still authenticated, rather than
        # trusted just because this operation previously read its identity.
        group=current.manifest['groups']['source_dependency_rows']
        descriptor=next(d for k,d in group['chunks'].prefix_items('00000000:00000018:')
            if any(r['kind']==16 for r in current._chunk('source_dependency_rows',d)))
        path=current.store.root/'objects'/(descriptor['sha256']+'.json');original=path.read_bytes()
        damaged=original.replace(b'accepted-call-definition-v1',b'Accepted-call-definition-v1')
        assert damaged!=original and len(damaged)==len(original)
        mode=path.stat().st_mode
        try:
            path.chmod(0o600);path.write_bytes(damaged)
            with cc.object_access(current.store.root) as objects:
                imported.require_current(current)  # Borrowed parsed input is registered too.
                assert descriptor['sha256'] in objects.consumed
                with pytest.raises(ValueError):objects.bind_publication(current.store.root)
        finally:
            path.write_bytes(original);path.chmod(mode)
        assert imported.require_current(current).identity==imported.identity
        # The ordinary writer still owns the complete transaction: until the
        # helper's entry + data/control outputs are regional, it must use its
        # complete native generation, never publish the partial caller above.
        from tests.restore_workflow.cases import mutate,source,undo
        from tests.restore_workflow.fixture import fresh_server
        base_revision=client.ready()['revision'];before=source(client)
        saved=mutate(client,'target.data_block.element.set',{'layout_id':'pairs','offset':0,'width':8,
            'kind':'array','array_count':2,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'})
        after=normal.open_current(f['root'],project_root=ROOT)
        assert imported.require_current(after).identity==imported.identity
        output=after.document()
        changed_helper=next(r for r in output['source_dependencies']['rows']
            if r['kind']==11 and r['consumer']==24 and r['register_index']==0)
        assert changed_helper['result_name']=='Pair' and changed_helper['array_count']==2
        assert next(r for r in output['source_dependencies']['rows']
            if r['kind']==10 and r['consumer']==24)==helper_root
        assert next(u for u in output['source_selections'] if u['source_offset']==30)['kind']=='structured_data'
        assert any(r.get('source_offset',0)==0 and 'record_pairs' in r['expression']
                   for r in output['source_globals']['expressions'])
        assert len([r for r in output['source_dependencies']['rows'] if r['kind']==17 and r['consumer']==16])==1
        with fresh_server() as (other_origin,_):
            reopened=Session(other_origin,f)
            view=reopened.call('inspect',source_offset=24,expected_revision=saved['revision'])
            assert 'Pair_second(a0)' in view['instructions']['items'][0]['text']
            assert 'Pair_second' in str(reopened.call('query',kind='references',source_offset=24,
                direction='outgoing',expected_revision=saved['revision'])['items'])
            undo(reopened,saved['action'])
            assert reopened.ready()['revision']==base_revision and source(reopened)==before
        assert imported.require_current(normal.open_current(f['root'],project_root=ROOT)).identity==imported.identity
        record_property('normal_saved_callee_import',{'native_callee_code':list(imported.units),'caller_nodes':7,
            'whole_document_during_selected_solve':False,'actual_call_use_retained':True,'partial_publication_refused':True,
            'helper_before':helper_input,'helper_after':changed_helper,'affine_memory_root':helper_root,
            'complete_broad_save_reopen_inverse':True})


@pytest.mark.parametrize('subject',['unknown_write'],indirect=True)
def test_actual_unknown_effect_is_not_rewritten_as_pure(subject):
    fixture,_,base,*_=subject
    imported=calls.AcceptedCallImport(base,24)
    effects=imported.contracts[24]['effects']
    assert effects['memory']['state']=='unknown'
    assert effects['escapes']['state']=='unknown'
    units=[u for u in base['source_selections'] if u['kind']=='instruction' and u['source_offset']<24]
    heads=[imported.units[24]]
    result=scopes.region_bundle(fixture['original'].read_bytes(),units,imported.policy(base['policy']),
        imported.policy(base['policy']),[],[],[],[],dc.cb._platform_file_dll(dc.ROOT),4096,call_targets=heads)
    assert result['storage']['complete'] is False
    assert any(r['state'] in ('unknown','unbounded') for r in result['effect_contract']['before']['rows'])
    from amiga_reversing.tools import source_definition_records as sr,definition_region_storage as regions
    region={'start':0,'end':24,'source_owner':base['member']}
    with pytest.raises(scopes.WiderAnalysisRequired,match='incomplete region contribution replacement'):
        sr.AcceptedRegionResult(regions.binding(base),region,units,result,[],[])


@pytest.mark.parametrize('subject',['static_input'],indirect=True)
def test_unclaimed_static_lookup_cannot_be_admitted_as_code_only(subject):
    _,_,base,*_=subject
    row=next(r for r in base['source_dependencies']['rows'] if r['kind']==16 and r['consumer']==24)
    native=json.loads(row['semantic_inputs_json'])['native']
    assert native['code'] and native['complete'] is False
    with pytest.raises(ValueError,match='changed/unknown'):
        calls.AcceptedCallImport(base,24)


def test_declared_effect_does_not_get_a_second_inferred_authority(subject):
    from tests.test_restoration_owner_composition import reconcile
    fixture,_,base,*_=subject
    imported=calls.AcceptedCallImport(base,24)
    declared=reconcile({**base,'policy':imported.policy(base['policy'])},fixture)
    rows=declared['source_dependencies']['rows']
    assert not any(r['kind']==16 and r['consumer']==24 for r in rows)
    use=[r for r in rows if r['kind']==17 and r['consumer']==16]
    assert len(use)==1 and use[0]['resolved_type']==2
    assert use[0]['name']==imported.contracts[24]['function_summary_id']
    with pytest.raises(ValueError):calls.AcceptedCallImport(declared,24)


def test_previous_region_abi_cannot_silently_accept_new_imports():
    dll=dc.cb._platform_file_dll(dc.ROOT)
    class Previous:
        def __getattr__(self,name):
            if name=='platform_file_region_source_bundle_v4':raise AttributeError(name)
            return getattr(dll,name)
    assert hasattr(Previous(),'platform_file_region_source_bundle_v3')
    with pytest.raises(scopes.WiderAnalysisRequired,match='matching-engine re-admission'):
        scopes.region_bundle(b'',[],{},{},[],[],[],[],Previous(),0)


def test_no_import_control_identity_remains_compatible(subject):
    from unittest.mock import patch
    _,_,base,*_=subject
    units=[u for u in base['source_selections'] if u['kind']=='instruction']
    canonical=dc.canonical;captured=[]
    def observe(value):
        if isinstance(value,dict) and 'units' in value and 'required_labels' in value:captured.append(value)
        return canonical(value)
    with patch.object(dc,'canonical',observe):
        identity=scopes.control_subject(base,units,[])
    preimage=captured.pop()
    assert 'native_call_inputs' not in preimage
    assert identity==dc.sha(canonical(preimage))
    with patch.object(dc,'canonical',observe):
        changed=scopes.control_subject(base,units,[],native_call_inputs={'24':'actual-input-identity'})
    assert captured.pop()['native_call_inputs']=={'24':'actual-input-identity'} and changed!=identity
