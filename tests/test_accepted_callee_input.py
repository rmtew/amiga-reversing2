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
        from amiga_reversing.tools import definition_owned_program as primary
        depname=primary.PROOFS if primary.present(current) else 'source_dependency_rows'
        group=current.manifest['groups'][depname]
        descriptor=next(d for k,d in group['chunks'].prefix_items('00000000:00000018')
            if any(r['kind']==16 for r in primary.observations(current,d,name=depname,group=group)))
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
        # The actual normal transaction must publish the native caller/helper
        # generation and physical body together, never the partial caller above.
        from tests.restore_workflow.cases import mutate,source,undo
        from tests.restore_workflow.fixture import fresh_server
        base_revision=client.ready()['revision'];before=source(client)
        saved=mutate(client,'target.data_block.element.set',{'layout_id':'pairs','offset':0,'width':8,
            'kind':'array','array_count':2,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'})
        profile=saved['job']['reconciliation']
        assert profile['scope']=='accepted_caller_and_owned_data_region'
        assert profile['accepted_program_work']['selected_instructions']==9
        assert profile['accepted_program_work']['source_range']==[0,38]
        assert profile['ordinary_work']['whole_owner_document_materialized'] is False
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
            'complete_owned_save_reopen_inverse':True,'normal_reconciliation':profile,
            'bounded_metadata_gate':'still red; wider metadata preparation and dense source maps retained'})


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


def test_joint_owned_generation_has_actual_body_control_and_use_parity(subject,record_property):
    from unittest.mock import patch
    from amiga_reversing.tools import source_definition_records as sr
    from amiga_reversing.tools import source_identifier_records as identifiers
    from tests.restore_workflow.cases import assert_control_definition_equivalence
    fixture,_,before,clean,*_=subject
    # Supply no candidate analysis/source result: the accepted preimage and
    # changed definitions are the inputs to the real native source producer.
    candidate={**before,'policy':clean['policy'],'source_policy_inputs':clean['source_policy_inputs']}
    def duplicate(*a,**kw):raise AssertionError('owned generation was rematerialized per record')
    with patch.object(identifiers,'instruction',duplicate),patch.object(identifiers,'label',duplicate):
        changed,work=sr.reconcile_owned_binding(before,candidate,fixture['original'].read_bytes(),dc.cb._platform_file_dll(dc.ROOT))
    assert changed['source_selections']==clean['source_selections']
    assert changed['source_globals']==clean['source_globals']
    assert_control_definition_equivalence(changed['definitions'],clean['definitions'])
    assert sorted(map(dc.canonical,changed['source_dependencies']['rows']))==sorted(map(dc.canonical,clean['source_dependencies']['rows']))
    old_type=next(r for r in before['source_dependencies']['rows'] if r['kind']==11 and r['consumer']==24)
    new_type=next(r for r in changed['source_dependencies']['rows'] if r['kind']==11 and r['consumer']==24)
    old_memory=next(r for r in before['source_dependencies']['rows'] if r['kind']==10 and r['consumer']==24)
    new_memory=next(r for r in changed['source_dependencies']['rows'] if r['kind']==10 and r['consumer']==24)
    assert old_memory==new_memory and old_memory['has_source_root'] and old_memory['target']==30
    assert old_type['result_name'] is None and new_type['result_name']=='Pair'
    assert not old_type['has_source_root'] and not new_type['has_source_root']
    assert work['selected_instructions']==9 and work['source_range']==[0,38]
    assert not work['listing_rows_built'] and not work['source_text_bytes']
    # Retraction uses the identical producer and withdraws the physical body,
    # required label and both nominal uses, independently of the inverse writer.
    restored,_=sr.reconcile_owned_binding(changed,{**changed,'policy':before['policy'],
        'source_policy_inputs':before['source_policy_inputs']},fixture['original'].read_bytes(),dc.cb._platform_file_dll(dc.ROOT))
    assert restored['source_selections']==before['source_selections']
    assert restored['source_globals']==before['source_globals']
    assert_control_definition_equivalence(restored['definitions'],before['definitions'])
    record_property('joint_owned_generation',work)


@pytest.mark.parametrize('mutation',['missing','wrong_owner','changed_code','omitted_call_use','omitted_negative_lookup'])
def test_joint_owned_generation_refuses_missing_or_changed_inputs(subject,mutation):
    from amiga_reversing.tools import source_definition_records as sr
    fixture,_,base,after,*_=subject
    before=copy.deepcopy(base)
    if mutation=='changed_code':next(u for u in before['source_selections'] if u['source_offset']==28)['instruction_definition']['target_cpu']=1
    elif mutation=='omitted_call_use':before['source_dependencies']['rows']=[r for r in before['source_dependencies']['rows'] if r['kind']!=17]
    elif mutation=='omitted_negative_lookup':before['source_dependencies']['rows'].remove(next(r for r in before['source_dependencies']['rows'] if r['kind']==2 and not r['resolved_type']))
    else:
        row=next(r for r in before['source_dependencies']['rows'] if r['kind']==18)
        if mutation=='missing':before['source_dependencies']['rows'].remove(row)
        else:
            wrapper=json.loads(row['semantic_inputs_json']);wrapper['binding']['member']='wrong-owner'
            row['semantic_inputs_json']=dc.canonical(wrapper).decode()
    with pytest.raises(ValueError):sr.reconcile_owned_binding(before,after,fixture['original'].read_bytes(),dc.cb._platform_file_dll(dc.ROOT))


@pytest.mark.parametrize('subject',['unknown_write','static_input'],indirect=True)
def test_joint_owned_generation_does_not_invent_readonly_closure(subject):
    from amiga_reversing.tools import source_definition_records as sr
    fixture,_,before,after,*_=subject
    with pytest.raises((ValueError,scopes.WiderAnalysisRequired)):
        sr.reconcile_owned_binding(before,after,fixture['original'].read_bytes(),dc.cb._platform_file_dll(dc.ROOT))


def test_normal_canonical_disk_uses_same_caller_body_transaction(tmp_path,record_property):
    import shutil,tempfile
    from pathlib import Path
    from tests.test_restore_semantic_composition import subsystem
    from tests.test_restore_caller_session import MemberSession
    from tests.test_disk_set import fixture as disk_fixture
    from tests.restore_workflow.fixture import real_server,fresh_server,ROOT,SOURCE
    from tests.test_accepted_call_boundary import normal_edit
    from tests.restore_workflow.cases import undo
    from amiga_reversing.disasm.source_package import validate_source_package
    from tests.test_restore_region_disk import selected
    with subsystem(tmp_path) as raw_fixture:
        root=Path(tempfile.mkdtemp(prefix='restore_owned_callee_',dir=ROOT/'targets'));root.rmdir()
        try:
            (tmp_path/'disk').mkdir()
            _,root,paths,_=disk_fixture(tmp_path/'disk',project_root=ROOT,target_name=root.name,
                main_text=SOURCE.with_name('two-owners.s').read_text(),main_data=raw_fixture['original'].read_bytes(),
                return_offset=28,main_metadata=json.loads((raw_fixture['root']/'target_metadata.json').read_bytes()))
            f={**raw_fixture,'root':root,'target':root.name,'media_paths':paths}
            with real_server() as origin:
                client=MemberSession(origin,f);client.call('state',migrate_current_definitions=True,media_paths=paths)
                for name,second in [('Pair','second'),('Other','other_second')]:
                    normal_edit(client,'target.custom_struct.add',{'name':name,'size':4,'fields':[
                        {'name':'first','type':'WORD','offset':0,'size':2},
                        {'name':second,'type':'WORD','offset':2,'size':2}]})
                for identity,start,end,name in [('pairs',30,38,'record_pairs'),('tail',38,42,'tail_record')]:
                    normal_edit(client,'target.data_block.layout.create',{'layout_id':identity,'hunk':0,
                        'source_start':start,'source_end':end,'name':name,'default_unit':'word'})
                base=client.ready()['revision'];old=client.call('export')['package'];old_files=validate_source_package(old)
                saved=normal_edit(client,'target.data_block.element.set',{'layout_id':'pairs','offset':0,'width':8,
                    'kind':'array','array_count':2,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'})
                assert saved['job']['reconciliation']['scope']=='accepted_caller_and_owned_data_region'
                assert saved['job']['reconciliation']['accepted_program_work']['selected_instructions']==9
                project,current=selected(f)
                doc=current.document()
                assert doc['member']=='main'
                assert next(u for u in doc['source_selections'] if u['source_offset']==30)['kind']=='structured_data'
                changed_package=client.call('export')['package'];files=validate_source_package(changed_package)
                assert 'Pair_second(a0)' in files['main.s'].decode()
                assert all(files[name]==old_files[name] for name in ('overlay.s','palette.s'))
                assert 'Pair_second' in str(client.call('query',kind='references',source_offset=24,direction='outgoing')['items'])
                overlay=client.call('inspect',member_id='overlay',source_offset=0)
                assert 'Pair' not in str(overlay['instructions']['items'])
                with fresh_server() as (again,_):
                    reopened=MemberSession(again,f)
                    assert reopened.call('export')['package']==changed_package
                    assert 'Pair_second(a0)' in reopened.call('inspect',source_offset=24)['instructions']['items'][0]['text']
                    proof=reopened.call('verify',expected_revision=saved['revision'])
                    assert proof['exact'] and proof['coverage']['complete'] and proof['subject_revision']==saved['revision']
                    assert all(r['native_exact'] and r['vasm_exact'] for r in proof['members'].values() if r['kind']=='independent_assembly')
                    undo(reopened,saved['action'])
                    assert reopened.ready()['revision']==base and reopened.call('export')['package']==old
                record_property('canonical_disk_caller_body',{'canonical_owner':'main','normal_reconciliation':saved['job']['reconciliation'],
                    'same_address_overlay_unchanged':True,'fresh_reopen_inverse':True,'frozen_media_exact':proof['exact'],'bounded_metadata':'unqualified'})
        finally:shutil.rmtree(root,ignore_errors=True)


@pytest.mark.parametrize('code,storage',[(0,0),(64,0),(0,64)],ids=['base','code64','storage64'])
def test_normal_owned_binding_recaptures_only_owned_proof_roots(tmp_path,code,storage,record_property):
    from unittest.mock import patch
    from tests.test_restore_semantic_composition import subsystem
    from tests.restore_workflow.fixture import real_server,ROOT,fresh_server
    from tests.restore_workflow.run import Session
    from tests.restore_workflow.concurrency import prepare_owner_jobs
    from tests.restore_workflow.cases import mutate,undo,source
    from amiga_reversing.disasm import restoration_current as normal
    with subsystem(tmp_path,code,storage) as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True);prepare_owner_jobs(c)
        current=normal.open_current(f['root'],project_root=ROOT)
        before=source(c);revision=current.revision
        unrelated={k:v for k,v in current.manifest['groups'].items()
            if k.startswith(scopes.ROUTINES) and int(k.rsplit('/',1)[1],16)>=46}
        capture=scopes.capture;calls=[]
        def selected(document,raw,**kw):
            assert kw.get('entry_starts')=={0}, 'normal owned publication requested whole-owner proof reconstruction'
            calls.append(sorted(kw['entry_starts']))
            return capture(document,raw,**kw)
        with patch.object(scopes,'capture',selected):
            saved=mutate(c,'target.data_block.element.set',{'layout_id':'pairs','offset':0,'width':8,
                'kind':'array','array_count':2,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'})
        assert calls==[[0]]
        after=normal.open_current(f['root'],project_root=ROOT)
        assert all(after.manifest['groups'][k]==v for k,v in unrelated.items())
        assert 'Pair_second(a0)' in c.call('inspect',source_offset=24)['instructions']['items'][0]['text']
        # Proof preservation is exact, not re-binding unrelated proof hashes.
        # A separate process reopens the same durable owner and exact inverse.
        with fresh_server() as (other,_):
            reopened=Session(other,f)
            assert 'Pair_second' in str(reopened.call('query',kind='references',source_offset=24,direction='outgoing')['items'])
            undo(reopened,saved['action'])
            assert reopened.ready()['revision']==revision and source(reopened)==before
        record_property('owned_proof_roots',{'code':code,'storage':storage,'captured_starts':calls,
            'preserved_unrelated_routine_proofs':len(unrelated)})


def test_owned_proof_replacement_matches_full_capture_and_refuses_changed_claims(subject):
    from types import SimpleNamespace
    from amiga_reversing.tools import source_definition_records as sr
    fixture,_,before,clean,*_=subject
    raw=fixture['original'].read_bytes()
    changed,_=sr.reconcile_owned_binding(before,{**before,'policy':clean['policy'],
        'source_policy_inputs':clean['source_policy_inputs']},raw,dc.cb._platform_file_dll(dc.ROOT))
    prior=scopes.capture(before,raw)
    values={scopes.PREFIX+k:v for k,v in prior.items() if k!='__routines__'}
    current=SimpleNamespace(manifest={'header':{k:before[k] for k in ('input','backend_sha256','context')},
        'groups':values},value=lambda key:values[key])
    types,routines,owned,work=scopes.capture_owned_binding(current,before,changed,raw)
    full=scopes.capture(changed,raw)
    assert types=={'Pair':full['Pair']}
    assert routines==full['__routines__'] and owned==set(routines)
    assert work['entry_roots']==[0] and work['type_keys']==['Pair'] and work['physical_owner_keys']==['pairs']
    # No guessed root/namespace change can acquire selected proof permission.
    for mutation in ('extent','type','missing_program','corrupt_program'):
        bad=copy.deepcopy(changed)
        if mutation=='extent':bad['policy']['data_block_layouts'][0]['source_end']+=1
        elif mutation=='type':bad['policy']['custom_structs'][0]['fields'][0]['name']='another_name'
        else:
            row=next(r for r in bad['source_dependencies']['rows'] if r['kind']==18)
            if mutation=='missing_program':bad['source_dependencies']['rows'].remove(row)
            else:
                wrapper=json.loads(row['semantic_inputs_json']);wrapper['native_sha256']='0'*64
                row['semantic_inputs_json']=dc.canonical(wrapper).decode()
        with pytest.raises(ValueError):scopes.capture_owned_binding(current,before,bad,raw)
    # A previously admitted nominal root outside the owned physical closure
    # is a real wider dependency, even when the type definition is unchanged.
    values[scopes.PREFIX+'Pair']={**values[scopes.PREFIX+'Pair'],'roots':[{'start':100,'end':104}]}
    with pytest.raises(scopes.WiderAnalysisRequired,match='outside nominal owner'):
        scopes.capture_owned_binding(current,before,changed,raw)


def test_normal_binding_uses_keyed_physical_policy_authority(tmp_path,record_property):
    from tests.test_restore_semantic_composition import subsystem
    from tests.restore_workflow.fixture import real_server,ROOT,fresh_server
    from tests.restore_workflow.run import Session
    from tests.restore_workflow.concurrency import prepare_owner_jobs
    from tests.restore_workflow.cases import mutate,undo,source
    from amiga_reversing.disasm import restoration_current as normal
    with subsystem(tmp_path) as f,real_server() as origin:
        client=Session(origin,f);client.call('state',migrate_current_definitions=True);prepare_owner_jobs(client)
        current=normal.open_current(f['root'],project_root=ROOT)
        group=current.manifest['groups']['source_policy_inputs']
        assert group.get('owner_policy_schema')=='accepted-physical-policy-v2', 'normal owner authority still uses a whole projected-family fingerprint'
        from amiga_reversing.tools import definition_physical_policy as physical
        before=current.document();base=client.ready()['revision'];text=source(client)
        selected=physical.owner(current,'pairs')
        assert selected==next(r for r in before['policy']['data_block_layouts'] if r['layout_id']=='pairs')
        claim=physical.claim(current,[(0,30,38)],['record_pairs','absent_name'],owner_ids=['pairs'])
        assert claim['owners']['l:7061697273']
        assert claim['namespace']['absent_name']=={}
        assert physical.check(current,claim)
        incomplete=copy.deepcopy(claim);incomplete['owners'].clear()
        with pytest.raises(ValueError,match='dependency changed'):
            physical.check(current,incomplete)
        foreign=copy.deepcopy(claim);foreign['binding']['member']='same-address-other-owner'
        with pytest.raises(ValueError,match='owner changed'):
            physical.check(current,foreign)
        from unittest.mock import patch
        from amiga_reversing.tools import definition_components as cc
        from amiga_reversing.disasm.binary_source import resolve_target_binary_source
        parameters={'layout_id':'pairs','offset':0,'width':8,'kind':'array','array_count':2,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'}
        def forbidden(*a,**kw):raise AssertionError('selected physical input reconstructed the owner')
        with patch.object(cc.CurrentDefinitions,'document',forbidden):
            inputs=physical.AcceptedPhysicalBinding(current,parameters,f['root'],resolve_target_binary_source(f['root'],ROOT))
        assert len(inputs.sites)==9 and [t['name'] for t in inputs.types]==['Pair']
        descriptor=claim['owners']['l:7061697273']
        path=current.store.root/'objects'/(descriptor['sha256']+'.json')
        original=path.read_bytes();damaged=original.replace(b'record_pairs',b'Record_pairs')
        assert len(original)==len(damaged) and original!=damaged
        mode=path.stat().st_mode
        try:
            path.chmod(0o600);path.write_bytes(damaged)
            with cc.object_access(current.store.root) as access:
                physical.check(current,claim)
                with pytest.raises(ValueError):access.bind_publication(current.store.root)
        finally:path.write_bytes(original);path.chmod(mode)
        native_save=physical.save
        def certified(*args,**kwargs):
            try:return native_save(*args,**kwargs)
            except scopes.WiderAnalysisRequired as error:raise AssertionError('certified binding widened: '+str(error)) from error
        with patch.object(physical,'save',certified):
            saved=mutate(client,'target.data_block.element.set',{'layout_id':'pairs','offset':0,'width':8,'kind':'array',
                'array_count':2,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'})
        assert saved['job']['reconciliation']['ordinary_work']['whole_owner_document_materialized'] is False
        changed=normal.open_current(f['root'],project_root=ROOT)
        with pytest.raises(ValueError,match='physical policy dependency'):
            physical.check(changed,claim)
        assert 'Pair_second(a0)' in client.call('inspect',source_offset=24)['instructions']['items'][0]['text']
        observed=client.call('query',kind='instruction_inputs',source_offset=24,expected_revision=saved['revision'])
        assert observed['available'], 'owned source input reader ignored the current keyed dependency binding'
        a0=next(r for r in observed['items'] if r['register']=='A0')
        assert a0['struct_name']=='Pair' and a0['source_target'] is None
        header=changed.value('source_dependencies')
        omitted=copy.deepcopy(header);omitted['physical_policy_binding']['fields'].remove('custom_structs')
        omitted['physical_policy_binding']['roots'].pop('policy/custom_structs')
        assert physical.dependency_binding_current(changed,omitted) is False
        with fresh_server() as (other,_):
            reopened=Session(other,f)
            assert 'Pair_second' in str(reopened.call('query',kind='references',source_offset=24,direction='outgoing')['items'])
            assert reopened.call('query',kind='instruction_inputs',source_offset=24)['items']==observed['items']
            undo(reopened,saved['action']);assert reopened.ready()['revision']==base and source(reopened)==text
            restored=reopened.call('query',kind='instruction_inputs',source_offset=24)
            assert restored['available'] and next(r for r in restored['items'] if r['register']=='A0')['struct_name'] is None
        record_property('keyed_physical_authority',{'schema':group['owner_policy_schema'],'claim':claim})


def test_physical_authority_missing_observation_is_unknown(tmp_path):
    from amiga_reversing.tools import definition_physical_policy as physical,definition_components as cc
    rows=physical.dependency_entries(tmp_path,[],sites=[(0,0),(0,24)])
    assert set(rows)=={'u:00000000:00000000:absent','u:00000000:00000018:absent'}
    assert [cc._read(tmp_path,d)[2] for d in rows.values()]==['absent','absent']


def test_normal_physical_authority_migrates_saved_policy_without_refreshing_proofs(tmp_path,record_property):
    from unittest.mock import patch
    from tests.test_restore_semantic_composition import subsystem
    from tests.restore_workflow.fixture import real_server,ROOT,fresh_server
    from tests.restore_workflow.run import Session
    from tests.restore_workflow.concurrency import prepare_owner_jobs
    from tests.restore_workflow.cases import mutate,undo,source
    from amiga_reversing.disasm import restoration_current as normal
    from amiga_reversing.tools import definition_physical_policy as physical,definition_components as cc
    with subsystem(tmp_path) as f,real_server() as origin:
        client=Session(origin,f);client.call('state',migrate_current_definitions=True);prepare_owner_jobs(client)
        current=normal.open_current(f['root'],project_root=ROOT);document=current.document()
        # Generate the previous portable encoding through the existing full
        # importer. Only its newly replaced codec/admission is disabled here;
        # normal reopen, authentication and migration are not mocked.
        with patch.object(physical,'eligible',return_value=False),patch.object(physical,'admit',return_value=physical.AuthorityAdmission()):
            old=cc.import_current(current.store,document,current.original,expected_parent=current.revision,capture_type_inputs=True)
        assert old.manifest['groups'][physical.GROUP]['kind']=='value'
        assert 'projected_sha256' in old.value(physical.GROUP)
        proofs={n:old.value(n) for n in old.manifest['groups'] if n.startswith((scopes.PREFIX,scopes.ROUTINES))}
        text=source(client)
        def no_solve(*a,**kw):raise AssertionError('metadata migration replayed native analysis')
        with patch.object(dc,'reconcile_artifact',no_solve),patch.object(dc,'migrate',no_solve):
            result=client.call('state',migrate_current_definitions=True,expected_revision=old.revision)
        admitted=normal.open_current(f['root'],project_root=ROOT)
        assert admitted.revision==result['revision'] and physical.require(admitted)
        assert all(admitted.value(n)==value for n,value in proofs.items())
        for name in ('policy','definitions','source_globals','source_selections'):
            assert admitted.document()[name]==document[name]
        assert source(client)==text
        with fresh_server() as (again,_):
            reopened=Session(again,f)
            changed=mutate(reopened,'target.data_block.element.set',{'layout_id':'pairs','offset':0,'width':8,'kind':'array',
                'array_count':2,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'})
            assert changed['job']['reconciliation']['ordinary_work']['whole_owner_document_materialized'] is False
            assert 'Pair_second(a0)' in reopened.call('inspect',source_offset=24)['instructions']['items'][0]['text']
            undo(reopened,changed['action']);assert source(reopened)==text
        record_property('physical_policy_migration',{'prior':old.revision,'admitted':admitted.revision,
            'preserved_logical_proofs':len(proofs),'analysis_replay':False,'normal_reopen_binding_inverse':True})
