"""The existing normal scenarios exercise one owned batch and primary publisher."""
import json
from pathlib import Path
import pytest
from tests.restore_workflow.run import run,Session
from tests.restore_workflow.fixture import ROOT,real_server,fresh_server
from tests.restore_workflow.persistent_session import fixture_case
from tests.restore_workflow.cases import OperationRefusal

CASES=('types_create_change_remove','layouts_create_change_remove','callers_shared_storage',
       'concurrent_semantic_independent','concurrent_conflict')


def forbid_components(monkeypatch):
    from amiga_reversing.tools import definition_components as components
    put=components._put_bytes
    def checked(root,*args,**kwargs):
        head=Path(root)/'HEAD'
        if head.exists() and json.loads(head.read_bytes()).get('schema')=='restore-append-primary-v2':
            raise AssertionError('semantic preparation attempted old component persistence')
        return put(root,*args,**kwargs)
    monkeypatch.setattr(components,'_put_bytes',checked)


def test_append_existing_semantic_scenarios_use_one_primary(monkeypatch,record_property):
    forbid_components(monkeypatch)
    result=run(list(CASES),implementation='append')
    for case in result['cases']:
        for request in case.get('requests',[]):
            request.pop('result',None)  # Keep timings, errors and actual commands; no large rendered response duplication.
    record_property('append_semantic_scenarios',json.dumps(result))
    selected=[c for c in result['cases'] if c['id'] in CASES]
    assert len(selected)==len(CASES)
    assert all(c['correctness']=='pass' for c in selected),[(c['id'],c.get('reason')) for c in selected]
    # Unexecuted cases and existing latency/resource gates remain red.
    assert result['status']=='fail' and result['release_qualified'] is False


def edit(c,route,command,parameters):
    row=c.call('inspect',source_offset=6,**route)
    result=c.call('interpret',expected_revision=row['revision'],command_id=command,
        context={'kind':'target'},parameters=parameters,
        evidence={'reason':'Actual dependent source from the admitted owner.','evidence_refs':[row['locator']['row_key']]},**route)
    return c.complete(result,**({'member_id':route['member_id']} if route else {}))


@pytest.mark.parametrize('disk',[False,True])
def test_append_complete_generation_raw_disk_pinned_reopen_inverse(tmp_path,monkeypatch,disk,record_property):
    forbid_components(monkeypatch)
    with fixture_case(tmp_path,disk) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);admitted=c.call('state',migrate_current_definitions=True,storage_backend='append-first',**route)
        authority={'input_authority':'sealed_media_tool_v1'} if disk else {'tool_authority':'sealed_native_v1'}
        base=c.call('state',expected_revision=admitted['revision'],**authority,**route)['revision']
        saved=edit(c,route,'target.custom_struct.rename',{'previous_name':'Pair','name':'RenamedPair'})
        row=c.call('inspect',expected_revision=saved['revision'],source_offset=6,include_outgoing_references=True,**route)
        assert row['outgoing_references']['items'][0]['symbol']=='RenamedPair_second'
        assert saved['commit_profile']['generation_work']['changed_records']>0
        assert not list((fixture['root']/'.restore-current').glob('objects/*'))
        with fresh_server() as (fresh,_):
            cold=Session(fresh,fixture)
            actual=cold.call('inspect',expected_revision=saved['revision'],source_offset=6,include_outgoing_references=True,**route)
            assert actual['instructions']==row['instructions'] and actual['outgoing_references']==row['outgoing_references']
            assert cold.call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'],**route)['revision']==base
        record_property('append_complete_generation',json.dumps({'disk':disk,'profile':saved['commit_profile'],'cold_reopen':True,'exact_inverse':base}))


@pytest.mark.parametrize('damage',['missing','wrong_payload'])
def test_append_generation_refuses_missing_or_false_native_ownership(tmp_path,monkeypatch,damage):
    from amiga_reversing.tools import source_definition_records as source
    with fixture_case(tmp_path,False) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True,storage_backend='append-first')['revision']
        from amiga_reversing.tools import definition_type_scopes as scopes
        calls={"complete":0,"declaration":0}
        capture=source.capture_source_definitions;declarations=scopes.region_bundle
        def broken(document,artifact,captured,**kwargs):
            result=capture(document,artifact,captured,**kwargs)
            calls["complete"]+=1
            if damage=='missing':captured.pop('owned_body_output',None)
            else:
                import copy
                body=copy.deepcopy(captured['owned_body_output']);body['units'][0]['source_offset']+=1
                captured['owned_body_output']=body
            return result
        def broken_declarations(*args,**kwargs):
            result=declarations(*args,**kwargs)
            if result.get('schema')=='accepted-type-declarations-v1':
                calls['declaration']+=1
                # Empty is a complete owned output, never absence/unknown.
                if damage=='missing':result.pop('code_contribution')
                else:result['code_contribution']={'state':'unknown','count':0}
            return result
        with monkeypatch.context() as patch:
            patch.setattr(source,'capture_source_definitions',broken)
            patch.setattr(scopes,'region_bundle',broken_declarations)
            with pytest.raises(OperationRefusal,match='body|owned|ownership'):
                edit(c,route,'target.custom_struct.add',{'name':'NewType','size':2,'fields':[{'name':'value','type':'WORD','size':2,'offset':0}]})
        assert calls['declaration']>0,'negative missed the actual complete-empty native producer'
        assert c.call('state')['revision']==base


def test_append_broad_generation_has_independent_frozen_bytes(monkeypatch,record_property):
    from tests.restore_workflow.fixture import project_fixture
    from tests.restore_workflow.cases import prepare_record,source
    forbid_components(monkeypatch)
    with project_fixture() as fixture,real_server() as origin:
        c=Session(origin,fixture)
        admitted=c.call('state',migrate_current_definitions=True,storage_backend='append-first')
        c.call('state',expected_revision=admitted['revision'],tool_authority='sealed_native_v1')
        prepare_record(c)
        saved=c.call('state')['revision'];text=source(c)
        assert 'Pair_second(a0)' in text
        proof=c.call('verify',expected_revision=saved,binary_assets=True)
        assert proof['framework_exact'] and proof['exact']
        assert proof['definition_root_pin']['revision']==saved
        record_property('append_broad_frozen_bytes',json.dumps(proof))


def test_append_post_native_shared_type_change_refuses_stale_binding(monkeypatch):
    import threading
    from tests.restore_workflow.fixture import project_fixture,SOURCE
    from tests.restore_workflow.concurrency import prepare_owner_jobs
    from tests.restore_workflow.cases import mutate
    from amiga_reversing.tools import definition_checkpoint as checkpoint
    with project_fixture(source_path=SOURCE.with_name('two-owners.s')) as fixture,real_server() as origin:
        c=Session(origin,fixture);c.call('state',migrate_current_definitions=True,storage_backend='append-first')
        prepare_owner_jobs(c)
        entered,released=threading.Event(),threading.Event();native=checkpoint.reconcile_artifact
        lock=threading.Lock();held=[False]
        def post_native(*a,**kw):
            result=native(*a,**kw)
            with lock:
                first=not held[0];held[0]=True
            if first:
                entered.set();assert released.wait(15)
            return result
        row=c.call('inspect',source_offset=12);base=row['revision']
        with monkeypatch.context() as patch:
            patch.setattr(checkpoint,'reconcile_artifact',post_native)
            pending=c.call('interpret',expected_revision=base,command_id='target.data_block.element.set',context={'kind':'target'},
                parameters={'layout_id':'pairs','offset':0,'width':8,'kind':'array','array_count':2,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'},
                evidence={'reason':'Real binding after accepted native result.','evidence_refs':[row['locator']['row_key']]})
            assert entered.wait(10)
            try:
                other=Session(origin,fixture)
                changed=mutate(other,'target.custom_struct_field.rename',{'struct_name':'Pair','offset':2,'name':'changed_shared'})
                assert changed['revision']!=base
            finally:released.set()
            with pytest.raises(OperationRefusal,match='dependency_conflict'):
                c.complete(pending)
        assert c.call('state')['revision']==changed['revision']


@pytest.mark.parametrize('disk',[False,True])
def test_append_broader_generation_keeps_strict_affected_work(tmp_path,disk,record_property):
    """Unchanged no-unrelated-work gate; complete-owner widening is not green locality."""
    from tests.restore_workflow.scope import measured,set_phase
    from tests.restore_workflow.index_budget import violations
    rows=[]
    for count in (0,64):
        folder=tmp_path/str(count);folder.mkdir()
        with fixture_case(folder,disk,extra_code=count) as (fixture,route),real_server() as origin:
            c=Session(origin,fixture);admitted=c.call('state',migrate_current_definitions=True,storage_backend='append-first',**route)
            authority={'input_authority':'sealed_media_tool_v1'} if disk else {'tool_authority':'sealed_native_v1'}
            base=c.call('state',expected_revision=admitted['revision'],**authority,**route)['revision']
            with measured(allocation_counts=True) as work:
                set_phase('broader_generation_save')
                saved=edit(c,route,'target.custom_struct.rename',{'previous_name':'Pair','name':'RenamedPair'})
                set_phase('broader_generation_current')
                actual=c.call('inspect',expected_revision=saved['revision'],source_offset=6,include_outgoing_references=True,**route)
            assert actual['outgoing_references']['items'][0]['symbol']=='RenamedPair_second'
            assert c.call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'],**route)['revision']==base
            rows.append({'disk':disk,'unrelated_code':count,'work':work,'budget_violations':violations(work),
                'generation_work':saved['commit_profile']['generation_work'],
                'ordinary_work':saved['job']['reconciliation']['ordinary_work']})
    record_property('append_broad_strict_work',json.dumps(rows))
    assert not any(r['budget_violations'] for r in rows),[r['budget_violations'] for r in rows]
    assert rows[0]['ordinary_work']['materialized_definition_rows']==rows[1]['ordinary_work']['materialized_definition_rows'], 'broader preparation still visits unrelated accepted payload'


@pytest.mark.parametrize('damage',['original','new_extent'])
def test_append_broad_final_guard_refuses_actual_mutation(tmp_path,monkeypatch,damage):
    from amiga_reversing.tools.definition_append_store import AppendStore
    with fixture_case(tmp_path,False) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True,storage_backend='append-first')['revision']
        commit=AppendStore.commit;restores=[]
        def intercepted(store,*args,**kwargs):
            gate=kwargs.get('gate',lambda phase:None)
            def corrupt(phase):
                gate(phase)
                if phase!='head_synced':return
                path=fixture['original'] if damage=='original' else store.data
                offset=0 if damage=='original' else store.written[-1].offset
                with path.open('r+b') as stream:
                    stream.seek(offset);raw=stream.read(1);stream.seek(offset);stream.write(bytes([raw[0]^1]));stream.flush()
                restores.append((path,offset,raw))
            return commit(store,*args,**{**kwargs,'gate':corrupt})
        try:
            with monkeypatch.context() as patch:
                patch.setattr(AppendStore,'commit',intercepted)
                with pytest.raises(OperationRefusal,match='changed|digest|identity|bytes differ'):
                    edit(c,route,'target.custom_struct.rename',{'previous_name':'Pair','name':'RenamedPair'})
        finally:
            for path,offset,raw in restores:
                with path.open('r+b') as stream:stream.seek(offset);stream.write(raw);stream.flush()
        assert restores and c.call('state')['revision']==base


def test_append_complete_generation_cannot_elide_semantic_claims(tmp_path,monkeypatch):
    from amiga_reversing.tools.definition_mutation_batch import MutationBatch
    with fixture_case(tmp_path,False) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True,storage_backend='append-first')['revision']
        prepare=MutationBatch.complete_generation.__func__;entered=[]
        def elide(cls,current,document,bodies,**kwargs):
            entered.append(True)
            return prepare(cls,current,document,bodies,**{**kwargs,'ignored':{'definitions/facts'}})
        with monkeypatch.context() as patch:
            patch.setattr(MutationBatch,'complete_generation',classmethod(elide))
            with pytest.raises(OperationRefusal,match='cannot ignore semantic'):
                edit(c,route,'target.data_block.layout.create',{'layout_id':'wide_physical','hunk':0,
                    'source_start':18,'source_end':20,'name':'wide_physical','default_unit':'word'})
        assert entered==[True],'fault must reach the complete generation constructor'
        assert c.call('state')['revision']==base
        positive=edit(c,route,'target.data_block.layout.create',{'layout_id':'wide_physical','hunk':0,
            'source_start':18,'source_end':20,'name':'wide_physical','default_unit':'word'})
        assert positive['revision']!=base
        assert c.call('rollback',expected_revision=positive['revision'],action_id=positive['action']['action_id'])['revision']==base
