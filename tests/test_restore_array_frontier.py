"""One exact-root array frontier, through the ordinary participant publisher."""
import json
from threading import Event
import pytest
from tests.restore_workflow.fixture import fixture_backend,project_fixture,real_server,SOURCE,accepted_owner,fresh_server
from tests.restore_workflow.run import Session
from tests.restore_workflow import cases,concurrency
from amiga_reversing.tools import definition_checkpoint as dc,source_definition_records as records


@pytest.mark.parametrize('after_native',[False,True],ids=['before-native','after-native'])
@pytest.mark.parametrize('crosses_old_bound',[False,True],ids=['bounds','changed-source'])
def test_normal_array_frontier_propagates_without_discard(after_native,crosses_old_bound,tmp_path,monkeypatch,record_property):
    entered,release=Event(),Event();jobs=[];kernels=[];native=dc.reconcile_artifact;kernel=records.reconcile_owned_binding
    def count_kernel(*a,**kw):
        try:value=kernel(*a,**kw)
        except Exception as exc:
            kernels.append({'refusal':str(exc)});raise
        kernels.append(value[1]);return value
    def gate(*a,**kw):
        jobs.append(True);first=len(jobs)==1
        if first and not after_native:entered.set();assert release.wait(30)
        value=native(*a,**kw)
        if first and after_native:entered.set();assert release.wait(30)
        return value
    source_path=SOURCE.with_name('two-owners.s')
    if crosses_old_bound:
        text=source_path.read_text().replace('move.w 2(a0),d1','move.w 10(a0),d1')
        source_path=tmp_path/'coalescing-source.s';source_path.write_text(text)
    with fixture_backend('append-first'),project_fixture(source_path=source_path) as f,real_server() as origin:
        f['offsets']={'records':30,'candidate':38}
        c=Session(origin,f);other=Session(origin,f);c.call('state',migrate_current_definitions=True);concurrency.prepare_owner_jobs(c)
        base=c.ready()['revision'];held=c.call('export',revision=base,binary_assets=True)['package']
        with monkeypatch.context() as local:
            local.setattr(dc,'reconcile_artifact',gate);local.setattr(records,'reconcile_owned_binding',count_kernel)
            a=cases.mutate(c,'target.data_block.element.set',{'layout_id':'pairs','offset':0,'width':8,'kind':'array',
                'array_count':2,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'},wait_ready=False)
            if not entered.wait(15):
                result=c.complete(a)
                pytest.fail('native barrier was not reached: '+repr({'jobs':jobs,'kernels':kernels,'profile':result['job']['reconciliation'],'module':dc.__file__}))
            try:b=cases.mutate(other,'target.data_block.element.set',{'layout_id':'tail','offset':0,'width':4,'kind':'array',
                'array_count':1,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'})
            finally:release.set()
            a=c.complete(a)
        assert len(jobs)==2 and len(kernels)==3,'two jobs plus one explicit exact-root paired propagation'
        assert a['job']['discarded_work']==a['job']['retried_work']==0
        assert a['semantic_analysis_runs']==2 and b['semantic_analysis_runs']==1
        frontier=a['job']['reconciliation']['array_frontier_reconciliation']
        assert frontier['retained_records']>0 and frontier['changed_projection_records']>0
        assert frontier['whole_owner_document_materialized'] is False
        if crosses_old_bound:assert 'Pair_second' in str(c.call('inspect',source_offset=24,include_outgoing_references=True))
        cases.clean_reopen_agreement(c)
        with accepted_owner(f) as current:
            actual={r['consumer']:(r['array_count'],r['array_index']) for r in current.document()['source_dependencies']['rows'] if r['kind']==11}
        assert {k:actual[k] for k in (12,20,24)}=={12:(3,2),20:(3,0),24:(3,0)}
        assert c.call('export',revision=base,binary_assets=True)['package']==held
        with fresh_server() as (fresh,_):
            cold=Session(fresh,f)
            cases.undo(cold,b['action']);cases.clean_reopen_agreement(cold)
            assert 'Pair_second(a1)' not in cases.source(cold)
            if crosses_old_bound:assert 'Pair_second' not in str(cold.call('inspect',source_offset=24))
            else:assert 'Pair_second(a0)' in cases.source(cold)
            cases.undo(cold,a['action']);assert cold.ready()['revision']==base
        record_property('array_frontier',json.dumps({'after_native':after_native,'jobs':len(jobs),'native_paired_kernels':len(kernels),
            'per_kernel':kernels,'frontier':frontier,'zero_discards_retries':True,'cold_inverse':True}))


def test_foreground_note_composes_while_array_projection_is_running(monkeypatch,record_property):
    from amiga_reversing.tools import definition_physical_participant as participant
    entered,release=Event(),Event();late,finish=Event(),Event();native=dc.reconcile_artifact;produce=participant.produce;calls=[]
    def first(*a,**kw):
        result=native(*a,**kw);calls.append(True)
        if len(calls)==1:entered.set();assert release.wait(20)
        return result
    def propagation(*a,**kw):
        value=produce(*a,**kw);late.set();assert finish.wait(20);return value
    with fixture_backend('append-first'),project_fixture(source_path=SOURCE.with_name('two-owners.s')) as f,real_server() as origin:
        c=Session(origin,f);second=Session(origin,f);c.call('state',migrate_current_definitions=True);concurrency.prepare_owner_jobs(c)
        with monkeypatch.context() as patch:
            patch.setattr(dc,'reconcile_artifact',first);patch.setattr(participant,'produce',propagation)
            a=cases.mutate(c,'target.data_block.element.set',{'layout_id':'pairs','offset':0,'width':8,'kind':'array',
                'array_count':2,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'},wait_ready=False)
            assert entered.wait(15)
            try:
                b=cases.mutate(second,'target.data_block.element.set',{'layout_id':'tail','offset':0,'width':4,'kind':'array',
                    'array_count':1,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'})
            finally:release.set()
            assert late.wait(15)
            try:note=cases.mutate(second,'comment.edit',{'text':'Foreground survives array propagation.'},offset=12)
            finally:finish.set()
            result=c.complete(a)
        assert result['job']['discarded_work']==result['job']['retried_work']==0
        assert 'Foreground survives array propagation.' in cases.source(c)
        assert result['commit_profile']['effective_parent_revision']==note['revision']
        cases.clean_reopen_agreement(c)
        record_property('array_foreground_overlap',json.dumps(result['job']['reconciliation']['array_frontier_reconciliation']))


@pytest.mark.parametrize('interference',['shared_type','namespace','array_withdrawal'])
def test_array_frontier_keeps_real_foreground_conflict(monkeypatch,interference,record_property):
    from amiga_reversing.tools import definition_physical_participant as participant
    entered,release=Event(),Event();late,finish=Event(),Event();native=dc.reconcile_artifact;produce=participant.produce;calls=[]
    def first(*a,**kw):
        result=native(*a,**kw);calls.append(True)
        if len(calls)==1:entered.set();assert release.wait(20)
        return result
    def propagation(*a,**kw):
        value=produce(*a,**kw);late.set();assert finish.wait(20);return value
    with fixture_backend('append-first'),project_fixture(source_path=SOURCE.with_name('two-owners.s')) as f,real_server() as origin:
        c=Session(origin,f);other=Session(origin,f);c.call('state',migrate_current_definitions=True);concurrency.prepare_owner_jobs(c)
        with monkeypatch.context() as patch:
            patch.setattr(dc,'reconcile_artifact',first);patch.setattr(participant,'produce',propagation)
            a=cases.mutate(c,'target.data_block.element.set',{'layout_id':'pairs','offset':0,'width':8,'kind':'array',
                'array_count':2,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'},wait_ready=False)
            assert entered.wait(15)
            try:b=cases.mutate(other,'target.data_block.element.set',{'layout_id':'tail','offset':0,'width':4,'kind':'array',
                'array_count':1,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'})
            finally:release.set()
            assert late.wait(15)
            try:
                foreground=(cases.mutate(other,'target.custom_struct_field.rename',{'struct_name':'Pair','offset':2,'name':'new_shared'}) if interference=='shared_type' else
                    cases.mutate(other,'target.data_block.layout.rename',{'layout_id':'tail','name':'record_pairs'}) if interference=='namespace' else
                    cases.mutate(other,'target.data_block.element.set',{'layout_id':'tail','offset':0,'width':4,'kind':'array',
                        'array_count':1,'array_stride':4,'binding_kind':'custom_struct','type_id':'Other'}))
                expected=cases.source(other)
            finally:finish.set()
            with pytest.raises(cases.OperationRefusal,match='conflict'):c.complete(a)
        assert c.ready()['revision']==foreground['revision'] and cases.source(c)==expected
        assert 'Pair_second(a0)' not in expected and 'new_shared(a0)' not in expected
        cases.clean_reopen_agreement(c)
        record_property('array_true_conflict',json.dumps({'kind':interference,'foreground_revision':foreground['revision'],'background_published':False}))


def test_out_of_bound_to_field_refuses_without_stale_success(tmp_path,monkeypatch,record_property):
    """Full producer knows the new source; regional capture must own it or refuse."""
    import contextlib
    from amiga_reversing.disasm import restoration_owner_definitions as owners
    source=tmp_path/'source.s';source.write_text(SOURCE.with_name('two-owners.s').read_text().replace('move.w 2(a0),d1','move.w 10(a0),d1'))
    entered,release=Event(),Event();native=dc.reconcile_artifact;calls=[]
    def gate(*a,**kw):
        result=native(*a,**kw);calls.append(True)
        if len(calls)==1:entered.set();assert release.wait(20)
        return result
    with fixture_backend('append-first'),project_fixture(source_path=source) as f,real_server() as origin:
        f['offsets']={'records':30,'candidate':38};c=Session(origin,f);other=Session(origin,f)
        c.call('state',migrate_current_definitions=True);concurrency.prepare_owner_jobs(c)
        params={'layout_id':'pairs','offset':0,'width':8,'kind':'array','array_count':2,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'}
        with monkeypatch.context() as patch:
            patch.setattr(dc,'reconcile_artifact',gate)
            a=cases.mutate(c,'target.data_block.element.set',params,wait_ready=False);assert entered.wait(15)
            try:b=cases.mutate(other,'target.data_block.element.set',{'layout_id':'tail','offset':0,'width':4,'kind':'array',
                'array_count':1,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'})
            finally:release.set()
            with pytest.raises(cases.OperationRefusal,match='array frontier incomplete') as refusal:c.complete(a)
        assert c.ready()['revision']==b['revision'] and 'Pair_second(a0)' not in cases.source(c)
        with accepted_owner(f) as current:
            doc=current.document()
            candidate=owners.apply(doc,current.store.target_directory,current.store.bound_source,'target.data_block.element.set',params,
                intent_identity='current_definition:'+current.revision,accepted_owner=current.owner)
            clean,artifact,_=dc.migrate(current.original,candidate['policy'],member=current.owner,load_address=0x1000,entry_address=0x1000,
                source_revision='independent-coalescing-source-oracle',capture_source_definitions=True)
            with contextlib.closing(artifact):text,_=artifact.inline_source_text_with_profile()
        assert 'Pair_second' in text and 'Pair_SIZEOF' in text
        record_property('array_source_refusal',json.dumps({'native_failure':refusal.value.payload.get('reconciliation'),
            'foreground_retained':True,'full_native_source':text,'full_array_count':{r['consumer']:r['array_count'] for r in clean['source_dependencies']['rows'] if r['kind']==11}}))


@pytest.mark.parametrize('disk',[False,True],ids=['raw','canonical-disk'])
@pytest.mark.parametrize('count',[0,64])
def test_array_frontier_actual_work_and_frozen_bytes(tmp_path,disk,count,monkeypatch,record_property):
    from tests.restore_workflow import persistent_session as fixtures
    from tests.test_restore_append_region_frontier import Client
    from tests.test_restore_binding_program import full_oracle
    from tests.restore_workflow.scope import measured,set_phase
    from tests.restore_workflow.index_budget import violations
    from amiga_reversing.disasm.target_metadata import TargetMetadata,target_metadata_json_payload
    from tests import test_disk_set
    text=SOURCE.with_name('two-owners.s').read_text()+' moveq #0,d3\n rts\n'*count
    metadata=target_metadata_json_payload(TargetMetadata(target_type='raw_binary',entry_register_seeds=()))
    metadata['seeded_code_entrypoints']=[{'hunk':0,'addr':46+4*n,'name':'unrelated_'+str(n),
        'seed_origin':'manual_analysis','review_status':'seeded','citation':'Independent code root.'} for n in range(count)]
    monkeypatch.setattr(fixtures,'_fixture_source',lambda *args:(text,metadata))
    disk_fixture=test_disk_set.fixture
    monkeypatch.setattr(test_disk_set,'fixture',lambda *a,**kw:disk_fixture(*a,**{**kw,'return_offset':22}))
    with fixtures.fixture_case(tmp_path,disk) as (f,route),real_server() as origin:
        f={**f,'offsets':{'records':30,'candidate':38},'evidence_offset':0,**({'media_paths':route['media_paths']} if disk else {})}
        c=Client(origin,f);other=Client(origin,f);c.call('state',migrate_current_definitions=True,storage_backend='append-first');concurrency.prepare_owner_jobs(c)
        base=c.ready()['revision'];entered,release=Event(),Event();native=dc.reconcile_artifact;calls=[]
        def gate(*a,**kw):
            value=native(*a,**kw);calls.append(True)
            if len(calls)==1:entered.set();assert release.wait(30)
            return value
        set_phase('array_frontier')
        with measured(read_sets=True,allocation_counts=True,separate_jobs=True) as work,monkeypatch.context() as patch:
            patch.setattr(dc,'reconcile_artifact',gate)
            a=cases.mutate(c,'target.data_block.element.set',{'layout_id':'pairs','offset':0,'width':8,'kind':'array',
                'array_count':2,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'},wait_ready=False)
            assert entered.wait(15)
            try:b=cases.mutate(other,'target.data_block.element.set',{'layout_id':'tail','offset':0,'width':4,'kind':'array',
                'array_count':1,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'})
            finally:release.set()
            a=c.complete(a)
            for offset in (12,24):assert 'Pair_second' in str(c.call('inspect',source_offset=offset,expected_revision=a['revision'],include_outgoing_references=True))
        assert a['job']['discarded_work']==a['job']['retried_work']==0 and len(calls)==2
        jobs={k:v for k,v in work.items() if k.endswith(':semantic_job')}
        assert jobs and not any(r.get('document_calls') for r in jobs.values())
        for row in jobs.values():
            for key in row.get('append_body_keys',{}):
                p=key.split('\x1f')
                assert not (len(p)==4 and p[2]=='accepted_source_program' and int(p[3].split(':')[1],16)>=46),'unrelated source entered the frontier'
        full_oracle(f,route)
        if count==0:
            proof=c.call('verify',expected_revision=a['revision'],**({} if disk else {'binary_assets':True}))
            assert proof['exact'];record_property('array_frozen_bytes',json.dumps(proof))
        with fresh_server() as (fresh,_):
            cold=Client(fresh,f);cases.undo(cold,b['action']);cases.undo(cold,a['action']);assert cold.ready()['revision']==base
        profiles={}
        for name,saved in (('foreground',b),('background',a)):
            profile=saved['job']['reconciliation'];passes=[profile['accepted_program_work']]
            if 'array_frontier_reconciliation' in profile:passes.append(profile['array_frontier_reconciliation']['native_work'])
            profiles[name]={'native_paired_runs':len(passes),
                'allocation_requests':sum(p['native_allocation_calls'] for p in passes),
                'requested_bytes':sum(p['native_allocation_requested_bytes'] for p in passes),
                'per_pass':passes,'response_analysis_runs':saved['semantic_analysis_runs']}
        record_property('array_work',json.dumps({'disk':disk,'code_roots':count,'per_job':profiles,'work':work,'cap_failures':violations(work)}))
