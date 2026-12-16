"""One exact-root array frontier, through the ordinary participant publisher."""
import json
from threading import Event
import pytest
from tests.restore_workflow.fixture import fixture_backend,project_fixture,real_server,SOURCE,accepted_owner,fresh_server
from tests.restore_workflow.run import Session
from tests.restore_workflow import cases,concurrency
from amiga_reversing.tools import definition_checkpoint as dc,source_definition_records as records


def test_normal_physical_update_consumes_accepted_exact_root_preimage(record_property,monkeypatch):
    from amiga_reversing.tools.definition_type_scopes import WiderAnalysisRequired
    from amiga_reversing.tools import definition_resources as resources,definition_physical_participant as participant
    import sys
    lifetimes=[];close=participant.AcceptedPhysicalPreimage.close
    def released(self):
        had=bool(self.source_plan.cells);close(self)
        if had:
            assert not self.source_plan.cells and self.source_plan.current is None and self.source is None and self.inputs is None
            lifetimes.append('released')
    monkeypatch.setattr(participant.AcceptedPhysicalPreimage,'close',released)
    kernel=records.reconcile_owned_binding
    footprints=[]
    def no_replay(*args,**kw):
        from types import SimpleNamespace
        imp=kw['accepted_inputs'].preimage
        expected,primary=next(iter(imp.source_plan.cells.values()))
        changed=list(expected);changed[2]+=1
        with pytest.raises(ValueError,match='payload differs'):imp.source_plan.normalize(changed,imp.inputs.current)
        wrong=SimpleNamespace(owner=imp.inputs.current.owner,store=imp.inputs.current.store,root_binding=object())
        with pytest.raises(ValueError,match='root/operation'):imp.source_plan.normalize(expected,wrong)
        assert imp.source_plan.normalize(expected,imp.inputs.current) is primary
        def graph(roots):
            found={};stack=list(roots)
            while stack:
                item=stack.pop()
                if id(item) in found:continue
                found[id(item)]=item
                if isinstance(item,dict):stack.extend(item.keys());stack.extend(item.values())
                elif isinstance(item,(tuple,list)):stack.extend(item)
            return found
        before=imp.before
        shared=graph([before['source_selections'],before['source_globals'],before['definitions']['labels'],imp.observed,
            *(pair[1] for pair in imp.source_plan.cells.values())])
        reachable=graph([imp.source,imp.source_plan.cells,imp.labels,imp.observed])
        extra=[v for k,v in reachable.items() if k not in shared and isinstance(v,(dict,list,tuple))]
        footprints.append({'selected_python_reachable_bytes':sum(sys.getsizeof(v) for v in reachable.values()),
            'additional_snapshot_containers':len(extra),'additional_snapshot_container_bytes':sum(sys.getsizeof(v) for v in extra),
            'scope':'sys.getsizeof reachable objects; shared identities once; not allocator traffic or process peak'})
        try:return kernel(*args,**kw)
        except WiderAnalysisRequired as exc:raise ValueError('preimage lane attempted owner replay: '+str(exc)) from exc
    monkeypatch.setattr(records,'reconcile_owned_binding',no_replay)
    with fixture_backend('append-first'),project_fixture(source_path=SOURCE.with_name('two-owners.s')) as f,real_server() as origin:
        f['offsets']={'records':30,'candidate':38}
        c=Session(origin,f);c.call('state',migrate_current_definitions=True);concurrency.prepare_owner_jobs(c)
        base=c.ready()['revision']
        saved=cases.mutate(c,'target.data_block.element.set',{'layout_id':'pairs','offset':0,'width':8,'kind':'array',
            'array_count':2,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'})
        profile=saved['job']['reconciliation']
        assert 'accepted_program_work' in profile,json.dumps(profile)
        work=profile['accepted_program_work']
        assert work.get('semantic_runs',2)==1,'accepted exact-root preimage was solved and captured again'
        assert work['native_working_set']=={'lookup_extent':46,'original_extent':46,'coverage':'certified-prefix','code_map_extent':46}
        assert work['preimage']['physical_pin']['revision']==base
        assert work['preimage']['owned_source_cells']>0 and work['preimage']['owned_observation_sites']>0
        cases.clean_reopen_agreement(c)
        cases.undo(c,saved['action']);assert c.ready()['revision']==base
        record_property('accepted_physical_preimage',json.dumps(work))
        assert lifetimes and len(lifetimes)==len(footprints)
        record_property('accepted_preimage_memory',json.dumps({'preimages':footprints,'released':len(lifetimes)}))


@pytest.mark.parametrize('damage',['missing','incomplete','unknown_program','runtime_alias'])
def test_normal_physical_preimage_never_invents_missing_or_unknown_ownership(damage,monkeypatch):
    from tests.restore_workflow.fixture import accepted_owner
    from amiga_reversing.tools import definition_resources as resources,definition_owned_program as owned
    from amiga_reversing.tools.definition_append_current import rk,digest
    from amiga_reversing.tools.definition_append_store import PrimaryRecord,canonical
    import copy
    with fixture_backend('append-first'),project_fixture(source_path=SOURCE.with_name('two-owners.s')) as f,real_server() as origin:
        f['offsets']={'records':30,'candidate':38}
        c=Session(origin,f);c.call('state',migrate_current_definitions=True);concurrency.prepare_owner_jobs(c)
        # Disposable corruption of logical coverage, with valid extent hashes:
        # the normal consumer must validate meaning, not rely on a read error.
        with accepted_owner(f) as current:
            key=rk(current.owner,'source_globals/runtime_aliases','$') if damage=='runtime_alias' else rk(current.owner,owned.PROOFS,owned.key(0,0))
            record=current.access.get(current.tree,key);body=copy.deepcopy(record['body'])
            if damage=='incomplete':body[2]=False
            if damage=='unknown_program':
                row=next(r for r in body[3] if r['kind']==18);wrapper=json.loads(row['semantic_inputs_json'])
                wrapper['native']['complete']=False;wrapper['native_sha256']=dc.sha(dc.canonical(wrapper['native']))
                row['semantic_inputs_json']=dc.canonical(wrapper).decode()
            if damage=='runtime_alias':body=[{'source_section_index':0,'source_offset':0,'runtime_address':4096,'name':'external_alias'}]
            changed=None if damage=='missing' else PrimaryRecord({**record['header'],'logical_record_meaning':digest(body),'record_bytes':len(canonical(body))},body)
            pin=current.store.commit({key:changed},expected=current.root_binding)
        def forbidden(*a,**kw):raise AssertionError('invalid preimage attempted native work or owner replay')
        with monkeypatch.context() as patch:
            patch.setattr(dc,'reconcile_artifact',forbidden)
            with pytest.raises(cases.OperationRefusal,match='ownership absent|incomplete|closure unknown|alias contribution'):
                cases.mutate(c,'target.data_block.element.set',{'layout_id':'pairs','offset':0,'width':8,'kind':'array',
                    'array_count':2,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'})
        assert c.ready()['revision']==pin.revision


def test_normal_new_physical_reader_refuses_staged_preimage_without_losing_foreground(tmp_path,monkeypatch):
    source=tmp_path/'new-consumer.s'
    source.write_text(SOURCE.with_name('two-owners.s').read_text()+'\n lea records(pc),a3\n move.w 2(a3),d4\n rts\n')
    entered,release=Event(),Event();native=dc.reconcile_artifact;calls=[]
    def held(*args,**kw):
        value=native(*args,**kw);calls.append(True)
        if len(calls)==1:entered.set();assert release.wait(30)
        return value
    with fixture_backend('append-first'),project_fixture(source_path=source) as f,real_server() as origin:
        f['offsets']={'records':30,'candidate':38}
        c=Session(origin,f);other=Session(origin,f);c.call('state',migrate_current_definitions=True);concurrency.prepare_owner_jobs(c)
        base=c.ready()['revision'];held_export=c.call('export',revision=base,binary_assets=True)['package']
        with monkeypatch.context() as patch:
            patch.setattr(dc,'reconcile_artifact',held)
            a=cases.mutate(c,'target.data_block.element.set',{'layout_id':'pairs','offset':0,'width':8,'kind':'array',
                'array_count':2,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'},wait_ready=False)
            assert entered.wait(15),c.complete(a)
            try:
                foreground=cases.mutate(other,'target.code.seed',{'hunk':0,'addr':46,'name':'new_physical_reader'})
                view=other.call('inspect',source_offset=50,expected_revision=foreground['revision'],include_outgoing_references=True)
                assert view['source_offset']==50
            finally:release.set()
            with pytest.raises(cases.OperationRefusal,match='conflict') as refused:c.complete(a)
        assert c.ready()['revision']==foreground['revision']
        assert c.call('export',revision=base,binary_assets=True)['package']==held_export
        assert c.call('inspect',source_offset=50,expected_revision=foreground['revision'],include_outgoing_references=True)==view
        assert refused.value.payload['retried_work']==0
        cases.clean_reopen_agreement(c)
        with fresh_server() as (fresh,_):
            cold=Session(fresh,f);cases.undo(cold,foreground['action']);assert cold.ready()['revision']==base


def test_incomplete_after_contribution_refuses_without_owner_replay_and_preserves_note(monkeypatch,record_property):
    from amiga_reversing.tools.definition_type_scopes import WiderAnalysisRequired
    from amiga_reversing.tools.definition_append_current import AppendCurrent
    entered,release=Event(),Event();kernel=records.reconcile_owned_binding;calls=[]
    def missing(*args,**kw):
        value=kernel(*args,**kw);calls.append(value[1]);entered.set();assert release.wait(30)
        raise WiderAnalysisRequired('injected incomplete after-state contribution')
    def no_document(*args,**kw):raise AssertionError('incomplete accepted output attempted owner replay')
    with fixture_backend('append-first'),project_fixture(source_path=SOURCE.with_name('two-owners.s')) as f,real_server() as origin:
        f['offsets']={'records':30,'candidate':38}
        c=Session(origin,f);other=Session(origin,f);c.call('state',migrate_current_definitions=True);concurrency.prepare_owner_jobs(c)
        base=c.ready()['revision']
        with monkeypatch.context() as patch:
            patch.setattr(records,'reconcile_owned_binding',missing);patch.setattr(AppendCurrent,'document',no_document)
            pending=cases.mutate(c,'target.data_block.element.set',{'layout_id':'pairs','offset':0,'width':8,'kind':'array',
                'array_count':2,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'},wait_ready=False)
            assert entered.wait(15),c.complete(pending)
            try:
                foreground=cases.mutate(other,'comment.edit',{'text':'Retained while after-state ownership is incomplete.'},offset=12)
                view=other.call('inspect',source_offset=12,expected_revision=foreground['revision'],include_outgoing_references=True)
            finally:release.set()
            with pytest.raises(cases.OperationRefusal,match='accepted physical producer output is incomplete') as refused:c.complete(pending)
        assert len(calls)==1 and c.ready()['revision']==foreground['revision']
        assert c.call('inspect',source_offset=12,expected_revision=foreground['revision'],include_outgoing_references=True)==view
        cases.undo(c,foreground['action']);assert c.ready()['revision']==base
        record_property('incomplete_after',json.dumps({'fault':'injected ownership refusal after actual native output',
            'native_work':calls[0],'failed_job_discarded':refused.value.payload['discarded_work'],
            'failed_job_retried':refused.value.payload['retried_work'],'foreground_note_preserved':True,'exact_inverse':True}))


@pytest.mark.parametrize('after_native',[False,True],ids=['before-native','after-native'])
@pytest.mark.parametrize('crosses_old_bound',[False,True],ids=['bounds','changed-source'])
def test_normal_array_frontier_propagates_without_discard(after_native,crosses_old_bound,tmp_path,monkeypatch,record_property):
    entered,release=Event(),Event();jobs=[];kernels=[];native=dc.reconcile_artifact;kernel=records.reconcile_owned_binding
    def count_kernel(*a,**kw):
        try:value=kernel(*a,**kw)
        except Exception as exc:
            kernels.append({'refusal':str(exc)});raise
        if crosses_old_bound:
            from tests.test_restore_typed_contribution_contract import _check_paired_record_uses
            raw=kw['accepted_inputs'].native_output[0]
            for program in raw['programs']:
                generation=program['generation']
                assert generation['work']['instruction_array_adopted']==1
                assert generation['work']['instruction_array_clone_bytes']==0
                if any(o['symbol_ref'].get('symbolic_addend_multiplier')==2 for i in generation['instructions'] for o in i['encoding_operands']):
                    _check_paired_record_uses(dc.cb._platform_file_dll(dc.ROOT),generation)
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
        assert len(jobs)==2 and len(kernels)==3,'two jobs plus one explicit exact-root propagation'
        assert sum(k['semantic_runs'] for k in kernels)==3,'every actual after-state solve is charged'
        assert a['job']['discarded_work']==a['job']['retried_work']==0
        assert a['semantic_analysis_runs']==2 and b['semantic_analysis_runs']==1
        frontier=a['job']['reconciliation']['array_frontier_reconciliation']
        assert frontier['retained_records']>0 and frontier['changed_projection_records']>0
        assert frontier['whole_owner_document_materialized'] is False
        if crosses_old_bound:assert 'Pair_second' in str(c.call('inspect',source_offset=24,expected_revision=a['revision'],include_outgoing_references=True))
        if crosses_old_bound:
            with pytest.raises(cases.OperationRefusal,match='stale_revision'):
                c.call('inspect',source_offset=24,expected_revision=b['revision'],include_outgoing_references=True)
            delta=c.call('query',kind='source_diff',base_revision=b['revision'],revision=a['revision'])
            assert any(row['source_offset']==24 for row in delta['source_decisions'])
        cases.clean_reopen_agreement(c)
        with accepted_owner(f) as current:
            actual={r['consumer']:(r['array_count'],r['array_index']) for r in current.document()['source_dependencies']['rows'] if r['kind']==11}
        assert {k:actual[k] for k in (12,20,24)}=={12:(3,2),20:(3,0),24:(3,0)}
        assert c.call('export',revision=base,binary_assets=True)['package']==held
        if crosses_old_bound and after_native:
            split=cases.mutate(c,'target.data_block.element.set',{'layout_id':'tail','offset':0,'width':4,'kind':'array',
                'array_count':1,'array_stride':4,'binding_kind':'custom_struct','type_id':'Other'})
            assert 'Pair_second' not in str(c.call('inspect',source_offset=24,expected_revision=split['revision'],include_outgoing_references=True))
            cases.clean_reopen_agreement(c)
            from tests.test_restore_binding_program import full_oracle
            full_oracle(f,{},compare_effect_sites=kernels[0]['preimage']['source_sites'])
            cases.undo(c,split['action']);assert c.ready()['revision']==a['revision']
        with fresh_server() as (fresh,_):
            cold=Session(fresh,f)
            cases.undo(cold,b['action']);cases.clean_reopen_agreement(cold)
            assert 'Pair_second(a1)' not in cases.source(cold)
            if crosses_old_bound:assert 'Pair_second' not in str(cold.call('inspect',source_offset=24,expected_revision=cold.ready()['revision']))
            else:assert 'Pair_second(a0)' in cases.source(cold)
            cases.undo(cold,a['action']);assert cold.ready()['revision']==base
        record_property('array_frontier',json.dumps({'after_native':after_native,'jobs':len(jobs),'native_producer_invocations':len(kernels),'native_semantic_runs':sum(k['semantic_runs'] for k in kernels),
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
            assert entered.wait(15),c.complete(a)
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
            assert entered.wait(15),c.complete(a)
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


def test_same_root_proof_keeps_fresh_consumed_extent_guard(monkeypatch):
    from amiga_reversing.tools import definition_physical_participant as participant,definition_owned_program as owned
    from amiga_reversing.tools.definition_append_store import AppendStore
    from amiga_reversing.tools.definition_append_current import rk
    with fixture_backend('append-first'),project_fixture(source_path=SOURCE.with_name('two-owners.s')) as f,real_server() as origin:
        f['offsets']={'records':30,'candidate':38}
        c=Session(origin,f);c.call('state',migrate_current_definitions=True);concurrency.prepare_owner_jobs(c)
        base=c.ready()['revision'];sealed=[];restores=[]
        publication=participant.Result.publication_changes;commit=AppendStore.commit;require=participant.Claims.require
        def proof(claims,current,**kw):
            assert claims.pin!=current.root_binding,'same-root logical proof was redundantly reconstructed'
            return require(claims,current,**kw)
        def publish(result,current,batch):
            value=publication(result,current,batch)
            sealed.append(current.store.find(current.tree,rk(current.owner,owned.PROOFS,owned.key(0,24))))
            return value
        def intercepted(store,*args,**kwargs):
            gate=kwargs.get('gate',lambda phase:None)
            def corrupt(phase):
                gate(phase)
                if phase!='head_synced':return
                ref=sealed[-1]
                with store.data.open('r+b') as stream:
                    stream.seek(ref.offset);old=stream.read(1);stream.seek(ref.offset);stream.write(bytes([old[0]^1]));stream.flush()
                restores.append((store.data,ref.offset,old))
            return commit(store,*args,**{**kwargs,'gate':corrupt})
        try:
            with monkeypatch.context() as patch:
                patch.setattr(participant.Claims,'require',proof);patch.setattr(participant.Result,'publication_changes',publish)
                patch.setattr(AppendStore,'commit',intercepted)
                with pytest.raises(cases.OperationRefusal,match='changed|digest|identity|bytes differ'):
                    cases.mutate(c,'target.data_block.element.set',{'layout_id':'pairs','offset':0,'width':8,'kind':'array',
                        'array_count':2,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'})
        finally:
            for path,offset,old in restores:
                with path.open('r+b') as stream:stream.seek(offset);stream.write(old);stream.flush()
        assert restores and c.ready()['revision']==base


@pytest.mark.parametrize('source_change',[False,True],ids=['bounds','source-change'])
@pytest.mark.parametrize('disk',[False,True],ids=['raw','canonical-disk'])
@pytest.mark.parametrize('count',[0,64])
def test_array_frontier_actual_work_and_frozen_bytes(tmp_path,disk,count,source_change,monkeypatch,record_property,unrelated_owners=0,unrelated_history=0):
    from tests.restore_workflow import persistent_session as fixtures
    from tests.test_restore_append_region_frontier import Client
    from tests.test_restore_binding_program import full_oracle
    from tests.restore_workflow.scope import measured,set_phase
    from tests.restore_workflow.index_budget import violations
    from amiga_reversing.disasm.target_metadata import TargetMetadata,target_metadata_json_payload
    from tests import test_disk_set
    text=SOURCE.with_name('two-owners.s').read_text()+' moveq #0,d3\n rts\n'*count
    if source_change:text=text.replace('move.w 2(a0),d1','move.w 10(a0),d1')
    metadata=target_metadata_json_payload(TargetMetadata(target_type='raw_binary',entry_register_seeds=()))
    metadata['seeded_code_entrypoints']=[{'hunk':0,'addr':46+4*n,'name':'unrelated_'+str(n),
        'seed_origin':'manual_analysis','review_status':'seeded','citation':'Independent code root.'} for n in range(count)]
    monkeypatch.setattr(fixtures,'_fixture_source',lambda *args:(text,metadata))
    disk_fixture=test_disk_set.fixture
    monkeypatch.setattr(test_disk_set,'fixture',lambda *a,**kw:disk_fixture(*a,**{**kw,'return_offset':22}))
    with fixtures.fixture_case(tmp_path,disk,extra_owners=unrelated_owners) as (f,route),real_server() as origin:
        f={**f,'offsets':{'records':30,'candidate':38},'evidence_offset':0,**({'media_paths':route['media_paths']} if disk else {})}
        c=Client(origin,f);other=Client(origin,f);c.call('state',migrate_current_definitions=True,storage_backend='append-first');concurrency.prepare_owner_jobs(c)
        for n in range(unrelated_history):cases.mutate(c,'comment.edit',{'text':'Independent history '+str(n)},offset=28)
        base=c.ready()['revision'];entered,release=Event(),Event();native=dc.reconcile_artifact;calls=[]
        def gate(*a,**kw):
            value=native(*a,**kw);calls.append(True)
            if len(calls)==1:entered.set();assert release.wait(30)
            return value
        set_phase('array_background')
        with measured(read_sets=True,allocation_counts=True,separate_jobs=True) as work,monkeypatch.context() as patch:
            patch.setattr(dc,'reconcile_artifact',gate)
            a=cases.mutate(c,'target.data_block.element.set',{'layout_id':'pairs','offset':0,'width':8,'kind':'array',
                'array_count':2,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'},wait_ready=False)
            assert entered.wait(15),c.complete(a)
            try:
                set_phase('array_foreground')
                b=cases.mutate(other,'target.data_block.element.set',{'layout_id':'tail','offset':0,'width':4,'kind':'array',
                    'array_count':1,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'})
                assert other.call('inspect',source_offset=24,expected_revision=b['revision'],include_outgoing_references=True)
            finally:release.set()
            set_phase('array_background')
            a=c.complete(a)
            for offset in (12,24):assert 'Pair_second' in str(c.call('inspect',source_offset=offset,expected_revision=a['revision'],include_outgoing_references=True))
        assert a['job']['discarded_work']==a['job']['retried_work']==0 and len(calls)==2
        jobs={k:v for k,v in work.items() if k.endswith(':semantic_job')}
        assert jobs and not any(r.get('document_calls') for r in jobs.values())
        semantic_owner=a['job']['reconciliation']['accepted_program_work']['preimage']['owner']
        for phase,row in work.items():
            if phase.startswith('__'):continue
            for key in row.get('append_body_keys',{}):
                p=key.split('\x1f')
                assert not (len(p)==4 and p[2]=='accepted_source_program' and (p[0]!=semantic_owner or int(p[3].split(':')[1],16)>=46)),'unrelated source entered the frontier'
        full_oracle(f,route,compare_effect_sites=a['job']['reconciliation']['accepted_program_work']['preimage']['source_sites'])
        if count==0:
            proof=c.call('verify',expected_revision=a['revision'],**({} if disk else {'binary_assets':True}))
            assert proof['exact'];record_property('array_frozen_bytes',json.dumps(proof))
        with fresh_server() as (fresh,_):
            cold=Client(fresh,f);cases.undo(cold,b['action']);cases.undo(cold,a['action']);assert cold.ready()['revision']==base
        profiles={}
        for name,saved in (('foreground',b),('background',a)):
            profile=saved['job']['reconciliation'];passes=[profile['accepted_program_work']]
            if 'array_frontier_reconciliation' in profile:passes.append(profile['array_frontier_reconciliation']['native_work'])
            profiles[name]={'native_invocations':len(passes),'native_semantic_runs':sum(p['semantic_runs'] for p in passes),
                'allocation_requests':sum(p['native_allocation_calls'] for p in passes),
                'requested_bytes':sum(p['native_allocation_requested_bytes'] for p in passes),
                'per_pass':passes,'response_analysis_runs':saved['semantic_analysis_runs']}
            assert all(p['native_working_set']['lookup_extent']==46 and p['native_working_set']['original_extent']==46+4*count for p in passes)
            assert passes[0]['input_preparation']['uses']==1
            assert all(p['input_preparation']['workspace_allocations']==1 for p in passes)
            if len(passes)>1:
                assert passes[1]['input_preparation']['uses']==2
                assert passes[1]['ffi_constructed_bytes']<passes[0]['ffi_constructed_bytes']
        # Each save owns its dispatch, native job, commit, observation and real
        # composite current view. Keep the two-commit aggregate diagnostic too;
        # its sync count must not be interpreted as one standalone commit.
        saves={}
        for name in ('foreground','background'):
            selected={'__coverage__':work['__coverage__'],**{k:v for k,v in work.items() if k.startswith('array_'+name+':')}}
            totals={}
            for k,row in selected.items():
                if k.startswith('__'):continue
                for key,value in row.items():
                    if type(value) in (int,float):totals[key]=totals.get(key,0)+value
            saves[name]={'totals':totals,'index_cap_failures':violations(selected),
                'native_request_cap':350,'native_request_cap_pass':profiles[name]['allocation_requests']<=350}
        record_property('array_work',json.dumps({'disk':disk,'code_roots':count,'source_change':source_change,
            'unrelated_owners':unrelated_owners,'unrelated_history':unrelated_history,
            'per_job':profiles,'per_save':saves,'work':work,'schedule_diagnostic_cap_failures':violations(work),
            'schedule_commits':2,'schedule_native_invocations':3,'schedule_native_semantic_runs':sum(p['native_semantic_runs'] for p in profiles.values())}))
        failures={name:{'index':row['index_cap_failures'],
            'native_requests':profiles[name]['allocation_requests']} for name,row in saves.items()
            if row['index_cap_failures'] or not row['native_request_cap_pass']}
        assert not failures,failures


def test_full_capture_owned_array_transfer_and_fault_cleanup(record_property):
    """Same capture as the regional producer, including failed ownership moves."""
    import ctypes as C
    import contextlib
    with fixture_backend('append-first'),project_fixture(source_path=SOURCE.with_name('two-owners.s')) as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True);concurrency.prepare_owner_jobs(c)
        with accepted_owner(f) as current:
            doc=current.document()
            _,artifact,_=dc.migrate(current.original,doc['policy'],member=current.owner,load_address=0x1000,entry_address=0x1000,
                source_revision='independent-capture-ownership-control',capture_source_definitions=True)
        with contextlib.closing(artifact):
            dll=artifact._dll;capture=dll.platform_file_definition_checkpoint_canonical_program_json_alloc
            capture.argtypes=[C.c_void_p,C.POINTER(C.c_void_p)];capture.restype=C.c_int
            def attempt():
                out=C.c_void_p()
                try:
                    rc=capture(artifact._handle,C.byref(out))
                    return rc,C.string_at(out.value) if out.value else None
                finally:
                    if out.value:dll.platform_file_free_text(out)
            rc,expected=attempt();assert rc==0
            work=json.loads(expected)['work']
            assert work['instruction_array_adopted']==1 and work['instruction_array_clone_bytes']==0
            failures=successes=0
            for threshold in range(1,41):
                try:
                    dll.m68k_allocation_fail_after(C.c_size_t(threshold))
                    rc,value=attempt()
                finally:
                    dll.m68k_allocation_fail_after(C.c_size_t(0));dll.m68k_allocation_clear_failure()
                if rc:failures+=1;assert value is None
                else:successes+=1;assert value==expected
                assert attempt()==(0,expected),'accepted plan was changed or freed by a failed capture'
            assert failures and successes
        record_property('capture_ownership',json.dumps({'full_producer':True,'native_work':work,
            'fault_thresholds':40,'failures':failures,'successes':successes,'held_plan_unchanged_after_each':True}))


@pytest.mark.parametrize('damage',['missing','wrong_size'])
def test_source_operand_abi_refuses_before_ffi(damage):
    from types import SimpleNamespace
    image=SimpleNamespace(m68k_render_source_generation_create_v2=None,platform_file_source_definitions_raw_path_create_v2=None)
    if damage=='wrong_size':image.m68k_render_source_instruction_size_v3=lambda:1
    with pytest.raises(ValueError,match='ABI.*re-admission'):records.require_body_abi(image)


@pytest.mark.parametrize('fault_position',[1,100,220])
def test_operation_native_preparation_fault_releases_owned_input(tmp_path,monkeypatch,fault_position):
    """A real worker failure after input admission owns no accepted output."""
    import ctypes as C
    init=records.AcceptedProgramPreparation.__init__;close=records.AcceptedProgramPreparation.close
    kernel=records.reconcile_owned_binding;closed=[];injected=[];failures=[]
    def prepare(self,*args,**kw):
        init(self,*args,**kw)
        before,selected,lo,hi=args[2:6]
        with pytest.raises(ValueError,match='subject/control/lifetime'):
            self.require({**before,'member':'wrong-owner'},selected,lo,hi)
        self.require(before,selected,lo,hi)
        injected.append(True);self.dll.m68k_allocation_fail_after(C.c_size_t(fault_position))
    def run(*args,**kw):
        try:return kernel(*args,**kw)
        finally:
            failures.append(bool(args[3].m68k_allocation_failed()))
            args[3].m68k_allocation_fail_after(C.c_size_t(0));args[3].m68k_allocation_clear_failure()
    def release(self):
        live=bool(self.handle.value);close(self)
        if live:
            counts=(C.c_uint64*3)();function=self.dll.m68k_accepted_region_input_lifetimes
            function.argtypes=[C.POINTER(C.c_uint64)];function.restype=None;function(counts)
            closed.append(tuple(counts));assert counts[2]==0
    with fixture_backend('append-first'),project_fixture(source_path=SOURCE.with_name('two-owners.s')) as f,real_server() as origin:
        f['offsets']={'records':30,'candidate':38}
        c=Session(origin,f);c.call('state',migrate_current_definitions=True);concurrency.prepare_owner_jobs(c)
        base=c.ready()['revision']
        with monkeypatch.context() as patch:
            patch.setattr(records.AcceptedProgramPreparation,'__init__',prepare)
            patch.setattr(records.AcceptedProgramPreparation,'close',release)
            patch.setattr(records,'reconcile_owned_binding',run)
            result=None
            try:result=cases.mutate(c,'target.data_block.element.set',{'layout_id':'pairs','offset':0,'width':8,'kind':'array',
                'array_count':2,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'})
            except cases.OperationRefusal:pass
            assert bool(result is None)==any(failures),{'actual_allocator_fault':failures,'result':result}
        assert injected and closed
        if result is not None:
            # A former paired-run fault position can be beyond the new single
            # phase's actual allocations. Keep that as an intact control;
            # every actual injected fault must still discard without a retry.
            cases.undo(c,result['action'])
        assert c.ready()['revision']==base
        saved=cases.mutate(c,'target.data_block.element.set',{'layout_id':'pairs','offset':0,'width':8,'kind':'array',
            'array_count':2,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'})
        assert saved['revision']!=base
        cases.undo(c,saved['action']);assert c.ready()['revision']==base


def test_incomplete_native_metadata_loan_refuses_without_owner_replay(monkeypatch):
    from amiga_reversing.tools.definition_append_current import AppendCurrent
    import ctypes as C
    init=records.AcceptedProgramPreparation.__init__;loans=[]
    def incomplete(self,*args,**kw):
        init(self,*args,**kw)
        configure=self.dll.platform_file_accepted_region_input_coverage_v1
        configure.argtypes=[C.c_void_p,records.U32];configure.restype=C.c_int
        # Deliberately omit a real imported label/physical extent, leaving the
        # raw bytes and host proof unchanged. The native consumer must refuse.
        assert configure(self.handle,41)==0;loans.append(self)
    def no_document(*args,**kw):raise AssertionError('incomplete native loan attempted whole-owner replay')
    with fixture_backend('append-first'),project_fixture(source_path=SOURCE.with_name('two-owners.s')) as f,real_server() as origin:
        f['offsets']={'records':30,'candidate':38}
        c=Session(origin,f);c.call('state',migrate_current_definitions=True);concurrency.prepare_owner_jobs(c)
        base=c.ready()['revision'];view=c.call('inspect',source_offset=24,expected_revision=base,include_outgoing_references=True)
        with monkeypatch.context() as patch:
            patch.setattr(records.AcceptedProgramPreparation,'__init__',incomplete);patch.setattr(AppendCurrent,'document',no_document)
            with pytest.raises(cases.OperationRefusal,match='incomplete|coverage|wider analysis'):
                cases.mutate(c,'target.data_block.element.set',{'layout_id':'pairs','offset':0,'width':8,'kind':'array',
                    'array_count':2,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'})
        assert loans and all(not loan.handle.value for loan in loans)
        assert c.ready()['revision']==base
        assert c.call('inspect',source_offset=24,expected_revision=base,include_outgoing_references=True)==view


@pytest.mark.parametrize('disk,owners,history',[(True,64,0),(False,0,8)],ids=['disk-owner64','raw-history8'])
def test_array_frontier_independent_owner_and_history_axes(tmp_path,disk,owners,history,monkeypatch,record_property):
    test_array_frontier_actual_work_and_frozen_bytes(tmp_path,disk,0,True,monkeypatch,record_property,
        unrelated_owners=owners,unrelated_history=history)
