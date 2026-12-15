"""Real physical layout participants compose only on complete keyed claims."""
import json
import pytest
from tests.restore_workflow.fixture import fixture_backend,project_fixture,real_server,SOURCE
from tests.restore_workflow.run import Session
from tests.restore_workflow.cases import concurrent_semantic_independent,concurrent_conflict

@pytest.mark.parametrize('conflict',[False,True],ids=['independent','shared'])
def test_normal_physical_binding_participants(conflict,record_property):
    with fixture_backend('append-first'),project_fixture(source_path=SOURCE.with_name('two-owners.s')) as fixture,real_server() as origin:
        client=Session(origin,fixture);client.call('state',migrate_current_definitions=True)
        try:result=(concurrent_conflict if conflict else concurrent_semantic_independent)(client)
        except Exception as e:
            record_property('first_failure',json.dumps({'reason':str(e),'evidence':getattr(e,'evidence',{})}))
            raise
        record_property('physical_participants',json.dumps(result))


def test_native_owned_body_reference_follows_its_renamed_definition(record_property):
    """Owned body presence is not a complete reference/import contribution.

    Drive the real native capture/resolver. No rendered text, independent
    scanner or guessed local label supplies the expected physical identity.
    """
    import ctypes as C
    from amiga_reversing.tools.source_symbol_program import Symbol,Use
    from tests.restore_workflow.concurrency import prepare_owner_jobs
    from tests.restore_workflow.cases import mutate
    from tests.restore_workflow.fixture import accepted_owner
    from amiga_reversing.tools import definition_binding_program as bindings,source_definition_records as sr,definition_checkpoint as dc
    with fixture_backend('append-first'),project_fixture(source_path=SOURCE.with_name('two-owners.s')) as fixture,real_server() as origin:
        client=Session(origin,fixture);client.call('state',migrate_current_definitions=True);prepare_owner_jobs(client)
        saved=mutate(client,'target.data_block.element.set',{'layout_id':'tail','offset':0,'width':4,'kind':'array',
            'array_count':1,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'})
        with accepted_owner(fixture) as current:
            before=current.document();plan,(generation,program,keep)=bindings.full_input(before,current)
            assert generation['body_scope']['complete'] is True
            candidates=[(n,s) for n,s in enumerate(generation['symbols']) if s['origin']==1 and s['name']=='tail_record']
            assert len(candidates)==1
            ident,symbol=candidates[0];offset=symbol['offset']
            body=next(r for r in generation['body_units'] if r['source_offset']==offset)
            assert body['kind']=='structured_data' and body['selected_owner']['struct_name']=='Pair'
            assert body['selected_owner']['label']=='tail_record'
            assert not plan.complete_names and (0,offset) in plan.unknown_bodies
            # Capture owns all body extents, but current Use.kind covers only
            # globals/instructions. Resolve a valid symbol rename in those
            # same arrays while retaining the actual owned native body set.
            globals_,global_keep=sr.borrow_source_globals(generation['globals'])
            globals_.source_bodies=program.globals.source_bodies
            ins=(sr.Instruction*len(generation['instructions']))(*(sr.instruction(r,_unresolved_symbols=True) for r in generation['instructions']))
            desired='renamed_tail_record'
            symbols=(Symbol*len(generation['symbols']))(*(sr._record(Symbol,{**r,**({'name':desired} if n==ident else {})}) for n,r in enumerate(generation['symbols'])))
            uses=(Use*len(generation['uses']))(*(sr._record(Use,r) for r in generation['uses']))
            dll=dc.cb._platform_file_dll(dc.ROOT);resolve=dll.m68k_render_source_symbols_resolve
            resolve.argtypes=[C.POINTER(sr.Globals),C.POINTER(sr.Instruction),C.c_size_t,C.POINTER(Symbol),C.c_size_t,C.POINTER(Use),C.c_size_t]
            resolve.restype=C.c_int
            assert resolve(C.byref(globals_),ins,len(ins),symbols,len(symbols),uses,len(uses))==0
            instruction_names=[o.symbol_ref.name.decode() for i in ins for o in i.encoding_operands[:i.encoding_operand_count]]
            assert desired in instruction_names,'control: real instruction consumers must follow the resolved definition'
            actual=next(globals_.source_bodies.owners[n].label.decode() for n in range(globals_.source_bodies.owner_count)
                        if globals_.source_bodies.owners[n].offset==offset)
            record_property('native_body_reference',json.dumps({'body_scope':generation['body_scope'],
                'producer':{'owner':current.owner,'section':0,'offset':offset,'size':body['source_size']},
                'use_kinds':sorted({r['kind'] for r in generation['uses']}),'global_name_coverage':plan.complete_names,
                'actual_body_reference':actual,'expected_body_reference':desired,'instruction_control':desired in instruction_names}))
            assert actual==desired,'native owned body reference is outside the shared definition/use resolver contract'


@pytest.mark.parametrize('interference',['independent','shared_type','namespace'])
def test_post_native_physical_participant_rebase_or_refusal(interference,monkeypatch,record_property):
    from threading import Event,Lock
    from tests.restore_workflow.concurrency import prepare_owner_jobs
    from tests.restore_workflow.cases import mutate,source,OperationRefusal
    from tests.restore_workflow.fixture import fresh_server
    from tests.test_restore_binding_program import full_oracle
    from amiga_reversing.tools import definition_checkpoint as dc
    with fixture_backend('append-first'),project_fixture(source_path=SOURCE.with_name('two-owners.s')) as fixture,real_server() as origin:
        first=Session(origin,fixture);second=Session(origin,fixture)
        first.call('state',migrate_current_definitions=True);prepare_owner_jobs(first)
        base=first.ready()['revision'];frozen=first.call('export',revision=base,binary_assets=True)['package']
        entered,release=Event(),Event();lock=Lock();native=dc.reconcile_artifact;calls=[];outputs=[]
        def retained(*args,**kwargs):
            value=native(*args,**kwargs)
            with lock:
                calls.append(True);initial=len(calls)==1
                if initial:outputs.append(value[1])
            if initial:entered.set();assert release.wait(30)
            return value
        pending=None;failure=None;saved=None;foreground_failure=None;foreground=None
        with monkeypatch.context() as patch:
            patch.setattr(dc,'reconcile_artifact',retained)
            pending=mutate(first,'target.data_block.element.set',{'layout_id':'pairs','offset':0,'width':8,'kind':'array',
                'array_count':2,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'},wait_ready=False)
            assert entered.wait(15),'gate must follow the real native result'
            try:
                if interference=='independent':
                    foreground=mutate(second,'target.data_block.element.set',{'layout_id':'tail','offset':0,'width':4,'kind':'array',
                        'array_count':1,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'})
                    assert 'Pair_second(a1)' in source(second)
                elif interference=='shared_type':
                    foreground=mutate(second,'target.custom_struct_field.rename',{'struct_name':'Pair','offset':2,'name':'changed_shared'})
                    assert 'Pair_changed_shared' in source(second)
                else:
                    foreground=mutate(second,'target.code_label.add',{'hunk':0,'addr':24,'name':'record_pairs'})
                    assert 'record_pairs' in source(second)
                foreground_text=source(second)
                assert not release.is_set() and first.ready()['revision']==foreground['revision']
                assert first.call('export',revision=base,binary_assets=True)['package']==frozen
            except OperationRefusal as error:
                # Unsupported foreground ownership is a real precondition
                # failure, not conflict evidence. Drain the real background
                # job before fixture cleanup, then preserve the same refusal.
                foreground_failure=error
            finally:release.set()
            try:saved=first.complete(pending)
            except OperationRefusal as error:failure=str(error)
        record_property('post_native_result',json.dumps({'interference':interference,'native_calls':len(calls),
            'foreground_before_release':True,'captured_output_retained':len(outputs)==1,'background_refusal':failure,
            'accepted_foreground_revision':foreground['revision'] if foreground else None,'foreground_refusal':str(foreground_failure) if foreground_failure else None,'background_saved':saved is not None}))
        if foreground_failure is not None:raise foreground_failure
        if interference=='independent':
            assert failure is None,'real disjoint post-native participant still refused: '+str(failure)
            assert saved['job']['discarded_work']==saved['job']['retried_work']==0 and len(calls)==2
            assert 'Pair_second(a0)' in source(first) and 'Pair_second(a1)' in source(first)
            full_oracle(fixture,{})
        else:
            assert failure is not None and 'conflict' in failure
            assert first.ready()['revision']==foreground['revision'] and source(first)==foreground_text
            assert 'Pair_second(a0)' not in source(first),'refused background left a partial derived consumer'
            full_oracle(fixture,{})
            with fresh_server() as (fresh,_):
                reopened=Session(fresh,fixture)
                assert reopened.ready()['revision']==foreground['revision'] and source(reopened)==foreground_text
                assert reopened.call('export',revision=base,binary_assets=True)['package']==frozen
                inverse=reopened.call('rollback',expected_revision=foreground['revision'],action_id=foreground['action']['action_id'])
                assert inverse['revision']==base


@pytest.mark.parametrize('count',[0,64])
def test_physical_participant_preparation_does_not_read_unrelated_source(tmp_path,count,monkeypatch,record_property):
    import hashlib
    from tests.restore_workflow.scope import measured,set_phase
    from tests.restore_workflow import concurrency
    original=SOURCE.with_name('two-owners.s').read_text();text=original
    roots=[]
    for n in range(count):
        roots.append({'hunk':0,'addr':46+4*n,'name':'unrelated_'+str(n),
            'seed_origin':'manual_analysis','review_status':'seeded','citation':'Independent public code-root growth.'})
        text+=' moveq #0,d3\n rts\n'
    path=tmp_path/'physical-growth.s';path.write_text(text)
    real=concurrency.prepare_owner_jobs
    def prepared(client,**kwargs):
        result=real(client,**kwargs);set_phase('physical_overlap');return result
    with fixture_backend('append-first'),project_fixture(source_path=path,metadata_fields={'seeded_code_entrypoints':roots}) as fixture,real_server() as origin:
        # The original two-owner prefix and its canonical coordinates do not
        # change. These are real additional native entry roots, not padding.
        fixture['offsets']={'records':30,'candidate':38}
        c=Session(origin,fixture);c.call('state',migrate_current_definitions=True)
        monkeypatch.setattr(concurrency,'prepare_owner_jobs',prepared)
        set_phase('physical_setup');failure=None
        with measured(read_sets=True,allocation_counts=True) as work:
            try:concurrent_semantic_independent(c)
            except Exception as error:failure={'reason':str(error),'evidence':getattr(error,'evidence',{})}
        selected={phase:row for phase,row in work.items() if phase.startswith('physical_overlap:semantic_job')}
        unrelated=[]
        for row in selected.values():
            for key in row.get('append_body_keys',{}):
                parts=key.split('\x1f')
                if len(parts)==4 and parts[2]=='accepted_source_program' and int(parts[3].split(':')[1],16)>=46:unrelated.append(parts[3])
        record_property('physical_preparation',json.dumps({'unrelated_roots':count,
            'source_sha256':hashlib.sha256(text.encode()).hexdigest(),'payload_prefix_sha256':hashlib.sha256(fixture['raw'][:46]).hexdigest(),
            'semantic_work':selected,'original_case_failure':failure,'unrelated_source_keys':sorted(set(unrelated))}))
        assert selected,'physical job scope was not observed'
        assert not unrelated,'physical participant preparation still hydrates unrelated accepted source'
        assert failure is None,'original independent physical transaction remains red: '+str(failure)


def test_real_completeness_supports_have_distinct_physical_producers(record_property):
    from tests.restore_workflow.concurrency import prepare_owner_jobs
    from tests.restore_workflow.fixture import accepted_owner,fresh_server
    from tests.restore_workflow.cases import mutate
    from tests.test_restore_binding_program import full_oracle
    from amiga_reversing.tools import definition_binding_program as bindings
    with fixture_backend('append-first'),project_fixture(source_path=SOURCE.with_name('two-owners.s')) as fixture,real_server() as origin:
        c=Session(origin,fixture);c.call('state',migrate_current_definitions=True);prepare_owner_jobs(c)
        base=c.ready()['revision'];supports=[]
        def observe():
            with accepted_owner(fixture) as current:
                document=current.document();plan,_=bindings.full_input(document,current)
                supports.append({'revision':current.revision,'scalar':bindings.state(current),'protocol':current.store.get(current.tree,bindings.marker(current.owner)),
                    'owned_unknowns':list(current.store.items(current.tree,bindings.unknown_prefix(current.owner))),
                    'unknown_body_producers':sorted([current.owner,section,offset] for section,offset in plan.unknown_bodies)})
        observe()
        a=mutate(c,'target.data_block.element.set',{'layout_id':'pairs','offset':0,'width':8,'kind':'array','array_count':2,
            'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'})
        observe();full_oracle(fixture,{})
        b=mutate(c,'target.data_block.element.set',{'layout_id':'tail','offset':0,'width':4,'kind':'array','array_count':1,
            'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'})
        observe();full_oracle(fixture,{})
        assert supports[0]['scalar']['source_names']=='complete' and supports[0]['unknown_body_producers']==[]
        assert supports[1]['protocol']==supports[2]['protocol'] and supports[1]['scalar']['source_names']==supports[2]['scalar']['source_names']=='unknown'
        assert len(supports[1]['owned_unknowns'])==1 and len(supports[2]['owned_unknowns'])==2
        assert [r[2] for r in supports[1]['unknown_body_producers']]==[30]
        assert [r[2] for r in supports[2]['unknown_body_producers']]==[30,38]
        proof=c.call('verify',expected_revision=b['revision'],binary_assets=True)
        assert proof['exact'] and proof['revision']==b['revision']
        assert proof['definition_root_pin']['revision']==b['revision']
        frozen=c.call('export',revision=b['revision'],binary_assets=True)['package']
        with fresh_server() as (fresh,_):
            cold=Session(fresh,fixture)
            assert cold.call('state')['revision']==b['revision']
            reverted=cold.call('rollback',expected_revision=b['revision'],action_id=b['action']['action_id'])
            assert reverted['revision']==a['revision']
            assert cold.call('rollback',expected_revision=a['revision'],action_id=a['action']['action_id'])['revision']==base
            assert cold.call('export',revision=b['revision'],binary_assets=True)['package']==frozen
        record_property('completeness_supports',json.dumps({'actual_supports':supports,'sequential_and_lifo_only':True,
            'frozen_native_vasm':proof,'cold_reopen':True,'exact_inverse':True,'does_not_qualify_disjoint_or_non_lifo':True}))


@pytest.mark.parametrize('after_native',[False,True],ids=['before-native','after-native'])
def test_distinct_physical_subjects_compose_and_inverse(after_native,monkeypatch,record_property):
    """Different-address is insufficient; different adjacent subjects do not join."""
    from threading import Event
    from tests.restore_workflow import cases,concurrency
    from tests.restore_workflow.fixture import fresh_server
    from amiga_reversing.tools import definition_checkpoint as dc
    from amiga_reversing.tools.definition_physical_participant import Result
    validations=[];require=Result.require
    def once(result,current,batch=None):
        validations.append((id(result),current.root_binding));return require(result,current,batch)
    monkeypatch.setattr(Result,'require',once)
    entered,release=Event(),Event();calls=[];native=dc.reconcile_artifact
    def gate(*args,**kwargs):
        calls.append(True);first=len(calls)==1
        if first and not after_native:entered.set();assert release.wait(20)
        value=native(*args,**kwargs)
        if first and after_native:entered.set();assert release.wait(20)
        return value
    with fixture_backend('append-first'),project_fixture(source_path=SOURCE.with_name('two-owners.s')) as fixture,real_server() as origin:
        c=Session(origin,fixture);other=Session(origin,fixture)
        c.call('state',migrate_current_definitions=True);concurrency.prepare_owner_jobs(c)
        base=c.ready()['revision'];held=c.call('export',revision=base,binary_assets=True)['package']
        with monkeypatch.context() as patch:
            patch.setattr(dc,'reconcile_artifact',gate)
            a=cases.mutate(c,'target.data_block.element.set',{'layout_id':'pairs','offset':0,'width':8,'kind':'array',
                'array_count':2,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'},wait_ready=False)
            assert entered.wait(15)
            try:
                b=cases.mutate(other,'target.data_block.element.set',{'layout_id':'tail','offset':0,'width':4,'kind':'array',
                    'array_count':1,'array_stride':4,'binding_kind':'custom_struct','type_id':'Other'})
                cases.mutate(other,'comment.edit',{'text':'Independent physical note survives.'},offset=12)
                assert c.call('export',revision=base,binary_assets=True)['package']==held
            finally:release.set()
            a=c.complete(a)
        assert len(calls)==2 and a['job']['discarded_work']==a['job']['retried_work']==0
        assert len(validations)==len({v[0] for v in validations})==2,'same owned publication proof derived more than once'
        assert 'Pair_second(a0)' in cases.source(c) and 'Other_other_second(a1)' in cases.source(c)
        cases.clean_reopen_agreement(c)
        with fresh_server() as (fresh,_):
            cold=Session(fresh,fixture)
            cases.undo(cold,b['action']);cases.clean_reopen_agreement(cold)
            assert 'Pair_second(a0)' in cases.source(cold) and 'Other_other_second(a1)' not in cases.source(cold)
            cases.undo(cold,a['action']);cases.clean_reopen_agreement(cold)
            assert 'Independent physical note survives.' in cases.source(cold)
        record_property('physical_independent',json.dumps({'barrier':'after-native' if after_native else 'before-native',
            'native_jobs':len(calls),'discarded':a['job']['discarded_work'],'retried':a['job']['retried_work'],
            'cold_non_lifo_inverse':True,'independent_full_observations':True}))


def test_adjacent_same_subject_is_a_real_bound_dependency(monkeypatch,record_property):
    """Pin the native fact that falsifies the old distinct-address assumption."""
    from threading import Event
    from tests.restore_workflow import cases,concurrency
    from tests.restore_workflow.fixture import accepted_owner
    from amiga_reversing.tools import definition_checkpoint as dc
    entered,release=Event(),Event();native=dc.reconcile_artifact;calls=[];prepared=[]
    def gate(*args,**kwargs):
        value=native(*args,**kwargs);calls.append(True)
        if len(calls)==1:
            prepared.extend(r for r in kwargs['accepted_inputs'].native_output[3][1] if r['kind']==11 and r['consumer'] in (20,24))
            entered.set();assert release.wait(20)
        return value
    with fixture_backend('append-first'),project_fixture(source_path=SOURCE.with_name('two-owners.s')) as f,real_server() as origin:
        c=Session(origin,f);other=Session(origin,f);c.call('state',migrate_current_definitions=True);concurrency.prepare_owner_jobs(c)
        with monkeypatch.context() as patch:
            patch.setattr(dc,'reconcile_artifact',gate)
            a=cases.mutate(c,'target.data_block.element.set',{'layout_id':'pairs','offset':0,'width':8,'kind':'array',
                'array_count':2,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'},wait_ready=False)
            assert entered.wait(15)
            try:b=cases.mutate(other,'target.data_block.element.set',{'layout_id':'tail','offset':0,'width':4,'kind':'array',
                'array_count':1,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'})
            finally:release.set()
            with pytest.raises(cases.OperationRefusal,match='adjacent same-subject array boundary'):c.complete(a)
        assert c.ready()['revision']==b['revision']
        assert {r['consumer']:r['array_count'] for r in prepared}=={20:2,24:2}
        with accepted_owner(f) as current:
            from amiga_reversing.tools.source_definition_records import dependency_rows_at
            tail=[r for r in dependency_rows_at(current,0,12) if r['kind']==11]
            assert len(tail)==1 and tail[0]['array_count']==1 and tail[0]['array_index']==0
        # The sequential control must compute the genuinely coupled bounds.
        a=cases.mutate(c,'target.data_block.element.set',{'layout_id':'pairs','offset':0,'width':8,'kind':'array',
            'array_count':2,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'})
        cases.clean_reopen_agreement(c)
        with accepted_owner(f) as current:
            rows=[r for r in current.document()['source_dependencies']['rows'] if r['kind']==11 and r['consumer'] in (12,20,24)]
        assert {r['consumer']:r['array_count'] for r in rows}=={12:3,20:3,24:3}
        assert next(r['array_index'] for r in rows if r['consumer']==12)==2
        record_property('physical_joint_bounds',json.dumps({'count':3,'tail_index':2,'original_distinct_address_case':'real shared dependency; unchanged acceptance red'}))


@pytest.mark.parametrize('disk',[False,True],ids=['raw','canonical-disk'])
@pytest.mark.parametrize('count',[0,64])
def test_selected_physical_growth_and_current_views(tmp_path,disk,count,monkeypatch,record_property):
    from threading import Event
    from tests.restore_workflow import persistent_session as fixtures,concurrency,cases
    from tests.restore_workflow.fixture import fresh_server
    from tests.test_restore_append_region_frontier import Client
    from tests.test_restore_binding_program import full_oracle
    from tests.restore_workflow.scope import measured,set_phase
    from amiga_reversing.disasm.target_metadata import TargetMetadata,target_metadata_json_payload
    from amiga_reversing.tools import definition_checkpoint as dc
    from tests import test_disk_set
    text=SOURCE.with_name('two-owners.s').read_text()+' moveq #0,d3\n rts\n'*count
    metadata=target_metadata_json_payload(TargetMetadata(target_type='raw_binary',entry_register_seeds=()))
    metadata['seeded_code_entrypoints']=[{'hunk':0,'addr':46+4*n,'name':'unrelated_'+str(n),
        'seed_origin':'manual_analysis','review_status':'seeded','citation':'Unrelated accepted code root.'} for n in range(count)]
    monkeypatch.setattr(fixtures,'_fixture_source',lambda *args:(text,metadata))
    original_fixture=test_disk_set.fixture
    monkeypatch.setattr(test_disk_set,'fixture',lambda *args,**kwargs:original_fixture(*args,**{**kwargs,'return_offset':22}))
    with fixtures.fixture_case(tmp_path,disk) as (f,route),real_server() as origin:
        f={**f,'offsets':{'records':30,'candidate':38},'evidence_offset':0,**({'media_paths':route['media_paths']} if disk else {})}
        c=Client(origin,f);other=Client(origin,f)
        c.call('state',migrate_current_definitions=True,storage_backend='append-first');concurrency.prepare_owner_jobs(c)
        base=c.ready()['revision'];entered,release=Event(),Event();native=dc.reconcile_artifact;calls=[]
        def gate(*args,**kwargs):
            result=native(*args,**kwargs);calls.append(True)
            if len(calls)==1:entered.set();assert release.wait(20)
            return result
        set_phase('physical_selected')
        with measured(read_sets=True,allocation_counts=True) as work,monkeypatch.context() as patch:
            patch.setattr(dc,'reconcile_artifact',gate)
            a=cases.mutate(c,'target.data_block.element.set',{'layout_id':'pairs','offset':0,'width':8,'kind':'array',
                'array_count':2,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'},wait_ready=False)
            assert entered.wait(15)
            try:b=cases.mutate(other,'target.data_block.element.set',{'layout_id':'tail','offset':0,'width':4,'kind':'array',
                'array_count':1,'array_stride':4,'binding_kind':'custom_struct','type_id':'Other'})
            finally:release.set()
            a=c.complete(a)
            assert 'Pair_second' in str(c.call('inspect',source_offset=24,expected_revision=a['revision'],include_outgoing_references=True))
            assert 'Other_other_second' in str(c.call('inspect',source_offset=12,expected_revision=a['revision'],include_outgoing_references=True))
        assert len(calls)==2 and a['job']['discarded_work']==a['job']['retried_work']==0
        jobs={k:v for k,v in work.items() if k.endswith(':semantic_job')}
        assert jobs and not any(v.get('document_calls') for v in jobs.values())
        for row in jobs.values():
            for key in row.get('append_body_keys',{}):
                p=key.split('\x1f')
                assert not (len(p)==4 and p[2]=='accepted_source_program' and int(p[3].split(':')[1],16)>=46),'unrelated source body entered participant'
        full_oracle(f,route)
        if count==0:
            proof=c.call('verify',expected_revision=a['revision'],**({} if disk else {'binary_assets':True}))
            assert proof['exact']
            record_property('physical_frozen_bytes',json.dumps(proof))
        with fresh_server() as (fresh,_):
            cold=Client(fresh,f)
            assert 'Pair_second' in str(cold.call('inspect',source_offset=24,expected_revision=a['revision'],include_outgoing_references=True))
            cases.undo(cold,b['action'])
            assert 'Pair_second' in str(cold.call('inspect',source_offset=24))
            assert 'Other_other_second' not in str(cold.call('inspect',source_offset=12))
            cases.undo(cold,a['action']);assert cold.ready()['revision']==base
        record_property('physical_selected_work',json.dumps({'disk':disk,'unrelated_code_roots':count,'work':work,
            'two_native_jobs':len(calls),'discarded':a['job']['discarded_work'],'retried':a['job']['retried_work']}))


@pytest.mark.parametrize('damage',['original','new_extent'])
def test_physical_result_keeps_final_mutation_guard(monkeypatch,damage):
    from tests.restore_workflow import cases,concurrency
    from amiga_reversing.tools.definition_append_store import AppendStore
    with fixture_backend('append-first'),project_fixture(source_path=SOURCE.with_name('two-owners.s')) as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True);concurrency.prepare_owner_jobs(c)
        base=c.ready()['revision'];commit=AppendStore.commit;restores=[]
        def intercepted(store,*args,**kwargs):
            gate=kwargs.get('gate',lambda phase:None)
            def corrupt(phase):
                gate(phase)
                if phase!='head_synced':return
                path=f['original'] if damage=='original' else store.data
                offset=0 if damage=='original' else store.written[-1].offset
                with path.open('r+b') as stream:
                    stream.seek(offset);raw=stream.read(1);stream.seek(offset);stream.write(bytes([raw[0]^1]));stream.flush()
                restores.append((path,offset,raw))
            return commit(store,*args,**{**kwargs,'gate':corrupt})
        try:
            with monkeypatch.context() as patch:
                patch.setattr(AppendStore,'commit',intercepted)
                with pytest.raises(cases.OperationRefusal,match='changed|digest|identity|bytes differ'):
                    cases.mutate(c,'target.data_block.element.set',{'layout_id':'pairs','offset':0,'width':8,'kind':'array',
                        'array_count':2,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'})
        finally:
            for path,offset,raw in restores:
                with path.open('r+b') as stream:stream.seek(offset);stream.write(raw);stream.flush()
        assert restores and c.ready()['revision']==base


@pytest.mark.parametrize('damage',['missing_readonly','unknown_readonly','forged_reader'])
def test_physical_reader_domain_does_not_infer_empty(monkeypatch,damage):
    from tests.restore_workflow import cases,concurrency
    from tests.restore_workflow.fixture import accepted_owner
    from amiga_reversing.tools import definition_physical_participant as physical,definition_owned_program as owned
    from amiga_reversing.tools.definition_append_current import group_values,rk,sk,ok
    with fixture_backend('append-first'),project_fixture(source_path=SOURCE.with_name('two-owners.s')) as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True);concurrency.prepare_owner_jobs(c)
        with accepted_owner(f) as current:
            key=owned.key(0,24);record=current.logical_claim(owned.PROOFS,key)
            if damage=='forged_reader':
                routes=physical.contributions(current.owner,key,record['body']);path=next(iter(routes))
                value={**routes[path],'producer':[current.owner,0,28]}
                pin=current.store.commit({path:value},expected=current.root_binding)
            else:
                rows=[r for r in record['body'][3] if r['kind']!=9]
                if damage=='unknown_readonly':rows.extend({**r,'resolved_type':0} for r in record['body'][3] if r['kind']==9)
                before=group_values(current.owner,owned.PROOFS,[record['body']],'proofs',shape=[0,len(current.raw)])
                after=group_values(current.owner,owned.PROOFS,[[0,24,True,rows]],'proofs',shape=[0,len(current.raw)])
                excluded={sk(current.owner,owned.PROOFS),ok(current.owner,owned.PROOFS)}
                changes={k:after.get(k) for k in before.keys()|after.keys() if k not in excluded and before.get(k)!=after.get(k)}
                pin=current.store.commit(changes,expected=current.root_binding)
        with pytest.raises(cases.OperationRefusal,match='unknown|reader differs|observation|wider|physical'):
            cases.mutate(c,'target.data_block.element.set',{'layout_id':'pairs','offset':0,'width':8,'kind':'array',
                'array_count':2,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'})
        assert c.ready()['revision']==pin.revision
