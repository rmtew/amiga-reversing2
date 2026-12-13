"""One request-local logical proof; final bytes and HEAD remain fresh."""
import copy
import functools
import threading

import pytest

from tests.restore_workflow.fixture import real_server
from tests.restore_workflow.persistent_session import fixture_case,field_batch
from tests.restore_workflow.run import Session


@pytest.mark.parametrize('unrelated_code',[0,64])
def test_normal_save_inverse_derives_each_exact_publication_proof_once(tmp_path,monkeypatch,unrelated_code,record_property):
    from amiga_reversing.tools import definition_components as cc,definition_type_scopes as scopes
    with fixture_case(tmp_path,False,extra_code=unrelated_code) as (f,_),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2')['revision']
        derive_name='_derive_changes' if hasattr(cc.ScopedComponentUpdate,'_derive_changes') else '_checked_changes'
        derive=getattr(cc.ScopedComponentUpdate,derive_name)
        local=threading.local();rows=[];commit=cc.ScopedComponentUpdate.commit;require=cc.ObjectAccess.require_changes;guard=scopes._dependency_guard
        def observed_commit(update):
            row={'parent':update.base.revision,'write_groups':sorted(update.changes),'dependency_groups':sorted(update.expected),'ownership_derivations':0,'dependency_derivations':0,'logical_derivations':0,'has_reconcile':update.reconcile is not None,'proof_calls':[]}
            local.row=row
            try:
                result=commit(update);row['profile']=result.commit_profile;return result
            finally:rows.append(row);local.row=None
        def observed_derive(*a,**kw):
            import hashlib,json
            from amiga_reversing.tools.definition_group_index import MetadataMap
            def normalize(value):
                if isinstance(value,MetadataMap):return {'indexed':dict(value.descriptor),'groups':value.groups}
                if isinstance(value,dict):return {k:normalize(v) for k,v in value.items()}
                if isinstance(value,(list,tuple)):return [normalize(v) for v in value]
                if isinstance(value,(set,frozenset)):return sorted(value)
                return value
            def identity(value):return hashlib.sha256(json.dumps(normalize(value),sort_keys=True,separators=(',',':')).encode()).hexdigest()
            row=getattr(local,'row',None)
            if row is not None:
                update,live=a[:2];row['logical_derivations']+=1
                row['proof_calls'].append({'root':live.revision,'write_set':identity(update.changes),
                    'dependencies':identity(update.expected),'coverage':identity([update.removed,update.inventory_ignored])})
            return derive(*a,**kw)
        def observed_require(*a,**kw):
            row=getattr(local,'row',None)
            if row is not None:row['ownership_derivations']+=1
            return require(*a,**kw)
        def observed_guard(*a,**kw):
            check=guard(*a,**kw)
            @functools.wraps(check)
            def call(*a,**kw):
                row=getattr(local,'row',None)
                if row is not None:row['dependency_derivations']+=1
                return check(*a,**kw)
            return call
        monkeypatch.setattr(cc.ScopedComponentUpdate,'commit',observed_commit)
        monkeypatch.setattr(cc.ObjectAccess,'require_changes',observed_require)
        monkeypatch.setattr(cc.ScopedComponentUpdate,derive_name,observed_derive)
        monkeypatch.setattr(scopes,'_dependency_guard',observed_guard)
        for name in ('proof_a','proof_b'):
            row=c.call('inspect',expected_revision=base,source_offset=6)
            saved=c.complete(c.call('interpret_batch',expected_revision=base,entries=field_batch(row,name,comment='Exact request proof.')))
            actual=c.call('inspect',expected_revision=saved['revision'],source_offset=6)
            assert 'Pair_'+name in actual['instructions']['items'][0]['text'] and 'Exact request proof.' in actual['instructions']['items'][0]['text']
            assert c.call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'])['revision']==base
        record_property('logical_publication_proof',{'unrelated_code':unrelated_code,'commits':rows})
        assert len(rows)==4
        assert all(row['ownership_derivations']==row['logical_derivations']==1 and row['dependency_derivations']==int(row['has_reconcile']) for row in rows),rows


@pytest.mark.parametrize('mutation',['write_set','new_reference','dependencies','absence','guard_inputs','owner','manifest','staged_access','object_frame','consumed','original'])
def test_normal_staged_proof_never_blesses_changed_inputs(tmp_path,monkeypatch,mutation):
    from amiga_reversing.tools import definition_components as cc
    from tests.restore_workflow.cases import OperationRefusal
    from tests.restore_workflow.fixture import fresh_server
    with fixture_case(tmp_path,False) as (f,_),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2')['revision']
        row=c.call('inspect',expected_revision=base,source_offset=6);stage=cc.ScopedComponentUpdate.stage;seen=[];restore=[]
        before_head=(f['root']/'.restore-current/HEAD').read_bytes()
        def changed(update,live,**kw):
            manifest,objects=stage(update,live,**kw)
            if seen:return manifest,objects
            seen.append(True)
            if mutation=='write_set':
                from amiga_reversing.tools.definition_owned_program import GROUP
                update.changes.pop(GROUP if GROUP in update.changes else 'source_globals/expressions')
            elif mutation=='new_reference':
                group=update.changes['policy/custom_structs'];bad={**group['chunks']['Pair'],'sha256':'0'*64}
                update.changes['policy/custom_structs']={**group,'chunks':group['chunks'].changed({'Pair':bad})}
            elif mutation=='dependencies':update.expected.clear()
            elif mutation=='absence':update.inventory_ignored=set(update.inventory_ignored)|{'new_unproved_group'}
            elif mutation=='guard_inputs':update.reconcile.publication_inputs+=('unproved coverage',)
            elif mutation=='owner':update.base.store.owner='foreign_owner'
            elif mutation=='manifest':manifest['groups']=live.manifest['groups']
            elif mutation=='staged_access':objects.written.clear()
            elif mutation=='object_frame':update.objects.publication_frame=object()
            else:
                path=(f['original'] if mutation=='original' else update.base.store.root/'objects'/(next(iter(update.objects.consumed))+'.json'))
                data=path.read_bytes();mode=path.stat().st_mode;restore.append((path,data,mode))
                path.chmod(0o600);path.write_bytes(bytes([data[0]^1])+data[1:])
            return manifest,objects
        monkeypatch.setattr(cc.ScopedComponentUpdate,'stage',changed)
        try:
            with pytest.raises(OperationRefusal) as refusal:
                c.complete(c.call('interpret_batch',expected_revision=base,entries=field_batch(row,'must_refuse',comment='Must not publish.')))
            assert seen
            assert any(text in str(refusal.value) for text in ('prepared publication inputs changed','consumed input changed','input bytes do not match')),str(refusal.value)
            assert (f['root']/'.restore-current/HEAD').read_bytes()==before_head, 'refusal changed the exact committed root envelope'
        finally:
            for path,data,mode in restore:path.write_bytes(data);path.chmod(mode)
        with fresh_server() as (fresh,_):
            actual=Session(fresh,f).call('inspect',expected_revision=base,source_offset=6)
            assert 'Pair_second' in actual['instructions']['items'][0]['text'] and 'Must not publish.' not in actual['instructions']['items'][0]['text']


@pytest.mark.parametrize('conflict',[False,True])
def test_parent_move_after_staging_rederives_or_refuses_without_lost_note(tmp_path,monkeypatch,conflict,record_property):
    from amiga_reversing.tools import definition_components as cc
    from tests.restore_workflow.cases import OperationRefusal
    with fixture_case(tmp_path,False) as (f,_),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2')['revision']
        row=c.call('inspect',expected_revision=base,source_offset=6)
        entered=threading.Event();release=threading.Event();stage=cc.ScopedComponentUpdate.stage;roots=[]
        def gate(update,live,**kw):
            result=stage(update,live,**kw)
            if 'policy/custom_structs' not in update.changes:return result
            roots.append(live.revision)
            if not entered.is_set():entered.set();assert release.wait(20)
            return result
        monkeypatch.setattr(cc.ScopedComponentUpdate,'stage',gate)
        pending=c.call('interpret_batch',expected_revision=base,entries=field_batch(row,'composed',comment='Staged atomic note.'))
        try:
            assert entered.wait(15)
            view=c.call('inspect',source_offset=4,expected_revision=base)
            note=c.call('interpret',expected_revision=base,command_id='comment.edit',context=view['commands']['context'],parameters={'text':'Accepted while staging.'},evidence={'reason':'Public return.','evidence_refs':[view['locator']['row_key']]})
            if conflict:
                # A real seed change affects the pending consumer, not merely
                # a busy-job flag or an unrelated namespace.
                note=c.complete(c.call('interpret',expected_revision=note['revision'],command_id='target.code.register_seed.add',context={'kind':'target'},parameters={'hunk':0,'addr':6,'register':'A0','struct_name':'Other'},evidence={'reason':'Actual producer replacement.','evidence_refs':[view['locator']['row_key']]}))
            release.set()
            if conflict:
                with pytest.raises(OperationRefusal):c.complete(pending)
                assert c.call('state')['revision']==note['revision']
            else:
                saved=c.complete(pending);actual=c.call('inspect',expected_revision=saved['revision'],source_offset=6)
                assert 'Pair_composed' in actual['instructions']['items'][0]['text']
                assert 'Accepted while staging.' in c.call('inspect',source_offset=4)['instructions']['items'][0]['text']
                assert len(roots)==2 and roots[0]==base and roots[1]==note['revision']
                assert saved['job']['retried_work']==saved['job']['discarded_work']==0
                record_property('restaged_parent',{'roots':roots,'job':saved['job']['reconciliation']})
        finally:release.set()


def test_opaque_dependency_callback_keeps_locked_verification(tmp_path,monkeypatch):
    from amiga_reversing.tools import definition_type_scopes as scopes
    with fixture_case(tmp_path,False) as (f,_),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2')['revision']
        factory=scopes._dependency_guard;calls=[]
        def opaque(*a,**kw):
            guard=factory(*a,**kw)
            def check(_base,live):calls.append(live.revision);return guard(_base,live)
            return check
        monkeypatch.setattr(scopes,'_dependency_guard',opaque)
        row=c.call('inspect',source_offset=6)
        saved=c.complete(c.call('interpret_batch',expected_revision=base,entries=field_batch(row,'opaque')))
        assert calls==[base,base]
        assert c.call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'])['revision']==base


@pytest.mark.parametrize('unrelated_code',[0,64])
def test_paired_same_fixture_publication_work_and_timing(tmp_path,monkeypatch,unrelated_code,record_property):
    import asyncio,contextlib,time
    from amiga_reversing.tools import definition_components as cc
    from tests.restore_workflow.persistent_session import ordinary_loop_case
    with fixture_case(tmp_path,False,extra_code=unrelated_code) as (f,_),real_server() as origin:
        c=Session(origin,f);started=time.perf_counter();base=c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2')['revision'];admission=time.perf_counter()-started
        row=c.call('inspect',source_offset=6)
        warm=c.complete(c.call('interpret_batch',expected_revision=base,entries=field_batch(row,'setup',comment='Repeated atomic field and note.')))
        assert c.call('rollback',expected_revision=warm['revision'],action_id=warm['actions'][0]['action_id'])['revision']==base
        # This control restores the previous exact verification sequence only.
        # The solver, frame byte checks, stage, publisher and durability are the
        # same code. No legacy writer or product switch is introduced.
        commit=cc.ScopedComponentUpdate.commit;results={}
        def prior_verification(update):
            if update.objects is not None:update.objects.require_changes(update.base.manifest['groups'],update.changes)
            return commit(update)
        for mode in (('prior','reuse') if unrelated_code==0 else ('reuse','prior')):
            with monkeypatch.context() as scope:
                if mode=='prior':
                    scope.setattr(cc,'_PublicationProof',lambda _frame:None)
                    scope.setattr(cc.ScopedComponentUpdate,'commit',prior_verification)
                results[mode]=asyncio.run(ordinary_loop_case(origin,f,prefix='old_' if mode=='prior' else 'new_',run_controls=False))
        record_property('paired_publication',{'unrelated_code':unrelated_code,'admission_seconds':admission,'order':['prior','reuse'] if unrelated_code==0 else ['reuse','prior'],'results':results})
        for mode,result in results.items():
            for sample in result['samples']:
                assert sample['work']['filesystem_file_syncs']==51
                assert sample['work']['native_tool_auth_read_bytes_under_lock']>0
                assert sample['native_work']['total_visits']==4
                if mode=='reuse':
                    assert sample['commit_profile']['logical_verification']['logical_proof_derivations']==1
                    assert sample['commit_profile']['logical_verification']['ownership_proof_derivations']==1
                else:assert sample['commit_profile']['logical_verification'] is None
                # Keep strict existing foreground/current-view gates separate
                # from whether logical reuse is correct or useful.
                assert sample['durable_seconds']<5 and sample['usable_seconds']<5


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('unrelated_code',[0,64])
def test_normal_publication_owns_one_exact_object_read_write_set(tmp_path,disk,unrelated_code,record_property):
    """No duplicate pre-publication file authentication; final guard stays real."""
    from tests.restore_workflow.scope import measured,set_phase
    from tests.restore_workflow.fixture import fresh_server
    with fixture_case(tmp_path,disk,extra_code=unrelated_code) as (f,route),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True,**route)['revision']
        row=c.call('inspect',expected_revision=base,source_offset=6,**route)
        with measured(read_sets=True) as work:
            set_phase('owned_publication')
            saved=c.complete(c.call('interpret_batch',expected_revision=base,entries=field_batch(row,'single_owner'),**route))
        assert 'Pair_single_owner' in str(c.call('inspect',source_offset=6,**route))
        with fresh_server() as (other,_):
            assert 'Pair_single_owner' in str(Session(other,f).call('inspect',source_offset=6,**route))
        assert c.call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'],**route)['revision']==base
        workers=[v for k,v in work.items() if k.endswith(':semantic_job')]
        assert len(workers)==1
        records=list(workers[0]['object_read_set'].values());assert records
        from tests.restore_workflow.scope import authenticated_read_set_failures
        assert not authenticated_read_set_failures({'__coverage__':work['__coverage__'],'worker':workers[0]})
        record_property('publication_owned_set',{'disk':disk,'unrelated_code':unrelated_code,'work':work})
        assert all(r['initial_calls']<=1 and r['recheck_calls']==1 for r in records),[
            {k:r[k] for k in ('size','initial_calls','recheck_calls','logical_families') if k in r}
            for r in records if r['initial_calls']>1 or r['recheck_calls']!=1]


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('kind',['consumed','written'])
def test_publication_final_guard_rejects_late_same_size_object_mutation(tmp_path,monkeypatch,disk,kind):
    from amiga_reversing.tools import definition_components as cc,definition_resources as resources
    from tests.restore_workflow.cases import OperationRefusal
    from tests.restore_workflow.fixture import fresh_server
    with fixture_case(tmp_path,disk) as (f,route),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True,**route)['revision']
        row=c.call('inspect',expected_revision=base,source_offset=6,**route)
        bound=cc.ObjectAccess.bind_publication;check=resources.before_publish;selected=[];changed=[]
        def observe(access,root):
            result=bound(access,root)
            if not selected and getattr(access,kind):
                identity=next(iter(getattr(access,kind)))
                selected.append(access.root/'objects'/(identity+'.json'))
            return result
        def mutate_then_check():
            if selected and not changed:
                path=selected[0];raw=path.read_bytes();mode=path.stat().st_mode
                assert raw;changed.append((path,raw,mode));path.chmod(0o600)
                path.write_bytes(bytes([raw[0]^1])+raw[1:])
            return check()
        monkeypatch.setattr(cc.ObjectAccess,'bind_publication',observe)
        monkeypatch.setattr(resources,'before_publish',mutate_then_check)
        try:
            with pytest.raises(OperationRefusal):
                c.complete(c.call('interpret_batch',expected_revision=base,entries=field_batch(row,'must_not_publish'),**route))
            assert changed,'did not reach actual final byte guard'
        finally:
            for path,raw,mode in changed:path.write_bytes(raw);path.chmod(mode)
        with fresh_server() as (fresh,_):
            actual=Session(fresh,f)
            assert actual.call('state',**route)['revision']==base
            assert 'must_not_publish' not in str(actual.call('inspect',source_offset=6,**route))


def test_constructed_publication_objects_decode_only_when_consumed(tmp_path,monkeypatch):
    from amiga_reversing.tools import definition_components as cc,definition_resources as resources
    calls=[];parse=resources.parse_object
    def observed(raw):calls.append(len(raw));return parse(raw)
    monkeypatch.setattr(resources,'parse_object',observed)
    resources.POOL.clear()
    with resources.operation():
        descriptor=cc._put(tmp_path,{'owned_output':[1,2,'unique_local_publication']})
        assert calls==[], 'writer eagerly decoded its own unconsumed output'
        assert cc._read(tmp_path,descriptor)=={'owned_output':[1,2,'unique_local_publication']}
        assert calls==[descriptor['size']]
    resources.POOL.clear()



def test_portable_review_notes_use_same_publication_ownership(monkeypatch):
    from amiga_reversing.tools import definition_components as cc,definition_resources as resources
    from tests.restore_workflow.review_notes import portable_review_notes
    immediate=cc.ObjectAccess.authenticate
    def explicit_only(access,root):
        assert resources.current() is None, 'normal review-note save used superseded immediate object authentication'
        return immediate(access,root)
    monkeypatch.setattr(cc.ObjectAccess,'authenticate',explicit_only)
    with real_server() as origin:portable_review_notes(Session(origin,{}))



def test_constructed_read_set_requires_final_guard_and_complete_observer():
    from tests.restore_workflow.scope import authenticated_read_set_failures
    w={'__coverage__':{'authenticated_object_read_sets':True},'query':{
        'object_hash_bytes':10,'object_json_bytes_parsed':0,'object_read_set':{'path':{
            'size':10,'initial_calls':0,'constructed_calls':1,'recheck_calls':1,'parse_calls':0,'parse_bytes':0}}}}
    assert not authenticated_read_set_failures(w)
    for missing in ('constructed_calls','recheck_calls'):
        bad=copy.deepcopy(w);bad['query']['object_read_set']['path'].pop(missing,None)
        assert authenticated_read_set_failures(bad)
    bad=copy.deepcopy(w);bad['query']['object_hash_bytes']=0
    assert authenticated_read_set_failures(bad)


def test_restored_publication_observer_gates_real_native_disjoint_and_conflict(tmp_path,record_property):
    import asyncio
    from tests.restore_workflow.persistent_session import ordinary_loop_case
    with fixture_case(tmp_path,False) as (f,_),real_server() as origin:
        Session(origin,f).call('state',migrate_current_definitions=True,source_routing='source-routes-v2')
        result=asyncio.run(ordinary_loop_case(origin,f,cycles=1,prefix='restored_',run_controls=True))
        record_property('restored_native_observer',result)
        assert len(result['samples'])==2
        assert all(r['native_work']['producer']=='accepted-region-source-bundle' and
            r['native_work']['input_instructions']==r['native_work']['nodes']==2 and
            r['native_work']['total_visits']==4 for r in result['samples'])
        assert result['concurrency']==[
            {'real_conflict':False,'browse_and_note_before_release':True,'discarded_work':0,'retried_work':0},
            {'real_conflict':True,'browse_and_note_before_release':True,'discarded_work':1,'retried_work':0}]
