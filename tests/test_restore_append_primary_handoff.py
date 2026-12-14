"""First real-save integration discriminator, before any append writer adoption.

The current producer must hand a storage backend logical owned records, not
persist/read back the old nested object graph to construct that handoff. The
strict arm deliberately remains red if the real proposal violates this seam.
No append implementation or performance result is simulated by this observer.
"""
import json
import inspect
from pathlib import Path
import pytest
from tests.restore_workflow.fixture import real_server,fresh_server,ROOT
from tests.restore_workflow.persistent_session import fixture_case,field_batch
from tests.restore_workflow.run import Session
from tests.restore_workflow.cases import OperationRefusal


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('require_primary_handoff',[False,True])
def test_normal_field_note_primary_handoff(tmp_path,monkeypatch,record_property,disk,require_primary_handoff):
    from amiga_reversing.tools import definition_components as cc
    from amiga_reversing.tools import definition_region_storage as regions
    with fixture_case(tmp_path,disk) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture)
        base=c.call('state',migrate_current_definitions=True,**route)['revision']
        before=c.call('inspect',expected_revision=base,source_offset=6,include_outgoing_references=True,**route)
        put=cc._put;evaluate=regions.evaluate
        nested=[];native=[];batches=[];refusal=None;saved=None
        from amiga_reversing.tools import definition_mutation_batch as batch_api
        publish=cc.ScopedComponentUpdate.publish_records;held=[];checking=True
        def store(root,value,**kwargs):
            if isinstance(value,dict) and set(value) in ({'run','next'},{'children'}):
                if not nested:
                    frames=[f for f in inspect.stack()[1:16] if str(ROOT) in f.filename]
                    nested.append({'shape':sorted(value),'child_identity_kind':'digest-only',
                        'consumer_stack':[{'function':f.function,'path':str(Path(f.filename).relative_to(ROOT)),
                                           'line':f.lineno} for f in frames]})
                if require_primary_handoff and checking and batch_api.publishing() is None:
                    raise ValueError('append primary handoff blocked: real save preparation persists old digest-only routing')
            return put(root,value,**kwargs)
        def solve(*a,**kw):
            result=evaluate(*a,**kw);native.append(True);return result
        def handoff(current,batch,materializer):
            assert batch_api.publishing() is None
            batch.require(current)
            assert {g.path for g in batch.groups}=={'policy/custom_structs','accepted_source_program'}
            assert all(g.records and g.expected for g in batch.groups)
            assert batch.claims['positive_and_absence'] and batch.claims['namespace'] is not None
            assert batch.annotations and batch.annotations['keys']==('00000000:00000006',)
            assert batch.annotations['after']!=batch.annotations['before']
            with pytest.raises(TypeError):batch.groups[0].updates.clear()
            from dataclasses import replace
            with pytest.raises(ValueError,match='owner/revision'):replace(batch,owner=(batch.owner[0],'wrong-owner')).require(current)
            from amiga_reversing.tools.definition_mutation_batch import GroupMutation,Payloads
            group=batch.groups[0]
            with pytest.raises(ValueError,match='keyed claims'):
                GroupMutation.prepare(current,group.path,group.header,group.updates,(),{},group.records,Payloads())
            held.append((current,batch))
            batches.append({'owner':batch.owner,'revision':batch.revision,'ledger':batch.ledger()})
            return publish(current,batch,materializer)
        monkeypatch.setattr(cc.ScopedComponentUpdate,'publish_records',staticmethod(handoff))
        monkeypatch.setattr(cc,'_put',store)
        # project_index imported its store function; instrument its real writer
        # too, without replacing any semantic producer or dispatch result.
        from amiga_reversing.tools import definition_project_index as index
        monkeypatch.setattr(index,'_store',store)
        monkeypatch.setattr(regions,'evaluate',solve)
        try:
            saved=c.complete(c.call('interpret_batch',expected_revision=base,
                entries=field_batch(before,'append_handoff',comment='Atomic real handoff control.'),**route),
                **({'member_id':route['member_id']} if disk else {}))
        except OperationRefusal as error:refusal=str(error)
        if saved is not None:
            current=c.call('inspect',expected_revision=saved['revision'],source_offset=6,
                include_outgoing_references=True,**route)
            assert 'Pair_append_handoff' in str(current) and 'Atomic real handoff control.' in str(current)
            assert 'Pair_append_handoff' in str(current['outgoing_references'])
            with fresh_server() as (fresh,_):
                reopened=Session(fresh,fixture)
                assert reopened.call('inspect',expected_revision=saved['revision'],source_offset=6,include_outgoing_references=True,**route)==current
            if require_primary_handoff and disk:
                import hashlib
                proof=c.call('verify',expected_revision=saved['revision'],**route)
                assert proof['exact'] and proof['coverage']['complete'] and proof['subject_revision']==saved['revision']
                assert {k:v['sha256'] for k,v in proof['media'].items()}=={
                    k:hashlib.sha256(Path(path).read_bytes()).hexdigest() for k,path in route['media_paths'].items()}
                owners={k:v for k,v in proof['members'].items() if v['kind']=='independent_assembly'}
                assert 'main' in owners and all(v['native_exact'] and v['vasm_exact'] for v in owners.values())
                record_property('batch_frozen_media',json.dumps({'exact':proof['exact'],
                    'subject_revision':proof['subject_revision'],'media':{k:v['sha256'] for k,v in proof['media'].items()},
                    'owners':{k:{'native_exact':v['native_exact'],'vasm_exact':v['vasm_exact']} for k,v in owners.items()}}))
            checking=False
            undone=c.complete(c.call('rollback',action_id=saved['actions'][0]['action_id'],expected_revision=saved['revision'],**route),
                **({'member_id':route['member_id']} if disk else {}))
            assert undone['revision']==base
            assert c.call('inspect',expected_revision=base,source_offset=6,include_outgoing_references=True,**route)==before
            from amiga_reversing.tools import definition_resources as resources
            with resources.operation():
                with pytest.raises(ValueError,match='lifetime'):held[0][1].require(held[0][0])
        else:
            assert require_primary_handoff and 'append primary handoff blocked' in refusal
            assert c.call('inspect',expected_revision=base,source_offset=6,
                include_outgoing_references=True,**route)==before
        if saved is not None:assert native,'baseline must exercise the real selected solver'
        if not require_primary_handoff or saved is None:
            assert nested,'must observe the actual old routing dependency, not a missing API option'
        record_property('primary_handoff',json.dumps({'disk':disk,'strict':require_primary_handoff,
            'native_completed':bool(native),'first_nested_dependency':nested[0] if nested else None,
            'saved':saved is not None,'refusal':refusal,'source_unchanged_on_refusal':saved is None,
            'batches':batches,'backend_implemented':False,'scope':'normal field+note preparation seam; not append backend qualification'}))
        assert batches,'normal save did not emit a keyed batch'
        assert saved is not None,'real owned-record handoff is blocked: '+str(nested[0] if nested else None)


@pytest.mark.parametrize('disk',[False,True])
def test_next_append_publisher_handoff_is_explicit_without_legacy_fallback(tmp_path,monkeypatch,record_property,disk):
    """Actual normal save, current views and inverse in a fresh direct primary."""
    from amiga_reversing.tools import definition_components as cc
    from amiga_reversing.tools import definition_project_index as index
    from amiga_reversing.tools import definition_mutation_batch as batch_api
    with fixture_case(tmp_path,disk) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture)
        state=c.call('state',migrate_current_definitions=True,storage_backend='append-first',**route)
        base=state['revision']
        before=c.call('inspect',expected_revision=base,source_offset=6,include_outgoing_references=True,**route)
        assert 'Pair_second' in str(before['outgoing_references'])
        primary=fixture['root']/'.restore-current'
        assert not (primary/'objects').exists()
        calls=[];publish=cc.ScopedComponentUpdate.publish_records
        def forbidden(*a,**kw):raise AssertionError('append lane persisted a legacy component')
        def handoff(current,batch,materializer):
            batch.require(current)
            assert all(g.logical_expected is not None for g in batch.groups)
            calls.append(batch.ledger())
            return publish(current,batch,forbidden)
        monkeypatch.setattr(cc,'_put',forbidden)
        monkeypatch.setattr(cc,'_put_bytes',forbidden)
        monkeypatch.setattr(index,'_store',forbidden)
        monkeypatch.setattr(cc.ScopedComponentUpdate,'publish_records',staticmethod(handoff))
        saved=c.complete(c.call('interpret_batch',expected_revision=base,
            entries=field_batch(before,'append_required',comment='One explicit handoff.'),**route),
            **({'member_id':route['member_id']} if disk else {}))
        assert calls
        current=c.call('inspect',expected_revision=saved['revision'],source_offset=6,include_outgoing_references=True,**route)
        assert 'Pair_append_required' in current['instructions']['items'][0]['text']
        assert 'One explicit handoff.' in current['instructions']['items'][0]['text']
        assert current['outgoing_references']['items'][0]['symbol']=='Pair_append_required'
        with fresh_server() as (fresh,_):
            reopened=Session(fresh,fixture)
            assert reopened.call('inspect',expected_revision=saved['revision'],source_offset=6,include_outgoing_references=True,**route)==current
        with pytest.raises(OperationRefusal,match='unsupported; no storage fallback'):
            c.call('allocation_plan',expected_revision=saved['revision'],**route)
        inverse=c.call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'],**route)
        assert inverse['revision']==base
        assert c.call('inspect',expected_revision=base,source_offset=6,include_outgoing_references=True,**route)==before
        assert not (primary/'objects').exists()
        record_property('append_handoff',json.dumps({'disk':disk,'base':base,'saved':saved['revision'],
            'normal_saved':True,'current_source_and_references':True,'fresh_reopen':True,'exact_inverse':True,
            'publication_work':saved['commit_profile']['work'],'admission':state['admission'],
            'scope':'fresh fixture field+note correctness; no cap or latency qualification'}))


@pytest.mark.parametrize('disk,count',[(False,0),(True,0),(False,64),(True,64)])
def test_real_append_primary_work_cap(tmp_path,disk,count,record_property):
    """Unchanged v27 limits applied to actual ack plus both current views."""
    from tests.restore_workflow.scope import measured,set_phase
    from tests.restore_workflow.index_budget import violations
    samples=[]
    for backend in ('components','append-first'):
        folder=tmp_path/backend;folder.mkdir()
        with fixture_case(folder,disk,extra_code=count) as (fixture,route),real_server() as origin:
            c=Session(origin,fixture)
            try:
                base=c.call('state',migrate_current_definitions=True,
                    **({'storage_backend':backend} if backend=='append-first' else {}),**route)['revision']
            except OperationRefusal as error:
                if backend!='append-first':raise
                samples.append({'backend':backend,'disk':disk,'unrelated':count,'admission_refusal':str(error),
                    'violations':['normal admission blocked before intended work assertion']})
                break
            row=c.call('inspect',expected_revision=base,source_offset=6,**route)
            with measured(allocation_counts=True) as work:
                set_phase('ordinary_save')
                saved=c.complete(c.call('interpret_batch',expected_revision=base,entries=field_batch(row,'cost',comment='Same actual transaction.'),**route),
                    **({'member_id':route['member_id']} if disk else {}))
                set_phase('current_source_references')
                seen=c.call('inspect',expected_revision=saved['revision'],source_offset=6,include_outgoing_references=True,**route)
            assert 'Pair_cost' in seen['instructions']['items'][0]['text']
            assert seen['outgoing_references']['items'][0]['symbol']=='Pair_cost'
            samples.append({'backend':backend,'disk':disk,'unrelated':count,'work':work,'violations':violations(work)})
    record_property('real_append_primary_work',json.dumps(samples))
    assert not samples[1]['violations'],samples[1]['violations']


def test_append_current_read_refuses_same_logical_different_physical_head(tmp_path,monkeypatch):
    from amiga_reversing.disasm import restoration_current as normal
    from amiga_reversing.tools.definition_append_current import AppendCurrent
    from amiga_reversing.tools.definition_append_store import AppendStore
    with fixture_case(tmp_path,False) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture)
        base=c.call('state',migrate_current_definitions=True,storage_backend='append-first')['revision']
        references=normal._references;once=[]
        def moved(current,body):
            result=references(current,body)
            if isinstance(current,AppendCurrent) and not once:
                once.append(True);tree=None
                for key,value in current.store.items(current.tree):tree=current.store.changed(tree,key,value)
                pin=current.store.commit({},expected=current.root_binding,staged=tree)
                assert pin.revision==base and pin!=current.root_binding
            return result
        monkeypatch.setattr(normal,'_references',moved)
        with pytest.raises(OperationRefusal,match='exact append generation moved'):
            c.call('inspect',expected_revision=base,source_offset=6,include_outgoing_references=True)
        assert once
        assert 'Pair_second' in str(c.call('inspect',expected_revision=base,source_offset=6,include_outgoing_references=True))
