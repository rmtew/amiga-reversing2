"""Existing sealed authority through the one normal opt-in append workflow."""
import json
import pytest
from tests.restore_workflow.fixture import real_server,fresh_server,ROOT
from tests.restore_workflow.persistent_session import fixture_case,field_batch
from tests.restore_workflow.run import Session
from tests.restore_workflow.cases import OperationRefusal


def selector(disk,kind='pinned'):
    return ({'input_authority':'sealed_media_tool_v1' if kind=='pinned' else 'mutable'} if disk else
            {'tool_authority':'sealed_native_v1' if kind=='pinned' else 'mutable'})


@pytest.mark.parametrize('disk',[False,True])
def test_normal_append_sealed_admission_save_reopen_inverse(tmp_path,disk,record_property):
    with fixture_case(tmp_path,disk) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture)
        mutable=c.call('state',migrate_current_definitions=True,storage_backend='append-first',**route)['revision']
        pinned=c.call('state',expected_revision=mutable,**selector(disk),**route)
        assert pinned['tool_authority']['kind']=='sealed_native_v1'
        assert pinned['revision']!=mutable
        row=c.call('inspect',expected_revision=pinned['revision'],source_offset=6,include_outgoing_references=True,**route)
        saved=c.complete(c.call('interpret_batch',expected_revision=pinned['revision'],entries=field_batch(row,'sealed',comment='Actual pinned save.'),**route),
            **({'member_id':route['member_id']} if disk else {}))
        current=c.call('inspect',expected_revision=saved['revision'],source_offset=6,include_outgoing_references=True,**route)
        assert current['outgoing_references']['items'][0]['symbol']=='Pair_sealed'
        assert current['tool_authority']==pinned['tool_authority']
        with fresh_server() as (fresh,_):
            other=Session(fresh,fixture)
            assert other.call('inspect',expected_revision=saved['revision'],source_offset=6,include_outgoing_references=True,**route)==current
            assert other.call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'],**route)['revision']==pinned['revision']
        record_property('append_sealed',json.dumps({'disk':disk,'admission':pinned,'save':saved['revision'],'exact_inverse':True,'fresh_reopen':True}))


@pytest.mark.parametrize('disk',[False,True])
def test_append_sealed_alias_contract_and_cold_refusal(tmp_path,disk):
    import mmap
    with fixture_case(tmp_path,disk) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);mutable=c.call('state',migrate_current_definitions=True,storage_backend='append-first',**route)['revision']
        pin=c.call('state',expected_revision=mutable,**selector(disk),**route)
        path=__import__('pathlib').Path(next(iter(route['media_paths'].values()))) if disk else fixture['original']
        original=path.read_bytes()
        with path.open('r+b') as f,mmap.mmap(f.fileno(),0) as mapped:
            mapped[0]^=1
            try:
                if disk:
                    row=c.call('inspect',expected_revision=pin['revision'],source_offset=6,include_outgoing_references=True,**route)
                    saved=c.complete(c.call('interpret_batch',expected_revision=pin['revision'],entries=field_batch(row,'leased'),**route),member_id='main')
                    with pytest.raises(OperationRefusal):c.call('state',expected_revision=saved['revision'],**selector(disk,'mutable'),**route)
                    with fresh_server() as (fresh,_):
                        with pytest.raises(OperationRefusal):Session(fresh,fixture).call('inspect',source_offset=6,**route)
                    assert c.call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'],**route)['revision']==pin['revision']
                else:
                    with pytest.raises(OperationRefusal,match='original|input'):c.call('inspect',source_offset=6,**route)
            finally:mapped[0]^=1
        assert path.read_bytes()==original
        unpin=c.call('state',expected_revision=pin['revision'],**selector(disk,'mutable'),**route)
        assert unpin['revision']==mutable and unpin['tool_authority']=={'kind':'mutable'}


@pytest.mark.parametrize('disk',[False,True])
def test_append_authority_stale_interrupted_and_changed_lease_refuses(tmp_path,monkeypatch,disk):
    import threading
    from amiga_reversing.tools.definition_append_store import AppendStore
    from amiga_reversing.tools import definition_region_storage as region
    from amiga_reversing.disasm import restoration_append as append
    from amiga_reversing.tools import definition_resources as resources
    with fixture_case(tmp_path,disk) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True,storage_backend='append-first',**route)['revision']
        commit=AppendStore.commit
        def interrupted(*a,**kw):raise OSError('interrupted authority publication')
        with monkeypatch.context() as patch:
            patch.setattr(AppendStore,'commit',interrupted)
            with pytest.raises(OperationRefusal,match='interrupted'):c.call('state',expected_revision=base,**selector(disk),**route)
        assert c.call('state',**route)['revision']==base
        pin=c.call('state',expected_revision=base,**selector(disk),**route)
        with pytest.raises(OperationRefusal,match='stale_revision'):c.call('state',expected_revision=base,**selector(disk,'mutable'),**route)
        row=c.call('inspect',source_offset=6,expected_revision=pin['revision'],**route)
        entered,released=threading.Event(),threading.Event();evaluate=region.evaluate;held=[]
        def gate(*a,**kw):
            subject=kw['accepted_subject'];held.append(subject);entered.set();assert released.wait(15)
            return evaluate(*a,**kw)
        monkeypatch.setattr(region,'evaluate',gate)
        pending=c.call('interpret_batch',expected_revision=pin['revision'],entries=field_batch(row,'must_refuse'),**route)
        assert entered.wait(10)
        try:
            if disk:held[0].store.input_lease.close()
            else:
                # Move the explicit authority while analysis owns the old pin.
                c.call('state',expected_revision=pin['revision'],**selector(disk,'mutable'),**route)
        finally:released.set()
        with pytest.raises(OperationRefusal,match='lease|authority|closed'):
            c.complete(pending,**({'member_id':'main'} if disk else {}))
        assert c.call('state',**route)['revision']==(pin['revision'] if disk else base)


def test_append_real_tool_alias_and_restart_contract(tmp_path,monkeypatch):
    import mmap,os
    from pathlib import Path
    from tests.test_restore_native_authority import _tool_root
    with fixture_case(tmp_path,False) as (fixture,route):
        with real_server() as origin:
            c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True,storage_backend='append-first')['revision']
        native,tool=_tool_root(tmp_path);original=tool.read_bytes()
        alternative=tmp_path/'alternative.so';alternative.write_bytes(original)
        with monkeypatch.context() as patch:
            patch.setenv('AMIGA_C_BACKEND_DLL_ROOT',str(native))
            with fresh_server() as (origin,_):
                c=Session(origin,fixture);pin=c.call('state',expected_revision=base,**selector(False))
                with tool.open('r+b') as f,mmap.mmap(f.fileno(),0) as mapped:
                    mapped[-1]^=1
                    try:
                        row=c.call('inspect',expected_revision=pin['revision'],source_offset=6)
                        saved=c.complete(c.call('interpret_batch',expected_revision=pin['revision'],entries=field_batch(row,'actual_image')))
                        assert 'Pair_actual_image' in str(c.call('inspect',expected_revision=saved['revision'],source_offset=6,include_outgoing_references=True))
                        with pytest.raises(OperationRefusal):c.call('state',expected_revision=saved['revision'],**selector(False,'mutable'))
                        with fresh_server() as (cold,_):
                            with pytest.raises(OperationRefusal):Session(cold,fixture).call('state')
                    finally:mapped[-1]^=1
                tool.unlink();tool.symlink_to(alternative)
                try:
                    with pytest.raises(OperationRefusal,match='binding changed'):c.call('inspect',source_offset=6)
                finally:tool.unlink();tool.write_bytes(original)
                assert c.call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'])['revision']==pin['revision']
                assert c.call('state',expected_revision=pin['revision'],**selector(False,'mutable'))['revision']==base
        assert tool.read_bytes()==original


@pytest.mark.parametrize('disk,axis,count',[(False,'code',0),(False,'code',64),(True,'code',0),(True,'code',64),(True,'owners',64)])
def test_append_sealed_matched_normal_usable(tmp_path,disk,axis,count,record_property):
    import asyncio
    from tests.restore_workflow.persistent_session import usable_session_case
    rows=[]
    for backend in (('append-first','components') if count else ('components','append-first')):
        folder=tmp_path/backend;folder.mkdir()
        with fixture_case(folder,disk,**{'extra_'+axis:count}) as (fixture,route),real_server() as origin:
            row=asyncio.run(usable_session_case(origin,fixture,route,cycles=5,readback='composite',
                pinned_first=bool(count),storage_backend='append-first' if backend=='append-first' else None,
                prefix='same',pause_seconds=.05))
            rows.append({'backend':backend,'disk':disk,'axis':axis,'unrelated':count,'result':row})
    record_property('append_sealed_matched_usable',json.dumps(rows))
    # Preserve all samples and tails; a miss is not repaired by a new clock.
    errors=[]
    for row in rows:
        if row['backend']!='append-first':continue
        for sample in row['result']['samples']:
            if sample['mode']=='pinned' and sample['usable_seconds']>.25:errors.append((sample['iteration'],sample['usable_seconds']))
    assert not errors,errors


@pytest.mark.parametrize('disk,axis,count',[(False,'code',0),(False,'code',64),(True,'code',0),(True,'code',64),(True,'owners',64)])
def test_append_sealed_unchanged_caps_and_lock_work(tmp_path,disk,axis,count,record_property):
    from tests.restore_workflow.scope import measured,set_phase
    from tests.restore_workflow.index_budget import violations
    samples=[]
    with fixture_case(tmp_path,disk,**{'extra_'+axis:count}) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True,storage_backend='append-first',**route)['revision']
        for mode in ('mutable','pinned'):
            admitted=c.call('state',expected_revision=base,**selector(disk,mode),**route);base=admitted['revision']
            row=c.call('inspect',expected_revision=base,source_offset=6,include_outgoing_references=True,**route)
            with measured(allocation_counts=True) as work:
                set_phase('sealed_save')
                saved=c.complete(c.call('interpret_batch',expected_revision=base,entries=field_batch(row,'measured',comment='Measured real sealed transaction.'),**route),
                    **({'member_id':'main'} if disk else {}))
                set_phase('sealed_current')
                actual=c.call('inspect',expected_revision=saved['revision'],source_offset=6,include_outgoing_references=True,**route)
            assert actual['outgoing_references']['items'][0]['symbol']=='Pair_measured'
            if mode=='pinned' and disk:assert saved['input_authority']==admitted['input_authority']
            totals={}
            for phase,values in work.items():
                if phase.startswith('__'):continue
                for k,v in values.items():
                    if type(v) in (int,float):totals[k]=totals.get(k,0)+v
            samples.append({'mode':mode,'disk':disk,'axis':axis,'unrelated':count,'work':work,'totals':totals,'violations':violations(work)})
            assert c.call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'],**route)['revision']==base
        record_property('append_sealed_caps',json.dumps(samples))
        for sample in samples:
            assert not sample['violations'],sample['violations']
            if sample['mode']=='pinned':
                for key in ('native_tool_auth_read_bytes','native_tool_auth_read_bytes_under_lock','sealed_native_auth_read_bytes_under_lock','native_image_admission_read_bytes_under_lock'):
                    assert sample['totals'].get(key,0)==0,(key,sample['totals'].get(key))
                assert sample['totals'].get('sealed_native_guard_checks_under_lock',0)>0
                if disk:
                    assert sample['totals'].get('sealed_media_read_bytes_under_lock',0)==0
                    assert sample['totals'].get('image_read_bytes_under_lock',0)==0
                    assert sample['totals'].get('sealed_media_guard_checks_under_lock',0)>0
            else:assert sample['totals']['native_tool_auth_read_bytes_under_lock']>0


def test_append_sealed_frozen_media_uses_exact_old_snapshot(tmp_path,record_property):
    from tests.test_restore_append_primary_handoff import test_append_one_frozen_media_oracle
    test_append_one_frozen_media_oracle(tmp_path,record_property,_pinned=True)


def test_append_seals_real_handles_and_released_media_reauthenticates(tmp_path):
    import os,weakref,gc
    from pathlib import Path
    from amiga_reversing.tools import definition_resources as resources
    from amiga_reversing.disasm import restoration_append as append,c_backend,authenticated_media
    with fixture_case(tmp_path,True) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True,storage_backend='append-first',**route)['revision']
        pin=c.call('state',expected_revision=base,**selector(True),**route)
        with resources.operation():
            current=append.open_current(fixture['root'],route,ROOT)
            proof=current.store.input_lease;lease=weakref.ref(proof)
            for image in proof.images.values():
                with pytest.raises(OSError):os.pwrite(image.fd,b'x',0)
            dll=c_backend._cached_platform_file_dll(ROOT)
            with pytest.raises(OSError):os.pwrite(dll._amiga_image_fd,b'x',0)
            with authenticated_media._guard:authenticated_media._proofs.clear()
            assert proof.check() and lease() is proof
        # Release the active store/lease too: only then may owned handles close.
        del current,proof;gc.collect()
        assert lease() is None
        path=Path(next(iter(route['media_paths'].values())));raw=path.read_bytes()
        try:
            path.write_bytes(bytes([raw[0]^1])+raw[1:])
            with pytest.raises(OperationRefusal):c.call('inspect',source_offset=6,**route)
        finally:path.write_bytes(raw)
        assert c.call('state',**route)['revision']==pin['revision']


def test_append_pinned_plan_corruption_is_not_hidden_by_live_lease(tmp_path):
    from amiga_reversing.tools import definition_resources as resources
    from amiga_reversing.tools.definition_append_store import AppendStore
    with fixture_case(tmp_path,True) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture)
        base=c.call('state',migrate_current_definitions=True,storage_backend='append-first',**route)['revision']
        pin=c.call('state',expected_revision=base,**selector(True),**route)
        c.call('inspect',source_offset=6,expected_revision=pin['revision'],**route)
        with resources.operation():
            store=AppendStore(fixture['root']/'.restore-current')
            ref=store.find(store.resolve(),'@plan/header')
            assert ref is not None,'corruption control must bind the actual admitted descriptor'
        head=store.head.read_bytes()
        with store.data.open('r+b') as stream:
            stream.seek(ref.offset+ref.size-1);original=stream.read(1)
            stream.seek(ref.offset+ref.size-1);stream.write(bytes([original[0]^1]));stream.flush()
            try:
                with pytest.raises(OperationRefusal):c.call('inspect',source_offset=6,**route)
                with fresh_server() as (cold,_):
                    with pytest.raises(OperationRefusal):Session(cold,fixture).call('inspect',source_offset=6,**route)
                assert store.head.read_bytes()==head
            finally:
                stream.seek(ref.offset+ref.size-1);stream.write(original);stream.flush()
        assert c.call('state',**route)['revision']==pin['revision']


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('conflict',[False,True])
def test_append_pinned_two_clients_keep_compose_and_conflict(tmp_path,monkeypatch,disk,conflict):
    from tests.test_restore_append_primary_handoff import test_append_normal_two_clients_rebase_or_refuse
    test_append_normal_two_clients_rebase_or_refuse(tmp_path,monkeypatch,disk,conflict,_pinned=True)
