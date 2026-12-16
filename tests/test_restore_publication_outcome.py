"""Normal publisher owns a complete receipt; it cannot reopen after commit."""
import contextlib,json
import pytest
from tests.restore_workflow.fixture import fixture_backend,real_server,fresh_server,accepted_owner
from tests.restore_workflow.persistent_session import fixture_case,field_batch
from tests.restore_workflow.run import Session


@contextlib.contextmanager
def no_postpublication_reads(monkeypatch,*,enabled=True):
    from amiga_reversing.tools import definition_resources as resources
    from amiga_reversing.tools.definition_append_store import AppendStore
    published={};checks=[];commit=AppendStore.commit;read=resources.OperationFrame.read;extent=resources.read_extent;check=resources.OperationFrame.check;head=AppendStore.head_bytes
    def guard():
        frame=resources.current()
        if enabled and frame is not None and id(frame) in published:
            raise AssertionError('PUBLICATION_OUTCOME: new same-frame read after durable publication')
    def committed(store,*args,**kw):
        previous=kw.get('gate',lambda phase:None)
        def gate(phase):
            previous(phase)
            if phase=='directory_synced':
                frame=resources.current();assert frame.published_generation==frame.generation
                published[id(frame)]={'generation':frame.generation,'frame':frame}
        return commit(store,*args,**{**kw,'gate':gate})
    def reading(frame,*a,**kw):guard();return read(frame,*a,**kw)
    def span(*a,**kw):guard();return extent(*a,**kw)
    def head_bytes(*a,**kw):guard();return head(*a,**kw)
    def checking(frame):
        if id(frame) in published:checks.append((frame.generation,frame.published_generation))
        return check(frame)
    with monkeypatch.context() as patch:
        patch.setattr(AppendStore,'commit',committed);patch.setattr(resources.OperationFrame,'read',reading)
        patch.setattr(AppendStore,'head_bytes',head_bytes)
        patch.setattr(resources,'read_extent',span);patch.setattr(resources.OperationFrame,'check',checking)
        yield published,checks
    if enabled:
        assert published
        for saved in published.values():
            frame=saved['frame'];assert frame.generation==frame.published_generation==saved['generation']
        assert not checks,'a published frame unexpectedly required another full check'


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('phase',['save','inverse'])
def test_normal_save_and_inverse_have_owned_published_outcome(tmp_path,monkeypatch,record_property,disk,phase):
    with fixture_backend('append-first'),fixture_case(tmp_path,disk) as (f,route),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True,**route)['revision']
        row=c.call('inspect',expected_revision=base,source_offset=6,include_outgoing_references=True,**route)
        def save():return c.complete(c.call('interpret_batch',expected_revision=base,entries=field_batch(row,'outcome',comment='Owned outcome.'),**route),**({'member_id':'main'} if disk else {}))
        if phase=='save':
            with no_postpublication_reads(monkeypatch) as (pub,checks):saved=save()
            assert saved['current_evidence'] is False and saved['evidence_scope']=='published_revision'
            assert saved['commit_profile']['effective_parent_revision']==base
        else:saved=save()
        actual=c.call('inspect',expected_revision=saved['revision'],source_offset=6,include_outgoing_references=True,**route)
        with accepted_owner(f,member_id='main' if disk else None,revision=saved['revision']) as fresh:
            assert fresh.root_binding.record()==saved['definition_root_pin']
            if disk:assert fresh.owner_revision==saved['owner_revision']
            assert fresh.tool_authority==saved.get('tool_authority')
            assert fresh.input_authority==saved.get('input_authority')
        assert 'Pair_outcome' in actual['source_definition_row']['text']
        assert actual['revision']==actual['outgoing_references']['revision']==saved['revision']
        if phase=='inverse':
            with no_postpublication_reads(monkeypatch) as (pub,checks):inverse=c.call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'],**route)
        else:inverse=c.call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'],**route)
        assert inverse['revision']==base
        assert inverse['current_evidence'] is False and inverse['evidence_scope']=='published_revision'
        with fresh_server() as (fresh,counts):
            reopened=Session(fresh,f).call('inspect',expected_revision=base,source_offset=6,include_outgoing_references=True,**route)
        assert reopened==row and not any(counts.values())
        record_property('owned_publication_outcome',json.dumps({'disk':disk,'phase':phase,'save':saved,'inverse':inverse,'post_checks':checks}))


@pytest.mark.parametrize('disk',[False,True])
def test_receipt_is_not_a_new_integrity_observation_after_commit(tmp_path,monkeypatch,disk):
    """Approved integrity interval: later independent reads still authenticate.

    A committed receipt describes the publication, never current evidence about
    bytes changed by an unrelated process after the final check. This does not
    claim OS-enforced custody in that interval (the stronger diagnostic stays).
    """
    from amiga_reversing.tools.definition_append_store import AppendStore
    from tests.restore_workflow.cases import OperationRefusal
    with fixture_backend('append-first'),fixture_case(tmp_path,disk) as (f,route),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True,**route)['revision']
        row=c.call('inspect',expected_revision=base,source_offset=6,**route)
        commit=AppendStore.commit;damaged=[]
        def intercepted(store,*args,**kwargs):
            previous=kwargs.get('gate',lambda phase:None)
            def gate(phase):
                previous(phase)
                if phase!='directory_synced':return
                # Mutate the actual original, with identical size, after the
                # real final guard and durable root publication.
                path=next(iter(route['media_paths'].values())) if disk else f['original']
                from pathlib import Path
                path=Path(path);raw=path.read_bytes();damaged.append((path,raw))
                path.write_bytes(bytes([raw[0]^1])+raw[1:])
            return commit(store,*args,**{**kwargs,'gate':gate})
        try:
            with monkeypatch.context() as patch:
                patch.setattr(AppendStore,'commit',intercepted)
                saved=c.complete(c.call('interpret_batch',expected_revision=base,entries=field_batch(row,'after_commit'),**route),**({'member_id':'main'} if disk else {}))
            assert damaged and saved['current_evidence'] is False
            with pytest.raises(OperationRefusal,match='changed|digest|identity|bytes|original'):
                c.call('inspect',expected_revision=saved['revision'],source_offset=6,include_outgoing_references=True,**route)
            with fresh_server() as (fresh,_):
                with pytest.raises(OperationRefusal,match='changed|digest|identity|bytes|original'):
                    Session(fresh,f).call('inspect',expected_revision=saved['revision'],source_offset=6,include_outgoing_references=True,**route)
            with pytest.raises((ValueError,OSError),match='changed|digest|identity|bytes|original'):
                with accepted_owner(f,member_id='main' if disk else None,revision=saved['revision']):pass
        finally:
            for path,raw in damaged:path.write_bytes(raw)
        assert c.call('state',**route)['revision']==saved['revision']
        c.call('inspect',expected_revision=saved['revision'],source_offset=6,include_outgoing_references=True,**route)


@pytest.mark.parametrize('damage',['parent_pin','logical_revision','frame','unowned'])
def test_receipt_binding_mismatch_refuses_before_sealing(tmp_path,monkeypatch,damage):
    from dataclasses import replace
    from amiga_reversing.tools.definition_append_store import AppendStore
    from amiga_reversing.tools.definition_root_selection import RootPin
    from tests.restore_workflow.cases import OperationRefusal
    with fixture_backend('append-first'),fixture_case(tmp_path,False) as (f,route),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True)['revision']
        row=c.call('inspect',expected_revision=base,source_offset=6)
        commit=AppendStore.commit;seen=[]
        def intercepted(store,*args,**kwargs):
            value=kwargs['outcome'];size=store.data.stat().st_size;head=store.head_bytes()
            wrong=({'expected_parent':RootPin(value.expected_parent.revision,'0'*64)} if damage=='parent_pin' else
                {'logical_revision':'0'*64} if damage=='logical_revision' else {'frame':None})
            try:return commit(store,*args,**{**kwargs,'outcome':object() if damage=='unowned' else replace(value,**wrong)})
            finally:
                assert store.data.stat().st_size==size and store.head_bytes()==head
                seen.append(True)
        with monkeypatch.context() as patch:
            patch.setattr(AppendStore,'commit',intercepted)
            with pytest.raises(OperationRefusal,match='publication outcome'):
                c.complete(c.call('interpret_batch',expected_revision=base,entries=field_batch(row,'refused')))
        assert seen and c.call('state')['revision']==base


def test_outcome_rejects_retained_live_capabilities():
    from amiga_reversing.tools.definition_publication_outcome import owned
    with pytest.raises(ValueError,match='unowned'):owned({'nested':[object()]})
    with pytest.raises(ValueError,match='non-string'):owned({1:'not a typed result'})
    value={'nested':[{'field':'owned'}]};closed=owned(value)
    value['nested'][0]['field']='later mutation'
    assert closed['nested'][0]['field']=='owned'


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('phase',['data_synced','head_synced','replaced','directory_synced'])
def test_normal_interruption_never_fabricates_a_publication_receipt(tmp_path,monkeypatch,disk,phase):
    from amiga_reversing.tools.definition_append_store import AppendStore
    from tests.restore_workflow.cases import OperationRefusal
    with fixture_backend('append-first'),fixture_case(tmp_path,disk) as (f,route),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True,**route)['revision']
        row=c.call('inspect',expected_revision=base,source_offset=6,**route)
        commit=AppendStore.commit;cuts=[]
        def interrupted(store,*args,**kwargs):
            previous=kwargs.get('gate',lambda phase:None)
            def gate(at):
                previous(at)
                if at==phase:cuts.append(at);raise OSError('outcome crash cut '+at)
            return commit(store,*args,**{**kwargs,'gate':gate})
        with monkeypatch.context() as patch:
            patch.setattr(AppendStore,'commit',interrupted)
            with pytest.raises(OperationRefusal,match='outcome crash cut'):
                c.complete(c.call('interpret_batch',expected_revision=base,entries=field_batch(row,'interrupted'),**route),**({'member_id':'main'} if disk else {}))
        assert cuts==[phase]
        with fresh_server() as (fresh,counts):
            cold=Session(fresh,f);state=cold.call('state',**route)
            actual=cold.call('inspect',expected_revision=state['revision'],source_offset=6,include_outgoing_references=True,**route)
            if phase in ('replaced','directory_synced'):
                assert state['revision']!=base and 'Pair_interrupted' in actual['source_definition_row']['text']
            else:assert state['revision']==base
        assert not any(counts.values())
        with accepted_owner(f,member_id='main' if disk else None,revision=base) as held:
            assert held.revision==base
