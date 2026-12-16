"""Normal retained reads consume one exact accepted source generation."""
import pytest
from tests.restore_workflow.persistent_session import fixture_case
from tests.restore_workflow.fixture import ROOT,real_server,fresh_server
from tests.test_restore_append_region_frontier import Client
from tests.restore_workflow.cases import OperationRefusal
from amiga_reversing.disasm import restoration_append as append
from amiga_reversing.tools import definition_resources as resources


@pytest.mark.parametrize('disk',[False,True])
def test_normal_retained_query_source_and_exact_frozen_read(tmp_path,disk):
    with fixture_case(tmp_path,disk) as (fixture,route),real_server() as origin:
        if disk:fixture={**fixture,'media_paths':route['media_paths']}
        client=Client(origin,fixture)
        base=client.call('state',migrate_current_definitions=True,storage_backend='append-first')['revision']
        instructions=client.call('query',kind='instructions',source_offset=0,end_offset=12,expected_revision=base)
        assert [r['source_offset'] for r in instructions['items']]==[0,4,6,10]
        interior=client.call('query',kind='instructions',source_offset=1,end_offset=7,expected_revision=base)
        assert [r['source_offset'] for r in interior['items']]==[4,6]
        incoming=client.call('query',kind='references',source_offset=6,direction='incoming',expected_revision=base)
        assert any(r['source_offset']==0 and r['target_offset']==6 for r in incoming['items'])
        assert client.call('query',kind='references',source_offset=17,direction='incoming',expected_revision=base)['items']==[]
        data=client.call('inspect',source_offset=18,row_kind='data',expected_revision=base)
        assert data['source_definition_row']['bytes']=='0000'
        frozen=client.call('export',revision=base)
        with resources.operation():
            current=append.open_current(fixture['root'],route,ROOT);pin=current.root_binding
            held=current.view()
            try:
                old=held.query(6,expected_revision=base,rendered=True)
                row=client.call('inspect',source_offset=6,expected_revision=base)
                saved=client.complete(client.call('interpret',expected_revision=base,command_id='comment.edit',
                    context=row['commands']['context'],parameters={'text':'Retained current read control.'},
                    evidence={'reason':'Independent note while an exact old reader is held.','evidence_refs':[row['locator']['row_key']]}))
                again=held.query(6,expected_revision=base,rendered=True)
                assert {k:v for k,v in again.items() if not k.endswith('_seconds')}=={k:v for k,v in old.items() if not k.endswith('_seconds')}
                with pytest.raises(ValueError,match='exact revision'):
                    held.query(6,expected_revision=saved['revision'])
                assert current.store.open_current(revision=pin).root_binding==pin
            finally:held.close()
        with pytest.raises(OperationRefusal,match='stale_revision'):
            client.call('query',kind='instructions',source_offset=0,end_offset=12,expected_revision=base)
        with fresh_server() as (fresh,_):
            cold=Client(fresh,fixture)
            old_export=cold.call('export',revision=base)
            assert old_export['revision']==base
            assert old_export['package' if disk else 'source_text']==frozen['package' if disk else 'source_text']
            actual=cold.call('query',kind='instructions',source_offset=0,end_offset=12,expected_revision=saved['revision'])
            assert [r['bytes'] for r in actual['items']]==[r['bytes'] for r in instructions['items']]
            assert cold.call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'])['revision']==base


def test_normal_disk_selection_cannot_alias_identical_other_owner(tmp_path):
    with fixture_case(tmp_path,True,extra_owners=1) as (fixture,route),real_server() as origin:
        fixture={**fixture,'media_paths':route['media_paths']};client=Client(origin,fixture)
        base=client.call('state',migrate_current_definitions=True,storage_backend='append-first')['revision']
        row=client.call('inspect',member_id='overlay',source_offset=0,expected_revision=base)
        other=client.call('inspect',member_id='extra_0',source_offset=0,expected_revision=base)
        assert row['instructions']['items']==other['instructions']['items']
        with pytest.raises(OperationRefusal,match='stale|owner|context|locator'):
            client.complete(client.call('interpret',member_id='extra_0',expected_revision=base,command_id='comment.edit',
                context=row['commands']['context'],parameters={'text':'Must not cross an owner boundary.'},
                evidence={'reason':'Wrong owner with identical code bytes and local address.','evidence_refs':[row['locator']['row_key']]}))
        assert client.call('state')['revision']==base


def test_normal_reference_cursor_cannot_cross_canonical_owner(tmp_path):
    with fixture_case(tmp_path,True) as (fixture,route),real_server() as origin:
        fixture={**fixture,'media_paths':route['media_paths']};client=Client(origin,fixture)
        base=client.call('state',migrate_current_definitions=True,storage_backend='append-first')['revision']
        first=client.call('query',kind='references',direction='both',limit=1,expected_revision=base)
        assert first['next_cursor'] and first['has_more']
        next_page=client.call('query',kind='references',direction='both',limit=1,cursor=first['next_cursor'],expected_revision=base)
        assert next_page['offset']==1 and next_page['items']
        with pytest.raises(OperationRefusal,match='cursor|stale'):
            client.call('query',member_id='overlay',kind='references',direction='both',limit=1,cursor=first['next_cursor'],expected_revision=base)


def note(client,revision,text):
    row=client.call('inspect',source_offset=6,expected_revision=revision)
    return client.complete(client.call('interpret',expected_revision=revision,command_id='comment.edit',
        context=row['commands']['context'],parameters={'text':text},
        evidence={'reason':'Actual independent authored current-read control.','evidence_refs':[row['locator']['row_key']]}))


@pytest.mark.parametrize('disk',[False,True])
def test_normal_query_moved_head_refuses_after_actual_read(tmp_path,disk,monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    from amiga_reversing.disasm import restoration_current as normal
    with fixture_case(tmp_path,disk) as (fixture,route),real_server() as origin:
        if disk:fixture={**fixture,'media_paths':route['media_paths']}
        first,second=Client(origin,fixture),Client(origin,fixture)
        base=first.call('state',migrate_current_definitions=True,storage_backend='append-first')['revision']
        entered,released=Event(),Event();read=normal._instructions
        def gated(*args,**kw):
            result=read(*args,**kw);entered.set();assert released.wait(20);return result
        with monkeypatch.context() as local,ThreadPoolExecutor(max_workers=1) as pool:
            local.setattr(normal,'_instructions',gated)
            pending=pool.submit(first.call,'query',kind='instructions',source_offset=6,end_offset=12,expected_revision=base)
            assert entered.wait(10)
            try:saved=note(second,base,'Moved HEAD after the actual selected read.')
            finally:released.set()
            with pytest.raises(OperationRefusal,match='stale_revision'):pending.result(timeout=20)
        actual=first.call('query',kind='instructions',source_offset=6,end_offset=12,expected_revision=saved['revision'])
        assert actual['revision']==saved['revision'] and len(actual['items'])==2


@pytest.mark.parametrize('stage',['before','after'])
def test_normal_query_authenticates_actual_selected_extent(tmp_path,stage,monkeypatch):
    from amiga_reversing.disasm import restoration_current as normal
    from amiga_reversing.tools import definition_append_current as primary,definition_owned_program as owned
    with fixture_case(tmp_path,False) as (fixture,route),real_server() as origin:
        client=Client(origin,fixture)
        base=client.call('state',migrate_current_definitions=True,storage_backend='append-first')['revision']
        with resources.operation():
            current=append.open_current(fixture['root'],route,ROOT)
            ref=current.store.find(current.tree,primary.rk(current.owner,owned.GROUP,owned.key(0,6)))
            path=current.store.data;offset=ref.offset+ref.size-1
        with path.open('rb') as stream:stream.seek(offset);original=stream.read(1)
        def damage():
            with path.open('r+b') as stream:stream.seek(offset);stream.write(bytes([original[0]^1]))
        read=normal._instructions
        def changed(*args,**kwargs):
            if stage=='before':damage()
            result=read(*args,**kwargs)
            if stage=='after':damage()
            return result
        try:
            with monkeypatch.context() as local:
                local.setattr(normal,'_instructions',changed)
                with pytest.raises(OperationRefusal,match='changed|digest|corrupt|differ'):
                    client.call('query',kind='instructions',source_offset=6,end_offset=12,expected_revision=base)
        finally:
            with path.open('r+b') as stream:stream.seek(offset);stream.write(original)
        assert client.call('state')['revision']==base
        assert len(client.call('query',kind='instructions',source_offset=6,end_offset=12,expected_revision=base)['items'])==2


def test_missing_owned_cell_is_not_an_empty_instruction_range(tmp_path):
    from amiga_reversing.tools import definition_append_current as primary,definition_owned_program as owned
    with fixture_case(tmp_path,False) as (fixture,route),real_server() as origin:
        client=Client(origin,fixture);client.call('state',migrate_current_definitions=True,storage_backend='append-first')
        with resources.operation():
            current=append.open_current(fixture['root'],route,ROOT)
            pin=current.store.commit({primary.rk(current.owner,owned.GROUP,owned.key(0,6)):None},expected=current.root_binding)
        with pytest.raises(OperationRefusal,match='missing accepted source ownership'):
            client.call('query',kind='instructions',source_offset=6,end_offset=12,expected_revision=pin.revision)


@pytest.mark.parametrize('disk',[False,True])
def test_normal_queries_and_disjoint_note_progress_during_analysis(tmp_path,disk,monkeypatch):
    from threading import Event
    from amiga_reversing.tools import definition_region_storage as regions
    with fixture_case(tmp_path,disk) as (fixture,route),real_server() as origin:
        if disk:fixture={**fixture,'media_paths':route['media_paths']}
        first,second=Client(origin,fixture),Client(origin,fixture)
        base=first.call('state',migrate_current_definitions=True,storage_backend='append-first')['revision']
        row=first.call('inspect',source_offset=6,expected_revision=base)
        entered,released=Event(),Event();evaluate=regions.evaluate
        def gated(*args,**kwargs):
            if not entered.is_set():entered.set();assert released.wait(20)
            return evaluate(*args,**kwargs)
        with monkeypatch.context() as local:
            local.setattr(regions,'evaluate',gated)
            pending=first.call('interpret',expected_revision=base,command_id='target.custom_struct_field.rename',context={'kind':'target'},
                parameters={'struct_name':'Pair','offset':2,'name':'readable'},
                evidence={'reason':'Real propagation while the independent foreground reads.','evidence_refs':[row['locator']['row_key']]})
            assert entered.wait(10)
            try:
                assert len(second.call('query',kind='instructions',source_offset=0,end_offset=12,expected_revision=base)['items'])==4
                assert second.call('query',kind='references',source_offset=6,direction='incoming',expected_revision=base)['items']
                foreground=note(second,base,'Useful foreground save while analysis waits.')
                assert not released.is_set()
            finally:released.set()
            saved=first.complete(pending)
        assert saved['job']['discarded_work']==saved['job']['retried_work']==0
        current=second.call('inspect',source_offset=6,expected_revision=saved['revision'],include_outgoing_references=True)
        assert 'Pair_readable' in str(current) and 'Useful foreground save' in str(current)
        assert second.call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'])['revision']==foreground['revision']


def test_source_selection_does_not_reuse_another_operation_protection(tmp_path):
    from amiga_reversing.tools import definition_owned_program as owned
    with fixture_case(tmp_path,False) as (fixture,route),real_server() as origin:
        client=Client(origin,fixture);client.call('state',migrate_current_definitions=True,storage_backend='append-first')
        with resources.operation():
            current=append.open_current(fixture['root'],route,ROOT)
            selected=owned.SourceRead.open(current)
            assert selected.point(6)[2][1]==6
            with pytest.raises(ValueError,match='boundary differs'):
                list(selected.range(7,12,exact_start=True))
        with resources.operation(),pytest.raises(ValueError,match='lifetime ended'):
            selected.point(6)


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('count',[0,64])
def test_normal_selected_instruction_read_has_no_unrelated_source_payload(tmp_path,disk,count,monkeypatch,record_property):
    import json
    from amiga_reversing.tools import definition_owned_program as owned
    from amiga_reversing.disasm import restoration_current as normal
    with fixture_case(tmp_path,disk,extra_code=count) as (fixture,route),real_server() as origin:
        if disk:fixture={**fixture,'media_paths':route['media_paths']}
        client=Client(origin,fixture)
        base=client.call('state',migrate_current_definitions=True,storage_backend='append-first')['revision']
        read=owned.read;calls=[]
        def scoped(current,descriptor):
            value=read(current,descriptor)
            if value[1] not in (6,10):raise AssertionError('unrelated accepted source payload')
            calls.append((value[0],value[1],value[2]));return value
        with monkeypatch.context() as local:
            local.setattr(owned,'read',scoped)
            result=client.call('query',kind='instructions',source_offset=6,end_offset=12,expected_revision=base)
            assert [r['source_offset'] for r in result['items']]==[6,10]
            assert calls and set(calls)=={(0,6,4),(0,10,2)}
            record_property('selected_primary_read',json.dumps({'disk':disk,'unrelated_code':count,'actual_payload_reads':calls}))
            query=normal._instructions
            def whole(current,body):
                owned.interchange(current)  # Real cold traversal must trip the same observer.
                return query(current,body)
            local.setattr(normal,'_instructions',whole)
            with pytest.raises(OperationRefusal,match='unrelated accepted source payload'):
                client.call('query',kind='instructions',source_offset=6,end_offset=12,expected_revision=base)

