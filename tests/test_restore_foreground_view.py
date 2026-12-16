"""Exact-current refusal and explicit held-pin progress through real clients."""
import asyncio,json,threading
from unittest.mock import patch
import pytest
from tests.restore_workflow.fixture import fixture_backend,real_server
from tests.restore_workflow.persistent_session import fixture_case,connected,request,field_batch,complete
from tests.restore_workflow.run import Session

@pytest.mark.parametrize('disk',[False,True],ids=['raw','disk'])
@pytest.mark.parametrize('pinned',[False,True],ids=['mutable','pinned'])
@pytest.mark.parametrize('scope',['current','held_revision'])
def test_normal_view_crosses_publication_only_when_explicitly_held(tmp_path,disk,pinned,scope,record_property):
    from amiga_reversing.disasm import restoration_current as normal
    from amiga_reversing.tools.definition_append_store import AppendStore
    async def exercise(origin,f,route):
        cli=Session(origin,f);base=(await asyncio.to_thread(cli.call,'state',migrate_current_definitions=True,**route))['revision']
        if pinned:
            base=(await asyncio.to_thread(cli.call,'state',expected_revision=base,**({'input_authority':'sealed_media_tool_v1'} if disk else {'tool_authority':'sealed_native_v1'}),**route))['revision']
        # Existing publication receipts already carry the real exact pin.
        anchor=await asyncio.to_thread(cli.call,'inspect',expected_revision=base,source_offset=0,**route)
        receipt=await asyncio.to_thread(cli.call,'interpret',expected_revision=base,command_id='comment.edit',context=anchor['commands']['context'],parameters={'text':'Held view anchor.'},evidence={'reason':'Explicit exact published root for held reading.','evidence_refs':[anchor['locator']['row_key']]},**route)
        base=receipt['revision'];pin=receipt['definition_root_pin'];events=[]
        staged,publish,selected,read_on,published,notify=[threading.Event() for _ in range(6)]
        commit=AppendStore.commit;refs=normal._references;armed=[False]
        def committing(store,*args,**kwargs):
            previous=kwargs.get('gate',lambda phase:None)
            def gate(phase):
                previous(phase)
                if phase=='data_synced':
                    events.append('save_staged');staged.set();assert publish.wait(15)
            value=commit(store,*args,**{**kwargs,'gate':gate})
            # Notification is paused after commit has released its writer lock.
            events.append('durable_root');published.set();assert notify.wait(15)
            return value
        def reading(current,body):
            value=refs(current,body)
            if armed[0] and body.get('source_offset')==12:
                armed[0]=False;events.append('both_views_selected');selected.set();assert read_on.wait(15)
            return value
        async with connected(origin,normal_cli=True) as (writer,_),connected(origin,normal_cli=True) as (reader,_):
            requests=[];args={'project':f['target'],'expected_revision':base,**route}
            row=await request(writer,requests,'restoration_inspect',{**args,'source_offset':6})
            prior=await request(reader,requests,'restoration_inspect',{**args,'source_offset':12,'include_outgoing_references':True})
            with patch.object(AppendStore,'commit',committing),patch.object(normal,'_references',reading):
                pending=await request(writer,requests,'restoration_interpret_batch',{**args,'entries':field_batch(row,'foreground',comment='Unrelated to selected routine twelve.')})
                try:
                    assert await asyncio.to_thread(staged.wait,10)
                    safe=await request(reader,requests,'restoration_inspect',{**args,'source_offset':12,'include_outgoing_references':True})
                    assert safe==prior;events.append('useful_current_before_publish')
                    armed[0]=True
                    task=asyncio.create_task(request(reader,requests,'restoration_inspect',{**args,'source_offset':12,'include_outgoing_references':True,
                        **({'read_scope':scope,'definition_root_pin':pin} if scope=='held_revision' else {})},allow_error=True))
                    assert await asyncio.to_thread(selected.wait,10)
                    publish.set();assert await asyncio.to_thread(published.wait,10)
                    read_on.set();view=await task;events.append('view_returned')
                    state=await request(writer,requests,'restoration_state',{'project':f['target'],'state_scope':'job','job_id':pending['job']['job_id'],**({'member_id':'main'} if disk else {})})
                    assert state['job']['status']=='running';events.append('job_still_running')
                    if scope=='current':assert view.is_error and 'stale_revision' in str(view)
                    else:
                        assert isinstance(view,dict), 'HELD_VIEW: selected exact view refused after unrelated publication: '+str(view)
                        assert view['current_evidence'] is False and view['evidence_scope']=='held_revision'
                        assert view['definition_root_pin']==pin and view['revision']==base
                        assert view['source_definition_row']==prior['source_definition_row']
                        assert view['instructions']==prior['instructions']
                        assert view['outgoing_references']['items']==prior['outgoing_references']['items']
                        assert view['outgoing_references']['current_evidence'] is False
                finally:publish.set();read_on.set();notify.set()
            saved,job=await complete(writer,requests,f['target'],pending)
            assert saved and job['discarded_work']==job['retried_work']==0
            fresh=await request(reader,requests,'restoration_inspect',{**args,'expected_revision':saved['revision'],'source_offset':12,'include_outgoing_references':True})
            assert fresh['revision']==fresh['outgoing_references']['revision']==saved['revision']
            reverted=await asyncio.to_thread(cli.call,'rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'],**route)
            assert reverted['revision']==base
            record_property('foreground_view',json.dumps({'disk':disk,'pinned':pinned,'scope':scope,'events':events,'saved_revision':saved['revision'],'held_pin':pin,'requests':requests,'no_timing_claim':'deterministic waits are correctness only'}))
    with fixture_backend('append-first'),fixture_case(tmp_path,disk) as (f,route),real_server() as origin:asyncio.run(exercise(origin,f,route))

@pytest.mark.parametrize('disk',[False,True],ids=['raw','disk'])
@pytest.mark.parametrize('count',[0,64])
def test_held_read_is_exact_cold_bounded_and_never_write_authority(tmp_path,disk,count,record_property):
    from tests.restore_workflow.fixture import fresh_server
    from tests.restore_workflow.cases import OperationRefusal
    from tests.restore_workflow.scope import measured,set_phase
    from tests.restore_workflow.index_budget import violations
    with fixture_backend('append-first'),fixture_case(tmp_path,disk,extra_code=count) as (f,route),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True,**route)['revision']
        selected=c.call('inspect',expected_revision=base,source_offset=12,include_outgoing_references=True,read_scope='current',**route)
        assert selected['current_evidence'] is True
        pin=selected['definition_root_pin'];row=c.call('inspect',expected_revision=base,source_offset=6,**route)
        saved=c.complete(c.call('interpret_batch',expected_revision=base,entries=field_batch(row,'moved'),**route),**({'member_id':'main'} if disk else {}))
        args={'expected_revision':base,'source_offset':12,'include_outgoing_references':True,'read_scope':'held_revision','definition_root_pin':pin,**route}
        with measured(read_sets=True,allocation_counts=True) as work:
            set_phase('held_view');held=c.call('inspect',**args)
        assert not violations(work,require_writes=False),violations(work,require_writes=False)
        for shape in work.get('__wire_shapes__',{}).values():
            site=shape.get('owned_source_site')
            if site is not None:assert site[0]==0 and 12<=site[1]<18,site
        assert held['current_evidence'] is False and held['definition_root_pin']==pin
        assert held['source_definition_row']==selected['source_definition_row']
        assert held['outgoing_references']['items']==selected['outgoing_references']['items']
        for bad in ({'definition_root_pin':None},{'definition_root_pin':{**pin,'snapshot':'0'*64}},
                    {'definition_root_pin':{**pin,'revision':'0'*64}},{'read_scope':'current'},
                    {'expected_revision':saved['revision']},{'read_scope':'invented'}):
            with pytest.raises(OperationRefusal):c.call('inspect',**{**args,**bad})
        with pytest.raises(OperationRefusal,match='stale_revision'):
            c.call('interpret',expected_revision=base,command_id='comment.edit',context=held['commands']['context'],parameters={'text':'Not write authority.'},
                evidence={'reason':'Held view is not current write authority.','evidence_refs':[held['locator']['row_key']]},**route)
        with fresh_server() as (fresh,counts):
            assert Session(fresh,f).call('inspect',**args)==held
        assert not any(counts.values())
        assert c.call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'],**route)['revision']==base
        assert c.call('inspect',**args)==held,'exact old pin must survive same-logical inverse with another physical pin'
        record_property('held_view_cost',json.dumps({'disk':disk,'unrelated_code':count,'work':work,'pin':pin,'cold_no_reanalysis':counts}))

@pytest.mark.parametrize('disk',[False,True],ids=['raw','disk'])
@pytest.mark.parametrize('damage',['original','consumed_extent'])
def test_held_view_keeps_real_final_integrity_check(tmp_path,monkeypatch,disk,damage):
    from pathlib import Path
    from amiga_reversing.disasm import restoration_current as normal
    from amiga_reversing.tools import definition_resources as resources
    from tests.restore_workflow.cases import OperationRefusal
    with fixture_backend('append-first'),fixture_case(tmp_path,disk) as (f,route),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True,**route)['revision']
        selected=c.call('inspect',expected_revision=base,source_offset=12,read_scope='current',**route)
        read=normal._references;restores=[]
        def corrupt(current,body):
            result=read(current,body)
            if damage=='original':path=Path(next(iter(route['media_paths'].values()))) if disk else f['original'];offset=0
            else:
                path,offset,size=next(reversed(resources.current().extents));path=Path(path)
            with path.open('r+b') as stream:
                stream.seek(offset);raw=stream.read(1);stream.seek(offset);stream.write(bytes([raw[0]^1]));stream.flush()
            restores.append((path,offset,raw));return result
        try:
            with monkeypatch.context() as patch:
                patch.setattr(normal,'_references',corrupt)
                with pytest.raises(OperationRefusal,match='changed|bytes|digest|identity'):
                    c.call('inspect',expected_revision=base,source_offset=12,include_outgoing_references=True,read_scope='held_revision',definition_root_pin=selected['definition_root_pin'],**route)
        finally:
            for path,offset,raw in restores:
                with path.open('r+b') as stream:stream.seek(offset);stream.write(raw);stream.flush()
        assert restores and c.call('state',**route)['revision']==base
