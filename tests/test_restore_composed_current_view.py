"""One normal inspect returns both real current views; independent reads remain."""
import asyncio
import json
import threading
from pathlib import Path
from unittest.mock import patch
import pytest
from tests.restore_workflow.fixture import real_server
from tests.restore_workflow.persistent_session import fixture_case,connected,request,field_batch
from tests.restore_workflow.run import Session


@pytest.mark.parametrize('disk',[False,True],ids=['raw','disk'])
def test_normal_inspect_contains_exact_source_and_outgoing_views(tmp_path,disk,record_property):
    async def run(origin,f,route):
        c=Session(origin,f)
        base=await asyncio.to_thread(c.call,'state',migrate_current_definitions=True,**route)
        async with connected(origin,normal_cli=True) as (client,_):
            requests=[];args={'project':f['target'],'expected_revision':base['revision'],'source_offset':6,**route}
            source=await request(client,requests,'restoration_inspect',args)
            saved=await asyncio.to_thread(c.complete,c.call('interpret_batch',expected_revision=base['revision'],entries=field_batch(source,'composed',comment='Exact composed view.'),**route),**({'member_id':route['member_id']} if disk else {}))
            args['expected_revision']=saved['revision']
            source=await request(client,requests,'restoration_inspect',args)
            refs=await request(client,requests,'restoration_query',{**args,'kind':'references','direction':'outgoing'})
            both=await request(client,requests,'restoration_inspect',{**args,'include_outgoing_references':True})
            assert both['outgoing_references']==refs
            assert {k:v for k,v in both.items() if k!='outgoing_references'}==source
            assert refs['items'] and 'Pair_composed' in str(both) and 'Exact composed view.' in str(both)
            assert (await asyncio.to_thread(c.call,'rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'],**route))['revision']==base['revision']
            stale=await request(client,requests,'restoration_inspect',{**args,'include_outgoing_references':True},allow_error=True)
            assert stale.is_error and 'stale_revision' in str(stale)
            record_property('composed_current_view',json.dumps({'disk':disk,'equivalent':True,'inverse_exact':True,'stale_refused':True}))
    with fixture_case(tmp_path,disk) as (f,route),real_server() as origin:asyncio.run(run(origin,f,route))


@pytest.mark.parametrize('disk',[False,True],ids=['raw','disk'])
def test_other_connected_client_progresses_and_head_move_refuses_both(tmp_path,disk):
    from amiga_reversing.disasm import restoration_current as normal
    async def run(origin,f,route):
        c=Session(origin,f);base=await asyncio.to_thread(c.call,'state',migrate_current_definitions=True,**route)
        async with connected(origin,normal_cli=True) as (one,_),connected(origin,normal_cli=True) as (two,_):
            calls=[];args={'project':f['target'],'expected_revision':base['revision'],'source_offset':6,**route}
            row=await request(two,calls,'restoration_inspect',args)
            entered=threading.Event();release=threading.Event();read=normal._references
            def gate(*a,**kw):
                result=read(*a,**kw);entered.set()
                assert release.wait(10),'read gate watchdog'
                return result
            with patch.object(normal,'_references',gate):
                pending=asyncio.create_task(request(one,calls,'restoration_inspect',{**args,'include_outgoing_references':True},allow_error=True))
                try:
                    assert await asyncio.to_thread(entered.wait,10),'composite never called the real reference reader'
                    # Same live server, distinct normal connected client. A
                    # source read and an unrelated durable note finish while
                    # the first request still owns its selected snapshot.
                    await request(two,calls,'restoration_inspect',args)
                    other=await request(two,calls,'restoration_inspect',{**args,'source_offset':0})
                    saved=await request(two,calls,'restoration_interpret',{
                        'project':f['target'],'expected_revision':base['revision'],'command_id':'comment.edit',
                        'context':other['commands']['context'],'parameters':{'text':'Independent connected-client progress.'},
                        'evidence':{'reason':'Deterministic reader overlap.','evidence_refs':[other['locator']['row_key']]},**route})
                    assert saved['saved'] and not pending.done()
                finally:release.set()
                rejected=await pending
                assert rejected.is_error and 'stale_revision' in str(rejected)
            fresh={**args,'expected_revision':saved['revision']}
            both=await request(one,calls,'restoration_inspect',{**fresh,'include_outgoing_references':True})
            assert both['revision']==saved['revision'] and both['outgoing_references']['revision']==saved['revision']
            conflict=await request(two,calls,'restoration_interpret',{
                'project':f['target'],'expected_revision':base['revision'],'command_id':'comment.edit',
                'context':row['commands']['context'],'parameters':{'text':'Stale must not win.'},
                'evidence':{'reason':'Stale control.','evidence_refs':[row['locator']['row_key']]},**route},allow_error=True)
            assert conflict.is_error and 'stale_revision' in str(conflict)
            undone=await request(two,calls,'restoration_rollback',{'project':f['target'],'expected_revision':saved['revision'],'action_id':saved['action']['action_id'],**route})
            assert undone['revision']==base['revision']
    with fixture_case(tmp_path,disk) as (f,route),real_server() as origin:asyncio.run(run(origin,f,route))


@pytest.mark.parametrize('disk',[False,True],ids=['raw','disk'])
@pytest.mark.parametrize('kind',['selected_object','original'])
def test_same_size_mutation_between_views_and_final_check_refuses(tmp_path,disk,kind):
    from amiga_reversing.disasm import restoration_current as normal
    from amiga_reversing.tools import definition_resources as resources
    from tests.restore_workflow.cases import OperationRefusal
    with fixture_case(tmp_path,disk) as (f,route),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True,**route)['revision']
        original=normal._references;changed=[]
        def mutate(current,*a,**kw):
            value=original(current,*a,**kw)
            frame=resources.current();assert frame is not None
            if kind=='selected_object':
                paths=[Path(p) for p,(_,_,category) in frame.files.items() if category=='definition' and '/objects/' in p]
                assert paths,'no consumed definition object to corrupt'
                path=paths[-1]
            else:path=Path(next(iter(route['media_paths'].values()))) if disk else f['original']
            raw=path.read_bytes();mode=path.stat().st_mode & 0o777
            path.chmod(0o600);path.write_bytes(raw[:-1]+bytes([raw[-1]^1]));changed.append((path,raw,mode))
            return value
        try:
            with patch.object(normal,'_references',mutate),pytest.raises(OperationRefusal,match='changed|identity|original|input|media|digest'):
                c.call('inspect',source_offset=6,expected_revision=base,include_outgoing_references=True,**route)
            assert changed,'did not reach the intended consumed-byte mutation'
        finally:
            for path,raw,mode in changed:path.write_bytes(raw);path.chmod(mode)
        assert c.call('inspect',source_offset=6,expected_revision=base,include_outgoing_references=True,**route)['revision']==base
