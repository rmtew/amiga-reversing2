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
            requests=[];args={'project':f['target'],'expected_revision':base['revision'],'source_offset':6,'section_index':0,**route}
            source=await request(client,requests,'restoration_inspect',args)
            saved=await asyncio.to_thread(c.complete,c.call('interpret_batch',expected_revision=base['revision'],entries=field_batch(source,'composed',comment='Exact composed view.'),**route),**({'member_id':route['member_id']} if disk else {}))
            args['expected_revision']=saved['revision']
            source=await request(client,requests,'restoration_inspect',args)
            refs=await request(client,requests,'restoration_query',{**args,'kind':'references','direction':'outgoing'})
            both=await request(client,requests,'restoration_inspect',{**args,'include_outgoing_references':True})
            assert both['outgoing_references']==refs
            assert {k:v for k,v in both.items() if k!='outgoing_references'}==source
            assert refs['items'] and 'Pair_composed' in str(both) and 'Exact composed view.' in str(both)
            # Outside the clock: existing independent full native source
            # oracle, then a genuinely new server process/current read.
            if not disk:
                from tests.restore_workflow.cases import clean_reopen_agreement
                await asyncio.to_thread(clean_reopen_agreement,c)
            else:
                from tests.test_accepted_call_boundary import normal_owner
                from amiga_reversing.tools import definition_checkpoint as dc
                current=normal_owner(f,True);document=current.document()
                clean,artifact,_=dc.migrate(current.original,document['policy'],member=document['member'],
                    source_revision='composed-independent-source',load_address=document['context']['load_address'],
                    entry_address=document['context']['entry_address'],capture_source_definitions=True)
                artifact.close()
                for field in ('source_globals','source_selections','source_presentation'):assert document[field]==clean[field],field
            from tests.restore_workflow.fixture import fresh_server
            with fresh_server() as (fresh,_):
                reopened=Session(fresh,f).call('inspect',expected_revision=saved['revision'],source_offset=6,section_index=0,include_outgoing_references=True,**route)
                assert reopened==both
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
            calls=[];args={'project':f['target'],'expected_revision':base['revision'],'source_offset':6,'section_index':0,**route}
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
                        'question':'Independent connected client?', 'reason':'Deterministic reader overlap.', 'source_evidence_status':'analysis_proven','source_evidence_refs':[other['locator']['row_key']],**route})
                    assert saved['revision']!=base['revision'] and saved['action'] and not pending.done()
                finally:release.set()
                rejected=await pending
                assert rejected.is_error and 'stale_revision' in str(rejected)
            fresh={**args,'expected_revision':saved['revision']}
            both=await request(one,calls,'restoration_inspect',{**fresh,'include_outgoing_references':True})
            assert both['revision']==saved['revision'] and both['outgoing_references']['revision']==saved['revision']
            conflict=await request(two,calls,'restoration_interpret',{
                'project':f['target'],'expected_revision':base['revision'],'command_id':'comment.edit',
                'context':row['commands']['context'],'parameters':{'text':'Stale must not win.'},
                'question':'Stale control?', 'reason':'Stale control.', 'source_evidence_status':'analysis_proven','source_evidence_refs':[row['locator']['row_key']],**route},allow_error=True)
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


@pytest.mark.parametrize('disk,code,owners',[(False,0,0),(False,64,0),(True,0,0),(True,64,0),(True,0,64)],
    ids=['raw0','raw-code64','disk0','disk-code64','disk-owner64'])
def test_matched_normal_sequential_and_composite_usable(tmp_path,disk,code,owners,record_property):
    from tests.restore_workflow.persistent_session import usable_session_case
    async def run(origin,f,route):
        rows={}
        # Counterbalance by cohort. One admission, same real fixture and
        # publisher; distinct equal-length spelling sets force real saves.
        for index,mode in enumerate(('composite','sequential') if code or owners else ('sequential','composite')):
            rows[mode]=await usable_session_case(origin,f,route,readback=mode,admit=index==0,
                prefix='one' if mode=='composite' else 'seq',pinned_first=bool(code or owners))
        return rows
    with fixture_case(tmp_path,disk,extra_code=code,extra_owners=owners) as (f,route),real_server() as origin:
        rows=asyncio.run(run(origin,f,route))
    record_property('matched_composite_usable',json.dumps({'disk':disk,'code':code,'owners':owners,'results':rows},sort_keys=True))
    assert all(s['request_count']==(3 if mode=='composite' else 4) for mode,r in rows.items() for s in r['samples'])
    # This is the unchanged actual gate, including tails. Do not bless the
    # feature merely because its isolated read or median improves.
    failures=[(authority,k,v['median'],v['max']) for authority,summary in rows['composite']['summary'].items()
        for k,v in summary.items() if k in ('foreground_seconds','usable_seconds') and v['max']>.25]
    assert not failures,failures


@pytest.mark.parametrize('disk',[False,True],ids=['raw','disk'])
def test_shared_request_really_owns_one_frame_and_two_actual_readers(tmp_path,disk,record_property):
    from amiga_reversing.disasm import restoration_current as normal
    from amiga_reversing.tools import definition_resources as resources
    from tests.restore_workflow.scope import measured,set_phase
    from tests.test_ordinary_keyed_frontier import totals
    async def run(origin,f,route):
        c=Session(origin,f);base=(await asyncio.to_thread(c.call,'state',migrate_current_definitions=True,**route))['revision']
        async with connected(origin,normal_cli=True) as (client,_):
            args={'project':f['target'],'source_offset':6,'section_index':0,'expected_revision':base,**route};requests=[];rows={}
            for mode in ('sequential','composite'):
                seen=[];checks=[];inspect=normal._inspect;refs=normal._references;check=resources.OperationFrame.check
                def read_source(current,*a,**kw):seen.append(('source',current,resources.current()));return inspect(current,*a,**kw)
                def read_refs(current,*a,**kw):seen.append(('refs',current,resources.current()));return refs(current,*a,**kw)
                def checked(frame):checks.append(frame);return check(frame)
                with patch.object(normal,'_inspect',read_source),patch.object(normal,'_references',read_refs),patch.object(resources.OperationFrame,'check',checked),measured(read_sets=True) as work:
                    set_phase(mode)
                    actual=await request(client,requests,'restoration_inspect',{**args,**({'include_outgoing_references':True} if mode=='composite' else {})})
                    if mode=='sequential':await request(client,requests,'restoration_query',{**args,'kind':'references','direction':'outgoing'})
                assert len(seen)==2 and [s[0] for s in seen]==['source','refs']
                assert len(checks)==(1 if mode=='composite' else 2)
                assert (seen[0][1] is seen[1][1])==(mode=='composite')
                assert (seen[0][2] is seen[1][2])==(mode=='composite')
                rows[mode]={'checks':len(checks),'work':totals(work),'instrumented':True}
                if mode=='composite':assert actual['outgoing_references']['items']
            assert rows['composite']['work']['native_tool_auth_read_bytes']<rows['sequential']['work']['native_tool_auth_read_bytes']
            record_property('shared_read_lifetime',json.dumps({'disk':disk,'results':rows},sort_keys=True))
    with fixture_case(tmp_path,disk) as (f,route),real_server() as origin:asyncio.run(run(origin,f,route))


def test_composite_consumed_tool_mutation_refuses(tmp_path,monkeypatch):
    from tests.test_restore_native_authority import _tool_root
    from amiga_reversing.disasm import restoration_current as normal
    from tests.restore_workflow.cases import OperationRefusal
    from amiga_reversing.disasm import c_backend
    from amiga_reversing.tools import definition_resources as resources
    native,tool=_tool_root(tmp_path);monkeypatch.setenv('AMIGA_C_BACKEND_DLL_ROOT',str(native))
    # New tool admission is a new owning lifetime, not reuse of a cached
    # configured DLL whose path was admitted under the earlier environment.
    c_backend._cached_platform_file_dll.cache_clear();c_backend._platform_disk_dll.cache_clear();resources.POOL.clear()
    try:
      with fixture_case(tmp_path,False) as (f,route),real_server() as origin:
          c=Session(origin,f);base=c.call('state',migrate_current_definitions=True)['revision']
          read=normal._references;raw=tool.read_bytes();changed=[]
          def mutate(*args,**kw):
              value=read(*args,**kw)
              # A copied public executable, never the worker's original engine.
              with tool.open('r+b') as stream:
                  stream.seek(-1,2);stream.write(bytes([raw[-1]^1]));stream.flush()
              changed.append(True);return value
          try:
              with patch.object(normal,'_references',mutate),pytest.raises(OperationRefusal,match='changed|identity|native|tool'):
                  c.call('inspect',source_offset=6,expected_revision=base,include_outgoing_references=True)
              assert changed
          finally:tool.write_bytes(raw)
          assert c.call('inspect',source_offset=6,expected_revision=base,include_outgoing_references=True)['revision']==base
    finally:
        c_backend._cached_platform_file_dll.cache_clear();c_backend._platform_disk_dll.cache_clear();resources.POOL.clear()


@pytest.mark.parametrize('disk,axis',[(False,'code'),(True,'code'),(True,'owners')])
def test_composite_keeps_v27_cap_and_no_unrelated_payload(tmp_path,disk,axis,record_property):
    from tests.test_ordinary_keyed_frontier import ordinary_frontier_sample
    from tests.test_restore_index_cap import unrelated_payloads
    from tests.restore_workflow.index_budget import violations
    rows=[];failures=[]
    for n in (0,64):
        folder=tmp_path/str(n);folder.mkdir();details={}
        sample=ordinary_frontier_sample(folder,disk,axis,n,details=details,composite=True)
        bad=violations(details);foreign=unrelated_payloads(details)
        failures.extend(bad+[f'unrelated payload {row}' for row in foreign])
        assert not any(sample['ordinary_entry_counts'].values())
        rows.append({'sample':sample,'violations':bad,'unrelated_payloads':foreign})
    record_property('composite_v27_cap',json.dumps(rows,sort_keys=True))
    assert not failures,failures


def test_disk_same_address_overlay_and_linked_view_keep_exact_scope(tmp_path):
    from tests.restore_workflow.cases import OperationRefusal
    with fixture_case(tmp_path,True) as (f,route),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True,**route)['revision']
        results={}
        for member in ('main','overlay','return_view'):
            args={**route,'member_id':member,'source_offset':0,'section_index':0,'expected_revision':base}
            source=c.call('inspect',**args);refs=c.call('query',kind='references',direction='outgoing',limit=25,**args)
            both=c.call('inspect',include_outgoing_references=True,**args)
            assert {k:v for k,v in both.items() if k!='outgoing_references'}==source
            assert both['outgoing_references']==refs
            results[member]=both
        assert results['main']['outgoing_references']['items']
        assert results['overlay']['outgoing_references']['items']==[]
        assert results['overlay']['canonical_owner']=='overlay'
        assert results['return_view']['canonical_owner']=='main'
        with pytest.raises(OperationRefusal,match='outside selected disk view'):
            c.call('inspect',source_offset=6,expected_revision=base,include_outgoing_references=True,**{**route,'member_id':'overlay'})


def test_deleting_final_guard_really_allows_corrupt_captured_view(tmp_path):
    from amiga_reversing.disasm import restoration_current as normal
    from amiga_reversing.tools import definition_resources as resources
    with fixture_case(tmp_path,False) as (f,route),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True)['revision']
        read=normal._references;changed=[]
        def mutate(current,*a,**kw):
            value=read(current,*a,**kw)
            path=next(Path(p) for p,(_,_,kind) in reversed(list(resources.current().files.items())) if kind=='definition' and '/objects/' in p)
            raw=path.read_bytes();mode=path.stat().st_mode & 0o777
            path.chmod(0o600);path.write_bytes(raw[:-1]+bytes([raw[-1]^1]));changed.append((path,raw,mode));return value
        try:
            with patch.object(normal,'_references',mutate),patch.object(resources.OperationFrame,'check',lambda self:None):
                seen=c.call('inspect',source_offset=6,expected_revision=base,include_outgoing_references=True)
            assert changed and seen['outgoing_references']['items']
        finally:
            for path,raw,mode in changed:path.write_bytes(raw);path.chmod(mode)
