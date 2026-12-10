"""Real long-lived MCP transport over the one existing HTTP client and writer."""
import asyncio
import contextlib
import json
import shutil
import sys
import tempfile
import threading
import time
from pathlib import Path
from unittest.mock import patch

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters,stdio_client
from amiga_reversing.disasm.restoration_client import RestorationClient
from tests.restore_workflow.fixture import ROOT,project_fixture
from tests.restore_workflow.working_session import _fixture_source


@contextlib.contextmanager
def fixture_case(folder,disk):
    text,metadata=_fixture_source(0,0)
    path=folder/'source.s';path.write_text(text)
    if not disk:
        with project_fixture(source_path=path,metadata_fields=metadata) as fixture:yield fixture,{}
        return
    from tests.test_disk_set import fixture as disk_fixture
    from amiga_reversing.disasm.c_backend import assemble_platform_source_text_with_c_backend
    data,_=assemble_platform_source_text_with_c_backend('amiga-raw',text,project_root=ROOT)
    root=Path(tempfile.mkdtemp(prefix='persistent_session_',dir=ROOT/'targets'));root.rmdir()
    _,root,paths,_=disk_fixture(folder,project_root=ROOT,target_name=root.name,main_data=data,
        main_text=text,main_metadata=metadata,return_offset=4)
    try:yield {'root':root,'target':root.name},{'member_id':'main','media_paths':paths}
    finally:shutil.rmtree(root)


@contextlib.asynccontextmanager
async def connected(origin):
    began=time.perf_counter()
    params=StdioServerParameters(command=sys.executable,
        args=['-m','amiga_reversing.tools.restoration_mcp','--server',origin],cwd=str(ROOT))
    async with stdio_client(params) as (read,write),ClientSession(read,write) as session:
        await session.initialize()
        yield session,time.perf_counter()-began


async def request(session,requests,name,parameters,*,allow_error=False):
    began=time.perf_counter();result=await session.call_tool(name,parameters)
    requests.append({'tool':name,'seconds':time.perf_counter()-began,'is_error':result.is_error})
    if not allow_error:assert not result.is_error,repr(result)
    return result.structured_content if not result.is_error else result


async def complete(session,requests,project,started,route):
    if not started.get('pending'):return started,None
    job_id=started['job']['job_id'];deadline=time.monotonic()+20
    while True:
        state=await request(session,requests,'restoration_state',{'project':project,'job_id':job_id,**route})
        job=state.get('job') or {}
        assert job.get('job_id')==job_id,'MCP returned latest/wrong owner job instead of requested job'
        if job['status']=='completed':return job['result'],job
        if job['status']=='failed':return None,job
        assert time.monotonic()<deadline,'durable result watchdog'
        await asyncio.sleep(.005)


def field_batch(row,name,*,comment=None):
    evidence={'reason':'Exact public helper consumer.','evidence_refs':[row['locator']['row_key']]}
    entries=[{'command_id':'target.custom_struct_field.rename',
        'context':row.get('target_context',{'kind':'target'}),
        'parameters':{'struct_name':'Pair','offset':2,'name':name},'evidence':evidence}]
    if comment is not None:entries.append({'command_id':'comment.edit','context':row['commands']['context'],
        'parameters':{'text':comment},'evidence':evidence})
    return entries


async def live_case(origin,fixture,route,*,conflict=False):
    from amiga_reversing.tools import definition_checkpoint as dc,definition_routine_inputs as routines
    from amiga_reversing.tools import definition_resources as resources
    from tests.restore_workflow.fixture import watch_ordinary_work
    project=fixture['target'];requests=[];entered,released=threading.Event(),threading.Event();calls=[];gate_thread=[]
    native=dc.reconcile_artifact;local=routines._native
    def gate(*args,_real=native,**kwargs):
        calls.append(threading.get_ident())
        if not entered.is_set():
            gate_thread.append(threading.get_ident());entered.set()
            if not released.wait(20):raise AssertionError('native gate watchdog')
        return _real(*args,**kwargs)
    async with connected(origin) as (session,startup):
        initial=await request(session,requests,'restoration_state',{'project':project,**route});base=initial['revision']
        helper=await request(session,requests,'restoration_inspect',{'project':project,'expected_revision':base,'source_offset':6,**route})
        independent=await request(session,requests,'restoration_inspect',{'project':project,'expected_revision':base,'source_offset':12,**route})
        async def inspect_current(offset):
            current=await request(session,requests,'restoration_state',{'project':project,**route})
            return await request(session,requests,'restoration_inspect',{'project':project,'expected_revision':current['revision'],'source_offset':offset,**route})
        pending=None;error=None;start=time.perf_counter()
        with watch_ordinary_work() as work,patch.object(dc,'reconcile_artifact',gate), \
             patch.object(routines,'_native',lambda *a,**k:gate(*a,_real=local,**k)):
            try:
                pending=await request(session,requests,'restoration_interpret_batch',{'project':project,'expected_revision':base,
                    'entries':field_batch(helper,'updated',comment='Atomic persistent-session note.'),**route})
                dispatch=time.perf_counter()-start
                assert pending.get('pending') and await asyncio.to_thread(entered.wait,15)
                browse_start=time.perf_counter();row=await inspect_current(12);browse=time.perf_counter()-browse_start
                target=6 if conflict else 12
                independent_start=time.perf_counter()
                other=await request(session,requests,'restoration_interpret',{
                    'project':project,'expected_revision':row['revision'],'command_id':'target.code.register_seed.add',
                    'context':row.get('target_context',{'kind':'target'}),
                    'parameters':{'hunk':0,'addr':target,'register':'A0' if conflict else 'A1','struct_name':'Other'},
                    'question':'Independent input or genuine overlap control?','reason':'Proved public routine input.',
                    'source_evidence_status':'analysis_proven','source_evidence_refs':[row['locator']['row_key']],**route})
                saved_other,other_job=await complete(session,requests,project,other,route)
                independent_time=time.perf_counter()-independent_start
                assert saved_other and other_job['status']=='completed'
                # A different job is now latest. Never silently substitute it.
                selected=await request(session,requests,'restoration_state',{'project':project,'job_id':pending['job']['job_id'],**route})
                assert selected['job']['job_id']==pending['job']['job_id'] and selected['job']['status']=='running', 'requested gated job was replaced by latest independent job'
                missing=await request(session,requests,'restoration_state',{'project':project,'job_id':'not-a-job',**route},allow_error=True)
                assert missing.is_error,'unknown job silently became latest job'
                if route:
                    wrong=await request(session,requests,'restoration_state',{'project':project,'member_id':'overlay','job_id':pending['job']['job_id']},allow_error=True)
                    assert wrong.is_error,'same-address overlay borrowed canonical owner job'
            except BaseException as exc:error=exc
            finally:released.set()
            released_at=time.perf_counter()
            # Cleanup on baseline failure uses the existing HTTP client only
            # to let the real worker finish before deleting its fixture.
            # This is never the MCP acceptance result.
            observed_terminal=False
            try:
                if error is not None:raise error
                saved,job=await complete(session,requests,project,pending,route)
                observed_terminal=True
            finally:
                if pending and not observed_terminal:
                    client=RestorationClient(origin);deadline=time.monotonic()+15
                    while True:
                        cleanup=client.call(project,'state',job_id=pending['job']['job_id'],**route)['job']
                        if cleanup['status']!='running':break
                        assert time.monotonic()<deadline
                        await asyncio.sleep(.01)
            completion=time.perf_counter()-released_at
        assert not any(work.values()),work
        assert calls.count(gate_thread[0])==1,'gated analysis was discarded/replayed'
        if conflict:
            assert saved is None and job['status']=='failed' and job['outcome']=='conflict'
            assert job['discarded_work']==1 and job['retried_work']==0
        else:
            assert saved and job['status']=='completed' and job['discarded_work']==job['retried_work']==0
        current=await request(session,requests,'restoration_state',{'project':project,**route})
        actual=await request(session,requests,'restoration_inspect',{'project':project,'expected_revision':current['revision'],'source_offset':6,**route})
        other_actual=await request(session,requests,'restoration_inspect',{'project':project,'expected_revision':current['revision'],'source_offset':12,**route})
        assert ('Other_extra' if conflict else 'Pair_updated') in actual['instructions']['items'][0]['text']
        if not conflict:assert 'Other_extra' in other_actual['instructions']['items'][0]['text']
        stale=await request(session,requests,'restoration_interpret_batch',{'project':project,'expected_revision':base,
            'entries':field_batch(helper,'stale'),**route},allow_error=True)
        assert stale.is_error,'stale write was automatically rebased'
        return {'disk':bool(route),'conflict_control':conflict,'startup_seconds':startup,
            'dispatch_seconds':dispatch,'foreground_browse_seconds':browse,'independent_durable_seconds':independent_time,
            'completion_after_release_seconds':completion,'ordinary_work':dict(work),'requests':requests,
            'discarded_work':job['discarded_work'],'retried_work':job['retried_work'],
            'result_revision':saved['revision'] if saved else None,'final_revision':current['revision']}


async def matched_case(origin,folder,disk):
    """Same input/field edit/inverse, independent disposable owners per client."""
    import hashlib
    from amiga_reversing.disasm import server
    from tests.restore_workflow.run import Session
    results=[]
    for transport in ('cli','persistent_mcp'):
        private=folder/transport;private.mkdir()
        with fixture_case(private,disk) as (fixture,route):
            cli=Session(origin,fixture)
            initial=cli.call('state',migrate_current_definitions=True,**route);base=initial['revision']
            contracts=[];original=server.route_request
            def counted(method,path,query,body=None):
                if path=='/api/app-contract':contracts.append(True)
                return original(method,path,query,body)
            requests=[];samples=[];startup=None;cold=None
            with patch.object(server,'route_request',counted):
                if transport=='cli':
                    for n in range(2):
                        row=cli.call('inspect',source_offset=6,**route)
                        start=time.perf_counter();pending=cli.call('interpret_batch',expected_revision=row['revision'],entries=field_batch(row,'measured'),**route)
                        foreground=time.perf_counter()-start;saved=cli.complete(pending,**route);durable=time.perf_counter()-start
                        actual=cli.call('inspect',source_offset=6,**route)
                        assert 'Pair_measured' in actual['instructions']['items'][0]['text']
                        inverse=cli.call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'],**route)
                        assert inverse['revision']==base
                        samples.append({'foreground_seconds':foreground,'durable_seconds':durable})
                    requests=[{k:r[k] for k in ('operation','seconds','route_timing')} for r in cli.requests[1:]]
                else:
                    async with connected(origin) as (session,startup):
                        project=fixture['target'];start=time.perf_counter()
                        await request(session,requests,'restoration_state',{'project':project,**route});cold=time.perf_counter()-start
                        for n in range(2):
                            row=await request(session,requests,'restoration_inspect',{'project':project,'expected_revision':base,'source_offset':6,**route})
                            start=time.perf_counter();pending=await request(session,requests,'restoration_interpret_batch',{'project':project,'expected_revision':base,'entries':field_batch(row,'measured'),**route})
                            foreground=time.perf_counter()-start;saved,job=await complete(session,requests,project,pending,route);durable=time.perf_counter()-start
                            assert saved and job['discarded_work']==job['retried_work']==0
                            actual=await request(session,requests,'restoration_inspect',{'project':project,'expected_revision':saved['revision'],'source_offset':6,**route})
                            assert 'Pair_measured' in actual['instructions']['items'][0]['text']
                            inverse=await request(session,requests,'restoration_rollback',{'project':project,'expected_revision':saved['revision'],'action_id':saved['actions'][0]['action_id'],**route})
                            assert inverse['revision']==base
                            samples.append({'foreground_seconds':foreground,'durable_seconds':durable})
                    assert len(contracts)==1,'persistent client re-handshook its app contract per poll'
            assert contracts and (transport!='cli' or len(contracts)>1)
            # The fixture source bytes are identical in raw/disk and both lanes.
            text,_=_fixture_source(0,0)
            results.append({'transport':transport,'input_source_sha256':hashlib.sha256(text.encode()).hexdigest(),
                'samples':samples,'requests':requests,'app_contract_requests':len(contracts),
                'client_startup_seconds':startup,'first_state_seconds':cold,'exact_inverse':True})
    assert len({r['input_source_sha256'] for r in results})==1
    return {'disk':disk,'matched':results,'scope':'Transport comparison only; same writer, mutable guards and semantic dependencies; existing CLI budgets unchanged.'}
