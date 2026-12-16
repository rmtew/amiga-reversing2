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
def fixture_case(folder,disk,*,extra_owners=0,extra_code=0,extra_types=0,entry_comments=None,additional_entry_register_seeds=()):
    text,metadata=_fixture_source(extra_code,extra_types)
    if additional_entry_register_seeds:
        metadata['entry_register_seeds'].extend({**metadata['entry_register_seeds'][0],**row} for row in additional_entry_register_seeds)
    if entry_comments is not None:
        metadata['entry_comments']=[{'seed_origin':'manual_analysis','review_status':'seeded',
            'citation':'Public annotation-order fixture.',**row} for row in entry_comments]
    path=folder/'source.s';path.write_text(text)
    if not disk:
        with project_fixture(source_path=path,metadata_fields=metadata) as fixture:yield fixture,{}
        return
    from tests.test_disk_set import fixture as disk_fixture
    from amiga_reversing.disasm.c_backend import assemble_platform_source_text_with_c_backend
    data,_=assemble_platform_source_text_with_c_backend('amiga-raw',text,project_root=ROOT)
    root=Path(tempfile.mkdtemp(prefix='persistent_session_',dir=ROOT/'targets'));root.rmdir()
    _,root,paths,_=disk_fixture(folder,project_root=ROOT,target_name=root.name,main_data=data,
        main_text=text,main_metadata=metadata,return_offset=4,extra_owners=extra_owners)
    try:yield {'root':root,'target':root.name},{'member_id':'main','media_paths':paths}
    finally:shutil.rmtree(root)


@contextlib.asynccontextmanager
async def connected(origin,*,normal_cli=False):
    began=time.perf_counter()
    params=StdioServerParameters(command=sys.executable,
        args=['-m','amiga_reversing.tools.restoration', '--stdio','--server',origin] if normal_cli else ['-m','amiga_reversing.tools.restoration_mcp','--server',origin],cwd=str(ROOT))
    async with stdio_client(params) as (read,write),ClientSession(read,write) as session:
        await session.initialize()
        yield session,time.perf_counter()-began


async def request(session,requests,name,parameters,*,allow_error=False):
    began=time.perf_counter();result=await session.call_tool(name,parameters)
    requests.append({'tool':name,'seconds':time.perf_counter()-began,'is_error':result.is_error})
    if not allow_error:assert not result.is_error,repr(result)
    return result.structured_content if not result.is_error else result


async def complete(session,requests,project,started):
    if not started.get('pending'):return started,None
    job_id=started['job']['job_id'];owner=started['job']['binding']['canonical_owner'];deadline=time.monotonic()+20
    while True:
        state=await request(session,requests,'restoration_state',{'project':project,'state_scope':'job','job_id':job_id,**({'member_id':owner} if owner is not None else {})})
        assert state.get('state_scope')=='job' and state.get('current_evidence') is False and 'revision' not in state
        job=state.get('job') or {}
        assert job.get('job_id')==job_id,'MCP returned latest/wrong owner job instead of requested job'
        if job['status']=='completed':return job['result'],job
        if job['status']=='failed':return None,job
        assert time.monotonic()<deadline,'durable result watchdog'
        await asyncio.sleep(.02)


def field_batch(row,name,*,comment=None):
    evidence={'reason':'Exact public helper consumer.','evidence_refs':[row['locator']['row_key']]}
    entries=[{'command_id':'target.custom_struct_field.rename',
        'context':row.get('target_context',{'kind':'target'}),
        'parameters':{'struct_name':'Pair','offset':2,'name':name},'evidence':evidence}]
    if comment is not None:entries.append({'command_id':'comment.edit','context':row['commands']['context'],
        'parameters':{'text':comment},'evidence':evidence})
    return entries


async def live_case(origin,fixture,route,*,conflict=False):
    from amiga_reversing.tools import definition_checkpoint as dc,definition_routine_inputs as routines,definition_type_scopes as scopes
    from amiga_reversing.tools import definition_resources as resources
    from tests.restore_workflow.fixture import watch_ordinary_work
    project=fixture['target'];requests=[];entered,released=threading.Event(),threading.Event();calls=[];gate_thread=[]
    native=dc.reconcile_artifact;local=routines._native;regional=scopes.region_bundle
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
             patch.object(routines,'_native',lambda *a,**k:gate(*a,_real=local,**k)), \
             patch.object(scopes,'region_bundle',lambda *a,**k:gate(*a,_real=regional,**k)):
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
                saved_other,other_job=await complete(session,requests,project,other)
                independent_time=time.perf_counter()-independent_start
                assert saved_other and other_job['status']=='completed'
                # A different job is now latest. Never silently substitute it.
                selected=await request(session,requests,'restoration_state',{'project':project,'state_scope':'job','job_id':pending['job']['job_id'],**({'member_id':route['member_id']} if route else {})})
                assert selected['job']['job_id']==pending['job']['job_id'] and selected['job']['status']=='running', 'requested gated job was replaced by latest independent job'
                missing=await request(session,requests,'restoration_state',{'project':project,'state_scope':'job','job_id':'not-a-job',**({'member_id':route['member_id']} if route else {})},allow_error=True)
                assert missing.is_error,'unknown job silently became latest job'
                mixed=await request(session,requests,'restoration_state',{'project':project,'state_scope':'job','job_id':pending['job']['job_id'],'expected_revision':base,**({'member_id':route['member_id']} if route else {})},allow_error=True)
                assert mixed.is_error,'MCP silently dropped a requested current-revision check'
                if route:
                    wrong=await request(session,requests,'restoration_state',{'project':project,'state_scope':'job','member_id':'overlay','job_id':pending['job']['job_id']},allow_error=True)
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
                saved,job=await complete(session,requests,project,pending)
                observed_terminal=True
            finally:
                if pending and not observed_terminal:
                    client=RestorationClient(origin);deadline=time.monotonic()+15
                    while True:
                        cleanup=client.call(project,'state',state_scope='job',job_id=pending['job']['job_id'],**({'member_id':route['member_id']} if route else {}))['job']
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
        # A later foreground annotation must not make an older job result
        # certify the new HEAD. Both identities remain observable.
        late=await request(session,requests,'restoration_interpret',{
            'project':project,'expected_revision':current['revision'],'command_id':'comment.edit',
            'context':other_actual['commands']['context'],'parameters':{'text':'Later foreground annotation.'},
            'question':'Keep current and completed result revisions distinct?',
            'reason':'Exact current source row.','source_evidence_status':'analysis_proven',
            'source_evidence_refs':[other_actual['locator']['row_key']],**route})
        pinned=await request(session,requests,'restoration_state',{'project':project,'job_id':pending['job']['job_id'],**route})
        assert pinned['revision']==late['revision']
        moved=await request(session,requests,'restoration_state',{'project':project,'expected_revision':current['revision'],**route},allow_error=True)
        assert moved.is_error,'current-scope state accepted a stale revision'
        if not conflict:assert pinned['job']['result']['revision']==saved['revision']!=pinned['revision']
        from tests.restore_workflow.fixture import fresh_server
        from amiga_reversing.disasm.source_package import validate_source_package
        with fresh_server() as (fresh_origin,fresh_work):
            async with connected(fresh_origin) as (fresh,_):
                reopened=await request(fresh,requests,'restoration_state',{'project':project,**route})
                assert reopened['revision']==late['revision']
                # One final source review, outside all save/overlap timings.
                exported=await request(fresh,requests,'restoration_export',{'project':project,'revision':late['revision'],'binary_assets':True})
                files=validate_source_package(exported['package'])
                text='\n'.join(v.decode() for k,v in files.items() if k.endswith('.s'))
                assert 'Later foreground annotation.' in text
                assert ('Atomic persistent-session note.' in text)==(not conflict)
                if not conflict:assert 'Pair_updated' in text and 'Other_extra' in text
        assert not any(fresh_work.values()),fresh_work
        return {'disk':bool(route),'conflict_control':conflict,'startup_seconds':startup,
            'dispatch_seconds':dispatch,'foreground_browse_seconds':browse,'independent_durable_seconds':independent_time,
            'completion_after_release_seconds':completion,'ordinary_work':dict(work),'requests':requests,
            'discarded_work':job['discarded_work'],'retried_work':job['retried_work'],
            'result_revision':saved['revision'] if saved else None,'final_revision':late['revision'],
            'fresh_source_and_annotation':True,'old_result_not_current':True,'fresh_work':dict(fresh_work)}


async def matched_case(origin,folder,disk):
    """Same input/field edit/inverse, independent disposable owners per client."""
    import hashlib
    from amiga_reversing.disasm import server
    from tests.restore_workflow.run import Session
    from tests.restore_workflow.scope import measured,set_phase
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
            with measured() as work,patch.object(server,'route_request',counted):
                set_phase('matched_'+transport)
                if transport=='cli':
                    for n in range(2):
                        row=cli.call('inspect',source_offset=6,**route)
                        start=time.perf_counter();pending=cli.call('interpret_batch',expected_revision=row['revision'],entries=field_batch(row,'measured'),**route)
                        foreground=time.perf_counter()-start;saved=cli.complete(pending,**({'member_id':route['member_id']} if route else {}));durable=time.perf_counter()-start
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
                            foreground=time.perf_counter()-start;saved,job=await complete(session,requests,project,pending);durable=time.perf_counter()-start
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
                'client_startup_seconds':startup,'first_state_seconds':cold,'exact_inverse':True,
                'measured_work':{phase:{k:v for k,v in row.items() if k in {
                    'phase_entries','native_tool_auth_read_bytes','native_tool_auth_read_bytes_under_lock',
                    'image_read_bytes','image_read_bytes_under_lock','exclusive_lock_held_seconds',
                    'exclusive_lock_wait_seconds','current_snapshot_constructions','canonical_owner_opens'}}
                    for phase,row in work.items() if phase!='__coverage__'}})
    assert len({r['input_source_sha256'] for r in results})==1
    return {'disk':disk,'matched':results,'scope':'Transport comparison only; same writer, mutable guards and semantic dependencies; existing CLI budgets unchanged.'}


async def restarted_case(origin,fixture,route,*,interrupt):
    """Client loss doesn't own/cancel server work; failed publication isn't saved."""
    from amiga_reversing.tools import definition_checkpoint as dc,definition_routine_inputs as routines,definition_type_scopes as scopes
    from amiga_reversing.tools import definition_resources as resources
    from tests.restore_workflow.fixture import fresh_server,watch_ordinary_work
    project=fixture['target'];requests=[];entered,released=threading.Event(),threading.Event()
    native=dc.reconcile_artifact;local=routines._native;regional=scopes.region_bundle;publish=resources.before_publish
    def gate(*args,_real=native,**kwargs):
        if not entered.is_set():
            entered.set()
            if not released.wait(20):raise AssertionError('reconnect gate watchdog')
        return _real(*args,**kwargs)
    def interrupted():
        if interrupt:raise OSError('simulated persistent-session publication interruption')
        return publish()
    startups=[]
    with watch_ordinary_work() as work,patch.object(dc,'reconcile_artifact',gate), \
         patch.object(routines,'_native',lambda *a,**k:gate(*a,_real=local,**k)), \
         patch.object(scopes,'region_bundle',lambda *a,**k:gate(*a,_real=regional,**k)), \
         patch.object(resources,'before_publish',interrupted):
        try:
            async with connected(origin) as (first,startup):
                startups.append(startup)
                state=await request(first,requests,'restoration_state',{'project':project,**route});base=state['revision']
                row=await request(first,requests,'restoration_inspect',{'project':project,'expected_revision':base,'source_offset':6,**route})
                pending=await request(first,requests,'restoration_interpret_batch',{'project':project,'expected_revision':base,'entries':field_batch(row,'resumed'),**route})
                assert await asyncio.to_thread(entered.wait,15)
            # First adapter has exited, but the real analysis server still owns
            # this exact pending job and immutable source dependencies.
            async with connected(origin) as (second,startup):
                startups.append(startup)
                running=await request(second,requests,'restoration_state',{'project':project,'state_scope':'job','job_id':pending['job']['job_id'],**({'member_id':route['member_id']} if route else {})})
                assert running['job']['job_id']==pending['job']['job_id'] and running['job']['status']=='running'
                released.set();saved,job=await complete(second,requests,project,pending)
                if interrupt:
                    assert saved is None and job['status']=='failed' and 'publication interruption' in job['error']
                    assert (fixture['root']/'.restore-current/HEAD').read_text().strip()==base
                    expected=base
                else:
                    assert saved and job['status']=='completed' and job['discarded_work']==job['retried_work']==0
                    expected=saved['revision']
        finally:released.set()
    assert not any(work.values()),work
    # Restarting the server intentionally loses disposable jobs, not accepted
    # definitions. No journal/admission is needed to recover the saved source.
    with fresh_server() as (fresh_origin,fresh_work):
        async with connected(fresh_origin) as (third,startup):
            startups.append(startup)
            current=await request(third,requests,'restoration_state',{'project':project,**route})
            assert current['revision']==expected
            unknown=await request(third,requests,'restoration_state',{'project':project,'state_scope':'job','job_id':pending['job']['job_id'],**({'member_id':route['member_id']} if route else {})},allow_error=True)
            assert unknown.is_error,'server restart silently replayed/replaced a lost job'
            actual=await request(third,requests,'restoration_inspect',{'project':project,'expected_revision':expected,'source_offset':6,**route})
            assert ('Pair_second' if interrupt else 'Pair_resumed') in actual['instructions']['items'][0]['text']
    assert not any(fresh_work.values()),fresh_work
    return {'disk':bool(route),'publication_interrupted':interrupt,'client_startup_seconds':startups,
        'same_job_after_client_restart':True,'lost_job_after_server_restart_refused':True,
        'fresh_source_correct':True,'ordinary_work':dict(work),'restart_work':dict(fresh_work),'requests':requests}


async def ordinary_loop_case(origin,fixture,*,cycles=3,prefix='',run_controls=True):
    """One admitted owner, real MCP/CLI cycles, independently observed stages."""
    import statistics
    from amiga_reversing.disasm import restoration_current as current,restoration_current_semantics as semantics
    from amiga_reversing.tools import definition_components as components,definition_type_scopes as scopes
    from tests.restore_workflow.run import Session
    from tests.restore_workflow.scope import measured,set_phase
    from tests.restore_workflow.fixture import watch_ordinary_work
    cli=Session(origin,fixture);project=fixture['target'];active=[None];local=threading.local();rows=[]
    native=scopes.region_bundle;commit=components.ScopedComponentUpdate.commit;submit=semantics._workers.submit
    batch=current._semantic_batch;inspect=current._row
    def observed_batch(*a,**kw):
        local.batch=True
        try:return batch(*a,**kw)
        finally:local.batch=False
    def observed_inspect(*a,**kw):
        d=active[0]
        if d is not None and getattr(local,'batch',False):d['row_resolutions'].append(dict(a[2]))
        return inspect(*a,**kw)
    def observed_native(*a,**kw):
        d=getattr(local,'operation',None)
        if d is not None:
            if d.get('gate') and not d['entered'].is_set():
                d['entered'].set();assert d['release'].wait(20),'native progress watchdog'
            d['native_start']=time.perf_counter()
        result=native(*a,**kw)
        if d is not None:
            d['native_end']=time.perf_counter();d['native_work']={'producer':'accepted-region-source-bundle',
                'input_instructions':len(a[1]),'nodes':result['nodes'],'total_visits':result['visits'],
                'definition_materializations':result['definition_materializations']}
        return result
    def observed_commit(update):
        d=getattr(local,'operation',None)
        if d is not None:d['commit_start']=time.perf_counter()
        result=commit(update)
        if d is not None:d['commit_end']=time.perf_counter();d['commit_profile']=dict(result.commit_profile)
        return result
    def observed_submit(function,*a,**kw):
        d=active[0]
        if d is not None:
            if d.get('claimed'):d=None
            else:d['claimed']=True
        def run():
            local.operation=d
            if d is not None:d['worker_start']=time.perf_counter()
            try:return function(*a,**kw)
            finally:
                if d is not None:d['worker_end']=time.perf_counter();d['finished'].set()
                local.operation=None
        return submit(run)
    def summary(values):return {'count':len(values),'median':statistics.median(values),'min':min(values),'max':max(values)}
    async with connected(origin) as (session,startup):
        requests=[]
        async def live(op,**parameters):
            from tests.restore_workflow.fixture import observed_route_time
            began=time.perf_counter()
            result=await request(session,requests,'restoration_'+op,{'project':project,**parameters})
            requests[-1]['route_timing']=observed_route_time(began,time.perf_counter(),op,project)
            return result
        def route(transport):
            result=(requests if transport=='mcp' else cli.requests)[-1]['route_timing']
            assert result['available'],'missing unique observed server route'
            return result
        first=time.perf_counter();base=(await live('state'))['revision'];first_access=time.perf_counter()-first
        with patch.object(current,'_semantic_batch',observed_batch),patch.object(current,'_row',observed_inspect), \
             patch.object(scopes,'region_bundle',observed_native),patch.object(components.ScopedComponentUpdate,'commit',observed_commit), \
             patch.object(semantics._workers,'submit',observed_submit),watch_ordinary_work() as forbidden:
            for transport in ('mcp','cli'):
                async def call(op,**parameters):
                    return await live(op,**parameters) if transport=='mcp' else await asyncio.to_thread(cli.call,op,**parameters)
                for index in range(cycles):
                    start_read=time.perf_counter();row=await call('inspect',source_offset=6,expected_revision=base);read_seconds=time.perf_counter()-start_read
                    assert 'Pair_second' in row['instructions']['items'][0]['text']
                    read_route=route(transport)
                    d={'finished':threading.Event(),'row_resolutions':[]};active[0]=d
                    first_request=len(requests) if transport=='mcp' else len(cli.requests)
                    set_phase('ordinary_'+transport+'_'+str(index))
                    with measured() as work:
                        d['start']=time.perf_counter()
                        pending=await call('interpret_batch',expected_revision=base,entries=field_batch(row,prefix+transport+'_'+str(index).zfill(2),comment='Repeated atomic field and note.'))
                        d['dispatch_return']=time.perf_counter();dispatch_route=route(transport)
                        assert pending['pending'] and pending['saved'] is False and pending['current_evidence'] is False
                        if transport=='mcp':saved,job=await complete(session,requests,project,pending)
                        else:
                            saved=await asyncio.to_thread(cli.complete,pending);job=saved['job']
                        d['observed']=time.perf_counter()
                        assert saved and job['status']=='completed' and job['discarded_work']==job['retried_work']==0
                        assert job['scope']=='closed_scalar_type_owners'
                        assert job['reconciliation']['ordinary_work']['whole_owner_document_materialized'] is False
                        assert await asyncio.to_thread(d['finished'].wait,5)
                    active[0]=None
                    set_phase('usable_'+transport+'_'+str(index));view_start=time.perf_counter()
                    with measured() as view_work:
                        actual=await call('inspect',source_offset=6,expected_revision=saved['revision'])
                    usable=time.perf_counter();view_route=route(transport)
                    assert actual['revision']==actual['subject_revision']==actual['locator']['projection_hash']==saved['revision']
                    assert actual['authority']=='current_definitions_review_v1'
                    assert ('Pair_'+prefix+transport+'_'+str(index).zfill(2)) in actual['instructions']['items'][0]['text']
                    assert 'Repeated atomic field and note.' in actual['instructions']['items'][0]['text']
                    assert all(k in d for k in ('worker_start','native_start','native_end','commit_start','commit_end','worker_end'))
                    assert d['native_start']<=d['native_end']<=d['commit_start']<=d['commit_end']<=d['observed']
                    before_undo=time.perf_counter()
                    inverse=await call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'])
                    undo_seconds=time.perf_counter()-before_undo
                    assert inverse['revision']==base
                    logged=requests[first_request:] if transport=='mcp' else cli.requests[first_request:]
                    count=sum(r.get('tool')=='restoration_state' if transport=='mcp' else r['operation']=='state' for r in logged)
                    totals={k:sum(r.get(k,0) for r in work.values()) for k in ('object_hash_bytes','object_json_bytes_parsed','index_node_lookups','native_tool_auth_read_bytes','native_tool_auth_read_bytes_under_lock','exclusive_lock_held_seconds','filesystem_file_syncs','immutable_objects_created','immutable_object_written_bytes')}
                    assert totals['filesystem_file_syncs']>0 and totals['immutable_objects_created']>0,'save reused an old immutable result instead of distinct revisions'
                    rows.append({'transport':transport,'iteration':index,'read_seconds':read_seconds,
                        'route_timing':{'read':read_route,'dispatch':dispatch_route,'current_view':view_route},
                        'foreground_seconds':d['dispatch_return']-d['start'],'durable_seconds':d['commit_end']-d['start'],
                        'observed_durable_seconds':d['observed']-d['start'],'usable_seconds':usable-d['start'],
                        'current_view_seconds':usable-view_start,'native_seconds':d['native_end']-d['native_start'],
                        'worker_pre_native_seconds':d['native_start']-d['worker_start'],
                        'source_prepare_seconds':d['commit_start']-d['native_end'],
                        'commit_seconds':d['commit_end']-d['commit_start'],'worker_post_commit_seconds':d['worker_end']-d['commit_end'],
                        'observation_after_commit_seconds':d['observed']-d['commit_end'],
                        'undo_seconds':undo_seconds,'poll_requests':count,'row_resolutions':d['row_resolutions'],
                        'native_work':d['native_work'],'work':totals,'commit_profile':d['commit_profile'],
                        'current_view_work':{k:sum(r.get(k,0) for r in view_work.values()) for k in ('object_hash_bytes','native_tool_auth_read_bytes','component_view_constructions')}})
            controls=[]
            # Real progress is determined by the gate, never by sleeping until
            # an assumed long-running operation should still be active.
            for conflict in ((False,True) if run_controls else ()):
                row=await live('inspect',source_offset=6,expected_revision=base)
                d={'gate':True,'entered':threading.Event(),'release':threading.Event(),'finished':threading.Event(),'row_resolutions':[]};active[0]=d
                pending=await live('interpret_batch',expected_revision=base,entries=field_batch(row,'controlled',comment='Gated atomic note.'))
                try:
                    assert await asyncio.to_thread(d['entered'].wait,15)
                    view=await live('inspect',source_offset=4,expected_revision=base)
                    assert not d['release'].is_set()
                    note=await live('interpret',expected_revision=base,command_id='comment.edit',context=view['commands']['context'],parameters={'text':'Foreground note survives.'},question='Independent annotation?',reason='Exact public return.',source_evidence_status='analysis_proven',source_evidence_refs=[view['locator']['row_key']])
                    if conflict:
                        other=await live('interpret',expected_revision=note['revision'],command_id='target.code.register_seed.add',context={'kind':'target'},parameters={'hunk':0,'addr':6,'register':'A0','struct_name':'Other'},question='Real overlap?',reason='Actual pending input changes.',source_evidence_status='analysis_proven',source_evidence_refs=[view['locator']['row_key']])
                        other_saved,other_job=await complete(session,requests,project,other)
                        assert other_saved and other_job['status']=='completed'
                    assert not d['release'].is_set()
                finally:d['release'].set()
                saved,job=await complete(session,requests,project,pending)
                assert await asyncio.to_thread(d['finished'].wait,5);active[0]=None
                if conflict:
                    assert saved is None and job['outcome']=='conflict' and job['discarded_work']==1 and job['retried_work']==0
                    await live('rollback',expected_revision=other_saved['revision'],action_id=other_saved['action']['action_id'])
                else:
                    assert saved and job['discarded_work']==job['retried_work']==0
                    actual=await live('inspect',source_offset=6,expected_revision=saved['revision'])
                    assert 'Pair_controlled' in actual['instructions']['items'][0]['text']
                    await live('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'])
                assert (await live('state'))['revision']==note['revision']
                assert (await live('rollback',expected_revision=note['revision'],action_id=note['action']['action_id']))['revision']==base
                controls.append({'real_conflict':conflict,'browse_and_note_before_release':True,'discarded_work':job['discarded_work'],'retried_work':job['retried_work']})
        assert not any(forbidden.values()),forbidden
        assert (await live('state'))['revision']==base
        metrics=('read_seconds','foreground_seconds','durable_seconds','observed_durable_seconds','usable_seconds','current_view_seconds','source_prepare_seconds','native_seconds','worker_pre_native_seconds','commit_seconds','worker_post_commit_seconds','observation_after_commit_seconds','undo_seconds','poll_requests')
        return {'startup_seconds':startup,'first_authenticated_worker_access_seconds':first_access,'samples':rows,'concurrency':controls,'forbidden_ordinary_work':dict(forbidden),
            'summary':{t:{k:summary([r[k] for r in rows if r['transport']==t]) for k in metrics} for t in ('mcp','cli')}}


@contextlib.contextmanager
def publication_accounting(root):
    """Untimed write-set/durability witness; does not change any barrier."""
    import os,stat
    root=Path(root);events=[];synced=set();replace=os.replace;fsync=os.fsync
    local=threading.local()
    from amiga_reversing.tools import definition_components as cc
    stage=cc.ScopedComponentUpdate.stage;publish=cc._publish
    def in_phase(name,function,*args,**kwargs):
        previous=getattr(local,'phase','prepared_changes');local.phase=name
        try:return function(*args,**kwargs)
        finally:local.phase=previous
    result={'events':events}
    def sync(fd):
        info=os.fstat(fd);directory=stat.S_ISDIR(info.st_mode)
        path=Path(os.readlink('/proc/self/fd/'+str(fd)))
        began=time.perf_counter();value=fsync(fd)
        synced.add((info.st_dev,info.st_ino))
        if path==root or path.parent==root or path.parent.parent==root:
            events.append({'kind':'directory_sync' if directory else 'file_sync',
                'directory':path.name if directory else path.parent.name,
                'seconds':time.perf_counter()-began,'phase':getattr(local,'phase','prepared_changes')})
        return value
    def rename(source,destination,*a,**kw):
        p=Path(destination);tracked=p.parent in (root,root/'objects',root/'roots')
        if not tracked:return replace(source,destination,*a,**kw)
        info=os.stat(source);assert (info.st_dev,info.st_ino) in synced,'immutable content renamed before file sync'
        new=not p.exists();value=replace(source,destination,*a,**kw)
        kind='object' if p.parent.name=='objects' else 'head' if p.name=='HEAD' else 'manifest'
        events.append({'kind':kind,'identity':p.stem,'new':new,'bytes':p.stat().st_size,'directory':p.parent.name,'phase':getattr(local,'phase','prepared_changes')})
        if kind=='head':
            # Every child name and the frozen root name precedes the one HEAD
            # replacement. File sync and directory sync are different proofs.
            last={}
            for i,event in enumerate(events[:-1]):
                if event['kind'] in ('object','manifest'):last[event['directory']]=i
                elif event['kind']=='directory_sync':last.pop(event['directory'],None)
            assert not last,'HEAD became visible before child/root name durability'
        return value
    with patch.object(os,'replace',rename),patch.object(os,'fsync',sync), \
         patch.object(cc.ScopedComponentUpdate,'stage',lambda *a,**k:in_phase('metadata_staging',stage,*a,**k)), \
         patch.object(cc,'_publish',lambda *a,**k:in_phase('head_publication',publish,*a,**k)):
        yield result


def publication_reachable(root,revision):
    """Untimed observer over persisted definitions, including compact edges.

    This intentionally reads the whole frozen graph; it is not a proposed
    ordinary writer, cached reachability proof, or substitute for byte rebuild.
    """
    import base64,re
    root=Path(root);seen=set()
    from amiga_reversing.tools import definition_root_selection as selection
    if selection.indexed(root):
        head=selection.RootSelection(root).head()
        pin=selection.RootSelection(root).resolve(revision,head=head)
        stack=[json.dumps(head),selection.read_snapshot(root,pin).decode()]
    else:stack=[(root/(revision+'.json')).read_text()]
    while stack:
        raw=stack.pop();value=json.loads(raw)
        if isinstance(value,dict) and set(value)=={'children'}:
            raw=base64.b64decode(value['children'],validate=True).hex()
        for identity in re.findall('[0-9a-f]{64}',raw):
            for directory in ('objects','roots'):
                path=root/directory/(identity+'.json')
                key=(directory,identity)
                if key in seen or not path.exists():continue
                seen.add(key);stack.append(path.read_text())
    return {identity for _,identity in seen}


def serve_publication_crash(connection,stage):
    """Fresh normal server killed at an existing publisher fault boundary."""
    import os
    from amiga_reversing.tools import definition_components as components
    original=components.ScopedComponentUpdate.__init__
    def init(update,*a,**kw):
        def crash(at):
            if at==stage:
                connection.send(('boundary',at))
                assert connection.poll(20) and connection.recv()=='crash','boundary release watchdog'
                os._exit(73)
        kw['fault']=crash
        return original(update,*a,**kw)
    from tests.restore_workflow.fixture import real_server
    with patch.object(components.ScopedComponentUpdate,'__init__',init),real_server() as origin:
        connection.send(('origin',origin))
        threading.Event().wait(60)
    os._exit(1)


@contextlib.contextmanager
def commit_cost_accounting():
    """Exclusive stage attribution for one save, not a stopwatch benchmark."""
    import os
    from amiga_reversing.tools import definition_components as cc,definition_resources as resources
    from amiga_reversing.tools import definition_group_index as groups,definition_project_index as indexes
    result={'calls':{},'exclusive_seconds':{},'inclusive_seconds':{}};local=threading.local();selected=[False]
    def wrap(name,function,*,entry=False):
        def call(*a,**kw):
            if entry:
                if selected[0]:return function(*a,**kw)
                selected[0]=True;local.frames=[]
            frames=getattr(local,'frames',None)
            if frames is None:return function(*a,**kw)
            frame=[time.perf_counter(),0.0];frames.append(frame)
            try:return function(*a,**kw)
            finally:
                elapsed=time.perf_counter()-frame[0];frames.pop()
                result['calls'][name]=result['calls'].get(name,0)+1
                result['inclusive_seconds'][name]=result['inclusive_seconds'].get(name,0)+elapsed
                result['exclusive_seconds'][name]=result['exclusive_seconds'].get(name,0)+elapsed-frame[1]
                if frames:frames[-1][1]+=elapsed
                if entry:local.frames=None
        return call
    with contextlib.ExitStack() as stack:
        for owner,key,name in (
            (cc.ScopedComponentUpdate,'stage','stage'),(cc.ScopedComponentUpdate,'_checked_changes','dependency_check'),
            (cc.ObjectAccess,'require_changes','require_changed_references'),(cc.ObjectAccess,'authenticate','object_authentication'),
            (cc,'_persist_manifest','manifest'),(cc,'_publish','publish'),
            (groups.MetadataMap,'changed','metadata_map_change'),(groups,'store_group','group_encoding'),
            (resources.OperationFrame,'check','final_binding_check'),(os,'fsync','fsync')):
            stack.enter_context(patch.object(owner,key,wrap(name,getattr(owner,key))))
        put=wrap('object_put',cc._put)
        stack.enter_context(patch.object(cc,'_put',put));stack.enter_context(patch.object(indexes,'_store',put))
        stack.enter_context(patch.object(cc.ScopedComponentUpdate,'commit',wrap('commit',cc.ScopedComponentUpdate.commit,entry=True)))
        yield result


class BatchFeasibility:
    """Rejected-candidate probe, not a saved-project format or normal writer.

    Optimistically assumes the caller already knows the correct batch. It has
    no persisted global locator, replay, cache, or alternate source emitter.
    """
    import struct as _struct
    HEADER=_struct.Struct('>8sQ');RECORD=_struct.Struct('>32sQQ');MAGIC=b'RSTRB001'
    def __init__(self,path,objects):
        import hashlib,os,tempfile
        self.path=Path(path);self.read_bytes=self.index_bytes=self.payload_bytes=0
        self.records=len(objects)
        fd,temp=tempfile.mkstemp(dir=self.path.parent)
        offset=self.HEADER.size+self.RECORD.size*len(objects)
        try:
            with os.fdopen(fd,'wb') as out:
                out.write(self.HEADER.pack(self.MAGIC,len(objects)))
                for identity,raw in sorted(objects.items()):
                    assert hashlib.sha256(raw).hexdigest()==identity
                    out.write(self.RECORD.pack(bytes.fromhex(identity),offset,len(raw)));offset+=len(raw)
                for _,raw in sorted(objects.items()):out.write(raw)
                out.flush();os.fsync(out.fileno())
            os.replace(temp,self.path)
            fd=os.open(self.path.parent,os.O_RDONLY|os.O_DIRECTORY)
            try:os.fsync(fd)
            finally:os.close(fd)
        finally:Path(temp).unlink(missing_ok=True)
    def read(self,identity,*,size=None):
        import hashlib,os
        with self.path.open('rb',buffering=0) as stream:
            def fetch(offset,length,index=False):
                raw=os.pread(stream.fileno(),length,offset)
                self.read_bytes+=len(raw)
                if index:self.index_bytes+=len(raw)
                else:self.payload_bytes+=len(raw)
                if len(raw)!=length:raise ValueError('incomplete batch extent')
                return raw
            magic,count=self.HEADER.unpack(fetch(0,self.HEADER.size,True))
            total=os.fstat(stream.fileno()).st_size
            if magic!=self.MAGIC or count>(total-self.HEADER.size)//self.RECORD.size:raise ValueError('invalid batch header')
            lo,hi=0,count;wanted=bytes.fromhex(identity)
            while lo<hi:
                middle=(lo+hi)//2
                digest,offset,length=self.RECORD.unpack(fetch(self.HEADER.size+middle*self.RECORD.size,self.RECORD.size,True))
                if digest<wanted:lo=middle+1
                elif digest>wanted:hi=middle
                else:
                    if offset<self.HEADER.size+count*self.RECORD.size or offset+length>total or (size is not None and size!=length):raise ValueError('invalid batch extent binding')
                    raw=fetch(offset,length)
                    if hashlib.sha256(raw).digest()!=wanted:raise ValueError('changed batch object')
                    return raw
            raise ValueError('missing batch object')


async def cli_session_loop_case(origin,fixture,base,*,cycles=3):
    """Same commands: fresh one-shots versus one normal CLI/MCP process."""
    import statistics,subprocess
    from amiga_reversing.disasm import server,restoration_current_semantics as sem
    from amiga_reversing.tools import definition_components as cc,definition_type_scopes as scopes
    from tests.restore_workflow.fixture import watch_ordinary_work
    from tests.restore_workflow.run import Session
    from tests.restore_workflow.scope import measured,set_phase
    c=Session(origin,fixture);project=fixture['target'];phase=['setup'];active=[None]
    processes=[];routes=[];samples=[];popen=subprocess.Popen;route=server.route_request
    commit=cc.ScopedComponentUpdate.commit;window=scopes.window;regional=scopes.region_bundle
    def spawn(*a,**kw):
        process=popen(*a,**kw);argv=a[0] if a else kw.get('args',[])
        if isinstance(argv,(list,tuple)) and 'amiga_reversing.tools.restoration' in argv:
            processes.append({'phase':phase[0],'pid':process.pid,'stdio':'--stdio' in argv})
        return process
    def incoming(method,path,query,body=None):
        routes.append({'phase':phase[0],'contract':path=='/api/app-contract',
            'operation':body.get('operation') if isinstance(body,dict) else None,
            'historical':isinstance(body,dict) and body.get('state_scope')=='job',
            'wait_seconds':body.get('wait_seconds') if isinstance(body,dict) else None})
        return route(method,path,query,body)
    def committed(update):
        d=active[0]
        if d is not None:d['commit_start']=time.perf_counter()
        result=commit(update)
        if d is not None:d['commit_end']=time.perf_counter()
        return result
    def native(*a,_real=window,**kw):
        d=active[0]
        if d is not None:d['native_start']=time.perf_counter()
        result=_real(*a,**kw)
        if d is not None:
            d['native_end']=time.perf_counter()
            d['native_visits']=result['total_visits'] if 'total_visits' in result else result['visits']
        return result
    # Build structural constants before either measurement; distinct names in
    # both arms still force new immutable writes and real durability barriers.
    warm_start=time.perf_counter()
    row=await asyncio.to_thread(c.call,'inspect',source_offset=6)
    warm=await asyncio.to_thread(c.call,'interpret_batch',expected_revision=base,entries=field_batch(row,'setup',comment='CLI session atomic note.'))
    warm=await asyncio.to_thread(c.complete,warm)
    assert (await asyncio.to_thread(c.call,'rollback',expected_revision=warm['revision'],action_id=warm['actions'][0]['action_id']))['revision']==base
    warmup_seconds=time.perf_counter()-warm_start
    startup=first_state=None
    with patch.object(subprocess,'Popen',spawn),patch.object(server,'route_request',incoming), \
         patch.object(cc.ScopedComponentUpdate,'commit',committed),patch.object(scopes,'window',native), \
         patch.object(scopes,'region_bundle',lambda *a,**kw:native(*a,_real=regional,**kw)),watch_ordinary_work() as forbidden:
        for mode in ('one_shot','session'):
            phase[0]=mode
            async with contextlib.AsyncExitStack() as stack:
                requests=[]
                if mode=='session':
                    session,startup=await stack.enter_async_context(connected(origin,normal_cli=True))
                    before=time.perf_counter();initial=await request(session,requests,'restoration_state',{'project':project});first_state=time.perf_counter()-before
                    assert initial['revision']==base
                async def call(op,**parameters):
                    if mode=='one_shot':return await asyncio.to_thread(c.call,op,**parameters)
                    return await request(session,requests,'restoration_'+op,{'project':project,**parameters})
                for index in range(cycles):
                    name=('old_' if mode=='one_shot' else 'new_')+str(index).zfill(2)
                    before=time.perf_counter();row=await call('inspect',source_offset=6,expected_revision=base);read_seconds=time.perf_counter()-before
                    assert 'Pair_second' in row['instructions']['items'][0]['text']
                    d={};active[0]=d;set_phase('cli_loop_'+mode+'_'+str(index));route_start=len(routes)
                    with measured() as work:
                        d['start']=time.perf_counter()
                        pending=await call('interpret_batch',expected_revision=base,entries=field_batch(row,name,comment='CLI session atomic note.'))
                        foreground=time.perf_counter()
                        assert pending['pending'] and pending['saved'] is False and pending['current_evidence'] is False
                        if mode=='one_shot':saved=await asyncio.to_thread(c.complete,pending)
                        else:
                            ack=await call('state',state_scope='job',job_id=pending['job']['job_id'],wait_seconds=10)
                            assert ack['wait_result']=='terminal' and ack['current_evidence'] is False and 'revision' not in ack
                            assert ack['job']['status']=='completed',ack
                            saved=ack['job']['result']
                        observed=time.perf_counter();active[0]=None
                        assert saved['current_evidence'] is False and d['native_visits']==4
                        actual=await call('inspect',source_offset=6,expected_revision=saved['revision'])
                        usable=time.perf_counter()
                        assert actual['revision']==actual['locator']['projection_hash']==saved['revision']
                        assert 'Pair_'+name in actual['instructions']['items'][0]['text'] and 'CLI session atomic note.' in actual['instructions']['items'][0]['text']
                    before=time.perf_counter();inverse=await call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id']);undo=time.perf_counter()-before
                    assert inverse['revision']==base
                    rows=routes[route_start:]
                    samples.append({'mode':mode,'iteration':index,'read_seconds':read_seconds,
                        'foreground_seconds':foreground-d['start'],'durable_seconds':d['commit_end']-d['start'],
                        'durable_observed_seconds':observed-d['start'],'observation_lag_seconds':observed-d['commit_end'],
                        'usable_seconds':usable-d['start'],'current_view_seconds':usable-observed,
                        'native_seconds':d['native_end']-d['native_start'],'commit_seconds':d['commit_end']-d['commit_start'],
                        'undo_seconds':undo,'completion_requests':sum(r['historical'] for r in rows),
                        'work':{k:sum(r.get(k,0) for r in work.values()) for k in ('filesystem_file_syncs','object_hash_bytes','object_json_bytes_parsed','native_tool_auth_read_bytes_under_lock','index_node_lookups')}})
    clocks=('read_seconds','foreground_seconds','durable_seconds','durable_observed_seconds','observation_lag_seconds','usable_seconds','current_view_seconds','native_seconds','commit_seconds','undo_seconds')
    return {'samples':samples,'processes':processes,'requests':routes,'warmup_seconds':warmup_seconds,'session_startup_seconds':startup,'first_authenticated_state_seconds':first_state,
        'session_processes':sum(p['phase']=='session' for p in processes),'one_shot_processes':sum(p['phase']=='one_shot' for p in processes),
        'session_contract_requests':sum(r['phase']=='session' and r['contract'] for r in routes),
        'one_shot_contract_requests':sum(r['phase']=='one_shot' and r['contract'] for r in routes),
        'session_completion_requests':sum(r['phase']=='session' and r['historical'] for r in routes),
        'one_shot_completion_requests':sum(r['phase']=='one_shot' and r['historical'] for r in routes),
        'forbidden_work':dict(forbidden),'summary':{mode:{k:{'count':len(v),'median':statistics.median(v),'min':min(v),'max':max(v)} for k in clocks for v in [[s[k] for s in samples if s['mode']==mode]]} for mode in ('one_shot','session')}}


async def canonical_loop_case(origin,fixture,*,cycles=2):
    """Existing one-process CLI, no heavy observers in timing samples."""
    from amiga_reversing.disasm import restoration_current_semantics as sem
    from amiga_reversing.tools import definition_components as cc,definition_type_scopes as scopes,definition_group_index as gi
    from tests.restore_workflow.scope import measured,set_phase
    from tests.restore_workflow.cases import clean_reopen_agreement
    from tests.restore_workflow.run import Session
    import statistics,threading
    from amiga_reversing.tools import definition_resources as resources,definition_project_index as index
    active=[None];samples=[];requests=[]
    node_read=threading.local();read=resources.read;node=index._node
    def snapshot_node(*a,**kw):
        previous=getattr(node_read,"active",False);node_read.active=True
        try:return node(*a,**kw)
        finally:node_read.active=previous
    def snapshot_read(path,**kw):
        result=read(path,**kw);d=active[0]
        if d is not None and d["observed"] and getattr(node_read,"active",False):
            frame=resources.current();key=(frame,str(path))
            seen=d.setdefault("snapshot_seen",set());repeated=key in seen;seen.add(key)
            row=d.setdefault("index_snapshot",{}).setdefault(d["operation"],{"reads":0,"repeated_reads":0,"repeated_bytes":0})
            row["reads"]+=1;row["repeated_reads"]+=int(repeated);row["repeated_bytes"]+=len(result) if repeated else 0
        return result
    native=scopes.window;commit=cc.ScopedComponentUpdate.commit;submit=sem._workers.submit
    iterator=gi.MetadataMap.__iter__;selection=gi.MetadataMap.selected_names;document=cc.CurrentDefinitions.document
    def window(*a,**kw):
        d=active[0];start=time.perf_counter();result=native(*a,**kw)
        if d is not None:d.update(native_start=start,native_end=time.perf_counter(),native_nodes=result['nodes'])
        return result
    def publish(update):
        d=active[0]
        if d is not None:d['commit_start']=time.perf_counter()
        result=commit(update)
        if d is not None:d.update(commit_end=time.perf_counter(),commit_profile=dict(result.commit_profile))
        return result
    def enqueue(fn,*a,**kw):
        d=active[0]
        if d is not None:d['submit']=time.perf_counter()
        def run():
            if d is not None:d['worker_start']=time.perf_counter()
            try:return fn(*a,**kw)
            finally:
                if d is not None:d['worker_end']=time.perf_counter()
        return submit(run)
    def enumerated(self):
        for key in iterator(self):
            d=active[0]
            if d is not None and d['observed']:
                item=d.setdefault('enumeration',{}).setdefault(d['operation'],{'root_keys':0,'namespace_keys':0})
                item['root_keys' if self.groups else 'namespace_keys']+=1
            yield key
    def selected_names(self,predicate):
        result=selection(self,predicate);d=active[0]
        if d is not None and d['observed']:
            item=d.setdefault('enumeration',{}).setdefault(d['operation'],{'root_keys':0,'namespace_keys':0})
            item['selected_root_names']=item.get('selected_root_names',0)+len(result)
        return result
    def materialized(self):
        result=document(self);d=active[0]
        if d is not None and d['observed']:
            item=d.setdefault('materialization',{}).setdefault(d['operation'],{'documents':0,'source_units':0})
            item['documents']+=1;item['source_units']+=len(result['source_selections'])
        return result
    async with connected(origin,normal_cli=True) as (session,startup),contextlib.AsyncExitStack() as stack:
        for obj,name,fn in ((resources,'read',snapshot_read),(index,'_node',snapshot_node),(scopes,'window',window),(cc.ScopedComponentUpdate,'commit',publish),(sem._workers,'submit',enqueue),
                            (gi.MetadataMap,'__iter__',enumerated),(gi.MetadataMap,'selected_names',selected_names),(cc.CurrentDefinitions,'document',materialized)):
            stack.enter_context(patch.object(obj,name,fn))
        async def call(op,**kw):
            if active[0] is not None:active[0]['operation']=op
            return await request(session,requests,'restoration_'+op,{'project':fixture['target'],**kw})
        async def finish(proposal):
            ack=await call('state',state_scope='job',job_id=proposal['job']['job_id'],wait_seconds=10)
            assert ack['current_evidence'] is False and ack['job']['status']=='completed',ack
            assert ack['job']['discarded_work']==ack['job']['retried_work']==0
            return ack['job']['result']
        async def field(base,name):
            row=await call('inspect',source_offset=6,expected_revision=base)
            return await call('interpret',expected_revision=base,command_id='target.custom_struct_field.rename',
                context={'kind':'target'},parameters={'struct_name':'Pair','offset':2,'name':name},
                question='Local field interpretation?',reason='Same native public helper consumer.',source_evidence_status='analysis_proven',source_evidence_refs=[row['locator']['row_key']])
        first=time.perf_counter();original=(await call('state'))['revision'];first_access=time.perf_counter()-first
        label=None;base=original
        for phase in ('before-name','after-name'):
            if phase=='after-name':
                row=await call('inspect',source_offset=6,row_kind='label',expected_revision=base)
                context=next(r for r in row['commands']['commands'] if r['command_id']=='label.rename')['target_context']
                label=await finish(await call('interpret',expected_revision=base,command_id='label.rename',context=context,parameters={'name':'renamed_helper'},
                    question='Rename code?',reason='Same accepted public code declaration.',source_evidence_status='analysis_proven',source_evidence_refs=[row['locator']['row_key']]))
                base=label['revision']
            for index in range(cycles+1):
                observed=index==cycles;d={'observed':observed,'operation':'inspect'};active[0]=d;start_request=len(requests)
                name=('profile_' if observed else 'timing_')+phase.replace('-','_')+'_'+str(index)
                set_phase('canonical_loop_'+phase+'_'+str(index));d['start']=time.perf_counter()
                with measured(read_sets=True,allocation_counts=True) if observed else contextlib.nullcontext({}) as work:
                    pending=await field(base,name);d['foreground']=time.perf_counter()
                    saved=await finish(pending);d['observed_end']=time.perf_counter()
                    view=await call('inspect',source_offset=6,expected_revision=saved['revision']);d['source_end']=time.perf_counter()
                    assert 'Pair_'+name in view['instructions']['items'][0]['text'] and view['revision']==saved['revision']
                    refs=await call('query',kind='references',source_offset=6,direction='outgoing',expected_revision=saved['revision']);d['references_end']=time.perf_counter()
                    assert any(r['symbol']=='Pair_'+name and r['source_offset']==6 and r['target_offset'] is None for r in refs['items'])
                active[0]=None
                assert d['native_nodes']==2 and saved['current_evidence'] is False
                samples.append({'phase':phase,'iteration':index,'heavy_observer':observed,
                    'foreground_seconds':d['foreground']-d['start'],'durable_seconds':d['commit_end']-d['start'],
                    'observed_durable_seconds':d['observed_end']-d['start'],'source_usable_seconds':d['source_end']-d['start'],
                    'reference_usable_seconds':d['references_end']-d['start'],'queue_seconds':d['worker_start']-d['submit'],
                    'worker_preparation_seconds':d['native_start']-d['worker_start'],'selected_solver_seconds':d['native_end']-d['native_start'],
                    'projection_and_guard_seconds':d['commit_start']-d['native_end'],'publication_seconds':d['commit_end']-d['commit_start'],
                    'completion_lag_seconds':d['observed_end']-d['commit_end'],'source_readback_seconds':d['source_end']-d['observed_end'],
                    'reference_readback_seconds':d['references_end']-d['source_end'],'request_count':len(requests)-start_request,
                    'index_snapshot':d.get('index_snapshot',{}),'enumeration':d.get('enumeration',{}),'materialization':d.get('materialization',{}),'work':work,'commit_profile':d['commit_profile']})
                assert (await call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id']))['revision']==base
        # One independent clean oracle outside the measured repeated loop.
        final=await finish(await field(base,'final_check'));active[0]=None
        oracle_start=time.perf_counter();await asyncio.to_thread(clean_reopen_agreement,Session(origin,fixture));oracle_seconds=time.perf_counter()-oracle_start
        assert (await call('rollback',expected_revision=final['revision'],action_id=final['action']['action_id']))['revision']==base
        if label:assert (await call('rollback',expected_revision=base,action_id=label['action']['action_id']))['revision']==original
        assert (await call('state'))['revision']==original
    clocks=('foreground_seconds','durable_seconds','observed_durable_seconds','source_usable_seconds','reference_usable_seconds','worker_preparation_seconds','selected_solver_seconds','projection_and_guard_seconds','publication_seconds','completion_lag_seconds','source_readback_seconds','reference_readback_seconds')
    return {'startup_seconds':startup,'first_authenticated_access_seconds':first_access,'oracle_seconds':oracle_seconds,'samples':samples,
        'summary':{k:{'count':len(v),'median':statistics.median(v),'min':min(v),'max':max(v)} for k in clocks for v in [[s[k] for s in samples if not s['heavy_observer']]]}}


def validate_current_readback(source,refs,revision,name,comment):
    """Both real views, not a name found somewhere in a composite response."""
    assert source['revision']==refs['revision']==revision
    row=source['source_definition_row']
    assert row['start_offset']==6 and 'Pair_'+name in row['text']
    assert row.get('comment_text')==comment
    assert any(r['symbol']=='Pair_'+name and r['source_offset']==6 for r in refs['items'])


async def usable_session_case(origin,fixture,route,*,cycles=5,pinned_first=False,trace=False,prefix="",admit=True,readback="sequential",trace_authority="mutable",trace_profile=False,trace_observer=None,storage_backend=None,pause_seconds=0,peer_overlap=False,cold_selection=False,peer_read_scope="current"):
    """Uninstrumented real CLI stdio sessions; one separate trace operation.

    New spellings/notes force real before/after analysis and new immutable
    outputs. Admission, authority transition, warm-up and inverse are untimed
    setup/control costs, explicitly returned. No source export in the loop.
    """
    import statistics
    from tests.restore_workflow.run import Session
    if readback not in ('sequential','composite'):raise ValueError('unknown readback mode')
    if trace_authority not in ('mutable','pinned'):raise ValueError('unknown trace authority')
    if peer_read_scope not in ('current','held_revision'):raise ValueError('unknown peer read scope')
    cli=Session(origin,fixture);project=fixture['target'];samples=[];requests=[];setup=[]
    start=time.perf_counter();initial=await asyncio.to_thread(cli.call,'state',**({'migrate_current_definitions':True,**({'storage_backend':storage_backend} if storage_backend else {})} if admit else {}),**route)
    admission=time.perf_counter()-start;base=initial['revision']
    start=time.perf_counter();await asyncio.to_thread(cli.call,'inspect',source_offset=6,**route)
    cold_cli=time.perf_counter()-start
    async with contextlib.AsyncExitStack() as sessions:
        session,startup=await sessions.enter_async_context(connected(origin,normal_cli=True))
        peer_requests=[];peer_startup=None;peer_session=None
        if peer_overlap:
            peer_session,peer_startup=await sessions.enter_async_context(connected(origin,normal_cli=True))
        async def call(op,**kw):
            return await request(session,requests,'restoration_'+op,{'project':project,**kw})
        async def peer_call(op,**kw):
            return await request(peer_session,peer_requests,'restoration_'+op,{'project':project,**kw},allow_error=True)
        start=time.perf_counter();await call('state',expected_revision=base,**route);first_access=time.perf_counter()-start
        async def operation(base,row,name,*,with_peer=False):
            begin=len(requests);start=time.perf_counter();cpu=time.process_time()
            pending=await call('interpret_batch',expected_revision=base,entries=field_batch(row,name,comment='Warm actual note '+name+'.'),**route)
            foreground=time.perf_counter()-start
            assert pending['pending'] and not pending['saved'] and pending['current_evidence'] is False
            owner={'member_id':route['member_id']} if route else {}
            peer_task=None
            async def browse_peer():
                began=len(peer_requests);peer_at=time.perf_counter()-start
                view=await peer_call('inspect',expected_revision=base,source_offset=12,
                    include_outgoing_references=True,**({'read_scope':'held_revision','definition_root_pin':row['definition_root_pin']} if peer_read_scope=='held_revision' else {}),**route)
                ended=time.perf_counter()-start
                accepted=isinstance(view,dict) and view.get('revision')==base
                if accepted and peer_read_scope=='held_revision':
                    assert view['current_evidence'] is False and view['evidence_scope']=='held_revision'
                    assert view['definition_root_pin']==row['definition_root_pin']
                    assert view['outgoing_references']['definition_root_pin']==row['definition_root_pin']
                if accepted:
                    assert view['outgoing_references']['revision']==base
                    assert 'Pair_'+name not in str(view),'unrelated routine changed with field consumer'
                # A real nonblocking job query establishes whether the worker
                # was still unfinished AFTER the useful current read returned.
                state=await peer_call('state',state_scope='job',job_id=pending['job']['job_id'],**owner)
                finished=time.perf_counter()-start
                status=state.get('job',{}).get('status') if isinstance(state,dict) else None
                return {'operation':'inspect_source_and_outgoing_at_12','read_scope':peer_read_scope,'start_seconds':peer_at,
                    'view_return_seconds':ended,'status_return_seconds':finished,
                    'correct_base_view':accepted,'locator':view.get('locator') if accepted else None,'outgoing_items':view['outgoing_references']['items'] if accepted else None,'job_status_after_view':status,
                    'overlap_qualified':accepted and status=='running',
                    'proof_scope':('explicit non-current held view before job completion' if peer_read_scope=='held_revision' else 'unfinished normal semantic job after useful read; not a claim that native CPU or disk sync overlapped'),
                    'refusal':None if accepted else str(view),'requests':peer_requests[began:]}
            if with_peer:peer_task=asyncio.create_task(browse_peer())
            ack=await call('state',state_scope='job',job_id=pending['job']['job_id'],wait_seconds=10,**owner)
            observed=time.perf_counter()-start;job=ack['job']
            assert job['status']=='completed',repr(job)
            saved=job['result']
            assert job['status']=='completed' and job['discarded_work']==job['retried_work']==0
            assert ack['current_evidence'] is False and 'revision' not in ack and saved['current_evidence'] is False
            assert saved['semantic_analysis_runs']==1,'timed semantic output was reused'
            ordinary=job['reconciliation']['ordinary_work']
            assert ordinary['decoded_instruction_visits']==2 and ordinary['dependency_nodes_visited']==4
            source=await call('inspect',expected_revision=saved['revision'],source_offset=6,
                **({'include_outgoing_references':True} if readback=='composite' else {}),**route)
            source_at=time.perf_counter()-start
            refs=(source['outgoing_references'] if readback=='composite' else
                await call('query',kind='references',expected_revision=saved['revision'],source_offset=6,section_index=0,direction='outgoing',**route))
            usable=time.perf_counter()-start;cpu=time.process_time()-cpu
            validate_current_readback(source,refs,saved['revision'],name,'Warm actual note '+name+'.')
            peer=await peer_task if peer_task else None
            row={'foreground_seconds':foreground,'durable_observed_seconds':observed,'source_usable_seconds':source_at,
                'usable_seconds':usable,'source_read_seconds':source_at-observed,'reference_read_seconds':usable-source_at,
                'parent_process_cpu_seconds':cpu,'cpu_clock_scope':'aggregate_test_driver_server_process_not_attributed_worker_or_native','request_count':len(requests)-begin,'requests':requests[begin:],
                'semantic_runs':saved['semantic_analysis_runs'],'ordinary_work':ordinary,'commit_profile':saved['commit_profile'],
                'schedule':'peer' if with_peer else 'idle','peer':peer,
                'saved_revision':saved['revision'],'source_revision':source['revision'],'reference_revision':refs['revision'],
                'source_row':source['source_definition_row'],'reference_items':refs['items'],
                'durability_clock_scope':'client observation of completed job; includes final result freeze, reporting and transport after actual durable publication',
                'client_events':{'submit_start':0,'pending_return':foreground,'completed_job_return':observed,'current_source_and_refs_return':usable}}
            return saved,row
        async def inverse(saved,base):
            started=time.perf_counter()
            actual=await call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'],**route)
            assert actual['revision']==base
            return time.perf_counter()-started
        async def mode_base(mode,current):
            selector=({'input_authority':'sealed_media_tool_v1' if mode=='pinned' else 'mutable'} if route else
                      {'tool_authority':'sealed_native_v1' if mode=='pinned' else 'mutable'})
            started=time.perf_counter()
            actual=await asyncio.to_thread(cli.call,'state',expected_revision=current,**selector,
                **({'media_paths':route['media_paths']} if route else {}))
            setup.append({'mode':mode,'explicit_selector':selector,'seconds':time.perf_counter()-started,'revision':actual['revision'],
                'actual_tool_authority':actual.get('tool_authority'),'actual_input_authority':actual.get('input_authority')})
            assert (actual.get('tool_authority',{}).get('kind')=='sealed_native_v1')==(mode=='pinned')
            return actual['revision']
        cold=[]
        async def cold_read(mode,base):
            from tests.restore_workflow.fixture import fresh_server
            began=time.perf_counter()
            with fresh_server() as (fresh,work):
                server_startup=time.perf_counter()-began
                async with connected(fresh,normal_cli=True) as (cold_session,cold_startup):
                    cold_requests=[]
                    async def invoke(op,**kw):
                        return await request(cold_session,cold_requests,'restoration_'+op,{'project':project,**kw})
                    started=time.perf_counter();await invoke('state',expected_revision=base,**route)
                    access=time.perf_counter()-started
                    started=time.perf_counter();view=await invoke('inspect',source_offset=6,expected_revision=base,include_outgoing_references=True,**route)
                    selected=time.perf_counter()-started
                    assert view['revision']==view['outgoing_references']['revision']==base
            assert not any(work.values()),'cold current read replayed history or reanalysed source'
            return {'mode':mode,'server_startup_seconds':server_startup,'normal_stdio_startup_seconds':cold_startup,
                'first_exact_access_seconds':access,'first_selected_source_and_refs_seconds':selected,
                'scope':'cold interpreter/native/current access, warm OS filesystem not controlled; read only, not cold save',
                'requests':cold_requests,'analysis_counts':work}
        for mode in ((('pinned','mutable') if pinned_first else ('mutable','pinned')) if cycles else ()):
            base=await mode_base(mode,base)
            if cold_selection:cold.append(await cold_read(mode,base))
            if peer_session is not None:
                peer_warm=await peer_call('inspect',expected_revision=base,source_offset=12,include_outgoing_references=True,**route)
                assert isinstance(peer_warm,dict) and peer_warm['revision']==base
            row=await call('inspect',source_offset=6,expected_revision=base,**({'read_scope':'current'} if peer_read_scope=='held_revision' else {}),**route)
            started=time.perf_counter();warm,_=await operation(base,row,prefix+mode+'_warm');await inverse(warm,base)
            setup[-1]['warmup_seconds']=time.perf_counter()-started
            for n in range(cycles):
                if pause_seconds:await asyncio.sleep(pause_seconds)
                row=await call('inspect',source_offset=6,expected_revision=base,**({'read_scope':'current'} if peer_read_scope=='held_revision' else {}),**route)
                for schedule in (('peer','idle') if n%2 else ('idle','peer')) if peer_overlap else ('idle',):
                    saved,sample=await operation(base,row,prefix+mode+'_'+str(n).zfill(2)+('_'+schedule if peer_overlap else ''),with_peer=schedule=='peer')
                    sample.update(mode=mode,iteration=n,instrumented=False,undo_seconds=await inverse(saved,base))
                    samples.append(sample)
        traced=None
        if trace:
            from tests.test_restore_save_timeline import Timeline
            from amiga_reversing.disasm import restoration_current_semantics as sem,c_backend
            from amiga_reversing.tools import definition_components as cc,definition_type_scopes as scopes,definition_resources as resources
            from tests.restore_workflow.scope import measured,set_phase
            import cProfile,pstats,os,stat
            base=await mode_base(trace_authority,base);row=await call('inspect',source_offset=6,expected_revision=base,**({'read_scope':'current'} if peer_read_scope=='held_revision' else {}),**route)
            # Attribution is an ordinary warm operation, not the first edit
            # after admission/import/setup. Retain its separate setup cost.
            began=time.perf_counter();warm,_=await operation(base,row,'trace_warmup');await inverse(warm,base)
            setup[-1]['trace_warmup_seconds']=time.perf_counter()-began
            row=await call('inspect',source_offset=6,expected_revision=base,**({'read_scope':'current'} if peer_read_scope=='held_revision' else {}),**route)
            timeline=Timeline();profile=cProfile.Profile();save=sem._save;sync=os.fsync
            def worker(*a,**kw):
                if trace_profile:profile.enable()
                try:
                    with timeline.span('semantic_worker'):return save(*a,**kw)
                finally:
                    if trace_profile:profile.disable()
            def barrier(fd):
                info=os.fstat(fd);directory=stat.S_ISDIR(info.st_mode)
                try:
                    location=Path(os.readlink('/proc/self/fd/'+str(fd)))
                    area=location.parent.name if not directory else location.name
                except OSError:area='unavailable'
                with timeline.span('directory_barrier' if directory else 'file_barrier',synced_file_size=None if directory else info.st_size,durable_area=area):return sync(fd)
            from amiga_reversing.tools import definition_revisions as revisions
            from amiga_reversing.disasm import server
            original_lock=revisions.RevisionStore._lock
            @contextlib.contextmanager
            def locked(store,*,exclusive):
                with contextlib.ExitStack() as gate:
                    with timeline.span('lock_acquire',exclusive=exclusive):gate.enter_context(original_lock(store,exclusive=exclusive))
                    with timeline.span('lock_held',exclusive=exclusive):yield
            original_submit=sem._workers.submit
            def submitted(function,*a,**kw):
                def execute(*args,**kwargs):
                    with timeline.span('worker_lifetime'):return function(*args,**kwargs)
                with timeline.span('job_submission'):return original_submit(execute,*a,**kw)
            original_route=server.route_request
            def routed(method,path,query,body=None):
                with timeline.span('server_request',operation=body.get('operation') if isinstance(body,dict) else method,
                    claim='job' if isinstance(body,dict) and body.get('state_scope')=='job' else 'current'):
                    return original_route(method,path,query,body)
            # Observe the actual C entry, including callback CPU on its worker
            # thread. This proxy forwards ABI properties, never converts data.
            class NativeCall:
                def __init__(self,function,name):object.__setattr__(self,'function',function);object.__setattr__(self,'name',name)
                def __getattr__(self,key):return getattr(self.function,key)
                def __setattr__(self,key,value):setattr(self.function,key,value)
                def __call__(self,*args):
                    with timeline.span('native_ffi',function=self.name):return self.function(*args)
            dll,_=scopes.routines._pin_decoder(c_backend.native_backend_identity(ROOT)['sha256'])
            targets=[(cc.ScopedComponentUpdate,'commit','publication'),(cc.ScopedComponentUpdate,'stage','stage'),
                (scopes,'window','selected_native'),(scopes,'region_bundle','native_bundle'),
                (resources,'before_publish','final_guard'),(resources.OperationFrame,'check','file_auth'),
                (resources.ToolBinding,'check','tool_binding'),(c_backend,'_validate_loaded_native_identity','native_tool_auth'),
                (cc,'_persist_manifest','root_staging'),(cc,'_put','record_construct'),(cc.ComponentView,'query','current_view'),
                (resources,'freeze','immutable_result_freeze'),(resources,'retained_size','result_charge')]
            with contextlib.ExitStack() as stack:
                if trace_observer is not None:
                    stack.enter_context(trace_observer.capture())
                    save=sem._save;original_route=server.route_request
                stack.enter_context(patch.object(sem,'_save',worker));stack.enter_context(patch.object(os,'fsync',barrier))
                stack.enter_context(patch.object(sem._workers,'submit',submitted))
                stack.enter_context(patch.object(revisions.RevisionStore,'_lock',locked))
                stack.enter_context(patch.object(server,'route_request',routed))
                stack.enter_context(patch.object(dll,'platform_file_region_source_bundle_v4',NativeCall(dll.platform_file_region_source_bundle_v4,'region_source_bundle_v4')))
                for obj,name,label in targets:stack.enter_context(timeline.wrap(obj,name,label,outermost=name=='freeze'))
                # CPU/IO trace is deliberately separate from expensive read-set
                # instrumentation; v27 work qualification has its own witness.
                work={}
                saved,observation=await operation(base,row,'trace_only',with_peer=peer_overlap)
            stats=[]
            for (path,line,name),(ccalls,calls,self_time,total,_) in (pstats.Stats(profile).stats.items() if trace_profile else ()):
                stats.append({'function':Path(path).name+':'+str(line)+':'+name,'calls':calls,'profile_self_seconds':self_time,'profile_inclusive_seconds':total})
            traced={'mode':trace_authority,'instrumented':True,'cprofile_enabled':trace_profile,'observation':observation,'events':timeline.finish(),
                'worker_profile':sorted(stats,key=lambda r:r['profile_self_seconds'],reverse=True)[:35],'work':work}
            await inverse(saved,base)
        final=await call('state',expected_revision=base,**route)
        assert final['revision']==base
    metrics=('foreground_seconds','durable_observed_seconds','usable_seconds','source_read_seconds','reference_read_seconds','parent_process_cpu_seconds','undo_seconds')
    return {'readback_mode':readback,'admission_seconds':admission,'cold_cli_inspect_seconds':cold_cli,'session_startup_seconds':startup,
        'first_session_access_seconds':first_access,'peer_session_startup_seconds':peer_startup,'cold_selections':cold,
        'authority_and_warmup':setup,'samples':samples,'trace':traced,
        'summary':{mode:{metric:{'count':len(v),'median':statistics.median(v) if v else None,'min':min(v) if v else None,'max':max(v) if v else None}
            for metric in metrics for v in [[s[metric] for s in samples if s['mode']==mode]]} for mode in ('mutable','pinned')}}
