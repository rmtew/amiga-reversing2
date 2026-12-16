"""Uninstrumented normal-client shared-edit clock; work gates live separately."""
import asyncio,json,statistics,time
import pytest
from tests.test_restore_binding_program import _fanout_source
from tests.restore_workflow.persistent_session import fixture_case,connected,request,complete
from tests.restore_workflow.fixture import real_server,fresh_server,ROOT
from tests.restore_workflow.run import Session


@pytest.mark.parametrize('disk,count',[(False,0),(False,64),(True,0),(True,64)],ids=['raw0','raw64','disk0','disk64'])
@pytest.mark.parametrize('mode',['pinned','mutable'])
def test_normal_shared_save_to_four_current_views(tmp_path,disk,count,mode,monkeypatch,record_property):
    from tests.restore_workflow import persistent_session as fixtures
    from amiga_reversing.disasm import c_backend
    monkeypatch.setattr(fixtures,'_fixture_source',_fanout_source(4))
    async def loop(origin,fixture,route,base):
        calls=[];samples=[]
        async with connected(origin,normal_cli=True) as (client,startup):
            async def call(operation,**kw):
                return await request(client,calls,'restoration_'+operation,{'project':fixture['target'],**route,**kw})
            began=time.perf_counter();await call('inspect',source_offset=0,expected_revision=base,include_outgoing_references=True)
            first=time.perf_counter()-began
            for n in range(-1,3):
                row=await call('inspect',source_offset=0,expected_revision=base)
                await asyncio.sleep(.05)
                name='MeasuredShared'+('Warm' if n<0 else str(n));begin_requests=len(calls)
                began=time.perf_counter();cpu=time.process_time()
                pending=await call('interpret',expected_revision=base,command_id='target.custom_struct.rename',context={'kind':'target'},
                    parameters={'previous_name':'Pair','name':name},question='Rename the accepted shared type?',reason='Actual four-reader edit.',
                    source_evidence_status='analysis_proven',source_evidence_refs=[row['locator']['row_key']])
                foreground=time.perf_counter()-began
                saved,job=await complete(client,calls,fixture['target'],pending)
                durable=time.perf_counter()-began
                assert job['status']=='completed' and job['discarded_work']==job['retried_work']==0
                for offset in (0,6,12,18):
                    view=await call('inspect',source_offset=offset,expected_revision=saved['revision'],include_outgoing_references=True)
                    assert view['revision']==view['outgoing_references']['revision']==saved['revision']
                    assert name+'_second' in str(view) and view['outgoing_references']['items']
                usable=time.perf_counter()-began;cpu=time.process_time()-cpu
                profile=job.get('reconciliation',{})
                began_inverse=time.perf_counter()
                inverse=await call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'])
                assert inverse['revision']==base
                samples.append({'iteration':n,'foreground_seconds':foreground,'durable_observed_seconds':durable,'usable_seconds':usable,
                    'server_fixture_process_cpu_seconds':cpu,'inverse_seconds':time.perf_counter()-began_inverse,
                    'request_count':len(calls)-begin_requests,'reconciliation':profile})
            return {'startup_seconds':startup,'first_current_seconds':first,'warmup':samples[0],'samples':samples[1:],
                'summary':{k:{'median':statistics.median(s[k] for s in samples[1:]),'min':min(s[k] for s in samples[1:]),'max':max(s[k] for s in samples[1:])}
                    for k in ('foreground_seconds','durable_observed_seconds','usable_seconds','server_fixture_process_cpu_seconds')}}
    with fixture_case(tmp_path,disk,extra_code=count) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);began=time.perf_counter()
        base=c.call('state',migrate_current_definitions=True,storage_backend='append-first',**route)['revision']
        if mode=='pinned':base=c.call('state',expected_revision=base,**({'input_authority':'sealed_media_tool_v1'} if disk else {'tool_authority':'sealed_native_v1'}),**route)['revision']
        admission=time.perf_counter()-began
        began=time.perf_counter();c.call('inspect',source_offset=0,expected_revision=base,include_outgoing_references=True,**route)
        cold=time.perf_counter()-began
        result=asyncio.run(loop(origin,fixture,route,base))
        with fresh_server() as (fresh,_):
            began=time.perf_counter();view=Session(fresh,fixture).call('inspect',source_offset=18,expected_revision=base,include_outgoing_references=True,**route)
            reopen=time.perf_counter()-began;assert 'Pair_second' in str(view)
        record_property('shared_usable',json.dumps({'disk':disk,'count':count,'mode':mode,'engine':c_backend.native_backend_identity(ROOT),
            'admission_seconds':admission,'cold_cli_current_seconds':cold,'cold_reopen_current_seconds':reopen,
            'cpu_scope':'pytest process contains the real threaded HTTP server/native worker and asyncio test driver; excludes the normal stdio CLI subprocess. Not isolated solver CPU.',**result}))
    assert all(s['foreground_seconds']<=.25 and s['usable_seconds']<=.25 for s in result['samples']),result['summary']
