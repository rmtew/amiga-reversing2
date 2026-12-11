"""Normal CLI lifecycle over the existing stdio MCP / HTTP operations."""
import asyncio
import subprocess
import sys
import time
import threading
from unittest.mock import patch

import pytest

from tests.restore_workflow.fixture import ROOT,real_server
from tests.restore_workflow.persistent_session import fixture_case,field_batch
from tests.restore_workflow.run import Session


def require_cli_session():
    help_result=subprocess.run([sys.executable,'-m','amiga_reversing.tools.restoration','--help'],cwd=ROOT,capture_output=True,text=True)
    assert help_result.returncode==0 and '--stdio' in help_result.stdout,'normal Restore CLI has no existing-protocol session entry'


@pytest.mark.parametrize('unrelated_code',[0,64])
def test_normal_cli_session_lifecycle_process_and_request_contract(tmp_path,unrelated_code,record_property):
    require_cli_session()
    from tests.restore_workflow.persistent_session import cli_session_loop_case
    setup=time.perf_counter()
    with fixture_case(tmp_path,False,extra_code=unrelated_code) as (f,_),real_server() as origin:
        fixture_seconds=time.perf_counter()-setup;start=time.perf_counter()
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2')['revision']
        admission_seconds=time.perf_counter()-start
        result=asyncio.run(cli_session_loop_case(origin,f,base))
        record_property('normal_cli_session',{'unrelated_code':unrelated_code,'fixture_seconds':fixture_seconds,'admission_seconds':admission_seconds,**result})
        assert result['session_processes']==1 and result['session_contract_requests']==1
        assert result['session_completion_requests']==3
        session_requests=[r for r in result['requests'] if r['phase']=='session' and not r['contract']]
        assert len(session_requests)==16
        assert all(r['wait_seconds']==10 for r in session_requests if r['historical'])
        assert result['one_shot_processes']==result['one_shot_contract_requests']
        assert result['one_shot_processes']>result['session_processes']
        assert result['one_shot_completion_requests']>=result['session_completion_requests']
        assert not any(result['forbidden_work'].values())
        for row in result['samples']:
            assert row['durable_observed_seconds']<5 and row['usable_seconds']<5
            if row['mode']=='session':
                assert max(row[k] for k in ('read_seconds','foreground_seconds','current_view_seconds'))<.25


def test_existing_historical_state_supports_bounded_wait_without_polling(tmp_path,monkeypatch):
    from amiga_reversing.disasm.restoration_client import RestorationClient,RestorationClientError
    from amiga_reversing.tools import definition_type_scopes as scopes
    with fixture_case(tmp_path,False) as (f,_),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2')['revision']
        row=c.call('inspect',source_offset=6);entered=threading.Event();release=threading.Event();window=scopes.window
        def gate(*a,**kw):entered.set();assert release.wait(15);return window(*a,**kw)
        monkeypatch.setattr(scopes,'window',gate)
        pending=c.call('interpret_batch',expected_revision=base,entries=field_batch(row,'waiting'))
        try:
            assert entered.wait(10)
            client=RestorationClient(origin)
            value=client.call(f['target'],'state',state_scope='job',job_id=pending['job']['job_id'],wait_seconds=.01)
            assert value['wait_result']=='timeout' and value['job']['status']=='running' and value['current_evidence'] is False
            token=pending['job']['job_id']
            for bad in (True,-1,31,float('nan'),float('inf')):
                with pytest.raises(RestorationClientError):client.call(f['target'],'state',state_scope='job',job_id=token,wait_seconds=bad)
            for extra in ({'member_id':'wrong_owner'},{'expected_revision':base}):
                with pytest.raises(RestorationClientError):client.call(f['target'],'state',state_scope='job',job_id=token,wait_seconds=0,**extra)
            with pytest.raises(RestorationClientError):client.call(f['target'],'state',wait_seconds=1)
            with pytest.raises(RestorationClientError):client.call(f['target'],'state',state_scope='job',job_id='missing',wait_seconds=1)
            # A transport timeout observes nothing about publication and must
            # not retry or cancel the underlying job. Warm contract first.
            from amiga_reversing.disasm import restoration_current_semantics as sem
            reached_wait=threading.Event();real_wait=sem._job_changed.wait
            def visible_wait(*a,**kw):reached_wait.set();return real_wait(*a,**kw)
            monkeypatch.setattr(sem._job_changed,'wait',visible_wait)
            client.timeout=.05
            with pytest.raises(RestorationClientError,match='unavailable'):
                client.call(f['target'],'state',state_scope='job',job_id=token,wait_seconds=5)
            assert reached_wait.is_set(),'transport failed before reaching the intended server wait'
            client.timeout=180
            still=client.call(f['target'],'state',state_scope='job',job_id=token,wait_seconds=0)
            assert still['job']['status']=='running' and still['wait_result']=='running'
        finally:release.set()
        saved=c.complete(pending)
        assert c.call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'])['revision']==base


@pytest.mark.parametrize('conflict',[False,True])
def test_normal_cli_wait_allows_foreground_and_preserves_exact_conflicts(tmp_path,monkeypatch,conflict):
    from amiga_reversing.tools import definition_type_scopes as scopes
    from amiga_reversing.disasm import restoration_current_semantics as sem
    from tests.restore_workflow.persistent_session import connected,request
    require_cli_session()
    with fixture_case(tmp_path,False) as (f,_),real_server() as origin:
        base=Session(origin,f).call('state',migrate_current_definitions=True,source_routing='source-routes-v2')['revision']
        entered=threading.Event();waiting=threading.Event();release=threading.Event();window=scopes.window;condition_wait=sem._job_changed.wait
        def gate(*a,**kw):
            if not entered.is_set():entered.set();assert release.wait(20)
            return window(*a,**kw)
        def observed_wait(*a,**kw):waiting.set();return condition_wait(*a,**kw)
        monkeypatch.setattr(scopes,'window',gate);monkeypatch.setattr(sem._job_changed,'wait',observed_wait)
        async def exercise():
            async with connected(origin,normal_cli=True) as (session,_):
                calls=[]
                async def call(op,*,allow_error=False,**kw):return await request(session,calls,'restoration_'+op,{'project':f['target'],**kw},allow_error=allow_error)
                row=await call('inspect',expected_revision=base,source_offset=6)
                pending=await call('interpret_batch',expected_revision=base,entries=field_batch(row,'controlled',comment='Pending note.'))
                assert await asyncio.to_thread(entered.wait,10)
                ack_task=asyncio.create_task(call('state',state_scope='job',job_id=pending['job']['job_id'],wait_seconds=10))
                try:
                    assert await asyncio.to_thread(waiting.wait,10)
                    view=await asyncio.wait_for(call('inspect',expected_revision=base,source_offset=4),5)
                    note=await asyncio.wait_for(call('interpret',expected_revision=base,command_id='comment.edit',context=view['commands']['context'],parameters={'text':'Foreground survives.'},question='Independent?',reason='Actual public return.',source_evidence_status='analysis_proven',source_evidence_refs=[view['locator']['row_key']]),5)
                    assert not release.is_set() and not ack_task.done()
                    # Undo is foreground work too: the blocked exact-job wait
                    # must not serialize it behind semantic propagation.
                    inverse=await asyncio.wait_for(call('rollback',expected_revision=note['revision'],action_id=note['action']['action_id']),5)
                    assert inverse['revision']==base and not release.is_set() and not ack_task.done()
                    undone=await call('inspect',expected_revision=base,source_offset=4)
                    assert 'Foreground survives.' not in undone['instructions']['items'][0]['text']
                    note=await call('interpret',expected_revision=base,command_id='comment.edit',context=undone['commands']['context'],parameters={'text':'Foreground survives.'},question='Independent again?',reason='Current source after exact inverse.',source_evidence_status='analysis_proven',source_evidence_refs=[undone['locator']['row_key']])
                    changed=None
                    if conflict:
                        proposal=await call('interpret',expected_revision=note['revision'],command_id='target.code.register_seed.add',context={'kind':'target'},parameters={'hunk':0,'addr':6,'register':'A0','struct_name':'Other'},question='Real dependency?',reason='Input to gated routine.',source_evidence_status='analysis_proven',source_evidence_refs=[view['locator']['row_key']])
                        other=await call('state',state_scope='job',job_id=proposal['job']['job_id'],wait_seconds=10)
                        assert other['job']['status']=='completed';changed=other['job']['result']
                    release.set();ack=await ack_task
                    assert ack['wait_result']=='terminal' and ack['current_evidence'] is False and 'revision' not in ack
                    if conflict:
                        assert ack['job']['status']=='failed' and ack['job']['outcome']=='conflict'
                        assert ack['job']['discarded_work']==1 and ack['job']['retried_work']==0
                        assert (await call('state'))['revision']==changed['revision']
                        assert (await call('rollback',expected_revision=changed['revision'],action_id=changed['action']['action_id']))['revision']==note['revision']
                    else:
                        assert ack['job']['status']=='completed' and ack['job']['retried_work']==ack['job']['discarded_work']==0
                        saved=ack['job']['result']
                        actual=await call('inspect',expected_revision=saved['revision'],source_offset=6)
                        assert 'Pair_controlled' in actual['instructions']['items'][0]['text'] and 'Pending note.' in actual['instructions']['items'][0]['text']
                        post=await call('inspect',expected_revision=saved['revision'],source_offset=12)
                        later=await call('interpret',expected_revision=saved['revision'],command_id='comment.edit',context=post['commands']['context'],parameters={'text':'Later save.'},question='New current revision?',reason='Another ordinary return.',source_evidence_status='analysis_proven',source_evidence_refs=[post['locator']['row_key']])
                        stale=await call('inspect',expected_revision=saved['revision'],source_offset=6,allow_error=True)
                        assert stale.is_error
                        historical=await call('state',state_scope='job',job_id=pending['job']['job_id'],wait_seconds=0)
                        assert historical['job']['result']['revision']==saved['revision'] and historical['current_evidence'] is False
                        assert (await call('rollback',expected_revision=later['revision'],action_id=later['action']['action_id']))['revision']==saved['revision']
                        assert (await call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id']))['revision']==note['revision']
                    assert 'Foreground survives.' in (await call('inspect',expected_revision=note['revision'],source_offset=4))['instructions']['items'][0]['text']
                    assert (await call('rollback',expected_revision=note['revision'],action_id=note['action']['action_id']))['revision']==base
                finally:
                    release.set()
                    if not ack_task.done():await ack_task
        asyncio.run(exercise())
        from tests.restore_workflow.fixture import fresh_server
        with fresh_server() as (fresh,work):
            c=Session(fresh,f);assert c.call('state')['revision']==base
            assert 'Pair_second' in c.call('inspect',expected_revision=base,source_offset=6)['instructions']['items'][0]['text']
        assert not any(work.values()),work


@pytest.mark.parametrize('arguments',[['--stdio','--target','mixed'],['--stdio','state'],['--stdio','--timeout','nan'],['--target','missing_operation']])
def test_cli_session_does_not_silently_reinterpret_one_shot_arguments(arguments):
    result=subprocess.run([sys.executable,'-m','amiga_reversing.tools.restoration',*arguments],cwd=ROOT,capture_output=True,text=True)
    assert result.returncode==2 and result.stderr


@pytest.mark.parametrize('bad',[10**400,True,-1,31,float('inf'),None])
def test_wait_bounds_refuse_before_any_job_lookup(bad):
    from amiga_reversing.disasm import restoration_current_semantics as sem
    with patch.object(sem,'_snapshot_locked',side_effect=AssertionError('invalid wait reached job registry')):
        with pytest.raises(ValueError,match='wait_seconds'):
            sem.historical_job(ROOT/'targets'/'unused','unused',{'operation':'state','state_scope':'job','job_id':'unused','wait_seconds':bad})
