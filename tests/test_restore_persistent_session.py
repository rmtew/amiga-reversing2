"""The installed MCP SDK/stdio adapter, real server, engine and durable writer."""
import asyncio
import json
import pytest
from tests.restore_workflow.fixture import real_server
from tests.restore_workflow.run import Session
from tests.restore_workflow.persistent_session import fixture_case,live_case,matched_case


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('conflict',[False,True])
def test_persistent_mcp_owns_the_requested_job_and_keeps_foreground_usable(tmp_path,disk,conflict):
    with fixture_case(tmp_path,disk) as (fixture,route),real_server() as origin:
        Session(origin,fixture).call('state',migrate_current_definitions=True,**route)
        result=asyncio.run(live_case(origin,fixture,route,conflict=conflict))
        print(json.dumps(result,sort_keys=True))


@pytest.mark.parametrize('disk',[False,True])
def test_matched_cli_and_persistent_mcp_durable_edits(tmp_path,disk):
    with real_server() as origin:
        print(json.dumps(asyncio.run(matched_case(origin,tmp_path,disk)),sort_keys=True))


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('interrupt',[False,True])
def test_client_restart_and_publication_interruption_preserve_durable_truth(tmp_path,disk,interrupt):
    from tests.restore_workflow.persistent_session import restarted_case
    with fixture_case(tmp_path,disk) as (fixture,route),real_server() as origin:
        Session(origin,fixture).call('state',migrate_current_definitions=True,**route)
        result=asyncio.run(restarted_case(origin,fixture,route,interrupt=interrupt))
        print(json.dumps(result,sort_keys=True))


@pytest.mark.parametrize('unrelated_code',[0,64])
def test_repeated_ordinary_save_has_one_validation_and_stage_evidence(tmp_path,unrelated_code,record_property):
    import time
    from tests.restore_workflow.persistent_session import ordinary_loop_case
    from tests.restore_workflow.scope import measured,set_phase
    start=time.perf_counter()
    with fixture_case(tmp_path,False,extra_code=unrelated_code) as (fixture,_),real_server() as origin:
        fixture_seconds=time.perf_counter()-start
        set_phase('ordinary_admission');start=time.perf_counter()
        with measured() as admission:
            Session(origin,fixture).call('state',migrate_current_definitions=True,source_routing='source-routes-v2')
        admission_seconds=time.perf_counter()-start
        result=asyncio.run(ordinary_loop_case(origin,fixture))
        result.update(unrelated_code=unrelated_code,fixture_seconds=fixture_seconds,admission_seconds=admission_seconds,
            admission_work={k:sum(r.get(k,0) for r in admission.values()) for k in ('object_hash_bytes','native_tool_auth_read_bytes','immutable_objects_created')})
        record_property('ordinary_loop',result)
        assert len(result['samples'])==6
        violations=[]
        for row in result['samples']:
            if len(row['row_resolutions'])!=1:violations.append((row['transport'],row['iteration'],'repeated row validation'))
            assert row['native_work']['decoded_candidates']==2 and row['native_work']['total_visits']==4
            for key,limit in (('foreground_seconds',.25),('read_seconds',.25),('current_view_seconds',.25),('durable_seconds',5),('usable_seconds',5)):
                if row[key]>limit:violations.append((row['transport'],row['iteration'],key,row[key],limit))
        record_property('ordinary_loop_gate_violations',violations)
        assert not violations,repr(violations)


@pytest.mark.parametrize('fault',['locator','reference','source_change'])
def test_shared_batch_evidence_still_refuses_mismatch_and_changed_source(tmp_path,monkeypatch,fault):
    import copy,time
    from amiga_reversing.disasm import restoration_current as current,restoration_current_semantics as semantics
    from amiga_reversing.disasm.restoration_client import RestorationClient
    from tests.restore_workflow.persistent_session import field_batch
    from tests.restore_workflow.cases import OperationRefusal
    with fixture_case(tmp_path,False) as (fixture,_),real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2')['revision']
        row=c.call('inspect',source_offset=6);entries=field_batch(row,'must_not_land',comment='Must not land.')
        started=[];start=semantics.start
        def observe_start(*a,**kw):
            assert fault=='source_change','invalid batch dispatched partial intents'
            result=start(*a,**kw);started.append(result['job_id']);return result
        monkeypatch.setattr(semantics,'start',observe_start)
        original=fixture['original'];data=original.read_bytes();mode=original.stat().st_mode
        seen=[];resolve=current._row
        def mutate_after_resolve(*a,**kw):
            result=resolve(*a,**kw)
            if not seen:
                seen.append(True);original.chmod(0o600);original.write_bytes(bytes([data[0]^1])+data[1:])
            return result
        if fault=='locator':entries[-1]['context']=copy.deepcopy(entries[-1]['context']);entries[-1]['context']['locator']['start_offset']=12
        elif fault=='reference':entries[-1]['evidence']['evidence_refs']=['s0:0000000C:instruction']
        else:monkeypatch.setattr(current,'_row',mutate_after_resolve)
        try:
            with pytest.raises(OperationRefusal):c.call('interpret_batch',expected_revision=base,entries=entries)
            for job_id in started:
                deadline=time.monotonic()+15
                while True:
                    job=RestorationClient(origin).call(fixture['target'],'state',state_scope='job',job_id=job_id)['job']
                    if job['status']!='running':break
                    assert time.monotonic()<deadline,'changed-source refusal watchdog'
                    time.sleep(.01)
                assert job['status']=='failed','changed original was published'
        finally:
            if fault=='source_change':original.write_bytes(data);original.chmod(mode)
        monkeypatch.setattr(current,'_row',resolve)
        assert c.call('state')['revision']==base


def test_batch_keeps_only_consumed_mutator_contexts(tmp_path,monkeypatch):
    import weakref,gc
    from amiga_reversing.disasm import restoration_current as current,restoration_current_semantics as semantics
    from tests.restore_workflow.persistent_session import field_batch
    with fixture_case(tmp_path,False) as (fixture,_),real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True,source_routing='source-routes-v2')['revision']
        view=c.call('inspect',source_offset=6);entries=field_batch(view,'context_bound',comment='Bound context retained.')
        entries[0]['evidence']={**entries[0]['evidence'],'evidence_refs':[f's0:{n:08X}:instruction' for n in (0,4,6,10,12,16)]}
        refs=[];resolve=current._row;start=semantics.start;counts=[]
        class Row(dict):pass
        def observed(*a,**k):
            row,locator,instructions=resolve(*a,**k);row=Row(row);refs.append(weakref.ref(row))
            return row,locator,instructions
        def dispatch(*a,**k):
            gc.collect();counts.append(sum(r() is not None for r in refs))
            assert counts[-1]<=2,'unconsumed evidence rows retained until dispatch'
            return start(*a,**k)
        monkeypatch.setattr(current,'_row',observed);monkeypatch.setattr(semantics,'start',dispatch)
        saved=c.complete(c.call('interpret_batch',expected_revision=base,entries=entries))
        assert len(refs)==6 and counts
        actual=c.call('inspect',source_offset=6,expected_revision=saved['revision'])
        assert 'Pair_context_bound' in actual['instructions']['items'][0]['text'] and 'Bound context retained.' in actual['instructions']['items'][0]['text']
        assert c.call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'])['revision']==base
