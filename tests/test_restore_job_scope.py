"""A job record is historical coordination, never current-source evidence."""
import json
from pathlib import Path
import time
from unittest.mock import patch

import pytest
from amiga_reversing.disasm.restoration_client import RestorationClient,RestorationClientError
from tests.restore_workflow.fixture import real_server,fresh_server
from tests.restore_workflow.run import Session
from tests.restore_workflow.persistent_session import fixture_case,field_batch
from tests.restore_workflow.scope import measured,set_phase


def prepared(origin,fixture,route):
    c=Session(origin,fixture);c.call('state',migrate_current_definitions=True,**route)
    row=c.call('inspect',source_offset=6,**route)
    pending=c.call('interpret_batch',expected_revision=row['revision'],entries=field_batch(row,'recorded'),**route)
    saved=c.complete(pending,**({'member_id':route['member_id']} if route else {}))
    return c,pending,saved


def historical(client,fixture,route,token,**extra):
    return client.call(fixture['target'],'state',state_scope='job',job_id=token,
        **({'member_id':route['member_id']} if route else {}),**extra)


def metadata_only(value):
    assert value.get('state_scope')=='job' and value.get('current_evidence') is False
    assert not {'revision','subject_revision','owner_revision','ready','admission'} & value.keys(), 'historical completion masquerades as current view'
    assert value.get('authority')=='dispatched_job_record_v1'


@pytest.mark.parametrize('disk',[False,True])
def test_exact_job_record_without_current_source_and_with_current_refusals(tmp_path,disk):
    from amiga_reversing.disasm import c_backend
    with fixture_case(tmp_path,disk) as (fixture,route),real_server() as origin:
        c,pending,saved=prepared(origin,fixture,route)
        token=pending['job']['job_id'];client=RestorationClient(origin)
        with measured() as work:
            set_phase('job_record')
            start=time.perf_counter();record=historical(client,fixture,route,token);elapsed=time.perf_counter()-start
        print(json.dumps({'disk':disk,'seconds':elapsed,'work':{k:{n:v for n,v in r.items() if n!='object_hashes'} for k,r in work.items()}},sort_keys=True))
        metadata_only(record)
        assert record['job']['status']=='completed' and record['job']['result']['revision']==saved['revision']
        assert record['job']['result']['current_evidence'] is False
        assert record['job']['binding']['input_authority']=={'kind':'mutable'}
        assert record['job']['binding']['canonical_owner']==('main' if disk else None)
        assert record['job']['binding']['base_owner_revision']==pending['job']['base_revision']
        # Client mutation cannot mutate the held published result.
        old=record['job']['result']['revision'];record['job']['result']['revision']='forged'
        original=historical(client,fixture,route,token);assert original['job']['result']['revision']==old
        for bad in ({'expected_revision':saved['revision']},{'media_paths':route.get('media_paths',{})},
                    {'migrate_current_definitions':True},{'input_authority':'sealed_media_v1'}):
            with pytest.raises(RestorationClientError):historical(client,fixture,route,token,**bad)
        with pytest.raises(RestorationClientError):historical(client,fixture,route,'not-a-job')
        with pytest.raises(RestorationClientError):
            client.call(fixture['target'],'state',state_scope='job',job_id=token,member_id='overlay' if disk else 'other')
        if disk:
            with pytest.raises(RestorationClientError):
                client.call(fixture['target'],'state',state_scope='job',job_id=token,member_id='return_view')
        path=Path(route['media_paths']['dos']) if disk else fixture['original'];raw=path.read_bytes()
        try:
            path.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
            assert historical(client,fixture,route,token)==original
            for op,args in (('state',{'job_id':token}),('state',{'job_id':token,'state_scope':'current'}),('inspect',{'source_offset':6}),
                            ('interpret_batch',{'expected_revision':saved['revision'],'entries':field_batch(c.requests[1]['result'],'bad')})):
                with pytest.raises(RestorationClientError,match='original|media|input'):client.call(fixture['target'],op,**args,**route)
            with pytest.raises(RestorationClientError):client.call(fixture['target'],'export',revision=saved['revision'],**({'binary_assets':True} if disk else {}))
        finally:path.write_bytes(raw)
        try:
            path.unlink()
            assert historical(client,fixture,route,token)==original
            with pytest.raises(RestorationClientError):client.call(fixture['target'],'state',**route)
        finally:path.write_bytes(raw)
        # No decoder/tool use is required to read the already-created record.
        with patch.object(c_backend,'native_backend_identity',side_effect=AssertionError('unexpected native dependency')):
            assert historical(client,fixture,route,token)==original
        # No HEAD is required either: status is not proof that source survives.
        head=fixture['root']/'.restore-current/HEAD';before=head.read_text()
        try:
            head.write_text('corrupt')
            assert historical(client,fixture,route,token)==original
            with pytest.raises(RestorationClientError):client.call(fixture['target'],'state',**route)
        finally:head.write_text(before)
        with fresh_server() as (fresh_origin,_):
            with pytest.raises(RestorationClientError):historical(RestorationClient(fresh_origin),fixture,route,token)


@pytest.mark.parametrize('disk,owners,code,types',[(False,0,0,0),(False,0,64,16),(True,0,0,0),(True,8,0,0),(True,32,0,0)])
def test_job_status_fixed_work_when_unrelated_source_owners_grow(tmp_path,disk,owners,code,types):
    with fixture_case(tmp_path,disk,extra_owners=owners,extra_code=code,extra_types=types) as (fixture,route),real_server() as origin:
        _,pending,_=prepared(origin,fixture,route);client=RestorationClient(origin)
        with measured() as work:
            set_phase('fixed_job')
            samples=[]
            for _ in range(3):
                start=time.perf_counter();record=historical(client,fixture,route,pending['job']['job_id']);samples.append(time.perf_counter()-start)
            set_phase('current_control')
            current=client.call(fixture['target'],'state',**route)
            assert current.get('ready') is True and 'revision' in current
        coverage=work['__coverage__']
        assert coverage['native_tool_auth_read_bytes'] is coverage['current_snapshot_constructions'] is True
        assert work['current_control:state']['native_tool_auth_read_bytes']>0
        assert work['current_control:state']['current_snapshot_constructions']>0
        row=work['fixed_job:state']
        print(json.dumps({'disk':disk,'owners':owners,'code':code,'types':types,'seconds':samples,
            'work':{k:v for k,v in row.items() if k!='object_hashes'}},sort_keys=True))
        assert row['phase_entries']==3
        for field in ('current_snapshot_constructions','canonical_owner_opens','image_read_bytes','native_tool_auth_read_bytes',
                      'object_hash_bytes','object_json_bytes_parsed'):
            assert row.get(field,0)==0,(field,row.get(field))
        metadata_only(record)


@pytest.mark.parametrize('disk',[False,True])
def test_job_failure_is_not_proof_that_publication_did_not_happen(tmp_path,disk):
    from amiga_reversing.tools import definition_components as cc
    with fixture_case(tmp_path,disk) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True,**route)['revision']
        row=c.call('inspect',source_offset=6,**route);real=cc._publish
        def lost_ack(*args,**kwargs):
            result=real(*args,**kwargs)
            raise OSError('simulated interruption after durable publication')
        with patch.object(cc,'_publish',lost_ack):
            pending=c.call('interpret_batch',expected_revision=base,entries=field_batch(row,'after_ack'),**route)
            client=RestorationClient(origin);deadline=time.monotonic()+15
            while True:
                record=historical(client,fixture,route,pending['job']['job_id'])
                if record['job']['status']!='running':break
                assert time.monotonic()<deadline
                time.sleep(.02)
        metadata_only(record)
        assert record['job']['status']=='failed' and 'after durable publication' in record['job']['error']
        current=c.call('inspect',source_offset=6,**route)
        assert current['revision']!=base and 'Pair_after_ack' in current['instructions']['items'][0]['text']
        assert record['job']['publication']['status']=='unreported', 'failed status silently promised an unchanged HEAD'
        assert record['job'].get('result') is None
