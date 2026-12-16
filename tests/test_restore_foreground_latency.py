"""Ungated normal sessions: exact-current and explicit held peer views."""
import asyncio,hashlib,json,os
import pytest
from tests.restore_workflow.fixture import real_server
from tests.restore_workflow.persistent_session import fixture_case,usable_session_case
from tests.test_restore_current_latency import summarize

@pytest.mark.parametrize('disk,code,owners',[(False,64,0),(True,64,0),(True,0,64)],ids=['raw64','disk64','disk-owner64'])
@pytest.mark.parametrize('scope',['current','held_revision'])
def test_paced_foreground_view(tmp_path,disk,code,owners,scope,record_property):
    with fixture_case(tmp_path,disk,extra_code=code,extra_owners=owners) as (f,route),real_server() as origin:
        result=asyncio.run(usable_session_case(origin,f,route,cycles=int(os.environ.get('RESTORE_FOREGROUND_CYCLES','5')),
            readback='composite',storage_backend='append-first',peer_overlap=True,peer_read_scope=scope,
            pinned_first=bool(code or owners),pause_seconds=.1,cold_selection=True,prefix='foreground_'))
        from tests.restore_workflow.working_session import _fixture_source
        text,policy=_fixture_source(code,0)
        from pathlib import Path
        inputs=({k:Path(v).read_bytes() for k,v in route['media_paths'].items()} if disk else {'raw':f['original'].read_bytes()})
        pins={'source_sha256':hashlib.sha256(text.encode()).hexdigest(),
            'policy_sha256':hashlib.sha256(json.dumps(policy,sort_keys=True,separators=(',',':')).encode()).hexdigest(),
            'originals':{k:{'bytes':len(v),'sha256':hashlib.sha256(v).hexdigest()} for k,v in inputs.items()}}
    verdict=summarize(result)
    record_property('foreground_latency',json.dumps({'disk':disk,'code':code,'owners':owners,'peer_read_scope':scope,'fixture_pin':pins,'result':result,'verdict':verdict}))
    peers=[s['peer'] for s in result['samples'] if s['schedule']=='peer']
    assert all(len(p['requests'])==2 for p in peers),'peer performed uncounted refresh/retry'
    if scope=='held_revision':assert all(p['correct_base_view'] and p['refusal'] is None for p in peers)
    assert not verdict['misses'],verdict['misses']
