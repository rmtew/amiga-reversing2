"""Actual repeated warm user session; observers only on the separate trace."""
import asyncio,json
import pytest
from tests.restore_workflow.fixture import real_server
from tests.restore_workflow.persistent_session import fixture_case,usable_session_case

@pytest.mark.parametrize('disk,code,owners',[(False,0,0),(False,64,0),(True,0,0),(True,64,0),(True,0,64)],
    ids=['raw0','raw-code64','disk0','disk-code64','disk-owner64'])
def test_repeated_normal_save_to_both_current_views(tmp_path,disk,code,owners,record_property):
    with fixture_case(tmp_path,disk,extra_code=code,extra_owners=owners) as (f,route),real_server() as origin:
        result=asyncio.run(usable_session_case(origin,f,route,pinned_first=bool(code),trace=disk and code==64))
    record_property('warm_usable',json.dumps({'disk':disk,'code':code,'owners':owners,**result},sort_keys=True))
    failures=[(mode,metric,value['median'],value['max']) for mode,summary in result['summary'].items()
        for metric,value in summary.items() if metric in ('foreground_seconds','usable_seconds') and value['max']>.25]
    assert not failures,failures


def test_one_light_phase_trace(tmp_path,record_property):
    with fixture_case(tmp_path,True,extra_code=64) as (f,route),real_server() as origin:
        result=asyncio.run(usable_session_case(origin,f,route,cycles=0,trace=True))
    record_property('light_trace',json.dumps(result,sort_keys=True))
    assert result['trace']['events']
