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
