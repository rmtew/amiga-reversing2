"""One accepted producer handoff beyond nominal scalar spellings."""
import pytest
from tests.restore_workflow.fixture import ROOT,SOURCE,project_fixture,real_server
from tests.restore_workflow.run import Session
from tests.restore_workflow.cases import CASES

@pytest.mark.parametrize('case',['rename','callers_shared_storage','shared_code_reachability','retained_execution_views','retained_observation_views'])
def test_normal_shared_owned_contribution_lifecycle(case):
    source=SOURCE.with_name('absolute-slot.s') if case=='callers_shared_storage' else SOURCE.with_name('shared-roots.s') if case=='shared_code_reachability' else SOURCE
    with project_fixture(source_path=source) as fixture,real_server() as origin:
        client=Session(origin,fixture)
        client.call('state',migrate_current_definitions=True,storage_backend='append-first')
        result=CASES[case](client)
        assert result
