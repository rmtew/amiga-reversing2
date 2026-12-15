"""Real normal wider work retains its result across independent publication."""
import json
import pytest
from tests.restore_workflow.fixture import fixture_backend,project_fixture,real_server,SOURCE,nominal_pair_metadata
from tests.restore_workflow.run import Session
from tests.restore_workflow.cases import CASES


@pytest.mark.parametrize('case',['concurrent_unrelated','indirect_dependency_refusal'])
def test_normal_wider_parent_contract(case,record_property):
    source=SOURCE.with_name('propagating-call.s') if case=='concurrent_unrelated' else SOURCE
    metadata=nominal_pair_metadata(entry=22) if case=='concurrent_unrelated' else None
    with fixture_backend('append-first'),project_fixture(source_path=source,metadata_fields=metadata) as fixture,real_server() as origin:
        client=Session(origin,fixture);client.call('state',migrate_current_definitions=True)
        try:result=CASES[case](client)
        finally:
            # Preserve the first real failed-job reason, even when its HTTP
            # observation itself succeeds and the case asserts a boundary.
            errors=[r['result']['job'] for r in client.requests if
                isinstance(r.get('result'),dict) and isinstance(r['result'].get('job'),dict)
                and r['result']['job'].get('status')=='failed']
            record_property('normal_wider_failures',json.dumps(errors))
        record_property('normal_wider_contract',json.dumps(result))
