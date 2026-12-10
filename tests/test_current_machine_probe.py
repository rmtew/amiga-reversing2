"""Accepted source lookup must replace discovery, not fabricate runtime evidence."""
import json
import pytest
from tests.restore_workflow.fixture import ROOT, project_fixture, real_server
from tests.restore_workflow.run import Session


def test_compile_current_accepted_rows_without_analysis(tmp_path):
    from amiga_reversing.disasm.restoration_current import open_current
    from amiga_reversing.disasm.restoration_probe_source import FrozenProbeSource
    from amiga_reversing.tools.copperline_session import compile_scenario
    from tests.restore_workflow.fixture import watch_ordinary_work
    with project_fixture() as fixture, real_server() as origin:
        c=Session(origin,fixture);c.call('state',migrate_current_definitions=True)
        current=open_current(fixture['root'],project_root=ROOT)
        provider=FrozenProbeSource(current,fixture['target'],current.revision)
        # The public fixture entry has a contiguous accepted code window.
        path=tmp_path/'scenario.json';path.write_text(json.dumps({
            'schema_version':1,'identifier':'frozen-source','target_id':fixture['target'],
            'phases':[{'name':'boot','observable':'direct_payload_handoff'},
                      {'name':'entry','breakpoint_stable_key':'s0:00000000:instruction','wait_seconds':1}]}))
        with watch_ordinary_work() as work:
            result=compile_scenario(fixture['target'],path,tmp_path/'compiled.json',accepted_source=provider)
        assert not any(work.values()),work
        assert result['phases'][0]['breakpoint_address']==0x1000
        assert result['source_binding']['subject_revision']==current.revision
        bad=json.loads(path.read_text());bad['phases'][1]['breakpoint_stable_key']='s0:0000001C:instruction'
        path.write_text(json.dumps(bad))
        with pytest.raises(ValueError,match='accepted|instruction|canonical'):
            compile_scenario(fixture['target'],path,tmp_path/'bad.json',accepted_source=provider)
