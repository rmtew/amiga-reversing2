"""Focused normal-entry witness shared with the qualification harness."""
from tests.restore_workflow.fixture import real_server
from tests.restore_workflow.run import Session
from tests.restore_workflow.evidence_operations import behaviour_and_probe


def test_normal_current_behaviour_and_probe(tmp_path):
    with real_server() as origin:
        behaviour_and_probe(Session(origin,{'root':tmp_path,'target':'unused'}))
