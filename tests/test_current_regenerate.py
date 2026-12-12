"""Frozen file-backed publication uses the same witness as qualification."""
from tests.restore_workflow.fixture import real_server
from tests.restore_workflow.run import Session


def test_normal_regenerate_publishes_files_consumed_by_frozen_build(tmp_path):
    from tests.restore_workflow.legacy_compatibility import frozen_regenerate
    with real_server() as origin:
        frozen_regenerate(Session(origin,{'root':tmp_path,'target':'unused'}),tmp_path)
