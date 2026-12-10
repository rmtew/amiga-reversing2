"""Explicit native/media authority through normal Restore, never default credit."""
import shutil
import tempfile
from pathlib import Path

from tests.restore_workflow.fixture import ROOT, real_server
from tests.restore_workflow.run import Session
from tests.test_disk_set import fixture


def test_combined_authority_is_explicit_and_revision_bound(tmp_path):
    root=Path(tempfile.mkdtemp(prefix='restore_tool_pin_',dir=ROOT/'targets'));root.rmdir()
    try:
        _,root,paths,_=fixture(tmp_path,project_root=ROOT,target_name=root.name)
        with real_server() as origin:
            c=Session(origin,{'root':root,'target':root.name})
            base=c.call('state',migrate_current_definitions=True,media_paths=paths)['revision']
            pin=c.call('state',input_authority='sealed_media_tool_v1',expected_revision=base)
            assert pin['revision']!=base
            assert pin['tool_authority']['kind']=='sealed_native_v1'
            assert c.call('state',input_authority='mutable',expected_revision=pin['revision'])['revision']==base
    finally:shutil.rmtree(root,ignore_errors=True)
