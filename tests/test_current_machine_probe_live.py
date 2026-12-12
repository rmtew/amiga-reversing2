"""Explicit real-runtime qualification; a missing legal ROM is unavailable."""
import os
import pytest
from tests.restore_workflow.fixture import real_server
from tests.restore_workflow.run import Session


def test_real_raw_current_machine_probe(tmp_path):
    if not os.environ.get('COPPERLINE_ROM'):pytest.skip('requires owner-supplied legal COPPERLINE_ROM; not machine qualification')
    from tests.restore_workflow.machine_probe import raw_machine_probe
    with real_server() as origin:
        raw_machine_probe(Session(origin,{'root':tmp_path,'target':'unused'}))


def test_real_disk_current_machine_probe(tmp_path):
    if not os.environ.get('COPPERLINE_ROM'):pytest.skip('requires owner-supplied legal COPPERLINE_ROM; not machine qualification')
    from tests.restore_workflow.machine_probe import disk_machine_probe
    with real_server() as origin:
        disk_machine_probe(Session(origin,{'root':tmp_path,'target':'unused'}),tmp_path)
