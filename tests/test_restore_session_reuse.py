"""Test-first resource reuse on the existing normal entry, not another runner.

Correct source/undo/reopen is a positive control before deterministic work
assertions. The existing 46 scenarios own semantic/concurrency/release coverage.
Latency remains reported separately by their unchanged budgets.
"""
import gc
import json
import shutil
import tempfile
import tracemalloc
from pathlib import Path

import pytest

from tests.restore_workflow.fixture import ROOT,real_server,fresh_server
from tests.restore_workflow.run import Session
from tests.restore_workflow.atomic_reviews import disk_note
from tests.restore_workflow.scope import measured,set_phase
from amiga_reversing.disasm.source_package import validate_source_package
from amiga_reversing.disasm import c_backend


def phase(work,name):
    return {metric:sum(value for key,row in work.items() if key.startswith(name+':')
                       for metric2,value in row.items() if metric2==metric and isinstance(value,(int,float)))
            for metric in ('native_tool_auth_read_bytes','object_json_bytes_parsed','owner_render_calls',
                           'current_snapshot_constructions','component_view_constructions')}


@pytest.mark.parametrize('unrelated_owners',[0,32])
def test_revision_owned_resources_through_normal_entry(tmp_path,unrelated_owners):
    from tests.test_disk_set import fixture
    root=Path(tempfile.mkdtemp(prefix='restore_resource_',dir=ROOT/'targets'));root.rmdir()
    _,root,paths,_=fixture(tmp_path,project_root=ROOT,target_name=root.name,extra_owners=unrelated_owners)
    try:
        with real_server() as origin:
            c=Session(origin,{'root':root,'target':root.name})
            c.call('state',migrate_current_definitions=True,media_paths=paths);base=c.ready()['revision']
            image=c_backend.native_backend_identity(ROOT);image_size=Path(image['path']).stat().st_size
            for item in root.iterdir():
                if item.name!='.restore-current':shutil.rmtree(item) if item.is_dir() else item.unlink()
            with measured() as work:
                set_phase('first_export');first=c.call('export',revision=base)
                gc.collect();tracemalloc.start();start=tracemalloc.take_snapshot()
                try:
                    set_phase('repeat_export');repeat=c.call('export',revision=base)
                    memory_peak=tracemalloc.get_traced_memory()[1]
                    retained=tracemalloc.take_snapshot().compare_to(start,'filename')
                    retained_count=sum(max(0,s.count_diff) for s in retained)
                    retained_bytes=sum(max(0,s.size_diff) for s in retained)
                finally:tracemalloc.stop()
                original_files=validate_source_package(first['package'])
                assert validate_source_package(repeat['package'])==original_files
                set_phase('annotation');edit=disk_note(c,'main',0,'Resource lifetime positive control.')
                set_phase('changed_export');changed=c.call('export')
                changed_files=validate_source_package(changed['package'])
                differences=[name for name in original_files if original_files[name]!=changed_files[name]]
                assert len(differences)==1 and differences[0].endswith('main.s')
                set_phase('inverse')
                c.call('rollback',member_id='main',expected_revision=c.ready()['revision'],action_id=edit['action']['action_id'])
                assert c.ready()['revision']==base and validate_source_package(c.call('export')['package'])==original_files
            with fresh_server() as (fresh,counts):
                reopened=Session(fresh,c.fixture)
                assert validate_source_package(reopened.call('export',revision=base)['package'])==original_files
            assert not any(counts.values())
            assert all(work['__coverage__'][name] is True for name in (
                'native_tool_auth_read_bytes','current_snapshot_constructions','component_view_constructions','owner_render_calls'))
            repeated=phase(work,'repeat_export');changed_work=phase(work,'changed_export')
            from tests.restore_workflow.profiling import reuse_violations
            failures=reuse_violations(work['__coverage__'],repeated,changed_work,image_size=image_size)
            evidence={'unrelated_owners':unrelated_owners,'repeated_export':repeated,'changed_export':changed_work,
                      'memory_process_python_peak_bytes':memory_peak,'retained_positive_allocation_count':retained_count,
                      'retained_positive_bytes':retained_bytes,'total_allocations':'unavailable: snapshot deltas are retained allocations only',
                      'native_cache_misses':'unavailable: perf is not installed','positive_controls':'exact file tree, owner isolation, inverse and fresh reopen pass',
                      'violations':failures}
            print(json.dumps(evidence,sort_keys=True))
            assert not failures,'revision-owned reuse remains red: '+json.dumps(evidence,sort_keys=True)
    finally:
        set_phase('unmarked');shutil.rmtree(root,ignore_errors=True)
