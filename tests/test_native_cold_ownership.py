"""Concurrent normal cold open and revision-held native ownership controls."""
import shutil
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from tests.restore_workflow.fixture import ROOT,real_server,fresh_server
from tests.restore_workflow.run import Session
from tests.test_disk_set import fixture


def test_two_real_cold_requests_share_canonical_execution_image(tmp_path):
    roots=[]
    try:
        sessions=[]
        with real_server() as origin:
            for n in range(2):
                private=tmp_path/str(n);private.mkdir()
                root=Path(tempfile.mkdtemp(prefix='restore_native_race_',dir=ROOT/'targets'));root.rmdir();roots.append(root)
                _,root,paths,_=fixture(private,project_root=ROOT,target_name=root.name)
                c=Session(origin,{'root':root,'target':root.name})
                base=c.call('state',migrate_current_definitions=True,media_paths=paths)['revision']
                pin=c.call('state',input_authority='sealed_media_tool_v1',expected_revision=base)
                sessions.append((c.fixture,pin))
        control={}
        with fresh_server(scope_control=control) as (origin,stats):
            resource=control['resource'];resource('native_cold_arm')
            with ThreadPoolExecutor(max_workers=2) as pool:
                pending=[pool.submit(Session(origin,f).call,'inspect',member_id='main',source_offset=0) for f,_ in sessions]
                try:
                    gated=resource('native_cold_wait')
                    assert gated['unique_candidate_bytes']==2*sessions[0][1]['tool_authority']['size']
                finally:resource('native_cold_release')
                results=[];errors=[]
                for future in pending:
                    try:results.append(future.result(timeout=30))
                    except Exception as error:errors.append(str(error))
            owned=resource('native_cold_finish')
            assert not errors,errors
            assert len(results)==2 and all(r['instructions']['items'][0]['bytes']=='7007' for r in results)
            assert owned['unique_fds']==owned['unique_handles']==1
            assert owned['unique_owned_bytes']==sessions[0][1]['tool_authority']['size']
            assert sum(c['alive'] for c in owned['candidates'])==1
        assert not any(stats.values())
    finally:
        for root in roots:shutil.rmtree(root,ignore_errors=True)
