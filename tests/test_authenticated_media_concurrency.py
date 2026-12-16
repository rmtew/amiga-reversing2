"""Normal Restore concurrency: unrelated input ownership cannot serialize I/O."""
import shutil
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from pathlib import Path

import pytest

from amiga_reversing.disasm import authenticated_media as auth
from amiga_reversing.disasm.disk_set import DiskSet
from tests.restore_workflow.fixture import ROOT, real_server
from tests.restore_workflow.run import Session
from tests.test_disk_set import fixture


@pytest.mark.parametrize("mode", ["cold", "portable"])
def test_unrelated_warm_normal_browse_finishes_before_cold_recovery_release(tmp_path,monkeypatch,mode,record_property):
    entered,release=threading.Event(),threading.Event()
    directories=[]
    try:
        with real_server() as origin:
            sessions=[]
            for name in ('a','b'):
                private=tmp_path/name;private.mkdir()
                target=Path(tempfile.mkdtemp(prefix='restore_media_parallel_',dir=ROOT/'targets'));target.rmdir();directories.append(target)
                _,_,paths,_=fixture(private,project_root=ROOT,target_name=target.name)
                session=Session(origin,{'root':target,'target':target.name})
                session.call('state',migrate_current_definitions=True,media_paths=paths)
                sessions.append(session)
            a,b=sessions
            auth.close()  # A's next open is genuinely cold; only B is warmed.
            b.call('state')
            if mode == 'portable':
                def unavailable(*args):raise auth.WatchUnavailable('test unsupported watcher')
                monkeypatch.setattr(auth, 'MediaProof', unavailable)
                a.call('state')
            original=DiskSet.recover
            def slow(plan,paths):
                if plan.root==a.fixture['root']:
                    entered.set()
                    if not release.wait(30):raise AssertionError('recovery gate watchdog')
                return original(plan,paths)
            monkeypatch.setattr(DiskSet,'recover',slow)
            with ThreadPoolExecutor(max_workers=2) as pool:
                pending=pool.submit(a.call,'state')
                try:
                    assert entered.wait(5),'normal A did not enter genuine recovery'
                    foreground=pool.submit(b.call,'inspect',member_id='main',source_offset=0)
                    try:result=foreground.result(timeout=10)
                    except TimeoutError:raise AssertionError('warm disk B blocked by unrelated cold recovery') from None
                    assert result['instructions']['items'][0]['bytes']=='7007'
                    record_property('mode',mode)
                    record_property('normal_browse_seconds',b.requests[-1]['seconds'])
                    record_property('completed_before_recovery_release',True)
                    assert not release.is_set() and not pending.done()
                finally:release.set()
                assert pending.result(timeout=10)['ready']
    finally:
        release.set();auth.close()
        for target in directories:shutil.rmtree(target)


def test_cache_eviction_does_not_close_a_retained_save_callback(tmp_path,monkeypatch):
    auth.close()
    first=tmp_path/'first';first.mkdir()
    project,target,paths,_=fixture(first)
    plan=DiskSet.load(target,project_root=project)
    original=plan.recover;calls=[]
    monkeypatch.setattr(plan,'recover',lambda p:(calls.append(True) or original(p)))
    proof=auth.recover(plan,paths);save_callback=proof.check
    try:
        for n in range(9):
            private=tmp_path/str(n);private.mkdir()
            project,other,bindings,_=fixture(private)
            auth.recover(DiskSet.load(other,project_root=project),bindings)
        assert save_callback()['main']==bytes.fromhex('70074e75')
        assert auth.recover(plan,paths) is proof and len(calls)==1
    finally:auth.close()


def test_normal_save_retains_input_proof_across_cache_eviction(tmp_path,monkeypatch):
    from amiga_reversing.tools.definition_components import CurrentDefinitions
    auth.close();entered,release=threading.Event(),threading.Event()
    target=Path(tempfile.mkdtemp(prefix='restore_media_retained_',dir=ROOT/'targets'));target.rmdir()
    try:
        private=tmp_path/'owned';private.mkdir()
        _,_,paths,_=fixture(private,project_root=ROOT,target_name=target.name)
        with real_server() as origin:
            session=Session(origin,{'root':target,'target':target.name})
            base=session.call('state',migrate_current_definitions=True,media_paths=paths)
            row=session.call('inspect',member_id='main',source_offset=0)
            original=CurrentDefinitions.add_comment
            def pause(current,**kwargs):
                if current.store.project.directory==target:
                    entered.set()
                    if not release.wait(30):raise AssertionError('save gate watchdog')
                return original(current,**kwargs)
            monkeypatch.setattr(CurrentDefinitions,'add_comment',pause)
            with ThreadPoolExecutor(max_workers=1) as pool:
                pending=pool.submit(session.call,'interpret',member_id='main',expected_revision=base['revision'],
                    command_id='comment.edit',context=row['commands']['context'],parameters={'text':'Retained input proof.'},
                    evidence={'reason':'Input proof ownership across eviction.','evidence_refs':[row['locator']['row_key']]})
                try:
                    assert entered.wait(5),'normal save did not reach its retained callback boundary'
                    for n in range(9):
                        directory=tmp_path/str(n);directory.mkdir()
                        project,other,bindings,_=fixture(directory)
                        auth.recover(DiskSet.load(other,project_root=project),bindings)
                    assert not pending.done()
                finally:release.set()
                saved=pending.result(timeout=10)
                assert saved['revision']!=base['revision']
            assert 'Retained input proof.' in str(session.call('inspect',member_id='main',source_offset=0))
    finally:
        release.set();auth.close();shutil.rmtree(target)
