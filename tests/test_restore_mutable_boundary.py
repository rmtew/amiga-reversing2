"""Normal mutable authority: published snapshots, not unlocked input trust.

The gate is the real final authentication inside the existing exclusive writer.
Timeouts are deadlock watchdogs, never the latency budget or overlap trigger.
"""
import contextlib
import json
import shutil
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from pathlib import Path
from unittest.mock import patch

import pytest

from amiga_reversing.tools import definition_resources as resources
from amiga_reversing.tools.definition_revisions import RevisionStore
from amiga_reversing.disasm.authenticated_media import MediaProof,PortableProof
from tests.restore_workflow.cases import OperationRefusal, source
from tests.restore_workflow.fixture import ROOT, project_fixture, real_server, fresh_server
from tests.restore_workflow.run import Session
from tests.restore_workflow.scope import measured, set_phase


@contextlib.contextmanager
def owner(tmp_path,disk):
    if not disk:
        with project_fixture() as fixture:yield fixture,{}
        return
    from tests.test_disk_set import fixture
    root=Path(tempfile.mkdtemp(prefix='mutable_boundary_',dir=ROOT/'targets'));root.rmdir()
    _,root,paths,_=fixture(tmp_path,project_root=ROOT,target_name=root.name)
    try:yield {'root':root,'target':root.name},{'media_paths':paths,'member_id':'main'}
    finally:shutil.rmtree(root)


def edit(c,row,text,route):
    return c.call('interpret',expected_revision=row['revision'],command_id='comment.edit',
        context=row['commands']['context'],parameters={'text':text},
        evidence={'reason':'Published mutable snapshot control.','evidence_refs':[row['locator']['row_key']]},**route)


@pytest.mark.parametrize('disk',[False,True])
def test_published_read_progresses_during_mutable_writer_authentication(tmp_path,disk):
    with owner(tmp_path,disk) as (fixture,route), real_server() as origin:
        c=Session(origin,fixture)
        c.call('state',migrate_current_definitions=True,**route)
        row=c.call('inspect',source_offset=0,**route);old=row['revision']
        entered,released=threading.Event(),threading.Event()
        original=resources.before_publish
        def gated():
            entered.set()
            if not released.wait(15):raise AssertionError('writer gate watchdog')
            original() # Keep the full real authentication, after release.
        completed=False;observed=None
        with measured() as work, patch.object(resources,'before_publish',gated), ThreadPoolExecutor(max_workers=3) as workers:
            set_phase('mutable_overlap')
            saving=workers.submit(edit,c,row,'A fully durable accepted annotation.',route)
            try:
                assert entered.wait(15),'writer never reached final authentication'
                assert not saving.done(),'gate did not hold actual durable completion'
                reading=workers.submit(c.call,'inspect',source_offset=0,**route)
                try:observed=reading.result(timeout=2);completed=True
                except TimeoutError:pass
                competing=workers.submit(edit,c,row,'A stale competing annotation.',route)
            finally:released.set()
            saved=saving.result(timeout=20)
            if not completed:reading.result(timeout=20)
            with pytest.raises(OperationRefusal,match='stale|conflict'):
                competing.result(timeout=20)
        assert saved['revision']!=old
        with fresh_server() as (new_origin,_):
            fresh=Session(new_origin,fixture)
            latest=fresh.call('inspect',source_offset=0,**route)
            assert latest['revision']==saved['revision']
            retried=edit(fresh,latest,'Explicit refreshed annotation.',route)
            assert retried['revision']!=saved['revision']
        print(json.dumps({'disk':disk,'foreground_finished_before_writer_release':completed,'stale_competitor_refused_and_refresh_succeeded':True,
            'work':{k:{n:v for n,v in row.items() if n!='object_hashes'} for k,row in work.items()},'request_seconds':[{'operation':r['operation'],'seconds':r['seconds']} for r in c.requests]},sort_keys=True))
        assert completed,'published browse waited on unrelated exclusive authentication work'
        assert observed['revision']==old,'reader saw staged or partially published definitions'


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('failure',['mutation','interruption'])
def test_mutable_failed_publication_keeps_prior_head_and_reopens(tmp_path,disk,failure):
    with owner(tmp_path,disk) as (fixture,route), real_server() as origin:
        c=Session(origin,fixture);old=c.call('state',migrate_current_definitions=True,**route)['revision']
        row=c.call('inspect',source_offset=0,**route)
        path=Path(route['media_paths']['dos']) if disk else fixture['original']
        raw=path.read_bytes();entered,released=threading.Event(),threading.Event();original=resources.before_publish
        def gated():
            entered.set()
            if not released.wait(15):raise AssertionError('writer gate watchdog')
            if failure=='interruption':raise OSError('simulated interruption before HEAD replacement')
            original()
        head=fixture['root']/'.restore-current/HEAD'
        # Disk media's final check precedes tool/file validation. Gate the
        # actual media check, not the later check-to-HEAD interval (which
        # cannot promise atomic currency against an external file writer).
        local=threading.local();lock=RevisionStore._lock
        @contextlib.contextmanager
        def tracked(store,*,exclusive):
            with lock(store,exclusive=exclusive):
                old=getattr(local,'exclusive',False);local.exclusive=old or exclusive
                try:yield
                finally:local.exclusive=old
        def media_gate(check):
            def checked(proof):
                if disk and failure=='mutation' and getattr(local,'exclusive',False):
                    entered.set()
                    if not released.wait(15):raise AssertionError('media check gate watchdog')
                return check(proof)
            return checked
        with patch.object(resources,'before_publish',gated),patch.object(RevisionStore,'_lock',tracked), \
             patch.object(MediaProof,'check',media_gate(MediaProof.check)), \
             patch.object(PortableProof,'check',media_gate(PortableProof.check)),ThreadPoolExecutor(max_workers=1) as worker:
            pending=worker.submit(edit,c,row,'Must not publish.',route)
            try:
                assert entered.wait(15)
                if failure=='mutation':
                    path.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
                assert head.read_text().strip()==old
            finally:released.set()
            with pytest.raises(OperationRefusal):pending.result(timeout=20)
            assert head.read_text().strip()==old
        path.write_bytes(raw)
        with fresh_server() as (new_origin,_):
            fresh=Session(new_origin,fixture)
            assert fresh.call('inspect',source_offset=0,**route)['revision']==old
