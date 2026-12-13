"""Normal saves must stage immutable metadata before taking the writer lock."""

import concurrent.futures
import json
import threading
import time
from unittest.mock import patch

import pytest

from amiga_reversing.tools.definition_group_index import MetadataMap
from tests.restore_workflow.cases import OperationRefusal
from tests.restore_workflow.fixture import real_server, fresh_server
from tests.restore_workflow.persistent_session import fixture_case
from tests.restore_workflow.run import Session
from tests.restore_workflow.scope import measured, set_phase
from tests.test_restore_shared_comment_writer import edit, request


@pytest.mark.parametrize("disk", [False, True])
def test_normal_metadata_syncs_are_staged_and_reused(tmp_path, disk):
    with (
        fixture_case(tmp_path, disk, extra_code=64) as (f, route),
        real_server() as origin,
    ):
        c = Session(origin, f)
        c.call("state", migrate_current_definitions=True, **route)
        first = edit(c, route, 6, "Initial durable owner.")
        package = c.call("export", binary_assets=True)["package"]
        body = request(c, route, 6, "New immutable path.")
        with measured() as work:
            set_phase("new")
            began = time.perf_counter()
            saved = c.call("interpret", **body)
            seconds = time.perf_counter() - began
            set_phase("held_old_reader")
            assert (
                c.call("export", revision=first["revision"], binary_assets=True)[
                    "package"
                ]
                == package
            )
            set_phase("inverse")
            reset = c.call(
                "rollback",
                expected_revision=saved["revision"],
                action_id=saved["action"]["action_id"],
                **route,
            )
        assert saved["commit_profile"]["immutable_staging_attempts"] == 1
        assert reset["revision"] == first["revision"]
        with fresh_server() as (fresh, _):
            r = Session(fresh, f)
            assert r.call("export", binary_assets=True)["package"] == package
            assert "Initial durable owner." in str(
                r.call("inspect", source_offset=6, **route)
            )
        new = work["new:interpret"]
        inverse = work["inverse:rollback"]
        print(
            json.dumps(
                {
                    "disk": disk,
                    "seconds": seconds,
                    "new": {k: v for k, v in new.items() if k != "object_hashes"},
                    "inverse": {
                        k: v for k, v in inverse.items() if k != "object_hashes"
                    },
                },
                sort_keys=True,
            )
        )
        assert new.get("index_objects_created",0)+new.get('primary_index_records_created',0)>=17, 'fixture did not construct genuine new indexed metadata'
        if new.get('primary_record_sets_created',0):
            assert new['filesystem_file_syncs']>=new['primary_record_sets_created']+2, 'data/root/HEAD durability observation missing'
        else:
            assert new.get('index_file_syncs',0)>=17, 'legacy durability observation missing'
            assert new.get('immutable_objects_created',0)>=18, 'legacy object-write instrumentation absent'
            assert new['filesystem_file_syncs']>new['index_file_syncs'], 'root/HEAD barriers missing'
        assert new.get("filesystem_directory_syncs", 0) > 0, (
            "directory barriers missing"
        )
        assert new.get("index_file_syncs_under_lock", 0) <= (5 if disk else 0)
        assert new.get("index_objects_created_under_lock", 0) <= (5 if disk else 0)
        assert inverse.get("index_objects_created", 0) == 0, (
            "exact inverse rewrote immutable objects"
        )
        assert inverse.get("index_file_syncs", 0) == 0, (
            "unchanged immutable files were resynced as new"
        )


@pytest.mark.parametrize("disk", [False, True])
@pytest.mark.parametrize("overlap", [False, True])
def test_foreground_save_finishes_while_metadata_staging_is_held(
    tmp_path, disk, overlap
):
    with fixture_case(tmp_path, disk) as (f, route), real_server() as origin:
        c = Session(origin, f)
        c.call("state", migrate_current_definitions=True, **route)
        edit(c, route, 6, "Original source.")
        body = request(c, route, 6, "Held immutable stage.")
        entered, release, foreground_done = (
            threading.Event(),
            threading.Event(),
            threading.Event(),
        )
        real = MetadataMap.changed
        claimed = []

        def held(mapping, values, removed=()):
            result = real(mapping, values, removed)
            if not claimed:
                claimed.append(threading.get_ident())
                entered.set()
                assert release.wait(15), "stage release watchdog"
            return result

        def foreground():
            try:
                return edit(c, route, 6 if overlap else 12, "Independent foreground.")
            finally:
                foreground_done.set()

        with (
            patch.object(MetadataMap, "changed", held),
            concurrent.futures.ThreadPoolExecutor() as pool,
        ):
            pending = pool.submit(c.call, "interpret", **body)
            assert entered.wait(5), "real metadata staging not reached"
            other = pool.submit(foreground)
            try:
                assert foreground_done.wait(5), (
                    "foreground waits on immutable staging writer lock"
                )
                foreground_result = other.result(timeout=1)
            finally:
                release.set()
            if overlap:
                with pytest.raises(OperationRefusal, match="stale|conflict"):
                    pending.result(timeout=15)
            else:
                result = pending.result(timeout=15)
                assert result["commit_profile"]["reconciled_components"] == 1
                assert result["commit_profile"]["immutable_staging_attempts"] == 2
                assert result["commit_profile"]["superseded_immutable_stages"] == 1
        with fresh_server() as (fresh, _):
            r = Session(fresh, f)
            assert "Independent foreground." in str(
                r.call("inspect", source_offset=6 if overlap else 12, **route)
            )
            assert (
                "Held immutable stage."
                in str(r.call("inspect", source_offset=6, **route))
            ) is (not overlap)


@pytest.mark.parametrize("disk", [False, True])
@pytest.mark.parametrize("loss_kind", ["file_contents", "object_names"])
def test_normal_reopen_detects_simulated_unsynced_child_loss(tmp_path, disk, loss_kind):
    import os
    import stat
    from pathlib import Path

    outcomes = []
    for omit_child_sync in (False, True):
        folder = tmp_path / str(omit_child_sync)
        folder.mkdir()
        with fixture_case(folder, disk) as (f, route), real_server() as origin:
            c = Session(origin, f)
            c.call("state", migrate_current_definitions=True, **route)
            edit(c, route, 6, "Before simulated crash.")
            body = request(c, route, 6, "After simulated crash.")
            real_sync, real_replace, real_link = os.fsync, os.replace, os.link
            synced = set()
            unsynced = []
            skipped = []
            head_events = []
            children = []
            durable_names = set()

            def sync(fd):
                info = os.fstat(fd)
                path = Path(os.readlink("/proc/self/fd/" + str(fd)))
                child = not stat.S_ISDIR(info.st_mode) and path.parent.name in ("objects","record-sets")
                name_barrier = stat.S_ISDIR(info.st_mode) and path.name in ("objects","record-sets")
                selected = child if loss_kind == "file_contents" else name_barrier
                if selected and omit_child_sync and (loss_kind == "object_names" or not skipped):
                    skipped.append((info.st_dev, info.st_ino))
                    return
                result = real_sync(fd)
                if child:
                    synced.add((info.st_dev, info.st_ino))
                if name_barrier:
                    durable_names.update(p for p in children if p.parent == path)
                return result

            def replace(source, destination, *args, **kwargs):
                path = Path(destination)
                if path.parent.name in ("objects","record-sets"):
                    info = Path(source).stat()
                    children.append(path)
                    if (info.st_dev, info.st_ino) not in synced:
                        unsynced.append(path)
                result = real_replace(source, destination, *args, **kwargs)
                if path.name == "HEAD":
                    head_events.append(path)
                    # Simulate loss of unsynced child contents, not merely a
                    # raised exception between canonical owner updates. A
                    # broken barrier must fail the normal fresh-read oracle.
                    if loss_kind == "object_names":
                        unsynced[:] = [p for p in children if p not in durable_names]
                    for child in unsynced:
                        if loss_kind == "object_names": child.unlink(missing_ok=True)
                        else:
                            child.chmod(0o600)
                            child.write_bytes(b"")
                    raise OSError("simulated post-publication power loss")
                return result

            def link(source,destination,*args,**kwargs):
                path=Path(destination);info=Path(source).stat()
                result=real_link(source,destination,*args,**kwargs)
                if path.parent.name=='record-sets':
                    children.append(path)
                    if (info.st_dev,info.st_ino) not in synced:unsynced.append(path)
                return result
            with patch.object(os, "fsync", sync), patch.object(os, "replace", replace), patch.object(os,'link',link):
                with pytest.raises(OperationRefusal):
                    c.call("interpret", **body)
            assert head_events and children, (
                "did not cross an actual HEAD/child-write boundary"
            )
            complete = False
            with fresh_server() as (fresh, _):
                r = Session(fresh, f)
                try:
                    row = r.call("inspect", source_offset=6, **route)
                    complete = "After simulated crash." in str(row)
                except OperationRefusal:
                    pass
            outcomes.append(
                {
                    "omitted": omit_child_sync,
                    "loss_kind": loss_kind,
                    "complete": complete,
                    "lost": len(unsynced),
                }
            )
    assert outcomes[0]["complete"] and outcomes[0]["lost"] == 0, outcomes
    assert not outcomes[1]["complete"] and outcomes[1]["lost"] > 0, outcomes


@pytest.mark.parametrize("disk", [False, True])
def test_failed_child_name_barrier_cannot_publish_and_retry_rechecks_orphans(tmp_path,disk):
    from amiga_reversing.tools import definition_components as cc
    with fixture_case(tmp_path,disk) as (f,route),real_server() as origin:
        c=Session(origin,f);c.call("state",migrate_current_definitions=True,**route)
        edit(c,route,6,"Before interrupted name phase.")
        base=c.call("state")["revision"];body=request(c,route,6,"After retrying orphan names.")
        real=cc._fsync_directory;attempts=[]
        def fail(path):
            if path.name in ("objects","record-sets"):
                attempts.append(str(path));raise OSError("intentional child-name durability failure")
            return real(path)
        with patch.object(cc,"_fsync_directory",fail):
            with pytest.raises(OperationRefusal,match="durability failure"):
                c.call("interpret",**body)
        assert attempts and c.call("state")["revision"]==base
        with fresh_server() as (fresh,_):
            r=Session(fresh,f)
            assert r.call("state")["revision"]==base
            assert "Before interrupted name phase." in str(r.call("inspect",source_offset=6,**route))
        result=c.call("interpret",**body)
        assert "After retrying orphan names." in str(c.call("inspect",source_offset=6,expected_revision=result["revision"],**route))
        assert c.call("rollback",expected_revision=result["revision"],action_id=result["action"]["action_id"],**route)["revision"]==base


def test_parent_root_drains_its_own_names_inside_different_owner_scope(tmp_path,monkeypatch):
    """A nested different-owner builder cannot hide the parent's pending names."""
    from amiga_reversing.tools import definition_components as cc
    a,b=tmp_path/'a',tmp_path/'b';a.mkdir();b.mkdir();synced=[]
    real=cc._fsync_directory
    def seen(path):synced.append(path);return real(path)
    monkeypatch.setattr(cc,'_fsync_directory',seen)
    with cc.object_access(a):
        cc._put(a,{'owned':'a'})
        with cc.object_access(b):
            cc._put(b,{'owned':'b'})
            assert not synced
            with cc.object_access(a):
                cc._put(a,{'owned':'a-again'})
                cc._flush_object_names(a)
                assert synced==[a/'objects'],'different-owner scope hid pending parent names'
        assert synced==[a/'objects',b/'objects']
    assert synced==[a/'objects',b/'objects'],'scope exit repeated paid durability debt'
