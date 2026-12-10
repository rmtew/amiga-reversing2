"""Indexed owner metadata: normal publication and explicit old-input limits."""

import copy
import json
from pathlib import Path

import pytest

from amiga_reversing.tools import (
    definition_checkpoint as dc,
    definition_components as cc,
)
from amiga_reversing.tools.definition_project_index import OwnerIndex
from tests.restore_workflow.fixture import ROOT, real_server, fresh_server
from tests.restore_workflow.persistent_session import fixture_case
from tests.restore_workflow.run import Session
from tests.restore_workflow.cases import OperationRefusal
from tests.test_restore_shared_comment_writer import edit, request


def owner(f, disk, route):
    from amiga_reversing.disasm import (
        restoration_current as raw,
        restoration_current_disk as disks,
    )

    if not disk:
        return raw.open_current(f["root"], project_root=ROOT), None
    project, values, _ = disks._open(f["root"], route, ROOT)
    return project.open_owner(
        "main", project.plan._member_source("main", values).path
    ), project


@pytest.mark.parametrize(
    "keys",
    [
        [],
        [""],
        ["a", "ab", "ac", "b", "c"],
        ["\0", "a\0", "é", "雪", "🌍"],
        [f"00000000:{n:08x}" for n in range(0, 1024, 7)],
    ],
)
def test_shared_index_floor_matches_order_and_bounds(tmp_path, keys):
    values = {key: {"ordinal": n} for n, key in enumerate(keys)}
    index = OwnerIndex.create(tmp_path, values)
    for key in ["", "\0", "a", "a\0", "aa", "ab", "ad", "z", "é", "雪", "🌍", "🌎"] + [
        f"00000000:{n:08x}" for n in range(0, 1030, 3)
    ]:
        preceding = [k for k in keys if k <= key]
        expected = max(preceding) if preceding else None
        assert index.floor(key) == (
            (expected, values[expected]) if expected is not None else None
        )


@pytest.mark.parametrize("disk", [False, True])
@pytest.mark.parametrize("kind", ["group", "chunks"])
@pytest.mark.parametrize("during_commit", [False, True])
def test_normal_save_refuses_corrupt_referenced_metadata(
    tmp_path, disk, kind, during_commit
):
    from unittest.mock import patch

    with fixture_case(tmp_path, disk) as (f, route), real_server() as origin:
        c = Session(origin, f)
        c.call("state", migrate_current_definitions=True, **route)
        edit(c, route, 6, "Existing boundary.")
        body = request(c, route, 6, "Must not publish.")
        current, project = owner(f, disk, route)
        base = c.call("state", **route)["revision"]
        descriptor = (
            current.manifest["groups"].index["source_selections"]
            if kind == "group"
            else current.manifest["groups"]["source_selections"]["chunks"].descriptor
        )
        path = current.store.root / "objects" / (descriptor["sha256"] + ".json")
        original = path.read_bytes()

        def corrupt():
            path.chmod(0o600)
            path.write_bytes(b"{}")

        real = cc.ScopedComponentUpdate.commit

        def commit(prepared):
            corrupt()
            return real(prepared)

        try:
            if not during_commit:
                corrupt()
            with patch.object(
                cc.ScopedComponentUpdate, "commit", commit if during_commit else real
            ):
                with pytest.raises(
                    OperationRefusal, match="identity|component|changed"
                ):
                    c.call("interpret", **body)
            assert current.store.resolve_head() == current.revision
        finally:
            path.write_bytes(original)
            path.chmod(0o400)
        assert c.call("state", **route)["revision"] == base
        with fresh_server() as (fresh, _):
            r = Session(fresh, f)
            assert "Existing boundary." in str(
                r.call("inspect", source_offset=6, **route)
            )
            assert "Must not publish." not in str(
                r.call("inspect", source_offset=6, **route)
            )


def legacy_root(current):
    # A full old manifest fixture, not an old writer. Payload component bytes
    # are unchanged; this creates the exact former read-only encoding.
    old = copy.deepcopy(current.manifest)
    old["schema"] = cc.LEGACY_SCHEMA
    old = dc.seal(old)
    path = current.store.path(old["revision"])
    encoded = dc.canonical(old)
    if path.exists():
        assert path.read_bytes() == encoded, "historical fixture identity collision"
    else:
        path.write_bytes(encoded)
        path.chmod(0o400)
    return old


@pytest.mark.parametrize("disk", [False, True])
def test_normal_old_inline_owner_read_migrate_save_inverse(tmp_path, disk):
    with fixture_case(tmp_path, disk) as (f, route), real_server() as origin:
        c = Session(origin, f)
        c.call("state", migrate_current_definitions=True, **route)
        edit(c, route, 6, "Old source remains readable.")
        package = c.call("export", binary_assets=True)["package"]
        current, project = owner(f, disk, route)
        old = legacy_root(current)
        if not disk:
            (current.store.root / "HEAD").write_text(old["revision"] + "\n")
        else:
            from amiga_reversing.disasm import restoration_current_disk as disks

            project, values, _ = disks._open(f["root"], route, ROOT)
            original_owners = dict(project.manifest["owners"])
            owners = project.manifest["owners"]
            for name in original_owners:
                source = project.plan._member_source(name, values)
                archived = legacy_root(project.open_owner(name, source.path))
                owners = owners.with_value(name, archived["revision"])
            with project.store._lock(exclusive=True):
                cc._publish(
                    project.store, {**project.record, "owners": owners.descriptor}
                )
        with fresh_server() as (fresh, counts):
            r = Session(fresh, f)
            prior = r.call("state", **route)["revision"]
            assert "Old source remains readable." in str(
                r.call("inspect", source_offset=6, **route)
            )
            assert r.call("export", binary_assets=True)["package"] == package
            with pytest.raises(OperationRefusal, match="migration"):
                edit(r, route, 6, "Refuse silent encoding migration.")
            assert r.call("state", **route)["revision"] == prior
            with pytest.raises(OperationRefusal, match="stale"):
                r.call(
                    "state",
                    migrate_current_definitions=True,
                    expected_revision="0" * 64,
                    **route,
                )
            # The one-time encoding transition must not rediscover the game or
            # replay a journal. Its explicit full metadata cost is not a save.
            migration_route = {k: v for k, v in route.items() if k != "member_id"}
            migrated = r.call(
                "state",
                migrate_current_definitions=True,
                expected_revision=prior,
                **migration_route,
            )
            assert migrated["admission"]["one_time_history_read"] is False
            if disk:
                assert migrated["admission"]["migrated_owners"] == sorted(
                    original_owners
                )
                restored_project, _, _ = disks._open(f["root"], route, ROOT)
                assert dict(restored_project.manifest["owners"]) == original_owners
            base = migrated["revision"]
            assert base != prior
            assert r.call("export", binary_assets=True)["package"] == package
            saved = edit(r, route, 6, "New shared indexed writer.")
        assert counts and all(v == 0 for v in counts.values()), counts
        with fresh_server() as (fresh, _):
            r = Session(fresh, f)
            assert "New shared indexed writer." in str(
                r.call("inspect", source_offset=6, **route)
            )
            result = r.call(
                "rollback",
                expected_revision=saved["revision"],
                action_id=saved["action"]["action_id"],
                **route,
            )
            assert (
                result["revision"] == base
                and r.call("export", binary_assets=True)["package"] == package
            )


def test_source_predecessor_requires_disjoint_page_extents(tmp_path):
    from amiga_reversing.tools.definition_group_index import MetadataMap

    group = cc._group(
        tmp_path,
        ["source_selections"],
        [
            {"section_index": 0, "source_offset": 0, "source_size": 6},
            {"section_index": 0, "source_offset": 4, "source_size": 2},
        ],
    )
    with pytest.raises(ValueError, match="overlapping source ranges"):
        MetadataMap.create(tmp_path, {"source_selections": group}, groups=True)


def test_project_metadata_migration_interruption_never_publishes_partial_owners(
    tmp_path,
):
    from unittest.mock import patch
    from amiga_reversing.tools import definition_projects as projects

    with fixture_case(tmp_path, True) as (f, route), real_server() as origin:
        c = Session(origin, f)
        c.call("state", migrate_current_definitions=True, **route)
        package = c.call("export", binary_assets=True)["package"]
        current, project = owner(f, True, route)
        old = legacy_root(current)
        owners = project.manifest["owners"].with_value("main", old["revision"])
        with project.store._lock(exclusive=True):
            cc._publish(project.store, {**project.record, "owners": owners.descriptor})
        prior = c.call("state", **route)["revision"]
        publish = projects._publish
        staged = []

        def interrupted(store, manifest, **kwargs):
            result = publish(store, manifest, **kwargs)
            if isinstance(store, projects.AdmissionOwnerStore):
                staged.append(result["revision"])
                raise OSError("injected metadata migration interruption")
            return result

        migration_route = {k: v for k, v in route.items() if k != "member_id"}
        with patch.object(projects, "_publish", interrupted):
            with pytest.raises(
                OperationRefusal, match="injected metadata migration interruption"
            ):
                c.call(
                    "state",
                    migrate_current_definitions=True,
                    expected_revision=prior,
                    **migration_route,
                )
        assert staged
        assert c.call("state", **route)["revision"] == prior
        assert c.call("export", binary_assets=True)["package"] == package
        # Staged orphan objects can be authenticated and reused on explicit
        # retry; they are never a partially current owner/project revision.
        result = c.call(
            "state",
            migrate_current_definitions=True,
            expected_revision=prior,
            **migration_route,
        )
        assert result["revision"] != prior
        assert c.call("export", binary_assets=True)["package"] == package


def test_direct_component_writer_rechecks_consumed_index_without_request_frame(
    tmp_path,
):
    from tests.test_definition_components import current as fixture_function

    # Use the existing public-byte component fixture without a server frame.
    original, document, state = fixture_function.__wrapped__(tmp_path)
    from amiga_reversing.tools import definition_resources

    assert definition_resources.current() is None
    descriptor = state.manifest["groups"]["source_selections"]["chunks"].descriptor
    path = state.store.root / "objects" / (descriptor["sha256"] + ".json")
    raw = path.read_bytes()

    def corrupt(stage):
        if stage == "objects_durable":
            path.chmod(0o600)
            path.write_bytes(b"{}")

    try:
        with pytest.raises(ValueError, match="identity|component"):
            state.replace_comment(
                offset=0,
                text="Must refuse changed metadata.",
                expected_revision=state.revision,
                fault=corrupt,
            )
        assert state.store.resolve_head() == state.revision
    finally:
        path.write_bytes(raw)
        path.chmod(0o400)
