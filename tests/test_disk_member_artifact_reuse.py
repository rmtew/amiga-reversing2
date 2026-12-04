"""Resident borrowing never replaces authentication or candidate proof."""

import pytest

from amiga_reversing.disasm import c_backend, server
from amiga_reversing.disasm.listing_projection import ListingProjectionService
from tests.test_disk_set_member_inputs import member_fixture
from tests.test_disk_set_state import request


def counted_fixture(tmp_path, monkeypatch):
    service = ListingProjectionService()
    monkeypatch.setattr(server, "_LISTING_PROJECTION_SERVICE", service)
    built = []
    original = c_backend.build_listing_artifact_profile_from_binary_source

    def build(*a, **kw):
        result = original(*a, **kw)
        built.append(result[2])
        return result

    monkeypatch.setattr(
        c_backend, "build_listing_artifact_profile_from_binary_source", build
    )
    fixture = member_fixture(tmp_path, monkeypatch)
    return fixture, service, built


def test_inspection_edit_reuses_only_preimage_and_invalidates(tmp_path, monkeypatch):
    (_, target, _, call, _), service, built = counted_fixture(tmp_path, monkeypatch)
    try:
        first = call("inspect", source_offset=0)
        assert not first["workflow_profile"]["pre_edit_analysis"][0]["reused"]
        second = call("inspect", source_offset=0)
        assert second["workflow_profile"]["pre_edit_analysis"][0]["reused"]
        assert len(built) == 1
        from amiga_reversing.disasm import disk_set_state

        packages = disk_set_state._member_packages
        candidate_checks = []

        def checked_candidate(*a, **kw):
            assert service.debug_state()["artifact_projects"] == []
            candidate_checks.append(True)
            return packages(*a, **kw)

        monkeypatch.setattr(disk_set_state, "_member_packages", checked_candidate)
        edited = call("interpret", **request(second))
        assert candidate_checks
        assert edited["workflow_profile"]["preimage_released_before_candidate"]
        assert edited["workflow_profile"]["pre_edit_analysis"][0]["reused"]
        assert edited["verification"]["member_sources_exact"]
        assert edited["verification"]["media_exact"] is None
        assert edited["workflow_profile"]["candidate_projection_seconds"] > 0
        assert edited["workflow_profile"]["candidate_assembly_seconds"] > 0
        assert service.debug_state()["artifact_projects"] == []
        after = call("inspect", source_offset=0)
        assert not after["workflow_profile"]["pre_edit_analysis"][0]["reused"]
        with pytest.raises(ValueError, match="stale_revision"):
            call("interpret", **request(first))
        assert service.debug_state()["artifact_projects"] == []
    finally:
        service.reset()


@pytest.mark.parametrize("change", ["wrong_bytes", "missing", "backend", "renderer"])
def test_reuse_reauthenticates_and_checks_implementation(tmp_path, monkeypatch, change):
    (_, _, member, call, _), service, built = counted_fixture(tmp_path, monkeypatch)
    try:
        call("inspect", source_offset=0)
        if change == "wrong_bytes":
            b = bytearray(member.read_bytes())
            b[0] ^= 1
            member.write_bytes(b)
        elif change == "missing":
            member.unlink()
        elif change == "backend":

            def stale(*a, **kw):
                raise c_backend.NativeBackendStale("backend changed")

            monkeypatch.setattr(c_backend, "native_backend_identity", stale)
        else:
            from amiga_reversing.disasm import reproduction

            monkeypatch.setattr(
                reproduction,
                "source_renderer_tool_stamps",
                lambda root: {"changed": "yes"},
            )
        if change == "renderer":
            result = call("inspect", source_offset=0)
            assert not result["workflow_profile"]["pre_edit_analysis"][0]["reused"]
            assert len(built) == 2
        else:
            with pytest.raises((ValueError, c_backend.NativeBackendStale)):
                call("inspect", source_offset=0)
            assert len(built) == 1
    finally:
        service.reset()


def test_member_alias_is_separate_and_edit_releases_whole_owner(tmp_path, monkeypatch):
    (_, _, _, call, _), service, built = counted_fixture(tmp_path, monkeypatch)
    try:
        first = call("inspect", source_offset=0)
        child = call("inspect", member_id="return_view", source_offset=0)
        assert not child["workflow_profile"]["pre_edit_analysis"][0]["reused"]
        assert len(built) == 2
        assert len(service.debug_state()["artifact_projects"]) == 2
        call("interpret", **request(first))
        assert service.debug_state()["artifact_projects"] == []
    finally:
        service.reset()


def test_external_metadata_tamper_refused_before_cached_read(tmp_path, monkeypatch):
    (_, target, _, call, _), service, built = counted_fixture(tmp_path, monkeypatch)
    try:
        call("inspect", source_offset=0)
        path = target / "analysis/main.json"
        path.write_bytes(path.read_bytes() + b" ")
        with pytest.raises(ValueError, match="hash|identity|digest"):
            call("inspect", source_offset=0)
        assert len(built) == 1
    finally:
        service.reset()


def test_identity_changes_cannot_borrow_old_artifact(tmp_path, monkeypatch):
    import copy

    from amiga_reversing.disasm.disk_member_artifacts import (
        member_artifact_scope,
        prepare_member_artifact,
    )
    from amiga_reversing.disasm.disk_set import DiskSet
    from amiga_reversing.disasm.target_history import target_lock

    (project, target, member, _, _), service, _ = counted_fixture(tmp_path, monkeypatch)
    base = DiskSet.load(target, project_root=project)
    values = base.analysis_values(
        "main", {"input_mode": "member", "member_paths": {"main": str(member)}}
    )
    source, metadata = base._analysis_input("main", values)

    class Artifact:
        closed = False

        def summary_payload(self):
            return {}, {}

        def close(self):
            self.closed = True

    made = []

    def build():
        artifact = Artifact()
        made.append(artifact)
        return artifact

    try:
        with (
            target_lock(target),
            member_artifact_scope(service, target, {"operation": "inspect"}),
        ):
            for mutation in [
                None,
                "revision",
                "package",
                "context",
                "metadata",
                "root",
            ]:
                owner = copy.deepcopy(base)
                if mutation == "revision":
                    owner.manifest["title"] = "different revision"
                if mutation == "package":
                    owner.package["sha256"] = "different package"
                if mutation == "context":
                    owner.members["main"]["context"]["load_address"] += 2
                if mutation == "metadata":
                    metadata.write_bytes(metadata.read_bytes() + b" ")
                if mutation == "root":
                    owner.root = tmp_path / "different-root"
                borrowed = prepare_member_artifact(
                    owner, "main", source, metadata, build, authenticated_seconds=0
                )
                borrowed.close()
                assert not made[-1].closed
            assert len(made) == 6
            assert all(
                a.closed for a in made[:-2]
            )  # Last root has independent ownership.
    finally:
        service.reset()
    assert all(a.closed for a in made)
