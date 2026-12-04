import json
from pathlib import Path
from types import SimpleNamespace
import pytest
from amiga_reversing.tools import reconstruction_snapshot as s
from amiga_reversing.disasm import c_backend


def fixture(monkeypatch, tmp_path, source=b"ab", fail=False):
    root = tmp_path / "owner"
    root.mkdir()
    (root / "metadata.json").write_text("{}")
    owner = SimpleNamespace(
        root=root,
        revision="r",
        members={
            "main": dict(
                sha256=s.sha(b"ab"),
                size=2,
                analysis={"metadata": {"path": "metadata.json"}},
            )
        },
        manifest={"id": "fixture"},
        package={"manifest": {"files": []}, "sha256": "package"},
    )

    def output(path):
        p = Path(path)
        p.mkdir(exist_ok=False)
        return p

    owner._private_build_output = output
    owner.owner = lambda member: (member, 0)
    monkeypatch.setattr(s.DiskSet, "load", lambda *args, **kwargs: owner)
    monkeypatch.setattr(
        s, "native_backend_identity", lambda root: {"sha256": "backend"}
    )
    monkeypatch.setattr(s, "read_binary_source_bytes", lambda value: source)
    monkeypatch.setattr(s.subprocess, "check_output", lambda *args, **kwargs: "a" * 40)
    events = []

    class Artifact:
        def analysis_payload(self):
            events.append("serialize_existing")
            return {"sections": [{"section_size": 2}]}, {}

    def execute(*args, **kwargs):
        if fail:
            raise ValueError("real gate failed")
        c_backend._PROJECTION_OBSERVER.get()(
            Artifact(), object(), root / "metadata.json", Path.cwd()
        )
        return dict(
            kind="disk_set_build",
            revision="r",
            coverage=dict(
                complete=True, independent_redecode=True, direct_placements=[]
            ),
            media={"disc": dict(whole_file_exact=True, sha256="disc")},
            regeneration={"main": dict(whole_source_package_exact=True)},
            members={"main": dict(native_exact=True, vasm_exact=True)},
            verification=dict(exact=True, receipt_id="receipt", subject_revision="r"),
        )

    monkeypatch.setattr(s, "execute_owner", execute)
    return owner, events


def body():
    return dict(
        operation="verify",
        input_mode="media",
        media_paths={"disc": "private"},
        member_id="main",
        expected_revision="r",
    )


def test_capture_serializes_existing_artifact_and_binds_verified_bundle(
    monkeypatch, tmp_path
):
    owner, events = fixture(monkeypatch, tmp_path)
    (tmp_path / "disc").write_bytes(b"media")
    result, bundle = s.capture_verification(
        owner.root,
        {**body(), "media_paths": {"disc": str(tmp_path / "disc")}},
        tmp_path / "snapshots",
        project_root=Path.cwd(),
    )
    saved = json.loads(bundle.read_text())
    assert saved["accepted"] and saved["revision"] == "r"
    assert events == ["serialize_existing"] and result["verification"]["exact"]
    assert saved["decoded"]["main"]["identity"]["payload_sha256"] == s.sha(b"ab")


def test_wrong_same_size_member_refuses_before_serializing(monkeypatch, tmp_path):
    owner, events = fixture(monkeypatch, tmp_path, source=b"ac")
    with pytest.raises(ValueError, match="uniquely"):
        s.capture_verification(
            owner.root,
            {**body(), "media_paths": {"disc": str(tmp_path / "disc")}},
            tmp_path / "snapshots",
            project_root=Path.cwd(),
        )
    assert not events and not (tmp_path / "snapshots/bundle.json").exists()


def test_failed_gate_leaves_private_unaccepted_status(monkeypatch, tmp_path):
    owner, _ = fixture(monkeypatch, tmp_path, fail=True)
    with pytest.raises(ValueError, match="real gate failed"):
        s.capture_verification(
            owner.root,
            {**body(), "media_paths": {"disc": str(tmp_path / "disc")}},
            tmp_path / "snapshots",
            project_root=Path.cwd(),
        )
    assert (
        json.loads((tmp_path / "snapshots/status.json").read_text())["accepted"]
        is False
    )
    assert not (tmp_path / "snapshots/bundle.json").exists()


def test_member_mode_and_stale_revision_cannot_become_full_media_report(
    monkeypatch, tmp_path
):
    with pytest.raises(ValueError, match="full-media"):
        s.capture_verification(
            "unused", {**body(), "input_mode": "member"}, tmp_path / "snapshots"
        )
    owner, _ = fixture(monkeypatch, tmp_path)
    with pytest.raises(ValueError, match="stale"):
        s.capture_verification(
            owner.root,
            {**body(), "expected_revision": "old"},
            tmp_path / "snapshots",
            project_root=Path.cwd(),
        )
    assert not (tmp_path / "snapshots").exists()
