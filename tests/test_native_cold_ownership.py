"""Concurrent normal cold open and revision-held native ownership controls."""

import shutil
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from tests.restore_workflow.fixture import ROOT, fresh_server, real_server
from tests.restore_workflow.run import Session
from tests.test_disk_set import fixture


def test_two_real_cold_requests_share_canonical_execution_image(tmp_path):
    roots = []
    try:
        sessions = []
        with real_server() as origin:
            for n in range(2):
                private = tmp_path / str(n)
                private.mkdir()
                root = Path(
                    tempfile.mkdtemp(
                        prefix="restore_native_race_", dir=ROOT / "targets"
                    )
                )
                root.rmdir()
                roots.append(root)
                _, root, paths, _ = fixture(
                    private, project_root=ROOT, target_name=root.name
                )
                c = Session(origin, {"root": root, "target": root.name})
                base = c.call(
                    "state", migrate_current_definitions=True, media_paths=paths
                )["revision"]
                pin = c.call(
                    "state",
                    input_authority="sealed_media_tool_v1",
                    expected_revision=base,
                )
                sessions.append(({**c.fixture, "media_paths": paths}, pin))
        control = {}
        with fresh_server(scope_control=control) as (origin, stats):
            resource = control["resource"]
            resource("native_cold_arm")
            with ThreadPoolExecutor(max_workers=2) as pool:
                pending = [
                    pool.submit(
                        Session(origin, f).call,
                        "inspect",
                        member_id="main",
                        source_offset=0,
                    )
                    for f, _ in sessions
                ]
                try:
                    gated = resource("native_cold_wait")
                    assert (
                        gated["unique_candidate_bytes"]
                        == 2 * sessions[0][1]["tool_authority"]["size"]
                    )
                finally:
                    resource("native_cold_release")
                results = []
                errors = []
                for future in pending:
                    try:
                        results.append(future.result(timeout=30))
                    except Exception as error:
                        errors.append(str(error))
            owned = resource("native_cold_finish")
            assert not errors, errors
            assert len(results) == 2 and all(
                r["instructions"]["items"][0]["bytes"] == "7007" for r in results
            )
            assert owned["unique_fds"] == owned["unique_handles"] == 1
            assert (
                owned["unique_owned_bytes"] == sessions[0][1]["tool_authority"]["size"]
            )
            assert sum(c["alive"] for c in owned["candidates"]) == 1
            assert (
                owned["observed_native_images"] == 1
                and owned["observed_native_bytes"] == owned["unique_owned_bytes"]
            )
            assert len(owned["closed_handles"]) == 1
            assert owned["closed_handles"][0] in {
                c["handle"] for c in owned["candidates"] if not c["alive"]
            }
            from amiga_reversing.disasm.source_package import validate_source_package

            f, pin = sessions[0]
            c = Session(origin, f)
            before = validate_source_package(
                c.call("export", revision=pin["revision"])["package"]
            )
            held = resource(
                "hold",
                directory=str(f["root"]),
                media_paths=f["media_paths"],
                project_root=str(ROOT),
                revision=pin["revision"],
            )
            old_images = resource("native_images")
            assert (
                len(old_images["frame_leases"]) == 1
                and old_images["frame_leases"][0]["pinned"] is True
            )
            row = c.call("inspect", member_id="main", source_offset=0)
            saved = c.call(
                "interpret",
                member_id="main",
                expected_revision=row["revision"],
                command_id="comment.edit",
                context=row["commands"]["context"],
                parameters={"text": "New revision, same executed image."},
                evidence={
                    "reason": "Native image ownership across revisions.",
                    "evidence_refs": [row["locator"]["row_key"]],
                },
            )
            new = validate_source_package(
                c.call("export", revision=saved["revision"])["package"]
            )
            assert set(new) == set(before) and [
                name for name in new if new[name] != before[name]
            ] == ["main.s"]
            resource("native_build_arm")
            try:
                proof = c.call(
                    "build",
                    expected_revision=saved["revision"],
                    output=str(tmp_path / "new_build"),
                )
            finally:
                frames = resource("native_build_finish")["frames"]
            assert proof["exact"] is True and len(frames) == 1
            for stage in ("before", "after"):
                observation = frames[0][stage]
                assert observation["authority"] == pin["tool_authority"]
                assert (
                    observation["observed_native_bytes"]
                    == old_images["unique_owned_bytes"]
                )
                assert observation["unique_fds"] == observation["unique_handles"] == 1
            assert frames[0]["after"]["frame_leases"] == old_images["frame_leases"]
            assert resource("render")["sha256"] == held["sha256"]
            resource("evict")
            assert resource("render")["sha256"] == held["sha256"]
            released = resource("release")
            assert released["held_native_handle_closed"] is True
            final = resource("native_images")
            assert (
                final["unique_fds"]
                == final["unique_handles"]
                == final["observed_native_images"]
                == 1
            )
            assert (
                final["unique_owned_bytes"]
                == final["observed_native_bytes"]
                == old_images["unique_owned_bytes"]
            )
            assert (
                validate_source_package(
                    c.call("export", revision=pin["revision"])["package"]
                )
                == before
            )
            for key, path in f["media_paths"].items():
                assert (tmp_path / "new_build" / (key + ".img")).read_bytes() == Path(
                    path
                ).read_bytes()
            import json

            print(
                json.dumps(
                    {
                        "constructor_candidates": len(gated["candidates"]),
                        "candidate_owned_bytes": gated["unique_candidate_bytes"],
                        "closed_duplicates": len(owned["closed_handles"]),
                        "canonical_images": final["unique_fds"],
                        "canonical_owned_bytes": final["unique_owned_bytes"],
                        "detached_build_frames": len(frames),
                        "old_and_new_share_execution_image": True,
                        "old_output_survives_eviction": True,
                        "source_and_media_exact": True,
                    },
                    sort_keys=True,
                )
            )

        assert not any(stats.values())
    finally:
        for root in roots:
            shutil.rmtree(root, ignore_errors=True)
