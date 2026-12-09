"""Normal-route resource proof with isolated memory and a held frozen reader."""

import hashlib
import json
import os
import shutil
import tempfile
from pathlib import Path

import pytest

from tests.restore_workflow.fixture import (
    ROOT,
    real_server,
    fresh_server,
    nominal_pair_metadata,
)
from tests.restore_workflow.run import Session
from amiga_reversing.disasm.source_package import validate_source_package
from amiga_reversing.disasm import c_backend


def phase(work, name):
    rows = {
        key.split(":", 1)[1]: dict(row)
        for key, row in work.items()
        if key.startswith(name + ":")
    }
    return {
        "active": any(row.get("phase_entries", 0) > 0 for row in rows.values()),
        "operations": rows,
    }


@pytest.mark.parametrize("unrelated_owners", [0, 8, 32])
def test_revision_owned_resources_through_normal_entry(tmp_path, unrelated_owners):
    from tests.test_disk_set import fixture

    root = Path(tempfile.mkdtemp(prefix="restore_resource_", dir=ROOT / "targets"))
    root.rmdir()
    text = " SECTION code,code\n ORG $1000\n move.w 2(a0),d0\n rts\n"
    raw, _ = c_backend.assemble_platform_source_text_with_c_backend(
        "amiga-raw", text, project_root=ROOT
    )
    _, root, paths, _ = fixture(
        tmp_path,
        project_root=ROOT,
        target_name=root.name,
        extra_owners=unrelated_owners,
        main_data=raw,
        main_text=text,
        return_offset=4,
        main_metadata=nominal_pair_metadata(),
    )
    try:
        with real_server() as origin:
            c = Session(origin, {"root": root, "target": root.name})
            c.call("state", migrate_current_definitions=True, media_paths=paths)
            base = c.ready()["revision"]
            if unrelated_owners == 0:
                # One-time v1 root fixture; migrate through the real CLI/HTTP.
                from amiga_reversing.tools import definition_checkpoint as dc
                from amiga_reversing.tools.definition_components import _publish
                from amiga_reversing.tools.definition_projects import (
                    ProjectDefinitions,
                    LEGACY_SCHEMA,
                )

                admitted = ProjectDefinitions.open(
                    root / ".restore-current", root, ROOT
                )
                flat = dc.seal(
                    {
                        "schema": LEGACY_SCHEMA,
                        "inputs": admitted.plan.input_definitions(),
                        "owners": dict(admitted.manifest["owners"]),
                    }
                )
                with admitted.store._lock(exclusive=True):
                    _publish(admitted.store, flat)
                migrated = c.call(
                    "state",
                    migrate_current_definitions=True,
                    media_paths=paths,
                    expected_revision=flat["revision"],
                )
                assert migrated["revision"] == base
                assert migrated["admission"]["one_time_history_read"] is False
                assert migrated["admission"]["semantic_analysis_runs"] == 0
        image = c_backend.native_backend_identity(ROOT)
        image_size = Path(image["path"]).stat().st_size
        for item in root.iterdir():
            if item.name != ".restore-current":
                shutil.rmtree(item) if item.is_dir() else item.unlink()
        control = {}
        sustained = []
        with fresh_server(profile_scope=True, scope_control=control) as (
            origin,
            statistics,
        ):
            c = Session(origin, {"root": root, "target": root.name})
            mark = control["mark"]
            resource = control["resource"]
            mark("first_export")
            first = c.call("export", revision=base)
            mark("repeat_export")
            repeat = c.call("export", revision=base)
            original_files = validate_source_package(first["package"])
            assert validate_source_package(repeat["package"]) == original_files
            mark("annotation")
            row = c.call("inspect", member_id="main", source_offset=0)
            evidence = {
                "reason": "Atomic nominal field and note control.",
                "evidence_refs": [row["locator"]["row_key"]],
            }
            edit = c.complete(
                c.call(
                    "interpret_batch",
                    member_id="main",
                    expected_revision=row["revision"],
                    entries=[
                        {
                            "command_id": "target.custom_struct_field.rename",
                            "context": row["target_context"],
                            "parameters": {
                                "struct_name": "Pair",
                                "offset": 2,
                                "name": "probe_second",
                            },
                            "evidence": evidence,
                        },
                        {
                            "command_id": "comment.edit",
                            "context": row["commands"]["context"],
                            "parameters": {
                                "text": "Resource lifetime positive control."
                            },
                            "evidence": evidence,
                        },
                    ],
                ),
                member_id="main",
            )
            edit["action"] = edit["actions"][0]
            mark("changed_export")
            changed = c.call("export")
            changed_files = validate_source_package(changed["package"])
            assert set(changed_files) == set(original_files), (
                "changed export added/removed paths"
            )
            differences = [
                name
                for name in original_files
                if original_files[name] != changed_files[name]
            ]
            assert len(differences) == 1 and differences[0].endswith("main.s")
            assert "Pair_probe_second(a0)" in changed_files["main.s"].decode()
            mark("warm_diff")
            warm_diff = c.call(
                "query",
                kind="source_diff",
                member_id="main",
                base_revision=base,
                revision=edit["revision"],
            )
            resource("evict")
            mark("cold_diff")
            cold_diff = c.call(
                "query",
                kind="source_diff",
                member_id="main",
                base_revision=base,
                revision=edit["revision"],
            )
            assert warm_diff == cold_diff
            assert cold_diff["affected_routines"] == [0]
            assert [(row["before"], row["after"]) for row in cold_diff["operands"]] == [
                ("Pair_second", "Pair_probe_second")
            ]
            assert (
                cold_diff["semantic_analysis_runs"]
                == cold_diff["full_render_runs"]
                == 0
            )
            mark("inverse")
            c.call(
                "rollback",
                member_id="main",
                expected_revision=c.ready()["revision"],
                action_id=edit["action"]["action_id"],
            )
            assert (
                c.ready()["revision"] == base
                and validate_source_package(c.call("export")["package"])
                == original_files
            )
            if unrelated_owners == 0:
                mark("retention")
                held = resource(
                    "hold",
                    directory=str(root),
                    media_paths=paths,
                    project_root=str(ROOT),
                    revision=base,
                )
                assert held["pid"] != os.getpid(), (
                    "memory probe is not isolated server process"
                )
                expected = hashlib.sha256(original_files["main.s"]).hexdigest()
                assert held["sha256"] == expected
                sustained.append(held)
                actions = []
                try:
                    for n in range(24):
                        row = c.call("inspect", member_id="main", source_offset=0)
                        sustained.append(
                            {**resource("sample"), "stage": "browse", "iteration": n}
                        )
                        evidence = {
                            "reason": "Atomic scalar field and observation across retained revisions.",
                            "evidence_refs": [row["locator"]["row_key"]],
                        }
                        pending = c.call(
                            "interpret_batch",
                            member_id="main",
                            expected_revision=row["revision"],
                            entries=[
                                {
                                    "command_id": "target.custom_struct_field.rename",
                                    "context": row["target_context"],
                                    "parameters": {
                                        "struct_name": "Pair",
                                        "offset": 2,
                                        "name": f"field_{n}",
                                    },
                                    "evidence": evidence,
                                },
                                {
                                    "command_id": "comment.edit",
                                    "context": row["commands"]["context"],
                                    "parameters": {
                                        "text": f"Distinct sustained revision {n}."
                                    },
                                    "evidence": evidence,
                                },
                            ],
                        )
                        saved = c.complete(pending, member_id="main")
                        sustained.append(
                            {**resource("sample"), "stage": "save", "iteration": n}
                        )
                        saved["action"] = saved["actions"][0]
                        actions.append(saved["action"])
                        current = validate_source_package(c.call("export")["package"])
                        sustained.append(
                            {**resource("sample"), "stage": "export", "iteration": n}
                        )
                        assert (
                            set(current) == set(original_files)
                            and f"Distinct sustained revision {n}."
                            in current["main.s"].decode()
                        )
                        assert f"Pair_field_{n}(a0)" in current["main.s"].decode(), (
                            "derived operand missing"
                        )
                        if n in (3, 7):
                            resource("evict")
                        retained = resource("render")
                        assert retained["sha256"] == expected
                        sustained.append(
                            {**retained, "stage": "held_render", "iteration": n}
                        )
                finally:
                    released = resource("release")
                    assert released["held_native_handle_closed"]
                    sustained.append(released)
                for action in reversed(actions):
                    c.call(
                        "rollback",
                        member_id="main",
                        expected_revision=c.ready()["revision"],
                        action_id=action["action_id"],
                    )
                assert (
                    c.ready()["revision"] == base
                    and validate_source_package(c.call("export")["package"])
                    == original_files
                )
                assert released["semantic_jobs"]["records"] <= 8
                assert released["semantic_jobs"]["active"] == 0
                resource("evict")
                reclaimed = resource("sample")
                sustained.append(reclaimed)
                assert (
                    reclaimed["resources"]["entries"] == 0
                    and reclaimed["resources"]["active"] == 0
                )
                assert (
                    len({sample["owned_native_images"] for sample in sustained}) == 1
                ), "native image copies accumulated"
                sustained.append(resource("collect"))
                steady = [
                    s["memory"]["allocator_live_bytes"]
                    for s in sustained
                    if s.get("stage") == "export" and s["iteration"] >= 4
                ]
                assert len(steady) == 20 and all(type(value) is int for value in steady)
                descriptors = [
                    s["open_fds"]
                    for s in sustained
                    if s.get("stage") == "export" and s["iteration"] >= 4
                ]
                assert all(type(value) is int for value in descriptors)
                assert max(descriptors) - min(descriptors) <= 3, (
                    "operation guards leak descriptors",
                    descriptors,
                )
                assert max(steady) - min(steady) <= 4 * 1024 * 1024, (
                    "completed exports retain growing live allocation",
                    steady,
                )
        with fresh_server() as (origin, ordinary):
            reopened = Session(origin, c.fixture)
            assert (
                validate_source_package(
                    reopened.call("export", revision=base)["package"]
                )
                == original_files
            )
        assert not any(ordinary.values())
        from tests.restore_workflow.profiling import reuse_violations

        work = statistics["definition_scope"]
        phases = {
            name: phase(work, name)
            for name in (
                "first_export",
                "repeat_export",
                "changed_export",
                "annotation",
                "warm_diff",
                "cold_diff",
            )
        }
        failures = reuse_violations(work["__coverage__"], phases, image_size=image_size)
        evidence = {
            "unrelated_owners": unrelated_owners,
            "phases": phases,
            "server_memory_and_retention": sustained,
            "ordinary_replay": {
                k: v for k, v in statistics.items() if k != "definition_scope"
            },
            "violations": failures,
            "memory_scope": "Isolated server process RSS/high-water includes native mappings and allocations; allocator_live_bytes is current libc allocation, not allocation count.",
            "native_cache_misses": "unavailable: perf is not installed",
        }
        print(json.dumps(evidence, sort_keys=True))
        assert not failures, "revision-owned reuse remains red: " + json.dumps(
            evidence, sort_keys=True
        )
    finally:
        shutil.rmtree(root, ignore_errors=True)
