"""Normal-route resource proof with isolated memory and a held frozen reader."""

import hashlib
import json
import os
import shutil
import tempfile
from pathlib import Path

import pytest

from amiga_reversing.disasm import c_backend
from amiga_reversing.disasm.source_package import validate_source_package
from tests.restore_workflow.fixture import (
    ROOT,
    fresh_server,
    nominal_pair_metadata,
    real_server,
)
from tests.restore_workflow.run import Session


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
                    LEGACY_SCHEMA,
                    ProjectDefinitions,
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
            retained_after_changed = resource("sample")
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
        first_work = phase(work, "first_export")["operations"]
        built = {k.removeprefix('source_dto_owner_'):v
                 for row in first_work.values() for k,v in row.items() if k.startswith('source_dto_owner_')}
        assert built == {name:1 for name in ['main','overlay','palette']+
                         ['extra_'+str(i) for i in range(unrelated_owners)]}
        assert len(retained_after_changed['source_programs']) == unrelated_owners+3
        assert retained_after_changed['resources']['retained_bytes'] <= 32*1024*1024
        evidence = {
            "unrelated_owners": unrelated_owners,
            "retained_after_changed": retained_after_changed,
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


def _new_index_save_durability_work(tmp_path, member, extra_owners):
    """Measure actual new-object durability; inverse is the existing-object control."""
    import time

    from tests.test_disk_set import fixture

    root = Path(tempfile.mkdtemp(prefix="restore_index_write_", dir=ROOT / "targets"))
    root.rmdir()
    text = "A genuinely new persisted index value."
    try:
        _, root, paths, _ = fixture(
            tmp_path,
            project_root=ROOT,
            target_name=root.name,
            extra_owners=extra_owners,
            extra_owner_prefix="music_bank_instrument_voice_state_canonical_owner_",
        )
        with real_server() as origin:
            c = Session(origin, {"root": root, "target": root.name})
            base = c.call("state", migrate_current_definitions=True, media_paths=paths)[
                "revision"
            ]
        control = {}
        with fresh_server(profile_scope=True, scope_control=control) as (
            origin,
            saved_stats,
        ):
            c = Session(origin, {"root": root, "target": root.name})
            row = c.call("inspect", member_id=member, source_offset=0)
            control["mark"]("new_index_save")
            began = time.perf_counter()
            saved = c.call(
                "interpret",
                member_id=member,
                expected_revision=row["revision"],
                command_id="comment.edit",
                context=row["commands"]["context"],
                parameters={"text": text},
                evidence={
                    "reason": "Index durability audit.",
                    "evidence_refs": [row["locator"]["row_key"]],
                },
            )
            save_seconds = time.perf_counter() - began
        control = {}
        with fresh_server(profile_scope=True, scope_control=control) as (
            origin,
            inverse_stats,
        ):
            c = Session(origin, {"root": root, "target": root.name})
            row = c.call("inspect", member_id=member, source_offset=0)
            assert row["revision"] == saved["revision"] and text in str(row)
            control["mark"]("index_inverse")
            c.call(
                "rollback",
                member_id=member,
                expected_revision=row["revision"],
                action_id=saved["action"]["action_id"],
            )
            assert c.ready()["revision"] == base
        first = saved_stats["definition_scope"]["new_index_save:interpret"]
        inverse = inverse_stats["definition_scope"]["index_inverse:rollback"]
        print(
            json.dumps(
                {
                    "member": member,
                    "utf8_key_bytes": len(member.encode()),
                    "shared_prefix_peers": extra_owners-1,
                    "save_seconds": save_seconds,
                    "save_work": {
                        k: v for k, v in first.items() if k != "object_hashes"
                    },
                    "inverse_work": {
                        k: v for k, v in inverse.items() if k != "object_hashes"
                    },
                    "fresh_reopen_and_exact_inverse": True,
                },
                sort_keys=True,
            )
        )
        assert (
            saved_stats["definition_scope"]["__coverage__"]["index_persistence"] is True
        )
        assert first["index_objects_created"] <= 12, "uncompressed route still creates an object per nibble"
        assert first["index_written_bytes"] <= 12*1100
        assert first["index_objects_created"] > 0
        assert first["index_objects_created"] == first["index_file_syncs"]
        # Compact fixed-four-bit pages, rather than an object per key bit.
        pages = (9 * len(member.encode()) + 4) // 4
        assert first["index_objects_created"] <= pages + 1
        assert first["index_written_bytes"] <= pages * 1050 + 512
        assert first["index_directory_syncs"] == 1
        assert (
            first["index_objects_created_under_lock"] == first["index_objects_created"]
        )
        assert inverse["index_put_attempts"] > 0
        assert (
            inverse.get("index_objects_created", 0)
            == inverse.get("index_file_syncs", 0)
            == 0
        )
        # Existing names may be orphans from interrupted staging; one directory
        # sync reestablishes the constructor's durability postcondition too.
        assert inverse["index_directory_syncs"] == 1
        return {"member":member,"peers":extra_owners-1,"save_seconds":save_seconds,
                "save_work":first,"inverse_work":inverse}
    finally:
        shutil.rmtree(root, ignore_errors=True)


def test_new_index_save_durability_work_through_normal_entry(tmp_path):
    cases=[("main",1)] + [
        ("music_bank_instrument_voice_state_canonical_owner_0",n) for n in (1,9,33)]
    samples=[]
    for number,(member,count) in enumerate(cases):
        folder=tmp_path/str(number);folder.mkdir()
        samples.append(_new_index_save_durability_work(folder,member,count))
    # Peers introduce actual routing branches: expose that cost, then prove
    # increasing that shared-prefix bucket does not walk the other owners.
    eight,thirtytwo=(s['save_work'] for s in samples[-2:])
    exact=('index_objects_created','index_written_bytes','index_file_syncs',
           'index_directory_syncs','index_metadata_hash_bytes','index_put_attempts',
           'index_metadata_hash_bytes_under_lock','definition_object_hash_bytes',
           'object_hash_bytes','object_json_bytes_parsed','project_validation_serialized_bytes',
           'native_tool_auth_read_bytes','image_read_bytes','canonical_owner_opens')
    assert {k:eight[k] for k in exact}=={k:thirtytwo[k] for k in exact}
    assert all(s['save_work']['canonical_owner_opens']==1 for s in samples)


@pytest.mark.parametrize('typed_owners', [1, 5, 8])
def test_typed_owner_capacity_charge_and_held_eviction(tmp_path, typed_owners):
    """Native requested capacity, not RSS/arena used, qualifies retention charge."""
    from tests.test_disk_set import fixture
    root=Path(tempfile.mkdtemp(prefix='restore_typed_capacity_',dir=ROOT/'targets'))
    root.rmdir()
    metadata=nominal_pair_metadata()
    try:
        _,root,paths,_=fixture(tmp_path, project_root=ROOT,target_name=root.name,
            extra_owners=max(0,typed_owners-2),main_metadata=metadata,
            code_metadata=metadata if typed_owners>1 else None)
        with real_server() as origin:
            c=Session(origin,{'root':root,'target':root.name})
            base=c.call('state',migrate_current_definitions=True,media_paths=paths)['revision']
        control={}
        with fresh_server(scope_control=control) as (origin,ordinary):
            c=Session(origin,{'root':root,'target':root.name})
            resource=control['resource']
            before=resource('sample')
            exported=validate_source_package(c.call('export',revision=base)['package'])
            after=resource('sample')
            held=resource('hold',directory=str(root),media_paths=paths,
                project_root=str(ROOT),revision=base)
            expected=held['sha256']
            evicted=resource('evict')
            assert resource('render')['sha256']==expected
            released=resource('release')
            resource('evict')
            final=resource('sample')
            repeated=validate_source_package(c.call('export',revision=base)['package'])
            assert repeated==exported
            report={'typed_owners':typed_owners,'before':before,'after_export':after,
                'held':held,'evicted_with_reader':evicted,'released':released,'final':final,
                'exact_export_and_held_output':True}
            print(json.dumps(report,sort_keys=True))
            programs=after['source_programs']
            assert programs and all(p['capacity'] is not None for p in programs), 'native owned capacity unavailable'
            assert all(p['capacity']['available'] for p in programs)
            assert sum(p['capacity']['custom_struct_count']>0 for p in programs)==typed_owners
            assert all(p['capacity']['custom_struct_capacity']==p['capacity']['custom_struct_count'] for p in programs)
            assert all(p['charge']>=p['capacity']['owned_requested_bytes'] for p in programs), 'native source-program ownership exceeds retention charge'
            assert final['resources']['entries']==final['resources']['active']==0
            assert released['held_native_handle_closed']
            assert after['resources']['retained_bytes']<=32*1024*1024
        assert not any(v for k,v in ordinary.items() if k!='definition_scope')
    finally:
        shutil.rmtree(root,ignore_errors=True)


def test_idle_byte_pressure_preserves_older_revision_reader(tmp_path):
    """Cross measured idle demand, not entry count; eviction stays automatic."""
    from tests.test_disk_set import fixture

    root=Path(tempfile.mkdtemp(prefix='restore_byte_pressure_',dir=ROOT/'targets'))
    root.rmdir()
    note='New revision while an old source reader remains active.'
    # Used policy capacity, not oversized empty analysis structs, must drive
    # byte pressure after the ownership fix. Keep owner/entry cardinality fixed.
    pressure_metadata=nominal_pair_metadata()
    pressure_metadata['custom_structs']=list(pressure_metadata['custom_structs'])
    pressure_metadata['custom_structs'].extend({'name':'PressureType'+str(n),'size':2,
        'fields':[{'name':'value','offset':0,'type':'WORD','size':2}]} for n in range(64))
    try:
        _,root,paths,_=fixture(tmp_path,project_root=ROOT,target_name=root.name,
            extra_owners=12,code_metadata=pressure_metadata)
        with real_server() as origin:
            c=Session(origin,{'root':root,'target':root.name})
            base=c.call('state',migrate_current_definitions=True,media_paths=paths)['revision']
        control={}
        with fresh_server(scope_control=control) as (origin,stats):
            c=Session(origin,{'root':root,'target':root.name})
            resource=control['resource']
            old=validate_source_package(c.call('export',revision=base)['package'])
            held=resource('hold',directory=str(root),media_paths=paths,
                project_root=str(ROOT),revision=base)
            assert held['sha256']==hashlib.sha256(old['main.s']).hexdigest()
            # Setup clears idle artifacts. The old lease stays active. No manual
            # eviction or entry-limit change is used during the pressure phase.
            resource('evict')
            row=c.call('inspect',member_id='main',source_offset=0)
            saved=c.call('interpret',member_id='main',expected_revision=row['revision'],
                command_id='comment.edit',context=row['commands']['context'],
                parameters={'text':note},evidence={'reason':'Held revision byte-pressure control.',
                    'evidence_refs':[row['locator']['row_key']]})
            assert saved['revision']!=base
            resource('pressure_arm')
            new=validate_source_package(c.call('export',revision=saved['revision'])['package'])
            pressure=resource('pressure_stop')
            after=resource('sample')
            assert set(old)==set(new)
            assert [p for p in old if old[p]!=new[p]]==['main.s']
            assert note.encode() in new['main.s'] and note.encode() not in old['main.s']
            assert resource('render')['sha256']==held['sha256']
            idle_demand=sum(v['charge'] for v in pressure['idle_demand'].values())
            assert idle_demand>pressure['limit']==32*1024*1024
            events=pressure['events']
            assert events and all(not e['entry_pressure'] for e in events)
            assert any(e['byte_pressure'] and e['source_native_evicted']>0 for e in events)
            assert all(e['unique_native_ownership'] for e in events)
            assert all(e['active_charge']>0 and e['source_active_native']>0 for e in events)
            assert after['resources']['retained_bytes']<=pressure['limit']
            assert all(e['retained_charge']<=pressure['limit'] for e in events)
            # Report demand versus actual active/idle retention; a working limit
            # prevents actual retained idle bytes from ever staying above 32MiB.
            report={'idle_demand_charge':idle_demand,'idle_demand_native':sum(
                v['native'] for v in pressure['idle_demand'].values()),
                'unique_idle_programs':len(pressure['idle_demand']),
                'limit':pressure['limit'],'entry_limit':pressure['entry_limit'],
                'events':events,'retained_after_export':after['resources'],
                'exact_old_new_output':True,'held_revision':base,'new_revision':saved['revision']}
            released=resource('release')
            assert released['held_native_handle_closed']
            resource('evict')
            assert resource('sample')['resources']['active']==0
            assert validate_source_package(c.call('export',revision=base)['package'])==old
            assert validate_source_package(c.call('export',revision=saved['revision'])['package'])==new
            print(json.dumps(report,sort_keys=True))
    finally:
        shutil.rmtree(root,ignore_errors=True)
