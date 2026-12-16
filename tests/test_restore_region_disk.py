"""The same region solver and publisher through normal canonical disk routing."""

import contextlib
import copy
import hashlib
import json
import shutil
import tempfile
import time
from pathlib import Path
from threading import Event
from unittest.mock import patch

import pytest

from amiga_reversing.disasm import restoration_current_disk as disks
from amiga_reversing.disasm.manual_action_catalog import target_catalog_manual_payload
from amiga_reversing.disasm.source_package import validate_source_package
from amiga_reversing.tools import definition_checkpoint as dc
from amiga_reversing.tools import definition_components as cc
from amiga_reversing.tools import definition_type_scopes as scopes
from tests.restore_workflow.cases import OperationRefusal, undo
from tests.restore_workflow.fixture import (
    ROOT,
    fresh_server,
    real_server,
    watch_ordinary_work,
)
from tests.restore_workflow.scope import measured, set_phase
from tests.test_disk_set import fixture as make_disk
from tests.test_restore_caller_session import MemberSession, shared_storage_subsystem


@contextlib.contextmanager
def disk_region(tmp_path, code=0, storage=0, owners=0, *, effect=None, call_first=False):
    text, metadata, start, _ = shared_storage_subsystem(
        code, storage, cyclic=True, outside=True, call_first=call_first
    )
    if effect == "alias_writer":
        text = text.replace("move.l a0,$102A.w", "move.l a0,0(a4)")
    elif effect == "other_caller":
        text = text.replace("move.w storage_0(pc),d0", "bsr.w memory_gate", 1)
    if effect == "foreign_cell":
        text = text.replace("$102A.w", "$2000.w")
    raw, _ = dc.cb.assemble_platform_source_text_with_c_backend(
        "amiga-raw", text, project_root=ROOT
    )
    if effect == "ambiguous":
        metadata["execution_views"] = [
            {
                "source_start": 0,
                "source_end": len(raw),
                "base_addr": base,
                "name": name,
                "seed_origin": "manual_analysis",
                "review_status": "seeded",
                "citation": "Explicit competing runtime mapping.",
            }
            for base, name in ((0x1000, "canonical"), (0x3000, "competing"))
        ]
    directory = Path(
        tempfile.mkdtemp(prefix="restore_region_disk_", dir=ROOT / "targets")
    )
    directory.rmdir()
    try:
        _, target, paths, _ = make_disk(
            tmp_path,
            project_root=ROOT,
            target_name=directory.name,
            main_text=text,
            main_data=raw,
            main_metadata=metadata,
            return_offset=start,
            extra_owners=owners,
        )
        original = tmp_path / "main-original.bin"
        original.write_bytes(raw)
        yield {
            "root": target,
            "target": target.name,
            "original": original,
            "raw": raw,
            "media_paths": paths,
            "start": start,
        }
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def selected(fixture, owner="main"):
    project, values, _ = disks._open(fixture["root"], {}, ROOT)
    return project, project.open_owner(
        owner, project.plan._member_source(owner, values).path
    )


def edit(client, command, parameters, *, member="main", pending=False):
    offset = 0 if member == "return_view" else client.fixture["start"]
    row = client.call("inspect", member_id=member, source_offset=offset)
    result = client.call(
        "interpret",
        member_id=member,
        expected_revision=row["revision"],
        command_id=command,
        context=row["target_context"],
        parameters=parameters,
        evidence={
            "reason": "Canonical disk region producer and reader, explicit owner coordinates.",
            "evidence_refs": [row["locator"]["row_key"]],
        },
    )
    return result if pending else client.complete(result)


def seed_id(start, register="A0"):
    _, p = target_catalog_manual_payload(
        "target.code.register_seed.add",
        {"hunk": 0, "addr": start, "register": register, "struct_name": "Pair"},
    )
    return p["register_seed"]["register_seed_id"]


def clean_disk(client, *, unavailable_ranges=(), control_occurrences=False):
    project, current = selected(client.fixture)
    saved = current.document()
    # Versioned primary native sites own support multisets, not discovery order.
    # Legacy ordinal checkpoints retain their exact ordered compatibility check.
    control_occurrences = control_occurrences or current.manifest['groups']['definitions/facts'].get('row_identity') == cc.CONTROL_SITES
    owner_binding={'input_revision':project.plan.revision,'owner':'main'}
    assert saved['disk_owner_binding']==owner_binding
    clean, artifact, _ = dc.migrate(
        client.fixture["original"],
        saved["policy"],
        member="main",
        source_revision="disk-region-clean-oracle",
        load_address=0x1000,
        entry_address=0x1000,
        capture_source_definitions=True,
        disk_owner_binding=owner_binding,
    )
    with contextlib.closing(artifact):
        clean_bodies=artifact._definition_owned_bodies
        text, _ = artifact.inline_source_text_with_profile()
    if control_occurrences:
        from tests.restore_workflow.cases import assert_control_definition_equivalence
        assert_control_definition_equivalence(saved['definitions'],clean['definitions'])
    from amiga_reversing.tools import source_symbol_program as symbols
    if symbols.present(saved):
        from tests.restore_workflow.cases import canonical_source_graph
        saved=canonical_source_graph(saved)
        from amiga_reversing.tools.source_definition_records import OwnedOutputReplacement
        output=OwnedOutputReplacement.full(current,current.document(),clean,{**clean['definitions'],'owned_body_output':clean_bodies}) if any(u['kind']=='bytes' for u in clean['source_selections']) else None
        clean=canonical_source_graph(symbols.capture(clean,owned=output))
    for name in (
        "source_globals",
        "source_selections",
        "source_presentation",
        "definitions",
    ):
        # This explicitly requested support-occurrence oracle already checked
        # every definition family above. Default legacy comparisons stay exact.
        if name!='definitions' or not control_occurrences:
            assert saved[name] == clean[name]
    if unavailable_ranges:
        assert saved["source_dependencies"]["unavailable_ranges"] == list(unavailable_ranges)
    model = lambda d: sorted(dc.canonical(r) for r in d["source_dependencies"]["rows"]
        if not any(lo <= r["consumer"] < hi for lo, hi in unavailable_ranges))
    assert model(saved) == model(clean)
    exported = validate_source_package(
        client.call("export", revision=project.revision)["package"]
    )
    assert exported["main.s"].decode().replace("\r\n", "\n").endswith(text)
    with fresh_server() as (origin, _):
        fresh = MemberSession(origin, client.fixture)
        assert (
            fresh.call("export", revision=project.revision)["package"]
            == client.call("export", revision=project.revision)["package"]
        )
    return saved


def _qualify_disk_region_alias(tmp_path, record_property, code, storage, owners):
    with (
        disk_region(tmp_path, code, storage, owners) as fixture,
        real_server() as origin,
    ):
        client = MemberSession(origin, fixture)
        state = client.call(
            "state",
            migrate_current_definitions=True,
            media_paths=fixture["media_paths"],
        )
        base = state["revision"]
        before = dict(state["owners"])
        start = fixture["start"]
        project, current = selected(fixture)
        recipe = current._borrow_value(scopes.ROUTINES + f"{start:08x}")[
            "region_storage"
        ]
        assert (
            recipe["binding"]["disk_owner_binding"]
            == current.manifest["header"]["disk_owner_binding"]
        )
        assert recipe["region"]["source_owner"] == "main"
        assert (
            set(state["linked_views"]) == {"return_view"}
            and "return_view" not in before
        )
        original = client.call("export", revision=base)["package"]
        alias = client.call("inspect", member_id="return_view", source_offset=0)
        assert (
            alias["canonical_owner"] == "main" and alias["owner_source_offset"] == start
        )
        # Target parameters use the explicit canonical owner coordinates from
        # target_context; instruction locators are already canonical too.
        removed = edit(
            client,
            "target.code.register_seed.remove",
            {"register_seed_id": seed_id(start)},
            member="return_view",
        )
        assert removed["job"]["scope"] == "owned_region_storage_outputs"
        assert removed["job"]["binding"]["canonical_owner"] == "main"
        clean_disk(client)
        with pytest.raises(OperationRefusal, match="wrong_owner_or_stale_context"):
            client.call(
                "interpret",
                member_id="main",
                expected_revision=client.ready()["revision"],
                command_id="target.code.register_seed.add",
                context=alias["target_context"],
                parameters={
                    "hunk": 0,
                    "addr": start,
                    "register": "A0",
                    "struct_name": "Pair",
                },
                evidence={
                    "reason": "Old canonical owner context must not acquire the new revision.",
                    "evidence_refs": [alias["locator"]["row_key"]],
                },
            )
        overlay = client.call("inspect", member_id="overlay", source_offset=0)
        with pytest.raises(OperationRefusal, match="wrong_owner_or_stale_context"):
            client.call(
                "interpret",
                member_id="main",
                expected_revision=overlay["revision"],
                command_id="target.code.register_seed.add",
                context=overlay["target_context"],
                parameters={
                    "hunk": 0,
                    "addr": start,
                    "register": "A0",
                    "struct_name": "Pair",
                },
                evidence={
                    "reason": "Same runtime address is not shared source ownership.",
                    "evidence_refs": [overlay["locator"]["row_key"]],
                },
            )
        set_phase("disk_region_save")
        from amiga_reversing.tools.definition_projects import ProjectDefinitions

        owner_opens = []
        open_owner = ProjectDefinitions.open_owner

        def observed_owner(project, name, *args, **kwargs):
            owner_opens.append(name)
            return open_owner(project, name, *args, **kwargs)

        read_order = cc.order_keys

        def no_global_order(root, group):
            if cc.order_object(group) is not None:
                pytest.fail("local edit consumed a complete source order")
            return read_order(root, group)

        started = time.perf_counter()
        with (
            measured() as work,
            watch_ordinary_work() as replay,
            patch.object(ProjectDefinitions, "open_owner", observed_owner),
            patch.object(
                cc.CurrentDefinitions,
                "document",
                lambda *_: pytest.fail("whole owner document on bounded disk save"),
            ),
            patch.object(cc, "order_keys", no_global_order),
        ):
            added = edit(
                client,
                "target.code.register_seed.add",
                {"hunk": 0, "addr": start, "register": "A0", "struct_name": "Pair"},
                member="return_view",
            )
        durable_seconds = time.perf_counter() - started
        assert set(owner_opens) == {"main"}
        assert added["job"]["scope"] == "owned_region_storage_outputs" and not any(
            replay.values()
        )
        ordinary = added["job"]["reconciliation"]["ordinary_work"]
        assert (
            ordinary["affected_region_nodes"]
            == ordinary["affected_definition_rows"]
            == 14
        )
        assert (
            ordinary["unrelated_region_nodes"]
            == ordinary["unrelated_definition_rows"]
            == 0
        )
        assert (
            ordinary["native_allocation_instrumentation"]
            and ordinary["native_lookup_extent_bytes"] == 0
        )
        assert ordinary["native_allocation_requested_bytes"] < 3_800_000
        assert ordinary["component_rows_read"]["policy/custom_structs"] == 2
        assert before["overlay"] == client.ready()["owners"]["overlay"]
        clean_disk(client)
        exported = validate_source_package(client.call("export")["package"])
        original_files = validate_source_package(original)
        assert set(exported) == set(original_files)
        assert all(
            exported[p] == data for p, data in original_files.items() if p != "main.s"
        )
        undo(client, added["action"])
        undo(client, removed["action"])
        assert (
            client.ready()["revision"] == base
            and client.call("export")["package"] == original
        )
        row = work["disk_region_save:semantic_job"]
        assert (
            work["__coverage__"]["index_lookup_work"] is True
            and row["phase_entries"] > 0
        )
        assert row["index_keys_enumerated"] == 3 and row["index_node_lookups"] < 5000
        assert row["owner_metadata_serialized_bytes"] < 2300

        sample = {
            "code": code,
            "storage": storage,
            "extra_owners": owners,
            "opened_canonical_owners": sorted(set(owner_opens)),
            "durable_request_observation_seconds": durable_seconds,
            "semantic_worker_seconds": added["job"]["seconds"],
            "native": {
                k: ordinary[k]
                for k in (
                    "affected_region_nodes",
                    "unrelated_region_nodes",
                    "affected_definition_rows",
                    "unrelated_definition_rows",
                    "native_allocation_calls",
                    "native_allocation_requested_bytes",
                    "native_lookup_extent_bytes",
                    "copied_definition_bytes",
                )
            },
            "operation": {k: v for k, v in row.items() if k != "object_hashes"},
        }
        record_property("disk_region_work", sample)
        return sample


def test_disk_region_alias_lifecycle_scope_and_work(tmp_path, record_property):
    samples = []
    for code, storage, owners in ((0, 0, 0), (32, 0, 0), (0, 32, 0), (0, 0, 8)):
        area = tmp_path / f"{code}-{storage}-{owners}"
        area.mkdir()
        samples.append(
            _qualify_disk_region_alias(area, record_property, code, storage, owners)
        )
    copied = [s["native"]["copied_definition_bytes"] for s in samples]
    # Coordinate spelling grows by one digit. Retaining global control lists
    # used to copy many kilobytes as unrelated code grew; compare actual work
    # across the complete fixed-touch sample, not a guessed absolute cap.
    assert max(copied) - min(copied) < 1024
    assert len({s["native"]["native_allocation_calls"] for s in samples}) == 1
    assert all(s["opened_canonical_owners"] == ["main"] for s in samples)
    record_property("disk_region_scale", samples)


@pytest.mark.parametrize("rival", ["overlay_note", "same_owner", "other_media"])
def test_disk_region_genuine_overlap_and_cross_owner_input_guard(
    tmp_path, record_property, rival
):
    with disk_region(tmp_path) as fixture, real_server() as origin:
        client = MemberSession(origin, fixture)
        base = client.call(
            "state",
            migrate_current_definitions=True,
            media_paths=fixture["media_paths"],
        )["revision"]
        start = fixture["start"]
        entered, release = Event(), Event()
        calls = []
        native = scopes.region_bundle

        def gated(*args, **kwargs):
            if args[1][0]["source_offset"] == start and not calls:
                calls.append(1)
                entered.set()
                assert release.wait(30)
            return native(*args, **kwargs)

        original_media = Path(fixture["media_paths"]["custom"]).read_bytes()
        with patch.object(scopes, "region_bundle", gated):
            pending = edit(
                client,
                "target.code.register_seed.remove",
                {"register_seed_id": seed_id(start)},
                member="return_view",
                pending=True,
            )
            assert entered.wait(30)
            try:
                current = client.call(
                    "inspect", member_id="main", source_offset=start + 44
                )
                assert "Pair_second" in json.dumps(current) and not release.is_set()
                if rival == "overlay_note":
                    row = client.call("inspect", member_id="overlay", source_offset=0)
                    foreground = client.call(
                        "interpret",
                        member_id="overlay",
                        expected_revision=row["revision"],
                        command_id="comment.edit",
                        context=row["commands"]["context"],
                        parameters={"text": "Independent same-address overlay."},
                        evidence={
                            "reason": "Different canonical owner while Main propagates.",
                            "evidence_refs": [row["locator"]["row_key"]],
                        },
                    )
                    assert not foreground.get("pending") and not release.is_set()
                elif rival == "same_owner":
                    foreground = edit(
                        client,
                        "target.code.register_seed.add",
                        {
                            "hunk": 0,
                            "addr": start,
                            "register": "A0",
                            "struct_name": "Other",
                        },
                    )
                    assert not release.is_set()
                else:
                    # Main's consumed bytes do not change. The compound input
                    # nevertheless includes the other disk and its opaque tail.
                    Path(fixture["media_paths"]["custom"]).write_bytes(
                        original_media[:-1] + bytes([original_media[-1] ^ 1])
                    )
                    with pytest.raises(
                        OperationRefusal, match="media|input|identity|consumed"
                    ):
                        client.call("inspect", member_id="main", source_offset=start)
            finally:
                release.set()
            try:
                if rival == "overlay_note":
                    changed = client.complete(pending)
                    assert changed["job"]["scope"] == "owned_region_storage_outputs"
                    assert (
                        changed["job"]["discarded_work"]
                        == changed["job"]["retried_work"]
                        == 0
                    )
                else:
                    with pytest.raises(
                        OperationRefusal,
                        match="dependency_conflict"
                        if rival == "same_owner"
                        else "media|input|identity|consumed",
                    ) as refused:
                        client.complete(pending)
                    record_property(
                        "failed_disk_region_job",
                        {
                            k: refused.value.payload.get(k)
                            for k in (
                                "status",
                                "discarded_work",
                                "retried_work",
                                "error",
                            )
                        },
                    )
            finally:
                if rival == "other_media":
                    Path(fixture["media_paths"]["custom"]).write_bytes(original_media)
        if rival == "overlay_note":
            assert "Independent same-address overlay." in str(
                client.call("inspect", member_id="overlay", source_offset=0)
            )
            clean_disk(client)
            undo(client, changed["action"])
            assert client.ready()["revision"] == foreground["revision"]
            client.call(
                "rollback",
                member_id="overlay",
                expected_revision=client.ready()["revision"],
                action_id=foreground["action"]["action_id"],
            )
        elif rival == "same_owner":
            assert client.ready()["revision"] == foreground["revision"]
            clean_disk(client)
            undo(client, foreground["action"])
        assert client.ready()["revision"] == base
        record_property(
            "disk_region_overlap",
            {
                "rival": rival,
                "foreground_completed_before_release": rival != "other_media",
                "original_job_discarded_or_retried": False
                if rival == "overlay_note"
                else "explicit failed result",
                "exact_inverse_or_unchanged_head": True,
            },
        )


@pytest.mark.parametrize("effect", ["foreign_cell", "ambiguous"])
def test_disk_region_unqualified_mapping_uses_broad_path(
    tmp_path, record_property, effect
):
    with disk_region(tmp_path, effect=effect) as fixture, real_server() as origin:
        client = MemberSession(origin, fixture)
        state = client.call(
            "state",
            migrate_current_definitions=True,
            media_paths=fixture["media_paths"],
        )
        _, current = selected(fixture)
        doc = current.document()
        start = fixture["start"]
        assert (
            not doc["source_routine_boundaries"]
            .get(f"{start:08x}", {})
            .get("region_storage")
        )
        changed = edit(
            client,
            "target.code.register_seed.remove",
            {"register_seed_id": seed_id(start)},
        )
        assert (
            changed["job"]["reconciliation"]["ordinary_work"][
                "whole_owner_document_materialized"
            ]
            is True
        )
        clean_disk(client)
        undo(client, changed["action"])
        assert client.ready()["revision"] == state["revision"]
        record_property(
            "disk_region_mapping_boundary",
            {
                "case": effect,
                "scoped_permission": False,
                "safe_broad_clean_result": True,
                "cross_owner_relationship": "not inferred from a matching runtime address"
                if effect == "foreign_cell"
                else "ambiguous runtime mapping",
            },
        )


@pytest.mark.parametrize("foreign", ["project_binding", "reader_owner"])
def test_disk_region_foreign_proof_is_not_scoped_permission(
    tmp_path, record_property, foreign
):
    from amiga_reversing.tools import definition_components as cc
    from amiga_reversing.tools import definition_region_storage as regions

    with disk_region(tmp_path) as fixture, real_server() as origin:
        client = MemberSession(origin, fixture)
        base = client.call(
            "state",
            migrate_current_definitions=True,
            media_paths=fixture["media_paths"],
        )["revision"]
        _, current = selected(fixture)
        start = fixture["start"]
        key = scopes.ROUTINES + f"{start:08x}"
        descriptor = current.manifest["groups"][key]
        record = copy.deepcopy(current._borrow_value(key))
        if foreign == "project_binding":
            record["region_storage"]["binding"]["disk_owner_binding"][
                "input_revision"
            ] = "0" * 64
        else:
            next(iter(record["region_storage"]["readers"].values()))["source_owner"] = (
                "overlay"
            )
        # A controlled incorrect portable proof, installed using the existing
        # immutable publisher. This is test setup, not another authoring API.
        cc.ScopedComponentUpdate(
            current,
            {
                key: cc._group(
                    current.store.root,
                    ["source_routine_boundaries", f"{start:08x}"],
                    record,
                )
            },
            {key: descriptor},
        ).commit()
        invalid_revision = client.ready()["revision"]
        command = "target.code.register_seed.remove"
        parameters = {"register_seed_id": seed_id(start)}
        # Discriminating negative: removing the owner-binding guard permits the
        # very same native work to be incorrectly called qualified.
        with patch.object(regions, "require_bound_recipe", lambda *_: None):
            if foreign=='reader_owner':
                # The shared AcceptedRegionInput independently checks the
                # region owner. Disabling the earlier guard cannot remove
                # that existing defense-in-depth boundary.
                with pytest.raises(OperationRefusal,match='region input owner/original binding differs'):
                    edit(client,command,parameters)
            else:
                unchecked = edit(client, command, parameters)
                assert unchecked['job']['scope']=='owned_region_storage_outputs'
                undo(client,unchecked['action'])
        assert client.ready()["revision"] == invalid_revision
        checked = edit(client, command, parameters)
        assert checked["job"]["scope"] != "owned_region_storage_outputs"
        assert (
            checked["job"]["reconciliation"]["ordinary_work"][
                "whole_owner_document_materialized"
            ]
            is True
        )
        clean_disk(client)
        undo(client, checked["action"])
        assert client.ready()["revision"] == invalid_revision
        _, latest = selected(fixture)
        cc.ScopedComponentUpdate(
            latest,
            {key: current.manifest["groups"][key]},
            {key: latest.manifest["groups"][key]},
        ).commit()
        assert client.ready()["revision"] == base
        record_property(
            "foreign_region_guard",
            {
                "case": foreign,
                "guard_disabled_false_scope": True,
                "normal_guard_denied_scoped_permission": True,
                "clean_broad_result_and_exact_inverse": True,
            },
        )


def test_changed_query_result_cannot_silently_keep_old_negative_dependencies(
    tmp_path, record_property
):
    from amiga_reversing.tools import definition_region_storage as regions

    with disk_region(tmp_path) as fixture, real_server() as origin:
        client = MemberSession(origin, fixture)
        base = client.call(
            "state",
            migrate_current_definitions=True,
            media_paths=fixture["media_paths"],
        )["revision"]
        _, current = selected(fixture)
        # Fault-inject one actual recorder-shaped unclosed query into the
        # candidate bundle. This tests refusal, not a claimed game observation.
        query = next(
            copy.deepcopy(r)
            for r in current.document()["source_dependencies"]["rows"]
            if r["kind"] == 15 and r["target_section"] == 0xFFFFFFFF
        )
        native = scopes.region_bundle

        def new_query(*args, **kwargs):
            result = native(*args, **kwargs)
            if args[1][0]["source_offset"] == fixture["start"]:
                result["candidate_dependencies"].append(
                    {**query, "consumer": fixture["start"]}
                )
            return result

        params = {"register_seed_id": seed_id(fixture["start"])}
        with patch.object(scopes, "region_bundle", new_query):
            with patch.object(regions, "require_closed_queries", lambda *_: None):
                unchecked = edit(client, "target.code.register_seed.remove", params)
            assert unchecked["job"]["scope"] == "owned_region_storage_outputs"
            undo(client, unchecked["action"])
            assert client.ready()["revision"] == base
            checked = edit(client, "target.code.register_seed.remove", params)
        assert checked["job"]["scope"] != "owned_region_storage_outputs"
        assert (
            checked["job"]["reconciliation"]["ordinary_work"][
                "whole_owner_document_materialized"
            ]
            is True
        )
        clean_disk(client)
        undo(client, checked["action"])
        assert client.ready()["revision"] == base
        record_property(
            "new_query_guard",
            {
                "fault_injection": True,
                "guard_disabled_false_scope": True,
                "unclosed_candidate_query_refuses_scoped_publication": True,
                "clean_safe_fallback": True,
            },
        )


def test_disk_region_retains_only_its_control_document(tmp_path, record_property):
    with disk_region(tmp_path, code=32) as fixture, real_server() as origin:
        client = MemberSession(origin, fixture)
        client.call(
            "state",
            migrate_current_definitions=True,
            media_paths=fixture["media_paths"],
        )
        _, current = selected(fixture)
        start = fixture["start"]
        root = current._borrow_value(scopes.ROUTINES + f"{start:08x}")
        mini = root["region_storage"]["control_document"]
        end = root["end"]
        from amiga_reversing.tools import definition_policy_records as policies
        from amiga_reversing.tools.definition_region_storage import region_input
        definition=root['region_storage']['region'];region=region_input(current,definition)
        assert not policies.FAMILIES & mini['policy'].keys()
        assert 'policy' not in definition and 'roles' not in definition
        assert all(start<=e['addr']<end for e in policies.selection(current,definition['policy_inputs']['selectors'])['seeded_code_entrypoints'])
        assert all(
            start <= e["addr"] < end for e in mini["policy"]["seeded_code_labels"]
        )
        targets = {c["target"] for c in root["calls"]}
        assert all(
            s["entry_offset"] in targets or start < s["entry_offset"] < end
            for s in region['policy']['function_summaries']
        )
        record_property(
            "retained_control_document",
            {
                "unrelated_roots": 32,
                "local_entries":len(policies.selection(current,definition['policy_inputs']['selectors'])['seeded_code_entrypoints']),
                "relevant_call_summaries":len(region['policy']['function_summaries']),
                "bytes": len(dc.canonical(mini)),
            },
        )


def test_legacy_region_certificate_is_readable_but_not_silently_promoted(
    tmp_path, record_property
):
    with disk_region(tmp_path) as fixture, real_server() as origin:
        client = MemberSession(origin, fixture)
        base = client.call(
            "state",
            migrate_current_definitions=True,
            media_paths=fixture["media_paths"],
        )["revision"]
        _, current = selected(fixture)
        key = scopes.ROUTINES + f"{fixture['start']:08x}"
        original_files = validate_source_package(client.call("export")["package"])
        legacy = copy.deepcopy(current._borrow_value(key))
        legacy["region_storage"]["schema"] = "accepted-region-source-storage-v1"
        legacy["region_storage"]["binding"].pop("disk_owner_binding")
        changes = {
            key: cc._group(
                current.store.root,
                ["source_routine_boundaries", f"{fixture['start']:08x}"],
                legacy,
            )
        }
        for name in ("source_dependency_rows", "source_globals/expressions"):
            group = current.manifest["groups"][name]
            changes[name] = {
                **group,
                "order": list(cc.order_keys(current.store.root, group)),
            }
        cc.ScopedComponentUpdate(
            current, changes, {n: current.manifest["groups"][n] for n in changes}
        ).commit()
        legacy_revision = client.ready()["revision"]
        assert (
            validate_source_package(client.call("export")["package"]) == original_files
        )
        with fresh_server() as (fresh, _):
            reopened = MemberSession(fresh, fixture)
            changed = edit(
                reopened,
                "target.code.register_seed.remove",
                {"register_seed_id": seed_id(fixture["start"])},
            )
            assert changed["job"]["scope"] != "owned_region_storage_outputs"
            clean_disk(reopened)
            # Fresh broad analysis admits its new contract exactly once; the
            # next ordinary inverse must not require another full owner solve.
            with patch.object(cc.CurrentDefinitions,'document',side_effect=AssertionError('repeat whole-owner preparation after region admission')):
                rejoined=edit(reopened,'target.code.register_seed.add',
                    {'hunk':0,'addr':fixture['start'],'register':'A0','struct_name':'Pair'})
            _,observed=selected(fixture)
            record_property('post_broad_region_admission',{'scope':rejoined['job']['scope'],
                'region_refusal':rejoined['job'].get('region_preflight_refusal'),
                'current_boundary':observed.value(key).get('region_storage_refusal'),
                'current_region_schema':observed.value(key).get('region_storage',{}).get('schema'),
                'fixed_binding_present':'fixed' in observed.value(key).get('region_storage',{})})
            assert rejoined['job']['scope']=='owned_region_storage_outputs'
            undo(reopened,rejoined['action'])
            undo(reopened, changed["action"])
            assert reopened.ready()["revision"] == legacy_revision
        _, latest = selected(fixture)
        cc.ScopedComponentUpdate.restore(
            latest, current, {n: latest.manifest["groups"][n] for n in changes}
        ).commit()
        assert client.ready()["revision"] == base
        record_property(
            "legacy_region_readback",
            {
                "inline_order_and_v1_certificate_readable": True,
                "ordinary_reopen_does_not_recertify": True,
                "safe_broad_edit": True,
                "exact_inverse": True,
            },
        )


def test_disk_region_frozen_independent_media_once(tmp_path, record_property):
    # Explicit frozen proof is separate from edit/scale iteration.
    with disk_region(tmp_path) as fixture, real_server() as origin:
        client = MemberSession(origin, fixture)
        client.call(
            "state",
            migrate_current_definitions=True,
            media_paths=fixture["media_paths"],
        )
        changed = edit(
            client,
            "target.code.register_seed.remove",
            {"register_seed_id": seed_id(fixture["start"])},
            member="return_view",
        )
        assert changed["job"]["scope"] == "owned_region_storage_outputs"
        frozen = client.ready()["revision"]
        proof = client.call("verify", expected_revision=frozen)
        assert (
            proof["exact"]
            and proof["coverage"]["complete"]
            and proof["subject_revision"] == frozen
        )
        assert {k: v["sha256"] for k, v in proof["media"].items()} == {
            k: hashlib.sha256(Path(p).read_bytes()).hexdigest()
            for k, p in fixture["media_paths"].items()
        }
        owners = {
            k: v
            for k, v in proof["members"].items()
            if v["kind"] == "independent_assembly"
        }
        assert set(owners) == {"main", "overlay", "palette"}
        assert all(v["native_exact"] and v["vasm_exact"] for v in owners.values())
        linked = proof["members"]["return_view"]
        assert (
            linked["kind"] == "assembled_owner_slice"
            and linked["owner"] == "main"
            and linked["offset"] == fixture["start"]
            and linked["separate_analysis_owner"] is False
        )
        assert client.ready()["revision"] == frozen
        record_property(
            "disk_region_exact_proof",
            {
                "exact": True,
                "all_members": sorted(proof["members"]),
                "media": sorted(proof["media"]),
                "subject_revision": frozen,
            },
        )
