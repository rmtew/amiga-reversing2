"""The normal atomic routine writer derives a nominal view from an actual call."""

import copy

import pytest

from amiga_reversing.tools import definition_checkpoint as dc
from amiga_reversing.tools import definition_routine_inputs as ri
from amiga_reversing.tools.definition_revisions import RevisionStore


@pytest.fixture
def call_routine(tmp_path):
    original = tmp_path / "call.bin"
    original.write_bytes(bytes.fromhex("206b0000610000044e7530280004322900024e75"))
    policy = {
        "entry_comments": [],
        "entry_register_seeds": [
            {
                "register": register,
                "kind": "struct_ptr",
                "struct_name": name,
                "entry_offset": entry,
                "note": "accepted input contract",
            }
            for register, name, entry in (
                ("A3", "Container", 0),
                ("A0", "Cell", 10),
                ("A1", "Other", 10),
            )
        ],
        "custom_structs": [
            {
                "name": "Container",
                "size": 4,
                "fields": [
                    {
                        "name": "child",
                        "offset": 0,
                        "size": 4,
                        "type": "long",
                        "pointer_struct": "Cell",
                    }
                ],
            },
            {
                "name": "Cell",
                "size": 6,
                "fields": [{"name": "value", "offset": 4, "size": 2, "type": "word"}],
            },
            {
                "name": "Other",
                "size": 4,
                "fields": [{"name": "value", "offset": 2, "size": 2, "type": "word"}],
            },
        ],
    }
    doc, artifact, _ = dc.migrate(
        original,
        policy,
        member="call",
        source_revision="fixture",
        load_address=0,
        entry_address=0,
        capture_source_definitions=True,
    )
    artifact.close()
    return RevisionStore(tmp_path / "store").import_current(
        doc, original, expected_parent=None
    )


def derive(current, **kw):
    return current.set_routine_source_inputs(
        start=10,
        end=20,
        from_call={"start": 0, "site": 4},
        expected_revision=current.revision,
        **kw,
    )


def test_call_derived_durable_view_and_exact_inverse(call_routine, monkeypatch):
    current = call_routine
    monkeypatch.setattr(
        dc, "open_artifact", lambda *a, **k: pytest.fail("whole-member analysis")
    )
    changed = derive(current)
    fresh = changed.store.open_current(changed.original, revision=changed.revision)
    context = fresh.value(ri.GROUP)[0]["call_context"]
    assert context["inputs"] == [{"register": "A0", "struct_name": "Cell"}]
    assert changed.commit_profile["call_input_nodes"] == 1
    assert changed.commit_profile["whole_member_analysis_runs"] == 0
    view = fresh.view()
    assert (
        "Cell_value"
        in view.query(10, expected_revision=fresh.revision, rendered=True)[
            "rendered_instruction"
        ]
    )
    assert (
        "Other_value"
        not in view.query(14, expected_revision=fresh.revision, rendered=True)[
            "rendered_instruction"
        ]
    )
    restored = fresh.reset_routine_source_inputs(
        start=10, expected_revision=fresh.revision
    )
    assert restored.revision == current.revision


def test_call_view_clean_ordinary_agreement(call_routine):
    changed = derive(call_routine)
    policy = call_routine.document()["policy"]
    policy["entry_register_seeds"] = [
        r for r in policy["entry_register_seeds"] if r["register"] != "A1"
    ]
    doc, artifact, _ = dc.migrate(
        call_routine.original,
        policy,
        member="call",
        source_revision="fixture",
        load_address=0,
        entry_address=0,
        capture_source_definitions=True,
    )
    artifact.close()
    assert [r["instruction_definition"] for r in ri._units(changed, 10, 20)] == [
        r["instruction_definition"]
        for r in doc["source_selections"]
        if 10 <= r["source_offset"] < 20
    ]


def test_call_context_is_portable_without_history(call_routine, tmp_path):
    changed = derive(call_routine)
    copied = RevisionStore(tmp_path / "portable").import_current(
        changed.document(), changed.original, expected_parent=None
    )
    assert (
        copied.reset_routine_source_inputs(
            start=10, expected_revision=copied.revision
        ).document()["source_selections"]
        == call_routine.document()["source_selections"]
    )


def test_call_context_stale_reads_refuse_import(call_routine, tmp_path):
    changed = derive(call_routine)
    doc = changed.document()
    doc["policy"]["custom_structs"][0]["fields"][0]["pointer_struct"] = "Other"
    # Even a wider admission replacing the policy must withdraw old derived
    # contexts; a refreshed policy checksum alone cannot certify their inputs.
    doc["admission_policy_sha256"] = dc.sha(dc.canonical(doc["policy"]))
    with pytest.raises(ValueError, match="stale or incompatible call"):
        RevisionStore(tmp_path / "stale").import_current(
            dc.seal(doc), changed.original, expected_parent=None
        )


def test_call_context_manual_override_and_wrong_target_refuse(call_routine):
    with pytest.raises(ValueError, match="cannot be overridden"):
        derive(call_routine, enabled_registers=["A1"])
    with pytest.raises(ValueError, match="accepted direct PC-relative call"):
        call_routine.set_routine_source_inputs(
            start=0,
            end=4,
            from_call={"start": 10, "site": 18},
            expected_revision=call_routine.revision,
        )


@pytest.mark.parametrize("offset", [0, 14])
def test_call_context_stale_writer_keeps_annotation(call_routine, offset):
    notes = []

    def concurrent(stage):
        if stage == "prepared":
            notes.append(
                call_routine.add_comment(
                    offset=offset,
                    text="Concurrent call note",
                    expected_revision=call_routine.revision,
                )
            )

    with pytest.raises(ValueError, match="stale routine"):
        derive(call_routine, fault=concurrent)
    changed = derive(notes[0])
    restored = changed.reset_routine_source_inputs(
        start=10, expected_revision=changed.revision
    )
    assert restored.revision == notes[0].revision
    assert (
        "Concurrent call note"
        in restored.view().query(
            offset, expected_revision=restored.revision, rendered=True
        )["rendered_instruction"]
    )


def test_call_target_is_checked_against_selected_callee(call_routine, monkeypatch):
    native = ri._native_call

    def wrong_target(*args, **kwargs):
        return {**native(*args, **kwargs), "target": 18}

    monkeypatch.setattr(ri, "_native_call", wrong_target)
    with pytest.raises(ValueError, match="does not target"):
        derive(call_routine)
    assert call_routine.store.resolve_head() == call_routine.revision


def test_call_context_blocks_dependent_producer_edit(call_routine):
    changed = derive(call_routine)
    # The producer is not a closed routine: direct protected-range validation
    # additionally proves it cannot be silently changed by another owner lane.
    from amiga_reversing.tools import definition_expression_ownership as eo

    owners = eo.Transaction(changed)
    location = (1, 0, 0, 0)
    owners.replace("other", 0, 4, [location], owners.rows([location]))
    with pytest.raises(ValueError, match="depends on edited producer"):
        owners._validate_views()


def test_call_context_rejects_interior_site_before_native(call_routine, monkeypatch):
    monkeypatch.setattr(
        ri, "_native_call", lambda *a: pytest.fail("native preparation")
    )
    with pytest.raises(ValueError, match="incomplete routine"):
        call_routine.set_routine_source_inputs(
            start=10,
            end=20,
            from_call={"start": 0, "site": 2},
            expected_revision=call_routine.revision,
        )


def test_call_context_wrong_same_size_bytes_refuse(call_routine):
    call_routine.original.write_bytes(b"x" * len(call_routine.raw))
    with pytest.raises(ValueError, match="input bytes"):
        derive(call_routine)


def test_unknown_earlier_call_is_not_treated_as_empty(call_routine, tmp_path):
    original = tmp_path / "two-calls.bin"
    original.write_bytes(
        bytes.fromhex("206b00006100000a610000064e754e7130280004322900024e75")
    )
    policy = copy.deepcopy(call_routine.document()["policy"])
    for role in policy["entry_register_seeds"]:
        if role["entry_offset"] == 10:
            role["entry_offset"] = 16
    doc, artifact, _ = dc.migrate(
        original,
        policy,
        member="two-calls",
        source_revision="fixture",
        load_address=0,
        entry_address=0,
        capture_source_definitions=True,
    )
    artifact.close()
    current = RevisionStore(tmp_path / "two-call-store").import_current(
        doc, original, expected_parent=None
    )
    with pytest.raises(ValueError, match="wider input/effect boundary"):
        current.set_routine_source_inputs(
            start=16,
            end=26,
            from_call={"start": 0, "site": 8},
            expected_revision=current.revision,
        )
    assert current.store.resolve_head() == current.revision


def test_call_view_fresh_normal_client_and_exact_undo(call_routine):
    import json
    import subprocess
    import sys

    current = call_routine
    process = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "amiga_reversing.tools.definition_edit_session",
            "--store",
            str(current.store.root),
            "--original",
            str(current.original),
            "--revision",
            current.revision,
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        state = json.loads(process.stdout.readline())
        assert state["semantic_prepared"] is False

        def request(operation, **fields):
            process.stdin.write(
                json.dumps(
                    {
                        "operation": operation,
                        "expected_revision": state["revision"],
                        **fields,
                    }
                )
                + "\n"
            )
            process.stdin.flush()
            state.update(json.loads(process.stdout.readline()))
            assert "error" not in state, state
            return state

        request(
            "set_routine_source_inputs",
            start=10,
            end=20,
            from_call={"start": 0, "site": 4},
        )
        assert state["timings"]["whole_member_analysis_runs"] == 0
        source = request("view", offset=14)["view"]
        assert "Other_value" not in source["rendered_instruction"]
        assert source["source_input_view"]["from_call"] == {"start": 0, "site": 4}
        assert (
            request("reset_routine_source_inputs", start=10)["revision"]
            == current.revision
        )
    finally:
        process.stdin.close()
        assert process.wait(timeout=10) == 0, process.stderr.read()


def test_call_derived_state_is_independent_of_source_view_history(call_routine):
    current = call_routine
    first = derive(current)
    baseline = first.reset_routine_source_inputs(
        start=10, expected_revision=first.revision
    )
    assert baseline.revision == current.revision
    raw = baseline.set_routine_source_inputs(
        start=10, end=20, enabled_registers=[], expected_revision=baseline.revision
    )
    added = derive(raw)
    assert added.revision == first.revision
    removed = added.set_routine_source_inputs(
        start=10, end=20, enabled_registers=[], expected_revision=added.revision
    )
    assert removed.revision == raw.revision
    assert (
        removed.reset_routine_source_inputs(
            start=10, expected_revision=removed.revision
        ).revision
        == current.revision
    )


def test_call_context_rejects_unqualified_platform_before_native(monkeypatch):
    from types import SimpleNamespace

    current = SimpleNamespace(
        manifest={"header": {"context": {"platform": "atari-prg"}}}
    )
    monkeypatch.setattr(
        ri, "_native_call", lambda *a: pytest.fail("native preparation")
    )
    with pytest.raises(ValueError, match="raw Amiga member"):
        ri._derive_call(current, {"start": 0, "site": 4}, 10, 20, [], [], None)


def _with_label(document, offset, name):
    document = copy.deepcopy(document)
    document["source_globals"]["labels"].append(
        {
            "name": name,
            "source_offset": offset,
            "source_section_index": 0,
            "has_runtime_address": 1,
            "runtime_address": offset,
        }
    )
    if document['source_globals'].get('identifier_contract'):
        from amiga_reversing.tools import source_identifier_records as identifiers
        row = document['source_globals']['labels'][-1]
        row['identifier_definition'] = identifiers.label(identifiers._dll(document), row)
    document["source_definition_admission_sha256"] = dc.sha(
        dc.canonical(
            {
                k: document[k]
                for k in ("source_globals", "source_selections", "source_presentation")
            }
        )
    )
    return dc.seal(document)


def test_unrelated_local_label_preserves_call_view_and_reset(
    call_routine, tmp_path, monkeypatch
):
    changed = derive(call_routine)
    doc = _with_label(changed.document(), 8, ".independent_return")
    copied = RevisionStore(tmp_path / "label-store").import_current(
        doc, changed.original, expected_parent=None
    )
    monkeypatch.setattr(
        ri, "_native_call", lambda *a: pytest.fail("unnecessary rederive")
    )
    restored = copied.reset_routine_source_inputs(
        start=10, expected_revision=copied.revision
    )
    expected = _with_label(call_routine.document(), 8, ".independent_return")
    assert restored.document()["source_selections"] == expected["source_selections"]
    assert (
        restored.value("source_globals/labels") == expected["source_globals"]["labels"]
    )


@pytest.mark.parametrize(
    ("offset", "name"), [(2, ".interior"), (12, ".callee_interior"), (8, "NewScope")]
)
def test_relevant_or_scope_label_still_invalidates(
    call_routine, tmp_path, offset, name
):
    changed = derive(call_routine)
    with pytest.raises(ValueError, match="stale or incompatible call"):
        RevisionStore(tmp_path / "bad-label").import_current(
            _with_label(changed.document(), offset, name),
            changed.original,
            expected_parent=None,
        )


def test_legacy_context_keeps_conservative_fingerprint(call_routine, tmp_path):
    changed = derive(call_routine)
    doc = changed.document()
    context = doc[ri.GROUP][0]["call_context"]
    context["schema"] = "nominal-direct-call-source-context-v1"
    context["subject_sha256"] = ri._call_subject(
        doc,
        doc["policy"],
        doc["definitions"],
        doc["source_globals"],
        ri._call_units(changed, context["request"]),
        version=1,
    )
    legacy = RevisionStore(tmp_path / "legacy").import_current(
        dc.seal(doc),
        changed.original,
        expected_parent=None,
    )
    with pytest.raises(ValueError, match="stale or incompatible call"):
        RevisionStore(tmp_path / "legacy-change").import_current(
            _with_label(legacy.document(), 8, ".independent_return"),
            changed.original,
            expected_parent=None,
        )


def test_dependency_filter_keeps_ambiguous_labels():
    rows = [
        {"name": name, "source_offset": 100, "source_section_index": 0}
        for name in ("Scope", ".", ".1bad", ".bad\\name", ".é")
    ]
    assert ri._local_label_dependencies(rows, 0, 20) == rows
    foreign = {"name": ".local", "source_offset": 100, "source_section_index": 1}
    assert ri._local_label_dependencies([foreign], 0, 20) == [foreign]


def test_missing_producer_rows_refuse_as_invalid_context(call_routine):
    doc = derive(call_routine).document()
    doc[ri.GROUP][0]["call_context"]["request"] = {"start": 1, "site": 2}
    with pytest.raises(ValueError, match="stale or incompatible call"):
        ri.validate_call_contexts(doc)


def test_call_source_context_cannot_join_across_return(call_routine, tmp_path):
    """A pointer producer before return cannot feed a separate later routine."""
    original = tmp_path / "separate-return.bin"
    original.write_bytes(bytes.fromhex("206b00004e75610000044e7530280004322900024e75"))
    policy = copy.deepcopy(call_routine.document()["policy"])
    for role in policy["entry_register_seeds"]:
        if role["entry_offset"] == 10:
            role["entry_offset"] = 12
    policy["seeded_code_entrypoints"] = [{"addr": 6, "hunk": 0}]
    doc, artifact, _ = dc.migrate(
        original,
        policy,
        member="separate-return",
        source_revision="fixture",
        load_address=0,
        entry_address=0,
        capture_source_definitions=True,
    )
    artifact.close()
    current = RevisionStore(tmp_path / "separate-return-store").import_current(
        doc,
        original,
        expected_parent=None,
    )
    with pytest.raises(ValueError, match="wider input/effect boundary"):
        current.set_routine_source_inputs(
            start=12,
            end=22,
            from_call={"start": 0, "site": 6},
            expected_revision=current.revision,
        )
    # The native layer must also refuse if its caller bypasses that preflight:
    # no lexical concatenation or invented return edge into the later BSR.
    from amiga_reversing.tools.definition_revisions import _pin_decoder

    dll, _ = _pin_decoder(current.manifest["header"]["backend_sha256"])
    with pytest.raises(ValueError, match="wider input/effect boundary"):
        ri._native_call(
            current.raw,
            ri._units(current, 0, 10),
            current.value("policy/custom_structs"),
            ri._baseline_inputs(current, 0),
            dll,
        )
    assert current.store.resolve_head() == current.revision


@pytest.mark.parametrize(
    "clobber", [False, True, "alias", "unknown", "disjoint", "adjacent"]
)
def test_local_stored_pointer_needs_unbroken_cell_lifetime(tmp_path, clobber):
    """Must-def within one flow differs from a setter in another invocation.

    The record field stays scalar LONG. A0 is stored and read through A1.
    A partial write between store and read must retract the local pointer, even though the original A0 still has its nominal role.
    This is a synthetic solver control, not a Main entry-cell admission.
    """
    write = {
        False: "",
        True: "4269001e",
        "alias": "426b001e",
        "unknown": "4254",
        "disjoint": "42690000",
        "adjacent": "42a9001a",
    }[clobber]
    code = "2348001e2649" + write + "2469001e610000044e75302a00144e75"
    site = 10 + len(bytes.fromhex(write))
    keeps_pointer = clobber in (False, "disjoint", "adjacent")
    entry = site + 6
    original = tmp_path / "local-cell.bin"
    original.write_bytes(bytes.fromhex(code))
    policy = {
        "custom_structs": [
            {
                "name": "Voice",
                "size": 34,
                "fields": [
                    {"name": "instrument", "offset": 30, "size": 4, "type": "long"},
                ],
            },
            {
                "name": "Instrument",
                "size": 28,
                "fields": [
                    {
                        "name": "alternating_ticks",
                        "offset": 20,
                        "size": 2,
                        "type": "word",
                    },
                ],
            },
        ],
        "entry_register_seeds": [
            {
                "entry_offset": address,
                "register": register,
                "kind": "struct_ptr",
                "struct_name": name,
                "note": "explicit fixture input",
            }
            for address, register, name in (
                (0, "A0", "Instrument"),
                (0, "A1", "Voice"),
                (entry, "A2", "Instrument"),
            )
        ],
    }
    doc, artifact, _ = dc.migrate(
        original,
        policy,
        member="local-cell",
        source_revision="fixture",
        load_address=0,
        entry_address=0,
        capture_source_definitions=True,
    )
    artifact.close()
    current = RevisionStore(tmp_path / "local-cell-store").import_current(
        doc,
        original,
        expected_parent=None,
    )
    raw = current.set_routine_source_inputs(
        start=entry,
        end=entry + 6,
        enabled_registers=[],
        expected_revision=current.revision,
    )
    changed = raw.set_routine_source_inputs(
        start=entry,
        end=entry + 6,
        from_call={"start": 0, "site": site},
        expected_revision=raw.revision,
    )
    rows = changed.value(ri.GROUP)[0]["inputs"]
    assert rows == (
        [{"register": "A2", "struct_name": "Instrument"}] if keeps_pointer else []
    )
    fresh = changed.store.open_current(original, revision=changed.revision)
    text = fresh.view().query(entry, expected_revision=fresh.revision, rendered=True)[
        "rendered_instruction"
    ]
    assert ("Instrument_alternating_ticks" in text) == keeps_pointer
    back = fresh.set_routine_source_inputs(
        start=entry,
        end=entry + 6,
        enabled_registers=[],
        expected_revision=fresh.revision,
    )
    assert back.revision == raw.revision
    restored = back.reset_routine_source_inputs(
        start=entry, expected_revision=back.revision
    )
    assert restored.revision == current.revision


@pytest.mark.parametrize("version", [1, 2])
def test_borrowed_call_fingerprint_matches_materialized_read_set(
    call_routine, monkeypatch, version
):
    current = call_routine
    units = ri._call_units(current, {"start": 0, "site": 4})
    document = current.document()
    expected = ri._call_subject(
        document,
        document["policy"],
        document["definitions"],
        document["source_globals"],
        units,
        version=version,
        consumer=(10, 20),
    )
    before = dc.canonical(document)
    monkeypatch.setattr(
        current, "value", lambda *a: pytest.fail("copying whole semantic tables")
    )
    assert (
        ri._current_call_subject(current, units, version=version, consumer=(10, 20))
        == expected
    )
    monkeypatch.undo()
    assert dc.canonical(current.document()) == before


def test_legacy_and_current_call_fingerprint_preparations_remain_separate(
    call_routine, tmp_path
):
    changed = derive(call_routine)
    doc = changed.document()
    context = doc[ri.GROUP][0]["call_context"]
    context["schema"] = "nominal-direct-call-source-context-v1"
    context["subject_sha256"] = ri._call_subject(
        doc,
        doc["policy"],
        doc["definitions"],
        doc["source_globals"],
        ri._call_units(changed, context["request"]),
        version=1,
    )
    legacy = RevisionStore(tmp_path / "legacy-separate").import_current(
        dc.seal(doc), changed.original, expected_parent=None
    )
    updated = derive(legacy)
    assert updated.commit_profile["call_preparation_count"] == 2
    assert updated.commit_profile["call_preparation_reuses"] == 0


def test_overlapping_producer_refuses_before_whole_subject_fingerprint(
    call_routine, monkeypatch
):
    monkeypatch.setattr(
        ri,
        "_current_call_subject",
        lambda *a, **kw: pytest.fail("fingerprint before cheap overlap refusal"),
    )
    with pytest.raises(ValueError, match="recursive/overlapping"):
        call_routine.set_routine_source_inputs(
            start=0,
            end=10,
            from_call={"start": 0, "site": 4},
            expected_revision=call_routine.revision,
        )
    assert call_routine.store.resolve_head() == call_routine.revision


def test_component_subject_matches_portable_facts_without_materializing_tables(
    call_routine, monkeypatch
):
    current = call_routine
    units = ri._call_units(current, {"start": 0, "site": 4})
    document = current.document()
    expected = ri._document_component_call_subject(document, units, (10, 20))
    borrow = current._borrow_value

    def labels_only(name):
        assert name == "source_globals/labels", name
        return borrow(name)

    monkeypatch.setattr(current, "_borrow_value", labels_only)
    assert (
        ri._current_call_subject(current, units, version=3, consumer=(10, 20))
        == expected
    )


@pytest.mark.parametrize(
    "change",
    ["fact", "interior_label", "type", "unknown_call_effect", "declaration", "mapping"],
)
def test_component_subject_preserves_negative_dependencies(call_routine, change):
    changed = derive(call_routine)
    doc = changed.document()
    assert (
        doc[ri.GROUP][0]["call_context"]["schema"]
        == "nominal-direct-call-source-context-v4"
    )
    if change == "fact":
        doc["definitions"]["facts"][0]["confidence"] = 99
    elif change == "interior_label":
        doc["definitions"]["labels"].append(
            {"section_index": 0, "offset": 2, "confidence": 3}
        )
    elif change == "type":
        doc["policy"]["custom_structs"][0]["fields"][0]["pointer_struct"] = "Other"
    elif change == "unknown_call_effect":
        doc["policy"]["function_summaries"] = [
            {"entry_offset": 0, "effects_invalid": True}
        ]
    elif change == "declaration":
        doc["source_globals"]["declarations"].append({"name": "changed", "value": 1})
    else:
        doc["context"]["load_address"] += 2
    with pytest.raises(ValueError, match="stale or incompatible call"):
        ri.validate_call_contexts(doc)


def test_component_subject_snapshot_validation_is_read_only(call_routine, monkeypatch):
    changed = derive(call_routine)
    document = changed.document()
    from amiga_reversing.tools import definition_components as cc

    monkeypatch.setattr(cc, "_put", lambda *a: pytest.fail("validation writes"))
    monkeypatch.setattr(
        dc, "open_artifact", lambda *a: pytest.fail("validation reanalysis")
    )
    assert ri.validate_call_contexts(document) is None


def test_unknown_component_context_or_legacy_algorithm_refuses(call_routine):
    changed = derive(call_routine)
    document = changed.document()
    document[ri.GROUP][0]["call_context"]["schema"] = (
        "nominal-direct-call-source-context-v99"
    )
    with pytest.raises(ValueError, match="stale or incompatible call"):
        ri.validate_call_contexts(document)
    with pytest.raises(ValueError, match="unsupported legacy call fingerprint"):
        ri._call_subject({}, {}, {}, {}, [], version=3)


def test_canonical_site_admission_keeps_active_call_view_refusal(call_routine):
    from amiga_reversing.tools import definition_components as cp, source_symbol_program as symbols
    current=derive(call_routine)
    document=current.document()
    assert document[ri.GROUP][0]['call_context']['schema']=='nominal-direct-call-source-context-v4'
    ri.validate_call_contexts(document)
    before=current.store.resolve_head()
    # Existing canonical producer already refuses this unintegrated scope;
    # never convert its physical component proof behind that guard.
    with pytest.raises(ValueError,match='active source views need canonical producer integration'):
        candidate=symbols.capture(document)
        cp.import_current(current.store,candidate,current.original,expected_parent=current.revision)
    assert current.store.resolve_head()==before and current.document()==document
