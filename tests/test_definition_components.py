"""Review-only flat current-state components: no replay and atomic HEAD."""

import os
import contextlib

import pytest

from amiga_reversing.tools import definition_checkpoint as dc
from amiga_reversing.tools import definition_components as cp
from amiga_reversing.tools.definition_revisions import RevisionStore
from tests.restore_workflow.legacy_definition_oracle import replace_existing_entry_comment


@pytest.fixture
def current(tmp_path):
    original = tmp_path / "input.bin"
    original.write_bytes(bytes.fromhex("203c000000014e75"))
    document, artifact, _ = dc.migrate(
        original,
        {"entry_comments": [{"addr": 0, "hunk": 0, "comment": "old text"}]},
        member="fixture",
        source_revision="synthetic",
        load_address=0,
        entry_address=0,
        capture_source_definitions=True,
    )
    artifact.close()
    store = RevisionStore(tmp_path / "current")
    return (
        original,
        document,
        store.import_current(document, original, expected_parent=None),
    )


@pytest.mark.parametrize('groups,ignored', [({'policy/custom_structs'},()),
    ({'source_selections'},()),({'policy/entry_comments'},{'policy/entry_comments'})])
def test_wider_preparation_cannot_compose_semantic_or_ignored_groups(current,groups,ignored):
    _,document,state=current
    with pytest.raises(ValueError,match='only authored comment cells'):
        state.prepare_update(document,compose_groups=groups,ignore_groups=ignored)


def test_lossless_current_state_and_lexical_inverse(current, monkeypatch):
    original, document, state = current
    assert state.document() == document
    expected = replace_existing_entry_comment(
        document,
        original,
        offset=0,
        text="new text",
        expected_revision=document["revision"],
    )
    # Commit must not materialize the document or call the legacy seal on it.
    monkeypatch.setattr(state, "document", lambda: pytest.fail("whole document copied"))
    changed = state.replace_comment(
        offset=0, text="new text", expected_revision=state.revision
    )
    assert changed.document() == expected
    assert changed.commit_profile["whole_document_materialized"] is False
    removed = changed.replace_comment(
        offset=0, text="old text", expected_revision=changed.revision
    )
    assert removed.revision == state.revision
    assert removed.document() == document
    with pytest.raises(ValueError, match="stale"):
        changed.replace_comment(
            offset=0, text="stale", expected_revision=changed.revision
        )


def test_prepared_semantics_preserves_concurrent_lexical_save_and_refuses_semantic_movement(current):
    _, document, state = current
    changed = dict(document)
    changed['policy'] = {**document['policy'], 'custom_structs': [
        {'name': 'Pair', 'size': 4, 'fields': []}]}
    changed = dc.seal({**changed, 'admission_policy_sha256': dc.sha(dc.canonical(changed['policy']))})
    prepared = state.prepare_update(changed, ignore_groups={'policy/entry_comments'})
    annotation = state.replace_comment(offset=0, text='concurrent text', expected_revision=state.revision)
    accepted = prepared.commit()
    assert accepted.document()['policy']['custom_structs'] == changed['policy']['custom_structs']
    assert accepted.document()['policy']['entry_comments'] == annotation.document()['policy']['entry_comments']
    assert accepted.commit_profile['reconciled_components'] == 1
    assert accepted.commit_profile['whole_document_written_under_lock'] is False
    with pytest.raises(ValueError, match='dependency_conflict'):
        prepared.commit()
    assert state.store.resolve_head() == accepted.revision


def test_prepared_semantics_checks_original_again_at_commit(current):
    original, document, state = current
    prepared = state.prepare_update(document, ignore_groups={'policy/entry_comments'})
    original.write_bytes(bytes.fromhex('203c000000024e75'))
    with pytest.raises(ValueError, match='original input'):
        prepared.commit()
    assert state.store.resolve_head() == state.revision


def test_semantic_writer_cannot_ignore_a_real_dependency(current):
    _, document, state = current
    with pytest.raises(ValueError, match='dependencies cannot be ignored'):
        state.prepare_update(document, ignore_groups={'source_selections'})
    with pytest.raises(ValueError, match='dependencies cannot be ignored'):
        state.prepare_update(document, remove_groups={'definitions/facts'})


def test_semantic_completion_cannot_create_an_ignored_absent_comment_lane(current, tmp_path):
    original, document, _ = current
    policy = {**document['policy']}
    policy.pop('entry_comments')
    document = dc.seal({**document, 'policy': policy,
                        'admission_policy_sha256': dc.sha(dc.canonical(policy))})
    state = RevisionStore(tmp_path/'without-comments').import_current(document, original, expected_parent=None)
    candidate = {**document, 'policy': {**policy, 'entry_comments': []}}
    candidate = dc.seal({**candidate, 'admission_policy_sha256': dc.sha(dc.canonical(candidate['policy']))})
    prepared = state.prepare_update(candidate, ignore_groups={'policy/entry_comments'})
    with pytest.raises(ValueError, match='schema admission required'):
        state.add_comment(offset=0, text='First comment during propagation.', expected_revision=state.revision)
    accepted = prepared.commit()
    assert accepted.revision == state.revision
    assert 'policy/entry_comments' not in accepted.manifest['groups']


def test_wrong_input_refuses_and_untouched_corruption_requires_full_validation(current):
    original, _, state = current
    original.write_bytes(bytes.fromhex("203c000000024e75"))
    with pytest.raises(ValueError, match="original input"):
        state.store.open_current(original, revision=state.revision)
    original.write_bytes(bytes.fromhex("203c000000014e75"))
    descriptor = state.manifest["groups"]["source_presentation"]["object"]
    path = state.store.root / "objects" / (descriptor["sha256"] + ".json")
    path.chmod(0o600)
    path.write_text("{}")
    # The shared scoped writer inherits this untouched immutable reference;
    # annotation success is not a complete source or rebuild proof.
    changed=state.replace_comment(offset=0,text="new",expected_revision=state.revision)
    assert state.store.resolve_head()==changed.revision
    assert changed.manifest['groups']['source_presentation']==state.manifest['groups']['source_presentation']
    assert path.read_text()=="{}", "annotation silently repaired or replaced unrelated corruption"
    with pytest.raises(ValueError,match="component bytes"):changed.document()
    with pytest.raises(ValueError,match="component bytes"):changed._source_snapshot(original)
    # Consumed annotation bytes still refuse before a save, even on a new
    # cold owner; unused corruption cannot qualify a full verified snapshot.
    group=changed.manifest['groups']['policy/entry_comments']
    used=next(iter(group['chunks'].values()))
    comment_path=state.store.root/'objects'/(used['sha256']+'.json')
    comment_path.chmod(0o600);comment_path.write_text("{}")
    with pytest.raises(ValueError,match="component bytes"):
        changed.replace_comment(offset=0,text="must refuse",expected_revision=changed.revision)
    assert state.store.resolve_head()==changed.revision


@pytest.mark.parametrize(
    "stage",
    ["objects_durable", "metadata_staged", "manifest_durable", "head_pending_durable", "head_published"],
)
def test_process_crash_leaves_complete_old_or_new_state(current, stage):
    original, document, state = current
    pid = os.fork()
    if pid == 0:

        def crash(at):
            if at == stage:
                os._exit(73)

        state.replace_comment(
            offset=0, text="new text", expected_revision=state.revision, fault=crash
        )
        os._exit(1)
    _, status = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(status) == 73
    head = state.store.resolve_head()
    reopened = state.store.open_current(original, revision=head)
    actual = reopened.document()
    if stage == "head_published":
        assert head != state.revision
        assert actual["policy"]["entry_comments"][0]["comment"] == "new text"
    else:
        assert head == state.revision
        assert actual == document
    # No older manifest or unreferenced pending file is needed for reopen.
    for path in state.store.root.glob("*.json"):
        if path != state.store.path(head):
            path.unlink()
    assert state.store.open_current(original, revision=head).document() == actual


def test_lazy_rendered_lookup_has_explicit_unloaded_evidence(current):
    original, _, state = current
    reopened = state.store.open_current(original, revision=state.revision)
    view = reopened.view()
    result = view.query(0, expected_revision=state.revision, rendered=True)
    assert result["facts_loaded"] is False
    assert result["scope"] == "component_revision_rendered_lookup"
    assert len(reopened._loaded) < len(reopened.manifest["groups"])
    with pytest.raises(ValueError, match="revision"):
        view.query(0, expected_revision="0" * 64)


def test_schema_backend_and_manifest_changes_refuse(current):
    import copy

    original, _, state = current
    for field, value in (("schema", "future"), ("backend_sha256", "0" * 64)):
        manifest = {**state.manifest, "header":copy.deepcopy(state.manifest["header"])}
        manifest["header"][field] = value
        with pytest.raises(ValueError, match="schema|backend"):
            cp.CurrentDefinitions(state.store, cp._seal(manifest), original)
    manifest = {**state.manifest, "groups":state.manifest["groups"].changed({}, {"source_presentation"})}
    with pytest.raises(ValueError, match="modified"):
        cp.CurrentDefinitions(state.store, manifest, original)


def test_comment_export_matches_clean_emitter(current):
    from amiga_reversing.tools import source_definition_records as sr

    original, document, state = current
    changed = state.replace_comment(
        offset=0, text="new text", expected_revision=state.revision
    )
    expected = replace_existing_entry_comment(
        document,
        original,
        offset=0,
        text="new text",
        expected_revision=document["revision"],
    )
    with_artifacts = []
    try:
        for doc in (changed.document(), expected):
            with_artifacts.append(sr.open_source_artifact(doc, original))
        assert (
            with_artifacts[0].source_package_payload()
            == with_artifacts[1].source_package_payload()
        )
        assert "new text" in with_artifacts[0].source_package_payload()["source_text"]
    finally:
        for artifact in with_artifacts:
            artifact.close()


def test_component_export_fresh_process(current, tmp_path):
    import json
    import subprocess
    import sys

    original, document, state = current
    output = tmp_path / "export"
    subprocess.run(
        [
            sys.executable,
            "-m",
            "amiga_reversing.tools.source_definition_records",
            "export",
            "--component-state",
            "--revision-store",
            str(state.store.root),
            "--revision",
            state.revision,
            "--original",
            str(original),
            "--output",
            str(output),
        ],
        cwd=dc.ROOT,
        check=True,
        capture_output=True,
    )
    receipt = json.loads((output / "receipt.json").read_bytes())
    assert receipt["component_revision"] == state.revision
    assert receipt["revision"] == state.revision
    assert receipt["disk_verified"] is False
    assert receipt["profile"]["semantic_analysis_runs"] == 0


def test_optional_measurement_entry_point(current, tmp_path):
    import json
    import subprocess
    import sys

    original, document, _ = current
    checkpoint = tmp_path / "input-definitions.json"
    checkpoint.write_bytes(dc.canonical(document))
    output = tmp_path / "measure"
    subprocess.run(
        [
            sys.executable,
            "tests/fixtures/definition_component_measure.py",
            "--checkpoint",
            str(checkpoint),
            "--original",
            str(original),
            "--output",
            str(output),
            "--comment-offset",
            "0",
            "--query-offset",
            "0",
        ],
        cwd=dc.ROOT,
        check=True,
        capture_output=True,
    )
    receipt = json.loads((output / "measurement.json").read_bytes())
    assert receipt["inverse_revision_and_materialized_definitions_exact"]
    assert len(receipt["runs"]) == 3
    assert all(not r["whole_document_materialized"] for r in receipt["runs"])


def test_export_does_not_materialize_or_reseal_legacy_document(current, monkeypatch):
    from amiga_reversing.tools import source_definition_records as sr

    original, _, state = current
    monkeypatch.setattr(
        state, "document", lambda: pytest.fail("legacy materialization")
    )
    monkeypatch.setattr(
        dc, "validate", lambda *a, **k: pytest.fail("whole-document validation")
    )
    artifact = sr.open_source_artifact(state, original)
    try:
        assert artifact.source_package_payload()["source_text"]
        assert artifact._definition_profile["semantic_analysis_runs"] == 0
        assert artifact._definition_profile["native_stages"]["walk_seconds"] >= 0
        # Even an unused component remains authenticated before export.
        descriptor = state.manifest["groups"]["source_presentation"]["object"]
        path = state.store.root / "objects" / (descriptor["sha256"] + ".json")
        path.chmod(0o600)
        path.write_text("{}")
        with pytest.raises(ValueError, match="component bytes"):
            artifact.source_package_payload()
    finally:
        artifact.close()


def test_component_export_keeps_required_interior_label_guard(current):
    import copy

    from amiga_reversing.tools import source_definition_records as sr

    original, _, state = current
    # A resealed invalid fixture is not admitted merely because all JSON hashes
    # are valid. The same required-label/accepted-instruction guard still runs.
    labels = state.value("definitions/labels")
    labels.append({"section_index": 0, "offset": 2, "confidence": 3})
    manifest = copy.deepcopy(state.manifest)
    manifest["groups"]["definitions/labels"] = cp._group(
        state.store.root, ["definitions", "labels"], labels
    )
    manifest = cp._publish(state.store, manifest)
    candidate = state.store.open_current(original, revision=manifest["revision"])
    with pytest.raises(ValueError, match="required interior label"):
        sr.open_source_artifact(candidate, original)


def test_blank_comment_add_fresh_view_replace_remove_exact_undo(current):
    import json
    import subprocess
    import sys

    original, document, state = current
    added = state.add_comment(
        offset=6, text="new at blank", expected_revision=state.revision
    )
    code = """
import json,sys
from amiga_reversing.tools.definition_revisions import RevisionStore
s=RevisionStore(sys.argv[1]).open_current(sys.argv[2],revision=sys.argv[3])
print(json.dumps(s.view().query(6,expected_revision=s.revision,rendered=True)))
"""
    p = subprocess.run(
        [
            sys.executable,
            "-c",
            code,
            str(state.store.root),
            str(original),
            added.revision,
        ],
        cwd=dc.ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    viewed = json.loads(p.stdout)
    assert "    ; new at blank\n" in viewed["rendered_instruction"]
    assert viewed["entry_comments"] == ["new at blank"]
    changed = added.replace_comment(
        offset=6, text="replacement", expected_revision=added.revision
    )
    assert (
        "replacement"
        in changed.view().query(6, expected_revision=changed.revision, rendered=True)[
            "rendered_instruction"
        ]
    )
    removed = changed.remove_comment(offset=6, expected_revision=changed.revision)
    assert removed.revision == state.revision
    assert removed.document() == document
    assert (
        removed.view().query(6, expected_revision=removed.revision, rendered=True)[
            "entry_comments"
        ]
        == []
    )
    with pytest.raises(ValueError, match="stale"):
        added.remove_comment(offset=6, expected_revision=added.revision)
    with pytest.raises(ValueError, match="boundary"):
        removed.add_comment(
            offset=1, text="inside instruction", expected_revision=removed.revision
        )


def test_first_last_comment_round_trip(current):
    original, _, state = current
    empty = state.remove_comment(offset=0, expected_revision=state.revision)
    assert empty.value("policy/entry_comments") == []
    assert empty.manifest["groups"]["policy/entry_comments"]["kind"] == "value"
    first = empty.add_comment(offset=0, text="first", expected_revision=empty.revision)
    assert first.manifest["groups"]["policy/entry_comments"]["kind"] == "paged-list"
    last = first.remove_comment(offset=0, expected_revision=first.revision)
    assert last.revision == empty.revision
    assert (
        state.store.open_current(original, revision=last.revision).value(
            "policy/entry_comments"
        )
        == []
    )


@pytest.mark.parametrize(
    "stage",
    ["objects_durable", "metadata_staged", "manifest_durable", "head_pending_durable", "head_published"],
)
def test_comment_membership_crash_is_atomic(current, stage):
    original, _, state = current
    pid = os.fork()
    if pid == 0:

        def crash(at):
            if at == stage:
                os._exit(73)

        state.add_comment(
            offset=6, text="new", expected_revision=state.revision, fault=crash
        )
        os._exit(1)
    _, status = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(status) == 73
    head = state.store.resolve_head()
    reopened = state.store.open_current(original, revision=head)
    comments = reopened.value("policy/entry_comments")
    if stage == "head_published":
        assert len(comments) == 2 and comments[-1]["comment"] == "new"
    else:
        assert head == state.revision and len(comments) == 1


def test_comment_add_keeps_native_capacity_and_original_identity_guards(current):
    original, _, state = current
    with pytest.raises(ValueError, match="capacity"):
        state.add_comment(offset=6, text="x" * 192, expected_revision=state.revision)
    assert state.store.resolve_head() == state.revision
    raw = bytearray(original.read_bytes())
    raw[-1] ^= 1
    original.write_bytes(raw)
    with pytest.raises(ValueError, match="original input"):
        state.add_comment(offset=6, text="valid text", expected_revision=state.revision)
    assert state.store.resolve_head() == state.revision


def test_internal_readonly_rows_preserve_public_copy_and_ordinal_checks(
    current, monkeypatch
):
    from collections import Counter

    _, _, state = current
    expected = state.value("definitions/facts")
    rows = list(state._iter_rows("definitions/facts"))
    assert Counter(dc.canonical(dict(row)) for row in rows) == Counter(
        dc.canonical(row) for row in expected
    )
    with pytest.raises(TypeError):
        rows[0]["offset"] = 99
    detached = state.value("definitions/facts")
    detached[0]["offset"] = 99
    assert state.value("definitions/facts") == expected
    original = state._chunk

    def malformed(key, descriptor):
        chunk = original(key, descriptor)
        return [*chunk, chunk[0]] if key == "definitions/facts" else chunk

    monkeypatch.setattr(state, "_chunk", malformed)
    with pytest.raises(ValueError, match="row ordinals"):
        list(state._iter_rows("definitions/facts"))
    with pytest.raises(ValueError, match="row ordinals"):
        state.value("definitions/facts")


def test_borrowed_ordered_values_match_public_values_and_keep_copy_isolation(current):
    _, _, state = current
    for name in (
        "definitions/facts",
        "policy/entry_comments",
        "source_globals/labels",
        "source_selections",
    ):
        before = dc.canonical(state.value(name))
        assert dc.canonical(state._borrow_value(name)) == before
        detached = state.value(name)
        if detached:
            detached[0]["detached_only"] = {"nested": [1]}
            if name == "source_selections":
                detached[0]["instruction_definition"]["encoding_operands"].append(
                    {"detached": True}
                )
        assert dc.canonical(state._borrow_value(name)) == before


def test_pure_group_identity_matches_written_layout_without_io(
    current, tmp_path, monkeypatch
):
    _, _, state = current
    for name, group in state.manifest["groups"].items():
        assert cp._group_identity(group["path"], state.value(name)) == group
    path = ["definitions", "facts"]
    rows = [
        {"section_index": 0, "offset": offset, "kind": 1}
        for offset in (cp.PAGE + 3, 0, cp.PAGE * 2 + 1)
    ]
    (tmp_path / "layout").mkdir()
    written = cp._group(tmp_path / "layout", path, rows)
    monkeypatch.setattr(
        cp, "_put", lambda *a: pytest.fail("identity validation must not write")
    )
    assert cp._group_identity(path, rows) == written
    assert cp._group_identity(path, list(reversed(rows))) != written


def test_wider_preparation_uses_shared_publisher_and_preserves_lexical_reconciliation(current):
    _,document,state=current
    prepared=state.prepare_update(document,ignore_groups={'policy/entry_comments'})
    assert isinstance(prepared,cp.ScopedComponentUpdate),'wider preparation still owns a second writer'
    annotated=state.replace_comment(offset=0,text='Preserved shared lexical owner.',expected_revision=state.revision)
    accepted=prepared.commit()
    assert accepted.revision==annotated.revision
    assert accepted.commit_profile['reconciled_components']==1


def test_flat_migration_keeps_reader_but_no_second_current_writer(current, tmp_path):
    from amiga_reversing.tools.definition_revisions import RevisionStore
    original,document,_=current
    assert not hasattr(RevisionStore,'write'),'obsolete flat exact-parent writer remains in the shipped store'
    legacy=RevisionStore(tmp_path/'legacy')
    legacy.root.mkdir()
    # A historical saved input fixture, not an alternate publication protocol.
    legacy.path(document['revision']).write_bytes(dc.canonical(document))
    (legacy.root/'HEAD').write_text(document['revision']+'\n')
    historical=legacy.open_view(original,revision=document['revision'])
    try:assert historical.query(0,expected_revision=document['revision'])['revision']==document['revision']
    finally:historical.close()
    migrated=legacy.import_current(document,original,expected_parent=document['revision'])
    assert migrated.document()==document
    legacy.path(document['revision']).unlink()
    changed=migrated.replace_comment(offset=0,text='Migrated current writer.',expected_revision=migrated.revision)
    fresh=RevisionStore(legacy.root).open_current(original,revision=changed.revision)
    assert fresh.value('policy/entry_comments')[0]['comment']=='Migrated current writer.'
    assert fresh.replace_comment(offset=0,text='old text',expected_revision=fresh.revision).revision==migrated.revision



@pytest.mark.parametrize('framed',[False,True])
def test_extracted_comment_code_changed_during_preparation_refuses(current,tmp_path,monkeypatch,framed):
    from amiga_reversing.tools import definition_comment_edit as comments
    original,_,state=current
    source=tmp_path/'comment-code.py';source.write_bytes(comments._SOURCE_PATH.read_bytes())
    monkeypatch.setattr(comments,'_SOURCE_PATH',source)
    def changed(stage):
        if stage=='objects_durable':
            raw=source.read_bytes();source.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
    from amiga_reversing.tools import definition_resources as resources
    with pytest.raises(ValueError,match='comment implementation changed|consumed input changed'):
        with resources.operation() if framed else contextlib.nullcontext():
            state.replace_comment(offset=0,text='Must not publish.',expected_revision=state.revision,fault=changed)
    assert state.store.resolve_head()==state.revision
    assert state.store.open_current(original,revision=state.revision).value('policy/entry_comments')[0]['comment']=='old text'


@pytest.mark.parametrize('damage',['payload','revision','schema','original'])
def test_flat_migration_authenticates_parent_and_never_revives_flat_writer(current,tmp_path,damage):
    import copy
    original,document,_=current;legacy=RevisionStore(tmp_path/'legacy-negative');legacy.root.mkdir()
    parent=copy.deepcopy(document)
    if damage=='payload':parent['policy']['entry_comments'][0]['comment']='Changed without resealing.'
    elif damage=='revision':parent['revision']='0'*64
    elif damage=='schema':parent['schema']='unsupported-flat-state'
    legacy.path(document['revision']).write_bytes(dc.canonical(parent))
    (legacy.root/'HEAD').write_text(document['revision']+'\n')
    if damage=='original':
        original=tmp_path/'different.bin';original.write_bytes(b'\0'*document['input']['size'])
    with pytest.raises(ValueError):legacy.import_current(document,original,expected_parent=document['revision'])
    assert legacy.resolve_head()==document['revision'] and not hasattr(legacy,'write')
