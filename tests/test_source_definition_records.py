"""Explicit-source review boundary: existing emitter, no analysis constructor."""

import copy

import pytest

from amiga_reversing.tools import definition_checkpoint as dc
from amiga_reversing.tools import source_definition_records as sr


def _legacy_snapshot(store, document):
    """Historical file input fixture; deliberately not a writer protocol."""
    store.root.mkdir(parents=True,exist_ok=True)
    revision=document['revision']
    store.path(revision).write_bytes(dc.canonical(document))
    (store.root/'HEAD').write_text(revision+'\n')
    return revision


@pytest.fixture
def source_fixture(tmp_path):
    original = tmp_path / "original.bin"
    original.write_bytes(bytes.fromhex("203c000000014e75"))
    document, old, _ = dc.migrate(
        original,
        {},
        member="fixture",
        source_revision="synthetic",
        load_address=0,
        entry_address=0,
        capture_source_definitions=True,
    )
    try:
        expected = old.source_package_payload()
    finally:
        old.close()
    return original, document, expected


def test_source_emitter_reopens_without_analysis_constructor(
    source_fixture, monkeypatch
):
    original, document, expected = source_fixture

    def forbidden(*args, **kwargs):
        raise AssertionError("legacy analysis constructor invoked")

    monkeypatch.setattr(dc, "open_artifact", forbidden)
    artifact = sr.open_source_artifact(document, original)
    try:
        assert artifact.source_package_payload() == expected
        assert artifact._definition_profile["semantic_analysis_runs"] == 0
        assert artifact._definition_profile["control_discovery_runs"] == 0
    finally:
        artifact.close()


def test_named_instruction_lookup_uses_existing_emitter(source_fixture):
    original, document, _ = source_fixture
    definition = document["source_selections"][0]["instruction_definition"]
    text = sr.render_instruction(
        dc.cb._platform_file_dll(dc.ROOT), original.read_bytes(), definition
    )
    assert "move.l" in text.lower()
    assert "#$00000001" in text or "#$1" in text or "#1" in text


def test_source_emitter_same_size_wrong_input_refuses(source_fixture):
    original, document, _ = source_fixture
    original.write_bytes(bytes.fromhex("203c000000024e75"))
    with pytest.raises(ValueError, match="original input bytes"):
        sr.open_source_artifact(document, original)


def test_source_edit_requires_explicit_invalidation(source_fixture):
    original, document, _ = source_fixture
    document = copy.deepcopy(document)
    document["source_globals"]["labels"][0]["name"] = "changed"
    document = dc.seal(document)
    with pytest.raises(ValueError, match="admission or bounded invalidation"):
        sr.open_source_artifact(document, original)


def test_missing_unit_and_interior_label_refuse(source_fixture):
    original, document, _ = source_fixture
    for change in ("missing_unit", "interior_label"):
        candidate = copy.deepcopy(document)
        if change == "missing_unit":
            candidate["source_selections"].pop()
        else:
            candidate["source_globals"]["labels"].append(
                {
                    "source_section_index": 0,
                    "source_offset": 2,
                    "name": "requiredInterior",
                }
            )
        # Simulate a readmission request: native structural guards still refuse.
        candidate["source_definition_admission_sha256"] = dc.sha(
            dc.canonical(
                {
                    k: candidate[k]
                    for k in (
                        "source_globals",
                        "source_selections",
                        "source_presentation",
                    )
                }
            )
        )
        candidate = dc.seal(candidate)
        expected = (
            "disagree with accepted admission"
            if change == "missing_unit"
            else "source-definition emitter refused"
        )
        with pytest.raises(ValueError, match=expected):
            sr.open_source_artifact(candidate, original)


def test_instruction_dto_rejects_lossy_or_oversized_fields():
    with pytest.raises(ValueError, match="unrecognized"):
        sr.instruction(
            {
                "unknown": 1,
                "encoding_operands": [],
                "display_operands": [],
                "symbol_accesses": [],
            }
        )
    with pytest.raises(ValueError, match="count"):
        sr.instruction(
            {
                "encoding_operands": [{}] * 5,
                "display_operands": [],
                "symbol_accesses": [],
            }
        )
    with pytest.raises(ValueError, match="exceeds"):
        sr._record(sr.Symbol, {"name": "x" * 256})


def test_immutable_reader_and_stale_writer_do_not_claim_latest(
    source_fixture, tmp_path
):
    from amiga_reversing.tools.definition_revisions import RevisionStore

    original, document, _ = source_fixture
    store = RevisionStore(tmp_path / "revisions")
    first = _legacy_snapshot(store,document)
    view = store.open_view(original, revision=first)
    changed = dc.seal({**document, "source_revision": "second"})
    second = _legacy_snapshot(store,changed)
    assert store.resolve_head() == second
    result = view.query(0, expected_revision=first)
    assert result["revision"] == first
    assert result["latest_head_claimed"] is False
    assert result["decoder_sha256"] == document["backend_sha256"]
    with pytest.raises(ValueError, match="exact revision"):
        view.query(0, expected_revision=second)
    # Stale writes are exercised on the current shared publisher, while the
    # flat file above is only a legacy immutable-reader fixture.
    policy={**document['policy'],'entry_comments':[]}
    admitted=dc.seal({**document,'policy':policy,
        'admission_policy_sha256':dc.sha(dc.canonical(policy))})
    current=RevisionStore(tmp_path/'current').import_current(admitted,original,expected_parent=None)
    updated=current.add_comment(offset=0,text='Current shared writer.',expected_revision=current.revision)
    assert updated.revision!=current.revision
    with pytest.raises(ValueError,match='stale'):
        current.add_comment(offset=0,text='Stale writer.',expected_revision=current.revision)


def test_immutable_snapshot_does_not_weaken_mutable_paths_or_exports(
    source_fixture, tmp_path
):
    from amiga_reversing.tools.definition_revisions import RevisionStore

    original, document, _ = source_fixture
    store = RevisionStore(tmp_path / "revisions")
    revision = _legacy_snapshot(store,document)
    immutable = store.open_view(original, revision=revision)
    mutable = dc.DefinitionView.open(store.path(revision), original)
    original.write_bytes(bytes.fromhex("203c000000024e75"))
    assert immutable.query(0, expected_revision=revision)["revision"] == revision
    with pytest.raises(ValueError, match="changed after view open"):
        mutable.query(0, expected_revision=revision)
    with pytest.raises(ValueError, match="original input bytes"):
        store.open_view(original, revision=revision)
    with pytest.raises(ValueError, match="original input bytes"):
        sr.open_source_artifact(document, original)


def test_immutable_rendered_lookup_pins_decoder_without_whole_file_recheck(
    source_fixture, tmp_path, monkeypatch
):
    from amiga_reversing.tools.definition_revisions import RevisionStore

    original, document, _ = source_fixture
    store = RevisionStore(tmp_path / "revisions")
    revision = _legacy_snapshot(store,document)
    view = store.open_view(original, revision=revision)

    def forbidden(*args, **kwargs):
        raise AssertionError("mutable backend freshness check used by immutable query")

    monkeypatch.setattr(dc.cb, "_require_loaded_native_identity", forbidden)
    query = view.query(0, expected_revision=revision, rendered=True)
    assert "move.l" in query["rendered_instruction"].lower()
    assert query["render_rows_built"] == 1
    assert query["rendered_line_number"] is None
    assert query["freshness_seconds"] < 0.05


def test_bounded_storage_type_edit_and_removal_match_clean_analysis(tmp_path):
    from tests.restore_workflow.legacy_definition_oracle import retype_zero_storage

    original = tmp_path / "scalar.bin"
    original.write_bytes(bytes.fromhex("2039000000084e7500000000"))
    policy = {
        "seeded_entities": [
            {
                "addr": 8,
                "end": 12,
                "hunk": 0,
                "name": "zeroCounter",
                "type": "data",
                "unit": "long",
            }
        ]
    }
    baseline, full, _ = dc.migrate(
        original,
        policy,
        member="scalar",
        source_revision="fixture",
        load_address=0,
        capture_source_definitions=True,
    )
    try:
        baseline_package = full.source_package_payload()
    finally:
        full.close()
    candidate, effects = retype_zero_storage(
        baseline,
        original,
        offset=8,
        unit="word",
        expected_revision=baseline["revision"],
    )
    assert effects["ordinary_consumers"] == [0]
    assert candidate["definitions"] == baseline["definitions"]
    clean, reference, _ = dc.migrate(
        original,
        candidate["policy"],
        member="scalar",
        source_revision="fixture",
        load_address=0,
        capture_source_definitions=True,
    )
    projected = sr.open_source_artifact(candidate, original)
    try:
        assert projected.source_package_payload() == reference.source_package_payload()
        assert clean["definitions"] == candidate["definitions"]
        assert "dc.w" in projected.source_package_payload()["source_text"]
        with pytest.raises(ValueError, match="no full analysis"):
            projected.analysis_payload()
    finally:
        reference.close()
        projected.close()
    removed, _ = retype_zero_storage(
        candidate,
        original,
        offset=8,
        unit="long",
        expected_revision=candidate["revision"],
    )
    assert removed == baseline
    projected = sr.open_source_artifact(removed, original)
    try:
        assert projected.source_package_payload() == baseline_package
    finally:
        projected.close()


def test_storage_edit_refuses_pointer_record_and_interior_dependency(source_fixture):
    from tests.restore_workflow.legacy_definition_oracle import (
        WiderAnalysisRequired,
        retype_zero_storage,
    )

    original, document, _ = source_fixture
    with pytest.raises(ValueError, match="stale"):
        retype_zero_storage(
            document, original, offset=0, unit="word", expected_revision="0" * 64
        )
    with pytest.raises(WiderAnalysisRequired, match="primitive storage unit"):
        retype_zero_storage(
            document,
            original,
            offset=0,
            unit="pointer",
            expected_revision=document["revision"],
        )
    with pytest.raises(WiderAnalysisRequired, match="admitted data owner"):
        retype_zero_storage(
            document,
            original,
            offset=0,
            unit="word",
            expected_revision=document["revision"],
        )


def test_fixed_comment_edit_matches_clean_reference_and_rejects_moved_or_long_text(
    tmp_path,
):
    from tests.restore_workflow.legacy_definition_oracle import (
        WiderAnalysisRequired,
        replace_existing_entry_comment,
    )

    original = tmp_path / "comment.bin"
    original.write_bytes(bytes.fromhex("4e75"))
    policy = {"entry_comments": [{"addr": 0, "hunk": 0, "comment": "old text"}]}
    baseline, full, _ = dc.migrate(
        original,
        policy,
        member="comment",
        source_revision="fixture",
        load_address=0,
        capture_source_definitions=True,
    )
    full.close()
    candidate = replace_existing_entry_comment(
        baseline,
        original,
        offset=0,
        text="new text",
        expected_revision=baseline["revision"],
    )
    clean, full, _ = dc.migrate(
        original,
        candidate["policy"],
        member="comment",
        source_revision="fixture",
        load_address=0,
        capture_source_definitions=True,
    )
    projected = sr.open_source_artifact(candidate, original)
    try:
        assert projected.source_package_payload() == full.source_package_payload()
        assert clean["definitions"] == baseline["definitions"]
    finally:
        projected.close()
        full.close()
    with pytest.raises(WiderAnalysisRequired, match="absent"):
        replace_existing_entry_comment(
            baseline,
            original,
            offset=2,
            text="new text",
            expected_revision=baseline["revision"],
        )
    with pytest.raises(ValueError, match="capacity"):
        replace_existing_entry_comment(
            baseline,
            original,
            offset=0,
            text="x" * 192,
            expected_revision=baseline["revision"],
        )


def test_source_package_checks_input_freshness_again_after_open(source_fixture):
    original, document, _ = source_fixture
    artifact = sr.open_source_artifact(document, original)
    try:
        original.write_bytes(bytes.fromhex("203c000000024e75"))
        with pytest.raises(ValueError, match="changed after source open"):
            artifact.source_package_payload()
    finally:
        artifact.close()


def test_immutable_decoder_is_sealed_not_a_mutable_path_snapshot(
    source_fixture, tmp_path
):
    import errno
    import fcntl
    import os

    from amiga_reversing.tools import definition_revisions as revisions

    original, document, _ = source_fixture
    store = revisions.RevisionStore(tmp_path / "revisions")
    revision = _legacy_snapshot(store,document)
    view = store.open_view(original, revision=revision)
    try:
        seals = fcntl.fcntl(view._decoder_fd, revisions.F_GET_SEALS)
        assert seals & revisions.F_SEAL_WRITE
        assert seals & revisions.F_SEAL_SEAL
        with pytest.raises(PermissionError) as error:
            os.write(view._decoder_fd, b"x")
        assert error.value.errno == errno.EPERM
        assert (
            view.query(0, expected_revision=revision, rendered=True)["decoder_sha256"]
            == document["backend_sha256"]
        )
    finally:
        view.close()


def test_closing_one_view_keeps_shared_sealed_tooling_live(source_fixture, tmp_path):
    from amiga_reversing.tools.definition_revisions import RevisionStore

    original, document, _ = source_fixture
    store = RevisionStore(tmp_path / "revisions")
    revision = _legacy_snapshot(store,document)
    first = store.open_view(original, revision=revision)
    second = store.open_view(original, revision=revision)
    assert first._decoder_fd == second._decoder_fd
    assert first._pinned_decoder._handle == second._pinned_decoder._handle
    loaded = dc.cb._platform_file_dll(dc.ROOT)
    if getattr(loaded, "_amiga_immutable_image", False):
        assert first._pinned_decoder._handle == loaded._handle
    else:
        assert first._pinned_decoder._handle != loaded._handle
    import fcntl
    from amiga_reversing.tools import definition_revisions as revisions

    seals = fcntl.fcntl(first._decoder_fd, revisions.F_GET_SEALS)
    required = (
        revisions.F_SEAL_WRITE
        | revisions.F_SEAL_GROW
        | revisions.F_SEAL_SHRINK
        | revisions.F_SEAL_SEAL
    )
    assert seals & required == required
    first.close()
    with pytest.raises(ValueError, match="closed"):
        first.query(0, expected_revision=revision)
    assert (
        second.query(0, expected_revision=revision, rendered=True)["render_rows_built"]
        == 1
    )
    second.close()


def test_source_package_checks_mutation_during_packaging(source_fixture, monkeypatch):
    original, document, _ = source_fixture
    artifact = sr.open_source_artifact(document, original)
    real_package = dc.cb.CListingArtifact.source_package_payload

    def changed_during_package(self, *args, **kwargs):
        result = real_package(self, *args, **kwargs)
        original.write_bytes(bytes.fromhex("203c000000024e75"))
        return result

    monkeypatch.setattr(
        dc.cb.CListingArtifact, "source_package_payload", changed_during_package
    )
    try:
        with pytest.raises(ValueError, match="changed after source open"):
            artifact.source_package_payload()
    finally:
        artifact.close()


def test_export_refuses_mutable_checkpoint_movement(
    source_fixture, tmp_path, monkeypatch
):
    import sys

    original, document, _ = source_fixture
    checkpoint = tmp_path / "checkpoint.json"
    checkpoint.write_bytes(dc.canonical(document))
    output = tmp_path / "output"
    real_open = sr.open_source_artifact

    def move_checkpoint(*args, **kwargs):
        artifact = real_open(*args, **kwargs)
        real_package = artifact.source_package_payload

        def package(*args, **kwargs):
            result = real_package(*args, **kwargs)
            checkpoint.write_bytes(b"{}")
            return result

        artifact.source_package_payload = package
        return artifact

    monkeypatch.setattr(sr, "open_source_artifact", move_checkpoint)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "source_definition_records",
            "export",
            "--checkpoint",
            str(checkpoint),
            "--original",
            str(original),
            "--output",
            str(output),
        ],
    )
    with pytest.raises(ValueError, match="mutable checkpoint changed"):
        sr.main()
    assert not (output / "package.json").exists()


def test_source_instruction_cannot_be_promoted_outside_accepted_spans(source_fixture):
    original, document, _ = source_fixture
    changed = copy.deepcopy(document)
    changed["definitions"]["spans"] = []
    changed = dc.seal(changed)
    with pytest.raises(ValueError, match="disagree with accepted admission"):
        sr.open_source_artifact(changed, original)


def test_owned_policy_released_on_source_program_close_and_refusal(source_fixture):
    """Native source artifacts own their input policy separately from analysis."""
    from amiga_reversing.tools.definition_resources import memory_status

    original, _, _ = source_fixture
    policy = {
        "custom_structs": [
            {
                "name": "UnusedRecord",
                "size": 4,
                "fields": [{"name": "value", "type": "WORD", "offset": 2, "size": 2}],
            }
        ]
    }
    document, admitted, _ = dc.migrate(
        original,
        policy,
        member="fixture",
        source_revision="policy-lifetime",
        load_address=0,
        entry_address=0,
        capture_source_definitions=True,
    )
    try:
        expected = admitted.source_package_payload()
    finally:
        admitted.close()
    invalid = copy.deepcopy(document)
    invalid["source_globals"]["labels"].append(
        {"source_section_index": 0, "source_offset": 2, "name": "requiredInterior"}
    )
    invalid["source_definition_admission_sha256"] = dc.sha(
        dc.canonical(
            {
                key: invalid[key]
                for key in (
                    "source_globals",
                    "source_selections",
                    "source_presentation",
                )
            }
        )
    )
    invalid = dc.seal(invalid)

    def exercise():
        artifact = sr.open_source_artifact(document, original)
        try:
            assert artifact.source_package_payload() == expected
        finally:
            artifact.close()
        with pytest.raises(ValueError, match="source-definition emitter refused"):
            sr.open_source_artifact(invalid, original)

    exercise()  # First-use allocator/setup is reported separately from retention.
    before = memory_status()["allocator_live_bytes"]
    if before is None:
        pytest.skip("libc live-allocation measurement unavailable")
    for _ in range(12):
        exercise()
    after = memory_status()["allocator_live_bytes"]
    assert after - before < 4 * 1024 * 1024, (before, after)


def test_native_capacity_getter_counts_owned_storage_without_render(source_fixture, monkeypatch):
    import ctypes
    original, document, expected = source_fixture
    import contextlib
    with contextlib.closing(sr.open_source_artifact(document, original)) as artifact:
        # A getter is not another emission/analysis constructor.
        monkeypatch.setattr(artifact, 'inline_source_text_with_profile',
                            lambda: pytest.fail('meter rendered source'))
        cap = artifact.owned_capacity_payload()
        assert cap['available'] is True
        assert cap['owned_requested_bytes'] == sum(cap[k] for k in (
            'artifact_and_names_bytes','policy_owned_heap_bytes','object_arena_owned_bytes',
            'render_plan_owned_bytes','listing_index_owned_bytes'))
        assert cap['artifact_and_names_bytes'] > 0 and cap['render_plan_owned_bytes'] > 0
        dll=artifact._dll
        dll.arena_create.argtypes=[ctypes.c_size_t];dll.arena_create.restype=ctypes.c_void_p
        dll.arena_owned_requested_bytes.argtypes=[ctypes.c_void_p];dll.arena_owned_requested_bytes.restype=ctypes.c_size_t
        dll.arena_destroy.argtypes=[ctypes.c_void_p]
        dll.arena_alloc.argtypes=[ctypes.c_void_p,ctypes.c_size_t];dll.arena_alloc.restype=ctypes.c_void_p
        dll.arena_reset.argtypes=[ctypes.c_void_p]
        arena=dll.arena_create(1)
        try:
            before=dll.arena_owned_requested_bytes(arena)
            assert before>4096
            assert dll.arena_alloc(arena,8000)
            assert dll.arena_owned_requested_bytes(arena)>before+8000
            dll.arena_reset(arena)
            assert dll.arena_owned_requested_bytes(arena)==before
        finally:
            dll.arena_destroy(arena)


def test_unmetered_backend_never_retains_an_idle_source_program(source_fixture, tmp_path, monkeypatch):
    from amiga_reversing.tools import definition_resources as resources
    from amiga_reversing.tools.definition_revisions import RevisionStore
    original, document, expected = source_fixture
    current=RevisionStore(tmp_path/'current').import_current(document, original, expected_parent=None)
    assert current.document() == document
    resources.POOL.clear()
    monkeypatch.setattr(dc.cb.CListingArtifact, 'owned_capacity_payload',
                        lambda self:{'available':False,'reason':'old backend'})
    with resources.operation(), sr.source_resource(current,original) as artifact:
        assert artifact.source_package_payload()==expected
        handle=artifact
    assert not handle._handle.value
    assert not any(k[0]=='source-dto' for k in resources.POOL.live)


@pytest.mark.parametrize('count',[0,1,8,33,256])
def test_metadata_type_capacity_is_proportional_and_source_exact(tmp_path,count):
    original=tmp_path/'types.bin';original.write_bytes(bytes.fromhex('70014e75'))
    policy={'custom_structs':[{'name':f'Type{n}','size':2,
        'fields':[{'name':'value','type':'WORD','offset':0,'size':2}]} for n in range(count)]}
    document,admitted,_=dc.migrate(original,policy,member='fixture',source_revision='capacity',
        load_address=0,entry_address=0,capture_source_definitions=True)
    try:expected=admitted.source_package_payload()
    finally:admitted.close()
    artifact=sr.open_source_artifact(document,original)
    try:
        cap=artifact.owned_capacity_payload()
        assert cap['available'] and cap['custom_struct_count']==cap['custom_struct_capacity']==count
        assert cap['source_analysis_owned_bytes']==0
        assert cap['function_summary_count']==0 and cap['function_summary_capacity']==4
        assert artifact.source_package_payload()==expected
    finally:artifact.close()
    if count==256:
        policy['custom_structs'].append({'name':'Overflow','size':2,
            'fields':[{'name':'value','type':'WORD','offset':0,'size':2}]})
        with pytest.raises((ValueError,RuntimeError)):
            dc.migrate(original,policy,member='fixture',source_revision='too-many-types',
                load_address=0,entry_address=0,capture_source_definitions=True)


def test_idle_source_program_does_not_retain_project_lease(source_fixture,tmp_path):
    import weakref,gc
    from amiga_reversing.tools import definition_resources as resources
    from amiga_reversing.tools.definition_revisions import RevisionStore
    original,document,expected=source_fixture
    current=RevisionStore(tmp_path/'owner').import_current(document,original,expected_parent=None)
    tracked=weakref.ref(current)
    resources.POOL.clear()
    with resources.operation():
        with sr.source_resource(current,original) as artifact:
            assert artifact.source_package_payload()==expected
        assert artifact._definition_current is None
        with pytest.raises(ValueError,match='lease is not active'):artifact.source_package_payload()
    del current;gc.collect();assert tracked() is None
    resources.POOL.clear()


@pytest.mark.parametrize('delta', [0, 4])
def test_runtime_equate_pointer_retains_nominal_access_without_source_target(tmp_path, delta):
    from tests.test_runtime_allocation_plan import definition
    data, policy = definition()
    data = data[:8] + (0x7f0 + delta).to_bytes(4, 'big') + data[12:]
    policy['bootstrap_contracts'][0]['input_sha256'] = dc.sha(data)
    policy['memory_layouts'][0].update(placements=[], bootstrap_variant='native')
    policy.pop('selected_memory_layout_id', None)
    original = tmp_path/'original.bin'
    original.write_bytes(data)
    document, reference, _ = dc.migrate(original, policy, member='runtime-pointer',
        source_revision='public-fixture', load_address=0, entry_address=0,
        capture_source_definitions=True)
    try:
        expected = reference.source_package_payload()
        expected_plan = reference.runtime_allocation_plan('body', 'diagnostic')
    finally:
        reference.close()
    expression, = document['source_globals']['expressions']
    assert not expression.get('has_target'), 'runtime EQU must not invent a source pointee'
    assert expression.get('target_symbol') == 'BODY_STORAGE'
    assert expression.get('addend', 0) == delta
    artifact = sr.open_source_artifact(document, original)
    try:
        assert artifact.source_package_payload() == expected
        assert artifact.runtime_allocation_plan('body', 'diagnostic') == expected_plan
    finally:
        artifact.close()


@pytest.mark.parametrize('value', [0x800, 0x90000])
def test_unresolved_runtime_pointer_value_survives_source_definition_reopen(tmp_path, value):
    from tests.test_runtime_allocation_plan import definition
    data, policy = definition(unresolved_value=value)
    policy['memory_layouts'][0].update(placements=[], bootstrap_variant='native')
    policy.pop('selected_memory_layout_id', None)
    original = tmp_path/'original.bin'
    original.write_bytes(data)
    document, reference, _ = dc.migrate(original, policy, member='unresolved-pointer',
        source_revision='public-fixture', load_address=0, entry_address=0,
        capture_source_definitions=True)
    try:
        expected = reference.source_package_payload()
        expected_plan = reference.runtime_allocation_plan('body', 'diagnostic')
    finally:
        reference.close()
    unresolved = next(e for e in document['source_globals']['expressions'] if e['source_offset'] == 12)
    assert unresolved['logical_address'] == value
    assert not unresolved.get('has_target') and not unresolved.get('target_symbol')
    artifact = sr.open_source_artifact(document, original)
    try:
        assert artifact.source_package_payload() == expected
        assert artifact.runtime_allocation_plan('body', 'diagnostic') == expected_plan
    finally:
        artifact.close()


def test_source_program_keeps_declared_allocation_contract_without_analysis(tmp_path):
    from tests.test_runtime_allocation_plan import definition
    data, policy = definition()
    policy['memory_layouts'][0].update(placements=[],bootstrap_variant='native')
    policy.pop('selected_memory_layout_id',None)
    original=tmp_path/'allocation.bin';original.write_bytes(data)
    document,reference,_=dc.migrate(original,policy,member='allocation',source_revision='public-fixture',
        load_address=0,entry_address=0,capture_source_definitions=True)
    try:
        expected=reference.source_package_payload()
    finally:reference.close()
    artifact=sr.open_source_artifact(document,original)
    try:
        assert artifact.owned_capacity_payload()['source_analysis_owned_bytes']==0
        initial=artifact.runtime_allocation_plan('body','diagnostic')
        assert initial['status']=='bounded_allocation_candidate'
        assert initial['fixups']==[dict(source_section_index=0,source_offset=8,width=4,
            encoding='absolute_long_data',address_domain='runtime_only',region_offset=0,staged_value=0x7f0)]
        assert artifact.runtime_allocation_plan('body','diagnostic',0xf568)['status']=='actual_placement_valid'
        assert artifact.runtime_allocation_plan('body','diagnostic')==initial
        assert artifact.source_package_payload()==expected
    finally:artifact.close()


@pytest.mark.parametrize('count',[4,5,192])
def test_callable_summary_metadata_capacity_keeps_source_exact(tmp_path,count):
    original=tmp_path/'summaries.bin';original.write_bytes(bytes.fromhex('4e75')*count)
    unknown={'schema_version':1,'registers':{'state':'unknown'},
        'memory':{'state':'unknown'},'escapes':{'state':'unknown'}}
    policy={'function_summaries':[{'hunk':0,'entry_offset':2*i,'callable_kind':'direct',
        'function_summary_id':'helper_'+str(i),'inputs':[],'results':[],'effects':unknown} for i in range(count)]}
    document,reference,_=dc.migrate(original,policy,member='summaries',source_revision='public-fixture',
        load_address=0,entry_address=0,capture_source_definitions=True)
    try:expected=reference.source_package_payload()
    finally:reference.close()
    artifact=sr.open_source_artifact(document,original)
    try:
        capacity=artifact.owned_capacity_payload()
        assert capacity['source_analysis_owned_bytes']==0
        assert capacity['function_summary_count']==count
        assert count<=capacity['function_summary_capacity']<=192
        assert artifact.source_package_payload()==expected
    finally:artifact.close()
    # Appending beyond the same public bound refuses, rather than truncating.
    if count==192:
        policy['function_summaries'].append({'hunk':0,'entry_offset':0,'callable_kind':'direct',
            'function_summary_id':'overflow','inputs':[],'results':[],'effects':unknown})
        with pytest.raises((ValueError,RuntimeError)):
            dc.migrate(original,policy,member='summaries',source_revision='overflow',
                load_address=0,entry_address=0,capture_source_definitions=True)
