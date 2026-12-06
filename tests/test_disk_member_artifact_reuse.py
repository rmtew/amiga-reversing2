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


def test_authentication_split_is_fresh_on_reuse_without_changing_inspection(tmp_path, monkeypatch):
    (_, _, _, call, _), service, built = counted_fixture(tmp_path, monkeypatch)
    try:
        first = call("inspect", source_offset=0)
        second = call("inspect", source_offset=0)
        assert first["row"] == second["row"]
        assert first["context"] == second["context"]
        assert first["commands"] == second["commands"]
        assert len(built) == 1
        phases = {
            "input_values_seconds", "direct_manual_replay_seconds",
            "direct_decision_read_seconds", "effective_metadata_seconds",
            "other_authentication_seconds",
        }
        for result in (first, second):
            profile = result["workflow_profile"]["pre_edit_analysis"][0]
            split = profile["authentication_breakdown"]
            assert set(split) == phases
            assert all(value >= 0 for value in split.values())
            assert split["input_values_seconds"] > 0
            assert split["direct_manual_replay_seconds"] > 0
            assert split["direct_decision_read_seconds"] > 0
            assert split["effective_metadata_seconds"] > 0
            assert sum(split.values()) == pytest.approx(profile["authentication_seconds"])
        assert second["workflow_profile"]["pre_edit_analysis"][0]["reused"]
    finally:
        service.reset()


def test_opt_in_effective_profile_preserves_catalog_and_has_no_private_paths(tmp_path, monkeypatch):
    import json

    (_, _, _, call, _), service, built = counted_fixture(tmp_path, monkeypatch)
    try:
        plain = call("inspect", source_offset=0)
        profiled = call("inspect", source_offset=0, profile_effective_metadata=True)
        for key in ("revision", "row", "context", "commands"):
            assert profiled[key] == plain[key]
        assert len(built) == 1
        before = plain["workflow_profile"]["pre_edit_analysis"][0]
        after = profiled["workflow_profile"]["pre_edit_analysis"][0]
        assert before["effective_metadata_profile"] == {}
        profile = after["effective_metadata_profile"]["main"]
        names = {row["function"] for row in profile["stages"]}
        assert {"load_manual_projection", "_apply_manual_seed_projection", "dumps"} <= names
        assert 0 < len(profile["hottest"]) <= 20
        assert all(row["cumulative_seconds"] >= row["own_seconds"] >= 0
                   for row in profile["hottest"])
        assert str(tmp_path) not in json.dumps(profile)
        assert after["reused"]
    finally:
        service.reset()


@pytest.mark.parametrize("change", ["wrong_bytes", "stale_revision", "snapshot_mismatch"])
def test_profile_cannot_skip_input_revision_or_snapshot_refusal(tmp_path, monkeypatch, change):
    (_, _, member, call, _), service, built = counted_fixture(tmp_path, monkeypatch)
    try:
        call("inspect", source_offset=0)
        extra = {}
        if change == "wrong_bytes":
            data = bytearray(member.read_bytes())
            data[0] ^= 1
            member.write_bytes(data)
        elif change == "stale_revision":
            extra["expected_revision"] = "0" * 64
        else:
            from amiga_reversing.disasm import effective_metadata

            monkeypatch.setattr(effective_metadata, "effective_metadata_text", lambda *a, **kw: "{}")
        with pytest.raises(ValueError):
            call("inspect", source_offset=0, profile_effective_metadata=True, **extra)
        assert len(built) == 1
    finally:
        service.reset()


def test_inspection_edit_reuses_preimage_and_verified_unchanged_candidate(tmp_path, monkeypatch):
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
        assert len(service.debug_state()["artifact_projects"]) == 1
        assert edited['workflow_profile']['candidate_retention']['promoted']
        after = call("inspect", source_offset=0)
        assert after["workflow_profile"]["pre_edit_analysis"][0]["reused"]
        assert len(built) == 1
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
        assert len(service.debug_state()["artifact_projects"]) == 1
        assert call('inspect', source_offset=0)['workflow_profile']['pre_edit_analysis'][0]['reused']
        assert not call('inspect', member_id='return_view', source_offset=0)['workflow_profile']['pre_edit_analysis'][0]['reused']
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


def test_published_candidate_survives_staging_cleanup_but_not_independent_verify(tmp_path, monkeypatch):
    (_, target, _, call, _), service, _ = counted_fixture(tmp_path, monkeypatch)
    original = c_backend.CListingArtifact.create
    constructed = []
    def create(cls, *args, **kwargs):
        result = original(*args, **kwargs)
        constructed.append(result)
        return result
    monkeypatch.setattr(c_backend.CListingArtifact, 'create', classmethod(create))
    try:
        initial = call('inspect', source_offset=0)
        changed = call('interpret', **request(initial))
        assert len(constructed) == 2
        after = call('inspect', source_offset=0)
        assert after['workflow_profile']['pre_edit_analysis'][0]['reused']
        assert len(constructed) == 2
        held = constructed[-1]
        assert held.query_payload('instructions', limit=100)['items']
        checked = call('verify_member', expected_revision=changed['revision'],
                       output=str(tmp_path/'independent'))
        assert checked['verification']['kind'] == 'disk_set_member_source_verification'
        assert len(constructed) > 2
        assert held._handle.value
    finally:
        service.reset()
    assert all(not item._handle.value for item in constructed)


def test_candidate_assembly_failure_closes_prepared_state_and_keeps_target(tmp_path, monkeypatch):
    from amiga_reversing.disasm.disk_set import DiskSet
    from tests.test_scoped_scalar_arrays import snapshot
    (_, target, _, call, _), service, _ = counted_fixture(tmp_path, monkeypatch)
    try:
        selected = call('inspect', source_offset=0)
        before = snapshot(target)
        def reject(*args, **kwargs):
            raise ValueError('candidate assembly refused')
        monkeypatch.setattr(DiskSet, 'build_member', reject)
        with pytest.raises(ValueError, match='candidate assembly refused'):
            call('interpret', **request(selected))
        assert service.debug_state()['artifact_projects'] == []
        assert snapshot(target) == before
    finally:
        service.reset()


def test_environment_changed_before_promotion_declines_retention(tmp_path, monkeypatch):
    from amiga_reversing.disasm.disk_set import DiskSet
    (_, _, _, call, _), service, _ = counted_fixture(tmp_path, monkeypatch)
    original = DiskSet.build_member
    try:
        selected = call('inspect', source_offset=0)
        def changed(*args, **kwargs):
            proof = original(*args, **kwargs)
            monkeypatch.setenv('TEST_PREPARED_STATE_EPOCH', 'changed')
            return proof
        monkeypatch.setattr(DiskSet, 'build_member', changed)
        result = call('interpret', **request(selected))
        assert result['verification']['member_sources_exact']
        assert not result['workflow_profile']['candidate_retention']['promoted']
        assert service.debug_state()['artifact_projects'] == []
    finally:
        service.reset()


@pytest.mark.parametrize('change', ['wrong_bytes', 'environment', 'renderer'])
def test_retained_candidate_still_reauthenticates_each_read(tmp_path, monkeypatch, change):
    (_, _, member, call, _), service, _ = counted_fixture(tmp_path, monkeypatch)
    try:
        selected = call('inspect', source_offset=0)
        changed = call('interpret', **request(selected))
        assert changed['workflow_profile']['candidate_retention']['promoted']
        if change == 'wrong_bytes':
            raw = bytearray(member.read_bytes())
            raw[0] ^= 1
            member.write_bytes(raw)
            with pytest.raises(ValueError, match='SHA-256|hash|identity|digest'):
                call('inspect', source_offset=0)
        else:
            if change == 'environment':
                monkeypatch.setenv('TEST_RETAINED_CANDIDATE_EPOCH', 'changed')
            else:
                from amiga_reversing.disasm import reproduction
                monkeypatch.setattr(reproduction, 'source_renderer_tool_stamps',
                                    lambda root: {'changed': 'yes'})
            inspected = call('inspect', source_offset=0)
            assert not inspected['workflow_profile']['pre_edit_analysis'][0]['reused']
    finally:
        service.reset()


def test_changed_record_candidate_is_built_once_then_retained_only_at_new_revision(tmp_path, monkeypatch):
    from amiga_reversing.disasm import restoration
    from amiga_reversing.disasm.disk_set import DiskSet
    from tests.test_disk_set_state import editable, data_request
    from tests.test_scoped_record_arrays import FIELDS
    service = ListingProjectionService()
    monkeypatch.setattr(server, '_LISTING_PROJECTION_SERVICE', service)
    project, target, paths, _ = editable(tmp_path, monkeypatch, scalar_array=True)
    value = DiskSet.load(target, project_root=project).recover(paths)[0]['main']
    extracted = tmp_path/'main.bin'
    extracted.write_bytes(value)
    def call(operation, **body):
        return restoration.execute(target.name, dict(operation=operation,
            member_id='main', input_mode='member', member_paths={'main':str(extracted)}, **body))
    try:
        selected = call('inspect', source_offset=4, end_offset=32, row_kind='data')
        created = call('interpret', **data_request(selected, 'range.data_block.layout.create',
                                                 {'name':'records', 'default_unit':'word'}))
        assert created['workflow_profile']['candidate_retention']['promoted']
        owned = call('inspect', source_offset=4, end_offset=32, row_kind='data')
        assert owned['workflow_profile']['pre_edit_analysis'][0]['reused']
        declared = call('interpret', **data_request(owned, 'range.data_block.records.declare',
            dict(record_type='Pair', record_size=4, record_count=7, record_stride=4,
                 fields=FIELDS, field_presentation=True)))
        assert declared['workflow_profile']['preimage_released_before_candidate']
        assert declared['workflow_profile']['candidate_retention']['promoted']
        fresh = call('inspect', source_offset=4, end_offset=32, row_kind='data')
        assert fresh['revision'] != created['revision']
        assert fresh['workflow_profile']['pre_edit_analysis'][0]['reused']
        text = (target/'main.s').read_text()
        assert 'category' in text and 'actionWord14' in text
        proof = call('verify_member', expected_revision=declared['revision'],
                     output=str(tmp_path/'record-proof'))
        assert proof['regeneration']['main']['whole_source_package_exact']
    finally:
        service.reset()

@pytest.mark.parametrize('preview_kind', [None, 'instruction'])
@pytest.mark.parametrize('batch', [False, True])
def test_preview_context_rejected_before_artifact_without_losing_preimage(
    tmp_path, monkeypatch, preview_kind, batch
):
    import copy
    from amiga_reversing.disasm import disk_set_state
    from tests.test_scoped_scalar_arrays import snapshot

    (_, target, _, call, _), service, built = counted_fixture(tmp_path, monkeypatch)
    try:
        inspected = call('inspect', source_offset=0)
        good = request(inspected)
        bad = copy.deepcopy(good)
        bad['context']['element_kind'] = preview_kind
        before = snapshot(target)
        resident = service.debug_state()['artifact_projects']
        original = disk_set_state._artifact

        def forbidden(*args, **kwargs):
            pytest.fail('invalid preview context reached native preparation')

        with monkeypatch.context() as early:
            early.setattr(disk_set_state, '_artifact', forbidden)
            if batch:
                entries = [
                    {k: v for k, v in body.items() if k != 'expected_revision'}
                    for body in (good, bad)
                ]
                with pytest.raises(ValueError, match='exact inspected context'):
                    call('interpret_batch', expected_revision=inspected['revision'], entries=entries)
            else:
                with pytest.raises(ValueError, match='exact inspected context'):
                    call('interpret', **bad)
        assert snapshot(target) == before
        assert service.debug_state()['artifact_projects'] == resident
        assert len(built) == 1
        assert disk_set_state._artifact is original
        accepted = call('interpret', **good)
        assert accepted['workflow_profile']['pre_edit_analysis'][0]['reused']
        assert accepted['verification']['member_sources_exact']
        assert accepted['verification']['media_exact'] is None
    finally:
        service.reset()
