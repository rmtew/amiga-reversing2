"""Frozen presentation experiment; production still uses full analysis."""
import copy
import json

import pytest

from amiga_reversing.disasm import c_backend
from amiga_reversing.disasm.binary_source import (
    BinarySourceKind,
    RawAddressModel,
    RawBinarySource,
)
from amiga_reversing.disasm.project_paths import PROJECT_ROOT


def fixture(tmp_path, at=0):
    path = tmp_path / 'fixture.bin'
    path.write_bytes(bytes.fromhex('70074e75000100020003'))
    source = RawBinarySource(BinarySourceKind.RAW_BINARY, path, RawAddressModel.LOCAL_OFFSET, 0, 0, 0, 'fixture', tmp_path / 'cache')
    meta = {'target_type': 'program', 'entry_register_seeds': [], 'entry_comments': [{'hunk': 0, 'addr': at, 'comment': 'original annotation', 'citation': 'fixture'}]}
    file = tmp_path / 'meta.json'
    file.write_text(json.dumps(meta))
    _, _, artifact = c_backend.build_listing_artifact_profile_from_binary_source(source, metadata_path=file, project_root=PROJECT_ROOT)
    return source, file, meta, artifact


@pytest.mark.parametrize('at', [0, 4])
def test_projection_matches_independent_source_and_package_without_mutation(tmp_path, at):
    source, file, meta, artifact = fixture(tmp_path, at)
    try:
        baseline = artifact.inline_source_text_with_profile()[0]
        candidate = copy.deepcopy(meta)
        candidate['entry_comments'][0]['comment'] = 'longer reviewed annotation; same boundary'
        result = artifact.comment_projection_payload(candidate, 2)
        assert result['status'] == 'ok', result
        assert result['projection']['semantic_analysis_runs'] == 0
        assert artifact.inline_source_text_with_profile()[0] == baseline
        file.write_text(json.dumps(candidate))
        _, _, cold = c_backend.build_listing_artifact_profile_from_binary_source(source, metadata_path=file, project_root=PROJECT_ROOT)
        try:
            assert result['canonical_source_text'] == cold.inline_source_text_with_profile()[0]
            assert result['package'] == cold.source_package_payload(2)
            # An annotation text change has no canonical semantic outcome change.
            assert artifact.analysis_payload()[0] == cold.analysis_payload()[0]
        finally:
            cold.close()
    finally:
        artifact.close()


@pytest.mark.parametrize('change', ['type', 'owner', 'seed', 'module', 'settings', 'location', 'provenance', 'added', 'multiline', 'empty', 'nul'])
def test_non_text_dependency_changes_require_full_analysis(tmp_path, change):
    _, file, meta, artifact = fixture(tmp_path)
    try:
        candidate = copy.deepcopy(meta)
        candidate['entry_comments'][0]['comment'] = 'new annotation'
        if change in {'type', 'owner', 'seed', 'module', 'settings'}:
            candidate[change] = {'changed': True}
        elif change == 'location':
            candidate['entry_comments'][0]['addr'] = 2
        elif change == 'provenance':
            candidate['entry_comments'][0]['citation'] = 'another origin'
        elif change == 'added':
            candidate['entry_comments'].append({'addr': 2, 'comment': 'another'})
        else:
            candidate['entry_comments'][0]['comment'] = {'multiline': 'x\ny', 'empty': '', 'nul': 'x\0y'}[change]
        # Replacing the file does not replace the artifact's immutable baseline.
        file.write_text(json.dumps(candidate))
        assert artifact.comment_projection_payload(candidate)['status'] == 'rebuild_required'
    finally:
        artifact.close()


def test_interior_comment_without_unique_row_boundary_falls_back(tmp_path):
    _, _, meta, artifact = fixture(tmp_path, 6)
    try:
        candidate = copy.deepcopy(meta)
        candidate['entry_comments'][0]['comment'] = 'new interpretation'
        assert artifact.comment_projection_payload(candidate)['reason'] == 'unique_authored_comment_row_required'
    finally:
        artifact.close()


def test_same_size_changed_source_falls_back(tmp_path):
    source, _, meta, artifact = fixture(tmp_path)
    try:
        candidate = copy.deepcopy(meta)
        candidate['entry_comments'][0]['comment'] = 'new interpretation'
        source.path.write_bytes(bytes.fromhex('70084e75000100020003'))
        assert artifact.comment_projection_payload(candidate)['reason'] == 'compiled_comment_policy_changed'
    finally:
        artifact.close()


def test_duplicate_origin_requires_full_policy_rebuild(tmp_path):
    source, file, meta, artifact = fixture(tmp_path)
    artifact.close()
    meta['entry_comments'].append({**meta['entry_comments'][0], 'citation': 'separate origin'})
    file.write_text(json.dumps(meta))
    _, _, artifact = c_backend.build_listing_artifact_profile_from_binary_source(source, metadata_path=file, project_root=PROJECT_ROOT)
    try:
        candidate = copy.deepcopy(meta)
        candidate['entry_comments'][0]['comment'] = 'new interpretation'
        assert artifact.comment_projection_payload(candidate)['reason'] == 'compiled_comment_policy_changed'
    finally:
        artifact.close()


def test_missing_source_and_stale_backend_do_not_project(tmp_path, monkeypatch):
    source, _, meta, artifact = fixture(tmp_path)
    try:
        candidate = copy.deepcopy(meta)
        candidate['entry_comments'][0]['comment'] = 'new interpretation'
        source.path.unlink()
        assert artifact.comment_projection_payload(candidate)['status'] == 'rebuild_required'
        def stale(_dll):
            raise c_backend.NativeBackendStale('changed backend')
        monkeypatch.setattr(c_backend, '_require_loaded_native_identity', stale)
        with pytest.raises(c_backend.NativeBackendStale):
            artifact.comment_projection_payload(candidate)
    finally:
        artifact.close()


def test_analysis_setting_change_requires_full_analysis(tmp_path, monkeypatch):
    _, _, meta, artifact = fixture(tmp_path)
    try:
        candidate = copy.deepcopy(meta)
        candidate['entry_comments'][0]['comment'] = 'new interpretation'
        monkeypatch.setenv('AMIGA_REVERSING_TYPED_FLOW_MAX_ITERATIONS', '1')
        assert artifact.comment_projection_payload(candidate)['reason'] == 'analysis_environment_changed'
    finally:
        artifact.close()


def test_change_during_construction_refuses_and_releases_native_owner(tmp_path, monkeypatch):
    source, file, _, artifact = fixture(tmp_path)
    dll = artifact._dll
    artifact.close()
    create = dll.platform_file_facts_v2_listing_artifact_raw_path_create
    destroy = dll.platform_file_facts_v2_listing_artifact_destroy
    released = []
    def changed(*args):
        result = create(*args)
        source.path.write_bytes(bytes.fromhex('70084e75000100020003'))
        return result
    def release(handle):
        released.append(True)
        destroy(handle)
    monkeypatch.setattr(dll, 'platform_file_facts_v2_listing_artifact_raw_path_create', changed)
    monkeypatch.setattr(dll, 'platform_file_facts_v2_listing_artifact_destroy', release)
    with pytest.raises(RuntimeError, match='input changed'):
        c_backend.build_listing_artifact_profile_from_binary_source(source, metadata_path=file, project_root=PROJECT_ROOT)
    assert released == [True]


def test_duplicate_json_keys_are_not_a_projection_baseline(tmp_path):
    source, file, meta, artifact = fixture(tmp_path)
    artifact.close()
    file.write_text(json.dumps(meta)[:-1] + ', "unused": 1, "unused": 2}')
    _, _, artifact = c_backend.build_listing_artifact_profile_from_binary_source(source, metadata_path=file, project_root=PROJECT_ROOT)
    try:
        candidate = json.loads(file.read_text())
        candidate['entry_comments'][0]['comment'] = 'new interpretation'
        assert artifact.comment_projection_payload(candidate)['reason'] == 'ambiguous_metadata_encoding'
    finally:
        artifact.close()


def test_label_metadata_requires_full_analysis_on_same_bytes(tmp_path):
    source, _, meta, artifact = fixture(tmp_path)
    try:
        original = source.path.read_bytes()
        candidate = copy.deepcopy(meta)
        candidate['seeded_code_labels'] = [{'hunk': 0, 'addr': 1, 'name': 'interiorName'}]
        assert artifact.comment_projection_payload(candidate)['status'] == 'rebuild_required'
        assert source.path.read_bytes() == original
    finally:
        artifact.close()
