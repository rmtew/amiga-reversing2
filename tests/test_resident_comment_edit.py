"""Ordinary journal overwrites may reuse only a proved immutable comment view."""
import json

import pytest

from amiga_reversing.disasm import c_backend
from amiga_reversing.disasm.disk_set import DiskSet
from tests.test_disk_member_artifact_reuse import counted_fixture
from tests.test_disk_set_state import request


def test_normal_existing_comment_edit_reuses_plan_and_keeps_verification_independent(tmp_path, monkeypatch):
    (_, target, _, call, _), service, _ = counted_fixture(tmp_path, monkeypatch)
    try:
        first = call('inspect', source_offset=0)
        added = call('interpret', **request(first, 'Original constant interpretation.'))
        assert not added['workflow_profile']['comment_projection']['eligible']
        inspected = call('inspect', source_offset=0)
        before = DiskSet.load(target, project_root=tmp_path)
        metadata_file = target / before.members['main']['analysis']['metadata']['path']
        old = json.loads(metadata_file.read_bytes())
        original = c_backend.listing_artifact_source_projection_with_c_backend_profile
        calls = []
        def full(*args, **kwargs):
            calls.append(True)
            return original(*args, **kwargs)
        monkeypatch.setattr(c_backend, 'listing_artifact_source_projection_with_c_backend_profile', full)
        project = c_backend.CListingArtifact.comment_projection_payload
        def checked_policy(self, metadata, minimum_asset_size):
            assert minimum_asset_size == self.source_output_policy.minimum_asset_size
            return project(self, metadata, minimum_asset_size)
        monkeypatch.setattr(c_backend.CListingArtifact, 'comment_projection_payload', checked_policy)
        edited = call('interpret', **request(inspected, 'MOVEQ supplies the signed constant seven.'))
        assert edited['workflow_profile']['pre_edit_analysis'][0]['reused']
        view = edited['workflow_profile']['comment_projection']
        assert view['eligible'] and view['used'] and view['semantic_analysis_runs'] == 0
        assert calls == []
        assert service.debug_state()['artifact_projects'] == []
        new = json.loads(metadata_file.read_bytes())
        a, b = old.pop('entry_comments'), new.pop('entry_comments')
        assert old == new and len(a) == len(b)
        assert [{k:v for k,v in x.items() if k!='comment'} for x in a] == [{k:v for k,v in x.items() if k!='comment'} for x in b]
        assert edited['verification']['media_exact'] is None
        with pytest.raises(ValueError, match='stale_revision'):
            call('interpret', **request(inspected, 'Stale edit'))
        # Clean regeneration is not satisfied by the candidate's view/result.
        checked = call('verify_member', expected_revision=edited['revision'], member_id='main', output=str(tmp_path/'proof'))
        assert checked['verification']['kind'] == 'disk_set_member_source_verification'
        assert calls
    finally:
        service.reset()


def test_eligible_comment_fallback_releases_preimage_before_full_candidate(tmp_path, monkeypatch):
    (_, _, _, call, _), service, _ = counted_fixture(tmp_path, monkeypatch)
    try:
        call('interpret', **request(call('inspect', source_offset=0), 'Existing authored comment.'))
        inspected = call('inspect', source_offset=0)
        monkeypatch.setattr(c_backend.CListingArtifact, 'comment_projection_payload',
                            lambda *args: {'status':'rebuild_required','reason':'test_ambiguous_policy'})
        original = c_backend.listing_artifact_source_projection_with_c_backend_profile
        called = []
        def full(*args, **kwargs):
            assert service.debug_state()['artifact_projects'] == []
            called.append(True)
            return original(*args, **kwargs)
        monkeypatch.setattr(c_backend, 'listing_artifact_source_projection_with_c_backend_profile', full)
        result = call('interpret', **request(inspected, 'Updated authored comment.'))
        assert called and not result['workflow_profile']['comment_projection']['used']
        assert result['workflow_profile']['comment_projection']['reason'] == 'test_ambiguous_policy'
        assert result['verification']['member_sources_exact']
    finally:
        service.reset()


def test_duplicate_import_and_authored_origin_falls_back_without_dropping_either(tmp_path, monkeypatch):
    from amiga_reversing.disasm import server
    from amiga_reversing.disasm.listing_projection import ListingProjectionService
    from tests.test_disk_set_state import editable
    from tests.test_imported_comment_replacement import imported

    service = ListingProjectionService()
    monkeypatch.setattr(server, '_LISTING_PROJECTION_SERVICE', service)
    _, target, _, call = editable(tmp_path, monkeypatch, entry_comments=[imported('Same text')])
    try:
        call('interpret', **request(call('inspect', source_offset=0), 'Same text'))
        selected = call('inspect', source_offset=0)
        changed = call('interpret', **request(selected, 'New authored observation.'))
        view = changed['workflow_profile']['comment_projection']
        assert view['eligible'] and not view['used']
        assert view['reason'] == 'compiled_comment_policy_changed'
        assert 'candidate_native_profiles' in changed['workflow_profile']
        text = (target/'main.s').read_text()
        assert 'Same text' in text and 'New authored observation.' in text
        assert changed['verification']['media_exact']
    finally:
        service.reset()


def test_retained_preimage_is_released_on_staging_failure(tmp_path, monkeypatch):
    from amiga_reversing.disasm import disk_set_state
    from tests.test_scoped_scalar_arrays import snapshot

    (_, target, _, call, _), service, _ = counted_fixture(tmp_path, monkeypatch)
    try:
        call('interpret', **request(call('inspect', source_offset=0), 'Existing authored comment.'))
        selected = call('inspect', source_offset=0)
        before = snapshot(target)
        def fail(*args, **kwargs):
            assert kwargs['comment_artifact'] is not None
            raise ValueError('staging failed')
        monkeypatch.setattr(disk_set_state, '_apply_member_change', fail)
        with pytest.raises(ValueError, match='staging failed'):
            call('interpret', **request(selected, 'Updated authored comment.'))
        assert service.debug_state()['artifact_projects'] == []
        assert snapshot(target) == before
    finally:
        service.reset()


def test_old_receipt_cannot_accept_a_new_incremental_edit(tmp_path, monkeypatch):
    (_, _, _, call, _), service, _ = counted_fixture(tmp_path, monkeypatch)
    try:
        first = call('interpret', **request(call('inspect', source_offset=0), 'Existing authored comment.'))
        verified = call('verify_member', expected_revision=first['revision'], output=str(tmp_path/'old-proof'))
        changed = call('interpret', **request(call('inspect', source_offset=0), 'Updated authored comment.'))
        assert changed['workflow_profile']['comment_projection']['used']
        with pytest.raises(ValueError, match='receipt does not match'):
            call('review', expected_revision=changed['revision'], action_id=changed['actions'][0]['action_id'],
                 verification_id=verified['verification']['receipt_id'], decision='accept', reason='Old receipt must not follow the edit.')
    finally:
        service.reset()
