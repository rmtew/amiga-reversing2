"""Naming a native anonymous data boundary never classifies its bytes."""
import pytest
from tests.test_disk_set_state import editable
from tests.test_scoped_source_global_declaration import declaration
from tests.test_scoped_code_entry import code_request, snapshot


def setup(tmp_path, monkeypatch, protected=False):
    imports = ({'hunk': 0, 'addr': 4, 'end': 8, 'type': 'data', 'unit': 'word',
                'seed_origin': 'manual_analysis', 'review_status': 'seeded',
                'citation': 'Independent protected scalar'},) if protected else ()
    return editable(tmp_path, monkeypatch, record_data=bytes.fromhex('70094e75'),
                    record_imports=imports)


def test_anonymous_native_data_boundary_can_be_named_then_separately_classified(tmp_path, monkeypatch):
    _, target, _, call = setup(tmp_path, monkeypatch)
    selected = call('inspect', source_offset=4, row_kind='data')
    assert 'label.declare_source_global' in [c['command_id'] for c in selected['commands']]
    assert 'row.seed.code' not in [c['command_id'] for c in selected['commands']]
    original = (target/'main.s').read_bytes()
    result = call('interpret', **declaration(selected))
    assert result['verification']['media_exact']
    text = (target/'main.s').read_text()
    assert 'restoredEntry:' in text and '#9' not in text
    label = call('inspect', source_offset=4, row_kind='label')
    assert 'row.seed.code' in [c['command_id'] for c in label['commands']]
    # No duplicate declaration from the data row once a point exists.
    data = call('inspect', source_offset=4, row_kind='data')
    assert 'label.declare_source_global' not in [c['command_id'] for c in data['commands']]
    undo = call('rollback', action_id=result['actions'][0]['action_id'], expected_revision=result['revision'])
    assert (target/'main.s').read_bytes() == original
    call('rollback', action_id=result['actions'][0]['action_id'], redo=True, expected_revision=undo['revision'])
    label = call('inspect', source_offset=4, row_kind='label')
    call('interpret', **code_request(label))
    assert '#9' in (target/'main.s').read_text()


def test_naming_a_protected_data_boundary_keeps_its_ownership(tmp_path, monkeypatch):
    _, target, _, call = setup(tmp_path, monkeypatch, protected=True)
    selected = call('inspect', source_offset=4, row_kind='data')
    call('interpret', **declaration(selected))
    label = call('inspect', source_offset=4, row_kind='label')
    assert 'row.seed.code' not in [c['command_id'] for c in label['commands']]
    before = snapshot(target)
    with pytest.raises(ValueError, match='not available'):
        call('interpret', **code_request(label))
    assert snapshot(target) == before


@pytest.mark.parametrize('change', ['address', 'stale', 'other_member', 'interior'])
def test_data_point_refuses_overrides_stale_scope_and_non_boundaries(tmp_path, monkeypatch, change):
    _, target, _, call = setup(tmp_path, monkeypatch)
    if change == 'interior':
        with pytest.raises(ValueError, match='no canonical row'):
            call('inspect', source_offset=5, row_kind='data')
        return
    selected = call('inspect', source_offset=4, row_kind='data')
    r = declaration(selected)
    if change == 'address':
        r['parameters']['addr'] = 6
    elif change == 'stale':
        call('interpret', **declaration(selected))
    before = snapshot(target)
    with pytest.raises((ValueError, RuntimeError), match='name|source|member|revision|blocked|locator'):
        call('interpret', member='overlay' if change == 'other_member' else 'main', **r)
    assert snapshot(target) == before


def test_data_point_rehashes_member_bytes_and_does_not_claim_disk_verification(tmp_path, monkeypatch):
    from amiga_reversing.disasm import restoration
    from amiga_reversing.disasm.disk_set import DiskSet
    project, target, media, _ = setup(tmp_path, monkeypatch)
    raw = DiskSet.load(target, project_root=project).recover(media)[0]['main']
    path = tmp_path/'main.bin'
    path.write_bytes(raw)
    def call(operation, **body):
        return restoration.execute(target.name, {'operation': operation,
            'member_id': 'main', 'input_mode': 'member',
            'member_paths': {'main': str(path)}, **body})
    selected = call('inspect', source_offset=4, row_kind='data')
    path.write_bytes(bytes(len(raw)))
    before = snapshot(target)
    with pytest.raises(ValueError, match='SHA-256'):
        call('interpret', **declaration(selected))
    assert snapshot(target) == before
    path.write_bytes(raw)
    result = call('interpret', **declaration(selected))
    assert result['verification']['verification_scope'] == 'member'
    assert result['verification']['media_exact'] is None
    assert result['verification']['all_placement_coverage'] is None
