"""Classify one evidenced label point through normal native/build/journal gates."""
import json
from types import SimpleNamespace

import pytest

from amiga_reversing.disasm import restoration
from amiga_reversing.disasm.disk_set import DiskSet
from amiga_reversing.disasm.disk_set_state import _member_code_entry_available
from tests.test_disk_set_state import data_request, editable, request


def label(offset):
    return {'hunk': 0, 'addr': offset, 'name': 'candidateEntry',
        'seed_origin': 'manual_analysis', 'review_status': 'seeded',
        'citation': 'Synthetic name-only entry identity; classification is separate'}


def setup(tmp_path, monkeypatch, *, raw='70094e75', offset=4, imports=()):
    return editable(tmp_path, monkeypatch, record_data=bytes.fromhex(raw),
                    source_labels=[label(offset)], record_imports=imports)


def code_request(inspected):
    r = request(inspected)
    r.update(command_id='row.seed.code', parameters={})
    r['evidence']['reason'] = 'Synthetic established entry; classify the point and let native analysis determine code bounds.'
    return r


def snapshot(target):
    return {p.relative_to(target): p.read_bytes() for p in target.rglob('*')
            if p.is_file() and p.name != '.target-history.lock'}


def test_unknown_named_entry_uses_native_bounds_exact_build_and_append_only_history(tmp_path, monkeypatch):
    _, target, paths, call = setup(tmp_path, monkeypatch)
    inspected = call('inspect', source_offset=4, row_kind='label')
    assert 'row.seed.code' in [c['command_id'] for c in inspected['commands']]
    prior = (target/'main.s').read_bytes()
    sibling = (target/'overlay.s').read_bytes()
    result = call('interpret', **code_request(inspected))
    assert result['verification']['media_exact'] and result['revision'] != inspected['revision']
    text = (target/'main.s').read_bytes()
    assert b'moveq' in text and b'#9' in text and b'candidateEntry:' in text
    assert b'manual_seed_catalog_' not in text
    assert (target/'overlay.s').read_bytes() == sibling
    again = call('inspect', source_offset=4, row_kind='label')
    assert 'row.seed.code' not in [c['command_id'] for c in again['commands']]
    owner = DiskSet.load(target, project_root=target.parent.parent)
    history = owner.root/owner.members['main']['analysis']['state']['manual_actions.jsonl']['path']
    records = [json.loads(line) for line in history.read_text().splitlines()]
    action = next(r for r in records if r.get('action') == 'create_manual_seed') if any(
        r.get('action') == 'create_manual_seed' for r in records) else records[-1]
    identity = action.get('action_id') or result.get('action_id')
    assert identity
    undone = call('rollback', action_id=identity, expected_revision=result['revision'])
    assert (target/'main.s').read_bytes() == prior
    redone = call('rollback', action_id=identity, redo=True, expected_revision=undone['revision'])
    assert redone['revision'] != undone['revision']
    assert DiskSet.load(target, project_root=target.parent.parent).regenerate(paths)['main']['whole_source_package_exact']


@pytest.mark.parametrize('protection', ['scalar', 'string', 'record', 'odd', 'already_code'])
def test_classification_does_not_override_existing_data_or_instruction_contracts(tmp_path, monkeypatch, protection):
    imports = ()
    offset = 5 if protection == 'odd' else 2 if protection == 'already_code' else 4
    if protection in {'scalar', 'string', 'record'}:
        imports = ({'hunk': 0, 'addr': 4, 'end': 8, 'name': 'protectedData',
            'type': 'data', 'unit': 'word', 'struct_name': 'Protected' if protection == 'record' else None,
            'subtype': 'string' if protection == 'string' else None,
            'seed_origin': 'manual_analysis', 'review_status': 'seeded', 'citation': 'Independent protected fact'},)
    _, target, _, call = setup(tmp_path, monkeypatch, offset=offset, imports=imports)
    inspected = call('inspect', source_offset=offset, row_kind='label')
    assert 'row.seed.code' not in [c['command_id'] for c in inspected['commands']]
    before = snapshot(target)
    with pytest.raises(ValueError, match='not available'):
        call('interpret', **code_request(inspected))
    assert snapshot(target) == before


def test_an_adjacent_classified_header_is_retained_and_does_not_own_the_entry(tmp_path, monkeypatch):
    header = {'hunk': 0, 'addr': 4, 'end': 8, 'name': 'header', 'type': 'data', 'unit': 'word',
        'seed_origin': 'manual_analysis', 'review_status': 'seeded', 'citation': 'Bounded header ending at entry'}
    _, target, _, call = setup(tmp_path, monkeypatch, raw='0010002070094e75', offset=8, imports=(header,))
    selected = call('inspect', source_offset=8, row_kind='label')
    assert any(c['command_id'] == 'row.seed.code' for c in selected['commands'])
    call('interpret', **code_request(selected))
    text = (target/'main.s').read_text()
    assert 'header:' in text and '#9' in text


def test_truncated_native_entry_refuses_without_persisting_the_candidate(tmp_path, monkeypatch):
    _, target, _, call = setup(tmp_path, monkeypatch, raw='3039')
    selected = call('inspect', source_offset=4, row_kind='label')
    before = snapshot(target)
    with pytest.raises((ValueError, RuntimeError), match='refused|exact|native|candidate|verification'):
        call('interpret', **code_request(selected))
    assert snapshot(target) == before


def test_stale_revision_and_another_members_locator_do_not_classify_code(tmp_path, monkeypatch):
    _, target, _, call = setup(tmp_path, monkeypatch)
    selected = call('inspect', source_offset=4, row_kind='label')
    before = snapshot(target)
    with pytest.raises(ValueError, match='subject|locator|scope|member'):
        call('interpret', member='overlay', **code_request(selected))
    assert snapshot(target) == before
    changed = call('inspect', source_offset=0)
    call('interpret', **request(changed))
    before = snapshot(target)
    with pytest.raises(ValueError, match='stale_revision'):
        call('interpret', **code_request(selected))
    assert snapshot(target) == before


def test_declared_layout_keeps_ownership_even_with_an_untyped_interior_label(tmp_path, monkeypatch):
    _, target, _, call = setup(tmp_path, monkeypatch)
    span = call('inspect', source_offset=4, end_offset=8, row_kind='data')
    call('interpret', **data_request(span, 'range.data_block.layout.create',
                                   {'name': 'ownedData', 'default_unit': 'byte'}))
    selected = call('inspect', source_offset=4, row_kind='label')
    assert 'row.seed.code' not in [c['command_id'] for c in selected['commands']]
    before = snapshot(target)
    with pytest.raises(ValueError, match='not available'):
        call('interpret', **code_request(selected))
    assert snapshot(target) == before


def test_member_only_code_entry_rehashes_actual_owner_and_keeps_receipt_scope(tmp_path, monkeypatch):
    project, target, media, _ = setup(tmp_path, monkeypatch)
    owner = DiskSet.load(target, project_root=project)
    member = tmp_path/'actual-main.bin'
    original = owner.recover(media)[0]['main']
    member.write_bytes(original)
    def call(operation, **body):
        return restoration.execute(target.name, {'operation': operation, 'member_id': 'main',
            'input_mode': 'member', 'member_paths': {'main': str(member)}, **body})
    selected = call('inspect', source_offset=4, row_kind='label')
    member.write_bytes(bytes(len(original)))
    before = snapshot(target)
    with pytest.raises(ValueError, match='SHA-256'):
        call('interpret', **code_request(selected))
    assert snapshot(target) == before
    member.write_bytes(original)
    result = call('interpret', **code_request(selected))
    assert result['verification']['verification_scope'] == 'member'
    assert result['verification']['media_exact'] is None
    assert result['verification']['all_placement_coverage'] is None
    assert '#9' in (target/'main.s').read_text()


@pytest.mark.parametrize('change', ['runtime_domain', 'hunk', 'address', 'ambiguous', 'local', 'qualified_local'])
def test_entry_eligibility_keeps_exact_source_domain_and_global_identity(tmp_path, monkeypatch, change):
    project, target, _, call = setup(tmp_path, monkeypatch)
    row = dict(call('inspect', source_offset=4, row_kind='label')['row'])
    if change == 'runtime_domain': row['canonical_label_address_domain'] = 'runtime'
    elif change == 'hunk': row['canonical_label_hunk'] = 1
    elif change == 'address': row['canonical_label_address'] += 2
    elif change == 'ambiguous': row['canonical_label_ambiguous'] = True
    elif change == 'local': row['label'] = '.inner'
    else: row['canonical_label'] = 'outer\\.inner'
    artifact = SimpleNamespace(row_for_source_identity=lambda **kw: None)
    owner = DiskSet.load(target, project_root=project)
    assert not _member_code_entry_available(owner, 'main', row, artifact)
