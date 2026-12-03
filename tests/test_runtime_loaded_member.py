"""Loaded overlays require canonical owner bytes and an observed load epoch."""
import copy
import hashlib
from types import SimpleNamespace

import pytest

from amiga_reversing.disasm.disk_set import DiskSet
from amiga_reversing.tools.runtime_loaded_member import (
    LoadedMemberObserver,
    checked_plan,
    validate_action,
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def rig(monkeypatch):
    values = {'main': b'M'*48+b'ABCD'+b'M'*12, 'bank': b'ABCD'}
    members = {k: {'size': len(v), 'sha256': sha(v),
        'context': {'address_model': 'runtime_absolute', 'load_address': 0x100 if k == 'main' else 0x200}}
        for k, v in values.items()}
    members['alias'] = {**copy.deepcopy(members['bank'])}
    links = [{'kind': 'load', 'source': 'main', 'member': k, 'source_offset': 8+i*8,
        'source_size': 4, 'member_offset': 0, 'size': 4, 'destination': 0x200}
        for i, k in enumerate(('bank', 'alias'))]
    owner = SimpleNamespace(root='root', project_root='project', revision='revision',
        members=members, manifest={'id': 'synthetic', 'relationships': links},
        owner=lambda k: ('main', 48) if k == 'alias' else (k, 0))
    monkeypatch.setattr(DiskSet, 'load', lambda *a, **kw: owner)
    client = SimpleNamespace(joystick=lambda **kw: None, registers=lambda: {'a0': 0x108},
        read_memory=lambda a, n: b'M'*n if a == 0x108 else b'ABCD')
    return owner, values, client


def plan(rig, member='bank'):
    return checked_plan(rig[0], rig[1], 'main', member, revision='revision')[0]


def test_complete_member_receipt_has_mapping_but_never_disk_or_code_proof(rig):
    owner, values, client = rig
    observer = LoadedMemberObserver(owner, values, 'main', 'revision')
    p = plan(rig)
    observer.observe(client, {'action': 'begin', 'member_id': 'bank', 'descriptor_register': 'a0'}, p)
    receipt = observer.observe(client, {'action': 'verify', 'member_id': 'bank'}, p)
    assert receipt['status'] == 'member_bytes_matched'
    assert (receipt['source_start'], receipt['source_end'], receipt['runtime_base']) == (0, 4, 0x200)
    assert receipt['scope'] == 'sampled_runtime_member'
    assert receipt['media_rebuild_verified'] is False
    assert receipt['all_placement_coverage'] is None
    assert receipt['code_execution_admitted'] is False
    with pytest.raises(ValueError, match='current observed load start'):
        observer.observe(client, {'action': 'verify', 'member_id': 'bank'}, p)


@pytest.mark.parametrize('bad', [None, b'WXYZ'])
def test_missing_or_same_size_wrong_member_bytes_rejected(rig, bad):
    rig[1]['bank'] = bad
    with pytest.raises(ValueError, match='full owner bytes'):
        plan(rig)


def test_embedded_member_authenticates_full_owner_not_correct_standalone_child(rig):
    owner, values, _ = rig
    p = plan(rig, 'alias')
    assert p['analysis_owner'] == 'main' and p['source_start'] == 48
    values['alias'] = b'ABCD'
    values['main'] = b'X'*48+b'ABCD'+b'M'*12
    with pytest.raises(ValueError, match='full owner bytes'):
        plan(rig, 'alias')


def test_identical_bytes_do_not_substitute_member_descriptor_or_epoch(rig):
    owner, values, client = rig
    observer = LoadedMemberObserver(owner, values, 'main', 'revision')
    p = plan(rig)
    observer.observe(client, {'action': 'begin', 'member_id': 'bank', 'descriptor_register': 'a0'}, p)
    with pytest.raises(ValueError, match='current observed load start'):
        observer.observe(client, {'action': 'verify', 'member_id': 'alias'}, plan(rig, 'alias'))
    with pytest.raises(ValueError, match='descriptor'):
        observer.observe(client, {'action': 'begin', 'member_id': 'alias', 'descriptor_register': 'a0'}, plan(rig, 'alias'))
    with pytest.raises(ValueError, match='current observed load start'):
        observer.observe(client, {'action': 'verify', 'member_id': 'bank'}, p)


def test_wrong_live_bytes_retire_root_mapping_even_on_failed_load(rig):
    owner, values, client = rig
    observer = LoadedMemberObserver(owner, values, 'main', 'revision')
    p = plan(rig)
    observer.observe(client, {'action': 'begin', 'member_id': 'bank', 'descriptor_register': 'a0'}, p)
    client.read_memory = lambda a, n: b'WXYZ'
    with pytest.raises(ValueError, match='RAM bytes'):
        observer.observe(client, {'action': 'verify', 'member_id': 'bank'}, p)
    observer.guard({'runtime_view': {'base_addr': 0x180, 'source_start': 0, 'source_end': 16}})
    with pytest.raises(ValueError, match='retired'):
        observer.guard({'runtime_view': {'base_addr': 0x1F8, 'source_start': 0, 'source_end': 16}})


def test_revision_and_plan_change_rejected_before_and_after_read(rig):
    owner, values, client = rig
    p = plan(rig)
    observer = LoadedMemberObserver(owner, values, 'main', 'revision')
    with pytest.raises(ValueError, match='Compiled'):
        observer.observe(client, {'action': 'begin', 'member_id': 'bank', 'descriptor_register': 'a0'}, {**p, 'target_id': 'other'})
    observer.observe(client, {'action': 'begin', 'member_id': 'bank', 'descriptor_register': 'a0'}, p)
    def changing(a, n):
        owner.revision = 'changed'
        return b'ABCD'
    client.read_memory = changing
    with pytest.raises(ValueError, match='revision changed'):
        observer.observe(client, {'action': 'verify', 'member_id': 'bank'}, p)


@pytest.mark.parametrize('change', [{'size': 3}, {'source_size': 65}, {'destination': 0xFFFFFF}, {'member_offset': 1}])
def test_partial_unbounded_or_wrapping_transfer_rejected(rig, change):
    rig[0].manifest['relationships'][0].update(change)
    with pytest.raises(ValueError, match='bounded'):
        plan(rig)


@pytest.mark.parametrize('action', [{'action': 'verify', 'member_id': 'bank', 'address': 0x200},
    {'action': 'begin', 'member_id': 'bank'}, {'action': 'begin', 'member_id': 'bank', 'descriptor_register': 'pc'},
    {'action': 'verify', 'member_id': ''}])
def test_authored_actions_cannot_supply_mapping_or_arbitrary_registers(action):
    with pytest.raises(ValueError, match='Loaded-member action'):
        validate_action(action)


def test_uncoordinated_runner_refuses_before_guest_operations():
    from amiga_reversing.tools.copperline_runtime import run_scenario
    with pytest.raises(ValueError, match='checked original-media coordinator'):
        run_scenario(None, {'phases': [{'name': 'load', 'loaded_member': {'action': 'verify', 'member_id': 'bank'}}]}, None)


def test_runner_observes_only_after_source_qualified_hit_and_guards_next_phase(rig):
    from amiga_reversing.tools.copperline_runtime import run_scenario
    owner, values, client = rig
    observer = LoadedMemberObserver(owner, values, 'main', 'revision')
    p = plan(rig)
    phases = [{'name': 'begin', 'breakpoint_address': 0x180,
        'runtime_view': {'base_addr': 0x180, 'source_start': 0, 'source_end': 16},
        'loaded_member': {'action': 'begin', 'member_id': 'bank', 'descriptor_register': 'a0'},
        'loaded_member_plan': p}, {'name': 'stale', 'breakpoint_address': 0x200,
        'runtime_view': {'base_addr': 0x200, 'source_start': 0, 'source_end': 16}}]
    seen = []
    def step(client, phase, *args, **kwargs):
        seen.append(phase['name'])
        return {'status': 'hit', 'address': '0x180'}
    with pytest.raises(ValueError, match='retired'):
        run_scenario(client, {'phases': phases}, None, phase_runner=step, loaded_member_observer=observer)
    assert seen == ['begin']


@pytest.mark.parametrize(('field', 'value'), [
    ('loaded_member_plan', {}),
    ('loaded_member', {'action': 'verify', 'member_id': 'bank'})])
def test_compiler_rejects_forged_or_uncoordinated_actions_before_native_listing(tmp_path, field, value):
    import json

    from amiga_reversing.tools.copperline_session import compile_scenario
    scenario = {'schema_version': 1, 'target_id': 'synthetic', 'identifier': 'bad',
        'phases': [{'name': 'boot', 'observable': 'direct_payload_handoff'},
                   {'name': 'load', 'breakpoint_stable_key': 's0:00000000:instruction',
                    'wait_seconds': 1, field: value}]}
    path = tmp_path/'scenario.json'
    path.write_text(json.dumps(scenario))
    with pytest.raises(ValueError, match='cannot be supplied|single canonical natural stop'):
        compile_scenario('synthetic', path, tmp_path/'compiled.json')


def test_real_dos_ndos_owner_compiles_loaded_plan_from_its_bound_bytes(tmp_path):
    import json

    from amiga_reversing.tools.runtime_analysis import (
        analysis_scope,
        loaded_member_plan,
        member_analysis_scope,
    )
    from tests.test_disk_set import fixture as disk_fixture

    project, target, paths, manifest = disk_fixture(tmp_path)
    manifest['relationships'].append({'kind': 'load', 'source': 'main', 'member': 'overlay',
        'source_offset': 0, 'source_size': 4, 'member_offset': 0, 'size': 4,
        'destination': 0x1000, 'trigger': 'synthetic loader', 'evidence': 'Fixture transfer'})
    from amiga_reversing.disasm.disk_set import subject_identity
    from amiga_reversing.disasm.source_package import _json
    from amiga_reversing.disasm.source_package_publish import (
        load_published_source_package,
        publish_source_package,
    )
    package = load_published_source_package(target)
    package['manifest']['target_identity_sha256'] = subject_identity(manifest)
    package['sha256'] = sha(_json(package['manifest']))
    publish_source_package(package, target)
    manifest['package_sha256'] = package['sha256']
    (target/'manifest.json').write_text(json.dumps(manifest))
    owner = DiskSet.load(target, project_root=project)
    values, _, _ = owner.recover(paths)
    with analysis_scope(), member_analysis_scope(owner, 'main', values):
        p = loaded_member_plan(owner.manifest['id'], 'overlay')
        assert p['member_id'] == p['analysis_owner'] == 'overlay'
        assert p['runtime_base'] == 0x1000 and p['member_sha256'] == sha(values['overlay'])
    with pytest.raises(ValueError, match='canonical member binding'):
        loaded_member_plan(owner.manifest['id'], 'overlay')




def test_compiler_materializes_only_checked_member_plan_at_canonical_row(tmp_path, monkeypatch):
    import json

    from amiga_reversing.tools import copperline_session as cli
    from amiga_reversing.tools import runtime_analysis

    subject = {'target_id': 'amiga_raw_foft', 'analysis_member_id': 'main',
        'artifact_sha256': 'f'*64, 'context': {'load_address': 0x800}}
    row = {'stable_key': 's0:00000010:instruction', 'kind': 'instruction',
           'section_index': 0, 'start_offset': 16}
    artifact = SimpleNamespace(_runtime_member_subject=subject, _runtime_member_revision='current',
        _runtime_observation_views=({'section_index': 0, 'source_start': 0, 'source_end': 64, 'base_addr': 0x800},),
        row_for_source_identity=lambda **kw: row,
        query_payload=lambda *a, **kw: {'items': [
            {'source_offset': i, 'size': 4, 'provenance': 'accepted_instruction'}
            for i in range(0, 48, 4)], 'has_more': False}, close=lambda: None)
    monkeypatch.setattr(cli, 'build_project_listing_artifact_profile', lambda *a: (0, {}, artifact))
    calls = []
    def canonical(target, member):
        calls.append((target, member))
        return {'kind': 'fixture_checked_plan'}
    monkeypatch.setattr(runtime_analysis, 'loaded_member_plan', canonical)
    spec = {'schema_version': 1, 'target_id': 'amiga_raw_foft', 'identifier': 'fixture',
        'original_media_prefix': 'foft', 'analysis_member_id': 'main',
        'phases': [{'name': 'boot', 'observable': 'original_media_handoff'},
                  {'name': 'next', 'breakpoint_stable_key': row['stable_key'], 'wait_seconds': 1,
                   'loaded_member': {'action': 'verify', 'member_id': 'overlay'}}]}
    spec['phases'].insert(1, {**spec['phases'][1], 'name': 'begin',
        'loaded_member': {'action': 'begin', 'member_id': 'overlay', 'descriptor_register': 'a0'}})
    path = tmp_path/'scenario.json'
    path.write_text(json.dumps(spec))
    compiled = cli.compile_scenario('amiga_raw_foft', path, tmp_path/'compiled.json')
    assert calls == [('amiga_raw_foft', 'overlay')]*2
    assert compiled['phases'][0]['loaded_member_plan'] == {'kind': 'fixture_checked_plan'}
    assert compiled['phases'][0]['breakpoint_address'] == 0x810


@pytest.mark.parametrize('mutation', ['ambiguous', 'unknown', 'wrong_source', 'stale_revision'])
def test_relationship_identity_cannot_be_selected_by_address_alone(rig, mutation):
    owner, _, _ = rig
    if mutation == 'ambiguous':
        owner.manifest['relationships'].append(dict(owner.manifest['relationships'][0]))
    elif mutation == 'unknown':
        with pytest.raises(ValueError, match='Unknown'):
            plan(rig, 'unbound')
        return
    elif mutation == 'wrong_source':
        owner.manifest['relationships'][0]['source'] = 'alias'
    else:
        owner.revision = 'new-revision'
    with pytest.raises(ValueError, match='unambiguous|revision changed'):
        plan(rig)


def test_source_owner_bytes_are_rechecked_at_each_load_boundary(rig):
    owner, values, client = rig
    observer = LoadedMemberObserver(owner, values, 'main', 'revision')
    p = plan(rig)
    observer.observe(client, {'action': 'begin', 'member_id': 'bank', 'descriptor_register': 'a0'}, p)
    observer.values['main'] = b'X'*64
    with pytest.raises(ValueError, match='full owner bytes'):
        observer.observe(client, {'action': 'verify', 'member_id': 'bank'}, p)
