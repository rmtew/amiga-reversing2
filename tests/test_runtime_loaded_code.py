"""Overlay execution uses accepted native owner code and the current load epoch."""
import copy
from pathlib import Path
from types import SimpleNamespace

import pytest

from amiga_reversing.disasm import c_backend
from amiga_reversing.tools import runtime_analysis as analysis
from amiga_reversing.tools.copperline_runtime import payload_at_pc
from amiga_reversing.tools.runtime_identity import verified_loaded_member_runtime_row
from amiga_reversing.tools.runtime_loaded_member import (
    LoadedMemberObserver,
    checked_plan,
)
from tests.test_runtime_loaded_member import rig as rig
from tests.test_runtime_loaded_member import sha


@pytest.fixture
def code_rig(rig, tmp_path):
    owner, values, client = rig
    values['bank'] = b'A'*32
    owner.members['bank'].update(size=32, sha256=sha(values['bank']))
    owner.manifest['relationships'][0]['size'] = 32
    for member in ('main', 'bank'):
        owner.members[member]['analysis'] = {'state': 'editable'}
    def source(member, values):
        path = tmp_path/(member+'.bin')
        if not path.exists():
            path.write_bytes(values[member])
        return SimpleNamespace(path=path), tmp_path/(member+'.json')
    owner._analysis_input = source
    client.read_memory = lambda a, n: b'M'*n if a == 0x108 else values['bank'][:n]
    return owner, values, client


def active(code_rig):
    owner, values, client = code_rig
    observer = LoadedMemberObserver(owner, values, 'main', 'revision')
    plan = checked_plan(owner, values, 'main', 'bank', revision='revision')[0]
    observer.observe(client, {'action': 'begin', 'member_id': 'bank', 'descriptor_register': 'a0'}, plan)
    observer.observe(client, {'action': 'verify', 'member_id': 'bank'}, plan)
    return observer, plan


def phase(plan):
    view = {'section_index': 0, 'base_addr': 0x200, 'source_start': 0, 'source_end': 32}
    return {'runtime_member_plan': plan, 'source_offset': 0, 'breakpoint_address': 0x200,
        'runtime_view': view, 'identity_view': {**view, 'mapping_source': 'canonical_accepted_code_window'}}


def test_peer_native_cache_preserves_root_binding_and_alias_owner(code_rig, monkeypatch):
    owner, values, _ = code_rig
    built = []
    closed = []
    def build(source, **kw):
        name = Path(kw['metadata_path']).stem
        built.append(name)
        return 0, {}, SimpleNamespace(close=lambda: closed.append(name))
    monkeypatch.setattr(c_backend, 'build_listing_artifact_profile_from_binary_source', build)
    with analysis.analysis_scope(), analysis.member_analysis_scope(owner, 'main', values):
        for _ in range(2):
            (_, _, bank), plan = analysis.loaded_member_code_profile('synthetic', 'bank')
            assert bank._runtime_member_subject['analysis_member_id'] == 'bank'
            assert plan['member_id'] == 'bank'
        root = analysis.build_project_listing_artifact_profile('synthetic')[2]
        assert root._runtime_member_subject['analysis_member_id'] == 'main'
        (_, _, alias), alias_plan = analysis.loaded_member_code_profile('synthetic', 'alias')
        assert alias._runtime_member_subject == root._runtime_member_subject
        assert alias_plan['analysis_owner'] == 'main' and alias_plan['source_start'] == 48
        with pytest.raises(ValueError, match='already bound'), analysis.member_analysis_scope(owner, 'bank', values):
            pass
    assert built == ['bank', 'main'] and sorted(closed) == ['bank', 'main']


def test_overlay_requires_current_epoch_and_fresh_code_bytes(code_rig, tmp_path):
    observer, plan = active(code_rig)
    p = phase(plan)
    path = observer.payload_path(p, tmp_path/'root.bin')
    assert path.read_bytes() == code_rig[1]['bank']
    client = code_rig[2]
    client.read_memory = lambda a, n: b'X'*n
    identity = payload_at_pc(client, path, 0x200, runtime_view=p['identity_view'])
    assert identity['status'] not in {'pc_matched', 'ambiguous'}
    with pytest.raises(ValueError, match='descriptor'):
        observer.observe(client, {'action': 'begin', 'member_id': 'bank', 'descriptor_register': 'a0'}, plan)
    with pytest.raises(ValueError, match='currently verified'):
        observer.payload_path(p, tmp_path/'root.bin')


def observation_fixture(code_rig):
    observer, plan = active(code_rig)
    owner = code_rig[0]
    def artifact(member):
        spec = owner.members[member]
        return SimpleNamespace(_runtime_member_subject={'target_id': 'synthetic',
            'analysis_member_id': member, 'artifact_sha256': spec['sha256'], 'context': spec['context']},
            _runtime_member_revision='revision', _runtime_member_size=spec['size'],
            row_for_source_identity=lambda **kw: {'kind': 'instruction', 'section_index': 0,
                'start_offset': kw['offset'], 'stable_key': 's0:00000000:instruction'})
    root, bank = artifact('main'), artifact('bank')
    payload = {'status': 'pc_matched', 'payload_sha256': plan['owner_sha256'],
               'payload_offset': '0x0', 'runtime_base': '0x200'}
    observation = {'original_media_handoff': {'kind': 'normal_input',
        'member_subject': root._runtime_member_subject, 'loaded_payloads': [{'member': 'main',
            'byte_exact': True, 'size': 64, 'sha256': owner.members['main']['sha256'],
            'runtime_base': 0x100, 'source_offset': 0}]},
        'scenario': {'phases': [{'status': 'hit', 'loaded_member_observation': r} for r in observer.observations]+[
            {'status': 'hit', 'pc': '0x200', 'runtime_member': {'member_id': 'bank', 'analysis_owner': 'bank',
                'epoch': 1, 'revision': 'revision'}}]}}
    return root, bank, payload, observation, plan


def test_resolution_composes_original_handoff_load_epoch_and_current_code_match(code_rig):
    root, bank, payload, observation, plan = observation_fixture(code_rig)
    row = verified_loaded_member_runtime_row(bank, root, 'synthetic', 0x200, payload, observation, plan)
    assert row['runtime_observation_view']['runtime_member_id'] == 'bank'
    assert row['runtime_observation_view']['mapping_source'] == 'verified_loaded_member_observation'
    assert observation['original_media_handoff']['member_subject']['analysis_member_id'] == 'main'


@pytest.mark.parametrize('mutation', ['root', 'epoch', 'member', 'receipt', 'payload', 'offset', 'begin'])
def test_resolution_rejects_stale_wrong_member_or_unverified_observations(code_rig, mutation):
    root, bank, payload, observation, plan = observation_fixture(code_rig)
    observation = copy.deepcopy(observation)
    if mutation == 'root':
        observation['original_media_handoff']['loaded_payloads'][0]['byte_exact'] = False
    elif mutation == 'epoch':
        observation['scenario']['phases'][-1]['runtime_member']['epoch'] = 2
    elif mutation == 'member':
        observation['scenario']['phases'][-1]['runtime_member']['member_id'] = 'alias'
    elif mutation == 'receipt':
        observation['scenario']['phases'][1]['loaded_member_observation']['scope'] = 'disk'
    elif mutation == 'payload':
        payload['payload_sha256'] = root._runtime_member_subject['artifact_sha256']
    elif mutation == 'offset':
        payload['payload_offset'] = '0x20'
    else:
        observation['scenario']['phases'].insert(-1, {'loaded_member_observation':
            {**observation['scenario']['phases'][0]['loaded_member_observation'], 'epoch': 2}})
    assert verified_loaded_member_runtime_row(bank, root, 'synthetic', 0x200, payload, observation, plan) is None


@pytest.mark.parametrize('ready', [True, False])
def test_compiler_selects_overlay_native_owner_only_after_verified_load(tmp_path, monkeypatch, ready):
    import json

    from amiga_reversing.tools import copperline_session as cli
    subject = {'target_id': 'amiga_raw_foft', 'analysis_member_id': 'main',
               'artifact_sha256': 'f'*64, 'context': {'load_address': 0x800}}
    def artifact(member, base):
        return SimpleNamespace(_runtime_member_subject={**subject, 'analysis_member_id': member},
            _runtime_member_revision='current',
            _runtime_observation_views=({'section_index': 0, 'source_start': 0, 'source_end': 64, 'base_addr': base},),
            row_for_source_identity=lambda **kw: {'stable_key': f"s0:{kw['offset']:08X}:instruction",
                'kind': 'instruction', 'section_index': 0, 'start_offset': kw['offset']},
            query_payload=lambda *a, **kw: {'items': [{'source_offset': i, 'size': 4,
                'provenance': 'accepted_instruction'} for i in range(0, 48, 4)], 'has_more': False}, close=lambda: None)
    root, bank = artifact('main', 0x800), artifact('bank', 0x58000)
    monkeypatch.setattr(cli, 'build_project_listing_artifact_profile', lambda *a: (0, {}, root))
    plan = {'source_start': 0, 'source_end': 64, 'runtime_base': 0x58000}
    monkeypatch.setattr(analysis, 'loaded_member_plan', lambda *a: plan)
    seen = []
    def peer(*args):
        seen.append(args)
        return (0, {}, bank), plan
    monkeypatch.setattr(analysis, 'loaded_member_code_profile', peer)
    def step(name, **kw):
        return {'name': name, 'breakpoint_stable_key': 's0:00000010:instruction', 'wait_seconds': 1, **kw}
    spec = {'schema_version': 1, 'target_id': 'amiga_raw_foft', 'identifier': 'fixture',
        'original_media_prefix': 'foft', 'analysis_member_id': 'main',
        'phases': [{'name': 'boot', 'observable': 'original_media_handoff'},
            step('begin', loaded_member={'action': 'begin', 'member_id': 'bank', 'descriptor_register': 'a0'}),
            *([step('verified', loaded_member={'action': 'verify', 'member_id': 'bank'})] if ready else []),
            step('code', runtime_member_id='bank')]}
    path = tmp_path/'scenario.json'
    path.write_text(json.dumps(spec))
    if not ready:
        with pytest.raises(ValueError, match='preceding verified member load'):
            cli.compile_scenario('amiga_raw_foft', path, tmp_path/'compiled.json')
        assert not seen
    else:
        compiled = cli.compile_scenario('amiga_raw_foft', path, tmp_path/'compiled.json')
        last = compiled['phases'][-1]
        assert seen == [('amiga_raw_foft', 'bank')]
        assert last['runtime_member_subject']['analysis_member_id'] == 'bank'
        assert compiled['member_subject']['analysis_member_id'] == 'main'
        assert last['breakpoint_address'] == 0x58010
        assert last['runtime_member_plan'] == plan
        assert last['identity_view']['mapping_source'] == 'canonical_accepted_code_window'


def test_cached_peer_source_cannot_change_between_phase_compilation(code_rig, monkeypatch):
    owner, values, _ = code_rig
    monkeypatch.setattr(c_backend, 'build_listing_artifact_profile_from_binary_source',
        lambda *a, **kw: (0, {}, SimpleNamespace(close=lambda: None)))
    with analysis.analysis_scope(), analysis.member_analysis_scope(owner, 'main', values):
        analysis.loaded_member_code_profile('synthetic', 'bank')
        source, _ = owner._analysis_input('bank', values)
        source.path.write_bytes(b'X'*32)
        with pytest.raises(ValueError, match='source bytes changed'):
            analysis.loaded_member_code_profile('synthetic', 'bank')


@pytest.mark.parametrize('mutation', ['view', 'plan', 'identity'])
def test_overlay_view_and_code_identity_cannot_be_broadened(code_rig, mutation):
    observer, plan = active(code_rig)
    p = phase(plan)
    if mutation == 'view':
        p['runtime_view']['source_end'] += 2
    elif mutation == 'plan':
        p['runtime_member_plan'] = {**plan, 'source_end': 36}
    else:
        p.pop('identity_view')
    with pytest.raises(ValueError, match='differs|currently verified|accepted native'):
        observer.guard(p)
