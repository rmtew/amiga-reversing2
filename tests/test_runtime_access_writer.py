"""Canonical writer hints verify bytes; they cannot steer a memory watch."""
import json
from types import SimpleNamespace

import pytest

from amiga_reversing.tools import copperline_session as cli
from amiga_reversing.tools.copperline_runtime import (
    payload_at_pc,
    qualify_access_writer,
)
from amiga_reversing.tools.runtime_identity import canonical_access_writer_identity
from tests.test_runtime_identity import setup


def test_writer_uses_accepted_preceding_code_not_mutable_following_data(tmp_path):
    row, view, _, artifact = setup()
    writer = canonical_access_writer_identity(artifact, row, view, 's0:0000001C:instruction')
    raw = bytes(range(64)); path = tmp_path/'payload.bin'; path.write_bytes(raw)
    live = raw[:32]+b'X'*32
    reads = []
    client = SimpleNamespace(read_memory=lambda a, n: reads.append((a, n)) or live[a-0x800:a-0x800+n])
    old = payload_at_pc(client, path, 0x81C)
    assert old['status'] != 'pc_matched'
    reads.clear()
    watch = {'status': 'hit', 'stop_event': {'access': {'pc': 0x81C}}, 'payload_at_access': old}
    qualify_access_writer(client, path, watch, writer)
    assert watch['status'] == 'hit' and watch['writer_qualification']['status'] == 'verified'
    assert watch['payload_at_access']['sample_size'] >= 16
    assert int(watch['payload_at_access']['payload_offset'], 0) == 28
    assert int(watch['payload_at_access']['runtime_base'], 0) == 0x800
    assert watch['unqualified_payload_at_access'] == old
    assert reads and all(a+n <= 0x820 for a, n in reads)


@pytest.mark.parametrize('failure', ['wrong_pc', 'missing_pc', 'changed_code', 'ambiguous_code', 'timeout'])
def test_writer_mismatch_never_falls_back_to_unqualified_success(tmp_path, failure):
    row, view, _, artifact = setup()
    writer = canonical_access_writer_identity(artifact, row, view, 's0:0000001C:instruction')
    raw = bytes(64) if failure == 'ambiguous_code' else bytes(range(64))
    path = tmp_path/'payload.bin'; path.write_bytes(raw)
    live = b'X'*64 if failure == 'changed_code' else raw
    client = SimpleNamespace(read_memory=lambda a, n: live[a-0x800:a-0x800+n])
    access = {} if failure == 'missing_pc' else {'pc': 0x818 if failure == 'wrong_pc' else 0x81C}
    watch = {'status': 'timeout' if failure == 'timeout' else 'hit', 'stop_event': {'access': access}}
    qualify_access_writer(client, path, watch, writer)
    assert watch['status'] == ('timeout' if failure == 'timeout' else 'not_hit')
    assert watch['writer_qualification']['status'] != 'verified'


def test_writer_binding_rejects_a_conflicting_runtime_address():
    row, view, _, artifact = setup(); row['runtime_address'] = 0x1000
    with pytest.raises(ValueError, match='runtime mapping'):
        canonical_access_writer_identity(artifact, row, view, 's0:0000001C:instruction')


def test_boolean_event_pc_cannot_equal_a_canonical_zero_address(tmp_path):
    row, view, _, artifact = setup(); row['start_offset'] = 0; view['base_addr'] = 0
    writer = canonical_access_writer_identity(artifact, row, view, 's0:00000000:instruction')
    path = tmp_path/'payload.bin'; path.write_bytes(bytes(range(64)))
    reads = []
    client = SimpleNamespace(read_memory=lambda a, n: reads.append((a, n)) or bytes(n))
    watch = {'status': 'hit', 'stop_event': {'access': {'pc': False}}}
    qualify_access_writer(client, path, watch, writer)
    assert watch['status'] == 'not_hit' and not reads


def test_compiler_binds_hint_in_selected_member_without_changing_anchor(tmp_path, monkeypatch):
    subject = {'target_id': 'amiga_raw_foft', 'analysis_member_id': 'main', 'artifact_sha256': 'f'*64,
               'context': {'load_address': 0x800}}
    def row(**kw):
        return {'kind': 'instruction', 'section_index': kw['section_index'], 'start_offset': kw['offset'],
                'stable_key': f"s0:{kw['offset']:08X}:instruction"}
    artifact = SimpleNamespace(_runtime_member_subject=subject, _runtime_member_revision='current',
        _runtime_observation_views=({'section_index': 0, 'source_start': 0, 'source_end': 64, 'base_addr': 0x800},),
        row_for_source_identity=row,
        query_payload=lambda *a, **kw: {'items': [{'source_offset': i, 'size': 4, 'provenance': 'accepted_instruction'}
                                               for i in range(0, 32, 4)], 'has_more': False}, close=lambda: None)
    monkeypatch.setattr(cli, 'build_project_listing_artifact_profile', lambda *a: (0, {}, artifact))
    phase = {'name': 'wait', 'breakpoint_stable_key': 's0:00000004:instruction', 'wait_seconds': 1,
             'access_writer_stable_key': 's0:0000001C:instruction',
             'memory_access_watch': {'address': 0x100, 'engine': 'cpu', 'access': 'write', 'wait_seconds': 1}}
    spec = {'schema_version': 1, 'target_id': 'amiga_raw_foft', 'identifier': 'hint',
            'analysis_member_id': 'main', 'original_media_prefix': 'foft',
            'phases': [{'name': 'boot', 'observable': 'original_media_handoff'}, phase]}
    path = tmp_path/'scenario.json'; path.write_text(json.dumps(spec))
    result = cli.compile_scenario('amiga_raw_foft', path, tmp_path/'out.json')
    compiled = result['phases'][0]
    assert compiled['breakpoint_address'] == 0x804
    writer = compiled['access_writer_identity']
    assert writer['breakpoint_address'] == 0x81C and writer['identity_view']['source_end'] == 32
    assert 'access_writer_stable_key' not in compiled and 'avoid_breakpoints' not in compiled


@pytest.mark.parametrize('engine', [None, 'copper', 'blitter'])
def test_writer_hint_rejects_non_cpu_or_missing_watch_before_native_build(tmp_path, engine):
    phase = {'name': 'wait', 'breakpoint_stable_key': 's0:00000004:instruction', 'wait_seconds': 1,
             'access_writer_stable_key': 's0:0000001C:instruction'}
    if engine:
        phase['memory_access_watch'] = {'address': 0x100, 'engine': engine, 'access': 'write', 'wait_seconds': 1}
    path = tmp_path/'scenario.json'; path.write_text(json.dumps({'schema_version': 1,
        'target_id': 'fixture', 'identifier': 'invalid',
        'phases': [{'name': 'boot', 'observable': 'direct_payload_handoff'}, phase]}))
    with pytest.raises(ValueError, match='canonical CPU watch'):
        cli.compile_scenario('fixture', path, tmp_path/'out.json')


@pytest.mark.parametrize('expected_writer', [True, False])
def test_phase_uses_compiled_writer_binding_and_refuses_another_writer(tmp_path, expected_writer):
    from amiga_reversing.tools import copperline_runtime as runtime
    from tests.test_copperline_runtime import Client

    row, view, _, artifact = setup(); view['base_addr'] = 0x1000
    if not expected_writer:
        row['start_offset'] = 24
    bound = canonical_access_writer_identity(artifact, row, view, 's0:0000001C:instruction')
    raw = bytes(range(64)); path = tmp_path/'payload.bin'; path.write_bytes(raw)
    client = Client(raw)
    client.memory[0x1020:0x1040] = b'X'*32
    original_run = client.run_until
    def run(params, timeout):
        if 'pc' in params:
            return original_run(params, timeout)
        client.regs['pc'] = 0x101E
        return {'reason': 'mmio', 'access': {'pc': 0x101C, 'addr': 0x10410,
                                           'size': 2, 'access': 'write'}}
    client.run_until = run
    phase = {'name': 'wait', 'stable_key': 's0:00000000:instruction',
             'breakpoint_address': 0x1000, 'source_offset': 0, 'runtime_view': view,
             'wait_seconds': 1, 'access_writer_identity': bound,
             'memory_access_watch': {'address': 0x10410, 'length': 2,
                 'access': 'write', 'engine': 'cpu', 'wait_seconds': 1}}
    result = runtime._run_scenario_phase(client, phase, path, {}, None)
    watch = result['memory_access_watch']
    assert result['status'] == ('hit' if expected_writer else 'not_hit')
    if expected_writer:
        assert watch['unqualified_payload_at_access']['status'] == 'not_matched'
        assert watch['payload_at_access']['status'] == 'pc_matched'
        assert watch['writer_qualification']['status'] == 'verified'
    else:
        assert result['termination'] == 'access_writer_mismatch'
    assert ('add', 0x101C) not in client.calls


def test_scenario_cannot_supply_a_forged_compiled_writer_window(tmp_path):
    path = tmp_path/'scenario.json'
    path.write_text(json.dumps({'schema_version': 1, 'target_id': 'fixture', 'identifier': 'forged',
        'phases': [{'name': 'boot', 'observable': 'direct_payload_handoff'},
                   {'name': 'wait', 'breakpoint_stable_key': 's0:00000000:instruction',
                    'wait_seconds': 1, 'access_writer_identity': {'identity_view': {'source_end': 1}}}]}))
    with pytest.raises(ValueError, match='cannot be supplied'):
        cli.compile_scenario('fixture', path, tmp_path/'out.json')
