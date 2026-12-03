"""Paused hashes reuse source/Chip bounds, without expanding raw captures."""
import hashlib
import json

import pytest

from amiga_reversing.tools import copperline_coverage as coverage
from amiga_reversing.tools import copperline_runtime as runtime
from amiga_reversing.tools import copperline_session as session
from amiga_reversing.tools.copperline_control import CopperlineError
from tests.test_copperline_coverage import binding
from tests.test_copperline_runtime import Client, payload


@pytest.mark.parametrize('matching', [True, False])
def test_hashes_are_fresh_paused_samples_not_byte_exports_or_lifetime_facts(tmp_path, matching):
    raw, view, bound = binding(tmp_path)
    c = Client(raw.read_bytes()); c.regs['a0'] = 0x1000
    if not matching: c.memory[0x1000] ^= 1
    r = coverage.capture_source_window_hashes(c, raw, view,
        [{'name': 'table', 'address': {'base_register': 'a0', 'offset': 0}, 'length': 32}],
        bound['payload_sha256'])
    assert r['scope'] == 'paused_snapshot_only'
    assert r['windows'][0]['matches_source'] is matching
    assert r['windows'][0]['observed_sha256'] == hashlib.sha256(c.read_memory(0x1000, 32)).hexdigest()
    assert not r['continuous_preservation_or_runtime_ownership_proved']
    assert c.calls == [] and not any(k in json.dumps(r) for k in ('data_hex', 'raw_bytes'))


@pytest.mark.parametrize('change', ['wrong_owner', 'outside', 'wrap', 'slow', 'large', 'many', 'duplicate'])
def test_hash_observation_keeps_owner_and_existing_window_limits(tmp_path, change):
    raw, view, bound = binding(tmp_path); c = Client(raw.read_bytes())
    windows = [{'name': 'table', 'address': 0x1000, 'length': 32}]
    expected = bound['payload_sha256']
    if change == 'wrong_owner': expected = '0'*64
    elif change == 'outside': windows[0]['address'] += 2
    elif change == 'wrap': windows[0]['address'] = 0xFFFFF0
    elif change == 'slow': view['base_addr'] = windows[0]['address'] = 0xC00000
    elif change == 'large': windows[0]['length'] = 4097
    elif change == 'many': windows *= 5
    elif change == 'duplicate': windows *= 2
    with pytest.raises((ValueError, CopperlineError), match='window|view|payload|range|Chip'):
        coverage.capture_source_window_hashes(c, raw, view, windows, expected)
    assert c.calls == []


def test_same_size_changed_source_after_anchor_is_not_blessed(tmp_path):
    raw, view, bound = binding(tmp_path); c = Client(raw.read_bytes()); reads = []
    c.read_memory = lambda *args: reads.append(args)
    raw.write_bytes(bytes(32))
    with pytest.raises(CopperlineError, match='payload changed'):
        coverage.capture_source_window_hashes(c, raw, view,
            [{'name': 'table', 'address': 0x1000, 'length': 32}], bound['payload_sha256'])
    assert reads == []


def test_source_change_during_snapshot_refuses(tmp_path):
    raw, view, bound = binding(tmp_path); c = Client(raw.read_bytes())
    def read(address, size):
        raw.write_bytes(bytes(32)); return bytes(size)
    c.read_memory = read
    with pytest.raises(CopperlineError, match='payload changed'):
        coverage.capture_source_window_hashes(c, raw, view,
            [{'name': 'table', 'address': 0x1000, 'length': 32}], bound['payload_sha256'])


@pytest.mark.parametrize('identity_ok', [True, False])
def test_runtime_hash_hook_requires_fresh_canonical_anchor(tmp_path, monkeypatch, identity_ok):
    p = payload(tmp_path); c = Client(p.read_bytes()); c.stop = {'reason': 'target', 'frame': 10}
    calls = []
    def observe(*args):
        calls.append(args); return {'scope': 'paused_snapshot_only'}
    monkeypatch.setattr(coverage, 'capture_source_window_hashes', observe)
    view = {'base_addr': 0x1000, 'source_start': 0, 'source_end': p.stat().st_size}
    windows = [{'name': 'table', 'address': 0x1000, 'length': 32}]
    phase = {'name': 'hashes', 'stable_key': 's0:00000200:instruction', 'breakpoint_address': 0x1200,
        'source_offset': 0x200 if identity_ok else 0x201, 'wait_seconds': 1,
        'runtime_view': view, 'source_window_hashes': windows}
    r = runtime._run_scenario_phase(c, phase, p, {}, None)
    assert bool(calls) is identity_ok
    if identity_ok:
        assert calls[0] == (c, p, view, windows, hashlib.sha256(p.read_bytes()).hexdigest())
        assert 'source_window_hashes' in r


def test_hashes_cannot_be_attached_to_unqualified_handoff(tmp_path):
    path = tmp_path/'scenario.json';path.write_text(json.dumps({'schema_version': 1,
        'target_id': 'fixture', 'identifier': 'fixture', 'phases': [
            {'name': 'boot', 'observable': 'direct_payload_handoff', 'source_window_hashes': []},
            {'name': 'code', 'breakpoint_stable_key': 's0:00000000:instruction', 'wait_seconds': 1}]}))
    with pytest.raises(ValueError, match='canonical source-row'):
        session.compile_scenario('fixture', path, tmp_path/'compiled.json')


def test_raw_capture_limit_is_unchanged():
    with pytest.raises(ValueError, match='16 memory reads'):
        session.validate_capture({'memory_reads': [{'address': 0x1000, 'size': 64}]*17})


def test_public_compiler_forwards_hashes_with_its_own_canonical_view(tmp_path, monkeypatch):
    from tests.test_copperline_session import _FakeArtifact
    windows = [{'name': 'table', 'address': 0x1000, 'length': 32}]
    source = tmp_path/'scenario.json'; source.write_text(json.dumps({'schema_version': 1,
        'target_id': 'fixture', 'identifier': 'fixture', 'phases': [
            {'name': 'boot', 'observable': 'direct_payload_handoff'},
            {'name': 'sample', 'breakpoint_stable_key': 's0:00000004:instruction',
             'wait_seconds': 1, 'source_window_hashes': windows}]}))
    view = {'base_addr': 0x1000, 'source_start': 0, 'source_end': 32}
    artifact = _FakeArtifact({'stable_key': 's0:00000004:instruction', 'start_offset': 4,
                              'runtime_observation_view': view})
    artifact._runtime_observation_views = (view,)
    monkeypatch.setattr(session, 'build_project_listing_artifact_profile', lambda _: (0, {}, artifact))
    result = session.compile_scenario('fixture', source, tmp_path/'compiled.json')
    assert result['phases'][0]['source_window_hashes'] == windows
    assert result['phases'][0]['runtime_view'] == view
    assert result['phases'][0]['source_offset'] == 4
