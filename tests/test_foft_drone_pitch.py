"""Finite original-control comparison; no new runner or guest-edit surface."""
import hashlib
import json
from pathlib import Path

from amiga_reversing.tools.copperline_runtime import (
    validate_memory_access_watch, validate_memory_goal, validate_phase_occurrences,
)
from amiga_reversing.tools.copperline_session import validate_capture

ROOT = Path(__file__).resolve().parents[1]


def composed_cases():
    f = json.loads((ROOT / 'runtime/scenarios/fragments/foft-drone-pitch.json').read_text())
    raw = (ROOT / f['base_fragment']).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == f['base_fragment_sha256']
    parent = json.loads(raw)
    raw = (ROOT / parent['base_recipe']).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == parent['base_recipe_sha256']
    cases = []
    for turned in [False, True]:
        spec = json.loads(raw)
        spec['phases'].extend(parent['phases'] + f['control_phases'])
        if turned:
            spec['phases'].extend(f['turn_phases'])
            spec['input_events'].append(f['turn_input'])
        cases.append(spec)
    return f, cases


def test_comparison_reuses_pinned_prefix_and_only_one_normal_direction_change():
    f, cases = composed_cases()
    control, turned = cases
    assert control['checkpoint_experiment'] == turned['checkpoint_experiment'] == 'foft-credit-3000'
    assert turned['input_events'][:-1] == control['input_events']
    assert f['turn_input'] == {'after_phase': 'negative_depth_return', 'control': 'port1 down',
                               'release_after_phase': 'drone_near_callback'}
    for spec in cases:
        assert spec['analysis_member_id'] == 'main' and spec['original_media_prefix'] == 'foft'
        names = [p['name'] for p in spec['phases']]
        assert len(names) == len(set(names))
        for phase in spec['phases'][1:]:
            validate_capture(phase['capture'])
            validate_phase_occurrences(phase)
            if 'until_memory' in phase:
                validate_memory_goal(phase['until_memory'])
            if 'memory_access_watch' in phase:
                validate_memory_access_watch(phase['memory_access_watch'])
        for event in spec['input_events']:
            assert names.index(event['after_phase']) < names.index(event['release_after_phase'])


def test_reader_trap_starts_from_a_checked_actual_call_and_is_narrow():
    f, _ = composed_cases()
    call = f['turn_phases'][1]
    assert call['breakpoint_stable_key'] == 's0:0000E00E:instruction'
    assert call['until_memory'] == {'base_register': 'a0', 'offset': 6, 'size': 4, 'expect_hex': '00029b16'}
    assert call['memory_access_watch'] == {'address': 0x29B0A, 'length': 12, 'engine': 'cpu',
                                          'access': 'read', 'wait_seconds': 30, 'frames': 2}
    assert [p['breakpoint_stable_key'] for p in f['turn_phases'][-2:]] == [
        's0:0000E010:instruction', 's0:0000E014:instruction']


def test_retained_witness_records_actual_reader_and_frame_restore_limits():
    q = json.loads((ROOT / 'docs/validation/foft-drone-pitch-call-return.json').read_text())
    cases = q['comparison']
    assert all(case['status'] == 'ok' and case['clean_reload']['snapshot_unchanged'] for case in cases)
    rows = {p['name']: p for p in cases[1]['phases']}
    assert rows['negative_depth_flags']['registers']['d2'] & 65535 == 65517
    assert rows['negative_depth_flags']['registers']['sr'] & 8
    assert rows['drone_near_callback']['view_xyz'] == [0, 243, 297]
    access = rows['drone_near_callback']['cpu_read']
    assert (access['pc'], access['addr'], access['size']) == (0x29B16, 0x29B0A, 2)
    assert rows['drone_near_callback']['access_payload_match']['payload_offset'] == '0x29316'
    assert len(q['saved_frame']['captured_registers_matching_frame']) == 15
    assert q['saved_frame']['a5_not_captured_after_restore']
    assert q['saved_frame']['d0_at_call'] != q['saved_frame']['d0_restored']

    source = q['source_reconstruction']
    disk = q['disk_verification']
    assert q['runtime_revision'] != source['revision'] == disk['revision']
    assert source['rendered_instructions'] == 117 and source['code_bytes'] == 442
    assert disk['coverage_complete'] and disk['independent_redecode']
    assert (disk['direct_placements'], disk['embedded_placements']) == (4, 1)
    assert disk['runtime'] == 'not tested'  # Original execution is a separate receipt.
