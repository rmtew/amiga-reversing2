"""One source-led normal pitch suffix; balance staging remains a separate class."""
import hashlib
import json
from pathlib import Path

from amiga_reversing.tools.copperline_runtime import (
    validate_memory_access_watch, validate_memory_goal, validate_phase_occurrences,
)
from amiga_reversing.tools.copperline_session import validate_capture

ROOT = Path(__file__).resolve().parents[1]


def composed():
    f = json.loads((ROOT / 'runtime/scenarios/fragments/foft-type4-pitch.json').read_text())
    raw = (ROOT / f['base_recipe']).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == f['base_recipe_sha256']
    s = json.loads(raw)
    names = [p['name'] for p in s['phases']]
    s['phases'] = s['phases'][:names.index(f['retain_through_phase']) + 1] + f['phases']
    s['input_events'].append(f['input_event'])
    s['identifier'] = f['scenario_identifier']
    s['description'] = f['description']
    return f, s


def test_type4_turn_retains_qualified_setup_and_only_adds_normal_pitch_input():
    f, s = composed()
    assert s['checkpoint_experiment'] == 'foft-credit-3000'
    assert f['retain_through_phase'] == 'type4_selected_view'
    assert f['input_event'] == {'after_phase': 'type4_negative_depth_return',
        'control': 'port1 down', 'release_after_phase': 'type4_actual_callback'}
    names = [p['name'] for p in s['phases']]
    assert len(names) == len(set(names))
    for index, p in enumerate(s['phases'][1:], 1):
        validate_capture(p['capture'])
        validate_phase_occurrences(p)
        assert p.get('transition', 'continue') == 'continue'
        if index == 1:
            assert 'max_frames' not in p
        if 'until_memory' in p:
            validate_memory_goal(p['until_memory'])
        if 'memory_access_watch' in p:
            validate_memory_access_watch(p['memory_access_watch'])
    for e in s['input_events']:
        assert names.index(e['after_phase']) < names.index(e['release_after_phase'])


def test_type4_pitch_checks_rejection_before_turn_and_actual_call_before_return():
    f, _ = composed()
    assert [p['breakpoint_stable_key'] for p in f['phases']] == [
        's0:0000DF92:instruction', 's0:0000E014:instruction',
        's0:0000B99E:instruction', 's0:0000E00E:instruction',
        's0:0000E010:instruction', 's0:0000E014:instruction']
    pitch, call = f['phases'][2:4]
    assert pitch['capture']['memory_reads'][-2] == {
        'address': 0xC20A, 'size': 2, 'expect_unsigned_range': [1, 15]}
    assert call['until_memory'] == {'base_register': 'a0', 'offset': 6,
                                    'size': 4, 'expect_hex': '00029df8'}
    assert call['max_frames'] == 256
    assert call['memory_access_watch'] == {'address': 0x15E5A, 'length': 6,
        'access': 'read', 'engine': 'cpu', 'wait_seconds': 30, 'frames': 2}


def test_retained_type4_actual_read_and_return_have_eligible_view_and_clean_control():
    q = json.loads((ROOT / 'docs/validation/foft-type4-pitch-call-return.json').read_text())
    f, s = composed()
    fragment = ROOT / q['recipes']['fragment_path']
    assert hashlib.sha256(fragment.read_bytes()).hexdigest() == q['recipes']['fragment_sha256']
    assert hashlib.sha256((json.dumps(s, indent=2) + '\n').encode()).hexdigest() == q['recipes']['composed_scenario_sha256']
    assert q['evidence_class'] == 'edited_state_experiment'
    assert q['only_host_edit'] == {'field': 'gCreditBalance', 'width': 4, 'old': 150, 'new': 3000}
    producer = q['producer']
    assert producer['row'] == 0x4E818 + producer['count_loaded'] * 20
    assert producer['count_after'] == producer['count_loaded'] + 1
    assert producer['model'] == producer['reloaded_a3'] == 0x29DF8
    stops = q['stops']
    negative = stops['type4_negative_depth_flags']
    assert negative['view']['xyz'] == [0, 0, -19]
    assert negative['d2_word'] == 0xFFED and negative['sr'] & 8
    assert stops['type4_negative_depth_return']['view'] == negative['view']
    call = stops['type4_actual_callback']
    x, y, z = call['view']['xyz']
    assert (x, y, z) == (0, 188, 271)
    assert z > 0 and z > abs(x) and z > abs(y) and z <= 0x4000
    assert call['view']['state_byte_offset'] == producer['count_loaded'] * 20
    assert call['view']['model'] == call['a1'] == producer['model']
    reader = q['actual_receiver_read']
    assert reader['filter_confirmed']
    assert (reader['access']['pc'], reader['access']['addr'], reader['access']['size']) == (0x29DFE, 0x15E5A, 2)
    assert reader['access']['value'] == x
    assert reader['payload_at_access']['status'] == 'pc_matched'
    assert reader['payload_at_access']['payload_offset'] == '0x295fe'
    assert reader['entry_is_not_an_admitted_static_code_fact']
    frame = q['sampled_frame']
    assert frame['reader_sp'] == frame['call_sp'] - 4
    assert frame['return_sp'] == frame['call_sp'] == frame['after_restore_sp'] - 64
    assert frame['reader_return_pc'] == 0xE810 and frame['call_reader_return_frames_agree']
    assert len(frame['restored_registers_matching_saved_frame']) == 16
    assert frame['sr_not_in_movem_frame'] and not frame['continuous_preservation_proved']
    assert frame['saved_d0'] != frame['d0_at_call']
    assert q['clean_reload']['snapshot_unchanged'] and q['clean_reload']['credit_balance'] == 150
    clean = q['fresh_clean_comparison']
    assert clean['status'] == 'ok' and clean['type4_units_install_damage'] == [0, 0, 0]
    assert clean['tracker_words'] == [0, 0, 0, 0] and clean['slots'] == [0, 65535]
    assert not q['verification_scope']['new_assembly_or_disk_verification']
