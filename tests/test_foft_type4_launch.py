"""Bounded Type-4 recipe: one balance-only fork, no entity or callback injection."""
import json
import hashlib
from pathlib import Path

from amiga_reversing.tools.copperline_runtime import (
    validate_memory_access_watch, validate_memory_goal, validate_phase_occurrences,
)
from amiga_reversing.tools.copperline_session import validate_capture

ROOT = Path(__file__).resolve().parents[1]


def recipe(name):
    return json.loads((ROOT / 'runtime/scenarios' / name).read_text())


def test_type4_recipes_have_bounded_observations_and_ordered_input_release():
    for name in ('foft-type4-clean-root.json', 'foft-type4-clean-control.json',
                 'foft-staged-type4-launch.json'):
        spec = recipe(name)
        assert spec['analysis_member_id'] == 'main'
        assert spec['original_media_prefix'] == 'foft'
        names = [p['name'] for p in spec['phases']]
        assert len(names) == len(set(names))
        for index, phase in enumerate(spec['phases'][1:], 1):
            validate_capture(phase.get('capture', {}))
            validate_phase_occurrences(phase)
            assert phase.get('transition', 'continue') == 'continue'
            # A checkpoint's first canonical stop has no preceding source anchor.
            if index == 1:
                assert 'max_frames' not in phase
            if 'until_memory' in phase:
                validate_memory_goal(phase['until_memory'])
                assert 'max_frames' in phase and 'occurrences' in phase
            if 'memory_access_watch' in phase:
                validate_memory_access_watch(phase['memory_access_watch'])
        for event in spec['input_events']:
            assert names.index(event['after_phase']) < names.index(event['release_after_phase'])


def test_type4_clean_control_has_no_input_or_edit_and_checks_empty_state():
    control = recipe('foft-type4-clean-control.json')
    assert control['phases'][0]['observable'] == 'verified_checkpoint'
    assert control['input_events'] == []
    assert 'checkpoint_experiment' not in control
    rows = control['phases'][1]['capture']['memory_reads']
    checked = {r['address']: r['expect_hex'] for r in rows if 'expect_hex' in r}
    assert checked[0x4E2DE] == '000000000000'
    assert checked[0x2DD82] == '0000000000000000'
    assert checked[0x4E2F8] == '0000ffff'
    assert checked[0x4E75C] == '00000096'


def test_type4_launch_samples_actual_loaded_count_and_row_before_publication():
    spec = recipe('foft-staged-type4-launch.json')
    assert spec['checkpoint_experiment'] == 'foft-credit-3000'
    phases = {p['name']: p for p in spec['phases']}
    assert phases['type4_count_loaded']['breakpoint_stable_key'] == 's0:0002D512:instruction'
    assert phases['type4_row_pointer']['breakpoint_stable_key'] == 's0:0002D51A:instruction'
    row = phases['type4_row_pointer']['capture']['memory_reads'][-1]
    assert row == {'base_register': 'a6', 'offset': 0, 'size': 20}
    assert phases['type4_model_stored']['capture']['memory_reads'][-1] == {
        'base_register': 'a6', 'offset': 0, 'size': 4, 'expect_hex': '00029df8'}
    assert phases['type4_state_to_view']['until_memory'] == {
        'base_register': 'a0', 'offset': 16, 'size': 4, 'expect_hex': '00029df8'}
    assert phases['type4_model_copied']['capture']['memory_reads'][-1] == {
        'base_register': 'a1', 'offset': 6, 'size': 4, 'expect_hex': '00029df8'}


def test_type4_raw_receiver_requires_actual_call_and_narrow_cpu_read():
    spec = recipe('foft-staged-type4-launch.json')
    phases = {p['name']: p for p in spec['phases']}
    call = phases['type4_actual_callback']
    assert call['breakpoint_stable_key'] == 's0:0000E00E:instruction'
    assert call['until_memory'] == {
        'base_register': 'a0', 'offset': 6, 'size': 4, 'expect_hex': '00029df8'}
    assert call['memory_access_watch'] == {
        'address': 0x15E5A, 'length': 6, 'access': 'read', 'engine': 'cpu',
        'wait_seconds': 30, 'frames': 2}
    assert phases['type4_callback_return']['breakpoint_stable_key'] == 's0:0000E010:instruction'
    # No canonical instruction or function entry is invented for the raw receiver.
    assert all(p.get('breakpoint_stable_key') != 's0:000295F8:instruction'
               for p in spec['phases'])


def test_retained_partial_witness_closes_transport_but_not_callback():
    q = json.loads((ROOT / 'docs/validation/foft-type4-launch-lineage.json').read_text())
    for name, digest in q['recipes'].items():
        assert hashlib.sha256((ROOT / 'runtime/scenarios' / name).read_bytes()).hexdigest() == digest
    assert q['evidence_class'] == 'edited_state_experiment'
    assert not q['natural_funding_or_unedited_reachability']
    launch, transport, callback = q['launch'], q['transport'], q['callback']
    n = launch['loaded_count']
    assert n == 5 and launch['count_after'] == n + 1
    assert launch['state_row'] == launch['tracker_row'] == 0x4E818 + n * 20
    assert launch['orientation_row'] == 0x2B994 + n * 10
    assert launch['model'] == transport['selected_model'] == transport['reloaded_a3'] == 0x29DF8
    assert transport['copied_from_state'] == launch['state_row']
    assert transport['selected_state_byte_offset'] == n * 20
    assert transport['selected_view_xyz'] == [0, 0, -19]
    assert not transport['continuous_preservation_proved']
    assert callback['status'] == 'not_hit' and callback['termination'] == 'frame_budget_exhausted'
    assert callback['occurrences_observed'] == 0
    assert callback['end_frame'] - callback['start_frame'] == callback['frame_budget'] == 256
    assert not callback['actual_receiver_or_return_verified']
    assert q['clean_reload']['status'] == 'restored' and q['clean_reload']['credit_balance'] == 150
    assert q['third_clean_session'] == 'not_run_group_stopped_on_incomplete_fork'
    assert not q['verification_scope']['new_assembly_or_disk_verification']
