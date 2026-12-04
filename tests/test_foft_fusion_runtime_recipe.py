"""Fusion has its own item/handler/model; scratch funding is not reachability."""
import json
from pathlib import Path

from amiga_reversing.tools.copperline_runtime import (
    validate_memory_access_watch, validate_memory_goal, validate_phase_occurrences)
from amiga_reversing.tools.copperline_session import validate_capture

ROOT = Path(__file__).resolve().parents[1] / 'runtime/scenarios'


def load(name):
    return json.loads((ROOT / name).read_text())


def test_fusion_recipe_qualifies_own_item_model_and_balanced_call_return():
    s = load('foft-staged-fusion-launch-call-return.json')
    assert s['checkpoint_experiment'] == 'foft-credit-4040'
    phases = {p['name']: p for p in s['phases']}
    assert len(phases) == len(s['phases'])
    expected = {
        'fusion_menu_entry': 0x3274e, 'fusion_purchase_handler': 0x32770,
        'fusion_launch_guard': 0x2dd8a, 'fusion_model_stored': 0x2de06,
        'fusion_actual_call': 0xe80e, 'fusion_actual_entry': 0x29d3c,
        'fusion_actual_return': 0xe810, 'fusion_frame_restored': 0xe814}
    for name, pc in expected.items():
        assert phases[name]['breakpoint_stable_key'] == f's0:{pc-0x800:08X}:instruction'
    handler = phases['fusion_purchase_handler']
    assert handler['memory_access_watch']['address'] == 0x4e75c
    # The same capture runs before and after the debit: keep balance factual,
    # not an impossible shared expectation that both snapshots contain 4040.
    assert not any(r.get('address') == 0x4e75c and 'expect_hex' in r
                   for r in handler['capture']['memory_reads'])
    assert any(r.get('address') == 0x34008 and r.get('expect_hex') == '00000fa0'
               for r in handler['capture']['memory_reads'])
    assert phases['fusion_actual_call']['until_memory']['expect_hex'] == '00029d3c'
    assert phases['fusion_state_to_view']['until_memory']['offset'] == 16
    assert phases['fusion_actual_call']['until_memory']['offset'] == 6
    for phase in s['phases']:
        if 'capture' in phase: validate_capture(phase['capture'])
        validate_phase_occurrences(phase)
        if 'until_memory' in phase: validate_memory_goal(phase['until_memory'])
        if 'memory_access_watch' in phase: validate_memory_access_watch(phase['memory_access_watch'])
    order = list(phases)
    for event in s['input_events']:
        assert order.index(event['after_phase']) < order.index(event['release_after_phase'])
    assert any(e['after_phase'] == 'weaponry_ready' and e['control'] == 'key 3'
               for e in s['input_events'])


def test_fusion_clean_control_uses_observed_root_not_static_initial_defaults():
    s = load('foft-fusion-clean-control.json')
    assert 'checkpoint_experiment' not in s and not s.get('input_events')
    assert s['phases'][0]['observable'] == 'verified_checkpoint'
    reads = s['phases'][1]['capture']['memory_reads']
    assert any(r['address'] == 0x4e2e4 and r['expect_hex'] == '000000000000' for r in reads)
    assert any(r['address'] == 0x4e75c and r['expect_hex'] == '00000096' for r in reads)
