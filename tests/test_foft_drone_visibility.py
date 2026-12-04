"""Compose the compact source-led probe through existing canonical validators."""
import hashlib
import json
from pathlib import Path

from amiga_reversing.tools.copperline_runtime import validate_memory_goal, validate_phase_occurrences
from amiga_reversing.tools.copperline_session import validate_capture

ROOT = Path(__file__).resolve().parents[1]


def compose():
    fragment = json.loads((ROOT / 'runtime/scenarios/fragments/foft-drone-visibility.json').read_text())
    raw = (ROOT / fragment['base_recipe']).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == fragment['base_recipe_sha256']
    spec = json.loads(raw)
    spec['phases'].extend(fragment['phases'])
    return fragment, spec


def test_visibility_suffix_composes_without_new_injection_or_input():
    fragment, spec = compose()
    assert len(fragment['phases']) == 9
    assert spec['checkpoint_experiment'] == 'foft-credit-3000'
    assert spec['analysis_member_id'] == 'main'
    assert spec['original_media_prefix'] == 'foft'
    names = [p['name'] for p in spec['phases']]
    assert len(names) == len(set(names))
    for phase in fragment['phases']:
        assert phase['max_frames'] == 16
        assert phase['wait_seconds'] == 30
        validate_capture(phase['capture'])
        validate_phase_occurrences(phase)
        if 'until_memory' in phase:
            validate_memory_goal(phase['until_memory'])
    for event in spec['input_events']:
        assert names.index(event['release_after_phase']) < names.index(fragment['phases'][0]['name'])


def test_probe_matches_semantic_model_values_at_real_source_receivers():
    fragment, _ = compose()
    scan, *_, draw = fragment['phases']
    assert scan['breakpoint_stable_key'] == 's0:00029EA2:instruction'
    assert scan['until_memory'] == {'base_register': 'a0', 'offset': 16, 'size': 4, 'expect_hex': '00029b16'}
    assert draw['breakpoint_stable_key'] == 's0:0000DF8E:instruction'
    assert draw['until_memory'] == {'base_register': 'a0', 'offset': 6, 'size': 4, 'expect_hex': '00029b16'}
    assert draw['occurrences'] == 128


def test_evidence_closes_transport_without_claiming_raw_receiver_execution():
    q = json.loads((ROOT / 'docs/validation/foft-drone-first-view-selection.json').read_text())
    assert q['runner_status'] == 'ok'
    assert q['classification']['selected_xyz'] == [0, 399, -19]
    assert not q['classification']['draw_receiver_executed_observed']
    phases = {p['name']: p for p in q['phases']}
    packed = phases['first_packed_build_complete']['views']
    assert packed[1] == {'xyz': [-19, 400, 0], 'model_pointer': 0x29B16, 'state_offset': 100}
    assert phases['first_action_pass_complete']['views'] == packed
    assert phases['first_category8_reposition_complete']['state']['local'] == [476, 400, 256]
    assert phases['first_transform_complete']['views'][1]['xyz'] == [0, 399, -19]
    assert phases['drone_draw_selection']['selected_view']['state_offset'] == 100
    assert q['clean_baseline_reload']['snapshot_unchanged']
    assert not q['game_source_assets_or_exports_changed']
    assert not q['new_disk_level_proof']
