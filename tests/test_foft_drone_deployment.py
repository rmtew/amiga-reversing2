"""Bounded deployment recipes preserve staged/natural evidence separation."""
import json
from pathlib import Path

from amiga_reversing.tools.copperline_runtime import validate_memory_goal, validate_phase_occurrences
from amiga_reversing.tools.copperline_session import validate_capture

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    return json.loads((ROOT / 'runtime/scenarios' / name).read_text())


def test_deployment_recipes_are_bounded_checked_main_member_prefixes():
    for name in ['foft-empty-tertiary-activation.json', 'foft-staged-drone-activation.json']:
        spec = load(name)
        assert spec['analysis_member_id'] == 'main'
        assert spec['original_media_prefix'] == 'foft'
        assert spec['phases'][0]['observable'] == 'verified_checkpoint'
        names = [p['name'] for p in spec['phases']]
        assert len(names) == len(set(names))
        for p in spec['phases'][1:]:
            assert 0 < p['wait_seconds'] <= 120
            validate_capture(p['capture'])
            validate_phase_occurrences(p)
            if 'until_memory' in p:
                validate_memory_goal(p['until_memory'])
        for event in spec['input_events']:
            assert names.index(event['after_phase']) < names.index(event['release_after_phase'])
        assert 'type6_model_call' not in names  # Unreached code-byte goal stays private.


def test_only_equipped_recipe_requires_the_reviewed_scalar_experiment():
    empty = load('foft-empty-tertiary-activation.json')
    equipped = load('foft-staged-drone-activation.json')
    assert empty.get('checkpoint_experiment') is None
    assert equipped['checkpoint_experiment'] == 'foft-credit-3000'
    assert equipped['phases'][-1]['name'] == 'type6_dispatch_return'
    assert equipped['phases'][-1]['breakpoint_stable_key'] == 's0:0002CF50:instruction'
    assert any(e['control'] == 'port1 fire' for e in equipped['input_events'])


def test_filtered_evidence_does_not_promote_failed_draw_search_or_funding():
    q = json.loads((ROOT / 'docs/validation/foft-drone-deployment.json').read_text())
    assert q['equipped']['origin'] == 'edited_state_experiment'
    assert q['equipped']['edit']['guest_scalar_writes'] == 1
    dep = q['equipped']['deployment']
    assert dep['state_address'] == 0x4E818 + dep['state_byte_offset']
    assert dep['state_byte_offset'] == dep['entry_count'] * 20
    assert dep['action_address'] == 0x4ED18 + dep['state_byte_offset']
    assert dep['orientation_address'] == 0x2B994 + dep['state_byte_offset'] // 2
    assert dep['model_pointer'] == 0x29B16
    assert q['bounded_negative']['observed_visits'] == 0
    assert q['equipped']['clean_baseline_reload']['snapshot_unchanged']
    assert q['new_source_build_or_disk_proof'] is False
