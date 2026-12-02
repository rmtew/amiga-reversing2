"""The measured approach recipe contains normal bounded controls, not state injection."""
import json

import pytest

from amiga_reversing.tools.copperline_runtime import (
    validate_memory_goal,
    validate_phase_occurrences,
)
from amiga_reversing.tools.copperline_session import validate_capture
from amiga_reversing.tools.foft_approach_scenario import (
    build_scenario,
    build_scenery_scenario,
    main,
)


def test_recipe_keeps_owner_scoping_and_each_input_has_an_ordered_release():
    recipe = build_scenario()
    assert recipe['target_id'] == 'amiga_raw_foft'
    assert recipe['analysis_member_id'] == 'main'
    assert recipe['original_media_prefix'] == 'foft'
    assert recipe['phases'][0]['observable'] == 'original_media_handoff'
    names = [p['name'] for p in recipe['phases']]
    assert len(names) == len(set(names)) == 199
    assert names[-1] == 'approach_speed_checked'
    counts = {}
    for event in recipe['input_events']:
        assert names.index(event['after_phase']) < names.index(event['release_after_phase'])
        counts[event['control']] = counts.get(event['control'], 0)+1
    assert counts == {'key 1': 1, 'key 64': 1, 'key 65': 1,
                      'key 100': 20, 'port1 up': 64, 'key 99': 10}
    # There is deliberately no time skip, function-entry injection or command surface.
    assert all(p.get('transition', 'continue') == 'continue' for p in recipe['phases'])
    assert all(set(p) <= {'name', 'observable', 'breakpoint_stable_key',
                         'wait_seconds', 'capture', 'occurrences'} for p in recipe['phases'])


def test_each_capture_and_visit_budget_uses_the_existing_validators():
    recipe = json.loads(json.dumps(build_scenario()))
    for phase in recipe['phases'][1:]:
        validate_capture(phase.get('capture', {}))
        validate_phase_occurrences(phase)
        assert 0 < phase['wait_seconds'] <= 120
    by_name = {p['name']: p for p in recipe['phases']}
    assert by_name['pitch_tap_1']['occurrences'] == 3
    assert by_name['pitch_rest_64']['occurrences'] == 3
    assert by_name['stationary']['capture']['memory_reads'][0]['expect_hex'] == '0000'
    final = by_name['approach_speed_checked']['capture']['memory_reads']
    assert [(r['address'], r['expect_hex']) for r in final[:3]] == [
        (0xC1FE, '000a'), (0xC20A, '0000'), (0xB41E, '00dd')]


def test_generation_is_deterministic_and_cli_refuses_to_replace_evidence(tmp_path, monkeypatch):
    path = tmp_path/'recipe.json'
    monkeypatch.setattr('sys.argv', ['foft_approach_scenario', '--output', str(path)])
    main()
    original = path.read_bytes()
    assert json.loads(original) == build_scenario()
    assert original == (json.dumps(build_scenario(), indent=2)+'\n').encode()
    with pytest.raises(FileExistsError):
        main()
    assert path.read_bytes() == original


def test_scenery_probe_rechecks_heading_and_releases_J_on_observed_pending_flag():
    recipe = json.loads(json.dumps(build_scenery_scenario()))
    phases = recipe['phases']
    names = [p['name'] for p in phases]
    assert len(names) == len(set(names)) == 206
    assert names[names.index('settled_forward_alignment')-1] == 'pitch_rest_63'
    assert 'pitch_tap_64' not in names and 'pitch_tap_65' not in names
    assert names.index('natural_approach_pending') < names.index('hartley_entry') < names.index('first_scenery_row')
    assert names[-1] == 'second_probe_loaded'
    events = recipe['input_events']
    assert len(events) == 97
    assert events[-1] == {'after_phase': 'approach_speed_checked', 'control': 'key 38',
                          'release_after_phase': 'natural_approach_pending'}
    for event in events:
        assert names.index(event['after_phase']) < names.index(event['release_after_phase'])
    for phase in phases[1:]:
        validate_capture(phase.get('capture', {}))
        validate_phase_occurrences(phase)
        assert phase.get('transition', 'continue') == 'continue'
    pending = next(p for p in phases if p['name'] == 'natural_approach_pending')
    validate_memory_goal(pending['until_memory'])
    assert pending['max_frames'] == 1024
    assert pending['avoid_breakpoint_stable_keys'] == ['s0:00046AEE:instruction', 's0:0002E8D0:instruction']
    depth = next(p for p in phases if p['name'] == 'scenery_depth_call')
    validate_memory_goal(depth['until_memory'])
    assert depth['occurrences'] == 128 and depth['max_frames'] == 2048
    assert depth['until_memory']['expect_unsigned_range'] == [2, 15]
    # A near hit/exit cannot silently become a second probe in another row.
    for phase in phases[-4:]:
        assert phase['avoid_breakpoint_stable_keys'] == ['s0:0004A762:instruction']
