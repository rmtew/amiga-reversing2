"""The measured approach recipe contains normal bounded controls, not state injection."""
import hashlib
import json

import pytest

from amiga_reversing.tools.copperline_runtime import (
    validate_memory_goal,
    validate_phase_occurrences,
)
from amiga_reversing.tools.copperline_session import validate_capture
from amiga_reversing.tools.foft_approach_scenario import (
    build_cull_counts_scenario,
    build_lateral_scenery_scenario,
    build_levelled_scenery_scenario,
    build_scenario,
    build_scenery_callback_scenario,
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


def test_cull_diagnostic_pairs_actual_descriptor_rows_with_immediate_returns():
    recipe = build_cull_counts_scenario()
    names = [p['name'] for p in recipe['phases']]
    assert len(names) == len(set(names)) == 232
    assert recipe['analysis_member_id'] == 'main'
    assert recipe['original_media_prefix'] == 'foft'
    prefix = build_scenery_scenario()
    stop = next(i for i, p in enumerate(prefix['phases']) if p['name'] == 'first_scenery_row')
    assert recipe['phases'][:stop+1] == prefix['phases'][:stop+1]
    assert recipe['input_events'] == prefix['input_events']
    for index in range(1, 17):
        pre, post = recipe['phases'][stop+1+2*(index-1):stop+3+2*(index-1)]
        assert [pre['name'], post['name']] == [f'pre_cull_{index}', f'post_cull_{index}']
        assert pre['breakpoint_stable_key'] == 's0:0004A69A:instruction'
        assert post['breakpoint_stable_key'] == 's0:0004A6AC:instruction'
        assert pre['capture']['memory_reads'][0] == {'base_register': 'a2', 'offset': -32, 'size': 32}
        assert post['capture']['memory_reads'][0] == {'address': 0x4E726, 'size': 2}
        assert post['avoid_breakpoint_stable_keys'] == ['s0:0004A762:instruction']
        assert 'a7' in pre['capture']['registers'] and 'd7' in post['capture']['registers']
        assert pre['capture']['memory_reads'][1:] == post['capture']['memory_reads'][1:]
        assert pre['wait_seconds'] == 15 and post['wait_seconds'] == 5
    for phase in recipe['phases'][1:]:
        validate_capture(phase.get('capture', {}))
        validate_phase_occurrences(phase)
        assert phase.get('transition', 'continue') == 'continue'
    # No synthetic count, direct function entry or further gameplay input.
    assert all('until_memory' not in p for p in recipe['phases'][stop+1:])
    assert len(recipe['input_events']) == 97


def test_cull_diagnostic_cli_is_deterministic(tmp_path, monkeypatch):
    path = tmp_path/'cull-counts.json'
    monkeypatch.setattr('sys.argv', ['foft_approach_scenario', '--stage', 'cull-counts', '--output', str(path)])
    main()
    assert path.read_bytes() == (json.dumps(build_cull_counts_scenario(), indent=2)+'\n').encode()
    assert build_cull_counts_scenario() == build_cull_counts_scenario()


def test_lateral_trial_is_bounded_normal_input_and_retains_scanner_exit_guards():
    recipe = build_lateral_scenery_scenario()
    phases = recipe['phases']
    names = [p['name'] for p in phases]
    assert len(names) == len(set(names)) == 207
    steering = next(p for p in phases if p['name'] == 'normal_lateral_heading')
    assert steering['breakpoint_stable_key'] == 's0:00046C4C:instruction'
    assert steering['occurrences'] == 4 and steering['capture_first'] is True
    assert recipe['input_events'][-1] == {'after_phase': 'first_scenery_row',
        'control': 'port1 left', 'release_after_phase': 'normal_lateral_heading'}
    for event in recipe['input_events']:
        assert names.index(event['after_phase']) < names.index(event['release_after_phase'])
    for phase in phases[1:]:
        validate_capture(phase.get('capture', {}))
        validate_phase_occurrences(phase)
        assert phase.get('transition', 'continue') == 'continue'
    depth = next(p for p in phases if p['name'] == 'scenery_depth_call')
    validate_memory_goal(depth['until_memory'])
    assert depth['until_memory']['expect_unsigned_range'] == [2, 15]
    assert depth['occurrences'] == 256 and depth['max_frames'] == 3600
    for phase in phases[-4:]:
        assert phase['avoid_breakpoint_stable_keys'] == ['s0:0004A762:instruction']


def test_scenery_callback_observes_natural_entry_and_scoped_stack_windows():
    recipe = build_scenery_callback_scenario()
    phases = recipe['phases']
    prefix = build_lateral_scenery_scenario()
    assert phases[:len(prefix['phases'])] == prefix['phases']
    names = [p['name'] for p in phases]
    assert len(names) == len(set(names)) == 212
    assert recipe['analysis_member_id'] == 'main'
    assert recipe['input_events'][-1] == {'after_phase': 'second_probe_loaded',
        'control': 'port1 up', 'release_after_phase': 'normal_descent_heading'}
    assert len(recipe['input_events']) == 99
    for event in recipe['input_events']:
        assert names.index(event['after_phase']) < names.index(event['release_after_phase'])
    for phase in phases[1:]:
        validate_capture(phase.get('capture', {}))
        validate_phase_occurrences(phase)
        assert phase.get('transition', 'continue') == 'continue'
        if 'until_memory' in phase:
            validate_memory_goal(phase['until_memory'])
    call = phases[-4]
    assert call['name'] == 'scenery_near_call'
    assert call['until_memory'] == {'address': 0xE81C, 'size': 4,
        'expect_unsigned_range': [0x274F4, 0x29318]}
    assert len(call['capture']['memory_reads']) == 16
    entry = phases[-3]
    assert entry['breakpoint_stable_key'] == 's0:00027BFC:instruction'
    assert entry['avoid_breakpoint_stable_keys'] == ['s0:0000E010:instruction',
        's0:0004A6B2:instruction', 's0:0004A762:instruction']
    assert entry['capture']['memory_reads'][1:4] == [
        {'base_register': 'a7', 'offset': 0, 'size': 4},
        {'base_register': 'a7', 'offset': 4, 'size': 64},
        {'base_register': 'a7', 'offset': 68, 'size': 8}]
    assert phases[-2]['breakpoint_stable_key'] == 's0:0000E010:instruction'
    assert phases[-1]['breakpoint_stable_key'] == 's0:0004A6B2:instruction'


def test_scenery_callback_cli_matches_the_executed_cold_recipe(tmp_path, monkeypatch):
    path = tmp_path/'callback.json'
    monkeypatch.setattr('sys.argv', ['foft_approach_scenario', '--stage', 'scenery-callback', '--output', str(path)])
    main()
    # Golden digest of the actually executed, source-qualified declaration.
    assert hashlib.sha256(path.read_bytes()).hexdigest() == '392f6dbf6ca88749e0f1be516b2c3d3942e18910600eb7d79c2716e0d965a7c0'
    assert json.loads(path.read_text()) == build_scenery_callback_scenario()
    with pytest.raises(FileExistsError):
        main()


def test_levelled_scenery_uses_original_pitch_decrement_and_explicit_restore_points():
    recipe = build_levelled_scenery_scenario()
    prefix = build_scenery_callback_scenario()
    phases = recipe['phases']
    assert phases[:len(prefix['phases'])] == prefix['phases']
    names = [p['name'] for p in phases]
    assert len(names) == len(set(names)) == 223
    assert len(recipe['input_events']) == 100
    assert recipe['input_events'][-1] == {'after_phase': 'descent_level_region',
        'control': 'port1 down', 'release_after_phase': 'pitch_zero_after_down_irq'}
    for event in recipe['input_events']:
        assert names.index(event['after_phase']) < names.index(event['release_after_phase'])
    by_name = {p['name']: p for p in phases}
    zero = by_name['pitch_zero_after_down_irq']
    assert zero['breakpoint_stable_key'] == 's0:00010192:instruction'
    assert zero['until_memory'] == {'address': 0x25A50, 'size': 2, 'expect_hex': '0000'}
    assert zero['occurrences'] == 16 and zero['max_frames'] == 64
    stable = by_name['level_stable']
    assert stable['capture_first'] is True and stable['occurrences'] == 2
    assert stable['capture']['memory_reads'][-1] == {'address': 0x4E2AC, 'size': 2, 'expect_hex': '0000'}
    entry = by_name['level_variant3_entry']
    assert entry['breakpoint_stable_key'] == 's0:00027880:instruction'
    assert 's0:0000E010:instruction' in entry['avoid_breakpoint_stable_keys']
    for name, key in [('level_restore_count_reload', 's0:0000DF78:instruction'),
                      ('level_restore_copy_init', 's0:0000DF80:instruction'),
                      ('level_restore_complete', 's0:0000DF8C:instruction')]:
        p = by_name[name]
        assert p['breakpoint_stable_key'] == key
        assert p['capture']['memory_reads'][0]['expect_unsigned_range'] == [1, 15]
        assert 's0:0004A6B2:instruction' in p['avoid_breakpoint_stable_keys']
    for p in phases[1:]:
        validate_capture(p.get('capture', {}))
        validate_phase_occurrences(p)
        assert p.get('transition', 'continue') == 'continue'
        if 'until_memory' in p:
            validate_memory_goal(p['until_memory'])


def test_levelled_scenery_cli_reproduces_the_confirmed_original_run(tmp_path, monkeypatch):
    path = tmp_path/'levelled.json'
    monkeypatch.setattr('sys.argv', ['foft_approach_scenario', '--stage', 'levelled-scenery', '--output', str(path)])
    main()
    assert hashlib.sha256(path.read_bytes()).hexdigest() == '4aba8ebff5344f78a506b359208b53710af87e4e33f95977477e936e523c80ad'
    assert json.loads(path.read_text()) == build_levelled_scenery_scenario()
    with pytest.raises(FileExistsError):
        main()
