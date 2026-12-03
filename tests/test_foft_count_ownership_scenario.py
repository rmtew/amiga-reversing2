"""The ownership probe observes counts; it cannot assign a count or target."""
import json

import pytest

from amiga_reversing.tools.copperline_bus_trace import validate_bus_trace
from amiga_reversing.tools.copperline_runtime import validate_memory_goal
from amiga_reversing.tools.copperline_session import validate_capture
from amiga_reversing.tools.foft_approach_scenario import build_levelled_scenery_scenario
from amiga_reversing.tools.foft_count_ownership_scenario import (
    build_count_ownership_scenario,
    build_music_callback_scenario,
    build_presentation_scenario,
    build_return_scanner_scenario,
    main,
)


def test_ownership_probe_preserves_natural_prefix_and_only_extends_observations():
    base = build_levelled_scenery_scenario()
    recipe = build_count_ownership_scenario()
    assert recipe['phases'][:len(base['phases'])] == base['phases']
    assert recipe['input_events'] == base['input_events']
    assert recipe['analysis_member_id'] == 'main'
    assert recipe['original_media_prefix'] == 'foft'
    extra = recipe['phases'][len(base['phases']):]
    assert [p['name'] for p in extra] == [
        'next_count_store', 'next_depth_input', 'next_snapshot_complete',
        'next_restore_reload', 'next_restore_init', 'next_restore_done',
        'next_enclosing_return']
    for p in extra:
        validate_capture(p['capture'])
        assert p.get('transition', 'continue') == 'continue'
        assert all(not any(k.startswith('expect') for k in r)
                   for r in p['capture']['memory_reads'])
        assert set(p) <= {'name', 'breakpoint_stable_key', 'wait_seconds', 'capture',
                          'avoid_breakpoint_stable_keys', 'memory_access_watch',
                          'occurrences', 'max_frames', 'capture_first',
                          'until_memory', 'chip_bus_trace'}


def test_ownership_probe_allows_normal_row_return_only_between_invocations():
    phases = {p['name']: p for p in build_count_ownership_scenario()['phases']}
    outer = 's0:0004A762:instruction'
    enclosing = 's0:0004A6B2:instruction'
    for name in ('next_count_store', 'next_depth_input'):
        assert outer not in phases[name]['avoid_breakpoint_stable_keys']
    for name in ('next_snapshot_complete', 'next_restore_reload',
                 'next_restore_init', 'next_restore_done'):
        assert outer in phases[name]['avoid_breakpoint_stable_keys']
        assert enclosing in phases[name]['avoid_breakpoint_stable_keys']
    watch = phases['next_count_store']['memory_access_watch']
    assert watch == {'address': 0x4E726, 'length': 2, 'access': 'write',
                     'engine': 'cpu', 'wait_seconds': 10}
    selection = phases['next_depth_input']
    validate_memory_goal(selection['until_memory'])
    assert selection['until_memory']['expect_unsigned_range'] == [2, 15]
    assert selection['occurrences'] == 128 and selection['max_frames'] == 512
    # This is a later qualified invocation, not a claim that the watched row
    # had the same count. No debugger mutation or implicit input transition.
    trace = phases['next_enclosing_return']['chip_bus_trace']
    validate_bus_trace(trace)
    assert trace['frames'] == 4 and len(trace['ranges']) == 4
    assert trace['ranges'][0] == {'name': 'count', 'address': 0x4E726, 'length': 2}


def test_count_recipe_cli_is_deterministic_and_refuses_overwriting_evidence(tmp_path, monkeypatch):
    path = tmp_path/'count.json'
    monkeypatch.setattr('sys.argv', ['foft_count_ownership_scenario', '--output', str(path)])
    main()
    expected = (json.dumps(build_count_ownership_scenario(), indent=2)+'\n').encode()
    assert path.read_bytes() == expected
    with pytest.raises(FileExistsError):
        main()
    assert path.read_bytes() == expected


def test_presentation_probe_keeps_normal_prefix_and_chunks_both_proven_lists():
    base = build_count_ownership_scenario()
    recipe = build_presentation_scenario()
    assert recipe['phases'][:len(base['phases'])] == base['phases']
    assert recipe['input_events'] == base['input_events']
    extra = recipe['phases'][len(base['phases']):]
    assert [p['name'] for p in extra] == ['present_wait_entry', 'present_irq_wait',
                                        'present_bank_switch', 'present_next_iteration']
    for p in extra:
        validate_capture(p['capture'])
        reads = {r['address']: r['size'] for r in p['capture']['memory_reads'] if 'address' in r}
        assert (reads[0x6F000], reads[0x6F040]) == (64, 12)
        assert (reads[0x10C2A], reads[0x10C6A]) == (64, 12)
        assert all(1 <= r['size'] <= 64 for r in p['capture']['memory_reads'])
        assert p.get('transition', 'continue') == 'continue'
    for p in extra[:2]:
        assert p['memory_access_watch'] == {'address': 0x16E6, 'length': 2,
            'access': 'write', 'engine': 'cpu', 'wait_seconds': 10}
    assert [p['access_writer_stable_key'] for p in extra[:2]] == [
        's0:0000AC22:instruction', 's0:00010294:instruction']
    validate_bus_trace(extra[2]['chip_bus_trace'])


def test_presentation_stage_emits_the_same_declarative_recipe(tmp_path, monkeypatch):
    path = tmp_path/'presentation.json'
    monkeypatch.setattr('sys.argv', ['foft_count_ownership_scenario', '--stage',
                                   'presentation', '--output', str(path)])
    main()
    expected = (json.dumps(build_presentation_scenario(), indent=2)+'\n').encode()
    assert path.read_bytes() == expected
    with pytest.raises(FileExistsError):
        main()
    assert path.read_bytes() == expected


def test_return_scanner_preserves_controls_and_guards_the_natural_miss():
    base = build_levelled_scenery_scenario()
    recipe = build_return_scanner_scenario()
    assert recipe['phases'][:len(base['phases'])] == base['phases']
    assert recipe['input_events'] == base['input_events']
    extra = recipe['phases'][len(base['phases']):]
    assert [p['breakpoint_stable_key'] for p in extra] == [
        f's0:{pc-0x800:08X}:instruction' for pc in
        (0x4AECE, 0x4AF5A, 0x4AF5E, 0x4AECE, 0x4AF74, 0x4AF7C)]
    for phase in extra:
        validate_capture(phase['capture'])
        assert phase['wait_seconds'] == 30
        assert set(phase) == {'name', 'breakpoint_stable_key', 'wait_seconds',
                              'avoid_breakpoint_stable_keys', 'capture'}
    for phase in extra[:4]:
        assert phase['avoid_breakpoint_stable_keys'] == ['s0:0004A762:instruction']
    for phase, root in zip(extra[4:], (0x4AF80, 0x15BD0), strict=True):
        assert 's0:0004A762:instruction' not in phase['avoid_breakpoint_stable_keys']
        reads = phase['capture']['memory_reads']
        assert reads[:8] == [{'address': root+i, 'size': 64} for i in range(0, 512, 64)]
        assert reads[8:] == [{'address': 0x4E726, 'size': 2}]


def test_return_scanner_cli_is_deterministic_and_preserves_existing_file(tmp_path, monkeypatch):
    path = tmp_path/'scanner.json'
    monkeypatch.setattr('sys.argv', ['foft_count_ownership_scenario', '--stage',
                                   'return-scanner', '--output', str(path)])
    main()
    expected = (json.dumps(build_return_scanner_scenario(), indent=2)+'\n').encode()
    assert path.read_bytes() == expected
    with pytest.raises(FileExistsError):
        main()
    assert path.read_bytes() == expected


def test_music_callback_attempt_is_bounded_by_the_same_ticks_normal_return():
    base = build_return_scanner_scenario()
    recipe = build_music_callback_scenario()
    assert recipe['phases'][:len(base['phases'])] == base['phases']
    assert recipe['input_events'] == base['input_events']
    extra = recipe['phases'][len(base['phases']):]
    assert [p['breakpoint_stable_key'] for p in extra] == [
        f's0:{pc-0x800:08X}:instruction' for pc in
        (0x1091A, 0x58C96, 0x583D0, 0x583D2, 0x10920)]
    for phase in extra:
        validate_capture(phase['capture'])
        assert phase['wait_seconds'] == 30
        assert set(phase) <= {'name', 'breakpoint_stable_key', 'wait_seconds',
                             'capture', 'avoid_breakpoint_stable_keys'}
    for phase in extra[1:4]:
        assert phase['avoid_breakpoint_stable_keys'] == ['s0:00010120:instruction']
    assert all('avoid_breakpoint_stable_keys' not in phase for phase in (extra[0], extra[-1]))
