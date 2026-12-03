"""The ownership probe observes counts; it cannot assign a count or target."""
import hashlib
import json

import pytest

from amiga_reversing.tools.copperline_bus_trace import validate_bus_trace
from amiga_reversing.tools.copperline_runtime import validate_memory_goal
from amiga_reversing.tools.copperline_session import validate_capture
from amiga_reversing.tools.foft_approach_scenario import build_levelled_scenery_scenario
from amiga_reversing.tools.foft_count_ownership_scenario import (
    build_count_ownership_scenario,
    build_music_callback_scenario,
    build_music_dma_scenario,
    build_music_irq_scenario,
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


def test_music_irq_probe_chunks_frame_and_preserves_original_controls():
    base = build_music_callback_scenario()
    recipe = build_music_irq_scenario()
    assert recipe['input_events'] == base['input_events']
    phases = {p['name']: p for p in recipe['phases']}
    for p in recipe['phases']:
        validate_capture(p.get('capture', {}))
    for name in ('music_tick_irq_call', 'music_tick_irq_return', 'music_irq_restore_begin'):
        capture = phases[name]['capture']
        assert len(capture['registers']) == 17 and 'sr' in capture['registers']
        assert capture['memory_reads'][-2:] == [
            {'base_register': 'a7', 'offset': 0, 'size': 64},
            {'base_register': 'a7', 'offset': 64, 'size': 2}]
    for name in ('music_irq_registers_restored', 'music_irq_rte'):
        assert phases[name]['capture']['memory_reads'][-1] == {
            'base_register': 'a7', 'offset': 0, 'size': 6}
        assert phases[name]['avoid_breakpoint_stable_keys'] == ['s0:00010080:instruction']
    entry = phases['music_one_shot_entry']
    assert entry['breakpoint_stable_key'] == 's0:00057C58:instruction'
    assert entry['avoid_breakpoint_stable_keys'] == [
        's0:00057BD2:instruction', 's0:00010120:instruction']
    assert 'music_irq_natural_return' not in phases
    assert recipe['phases'][-1]['name'] == 'music_following_frame_iteration'


@pytest.mark.parametrize('pc', [True, 0x7FE, 0x78000, -2, '0x4744c'])
def test_music_irq_return_rejects_non_member_addresses(pc):
    with pytest.raises(ValueError, match='inside the pinned main member'):
        build_music_irq_scenario(return_pc=pc)


def test_music_irq_observed_return_is_only_an_anchor():
    # Host authoring case only. Live use must first read the actual saved PC;
    # the normal canonical compiler still checks accepted code identity.
    recipe = build_music_irq_scenario(return_pc=0x4744C)
    phase = recipe['phases'][-2]
    assert phase['name'] == 'music_irq_natural_return'
    assert phase['breakpoint_stable_key'] == 's0:00046C4C:instruction'
    assert set(phase) == {'name', 'breakpoint_stable_key', 'wait_seconds',
                          'capture', 'avoid_breakpoint_stable_keys'}


def test_return_pc_cli_cannot_modify_another_stage(tmp_path, monkeypatch):
    path = tmp_path/'refused.json'
    monkeypatch.setattr('sys.argv', ['probe', '--output', str(path), '--return-pc', '0x4744c'])
    with pytest.raises(SystemExit):
        main()
    assert not path.exists()


def test_music_irq_cli_emits_deterministically_and_refuses_overwrite(tmp_path, monkeypatch):
    path = tmp_path/'irq.json'
    monkeypatch.setattr('sys.argv', ['probe', '--stage', 'music-irq', '--output', str(path)])
    main()
    expected = (json.dumps(build_music_irq_scenario(), indent=2)+'\n').encode()
    assert path.read_bytes() == expected
    with pytest.raises(FileExistsError):
        main()
    assert path.read_bytes() == expected


@pytest.mark.parametrize(('builder', 'sha'), [
    (build_count_ownership_scenario, 'b7c9a13b8d4f82f50f5fe506f06a6b7e19a3e98f04be2e50bf1fc09742c0d255'),
    (build_presentation_scenario, '5bcc897f7ae449aa4d8f414ab173cbc29bfef14ffe4e4446956c62c836a2977c'),
    (build_return_scanner_scenario, 'cbe2a89d638ff03135bb51cf62946a37909d79fa3408e7929ad51e07120634df'),
    (build_music_callback_scenario, 'c2aba5e0d15bfef86de857dc789bbdea0dda6ae5f4c3bc9390f6a88da928a8af'),
    (build_music_irq_scenario, '5074f18b7e0ebc83ff0550dad7217c66fa0dee5871821ba5dc10e682895cb9ad'),
])
def test_published_natural_recipes_remain_byte_identical(builder, sha):
    assert hashlib.sha256((json.dumps(builder(), indent=2)+'\n').encode()).hexdigest() == sha


def test_music_dma_extends_return_proof_without_widening_capture_or_bus_limits():
    recipe = build_music_dma_scenario(return_pc=0x15E60)
    base = build_music_irq_scenario(return_pc=0x15E60)
    assert recipe['input_events'] == base['input_events']
    names = [p['name'] for p in recipe['phases']]
    assert names.index('music_irq_before_register_save')+1 == names.index('music_tick_irq_call')
    assert names[-3:] == ['music_irq_natural_return', 'music_following_frame_iteration',
                         'music_post_audio_interval_frame']
    for phase in recipe['phases']:
        validate_capture(phase.get('capture', {}))
    profile = recipe['phases'][-2]['chip_bus_trace']
    validate_bus_trace(profile)
    assert profile['frames'] == 4
    assert profile['ranges'] == [
        {'name': 'instrument_zero_sample', 'address': 0x591B2, 'length': 2000},
        {'name': 'custom', 'address': 0xDFF000, 'length': 512},
        {'name': 'voice_zero', 'address': 0x581F8, 'length': 34},
        {'name': 'draw_count', 'address': 0x4E726, 'length': 2}]
    assert 'chip_bus_trace' not in recipe['phases'][-1]
    assert recipe['phases'][-1]['breakpoint_stable_key'] == 's0:00046C4C:instruction'
    assert 'music_irq_before_register_save' not in [p['name'] for p in base['phases']]


def test_music_dma_needs_an_observed_return_pc_before_cli_output(tmp_path, monkeypatch):
    with pytest.raises(ValueError, match='previously observed return PC'):
        build_music_dma_scenario(return_pc=None)
    path = tmp_path/'refused.json'
    monkeypatch.setattr('sys.argv', ['probe', '--stage', 'music-dma', '--output', str(path)])
    with pytest.raises(SystemExit):
        main()
    assert not path.exists()


def test_music_dma_cli_preserves_the_observed_anchor_and_file(tmp_path, monkeypatch):
    path = tmp_path/'dma.json'
    monkeypatch.setattr('sys.argv', ['probe', '--stage', 'music-dma', '--return-pc',
                                   '0x15e60', '--output', str(path)])
    main()
    expected = (json.dumps(build_music_dma_scenario(return_pc=0x15E60), indent=2)+'\n').encode()
    assert path.read_bytes() == expected
    with pytest.raises(FileExistsError):
        main()
    assert path.read_bytes() == expected
