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
    build_music_index_follow_scenario,
    build_music_index_scenario,
    build_music_irq_scenario,
    build_music_retrigger_scenario,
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


def test_music_index_probe_preserves_controls_and_only_observes_current_indices():
    base = build_music_callback_scenario()
    recipe = build_music_index_scenario()
    assert recipe['input_events'] == base['input_events']
    assert recipe['phases'][:len(base['phases'])] == base['phases']
    extra = recipe['phases'][len(base['phases']):]
    assert [p['breakpoint_stable_key'] for p in extra] == [
        f's0:{pc-0x800:08X}:instruction' for pc in (
            0x58EC6, 0x58ECE, 0x58ED2, 0x58ED6, 0x58E8E, 0x58280,
            0x582A4, 0x582AC, 0x58334, 0x5833E, 0x10920)]
    for phase in extra:
        validate_capture(phase['capture'])
        assert set(phase) <= {'name', 'breakpoint_stable_key', 'wait_seconds',
                             'capture', 'max_frames', 'avoid_breakpoint_stable_keys'}
        assert phase['wait_seconds'] == 30
    for phase in (extra[0], extra[4]):
        assert phase['max_frames'] == 512
        assert 'avoid_breakpoint_stable_keys' not in phase
    for phase in extra[1:4]+extra[5:-1]:
        assert phase['avoid_breakpoint_stable_keys'] == [
            's0:00010120:instruction', 's0:000586C6:instruction']


def test_music_index_packet_and_pcm_windows_have_distinct_phase_roles():
    phases = {p['name']: p for p in build_music_index_scenario()['phases']}
    for name in ('index_map_read', 'index_offset_read', 'index_header_store', 'index_header_published'):
        reads = phases[name]['capture']['memory_reads']
        assert {'base_register': 'a3', 'offset': -1, 'size': 32} in reads
        assert {'address': 0x58B00, 'size': 32} in reads
        assert {'address': 0x590B0, 'size': 32} in reads
    for name in ('index_sample_pointer_ready', 'index_sample_programmed'):
        reads = phases[name]['capture']['memory_reads']
        assert {'base_register': 'a3', 'offset': 0, 'size': 64} in reads
        assert {'base_register': 'a3', 'offset': -1, 'size': 32} not in reads
        assert len(phases[name]['capture']['custom_registers']) == 15


def test_music_index_cli_is_reproducible_and_preserves_existing_output(tmp_path, monkeypatch):
    path = tmp_path/'index.json'
    monkeypatch.setattr('sys.argv', ['probe', '--stage', 'music-index', '--output', str(path)])
    main()
    expected = (json.dumps(build_music_index_scenario(), indent=2)+'\n').encode()
    assert path.read_bytes() == expected
    assert hashlib.sha256(expected).hexdigest() == '7898de85c8d929d781af653e045cd7abfeec248e2f3c54acfc42539b2c92e6e9'
    with pytest.raises(FileExistsError):
        main()
    assert path.read_bytes() == expected


def test_selected_instrument_uses_the_real_track_caller_and_due_countdown():
    recipe = build_music_index_follow_scenario()
    phases = {p['name']: p for p in recipe['phases']}
    due = phases['selected_track_due_caller']
    assert due['breakpoint_stable_key'] == 's0:000584D2:instruction'
    assert due['until_memory'] == {'address': 0x58A49, 'size': 1, 'expect_hex': '01'}
    validate_memory_goal(due['until_memory'])
    assert (due['occurrences'], due['max_frames'], due['capture_first']) == (128, 512, True)
    assert phases['index_next_note_receiver']['avoid_breakpoint_stable_keys'] == [
        's0:000584D6:instruction', 's0:000586C6:instruction']
    for phase in recipe['phases']:
        validate_capture(phase.get('capture', {}))
        if 'chip_bus_trace' in phase:
            validate_bus_trace(phase['chip_bus_trace'])


def test_selected_irq_watches_the_original_writer_and_allows_later_normal_irqs():
    phases = {p['name']: p for p in build_music_index_follow_scenario()['phases']}
    writer = phases['selected_audio_dma_disable']
    assert writer['breakpoint_stable_key'] == writer['access_writer_stable_key'] == 's0:00057CFE:instruction'
    assert writer['memory_access_watch'] == {'address': 0xDFF096, 'length': 2,
        'access': 'write', 'engine': 'cpu', 'wait_seconds': 10}
    assert 'avoid_breakpoint_stable_keys' not in phases['selected_audio_irq_rte']
    for name in ('selected_track_return', 'selected_audio_irq_rte'):
        trace = phases[name]['chip_bus_trace']
        assert trace['frames'] == 4
        assert trace['ranges'][0] == {'name': 'selected_sample', 'address': 0x5F462, 'length': 1000}


def test_selected_index_cli_is_stable_and_does_not_replace_evidence(tmp_path, monkeypatch):
    path = tmp_path/'selected.json'
    monkeypatch.setattr('sys.argv', ['probe', '--stage', 'music-index-follow', '--output', str(path)])
    main()
    expected = (json.dumps(build_music_index_follow_scenario(), indent=2)+'\n').encode()
    assert path.read_bytes() == expected
    assert hashlib.sha256(expected).hexdigest() == '00f2e3a418b5c265ec8224b27bec3b200187ab749e10f15ed4af794743a428f4'
    with pytest.raises(FileExistsError):
        main()
    assert path.read_bytes() == expected


def test_retrigger_qualifies_the_same_caller_again_and_watches_its_real_clear():
    recipe = build_music_retrigger_scenario()
    phases = {p['name']: p for p in recipe['phases']}
    assert recipe['input_events'] == build_music_index_scenario()['input_events']
    due = phases['retrigger_due_caller']
    assert due['until_memory'] == {'address': 0x58A49, 'size': 1, 'expect_hex': '01'}
    assert due['breakpoint_stable_key'] == 's0:000584D2:instruction'
    assert due['occurrences'] == 128 and due['max_frames'] == 512
    watch = phases['retrigger_dma_clear']
    assert watch['breakpoint_stable_key'] == watch['access_writer_stable_key'] == 's0:00057A92:instruction'
    assert watch['memory_access_watch']['address'] == 0xDFF096
    assert watch['memory_access_watch']['access'] == 'write'


def test_retrigger_post_clear_profile_has_bounded_fixed_old_and_new_windows():
    recipe = build_music_retrigger_scenario()
    phase = next(p for p in recipe['phases'] if p['name'] == 'retrigger_program_resume')
    assert phase['breakpoint_stable_key'] == 's0:00057A96:instruction'
    assert phase['chip_bus_trace']['frames'] == 1
    assert phase['chip_bus_trace']['ranges'][:2] == [
        {'name': 'old_sample', 'address': 0x5F462, 'length': 1000},
        {'name': 'new_sample', 'address': 0x5F84A, 'length': 3350}]
    for p in recipe['phases']:
        validate_capture(p.get('capture', {}))
        if 'chip_bus_trace' in p:
            validate_bus_trace(p['chip_bus_trace'])
    assert all(r.get('base_register') in (None, 'a7') for r in phase['capture']['memory_reads'])
    assert recipe['phases'][-1]['name'] == 'retrigger_following_frame'


def test_retrigger_cli_emits_a_stable_observation_without_overwriting(tmp_path, monkeypatch):
    path = tmp_path/'retrigger.json'
    monkeypatch.setattr('sys.argv', ['probe', '--stage', 'music-retrigger', '--output', str(path)])
    main()
    expected = (json.dumps(build_music_retrigger_scenario(), indent=2)+'\n').encode()
    assert path.read_bytes() == expected
    assert hashlib.sha256(expected).hexdigest() == '01f0fece2b5b228e02eb58bd7e62224aa42e9f320436a0d8d2802da76d272158'
    with pytest.raises(FileExistsError):
        main()
    assert path.read_bytes() == expected


def test_completion_candidate_keeps_natural_prefix_and_rejects_intervening_note():
    from amiga_reversing.tools.foft_count_ownership_scenario import (
        build_music_completion_scenario,
    )
    base = build_music_retrigger_scenario()
    recipe = build_music_completion_scenario()
    assert recipe['phases'][:len(base['phases'])] == base['phases']
    assert recipe['input_events'] == base['input_events']
    tail = recipe['phases'][len(base['phases']):]
    goal = tail[0]
    assert goal['until_memory'] == {'address': 0x5826C, 'size': 2, 'expect_hex': '0002'}
    assert (goal['occurrences'], goal['max_frames']) == (256, 512)
    validate_memory_goal(goal['until_memory'])
    for phase in tail:
        validate_capture(phase['capture'])
        assert 'memory_access_watch' not in phase or 'chip_bus_trace' not in phase
    for phase in tail[1:4]:
        assert phase['avoid_breakpoint_stable_keys'] == ['s0:00057A80:instruction']
    assert tail[3]['access_writer_stable_key'] == 's0:00057CFE:instruction'
    validate_bus_trace(tail[4]['chip_bus_trace'])
    ranges = tail[4]['chip_bus_trace']['ranges']
    assert ranges[0] == {'name': 'sample_one_head', 'address': 0x59982, 'length': 64}
    assert ranges[1]['address'] + ranges[1]['length'] == 0x5E3BA


def test_completion_bus_complement_retains_qualification_not_irq_assumptions():
    from amiga_reversing.tools.foft_count_ownership_scenario import (
        build_music_completion_bus_scenario,
        build_music_completion_scenario,
    )
    recipe = build_music_completion_bus_scenario()
    base = build_music_completion_scenario()
    pos = next(i for i, p in enumerate(base['phases']) if p['name'] == 'completion_voice_three_hold_two')
    assert recipe['phases'][:pos] == base['phases'][:pos]
    qualified = recipe['phases'][pos]
    assert {k:v for k,v in qualified.items() if k != 'chip_bus_trace'} == base['phases'][pos]
    trace = qualified['chip_bus_trace']
    validate_bus_trace(trace)
    assert trace['frames'] == 4 and 'retired_coverage' not in trace
    assert recipe['input_events'] == base['input_events']
    assert len(recipe['phases']) == pos + 2
    assert not any('memory_access_watch' in p for p in recipe['phases'][pos:])


@pytest.mark.parametrize('stage', ['music-completion', 'music-completion-bus'])
def test_completion_stages_emit_checked_recipes(tmp_path, monkeypatch, stage):
    from amiga_reversing.tools.foft_count_ownership_scenario import (
        build_music_completion_bus_scenario,
        build_music_completion_scenario,
    )
    path = tmp_path/'completion.json'
    monkeypatch.setattr('sys.argv', ['probe', '--stage', stage, '--output', str(path)])
    main()
    builder = build_music_completion_scenario if stage == 'music-completion' else build_music_completion_bus_scenario
    assert path.read_bytes() == (json.dumps(builder(), indent=2)+'\n').encode()
    with pytest.raises(FileExistsError):
        main()


def test_startup_recipe_preserves_normal_prefix_and_bounds_qualifiers():
    from amiga_reversing.tools.foft_count_ownership_scenario import (
        build_music_startup_scenario,
    )
    base = build_music_callback_scenario()
    recipe = build_music_startup_scenario()
    assert recipe['phases'][:len(base['phases'])] == base['phases']
    assert recipe['input_events'] == base['input_events']
    extra = recipe['phases'][len(base['phases']):]
    for phase in extra:
        validate_capture(phase['capture'])
        assert phase.get('transition', 'continue') == 'continue'
        assert 0x10 in phase['capture']['custom_registers']
        if 'until_memory' in phase:
            validate_memory_goal(phase['until_memory'])
            assert phase['occurrences'] <= 256 and phase['max_frames'] <= 512
        assert not ('memory_access_watch' in phase and 'chip_bus_trace' in phase)
    assert extra[0]['until_memory'] == {'address': 0x58AD1, 'size': 1, 'expect_hex': '01'}
    late = next(p for p in extra if p['name'] == 'startup_late_hold_two')
    assert late['until_memory'] == {'address': 0x5826C, 'size': 2, 'expect_hex': '0002'}
    validate_bus_trace(late['chip_bus_trace'])
    assert late['chip_bus_trace']['frames'] == 4


def test_startup_recipe_distinguishes_actual_writers_and_dma_read_watch():
    from amiga_reversing.tools.copperline_runtime import validate_memory_access_watch
    from amiga_reversing.tools.foft_count_ownership_scenario import (
        build_music_startup_scenario,
    )
    phases = {p['name']: p for p in build_music_startup_scenario()['phases']}
    for name, pc, endpoint in [
        ('startup_note_dma_clear', 0x58292, 0xDFF096),
        ('startup_dma_enable', 0x58488, 0xDFF096),
        ('startup_request_clear', 0x58496, 0xDFF09C),
        ('startup_irq_enable', 0x5849E, 0xDFF09A),
    ]:
        p = phases[name]
        assert p['access_writer_stable_key'] == f's0:{pc-0x800:08X}:instruction'
        w = p['memory_access_watch']
        validate_memory_access_watch(w)
        assert w['address'] == endpoint and w['engine'] == 'cpu' and w['length'] == 2
    head = phases['startup_first_head_fetch']
    w = head['memory_access_watch']
    validate_memory_access_watch(w)
    assert w == {'address': 0x59982, 'access': 'read', 'engine': 'aud3', 'wait_seconds': 10}
    assert 'access_writer_stable_key' not in head
    assert head['avoid_breakpoint_stable_keys'] == ['s0:00057A80:instruction']
    trace = phases['startup_irq_return']['chip_bus_trace']
    validate_bus_trace(trace)
    assert trace['frames'] == 2 and trace['ranges'][0]['length'] == 4096
    assert trace['ranges'][1]['address'] + trace['ranges'][1]['length'] == 0x5E3BA


def test_startup_cli_is_reproducible_and_preserves_existing_evidence(tmp_path, monkeypatch):
    from amiga_reversing.tools.foft_count_ownership_scenario import (
        build_music_startup_scenario,
    )
    path = tmp_path/'startup.json'
    monkeypatch.setattr('sys.argv', ['probe', '--stage', 'music-startup', '--output', str(path)])
    main()
    expected = (json.dumps(build_music_startup_scenario(), indent=2)+'\n').encode()
    assert path.read_bytes() == expected
    assert hashlib.sha256(expected).hexdigest() == '71e89f686f971441a34393d1f039c68c72d3d48c401b41a4d9a1c89b18fb9d88'
    with pytest.raises(FileExistsError):
        main()
    assert path.read_bytes() == expected


def test_startup_cli_has_no_return_pc_override(tmp_path, monkeypatch):
    path = tmp_path/'not-created.json'
    monkeypatch.setattr('sys.argv', ['probe', '--stage', 'music-startup', '--output', str(path), '--return-pc', '0x800'])
    with pytest.raises(SystemExit):
        main()
    assert not path.exists()
