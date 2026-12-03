"""Repeat installation checks logical receiver/channel and actual writer effects."""
import json

import pytest

from amiga_reversing.tools.foft_music_loop_receipt import LOOP_PCS, loop_evidence


def fixture(channel):
    head, repeat, sha = {'runtime_base': 0x596C6}, {'runtime_base': 0x59E8E}, 'c'*64
    header = {'sample_length_words': 996, 'repeat_length_words': 3065, 'volume_delta': 65535}
    voice = {'dma_mask': 1 << channel, 'irq_mask': 0x80 << channel, 'custom_offset': 0xA0+16*channel,
             'update_callback': 0x5841E, 'instrument_pointer': 0x59654, 'hold_ticks': 47}
    custom = voice['custom_offset']
    phases, voices = {}, {}
    for index, name in enumerate(LOOP_PCS):
        returned = name == 'loop_callback_return'
        lc = repeat['runtime_base'] if index >= 5 else head['runtime_base']
        length = header['repeat_length_words'] if index >= 6 else header['sample_length_words']
        voices[name] = {**voice, 'playback_phase': [1, 1, 0, 65535, 65535, 65535, 65535, 65535][index]}
        phases[name] = {'stack_return_address': hex((0x583AC, 0x583B4, 0x583BC, 0x591B2)[channel] if returned else 0x583EC),
            'capture': {'registers': {'a0': hex(repeat['runtime_base']), 'a1': hex(0xDFF000+custom),
                'a6': '0xdff000', 'a7': hex(0xB000+(4 if returned else 0))},
                'custom_registers': {str(off): {'off': off, 'value': value} for off, value in (
                    (custom, lc >> 16), (custom+2, lc & 65535), (custom+4, length), (2, voice['dma_mask']))}}}
    for i, (name, address, size, value) in enumerate((
        ('loop_dma_enable', 0xDFF096, 2, 0x8000 | voice['dma_mask']),
        ('loop_lc_write', 0xDFF000+custom, 2, repeat['runtime_base'] >> 16),
        ('loop_len_write', 0xDFF000+custom+4, 2, header['repeat_length_words']))):
        pc = LOOP_PCS[name]
        phases[name]['memory_access_watch'] = {'status': 'hit', 'filter_confirmed': True,
            'stop_event': {'access': {'access': 'write', 'pc': pc, 'addr': address, 'size': size,
                                     'value': value, 'position': {'cck': 100+i*10}}},
            'writer_qualification': {'status': 'verified', 'source_offset': pc-0x58000, 'runtime_address': pc},
            'payload_at_access': {'status': 'pc_matched', 'payload_sha256': sha,
                'payload_offset': hex(pc-0x58000), 'runtime_base': '0x58000'}}
    return phases, voices, header, channel, head, repeat, sha


@pytest.mark.parametrize('channel', [0, 1, 2, 3])
def test_repeat_receiver_and_stack_successor_are_derived_from_declared_row(channel):
    result = loop_evidence(*fixture(channel))
    assert result['channel'] == channel
    assert result['phase_sequence'] == [1, 1, 0, 65535, 65535, 65535, 65535, 65535]
    assert result['head_to_repeat_register_transition'] and result['repeat_length_words'] == 3065
    assert not result['fresh_dma_enable_edge_verified']
    assert not result['both_lc_bus_words_independently_observed']
    assert not result['working_pointer_reload_or_dma_reads_verified']
    assert not result['audible_output_verified'] and 'bytes' not in json.dumps(result)


@pytest.mark.parametrize('change', ['phase', 'callback', 'stack', 'header', 'channel', 'repeat', 'length', 'writer', 'owner', 'width', 'value', 'order'])
def test_inconsistent_receiver_lifetime_and_publication_evidence_is_rejected(change):
    args = fixture(1)
    phases, voices, header, _, _, _, _ = args
    if change == 'phase':
        voices['loop_phase_decremented']['playback_phase'] = 1
    elif change == 'callback':
        voices['loop_callback_return']['update_callback'] = 0x58460
    elif change == 'stack':
        phases['loop_callback_return']['capture']['registers']['a7'] = '0xb000'
    elif change == 'header':
        header['volume_delta'] = 0
    elif change == 'channel':
        phases['loop_lc_write']['capture']['registers']['a1'] = '0xdff0a0'
    elif change == 'repeat':
        phases['loop_len_write']['capture']['custom_registers'][str(0xB2)]['value'] += 2
    elif change == 'length':
        phases['loop_repeat_installed']['capture']['custom_registers'][str(0xB4)]['value'] -= 1
    else:
        watch = phases['loop_lc_write']['memory_access_watch']
        if change == 'writer':
            watch['stop_event']['access']['pc'] += 2
        elif change == 'owner':
            watch['payload_at_access']['payload_sha256'] = '0'*64
        elif change == 'width':
            watch['stop_event']['access']['size'] = 1
        elif change == 'value':
            watch['stop_event']['access']['value'] += 1
        else:
            watch['stop_event']['access']['position']['cck'] = 130
    with pytest.raises(ValueError, match='Looped|Repeat|repeat|publication'):
        loop_evidence(*args)


def test_author_uses_true_entry_and_checked_receiver_goal_without_changing_load_prefix():
    from amiga_reversing.tools.copperline_runtime import (
        validate_memory_access_watch,
        validate_memory_goal,
    )
    from amiga_reversing.tools.copperline_session import validate_capture
    from amiga_reversing.tools.foft_music_load_scenario import (
        build_loop_repeat_scenario,
        build_scenario,
    )
    base, result = build_scenario(choice=17), build_loop_repeat_scenario()
    assert result['phases'][:len(base['phases'])] == base['phases']
    assert result['input_events'] == base['input_events']
    assert result == build_loop_repeat_scenario()
    for phase in result['phases']:
        validate_capture(phase.get('capture', {}))
        if 'until_memory' in phase:
            validate_memory_goal(phase['until_memory'])
        if 'memory_access_watch' in phase:
            validate_memory_access_watch(phase['memory_access_watch'])
    entry = next(p for p in result['phases'] if p['name'] == 'loop_ready_entry')
    assert entry['breakpoint_stable_key'] == 's0:0000041E:instruction'
    assert entry['until_memory'] == {'base_register': 'a3', 'offset': 6, 'size': 2, 'expect_hex': '0001'}
    assert (entry['occurrences'], entry['max_frames']) == (32, 1800)


def test_other_source_proved_menu_choice_keeps_whole_member_contract_and_old_receipt_strict():
    from amiga_reversing.tools.foft_music_load_receipt import _summarize, summarize
    from amiga_reversing.tools.foft_music_load_scenario import build_scenario
    from tests.test_foft_music_load_scenario import synthetic_receipt_input
    document, _, phases = synthetic_receipt_input()
    recipe = build_scenario(choice=17)
    phases['choice_nine']['name'] = 'choice_seventeen'
    for name in ('replacement_before_init', 'replacement_initializer'):
        phases[name]['capture']['registers']['d0'] = '0x0'
    for read in phases['replacement_before_init']['capture']['memory_reads']:
        if int(read['address'], 0) == 0x46DDA:
            read['bytes'] = '0011'
    for read in phases['load_selected_resource']['capture']['memory_reads']:
        if int(read['address'], 0) == 0x46FEA:
            read['bytes'] = '0000'
    raw = json.dumps(recipe).encode()
    r = _summarize(document, raw, recipe, 0x11AE, choice=17)
    assert (r['menu_choice'], r['subsong'], r['initializer_subsong_argument_low_byte']) == (17, 0, 0)
    assert r['size'] == 29578 and r['descriptor_runtime_address'] == 0x403F0
    with pytest.raises(ValueError, match='exact supported'):
        summarize(document, raw)
    phases['replacement_initializer']['capture']['registers']['d0'] = '0x1'
    with pytest.raises(ValueError, match='subsong'):
        _summarize(document, raw, recipe, 0x11AE, choice=17)
    for value in (True, 0, 8, 18, '17'):
        with pytest.raises(ValueError, match='source-proved'):
            build_scenario(choice=value)


@pytest.mark.parametrize(('choice', 'digest'), [
    (9, 'd6bcc3a3cd17873932aff7e5bd135a84aed095b6f0c6d0d686afa6589a2ec71e'),
    (17, '6d79e05314b62bccfdaa14a1701c6735f7aca45edf11c68e66ef0ef39bccdd97'),
])
def test_executed_positive_and_negative_control_recipe_identities_are_reproducible(choice, digest):
    import hashlib

    from amiga_reversing.tools.foft_music_load_scenario import (
        build_loop_repeat_scenario,
    )
    encoded = (json.dumps(build_loop_repeat_scenario(choice=choice), indent=2)+'\n').encode()
    assert hashlib.sha256(encoded).hexdigest() == digest
