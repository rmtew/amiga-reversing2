"""Bounded normal HELP/Space/music-choice replay; no guest state injection."""
from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path

from .foft_approach_scenario import build_scenario as approach_scenario


def build_scenario(*, choice=9):
    if type(choice) is not int or choice not in (9, 17):
        raise ValueError('Only the two source-proved resource-five menu choices are supported')
    subsong = {9: 1, 17: 0}[choice]
    choice_name = 'choice_nine' if choice == 9 else 'choice_seventeen'
    result = approach_scenario()
    result['phases'] = result['phases'][:8]
    result['input_events'] = result['input_events'][:3]

    def read(address, size, **expect):
        return {'address': address, 'size': size, **expect}

    def phase(name, pc, reads=()):
        return {'name': name, 'breakpoint_stable_key': f's0:{pc-0x800:08X}:instruction',
            'wait_seconds': 120, 'capture': {'registers': ['d0', 'd1', 'a0', 'a1', 'a3'],
                                           'memory_reads': list(reads)}}

    selection = read(0x46DDA, 2, expect_hex=f'{choice:04x}')
    work = read(0x46DCA, 16)
    goal = phase(choice_name, 0x46F50, [read(0x46DDA, 2)])
    goal.update(occurrences=128, max_frames=512,
                until_memory={'address': 0x46DDA, 'size': 2, 'expect_hex': f'{choice:04x}'})
    result['phases'].extend([
        phase('music_menu_entry', 0x46DDC),
        phase('disc_prompt_wait', 0x46E2A),
        phase('music_choices', 0x46EE6),
        phase('menu_neutral', 0x46F50),
        goal,
        phase('choice_settled', 0x46F50, [selection]),
        phase('load_selected_resource', 0x46F7A,
              [selection, read(0x46FEA, 2, expect_hex=f'{subsong:04x}')]),
        {**phase('selected_descriptor', 0x46D58),
         'loaded_member': {'action': 'begin', 'member_id': 'music-5', 'descriptor_register': 'a0'}},
        phase('descriptor_copied', 0x46D5E, [work]),
        phase('resource_load_return', 0x46F80, [work]),
        {**phase('replacement_before_init', 0x46F8C, [work, selection]),
         'loaded_member': {'action': 'verify', 'member_id': 'music-5'}},
    ])
    for name, pc, overlay in (
        ('replacement_initializer', 0x59036, True),
        ('replacement_initialized', 0x46F92, False),
        ('replacement_irq_call', 0x1091A, False),
        ('replacement_tick_body', 0x591AE, True),
        ('replacement_tick_return', 0x10920, False),
        ('replacement_following_tick_body', 0x591AE, True),
    ):
        item = phase(name, pc, [read(0x46FEA, 2),
            {'base_register': 'a7', 'offset': 0, 'size': 4}])
        if overlay:
            item['runtime_member_id'] = 'music-5'
            item['breakpoint_stable_key'] = f's0:{pc-0x58000:08X}:instruction'
        result['phases'].append(item)
    result['input_events'].extend([
        {'after_phase': a, 'release_after_phase': b, 'control': key}
        for a, b, key in (
            ('after_panel_frame', 'music_menu_entry', 'key 95'),
            ('disc_prompt_wait', 'music_choices', 'key 64'),
            ('menu_neutral', choice_name, 'key 77'),
            ('choice_settled', 'load_selected_resource', 'key 68'))])
    result.update(identifier='foft-original-music-five-load',
        description=f'Cold normal HELP/Space/down-to-choice-{choice}/Return; compare the complete canonical replacement bank before initialization, then follow accepted replacement start/tick code and IRQ return. No audible playback claim.')
    return result


def build_voice_scenario():
    """Follow one receiver through the existing bank-specific typed contract."""
    result = build_scenario()
    for name, pc in (
        ('voice_receiver_entry', 0x583C0), ('voice_active_receiver', 0x583C8),
        ('voice_instrument_reloaded', 0x583CC), ('voice_callback_call', 0x583EA),
        ('voice_callback_return', 0x583EC), ('voice_volume_write', 0x58408),
        ('voice_volume_written', 0x5840C), ('voice_period_write', 0x58418),
        ('voice_period_written', 0x5841C),
    ):
        reads = [{'base_register': 'a3', 'offset': 0, 'size': 40},
                 {'base_register': 'a7', 'offset': 0, 'size': 4}]
        if pc >= 0x583CC:
            reads.append({'base_register': 'a2', 'offset': 0, 'size': 28})
        item = {'name': name, 'runtime_member_id': 'music-5',
            'breakpoint_stable_key': f's0:{pc-0x58000:08X}:instruction',
            'wait_seconds': 30,
            'capture': {'registers': ['d0', 'd1', 'a0', 'a1', 'a2', 'a3', 'a6', 'a7', 'sr'],
                        'memory_reads': reads,
                        'custom_registers': [0xA0, 0xA2, 0xA4, 0xA6, 0xA8,
                                             'DMACONR', 'INTENAR', 'INTREQR']}}
        if pc != 0x583C0:
            item['avoid_breakpoint_stable_keys'] = ['s0:000003C0:instruction']
        result['phases'].append(item)
    result.update(identifier='foft-original-music-five-voice',
        description='Verified original normal bank-5 load, then one active 40-byte voice receiver, instrument reload, callback call/return and Paula volume/period publications. A next receiver ends the attempt; no forced state or audible-output claim.')
    return result


def build_voice_dma_scenario():
    """Qualify the observed callback, actual publications and a short DMA view."""
    result = build_voice_scenario()
    phases = result['phases']
    template = next(p for p in phases if p['name'] == 'voice_callback_call')
    insert = phases.index(template)+1
    additions = []
    for name, pc in (('voice_callback_entry', 0x58470), ('voice_dma_enable', 0x584A0)):
        item = copy.deepcopy(template)
        item.update(name=name, breakpoint_stable_key=f's0:{pc-0x58000:08X}:instruction')
        item['avoid_breakpoint_stable_keys'].append('s0:000003EC:instruction')
        additions.append(item)
    phases[insert:insert] = additions
    for name, pc, address in (('voice_dma_enable', 0x584A0, 0xDFF096),
            ('voice_volume_write', 0x58408, 0xDFF0A8), ('voice_period_write', 0x58418, 0xDFF0A6)):
        item = next(p for p in phases if p['name'] == name)
        item['memory_access_watch'] = {'address': address, 'length': 2,
            'engine': 'cpu', 'access': 'write', 'wait_seconds': 10}
        item['access_writer_stable_key'] = f's0:{pc-0x58000:08X}:instruction'
    bus = copy.deepcopy(template)
    bus.update(name='sample_bus_tick', breakpoint_stable_key='s0:000011AE:instruction')
    bus.pop('avoid_breakpoint_stable_keys')
    bus['capture']['memory_reads'] = [{'base_register': 'a7', 'offset': 0, 'size': 4}]
    bus['chip_bus_trace'] = {'frames': 2, 'wait_seconds': 10, 'ranges': [
        {'name': name, 'address': address, 'length': size} for name, address, size in (
            ('sample_head', 0x5E2A0, 4096), ('sample_tail', 0x5F2A0, 232), ('voices', 0x581F8, 160), ('custom', 0xDFF000, 512))]}
    end = copy.deepcopy(template)
    end.update(name='after_voice_dma_tick', breakpoint_stable_key='s0:000011AE:instruction')
    end.pop('avoid_breakpoint_stable_keys')
    end['capture']['memory_reads'] = [{'base_register': 'a7', 'offset': 0, 'size': 4}]
    phases.extend([bus, end])
    result.update(identifier='foft-original-music-five-voice-dma',
        description='Normal bank-5 voice-0 callback qualification, source-qualified DMA/VOL/PER writes, then two-frame selected-sample bus observation. No state injection, other-bank or audible-output claim.')
    return result


def build_note_start_scenario():
    """Observe the first ordinary pattern note before its enclosing tick returns."""
    result = build_scenario()
    additions = []
    for name, pc in (
        ('note_start_entry', 0x58298), ('note_saved_sr', 0x582A0),
        ('note_irq_masked', 0x582A4), ('note_lc_write', 0x582BC),
        ('note_len_write', 0x582BE), ('note_length_written', 0x582C4),
        ('note_instrument_stored', 0x582CC), ('note_hold_stored', 0x582D0),
        ('note_callback_set', 0x58352), ('note_rte', 0x58358),
        ('note_return', 0x591E2),
    ):
        item = {'name': name, 'runtime_member_id': 'music-5',
            'breakpoint_stable_key': f's0:{pc-0x58000:08X}:instruction',
            'wait_seconds': 30,
            'capture': {'registers': ['d0', 'd1', 'd2', 'd3', 'd4', 'd5',
                                     'a0', 'a1', 'a2', 'a3', 'a4', 'a6', 'a7', 'sr'],
                        'memory_reads': [
                            {'base_register': reg, 'offset': 0, 'size': size}
                            for reg, size in (('a0', 28), ('a1', 40), ('a7', 6))],
                        'custom_registers': [0xA0, 0xA2, 0xA4, 0xA6, 0xA8,
                                             'DMACONR', 'INTENAR', 'INTREQR']}}
        if pc != 0x58298:
            item['avoid_breakpoint_stable_keys'] = ['s0:00000298:instruction']
        if pc in (0x582BC, 0x582BE):
            item['memory_access_watch'] = {'address': 0xDFF0A0 if pc == 0x582BC else 0xDFF0A4,
                'length': 4 if pc == 0x582BC else 2, 'engine': 'cpu',
                'access': 'write', 'wait_seconds': 10}
            item['access_writer_stable_key'] = item['breakpoint_stable_key']
        additions.append(item)
    phases = result['phases']
    index = next(i for i, p in enumerate(phases) if p['name'] == 'replacement_tick_body')+1
    phases[index:index] = additions
    result.update(identifier='foft-original-music-five-note-start',
        description='Normal bank-5 first pattern note, LC/LEN publications, voice fields and synthetic 68000 SR/PC return frame. No forced state or audible-output claim.')
    return result


def build_note_producer_scenario():
    """Join a naturally selected mutable-map entry to the complete track prefix."""
    result = build_note_start_scenario()
    prefix_reads = [{'base_register': 'a4', 'offset': offset, 'size': size}
                    for offset, size in ((0, 64), (64, 7))]
    entry = next(p for p in result['phases'] if p['name'] == 'note_start_entry')
    entry['capture']['memory_reads'].extend(copy.deepcopy(prefix_reads))
    additions = []
    for name, pc in (
        ('note_map_index', 0x593D4), ('note_offset_index', 0x593DC),
        ('note_header_resolved', 0x593E0), ('note_header_saved', 0x593E4),
        ('note_track_header_reload', 0x59394), ('note_track_header_loaded', 0x59398),
        ('note_parameters_ready', 0x593B4),
    ):
        item = copy.deepcopy(entry)
        item.update(name=name, breakpoint_stable_key=f's0:{pc-0x58000:08X}:instruction')
        reads = copy.deepcopy(prefix_reads)
        if pc in (0x593D4, 0x593DC):
            reads.append({'base_register': 'a0', 'offset': 0, 'size': 32})
        elif pc in (0x593E0, 0x593E4, 0x59398, 0x593B4):
            reads.append({'base_register': 'a0', 'offset': 0, 'size': 28})
        item['capture']['memory_reads'] = reads
        if pc != 0x593D4:
            item['avoid_breakpoint_stable_keys'] = [
                's0:000013D4:instruction', 's0:00000298:instruction']
        additions.append(item)
    index = result['phases'].index(entry)
    result['phases'][index:index] = additions
    result.update(identifier='foft-original-music-five-note-producer',
        description='Normal bank-5 mutable instrument-map selection through a complete two-read 71-byte track prefix, header reload, note parameters, LC/LEN and normal 68000 return. No state injection or all-pattern bound claim.')
    return result


def build_loop_repeat_scenario(*, choice=17):
    """Wait for a normal phase-one looped receiver, then follow its own return."""
    result = build_scenario(choice=choice)
    for name, pc in (
        ('loop_ready_entry', 0x5841E), ('loop_dma_enable', 0x5843E),
        ('loop_phase_decremented', 0x58446), ('loop_repeat_selected', 0x5844E),
        ('loop_lc_write', 0x58456), ('loop_len_write', 0x58458),
        ('loop_repeat_installed', 0x5845E), ('loop_callback_return', 0x583EC),
    ):
        item = {'name': name, 'runtime_member_id': 'music-5',
            'breakpoint_stable_key': f's0:{pc-0x58000:08X}:instruction',
            'wait_seconds': 30,
            'capture': {'registers': ['d0', 'd1', 'a0', 'a1', 'a2', 'a3', 'a6', 'a7', 'sr'],
                'memory_reads': [{'base_register': r, 'offset': 0, 'size': n}
                                 for r, n in (('a2', 28), ('a3', 40), ('a7', 4))],
                'custom_registers': [off for channel in range(4)
                                     for off in (0xA0+channel*16, 0xA2+channel*16, 0xA4+channel*16)]
                                    + ['DMACONR', 'INTENAR', 'INTREQR']}}
        if name == 'loop_ready_entry':
            item.update(wait_seconds=90 if choice == 17 else 30, occurrences=32,
                max_frames=1800 if choice == 17 else 128, capture_first=True,
                until_memory={'base_register': 'a3', 'offset': 6, 'size': 2, 'expect_hex': '0001'})
        else:
            item['avoid_breakpoint_stable_keys'] = ['s0:0000041E:instruction']
            if name != 'loop_callback_return':
                item['avoid_breakpoint_stable_keys'].append('s0:000003EC:instruction')
        if name in ('loop_dma_enable', 'loop_lc_write', 'loop_len_write'):
            item['memory_access_watch'] = {'address': 0xDFF096 if name == 'loop_dma_enable'
                else {'base_register': 'a1', 'offset': 4 if name == 'loop_len_write' else 0},
                'length': 4 if name == 'loop_lc_write' else 2,
                'engine': 'cpu', 'access': 'write', 'wait_seconds': 10}
            item['access_writer_stable_key'] = item['breakpoint_stable_key']
        result['phases'].append(item)
    result.update(identifier='foft-original-music-five-loop-repeat',
        description='Normal bank-5 phase-one looped callback through DMA enable, repeat pointer/length installation and its own return. Receiver-relative bounded wait; no voice/phase injection or audible-output claim.')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--stage', choices=('load', 'voice', 'voice-dma', 'note-start', 'note-producer', 'loop-repeat'), default='load')
    args = parser.parse_args()
    scenario = {'load': build_scenario, 'voice': build_voice_scenario,
                'voice-dma': build_voice_dma_scenario,
                'note-start': build_note_start_scenario,
                'note-producer': build_note_producer_scenario,
                'loop-repeat': build_loop_repeat_scenario}[args.stage]()
    args.output.write_text(json.dumps(scenario, indent=2)+'\n')


if __name__ == '__main__':
    main()
