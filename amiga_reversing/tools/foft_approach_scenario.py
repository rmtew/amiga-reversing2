"""Generate bounded FoFT normal-control approach and scenery scenarios.

This authors an ordinary canonical scenario; it does not launch a debugger,
inject guest state, or certify atmospheric entry. Run the emitted JSON through
copperline_session --original-media-prefix foft with the pinned original inputs.
"""
from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path


def _read(address, size, **expectation):
    return {'address': address, 'size': size, **expectation}


def build_scenario():
    """Reproduce the settled alignment prefix measured in natural trial 02."""
    motion = [_read(a, n) for a, n in (
        (0xC1FE, 2), (0xC206, 6), (0xB41A, 6), (0x4F2F8, 6),
        (0x14DE6, 6), (0x4E332, 2))]
    navigation = [*motion, _read(0x106F6, 1), _read(0xC20C, 2), _read(0xF5B6, 6)]
    mode = [_read(0x4E37C, 4), _read(0x4E2C0, 2), _read(0x49AD2, 2)]

    def phase(name, pc=0xAA0, reads=(), *, visits=None, seconds=120):
        result = {'name': name,
            'breakpoint_stable_key': f's0:{pc-0x800:08X}:instruction',
            'wait_seconds': seconds, 'capture': {'memory_reads': list(reads)}}
        if visits is not None:
            result['occurrences'] = visits
        return result

    phases = [
        {'name': 'original_boot', 'observable': 'original_media_handoff'},
        # Keep the original title recipe's source keys and normal English input.
        {'name': 'keyboard_wait', 'breakpoint_stable_key': 's0:00000174:instruction', 'wait_seconds': 120},
        {'name': 'english_selected', 'breakpoint_stable_key': 's0:00000182:instruction', 'wait_seconds': 30},
        phase('main_frame', reads=[_read(0x10F8E, 1, expect_hex='ff')]),
        phase('space_title_exit', 0x2BCAC),
        phase('after_title_frame', reads=mode),
        phase('panel_departure', 0x6CE0, mode),
        phase('after_panel_frame', reads=[*mode, *motion]),
    ]
    for item in phases[4:8]:
        item['capture']['registers'] = []
    events = [
        {'after_phase': 'keyboard_wait', 'control': 'key 1', 'release_after_phase': 'english_selected'},
        {'after_phase': 'main_frame', 'control': 'key 64', 'release_after_phase': 'space_title_exit'},
        {'after_phase': 'after_title_frame', 'control': 'key 65', 'release_after_phase': 'panel_departure'},
    ]

    def pulses(previous, count, control, on_prefix, off_prefix, reads, *, visits=1, seconds=120):
        for index in range(1, count+1):
            on, off = f'{on_prefix}_{index}', f'{off_prefix}_{index}'
            phases.extend([phase(on, reads=reads, visits=visits if visits != 1 else None, seconds=seconds),
                           phase(off, reads=reads, visits=visits if visits != 1 else None, seconds=seconds)])
            events.append({'after_phase': previous, 'control': control, 'release_after_phase': on})
            previous = off

    # A neutral frame between taps clears the original held-input ramp.
    pulses('after_panel_frame', 20, 'key 100', 'alt_tap', 'alt_neutral', motion, seconds=30)
    phases.append(phase('stationary', reads=[_read(0xC1FE, 2, expect_hex='0000'), *motion[1:]], seconds=30))
    # Measured resting headings advance monotonically to a forward diamond.
    pulses('stationary', 64, 'port1 up', 'pitch_tap', 'pitch_rest', navigation, visits=3)
    aligned = [_read(0xC20A, 2, expect_hex='0000'),
               _read(0xB41E, 2, expect_hex='00dd'),
               _read(0x4F2FC, 2, expect_hex='0000', expect_mask_hex='8000')]
    phases.append(phase('settled_forward_alignment', reads=[*aligned, *navigation]))
    pulses('settled_forward_alignment', 10, 'key 99', 'ctrl_tap', 'ctrl_rest', navigation)
    phases.append(phase('approach_speed_checked',
        reads=[_read(0xC1FE, 2, expect_hex='000a'), *aligned, *navigation]))
    return {'schema_version': 1, 'identifier': 'foft-original-flight-alignment',
        'target_id': 'amiga_raw_foft', 'analysis_member_id': 'main',
        'original_media_prefix': 'foft',
        'description': 'Measured original controls: launch, stop, settle the forward diamond and accelerate to 10. No J, atmospheric-entry or scenery claim.',
        'phases': phases, 'input_events': events}


def build_scenery_scenario():
    """Use the measured 63-tap resting heading and a bounded scenery probe."""
    result = build_scenario()
    phases, events = result['phases'], result['input_events']
    index = next(i for i, p in enumerate(phases) if p['name'] == 'settled_forward_alignment')
    tap = copy.deepcopy(phases[index-2])
    del phases[index-2:index]
    names = {p['name'] for p in phases}
    events[:] = [e for e in events if e['after_phase'] in names and e['release_after_phase'] in names]
    navigation = [_read(a, n) for a, n in (
        (0xC1FE, 2), (0xC206, 6), (0xB41A, 6), (0x4F2F8, 6),
        (0x14DE6, 6), (0xF5B6, 6), (0xD2DA, 2), (0x4E37C, 4),
        (0x2BBD2, 2), (0x2F7DA, 2), (0x4F312, 2))]
    phases.append({'name': 'natural_approach_pending',
        'breakpoint_stable_key': 's0:000002A0:instruction', 'wait_seconds': 120,
        'occurrences': 128, 'max_frames': 1024, 'capture_first': True,
        'until_memory': _read(0xB41A, 2, expect_hex='ff00', expect_mask_hex='ff00'),
        'avoid_breakpoint_stable_keys': ['s0:00046AEE:instruction', 's0:0002E8D0:instruction'],
        'capture': {'memory_reads': [*navigation,
            _read(0xB41E, 2, expect_hex='00dd'),
            _read(0x4F2FC, 2, expect_hex='0000', expect_mask_hex='8000')]}})
    events.append({'after_phase': 'approach_speed_checked', 'control': 'key 38',
                   'release_after_phase': 'natural_approach_pending'})
    normal_navigation = copy.deepcopy(tap['capture']['memory_reads'])
    for name, pc in [('hartley_entry', 0x472EE), ('first_scenery_row', 0x4ADC2)]:
        phases.append({'name': name, 'breakpoint_stable_key': f's0:{pc-0x800:08X}:instruction',
            'wait_seconds': 120, 'capture': {'memory_reads': normal_navigation}})
    spans = [_read(base+offset, 64) for base in (0xE816, 0xEB16)
             for offset in (0, 64, 128, 192)]
    registers = ['d0', 'd1', 'd2', 'd7', 'a0', 'a1', 'a7']
    for name, pc, count in [
        ('scenery_depth_call', 0x4AEAC, _read(0x4E726, 2, expect_hex='0000', expect_mask_hex='fff0')),
        ('scenery_depth_return', 0x4AEB2, _read(0x4E726, 2))]:
        item = {'name': name, 'breakpoint_stable_key': f's0:{pc-0x800:08X}:instruction',
            'wait_seconds': 120, 'capture': {'registers': registers, 'memory_reads': [count, *spans]}}
        if name == 'scenery_depth_call':
            # Observe any naturally occurring multirow count, not a supplied
            # count. Keep the independent capture and copy-extent check.
            item.update(occurrences=128, max_frames=2048, capture_first=True,
                until_memory=_read(0x4E726, 2, expect_unsigned_range=[2, 15]))
        phases.append(item)
    for name, pc in [('first_probe_loaded', 0x4AECE), ('first_probe_missed', 0x4AF5A),
                     ('first_probe_advanced', 0x4AF5E), ('second_probe_loaded', 0x4AECE)]:
        phases.append({'name': name, 'breakpoint_stable_key': f's0:{pc-0x800:08X}:instruction',
            'wait_seconds': 30, 'avoid_breakpoint_stable_keys': ['s0:0004A762:instruction'],
            'capture': {'registers': ['d0', 'd1', 'd2', 'd7', 'a0', 'a7'],
                'memory_reads': [{'base_register': 'a0', 'offset': 0, 'size': 12}, _read(0x4E726, 2)]}})
    result.update(identifier='foft-original-hartley-scenery',
        description='Normal drift-corrected approach and bounded scenery probe. Gates stop on loss, changed heading or early scanner exit; no guest-state injection.')
    return result


def build_cull_counts_scenario():
    """Pair sixteen natural descriptor builds with their immediate cull returns.

    A2 has consumed sixteen WORDs at the pre-call stop. Its preceding 32
    bytes are therefore the actual descriptor row, not an inferred table
    address. Check that address against the captured cursor when interpreting
    the receipt. These observations do not capture the downstream scanner.
    """
    result = build_scenery_scenario()
    phases = result['phases']
    index = next(i for i, p in enumerate(phases) if p['name'] == 'first_scenery_row')
    del phases[index+1:]
    names = {p['name'] for p in phases}
    result['input_events'] = [e for e in result['input_events']
        if e['after_phase'] in names and e['release_after_phase'] in names]
    common = [_read(a, n) for a, n in (
        (0x4BC00, 4), (0x49458, 2), (0x495B8, 2), (0x25A4E, 6))]
    views = [_read(0xE816+offset, 64) for offset in (0, 64, 128, 192)]
    for index in range(1, 17):
        for prefix, key, seconds, reads in (
            ('pre', 's0:0004A69A:instruction', 15,
             [{'base_register': 'a2', 'offset': -32, 'size': 32}, *common, *views]),
            ('post', 's0:0004A6AC:instruction', 5,
             [_read(0x4E726, 2), *common, *views]),
        ):
            phase = {'name': f'{prefix}_cull_{index}',
                'breakpoint_stable_key': key, 'wait_seconds': seconds,
                'capture': {'registers': ['d6', 'd7', 'a0', 'a1', 'a2', 'a7'],
                            'memory_reads': reads}}
            if prefix == 'post':
                # A caller exit cannot silently pair this pre-call with a
                # different invocation. Check cursor and SP continuity too.
                phase['avoid_breakpoint_stable_keys'] = ['s0:0004A762:instruction']
            phases.append(phase)
    result.update(identifier='foft-original-hartley-cull-counts',
        description='Normal verified Hartley route; pair raw descriptor/nonzero count before cull with post-cull count on sixteen natural calls.')
    return result


def build_lateral_scenery_scenario():
    """Move the sparse initial window with original, bounded joystick input."""
    result = build_scenery_scenario()
    phases = result['phases']
    index = next(i for i, p in enumerate(phases) if p['name'] == 'first_scenery_row')
    reads = [_read(a, n) for a, n in (
        (0x25A4E, 6), (0x49458, 2), (0x495B8, 2), (0x4E2B2, 4), (0x4E2B8, 2))]
    phases.insert(index+1, {'name': 'normal_lateral_heading',
        'breakpoint_stable_key': 's0:00046C4C:instruction', 'wait_seconds': 120,
        'occurrences': 4, 'capture_first': True, 'capture': {'memory_reads': reads}})
    result['input_events'].append({'after_phase': 'first_scenery_row',
        'control': 'port1 left', 'release_after_phase': 'normal_lateral_heading'})
    for phase in phases:
        if phase['name'] == 'scenery_depth_call':
            phase.update(occurrences=256, max_frames=3600)
        if phase['name'] in ('scenery_depth_call', 'scenery_depth_return'):
            phase['capture']['memory_reads'].extend(reads)
    result.update(identifier='foft-original-hartley-lateral-scenery',
        description='Normal Hartley approach, four naturally reached control iterations with lateral joystick, then bounded multirow scenery and downstream scanner search.')
    return result


def build_scenery_callback_scenario():
    """Observe the measured Variant0 entry/return without forcing a target.

    The LONG range filters a proven row field, not code admission. The next
    accepted entry is conditional on this measured route: return guards stop
    a different target rather than redirecting execution to Variant0.
    """
    result = build_lateral_scenery_scenario()
    phases = result['phases']
    spans = [_read(base+offset, 64) for base in (0xE816, 0xEB16)
             for offset in (0, 64, 128, 192)]
    frame = [{'base_register': 'a7', 'offset': 0, 'size': 64},
             {'base_register': 'a7', 'offset': 64, 'size': 8}]
    common = [_read(0x4E726, 2), *spans, *frame,
              _read(0x25A4E, 6), _read(0x49458, 2), _read(0x4A002, 36)]
    registers = ['d6', 'd7', 'a0', 'a1', 'a6', 'a7']
    phases.append({'name': 'normal_descent_heading',
        'breakpoint_stable_key': 's0:00046C4C:instruction', 'wait_seconds': 120,
        'capture': {'memory_reads': [_read(0x25A4E, 6), _read(0x49458, 2), _read(0x495B8, 2)]}})
    result['input_events'].append({'after_phase': 'second_probe_loaded',
        'control': 'port1 up', 'release_after_phase': 'normal_descent_heading'})
    phases.append({'name': 'scenery_near_call',
        'breakpoint_stable_key': 's0:0000E00E:instruction', 'wait_seconds': 120,
        'occurrences': 256, 'max_frames': 3600, 'capture_first': True,
        'until_memory': _read(0xE81C, 4, expect_unsigned_range=[0x274F4, 0x29318]),
        'capture': {'registers': registers, 'memory_reads': [*common,
            {'base_register': 'a0', 'offset': 0, 'size': 12},
            {'base_register': 'a1', 'offset': 0, 'size': 64}]},
        'avoid_breakpoint_stable_keys': ['s0:000492D4:instruction',
            's0:00049436:instruction', 's0:0004D8B0:instruction']})
    phases.append({'name': 'scenery_variant0_entry',
        'breakpoint_stable_key': 's0:00027BFC:instruction', 'wait_seconds': 30,
        'avoid_breakpoint_stable_keys': ['s0:0000E010:instruction',
            's0:0004A6B2:instruction', 's0:0004A762:instruction'],
        'capture': {'registers': registers, 'memory_reads': [_read(0x4E726, 2),
            {'base_register': 'a7', 'offset': 0, 'size': 4},
            {'base_register': 'a7', 'offset': 4, 'size': 64},
            {'base_register': 'a7', 'offset': 68, 'size': 8},
            *[_read(0xEB16+offset, 64) for offset in (0, 64, 128, 192)]]}})
    phases.append({'name': 'scenery_near_return',
        'breakpoint_stable_key': 's0:0000E010:instruction', 'wait_seconds': 30,
        'avoid_breakpoint_stable_keys': ['s0:0004A6B2:instruction', 's0:0004A762:instruction'],
        'capture': {'registers': registers, 'memory_reads': common}})
    phases.append({'name': 'scenery_lifetime_depth_return',
        'breakpoint_stable_key': 's0:0004A6B2:instruction', 'wait_seconds': 30,
        'avoid_breakpoint_stable_keys': ['s0:0004A762:instruction'],
        'capture': {'registers': registers,
            'memory_reads': [_read(0x4E726, 2), *spans, _read(0x25A4E, 6), _read(0x49458, 2)]}})
    result.update(identifier='foft-original-scenery-variant0-lifetime',
        description='Natural original approach, lateral route and one pitch-up iteration; bind a scenery JSR(A1), recognized Variant0 entry, natural return and enclosing singleton tail return. No forced entry or target.')
    return result


def build_levelled_scenery_scenario():
    """Level by ordinary input and observe a multi-row call and actual restore.

    Pitch zero is observed after the original IRQ decrement, never written.
    The measured Variant3 entry is conditional; return/exit guards refuse a
    different path. The later reload/init/cursor captures establish actual M
    independently of the current count sampled at the callback.
    """
    result = build_scenery_callback_scenario()
    phases = result['phases']

    def key(pc):
        return f's0:{pc-0x800:08X}:instruction'

    def relative(register, offset, size):
        return {'base_register': register, 'offset': offset, 'size': size}

    exits = [key(pc) for pc in (0x49AD4, 0x49C36, 0x4E0B0)]
    state = [_read(a, n) for a, n in (
        (0x25A4E, 6), (0x49458, 2), (0x4E2AA, 26), (0x4E0AC, 4),
        (0x495B8, 2), (0x49748, 2), (0x2F7DA, 2))]

    def phase(name, pc, reads, **options):
        return {'name': name, 'breakpoint_stable_key': key(pc),
            'wait_seconds': 120, 'avoid_breakpoint_stable_keys': exits,
            'capture': {'registers': ['d7', 'a0', 'a1', 'a7'], 'memory_reads': reads},
            **options}

    phases.append(phase('descent_level_region', 0x4744C, state,
        occurrences=256, max_frames=2048, capture_first=True,
        until_memory=_read(0x49458, 2, expect_unsigned_range=[(-3200)&65535, (-3000)&65535])))
    phases.append(phase('pitch_zero_after_down_irq', 0x10992,
        [*state, relative('a0', -4, 2)], occurrences=16, max_frames=64,
        capture_first=True, until_memory=_read(0x25A50, 2, expect_hex='0000')))
    result['input_events'].append({'after_phase': 'descent_level_region',
        'control': 'port1 down', 'release_after_phase': 'pitch_zero_after_down_irq'})
    phases.append(phase('level_settled', 0x4744C,
        [*state, _read(0x25A50, 2, expect_hex='0000')], occurrences=2, capture_first=True))
    phases.append(phase('level_stable', 0x4744C,
        [*state, _read(0x25A50, 2, expect_hex='0000'), _read(0x4E2AC, 2, expect_hex='0000')],
        occurrences=2, capture_first=True))
    backup = [_read(0xEB16+offset, 64) for offset in (0, 64, 128, 192)]
    views = [_read(0xE816+offset, 64) for offset in (0, 64, 128, 192)]
    call_reads = [_read(0x4E726, 2), _read(0xE816, 64), *backup,
        relative('a7', 0, 64), relative('a7', 64, 8), _read(0x25A4E, 6),
        _read(0x49458, 2), _read(0x4E2AA, 26), _read(0x4E0AC, 4),
        _read(0x49748, 2), _read(0x2F7DA, 2), relative('a1', 0, 64)]
    phases.append(phase('level_multirow_call', 0xE80E, call_reads,
        occurrences=512, max_frames=3600, capture_first=True,
        until_memory=_read(0x4E726, 2, expect_unsigned_range=[2, 15])))
    phases[-1]['capture']['registers'] = ['d6', 'd7', 'a0', 'a1', 'a6', 'a7']
    phases.append({'name': 'level_variant3_entry',
        'breakpoint_stable_key': 's0:00027880:instruction', 'wait_seconds': 30,
        'avoid_breakpoint_stable_keys': ['s0:0000E010:instruction',
            's0:0004A6B2:instruction', 's0:0004A762:instruction'],
        'capture': {'registers': ['d7', 'a0', 'a1', 'a7'], 'memory_reads': [
            _read(0x4E726, 2), relative('a7', 0, 4), relative('a7', 4, 64),
            relative('a7', 68, 8), *backup, _read(0x25A4E, 6),
            _read(0x49458, 2), _read(0x4E2AA, 26), _read(0x4E0AC, 4)]}})
    phases.append(phase('level_multirow_return', 0xE810, call_reads[:-1]))
    phases[-1].update(wait_seconds=30,
        avoid_breakpoint_stable_keys=[key(0x4AEB2), key(0x4AF62)])
    restore_reads = [_read(0x4E726, 2, expect_unsigned_range=[1, 15]),
        *views, *backup, _read(0x25A4E, 6), _read(0x49458, 2),
        _read(0x4E2AA, 26), _read(0x4E0AC, 4), _read(0x49748, 2),
        _read(0x2F7DA, 2), relative('a7', 0, 4)]
    for name, pc in [('level_restore_count_reload', 0xE778),
                     ('level_restore_copy_init', 0xE780),
                     ('level_restore_complete', 0xE78C),
                     ('level_multirow_enclosing_return', 0x4AEB2)]:
        phases.append(phase(name, pc, restore_reads))
        phases[-1].update(wait_seconds=30, avoid_breakpoint_stable_keys=[key(0x4AF62)])
        if pc != 0x4AEB2:
            phases[-1]['avoid_breakpoint_stable_keys'].append(key(0x4AEB2))
    result.update(identifier='foft-original-levelled-variant3-entry',
        description='Normal level-off and multirow scenery call, accepted Variant3 entry, natural return, actual restore reload/init/copy-end and enclosing return; no forced state or entry.')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--stage', choices=['alignment', 'scenery', 'cull-counts',
        'lateral-scenery', 'scenery-callback', 'levelled-scenery'], default='alignment')
    args = parser.parse_args()
    # Do not silently replace an existing evidence recipe.
    with args.output.open('x') as output:
        builder = {'alignment': build_scenario, 'scenery': build_scenery_scenario,
                   'cull-counts': build_cull_counts_scenario,
                   'lateral-scenery': build_lateral_scenery_scenario,
                   'scenery-callback': build_scenery_callback_scenario,
                   'levelled-scenery': build_levelled_scenery_scenario}[args.stage]
        output.write(json.dumps(builder(), indent=2)+'\n')


if __name__ == '__main__':
    main()
