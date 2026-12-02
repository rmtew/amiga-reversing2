"""Generate the measured FoFT normal-control flight-alignment scenario.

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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--stage', choices=['alignment', 'scenery'], default='alignment')
    args = parser.parse_args()
    # Do not silently replace an existing evidence recipe.
    with args.output.open('x') as output:
        builder = build_scenario if args.stage == 'alignment' else build_scenery_scenario
        output.write(json.dumps(builder(), indent=2)+'\n')


if __name__ == '__main__':
    main()
