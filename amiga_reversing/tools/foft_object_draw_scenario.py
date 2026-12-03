"""Bounded original flight object producer, shared header and draw selection."""
from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path

from .foft_approach_scenario import build_scenario as approach_scenario

RASTER_TRACE_RANGES = [
    {'name': 'view_and_backup', 'address': 0xE816, 'length': 1024},
    {'name': 'draw_count', 'address': 0x4E726, 'length': 2},
    {'name': 'raster_code', 'address': 0x15E60, 'length': 0x230},
    {'name': 'plane_zero_slice', 'address': 0x70280, 'length': 4096},
]


def build_scenario(*, aligned=False, extra_pitch=0, observe_entry=False, capture_buffers=False,
                   trace_raster=False):
    if trace_raster and (observe_entry or not capture_buffers):
        raise ValueError('Raster trace requires buffer capture and its original JSR anchor, without an entry watch')
    if type(extra_pitch) is not int or not 0 <= extra_pitch <= 64 or extra_pitch and not aligned:
        raise ValueError('Extra pitch is a bounded 0..64 continuation of the normal alignment controls')
    result = approach_scenario()
    if extra_pitch:
        end = next(i for i, p in enumerate(result['phases']) if p['name'] == 'pitch_rest_64')
        result['phases'] = result['phases'][:end+1]
        names = {p['name'] for p in result['phases']}
        result['input_events'] = [e for e in result['input_events']
            if e['after_phase'] in names and e['release_after_phase'] in names]
        tap, rest = result['phases'][-2:]
        previous = rest['name']
        for index in range(extra_pitch):
            on, off = copy.deepcopy(tap), copy.deepcopy(rest)
            on['name'], off['name'] = f'object_pitch_tap_{index+1}', f'object_pitch_rest_{index+1}'
            result['phases'].extend([on, off])
            result['input_events'].append({'after_phase': previous, 'control': 'port1 up',
                                           'release_after_phase': on['name']})
            previous = off['name']
    if not aligned:
        result['phases'] = result['phases'][:8]
        result['input_events'] = result['input_events'][:3]
    counts = [{'address': address, 'size': 2} for address in (0x4F218, 0x2F094, 0x4E726)]
    full_views = [{'address': 0xE816+i, 'size': 64} for i in range(0, 768, 64)]
    regs = [*(f'd{i}' for i in range(8)), *(f'a{i}' for i in range(8)), 'sr']
    def read(register, size, offset=0):
        return {'base_register': register, 'offset': offset, 'size': size}
    def phase(name, pc, reads, avoid=()):
        p = {'name': name, 'breakpoint_stable_key': f's0:{pc-0x800:08X}:instruction',
             'wait_seconds': 30, 'max_frames': 128,
             'capture': {'registers': list(regs), 'memory_reads': reads}}
        if avoid:
            p['avoid_breakpoint_stable_keys'] = [f's0:{a-0x800:08X}:instruction' for a in avoid]
        result['phases'].append(p)
        return p
    phase('object_warmup_entry', 0x2A662, [*counts, read('a7', 4)])
    phase('object_warmup_return', 0x2AA2C, [*counts, read('a7', 4)], (0x2A662,))
    phase('object_builder_entry', 0x2A662, [*counts, read('a7', 4)])
    def row_reads():
        return [*counts, read('a0', 20), read('a1', 12), read('a2', 10), read('a4', 20), read('a7', 42)]
    phase('object_pointer_copy', 0x2A71A, row_reads(), (0x2AA28,))
    phase('object_model_reload', 0x2A720, row_reads(), (0x2AA28, 0x2A662))
    phase('object_model_loaded', 0x2A724, [*row_reads(), read('a3', 6, -6)], (0x2AA28,))
    for name, pc, offset in (('object_header_word0', 0x2A72A, 0),
            ('object_header_word1', 0x2A72E, -2), ('object_header_word2', 0x2A732, -4)):
        p = phase(name, pc, [*row_reads(), read('a3', 6, offset)], (0x2AA28, 0x2A662))
        p['memory_access_watch'] = {'address': {'base_register': 'a3', 'offset': 0},
            'engine': 'cpu', 'access': 'write', 'length': 2, 'wait_seconds': 10}
        p['access_writer_stable_key'] = p['breakpoint_stable_key']
    phase('object_header_written', 0x2A736, [*row_reads(), read('a3', 6, -4)], (0x2AA28,))
    phase('object_builder_return', 0x2AA2C, [*full_views, *counts, read('a7', 4)], (0x2A662,))
    phase('object_draw_input', 0xE6E8, [*full_views, *counts, read('a7', 4)], (0x2A662,))
    phase('object_backup_complete', 0xE706, [*counts, read('a7', 4),
        *[{'address': base+i, 'size': 64} for base in (0xE816, 0xEB16) for i in range(0, 256, 64)]], (0x2A662,))
    phase('object_selected_row', 0xE7B2, [*full_views, read('a0', 12), read('a7', 4),
        {'address': 0x4E726, 'size': 2}], (0x2A662, 0xE814))
    def draw_reads():
        return [*counts, read('a0', 12), read('a1', 6, -6), read('a1', 64), read('a7', 64)]
    def buffer_reads():
        return [{'address': base+i, 'size': 64}
                for base in (0xE816, 0xEB16) for i in range(0, 256, 64)] if capture_buffers else []
    phase('object_callback_loaded', 0xE7B6, draw_reads(), (0x2A662, 0xE814))
    call = phase('object_callback_call', 0xE80E, [*draw_reads(), *buffer_reads()], (0x2A662, 0xE804, 0xE810))
    if observe_entry:
        # Observe the low return-PC WORD written by the original JSR. The
        # resulting paused PC can be raw; no entry breakpoint/seed is invented.
        call['memory_access_watch'] = {'address': {'base_register': 'a7', 'offset': -2},
            'engine': 'cpu', 'access': 'write', 'length': 2, 'wait_seconds': 10}
        call['access_writer_stable_key'] = call['breakpoint_stable_key']
    if trace_raster:
        # The preceding producer/selection phases retain their visit guards.
        # This interval intentionally crosses the ordinary return and following
        # execution; return/rejection guards would stop the requested profile.
        call.pop('avoid_breakpoint_stable_keys')
        call['capture']['memory_reads'].append({'address': 0x16E2, 'size': 4})
        call['chip_bus_trace'] = {'frames': 4, 'wait_seconds': 30,
            'ranges': copy.deepcopy(RASTER_TRACE_RANGES), 'retired_coverage': True}
    else:
        phase('object_callback_return', 0xE810, [*draw_reads(), *buffer_reads()], (0x2A662, 0xE6E8))
    result.update(identifier='foft-original-object-header-draw',
        description='Normal flight object pass through callback copy/reload, three shared orientation WORD stores, packed selection and the same near draw call/return. Bounded guards, no forced row or guest state.')
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--aligned', action='store_true')
    p.add_argument('--extra-pitch', type=int, default=0)
    p.add_argument('--observe-entry', action='store_true')
    p.add_argument('--capture-buffers', action='store_true')
    p.add_argument('--trace-raster', action='store_true')
    args = p.parse_args()
    args.output.write_text(json.dumps(build_scenario(aligned=args.aligned, extra_pitch=args.extra_pitch,
        observe_entry=args.observe_entry, capture_buffers=args.capture_buffers,
        trace_raster=args.trace_raster), indent=2)+'\n')


if __name__ == '__main__':
    main()
