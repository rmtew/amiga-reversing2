"""Normal object face operands, generated span table, and a later tail window."""
from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path

from .foft_object_draw_scenario import build_scenario as object_scenario

FACE_WINDOWS = [
    {'name': 'faces', 'address': 0x26FCE, 'length': 120},
    {'name': 'spans', 'address': 0x186F4, 'length': 2560},
    {'name': 'view_and_backup', 'address': 0xE816, 'length': 1024},
    {'name': 'draw_count', 'address': 0x4E726, 'length': 2},
]
TAIL_WINDOWS = [
    {'name': 'view_and_backup', 'address': 0xE816, 'length': 1024},
    {'name': 'draw_count', 'address': 0x4E726, 'length': 2},
    {'name': 'spans', 'address': 0x186F4, 'length': 2560},
    {'name': 'bank_code', 'address': 0xB430, 'length': 64},
]


def build_scenario(*, tail=False, writer=False):
    if writer and not tail:
        raise ValueError("Writer observation requires the natural tail route")
    r = object_scenario(aligned=True, extra_pitch=64, observe_entry=True, capture_buffers=True)
    returned = r['phases'].pop()
    registers = list(returned['capture']['registers'])
    key = lambda pc: f's0:{pc-0x800:08X}:instruction'
    capture = {'registers': registers, 'memory_reads': [
        {'base_register': 'a0', 'offset': 0, 'size': 64},
        {'base_register': 'a0', 'offset': 64, 'size': 56},
        {'address': 0x15BD0, 'size': 64}, {'address': 0x15C10, 'size': 56},
        {'address': 0x1912E, 'size': 64}, {'address': 0xE810, 'size': 6},
        {'address': 0x16E2, 'size': 4}, {'address': 0x4E726, 'size': 2},
        {'base_register': 'a7', 'offset': 0, 'size': 64}]}
    face = {'name': 'face_span_input', 'breakpoint_stable_key': key(0x19824),
        'wait_seconds': 30, 'max_frames': 8, 'capture': capture,
        'source_window_hashes': copy.deepcopy(FACE_WINDOWS)}
    if tail:
        face['avoid_breakpoint_stable_keys'] = [key(0xE810), key(0x2A662)]
    else:
        face['chip_bus_trace'] = {'frames': 4, 'wait_seconds': 30,
            'ranges': copy.deepcopy(FACE_WINDOWS), 'retired_coverage': True}
    r['phases'].append(face)
    if tail:
        r['phases'].append(returned)
        reads = [{'address': a, 'size': n} for a, n in
                 [(0x16E2, 4), (0x4E726, 2), (0xB430, 64)]] + [
                     {'address': base+i, 'size': 64}
                     for base in (0xE816, 0xEB16) for i in range(0, 256, 64)]
        cap = {'registers': registers, 'memory_reads': reads}
        r['phases'].append({'name': 'face_following_bank_flip',
            'breakpoint_stable_key': key(0xB430), 'wait_seconds': 30, 'max_frames': 8,
            'capture': copy.deepcopy(cap), 'memory_access_watch': {
                'address': 0x16E2, 'length': 4, 'engine': 'cpu', 'access': 'write', 'wait_seconds': 10},
            'access_writer_stable_key': key(0xB430)})
        r['phases'].append({'name': 'face_tail_interval',
            'breakpoint_stable_key': key(0xB43A), 'wait_seconds': 30, 'max_frames': 8,
            'capture': copy.deepcopy(cap), 'chip_bus_trace': {'frames': 4, 'wait_seconds': 30,
                'ranges': copy.deepcopy(TAIL_WINDOWS), 'retired_coverage': True}})
    if writer:
        phase = r['phases'][-1]
        phase['name'] = 'face_next_view_write'
        phase.pop('chip_bus_trace')
        phase['memory_access_watch'] = {
            'address': 0xE816, 'length': 1024, 'engine': 'cpu',
            'access': 'write', 'wait_seconds': 10}
    r.update(identifier='foft-original-face-span-tail' if tail else 'foft-original-face-span',
        description='Natural shared model face reader, bounded source-window hashes and slot profile. Tail variant continues through the ordinary return and attributed bank flip. No guest injection.')
    return r


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--tail', action='store_true')
    p.add_argument('--writer', action='store_true')
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args();a.output.write_text(json.dumps(build_scenario(tail=a.tail, writer=a.writer), indent=2)+'\n')


if __name__ == '__main__':
    main()
