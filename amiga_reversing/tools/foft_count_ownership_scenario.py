"""Reproduce the natural scenery count store, restore and bounded bus interval.

Author only; execute through copperline_session with --original-media-prefix
foft, the pinned original inputs and a fresh private state directory.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .foft_approach_scenario import build_levelled_scenery_scenario


def build_count_ownership_scenario():
    result = build_levelled_scenery_scenario()

    def key(pc):
        return f's0:{pc-0x800:08X}:instruction'

    reads = [{'address': address, 'size': size} for address, size in (
        (0x4E726, 2), (0xE816, 64), (0xEB16, 64), (0x25A4E, 6), (0x49458, 2))]
    reads.append({'base_register': 'a7', 'offset': 0, 'size': 4})
    exits = [key(pc) for pc in (0x49AD4, 0x49C36, 0x4E0B0)]
    for name, pc in (
        ('next_count_store', 0x4AEA6), ('next_depth_input', 0xE6E8),
        ('next_snapshot_complete', 0xE706),
        ('next_restore_reload', 0xE778), ('next_restore_init', 0xE780),
        ('next_restore_done', 0xE78C), ('next_enclosing_return', 0x4AEB2),
    ):
        phase = {'name': name, 'breakpoint_stable_key': key(pc), 'wait_seconds': 30,
            'capture': {'registers': ['d6', 'd7', 'a0', 'a1', 'a7'], 'memory_reads': reads},
            'avoid_breakpoint_stable_keys': list(exits)}
        if pc in (0xE706, 0xE778, 0xE780, 0xE78C):
            phase['avoid_breakpoint_stable_keys'].append(key(0x4AEB2))
            phase['avoid_breakpoint_stable_keys'].append(key(0x4AF62))
        if name == 'next_count_store':
            phase['memory_access_watch'] = {'address': 0x4E726, 'length': 2,
                'access': 'write', 'engine': 'cpu', 'wait_seconds': 10}
        if name == 'next_depth_input':
            # Qualify a later natural multi-row invocation. The first watched
            # store may belong to another row; preserve both observations.
            phase.update(occurrences=128, max_frames=512, capture_first=True,
                until_memory={'address': 0x4E726, 'size': 2,
                              'expect_unsigned_range': [2, 15]})
        if name == 'next_enclosing_return':
            phase['chip_bus_trace'] = {'frames': 4, 'wait_seconds': 10, 'ranges': [
                {'name': label, 'address': address, 'length': length}
                for label, address, length in (
                    ('count', 0x4E726, 2), ('view_prefix', 0xE816, 256),
                    ('backup_prefix', 0xEB16, 256), ('custom', 0xDFF000, 512))]}
        result['phases'].append(phase)
    result.update(identifier='foft-original-scenery-count-ownership',
        description='Natural levelled Variant3 prefix; observe the next original count write, qualify a subsequent multirow helper input, snapshot and restore, then a bounded four-frame bus interval. No guest injection.')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    with args.output.open('x') as output:
        output.write(json.dumps(build_count_ownership_scenario(), indent=2)+'\n')


if __name__ == '__main__':
    main()
