"""Bounded normal HELP/Space/music-choice replay; no guest state injection."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from .foft_approach_scenario import build_scenario as approach_scenario


def build_scenario():
    result = approach_scenario()
    result['phases'] = result['phases'][:8]
    result['input_events'] = result['input_events'][:3]

    def read(address, size, **expect):
        return {'address': address, 'size': size, **expect}

    def phase(name, pc, reads=()):
        return {'name': name, 'breakpoint_stable_key': f's0:{pc-0x800:08X}:instruction',
            'wait_seconds': 120, 'capture': {'registers': ['d0', 'd1', 'a0', 'a1', 'a3'],
                                           'memory_reads': list(reads)}}

    selection = read(0x46DDA, 2, expect_hex='0009')
    work = read(0x46DCA, 16)
    goal = phase('choice_nine', 0x46F50, [read(0x46DDA, 2)])
    goal.update(occurrences=128, max_frames=512,
                until_memory={'address': 0x46DDA, 'size': 2, 'expect_hex': '0009'})
    result['phases'].extend([
        phase('music_menu_entry', 0x46DDC),
        phase('disc_prompt_wait', 0x46E2A),
        phase('music_choices', 0x46EE6),
        phase('menu_neutral', 0x46F50),
        goal,
        phase('choice_settled', 0x46F50, [selection]),
        phase('load_selected_resource', 0x46F7A,
              [selection, read(0x46FEA, 2, expect_hex='0001')]),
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
            ('menu_neutral', 'choice_nine', 'key 77'),
            ('choice_settled', 'load_selected_resource', 'key 68'))])
    result.update(identifier='foft-original-music-five-load',
        description='Cold normal HELP/Space/down-to-choice-9/Return; compare the complete canonical replacement bank before initialization, then follow accepted replacement start/tick code and IRQ return. No audible playback claim.')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.write_text(json.dumps(build_scenario(), indent=2)+'\n')


if __name__ == '__main__':
    main()
