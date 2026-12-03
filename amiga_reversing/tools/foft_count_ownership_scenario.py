"""Author natural scenery count, restore and frame-presentation observations.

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


def build_presentation_scenario():
    result = build_count_ownership_scenario()

    def key(pc):
        return f's0:{pc-0x800:08X}:instruction'

    # The copied/template list has a proven 76-byte form. Preserve that extent
    # with legal 64+12 reads; do not raise the per-read capture limit.
    reads = [{'address': address, 'size': size} for address, size in (
        (0x16E2, 6), (0x4E726, 2), (0x49AD2, 2), (0x102F0, 2),
        (0x25A4E, 6), (0x49458, 2), (0x6C, 4),
        (0x6F000, 64), (0x6F040, 12), (0x10C2A, 64), (0x10C6A, 12))]
    reads.append({'base_register': 'a7', 'offset': 0, 'size': 12})
    exits = [key(pc) for pc in (0x49AD4, 0x49C36, 0x4E0B0)]
    for name, pc in (
        ('present_wait_entry', 0xB422), ('present_irq_wait', 0xB428),
        ('present_bank_switch', 0xB430), ('present_next_iteration', 0x4744C),
    ):
        phase = {'name': name, 'breakpoint_stable_key': key(pc), 'wait_seconds': 60,
            'avoid_breakpoint_stable_keys': exits,
            'capture': {'registers': ['d0', 'd7', 'a0', 'a1', 'a7'], 'memory_reads': reads}}
        if name in ('present_wait_entry', 'present_irq_wait'):
            phase['memory_access_watch'] = {'address': 0x16E6, 'length': 2,
                'access': 'write', 'engine': 'cpu', 'wait_seconds': 10}
            phase['access_writer_stable_key'] = key(0xB422 if name == 'present_wait_entry' else 0x10A94)
        if name == 'present_bank_switch':
            phase['chip_bus_trace'] = {'frames': 4, 'wait_seconds': 10, 'ranges': [
                {'name': label, 'address': address, 'length': length}
                for label, address, length in (
                    ('draw_bank_wait', 0x16E2, 6), ('copper_copy', 0x6F000, 76),
                    ('copper_template', 0x10C2A, 76), ('custom', 0xDFF000, 512))]}
        result['phases'].append(phase)
    result.update(identifier='foft-original-scenery-frame-presentation',
        description='Natural levelled scenery/count prefix, next ordinary Hartley presentation wait set, IRQ clear, bank switch and bounded bus handoff; no guest injection.')
    return result


def build_return_scanner_scenario():
    """Follow the actual Variant3 return; a miss is observed, never imposed."""
    result = build_levelled_scenery_scenario()

    def key(pc):
        return f's0:{pc-0x800:08X}:instruction'

    reads = [{'address': address, 'size': size} for address, size in (
        (0x4E726, 2), (0xE816, 64), (0xEB16, 64), (0x49B62, 4),
        (0x25A4E, 6), (0x49458, 2))]
    reads += [{'base_register': 'a0', 'offset': 0, 'size': 12},
              {'base_register': 'a7', 'offset': 0, 'size': 8}]
    for name, pc in (
        ('variant3_first_probe_loaded', 0x4AECE),
        ('variant3_first_probe_missed', 0x4AF5A),
        ('variant3_first_probe_advanced', 0x4AF5E),
        ('variant3_second_probe_loaded', 0x4AECE),
    ):
        result['phases'].append({'name': name, 'breakpoint_stable_key': key(pc),
            'wait_seconds': 30, 'avoid_breakpoint_stable_keys': [key(0x4AF62)],
            'capture': {'registers': ['d0', 'd1', 'd2', 'd7', 'a0', 'a7'],
                        'memory_reads': reads}})
    for name, pc, root in (
        ('variant3_outer_restore_begin', 0x4AF74, 0x4AF80),
        ('variant3_outer_restore_done', 0x4AF7C, 0x15BD0),
    ):
        # Check a bounded prefix plus the full copy's cursors. This is not a
        # claim that the unsampled remainder of the 3,200-byte window agrees.
        result['phases'].append({'name': name, 'breakpoint_stable_key': key(pc),
            'wait_seconds': 30,
            'avoid_breakpoint_stable_keys': [key(a) for a in (0x49AD4, 0x49C36, 0x4E0B0)],
            'capture': {'registers': ['d0', 'd7', 'a0', 'a1', 'a7'],
                'memory_reads': [{'address': root+i, 'size': 64} for i in range(0, 512, 64)]
                                + [{'address': 0x4E726, 'size': 2}]}})
    result.update(identifier='foft-original-variant3-return-scanner',
        description='Natural qualified Variant3 return into first miss and +10 second scanner group, then bounded outer restore prefix and cursors. No forced miss, count or state.')
    return result


def build_music_callback_scenario():
    """A bounded next tick/callback attempt after the natural scanner route."""
    result = build_return_scanner_scenario()

    def key(pc):
        return f's0:{pc-0x800:08X}:instruction'

    reads = [{'address': address, 'size': size} for address, size in (
        (0x102F0, 2), (0x58000, 16), (0x4E726, 2), (0xE816, 64),
        (0xEB16, 64), (0x25A4E, 6),
        (0x581F8, 34), (0x5821A, 34), (0x5823C, 34), (0x5825E, 34))]
    reads.append({'base_register': 'a7', 'offset': 0, 'size': 24})
    for name, pc in (
        ('music_tick_irq_call', 0x1091A), ('music_song_tick_entry', 0x58C96),
        ('music_voice_callback_call', 0x583D0),
        ('music_voice_callback_return', 0x583D2), ('music_tick_irq_return', 0x10920),
    ):
        capture_reads = list(reads)
        if pc in (0x583D0, 0x583D2):
            capture_reads.append({'base_register': 'a3', 'offset': 0, 'size': 34})
        if pc == 0x583D0:
            capture_reads.append({'base_register': 'a0', 'offset': 0, 'size': 64})
        phase = {'name': name, 'breakpoint_stable_key': key(pc), 'wait_seconds': 30,
            'capture': {'registers': ['d0', 'd7', 'a0', 'a1', 'a2', 'a3', 'a6', 'a7'],
                        'memory_reads': capture_reads}}
        # Failure at the tick's ordinary return is a bounded negative, not a
        # request to wait across unrelated ticks or create an active voice.
        if pc in (0x58C96, 0x583D0, 0x583D2):
            phase['avoid_breakpoint_stable_keys'] = [key(0x10920)]
        result['phases'].append(phase)
    result.update(identifier='foft-original-scenery-following-music-callback',
        description='Natural scanner/restore prefix followed by the next enabled IRQ tick and a bounded actual voice callback attempt. No music selection, state injection or callback assignment.')
    return result


def build_music_irq_scenario(*, return_pc=None):
    """Observe the existing tick through MOVEM/RTE, without executing a return.

    An optional return PC is an observation breakpoint, authenticated by the
    canonical compiler like every other anchor. Supply it only after reading
    a natural exception frame; it is never assigned to a guest register.
    """
    if return_pc is not None and (type(return_pc) is not int or not 0x800 <= return_pc < 0x78000):
        raise ValueError('Observed return PC must lie inside the pinned main member')
    result = build_music_callback_scenario()

    def key(pc):
        return f's0:{pc-0x800:08X}:instruction'

    registers = [f'{kind}{i}' for kind in ('d', 'a') for i in range(8)]+['sr']
    reads = [{'address': address, 'size': size} for address, size in (
        (0x102F0, 2), (0x4E726, 2), (0xE816, 64), (0xEB16, 64),
        (0x25A4E, 6), (0x16E6, 2), (0x581F8, 34), (0x590D0, 28))]
    custom = [0x2, 0x1C, 0x1E, 0xA0, 0xA2, 0xA4, 0xA6, 0xA8]

    def capture(frame):
        # 60-byte MOVEM frame + six-byte 68000 SR/PC. Chunking preserves
        # the existing 64-byte per-read cap; no wider capture is introduced.
        stack = ([{'base_register': 'a7', 'offset': 0, 'size': 64},
                  {'base_register': 'a7', 'offset': 64, 'size': 2}]
                 if frame else [{'base_register': 'a7', 'offset': 0, 'size': 6}])
        return {'registers': registers, 'memory_reads': reads+stack,
                'custom_registers': custom}

    for phase in result['phases']:
        if phase['name'] in ('music_tick_irq_call', 'music_tick_irq_return'):
            phase['capture'] = capture(True)
    pos = next(i for i, p in enumerate(result['phases']) if p['name'] == 'music_voice_callback_return')
    result['phases'].insert(pos, {'name': 'music_one_shot_entry',
        'breakpoint_stable_key': key(0x58458), 'wait_seconds': 30,
        'avoid_breakpoint_stable_keys': [key(0x583D2), key(0x10920)],
        'capture': {'registers': registers, 'memory_reads': reads+[
            {'base_register': 'a3', 'offset': 0, 'size': 34},
            {'base_register': 'a7', 'offset': 0, 'size': 24}],
            'custom_registers': custom}})
    stops = [('music_irq_restore_begin', 0x10A90, True),
             ('music_irq_registers_restored', 0x10A94, False),
             ('music_irq_rte', 0x10A9A, False)]
    if return_pc is not None:
        stops.append(('music_irq_natural_return', return_pc, False))
    for name, pc, frame in stops:
        result['phases'].append({'name': name, 'breakpoint_stable_key': key(pc),
            'wait_seconds': 30, 'capture': capture(frame),
            'avoid_breakpoint_stable_keys': [key(0x10880)]})
    result['phases'].append({'name': 'music_following_frame_iteration',
        'breakpoint_stable_key': key(0x4744C), 'wait_seconds': 30,
        'capture': capture(False)})
    result.update(identifier='foft-original-music-irq-return',
        description='Natural active music callback entry and tick, full 68000 VBlank saved frame, MOVEM/RTE and following normal frame. Optional observed return breakpoint; no return or register injection.')
    return result


def build_music_dma_scenario(*, return_pc):
    """Join the observed IRQ successor to a bounded instrument-zero bus view."""
    result = build_music_irq_scenario(return_pc=return_pc)
    if return_pc is None:
        raise ValueError('Music DMA observation needs a previously observed return PC')
    template = next(p for p in result['phases'] if p['name'] == 'music_irq_registers_restored')
    before = {'name': 'music_irq_before_register_save',
        'breakpoint_stable_key': 's0:000100A6:instruction', 'wait_seconds': 30,
        'capture': template['capture'],
        'avoid_breakpoint_stable_keys': ['s0:0001011A:instruction']}
    pos = next(i for i, p in enumerate(result['phases']) if p['name'] == 'music_tick_irq_call')
    result['phases'].insert(pos, before)
    # This source-backed window fits the existing limit: instrument zero's
    # bank-relative sample offset + two times its WORD length = 2,000 bytes.
    # Actual register/header agreement and bus data still need to be checked.
    result['phases'][-1]['chip_bus_trace'] = {'frames': 4, 'wait_seconds': 10,
        'ranges': [{'name': name, 'address': address, 'length': length}
                   for name, address, length in (
                       ('instrument_zero_sample', 0x591B2, 2000),
                       ('custom', 0xDFF000, 512),
                       ('voice_zero', 0x581F8, 34), ('draw_count', 0x4E726, 2))]}
    result['phases'].append({'name': 'music_post_audio_interval_frame',
        'breakpoint_stable_key': 's0:00046C4C:instruction', 'wait_seconds': 30,
        'capture': template['capture']})
    result.update(identifier='foft-original-music-irq-and-audio-dma',
        description='Natural active music tick with pre-save and exact observed RTE-successor anchors, then a bounded four-frame instrument-zero audio DMA window and ordinary frame continuation. No guest injection.')
    return result


def build_music_index_scenario():
    """Observe current map/table indices and the next ordinary voice setup."""
    result = build_music_callback_scenario()

    def key(pc):
        return f's0:{pc-0x800:08X}:instruction'

    registers = [f'{kind}{i}' for kind in ('d', 'a') for i in range(8)]+['sr']
    for name, pc in (
        ('index_map_read', 0x58EC6), ('index_offset_read', 0x58ECE),
        ('index_header_store', 0x58ED2), ('index_header_published', 0x58ED6),
        ('index_next_note_receiver', 0x58E8E), ('index_voice_start', 0x58280),
        ('index_sample_pointer_ready', 0x582A4), ('index_sample_programmed', 0x582AC),
        ('index_callback_ready', 0x58334), ('index_voice_published', 0x5833E),
        ('index_tick_return', 0x10920),
    ):
        reads = [{'address': address, 'size': size} for address, size in (
            (0x58B00, 32), (0x590B0, 32), (0x4E726, 2),
            (0xE816, 64), (0xEB16, 64))]
        reads += [{'base_register': 'a4', 'offset': 0, 'size': 64},
                  {'base_register': 'a4', 'offset': 64, 'size': 4},
                  {'base_register': 'a1', 'offset': 0, 'size': 34},
                  {'base_register': 'a7', 'offset': 0, 'size': 24}]
        if pc in (0x58EC6, 0x58ECE, 0x58ED2, 0x58ED6, 0x58E8E):
            reads.append({'base_register': 'a3', 'offset': -1, 'size': 32})
        if pc in (0x58ED2, 0x58ED6, 0x58280, 0x582A4, 0x582AC, 0x58334, 0x5833E):
            reads.append({'base_register': 'a0', 'offset': 0, 'size': 28})
        if pc in (0x582A4, 0x582AC):
            reads.append({'base_register': 'a3', 'offset': 0, 'size': 64})
        phase = {'name': name, 'breakpoint_stable_key': key(pc),
            'wait_seconds': 30, 'capture': {'registers': registers, 'memory_reads': reads,
                'custom_registers': [0x2, 0x1C, 0x1E, 0xA0, 0xA2, 0xA4, 0xB0,
                                     0xB2, 0xB4, 0xC0, 0xC2, 0xC4, 0xD0, 0xD2, 0xD4]}}
        if pc in (0x58EC6, 0x58E8E):
            # Wait across ordinary ticks for an actual command/note, without
            # selecting an opcode, voice, register value or index ourselves.
            phase['max_frames'] = 512
        elif pc != 0x10920:
            phase['avoid_breakpoint_stable_keys'] = [key(0x10920), key(0x58EC6)]
        result['phases'].append(phase)
    result.update(identifier='foft-original-music-instrument-index',
        description='Natural instrument map BYTE read, offset LONG read and track-pointer publication, then the next ordinary note/voice/sample/callback setup. Receiver identity must be checked before linking them; no guest injection.')
    return result


def build_music_index_follow_scenario():
    """Follow the observed track-one selection at its natural due-row caller."""
    result = build_music_index_scenario()
    start = next(i for i, p in enumerate(result['phases']) if p['name'] == 'index_next_note_receiver')
    tail = result['phases'][start:-1]
    template = next(p for p in tail if p['name'] == 'index_voice_published')['capture']
    due = {'name': 'selected_track_due_caller',
        'breakpoint_stable_key': 's0:000584D2:instruction', 'wait_seconds': 30,
        'occurrences': 128, 'max_frames': 512, 'capture_first': True,
        'until_memory': {'address': 0x58A49, 'size': 1, 'expect_hex': '01'},
        'capture': template}
    for phase in tail:
        phase['avoid_breakpoint_stable_keys'] = [
            's0:000584D6:instruction', 's0:000586C6:instruction']
    result['phases'] = result['phases'][:start]+[due]+tail
    ranges = [{'name': name, 'address': address, 'length': length}
              for name, address, length in (
                  ('selected_sample', 0x5F462, 1000), ('selected_voice', 0x5821A, 34),
                  ('custom', 0xDFF000, 512), ('draw_count', 0x4E726, 2))]
    result['phases'].append({'name': 'selected_track_return',
        'breakpoint_stable_key': 's0:000584D6:instruction', 'wait_seconds': 30,
        'capture': template, 'chip_bus_trace': {'frames': 4, 'wait_seconds': 10, 'ranges': ranges}})
    irq_reads = [{'address': address, 'size': size} for address, size in (
        (0x70, 4), (0x581F8, 34), (0x5821A, 34), (0x5823C, 34), (0x5825E, 34),
        (0x59124, 28), (0x4E726, 2), (0xE816, 64), (0xEB16, 64))]
    irq_capture = {'registers': template['registers'], 'memory_reads': irq_reads+[
        {'base_register': 'a7', 'offset': 0, 'size': 8}],
        'custom_registers': template['custom_registers']}
    result['phases'].append({'name': 'selected_audio_dma_disable',
        'breakpoint_stable_key': 's0:00057CFE:instruction', 'wait_seconds': 30,
        'max_frames': 512, 'capture': irq_capture,
        'memory_access_watch': {'address': 0xDFF096, 'length': 2,
                                'access': 'write', 'engine': 'cpu', 'wait_seconds': 10},
        'access_writer_stable_key': 's0:00057CFE:instruction'})
    result['phases'].append({'name': 'selected_audio_irq_rte',
        'breakpoint_stable_key': 's0:00057D06:instruction', 'wait_seconds': 30,
        'capture': irq_capture,
        'chip_bus_trace': {'frames': 4, 'wait_seconds': 10, 'ranges': ranges}})
    result['phases'].append({'name': 'selected_post_audio_frame',
        'breakpoint_stable_key': 's0:00046C4C:instruction', 'wait_seconds': 30,
        'capture': irq_capture})
    result.update(identifier='foft-original-selected-instrument-lifetime',
        description='Observe the track-one map selection, qualify its ordinary due-row caller, then sample/callback setup, bounded PCM reads and a source-qualified natural audio DMA-disable with a following bus interval. Channel masks and receiver continuity must be checked; no guest injection.')
    return result


def build_music_retrigger_scenario():
    """Observe the same voice's next natural note replacing its old sample."""
    result = build_music_index_follow_scenario()
    pos = next(i for i, p in enumerate(result['phases']) if p['name'] == 'selected_track_return')
    result['phases'] = result['phases'][:pos]
    template = next(p for p in result['phases'] if p['name'] == 'index_voice_published')['capture']
    result['phases'].append({'name': 'retrigger_previous_track_return',
        'breakpoint_stable_key': 's0:000584D6:instruction', 'wait_seconds': 30, 'capture': template})
    due = next(p for p in result['phases'] if p['name'] == 'selected_track_due_caller')
    result['phases'].append({**due, 'name': 'retrigger_due_caller'})
    for name, pc, source in (
        ('retrigger_note_receiver', 0x58E8E, 'index_next_note_receiver'),
        ('retrigger_voice_start', 0x58280, 'index_voice_start'),
    ):
        capture = next(p['capture'] for p in result['phases'] if p['name'] == source)
        result['phases'].append({'name': name, 'breakpoint_stable_key': f's0:{pc-0x800:08X}:instruction',
            'wait_seconds': 30, 'capture': capture,
            'avoid_breakpoint_stable_keys': ['s0:000584D6:instruction', 's0:000586C6:instruction']})
    reads = [{'address': address, 'size': size} for address, size in (
        (0x5821A, 34), (0x58A34, 64), (0x58A74, 4),
        (0x59124, 28), (0x59140, 28), (0x4E726, 2), (0xE816, 64), (0xEB16, 64))]
    fixed = {'registers': template['registers'], 'memory_reads': reads+[
        {'base_register': 'a7', 'offset': 0, 'size': 24}],
        'custom_registers': template['custom_registers']}
    result['phases'].append({'name': 'retrigger_dma_clear',
        'breakpoint_stable_key': 's0:00057A92:instruction', 'wait_seconds': 30,
        'capture': fixed, 'avoid_breakpoint_stable_keys': ['s0:000584D6:instruction'],
        'memory_access_watch': {'address': 0xDFF096, 'length': 2,
            'access': 'write', 'engine': 'cpu', 'wait_seconds': 10},
        'access_writer_stable_key': 's0:00057A92:instruction'})
    result['phases'].append({'name': 'retrigger_program_resume',
        'breakpoint_stable_key': 's0:00057A96:instruction', 'wait_seconds': 30,
        'capture': fixed, 'chip_bus_trace': {'frames': 1, 'wait_seconds': 10,
            'ranges': [{'name': name, 'address': address, 'length': length}
                       for name, address, length in (
                           ('old_sample', 0x5F462, 1000), ('new_sample', 0x5F84A, 3350),
                           ('voice_one', 0x5821A, 34), ('custom', 0xDFF000, 512))]}})
    result['phases'].append({'name': 'retrigger_following_frame',
        'breakpoint_stable_key': 's0:00046C4C:instruction', 'wait_seconds': 30, 'capture': fixed})
    result.update(identifier='foft-original-track-one-note-retrigger',
        description='Observe selected track-one note, its next naturally due note, source-qualified same-voice DMA clear and a bounded one-frame old/new-sample bus interval. No state injection or assumed completion.')
    return result


def build_music_completion_scenario():
    """Qualify a natural channel-three IRQ; do not presume its cause."""
    r = build_music_retrigger_scenario()
    regs = [f"{k}{i}" for k in ("d", "a") for i in range(8)] + ["sr"]
    reads = [
        {"address": a, "size": s}
        for a, s in [
            (0x70, 4),
            (0x5825E, 34),
            (0x58ABC, 64),
            (0x590EC, 28),
            (0x59982, 64),
            (0x5E37A, 64),
            (0x5821A, 34),
        ]
    ]
    cap = {
        "registers": regs,
        "memory_reads": reads + [{"base_register": "a7", "offset": 0, "size": 24}],
        "custom_registers": [2, 0x1C, 0x1E, 0xD0, 0xD2, 0xD4, 0xD6, 0xD8, 0xDA],
    }
    key = lambda pc: f"s0:{pc - 0x800:08X}:instruction"
    r["phases"].append(
        {
            "name": "completion_voice_three_hold_two",
            "breakpoint_stable_key": key(0x58CE6),
            "wait_seconds": 30,
            "occurrences": 256,
            "max_frames": 512,
            "capture_first": True,
            "until_memory": {"address": 0x5826C, "size": 2, "expect_hex": "0002"},
            "capture": cap,
        }
    )
    for name, pc in [
        ("completion_audio_irq_entry", 0x584DE),
        ("completion_enabled_irq_mask", 0x584F0),
        ("completion_audio_dma_clear", 0x584FE),
    ]:
        phase = {
            "name": name,
            "breakpoint_stable_key": key(pc),
            "wait_seconds": 30,
            "max_frames": 64,
            "capture": cap,
            "avoid_breakpoint_stable_keys": [key(0x58280)],
        }
        if pc == 0x584FE:
            phase["memory_access_watch"] = {
                "address": 0xDFF096,
                "length": 2,
                "access": "write",
                "engine": "cpu",
                "wait_seconds": 10,
            }
            phase["access_writer_stable_key"] = key(pc)
        r["phases"].append(phase)
    r["phases"].append(
        {
            "name": "completion_audio_rte",
            "breakpoint_stable_key": key(0x58506),
            "wait_seconds": 30,
            "capture": cap,
            "chip_bus_trace": {
                "frames": 4,
                "wait_seconds": 10,
                "ranges": [
                    {"name": n, "address": a, "length": s}
                    for n, a, s in [
                        ("sample_one_head", 0x59982, 64),
                        ("sample_one_tail", 0x5D3BA, 4096),
                        ("voice_three", 0x5825E, 34),
                        ("custom", 0xDFF000, 512),
                    ]
                ],
            },
        }
    )
    r["phases"].append(
        {
            "name": "completion_following_frame",
            "breakpoint_stable_key": key(0x4744C),
            "wait_seconds": 30,
            "capture": cap,
        }
    )
    r.update(
        identifier="foft-original-voice-three-completion-candidate",
        description="Natural voice-three hold-two qualification, next audio IRQ guarded against any intervening note programmer, actual enabled mask and DMA-clear, then bounded head/tail bus window. No forced state or assumed terminal fetch/audible drain.",
    )
    return r

def build_music_completion_bus_scenario():
    """Complement the IRQ witness with a bounded terminal-window bus trace."""
    result = build_music_completion_scenario()
    pos = next(i for i, p in enumerate(result['phases']) if p['name'] == 'completion_voice_three_hold_two')
    result['phases'] = result['phases'][:pos+1]
    result['phases'][-1]['chip_bus_trace'] = {
        'frames': 4, 'wait_seconds': 10,
        'ranges': [{'name': name, 'address': address, 'length': length} for name, address, length in (
            ('sample_one_head', 0x59982, 64), ('sample_one_tail', 0x5D3BA, 4096),
            ('voice_three', 0x5825E, 34), ('custom', 0xDFF000, 512))]}
    result['phases'].append({'name': 'completion_bus_following_frame',
        'breakpoint_stable_key': 's0:00046C4C:instruction', 'wait_seconds': 30,
        'capture': result['phases'][-1]['capture']})
    result.update(identifier='foft-original-voice-three-terminal-bus-window',
        description='Same natural hold-two qualification as the IRQ witness, followed by a four-file head/tail/voice/custom bus interval. No assumed IRQ cause, injection or exclusion of the next note.')
    return result


def build_music_startup_scenario():
    """Observe natural note startup, request clearing and terminal timing."""
    r = build_music_callback_scenario()
    key = lambda pc: f"s0:{pc - 0x800:08X}:instruction"
    reads = [
        {"address": a, "size": n}
        for a, n in [
            (0x70, 4),
            (0x5825E, 34),
            (0x58ABC, 64),
            (0x58AFC, 4),
            (0x590EC, 28),
            (0x59982, 64),
            (0x5E37A, 64),
        ]
    ]
    cap = {
        "registers": [f"{k}{i}" for k in ("d", "a") for i in range(8)] + ["sr"],
        "memory_reads": reads + [{"base_register": "a7", "offset": 0, "size": 24}],
        "custom_registers": [2, 0x10, 0x1C, 0x1E, 0xD0, 0xD2, 0xD4, 0xD6, 0xD8, 0xDA],
    }

    def phase(name, pc, *, guard=(), **extra):
        x = {
            "name": name,
            "breakpoint_stable_key": key(pc),
            "wait_seconds": 30,
            "capture": cap,
        }
        if guard:
            x["avoid_breakpoint_stable_keys"] = [key(x) for x in guard]
        x.update(extra)
        r["phases"].append(x)
        return x

    def watch(name, pc, address, engine="cpu", access="write", guard=()):
        w = {"address": address, "access": access, "engine": engine, "wait_seconds": 10}
        if engine == "cpu":
            w["length"] = 2
        extra = {"memory_access_watch": w}
        if engine == "cpu":
            extra["access_writer_stable_key"] = key(pc)
        return phase(name, pc, guard=guard, **extra)

    phase(
        "startup_track_three_due",
        0x58CE6,
        occurrences=64,
        max_frames=128,
        capture_first=True,
        until_memory={"address": 0x58AD1, "size": 1, "expect_hex": "01"},
    )
    phase("startup_voice_entry", 0x58280, guard=(0x10920,))
    watch("startup_note_dma_clear", 0x58292, 0xDFF096, guard=(0x10920,))
    phase("startup_sample_programmed", 0x582AC, guard=(0x10920,))
    phase("startup_voice_published", 0x5833E, guard=(0x10920,))
    phase(
        "startup_voice_three_phase_two",
        0x583A6,
        occurrences=64,
        max_frames=128,
        capture_first=True,
        until_memory={"address": 0x58264, "size": 2, "expect_hex": "0002"},
    )
    watch("startup_dma_enable", 0x58488, 0xDFF096, guard=(0x583D2, 0x10920))
    watch(
        "startup_first_head_fetch",
        0x5848C,
        0x59982,
        engine="aud3",
        access="read",
        guard=(0x58280,),
    )
    phase(
        "startup_voice_three_phase_one",
        0x583A6,
        occurrences=64,
        max_frames=128,
        capture_first=True,
        until_memory={"address": 0x58264, "size": 2, "expect_hex": "0001"},
    )
    watch("startup_request_clear", 0x58496, 0xDFF09C, guard=(0x583D2, 0x10920))
    watch("startup_irq_enable", 0x5849E, 0xDFF09A, guard=(0x583D2, 0x10920))
    ranges = [
        {"name": n, "address": a, "length": s}
        for n, a, s in [
            ("sample_one_head", 0x59982, 4096),
            ("sample_one_tail", 0x5D3BA, 4096),
            ("voice_three", 0x5825E, 34),
            ("custom", 0xDFF000, 512),
        ]
    ]
    phase(
        "startup_irq_return",
        0x584A2,
        chip_bus_trace={"frames": 2, "wait_seconds": 10, "ranges": ranges},
    )
    phase("startup_early_following_frame", 0x4744C)
    phase(
        "startup_late_hold_two",
        0x58CE6,
        occurrences=256,
        max_frames=512,
        capture_first=True,
        until_memory={"address": 0x5826C, "size": 2, "expect_hex": "0002"},
        chip_bus_trace={"frames": 4, "wait_seconds": 10, "ranges": ranges},
    )
    phase("startup_terminal_following_frame", 0x4744C)
    r.update(
        identifier="foft-original-voice-three-startup-through-terminal",
        description="Natural due track-three note, actual programmer clear and channel enable, first head DMA read, startup request clear and interrupt enable, then bounded early and terminal bus windows. No guest injection, forced flags or assumed audible drain.",
    )
    return r


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--stage', choices=('count', 'presentation', 'return-scanner', 'music-callback', 'music-irq', 'music-dma', 'music-index', 'music-index-follow', 'music-retrigger', 'music-completion', 'music-completion-bus', 'music-startup'), default='count')
    parser.add_argument('--return-pc', type=lambda s: int(s, 0))
    args = parser.parse_args()
    if args.return_pc is not None and args.stage not in ('music-irq', 'music-dma'):
        parser.error('--return-pc belongs only to the music-irq/music-dma observation')
    if args.stage == 'music-dma' and args.return_pc is None:
        parser.error('--music-dma needs the return PC read from a natural exception frame')
    with args.output.open('x') as output:
        builder = {'count': build_count_ownership_scenario,
                   'presentation': build_presentation_scenario,
                   'return-scanner': build_return_scanner_scenario,
                   'music-callback': build_music_callback_scenario,
                   'music-irq': lambda: build_music_irq_scenario(return_pc=args.return_pc),
                   'music-dma': lambda: build_music_dma_scenario(return_pc=args.return_pc),
                   'music-index': build_music_index_scenario,
                   'music-index-follow': build_music_index_follow_scenario,
                   'music-retrigger': build_music_retrigger_scenario,
                   'music-completion': build_music_completion_scenario,
                   'music-completion-bus': build_music_completion_bus_scenario,
                   'music-startup': build_music_startup_scenario}[args.stage]
        output.write(json.dumps(builder(), indent=2)+'\n')


if __name__ == '__main__':
    main()
