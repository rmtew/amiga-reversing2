"""Conservative note-start evidence: actual publications and 68000 frame samples."""
import copy
import json

import pytest

from amiga_reversing.tools.foft_music_load_scenario import (
    build_note_start_scenario,
    build_scenario,
)
from amiga_reversing.tools.foft_music_note_receipt import (
    NOTE_PCS,
    publication_evidence,
    return_frame_evidence,
)


def frame_fixture():
    result = {}
    sp, sr = 0x78000, 0x2300
    for name in NOTE_PCS:
        registers = {'a7': hex(sp-2), 'sr': hex(sr | 0x700)}
        stack = sr.to_bytes(2, 'big')+(0x591E2).to_bytes(4, 'big')
        if name == 'note_start_entry':
            registers = {'a7': hex(sp), 'sr': hex(sr)}
            stack = (0x591E2).to_bytes(4, 'big')+b'\0\0'
        elif name == 'note_return':
            registers = {'a7': hex(sp+4), 'sr': hex(sr)}
            stack = (0x10920).to_bytes(4, 'big')+b'\0\0'
        elif name == 'note_saved_sr':
            registers['sr'] = hex(sr)
        result[name] = {'capture': {'registers': registers, 'memory_reads': [
            {'address': registers['a7'], 'base_register': 'a7', 'offset': 0, 'bytes': stack.hex()}]}}
    return result


def test_synthetic_sr_pc_frame_returns_to_normal_pattern_caller_without_general_cpu_claim():
    r = return_frame_evidence(frame_fixture())
    assert r['frame_sp'] == r['entry_sp']-2
    assert r['returned_sp'] == r['entry_sp']+4
    assert r['pattern_return_pc'] == 0x591E2 and r['parent_return_pc'] == 0x10920
    assert r['saved_sr'] == r['restored_sr']
    assert not r['continuous_preservation_proved'] and not r['other_cpu_frame_formats_verified']


@pytest.mark.parametrize('change', ['frame', 'saved_sr', 'mask', 'sp', 'return_sr', 'parent', 'missing', 'duplicate'])
def test_wrong_or_incomplete_stack_and_restore_evidence_is_rejected(change):
    phases = frame_fixture()
    if change == 'frame':
        phases['note_rte']['capture']['memory_reads'][0]['bytes'] = '2300000591e4'
    elif change == 'saved_sr':
        phases['note_saved_sr']['capture']['memory_reads'][0]['bytes'] = '2700000591e2'
    elif change == 'mask':
        phases['note_length_written']['capture']['registers']['sr'] = '0x2300'
    elif change == 'sp':
        phases['note_return']['capture']['registers']['a7'] = '0x78002'
    elif change == 'return_sr':
        phases['note_return']['capture']['registers']['sr'] = '0x2700'
    elif change == 'parent':
        phases['note_return']['capture']['memory_reads'][0]['bytes'] = '000109220000'
    elif change == 'missing':
        phases['note_hold_stored']['capture']['memory_reads'] = []
    else:
        phases['note_callback_set']['capture']['memory_reads'] *= 2
    with pytest.raises(ValueError, match='frame|mask|return|stack|SR/SP'):
        return_frame_evidence(phases)


def publication_fixture():
    sha, sample, length = 'b'*64, 0x5E2A0, 2164
    phases = {name: {'capture': {'custom_registers': {str(o): {'off': o, 'value': value}
              for o, value in ((0xA0, sample >> 16), (0xA2, sample & 0xFFFF), (0xA4, length))}}}
              for name in ('note_len_write', 'note_length_written', 'note_return')}
    for i, (name, pc, address, size, value) in enumerate((
        ('note_lc_write', 0x582BC, 0xDFF0A0, 4, sample),
        ('note_len_write', 0x582BE, 0xDFF0A4, 2, length))):
        phases.setdefault(name, {})['memory_access_watch'] = {
            'status': 'hit', 'filter_confirmed': True,
            'stop_event': {'access': {'pc': pc, 'addr': address, 'size': size, 'value': value,
                'access': 'write', 'position': {'cck': 100+i*10}}},
            'writer_qualification': {'status': 'verified', 'source_offset': pc-0x58000, 'runtime_address': pc},
            'payload_at_access': {'status': 'pc_matched', 'payload_sha256': sha,
                'payload_offset': hex(pc-0x58000), 'runtime_base': '0x58000'}}
    return phases, sha, sample, length


@pytest.mark.parametrize('fragment', ['long', 'high', 'low'])
def test_word_fragment_is_retained_without_claiming_both_lc_bus_words(fragment):
    phases, sha, sample, length = publication_fixture()
    access = phases['note_lc_write']['memory_access_watch']['stop_event']['access']
    if fragment != 'long':
        access.update(size=2, value=sample >> 16 if fragment == 'high' else sample & 0xFFFF,
                      addr=0xDFF0A0 if fragment == 'high' else 0xDFF0A2)
    r = publication_evidence(phases, sha, sample, length)
    assert r['complete_lc_readback_matches'] and r['length_readback_matches']
    assert not r['both_lc_bus_words_independently_observed']
    assert not r['dma_fetch_or_audible_output_verified']


@pytest.mark.parametrize('change', ['writer', 'sha', 'width', 'value', 'read', 'order', 'lc_readback', 'length'])
def test_readbacks_cannot_replace_qualified_accesses_or_correct_publication_order(change):
    phases, sha, sample, length = publication_fixture()
    watch = phases['note_lc_write']['memory_access_watch']
    access = watch['stop_event']['access']
    if change == 'writer':
        access['pc'] += 2
    elif change == 'sha':
        watch['payload_at_access']['payload_sha256'] = '0'*64
    elif change == 'width':
        access['size'] = 1
    elif change == 'value':
        access['value'] += 2
    elif change == 'read':
        access['access'] = 'read'
    elif change == 'order':
        access['position']['cck'] = 120
    elif change == 'lc_readback':
        phases['note_return']['capture']['custom_registers'][str(0xA2)]['value'] += 2
    else:
        phases['note_length_written']['capture']['custom_registers'][str(0xA4)]['value'] -= 1
    with pytest.raises(ValueError, match='publication|readback|qualified'):
        publication_evidence(phases, sha, sample, length)


def test_note_author_preserves_every_normal_load_phase_and_input_but_inserts_before_tick_return():
    from amiga_reversing.tools.copperline_runtime import validate_memory_access_watch
    from amiga_reversing.tools.copperline_session import validate_capture
    base, note = build_scenario(), build_note_start_scenario()
    names = {p['name'] for p in base['phases']}
    assert [p for p in note['phases'] if p['name'] in names] == base['phases']
    assert note['input_events'] == base['input_events']
    order = [p['name'] for p in note['phases']]
    assert order.index('replacement_tick_body') < order.index('note_start_entry')
    assert order.index('note_return') < order.index('replacement_tick_return')
    for p in note['phases']:
        validate_capture(p.get('capture', {}))
        if 'memory_access_watch' in p:
            validate_memory_access_watch(p['memory_access_watch'])
            assert p['access_writer_stable_key'] == p['breakpoint_stable_key']
        if p['name'].startswith('note_'):
            assert p['runtime_member_id'] == 'music-5'
            if p['name'] != 'note_start_entry':
                assert p['avoid_breakpoint_stable_keys'] == ['s0:00000298:instruction']
    # Recipe authoring is deterministic and independent across calls.
    assert json.dumps(note) == json.dumps(build_note_start_scenario())
    copy.deepcopy(note)['phases'][0]['name'] = 'changed'
    assert build_note_start_scenario()['phases'][0] == base['phases'][0]


def test_receipt_extension_retains_all_load_anchors_and_public_load_api_stays_strict():
    from amiga_reversing.tools.foft_music_load_receipt import _summarize, summarize
    from tests.test_foft_music_load_scenario import synthetic_receipt_input
    document, _, by_name = synthetic_receipt_input()
    expected = build_note_start_scenario()
    actual = [copy.deepcopy(by_name.get(p['name'], {'name': p['name'], 'status': 'hit'}))
              for p in expected['phases'][1:]]
    document['runner']['observation']['scenario']['phases'] = actual
    encoded = json.dumps(expected).encode()
    assert _summarize(document, encoded, expected, 0x11AE)['phases_hit'] == len(actual)
    with pytest.raises(ValueError, match='exact supported normal-load recipe'):
        summarize(document, encoded)
    for change in ('missing', 'reordered', 'changed', 'inputs', 'duplicate'):
        bad = copy.deepcopy(expected)
        phases = bad['phases']
        if change == 'missing':
            phases.pop(next(i for i, p in enumerate(phases) if p['name'] == 'replacement_before_init'))
        elif change == 'reordered':
            phases[-1], phases[-2] = phases[-2], phases[-1]
        elif change == 'changed':
            next(p for p in phases if p['name'] == 'replacement_before_init')['wait_seconds'] += 1
        elif change == 'inputs':
            bad['input_events'].pop()
        else:
            phases.append(copy.deepcopy(phases[-1]))
        # Even if a future internal caller passes its modified expected recipe,
        # the entire protected load route must survive unchanged and in order.
        with pytest.raises(ValueError, match='exact supported normal-load recipe'):
            _summarize(document, json.dumps(bad).encode(), bad, 0x11AE)
