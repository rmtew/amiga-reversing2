"""Observed map/index/track transport is narrower than global pattern closure."""
import copy
import json
from types import SimpleNamespace

import pytest

from amiga_reversing.tools.foft_music_load_scenario import build_note_producer_scenario
from amiga_reversing.tools.foft_music_producer_receipt import (
    PRODUCER_PCS,
    producer_evidence,
)


def fixture():
    header, table_base, cursor = 0x596A8, 0x595E0, 0x58A8C
    data = bytearray(0x15E0+32)
    data[0x15E0+24:0x15E0+28] = (header-table_base).to_bytes(4, 'big')
    mapping = bytearray(32)
    mapping[7] = 24
    names = [*PRODUCER_PCS, 'note_start_entry']
    registers = {'d0': '0x6', 'd1': '0x90', 'd2': '0xff0000ff', 'd3': '0x0', 'd4': '0x0',
                 'a0': hex(header), 'a1': '0x581f8', 'a3': hex(cursor), 'a4': '0x58ef6', 'a7': '0xb380'}
    phases = {n: {'capture': {'registers': dict(registers), 'memory_reads': []}} for n in names}
    for name, d0, a0, raw in (('note_map_index', 7, 0x59015, mapping),
                             ('note_offset_index', 24, table_base, data[0x15E0:])):
        phases[name]['capture']['registers'].update(d0=hex(d0), a0=hex(a0))
        phases[name]['capture']['memory_reads'] = [{'base_register': 'a0', 'offset': 0,
            'address': hex(a0), 'bytes': raw.hex()}]
    track = {'instrument_map_offset': 0, 'instrument_pointer': header,
             'note_instrument_pointer': header, 'note_ticks': 144, 'current_note': 6,
             'volume_scale': 65535, 'volume_step_interval': 0, 'volume_step_delta': 0,
             'first_note': 0, 'pattern_cursor': cursor, 'encoded_note_command': 0xC0}
    tracks = {n: dict(track) for n in names}
    layout = SimpleNamespace(hunk=0, source_start=0x15E0, source_end=0x1600,
        elements=[SimpleNamespace(kind='array', offset=0, width=32, array_count=8, array_stride=4)])
    return phases, tracks, {'base_volume': 64}, layout, bytes(data), {
        'instrument': {'address': header}, 'voice_after': {'volume': 255}}


def test_observed_byte_to_long_header_and_unsigned_parameter_arithmetic_preserve_limits():
    r = producer_evidence(*fixture())
    assert r['observed_map_index'] == 7 and r['observed_map_byte_and_long_byte_offset'] == 24
    assert r['logical_offset_entry'] == 6 and r['resolved_header'] == 0x596A8
    assert r['volume']['unsigned_product'] == 64*65535
    assert r['volume']['rotated_d2'] == 0xFF0000FF and r['volume']['stored_word'] == 255
    assert not r['all_map_writers_or_pattern_indices_bounded']
    assert not r['continuous_preservation_proved']
    assert 'bytes' not in json.dumps(r)


@pytest.mark.parametrize('change', ['map_root', 'index', 'unaligned', 'offset_range', 'map_byte', 'table', 'extent', 'header', 'store', 'reload', 'hold', 'volume', 'tail'])
def test_incorrect_indices_copies_widths_and_arithmetic_cannot_close_producer(change):
    args = list(fixture())
    phases, tracks, _, layout, _, note = args
    if change == 'map_root':
        phases['note_map_index']['capture']['registers']['a0'] = '0x59016'
    elif change == 'index':
        phases['note_map_index']['capture']['registers']['d0'] = '0xffff'
    elif change == 'unaligned':
        phases['note_offset_index']['capture']['registers']['d0'] = '0x19'
        raw = bytearray.fromhex(phases['note_map_index']['capture']['memory_reads'][0]['bytes'])
        raw[7] = 25
        phases['note_map_index']['capture']['memory_reads'][0]['bytes'] = raw.hex()
    elif change == 'offset_range':
        phases['note_offset_index']['capture']['registers']['d0'] = '0x20'
    elif change == 'map_byte':
        phases['note_offset_index']['capture']['registers']['d0'] = '0x1c'
    elif change == 'table':
        phases['note_offset_index']['capture']['memory_reads'][0]['bytes'] = '01'*32
    elif change == 'extent':
        layout.elements[0].array_stride = 2
    elif change == 'header':
        note['instrument']['address'] += 28
    elif change == 'store':
        tracks['note_header_saved']['instrument_pointer'] = 0
    elif change == 'reload':
        phases['note_track_header_loaded']['capture']['registers']['a0'] = '0x595e0'
    elif change == 'hold':
        tracks['note_parameters_ready']['note_ticks'] = 0
        tracks['note_start_entry']['note_ticks'] = 0
    elif change == 'volume':
        phases['note_parameters_ready']['capture']['registers']['d2'] = '0xff0000fe'
        phases['note_start_entry']['capture']['registers']['d2'] = '0xff0000fe'
    else:
        tracks['note_start_entry']['encoded_note_command'] ^= 1
    with pytest.raises(ValueError, match='map|Map|LONG|table|header|contract|volume'):
        producer_evidence(*args)


def test_extended_author_uses_existing_two_reads_without_new_runtime_permissions():
    from amiga_reversing.tools.copperline_session import validate_capture
    from amiga_reversing.tools.foft_music_load_scenario import build_note_start_scenario
    from amiga_reversing.tools.foft_music_note_receipt import summarize as note_summary
    scenario = build_note_producer_scenario()
    base = build_note_start_scenario()
    assert scenario['input_events'] == base['input_events']
    names = [p['name'] for p in scenario['phases']]
    assert names.index('note_map_index') < names.index('note_parameters_ready') < names.index('note_start_entry')
    for p in scenario['phases']:
        validate_capture(p.get('capture', {}))
        if p['name'] in {*PRODUCER_PCS, 'note_start_entry'}:
            chunks = [r for r in p['capture']['memory_reads'] if r.get('base_register') == 'a4']
            assert [(r['offset'], r['size']) for r in chunks] == [(0, 64), (64, 7)]
    assert json.dumps(scenario) == json.dumps(build_note_producer_scenario())
    copy.deepcopy(scenario)['phases'][0]['name'] = 'changed'
    # The earlier public receipt contract cannot silently accept the extension.
    with pytest.raises(ValueError, match='exact supported normal-load recipe'):
        note_summary({}, json.dumps(scenario).encode(), None, None)


def test_prefix_sample_comparison_permits_additional_reads_but_keeps_every_prior_sample():
    from amiga_reversing.tools.foft_music_producer_receipt import compare_prefix_samples
    phase = {'name': 'retained', 'status': 'hit', 'stop_event': {'pc': 10, 'frame': 2, 'cck': 100, 'hpos': 2, 'vpos': 3, 'retired_instructions': 40},
             'capture': {'registers': {'a0': '0x1000'}, 'custom_registers': {'x': 3},
                         'memory_reads': [{'address': 0x1000, 'bytes': '01'}]}}
    def document(phases):
        return {'runner': {'observation': {'scenario': {'phases': phases}}}}
    previous = document([phase])
    extended = copy.deepcopy(phase)
    extended['capture']['memory_reads'].append({'address': 0x1001, 'bytes': '02'})
    current = document([extended])
    assert compare_prefix_samples(previous, current)['common_phase_positions_exact'] == 1
    for change in ('stop', 'register', 'custom', 'read', 'absent', 'missing_position'):
        bad = copy.deepcopy(current)
        p = bad['runner']['observation']['scenario']['phases'][0]
        if change == 'stop':
            p['stop_event']['cck'] += 1
        elif change == 'register':
            p['capture']['registers']['a0'] = '0x1002'
        elif change == 'custom':
            p['capture']['custom_registers']['x'] = 4
        elif change == 'read':
            p['capture']['memory_reads'][0]['bytes'] = '03'
        elif change == 'missing_position':
            p['stop_event'].pop('hpos')
        else:
            p['name'] = 'different'
        with pytest.raises(ValueError, match='sample differs'):
            compare_prefix_samples(previous, bad)
    with pytest.raises(ValueError, match='nonempty'):
        compare_prefix_samples(document([]), current)
