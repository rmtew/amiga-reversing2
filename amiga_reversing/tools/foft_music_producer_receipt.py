"""Join a sampled mutable instrument map and track record to normal note setup."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from amiga_reversing.disasm.disk_set import DiskSet

from .foft_music_load_scenario import build_note_producer_scenario
from .foft_music_note_receipt import _reg, _summarize_note
from .foft_music_note_receipt import summarize as summarize_note
from .foft_music_voice_receipt import INSTRUMENT_FIELDS, _number, _values
from .runtime_record_observation import MemberRecordCatalog

PRODUCER_PCS = {'note_map_index': 0x593D4, 'note_offset_index': 0x593DC,
    'note_header_resolved': 0x593E0, 'note_header_saved': 0x593E4,
    'note_track_header_reload': 0x59394, 'note_track_header_loaded': 0x59398,
    'note_parameters_ready': 0x593B4}
TRACK_FIELDS = ('instrument_map_offset', 'pattern_cursor', 'instrument_pointer',
    'note_instrument_pointer', 'note_ticks', 'current_note', 'first_note',
    'volume_scale', 'volume_step_interval', 'volume_step_delta', 'encoded_note_command')


def _read(phase, register, size):
    base = _reg(phase, register)
    reads = [r for r in phase['capture']['memory_reads'] if r.get('base_register') == register
             and r.get('offset', 0) == 0 and _number(r['address']) == base
             and len(bytes.fromhex(r['bytes'])) == size]
    if len(reads) != 1:
        raise ValueError('Producer needs its exact bounded byte-bearing read')
    return bytes.fromhex(reads[0]['bytes'])


def producer_evidence(phases, tracks, header, table_layout, member_bytes, note):
    """Check the observed indices and actual unsigned multiply/swap/rotate path."""
    elements = table_layout.elements
    if (table_layout.hunk != 0 or table_layout.source_end-table_layout.source_start != 32
            or len(elements) != 1 or elements[0].kind != 'array'
            or (elements[0].offset, elements[0].width, elements[0].array_count, elements[0].array_stride)
               != (0, 32, 8, 4)):
        raise ValueError('Instrument offsets need the existing bounded eight-LONG declaration')
    map_phase, offset_phase = phases['note_map_index'], phases['note_offset_index']
    index = _reg(map_phase, 'd0') & 0xFFFF
    # The source initializer ($5916C..$59184) writes four groups of eight bytes;
    # this is its bounded map view, not an inferred pointer-looking range.
    if (_reg(map_phase, 'a0') != 0x59015 or not 0 <= index < 32
            or tracks['note_map_index']['instrument_map_offset'] != 0):
        raise ValueError('Observed first-track map root/index differs from the initialized view')
    mapping = _read(map_phase, 'a0', 32)
    offset = _reg(offset_phase, 'd0') & 0xFFFF
    if offset != mapping[index] or not 0 <= offset < 32 or offset % 4:
        raise ValueError('Map byte does not produce an aligned in-range LONG offset')
    base = 0x58000+table_layout.source_start
    table = _read(offset_phase, 'a0', 32)
    if (_reg(offset_phase, 'a0') != base
            or table != member_bytes[table_layout.source_start:table_layout.source_end]):
        raise ValueError('Live instrument offset table differs from the complete pinned source span')
    pointer = base+int.from_bytes(table[offset:offset+4], 'big')
    if (pointer != note['instrument']['address']
            or any(_reg(phases[n], 'a0') != pointer for n in (
                'note_header_resolved', 'note_header_saved', 'note_track_header_loaded',
                'note_parameters_ready', 'note_start_entry'))
            or any(tracks[n]['instrument_pointer'] != pointer for n in (
                'note_header_saved', 'note_track_header_reload', 'note_track_header_loaded',
                'note_parameters_ready', 'note_start_entry'))
            or any(tracks[n]['note_instrument_pointer'] != pointer for n in (
                'note_parameters_ready', 'note_start_entry'))):
        raise ValueError('Map-resolved header, track store, reload or note snapshot differs')
    ready, entry = phases['note_parameters_ready'], phases['note_start_entry']
    track = tracks['note_parameters_ready']
    if (any(_reg(ready, r) != _reg(entry, r) for r in (
                'd0', 'd1', 'd2', 'd3', 'd4', 'a0', 'a1', 'a3', 'a4', 'a7'))
            or track != tracks['note_start_entry']
            or not 0 < track['note_ticks'] < 256
            or _reg(ready, 'd1') & 0xFFFF != track['note_ticks']
            or _reg(ready, 'd0') & 0xFFFF != track['current_note']
            or _reg(ready, 'd3') & 0xFFFF != track['volume_step_interval']
            or _reg(ready, 'd4') & 0xFFFF != track['volume_step_delta']
            or track['first_note'] != 0 or track['pattern_cursor'] != _reg(ready, 'a3')):
        raise ValueError('Normal note-tail parameter or track preservation contract differs')
    product = header['base_volume']*track['volume_scale']
    swapped = ((product << 16) | (product >> 16)) & 0xFFFFFFFF
    rotated = ((swapped << 2) | (swapped >> 30)) & 0xFFFFFFFF
    if _reg(ready, 'd2') != rotated or note['voice_after']['volume'] != rotated & 0xFFFF:
        raise ValueError('Actual unsigned volume multiply/swap/rotate result differs')
    return {'map_address': 0x59015, 'initialized_map_extent': 32,
        'observed_map_index': index, 'observed_map_byte_and_long_byte_offset': offset,
        'instrument_offset_table_address': base, 'logical_offset_entry': offset//4,
        'offset_table_sha256': hashlib.sha256(table).hexdigest(),
        'resolved_header': pointer, 'stored_reloaded_note_header_agree': True,
        'tail_branch_selected_fields_and_registers_match': True,
        'note': track['current_note'], 'hold_ticks': track['note_ticks'],
        'volume': {'header_base': header['base_volume'], 'track_scale': track['volume_scale'],
                   'unsigned_product': product, 'swapped': swapped, 'rotated_d2': rotated,
                   'stored_word': rotated & 0xFFFF},
        'all_map_writers_or_pattern_indices_bounded': False,
        'continuous_preservation_proved': False}


def summarize(document, recipe_bytes, owner, member_path):
    note = _summarize_note(document, recipe_bytes, owner, member_path, build_note_producer_scenario())
    runner = document['runner']
    catalog = MemberRecordCatalog(owner, 'music-5', member_path, revision=runner['revision'])
    phases = {p['name']: p for p in runner['observation']['scenario']['phases']}
    records = {}
    for name, pc in {**PRODUCER_PCS, 'note_start_entry': 0x58298}.items():
        phase = phases[name]
        if (_number(phase.get('pc')) != pc
                or _number(phase.get('payload', {}).get('payload_offset')) != pc-0x58000
                or _number(phase.get('payload', {}).get('runtime_base')) != 0x58000
                or phase.get('runtime_member', {}).get('epoch') != 1):
            raise ValueError('Producer PC is not freshly qualified for the loaded member')
        records[name] = catalog.capture(phase, 'Bank5PatternTrackPrefix', 'a4', TRACK_FIELDS)
    first = records['note_map_index']
    if len({r['address'] for r in records.values()}) != 1:
        raise ValueError('Producer changed its observed track receiver')
    placement = catalog.locate(first['address'], 'Bank5PatternTrackPrefix')
    if placement is None or placement['size'] != 71:
        raise ValueError('Producer needs one existing declared 71-byte track prefix')
    header = catalog.capture(phases['note_parameters_ready'], 'AudioInstrument', 'a0',
                             (*INSTRUMENT_FIELDS, 'base_volume'))
    at_entry = catalog.capture(phases['note_start_entry'], 'AudioInstrument', 'a0',
                               (*INSTRUMENT_FIELDS, 'base_volume'))
    if (header['address'] != note['instrument']['address']
            or header['record_sha256'] != at_entry['record_sha256']
            or records['note_parameters_ready']['record_sha256'] != records['note_start_entry']['record_sha256']):
        raise ValueError('Producer header differs from the note receiver header')
    layouts = [l for l in catalog.metadata.data_block_layouts if l.layout_id == 'foft-bank5-instrument-offsets']
    if len(layouts) != 1:
        raise ValueError('Producer needs the canonical instrument-offset table')
    data = Path(member_path).read_bytes()
    proof = producer_evidence(phases, {n: _values(r) for n, r in records.items()},
                              _values(header), layouts[0], data, note)
    catalog._check()
    return {'schema_version': 1, 'kind': 'foft_bank5_map_track_note_observation',
        'scope': 'one_natural_first_pattern_instrument_and_note', 'note_setup': note,
        'track': placement, 'track_schema_sha256': first['schema_sha256'],
        'track_record_samples': {n: r['record_sha256'] for n, r in records.items()},
        'producer': proof, 'tail_branch_full_record_samples_match': True,
        'audible_output_verified': False, 'disk_verification_claimed': False}


def compare_prefix_samples(previous, current):
    """Compare retained samples only; callers separately qualify both runs."""
    before = previous['runner']['observation']['scenario']['phases']
    after_rows = current['runner']['observation']['scenario']['phases']
    after = {p['name']: p for p in after_rows}
    if (not before or len({p['name'] for p in before}) != len(before)
            or len(after) != len(after_rows)):
        raise ValueError('Prefix comparison requires nonempty distinct qualified phases')
    fields = ('pc', 'frame', 'cck', 'hpos', 'vpos', 'retired_instructions')
    for p in before:
        q = after.get(p['name'], {})
        if (q.get('status') != 'hit' or p.get('status') != 'hit'
                or any(type(s.get('stop_event', {}).get(k)) is not int
                       for s in (p, q) for k in fields)
                or any(p['stop_event'].get(k) != q.get('stop_event', {}).get(k) for k in fields)
                or p['capture']['registers'] != q.get('capture', {}).get('registers')
                or p['capture'].get('custom_registers') != q.get('capture', {}).get('custom_registers')
                or any(r not in q.get('capture', {}).get('memory_reads', [])
                       for r in p['capture']['memory_reads'])):
            raise ValueError(f'Prior retained sample differs at {p["name"]}')
    return {'common_phase_positions_exact': len(before),
        'prior_register_custom_and_memory_captures_exact': len(before),
        'position_fields': list(fields),
        'claim': 'Only retained anchors and captures; no continuous or audible parity.'}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--result', type=Path, required=True)
    p.add_argument('--scenario', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--note-baseline-result', type=Path)
    p.add_argument('--note-baseline-scenario', type=Path)
    args = p.parse_args()
    if bool(args.note_baseline_result) != bool(args.note_baseline_scenario):
        p.error('Both baseline result and original scenario are required together')
    root = Path(__file__).resolve().parents[2]
    owner = DiskSet.load(root/'targets/amiga_raw_foft', project_root=root)
    member = root/'.amiga_reversing/disk-set-artifacts'/(owner.members['music-5']['sha256']+'.bin')
    raw = args.result.read_bytes()
    document = json.loads(raw)
    result = summarize(document, args.scenario.read_bytes(), owner, member)
    if args.note_baseline_result:
        baseline_raw = args.note_baseline_result.read_bytes()
        baseline = json.loads(baseline_raw)
        summarize_note(baseline, args.note_baseline_scenario.read_bytes(), owner, member)
        result['repeatability'] = {**compare_prefix_samples(baseline, document),
            'original_result_sha256': hashlib.sha256(baseline_raw).hexdigest(),
            'producer_result_sha256': hashlib.sha256(raw).hexdigest()}
    args.output.write_text(json.dumps(result, indent=2)+'\n')


if __name__ == '__main__':
    main()
