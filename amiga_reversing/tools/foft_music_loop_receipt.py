"""Check one natural bank-5 looped receiver and repeat-register publication."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from amiga_reversing.disasm.disk_set import DiskSet

from .foft_music_load_receipt import _summarize
from .foft_music_load_scenario import build_loop_repeat_scenario
from .foft_music_voice_receipt import _number, _values
from .runtime_record_observation import MemberRecordCatalog

LOOP_PCS = {'loop_ready_entry': 0x5841E, 'loop_dma_enable': 0x5843E,
    'loop_phase_decremented': 0x58446, 'loop_repeat_selected': 0x5844E,
    'loop_lc_write': 0x58456, 'loop_len_write': 0x58458,
    'loop_repeat_installed': 0x5845E, 'loop_callback_return': 0x583EC}
INSTRUMENT_FIELDS = ('sample_offset', 'repeat_offset', 'sample_length_words',
                     'repeat_length_words', 'volume_delta')


def _reg(p, name):
    return _number(p['capture']['registers'][name])


def _custom(p, offset):
    matches = [r['value'] for r in p['capture']['custom_registers'].values() if r['off'] == offset]
    if len(matches) != 1:
        raise ValueError('Looped receiver needs one exact custom-register readback')
    return matches[0]


def loop_evidence(phases, voices, header, channel, head, repeat, member_sha):
    """Actual phase/stack/width/order evidence; no DMA fetch or audible claim."""
    entry, returned = phases['loop_ready_entry'], phases['loop_callback_return']
    custom = 0xA0+16*channel
    v0 = voices['loop_ready_entry']
    if (not 0 <= channel < 4 or (v0['dma_mask'], v0['irq_mask'], v0['custom_offset'])
            != (1 << channel, 0x80 << channel, custom)
            or header['volume_delta'] == 0):
        raise ValueError('Looped voice masks or nonzero header volume delta differ')
    expected_phases = [1, 1, 0, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF]
    stable = {k: v for k, v in v0.items() if k != 'playback_phase'}
    sp = _reg(entry, 'a7')
    for name, expected in zip(LOOP_PCS, expected_phases, strict=True):
        p, v = phases[name], voices[name]
        if (v['playback_phase'] != expected or {k: x for k, x in v.items() if k != 'playback_phase'} != stable
                or v['update_callback'] != 0x5841E
                or _reg(p, 'a1') != 0xDFF000+custom or _reg(p, 'a6') != 0xDFF000
                or _reg(p, 'a7') != sp+(4 if name == 'loop_callback_return' else 0)
                or _number(p['stack_return_address']) != (
                    (0x583AC, 0x583B4, 0x583BC, 0x591B2)[channel]
                    if name == 'loop_callback_return' else 0x583EC)):
            raise ValueError('Looped callback phase, stable fields, receiver or normal return differs')
    for name in ('loop_ready_entry', 'loop_lc_write'):
        p = phases[name]
        if (_custom(p, custom) << 16 | _custom(p, custom+2) != head['runtime_base']
                or _custom(p, custom+4) != header['sample_length_words']):
            raise ValueError('Before repeat setup the channel does not retain the selected sample head')
    for name in ('loop_len_write', 'loop_repeat_installed', 'loop_callback_return'):
        if _custom(phases[name], custom) << 16 | _custom(phases[name], custom+2) != repeat['runtime_base']:
            raise ValueError('Complete repeat LC readback differs')
    if (_custom(phases['loop_len_write'], custom+4) != header['sample_length_words']
            or any(_custom(phases[n], custom+4) != header['repeat_length_words']
                   for n in ('loop_repeat_installed', 'loop_callback_return'))
            or _reg(phases['loop_lc_write'], 'a0') != repeat['runtime_base']):
        raise ValueError('Repeat source pointer or ordered LEN readbacks differ')
    writes = []
    for name, pc, address, size, value in (
        ('loop_dma_enable', 0x5843E, 0xDFF096, 2, 0x8000 | v0['dma_mask']),
        ('loop_lc_write', 0x58456, 0xDFF000+custom, 4, repeat['runtime_base']),
        ('loop_len_write', 0x58458, 0xDFF000+custom+4, 2, header['repeat_length_words']),
    ):
        watch = phases[name].get('memory_access_watch', {})
        access = (watch.get('stop_event') or {}).get('access', {})
        writer, payload = watch.get('writer_qualification', {}), watch.get('payload_at_access', {})
        expected = [(address, size, value)]
        if size == 4:
            expected += [(address, 2, value >> 16), (address+2, 2, value & 0xFFFF)]
        if (watch.get('status') != 'hit' or watch.get('filter_confirmed') is not True
                or writer.get('status') != 'verified' or writer.get('source_offset') != pc-0x58000
                or writer.get('runtime_address') != pc or access.get('pc') != pc
                or access.get('access') != 'write'
                or (access.get('addr'), access.get('size'), access.get('value')) not in expected
                or payload.get('status') != 'pc_matched' or payload.get('payload_sha256') != member_sha
                or _number(payload.get('payload_offset')) != pc-0x58000
                or _number(payload.get('runtime_base')) != 0x58000):
            raise ValueError('Repeat publication lacks its actual qualified writer, width or value')
        writes.append({k: access[k] for k in ('pc', 'addr', 'size', 'value')}
                      | {'cck': access['position']['cck']})
    if not writes[0]['cck'] < writes[1]['cck'] < writes[2]['cck']:
        raise ValueError('Repeat DMACON/LC/LEN write order differs')
    return {'channel': channel, 'phase_sequence': expected_phases,
        'callback': 0x5841E, 'callback_return': 0x583EC, 'entry_sp': sp, 'returned_sp': _reg(returned, 'a7'),
        'voice_fields_except_phase_retained': stable, 'actual_source_qualified_accesses': writes,
        'head_to_repeat_register_transition': True, 'repeat_length_words': header['repeat_length_words'],
        'dma_enabled_at_entry_and_return': [bool(_custom(p, 2) & v0['dma_mask']) for p in (entry, returned)],
        'fresh_dma_enable_edge_verified': False, 'both_lc_bus_words_independently_observed': False,
        'working_pointer_reload_or_dma_reads_verified': False, 'audible_output_verified': False,
        'all_callbacks_or_continuous_preservation_proved': False}


def summarize(document, recipe_bytes, owner, member_path):
    load = _summarize(document, recipe_bytes, build_loop_repeat_scenario(), 0x3EC, choice=17)
    runner = document['runner']
    catalog = MemberRecordCatalog(owner, 'music-5', member_path, revision=runner['revision'])
    phases = {p['name']: p for p in runner['observation']['scenario']['phases']}
    voice_type = next(s for s in catalog.metadata.custom_structs if s.name == 'Bank5Voice')
    voice_fields = tuple(f.name for f in voice_type.fields)
    records, headers = {}, {}
    for name, pc in LOOP_PCS.items():
        phase = phases[name]
        if (_number(phase.get('pc')) != pc
                or _number(phase.get('payload', {}).get('payload_offset')) != pc-0x58000
                or _number(phase.get('payload', {}).get('runtime_base')) != 0x58000
                or phase.get('runtime_member', {}).get('epoch') != 1):
            raise ValueError('Looped phase is not freshly member/epoch-qualified')
        records[name] = catalog.capture(phase, 'Bank5Voice', 'a3', voice_fields)
        headers[name] = catalog.capture(phase, 'AudioInstrument', 'a2', INSTRUMENT_FIELDS)
    entry = records['loop_ready_entry']; header = headers['loop_ready_entry']
    placement = catalog.locate(entry['address'], 'Bank5Voice')
    instrument = catalog.locate(header['address'], 'AudioInstrument')
    if (placement is None or placement['record_count'] != 4 or placement['stride'] != 40
            or entry['size'] != 40 or entry['unknown_spans']
            or instrument is None or any(r['address'] != entry['address'] for r in records.values())
            or any(h['address'] != header['address'] or h['record_sha256'] != header['record_sha256']
                   for h in headers.values())
            or _values(entry)['instrument_pointer'] != header['address']):
        raise ValueError('Looped receiver/header lacks its stable declared placement')
    data = Path(member_path).read_bytes()
    if hashlib.sha256(data[instrument['source_offset']:instrument['source_offset']+28]).hexdigest() != header['record_sha256']:
        raise ValueError('Observed instrument header differs from the pinned source record')
    tables = [l for l in catalog.metadata.data_block_layouts if l.layout_id == 'foft-bank5-instrument-offsets']
    if len(tables) != 1 or tables[0].hunk != 0:
        raise ValueError('Repeat computation needs the canonical instrument-offset base')
    base = tables[0].source_start
    h = _values(header)
    def asset_span(offset, words):
        start, size = base+offset, words*2
        assets = [a for a in owner.package['manifest']['files'] if a['kind'] == 'asset'
            and a.get('members') == ['music-5'] and a.get('source_section_index') == 0
            and a.get('source_offset') == start and a.get('size') == size
            and a.get('classification') == 'sound_sample']
        if (not 0 <= start < start+size <= len(data) or len(assets) != 1
                or hashlib.sha256(data[start:start+size]).hexdigest() != assets[0]['sha256']):
            raise ValueError('Looped span needs one exact existing assembly-owned PCM asset')
        return {'source_offset': start, 'size': size, 'runtime_base': 0x58000+start,
                'asset_name': assets[0]['name'], 'sha256': assets[0]['sha256']}
    head, repeat = asset_span(h['sample_offset'], h['sample_length_words']), asset_span(h['repeat_offset'], h['repeat_length_words'])
    goal_phase = phases['loop_ready_entry']
    goal_reads = goal_phase.get('goal_capture', {}).get('memory_reads', [])
    if (type(goal_phase.get('occurrences_observed')) is not int
            or not 1 <= goal_phase['occurrences_observed'] <= 32 or len(goal_reads) != 1
            or _number(goal_reads[0]['address']) != entry['address']+6
            or goal_reads[0].get('bytes') != '0001'
            or goal_reads[0].get('expectation', {}).get('matched') is not True):
        raise ValueError('Receiver-relative goal is not the captured voice phase-one WORD')
    proof = loop_evidence(phases, {n: _values(r) for n, r in records.items()}, h,
                          placement['record_index'], head, repeat, owner.members['music-5']['sha256'])
    catalog._check()
    return {'schema_version': 1, 'kind': 'foft_bank5_loop_repeat_observation',
        'scope': 'one_natural_looped_callback_invocation', 'revision': runner['revision'],
        'recipe_sha256': load['recipe_sha256'], 'phases_hit': load['phases_hit'],
        'member_sha256': owner.members['music-5']['sha256'], 'load_epoch': 1,
        'visits_to_phase_one_goal': goal_phase['occurrences_observed'],
        'menu_choice': load['menu_choice'], 'subsong': load['subsong'],
        'receiver': placement, 'instrument': instrument,
        'receiver_schema_sha256': entry['schema_sha256'], 'instrument_schema_sha256': header['schema_sha256'],
        'head': head, 'repeat': repeat, 'proof': proof, 'disk_verification_claimed': False}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--result', type=Path, required=True)
    p.add_argument('--scenario', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    args = p.parse_args()
    root = Path(__file__).resolve().parents[2]
    owner = DiskSet.load(root/'targets/amiga_raw_foft', project_root=root)
    member = root/'.amiga_reversing/disk-set-artifacts'/(owner.members['music-5']['sha256']+'.bin')
    result = summarize(json.loads(args.result.read_bytes()), args.scenario.read_bytes(), owner, member)
    args.output.write_text(json.dumps(result, indent=2)+'\n')


if __name__ == '__main__':
    main()
