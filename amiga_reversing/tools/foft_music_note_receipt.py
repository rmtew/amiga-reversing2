"""Check one naturally reached bank-5 note setup and its 68000 return frame."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from amiga_reversing.disasm.disk_set import DiskSet

from .foft_music_load_receipt import _summarize
from .foft_music_load_scenario import build_note_start_scenario
from .foft_music_voice_receipt import INSTRUMENT_FIELDS, VOICE_FIELDS, _number, _values
from .runtime_record_observation import MemberRecordCatalog

NOTE_PCS = {
    'note_start_entry': 0x58298, 'note_saved_sr': 0x582A0,
    'note_irq_masked': 0x582A4, 'note_lc_write': 0x582BC,
    'note_len_write': 0x582BE, 'note_length_written': 0x582C4,
    'note_instrument_stored': 0x582CC, 'note_hold_stored': 0x582D0,
    'note_callback_set': 0x58352, 'note_rte': 0x58358, 'note_return': 0x591E2,
}


def _reg(phase, name):
    return _number(phase['capture']['registers'][name])


def _stack(phase):
    sp = _reg(phase, 'a7')
    reads = [r for r in phase['capture']['memory_reads']
             if r.get('base_register') == 'a7' and r.get('offset', 0) == 0
             and _number(r['address']) == sp and len(bytes.fromhex(r['bytes'])) == 6]
    if len(reads) != 1:
        raise ValueError('Note return requires one exact six-byte stack observation')
    return bytes.fromhex(reads[0]['bytes'])


def return_frame_evidence(by_name):
    """A sampled synthetic SR/PC frame, specifically on the pinned 68000."""
    entry, returned = by_name['note_start_entry'], by_name['note_return']
    sp, sr = _reg(entry, 'a7'), _reg(entry, 'sr')
    if (int.from_bytes(_stack(entry)[:4], 'big') != 0x591E2
            or _reg(returned, 'a7') != sp+4 or _reg(returned, 'sr') != sr
            or int.from_bytes(_stack(returned)[:4], 'big') != 0x10920):
        raise ValueError('Normal pattern caller or restored SR/SP/parent return differs')
    expected = sr.to_bytes(2, 'big')+(0x591E2).to_bytes(4, 'big')
    for name in NOTE_PCS:
        if name in ('note_start_entry', 'note_return'):
            continue
        p = by_name[name]
        if _reg(p, 'a7') != sp-2 or _stack(p) != expected:
            raise ValueError('Synthetic 68000 SR/PC frame changed during note setup')
        if name != 'note_saved_sr' and _reg(p, 'sr') & 0x700 != 0x700:
            raise ValueError('Note setup interrupt mask differs at a captured stage')
    return {'cpu': '68000', 'pattern_return_pc': 0x591E2, 'parent_return_pc': 0x10920,
        'entry_sp': sp, 'frame_sp': sp-2, 'returned_sp': sp+4,
        'saved_sr': sr, 'restored_sr': _reg(returned, 'sr'),
        'all_retained_frame_samples_match': True, 'continuous_preservation_proved': False,
        'other_cpu_frame_formats_verified': False}


def publication_evidence(by_name, sha, sample, length):
    """Keep actual access width distinct from post-instruction readbacks."""
    writes = []
    for name, pc, address, size, value in (
        ('note_lc_write', 0x582BC, 0xDFF0A0, 4, sample),
        ('note_len_write', 0x582BE, 0xDFF0A4, 2, length),
    ):
        watch = by_name[name].get('memory_access_watch', {})
        access = (watch.get('stop_event') or {}).get('access', {})
        writer = watch.get('writer_qualification', {})
        payload = watch.get('payload_at_access', {})
        # A word-sized LC event proves only that fragment, not both bus writes.
        expected = [(address, size, value)]
        if size == 4:
            expected += [(address, 2, value >> 16), (address+2, 2, value & 0xFFFF)]
        if (watch.get('status') != 'hit' or watch.get('filter_confirmed') is not True
                or writer.get('status') != 'verified' or writer.get('source_offset') != pc-0x58000
                or writer.get('runtime_address') != pc or access.get('pc') != pc
                or access.get('access') != 'write'
                or (access.get('addr'), access.get('size'), access.get('value')) not in expected
                or payload.get('status') != 'pc_matched' or payload.get('payload_sha256') != sha
                or _number(payload.get('payload_offset')) != pc-0x58000
                or _number(payload.get('runtime_base')) != 0x58000):
            raise ValueError('Note publication lacks actual qualified writer, width or value')
        writes.append({k: access[k] for k in ('pc', 'addr', 'size', 'value')}
                      | {'cck': access['position']['cck']})
    if writes[0]['cck'] >= writes[1]['cck']:
        raise ValueError('LC/LEN publication order differs')
    def custom(name, offset):
        rows = [r['value'] for r in by_name[name]['capture']['custom_registers'].values()
                if r['off'] == offset]
        if len(rows) != 1:
            raise ValueError('Required Paula readback is absent or ambiguous')
        return rows[0]
    for name in ('note_len_write', 'note_length_written', 'note_return'):
        if custom(name, 0xA0) << 16 | custom(name, 0xA2) != sample:
            raise ValueError('Complete LC readback differs after the LONG instruction')
    for name in ('note_length_written', 'note_return'):
        if custom(name, 0xA4) != length:
            raise ValueError('LEN readback differs after the WORD instruction')
    return {'actual_source_qualified_accesses': writes, 'complete_lc_readback_matches': True,
        'length_readback_matches': True, 'both_lc_bus_words_independently_observed': False,
        'dma_fetch_or_audible_output_verified': False}


def summarize(document, recipe_bytes, owner, member_path):
    return _summarize_note(document, recipe_bytes, owner, member_path, build_note_start_scenario())


def _summarize_note(document, recipe_bytes, owner, member_path, expected_recipe):
    load = _summarize(document, recipe_bytes, expected_recipe, 0x11AE)
    runner = document['runner']
    catalog = MemberRecordCatalog(owner, 'music-5', member_path, revision=runner['revision'])
    by_name = {p['name']: p for p in runner['observation']['scenario']['phases']}
    voices, headers = {}, {}
    for name, pc in NOTE_PCS.items():
        p = by_name[name]
        payload = p.get('payload', {})
        if (_number(p.get('pc')) != pc or _number(payload.get('payload_offset')) != pc-0x58000
                or _number(payload.get('runtime_base')) != 0x58000
                or p.get('runtime_member', {}).get('epoch') != 1):
            raise ValueError('Note stage is not at its fresh bank-5 load-epoch source offset')
        voices[name] = catalog.capture(p, 'Bank5Voice', 'a1', VOICE_FIELDS)
        headers[name] = catalog.capture(p, 'AudioInstrument', 'a0', INSTRUMENT_FIELDS)
    ventry = voices['note_start_entry']
    header = headers['note_start_entry']
    if (len({v['address'] for v in voices.values()}) != 1
            or any(h['address'] != header['address'] or h['record_sha256'] != header['record_sha256']
                   for h in headers.values())):
        raise ValueError('Note receiver/header changed across setup')
    placement = catalog.locate(ventry['address'], 'Bank5Voice')
    instrument = catalog.locate(header['address'], 'AudioInstrument')
    v, h = _values(voices['note_return']), _values(header)
    if (placement is None or placement['record_index'] != 0 or placement['record_count'] != 4
            or placement['stride'] != 40 or instrument is None
            or (v['dma_mask'], v['irq_mask'], v['custom_offset']) != (1, 0x80, 0xA0)
            or v['instrument_pointer'] != header['address'] or v['playback_phase'] != 2
            or v['hold_ticks'] != _reg(by_name['note_start_entry'], 'd1') & 0xFFFF
            or v['volume'] != _reg(by_name['note_start_entry'], 'd2') & 0xFFFF
            or h['volume_delta'] != 0 or v['update_callback'] != 0x58470
            or _values(voices['note_instrument_stored'])['instrument_pointer'] != header['address']
            or _values(voices['note_hold_stored'])['hold_ticks'] != v['hold_ticks']
            or _values(voices['note_callback_set'])['update_callback'] != v['update_callback']):
        raise ValueError('Note field stores or this ordinary first-voice contract differs')
    # Require the existing canonical unsigned LONG base-relative sample binding.
    refs = [e.reference_interpretation for l in catalog.metadata.data_block_layouts
            if l.layout_id == instrument['layout_id'] for e in l.elements
            if (e.type_binding or {}).get('type_binding_id') == instrument['binding_id']]
    if (len(refs) != 1 or refs[0].get('reference_kind') != 'base_displacement_range'
            or refs[0].get('width') != 4 or refs[0].get('signed') is not False
            or refs[0].get('base_locator', {}).get('hunk') != 0):
        raise ValueError('Instrument sample lacks its canonical base-relative interpretation')
    offset = refs[0]['base_locator']['offset']+h['sample_offset']
    size = h['sample_length_words']*2
    member = owner.members['music-5']
    data = Path(member_path).read_bytes()
    assets = [a for a in owner.package['manifest']['files'] if a['kind'] == 'asset'
        and a.get('members') == ['music-5'] and a.get('source_section_index') == 0
        and a.get('source_offset') == offset and a.get('size') == size
        and a.get('classification') == 'sound_sample']
    if (not 0 <= offset < offset+size <= len(data) or len(assets) != 1
            or hashlib.sha256(data[offset:offset+size]).hexdigest() != assets[0]['sha256']):
        raise ValueError('Note sample lacks one exact existing assembly-owned PCM span')
    sample = member['context']['load_address']+offset
    if (_reg(by_name['note_lc_write'], 'a2') != 0xDFF0A0
            or _reg(by_name['note_lc_write'], 'a3') != sample):
        raise ValueError('LC source/destination registers differ from the typed sample')
    frame = return_frame_evidence(by_name)
    writes = publication_evidence(by_name, member['sha256'], sample, h['sample_length_words'])
    catalog._check()
    return {'schema_version': 1, 'kind': 'foft_bank5_note_start_observation',
        'scope': 'one_natural_first_pattern_note', 'revision': runner['revision'],
        'recipe_sha256': load['recipe_sha256'], 'phases_hit': load['phases_hit'],
        'member_sha256': member['sha256'], 'load_epoch': 1, 'receiver': placement,
        'instrument': instrument, 'receiver_schema_sha256': ventry['schema_sha256'],
        'instrument_schema_sha256': header['schema_sha256'],
        'sample': {'runtime_base': sample, 'source_offset': offset, 'size': size,
            'asset_name': assets[0]['name'], 'sha256': assets[0]['sha256']},
        'voice_after': v, 'return_frame': frame, 'paula_publication': writes,
        'all_note_or_callback_paths_closed': False, 'disk_verification_claimed': False}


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
