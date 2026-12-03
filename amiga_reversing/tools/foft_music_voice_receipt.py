"""Member-typed FoFT voice/instrument/Paula evidence, without raw captures."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from amiga_reversing.disasm.disk_set import DiskSet

from .copperline_bus_trace import read_bus_profile
from .foft_music_load_receipt import _summarize
from .foft_music_load_scenario import build_voice_dma_scenario, build_voice_scenario
from .runtime_record_observation import MemberRecordCatalog

VOICE_FIELDS = ('dma_mask', 'irq_mask', 'custom_offset', 'playback_phase', 'base_period',
    'period_slide_offset', 'period_modulation_offset', 'volume', 'hold_ticks',
    'update_callback', 'instrument_pointer')
INSTRUMENT_FIELDS = ('sample_offset', 'sample_length_words', 'volume_delta')


def _number(value):
    return int(value, 0) if isinstance(value, str) else value


def _values(record):
    return {name: field['value'] for name, field in record['fields'].items()}


def dma_evidence(by_name, member_sha, sample, sample_offset, sample_size, member_bytes, voice):
    """Actual qualified writes and independently decoded selected-window reads."""
    if (type(member_bytes) is not bytes or not 0 <= sample_offset < sample_offset+sample_size <= len(member_bytes)):
        raise ValueError('DMA comparison requires the complete bounded source sample bytes')
    writes = []
    for name, pc, address, value in (
        ('voice_dma_enable', 0x584A0, 0xDFF096, 0x8000 | voice['dma_mask']),
        ('voice_volume_write', 0x58408, 0xDFF0A8, min(voice['volume'], 64)),
        ('voice_period_write', 0x58418, 0xDFF0A6,
         (voice['base_period']+voice['period_slide_offset']+voice['period_modulation_offset']) & 0xFFFF),
    ):
        watch = by_name[name].get('memory_access_watch', {})
        access = (watch.get('stop_event') or {}).get('access', {})
        qualified = watch.get('writer_qualification', {})
        payload = watch.get('payload_at_access', {})
        if (watch.get('status') != 'hit' or watch.get('filter_confirmed') is not True
                or qualified.get('status') != 'verified' or qualified.get('source_offset') != pc-0x58000
                or qualified.get('runtime_address') != pc
                or payload.get('status') != 'pc_matched' or payload.get('payload_sha256') != member_sha
                or _number(payload.get('payload_offset')) != pc-0x58000
                or _number(payload.get('runtime_base')) != 0x58000
                or any(access.get(k) != v for k, v in (
                    ('access', 'write'), ('pc', pc), ('addr', address), ('size', 2), ('value', value)))):
            raise ValueError('Paula write lacks its actual member-qualified CPU writer or value')
        writes.append({'phase': name, 'pc': pc, 'address': address, 'size': 2,
                       'value': value, 'cck': access['position']['cck']})
    if not writes[0]['cck'] < writes[1]['cck'] < writes[2]['cck']:
        raise ValueError('DMA/VOL/PER write order differs')
    trace = by_name['sample_bus_tick'].get('chip_bus_trace', {})
    if trace.get('status') != 'captured':
        raise ValueError('Selected-sample bus interval was not captured')
    profile = read_bus_profile(Path(trace['profile_request']['path']), trace['ranges'], 2)
    if (profile != trace.get('profile') or profile.get('omitted_matching_records') != 0
            or profile['profile_summary'].get('samples_dropped') != 0):
        raise ValueError('Full bus sidecars do not independently reproduce the retained interval')
    reads = [r for r in profile['records'] if r['engine'] == 'audio' and r['subtype'] == 0
             and r['reg'] == 0xAA and r['access'] == 'read' and r['size'] == 2
             and sample <= r['address'] < sample+sample_size]
    if not reads:
        raise ValueError('No actual channel-zero fetch from the selected sample in this interval')
    offsets = []
    for record in reads:
        delta = record['address']-sample
        if (delta % 2 or delta+2 > sample_size or int(record['data'], 0) !=
                int.from_bytes(member_bytes[sample_offset+delta:sample_offset+delta+2], 'big')):
            raise ValueError('Selected DMA word differs from its exact assembly-owned sample span')
        offsets.append(delta)
    return {'source_qualified_writes': writes,
        'selected_sample_dma': {'channel': 0, 'register': 0xAA, 'transfers': len(reads),
            'first_offset': offsets[0], 'last_offset': offsets[-1],
            'contiguous_selected_sequence': all(b == a+2 for a, b in zip(offsets, offsets[1:], strict=False)),
            'all_words_match_existing_asset': True, 'independent_redecode_exact': True,
            'omitted_matching_records': 0,
            'frames': [{k: f[k] for k in ('frame', 'partial', 'slots_sha256', 'slots_bytes')}
                       for f in profile['frames']]},
        'full_sample_completion_verified': False, 'audible_drain_verified': False}


def summarize(document, recipe_bytes, owner, member_path):
    recipe = json.loads(recipe_bytes)
    dma = recipe == build_voice_dma_scenario()
    expected = build_voice_dma_scenario() if dma else build_voice_scenario()
    load = _summarize(document, recipe_bytes, expected, 0x11AE if dma else 0x41C)
    runner = document['runner']
    catalog = MemberRecordCatalog(owner, 'music-5', member_path, revision=runner['revision'])
    phases = runner['observation']['scenario']['phases']
    by_name = {p['name']: p for p in phases}
    names = [p['name'] for p in recipe['phases'] if p['name'].startswith('voice_')]
    voices, instruments = {}, {}
    for name in names:
        phase = by_name[name]
        voices[name] = catalog.capture(phase, 'Bank5Voice', 'a3', VOICE_FIELDS)
        if name not in ('voice_receiver_entry', 'voice_active_receiver'):
            instruments[name] = catalog.capture(phase, 'AudioInstrument', 'a2', INSTRUMENT_FIELDS)
    entry, call, returned = (voices[n] for n in ('voice_receiver_entry', 'voice_callback_call', 'voice_callback_return'))
    v0, vc, vr = map(_values, (entry, call, returned))
    if (len({v['address'] for v in voices.values()}) != 1
            or v0['playback_phase'] != 2 or vc['playback_phase'] != 2 or vr['playback_phase'] != 1
            or vc['hold_ticks'] != v0['hold_ticks']-1
            or vr['hold_ticks'] != vc['hold_ticks']
            or any(_values(v)['instrument_pointer'] != v0['instrument_pointer']
                   or _values(v)['update_callback'] != v0['update_callback'] for v in voices.values())):
        raise ValueError('The captured receiver, phase or callback/instrument contract differs')
    placement = catalog.locate(entry['address'], 'Bank5Voice')
    if (placement is None or placement['record_index'] != 0 or placement['record_count'] != 4
            or placement['stride'] != 40 or v0['dma_mask'] != 1
            or v0['irq_mask'] != 0x80 or v0['custom_offset'] != 0xA0):
        raise ValueError('This channel-zero probe requires its declared first voice receiver')
    header = instruments['voice_instrument_reloaded']
    header_placement = catalog.locate(header['address'], 'AudioInstrument')
    if (placement is None or header_placement is None or header['address'] != v0['instrument_pointer']
            or any(v['address'] != header['address'] or v['record_sha256'] != header['record_sha256']
                   for v in instruments.values())):
        raise ValueError('Instrument does not match one stable declared header at these observations')
    iv = _values(header)
    layouts = [l for l in catalog.metadata.data_block_layouts if l.layout_id == header_placement['layout_id']]
    refs = [e.reference_interpretation for l in layouts for e in l.elements
            if (e.type_binding or {}).get('type_binding_id') == header_placement['binding_id']]
    if (len(refs) != 1 or refs[0].get('reference_kind') != 'base_displacement_range'
            or refs[0].get('width') != 4 or refs[0].get('signed') is not False
            or refs[0].get('base_locator', {}).get('hunk') != 0):
        raise ValueError('Sample base lacks the canonical unsigned LONG range interpretation')
    base = refs[0]['base_locator']['offset']
    sample_offset = base+iv['sample_offset']
    sample_size = iv['sample_length_words']*2
    member = owner.members['music-5']
    if not 0 <= sample_offset < sample_offset+sample_size <= member['size']:
        raise ValueError('Instrument sample is outside the authenticated member')
    sample = member['context']['load_address']+sample_offset
    assets = [a for a in owner.package['manifest']['files'] if a['kind'] == 'asset'
        and a.get('members') == ['music-5'] and a.get('source_section_index') == 0
        and a.get('source_offset') == sample_offset and a.get('size') == sample_size
        and a.get('classification') == 'sound_sample']
    if len(assets) != 1:
        raise ValueError('Sample needs one exact assembly-owned PCM asset span')
    asset = assets[0]
    data = Path(member_path).read_bytes()
    if hashlib.sha256(data[sample_offset:sample_offset+sample_size]).hexdigest() != asset['sha256']:
        raise ValueError('Sample bytes differ from the published assembly asset')

    def reg(name, register):
        return _number(by_name[name]['capture']['registers'][register])
    def custom(name, offset):
        rows = list(by_name[name]['capture']['custom_registers'].values())
        matches = [r['value'] for r in rows if r['off'] == offset]
        if len(matches) != 1:
            raise ValueError('Required Paula register observation is absent or ambiguous')
        return matches[0]
    custom_base = 0xDFF000+vc['custom_offset']
    if (reg('voice_callback_call', 'a0') != vc['update_callback']
            or reg('voice_callback_call', 'a2') != header['address']
            or reg('voice_callback_call', 'a1') != custom_base
            or any(reg(n, 'a1') != custom_base or reg(n, 'a2') != header['address']
                   for n in ('voice_callback_return', 'voice_period_written'))
            or reg('voice_callback_return', 'a7') != reg('voice_callback_call', 'a7')
            or (custom('voice_callback_call', 0xA0)<<16 | custom('voice_callback_call', 0xA2)) != sample
            or custom('voice_callback_call', 0xA4) != iv['sample_length_words']
            or reg('voice_volume_write', 'd0') & 0xFFFF != min(vc['volume'], 64)
            or custom('voice_volume_written', 0xA8) != min(vc['volume'], 64)
            or reg('voice_period_write', 'd0') & 0xFFFF != (
                vc['base_period']+vc['period_slide_offset']+vc['period_modulation_offset']) & 0xFFFF
            or custom('voice_period_written', 0xA6) != reg('voice_period_write', 'd0') & 0xFFFF):
        raise ValueError('Pointer reload, call/return or Paula publication contract differs')
    result = {'schema_version': 1, 'kind': 'foft_bank5_voice_paula_observation',
        'scope': 'one_normal_cold_load_and_receiver', 'revision': runner['revision'],
        'recipe_sha256': load['recipe_sha256'], 'phases_hit': len(phases),
        'member_id': 'music-5', 'member_sha256': member['sha256'],
        'receiver': placement, 'receiver_schema_sha256': entry['schema_sha256'],
        'instrument': header_placement, 'instrument_schema_sha256': header['schema_sha256'],
        'callback_target': vc['update_callback'], 'callback_entry_observed': dma,
        'playback_phase_before_after': [vc['playback_phase'], vr['playback_phase']],
        'hold_before_after_helpers': [v0['hold_ticks'], vc['hold_ticks']],
        'sample': {'runtime_base': sample, 'size': sample_size, 'source_offset': sample_offset,
                   'asset_name': asset['name'], 'sha256': asset['sha256']},
        'paula': {'channel': 0, 'custom_base': custom_base, 'dma_mask': vc['dma_mask'],
            'irq_mask': vc['irq_mask'], 'length_words': iv['sample_length_words'],
            'voice_volume': vc['volume'], 'published_volume': custom('voice_volume_written', 0xA8),
            'period_before': custom('voice_period_write', 0xA6),
            'published_period': custom('voice_period_written', 0xA6),
            'dma_enabled_before_after_callback': [custom('voice_callback_call', 2)&vc['dma_mask'] != 0,
                                                  custom('voice_callback_return', 2)&vc['dma_mask'] != 0]},
        'sampled_a1_a2_a3_preserved_across_return': True,
        'all_voices_or_callbacks_closed': False, 'continuous_preservation_proved': False,
        'audible_output_verified': False, 'disk_verification_claimed': False}
    if dma and (reg('voice_callback_entry', 'a7') != reg('voice_callback_call', 'a7')-4
                or _number(by_name['voice_callback_entry']['pc']) != vc['update_callback']
                or _number(by_name['voice_callback_entry']['stack_return_address']) != 0x583EC):
        raise ValueError('Callback entry does not match this call and its stack successor')
    if dma:
        result.update(dma_evidence(by_name, member['sha256'], sample, sample_offset, sample_size, data, vc))
    catalog._check()
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--result', type=Path, required=True)
    p.add_argument('--scenario', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    args = p.parse_args()
    root = Path(__file__).resolve().parents[2]
    owner = DiskSet.load(root/'targets/amiga_raw_foft', project_root=root)
    member = root/'.amiga_reversing/disk-set-artifacts'/ (owner.members['music-5']['sha256']+'.bin')
    result = summarize(json.loads(args.result.read_bytes()), args.scenario.read_bytes(), owner, member)
    args.output.write_text(json.dumps(result, indent=2)+'\n')


if __name__ == '__main__':
    main()
