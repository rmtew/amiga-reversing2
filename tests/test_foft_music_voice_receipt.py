"""Synthetic invariants for qualified writes and selected-sample DMA evidence."""
import copy
import json

import pytest

from amiga_reversing.tools import foft_music_voice_receipt as receipt
from amiga_reversing.tools.foft_music_load_receipt import summarize as load_receipt
from amiga_reversing.tools.foft_music_load_scenario import build_voice_scenario


@pytest.fixture
def fixture(monkeypatch):
    sha = 'f'*64
    voice = {'dma_mask': 1, 'volume': 255, 'base_period': 530,
             'period_slide_offset': 0, 'period_modulation_offset': 0}
    by_name = {}
    for index, (name, pc, address, value) in enumerate((
        ('voice_dma_enable', 0x584A0, 0xDFF096, 0x8001),
        ('voice_volume_write', 0x58408, 0xDFF0A8, 64),
        ('voice_period_write', 0x58418, 0xDFF0A6, 530))):
        by_name[name] = {'memory_access_watch': {'status': 'hit', 'filter_confirmed': True,
            'stop_event': {'access': {'access': 'write', 'pc': pc, 'addr': address, 'size': 2,
                                     'value': value, 'position': {'cck': 100+index*100}}},
            'writer_qualification': {'status': 'verified', 'source_offset': pc-0x58000, 'runtime_address': pc},
            'payload_at_access': {'status': 'pc_matched', 'payload_sha256': sha,
                'payload_offset': hex(pc-0x58000), 'runtime_base': '0x58000'}}}
    data = bytes.fromhex('1020304050607080')
    profile = {'omitted_matching_records': 0, 'profile_summary': {'samples_dropped': 0},
        'records': [{'engine': 'audio', 'subtype': 0, 'reg': 0xAA, 'access': 'read', 'size': 2,
                     'address': 0x50000+i, 'data': hex(int.from_bytes(data[i:i+2], 'big'))}
                    for i in range(0, 8, 2)],
        'frames': [{'frame': f, 'partial': f == 5, 'slots_sha256': str(f)*64, 'slots_bytes': 100}
                   for f in (5, 6)]}
    by_name['sample_bus_tick'] = {'chip_bus_trace': {'status': 'captured',
        'profile_request': {'path': 'synthetic'}, 'ranges': [], 'profile': profile}}
    monkeypatch.setattr(receipt, 'read_bus_profile', lambda *a: copy.deepcopy(profile))
    return by_name, sha, data, voice, profile


def run(fixture):
    phases, sha, data, voice, _ = fixture
    return receipt.dma_evidence(phases, sha, 0x50000, 0, len(data), data, voice)


def test_actual_writes_and_source_matching_reads_do_not_claim_completion_or_audibility(fixture):
    r = run(fixture)
    assert [w['value'] for w in r['source_qualified_writes']] == [0x8001, 64, 530]
    assert r['selected_sample_dma']['transfers'] == 4
    assert r['selected_sample_dma']['contiguous_selected_sequence']
    assert not r['full_sample_completion_verified'] and not r['audible_drain_verified']
    assert 'data' not in json.dumps(r)


@pytest.mark.parametrize('change', ['writer', 'owner', 'value', 'direction', 'dropped', 'sample', 'channel'])
def test_readbacks_or_wrong_context_do_not_substitute_for_actual_qualified_writes_and_fetches(fixture, change):
    phases, _, _, _, profile = fixture
    watch = phases['voice_volume_write']['memory_access_watch']
    if change == 'writer':
        watch['stop_event']['access']['pc'] = 0x1234
    elif change == 'owner':
        watch['payload_at_access']['payload_sha256'] = '0'*64
    elif change == 'value':
        watch['stop_event']['access']['value'] = 63
    elif change == 'direction':
        watch['stop_event']['access']['access'] = 'read'
    elif change == 'dropped':
        profile['profile_summary']['samples_dropped'] = 1
    elif change == 'sample':
        profile['records'][0]['data'] = '0xffff'
    else:
        for record in profile['records']:
            record['subtype'] = 1
    with pytest.raises(ValueError, match='write|sidecars|DMA word|No actual'):
        run(fixture)


def test_original_load_receipt_does_not_silently_admit_extension_recipes():
    with pytest.raises(ValueError, match='exact supported normal-load recipe'):
        load_receipt({}, json.dumps(build_voice_scenario()).encode())
