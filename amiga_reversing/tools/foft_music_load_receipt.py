"""Reduce a private normal-load run to checked, byte-free FoFT evidence."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from .foft_music_load_scenario import build_scenario
from .foft_original_media_inputs import CONTRACT

BANK_SHA256 = '3fa229a343d5fa6e050abc696911c36e55d5ee96cc7b2d852dbdd4404b299190'


def summarize(document, recipe_bytes):
    return _summarize(document, recipe_bytes, build_scenario(), 0x11AE)


def _summarize(document, recipe_bytes, expected_recipe, terminal_offset, *, choice=9):
    base = build_scenario(choice=choice)
    subsong = {9: 1, 17: 0}[choice]
    recipe = json.loads(recipe_bytes)
    # A known continuation may observe inside a tick, before its normal return.
    # Every protected phase must still occur unchanged, exactly once, in order.
    base_names = {p['name'] for p in base['phases']}
    retained = [p for p in recipe['phases'] if p['name'] in base_names]
    if (recipe != expected_recipe or retained != base['phases']
            or recipe['input_events'] != base['input_events']):
        raise ValueError('Receipt requires the exact supported normal-load recipe')
    runner = document['runner']
    phases = runner.get('observation', {}).get('scenario', {}).get('phases', [])
    names = [p['name'] for p in recipe['phases'][1:]]
    if (runner.get('kind') != 'foft_original_media_scenario' or runner.get('backend') != 'copperline'
            or runner.get('preflight', {}).get('input_contract_satisfied') is not True
            or runner.get('machine_profile') != 'a500ocs_512k'
            or runner.get('status') != 'ok' or [p.get('name') for p in phases] != names
            or any(p.get('status') != 'hit' for p in phases)
            or runner.get('guest_memory_writes') != 0 or runner.get('guest_register_writes') != 0
            or any(v.get('status') != 'verified' for v in runner.get('inputs_after', {}).values())
            or set(runner.get('inputs_after', {})) != {'rom', 'runtime', 'media'}
            or runner.get('mount_provenance', {}).get('contract_role') != 'pinned_original_input'
            or runner.get('mount_provenance', {}).get('write_protected') is not True):
        raise ValueError('Receipt requires a complete qualified cold original-media run')
    for name, identity in (('rom', CONTRACT.rom), ('runtime', CONTRACT.runtime),
                           ('media', CONTRACT.media[0][1])):
        actual = runner['inputs_after'][name]
        if (actual.get('sha256') not in identity.hashes
                or (identity.size is not None and actual.get('size') != identity.size)):
            raise ValueError('Pinned runtime/ROM/media identity differs after execution')
    loaded = runner['loaded_payloads']
    for spec in CONTRACT.sources:
        if len([p for p in loaded if p.get('member') == spec.member
                and p.get('byte_exact') is True and p.get('sha256') == spec.sha256
                and p.get('size') == spec.size and p.get('runtime_base') == spec.load_address]) != 1:
            raise ValueError('Original boot/main handoff is not authenticated')
    by_name = {p['name']: p for p in phases}

    def number(value):
        return int(value, 0) if isinstance(value, str) else value

    def register(name, reg):
        return number(by_name[name]['capture']['registers'][reg])

    def memory(name, address, size):
        matching = [r for r in by_name[name]['capture']['memory_reads']
                    if number(r['address']) == address and len(bytes.fromhex(r['bytes'])) == size]
        if len(matching) != 1:
            raise ValueError('Required source-bound capture is absent or ambiguous')
        return bytes.fromhex(matching[0]['bytes'])

    begin = by_name['selected_descriptor']['loaded_member_observation']
    verified = by_name['replacement_before_init']['loaded_member_observation']
    expected = {'member_id': 'music-5', 'analysis_owner': 'music-5', 'source_member': 'main',
        'member_sha256': BANK_SHA256, 'owner_sha256': BANK_SHA256, 'size': 29578,
        'source_start': 0, 'source_end': 29578, 'runtime_base': 0x58000,
        'descriptor_address': 0x403F0, 'descriptor_size': 16,
        'revision': runner['revision'], 'epoch': 1, 'scope': 'sampled_runtime_member',
        'kind': 'loaded_member_observation', 'code_execution_admitted': False,
        'media_rebuild_verified': False, 'all_placement_coverage': None}
    if (any(any(r.get(k) != v for k, v in expected.items()) for r in (begin, verified))
            or begin.get('status') != 'load_started' or verified.get('status') != 'member_bytes_matched'
            or verified.get('installed_sha256') != BANK_SHA256
            or not isinstance(begin.get('destination_sha256_before_load'), str)
            or begin['destination_sha256_before_load'] == BANK_SHA256):
        raise ValueError('Replacement identity, change or load epoch is not established')
    if (register('load_selected_resource', 'd0') & 0xFFFF != 5
            or register('replacement_before_init', 'd0') & 0xFF != subsong
            or register('replacement_initializer', 'd0') & 0xFF != subsong
            or register('selected_descriptor', 'a0') != 0x403F0
            or register('selected_descriptor', 'a1') != 0x46DCA
            or register('selected_descriptor', 'a3') != 0x46DCA
            or register('selected_descriptor', 'd1') & 0xFFFF != 15
            or memory('replacement_before_init', 0x46DDA, 2) != choice.to_bytes(2, 'big')
            or memory('load_selected_resource', 0x46FEA, 2) != subsong.to_bytes(2, 'big')):
        raise ValueError('Normal choice/subsong/descriptor contract differs')
    def work(name):
        raw = memory(name, 0x46DCA, 16)
        return [int.from_bytes(raw[i:i+4], 'big') for i in range(0, 16, 4)]
    copied, returned, preinit = map(work, ('descriptor_copied', 'resource_load_return', 'replacement_before_init'))
    if (hashlib.sha256(memory('descriptor_copied', 0x46DCA, 16)).hexdigest() != begin.get('descriptor_sha256')
            or copied[0] != 0x58000 or copied[2:] != [0, 29578]
            or returned != preinit or returned[0] != 0x5F38A
            or returned[1] != copied[1]+5 or returned[2:] != [0, 0]):
        raise ValueError('Reader destination, remaining count or five-fragment completion differs')
    code = []
    for name, offset, return_pc in (
        ('replacement_initializer', 0x1036, 0x46F92),
        ('replacement_tick_body', 0x11AE, 0x10920),
        ('replacement_following_tick_body', 0x11AE, 0x10920),
    ):
        p = by_name[name]
        payload = p.get('payload', {})
        if (p.get('runtime_member') != {'member_id': 'music-5', 'analysis_owner': 'music-5',
                'epoch': 1, 'revision': runner['revision']}
                or payload.get('status') != 'pc_matched' or payload.get('payload_sha256') != BANK_SHA256
                or number(payload.get('payload_offset')) != offset
                or number(payload.get('runtime_base')) != 0x58000
                or number(p.get('pc')) != 0x58000+offset
                or number(p.get('stack_return_address')) != return_pc):
            raise ValueError('Replacement code or its normal caller is not qualified')
        code.append({'phase': name, 'pc': 0x58000+offset, 'source_offset': offset,
                     'return_pc': return_pc, 'frame': p['stop_event']['frame']})
    resolution = document.get('pc_resolution', {})
    if (resolution.get('status') != 'mapped'
            or resolution.get('canonical_row', {}).get('source_offset') != terminal_offset
            or resolution.get('runtime_observation_view', {}).get('mapping_source') != 'verified_loaded_member_observation'):
        raise ValueError('Terminal PC is not mapped to the observed replacement owner')
    return {'schema_version': 1, 'kind': 'foft_normal_replacement_bank_observation',
        'scope': 'one_cold_original_media_run', 'revision': runner['revision'],
        'emulator': 'Copperline 1.0.0', 'machine_profile': runner['machine_profile'],
        'input_sha256': {k: v['sha256'] for k, v in runner['inputs_after'].items()},
        'recipe_sha256': hashlib.sha256(recipe_bytes).hexdigest(), 'phases_hit': len(phases),
        'member_id': 'music-5', 'sha256': BANK_SHA256, 'size': 29578,
        'runtime_base': 0x58000, 'runtime_end': 0x5F38A,
        'previous_destination_sha256': begin['destination_sha256_before_load'],
        'descriptor_runtime_address': 0x403F0, 'copied_reader_fields': copied,
        'returned_reader_fields': returned, 'menu_choice': choice, 'subsong': subsong,
        'initializer_subsong_argument_low_byte': subsong,
        'replacement_code': code, 'normal_tick_return_pc': 0x10920,
        'guest_memory_writes': 0, 'guest_register_writes': 0,
        'media_rebuild_verified_by_this_run': False, 'audible_playback_verified': False,
        'limits': ['Not other banks/subsongs or all-input callback closure.',
                   'Not continuous data preservation or IRQ/DMA/audio-output lifetime.',
                   'Whole-member identity is before initialization; later code stops are fresh code checks.',
                   'Disk reconstruction is independently verified, not proved by this runtime receipt.']}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--result', type=Path, required=True)
    parser.add_argument('--scenario', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    receipt = summarize(json.loads(args.result.read_bytes()), args.scenario.read_bytes())
    args.output.write_text(json.dumps(receipt, indent=2)+'\n')


if __name__ == '__main__':
    main()
