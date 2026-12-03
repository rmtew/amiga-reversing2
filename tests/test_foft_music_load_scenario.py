"""Normal controls and canonical member selection for replacement music."""

from amiga_reversing.tools.runtime_loaded_member import validate_action


def test_normal_music_author_uses_bounded_keys_and_no_authored_mapping():
    from amiga_reversing.tools.copperline_runtime import (
        validate_memory_goal,
    )
    from amiga_reversing.tools.copperline_session import validate_capture
    from amiga_reversing.tools.foft_music_load_scenario import build_scenario
    scenario = build_scenario()
    assert scenario['analysis_member_id'] == 'main'
    actions = []
    for phase in scenario['phases']:
        validate_capture(phase.get('capture', {}))
        if 'until_memory' in phase:
            validate_memory_goal(phase['until_memory'])
        assert 'loaded_member_plan' not in phase
        if 'loaded_member' in phase:
            validate_action(phase['loaded_member'])
            actions.append(phase['loaded_member']['action'])
    assert actions == ['begin', 'verify']
    assert [event['control'] for event in scenario['input_events'][-4:]] == ['key 95', 'key 64', 'key 77', 'key 68']



def synthetic_receipt_input():
    import hashlib
    import json

    from amiga_reversing.tools.foft_music_load_receipt import BANK_SHA256
    from amiga_reversing.tools.foft_music_load_scenario import build_scenario
    from amiga_reversing.tools.foft_original_media_inputs import CONTRACT
    recipe = build_scenario()
    phases = [{'name': p['name'], 'status': 'hit', 'capture': {'registers': {}, 'memory_reads': []}}
              for p in recipe['phases'][1:]]
    by_name = {p['name']: p for p in phases}
    def memory(name, address, raw):
        by_name[name]['capture']['memory_reads'].append({'address': hex(address), 'bytes': raw.hex()})
    def fields(values):
        return b''.join(v.to_bytes(4, 'big') for v in values)
    copied = fields([0x58000, 132, 0, 29578])
    returned = fields([0x5F38A, 137, 0, 0])
    begin = {'member_id': 'music-5', 'analysis_owner': 'music-5', 'source_member': 'main',
        'member_sha256': BANK_SHA256, 'owner_sha256': BANK_SHA256, 'size': 29578,
        'source_start': 0, 'source_end': 29578, 'runtime_base': 0x58000,
        'descriptor_address': 0x403F0, 'descriptor_size': 16, 'revision': 'synthetic-revision',
        'epoch': 1, 'scope': 'sampled_runtime_member', 'kind': 'loaded_member_observation',
        'code_execution_admitted': False, 'media_rebuild_verified': False, 'all_placement_coverage': None,
        'status': 'load_started', 'destination_sha256_before_load': 'a'*64,
        'descriptor_sha256': hashlib.sha256(copied).hexdigest()}
    by_name['selected_descriptor']['loaded_member_observation'] = begin
    by_name['replacement_before_init']['loaded_member_observation'] = {
        **begin, 'status': 'member_bytes_matched', 'installed_sha256': BANK_SHA256}
    by_name['load_selected_resource']['capture']['registers']['d0'] = '0x5'
    by_name['replacement_before_init']['capture']['registers']['d0'] = '0x1'
    by_name['replacement_initializer']['capture']['registers']['d0'] = '0x1'
    by_name['selected_descriptor']['capture']['registers'] = {
        'a0': '0x403f0', 'a1': '0x46dca', 'a3': '0x46dca', 'd1': '0xf'}
    memory('replacement_before_init', 0x46DDA, b'\x00\x09')
    memory('load_selected_resource', 0x46FEA, b'\x00\x01')
    for name, raw in [('descriptor_copied', copied), ('resource_load_return', returned),
                      ('replacement_before_init', returned)]:
        memory(name, 0x46DCA, raw)
    for name, offset, ret in [('replacement_initializer', 0x1036, 0x46F92),
            ('replacement_tick_body', 0x11AE, 0x10920), ('replacement_following_tick_body', 0x11AE, 0x10920)]:
        by_name[name].update(runtime_member={'member_id': 'music-5', 'analysis_owner': 'music-5',
            'epoch': 1, 'revision': 'synthetic-revision'},
            payload={'status': 'pc_matched', 'payload_sha256': BANK_SHA256,
                     'payload_offset': hex(offset), 'runtime_base': '0x58000'},
            pc=hex(0x58000+offset), stack_return_address=hex(ret), stop_event={'frame': 100})
    document = {'runner': {'kind': 'foft_original_media_scenario', 'status': 'ok', 'backend': 'copperline',
        'preflight': {'input_contract_satisfied': True}, 'machine_profile': 'a500ocs_512k',
        'revision': 'synthetic-revision', 'guest_memory_writes': 0, 'guest_register_writes': 0,
        'inputs_after': {k: {'status': 'verified', 'sha256': spec.hashes[0], 'size': spec.size}
            for k, spec in (('rom', CONTRACT.rom), ('runtime', CONTRACT.runtime), ('media', CONTRACT.media[0][1]))},
        'mount_provenance': {'contract_role': 'pinned_original_input', 'write_protected': True},
        'loaded_payloads': [{'member': s.member, 'byte_exact': True, 'sha256': s.sha256,
            'size': s.size, 'runtime_base': s.load_address} for s in CONTRACT.sources],
        'observation': {'scenario': {'phases': phases}}},
        'pc_resolution': {'status': 'mapped', 'canonical_row': {'source_offset': 0x11AE},
            'runtime_observation_view': {'mapping_source': 'verified_loaded_member_observation'}}}
    return document, (json.dumps(recipe, indent=2)+'\n').encode(), by_name


def test_safe_receipt_contains_only_qualified_hashes_controls_and_markers():
    import json

    from amiga_reversing.tools.foft_music_load_receipt import summarize
    document, recipe, _ = synthetic_receipt_input()
    receipt = summarize(document, recipe)
    assert receipt['phases_hit'] == 24
    assert receipt['runtime_end']-receipt['runtime_base'] == 29578
    assert not receipt['media_rebuild_verified_by_this_run']
    assert not receipt['audible_playback_verified']
    text = json.dumps(receipt)
    assert 'memory_reads' not in text and 'registers' not in text and 'bytes' not in receipt


def test_receipt_rejects_failed_goal_stale_mapping_or_false_scope():
    import pytest

    from amiga_reversing.tools.foft_music_load_receipt import summarize
    for name, field, value in [
        ('choice_nine', 'status', 'not_hit'),
        ('replacement_tick_body', 'payload', {'status': 'pc_matched', 'payload_sha256': '0'*64}),
        ('selected_descriptor', 'loaded_member_observation', {'scope': 'disk'}),
    ]:
        document, recipe, by_name = synthetic_receipt_input()
        by_name[name][field] = value
        with pytest.raises(ValueError, match='qualified|identity|code'):
            summarize(document, recipe)


def test_voice_stages_keep_member_scope_receiver_guards_and_existing_capture_budgets():
    from amiga_reversing.tools.copperline_bus_trace import validate_bus_trace
    from amiga_reversing.tools.copperline_runtime import validate_memory_access_watch
    from amiga_reversing.tools.copperline_session import validate_capture
    from amiga_reversing.tools.foft_music_load_scenario import (
        build_voice_dma_scenario,
        build_voice_scenario,
    )
    for builder in (build_voice_scenario, build_voice_dma_scenario):
        scenario = builder()
        for p in scenario['phases']:
            validate_capture(p.get('capture', {}))
            if 'memory_access_watch' in p:
                validate_memory_access_watch(p['memory_access_watch'])
                assert p['access_writer_stable_key'] == p['breakpoint_stable_key']
            if 'chip_bus_trace' in p:
                validate_bus_trace(p['chip_bus_trace'])
        voices = [p for p in scenario['phases'] if p['name'].startswith('voice_')]
        assert all(p['runtime_member_id'] == 'music-5' for p in voices)
        for p in voices[1:]:
            assert 's0:000003C0:instruction' in p['avoid_breakpoint_stable_keys']
    dma = build_voice_dma_scenario()
    assert len([p for p in dma['phases'] if 'memory_access_watch' in p]) == 3
    assert dma['phases'][-1]['name'] == 'after_voice_dma_tick'
