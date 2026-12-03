"""Synthetic lineage checks; no game bytes, runtime state or media fixtures."""
import copy
import hashlib
import json

import pytest

from amiga_reversing.tools.foft_approach_scenario import build_scenario as approach
from amiga_reversing.tools.foft_object_draw_receipt import (
    callback_buffer_evidence,
    callback_entry_evidence,
    callback_return_evidence,
    producer_relation,
    summarize,
)
from amiga_reversing.tools.foft_object_draw_scenario import build_scenario


def fixture():
    n, i, j, sp, model = 7, 3, 1, 0xB000, 0x2000
    phase = {'capture': {'registers': {}, 'memory_reads': []}}
    phases = {}
    entry = copy.deepcopy(phase)
    entry['capture']['registers']['a7'] = sp
    entry['capture']['memory_reads'] = [{'address': sp, 'base_register': 'a7', 'offset': 0, 'bytes': '00000ed0'},
        {'address': 0x4F218, 'bytes': n.to_bytes(2, 'big').hex()}]
    phases['object_builder_entry'] = entry
    names = ('object_pointer_copy', 'object_model_reload', 'object_model_loaded',
             'object_header_word0', 'object_header_word1', 'object_header_word2', 'object_header_written')
    for name in names:
        p = copy.deepcopy(phase)
        p['capture']['registers'] = {'a0': 0x4E818+20*i, 'a1': 0xE816+12*j,
            'a2': 0x2B994+10*i, 'a4': 0x4ED18+20*i, 'a7': sp-38, 'a3': model, 'd4': 20*i, 'd7': n-1-i}
        p['capture']['memory_reads'] = [
            {'address': sp-38, 'base_register': 'a7', 'offset': 0,
                 'bytes': ((n-i+j).to_bytes(2, 'big')+bytes(36)+bytes.fromhex('00000ed0')).hex()},
            {'address': 0x2F094, 'bytes': n.to_bytes(2, 'big').hex()},
            {'address': 0x4E818+20*i, 'base_register': 'a0', 'offset': 0, 'bytes': (bytes(16)+model.to_bytes(4, 'big')).hex()},
            {'address': 0xE816+12*j, 'base_register': 'a1', 'offset': 0,
                 'bytes': (bytes(6)+model.to_bytes(4, 'big')+bytes(2)).hex()}]
        p['payload'] = {'payload_sha256': '0'*64}
        phases[name] = p
    for k, (name, pc) in enumerate(zip(names[3:6], (0x2A72A, 0x2A72E, 0x2A732), strict=True)):
        phases[name]['memory_access_watch'] = {'status': 'hit', 'filter_confirmed': True,
            'writer_qualification': {'status': 'verified', 'source_offset': pc-0x800, 'runtime_address': pc},
            'payload_at_access': {'status': 'pc_matched', 'runtime_base': 0x800,
                'payload_offset': pc-0x800, 'payload_sha256': '0'*64},
            'stop_event': {'access': {'pc': pc, 'addr': model-6+2*k, 'size': 2,
                'access': 'write', 'value': k+1, 'position': {'cck': 10+k}}}}
    records = {'state': {'fields': {'modelAddress': {'value': model}, 'marker': {'value': 0}}},
        'orientation': {'fields': {f'orientation{k}': {'value': k+1} for k in range(3)}},
        'header_after': {'fields': {f'orientation{k}': {'value': k+1} for k in range(3)}}}
    return phases, records


def test_observed_source_output_stack_and_three_distinct_word_writers_compose():
    p, r = fixture()
    result = producer_relation(p, r)
    assert (result['source_index'], result['output_index'], result['input_count']) == (3, 1, 7)
    assert len(result['actual_word_writes']) == 3
    assert not result['global_count_bound_or_continuous_preservation_proved']


@pytest.mark.parametrize('change', ['state_stride', 'output_stride', 'marker', 'count',
    'stack', 'frozen', 'cursor', 'copy', 'reload', 'writer', 'width', 'domain', 'order', 'header'])
def test_a_similar_pointer_does_not_substitute_for_actual_producer_lineage(change):
    p, r = fixture()
    first = p['object_pointer_copy']['capture']
    if change == 'state_stride': first['registers']['d4'] += 1
    elif change == 'output_stride': first['registers']['a1'] += 1
    elif change == 'marker': r['state']['fields']['marker']['value'] = 0xF0F0
    elif change == 'count': p['object_builder_entry']['capture']['memory_reads'][1]['bytes'] = '0041'
    elif change == 'stack': first['memory_reads'][0]['bytes'] = '0000'+first['memory_reads'][0]['bytes'][4:]
    elif change == 'frozen': first['memory_reads'][1]['bytes'] = '0006'
    elif change == 'cursor': first['registers']['a4'] += 20
    elif change == 'copy': p['object_model_reload']['capture']['memory_reads'][3]['bytes'] = '00'*12
    elif change == 'reload': p['object_model_loaded']['capture']['registers']['a3'] += 4
    elif change == 'header': r['header_after']['fields']['orientation2']['value'] = 9
    else:
        w = p['object_header_word1']['memory_access_watch']
        if change == 'writer': w['writer_qualification']['source_offset'] += 2
        elif change == 'width': w['stop_event']['access']['size'] = 4
        elif change == 'domain': w['payload_at_access']['runtime_base'] = 0x58000
        else: w['stop_event']['access']['position']['cck'] = 9
    with pytest.raises(ValueError, match='Producer|Observed|Separate|Header|Three|Published'):
        producer_relation(p, r)


@pytest.mark.parametrize('aligned', [False, True])
def test_recipe_reuses_normal_controls_and_keeps_guards_and_read_budgets(aligned):
    recipe, base = build_scenario(aligned=aligned), approach()
    assert recipe['input_events'] == (base['input_events'] if aligned else base['input_events'][:3])
    prefix = base['phases'] if aligned else base['phases'][:8]
    assert recipe['phases'][:len(prefix)] == prefix
    for phase in recipe['phases'][len(prefix):]:
        reads = phase['capture']['memory_reads']
        assert len(reads) <= 16 and all(1 <= r['size'] <= 64 for r in reads)
        assert phase['max_frames'] == 128
    call = next(p for p in recipe['phases'] if p['name'] == 'object_callback_call')
    assert 's0:0000E004:instruction' in call['avoid_breakpoint_stable_keys']
    changed = copy.deepcopy(recipe);changed['input_events'] = []
    with pytest.raises(ValueError, match='exact normal-control'):
        summarize({}, json.dumps(changed).encode(), None, None, aligned=aligned)


def test_bounded_continued_pitch_is_normal_input_without_planet_alignment_claim():
    recipe = build_scenario(aligned=True, extra_pitch=64)
    names = [p['name'] for p in recipe['phases']]
    assert 'pitch_rest_64' in names and 'object_pitch_rest_64' in names
    assert 'settled_forward_alignment' not in names and 'approach_speed_checked' not in names
    events = recipe['input_events']
    assert all(e['after_phase'] in names and e['release_after_phase'] in names for e in events)
    assert len([e for e in events if e['after_phase'].startswith('object_pitch_')]) == 63
    assert all(e['control'] == 'port1 up' for e in events if e['after_phase'].startswith('object_pitch_'))


@pytest.mark.parametrize(('aligned', 'extra'), [(False, 1), (True, -1), (True, 65), (True, True), (True, 1.0)])
def test_continued_pitch_does_not_expand_into_an_unbounded_input_surface(aligned, extra):
    with pytest.raises(ValueError, match='bounded'):
        build_scenario(aligned=aligned, extra_pitch=extra)


@pytest.mark.parametrize('change', [None, 'sp', 'frame', 'short', 'count'])
def test_return_frame_is_checked_but_count_samples_are_not_global_invariants(change):
    call = {'capture': {'registers': {'a7': 0x1000, 'a0': 0x2000, 'a1': 0x3000},
        'memory_reads': [{'address': 0x1000, 'base_register': 'a7', 'offset': 0,
                          'bytes': bytes(range(64)).hex()},
                         *[{'address': a, 'bytes': '0002'} for a in (0x4F218, 0x2F094, 0x4E726)]]}}
    returned = copy.deepcopy(call)
    returned['capture']['registers'].update(a0=0x4000, a1=0x5000)
    if change == 'sp': returned['capture']['registers']['a7'] += 4
    elif change == 'frame': returned['capture']['memory_reads'][0]['bytes'] = 'ff'*64
    elif change == 'short': returned['capture']['memory_reads'][0]['bytes'] = '00'*63
    elif change == 'count': returned['capture']['memory_reads'][3]['bytes'] = '0001'
    if change in {'sp', 'frame', 'short'}:
        with pytest.raises(ValueError, match='frame|coverage'):
            callback_return_evidence(call, returned)
    else:
        evidence = callback_return_evidence(call, returned)
        assert evidence['saved_frame_equal_at_return']
        assert evidence['receiver_register_samples']['a1'] == [0x3000, 0x5000]
        assert not evidence['outer_movem_restore_independently_observed']
        assert not evidence['backup_preservation_across_callback_observed']
        assert evidence['count_samples_before_after']['0x4e726'] == [2, 1 if change == 'count' else 2]


def entry_fixture():
    source = bytearray(b'\xaa'*0xE100)
    source[32:96] = bytes(range(64))
    sha = hashlib.sha256(source).hexdigest()
    call = {'capture': {'registers': {'a0': 0xE816, 'a1': 0x820, 'a7': 0x1000}},
        'payload': {'payload_sha256': sha}, 'stop_event': {'retired_instructions': 100}}
    call['memory_access_watch'] = {
        'status': 'hit', 'filter_confirmed': True,
        'writer_qualification': {'status': 'verified', 'source_offset': 0xE00E, 'runtime_address': 0xE80E},
        'payload_at_access': {'status': 'pc_matched', 'payload_sha256': sha,
                              'runtime_base': 0x800, 'payload_offset': 0xE00E},
        'payload_at_stop': {'status': 'pc_matched', 'payload_sha256': sha,
            'runtime_base': 0x800, 'payload_offset': 32, 'matching_offsets': ['0x20']},
        'stop_event': {'reason': 'mmio', 'pc': 0x820, 'frame': 10, 'cck': 200,
            'retired_instructions': 101, 'access': {'pc': 0xE80E, 'addr': 0xFFE,
                'size': 2, 'value': 0xE810, 'access': 'write'}},
        'registers': {'pc': 0x820, 'a0': 0xE816, 'a1': 0x820, 'a7': 0xFFC},
        'capture': {'registers': {'a0': 0xE816, 'a1': 0x820, 'a7': 0xFFC},
            'memory_reads': [
                {'address': 0x820, 'base_register': 'a1', 'offset': 0, 'bytes': bytes(range(64)).hex()},
                {'address': 0xFFC, 'base_register': 'a7', 'offset': 0,
                 'bytes': (bytes.fromhex('0000e810')+bytes(range(60))).hex()}]}}
    return call, bytes(source)


@pytest.mark.parametrize('kind', ['low_word', 'long'])
def test_actual_stack_write_exposes_a_unique_raw_target_without_code_admission(kind):
    call, source = entry_fixture()
    if kind == 'long':
        call['memory_access_watch']['stop_event']['access'].update(addr=0xFFC, size=4)
    entry = callback_entry_evidence(call, source)
    assert entry['pc'] == 0x820 and entry['source_offset'] == 32
    assert entry['entry_sp'] == 0xFFC and entry['pushed_return_pc'] == 0xE810
    assert entry['one_instruction_retired'] and not entry['code_admission']
    assert not entry['all_targets_or_continuous_preservation_proved']


@pytest.mark.parametrize('change', ['writer', 'address', 'width', 'value', 'entry',
    'sp', 'retired', 'capture', 'high_return_word', 'source', 'domain', 'ambiguous'])
def test_entry_is_not_inferred_from_a_callback_value_or_one_stack_word_alone(change):
    call, source = entry_fixture()
    w = call['memory_access_watch']
    if change == 'writer': w['writer_qualification']['runtime_address'] += 2
    elif change == 'address': w['stop_event']['access']['addr'] -= 2
    elif change == 'width': w['stop_event']['access']['size'] = 4
    elif change == 'value': w['stop_event']['access']['value'] = 0xE80E
    elif change == 'entry': w['stop_event']['pc'] = 0x10900
    elif change == 'sp': w['registers']['a7'] -= 2
    elif change == 'retired': w['stop_event']['retired_instructions'] += 1
    elif change == 'capture': w['capture']['registers']['a1'] += 2
    elif change == 'high_return_word':
        read = w['capture']['memory_reads'][1]
        read['bytes'] = 'ffff'+read['bytes'][4:]
    elif change == 'source': source = bytes(len(source))
    elif change == 'domain': w['payload_at_stop']['runtime_base'] = 0x58000
    else:
        source = bytearray(source);source[256:320] = source[32:96];source = bytes(source)
        sha = hashlib.sha256(source).hexdigest()
        for p in (call['payload'], w['payload_at_access'], w['payload_at_stop']): p['payload_sha256'] = sha
    with pytest.raises(ValueError, match='entry|Entry'):
        callback_entry_evidence(call, source)


def test_entry_watch_is_only_the_original_callers_cpu_stack_write():
    ordinary = build_scenario(aligned=True, extra_pitch=64)
    observed = build_scenario(aligned=True, extra_pitch=64, observe_entry=True)
    assert ordinary['input_events'] == observed['input_events']
    changed = next(p for p in observed['phases'] if p['name'] == 'object_callback_call')
    watch = changed.pop('memory_access_watch')
    assert changed.pop('access_writer_stable_key') == 's0:0000E00E:instruction'
    assert watch == {'address': {'base_register': 'a7', 'offset': -2},
        'engine': 'cpu', 'access': 'write', 'length': 2, 'wait_seconds': 10}
    assert observed == ordinary


@pytest.mark.parametrize('change', [None, 'view', 'backup', 'outside_prefix', 'count', 'missing', 'large'])
def test_callback_buffers_keep_differences_and_do_not_promote_samples_to_preservation(change):
    reads = [{'address': 0x4E726, 'bytes': '0001'},
        *[{'address': base+i, 'bytes': bytes(range(i, i+64)).hex()}
          for base in (0xE816, 0xEB16) for i in range(0, 256, 64)]]
    before = {'capture': {'memory_reads': reads}}
    after = copy.deepcopy(before)
    if change in {'view', 'backup', 'outside_prefix'}:
        index = 1 if change == 'view' else 5 if change == 'backup' else 4
        data = bytearray.fromhex(after['capture']['memory_reads'][index]['bytes'])
        data[0] ^= 0xFF
        after['capture']['memory_reads'][index]['bytes'] = data.hex()
    elif change == 'count': after['capture']['memory_reads'][0]['bytes'] = '0002'
    elif change == 'large': after['capture']['memory_reads'][0]['bytes'] = '0011'
    elif change == 'missing': after['capture']['memory_reads'].pop()
    if change in {'large', 'missing'}:
        with pytest.raises(ValueError, match='window|coverage'):
            callback_buffer_evidence(before, after)
    else:
        result = callback_buffer_evidence(before, after)
        assert result['entry_count_copy_bytes'] == 16
        assert result['return_count_copy_bytes'] == (32 if change == 'count' else 16)
        assert result['view_changed_offsets'] == ([0] if change == 'view' else [])
        assert result['backup_changed_offsets'] == ([0] if change == 'backup' else [])
        assert result['captured_view_window_equal'] is (change not in {'view', 'outside_prefix'})
        assert result['captured_backup_window_equal'] is (change != 'backup')
        assert not result['continuous_preservation_or_global_bound_proved']
        assert result['counts_equal'] is (change != 'count')


def test_buffer_recipe_adds_only_eight_bounded_reads_to_call_and_return():
    base = build_scenario(aligned=True, extra_pitch=64, observe_entry=True)
    measured = build_scenario(aligned=True, extra_pitch=64, observe_entry=True, capture_buffers=True)
    assert base['input_events'] == measured['input_events']
    for a, b in zip(base['phases'], measured['phases'], strict=True):
        if a['name'] in {'object_callback_call', 'object_callback_return'}:
            reads = b['capture']['memory_reads']
            assert len(reads) == 15 and all(r['size'] <= 64 for r in reads)
            assert reads[:7] == a['capture']['memory_reads']
            b['capture']['memory_reads'] = reads[:7]
        assert a == b


@pytest.mark.parametrize('last_status', ['hit','timeout'])
def test_complete_receipt_keeps_phase_status_after_shared_qualification(monkeypatch,last_status):
    from amiga_reversing.tools import foft_object_draw_receipt as module
    names=('object_builder_entry','object_pointer_copy','object_model_reload','object_model_loaded',
        'object_header_word0','object_header_word1','object_header_word2','object_header_written')
    observed={n:{'name':n,'status':'hit'}for n in names}
    phases=list(observed.values())+[{'name':'next_target','status':last_status}]
    runner={'revision':'fixture','status':'ok','observation':{'scenario':{'phases':phases}}}
    class Catalog:
        def capture(self,p,shape,*args,**kwargs):return {'address':0x1000,'type_name':shape}
        def locate(self,*args):return {}
    monkeypatch.setattr(module,'qualify_original_recipe',lambda *args:(Catalog(),observed,runner))
    monkeypatch.setattr(module,'producer_relation',lambda *args:{})
    result=module.summarize({},b'{}',None,None)
    assert result['retained_hit_phases']==len(names)
    assert result['next_unreached_phase']==('next_target'if last_status!='hit'else None)
    assert result['last_retained_hit']=='object_header_written'
