"""Synthetic face/span and PAL-tail checks; no original bytes or media."""
import copy
import struct

import pytest

from amiga_reversing.tools.foft_face_span_receipt import (
    expand_span_records,
    projection_sample,
)
from amiga_reversing.tools.foft_face_span_scenario import build_scenario
from amiga_reversing.tools.foft_face_tail_overlap import interval_counts, native_clock
from amiga_reversing.tools.foft_object_draw_scenario import build_scenario as original


def test_span_expansion_preserves_every_skipped_word_and_exact_extent():
    start, end, gaps = list(range(16)), list(range(32, 48)), list(range(320))
    data = expand_span_records(start, end, gaps)
    assert len(data) == 2560
    for i in range(320):
        assert struct.unpack_from('>4H', data, i*8) == (2*(i//16), start[i%16], end[i%16], i)


@pytest.mark.parametrize('change', ['short_seed', 'long_seed', 'short_gaps', 'negative', 'wide', 'bool'])
def test_span_contract_rejects_wrong_shapes_and_values(change):
    a, b, gaps = [1]*16, [2]*16, [3]*320
    if change == 'short_seed': a.pop()
    elif change == 'long_seed': b.append(0)
    elif change == 'short_gaps': gaps.pop()
    elif change == 'negative': a[0] = -1
    elif change == 'wide': gaps[0] = 65536
    else: b[0] = True
    with pytest.raises(ValueError, match='span seed shape'): expand_span_records(a, b, gaps)


def projected():
    return struct.pack('>5h', -3, 2, 256, 157, 62)*12


def test_projection_checks_sample_not_all_entry_bounds():
    result = projection_sample(projected())
    assert result['rows_checked'] == 12 and result['stride'] == 10
    assert result['screen_x_range'] == [157, 157]
    assert not result['allocation_or_all_caller_bounds_proved']


@pytest.mark.parametrize('data', [bytes(119), bytes(120), struct.pack('>5h', 1, 1, 1, 0, 0)*12,
    struct.pack('>5h', 32767, 1, 1, 0, 0)*12])
def test_projection_rejects_incomplete_zero_divisor_overflow_or_wrong_results(data):
    with pytest.raises(ValueError, match='projection|sample'): projection_sample(data)


@pytest.mark.parametrize(('tail', 'writer'), [(False,False),(True,False),(True,True)])
def test_scenarios_keep_original_normal_input_and_bounded_observation(tail, writer):
    recipe = build_scenario(tail=tail, writer=writer)
    baseline = original(aligned=True, extra_pitch=64, observe_entry=True, capture_buffers=True)
    assert recipe['phases'][:len(baseline['phases'])-1] == baseline['phases'][:-1]
    for phase in recipe['phases']:
        reads = phase.get('capture', {}).get('memory_reads', [])
        assert len(reads) <= 16 and all(1 <= r['size'] <= 64 for r in reads)
    face = next(p for p in recipe['phases'] if p['name'] == 'face_span_input')
    assert face['breakpoint_stable_key'] == 's0:00019024:instruction'
    assert [w['length'] for w in face['source_window_hashes']] == [120, 2560, 1024, 2]
    if tail:
        assert recipe['phases'][-1]['breakpoint_stable_key'] == 's0:0000AC3A:instruction'
    if writer:
        assert 'chip_bus_trace' not in recipe['phases'][-1]
        assert recipe['phases'][-1]['memory_access_watch']['address'] == 0xE816
    assert not any('register_writes' in p or 'memory_writes' in p for p in recipe['phases'])


def test_writer_requires_return_and_bank_path():
    with pytest.raises(ValueError, match='natural tail'): build_scenario(writer=True)


def clock(frame=10, row=20, col=30):
    return {'frame': frame, 'vpos': row, 'hpos': col, 'cck': frame*71051+row*227+col}


@pytest.mark.parametrize('change', ['cck', 'vpos', 'hpos', 'missing', 'bool'])
def test_native_clock_does_not_guess_container_mapping(change):
    e = clock()
    if change == 'cck': e['cck'] += 1
    elif change == 'vpos': e['vpos'] = 313
    elif change == 'hpos': e['hpos'] = 227
    elif change == 'missing': del e['frame']
    else: e['frame'] = True
    with pytest.raises(ValueError, match='Native'): native_clock(e)


def profile():
    return {'frames': [{'frame': i, 'partial': i==11} for i in range(11,15)], 'records': [
        {'frame': 12, 'row': 1, 'hpos': 2, 'ranges': ['view'], 'engine': 'cpu', 'access': 'write'},
        {'frame': 13, 'row': 1, 'hpos': 2, 'ranges': ['backup'], 'engine': 'cpu', 'access': 'write'}]}


def test_tail_counts_only_complete_covered_native_interval():
    result = interval_counts(profile(), 11*71051, 12*71051)
    assert result['write_transfers'] == 1
    assert result['first_write_cck'] == 11*71051+229
    assert result['counts'][0]['range'] == 'view'
    assert result['replay_sample_only_not_original_run_tail_capture']


@pytest.mark.parametrize('change', ['partial', 'gap', 'outside', 'empty'])
def test_tail_refuses_unrecorded_or_noncontiguous_interval(change):
    p = copy.deepcopy(profile()); start, end = 11*71051, 12*71051
    if change == 'partial': p['frames'][1]['partial'] = True
    elif change == 'gap': p['frames'].pop(2)
    elif change == 'outside': start = 10*71051
    else: end = start
    with pytest.raises(ValueError, match='interval|full frames'): interval_counts(p, start, end)


def initializer_fixture():
    pcs = [0x190F4, 0x190F6, 0x190FC, 0x19100, 0x19104, 0x19106, 0x19108,
           0x1910C, 0x1910E, 0x19110, 0x19112, 0x19114, 0x19116, 0x19118,
           0x1911C, 0x1911E, 0x19122, 0x19126, 0x1912A, 0x1912C]
    names = ['moveq', 'lea', 'lea', 'lea', 'move', 'lsr', 'andi', 'move', 'move',
             'move', 'addq', 'addq', 'move', 'andi', 'bne', 'lea', 'lea', 'cmp', 'bne', 'rts']
    def reg(name, width=2, write=False):
        return {'direct_register': name, 'width_bytes': width, 'memory': False,
                'access': 'register_write' if write else 'register_read'}
    def imm(value): return {'immediate_value': value}
    def memory(base):
        return {'memory': True, 'access': 'memory_read', 'width_bytes': 2,
                'base_register': base, 'displacement_known': True,
                'displacement': 0, 'ea_update': 1}
    rows = [{'source_offset': pc-0x800, 'size': end-pc, 'mnemonic': name,
             'provenance': 'accepted_instruction', 'operand_facts': [], 'address_evidence': []}
            for pc, end, name in zip(pcs, pcs[1:]+[0x1912E], names, strict=True)]
    at = dict(zip(pcs, rows, strict=True))
    at[0x190F4]['operand_facts'] = [imm(0), reg('D7', 4, True)]
    for pc, target, dest in [(0x190F6,0x186F4,'A0'),(0x190FC,0x1912E,'A1'),
            (0x19100,0x1914E,'A2'),(0x1911E,0x1912E,'A1'),(0x19122,0x1914E,'A2')]:
        p = {'memory': True, 'width_bytes': 4}
        if pc != 0x190F6:
            p.update(pc_relative=True, displacement_known=True, displacement=target-pc-2)
        else:
            at[pc]['address_evidence'] = [{'operand_index':0,'has_address':True,'address':target}]
        at[pc]['operand_facts'] = [p, reg(dest,4,True)]
    for pc, val, dest in [(0x19106,3,'D0'),(0x19108,65534,'D0'),(0x19112,2,'A0'),
            (0x19114,1,'D7'),(0x19118,15,'D0'),(0x19126,320,'D7')]:
        at[pc]['operand_facts'] = [imm(val), reg(dest,write=pc!=0x19126)]
    for pc in [0x19104,0x19116]: at[pc]['operand_facts'] = [reg('D7'),reg('D0',write=True)]
    for pc, base in [(0x1910C,None),(0x1910E,'A1'),(0x19110,'A2')]:
        dest = memory('A0');dest['access'] = 'memory_write'
        at[pc]['operand_facts'] = [memory(base) if base else reg('D0'), dest]
    analysis = {'edges':[{'source_offset': pc-0x800,'kind':kind,'target_offset':target-0x800}
        for pc,kind,target in [(0x1911C,2,0x19126),(0x1911C,1,0x1911E),
                               (0x1912A,2,0x19104),(0x1912A,1,0x1912C)]]}
    return rows,analysis


def test_initializer_checks_both_mask_roots_counter_and_skipped_word():
    from amiga_reversing.tools.foft_face_span_receipt import initializer_contract
    rows, analysis = initializer_fixture()
    result = initializer_contract(rows, analysis)
    assert result['rows'] == 320 and result['stride'] == 8
    assert result['written_word_offsets'] == [0,2,4]
    assert result['skipped_word_offset'] == 6
    assert not result['current_table_constness_or_padding_meaning_proved']


@pytest.mark.parametrize('change', ['stride','root','mask','width','edge','index','clobber','boundary'])
def test_initializer_rejects_changed_contract(change):
    from amiga_reversing.tools.foft_face_span_receipt import initializer_contract
    rows, analysis = initializer_fixture();at = {r['source_offset']+0x800:r for r in rows}
    if change == 'stride': at[0x19112]['operand_facts'][0]['immediate_value'] = 4
    elif change == 'root': at[0x190FC]['operand_facts'][0]['displacement'] += 2
    elif change == 'mask': at[0x19118]['operand_facts'][0]['immediate_value'] = 31
    elif change == 'width': at[0x19110]['operand_facts'][1]['width_bytes'] = 4
    elif change == 'edge': analysis['edges'][-2]['target_offset'] += 2
    elif change == 'index': at[0x1910E]['operand_facts'][0]['indexed'] = True
    elif change == 'clobber': at[0x19104]['operand_facts'][0]['access'] = 'register_write'
    else: rows[-1]['size'] += 2
    with pytest.raises(ValueError, match='span|contract|PC-relative|memory'):
        initializer_contract(rows, analysis)


@pytest.mark.parametrize('change', [None, 'sha', 'clock', 'geometry', 'labels', 'partial', 'dropped', 'omitted'])
def test_tail_profile_authenticates_saved_sidecars_and_native_frame_relationship(monkeypatch, change):
    from amiga_reversing.tools import foft_face_tail_overlap as module
    frames = [{'frame': i,'partial': i==11,'rows': 313,'line_cck': 227,
                   'slots_sha256': str(i),'slots_bytes': 71051*24} for i in range(11,15)]
    p = {'frames':frames, 'omitted_matching_records':0,
         'profile_summary': {'samples_dropped':0,'started':{'frame':10}}}
    trace = {'profile':copy.deepcopy(p),'profile_request':{'path':'not-opened'},
             'start_event':clock(10), 'stop_event':clock(15)}
    if change == 'sha': p['frames'][0]['slots_sha256'] = 'changed'
    elif change == 'clock': trace['start_event']['cck'] += 1
    elif change == 'geometry':
        p['frames'][1]['line_cck'] = trace['profile']['frames'][1]['line_cck'] = 228
    elif change == 'labels':
        p['frames'][1]['frame'] = trace['profile']['frames'][1]['frame'] = 88
    elif change == 'partial':
        p['frames'][1]['partial'] = trace['profile']['frames'][1]['partial'] = True
    elif change == 'dropped': p['profile_summary']['samples_dropped'] = 1
    elif change == 'omitted': p['omitted_matching_records'] = 1
    monkeypatch.setattr(module,'read_bus_profile',lambda *_:p)
    if change:
        with pytest.raises(ValueError,match='differ|incomplete'): module.checked_profile(trace)
    else:
        assert module.checked_profile(trace) == p


def first_writer_fixture(monkeypatch):
    import hashlib

    from amiga_reversing.tools import foft_face_span_receipt as module
    data = bytes(0x29ED2)+b'fake'
    digest = hashlib.sha256(data).hexdigest();monkeypatch.setattr(module,'MAIN_SHA256',digest)
    row = {'source_offset':0x29ED2,'provenance':'accepted_instruction','bytes':b'fake'.hex(),
           'mnemonic':'move','size':4,'operand_facts':[
               {'width_bytes':2,'direct_register':'D0','memory':False},
               {'width_bytes':2,'memory':True,'access':'memory_write','base_register':'A1',
                'displacement_known':True,'displacement':0,'ea_update':0}]}
    w = {'status':'hit','filter_confirmed':True,'payload_at_access':{
        'status':'pc_matched','payload_sha256':digest,'runtime_base':'0x800',
        'payload_offset':'0x29ed2','sample_size':16},
        'registers':{'pc':0x2A6D6,'a1':0xE816,'a0':0x4E818+60,'a2':0x2B994+30,
                     'a4':0x4ED18+60,'d0':938},
        'stop_event':{'pc':0x2A6D6,'cck':200,'access':{'pc':0x2A6D2,'addr':0xE816,
            'size':2,'access':'write','value':938,'position':{'cck':198}}}}
    return module,w,row,data


def test_first_view_writer_joins_accepted_store_current_cursors_and_actual_word(monkeypatch):
    module,w,row,data = first_writer_fixture(monkeypatch)
    r = module.first_producer_write(w,row,data)
    assert r['state_row_index_observed'] == 3 and r['view_row_index_observed'] == 0
    assert r['access_width'] == 2 and r['writer_pc'] == 0x2A6D2
    assert not r['global_count_or_all_following_writers_closed']


@pytest.mark.parametrize('change', ['member','mapping','width','value','ea','cursor','continuation','source'])
def test_first_view_writer_rejects_conflated_or_unqualified_store(monkeypatch, change):
    module,w,row,data = first_writer_fixture(monkeypatch)
    if change == 'member': data = bytes(len(data))
    elif change == 'mapping': w['payload_at_access']['runtime_base'] = '0x1000'
    elif change == 'width': w['stop_event']['access']['size'] = 4
    elif change == 'value': w['registers']['d0'] += 1
    elif change == 'ea': row['operand_facts'][1]['ea_update'] = 1
    elif change == 'cursor': w['registers']['a2'] += 2
    elif change == 'continuation': w['stop_event']['pc'] += 2
    else: row['bytes'] = bytes(4).hex()
    with pytest.raises(ValueError,match='qualified|contract|cursors'):
        module.first_producer_write(w,row,data)
