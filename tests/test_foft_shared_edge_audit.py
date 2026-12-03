"""Synthetic offset records, with explicit row/extent boundaries."""
import struct

import pytest

from tools.foft_shared_edge_audit import pair_values


def test_existing_quad_type_has_ten_exact_source_records():
    from tools.foft_shared_edge_audit import quad_face_values
    raw = struct.pack('>6H', 0, 4, 0, 10, 20, 110) * 10
    result = quad_face_values(raw)
    assert result['record_type'] == 'QuadFaceRecord'
    assert result['records'] == 10 and result['stride'] == 12
    assert not result['all_time_constness_proved']


@pytest.mark.parametrize('change', ['short', 'extra', 'nonquad', 'style', 'offset'])
def test_quad_binding_requires_the_original_bounded_face_grammar(change):
    from tools.foft_shared_edge_audit import quad_face_values
    raw = bytearray(struct.pack('>6H', 0, 4, 0, 10, 20, 110) * 10)
    if change == 'short':
        raw.pop()
    elif change == 'extra':
        raw += bytes(2)
    elif change == 'nonquad':
        raw[2:4] = (3).to_bytes(2, 'big')
    elif change == 'style':
        raw[:2] = (32).to_bytes(2, 'big')
    else:
        raw[4:6] = (120).to_bytes(2, 'big')
    with pytest.raises(ValueError, match='quad|face'):
        quad_face_values(bytes(raw))


def quad_tail():
    def target(value):
        return {'operand_facts': [{'memory': True, 'width_bytes': 4}],
                'address_evidence': [{'operand_index': 0, 'has_address': True, 'address': value}]}
    projection = {'mnemonic': 'jsr', **target(0xFD3E)}
    count = {'mnemonic': 'moveq', 'operand_facts': [{'immediate_value': 9},
        {'direct_register': 'D0', 'width_bytes': 4, 'memory': False}]}
    address = {'mnemonic': 'lea', 'source_offset': 0x267C4, 'operand_facts': [
        {'pc_relative': True, 'indexed': False, 'displacement_known': True,
         'displacement': 8}, {'direct_register': 'A0', 'width_bytes': 4, 'memory': False}]}
    dispatch = {'mnemonic': 'jmp', 'source_offset': 0x267C8, **target(0x19824)}
    graph = {'edges': [{'source_offset': 0x267C8, 'target_offset': 0x19024, 'kind': 4}]}
    return [projection, count, address, dispatch], graph


def test_ten_quad_count_source_and_tail_dispatch_use_native_operands():
    from tools.foft_shared_edge_audit import quad_dispatch_contract
    tail, graph = quad_tail()
    assert quad_dispatch_contract(tail, graph) == {'caller_counter_word': 9, 'reader': 0x19824}


@pytest.mark.parametrize('change', ['count', 'width', 'root', 'reader', 'edge'])
def test_quad_tail_refuses_a_different_count_mapping_or_transfer(change):
    from tools.foft_shared_edge_audit import quad_dispatch_contract
    tail, graph = quad_tail()
    if change == 'count':
        tail[1]['operand_facts'][0]['immediate_value'] = 10
    elif change == 'width':
        tail[1]['operand_facts'][1]['width_bytes'] = 2
    elif change == 'root':
        tail[2]['operand_facts'][0]['displacement'] = 10
    elif change == 'reader':
        tail[3]['address_evidence'][0]['address'] += 2
    else:
        graph['edges'].clear()
    with pytest.raises(ValueError, match='differ'):
        quad_dispatch_contract(tail, graph)


def test_fifteen_pairs_preserve_word_fields_and_ten_byte_row_units():
    raw=b''.join(struct.pack('>2H',10*(i%12),10*((i+1)%12))for i in range(15))
    result=pair_values(raw)
    assert result['records']==15 and result['stride']==4
    assert result['referenced_row_offsets']==list(range(0,111,10))
    assert result['encoded_values_are_scalar_row_byte_offsets_not_pointers']


@pytest.mark.parametrize('raw',[bytes(58),bytes(62),struct.pack('>H',120)+bytes(58),
    struct.pack('>H',1)+bytes(58),struct.pack('>H',65526)+bytes(58)])
def test_edge_contract_rejects_partial_extra_one_past_misaligned_or_signed_negative(raw):
    with pytest.raises(ValueError,match='complete|outside'):
        pair_values(raw)


def edge_reads():
    raw=b''.join(struct.pack('>H',10*(i%12))for i in range(30))
    rows=[{'ranges':['edge_pairs'],'address':a,'engine':'cpu','access':'read','size':2,
           'data':hex(int.from_bytes(raw[a-0x2727A:a-0x2727A+2],'big'))}
          for a in list(range(0x2727A,0x272B6,2))*2+[0x2727A]]
    return rows,raw


def test_two_complete_scans_do_not_hide_an_unattributed_extra_read():
    from tools.foft_shared_edge_audit import edge_transfer_evidence
    rows,raw=edge_reads();r=edge_transfer_evidence(rows,raw)
    assert r['cpu_word_reads']==61 and r['complete_ordered_thirty_word_scans']==2
    assert not r['additional_read_purpose_proved'] and not r['all_time_constness_proved']


@pytest.mark.parametrize('change',['missing','write','width','order','value'])
def test_edge_read_report_does_not_discard_a_contradiction(change):
    from tools.foft_shared_edge_audit import edge_transfer_evidence
    rows,raw=edge_reads()
    if change=='missing':rows.pop()
    elif change=='write':rows[-1]['access']='write'
    elif change=='width':rows[-1]['size']=4
    elif change=='order':rows[1],rows[2]=rows[2],rows[1]
    else:rows[-1]['data']='0xffff'
    with pytest.raises(ValueError,match='edge'):
        edge_transfer_evidence(rows,raw)


def native_reader_fixture(monkeypatch):
    """Synthetic native-query records only; no guest instruction execution."""
    import hashlib

    from tools import foft_shared_edge_audit as module
    data=bytearray(489472)
    data[0x26A7A:0x26AB6]=b''.join(struct.pack('>2H',10*(i%12),10*((i+1)%12))for i in range(15))
    monkeypatch.setattr(module,'MAIN_SHA256',hashlib.sha256(data).hexdigest())
    monkeypatch.setattr(module,'projection_producer',lambda *args:{'rows':12})
    def reg(name,width,write=False):
        return {'direct_register':name,'width_bytes':width,'memory':False,
                'access':'register_write'if write else'register_read'}
    def memory(base,width,access,update=0):
        return {'memory':True,'width_bytes':width,'access':access,'base_register':base,
                'indexed':False,'bulk_transfer':False,'ea_update':update,
                'displacement_known':True,'displacement':0,'absolute_address':None}
    rows=[];graph=[]
    offsets=[0,4,6,8,10,16,20,24,28,32,34,36,42,44,46,50]
    names=['lea','moveq','move','move','lea','move','move','move','move','move','move',
           'jsr','movea','move','dbf','rts']
    for start in (0x27246,0x274B6):
        at={}
        for offset,end,name in zip(offsets,offsets[1:]+[52],names,strict=True):
            r={'source_offset':start+offset-0x800,'size':end-offset,'mnemonic':name,
               'provenance':'accepted_instruction','bytes':bytes(end-offset).hex(),
               'operand_facts':[],'address_evidence':[]}
            rows.append(r);at[offset]=r
        p=memory(None,4,'address');p.update(pc_relative=True,displacement=0x2727A-start-2)
        at[0]['operand_facts']=[p,reg('A6',4,True)]
        at[4]['operand_facts']=[{'immediate_value':14},reg('D7',4,True)]
        for offset,dest in [(6,'D3'),(8,'D4')]:
            at[offset]['operand_facts']=[memory('A6',2,'memory_read',1),reg(dest,2,True)]
        at[10]['operand_facts']=[memory(None,4,'address'),reg('A0',4,True)]
        at[10]['address_evidence']=[{'operand_index':0,'has_address':True,'address':0x15BD0}]
        for offset,index,disp,dest in [(16,'D3',6,'D0'),(20,'D3',8,'D1'),
                                       (24,'D4',6,'D2'),(28,'D4',8,'D3')]:
            p=memory('A0',2,'memory_read');p.update(indexed=True,index_register=index,
                index_width_bytes=2,index_scale=1,displacement=disp)
            at[offset]['operand_facts']=[p,reg(dest,2,True)]
        for offset,name,width in [(32,'D7',2),(34,'A6',4)]:
            at[offset]['operand_facts']=[reg(name,width),memory('A7',width,'memory_write',2)]
        at[36]['operand_facts']=[memory(None,4,'branch_target')]
        at[36]['address_evidence']=[{'operand_index':0,'has_address':True,'address':0x1916E}]
        for offset,name,width in [(42,'A6',4),(44,'D7',2)]:
            at[offset]['operand_facts']=[memory('A7',width,'memory_read',1),reg(name,width,True)]
        at[46]['operand_facts']=[reg('D7',2)]
        graph.extend({'source_offset':pc-0x800,'kind':kind,'target_offset':target-0x800}
            for pc,kind,target in [(start+36,3,0x1916E),(start+36,1,start+42),
                                  (start+46,2,start+6),(start+46,1,start+50)])
    return module,rows,{'edges':graph},bytes(data)


def test_native_reader_contract_checks_both_saved_cursors_and_common_data(monkeypatch):
    module,rows,analysis,data=native_reader_fixture(monkeypatch)
    result=module.shared_edge_contract(rows,analysis,data)
    assert [c['iterations']for c in result['consumers']]==[15,15]
    assert result['pair_data']['records']==15 and not result['new_code_admission']


@pytest.mark.parametrize('change',['count','root','load_width','index_width','push','pop','edge','payload'])
def test_native_reader_contract_rejects_missing_counter_stack_or_member_premise(monkeypatch,change):
    module,rows,analysis,data=native_reader_fixture(monkeypatch)
    at={r['source_offset']+0x800:r for r in rows}
    if change=='count':at[0x2724A]['operand_facts'][0]['immediate_value']=15
    elif change=='root':at[0x27246]['operand_facts'][0]['displacement']+=2
    elif change=='load_width':at[0x2724C]['operand_facts'][0]['width_bytes']=4
    elif change=='index_width':at[0x27256]['operand_facts'][0]['index_width_bytes']=4
    elif change=='push':at[0x27268]['operand_facts'][1]['base_register']='A6'
    elif change=='pop':at[0x27270]['operand_facts'][1]['direct_register']='A5'
    elif change=='edge':analysis['edges'][-2]['target_offset']+=2
    else:data=b'X'+data[1:]
    with pytest.raises(ValueError,match='differ|pinned|indexed|contract'):
        module.shared_edge_contract(rows,analysis,data)
