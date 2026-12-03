"""Caller-scoped native point/scale bounds and retained natural-slot evidence.

Consumes accepted operands and the existing face grammar, never discovers code,
executes guest instructions or supplies a receiver/constness override.
"""
from __future__ import annotations

import hashlib
import struct
from collections import Counter

from amiga_reversing.disasm.projected_face_audit import audit_face_views
from tools.foft_irq_write_audit import mem, require
from tools.foft_render_contract_audit import operand, window


def indexed(row, index, access, base, register, displacement):
    p = row['operand_facts'][index]
    require(p['memory'] and p['access'] == access and p['width_bytes'] == 2
            and not p['bulk_transfer'] and p['indexed'] and p['base_register'] == base
            and p['index_register'] == register and p['index_width_bytes'] == 2
            and p['index_scale'] == 1 and p['displacement_known']
            and p['displacement'] == displacement and not p['ea_update'],
            'indexed WORD operand differs')


def edges(analysis, pc, expected):
    require({(e['kind'],e['target_offset']+0x800) for e in analysis['edges']
             if e['source_offset']+0x800 == pc} == expected, 'native control edges differ')


def imm(row, value, reg, width=2):
    require(row['operand_facts'][0]['immediate_value'] == value, 'counter immediate differs')
    operand(row,1,register=reg,width=width)


def scale_contract(rows, analysis):
    body = window(rows,0xEE96,0xEEB0);at = {r['source_offset']+0x800:r for r in rows}
    require([r['mnemonic'] for r in body] ==
        ['moveq','ext','asr','asr','move','neg','move','move','subq','bpl','rts'],
        'scale body differs')
    imm(body[0],12,'D1',4);operand(body[1],0,register='D0',width=4)
    imm(body[2],7,'D0',4);imm(body[3],1,'D0',4)
    operand(body[4],0,register='D0');operand(body[4],1,register='D2')
    operand(body[5],0,register='D2')
    for pc,source,disp in [(0xEEA2,'D0',0),(0xEEA6,'D2',14)]:
        operand(at[pc],0,register=source);indexed(at[pc],1,'memory_write','A0','D1',disp)
    imm(at[0xEEAA],2,'D1');edges(analysis,0xEEAC,{(2,0xEE9C),(1,0xEEAE)})
    require([r['source_offset']+0x800 for r in body if any(
        p.get('direct_register') == 'D1' and 'write' in p['access'] for p in r['operand_facts'])]
        == [0xEE96,0xEEAA], 'scale counter has another writer')
    require(not any(p.get('direct_register') in ('A0','A2') and 'write' in p['access']
                    for r in body for p in r['operand_facts']), 'scale root is clobbered')
    prefix = window(rows,0xEE18,0xEE96)
    require([r['mnemonic'] for r in prefix] == ['lea','lea','move','bsr']+
            ['lea','move','bsr']*7+['lea','move'], 'scale caller framing differs')
    operand(at[0xEE18],0,address=0xEEB0,width=4);operand(at[0xEE18],1,register='A0',width=4)
    mem(at[0xEE1E]['operand_facts'][0],access='address',width=4,base='A0')
    operand(at[0xEE1E],1,register='A2',width=4)
    blocks = [0,84,168,28,112,196,56,140,224]
    roots = [(0xEE2A,'A0',84),(0xEE38,'A0',84),(0xEE46,'A2',28),
        (0xEE54,'A0',84),(0xEE62,'A0',84),(0xEE70,'A2',56),
        (0xEE7E,'A0',84),(0xEE8C,'A0',84)]
    for pc,base,displacement in roots:
        mem(at[pc]['operand_facts'][0],access='address',width=4,base=base,displacement=displacement)
        operand(at[pc],1,register='A0',width=4)
    loads = [0xEE20,0xEE2E,0xEE3C,0xEE4A,0xEE58,0xEE66,0xEE74,0xEE82,0xEE90]
    for pc,offset in zip(loads,[0,6,12,2,8,14,4,10,16],strict=True):
        operand(at[pc],0,address=0xFCA8+offset);operand(at[pc],1,register='D0')
    for pc in [0xEE26,0xEE34,0xEE42,0xEE50,0xEE5E,0xEE6C,0xEE7A,0xEE88]:
        edges(analysis,pc,{(3,0xEE96),(1,pc+4)})
    edges(analysis,0xEE90,{(1,0xEE96)})
    return {'helper_entry':0xEE96,'caller_entry':0xEE18,'counter_visits':[12,10,8,6,4,2,0],
        'block_offsets_in_call_order':blocks,'block_bytes':28,'word_stores':126,
        'receiver_span':[0xEEB0,0xEFAC],
        'premises':['Accepted code unchanged; ordinary calls, returns and stack',
                    'No intervening asynchronous register or code modification'],
        'coefficient_values_needed_for_address_bound':False,'all_caller_roots_proved':False}


def point_contract(rows, analysis):
    body = window(rows,0x19824,0x198C0);at = {r['source_offset']+0x800:r for r in body}
    require([r['mnemonic'] for r in body] == ['lea','lea','moveq','move','move','move',
        'move','sub','move','move','sub','move','sub','muls','move','sub','muls','sub','bmi',
        'move','move','moveq','move','addq','move','move','move','add','move','move','move',
        'move','move','addq','addq','subq','bne','movem','jsr','movem','move','add','addq','add','dbf','rts'],
        'face collection framing differs')
    for pc,root,reg in [(0x19824,0x15BD0,'A1'),(0x1982A,0x1858C,'A2')]:
        operand(at[pc],0,address=root,width=4);operand(at[pc],1,register=reg,width=4)
    imm(at[0x19830],0,'D2',4);imm(at[0x1986E],0,'D6',4)
    indexed(at[0x19868],0,'memory_read','A0','D2',2);operand(at[0x19868],1,register='D5')
    operand(at[0x19870],0,register='D2');operand(at[0x19870],1,register='D4')
    imm(at[0x19872],4,'D4')
    indexed(at[0x1988A],0,'memory_read','A0','D4',0);operand(at[0x1988A],1,register='D1')
    for pc,source,dest in [(0x1988E,6,0),(0x19894,8,2)]:
        indexed(at[pc],0,'memory_read','A1','D1',source)
        indexed(at[pc],1,'memory_write','A2','D6',dest)
    for pc,value,reg in [(0x1989A,4,'D6'),(0x1989C,2,'D4'),(0x1989E,1,'D5')]:imm(at[pc],value,reg)
    edges(analysis,0x198A0,{(2,0x1988A),(1,0x198A2)})
    require([r['source_offset']+0x800 for r in body if any(
        p.get('direct_register')=='D6' and 'write'in p['access'] for p in r['operand_facts'])]
        == [0x19846,0x19862,0x1986E,0x1989A], 'point index has another direct writer')
    require(not any(r['mnemonic'] in ('jsr','bsr') for r in window(rows,0x19868,0x198A2)),
            'call interrupts the point collection')
    collection = window(rows,0x19868,0x198A2)
    for reg,pcs in [('D5',[0x19868,0x1989E]),('D6',[0x1986E,0x1989A]),
                    ('D4',[0x19870,0x19872,0x1989C]),('A0',[]),('A1',[]),('A2',[])]:
        require([r['source_offset']+0x800 for r in collection if any(
            (p.get('direct_register')==reg or reg in p.get('register_list',[]))
            and 'write' in p['access'] for p in r['operand_facts'])]==pcs,
            'collection counter or root has another writer')
    for pc,disp,dest in [(0x198B0,2,'D7')]:
        indexed(at[pc],0,'memory_read','A0','D2',disp);operand(at[pc],1,register=dest)
    operand(at[0x198B4],0,register='D7');operand(at[0x198B4],1,register='D7')
    imm(at[0x198B6],4,'D7')
    operand(at[0x198B8],0,register='D7');operand(at[0x198B8],1,register='D2')
    operand(at[0x198BA],0,register='D0')
    edges(analysis,0x198BA,{(2,0x19832),(1,0x198BE)})
    operand(at[0x198A6],0,address=0x15E60,width=4)
    saved = {f'D{i}'for i in range(8)}|{f'A{i}'for i in range(7)}
    for pc,index,access in [(0x198A2,0,'register_list_read'),(0x198AC,1,'register_list_write')]:
        p=at[pc]['operand_facts'][index]
        require(set(p['register_list'])==saved and len(p['register_list'])==15
                and p['bulk_transfer'] and p['width_bytes']==4 and p['access']==access,
                'face renderer save/restore set differs')
    # The winding formula is checked through each native signed-WORD operand.
    for pc,indexreg,disp,dest in [(0x1983E,'D3',6,'D5'),(0x19842,'D1',6,'D5'),
        (0x19848,'D4',6,'D7'),(0x1984C,'D3',6,'D7'),(0x19850,'D3',8,'D5'),
        (0x19854,'D1',8,'D5'),(0x1985A,'D4',8,'D5'),(0x1985E,'D3',8,'D5')]:
        indexed(at[pc],0,'memory_read','A1',indexreg,disp);operand(at[pc],1,register=dest)
    for pc,source,dest,width in [(0x19846,'D5','D6',2),(0x19858,'D5','D7',2),
        (0x19862,'D5','D6',2),(0x19864,'D6','D7',2)]:
        operand(at[pc],0,register=source,width=width)
        operand(at[pc],1,register=dest,width=width)
    for pc,disp,reg in [(0x19832,4,'D1'),(0x19836,6,'D3'),(0x1983A,8,'D4')]:
        indexed(at[pc],0,'memory_read','A0','D2',disp);operand(at[pc],1,register=reg)
    edges(analysis,0x19866,{(2,0x198B0),(1,0x19868)})
    return {'entry':0x19824,'store_pcs':[0x1988E,0x19894],
        'root':0x1858C,'pair_stride':4,'destination_offsets_for_four_vertices':[0,4,8,12],
        'four_vertex_write_span':[0x1858C,0x1859C],
        'premises':['Positive four-WORD-offset face at collection entry',
                    'Accepted code and A0/A1/A2 roots unchanged during collection',
                    'Ordinary stack/returns; no interfering asynchronous mutation'],
        'all_faces_counts_roots_or_callback_effects_closed':False}


def natural_point_words(face_bytes, projected_bytes):
    audit = audit_face_views(face_bytes,load_address=0x26FCE,views=[{
        'start_runtime':0x26FCE,'end_runtime':0x27046,'face_count':10,
        'projection_max_byte_offset':110}],projection_stride=10,style_count=32)
    require(audit['views'][0]['vertex_count_histogram'] == {'4':10}, 'natural faces are not all quads')
    require(len(projected_bytes)==120,'requires twelve projected rows')
    projected = [struct.unpack_from('>5h',projected_bytes,i) for i in range(0,120,10)]
    words, selected = [], []
    for i in range(10):
        offsets = struct.unpack_from('>4H',face_bytes,12*i+4)
        xy = [projected[offset//10][3:] for offset in offsets]
        (x1,y1),(x2,y2),(x3,y3) = xy[:3]
        differences = (x3-x2,y2-y1,x2-x1,y3-y2)
        require(all(-32768<=v<=32767 for v in differences), 'sample signed-WORD difference wraps')
        cross = differences[0]*differences[1]-differences[2]*differences[3]
        require(-32768<=cross<=32767,'sample signed-WORD winding result wraps')
        if cross>=0:
            selected.append(i);words.extend(v&65535 for point in xy for v in point)
    return {'selected_face_indices':selected,'rejected_face_count':10-len(selected),
            'expected_point_word_writes':len(words),'point_words_sha256':hashlib.sha256(
                struct.pack('>'+str(len(words))+'H',*words)).hexdigest()},words


def check_point_transfers(records, expected):
    writes = [r for r in records if 'points'in r['ranges'] and r['access']=='write']
    require(len(writes)==len(expected) and all(r['engine']=='cpu'and r['size']==2
        and r['address']==0x1858C+2*(i%8) and int(r['data'],16)==value
        for i,(r,value) in enumerate(zip(writes,expected,strict=True))), 'point transfer sequence differs')
    return {'word_writes':len(writes),'complete_quad_groups':len(writes)//8,
            'write_span':[0x1858C,0x1859C],'entire_point_sequence_matches':True}


def check_scale_transfers(records):
    writes = [r for r in records if 'scales'in r['ranges']and r['access']=='write']
    require(len(writes)==126 and all(r['engine']=='cpu'and r['size']==2 for r in writes),
            'scale transfer count or width differs')
    require(Counter(r['address'] for r in writes)==Counter(range(0xEEB0,0xEFAC,2)),
            'scale writes do not partition nine complete blocks')
    expected_addresses = [0xEEB0+block+index+offset
        for block in (0,84,168,28,112,196,56,140,224)
        for index in (12,10,8,6,4,2,0) for offset in (0,14)]
    require([r['address'] for r in writes] == expected_addresses, 'scale store order differs')
    values = {r['address']:int(r['data'],16) for r in writes}
    signed = lambda w:w-65536 if w&32768 else w
    for base in range(0xEEB0,0xEFAC,28):
        require(-128<=signed(values[base+12])<=127,'first signed scale is outside sign-extended WORD domain')
        for offset in range(0,14,2):
            require(values[base+14+offset]==(-signed(values[base+offset]))&65535,
                    'negative half-scale pair differs')
            if offset<12:
                require(signed(values[base+offset])==signed(values[base+offset+2])>>1,
                        'arithmetic half-scale chain differs')
    return {'word_writes':126,'blocks':9,'receiver_span':[0xEEB0,0xEFAC],
            'every_cell_written_once':True,'all_observed_half_scale_pairs_match':True}
