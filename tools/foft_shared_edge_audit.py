"""Recheck the admitted auxiliary model's bounded face/edge source contracts."""
import hashlib
import struct

from amiga_reversing.disasm.projected_face_audit import audit_face_views
from tools.foft_irq_write_audit import mem, require
from tools.foft_model_raster_write_audit import projection_producer
from tools.foft_music_voice_effects_audit import ea
from tools.foft_object_store_bounds import edges, imm, indexed
from tools.foft_render_contract_audit import MAIN_SHA256, operand, window


def quad_face_values(raw):
    require(isinstance(raw, bytes) and len(raw) == 120, 'requires exactly ten complete quad faces')
    result = audit_face_views(raw, load_address=0x26FCE, views=[{
        'start_runtime': 0x26FCE, 'end_runtime': 0x27046, 'face_count': 10,
        'projection_max_byte_offset': 110}], projection_stride=10, style_count=32)
    require(result['views'][0]['vertex_count_histogram'] == {'4': 10}, 'faces must all be quads')
    return {'record_type': 'QuadFaceRecord', 'records': 10, 'stride': 12,
            'source_span': [0x26FCE, 0x27046], 'data_sha256': hashlib.sha256(raw).hexdigest(),
            'projection_stride': 10, 'projection_max_row_offset': 110,
            'style_count_bound': 32, 'all_time_constness_proved': False}


def quad_dispatch_contract(tail, analysis):
    require(len(tail) == 4 and [r['mnemonic'] for r in tail] == ['jsr', 'moveq', 'lea', 'jmp'],
            'quad producer tail differs')
    projection, count, address, dispatch = tail
    operand(projection, 0, address=0xFD3E, width=4)
    imm(count, 9, 'D0', 4)
    ea(address, 0, 0x26FCE)
    operand(address, 1, register='A0', width=4)
    operand(dispatch, 0, address=0x19824, width=4)
    edges(analysis, dispatch['source_offset']+0x800, {(4, 0x19824)})
    return {'caller_counter_word': 9, 'reader': 0x19824}


def quad_face_contract(rows, analysis, data):
    require(len(data) == 489472 and hashlib.sha256(data).hexdigest() == MAIN_SHA256
            and all(r['provenance'] == 'accepted_instruction' and
                    data[r['source_offset']:r['source_offset']+r['size']] == bytes.fromhex(r['bytes'])
                    for r in rows), 'quad contract requires pinned member and accepted native rows')
    if 'sections' in analysis:
        analysis = analysis['sections'][0]
    body = window(rows, 0x26DD4, 0x26FCE)
    return {**quad_dispatch_contract(body[-4:], analysis),
            'producer': projection_producer(rows, 0x26DD4, 0x26FCE),
            'faces': quad_face_values(data[0x267CE:0x26846]),
            'premise': 'Ordinary unchanged caller/reader and stack; no asynchronous input mutation'}


def pair_values(raw):
    require(isinstance(raw,bytes)and len(raw)==60,'requires exactly fifteen complete edge pairs')
    pairs=list(struct.iter_unpack('>2H',raw))
    require(all(v<=110 and v%10==0 for pair in pairs for v in pair),
            'edge pair is outside the twelve projected rows')
    return {'records':15,'stride':4,'fields':[{'name':'firstRowOffset','offset':0,'size':2},
        {'name':'secondRowOffset','offset':2,'size':2}],
        'data_sha256':hashlib.sha256(raw).hexdigest(),
        'referenced_row_offsets':sorted({v for pair in pairs for v in pair}),
        'encoded_values_are_scalar_row_byte_offsets_not_pointers':True}


def shared_edge_contract(rows,analysis,data):
    require(len(data)==489472 and hashlib.sha256(data).hexdigest()==MAIN_SHA256
            and all(r['provenance']=='accepted_instruction'and
                data[r['source_offset']:r['source_offset']+r['size']]==bytes.fromhex(r['bytes'])
                for r in rows),'edge contract requires the pinned member and accepted native rows')
    if 'sections'in analysis:analysis=analysis['sections'][0]
    results=[]
    for start,producer in [(0x27246,0x27046),(0x274B6,0x272B6)]:
        body=window(rows,start,start+52);at={r['source_offset']+0x800-start:r for r in body}
        require([r['mnemonic']for r in body]==['lea','moveq','move','move','lea','move',
            'move','move','move','move','move','jsr','movea','move','dbf','rts'],
            'shared-edge consumer framing differs')
        ea(at[0],0,0x2727A);operand(at[0],1,register='A6',width=4)
        imm(at[4],14,'D7',4)
        for offset,dest in [(6,'D3'),(8,'D4')]:
            mem(at[offset]['operand_facts'][0],access='memory_read',width=2,base='A6',update=1)
            operand(at[offset],1,register=dest)
        operand(at[10],0,address=0x15BD0,width=4);operand(at[10],1,register='A0',width=4)
        for offset,index,field,dest in [(16,'D3',6,'D0'),(20,'D3',8,'D1'),
                                       (24,'D4',6,'D2'),(28,'D4',8,'D3')]:
            indexed(at[offset],0,'memory_read','A0',index,field)
            operand(at[offset],1,register=dest)
        for offset,reg,width in [(32,'D7',2),(34,'A6',4)]:
            operand(at[offset],0,register=reg,width=width)
            mem(at[offset]['operand_facts'][1],access='memory_write',width=width,base='A7',update=2)
        operand(at[36],0,address=0x1916E,width=4)
        edges(analysis,start+36,{(3,0x1916E),(1,start+42)})
        for offset,reg,width in [(42,'A6',4),(44,'D7',2)]:
            mem(at[offset]['operand_facts'][0],access='memory_read',width=width,base='A7',update=1)
            operand(at[offset],1,register=reg,width=width)
        operand(at[46],0,register='D7')
        edges(analysis,start+46,{(2,start+6),(1,start+50)})
        # No extra local root/counter updates may hide behind the expected opcodes.
        for reg,expected in [('A6',[0,42]),('D7',[4,44])]:
            require([r['source_offset']+0x800-start for r in body if any(
                p.get('direct_register')==reg and 'write'in p['access'] for p in r['operand_facts'])]
                ==expected,'edge root/counter has a competing direct writer')
        results.append({'entry':producer,'edge_loop_start':start+6,'line_call':start+36,
            'projection_producer':projection_producer(rows,producer,start+52),
            'source_span':[0x2727A,0x272B6],'iterations':15,'word_reads_per_iteration':2,
            'ordinary_stack_and_saved_cursor_premise_required':True})
    return {'kind':'foft_shared_auxiliary_model_edge_pairs','main_sha256':MAIN_SHA256,
            'pair_data':pair_values(data[0x26A7A:0x26AB6]),'consumers':results,
            'new_code_admission':False,'ship_identity_or_global_alias_closure_proved':False}


def edge_transfer_evidence(records,raw):
    """Retain the extra read explicitly; do not label it as prefetch or data use."""
    pair_values(raw)
    selected=[r for r in records if 'edge_pairs'in r['ranges']]
    require(len(selected)==61 and all(r['engine']=='cpu'and r['access']=='read'
            and r['size']==2 for r in selected),'edge transfer scope, count or direction differs')
    addresses=list(range(0x2727A,0x272B6,2))*2+[0x2727A]
    require([r['address']for r in selected]==addresses and all(
        int(r['data'],16)==int.from_bytes(raw[r['address']-0x2727A:r['address']-0x2727A+2],'big')
        for r in selected),'edge scan order or source values differ')
    return {'cpu_word_reads':61,'complete_ordered_thirty_word_scans':2,
        'additional_read_address':0x2727A,'additional_read_purpose_proved':False,
        'all_read_values_match_pinned_source':True,'recorded_writes':0,
        'unknown_directions':0,'all_time_constness_proved':False}


def main():
    import argparse
    import json
    from pathlib import Path
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('rows','analysis','member','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    rows = json.loads(args.rows.read_bytes())
    analysis = json.loads(args.analysis.read_bytes())
    data = args.member.read_bytes()
    result = shared_edge_contract(rows, analysis, data)
    result['quad_faces'] = quad_face_contract(rows, analysis, data)
    result['kind'] = 'foft_auxiliary_model_geometry_tables'
    args.output.write_text(json.dumps(result,indent=2)+'\n')


if __name__=='__main__':
    main()
