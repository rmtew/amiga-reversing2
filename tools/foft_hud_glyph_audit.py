"""Check HUD selectors and the two original CPU glyph paths from native facts."""
import argparse
import hashlib
import json
from pathlib import Path

from tools.foft_action_ownership_audit import intersects
from tools.foft_draw_lifetime_audit import BACKUP, COUNT, SAVED
from tools.foft_flight_motion_audit import direct_address
from tools.foft_irq_write_audit import mem, require
from tools.foft_render_contract_audit import (
    MAIN_SHA256,
    operand,
    panel_text_receipt,
    window,
)
from tools.foft_trig_view_audit import signed_word


def word(value):
    require(type(value) is int and 0 <= value <= 65535, 'WORD required')
    return value


def indicator_selection(mode, snapshot, escape, escape_comparison, phase):
    """Stable-input branch algebra; no atomic snapshot, timing or writer closure."""
    for value in (mode,snapshot,escape,escape_comparison,phase):word(value)
    glyphs=[]
    if mode!=snapshot:
        if not(mode&0x0800):glyph=0x9B
        elif mode&0x1000:glyph=0x97
        elif mode&0x0400:glyph=0x95
        else:phase^=2;glyph=phase
        glyphs.append(glyph)
    if escape!=escape_comparison:
        if escape==4:phase^=2;glyph=phase
        elif escape==1:glyph=0x95
        elif escape==2:glyph=0x97
        else:glyph=0x9B
        glyphs.append(glyph)
    return {'glyphs':glyphs,'phase':phase,'mode_snapshot':mode,'escape_comparison':escape_comparison}


def split_masked_word(mask, pixels, shift):
    word(mask); word(pixels)
    require(type(shift) is int and 1 <= shift <= 15, 'shifted path requires 1..15')
    return ((mask >> shift) | ((65535 << (16-shift)) & 65535),
            ((mask << (16-shift)) | ((1 << (16-shift))-1)) & 65535,
            pixels >> shift, (pixels << (16-shift)) & 65535)


def masked_destination_offsets(x, y):
    x = signed_word(word(x)); y = word(y)
    start = signed_word((y * 40) & 65535) + signed_word(((x >> 4) * 2) & 65535)
    width = 2 if (x & 15) == 0 else 4
    return [(start + row*40 + plane*8192, width) for row in range(16) for plane in range(4)]


def conditional_nonstack_stores(bank, status_type):
    """Explicit non-stack stores only; stack and asynchronous effects stay separate."""
    require(type(bank)is int and bank in(0,0x8000),'requires canonical bank premise')
    require(type(status_type)is int and 0<=status_type<8,'requires bounded status-row premise')
    spans=[]
    for x,y in ((124,0),(180,0),(37,65533),(253,65533),(266,65533),(50,65533)):
        spans.extend((0x70000+bank+offset,0x70000+bank+offset+width)for offset,width in masked_destination_offsets(x,y))
    for offset in(0xFC0,0x1C32,0x12E0,0x1142,0xFB2):
        spans.extend((0x70000+bank+offset+column+40*row+8192*plane,0x70000+bank+offset+column+40*row+8192*plane+2)for column in(0,2)for row in range(5)for plane in range(4))
    spans.extend([(0x1AAEA,0x1AAF4),(0x1BC2,0x1BC8),(0x1BD2,0x1BD8),(0xCE60,0xCE66),(0x2D672+16*status_type+10,0x2D672+16*status_type+16)])
    for span in spans:
        require(not any(intersects(span,critical)for critical in(COUNT,BACKUP,SAVED,(0xE816,0xEB16))),'primitive store intersects a reviewed source view')
    return spans


def decimal_words(value):
    """Original finite-WORD subtract/restore loop only; no font dereference."""
    remaining = word(value); result = []
    for divisor in (10000, 1000, 100, 10):
        count = 0
        while True:
            count += 1; remaining = (remaining - divisor) & 65535
            if signed_word(remaining) < 0: break
            require(count <= 3277, 'subtraction loop did not reach its signed exit')
        result.append((count - 1) & 65535); remaining = (remaining + divisor) & 65535
    return [*result, remaining]


def exact_writes(rows, address):
    return [(r, i, p) for r in rows for i,p in enumerate(r['operand_facts'])
            if p.get('access') == 'memory_write' and direct_address(r,p) == address]


def checked_writes(rows, expected, stack_pc=None):
    found={}
    for row in rows:
        pc=row['source_offset']+0x800
        for index,p in enumerate(row['operand_facts']):
            if not p.get('memory')or 'write'not in p.get('access',''):continue
            if pc==stack_pc:
                require(row['mnemonic']=='movem'and p.get('bulk_transfer')and p.get('base_register')=='A7'and p.get('ea_update')==2,'stack write differs')
                continue
            require(pc in expected and index==1,'unexpected non-stack writer')
            width,base,disp,selector=expected[pc]
            require(p.get('width_bytes')==width and p.get('base_register')==base and p.get('displacement')==disp and p.get('displacement_known')and p.get('index_register')==selector and p.get('indexed')==(selector is not None) and p.get('absolute_address')is None and p.get('ea_update')==0 and not p.get('bulk_transfer'),'non-stack write shape differs')
            found[pc]=(width,base,disp,selector)
    require(found==expected,'non-stack writer set differs')


def glyph_rows(rows):
    block = window(rows, 0x1B2EA, 0x1B3CA)
    require(len(block) == 77, 'masked glyph framing differs')
    at = {r['source_offset']+0x800:r for r in block}
    for pc, immediate in ((0x1B2FE,3),(0x1B302,2),(0x1B312,7),(0x1B318,128),
                          (0x1B322,15),(0x1B32C,15),(0x1B330,4),
                          (0x1B336,15),(0x1B33A,3),(0x1B344,1),(0x1B348,15),
                          (0x1B35E,1),(0x1B388,4),(0x1B38A,1),(0x1B38E,15)):
        require(at[pc]['operand_facts'][0]['immediate_value'] == immediate, 'glyph shift/count differs')
    for pc,address in ((0x1B2F4,0x16E2),(0x1B2FA,0x1B2E8),(0x1B30E,0x1B2E4),(0x1B31C,0x1B2E6)):
        require(direct_address(at[pc],at[pc]['operand_facts'][0])==address and at[pc]['operand_facts'][0]['width_bytes']==(4 if pc==0x1B2F4 else 2),'glyph parameter read differs')
    operand(at[0x1B314],0,register='D0',width=2)
    require(at[0x1B314]['mnemonic']=='adda', 'atlas WORD address addition differs')
    for lo,hi,ops in ((0x1B346,0x1B352,['lsr','bset','roxr','dbf']),
                      (0x1B360,0x1B368,['lsr','roxr','dbf'])):
        require([r['mnemonic']for r in window(rows,lo,hi)]==ops,'shift carry ordering differs')
    for pc,reg,_amount in ((0x1B34E,'D5',None),(0x1B364,'D5',None),(0x1B372,'D1',None),(0x1B37E,'D2',None),(0x1B3C0,'D3',None)):
        require(at[pc]['mnemonic']=='dbf','glyph loop tail differs');operand(at[pc],0,register=reg)
    for pc,reg in ((0x1B354,'A0'),(0x1B36A,'A0')):
        mem(at[pc]['operand_facts'][1],access='memory_write',width=2,base=reg,displacement=2)
    for pc in (0x1B376,0x1B37A,0x1B3BC):
        require(at[pc]['operand_facts'][0]['displacement']==40,'glyph row stride differs')
    require([r['source_offset']+0x800 for r in block if r['mnemonic']=='rts']==[0x1B386,0x1B3C8],'glyph returns differ')
    expected={pc:(2,'A0',disp,None)for pc,disp in ((0x1B352,0),(0x1B354,2),(0x1B368,0),(0x1B36A,2),(0x1B394,0),(0x1B396,0),(0x1B39C,8192),(0x1B3A0,8192),(0x1B3A8,16384),(0x1B3AC,16384),(0x1B3B4,24576),(0x1B3B8,24576))}
    checked_writes(block,expected,0x1B2EA)
    require(set(block[0]['operand_facts'][0]['register_list'])=={'D'+str(i)for i in range(8)}|{'A'+str(i)for i in range(4)},'saved register set differs')
    return {'instructions':77,'runtime_start':0x1B2EA,'runtime_end':0x1B3CA,
            'rows':16,'planes':4,'plane_bytes':8192,'row_bytes':40,
            'image_slot_bytes':128,'mask_slot_delta':-128,'clipping_present':False,
            'global_index_coordinate_or_alias_closure':False}


def eight_glyph_rows(rows):
    block=window(rows,0x1AA0E,0x1AAC0);at={r['source_offset']+0x800:r for r in block}
    require(len(block)==55,'eight-glyph framing differs')
    for pc,target in ((0x1AA10,0x1AAC0),(0x1AA14,0x1AAEA),(0x1AA3A,0x1AACC)):
        require(direct_address(at[pc],at[pc]['operand_facts'][0])==target,'decimal table/root differs')
    for pc,value in ((0x1AA2C,2),(0x1AA2E,8),(0x1AA38,4),(0x1AA66,1),(0x1AA68,3),(0x1AA70,4)):
        require(at[pc]['operand_facts'][0]['immediate_value']==value,'formatter count differs')
    for pc,off in ((0x1AA46,10),(0x1AA54,12),(0x1AA62,14)):
        mem(at[pc]['operand_facts'][1],access='memory_write',width=2,base='A6',displacement=off)
    for pc,disp,reg in ((0x1AAA4,40,'A0'),(0x1AAAC,-200,'A0'),(0x1AAB0,-380,'A1')):
        require(at[pc]['mnemonic']=='lea' and at[pc]['operand_facts'][0]['displacement']==disp,'font phase/row advance differs');operand(at[pc],1,register=reg,width=4)
    for pc,reg in ((0x1AAA8,'D2'),(0x1AAB4,'D3'),(0x1AABA,'D0')):
        require(at[pc]['mnemonic']=='dbf','font loop differs');operand(at[pc],0,register=reg)
    require(at[0x1AAB8]['operand_facts'][0]['immediate_value']==2,'second word-column step differs')
    require([r['mnemonic']for r in window(rows,0x1AA76,0x1AAA2)]==['move','or','move']*4,'four-plane OR order differs')
    expected={0x1AA24:(2,'A2',0,'D3'),0x1AA34:(2,'A2',0,'D3')}
    expected.update({pc:(2,'A6',disp,None)for pc,disp in ((0x1AA46,10),(0x1AA54,12),(0x1AA62,14))})
    expected.update({pc:(2,'A0',disp,None)for pc,disp in ((0x1AA7C,0),(0x1AA86,8192),(0x1AA92,16384),(0x1AA9E,24576))})
    checked_writes(block,expected)
    return {'instructions':len(block),'runtime_start':0x1AA0E,'runtime_end':0x1AAC0,
            'divisors_read_bytes':8,'decimal_work_bytes':10,'glyph_words':8,
            'numeric_glyph_offsets':[10,12,14],'groups':2,'phases_per_group':4,
            'rows_per_glyph':5,'planes':4,'font_phase_bytes':380,
            'destination_word_columns':2,'clears_destination':False}


def check_source(rows,analysis,data):
    require(len(data)==489472 and hashlib.sha256(data).hexdigest()==MAIN_SHA256,'main identity differs')
    require(all(r['provenance']=='accepted_instruction'and data[r['source_offset']:r['source_offset']+r['size']]==bytes.fromhex(r['bytes'])for r in rows),'source rows differ')
    hud=window(rows,0xC652,0xC8AE);at={r['source_offset']+0x800:r for r in rows}
    require(len(hud)==93,'HUD selector framing differs')
    for pc,bit in ((0xC66E,3),(0xC67A,4),(0xC684,2)):
        require(at[pc]['mnemonic']=='btst'and at[pc]['operand_facts'][0]['immediate_value']==bit,'mode flag test differs')
        operand(at[pc],1,address=0x4E37C,width=1)

    calls=[r for r in hud if r['mnemonic']=='jsr'];toggles=[r for r in hud if r['mnemonic']=='eori'and direct_address(r,r['operand_facts'][1])==0x16E2]
    require(len(calls)==18 and len(toggles)==18,'paired bank call inventory differs')
    for call,toggle in zip(calls,toggles,strict=True):
        operand(call,0,address=0x1B2EA,width=4)
        require(toggle['source_offset']==call['source_offset']+call['size']and toggle['operand_facts'][0]['immediate_value']==0x8000,'paired draw/toggle order differs')
    require(exact_writes(rows,0xC224)==[],'escape comparison has a direct writer')
    setters=[]
    for row,_index,p in exact_writes(rows,0xD2DA):
        require(p['width_bytes']==2 and row['mnemonic']in('move','clr'),'summary write kind differs')
        value=0 if row['mnemonic']=='clr'else row['operand_facts'][0]['immediate_value']
        require(value in(0,1,2,3),'direct summary setter is not a source constant')
        setters.append({'runtime':row['source_offset']+0x800,'value':value})
    require(len(setters)==10,'summary setter count differs')
    expected=[0xAB,0xB5,0xA7,0xAF]
    require([int.from_bytes(data[p-0x800:p-0x800+2],'big')for p in range(0xC8AE,0xC8B6,2)]==expected,'bounded glyph table differs')
    require([at[p]['operand_facts'][0]['immediate_value']for p in(0xC6C0,0xC790)]==[2,2],'shared phase XOR differs')
    masked=glyph_rows(rows);eight=eight_glyph_rows(rows)
    for base,step,offset,disp in ((0x1A44,0x1A4A,0x1A50,0xFC0),(0xCC56,0xCC5C,0xCC62,0x1C32),(0x2D61E,0x2D624,0x2D62A,0x12E0),(0x2E0DC,0x2E0E2,0x2E0E8,0x1142),(0x2E1AE,0x2E1B4,0x2E1BA,0xFB2)):
        require(at[base]['mnemonic']=='lea'and direct_address(at[base],at[base]['operand_facts'][0])==0x70000,'numeric buffer root differs')
        require(at[step]['mnemonic']=='adda'and direct_address(at[step],at[step]['operand_facts'][0])==0x16E2,'numeric bank add differs')
        require(at[offset]['mnemonic']=='lea'and at[offset]['operand_facts'][0]['base_register']=='A0'and at[offset]['operand_facts'][0]['displacement']==disp,'numeric destination displacement differs')
    for bank in(0,0x8000):
        for status_type in range(8):conditional_nonstack_stores(bank,status_type)

    for target,expected_callers in ((0x1AA0E,[0x1A68,0xCC66,0x2D62E]),(0x1AA66,[0x2E0EC,0x2E1BE])):
        found=[r['source_offset']+0x800 for r in rows if r['mnemonic']in('jsr','bsr') and direct_address(r,r['operand_facts'][0])==target]
        require(found==expected_callers,'eight-glyph direct caller inventory differs')
        require(all(any(e['source_offset']+0x800==pc and e['target_offset']+0x800==target and e['kind']==3 for e in analysis['edges'])for pc in expected_callers),'native direct-call edges differ')
    font=panel_text_receipt(data,data[0xBB2E-0x800:0xBB2E-0x800+380])
    alpha=font['font_slot_mapping'];streams=[]
    for start,text in ((0x1BB8,'SPD  000'),(0x1BC8,'SPD- 000'),(0xCE56,'ZOOM 000'),(0x2E2AE,'LOCK  ON'),(0x2E2BE,' SHOOT  ')):
        words=[int.from_bytes(data[p-0x800:p-0x800+2],'big')for p in range(start,start+16,2)]
        require(all(v%5==0 and v//5<len(alpha)for v in words),'glyph stream leaves the source alphabet')
        require(''.join(alpha[v//5]for v in words)==text,'eight-glyph text differs')
        streams.append({'runtime_start':start,'word_count':8,'initial_text':text})
    require([int.from_bytes(data[p-0x800:p-0x800+2],'big')for p in range(0x1AAC0,0x1AAC8,2)]==[10000,1000,100,10],'four decimal divisors differ')
    require([int.from_bytes(data[p-0x800:p-0x800+2],'big')for p in range(0x1AACC,0x1AAEA,2)]==[i*5 for i in range(15)],'five-times lookup differs')
    eight.update(font_sha256=font['font_sha256'],font_phase_views=font['phase_atlases'],streams=streams,formatter_callers=[0x1A68,0xCC66,0x2D62E],direct_blitter_callers=[0x2E0EC,0x2E1BE])
    asset=data[0x63B50:0x6B350]
    require(len(asset)==30720 and hashlib.sha256(asset).hexdigest()=='90542f06d35639ddce89cb1c16729bf4dcd9810f9dc372638cf702cee5caca57','existing masked atlas differs')
    static_indices=sorted(set(expected+[v+2 for v in expected]+[0x95,0x97,0x99,0x9B]))
    require(all(0<index<240 for index in static_indices),'static image/mask pair is outside atlas')
    return {'schema':'foft-hud-glyph-contract-v1','main_sha256':MAIN_SHA256,
            'hud':{'instructions':93,'runtime_start':0xC652,'runtime_end':0xC8AE,'draw_calls':18,'paired_bank_sequences':9,'escape_direct_snapshot_store':False,'summary_direct_setters':setters,'global_writer_or_index_closure':False},
            'masked_glyph':masked,'eight_glyph':eight,'static_masked_indices':static_indices,
            'conditional_nonstack_store_exclusions':{'banks':[0,32768],'status_row_domain':[0,7],'requires_stable_shown_coordinates_and_intact_return':True,'excludes_known_count_backup_saved_and_view_source_prefixes':True,'stack_disjointness_required_before_preservation':True,'wider_backup_stack_interrupt_or_runtime_closure':False,'native_effect_facts_emitted':False},'existing_masked_atlas_bytes':30720,'runtime_executed':False,'disk_placements_checked':False}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('main','rows','analysis','output'):parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args();report=check_source(json.loads(args.rows.read_text()),json.loads(args.analysis.read_text()),args.main.read_bytes());args.output.write_text(json.dumps(report,indent=2)+'\n')


if __name__=='__main__':main()
