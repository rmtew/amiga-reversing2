"""Recheck repair-field pixels and drive-derived flight/display source links."""
import argparse
import hashlib
import json
from pathlib import Path

from tools.foft_action_ownership_audit import intersects
from tools.foft_flight_motion_audit import direct_address
from tools.foft_irq_write_audit import require
from tools.foft_render_contract_audit import (
    MAIN_SHA256,
    operand,
    panel_text_receipt,
    window,
)

CLEAR_FIELDS=((1,1),(2,4),(8,2),(11,1),(12,1),(14,2),(16,1))
DRIVES=tuple(0x4E2FC+4*i for i in range(6))


def cleared_field_row(data):
    require(len(data)==18,'eighteen source bytes required')
    result=bytearray(data)
    for start,width in CLEAR_FIELDS:result[start:start+width]=b'\0'*width
    result[0]&=0xF0;result[6]&=0x0F
    return bytes(result)


def drive_terms(slot,grade,damage=None):
    """Finite original WORD algebra, under an explicit ordinary damage premise."""
    require(type(slot)is int and 1<=slot<=6 and type(grade)is int and 0<=grade<=65535,'drive WORD domain required')
    speed=(8*((slot*grade)&65535)+128)&65535
    if damage is not None:
        require(type(damage)is int and 0<=damage<=100,'conditional damage range required')
        quotient=speed*(100-damage)//100
        require(quotient<=65535,'unsigned quotient does not fit')
        speed=quotient
    return {'translation_limit_word':speed,'turn_step_word':(grade+slot)&65535,
            'course_range_word':((speed>>2)+40)&65535}


def check_source(rows,analysis,data):
    require(len(data)==489472 and hashlib.sha256(data).hexdigest()==MAIN_SHA256,'main identity differs')
    require(all(r['provenance']=='accepted_instruction'and data[r['source_offset']:r['source_offset']+r['size']]==bytes.fromhex(r['bytes'])for r in rows),'accepted bytes differ')
    at={r['source_offset']+0x800:r for r in rows}
    clear=window(rows,0x1D5B8,0x1D6A0);horizontal=window(rows,0x1D8CC,0x1D918);vertical=window(rows,0x1D918,0x1D960)
    drive=window(rows,0x2EF72,0x2F092);reset=window(rows,0x6E98,0x6F04)
    require([len(r)for r in(clear,horizontal,vertical,drive)]==[59,29,27,71],'primitive framing differs')
    operand(clear[0],0,address=0x70000,width=4);operand(clear[1],0,address=0x16E2,width=4)
    require(clear[2]['operand_facts'][0]['displacement']==1018 and clear[3]['operand_facts'][0]['immediate_value']==95,'clear origin/rows differ')
    actual=[]
    for row in clear:
        if row['mnemonic']=='clr':
            p=row['operand_facts'][0]
            require(p['memory']and p['base_register']=='A0'and not p['indexed']and not p['ea_update'],'clear cursor differs')
            actual.append((p['displacement'],p['width_bytes']))
    require(actual==[(field+plane*8192,width)for field,width in CLEAR_FIELDS for plane in range(4)],'clear field footprints differ')
    masks=[]
    for row in clear:
        if row['mnemonic']=='andi':masks.append(row['operand_facts'][0]['immediate_value'])
    require(masks==[240]*4+[15]*4,'partial field masks differ')
    for block,pcs,reg in[(horizontal,[0x1D8F8,0x1D8FA,0x1D8FE,0x1D902],'D2'),(vertical,[0x1D946,0x1D948,0x1D94C,0x1D950],'D3')]:
        for pc,disp in zip(pcs,(0,8192,16384,24576),strict=True):
            row=at[pc];require(row['mnemonic']=='bset','span pixel operation differs');p=row['operand_facts'][1]
            require(p['width_bytes']==1 and p['base_register']=='A0'and p['displacement']==disp,'span plane differs')
        require(block[-1]['mnemonic']=='rts'and block[-2]['mnemonic']=='movea','saved A0 return differs')
        decrements=[r for r in block if r['mnemonic']=='subq'and r['operand_facts'][-1].get('direct_register')==reg]
        require(len(decrements)==1 and decrements[0]['operand_facts'][0]['immediate_value']==1,'body-first span counter differs')
    require(at[0x2EF72]['mnemonic']=='addq'and at[0x2EF78]['operand_facts'][0]['immediate_value']==31 and at[0x2EF80]['mnemonic']=='ble'and at[0x2EF82]['mnemonic']=='clr','retained service counter contract differs')
    operand(at[0x2EF72],1,address=0x2F092);operand(at[0x2EF78],1,address=0x2F092);operand(at[0x2EF82],0,address=0x2F092)
    for pcs,second in[((0x2EFFC,0x2F00E,0x2F020,0x2F032,0x2F044,0x2F056),False),((0x2EFF6,0x2F008,0x2F01A,0x2F02C,0x2F03E,0x2F050),True),((0x6E9A,0x6EA6,0x6EB2,0x6EBE,0x6ECA,0x6ED6),False)]:
        for pc,address in zip(pcs,DRIVES,strict=True):operand(at[pc],0,address=address+(2 if second else 0))
    for pc,address in((0x2F076,0x4E704),(0x6EEA,0x4E704),(0x2F07E,0x4E332),(0x6EF2,0x4E332),(0x2F08A,0x4E69A),(0x6EFE,0x4E69A)):
        operand(at[pc],1,address=address)
    require([r['mnemonic']for r in window(rows,0x2F05C,0x2F090)]==['move','mulu','add','add','addi','add','move','sub','mulu','divu','move','add','move','lsr','addi','move'],'damage-adjusted drive reduction differs')
    for pc,value in((0x2F064,64),(0x2F06A,100),(0x2F072,100),(0x2F084,2),(0x2F086,40)):
        require(at[pc]['operand_facts'][0]['immediate_value']==value,'drive scalar differs')
    # Full explicit writer inventory of this leaf; no effect fact is promoted.
    writes=[(r['source_offset']+0x800,p)for r in drive for p in r['operand_facts']if p.get('access')=='memory_write']
    require([pc for pc,_ in writes]==[0x2EF72,0x2EF78,0x2EF82,0x2EFAE,0x2EFF2,0x2F076,0x2F07E,0x2F08A],'drive leaf writer set differs')
    cargo=window(rows,0x2EFDC,0x2EFF4)
    require([r['mnemonic']for r in cargo]==['lea','moveq','tst','bne','addq','dbf','bra','subq'],'bounded cargo scan differs')
    operand(cargo[0],0,address=0x4E7C6,width=4)
    require(cargo[1]['operand_facts'][0]['immediate_value']==24 and cargo[4]['operand_facts'][0]['immediate_value']==2,'cargo probe count/stride differs')
    require(all(r['mnemonic']not in('jsr','bsr','jmp','movem')for r in drive),'drive leaf has unsummarized call/restore')
    links={(e['source_offset']+0x800,e['target_offset']+0x800)for e in analysis['edges']if e.get('target_offset',-1)>=0}
    require({(0x2EFE6,0x2EFF2),(0x2EFEA,0x2EFE4),(0x2EFEE,0x2EFF4)}<=links,'cargo scan control edges differ')
    require({r['source_offset']+0x800 for r in drive for p in r['operand_facts']if p.get('direct_register')=='A0'and 'write'in p.get('access','')}=={0x2EFDC,0x2EFE8},'cargo receiver has another explicit writer')
    domains=[]
    for pc,p in writes:
        require(p['width_bytes']==2 and not p['indexed']and not p['ea_update']and not p['bulk_transfer'],'drive leaf store width differs')
        address=direct_address(at[pc],p)
        if pc==0x2EFF2:
            require(p['base_register']=='A0'and p['displacement']==0,'cargo store cursor differs');span=[0x4E7C6,0x4E7C6+50]
        else:
            require(address is not None,'unresolved direct leaf writer');span=[address,address+2]
        domains.append({'runtime':pc,'span':span,'width':2})
    protected=[(0x2F094,0x2F096),(0x4E726,0x4E728),(0x4E6A4,0x4E6A6),(0xE816,0xEB16),(0xEB16,0xEC16)]
    require(all(not intersects(d['span'],band)for d in domains for band in protected),'drive leaf store touches reviewed count/view prefix')
    # Match producers to the original purchase titles, then the repair caller labels.
    operand(at[0x336A4],0,address=DRIVES[0],width=4)
    require(direct_address(at[0x336A0],at[0x336A0]['operand_facts'][0])==0x3383E,'drive purchase table root differs')
    for pc,value,reg in((0x336AC,6,'D7'),(0x336B2,4,'A5'),(0x336B4,8,'A1')):
        require(at[pc]['operand_facts'][0]['immediate_value']==value,'purchase row extent/stride differs');operand(at[pc],1,register=reg,width=4 if reg=='D7'else 2)
    require(at[0x337BA]['mnemonic']=='move'and at[0x337BA]['operand_facts'][1]['base_register']=='A5'and at[0x337BA]['operand_facts'][1]['width_bytes']==2,'drive grade producer differs')
    alphabet=panel_text_receipt(data,data[0xBB2E-0x800:0xBB2E-0x800+380])['font_slot_mapping']
    titles=[]
    for i in range(7):
        pos=0x3383E-0x800+8*i;pointer=int.from_bytes(data[pos:pos+4],'big');start=pointer-0x800+4
        require(0<=start<len(data),'purchase title leaves member')
        titles.append(data[start:data.index(0,start)].decode('ascii').strip())
    require(titles==['Ion Drives','Plasma Drives','Fusion Plants','Photon Drives','Matter/Antimatter Drives','Star Drives','Shields'],'purchase titles differ')
    repair=[]
    for check,label_pc,label_root,count_pc,count,damage_pc,slot,text in[(0x1CAA2,0x1CAAC,0x1D420,0x1CAB2,9,0x1CAB4,0,'ION DRIVE'),(0x1CAC6,0x1CAD0,0x1D432,0x1CAD6,12,0x1CAD8,1,'PLASMA DRIVE'),(0x1CAEA,0x1CAF4,0x1D44A,0x1CAFA,12,0x1CAFC,2,'FUSION DRIVE'),(0x1CB0E,0x1CB18,0x1D462,0x1CB1C,12,0x1CB20,5,'PHOTON DRIVE'),(0x1CB32,0x1CB3C,0x1D47A,0x1CB40,13,0x1CB44,3,'ANTIMAT DRIVE'),(0x1CB56,0x1CB60,0x1D494,0x1CB64,10,0x1CB68,4,'STAR DRIVE')]:
        operand(at[check],0,address=DRIVES[slot]);operand(at[damage_pc],0,address=DRIVES[slot]+2,width=4)
        require(direct_address(at[label_pc],at[label_pc]['operand_facts'][0])==label_root and at[count_pc]['operand_facts'][0]['immediate_value']==count,'repair title/length differs')
        words=[int.from_bytes(data[label_root-0x800+2*i:label_root-0x800+2*i+2],'big')for i in range(count)]
        require(all(v%5==0 and v//5<len(alphabet)for v in words),'repair glyph domain differs')
        require(''.join(alphabet[v//5]for v in words)==text,'repair glyph label differs')
        repair.append({'slot_index':slot,'grade_address':DRIVES[slot],'damage_address':DRIVES[slot]+2,'purchase_title':titles[slot],'repair_glyph_label':text,'repair_caller':check})
    calls={}
    for target in(0x1D5B8,0x1D8CC,0x1D918,0x2EF72):calls[str(target)]=[e['source_offset']+0x800 for e in analysis['edges']if e['kind']==3 and e['target_offset']+0x800==target]
    require(list(calls.values())==[[0x1C99E],[0x1CC72,0x1CC9A],[0x1CC86,0x1CCAC],[0x2EE38]],'ordinary caller framing differs')
    consumers={}
    for address in(0x4E704,0x4E332,0x4E69A):
        consumers[str(address)]=[r['source_offset']+0x800 for r in rows if any(p['access']=='memory_read'and direct_address(r,p)==address for p in r['operand_facts'])]
    require(0x1E28A in consumers[str(0x4E69A)]or any(0x1E220<=p<0x1E29A for p in consumers[str(0x4E69A)]),'course-lock range consumer missing')
    return {'schema':'foft-frame-field-contract-v1','main_sha256':MAIN_SHA256,'new_source_chain_instructions':186,'existing_initial_drive_path_instructions':len(reset),
            'clear':{'runtime_start':0x1D5B8,'runtime_end':0x1D6A0,'rows':96,'planes':4,'plane_stride':8192,'row_stride':40,'origin':1018,'zero_fields':[list(v)for v in CLEAR_FIELDS],'partial_masks':{'0':240,'6':15},'untouched_bytes':[7,10,13,17],'restores_A0':False},
            'horizontal':{'runtime_start':0x1D8CC,'runtime_end':0x1D918,'ordered_nonzero_span':'end exclusive','clips':False},'vertical':{'runtime_start':0x1D918,'runtime_end':0x1D960,'ordered_nonzero_span':'end exclusive','clips':False},
            'drive_records':{'runtime_start':DRIVES[0],'runtime_end':DRIVES[-1]+4,'count':6,'stride':4,'fields':{'gradeWord':0,'damageWord':2},'selection':'first nonzero grade among first five, otherwise sixth even if zero','global_grade_damage_or_irq_bound':False},
            'derived_outputs':{'translation_limit_word':0x4E704,'turn_step_word':0x4E332,'course_range_word':0x4E69A,'initial_path_ignores_damage':True,'ordinary_update_applies_damage':True},'direct_callers':calls,'direct_output_reads':consumers,'conditional_leaf_write_domains':domains,'leaf_write_domain_excludes_known_count_saved_and_view_prefixes':True,'cargo_probed_words':25,'cargo_commodity_ownership_or_async_preservation_proved':False,'purchase_and_repair_source_crosswalk':repair,'repair_title_state_mapping_differs_for_slots':[3,4,5],
            'runtime_executed':False,'disk_placements_checked':False}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in('main','rows','analysis','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();r=check_source(json.loads(a.rows.read_text()),json.loads(a.analysis.read_text()),a.main.read_bytes());a.output.write_text(json.dumps(r,indent=2)+'\n')


if __name__=='__main__':main()
