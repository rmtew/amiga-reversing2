"""Check the scenery selector window, page shifts and twelve-cell CPU display."""
import argparse
import hashlib
import json
from pathlib import Path

from tools.foft_action_ownership_audit import rng_effect_inventory
from tools.foft_flight_motion_audit import direct_address
from tools.foft_irq_write_audit import require
from tools.foft_render_contract_audit import MAIN_SHA256, operand, window


def shifted_window_copy(words, direction):
    """Only the original overlapping copy prefix; generation is intentionally separate."""
    require(len(words)==16,'four physical rows required')
    require(direction in('row','previous_column','next_column'),'unknown shift')
    result=list(words)
    if direction=='row':result[:12]=words[4:16]
    else:
        for i in range(4):
            j=i*4
            if direction=='previous_column':result[j:j+3]=words[j+1:j+4]
            else:result[j+1:j+4]=words[j:j+3]
    return result


def byte_planes(value):
    require(type(value)is int and 0<=value<=0xFFFFFFFF,'LONG row required')
    return [(value>>shift)&255 for shift in(24,16,8,0)]


def bitmap_cells():
    return [{'selector_offset':2*(4*row+column),
             'destination_offset':0x19DA-320*row+column}
            for row in range(3)for column in range(4)]


def memory_operand(p,base,width,displacement=0,update=0,access=None):
    require(p['memory']and p['base_register']==base and p['width_bytes']==width and
            p['displacement_known']and p['displacement']==displacement and
            p['ea_update']==update and not p['indexed']and
            (access is None or p['access']==access),'memory shape differs')


def check_source(rows,analysis,data):
    require(len(data)==489472 and hashlib.sha256(data).hexdigest()==MAIN_SHA256,'main identity differs')
    require(all(r['provenance']=='accepted_instruction'and data[r['source_offset']:r['source_offset']+r['size']]==bytes.fromhex(r['bytes'])for r in rows),'accepted bytes differ')
    at={r['source_offset']+0x800:r for r in rows}
    rng_rows=window(rows,0x1B3CA,0x1B420);rng=rng_effect_inventory(rng_rows)
    require(rng['explicit_register_writes']==['D0','D1']and all(not p.get('ea_update')for r in rng_rows for p in r['operand_facts']),'RNG carried cursor preservation differs')
    draw=window(rows,0x4A120,0x4A3A8)
    producers=[window(rows,lo,hi)for lo,hi in((0x4CCF4,0x4CE00),(0x4CE00,0x4CF26),(0x4CF26,0x4D050))]
    require(len(draw)==208 and [len(p)for p in producers]==[70,73,75],'window routine framing differs')
    require(direct_address(at[0x4A120],at[0x4A120]['operand_facts'][0])==0x476AA,'selector root differs')
    operand(at[0x4A124],0,address=0x70000,width=4)
    operand(at[0x4A12A],0,address=0x16E2,width=4)
    require(at[0x4A130]['operand_facts'][0]['displacement']==0x19DA,'bitmap destination differs')
    loads=[r for r in draw if r['mnemonic']=='move'and len(r['operand_facts'])==2 and r['operand_facts'][0].get('base_register')=='A0']
    require(len(loads)==12,'twelve selector loads required')
    for r in loads:
        memory_operand(r['operand_facts'][0],'A0',2,update=1,access='memory_read');operand(r,1,register='D0')
    roots=[r for r in draw if r['mnemonic']=='lea'and direct_address(r,r['operand_facts'][0])==0x4A3A8]
    require(len(roots)==12,'glyph roots differ')
    loops=[r['source_offset']+0x800 for r in draw if r['mnemonic']=='move'and r['operand_facts'][0].get('base_register')=='A2']
    require(len(loops)==12,'glyph row loops differ')
    for pc in loops:
        part=window(rows,pc,pc+30)
        require([r['mnemonic']for r in part]==['move','move','lsr','move','lsr','move','lsr','move','lea','dbf'],'glyph row structure differs')
        memory_operand(part[0]['operand_facts'][0],'A2',4,update=1,access='memory_read')
        for i,disp in((1,24576),(3,16384),(5,8192),(7,0)):
            memory_operand(part[i]['operand_facts'][1],'A1',1,disp,access='memory_write')
            operand(part[i],0,register='D0',width=1)
        for i in(2,4,6):
            require(part[i]['operand_facts'][0]['immediate_value']==8,'plane byte shift differs');operand(part[i],1,register='D0',width=4)
        require(part[8]['operand_facts'][0]['displacement']==40,'bitmap row stride differs')
        require(at[pc-2]['operand_facts'][0]['immediate_value']==7,'eight-row glyph extent differs')
    # Decode just A1 address setup between the separately checked row loops.
    cursor=0;destinations=[];pc_to_end={pc:pc+30 for pc in loops};skip_until=0
    for r in draw:
        pc=r['source_offset']+0x800
        if pc<skip_until:continue
        if pc in pc_to_end:
            destinations.append(cursor);cursor+=8*40;skip_until=pc_to_end[pc];continue
        ps=r['operand_facts']
        if r['mnemonic']=='lea'and ps[-1].get('direct_register')=='A1'and ps[0].get('base_register')=='A1':cursor+=ps[0]['displacement']
        elif r['mnemonic']in('addq','suba')and ps[-1].get('direct_register')=='A1':
            cursor+=(1 if r['mnemonic']=='addq'else -1)*ps[0]['immediate_value']
    require(destinations==[c['destination_offset']for c in bitmap_cells()],'bitmap cell ordering differs')
    # Fixed forward copies deliberately include the retained fourth row.
    require(at[0x4CD00]['operand_facts'][0]['displacement']==8,'row copy source differs')
    for pc in range(0x4CD04,0x4CD10,2):
        row=at[pc];memory_operand(row['operand_facts'][0],'A1',4,update=1);memory_operand(row['operand_facts'][1],'A0',4,update=1)
    for pc,delta in((0x4CE14,-1),(0x4CF3C,1)):
        row=at[pc];require(row['mnemonic']==('subq'if delta<0 else'addq')and row['operand_facts'][0]['immediate_value']==1,'column movement differs');operand(row,1,address=0x4E0AE)
    for _root,pcs,widths,disps in((0x4CE00,[0x4CE1A,0x4CE1C,0x4CE22,0x4CE28,0x4CE2E,0x4CE34,0x4CE3A,0x4CE40],[4]*4+[2]*4,[0,8,16,24,4,12,20,28]),(0x4CF26,[0x4CF42,0x4CF44,0x4CF4A,0x4CF50,0x4CF5A,0x4CF5C,0x4CF62,0x4CF68],[4]*4+[2]*4,[0,8,16,24,0,8,16,24])):
        for pc,width,disp in zip(pcs,widths,disps,strict=True):
            memory_operand(at[pc]['operand_facts'][0],'A1',width,disp);memory_operand(at[pc]['operand_facts'][1],'A0',width,disp)
    calls={}
    for lo,hi in((0x4CCF4,0x4CE00),(0x4CE00,0x4CF26),(0x4CF26,0x4D050)):
        calls[str(lo)]=[{'runtime':e['source_offset']+0x800,'target':e['target_offset']+0x800}for e in analysis['edges']if e['kind']==3 and lo<=e['source_offset']+0x800<hi]
    wrap=window(rows,0x4C442,0x4C4F4)
    for pc,target in((0x4C4B2,0x4CCF4),(0x4C4D2,0x4CF26),(0x4C4E8,0x4CE00)):
        require(any(e['kind']==3 and e['source_offset']+0x800==pc and e['target_offset']+0x800==target for e in analysis['edges']),'selector-wrap call differs')
    direct_reads=[(r['source_offset']+0x800,direct_address(r,p),p['width_bytes'])for r in rows for p in r['operand_facts']if p.get('access')=='memory_read'and direct_address(r,p)is not None and 0x476AA<=direct_address(r,p)<0x476CA]
    require({address for _,address,_ in direct_reads}=={0x476AC,0x476AE,0x476B4,0x476B6}and all(width==2 for _,_,width in direct_reads),'active page selector views differ')
    glyph=data[0x4A3A8-0x800:0x4A7A8-0x800]
    require(len(glyph)==1024,'atlas span differs')
    return {'schema':'foft-scenery-window-v1','main_sha256':MAIN_SHA256,'accepted_instructions':426,'existing_selector_wrap_instructions':len(wrap),
            'window':{'runtime_start':0x476AA,'runtime_end':0x476CA,'physical_rows':4,'words_per_row':4,'displayed_words':12,'active_page_indices':[1,2,5,6],'direct_page_selector_reads':[{'runtime':pc,'address':address,'width':width}for pc,address,width in direct_reads]},
            'glyphs':{'runtime_start':0x4A3A8,'runtime_end':0x4A7A8,'count':32,'record_bytes':32,'long_rows':8,'retained_row_type':'InterleavedPlaneByteRecord','row_records':256,'row_record_size':4,'plane_byte_order':'high to low -> planes 0..3','sha256':hashlib.sha256(glyph).hexdigest()},
            'display':{'runtime_start':0x4A120,'runtime_end':0x4A3A8,'cells':bitmap_cells(),'planes':4,'plane_spacing':8192,'row_stride':40,'screen_rectangle_under_canonical_bank':[144,149,32,24],'global_selector_or_bank_invariant':False},
            'shifts':{'row':{'runtime_start':0x4CCF4,'runtime_end':0x4CE00,'copy_bytes':24,'source_offset':8,'destination_offset':0,'row_increment':1},'previous_column':{'runtime_start':0x4CE00,'runtime_end':0x4CF26,'column_increment':-1},'next_column':{'runtime_start':0x4CF26,'runtime_end':0x4D050,'column_increment':1}},
            'direct_producer_calls':calls,'rng_explicit_register_writes':rng['explicit_register_writes'],'rng_implicit_address_updates':False,'runtime_executed':False,'disk_placements_checked':False}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in('main','rows','analysis','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();r=check_source(json.loads(a.rows.read_text()),json.loads(a.analysis.read_text()),a.main.read_bytes());a.output.write_text(json.dumps(r,indent=2)+'\n')


if __name__=='__main__':main()
