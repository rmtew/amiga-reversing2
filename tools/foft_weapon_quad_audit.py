"""Check the original laser/Plasma screen-quad ingress, without guest execution."""
import argparse
import hashlib
import json
import struct
from pathlib import Path

from tools.foft_flight_motion_audit import direct_address
from tools.foft_irq_write_audit import require
from tools.foft_render_contract_audit import MAIN_SHA256, operand, window


def initial_quad_targets(data, base=0x800):
    """Follow the source-bounded two-column table; no pointer-looking scan."""
    start, end = 0x2E51C, 0x2E61C
    require(len(data) >= end-base and base <= 0x2E4DC, 'table/pool span missing')
    rows = [struct.unpack_from('>2I', data, 0x2E4DC-base+8*i) for i in range(8)]
    expected = [(start+16*i, start+128+16*i) for i in range(8)]
    require(rows == expected, 'initial two-column quad relation differs')
    targets = [p for row in rows for p in row]
    require(len(set(targets)) == 16 and sorted(targets) == list(range(start,end,16)),
            'quad pool does not have distinct complete records')
    return {'table_runtime_start':0x2E4DC,'table_runtime_end':start,
            'rows':8,'stride':8,'columns':[0,4], 'pointer_width':4,
            'pool_runtime_start':start,'pool_runtime_end':end,
            'record_count':16,'record_size':16,'fields_per_record':8,
            'record_field_width':2,'initial_pointer_pairs':[list(r)for r in rows],
            'pool_sha256':hashlib.sha256(data[start-base:end-base]).hexdigest(),
            'current_pointer_constness_or_frame_bound':False}


def copy_quad(at, pcs, postincrement_destination):
    require(len(pcs)==4, 'quad copy needs four LONGs')
    for i,pc in enumerate(pcs):
        row=at[pc];require(row['mnemonic']=='move','quad copy operation differs')
        src,dst=row['operand_facts']
        require(src['access']=='memory_read'and src['width_bytes']==4 and
                src['base_register']=='A0'and src['ea_update']==1 and
                src['displacement']==0 and not src['indexed'],'quad source cursor differs')
        require(dst['access']=='memory_write'and dst['width_bytes']==4 and
                dst['base_register']=='A6'and not dst['indexed']and
                dst['ea_update']==int(postincrement_destination) and
                dst['displacement']==(0 if postincrement_destination else 4*i),
                'quad destination shape differs')


def check_source(rows, data):
    require(len(data)==489472 and hashlib.sha256(data).hexdigest()==MAIN_SHA256,
            'main identity differs')
    require(all(r['provenance']=='accepted_instruction'and
                data[r['source_offset']:r['source_offset']+r['size']]==bytes.fromhex(r['bytes'])
                for r in rows),'accepted bytes differ')
    at={r['source_offset']+0x800:r for r in rows}
    laser=window(rows,0x2D902,0x2D95E)
    plasma=window(rows,0x2E340,0x2E3B8)
    reset=window(rows,0xFCFE,0xFD3E)
    for pcs,post in [([0x2D92A,0x2D92C,0x2D92E,0x2D930],True),
                     ([0x2D94E,0x2D950,0x2D952,0x2D954],True),
                     ([0x2E372,0x2E374,0x2E378,0x2E37C],False),
                     ([0x2E390,0x2E392,0x2E396,0x2E39A],False)]:copy_quad(at,pcs,post)
    for pc,target in [(0x2D908,0x2D97A),(0x2D948,0x2D98A),(0x2E364,0x2E4DC)]:
        require(at[pc]['mnemonic']=='lea','quad source root differs')
        operand(at[pc],0,address=target,width=4)
    for pc in(0x2D902,0x2D942,0x2E354,0x2E38A):
        operand(at[pc],0,address=0x1858C,width=4)
    for pc in(0x2D93C,0x2D958,0x2E380,0x2E3A0):
        require(at[pc]['mnemonic']=='jsr','quad consumer differs')
        operand(at[pc],0,address=0x15E60,width=4)
    for pc in(0x2D932,0x2D956,0x2E362,0x2E39E):
        require(at[pc]['operand_facts'][0]['immediate_value']==4,'quad count differs')
        operand(at[pc],1,register='D7',width=4)
    for pc,value in((0x2D934,14),(0x2E35A,8)):
        require(at[pc]['operand_facts'][0]['immediate_value']==value,'style value differs')
        operand(at[pc],1,address=0x1858A)
    require(at[0x2E36A]['mnemonic']=='asl'and at[0x2E36A]['operand_facts'][0]['immediate_value']==3,
            'pointer-row shift differs')
    for pc,update in((0x2E36E,1),(0x2E388,0)):
        p=at[pc]['operand_facts'][0]
        require(at[pc]['mnemonic']=='movea'and p['width_bytes']==4 and
                p['base_register']=='A5'and p['ea_update']==update,'pointer-column load differs')
    for pc,read in((0x2E370,False),(0x2E386,True)):
        p=at[pc]['operand_facts'][0 if read else 1]
        operand(at[pc],1 if read else 0,register='A5',width=4)
        require(p['base_register']=='A7'and p['width_bytes']==4 and
                p['ea_update']==(1 if read else 2),'saved table cursor differs')
    require(len(reset)==12,'orientation reset extent differs')
    cells=[]
    for row in reset[1:7]+reset[8:11]:
        require(row['mnemonic']=='move','orientation cell store differs')
        address=direct_address(row,row['operand_facts'][1]);operand(row,0,register='D0')
        cells.append(address)
    require(sorted(cells)==list(range(0xFCD4,0xFCE6,2)),'orientation cell coverage differs')
    require(reset[0]['operand_facts'][0]['immediate_value']==0 and
            reset[7]['operand_facts'][0]['immediate_value']==0x3FFF,
            'orientation reset constants differ')
    require(reset[-1]['mnemonic']=='bra','orientation reset tail differs')
    require([struct.unpack_from('>2h',data,p-0x800)for p in(0x2D97A,0x2D98A)]==[(158,72),(162,72)], 'initial laser points differ')
    for pc,value in((0x2D90E,160),(0x2D912,160),(0x2D91A,64),(0x2D922,64)):
        require(at[pc]['operand_facts'][0]['immediate_value']==value, 'laser point initialization differs')
    require(at[0x14DE4]['mnemonic']=='rts' and at[0x14DE4]['size']==2,'return-only view stage differs')
    pool=initial_quad_targets(data)
    return {'schema':'foft-weapon-quad-ingress-v1','main_sha256':MAIN_SHA256,
            'accepted_instructions':len(laser)+len(plasma)+len(reset),
            'laser':{'runtime_start':0x2D902,'runtime_end':0x2D95E,
                     'source_quads':[0x2D97A,0x2D98A],'record_size':16,
                     'source_first_points':[[158,72],[162,72]],
                     'pre_draw_first_point':[160,64],'installed_style':14},
            'plasma':dict(pool,runtime_start=0x2E340,runtime_end=0x2E3B8,
                          installed_style=8,table_cursor_saved_across_first_call=True),
            'shared_submission':{'destination':0x1858C,'long_copies_per_quad':4,
                                 'vertex_count':4,'rasterizer':0x15E60,
                                 'second_call_style_or_current_receiver_closure':False},
            'axis_aligned_reset':{'runtime_start':0xFCFE,'runtime_end':0xFD3E,
                                  'off_diagonal':0,'diagonal':0x3FFF,
                                  'exact_unit_identity_or_angle_reset':False},
            'runtime_executed':False,'disk_placements_checked':False}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in('main','rows','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();report=check_source(json.loads(a.rows.read_text()),a.main.read_bytes())
    a.output.write_text(json.dumps(report,indent=2)+'\n')


if __name__=='__main__':main()
