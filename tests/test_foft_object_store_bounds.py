"""Synthetic bounded operands/slot streams only; no guest binary fixture."""
import copy
import struct

import pytest

from tools.foft_object_store_bounds import (
    check_point_transfers,
    check_scale_transfers,
    indexed,
    natural_point_words,
)


def quads():
    return struct.pack('>6H',0,4,0,10,20,30)*10


def projected(xy):
    points = list(xy)+[(0,0)]*(12-len(xy))
    return b''.join(struct.pack('>5h',0,0,256,x,y)for x,y in points)


@pytest.mark.parametrize(('xy','count'), [([(0,0),(4,0),(4,4),(0,4)],0),
    ([(0,4),(4,4),(4,0),(0,0)],80), ([(0,0)]*4,80)])
def test_checked_winding_keeps_word_sign_and_zero_result(xy,count):
    result,words = natural_point_words(quads(),projected(xy))
    assert len(words)==count and result['expected_point_word_writes']==count
    assert result['rejected_face_count']==10-count//8


@pytest.mark.parametrize('change',['short','nonquad','offset','style','difference_wrap','word_result_wrap'])
def test_natural_bound_refuses_unproved_input_contract(change):
    faces=bytearray(quads());xy=[(0,4),(4,4),(4,0),(0,0)]
    if change=='short': faces.pop()
    elif change=='nonquad': faces[2:4]=(3).to_bytes(2,'big')
    elif change=='offset': faces[4:6]=(120).to_bytes(2,'big')
    elif change=='style': faces[:2]=(32).to_bytes(2,'big')
    elif change=='difference_wrap': xy=[(-32768,0),(32767,0),(0,1),(0,0)]
    else: xy=[(0,0),(256,0),(256,256),(0,256)]
    with pytest.raises(ValueError,match='face|signed-WORD'):
        natural_point_words(bytes(faces),projected(xy))


def point_records(words):
    return [{'ranges':['points'],'access':'write','engine':'cpu','size':2,
             'address':0x1858C+2*(i%8),'data':hex(w)}for i,w in enumerate(words)]


def test_all_five_quad_groups_are_checked_not_just_hull_or_endpoint_hash():
    words=list(range(40));result=check_point_transfers(point_records(words),words)
    assert result['complete_quad_groups']==5
    assert result['write_span']==[0x1858C,0x1859C]


@pytest.mark.parametrize('change',['missing','extra','width','engine','address','value','middle'])
def test_point_transfer_sequence_does_not_accept_same_endpoints_only(change):
    words=list(range(40));records=point_records(words)
    if change=='missing': records.pop()
    elif change=='extra': records.append(records[-1])
    elif change=='width': records[5]['size']=4
    elif change=='engine': records[5]['engine']='blitter'
    elif change=='address': records[5]['address']+=2
    elif change=='value': records[5]['data']='0xffff'
    else: records[18],records[19]=records[19],records[18]
    with pytest.raises(ValueError,match='sequence'):
        check_point_transfers(records,words)


def scales():
    records=[]
    coefficients=[-32768,-1,0,1,127,256,32767,-256,16384]
    for block,value in zip((0,84,168,28,112,196,56,140,224),coefficients,strict=True):
        for i in range(12,-1,-2):
            shift=14-i//2
            half=value>>shift
            for offset,word in [(i,half),(i+14,-half)]:
                records.append({'ranges':['scales'],'access':'write','engine':'cpu','size':2,
                    'address':0xEEB0+block+offset,'data':hex(word&65535)})
    return records


def test_scale_bounds_are_independent_of_coefficient_sign_or_value():
    r=check_scale_transfers(scales())
    assert r['word_writes']==126 and r['blocks']==9
    assert r['receiver_span']==[0xEEB0,0xEFAC]


@pytest.mark.parametrize('change',['missing','duplicate','outside','order','width','sign','halving','first'])
def test_scale_proof_requires_every_cell_pair_and_chain(change):
    r=scales()
    if change=='missing': r.pop()
    elif change=='duplicate': r[-1]=copy.deepcopy(r[-2])
    elif change=='outside': r[-1]['address']=0xEFAC
    elif change=='order': r[0],r[1]=r[1],r[0]
    elif change=='width': r[0]['size']=4
    elif change=='sign': r[1]['data']='0x1'
    elif change=='halving': r[2]['data']='0x1'
    else: r[0]['data']='0x8000'
    with pytest.raises(ValueError,match='scale|blocks|pairs|partition'):
        check_scale_transfers(r)


@pytest.mark.parametrize('change',[None,'width','scale','index_width','displacement','update','bulk'])
def test_indexed_word_shape_is_not_widened_to_admit_other_store(change):
    p={'memory':True,'access':'memory_write','width_bytes':2,'bulk_transfer':False,
       'indexed':True,'base_register':'A2','index_register':'D6','index_width_bytes':2,
       'index_scale':1,'displacement_known':True,'displacement':0,'ea_update':0}
    if change=='width': p['width_bytes']=4
    elif change=='scale': p['index_scale']=2
    elif change=='index_width': p['index_width_bytes']=4
    elif change=='displacement': p['displacement_known']=False
    elif change=='update': p['ea_update']=1
    elif change=='bulk': p['bulk_transfer']=True
    if change:
        with pytest.raises(ValueError,match='indexed WORD'):indexed({'operand_facts':[p]},0,'memory_write','A2','D6',0)
    else:indexed({'operand_facts':[p]},0,'memory_write','A2','D6',0)
