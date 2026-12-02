"""Keep the sixteen-byte identity proof inside native-owned code, not data."""
import hashlib
from types import SimpleNamespace

import pytest

from amiga_reversing.tools.copperline_runtime import payload_at_pc
from amiga_reversing.tools.runtime_identity import (
    canonical_code_identity_view,
    phase_identity_view,
    verified_member_runtime_row,
)


def setup():
    row={'kind':'instruction','section_index':0,'start_offset':28}
    view={'section_index':0,'source_start':0,'source_end':64,'base_addr':0x800}
    page={'items':[{'source_offset':i,'size':4,'provenance':'accepted_instruction'}for i in range(0,32,4)],'has_more':False}
    return row,view,page,SimpleNamespace(query_payload=lambda *a,**kw:page)


def test_preceding_code_identifies_return_without_reading_changed_following_data(tmp_path):
    row,view,_,a=setup();identity=canonical_code_identity_view(a,row,view)
    original=bytes(range(64));live=original[:32]+b'X'*32;p=tmp_path/'main.bin';p.write_bytes(original)
    reads=[]
    client=SimpleNamespace(read_memory=lambda address,size:reads.append((address,size))or live[address-0x800:address-0x800+size])
    assert payload_at_pc(client,p,0x81C,runtime_view=view)['status']!='pc_matched'
    reads.clear();result=payload_at_pc(client,p,0x81C,runtime_view=identity)
    assert result['status']=='pc_matched'and int(result['payload_offset'],0)==28
    assert int(result['runtime_base'],0)==0x800
    assert all(address+size<=0x820 for address,size in reads)


def test_wrong_current_code_is_not_rescued_by_the_narrow_window(tmp_path):
    row,view,_,a=setup();identity=canonical_code_identity_view(a,row,view)
    original=bytes(range(64));p=tmp_path/'main.bin';p.write_bytes(original)
    live=b'X'*64;client=SimpleNamespace(read_memory=lambda address,size:live[address-0x800:address-0x800+size])
    assert payload_at_pc(client,p,0x81C,runtime_view=identity)['status']!='pc_matched'


@pytest.mark.parametrize('change',['gap','data','overlap','truncated','short','missing','wrong_section'])
def test_identity_never_borrows_unknown_or_unowned_bytes(change):
    row,view,page,a=setup()
    if change=='gap':page['items']=[p for p in page['items']if p['source_offset']!=20]
    elif change=='data':page['items'][0]['provenance']='data'
    elif change=='overlap':page['items'][1]['source_offset']=2
    elif change=='truncated':page['has_more']=True
    elif change=='short':page['items']=page['items'][-2:]
    elif change=='missing':row['start_offset']=30
    elif change=='wrong_section':row['section_index']=1
    with pytest.raises(ValueError,match='Canonical'):canonical_code_identity_view(a,row,view)


def test_phase_identity_is_only_a_subset_with_the_same_affine_mapping():
    row,view,_,a=setup();identity=canonical_code_identity_view(a,row,view)
    p={'source_offset':28,'breakpoint_address':0x81C,'runtime_view':view,'identity_view':identity}
    assert phase_identity_view(p)==identity
    assert phase_identity_view({'runtime_view':view})==view


@pytest.mark.parametrize(('key','value'),[('base_addr',0x1000),('source_start',-1),('source_end',65),('source_end',8),('section_index',1)])
def test_modified_identity_view_cannot_change_scope_or_mapping(key,value):
    row,view,_,a=setup();identity=canonical_code_identity_view(a,row,view);identity[key]=value
    p={'source_offset':28,'breakpoint_address':0x81C,'runtime_view':view,'identity_view':identity}
    with pytest.raises(ValueError,match='Code identity'):phase_identity_view(p)


def test_repeated_model_prefix_can_expand_to_unique_64_bytes_without_borrowing_data(tmp_path):
    shared=bytes(range(36));first=shared+bytes(range(100,160));second=shared+bytes(range(160,220))
    original=first+b'\0'*32+second;p=tmp_path/'main.bin';p.write_bytes(original)
    live=first+b'X'*32+second
    client=SimpleNamespace(read_memory=lambda address,size:live[address-0x800:address-0x800+size])
    view={'section_index':0,'source_start':0,'source_end':len(original),'base_addr':0x800}
    row={'kind':'instruction','section_index':0,'start_offset':0}
    page={'items':[{'source_offset':i,'size':4,'provenance':'accepted_instruction'}for i in [*range(0,96,4),*range(128,224,4)]],'has_more':False}
    artifact=SimpleNamespace(query_payload=lambda *a,**kw:page)
    old={**view,'source_end':36}
    assert payload_at_pc(client,p,0x800,runtime_view=old)['status']=='ambiguous'
    identity=canonical_code_identity_view(artifact,row,view)
    result=payload_at_pc(client,p,0x800,runtime_view=identity)
    assert identity['source_end']==96 and result['status']=='pc_matched'and result['sample_size']==64


def test_code_window_paginates_with_a_finite_adaptive_sample_budget():
    items=[{'source_offset':i,'size':2,'provenance':'accepted_instruction'}for i in range(0,512,2)];calls=[]
    def query(*a,**kw):
        skip=kw['offset'];calls.append(skip);return {'items':items[skip:skip+64],'has_more':skip+64<len(items)}
    row={'kind':'instruction','section_index':0,'start_offset':256}
    view={'section_index':0,'source_start':0,'source_end':512,'base_addr':0x800}
    identity=canonical_code_identity_view(SimpleNamespace(query_payload=query),row,view)
    assert calls==[0,64,128,192]and identity['source_start']==0 and identity['source_end']==512


@pytest.fixture
def member_mapping():
    sha=hashlib.sha256(bytes(range(64))).hexdigest()
    subject={'target_id':'owner','analysis_member_id':'main','artifact_sha256':sha,
        'context':{'address_model':'runtime_absolute','load_address':0x800}}
    row={'kind':'instruction','section_index':0,'start_offset':28,'stable_key':'s0:0000001C:instruction','text':'nop'}
    artifact=SimpleNamespace(_runtime_member_subject=subject,_runtime_member_size=64,_runtime_member_revision='current',
        row_for_source_identity=lambda **kw:row,row_for_runtime_address=lambda **kw:None,close=lambda:None)
    payload={'status':'pc_matched','payload_sha256':sha,'payload_offset':'0x1c','runtime_base':'0x800'}
    loaded={'member':'main','byte_exact':True,'size':64,'sha256':sha,'runtime_base':0x800,'source_offset':0}
    observation={'pc':'0x81c','active_execution':{'payload':payload},'original_media_handoff':{
        'kind':'normal_input','member_subject':subject,'loaded_payloads':[loaded]}}
    return artifact,payload,observation,row,loaded


def test_actual_member_handoff_and_unique_bytes_map_the_observed_pc_read_only(member_mapping,monkeypatch):
    from amiga_reversing.tools import copperline_session
    a,p,o,_,_=member_mapping
    result=verified_member_runtime_row(a,'owner',0x81C,p,o)
    assert result['runtime_observation_view']['mapping_source']=='verified_original_media_member_handoff'
    assert result['runtime_observation_view']['analysis_member_id']=='main'
    monkeypatch.setattr(copperline_session,'build_project_listing_artifact_profile',lambda target:(0,{},a))
    assert copperline_session.resolve_paused_pc('owner',{'observation':o})['status']=='mapped'


@pytest.mark.parametrize('change',['ambiguous','hash','base','offset','child','size','unverified','missing','duplicate','data','wrong_context'])
def test_member_mapping_needs_exact_owned_bytes_handoff_and_native_code(member_mapping,change):
    a,p,o,row,loaded=member_mapping
    if change=='ambiguous':p['status']='ambiguous'
    elif change=='hash':p['payload_sha256']='0'*64
    elif change=='base':p['runtime_base']='0x1000'
    elif change=='offset':p['payload_offset']='0x1d'
    elif change=='child':loaded['member']='music-9'
    elif change=='size':loaded['size']=32
    elif change=='unverified':loaded['byte_exact']=False
    elif change=='missing':o.pop('original_media_handoff')
    elif change=='duplicate':o['original_media_handoff']['loaded_payloads'].append(dict(loaded))
    elif change=='data':row['kind']='data'
    elif change=='wrong_context':o['original_media_handoff']['member_subject']={'analysis_member_id':'other'}
    assert verified_member_runtime_row(a,'owner',0x81C,p,o)is None
