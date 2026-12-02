"""Cold original boot qualification never accepts injected state or claimed bytes."""
import hashlib
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from amiga_reversing.tools import copperline_session
from amiga_reversing.tools import foft_original_media_boot as boot
from amiga_reversing.tools.original_media_preflight import FileIdentity, SourceIdentity


def request(tmp_path):
    return copperline_session.build_parser().parse_args([
        '--verify-original-boot', 'foft', '--target', 'amiga_raw_foft',
        '--rom', str(tmp_path/'kick.rom'), '--floppy0', str(tmp_path/'disk.ipf'),
        '--copperline', str(tmp_path/'copperline'), '--state-directory', str(tmp_path/'run'), '--run'])


@pytest.mark.parametrize(('field','value'), [
    ('target','other'), ('run',False), ('state_directory',None), ('floppy0',None),
    ('scenario',Path('scenario.json')), ('direct_payload_contract','foft'),
    ('original_media_prefix','starglider2'), ('derived_artifact',Path('derived.json')),
    ('checkpoint_load',Path('state.json')), ('checkpoint_save',Path('state.json')),
    ('host_directory',Path('host')), ('preflight_original_media','foft'),
    ('observation_memory_address',0), ('observation_memory_equals','00000000'),
    ('observation_memory_write_watch',True), ('breakpoint_stable_key','s0:00000000:instruction'),
    ('loadseg_watch_seconds',1), ('continue_seconds',1), ('breakpoint_wait_seconds',1),
])
def test_other_modes_and_user_supplied_execution_parameters_rejected(tmp_path,field,value):
    args=request(tmp_path);setattr(args,field,value)
    with pytest.raises(ValueError,match='qualification'):boot.validate_request(args)


@pytest.fixture
def fixture(tmp_path,monkeypatch):
    args=request(tmp_path);values={'boot':b'B'*16,'main':b'M'*32}
    def identity(data):return FileIdentity(len(data),(hashlib.sha256(data).hexdigest(),))
    for path,data in [(args.rom,b'rom'),(args.floppy0,b'disk'),(args.copperline,b'runtime')]:path.write_bytes(data)
    contract=replace(boot.CONTRACT,rom=identity(b'rom'),runtime=identity(b'runtime'),
        media=(('game-disc',identity(b'disk')),),sources=tuple(
            SourceIdentity(key,len(values[key]),hashlib.sha256(values[key]).hexdigest(),addr,phase)
            for key,addr,phase in [('boot',0x78000,'pre_handoff'),('main',0x800,'handoff')]))
    monkeypatch.setattr(boot,'CONTRACT',contract)
    owner=SimpleNamespace(revision='current',recover=lambda paths:(values,None,None))
    monkeypatch.setattr(boot.DiskSet,'load',lambda *a,**k:owner)
    monkeypatch.setattr(boot,'preflight_inputs',lambda *a,**k:{'input_contract_satisfied':True,'revision':'current',
        'files':{'media:game-disc':{'sha256':hashlib.sha256(b'disk').hexdigest()}}})
    events=[];memory={0x78000:values['boot'],0x800:values['main']}
    class Client:
        def read_memory(self,address,size):events.append(('read',address,size));return memory[address]
    class Process:
        def __init__(self,binary,**kw):events.append(('launch',binary,kw));self.client=Client()
        def __enter__(self):return self
        def __exit__(self,*a):events.append(('closed',))
    monkeypatch.setattr(boot,'CopperlineProcess',Process)
    def wait(client,address,seconds):
        events.append(('wait',address,seconds));return {'status':'hit','pc':address}
    monkeypatch.setattr(boot,'wait_for_pc',wait)
    return args,owner,values,memory,events


def test_two_natural_full_byte_checks_and_no_input_or_state_injection(fixture,tmp_path):
    args,_,_,_,events=fixture
    r=boot.cli_boot(args,project_root=tmp_path,binary_path=args.copperline)
    assert r['status']=='verified_boot'and r['live_handoff_verified']
    assert [e for e in events if e[0]=='wait']==[('wait',0x78000,120),('wait',0x800,120)]
    assert [e for e in events if e[0]=='read']==[('read',0x78000,16),('read',0x800,32)]
    assert events[-1]==('closed',)
    assert r['guest_memory_writes']==r['guest_register_writes']==r['input_events']==0
    assert not r['scenario_prefix_admitted']and not r['media_rebuild_verified']
    assert r['all_placement_coverage']is None
    assert r['mount_provenance']['actual_path']==str(args.floppy0.resolve())
    assert r['mount_provenance']['contract_role']=='pinned_original_input'
    assert r['mount_provenance']['write_protected']
    assert all(s['loaded_bytes_verified']for s in r['steps'])
    assert (args.state_directory/'receipt.json').is_file()


@pytest.mark.parametrize('address',[0x78000,0x800])
def test_same_size_wrong_loaded_bytes_fail_even_at_expected_pc(fixture,tmp_path,address):
    args,_,_,memory,events=fixture;memory[address]=b'X'*len(memory[address])
    r=boot.cli_boot(args,project_root=tmp_path,binary_path=args.copperline)
    assert r['status']=='failed'and not r['live_handoff_verified']
    assert 'loaded bytes differ'in r['error']and events[-1]==('closed',)


def test_timeout_does_not_read_or_qualify_mapping(fixture,tmp_path,monkeypatch):
    args,_,_,_,events=fixture
    monkeypatch.setattr(boot,'wait_for_pc',lambda *a:{'status':'timeout'})
    r=boot.cli_boot(args,project_root=tmp_path,binary_path=args.copperline)
    assert r['status']=='failed'and not r['live_handoff_verified']
    assert not any(e[0]=='read'for e in events)and events[-1]==('closed',)


def test_revision_change_and_bad_recovered_bytes_fail_before_launch(fixture,tmp_path):
    args,owner,values,_,events=fixture;owner.revision='stale'
    with pytest.raises(ValueError,match='owner changed'):boot.cli_boot(args,project_root=tmp_path,binary_path=args.copperline)
    owner.revision='current';values['main']=b'X'*32
    with pytest.raises(ValueError,match='source changed'):boot.cli_boot(args,project_root=tmp_path,binary_path=args.copperline)
    assert not events and not args.state_directory.exists()


def test_failed_preflight_and_existing_run_never_launch(fixture,tmp_path,monkeypatch):
    args,_,_,_,events=fixture
    monkeypatch.setattr(boot,'preflight_inputs',lambda *a,**k:{'input_contract_satisfied':False})
    assert boot.cli_boot(args,project_root=tmp_path,binary_path=args.copperline)['status']=='blocked'
    assert not events and not args.state_directory.exists()
    args.state_directory.mkdir()
    with pytest.raises(ValueError,match='fresh'):boot.cli_boot(args,project_root=tmp_path,binary_path=args.copperline)


def test_changed_input_revokes_success(fixture,tmp_path,monkeypatch):
    args,_,_,_,_=fixture
    monkeypatch.setattr(boot,'inspect_file',lambda *a:{'status':'hash_mismatch'})
    r=boot.cli_boot(args,project_root=tmp_path,binary_path=args.copperline)
    assert r['status']=='failed'and not r['live_handoff_verified']


def test_source_anchor_width_respects_code_data_boundary(monkeypatch):
    main=b'ABCD';reads=[]
    client=SimpleNamespace(read_memory=lambda address,size:reads.append((address,size))or main[:size])
    monkeypatch.setattr(boot,'wait_for_pc',lambda *a:{'status':'hit'})
    report={'steps':[]}
    boot.source_stop(client,main,0x800,'return',report,lambda:None,width=4)
    assert reads==[(0x800,4)]and report['steps'][0]['source_window_verified']
    with pytest.raises(ValueError,match='outside'):boot.source_stop(client,main,0x800,'bad',report,lambda:None)
    client.read_memory=lambda *a:b'XXXX'
    with pytest.raises(ValueError,match='bytes differ'):boot.source_stop(client,main,0x800,'changed',report,lambda:None,width=4)


def test_post_callback_snapshot_uses_original_frame_and_row_not_clobbered_registers():
    reads=[]
    client=SimpleNamespace(registers=lambda:{'sp':0x1000,'a0':0xDFF000},
        read_memory=lambda address,size:reads.append((address,size))or bytes(size))
    result=boot.draw_snapshot(client,row_address=0xE816,frame_address=0xB000)
    assert result['row_address']==0xE816 and result['frame_address']==0xB000
    assert (0xE816,12)in reads and (0xB000,96)in reads
    assert not any(address==0xDFF000 for address,_ in reads)


def test_fixed_first_draw_recipe_keys_and_return_comparison(monkeypatch):
    calls=[];keys=[];snap={'registers':{'sp':0x1000,'a1':0x800},'row_address':0xE816,
        'frame_address':0x1000,'global_count_word':4,'stack_96_hex':'00'*96,
        'backup_hex':'00'*32,'view_hex':'00'*32}
    current=[];guards=[]
    def read(address,size):return (0x2C04C).to_bytes(4,'big')if address==0x1000 else b'M'*size
    def registers():return {'sp':0x1000,'d7':3 if current==['depth_restore_first_copy']else 4,'a0':0xEB16,'a1':0xE816}
    client=SimpleNamespace(key=lambda raw,**kw:keys.append((raw,kw['pressed'])),
        read_memory=read,registers=registers,add_breakpoint=lambda address:guards.append(address)or 1,
        remove_breakpoint=lambda ident:guards.append(('removed',ident)))
    def source(c,m,address,name,r,s,**kw):calls.append((address,kw.get('width',16)));current[:]=[name]
    monkeypatch.setattr(boot,'source_stop',source)
    monkeypatch.setattr(boot,'draw_snapshot',lambda c,**kw:snap)
    report={'steps':[],'input_events':0}
    boot.first_draw(client,b'M'*32,report,lambda:None)
    assert calls==[(0x974,16),(0x982,16),(0xAA0,16),(0xE6E8,2),(0xE80E,2),
        (0x800,16),(0xE810,4),(0xE778,6),(0xE77E,2),(0xE780,2),(0xE78C,2),(0x2C04C,16)]
    assert guards==[0x2C04C,('removed',1)]
    assert keys==[(1,True),(1,False)]and report['input_events']==2
    assert report['draw_target']['source_window_verified']and not report['draw_target']['new_static_edge_admitted']
    assert report['draw_comparison']['saved_frame_64_equal']
    assert not report['draw_comparison']['universal_preservation_or_scenery_handoff_proved']
    assert report['draw_target']['entry_pc_observed']
    assert report['depth_restore']['input_count_equal']and report['depth_restore']['restored_equals_backup']
    assert report['depth_restore']['dbf_initial_matches_count']


def test_key_is_released_when_selected_language_is_not_reached(monkeypatch):
    keys=[]
    client=SimpleNamespace(key=lambda raw,**kw:keys.append((raw,kw['pressed'])))
    def source(*a,**kw):
        if a[2]==0x982:raise ValueError('not reached')
    monkeypatch.setattr(boot,'source_stop',source)
    with pytest.raises(ValueError,match='not reached'):
        boot.first_draw(client,b'M'*32,{'steps':[],'input_events':0},lambda:None)
    assert keys==[(1,True),(1,False)]


def test_public_cli_dispatches_fixed_recipe_without_raw_project_resolution(tmp_path,monkeypatch,capsys):
    args=request(tmp_path)
    monkeypatch.setattr(copperline_session,'resolve_binary',lambda p:p)
    monkeypatch.setattr(boot,'cli_boot',lambda a,**kw:{'status':'verified_boot'})
    assert copperline_session._main(['--verify-original-boot','foft','--target','amiga_raw_foft',
        '--rom',str(args.rom),'--floppy0',str(args.floppy0),'--state-directory',str(args.state_directory),
        '--copperline',str(args.copperline),'--run'])==0
    assert 'verified_boot'in capsys.readouterr().out


@pytest.mark.parametrize('count',[0,201,65535])
def test_first_draw_capture_budget_does_not_create_a_global_count_bound(monkeypatch,count):
    keys=[]
    client=SimpleNamespace(key=lambda raw,**kw:keys.append((raw,kw['pressed'])),
        registers=lambda:{'sp':0x1000,'d7':count})
    monkeypatch.setattr(boot,'source_stop',lambda *a,**kw:None)
    with pytest.raises(ValueError,match='observation budget'):
        boot.first_draw(client,b'M'*32,{'steps':[],'input_events':0},lambda:None)
    assert keys==[(1,True),(1,False)]


def test_first_draw_refuses_to_conflate_a_different_caller(monkeypatch):
    client=SimpleNamespace(key=lambda *a,**kw:None,
        registers=lambda:{'sp':0x1000,'d7':4},
        read_memory=lambda address,size:(0x2C42C).to_bytes(4,'big')if size==4 else bytes(size))
    monkeypatch.setattr(boot,'source_stop',lambda *a,**kw:None)
    with pytest.raises(ValueError,match='caller differs'):
        boot.first_draw(client,b'M'*32,{'steps':[],'input_events':0},lambda:None)


@pytest.fixture
def empty_attempt(monkeypatch):
    calls=[];guards=[];obs={'status':'not_hit','pc':'0x0002c04c','sp':'0x00001004','stop_reason':'breakpoint'}
    client=SimpleNamespace(registers=lambda:{'sp':0x1000,'d7':4},
        read_memory=lambda address,size:(0x2C04C).to_bytes(4,'big')if address==0x1000 else b'M'*size,
        add_breakpoint=lambda address:guards.append(address)or len(guards),
        remove_breakpoint=lambda ident:guards.append(('removed',ident)))
    def source(c,m,address,name,report,save,**kw):
        calls.append(address)
        report['steps'].append({'observation':dict(obs)})
        if address==0xE80E and calls.count(address)==1:raise ValueError('no near call')
    monkeypatch.setattr(boot,'source_stop',source)
    return client,b'M'*0x2C100,{'steps':[]},calls,guards,obs


def test_empty_attempt_is_followed_naturally_without_conflating_invocations(empty_attempt):
    client,main,report,calls,guards,_=empty_attempt
    assert boot.find_near_draw(client,main,report,lambda:None)==4
    assert calls==[0xE6E8,0xE80E,0xE6E8,0xE80E]
    assert len(report['empty_depth_attempts'])==1
    assert sum(isinstance(g,tuple)for g in guards)==2
    assert report['depth_order_entry']['input_count_word']==4


@pytest.mark.parametrize(('key','value'),[('sp','0x00001008'),('pc','0x0002c42c'),('stop_reason','watchpoint')])
def test_unrelated_stops_are_not_silently_treated_as_empty_attempts(empty_attempt,key,value):
    client,main,report,calls,guards,obs=empty_attempt;obs[key]=value
    with pytest.raises(ValueError,match='no near call'):boot.find_near_draw(client,main,report,lambda:None)
    assert calls==[0xE6E8,0xE80E]and guards[-1][0]=='removed'
    assert not report['empty_depth_attempts']


def test_near_draw_search_shares_one_wall_budget(empty_attempt,monkeypatch):
    client,main,report,_,_,_=empty_attempt
    ticks=iter([0,1,2,121]);monkeypatch.setattr(boot.time,'monotonic',lambda:next(ticks))
    with pytest.raises(ValueError,match='wall budget'):boot.find_near_draw(client,main,report,lambda:None)
    assert len(report['empty_depth_attempts'])==1


@pytest.fixture
def canonical():
    main=b'ABCD';row={'kind':'instruction','start_offset':0,'section_index':0,'stable_key':'s0:00000000:instruction'}
    items=[{'provenance':'accepted_instruction','source_offset':0,'size':2,'bytes':'4142'},
        {'provenance':'accepted_instruction','source_offset':2,'size':2,'bytes':'4344'}]
    page={'items':items,'has_more':False}
    artifact=SimpleNamespace(_runtime_member_subject={'target_id':'amiga_raw_foft','analysis_member_id':'main',
        'artifact_sha256':hashlib.sha256(main).hexdigest(),'context':{'load_address':0x800}},
        _runtime_member_revision='current',row_for_source_identity=lambda **kw:row,
        query_payload=lambda *a,**kw:page)
    token=boot._canonical_artifact.set(artifact)
    try:yield main,artifact,row,page
    finally:boot._canonical_artifact.reset(token)


def test_native_canonical_window_carries_member_revision_and_stable_key(canonical):
    main,_,_,_=canonical
    assert boot.canonical_window(main,0x800,4)=={'canonical_stable_key':'s0:00000000:instruction',
        'canonical_member_revision':'current','canonical_member_id':'main'}


@pytest.mark.parametrize('change',['member','hash','context','data','interior','gap','bytes','truncated'])
def test_canonical_window_does_not_promote_other_members_data_or_broken_code_spans(canonical,change):
    main,a,row,page=canonical
    if change=='member':a._runtime_member_subject['analysis_member_id']='music-5'
    elif change=='hash':a._runtime_member_subject['artifact_sha256']='0'*64
    elif change=='context':a._runtime_member_subject['context']['load_address']=0x1000
    elif change=='data':row['kind']='data'
    elif change=='interior':row['start_offset']=1
    elif change=='gap':page['items'].pop()
    elif change=='bytes':page['items'][0]['bytes']='5858'
    elif change=='truncated':page['has_more']=True
    with pytest.raises(ValueError,match='Canonical|Runtime anchor'):boot.canonical_window(main,0x800,4)
