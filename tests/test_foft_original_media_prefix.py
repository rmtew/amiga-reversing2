"""FoFT media qualification and member identity precede canonical scenarios."""
import hashlib
import json
from contextlib import contextmanager
from dataclasses import replace
from types import SimpleNamespace

import pytest

from amiga_reversing.tools import copperline_session as cli
from amiga_reversing.tools import foft_original_media_prefix as prefix
from amiga_reversing.tools.original_media_preflight import FileIdentity, SourceIdentity


@pytest.fixture
def fixture(tmp_path,monkeypatch):
    values={'boot':b'B'*16,'main':bytes(range(64))};paths={}
    def identity(data):return FileIdentity(len(data),(hashlib.sha256(data).hexdigest(),))
    for name,data in [('rom',b'rom'),('disk',b'disk'),('runtime',b'runtime'),('payload',values['main'])]:
        paths[name]=tmp_path/name;paths[name].write_bytes(data)
    context={'address_model':'runtime_absolute','load_address':0x800,'entrypoint':0x800,
        'code_start_offset':0,'phase':'handoff'}
    owner=SimpleNamespace(revision='current',root=tmp_path/'owner',project_root=tmp_path,
        members={'main':{'sha256':hashlib.sha256(values['main']).hexdigest(),'context':context}})
    contract=replace(prefix.CONTRACT,rom=identity(b'rom'),runtime=identity(b'runtime'),
        media=(('game-disc',identity(b'disk')),),sources=tuple(SourceIdentity(k,len(v),
            hashlib.sha256(v).hexdigest(),0x78000 if k=='boot'else 0x800,'pre_handoff'if k=='boot'else'handoff')for k,v in values.items()))
    monkeypatch.setattr(prefix,'CONTRACT',contract)
    monkeypatch.setattr(prefix,'checked_inputs',lambda *a:(owner,values,{'revision':'current'}))
    monkeypatch.setattr(prefix.DiskSet,'load',lambda *a,**kw:owner)
    subject={'target_id':'amiga_raw_foft','analysis_member_id':'main',
        'artifact_sha256':owner.members['main']['sha256'],'context':context}
    scenario={'target_id':'amiga_raw_foft','original_media_prefix':'foft',
        'start_observable':'original_media_handoff','analysis_member_id':'main',
        'member_subject':subject,'member_revision':'current','phases':[{'name':'one','transition':'continue'}]}
    session=SimpleNamespace(rom_path=paths['rom'],floppy0=paths['disk'],binary_path=paths['runtime'],
        target_payload_path=paths['payload'],state_directory=tmp_path/'run')
    events=[]
    class Client:
        def read_memory(self,address,size):
            events.append(('read',address,size));return values['boot']if address==0x78000 else values['main'][:size]
        def registers(self):return {'pc':0x800,'sp':0x1000}
    class Process:
        def __init__(self,*a,**kw):events.append(('launch',kw));self.client=Client()
        def __enter__(self):return self
        def __exit__(self,*a):events.append(('closed',))
    monkeypatch.setattr(prefix,'CopperlineProcess',Process)
    monkeypatch.setattr(prefix,'wait_for_pc',lambda *a:{'status':'hit'})
    def run(client,spec,payload,release,**kw):
        events.append(('scenario',release()));return {'phases':[{'status':'hit'}]}
    monkeypatch.setattr(prefix,'run_scenario',run)
    monkeypatch.setattr(prefix,'payload_at_pc',lambda *a,**kw:{'status':'pc_matched','runtime_base':'0x800'})
    return session,scenario,owner,values,events


def test_full_cold_boot_bytes_precede_scenario_and_cleanup(fixture):
    session,scenario,_,_,events=fixture
    r=prefix.run_foft_original_media_session(session,scenario)
    assert r['status']=='ok'and all(p['byte_exact']for p in r['loaded_payloads'])
    assert [e[0]for e in events]==['launch','read','read','scenario','read','closed']
    assert events[3][1]['memory_write']is None and events[3][1]['register_write']is None
    assert r['guest_memory_writes']==r['guest_register_writes']==0
    assert not r['media_rebuild_verified']and r['all_placement_coverage']is None
    assert r['mount_provenance']['actual_path']==str(session.floppy0.resolve())


def test_prefix_preparation_selects_only_main_with_existing_checked_member_scope(fixture,monkeypatch):
    session,_,owner,values,_=fixture;seen=[]
    @contextmanager
    def binding(given,member,data):
        seen.append((given,member,data));yield SimpleNamespace(path=session.target_payload_path),{}
    monkeypatch.setattr(prefix,'member_analysis_scope',binding)
    args=SimpleNamespace(target='amiga_raw_foft',original_media_prefix='foft',
        state_directory=session.state_directory,rom=session.rom_path,floppy0=session.floppy0)
    with prefix.foft_analysis_source(args,project_root=owner.project_root,binary=session.binary_path)as source:
        assert source.path.read_bytes()==values['main']
    assert seen==[(owner,'main',values)]
    args.state_directory.mkdir()
    with pytest.raises(ValueError,match='fresh'), prefix.foft_analysis_source(args,project_root=owner.project_root,binary=session.binary_path):
        pass


@pytest.mark.parametrize('change',['child','revision','payload','context','target','injection'])
def test_wrong_scope_revision_source_or_injection_cannot_launch(fixture,change):
    session,scenario,_,_,events=fixture
    if change=='child':scenario['analysis_member_id']='music-9'
    elif change=='revision':scenario['member_revision']='old'
    elif change=='payload':session.target_payload_path.write_bytes(b'X'*64)
    elif change=='context':scenario['member_subject']={**scenario['member_subject'],'context':{'load_address':0x1000}}
    elif change=='target':scenario['target_id']='other'
    elif change=='injection':scenario['phases'][0]['transition']='enter_function'
    with pytest.raises(ValueError,match='FoFT'):prefix.run_foft_original_media_session(session,scenario)
    assert not events and not (session.state_directory/'foft-original-media').exists()


def test_wrong_live_bytes_or_missed_entry_do_not_release_scenario(fixture,monkeypatch):
    session,scenario,_,_,events=fixture
    monkeypatch.setattr(prefix,'wait_for_pc',lambda *a:{'status':'timeout'})
    r=prefix.run_foft_original_media_session(session,scenario)
    assert r['status']=='failed'and not any(e[0]=='scenario'for e in events)
    assert events[-1]==('closed',)


def test_final_changed_owner_or_input_revokes_scenario_success(fixture):
    session,scenario,owner,_,events=fixture
    def run(*a,**kw):owner.revision='changed';return {'phases':[{'status':'hit'}]}
    from unittest.mock import patch
    with patch.object(prefix,'run_scenario',run):r=prefix.run_foft_original_media_session(session,scenario)
    assert r['status']=='failed'and 'changed'in r['error']and events[-1]==('closed',)


@pytest.mark.parametrize('observable', ['original_media_handoff', 'verified_checkpoint'])
def test_compile_requires_explicit_member_and_binds_native_member_subject(tmp_path,monkeypatch,observable):
    subject={'target_id':'amiga_raw_foft','analysis_member_id':'main','artifact_sha256':'f'*64,
        'context':{'load_address':0x800}}
    row={'stable_key':'s0:00000010:instruction','kind':'instruction','section_index':0,'start_offset':16}
    artifact=SimpleNamespace(_runtime_member_subject=subject,_runtime_member_revision='current',
        _runtime_observation_views=({'section_index':0,'source_start':0,'source_end':64,'base_addr':0x800},),
        row_for_source_identity=lambda **kw:row,
        query_payload=lambda *a,**kw:{'items':[{'source_offset':i,'size':4,'provenance':'accepted_instruction'}for i in range(0,48,4)],'has_more':False},
        close=lambda:None)
    monkeypatch.setattr(cli,'build_project_listing_artifact_profile',lambda *a:(0,{},artifact))
    spec={'schema_version':1,'target_id':'amiga_raw_foft','identifier':'fixture',
        'original_media_prefix':'foft','analysis_member_id':'main',
        'phases':[{'name':'boot','observable':observable},
            {'name':'next','breakpoint_stable_key':row['stable_key'],'wait_seconds':1}]}
    p=tmp_path/'scenario.json';p.write_text(json.dumps(spec))
    result=cli.compile_scenario('amiga_raw_foft',p,tmp_path/'compiled.json')
    assert result['member_subject']==subject and result['member_revision']=='current'
    assert result['phases'][0]['breakpoint_address']==0x810
    assert result['phases'][0]['runtime_view']['source_end']==489472
    assert result['phases'][0]['identity_view']['source_end']==48
    spec['phases'][1]['avoid_breakpoint_stable_keys']=['s0:00000020:instruction']
    artifact.row_for_source_identity=lambda **kw:{**row,'start_offset':kw['offset'],
        'stable_key':f"s0:{kw['offset']:08X}:instruction"}
    p.write_text(json.dumps(spec))
    result=cli.compile_scenario('amiga_raw_foft',p,tmp_path/'guarded.json')
    assert result['phases'][0]['avoid_breakpoints']==[{'stable_key':'s0:00000020:instruction',
        'source_offset':32,'runtime_address':0x820}]
    spec['analysis_member_id']='music-9';p.write_text(json.dumps(spec))
    with pytest.raises(ValueError,match='analysis_member_id main'):cli.compile_scenario('amiga_raw_foft',p,tmp_path/'bad.json')


@pytest.mark.parametrize('field',['enabled','execution_enabled'])
def test_disabled_legacy_plan_stays_refused_before_analysis(tmp_path,field):
    p=tmp_path/'disabled.json';p.write_text(json.dumps({'schema_version':1,'target_id':'amiga_raw_foft',field:False}))
    with pytest.raises(ValueError,match='disabled'):cli.compile_scenario('amiga_raw_foft',p,tmp_path/'output.json')


def test_explicit_kind_resolves_instruction_beside_a_data_or_label_row():
    artifact=SimpleNamespace(row_for_source_offset=lambda **kw:pytest.fail('ambiguous primary row API used'),
        row_for_source_identity=lambda **kw:{'stable_key':'s0:00000010:instruction','start_offset':16},
        _runtime_observation_views=())
    assert cli._resolve_breakpoint_stable_key_from_artifact(artifact,'s0:00000010:instruction')['start_offset']==16


@pytest.mark.parametrize('extra',[
    ['--direct-payload-contract','foft'],
    ['--host-directory','host'],['--observation-memory-address','0'],
    ['--verify-original-boot','foft'],['--preflight-original-media','foft']])
def test_public_foft_prefix_rejects_mixed_modes_before_binding(tmp_path,monkeypatch,extra):
    monkeypatch.setattr(prefix,'foft_analysis_source',lambda *a,**kw:pytest.fail('Member binding reached'))
    with pytest.raises(ValueError,match='Original-media prefix'):
        cli.main(['--target','amiga_raw_foft','--original-media-prefix','foft',
            '--rom','missing.rom','--floppy0','missing.ipf','--scenario','missing.json',
            '--state-directory',str(tmp_path/'state'),*extra])


@pytest.mark.parametrize('guards',[
    ['s0:00000010:instruction'],['s0:00000020:instruction']*2,
    [f's0:{i:08X}:instruction'for i in range(9)], [{'command':'regs.set'}]])
def test_generic_guard_declarations_fail_before_listing_on_bad_shape(tmp_path,monkeypatch,guards):
    monkeypatch.setattr(cli,'build_project_listing_artifact_profile',lambda *a:pytest.fail('native analysis reached'))
    spec={'schema_version':1,'target_id':'independent','identifier':'bad-guards','phases':[
        {'name':'boot','observable':'direct_payload_handoff'},
        {'name':'next','breakpoint_stable_key':'s0:00000010:instruction','wait_seconds':1,
         'avoid_breakpoint_stable_keys':guards}]}
    p=tmp_path/'scenario.json';p.write_text(json.dumps(spec))
    with pytest.raises(ValueError,match='Avoid breakpoints'):cli.compile_scenario('independent',p,tmp_path/'out.json')


@pytest.mark.parametrize('changed_code', [False, True])
def test_terminal_native_window_is_reread_without_trusting_cached_phase(fixture, monkeypatch, changed_code):
    from amiga_reversing.tools.copperline_runtime import payload_at_pc
    from amiga_reversing.tools.runtime_identity import canonical_code_identity_view

    session, scenario, _, values, _ = fixture
    view = {'section_index': 0, 'source_start': 0, 'source_end': 64, 'base_addr': 0x800}
    row = {'kind': 'instruction', 'section_index': 0, 'start_offset': 28}
    artifact = SimpleNamespace(query_payload=lambda *a, **kw: {
        'items': [{'source_offset': i, 'size': 4, 'provenance': 'accepted_instruction'}
                  for i in range(0, 32, 4)], 'has_more': False})
    phase = {'name': 'one', 'transition': 'continue', 'stable_key': 's0:0000001C:instruction',
             'breakpoint_address': 0x81C, 'source_offset': 28, 'runtime_view': view,
             'identity_view': canonical_code_identity_view(artifact, row, view)}
    scenario['phases'] = [phase]
    live = bytearray(values['main'])
    reads = []
    class Client:
        def read_memory(self, address, size):
            reads.append((address, size))
            return values['boot'] if address == 0x78000 else bytes(live[address-0x800:address-0x800+size])
        def registers(self):
            return {'pc': 0x81C, 'sp': 0x1000}
    class Process:
        def __init__(self, *a, **kw): self.client = Client()
        def __enter__(self): return self
        def __exit__(self, *a): pass
    def run(*a, **kw):
        live[32:] = b'X'*32
        if changed_code: live[28] ^= 255
        return {'phases': [{'name': 'one', 'stable_key': phase['stable_key'], 'status': 'hit', 'pc': '0x81c'}]}
    monkeypatch.setattr(prefix, 'CopperlineProcess', Process)
    monkeypatch.setattr(prefix, 'run_scenario', run)
    monkeypatch.setattr(prefix, 'payload_at_pc', payload_at_pc)
    result = prefix.run_foft_original_media_session(session, scenario)
    assert result['status'] == ('incomplete' if changed_code else 'ok')
    if not changed_code:
        assert (0x810, 16) in reads
        assert result['observation']['active_execution']['payload']['payload_offset'] == '0x1c'
        assert result['observation']['active_execution']['identity_view']['source_end'] == 32


def test_retired_terminal_mapping_keeps_actual_partial_scenario_and_never_reuses_main(fixture, monkeypatch):
    session, scenario, _, _, _ = fixture
    scenario['phases'][0]['loaded_member'] = {'action': 'verify', 'member_id': 'bank'}
    from amiga_reversing.tools import runtime_loaded_member
    class Observer:
        def __init__(self, *a):
            pass
        def guard(self, phase):
            raise ValueError('Root code identity overlaps a retired loaded-member mapping')
    monkeypatch.setattr(runtime_loaded_member, 'LoadedMemberObserver', Observer)
    partial = {'phases': [{'name': 'bus', 'status': 'not_hit',
                          'termination': 'chip_bus_trace_not_hit'}]}
    monkeypatch.setattr(prefix, 'run_scenario', lambda *a, **kw: partial)
    monkeypatch.setattr(prefix, 'payload_at_pc', lambda *a, **kw: pytest.fail('Retired main was sampled'))
    result = prefix.run_foft_original_media_session(session, scenario)
    assert result['status'] == 'failed' and 'retired' in result['error']
    assert result['observation']['scenario'] == partial
    assert 'active_execution' not in result['observation']
    saved = json.loads((session.state_directory/'foft-original-media/receipt.json').read_text())
    assert saved['observation']['scenario'] == partial


@pytest.mark.parametrize(('load','observable','accepted'), [
    (False, 'original_media_handoff', True), (True, 'verified_checkpoint', True),
    (True, 'original_media_handoff', False), (False, 'verified_checkpoint', False)])
def test_foft_checkpoint_mode_requires_explicit_matching_observable(tmp_path, load, observable, accepted):
    path = tmp_path/'scenario.json'
    path.write_text(json.dumps({'original_media_prefix': 'foft', 'analysis_member_id': 'main',
        'phases': [{'name': 'origin', 'observable': observable}]}))
    args = cli.build_parser().parse_args(['--target', 'amiga_raw_foft', '--rom', 'rom',
        '--floppy0', 'disk', '--original-media-prefix', 'foft', '--scenario', str(path),
        '--state-directory', str(tmp_path/'state'),
        *(['--checkpoint-load', 'checkpoint.json'] if load else [])])
    if accepted: cli._validate_original_launch(args)
    else:
        with pytest.raises(ValueError, match='handoff'): cli._validate_original_launch(args)


def test_resume_uses_existing_scenario_engine_but_never_claims_new_loaded_handoffs(fixture, monkeypatch):
    from amiga_reversing.tools import copperline_checkpoint as checkpoints
    session, scenario, _, _, events = fixture
    session.checkpoint_load = session.rom_path.parent/'checkpoint.json'
    session.checkpoint_save = None
    scenario['start_observable'] = 'verified_checkpoint'
    monkeypatch.setattr(checkpoints, 'media_binding', lambda *a: {'launch_kind': 'original_media'})
    root = {'kind': 'original_media_cold_boot', 'loaded_payloads': [{'member': 'main'}]}
    monkeypatch.setattr(checkpoints, 'read_checkpoint', lambda *a: {'root': root})
    monkeypatch.setattr(checkpoints, 'restore', lambda *a: {'status': 'restored',
        'root_verification': 'inherited_from_saved_execution'})
    monkeypatch.setattr(prefix, 'wait_for_pc', lambda *a: pytest.fail('Cold handoff attempted during resume'))
    report = prefix.run_foft_original_media_session(session, scenario)
    assert report['status'] == 'ok'
    assert report['kind'] == 'foft_checkpoint_resume_scenario'
    assert report['execution_origin'] == 'checkpoint_resume'
    assert report['loaded_payloads'] == [] and report['inherited_root'] == root
    assert 'original_media_handoff' not in report['observation']
    assert report['observation']['checkpoint_handoff']['kind'] == 'checkpoint_resume'
    assert any(e[0] == 'scenario' for e in events)
    assert report['guest_memory_writes'] == report['guest_register_writes'] == 0


def test_resumed_foft_scenario_still_rejects_function_injection_before_native_analysis(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, 'build_project_listing_artifact_profile',
        lambda *a: pytest.fail('Native analysis reached for injected checkpoint'))
    path=tmp_path/'scenario.json'
    path.write_text(json.dumps({'schema_version':1,'target_id':'amiga_raw_foft',
        'identifier':'bad-resume','original_media_prefix':'foft','analysis_member_id':'main',
        'phases':[{'name':'saved','observable':'verified_checkpoint'},
            {'name':'forced','breakpoint_stable_key':'s0:000002A0:instruction',
             'wait_seconds':1,'transition':'enter_function'}]}))
    with pytest.raises(ValueError, match='normal execution only'):
        cli.compile_scenario('amiga_raw_foft',path,tmp_path/'compiled.json')
