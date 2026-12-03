import json
from types import SimpleNamespace

import pytest

from amiga_reversing.disasm import c_backend
from amiga_reversing.tools import copperline_session as cli
from amiga_reversing.tools import copperline_session_group as group
from amiga_reversing.tools.runtime_analysis import (
    build_project_listing_artifact_profile,
)


@pytest.fixture
def fixture(tmp_path,monkeypatch):
    monkeypatch.setattr(cli,'resolve_binary',lambda _:tmp_path/'runtime')
    monkeypatch.setattr(group,'fingerprint',lambda args:{'revision':'one'})
    spec=tmp_path/'scenario.json';spec.write_text(json.dumps({'original_media_prefix':'foft',
        'analysis_member_id':'main','phases':[{'name':'saved','observable':'verified_checkpoint'}]}))
    sessions=[]
    for n in range(2):
        sessions.append({'argv':['--target','amiga_raw_foft','--rom','rom','--floppy0','disk',
            '--original-media-prefix','foft','--checkpoint-load','root.json','--scenario',str(spec),
            '--state-directory',str(tmp_path/str(n)),'--run']})
    path=tmp_path/'group.json';path.write_text(json.dumps({'schema_version':1,'sessions':sessions}))
    return path,sessions


def test_group_reuses_existing_owner_but_each_execution_and_receipt_is_separate(fixture,monkeypatch,capsys):
    path,_=fixture;built=[];closed=[];executions=[]
    monkeypatch.setattr(c_backend,'build_project_listing_artifact_profile',lambda target:
        (built.append(target)or 0,{},SimpleNamespace(close=lambda:closed.append(target))))
    def execute(args,argv,*,timings):
        artifact=build_project_listing_artifact_profile(args.target)[2];artifact.close()
        executions.append(args.state_directory)
        timings.update(scenario_compile_wall_seconds=0.01,emulator_session_wall_seconds=0.02)
        print(json.dumps({'status':'ok','state_directory':str(args.state_directory)}));return 0
    assert group.run_group(path,execute)==0
    r=json.loads(capsys.readouterr().out)
    assert len(built)==len(closed)==1 and len(set(executions))==2
    assert [x['native_artifacts_owned']for x in r['runs']]==[1,1]


@pytest.mark.parametrize('domain',['revision','source','member','runtime','metadata'])
def test_changed_identity_cannot_enter_second_execution(fixture,monkeypatch,domain):
    path,_=fixture;identity={'revision':'one'};calls=[]
    monkeypatch.setattr(group,'fingerprint',lambda args:dict(identity))
    def execute(*a,**kw):
        calls.append(True);identity[domain]='changed';print('{}');return 0
    with pytest.raises(ValueError,match='changed during execution'):group.run_group(path,execute)
    assert len(calls)==1


@pytest.mark.parametrize('damage',['target','duplicate_directory','different_checkpoint','save','nested'])
def test_group_refuses_cross_owner_and_nonisolated_or_recursive_sessions(fixture,damage):
    path,sessions=fixture
    args=sessions[1]['argv']
    if damage=='target':args[args.index('--target')+1]='other'
    elif damage=='duplicate_directory':args[args.index('--state-directory')+1]=sessions[0]['argv'][sessions[0]['argv'].index('--state-directory')+1]
    elif damage=='different_checkpoint':args[args.index('--checkpoint-load')+1]='other.json'
    elif damage=='save':args+=['--checkpoint-save','new.json']
    else:args+=['--session-group','nested.json']
    path.write_text(json.dumps({'schema_version':1,'sessions':sessions}))
    with pytest.raises(ValueError,match='Session group'):group.run_group(path,lambda *a,**k:pytest.fail('execution reached'))


def test_first_failed_scenario_stops_group_without_reusing_guest(fixture,capsys):
    path,_=fixture;calls=[]
    def execute(*a,**kw):calls.append(True);print('{"status":"incomplete"}');return 1
    assert group.run_group(path,execute)==1
    result=json.loads(capsys.readouterr().out)
    assert len(calls)==len(result['runs'])==1 and result['status']=='incomplete'


def test_public_cli_dispatches_group_into_existing_single_session_executor(tmp_path,monkeypatch):
    path=tmp_path/'group.json';seen=[]
    monkeypatch.setattr(group,'run_group',lambda given,execute:seen.append((given,execute))or 0)
    assert cli.main(['--session-group',str(path)])==0
    assert seen==[(path,cli._execute_parsed)]


def test_group_fingerprint_hashes_real_same_size_input_bytes(tmp_path,monkeypatch):
    from amiga_reversing.disasm.disk_set import DiskSet
    rom=tmp_path/'rom';rom.write_bytes(b'rom')
    disk=tmp_path/'disk';disk.write_bytes(b'ipf')
    receipt=tmp_path/'root.json';receipt.write_text('{}')
    receipt.with_suffix('.clstate').write_bytes(b'state')
    binary=tmp_path/'runtime';binary.write_bytes(b'engine')
    owner=SimpleNamespace(root=tmp_path,revision='one',members={'main':{'sha256':'a'*64}})
    monkeypatch.setattr(DiskSet,'load',lambda *a,**kw:owner)
    monkeypatch.setattr(c_backend,'native_backend_identity',lambda *a:{'sha256':'native'})
    monkeypatch.setattr(cli,'resolve_binary',lambda *a:binary)
    args=SimpleNamespace(target='amiga_raw_foft',rom=rom,floppy0=disk,checkpoint_load=receipt,copperline=None)
    original=group.fingerprint(args);disk.write_bytes(b'bad')
    assert group.fingerprint(args)!=original
