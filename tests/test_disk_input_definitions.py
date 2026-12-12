"""Portable disk input facts do not carry packages, history or original bytes."""
import copy
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from amiga_reversing.disasm.disk_codecs import CODECS, digest, verify_write_coverage
from amiga_reversing.disasm.disk_set import DiskSet
from tests.restore_workflow.fixture import watch_ordinary_work
from tests.test_disk_set import fixture


def seal(record):
    body={k:v for k,v in record.items() if k!='revision'}
    return {**body,'revision':digest(json.dumps(body,sort_keys=True,separators=(',',':')).encode())}


def admitted(tmp_path):
    project,target,paths,_=fixture(tmp_path)
    owner=DiskSet.load(target,project_root=project)
    return project,target,paths,owner,owner.input_definitions()


def test_reopen_only_definitions_and_originals_preserves_scopes_and_opaque_tail(tmp_path):
    project,target,paths,owner,record=admitted(tmp_path)
    expected,originals,_=owner.recover(paths)
    wire=json.dumps(record,sort_keys=True)
    assert 'UNKNOWN' not in wire and 'moveq' not in wire
    assert str(tmp_path) not in wire and 'state_files' not in wire and 'package_sha256' not in wire
    assert 'metadata' not in wire and 'source_text' not in wire
    # The full legacy source/package/analysis/recipe tree is genuinely absent.
    shutil.rmtree(target)
    isolated=tmp_path/'saved'/'targets'/target.name
    isolated.mkdir(parents=True)
    path=isolated/'current-input-definitions.json';path.write_text(wire)
    with watch_ordinary_work() as calls:
        reopened=DiskSet.from_input_definitions(isolated,json.loads(path.read_text()),project_root=project)
        actual,images,_=reopened.recover(paths)
        assert reopened.owner('return_view')==('main',2)
        assert reopened.owner('overlay')==('overlay',0)
    assert not any(calls.values()),calls
    assert actual==expected and images==originals
    assert reopened.members['main']['context']['load_address']==reopened.members['overlay']['context']['load_address']
    assert actual['main']!=actual['overlay'] and actual['return_view']==actual['main'][2:4]
    assert reopened.input_definitions()==record
    for media in reopened.manifest['media']:
        recipe=reopened._recipe(media)
        codec=CODECS[media['codec']]
        rebuilt,receipt=codec.rebuild(images[media['id']],recipe,
            {name:actual[member] for name,member in media['outputs'].items()},project_root=project)
        verify_write_coverage(codec.required_coverage(recipe),receipt['write_coverage'])
        assert rebuilt==originals[media['id']]
        if media['id']=='custom':assert rebuilt[-7:]==b'UNKNOWN'
    # A new interpreter has no retained DiskSet object or derived owner state.
    code = """import json,sys
from pathlib import Path
from amiga_reversing.disasm.disk_set import DiskSet
from amiga_reversing.disasm.disk_codecs import digest
record=Path(sys.argv[1])
owner=DiskSet.from_input_definitions(record.parent,json.loads(record.read_text()),project_root=Path(sys.argv[3]))
values,images,_=owner.recover(json.loads(sys.argv[2]))
print(json.dumps({'members':{k:digest(v) for k,v in values.items()},'images':{k:digest(v) for k,v in images.items()},'view':owner.owner('return_view')}))
"""
    result=subprocess.run([sys.executable,'-c',code,str(path),json.dumps(paths),str(project)],
                          capture_output=True,text=True,check=True)
    reopened=json.loads(result.stdout)
    assert reopened=={'members':{k:digest(v) for k,v in expected.items()},
                      'images':{k:digest(v) for k,v in originals.items()},'view':['main',2]}


@pytest.mark.parametrize('change', ['digest','schema','tools','recipe_inventory','same_address_alias','link','recipe_binding',
                                   'members_type','recipe_type','source_type'])
def test_changed_or_ambiguous_definitions_refuse(tmp_path,change):
    project,target,paths,_,record=admitted(tmp_path)
    bad=copy.deepcopy(record)
    if change=='digest':bad['manifest']['name']='Changed'
    elif change=='schema':bad['schema']='future'
    elif change=='tools':bad['tools']['disk_set']='0'*64
    elif change=='recipe_inventory':bad['recipes'].pop('dos')
    elif change=='same_address_alias':bad['manifest']['members'][1]['source']=bad['manifest']['members'][0]['source']
    elif change=='link':bad['manifest']['relationships'][0]['offset']=0
    elif change=='members_type':bad['manifest']['members']=None
    elif change=='recipe_type':bad['recipes']['dos']=[]
    elif change=='source_type':bad['manifest']['members'][0]['source']=[]
    else:bad['manifest']['media'][0]['recipe']={'definition':'custom'}
    if change!='digest':bad=seal(bad)
    with pytest.raises(ValueError,match='current|ownership|embedded|assembly|byte-range'):
        DiskSet.from_input_definitions(target,bad,project_root=project)


def test_wrong_original_and_missing_owner_do_not_use_caches(tmp_path):
    project,target,paths,_,record=admitted(tmp_path)
    plan=DiskSet.from_input_definitions(target,record,project_root=project)
    plan.recover(paths)
    original=Path(paths['dos']).read_bytes()
    Path(paths['dos']).write_bytes(bytes([original[0]^1])+original[1:])
    with pytest.raises(ValueError,match='media identity'):plan.recover(paths)
    with pytest.raises(ValueError,match='declared private media'):plan.recover({'custom':paths['custom']})
    with pytest.raises(ValueError,match='exactly the selected analysis owner'):
        plan.analysis_values('return_view',{'input_mode':'member','member_paths':{'return_view':str(tmp_path/'not_an_owner')}})


def test_mutated_live_view_refuses_and_legacy_analysis_is_not_a_fallback(tmp_path):
    project,target,paths,_,record=admitted(tmp_path)
    plan=DiskSet.from_input_definitions(target,record,project_root=project)
    with pytest.raises(ValueError,match='current owner definitions'):
        plan.query('main',{'kind':'instructions'},paths)
    with pytest.raises(ValueError,match='pinned current source snapshot'):
        plan.build(tmp_path/'out',paths,vasm=None)
    plan.manifest['members'][0]['context']['load_address']=0x2000
    with pytest.raises(ValueError,match='owner changed'):plan.recover(paths)


def test_unqualified_native_codec_is_not_silently_admitted(tmp_path):
    _,_,_,owner,_=admitted(tmp_path)
    owner.manifest['media'][0]['codec']='ipf_resource_recovery'
    with pytest.raises(ValueError,match='separate qualification'):
        owner.input_definitions()


@pytest.mark.parametrize('change', ['extra_payload', 'extra_action', 'extra_span',
                                    'bad_hash', 'bad_extent', 'out_of_bounds'])
def test_recipe_definition_is_checked_before_original_access(tmp_path, change):
    project,target,paths,_,record=admitted(tmp_path)
    recipe=record['recipes']['custom']
    action=recipe['actions'][0]
    if change=='extra_payload':recipe['payload']='original bytes cannot be stored here'
    elif change=='extra_action':action['data']='forbidden'
    elif change=='extra_span':action['spans'][0]['bytes']=[1,2]
    elif change=='bad_hash':action['sha256']='not a digest'
    elif change=='bad_extent':action['size']+=1
    else:action['spans'][0]['offset']=record['manifest']['media'][1]['size']
    record=seal(record)
    for path in paths.values():Path(path).unlink()
    with pytest.raises(ValueError,match='byte-range|byte range'):
        DiskSet.from_input_definitions(target,record,project_root=project)
