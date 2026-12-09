"""Current declarations consume native references; no runtime claims or browse solve."""
import contextlib
import json
from pathlib import Path

import pytest

from amiga_reversing.disasm import restoration_current
from amiga_reversing.disasm.memory_regions import validate_region
from amiga_reversing.disasm.target_metadata import TargetMetadata,target_metadata_json_payload
from amiga_reversing.tools import definition_checkpoint as dc
from tests.restore_workflow.fixture import ROOT,project_fixture,real_server,fresh_server
from tests.restore_workflow.run import Session
from tests.restore_workflow.cases import mutate,source,undo,OperationRefusal,clean_reopen_agreement

REGION={'region_id':'workspace','name':'workspace','runtime_address':0x3000,'size':8,
        'alignment':2,'source_domain':'runtime_only','memory_class':'cpu_ram',
        'lifetime':'persistent','dma_access':'none'}


def native_report(c):
    current=restoration_current.open_current(c.fixture['root'],project_root=ROOT)
    document=current.document()
    _,artifact,_=dc.migrate(c.fixture['original'],document['policy'],member=c.fixture['target'],
        source_revision='independent-memory-region-control',load_address=0x1000,entry_address=0x1000,
        capture_source_definitions=True)
    with contextlib.closing(artifact):return artifact.memory_regions_payload()['items']


def test_normal_memory_references_change_reopen_clean_and_exact_withdrawal(tmp_path):
    path=tmp_path/'memory.s'
    path.write_text(' SECTION code,code\n ORG $1000\n lea $3000.l,a0\n move.w 2(a0),d0\n rts\n')
    with project_fixture(source_path=path) as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True);before=source(c)
        added=mutate(c,'target.memory_region.add',REGION)
        report=c.call('query',kind='memory_regions')
        assert report['items']==native_report(c)
        root=report['items'][0]['references'][0]
        assert root['source_offset']==0 and root['region_offset']==0
        assert root['root_access_proof']['access_count']>=1
        assert report['items'][0]['source_placement'] is None
        changed=mutate(c,'target.memory_region.update',{**REGION,'runtime_address':0x4000})
        assert c.call('query',kind='memory_regions')['items']==native_report(c)
        assert c.call('query',kind='memory_regions')['items'][0]['references']==[]
        clean_reopen_agreement(c)
        with fresh_server() as (other,work):
            reopened=Session(other,f)
            assert reopened.call('query',kind='memory_regions')['items']==c.call('query',kind='memory_regions')['items']
        assert not any(work.values())
        undo(c,changed['action'])
        assert c.call('query',kind='memory_regions')['items']==report['items']
        undo(c,added['action'])
        assert c.call('query',kind='memory_regions')['items']==[]
        assert source(c)==before


def test_region_refusals_pagination_and_unrelated_annotation(tmp_path):
    path=tmp_path/'memory.s';path.write_text(' SECTION code,code\n ORG $1000\n lea $3000.l,a0\n move.w 2(a0),d0\n rts\n')
    with project_fixture(source_path=path) as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True)
        mutate(c,'target.memory_region.add',REGION)
        for cmd,args in [('target.memory_region.add',REGION),
                         ('target.memory_region.update',{**REGION,'region_id':'absent'}),
                         ('target.memory_region.update',{**REGION,'alignment':3}),
                         ('target.memory_region.update',{**REGION,'runtime_address':0xffffff})]:
            revision=c.ready()['revision']
            with pytest.raises(OperationRefusal):mutate(c,cmd,args)
            assert c.ready()['revision']==revision
        mutate(c,'target.memory_region.add',{**REGION,'region_id':'alias','name':'alias'})
        page=c.call('query',kind='memory_regions',limit=1)
        assert page['has_more'] and page['items'][0]['overlapping_regions']
        assert page['items'][0]['proof_status']=='obligations_open'
        nextpage=c.call('query',kind='memory_regions',limit=1,cursor=page['next_cursor'])
        assert nextpage['items'][0]['region_id']!=page['items'][0]['region_id']
        note=mutate(c,'comment.edit',{'text':'Authored region is not evidence of observed memory.'},offset=0,row_kind='instruction')
        assert c.call('query',kind='memory_regions',limit=1)['items']==page['items']
        with pytest.raises(OperationRefusal,match='stale_cursor'):
            c.call('query',kind='memory_regions',limit=1,cursor=page['next_cursor'])
        undo(c,note['action'])


def test_memory_region_codec_preserves_exact_current_definitions_and_empty_wire():
    wire=lambda value:json.loads(json.dumps(target_metadata_json_payload(value)))
    baseline=wire(TargetMetadata(target_type='raw_binary',entry_register_seeds=()))
    assert 'memory_regions' not in baseline
    row=validate_region(REGION)
    assert wire(TargetMetadata.from_dict({**baseline,'memory_regions':[row]}))['memory_regions']==[row]
    with pytest.raises(ValueError):TargetMetadata.from_dict({**baseline,'memory_regions':[{**REGION,'size':0}]})


def test_native_report_refuses_changed_source_decisions_without_recomputation(tmp_path):
    path=tmp_path/'memory.s';path.write_text(' SECTION code,code\n ORG $1000\n lea $3000.l,a0\n move.w 2(a0),d0\n rts\n')
    with project_fixture(source_path=path) as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True)
        mutate(c,'target.memory_region.add',REGION)
        current=restoration_current.open_current(f['root'],project_root=ROOT)
        document=current.document()
        document['source_dependencies']['memory_region_source_sha256']='0'*64
        candidate=dc.seal(document)
        current.prepare_update(candidate).commit()
        with pytest.raises(OperationRefusal,match='analysis_not_ready'):
            c.call('query',kind='memory_regions')


def test_disk_region_uses_canonical_owner_not_same_address_overlay(tmp_path):
    import tempfile,shutil
    from tests.test_disk_set import fixture
    directory=Path(tempfile.mkdtemp(prefix='region_scope_',dir=ROOT/'targets'));directory.rmdir()
    try:
        _,directory,paths,_=fixture(tmp_path,project_root=ROOT,target_name=directory.name,
            main_data=bytes.fromhex('41f900003000302800024e75'),return_offset=10)
        f={'root':directory,'target':directory.name}
        with real_server() as origin:
            c=Session(origin,f);initial=c.call('state',migrate_current_definitions=True,media_paths=paths)
            row=c.call('inspect',member_id='return_view',source_offset=0)
            result=c.complete(c.call('interpret',member_id='return_view',expected_revision=row['revision'],
                command_id='target.memory_region.add',context=row['target_context'],parameters=REGION,
                evidence={'reason':'Synthetic canonical-owner native references, not observed RAM.',
                          'evidence_refs':[row['locator']['row_key']]}),member_id='return_view')
            saved=c.call('query',member_id='main',kind='memory_regions')
            assert saved['canonical_owner']=='main' and saved['items'][0]['references'][0]['source_offset']==0
            assert c.call('query',member_id='return_view',kind='memory_regions')['items']==saved['items']
            assert c.call('query',member_id='overlay',kind='memory_regions')['items']==[]
            assert c.ready()['owners']['overlay']==initial['owners']['overlay']
            assert c.ready()['owners']['palette']==initial['owners']['palette']
            with fresh_server() as (other,work):
                assert Session(other,f).call('query',member_id='main',kind='memory_regions')['items']==saved['items']
            assert not any(work.values())
            palette=c.call('inspect',member_id='palette',source_offset=0,row_kind='data')
            palette_save=c.complete(c.call('interpret',member_id='palette',expected_revision=palette['revision'],
                command_id='target.memory_region.add',context=palette['target_context'],parameters=REGION,
                evidence={'reason':'Data-only native owner has no instruction root.',
                          'evidence_refs':[palette['locator']['row_key']]}),member_id='palette')
            palette_report=c.call('query',member_id='palette',kind='memory_regions')
            assert palette_report['items'][0]['references']==[]
            assert palette_report['items'][0]['proof_status']=='obligations_open'
            c.call('rollback',member_id='palette',expected_revision=c.ready()['revision'],action_id=palette_save['action']['action_id'])
            overlay=c.call('inspect',member_id='overlay',source_offset=0)
            with pytest.raises(OperationRefusal,match='wrong_owner_or_stale_context'):
                c.call('interpret',member_id='overlay',expected_revision=overlay['revision'],
                    command_id='target.memory_region.update',context=row['target_context'],parameters=REGION,
                    evidence={'reason':'Cross-owner context must refuse.','evidence_refs':[overlay['locator']['row_key']]})
            c.call('rollback',member_id='main',expected_revision=c.ready()['revision'],action_id=result['action']['action_id'])
            assert c.ready()['revision']==initial['revision']
    finally:shutil.rmtree(directory,ignore_errors=True)
