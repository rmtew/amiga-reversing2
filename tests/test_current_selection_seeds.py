"""Source scopes, not catalog discovery, authorize primitive selection seeds."""
import tempfile,shutil
from pathlib import Path
from urllib.parse import urlencode
import json
import pytest
from amiga_reversing.disasm.restoration_client import RestorationClient
from tests.restore_workflow.fixture import ROOT,project_fixture,real_server
from tests.restore_workflow.run import Session
from tests.restore_workflow.cases import source,undo,OperationRefusal
from tests.restore_workflow.retained_routes import selected


def test_selected_defaults_cannot_be_promoted_to_code_or_hidden_role(tmp_path):
    path=tmp_path/'p.s';path.write_text(' SECTION code,code\n ORG $1000\n rts\n dc.l 1,2\n')
    with project_fixture(source_path=path) as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True);before=source(c);base=c.ready()['revision']
        code=c.call('inspect',source_offset=0)
        assert not next(r for r in code['commands']['commands'] if r['command_id']=='row.seed.data.word')['enabled']
        row,page,refs=selected(c,2)
        command=next(r for r in page['commands'] if r['command_id']=='row.seed.data.word')
        for extra in ({'seed_kind':'code'},{'data_role':'bitmap'},{'addr':0},{'unit':'long'}):
            with pytest.raises(OperationRefusal,match='hidden parameters'):
                c.call('interpret',expected_revision=base,command_id=command['command_id'],context=command['target_context'],
                    parameters={'name':'Known',**extra},evidence={'reason':'Cannot redirect a selected source command.','evidence_refs':refs})
            assert c.ready()['revision']==base
        assert source(c)==before


def test_scoped_seed_keeps_owned_asset_and_partial_range_code(tmp_path):
    path=tmp_path/'asset.s';path.write_text(' SECTION code,code\n ORG $1000\n rts\n dc.l 1,2\n')
    metadata={'seeded_entities':[{'hunk':0,'addr':2,'end':10,'name':'Owned','type':'data','subtype':'opaque_data',
        'unit':'byte','seed_origin':'manual_analysis','review_status':'seeded','citation':'Intentional public asset.'}]}
    with project_fixture(source_path=path,metadata_fields=metadata) as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True);before=source(c)
        row,page,refs=selected(c,2)
        with pytest.raises(OperationRefusal,match='intentional asset'):
            c.complete(c.call('interpret',expected_revision=row['revision'],command_id='row.seed.data.word',
                context=page['context'],parameters={'name':'NotARefinement'},evidence={'reason':'Owned asset cannot become primitive.','evidence_refs':refs}))
        assert source(c)==before
    with project_fixture(source_path=path) as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True);before=source(c)
        code=c.call('inspect',source_offset=0);data=c.call('inspect',source_offset=2,row_kind='data')
        client=RestorationClient(origin);client.call(f['target'],'state')
        page=client._request('/api/projects/'+f['target']+'/commands?'+urlencode({'context':'range','locators':json.dumps([code['locator'],data['locator']])}))['data']
        saved=c.complete(c.call('interpret',expected_revision=code['revision'],command_id='range.seed.data.word',
            context=page['context'],parameters={'name':'OnlyData'},evidence={'reason':'Only the applicable data subrange may change.',
             'evidence_refs':[code['locator']['row_key'],data['locator']['row_key']]}))
        assert c.call('query',kind='instructions',source_offset=0,end_offset=2)['items'][0]['bytes']=='4e75'
        fields=c.call('query',kind='definitions',path='policy/seeded_entities')['items']
        assert len(fields)==1 and fields[0]['addr']==2 and fields[0]['end']==10
        undo(c,saved['action']);assert source(c)==before


def test_disk_selection_seeds_use_canonical_data_owner(tmp_path):
    from tests.test_disk_set import fixture
    directory=Path(tempfile.mkdtemp(prefix='selection_scope_',dir=ROOT/'targets'));directory.rmdir()
    try:
        _,directory,paths,_=fixture(tmp_path,project_root=ROOT,target_name=directory.name)
        with real_server() as origin:
            c=Session(origin,{'root':directory,'target':directory.name});base=c.call('state',migrate_current_definitions=True,media_paths=paths)
            row=c.call('inspect',member_id='palette',source_offset=0,row_kind='data')
            saved=c.complete(c.call('interpret',member_id='palette',expected_revision=row['revision'],command_id='row.seed.data.word',
                context=row['commands']['context'],parameters={'name':'SelectedPalette'},evidence={'reason':'Canonical owner, same primitive reducer.',
                    'evidence_refs':[row['locator']['row_key']]}),member_id='palette')
            state=c.ready();assert state['owners']['main']==base['owners']['main'] and state['owners']['overlay']==base['owners']['overlay']
            fields=c.call('query',member_id='palette',kind='definitions',path='policy/seeded_entities')['items']
            assert fields[0]['name']=='SelectedPalette' and fields[0]['unit']=='word'
            c.call('rollback',member_id='palette',expected_revision=state['revision'],action_id=saved['action']['action_id'])
            assert c.ready()['revision']==base['revision']
    finally:shutil.rmtree(directory,ignore_errors=True)


def test_selected_name_keeps_unit_and_short_long_refuses(tmp_path):
    path=tmp_path/'name.s';path.write_text(' SECTION code,code\n ORG $1000\n rts\n dc.w $1234\n')
    with project_fixture(source_path=path) as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True);base=c.ready()['revision'];before=source(c)
        def change(command,name):
            row,page,refs=selected(c,2)
            return c.complete(c.call('interpret',expected_revision=row['revision'],command_id=command,context=page['context'],
                parameters={'name':name},evidence={'reason':'Exact two-byte primitive cell.','evidence_refs':refs}))
        with pytest.raises(OperationRefusal,match='complete units'):change('row.seed.data.long','TooWide')
        assert c.ready()['revision']==base
        word=change('row.seed.data.word','OriginalWord')
        named=change('row.seed.data.named','RenamedWord')
        row=c.call('query',kind='definitions',path='policy/seeded_entities')['items'][0]
        assert row['name']=='RenamedWord' and row['unit']=='word' and row['end']==4
        undo(c,named['action']);undo(c,word['action']);assert source(c)==before


def test_pointer_selection_requires_complete_stored_cells(tmp_path):
    from tests.restore_workflow.record_ranges import request
    path=tmp_path/'short.s';path.write_text(' SECTION code,code\n ORG $1000\n rts\n dc.w $1234\n')
    with project_fixture(source_path=path) as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True);base=c.ready()['revision'];before=source(c)
        for mode in ('row','range'):
            for role in ('pointer_table','audio_table'):
                command=mode+'.seed.data.'+role
                if mode=='range':args=request(c,2,4,command,{})
                else:
                    row=c.call('inspect',source_offset=2,row_kind='data')
                    args=dict(expected_revision=row['revision'],command_id=command,context=row['commands']['context'],parameters={},
                        evidence={'reason':'Two bytes cannot hold a complete stored pointer cell.','evidence_refs':[row['locator']['row_key']]})
                with pytest.raises(OperationRefusal,match='complete units'):
                    c.complete(c.call('interpret',**args))
                assert c.ready()['revision']==base and source(c)==before


def test_code_entry_catalog_matches_current_source_boundaries(tmp_path):
    path=tmp_path/'entry.s';path.write_text(' SECTION code,code\n ORG $1000\n rts\n dc.w $1234\n')
    with project_fixture(source_path=path) as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True)
        for kind,offset,enabled in (('instruction',0,True),('label',0,True),('data',2,False)):
            row=c.call('inspect',source_offset=offset,row_kind=kind)
            command=next(r for r in row['commands']['commands'] if r['command_id']=='row.seed.code')
            assert command['enabled'] is enabled
