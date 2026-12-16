"""Current declaration identity, lossless edits, real source and refusals."""
import json
from pathlib import Path
from unittest.mock import patch

import pytest

from amiga_reversing.disasm import restoration_definition_intents as intents
from amiga_reversing.disasm import effective_metadata as em, manual_actions
from amiga_reversing.disasm.binary_source import resolve_target_binary_source
from tests.restore_workflow.fixture import ROOT,project_fixture,real_server
from tests.restore_workflow.run import Session
from tests.restore_workflow.cases import mutate,source,undo,clean_reopen_agreement,OperationRefusal

IDENTITY='current_definition:'+'a'*64


def initial(fixture):return json.loads((fixture['root']/'target_metadata.json').read_text())


def reduce(fixture,policy,command,params):
    fields,_=intents.reduce(fixture['root'],policy,command,params,
        source=resolve_target_binary_source(fixture['root'],ROOT),identity=IDENTITY,spans=[],size=len(fixture['raw']))
    return {**policy,**fields}


def test_equate_identity_edits_preserve_unedited_attributes_without_history():
    with project_fixture() as f:
        original=initial(f)
        with patch.object(manual_actions,'_project_actions',side_effect=AssertionError('history replay')):
            one=reduce(f,original,'target.equate.add',{'name':'rate','value':17,'comment':'Keep rate prose.','group':'rates'})
            with pytest.raises(ValueError,match='already exists'):reduce(f,one,'target.equate.add',{'name':'rate','value':17})
            with pytest.raises(ValueError,match='does not exist'):reduce(f,one,'target.equate.edit',{'name':'missing','value':17})
            edited=reduce(f,one,'target.equate.edit',{'name':'rate','value':19})
            row=edited['target_equates'][0]
            assert row['comment']=='Keep rate prose.' and row['group']=='rates' and row['citation']==IDENTITY
            represented=reduce(f,edited,'target.equate.represent',{'name':'rate','value':19,'value_representation':'binary'})
            renamed=reduce(f,represented,'target.equate.rename',{'previous_name':'rate','name':'new_rate'})
            assert renamed['target_equates'][0]['value_representation']=='binary'
            assert renamed['target_equates'][0]['group']=='rates'
            two=reduce(f,renamed,'target.equate.add',{'name':'other','value':23})
            with pytest.raises(ValueError,match='replace another'):reduce(f,two,'target.equate.rename',{'previous_name':'new_rate','name':'other'})
            removed=reduce(f,renamed,'target.equate.remove',{'name':'new_rate'})
            assert removed['target_equates']==[]
            bad=json.loads(json.dumps(renamed));bad['target_equates'][0]['future_column']=True
            with pytest.raises(ValueError,match='unknown source-defining'):reduce(f,bad,'target.equate.remove',{'name':'new_rate'})
        assert not (f['root']/'manual_actions.jsonl').exists()


def test_rsset_extent_namespace_and_typed_storage_guards():
    with project_fixture() as f:
        first=reduce(f,initial(f),'target.rsset_region.add',{'offset':0,'symbol':'first','size':2})
        second=reduce(f,first,'target.rsset_region.add',{'offset':4,'symbol':'second','size':2})
        with pytest.raises(ValueError,match='overlaps'):reduce(f,second,'target.rsset_region.edit',{'offset':0,'symbol':'first','size':6})
        with pytest.raises(ValueError,match='does not exist'):reduce(f,second,'target.rsset_region.edit',{'offset':2,'symbol':'missing','size':2})
        # An edit cannot hide a pre-existing typed storage contract by omission.
        typed=json.loads(json.dumps(first));typed['rsset_layout_regions'][0].update(storage_kind='struct_pointer',pointer_struct='Pair')
        with pytest.raises(ValueError,match='typed storage'):reduce(f,typed,'target.rsset_region.edit',{'offset':0,'symbol':'first','size':2})
        with pytest.raises(ValueError,match='explicit size'):reduce(f,initial(f),'target.rsset_region.add',{'offset':0,'symbol':'unknown'})


def test_normal_equate_reference_moves_retracts_and_frozen_rebuilds(tmp_path):
    path=tmp_path/'constant.s';path.write_text(' SECTION code,code\n ORG $1000\n move.l #1,d0\n rts\n')
    meta={'entry_comments':[{'hunk':0,'addr':6,'comment':'one stays in prose.',
           'seed_origin':'manual_analysis','review_status':'seeded','citation':'Independent source prose.'}],
          'target_equates':[{'name':'one','value':1,'comment':'one stays in prose.',
           'seed_origin':'manual_analysis','review_status':'seeded','citation':'Explicit constant.'}],
          'manual_representations':[{'addr':0,'hunk':0,'end':6,'operand_index':0,'style':'symbol','symbol':'one',
           'seed_origin':'manual_analysis','review_status':'seeded','citation':'Actual immediate operand.'}]}
    with project_fixture(source_path=path,metadata_fields=meta) as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True);before=source(c)
        assert '#one' in before
        with pytest.raises(OperationRefusal,match='explicit source consumer'):
            mutate(c,'target.equate.edit',{'name':'one','value':2})
        renamed=mutate(c,'target.equate.rename',{'previous_name':'one','name':'renamed_one'})
        assert '#renamed_one' in source(c) and 'one stays in prose.' in source(c)
        clean_reopen_agreement(c)
        proof=c.call('verify',expected_revision=c.ready()['revision'])
        assert proof['exact'] and proof['framework_exact'] and proof['output_sha256']==proof['original_sha256']
        removed=mutate(c,'target.equate.remove',{'name':'renamed_one'})
        assert '#renamed_one' not in source(c)
        clean_reopen_agreement(c)
        mutate(c,'comment.edit',{'text':'Independent note.'},offset=6)
        undo(c,removed['action']);undo(c,renamed['action'])
        assert '#one' in source(c) and 'Independent note.' in source(c)


def test_expression_dependencies_refuse_instead_of_text_replacement():
    with project_fixture() as f:
        one=reduce(f,initial(f),'target.equate.add',{'name':'one','value':1})
        for dependency in ('equate','operand'):
            policy=json.loads(json.dumps(one))
            if dependency=='equate':policy['target_equates'][0].update(value_expression='one+2',value_representation='symbol')
            else:policy['manual_representations']=[{'hunk':0,'addr':0,'operand_index':0,'style':'symbol','symbol':'one+2',
                'seed_origin':'manual_analysis','review_status':'seeded','citation':'Composite source expression.'}]
            with pytest.raises(ValueError,match='expression'):
                reduce(f,policy,'target.equate.rename',{'previous_name':'one','name':'new_one'})


def test_definition_queries_are_revisioned_collection_reads_and_strict():
    with project_fixture() as f,real_server() as origin:
        c=Session(origin,f);state=c.call('state',migrate_current_definitions=True)
        empty=c.call('query',kind='definitions',path='policy/target_equates')
        assert empty['available'] is True and empty['items']==[] and empty['revision']==state['revision']
        for path in ('source_dependencies','policy/../private','policy/no_such_field','policy/target_type'):
            with pytest.raises(OperationRefusal):c.call('query',kind='definitions',path=path)
        with pytest.raises(OperationRefusal):c.call('query',kind='definitions',path='policy/target_equates',where='ignored')


def test_normal_disk_definition_query_resolves_canonical_owner_and_keeps_overlay_separate(tmp_path):
    import tempfile,shutil
    from tests.test_disk_set import fixture
    from tests.restore_workflow.fixture import fresh_server
    directory=Path(tempfile.mkdtemp(prefix='decl_owner_',dir=ROOT/'targets'));directory.rmdir()
    try:
        _,directory,paths,_=fixture(tmp_path,project_root=ROOT,target_name=directory.name)
        f={'root':directory,'target':directory.name}
        with real_server() as origin:
            c=Session(origin,f);initial_state=c.call('state',migrate_current_definitions=True,media_paths=paths)
            row=c.call('inspect',member_id='main',source_offset=0)
            c.complete(c.call('interpret',member_id='main',expected_revision=row['revision'],
                command_id='target.equate.add',context=row['target_context'],parameters={'name':'main_rate','value':17},
                evidence={'reason':'Canonical main declaration.','evidence_refs':[row['locator']['row_key']]}),member_id='main')
            main=c.call('query',kind='definitions',member_id='return_view',path='policy/target_equates')
            assert main['canonical_owner']=='main' and main['items'][0]['name']=='main_rate'
            for other in ('overlay','palette'):
                assert c.call('query',kind='definitions',member_id=other,path='policy/target_equates')['items']==[]
            with pytest.raises(OperationRefusal,match='stale_revision'):
                c.call('query',kind='definitions',member_id='main',path='policy/target_equates',expected_revision=initial_state['revision'])
            with fresh_server() as (fresh_origin,_):
                fresh=Session(fresh_origin,f)
                assert fresh.call('query',kind='definitions',member_id='main',path='policy/target_equates')['items']==main['items']
    finally:shutil.rmtree(directory,ignore_errors=True)
