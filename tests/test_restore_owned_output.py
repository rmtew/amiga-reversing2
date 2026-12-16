"""Owned capture/publish contract, through normal Restore, never a grammar bypass."""
from unittest.mock import patch
import pytest
from amiga_reversing.tools import source_symbol_program as symbols
from tests.test_restore_owner_label_control import admitted_owner,root_seed
from tests.restore_workflow.cases import mutate,undo,source

@pytest.mark.parametrize('code,wide',[(0,False),(64,True)])
def test_normal_root_replacement_requires_owned_native_capture(tmp_path,code,wide,record_property):
    project=symbols.project;legacy_calls=[]
    def require_owned(document,*args,**kwargs):
        legacy_calls.append(1)
        own=document['definitions'].get('output_ownership')
        assert own and own['schema']=='accepted-control-output-v1','publish missing complete native output ownership'
        assert own['region']=={'section':0,'start':0,'end':document['input']['size']}
        assert own['facts']==len(document['definitions']['facts'])
        assert own['label_requests']==len(document['definitions']['label_requests'])
        return project(document,*args,**kwargs)
    with admitted_owner(tmp_path,False,code,wide=wide) as (c,f,current,start,admission):
        base=c.ready()['revision'];before=source(c)
        name=mutate(c,'label.rename',{'name':'authored_owned_helper'},offset=24,row_kind='label')
        note=mutate(c,'comment.edit',{'text':'Authored source survives owned replacement.'},offset=24)
        with patch.object(symbols,'project',require_owned):
            added=root_seed(c,'owned_entry',f.get('wide_entry',40))
        from tests.test_restore_caller_session import normal_current
        from amiga_reversing.tools.source_definition_records import require_control_output_ownership
        require_control_output_ownership(normal_current(f).document())
        assert added['job']['reconciliation']['owned_output']['scope']=='complete-owner'
        assert not legacy_calls,'normal canonical output reconstructed named DTOs'
        assert added['job']['reconciliation']['owned_output']['native_capture_work']['native_handoff'] is True
        record_property('owned_replacement',added['job']['reconciliation'])
        assert 'Authored source survives' in str(c.call('inspect',source_offset=24))
        undo(c,added['action']);undo(c,note['action']);undo(c,name['action'])
        assert c.ready()['revision']==base and source(c)==before


@pytest.mark.parametrize('mode',['missing_native','legacy_missing','unsupported_data'])
def test_normal_output_ownership_and_body_refusals_preserve_head(tmp_path,mode):
    from amiga_reversing.tools import definition_checkpoint as dc,definition_components as cc
    from tests.test_restore_caller_session import normal_current,MemberSession
    from tests.restore_workflow.fixture import fresh_server
    from tests.restore_workflow.cases import OperationRefusal
    with admitted_owner(tmp_path,False) as (c,f,current,start,admission):
        if mode=='legacy_missing':
            document=current.document();document['definitions'].pop('output_ownership')
            current=cc.import_current(current.store,dc.seal(document),current.original,expected_parent=current.revision)
        base=c.ready()['revision'];before=source(c);native=dc.reconcile_artifact
        def incomplete(*args,**kwargs):
            artifact,captured,elapsed=native(*args,**kwargs)
            captured['output_ownership']={**captured['output_ownership'],'complete':False}
            return artifact,captured,elapsed
        if mode=='unsupported_data':
            def unsupported(*args,**kwargs):
                artifact,captured,elapsed=native(*args,**kwargs)
                # Discriminating faulty-producer control: a previously owned
                # structured body cannot silently become an unowned raw tail.
                # Native bodies are immutable. Replace the transport row,
                # not that frozen witness, so this reaches payload validation.
                rows=list(captured['source_selections'])
                index=next(n for n,r in enumerate(rows) if r['kind']=='structured_data')
                unit=dict(rows[index]);unit['kind']='bytes';unit.pop('selected_owner',None)
                rows[index]=unit;captured['source_selections']=rows
                assert any(r['kind']=='structured_data' for r in captured['owned_body_output']['units'])
                return artifact,captured,elapsed
            with patch.object(dc,'reconcile_artifact',unsupported):
                with pytest.raises(OperationRefusal,match='owned native body payload differs'):
                    root_seed(c,'unowned_raw_body',40)
        else:
            with patch.object(dc,'reconcile_artifact',incomplete if mode=='missing_native' else native):
                with pytest.raises(OperationRefusal,match='ownership|admission'):
                    root_seed(c,'unproved_output',40)
        assert c.ready()['revision']==base and source(c)==before
        with fresh_server() as (server,_):
            fresh=MemberSession(server,f)
            assert fresh.ready()['revision']==base and source(fresh)==before


def test_owned_control_occurrences_are_complete_and_not_deduplicated():
    from amiga_reversing.tools.source_definition_records import require_control_output_ownership
    document={'input':{'size':8},'definitions':{'facts':[{},{}],'label_requests':[{'offset':4},{'offset':4}],
        'output_ownership':{'schema':'accepted-control-output-v1','producer':'native-control-region-v1','complete':True,
            'region':{'section':0,'start':0,'end':8},'facts':2,'label_requests':2}}}
    require_control_output_ownership(document)
    document['definitions']['label_requests'].pop()
    with pytest.raises(ValueError,match='ownership'):require_control_output_ownership(document)


def test_disk_owned_code_data_replacement_concurrent_and_frozen(tmp_path,record_property):
    from threading import Event
    from collections import Counter
    from amiga_reversing.tools import definition_checkpoint as dc
    from tests.test_restore_caller_session import MemberSession
    from tests.test_restore_region_disk import selected,clean_disk
    from tests.restore_workflow.fixture import fresh_server
    entered,release=Event(),Event();calls=[];native=dc.reconcile_artifact
    def gate(*args,**kwargs):
        calls.append(args[0]['member'])
        if len(calls)==1:entered.set();assert release.wait(30)
        return native(*args,**kwargs)
    with admitted_owner(tmp_path,True,64,wide=True) as (c,f,current,start,admission):
        base=c.ready()['revision'];before=source(c)
        location=c.call('inspect',source_offset=f['wide_entry'])
        literal=c.complete(c.call('interpret',expected_revision=location['revision'],command_id='target.code_label.add',
            context=location['target_context'],parameters={'hunk':0,'addr':f['wide_entry'],'name':'authored_retired_entry'},
            evidence={'reason':'Preserve the authored source site across code/data replacement.','evidence_refs':[location['locator']['row_key']]}))
        rooted=root_seed(c,'owned_connected_root',f['wide_entry'])
        authored=mutate(c,'comment.edit',{'text':'Authored at the code/data boundary.'},offset=f['wide_entry'])
        row=c.call('inspect',source_offset=24)
        with patch.object(dc,'reconcile_artifact',gate):
            pending=c.call('interpret',expected_revision=row['revision'],command_id='target.seed.remove',
                context=row.get('target_context',{'kind':'target'}),parameters={'seed_id':rooted['action']['seed']['seed_id']},
                evidence={'reason':'Owned loss of the connected entry preserves independently rooted callees.',
                          'evidence_refs':[row['locator']['row_key']]})
            assert entered.wait(30)
            try:
                assert c.call('inspect',source_offset=f['wide_entry'])['revision']==row['revision']
                overlay=c.call('inspect',member_id='overlay',source_offset=0)
                other=c.complete(c.call('interpret',member_id='overlay',expected_revision=overlay['revision'],command_id='comment.edit',
                    context=overlay['commands']['context'],parameters={'text':'Independent canonical owner annotation.'},
                    evidence={'reason':'Separate owner, no imported dependency on main.', 'evidence_refs':[overlay['locator']['row_key']]}),member_id='overlay')
                note=mutate(c,'comment.edit',{'text':'Foreground main annotation.'},offset=24)
                assert not release.is_set()
            finally:release.set()
            removed=c.complete(pending)
        assert calls==['main'] and removed['job']['discarded_work']==removed['job']['retried_work']==0
        assert removed['job']['reconciliation']['control_work']['retracted']==65
        body=c.call('inspect',source_offset=f['wide_entry'],row_kind='data')
        assert body['source_definition_row']['kind']=='data'
        assert body['source_definition_row']['accepted_source_definition']['kind']=='bytes'
        text=source(c)
        assert 'authored_retired_entry' in text and 'Authored at the code/data boundary.' in text and 'Foreground main annotation.' in text
        assert 'Independent canonical owner annotation.' in str(c.call('inspect',member_id='overlay',source_offset=0))
        saved=selected(f)[1].document()
        clean,artifact,_=dc.migrate(current.original,saved['policy'],member='main',source_revision='owned-disk-oracle',
            load_address=0x1000,entry_address=0x1000,capture_source_definitions=True)
        artifact.close()
        for family in ('facts','label_requests'):
            assert Counter(dc.canonical(r) for r in saved['definitions'][family])==Counter(dc.canonical(r) for r in clean['definitions'][family])
        clean_disk(c)
        proof=c.call('verify',expected_revision=c.ready()['revision'])
        assert proof['exact'] and proof['coverage']['complete']
        assert all(m.get('native_exact') and m.get('vasm_exact') for m in proof['members'].values() if m['kind']=='independent_assembly')
        with fresh_server() as (server,_):
            fresh=MemberSession(server,f)
            assert source(fresh)==text
            joined=root_seed(fresh,'owned_connected_root',f['wide_entry'],row_kind='data')
            assert joined['job']['reconciliation']['control_work']['admitted']==65
            clean_disk(fresh)
            for result in (joined,removed,note,authored,rooted,literal):undo(fresh,result['action'])
            fresh.call('rollback',member_id='overlay',expected_revision=fresh.call('state',member_id='overlay')['revision'],action_id=other['action']['action_id'])
            assert fresh.ready()['revision']==base and source(fresh)==before
        record_property('owned_disk',{'reconciliation':removed['job']['reconciliation'],'native_calls':len(calls),
            'independent_overlay_preserved':True,'fresh_reopen':True,'exact_inverse':True,
            'independent_media':{k:proof[k] for k in ('subject_revision','exact','coverage','members','media','receipt_id')}})
