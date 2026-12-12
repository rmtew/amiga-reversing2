"""Portable scalar-layout ownership: durable updates, misses and invalidation."""
import contextlib
import copy

import pytest

from amiga_reversing.disasm.restoration_current import _source, admit, open_current
from amiga_reversing.disasm.restoration_current_semantics import undo
from amiga_reversing.tools import definition_checkpoint as dc
from amiga_reversing.tools import definition_type_scopes as scopes
from amiga_reversing.tools import definition_region_storage as regions
from tests.restore_workflow.fixture import ROOT, nominal_pair_metadata, project_fixture


@contextlib.contextmanager
def owner(tmp_path, *, missing=False, offset=0):
    path=tmp_path/'closed.s'
    prefix=' bra.w helper\nhelper:\n' if offset else ''
    path.write_text(' SECTION code,code\n ORG $1000\n'+prefix+' move.w 2(a0),d0\n rts\n dc.w 0\n')
    metadata=nominal_pair_metadata(entry=offset)
    if missing:metadata['custom_structs'][0]['fields']=[]
    with project_fixture(source_path=path,metadata_fields=metadata) as fixture:
        admit(fixture['root'],project_root=ROOT)
        yield fixture,open_current(fixture['root'],project_root=ROOT)


def save(fixture,current,command,parameters):
    pending={}
    result=scopes.save(current,fixture['root'],_source(fixture['root'],ROOT),
        [(command,parameters)],pending=pending)
    assert pending['scope']=='closed_scalar_type_owners'
    assert pending['reconciliation']['ordinary_work']['decoded_instruction_visits']==2
    return result


@pytest.mark.parametrize('missing',[False,True])
@pytest.mark.parametrize('offset',[0,4])
def test_save_reopen_clean_equality_and_inverse_preserve_comment(tmp_path,missing,offset):
    with owner(tmp_path,missing=missing,offset=offset) as (fixture,current):
        before=current.revision
        if missing:
            command='target.custom_struct_field.add'
            parameters={'struct_name':'Pair','name':'second','offset':2,'type':'WORD','size':2}
        else:
            command='target.custom_struct_field.remove'
            parameters={'struct_name':'Pair','offset':2}
        changed=save(fixture,current,command,parameters)
        fresh=open_current(fixture['root'],project_root=ROOT)
        assert fresh.revision==changed.revision
        document=fresh.document()
        reference,artifact,_=dc.migrate(fixture['original'],document['policy'],member=document['member'],
            source_revision='scope-clean-control',load_address=0x1000,entry_address=0x1000,
            capture_source_definitions=True)
        with contextlib.closing(artifact):
            for field in ('source_selections','source_globals','source_presentation'):
                assert document[field]==reference[field]
        # The source input definition survives, so an inverse field edit uses
        # the same native miss/resolve path rather than rediscovering the owner.
        if missing:
            inverse=save(fixture,fresh,'target.custom_struct_field.remove',{'struct_name':'Pair','offset':2})
        else:
            inverse=save(fixture,fresh,'target.custom_struct_field.add',{
                'struct_name':'Pair','name':'second','offset':2,'type':'WORD','size':2})
        assert inverse.revision==before
        changed=save(fixture,inverse,command,parameters)
        annotated=changed.add_comment(offset=0,text='Preserved independent annotation.',expected_revision=changed.revision)
        reverted=undo(annotated,before,changed.revision,directory=fixture['root'],source=_source(fixture['root'],ROOT))
        assert 'Preserved independent annotation.' in str(reverted.document()['policy']['entry_comments'])
        assert reverted.value('source_selections')==current.value('source_selections')


def test_changed_or_missing_dependency_refuses_before_publication(tmp_path):
    with owner(tmp_path) as (fixture,current):
        document=current.document()
        document['policy']['entry_register_seeds']=[]
        document=dc.seal({**document,'admission_policy_sha256':dc.sha(dc.canonical(document['policy']))})
        # Preserve the accepted source; changing the semantic seed must make
        # the old portable owner unusable, even though the bytes did not move.
        changed=current.prepare_update(document).commit()
        head=changed.revision
        with pytest.raises(scopes.WiderAnalysisRequired,match='dependencies changed'):
            save(fixture,changed,'target.custom_struct_field.remove',{'struct_name':'Pair','offset':2})
        assert changed.store.resolve_head()==head


def test_concurrent_semantic_publication_refuses_and_keeps_annotation(tmp_path,monkeypatch):
    from amiga_reversing.tools import definition_components as cc
    with owner(tmp_path) as (fixture,current):
        commit=cc.ScopedComponentUpdate.commit
        saved=[]
        def race(update):
            # The foreground annotation now shares this publisher. Gate the
            # semantic save only, rather than recursively intercepting itself.
            with monkeypatch.context() as inner:
                inner.setattr(cc.ScopedComponentUpdate,'commit',commit)
                annotated=current.add_comment(offset=0,text='Foreground survives.',expected_revision=current.revision)
            # A real conflicting semantic definition, not a blanket busy flag.
            groups=annotated.manifest['groups']
            candidate=copy.deepcopy(annotated.value('policy/entry_register_seeds'))
            candidate[0]['struct_name']='Different'
            saved.append(cc.ScopedComponentUpdate(annotated,{
                'policy/entry_register_seeds':cc._group(annotated.store.root,['policy','entry_register_seeds'],candidate)},
                {'policy/entry_register_seeds':groups['policy/entry_register_seeds']}))
            commit(saved[0])
            return commit(update)
        monkeypatch.setattr(cc.ScopedComponentUpdate,'commit',race)
        with pytest.raises(cc.DefinitionDependencyConflict,match='entry_register_seeds'):
            save(fixture,current,'target.custom_struct_field.remove',{'struct_name':'Pair','offset':2})
        fresh=open_current(fixture['root'],project_root=ROOT)
        assert 'Foreground survives.' in str(fresh.value('policy/entry_comments'))
        assert fresh.value('policy/entry_register_seeds')[0]['struct_name']=='Different'


def test_original_local_result_reconciles_first_comment_without_retry(tmp_path,monkeypatch):
    from amiga_reversing.tools import definition_components as cc
    with owner(tmp_path) as (fixture,current):
        commit=cc.ScopedComponentUpdate.commit;native=regions.evaluate;calls=[]
        def count(*args,**kwargs):
            calls.append(1)
            return native(*args,**kwargs)
        def race(update):
            with monkeypatch.context() as inner:
                inner.setattr(cc.ScopedComponentUpdate,'commit',commit)
                current.add_comment(offset=0,text='First foreground comment.',expected_revision=current.revision)
            return commit(update)
        monkeypatch.setattr(regions,'evaluate',count)
        monkeypatch.setattr(cc.ScopedComponentUpdate,'commit',race)
        changed=save(fixture,current,'target.custom_struct_field.remove',{'struct_name':'Pair','offset':2})
        assert len(calls)==1 and changed.commit_profile['reconciled_components']==1
        fresh=open_current(fixture['root'],project_root=ROOT)
        assert 'First foreground comment.' in str(fresh.value('policy/entry_comments'))
        assert fresh.value('policy/custom_structs')[0]['fields']==[]
        assert all('Pair_second' not in str(row) for row in fresh.value('source_selections'))


@pytest.mark.parametrize('mode',['sequential','gated','dependency'])
def test_normal_disjoint_field_saves_reuse_proofs_and_real_dependency_refuses(tmp_path,monkeypatch,mode,record_property):
    """Field-plus-register composition is not two disjoint field proofs."""
    import threading
    from tests.restore_workflow.fixture import real_server,fresh_server
    from tests.restore_workflow.run import Session
    from tests.restore_workflow.cases import clean_reopen_agreement,source,OperationRefusal,mutate
    from tests.restore_workflow.working_session import _fixture_source
    text,metadata=_fixture_source(0,0)
    metadata['entry_register_seeds'].append({**metadata['entry_register_seeds'][0],
        'entry_offset':12,'register':'A1','struct_name':'Other'})
    path=tmp_path/'disjoint.s';path.write_text(text)
    with project_fixture(source_path=path,metadata_fields=metadata) as fixture,real_server() as origin:
        client=Session(origin,fixture);client.call('state',migrate_current_definitions=True)
        baseline=open_current(fixture['root'],project_root=ROOT)
        proof_cells={key:value for key,value in baseline.manifest['groups'].items() if key.startswith((scopes.PREFIX,scopes.ROUTINES))}
        entered,release=threading.Event(),threading.Event();calls=[];profiles=[]
        native=regions.evaluate
        def gated(*args,**kwargs):
            calls.append(1)
            if mode!='sequential' and len(calls)==1:
                entered.set();assert release.wait(30),'native field gate watchdog'
            return native(*args,**kwargs)
        monkeypatch.setattr(regions,'evaluate',gated)
        def start(c,name,new,offset):
            row=c.call('inspect',source_offset=offset)
            return c.call('interpret',expected_revision=row['revision'],
                command_id='target.custom_struct_field.rename',context={'kind':'target'},
                parameters={'struct_name':name,'offset':2,'name':new},
                evidence={'reason':'Independent accepted scalar reader.','evidence_refs':[row['locator']['row_key']]})
        def complete(c,response):
            result=c.complete(response)
            job=c.call('state',job_id=response['job']['job_id'])['job']
            assert job['scope']=='closed_scalar_type_owners','unrelated field edit fell back: '+str(job.get('bounded_preflight_refusal'))
            assert job['discarded_work']==0 and job['retried_work']==0
            profiles.append(job['reconciliation']['ordinary_work'])
            assert profiles[-1]['decoded_instruction_visits']==2 and profiles[-1]['dependency_nodes_visited']==4
            return result
        first=start(client,'Pair','first_update',6)
        if mode=='sequential':
            first_result=complete(client,first)
            note=mutate(client,'comment.edit',{'text':'Independent type-session note.'},offset=4)
            with fresh_server() as (fresh_origin,_):
                fresh=Session(fresh_origin,fixture)
                second=start(fresh,'Other','second_update',12)
                second_result=complete(fresh,second)
        else:
            try:
                assert entered.wait(15),'first edit never reached real native propagation'
                note=mutate(client,'comment.edit',{'text':'Independent type-session note.'},offset=4)
                if mode=='dependency':
                    row=client.call('inspect',source_offset=6)
                    other=client.call('interpret',expected_revision=row['revision'],
                        command_id='target.code.register_seed.add',context={'kind':'target'},
                        parameters={'hunk':0,'addr':6,'register':'A0','struct_name':'Other'},
                        evidence={'reason':'Actual input of the pending Pair reader changes.','evidence_refs':[row['locator']['row_key']]})
                    client.complete(other)
                else:
                    second_result=complete(client,start(client,'Other','second_update',12))
            finally:release.set()
            if mode=='dependency':
                with pytest.raises(OperationRefusal,match='dependency_conflict'):client.complete(first)
                text=source(client)
                assert 'Other_extra(a0)' in text and 'Pair_first_update' not in text
                assert 'Independent type-session note.' in text
                clean_reopen_agreement(client)
                return
            first_result=complete(client,first)
        assert len(profiles)==2
        # The sequential second save runs in a fresh server process; the local
        # monkeypatch counts only this process. Both real native work reports
        # above are required, with no discard/retry. Concurrent calls share it.
        assert len(calls)==(1 if mode=='sequential' else 2),'native work was recomputed in the gated process'
        text=source(client)
        assert 'Pair_first_update(a0)' in text and 'Other_second_update(a1)' in text
        final=open_current(fixture['root'],project_root=ROOT)
        assert all(final.manifest['groups'][key]==value for key,value in proof_cells.items()),'admitted proofs were refreshed'
        assert 'Independent type-session note.' in text
        full=[]
        def observe(document,clean,artifact):
            full.append({'source_instructions':sum(u['kind']=='instruction' for u in clean['source_selections']),
                'declarations':len(clean['source_globals']['declarations']),
                'types':[t['name'] for t in clean['policy']['custom_structs']]})
        clean_reopen_agreement(client,observe=observe)
        import os
        if mode=='gated' and os.environ.get('RESTORE_NOMINAL_IDENTITY_VERIFY')=='1':
            proof=client.call('verify',expected_revision=final.revision)
            assert proof['exact'] is True
            record_property('nominal_identity_independent_bytes',{'exact':True,'seconds':client.requests[-1]['seconds']})
        action=lambda result:result['action'] if 'action' in result else result['actions'][0]
        # Undo the first accepted semantic owner while the second and the
        # foreground annotation remain, then restore both exactly.
        first_accepted,remaining_edit=(first_result,second_result) if mode=='sequential' else (second_result,first_result)
        restored_index=0 if mode=='sequential' else 1
        inverse=client.call('rollback',expected_revision=final.revision,action_id=action(first_accepted)['action_id'])
        assert inverse['semantic_analysis_runs']==1
        assert inverse['reconciliation']['ordinary_work']['decoded_instruction_visits']==2
        assert inverse['reconciliation']['ordinary_work']['dependency_nodes_visited']==4
        assert inverse['reconciliation']['ordinary_work']['whole_owner_document_materialized'] is False
        current=open_current(fixture['root'],project_root=ROOT)
        assert current.value('policy/custom_structs')[restored_index]==baseline.value('policy/custom_structs')[restored_index]
        remaining=source(client)
        if mode=='sequential':assert 'Pair_first_update' not in remaining and 'Other_second_update(a1)' in remaining
        else:assert 'Pair_first_update(a0)' in remaining and 'Other_second_update' not in remaining
        assert 'Independent type-session note.' in remaining
        clean_reopen_agreement(client)
        client.call('rollback',expected_revision=current.revision,action_id=action(remaining_edit)['action_id'])
        current=open_current(fixture['root'],project_root=ROOT)
        for name in ('source_globals/declarations','source_globals/expressions','source_selections','policy/custom_structs'):
            assert current.value(name)==baseline.value(name),name
        assert 'Independent type-session note.' in str(current.value('policy/entry_comments'))
        assert client.call('rollback',expected_revision=current.revision,action_id=note['action']['action_id'])['revision']==baseline.revision
        with fresh_server() as (fresh_origin,_):
            assert Session(fresh_origin,fixture).call('state')['revision']==baseline.revision
        record_property('semantic_nominal_identity',{'mode':mode,'selected_work':profiles,'full_oracle':full,
            'inverse_work':inverse['reconciliation']['ordinary_work'],
            'composed_and_selective_inverse_exact':True,'foreground_note_preserved':True,'proofs_not_refreshed':True})


def test_new_incoming_type_relationship_invalidates_absence_through_normal_route(tmp_path,monkeypatch):
    from tests.restore_workflow.fixture import real_server
    from tests.restore_workflow.run import Session
    from tests.restore_workflow.cases import mutate,source,clean_reopen_agreement
    from tests.restore_workflow.working_session import _fixture_source
    text,metadata=_fixture_source(0,0)
    path=tmp_path/'incoming.s';path.write_text(text)
    with project_fixture(source_path=path,metadata_fields=metadata) as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True)
        mutate(c,'target.custom_struct.add',{'name':'Wrapper','size':4,'fields':[],'base_struct':'Pair'})
        current=open_current(f['root'],project_root=ROOT)
        assert scopes.incoming_type_dependencies(current.manifest['groups'],'Pair')==['Wrapper']
        accepted=current.value(scopes.PREFIX+'Pair')
        assert accepted['incoming_type_dependencies']==['Wrapper'] and accepted['closed'] is False
        def forbidden(*args,**kwargs):raise AssertionError('old no-incoming proof was reused')
        monkeypatch.setattr(regions,'evaluate',forbidden)
        changed=mutate(c,'target.custom_struct_field.rename',{'struct_name':'Pair','offset':2,'name':'new_second'})
        job=c.call('state')['job']
        assert job['scope']=='whole_accepted_cfg_reconciliation'
        assert 'type owner dependencies changed or are not closed' in job['bounded_preflight_refusal']
        assert 'Pair_new_second' in source(c)
        clean_reopen_agreement(c)


def test_reference_projection_detects_mismatched_current_cell_and_full_export(tmp_path):
    from amiga_reversing.tools import definition_components as cc
    from amiga_reversing.disasm.target_metadata import custom_type_references
    assert custom_type_references({'base_struct':'Base','tag_root_struct':'Tag','fields':[
        {'name':'NotAType','struct':'Child','pointer_struct':'Peer'}]})==['Base','Child','Peer','Tag']
    with owner(tmp_path) as (f,current):
        group=copy.deepcopy(current.manifest['groups']['policy/custom_structs'])
        group['chunks']['Pair']['references']=['invented']
        changed=cc.ScopedComponentUpdate(current,{'policy/custom_structs':group},
            {'policy/custom_structs':current.manifest['groups']['policy/custom_structs']}).commit()
        with pytest.raises(ValueError,match='reference index'):
            scopes.named_type(changed,'Pair')
        with pytest.raises(ValueError,match='reference index'):
            changed._source_snapshot(changed.original)
        missing=copy.deepcopy(group);missing['chunks']['Pair'].pop('references')
        with pytest.raises(scopes.WiderAnalysisRequired,match='needs admission'):
            scopes.incoming_type_dependencies({'policy/custom_structs':missing},'Pair')


def test_other_type_is_positive_dependency_when_same_routine_reads_it(tmp_path,monkeypatch):
    import threading
    from tests.restore_workflow.fixture import real_server
    from tests.restore_workflow.run import Session
    from tests.restore_workflow.cases import source,clean_reopen_agreement,OperationRefusal
    import json
    metadata=json.loads(json.dumps(nominal_pair_metadata()))
    other=copy.deepcopy(metadata['custom_structs'][0]);other['name']='Other';other['fields'][0]['name']='extra'
    metadata['custom_structs'].append(other)
    metadata['entry_register_seeds'].append({**metadata['entry_register_seeds'][0],'register':'A1','struct_name':'Other'})
    path=tmp_path/'shared_reader.s';path.write_text(' SECTION code,code\n ORG $1000\n move.w 2(a0),d0\n move.w 2(a1),d1\n rts\n')
    with project_fixture(source_path=path,metadata_fields=metadata) as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True)
        entered,release=threading.Event(),threading.Event();calls=[];native=regions.evaluate
        def gate(*args,**kwargs):
            calls.append(1)
            if len(calls)==1:entered.set();assert release.wait(30)
            return native(*args,**kwargs)
        monkeypatch.setattr(regions,'evaluate',gate)
        def start(name,new):
            row=c.call('inspect',source_offset=0)
            return c.call('interpret',expected_revision=row['revision'],
                command_id='target.custom_struct_field.rename',context={'kind':'target'},
                parameters={'struct_name':name,'offset':2,'name':new},
                evidence={'reason':'Both nominal types are actual inputs of this routine.',
                          'evidence_refs':[row['locator']['row_key']]})
        pending=start('Pair','should_not_publish')
        try:
            assert entered.wait(15)
            c.complete(start('Other','actual'))
        finally:release.set()
        with pytest.raises(OperationRefusal,match='routine type inputs|routine source cells'):
            c.complete(pending)
        assert len(calls)==2
        text=source(c)
        assert 'Other_actual(a1)' in text and 'Pair_second(a0)' in text and 'Pair_should_not_publish' not in text
        clean_reopen_agreement(c)


def test_nominal_declaration_identity_uses_named_type_not_window_order():
    from types import SimpleNamespace
    current=SimpleNamespace(manifest={'groups':{'policy/custom_structs':{'chunks':{
        'Alpha':{'ordinal':1},'Beta':{'ordinal':5}}}}})
    rows=[{'kind':3,'name':'opaque_field_spelling','nominal_type_plus_one':1,'nominal_field_plus_one':7},
          {'kind':3,'name':'opaque_size_spelling','nominal_type_plus_one':2,'nominal_field_plus_one':0}]
    expected=copy.deepcopy(rows);expected[0]['nominal_type_plus_one']=6;expected[1]['nominal_type_plus_one']=2
    assert scopes.canonical_layout_declarations(current,rows,[{'name':'Beta'},{'name':'Alpha'}])==expected
    assert rows[0]['nominal_type_plus_one']==1,'native selected output mutated in place'
    omitted=copy.deepcopy(rows);omitted[1].pop('nominal_field_plus_one')
    result=copy.deepcopy(expected);result[1].pop('nominal_field_plus_one')
    assert scopes.canonical_layout_declarations(current,omitted,[{'name':'Beta'},{'name':'Alpha'}])==result
    for invalid in (0,3):
        wrong=copy.deepcopy(rows);wrong[0]['nominal_type_plus_one']=invalid
        with pytest.raises(scopes.WiderAnalysisRequired,match='nominal'):
            scopes.canonical_layout_declarations(current,wrong,[{'name':'Beta'},{'name':'Alpha'}])
    with pytest.raises(scopes.WiderAnalysisRequired,match='nominal'):
        scopes.canonical_layout_declarations(current,rows,[{'name':'Missing'},{'name':'Alpha'}])


def test_scalar_inverse_refuses_a_real_shared_routine_dependency(tmp_path):
    from tests.restore_workflow.fixture import real_server
    from tests.restore_workflow.run import Session
    from tests.restore_workflow.cases import mutate,source,clean_reopen_agreement,OperationRefusal
    import json
    metadata=json.loads(json.dumps(nominal_pair_metadata()))
    other=copy.deepcopy(metadata['custom_structs'][0]);other['name']='Other';other['fields'][0]['name']='extra'
    metadata['custom_structs'].append(other)
    metadata['entry_register_seeds'].append({**metadata['entry_register_seeds'][0],'register':'A1','struct_name':'Other'})
    path=tmp_path/'same_routine.s';path.write_text(' SECTION code,code\n ORG $1000\n move.w 2(a0),d0\n move.w 2(a1),d1\n rts\n')
    with project_fixture(source_path=path,metadata_fields=metadata) as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True)
        first=mutate(c,'target.custom_struct_field.rename',{'struct_name':'Pair','offset':2,'name':'first'})
        mutate(c,'target.custom_struct_field.rename',{'struct_name':'Other','offset':2,'name':'second'})
        note=mutate(c,'comment.edit',{'text':'Must survive refused inverse.'},offset=0)
        with pytest.raises(OperationRefusal,match='routine type inputs|routine source cells'):
            c.call('rollback',expected_revision=note['revision'],action_id=first['action']['action_id'])
        assert c.call('state')['revision']==note['revision']
        actual=source(c)
        assert 'Pair_first(a0)' in actual and 'Other_second(a1)' in actual and 'Must survive refused inverse.' in actual
        clean_reopen_agreement(c)


def test_layout_ownership_checks_unchanged_nominal_fields(tmp_path):
    from types import SimpleNamespace
    row={'kind':3,'name':'same_spelling','nominal_type_plus_one':2,'nominal_field_plus_one':3}
    wrong={**row,'nominal_field_plus_one':7}
    group={'kind':'ordered-list','chunks':{'layout:same_spelling:0':{}},'order':['layout:same_spelling:0'],'count':1}
    current=SimpleNamespace(manifest={'groups':{'source_globals/declarations':group}},
        store=SimpleNamespace(root=tmp_path),_chunk=lambda *args:[wrong])
    with pytest.raises(scopes.WiderAnalysisRequired,match='declaration ownership differs'):
        scopes._replace_layouts(current,[row],[row],scopes._Work())
