"""Portable scalar-layout ownership: durable updates, misses and invalidation."""
import contextlib
import copy

import pytest

from amiga_reversing.disasm.restoration_current import _source, admit, open_current
from amiga_reversing.disasm.restoration_current_semantics import undo
from amiga_reversing.tools import definition_checkpoint as dc
from amiga_reversing.tools import definition_type_scopes as scopes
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
        commit=cc.ScopedComponentUpdate.commit;native=scopes.window;calls=[]
        def count(*args,**kwargs):
            calls.append(1)
            return native(*args,**kwargs)
        def race(update):
            with monkeypatch.context() as inner:
                inner.setattr(cc.ScopedComponentUpdate,'commit',commit)
                current.add_comment(offset=0,text='First foreground comment.',expected_revision=current.revision)
            return commit(update)
        monkeypatch.setattr(scopes,'window',count)
        monkeypatch.setattr(cc.ScopedComponentUpdate,'commit',race)
        changed=save(fixture,current,'target.custom_struct_field.remove',{'struct_name':'Pair','offset':2})
        assert len(calls)==1 and changed.commit_profile['reconciled_components']==1
        fresh=open_current(fixture['root'],project_root=ROOT)
        assert 'First foreground comment.' in str(fresh.value('policy/entry_comments'))
        assert fresh.value('policy/custom_structs')[0]['fields']==[]
        assert all('Pair_second' not in str(row) for row in fresh.value('source_selections'))


@pytest.mark.parametrize('mode',['sequential','gated','dependency'])
def test_normal_disjoint_field_saves_reuse_proofs_and_real_dependency_refuses(tmp_path,monkeypatch,mode):
    """Field-plus-register composition is not two disjoint field proofs."""
    import threading
    from tests.restore_workflow.fixture import real_server,fresh_server
    from tests.restore_workflow.run import Session
    from tests.restore_workflow.cases import clean_reopen_agreement,source,OperationRefusal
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
        native=scopes.window
        def gated(*args,**kwargs):
            calls.append(1)
            if mode!='sequential' and len(calls)==1:
                entered.set();assert release.wait(30),'native field gate watchdog'
            return native(*args,**kwargs)
        monkeypatch.setattr(scopes,'window',gated)
        def start(c,name,new,offset):
            row=c.call('inspect',source_offset=offset)
            return c.call('interpret',expected_revision=row['revision'],
                command_id='target.custom_struct_field.rename',context={'kind':'target'},
                parameters={'struct_name':name,'offset':2,'name':new},
                evidence={'reason':'Independent accepted scalar reader.','evidence_refs':[row['locator']['row_key']]})
        def complete(c,response):
            result=c.complete(response)
            job=c.call('state',job_id=response['job']['job_id'])['job']
            assert job['scope']=='closed_scalar_type_owners','unrelated field edit fell back to whole-owner reconciliation'
            assert job['discarded_work']==0 and job['retried_work']==0
            profiles.append(job['reconciliation']['ordinary_work'])
            assert profiles[-1]['decoded_instruction_visits']==2 and profiles[-1]['dependency_nodes_visited']==4
            return result
        first=start(client,'Pair','first_update',6)
        if mode=='sequential':
            complete(client,first)
            with fresh_server() as (fresh_origin,_):
                fresh=Session(fresh_origin,fixture)
                second=start(fresh,'Other','second_update',12)
                complete(fresh,second)
        else:
            try:
                assert entered.wait(15),'first edit never reached real native propagation'
                if mode=='dependency':
                    row=client.call('inspect',source_offset=6)
                    other=client.call('interpret',expected_revision=row['revision'],
                        command_id='target.code.register_seed.add',context={'kind':'target'},
                        parameters={'hunk':0,'addr':6,'register':'A0','struct_name':'Other'},
                        evidence={'reason':'Actual input of the pending Pair reader changes.','evidence_refs':[row['locator']['row_key']]})
                    client.complete(other)
                else:
                    complete(client,start(client,'Other','second_update',12))
            finally:release.set()
            if mode=='dependency':
                with pytest.raises(OperationRefusal,match='dependency_conflict'):client.complete(first)
                text=source(client)
                assert 'Other_extra(a0)' in text and 'Pair_first_update' not in text
                clean_reopen_agreement(client)
                return
            complete(client,first)
        assert len(profiles)==2
        # The sequential second save runs in a fresh server process; the local
        # monkeypatch counts only this process. Both real native work reports
        # above are required, with no discard/retry. Concurrent calls share it.
        assert len(calls)==(1 if mode=='sequential' else 2),'native work was recomputed in the gated process'
        text=source(client)
        assert 'Pair_first_update(a0)' in text and 'Other_second_update(a1)' in text
        final=open_current(fixture['root'],project_root=ROOT)
        assert all(final.manifest['groups'][key]==value for key,value in proof_cells.items()),'admitted proofs were refreshed'
        clean_reopen_agreement(client)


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
        def forbidden(*args,**kwargs):raise AssertionError('old no-incoming proof was reused')
        monkeypatch.setattr(scopes,'window',forbidden)
        changed=mutate(c,'target.custom_struct_field.rename',{'struct_name':'Pair','offset':2,'name':'new_second'})
        job=c.call('state')['job']
        assert job['scope']=='whole_accepted_cfg_reconciliation'
        assert 'incoming type context' in job['bounded_preflight_refusal']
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
        entered,release=threading.Event(),threading.Event();calls=[];native=scopes.window
        def gate(*args,**kwargs):
            calls.append(1)
            if len(calls)==1:entered.set();assert release.wait(30)
            return native(*args,**kwargs)
        monkeypatch.setattr(scopes,'window',gate)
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
