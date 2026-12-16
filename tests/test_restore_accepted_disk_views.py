"""One exact admitted input/owner contract through normal disk consumers."""
import json
import pytest
from tests.restore_workflow.run import run,Session
from tests.restore_workflow.fixture import fixture_backend,project_fixture,real_server
from tests.restore_workflow import publication

CASES=('disk_set_replacement','retained_member_input','disk_record_ranges','retained_frozen_build','frozen_verification_overlap')
@pytest.fixture(scope='module')
def report(tmp_path_factory):
    result=run(case_ids=set(CASES),implementation='append')
    path=tmp_path_factory.mktemp('disk-view-evidence')/'receipt.json'
    path.write_text(json.dumps(result,indent=2)+'\n')
    assert result['inputs_stable'] and result['native_backend_identity_stable']
    return result,path

@pytest.mark.parametrize('case_id',CASES)
def test_normal_disk_contract(report,case_id,record_property):
    value,path=report;row=next(r for r in value['cases'] if r['id']==case_id)
    record_property('disk_case',json.dumps(row));record_property('receipt',str(path))
    assert row['correctness']=='pass',row.get('reason')

class SealedSession(Session):
    def call(self,operation,**parameters):
        value=super().call(operation,**parameters)
        if operation=='state' and parameters.get('migrate_current_definitions') and value.get('owners'):
            return super().call('state',expected_revision=value['revision'],input_authority='sealed_media_tool_v1')
        return value

def test_explicit_sealed_frozen_build_uses_same_normal_contract(record_property):
    with fixture_backend('append-first'),project_fixture() as fixture,real_server() as origin:
        evidence=publication.frozen_build(SealedSession(origin,fixture))
        assert evidence['stale_proof_refused_matching_accepted'] and evidence['frozen_overlap']
        record_property('sealed_frozen_build',json.dumps(evidence))

def test_selected_member_reads_never_reconstruct_or_visit_unrelated_plan(tmp_path,monkeypatch):
    from tests.restore_workflow.persistent_session import fixture_case
    from tests.restore_workflow.fixture import accepted_owner
    from amiga_reversing.tools.definition_accepted_inputs import AcceptedInputs,Records
    from amiga_reversing.disasm.disk_set import DiskSet
    with fixture_backend('append-first'),fixture_case(tmp_path,True,extra_owners=64) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);c.call('state',migrate_current_definitions=True,**route)
        with accepted_owner({**fixture,'media_paths':route['media_paths']},member_id='main') as current:
            data=current.raw
        path=tmp_path/'member-only.bin';path.write_bytes(data)
        get=Records.__getitem__
        def selected(plan,name):
            assert not name.startswith('extra_'),'selected read visited an unrelated admitted member'
            return get(plan,name)
        def no_full(*a,**kw):raise AssertionError('ordinary selected read reconstructed a full input plan')
        with monkeypatch.context() as patch:
            patch.setattr(AcceptedInputs,'input_definitions',no_full);patch.setattr(DiskSet,'load',no_full)
            patch.setattr(Records,'__getitem__',selected)
            row=c.call('inspect',member_id='return_view',source_offset=0,media_paths=route['media_paths'])
            assert row['canonical_owner']=='main' and row['owner_source_offset']==4
            assert c.call('query',member_id='return_view',kind='instructions',limit=1,media_paths=route['media_paths'])['items']
            private=c.call('inspect',member_id='return_view',source_offset=0,input_mode='member',member_paths={'main':str(path)})
            assert private['instructions']==row['instructions']

def test_normal_review_refuses_incomplete_or_foreign_all_member_proof(tmp_path,record_property):
    import copy,shutil,tempfile
    from pathlib import Path
    from tests.test_disk_set import fixture as disk_fixture
    from tests.restore_workflow.fixture import ROOT,disk_session_fixture
    from tests.restore_workflow.atomic_reviews import disk_note
    from tests.restore_workflow.cases import OperationRefusal
    from amiga_reversing.disasm import restoration_verification as verification
    root=Path(tempfile.mkdtemp(prefix='restore_proof_closure_',dir=ROOT/'targets'));root.rmdir()
    results=[]
    with fixture_backend('append-first'),real_server() as origin:
        try:
            _,root,paths,_=disk_fixture(tmp_path,project_root=ROOT,target_name=root.name)
            c=Session(origin,disk_session_fixture(root,paths));c.call('state',migrate_current_definitions=True)
            edit=disk_note(c,'main',0,'Exact proof participant control.');head=c.ready()['revision']
            proof=c.call('verify',expected_revision=head)
            args=dict(expected_revision=head,member_id='main',action_id=edit['action']['action_id'],decision='accept',reason='Complete proof control.')
            assert c.call('review',verification_id=proof['receipt_id'],**args)['decision']['action']=='accept_fact'
            for damage in ('coverage','member','media','alias','placement','alias_offset'):
                bad=copy.deepcopy(proof);bad.pop('receipt_id',None)
                if damage=='coverage':bad['coverage']['independent_redecode']=False
                elif damage=='member':bad['members'].pop('palette')
                elif damage=='media':bad['media']['custom']['whole_file_exact']=False
                elif damage=='alias':bad['members']['return_view']['owner']='overlay'
                elif damage=='placement':bad['coverage']['direct_placements'].pop()
                else:bad['coverage']['embedded_placements'][0]['owner_source_offset']+=1
                evidence=verification._persist(root.name,bad,project_root=ROOT)
                with pytest.raises(OperationRefusal,match='incomplete_verification'):
                    c.call('review',verification_id=evidence['receipt_id'],**args)
                results.append(damage)
            assert c.ready()['revision']==head
            record_property('all_member_proof_refusals',json.dumps({'refused':results,'matching_actual_native_vasm_proof':proof,'head_unchanged':True}))
        finally:shutil.rmtree(root,ignore_errors=True)


@pytest.mark.parametrize('disk',[False,True],ids=['raw','disk'])
def test_append_data_owner_owned_lifecycle(tmp_path,monkeypatch,disk,record_property):
    # Exercise the retained shared producer contract through the append writer,
    # including actual malformed captures and an off-lock concurrent note.
    from tests.test_restore_data_only_contributions import test_data_only_owned_replacement_propagates_and_preserves_foreground
    with fixture_backend('append-first'):
        test_data_only_owned_replacement_propagates_and_preserves_foreground(
            tmp_path,monkeypatch,disk,record_property)

@pytest.mark.parametrize('extra_owners',[0,64])
@pytest.mark.parametrize('conflict',[False,True],ids=['independent-owner','same-owner-conflict'])
def test_data_owner_batch_has_canonical_subject_and_atomic_overlap(tmp_path,monkeypatch,extra_owners,conflict,record_property):
    import shutil,tempfile,threading
    from pathlib import Path
    from tests.test_disk_set import fixture as disk_fixture
    from tests.restore_workflow.fixture import ROOT,disk_session_fixture,accepted_owner,fresh_server
    from tests.restore_workflow.cases import OperationRefusal
    from amiga_reversing.tools import definition_checkpoint as dc
    from amiga_reversing.tools.definition_accepted_project import AcceptedProject
    from amiga_reversing.disasm import authored_subjects
    root=Path(tempfile.mkdtemp(prefix='restore_data_participant_',dir=ROOT/'targets'));root.rmdir()
    try:
        _,root,paths,_=disk_fixture(tmp_path,project_root=ROOT,target_name=root.name,extra_owners=extra_owners,extra_links=1)
        fixture=disk_session_fixture(root,paths,member_id='palette')
        with fixture_backend('append-first'),real_server() as origin:
            c=Session(origin,fixture);other=Session(origin,fixture)
            base=c.call('state',migrate_current_definitions=True)['revision'];before=c.call('export')['package']
            row=c.call('inspect',member_id='palette',source_offset=0,row_kind='data')
            def entry(command,parameters):return {'command_id':command,'parameters':parameters,
                'context':row['target_context'],'evidence':{'reason':'Actual canonical data producer.', 'evidence_refs':[row['locator']['row_key']]}}
            definition=entry('target.custom_struct.add',{'name':'PalettePair','size':4,'fields':[
                {'name':'second','type':'WORD','offset':2,'size':2}]})
            layout=entry('target.data_block.layout.create',{'layout_id':'cells','hunk':0,'source_start':0,'source_end':4,'name':'cells','default_unit':'word'})
            binding=entry('target.data_block.element.set',{'layout_id':'cells','offset':0,'width':4,'kind':'array',
                'array_count':1,'array_stride':4,'binding_kind':'custom_struct','type_id':'PalettePair'})
            entered,release=threading.Event(),threading.Event();native=dc.reconcile_artifact;calls=[]
            def gate(document,*args,**kw):
                result=native(document,*args,**kw)
                if document['member']=='palette' and not entered.is_set():
                    calls.append(document['member']);entered.set();assert release.wait(30)
                return result
            opened=[];open_owner=AcceptedProject.open_owner
            def selected(project,owner,*args,**kw):
                assert not owner.startswith('extra_'),'save traversed unrelated owner payload'
                opened.append(owner);return open_owner(project,owner,*args,**kw)
            with monkeypatch.context() as patch:
                patch.setattr(dc,'reconcile_artifact',gate);patch.setattr(AcceptedProject,'open_owner',selected)
                pending=c.call('interpret_batch',member_id='palette',expected_revision=base,entries=[definition,layout,binding])
                try:
                    assert entered.wait(15),c.call('state',state_scope='job',job_id=pending['job']['job_id'])
                    # A same-spelling definition in an independent owner is a
                    # real semantic save, not a note-only concurrency surrogate.
                    owner='palette' if conflict else 'main'
                    current=other.call('inspect',member_id=owner,source_offset=0,**({'row_kind':'data'} if conflict else {}))
                    foreground=other.complete(other.call('interpret',member_id=owner,expected_revision=current['revision'],
                        command_id=definition['command_id'],parameters=definition['parameters'],context=current['target_context'],
                        evidence={'reason':'Independent canonical declaration.',
                            'evidence_refs':[current['locator']['row_key']]}),member_id=owner)
                    assert c.call('state')['revision']==foreground['revision'] and not release.is_set()
                finally:release.set()
                if conflict:
                    with pytest.raises(OperationRefusal,match='conflict|changed|exists'):
                        c.complete(pending,member_id='palette')
                    assert c.call('state')['revision']==foreground['revision']
                else:
                    saved=c.complete(pending,member_id='palette')
                    assert saved['job']['discarded_work']==saved['job']['retried_work']==0
            assert calls==['palette']
            subjects={}
            for owner in ('palette','main') if not conflict else ('palette',):
                with accepted_owner(fixture,member_id=owner) as accepted:
                    policy=accepted.document()['policy'];item=next(x for x in policy['custom_structs'] if x['name']=='PalettePair')
                    subjects[owner]=item[authored_subjects.SUBJECT]
            if not conflict:assert subjects['palette']!=subjects['main']
            with fresh_server() as (fresh_origin,work):
                fresh=Session(fresh_origin,fixture)
                if not conflict:
                    fresh.call('rollback',member_id='palette',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'])
                    assert fresh.call('state')['revision']==foreground['revision']
                fresh.call('rollback',member_id='palette' if conflict else 'main',expected_revision=foreground['revision'],action_id=foreground['action']['action_id'])
                assert fresh.call('state')['revision']==base and fresh.call('export')['package']==before
            assert not any(work.values())
            record_property('canonical_data_overlap',json.dumps({'unrelated_owners':extra_owners,'conflict':conflict,
                'opened_owners':sorted(set(opened)),'subjects':subjects,'exact_cold_inverse':True}))
    finally:shutil.rmtree(root,ignore_errors=True)
