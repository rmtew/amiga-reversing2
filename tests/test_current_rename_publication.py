"""Normal rename publication read set; broad source closure stays explicit."""
import copy
from unittest.mock import patch
import pytest
from amiga_reversing.tools import definition_components as cc
from tests.restore_workflow.fixture import SOURCE,project_fixture,real_server,nominal_pair_metadata
from tests.restore_workflow.run import Session
from tests.restore_workflow.cases import mutate,undo,source,clean_reopen_agreement,OperationRefusal


@pytest.mark.parametrize('carried',[False,True],ids=['full-publication-control','carried-set'])
@pytest.mark.parametrize('code,types',[(0,0),(64,0),(0,16)])
def test_normal_rename_retains_prepared_authentication_set(tmp_path,code,types,carried,record_property):
    path=tmp_path/'rename.s';path.write_text(SOURCE.read_text()+'\n'+''.join(' moveq #0,d3\n rts\n' for _ in range(code)))
    fields={'seeded_code_entrypoints':[{'hunk':0,'addr':44+4*n,'name':'ordinary_'+str(n),
        'seed_origin':'manual_analysis','review_status':'seeded','citation':'Independent public routine.'} for n in range(code)]}
    if types:
        fields['custom_structs']=[{**copy.deepcopy(nominal_pair_metadata()['custom_structs'][0]),'name':'Unused'+str(n)} for n in range(types)]
    with project_fixture(source_path=path,metadata_fields=fields) as f,real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True)['revision'];original=source(c)
        full=[];old=cc.CurrentDefinitions.authenticate_objects
        def authenticate(self,*args,**kwargs):full.append(self.revision);return old(self,*args,**kwargs)
        prepare=cc.CurrentDefinitions.prepare_update
        def publication_control(self,document,**kwargs):
            if not carried:kwargs['objects']=None
            return prepare(self,document,**kwargs)
        with patch.object(cc.CurrentDefinitions,'authenticate_objects',authenticate),patch.object(cc.CurrentDefinitions,'prepare_update',publication_control):
            renamed=mutate(c,'label.rename',{'name':'record_values'},offset=28,row_kind='label')
        record_property('rename_publication',{'unrelated_code':code,'unrelated_types':types,'carried':carried,
            'full_inventory_authentications':len(full),'commit':renamed['commit_profile'],
            'ordinary_work':renamed['job']['reconciliation']['ordinary_work'],
            'durable_seconds':next(q['durable_seconds'] for q in reversed(c.requests) if q.get('command_id')=='label.rename')})
        assert 'record_values(pc)' in source(c)
        clean_reopen_agreement(c)
        assert len(full)==(1 if carried else 2),'full-inventory control must discriminate publication work'
        assert (renamed['commit_profile']['authenticated_consumed_objects'] is not None)==carried
        if carried and not code and not types:
            proof=c.call('verify',expected_revision=renamed['revision'])
            assert proof['exact'] and proof['framework_exact']
            record_property('independent_raw_byte_gate',{'receipt_id':proof['receipt_id'],'exact':proof['exact'],'framework_exact':proof['framework_exact']})
        undo(c,renamed['action']);assert c.call('state')['revision']==base and source(c)==original


def rename_request(c,name,revision):
    row=c.call('inspect',source_offset=28,row_kind='label')
    return {'command_id':'label.rename','context':row['commands']['context'],'parameters':{'name':name},
        'expected_revision':revision,'evidence':{'reason':'Public exact data symbol.','evidence_refs':[row['locator']['row_key']]}}


@pytest.mark.parametrize('damage',['consumed','written','metadata','unregistered'])
def test_normal_rename_refuses_changed_or_unregistered_components(damage):
    from pathlib import Path
    with project_fixture() as f,real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True)['revision'];body=rename_request(c,'record_values',base)
        commit=cc.ScopedComponentUpdate.commit;changed=[]
        def intervene(update):
            assert update.objects is not None and update.objects.consumed and update.objects.written
            group=(update.base.manifest['groups'] if damage=='consumed' else update.changes)['source_globals/labels']
            key='00000000:0000001c';descriptor=(update.base.manifest['groups'].index['source_globals/labels'] if damage=='metadata' else group['chunks'][key])
            if damage=='unregistered':
                rows=copy.deepcopy(update.base._chunk('source_globals/labels',descriptor))
                rows[0][1]['name']='unregistered_reference'
                token=cc._OBJECT_SCOPE.set(None)
                try:unknown=cc._put(update.base.store.root,rows)
                finally:cc._OBJECT_SCOPE.reset(token)
                update.changes['source_globals/labels']['chunks'][key]={**descriptor,**unknown}
            else:
                path=update.base.store.root/'objects'/(descriptor['sha256']+'.json')
                raw=path.read_bytes();mode=path.stat().st_mode & 0o777;changed.append((path,raw,mode))
                path.chmod(0o600);path.write_bytes(b'X'+raw[1:])
            return commit(update)
        try:
            with patch.object(cc.ScopedComponentUpdate,'commit',intervene),pytest.raises(OperationRefusal,match='identity|authentication|prepared write|changed'):
                c.complete(c.call('interpret',**body))
        finally:
            for path,raw,mode in changed:path.write_bytes(raw);path.chmod(mode)
        assert c.call('state')['revision']==base
        assert 'record_values:' not in source(c)


@pytest.mark.parametrize('conflict',[False,True])
def test_normal_rename_composes_comment_or_refuses_material_inverse(conflict):
    import threading
    from amiga_reversing.tools import definition_checkpoint as dc
    with project_fixture() as f,real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True)['revision'];original=source(c)
        prior=mutate(c,'label.rename',{'name':'prior_values'},offset=28,row_kind='label') if conflict else None
        parent=c.call('state')['revision'];body=rename_request(c,'record_values',parent)
        entered=threading.Event();released=threading.Event();native=dc.reconcile_artifact
        def gate(*a,**kw):
            entered.set();assert released.wait(15),'rename native gate watchdog';return native(*a,**kw)
        with patch.object(dc,'reconcile_artifact',gate):
            pending=c.call('interpret',**body)
            assert entered.wait(10)
            try:
                if conflict:
                    c.call('rollback',expected_revision=parent,action_id=prior['action']['action_id'])
                    assert c.call('state')['revision']==base
                else:
                    note=mutate(c,'comment.edit',{'text':'Independent rename note.'},offset=12)
                    assert 'Independent rename note.' in source(c)
            finally:released.set()
            if conflict:
                with pytest.raises(OperationRefusal,match='conflict|overlap|changed'):
                    c.complete(pending)
                assert c.call('state')['revision']==base and source(c)==original
                return
            renamed=c.complete(pending)
        assert 'record_values(pc)' in source(c) and 'Independent rename note.' in source(c)
        clean_reopen_agreement(c)
        with pytest.raises(OperationRefusal,match='stale'):
            c.call('interpret',**body)
        collision=rename_request(c,'fixture_entry',renamed['revision'])
        with pytest.raises(OperationRefusal,match='conflict|collision|duplicate|label'):
            c.complete(c.call('interpret',**collision))
        assert c.call('state')['revision']==renamed['revision']
        undo(c,renamed['action']);assert 'Independent rename note.' in source(c)
        undo(c,note['action']);assert c.call('state')['revision']==base and source(c)==original


def test_linked_view_rename_keeps_canonical_owner_overlay_and_fresh_export(tmp_path):
    import tempfile,shutil
    from pathlib import Path
    from tests.test_disk_set import fixture
    from tests.restore_workflow.fixture import ROOT,fresh_server
    from tests.test_definition_group_index import owner
    from amiga_reversing.disasm.source_package import validate_source_package
    from amiga_reversing.tools import definition_checkpoint as dc
    target=Path(tempfile.mkdtemp(prefix='restore_rename_link_',dir=ROOT/'targets'));target.rmdir()
    from amiga_reversing.disasm.target_metadata import TargetMetadata,target_metadata_json_payload
    metadata={**target_metadata_json_payload(TargetMetadata(target_type='raw_binary',entry_register_seeds=())), 'seeded_code_labels':[{'hunk':0,'addr':2,'name':'return_label','seed_origin':'manual_analysis',
        'review_status':'seeded','citation':'Public accepted return label.'}]}
    try:
        _,_,paths,_=fixture(tmp_path,project_root=ROOT,target_name=target.name,main_metadata=metadata)
        f={'root':target,'target':target.name};route={'media_paths':paths}
        with real_server() as origin:
            c=Session(origin,f);base=c.call('state',migrate_current_definitions=True,**route)['revision']
            old,project=owner(f,True,route);overlay=project.manifest['owners']['overlay']
            original=validate_source_package(c.call('export')['package'])
            row=c.call('inspect',member_id='return_view',source_offset=0,row_kind='label',**route)
            changed=c.complete(c.call('interpret',member_id='return_view',expected_revision=base,
                command_id='label.rename',context=row['commands']['context'],parameters={'name':'named_return'},
                evidence={'reason':'Exact linked return source boundary.','evidence_refs':[row['locator']['row_key']]},**route))
            assert changed['commit_profile']['authenticated_consumed_objects'] is not None
            assert c.call('inspect',member_id='main',source_offset=2,row_kind='label',**route)['canonical_owner']=='main'
            current,project=owner(f,True,route);assert project.manifest['owners']['overlay']==overlay
            document=current.document()
            clean,artifact,_=dc.migrate(current.original,document['policy'],member=document['member'],
                source_revision='linked-rename-reference',load_address=0x1000,entry_address=0x1000,capture_source_definitions=True)
            artifact.close()
            assert all(document[k]==clean[k] for k in ('source_globals','source_selections','source_presentation'))
            files=validate_source_package(c.call('export')['package'])
            assert set(files)==set(original)
            main=next(name for name in files if name.endswith('/main.s') or name=='main.s')
            assert b'named_return' in files[main]
            assert all(files[k]==v for k,v in original.items() if k!=main)
            with pytest.raises(OperationRefusal,match='owner|input|backend|binding'):
                c.call('rollback',member_id='overlay',expected_revision=changed['revision'],action_id=changed['action']['action_id'],**route)
            with fresh_server() as (other,work):
                fresh=Session(other,f)
                assert validate_source_package(fresh.call('export')['package'])==files
            assert not any(work.values())
            c.call('rollback',member_id='return_view',expected_revision=changed['revision'],action_id=changed['action']['action_id'],**route)
            assert c.call('state',**route)['revision']==base
            assert validate_source_package(c.call('export')['package'])==original
    finally:shutil.rmtree(target)


def test_prepared_full_source_read_set_cannot_outlive_resource_guard():
    from amiga_reversing.tools import definition_resources as resources
    from tests.test_definition_group_index import owner
    with project_fixture() as f,real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True)['revision'];current,_=owner(f,False,{})
        document=current.document()
        with cc.object_access(current.store.root) as objects,pytest.raises(ValueError,match='resource scope'):
            current.prepare_update(document,objects=objects)
        with resources.operation(),cc.object_access(current.store.root) as objects:
            prepared=current.prepare_update(current.document(),objects=objects)
        with resources.operation(),pytest.raises(ValueError,match='resource scope ended'):
            prepared.commit()
        assert current.store.resolve_head()==base


@pytest.mark.parametrize('unrelated_code',[0,64])
def test_existing_reference_absence_cannot_certify_a_bounded_presentation_rename(tmp_path,unrelated_code,record_property):
    """Executable prerequisite, not permission for a name-only fast writer."""
    text=' SECTION code,code\n ORG $1000\n lea values(pc),a0\n lea values(pc),a1\n rts\nvalues:\n dc.w 1\n'
    text+=''.join(' moveq #0,d3\n rts\n' for _ in range(unrelated_code))
    path=tmp_path/'name_cone.s';path.write_text(text)
    fields={'seeded_code_labels':[{'hunk':0,'addr':0,'name':'taken','seed_origin':'manual_analysis',
        'review_status':'seeded','citation':'Unreferenced but occupied global name.'}],
        'seeded_code_entrypoints':[{'hunk':0,'addr':12+4*n,'name':'independent_'+str(n),
        'seed_origin':'manual_analysis','review_status':'seeded','citation':'Unrelated ordinary root.'} for n in range(unrelated_code)]}
    with project_fixture(source_path=path,metadata_fields=fields) as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True)
        initial=mutate(c,'label.rename',{'name':'values_old'},offset=10,row_kind='label')
        base=initial['revision'];before=source(c)
        yielded={};iterate=cc.CurrentDefinitions._iter_rows
        def observed(self,name):
            for row in iterate(self,name):
                yielded[name]=yielded.get(name,0)+1;yield row
        with patch.object(cc.CurrentDefinitions,'_iter_rows',observed):
            first=c.call('query',kind='references',source_offset=10,direction='incoming',limit=1)
        assert first['total']==2 and len(first['items'])==1 and first['next_cursor']
        assert yielded['source_selections']>=3+2*unrelated_code
        second=c.call('query',kind='references',source_offset=10,direction='incoming',limit=1,cursor=first['next_cursor'])
        assert {first['items'][0]['source_offset'],second['items'][0]['source_offset']}=={0,4}
        # Zero reference hits do not prove namespace absence. The normal
        # native/reducer route must still refuse the actually occupied name.
        assert c.call('query',kind='references',symbol='taken')['total']==0
        assert c.call('inspect',source_offset=0,row_kind='label')
        with pytest.raises(OperationRefusal,match='conflict|collision|duplicate|label'):
            mutate(c,'label.rename',{'name':'taken'},offset=10,row_kind='label')
        assert c.call('state')['revision']==base and source(c)==before
        changed=mutate(c,'label.rename',{'name':'values_new'},offset=10,row_kind='label')
        actual=c.call('query',kind='source_diff',base_revision=base,revision=changed['revision'])
        assert [r['source_offset'] for r in actual['operands']]==[0,4]
        missed=copy.deepcopy(actual);missed['operands']=missed['operands'][:1]
        with pytest.raises(AssertionError):assert [r['source_offset'] for r in missed['operands']]==[0,4]
        assert source(c).count('values_new(pc)')==2
        clean_reopen_agreement(c)
        work=changed['job']['reconciliation']['ordinary_work']
        assert work['whole_owner_document_materialized'] is True
        record_property('name_cone_prerequisite',{'unrelated_code':unrelated_code,'reference_query_rows':yielded,
            'partial_page_misses_real_consumer':True,'zero_refs_does_not_prove_name_absent':True,
            'presentation_change_matches_clean_source':True,'fast_scope':'not_certified','fallback_work':work})
        undo(c,changed['action']);assert c.call('state')['revision']==base and source(c)==before
        undo(c,initial['action'])


def test_target_label_identity_does_not_cover_new_or_retracted_consumers(tmp_path,record_property):
    """Code admission changes the consumer cone without changing its target cell."""
    from tests.restore_workflow.scope import measured,set_phase
    from amiga_reversing.disasm import restoration_current as normal
    from tests.restore_workflow.fixture import ROOT

    text=' SECTION code,code\n ORG $1000\n lea values(pc),a0\n rts\nvalues:\n dc.w 1\nunclassified_reader:\n lea values(pc),a1\n rts\n'
    path=tmp_path/'consumer_lifecycle.s';path.write_text(text)
    with project_fixture(source_path=path) as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True)
        named=mutate(c,'label.rename',{'name':'values_old'},offset=6,row_kind='label')
        base=named['revision'];baseline=source(c)
        def observed():
            current=normal.open_current(f['root'],project_root=ROOT)
            descriptor=current.manifest['groups']['source_globals/labels']['chunks']['00000000:00000006']
            refs=c.call('query',kind='references',source_offset=6,direction='incoming',limit=100)
            return descriptor,[r['source_offset'] for r in refs['items']],current
        before,refs,_=observed();assert refs==[0]
        set_phase('admit_consumer')
        with measured() as work:
            admitted=mutate(c,'target.code.seed',{'hunk':0,'addr':8,'name':'new_reader'})
        after,refs,current=observed()
        assert refs==[0,8]
        assert after==before,'counterexample no longer has an unchanged target label cell'
        clean_reopen_agreement(c)
        changed=mutate(c,'label.rename',{'name':'values_new'},offset=6,row_kind='label')
        delta=c.call('query',kind='source_diff',base_revision=admitted['revision'],revision=changed['revision'])
        assert [r['source_offset'] for r in delta['operands']]==[0,8]
        assert source(c).count('values_new(pc)')==2
        clean_reopen_agreement(c)
        undo(c,changed['action'])
        removed=mutate(c,'target.seed.remove',{'seed_id':admitted['action']['seed']['seed_id']})
        final,refs,_=observed()
        assert refs==[0] and final==before
        clean_reopen_agreement(c)
        undo(c,removed['action']);undo(c,admitted['action'])
        assert c.ready()['revision']==base and source(c)==baseline
        record_property('consumer_membership_boundary',{'target_label_identity_unchanged':True,
            'consumer_sets':[[0],[0,8],[0]],'normal_rename_updates_new_consumer':True,
            'clean_analysis_and_inverse':True,'safe_fallback_work':admitted['job']['reconciliation']['ordinary_work'],
            'actual_admission_work':{p:{k:v for k,v in row.items() if isinstance(v,(int,float))}
                                     for p,row in work.items() if p!='__coverage__'}})


def test_pending_rename_refuses_concurrent_namespace_occupation():
    """An absent destination name is a dependency even with no references."""
    import threading
    from amiga_reversing.tools import definition_checkpoint as dc
    from amiga_reversing.disasm import restoration_current as normal
    from tests.restore_workflow.fixture import ROOT

    with project_fixture() as f,real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True)['revision']
        def target_cell():
            current=normal.open_current(f['root'],project_root=ROOT)
            return current.manifest['groups']['source_globals/labels']['chunks']['00000000:0000001c']
        before=target_cell()
        entered,released=threading.Event(),threading.Event();native=dc.reconcile_artifact
        def gate(*a,**kw):
            if not entered.is_set():
                entered.set();assert released.wait(30),'rename gate watchdog'
            return native(*a,**kw)
        with patch.object(dc,'reconcile_artifact',gate):
            pending=c.call('interpret',**rename_request(c,'reserved_destination',base))
            assert entered.wait(15)
            try:
                foreground=mutate(c,'target.equate.add',{'name':'reserved_destination','value':17})
                assert target_cell()==before
                assert c.call('query',kind='references',symbol='reserved_destination')['total']==0
            finally:released.set()
            with pytest.raises(OperationRefusal,match='conflict|collision|duplicate|changed'):
                c.complete(pending)
        assert c.ready()['revision']==foreground['revision']
        assert 'reserved_destination(pc)' not in source(c)
        clean_reopen_agreement(c)
        undo(c,foreground['action']);assert c.ready()['revision']==base
