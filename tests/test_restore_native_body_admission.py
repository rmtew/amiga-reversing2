"""Native-owned literal bodies do not imply nominal or import completeness."""
import pytest
from tests.restore_workflow.fixture import fixture_backend,real_server,project_fixture,accepted_owner,ROOT
from tests.restore_workflow.run import Session


def test_normal_name_only_and_extent_lifecycle_preserves_owned_source():
    from tests.restore_workflow.cases import data_definition_lifecycle
    with fixture_backend('append-first'),project_fixture() as f,real_server() as origin:
        client=Session(origin,f)
        client.call('state',migrate_current_definitions=True)
        assert data_definition_lifecycle(client)['exact_inverse']


def test_native_body_names_and_normal_asset_lifecycle(tmp_path):
    from tests.restore_workflow.families import source_assets
    from amiga_reversing.tools import source_definition_records as sr,definition_binding_program as binding
    text=tmp_path/'asset.s';text.write_text(' SECTION code,code\n ORG $1000\n rts\n dcb.b 512,$a5\n')
    fields={'seeded_entities':[{'hunk':0,'addr':2,'end':514,'name':'LiteralAsset','type':'data','subtype':'opaque_data','unit':'byte',
        'seed_origin':'manual_analysis','review_status':'seeded','citation':'Owned literal producer.'}]}
    with fixture_backend('append-first'),project_fixture(source_path=text,metadata_fields=fields) as f,real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True)['revision']
        with accepted_owner(f) as current:
            # Unknown nominal coverage is retained, not refreshed into a proof.
            assert current.value('append_coverage')['state']=='unknown'
            assert binding.state(current)['source_names']=='complete'
            doc=current.document();plan,(generation,program,keep)=binding.full_input(doc,current)
            row=next(r for r in generation['body_bindings']['rows'] if r['offset']==2)
            assert row['state']=='complete' and len(row['uses'])==1
            symbol=generation['symbols'][row['uses'][0]['symbol']]
            assert symbol['origin']==1 and symbol['offset']==2
            assert symbol['name']=='LiteralAsset'
        assert source_assets(c)['exact_inverse']


@pytest.mark.parametrize('damage',['missing','scope','symbol','target','body_payload','owner'])
def test_normal_admission_refuses_incomplete_native_body_contributor(tmp_path,monkeypatch,damage):
    from tests.restore_workflow.cases import OperationRefusal
    from amiga_reversing.tools import source_definition_records as sr
    original=sr.AcceptedProgramInput.capture
    def broken(self,*a,**kw):
        value=original(self,*a,**kw)
        if not value.get('body_units'):return value
        if damage=='missing':value.pop('body_bindings')
        elif damage=='scope':value['body_bindings']['rows'][0]['offset']+=1
        elif damage=='symbol':value['body_bindings']['rows'][0]['uses']=[]
        elif damage=='target':
            i=value['body_bindings']['rows'][0]['uses'][0]['symbol'];value['symbols'][i]['offset']+=1
        elif damage=='body_payload':value['body_units'][0]['selected_owner']['size']-=1
        else:value['body_scope']['end']-=1
        return value
    path=tmp_path/'literal.s';path.write_text(' SECTION code,code\n ORG $1000\n rts\n dc.b 1,2,3,4\n')
    fields={'seeded_entities':[{'type':'data','hunk':0,'addr':2,'end':6,'name':'Literal','unit':'byte','subtype':'opaque_data','seed_origin':'manual_analysis','review_status':'seeded','citation':'Native body import ownership.'}]}
    with fixture_backend('append-first'),project_fixture(source_path=path,metadata_fields=fields) as f,real_server() as origin:
        monkeypatch.setattr(sr.AcceptedProgramInput,'capture',broken)
        with pytest.raises(OperationRefusal,match='native|body|source'):
            Session(origin,f).call('state',migrate_current_definitions=True)
        assert not (f['root']/'.restore-current/HEAD').exists()


def test_native_unknown_body_import_remains_unknown_and_blocks_rename(tmp_path,monkeypatch):
    from tests.restore_workflow.cases import OperationRefusal
    from amiga_reversing.tools import source_definition_records as sr,definition_binding_program as bindings
    path=tmp_path/'literal.s';path.write_text(' SECTION code,code\n ORG $1000\n rts\n dc.b 1,2,3,4\n')
    fields={'seeded_entities':[{'type':'data','hunk':0,'addr':2,'end':6,'name':'Literal','unit':'byte','subtype':'opaque_data','seed_origin':'manual_analysis','review_status':'seeded','citation':'Native body import state.'}]}
    original=sr.AcceptedProgramInput.capture
    def unknown(self,*args,**kw):
        value=original(self,*args,**kw)
        for row in value.get('body_bindings',{}).get('rows',[]):row.update(state='unknown',uses=[])
        return value
    with fixture_backend('append-first'),project_fixture(source_path=path,metadata_fields=fields) as f,real_server() as origin:
        monkeypatch.setattr(sr.AcceptedProgramInput,'capture',unknown)
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True)['revision'];before=c.call('export')['source_text']
        with accepted_owner(f) as current:
            assert bindings.state(current)['source_names']=='unknown'
            # Exercise the real native classifier with an explicit typed,
            # unresolvable C-type import, independently of the injected state.
            from amiga_reversing.tools import definition_checkpoint as dc
            doc=current.document();dll=dc.cb._platform_file_dll(ROOT)
            program,keep=sr.prepare_program(dll,doc)
            program.globals.source_bodies.owners[0].c_type=b'ForeignType'
            program.globals.source_bodies.owners[0].c_type_len=11
            native=original(sr.AcceptedProgramInput({k:doc[k] for k in ('member','input','context','backend_sha256')},program.globals,program.instructions,program.instruction_count,keep),dll)
            assert native['body_bindings']['rows'][0]['state']=='unknown'

        row=c.call('inspect',source_offset=2,row_kind='label')
        with pytest.raises(OperationRefusal,match='unknown source-name'):
            c.complete(c.call('interpret',expected_revision=base,command_id='label.rename',parameters={'name':'Unsafe'},
                context=row['commands']['context'],evidence={'reason':'Unknown import must stay unknown.','evidence_refs':[row['locator']['row_key']]}))
        assert c.call('state')['revision']==base and c.call('export')['source_text']==before


@pytest.mark.parametrize('count',[0,64])
def test_body_rename_uses_only_owned_definition_and_preserves_exact_roots(tmp_path,monkeypatch,count,record_property):
    import json
    from amiga_reversing.tools import definition_checkpoint as dc,definition_append_current as ac,definition_append_store as store
    from tests.restore_workflow.cases import mutate
    from amiga_reversing.disasm.source_package import validate_source_package
    from tests.restore_workflow.scope import measured,set_phase
    path=tmp_path/'body.s';path.write_text(' SECTION code,code\n ORG $1000\n rts\n dcb.b 512,$a5\n'+' moveq #1,d0\n rts\n'*count)
    fields={'seeded_entities':[{'type':'data','hunk':0,'addr':2,'end':514,'name':'Literal','unit':'byte','subtype':'opaque_data','seed_origin':'manual_analysis','review_status':'seeded','citation':'Owned literal.'}],
        'seeded_code_entrypoints':[{'hunk':0,'addr':514+4*n,'name':'Other'+str(n),'seed_origin':'manual_analysis','review_status':'seeded','citation':'Unrelated code root.'} for n in range(count)]}
    with fixture_backend('append-first'),project_fixture(source_path=path,metadata_fields=fields) as f,real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True)['revision'];before=c.call('export',binary_assets=True)['package']
        value=store.AppendStore.value;seen=[]
        def bounded(s,key,*args,**kw):
            prefix='main\x1fr\x1faccepted_source_program\x1f'
            if key.startswith(prefix):
                offset=int(key[len(prefix):].split(':')[1],16);seen.append(offset)
                assert offset<514,'rename read unrelated source payload'
            return value(s,key,*args,**kw)
        def no_document(*a,**kw):raise AssertionError('rename hydrated/reanalysed whole owner')
        with monkeypatch.context() as patch,measured() as work:
            patch.setattr(ac.AppendCurrent,'document',no_document);patch.setattr(dc,'reconcile_artifact',no_document)
            patch.setattr(store.AppendStore,'value',bounded);set_phase('literal_rename')
            result=mutate(c,'label.rename',{'name':'RenamedLiteral'},offset=2,row_kind='label')
        assert result['job']['reconciliation']['native_analysis_runs']==0
        saved=c.call('export',binary_assets=True)['package']
        old,new=validate_source_package(before),validate_source_package(saved)
        assert any('RenamedLiteral' in k for k in new) and b'\xa5'*512 in new.values()
        assert c.call('export',revision=base,binary_assets=True)['package']==before
        c.call('rollback',expected_revision=result['revision'],action_id=result['action']['action_id'])
        assert c.call('state')['revision']==base and c.call('export',binary_assets=True)['package']==before
        record_property('body_rename_work',json.dumps({'unrelated_code':count,'read_offsets':seen,'work':work}))


@pytest.mark.parametrize('conflict',[False,True],ids=['note-composes','namespace-conflict'])
def test_body_name_revalidates_moved_root_and_cold_selective_inverse(tmp_path,monkeypatch,conflict):
    import threading
    from tests.restore_workflow.cases import mutate,OperationRefusal
    from tests.restore_workflow.fixture import fresh_server
    from amiga_reversing.tools.definition_append_current import AppendCurrent
    path=tmp_path/'literal.s';path.write_text(' SECTION code,code\n ORG $1000\n rts\n dcb.b 512,$a5\n')
    fields={'seeded_entities':[{'type':'data','hunk':0,'addr':2,'end':514,'name':'Literal','unit':'byte','subtype':'opaque_data','seed_origin':'manual_analysis','review_status':'seeded','citation':'Owned literal.'}]}
    with fixture_backend('append-first'),project_fixture(source_path=path,metadata_fields=fields) as f,real_server() as origin:
        c=Session(origin,f);other=Session(origin,f);base=c.call('state',migrate_current_definitions=True)['revision']
        before=c.call('export',binary_assets=True)['package'];row=c.call('inspect',source_offset=2,row_kind='label')
        entered,release=threading.Event(),threading.Event();publish=AppendCurrent.publish_batch
        def gate(current,batch,*a,**kw):
            if (batch.semantic or {}).get('binding_replacements') and batch.native_results[0].details['old']=='Literal':
                entered.set();assert release.wait(20)
            return publish(current,batch,*a,**kw)
        with monkeypatch.context() as patch:
            patch.setattr(AppendCurrent,'publish_batch',gate)
            pending=c.call('interpret',expected_revision=base,command_id='label.rename',context=row['commands']['context'],
                parameters={'name':'Wanted'},evidence={'reason':'Owned body import.','evidence_refs':[row['locator']['row_key']]})
            try:
                assert entered.wait(10)
                foreground=mutate(other,'label.rename' if conflict else 'comment.edit',
                    {'name':'Wanted'} if conflict else {'text':'Independent body note.'},offset=0,row_kind='label' if conflict else 'instruction')
                assert other.call('state')['revision']==foreground['revision'] and not release.is_set()
            finally:release.set()
            if conflict:
                with pytest.raises(OperationRefusal,match='conflict|binding input|occupied'):c.complete(pending)
                assert c.call('state')['revision']==foreground['revision']
            else:
                saved=c.complete(pending)
                assert saved['job']['discarded_work']==saved['job']['retried_work']==0
        assert c.call('export',revision=base,binary_assets=True)['package']==before
        with fresh_server() as (fresh_origin,work):
            fresh=Session(fresh_origin,f)
            if not conflict:
                fresh.call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'])
                assert fresh.call('state')['revision']==foreground['revision']
            fresh.call('rollback',expected_revision=foreground['revision'],action_id=foreground['action']['action_id'])
            assert fresh.call('state')['revision']==base and fresh.call('export',binary_assets=True)['package']==before
        assert not any(work.values())
