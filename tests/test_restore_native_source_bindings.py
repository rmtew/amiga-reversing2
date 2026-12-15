"""Normal import/qualified binding ownership, with no inferred empty domain."""
import json
from pathlib import Path
import pytest
from tests.restore_workflow.fixture import fixture_backend,project_fixture,real_server,fresh_server,accepted_owner
from tests.restore_workflow.run import Session
from tests.restore_workflow.cases import mutate,OperationRefusal,clean_reopen_agreement
from tests.restore_workflow.local_scope_plans import ASM,FIELDS,request


@pytest.mark.parametrize('disk,count',[(False,0),(False,64),(True,0),(True,64)])
def test_normal_local_plan_apply_cold_inverse(tmp_path,monkeypatch,record_property,disk,count):
    import contextlib,copy,shutil,tempfile
    from tests.restore_workflow.fixture import ROOT,disk_session_fixture
    from amiga_reversing.tools.definition_append_current import AppendCurrent
    from amiga_reversing.tools import definition_checkpoint as dc,definition_append_store as store,definition_owned_program as owned
    from tests.restore_workflow.scope import measured,set_phase
    from tests.restore_workflow.index_budget import violations
    text=ASM+' moveq #0,d3\n rts\n'*count
    fields=copy.deepcopy(FIELDS)
    fields['seeded_code_entrypoints'] += [dict(hunk=0,addr=16+4*n,name='Unrelated_'+str(n),seed_origin='manual_analysis',review_status='seeded',citation='Independent admitted code.') for n in range(count)]
    path=tmp_path/'locals.s';path.write_text(text)
    with fixture_backend('append-first'),contextlib.ExitStack() as stack:
        if disk:
            from tests.test_disk_set import fixture as disk_fixture
            from amiga_reversing.disasm import c_backend as cb
            from amiga_reversing.disasm.target_metadata import TargetMetadata,target_metadata_json_payload
            raw,_=cb.assemble_platform_source_text_with_c_backend('amiga-raw',text,project_root=ROOT)
            root=Path(tempfile.mkdtemp(prefix='restore_local_binding_',dir=ROOT/'targets'));root.rmdir()
            _,root,paths,_=disk_fixture(tmp_path,project_root=ROOT,target_name=root.name,main_data=raw,main_text=text,return_offset=6,
                main_metadata={**target_metadata_json_payload(TargetMetadata(target_type='raw_binary',entry_register_seeds=())),**fields})
            stack.callback(shutil.rmtree,root,ignore_errors=True);f=disk_session_fixture(root,paths)
        else:f=stack.enter_context(project_fixture(source_path=path,metadata_fields=fields))
        origin=stack.enter_context(real_server());c=Session(origin,f)
        base=c.call('state',migrate_current_definitions=True)['revision'];before=c.call('export')['source_text'] if not disk else c.call('export')['package']
        args=request(c,base,name='Original',owner='main' if disk else None);plan=c.call('plan_local_scopes',**args)
        assert len(plan['entries'])==1 and plan['entries'][0]['parameters']=={'name':'.done','scope':'local','owner_offset':0}
        def forbidden(*a,**kw):raise AssertionError('local edit hydrated or reanalysed owner')
        with monkeypatch.context() as patch:
            patch.setattr(AppendCurrent,'document',forbidden);patch.setattr(dc,'reconcile_artifact',forbidden)
            saved=c.complete(c.call('interpret_batch',expected_revision=base,entries=plan['entries']))
        assert saved['job']['reconciliation']['native_analysis_runs']==0
        value=store.AppendStore.value;seen=[];prefix=('main' if disk else f['target'])+'\x1fr\x1f'+owned.GROUP+'\x1f'
        def bounded(current,key,*a,**kw):
            if key.startswith(prefix):
                at=int(key[len(prefix):].split(':')[1],16);seen.append(at)
                assert at<16,'local operation read unrelated source payload'
            return value(current,key,*a,**kw)
        def no_families(current,name,*a,**kw):
            if name in ('policy/seeded_code_labels','policy/seeded_entities','source_globals/labels','source_globals/declarations'):raise AssertionError('local operation loaded whole family '+name)
            return original_value(current,name,*a,**kw)
        original_value=AppendCurrent.value
        with measured(read_sets=True,allocation_counts=True,separate_jobs=True) as work,monkeypatch.context() as patch:
            patch.setattr(AppendCurrent,'document',forbidden);patch.setattr(dc,'reconcile_artifact',forbidden)
            patch.setattr(store.AppendStore,'value',bounded);patch.setattr(AppendCurrent,'value',no_families);set_phase('local_rename')
            changed=mutate(c,'label.rename',{'name':'.finished','scope':'local','owner_offset':0},offset=6,row_kind='label')
            inspected=c.call('inspect',source_offset=2,expected_revision=changed['revision'],include_outgoing_references=True)
            assert '.finished' in json.dumps(inspected)
        assert not violations(work),violations(work)
        assert changed['job']['reconciliation']['native_analysis_runs']==0
        assert c.call('query',kind='references',source_offset=6)['items']
        assert (c.call('export',revision=base)['source_text'] if not disk else c.call('export',revision=base)['package'])==before
        from tests.test_restore_binding_program import full_oracle
        full_oracle(f,{'member_id':'main','media_paths':paths} if disk else {})
        proof=c.call('verify',expected_revision=changed['revision']);assert proof['exact']
        if disk:
            assert proof['coverage']['complete'] and proof['coverage']['independent_redecode']
            assert all(proof['members'][n]['native_exact'] and proof['members'][n]['vasm_exact'] for n in ('main','overlay','palette'))
            assert proof['members']['return_view']['kind']=='assembled_owner_slice'
            assert proof['members']['return_view']['owner']=='main' and proof['members']['return_view']['offset']==6
            assert all(m['whole_file_exact'] for m in proof['media'].values())
        else:assert proof['framework_exact']
        current=c.call('export')
        with fresh_server() as (new_origin,counts):
            fresh=Session(new_origin,f);reopened=fresh.call('export')
            assert reopened['revision']==current['revision']
            assert (reopened['package'] if disk else reopened['source_text'])==(current['package'] if disk else current['source_text'])
            fresh.call('rollback',expected_revision=changed['revision'],action_id=changed['action']['action_id'])
            fresh.call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'])
            assert fresh.call('state')['revision']==base
            assert (fresh.call('export')['source_text'] if not disk else fresh.call('export')['package'])==before
        assert not any(counts.values())
        record_property('local_applied',json.dumps({'disk':disk,'unrelated_code':count,'source_offsets_read':seen,'exact_inverse':True,'native_runs':0,'work':work}))


@pytest.mark.parametrize('damage',['omitted','duplicate','same_address_role','unknown'])
def test_normal_native_scope_contribution_refuses_false_owner(tmp_path,monkeypatch,damage):
    from amiga_reversing.tools import source_definition_records as sr
    path=tmp_path/'locals.s';path.write_text(ASM)
    capture=sr.AcceptedProgramInput.capture
    def broken(self,*a,**kw):
        result=capture(self,*a,**kw);rows=result['source_bindings']['rows']
        if damage=='omitted':rows.pop()
        elif damage=='duplicate':rows.append(dict(rows[0]))
        elif damage=='unknown':rows[0]['kind']='unknown'
        else:
            rows[0]['owner_symbol']=next(i for i,s in enumerate(result['symbols']) if s['name']=='abs_0_00001000')
        return result
    with fixture_backend('append-first'),project_fixture(source_path=path,metadata_fields=FIELDS) as f,real_server() as origin:
        monkeypatch.setattr(sr.AcceptedProgramInput,'capture',broken)
        with pytest.raises(OperationRefusal,match='binding|owner|contribution'):
            Session(origin,f).call('state',migrate_current_definitions=True)
        assert not (f['root']/'.restore-current/HEAD').exists()


@pytest.mark.parametrize('missing',[False,True],ids=['ambiguous','unresolved'])
def test_normal_native_scope_refuses_ambiguous_or_missing_owner(tmp_path,missing):
    import copy
    path=tmp_path/'locals.s';path.write_text(ASM)
    fields=copy.deepcopy(FIELDS)
    if missing:fields['seeded_code_labels'][0]['name']='Different'
    else:fields['seeded_code_labels'].append({**fields['seeded_code_labels'][0],'addr':12})
    with fixture_backend('append-first'),project_fixture(source_path=path,metadata_fields=fields) as f,real_server() as origin:
        with pytest.raises(OperationRefusal):Session(origin,f).call('state',migrate_current_definitions=True)
        assert not (f['root']/'.restore-current/HEAD').exists()


@pytest.mark.parametrize('damage',['missing','same_size','during_save'])
def test_normal_include_identity_is_current_and_frozen_input(tmp_path,monkeypatch,damage):
    from amiga_reversing.disasm import c_backend as cb
    from amiga_reversing.tools.definition_append_current import AppendCurrent
    from tests.restore_workflow.fixture import ROOT
    from tests.restore_workflow.asset_pointer_selections import ASM as DATA_ASM
    root=tmp_path/'sdk';target=root/'hardware/custom.i';target.parent.mkdir(parents=True)
    original=(ROOT/'ext/amiga_includes/ndk_2.0/include/hardware/custom.i').read_bytes();target.write_bytes(original)
    path=tmp_path/'copper.s';path.write_text(DATA_ASM)
    fields={'seeded_entities':[dict(type='data',hunk=0,addr=a,end=b,unit='word' if a==14 else 'byte',subtype='copper_list' if a==14 else 'raw',name=n,seed_origin='manual_analysis',review_status='seeded',citation='Exact public Copper storage.') for a,b,n in ((14,30,'Payload'),(30,42,'PointerCells'),(42,46,'Neighbour'))]}
    monkeypatch.setattr(cb,'_platform_include_dir_for_listing',lambda *a:root)
    with fixture_backend('append-first'),project_fixture(source_path=path,metadata_fields=fields) as f,real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True)['revision'];before=c.call('export')['source_text']
        with accepted_owner(f) as current:
            assert current.manifest['header']['source_imports']==[{'path':'hardware/custom.i','sha256':__import__('hashlib').sha256(original).hexdigest(),'size':len(original)}]
            from amiga_reversing.tools import definition_binding_program as bindings
            assert bindings.state(current)['source_names']=='unknown','include exports were inferred complete-empty'
        def change():target.write_bytes(bytes([original[0]^1])+original[1:])
        if damage=='during_save':
            publish=AppendCurrent.publish_batch
            def altered(current,*a,**kw):change();return publish(current,*a,**kw)
            with monkeypatch.context() as patch:
                patch.setattr(AppendCurrent,'publish_batch',altered)
                with pytest.raises(OperationRefusal,match='input.*changed|identity|bytes'):
                    mutate(c,'comment.edit',{'text':'Must refuse changed include.'},offset=0)
        else:
            if damage=='missing':target.unlink()
            else:change()
            with pytest.raises(OperationRefusal):c.call('inspect',source_offset=0)
        with fresh_server(include_root=root) as (new_origin,_):
            with pytest.raises(OperationRefusal):Session(new_origin,f).call('export',revision=base)
        target.write_bytes(original)
        assert c.call('state')['revision']==base and c.call('export')['source_text']==before


def test_local_binding_moved_root_conflict_and_scope_refusal(tmp_path,monkeypatch):
    import threading
    from amiga_reversing.tools.definition_append_current import AppendCurrent
    path=tmp_path/'scope.s';path.write_text(ASM)
    with fixture_backend('append-first'),project_fixture(source_path=path,metadata_fields=FIELDS) as f,real_server() as origin:
        c=Session(origin,f);other=Session(origin,f);base=c.call('state',migrate_current_definitions=True)['revision'];before=c.call('export')['source_text']
        for parameters in ({'name':'.finished','scope':'local','owner_offset':12},{'name':'.raw','scope':'local','owner_offset':0}):
            with pytest.raises(OperationRefusal):mutate(c,'label.rename',parameters,offset=6,row_kind='label')
            assert c.call('state')['revision']==base
        # Owner replacement touches its qualified children as one transaction;
        # no source-only success is permitted before that wider contract exists.
        with pytest.raises(OperationRefusal,match='joint source namespace'):
            mutate(c,'label.rename',{'name':'Restored'},offset=0,row_kind='label')
        assert c.call('state')['revision']==base
        row=c.call('inspect',source_offset=6,row_kind='label');entered,release=threading.Event(),threading.Event();publish=AppendCurrent.publish_batch
        def gate(current,batch,*a,**kw):
            if (batch.semantic or {}).get('binding_replacements'):
                entered.set();assert release.wait(30)
            return publish(current,batch,*a,**kw)
        with monkeypatch.context() as patch:
            patch.setattr(AppendCurrent,'publish_batch',gate)
            pending=c.call('interpret',expected_revision=base,command_id='label.rename',context=row['commands']['context'],
                parameters={'name':'.finished','scope':'local','owner_offset':0},evidence={'reason':'Native exact owner import.','evidence_refs':[row['locator']['row_key']]})
            try:
                assert entered.wait(10)
                note=mutate(other,'comment.edit',{'text':'Independent scope note.'},offset=12)
                assert other.call('state')['revision']==note['revision'] and not release.is_set()
            finally:release.set()
            saved=c.complete(pending)
        assert saved['job']['discarded_work']==saved['job']['retried_work']==0
        assert '.finished' in c.call('export')['source_text'] and 'Independent scope note.' in c.call('export')['source_text']
        with pytest.raises(OperationRefusal,match='stale_revision'):
            c.call('interpret',expected_revision=base,command_id='label.rename',context=row['commands']['context'],parameters={'name':'.lost','scope':'local','owner_offset':0},evidence={'reason':'Stale subject must refuse.','evidence_refs':[row['locator']['row_key']]})
        assert c.call('export',revision=base)['source_text']==before
        with fresh_server() as (new_origin,_):
            fresh=Session(new_origin,f)
            fresh.call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'])
            assert fresh.call('state')['revision']==note['revision']
            fresh.call('rollback',expected_revision=note['revision'],action_id=note['action']['action_id'])
            assert fresh.call('state')['revision']==base and fresh.call('export')['source_text']==before


def test_native_include_only_program_keeps_export_namespace_unknown(tmp_path):
    from amiga_reversing.tools import definition_binding_program as bindings
    path=tmp_path/'plain.s';path.write_text(' SECTION code,code\n ORG $1000\n rts\n')
    with fixture_backend('append-first'),project_fixture(source_path=path) as f,real_server() as origin:
        Session(origin,f).call('state',migrate_current_definitions=True)
        with accepted_owner(f) as current:
            document=current.document()
            plain,_=bindings.full_input(document,current);assert plain.global_names_complete
            document['source_globals']['declarations'].append({'kind':4,'name':'hardware/custom.i'})
            imported,_=bindings.full_input(document,current)
            assert imported.include_paths==['hardware/custom.i']
            assert bindings.source_imports(imported)
            assert not imported.global_names_complete,'file availability is not complete exported-name coverage'


def test_intact_sdk_save_and_current_frozen_reads_account_dependency(tmp_path,record_property):
    from tests.restore_workflow.asset_pointer_selections import ASM as DATA_ASM
    from tests.restore_workflow.scope import measured,set_phase
    path=tmp_path/'sdk.s';path.write_text(DATA_ASM)
    fields={'seeded_entities':[dict(type='data',hunk=0,addr=a,end=b,unit='word' if a==14 else 'byte',subtype='copper_list' if a==14 else 'raw',name=n,seed_origin='manual_analysis',review_status='seeded',citation='Explicit public imported layout.') for a,b,n in ((14,30,'Payload'),(30,42,'PointerCells'),(42,46,'Neighbour'))]}
    with fixture_backend('append-first'),project_fixture(source_path=path,metadata_fields=fields) as f,real_server() as origin:
        c=Session(origin,f)
        with measured() as admission:
            set_phase('sdk_admission');base=c.call('state',migrate_current_definitions=True)['revision']
        before=c.call('export')['source_text']
        with pytest.raises(OperationRefusal,match='unknown source-name'):
            mutate(c,'label.rename',{'name':'color00'},offset=0,row_kind='label')
        assert c.call('state')['revision']==base
        with measured(read_sets=True,allocation_counts=True) as work:
            set_phase('sdk_save');saved=mutate(c,'comment.edit',{'text':'Exact imported input.'},offset=0)
            set_phase('sdk_current');view=c.call('inspect',source_offset=0,expected_revision=saved['revision'],include_outgoing_references=True)
        assert view['revision']==saved['revision']
        assert sum(p.get('source_import_auth_bytes_under_lock',0) for k,p in work.items() if not k.startswith('__'))>=3063
        assert sum(p.get('native_tool_auth_read_bytes_under_lock',0) for k,p in work.items() if not k.startswith('__'))>0
        control={}
        with fresh_server(profile_scope='read_sets',scope_control=control) as (new_origin,cold):
            fresh=Session(new_origin,f);control['mark']('sdk_cold_current')
            assert fresh.call('inspect',source_offset=0,expected_revision=saved['revision'])['revision']==saved['revision']
            control['mark']('sdk_cold_frozen');assert fresh.call('export',revision=base)['source_text']==before
        assert sum(p.get('source_import_auth_bytes',0) for k,p in cold['definition_scope'].items() if not k.startswith('__'))>0
        c.call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'])
        assert c.call('state')['revision']==base
        record_property('sdk_dependency_work',json.dumps({'admission':admission,'save_current':work,'cold_current_frozen':cold['definition_scope']}))
