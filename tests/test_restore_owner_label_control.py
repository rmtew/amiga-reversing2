"""One admitted owner contract for names and retractable nominal control."""
import contextlib,json,shutil,tempfile,time
from pathlib import Path
from unittest.mock import patch
import pytest
from amiga_reversing.tools import definition_components as cc,definition_checkpoint as dc,source_symbol_program as symbols
from tests.restore_workflow.fixture import ROOT,project_fixture,real_server,fresh_server
from tests.restore_workflow.cases import mutate,undo,source,clean_reopen_agreement
from tests.test_restore_caller_session import shared_storage_subsystem,MemberSession,normal_current


@contextlib.contextmanager
def admitted_owner(folder,disk,code=0,owners=0):
    text,metadata,start,_=shared_storage_subsystem(code,0,cyclic=True,outside=True,call_first=True)
    for row in metadata['seeded_entities']:
        if 'data_unit' in row:row['unit']=row.pop('data_unit')
    for lo,hi,unit,name in ((30,38,'word','records'),(42,46,'pointer','receiver')):
        metadata['seeded_entities'].append({'hunk':0,'addr':lo,'end':hi,'name':name,'unit':unit,'type':'data',
            'subtype':'pointer_table' if unit=='pointer' else 'raw','seed_origin':'manual_analysis','review_status':'seeded','citation':'Exact existing public assembly extent.'})
    metadata['seeded_code_entrypoints'].append({'hunk':0,'addr':38,'name':'candidate','seed_origin':'manual_analysis','review_status':'seeded','citation':'Existing public assembly entry.'})
    metadata['seeded_entities'].sort(key=lambda r:r['addr'])
    path=folder/'source.s';path.write_text(text)
    with contextlib.ExitStack() as stack:
        if disk:
            from tests.test_disk_set import fixture as make_disk
            from tests.test_restore_region_disk import selected
            raw,_=dc.cb.assemble_platform_source_text_with_c_backend('amiga-raw',text,project_root=ROOT)
            directory=Path(tempfile.mkdtemp(prefix='owner_label_control_',dir=ROOT/'targets'));directory.rmdir()
            _,target,paths,_=make_disk(folder,project_root=ROOT,target_name=directory.name,main_data=raw,main_text=text,main_metadata=metadata,return_offset=start,extra_owners=owners)
            stack.callback(shutil.rmtree,target,ignore_errors=True)
            original=folder/'main-original.bin';original.write_bytes(raw)
            f={'root':target,'target':target.name,'media_paths':paths,'raw':raw,'original':original}
        else:f=stack.enter_context(project_fixture(source_path=path,metadata_fields=metadata))
        origin=stack.enter_context(real_server());c=MemberSession(origin,f)
        began=time.perf_counter();c.call('state',migrate_current_definitions=True,**({'media_paths':f['media_paths']} if disk else {'source_routing':'source-routes-v2'}))
        current=selected(f)[1] if disk else normal_current(f)
        if disk:current=current.migrate_source_routing(expected_revision=current.revision)
        current=cc.import_current(current.store,symbols.capture(current.document()),current.original,expected_parent=current.revision)
        yield c,f,current,start,time.perf_counter()-began


@pytest.mark.parametrize('disk,code,owners',[(False,0,0),(False,64,0),(True,0,0),(True,64,0),(True,0,64)])
def test_admitted_owner_label_and_control_use_one_contract(tmp_path,disk,code,owners,record_property):
    import asyncio,hashlib,os
    from amiga_reversing.disasm.manual_action_catalog import target_catalog_manual_payload
    from tests.test_restore_accepted_region_session import live_region_session
    with admitted_owner(tmp_path,disk,code,owners) as (c,f,current,start,admission):
        base=c.ready()['revision'];before=source(c);inventory=c.ready().get('owners',{})
        alias=current.manifest['groups'][symbols.GROUP]['chunks']['n:helper']['symbol']
        _,p=target_catalog_manual_payload('target.code.register_seed.add',{'hunk':0,'addr':start,'register':'A1','struct_name':'Pair'})
        def no_scan(*a,**kw):raise AssertionError('admitted label/control edit revisited the whole owner')
        with patch.object(cc.CurrentDefinitions,'document',no_scan),patch.object(symbols,'capture',no_scan):
            result=asyncio.run(live_region_session(c.origin,f,start,base,{'register_seed_id':p['register_seed']['register_seed_id']}))
        now=(__import__('tests.test_restore_region_disk',fromlist=['selected']).selected(f)[1] if disk else normal_current(f))
        assert now.manifest['groups'][symbols.GROUP]['chunks']['n:renamed_helper']['symbol']==alias
        assert {k:v for k,v in c.ready().get('owners',{}).items() if k!='main'}=={k:v for k,v in inventory.items() if k!='main'}
        if disk:
            from tests.test_restore_region_call_contracts import clean_disk
            clean_disk(c)
        else:clean_reopen_agreement(c,dependency_kinds=(9,10,11,12,13,15))
        import os
        if disk and code==owners==0 and os.environ.get('RESTORE_OWNER_VERIFY')=='1':
            proof=c.call('verify',expected_revision=result['rejoined']['revision'])
            assert proof['exact'] and proof['coverage']['complete'] and proof['subject_revision']==result['rejoined']['revision']
            checked={k:v for k,v in proof['members'].items() if v['kind']=='independent_assembly'}
            assert set(checked)=={'main','overlay','palette'} and all(v['native_exact'] and v['vasm_exact'] for v in checked.values())
            result['independent_frozen_media']=proof
        ordinary=result['removed']['reconciliation']['ordinary_work']
        assert ordinary['whole_owner_document_materialized'] is False
        assert ordinary['affected_region_nodes']==14 and ordinary['unrelated_region_nodes']==0
        assert ordinary['native_allocation_calls']<=448 and ordinary['native_allocation_requested_bytes']<4_109_331
        with fresh_server() as (server,_):
            fresh=MemberSession(server,f)
            with patch.object(cc.CurrentDefinitions,'document',no_scan),patch.object(symbols,'capture',no_scan):
                for key in ('rejoined','renamed','removed'):undo(fresh,result[key]['action'])
                assert 'Independent live region note.' in str(fresh.call('inspect',source_offset=start+44))
                undo(fresh,result['note']['action'])
            assert fresh.ready()['revision']==base and source(fresh)==before
        result.update(disk=disk,code=code,owners=owners,admission_seconds=admission,exact_inverse=True,clean_oracle=True,symbol_identity=alias)
        if dest:=os.environ.get('RESTORE_OWNER_LABEL_RECEIPTS'):
            out=Path(dest);out.mkdir(parents=True,exist_ok=True);(out/f'{int(disk)}-{code}-{owners}.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
        record_property('owner_contract',{'disk':disk,'code':code,'owners':owners,'admission_seconds':admission,'ordinary':ordinary})


@pytest.mark.parametrize('disk',[False,True])
def test_entry_reachability_change_is_explicitly_wider(tmp_path,disk,record_property):
    from tests.restore_workflow.cases import OperationRefusal
    calls=[];native=dc.reconcile_artifact
    with admitted_owner(tmp_path,disk) as (c,f,current,start,admission):
        base=c.ready()['revision'];before=source(c);row=c.call('inspect',source_offset=24)
        def full(*a,**kw):calls.append(1);return native(*a,**kw)
        with patch.object(dc,'reconcile_artifact',full):
            changed=c.complete(c.call('interpret',expected_revision=row['revision'],command_id='target.code.seed',
                context=row.get('target_context',{'kind':'target'}),parameters={'hunk':0,'addr':24,'name':'structural_entry'},
                evidence={'reason':'A new entry changes control ownership even at accepted code.','evidence_refs':[row['locator']['row_key']]}))
        assert calls,'entry ownership change incorrectly used presentation-only routing'
        assert changed['job']['bounded_preflight_refusal']
        live=(__import__('tests.test_restore_region_disk',fromlist=['selected']).selected(f)[1] if disk else normal_current(f))
        assert any(r['addr']==24 for r in live._borrow_value('policy/seeded_code_entrypoints'))
        if disk:
            from tests.test_restore_region_disk import clean_disk
            clean_disk(c)
        else:clean_reopen_agreement(c,dependency_kinds=(9,10,11,12,13,15))
        proof=None
        import os
        if disk and os.environ.get('RESTORE_OWNER_VERIFY')=='1':
            proof=c.call('verify',expected_revision=changed['revision'])
            assert proof['exact'] and proof['coverage']['complete'] and proof['subject_revision']==changed['revision']
            owners={k:v for k,v in proof['members'].items() if v['kind']=='independent_assembly'}
            assert set(owners)=={'main','overlay','palette'} and all(v['native_exact'] and v['vasm_exact'] for v in owners.values())
        undo(c,changed['action']);assert c.ready()['revision']==base and source(c)==before
        record_property('wider_control',{'disk':disk,'actual_full_producer_calls':len(calls),'preflight':changed['job']['bounded_preflight_refusal'],'frozen_media':proof})


@pytest.mark.parametrize('disk',[False,True])
def test_foreign_owner_or_changed_inverse_is_not_an_accepted_contract(tmp_path,disk):
    from tests.restore_workflow.cases import OperationRefusal
    from amiga_reversing.tools.source_definition_records import require_accepted_owner
    with admitted_owner(tmp_path,disk) as (c,f,current,start,admission):
        base=c.ready()['revision'];row=c.call('inspect',source_offset=start)
        if disk:
            with pytest.raises(OperationRefusal,match='owner|context'):
                c.call('interpret',member_id='overlay',expected_revision=base,command_id='target.code.register_seed.add',
                    context=row['target_context'],parameters={'hunk':0,'addr':start,'register':'A1','struct_name':'Pair'},
                    evidence={'reason':'A different same-address owner is not this context.','evidence_refs':[row['locator']['row_key']]})
            with patch.object(current.store,'owner','overlay'):
                with pytest.raises(ValueError,match='owner'):require_accepted_owner(current)
        changes={'policy/custom_structs':{**current.manifest['groups']['policy/custom_structs'],'unproved':True}}
        assert symbols.complete_accepted_restore(current,changes,(),current) is False
        assert c.ready()['revision']==base


@pytest.mark.parametrize('disk',[False,True])
def test_unproved_prior_root_never_publishes_partial_facts(tmp_path,disk):
    from tests.restore_workflow.cases import OperationRefusal
    with admitted_owner(tmp_path,disk) as (c,f,current,start,admission):
        base=c.ready()['revision'];before=source(c);row=c.call('inspect',source_offset=24)
        native=dc.reconcile_artifact
        def unproved(document,*args,**kwargs):
            import copy
            candidate=copy.deepcopy(document)
            edge=next(r for r in candidate['definitions']['facts'] if r['kind']==1 and r['reason']==4)
            edge['code_start_evidence_kind']=16
            return native(dc.seal(candidate),*args,**kwargs)
        with patch.object(dc,'reconcile_artifact',unproved),pytest.raises(OperationRefusal,match='control|ownership'):
            c.complete(c.call('interpret',expected_revision=base,command_id='target.code.seed',context=row.get('target_context',{'kind':'target'}),
                parameters={'hunk':0,'addr':24,'name':'structural_entry'},
                evidence={'reason':'An unqualified wider producer cannot certify its partial fact set.','evidence_refs':[row['locator']['row_key']]}))
        with fresh_server() as (server,_):
            fresh=MemberSession(server,f)
            assert fresh.ready()['revision']==base and source(fresh)==before



def test_native_wider_root_fact_replacement_matches_clean_reference(tmp_path,record_property):
    """Complete producer parity, including duplicate request multiplicity."""
    from collections import Counter
    from amiga_reversing.disasm import restoration_definition_intents as intents
    from amiga_reversing.disasm.binary_source import resolve_target_binary_source
    with admitted_owner(tmp_path,False) as (c,f,current,start,admission):
        base=c.ready()['revision'];document=symbols.resolved(current.document())
        policy=dict(document['policy'])
        delta,_=intents.reduce(f['root'],policy,'target.code.seed',{'hunk':0,'addr':24,'name':'structural_entry'},
            source=resolve_target_binary_source(f['root'],ROOT),identity='current_definition:'+current.revision,
            spans=document['definitions']['spans'],size=len(current.raw))
        policy.update(delta)
        from amiga_reversing.disasm.restoration_current_semantics import _reseal
        candidate=_reseal({**document,'policy':policy})
        artifact,captured,_=dc.reconcile_artifact(candidate,current.original,control=True)
        artifact.close()
        clean,reference,_=dc.migrate(current.original,policy,member=document['member'],source_revision='wider-control-clean',
            load_address=0x1000,entry_address=0x1000,capture_source_definitions=True)
        reference.close();differences={}
        for name in ('facts','label_requests'):
            actual=Counter(dc.canonical(r) for r in captured[name]);expected=Counter(dc.canonical(r) for r in clean['definitions'][name])
            differences[name]={'actual_count':sum(actual.values()),'expected_count':sum(expected.values()),
                'missing':[json.loads(k) for k,n in (expected-actual).items() for _ in range(n)],
                'extra':[json.loads(k) for k,n in (actual-expected).items() for _ in range(n)]}
        record_property('wider_fact_replacement',differences)
        assert c.ready()['revision']==base
        assert all(not r['missing'] and not r['extra'] for r in differences.values()),differences


@pytest.mark.parametrize('disk',[False,True])
def test_overlapping_root_contributions_remove_and_rejoin(tmp_path,disk,record_property):
    """The implicit entry still reaches helper24 when its explicit root retracts."""
    from collections import Counter
    from tests.test_restore_region_disk import selected,clean_disk
    traces=[]
    with admitted_owner(tmp_path,disk) as (c,f,current,start,admission):
        base=c.ready()['revision'];original=source(c)
        authored=mutate(c,'label.rename',{'name':'authored_helper'},offset=24,row_kind='label')
        note=mutate(c,'comment.edit',{'text':'Authored note survives current-root replacement.'},offset=24)
        baseline=c.ready()['revision']
        def act(command,parameters):
            row=c.call('inspect',source_offset=24)
            return c.complete(c.call('interpret',expected_revision=row['revision'],command_id=command,
                context=row.get('target_context',{'kind':'target'}),parameters=parameters,
                evidence={'reason':'Current explicit root overlaps the original caller path.','evidence_refs':[row['locator']['row_key']]}))
        def check(stage):
            owner=selected(f)[1] if disk else normal_current(f);saved=owner.document()
            reference,artifact,_=dc.migrate(current.original,saved['policy'],member=saved['member'],source_revision='root-lifecycle-clean',
                load_address=0x1000,entry_address=0x1000,capture_source_definitions=True)
            artifact.close()
            counts={}
            for family in ('facts','label_requests'):
                actual=Counter(dc.canonical(row) for row in saved['definitions'][family])
                expected=Counter(dc.canonical(row) for row in reference['definitions'][family])
                assert actual==expected,(stage,family,actual-expected,expected-actual)
                counts[family]=sum(actual.values())
            assert 'authored_helper' in str(c.call('inspect',source_offset=14))
            assert 'Authored note survives' in str(c.call('inspect',source_offset=24))
            assert any(row['offset']==24 for row in saved['definitions']['spans'])
            traces.append({'stage':stage,'counts':counts,'spans':saved['definitions']['spans']})
        added=act('target.code.seed',{'hunk':0,'addr':24,'name':'overlap_entry'});check('add')
        removed=act('target.seed.remove',{'seed_id':added['action']['seed']['seed_id']});check('remove')
        rejoined=act('target.code.seed',{'hunk':0,'addr':24,'name':'overlap_entry'});check('rejoin')
        if disk:clean_disk(c)
        else:clean_reopen_agreement(c,dependency_kinds=(9,10,11,12,13,15))
        with fresh_server() as (server,_):
            fresh=MemberSession(server,f)
            assert 'Authored note survives' in str(fresh.call('inspect',source_offset=24))
            for value in (rejoined,removed,added):undo(fresh,value['action'])
            assert fresh.ready()['revision']==baseline
            undo(fresh,note['action']);undo(fresh,authored['action'])
            assert fresh.ready()['revision']==base and source(fresh)==original
        record_property('root_contribution_lifecycle',{'disk':disk,'stages':traces,'fresh_reopen':True,'exact_inverse':True})


@pytest.mark.parametrize('disk,owners',[(False,0),(True,64)])
def test_wider_roots_compose_note_and_refuse_conflicting_publisher(tmp_path,disk,owners,record_property):
    from threading import Event
    from tests.restore_workflow.cases import OperationRefusal
    entered,release=Event(),Event();calls=[];invocations=[];native=dc.reconcile_artifact
    def gate(*args,**kwargs):
        invocations.append(args[0]['member'])
        if kwargs.get('control') and not calls:
            calls.append(1);entered.set();assert release.wait(30)
        return native(*args,**kwargs)
    with admitted_owner(tmp_path,disk,owners=owners) as (c,f,current,start,admission):
        base=c.ready()['revision'];before=source(c)
        def submit(client,name='overlap_entry'):
            row=client.call('inspect',source_offset=24)
            return client.call('interpret',expected_revision=row['revision'],command_id='target.code.seed',
                context=row.get('target_context',{'kind':'target'}),parameters={'hunk':0,'addr':24,'name':name},
                evidence={'reason':'A current root requires a complete owner contribution.', 'evidence_refs':[row['locator']['row_key']]})
        other=MemberSession(c.origin,f)
        with patch.object(dc,'reconcile_artifact',gate):
            pending=submit(c);assert entered.wait(30)
            try:
                assert 'helper' in str(other.call('inspect',source_offset=14)) and not release.is_set()
                note=mutate(other,'comment.edit',{'text':'Foreground note during root closure.'},offset=24)
                assert not release.is_set()
            finally:release.set()
            added=c.complete(pending)
        assert len(calls)==len(invocations)==1
        assert 'Foreground note' in str(c.call('inspect',source_offset=24))
        assert added['job']['discarded_work']==added['job']['retried_work']==0
        undo(c,added['action']);assert 'Foreground note' in str(c.call('inspect',source_offset=24))
        entered.clear();release.clear();calls.clear();invocations.clear()
        with patch.object(dc,'reconcile_artifact',gate):
            pending=submit(c);assert entered.wait(30)
            try:competing=other.complete(submit(other,'competing_entry'));assert not release.is_set()
            finally:release.set()
            with pytest.raises(OperationRefusal,match='conflict|changed|stale'):c.complete(pending)
        assert len(calls)==1 and len(invocations)==2
        assert 'Foreground note' in str(c.call('inspect',source_offset=24))
        undo(c,competing['action']);undo(c,note['action'])
        assert c.ready()['revision']==base and source(c)==before
        record_property('wider_root_concurrency',{'disk':disk,'unrelated_owners':owners,'disjoint_native_calls':1,
            'reconciliation':added['job']['reconciliation'],'conflicting_native_calls':len(invocations),
            'conflicting_publisher_refused':True,'exact_inverse':True})
