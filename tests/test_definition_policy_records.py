"""Primary policy authority, normal migration and exact read-set refusals.

The existing four no-family-materialization tests are the fixed-work gate.
These controls test why a selected read is allowed, rather than just counting
reads or refreshing an old proof against the new root.
"""
import copy
import time

import pytest

from amiga_reversing.tools import definition_components as cc
from amiga_reversing.tools import definition_policy_records as policies
from tests.test_definition_call_inputs import call_routine
from tests.test_accepted_call_boundary import (
    normal_active_call, normal_edit, normal_owner, instruction_text,
    replace_call_effect, clean_context_agreement,
)


@pytest.mark.parametrize('disk',[False,True])
def test_normal_primary_policy_reads_bind_positive_and_absent_inputs(tmp_path,call_routine,disk,record_property):
    from tests.restore_workflow.cases import undo
    from tests.restore_workflow.fixture import fresh_server
    from tests.test_restore_caller_session import MemberSession
    with normal_active_call(tmp_path,call_routine.document()['policy'],disk) as (client,f,_):
        admitted=normal_edit(client,'target.custom_struct_field.rename',
            {'struct_name':'Cell','offset':4,'name':'admitted_value'})
        current=normal_owner(f,disk)
        layout={}
        for family in sorted(policies.FAMILIES):
            group=current.manifest['groups']['policy/'+family]
            entries=list(group['chunks'].values());objects={d['sha256']:d['size'] for d in entries}
            layout[family]={'definitions':group['count'],'primary_and_alias_routes':len(entries),
                'unique_payload_objects':len(objects),'unique_payload_bytes':sum(objects.values()),
                'header_bytes':len(cc.dc.canonical({k:v for k,v in group.items() if k!='chunks'})),
                'index_root_bytes':group['chunks'].descriptor['size']}
        proof=current.value('source_routine_boundaries/00000012')
        reads=proof['policy_reads']
        assert policies.check_reads(current,reads)
        assert reads['families']['function_summaries']['prefixes']['import:00000000:00000008:']=={}
        assert reads['families']['function_summaries']['prefixes']['direct:00000000:00000012:']
        omitted=copy.deepcopy(reads)
        omitted['families']['function_summaries']['prefixes']['direct:00000000:00000012:']={}
        with pytest.raises(ValueError,match='policy range/absence changed'):
            policies.check_reads(current,omitted)
        incomplete=copy.deepcopy(reads);incomplete['families'].pop('entry_register_seeds')
        with pytest.raises(ValueError,match='missing primary policy read-set'):
            policies.check_reads(current,incomplete)
        # A new, unrelated callable remains a real authored definition, but
        # does not change this proof's exact positive/negative lookup set.
        extra=copy.deepcopy(f['call_contract'])
        extra.update(entry_offset=16,function_summary_id='unrelated_exit_effect')
        added=normal_edit(client,'target.function_summary.add',extra)
        assert policies.check_reads(normal_owner(f,disk),reads)
        assert 'Cell_admitted_value' in instruction_text(client,18)
        before=client.ready()['revision'];started=time.perf_counter()
        renamed=normal_edit(client,'target.custom_struct_field.rename',
            {'struct_name':'Cell','offset':4,'name':'selected_value'})
        elapsed=time.perf_counter()-started
        assert renamed['job']['reconciliation']['ordinary_work']['whole_owner_document_materialized'] is False
        assert policies.check_reads(normal_owner(f,disk),reads)
        with fresh_server() as (origin,_):
            reopened=MemberSession(origin,f)
            assert 'Cell_selected_value' in instruction_text(reopened,18)
            undo(reopened,renamed['action'])
            assert reopened.ready()['revision']==before
        # Changing the real producer's effect retracts the actual operand;
        # the old read-set is stale even though owner bytes are identical.
        effect=copy.deepcopy(f['gate_contract'])
        effect['results']=[r for r in effect['results'] if r['location']['register']!='A0']
        for r in effect['effects']['registers']['locations']:
            if r['location']['register']=='A0':r['effect']='clobbered'
        withdrawn=replace_call_effect(client,f,disk,effect)
        with pytest.raises(ValueError,match='policy range/absence changed'):
            policies.check_reads(normal_owner(f,disk),reads)
        assert 'Cell_admitted_value' not in instruction_text(client,18)
        clean_context_agreement(f,disk)
        undo(client,withdrawn['action'])
        assert policies.check_reads(normal_owner(f,disk),reads)
        undo(client,added['action']);undo(client,admitted['action'])
        record_property('keyed_policy',{'disk':disk,'selected_durable_seconds':elapsed,
            'admitted_layout':layout,
            'selected_policy_families':sorted(reads['families']),
            'call_effect_work':'broad; not qualified bounded'})


def _legacy_policy(current):
    """Real previous primary encoding, with original source/proofs unchanged."""
    changes={};document=current.document()
    for family in policies.FAMILIES:
        name='policy/'+family
        if name not in current.manifest['groups']:continue
        changes[name]=cc._group_layout(['policy',family],document['policy'][family],
            lambda value:cc._put(current.store.root,value),policy_records=False)
    marker='source_globals/symbol_program';group=current.manifest['groups'][marker]
    changes[marker]={**group,'header':{**group['header'],
        'policy_binding':document['source_globals']['symbol_program']['policy_binding']}}
    # The old producer bound complete logical families, not primary lookups.
    # Build that actual previous certificate against the previous definitions;
    # leaving a *new* certificate here would simply test reversible encoding.
    from amiga_reversing.tools import definition_type_scopes as scopes
    prior=current.manifest['groups'].changed(changes)
    for name in current.manifest['groups'].selected_names(
            lambda k:k.startswith(('source_type_inputs/','source_routine_boundaries/'))):
        record=current.value(name)
        record={k:v for k,v in record.items() if k not in ('policy_reads','policy_selectors')}
        record['dependencies']=scopes.dependencies(prior)
        changes[name]=cc._group(current.store.root,current.manifest['groups'][name]['path'],record)
    with current.store._lock(exclusive=True):
        assert current.store._head_unlocked()==current.revision
        return current._successor(cc._publish(current.store,{**current.manifest,
            'groups':current.manifest['groups'].changed(changes)}))


@pytest.mark.parametrize('disk',[False,True])
def test_existing_normal_migration_admits_policy_once_without_refreshing_proof(tmp_path,call_routine,disk,record_property):
    from tests.restore_workflow.fixture import fresh_server
    from tests.test_restore_caller_session import MemberSession
    from amiga_reversing.tools import definition_routine_inputs as routines
    with normal_active_call(tmp_path,call_routine.document()['policy'],disk) as (client,f,_):
        normal_edit(client,'target.custom_struct_field.rename',
            {'struct_name':'Cell','offset':4,'name':'admitted_value'})
        original=normal_owner(f,disk);cold=original.document()
        legacy=_legacy_policy(original)
        proofs={k:legacy.manifest['groups'][k] for k in legacy.manifest['groups'].selected_names(
            lambda k:k.startswith(('source_type_inputs/','source_routine_boundaries/')))}
        base=client.ready()['revision'];started=time.perf_counter()
        from tests.restore_workflow.run import Session
        result=Session.call(client,'state',migrate_current_definitions=True,expected_revision=base,
            **({'media_paths':f['media_paths']} if disk else {}))
        elapsed=time.perf_counter()-started
        migrated=normal_owner(f,disk)
        assert policies.require(migrated)
        assert {k:migrated.manifest['groups'][k] for k in proofs}==proofs
        assert migrated.value(routines.GROUP)==legacy.value(routines.GROUP)
        assert migrated.document()['policy']==cold['policy']
        assert migrated.document()['source_globals']==cold['source_globals']
        assert result['admission']['semantic_analysis_runs']==0
        with fresh_server() as (origin,_):
            reopened=MemberSession(origin,f)
            assert 'Cell_admitted_value' in instruction_text(reopened,18)
            assert policies.require(normal_owner(f,disk))
        # One explicit migration cannot silently authorize the old dependency
        # hash as a new scoped permission; the next operation may widen.
        from amiga_reversing.tools import definition_type_scopes as scopes
        record=migrated.value('source_routine_boundaries/00000012')
        assert not scopes.current_dependencies(record,migrated)
        record_property('policy_migration',{'disk':disk,'seconds':elapsed,
            'semantic_analysis_runs':0,'proofs_resealed':0})


def test_register_identity_preserves_section_and_alias_integrity(tmp_path):
    from amiga_reversing.tools.definition_group_index import MetadataMap
    class Owner:
        def _chunk(self,name,descriptor):return cc._read(tmp_path,descriptor)
    rows=[{'entry_offset':4,'hunk':h,'register':'A2','struct_name':'Pair','kind':'struct_ptr','note':'Public section identity.'}
          for h in (0,1)]
    group=cc._group(tmp_path,['policy','entry_register_seeds'],rows)
    assert isinstance(group['chunks'],MetadataMap)
    owner=Owner();owner.manifest={'groups':{'policy/entry_register_seeds':group}}
    assert policies.coordinate_rows(owner,'entry_register_seeds',4,5)==[rows[0]]
    assert policies.coordinate_rows(owner,'entry_register_seeds',4,5,hunk=1)==[rows[1]]
    corrupt={**group,'chunks':group['chunks'].changed({'00000000:00000004:A2':group['chunks']['00000001:00000004:A2']})}
    with pytest.raises(ValueError,match='identity differs|metadata differs'):
        policies.row(owner,'entry_register_seeds','00000000:00000004:A2',group=corrupt)


@pytest.mark.parametrize('disk',[False,True])
def test_normal_keyed_policy_composes_unrelated_callable_without_resolve_retry(tmp_path,call_routine,disk):
    from threading import Event
    from unittest.mock import patch
    from amiga_reversing.tools import definition_region_storage as regions
    from tests.restore_workflow.cases import undo
    from tests.restore_workflow.fixture import fresh_server
    from tests.test_restore_caller_session import MemberSession
    with normal_active_call(tmp_path,call_routine.document()['policy'],disk) as (client,f,_):
        normal_edit(client,'target.custom_struct_field.rename',
            {'struct_name':'Cell','offset':4,'name':'admitted_value'})
        base=client.ready()['revision'];entered,release=Event(),Event();calls=[];evaluate=regions.evaluate
        def gate(*args,**kwargs):
            calls.append(1)
            if len(calls)==1:entered.set();assert release.wait(30)
            return evaluate(*args,**kwargs)
        with patch.object(regions,'evaluate',gate):
            pending=normal_edit(client,'target.custom_struct_field.rename',
                {'struct_name':'Cell','offset':4,'name':'selected_value'},wait=False)
            assert entered.wait(30)
            try:
                extra=copy.deepcopy(f['call_contract'])
                extra.update(entry_offset=16,function_summary_id='independent_callable')
                foreground=normal_edit(client,'target.function_summary.add',extra)
                accepted=policies.selected(normal_owner(f,disk),'function_summaries','direct:00000000:00000010:')
                assert len(accepted)==1 and accepted[0]['effects']==extra['effects']
                accepted=copy.deepcopy(accepted[0]);key='id:'+accepted['function_summary_id']
                assert 'Cell_admitted_value' in instruction_text(client,18)
                assert not release.is_set()
            finally:release.set()
            changed=client.complete(pending)
        assert changed['job']['discarded_work']==changed['job']['retried_work']==0
        with fresh_server() as (origin,_):
            reopened=MemberSession(origin,f)
            assert 'Cell_selected_value' in instruction_text(reopened,18)
            assert policies.row(normal_owner(f,disk),'function_summaries',key)==accepted
            undo(reopened,changed['action'])
            assert policies.row(normal_owner(f,disk),'function_summaries',key)==accepted
            undo(reopened,foreground['action'])
            assert reopened.ready()['revision']==base


def test_frozen_export_authenticates_policy_even_after_borrowed_read(call_routine):
    current=call_routine;name='policy/custom_structs'
    group=current.manifest['groups'][name]
    current.value(name)  # A prior interactive read is not export authority.
    descriptor=next(d for d in group['chunks'].values() if 'alias_of' not in d)
    path=current.store.root/'objects'/(descriptor['sha256']+'.json')
    original=path.read_bytes();path.chmod(0o600)
    try:
        path.write_bytes(b' '*len(original))
        with pytest.raises(ValueError,match='component bytes'):
            current._source_snapshot(current.original)
    finally:path.write_bytes(original);path.chmod(0o400)


def test_flat_historical_policy_uses_existing_metadata_migration(call_routine):
    from tests.test_definition_group_index import legacy_root
    current=call_routine;before=current.document();groups=copy.deepcopy(current.manifest['groups'])
    for family in policies.FAMILIES:
        name='policy/'+family
        if name in groups:
            groups[name]=cc._group_layout(['policy',family],before['policy'][family],
                lambda value:cc._put(current.store.root,value),policy_records=False)
    # Construct the actual old read-only input, never an operational writer.
    from types import SimpleNamespace
    manifest=legacy_root(SimpleNamespace(manifest={**current.manifest,'groups':groups},store=current.store))
    (current.store.root/'HEAD').write_text(manifest['revision']+'\n')
    historical=cc.CurrentDefinitions.open(current.store,current.original,revision=manifest['revision'])
    migrated=historical.migrate_metadata(expected_revision=historical.revision)
    assert migrated.document()==before
    assert all(policies.present(migrated.manifest['groups']['policy/'+family])
        for family in policies.FAMILIES if 'policy/'+family in groups and isinstance(before['policy'][family],list))


@pytest.mark.parametrize('disk',[False,True])
def test_policy_claim_is_derived_once_per_exact_operation_subject(tmp_path,call_routine,disk,monkeypatch):
    from amiga_reversing.tools import definition_resources as resources
    with normal_active_call(tmp_path,call_routine.document()['policy'],disk) as (client,f,_):
        normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'admitted_claim'})
        current=normal_owner(f,disk);reads=current.value('source_routine_boundaries/00000012')['policy_reads']
        row=policies.row;calls=[]
        def observed(*a,**kw):calls.append((a[1],a[2]));return row(*a,**kw)
        monkeypatch.setattr(policies,'row',observed)
        with resources.operation():
            a=policies.checked_selection(current,reads);first=len(calls)
            b=policies.checked_selection(current,reads);policies.check_reads(current,reads)
            assert first>0 and len(calls)==first,'same accepted claim reconstructed its primary/alias inputs'
            assert a is b
            assert len(resources.current().policy_claims)==1
            original=current.manifest
            current.manifest={**original,'header':{**original['header'],'test_subject_change':True}}
            policies.checked_selection(current,reads)
            assert len(calls)>first,'changed subject silently reused policy proof'
            current.manifest=original
            with pytest.raises(TypeError):a['custom_structs'].append({})
            bad=copy.deepcopy(reads);bad['families'].pop('function_summaries')
            with pytest.raises(ValueError):policies.checked_selection(current,bad)
            # A borrowed claim never substitutes for final physical-byte truth.
            descriptor=current.manifest['groups']['policy/custom_structs']['chunks']['Cell']
            path=current.store.root/'objects'/(descriptor['sha256']+'.json');raw=path.read_bytes();mode=path.stat().st_mode
            try:
                path.chmod(0o600);path.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
                assert policies.checked_selection(current,reads) is a
                with pytest.raises(ValueError,match='changed'):resources.current().check()
            finally:path.write_bytes(raw);path.chmod(mode)
            closed_frame=resources.current();at_close=len(calls)
        assert closed_frame.policy_claims==[]
        with resources.operation():
            c=policies.checked_selection(current,reads)
            assert len(calls)>at_close and c is not a,'proof escaped its authentication lifetime'


def test_declared_policy_reads_filter_before_global_identity_materialization(tmp_path,call_routine):
    from amiga_reversing.tools import definition_type_scopes as scopes
    with normal_active_call(tmp_path,call_routine.document()['policy'],False) as (client,f,_):
        normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'filtered_claim'})
        current=normal_owner(f,False);record=current.value('source_routine_boundaries/00000012')
        expected=policies.proof_dependencies(record,scopes.dependencies(current.manifest['groups']))
        original=current.manifest['groups'];seen=[]
        class Audited:
            def selected_names(self,predicate):return original.selected_names(predicate)
            def dependency_identity(self,name):seen.append(name);return original.dependency_identity(name)
            def __getitem__(self,name):seen.append(name);return original[name]
        actual=scopes.dependencies(Audited(),record=record)
        assert actual==expected
        assert not (set(seen)&{'policy/'+f for f in policies.FAMILIES}),'global family loaded before its existing proof filter'


@pytest.mark.parametrize('disk',[False,True])
def test_region_contribution_unrelated_import_frontier(tmp_path,call_routine,disk,record_property):
    from threading import Event
    from unittest.mock import patch
    from amiga_reversing.tools import definition_region_storage as regions
    from tests.restore_workflow.cases import OperationRefusal
    with normal_active_call(tmp_path,call_routine.document()['policy'],disk,1) as (client,f,_):
        normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'admitted_value'})
        prior=normal_owner(f,disk);names=['source_routine_boundaries/0000001c','source_type_inputs/Cell']
        before={n:prior.value(n) for n in names};entered,release=Event(),Event();evaluate=regions.evaluate
        def gate(*args,**kwargs):
            if not entered.is_set():entered.set();assert release.wait(30)
            return evaluate(*args,**kwargs)
        with patch.object(regions,'evaluate',gate):
            pending=normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'selected_value'},wait=False)
            assert entered.wait(30)
            try:
                extra=copy.deepcopy(f['call_contract']);extra.update(entry_offset=30,function_summary_id='outside_callable')
                foreground=normal_edit(client,'target.function_summary.add',extra)
                after_owner=normal_owner(f,disk);after={n:after_owner.value(n) for n in names}
            finally:release.set()
            try:completed=client.complete(pending);outcome={'status':'accepted','scope':completed['job']['scope']}
            except OperationRefusal as error:outcome={'status':'refused','error':str(error)}
        def delta(a,b,path=''):
            if isinstance(a,dict) and isinstance(b,dict):
                return [v for k in sorted(a.keys()|b.keys()) for v in delta(a.get(k),b.get(k),path+'/'+k)]
            return [] if a==b else [{'path':path,'before':a,'after':b}]
        record_property('region_import_frontier',{'disk':disk,'foreground_entry':30,'delta':delta(before,after),'outcome':outcome})
        assert outcome['status']=='accepted','unrelated callable rewrites a pending region contribution'


@pytest.mark.parametrize('disk',[False,True])
def test_primary_region_contribution_migration_and_publication_contract(tmp_path,call_routine,disk,record_property):
    """A candidate must replace authority, not keep synchronized body copies.

    Parsing a candidate is not normal-workflow qualification. The final assert
    intentionally remains red until the one publisher and export reader both
    resolve the candidate-root reference closure.
    """
    from amiga_reversing.tools import definition_region_storage as regions,definition_resources as resources
    from tests.restore_workflow.scope import measured,set_phase
    with normal_active_call(tmp_path,call_routine.document()['policy'],disk) as (client,f,_):
        normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'admitted_value'})
        current=normal_owner(f,disk);head=client.ready()['revision'];key='source_routine_boundaries/00000000'
        before=current.value(key);set_phase('region_contribution_admission');began=time.perf_counter()
        with resources.operation(),measured(read_sets=True) as work,cc.object_access(current.store.root) as objects:
            changes,cost=regions.contribution_migration(current,0)
            staged=cc._persist_manifest(current.store,{**cc.root_metadata(current.manifest),
                'groups':current.manifest['groups'].changed(changes)})
            candidate=current._successor(staged)
            after=candidate.value(key)
            assert {k:v for k,v in after.items() if k!='accepted_contribution'}==before
            assert cost['input_proof_preserved']
            for family,group in changes.items():
                if family==key:continue
                for cell in group['chunks'].changed_keys(current.manifest['groups'][family]['chunks']):
                    descriptor=group['chunks'][cell]
                    assert regions.contribution_reference(descriptor)
                    assert 'sha256' not in descriptor and 'size' not in descriptor,'a second body authority survived migration'
                    assert candidate._chunk(family,descriptor)==current._chunk(family,current.manifest['groups'][family]['chunks'][cell])
                    with pytest.raises(ValueError,match='exact owner revision'):cc._read(current.store.root,descriptor)
                    wrong={**descriptor,'region':'source_routine_boundaries/ffffffff'}
                    with pytest.raises(ValueError,match='absent'):candidate._chunk(family,wrong)
            unit_path=current.store.root/'objects'/(changes[key]['object']['sha256']+'.json')
            original=unit_path.read_bytes();mode=unit_path.stat().st_mode
            alias=next(d for d in changes['source_selections']['chunks'].values() if regions.contribution_reference(d))
            try:
                unit_path.chmod(0o600);unit_path.write_bytes(original[:-1]+bytes([original[-1]^1]))
                with pytest.raises(ValueError,match='changed'):resources.current().check()
            finally:unit_path.write_bytes(original);unit_path.chmod(mode)
            errors={}
            try:
                objects.require_changes(current.manifest['groups'],changes,owner=current)
                published=cc.ScopedComponentUpdate(current,changes,{name:current.manifest['groups'][name] for name in changes},objects=objects).commit()
            except (ValueError,KeyError) as error:errors['publication']=str(error)
            # This uses the real frozen DTO reader, not a mocked renderer.
            try:candidate._source_snapshot(candidate.original)
            except (ValueError,KeyError) as error:errors['export']=str(error)
        assert normal_owner(f,disk).revision==(current.revision if errors.get('publication') else published.revision),'migration exposed a partial revision'
        assert 'Cell_admitted_value' in instruction_text(client,18)
        cost.update(seconds=time.perf_counter()-began,errors=errors,
            phases={p:{k:v for k,v in values.items() if isinstance(v,(int,float))} for p,values in work.items()})
        record_property('primary_region_contribution',{'disk':disk,**cost})
        assert not errors,'primary region contribution is not adopted by the existing publication/export contract'
        # The real client reads and saves on the migrated owner; this is not
        # credit from a private candidate facade or a successful serializer.
        from tests.restore_workflow.cases import undo
        from tests.restore_workflow.fixture import fresh_server
        from tests.test_restore_caller_session import MemberSession
        base=client.ready()['revision']
        renamed=normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'unit_value'})
        assert 'Cell_unit_value' in instruction_text(client,12)
        with fresh_server() as (origin,_):
            reopened=MemberSession(origin,f)
            assert 'Cell_unit_value' in instruction_text(reopened,12)
            undo(reopened,renamed['action']);assert reopened.ready()['revision']==base
        contract=copy.deepcopy(f['call_contract']);contract['results']=[]
        for row in contract['effects']['registers']['locations']:
            if row['location']['register']=='A2':row['effect']='clobbered'
        changed=replace_call_effect(client,f,disk,contract)
        assert 'Cell_admitted_value' not in instruction_text(client,12)
        assert 'Cell_admitted_value' in instruction_text(client,18)
        clean_context_agreement(f,disk)
        if disk and __import__('os').environ.get('RESTORE_REGION_FROZEN')=='1':
            import hashlib
            from pathlib import Path
            frozen=client.ready()['revision'];began=time.perf_counter()
            proof=client.call('verify',expected_revision=frozen)
            assert proof['exact'] and proof['coverage']['complete'] and proof['subject_revision']==frozen
            assert {k:v['sha256'] for k,v in proof['media'].items()}=={k:hashlib.sha256(Path(p).read_bytes()).hexdigest() for k,p in f['media_paths'].items()}
            assembled={k:v for k,v in proof['members'].items() if v['kind']=='independent_assembly'}
            assert set(assembled)=={'main','overlay','palette'}
            assert all(v['native_exact'] and v['vasm_exact'] for v in assembled.values())
            record_property('primary_region_frozen',{'seconds':time.perf_counter()-began,'owners':sorted(assembled),'all_media_bytes_exact':True})
        undo(client,changed['action']);assert client.ready()['revision']==base


@pytest.mark.parametrize('disk',[False,True])
def test_primary_region_unknown_effect_preserves_authority_or_refuses(tmp_path,call_routine,disk,record_property):
    from amiga_reversing.tools import definition_region_storage as regions
    from tests.restore_workflow.cases import OperationRefusal
    with normal_active_call(tmp_path,call_routine.document()['policy'],disk) as (client,f,_):
        normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'admitted_value'})
        before=normal_owner(f,disk)
        regions.migrate_contributions(before,[0,18],expected_revision=before.revision)
        normal_edit(client,'comment.edit',{'text':'Retain this independent note through wider analysis.'})
        revision=client.ready()['revision'];contract=copy.deepcopy(f['call_contract'])
        contract['effects']['memory']={'state':'explicit','effects':[]}
        try:changed=replace_call_effect(client,f,disk,contract);outcome={'status':'accepted','scope':changed['job']['scope']}
        except OperationRefusal as error:
            outcome={'status':'refused','error':str(error)}
            assert client.ready()['revision']==revision
        current=normal_owner(f,disk)
        retained=[key for key in ('source_routine_boundaries/00000000','source_routine_boundaries/00000012')
                  if current.manifest['groups'][key].get('contribution_schema')==regions.CONTRIBUTION_SCHEMA]
        assert 'Retain this independent note' in instruction_text(client,0)
        record_property('primary_wider_output',{'disk':disk,'outcome':outcome,'retained_primary_regions':retained})
        assert len(retained)==2,'wider native production silently returned to global cell authority'
