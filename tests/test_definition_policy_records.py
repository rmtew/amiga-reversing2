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
def test_normal_keyed_policy_composes_unrelated_callable_without_resolve_retry(tmp_path,call_routine,disk,record_property):
    # The old $10 fixture changed the producer's accepted control extent.
    # $1e is a separately admitted routine outside the caller/reader closure.
    return callable_frontier_contract(tmp_path,call_routine,disk,30,False,record_property)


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
def test_callable_frontier_refuses_changed_producer_extent(tmp_path,call_routine,disk,record_property):
    return callable_frontier_contract(tmp_path,call_routine,disk,16,True,record_property)


def callable_frontier_contract(tmp_path,call_routine,disk,entry,conflict,record_property):
    from threading import Event
    from unittest.mock import patch
    from amiga_reversing.tools import definition_region_storage as regions
    from tests.restore_workflow.cases import OperationRefusal,undo
    from tests.restore_workflow.fixture import fresh_server
    from tests.test_restore_caller_session import MemberSession
    with normal_active_call(tmp_path,call_routine.document()['policy'],disk,1) as (client,f,_):
        normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'admitted_value'})
        base=client.ready()['revision'];prior=normal_owner(f,disk)
        names=['source_routine_boundaries/'+key for key in ('00000000','00000010','00000012','0000001c')]
        def extents(owner):return {name:{k:owner.manifest['groups'][name].get(k) for k in ('start','end','closed')}
            for name in names if name in owner.manifest['groups']}
        before=extents(prior);entered,release=Event(),Event();evaluate=regions.evaluate
        def gate(*args,**kwargs):
            if not entered.is_set():entered.set();assert release.wait(30)
            return evaluate(*args,**kwargs)
        with patch.object(regions,'evaluate',gate):
            pending=normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'selected_value'},wait=False)
            assert entered.wait(30)
            try:
                extra=copy.deepcopy(f['call_contract']);extra.update(entry_offset=entry,function_summary_id='frontier_callable')
                foreground=normal_edit(client,'target.function_summary.add',extra)
                owner=normal_owner(f,disk);after=extents(owner)
                accepted=policies.selected(owner,'function_summaries',f'direct:00000000:{entry:08x}:')
                assert len(accepted)==1 and accepted[0]['effects']==extra['effects']
                accepted=copy.deepcopy(accepted[0]);key='id:'+accepted['function_summary_id']
                assert 'Cell_admitted_value' in instruction_text(client,18)
                assert not release.is_set()
            finally:release.set()
            if conflict:
                assert before['source_routine_boundaries/00000000']!=after['source_routine_boundaries/00000000'],'negative control did not change the admitted producer'
                with pytest.raises(OperationRefusal,match='dependency_conflict'):client.complete(pending)
                assert client.ready()['revision']==foreground['revision'];changed=None
            else:
                assert before==after,'independent control changed an affected routine extent'
                changed=client.complete(pending)
                assert changed['job']['discarded_work']==changed['job']['retried_work']==0
        with fresh_server() as (origin,_):
            reopened=MemberSession(origin,f)
            assert ('Cell_admitted_value' if conflict else 'Cell_selected_value') in instruction_text(reopened,18)
            assert policies.row(normal_owner(f,disk),'function_summaries',key)==accepted
            clean_context_agreement(f,disk)
            if changed is not None:
                undo(reopened,changed['action'])
                assert policies.row(normal_owner(f,disk),'function_summaries',key)==accepted
                assert 'Cell_admitted_value' in instruction_text(reopened,18)
            undo(reopened,foreground['action']);assert reopened.ready()['revision']==base
        record_property('callable_frontier',{'disk':disk,'entry':entry,'conflict':conflict,
            'before':before,'after':after,'independent_semantic_and_field_survive_reopen':True,
            'selective_inverse_preserves_other_edit':True,'clean_source_agreement':True})


@pytest.mark.parametrize('disk',[False,True])
def test_normal_region_authority_replaces_global_source_family_reads(tmp_path,call_routine,disk,record_property):
    """Behavioral unit gate; it does not prescribe the rejected packet codec."""
    from unittest.mock import patch
    from amiga_reversing.tools.definition_group_index import MetadataMap
    from tests.restore_workflow.cases import undo
    from tests.restore_workflow.fixture import fresh_server
    from tests.test_restore_caller_session import MemberSession
    with normal_active_call(tmp_path,call_routine.document()['policy'],disk) as (client,f,_):
        normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'admitted_value'})
        base=client.ready()['revision'];get=MetadataMap.__getitem__;seen=[];phase=['field']
        legacy={'source_selections','source_globals/expressions','source_dependency_rows'}
        def observed(index,key):
            if index.groups and key in legacy:seen.append((phase[0],key))
            return get(index,key)
        with patch.object(MetadataMap,'__getitem__',observed):
            field=normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'unit_value'})
            phase[0]='field_readback'
            assert 'Cell_unit_value' in instruction_text(client,12)
            phase[0]='call_effect'
            contract=copy.deepcopy(f['call_contract']);contract['results']=[]
            for row in contract['effects']['registers']['locations']:
                if row['location']['register']=='A2':row['effect']='clobbered'
            changed=replace_call_effect(client,f,disk,contract)
            phase[0]='effect_readback'
            assert 'Cell_unit_value' not in instruction_text(client,12)
            assert 'Cell_unit_value' in instruction_text(client,18)
        clean_context_agreement(f,disk)
        with fresh_server() as (origin,_):
            reopened=MemberSession(origin,f)
            assert 'Cell_unit_value' not in instruction_text(reopened,12)
            undo(reopened,changed['action']);assert 'Cell_unit_value' in instruction_text(reopened,12)
            undo(reopened,field['action']);assert reopened.ready()['revision']==base
        from collections import Counter
        record_property('normal_region_authority',{'disk':disk,'legacy_family_reads':[
            {'phase':p,'family':f,'count':n} for (p,f),n in sorted(Counter(seen).items())],
            'normal_semantics_clean_reopen_and_inverse':True})
        assert not seen,'normal type/call save and current readback still depend on global source-family routes/headers'
