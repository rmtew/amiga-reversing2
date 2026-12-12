"""Native owned cells are the actual normal source authority, not alias routes."""
import copy
import time
from threading import Event
from unittest.mock import patch

import pytest
from amiga_reversing.tools import definition_components as cc, definition_owned_program as program
from amiga_reversing.tools import definition_type_scopes as scopes
from tests.test_definition_call_inputs import call_routine
from tests.test_accepted_call_boundary import (normal_active_call,normal_edit,normal_owner,
    replace_call_effect,instruction_text,clean_context_agreement)
from tests.restore_workflow.fixture import fresh_server
from tests.test_restore_caller_session import MemberSession
from tests.restore_workflow.cases import source,undo


@pytest.mark.parametrize('disk',[False,True])
def test_normal_owned_cells_and_reference_readback(tmp_path,call_routine,disk,record_property):
    with normal_active_call(tmp_path,call_routine.document()['policy'],disk) as (client,f,_):
        from tests.restore_workflow.scope import measured,set_phase
        set_phase('canonical_admission');began=time.perf_counter()
        with measured(allocation_counts=True) as admission_work:
            admitted=normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'admitted_value'})
        admission_seconds=time.perf_counter()-began
        current=normal_owner(f,disk);base=client.ready()['revision'];before=source(client)
        groups=current.manifest['groups']
        assert program.GROUP in groups and program.PROOFS in groups
        assert not program.LEGACY & set(groups),'old source families must not remain writable aliases'
        observed=groups[program.PROOFS]
        assert observed['schema']==program.SCHEMA and observed['complete'] is True
        hot=list(groups[program.GROUP]['chunks'].items())
        assert hot and all(len(program.read(current,d))==7 for _,d in hot)
        # Compare both actual current views to the existing full native-slot
        # resolution outside any latency claim, without a full export per edit.
        from amiga_reversing.disasm.restoration_current import _source_references
        complete=list(_source_references(current))
        for offset in (12,18):
            result=client.call('query',kind='references',source_offset=offset,direction='outgoing')
            expected=[r for r in complete if r['source_offset']==offset]
            actual=[{k:v for k,v in r.items() if k in expected[0]} for r in result['items']] if expected else result['items']
            assert sorted(map(cc.dc.canonical,actual))==sorted(map(cc.dc.canonical,expected))
        contract=copy.deepcopy(f['call_contract']);contract['results']=[]
        for r in contract['effects']['registers']['locations']:
            if r['location']['register']=='A2':r['effect']='clobbered'
        changed=replace_call_effect(client,f,disk,contract)
        after=normal_owner(f,disk)
        assert not program.LEGACY & set(after.manifest['groups'])
        assert 'Cell_admitted_value' not in instruction_text(client,12)
        assert 'Cell_admitted_value' in instruction_text(client,18)
        assert 'Cell_admitted_value' not in str(client.call('query',kind='references',source_offset=12,direction='outgoing')['items'])
        assert program.source_site(current,0,18)==program.source_site(after,0,18),'unchanged outside reader must retain its exact owned cell'
        clean_context_agreement(f,disk)
        with fresh_server() as (origin,_):
            reopened=MemberSession(origin,f)
            assert 'Cell_admitted_value' not in instruction_text(reopened,12)
            undo(reopened,changed['action'])
            assert reopened.ready()['revision']==base and source(reopened)==before
        record_property('primary_owned_program',{'disk':disk,'primary_cells':len(hot),
            'hot_payload_bytes':sum(d['size'] for _,d in hot),
            'cold_nonempty_contributions':observed['count'],
            'old_families_absent':True,'references_match_full_native_resolution':True,
            'unchanged_reader_identity':True,'fresh_inverse_exact':True,
            'admission_reconciliation':admitted['job']['reconciliation'],
            'admission_seconds':admission_seconds,'admission_work':admission_work})


@pytest.mark.parametrize('disk',[False,True])
def test_consumed_hot_cell_mutation_aborts_normal_publish(tmp_path,call_routine,disk):
    with normal_active_call(tmp_path,call_routine.document()['policy'],disk) as (client,f,_):
        normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'admitted_value'})
        current=normal_owner(f,disk);base=client.ready()['revision']
        _,d,_=program.at(current,12);path=current.store.root/'objects'/(d['sha256']+'.json');original=path.read_bytes()
        entered,release=Event(),Event();native=scopes.region_bundle
        def gate(*args,**kwargs):
            if not entered.is_set():entered.set();assert release.wait(30)
            return native(*args,**kwargs)
        contract=copy.deepcopy(f['call_contract']);contract['results']=[]
        for r in contract['effects']['registers']['locations']:
            if r['location']['register']=='A2':r['effect']='clobbered'
        try:
            with patch.object(scopes,'region_bundle',gate):
                pending=replace_call_effect(client,f,disk,contract,wait=False)
                assert entered.wait(30)
                try:path.chmod(0o600);path.write_bytes(original[:-1]+bytes([original[-1]^1]))
                finally:release.set()
                result=client.call('state',state_scope='job',job_id=pending['job']['job_id'],wait_seconds=10)
                assert result['job']['status']=='failed'
                assert any(w in result['job']['error'] for w in ('changed','identity','bytes'))
        finally:path.write_bytes(original);path.chmod(0o400)
        with fresh_server() as (origin,_):
            fresh=MemberSession(origin,f)
            assert fresh.ready()['revision']==base and 'Cell_admitted_value' in instruction_text(fresh,12)


def test_cell_payload_geometry_and_unknown_producer_are_not_silently_dropped(call_routine):
    d=call_routine.document();u=next(r for r in d['source_selections'] if r['kind']=='instruction')
    expressions=[r for r in d['source_globals']['expressions'] if r.get('source_offset',0)==u['source_offset']]
    value=program.cell(u,expressions);assert program.unit(value)==u
    wrong=copy.deepcopy(u);wrong['instruction_definition']['source_size']+=2
    with pytest.raises(ValueError,match='owner differs'):program.cell(wrong,expressions)
    wrong=copy.deepcopy(u);wrong['schema']='unproved-future-producer'
    with pytest.raises(ValueError,match='schema'):program.cell(wrong,expressions)
    wrong=copy.deepcopy(u);wrong['undeclared_body']=[]
    with pytest.raises(ValueError,match='unclassified'):program.cell(wrong,expressions)


def test_explicit_old_component_migration_and_readonly_inverse(tmp_path,record_property):
    """Freeze the actual previous codec; the normal migration is the subject."""
    from amiga_reversing.tools.definition_group_index import MetadataMap
    from tests.test_restore_owner_label_control import admitted_owner
    from amiga_reversing.tools import definition_region_storage as regions
    with admitted_owner(tmp_path,False) as (client,f,current,_,_):
        before=current.document();original_source=source(client)
        # This is input-fixture construction with the retained old codecs,
        # not mocked native analysis/dispatch or another application writer.
        groups={k:v for k,v in current.manifest['groups'].items() if k not in (program.GROUP,program.PROOFS)}
        groups['source_selections']=cc._group(current.store.root,['source_selections'],before['source_selections'])
        expr=cc._group(current.store.root,['source_globals','expressions'],before['source_globals']['expressions'])
        groups['source_globals/expressions']=regions.partition_expressions(current.store,before,expr)
        groups['source_dependency_rows']=cc._group(current.store.root,['source_dependencies','rows'],before['source_dependencies']['rows'])
        # d37be8's actual previous indexed schema, not a fabricated mix of
        # newer control records and pre-indexed legacy-inline metadata.
        with current.store._lock(exclusive=True):
            historical=cc._publish(current.store,{**current.manifest,
                'groups':MetadataMap.create(current.store.root,groups,groups=True,domain=current.manifest['groups'].index.domain)})
        old=cc.CurrentDefinitions.open(current.store,current.original,revision=historical['revision'])
        assert old.document()==before and source(client)==original_source
        # Explicit migration does not re-run solver admission or rebind any
        # semantic proof. Original/current object authentication is retained.
        def forbidden(*args,**kwargs):raise AssertionError('encoding migration reran semantic analysis')
        with patch.object(scopes,'capture',forbidden):
            result=client.call('state',migrate_current_definitions=True,expected_revision=old.revision)
            assert result['semantic_analysis_runs']==0
            migrated=current.store.open_current(current.original,revision=result['revision'])
        assert migrated.document()==before and not program.LEGACY & set(migrated.manifest['groups'])
        assert source(client)==original_source
        with pytest.raises(ValueError,match='stale'):
            old.migrate_metadata(expected_revision=old.revision)
        held=cc.CurrentDefinitions.open(current.store,current.original,revision=old.revision)
        assert held.document()==before # Old revision remains an honest reader.
        # The existing one publisher can restore an accepted historical root;
        # it must remove BOTH new primary roots, not leave a competing alias.
        expected={k:v for k,v in migrated.manifest['groups'].items()}
        restored=cc.ScopedComponentUpdate.restore(migrated,old,expected,ignored=()).commit()
        assert restored.revision==old.revision and source(client)==original_source
        assert not program.present(restored)
        record_property('owned_program_migration',{'old_revision':old.revision,'new_revision':migrated.revision,
            'logical_output_exact':True,'old_revision_readable':True,'inverse_exact':True,
            'semantic_reanalysis':0,'stale_migration_refused':True})


def test_unknown_native_observation_absence_cannot_certify_an_entry():
    from types import SimpleNamespace
    from amiga_reversing.tools.definition_policy_records import entry_lookup_provenance
    for complete,scope in ((False,[0,8]),(True,[0,9])):
        current=SimpleNamespace(manifest={'header':{'input':{'size':8}},'groups':{
            program.GROUP:{},program.PROOFS:{'path':[program.PROOFS], 'kind':'paged-list',
                'schema':program.SCHEMA,'page_size':1,'complete':complete,'scope':scope}}})
        with pytest.raises(ValueError,match='coverage is unknown'):
            entry_lookup_provenance(current,[])
