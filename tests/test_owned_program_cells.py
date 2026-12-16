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
        set_phase('owned_effect')
        with measured(allocation_counts=True) as effect_work:
            changed=replace_call_effect(client,f,disk,contract)
        allocations=sum(v.get('native_allocation_calls',0) for key,v in effect_work.items() if key!='__coverage__')
        requested=sum(v.get('native_allocation_requested_bytes',0) for key,v in effect_work.items() if key!='__coverage__')
        assert allocations<=481 and requested<=3325861, 'unchanged imported declarations were rebuilt'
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
            'admission_seconds':admission_seconds,'admission_work':admission_work,
            'effect_work':effect_work,'effect_native_allocations':allocations,'effect_native_requested_bytes':requested})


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


@pytest.mark.parametrize('disk,code',[(False,0),(True,0),(False,64),(True,64)])
def test_field_publish_consumes_the_owned_region_generation(tmp_path,call_routine,disk,code,record_property):
    """The publisher must not rebuild a second native program from family DTOs."""
    from amiga_reversing.tools import source_symbol_program as symbols,definition_region_storage as regions
    from tests.restore_workflow.scope import measured,set_phase
    with normal_active_call(tmp_path,call_routine.document()['policy'],disk,code) as (client,f,_):
        normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'admitted_value'})
        base=client.ready()['revision'];outputs=[];evaluate=regions.evaluate
        def native(*a,**kw):
            result=evaluate(*a,**kw);outputs.append(result)
            return result
        def recapture(*a,**kw):
            import inspect
            reasons=[frame.frame.f_locals['pending'].get('bounded_preflight_refusal') for frame in inspect.stack() if isinstance(frame.frame.f_locals.get('pending'),dict)]
            raise AssertionError('ordinary field publication recaptured the accepted native generation: '+str(reasons))
        set_phase('owned_field_handoff')
        with measured(read_sets=True,allocation_counts=True) as work,patch.object(regions,'evaluate',native),patch.object(symbols,'_selected_native',recapture):
            saved=normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'one_generation'})
            assert 'Cell_one_generation' in instruction_text(client,12)
            assert 'Cell_one_generation' in instruction_text(client,18)
        assert outputs and all(getattr(out,'source_inputs',None) is not None for out in outputs)
        assert all(len(out.native['canonical_programs'])==2 for out in outputs)
        assert all(out.source_inputs.ins is None and out.source_inputs.g is None for out in outputs), 'retired transfer buffers survived into publication'
        clean_context_agreement(f,disk)
        with fresh_server() as (origin,_):
            fresh=MemberSession(origin,f)
            assert 'Cell_one_generation' in instruction_text(fresh,12)
            undo(fresh,saved['action']);assert fresh.ready()['revision']==base
            assert 'Cell_admitted_value' in instruction_text(fresh,18)
        record_property('owned_field_handoff',{'disk':disk,'unrelated_routines':code,
            'accepted_regions':len(outputs),'native_generations':2*len(outputs),'work':work,
            'whole_reconstruction_forbidden':True,'clean_reopen_inverse':True})


@pytest.mark.parametrize('damage',['zero','overflow','missing'])
def test_invalid_region_nominal_identity_widens_without_partial_publish(tmp_path,call_routine,damage):
    native=scopes.region_bundle
    with normal_active_call(tmp_path,call_routine.document()['policy'],False) as (client,f,_):
        normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'admitted_value'})
        base=client.ready()['revision']
        def invalid(*args,**kwargs):
            if kwargs.get('source_imports') is not None:
                ids=kwargs['nominal_type_ids']
                kwargs['nominal_type_ids']=[] if damage=='missing' else [0 if damage=='zero' else value+65536 for value in ids]
            return native(*args,**kwargs)
        with patch.object(scopes,'region_bundle',invalid):
            changed=normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'safe_wider_value'})
        assert changed['job']['scope']=='whole_accepted_cfg_reconciliation'
        assert 'region source bundle requires wider analysis' in changed['job']['bounded_preflight_refusal']
        assert 'Cell_safe_wider_value' in instruction_text(client,12)
        clean_context_agreement(f,False)
        undo(client,changed['action']);assert client.ready()['revision']==base


def test_actual_old_region_image_refuses_before_transfer_buffers():
    import ctypes as C
    from pathlib import Path
    old=Path('/tmp/restore-owned-consolidation-old-engine/libamiga_backend.so')
    if not old.exists():pytest.skip('actual previous image is optional on a clean host; missing-symbol unit remains reproducible')
    dll=C.CDLL(str(old));assert not hasattr(dll,'platform_file_region_source_bundle_v3')
    with pytest.raises(scopes.WiderAnalysisRequired,match='matching-engine re-admission'):
        scopes.region_bundle(b'',[],{}, {},[],[],[],[],dll,0)


def test_missing_region_generation_abi_refuses_before_transfer_buffers():
    from types import SimpleNamespace
    with pytest.raises(scopes.WiderAnalysisRequired,match='matching-engine re-admission'):
        scopes.region_bundle(b'',[],{}, {},[],[],[],[],SimpleNamespace(),0)


@pytest.mark.parametrize('disk',[False,True])
def test_owned_generation_publish_keeps_loaded_code_custody(tmp_path,call_routine,disk):
    from pathlib import Path
    from tests.restore_workflow.cases import OperationRefusal
    from amiga_reversing.tools import definition_region_storage as regions
    with normal_active_call(tmp_path,call_routine.document()['policy'],disk) as (client,f,_):
        normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'admitted_value'})
        base=client.ready()['revision'];entered,release=Event(),Event();native=regions.evaluate
        def gate(*args,**kwargs):
            value=native(*args,**kwargs)
            if not entered.is_set():entered.set();assert release.wait(30)
            return value
        path=Path(program.__file__);before=path.read_bytes()
        with patch.object(regions,'evaluate',gate):
            pending=normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'unpublished'},wait=False)
            assert entered.wait(30)
            try:
                path.write_bytes(before[:-1]+(b' ' if before[-1:]!=b' ' else b'\n'))
                assert path.stat().st_size==len(before)
                with pytest.raises(OperationRefusal,match='changed|identity|bytes'):
                    instruction_text(client,12)
                release.set()
                with pytest.raises(OperationRefusal,match='changed|identity|bytes'):
                    client.complete(pending)
            finally:
                release.set();path.write_bytes(before)
        with fresh_server() as (origin,_):
            fresh=MemberSession(origin,f)
            assert fresh.ready()['revision']==base
            assert 'Cell_admitted_value' in instruction_text(fresh,12)


def test_region_generation_refuses_a_missing_declaration_buffer(call_routine):
    from amiga_reversing.tools import definition_checkpoint as dc,source_definition_records as records
    d=call_routine.document();units=[next(u for u in reversed(d['source_selections']) if u['kind']=='instruction')]
    dll=dc.cb._platform_file_dll(dc.ROOT);g=records.Globals();g.declaration_count=1
    with pytest.raises(scopes.WiderAnalysisRequired,match='region source bundle requires wider analysis'):
        scopes.region_bundle(call_routine.original.read_bytes(),units,d['policy'],d['policy'],[],[],[],[],dll,
            d['context']['load_address'],source_imports=g,nominal_type_ids=list(range(1,len(d['policy']['custom_structs'])+1)))


@pytest.mark.parametrize('damage',['duplicate','foreign'])
def test_call_nominal_import_identity_cannot_be_forged(tmp_path,call_routine,damage):
    from tests.restore_workflow.cases import OperationRefusal
    native=scopes.region_bundle
    with normal_active_call(tmp_path,call_routine.document()['policy'],False) as (client,f,_):
        normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'admitted_value'})
        base=client.ready()['revision'];seen=[];refused=[]
        value=copy.deepcopy(f['call_contract']);value['results']=[]
        for row in value['effects']['registers']['locations']:
            if row['location']['register']=='A2':row['effect']='clobbered'
        def invalid(*args,**kwargs):
            if kwargs.get('source_imports') is not None:
                ids=list(kwargs['nominal_type_ids']);assert len(ids)>1
                if damage=='duplicate':ids[1]=ids[0]
                else:ids[0]=65535;assert 65535 not in kwargs['nominal_type_ids']
                kwargs['nominal_type_ids']=ids;seen.append(1)
            try:return native(*args,**kwargs)
            except scopes.WiderAnalysisRequired as error:
                assert 'region source bundle requires wider analysis' in str(error)
                refused.append(str(error));raise
        with patch.object(scopes,'region_bundle',invalid):
            try:changed=replace_call_effect(client,f,False,value)
            except OperationRefusal:
                assert seen and refused and client.ready()['revision']==base
                return
        assert seen and refused and changed['job']['scope']=='whole_accepted_cfg_reconciliation'
        assert 'region source bundle requires wider analysis' in changed['job']['region_preflight_refusal']
        assert 'Cell_admitted_value' not in instruction_text(client,12)
        clean_context_agreement(f,False)
        undo(client,changed['action']);assert client.ready()['revision']==base

@pytest.mark.parametrize('disk',[False,True])
def test_owned_scope_uses_keyed_label_dependencies_not_family_serialization(tmp_path,call_routine,disk,record_property):
    from amiga_reversing.tools import definition_group_index as index
    from tests.restore_workflow.scope import measured,set_phase
    with normal_active_call(tmp_path,call_routine.document()['policy'],disk,64) as (client,f,_):
        normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'admitted_value'})
        base=client.ready()['revision'];identity=index.logical_identity
        proof=normal_owner(f,disk).value(scopes.PREFIX+'Cell')
        assert proof['label_reads']['schema']==scopes.LABEL_DEPENDENCIES
        def no_family(group):
            if group.get('path')==['source_globals','labels']:
                raise AssertionError('ordinary owned-cell scope serialized the complete label family')
            return identity(group)
        set_phase('keyed_label_scope')
        with measured(read_sets=True,allocation_counts=True) as work,patch.object(index,'logical_identity',no_family):
            saved=normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'keyed_value'})
            assert 'Cell_keyed_value' in instruction_text(client,12)
            assert 'Cell_keyed_value' in instruction_text(client,18)
        assert saved['job']['reconciliation']['ordinary_work']['whole_owner_document_materialized'] is False
        clean_context_agreement(f,disk)
        with fresh_server() as (origin,_):
            fresh=MemberSession(origin,f)
            assert 'Cell_keyed_value' in instruction_text(fresh,12)
            undo(fresh,saved['action']);assert fresh.ready()['revision']==base
        record_property('keyed_label_scope',{'disk':disk,'work':work,'exact_reopen_inverse':True})
