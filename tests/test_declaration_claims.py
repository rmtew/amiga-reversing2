"""Portable declaration identity is distinct from frozen emission order."""
from amiga_reversing.tools import definition_owned_program as owned_program
import copy
import json
import time
import pytest
from amiga_reversing.tools import source_symbol_program as symbols,definition_checkpoint as dc
from tests.test_definition_call_inputs import call_routine

PROFILE='source-declaration-claims-v1'

@pytest.mark.parametrize('schema',[symbols.LEGACY_SCHEMA,symbols.PREVIOUS_SCHEMA])
def test_older_source_contract_requires_its_own_admission(schema):
    from types import SimpleNamespace
    current=SimpleNamespace(manifest={'groups':{symbols.GROUP:{'header':{'schema':schema}}}},
        document=lambda:pytest.fail('declaration-only migration interpreted an older source contract'))
    assert symbols.declaration_migration(current)=={}

def test_native_capture_owns_declaration_claims_not_global_positions(call_routine,record_property):
    document=symbols.capture(call_routine.document())
    program=document['source_globals']['symbol_program']
    record_property('declaration_identity_baseline',{'profile':program.get('declaration_identity'),
        'declaration_count':len(document['source_globals']['declarations']),
        'nominal_symbols':sum(r['origin']==2 for r in program['symbols']),
        'kind2_uses':sum(r['kind']==2 for r in program['uses'])})
    assert program.get('declaration_identity')==PROFILE,'native capture still binds declaration emission ordinals'
    assert all('declaration_ordinal' not in r and isinstance(r.get('declaration_key'),str)
               for r in program['symbols'] if r['origin']==2)
    assert all(isinstance(r['row'],str) for r in program['uses'] if r['kind']==2)


def legacy_declarations(document):
    value=copy.deepcopy(document);program=value['source_globals']['symbol_program']
    positions={symbols.declaration_key(r):n for n,r in enumerate(value['source_globals']['declarations'])
               if r.get('kind')==1 and r.get('has_source_target') or r.get('kind')==3 and r.get('nominal_type_plus_one')}
    for row in program['symbols']:
        if 'declaration_key' in row:row['declaration_ordinal']=positions[row.pop('declaration_key')]
    for row in program['uses']:
        if row['kind']==2:row['row']=positions[row['row']]
    program.pop('declaration_identity',None)
    return symbols._seal(value)


def packages(document,original):
    from amiga_reversing.tools import source_definition_records as sr
    artifact=sr.open_source_artifact(symbols._seal(document),original)
    try:return artifact.source_package_payload()
    finally:artifact.close()


def test_claim_reorder_insert_remove_is_emitter_only_and_exact(call_routine):
    document=symbols.capture(call_routine.document());before=packages(document,call_routine.original)
    value=copy.deepcopy(document);declarations=value['source_globals']['declarations']
    removed=declarations.pop(0);claim=symbols.declaration_key(removed)
    program=value['source_globals']['symbol_program']
    uses=[u for u in program['uses'] if u['kind']==2 and u['row']==claim]
    assert uses and removed['kind']==1
    program['uses']=[u for u in program['uses'] if not (u['kind']==2 and u['row']==claim)]
    for candidate in (value,):
        assert packages(candidate,call_routine.original)==packages(legacy_declarations(candidate),call_routine.original)
        text=packages(candidate,call_routine.original)['source_text']
        raw,_=dc.cb.assemble_platform_source_text_with_c_backend('amiga-raw',text,project_root=dc.ROOT)
        assert raw==call_routine.raw
    # Reinsert the unrelated export after the nominal declarations, then reverse
    # the entire emission order. Claims/nominal symbol definitions do not move.
    declarations.append(removed);program['uses'].extend(uses)
    declarations.reverse()
    assert {r['name']:r for r in program['symbols']}=={r['name']:r for r in document['source_globals']['symbol_program']['symbols']}
    assert packages(value,call_routine.original)==packages(legacy_declarations(value),call_routine.original)
    raw,_=dc.cb.assemble_platform_source_text_with_c_backend('amiga-raw',packages(value,call_routine.original)['source_text'],project_root=dc.ROOT)
    assert raw==call_routine.raw
    assert packages(document,call_routine.original)==before


def test_clean_comparator_preserves_claim_and_use_differences(call_routine):
    from tests.restore_workflow.cases import canonical_source_graph
    value=symbols.capture(call_routine.document())
    a,b=canonical_source_graph(value),canonical_source_graph(legacy_declarations(value))
    for key in ('source_globals','source_selections','source_presentation'):assert a[key]==b[key]
    omitted=copy.deepcopy(value)
    use=next(u for u in omitted['source_globals']['symbol_program']['uses'] if u['kind']==4)
    omitted['source_globals']['symbol_program']['uses'].remove(use)
    assert canonical_source_graph(value)!=canonical_source_graph(omitted)


def test_equal_claims_and_names_are_owner_relative(tmp_path,call_routine):
    from amiga_reversing.tools.definition_revisions import RevisionStore
    from amiga_reversing.disasm.target_metadata import (TargetMetadata,target_metadata_json_payload,
        EntryRegisterSeedMetadata,EntryRegisterSeedKind,CustomStructMetadata,CustomStructFieldMetadata,
        TargetMetadataSeedOrigin,TargetMetadataReviewStatus)
    policy=call_routine.document()['policy']
    metadata=target_metadata_json_payload(TargetMetadata(target_type='raw_binary',
        entry_register_seeds=tuple(EntryRegisterSeedMetadata(**{**r,'kind':EntryRegisterSeedKind.STRUCT_PTR}) for r in policy['entry_register_seeds']),
        custom_structs=tuple(CustomStructMetadata(name=r['name'],size=r['size'],
            fields=tuple(CustomStructFieldMetadata(**{**f,'type':f['type'].upper(),
                'value_kind':'struct_pointer' if f.get('pointer_struct') else 'scalar'}) for f in r['fields']),
            seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,review_status=TargetMetadataReviewStatus.SEEDED,
            citation='Public owner-relative declaration fixture.')
            for r in policy['custom_structs'])))
    metadata=json.loads(dc.canonical(metadata))
    document,artifact,_=dc.migrate(call_routine.original,metadata,member='first',source_revision='public',
        load_address=0,entry_address=0,capture_source_definitions=True)
    artifact.close();first=symbols.capture(document)
    a=RevisionStore(tmp_path/'first').import_current(first,call_routine.original,expected_parent=None)
    second=copy.deepcopy(first);second['member']='same-address-overlay'
    b=RevisionStore(tmp_path/'second').import_current(symbols._seal(second),call_routine.original,expected_parent=None)
    units=[u for u in b.value('source_selections') if u['kind']=='instruction']
    provider=owned_program.SelectedSourceInputs(b,units,b.value('policy/custom_structs'),dc.cb._platform_file_dll(dc.ROOT))
    claim=next(r['declaration_key'] for r in first['source_globals']['symbol_program']['symbols'] if r['name']=='Cell_value')
    assert any(r.get('declaration_key')==claim for r in provider.symbols.values())
    assert a.document()['source_globals']['symbol_program']==b.document()['source_globals']['symbol_program']
    with pytest.raises(ValueError,match='owner/revision differs'):
        owned_program.region_output(a,units,{},inputs=provider)


@pytest.mark.parametrize('bad',['missing','wrong_claim','ambiguous','version'])
def test_invalid_declaration_claims_refuse_without_guessing(call_routine,bad):
    from amiga_reversing.tools import source_definition_records as sr
    value=symbols.capture(call_routine.document());program=value['source_globals']['symbol_program']
    symbol=next(r for r in program['symbols'] if r['origin']==2)
    if bad=='missing':value['source_globals']['declarations']=[r for r in value['source_globals']['declarations']
        if not (r.get('kind')==3 and symbols.declaration_key(r)==symbol['declaration_key'])]
    elif bad=='wrong_claim':symbol['declaration_key']='n:ffffffff:00000000'
    elif bad=='ambiguous':value['source_globals']['declarations'].append(copy.deepcopy(next(r for r in value['source_globals']['declarations'] if r.get('kind')==3)))
    else:program['declaration_identity']='unknown-declaration-identity'
    with pytest.raises(ValueError,match='declaration|canonical'):
        sr.open_source_artifact(symbols._seal(value),call_routine.original)


@pytest.mark.parametrize('disk',[False,True])
def test_normal_identity_migration_keeps_proofs_and_supports_selected_inverse(tmp_path,call_routine,disk,record_property):
    from unittest.mock import patch
    from tests.test_accepted_call_boundary import (normal_active_call,normal_edit,normal_owner,
        replace_call_effect,instruction_text)
    from tests.restore_workflow.fixture import fresh_server
    from tests.test_restore_caller_session import MemberSession
    from tests.restore_workflow.cases import undo
    from amiga_reversing.tools import definition_components as cc
    from tests.restore_workflow.scope import measured,set_phase
    with normal_active_call(tmp_path,call_routine.document()['policy'],disk) as (client,f,_):
        normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'admitted_value'})
        current=normal_owner(f,disk);document=current.document();legacy=legacy_declarations(document)
        old=current.store.import_current(legacy,current.original,expected_parent=current.revision)
        before=client.ready()['revision'];views=old.value('source_routine_inputs')
        artifact_calls=[]
        def discovery(*a,**k):artifact_calls.append(1);raise AssertionError('encoding migration ran whole-member discovery')
        set_phase('identity_migration');began=time.perf_counter()
        with measured(read_sets=True,allocation_counts=True) as work,patch.object(dc,'open_artifact',discovery),patch.object(dc,'reconcile_artifact',discovery):
            migrated=client.call('state',migrate_current_definitions=True,expected_revision=before,
                                **({'media_paths':f['media_paths']} if disk else {}))
        elapsed=time.perf_counter()-began
        assert migrated['revision']!=before and not artifact_calls
        current=normal_owner(f,disk)
        assert current.manifest['groups'][symbols.GROUP]['header']['declaration_identity']==PROFILE
        assert current.value('source_routine_inputs')==views,'encoding admission silently refreshed logical proof'
        source_before=packages(old.document(),old.original)
        assert packages(current.document(),current.original)==source_before
        record_property('declaration_identity_migration',{'disk':disk,'seconds':elapsed,
            'old_program_bytes':len(dc.canonical(legacy['source_globals']['symbol_program'])),
            'new_program_bytes':len(dc.canonical(current.document()['source_globals']['symbol_program'])),
            'logical_proofs_unchanged':True,'discovery_calls':len(artifact_calls),
            'work':{phase:{k:v for k,v in counters.items() if isinstance(v,(int,float,bool))} for phase,counters in work.items()}})
        base=client.ready()['revision'];contract=copy.deepcopy(f['call_contract']);contract['results']=[]
        for row in contract['effects']['registers']['locations']:
            if row['location']['register']=='A2':row['effect']='clobbered'
        saved=replace_call_effect(client,f,disk,contract)
        assert saved['job']['scope']=='owned_region_storage_outputs'
        assert saved['job']['reconciliation']['ordinary_work']['selected_input_work']['declaration_prefix_rows']==0
        with fresh_server() as (origin,_):
            fresh=MemberSession(origin,f)
            assert 'Cell_admitted_value' not in instruction_text(fresh,12)
            undo(fresh,saved['action']);assert fresh.ready()['revision']==base
