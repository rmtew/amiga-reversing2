"""Type identities move typed consumers, never unrelated authored strings."""
import copy
import json
from dataclasses import replace

from amiga_reversing.disasm import target_metadata as tm
from tests.test_current_definition_intents import apply
from tests.restore_workflow.fixture import ROOT, nominal_pair_metadata, project_fixture, real_server
from tests.restore_workflow.run import Session
from tests.restore_workflow.cases import mutate, source, clean_reopen_agreement, undo, prepare_record
from amiga_reversing.disasm import restoration_current as current


def metadata_with_references(fixture):
    base=tm.TargetMetadata.from_dict(json.loads((fixture['root']/'target_metadata.json').read_text()))
    origin=tm.TargetMetadataSeedOrigin.MANUAL_ANALYSIS
    status=tm.TargetMetadataReviewStatus.SEEDED
    provenance=dict(seed_origin=origin,review_status=status,citation='Pair')
    pair=base.custom_structs[0]
    pointer=tm.CustomStructFieldMetadata('Pair','LONG',0,4,pointer_struct='Pair',value_kind='struct_pointer')
    nested=tm.CustomStructFieldMetadata('nested','STRUCT',4,4,struct='Pair')
    wrapper=replace(pair,name='Wrapper',size=8,fields=(pointer,nested))
    inherited=replace(pair,name='Inherited',base_struct='Pair',tag_root_struct='Pair',tag_offset=0,tag_value=1)
    effects=tm.FunctionSummaryEffectsMetadata(1,'unknown','unknown','unknown')
    abi=tm.FunctionSummaryAbiLocationMetadata('register',4,register='A0')
    summary=tm.FunctionSummaryMetadata('Pair',0,'direct',
        (tm.FunctionSummaryInputMetadata(abi,'struct_ptr','Pair'),),(),effects,'Pair',entry_offset=0)
    custom={'binding_kind':'custom_struct','bound_type_id':'Pair'}
    platform={'binding_kind':'platform_struct','bound_type_id':'Pair'}
    elements=tuple(tm.DataBlockElementMetadata('Pair',n*4,4,tm.DataBlockElementKind.STRUCT,
                      type_binding=binding,name='Pair',**provenance) for n,binding in enumerate((custom,platform)))
    layout=tm.DataBlockLayoutMetadata('Pair',0,28,36,elements=elements,name='Pair',**provenance)
    return replace(base,custom_structs=(pair,wrapper,inherited),function_summaries=(summary,),
        seeded_entities=(tm.SeededEntityMetadata(28,struct_name='Pair',pointer_struct='Pair',name='Pair',comment='Pair',**provenance),),
        absolute_storage_slots=(tm.AbsoluteStorageSlotMetadata(address=0x2000,symbol='Pair',storage_kind=tm.RssetLayoutStorageKind.STRUCT_POINTER,pointer_struct='Pair',**provenance),),
        rsset_layout_regions=(tm.RssetLayoutRegionMetadata(offset=4,struct_name='Pair',pointer_struct='Pair',symbol='Pair',**provenance),),
        data_block_layouts=(layout,))


def test_shared_type_intent_moves_all_schema_references_and_exact_inverse():
    with project_fixture(metadata_fields=nominal_pair_metadata()) as fixture:
        base=metadata_with_references(fixture);before=copy.deepcopy(base)
        renamed,effect=apply(fixture,base,'target.custom_struct.rename',{'previous_name':'Pair','name':'RenamedPair'})
        assert renamed.entry_register_seeds[0].struct_name=='RenamedPair'
        assert renamed.function_summaries[0].inputs[0].struct_name=='RenamedPair'
        assert renamed.function_summaries[0].effects==base.function_summaries[0].effects
        assert renamed.custom_structs[1].fields[0].pointer_struct=='RenamedPair'
        assert renamed.custom_structs[1].fields[1].struct=='RenamedPair'
        assert renamed.custom_structs[2].base_struct==renamed.custom_structs[2].tag_root_struct=='RenamedPair'
        assert renamed.seeded_entities[0].struct_name==renamed.seeded_entities[0].pointer_struct=='RenamedPair'
        assert renamed.absolute_storage_slots[0].pointer_struct=='RenamedPair'
        assert renamed.rsset_layout_regions[0].struct_name==renamed.rsset_layout_regions[0].pointer_struct=='RenamedPair'
        assert renamed.data_block_layouts[0].elements[0].type_binding['bound_type_id']=='RenamedPair'
        assert renamed.data_block_layouts[0].elements[1]==base.data_block_layouts[0].elements[1]
        assert renamed.function_summaries[0].note==renamed.function_summaries[0].function_summary_id=='Pair'
        assert renamed.seeded_entities[0].name==renamed.seeded_entities[0].comment=='Pair'
        assert renamed.custom_structs[1].fields[0].name=='Pair'
        assert set(effect['changed_definition_fields'])=={'custom_structs','entry_register_seeds','function_summaries',
            'seeded_entities','absolute_storage_slots','rsset_layout_regions','data_block_layouts'}
        inverse,_=apply(fixture,renamed,'target.custom_struct.rename',{'previous_name':'RenamedPair','name':'Pair'})
        assert inverse==base==before


def test_normal_rename_nominal_consumers_reopen_and_undo_keeps_independent_note():
    with project_fixture(metadata_fields=nominal_pair_metadata(entry=22)) as fixture,real_server() as origin:
        client=Session(origin,fixture);initial=client.call('state',migrate_current_definitions=True)
        before=source(client)
        renamed=mutate(client,'target.custom_struct.rename',{'previous_name':'Pair','name':'RenamedPair'})
        assert 'RenamedPair_second(a0)' in source(client)
        clean_reopen_agreement(client)
        mutate(client,'comment.edit',{'text':'Independent reader note.'},offset=12)
        undo(client,renamed['action'])
        restored=source(client)
        assert 'Pair_second(a0)' in restored and 'RenamedPair' not in restored
        assert 'Independent reader note.' in restored
        clean_reopen_agreement(client)
        fresh=current.open_current(fixture['root'],project_root=ROOT)
        assert fresh.value('policy/entry_register_seeds')[0]['struct_name']=='Pair'


def test_normal_record_binding_rename_recomposes_and_reopens_without_flattening():
    with project_fixture() as fixture,real_server() as origin:
        client=Session(origin,fixture);client.call('state',migrate_current_definitions=True)
        prepare_record(client,watch_binding=True)
        before=source(client);base=client.ready()['revision']
        renamed=mutate(client,'target.custom_struct.rename',{'previous_name':'Pair','name':'RenamedPair'})
        assert 'RenamedPair_second(a0)' in source(client)
        clean_reopen_agreement(client)
        fresh=current.open_current(fixture['root'],project_root=ROOT)
        binding=fresh.value('policy/data_block_layouts')[0]['elements'][0]
        assert binding['array_count']==2 and binding['array_stride']==4 and binding['width']==8
        assert binding['type_binding']['bound_type_id']=='RenamedPair'
        # Explicit frozen proof is separate from the ordinary semantic save.
        proof=client.call('verify',expected_revision=fresh.revision)
        assert proof['exact'] and proof['framework_exact']
        assert proof['frozen_revision']==fresh.revision
        assert proof['original_sha256']==proof['output_sha256']
        undo(client,renamed['action'])
        assert source(client)==before and client.ready()['revision']==base
        clean_reopen_agreement(client)


def test_atomic_chained_identity_moves_keep_owner_and_inverse():
    with project_fixture() as fixture,real_server() as origin:
        client=Session(origin,fixture);client.call('state',migrate_current_definitions=True)
        prepare_record(client)
        before=source(client);base=client.ready()['revision'];row=client.call('inspect',source_offset=12)
        entries=[{'command_id':'target.custom_struct.rename','context':{'kind':'target'},
                  'parameters':{'previous_name':old,'name':new},
                  'evidence':{'reason':'Same accepted scalar identity and consumers.',
                              'evidence_refs':[row['locator']['row_key']]}}
                 for old,new in (('Pair','TemporaryPair'),('TemporaryPair','FinalPair'))]
        result=client.complete(client.call('interpret_batch',expected_revision=base,entries=entries))
        assert 'FinalPair_second(a0)' in source(client) and 'TemporaryPair' not in source(client)
        clean_reopen_agreement(client)
        undo(client,result['actions'][0])
        assert source(client)==before and client.ready()['revision']==base


def test_identity_move_cannot_admit_materialized_shape_change_or_partial_save():
    import pytest
    from tests.restore_workflow.cases import OperationRefusal
    with project_fixture() as fixture,real_server() as origin:
        client=Session(origin,fixture);client.call('state',migrate_current_definitions=True)
        prepare_record(client)
        before=source(client);base=client.ready()['revision'];row=client.call('inspect',source_offset=12)
        evidence={'reason':'Negative control for identity versus shape.', 'evidence_refs':[row['locator']['row_key']]}
        entries=[{'command_id':'target.custom_struct.rename','context':{'kind':'target'},
                  'parameters':{'previous_name':'Pair','name':'RenamedPair'},'evidence':evidence},
                 {'command_id':'target.custom_struct_field.remove','context':{'kind':'target'},
                  'parameters':{'struct_name':'RenamedPair','offset':2},'evidence':evidence}]
        with pytest.raises(OperationRefusal,match='materialized|record'):
            client.complete(client.call('interpret_batch',expected_revision=base,entries=entries))
        assert source(client)==before and client.ready()['revision']==base


def test_equivalent_name_does_not_erase_nested_or_pointer_scope_limit():
    import pytest
    from amiga_reversing.disasm.restoration_current_semantics import _check_type_scope
    with project_fixture(metadata_fields=nominal_pair_metadata()) as fixture:
        before=metadata_with_references(fixture)
        changed,_=apply(fixture,before,'target.custom_struct.rename',{'previous_name':'Pair','name':'RenamedPair'})
        wire=tm.target_metadata_json_payload(changed)
        with pytest.raises(ValueError,match='pointer/nested|nested type'):
            _check_type_scope(tm.target_metadata_json_payload(before),wire,equivalent_identities={'Pair','RenamedPair'})


def test_current_reducer_and_existing_projector_share_nominal_identity_semantics():
    from unittest.mock import patch
    from amiga_reversing.disasm import manual_actions, effective_metadata
    from amiga_reversing.disasm.binary_source import resolve_target_binary_source
    with project_fixture(metadata_fields=nominal_pair_metadata(entry=22)) as fixture:
        before=tm.TargetMetadata.from_dict(json.loads((fixture['root']/'target_metadata.json').read_text()))
        real=manual_actions._reduce_action_records;projections=[]
        def capture(*args,**kwargs):
            result=real(*args,**kwargs);projections.append(result);return result
        with patch.object(manual_actions,'_reduce_action_records',capture):
            changed,_=apply(fixture,before,'target.custom_struct.rename',{'previous_name':'Pair','name':'RenamedPair'})
        projected=effective_metadata._apply_manual_seed_projection(fixture['root'],before,projection=projections[0],
            binary_source=resolve_target_binary_source(fixture['root'],ROOT))
        assert projected==changed
