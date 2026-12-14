"""Broad type identity edits must use complete keyed ownership, not full owner DTOs."""
import json
import pytest
from tests.test_restore_append_semantic_generation import edit,forbid_components
from tests.restore_workflow.persistent_session import fixture_case
from tests.restore_workflow.fixture import real_server,fresh_server,ROOT
from tests.restore_workflow.run import Session
from amiga_reversing.tools import definition_resources as resources,definition_type_scopes as scopes
from amiga_reversing.tools import definition_append_current as primary
from amiga_reversing.disasm import restoration_append as append

@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('count',[0,64])
def test_normal_type_rename_consumes_closed_owned_frontier(tmp_path,disk,count,monkeypatch,record_property):
    forbid_components(monkeypatch)
    with fixture_case(tmp_path,disk,extra_code=count) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True,storage_backend='append-first',**route)['revision']
        with resources.operation():
            current=append.open_current(fixture['root'],route,ROOT)
            proof=current.value(scopes.PREFIX+'Pair')
            before=current.document()
            from amiga_reversing.disasm.effective_metadata import reduce_definition_type_intent
            from amiga_reversing.disasm.target_metadata import TargetMetadata
            _,intent=reduce_definition_type_intent(fixture['root'],TargetMetadata.from_dict(before['policy']),'target.custom_struct.rename',{'previous_name':'Pair','name':'RenamedPair'},binary_source=current.store.bound_source,intent_identity='current_definition:'+base)
            expected_policy={**before['policy'],**intent['changed_definition_fields']}
            record_property('type_consumer_inventory',json.dumps({'disk':disk,'count':count,'owner':current.owner,
                'proof':proof,'incoming_types':scopes.incoming_type_dependencies(current.manifest['groups'],'Pair',current=current),
                'entry_consumers':sorted(scopes.type_entries(current,'Pair'))}))
        def no_document(*args,**kw):raise AssertionError('TYPE FRONTIER: whole owner reconstruction is not an affected-output producer')
        with monkeypatch.context() as local:
            local.setattr(primary.AppendCurrent,'document',no_document)
            saved=edit(c,route,'target.custom_struct.rename',{'previous_name':'Pair','name':'RenamedPair'})
            allocations=saved['job']['reconciliation']['ordinary_work']
            assert allocations['native_allocation_instrumentation'] and 0<allocations['native_allocation_calls']<=350
            record_property('type_native_resources',json.dumps(allocations))
            row=c.call('inspect',source_offset=6,include_outgoing_references=True,expected_revision=saved['revision'],**route)
            assert 'RenamedPair_second' in str(row)
        from amiga_reversing.tools import definition_checkpoint as dc
        with resources.operation():
            actual=append.open_current(fixture['root'],route,ROOT).document()
        expected_policy=json.loads(dc.canonical(expected_policy))
        assert actual['policy']==expected_policy
        clean,artifact,_=dc.migrate(fixture['original'] if not disk else current.original,actual['policy'],member=actual['member'],load_address=actual['context']['load_address'],entry_address=actual['context']['entry_address'],capture_source_definitions=True,source_revision='independent-type-frontier-oracle',**({'disk_owner_binding':actual['disk_owner_binding']} if disk else {}))
        try:
            for name in ('source_globals','source_selections'):assert actual[name]==clean[name],name
        finally:artifact.close()
        # The same maintained proof must support a real layout retraction,
        # rather than succeed once and force full-owner reconstruction next.
        with monkeypatch.context() as local:
            local.setattr(primary.AppendCurrent,'document',no_document)
            layout=edit(c,route,'target.custom_struct.edit',{'name':'RenamedPair','size':4,'fields':[{'name':'first','type':'WORD','size':2,'offset':0}]})
            assert 'RenamedPair_second' not in str(c.call('inspect',expected_revision=layout['revision'],source_offset=6,**route))
        with resources.operation():changed=append.open_current(fixture['root'],route,ROOT).document()
        clean,artifact,_=dc.migrate(current.original,changed['policy'],member=changed['member'],source_revision='independent-layout-oracle',capture_source_definitions=True,load_address=changed['context']['load_address'],entry_address=changed['context']['entry_address'],**({'disk_owner_binding':changed['disk_owner_binding']} if disk else {}))
        try:
            for name in ('source_globals','source_selections'):assert changed[name]==clean[name],name
            assert sorted(changed['source_dependencies']['rows'],key=dc.canonical)==sorted(clean['source_dependencies']['rows'],key=dc.canonical)
        finally:artifact.close()
        assert c.call('rollback',expected_revision=layout['revision'],action_id=layout['action']['action_id'],**route)['revision']==saved['revision']
        with fresh_server() as (fresh,_):
            cold=Session(fresh,fixture)
            assert 'RenamedPair_second' in str(cold.call('inspect',expected_revision=saved['revision'],source_offset=6,include_outgoing_references=True,**route))
            assert cold.call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'],**route)['revision']==base

@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('shared',[False,True])
def test_type_frontier_composes_other_owner_and_refuses_shared_definition(tmp_path,disk,shared,monkeypatch):
    import threading
    from amiga_reversing.tools import definition_region_storage as regions
    from tests.restore_workflow.cases import OperationRefusal
    with fixture_case(tmp_path,disk) as (fixture,route),real_server() as origin:
        first=Session(origin,fixture);second=Session(origin,fixture)
        base=first.call('state',migrate_current_definitions=True,storage_backend='append-first',**route)['revision']
        entered,released=threading.Event(),threading.Event();evaluate=regions.evaluate;claimed=[]
        def gated(*a,**kw):
            result=evaluate(*a,**kw)
            if not claimed:
                claimed.append(True);entered.set();assert released.wait(30)
            return result
        row=first.call('inspect',expected_revision=base,source_offset=6,**route)
        with monkeypatch.context() as local:
            local.setattr(regions,'evaluate',gated)
            pending=first.call('interpret',expected_revision=base,command_id='target.custom_struct.rename',context={'kind':'target'},parameters={'previous_name':'Pair','name':'RenamedPair'},evidence={'reason':'Explicit owned rename.','evidence_refs':[row['locator']['row_key']]},**route)
            assert entered.wait(15)
            try:
                observed=second.call('inspect',expected_revision=base,source_offset=12,**route)
                if shared:other=edit(second,route,'target.custom_struct_field.rename',{'struct_name':'Pair','offset':2,'name':'changed'})
                else:
                    other=second.complete(second.call('interpret',expected_revision=base,command_id='target.code.register_seed.add',context={'kind':'target'},parameters={'hunk':0,'addr':12,'register':'A1','struct_name':'Other'},evidence={'reason':'Disjoint actual Other input.','evidence_refs':[observed['locator']['row_key']]},**route),**({'member_id':'main'} if disk else {}))
                assert not released.is_set()
            finally:released.set()
            if shared:
                with pytest.raises(OperationRefusal,match='conflict|changed'):first.complete(pending,**({'member_id':'main'} if disk else {}))
            else:
                saved=first.complete(pending,**({'member_id':'main'} if disk else {}))
                assert saved['job']['discarded_work']==saved['job']['retried_work']==0
                assert 'Other_extra' in str(second.call('inspect',source_offset=12,expected_revision=saved['revision'],**route))
                undone=second.call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'],**route)
                assert 'Pair_second' in str(second.call('inspect',source_offset=6,expected_revision=undone['revision'],**route))
                assert 'Other_extra' in str(second.call('inspect',source_offset=12,expected_revision=undone['revision'],**route))


@pytest.mark.parametrize('damage',['missing','unknown','omitted_site','other_owner'])
def test_type_frontier_cannot_bless_missing_or_incomplete_ownership(tmp_path,damage,monkeypatch):
    from amiga_reversing.tools.definition_mutation_batch import scalar_replacement,MutationBatch
    from tests.restore_workflow.cases import OperationRefusal
    with fixture_case(tmp_path,False) as (fixture,route),real_server() as origin:
        client=Session(origin,fixture);client.call('state',migrate_current_definitions=True,storage_backend='append-first')
        with resources.operation():
            current=append.open_current(fixture['root'],route,ROOT);name=scopes.PREFIX+'Pair';proof=current.value(name)
            if damage=='missing':proof.pop('type_consumers')
            else:
                inventory=proof['type_consumers']
                if damage=='unknown':inventory['state']='unknown'
                elif damage=='omitted_site':inventory['source_sites']=[]
                else:inventory['owner']='same-address-other-owner'
            current.store.commit(primary.selected_replacement(current,name,current.value(name),proof),expected=current.root_binding)
        def no_wider(*a,**kw):raise AssertionError('explicit wider type ownership required')
        with monkeypatch.context() as local:
            local.setattr(primary.AppendCurrent,'document',no_wider)
            with pytest.raises(OperationRefusal,match='wider type ownership'):
                edit(client,route,'target.custom_struct.rename',{'previous_name':'Pair','name':'RenamedPair'})

@pytest.mark.parametrize('operation',['add','remove'])
def test_type_only_edit_requires_owned_declaration_generation_without_code(tmp_path,operation,monkeypatch,record_property):
    """Retained red: no instruction may be borrowed to fabricate empty closure."""
    from tests.restore_workflow.cases import OperationRefusal
    with fixture_case(tmp_path,False) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True,storage_backend='append-first')['revision']
        def no_owner(*a,**kw):raise AssertionError('TYPE-ONLY OUTPUT: shared producer needs an owned empty-code declaration generation')
        parameters=({'name':'NewType','size':2,'fields':[{'name':'value','type':'WORD','size':2,'offset':0}]} if operation=='add' else {'name':'Other'})
        with monkeypatch.context() as local:
            local.setattr(primary.AppendCurrent,'document',no_owner)
            try:edit(c,route,'target.custom_struct.'+operation,parameters)
            except OperationRefusal as error:
                assert c.call('state')['revision']==base
                record_property('type_only_blocker',str(error));raise


def test_type_namespace_collision_refuses_without_full_owner(tmp_path,monkeypatch):
    from tests.restore_workflow.cases import OperationRefusal
    with fixture_case(tmp_path,False) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True,storage_backend='append-first')['revision']
        def no_owner(*a,**kw):raise AssertionError('collision must be resolved before full generation')
        with monkeypatch.context() as local:
            local.setattr(primary.AppendCurrent,'document',no_owner)
            with pytest.raises(OperationRefusal,match='collision'):
                edit(c,route,'target.custom_struct.rename',{'previous_name':'Pair','name':'Other'})
        assert c.call('state')['revision']==base


def test_ordered_native_contribution_cannot_duplicate_retained_sizeof(tmp_path,monkeypatch):
    from amiga_reversing.tools.definition_mutation_batch import MutationBatch
    from tests.restore_workflow.cases import OperationRefusal
    with fixture_case(tmp_path,False) as (fixture,route),real_server() as origin:
        client=Session(origin,fixture);base=client.call('state',migrate_current_definitions=True,storage_backend='append-first')['revision']
        prepare=MutationBatch.prepare.__func__
        def omit(cls,*args,**kw):
            semantic=dict(kw.get('semantic') or {})
            blocks=semantic.get('declaration_order_blocks')
            if blocks:
                blocks=[dict(b) for b in blocks];blocks[0]['before']=blocks[0]['before'][1:]
                semantic['declaration_order_blocks']=blocks;kw['semantic']=semantic
            return prepare(cls,*args,**kw)
        with monkeypatch.context() as local:
            local.setattr(MutationBatch,'prepare',classmethod(omit))
            with pytest.raises(OperationRefusal,match='order|contribution'):
                edit(client,route,'target.custom_struct.edit',{'name':'Pair','size':4,'fields':[{'name':'first','type':'WORD','size':2,'offset':0}]})
        assert client.call('state')['revision']==base


@pytest.mark.parametrize('disk',[False,True])
def test_type_rename_never_reads_unrelated_source_payload(tmp_path,disk,monkeypatch,record_property):
    from amiga_reversing.tools.definition_append_store import AppendStore
    with fixture_case(tmp_path,disk,extra_code=64) as (fixture,route),real_server() as origin:
        client=Session(origin,fixture);client.call('state',migrate_current_definitions=True,storage_backend='append-first',**route)
        read=AppendStore.value;seen=[]
        def selected(store,key,ref):
            if primary.SEP+'r'+primary.SEP+'accepted_source_program'+primary.SEP in key:
                offset=int(key.rsplit(':',1)[1],16);seen.append(offset)
                assert offset in (6,10),'unrelated accepted source body read'
            return read(store,key,ref)
        with monkeypatch.context() as local:
            local.setattr(AppendStore,'value',selected)
            saved=edit(client,route,'target.custom_struct.rename',{'previous_name':'Pair','name':'RenamedPair'})
            assert 'RenamedPair_second' in str(client.call('inspect',expected_revision=saved['revision'],source_offset=6,include_outgoing_references=True,**route))
        assert seen;record_property('type_payload_reads',json.dumps({'disk':disk,'source_offsets':sorted(set(seen))}))

@pytest.mark.parametrize('disk',[False,True])
def test_active_type_rename_requires_owned_outside_reader_frontier(tmp_path,disk,monkeypatch,record_property):
    """Retained red for the actual caller/storage/outside-reader subsystem."""
    from tests.test_restore_append_region_frontier import case,Client,admit
    from tests.restore_workflow.cases import OperationRefusal
    with case(tmp_path,disk) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);base=admit(client)
        row=client.call('inspect',expected_revision=base,source_offset=start+44,include_outgoing_references=True)
        assert 'Pair_second' in str(row)
        def no_owner(*a,**kw):raise AssertionError('TYPE OUTSIDE READER: accepted call/storage type frontier is not complete')
        with monkeypatch.context() as local:
            local.setattr(primary.AppendCurrent,'document',no_owner)
            try:
                saved=client.complete(client.call('interpret',expected_revision=base,command_id='target.custom_struct.rename',context={'kind':'target'},parameters={'previous_name':'Pair','name':'RenamedPair'},evidence={'reason':'Actual imported type in a dependent outside reader.','evidence_refs':[row['locator']['row_key']]}))
                assert 'RenamedPair_second' in str(client.call('inspect',expected_revision=saved['revision'],source_offset=start+44))
            except OperationRefusal as error:
                assert client.call('state')['revision']==base
                record_property('type_outside_blocker',str(error));raise

@pytest.mark.parametrize('disk',[False,True])
def test_selected_type_slots_are_bound_to_the_actual_producer_order(tmp_path,disk,monkeypatch):
    with fixture_case(tmp_path,disk,additional_entry_register_seeds=({'entry_offset':12,'register':'A1','struct_name':'Other'},)) as (fixture,route),real_server() as origin:
        client=Session(origin,fixture);client.call('state',migrate_current_definitions=True,storage_backend='append-first',**route)
        def no_owner(*a,**kw):raise AssertionError('selected Other slot must not require whole owner projection')
        with monkeypatch.context() as local:
            local.setattr(primary.AppendCurrent,'document',no_owner)
            saved=edit(client,route,'target.custom_struct_field.rename',{'struct_name':'Other','offset':2,'name':'updated'})
            assert 'Other_updated' in str(client.call('inspect',source_offset=12,expected_revision=saved['revision'],**route))
        from amiga_reversing.tools import definition_checkpoint as dc
        with resources.operation():current=append.open_current(fixture['root'],route,ROOT);actual=current.document()
        clean,artifact,_=dc.migrate(current.original,actual['policy'],member=actual['member'],source_revision='independent-selected-type-slots',capture_source_definitions=True,load_address=actual['context']['load_address'],entry_address=actual['context']['entry_address'],**({'disk_owner_binding':actual['disk_owner_binding']} if disk else {}))
        try:
            for name in ('source_globals','source_selections'):assert actual[name]==clean[name]
            assert sorted(actual['source_dependencies']['rows'],key=dc.canonical)==sorted(clean['source_dependencies']['rows'],key=dc.canonical)
        finally:artifact.close()


def test_owned_declaration_order_changes_even_when_keys_do_not(tmp_path):
    from amiga_reversing.tools import definition_checkpoint as dc
    with fixture_case(tmp_path,False) as (fixture,route),real_server() as origin:
        client=Session(origin,fixture);client.call('state',migrate_current_definitions=True,storage_backend='append-first')
        edit(client,route,'target.custom_struct_field.add',{'struct_name':'Pair','offset':0,'name':'first','type':'WORD','size':2})
        saved=edit(client,route,'target.custom_struct.edit',{'name':'Pair','size':4,'fields':[{'name':'first','type':'WORD','size':2,'offset':0},{'name':'second','type':'WORD','size':2,'offset':2}]})
        with resources.operation():current=append.open_current(fixture['root'],route,ROOT);actual=current.document()
        clean,artifact,_=dc.migrate(current.original,actual['policy'],member=actual['member'],source_revision='independent-same-keys-order',capture_source_definitions=True,load_address=actual['context']['load_address'],entry_address=actual['context']['entry_address'])
        try:assert actual['source_globals']['declarations']==clean['source_globals']['declarations']
        finally:artifact.close()
