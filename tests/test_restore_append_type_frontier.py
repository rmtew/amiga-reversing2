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

@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('count',[0,64])
@pytest.mark.parametrize('operation',['add','remove','rename'])
def test_type_only_edit_requires_owned_declaration_generation_without_code(tmp_path,operation,disk,count,monkeypatch,record_property):
    """Real native declaration ownership; no instruction stands in for empty code."""
    from amiga_reversing.tools import definition_checkpoint as dc,definition_owned_program as owned
    with fixture_case(tmp_path,disk,extra_types=count) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True,storage_backend='append-first',**route)['revision']
        with resources.operation():
            current=append.open_current(fixture['root'],route,ROOT)
            source_identity=scopes.declaration_source_identity(current)
            original=current.original
            before=current.document()
        def no_owner(*a,**kw):raise AssertionError('TYPE-ONLY OUTPUT: shared producer needs an owned empty-code declaration generation')
        parameters=({'name':'NewType','size':2,'fields':[{'name':'value','type':'WORD','size':2,'offset':0}]} if operation=='add' else {'name':'Other'} if operation=='remove' else {'previous_name':'Other','name':'RenamedOther'})
        from tests.restore_workflow.scope import measured,set_phase
        from tests.restore_workflow.index_budget import violations
        from amiga_reversing.tools.definition_append_store import AppendStore
        read=AppendStore.value;payloads=[]
        def selected(store,key,reference,**kwargs):
            if primary.SEP+'r'+primary.SEP+owned.GROUP+primary.SEP in key:payloads.append(key)
            return read(store,key,reference,**kwargs)
        with monkeypatch.context() as local:
            local.setattr(primary.AppendCurrent,'document',no_owner)
            local.setattr(AppendStore,'value',selected)
            with measured(read_sets=True,allocation_counts=True) as measured_work:
                set_phase('declaration_save')
                saved=edit(c,route,'target.custom_struct.'+operation,parameters)
                set_phase('declaration_current')
                row=c.call('inspect',source_offset=6,include_outgoing_references=True,expected_revision=saved['revision'],**route)
            assert 'Pair_second' in str(row)
        assert payloads and all(k.endswith((':00000006',':0000000a')) for k in payloads),payloads
        record_property('declaration_index_work',json.dumps(measured_work))
        assert not violations(measured_work),violations(measured_work)
        work=saved['job']['reconciliation'];record_property('declaration_work',json.dumps(work))
        assert work['ordinary_work']['decoded_instruction_visits']==0
        assert work['ordinary_work']['native_allocation_instrumentation']
        assert 0<work['ordinary_work']['native_allocation_calls']<=350
        assert work['accepted_region_work'][0]['code_contribution']=={'state':'complete_empty','count':0}
        with resources.operation():
            current=append.open_current(fixture['root'],route,ROOT);actual=current.document()
            assert scopes.declaration_source_identity(current)==source_identity
            assert actual['source_selections']==before['source_selections']
            assert actual['source_dependencies']==before['source_dependencies']
        clean,artifact,_=dc.migrate(original,actual['policy'],member=actual['member'],source_revision='independent-declaration-oracle',capture_source_definitions=True,load_address=actual['context']['load_address'],entry_address=actual['context']['entry_address'],**({'disk_owner_binding':actual['disk_owner_binding']} if disk else {}))
        try:
            assert actual['source_globals']==clean['source_globals']
            assert actual['source_selections']==clean['source_selections']
        finally:artifact.close()
        with fresh_server() as (fresh,_):
            cold=Session(fresh,fixture)
            assert 'Pair_second' in str(cold.call('inspect',source_offset=6,expected_revision=saved['revision'],**route))
            assert cold.call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'],**route)['revision']==base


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
        def selected(store,key,ref,**kwargs):
            if primary.SEP+'r'+primary.SEP+'accepted_source_program'+primary.SEP in key:
                offset=int(key.rsplit(':',1)[1],16);seen.append(offset)
                assert offset in (6,10),'unrelated accepted source body read'
            return read(store,key,ref,**kwargs)
        with monkeypatch.context() as local:
            local.setattr(AppendStore,'value',selected)
            saved=edit(client,route,'target.custom_struct.rename',{'previous_name':'Pair','name':'RenamedPair'})
            assert 'RenamedPair_second' in str(client.call('inspect',expected_revision=saved['revision'],source_offset=6,include_outgoing_references=True,**route))
        assert seen;record_property('type_payload_reads',json.dumps({'disk':disk,'source_offsets':sorted(set(seen))}))

@pytest.mark.parametrize('disk',[False,True])
def test_active_type_rename_requires_owned_outside_reader_frontier(tmp_path,disk,monkeypatch,record_property):
    _active_type_lifecycle(tmp_path,disk,'code',0,monkeypatch,record_property,check_budget=False)


def _active_type_lifecycle(tmp_path,disk,axis,count,monkeypatch,record_property,*,check_budget=True):
    from tests.test_restore_append_region_frontier import case,Client,admit,read_current,oracle
    from tests.restore_workflow.scope import measured,set_phase
    from tests.restore_workflow.index_budget import violations
    from amiga_reversing.tools.definition_append_store import AppendStore
    with case(tmp_path,disk,axis,count) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);base=admit(client)
        with resources.operation():
            current=read_current(fixture);before=current.document()
            from amiga_reversing.disasm.effective_metadata import reduce_definition_type_intent
            from amiga_reversing.disasm.target_metadata import TargetMetadata
            _,intent=reduce_definition_type_intent(fixture['root'],TargetMetadata.from_dict(json.loads(json.dumps(before['policy']))),
                'target.custom_struct.rename',{'previous_name':'Pair','name':'RenamedPair'},binary_source=current.store.bound_source,intent_identity='current_definition:'+base)
            expected_policy={**before['policy'],**json.loads(json.dumps(intent['changed_definition_fields']))}
            frontier=current.value(scopes.PREFIX+'Pair')['region_type_frontier']
            assert frontier['state']=='complete' and len(frontier['regions'])==4
            assert set(frontier['input_only'])=={'00000000'}
        row=client.call('inspect',expected_revision=base,source_offset=start+44,include_outgoing_references=True)
        assert 'Pair_second' in str(row)
        def no_owner(*a,**kw):raise AssertionError('TYPE OUTSIDE READER: accepted call/storage type frontier is not complete')
        reads=[];read=AppendStore.value
        allowed=[(r['start'],r['end']) for r in (frontier['regions']|frontier['input_only']).values()]
        def selected(store,key,reference,**kwargs):
            if primary.SEP+'r'+primary.SEP+'accepted_source_program'+primary.SEP in key:
                offset=int(key.rsplit(':',1)[1],16);reads.append(offset)
                assert any(lo<=offset<hi for lo,hi in allowed),'unrelated type-rename source payload'
            return read(store,key,reference,**kwargs)
        with monkeypatch.context() as local,measured(read_sets=True,allocation_counts=True) as work:
            local.setattr(primary.AppendCurrent,'document',no_owner)
            local.setattr(AppendStore,'value',selected)
            set_phase('active_type_save')
            saved=client.complete(client.call('interpret',expected_revision=base,command_id='target.custom_struct.rename',context={'kind':'target'},parameters={'previous_name':'Pair','name':'RenamedPair'},evidence={'reason':'Actual imported type in a dependent outside reader.','evidence_refs':[row['locator']['row_key']]}))
            set_phase('active_type_current')
            for site in frontier['source_sites']:
                view=client.call('inspect',expected_revision=saved['revision'],source_offset=site,include_outgoing_references=True)
                assert 'RenamedPair_second' in str(view)
                assert view['outgoing_references']['revision']==saved['revision']
        # Pooled parser/read callbacks can outlive the temporary observer hook.
        # Seal the completed normal window before the independent test oracle,
        # restart and inverse. Keep their late events as a separate diagnostic.
        import copy
        raw_work=work;work=copy.deepcopy(work)
        set_phase('active_type_oracle_and_inverse')
        assert reads
        profile=saved['job']['reconciliation']
        assert profile['ordinary_work']['whole_owner_document_materialized'] is False
        with resources.operation():
            actual=read_current(fixture).document()
            assert actual['policy']==expected_policy
            assert not any(r.get('resolved_nominal',{}).get('name')=='Pair' for c in read_current(fixture).value('accepted_source_dependencies') for r in c[3])
        # Independent complete generation is an untimed semantic oracle. Never
        # invoke it from the ordinary edit or to manufacture the selected result.
        proof=oracle(fixture,complete=True)
        assert actual['source_globals']!=before['source_globals']
        with fresh_server() as (fresh,_):
            cold=Client(fresh,fixture)
            assert 'RenamedPair_second' in str(cold.call('inspect',source_offset=start+44,expected_revision=saved['revision'],include_outgoing_references=True))
            with monkeypatch.context() as local:
                local.setattr(primary.AppendCurrent,'document',no_owner)
                rejoined=cold.complete(cold.call('interpret',expected_revision=saved['revision'],command_id='target.custom_struct.rename',context={'kind':'target'},parameters={'previous_name':'RenamedPair','name':'Pair'},evidence={'reason':'Retract and replace the complete nominal output closure.','evidence_refs':[cold.call('inspect',source_offset=start+44)['locator']['row_key']]}))
            with resources.operation():
                restored=read_current(fixture).document()
                for key in ('source_globals','source_selections'):assert restored[key]==before[key]
            assert cold.call('rollback',expected_revision=rejoined['revision'],action_id=rejoined['action']['action_id'])['revision']==saved['revision']
            assert cold.call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'])['revision']==base
        late={}
        for phase,row in raw_work.items():
            if phase.startswith('__'):continue
            delta={k:v-work.get(phase,{}).get(k,0) for k,v in row.items() if type(v) in (int,float) and v!=work.get(phase,{}).get(k,0)}
            if delta:late[phase]=delta
        record_property('active_type_frontier',json.dumps({'disk':disk,'axis':axis,'count':count,'work':work,'post_window_observer_events':late,'profile':profile,'source_reads':sorted(set(reads)),'oracle':proof,'violations':violations(work)}))
        if check_budget:assert not violations(work),violations(work)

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

@pytest.mark.parametrize('disk',[False,True])
def test_deleting_earlier_unused_type_keeps_live_observation_identity(tmp_path,disk,monkeypatch):
    from tests.restore_workflow import persistent_session as fixtures
    from amiga_reversing.tools import definition_checkpoint as dc,definition_owned_program as owned
    original_fixture=fixtures._fixture_source
    def reordered(*args):
        text,metadata=original_fixture(*args)
        metadata['custom_structs'].sort(key=lambda r:r['name']!='Other')
        return text,metadata
    monkeypatch.setattr(fixtures,'_fixture_source',reordered)
    with fixture_case(tmp_path,disk,extra_types=64) as (fixture,route),real_server() as origin:
        client=Session(origin,fixture);base=client.call('state',migrate_current_definitions=True,storage_backend='append-first',**route)['revision']
        with resources.operation():
            current=append.open_current(fixture['root'],route,ROOT);cells=current.value(owned.PROOFS)
            assert any(r.get('resolved_nominal',{}).get('name')=='Pair' for c in cells for r in c[3])
            assert any(r.get('resolved_type')==32769 for r in current.document()['source_dependencies']['rows'])
        with monkeypatch.context() as local:
            local.setattr(primary.AppendCurrent,'document',lambda *a,**kw: (_ for _ in ()).throw(AssertionError('deletion cannot rewrite native slots through full owner')))
            saved=edit(client,route,'target.custom_struct.remove',{'name':'Other'})
        with resources.operation():
            current=append.open_current(fixture['root'],route,ROOT);actual=current.document()
            assert current.value(owned.PROOFS)==cells
            assert any(r.get('resolved_type')==32768 for r in actual['source_dependencies']['rows'])
        clean,artifact,_=dc.migrate(current.original,actual['policy'],member=actual['member'],source_revision='independent-earlier-slot-removal',capture_source_definitions=True,load_address=actual['context']['load_address'],entry_address=actual['context']['entry_address'],**({'disk_owner_binding':actual['disk_owner_binding']} if disk else {}))
        try:
            assert actual['source_globals']==clean['source_globals']
            assert sorted(actual['source_dependencies']['rows'],key=dc.canonical)==sorted(clean['source_dependencies']['rows'],key=dc.canonical)
        finally:artifact.close()
        with fresh_server() as (fresh,_):
            cold=Session(fresh,fixture)
            assert 'Pair_second' in str(cold.call('inspect',source_offset=6,expected_revision=saved['revision'],**route))
            assert cold.call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'],**route)['revision']==base

@pytest.mark.parametrize('damage',['slot','owner','absent_name'])
def test_nominal_observation_identity_refuses_unknown_or_wrong_owner(tmp_path,damage):
    from amiga_reversing.tools import definition_owned_program as owned
    with fixture_case(tmp_path,False) as (fixture,route),real_server() as origin:
        client=Session(origin,fixture);client.call('state',migrate_current_definitions=True,storage_backend='append-first')
        with resources.operation():
            current=append.open_current(fixture['root'],route,ROOT);before=current.value(owned.PROOFS)
            after=json.loads(json.dumps(before))
            row=next(r for c in after for r in c[3] if r.get('resolved_nominal'))
            if damage=='slot':row.pop('resolved_nominal');row['resolved_type']=32768
            elif damage=='owner':row['resolved_nominal']['owner']='same-address-other-owner'
            else:row['resolved_nominal']['name']='MissingType'
            changes=primary.selected_replacement(current,owned.PROOFS,before,after)
            pin=current.store.commit(changes,expected=current.root_binding)
        with resources.operation():
            damaged=append.open_current(fixture['root'],route,ROOT)
            with pytest.raises(ValueError,match='nominal observation|persisted native type slot'):damaged.document()

@pytest.mark.parametrize('damage',['unknown_code','omitted_declaration','unknown_consumer'])
def test_declaration_only_generation_cannot_invent_empty_ownership(tmp_path,damage,monkeypatch):
    from tests.restore_workflow.cases import OperationRefusal
    with fixture_case(tmp_path,False) as (fixture,route),real_server() as origin:
        client=Session(origin,fixture);base=client.call('state',migrate_current_definitions=True,storage_backend='append-first')['revision']
        if damage=='unknown_consumer':
            with resources.operation():
                current=append.open_current(fixture['root'],route,ROOT);proof=current.value(scopes.PREFIX+'Other')
                changed={**proof,'code_contribution':{'state':'unknown','count':0}}
                current.store.commit(primary.selected_replacement(current,scopes.PREFIX+'Other',proof,changed),expected=current.root_binding)
                base=current.store.open_current().revision
        bundle=scopes.region_bundle
        def broken(*args,**kwargs):
            result=bundle(*args,**kwargs)
            if not args[1]:
                if damage=='unknown_code':result['code_contribution']['state']='unknown'
                elif damage=='omitted_declaration':result['baseline_globals']['declarations']=[]
            return result
        with monkeypatch.context() as local:
            local.setattr(scopes,'region_bundle',broken)
            local.setattr(primary.AppendCurrent,'document',lambda *a,**kw: (_ for _ in ()).throw(AssertionError('unknown ownership requires explicit wider analysis')))
            with pytest.raises(OperationRefusal,match='ownership|coverage|empty code|wider analysis'):
                edit(client,route,'target.custom_struct.remove',{'name':'Other'})
        assert client.call('state')['revision']==base

@pytest.mark.parametrize('shared',[False,True])
def test_declaration_only_two_clients_compose_names_or_refuse_collision(tmp_path,shared,monkeypatch):
    import threading
    from tests.restore_workflow.cases import OperationRefusal
    with fixture_case(tmp_path,False) as (fixture,route),real_server() as origin:
        first=Session(origin,fixture);second=Session(origin,fixture)
        base=first.call('state',migrate_current_definitions=True,storage_backend='append-first')['revision']
        entered,released=threading.Event(),threading.Event();bundle=scopes.region_bundle;seen=[]
        def gate(*args,**kw):
            result=bundle(*args,**kw)
            if not args[1] and not seen:
                seen.append(True);entered.set();assert released.wait(30)
            return result
        value={'name':'Added','size':2,'fields':[{'name':'value','type':'WORD','size':2,'offset':0}]}
        row=first.call('inspect',source_offset=6,expected_revision=base)
        with monkeypatch.context() as local:
            local.setattr(scopes,'region_bundle',gate)
            local.setattr(primary.AppendCurrent,'document',lambda *a,**kw: (_ for _ in ()).throw(AssertionError('declaration composition cannot reopen whole owner')))
            pending=first.call('interpret',expected_revision=base,command_id='target.custom_struct.add',context={'kind':'target'},parameters=value,evidence={'reason':'Complete native declarations.','evidence_refs':[row['locator']['row_key']]})
            assert entered.wait(15)
            try:other=edit(second,route,'target.custom_struct.add',{**value,'name':'Added' if shared else 'Independent'})
            finally:released.set()
            if shared:
                with pytest.raises(OperationRefusal,match='conflict|collision|changed'):first.complete(pending)
                assert second.call('state')['revision']==other['revision']
            else:
                saved=first.complete(pending)
                assert saved['job']['discarded_work']==saved['job']['retried_work']==0
                assert 'Pair_second' in str(first.call('inspect',source_offset=6,expected_revision=saved['revision']))
        with resources.operation():
            policy=append.open_current(fixture['root'],route,ROOT).document()['policy']
            assert {'Added','Independent'}<=set(r['name'] for r in policy['custom_structs']) if not shared else sum(r['name']=='Added' for r in policy['custom_structs'])==1

@pytest.mark.parametrize('disk',[False,True])
def test_declaration_only_generation_has_independent_frozen_bytes(tmp_path,disk,record_property):
    with fixture_case(tmp_path,disk) as (fixture,route),real_server() as origin:
        client=Session(origin,fixture);client.call('state',migrate_current_definitions=True,storage_backend='append-first',**route)
        saved=edit(client,route,'target.custom_struct.rename',{'previous_name':'Other','name':'RenamedOther'})
        proof=client.call('verify',expected_revision=saved['revision'],binary_assets=True,**route)
        assert proof['framework_exact'] and proof['exact']
        assert proof['definition_root_pin']['revision']==saved['revision']
        record_property('declaration_frozen_bytes',json.dumps({'disk':disk,'proof':proof}))


def test_new_referenced_type_keeps_existing_wider_producer(tmp_path,monkeypatch):
    from tests.restore_workflow.cases import OperationRefusal
    with fixture_case(tmp_path,False) as (fixture,route),real_server() as origin:
        client=Session(origin,fixture);base=client.call('state',migrate_current_definitions=True,storage_backend='append-first')['revision']
        def wider(*a,**kw):raise AssertionError('referenced type needs the complete dependency producer')
        with monkeypatch.context() as local:
            local.setattr(primary.AppendCurrent,'document',wider)
            with pytest.raises(OperationRefusal,match='complete dependency producer'):
                edit(client,route,'target.custom_struct.add',{'name':'Child','size':8,'base_struct':'Pair','base_offset':4,'fields':[]})
        assert client.call('state')['revision']==base

@pytest.mark.parametrize('disk,axis,count',[(False,'code',0),(False,'code',64),(False,'storage',64),(True,'code',0),(True,'code',64),(True,'owners',64)])
def test_active_type_frontier_unchanged_work_cap(tmp_path,disk,axis,count,monkeypatch,record_property):
    _active_type_lifecycle(tmp_path,disk,axis,count,monkeypatch,record_property)


@pytest.mark.parametrize('damage',['missing_region','unknown','missing_retained','wrong_owner','omitted_readers'])
def test_active_type_frontier_refuses_incomplete_contributions(tmp_path,damage,monkeypatch):
    from tests.test_restore_append_region_frontier import case,Client,admit,read_current
    from tests.restore_workflow.cases import OperationRefusal
    with case(tmp_path,False) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);admit(client)
        with resources.operation():
            current=read_current(fixture);name=scopes.PREFIX+'Pair';old=current.value(name);after=json.loads(json.dumps(old));front=after['region_type_frontier']
            if damage=='missing_region':front['regions'].pop(f'{start+40:08x}')
            elif damage=='unknown':front['state']='unknown'
            elif damage=='missing_retained':front['input_only']['00000000'].pop('retained_outputs')
            elif damage=='wrong_owner':front['regions'][f'{start:08x}']['source_owner']='other-owner'
            else:front['regions'][f'{start+40:08x}']['policy_inputs']['selectors']['custom_structs']['keys']=[]
            pin=current.store.commit(primary.selected_replacement(current,name,old,after),expected=current.root_binding)
        row=client.call('inspect',source_offset=start+44)
        with monkeypatch.context() as local:
            local.setattr(primary.AppendCurrent,'document',lambda *a,**kw: (_ for _ in ()).throw(AssertionError('unknown type ownership requires wider analysis')))
            with pytest.raises(OperationRefusal,match='unknown|owner|coverage|wider|absent'):
                client.complete(client.call('interpret',expected_revision=pin.revision,command_id='target.custom_struct.rename',context={'kind':'target'},parameters={'previous_name':'Pair','name':'RenamedPair'},evidence={'reason':'Refuse incomplete source ownership.','evidence_refs':[row['locator']['row_key']]}))
        assert client.call('state')['revision']==pin.revision


@pytest.mark.parametrize('shared',[False,True])
def test_active_type_frontier_real_clients_compose_or_refuse(tmp_path,shared,monkeypatch,record_property):
    import threading
    from tests.test_restore_append_region_frontier import case,Client,admit,annotation,contract,withdrawn,read_current,oracle
    from tests.test_restore_region_call_contracts import replace_contract
    from amiga_reversing.tools import definition_region_storage as regions
    from tests.restore_workflow.cases import OperationRefusal
    with case(tmp_path,False) as (fixture,start),real_server() as origin:
        first=Client(origin,fixture);second=Client(origin,fixture);base=admit(first)
        entered,released=threading.Event(),threading.Event();evaluate=regions.evaluate;seen=[]
        def gate(*a,**kw):
            result=evaluate(*a,**kw)
            if not seen:
                seen.append(True);entered.set();assert released.wait(30)
            return result
        row=first.call('inspect',source_offset=start+44,expected_revision=base)
        with monkeypatch.context() as local:
            local.setattr(regions,'evaluate',gate)
            local.setattr(primary.AppendCurrent,'document',lambda *a,**kw: (_ for _ in ()).throw(AssertionError('bounded rename cannot widen during overlap')))
            pending=first.call('interpret',expected_revision=base,command_id='target.custom_struct.rename',context={'kind':'target'},parameters={'previous_name':'Pair','name':'RenamedPair'},evidence={'reason':'Actual complete dependent type closure.','evidence_refs':[row['locator']['row_key']]})
            assert entered.wait(15)
            try:
                browse=second.call('inspect',source_offset=start+44,expected_revision=base)
                assert 'Pair_second' in str(browse)
                other=(replace_contract(second,start,withdrawn(contract(second,start))) if shared else annotation(second,start+44,'Independent type-rename overlap.'))
            finally:released.set()
            if shared:
                with pytest.raises(OperationRefusal,match='conflict|changed'):first.complete(pending)
                assert second.call('state')['revision']==other['revision']
            else:
                saved=first.complete(pending)
                assert saved['job']['discarded_work']==saved['job']['retried_work']==0
                assert 'Independent type-rename overlap.' in str(second.call('inspect',source_offset=start+44))
                inverse=second.call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'])
                assert inverse['revision']==other['revision']
        if not shared:oracle(fixture)
        with fresh_server() as (fresh,_):
            cold=Client(fresh,fixture)
            assert cold.call('state')['revision']==other['revision']
            assert ('Pair_second' in str(cold.call('inspect',source_offset=start+44))) is (not shared)
        record_property('active_type_overlap',json.dumps({'shared':shared,'foreground_progress':True,'other_revision':other['revision'],'type_result':'conflict' if shared else 'composed_and_selectively_undone'}))


def test_active_type_frontier_refuses_changed_opaque_closure(tmp_path,monkeypatch):
    from tests.test_restore_append_region_frontier import case,Client,admit,contract
    from tests.test_restore_region_call_contracts import replace_contract
    from tests.restore_workflow.cases import OperationRefusal
    with case(tmp_path,False) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);admit(client)
        value=contract(client,start);value['effects']['memory']={'state':'unknown'}
        changed=replace_contract(client,start,value)
        row=client.call('inspect',source_offset=start+44)
        with monkeypatch.context() as local:
            local.setattr(primary.AppendCurrent,'document',lambda *a,**kw: (_ for _ in ()).throw(AssertionError('opaque type closure requires wider analysis')))
            with pytest.raises(OperationRefusal,match='opaque|wider'):
                client.complete(client.call('interpret',expected_revision=changed['revision'],command_id='target.custom_struct.rename',context={'kind':'target'},parameters={'previous_name':'Pair','name':'RenamedPair'},evidence={'reason':'Unknown effect cannot claim a closed outside-reader result.','evidence_refs':[row['locator']['row_key']]}))
        assert client.call('state')['revision']==changed['revision']


def test_active_type_frontier_independent_frozen_raw_bytes(tmp_path,record_property):
    from tests.test_restore_append_region_frontier import case,Client,admit
    with case(tmp_path,False) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);base=admit(client)
        row=client.call('inspect',source_offset=start+44)
        saved=client.complete(client.call('interpret',expected_revision=base,command_id='target.custom_struct.rename',context={'kind':'target'},parameters={'previous_name':'Pair','name':'RenamedPair'},evidence={'reason':'Freeze the complete renamed caller/reader contribution.','evidence_refs':[row['locator']['row_key']]}))
        proof=client.call('verify',expected_revision=saved['revision'],binary_assets=True)
        assert proof['exact'] and proof['framework_exact']
        assert proof['definition_root_pin']['revision']==saved['revision']
        record_property('active_type_frozen_bytes',json.dumps(proof))


def test_active_type_publication_separates_consumed_closure_from_changed_source(tmp_path,monkeypatch,record_property):
    from tests.test_restore_append_region_frontier import case,Client,admit
    from amiga_reversing.tools import definition_owned_program as owned
    with case(tmp_path,False) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);base=admit(client)
        publish=primary.AppendCurrent.publish_batch;seen=[]
        def exact_delta(current,batch):
            source=batch.group(owned.GROUP)
            assert source.expected and source.logical_expected
            assert all(pair['before']!=pair['after'] for pair in source.records.values()),'complete region output was mistaken for a changed-record write set'
            assert len(source.records)<len(source.expected),'unchanged read dependencies disappeared'
            seen.append({'consumed_sites':len(source.expected),'changed_sites':len(source.records)})
            return publish(current,batch)
        row=client.call('inspect',source_offset=start+44)
        with monkeypatch.context() as local:
            local.setattr(primary.AppendCurrent,'publish_batch',exact_delta)
            saved=client.complete(client.call('interpret',expected_revision=base,command_id='target.custom_struct.rename',context={'kind':'target'},parameters={'previous_name':'Pair','name':'RenamedPair'},evidence={'reason':'One exact changed-record publication from complete native output.','evidence_refs':[row['locator']['row_key']]}))
        assert seen==[{'consumed_sites':18,'changed_sites':4}]
        assert 'RenamedPair_second' in str(client.call('inspect',source_offset=start+44,expected_revision=saved['revision']))
        record_property('active_type_publication_frontier',json.dumps(seen))


def test_active_type_unchanged_consumed_source_remains_fresh_at_publication(tmp_path,monkeypatch):
    from tests.test_restore_append_region_frontier import case,Client,admit
    from amiga_reversing.tools import definition_owned_program as owned
    from tests.restore_workflow.cases import OperationRefusal
    with case(tmp_path,False) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);base=admit(client)
        publish=primary.AppendCurrent.publish_batch;restores=[]
        def mutate(current,batch):
            source=batch.group(owned.GROUP);key=owned.key(0,start+36)
            assert key in source.expected and key in source.logical_expected and key not in source.records
            ref=current.store.find(current.tree,primary.rk(current.owner,owned.GROUP,key))
            with current.store.data.open('r+b') as stream:
                stream.seek(ref.offset+ref.size-1);old=stream.read(1)
                stream.seek(ref.offset+ref.size-1);stream.write(bytes([old[0]^1]));stream.flush()
            restores.append((current.store.data,ref.offset+ref.size-1,old))
            return publish(current,batch)
        row=client.call('inspect',source_offset=start+44)
        try:
            with monkeypatch.context() as local:
                local.setattr(primary.AppendCurrent,'publish_batch',mutate)
                with pytest.raises(OperationRefusal,match='bytes differ|digest|changed'):
                    client.complete(client.call('interpret',expected_revision=base,command_id='target.custom_struct.rename',context={'kind':'target'},parameters={'previous_name':'Pair','name':'RenamedPair'},evidence={'reason':'Unchanged consumed source remains a real final integrity input.','evidence_refs':[row['locator']['row_key']]}))
        finally:
            for path,offset,old in restores:
                with path.open('r+b') as stream:stream.seek(offset);stream.write(old);stream.flush()
        assert restores and client.call('state')['revision']==base

@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('boundary',['host','native'])
def test_active_type_generation_owns_shared_inputs(tmp_path,disk,boundary,monkeypatch,record_property):
    """Independent discriminators: exact host claims and native graph lifetime."""
    from tests.test_restore_append_region_frontier import case,Client,admit
    from amiga_reversing.tools import definition_region_storage as regions
    with case(tmp_path,disk,'code',64) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);base=admit(client)
        row=client.call('inspect',expected_revision=base,source_offset=start+44)
        inputs=[];bundles=[];held=[];call_preparations=[];provide=regions.region_input;evaluate=regions.evaluate
        from amiga_reversing.tools.definition_call_boundaries import PreparedRegionCalls
        prepare_calls=PreparedRegionCalls.__init__
        def prepare(owner,*args,**kwargs):
            call_preparations.append(True);prepare_calls(owner,*args,**kwargs)
        def provider(*args,**kwargs):
            result=provide(*args,**kwargs)
            inputs.append((result['start'],kwargs.get('generation') is not None))
            return result
        def produce(*args,**kwargs):
            try:result=evaluate(*args,**kwargs)
            except scopes.WiderAnalysisRequired as error:raise AssertionError('affected native generation: '+str(error)) from error
            import copy
            if held:assert bundles[0]==held[0],'later scratch reset mutated an owned output'
            bundles.append(result.native)
            if not held:held.append(copy.deepcopy(result.native))
            return result
        with monkeypatch.context() as local:
            local.setattr(regions,'region_input',provider);local.setattr(regions,'evaluate',produce)
            local.setattr(PreparedRegionCalls,'__init__',prepare)
            local.setattr(primary.AppendCurrent,'document',lambda *a,**kw: (_ for _ in ()).throw(AssertionError('affected generation cannot fall back to whole owner')))
            saved=client.complete(client.call('interpret',expected_revision=base,
                command_id='target.custom_struct.rename',context={'kind':'target'},
                parameters={'previous_name':'Pair','name':'RenamedPair'},
                evidence={'reason':'One affected generation owns exact claims and native scratch.',
                    'evidence_refs':[row['locator']['row_key']]}))
        assert len(bundles)==4
        assert len(call_preparations)==4,'call-use proof rederived between common table and solve'
        for site in (24,start+26,start+44,start+50):
            assert 'RenamedPair_second' in str(client.call('inspect',expected_revision=saved['revision'],
                source_offset=site,include_outgoing_references=True))
        ledger={'host_participants':inputs,'node_workspace_allocations':sum(b['node_workspace_allocations'] for b in bundles),
            'native_calls':sum(b['native_allocator']['calls'] for b in bundles),
            'native_requested_bytes':sum(b['native_allocator']['requested_bytes'] for b in bundles),
            'ordinary_total':saved['job']['reconciliation']['ordinary_work'],
            'native_policy_parse_passes':sum(b['generation_policy_parse_passes'] for b in bundles),
            'policy_view_copy_bytes':sum(b['policy_view_copy_bytes'] for b in bundles)}
        record_property('affected_generation',json.dumps(ledger))
        if boundary=='host':assert all(owned for _,owned in inputs),'region policy rederived outside affected generation'
        else:
            assert ledger['node_workspace_allocations']==1,'paired solves replicate operation-owned node capacity'
            assert ledger['native_policy_parse_passes']==2,'before/after policy reparsed per region'
        assert client.call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'])['revision']==base


def test_affected_policy_generation_authenticates_exact_claims_once(tmp_path,monkeypatch):
    import copy
    from tests.test_restore_append_region_frontier import case,Client,admit,read_current
    from amiga_reversing.tools import definition_region_storage as regions,definition_policy_records as policies
    with case(tmp_path,False) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);admit(client)
        with resources.operation():
            current=read_current(fixture)
            frontier=current.value(scopes.PREFIX+'Pair')['region_type_frontier']
            definitions=list((frontier['regions']|frontier['input_only']).values())
            expected=[regions.region_input(current,d) for d in definitions]
            resources.current().policy_claims.clear() # cold-generation discriminator, no admitted byte/trust bypass
            derive=policies._derive_selection;claims=[]
            def once(*args,**kwargs):
                claims.append(copy.deepcopy(args[1]));return derive(*args,**kwargs)
            with monkeypatch.context() as local:
                local.setattr(policies,'_derive_selection',once)
                generation=regions.AffectedRegionGeneration(current,definitions)
                assert [regions.region_input(current,d,generation=generation) for d in definitions]==expected
            assert len(claims)==1
            with monkeypatch.context() as local:
                local.setattr(policies,'_derive_selection',lambda *a,**kw: (_ for _ in ()).throw(AssertionError('exact frame-owned proof derived twice')))
                borrowed=regions.AffectedRegionGeneration(current,definitions)
                assert [regions.region_input(current,d,generation=borrowed) for d in definitions]==expected
            from amiga_reversing.tools.definition_call_boundaries import PreparedRegionCalls
            units=regions.selected_units(current,start,frontier['regions'][f'{start:08x}']['end'])
            calls=PreparedRegionCalls(current,units,expected[next(i for i,d in enumerate(definitions) if d['start']==start)]['policy'])
            with pytest.raises(ValueError,match='subject'):
                calls.require_input(read_current(fixture),units,calls.before)
            with pytest.raises(scopes.WiderAnalysisRequired,match='snapshot'):
                regions.region_input(read_current(fixture),definitions[0],generation=generation)
            # Shared positive and negative obligations cannot disagree, even
            # if either participant separately has a structurally valid shape.
            damaged=copy.deepcopy(definitions[0]);reads=damaged['policy_inputs']['reads']['families']['custom_structs']['keys']
            name=next(iter(reads));reads[name]=None if reads[name] is not None else {'forged':True}
            with pytest.raises(scopes.WiderAnalysisRequired,match='inconsistent|changed'):
                regions.AffectedRegionGeneration(current,[*definitions,damaged])

@pytest.mark.parametrize('stage',[1,4])
def test_affected_generation_abort_releases_native_lifetime(tmp_path,stage,monkeypatch):
    from tests.test_restore_append_region_frontier import case,Client,admit
    from tests.restore_workflow.cases import OperationRefusal
    with case(tmp_path,False) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);base=admit(client)
        row=client.call('inspect',expected_revision=base,source_offset=start+44)
        invoke=scopes._NativeRegionGeneration.invoke;owners=[];calls=[]
        def fail(owner,*args):
            result=invoke(owner,*args);calls.append(True)
            if not owners:owners.append(owner)
            if len(calls)==stage:raise ValueError('injected affected output failure')
            return result
        def request():return client.call('interpret',expected_revision=base,command_id='target.custom_struct.rename',
            context={'kind':'target'},parameters={'previous_name':'Pair','name':'RenamedPair'},
            evidence={'reason':'Atomic affected generation lifetime.','evidence_refs':[row['locator']['row_key']]})
        with monkeypatch.context() as local:
            local.setattr(scopes._NativeRegionGeneration,'invoke',fail)
            with pytest.raises(OperationRefusal,match='injected affected output failure'):client.complete(request())
        assert client.call('state')['revision']==base
        assert owners and not owners[0].active and owners[0].handle is None
        with pytest.raises(ValueError,match='lifetime ended'):invoke(owners[0],(),())
        saved=client.complete(request())
        assert 'RenamedPair_second' in str(client.call('inspect',source_offset=start+44,expected_revision=saved['revision'],include_outgoing_references=True))
        assert client.call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'])['revision']==base

@pytest.mark.parametrize('disk',[False,True])
def test_active_generation_publication_has_one_proof_owner(tmp_path,disk,monkeypatch,record_property):
    from tests.test_restore_append_region_frontier import case,Client,admit
    from amiga_reversing.tools.definition_append_store import AppendStore,Extent
    from amiga_reversing.tools import definition_resources as resources
    with case(tmp_path,disk,'code',64) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);base=admit(client)
        row=client.call('inspect',expected_revision=base,source_offset=start+44)
        reads={};written={};fresh=[];rebinding=[]
        from amiga_reversing.tools.definition_mutation_batch import GroupMutation
        prepare=GroupMutation.prepare.__func__;scalar_proofs=[]
        def count_prepare(cls,current,path,*args,**kwargs):
            if path.startswith(('source_type_inputs/','source_routine_boundaries/')):scalar_proofs.append(path)
            return prepare(cls,current,path,*args,**kwargs)
        from amiga_reversing.tools import definition_region_storage as regions
        save=regions.save
        def selected_save(*args,**kwargs):
            try:return save(*args,**kwargs)
            except ValueError as error:raise AssertionError('generation publication: '+str(error)) from error
        value=AppendStore.value;leaf=AppendStore.leaf;put=AppendStore.put;check=resources.before_publish;bind=primary.bind_captured_proofs
        def capture_value(store,key,ref,**kwargs):
            result=value(store,key,ref,**kwargs)
            if isinstance(ref,Extent):reads[(str(store.data.absolute()),ref.offset,ref.size)]=key
            return result
        meanings={}
        def capture_leaf(store,key,value_):
            result=leaf(store,key,value_);meanings[result.value.meaning]=key;return result
        def capture_put(store,raw,meaning,*args,**kwargs):
            ref=put(store,raw,meaning,*args,**kwargs)
            if meaning in meanings:written[(str(store.data.absolute()),ref.offset,ref.size)]=meanings[meaning]
            return ref
        def capture_check():
            frame=resources.current()
            for span,(identity,category) in frame.extents.items():
                key=written.get(span,reads.get(span))
                if key:fresh.append((key,span[2],identity,category))
            return check()
        def bind_once(current,keys,**kwargs):
            rebinding.extend(keys);return bind(current,keys,**kwargs)
        with monkeypatch.context() as local:
            local.setattr(AppendStore,'value',capture_value);local.setattr(AppendStore,'leaf',capture_leaf)
            local.setattr(AppendStore,'put',capture_put);local.setattr(resources,'before_publish',capture_check)
            local.setattr(primary,'bind_captured_proofs',bind_once)
            local.setattr(GroupMutation,'prepare',classmethod(count_prepare))
            local.setattr(regions,'save',selected_save)
            local.setattr(primary.AppendCurrent,'document',lambda *a,**kw: (_ for _ in ()).throw(AssertionError('no whole-owner generation fallback')))
            saved=client.complete(client.call('interpret',expected_revision=base,command_id='target.custom_struct.rename',
                context={'kind':'target'},parameters={'previous_name':'Pair','name':'RenamedPair'},
                evidence={'reason':'A single generation owns exact publication claims.','evidence_refs':[row['locator']['row_key']]}))
        record_property('generation_publication',json.dumps({'rebinding':rebinding,'fresh_extent_inputs':fresh,'changed_record_keys':list(written.values())}))
        assert not rebinding,'ordinary publication rebinds persisted per-routine templates'
        assert not scalar_proofs,'reducer still produces per-routine scalar certificates'
        assert any('source_region_generation/' in key for key in written.values()),'no primary generation proof published'
        assert any(primary.SEP+'accepted_source_program'+primary.SEP in key for key,_,_,_ in fresh),'fresh changed source omitted'
        assert client.call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'])['revision']==base

@pytest.mark.parametrize('damage',['wrong_member','unknown','missing_policy','source_absence','missing_family','source_identity'])
def test_generation_proof_refuses_unowned_or_unknown_current_claims(tmp_path,damage,monkeypatch):
    from tests.test_restore_append_region_frontier import case,Client,admit,read_current
    from amiga_reversing.tools import definition_generation_proof as generation,definition_owned_program as owned
    from tests.restore_workflow.cases import OperationRefusal
    with case(tmp_path,False) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);admit(client)
        with resources.operation():
            current=read_current(fixture);name=scopes.PREFIX+'Pair';member=current.record(name,'$')
            gid=member['generation'];before=current.value(gid);after=json.loads(json.dumps(before))
            if damage=='wrong_member':
                changes=primary.group_values(current.owner,name,{**member,'member':scopes.ROUTINES+f'{start:08x}'})
            elif damage=='source_identity':
                cell=current.record(owned.GROUP,owned.key(0,0))
                changed=json.loads(json.dumps(cell))
                changed[4]['target_cpu']=1 if changed[4]['target_cpu']==0 else 0
                changes=primary.selected_replacement(current,owned.GROUP,[cell],[changed])
            elif damage=='missing_family':
                changes={primary.sk(current.owner,gid):None}
            elif damage=='source_absence':
                row=current.store.get(current.tree,primary.mk(current.owner,owned.GROUP,owned.key(0,start)))
                changes={primary.mk(current.owner,owned.GROUP,owned.key(0,start+1)):row}
            else:
                if damage=='unknown':after['state']='unknown'
                else:after['claims']['views'].pop(next(iter(after['claims']['views'])))
                changes=primary.selected_replacement(current,gid,before,after)
            pin=current.store.commit(changes,expected=current.root_binding)
        row=client.call('inspect',source_offset=start+44,expected_revision=pin.revision)
        with monkeypatch.context() as local:
            local.setattr(primary.AppendCurrent,'document',lambda *a,**kw: (_ for _ in ()).throw(AssertionError('generation evidence cannot widen from missing claims')))
            with pytest.raises(OperationRefusal,match='generation|claim|member|unknown'):
                client.complete(client.call('interpret',expected_revision=pin.revision,command_id='target.custom_struct.rename',
                    context={'kind':'target'},parameters={'previous_name':'Pair','name':'RenamedPair'},
                    evidence={'reason':'Refuse unowned generation evidence.','evidence_refs':[row['locator']['row_key']]}))
        assert client.call('state')['revision']==pin.revision


def test_generation_range_routes_remain_in_original_budget(tmp_path,monkeypatch):
    from tests.test_restore_append_region_frontier import case,Client,admit
    from tests.restore_workflow.scope import measured,set_phase
    from tests.restore_workflow.index_budget import BUDGET,violations
    from amiga_reversing.tools.definition_append_store import AppendStore
    with case(tmp_path,False) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);base=admit(client)
        row=client.call('inspect',source_offset=start+44,expected_revision=base)
        once=[]
        with measured(allocation_counts=True) as work,monkeypatch.context() as local:
            # Patch below the observer wrapper only for injected calls: each
            # real invocation still crosses its registered measured boundary.
            observer=AppendStore.select_ranges
            def observed_excess(store,tree,prefixes):
                if not once:
                    once.append(True)
                    for _ in range(BUDGET.routes+1):observer(store,tree,(primary.sk(store.logical_owner,'policy/custom_structs'),))
                return observer(store,tree,prefixes)
            local.setattr(AppendStore,'select_ranges',observed_excess)
            set_phase('deliberate_generation_range_excess')
            saved=client.complete(client.call('interpret',expected_revision=base,command_id='target.custom_struct.rename',
                context={'kind':'target'},parameters={'previous_name':'Pair','name':'RenamedPair'},
                evidence={'reason':'Keep batched range work visible.','evidence_refs':[row['locator']['row_key']]}))
        assert saved['revision']!=base and once
        assert any('budget_total_routes' in error for error in violations(work)),violations(work)


def test_generation_range_frontier_keeps_exact_scope_and_lazy_values(tmp_path,monkeypatch):
    from tests.test_restore_append_region_frontier import case,Client,admit,read_current
    from amiga_reversing.tools import definition_owned_program as owned
    from amiga_reversing.tools.definition_append_store import AppendStore
    with case(tmp_path,False,'code',64) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);admit(client)
        with resources.operation():
            current=read_current(fixture);key=primary.rk(current.owner,owned.GROUP,owned.key(0,start))
            absent=primary.rk(current.owner,owned.GROUP,owned.key(0,start+1));reads=[];value=AppendStore.value
            def read(store,name,ref):reads.append(name);return value(store,name,ref)
            with monkeypatch.context() as local:
                local.setattr(AppendStore,'value',read)
                selected=current.store.select_ranges(current.tree,(key,absent))
                assert not reads,'range routing fetched a value payload'
                assert current.store.get(current.tree,absent,selection=selected) is None
                assert not reads
                assert current.store.get(current.tree,key,selection=selected)['value'][1]==start
                assert reads==[key]
            with pytest.raises(ValueError,match='outside'):
                selected.find(current.store,current.tree,primary.rk(current.owner,owned.GROUP,owned.key(0,start+4)))
            moved=current.store.changed_many(current.tree,{current.owner+primary.SEP+'test-only':{}})
            with pytest.raises(ValueError,match='exact root'):
                selected.find(current.store,moved,key)
        with resources.operation(),pytest.raises(ValueError,match='lifetime'):
            selected.find(current.store,current.tree,key)


@pytest.mark.parametrize('disk,count',[(False,0),(False,64),(True,0),(True,64)])
def test_generation_section_only_layout_fails_cost_screen(tmp_path,disk,count,record_property):
    """Reject a layout, not a product gate: no cheaper authority is installed.

    Independently addressable hot/cold sections leave the same semantic key
    obligations. Give the candidate zero header/selection cost and let it omit
    EVERY member byte from the new index extent, even though normal analysis
    actually consumes those members. If that cannot close the original bounds,
    do not commit the layout or claim a cold split is a work improvement.
    """
    import copy
    from tests.test_restore_append_region_frontier import case,Client,admit,read_current
    from tests.restore_workflow.scope import measured,set_phase
    from tests.restore_workflow.index_budget import BUDGET
    from amiga_reversing.tools import definition_generation_proof as generation
    from amiga_reversing.tools.definition_append_store import canonical
    with case(tmp_path,disk,'code',count) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);base=admit(client)
        row=client.call('inspect',source_offset=start+44,expected_revision=base)
        with measured(read_sets=True,allocation_counts=True) as observed:
            set_phase('generation_layout_save')
            saved=client.complete(client.call('interpret',expected_revision=base,
                command_id='target.custom_struct.rename',context={'kind':'target'},
                parameters={'previous_name':'Pair','name':'RenamedPair'},
                evidence={'reason':'Screen hot/cold sections against unchanged operation bounds.',
                          'evidence_refs':[row['locator']['row_key']]}))
            set_phase('generation_layout_current')
            for site in (start-34,start+26,start+44,start+50):
                view=client.call('inspect',source_offset=site,expected_revision=saved['revision'],include_outgoing_references=True)
                assert 'RenamedPair_second' in str(view)
        work=copy.deepcopy(observed)
        total={}
        for phase,values in work.items():
            if not phase.startswith('__'):
                for key,value in values.items():
                    if type(value) in (int,float):total[key]=total.get(key,0)+value
        with resources.operation():
            current=read_current(fixture);record=current.value(generation.PREFIX+f'{start:08x}')
            member_bytes=len(canonical(record['members']))
            # Old proof payload is category definition; the new sealed record
            # is category index. Do not subtract old bytes from the index cap.
            removable_new_bytes=len(canonical({'members':record['members']}))
            sizes={key:len(canonical(value)) for key,value in record['claims'].items()}
        lower={'nodes':total['index_node_lookups'],
            'routes':total['budget_point_routes']+total.get('budget_range_routes',0),
            'locked_index_hash_bytes':total['budget_index_hash_bytes_under_lock']-removable_new_bytes}
        record_property('generation_section_cost_screen',json.dumps({'disk':disk,'count':count,
            'actual':total,'claim_bytes':sizes,'member_bytes':member_bytes,
            'candidate':'direct hot/cold sections; same canonical key obligations; ideal zero overhead',
            'optimistic_lower_bound':lower,'status':'rejected before production layout change'}))
        assert lower['nodes']>BUDGET.nodes and lower['routes']>BUDGET.routes
        if count==64:assert lower['locked_index_hash_bytes']>BUDGET.write_bytes
        assert client.call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'])['revision']==base
