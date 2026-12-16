"""Cold enumeration is exact; selected identities are not its list positions."""
import collections,copy,json
import pytest
from tests.test_restore_append_region_frontier import case,Client,admit,contract,withdrawn,read_current
from tests.test_restore_region_call_contracts import replace_contract
from tests.restore_workflow.fixture import real_server,fresh_server
from amiga_reversing.tools import definition_resources as resources,definition_append_current as primary


@pytest.mark.parametrize('disk',[False,True])
def test_normal_cold_occurrences_prior_pin_and_inverse(tmp_path,disk):
    with case(tmp_path,disk) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);base=admit(client)
        with resources.operation():
            current=read_current(fixture);pin=current.root_binding;before=current.document()
        requests=before['definitions']['label_requests']
        assert max(collections.Counter(primary.canonical(r) for r in requests).values())>1
        saved=replace_contract(client,start,withdrawn(contract(client,start)))
        with resources.operation():
            current=read_current(fixture)
            prior=current.store.open_current(revision=pin).document()
            for name in ('policy','definitions','source_globals','source_selections'):assert prior[name]==before[name]
        with fresh_server() as (fresh,_):
            cold=Client(fresh,fixture)
            assert 'Pair_second(a2)' not in str(cold.call('inspect',source_offset=start+44))
            assert cold.call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'])['revision']==base
        with resources.operation():
            restored=read_current(fixture).document()
            for name in ('policy','definitions','source_globals','source_selections'):assert restored[name]==before[name]


def test_selected_schema_has_no_global_order_arrays(tmp_path):
    with case(tmp_path,False,'code',64) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);admit(client)
        with resources.operation():
            current=read_current(fixture)
            for name in ('definitions/spans','definitions/label_requests','source_globals/declarations','accepted_source_program'):
                spec=current.store.get(current.tree,primary.sk(current.owner,name))
                assert not {'keys','order'}&spec.keys(),name


def publish_cold_order(current,name,cold):
    """Fixture-only committed order variation using the one real publisher."""
    before=current.root_binding
    spec=current.store.get(current.tree,primary.sk(current.owner,name))
    pin=current.store.commit({primary.ok(current.owner,name):cold,
        primary.sk(current.owner,name):{**spec,'order_identity':primary.digest(cold)}},expected=before)
    action=f'definition-append-semantic:{before.revision}:{before.snapshot}:{pin.revision}:{pin.snapshot}'
    return pin,action


@pytest.mark.parametrize('disk',[False,True])
def test_keyed_declaration_proof_survives_cold_order_and_has_exact_inverse(tmp_path,disk):
    from amiga_reversing.tools import definition_physical_policy as physical
    with case(tmp_path,disk) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);base=admit(client)
        name='source_globals/declarations'
        with resources.operation():
            current=read_current(fixture);initial=current.root_binding
            native=current.value(name);cold=current.cold_order(name)
            key=next(k for k,d in current.manifest['groups'][name]['chunks'].prefix_items('tn:'+b'Pair'.hex()+'|') if d.get('alias_of'))
            selected=physical.row(current,'source_declarations',key)
            assert selected['nominal_type_name']=='Pair' and 'nominal_type_plus_one' not in selected
            assert physical.full(current,name,current.manifest['groups'][name])==native
            assert physical.row(current,'source_declarations','n:00|absent') is None
            identity=current.manifest['groups'][name]['chunks'].claim_descriptor(key)
            changed={**cold,'order':list(reversed(cold['order']))}
            pin,action=publish_cold_order(current,name,changed)
        with fresh_server() as (fresh,_):
            reopened=Client(fresh,fixture)
            row=reopened.call('inspect',expected_revision=pin.revision,source_offset=start+44,include_outgoing_references=True)
            assert 'Pair_second(a2)' in str(row)
            with resources.operation():
                current=read_current(fixture)
                assert current.value(name)==list(reversed(native))
                assert physical.full(current,name,current.manifest['groups'][name])==list(reversed(native))
                assert physical.row(current,'source_declarations',key)==selected
                assert current.manifest['groups'][name]['chunks'].claim_descriptor(key)==identity
                assert current.store.open_current(revision=initial).value(name)==native
            # Actual semantic edit still uses the keyed proof after reordering.
            saved=replace_contract(reopened,start,withdrawn(contract(reopened,start)))
            assert saved['job']['scope']=='owned_region_storage_outputs'
            assert reopened.call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'])['revision']==pin.revision
            assert reopened.call('rollback',expected_revision=pin.revision,action_id=action)['revision']==base


@pytest.mark.parametrize('damage',['omitted_occurrence','duplicate_occurrence','local_order','wrong_owner','changed_native_order'])
def test_cold_and_selected_proofs_reject_false_ownership_or_order(tmp_path,damage,monkeypatch):
    from tests.restore_workflow.cases import OperationRefusal
    from amiga_reversing.tools import definition_type_scopes as scopes
    with case(tmp_path,False) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);admit(client)
        with resources.operation():
            current=read_current(fixture)
            if damage=='changed_native_order':
                name=scopes.ROUTINES+f'{start:08x}';record=current.value(name)
                record['region_storage']['region']['native_type_order'].reverse()
                current.store.commit(primary.selected_replacement(current,name,current.value(name),record),expected=current.root_binding)
            elif damage=='wrong_owner':
                name='source_globals/declarations';spec=current.store.get(current.tree,primary.sk(current.owner,name))
                cold=copy.deepcopy(current.cold_order(name));cold['order']=['foreign'+primary.SEP+k for k in cold['order']]
                publish_cold_order(current,name,cold)
            else:
                name='definitions/label_requests';cold=copy.deepcopy(current.cold_order(name))
                if damage=='omitted_occurrence':cold['occurrences'].pop()
                elif damage=='duplicate_occurrence':cold['occurrences'].append(cold['occurrences'][0])
                else:
                    counts=collections.Counter(k for k,n in cold['occurrences']);key=next(k for k,n in counts.items() if n>1)
                    indices=[i for i,(k,n) in enumerate(cold['occurrences']) if k==key]
                    a,b=indices[:2];cold['occurrences'][a],cold['occurrences'][b]=cold['occurrences'][b],cold['occurrences'][a]
                publish_cold_order(current,name,cold)
        if damage=='changed_native_order':
            # The needed native ABI import order is a real dependency, not
            # permission to refresh/relabel the old observations.
            def no_wider(*a,**kw):raise AssertionError('explicit wider native boundary required')
            monkeypatch.setattr(primary.AppendCurrent,'document',no_wider)
            with pytest.raises(OperationRefusal,match='wider native boundary|coverage|model'):
                replace_contract(client,start,withdrawn(contract(client,start)))
        else:
            with resources.operation(),pytest.raises(ValueError,match='cold order|occurrence'):
                read_current(fixture).value(name)


@pytest.mark.parametrize('disk',[False,True])
def test_regional_operation_does_not_consume_cold_global_enumeration(tmp_path,disk,monkeypatch):
    from amiga_reversing.tools.definition_append_store import AppendStore
    with case(tmp_path,disk,'code',64) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);admit(client);old=contract(client,start)
        value=AppendStore.value;reads=[]
        def guarded(store,key,reference,**kwargs):
            if primary.SEP+'o'+primary.SEP in key:
                group=key.split(primary.SEP+'o'+primary.SEP,1)[1]
                if group.startswith(('definitions/','source_globals/','accepted_source_')):
                    reads.append(group);raise AssertionError('regional operation consumed cold global order: '+group)
            return value(store,key,reference,**kwargs)
        with monkeypatch.context() as local:
            local.setattr(AppendStore,'value',guarded)
            saved=replace_contract(client,start,withdrawn(old))
            for off in (start+26,start+44):
                assert 'Pair_second(a2)' not in str(client.call('inspect',expected_revision=saved['revision'],source_offset=off,include_outgoing_references=True))
        assert not reads


def test_same_name_and_duplicate_declarations_cannot_choose_an_arbitrary_owner(tmp_path):
    from amiga_reversing.disasm.restoration_owner_composition import _namespace
    with case(tmp_path,False) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);admit(client)
        with resources.operation():
            current=read_current(fixture)
            rows=[current.record('source_globals/declarations',k) for k,d in current.manifest['groups']['source_globals/declarations']['chunks'].items() if 'alias_of' not in d]
        a=next(r for r in rows if r.get('nominal_type_name')=='Pair')
        b=next(r for r in rows if r.get('nominal_type_name')=='Other')
        forged={**b,'name':a['name']}
        for declarations in ([a,forged],[forged,a]):
            with pytest.raises(ValueError,match='namespace collision'):
                _namespace({'source_globals':{'labels':[],'runtime_aliases':[],'declarations':declarations}})
        with pytest.raises(ValueError,match='ambiguous logical row'):
            primary.group_values(current.owner,'source_globals/declarations',[a,a],'rows')


def test_explicitly_consumed_cold_order_stays_in_final_fresh_guard(tmp_path):
    with case(tmp_path,False) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);admit(client)
        with resources.operation():
            current=read_current(fixture)
            current.value('source_globals/declarations')
            reference=current.store.find(current.tree,primary.ok(current.owner,'source_globals/declarations'))
            with current.store.data.open('r+b') as stream:
                stream.seek(reference.offset+reference.size-1);old=stream.read(1)
                stream.seek(reference.offset+reference.size-1);stream.write(bytes([old[0]^1]));stream.flush()
            try:
                with pytest.raises(ValueError,match='bytes differ'):resources.before_publish()
            finally:
                with current.store.data.open('r+b') as stream:
                    stream.seek(reference.offset+reference.size-1);stream.write(old);stream.flush()


def test_selected_declaration_cannot_substitute_another_type_owner(tmp_path):
    from tests.restore_workflow.cases import OperationRefusal
    with case(tmp_path,False) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);admit(client)
        with resources.operation():
            current=read_current(fixture);name='source_globals/declarations'
            alias,d=next((k,d) for k,d in current.manifest['groups'][name]['chunks'].prefix_items('tn:'+b'Pair'.hex()+'|') if current.record(name,d.get('alias_of',k)).get('nominal_field_plus_one')==3)
            key=d['alias_of'];before=current.record(name,key)
            other=next(t for t in current.value('policy/custom_structs') if t['name']=='Other')
            after={**before,'nominal_type_name':'Other','nominal_subject':other['authored_subject']}
            record=current.logical_claim(name,key)
            current.store.commit({primary.rk(current.owner,name,key):primary.PrimaryRecord(
                {**record['header'],'logical_record_meaning':primary.digest(after),'record_bytes':len(primary.canonical(after))},after)},expected=current.root_binding)
        # Ordinary inspection can use an already owned instruction/expression
        # without consuming this declaration. The selected declaration proof
        # and a real field replacement must both refuse the forged owner.
        from amiga_reversing.tools import definition_physical_policy as physical
        with resources.operation(),pytest.raises(ValueError,match='owner/key differs|primary row'):
            physical.row(read_current(fixture),'source_declarations',alias)
        row=client.call('inspect',source_offset=start+44)
        pending=client.call('interpret',expected_revision=row['revision'],command_id='target.custom_struct_field.rename',
            context={'kind':'target'},parameters={'struct_name':'Pair','offset':2,'name':'must_not_publish'},
            evidence={'reason':'The real selected declaration preimage must be owned by Pair.', 'evidence_refs':[row['locator']['row_key']]})
        with pytest.raises(OperationRefusal,match='before-record|owner|declaration|namespace'):
            client.complete(pending)


@pytest.mark.parametrize('damage',['missing','wrong_owner','wrong_meaning'])
def test_physical_reader_authenticates_primary_alias_contract(tmp_path,damage):
    from amiga_reversing.tools import definition_physical_policy as physical
    with case(tmp_path,False) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);admit(client)
        with resources.operation():
            current=read_current(fixture);name='source_globals/declarations'
            alias,d=next((k,d) for k,d in current.manifest['groups'][name]['chunks'].prefix_items('tn:'+b'Pair'.hex()+'|') if d.get('alias_of'))
            key=d['alias_of'];record=current.logical_claim(name,alias)
            header=dict(record['header'])
            if damage=='wrong_owner':header['alias_of']='absent-producer'
            if damage=='wrong_meaning':header['logical_record_meaning']='0'*64
            changed=None if damage=='missing' else primary.PrimaryRecord(header,None)
            current.store.commit({primary.rk(current.owner,name,alias):changed},expected=current.root_binding)
        with resources.operation(),pytest.raises(ValueError,match='alias|primary row'):
            physical.row(read_current(fixture),'source_declarations',key)


def test_append_real_extra_routing_is_still_over_budget_without_foreign_payload(tmp_path,monkeypatch):
    from amiga_reversing.tools import definition_region_storage as regions
    from tests.restore_workflow.scope import measured,set_phase
    from tests.restore_workflow.index_budget import BUDGET,violations
    from tests.test_restore_append_region_frontier import require_frontier
    with case(tmp_path,False) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);admit(client);old=contract(client,start)
        original=regions.require_region_input;once=[]
        def excess(current,*args,**kwargs):
            if not once:
                once.append(True)
                for _ in range(BUDGET.routes+1):current.store.get(current.tree,primary.sk(current.owner,'policy/custom_structs'))
            return original(current,*args,**kwargs)
        with monkeypatch.context() as local,measured(allocation_counts=True) as work:
            require_frontier(local);local.setattr(regions,'require_region_input',excess)
            set_phase('deliberate_real_routing_excess')
            saved=replace_contract(client,start,withdrawn(old))
        assert once and saved['job']['scope']=='owned_region_storage_outputs'
        assert saved['job']['reconciliation']['ordinary_work']['unrelated_definition_rows']==0
        assert any('budget_point_routes' in error or 'index_node_lookups' in error for error in violations(work))


@pytest.mark.parametrize('damage',['owner_layout','family_schema'])
def test_disposable_layout_has_no_old_array_adapter(tmp_path,damage):
    from tests.restore_workflow.cases import OperationRefusal
    with case(tmp_path,False) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);admit(client)
        with resources.operation():
            current=read_current(fixture)
            if damage=='owner_layout':changes={current.owner+primary.SEP+'layout':None}
            else:
                key=primary.sk(current.owner,'policy/custom_structs')
                changes={key:{**current.store.get(current.tree,key),'schema':'old-array-family'}}
            current.store.commit(changes,expected=current.root_binding)
        if damage=='owner_layout':
            with pytest.raises(OperationRefusal,match='fresh keyed append layout required'):
                client.call('inspect',source_offset=start+44)
        else:
            with resources.operation(),pytest.raises(ValueError,match='fresh keyed append family required'):
                read_current(fixture).value('policy/custom_structs')
        assert not (fixture['root']/'.restore-current'/'objects').exists()


def test_cold_enumeration_rejects_unowned_primary_occurrence(tmp_path):
    with case(tmp_path,False) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);admit(client)
        with resources.operation():
            current=read_current(fixture);name='definitions/label_requests'
            current.store.commit({primary.rk(current.owner,name,'unowned'):primary.PrimaryRecord(
                {'logical_record_key':'unowned','logical_record_meaning':primary.digest([]),'record_bytes':2},[])},expected=current.root_binding)
        with resources.operation(),pytest.raises(ValueError,match='cold order omits or invents primary ownership'):
            read_current(fixture).value(name)
