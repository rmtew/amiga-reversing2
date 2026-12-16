"""Real register-seed ownership transfer, not a second admission or writer."""
import copy
import json
from threading import Event
from unittest.mock import patch
import pytest
from tests.test_restore_authored_identity import change,type_rows,subject,nominal_subjects
from tests.test_restore_append_region_frontier import case,Client,admit,read_current,oracle,annotation
from tests.restore_workflow.fixture import real_server,fresh_server
from tests.restore_workflow.cases import OperationRefusal
from amiga_reversing.tools import definition_type_scopes as scopes,definition_resources as resources


def prepare(client,fixture,start):
    base=admit(client);old=next(r for r in type_rows(fixture) if r['name']=='Pair')
    from amiga_reversing.tools.definition_append_current import AppendCurrent
    def forbidden(*a,**k):raise AssertionError('nominal lifecycle attempted whole-owner preparation')
    with patch.object(AppendCurrent,'document',forbidden):
        renamed=change(client,start,'target.custom_struct.rename',{'previous_name':'Pair','name':'RenamedPair'})
        visible={k:copy.deepcopy(old[k]) for k in ('name','size','fields')}
        visible['fields']=[{k:f[k] for k in ('name','type','size','offset')} for f in visible['fields']]
        created=change(client,start,'target.custom_struct.add',visible)
    assert created['job']['scope']=='native_owned_declarations'
    with resources.operation():
        current=read_current(fixture)
        assert current.value('append_coverage')['state']=='complete'
        assert current.value(scopes.PREFIX+'Pair')['code_contribution']=={'state':'complete_empty','count':0}
    return base,renamed,created


def current_view(client,offset,**kwargs):
    return client.call('inspect',source_offset=offset,expected_revision=client.call('state')['revision'],read_scope='current',**kwargs)


def link(client,start,expected=None):
    row=client.call('inspect',source_offset=start+44,expected_revision=expected or client.call('state')['revision'])
    return client.complete(client.call('interpret',expected_revision=row['revision'],
        command_id='target.code.register_seed.add',context={'kind':'target'},
        parameters={'hunk':0,'addr':start+50,'register':'A4','struct_name':'Pair'},
        evidence={'reason':'Complete native entry contribution for a new nominal subject.',
                  'evidence_refs':[row['locator']['row_key']]}))


@pytest.mark.parametrize('disk,axis,count',[(False,'code',0),(False,'code',64),(False,'storage',64),
    (True,'code',0),(True,'code',64),(True,'owners',64)])
def test_normal_entry_transfer_work(tmp_path,disk,axis,count,monkeypatch,record_property):
    from tests.restore_workflow.scope import measured,set_phase
    from tests.restore_workflow.index_budget import violations
    from amiga_reversing.tools import definition_append_current as primary
    with case(tmp_path,disk,axis,count) as (fixture,start),real_server() as origin:
        c=Client(origin,fixture);base,renamed,created=prepare(c,fixture,start)
        anchor=current_view(c,start+50,include_outgoing_references=True)
        def forbidden(*a,**k):raise AssertionError('entry transfer attempted whole-owner preparation')
        with monkeypatch.context() as local,measured(read_sets=True,allocation_counts=True) as work:
            local.setattr(primary.AppendCurrent,'document',forbidden)
            local.setattr(primary,'generation_changes',forbidden)
            set_phase('entry_save');saved=link(c,start,created['revision'])
            set_phase('entry_current');view=c.call('inspect',source_offset=start+50,
                expected_revision=saved['revision'],include_outgoing_references=True)
        assert 'Pair_second' in str(view['instructions']) and 'Pair_second' in str(view['outgoing_references'])
        assert view['outgoing_references']['revision']==saved['revision']
        old=c.call('inspect',source_offset=start+50,expected_revision=created['revision'],
            read_scope='held_revision',definition_root_pin=created['definition_root_pin'],include_outgoing_references=True)
        assert old['source_definition_row']==anchor['source_definition_row']
        assert old['outgoing_references']['items']==anchor['outgoing_references']['items']
        ordinary=saved['job']['reconciliation']['ordinary_work']
        record_property('entry_transfer_work',json.dumps({'disk':disk,'axis':axis,'count':count,
            'native':ordinary,'native_regions':[{k:r.get(k) for k in ('nodes','typed_state_copy_calls','typed_state_copy_bytes','node_state_capacity_bytes','node_state_live_bytes','slot_peak_bytes','slot_arena_peak_capacity','policy_serialized_bytes','serialized_output_bytes','borrowed_ffi_bytes')} for r in saved['job']['reconciliation']['accepted_region_work']], 'work':work,'violations':violations(work)}))
        assert 0<ordinary['native_allocation_calls']<=350,ordinary
        assert ordinary['native_allocation_requested_bytes']<=2768552,ordinary
        assert not violations(work),violations(work)
        # Wire-shape observation charges actual values, independently of caps.
        for shape in work.get('__wire_shapes__',{}).values():
            site=shape.get('owned_source_site')
            if site is not None:assert site[0]==0 and start+50<=site[1]<start+56,site
        with fresh_server() as (fresh,counts):
            cold=Client(fresh,fixture)
            assert 'Pair_second' in str(cold.call('inspect',source_offset=start+50,
                expected_revision=saved['revision'],include_outgoing_references=True))
            assert cold.call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'])['revision']==created['revision']
        assert not any(counts.values())
        for action in (created,renamed):c.call('rollback',expected_revision=c.call('state')['revision'],action_id=action['action']['action_id'])
        assert c.call('state')['revision']==base


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('damage',['source_unknown','effects_unknown','escape','caller'])
def test_normal_entry_transfer_refuses_incomplete_producer(tmp_path,disk,damage,monkeypatch):
    producer=scopes._nominal_entry_contributions
    with case(tmp_path,disk) as (fixture,start),real_server() as origin:
        c=Client(origin,fixture);_,_,created=prepare(c,fixture,start);seen=[]
        def broken(current,owner,roots,results,*args):
            seen.append(True)
            if damage=='source_unknown':results[0].binding_plans[-1].complete_names=False
            elif damage=='effects_unknown':results[0].native['effect_contract']['after']['unbounded']=True
            elif damage=='escape':results[0].native['effect_contract']['after']['rows'].append({'domain':'escape','state':'unknown'})
            else:roots= {s:{**r,'known_inbound':1} for s,r in roots.items()}
            return producer(current,owner,roots,results,*args)
        monkeypatch.setattr(scopes,'_nominal_entry_contributions',broken)
        with pytest.raises(OperationRefusal,match='incomplete|escaping|caller/source'):
            link(c,start)
        assert seen and c.call('state')['revision']==created['revision']
        assert 'RenamedPair_second' in str(current_view(c,start+50,include_outgoing_references=True))


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('rival',['note','shared_type'])
def test_normal_entry_transfer_rebases_or_refuses(tmp_path,disk,rival,monkeypatch,record_property):
    producer=scopes._nominal_entry_contributions
    with case(tmp_path,disk) as (fixture,start),real_server() as origin:
        c=Client(origin,fixture);peer=Client(origin,fixture);_,_,created=prepare(c,fixture,start)
        entered,release=Event(),Event();events=[]
        def held(*args,**kwargs):
            result=producer(*args,**kwargs);events.append('native_owned_output_ready');entered.set()
            assert release.wait(20);return result
        with monkeypatch.context() as local:
            local.setattr(scopes,'_nominal_entry_contributions',held)
            row=current_view(c,start+50)
            pending=c.call('interpret',expected_revision=row['revision'],command_id='target.code.register_seed.add',
                context={'kind':'target'},parameters={'hunk':0,'addr':start+50,'register':'A4','struct_name':'Pair'},
                evidence={'reason':'Exact entry ownership overlap.','evidence_refs':[row['locator']['row_key']]})
            try:
                assert entered.wait(20)
                assert 'RenamedPair_second' in str(current_view(peer,start+50,include_outgoing_references=True))
                peer.call('state')
                foreground=(annotation(peer,start+44,'Independent entry-transfer note.') if rival=='note' else
                    change(peer,start,'target.custom_struct.rename',{'previous_name':'Pair','name':'Elsewhere'}))
                events.append('foreground_saved');assert not release.is_set()
            finally:release.set()
            if rival=='shared_type':
                with pytest.raises(OperationRefusal,match='dependency_conflict'):c.complete(pending)
                assert c.call('state')['revision']==foreground['revision']
            else:
                saved=c.complete(pending);events.append('entry_saved')
                assert saved['job']['discarded_work']==saved['job']['retried_work']==0
                assert 'Independent entry-transfer note.' in str(current_view(peer,start+44))
                assert 'Pair_second' in str(current_view(peer,start+50,include_outgoing_references=True))
                oracle(fixture)
                assert c.call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'])['revision']==foreground['revision']
        assert c.call('rollback',expected_revision=foreground['revision'],action_id=foreground['action']['action_id'])['revision']==created['revision']
        record_property('entry_overlap',{'disk':disk,'rival':rival,'events':events})


@pytest.mark.parametrize('disk',[False,True])
def test_normal_entry_frozen_independent_bytes(tmp_path,disk,record_property):
    with case(tmp_path,disk) as (fixture,start),real_server() as origin:
        c=Client(origin,fixture);_,_,_=prepare(c,fixture,start);saved=link(c,start)
        new=next(r for r in type_rows(fixture) if r['name']=='Pair')
        saved=change(c,start,'target.custom_struct_field.rename',{'struct_name':'Pair','offset':2,'name':'new_second','authored_subject':subject(new)})
        oracle(fixture)
        proof=c.call('verify',expected_revision=saved['revision'],binary_assets=True)
        assert proof['exact'] and proof['definition_root_pin']['revision']==saved['revision']
        if disk:
            assert proof['coverage']['complete']
            assemblies=[r for r in proof['members'].values() if r['kind']=='independent_assembly']
            assert assemblies and all(r['native_exact'] and r['vasm_exact'] for r in assemblies)
        else:assert proof['framework_exact']
        record_property('entry_frozen_bytes',proof)


@pytest.mark.parametrize('disk',[False,True])
def test_full_producer_import_completeness_is_not_empty(tmp_path,disk,monkeypatch):
    from amiga_reversing.tools import source_definition_records as source
    coverage=source.nominal_frontier_coverage;seen=[]
    def checked(document,**kwargs):
        result=coverage(document,**kwargs)
        if kwargs.get('binding_input') is not None and document['policy'].get('absolute_storage_slots'):
            assert result[0]['state']=='complete',result[0]
            captured,program,keep=kwargs['binding_input']
            assert captured['body_units'] and captured['body_bindings']['rows']
            for damage in ('unknown','missing','coordinate','import','typed_slot'):
                broken=copy.deepcopy(captured);doc=document
                row=broken['body_bindings']['rows'][-1]
                if damage=='unknown':row['state']='unknown'
                elif damage=='missing':broken['body_bindings']['rows'].pop()
                elif damage=='coordinate':row['offset']+=1
                elif damage=='import':row['uses']=[]
                else:
                    doc={**document,'policy':{**document['policy'],
                        'absolute_storage_slots':[{**r,'pointer_struct':'Pair'} for r in document['policy']['absolute_storage_slots']]}}
                negative=coverage(doc,binding_input=(broken,program,keep))
                assert negative[0]['state']=='unknown',(damage,negative)
            seen.append(True)
        return result
    monkeypatch.setattr(source,'nominal_frontier_coverage',checked)
    with case(tmp_path,disk) as (fixture,start),real_server() as origin:
        admit(Client(origin,fixture))
    assert seen


@pytest.mark.parametrize('disk',[False,True])
def test_normal_entry_final_consumed_bytes_are_fresh(tmp_path,disk,monkeypatch):
    from amiga_reversing.tools import definition_owned_program as owned,definition_append_current as primary
    with case(tmp_path,disk) as (fixture,start),real_server() as origin:
        c=Client(origin,fixture);_,_,created=prepare(c,fixture,start)
        publish=primary.AppendCurrent.publish_batch;restores=[]
        def mutate(current,batch):
            group=batch.group(owned.GROUP);key=owned.key(0,start+50)
            assert key in group.expected and key in group.logical_expected
            ref=current.store.find(current.tree,primary.rk(current.owner,owned.GROUP,key))
            with current.store.data.open('r+b') as stream:
                stream.seek(ref.offset+ref.size-1);old=stream.read(1)
                stream.seek(ref.offset+ref.size-1);stream.write(bytes([old[0]^1]));stream.flush()
            restores.append((current.store.data,ref.offset+ref.size-1,old))
            return publish(current,batch)
        try:
            with monkeypatch.context() as local:
                local.setattr(primary.AppendCurrent,'publish_batch',mutate)
                with pytest.raises(OperationRefusal,match='bytes differ|digest|changed'):
                    link(c,start,created['revision'])
        finally:
            for path,offset,old in restores:
                with path.open('r+b') as stream:stream.seek(offset);stream.write(old);stream.flush()
        assert restores and c.call('state')['revision']==created['revision']
