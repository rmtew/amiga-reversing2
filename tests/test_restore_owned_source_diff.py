"""Exact-root semantic deltas follow native-owned definitions and consumers."""
import json
import pytest
from tests.restore_workflow.fixture import fixture_backend,real_server
from tests.restore_workflow.persistent_session import fixture_case,field_batch
from tests.restore_workflow.run import Session
from tests.restore_workflow.working_session import _document,oracle,assert_diff
from tests.restore_workflow.scope import measured,authenticated_read_set_failures,set_phase

@pytest.mark.parametrize('disk,code,types,owners',[(False,0,0,0),(False,64,0,0),(False,0,16,0),(True,0,0,0),(True,64,0,0),(True,0,0,64)],
    ids=['raw-base','raw-code64','raw-types16','disk-base','disk-code64','disk-owners64'])
def test_normal_declaration_diff_uses_owned_consumer_frontier(tmp_path,disk,code,types,owners,record_property):
    with fixture_backend('append-first'),fixture_case(tmp_path,disk,extra_code=code,extra_types=types,extra_owners=owners) as (fixture,route),real_server() as origin:
        client=Session(origin,fixture)
        base=client.call('state',migrate_current_definitions=True,**route)['revision']
        before=_document(fixture,disk)
        row=client.call('inspect',source_offset=6,**route)
        from unittest.mock import patch
        from amiga_reversing.tools import definition_append_current as primary
        def forbidden(*a,**kw):raise AssertionError('selected diff loaded a whole owner')
        with measured(read_sets=True,allocation_counts=True) as work:
            set_phase('owned_save')
            saved=client.complete(client.call('interpret_batch',expected_revision=base,
                entries=field_batch(row,'updated'),**route))
            set_phase('owned_current')
            current=client.call('inspect',source_offset=6,expected_revision=saved['revision'],include_outgoing_references=True,**route)
            assert 'Pair_updated' in str(current['instructions']) and 'Pair_updated' in str(current['outgoing_references'])
            set_phase('owned_diff')
            with patch.object(primary.AppendCurrent,'document',forbidden),measured(read_sets=True) as diff_work:
                diff=client.call('query',kind='source_diff',base_revision=base,revision=saved['revision'],**route)
        after=_document(fixture,disk)
        from tests.restore_workflow.index_budget import violations
        errors=violations(work)
        unrelated=[]
        for phase,values in work.items():
            if not phase.startswith('owned_diff'):continue
            for key in values.get('append_body_keys',{}):
                parts=key.split('\x1f')
                if len(parts)==4 and parts[2]=='accepted_source_program' and int(parts[3].split(':')[1],16)>=18:unrelated.append(key)
        record_property('actual_work',json.dumps({'disk':disk,'code':code,'types':types,'owners':owners,'work':work,'violations':errors,'unrelated':unrelated}))
        record_property('actual_diff',json.dumps(diff))
        assert not unrelated
        assert not errors,errors
        assert not authenticated_read_set_failures(diff_work)
        expected=oracle(before,after)
        assert expected['operands'][0]['source_offset']==6
        assert diff['operands']==expected['operands']
        assert diff['references']==expected['references']
        assert_diff(diff,expected,base,saved['revision'])


def test_root_diff_is_a_normal_cold_held_and_inverse_consumer(tmp_path,record_property):
    from tests.restore_workflow.fixture import fresh_server,accepted_owner
    from tests.test_restore_binding_program import full_oracle
    from tests.test_restore_append_semantic_generation import edit
    from amiga_reversing.tools import definition_source_diff as diffing,definition_resources as resources
    with fixture_backend('append-first'),fixture_case(tmp_path,False,extra_code=64,extra_types=16) as (fixture,route),real_server() as origin:
        client=Session(origin,fixture);second=Session(origin,fixture)
        base=client.call('state',migrate_current_definitions=True)['revision']
        before,old_pin=full_oracle(fixture,route)
        row=client.call('inspect',source_offset=6)
        first=client.complete(client.call('interpret_batch',expected_revision=base,entries=field_batch(row,'updated')))
        after,pin=full_oracle(fixture,route)
        expected=oracle(before,after)
        note_row=second.call('inspect',source_offset=12)
        note=second.call('interpret',command_id='comment.edit',expected_revision=first['revision'],context=note_row['commands']['context'],
            parameters={'text':'Independent foreground progress after the selected proof.'},
            evidence={'reason':'Public independent instruction.','evidence_refs':[note_row['locator']['row_key']]})
        assert note['revision']!=first['revision']
        # Exact held pins remain usable across a newer HEAD and cold reopen.
        with accepted_owner(fixture,revision=old_pin) as old,accepted_owner(fixture,revision=pin) as new:
            held=diffing.compare(old,new)
            assert_diff(held,expected,base,first['revision'])
        with fresh_server() as (fresh,_):
            cold=Session(fresh,fixture)
            got=cold.call('query',kind='source_diff',base_revision=base,revision=first['revision'])
            assert got==held
            reverted=cold.call('rollback',expected_revision=note['revision'],action_id=first['actions'][0]['action_id'])
            assert 'Independent foreground progress' in str(cold.call('inspect',source_offset=12))
            undo_diff=cold.call('query',kind='source_diff',base_revision=note['revision'],revision=reverted['revision'])
            current,_=full_oracle(fixture,route)
            with accepted_owner(fixture,revision=note['revision']) as noted:previous=noted.document()
            assert_diff(undo_diff,oracle(previous,current),note['revision'],reverted['revision'])
            restored=cold.call('rollback',expected_revision=reverted['revision'],action_id=note['action']['action_id'])
            assert restored['revision']==base
            same=cold.call('query',kind='source_diff',base_revision=base,revision=restored['revision'])
            assert not same['operands'] and not same['references']['added'] and not same['references']['removed']
        record_property('held_inverse',json.dumps({'prior':old_pin.record(),'changed':pin.record(),'full_oracle':True,'cold':True,'exact_inverse':True}))


def test_native_extent_contribution_retracts_and_refuses_omission(tmp_path):
    from tests.restore_workflow.fixture import accepted_owner
    from amiga_reversing.tools import definition_routine_index as intervals,definition_append_current as primary
    from amiga_reversing.tools import definition_generation_proof as generations
    with fixture_backend('append-first'),fixture_case(tmp_path,False) as (fixture,route),real_server() as origin:
        client=Session(origin,fixture);client.call('state',migrate_current_definitions=True)
        with accepted_owner(fixture) as current:
            name='source_routine_boundaries/00000006';record=current.value(name)
            assert intervals.containing(current,0,8)=={6}
            changed={**record,'start':8,'closed':False}
            # Unbound fault controls preserve stale proof status; they cannot
            # bless changed geometry or keep its old attribution alive.
            delta=generations.unbound_member_replacement(current,name,record,changed)
            intervals.require_append_contributions(current,delta)
            routes={key for key,value in delta.items() if key.startswith(intervals.append_prefix(current.owner))}
            assert routes and all(delta[key] is None for key in routes)
            damaged=dict(delta);damaged.pop(next(iter(routes)))
            with pytest.raises(ValueError,match='incomplete owned routine extent'):
                intervals.require_append_contributions(current,damaged)
            forged={intervals.append_prefix(current.owner)+'32:00000008\x1f00000006':{'closed':True}}
            with pytest.raises(ValueError,match='incomplete owned routine extent'):
                intervals.require_append_contributions(current,forged)


@pytest.mark.parametrize('overlap',[False,True],ids=['moved-unique','ambiguous'])
def test_actual_native_extent_ambiguity_keeps_the_real_delta_unassigned(tmp_path,overlap):
    from tests.restore_workflow.fixture import accepted_owner
    from tests.restore_workflow.cases import mutate
    from amiga_reversing.tools import definition_append_current as primary,definition_type_scopes as scopes
    from amiga_reversing.tools import definition_checkpoint as dc,definition_generation_proof as generations
    with fixture_backend('append-first'),fixture_case(tmp_path,False) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True)['revision']
        note=mutate(c,'comment.edit',{'text':'Delta inside a real suffix.'},offset=10)
        with accepted_owner(fixture) as current:
            document=current.document();dll=dc.cb._platform_file_dll(dc.ROOT)
            suffix=[u for u in document['source_selections'] if u['source_offset']==10]
            record=scopes.control_boundary(document,current.raw,suffix,dll)
            assert record['closed'] and (record['start'],record['end'])==(10,12)
            changes=primary.group_values(current.owner,scopes.ROUTINES+'0000000a',record)
            if not overlap:
                name=scopes.ROUTINES+'00000006'
                changes.update(generations.unbound_member_replacement(current,name,current.value(name),None))
            from amiga_reversing.tools.definition_routine_index import require_append_contributions
            require_append_contributions(current,changes)
            pin=current.store.commit(changes,expected=current.root_binding)
        actual=c.call('query',kind='source_diff',base_revision=base,revision=pin.revision)
        assert actual['affected_routines']==[]
        assert actual['unassigned']==[{'section_index':0,'source_offset':10,'reason':'no unique admitted routine boundary'}]
        assert actual['comments']==[{'section_index':0,'source_offset':10,'before':None,'after':'Delta inside a real suffix.'}]


def test_normal_code_data_and_declaration_withdrawal_are_real_deltas(tmp_path):
    from tests.restore_workflow.fixture import project_fixture
    from tests.restore_workflow.cases import mutate,undo
    from tests.test_restore_binding_program import full_oracle
    with fixture_backend('append-first'),project_fixture() as fixture,real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True)['revision']
        before,_=full_oracle(fixture,{})
        saved=mutate(c,'target.code.seed',{'hunk':0,'addr':36,'name':'diff_entry'})
        after,_=full_oracle(fixture,{})
        diff=c.call('query',kind='source_diff',base_revision=base,revision=saved['revision'])
        assert any(r['source_offset']==36 and r['after']['kind']=='instruction' for r in diff['source_decisions'])
        removed=mutate(c,'target.seed.remove',{'seed_id':saved['action']['seed']['seed_id']})
        inverse=c.call('query',kind='source_diff',base_revision=saved['revision'],revision=removed['revision'])
        assert any(r['source_offset']==36 and r['before']['kind']=='instruction' and
                   (r['after'] is None or r['after']['kind']!='instruction') for r in inverse['source_decisions'])
        full_oracle(fixture,{})
        undo(c,removed['action']);undo(c,saved['action']);assert c.ready()['revision']==base
    with fixture_backend('append-first'),fixture_case(tmp_path,False) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True)['revision']
        before,_=full_oracle(fixture,{})
        saved=mutate(c,'target.custom_struct_field.remove',{'struct_name':'Pair','offset':2})
        after,_=full_oracle(fixture,{})
        diff=c.call('query',kind='source_diff',base_revision=base,revision=saved['revision'])
        assert_diff(diff,oracle(before,after),base,saved['revision'])
        assert diff['references']['removed'] and diff['global_definitions']['declarations']['removed']
        undo(c,saved['action']);assert c.ready()['revision']==base


@pytest.mark.parametrize('which',['body','interval'])
def test_cold_diff_refuses_actual_selected_extent_mutation(tmp_path,which):
    from tests.restore_workflow.fixture import accepted_owner,fresh_server
    from tests.restore_workflow.cases import OperationRefusal
    from amiga_reversing.tools import definition_owned_program as owned,definition_routine_index as intervals
    with fixture_backend('append-first'),fixture_case(tmp_path,False) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True)['revision']
        row=c.call('inspect',source_offset=6)
        changed=c.complete(c.call('interpret_batch',expected_revision=base,entries=field_batch(row,'changed')))
        with accepted_owner(fixture,revision=changed['revision']) as current:
            if which=='body':
                from amiga_reversing.tools.definition_append_current import rk
                key=rk(current.owner,owned.GROUP,owned.key(0,6));ref=current.store.find(current.tree,key)
                ref=current.store.primary_header(key,ref)[1]
            else:
                prefix=intervals.append_prefix(current.owner)
                coordinate=next(intervals.cells(6,12))
                key=prefix+coordinate+'\x1f00000006'
                assert current.store.get(current.tree,key)['start']==6
                ref=current.store.find(current.tree,key)
            path=current.store.data;offset=ref.offset+ref.size-1
        with open(path,'r+b') as stream:
            stream.seek(offset);old=stream.read(1);stream.seek(offset);stream.write(bytes([old[0]^1]));stream.flush()
        try:
            with fresh_server() as (fresh,_):
                cold=Session(fresh,fixture)
                with pytest.raises(OperationRefusal,match='digest|integrity|hash|extent'):
                    cold.call('query',kind='source_diff',base_revision=base,revision=changed['revision'])
        finally:
            with open(path,'r+b') as stream:stream.seek(offset);stream.write(old)
        assert c.ready()['revision']==changed['revision']


def test_cold_attribution_does_not_refresh_incompatible_generation_binding(tmp_path):
    import copy
    from tests.restore_workflow.fixture import accepted_owner
    from amiga_reversing.tools import definition_generation_proof as generations,definition_routine_index as intervals
    with fixture_backend('append-first'),fixture_case(tmp_path,False) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);c.call('state',migrate_current_definitions=True)
        with accepted_owner(fixture) as current:
            name='source_routine_boundaries/00000006';record=current.value(name)
            wrong=copy.deepcopy(record);wrong['binding']['backend_sha256']='0'*64
            changes=generations.unbound_member_replacement(current,name,record,wrong)
            intervals.require_append_contributions(current,changes)
            routes={k:v for k,v in changes.items() if k.startswith(intervals.append_prefix(current.owner))}
            assert routes and all(v is None for v in routes.values())
            pin=current.store.commit(changes,expected=current.root_binding)
        with accepted_owner(fixture,revision=pin) as held:
            assert intervals.containing(held,0,8)==set()


def test_region_binding_retains_canonical_owner_without_cold_proof_translation():
    from amiga_reversing.tools import definition_routine_index as intervals,definition_resources as resources
    with resources.operation():
        binding={'input':{'sha256':'a'},'backend_sha256':'b','context':{},'member':'main'}
        name='source_routine_boundaries/00000000'
        record={'schema':'accepted-scalar-routine-v1','start':0,'end':4,'closed':True,
                'binding':{'generation_binding':sorted(binding)}}
        generation={'members':{name:record},'binding':binding}
        assert intervals.append_contribution('main','source_region_generation/0',generation)
        assert not intervals.append_contribution('main',name,{**record,'binding':{**binding,'member':'overlay'}})


def test_missing_attribution_admission_refuses_without_scanning_old_families(tmp_path):
    from tests.restore_workflow.fixture import accepted_owner
    from tests.restore_workflow.cases import mutate,OperationRefusal
    with fixture_backend('append-first'),fixture_case(tmp_path,False) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True)['revision']
        saved=mutate(c,'comment.edit',{'text':'A real delta must not invent ownership.'},offset=6)
        with accepted_owner(fixture) as current:
            pin=current.store.commit({current.owner+'\x1froutine_extent_schema':None},expected=current.root_binding)
        with pytest.raises(OperationRefusal,match='routine extent contribution'):
            c.call('query',kind='source_diff',base_revision=base,revision=pin.revision)
