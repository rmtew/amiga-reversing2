"""Attribute unchanged strict gates, then falsify routing-layout claims.

The ordinary witness and strict acceptance assertions remain in their original
file. These observations do not turn a profile or a model into adoption.
"""
import json
from collections import defaultdict
import pytest
from tests.test_ordinary_keyed_frontier import ordinary_frontier_sample


def attribution(details):
    shapes=details['__wire_shapes__'];result={}
    for phase,values in details.items():
        if phase.startswith('__'):continue
        rows=defaultdict(lambda:{'objects':0,'initial_bytes':0,'recheck_bytes':0,'parse_bytes':0,'constructed':0})
        for path,record in values.get('object_read_set',{}).items():
            shape=shapes[path]
            kind='page' if shape['keys']==['children'] else 'run' if shape['keys']==['next','run'] else 'leaf' if shape['keys']==['key','value'] else record['category']
            families=','.join(sorted(record.get('logical_families',[]))) or 'unassigned'
            key=kind+'|'+families;r=rows[key];size=record['size']
            r['objects']+=1;r['initial_bytes']+=size*record['initial_calls'];r['recheck_bytes']+=size*record['recheck_calls']
            r['parse_bytes']+=record['parse_bytes'];r['constructed']+=record.get('constructed_calls',0)
        total=sum(r['initial_bytes']+r['recheck_bytes'] for r in rows.values())
        assert total==values.get('object_hash_bytes',0),('unattributed actual bytes',phase,total,values.get('object_hash_bytes'))
        result[phase]={'routes':dict(rows),'hash_bytes':total,'lookups':values.get('index_node_lookups',0),
            'writes':values.get('immutable_object_written_bytes',0),'syncs':values.get('filesystem_file_syncs',0),
            'lookup_sources':values.get('index_lookup_sources',{}),'ancestry_stages':values.get('index_ancestry_by_stage',{}),
            'auth_stages':values.get('object_auth_by_stage',{})}
    return result


@pytest.mark.parametrize('disk,axis',[(False,'code'),(True,'code'),(True,'owners')])
def test_normal_route_shapes_explain_the_strict_residual(tmp_path,disk,axis,record_property):
    rows=[]
    for count in (0,64):
        folder=tmp_path/str(count);folder.mkdir();details={}
        sample=ordinary_frontier_sample(folder,disk,axis,count,details=details)
        rows.append({'sample':sample,'attribution':attribution(details),'shapes':list(details['__wire_shapes__'].values())})
    record_property('normal_route_attribution',json.dumps(rows,sort_keys=True))
    assert all(s['sample']['guards'] and all(g['policy'] and g['labels'] for g in s['sample']['guards']) for s in rows)
    assert rows[1]['sample']['operation']['index_metadata_hash_bytes']>rows[0]['sample']['operation']['index_metadata_hash_bytes']


def test_adaptive_ancestry_changes_even_when_selected_value_does_not(tmp_path,record_property):
    """Real current index: a split is proof work, not an unrelated leaf scan."""
    from amiga_reversing.tools.definition_project_index import OwnerIndex
    from amiga_reversing.tools import definition_resources as resources
    from tests.restore_workflow.scope import measured,set_phase
    from tests.test_ordinary_keyed_frontier import totals
    selected='owner/selected';absent='owner/selectef'
    before=OwnerIndex.create(tmp_path,{selected:{'digest':'a'*64}})
    after=before.with_value('owner/selectee',{'digest':'b'*64})
    def read(index):
        with measured(read_sets=True) as work:
            set_phase('cold_adaptive_point')
            with resources.operation():
                assert index[selected]=={'digest':'a'*64}
                assert absent not in index
        return totals(work)
    old,new=read(before),read(after)
    assert new['object_hash_bytes']>old['object_hash_bytes']>0
    assert after.without_value('owner/selectee').descriptor==before.descriptor
    assert before[selected]==after[selected]
    record_property('adaptive_point_proof',json.dumps({'before':old,'after':new,
        'selected_value_unchanged':True,'absent_key_preserved':True,'exact_inverse':True},sort_keys=True))


def test_existing_fixed_coordinate_route_is_constant_but_costlier(tmp_path,record_property):
    """Existing finite-key route, not a new format or proposed default.

    It demonstrates the price of topology-independent exact point work. It
    cannot replace ordered variable-length family/name/prefix routing as-is.
    """
    from amiga_reversing.tools.definition_project_index import OwnerIndex
    from amiga_reversing.tools import definition_resources as resources
    from tests.restore_workflow.scope import measured,set_phase
    from tests.test_ordinary_keyed_frontier import totals
    key='00000000:00000006';value={'digest':'a'*64};rows=[];writes=[]
    for typed in (False,True):
        base=OwnerIndex.create(tmp_path,{key:value},domain='source-offset32' if typed else None)
        grown=base.changed({f'00000000:{n+16:08x}':{'digest':'b'*64} for n in range(64)})
        pair=[]
        for index in (base,grown):
            with measured() as work:
                set_phase('cold_fixed_point')
                with resources.operation():assert index[key]==value
            pair.append(totals(work)['object_hash_bytes'])
        rows.append(pair)
        costs=[]
        for index in (base,grown):
            with measured() as work:
                set_phase('fixed_point_update')
                with resources.operation():changed=index.with_value(key,{'digest':'c'*64})
            costs.append({k:totals(work).get(k,0) for k in ('immutable_objects_created','immutable_object_written_bytes','filesystem_file_syncs','object_hash_bytes')})
            assert changed.with_value(key,value).descriptor==index.descriptor
        writes.append(costs)
    assert rows[1][0]==rows[1][1]>rows[0][0]>0
    record_property('finite_coordinate_proof',json.dumps({'literal':rows[0],'existing_uint32':rows[1],'writes':writes,
        'not_a_general_namespace_replacement':True},sort_keys=True))


def optimistic_terminal_fold(rows):
    """Lower cost bound for merging terminal runs into existing full-key leaves.

    Grant it elimination of ALL run-node reads/writes, even nonterminal ones it
    could not really remove. Keep the same branch proof topology. If even this
    stronger concession grows, don't build a production codec to test again.
    """
    answer=[]
    for row in rows:
        total=row['sample']['operation']['object_hash_bytes'];runs=0;pages=0;run_objects=0
        for phase in row['attribution'].values():
            for key,r in phase['routes'].items():
                if key.startswith('run|'):
                    runs+=r['initial_bytes']+r['recheck_bytes'];run_objects+=r['constructed']
                if key.startswith('page|'):pages+=r['initial_bytes']+r['recheck_bytes']
        answer.append({'actual_auth':total,'optimistic_fold_auth':total-runs,'branch_auth':pages,
            'optimistic_removed_constructed_runs':run_objects})
    return answer


@pytest.mark.parametrize('axis',[0,1,2],ids=['raw-code','disk-code','disk-owner'])
def test_terminal_fold_rejected_before_another_storage_integration(axis,record_property):
    from pathlib import Path
    frozen=json.loads(Path(__file__).with_name('restore_workflow').joinpath('keyed-route-attribution-2ed221cb.json').read_text())
    result=optimistic_terminal_fold(frozen[axis])
    assert result[1]['optimistic_fold_auth']>result[0]['optimistic_fold_auth']>0
    assert result[1]['branch_auth']>result[0]['branch_auth']>0
    record_property('rejected_terminal_fold',json.dumps(result,sort_keys=True))
