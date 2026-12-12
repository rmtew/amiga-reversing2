"""Normal selected-root acceptance for one certified native closure.

Correctness and durable undo precede the work assertion: a rejected proposal or
fast no-op must never qualify as a selected root edit. No new API or producer.
"""
import time
from collections import Counter
from unittest.mock import patch

import pytest

from amiga_reversing.tools import definition_checkpoint as dc, definition_components as cc
from tests.restore_workflow.cases import source, undo, mutate, clean_reopen_agreement
from tests.restore_workflow.scope import measured, set_phase
from tests.test_restore_owner_label_control import admitted_owner, root_seed
from tests.test_restore_caller_session import MemberSession, normal_current
from tests.test_restore_region_disk import selected, clean_disk
from tests.restore_workflow.fixture import fresh_server


@pytest.mark.parametrize('disk', [False, True])
@pytest.mark.parametrize('code', [0, 64])
def test_normal_root_uses_only_its_admitted_closure(tmp_path, disk, code, record_property):
    """Same already-reachable helper, not a broad newly discovered component."""
    with admitted_owner(tmp_path, disk, code) as (c, f, current, start, admission):
        base = c.ready()['revision']
        original = source(c)
        authored = mutate(c, 'comment.edit', {'text': 'Authored outside selected root output.'}, offset=start+44)
        old_owner = selected(f)[1] if disk else normal_current(f)
        old = old_owner.document()
        native = dc.reconcile_artifact
        inputs = []
        def observe(document, *args, **kwargs):
            inputs.append({'spans': len(document['definitions']['spans']),
                           'facts': len(document['definitions']['facts']),
                           'requests': len(document['definitions']['label_requests'])})
            return native(document, *args, **kwargs)
        from amiga_reversing.tools import definition_resources as resources
        memory_before = resources.memory_status()
        pool_before = resources.POOL.counters()
        set_phase('selected_root_save')
        began = time.perf_counter()
        def no_whole_owner(*a,**kw):raise AssertionError('certified root used retired whole-owner hydration')
        with measured(read_sets=True, allocation_counts=True) as work, patch.object(dc, 'reconcile_artifact', observe), patch.object(cc.CurrentDefinitions,'document',no_whole_owner):
            added = root_seed(c, 'selected_overlap', 24)
        elapsed = time.perf_counter()-began
        memory_after = resources.memory_status()
        pool_after = resources.POOL.counters()
        live_owner = selected(f)[1] if disk else normal_current(f)
        live = live_owner.document()
        layout = {}
        for family in ('facts', 'label_requests'):
            name = 'definitions/'+family
            prior, after = old_owner.manifest['groups'][name], live_owner.manifest['groups'][name]
            changed = after['chunks'].changed_keys(prior['chunks'])
            ordinal_only = []
            for key in changed:
                a, b = prior['chunks'].get(key), after['chunks'].get(key)
                if a is not None and b is not None:
                    aa, bb = old_owner._chunk(name,a), live_owner._chunk(name,b)
                    if Counter(dc.canonical(r) for _,r in aa) == Counter(dc.canonical(r) for _,r in bb):
                        ordinal_only.append(key)
            layout[family] = {'changed_cells':len(changed), 'semantic_unchanged_cells':ordinal_only}
        # Existing v1 ownership must not be relabelled as a partial claim.
        from amiga_reversing.tools.source_definition_records import require_control_output_header
        with pytest.raises(ValueError,match='ownership'):
            require_control_output_header({**live['definitions']['output_ownership'],
                'region':{'section':0,'start':24,'end':30}},live['input']['size'])
        # The added root does not change accepted instruction closure at all.
        # It does change authored root and native fact/request contributions.
        assert live['definitions']['spans'] == old['definitions']['spans']
        assert Counter(dc.canonical(r) for r in live['definitions']['facts']) != Counter(dc.canonical(r) for r in old['definitions']['facts'])
        assert any(r['addr'] == 24 and r['name'] == 'selected_overlap' for r in live['policy']['seeded_code_entrypoints'])
        assert 'Authored outside selected root output.' in str(c.call('inspect', source_offset=start+44))
        if disk:
            clean_disk(c, control_occurrences=True)
        else:
            clean_reopen_agreement(c, dependency_kinds=(9,10,11,12,13,15), control_occurrences=True)
        with fresh_server() as (server, _):
            fresh = MemberSession(server, f)
            assert source(fresh) == source(c)
            undo(fresh, added['action'])
            assert 'Authored outside selected root output.' in str(fresh.call('inspect', source_offset=start+44))
            undo(fresh, authored['action'])
            assert fresh.ready()['revision'] == base and source(fresh) == original
        profile = added['job']['reconciliation']
        record_property('selected_root', {'disk': disk, 'unrelated_routines': code,
            'admission_seconds': admission, 'durable_save_seconds': elapsed,
            'actual_native_inputs': inputs, 'operation_work': work,
            'primary_layout':layout, 'memory_before':memory_before,'memory_after':memory_after,
            'resource_pool_before':pool_before,'resource_pool_after':pool_after,
            'memory_scope':'Whole test/server process, not isolated native peak; pool counters are owned retained capacity, not RSS.',
            'reconciliation': profile, 'accepted_closure_unchanged': True,
            'clean_multiset_source': True, 'restart_inverse': True})
        # Deliberately strict and shared with the original locality gate.
        # Header authentication/index ancestry is reported separately; it may
        # not be substituted for materialized/solved unrelated source payload.
        assert profile['scope']=='selected_native_control'
        ordinary=profile['ordinary_work']
        assert not inputs,'certified root fell through to whole-owner native construction'
        assert ordinary['affected_nodes']==ordinary['source_selections_preserved']==2
        assert ordinary['outside_queue_items']==0
        assert all(w['nodes']==2 and w['boundary_nodes']==9 and w['decoded_candidates']==9 and w['outside_queue_items']==0 for w in ordinary['native_work'])
        assert ordinary['source_native_work']['nodes']==2
        assert ordinary['materialized_definition_rows']>=ordinary['native_input_fact_rows']+ordinary['native_input_span_rows'], 'row observation was not active'
        assert profile['owned_output']['before']['fact_count']==4 and profile['owned_output']['after']['fact_count']==6
        assert profile['ordinary_work']['whole_owner_document_materialized'] is False
        assert all(row['spans'] <= 3 for row in inputs), 'root edit imported unrelated accepted instructions'
        assert profile['ordinary_work']['source_selections_replanned'] <= 3


def test_support_oracle_keeps_duplicates_and_all_fields():
    """Order is not a support owner; omissions and changed winners remain red."""
    from tests.restore_workflow.cases import assert_control_definition_equivalence
    import copy
    base={'facts':[{'kind':1,'offset':2,'source_offset':0},{'kind':1,'offset':2,'source_offset':0}],
          'label_requests':[{'offset':2,'confidence':3},{'offset':2,'confidence':3}],
          'labels':[{'offset':0},{'offset':2}],'spans':[{'offset':0,'size':2}],
          'output_ownership':{'complete':True,'facts':2,'label_requests':2}}
    reordered=copy.deepcopy(base);reordered['labels'].reverse()
    assert_control_definition_equivalence(base,reordered)
    for family in ('facts','label_requests'):
        bad=copy.deepcopy(reordered);bad[family].pop()
        with pytest.raises(AssertionError,match='occurrence'):assert_control_definition_equivalence(base,bad)
    bad=copy.deepcopy(reordered);bad['facts'][0]['source_offset']=4
    with pytest.raises(AssertionError,match='occurrence'):assert_control_definition_equivalence(base,bad)
    bad=copy.deepcopy(reordered);bad['spans'][0]['size']=4
    with pytest.raises(AssertionError,match='spans'):assert_control_definition_equivalence(base,bad)


@pytest.mark.parametrize('mode',['unphased','missing_edge','unknown_type'])
def test_selected_native_imports_never_turn_unknown_into_permission(tmp_path,mode,record_property):
    import copy
    from amiga_reversing.tools import definition_control_regions as regions
    original=regions.project;attempts=[]
    def unproved(current,spans,facts,policy,start,end):
        facts,policy=copy.deepcopy(facts),copy.deepcopy(policy);attempts.append(mode)
        if mode=='unphased':
            for row in facts:
                if row['kind']==1 and row['offset']==0:row.update(has_runtime_address=0,runtime_address=0)
        elif mode=='missing_edge':
            facts=[r for r in facts if not(r['kind']==1 and r['offset']==start and r['reason']==4)]
        else:policy['entry_register_seeds']=[]
        return original(current,spans,facts,policy,start,end)
    with admitted_owner(tmp_path,False) as (c,f,current,start,admission):
        base=c.ready()['revision'];before=source(c)
        with patch.object(regions,'project',unproved):added=root_seed(c,'unknown_import',24)
        assert attempts and added['job']['selected_control_refusal']
        assert added['job']['reconciliation']['ordinary_work']['whole_owner_document_materialized'] is True
        clean_reopen_agreement(c,dependency_kinds=(9,10,11,12,13,15),control_occurrences=True)
        undo(c,added['action']);assert c.ready()['revision']==base and source(c)==before
        record_property('selected_refusal',{'mode':mode,'reason':added['job']['selected_control_refusal'],
            'broader_native':True,'clean_oracle':True,'exact_inverse':True})


def test_admitted_absent_nominal_input_uses_broader_current_collector(tmp_path,record_property):
    from tests import test_restore_owner_label_control as fixture_module
    native_fixture=fixture_module.shared_storage_subsystem
    def absent(*a,**kw):
        text,metadata,start,other=native_fixture(*a,**kw)
        metadata['entry_register_seeds']=[r for r in metadata['entry_register_seeds'] if r.get('entry_offset')!=24]
        return text,metadata,start,other
    with patch.object(fixture_module,'shared_storage_subsystem',absent),admitted_owner(tmp_path,False) as (c,f,current,start,admission):
        base=c.ready()['revision'];before=source(c)
        assert 'Pair_second' not in str(c.call('inspect',source_offset=24))
        added=root_seed(c,'unknown_entry',24)
        assert added['job']['selected_control_refusal']
        assert added['job']['reconciliation']['ordinary_work']['whole_owner_document_materialized'] is True
        assert 'Pair_second' not in str(c.call('inspect',source_offset=24))
        clean_reopen_agreement(c,control_occurrences=True)
        undo(c,added['action']);assert c.ready()['revision']==base and source(c)==before
        record_property('absent_input',{'explicit_broader_reason':added['job']['selected_control_refusal'],'no_invented_field':True})


@pytest.mark.parametrize('disk',[False,True])
def test_selected_root_retract_rejoin_composes_notes_and_refuses_real_conflict(tmp_path,disk,record_property):
    from threading import Event
    from amiga_reversing.tools import definition_control_regions as regions
    from tests.restore_workflow.cases import OperationRefusal
    entered,release=Event(),Event();calls=[];native=regions.project
    def gate(*a,**kw):
        calls.append(1)
        if len(calls)==1:entered.set();assert release.wait(30)
        return native(*a,**kw)
    with admitted_owner(tmp_path,disk) as (c,f,current,start,admission):
        base=c.ready()['revision'];before=source(c)
        def submit(name):
            row=c.call('inspect',source_offset=24)
            return c.call('interpret',expected_revision=row['revision'],command_id='target.code.seed',
                context=row.get('target_context',{'kind':'target'}),parameters={'hunk':0,'addr':24,'name':name},
                evidence={'reason':'Selected overlap uses the same native root producer.', 'evidence_refs':[row['locator']['row_key']]})
        with patch.object(regions,'project',gate):
            pending=submit('overlap');assert entered.wait(30)
            try:
                assert c.call('inspect',source_offset=start+44)['revision']==c.ready()['revision']
                note=mutate(c,'comment.edit',{'text':'Foreground work during selected control.'},offset=start+44)
                assert not release.is_set()
            finally:release.set()
            added=c.complete(pending)
        assert added['job']['reconciliation']['scope']=='selected_native_control'
        assert added['job']['discarded_work']==added['job']['retried_work']==0
        # Actual ordinary removal/rejoin, not snapshot undo standing in for it.
        row=c.call('inspect',source_offset=24)
        removed=c.complete(c.call('interpret',expected_revision=row['revision'],command_id='target.seed.remove',
            context=row.get('target_context',{'kind':'target'}),parameters={'seed_id':added['action']['seed']['seed_id']},
            evidence={'reason':'Retract the region contribution while the independent caller survives.', 'evidence_refs':[row['locator']['row_key']]}))
        assert removed['job']['reconciliation']['scope']=='selected_native_control'
        joined=root_seed(c,'overlap',24)
        assert joined['job']['reconciliation']['scope']=='selected_native_control'
        if disk:clean_disk(c,control_occurrences=True)
        else:clean_reopen_agreement(c,dependency_kinds=(9,10,11,12,13,15),control_occurrences=True)
        with fresh_server() as (server,_):
            fresh=MemberSession(server,f)
            for result in (joined,removed,added):undo(fresh,result['action'])
            assert 'Foreground work' in str(fresh.call('inspect',source_offset=start+44))
        entered.clear();release.clear();calls.clear()
        with patch.object(regions,'project',gate):
            pending=submit('conflicting');assert entered.wait(30)
            try:
                renamed=mutate(c,'label.rename',{'name':'accepted_foreground_name'},offset=24,row_kind='label')
                assert not release.is_set()
            finally:release.set()
            with pytest.raises(OperationRefusal,match='conflict|changed|stale'):c.complete(pending)
        assert 'accepted_foreground_name' in str(c.call('inspect',source_offset=14))
        assert 'Foreground work' in str(c.call('inspect',source_offset=start+44))
        undo(c,renamed['action']);undo(c,note['action'])
        assert c.ready()['revision']==base and source(c)==before
        record_property('selected_session',{'disk':disk,'normal_retraction_rejoin':True,'disjoint_note_survived':True,
            'discarded':added['job']['discarded_work'],'retried':added['job']['retried_work'],
            'real_namespace_conflict':True,'fresh_reopen_exact_inverse':True})


def test_selected_root_mutation_during_prepare_never_publishes(tmp_path):
    from threading import Event
    from amiga_reversing.tools import definition_control_regions as regions
    from tests.restore_workflow.cases import OperationRefusal
    entered,release=Event(),Event();native=regions.project
    def gate(*a,**kw):entered.set();assert release.wait(30);return native(*a,**kw)
    with admitted_owner(tmp_path,False) as (c,f,current,start,admission):
        base=c.ready()['revision'];before=source(c);row=c.call('inspect',source_offset=24)
        raw=current.original.read_bytes()
        try:
            with patch.object(regions,'project',gate):
                pending=c.call('interpret',expected_revision=row['revision'],command_id='target.code.seed',
                    context=row.get('target_context',{'kind':'target'}),parameters={'hunk':0,'addr':24,'name':'mutated'},
                    evidence={'reason':'Input bytes must remain bound through publication.','evidence_refs':[row['locator']['row_key']]})
                assert entered.wait(30)
                current.original.write_bytes(bytes([raw[0]^1])+raw[1:]);release.set()
                with pytest.raises(OperationRefusal,match='identity|input|changed|bytes'):c.complete(pending)
        finally:release.set();current.original.write_bytes(raw)
        assert c.ready()['revision']==base and source(c)==before


def test_selected_disk_frozen_order_and_byte_oracle_once(tmp_path,record_property):
    from amiga_reversing.tools import source_definition_records as sr
    import copy
    with admitted_owner(tmp_path,True,64) as (c,f,current,start,admission):
        base=c.ready()['revision'];before=source(c)
        added=root_seed(c,'frozen_overlap',24)
        assert added['job']['reconciliation']['scope']=='selected_native_control'
        saved=selected(f)[1].document();reordered=copy.deepcopy(saved)
        for family in ('facts','label_requests','labels'):reordered['definitions'][family].reverse()
        reordered=dc.seal(reordered)
        # Concrete normal emitter control: support order is not source authority.
        # No HEAD or old certificate is relabelled and no diagnostics are forged.
        packages=[]
        for document in (saved,reordered):
            artifact=sr.open_source_artifact(document,current.original)
            try:packages.append(artifact.source_package_payload())
            finally:artifact.close()
        assert packages[0]==packages[1]
        check_began=time.perf_counter();proof=c.call('verify',expected_revision=c.ready()['revision']);check_seconds=time.perf_counter()-check_began
        assert proof['exact'] and proof['coverage']['complete']
        assert all(v['native_exact'] and v['vasm_exact'] for v in proof['members'].values() if v['kind']=='independent_assembly')
        assert all(v['whole_file_exact'] for v in proof['media'].values())
        clean_disk(c,control_occurrences=True)
        undo(c,added['action']);assert c.ready()['revision']==base and source(c)==before
        record_property('selected_frozen',{'seconds':check_seconds,'proof':proof,'support_order_same_package':True,'exact_inverse':True})
