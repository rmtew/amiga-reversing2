"""Region effects describe ordinary transfer, not inferred runtime purity.

Unknown partitions stay unknown. Equality is useful only for the constant
canonical-cell kill modeled by ordinary transfer; aliases/writes stay broad.
"""
import copy

import pytest

from amiga_reversing.tools import definition_checkpoint as dc
from amiga_reversing.tools import definition_routine_inputs as routines
from amiga_reversing.tools import definition_type_scopes as scopes
from tests.test_definition_call_inputs import call_routine
from tests.test_restore_caller_session import identity_summary


def boundary(current):
    doc = current.document()
    summary = identity_summary()
    summary.update(function_summary_id='opaque_reader', entry_offset=10)
    doc['policy']['function_summaries'] = [summary]
    dll, _ = routines._pin_decoder(doc['backend_sha256'])
    units = routines._units(current, 0, 10)
    return doc, summary, dll, units


def solve(current, doc, dll, units, after=None, *, before_roles=None, after_roles=None):
    roles = [{'register': 'A3', 'struct_name': 'Container'}]
    return scopes.region_bundle(current.raw, units, doc['policy'], after or doc['policy'],
        roles if before_roles is None else before_roles, roles if after_roles is None else after_roles,
        [], [], dll, 0)


def test_unchanged_opaque_partition_is_a_kill_not_an_empty_effect(call_routine, record_property):
    doc, summary, dll, units = boundary(call_routine)
    # Change a real typed input and expression while the opaque effect remains
    # configured unknown. There is no field/pointee invented at the call.
    result = solve(call_routine, doc, dll, units, after_roles=[])
    effect = result['effect_contract']
    assert effect['unchanged'] and effect['reusable_opaque']
    assert not effect['invalidate_memory_readers'] and not effect['invalidate_escape_readers']
    assert not result['storage']['complete']
    assert result['storage']['cells'] == []
    assert [(r['site'], r['domain'], r['state'], r['operation']) for r in effect['before']['rows']] == [
        (4, 'canonical_memory', 'unknown', 2), (4, 'escape', 'unknown', 2)]
    assert effect['before']['rows'] == effect['after']['rows']
    assert effect['before']['record_bytes'] == 24
    assert result['baseline_globals']['expressions'] and not result['candidate_globals']['expressions']
    assert summary['effects']['memory'] == summary['effects']['escapes'] == {'state': 'unknown'}
    record_property('native_region_effects', {k: result[k] for k in (
        'effect_contract', 'nodes', 'visits', 'native_allocator', 'typed_state_copy_bytes')})


@pytest.mark.parametrize('domain', ['memory', 'escapes'])
def test_changed_opaque_domain_invalidates_even_if_combined_kill_is_unchanged(call_routine, domain):
    doc, _, dll, units = boundary(call_routine)
    after = copy.deepcopy(doc['policy'])
    after['function_summaries'][0]['effects'][domain] = {
        'state': 'explicit', 'effects' if domain == 'memory' else 'escapes': []}
    result = solve(call_routine, doc, dll, units, after)
    effect = result['effect_contract']
    assert not effect['unchanged'] and not effect['reusable_opaque']
    assert effect['invalidate_memory_readers'] and effect['invalidate_escape_readers']
    # The other unknown partition still kills memory: domain identity cannot
    # be replaced by an equality check of the final all-memory barrier alone.
    assert not result['storage']['complete']
    assert effect['before']['rows'] != effect['after']['rows']


def test_absent_call_is_not_a_configured_unknown(call_routine):
    doc, _, dll, units = boundary(call_routine)
    after = copy.deepcopy(doc['policy']); after['function_summaries'] = []
    with pytest.raises(scopes.WiderAnalysisRequired, match='region source bundle requires wider analysis'):
        solve(call_routine, doc, dll, units, after)


def test_readonly_region_exports_complete_empty_not_opaque(call_routine):
    doc, _, dll, _ = boundary(call_routine)
    units = routines._units(call_routine, 10, 20)
    result = scopes.region_bundle(call_routine.raw, units, doc['policy'], doc['policy'],
        [], [], [], [], dll, 0)
    assert result['storage']['complete']
    assert result['effect_contract']['before']['rows'] == []
    assert result['effect_contract']['unchanged']


@pytest.mark.parametrize('call_first', [False, True])
def test_write_plus_opaque_kill_requires_wider_source_even_when_order_is_known(call_routine, tmp_path, call_first):
    statements = [' move.l a0,$102A.w\n', ' bsr.w gate\n']
    if call_first:
        statements.reverse()
    text = (' SECTION code,code\n ORG $1000\n' + ''.join(statements) +
        ' movea.l $102A.w,a2\n move.w 4(a2),d0\n rts\n gate: rts\n dc.b ' + ','.join(['0']*64)+'\n')
    raw, _ = dc.cb.assemble_platform_source_text_with_c_backend('amiga-raw', text)
    path = tmp_path/'ordered.bin'; path.write_bytes(raw)
    policy = call_routine.document()['policy']
    policy['entry_register_seeds'] = [{**policy['entry_register_seeds'][1], 'entry_offset':0}]
    policy['absolute_storage_slots'] = [{'address':0x102A, 'size':4, 'symbol':'shared_cell',
        'storage_kind':'pointer', 'seed_origin':'manual_analysis', 'review_status':'seeded',
        'citation':'Exact authored storage extent, not a pointee assumption.'}]
    summary = identity_summary()
    summary.update(function_summary_id='opaque_ordered', entry_offset=18)
    # Preserve A0 so the second ordering can write its actual input type.
    summary['inputs'][0]['location']['register']='A0'
    summary['results'][0]['location']['register']='A0'
    for row in summary['effects']['registers']['locations']:
        if row['location']['register']=='A0': row['effect']='preserved'
    policy['function_summaries'] = [summary]
    doc, artifact, _ = dc.migrate(path, policy, member='ordered', source_revision='public',
        load_address=0x1000, entry_address=0x1000, capture_source_definitions=True)
    artifact.close()
    dll, _ = routines._pin_decoder(doc['backend_sha256'])
    units = [u for u in doc['source_selections'] if u['source_offset'] < 18]
    result = scopes.region_bundle(raw, units, doc['policy'], doc['policy'],
        [{'register':'A0','struct_name':'Cell'}], [{'register':'A0','struct_name':'Cell'}], [], [], dll, 0x1000)
    field = [r for r in doc['source_globals']['expressions'] if r['expression']=='Cell_value']
    # The ordinary solver and selected transfer must agree about the actual
    # order. It is not permission to close the unknown outside-reader effect.
    assert bool(field) == call_first
    assert any(r['expression']=='Cell_value' for r in result['candidate_globals']['expressions']) == call_first
    assert not result['storage']['complete']
    assert not result['effect_contract']['reusable_opaque']  # direct writer, not a readonly partition
    events = result['effect_contract']['before']['rows']
    assert [r['site'] for r in events if r['operation']==3] == [4 if call_first else 0]
    assert [r['site'] for r in events if r['domain']=='escape'] == [0 if call_first else 4]
    from amiga_reversing.tools.source_definition_records import AcceptedRegionResult
    from amiga_reversing.tools.definition_region_storage import binding
    with pytest.raises(scopes.WiderAnalysisRequired, match='incomplete region contribution'):
        AcceptedRegionResult(binding(doc), {'start':0,'end':18,'source_owner':'ordered'}, units, result, [], [])


@pytest.mark.parametrize('destination', ['$102A.w', '0(a4)'])
def test_direct_write_not_reused_as_an_opaque_partition(call_routine, tmp_path, destination):
    # Known physical writes use the existing typed-cell join. An unresolved
    # address register is an alias escape, not a disjoint canonical cell.
    text = f' SECTION code,code\n ORG $1000\n move.l a0,{destination}\n rts\n dc.b '+','.join(['0']*64)+'\n'
    raw, _ = dc.cb.assemble_platform_source_text_with_c_backend('amiga-raw', text)
    path = tmp_path/'write.bin'; path.write_bytes(raw)
    policy = call_routine.document()['policy']
    policy['entry_register_seeds'] = []
    policy['absolute_storage_slots'] = [{'address':0x102A, 'size':4, 'symbol':'shared_cell',
        'storage_kind':'pointer', 'seed_origin':'manual_analysis', 'review_status':'seeded',
        'citation':'Exact authored storage extent, not a pointee assumption.'}]
    doc, artifact, _ = dc.migrate(path, policy, member='writer',
        source_revision='public', load_address=0x1000, entry_address=0x1000, capture_source_definitions=True)
    artifact.close()
    units = [u for u in doc['source_selections'] if u['kind']=='instruction']
    dll, _ = routines._pin_decoder(doc['backend_sha256'])
    roles = [{'register':'A0','struct_name':'Cell'}]
    result = scopes.region_bundle(raw, units, doc['policy'], doc['policy'], roles, roles, [], [], dll, 0x1000)
    effect = result['effect_contract']
    assert effect['before']['direct_writes'] == 1
    assert [r['operand'] for r in effect['before']['rows'] if r['operation']==3] == [1]
    assert not effect['unchanged'] and not effect['reusable_opaque']
    assert effect['invalidate_memory_readers']
    assert effect['before']['unbounded'] == (destination == '0(a4)')
    assert result['storage']['complete'] == (destination != '0(a4)')


@pytest.mark.parametrize('disk', [False, True])
def test_normal_effect_import_and_caller_reader_outputs_share_atomic_root(tmp_path, disk, record_property):
    from unittest.mock import patch
    from amiga_reversing.tools import definition_components as cc
    from tests.test_restore_region_call_contracts import call_case, current, replace_contract
    from tests.test_restore_caller_session import MemberSession
    from tests.restore_workflow.fixture import real_server, fresh_server
    from tests.restore_workflow.cases import clean_reopen_agreement, undo
    from tests.test_restore_region_disk import clean_disk
    from tests.restore_workflow.scope import measured, set_phase
    import time

    with call_case(tmp_path, disk) as (fixture, start), real_server() as server:
        client = MemberSession(server, fixture)
        client.call('state', migrate_current_definitions=True,
            **({'media_paths':fixture['media_paths']} if disk else {}))
        before = current(client, disk); base = client.ready()['revision']
        key = scopes.ROUTINES + f'{start:08x}'
        prior = before.value(key)['region_storage']
        assert prior['effects']['schema']=='native-region-effects-v1'
        assert not prior['effects']['unbounded']
        summary = copy.deepcopy(next(r for r in before.value('policy/function_summaries')
            if r['entry_offset']==start+38))
        for row in summary['effects']['registers']['locations']:
            if row['location']['register']=='A0': row['effect']='clobbered'
        def no_document(*args, **kwargs):
            raise AssertionError('effect import triggered whole-owner reconstruction')
        set_phase('ordinary_effect_save'); began=time.perf_counter()
        with measured(read_sets=True, allocation_counts=True) as work, patch.object(cc.CurrentDefinitions,'document',no_document):
            changed=replace_contract(client,start,summary)
        elapsed=time.perf_counter()-began
        assert changed['job']['scope']=='owned_region_storage_outputs'
        for offset in (start+26,start+44):
            assert 'Pair_second(a2)' not in str(client.call('inspect',source_offset=offset))
        saved=current(client,disk)
        assert saved.value(key)['region_storage']['effects']==prior['effects']
        assert saved.value(key)['region_storage']['contribution']!=prior['contribution']
        assert saved.value(key)['region_storage']['contribution']['cells'][0]['state']=='unknown'
        if disk: clean_disk(client)
        else: clean_reopen_agreement(client,dependency_kinds=(9,10,11,12,13,15))
        with fresh_server() as (fresh,_):
            reopened=MemberSession(fresh,fixture)
            assert 'Pair_second(a2)' not in str(reopened.call('inspect',source_offset=start+44))
            undo(reopened,changed['actions'][0]); assert reopened.ready()['revision']==base
        record_property('ordinary_effect_import', {'disk':disk,'durable_seconds':elapsed,
            'native_engine':before.manifest['header']['backend_sha256'],
            'import_bytes':len(dc.canonical(prior['effects'])), 'work':dict(work),
            'ordinary_work':changed['job']['reconciliation']['ordinary_work']})


def test_normal_missing_effect_import_widens_without_certifying_old_output(tmp_path):
    from amiga_reversing.tools import definition_components as cc
    from tests.test_restore_region_call_contracts import call_case, current, replace_contract
    from tests.test_restore_caller_session import MemberSession
    from tests.restore_workflow.fixture import real_server
    from tests.restore_workflow.cases import clean_reopen_agreement, undo
    with call_case(tmp_path, False) as (fixture,start),real_server() as server:
        client=MemberSession(server,fixture);client.call('state',migrate_current_definitions=True)
        before=current(client,False)
        key=scopes.ROUTINES+f'{start:08x}'
        record=before.value(key)
        assert record['region_storage']['effects']['rows']
        # A deliberately invalid portable contribution installed by the real
        # immutable publisher: correct object hashes cannot certify an omitted
        # source-site effect. It must be rederived, not silently trusted.
        record['region_storage']['effects']['rows']=[]
        cc.ScopedComponentUpdate(before,
            {key:cc._group(before.store.root,['source_routine_boundaries',f'{start:08x}'],record)},
            {key:before.manifest['groups'][key]}).commit()
        base=client.ready()['revision']
        summary=copy.deepcopy(next(r for r in before.value('policy/function_summaries') if r['entry_offset']==start+38))
        for row in summary['effects']['registers']['locations']:
            if row['location']['register']=='A0':row['effect']='clobbered'
        changed=replace_contract(client,start,summary)
        assert changed['job']['scope']=='whole_accepted_cfg_reconciliation'
        assert 'effect import differs' in changed['job']['region_preflight_refusal']
        clean_reopen_agreement(client,dependency_kinds=(9,10,11,12,13,15))
        undo(client,changed['actions'][0]);assert client.ready()['revision']==base


@pytest.mark.parametrize('disk',[False,True])
def test_active_opaque_contribution_composes_foreground_note(tmp_path,call_routine,disk,record_property):
    from threading import Event
    from unittest.mock import patch
    from tests.test_accepted_call_boundary import (normal_active_call,normal_edit,normal_owner,
        replace_call_effect,instruction_text,clean_context_agreement)
    from tests.test_restore_caller_session import MemberSession
    from tests.restore_workflow.fixture import fresh_server
    from tests.restore_workflow.cases import undo
    with normal_active_call(tmp_path,call_routine.document()['policy'],disk) as (client,f,_):
        normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'admitted_value'})
        base=client.ready()['revision'];current=normal_owner(f,disk)
        prior=current.value(scopes.ROUTINES+'00000000')['region_storage']
        assert prior['contribution']=={'complete':False,'cells':[]}
        unknown=[r for r in prior['effects']['rows'] if r['state']=='unknown']
        assert {r['domain'] for r in unknown}=={'canonical_memory','escape'}
        assert all(r['operation']==2 for r in unknown)
        contract=copy.deepcopy(f['call_contract']);contract['results']=[]
        for r in contract['effects']['registers']['locations']:
            if r['location']['register']=='A2':r['effect']='clobbered'
        entered,release=Event(),Event();native=scopes.region_bundle;solves=[]
        def gate(*a,**kw):
            if a[1][0]['source_offset']==0:
                solves.append(1)
                if not entered.is_set():entered.set();assert release.wait(30)
            return native(*a,**kw)
        with patch.object(scopes,'region_bundle',gate):
            pending=replace_call_effect(client,f,disk,contract,wait=False)
            assert entered.wait(30)
            try:
                assert 'Cell_admitted_value' in instruction_text(client,12)
                note=normal_edit(client,'comment.edit',{'text':'Independent note during opaque propagation.'})
                assert not release.is_set()
            finally:release.set()
            changed=client.complete(pending)
        assert len(solves)==1
        assert changed['job']['scope']=='owned_region_storage_outputs'
        assert changed['job']['discarded_work']==changed['job']['retried_work']==0
        assert 'Cell_admitted_value' not in instruction_text(client,12)
        assert 'Cell_admitted_value' in instruction_text(client,18)
        after=normal_owner(f,disk).value(scopes.ROUTINES+'00000000')['region_storage']
        assert after['contribution']==prior['contribution'] and after['effects']==prior['effects']
        clean_context_agreement(f,disk)
        with fresh_server() as (fresh,_):
            reopened=MemberSession(fresh,f)
            assert 'Independent note during opaque propagation.' in str(reopened.call('inspect',source_offset=0))
            assert 'Cell_admitted_value' not in instruction_text(reopened,12)
            undo(reopened,changed['actions'][0]);assert reopened.ready()['revision']==note['revision']
            undo(reopened,note['action']);assert reopened.ready()['revision']==base
        record_property('opaque_composition',{'disk':disk,'unknown_barrier_retained':True,
            'caller_solves':len(solves),'discarded_work':0,'retried_work':0,'fresh_reopen_and_inverse':True})


@pytest.mark.parametrize('mode',['domain','inputs','missing_head','alias'])
def test_active_opaque_changes_widen_without_retaining_false_evidence(tmp_path,call_routine,mode):
    from amiga_reversing.tools import definition_components as cc
    from tests.test_accepted_call_boundary import (normal_active_call,normal_edit,normal_owner,
        replace_call_effect,clean_context_agreement)
    from tests.restore_workflow.cases import undo
    with normal_active_call(tmp_path,call_routine.document()['policy'],False) as (client,f,_):
        normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'admitted_value'})
        current=normal_owner(f,False)
        contract=copy.deepcopy(f['call_contract'])
        if mode=='missing_head':
            key=scopes.ROUTINES+'00000000';record=current.value(key)
            record['region_storage']['call_target_sites']=[v for v in record['region_storage']['call_target_sites'] if v[0]!=18]
            cc.ScopedComponentUpdate(current,{key:cc._group(current.store.root,['source_routine_boundaries','00000000'],record)},
                {key:current.manifest['groups'][key]}).commit()
            contract['results']=[]
            for r in contract['effects']['registers']['locations']:
                if r['location']['register']=='A2':r['effect']='clobbered'
        elif mode=='domain':contract['effects']['memory']={'state':'explicit','effects':[]}
        elif mode=='inputs':
            contract['inputs'].append({'location':{'kind':'register','register':'A0','width':4},'value_kind':'abi_pointer'})
        else:contract['results'][0]['location']['register']='A0'  # genuine alias/result domain change
        base=client.ready()['revision']
        changed=replace_call_effect(client,f,False,contract)
        assert changed['job']['scope']=='whole_accepted_cfg_reconciliation'
        assert changed['job']['region_preflight_refusal']
        clean_context_agreement(f,False)
        undo(client,changed['action']);assert client.ready()['revision']==base


def test_active_producer_with_an_outside_return_reader_stays_broad(tmp_path,call_routine):
    from unittest.mock import patch
    from tests.restore_workflow import fixture
    from tests.test_accepted_call_boundary import (normal_active_call,normal_edit,normal_owner,
        replace_call_effect,clean_context_agreement)
    from tests.restore_workflow.cases import undo
    original=fixture.project_fixture
    def with_external_caller(*args,**kwargs):
        path=kwargs['source_path'];text=path.read_text()
        old='unrelated_0: moveq #0,d3\n rts\n'
        assert text.count(old)==1
        text=text.replace(' movea.l 0(a3),a0','fixture_entry: movea.l 0(a3),a0',1)
        path.write_text(text.replace(old,'unrelated_0: bsr.w fixture_entry\n move.w 4(a2),d7\n rts\n'))
        return original(*args,**kwargs)
    with patch.object(fixture,'project_fixture',with_external_caller):
        with normal_active_call(tmp_path,call_routine.document()['policy'],False,code=1) as (client,f,_):
            normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'admitted_value'})
            root=normal_owner(f,False).value(scopes.ROUTINES+'00000000')
            assert 'region_storage' not in root
            assert 'outside caller/escape' in root['region_storage_refusal']
            base=client.ready()['revision'];contract=copy.deepcopy(f['call_contract'])
            contract['results']=[]
            for row in contract['effects']['registers']['locations']:
                if row['location']['register']=='A2':row['effect']='clobbered'
            changed=replace_call_effect(client,f,False,contract)
            assert changed['job']['scope']=='whole_accepted_cfg_reconciliation'
            clean_context_agreement(f,False)
            undo(client,changed['action']);assert client.ready()['revision']==base


def test_callable_replacement_cannot_shadow_an_unrelated_primary_id(tmp_path,call_routine):
    from amiga_reversing.tools import definition_policy_records as policies
    from tests.test_accepted_call_boundary import normal_active_call,normal_edit,normal_owner,instruction_text
    with normal_active_call(tmp_path,call_routine.document()['policy'],False) as (client,f,_):
        normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'admitted_value'})
        current=normal_owner(f,False);base=client.ready()['revision']
        rows=current.value('policy/function_summaries')
        prior=next(r for r in rows if r['entry_offset']==18)
        other=next(r for r in rows if r['entry_offset']==28)
        # Author IDs can change while the qualified target stays the same, but
        # a legacy/imported ID already owned by another target is not absent.
        with pytest.raises(ValueError,match='primary policy definition collision'):
            policies.replace(current,'function_summaries',[{**prior,'function_summary_id':other['function_summary_id']}],[prior])
        assert client.ready()['revision']==base
        assert 'Cell_admitted_value' in instruction_text(client,12)


def test_active_opaque_frozen_revision_rebuilds_exactly(tmp_path,call_routine,record_property):
    import hashlib,time
    from pathlib import Path
    from tests.test_accepted_call_boundary import normal_active_call,normal_edit,replace_call_effect,instruction_text
    with normal_active_call(tmp_path,call_routine.document()['policy'],True) as (client,f,_):
        normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'admitted_value'})
        contract=copy.deepcopy(f['gate_contract'])
        contract['results']=[r for r in contract['results'] if r['location']['register']!='A0']
        for r in contract['effects']['registers']['locations']:
            if r['location']['register']=='A0':r['effect']='clobbered'
        changed=replace_call_effect(client,f,True,contract)
        assert changed['job']['scope']=='owned_region_storage_outputs'
        assert 'Cell_admitted_value' not in instruction_text(client,18)
        frozen=client.ready()['revision'];began=time.perf_counter()
        proof=client.call('verify',expected_revision=frozen)
        assert proof['exact'] and proof['coverage']['complete'] and proof['subject_revision']==frozen
        assert {k:v['sha256'] for k,v in proof['media'].items()}=={k:hashlib.sha256(Path(p).read_bytes()).hexdigest() for k,p in f['media_paths'].items()}
        owners={k:v for k,v in proof['members'].items() if v['kind']=='independent_assembly'}
        assert set(owners)=={'main','overlay','palette'}
        assert all(v['native_exact'] and v['vasm_exact'] for v in owners.values())
        record_property('opaque_frozen_verification',{'seconds':time.perf_counter()-began,'proof':proof})


def test_active_accepted_checkpoint_interchange_keeps_current_call_order(tmp_path,call_routine):
    from tests.test_accepted_call_boundary import normal_active_call,normal_edit,normal_owner,replace_call_effect
    from amiga_reversing.tools.definition_revisions import RevisionStore
    from amiga_reversing.tools import definition_region_storage as regions
    with normal_active_call(tmp_path,call_routine.document()['policy'],False) as (client,f,_):
        normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'admitted_value'})
        # Replacing both original author IDs changes primary ordinals. A
        # portable checkpoint must still bind the actual qualified meanings.
        for which,register in [('gate_contract','A0'),('call_contract','A2')]:
            value=copy.deepcopy(f[which]);value['results']=[r for r in value['results'] if r['location']['register']!=register]
            for row in value['effects']['registers']['locations']:
                if row['location']['register']==register:row['effect']='clobbered'
            assert replace_call_effect(client,f,False,value)['job']['scope']=='owned_region_storage_outputs'
        current=normal_owner(f,False);document=current.document()
        fresh=RevisionStore(tmp_path/'interchange').import_current(document,current.original,expected_parent=None)
        reopened=fresh.store.open_current(current.original,revision=fresh.revision)
        assert reopened.value(routines.GROUP)[0]['schema']==routines.REGION_SCHEMA
        assert reopened.value(routines.GROUP)[0]['inputs']==current.value(routines.GROUP)[0]['inputs']
        assert reopened.value(scopes.ROUTINES+'00000000')['region_storage']['contribution']=={'complete':False,'cells':[]}
        assert reopened.document()['source_selections']==document['source_selections']
        # Removing uniqueness would make an order-free subject unsound.
        view=document[routines.GROUP][0];producer=regions._units(document,view['request']['start'],view['producer_end'])
        from amiga_reversing.tools.source_definition_records import AcceptedCallBoundary
        policy=copy.deepcopy(document['policy']);policy['function_summaries'].append(copy.deepcopy(policy['function_summaries'][0]))
        duplicate=AcceptedCallBoundary({k:document[k] for k in ('member','input','backend_sha256','context')},
            producer,(view['start'],view['end']),policy,[{'register':'A2','struct_name':'Cell'},{'register':'A3','struct_name':'Container'}])
        with pytest.raises(scopes.WiderAnalysisRequired,match='ambiguous callable priority'):
            regions._context_subject(None,duplicate,semantic=True,control_basis=view['control_basis'])


@pytest.mark.parametrize('disk,code',[(False,0),(True,0),(False,64),(True,64)])
def test_active_transaction_materializes_only_its_final_owner_root(tmp_path,call_routine,disk,code,record_property):
    """Proof binding borrows proposed records; only publication owns a root.

    Count actual normal root construction, not a response/dispatch proxy. The
    unchanged lifecycle test owns the full clean oracle and wider controls.
    """
    import threading,time
    from unittest.mock import patch
    from tests.test_accepted_call_boundary import (normal_active_call,normal_edit,
        replace_call_effect,instruction_text)
    from tests.restore_workflow.scope import measured,set_phase
    from tests.restore_workflow.cases import undo
    from tests.restore_workflow.fixture import fresh_server
    from tests.test_restore_caller_session import MemberSession
    from amiga_reversing.tools.definition_group_index import MetadataMap
    with normal_active_call(tmp_path,call_routine.document()['policy'],disk,code) as (client,f,_):
        normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'admitted_value'})
        base=client.ready()['revision'];samples=[]
        contract=copy.deepcopy(f['call_contract']);contract['results']=[]
        for row in contract['effects']['registers']['locations']:
            if row['location']['register']=='A2':row['effect']='clobbered'
        original=MetadataMap.changed
        for state,value in [('withdraw',contract),('rejoin',f['call_contract'])]:
            roots=[]
            def constructed(mapping,*a,**kw):
                if mapping.groups and threading.current_thread().name.startswith('restore-propagation'):
                    roots.append(mapping.descriptor)
                return original(mapping,*a,**kw)
            set_phase('transaction_'+state);began=time.perf_counter()
            with measured(read_sets=True,allocation_counts=True) as work,patch.object(MetadataMap,'changed',constructed):
                saved=replace_call_effect(client,f,disk,value)
                durable=time.perf_counter()-began
                assert ('Cell_admitted_value' in instruction_text(client,12))==(state=='rejoin')
                assert 'Cell_admitted_value' in instruction_text(client,18)
                usable=time.perf_counter()-began
            assert saved['job']['scope']=='owned_region_storage_outputs'
            samples.append({'state':state,'owner_roots_constructed':len(roots),'durable_seconds':durable,
                'usable_seconds':usable,'work':{p:{k:v for k,v in w.items() if isinstance(v,(int,float,bool))}
                    for p,w in work.items()}})
            undo(client,saved['action'])
            assert client.ready()['revision']==base
        with fresh_server() as (origin,_):
            reopened=MemberSession(origin,f)
            assert reopened.ready()['revision']==base
            assert 'Cell_admitted_value' in instruction_text(reopened,12)
        record_property('active_transaction_lifetime',{'disk':disk,'unrelated_routines':code,'samples':samples})
        assert all(s['owner_roots_constructed']==1 for s in samples), 'proof binding persisted intermediate owner roots'


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('failure',['original','consumed_object','abort'])
def test_active_proposed_records_keep_final_authentication_and_abort(tmp_path,call_routine,disk,failure):
    from pathlib import Path
    from threading import Event
    from unittest.mock import patch
    from tests.test_accepted_call_boundary import (normal_active_call,normal_edit,normal_owner,
        replace_call_effect,instruction_text)
    from tests.restore_workflow.fixture import fresh_server
    from tests.test_restore_caller_session import MemberSession
    from amiga_reversing.tools import definition_resources as resources
    with normal_active_call(tmp_path,call_routine.document()['policy'],disk) as (client,f,_):
        normal_edit(client,'target.custom_struct_field.rename',{'struct_name':'Cell','offset':4,'name':'admitted_value'})
        current=normal_owner(f,disk);base=client.ready()['revision'];entered,release=Event(),Event()
        value=copy.deepcopy(f['call_contract']);value['results']=[]
        for row in value['effects']['registers']['locations']:
            if row['location']['register']=='A2':row['effect']='clobbered'
        if failure=='consumed_object':
            descriptor=current.manifest['groups'][scopes.ROUTINES+'00000000']['object']
            path=current.store.root/'objects'/(descriptor['sha256']+'.json')
        else:path=Path(f['media_paths']['dos']) if disk else Path(current.original)
        raw=path.read_bytes()
        native=scopes.region_bundle;publish=resources.before_publish
        def solve(*args,**kwargs):
            if not entered.is_set():entered.set();assert release.wait(30)
            return native(*args,**kwargs)
        def abort():
            entered.set();assert release.wait(30)
            raise OSError('interrupted staged active publication')
        with patch.object(scopes,'region_bundle',native if failure=='abort' else solve), \
             patch.object(resources,'before_publish',abort if failure=='abort' else publish):
            pending=replace_call_effect(client,f,disk,value,wait=False)
            assert entered.wait(30)
            try:
                # A gated background calculation cannot prevent useful current
                # reads before mutation. Mutation itself must not be concealed.
                assert 'Cell_admitted_value' in instruction_text(client,12)
                if failure!='abort':
                    path.chmod(0o600);path.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
            finally:release.set()
            result=client.call('state',state_scope='job',job_id=pending['job']['job_id'],wait_seconds=10)
            assert result['job']['status']=='failed',result
            assert result['job']['discarded_work']==1 and result['job']['retried_work']==0
        path.write_bytes(raw)
        with fresh_server() as (origin,_):
            reopened=MemberSession(origin,f)
            assert reopened.ready()['revision']==base
            assert 'Cell_admitted_value' in instruction_text(reopened,12)
