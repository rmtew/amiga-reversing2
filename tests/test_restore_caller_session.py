"""Wider caller-effect changes must compose lexical work on the normal writer.

The accepted-CFG solve is deliberately wider, not a bounded-analysis claim.
Full clean analysis/render is an untimed oracle after the live save and diff.
"""
import contextlib
import copy
import json
import shutil
import tempfile
import time
from pathlib import Path
from threading import Event
from unittest.mock import patch

import pytest

from amiga_reversing.tools import definition_checkpoint as dc, definition_components as cc
from tests.restore_workflow.cases import OperationRefusal, clean_reopen_agreement, mutate, source, undo
from tests.restore_workflow.fixture import (ROOT, SOURCE, fresh_server, nominal_pair_metadata,
                                          project_fixture, real_server, watch_ordinary_work)
from tests.restore_workflow.run import Session
from tests.restore_workflow.scope import measured, set_phase
from tests.restore_workflow.working_session import _document, assert_diff, oracle


class MemberSession(Session):
    """Same CLI client with the explicit disk owner selection on each request."""
    def call(self, operation, **parameters):
        return super().call(operation, **({'member_id':'main',**parameters}
            if 'media_paths' in self.fixture and operation!='export' else parameters))


def identity_summary():
    return {'hunk':0,'callable_kind':'direct','entry_offset':24,
        'inputs':[{'location':{'kind':'register','register':'A2','width':4},'value_kind':'abi_pointer'}],
        'results':[{'kind':'identity_input','location':{'kind':'register','register':'A2','width':4},'input_index':0}],
        'effects':{'schema_version':1,'registers':{'state':'explicit','locations':[
            {'location':{'kind':'register','register':f'{kind}{i}','width':4},
             'effect':'preserved' if kind=='A' and i in (2,7) else 'clobbered'}
            for kind in ('D','A') for i in range(8)]},
            'memory':{'state':'unknown'},'escapes':{'state':'unknown'}}}


def caller_subsystem(unrelated, unrelated_storage=0):
    """Same caller/slot coordinates, entry-owned A2 and independent branch readers."""
    text=SOURCE.with_name('absolute-slot.s').read_text().replace('$102A.w,a2','$102A.w,a3')
    metadata=json.loads(dc.canonical(nominal_pair_metadata(entry=0)))
    metadata['seeded_code_labels']=[{'hunk':0,'addr':offset,'name':name,
        'seed_origin':'manual_analysis','review_status':'seeded','citation':'Exact public fixture routine entry.'}
        for offset,name in ((0,'fixture_entry'),(24,'helper'))]
    metadata['entry_register_seeds'][0]['register']='A2'
    helper=copy.deepcopy(metadata['entry_register_seeds'][0]);helper.update(entry_offset=24,register='A0')
    metadata['entry_register_seeds'].append(helper)
    clobber=identity_summary();clobber.update(function_summary_id='callee_effect',results=[],note='Explicit clobber baseline.')
    for effect in clobber['effects']['registers']['locations']:
        if effect['location']['register']=='A2':effect['effect']='clobbered'
    metadata['function_summaries']=[clobber]
    metadata['absolute_storage_slots']=[{'address':0x102A,'size':4,'symbol':'active_record','storage_kind':'pointer',
        'seed_origin':'manual_analysis','review_status':'seeded','citation':'Exact absolute load cell; contents are not a pointer identity.'}]
    roots=[]
    for n in range(unrelated+1):
        text+=f'branch_{n}:\n move.w storage_0(pc),d0\n beq.s exit_{n}\n moveq #0,d0\nexit_{n}:\n rts\n'
        roots.append({'hunk':0,'addr':46+10*n,'name':f'branch_{n}',
                      'seed_origin':'manual_analysis','review_status':'seeded','citation':'Public independent branch reader.'})
    metadata['seeded_code_entrypoints']=roots
    metadata['seeded_entities']=[{'hunk':0,'addr':46+10*(unrelated+1)+2*n,
        'end':48+10*(unrelated+1)+2*n,'name':f'storage_{n}','subtype':'data','data_unit':'word',
        'seed_origin':'manual_analysis','review_status':'seeded','citation':'Independent ordinary WORD reader.'} for n in range(1)]
    for n in range(1):text+=f'storage_{n}: dc.w {n}\n'
    # Storage-only growth does not introduce more accepted instructions or readers.
    storage_start=48+10*(unrelated+1)
    for n in range(unrelated_storage):
        text+=f'extra_storage_{n}: dc.w {n}\n'
        metadata['seeded_entities'].append({'hunk':0,'addr':storage_start+2*n,
            'end':storage_start+2*n+2,'name':f'extra_storage_{n}','subtype':'data','data_unit':'word',
            'seed_origin':'manual_analysis','review_status':'seeded','citation':'Independent declared WORD; no inferred reader.'})
    from amiga_reversing.disasm.target_metadata import TargetMetadata
    TargetMetadata.from_dict(metadata)  # Cheap fixture contract before native admission.
    return text,metadata


@pytest.mark.parametrize('unrelated,unrelated_storage',[(0,0),(32,0),(0,32)])
def test_admitted_caller_storage_fixed_touch(unrelated,unrelated_storage,tmp_path,record_property):
    text,metadata=caller_subsystem(unrelated,unrelated_storage);path=tmp_path/'caller.s';path.write_text(text)
    with project_fixture(source_path=path,metadata_fields=metadata) as fixture,real_server() as origin:
        client=MemberSession(origin,fixture)
        client.call('state',migrate_current_definitions=True)
        preimage=_document(fixture,False);base=client.ready()['revision']
        boundary=preimage['source_routine_boundaries'].get('00000000')
        if boundary:
            assert boundary['start']==0 and boundary['end']==24 and boundary['semantic_closed'] is False
            assert boundary['proof']['nodes']==boundary['proof']['decoded_candidates']==7
            assert len(boundary['calls'])==1 and boundary['calls'][0]['target']==24
        before=source(client)
        assert 'active_record.w,a3' in before.lower() and 'Pair_second(a2)' not in before
        assert 'Pair_second(a0)' in before
        row=client.call('inspect',source_offset=18)
        entered,release=Event(),Event();calls=[];real=dc.reconcile_artifact
        def gate(*args,**kwargs):
            calls.append(1);entered.set();assert release.wait(30)
            return real(*args,**kwargs)
        with measured() as propagation,watch_ordinary_work() as ordinary,patch.object(dc,'reconcile_artifact',gate):
            set_phase('subsystem_save');started=time.perf_counter()
            proof={'reason':'The explicit callee identity preserves the entry-owned nominal A2, without inventing slot contents.',
                   'evidence_refs':[row['locator']['row_key']]}
            pending=client.call('interpret_batch',expected_revision=base,entries=[
                {'command_id':'target.function_summary.remove','context':row.get('target_context',{'kind':'target'}),
                 'parameters':{'function_summary_id':'callee_effect'},'evidence':proof},
                {'command_id':'target.function_summary.add','context':row.get('target_context',{'kind':'target'}),'parameters':identity_summary(),'evidence':proof},
                {'command_id':'comment.edit','context':row['commands']['context'],
                 'parameters':{'text':'Direct callee result preserves this entry-owned role.'},'evidence':proof}])
            assert entered.wait(30)
            try:
                foreground_start=time.perf_counter()
                branch=client.call('inspect',source_offset=50)
                assert 'beq' in branch['instructions']['items'][0]['text']
                foreground=client.call('interpret',expected_revision=branch['revision'],command_id='comment.edit',
                    context=branch['commands']['context'],parameters={'text':'Independent conditional reader.'},
                    evidence={'reason':'Ordinary branch consumer outside caller and callee.', 'evidence_refs':[branch['locator']['row_key']]})
                assert not foreground.get('pending') and not release.is_set()
            finally:released=time.perf_counter();release.set()
            changed=client.complete(pending)
            save_seconds=time.perf_counter()-started
        assert len(calls)==1 and not any(ordinary.values())
        assert changed['job']['discarded_work']==changed['job']['retried_work']==0
        assert 'Pair_second(a2)' in str(client.call('inspect',source_offset=18)), 'fixture must change the actual dependent operand before attribution is graded'
        def forbidden(*args,**kwargs):raise AssertionError('diff called whole reconstruction')
        with measured() as diff_work,patch.object(cc.CurrentDefinitions,'document',forbidden),patch.object(cc.CurrentDefinitions,'_source_snapshot',forbidden):
            set_phase('subsystem_diff');start=time.perf_counter()
            diff=client.call('query',kind='source_diff',base_revision=foreground['revision'],revision=changed['revision'])
            diff_seconds=time.perf_counter()-start
        record_property('subsystem',{'unrelated':unrelated,'unrelated_storage':unrelated_storage,'save_seconds':save_seconds,
            'foreground_overlap_seconds':released-foreground_start,'diff_seconds':diff_seconds,
            'propagation_work':propagation,'diff_work':diff_work,'reconciliation':changed['job']['reconciliation'],
            'affected_routines':diff['affected_routines'],'unassigned':diff['unassigned']})
        saved=_document(fixture,False)
        clean,artifact,_=dc.migrate(fixture['original'],saved['policy'],member=saved['member'],
            source_revision='subsystem-clean-oracle',load_address=0x1000,entry_address=0x1000,capture_source_definitions=True)
        with contextlib.closing(artifact):expected,_=artifact.inline_source_text_with_profile()
        for key in ('source_globals','source_selections','source_presentation'):assert clean[key]==saved[key]
        assert not saved['source_dependencies'].get('observed_inputs_unavailable')
        observations=lambda d:{dc.canonical(r) for r in d['source_dependencies']['rows'] if r['kind']==11}
        prior_inputs,actual_inputs,clean_inputs=map(observations,(preimage,saved,clean))
        assert actual_inputs and actual_inputs==clean_inputs
        for kind in (12,13):
            rows=lambda d:{dc.canonical(r) for r in d['source_dependencies']['rows'] if r['kind']==kind}
            assert rows(saved) and rows(saved)==rows(clean)
        dependency_delta=[json.loads(row) for row in prior_inputs^clean_inputs]
        assert dependency_delta and any(r['consumer']==18 for r in dependency_delta)
        assert all(0<=r['consumer']<24 for r in dependency_delta)
        record_property('changed_dependency_consumers',sorted({r['consumer'] for r in dependency_delta}))
        delta=oracle(preimage,clean);delta['affected_routines']=[0]
        assert_diff(diff,delta,foreground['revision'],changed['revision'])
        assert not diff['unassigned']
        detail=next(r for r in diff['routine_details'] if r['source_offset']==0)
        assert detail['before']['source_end']==detail['after']['source_end']==24
        assert 'fixture_entry' in detail['before']['names'] and 'fixture_entry' in detail['after']['names']
        assert detail['after']['semantic_edit_closed'] is False
        assert [r['source_offset'] for r in diff['operands']]==[18]
        units=lambda d:{(u['section_index'],u['source_offset']):u for u in d['source_selections']}
        a,b=units(preimage),units(clean)
        expected_units=[{'section_index':key[0],'source_offset':key[1],'before':a.get(key),'after':b.get(key)}
                        for key in sorted(a.keys()|b.keys()) if a.get(key)!=b.get(key)]
        assert diff['source_decisions']==expected_units
        assert all(0<=row['source_offset']<24 for row in expected_units)
        extent=changed['job']['reconciliation']['control_extent_revalidation']
        assert extent['native_c_calls']==1 and extent['native_nodes']==7
        assert extent['packed_instruction_definitions']==7 and extent['python_source_copy_bytes']==len(fixture['raw'])
        assert extent['reused']==unrelated+1
        assert source(client).replace('\r\n','\n').endswith(expected.replace('\r\n','\n'))
        if unrelated==unrelated_storage==0:
            verify_started=time.perf_counter();proof=client.call('verify',expected_revision=changed['revision'])
            assert proof['exact'] is True and proof['subject_revision']==changed['revision']
            record_property('independent_frozen_verify_seconds',time.perf_counter()-verify_started)
        with fresh_server() as (fresh,_):
            reopened=MemberSession(fresh,fixture)
            assert 'Pair_second(a2)' in str(reopened.call('inspect',source_offset=18))
            assert 'Independent conditional reader.' in str(reopened.call('inspect',source_offset=50))
            undo(reopened,changed['actions'][0]);assert reopened.ready()['revision']==foreground['revision']
            undo(reopened,foreground['action']);assert reopened.ready()['revision']==base and source(reopened)==before


def semantic_dependencies(current,kind):
    return [json.loads(r['semantic_inputs_json']) for r in current.document()['source_dependencies']['rows']
            if r['kind']==kind]


@pytest.mark.parametrize('unrelated,unrelated_storage',[(0,8),(32,0),(0,32)])
def test_caller_summary_replacement_retraction_and_storage_are_clean(unrelated,unrelated_storage,tmp_path,record_property):
    """Changed and absent contracts are different dependencies, never empty effects."""
    text,metadata=caller_subsystem(unrelated,unrelated_storage);path=tmp_path/'caller.s';path.write_text(text)
    with project_fixture(source_path=path,metadata_fields=metadata) as fixture,real_server() as origin:
        client=MemberSession(origin,fixture);base=client.call('state',migrate_current_definitions=True)['revision']
        original=source(client);actions=[];samples=[];prior=normal_current(fixture).document()
        for mode in ('identity','clobber','absent','clobber_added'):
            row=client.call('inspect',source_offset=18)
            summaries=normal_current(fixture).value('policy/function_summaries')
            assert len(summaries)<=1
            entries=([{'command_id':'target.function_summary.remove','parameters':{'function_summary_id':summaries[0]['function_summary_id']}}] if summaries else [])
            if mode!='absent':
                summary=identity_summary();summary.update(function_summary_id='callee_effect',note='Explicit lifecycle contract.')
                if mode!='identity':
                    summary['results']=[]
                    for effect in summary['effects']['registers']['locations']:
                        if effect['location']['register']=='A2':effect['effect']='clobbered'
                entries.append({'command_id':'target.function_summary.add','parameters':summary})
            proof={'reason':'Explicit contract replacement or withdrawal; no shared-slot pointee inference.',
                   'evidence_refs':[row['locator']['row_key']]}
            for entry in entries:entry.update(context=row.get('target_context',{'kind':'target'}),evidence=proof)
            start=time.perf_counter()
            result=client.complete(client.call('interpret_batch',expected_revision=client.ready()['revision'],entries=entries))
            samples.append({'mode':mode,'save_seconds':time.perf_counter()-start,'reconciliation':result['job']['reconciliation']})
            actions.append(result['actions'][0])
            if mode!='absent':
                assert ('Pair_second(a2)' in str(client.call('inspect',source_offset=18)))==(mode=='identity')
            else:
                # The full engine may infer a direct callee's preservation.
                # Absence of an authored contract is not an empty call effect.
                assert normal_current(fixture).value('source_routine_boundaries/00000000')['closed'] is False
            assert 'active_record.w,a3' in source(client).lower()
            clean_reopen_agreement(client,dependency_kinds=(11,12,13))
            saved=normal_current(fixture).document()
            # Exact output-site ownership is available. The call's transitive
            # causal ownership is not: don't promote this controlled delta to
            # a general retraction licence.
            units=lambda d:{(r['section_index'],r['source_offset']):r for r in d['source_selections']}
            x,y=units(prior),units(saved)
            changed=[key for key in sorted(x.keys()|y.keys()) if x.get(key)!=y.get(key)]
            assert changed==[(0,18)]
            samples[-1]['source_selection_sites']=changed
            expressions=lambda d:{dc.canonical(r) for r in d['source_globals']['expressions']}
            x,y=expressions(prior),expressions(saved)
            emitted={name:[json.loads(r) for r in sorted(rows)] for name,rows in [('removed',x-y),('added',y-x)]}
            assert all(r['source_offset']==18 for rows in emitted.values() for r in rows)
            samples[-1]['emitted_expressions']=emitted
            assert prior['definitions']==saved['definitions']  # Accepted opcode facts are not typed display results.
            samples[-1]['accepted_fact_change_count']=0
            samples[-1]['causal_producer_ownership_available']=False
            prior=saved
            effects=semantic_dependencies(normal_current(fixture),13)
            assert effects and any(e['consumer']==14 and e['target']==24 for e in effects)
            samples[-1]['effects']=effects
        # A storage declaration name is not a value flowing through the cell.
        result=mutate(client,'target.absolute_storage_slot.remove',{'address':0x102A})
        actions.append(result['action'])
        assert 'active_record.w,a3' not in source(client).lower()
        clean_reopen_agreement(client,dependency_kinds=(11,12,13))
        for action in reversed(actions):undo(client,action)
        assert client.ready()['revision']==base and source(client)==original
        record_property('summary_lifecycle',{'unrelated':unrelated,'unrelated_storage':unrelated_storage,'transactions':samples})


@pytest.mark.parametrize('change',['unknown_call','interior_entry','interior_contract'])
def test_caller_extent_withdraws_unproved_or_overlapping_entry(change,tmp_path):
    from amiga_reversing.tools import definition_type_scopes as scopes
    text,metadata=caller_subsystem(0);path=tmp_path/'caller.s';path.write_text(text)
    with project_fixture(source_path=path,metadata_fields=metadata) as fixture,real_server() as origin:
        client=MemberSession(origin,fixture);base=client.call('state',migrate_current_definitions=True)['revision']
        before=source(client)
        current=normal_current(fixture)
        assert current.value(scopes.ROUTINES+'00000000')['closed'] is True
        with pytest.raises(scopes.WiderAnalysisRequired,match='not scalar semantic-edit ownership'):
            scopes.boundary(current,0)
        if change=='unknown_call':
            changed=mutate(client,'target.function_summary.remove',{'function_summary_id':'callee_effect'})
        elif change=='interior_contract':
            changed=mutate(client,'target.function_summary.add',{'hunk':0,'entry_offset':12,'callable_kind':'direct','inputs':[]})
        else:
            changed=mutate(client,'target.code.seed',{'hunk':0,'addr':12,'name':'additional_entry'})
        fresh=normal_current(fixture);record=fresh.value(scopes.ROUTINES+'00000000')
        assert record['closed'] is False
        assert 'proof' not in record and 'input_roles' not in record
        assert ('call requires admitted' if change=='unknown_call' else 'interior') in record['reason']
        assert source(client)  # Accepted save remains renderable.
        clean_reopen_agreement(client)
        row=client.call('inspect',source_offset=18)
        note=mutate(client,'comment.edit',{'text':'Do not guess this caller extent.'},offset=18)
        diff=client.call('query',kind='source_diff',base_revision=changed['revision'],revision=note['revision'])
        assert not diff['affected_routines']
        assert diff['routine_details']==[]
        assert diff['unassigned']==[{'section_index':0,'source_offset':18,'reason':'no unique admitted routine boundary'}]
        with fresh_server() as (fresh_origin,_):
            reopened=MemberSession(fresh_origin,fixture)
            assert 'Do not guess' in str(reopened.call('inspect',source_offset=18))
            undo(reopened,note['action']);undo(reopened,changed['action'])
            assert reopened.ready()['revision']==base and source(reopened)==before


def normal_current(fixture):
    from amiga_reversing.disasm.restoration_current import open_current
    return open_current(fixture['root'],project_root=ROOT)


def test_portable_control_extent_binding_and_preimage_ownership(tmp_path):
    from amiga_reversing.tools import definition_type_scopes as scopes
    from amiga_reversing.tools.definition_revisions import RevisionStore
    from amiga_reversing.tools.definition_revisions import _pin_decoder
    text,metadata=caller_subsystem(0);path=tmp_path/'caller.s';path.write_text(text)
    with project_fixture(source_path=path,metadata_fields=metadata) as fixture,real_server() as origin:
        client=MemberSession(origin,fixture);client.call('state',migrate_current_definitions=True)
        document=normal_current(fixture).document()
        clone=RevisionStore(tmp_path/'portable').import_current(document,fixture['original'],expected_parent=None)
        assert clone.document()==document
        # The existing whole-policy admission guard rejects a changed effect.
        stale=copy.deepcopy(document)
        stale['policy']['function_summaries'][0]['effects']['registers']['locations'][10]['effect']='preserved'
        with pytest.raises(ValueError,match='policy edit requires fresh admission'):
            RevisionStore(tmp_path/'stale').import_current(dc.seal(stale),fixture['original'],expected_parent=None)
        # Isolate the new extent binding guard without first tripping that
        # stronger, pre-existing policy check.
        stale=copy.deepcopy(document)
        stale['source_routine_boundaries']['00000000']['control_subject']='0'*64
        with pytest.raises(ValueError,match='stale control extent'):
            RevisionStore(tmp_path/'stale-extent').import_current(dc.seal(stale),fixture['original'],expected_parent=None)
        # A candidate shares its preimage map until reconciliation. Withdraw
        # only the candidate proof, retaining the old immutable comparison.
        candidate={**document,'policy':{**document['policy'],'function_summaries':[]}}
        updated=scopes.refresh_control_boundaries(candidate,fixture['raw'])
        assert document['source_routine_boundaries']['00000000']['closed'] is True
        assert updated['source_routine_boundaries']['00000000']['closed'] is False
        assert 'proof' not in updated['source_routine_boundaries']['00000000']
        # A truncated/fallthrough proposal is not a caller extent merely
        # because all its instruction starts were already accepted.
        units=[u for u in document['source_selections'] if u['section_index']==0 and u['source_offset']<18]
        dll,_=_pin_decoder(document['backend_sha256'])
        with pytest.raises(ValueError,match='fallthrough|outgoing control'):
            scopes.control_boundary(document,fixture['raw'],units,dll)


@contextlib.contextmanager
def owner(mode, metadata, private):
    path=SOURCE.with_name('absolute-slot.s')
    if mode=='raw':
        with project_fixture(source_path=path,metadata_fields=metadata) as fixture:yield fixture
        return
    from tests.test_disk_set import fixture as disk_fixture
    directory=Path(tempfile.mkdtemp(prefix='restore_caller_session_',dir=ROOT/'targets'));directory.rmdir()
    raw,_=dc.cb.assemble_platform_source_text_with_c_backend('amiga-raw',path.read_text(),project_root=ROOT)
    try:
        _,target,paths,_=disk_fixture(private,project_root=ROOT,target_name=directory.name,
            main_text=path.read_text(),main_data=raw,main_metadata=metadata,return_offset=22)
        original=private/'main.bin';original.write_bytes(raw)
        yield {'root':target,'target':target.name,'original':original,'raw':raw,'media_paths':paths,'evidence_offset':0}
    finally:shutil.rmtree(directory)


@pytest.mark.parametrize('mode', ['raw', 'disk'])
@pytest.mark.parametrize('overlap', [False, True, 'call_effect'])
def test_wider_caller_effect_batch_and_foreground_comment(mode, overlap, record_property, tmp_path):
    metadata=nominal_pair_metadata(entry=12)
    metadata['entry_register_seeds'][0]['register']='A2'
    with owner(mode,metadata,tmp_path) as fixture, real_server() as origin:
        client=MemberSession(origin,fixture)
        client.call('state',migrate_current_definitions=True,
                    **({'media_paths':fixture['media_paths']} if mode=='disk' else {}))
        clobber=identity_summary();clobber['results']=[]
        for effect in clobber['effects']['registers']['locations']:
            if effect['location']['register']=='A2':effect['effect']='clobbered'
        initial=client.call('inspect',source_offset=0)
        client.complete(client.call('interpret',expected_revision=initial['revision'],
            command_id='target.function_summary.add',context=initial.get('target_context',{'kind':'target'}),
            parameters=clobber,evidence={'reason':'Explicit clobber control for the same direct call.',
                'evidence_refs':[initial['locator']['row_key']]}))
        base=client.ready()['revision']; before=source(client)
        preimage=_document(fixture,mode=='disk')
        assert 'Pair_second(a2)' not in before
        links=client.call('query',kind='references',source_offset=14,direction='outgoing')
        assert any(row['target_offset']==24 for row in links['items'])
        row=client.call('inspect',source_offset=18)
        entered,release=Event(),Event(); invocations=[]; real=dc.reconcile_artifact
        def gate(*args,**kwargs):
            invocations.append(1)
            if len(invocations)==1:
                entered.set()
                assert release.wait(30),'genuine native propagation was not released'
            return real(*args,**kwargs)
        proof={'reason':'Explicit call result preserves the nominal A2 input; no pointee or memory effect is inferred.',
               'evidence_refs':[row['locator']['row_key']]}
        result=None; refusal=None
        with measured() as work, watch_ordinary_work() as ordinary, patch.object(dc,'reconcile_artifact',gate):
            set_phase('caller_batch'); started=time.perf_counter()
            pending=client.call('interpret_batch',expected_revision=base,entries=[
                {'command_id':'target.function_summary.add','context':row.get('target_context',{'kind':'target'}),
                 'parameters':identity_summary(),'evidence':proof},
                {'command_id':'comment.edit','context':row['commands']['context'],
                 'parameters':{'text':'Caller receives the explicitly preserved nominal input.'},'evidence':proof}])
            assert entered.wait(30),'normal save did not reach native caller propagation'
            try:
                set_phase('caller_foreground'); browse_started=time.perf_counter()
                foreground_row=client.call('inspect',source_offset=18 if overlap else 0)
                browse_seconds=time.perf_counter()-browse_started
                assert not release.is_set()
                if overlap=='call_effect':
                    competing={**clobber,'inputs':[{'location':{'kind':'register','register':'A0','width':4},'struct_name':'Pair'}]}
                    client.complete(client.call('interpret',expected_revision=foreground_row['revision'],
                        command_id='target.function_summary.add',context=foreground_row.get('target_context',{'kind':'target'}),
                        parameters=competing,evidence=proof))
                    foreground_row=client.call('inspect',source_offset=18)
                foreground=client.call('interpret',expected_revision=foreground_row['revision'],command_id='comment.edit',
                    context=foreground_row['commands']['context'],parameters={'text':'Foreground observation.'},
                    evidence={'reason':'Independent foreground observation.',
                              'evidence_refs':[foreground_row['locator']['row_key']]})
                assert not foreground.get('pending') and not release.is_set()
                assert foreground['revision']!=base
            finally:
                released=time.perf_counter();release.set()
            try:result=client.complete(pending)
            except OperationRefusal as error:refusal=error
            completion=time.perf_counter()-released
        assert len(invocations)==(2 if overlap=='call_effect' else 1),'unrelated work must not rerun the accepted-CFG job'
        assert not any(ordinary.values()),ordinary
        record_property('session',{'mode':mode,'overlap':overlap,'foreground_browse_seconds':browse_seconds,
            'useful_overlap_seconds':released-browse_started,'post_release_durable_seconds':completion,
            'total_save_seconds':time.perf_counter()-started,'ordinary_work':ordinary,'work':work,
            'outcome':refusal.payload if refusal else result['job']})
        if overlap:
            assert refusal is not None and refusal.payload['outcome']=='conflict'
            assert refusal.payload['discarded_work']==1 and refusal.payload['retried_work']==0
            assert client.ready()['revision']==foreground['revision']
            with fresh_server() as (fresh,_):
                reopened=MemberSession(fresh,fixture)
                assert 'Foreground observation.' in str(reopened.call('inspect',source_offset=18))
                assert 'Pair_second(a2)' not in source(reopened)
                if overlap=='call_effect':
                    assert 'Pair_second(a0)' in str(reopened.call('inspect',source_offset=24))
            return
        assert refusal is None, str(refusal)
        job=result['job']
        assert job['discarded_work']==job['retried_work']==0
        assert job['reconciliation']['scope']=='whole_accepted_cfg_reconciliation'
        assert job['reconciliation']['listing_rows_built']==0
        revision=result['revision']
        def forbidden(*args,**kwargs):raise AssertionError('scoped diff called whole source/document construction')
        set_phase('caller_diff')
        with measured() as diff_work, watch_ordinary_work() as diff_ordinary, \
                patch.object(cc.CurrentDefinitions,'document',forbidden), \
                patch.object(cc.CurrentDefinitions,'_source_snapshot',forbidden):
            diff=client.call('query',kind='source_diff',base_revision=foreground['revision'],revision=revision)
        assert not any(diff_ordinary.values())
        assert diff['base_revision']==foreground['revision'] and diff['revision']==revision
        assert diff['operands']==[{'section_index':0,'source_offset':18,'operand_index':0,
                                  'before':None,'after':'Pair_second'}]
        assert diff['references']=={'added':[{'section_index':0,'source_offset':18,'operand_index':0,
                                             'symbol':'Pair_second','physical_target':None}],'removed':[]}
        assert [r['source_offset'] for r in diff['comments']]==[18]
        # This wider caller has no admitted closed-routine boundary. Do not
        # invent one from its label; exact changed cells remain available.
        assert diff['affected_routines']==[]
        assert diff['unassigned']==[{'section_index':0,'source_offset':18,
                                    'reason':'no unique admitted routine boundary'}]
        record_property('scoped_diff_work',diff_work)
        with fresh_server() as (fresh,_):
            reopened=MemberSession(fresh,fixture)
            assert 'Pair_second(a2)' in str(reopened.call('inspect',source_offset=18))
            assert 'Caller receives' in str(reopened.call('inspect',source_offset=18))
            assert 'Foreground observation.' in str(reopened.call('inspect',source_offset=0))
        # Off-path clean solve and complete source are the independent oracle.
        saved=_document(fixture,mode=='disk')
        clean,artifact,_=dc.migrate(fixture['original'],saved['policy'],member=saved['member'],
            source_revision='caller-session-clean-oracle',load_address=0x1000,entry_address=0x1000,
            capture_source_definitions=True)
        with contextlib.closing(artifact):expected,_=artifact.inline_source_text_with_profile()
        for name in ('source_globals','source_selections','source_presentation'):assert saved[name]==clean[name]
        after=source(client)
        assert after.replace('\r\n','\n').endswith(expected.replace('\r\n','\n'))
        with fresh_server() as (fresh,_):assert source(MemberSession(fresh,fixture))==after
        raw,_=dc.cb.assemble_platform_source_text_with_c_backend('amiga-raw',after,project_root=ROOT)
        assert raw==fixture['raw']
        # Full independent accepted facts enumerate every changed operand,
        # including accidental unrelated changes. Routine ownership remains
        # explicitly unavailable for this caller, not guessed from the label.
        expected_delta=oracle(preimage,clean)
        expected_delta['affected_routines']=[]
        assert_diff(diff,expected_delta,foreground['revision'],revision)
        omitted=copy.deepcopy(diff);omitted['operands'].pop()
        with pytest.raises(AssertionError,match='missing or unrelated'):
            assert_diff(omitted,expected_delta,foreground['revision'],revision)
        if mode=='disk':
            proof=client.call('verify',expected_revision=revision)
            assert proof['exact'] is True and proof['subject_revision']==revision
            assert proof['coverage']['complete'] is True
            assert all(proof['members'][name]['native_exact'] and proof['members'][name]['vasm_exact']
                       for name in ('main','overlay'))
        undo(client,result['actions'][0])
        assert client.ready()['revision']==foreground['revision']
        assert 'Pair_second(a2)' not in source(client)
        assert 'Foreground observation.' in source(client)
        undo(client,foreground['action'])
        assert client.ready()['revision']==base and source(client)==before


def test_canonical_storage_and_unknown_alias_dependencies(tmp_path,record_property):
    text,metadata=caller_subsystem(0)
    text+='storage_writer:\n move.l a0,$102A.w\n movea.l $102A.w,a2\n move.w 2(a2),d2\n move.l d0,(a4)\n movea.l $102A.w,a2\n move.w 2(a2),d2\n rts\n'
    metadata['seeded_code_entrypoints'].append({'hunk':0,'addr':58,'name':'storage_writer',
        'seed_origin':'manual_analysis','review_status':'seeded','citation':'Exact independent storage/alias witness entry.'})
    seed=copy.deepcopy(metadata['entry_register_seeds'][1]);seed.update(entry_offset=58,register='A0')
    metadata['entry_register_seeds'].append(seed)
    path=tmp_path/'storage.s';path.write_text(text)
    with project_fixture(source_path=path,metadata_fields=metadata) as fixture,real_server() as origin:
        client=MemberSession(origin,fixture);client.call('state',migrate_current_definitions=True)
        # Real transfer preserves the known store and kills it across unknown A4.
        assert 'Pair_second(a2)' in str(client.call('inspect',source_offset=66))
        assert 'Pair_second(a2)' not in str(client.call('inspect',source_offset=76))
        rows=semantic_dependencies(normal_current(fixture),12)
        assert rows
        known=[r for r in rows if r['consumer'] in (58,62,72)]
        assert len(known)==3 and all(r['domain']=='physical_bus' and r['spans']==[[0x102A,0x102E]] for r in known)
        hit=next(r for r in known if r['consumer']==62)
        miss=next(r for r in known if r['consumer']==72)
        assert hit['value_available'] and hit['value_producer']==58
        assert not miss['value_available']
        unknown=next(r for r in rows if r['consumer']==70)
        assert unknown['domain']=='unknown_alias' and unknown['spans']==[]
        assert unknown['invalidates']=='all_potentially_aliased_cells'
        clean_reopen_agreement(client,dependency_kinds=(11,12,13))
        record_property('storage_dependencies',{'known':known,'unknown':unknown})


def shared_storage_subsystem(unrelated,unrelated_storage,*,cyclic=False,outside=False,call_first=False):
    text,metadata=caller_subsystem(0 if call_first else unrelated,0 if call_first else unrelated_storage)
    start=58 if call_first else 58+10*unrelated+2*unrelated_storage
    text+='shared_writer:\n tst.w d7\n beq.w alternate_store\n move.l a0,$102A.w\n bra.w joined_store\nalternate_store:\n move.l a1,$102A.w\njoined_store:\n bsr.w memory_gate\n movea.l $102A.w,a2\n move.w 2(a2),d2\n rts\nmemory_gate:\n rts\n'
    if cyclic:
        text=text.replace(' move.w 2(a2),d2\n rts\nmemory_gate:', ' move.w 2(a2),d2\n tst.w d6\n bne.w shared_writer\n rts\nmemory_gate:')
    if outside:
        text+='outside_reader:\n movea.l $102A.w,a2\n move.w 2(a2),d4\n rts\n'
        metadata['seeded_code_entrypoints'].append({'hunk':0,'addr':start+34+(6 if cyclic else 0),'name':'outside_reader',
            'seed_origin':'manual_analysis','review_status':'seeded','citation':'Independent reader of the shared exported cell type.'})
    metadata['seeded_code_entrypoints'].append({'hunk':0,'addr':start,'name':'shared_writer',
        'seed_origin':'manual_analysis','review_status':'seeded','citation':'Public two-predecessor storage witness.'})
    for register in ('A0','A1'):
        seed=copy.deepcopy(metadata['entry_register_seeds'][0]);seed.update(entry_offset=start,register=register)
        metadata['entry_register_seeds'].append(seed)
    other=copy.deepcopy(metadata['custom_structs'][0]);other['name']='Other';other['fields'][0]['name']='other'
    metadata['custom_structs'].append(other)
    def contract(unknown=False):
        summary=identity_summary();summary.update(entry_offset=start+32+(6 if cyclic else 0),function_summary_id='memory_gate',inputs=[],results=[],note='Explicit public memory/escape boundary.')
        for effect in summary['effects']['registers']['locations']:effect['effect']='preserved'
        summary['effects']['memory']={'state':'explicit','effects':[]}
        summary['effects']['escapes']={'state':'unknown'} if unknown else {'state':'explicit','escapes':[]}
        return summary
    metadata['function_summaries'].append(contract())
    if call_first:
        # Move, rather than add, the call: reader/callee coordinates stay fixed.
        text=text.replace('shared_writer:\n','shared_writer:\n bsr.w memory_gate\n')
        text=text.replace('joined_store:\n bsr.w memory_gate\n','joined_store:\n')
        from amiga_reversing.disasm.manual_action_catalog import target_catalog_manual_payload
        _,payload=target_catalog_manual_payload('target.function_summary.add',metadata['function_summaries'][-1])
        metadata['function_summaries'][-1]['function_summary_id']=payload['function_summary']['function_summary_id']
        # Grow independent code/storage after the same touched coordinates.
        offset = start + 34 + (6 if cyclic else 0) + (10 if outside else 0)
        text+='independent_call_reader: move.w 2(a4),d5\n rts\n'
        metadata['seeded_code_entrypoints'].append({'hunk':0,'addr':offset,'name':'independent_call_reader',
            'seed_origin':'manual_analysis','review_status':'seeded','citation':'Independent nominal source owner, no callers or shared storage.'})
        metadata['entry_register_seeds'].append({**metadata['entry_register_seeds'][0],'entry_offset':offset,'register':'A4'})
        offset += 6
        for n in range(unrelated):
            text+=f'trailing_branch_{n}:\n move.w storage_0(pc),d0\n beq.s trailing_exit_{n}\n moveq #0,d0\ntrailing_exit_{n}:\n rts\n'
            metadata['seeded_code_entrypoints'].append({'hunk':0,'addr':offset,'name':f'trailing_branch_{n}',
                'seed_origin':'manual_analysis','review_status':'seeded','citation':'Independent fixed-touch scale root.'})
            offset += 10
        for n in range(unrelated_storage):
            text+=f'trailing_storage_{n}: dc.w {n}\n'
            metadata['seeded_entities'].append({'hunk':0,'addr':offset,'end':offset+2,'name':f'trailing_storage_{n}',
                'subtype':'data','data_unit':'word','seed_origin':'manual_analysis','review_status':'seeded',
                'citation':'Independent fixed-touch scale data.'})
            offset += 2
    return text,metadata,start,contract


@pytest.mark.parametrize('unrelated,unrelated_storage',[(0,0),(32,0),(0,32)])
def test_shared_storage_output_has_no_guessed_single_producer(unrelated,unrelated_storage,tmp_path,record_property):
    text,metadata,start,contract=shared_storage_subsystem(unrelated,unrelated_storage)
    path=tmp_path/'shared.s';path.write_text(text)
    with project_fixture(source_path=path,metadata_fields=metadata) as fixture,real_server() as origin:
        client=MemberSession(origin,fixture);base=client.call('state',migrate_current_definitions=True)['revision']
        original=source(client);traces=[]
        def check(stage,named):
            trace={'stage':stage,'revision':client.ready()['revision'],'expected_symbolic':named}
            def oracle_trace(saved,clean,artifact):
                rows=artifact.analysis_payload()[0]['sections'][0]['recovered_platform_typed_accesses']
                facts=[r for r in rows if r['offset']==start+26 and r['field_expr']=='Pair_second']
                assert bool(facts)==named
                trace['derived_facts']=facts
                trace['source_selection']=next(r for r in saved['source_selections'] if r['source_offset']==start+26)
                trace['expressions']=[r for r in saved['source_globals']['expressions'] if r.get('source_offset')==start+26]
                trace['load']=next(r for r in semantic_dependencies(normal_current(fixture),12) if r['consumer']==start+22)
                trace['input']=next(r for r in saved['source_dependencies']['rows'] if r['kind']==11 and r['consumer']==start+26)
                current=normal_current(fixture)
                trace['persisted_components']={}
                for group_name,offset in [('source_selections',start+26),('source_globals/expressions',start+26),('source_dependency_rows',start+22)]:
                    group=current.manifest['groups'][group_name]
                    trace['persisted_components'][group_name]=[{'sha256':d['sha256'],'size':d['size']} for d in group['chunks'].values() if (d.get('bucket')==cc._ordered_bucket(['source_globals','expressions'],{'source_offset':offset}) if group_name=='source_globals/expressions' else d['start']<=offset<d['end'])]
                observations=[r for r in saved['source_dependencies']['rows'] if r['kind']==12]
                trace['storage_observation_count']=len(observations)
                trace['storage_observation_json_bytes']=sum(len(r['semantic_inputs_json'].encode()) for r in observations)
                trace['provenance_json_bytes']=sum(len(r['semantic_inputs_json'].encode())-len((r['semantic_inputs_json'].rsplit(',\"provenance\":',1)[0]+'}').encode()) for r in observations)
                trace['storage_producers']=[json.loads(r['semantic_inputs_json']) for r in observations if r['consumer'] in (start+6,start+14)]
                assert len(trace['storage_producers'])==2
                assert all(r['domain']=='physical_bus' and r['spans']==[[0x102A,0x102E]] for r in trace['storage_producers'])
                trace['whole_owner_fallback']=True
                assert ('Pair_second(a2)' in str(client.call('inspect',source_offset=start+26)))==named
            clean_reopen_agreement(client,dependency_kinds=(11,12,13),observe=oracle_trace)
            traces.append(trace);record_property('shared_trace',trace)
            assert trace['load']['complete_for_retraction'] is False
            return trace
        initial=check('two_producers',True)
        assert initial['load']['provenance']['merge_conflicted'] is True
        assert initial['load']['provenance']['single_producer'] is None
        assert initial['load']['provenance']['support_complete'] is False
        assert initial['derived_facts'][0]['record_projection_input']['provenance_conflicted']==1
        assert initial['derived_facts'][0]['type_provenance_kind']=='unknown'
        from amiga_reversing.tools import definition_type_scopes as scopes
        with pytest.raises(scopes.WiderAnalysisRequired):
            scopes.boundary(normal_current(fixture),start)
        from amiga_reversing.disasm.manual_action_catalog import target_catalog_manual_payload
        def seed_identity(register):
            _,payload=target_catalog_manual_payload('target.code.register_seed.add',
                {'hunk':0,'addr':start,'register':register,'struct_name':'Pair'})
            return {'register_seed_id':payload['register_seed']['register_seed_id']}
        # Removing either predecessor's type input must withdraw the shared
        # must-value. A reference count or guessed single owner is unsound.
        for register in ('A0','A1'):
            removed=mutate(client,'target.code.register_seed.remove',seed_identity(register))
            assert removed['job']['reconciliation']['ordinary_work']['whole_owner_document_materialized'] is True
            check('removed_'+register,False)
            undo(client,removed['action']);check('restored_'+register,True)
        # A distinct type on one path cannot borrow the other producer's field.
        removed=mutate(client,'target.code.register_seed.remove',seed_identity('A1'))
        changed=mutate(client,'target.code.register_seed.add',{'hunk':0,'addr':start,'register':'A1','struct_name':'Other'})
        check('replaced_A1',False)
        undo(client,changed['action']);undo(client,removed['action'])
        summaries=normal_current(fixture).value('policy/function_summaries')
        identity=next(r['function_summary_id'] for r in summaries if r['entry_offset']==start+32)
        row=client.call('inspect',source_offset=start+18)
        entries=[{'command_id':'target.function_summary.remove','parameters':{'function_summary_id':identity}},
                 {'command_id':'target.function_summary.add','parameters':contract(True)}]
        for entry in entries:entry.update(context=row.get('target_context',{'kind':'target'}),evidence={'reason':'Unknown escape must invalidate the cell.','evidence_refs':[row['locator']['row_key']]})
        escaped=client.complete(client.call('interpret_batch',expected_revision=client.ready()['revision'],entries=entries))
        check('unknown_escape',False)
        undo(client,escaped['actions'][0]);check('restored_exact',True)
        assert client.ready()['revision']==base and source(client)==original


@pytest.mark.parametrize('unrelated,unrelated_storage',[(0,0),(32,0),(0,32)])
def test_region_only_replacement_misses_exported_storage(unrelated,unrelated_storage,tmp_path,record_property):
    """An internal SCC/control boundary is not a closed semantic output region."""
    text,metadata,start,contract=shared_storage_subsystem(unrelated,unrelated_storage,cyclic=True,outside=True)
    end=start+38;outside=start+40;consumer=start+44
    path=tmp_path/'regions.s';path.write_text(text)
    with project_fixture(source_path=path,metadata_fields=metadata) as fixture,real_server() as origin:
        client=MemberSession(origin,fixture);base=client.call('state',migrate_current_definitions=True)['revision']
        original=source(client);before=normal_current(fixture).document();traces=[]
        def check(stage,inside_named,outside_named):
            trace={'stage':stage,'revision':client.ready()['revision'],'region':[start,end],'outside_consumer':consumer}
            def oracle_trace(saved,clean,artifact):
                analysis=artifact.analysis_payload()[0];assert not analysis['incomplete_analysis']
                facts=analysis['sections'][0]['recovered_platform_typed_accesses']
                for offset,named in [(start+26,inside_named),(consumer,outside_named),(24,True)]:
                    assert any(r['offset']==offset and r['field_expr']=='Pair_second' for r in facts)==named
                assert any(r['name']=='Pair_second' for r in saved['source_globals']['declarations'])
                assert any(r.get('source_offset')==24 and r.get('expression')=='Pair_second' for r in saved['source_globals']['expressions'])
                trace['cell_reads']=[json.loads(r['semantic_inputs_json']) for r in saved['source_dependencies']['rows'] if r['kind']==12 and r['consumer'] in (start+22,outside)]
                trace['call_effects']=[json.loads(r['semantic_inputs_json']) for r in saved['source_dependencies']['rows'] if r['kind']==13 and r['consumer']==start+18]
                trace['units']={r['source_offset']:dc.sha(dc.canonical(r)) for r in saved['source_selections'] if r['source_offset'] in (start+26,consumer,24)}
            clean_reopen_agreement(client,dependency_kinds=(9,10,11,12,13,15),observe=oracle_trace)
            traces.append(trace);record_property('region_boundary',trace)
        check('baseline_loop_and_outside_reader',True,True)
        # The current expression-owner model has output-site claims, not a
        # complete storage export or shared-declaration contribution contract.
        from amiga_reversing.tools import definition_type_scopes as scopes
        with pytest.raises(scopes.WiderAnalysisRequired):scopes.boundary(normal_current(fixture),start)
        from amiga_reversing.disasm.manual_action_catalog import target_catalog_manual_payload
        _,payload=target_catalog_manual_payload('target.code.register_seed.add',{'hunk':0,'addr':start,'register':'A1','struct_name':'Pair'})
        _,first_payload=target_catalog_manual_payload('target.code.register_seed.add',{'hunk':0,'addr':start,'register':'A0','struct_name':'Pair'})
        first_removed=mutate(client,'target.code.register_seed.remove',{'register_seed_id':first_payload['register_seed']['register_seed_id']})
        check('unknown_first_store_retracts_reader',False,False)
        undo(client,first_removed['action']);check('first_store_rejoins',True,True)
        removed=mutate(client,'target.code.register_seed.remove',{'register_seed_id':payload['register_seed']['register_seed_id']})
        entered,release=Event(),Event();documents=[]
        real_save=scopes.save;real_document=cc.CurrentDefinitions.document
        def gate(*args,**kwargs):
            entered.set();assert release.wait(30)
            return real_save(*args,**kwargs)
        def counted(current,*args,**kwargs):
            documents.append(current.revision);return real_document(current,*args,**kwargs)
        set_phase('region_save')
        with measured() as lookup_work,patch.object(scopes,'save',gate),patch.object(cc.CurrentDefinitions,'document',counted):
            pending=mutate(client,'target.code.register_seed.add',{'hunk':0,'addr':start,'register':'A1','struct_name':'Other'},wait_ready=False)
            assert entered.wait(30)
            try:
                foreground=mutate(client,'comment.edit',{'text':'Disjoint helper remains independently owned.'},offset=24)
                assert not release.is_set()
            finally:release.set()
            changed=client.complete(pending)
        assert changed['job']['discarded_work']==changed['job']['retried_work']==0
        assert 'Disjoint helper remains independently owned.' in source(client)
        check('changed_input_changes_export',False,False)
        if unrelated==unrelated_storage==0:
            proof=client.call('verify',expected_revision=changed['revision'])
            assert proof['exact'] is True and proof['subject_revision']==changed['revision']
            record_property('region_frozen_byte_proof',{'exact':True,'subject_revision':proof['subject_revision']})
        after=normal_current(fixture).document()
        units=lambda d:{r['source_offset']:r for r in d['source_selections']}
        a,b=units(before),units(after)
        assert a[consumer]!=b[consumer] and a[start+26]!=b[start+26]
        # Executable negative oracle: a region-only splice leaves a stale
        # external operand even when every local output has been replaced.
        spliced={offset:(b[offset] if start<=offset<end else row) for offset,row in a.items()}
        assert spliced[start+26]==b[start+26]
        assert spliced[consumer]==a[consumer] and spliced[consumer]!=b[consumer]
        assert a[24]==b[24]  # Same symbol remains justified by another routine.
        undo(client,changed['action']);undo(client,removed['action'])
        row=client.call('inspect',source_offset=start+18)
        summary=next(r for r in normal_current(fixture).value('policy/function_summaries') if r['entry_offset']==end)
        entries=[{'command_id':'target.function_summary.remove','parameters':{'function_summary_id':summary['function_summary_id']}},
                 {'command_id':'target.function_summary.add','parameters':contract(True)}]
        for entry in entries:entry.update(context=row.get('target_context',{'kind':'target'}),evidence={'reason':'Unknown escape is a wider boundary, not empty effects.','evidence_refs':[row['locator']['row_key']]})
        escaped=client.complete(client.call('interpret_batch',expected_revision=client.ready()['revision'],entries=entries))
        check('unknown_escape_widens',False,True)
        undo(client,escaped['actions'][0])
        assert 'Disjoint helper remains independently owned.' in source(client)
        undo(client,foreground['action'])
        assert client.ready()['revision']==base and source(client)==original
        work=changed['job']['reconciliation']['ordinary_work']
        record_property('region_save_work',work)
        actual_lookups=lookup_work['region_save:semantic_job']
        record_property('region_lookup_work',{k:v for k,v in actual_lookups.items() if k!='object_hashes'})
        assert lookup_work['__coverage__']['index_lookup_work'] is True
        assert actual_lookups['index_node_lookups']>0
        assert actual_lookups.get('index_keys_enumerated',0)<200
        record_property('bounded_region_gate',{'completed':True,'document_calls':len(documents),
            'discarded_work':changed['job']['discarded_work'],'retried_work':changed['job']['retried_work'],
            'whole_owner_document_materialized':work['whole_owner_document_materialized']})
        # Correctness and useful concurrency run first; dispatch or missing
        # counters cannot turn a full-owner save into bounded qualification.
        assert not documents, 'completed semantic save materialized whole owner documents'
        assert work['whole_owner_document_materialized'] is False
        for key in ('affected_region_nodes','unrelated_region_nodes','affected_definition_rows',
                    'unrelated_definition_rows','native_allocation_requested_bytes','native_allocation_calls'):
            assert key in work and type(work[key]) is int, 'missing measured region work: '+key
        assert work['unrelated_region_nodes']==work['unrelated_definition_rows']==0
        assert work['native_allocation_instrumentation'] is True
        assert work['source_rows_read'] and set(work['source_rows_read'])<=set(range(start,end))|set(range(outside,outside+10))
        assert work['native_lookup_extent_bytes']==0
        # Total explicit C requests include parsers, both fixed-point solves,
        # projection, JSON and joins, not just the selected graph arena. Fixed
        # touched work must not allocate dense original-coordinate tables.
        assert work['native_allocation_requested_bytes']<3_800_000
        assert work['native_allocation_calls']<400
        for native in work['native_work']:
            assert native['original_copy_bytes']==0
            assert native['native_allocator']['enabled'] is True


def test_region_merged_slot_table_preserves_unknown_contribution(tmp_path,record_property):
    """Unknown-before-known is retained by the ordinary global consumer too."""
    import subprocess
    code=tmp_path/'contributions.c'
    code.write_text(r'''
#include "m68k_render_lookup_internal.h"
#include <stdio.h>
int main(void) {
  M68kRenderLookup unknown_first={0}, known_first={0};
  M68kRenderTypedStoredValue value={0}; int added=0;
  value.known=1;value.struct_id=AMIGA_OS_STRUCT_ID_LIB;
  if(render_lookup_conflict_typed_storage_slot(&unknown_first,M68K_RENDER_TYPED_STORAGE_ABSOLUTE,0,0,0x102A,0,64,&added)) return 1;
  size_t unknown_only=unknown_first.typed_storage_slot_count;
  if(render_lookup_add_typed_storage_slot(&unknown_first,M68K_RENDER_TYPED_STORAGE_ABSOLUTE,0,0,0x102A,&value,0,72,&added) ||
     render_lookup_add_typed_storage_slot(&known_first,M68K_RENDER_TYPED_STORAGE_ABSOLUTE,0,0,0x102A,&value,0,72,&added) ||
     render_lookup_conflict_typed_storage_slot(&known_first,M68K_RENDER_TYPED_STORAGE_ABSOLUTE,0,0,0x102A,0,64,&added)) return 2;
  printf("{\"unknown_only_slots\":%zu,\"unknown_then_known_conflicted\":%u,\"known_then_unknown_conflicted\":%u}\n",
    unknown_only,unknown_first.typed_storage_slots[0].conflicted,known_first.typed_storage_slots[0].conflicted);
  m68k_render_lookup_destroy(&unknown_first);m68k_render_lookup_destroy(&known_first);return 0;
}
''')
    executable=tmp_path/'contributions'
    subprocess.run(['cc','-std=c11','-I'+str(ROOT/'src'),str(code),'-L'+str(ROOT/'src/build'),
        '-lamiga_backend','-Wl,-rpath,'+str(ROOT/'src/build'),'-o',str(executable)],check=True,capture_output=True,text=True)
    result=json.loads(subprocess.check_output([str(executable)],text=True))
    assert result=={'unknown_only_slots':1,'unknown_then_known_conflicted':1,'known_then_unknown_conflicted':1}
    record_property('native_contribution_obstacle',result)


def test_untyped_writer_region_changes_external_type_without_exported_value(tmp_path,record_property):
    text,metadata,start,contract=shared_storage_subsystem(0,0,cyclic=True,outside=True)
    writer=start+50;consumer=start+44
    text+='untyped_writer:\n move.l d5,$102A.w\n rts\n'
    path=tmp_path/'untyped.s';path.write_text(text)
    with project_fixture(source_path=path,metadata_fields=metadata) as fixture,real_server() as origin:
        client=MemberSession(origin,fixture);base=client.call('state',migrate_current_definitions=True)['revision']
        original=source(client);stages=[]
        def check(stage,named):
            def observed(saved,clean,artifact):
                facts=artifact.analysis_payload()[0]['sections'][0]['recovered_platform_typed_accesses']
                assert any(r['offset']==consumer and r['field_expr']=='Pair_second' for r in facts)==named
                assert any(r['offset']==start+26 and r['field_expr']=='Pair_second' for r in facts)
                stages.append({'stage':stage,'revision':client.ready()['revision'],'external_symbolic':named,
                    'local_symbolic':True,'cell_writes':[json.loads(r['semantic_inputs_json']) for r in saved['source_dependencies']['rows'] if r['kind']==12 and r['consumer']==writer]})
            clean_reopen_agreement(client,dependency_kinds=(11,12,13),observe=observed)
        check('unreached_untyped_bytes',True)
        admitted=mutate(client,'target.code.seed',{'hunk':0,'addr':writer,'name':'untyped_writer'})
        check('admitted_unknown_writer',False)
        assert stages[-1]['cell_writes'] and stages[-1]['cell_writes'][0]['spans']==[[0x102A,0x102E]]
        removed=mutate(client,'target.seed.remove',{'seed_id':admitted['action']['seed']['seed_id']})
        check('removed_unknown_writer',True)
        undo(client,removed['action']);undo(client,admitted['action'])
        assert client.ready()['revision']==base and source(client)==original
        record_property('unknown_contribution_states',stages)


def test_selected_native_region_allocations_ignore_unrelated_source(tmp_path,record_property):
    from amiga_reversing.tools import definition_routine_inputs as routines
    from amiga_reversing.tools.definition_revisions import _pin_decoder
    sizes=[]
    for code,storage in ((0,0),(32,0),(0,32)):
        text,metadata,start,_=shared_storage_subsystem(code,storage,cyclic=True,outside=True)
        path=tmp_path/f'region-{code}-{storage}.s';path.write_text(text)
        with project_fixture(source_path=path,metadata_fields=metadata) as fixture,real_server() as origin:
            client=MemberSession(origin,fixture);client.call('state',migrate_current_definitions=True)
            current=normal_current(fixture);document=current.document()
            dll,_=_pin_decoder(document['backend_sha256'])
            units=routines._units(current,start,start+38)
            result=routines._native_boundary(current.raw,units,document['policy'],
                [{'register':'A0','struct_name':'Pair'},{'register':'A1','struct_name':'Pair'}],dll,0x1000)
            allocation=result['selected_allocations']
            for key in ('node_bytes','offset_index_bytes','presence_heap_bytes','graph_arena_owned_bytes','decode_arena_owned_bytes'):
                assert type(allocation[key]) is int
            sizes.append(tuple(allocation[k] for k in ('node_bytes','offset_index_bytes','presence_heap_bytes','graph_arena_owned_bytes','decode_arena_owned_bytes')))
            assert allocation['presence_heap_bytes']==0
            assert result['start']==start and result['end']==start+38 and result['nodes']==11
            record_property('selected_allocations',{'unrelated_code':code,'unrelated_storage':storage,'result':result})
            # Additional unrelated bytes are not selected or decoded. This is
            # a native working-view control, not portable checkpoint reuse.
            padded=routines._native_boundary(current.raw+bytes(65536),units,document['policy'],
                [{'register':'A0','struct_name':'Pair'},{'register':'A1','struct_name':'Pair'}],dll,0x1000)
            assert padded['selected_allocations']==allocation
            assert padded['dependencies']==result['dependencies']
    assert sizes[0]==sizes[1]==sizes[2]


def test_selected_native_holes_and_escape_refuse_discovery(tmp_path):
    from amiga_reversing.tools import definition_routine_inputs as routines
    from amiga_reversing.tools.definition_revisions import _pin_decoder
    path=tmp_path/'holes.s'
    path.write_text("section code,code\nstart: bra.w finish\n dc.w $4afc,$4afc\nfinish: move.w 2(a0),d0\n rts\n")
    metadata=nominal_pair_metadata()
    with project_fixture(source_path=path,metadata_fields=metadata) as fixture,real_server() as origin:
        client=MemberSession(origin,fixture);client.call('state',migrate_current_definitions=True)
        current=normal_current(fixture);doc=current.document();dll,_=_pin_decoder(doc['backend_sha256'])
        # Native selected-region geometry supports holes. The existing normal
        # routine editor still deliberately requires contiguous ownership.
        units=sorted((u for u in doc['source_selections'] if u['kind']=='instruction' and u['source_offset']<14),key=lambda u:u['source_offset'])
        assert [u['source_offset'] for u in units]==[0,8,12]
        roots=[{'register':'A0','struct_name':'Pair'}]
        solved=routines._native_boundary(current.raw,units,doc['policy'],roots,dll,0x1000)
        assert solved['nodes']==3 and solved['decoded_candidates']==3
        assert any(d['consumer']==8 for d in solved['dependencies'])
        # Missing selected branch destination must not be discovered from the
        # original bytes, including when it lies inside the selected envelope.
        for incomplete in (units[:1], [units[0],units[-1]]):
            with pytest.raises(ValueError,match='wider|outgoing|boundary'):
                routines._native_boundary(current.raw,incomplete,doc['policy'],roots,dll,0x1000)


def test_selected_decoder_freeze_does_not_discover_or_allocate_absence(tmp_path):
    import subprocess
    code=tmp_path/'selected_decode.c'
    code.write_text(r'''
#include "m68k_decode_ir.h"
int main(void) {
  const uint8_t raw[]={0x4e,0x75,0x4e,0x71,0x4e,0x71,0xff,0xff};
  M68kObject object;M68kDecodeIR ir;uint8_t token=1;
  M68kSection section={.kind=M68K_SECTION_CODE,.data=(uint8_t *)raw,.size=sizeof(raw),.data_size=sizeof(raw)};
  m68k_object_create(&object);m68k_decode_ir_init(&ir);
  if(!m68k_object_add_section(&object,&section).ok || m68k_decode_ir_build_object_sections(&ir,&object,m68k_diag_sink(0))) return 1;
  ir.sections[0].selected_decode=1;
  const M68kDecodeCandidate *candidate=0;
  if(m68k_decode_ir_ensure_candidate_at(&ir,0,0,0,&candidate,m68k_diag_sink(0)) || !candidate) return 2;
  size_t bytes=arena_owned_requested_bytes(ir.arena);
  if(m68k_decode_ir_ensure_candidate_at(&ir,0,7,0,&candidate,m68k_diag_sink(0)) || candidate || ir.sections[0].candidate_absent_cpu) return 3;
  if(m68k_decode_ir_freeze_selection(&ir.sections[0],&token)) return 4;
  if(!m68k_decode_ir_ensure_candidate_at(&ir,0,2,0,&candidate,m68k_diag_sink(0)) || candidate) return 5;
  if(m68k_decode_ir_ensure_candidate_at(&ir,0,0,0,&candidate,m68k_diag_sink(0)) || !candidate || candidate->offset) return 6;
  if(ir.sections[0].candidate_count!=1 || arena_owned_requested_bytes(ir.arena)!=bytes) return 7;
  m68k_decode_ir_destroy(&ir);m68k_object_destroy(&object);return 0;
}
''')
    executable=tmp_path/'selected_decode'
    subprocess.run(['cc','-std=c11','-I'+str(ROOT/'src'),str(code),'-L'+str(ROOT/'src/build'),
        '-lamiga_backend','-Wl,-rpath,'+str(ROOT/'src/build'),'-o',str(executable)],check=True,capture_output=True,text=True)
    subprocess.run([str(executable)],check=True,capture_output=True,text=True)


def join_native_region_cells(dll, contributions):
    """Test transport for the actual native contribution reducer, not a join model."""
    import ctypes as C
    class Cell(C.Structure):
        _fields_=[('source_section',C.c_uint32),('source_offset',C.c_uint32),('struct_id',C.c_uint16),
            ('array_count',C.c_uint16),('array_index',C.c_uint16),('byte_cursor',C.c_int32),
            ('known_write',C.c_uint8),('unknown_write',C.c_uint8),('conflicted',C.c_uint8)]
    class Storage(C.Structure):
        _fields_=[('arena',C.c_void_p),('cells',C.POINTER(Cell)),('count',C.c_size_t),
            ('capacity',C.c_size_t),('recorded_writes',C.c_size_t),('unknown_effect',C.c_uint8)]
    arrays=[];sources=[]
    for contribution in contributions:
        rows=contribution['cells']
        packed=(Cell*len(rows))(*(Cell(**{k:r[k] for k in ('source_section','source_offset','struct_id',
            'array_count','array_index','byte_cursor','known_write','unknown_write')},conflicted=r['state']=='conflicting') for r in rows))
        arrays.append(packed);sources.append(Storage(cells=packed,count=len(rows),capacity=len(rows),unknown_effect=not contribution['complete']))
    refs=(C.POINTER(Storage)*len(sources))(*(C.pointer(v) for v in sources));out=Storage()
    dll.m68k_region_storage_join.argtypes=[C.POINTER(Storage),C.POINTER(C.POINTER(Storage)),C.c_size_t]
    dll.m68k_region_storage_cell_state.argtypes=[C.POINTER(Cell)];dll.m68k_region_storage_cell_state.restype=C.c_int
    dll.m68k_region_storage_destroy.argtypes=[C.POINTER(Storage)]
    dll.arena_owned_requested_bytes.argtypes=[C.c_void_p];dll.arena_owned_requested_bytes.restype=C.c_size_t
    assert dll.m68k_region_storage_join(C.byref(out),refs,len(sources))==0
    try:
        return {'complete':not out.unknown_effect,'arena_owned_bytes':dll.arena_owned_requested_bytes(out.arena),
            'cell_record_bytes':C.sizeof(Cell),'cells':[{**{k:getattr(out.cells[n],k) for k in ('source_section',
                'source_offset','struct_id','array_count','array_index','byte_cursor','known_write','unknown_write')},
                'state':('absent','known','unknown','conflicting')[dll.m68k_region_storage_cell_state(C.byref(out.cells[n]))]} for n in range(out.count)]}
    finally:dll.m68k_region_storage_destroy(C.byref(out))


@pytest.mark.parametrize('unrelated,unrelated_storage',[(0,0),(32,0),(0,32)])
def test_region_type_import_and_contribution_match_loop_and_clean_reader(unrelated,unrelated_storage,tmp_path,record_property):
    from amiga_reversing.tools import definition_routine_inputs as routines
    from amiga_reversing.tools.definition_revisions import _pin_decoder
    text,metadata,start,_=shared_storage_subsystem(unrelated,unrelated_storage,cyclic=True,outside=True)
    unknown_start=start+50
    text+='unknown_writer: move.l d5,$102A.w\n rts\nalias_writer: move.l d5,(a3)\n rts\npartial_writer: clr.w $102C.w\n rts\n'
    text+='overlapping_writer: move.l a0,$102A.w\n move.l a0,$102C.w\n rts\n'
    text+='import_kill_writer: move.l d5,$102A.w\n movea.l $102A.w,a2\n move.w 2(a2),d4\n rts\n'
    text+=f'import_disjoint_writer: move.l d5,${0x1000+start+104:X}.w\n movea.l $102A.w,a2\n move.w 2(a2),d4\n rts\ndisjoint_cell: dc.l 0\nhardware_writer: move.w d5,$DFF09A.l\n rts\n'
    path=tmp_path/'storage_boundary.s';path.write_text(text)
    with project_fixture(source_path=path,metadata_fields=metadata) as fixture,real_server() as origin:
        client=MemberSession(origin,fixture);client.call('state',migrate_current_definitions=True)
        current=normal_current(fixture);doc=current.document();dll,_=_pin_decoder(doc['backend_sha256'])
        loop=routines._units(current,start,start+38);reader=routines._units(current,start+40,start+50)
        result=routines._native_boundary(current.raw,loop,doc['policy'],
            [{'register':'A0','struct_name':'Pair'},{'register':'A1','struct_name':'Pair'}],dll,0x1000,capture_storage=True)
        assert result['storage']['complete'] is True
        cell=result['storage']['cells'][0]
        assert len(result['storage']['cells'])==1
        assert (cell['source_section'],cell['source_offset'],cell['state'],cell['struct_name'])==(0,42,'known','Pair')
        assert cell['known_write'] and not cell['unknown_write']
        assert result['storage']['recorded_writes']==2
        assert result['nodes']==result['decoded_candidates']==11
        padded=routines._native_boundary(current.raw+bytes(65536),loop,doc['policy'],
            [{'register':'A0','struct_name':'Pair'},{'register':'A1','struct_name':'Pair'}],dll,0x1000,capture_storage=True)
        assert padded['storage']==result['storage']
        assert padded['selected_allocations']==result['selected_allocations']
        assert padded['dependencies']==result['dependencies']
        assert any(r['source_offset']==start+26 and r['field_expr']=='Pair_second' for r in result['typed_accesses'])
        imported={k:cell[k] for k in ('source_section','source_offset','state','struct_name')}
        outside=routines._native_boundary(current.raw,reader,doc['policy'],[],dll,0x1000,
            capture_storage=True,type_imports=[imported])
        assert outside['storage']['cells']==[]
        assert any(r['source_offset']==start+44 and r['field_expr']=='Pair_second' for r in outside['typed_accesses'])
        assert outside['type_imports'][0]['pointer_value_known'] is False
        assert outside['type_imports'][0]['pointer_target_known'] is False
        assert outside['type_imports'][0]['raw_long_value_known'] is False
        actual_inputs=[r for r in outside['dependencies'] if r['kind']==11 and r['consumer']==start+44]
        assert actual_inputs and actual_inputs[0]['resolved_type']==cell['struct_id']
        assert actual_inputs[0]['pointer_value_known'] is False and actual_inputs[0]['has_source_root'] is False
        assert actual_inputs[0]['semantic_input']['value']['raw_long_value_known'] is False
        assert actual_inputs[0]['semantic_input']['provenance_kind']==0
        assert actual_inputs[0]['semantic_input']['producer_offset']==0
        def compare(saved,clean,artifact):
            facts=artifact.analysis_payload()[0]['sections'][0]['recovered_platform_typed_accesses']
            for solve,offset in ((result,start+26),(outside,start+44)):
                assert [r['field_expr'] for r in solve['typed_accesses'] if r['source_offset']==offset]==[r['field_expr'] for r in facts if r['offset']==offset]
        clean_reopen_agreement(client,observe=compare)
        for state in ('absent','unknown','conflicting'):
            no_type={**imported,'state':state,'struct_name':''}
            dropped=routines._native_boundary(current.raw,reader,doc['policy'],[],dll,0x1000,
                capture_storage=True,type_imports=[no_type])
            assert not any(r['source_offset']==start+44 for r in dropped['typed_accesses'])
            assert dropped['type_imports'][0]['state']==state

        # Admission/oracles are untimed full references on exactly these bytes.
        # The selected execution never discovers or solves those unrelated roots.
        policy=copy.deepcopy(doc['policy'])
        policy['seeded_code_entrypoints'].extend({'hunk':0,'addr':offset,'name':name,
            'seed_origin':'manual_analysis','review_status':'seeded','citation':'Public native boundary control.'}
            for offset,name in ((unknown_start,'unknown_writer'),(unknown_start+6,'alias_writer'),(unknown_start+10,'partial_writer'),(unknown_start+16,'overlapping_writer'),
                (unknown_start+26,'import_kill_writer'),(unknown_start+40,'import_disjoint_writer'),
                (unknown_start+58,'hardware_writer')))
        admitted,artifact,_=dc.migrate(fixture['original'],policy,member=doc['member'],
            source_revision='region-storage-clean-control',load_address=0x1000,entry_address=0x1000,capture_source_definitions=True)
        with contextlib.closing(artifact):
            facts=artifact.analysis_payload()[0]['sections'][0]['recovered_platform_typed_accesses']
            assert not any(r['offset']==start+44 and r['field_expr']=='Pair_second' for r in facts)
        def selected(begin,end):
            return sorted((u for u in admitted['source_selections'] if begin<=u['source_offset']<end and u['kind']=='instruction'),key=lambda u:u['source_offset'])
        unknown=routines._native_boundary(current.raw,selected(unknown_start,unknown_start+6),policy,[],dll,0x1000,capture_storage=True)
        assert unknown['storage']['cells'][0]['state']=='unknown'
        assert unknown['storage']['recorded_writes']==1
        assert not unknown['storage']['cells'][0]['known_write']
        joined=[]
        for contributions in ((result['storage'],unknown['storage']),(unknown['storage'],result['storage'])):
            reduced=join_native_region_cells(dll,contributions);joined.append(reduced)
            assert reduced['cells'][0]['state']=='unknown' and reduced['cells'][0]['known_write']
            reduced_import={**imported,'state':reduced['cells'][0]['state'],'struct_name':''}
            withdrawn=routines._native_boundary(current.raw,reader,doc['policy'],[],dll,0x1000,
                capture_storage=True,type_imports=[reduced_import])
            assert not any(r['source_offset']==start+44 for r in withdrawn['typed_accesses'])
        assert joined[0]==joined[1]
        assert joined[0]['cell_record_bytes']==result['storage']['cell_record_bytes']
        # Withdrawing the whole unknown producer region re-joins retained
        # contributions; no old merged value or guessed reference count.
        removed=join_native_region_cells(dll,[result['storage']])
        assert removed['cells'][0]['state']=='known' and removed['cells'][0]['struct_id']==cell['struct_id']
        absent=join_native_region_cells(dll,[]);assert absent['cells']==[]
        restored=routines._native_boundary(current.raw,reader,doc['policy'],[],dll,0x1000,capture_storage=True,
            type_imports=[{**imported,'state':removed['cells'][0]['state']}])
        assert restored['typed_accesses']==outside['typed_accesses']
        assert join_native_region_cells(dll,[result['storage'],result['storage']])['cells']==removed['cells']
        other_policy=copy.deepcopy(doc['policy'])
        for seed in other_policy['entry_register_seeds']:
            if seed['entry_offset']==start and seed['register']=='A1':seed['struct_name']='Other'
        conflicting=routines._native_boundary(current.raw,loop,other_policy,
            [{'register':'A0','struct_name':'Pair'},{'register':'A1','struct_name':'Other'}],dll,0x1000,capture_storage=True)
        assert conflicting['storage']['cells'][0]['state']=='conflicting'
        assert not any(r['source_offset']==start+26 for r in conflicting['typed_accesses'])
        assert join_native_region_cells(dll,[unknown['storage'],conflicting['storage']])==join_native_region_cells(dll,[conflicting['storage'],unknown['storage']])
        clean_conflict,artifact,_=dc.migrate(fixture['original'],other_policy,member=doc['member'],
            source_revision='region-conflict-clean-control',load_address=0x1000,entry_address=0x1000,capture_source_definitions=True)
        with contextlib.closing(artifact):
            facts=artifact.analysis_payload()[0]['sections'][0]['recovered_platform_typed_accesses']
            assert not any(r['offset'] in (start+26,start+44) for r in facts)
        # The actual transfer must preserve unknown presence even when a
        # different CFG path supplies the same useful type. Swap which store
        # loses its input: unknown-before-known and known-before-unknown.
        missing_results=[]
        for missing in ('A0','A1'):
            missing_policy=copy.deepcopy(doc['policy'])
            missing_policy['entry_register_seeds']=[r for r in missing_policy['entry_register_seeds']
                if not(r['entry_offset']==start and r['register']==missing)]
            missing_result=routines._native_boundary(current.raw,loop,missing_policy,
                [{'register':r,'struct_name':'Pair'} for r in ('A0','A1') if r!=missing],dll,0x1000,capture_storage=True)
            missing_cell=missing_result['storage']['cells'][0];missing_results.append(missing_result['storage'])
            assert missing_cell['state']=='unknown' and missing_cell['known_write'] and missing_cell['unknown_write']
            assert not any(r['source_offset']==start+26 for r in missing_result['typed_accesses'])
            _,artifact,_=dc.migrate(fixture['original'],missing_policy,member=doc['member'],
                source_revision='region-missing-input-clean-control',load_address=0x1000,entry_address=0x1000,capture_source_definitions=True)
            with contextlib.closing(artifact):
                facts=artifact.analysis_payload()[0]['sections'][0]['recovered_platform_typed_accesses']
                assert not any(r['offset'] in (start+26,start+44) for r in facts)
        assert missing_results[0]==missing_results[1]
        for begin,end in ((unknown_start+6,unknown_start+10),(unknown_start+10,unknown_start+16),(unknown_start+16,unknown_start+26),(unknown_start+58,unknown_start+66)):
            with pytest.raises(ValueError,match='wider.*effect'):
                routines._native_boundary(current.raw,selected(begin,end),policy,[],dll,0x1000,capture_storage=True)
        killed=routines._native_boundary(current.raw,selected(unknown_start+26,unknown_start+40),policy,[],dll,0x1000,
            capture_storage=True,type_imports=[imported])
        assert not any(r['source_offset']==unknown_start+34 for r in killed['typed_accesses'])
        assert killed['storage']['cells'][0]['state']=='unknown'
        disjoint=routines._native_boundary(current.raw,selected(unknown_start+40,unknown_start+54),policy,[],dll,0x1000,
            capture_storage=True,type_imports=[imported])
        assert any(r['source_offset']==unknown_start+48 and r['field_expr']=='Pair_second' for r in disjoint['typed_accesses'])
        for invalid in ({**imported,'source_section':1},{**imported,'struct_name':'Missing'},
                        {**imported,'state':'absent'}, {**imported,'source_offset':len(current.raw)-2}):
            with pytest.raises(ValueError):
                routines._native_boundary(current.raw,reader,doc['policy'],[],dll,0x1000,capture_storage=True,type_imports=[invalid])
        with pytest.raises(ValueError):
            routines._native_boundary(current.raw,reader,doc['policy'],[],dll,0x1000,capture_storage=True,
                type_imports=[imported,{**imported,'source_offset':43}])
        escaped=copy.deepcopy(doc['policy']);escaped['function_summaries']=[r for r in escaped['function_summaries'] if r['entry_offset']!=start+38]+[metadata['function_summaries'][-1]]
        escaped['function_summaries'][-1]=copy.deepcopy(escaped['function_summaries'][-1])
        escaped['function_summaries'][-1]['effects']['escapes']={'state':'unknown'}
        with pytest.raises(ValueError,match='wider.*effect'):
            routines._native_boundary(current.raw,loop,escaped,
                [{'register':'A0','struct_name':'Pair'},{'register':'A1','struct_name':'Pair'}],dll,0x1000,capture_storage=True)
        record_property('region_storage',{'unrelated_code':unrelated,'unrelated_storage':unrelated_storage,
            'loop':result['storage'],'join_unknown':joined[0],'after_removal':removed,
            'selected_allocations':result['selected_allocations'],'outside_nodes':outside['nodes'],
            'loop_visits':result['visits'],'outside_visits':outside['visits'],'conflicting':conflicting['storage'],
            'missing_input_orders':missing_results})

def test_region_storage_composes_disjoint_semantic_save_and_refuses_real_conflict(tmp_path,record_property):
    from amiga_reversing.tools import definition_type_scopes as scopes
    from amiga_reversing.disasm.manual_action_catalog import target_catalog_manual_payload
    text,metadata,start,_=shared_storage_subsystem(0,0,cyclic=True,outside=True)
    text+='independent_reader: move.w 2(a4),d5\n rts\n'
    independent_start=start+50
    metadata['seeded_code_entrypoints'].append({'hunk':0,'addr':independent_start,'name':'independent_reader','seed_origin':'manual_analysis','review_status':'seeded','citation':'Independent scalar routine; no caller or shared storage.'})
    metadata['entry_register_seeds'].append({**metadata['entry_register_seeds'][0],'entry_offset':independent_start,'register':'A4'})
    path=tmp_path/'semantic_regions.s';path.write_text(text)
    with project_fixture(source_path=path,metadata_fields=metadata) as fixture,real_server() as origin:
        client=MemberSession(origin,fixture);base=client.call('state',migrate_current_definitions=True)['revision']
        original=source(client)
        _,payload=target_catalog_manual_payload('target.code.register_seed.add',{'hunk':0,'addr':start,'register':'A1','struct_name':'Pair'})
        remove={'register_seed_id':payload['register_seed']['register_seed_id']}
        entered,release=Event(),Event();calls=[];native=scopes.region_bundle
        def gated(*args,**kwargs):
            if args[1][0]['source_offset']==start and not calls:
                calls.append(1);entered.set();assert release.wait(30)
            return native(*args,**kwargs)
        with patch.object(scopes,'region_bundle',gated):
            pending=mutate(client,'target.code.register_seed.remove',remove,wait_ready=False)
            assert entered.wait(30)
            try:
                _,helper=target_catalog_manual_payload('target.code.register_seed.add',{'hunk':0,'addr':independent_start,'register':'A4','struct_name':'Pair'})
                row=client.call('inspect',source_offset=independent_start)
                entries=[{'command_id':'target.code.register_seed.remove','parameters':{'register_seed_id':helper['register_seed']['register_seed_id']}},
                    {'command_id':'target.code.register_seed.add','parameters':{'hunk':0,'addr':independent_start,'register':'A4','struct_name':'Other'}}]
                for e in entries:e.update(context={'kind':'target'},evidence={'reason':'Independent routine input while the storage writer propagates.','evidence_refs':[row['locator']['row_key']]})
                independent=client.complete(client.call('interpret_batch',expected_revision=row['revision'],entries=entries))
                assert not release.is_set()
            finally:release.set()
            changed=client.complete(pending)
        assert changed['job']['scope']=='owned_region_storage_outputs'
        assert changed['job']['discarded_work']==changed['job']['retried_work']==0
        assert 'Other_other(a4)' in source(client) and 'Pair_second(a2)' not in source(client)
        def supported_model(saved,clean,artifact):
            rows=lambda d:sorted(dc.canonical(r) for r in d['source_dependencies']['rows'] if start<=r['consumer']<start+50 and r['kind'] in (9,10,11,12,13,15))
            assert rows(saved)==rows(clean)
            assert [independent_start,independent_start+6] in saved['source_dependencies']['unavailable_ranges']
        clean_reopen_agreement(client,dependency_kinds=(),observe=supported_model)
        # Undo only the first logical edit after the disjoint edit was accepted.
        undo(client,changed['action'])
        assert 'Other_other(a4)' in source(client) and 'Pair_second(a2)' in source(client)
        undo(client,independent['actions'][0]);assert client.ready()['revision']==base and source(client)==original
        dropped=mutate(client,'target.code.register_seed.remove',remove)
        rejoined=mutate(client,'target.code.register_seed.add',{'hunk':0,'addr':start,'register':'A1','struct_name':'Pair'})
        assert dropped['job']['scope']==rejoined['job']['scope']=='owned_region_storage_outputs'
        def complete_owned_bundle(saved,clean,artifact):
            assert saved['definitions']==clean['definitions']
            key=lambda d:sorted(dc.canonical(r) for r in d['source_dependencies']['rows'])
            assert key(saved)==key(clean)
        clean_reopen_agreement(client,dependency_kinds=(9,10,11,12,13,15),observe=complete_owned_bundle)
        undo(client,rejoined['action']);undo(client,dropped['action'])
        assert client.ready()['revision']==base and source(client)==original
        entered.clear();release.clear();calls.clear()
        with patch.object(scopes,'region_bundle',gated):
            stale=mutate(client,'target.code.register_seed.remove',remove,wait_ready=False)
            assert entered.wait(30)
            try:
                conflicting=mutate(client,'target.code.register_seed.add',{'hunk':0,'addr':start,'register':'A1','struct_name':'Other'})
                assert not release.is_set()
            finally:release.set()
            with pytest.raises(OperationRefusal,match='dependency_conflict'):client.complete(stale)
        assert client.ready()['revision']==conflicting['revision']
        clean_reopen_agreement(client,dependency_kinds=(9,10,11,12,13,15))
        undo(client,conflicting['action']);assert client.ready()['revision']==base and source(client)==original
        record_property('region_semantic_composition',{'disjoint_accepted_without_solver_retry':True,'selective_inverse':True,'real_conflict_refused':True,'fresh_reopen_clean_source':True})


@pytest.mark.parametrize('escape',['partial','alias','call'])
def test_region_storage_unclosed_effects_stay_on_normal_broad_path(escape,tmp_path,record_property):
    text,metadata,start,contract=shared_storage_subsystem(0,0,cyclic=True,outside=True)
    if escape=='partial':text=text.replace('move.l a0,$102A.w','move.w d0,$102A.w')
    elif escape=='alias':text=text.replace('move.l a0,$102A.w','move.l a0,2(a3)')
    else:metadata['function_summaries'][-1]=contract(True)
    path=tmp_path/f'{escape}.s';path.write_text(text)
    with project_fixture(source_path=path,metadata_fields=metadata) as fixture,real_server() as origin:
        client=MemberSession(origin,fixture);base=client.call('state',migrate_current_definitions=True)['revision']
        original=source(client)
        boundary=normal_current(fixture).document()['source_routine_boundaries'].get(f'{start:08x}',{})
        assert not boundary.get('region_storage')
        from amiga_reversing.disasm.manual_action_catalog import target_catalog_manual_payload
        _,p=target_catalog_manual_payload('target.code.register_seed.add',{'hunk':0,'addr':start,'register':'A1','struct_name':'Pair'})
        changed=mutate(client,'target.code.register_seed.remove',{'register_seed_id':p['register_seed']['register_seed_id']})
        assert changed['job']['reconciliation']['ordinary_work']['whole_owner_document_materialized'] is True
        clean_reopen_agreement(client,dependency_kinds=(9,10,11,12,13,15))
        undo(client,changed['action']);assert client.ready()['revision']==base and source(client)==original
        record_property('region_broad_refusal',{'effect':escape,'admission_refusal':boundary.get('region_storage_refusal'),'broad_safe_result':True,'fresh_reopen_and_exact_inverse':True})


def test_region_storage_rejoins_retained_producer_without_replanning_it(tmp_path,record_property):
    from amiga_reversing.disasm.manual_action_catalog import target_catalog_manual_payload
    from amiga_reversing.tools import definition_type_scopes as scopes
    text,metadata,start,_=shared_storage_subsystem(0,0,cyclic=True,outside=True)
    other=start+50
    text+='second_producer: move.l a0,$102A.w\n rts\n'
    metadata['seeded_code_entrypoints'].append({'hunk':0,'addr':other,'name':'second_producer','seed_origin':'manual_analysis','review_status':'seeded','citation':'Independent complete contribution to the same absolute LONG.'})
    metadata['entry_register_seeds'].append({**metadata['entry_register_seeds'][0],'entry_offset':other,'register':'A0'})
    path=tmp_path/'retained_producer.s';path.write_text(text)
    with project_fixture(source_path=path,metadata_fields=metadata) as fixture,real_server() as origin:
        client=MemberSession(origin,fixture);base=client.call('state',migrate_current_definitions=True)['revision']
        original=source(client);current=normal_current(fixture)
        other_key=scopes.ROUTINES+f'{other:08x}';before=current.manifest['groups'][other_key]
        recipe=current._borrow_value(scopes.ROUTINES+f'{start:08x}')['region_storage']
        assert recipe['producers']==[f'{start:08x}',f'{other:08x}']
        _,p=target_catalog_manual_payload('target.code.register_seed.add',{'hunk':0,'addr':start,'register':'A0','struct_name':'Pair'})
        removed=mutate(client,'target.code.register_seed.remove',{'register_seed_id':p['register_seed']['register_seed_id']})
        assert removed['job']['scope']=='owned_region_storage_outputs'
        measured_rows=removed['job']['reconciliation']['ordinary_work']['component_rows_read']
        assert measured_rows['policy/custom_structs']==len(recipe['namespace'])
        record_property('complete_region_component_reads',measured_rows)
        assert normal_current(fixture).manifest['groups'][other_key]==before
        assert other not in removed['job']['reconciliation']['ordinary_work']['source_rows_read']
        assert 'Pair_second(a2)' not in source(client)
        clean_reopen_agreement(client,dependency_kinds=(9,10,11,12,13,15))
        rejoined=mutate(client,'target.code.register_seed.add',{'hunk':0,'addr':start,'register':'A0','struct_name':'Pair'})
        assert rejoined['job']['scope']=='owned_region_storage_outputs'
        assert normal_current(fixture).manifest['groups'][other_key]==before
        assert 'Pair_second(a2)' in source(client)
        clean_reopen_agreement(client,dependency_kinds=(9,10,11,12,13,15))
        undo(client,rejoined['action']);undo(client,removed['action'])
        assert client.ready()['revision']==base and source(client)==original
        record_property('retained_region_contribution',{'producer_count':2,'unchanged_producer_replanned':False,'changed_and_rejoined_clean':True,'exact_inverse':True})
