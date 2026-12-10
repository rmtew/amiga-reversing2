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
from tests.restore_workflow.cases import OperationRefusal, source, undo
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


def caller_subsystem(unrelated):
    """Same caller/slot coordinates, entry-owned A2 and independent branch readers."""
    text=SOURCE.with_name('absolute-slot.s').read_text().replace('$102A.w,a2','$102A.w,a3')
    metadata=json.loads(dc.canonical(nominal_pair_metadata(entry=0)))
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
        text+=f'branch_{n}:\n move.w storage_{n}(pc),d0\n beq.s exit_{n}\n moveq #0,d0\nexit_{n}:\n rts\n'
        roots.append({'hunk':0,'addr':46+10*n,'name':f'branch_{n}',
                      'seed_origin':'manual_analysis','review_status':'seeded','citation':'Public independent branch reader.'})
    metadata['seeded_code_entrypoints']=roots
    metadata['seeded_entities']=[{'hunk':0,'addr':46+10*(unrelated+1)+2*n,
        'end':48+10*(unrelated+1)+2*n,'name':f'storage_{n}','subtype':'data','data_unit':'word',
        'seed_origin':'manual_analysis','review_status':'seeded','citation':'Independent ordinary WORD reader.'} for n in range(unrelated+1)]
    for n in range(unrelated+1):text+=f'storage_{n}: dc.w {n}\n'
    from amiga_reversing.disasm.target_metadata import TargetMetadata
    TargetMetadata.from_dict(metadata)  # Cheap fixture contract before native admission.
    return text,metadata


@pytest.mark.parametrize('unrelated',[0,32])
def test_admitted_caller_storage_fixed_touch(unrelated,tmp_path,record_property):
    text,metadata=caller_subsystem(unrelated);path=tmp_path/'caller.s';path.write_text(text)
    with project_fixture(source_path=path,metadata_fields=metadata) as fixture,real_server() as origin:
        client=MemberSession(origin,fixture)
        client.call('state',migrate_current_definitions=True)
        preimage=_document(fixture,False);base=client.ready()['revision']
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
        def forbidden(*args,**kwargs):raise AssertionError('diff called whole reconstruction')
        with measured() as diff_work,patch.object(cc.CurrentDefinitions,'document',forbidden),patch.object(cc.CurrentDefinitions,'_source_snapshot',forbidden):
            set_phase('subsystem_diff');start=time.perf_counter()
            diff=client.call('query',kind='source_diff',base_revision=foreground['revision'],revision=changed['revision'])
            diff_seconds=time.perf_counter()-start
        record_property('subsystem',{'unrelated':unrelated,'save_seconds':save_seconds,
            'foreground_overlap_seconds':released-foreground_start,'diff_seconds':diff_seconds,
            'propagation_work':propagation,'diff_work':diff_work,'reconciliation':changed['job']['reconciliation'],
            'affected_routines':diff['affected_routines'],'unassigned':diff['unassigned']})
        saved=_document(fixture,False)
        clean,artifact,_=dc.migrate(fixture['original'],saved['policy'],member=saved['member'],
            source_revision='subsystem-clean-oracle',load_address=0x1000,entry_address=0x1000,capture_source_definitions=True)
        with contextlib.closing(artifact):expected,_=artifact.inline_source_text_with_profile()
        for key in ('source_globals','source_selections','source_presentation'):assert clean[key]==saved[key]
        delta=oracle(preimage,clean);delta['affected_routines']=[0]
        assert_diff(diff,delta,foreground['revision'],changed['revision'])
        assert not diff['unassigned']
        assert [r['source_offset'] for r in diff['operands']]==[18]
        assert source(client).replace('\r\n','\n').endswith(expected.replace('\r\n','\n'))
        with fresh_server() as (fresh,_):
            reopened=MemberSession(fresh,fixture)
            assert 'Pair_second(a2)' in str(reopened.call('inspect',source_offset=18))
            assert 'Independent conditional reader.' in str(reopened.call('inspect',source_offset=50))
            undo(reopened,changed['actions'][0]);assert reopened.ready()['revision']==foreground['revision']
            undo(reopened,foreground['action']);assert reopened.ready()['revision']==base and source(reopened)==before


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
