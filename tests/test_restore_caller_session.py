"""Wider caller-effect changes must compose lexical work on the normal writer.

The accepted-CFG solve is deliberately wider, not a bounded-analysis claim.
Full clean analysis/render is an untimed oracle after the live save and diff.
"""
import contextlib
import time
from threading import Event
from unittest.mock import patch

import pytest

from amiga_reversing.disasm import restoration_current as normal
from amiga_reversing.tools import definition_checkpoint as dc, definition_components as cc
from tests.restore_workflow.cases import OperationRefusal, clean_reopen_agreement, mutate, source, undo
from tests.restore_workflow.fixture import (ROOT, SOURCE, fresh_server, nominal_pair_metadata,
                                          project_fixture, real_server, watch_ordinary_work)
from tests.restore_workflow.run import Session
from tests.restore_workflow.scope import measured, set_phase


def identity_summary():
    return {'hunk':0,'callable_kind':'direct','entry_offset':24,
        'inputs':[{'location':{'kind':'register','register':'A2','width':4},'value_kind':'abi_pointer'}],
        'results':[{'kind':'identity_input','location':{'kind':'register','register':'A2','width':4},'input_index':0}],
        'effects':{'schema_version':1,'registers':{'state':'explicit','locations':[
            {'location':{'kind':'register','register':f'{kind}{i}','width':4},
             'effect':'preserved' if kind=='A' and i in (2,7) else 'clobbered'}
            for kind in ('D','A') for i in range(8)]},
            'memory':{'state':'unknown'},'escapes':{'state':'unknown'}}}


@pytest.mark.parametrize('overlap', [False, True])
def test_wider_caller_effect_batch_and_foreground_comment(overlap, record_property):
    metadata=nominal_pair_metadata(entry=12)
    metadata['entry_register_seeds'][0]['register']='A2'
    with project_fixture(source_path=SOURCE.with_name('absolute-slot.s'), metadata_fields=metadata) as fixture, real_server() as origin:
        client=Session(origin,fixture)
        client.call('state',migrate_current_definitions=True)
        clobber=identity_summary();clobber['results']=[]
        for effect in clobber['effects']['registers']['locations']:
            if effect['location']['register']=='A2':effect['effect']='clobbered'
        mutate(client,'target.function_summary.add',clobber)
        base=client.ready()['revision']; before=source(client)
        assert 'Pair_second(a2)' not in before
        links=client.call('query',kind='references',source_offset=14,direction='outgoing')
        assert any(row['target_offset']==24 for row in links['items'])
        row=client.call('inspect',source_offset=18)
        entered,release=Event(),Event(); invocations=[]; real=dc.reconcile_artifact
        def gate(*args,**kwargs):
            invocations.append(1);entered.set()
            assert release.wait(30),'genuine native propagation was not released'
            return real(*args,**kwargs)
        proof={'reason':'Explicit call result preserves the nominal A2 input; no pointee or memory effect is inferred.',
               'evidence_refs':[row['locator']['row_key']]}
        result=None; refusal=None
        with measured() as work, watch_ordinary_work() as ordinary, patch.object(dc,'reconcile_artifact',gate):
            set_phase('caller_batch'); started=time.perf_counter()
            pending=client.call('interpret_batch',expected_revision=base,entries=[
                {'command_id':'target.function_summary.add','context':{'kind':'target'},
                 'parameters':identity_summary(),'evidence':proof},
                {'command_id':'comment.edit','context':row['commands']['context'],
                 'parameters':{'text':'Caller receives the explicitly preserved nominal input.'},'evidence':proof}])
            assert entered.wait(30),'normal save did not reach native caller propagation'
            try:
                set_phase('caller_foreground'); browse_started=time.perf_counter()
                foreground_row=client.call('inspect',source_offset=18 if overlap else 0)
                browse_seconds=time.perf_counter()-browse_started
                assert not release.is_set()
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
        assert len(invocations)==1,'unrelated work must not rerun the accepted-CFG job'
        assert not any(ordinary.values()),ordinary
        record_property('session',{'overlap':overlap,'foreground_browse_seconds':browse_seconds,
            'useful_overlap_seconds':released-browse_started,'post_release_durable_seconds':completion,
            'total_save_seconds':time.perf_counter()-started,'ordinary_work':ordinary,'work':work,
            'outcome':refusal.payload if refusal else result['job']})
        if overlap:
            assert refusal is not None and refusal.payload['outcome']=='conflict'
            assert refusal.payload['discarded_work']==1 and refusal.payload['retried_work']==0
            assert client.ready()['revision']==foreground['revision']
            with fresh_server() as (fresh,_):
                reopened=Session(fresh,fixture)
                assert 'Foreground observation.' in str(reopened.call('inspect',source_offset=18))
                assert 'Pair_second(a2)' not in source(reopened)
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
        record_property('scoped_diff_work',diff_work)
        with fresh_server() as (fresh,_):
            reopened=Session(fresh,fixture)
            assert 'Pair_second(a2)' in str(reopened.call('inspect',source_offset=18))
            assert 'Caller receives' in str(reopened.call('inspect',source_offset=18))
            assert 'Foreground observation.' in str(reopened.call('inspect',source_offset=0))
        # Off-path clean solve and complete source are the independent oracle.
        clean_reopen_agreement(client)
        after=source(client)
        raw,_=dc.cb.assemble_platform_source_text_with_c_backend('amiga-raw',after,project_root=ROOT)
        assert raw==fixture['raw']
        undo(client,result['actions'][0])
        assert client.ready()['revision']==foreground['revision']
        assert 'Pair_second(a2)' not in source(client)
        assert 'Foreground observation.' in source(client)
        undo(client,foreground['action'])
        assert client.ready()['revision']==base and source(client)==before
