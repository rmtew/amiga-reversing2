"""Controls for the single combined normal-route working-session scenario."""
import copy
import json

import pytest

from tests.restore_workflow.fixture import ROOT
from tests.restore_workflow.working_session import _fixture_source,assert_diff,oracle


def documents():
    def document(a,b):
        return {'policy':{'entry_comments':[]},'source_globals':{'expressions':[
            {'kind':1,'source_offset':6,'operand_index':0,'expression':a},
            *([{'kind':1,'source_offset':12,'operand_index':0,'expression':b}] if b else [])]}}
    return document('Pair_second',None),document('Pair_updated','Other_extra')


def test_missing_operand_or_extra_routine_fails_the_same_exact_diff_oracle():
    before,after=documents();expected=oracle(before,after)
    actual={'base_revision':'base','revision':'saved',**copy.deepcopy(expected)}
    assert_diff(actual,expected,'base','saved')
    missing=copy.deepcopy(actual);missing['operands'].pop()
    with pytest.raises(AssertionError,match='operands'):assert_diff(missing,expected,'base','saved')
    extra=copy.deepcopy(actual);extra['affected_routines'].append(18)
    with pytest.raises(AssertionError,match='affected_routines'):assert_diff(extra,expected,'base','saved')
    stale=copy.deepcopy(actual);stale['revision']='newer'
    with pytest.raises(AssertionError,match='pinned'):assert_diff(stale,expected,'base','saved')


def test_reference_and_comment_ownership_are_not_replaced_by_operand_counts():
    before,after=documents()
    after['policy']['entry_comments']=[{'addr':0,'comment':'Caller note.'}]
    expected=oracle(before,after)
    assert expected['affected_routines']==[0,6,12]
    assert expected['references']['removed'][0]['symbol']=='Pair_second'
    assert len(expected['references']['added'])==2
    actual={'base_revision':'base','revision':'saved',**copy.deepcopy(expected)}
    actual['references']['removed']=[]
    with pytest.raises(AssertionError,match='references'):assert_diff(actual,expected,'base','saved')


def test_v9_preserves_every_frozen_v8_case_budget_and_metric():
    old=json.loads((ROOT/'docs/contracts/restore-workflow-v8.json').read_text())
    new=json.loads((ROOT/'docs/contracts/restore-workflow-v9.json').read_text())
    assert new['required_cases'][:-1]==old['required_cases']
    assert new['required_cases'][-1]['id']=='live_working_session'
    assert new['budgets_seconds']==old['budgets_seconds']
    assert all(new['case_metrics'][key]==value for key,value in old['case_metrics'].items())


def test_generated_variants_keep_the_same_touched_entries_and_json_codec():
    for code,types in ((0,0),(64,0),(0,16)):
        text,metadata=_fixture_source(code,types)
        assert text.startswith(' SECTION code,code\n ORG $1000\n bsr.w helper\n rts\nhelper:\n move.w 2(a0),d0\n rts\n move.w 2(a1),d1\n rts\n')
        assert metadata['entry_register_seeds'][0]['entry_offset']==6
        assert metadata['seeded_code_entrypoints'][0]['addr']==12
        assert len(metadata['custom_structs'])==2+types
        assert len(metadata['seeded_code_entrypoints'])==1+code


def test_missing_completed_save_is_missing_latency_not_a_zero_budget_pass():
    from tests.restore_workflow.run import case_metrics
    contract=json.loads((ROOT/'docs/contracts/restore-workflow-v9.json').read_text())
    metrics,status=case_metrics('live_working_session',[],{
        'completed_save_max_seconds':None,'foreground_max_seconds':0.1,'diff_max_seconds':0.1},
        correctness='fail',contract=contract)
    completed=next(m for m in metrics if m['name']=='completed_save_excluding_controlled_gate')
    assert completed['status']=='missing' and completed['samples_seconds']==[]
    assert status=='not_qualified'
