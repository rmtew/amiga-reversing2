"""Real normal wider work retains its result across independent publication."""
import json
import pytest
from tests.restore_workflow.fixture import fixture_backend,project_fixture,real_server,SOURCE,nominal_pair_metadata
from tests.restore_workflow.run import Session
from tests.restore_workflow.cases import CASES


@pytest.mark.parametrize('case',['concurrent_unrelated','indirect_dependency_refusal'])
def test_normal_wider_parent_contract(case,record_property):
    source=SOURCE.with_name('propagating-call.s') if case=='concurrent_unrelated' else SOURCE
    metadata=nominal_pair_metadata(entry=22) if case=='concurrent_unrelated' else None
    with fixture_backend('append-first'),project_fixture(source_path=source,metadata_fields=metadata) as fixture,real_server() as origin:
        client=Session(origin,fixture);client.call('state',migrate_current_definitions=True)
        try:result=CASES[case](client)
        finally:
            # Preserve the first real failed-job reason, even when its HTTP
            # observation itself succeeds and the case asserts a boundary.
            errors=[r['result']['job'] for r in client.requests if
                isinstance(r.get('result'),dict) and isinstance(r['result'].get('job'),dict)
                and r['result']['job'].get('status')=='failed']
            record_property('normal_wider_failures',json.dumps(errors))
        record_property('normal_wider_contract',json.dumps(result))
        if case=='concurrent_unrelated':
            from tests.test_restore_binding_program import full_oracle
            full_oracle(fixture,{})
            completed=client.ready();job=completed['job']
            proof=client.call('verify',expected_revision=completed['revision'],binary_assets=True)
            assert proof['exact'];record_property('wider_changed_bytes',json.dumps(proof))
            action=job['result']['action']['action_id']
            note=next(r['result']['action']['action_id'] for r in client.requests
                if r.get('command_id')=='comment.edit' and r.get('exit_code')==0)
            restored=client.call('rollback',expected_revision=completed['revision'],action_id=action)
            assert 'Saved while native work was gated.' in str(client.call('inspect',source_offset=12))
            assert client.call('rollback',expected_revision=restored['revision'],action_id=note)['revision']==job['base_revision']


def test_opaque_refusal_preserves_a_real_foreground_save(monkeypatch,record_property):
    from threading import Event
    from amiga_reversing.tools import definition_checkpoint as dc
    from tests.restore_workflow.cases import mutate,OperationRefusal,undo
    from tests.restore_workflow.fixture import fresh_server
    entered,release=Event(),Event();native=dc.reconcile_artifact;calls=[]
    def gated(*args,**kw):
        calls.append(True);entered.set();assert release.wait(30)
        return native(*args,**kw)
    with fixture_backend('append-first'),project_fixture(source_path=SOURCE.with_name('unknown-new-root.s')) as fixture,real_server() as origin:
        first=Session(origin,fixture);second=Session(origin,fixture)
        base=first.call('state',migrate_current_definitions=True)['revision']
        before=first.call('export',revision=base,binary_assets=True)['package']
        with monkeypatch.context() as local:
            local.setattr(dc,'reconcile_artifact',gated)
            pending=mutate(first,'target.code.seed',{'hunk':0,'addr':2,'name':'unknown_root'},wait_ready=False)
            assert entered.wait(15)
            try:
                note=mutate(second,'comment.edit',{'text':'Opaque refusal must preserve this accepted note.'},offset=0)
                assert not release.is_set() and second.ready()['revision']==note['revision']
            finally:release.set()
            with pytest.raises(OperationRefusal,match='indirect control dependency'):
                first.complete(pending)
        assert len(calls)==1 and first.ready()['revision']==note['revision']
        assert first.call('export',revision=base,binary_assets=True)['package']==before
        with fresh_server() as (fresh,work):
            reopened=Session(fresh,fixture)
            assert 'Opaque refusal must preserve this accepted note.' in str(reopened.call('inspect',source_offset=0))
            assert reopened.ready()['revision']==note['revision']
            undo(reopened,note['action']);assert reopened.ready()['revision']==base
        assert not any(work.values())
        record_property('opaque_foreground_preserved',json.dumps({'native_calls':len(calls),
            'foreground_before_release':True,'refused_without_rewind':True,'frozen_base_exact':True,
            'cold_inverse_exact':True}))
