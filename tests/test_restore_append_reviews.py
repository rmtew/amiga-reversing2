"""One authored-fact publisher and exact-root evidence service, normal entry."""
import json
import tracemalloc
import pytest
from tests.restore_workflow.fixture import real_server,fresh_server,fixture_backend
from tests.restore_workflow.run import Session
from tests.restore_workflow.persistent_session import fixture_case
from tests.restore_workflow.review_notes import note,notes,shape_and_failure
from tests.restore_workflow.evidence_operations import behaviour_and_probe,authored_reviewed_contract
from tests.restore_workflow.scope import measured,set_phase
from tests.restore_workflow.index_budget import violations
from amiga_reversing.tools.definition_append_current import AppendCurrent
from amiga_reversing.tools.definition_append_store import AppendStore


def test_authored_native_evaluation_probe_uses_real_runner_and_exact_receipts(tmp_path,record_property,monkeypatch):
    # This does not qualify the original legacy-review migration workflow.
    from amiga_reversing.disasm import restoration_current_evidence as evidence
    code=evidence.accepted_code;allowlists=[]
    def accepted(current):
        result=code(current);allowlists.append({'rows':len(result),'covered_bytes':sum(b-a for a,b in result)})
        return result
    monkeypatch.setattr(evidence,'accepted_code',accepted)
    with fixture_backend('append-first'),real_server() as origin,measured(allocation_counts=True) as work:
        set_phase('explicit_evidence_lifecycle_including_admission')
        tracemalloc.start()
        try:
            behaviour_and_probe(Session(origin,{'root':tmp_path,'target':'unused'}),
                reviewed_setup=authored_reviewed_contract,review_authority='current_bounded_predicate_review',already_admitted=True)
            current,peak=tracemalloc.get_traced_memory()
        finally:tracemalloc.stop()
    record_property('native_evidence_lifecycle_work',json.dumps({'work':work,'allowlists':allowlists,
        'python_traced_current':current,'python_traced_peak':peak,
        'scope':'Complete test lifecycle incl admission, independent proofs and negative controls, not one-save cap or latency credit. Fetch allow-list and review identity deliberately cover all accepted instruction headers; no source payload or replay.'}))



def test_note_real_publisher_interruption_and_source_shape(tmp_path):
    with fixture_backend('append-first'),real_server() as origin:
        shape_and_failure(Session(origin,{'root':tmp_path,'target':'unused'}))


@pytest.mark.parametrize('disk,count,axis',[(False,0,'code'),(False,64,'code'),
    (True,0,'code'),(True,64,'code'),(True,64,'owners')])
def test_authored_note_selected_work_and_selective_inverse(tmp_path,monkeypatch,record_property,disk,count,axis):
    with fixture_case(tmp_path,disk,**{'extra_'+axis:count}) as (fixture,route),real_server() as origin:
        fixture={**fixture,'storage_backend':'append-first'}
        if disk:fixture.update(media_paths=route['media_paths'],admission_member_id=route['member_id'])
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True,**route)['revision']
        row=c.call('inspect',expected_revision=base,source_offset=6,**route)
        value=AppendStore.value;payloads=[]
        def selected(store,key,ref,**kw):
            if '\x1fr\x1faccepted_source_program\x1f' in key:
                payloads.append(key)
                assert int(key.rsplit(':',1)[1],16)==6,'unrelated payload read'
            return value(store,key,ref,**kw)
        with monkeypatch.context() as patch,measured(allocation_counts=True) as work:
            patch.setattr(AppendCurrent,'document',lambda *a,**k:(_ for _ in ()).throw(AssertionError('whole owner')))
            patch.setattr(AppendStore,'value',selected)
            set_phase('authored_note_save');tracemalloc.start()
            saved=c.complete(c.call('interpret',expected_revision=base,command_id='review_note.add',
                context=row['commands']['context'],parameters={'title':'Exact selected observation'},
                evidence={'reason':'One owned source anchor.','evidence_refs':[row['locator']['row_key']]},**route),**({'member_id':route['member_id']} if disk else {}))
            current,peak=tracemalloc.get_traced_memory();tracemalloc.stop()
            set_phase('authored_note_readback')
            shown=c.call('inspect',expected_revision=saved['revision'],source_offset=6,include_outgoing_references=True,**route)
            assert shown['review_notes'][0]['note_id']==saved['action']['note_id']
        errors=violations(work)
        record_property('authored_note_work',json.dumps({'disk':disk,'axis':axis,'count':count,'work':work,
            'python_traced_current':current,'python_traced_peak':peak,'source_payload_reads':payloads,'violations':errors,
            'limits':'tracemalloc is server-process Python peak, not native capacity or total allocation requests; includes test observers'}))
        assert not errors,errors
        other=note(c,12,'review_note.add',{'title':'Independent note'},member='main' if disk else None)
        undone=c.call('rollback',expected_revision=c.ready()['revision'],action_id=saved['action']['action_id'],**route)
        assert [n['title'] for n in notes(c,'main' if disk else None)]==['Independent note']
        with fresh_server() as (fresh,counts):
            peer=Session(fresh,fixture)
            assert notes(peer,'main' if disk else None)==notes(c,'main' if disk else None)
        assert not any(counts.values())
        assert c.call('rollback',expected_revision=undone['revision'],action_id=other['action']['action_id'],**route)['revision']==base


@pytest.mark.parametrize('conflict',[False,True])
def test_authored_note_prepared_claims_revalidate_on_moved_root(tmp_path,monkeypatch,conflict):
    import threading
    from concurrent.futures import ThreadPoolExecutor
    from tests.restore_workflow.cases import OperationRefusal,mutate
    with fixture_backend('append-first'),fixture_case(tmp_path,False) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);c.call('state',migrate_current_definitions=True)
        first=note(c,6,'review_note.add',{'title':'Original'})
        nid=first['action']['note_id'];entered=threading.Event();release=threading.Event();calls=[]
        publish=AppendCurrent.publish_batch
        def gate(current,batch):
            if batch.annotations and batch.annotations.get('path')=='review_notes' and not entered.is_set():
                calls.append(batch);entered.set();assert release.wait(20)
            return publish(current,batch)
        with monkeypatch.context() as patch,ThreadPoolExecutor(max_workers=2) as pool:
            patch.setattr(AppendCurrent,'publish_batch',gate)
            pending=pool.submit(note,c,6,'review_note.edit',{'note_id':nid,'title':'Prepared'})
            try:
                assert entered.wait(15)
                peer=Session(origin,fixture)
                other=note(peer,6,'review_note.edit',{'note_id':nid,'title':'Other accepted'}) if conflict else mutate(peer,'comment.edit',{'text':'Useful independent progress.'},offset=12)
                accepted=peer.ready()['revision'];assert not release.is_set()
            finally:release.set()
            if conflict:
                with pytest.raises(OperationRefusal,match='authored review preimage'):pending.result(timeout=20)
                assert c.ready()['revision']==accepted and notes(c)[0]['title']=='Other accepted'
            else:
                result=pending.result(timeout=20)
                assert notes(c)[0]['title']=='Prepared'
                c.call('rollback',expected_revision=result['revision'],action_id=result['action']['action_id'])
                assert notes(c)[0]['title']=='Original'


def test_authored_note_final_guard_refuses_changed_original_without_publication(tmp_path,monkeypatch):
    from tests.restore_workflow.cases import OperationRefusal
    from tests.restore_workflow.fixture import accepted_owner
    with fixture_backend('append-first'),fixture_case(tmp_path,False) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True)['revision']
        with accepted_owner(fixture) as current:path=current.original
        raw=path.read_bytes();commit=AppendStore.commit;cut=[]
        def damaged(store,*args,**kw):
            def gate(stage):
                if stage=='head_synced':
                    path.write_bytes(bytes([raw[0]^1])+raw[1:]);cut.append(stage)
            return commit(store,*args,**{**kw,'gate':gate})
        try:
            with monkeypatch.context() as patch:
                patch.setattr(AppendStore,'commit',damaged)
                with pytest.raises(OperationRefusal):note(c,6,'review_note.add',{'title':'Not committed'})
        finally:path.write_bytes(raw)
        assert cut==['head_synced'] and c.ready()['revision']==base and notes(c)==[]
