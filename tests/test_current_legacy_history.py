"""The history consumer gets an audit, never a second current undo log."""
import pytest

from amiga_reversing.disasm.manual_actions import manual_action_log_path
from amiga_reversing.disasm.decision_journal import decision_journal_path
from tests.restore_workflow.fixture import project_fixture, real_server, fresh_server
from tests.restore_workflow.run import Session
from tests.restore_workflow.cases import mutate, undo, source, OperationRefusal


def test_legacy_audit_normal_paging_reopen_and_authority():
    with project_fixture() as fixture, real_server() as origin:
        c = Session(origin, fixture)
        c.ready()
        first = mutate(c, 'comment.edit', {'text': 'Legacy first annotation.'}, offset=12)
        second = mutate(c, 'comment.edit', {'text': 'Legacy replacement annotation.'}, offset=12)
        old_ids = {first['action']['action_id'], second['action']['action_id']}
        head = c.call('state', migrate_current_definitions=True)['revision']
        baseline = source(c)
        for path in (manual_action_log_path(fixture['root']), decision_journal_path(fixture['root'])):
            if path.exists(): path.unlink()
        with fresh_server() as (fresh_origin, work):
            fresh = Session(fresh_origin, fixture)
            page = fresh.call('history', mode='legacy_audit', expected_revision=head, limit=1)
            with pytest.raises(OperationRefusal, match='legacy_audit'):
                fresh.call('history', expected_revision=head)
            assert page['audit_only'] is True and page['total'] == 2
            assert page['items'][0]['reviewable'] is False
            assert page['items'][0]['verification_current'] is False
            assert 'action_id' not in page['items'][0]
            next_page = fresh.call('history', mode='legacy_audit', expected_revision=head,
                                   limit=1, cursor=page['next_cursor'])
            assert {page['items'][0]['audit_action_id'], next_page['items'][0]['audit_action_id']} == old_ids
            assert next_page['audit_binding'] == page['audit_binding']
            note = mutate(fresh, 'comment.edit', {'text': 'Current independent annotation.'}, offset=12)
            new_head = fresh.ready()['revision']
            with pytest.raises(OperationRefusal, match='stale_cursor'):
                fresh.call('history', mode='legacy_audit', expected_revision=new_head,
                           limit=1, cursor=page['next_cursor'])
            kept = fresh.call('history', mode='legacy_audit', expected_revision=new_head)
            assert kept['audit_binding'] == page['audit_binding'] and kept['total'] == 2
            for action_id in old_ids:
                with pytest.raises(OperationRefusal):
                    fresh.call('rollback', expected_revision=new_head, action_id=action_id)
                with pytest.raises(OperationRefusal):
                    fresh.call('review', expected_revision=new_head, action_id=action_id,
                               decision='accept', reason='Audit is not current authority.')
            undo(fresh, note['action'])
            assert fresh.ready()['revision'] == head and source(fresh) == baseline
        assert not any(work.values()), work
