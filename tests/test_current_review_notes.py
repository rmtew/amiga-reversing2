"""Migration uses history once; portable notes do not require it on reopen."""
from amiga_reversing.disasm.binary_source import resolve_target_binary_source
from amiga_reversing.disasm.manual_actions import append_manual_actions,ManualActionKind,manual_action_log_path
from tests.restore_workflow.fixture import ROOT,project_fixture,real_server,fresh_server
from tests.restore_workflow.run import Session
from tests.restore_workflow.review_notes import notes


def test_declared_legacy_row_note_migrates_once_and_journal_can_disappear():
    with project_fixture() as f,real_server() as origin:
        source=resolve_target_binary_source(f['root'],ROOT)
        append_manual_actions(f['root'],binary_source=source,actions=[(ManualActionKind.ADD_REVIEW_NOTE,{'note':{
            'note_id':'existing-note','target_kind':'row','hunk':0,'addr':0,'end':4,'title':'Legacy observation','body':'Keep this authored text.','tracking':'needs_review'}})])
        c=Session(origin,f);c.call('state',migrate_current_definitions=True)
        value=notes(c)[0]
        assert value['note_id']=='existing-note' and value['body']=='Keep this authored text.'
        assert value['basis_kind']=='legacy_checkpoint' and value['source_shape_status']=='unavailable_original_shape'
        manual_action_log_path(f['root']).unlink()
        with fresh_server() as (other,work):
            fresh=Session(other,f);assert notes(fresh)==notes(c)
        assert not any(work.values())
