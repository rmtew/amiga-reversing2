"""Focused tests reuse the normal-entry qualification witnesses."""
import pytest
from tests.restore_workflow.fixture import project_fixture, real_server, fresh_server
from tests.restore_workflow.run import Session
from tests.restore_workflow.cases import mutate, undo, source, OperationRefusal


def test_legacy_audit_normal_paging_reopen_and_authority(tmp_path):
    from tests.restore_workflow.legacy_compatibility import legacy_audit
    with real_server() as origin:
        legacy_audit(Session(origin,{'root':tmp_path,'target':'unused'}))


def test_disk_audit_is_canonical_view_bound_and_overlay_isolated(tmp_path):
    from tests.restore_workflow.legacy_compatibility import disk_legacy_audit
    with real_server() as origin:
        disk_legacy_audit(Session(origin,{'root':tmp_path,'target':'unused'}),tmp_path)


@pytest.mark.parametrize('count', [1, 256])
def test_cold_archive_growth_is_not_an_ordinary_source_dependency(tmp_path, count):
    from unittest.mock import patch
    from amiga_reversing.disasm.restoration_current import open_current
    from amiga_reversing.tools import definition_checkpoint as dc, definition_components as components
    from tests.restore_workflow.fixture import ROOT

    with project_fixture() as fixture, real_server() as origin:
        c=Session(origin,fixture)
        c.call('state',migrate_current_definitions=True)
        current=open_current(fixture['root'],project_root=ROOT)
        doc=current.document()
        # One-time admission producer only: increasing immutable historical
        # rows, not accepted source, without running 256 legacy edit/rebuilds.
        doc['legacy_audit']['items']=[{'audit_action_id':str(i),'reviewable':False,
            'verification_current':False,'interpretation':{'reason':'Cold audit '*100}} for i in range(count)]
        current=current.store.import_current(dc.seal(doc),fixture['original'],expected_parent=current.revision)
        assert 'legacy_audit' not in current.manifest['header']
        group=current.manifest['groups']['legacy_audit']
        assert group['kind']=='value' and len(dc.canonical(group)) < 250
        archive_id=group['object']['sha256']
        original_read=components._read
        def no_audit(root,descriptor,**kwargs):
            assert descriptor['sha256']!=archive_id, 'ordinary operation read optional audit archive'
            return original_read(root,descriptor,**kwargs)
        with patch.object(components,'_read',no_audit):
            baseline=source(c)
            note=mutate(c,'comment.edit',{'text':'Fixed touched source, cold audit excluded.'},offset=12)
            undo(c,note['action'])
            assert source(c)==baseline
        archive=current.store.root/'objects'/(archive_id+'.json')
        raw=archive.read_bytes()
        archive.chmod(0o600)
        archive.write_bytes(raw[:-1]+b'!')
        with fresh_server() as (new_origin,work):
            fresh=Session(new_origin,fixture)
            with pytest.raises(OperationRefusal,match='component'):
                fresh.call('history',mode='legacy_audit',expected_revision=current.revision)
            with pytest.raises(ValueError,match='component'):
                open_current(fixture['root'],project_root=ROOT).authenticate_objects()
            # It is optional audit, not a required source-definition input.
            assert source(fresh)==baseline
        assert not any(work.values()),work


def test_accepted_migration_decision_is_historical_not_current():
    from tests.restore_workflow.evidence_operations import legacy_reviewed_contract
    with project_fixture() as fixture, real_server() as origin:
        c=Session(origin,fixture)
        legacy_reviewed_contract(c)
        head=c.call('state',migrate_current_definitions=True)['revision']
        archive=c.call('history',mode='legacy_audit',expected_revision=head)
        row=archive['items'][0]
        assert row['status_at_migration']=='accepted'
        assert row['decision_at_migration']['action']=='accept_fact'
        assert row['reviewable'] is False and row['verification_current'] is False


def test_pre_archive_saved_revision_refuses_without_recapture():
    from amiga_reversing.disasm.restoration_current import open_current
    from amiga_reversing.tools import definition_checkpoint as dc
    from tests.restore_workflow.fixture import ROOT
    with project_fixture() as fixture, real_server() as origin:
        c=Session(origin,fixture)
        c.call('state',migrate_current_definitions=True)
        current=open_current(fixture['root'],project_root=ROOT)
        doc=current.document();doc.pop('legacy_audit')
        old=current.store.import_current(dc.seal(doc),fixture['original'],expected_parent=current.revision)
        baseline=source(c)
        with fresh_server() as (fresh_origin,work):
            fresh=Session(fresh_origin,fixture)
            assert fresh.ready()['revision']==old.revision
            with pytest.raises(OperationRefusal,match='unavailable'):
                fresh.call('history',mode='legacy_audit',expected_revision=old.revision)
            assert source(fresh)==baseline
        assert not any(work.values()),work


def test_ui_audit_records_never_offer_current_review():
    import json
    import subprocess
    from tests.restore_workflow.fixture import ROOT
    script=(ROOT/'amiga_reversing/web/restoration.js').read_text()
    renderer=script[script.index('function restorationFacts('):script.index('function restorationMessage(')]
    executed=subprocess.run(['node','-'],input='''
function escapeHtml(v) { return String(v).replaceAll('<','&lt;'); }
function restorationValue(v) { return JSON.stringify(v); }
'''+renderer+'''
console.log(JSON.stringify([
 restorationFacts([{audit_action_id:'old',kind:'audit',reviewable:false}]),
 restorationFacts([{action_id:'guarded',reviewable:false}]),
 restorationFacts([{action_id:'current'}])
]));
''',text=True,capture_output=True,check=True)
    audit,guarded,current=json.loads(executed.stdout)
    assert 'data-restore-review' not in audit and 'data-restore-review' not in guarded
    assert 'data-restore-review="current"' in current
