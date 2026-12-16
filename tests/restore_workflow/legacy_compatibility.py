"""Existing history and file-consumer compatibility through normal Restore.

These scoped contracts do not qualify all legacy profiles or retire callers.
The main harness and focused tests share the exact executable witnesses.
"""
import contextlib
import shutil
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
from pathlib import Path

import pytest
from amiga_reversing.disasm.manual_actions import manual_action_log_path
from amiga_reversing.disasm.decision_journal import decision_journal_path
from tests.restore_workflow.fixture import ROOT, project_fixture, fresh_server
from tests.restore_workflow.cases import mutate, undo, source, OperationRefusal
from tests.restore_workflow.publication import rebuilt_images
from tests.test_disk_set import fixture

def legacy_audit(parent):
    with project_fixture() as fixture:
        c = type(parent)(parent.origin, fixture); c.requests=parent.requests
        case_phase=c.phase;c.phase='migration_legacy'
        c.ready()
        first = mutate(c, 'comment.edit', {'text': 'Legacy first annotation.'}, offset=12)
        second = mutate(c, 'comment.edit', {'text': 'Legacy replacement annotation.'}, offset=12)
        reverted=undo(c,second['action'])
        old_ids = {first['action']['action_id'], second['action']['action_id'],reverted['action']['action_id']}
        phase=c.phase;c.phase='migration_legacy'
        try:
            legacy=c.call('history',expected_revision=c.ready()['revision'])
            assert {r['action_id'] for r in legacy['items']}==old_ids
            assert next(r for r in legacy['items'] if r['action_id']==second['action']['action_id'])['active'] is False
            assert not (fixture['root']/'.restore-current/HEAD').exists()
        finally:c.phase=phase
        head = c.call('state', migrate_current_definitions=True)['revision']
        c.phase=case_phase
        baseline = source(c)
        for path in (manual_action_log_path(fixture['root']), decision_journal_path(fixture['root'])):
            if path.exists(): path.unlink()
        with fresh_server() as (fresh_origin, work):
            fresh = type(parent)(fresh_origin, fixture); fresh.requests=parent.requests
            page = fresh.call('history', mode='legacy_audit', expected_revision=head, limit=1)
            with pytest.raises(OperationRefusal, match='legacy_audit'):
                fresh.call('history', expected_revision=head)
            assert page['audit_only'] is True and page['total'] == 3
            assert 'not current accepted facts' in page['scope']
            assert page['items'][0]['reviewable'] is False
            assert page['items'][0]['verification_current'] is False
            assert 'action_id' not in page['items'][0]
            next_page = fresh.call('history', mode='legacy_audit', expected_revision=head,
                                   limit=1, cursor=page['next_cursor'])
            final_page=fresh.call('history',mode='legacy_audit',expected_revision=head,
                                  limit=1,cursor=next_page['next_cursor'])
            rows=page['items']+next_page['items']+final_page['items']
            assert {row['audit_action_id'] for row in rows} == old_ids
            inactive=next(row for row in rows if row['audit_action_id']==second['action']['action_id'])
            assert inactive['active_at_migration'] is False
            for old in legacy['items']:
                archived=next(r for r in rows if r['audit_action_id']==old['action_id'])
                assert archived['active_at_migration']==old['active']
                assert archived['status_at_migration']==old['status']
                assert archived['decision_at_migration']==old['decision']
                assert archived['interpretation']==old['interpretation']
            assert next_page['audit_binding'] == page['audit_binding']
            note = mutate(fresh, 'comment.edit', {'text': 'Current independent annotation.'}, offset=12)
            new_head = fresh.ready()['revision']
            with pytest.raises(OperationRefusal, match='stale_cursor'):
                fresh.call('history', mode='legacy_audit', expected_revision=new_head,
                           limit=1, cursor=page['next_cursor'])
            kept = fresh.call('history', mode='legacy_audit', expected_revision=new_head)
            assert kept['audit_binding'] == page['audit_binding'] and kept['total'] == 3
            for action_id in old_ids:
                with pytest.raises(OperationRefusal):
                    fresh.call('rollback', expected_revision=new_head, action_id=action_id)
                with pytest.raises(OperationRefusal):
                    fresh.call('review', expected_revision=new_head, action_id=action_id,
                               decision='accept', reason='Audit is not current authority.')
            undo(fresh, note['action'])
            assert fresh.ready()['revision'] == head and source(fresh) == baseline
        assert not any(work.values()), work


def disk_legacy_audit(parent, tmp_path):
    import shutil
    import tempfile
    from pathlib import Path
    from amiga_reversing.disasm.disk_set import DiskSet
    from amiga_reversing.disasm.disk_set_state import state_context
    from tests.test_disk_set_state import editable, request
    from tests.restore_workflow.fixture import ROOT

    root = Path(tempfile.mkdtemp(prefix='restore_audit_', dir=ROOT/'targets')); root.rmdir()
    _, root, paths, _ = editable(tmp_path,None,project_root=ROOT,target_name=root.name)
    try:
        with contextlib.nullcontext(parent.origin) as origin:
            c = type(parent)(origin, {'root':root,'target':root.name}); c.requests=parent.requests
            case_phase=c.phase;c.phase='migration_legacy'
            c.call('state', media_paths=paths)
            def legacy_note(member,offset,text):
                row=c.call('inspect',member_id=member,media_paths=paths,source_offset=offset)
                return c.call('interpret',member_id=member,media_paths=paths,**request(row,text))
            a = legacy_note('main',0,'Legacy Main start.')
            b = legacy_note('return_view',0,'Legacy linked return.')
            o = legacy_note('overlay',0,'Independent legacy overlay.')
            old = DiskSet.load(root, project_root=ROOT)
            phase=c.phase;c.phase='migration_legacy'
            try:
                revision=o['revision']
                legacy_main=c.call('history',member_id='main',media_paths=paths,expected_revision=revision)
                legacy_linked=c.call('history',member_id='return_view',media_paths=paths,expected_revision=revision)
                legacy_overlay=c.call('history',member_id='overlay',media_paths=paths,expected_revision=revision)
                assert legacy_main['items']==legacy_linked['items']
                assert {r['action_id'] for r in legacy_main['items']}=={
                    a['actions'][0]['action_id'],b['actions'][0]['action_id']}
                assert [r['action_id'] for r in legacy_overlay['items']]==[o['actions'][0]['action_id']]
                with state_context(old,'main'):journal_before=manual_action_log_path(root).read_bytes()
                refreshed=c.call('regenerate',member_id='main',media_paths=paths,expected_revision=revision)
                assert refreshed['verification']['member_sources_exact'] is True
                assert refreshed['verification']['media_exact'] is True
                assert refreshed['verification']['all_placement_coverage'] is True
                regenerated=DiskSet.load(root,project_root=ROOT)
                from amiga_reversing.disasm.source_package import validate_source_package
                for relative,data in validate_source_package(regenerated.package).items():
                    assert (root/relative).read_bytes()==data
                with state_context(regenerated,'main'):
                    assert manual_action_log_path(root).read_bytes()==journal_before
                assert not (root/'.restore-current/HEAD').exists()
            finally:c.phase=phase
            head = c.call('state', migrate_current_definitions=True, media_paths=paths)['revision']
            c.phase=case_phase
            before = c.call('export', revision=head)['package']
            for owner in ('main','overlay'):
                with state_context(old,owner):
                    for path in (manual_action_log_path(root),decision_journal_path(root)):
                        if path.exists(): path.unlink()
            with fresh_server() as (fresh_origin, work):
                fresh = type(parent)(fresh_origin,c.fixture); fresh.requests=parent.requests
                args = dict(mode='legacy_audit',expected_revision=head,media_paths=paths,limit=1)
                main = fresh.call('history',member_id='main',**args)
                linked = fresh.call('history',member_id='return_view',**args)
                overlay = fresh.call('history',member_id='overlay',**args)
                assert main['canonical_owner'] == linked['canonical_owner'] == 'main'
                assert main['audit_binding'] == linked['audit_binding'] != overlay['audit_binding']
                assert main['total'] == linked['total'] == 2 and overlay['total'] == 1
                assert overlay['items'][0]['audit_action_id'] == o['actions'][0]['action_id']
                page2 = fresh.call('history',member_id='main',cursor=main['next_cursor'],**args)
                assert {main['items'][0]['audit_action_id'],page2['items'][0]['audit_action_id']} == {
                    a['actions'][0]['action_id'],b['actions'][0]['action_id']}
                for member in ('overlay','return_view'):
                    with pytest.raises(OperationRefusal,match='stale_cursor'):
                        fresh.call('history',member_id=member,cursor=main['next_cursor'],**args)
                with pytest.raises(OperationRefusal):
                    fresh.call('history',member_id='missing',**args)
                assert fresh.call('export',revision=head)['package'] == before
                assert fresh.call('state')['revision'] == head
            assert not any(work.values()),work
    finally:
        shutil.rmtree(root)


def frozen_regenerate(parent, tmp_path):
    from amiga_reversing.disasm.source_package import validate_source_package
    from amiga_reversing.disasm.source_package_publish import load_published_source_package
    from amiga_reversing.disasm.target_metadata import TargetMetadata, target_metadata_json_payload

    root=Path(tempfile.mkdtemp(prefix='restore_regenerate_',dir=ROOT/'targets'));root.rmdir()
    _,root,paths,_=fixture(tmp_path,project_root=ROOT,target_name=root.name,
        main_data=bytes.fromhex('70074e75')+b'A'*512,
        main_text=' SECTION code,code\n ORG $1000\n moveq #7,d0\n rts\n dcb.b 512,$41\n',
        main_metadata={**target_metadata_json_payload(TargetMetadata(target_type='raw_binary',entry_register_seeds=())),
            'seeded_entities':[dict(type='data',hunk=0,addr=4,end=516,unit='byte',subtype='opaque_data',
                name='StoredOpaquePayload',seed_origin='manual_analysis',review_status='seeded',
                citation='Explicit public opaque asset extent; no invented consumer.') ]})
    try:
        with contextlib.nullcontext(parent.origin) as origin:
            c=type(parent)(origin,{'root':root,'target':root.name});c.requests=parent.requests
            head=c.call('state',migrate_current_definitions=True,media_paths=paths)['revision']
            package=c.call('export',revision=head)['package']
            assert any(r['kind']=='asset' for r in package['manifest']['files']), 'fixture must exercise actual INCBIN companions'
            for item in root.iterdir():
                if item.name!='.restore-current':
                    shutil.rmtree(item) if item.is_dir() else item.unlink()
            output=tmp_path/'sources'
            with fresh_server() as (new_origin,work):
                fresh=type(parent)(new_origin,c.fixture);fresh.requests=parent.requests
                result=fresh.call('regenerate',member_id='main',expected_revision=head,output=str(output))
                assert result['subject_revision']==head and result['non_verification'] is True
                assert result['source_package_sha256']==package['sha256']
                disk_package=load_published_source_package(output)
                assert validate_source_package(disk_package)==validate_source_package(package)
                assert {p.relative_to(output).as_posix() for p in output.rglob('*') if p.is_file()} == {
                    *validate_source_package(package), 'source-package-manifest.json', 'restore-source-publication.json'}
                proof=fresh.call('build',expected_revision=head,source_directory=str(output),output=str(tmp_path/'build'))
                assert proof['source_publication']['subject_revision']==head
                rebuilt_images(tmp_path/'build',paths,proof)
                for args in ({'output':str(output)}, {'output':str(root/'bad')},
                             {'expected_revision':'0'*64,'output':str(tmp_path/'stale')},
                             {'member_id':'missing','output':str(tmp_path/'wrong')}):
                    with pytest.raises(OperationRefusal):
                        fresh.call('regenerate',**{'member_id':'main','expected_revision':head,**args})
                (output/'main.s').write_text('; changed without changing definitions\n')
                with pytest.raises(OperationRefusal):
                    fresh.call('build',expected_revision=head,source_directory=str(output),output=str(tmp_path/'bad-build'))
                assert not (tmp_path/'bad-build').exists()
                assert fresh.ready()['revision']==head
            assert not any(work.values()),work

            from amiga_reversing.disasm import restoration_source_publication as publication
            from tests.restore_workflow.atomic_reviews import disk_note
            publish=publication.publish_source_package
            def interrupted(*args,**kwargs):
                publish(*args,**kwargs)
                raise InterruptedError('publication interrupted after staged files')
            with patch.object(publication,'publish_source_package',interrupted):
                with pytest.raises(OperationRefusal,match='interrupted'):
                    c.call('regenerate',member_id='main',expected_revision=head,output=str(tmp_path/'interrupted'))
            assert not (tmp_path/'interrupted').exists()
            assert not list(tmp_path.glob('.restore-source-pending-*'))

            entered=threading.Event();release=threading.Event()
            def gated(*args,**kwargs):
                result=publish(*args,**kwargs);entered.set()
                if not release.wait(30): raise AssertionError('publication watchdog')
                return result
            with patch.object(publication,'publish_source_package',gated),ThreadPoolExecutor(max_workers=2) as pool:
                pending=pool.submit(c.call,'regenerate',member_id='return_view',expected_revision=head,
                    output=str(tmp_path/'overlap'))
                try:
                    assert entered.wait(30)
                    assert not (tmp_path/'overlap').exists()
                    edit=pool.submit(disk_note,c,'main',0,'Independent live source revision.').result(timeout=30)
                    changed=c.ready()['revision']
                    assert changed!=head and not release.is_set()
                finally:release.set()
                old=pending.result(timeout=30)
            assert old['subject_revision']==head
            assert load_published_source_package(tmp_path/'overlap')['sha256']==package['sha256']
            assert c.ready()['revision']==changed
            assert c.call('inspect',member_id='main',source_offset=0)['comment']=='Independent live source revision.'
            with pytest.raises(OperationRefusal,match='stale or wrong-owner'):
                c.call('build',expected_revision=changed,source_directory=str(tmp_path/'overlap'),output=str(tmp_path/'new-build'))
            assert not (tmp_path/'new-build').exists()
    finally:
        shutil.rmtree(root)


def legacy_publication_consumers(parent):
    legacy_audit(parent)
    with tempfile.TemporaryDirectory() as folder:
        disk_legacy_audit(parent,Path(folder))
    with tempfile.TemporaryDirectory() as folder:
        frozen_regenerate(parent,Path(folder))
    migration_default_isolation(parent)
    return dict(readonly_legacy_audit=True,canonical_and_overlay_isolation=True,
        legacy_raw_history_caller=True,legacy_disk_history_caller=True,legacy_file_regenerate_caller=True,
        migration_default_isolation=True,
        paging_and_stale_cursor=True,fresh_no_journal=True,not_current_review_or_undo=True,
        frozen_file_publication=True,actual_source_asset_consumption=True,
        independent_rebuild=True,interruption_no_partial_directory=True,
        concurrent_foreground_save=True,old_directory_cannot_certify_new_revision=True,
        scope='Frozen migration audit and explicit fresh-directory disk source publication only. '
              'No current edit log or replacement credit for in-place legacy regeneration or broader profiles.')


def migration_default_isolation(parent):
    """Exercise opt-in migration on disposable owners, not a default switch."""
    with project_fixture() as first, project_fixture() as second:
        a=type(parent)(parent.origin,first);a.requests=parent.requests
        b=type(parent)(parent.origin,second);b.requests=parent.requests
        phase=b.phase;b.phase='migration_legacy'
        try:
            before=b.ready()
            assert before.get('authority')!='current_definitions_review_v1'
            assert not (first['root']/'.restore-current/HEAD').exists()
            assert not (second['root']/'.restore-current/HEAD').exists()
            head=a.call('state',migrate_current_definitions=True)['revision']
            assert a.ready()['authority']=='current_definitions_review_v1'
            after=b.ready()
            assert after['revision']==before['revision']
            assert after.get('authority')!='current_definitions_review_v1'
            assert not (second['root']/'.restore-current/HEAD').exists()
        finally:b.phase=phase
        with fresh_server() as (origin,work):
            fresh=type(parent)(origin,first);fresh.requests=parent.requests
            assert fresh.ready()['revision']==head
            fresh.call('inspect',source_offset=12)
            with pytest.raises(OperationRefusal,match='already admitted'):
                fresh.call('state',migrate_current_definitions=True)
            assert fresh.ready()['revision']==head
        assert not any(work.values()),work
