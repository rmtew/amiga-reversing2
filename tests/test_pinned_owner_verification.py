"""Exact accepted-owner copies release the live lock, never promote a draft."""
import json
import shutil
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import pytest

from amiga_reversing.disasm import server, restoration
from amiga_reversing.disasm.disk_set import DiskSet
from amiga_reversing.disasm.listing_projection import ListingProjectionService
from amiga_reversing.tools import reconstruction_snapshot as capture
from tests.test_disk_set_state import editable, request
from tests.test_scoped_scalar_arrays import snapshot


@pytest.fixture
def case(tmp_path,monkeypatch):
    project,target,media,full=editable(tmp_path,monkeypatch)
    monkeypatch.setattr(capture.subprocess,'check_output',lambda *a,**k:'a'*40)
    for relative in ['recipes/launch-targets/framework-source-manifest.json',
                     'amiga_reversing/disasm/progress_scorecard.py','amiga_reversing/disasm/source_inventory.py']:
        dest=project/relative;dest.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(Path(capture.__file__).parents[2]/relative,dest)
    service=ListingProjectionService();monkeypatch.setattr(server,'_LISTING_PROJECTION_SERVICE',service)
    monkeypatch.setattr(server,'get_project',lambda _:SimpleNamespace(target_dir=str(target)))
    owner=DiskSet.load(target,project_root=project);member=tmp_path/'member.bin'
    member.write_bytes(owner.recover(media)[0]['main'])
    def inspect():
        return server.route_request('POST',f'/api/projects/{target.name}/restoration',{},dict(
            operation='inspect',member_id='main',input_mode='member',member_paths={'main':str(member)},
            source_offset=0,expected_revision=owner.revision))['data']
    # Real HTTP-route lease, resident artifact and exact member authentication.
    inspect()
    body=dict(operation='verify',member_id='main',input_mode='media',media_paths={k:str(v)for k,v in media.items()},
              expected_revision=owner.revision,expected_source_package_sha256=owner.package['sha256'],
              output=str(tmp_path/'proof'))
    try:yield project,target,body,inspect,full
    finally:service.reset()


def test_exact_owner_gate_allows_resident_query_and_does_not_install_stock_receipt(case,tmp_path,monkeypatch):
    project,target,body,inspect,_=case;before=snapshot(target)
    entered,release=threading.Event(),threading.Event();original=capture.capture_verification
    def pause(root,*args,**kwargs):
        assert Path(root)!=target and DiskSet.load(root,project_root=project).revision==body['expected_revision']
        entered.set();assert release.wait(15)
        return original(root,*args,**kwargs)
    monkeypatch.setattr(capture,'capture_verification',pause)
    with ThreadPoolExecutor(max_workers=2)as pool:
        worker=pool.submit(capture.capture_pinned_verification,target,body,tmp_path/'facts',project_root=project)
        if not entered.wait(2): worker.result(timeout=2)
        assert entered.is_set()
        try:
            queried=pool.submit(inspect).result(timeout=5)
            assert queried['revision']==body['expected_revision']
            assert snapshot(target)==before
        finally:release.set()
        result,bundle=worker.result(timeout=30)
    assert result['verification']['exact'] and result['coverage']['complete']
    assert result['pinned_owner_verification']['current_subject_checked']
    assert not result['pinned_owner_verification']['stock_receipt_installed']
    assert json.loads(bundle.read_text())['accepted']
    assert snapshot(target)==before


@pytest.mark.parametrize('change',['revision','package','member'])
def test_wrong_current_subject_refuses_before_copy_or_media_gate(case,tmp_path,monkeypatch,change):
    project,target,body,_,_=case
    body[{'revision':'expected_revision','package':'expected_source_package_sha256','member':'member_id'}[change]]='wrong'
    monkeypatch.setattr(capture,'capture_verification',lambda *a,**k:pytest.fail('gate must not run'))
    with pytest.raises(ValueError,match='stale pinned owner'):
        capture.capture_pinned_verification(target,body,tmp_path/'facts',project_root=project)
    assert not(tmp_path/'facts-owner').exists()


@pytest.mark.parametrize('change',['live_revision','live_source','backend','commit'])
def test_stale_live_subject_cannot_accept_completed_private_gate(case,tmp_path,monkeypatch,change):
    project,target,body,inspect,full=case;original=capture.capture_verification
    def change_after_copy(root,*args,**kwargs):
        result=original(root,*args,**kwargs)
        if change=='live_revision':
            full('interpret',**request(inspect(),text='Normal intervening accepted annotation.'))
        elif change=='live_source':
            with (target/'main.s').open('ab')as out:out.write(b'\n; changed listing\n')
        elif change=='backend':
            monkeypatch.setattr(capture,'native_backend_identity',lambda *_:{'sha256':'changed'})
        else:
            monkeypatch.setattr(capture.subprocess,'check_output',lambda *a,**k:'changed-commit')
        return result
    monkeypatch.setattr(capture,'capture_verification',change_after_copy)
    with pytest.raises(ValueError):
        capture.capture_pinned_verification(target,body,tmp_path/'facts',project_root=project)
    bundle=json.load(open(tmp_path/'facts/bundle.json'))
    assert bundle['accepted']is False and bundle['pinned_owner_failure']
    status=json.load(open(tmp_path/'facts/status.json'));assert status['snapshot_verification_complete']
    assert status['current_subject_accepted']is False
