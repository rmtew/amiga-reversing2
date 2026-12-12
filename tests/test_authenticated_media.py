"""Real kernel invalidation controls; no metadata-only freshness admission."""
import os
import struct
from pathlib import Path

import pytest

from amiga_reversing.disasm import authenticated_media as auth
from amiga_reversing.disasm.disk_set import DiskSet
from tests.test_disk_set import fixture


def test_reuse_recovers_once_and_ignores_unrelated_directory_writes(tmp_path, monkeypatch):
    project,target,paths,_=fixture(tmp_path)
    plan=DiskSet.load(target,project_root=project)
    original=plan.recover;calls=[]
    monkeypatch.setattr(plan,'recover',lambda p:(calls.append(True) or original(p)))
    proof=auth.recover(plan,paths)
    (tmp_path/'unrelated').write_bytes(b'not media')
    assert auth.recover(plan,paths) is proof
    assert proof.check()['main']==bytes.fromhex('70074e75')
    assert len(calls)==1
    with pytest.raises(TypeError):proof.values['main']=b'wrong'
    auth.close()


@pytest.mark.parametrize('mutation',['write','replace','unlink','metadata'])
def test_original_change_refuses_held_writer_proof_even_when_mtime_restored(tmp_path,mutation):
    project,target,paths,_=fixture(tmp_path)
    plan=DiskSet.load(target,project_root=project);proof=auth.recover(plan,paths)
    path=Path(paths['custom']);raw=path.read_bytes();before=path.stat()
    if mutation=='write':path.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
    elif mutation=='replace':
        other=tmp_path/'new';other.write_bytes(raw);os.replace(other,path)
    elif mutation=='unlink':path.unlink()
    else:path.chmod(0o400)
    if path.exists():os.utime(path,ns=(before.st_atime_ns,before.st_mtime_ns))
    with pytest.raises(ValueError,match='media identity'):
        proof.check()
    assert proof.invalid
    auth.close()


def test_overflow_and_closed_watch_refuse(tmp_path):
    project,target,paths,_=fixture(tmp_path)
    plan=DiskSet.load(target,project_root=project)
    proof=auth.recover(plan,paths)
    proof._events(struct.pack('iIII',-1,auth._OVERFLOW,0,0))
    with pytest.raises(ValueError,match='watch lost'):proof.check()
    auth.close()
    proof=auth.recover(plan,paths);proof.close()
    with pytest.raises(ValueError,match='watch lost'):proof.check()
    auth.close()


def test_restoration_requires_full_authentication_and_wrong_media_refuses(tmp_path):
    project,target,paths,_=fixture(tmp_path)
    plan=DiskSet.load(target,project_root=project);proof=auth.recover(plan,paths)
    path=Path(paths['custom']);raw=path.read_bytes()
    path.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
    with pytest.raises(ValueError,match='media identity'):auth.recover(plan,paths)
    path.write_bytes(raw)
    renewed=auth.recover(plan,paths)
    assert renewed is not proof and renewed.check()==proof.values
    bad=dict(paths);bad['dos']=paths['custom']
    with pytest.raises(ValueError,match='media identity'):auth.recover(plan,bad)
    auth.close()


def test_mutation_during_recovery_refuses_even_if_original_content_restored(tmp_path,monkeypatch):
    project,target,paths,_=fixture(tmp_path)
    plan=DiskSet.load(target,project_root=project);original=plan.recover
    def race(bindings):
        result=original(bindings)
        path=Path(paths['custom']);raw=path.read_bytes();path.write_bytes(raw)
        return result
    monkeypatch.setattr(plan,'recover',race)
    with pytest.raises(ValueError,match='fresh authentication'):auth.recover(plan,paths)
    auth.close()


def test_unknown_watch_and_truncated_events_refuse(tmp_path):
    project,target,paths,_=fixture(tmp_path)
    plan=DiskSet.load(target,project_root=project)
    for event in (struct.pack('iIII',123456,auth._MODIFY,0,0),b'bad'):
        proof=auth.recover(plan,paths);proof._events(event)
        with pytest.raises(ValueError,match='watch lost'):proof.check()
        auth.close()


def test_unavailable_watch_uses_portable_full_proof_not_unsafe_reuse(tmp_path,monkeypatch):
    auth.close()
    project,target,paths,_=fixture(tmp_path)
    plan=DiskSet.load(target,project_root=project)
    def unavailable(*args):raise auth.WatchUnavailable('unsupported platform')
    monkeypatch.setattr(auth,'MediaProof',unavailable)
    original=plan.recover;calls=[]
    monkeypatch.setattr(plan,'recover',lambda p:(calls.append(True) or original(p)))
    proof=auth.recover(plan,paths)
    assert isinstance(proof,auth.PortableProof) and len(calls)==1
    assert auth.recover(plan,paths) is proof and len(calls)==2
    path=Path(paths['custom']);raw=path.read_bytes()
    path.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
    with pytest.raises(ValueError,match='media identity'):proof.check()
    auth.close()


@pytest.mark.parametrize('portable',[False,True])
@pytest.mark.parametrize('mutation',['write','mmap'])
def test_normal_cli_change_during_edit_refuses_without_moving_head(tmp_path,monkeypatch,portable,mutation):
    import shutil
    import tempfile
    import mmap

    from amiga_reversing.tools.definition_components import CurrentDefinitions
    from tests.restore_workflow.cases import OperationRefusal
    from tests.restore_workflow.fixture import ROOT, real_server
    from tests.restore_workflow.run import Session
    auth.close()
    if portable:
        def unavailable(*args):raise auth.WatchUnavailable('unsupported platform')
        monkeypatch.setattr(auth,'MediaProof',unavailable)
    directory=Path(tempfile.mkdtemp(prefix='restore_media_guard_',dir=ROOT/'targets'));directory.rmdir()
    try:
        _,_,paths,_=fixture(tmp_path,project_root=ROOT,target_name=directory.name)
        mapped_file=Path(paths['custom']).open('r+b')
        mapped=mmap.mmap(mapped_file.fileno(),0)
        mapped[-1]=mapped[-1]
        with real_server() as origin:
            session=Session(origin,{'root':directory,'target':directory.name})
            base=session.call('state',migrate_current_definitions=True,media_paths=paths)
            def edit(text):
                row=session.call('inspect',member_id='main',source_offset=0)
                return session.call('interpret',member_id='main',expected_revision=row['revision'],
                    command_id='comment.edit',context=row['commands']['context'],parameters={'text':text},
                    evidence={'reason':'Original input guard.','evidence_refs':[row['locator']['row_key']]})
            changed=edit('Accepted unchanged original.')
            assert changed['revision']!=base['revision']
            original=CurrentDefinitions.replace_comment
            path=Path(paths['custom']);raw=path.read_bytes()
            def race(current,**kwargs):
                if mutation=='mmap':mapped[-1]^=1
                else:path.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
                return original(current,**kwargs)
            monkeypatch.setattr(CurrentDefinitions,'replace_comment',race)
            with pytest.raises(OperationRefusal,match='media identity'):
                edit('Must refuse changed original.')
            assert (directory/'.restore-current/HEAD').read_text().strip()==changed['revision']
            path.write_bytes(raw)
            assert 'Accepted unchanged original.' in str(session.call('inspect',member_id='main',source_offset=0))
    finally:
        if 'mapped' in locals():mapped.close()
        if 'mapped_file' in locals():mapped_file.close()
        auth.close();shutil.rmtree(directory)


def test_supported_canonical_symlink_binding_uses_portable_authentication(tmp_path):
    auth.close()
    project,target,paths,_=fixture(tmp_path)
    link=tmp_path/'original-link.adf';link.symlink_to(paths['dos'])
    indirect={**paths,'dos':str(link)}
    plan=DiskSet.load(target,project_root=project)
    proof=auth.recover(plan,indirect)
    assert isinstance(proof,auth.PortableProof)
    assert proof.check()['main']==bytes.fromhex('70074e75')
    auth.close()


def test_unqualified_filesystem_uses_full_authentication(tmp_path, monkeypatch):
    from amiga_reversing.disasm import authenticated_files
    auth.close()
    project, target, paths, _ = fixture(tmp_path)
    plan = DiskSet.load(target, project_root=project)
    monkeypatch.setattr(authenticated_files, '_supports_local_events', lambda path: False)
    original = plan.recover
    calls = []
    monkeypatch.setattr(plan, 'recover', lambda bindings: (calls.append(1) or original(bindings)))
    proof = auth.recover(plan, paths)
    assert isinstance(proof, auth.PortableProof) and len(calls) == 1
    proof.check()
    assert len(calls) == 2
    image = Path(paths['custom'])
    data = image.read_bytes()
    image.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
    with pytest.raises(ValueError, match='media identity'):
        proof.check()
    auth.close()


def test_writable_mapping_change_cannot_reuse_authenticated_media(tmp_path):
    import mmap

    auth.close()
    project, target, paths, _ = fixture(tmp_path)
    plan = DiskSet.load(target, project_root=project)
    path = Path(paths['custom'])
    with path.open('r+b') as file, mmap.mmap(file.fileno(), 0) as mapping:
        # Establish an already-dirty page before authentication. A later write
        # need not issue inotify events or change inode timestamps.
        mapping[-1] = mapping[-1]
        proof = auth.recover(plan, paths)
        before = path.stat()
        mapping[-1] ^= 1
        after = path.stat()
        assert path.read_bytes()[-1] == mapping[-1]
        with pytest.raises(ValueError, match='media identity'):
            proof.check()
        assert proof.invalid
        # Timestamp equality is observation, never this test's admission rule.
        print({'mtime_changed': before.st_mtime_ns != after.st_mtime_ns,
               'ctime_changed': before.st_ctime_ns != after.st_ctime_ns})
    auth.close()
