"""Frozen file-backed source publication is distinct from revision JSON export."""
import shutil
import tempfile
from pathlib import Path

import pytest

from tests.restore_workflow.fixture import ROOT, real_server, fresh_server
from tests.restore_workflow.run import Session
from tests.restore_workflow.cases import OperationRefusal
from tests.restore_workflow.publication import rebuilt_images
from tests.test_disk_set import fixture


def test_normal_regenerate_publishes_files_consumed_by_frozen_build(tmp_path):
    from amiga_reversing.disasm.source_package import validate_source_package
    from amiga_reversing.disasm.source_package_publish import load_published_source_package

    root=Path(tempfile.mkdtemp(prefix='restore_regenerate_',dir=ROOT/'targets'));root.rmdir()
    _,root,paths,_=fixture(tmp_path,project_root=ROOT,target_name=root.name)
    try:
        with real_server() as origin:
            c=Session(origin,{'root':root,'target':root.name})
            head=c.call('state',migrate_current_definitions=True,media_paths=paths)['revision']
            package=c.call('export',revision=head)['package']
            for item in root.iterdir():
                if item.name!='.restore-current':
                    shutil.rmtree(item) if item.is_dir() else item.unlink()
            output=tmp_path/'sources'
            with fresh_server() as (new_origin,work):
                fresh=Session(new_origin,c.fixture)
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
    finally:
        shutil.rmtree(root)
