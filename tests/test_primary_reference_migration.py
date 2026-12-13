"""Explicit checked old-root migration through normal Restore, never replay."""
from unittest.mock import patch
import pytest
from amiga_reversing.tools import definition_primary_references as primary
from amiga_reversing.disasm.restoration_current import open_current
from tests.restore_workflow.fixture import ROOT,real_server,fresh_server
from tests.restore_workflow.persistent_session import fixture_case
from tests.restore_workflow.run import Session
from tests.test_restore_shared_comment_writer import edit


def owner(f,disk):
    if disk:
        from tests.test_restore_region_disk import selected
        return selected(f)[1]
    return open_current(f['root'],project_root=ROOT)


@pytest.mark.parametrize('disk',[False,True])
def test_normal_checked_primary_migration_preserves_content_and_frozen_reader(tmp_path,disk):
    with fixture_case(tmp_path,disk) as (f,route),real_server() as origin:
        c=Session(origin,f)
        # Test-only producer switch makes an authentic previous-format saved
        # checkpoint; no second product admission mode or fabricated proof.
        with patch.object(primary,'bind_root',lambda root:None):
            c.call('state',migrate_current_definitions=True,**route)
            prior=edit(c,route,6,'Authenticated old checkpoint.')
        old=owner({**f,**({'media_paths':route['media_paths']} if disk else {})},disk)
        assert old.manifest.get('record_storage') is None
        old_document=old.document();package=c.call('export',binary_assets=True)['package']
        migrated=c.call('state',migrate_current_definitions=True,expected_revision=prior['revision'],**route)
        current=owner({**f,**({'media_paths':route['media_paths']} if disk else {})},disk)
        assert current.manifest['record_storage']=={'schema':primary.SCHEMA}
        assert {k:v for k,v in current.document().items() if k!='revision'}=={k:v for k,v in old_document.items() if k!='revision'}
        assert c.call('export',binary_assets=True)['package']==package
        assert c.call('export',revision=prior['revision'],binary_assets=True)['package']==package
        with fresh_server() as (fresh,_):
            r=Session(fresh,f)
            assert r.call('state',**route)['revision']==migrated['revision']
            assert 'Authenticated old checkpoint.' in str(r.call('inspect',source_offset=6,**route))
            saved=edit(r,route,6,'After checked primary migration.')
            reset=r.call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'],**route)
            assert reset['revision']==migrated['revision']
            assert r.call('export',binary_assets=True)['package']==package
