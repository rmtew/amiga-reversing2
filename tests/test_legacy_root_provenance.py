"""Old-store provenance counterexample; no migration policy is invented here.

The test fixture writes the authentic old logical-root filename and plain HEAD
encoding. The normal writer then exercises its retained old-format branch. This
is fixture construction, never a production format downgrade or migration API.
"""
import hashlib
import json
import shutil
from pathlib import Path
from unittest.mock import patch

import pytest

from amiga_reversing.tools import definition_components as cc
from amiga_reversing.tools.definition_root_selection import RootSelection,RootPin
from tests.restore_workflow.cases import OperationRefusal
from tests.restore_workflow.fixture import ROOT, real_server, fresh_server
from tests.restore_workflow.persistent_session import fixture_case
from tests.restore_workflow.run import Session
from tests.test_restore_shared_comment_writer import edit


def legacy_fixture(root):
    """Encode the admitted, authenticated roots in the previous saved format."""
    from amiga_reversing.tools.definition_project_index import OwnerIndex
    head=json.loads((root/'HEAD').read_bytes())
    archive=OwnerIndex(root,head['archive'])
    for key,pin in archive.items():
        if not key.startswith('S:'):continue
        raw=(root/'roots'/(pin['snapshot']+'.json')).read_bytes()
        assert hashlib.sha256(raw).hexdigest()==pin['snapshot']
        assert json.loads(raw)['revision']==pin['revision']
        (root/(pin['revision']+'.json')).write_bytes(raw)
    (root/'HEAD').write_text(head['current']['revision']+'\n')
    shutil.rmtree(root/'roots')


def files(root):
    # Timestamps are not commitment evidence. Include actual names and bytes,
    # including old index/owner objects and the writer's coordination file.
    return {p.relative_to(root).as_posix():p.read_bytes()
            for p in root.rglob('*') if p.is_file()}


@pytest.mark.parametrize('disk',[False,True])
def test_published_then_undone_and_aborted_old_roots_are_indistinguishable(tmp_path,disk,record_property):
    with fixture_case(tmp_path,disk) as (f,route),real_server() as origin:
        c=Session(origin,f);a=c.call('state',migrate_current_definitions=True,**route)['revision']
        root=f['root']/'.restore-current';legacy_fixture(root)
        # The ordinary retained reader, not a fixture decoder, accepts it.
        assert c.call('state',**route)['revision']==a
        original=c.call('export',revision=a,binary_assets=True)['package']
        backup=tmp_path/'old-before';shutil.copytree(root,backup)
        published=edit(c,route,6,'Historical publication with no durable commit journal.')
        b=published['revision'];assert b!=a
        package=c.call('export',revision=b,binary_assets=True)['package']
        restored=c.call('rollback',expected_revision=b,action_id=published['action']['action_id'],**route)
        assert restored['revision']==a and c.call('export',binary_assets=True)['package']==original
        committed_files=files(root)
        # Undo and detached staging both leave precisely the same valid roots.
        shutil.rmtree(root);shutil.copytree(backup,root)
        staged=[];real=cc._publish
        def interrupted(store,manifest,*,fault=None,**options):
            def fail(phase):
                if phase=='head_pending_durable' and not hasattr(store,'_publish_component_head'):
                    staged.append(manifest['revision']);raise OSError('old root durable but HEAD never published')
                if fault:fault(phase)
            return real(store,manifest,fault=fail,**options)
        from amiga_reversing.tools import definition_projects as projects
        with patch.object(cc,'_publish',interrupted),patch.object(projects,'_publish',interrupted):
            with pytest.raises(OperationRefusal,match='HEAD never published'):
                edit(c,route,6,'Historical publication with no durable commit journal.')
        assert staged==[b]
        assert files(root)==committed_files,'some durable old-store evidence distinguishes publication'
        assert c.call('state',**route)['revision']==a
        with fresh_server() as (fresh,_):
            reopened=Session(fresh,f)
            assert reopened.call('export',revision=a,binary_assets=True)['package']==original
            # This is retained old behavior, NOT permission to migrate B as
            # committed. The same exact request also exports the staged orphan.
            assert reopened.call('export',revision=b,binary_assets=True)['package']==package
        # The new committed selector refuses to invent archive membership from
        # that self-consistent collection. No migration or proof refresh occurs.
        before=files(root)
        assert not any(published['action']['action_id'].encode() in raw for raw in before.values())
        # Current HEAD itself remains useful evidence. Refusing automatic
        # archive conversion must preserve its existing held reader and exports.
        from amiga_reversing.tools.definition_revisions import RevisionStore
        old_store=RevisionStore(root)
        held_raw,_=old_store.read_root(a)
        current_pin=RootPin(a,hashlib.sha256(held_raw).hexdigest())
        with pytest.raises(ValueError,match='checked admission'):
            RootSelection(root).prepare(current_pin,[current_pin])
        assert old_store.read_root(a)==(held_raw,None)
        with pytest.raises(ValueError,match='checked admission'):
            RootSelection(root).resolve(b)
        assert files(root)==before
        record_property('legacy_provenance',{'disk':disk,'current_revision':a,'ambiguous_revision':b,
            'equal_durable_file_count':len(before),'equal_durable_bytes':sum(map(len,before.values())),
            'old_cold_historical_export':'accepts both committed and staged root',
            'new_selector':'refuses unchecked plain HEAD','migration':'blocked pending historical provenance policy',
            'normal_inverse_token_persisted':False})
