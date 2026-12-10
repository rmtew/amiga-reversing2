"""Explicit normal-route sealed-media authority; mutable tools stay checked."""
import hashlib,json,shutil,tempfile
from pathlib import Path
import pytest

from tests.restore_workflow.fixture import ROOT,real_server,fresh_server
from tests.restore_workflow.run import Session
from tests.restore_workflow.cases import OperationRefusal
from tests.test_disk_set import fixture
from amiga_reversing.disasm.source_package import validate_source_package


def test_revision_bound_media_pin_mutation_restart_and_unpin(tmp_path):
    root=Path(tempfile.mkdtemp(prefix='restore_authority_',dir=ROOT/'targets'));root.rmdir()
    try:
        _,root,paths,_=fixture(tmp_path,project_root=ROOT,target_name=root.name)
        originals={k:Path(p).read_bytes() for k,p in paths.items()}
        with real_server() as origin:
            c=Session(origin,{'root':root,'target':root.name})
            base=c.call('state',migrate_current_definitions=True,media_paths=paths)['revision']
        with fresh_server() as (origin,stats):
            c=Session(origin,{'root':root,'target':root.name})
            before=validate_source_package(c.call('export',revision=base)['package'])
            pinned=c.call('state',input_authority='sealed_media_v1',expected_revision=base)
            assert pinned['revision']!=base,'pin request was ignored instead of changing the authoritative revision'
            assert pinned['input_authority']['kind']=='sealed_media_v1'
            # Source aliases can change after explicit pinning. The immutable
            # original revision remains the subject, and mutable rebind refuses.
            altered=bytearray(originals['custom']);altered[-1]^=1
            Path(paths['custom']).write_bytes(altered)
            row=c.call('inspect',member_id='main',source_offset=0)
            assert row['input_authority']==pinned['input_authority']
            saved=c.call('interpret',member_id='main',command_id='comment.edit',
                expected_revision=row['revision'],context=row['commands']['context'],
                parameters={'text':'Saved against explicit sealed media.'},
                evidence={'reason':'Immutable authority lifecycle.','evidence_refs':[row['locator']['row_key']]})
            assert saved['revision']!=pinned['revision']
            with pytest.raises(OperationRefusal):
                c.call('state',input_authority='mutable',expected_revision=saved['revision'])
            assert c.ready()['revision']==saved['revision']
            new=validate_source_package(c.call('export',revision=saved['revision'])['package'])
            assert set(before)==set(new) and [p for p in before if before[p]!=new[p]]==['main.s']
        with fresh_server() as (origin,_):
            c=Session(origin,{'root':root,'target':root.name})
            with pytest.raises(OperationRefusal):c.call('state')
        Path(paths['custom']).write_bytes(originals['custom'])
        with fresh_server() as (origin,stats):
            c=Session(origin,{'root':root,'target':root.name})
            reopened=c.call('state')
            assert reopened['revision']==saved['revision'] and reopened['input_authority']==pinned['input_authority']
            assert validate_source_package(c.call('export',revision=saved['revision'])['package'])==new
            unpinned=c.call('state',input_authority='mutable',expected_revision=saved['revision'])
            assert unpinned['input_authority']['kind']=='mutable'
            assert validate_source_package(c.call('export',revision=unpinned['revision'])['package'])==new
        assert not any(stats.values())
    finally:shutil.rmtree(root,ignore_errors=True)
