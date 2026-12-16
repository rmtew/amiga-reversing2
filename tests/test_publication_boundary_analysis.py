"""Structural diagnostics only: no new writer, authority, codec or live policy.

Two accepted JSON serializations create distinct physical snapshots using the
existing root publisher. They isolate exact-parent selection without packed
children or a storage integration. Normal source/semantic content is unchanged.
"""
import json
from unittest.mock import patch
import pytest
from amiga_reversing.tools import definition_components as cc,definition_resources as resources
from amiga_reversing.tools.definition_root_selection import RootSelection,Publication
from tests.restore_workflow.fixture import ROOT,real_server
from tests.restore_workflow.persistent_session import fixture_case
from tests.restore_workflow.run import Session
from tests.test_restore_shared_comment_writer import edit
from amiga_reversing.disasm.restoration_current import open_current


def another_snapshot(subject,indent=2):
    """Synthetic root image through the existing stager and ONE HEAD writer.

    Logical seal excludes revision; only persisted root bytes have revision.
    No root metadata/meaning changes, no manual HEAD/archive installation.
    """
    original=cc.dc.canonical
    def encoded(value):
        if (isinstance(value,dict) and value.get('schema') in cc.CURRENT_SCHEMAS
                and {'groups','header','revision'}<=value.keys()):
            return json.dumps(value,sort_keys=True,indent=indent).encode()
        return original(value)
    with subject.store._lock(exclusive=True),patch.object(cc.dc,'canonical',encoded):
        result=cc._publish(subject.store,subject.manifest)
    assert result['revision']==subject.revision
    return result.root_pin


@pytest.mark.parametrize('extra',[0,64])
def test_read_only_exact_parent_guard_has_no_new_metadata_traversal(tmp_path,extra,record_property):
    from amiga_reversing.tools import definition_project_index as index,definition_group_index as groups
    with fixture_case(tmp_path,False,extra_types=extra) as (f,_),real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True)
        with resources.operation():
            original=open_current(f['root'],project_root=ROOT)
            first=original.root_binding;second=another_snapshot(original)
            assert first!=second and first.revision==second.revision
        with resources.operation() as frame:
            selected=open_current(f['root'],project_root=ROOT)
            assert selected.root_binding==second
            selector=RootSelection(selected.store.root)
            plan=Publication(selector.head(),selector.head())
            files=len(frame.files);before=selected.revision
            auth={'metadata_hash_bytes':0,'metadata_hash_calls':0};digest=resources.content_hash
            def counted(raw,path=None,**kw):
                if path is not None and str(path).startswith(str(selected.store.root)+'/'):
                    auth['metadata_hash_bytes']+=len(raw);auth['metadata_hash_calls']+=1
                return digest(raw,path,**kw)
            def forbidden(*args,**kw):raise AssertionError('final guard reconstructed or rerouted metadata')
            # This is a read-only guard discriminator, NOT an alternate commit:
            # the existing exact HEAD and final full byte checks are retained.
            with selected.store._lock(exclusive=True),patch.object(index,'_node',forbidden), \
                 patch.object(groups.MetadataMap,'__iter__',forbidden), \
                 patch.object(cc.CurrentDefinitions,'__init__',forbidden), \
                 patch.object(cc.ScopedComponentUpdate,'_derive_changes',forbidden), \
                 patch.object(resources,'parse_object',forbidden),patch.object(cc.dc,'canonical',forbidden), \
                 patch.object(resources,'content_hash',counted):
                selector.require_current(plan)
                resources.before_publish()
            assert selected.revision==before and selected.root_binding==second
            assert selected.store.current_root()==second and len(frame.files)==files
            record_property('read_only_parent_boundary',json.dumps({'extra_types':extra,
                'new_index_lookups_under_lock':0,'new_metadata_parse_bytes_under_lock':0,
                'new_metadata_serialized_bytes_under_lock':0,'new_snapshot_constructions_under_lock':0,
                'consumed_files_reauthenticated':files,**auth,'read_only':True,
                'limits':'Original/tool/root/index bytes still reauthenticated; not a full semantic transaction or total-byte bound.'}))


@pytest.mark.parametrize('change',['root_bytes','metadata_bytes','original_bytes','same_logical_new_snapshot'])
def test_read_only_boundary_preserves_final_mutation_and_exact_head_refusal(tmp_path,change):
    with fixture_case(tmp_path,False) as (f,_),real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True)
        with resources.operation() as frame:
            selected=open_current(f['root'],project_root=ROOT)
            selector=RootSelection(selected.store.root);plan=Publication(selector.head(),selector.head())
            path=None;old=None;mode=None
            try:
                if change=='same_logical_new_snapshot':
                    newer=another_snapshot(selected)
                    assert newer.revision==selected.revision and newer!=selected.root_binding
                else:
                    if change=='root_bytes':path=selected.store.path(selected.root_binding)
                    elif change=='original_bytes':path=selected.original
                    else:
                        from pathlib import Path
                        path=next(Path(p) for p in frame.files if Path(p).parent==selected.store.root/'objects')
                    old=path.read_bytes();mode=path.stat().st_mode
                    path.chmod(0o600);path.write_bytes(bytes([old[0]^1])+old[1:])
                with selected.store._lock(exclusive=True),pytest.raises((ValueError,OSError)):
                    selector.require_current(plan)
                    resources.before_publish()
            finally:
                if path is not None:path.write_bytes(old);path.chmod(mode)


def test_normal_writer_must_keep_exact_staged_parent_after_same_logical_repack(tmp_path):
    """Intended RED: a logical selector is not an exact parent snapshot pin."""
    with fixture_case(tmp_path,False) as (f,_),real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True)
        with resources.operation():
            before=open_current(f['root'],project_root=ROOT)
            first=before.root_binding;second=another_snapshot(before)
        assert first!=second
        stage={};observed=[];bind=cc._PublicationProof.bind_stage;check=cc._PublicationProof.check_stage
        def bound(proof,update,live,manifest,objects):
            stage[id(proof)]=live.root_binding
            return bind(proof,update,live,manifest,objects)
        def checked(proof,update,live,manifest,objects):
            observed.append((stage[id(proof)],live.root_binding))
            return check(proof,update,live,manifest,objects)
        with patch.object(cc._PublicationProof,'bind_stage',bound),patch.object(cc._PublicationProof,'check_stage',checked):
            edit(c,{},6,'Exact prepared snapshot, no alternate logical lookup.')
        assert observed and observed[0][0]==second
        assert all(a==b for a,b in observed), 'locked fresh read substituted first committed physical parent for prepared current snapshot'


def test_diagnostic_observer_preserves_real_stage_guard_refusal(tmp_path):
    from types import SimpleNamespace
    from tests.restore_workflow.publication_boundary_trace import BoundaryTrace
    with resources.operation() as frame:
        base=SimpleNamespace(store=SimpleNamespace(root=tmp_path),original=tmp_path/'original',manifest={'logical':'parent'})
        update=SimpleNamespace(base=base,reconcile=None,objects=None,changes={'selected':'new'},
            expected={'absent_name':None},removed=frozenset(),inventory_ignored=None,compose=False)
        objects=cc.ObjectAccess(tmp_path);manifest={'logical':'result'}
        proof=cc._PublicationProof(frame);proof.bind_stage(update,base,manifest,objects)
        proof.check_stage(update,base,manifest,objects)
        update.expected['absent_name']='new competing definition'
        with pytest.raises(ValueError,match='prepared publication inputs changed'):
            proof.check_stage(update,base,manifest,objects)
        consumed_before=dict(frame.files)
        trace=BoundaryTrace()
        with trace.installed(),pytest.raises(ValueError,match='prepared publication inputs changed'):
            proof.check_stage(update,base,manifest,objects)
        assert trace.first_mismatch is not None
        assert trace.comparisons==[{'locked':False,'equal':False}]
        assert frame.files==consumed_before,'observer silently consumed more inputs'
