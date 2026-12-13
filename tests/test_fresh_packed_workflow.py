"""Fresh-only feasibility through the existing normal client/publisher.

This admission seam is test-only and refuses any existing HEAD. It cannot
convert an old store, change default admission or offer another command.
"""
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch
import json
import time
import pytest
from amiga_reversing.tools import definition_resources as resources
from amiga_reversing.tools import definition_primary_references as primary
from tests.restore_workflow.fixture import ROOT,real_server,fresh_server
from tests.restore_workflow.persistent_session import fixture_case
from tests.restore_workflow.run import Session
from tests.test_restore_shared_comment_writer import edit
from tests.restore_workflow.scope import measured,set_phase


@contextmanager
def fresh_packed_admission():
    from amiga_reversing.disasm import restoration_current as raw,restoration_current_disk as disk
    def wrapper(real):
        def admit(directory,*args,**kwargs):
            root=Path(directory)/'.restore-current'
            if (root/'HEAD').exists():raise ValueError('packed fixture requires fresh store; legacy migration forbidden')
            with resources.operation():
                primary.bind_root(root)
                return real(directory,*args,**kwargs)
        return admit
    with patch.object(raw,'admit',wrapper(raw.admit)),patch.object(disk,'admit',wrapper(disk.admit)):
        yield


@pytest.mark.parametrize('disk',[False,True])
def test_fresh_packed_normal_save_readback_and_non_lifo_inverse(tmp_path,disk):
    with fixture_case(tmp_path,disk) as (f,route),real_server() as origin:
        c=Session(origin,f)
        with fresh_packed_admission():base=c.call('state',migrate_current_definitions=True,**route)['revision']
        before=c.call('export',revision=base,binary_assets=True)['package']
        a=edit(c,route,6,'Packed first edit.')
        b=edit(c,route,12,'Packed independent edit.')
        c.call('rollback',expected_revision=b['revision'],action_id=a['action']['action_id'],**route)
        assert 'Packed first edit.' not in str(c.call('inspect',source_offset=6,**route))
        assert 'Packed independent edit.' in str(c.call('inspect',source_offset=12,**route))
        with fresh_server() as (new,_):
            r=Session(new,f);head=r.call('state',**route)['revision']
            last=r.call('rollback',expected_revision=head,action_id=b['action']['action_id'],**route)
            assert last['revision']==base,'physical placement changed logical inverse identity'
            assert r.call('export',revision=base,binary_assets=True)['package']==before
        assert list((f['root']/'.restore-current/record-sets').glob('*.records'))


def repack(subject):
    """Test-only repack through the SAME producer/publisher, no history policy."""
    from amiga_reversing.tools import definition_components as cc
    from amiga_reversing.tools.definition_group_index import record
    from amiga_reversing.tools.definition_revisions import RevisionStore
    with resources.operation():
        primary.bind_root(subject.store.root)
        # A different legal packing order/set; these are synthetic nonsemantic
        # bytes, charged to this explicit repack, never an ordinary edit.
        primary.put(subject.store.root,{'packing_order_control':'second sealed generation'})
        memo={}
        def transform(value):
            if isinstance(value,primary.Identity):
                key=(str(value),value.address)
                if key not in memo:
                    child=transform(primary.read(subject.store.root,value))
                    new=primary.put(subject.store.root,child)['sha256']
                    assert new==value and new.logical_size==value.logical_size
                    memo[key]=new
                return memo[key]
            if isinstance(value,primary.PageText):return primary.PageText(str(value),[transform(c) for c in value.children])
            if isinstance(value,dict):return {k:transform(v) for k,v in value.items()}
            if isinstance(value,(tuple,list)):return [transform(v) for v in value]
            return value
        candidate=transform(record(subject.record if hasattr(subject,'record') else subject.manifest))
        if not hasattr(subject,'record'):
            from amiga_reversing.tools.definition_group_index import opened
            candidate=opened(subject.store.root,candidate)
        store=RevisionStore(subject.store.root)
        with store._lock(exclusive=True):
            assert store.current_root()==subject.root_binding
            staged=cc._publish(store,candidate)
        assert staged['revision']==subject.revision
        return staged.root_pin


@pytest.mark.parametrize('disk',[False,True])
def test_fresh_two_packings_cold_logical_export_and_exact_evidence(tmp_path,disk):
    from amiga_reversing.disasm.restoration_current import open_current
    from amiga_reversing.disasm import restoration_verification as verification
    from amiga_reversing.tools.definition_root_selection import RootSelection
    from tests.test_restore_region_disk import selected
    with fixture_case(tmp_path,disk) as (f,route),real_server() as origin:
        c=Session(origin,f)
        with fresh_packed_admission():revision=c.call('state',migrate_current_definitions=True,**route)['revision']
        first,current=selected({**f,'media_paths':route['media_paths']}) if disk else (None,open_current(f['root'],project_root=ROOT))
        subject=first if disk else current;s1=subject.root_binding
        original=c.call('export',revision=revision,binary_assets=True)['package']
        proof1=c.call('verify_member' if disk else 'verify',expected_revision=revision,**route)
        s2=repack(subject);assert s1.revision==s2.revision==revision and s1.snapshot!=s2.snapshot
        # The actual packed child root bindings differ, not whitespace or a tag.
        from amiga_reversing.tools.definition_revisions import RevisionStore
        store=RevisionStore(subject.store.root)
        assert store.read_root(s1)[0]!=store.read_root(s2)[0]
        selector=RootSelection(store.root)
        assert selector.resolve(revision)==s1 and selector.resolve(s2)==s2
        if disk:
            from amiga_reversing.tools.definition_projects import ProjectDefinitions
            second=ProjectDefinitions.open(store.root,f['root'],ROOT,revision=s2)
            assert second.record['inputs']['sha256'].address.set_identity!=first.record['inputs']['sha256'].address.set_identity
        else:
            second=store.open_current(current.original,revision=s2)
            assert second.manifest['groups'].descriptor['sha256'].address.set_identity!=current.manifest['groups'].descriptor['sha256'].address.set_identity
        proof2=c.call('verify_member' if disk else 'verify',expected_revision=revision,**route)
        assert proof2['definition_root_pin']==s2.record()
        # Exercise later R2 before restart: bare R must not become current R2
        # or silently choose the more recently committed packing S2.
        later=edit(c,route,6,'Later logical state R2.')
        assert later['revision']!=revision
        with fresh_server() as (new,_):
            r=Session(new,f)
            assert r.call('export',revision=revision,binary_assets=True)['package']==original
            assert r.call('export',revision=later['revision'],binary_assets=True)['package']!=original
        # Both are separately authenticated generations; a receipt naming S1
        # is not evidence for S2 even when all logical definitions match.
        from amiga_reversing.tools.definition_root_selection import require_subject_pin
        with pytest.raises(ValueError,match='root pin'):require_subject_pin(second,proof1['definition_root_pin'])
        require_subject_pin(subject,proof1['definition_root_pin'])
        require_subject_pin(second,proof2['definition_root_pin'])
        with pytest.raises(ValueError,match='root pin'):require_subject_pin(subject,proof2['definition_root_pin'])
        # An exact S2 source reader really renders the unchanged accepted source.
        if disk:
            from amiga_reversing.disasm.restoration_current_disk import _render
            _,values,_=__import__('amiga_reversing.disasm.restoration_current_disk',fromlist=['_open'])._open(f['root'],route,ROOT)
            package2=_render(second,values)
            assert package2==original
        else:
            with second.view() as view:
                assert view.query(6,expected_revision=revision,rendered=True)
        require_subject_pin(second,s2.record())
        restored=c.call('rollback',expected_revision=later['revision'],action_id=later['action']['action_id'],**route)
        assert restored['revision']==revision
        assert c.call('export',revision=revision,binary_assets=True)['package']==original


async def live_work(origin,f,route):
    from tests.restore_workflow.persistent_session import connected,request,complete,field_batch
    requests=[];rows=[]
    async with connected(origin,normal_cli=True) as (session,startup):
        async def call(op,**params):return await request(session,requests,'restoration_'+op,{'project':f['target'],**route,**params})
        base=(await call('state'))['revision']
        await call('inspect',source_offset=6,expected_revision=base)
        for n in range(2):
            row=await call('inspect',source_offset=6,expected_revision=base)
            with measured(read_sets=True,allocation_counts=True) as work:
                set_phase('packed_ordinary')
                start=time.perf_counter()
                pending=await call('interpret_batch',expected_revision=base,entries=field_batch(row,'packed_'+str(n),comment='Atomic public note.'))
                foreground=time.perf_counter()-start
                saved,job=await complete(session,requests,f['target'],pending)
                assert saved and job['status']=='completed',json.dumps(job,sort_keys=True)
                durable=time.perf_counter()-start
                inspected=await call('inspect',source_offset=6,expected_revision=saved['revision'])
                refs=await call('query',kind='references',source_offset=6,direction='outgoing',expected_revision=saved['revision'])
                usable=time.perf_counter()-start
                assert 'Pair_packed_'+str(n) in inspected['instructions']['items'][0]['text']
            inverse=await call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'])
            assert inverse['revision']==base
            total={}
            for key,values in work.items():
                if key.startswith('__'):continue
                for name,value in values.items():
                    if type(value) in (int,float):total[name]=total.get(name,0)+value
            rows.append({'foreground_seconds':foreground,'durable_seconds':durable,'usable_seconds':usable,'work':total,'phases':work})
    return {'startup_seconds':startup,'samples':rows,'requests':len(requests)}


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('extra',[0,64])
def test_fresh_packed_total_work_comparison(tmp_path,disk,extra,record_property):
    import asyncio
    results={}
    # Same entry, fixture and observer. This feasibility screen compares the
    # unchanged plain encoding and candidate under one implementation, not a
    # claimed old-source CPU speedup or default adoption.
    for mode in ('plain','packed'):
        folder=tmp_path/mode;folder.mkdir()
        with fixture_case(folder,disk,extra_code=extra,extra_owners=extra if disk else 0) as (f,route),real_server() as origin:
            c=Session(origin,f)
            with fresh_packed_admission() if mode=='packed' else __import__('contextlib').nullcontext():
                c.call('state',migrate_current_definitions=True,**route)
            results[mode]=asyncio.run(live_work(origin,f,route))
    record_property('fresh_packed_work',json.dumps({'disk':disk,'extra':extra,'results':results},sort_keys=True))
    for name in ('object_hash_bytes','object_json_bytes_parsed','index_node_lookups','filesystem_file_syncs','filesystem_directory_syncs'):
        plain=sum(s['work'].get(name,0) for s in results['plain']['samples'])
        packed=sum(s['work'].get(name,0) for s in results['packed']['samples'])
        assert plain>0 and packed>0,('missing actual observer',name,plain,packed)
        assert packed<=plain,('candidate total-work regression',name,plain,packed)


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('failure',['before_head','missing_child'])
def test_fresh_packed_publication_failure_is_not_a_committed_root(tmp_path,disk,failure):
    from amiga_reversing.tools import definition_components as cc,definition_projects as projects
    from tests.restore_workflow.cases import OperationRefusal
    with fixture_case(tmp_path,disk) as (f,route),real_server() as origin:
        c=Session(origin,f)
        with fresh_packed_admission():base=c.call('state',migrate_current_definitions=True,**route)['revision']
        package=c.call('export',revision=base,binary_assets=True)['package']
        root=f['root']/'.restore-current';existing=set((root/'record-sets').glob('*.records'));staged=[]
        real=cc._publish
        def publish(store,manifest,*,fault=None,**options):
            def fail(phase):
                if not hasattr(store,'_publish_component_head'):
                    if phase=='root_selection_staged':staged.append(manifest['revision'])
                    if phase=='root_selection_staged' and failure=='before_head':raise OSError('fresh packing aborted before HEAD')
                    if phase=='head_pending_durable' and failure=='missing_child':
                        created=set((root/'record-sets').glob('*.records'))-existing
                        assert created,'failure control did not reach a newly written child'
                        for child in created:child.unlink()
                if fault:fault(phase)
            return real(store,manifest,fault=fail,**options)
        with patch.object(cc,'_publish',publish),patch.object(projects,'_publish',publish):
            with pytest.raises(OperationRefusal):edit(c,route,6,'Must not publish missing packed data.')
        assert staged and c.call('state',**route)['revision']==base
        with fresh_server() as (new,_):
            reopened=Session(new,f)
            assert reopened.call('export',revision=base,binary_assets=True)['package']==package
            with pytest.raises(OperationRefusal,match='never committed'):
                reopened.call('export',revision=staged[-1],binary_assets=True)
