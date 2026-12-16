"""Indexed owner metadata: normal publication and explicit old-input limits."""

import copy

import pytest

from amiga_reversing.tools import (
    definition_checkpoint as dc,
    definition_components as cc,
)
from amiga_reversing.tools.definition_project_index import OwnerIndex
from tests.restore_workflow.fixture import ROOT, real_server, fresh_server
from tests.restore_workflow.persistent_session import fixture_case
from tests.restore_workflow.run import Session
from tests.restore_workflow.cases import OperationRefusal
from tests.test_restore_shared_comment_writer import edit, request


def owner(f, disk, route):
    from amiga_reversing.disasm import (
        restoration_current as raw,
        restoration_current_disk as disks,
    )

    if not disk:
        return raw.open_current(f["root"], project_root=ROOT), None
    project, values, _ = disks._open(f["root"], route, ROOT)
    return project.open_owner(
        "main", project.plan._member_source("main", values).path
    ), project


@pytest.mark.parametrize(
    "keys",
    [
        [],
        [""],
        ["a", "ab", "ac", "b", "c"],
        ["\0", "a\0", "é", "雪", "🌍"],
        [f"00000000:{n:08x}" for n in range(0, 1024, 7)],
    ],
)
def test_shared_index_floor_matches_order_and_bounds(tmp_path, keys):
    values = {key: {"ordinal": n} for n, key in enumerate(keys)}
    index = OwnerIndex.create(tmp_path, values)
    for key in ["", "\0", "a", "a\0", "aa", "ab", "ad", "z", "é", "雪", "🌍", "🌎"] + [
        f"00000000:{n:08x}" for n in range(0, 1030, 3)
    ]:
        preceding = [k for k in keys if k <= key]
        expected = max(preceding) if preceding else None
        assert index.floor(key) == (
            (expected, values[expected]) if expected is not None else None
        )


@pytest.mark.parametrize("disk", [False, True])
@pytest.mark.parametrize("kind", ["group", "chunks"])
@pytest.mark.parametrize("during_commit", [False, True])
def test_normal_save_refuses_corrupt_referenced_metadata(
    tmp_path, disk, kind, during_commit
):
    from unittest.mock import patch

    with fixture_case(tmp_path, disk) as (f, route), real_server() as origin:
        c = Session(origin, f)
        c.call("state", migrate_current_definitions=True, **route)
        edit(c, route, 6, "Existing boundary.")
        body = request(c, route, 6, "Must not publish.")
        current, project = owner(f, disk, route)
        base = c.call("state", **route)["revision"]
        descriptor = (
            current.manifest["groups"].index["source_selections"]
            if kind == "group"
            else current.manifest["groups"]["source_selections"]["chunks"].descriptor
        )
        path = current.store.root / "objects" / (descriptor["sha256"] + ".json")
        original = path.read_bytes()

        def corrupt():
            path.chmod(0o600)
            path.write_bytes(b"{}")

        real = cc.ScopedComponentUpdate.commit

        def commit(prepared):
            corrupt()
            return real(prepared)

        try:
            if not during_commit:
                corrupt()
            with patch.object(
                cc.ScopedComponentUpdate, "commit", commit if during_commit else real
            ):
                with pytest.raises(
                    OperationRefusal, match="identity|component|changed"
                ):
                    c.call("interpret", **body)
            assert current.store.resolve_head() == current.revision
        finally:
            path.write_bytes(original)
            path.chmod(0o400)
        assert c.call("state", **route)["revision"] == base
        with fresh_server() as (fresh, _):
            r = Session(fresh, f)
            assert "Existing boundary." in str(
                r.call("inspect", source_offset=6, **route)
            )
            assert "Must not publish." not in str(
                r.call("inspect", source_offset=6, **route)
            )


def legacy_root(current):
    # A full old manifest fixture, not an old writer. Payload component bytes
    # are unchanged; this creates the exact former read-only encoding.
    old = copy.deepcopy(current.manifest)
    old["schema"] = cc.LEGACY_SCHEMA
    old = dc.seal(old)
    path = current.store.path(old["revision"])
    encoded = dc.canonical(old)
    if path.exists():
        assert path.read_bytes() == encoded, "historical fixture identity collision"
    else:
        path.write_bytes(encoded)
        path.chmod(0o400)
    return old


@pytest.mark.parametrize("disk", [False, True])
def test_normal_old_inline_owner_read_migrate_save_inverse(tmp_path, disk):
    with fixture_case(tmp_path, disk) as (f, route), real_server() as origin:
        c = Session(origin, f)
        c.call("state", migrate_current_definitions=True, **route)
        edit(c, route, 6, "Old source remains readable.")
        package = c.call("export", binary_assets=True)["package"]
        current, project = owner(f, disk, route)
        old = legacy_root(current)
        if not disk:
            (current.store.root / "HEAD").write_text(old["revision"] + "\n")
        else:
            from amiga_reversing.disasm import restoration_current_disk as disks

            project, values, _ = disks._open(f["root"], route, ROOT)
            original_owners = dict(project.manifest["owners"])
            owners = project.manifest["owners"]
            for name in original_owners:
                source = project.plan._member_source(name, values)
                archived = legacy_root(project.open_owner(name, source.path))
                owners = owners.with_value(name, archived["revision"])
            with project.store._lock(exclusive=True):
                cc._publish(
                    project.store, {**project.record, "owners": owners.descriptor}
                )
        with fresh_server() as (fresh, counts):
            r = Session(fresh, f)
            prior = r.call("state", **route)["revision"]
            assert "Old source remains readable." in str(
                r.call("inspect", source_offset=6, **route)
            )
            assert r.call("export", binary_assets=True)["package"] == package
            with pytest.raises(OperationRefusal, match="migration"):
                edit(r, route, 6, "Refuse silent encoding migration.")
            assert r.call("state", **route)["revision"] == prior
            with pytest.raises(OperationRefusal, match="stale"):
                r.call(
                    "state",
                    migrate_current_definitions=True,
                    expected_revision="0" * 64,
                    **route,
                )
            # The one-time encoding transition must not rediscover the game or
            # replay a journal. Its explicit full metadata cost is not a save.
            migration_route = {k: v for k, v in route.items() if k != "member_id"}
            migrated = r.call(
                "state",
                migrate_current_definitions=True,
                expected_revision=prior,
                **migration_route,
            )
            assert migrated["admission"]["one_time_history_read"] is False
            if disk:
                assert migrated["admission"]["migrated_owners"] == sorted(
                    original_owners
                )
                restored_project, _, _ = disks._open(f["root"], route, ROOT)
                assert dict(restored_project.manifest["owners"]) == original_owners
            base = migrated["revision"]
            assert base != prior
            assert r.call("export", binary_assets=True)["package"] == package
            saved = edit(r, route, 6, "New shared indexed writer.")
        assert counts and all(v == 0 for v in counts.values()), counts
        with fresh_server() as (fresh, _):
            r = Session(fresh, f)
            assert "New shared indexed writer." in str(
                r.call("inspect", source_offset=6, **route)
            )
            result = r.call(
                "rollback",
                expected_revision=saved["revision"],
                action_id=saved["action"]["action_id"],
                **route,
            )
            assert (
                result["revision"] == base
                and r.call("export", binary_assets=True)["package"] == package
            )


def test_source_predecessor_requires_disjoint_page_extents(tmp_path):
    from amiga_reversing.tools.definition_group_index import MetadataMap

    group = cc._group(
        tmp_path,
        ["source_selections"],
        [
            {"section_index": 0, "source_offset": 0, "source_size": 6},
            {"section_index": 0, "source_offset": 4, "source_size": 2},
        ],
    )
    with pytest.raises(ValueError, match="overlapping source ranges"):
        MetadataMap.create(tmp_path, {"source_selections": group}, groups=True)


def test_project_metadata_migration_interruption_never_publishes_partial_owners(
    tmp_path,
):
    from unittest.mock import patch
    from amiga_reversing.tools import definition_projects as projects

    with fixture_case(tmp_path, True) as (f, route), real_server() as origin:
        c = Session(origin, f)
        c.call("state", migrate_current_definitions=True, **route)
        package = c.call("export", binary_assets=True)["package"]
        current, project = owner(f, True, route)
        old = legacy_root(current)
        owners = project.manifest["owners"].with_value("main", old["revision"])
        with project.store._lock(exclusive=True):
            cc._publish(project.store, {**project.record, "owners": owners.descriptor})
        prior = c.call("state", **route)["revision"]
        publish = projects._publish
        staged = []

        def interrupted(store, manifest, **kwargs):
            result = publish(store, manifest, **kwargs)
            if isinstance(store, projects.AdmissionOwnerStore):
                staged.append(result["revision"])
                raise OSError("injected metadata migration interruption")
            return result

        migration_route = {k: v for k, v in route.items() if k != "member_id"}
        with patch.object(projects, "_publish", interrupted):
            with pytest.raises(
                OperationRefusal, match="injected metadata migration interruption"
            ):
                c.call(
                    "state",
                    migrate_current_definitions=True,
                    expected_revision=prior,
                    **migration_route,
                )
        assert staged
        assert c.call("state", **route)["revision"] == prior
        assert c.call("export", binary_assets=True)["package"] == package
        # Staged orphan objects can be authenticated and reused on explicit
        # retry; they are never a partially current owner/project revision.
        result = c.call(
            "state",
            migrate_current_definitions=True,
            expected_revision=prior,
            **migration_route,
        )
        assert result["revision"] != prior
        assert c.call("export", binary_assets=True)["package"] == package


def test_direct_component_writer_rechecks_consumed_index_without_request_frame(
    tmp_path,
):
    from tests.test_definition_components import current as fixture_function

    # Use the existing public-byte component fixture without a server frame.
    original, document, state = fixture_function.__wrapped__(tmp_path)
    from amiga_reversing.tools import definition_resources

    assert definition_resources.current() is None
    descriptor = state.manifest["groups"]["source_selections"]["chunks"].descriptor
    path = state.store.root / "objects" / (descriptor["sha256"] + ".json")
    raw = path.read_bytes()

    def corrupt(stage):
        if stage == "objects_durable":
            path.chmod(0o600)
            path.write_bytes(b"{}")

    try:
        with pytest.raises(ValueError, match="identity|component"):
            state.replace_comment(
                offset=0,
                text="Must refuse changed metadata.",
                expected_revision=state.revision,
                fault=corrupt,
            )
        assert state.store.resolve_head() == state.revision
    finally:
        path.write_bytes(raw)
        path.chmod(0o400)

@pytest.mark.parametrize('count',[0,128])
def test_immutable_delta_skips_shared_subtrees(tmp_path,count,monkeypatch,record_property):
    from amiga_reversing.tools import definition_project_index as index_module
    values={f'unrelated/shared/prefix/{n:08x}':{'n':n} for n in range(count)}
    values.update({'changed/a':1,'changed/long/prefix/b':2,'gone':3})
    before=OwnerIndex.create(tmp_path,values)
    after=before.with_value('changed/a',4).without_value('gone').with_value('new/雪',5)
    opened=[];read=index_module._node
    def observed(root,identity,**kw):
        result=read(root,identity,**kw);opened.append(result);return result
    with monkeypatch.context() as patch:
        patch.setattr(index_module,'_node',observed)
        changed=before.changed_keys(after)
    assert changed==['changed/a','gone','new/雪']
    record_property("immutable_delta", {"unrelated_keys":count,"nodes_opened":len(opened)})
    assert len(opened)<80
    assert not any(r[0]=='leaf' and r[1].startswith('unrelated/') for r in opened)
    assert after.changed_keys(before)==changed
    assert before.changed_keys(before)==[]
    assert before.changed_keys(OwnerIndex.create(tmp_path,values))==[]


def test_immutable_delta_run_split_merge_and_changed_corruption(tmp_path):
    before=OwnerIndex.create(tmp_path,{'prefix/a':1,'prefix/ab':2,'🌍':3})
    after=before.with_value('prefix/ac',4).without_value('prefix/a')
    assert before.changed_keys(after)==['prefix/a','prefix/ac']
    assert after.changed_keys(before)==['prefix/a','prefix/ac']
    assert after.changed_keys(after.with_value('prefix/a',1).without_value('prefix/ac'))==['prefix/a','prefix/ac']
    # A changed path is consumed and must authenticate; equal untouched roots
    # are not a full snapshot corruption audit.
    path=tmp_path/'objects'/(after.descriptor['sha256']+'.json')
    path.chmod(0o600);path.write_bytes(b'{}')
    with pytest.raises(ValueError,match='identity|changed|size'):
        before.changed_keys(after)


def test_source_row_delta_uses_immutable_index_not_mapping_scan(tmp_path,monkeypatch):
    from types import SimpleNamespace
    from amiga_reversing.tools.definition_group_index import MetadataMap
    from amiga_reversing.tools.definition_source_diff import _changed_rows, _changed_keys
    chunks=MetadataMap.create(tmp_path,{f'{n:08x}':cc._put(tmp_path,[{'source_offset':n,'value':0}]) for n in range(128)})
    updated=chunks.changed({'00000003':cc._put(tmp_path,[{'source_offset':3,'value':1}])})
    def owner(index):
        groups=MetadataMap.create(tmp_path,{'source_selections':{'kind':'list','path':['source_selections'],'chunks':index}} ,groups=True)
        return SimpleNamespace(manifest={'groups':groups},_chunk=lambda name,descriptor:cc._read(tmp_path,descriptor))
    a,b=owner(chunks),owner(updated)
    def forbidden(*args,**kw):raise AssertionError('delta enumerated an immutable map')
    with monkeypatch.context() as patch:
        patch.setattr(MetadataMap,'__iter__',forbidden)
        old,new=_changed_rows(a,b,'source_selections')
        assert old==[{'source_offset':3,'value':0}] and new==[{'source_offset':3,'value':1}]
        assert _changed_keys(a.manifest['groups'],b.manifest['groups'])==['source_selections']


def test_metadata_batch_publishes_only_final_index_nodes(tmp_path,record_property,monkeypatch):
    """A multi-key transaction must not fsync unreachable intermediate roots."""
    from amiga_reversing.tools.definition_group_index import MetadataMap
    from amiga_reversing.tools import definition_project_index as module
    values={f'shared/long/prefix/{n:04x}':n for n in range(32)}
    before=MetadataMap.create(tmp_path,values)
    old=set(p.stem for p in (tmp_path/'objects').glob('*.json'))
    import os,stat
    syncs=[];fsync=os.fsync
    def sync(fd):
        syncs.append('directory' if stat.S_ISDIR(os.fstat(fd).st_mode) else 'file')
        return fsync(fd)
    changes={'shared/long/prefix/0000':100,'shared/long/prefix/0001':101,'shared/long/prefix/new':102}
    with monkeypatch.context() as patch:
        patch.setattr(os,'fsync',sync)
        after=before.changed(changes,removed=['shared/long/prefix/0002'])
    created={p.stem for p in (tmp_path/'objects').glob('*.json')}-old
    reachable=set();stack=[after.descriptor['sha256']]
    while stack:
        identity=stack.pop()
        if identity in reachable:continue
        reachable.add(identity);row=module._node(tmp_path,identity)
        if row[0]=='run':stack.append(row[2])
        elif row[0]=='page':stack.extend(child for _,child in module.page_children(row[1]))
    expected={**values,'shared/long/prefix/0000':100,'shared/long/prefix/0001':101,
              'shared/long/prefix/new':102};expected.pop('shared/long/prefix/0002')
    assert dict(after)==expected and dict(before)==values
    assert after.descriptor==MetadataMap.create(tmp_path,expected).descriptor
    record_property('batch_index_work',{'created':len(created),'reachable_created':len(created&reachable),'unreachable_created':len(created-reachable),'file_syncs':syncs.count('file'),'directory_syncs':syncs.count('directory')})
    assert not created-reachable,'transaction durably wrote intermediate index paths'
    assert syncs.count('file')==len(created) and syncs.count('directory')==1
    syncs.clear()
    with monkeypatch.context() as patch:
        patch.setattr(os,'fsync',sync)
        retried=before.changed(changes,removed=['shared/long/prefix/0002'])
    assert retried.descriptor==after.descriptor
    assert syncs.count('file')==0 and syncs.count('directory')==1


def test_shared_index_batch_split_join_long_keys_and_noop(tmp_path):
    import random
    rng=random.Random(129)
    keys=['', '\0', 'é', '雪', '🌍', 'long/'+'x'*4000]+[f'common/{i:04x}' for i in range(48)]
    values={k:i for i,k in enumerate(keys[:8])};index=OwnerIndex.create(tmp_path,values)
    for turn in range(30):
        changes={k:rng.randrange(1000) for k in rng.sample(keys,8)}
        removed=rng.sample(list(values),min(3,len(values)))
        before=index;prior=dict(values)
        index=index.changed(changes,removed)
        values.update(changes)
        for key in removed:values.pop(key)
        assert dict(index)==values and dict(before)==prior
        assert index.descriptor==OwnerIndex.create(tmp_path,values).descriptor
        assert index.changed(values).descriptor==index.descriptor
    with pytest.raises(KeyError):index.changed({},['absent'])


def test_index_batch_does_not_consume_unchanged_leaf_on_run_split(tmp_path,monkeypatch):
    from amiga_reversing.tools import definition_project_index as module
    # Inserting into a compressed run must preserve its admitted tail without
    # decoding the old sibling's arbitrary value just to concatenate prefixes.
    before=OwnerIndex.create(tmp_path,{'prefix/a':{'opaque':'x'*10000},'z':1})
    opened=[];read=module._node
    def observed(*args,**kwargs):
        row=read(*args,**kwargs);opened.append(row);return row
    with monkeypatch.context() as patch:
        patch.setattr(module,'_node',observed)
        after=before.changed({'prefix/b':2})
    assert after['prefix/a']=={'opaque':'x'*10000} and after['prefix/b']==2
    assert not any(row[0]=='leaf' and row[1]=='prefix/a' for row in opened), 'batch parsed unchanged sibling payload'
    # Reuse is not an assertion that an untouched value has been consumed or
    # audited. Corrupting that leaf must still refuse at an actual read/edit.
    original=next(path for path in (tmp_path/'objects').glob('*.json')
                  if module._node(tmp_path,path.stem)[:2]==('leaf','prefix/a'))
    saved=original.read_bytes();original.chmod(0o600);original.write_bytes(b'{}')
    try:
        with pytest.raises(ValueError,match='identity|changed|size'):after['prefix/a']
        with pytest.raises(ValueError,match='identity|changed|size'):after.changed({'prefix/a':3})
    finally:original.write_bytes(saved);original.chmod(0o400)


@pytest.mark.parametrize('values',[{}, {'existing':1}, {'prefix/newA':1}])
def test_metadata_batch_put_then_remove_absent_preserves_net_noop(tmp_path,values):
    from amiga_reversing.tools.definition_group_index import MetadataMap
    before=MetadataMap.create(tmp_path,values)
    files=set((tmp_path/'objects').iterdir())
    after=before.changed({'prefix/newB':2},removed=['prefix/newB'])
    assert after.descriptor==before.descriptor and dict(after)==values
    assert set((tmp_path/'objects').iterdir())==files


def test_source_owned_coordinate_roots_have_stable_selected_read_shape(tmp_path,monkeypatch):
    from amiga_reversing.tools import definition_project_index as module
    counts=[]
    for count in (0,64):
        root=tmp_path/str(count);root.mkdir()
        values={f'00000000:{n:08x}':{'v':n} for n in [0,5,10]+list(range(16,16+count))}
        index=OwnerIndex.create(root,values,domain='source-offset32')
        reads=[];read=module._node
        def observed(*args,**kwargs):
            row=read(*args,**kwargs);reads.append(row);return row
        with monkeypatch.context() as patch:
            patch.setattr(module,'_node',observed)
            assert index['00000000:00000005']=={'v':5}
            assert index.floor('00000000:00000007')==('00000000:00000005',{'v':5})
            assert index.get('00000000:00000006') is None
        counts.append([(r[0],len(r[1]) if r[0]=='page' else None) for r in reads])
        assert dict(index)==values
        assert index.changed({'00000000:00000005':{'v':100}}).changed({'00000000:00000005':{'v':5}}).descriptor==index.descriptor
        with pytest.raises(ValueError,match='source.*coordinate'):index['00000001:00000005']
    assert counts[0]==counts[1]


def test_source_record_codecs_refuse_unknown_corrupt_and_wrong_owner(tmp_path):
    import base64
    from amiga_reversing.tools import definition_project_index as module
    from amiga_reversing.tools.definition_group_index import MetadataMap,encode_header,decode_header
    index=OwnerIndex.create(tmp_path,{'00000000:00000001':1},domain='source-offset32')
    for damage in ({**index.descriptor,'domain':'unknown'}, {**index.descriptor,'extra':True}):
        with pytest.raises(ValueError,match='domain'):OwnerIndex(tmp_path,damage)
    for children in ('!',base64.b64encode(b'x').decode(),base64.b64encode(bytes.fromhex(module.EMPTY*16)).decode()):
        record=cc._put(tmp_path,{'children':children})
        with pytest.raises(ValueError,match='compact|index|key-page'):
            module._node(tmp_path,record['sha256'])
    header={'path':['source_selections'],'kind':'paged-list','count':100,'chunks':{'schema':'definition-owner-chunks-v1','index':index.descriptor}}
    assert decode_header(encode_header(header))==header
    for count in (True,-1,2**64):
        with pytest.raises(ValueError,match='count'):encode_header({**header,'count':count})
    for count in ('1','X'*16,1):
        with pytest.raises(ValueError,match='count'):decode_header({**encode_header(header),'count':count})
    groups=OwnerIndex.create(tmp_path,{'source_selections':{'group_record':encode_header({**header,'path':['other']})}},domain='source-groups')
    with pytest.raises(ValueError,match='owner/path'):
        MetadataMap(tmp_path,groups.descriptor,groups=True)['source_selections']
    missing=groups.with_value('source_selections',{})
    with pytest.raises(ValueError,match='missing source group'):
        MetadataMap(tmp_path,missing.descriptor,groups=True)['source_selections']


def test_reference_kind_transition_does_not_skip_authentication(tmp_path):
    from amiga_reversing.tools.definition_group_index import MetadataMap
    old=cc._put(tmp_path,[[0,{'addr':0}]])
    fresh=cc._put(tmp_path,[])
    indexed={'kind':'paged-list','chunks':MetadataMap.create(tmp_path,{'00000000:00000000':old},domain='source-offset32')}
    scalar={'kind':'value','object':fresh}
    for prior,proposed in ((indexed,scalar),(scalar,indexed)):
        access=cc.ObjectAccess(tmp_path)
        with pytest.raises(ValueError,match='prepared write authentication'):
            access.require_changes({'g':prior},{'g':proposed})
        rows=list(cc.changed_reference_rows(proposed,prior))
        assert rows
        for row in rows:access.add(tmp_path,row)
        access.require_changes({'g':prior},{'g':proposed})


@pytest.mark.parametrize('domain',[None,'source-families-v2'])
def test_selected_dependency_families_preserve_unknown_and_absent_lookups(tmp_path,domain):
    from amiga_reversing.tools.definition_group_index import MetadataMap
    from amiga_reversing.tools.definition_type_scopes import dependencies,_control_dependency
    names=['definitions/facts','policy/seeded_entities','source_globals/labels',
        'policy/future_dependency','definitions/future_dependency',
        'source_routine_boundaries/00000000','source_type_inputs/Pair','source_selections']
    def value(name):return {'path':name.split('/'),'kind':'value','object':cc._put(tmp_path,{'name':name})}
    groups=MetadataMap.create(tmp_path,{name:value(name) for name in names},groups=True,domain=domain)
    exhaustive=lambda state:{name:dc.sha(dc.canonical(state[name])) for name in state if _control_dependency(name)}
    assert dependencies(groups)==exhaustive(groups)
    # Unknown keys live in the literal bucket. Omitting it would make a newly
    # introduced control input invisible, despite unchanged known family roots.
    unknown='policy/new_dependency'
    changed=groups.changed({unknown:value(unknown)})
    assert dependencies(changed)==exhaustive(changed)!=dependencies(groups)
    assert unknown in changed.selected_names(_control_dependency)
    retracted=changed.changed({},[unknown])
    assert dependencies(retracted)==dependencies(groups)
    # Unrelated proof families are excluded, not silently interpreted as input.
    key='source_routine_boundaries/00000040'
    unrelated=groups.changed({key:value(key)})
    assert dependencies(unrelated)==dependencies(groups)


def test_common_pages_have_one_compact_wire_and_owned_layout(tmp_path,record_property):
    """All primary maps share a 16 x 32-byte digest page, not hex copies."""
    import json
    from amiga_reversing.tools import definition_project_index as index
    value=OwnerIndex.create(tmp_path,{f'common/{n:04x}':n for n in range(32)})
    pages=[];capacities=[]
    for path in (tmp_path/'objects').glob('*.json'):
        wire=json.loads(path.read_bytes())
        if set(wire) in ({'page'},{'children'}):
            pages.append(wire)
            assert set(wire)=={'children'},'generic publisher still writes expanded hex page'
            row=index._node(tmp_path,path.stem)
            assert type(row[1]) is bytes and len(row[1])==16*32
            import sys
            capacities.append({'wire_bytes':path.stat().st_size,'owned_page_bytes':sys.getsizeof(row[1]),
                'node_tuple_bytes':sys.getsizeof(row),'previous_hex_page_bytes':sys.getsizeof(row[1].hex())})
    assert pages and dict(value)=={f'common/{n:04x}':n for n in range(32)}
    record_property('owned_page_layout',{'pages':len(pages),'distinct_owned_shapes':[dict(row) for row in {tuple(r.items()):r for r in capacities}.values()],
        'full_process_peak_measured':False,'allocator_scope':'decoded page payload only; not all Python allocations'})


def test_prefix_proof_consumes_authenticated_leaf_once(tmp_path,monkeypatch):
    from amiga_reversing.tools.definition_group_index import MetadataMap
    values={f'caller/{n:04x}':{'ordinal':n} for n in range(16)}|{'unrelated':{}}
    mapping=MetadataMap.create(tmp_path,values)
    def repeated(*args,**kw):raise AssertionError('prefix proof retraversed a leaf already authenticated by its walk')
    with monkeypatch.context() as patch:
        patch.setattr(OwnerIndex,'__getitem__',repeated)
        assert dict(mapping.prefix_items('caller/'))=={k:v for k,v in values.items() if k.startswith('caller/')}
        assert list(mapping.prefix_items('missing/'))==[]


def hex_compatibility_index(index):
    """Construct the exact previously accepted node wire, not an old writer."""
    from amiga_reversing.tools import definition_project_index as nodes
    done={};stack=[(index.descriptor['sha256'],False)]
    while stack:
        identity,ready=stack.pop()
        if identity in done:continue
        row=nodes._node(index.root,identity)
        children=([row[2]] if row[0]=='run' else [child for _,child in nodes.page_children(row[1])] if row[0]=='page' else [])
        if not ready and children:
            stack.append((identity,True));stack.extend((child,False) for child in children);continue
        if row[0]=='page':wire={'page':''.join(done[child]['sha256'] if child!=nodes.EMPTY else nodes.EMPTY for child in (nodes.page_child(row[1],n) for n in range(16)))}
        elif row[0]=='run':wire={'run':''.join(format(n,'x') for n in row[1]),'next':done[row[2]]['sha256']}
        elif row[0]=='leaf':wire={'key':row[1],'value':row[2]}
        else:wire={'empty':True}
        done[identity]=cc._put(index.root,wire,category='index')
    return OwnerIndex(index.root,{**index.descriptor,**done[index.descriptor['sha256']],
        'format':nodes.PREVIOUS_SOURCE_FORMAT if index.typed else nodes.PREVIOUS_FORMAT})


@pytest.mark.parametrize('disk',[False,True])
def test_normal_hex_node_compatibility_composes_and_restores_exactly(tmp_path,disk,record_property):
    from amiga_reversing.tools.definition_group_index import MetadataMap
    with fixture_case(tmp_path,disk) as (f,route),real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True,**route)
        current,project=owner(f,disk,route)
        legacy=hex_compatibility_index(current.manifest['groups'].index)
        assert dict(legacy)==dict(current.manifest['groups'].index)
        from amiga_reversing.tools.definition_routine_index import FIELD,verify
        legacy_manifest={**current.manifest,'groups':MetadataMap(current.store.root,legacy.descriptor,groups=True)}
        if FIELD in current.manifest:
            previous=current.manifest[FIELD]
            legacy_manifest[FIELD]={**previous,'index':hex_compatibility_index(OwnerIndex(current.store.root,previous['index'])).descriptor}
        with current.store._lock(exclusive=True):
            cc._publish(current.store,legacy_manifest)
        if disk:
            from amiga_reversing.tools.definition_projects import ProjectDefinitions
            project=ProjectDefinitions.open(project.store.root,project.directory,ROOT)
            inputs=dict(project.manifest['inputs'])
            for key in ('members','links','assembly_owners'):
                inputs[key]=hex_compatibility_index(OwnerIndex(project.store.root,inputs[key])).descriptor
            old_owners=hex_compatibility_index(project.manifest['owners'])
            with project.store._lock(exclusive=True):
                cc._publish(project.store,{**project.record,'inputs':cc._put(project.store.root,inputs,category='input-index'),
                    'owners':old_owners.descriptor})
        old=c.call('state',**route)['revision'];export_route={}
        package=c.call('export',binary_assets=True,**export_route)['package']
        with pytest.raises(OperationRefusal,match='migration'):
            edit(c,route,6,'Must refuse implicit node-format normalization.')
        assert c.call('state',**route)['revision']==old
        migration_route={k:v for k,v in route.items() if k!='member_id'}
        import time
        from tests.restore_workflow.scope import measured,set_phase
        set_phase('routing_migration');began=time.perf_counter()
        with measured(read_sets=True,allocation_counts=True) as work:
            admitted=c.call('state',migrate_current_definitions=True,expected_revision=old,**migration_route)
        record_property('routing_migration',{'disk':disk,'seconds':time.perf_counter()-began,
            'work':{p:{k:v for k,v in row.items() if isinstance(v,(int,float,bool))} for p,row in work.items()}})
        base=admitted['revision'];assert base!=old
        migrated,_=owner(f,disk,route)
        if FIELD in migrated.manifest:
            assert OwnerIndex(migrated.store.root,migrated.manifest[FIELD]['index']).writable
            verify(migrated)
        if disk:
            # Input-root ownership is a separate current contract. Preserve its
            # conservative refusal across the explicit project re-encoding;
            # exact old/new package equality is checked independently below.
            with pytest.raises(OperationRefusal,match='input ownership changed'):
                c.call('query',kind='source_diff',base_revision=old,revision=base,**route)
        else:
            delta=c.call('query',kind='source_diff',base_revision=old,revision=base,**route)
            assert not any(delta[field] for field in ('operands','comments','global_definitions','source_decisions'))
            assert not any(delta['references'].values())
            assert delta['comparison_scope']=='encoding_compatibility_scan'
            assert delta['bounded_work_qualified'] is False
        assert c.call('export',binary_assets=True,**export_route)['package']==package
        first=edit(c,route,6,'First current save from old node bytes.')
        second=edit(c,route,0,'Independent note retained.')
        c.call('rollback',expected_revision=c.call('state',**route)['revision'],action_id=first['action']['action_id'],**route)
        with fresh_server() as (fresh,_):
            reopened=Session(fresh,f)
            assert 'Independent note retained.' in str(reopened.call('inspect',source_offset=0,**route))
            assert 'First current save from old node bytes.' not in str(reopened.call('inspect',source_offset=6,**route))
            reopened.call('rollback',expected_revision=reopened.call('state',**route)['revision'],action_id=second['action']['action_id'],**route)
            assert reopened.call('state',**route)['revision']==base
            assert reopened.call('export',binary_assets=True,**export_route)['package']==package


def test_old_node_version_cannot_be_refreshed_by_relabelling(tmp_path):
    from amiga_reversing.tools import definition_project_index as nodes
    current=OwnerIndex.create(tmp_path,{'known':1,'other':2})
    old=hex_compatibility_index(current)
    assert old['known']==1
    with pytest.raises(ValueError,match='migration'):old.with_value('known',2)
    forged=OwnerIndex(tmp_path,{**old.descriptor,'format':nodes.FORMAT})
    with pytest.raises(ValueError,match='migration'):forged['known']
    with pytest.raises(ValueError,match='migration'):forged.with_value('known',2)
    with pytest.raises(ValueError,match='migration'):dict(forged)


def test_normal_metadata_admission_rechecks_its_cold_code_before_head(tmp_path,monkeypatch):
    from amiga_reversing.tools import definition_metadata_migration as migration
    from amiga_reversing.tools.definition_group_index import MetadataMap
    with fixture_case(tmp_path,False) as (f,route),real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True)
        current,_=owner(f,False,route)
        legacy=hex_compatibility_index(current.manifest['groups'].index)
        with current.store._lock(exclusive=True):
            cc._publish(current.store,{**current.manifest,'groups':MetadataMap(current.store.root,legacy.descriptor,groups=True)})
        base=c.call('state')['revision']
        # Private synthetic tool binding exercises the real consumed-source
        # guard without modifying the loaded framework or another test's files.
        path=tmp_path/'admission-code.py';raw=b'code-binding-before';path.write_bytes(raw)
        real=migration.migration_manifest
        def changed(*a,**k):
            result=real(*a,**k);path.write_bytes(raw[:-1]+b'!');return result
        with monkeypatch.context() as patch:
            patch.setattr(migration,'_SOURCE',path)
            patch.setattr(migration,'_SOURCE_SHA',cc.dc.sha(raw))
            patch.setattr(migration,'migration_manifest',changed)
            with pytest.raises(OperationRefusal,match='changed|identity'):
                c.call('state',migrate_current_definitions=True,expected_revision=base)
        assert c.call('state')['revision']==base


def test_selected_prefix_plan_is_consumed_once_not_per_routing_visit(tmp_path,record_property):
    from amiga_reversing.tools.definition_project_index import OwnerIndex
    from amiga_reversing.tools.definition_resources import operation
    from unittest.mock import patch
    values={f'owner_{n:04x}':n for n in range(512)}
    index=OwnerIndex.create(tmp_path,values)
    chosen=sorted(values)[::3]
    class Prefixes(list):
        visits=0
        def __iter__(self):
            for row in super().__iter__():self.visits+=1;yield row
    wanted=Prefixes(index.route(k) for k in chosen);visits=[]
    original=OwnerIndex._read_node
    def read(self,*a,**kw):visits.append(a[0]);return original(self,*a,**kw)
    with operation(),patch.object(OwnerIndex,'_read_node',read):
        actual=dict(index._iter_items(prefixes=wanted))
    record_property('prefix_selection_work',{'requested_prefixes':len(wanted),'requested_prefix_visits':wanted.visits,'authenticated_node_visits':len(visits)})
    assert actual=={k:values[k] for k in chosen}
    assert visits and wanted.visits==len(wanted),'query walks the complete selection vector at each routing branch'


@pytest.mark.parametrize('prefixes',[None,[],[b''],[b'\x01',b'\x01\x02',b'\x01'],[b'\x00',b'\x0f'],[b'\x0f\x0f']])
def test_selected_prefix_query_preserves_full_absence_and_overlapping_meaning(tmp_path,prefixes):
    from amiga_reversing.tools.definition_project_index import OwnerIndex
    values={str(n):n for n in range(40)};index=OwnerIndex.create(tmp_path,values)
    expected={k:v for k,v in values.items() if prefixes is None or any(index.route(k).startswith(p) for p in prefixes)}
    assert dict(index._iter_items(prefixes=prefixes))==expected


@pytest.mark.parametrize('domain',[None,'source-groups','source-families-v2'])
def test_proposed_primary_records_preserve_durable_meaning_without_owner_root(tmp_path,domain):
    from amiga_reversing.tools.definition_group_index import MetadataMap,record
    from amiga_reversing.tools.definition_resources import operation
    from amiga_reversing.tools.definition_type_scopes import dependencies
    from unittest.mock import patch
    with operation():
        groups=MetadataMap.create(tmp_path,{
            'policy/seeded_entities':cc._group(tmp_path,['policy','seeded_entities'],[]),
            'source_globals/labels':cc._group(tmp_path,['source_globals','labels'],[]),
            'source_presentation':cc._group(tmp_path,['source_presentation'],{'style':'preserve'})},groups=True,domain=domain)
        changes={'policy/seeded_entities':cc._group(tmp_path,['policy','seeded_entities'],[
            {'type':'data','hunk':0,'addr':4,'end':8,'name':'chosen'}]),
            'policy/unclassified':cc._group(tmp_path,['policy','unclassified'],{'unknown':True})}
        def no_root(*a,**kw):raise AssertionError('proposal wrote an owner root')
        with patch.object(MetadataMap,'changed',no_root):
            view=groups.proposed(changes)
            assert view.get('absent') is None
            assert set(view.selected_names(lambda n:n.startswith('policy/')))=={'policy/seeded_entities','policy/unclassified'}
            assert all(view[n] for n in changes)
            before=dependencies(view)
            next_view=view.proposed({'source_presentation':cc._group(tmp_path,['source_presentation'],{'style':'new'})},removed=['source_globals/labels'])
            assert next_view.changed_keys(view)==['source_globals/labels','source_presentation']
            assert 'source_globals/labels' not in next_view and 'source_globals/labels' in view
            with pytest.raises(ValueError,match='no authoritative root'):record({'groups':view})
            from amiga_reversing.tools.definition_group_index import prepared
            with pytest.raises(ValueError,match='atomic changed-record publication'):
                prepared(tmp_path,{'schema':cc.SCHEMA,'groups':view})
        durable=groups.changed(changes)
        assert dict(view)==dict(durable) and before==dependencies(durable)
        assert {n:view.dependency_identity(n) for n in changes}=={n:durable.dependency_identity(n) for n in changes}
        # Construction owns a snapshot: later caller mutation cannot silently
        # change the meaning used by its proofs; final publication still checks
        # the separately supplied actual write set against its stage binding.
        changes['policy/unclassified']['path'].append('wrong')
        assert view['policy/unclassified']['path']==['policy','unclassified']
