"""Exact interval projection; no decoder/native preparation is required."""
from types import SimpleNamespace
import copy

import pytest

from amiga_reversing.tools import definition_components as cc
from amiga_reversing.tools.definition_group_index import MetadataMap
from amiga_reversing.tools.definition_project_index import OwnerIndex
from amiga_reversing.tools import definition_routine_index as ri


def owner(root, groups, projection):
    return SimpleNamespace(store=SimpleNamespace(root=root),
        manifest={'groups':groups,ri.FIELD:projection},
        _chunk=lambda name,descriptor: cc._read(root,descriptor))


def boundary(root, name, start, end, closed=True):
    record={'start':start,'end':end,'closed':closed}
    return {**cc._group(root,['source_routine_boundaries',name],record),**record}


def test_overlap_holes_exact_end_retraction_rejoin_and_unrelated_changes(tmp_path):
    a,b=ri.PREFIX+'00000002',ri.PREFIX+'00000006'
    groups=MetadataMap.create(tmp_path,{a:boundary(tmp_path,'a',2,9),
        b:boundary(tmp_path,'b',6,14)},groups=True)
    projection=ri.prepare(tmp_path,groups)
    subject=owner(tmp_path,groups,projection)
    for point in range(18):
        expected={s for s,e in ((2,9),(6,14)) if s<=point<e}
        assert ri.containing(subject,0,point)==expected
    assert ri.containing(subject,1,8)==set()
    ri.verify(subject)
    without=groups.changed({},[a]);removed=ri.prepare(tmp_path,without,projection)
    assert ri.containing(owner(tmp_path,without,removed),0,8)=={6}
    joined=without.changed({a:groups[a]});rejoined=ri.prepare(tmp_path,joined,removed)
    assert rejoined==projection  # Canonical roots, not an edit history.
    unrelated=joined.changed({'policy/unused':cc._group(tmp_path,['policy','unused'],[])})
    updated=ri.prepare(tmp_path,unrelated,rejoined)
    assert updated['index']==projection['index']
    assert updated['groups']!=projection['groups']
    ri.verify(owner(tmp_path,unrelated,updated))


def test_stale_corrupt_and_missing_contribution_controls(tmp_path):
    name=ri.PREFIX+'00000000'
    groups=MetadataMap.create(tmp_path,{name:boundary(tmp_path,'a',0,8)},groups=True)
    projection=ri.prepare(tmp_path,groups)
    moved=groups.changed({name:boundary(tmp_path,'a',0,4)})
    with pytest.raises(ValueError,match='binding'):
        ri.containing(owner(tmp_path,moved,projection),0,0)
    key=next(ri.cells(0,8));index=OwnerIndex(tmp_path,projection['index'])
    false=copy.deepcopy(projection)
    false['index']=index.with_value(key,[{'name':name,'start':0,'end':7}]).descriptor
    with pytest.raises(ValueError,match='accepted owner extent'):
        ri.containing(owner(tmp_path,groups,false),0,0)
    false['index']=index.without_value(key).descriptor
    with pytest.raises(ValueError,match='inventory'):
        ri.verify(owner(tmp_path,groups,false))
    assert ri.containing(SimpleNamespace(manifest={'groups':groups}),0,0) is None
    path=tmp_path/'objects'/(projection['index']['sha256']+'.json')
    content=path.read_bytes();path.chmod(0o600)
    try:
        path.write_bytes(b'X'+content[1:])
        with pytest.raises(ValueError):ri.containing(owner(tmp_path,groups,projection),0,0)
    finally:path.write_bytes(content)


@pytest.mark.parametrize('span',[(0,1<<32),(0,1),(7,9),(3,4000),(0xffffffff,1<<32)])
def test_dyadic_cover_is_disjoint_and_exact(span):
    intervals=[]
    for key in ri.cells(*span):
        depth,prefix=key.split(':');width=1<<(32-int(depth));start=int(prefix,16)*width
        intervals.append((start,start+width))
    assert intervals[0][0]==span[0] and intervals[-1][1]==span[1]
    assert all(a[1]==b[0] for a,b in zip(intervals,intervals[1:]))
    assert len(intervals)<=64


def test_full_proof_refuses_invented_extent_or_detail(tmp_path):
    name=ri.PREFIX+'00000000'
    group=boundary(tmp_path,'a',0,8)
    groups=MetadataMap.create(tmp_path,{name:group},groups=True)
    for replacement in ({**group,'end':9},
                        {**group,'closed':False},
                        {**group,'extent_detail':{**group['extent_detail'],'end':9}}):
        changed=groups.changed({name:replacement})
        projection=ri.prepare(tmp_path,changed)
        with pytest.raises(ValueError,match='summary differs'):
            ri.verify(owner(tmp_path,changed,projection))
