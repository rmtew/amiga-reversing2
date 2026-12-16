"""The native graph used by ordinary admission/reconciliation, not a solver oracle.

Stable coordinate IDs + exact root/edge contributions, including overlapping
roots and loops. Real full semantic/byte oracles live in the normal-route tests.
"""
import ctypes as C
import contextlib
import pytest
from amiga_reversing.tools import definition_checkpoint as dc
from tests.restore_workflow.fixture import ROOT,project_fixture

FIELDS=('nodes','edges','roots','fact_visits','lookup_steps','visited_nodes','visited_edges',
        'allocation_calls','requested_bytes','reserved_peak_bytes','live_peak_bytes','copied_bytes','initialized_bytes')
class Work(C.Structure):_fields_=[(name,C.c_uint64) for name in FIELDS]
class Root(C.Structure):_fields_=[('point',C.c_uint64),('reason',C.c_uint32),('fact_index',C.c_uint32)]
class Edge(C.Structure):_fields_=[('target',C.c_uint32),('fact_index',C.c_uint32)]
class Graph(C.Structure):
    _fields_=[('storage',C.c_void_p),('points',C.POINTER(C.c_uint64)),('starts',C.POINTER(C.c_uint32)),
              ('edges',C.POINTER(Edge)),('roots',C.POINTER(Root)),('node_count',C.c_uint32),
              ('edge_count',C.c_uint32),('root_count',C.c_uint32),('storage_bytes',C.c_size_t),('work',Work)]
class Walk(C.Structure):
    _fields_=[('storage',C.c_void_p),('reachable',C.POINTER(C.c_uint8)),('queue',C.POINTER(C.c_uint32)),
              ('count',C.c_uint32),('storage_bytes',C.c_size_t)]

def api():
    dll=C.CDLL(str(ROOT/'src/build/platform_file_lib.dll'))
    dll.m68k_control_graph_build.argtypes=[C.POINTER(Graph),C.POINTER(C.c_uint64),C.c_size_t,C.POINTER(dc.Fact),C.c_size_t]
    dll.m68k_control_graph_build.restype=C.c_int
    dll.m68k_control_graph_walk.argtypes=[C.POINTER(Graph),C.POINTER(C.c_uint32),C.c_size_t,C.POINTER(Walk)]
    dll.m68k_control_graph_walk.restype=C.c_int
    dll.m68k_control_graph_destroy.argtypes=[C.POINTER(Graph)]
    dll.m68k_control_walk_destroy.argtypes=[C.POINTER(Walk)]
    return dll

@contextlib.contextmanager
def built(points,facts):
    dll=api();g=Graph();w=Walk()
    keys=(C.c_uint64*len(points))(*points)
    complete=[{**{name:0 for name,_ in dc.Fact._fields_},**row} for row in facts]
    rows=dc._array(dc.Fact,complete)
    try:
        status=dll.m68k_control_graph_build(C.byref(g),keys,len(keys),rows,len(rows))
        yield dll,g,w,status
    finally:
        dll.m68k_control_walk_destroy(C.byref(w));dll.m68k_control_graph_destroy(C.byref(g))

def reach(dll,g,w,roots):
    indices=(C.c_uint32*len(roots))(*roots)
    assert dll.m68k_control_graph_walk(C.byref(g),indices,len(roots),C.byref(w))==0
    return {g.points[n] for n in range(g.node_count) if w.reachable[n]}

@pytest.mark.parametrize('unrelated,wide',[(0,False),(64,False),(64,True)])
def test_root_contributions_overlap_loop_removal_and_rejoin(unrelated,wide,record_property):
    # This graph fixture controls topology; normal raw/disk fixtures separately
    # prove the same module consumes actual decoded and authenticated facts.
    points=[0,2,4]+[10+2*n for n in range(unrelated)]
    def root(offset):return {'kind':1,'offset':offset,'reason':3}
    def edge(a,b):return {'kind':1,'offset':b,'reason':4,'source_offset':a}
    facts=[root(0),root(2),edge(0,4),edge(0,4),edge(2,4),edge(4,4)]
    for offset in points[3:]:
        facts.append(root(offset))
        if wide:facts.append(edge(0,offset))
    with built(points,facts) as (dll,g,w,status):
        assert status==0
        roots={g.roots[n].point:n for n in range(g.root_count)}
        a=reach(dll,g,w,[roots[0]]);calls=g.work.allocation_calls;request=g.work.requested_bytes
        assert a==({0,4}|(set(points[3:]) if wide else set()))
        assert g.work.visited_edges==(3+unrelated if wide else 3)
        assert reach(dll,g,w,[roots[0],roots[2]])==a|{2}
        assert reach(dll,g,w,[roots[2]])=={2,4} # Shared node survives loss of root0.
        assert reach(dll,g,w,[])==set() # The loop cannot support itself.
        assert reach(dll,g,w,[roots[0],roots[2]])==a|{2}
        assert g.work.allocation_calls==calls and g.work.requested_bytes==request
        assert g.work.allocation_calls==3
        assert g.work.live_peak_bytes<=g.work.reserved_peak_bytes
        align=lambda n:(n+7)&~7
        body=align(8*g.node_count)+align(4*(g.node_count+1))+align(8*g.edge_count)+16*g.root_count
        assert g.storage_bytes==body
        assert w.storage_bytes==align(g.node_count)+4*g.node_count
        assert g.work.requested_bytes==body+4*g.node_count+w.storage_bytes
        assert g.work.copied_bytes==12*g.node_count
        assert g.work.initialized_bytes==4*(g.node_count+1)+5*g.node_count
        # Every edge retains its exact authoritative fact index, not an origin
        # guessed from whichever producer happened to be walked first.
        assert sorted(g.edges[n].fact_index for n in range(g.edge_count))==[n for n,f in enumerate(facts) if f['reason']==4]
        record_property('control_graph',{'unrelated':unrelated,'wide':wide,'work':{name:getattr(g.work,name) for name in FIELDS},
            'body_bytes':g.storage_bytes,'scratch_bytes':w.storage_bytes,'point_ids':list(g.points[:g.node_count])})

@pytest.mark.parametrize('bad',['unknown_reason','external_edge','duplicate_point','wrong_owner'])
def test_unknown_or_ambiguous_contribution_never_becomes_empty(bad):
    points=[0,2];facts=[{'kind':1,'offset':0,'reason':3},{'kind':1,'offset':2,'reason':4,'source_offset':0}]
    if bad=='unknown_reason':facts[1]['reason']=6
    if bad=='external_edge':facts[1]['offset']=10
    if bad=='wrong_owner':facts[1]['section_index']=1
    if bad=='duplicate_point':points=[0,0,2]
    with built(points,facts) as (dll,g,w,status):assert status!=0


def test_native_admission_graph_uses_actual_fact_and_coordinate_contract(record_property):
    import json
    with project_fixture() as f:
        policy=json.loads((f['root']/'target_metadata.json').read_text())
        document,artifact,_=dc.migrate(f['original'],policy,member='public',source_revision='graph-contract',
            load_address=4096,entry_address=4096,capture_source_definitions=True)
        try:
            summary,profile=artifact.summary_payload()
            assert profile['facts_v2']['control_graph_builds']==1
        finally:artifact.close()
        definitions=document['definitions'];points=sorted({(r['section_index']<<32)|r['offset'] for r in definitions['spans']})
        with built(points,definitions['facts']) as (dll,g,w,status):
            assert status==0
            assert dll.m68k_control_graph_walk(C.byref(g),None,0,C.byref(w))==0
            assert w.count==len(points)
            assert g.work.visited_edges==g.edge_count
            record_property('actual_admission',{'points':len(points),'edges':g.edge_count,'roots':g.root_count})
