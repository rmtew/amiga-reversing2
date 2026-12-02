"""Phase-local negative observations use canonical PCs and always clean up."""
from types import SimpleNamespace

import pytest

from amiga_reversing.tools import copperline_runtime as runtime


def phase():
    return {'breakpoint_address':0x820,'source_offset':32,
        'runtime_view':{'source_start':0,'source_end':64,'base_addr':0x800},
        'avoid_breakpoints':[{'stable_key':'s0:00000010:instruction','source_offset':16,'runtime_address':0x810}]}


def test_phase_keeps_unexpected_stop_result_and_removes_its_owned_guard(monkeypatch):
    calls=[];client=SimpleNamespace(add_breakpoint=lambda addr:calls.append(('add',addr))or 17,
        remove_breakpoint=lambda ident:calls.append(('remove',ident)))
    result={'status':'not_hit','stop_reason':'breakpoint','pc':'0x810'}
    monkeypatch.setattr(runtime,'_run_scenario_phase_impl',lambda *a,**kw:result)
    assert runtime._run_scenario_phase(client,phase(),None,{},None)==result
    assert calls==[('add',0x810),('remove',17)]


def test_guards_are_removed_when_the_phase_raises(monkeypatch):
    calls=[];client=SimpleNamespace(add_breakpoint=lambda addr:17,
        remove_breakpoint=lambda ident:calls.append(ident))
    def fail(*a,**kw):raise RuntimeError('phase failed')
    monkeypatch.setattr(runtime,'_run_scenario_phase_impl',fail)
    with pytest.raises(RuntimeError,match='phase failed'):runtime._run_scenario_phase(client,phase(),None,{},None)
    assert calls==[17]


@pytest.mark.parametrize('change',['mapping','outside','same_target','duplicate','too_many','unknown_field'])
def test_invalid_or_forged_guard_coordinates_never_reach_transport(change):
    p=phase();g=p['avoid_breakpoints'][0]
    if change=='mapping':g['runtime_address']=0x1010
    elif change=='outside':g['source_offset']=64
    elif change=='same_target':g.update(source_offset=32,runtime_address=0x820)
    elif change=='duplicate':p['avoid_breakpoints'].append(dict(g))
    elif change=='too_many':p['avoid_breakpoints']*=9
    elif change=='unknown_field':g['command']='regs.set'
    with pytest.raises(ValueError,match='[Aa]void breakpoint'):runtime._run_scenario_phase(SimpleNamespace(),p,None,{},None)


def test_partial_guard_allocation_failure_releases_earlier_owned_breakpoints():
    p=phase();p['avoid_breakpoints'].append({'stable_key':'s0:00000018:instruction',
        'source_offset':24,'runtime_address':0x818})
    allocated=[];removed=[]
    def add(address):
        if allocated:raise runtime.CopperlineError('allocation failed')
        allocated.append(address);return 17
    client=SimpleNamespace(add_breakpoint=add,remove_breakpoint=lambda ident:removed.append(ident))
    with pytest.raises(runtime.CopperlineError,match='allocation failed'):
        runtime._run_scenario_phase(client,p,None,{},None)
    assert removed==[17]
