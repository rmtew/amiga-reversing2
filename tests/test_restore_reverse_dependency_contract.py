"""Deciding contract for one producer-owned reverse/namespace replacement.

This exercises existing real full/selected kernels and normal clients. It does
not implement a reverse graph, scan emitted text or install a test backend.
Primary binding/selection reds are intentional; CLI functionality is a
separate assertion. No helper cost is a normal workflow timing qualification.
"""
import copy
import ctypes as C
import json
from collections import defaultdict
import pytest
from amiga_reversing.tools import definition_resources as resources,definition_checkpoint as dc
from amiga_reversing.tools import source_definition_records as sr
from amiga_reversing.tools.definition_type_scopes import native_allocation_snapshot
from amiga_reversing.disasm import restoration_append as append
from tests.restore_workflow.fixture import ROOT,fresh_server
from tests.restore_workflow.cases import mutate,undo,source
from tests.test_restore_authored_mutation_contract import scene
from tests.test_restore_caller_session import MemberSession


def native_capture(document,*,selected=False,damage=False):
    dll=dc.cb._platform_file_dll(ROOT);before=native_allocation_snapshot(dll)
    body_contracts=[]
    if selected:
        units=[u for u in document['source_selections'] if u['kind']=='instruction' and u['source_offset']==0]
        globals_={k:[] for k in ('labels','declarations','expressions','runtime_aliases')}
        globals_['labels']=[copy.deepcopy(r) for r in document['source_globals']['labels'] if r.get('source_offset',0)==28]
        globals_['expressions']=[r for r in document['source_globals']['expressions'] if r.get('source_offset',0)==0]
        if damage:globals_['labels'][0]['name']='UnownedReplacement'
        g,keep=sr.borrow_source_globals(globals_)
        ins=(sr.Instruction*len(units))(*(sr.instruction(u['instruction_definition']) for u in units))
        producer=sr.AcceptedProgramInput({k:document[k] for k in ('member','input','context','backend_sha256')},g,ins,len(ins),(*keep,ins));domains=9
    else:
        program,keep=sr.prepare_program(dll,document)
        producer=sr.AcceptedProgramInput({k:document[k] for k in ('member','input','context','backend_sha256')},program.globals,program.instructions,program.instruction_count,keep);domains=31
        contract=dll.m68k_render_source_numeric_body_contract_v2
        contract.argtypes=[C.POINTER(sr.Program),C.c_uint32,C.c_uint32];contract.restype=C.c_int
        for row in document['source_selections']:
            if row['kind']=='instruction':continue
            body_contracts.append({'kind':row['kind'],'start':row['source_offset'],'size':row['source_size'],
                'actual_program_units':program.unit_count,
                'result':contract(C.byref(program),row['source_offset'],row['source_size'])})
    try:result=producer.capture(dll,owned_domains=domains)
    except ValueError as error:return {'status':'refused','error':str(error)}
    after=native_allocation_snapshot(dll)
    return {'status':'accepted','result':result,'allocation_instrumented':bool(after.enabled),
        'requests':after.calls-before.calls,'requested_bytes':after.requested_bytes-before.requested_bytes,
        'body_contracts':body_contracts}


def slots(encoded):
    """Compare actual native use slots; retain distinct binding spelling here.

    Source coordinates alone are deliberately not a binding identity. This
    normalizer is an independent test comparator, never a primary producer.
    """
    result=[]
    for use in encoded['uses']:
        kind=use['kind'];row=use['row']
        if kind==4:value=encoded['instructions'][row];site=(kind,value.get('source_section_index',0),value.get('source_offset',0))
        elif kind in (1,3):
            value=encoded['globals']['expressions' if kind==1 else 'labels'][row]
            site=(kind,value.get('source_section_index',0),value.get('source_offset',0))
        else:continue  # Selected scene imports no declarations.
        symbol=encoded['symbols'][use['symbol']]
        result.append((site,use['field'],use['operand'],tuple(sorted(symbol.items()))))
    return sorted(result)


@pytest.fixture(scope='module',params=[(False,0),(False,64),(True,0),(True,64)])
def captured(request,tmp_path_factory):
    disk,count=request.param
    with pytest.MonkeyPatch.context() as mp,scene(tmp_path_factory.mktemp('reverse_contract'),disk,count,mp) as (c,route,base):
        with resources.operation():before=append.open_current(c.fixture['root'],route,ROOT).document()
        original=source(c);full=native_capture(before);selected=native_capture(before,selected=True)
        wrong=native_capture(before,selected=True,damage=True)
        changed=mutate(c,'label.rename',{'name':'bounded_records'},offset=28,row_kind='label')
        with resources.operation():after=append.open_current(c.fixture['root'],route,ROOT).document()
        after_native=native_capture(after)
        with fresh_server() as (origin,_):
            cold=MemberSession(origin,c.fixture)
            assert 'bounded_records' in str(cold.call('inspect',expected_revision=changed['revision'],source_offset=0,include_outgoing_references=True))
            undo(cold,changed['action'])
            assert cold.ready()['revision']==base and source(cold)==original
        yield {'disk':disk,'count':count,'before':before,'after':after,'full':full,'client':c,'route':route,
            'selected':selected,'wrong':wrong,'after_native':after_native,'base':base,
            'actual_normal_save_cold_readback_inverse':True,'job':changed['job'].get('reconciliation',{})}


def test_selected_slots_equal_full_native_and_charge_cost(captured,record_property):
    c=captured;assert c['full']['status']==c['selected']['status']=='accepted'
    wanted={((1,0,0)),((3,0,28)),((4,0,0))}
    assert [u for u in slots(c['full']['result']) if u[0] in wanted]==slots(c['selected']['result'])
    record_property('native_comparison',json.dumps({
        'disk':c['disk'],'count':c['count'],'normal_lifecycle':c['actual_normal_save_cold_readback_inverse'],
        'source_units':len(c['before']['source_selections']),'materialized_document_bytes':len(dc.canonical(c['before'])),
        'full':{k:v for k,v in c['full'].items() if k!='result'},'selected':{k:v for k,v in c['selected'].items() if k!='result'},
        'full_work':c['full']['result']['work'],'selected_work':c['selected']['result']['work'],
        'selected_slots':slots(c['selected']['result']),
        'changed_policy_families':[k for k in c['before']['policy'] if c['before']['policy'][k]!=c['after']['policy'][k]],
        'after_native':{k:v for k,v in c['after_native'].items() if k!='result'}}))


def test_actual_normal_output_can_feed_the_same_owned_generation(captured):
    assert captured['after_native']['status']=='accepted',captured['after_native']


def test_missing_namespace_binding_refuses_in_real_native_kernel(captured):
    assert captured['wrong']['status']=='refused',captured['wrong']


def definition_roles(encoded):
    roles=defaultdict(list)
    for use in encoded['uses']:
        if use['kind']==3 and use['field'] in (0,1):
            row=encoded['globals']['labels'][use['row']]
            roles[use['symbol']].append(('label',row.get('source_section_index',0),row.get('source_offset',0),use['field']))
        elif use['kind']==2 and use['field']==0:
            row=encoded['globals']['declarations'][use['row']]
            roles[use['symbol']].append(('declaration',row['kind'],row.get('section_index',0),row.get('offset',0),row.get('nominal_type_plus_one',0),row.get('nominal_field_plus_one',0)))
    return roles


def test_native_defining_slots_distinguish_same_target_aliases(captured,record_property):
    encoded=captured['full']['result'];by_target=defaultdict(list)
    for symbol in encoded['symbols']:
        if symbol['origin']==1:by_target[(symbol['section'],symbol['offset'])].append(symbol)
    aliases=[rows for rows in by_target.values() if len({r['name'] for r in rows})>1]
    assert aliases,'public normal input must expose actual same-coordinate alias definitions'
    record_property('binding_counterexample',json.dumps({'owner':captured['before']['member'],'aliases':aliases}))
    roles=definition_roles(encoded)
    for rows in aliases:
        bindings=[roles[encoded['symbols'].index(row)] for row in rows]
        assert all(bindings)
        assert len({dc.canonical(v) for v in bindings})==len(rows)
    record_property('native_definition_roles',json.dumps(dict(roles)))


def test_literal_body_kernel_can_certify_empty_without_inventing_it(captured,record_property):
    bodies=captured['full']['result']['body_units']
    literals=[r for r in bodies if r['kind']=='bytes']
    assert literals,'normal fixture must retain actual opaque original coverage'
    contracts=[r for r in captured['full']['body_contracts'] if r['kind']=='bytes']
    assert len(contracts)==len(literals) and all(r['result']==0 for r in contracts)
    record_property('actual_numeric_body_contract',json.dumps(contracts))


def test_owned_structured_body_is_not_falsely_certified_literal_empty(captured):
    # The normal fixture already has a real owner-backed LONG body. Bare-byte
    # coverage/absence cannot be substituted for that producer's own contract.
    structured=[r for r in captured['full']['body_contracts'] if r['kind']=='structured_data']
    assert structured and all(r['result']!=0 for r in structured)


def test_primary_namespace_preserves_binding_separate_from_target(captured):
    encoded=captured['full']['result'];by_target=defaultdict(list)
    for symbol in encoded['symbols']:
        if symbol['origin']==1:by_target[(symbol['section'],symbol['offset'])].append(symbol)
    aliases=next(rows for rows in by_target.values() if len({r['name'] for r in rows})>1)
    with resources.operation():
        current=append.open_current(captured['client'].fixture['root'],captured['route'],ROOT)
        claims=[current.logical_namespace(row['name']) for row in aliases]
    assert all(isinstance(claim,dict) and claim.get('binding_subject') and claim.get('target_subject') for claim in claims),(
        'PRIMARY BINDING CONTRACT: namespace stores only equal target claims for distinct defining producers',aliases,claims)
    assert len({dc.canonical(claim['binding_subject']) for claim in claims})==len(aliases)


def test_normal_incoming_query_uses_selected_dependency_records(captured,monkeypatch):
    from amiga_reversing.tools import definition_owned_program as owned
    def forbidden(*args,**kwargs):
        raise AssertionError('INCOMING FRONTIER: selected target read enumerated complete owner cells')
    monkeypatch.setattr(owned,'interchange',forbidden)
    rows=captured['client'].call('query',expected_revision=captured['base'],kind='references',
        source_offset=28,direction='incoming')['items']
    assert any(row['source_offset']==0 and row['target_offset']==28 for row in rows)
