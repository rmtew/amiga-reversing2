"""Typed policy/declaration contributions share the accepted primary boundary."""
import pytest
import copy
from tests.restore_workflow.fixture import project_fixture,real_server,fixture_backend
from tests.restore_workflow.run import Session
from tests.restore_workflow.cases import CASES

@pytest.mark.parametrize('case',['retained_equates','retained_rsset','retained_runtime_ranges','retained_memory_regions','retained_record_ranges'])
def test_normal_typed_contribution_contract(case,monkeypatch,record_property):
    observed=[]
    if case=='retained_record_ranges':
        from amiga_reversing.tools import source_definition_records as source
        capture=source.AcceptedProgramInput.capture
        def checked(program,dll,**kw):
            result=capture(program,dll,**kw)
            if not observed and any(u['kind']==4 and u['field'] in (3,4) for u in result['uses']):
                _check_paired_record_uses(dll,result);observed.append(True)
            return result
        monkeypatch.setattr(source.AcceptedProgramInput,'capture',checked)
    with fixture_backend('append-first'),project_fixture() as fixture,real_server() as origin:
        client=Session(origin,fixture)
        client.call('state',migrate_current_definitions=True)
        assert client.storage_backend=='append-first'
        result=CASES[case](client)
        assert result
        if case=='retained_record_ranges':assert observed
        import json
        record_property('typed_contribution',json.dumps({'case':case,'result':result}))


def _check_paired_record_uses(dll,generation):
    """Falsify actual native output before any publisher can accept it."""
    import ctypes as C
    from amiga_reversing.tools import source_definition_records as source
    from amiga_reversing.tools.source_symbol_program import Symbol,Use
    def resolve(value):
        arrays=[];fields=[]
        for name,cls in [('expressions',source.Expression),('declarations',source.Declaration),
                         ('labels',source.Label),('runtime_aliases',source.RuntimeAlias)]:
            array=(cls*len(value['globals'][name]))(*(source._record(cls,r) for r in value['globals'][name]))
            arrays.append(array);fields.extend((array,len(array)))
        glob=source.Globals(*fields)
        instructions=(source.Instruction*len(value['instructions']))(*(source.instruction(r,_unresolved_symbols=True) for r in value['instructions']))
        symbols=(Symbol*len(value['symbols']))(*(source._record(Symbol,r) for r in value['symbols']))
        uses=(Use*len(value['uses']))(*(source._record(Use,r) for r in value['uses']))
        function=dll.m68k_render_source_symbols_resolve
        function.argtypes=[C.POINTER(source.Globals),C.POINTER(source.Instruction),C.c_size_t,
                          C.POINTER(Symbol),C.c_size_t,C.POINTER(Use),C.c_size_t]
        function.restype=C.c_int
        return function(C.byref(glob),instructions,len(instructions),symbols,len(symbols),uses,len(uses))
    assert resolve(generation)==0
    stride=next(u for u in generation['uses'] if u['kind']==4 and u['field'] in (3,4))
    for damage in ('missing','duplicate','wrong_type','unknown_owner','orphan_multiplier'):
        bad=copy.deepcopy(generation)
        if damage=='missing':bad['uses'].remove(stride)
        elif damage=='duplicate':bad['uses'].append(copy.deepcopy(stride))
        elif damage=='wrong_type':bad['symbols'][stride['symbol']]['section']+=1
        elif damage=='unknown_owner':bad['symbols'][stride['symbol']]['section']=0
        else:
            bad['uses'].remove(stride)
            operand=bad['instructions'][stride['row']]['encoding_operands' if stride['field']==3 else 'display_operands'][stride['operand']]
            operand['symbol_ref']['has_symbolic_addend']=0
            operand['symbol_ref']['symbolic_addend_multiplier']=2
        assert resolve(bad)!=0,damage


@pytest.mark.parametrize('family,rows',[
    ('target_equates',[{'name':'A','value':7},{'name':'B','value':7}]),
    ('rsset_layout_regions',[{'offset':0,'symbol':'A','size':2},{'offset':2,'symbol':'B','size':2}]),
])
def test_typed_subject_owner_and_uniqueness_cannot_be_lowered_away(family,rows):
    from amiga_reversing.disasm import authored_subjects as subjects
    policy=subjects.bind_policy({family:rows},'main',admission=True)
    other=subjects.bind_policy({family:rows},'overlay',admission=True)
    ids=[r[subjects.SUBJECT] for r in policy[family]]
    assert ids[0]!=ids[1] and ids[0]!=other[family][0][subjects.SUBJECT]
    for damage in ('missing','owner','duplicate'):
        bad=copy.deepcopy(policy)
        if damage=='missing':bad[family][0].pop(subjects.SUBJECT)
        elif damage=='owner':bad[family][0][subjects.SUBJECT]['producer']['owner']='overlay'
        else:bad[family][1][subjects.SUBJECT]=copy.deepcopy(ids[0])
        with pytest.raises(ValueError):subjects.native_policy(bad,'main')


def test_readonly_typed_validation_borrows_policy_without_cloning(monkeypatch):
    from amiga_reversing.disasm import authored_subjects as subjects
    policy=subjects.bind_policy({'custom_structs':[{'name':'Pair','size':4,'fields':[]}],
        'runtime_block_bindings':[{'struct_name':'Pair'}]},'main',admission=True)
    def forbidden(*args,**kw):raise AssertionError('readonly validation cloned the policy')
    monkeypatch.setattr(subjects.copy,'deepcopy',forbidden)
    subjects.require_policy(policy,'main',required=True)
    assert subjects.native_policy(policy,'main')['runtime_block_bindings']==[{'struct_name':'Pair'}]


def test_shared_transition_cannot_fabricate_missing_declaration_output():
    from amiga_reversing.disasm import authored_subjects as subjects
    with pytest.raises(ValueError,match='subject'):
        subjects.transition({}, {'target_equates':[{'name':'unowned','value':7}]},
            'target.data_block.element.interpret_ref',{},owner='main')


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('family,stem,add,rename,identity',[
    ('target_equates','equate',{'name':'rate','value':7},{'previous_name':'rate','name':'new_rate'}, {'name':'new_rate'}),
    ('rsset_layout_regions','rsset_region',{'offset':0,'symbol':'slot','size':2},{'offset':0,'symbol':'new_slot','size':2},{'offset':0}),
])
def test_normal_declaration_subject_lifetime_cold_and_selective_inverse(tmp_path,disk,family,stem,add,rename,identity,monkeypatch):
    from tests.test_restore_authored_mutation_contract import scene
    from tests.restore_workflow.families import act,definition
    from tests.restore_workflow.cases import mutate,undo,source
    from tests.restore_workflow.fixture import fresh_server
    from tests.test_restore_caller_session import MemberSession
    with scene(tmp_path,disk,0,monkeypatch) as (client,route,base):
        original=source(client)
        created=act(client,'target.'+stem+'.add',add)
        old_key={'name':'rate'} if stem=='equate' else {'offset':0}
        subject=definition(client,family,old_key)['authored_subject']
        renamed=act(client,'target.'+stem+'.rename',rename)
        assert definition(client,family,identity)['authored_subject']==subject
        note=mutate(client,'comment.edit',{'text':'Independent declaration lifetime note.'},offset=12)
        with fresh_server() as (origin,work):
            cold=MemberSession(origin,client.fixture)
            assert definition(cold,family,identity)['authored_subject']==subject
            undo(cold,renamed['action'])
            assert definition(cold,family,old_key)['authored_subject']==subject
            assert 'Independent declaration lifetime note.' in str(cold.call('inspect',source_offset=12))
            undo(cold,note['action'])
            removed=act(cold,'target.'+stem+'.remove',old_key)
            recreated=act(cold,'target.'+stem+'.add',add)
            assert definition(cold,family,old_key)['authored_subject']!=subject
            undo(cold,recreated['action']);undo(cold,removed['action'])
            assert definition(cold,family,old_key)['authored_subject']==subject
            undo(cold,created['action'])
            assert cold.ready()['revision']==base and source(cold)==original
        assert not any(work.values()),'cold reopen replayed accepted analysis'
