"""Selected naming completeness comes from exact accepted imports + native output.

Global unknown coverage is deliberately retained. These are ordinary server
saves; none of the damaged contributions may advance the committed root.
"""
import copy
from contextvars import ContextVar
import pytest
from tests.test_restore_append_region_frontier import case,Client,admit,read_current
from tests.test_restore_authored_identity import change
from tests.restore_workflow.fixture import real_server
from tests.restore_workflow.cases import OperationRefusal
from amiga_reversing.tools import definition_binding_program as bindings
from amiga_reversing.tools import definition_resources as resources


@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('damage',['unknown_site','missing_subject','wrong_owner','missing_output'])
def test_selected_type_identity_requires_exact_import_and_output_ownership(tmp_path,disk,damage,monkeypatch):
    with case(tmp_path,disk) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);base=admit(client);seen=[]
        importing=ContextVar('selected_importing',default=False)
        imports=bindings.AcceptedBindingInputs.selected_imports
        resolved=bindings.AcceptedBindingInputs.resolved
        register=bindings.register
        def selected(self,cells):
            seen.append(damage)
            assert self.coverage['source_names']=='unknown'
            if damage=='unknown_site':
                cells=copy.deepcopy(cells)
                next(iter(cells.values()))[6]['binding_coverage']='unknown'
            token=importing.set(True)
            try:return imports(self,cells)
            finally:importing.reset(token)
        def resolve(self,current,ident):
            loc,name,row=resolved(self,current,ident)
            if importing.get() and loc['group']==bindings.LABELS:
                if damage=='missing_subject':raise ValueError('missing accepted binding subject')
                if damage=='wrong_owner':loc={**loc,'target':['source',1,loc['target'][2]]}
            return loc,name,row
        def capture(current,programs,policies,**kw):
            if damage=='missing_output' and kw.get('selected_sites'):
                kw['selected_sites']={*kw['selected_sites'],(0,999999)}
            return register(current,programs,policies,**kw)
        with monkeypatch.context() as local:
            local.setattr(bindings.AcceptedBindingInputs,'selected_imports',selected)
            local.setattr(bindings.AcceptedBindingInputs,'resolved',resolve)
            local.setattr(bindings,'register',capture)
            with pytest.raises(OperationRefusal):
                change(client,start,'target.custom_struct.rename',{'previous_name':'Pair','name':'RenamedPair'})
        assert seen and client.call('state')['revision']==base
        with resources.operation():
            assert bindings.state(read_current(fixture))['source_names']=='unknown'


def test_owned_receipt_closes_reducer_enums_without_retaining_capabilities():
    from enum import Enum
    from amiga_reversing.tools.definition_publication_outcome import owned
    class Status(str,Enum):READY='ready'
    closed=owned({'status':Status.READY,'nested':[Status.READY]})
    assert type(closed['status']) is str and closed['status']=='ready'
    assert type(closed['nested'][0]) is str
    frozen=owned(resources.freeze({'nested':[Status.READY]}))
    assert type(frozen['nested'][0]) is str
    class Bad(Enum):CAPABILITY=object()
    with pytest.raises(ValueError,match='unowned'):owned({'status':Bad.CAPABILITY})


@pytest.mark.parametrize('disk,axis,count',[(False,'code',0),(False,'code',64),(False,'storage',64),
    (True,'code',0),(True,'code',64),(True,'owners',64)])
def test_selected_identity_save_views_keep_original_work_limits(tmp_path,disk,axis,count,monkeypatch,record_property):
    import json
    from tests.restore_workflow.scope import measured,set_phase
    from tests.restore_workflow.index_budget import violations
    from amiga_reversing.tools import definition_append_current as primary
    with case(tmp_path,disk,axis,count) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);base=admit(client)
        before=client.call('inspect',expected_revision=base,source_offset=start+44,include_outgoing_references=True,read_scope='current')
        pin=before['definition_root_pin']
        def no_document(*a,**kw):raise AssertionError('selected identity attempted whole-owner reconstruction')
        with monkeypatch.context() as local,measured(read_sets=True,allocation_counts=True) as work:
            local.setattr(primary.AppendCurrent,'document',no_document)
            set_phase('identity_save')
            saved=change(client,start,'target.custom_struct.rename',{'previous_name':'Pair','name':'RenamedPair'})
            set_phase('identity_current')
            now=client.call('inspect',expected_revision=saved['revision'],source_offset=start+44,include_outgoing_references=True)
        assert 'RenamedPair_second' in str(now['instructions'])
        assert 'RenamedPair_second' in str(now['outgoing_references'])
        assert now['outgoing_references']['revision']==saved['revision']
        resources_used=saved['job']['reconciliation']['ordinary_work']
        record_property('selected_identity_work',json.dumps({'disk':disk,'axis':axis,'count':count,
            'work':work,'native':resources_used,'violations':violations(work)}))
        with resources.operation():assert bindings.state(read_current(fixture))['source_names']=='unknown'
        held=client.call('inspect',expected_revision=base,source_offset=start+44,include_outgoing_references=True,
            read_scope='held_revision',definition_root_pin=pin)
        assert held['source_definition_row']==before['source_definition_row']
        assert held['outgoing_references']['items']==before['outgoing_references']['items']
        assert held['current_evidence'] is False
        assert client.call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'])['revision']==base
        assert 0<resources_used['native_allocation_calls']<=350,resources_used
        assert resources_used['native_allocation_requested_bytes']<=2768552,resources_used
        assert not violations(work),violations(work)


@pytest.mark.parametrize('disk',[False,True])
def test_selected_identity_independent_frozen_output(tmp_path,disk,record_property):
    from tests.restore_workflow.fixture import fresh_server
    from tests.test_restore_append_region_frontier import oracle
    with case(tmp_path,disk) as (fixture,start),real_server() as origin:
        client=Client(origin,fixture);base=admit(client)
        saved=change(client,start,'target.custom_struct.rename',{'previous_name':'Pair','name':'RenamedPair'})
        # Complete native generation is only a test oracle, never preparation.
        oracle(fixture)
        proof=client.call('verify',expected_revision=saved['revision'],binary_assets=True)
        assert proof['exact']
        if disk:
            assert proof['coverage']['complete']
            assemblies=[r for r in proof['members'].values() if r['kind']=='independent_assembly']
            assert assemblies and all(r['native_exact'] and r['vasm_exact'] for r in assemblies)
        else:assert proof['framework_exact']
        assert proof['definition_root_pin']['revision']==saved['revision']
        with fresh_server() as (fresh,counts):
            cold=Client(fresh,fixture)
            row=cold.call('inspect',expected_revision=saved['revision'],source_offset=start+44,include_outgoing_references=True)
            assert 'RenamedPair_second' in str(row['instructions'])
            assert 'RenamedPair_second' in str(row['outgoing_references'])
            assert cold.call('rollback',expected_revision=saved['revision'],action_id=saved['action']['action_id'])['revision']==base
        assert not any(counts.values())
        record_property('selected_identity_frozen',proof)
