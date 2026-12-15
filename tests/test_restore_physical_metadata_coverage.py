"""Metadata loans may import canonical data; they may not invent empty gaps."""
import copy,json
import pytest
from tests.restore_workflow.fixture import SOURCE,fixture_backend,project_fixture,real_server,accepted_owner,fresh_server
from tests.restore_workflow.run import Session
from tests.restore_workflow import cases
from amiga_reversing.tools import definition_owned_program as owned,definition_append_current as primary
from amiga_reversing.tools.definition_physical_participant import Claims,metadata_coverage


def prepare(c):
    cases.mutate(c,'target.custom_struct.add',{'name':'Pair','size':4,'fields':[
        {'name':'first','type':'WORD','offset':0,'size':2},{'name':'second','type':'WORD','offset':2,'size':2}]})
    cases.mutate(c,'target.data_block.layout.create',{'layout_id':'pairs','hunk':0,'source_start':28,'source_end':36,'name':'record_pairs','default_unit':'word'})


def bind(c):
    return cases.mutate(c,'target.data_block.element.set',{'layout_id':'pairs','offset':0,'width':8,'kind':'array',
        'array_count':2,'array_stride':4,'binding_kind':'custom_struct','type_id':'Pair'})


def test_normal_metadata_coverage_imports_accepted_data_without_replacing_it(monkeypatch,record_property):
    with fixture_backend('append-first'),project_fixture() as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True);prepare(c)
        base=c.ready()['revision']
        with accepted_owner(f) as current:
            key,_,before=owned.at(current,37);before=copy.deepcopy(before)
        assert before[3]==7 and before[6]['identifier_contribution']['state']=='unknown'
        frozen=c.call('export',revision=base,binary_assets=True)['package']
        def no_document(*a,**kw):raise AssertionError('metadata loan attempted whole-owner reconstruction')
        with monkeypatch.context() as local:
            local.setattr(primary.AppendCurrent,'document',no_document)
            saved=bind(c)
        assert 'Pair_second' in str(c.call('inspect',source_offset=22,expected_revision=saved['revision'],include_outgoing_references=True))
        with accepted_owner(f) as current:
            assert owned.at(current,37)[2]==before,'metadata import changed its unowned body or unknown state'
        work=saved['job']['reconciliation']['accepted_program_work']
        assert work['semantic_runs']==1 and work['native_working_set']['lookup_extent']==44
        assert work['metadata_imports']==[{'key':key,'span':[36,40],'needed':[37,40],'kind':'bytes','identifier_state':'unknown','owned_output':False}]
        cases.clean_reopen_agreement(c)
        proof=c.call('verify',expected_revision=saved['revision'],binary_assets=True);assert proof['exact']
        with fresh_server() as (fresh,_):
            cold=Session(fresh,f);cases.undo(cold,saved['action']);assert cold.ready()['revision']==base
            assert cold.call('export',revision=base,binary_assets=True)['package']==frozen
        record_property('canonical_metadata_gap',json.dumps({'work':work,'frozen_proof':proof,'unknown_body_preserved':True}))


@pytest.mark.parametrize('fault',['missing','code','symbolic','changed'])
def test_metadata_gap_requires_exact_retained_data_ownership(monkeypatch,fault):
    with fixture_backend('append-first'),project_fixture() as f,real_server() as origin:
        c=Session(origin,f);c.call('state',migrate_current_definitions=True);prepare(c)
        with accepted_owner(f) as current:
            claims=Claims(current);table=current.manifest['groups'][owned.GROUP]['chunks']
            original_floor=type(table).floor;original_read=owned.read
            def floor(self,key):
                value=original_floor(self,key)
                if self is table and key==owned.key(0,37):
                    if fault=='missing':return None
                    if fault=='code':return {**value,'source_site_size':2}
                return value
            def read(current,descriptor):
                if fault=='code':raise AssertionError('unrelated instruction payload was read')
                value=copy.deepcopy(original_read(current,descriptor))
                if fault=='symbolic':value[5]=[{'source_section_index':0,'source_offset':36}]
                return value
            monkeypatch.setattr(type(table),'floor',floor);monkeypatch.setattr(owned,'read',read)
            if fault=='changed':
                original_get=claims.get
                def get(current,key):
                    value=json.loads(json.dumps(original_get(current,key)));value['body'][2]+=1;return value
                monkeypatch.setattr(claims,'get',get)
            with pytest.raises(ValueError,match='metadata gap'):
                metadata_coverage(current,claims,[(0,0,37),(0,40,44)])
