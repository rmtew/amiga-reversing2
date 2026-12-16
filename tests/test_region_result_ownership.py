"""Rejected result-sealing feasibility; not a production acceptance gate."""
from unittest.mock import patch
import pytest
from amiga_reversing.tools import definition_components as cc,definition_physical_policy as physical,definition_resources as resources,source_definition_records as records
from tests.restore_workflow.fixture import real_server
from tests.restore_workflow.persistent_session import fixture_case,field_batch
from tests.restore_workflow.run import Session


def candidate_constructor():
    """Non-operational prototype: same producer and writer, owned semantic DOM.

    Rejected for inconsistent end-to-end clocks; no service imports this.
    Cold diagnostic/dependency rows retain their existing component boundary.
    """
    parent=records.AcceptedRegionResult.__init__
    def closed(self,*a,**kw):
        parent(self,*a,**kw)
        self.binding,self.region,self.selected=(resources.freeze(v) for v in (self.binding,self.region,self.selected))
        self.before_imports,self.after_imports=(resources.freeze(v) for v in (self.before_imports,self.after_imports))
        native=self.native
        for key in ('instructions','storage','effect_contract','baseline_globals','candidate_globals'):
            if key in native:native[key]=resources.freeze(native[key])
        if 'canonical_programs' in native:
            native['canonical_programs']=[{key:(value if key=='work' else resources.freeze(value))
                for key,value in program.items()} for program in native['canonical_programs']]
        self.effects.contract=native['effect_contract']
        self.effects.parts=resources.freeze({phase:{key:self.effects.contract[phase][key] for key in part}
            for phase,part in self.effects.parts.items()})
    return closed


def test_candidate_closes_actual_result_before_same_publication(tmp_path,record_property):
    with patch.object(records.AcceptedRegionResult,'__init__',candidate_constructor()),fixture_case(tmp_path,False) as (f,route),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True)['revision'];row=c.call('inspect',source_offset=6)
        stage=cc.ScopedComponentUpdate.stage;observed=[]
        def check(update,*a,**kw):
            result=stage(update,*a,**kw)
            for r in update.source_results:
                parts=[r.binding,r.region,r.selected,r.native['instructions'],r.native['storage'],r.effects.parts,
                    r.native['baseline_globals'],r.native['candidate_globals']]
                assert all(type(v) in (resources.FrozenDict,resources.FrozenList) and getattr(v,'_proof_frozen',False) for v in parts), 'native result still has mutable publication participants'
                with pytest.raises(TypeError,match='immutable definition page'):r.native['storage']['complete']=False
                identity=cc._publication_identity;calls=[]
                def visit(v):calls.append(v);return identity(v)
                with patch.object(cc,'_publication_identity',visit):physical.source_result_identity((r,))
                assert len(calls)==12,'proof rewalked the owned result instead of its twelve closed participants/containers'
                observed.append({'proof_calls':len(calls),'selected_nodes':len(r.selected)})
            return result
        with patch.object(cc.ScopedComponentUpdate,'stage',check):
            saved=c.complete(c.call('interpret_batch',expected_revision=base,entries=field_batch(row,'owned',comment='Owned result note.')))
        assert observed and 'Pair_owned' in str(c.call('inspect',source_offset=6))
        assert c.call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'])['revision']==base
        record_property('closed_region_result',observed)


def test_result_and_both_proof_keys_have_one_shared_closed_graph(tmp_path,record_property):
    """Reachable Python bytes, not allocator events or native/RSS capacity."""
    import ast,subprocess,types,sys
    from amiga_reversing.tools import source_definition_records as records
    from tests.restore_workflow.fixture import ROOT
    text=subprocess.check_output(['git','show','f1ef3ff8:amiga_reversing/tools/source_definition_records.py'],cwd=ROOT,text=True)
    cls=next(n for n in ast.parse(text).body if isinstance(n,ast.ClassDef) and n.name=='AcceptedRegionResult')
    method=next(n for n in cls.body if isinstance(n,ast.FunctionDef) and n.name=='__init__');scope=dict(records.__dict__)
    exec(compile(ast.Module(body=[method],type_ignores=[]),'<parent-result-ownership>','exec'),scope)
    parent=types.FunctionType(scope['__init__'].__code__,records.__dict__,'__init__',scope['__init__'].__defaults__)
    current=candidate_constructor();rows={}
    def size(value):
        seen=set();stack=[value];total=0
        while stack:
            v=stack.pop()
            if id(v) in seen:continue
            seen.add(id(v));total+=sys.getsizeof(v)
            if isinstance(v,dict):stack.extend(v.keys());stack.extend(v.values())
            elif isinstance(v,(list,tuple,set,frozenset)):stack.extend(v)
            elif type(v).__name__=='_ProofOwnerReference':stack.append(v._owner)
        return total,len(seen)
    with fixture_case(tmp_path,False) as (f,route),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True)['revision'];stage=cc.ScopedComponentUpdate.stage
        for label,constructor in [('old',parent),('new',current)]:
            def observe(update,*a,**kw):
                result=stage(update,*a,**kw)
                for r in update.source_results:
                    a=physical.source_result_identity((r,));b=physical.source_result_identity((r,))
                    owned={key:getattr(r,key) for key in ('binding','region','selected','native','before_imports','after_imports')}
                    owned['effects']={'parts':r.effects.parts,'contract':r.effects.contract}
                    count=size({'producer':owned,'logical_key':a,'staged_key':b})
                    rows[label]={'reachable_bytes':count[0],'unique_objects':count[1]}
                return result
            row=c.call('inspect',source_offset=6)
            with patch.object(records.AcceptedRegionResult,'__init__',constructor),patch.object(cc.ScopedComponentUpdate,'stage',observe):
                saved=c.complete(c.call('interpret_batch',expected_revision=base,entries=field_batch(row,label+'_memory',comment=label+' memory note.')))
            if label=='new':
                from tests.restore_workflow.cases import clean_reopen_agreement
                clean_reopen_agreement(c)
            assert c.call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'])['revision']==base
        record_property('result_proof_python_graph',rows)
        assert rows['new']['reachable_bytes']<rows['old']['reachable_bytes'] and rows['new']['unique_objects']<rows['old']['unique_objects']
