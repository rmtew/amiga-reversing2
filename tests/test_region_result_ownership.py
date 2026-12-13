"""Native solve output has one closed operation-owned publication lifetime."""
from unittest.mock import patch
from amiga_reversing.tools import definition_components as cc,definition_physical_policy as physical,definition_resources as resources
from tests.restore_workflow.fixture import real_server
from tests.restore_workflow.persistent_session import fixture_case,field_batch
from tests.restore_workflow.run import Session


def test_normal_region_result_is_closed_once_before_publication(tmp_path,record_property):
    with fixture_case(tmp_path,False) as (f,route),real_server() as origin:
        c=Session(origin,f);base=c.call('state',migrate_current_definitions=True)['revision'];row=c.call('inspect',source_offset=6)
        stage=cc.ScopedComponentUpdate.stage;observed=[]
        def check(update,*a,**kw):
            result=stage(update,*a,**kw)
            for r in update.source_results:
                parts=[r.binding,r.region,r.selected,r.native['instructions'],r.native['storage'],r.effects.parts,
                    r.native['baseline_globals'],r.native['candidate_globals']]
                assert all(type(v) in (resources.FrozenDict,resources.FrozenList) and getattr(v,'_proof_frozen',False) for v in parts), 'native result still has mutable publication participants'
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
