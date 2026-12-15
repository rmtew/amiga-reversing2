"""The eleven 2db770d9 greens lost by a2, plus independent composition.

These execute the original normal CLI/server scenarios and all their original
assertions, rather than crediting neighbouring unit or component positives.
"""
import json
from types import SimpleNamespace
import pytest
from tests.restore_workflow.run import run
from amiga_reversing.tools import definition_owned_program as owned

LOST=(
    'rename','record_binding','callers_shared_storage','retained_layout_metadata',
    'retained_element_reference','retained_execution_views','retained_observation_views',
    'retained_memory_regions','retained_hardware_inputs','retained_scoped_routes','retained_record_ranges',
)
CONTROL='concurrent_semantic_independent'

@pytest.fixture(scope='module')
def regression_report(tmp_path_factory):
    result=run(case_ids=set(LOST)|{CONTROL},implementation='append')
    path=tmp_path_factory.mktemp('normal-regression')/'receipt.json'
    path.write_text(json.dumps(result,indent=2)+'\n')
    assert result['inputs_stable'] and result['native_backend_identity_stable']
    return result,path

@pytest.mark.parametrize('case_id',(*LOST,CONTROL))
def test_last_green_normal_workflow(regression_report,case_id,record_property):
    report,path=regression_report
    row=next(r for r in report['cases'] if r['id']==case_id)
    record_property('normal_workflow',json.dumps(row))
    record_property('receipt',str(path))
    assert row['correctness']=='pass',row.get('reason',row)

@pytest.mark.parametrize('fault',['missing','incomplete','scope','input','backend'])
def test_owned_observation_authority_never_fills_unknown(fault):
    header={'input':{'size':44,'sha256':'input'},'backend_sha256':'native'}
    provenance={'primary_contributions':'accepted-physical-participant-v1',**header}
    group={'path':[owned.PROOFS],'schema':owned.SCHEMA,'kind':'paged-list','page_size':1,'complete':True,'scope':[0,44]}
    current=SimpleNamespace(manifest={'header':header,'groups':{owned.PROOFS:group}})
    assert owned.observation_authority(current,provenance)
    if fault=='missing':current.manifest['groups'].clear()
    elif fault=='incomplete':group['complete']=False
    elif fault=='scope':group['scope']=[0,43]
    elif fault=='input':provenance['input']={'size':44,'sha256':'changed'}
    else:provenance['backend_sha256']='changed'
    with pytest.raises(ValueError,match='observation authority'):
        owned.observation_authority(current,provenance)
    assert not owned.observation_authority(current,{'schema':'restore-source-dependencies-v1'})
