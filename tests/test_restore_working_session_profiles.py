"""Paired qualification of the existing live case, never default authorization."""
import json
import os
from pathlib import Path

import pytest

from tests.restore_workflow.cases import ContractFailure
from tests.restore_workflow.fixture import ROOT, real_server
from tests.restore_workflow.run import Session
from tests.restore_workflow.working_session import working_session


@pytest.mark.parametrize('routing',[None,'source-routes-v2'],ids=['default','admitted'])
def test_raw_live_working_session_profile(routing,record_property):
    with real_server() as origin:
        parent=Session(origin,{'root':ROOT/'targets'/'unused','target':'unused'})
        try:evidence=working_session(parent,source_routing=routing,raw_only=True)
        except ContractFailure as error:evidence=error.evidence
    profile=routing or 'default'
    # Complete raw measurements stay local. No original/generated payload is
    # needed in the portable receipt; the public fixture is checked in.
    if folder:=os.environ.get('RESTORE_WORKING_PROFILE_RECEIPTS'):
        path=Path(folder);path.mkdir(parents=True,exist_ok=True)
        (path/(profile+'.json')).write_text(json.dumps(evidence,sort_keys=True,indent=2)+'\n')
    compact=[]
    for s in evidence['samples']:
        compact.append({k:s.get(k) for k in ('unrelated_code','unrelated_types','overlapping_control',
            'fixture_source_sha256','fixture_metadata_sha256','admission_seconds','diff_seconds',
            'discarded_work','retried_work','useful_overlap_seconds','failures')})
    record_property('profile',{'source_routing':profile,'samples':compact,'failures':evidence['failures']})
    assert evidence['failures']==[],evidence['failures']
