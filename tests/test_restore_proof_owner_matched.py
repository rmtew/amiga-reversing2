"""Matched owned public fixture corpus; no admission/replay credit on restore."""
import contextlib,json,os,shutil
from pathlib import Path
import pytest
from tests import test_restore_propagation_latency as live
from tests.test_restore_append_region_frontier import Client
from tests.restore_workflow.fixture import ROOT

@pytest.mark.parametrize('disk',[False,True])
@pytest.mark.parametrize('mode',['mutable','pinned'])
def test_matched_normal_save_and_actual_current_views(tmp_path,disk,mode,monkeypatch,record_property):
    folder=Path(os.environ['RESTORE_PROOF_CORPUS'])/f'{mode}-{disk}';restore=os.environ.get('RESTORE_PROOF_RESTORE')=='1'
    folder.mkdir(parents=True,exist_ok=True);original=live.caller_entry_case
    captured=False
    @contextlib.contextmanager
    def fixture(ignored,kind,code):
        nonlocal captured
        if restore:
            meta=json.loads((folder/'fixture.json').read_text());f=meta['fixture'];root=Path(f['root'])
            if root.parent!=ROOT/'targets' or not root.name.startswith('amiga_restore_contract_') and not root.name.startswith('restore_entry_caller_'):raise ValueError('not owned fixture')
            if root.exists():raise ValueError('refuse overwrite of an existing project')
            shutil.copytree(folder/'store',root)
            f={**f,'root':root,'original':Path(f['original']),'raw':bytes.fromhex(f['raw'])}
            try:yield f,meta['start']
            finally:
                from tests.restore_workflow.fixture import server
                server._LISTING_PROJECTION_SERVICE.reset();shutil.rmtree(root)
        else:
            (folder/'inputs').mkdir(exist_ok=True)
            with original(folder/'inputs',kind,code) as pair:yield pair
    class Capture(Client):
        def call(self,operation,**kw):
            nonlocal captured
            ready=(mode=='mutable' and kw.get('migrate_current_definitions') or mode=='pinned' and ('input_authority' in kw or 'tool_authority' in kw))
            if restore and operation=='state':
                # This is an already admitted test snapshot, not a request to
                # re-admit or reseal it. The normal state/open path must work.
                kw={k:v for k,v in kw.items() if k not in ('migrate_current_definitions','storage_backend','input_authority','tool_authority')}
            response=super().call(operation,**kw)
            if operation=='state' and ready and not captured:
                if restore:
                    assert response['revision']==json.loads((folder/'fixture.json').read_text())['revision']
                else:
                    f=self.fixture;shutil.copytree(f['root'],folder/'store')
                    serial={k:str(v) if isinstance(v,Path) else v.hex() if isinstance(v,bytes) else v for k,v in f.items()}
                    (folder/'fixture.json').write_text(json.dumps({'fixture':serial,'start':58,'revision':response['revision']}))
                captured=True
            return response
    monkeypatch.setattr(live,'caller_entry_case',fixture);monkeypatch.setattr(live,'Client',Capture)
    if restore:
        from amiga_reversing.tools import definition_checkpoint as dc
        def forbidden(*a,**kw):raise AssertionError('matched corpus replayed/admitted native owner')
        monkeypatch.setattr(dc,'migrate',forbidden)
    try:
        if os.environ.get('RESTORE_PROOF_WORK')=='1':
            from tests.restore_workflow.scope import measured
            with measured(read_sets=True,allocation_counts=True,separate_jobs=True) as work:
                try:live.test_normal_caller_save_to_current_views(tmp_path,disk,mode,64,record_property)
                finally:record_property('matched_work',json.dumps(work))
        else:live.test_normal_caller_save_to_current_views(tmp_path,disk,mode,64,record_property)
    finally:assert captured,'matched corpus never reached its admitted base'
