"""Accepted source lookup must replace discovery, not fabricate runtime evidence."""
import json
import pytest
from tests.restore_workflow.fixture import ROOT, project_fixture, real_server
from tests.restore_workflow.run import Session


def test_compile_current_accepted_rows_without_analysis(tmp_path):
    from amiga_reversing.disasm.restoration_current import open_current
    from amiga_reversing.disasm.restoration_probe_source import FrozenProbeSource
    from amiga_reversing.tools.copperline_session import compile_scenario
    from tests.restore_workflow.fixture import watch_ordinary_work
    with project_fixture() as fixture, real_server() as origin:
        c=Session(origin,fixture);c.call('state',migrate_current_definitions=True)
        current=open_current(fixture['root'],project_root=ROOT)
        provider=FrozenProbeSource(current,fixture['target'],current.revision)
        # The public fixture entry has a contiguous accepted code window.
        path=tmp_path/'scenario.json';path.write_text(json.dumps({
            'schema_version':1,'identifier':'frozen-source','target_id':fixture['target'],
            'phases':[{'name':'boot','observable':'direct_payload_handoff'},
                      {'name':'entry','breakpoint_stable_key':'s0:00000000:instruction','wait_seconds':1}]}))
        with watch_ordinary_work() as work:
            result=compile_scenario(fixture['target'],path,tmp_path/'compiled.json',accepted_source=provider)
        assert not any(work.values()),work
        assert result['phases'][0]['breakpoint_address']==0x1000
        assert result['source_binding']['subject_revision']==current.revision
        bad=json.loads(path.read_text());bad['phases'][1]['breakpoint_stable_key']='s0:0000001C:instruction'
        path.write_text(json.dumps(bad))
        with pytest.raises(ValueError,match='accepted|instruction|canonical'):
            compile_scenario(fixture['target'],path,tmp_path/'bad.json',accepted_source=provider)


def test_changed_contract_refuses_before_probe_receipt_publication(tmp_path,monkeypatch):
    from tests.restore_workflow.machine_probe import ASM,scenario,contract
    from tests.restore_workflow.cases import OperationRefusal
    from amiga_reversing.disasm import restoration_verification as rv
    asm=tmp_path/'machine.s';asm.write_text(ASM)
    with project_fixture(source_path=asm,load_address=0x20000) as fixture, real_server() as origin:
        c=Session(origin,fixture);head=c.call('state',migrate_current_definitions=True)['revision']
        proof=c.call('verify',expected_revision=head)
        identifier='changed-contract-'+fixture['target']
        cp=ROOT/'runtime/direct_payload_contracts'/(identifier+'.json')
        sp=ROOT/'runtime/scenarios'/(identifier+'.json')
        definition=contract(fixture['target'],identifier,fixture['original'].read_bytes())
        cp.write_text(json.dumps(definition));sp.write_text(json.dumps(scenario(fixture['target'],identifier,revision=head)))
        monkeypatch.setenv('COPPERLINE_ROM',str(tmp_path/'rom'));(tmp_path/'rom').write_bytes(b'unit-only')
        monkeypatch.setattr(rv,'resolve_binary',lambda _:tmp_path/'tool')
        from amiga_reversing.tools import copperline_releases as releases
        monkeypatch.setattr(releases,'identify',lambda _:('test',{'executable_sha256':'unit-tool'}))
        monkeypatch.setattr(releases,'file_sha256',lambda _:'unit-tool')
        def changed(session):
            cp.write_text(json.dumps({**definition,'entrypoint':0x20002}))
            return {'status':'ok','observation':{'scenario':{'phases':[]}}}
        monkeypatch.setattr(rv,'run_session',changed)
        before=set(rv._directory(fixture['target']).glob('*.json'))
        try:
            with pytest.raises(OperationRefusal,match='contract changed'):
                c.call('probe',expected_revision=head,verification_id=proof['receipt_id'],question='Mutation control?',scenario=sp.name)
            assert set(rv._directory(fixture['target']).glob('*.json'))==before
            assert c.ready()['revision']==head
        finally:cp.unlink(missing_ok=True);sp.unlink(missing_ok=True)


def test_harness_machine_preflight_reports_missing_and_exact_inputs(tmp_path,monkeypatch):
    from tests.restore_workflow.machine_probe import prerequisites
    from amiga_reversing.tools import copperline_session
    import hashlib

    monkeypatch.delenv('COPPERLINE_ROM',raising=False)
    def unavailable(_):raise FileNotFoundError('not provisioned')
    monkeypatch.setattr(copperline_session,'resolve_binary',unavailable)
    missing=prerequisites()
    assert missing['status']=='unavailable' and len(missing['errors'])==2
    rom=tmp_path/'owner-rom';rom.write_bytes(b'public preflight fixture ROM identity, not a boot ROM')
    executable=tmp_path/'reviewed-tool';executable.write_bytes(b'public tool identity fixture, not executable')
    monkeypatch.setenv('COPPERLINE_ROM',str(rom))
    monkeypatch.setattr(copperline_session,'resolve_binary',lambda _:executable)
    ready=prerequisites()
    assert ready['status']=='available' and not ready['errors']
    assert ready['inputs']=={name:{'size':len(path.read_bytes()),'sha256':hashlib.sha256(path.read_bytes()).hexdigest()}
        for name,path in [('boot_rom',rom),('executable',executable)]}
    assert prerequisites(expected=ready['inputs'])['status']=='available'
    rom.write_bytes(bytes([rom.read_bytes()[0]^1])+rom.read_bytes()[1:])
    assert prerequisites(expected=ready['inputs'])['status']=='unavailable'
    rom.unlink()
    assert prerequisites()['status']=='unavailable'


def test_integrated_preflight_stops_before_inventory_or_native_admission(monkeypatch):
    from tests.restore_workflow import machine_probe, run
    missing = {'status':'unavailable','inputs':{},'errors':['reviewed input absent']}
    monkeypatch.setattr(machine_probe, 'prerequisites', lambda **_: missing)
    def forbidden():
        raise AssertionError('expensive qualification began before required input preflight')
    monkeypatch.setattr(run, 'qualification_inputs', forbidden)
    monkeypatch.setattr(run, 'inventory', forbidden)
    result = run.run(implementation='current', run_compatibility=True)
    assert result['status'] == 'fail' and result['execution'] == 'required_input_preflight_refused'
    assert result['machine_prerequisites'] == missing
    assert all(c['execution'] == 'unexecuted_required_input_preflight' for c in result['cases'])
    assert not any(c['correctness'] == 'pass' for c in result['cases'])
