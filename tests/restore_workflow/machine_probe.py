"""Public synthetic payload, real owned Copperline; no game/runtime-state export."""
import hashlib
import json
import os
import shutil
import tempfile
from unittest.mock import patch
from pathlib import Path

from tests.restore_workflow.fixture import ROOT,project_fixture,fresh_server

ASM=' SECTION code,code\n ORG $20000\nentry:\n moveq #7,d0\n nop\n nop\n nop\n nop\n nop\n nop\n addq.w #1,d0\npark:\n bra.s park\n dcb.b 494,0\n'


def prerequisites(*, expected=None):
    """Fail early without admitting fixtures or launching a machine.

    Identity is recorded, never substituted: an AROS image is not a Kickstart
    1.3 result. The owner supplies the legal ROM; this does not acquire media.
    """
    from amiga_reversing.tools.copperline_session import resolve_binary

    result = {"status": "unavailable", "inputs": {}, "errors": []}
    paths = {}
    rom = os.environ.get("COPPERLINE_ROM")
    if rom:
        paths["boot_rom"] = Path(rom)
    else:
        result["errors"].append("COPPERLINE_ROM is not configured")
    try:
        paths["executable"] = resolve_binary(None)
    except Exception as error:
        result["errors"].append("reviewed Copperline executable unavailable: " + type(error).__name__)
    for name, path in paths.items():
        try:
            data = path.read_bytes()
            if not data:
                raise ValueError("empty input")
            result["inputs"][name] = {"size":len(data), "sha256":hashlib.sha256(data).hexdigest()}
        except (OSError, ValueError) as error:
            result["errors"].append(name + " unreadable: " + type(error).__name__)
    if expected is not None:
        if set(expected) != {'boot_rom','executable'}:
            result['errors'].append('reviewed machine input identity set is incomplete')
        for name, identity in expected.items():
            if result['inputs'].get(name) != identity:
                result['errors'].append(name + ' differs from the reviewed machine input identity')
    if not result["errors"]:
        result["status"] = "available"
    return result


def scenario(target,identifier,*,owner=None,revision=None):
    return {'schema_version':1,'identifier':identifier,'target_id':target,'direct_payload_contract':identifier,
        **({'analysis_member_id':owner} if owner else {}),**({'source_revision':revision} if revision else {}),
        'phases':[{'name':'boot','observable':'direct_payload_handoff'},
            {'name':'before_add','breakpoint_stable_key':'s0:0000000E:instruction','wait_seconds':1,'capture':{'registers':['d0']}},
            {'name':'after_add','breakpoint_stable_key':'s0:00000010:instruction','wait_seconds':1,'capture':{'registers':['d0']}}]}


def contract(target,identifier,data):
    return {'identifier':identifier,'target_id':target,'payload_sha256':hashlib.sha256(data).hexdigest(),
        'load_address':0x20000,'entrypoint':0x20000,'entry_registers':{'d0':0},
        'handoff_marker_address':0x7fff8,'handoff_marker_value':0x48414e44}


def _run_probe(c,head,proof,data,*,owner=None,overlap=False):
    from tests.restore_workflow.cases import check,OperationRefusal
    from amiga_reversing.disasm import restoration_verification as verification
    identifier='current-machine-'+c.fixture['target']
    scenario_path=ROOT/'runtime/scenarios'/(identifier+'.json')
    contract_path=ROOT/'runtime/direct_payload_contracts'/(identifier+'.json')
    scenario_path.parent.mkdir(parents=True,exist_ok=True);contract_path.parent.mkdir(parents=True,exist_ok=True)
    definition=scenario(c.fixture['target'],identifier,owner=owner,revision=head)
    payload_contract=contract(c.fixture['target'],identifier,data)
    scenario_path.write_text(json.dumps(definition));contract_path.write_text(json.dumps(payload_contract))
    args=dict(expected_revision=head,verification_id=proof['receipt_id'],
        question='Observe D0=7 before add and D0=8 after it, within the exact accepted source context.',
        scenario=scenario_path.name,**({'member_id':owner} if owner else {}))
    def refused(fragment,**changes):
        try:c.call('probe',**{**args,**changes})
        except OperationRefusal as error:check(fragment in str(error),'wrong refusal: '+str(error))
        else:raise AssertionError('invalid machine scope/identity was admitted')
    calls=[];run=verification.run_session
    def counted(*a,**k):calls.append(True);return run(*a,**k)
    try:
        with patch.object(verification,'run_session',counted):
            refused('stale',expected_revision='0'*64)
            for mutation,fragment in (({'target_id':'wrong'},'canonical'),
                    ({'analysis_member_id':'wrong'},'canonical owner'),
                    ({'source_revision':'0'*64},'stale'),
                    ({'original_media_prefix':'foft'},'canonical')):
                scenario_path.write_text(json.dumps({**definition,**mutation}));refused(fragment)
            bad=json.loads(json.dumps(definition));bad['phases'][1]['breakpoint_stable_key']='s0:00000012:instruction'
            scenario_path.write_text(json.dumps(bad));refused('instruction')
            scenario_path.write_text(json.dumps(definition))
            contract_path.write_text(json.dumps({**payload_contract,'load_address':0x21000}));refused('mapping')
            contract_path.write_text(json.dumps(payload_contract))
            if owner is not None:
                refused('complete canonical',member_id='return_view')
                refused('executable',member_id='palette')
                alternate={**definition,'analysis_member_id':'overlay'}
                scenario_path.write_text(json.dumps(alternate))
                refused('canonical member verification',member_id='overlay')
                scenario_path.write_text(json.dumps(definition))
            # Authenticate the bytes actually consumed, not a caller's copy
            # of a positive receipt. Same-size mutation is still a refusal.
            saved=proof
            if owner is not None:
                saved=verification.load_receipt(c.fixture['target']+'__member__'+owner,proof['member_verification_id'])
            rebuilt=Path(saved['rebuilt_path']);original=rebuilt.read_bytes()
            try:
                rebuilt.write_bytes(bytes([original[0]^1])+original[1:])
                refused('changed')
            finally:rebuilt.write_bytes(original)
            check(not calls,'negative preflight launched an emulator')
            if overlap:
                from concurrent.futures import ThreadPoolExecutor
                from threading import Event
                from amiga_reversing.tools.copperline_control import CopperlineProcess
                from tests.restore_workflow.fixture import watch_ordinary_work
                from tests.restore_workflow.cases import mutate,source
                entered,released=Event(),Event();enter=CopperlineProcess.__enter__
                def gated(process):
                    value=enter(process) # genuine owned emulator is alive
                    entered.set()
                    if not released.wait(15):
                        process.__exit__(None,None,None)
                        raise AssertionError('foreground did not release live machine')
                    return value
                with watch_ordinary_work() as work, patch.object(CopperlineProcess,'__enter__',gated), ThreadPoolExecutor() as executor:
                    pending=executor.submit(c.call,'probe',**args)
                    try:
                        check(entered.wait(15),'probe did not reach real emulator gate')
                        foreground=type(c)(c.origin,c.fixture);foreground.requests=c.requests
                        mutate(foreground,'comment.edit',{'text':'Foreground save during owned machine observation.'},offset=14)
                        newer=foreground.ready()['revision']
                        check(newer!=head,'foreground save did not advance while emulator was live')
                    finally:released.set()
                    result=pending.result(timeout=30)
                check(result['is_current'] is False and result['frozen_revision']==head,'old observation certified newer save')
                with fresh_server() as (origin,read_work):
                    fresh=type(c)(origin,c.fixture);fresh.requests=c.requests
                    check('Foreground save during owned machine observation.' in source(fresh),'foreground save lost after fresh reopen')
                # The scenario is updated to isolate stale receipt rejection,
                # rather than accidentally failing its old revision selector.
                scenario_path.write_text(json.dumps({**definition,'source_revision':newer}))
                refused('stale',expected_revision=newer)
                scenario_path.write_text(json.dumps(definition))
            else:
                with fresh_server() as (origin,work):
                    fresh=type(c)(origin,c.fixture);fresh.requests=c.requests
                    result=fresh.call('probe',**args)
            check(not any(work.values()),'machine compile replayed/discovered analysis: '+repr(work))
        check(result['status']=='observed','real machine did not observe both canonical anchors: '+repr(result))
        check(result['source_binding']['subject_revision']==head,'machine lost exact source revision')
        check(result['source_binding']['canonical_owner']==owner,'machine changed canonical owner')
        check(result['runtime_identity']['version']=='1.3.0','unexpected runtime release')
        check(result['handoff']['status']=='verified' and result['handoff']['size']==len(data) and
              result['handoff']['payload_sha256']==hashlib.sha256(data).hexdigest(),'whole payload handoff was not verified')
        values=[o['capture']['registers']['d0'] for o in result['outcomes']]
        values=[int(v,0) if isinstance(v,str) else v for v in values]
        check(values==[7,8],'machine reached anchors without the actual expected computation: '+repr(values))
        return {'status':result['status'],'receipt_id':result['receipt_id'],
            'runtime_version':result['runtime_identity']['version'],
            'canonical_owner':owner,'observed_d0':values,'payload_bytes':len(data),
            'payload_sha256':hashlib.sha256(data).hexdigest(),'ordinary_work':dict(work),
            'scope_and_receipt_negatives':True,'fresh_read_or_compile':True,
            'foreground_save_while_machine_alive':overlap,
            'older_frozen_result_does_not_certify_newer_revision':overlap,
            'launch_scope':'synthetic direct-payload handoff; not original-media cold boot'}
    finally:
        scenario_path.unlink(missing_ok=True);contract_path.unlink(missing_ok=True)


def raw_machine_probe(parent):
    if not os.environ.get('COPPERLINE_ROM'):raise ValueError('real machine qualification requires a legal local COPPERLINE_ROM')
    with tempfile.TemporaryDirectory() as folder:
        asm=Path(folder)/'machine.s';asm.write_text(ASM)
        with project_fixture(source_path=asm,load_address=0x20000) as fixture:
            c=type(parent)(parent.origin,fixture);c.requests=parent.requests
            head=c.call('state',migrate_current_definitions=True)['revision']
            proof=c.call('verify',expected_revision=head)
            return _run_probe(c,head,proof,fixture['original'].read_bytes(),overlap=True)


def disk_machine_probe(parent,folder):
    from tests.test_disk_set import fixture
    from amiga_reversing.disasm.c_backend import assemble_platform_source_text_with_c_backend
    data,_=assemble_platform_source_text_with_c_backend('amiga-raw',ASM,project_root=ROOT)
    root=Path(tempfile.mkdtemp(prefix='current_disk_machine_',dir=ROOT/'targets'));root.rmdir()
    _,root,paths,_=fixture(folder,project_root=ROOT,target_name=root.name,main_data=data,main_text=ASM,return_offset=4,
        context_overrides={'main':{'load_address':0x20000,'entrypoint':0x20000},
            'return_view':{'load_address':0x20004,'entrypoint':0x20004},
            'overlay':{'load_address':0x20000,'entrypoint':0x20000}})
    try:
        c=type(parent)(parent.origin,{'target':root.name,'root':root});c.requests=parent.requests
        head=c.call('state',migrate_current_definitions=True,media_paths=paths)['revision']
        member=Path(folder)/'main.bin';member.write_bytes(data)
        proof=c.call('verify_member',expected_revision=head,member_id='main',input_mode='member',member_paths={'main':str(member)})
        return _run_probe(c,head,proof,data,owner='main')
    finally:shutil.rmtree(root)


def disk_machine_probe_case(parent):
    with tempfile.TemporaryDirectory() as folder:
        return disk_machine_probe(parent,Path(folder))
