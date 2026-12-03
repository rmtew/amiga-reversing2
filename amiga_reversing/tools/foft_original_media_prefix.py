"""Qualified FoFT cold original-media prefix for member-scoped scenarios."""
from __future__ import annotations

import hashlib
import json
from contextlib import contextmanager

from amiga_reversing.disasm.disk_set import DiskSet

from .copperline_control import CopperlineProcess
from .copperline_runtime import payload_at_pc, run_scenario, wait_for_pc
from .foft_original_media_inputs import CONTRACT
from .original_media_preflight import inspect_file, preflight_inputs
from .runtime_analysis import member_analysis_scope


def checked_inputs(root, rom, disk, binary):
    target = root / 'targets' / CONTRACT.target
    report = preflight_inputs(CONTRACT, target_dir=target, project_root=root,
        rom_path=rom, media_paths={'game-disc': disk}, binary_path=binary)
    if not report['input_contract_satisfied']:
        raise ValueError('FoFT original-media inputs are not all verified: ' + json.dumps(report['files']))
    owner = DiskSet.load(target, project_root=root)
    if owner.revision != report['revision']:
        raise ValueError('FoFT owner changed after input preflight')
    values, _, _ = owner.recover({'game-disc': str(disk)})
    return owner, values, report


@contextmanager
def foft_analysis_source(args, *, project_root, binary):
    """Only the reviewed independent main member feeds canonical compilation."""
    if (args.target != CONTRACT.target or args.original_media_prefix != 'foft'
            or args.state_directory is None or args.state_directory.exists()
            or args.state_directory.resolve().is_relative_to((project_root/'targets'/CONTRACT.target).resolve())):
        raise ValueError('FoFT prefix needs its canonical target and fresh private state directory')
    owner, values, _ = checked_inputs(project_root, args.rom, args.floppy0, binary)
    with member_analysis_scope(owner, 'main', values) as (source, _subject):
        yield source


def run_foft_original_media_session(session, scenario):
    from .copperline_session import ROOT
    if (scenario.get('target_id') != CONTRACT.target or scenario.get('original_media_prefix') != 'foft'
            or scenario.get('start_observable') != 'original_media_handoff'
            or scenario.get('direct_payload_contract') is not None
            or not scenario.get('phases')
            or any(p.get('transition', 'continue') != 'continue' for p in scenario['phases'])):
        raise ValueError('FoFT prefix requires canonical natural-execution phases')
    owner, values, preflight = checked_inputs(ROOT, session.rom_path, session.floppy0, session.binary_path)
    expected_revision = owner.revision
    subject = {'target_id': CONTRACT.target, 'analysis_member_id': 'main',
        'artifact_sha256': owner.members['main']['sha256'], 'context': dict(owner.members['main']['context'])}
    if (scenario.get('analysis_member_id') != 'main' or scenario.get('member_subject') != subject
            or scenario.get('member_revision') != expected_revision
            or session.target_payload_path.read_bytes() != values['main']):
        raise ValueError('Compiled FoFT scenario differs from its canonical main member/revision')
    output = session.state_directory / 'foft-original-media'
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    report = {'kind': 'foft_original_media_scenario', 'status': 'incomplete',
        'revision': expected_revision, 'member_subject': subject, 'preflight': preflight,
        'loaded_payloads': [], 'machine_profile': 'a500ocs_512k',
        'mount_provenance': {'contract_role': 'pinned_original_input',
            'actual_path': str(session.floppy0.resolve()), 'write_protected': True},
        'guest_memory_writes': 0, 'guest_register_writes': 0,
        'media_rebuild_verified': False, 'all_placement_coverage': None}

    def save():
        (output/'receipt.json').write_text(json.dumps(report, indent=2)+'\n')

    save()
    try:
        with CopperlineProcess(str(session.binary_path), rom=str(session.rom_path),
                floppy=str(session.floppy0), machine_profile='a500ocs_512k') as process:
            client = process.client
            for source in CONTRACT.sources:
                stop = wait_for_pc(client, source.load_address, 120)
                report['loaded_payloads'].append({'member': source.member, 'observation': stop,
                    'runtime_base': source.load_address, 'source_offset': 0, 'byte_exact': False})
                save()
                if stop['status'] != 'hit' or client.read_memory(source.load_address, source.size) != values[source.member]:
                    raise ValueError('FoFT natural loaded-byte handoff failed: '+source.member)
                report['loaded_payloads'][-1].update(byte_exact=True, size=source.size, sha256=source.sha256)
                save()
            boundary = {'kind': 'normal_media_prefix', 'memory_write': None,
                'register_write': None, 'reverse_anchor': None, 'replay_across_prefix': False}
            observer = None
            if any('loaded_member' in p for p in scenario['phases']):
                from .runtime_loaded_member import LoadedMemberObserver
                observer = LoadedMemberObserver(owner, values, 'main', expected_revision)
            result = run_scenario(client, scenario, session.target_payload_path,
                                  lambda: boundary, trace_directory=output,
                                  **({'loaded_member_observer': observer} if observer else {}))
            # A rejected terminal mapping must not discard the actual earlier
            # stop/observer failure. This is diagnostic data, not an identity.
            report['observation'] = {'status': 'incomplete', 'scenario': result}
            save()
            regs = client.registers()
            selected_payload = session.target_payload_path
            terminal_member = None
            expected_base = 0x800
            view = {'source_start': 0, 'source_end': len(values['main']), 'base_addr': 0x800}
            last = scenario['phases'][-1]
            if (observer and last.get('runtime_member_plan') is not None
                    and len(result['phases']) == len(scenario['phases'])
                    and all(p['status'] == 'hit' for p in result['phases'])):
                selected_payload = observer.payload_path(last, selected_payload)
                terminal_member = last['runtime_member_plan']
                view = last['runtime_view']
                expected_base = view['base_addr']-view['source_start']
            from .runtime_identity import terminal_identity_view
            view = terminal_identity_view(scenario, result, regs['pc'], view)
            if observer:
                observer.guard(last if terminal_member is not None else {'runtime_view': view})
            identity = payload_at_pc(client, selected_payload, regs['pc'], runtime_view=view)
            complete = (len(result['phases']) == len(scenario['phases'])
                and all(p['status'] == 'hit' for p in result['phases'])
                and identity['status'] == 'pc_matched'
                and int(identity['runtime_base'], 0) == expected_base)
            report.update(status='ok' if complete else 'incomplete', backend='copperline',
                observation={'status': 'ok' if complete else 'incomplete', 'pc': hex(regs['pc']),
                    'sp': hex(regs['sp']), 'memory_pc': client.read_memory(regs['pc'],16).hex(),
                    'scenario': result, 'active_execution': {'payload': identity, 'identity_view': view,
                        **({'runtime_member_plan': last['runtime_member_plan']}
                           if terminal_member is not None else {})},
                    'reverse_boundary': boundary,
                    'original_media_handoff': {'kind': 'normal_input',
                        'loaded_payloads': report['loaded_payloads'], 'member_subject': subject}})
    except Exception as exc:
        report.update(status='failed', error=str(exc))
    finally:
        report['inputs_after'] = {'rom': inspect_file(session.rom_path, CONTRACT.rom),
            'runtime': inspect_file(session.binary_path, CONTRACT.runtime),
            'media': inspect_file(session.floppy0, CONTRACT.media[0][1])}
        if (any(v['status'] != 'verified' for v in report['inputs_after'].values())
                or DiskSet.load(owner.root, project_root=owner.project_root).revision != expected_revision
                or hashlib.sha256(session.target_payload_path.read_bytes()).hexdigest() != subject['artifact_sha256']):
            report.update(status='failed', error='FoFT inputs or member revision changed during execution')
        save()
    return report
