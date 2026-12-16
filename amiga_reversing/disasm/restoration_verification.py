"""Source-bound verification and bounded observations for restoration operations.

Callers serialize target operations and check the subject revision before and after
these operations. Receipts are disposable evidence, never target facts or decisions.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import tempfile
from pathlib import Path

from amiga_reversing.disasm.binary_source import read_binary_source_bytes
from amiga_reversing.disasm.effective_metadata import effective_metadata_file
from amiga_reversing.disasm.oracle_compatibility import run_vasm_oracle
from amiga_reversing.disasm.project_paths import PROJECT_ROOT, resolve_project_paths
from amiga_reversing.disasm.reproduction import run_reproduction
from amiga_reversing.disasm.source_rendering import (
    publish_rendered_source,
    render_source_from_binary_source_or_raise,
)
from amiga_reversing.tools.copperline_control import CopperlineError, CopperlineTimeout
from amiga_reversing.tools.copperline_session import (
    HeadlessCopperlineSession,
    compile_scenario,
    resolve_binary,
    run_session,
)
from amiga_reversing.tools.direct_payload_adapter import build_boot_adf, load_contract
from amiga_reversing.disasm.behaviour_validation import LoadedSource

LOADED_SOURCE=LoadedSource(__file__)


def _hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _directory(target_id: str, *, project_root: Path | None = None) -> Path:
    # Hash untrusted identifiers rather than permitting path components.
    path = (project_root or PROJECT_ROOT) / ".runtime-state" / "restoration" / _hash(target_id.encode())
    path.mkdir(parents=True, exist_ok=True)
    return path


def _persist(target_id: str, receipt: dict, *, project_root: Path | None = None) -> dict:
    encoded = json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode()
    identity = _hash(encoded)
    directory=_directory(target_id,project_root=project_root)
    fd,temporary=tempfile.mkstemp(prefix='.receipt-',suffix='.tmp',dir=directory)
    try:
        with os.fdopen(fd,'wb') as stream:
            stream.write(encoded);stream.flush();os.fsync(stream.fileno())
        os.replace(temporary,directory/f'{identity}.json')
    finally:
        if os.path.exists(temporary):os.unlink(temporary)
    return {**receipt, "receipt_id": identity}


def verify(target_id: str, subject_revision: str, *, artifact=None) -> dict:
    """Regenerate canonical source and run the existing C/external oracle gates."""
    paths = resolve_project_paths(target_id)
    with effective_metadata_file(paths.target_dir) as metadata_path:
        rendering = render_source_from_binary_source_or_raise(
                target_id=target_id,
                binary_source=paths.binary_source,
                target_dir=paths.target_dir,
                metadata_path=metadata_path,
                project_root=PROJECT_ROOT,
                workflow_id="restoration_verify",
                artifact=artifact,
            )
    if paths.output_path is not None:
        publish_rendered_source(rendering, paths.output_path, target_id=target_id, project_root=PROJECT_ROOT)
    return verify_rendered(target_id, subject_revision, rendering,
                           read_binary_source_bytes(paths.binary_source))


def verify_rendered(target_id, subject_revision, rendering, original, *,
                    verification_target_id=None, verification_project_root=None,
                    current_definition_identity=None, current_definition_root_pin=None):
    """Run the same independent gates on one already pinned source rendering.

    Source acquisition and owner locking belong to the caller. A private frozen
    owner can use its own project root; receipts still name the live target and
    the immutable source revision, never a newer HEAD.
    """
    source, profile = rendering.source_text, rendering.listing_profile
    source_bytes = source.encode("utf-8")
    directory = _directory(target_id)
    source_path = directory / f"{_hash(source_bytes)}.s"
    if rendering.source_package is None:
        source_path.write_bytes(source_bytes)
    report = run_reproduction(
        verification_target_id or target_id,
        project_root=verification_project_root or PROJECT_ROOT,
        assembler="our",
        persist_report=False,
        pre_rendered_source_text=source,
        pre_rendered_source_profile=profile,
        pre_rendered_source_package=rendering.source_package,
    )
    if rendering.source_package is not None:
        if verification_project_root is None:
            source_path = Path(report['source_path'])
        else:
            from amiga_reversing.disasm.source_package import materialize_source_package
            source_path = materialize_source_package(
                rendering.source_package, directory/'source-packages'/rendering.source_package['sha256'])
    comparison = report.get("comparison") or {}
    exact = comparison.get("full_file_exact") is True
    rebuilt_path = None
    output_hash = None
    if exact:
        # Never trust a previously surviving rebuilt.bin when the current run failed.
        rebuilt = Path(report["rebuilt_path"]).read_bytes()
        exact = rebuilt == original
        if exact:
            output_hash = _hash(rebuilt)
            rebuilt_path = directory / f"{output_hash}.bin"
            rebuilt_path.write_bytes(rebuilt)
    oracle = run_vasm_oracle(
        verification_target_id or target_id,
        project_root=verification_project_root or PROJECT_ROOT,
        pre_rendered_source_text=source,
        pre_rendered_source_profile=profile,
        pre_rendered_source_package=rendering.source_package,
    )
    framework_exact = exact
    exact = exact and oracle.get("comparison_level") == "oracle.full_file_match"
    return _persist(
        target_id,
        {
            "kind": "verification",
            **({'current_definition_identity': current_definition_identity}
               if current_definition_identity is not None else {}),
            **({'definition_root_pin': current_definition_root_pin}
               if current_definition_root_pin is not None else {}),
            "framework_exact": framework_exact,
            "target_id": target_id,
            "subject_revision": subject_revision,
            "status": "exact" if exact else "failed",
            "exact": exact,
            "source_sha256": _hash(source_bytes),
            "source_path": str(source_path),
            "source_package_sha256": rendering.source_package["sha256"] if rendering.source_package else None,
            "original_sha256": _hash(original),
            "original_size": len(original),
            "output_sha256": output_hash,
            "rebuilt_path": str(rebuilt_path) if rebuilt_path else None,
            "framework_status": report.get("status"),
            "failure_kinds": comparison.get("failure_kinds", []),
            "message": str(
                report.get("message")
                or report.get("tool_error")
                or report.get("assembler_stderr")
                or ""
            )[:1000],
            "oracle": {
                key: oracle.get(key)
                for key in (
                    "oracle_id",
                    "output_sha256",
                    "comparison_level",
                    "assembler_status",
                    "message",
                )
            },
        },
    )


def load_receipt(target_id: str, receipt_id: str, *, project_root: Path | None = None) -> dict:
    """Read content-addressed evidence; never accept a caller-supplied path."""
    if (
        not isinstance(receipt_id, str)
        or len(receipt_id) != 64
        or any(c not in "0123456789abcdef" for c in receipt_id)
    ):
        raise ValueError("A persisted receipt identity is required.")
    encoded = (_directory(target_id, project_root=project_root) / f"{receipt_id}.json").read_bytes()
    if _hash(encoded) != receipt_id:
        raise ValueError("Receipt integrity mismatch.")
    saved = json.loads(encoded)
    if saved.get("target_id") != target_id:
        raise ValueError("Receipt belongs to another target.")
    return {**saved, "receipt_id": receipt_id}


def run_behaviour(target_id: str, subject_revision: str, request: dict, *, artifact=None, current=None) -> dict:
    """Evaluate a bounded case and persist evidence, never facts or acceptance.

    Shared by the normal restoration operation and its CLI/MCP/UI clients. A
    predicate can pass before review, but the receipt cannot qualify equivalence
    until its canonical function-summary contract has a DJ acceptance.
    """
    from .behaviour_validation import (
        BehaviourError, OUTCOMES, admit_identities, canonical_contract, digest,
    )
    from . import behaviour_validation as checks
    try:
        LOADED_SOURCE.require_current()
        checks.LOADED_SOURCE.require_current()
        if current is None:
            contract = canonical_contract(target_id, request.get('contract_id'))
        else:
            from .restoration_current_evidence import contract as current_contract
            contract=current_contract(current,request.get('contract_id'))
    except BehaviourError as exc:
        return _persist(target_id,dict(kind='behaviour_verification',target_id=target_id,
            subject_revision=subject_revision,status=exc.result['status'],outcome=exc.result))
    execution = contract['contract'].get('execution_kind')
    if current is not None and execution!='native_cpu_v1':
        raise ValueError('current-definition runner not qualified for this profile; no legacy artifact fallback')
    root = PROJECT_ROOT.resolve()
    evidence_root = (root/'.runtime-state').resolve()
    def local_path(name, *, manifest=False):
        value = request.get(name)
        if not isinstance(value,str):
            raise BehaviourError('missing_prerequisite', 'A local evidence path is required', field=name)
        path = (root/value).resolve()
        allowed = (root/'.runtime-state/restoration/derived').resolve() if manifest else evidence_root
        if not path.is_relative_to(allowed):
            raise BehaviourError('unsupported', 'Evidence path is outside the owned local directory',field=name)
        return path
    try:
        if execution == 'native_cpu_v1' and current is not None:
            from . import restoration_current_evidence as runner
            result=runner.execute(current,contract['contract'])
            outcome={'status':'pass' if result['predicate_matches'] else 'mismatch'}
            identities=dict(original=current.manifest['header']['input']['sha256'],
                candidate=current.manifest['header']['input']['sha256'],fixture=digest(contract['contract']),
                contract=contract['contract_sha256'],backend=current.manifest['header']['backend_sha256'],
                profile=runner.evaluation_profile(current,result['model']))
        elif execution == 'pandora_volume_cpu':
            from amiga_reversing.tools import pandora_volume_local_compare as runner
            runner.LOADED_SOURCE.require_current()
            warm=runner.admit_contract(contract['contract'])
            context = PROJECT_ROOT/'runtime/observations/pandora-volume-local-context.json'
            expected_context=None
            if warm:
                context=(root/contract['contract']['fixture_capture']).resolve()
                if not context.is_relative_to(evidence_root):
                    raise BehaviourError('unsupported','Warm fixture must stay in owned local evidence')
                if _hash(context.read_bytes())!=contract['contract']['fixture_capture_sha256']:
                    raise BehaviourError('stale','Reviewed warm fixture changed')
                expected_context=contract['contract']['fixture_capture_sha256']
            library = PROJECT_ROOT/'src/build/libamiga_backend.so'
            manifest_path=local_path('manifest',manifest=True)
            if manifest_path.stat().st_size>1_000_000:
                raise BehaviourError('incomplete_truncated','Manifest exceeds bounded evidence size')
            manifest_bytes=manifest_path.read_bytes();expected_manifest=_hash(manifest_bytes)
            if json.loads(manifest_bytes).get('analysis_subject_revision')!=subject_revision:
                raise BehaviourError('stale','Derived manifest belongs to another analysis subject')
            result = runner.compare(target_id,context,manifest_path,library,artifact=artifact,warm_start=warm,
                                    expected_context_sha256=expected_context,expected_manifest_sha256=expected_manifest)
            if result['manifest_sha256']!=expected_manifest:
                raise BehaviourError('stale','Executed manifest identity differs from the admitted subject snapshot')
            if warm and result['context_sha256']!=expected_context:
                raise BehaviourError('stale','Executed context identity differs from the reviewed fixture')
            if _hash(library.read_bytes())!=result['backend_sha256']:
                raise BehaviourError('stale','Executed backend differs from the current backend; restart required')
            if result['implementation_sha256']!=runner.LOADED_SOURCE.require_current():
                raise BehaviourError('stale','Comparison implementation identity differs')
            refusals = result['routine_comparison']['refused_cases']
            outcome = (refusals[0].get('outcome',dict(status='mismatch',reason=refusals[0]['status']))
                       if refusals else dict(status='pass'))
            fixture = digest(dict(context=result['context_sha256'],
                                  cases=[c['fixture_ids'] for c in result['accepted_cases']]))
            identities = dict(original=result['original_sha256'],candidate=result['derived_sha256'],
                              fixture=fixture,contract=contract['contract_sha256'],
                              backend=result['backend_sha256'],profile=digest(dict(
                                  subject_revision=subject_revision,execution_kind=execution,
                                  cpu_profile='warm_start_v1' if warm else 'volume_v1',
                                  device_inputs='captured debug snapshot supplied as flat CPU memory' if warm else 'no device reads',
                                  runner_sha256=result['implementation_sha256'],
                                  manifest_sha256=result['manifest_sha256'],native_plan_sha256=result['native_plan_sha256'],
                                  binding_checker_sha256=result['binding_checker_sha256'],
                                  checker_sha256=checks.LOADED_SOURCE.require_current(),
                                  receipt_service_sha256=LOADED_SOURCE.require_current(),
                                  profile='68000 ordinary CPU; no IRQ/Paula/DMA; modeled call; observer v1')))
        elif execution in ('pandora_shared_scratch_dma','pandora_renderer_dma'):
            from amiga_reversing.tools import pandora_scratch_behaviour as runner
            result, identities = runner.evaluate(target_id,local_path('capture'),contract,subject_revision)
            identities['profile']=digest(dict(execution_profile=identities['profile'],
                                               receipt_service_sha256=LOADED_SOURCE.require_current()))
            outcome = result['outcome']
        else:
            raise BehaviourError('unsupported','No admitted runner for canonical contract',execution_kind=execution)
        LOADED_SOURCE.require_current()
        checks.LOADED_SOURCE.require_current()
        runner.LOADED_SOURCE.require_current()
    except BehaviourError as exc:
        return _persist(target_id,dict(kind='behaviour_verification',target_id=target_id,
            subject_revision=subject_revision,status=exc.result['status'],outcome=exc.result,contract=contract))
    except FileNotFoundError as exc:
        return _persist(target_id,dict(kind='behaviour_verification',target_id=target_id,
            subject_revision=subject_revision,status='missing_prerequisite',reason='Local evidence file is absent',
            field=str(exc.filename),contract=contract))
    except OSError as exc:
        return _persist(target_id,dict(kind='behaviour_verification',target_id=target_id,
            subject_revision=subject_revision,status='missing_prerequisite',reason='Local evidence is inaccessible',
            error_type=type(exc).__name__,contract=contract))
    except (ValueError,KeyError,TypeError) as exc:
        return _persist(target_id,dict(kind='behaviour_verification',target_id=target_id,
            subject_revision=subject_revision,status='stale',reason='Evidence admission failed: '+str(exc),contract=contract))
    if outcome.get('status') not in OUTCOMES:
        outcome=dict(status='unsupported',reason='Runner returned an unknown outcome')
    status = outcome['status']
    admission = admit_identities(identities,identities)
    if admission['status'] != 'pass': status=admission['status']
    previous = request.get('previous_receipt_id')
    if previous:
        old=load_receipt(target_id,previous)
        admission=admit_identities(old.get('identities',{}),identities)
        if admission['status']!='pass': status=admission['status']
    if status=='pass' and contract['review_status']!='accepted':
        status='missing_prerequisite'
        admission=dict(status=status,reason='Canonical contract requires reviewed authority; predicate evaluation cannot grant it')
    if status=='accepted_deviation':
        deviations=contract['contract'].get('accepted_deviations',[])
        authorised=(contract['review_status']=='accepted' and isinstance(deviations,list)
                    and any(isinstance(d,dict) and d.get('id')==outcome.get('deviation_id')
                            and isinstance(d.get('reason'),str) and d['reason'].strip() for d in deviations))
        if not authorised:
            status='missing_prerequisite'
            admission=dict(status=status,reason='Deviation requires explicit canonical DJ-reviewed authority')
    from amiga_reversing.tools.definition_root_selection import subject_pin
    return _persist(target_id,dict(kind='behaviour_verification',target_id=target_id,
        **({'definition_root_pin':subject_pin(current)} if current is not None else {}),
        subject_revision=subject_revision,status=status,evaluation_outcome=outcome,
        admission=admission,identities=identities,contract=contract,result=result,
        claim='Bounded contract evaluation only; byte exactness, purpose and relocation remain separate',
        acceptance=('Exact current conditional contract review; evaluation grants no semantic acceptance' if current is not None else 'Existing Decision Journal; this receipt cannot accept a target fact')))


def _verified_receipt(
    target_id: str, subject_revision: str, verification: dict, *, current=None
) -> dict:
    saved = load_receipt(target_id, verification.get("receipt_id", ""))
    if (
        saved.get("target_id") != target_id
        or saved.get("subject_revision") != subject_revision
    ):
        raise ValueError("Verification subject is stale or belongs to another target.")
    if saved.get("kind") != "verification" or saved.get("exact") is not True:
        raise ValueError("An exact rebuilt payload is required.")
    if current is not None:
        from amiga_reversing.tools.definition_root_selection import require_subject_pin
        require_subject_pin(current,saved.get('definition_root_pin'))
    payload = Path(saved["rebuilt_path"]).resolve()
    if not payload.is_relative_to(_directory(target_id).resolve()):
        raise ValueError("Rebuilt payload is outside the receipt directory.")
    if _hash(payload.read_bytes()) != saved["output_sha256"]:
        raise ValueError("Verified rebuilt payload changed.")
    return saved


def run_probe(
    target_id: str,
    subject_revision: str,
    question: str,
    scenario: str,
    verification: dict,
    *,
    duration_seconds: int = 120,
    current=None,
    frozen_source=None,
) -> dict:
    """Observe an explicit question using a repository scenario and rebuilt bytes.

    duration_seconds bounds the sum of emulator observation waits, including the
    handoff. Process startup and canonical scenario compilation are additional.
    """
    if not isinstance(question, str) or not question.strip() or len(question) > 2000:
        raise ValueError("An explicit question of 1..2000 characters is required.")
    if type(duration_seconds) is not int or not 1 <= duration_seconds <= 120:
        raise ValueError("Observation budget must be 1..120 seconds.")
    scenario_root = (PROJECT_ROOT / "runtime" / "scenarios").resolve()
    scenario_name = scenario if Path(scenario).suffix else scenario + ".json"
    scenario_path = (scenario_root / scenario_name).resolve()
    if (
        not scenario_path.is_relative_to(scenario_root)
        or scenario_path.suffix != ".json"
    ):
        raise ValueError("Choose a JSON scenario under runtime/scenarios.")
    if scenario_path.stat().st_size > 65536:
        raise ValueError("Scenario exceeds the 64 KiB definition limit.")
    encoded=scenario_path.read_bytes()
    definition = json.loads(encoded)
    if current is not None and definition.get('execution_kind')=='native_cpu_v1':
        if frozen_source is not None:
            raise ValueError('canonical disk machine probe requires an explicit direct-payload scenario')
        from .restoration_current_evidence import probe
        # Native current probes execute the one captured definition above and
        # publish its exact hash/authority. A later edit to the scenario path
        # does not revoke that immutable observation after receipt publication.
        result=probe(current,target_id,subject_revision,question,definition,scenario_path,verification,scenario_sha256=_hash(encoded))
        return result
    if current is not None:
        LOADED_SOURCE.require_current()
        if frozen_source is None:
            from .restoration_probe_source import FrozenProbeSource
            frozen_source=FrozenProbeSource(current,target_id,subject_revision)
        frozen_source.validate_scenario(definition)
    phases = definition.get("phases", [])
    waits = [phase.get("wait_seconds") for phase in phases[1:]]
    if any(type(wait) is not int or wait < 1 for wait in waits):
        raise ValueError("Each source phase requires a positive integer wait.")
    handoff_seconds = min(15, duration_seconds - sum(waits))
    if handoff_seconds < 1:
        raise ValueError("Scenario waits exceed the total observation budget.")
    saved = (frozen_source.verified_payload(verification) if frozen_source is not None
             else _verified_receipt(target_id, subject_revision, verification))
    if frozen_source is not None:
        from amiga_reversing.tools.direct_payload_adapter import CONTRACT_DIRECTORY
        identifier=definition['direct_payload_contract']
        if Path(identifier).name!=identifier:raise ValueError('direct-payload contract must be a bare name')
        contract_path=CONTRACT_DIRECTORY/(identifier+'.json')
        contract_sha=_hash(contract_path.read_bytes())
    contract = load_contract(definition["direct_payload_contract"])
    if frozen_source is not None:
        frozen_source.validate_contract(contract)
        if _hash(contract_path.read_bytes())!=contract_sha:
            raise ValueError('direct-payload contract changed during admission')
    if contract.target_id != target_id:
        raise ValueError("Scenario contract belongs to another target.")
    rom = os.environ.get("COPPERLINE_ROM")
    if not rom or not Path(rom).is_file():
        raise ValueError("Set COPPERLINE_ROM to a legal local Kickstart ROM.")
    binary = resolve_binary(None)
    directory = _directory(target_id) / _hash(
        (subject_revision + question + scenario).encode()
    )
    directory.mkdir(parents=True, exist_ok=True)
    # Only this unique child is invocation-owned. Legacy buckets, verification
    # payloads, original/ROM inputs and caller-selected CLI states are borrowed.
    lifetime = (tempfile.TemporaryDirectory(prefix='machine-probe-', dir=directory)
                if frozen_source is not None else contextlib.nullcontext(str(directory)))
    with lifetime as owned_directory:
        directory = Path(owned_directory)
        compiled_path = directory / "scenario.json"
        compiled = compile_scenario(target_id,scenario_path,compiled_path,
            **({'accepted_source':frozen_source,'scenario_definition':definition} if frozen_source is not None
               else {'symbol_directory':directory}))
        from amiga_reversing.tools.copperline_releases import identify,file_sha256
        if frozen_source is not None:
            runtime_version,runtime_spec=identify(binary)
            binary_sha=file_sha256(binary)
            if binary_sha not in {runtime_spec.get('executable_sha256'),runtime_spec.get('asset_sha256')}:
                raise ValueError('current machine probe requires a reviewed executable identity')
        rom_sha=_hash(Path(rom).read_bytes())
        payload = Path(saved["rebuilt_path"])
        floppy = directory / "rebuilt.adf"
        build_boot_adf(contract, payload, floppy)
        error = None
        try:
            result = run_session(
                HeadlessCopperlineSession(
                    rom_path=Path(rom),
                    binary_path=binary,
                    target_payload_path=payload,
                    floppy0=floppy,
                    state_directory=directory,
                    continue_seconds=handoff_seconds,
                    direct_payload_contract=contract.identifier,
                    scenario_path=compiled_path,
                )
            )
        except CopperlineError as exc:
            error = f"{type(exc).__name__}: {exc}"[:1000]
            result = {
                "status": "timeout" if isinstance(exc, CopperlineTimeout) else "failed"
            }
        observed = ((result.get("observation") or {}).get("scenario") or {}).get(
            "phases", []
        )
        status = (
            "observed"
            if result.get("status") == "ok"
            else (
                "not_observed"
                if result.get("status") == "timeout"
                or any(p.get("status") == "timeout" for p in observed)
                else "failed"
            )
        )
        if frozen_source is not None:
            LOADED_SOURCE.require_current()
            frozen_source.fresh()
            if _hash(contract_path.read_bytes())!=contract_sha:
                raise ValueError('direct-payload contract changed during frozen probe')
            if file_sha256(binary)!=binary_sha or _hash(Path(rom).read_bytes())!=rom_sha:
                raise ValueError('runtime executable or ROM changed during frozen probe')
        receipt = {
            "kind": "probe",
            "target_id": target_id,
            "subject_revision": subject_revision,
            "question": question,
            "error": error,
            "status": status,
            "scenario": scenario_path.name,
            "scenario_sha256": _hash(encoded) if frozen_source is not None else _hash(scenario_path.read_bytes()),
            **({'scenario_authority':'captured_exact_definition_bytes','source_binding':frozen_source.binding(),
                'runtime_identity':{'version':runtime_version,'binary_sha256':binary_sha},
                'payload_verification_id':saved['receipt_id'],'direct_payload_contract_sha256':contract_sha,
                'handoff':result.get('observation',{}).get('direct_payload_handoff'),
                'launch_scope':'fresh direct-payload adapter; not original-media cold boot'} if frozen_source is not None else {}),
            "verification_receipt_id": verification["receipt_id"],
            "output_sha256": saved["output_sha256"],
            "conditions": {
                "profile": "A500OCS PAL 68000 512K chip + 512K slow",
                "observation_budget_seconds": duration_seconds,
                "handoff_seconds": handoff_seconds,
                "contract": contract.identifier,
                "rom_sha256": rom_sha,
                "input_events": definition.get("input_events", []),
            },
            "source_phases": compiled.get("phases", []),
            "outcomes": observed,
            "unknowns": [
                "Not observed means only not observed under these conditions; it is not proof of unreachability."
            ],
        }
    if frozen_source is not None:
        receipt['invocation_artifacts'] = {'retained':False,'exported':False,
            'scope':'compiled scenario, generated ADF and invocation state; receipt captures remain'}
    return _persist(target_id, receipt)
