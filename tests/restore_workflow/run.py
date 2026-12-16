"""Executable normal-entry contract; incomplete/blocked cases are RED, not skips.

Run with the repository Python: ``python -m tests.restore_workflow.run --receipt FILE``.
The fixture and local HTTP server use real native analysis. Every user request
is a fresh invocation of the normal restoration CLI, not the experimental
definition-edit client. Receipts contain public fixture facts only.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import math
import os
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlencode

from amiga_reversing.disasm.disk_set_state import MEMBER_OPERATIONS
from amiga_reversing.disasm.manual_action_catalog import target_action_catalog
from tests.restore_workflow.cases import CASES, OperationRefusal
from tests.restore_workflow.fixture import ROOT, SOURCE, project_fixture, real_server

CONTRACT = ROOT / 'docs/contracts/restore-workflow-v26.json'
COVERAGE = ROOT / 'docs/contracts/restore-workflow-coverage-v21.json'
RETAINED = ROOT / 'docs/contracts/restore-retained-capabilities-v21.json'


def validate_mapping(mapping, functions=None):
    functions = {} if functions is None else functions
    kind = mapping.get('kind')
    if kind == 'required_case' and (not mapping.get('cases') or not set(mapping['cases']) <= CASES.keys()):
        raise ValueError('coverage names a missing required case')
    if kind in {'outside_surface', 'retired'} and not mapping.get('reason'):
        raise ValueError('outside-surface command needs a specific reason')
    if kind not in {'required_case', 'existing_test', 'outside_surface', 'retired'}:
        raise ValueError('unsupported coverage disposition')
    if kind == 'existing_test' and not mapping.get('nodes'):
        raise ValueError('existing-test coverage must name executable tests')
    for node in mapping.get('nodes', []):
        relative, function = node.split('::')
        path = ROOT/relative
        if not path.resolve().is_relative_to((ROOT/'tests').resolve()):
            raise ValueError('coverage node outside tests')
        if relative not in functions:
            functions[relative] = {n.name for n in ast.walk(ast.parse(path.read_text())) if isinstance(n, ast.FunctionDef)}
        if function not in functions[relative]:
            raise ValueError('missing coverage test: '+node)
    return mapping


def inventory():
    """Read actual operation definitions, rather than maintaining a silent subset."""
    tree = ast.parse((ROOT/'amiga_reversing/tools/restoration.py').read_text())
    choices = next(call for call in ast.walk(tree) if isinstance(call, ast.Call)
                   and isinstance(call.func, ast.Attribute) and call.func.attr == 'add_argument'
                   and call.args and isinstance(call.args[0], ast.Constant)
                   and call.args[0].value == 'operation')
    cli = ast.literal_eval(next(k.value for k in choices.keywords if k.arg == 'choices'))
    tree = ast.parse((ROOT/'amiga_reversing/disasm/restoration.py').read_text())
    execute = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'execute')
    service = set()
    for node in ast.walk(execute):
        if isinstance(node, ast.Compare) and isinstance(node.left, ast.Name) and node.left.id == 'operation':
            for value in node.comparators:
                if isinstance(value, ast.Constant) and isinstance(value.value, str):
                    service.add(value.value)
                elif isinstance(value, (ast.Set, ast.Tuple, ast.List)):
                    service.update(ast.literal_eval(value))
    coverage = json.loads(COVERAGE.read_text())
    functions = {}
    catalog = []
    unmapped, changed = [], []
    for command in target_action_catalog():
        identity = command['action_id']
        mapping = coverage['commands'].get(identity)
        if mapping is None:
            unmapped.append(identity)
        else:
            validate_mapping(mapping, functions)
            if mapping['catalog_definition_sha256'] != hashlib.sha256(json.dumps(command, sort_keys=True, separators=(',', ':')).encode()).hexdigest():
                changed.append(identity)
        catalog.append({'id': identity, 'action': command.get('action'), 'coverage': mapping})
    operations = {}
    for operation in sorted(service | set(cli) | set(MEMBER_OPERATIONS)):
        mapping = coverage['operations'].get(operation)
        if mapping is None:
            unmapped.append('operation:'+operation)
        else:
            validate_mapping(mapping, functions)
        operations[operation] = mapping
    return {'cli_operations': sorted(cli), 'raw_service_operations': sorted(service),
            'disk_set_member_operations': list(MEMBER_OPERATIONS),
            'service_missing_from_cli': sorted((service | set(MEMBER_OPERATIONS))-set(cli)),
            'target_catalog': catalog,
            'row_range_catalog': {'status': 'requires_current_native_context'},
            'experimental_clients': ['amiga_reversing.tools.definition_edit_session'],
            'operations': operations, 'unmapped_target_commands': unmapped,
            'changed_catalog_definitions': changed,
            'coverage_status': 'mapped, not execution proof' if not unmapped and not changed else 'incomplete'}


class Session:
    def __init__(self, origin, fixture):
        self.origin, self.fixture, self.requests = origin, fixture, []
        from tests.restore_workflow.fixture import REQUESTED_BACKEND
        self.storage_backend=fixture.get('storage_backend') or REQUESTED_BACKEND.get()
        self.phase = 'case'
        self._pending_requests = {}

    def call(self, operation, **parameters):
        backend=self.storage_backend
        if operation=='state' and parameters.get('migrate_current_definitions') and 'admission_member_id' in self.fixture:
            parameters={'member_id':self.fixture['admission_member_id'],'media_paths':self.fixture['media_paths'],**parameters}
        if backend:
            if parameters.get('storage_backend',backend)!=backend:
                raise AssertionError('fixture cannot switch its authoritative backend')
            head=self.fixture['root']/'.restore-current'/'HEAD'
            if head.exists() and json.loads(head.read_bytes()).get('schema')!='restore-append-primary-v2':
                raise AssertionError('append fixture contains another backend; no default dispatch permitted')
            if parameters.get('migrate_current_definitions') or not head.exists():
                parameters={**parameters,'storage_backend':backend}
        command = [sys.executable, '-m', 'amiga_reversing.tools.restoration',
                   '--server', self.origin, '--target', self.fixture['target'],
                   '--timeout', '120', operation, '--request', '-']
        started = time.perf_counter()
        process = subprocess.run(command, input=json.dumps(parameters), text=True,
                                 capture_output=True, cwd=ROOT,
                                 env={**os.environ, 'PYTHONPATH': str(ROOT)}, timeout=125)
        elapsed = time.perf_counter()-started
        from tests.restore_workflow.fixture import observed_route_time
        timing = observed_route_time(started, started+elapsed, operation, self.fixture['target'])
        # Behaviour nonpass is a structured receipt on stdout with exit 2.
        # Preserve it as a refusal; argparse failures still use stderr.
        structured_nonpass=(operation=='behaviour' and process.returncode==2 and bool(process.stdout.strip()))
        output = process.stdout if process.returncode == 0 or structured_nonpass else process.stderr
        # No target paths, random temporary names, native state or binary payloads.
        try:
            value = json.loads(output)
        except ValueError:
            value = {'error': output.strip()}
        public = json.loads(json.dumps(value).replace(str(ROOT), '${ROOT}').replace(self.fixture['target'], '${TARGET}'))
        self.requests.append({'operation': operation, 'exit_code': process.returncode,
                              'dispatched_commands': ([parameters['command_id']] if parameters.get('command_id') else
                                  [entry.get('command_id') for entry in (parameters.get('entries') if isinstance(parameters.get('entries'), list) else [])
                                   if isinstance(entry, dict)]),
                              'seconds': elapsed, 'result': public, 'route_timing':timing,
                              **({'durable_seconds': elapsed} if not process.returncode and
                                 operation in {'interpret', 'interpret_batch', 'rollback'} and
                                 not value.get('pending') else {}),
                              'phase': self.phase,
                              'command_id': parameters.get('command_id'),
                              'parameter_keys': sorted(parameters),
                              'latency_budget_seconds': (
                                  0.25 if operation in {'inspect', 'query'} or
                                  (operation == 'interpret' and parameters.get('command_id') in {'comment.edit', 'label.rename'})
                                  else 5.0 if operation in {'interpret', 'interpret_batch', 'rollback', 'export'} else None)})
        if process.returncode:
            # argparse usage is not the domain failure. Preserve its final
            # error line while keeping the complete response in the receipt.
            error = str(public.get('error', public))
            raise OperationRefusal(f'{operation}: {error.splitlines()[-1] if error else value}', public)
        if value.get('pending'):
            self._pending_requests[value['job']['job_id']] = (started, self.requests[-1])
        return value

    def ready(self):
        """Admission polling is not a concurrency assertion or a latency verdict."""
        deadline = time.monotonic()+120
        while True:
            state = self.call('state')
            if state.get('ready'):
                return state
            if state.get('job', {}).get('status') == 'failed':
                raise AssertionError(f"native admission failed: {state['job'].get('error')}")
            if time.monotonic() > deadline:
                raise AssertionError('native admission watchdog expired')
            time.sleep(0.025)

    def complete(self, response, *, member_id=None):
        """A dispatched proposal is not a saved edit. Follow its exact job."""
        if not response.get('pending'):
            return response
        job_id = response['job']['job_id']
        binding=response['job'].get('binding')
        if not isinstance(binding,dict):raise AssertionError('completion requires the dispatched owner binding')
        owner=binding.get('canonical_owner')
        if member_id is not None and member_id not in {owner,response.get('member_id')}:
            raise AssertionError('completion owner differs from dispatched selection')
        started, dispatch = self._pending_requests[job_id]
        deadline = time.monotonic()+120
        while True:
            state = self.call('state', job_id=job_id, state_scope='job',
                              **({'member_id':owner} if owner is not None else {}))
            if state.get('state_scope')!='job' or state.get('current_evidence') is not False:
                raise AssertionError('completion was not an explicit historical job observation')
            job = state.get('job') or {}
            if job.get('job_id') != job_id:
                raise AssertionError('pending semantic result was lost/replaced; refresh current state')
            if job['status'] == 'failed':
                raise OperationRefusal('semantic propagation: '+job['error'], job)
            if job['status'] == 'completed':
                dispatch.setdefault('durable_seconds', time.perf_counter()-started)
                dispatch['semantic_job_seconds'] = job.get('seconds')
                dispatch['native_stages'] = {k:v for k,v in job.get('reconciliation', {}).items()
                    if k in {'authentication_seconds','hydration_seconds','construction_and_freshness_seconds',
                             'scope','listing_rows_built','subject_accepted_instructions','control_work','ordinary_work'}}
                return {**job['result'], 'job': job,'current_evidence':False,'observation_scope':'job'}
            if time.monotonic() > deadline:
                raise AssertionError('semantic job did not finish before watchdog')
            time.sleep(.02)


def scoped_inventory(session):
    """Existing served UI catalog, over the same needed warm native fixture.

    This is inventory only. Authoring, queries, export and verification still
    go through the normal CLI. No second analysis or fabricated rows.
    """
    from amiga_reversing.disasm.restoration_client import RestorationClient
    started = time.perf_counter()
    previous = session.phase
    session.phase = 'inventory'
    try:
        first = session.call('inspect', section_index=0, source_offset=12)
        second = session.call('inspect', section_index=0, source_offset=session.fixture['offsets'].get('call', 14))
        client = RestorationClient(session.origin)
        client.call(session.fixture['target'], 'state')
        prefix = '/api/projects/'+session.fixture['target']+'/commands?'
        scopes = {'target': client._request(prefix+'context=target')['data'], 'row': first['commands'],
                  'range': client._request(prefix+urlencode({'context': 'range', 'locators': json.dumps([first['locator'], second['locator']])}))['data']}
        definitions = json.loads(COVERAGE.read_text())
        mappings = {**definitions['commands'], **definitions['scoped_commands'],
                    'comment.edit': {'kind': 'required_case', 'cases': ['comments']}}
        output, errors = {}, []
        functions = {}
        for scope, catalog in scopes.items():
            rows = []
            for command in catalog['commands']:
                identity = command['command_id']
                mapping = mappings.get(identity)
                if mapping is None:
                    errors.append('unmapped scoped command:'+identity)
                else:
                    validate_mapping(mapping, functions)
                    if mapping.get('requires_disabled') and command['enabled']:
                        errors.append('uncontracted placeholder became enabled:'+identity)
                rows.append({'id': identity, 'enabled': command['enabled'], 'coverage': mapping})
            output[scope] = rows
        return {'catalogs': output, 'errors': errors, 'seconds': time.perf_counter()-started,
                'transport': 'normal served UI /commands inventory; CLI mutation scenarios unchanged',
                'scope': 'actual canonical target and instruction-row/range catalogs; not every possible typed element shape'}
    finally:
        session.phase = previous


def case_metrics(case_id, requests, evidence, *, correctness, contract):
    """A successful incidental request cannot qualify the intended operation."""
    metrics = []
    for definition in contract['case_metrics'][case_id]:
        if 'evidence' in definition:
            value = evidence.get(definition['evidence']) if isinstance(evidence, dict) else None
            samples = [value] if type(value) in (float, int) and math.isfinite(value) and value >= 0 else []
        else:
            field = definition.get('sample_field', 'seconds')
            samples = [r[field] for r in requests if r['exit_code'] == 0 and r.get('phase') == 'case' and field in r
                       and r['operation'] == definition['operation']
                       and ('command_ids' not in definition or r['command_id'] in definition['command_ids'])
                       and ('parameter' not in definition or definition['parameter'] in r['parameter_keys'])]
        complete = len(samples) >= definition.get('minimum_samples', 1)
        status = ('missing' if not complete else 'unbudgeted' if 'budget' not in definition
                  else 'over_budget' if max(samples) > definition['budget'] else 'within_budget')
        metrics.append({**definition, 'samples_seconds': samples, 'status': status,
                        'qualified_by_correctness': correctness == 'pass'})
    verdict = ('not_qualified' if correctness != 'pass' else 'incomplete' if any(m['status'] == 'missing' for m in metrics)
               else 'fail' if any(m['status'] == 'over_budget' for m in metrics) else 'pass')
    return metrics, verdict


def requirement_groups(cases, contract):
    by_id = {case['id']: case for case in cases}
    return {name: {'cases': ids, 'status': 'pass' if all(
                by_id.get(identity, {}).get('correctness') == 'pass' for identity in ids) else 'fail'}
            for name, ids in contract.get('requirement_groups', {}).items()}


def replacement_checklist(result, coverage):
    """Actual candidate dispatch is proof; a legacy test mapping is not.

    No extra target query or analysis. Pending/failed jobs, failed scenarios,
    and inventory-only reads cannot qualify a retained command. The proof
    scope stays the exercised fixture and operation, never a universal claim.
    """
    commands, operations = {}, {}
    if result['implementation'] in ('current','append'):
        for case in result['cases']:
            if case['correctness'] != 'pass':
                continue
            for request in case.get('requests', []):
                if request['exit_code'] or request['phase'] != 'case':
                    continue
                if 'migrate_current_definitions' in request.get('parameter_keys', []):
                    continue  # Admission does not prove ordinary saved-project reopen.
                mutation = request['operation'] in {'interpret', 'interpret_batch', 'rollback'}
                if mutation and 'durable_seconds' not in request:
                    continue
                proof = {'case': case['id'], 'fixture_source_sha256': case.get('fixture_source_sha256'),
                         'latency': case['latency']}
                operations.setdefault(request['operation'], []).append(proof)
                for name in request.get('dispatched_commands', []) + ([name for name in request.get('transport_commands',[]) if name=='target.source_export'] if request.get('normal_transport')=='GET source-export' else []):
                    commands.setdefault(name, []).append(proof)
    entries = []
    for family in ('commands', 'scoped_commands', 'operations'):
        for identity, mapping in sorted(coverage[family].items()):
            observed = (operations if family == 'operations' else commands).get(identity, [])
            status = ('out_of_scope' if mapping['kind'] == 'outside_surface' else
                      'retired' if mapping['kind'] == 'retired' else
                      'proven_on_replacement' if observed else 'not_yet_proven')
            entries.append({'surface': family, 'id': identity, 'status': status,
                            'proofs': list({json.dumps(p, sort_keys=True): p for p in observed}.values()),
                            'mapping_kind': mapping['kind'], 'mapped_scope': mapping.get('scope'),
                            'catalog_definition_sha256': mapping.get('catalog_definition_sha256'),
                            'reason': mapping.get('reason') if status in {'out_of_scope', 'retired'} else
                                'Completed normal replacement dispatch in a passing fixture scenario.' if observed else
                                'No completed replacement dispatch in a passing scenario; compatibility mappings do not qualify it.'})
    return {'schema': 'restore-candidate-command-checklist-v1',
            'candidate': {k: result[k] for k in ('revision', 'implementation_dirty', 'contract_sha256',
                                                'native_backend_sha256', 'worktree_diff_sha256')},
            'qualification_files_sha256': hashlib.sha256(json.dumps(result['qualification_inputs']['files'],
                sort_keys=True, separators=(',', ':')).encode()).hexdigest(),
            'entries': entries,
            'counts': {status: sum(e['status'] == status for e in entries) for status in
                ('proven_on_replacement', 'not_yet_proven', 'retired', 'out_of_scope')},
            'shared_owner_routing': {'case':'disk_set_replacement','data_owner_case':'disk_data_owner','range_catalog_case':'disk_record_ranges',
                'rule':'Common reducer behavior is shared, not duplicated per raw/disk command. Linked, overlay, data-only and member-input differences retain real normal-route tests.'},
            'experimental_clients': [{'id': name, 'status': 'not_yet_proven',
                'reason': 'Existing alternate draft client is not replacement proof; migration/retirement remains a release gate.'}
                for name in result.get('inventory', {}).get('experimental_clients', [])],
            'limit': 'Proof is the named replacement scenario, not all possible inputs. Correctness and latency are separate.'}


def compatibility_tests():
    """Run precisely the named compatibility controls, not another full solve."""
    coverage = json.loads(COVERAGE.read_text())
    nodes = sorted({node for group in ('commands', 'scoped_commands', 'operations')
                    for mapping in coverage[group].values() for node in mapping.get('nodes', [])})
    started = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix='restore-contract-tests-') as directory:
        report = Path(directory)/'junit.xml'
        process = subprocess.run([sys.executable, '-m', 'pytest', *nodes, '-q', '--tb=short', '--junitxml='+str(report)],
                                 cwd=ROOT, capture_output=True, text=True, timeout=600,
                                 env={**os.environ, 'AMIGA_C_BACKEND_DLL_ROOT': str(ROOT)})
        if not report.is_file():
            return {'status': 'fail', 'nodes': nodes, 'seconds': time.perf_counter()-started,
                    'reason': 'test collection failed', 'diagnostic': process.stdout.replace(str(ROOT), '${ROOT}')[-12000:]}
        root = ET.parse(report).getroot()
        tests = []
        for case in root.iter('testcase'):
            failed = case.find('failure') is not None or case.find('error') is not None
            skipped = case.find('skipped') is not None
            tests.append({'class': case.get('classname'), 'name': case.get('name'),
                          'status': 'fail' if failed else 'unavailable' if skipped else 'pass',
                          'seconds': float(case.get('time', '0'))})
        return {'status': 'pass' if process.returncode == 0 and all(t['status'] == 'pass' for t in tests) else 'fail',
                'nodes': nodes, 'tests': tests, 'seconds': time.perf_counter()-started,
                'exit_code': process.returncode, 'backend_root': '${ROOT}',
                **({'diagnostic': process.stdout.replace(str(ROOT), '${ROOT}')[-12000:]} if process.returncode else {})}


def qualification_inputs():
    coverage = json.loads(COVERAGE.read_text())
    paths = {p.relative_to(ROOT).as_posix() for p in Path(__file__).parent.glob('*.py')}
    # A candidate may introduce an untracked provider, and staging must not
    # remove it from the pin. HEAD plus the unstaged diff alone misses both.
    paths.update(p.relative_to(ROOT).as_posix() for p in (ROOT/'amiga_reversing').rglob('*.py'))
    paths.add('tests/test_restoration_current_route.py')
    paths.add('tests/test_current_definition_intents.py')
    paths.add('tests/test_restoration_owner_composition.py')
    paths.add('tests/test_absolute_storage_names.py')
    paths.add('tests/test_recorded_definition_inputs.py')
    paths.add('tests/test_current_definition_data_scope.py')
    paths.update({'tests/test_current_media_component_proof.py','docs/contracts/restore-machine-inputs-reviewed.json'})
    paths.add('tests/test_current_component_composition.py')
    paths.add('tests/test_definition_control_reachability.py')
    paths.add('tests/test_restore_workflow_contract.py')
    paths.add('tests/test_restore_evidence_mapping.py')
    paths.update({'docs/contracts/restore-workflow-coverage-v20.json','docs/contracts/restore-retained-capabilities-v20.json'})
    paths.add('tests/test_restore_live_session_contract.py')
    paths.add('tests/test_restore_scope_measurements.py')
    paths.update({'tests/test_current_legacy_history.py','tests/test_current_regenerate.py','tests/test_disk_set_state.py','tests/test_restore_migration_preview.py'})
    paths.add('tests/test_authenticated_media.py')
    paths.update({'tests/test_current_disk_definitions.py','tests/test_disk_set.py','tests/test_disk_input_definitions.py'})
    paths.update({CONTRACT.relative_to(ROOT).as_posix(), COVERAGE.relative_to(ROOT).as_posix(), RETAINED.relative_to(ROOT).as_posix()})
    paths.update({'docs/contracts/restore-workflow-v1.json', 'docs/contracts/restore-workflow-coverage-v1.json',
                  'tests/restore_workflow/original.s', 'tests/restore_workflow/reference.s',
                  'tests/restore_workflow/reference-type.s', 'tests/restore_workflow/two-owners.s', 'tests/restore_workflow/ordinary-data.s', 'tests/restore_workflow/unknown-call.s', 'tests/restore_workflow/absolute-slot.s', 'tests/restore_workflow/shared-roots.s', 'tests/restore_workflow/unknown-new-root.s',
                  'docs/contracts/restore-workflow-v6.json', 'docs/contracts/restore-workflow-coverage-v6.json',
                  'docs/contracts/restore-workflow-v5.json', 'docs/contracts/restore-workflow-coverage-v5.json',
                  'docs/contracts/restore-workflow-v4.json', 'docs/contracts/restore-workflow-coverage-v4.json',
                  'docs/contracts/restore-workflow-v2.json', 'docs/contracts/restore-workflow-coverage-v2.json',
                  'docs/contracts/restore-workflow-v3.json', 'docs/contracts/restore-workflow-coverage-v3.json',
                  'tools/vasmm68k_mot.exe'})
    sdk = ROOT/'ext/amiga_includes/ndk_2.0/include'
    if sdk.is_dir():
        paths.update(p.relative_to(ROOT).as_posix() for p in sdk.rglob('*') if p.is_file())
    paths.update(node.split('::')[0] for group in ('commands', 'scoped_commands', 'operations')
                 for mapping in coverage[group].values() for node in mapping.get('nodes', []))
    return {'files': {p: hashlib.sha256((ROOT/p).read_bytes()).hexdigest() for p in sorted(paths)},
            'head': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
            'tracked_diff_sha256': hashlib.sha256(subprocess.check_output(['git', 'diff', 'HEAD', '--binary'], cwd=ROOT)).hexdigest()}


def run(case_ids=None, *, implementation='legacy', run_compatibility=False):
    started_run = time.perf_counter()
    from tests.restore_workflow.machine_probe import prerequisites
    machine = prerequisites(expected=json.loads((ROOT/'docs/contracts/restore-machine-inputs-reviewed.json').read_text()))
    if not case_ids and machine['status'] != 'available' and implementation!='append':
        # A full qualification requires its actual reviewed machine inputs.
        # Leave every case unexecuted/red and retain usable partial diagnostics;
        # do not pay for inventory, native admission or fixtures first.
        contract = json.loads(CONTRACT.read_text())
        return {'schema':'restore-workflow-preflight-failure-v1','status':'fail',
            'execution':'required_input_preflight_refused','implementation':implementation,
            'contract_sha256':hashlib.sha256(CONTRACT.read_bytes()).hexdigest(),
            'machine_prerequisites':machine,'release_qualified':False,
            'cases':[{'id':c['id'],'correctness':'fail','latency':'unmeasured',
                'execution':'unexecuted_required_input_preflight'} for c in contract['required_cases']],
            'measurements':{'total_run_seconds':time.perf_counter()-started_run},
            'qualification_inputs':{'head':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
                'tracked_diff_sha256':None,'files':{}},
            'inventory':{'status':'not_run'},'replacement_checklist':{'entries':[]},
            'compatibility':{'status':'not_run','reason':'required machine input preflight failed'}}
    inputs = qualification_inputs()
    started_inventory = time.perf_counter()
    observed_inventory = inventory()
    inventory_seconds = time.perf_counter()-started_inventory
    contract = json.loads(CONTRACT.read_text())
    result = {'schema': 'restore-workflow-result-v20',
              'contract_sha256': hashlib.sha256(CONTRACT.read_bytes()).hexdigest(),
              'default_fixture_source_sha256': hashlib.sha256(SOURCE.read_bytes()).hexdigest(),
              'revision': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
              'implementation_dirty': bool(subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=normal'], cwd=ROOT, text=True).strip()),
              'inventory': observed_inventory, 'cases': [], 'measurements': {'static_inventory_seconds': inventory_seconds},
              'qualification_inputs': inputs,
              'release_qualified': False, 'implementation': implementation,
              'implementation_base': contract['implementation_base'],
              'production_diff_empty': not bool(subprocess.check_output(['git','diff',contract['implementation_base'],'--','amiga_reversing','src'],cwd=ROOT).strip())}
    from amiga_reversing.disasm import c_backend
    result['native_backend_sha256'] = c_backend.native_backend_identity(ROOT)['sha256']
    result['harness_sha256'] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                                for p in Path(__file__).parent.glob('*.py')}
    result['machine_prerequisites'] = machine
    result['worktree_diff_sha256'] = hashlib.sha256(subprocess.check_output(['git', 'diff', 'HEAD', '--binary'], cwd=ROOT)).hexdigest()
    from tests.restore_workflow.fixture import fixture_backend
    with fixture_backend('append-first' if implementation=='append' else None), real_server() as origin:
        for case in contract['required_cases']:
            report = {'id': case['id'], 'correctness': 'fail', 'latency': 'unmeasured'}
            result['cases'].append(report)
            if case_ids and case['id'] not in case_ids:
                report['reason'] = 'not_exercised_in_focused_run: required case remains red'
                continue
            if case['id'] in {'machine_probe_raw','machine_probe_disk'} and result['machine_prerequisites']['status'] != 'available':
                report['execution'] = 'unexecuted_required_inputs_unavailable'
                report['reason'] = 'machine prerequisite preflight failed: ' + '; '.join(result['machine_prerequisites']['errors'])
                continue
            if case['id'] not in CASES:
                report['reason'] = 'unimplemented_contract_assertions: not accepted as a pass'
                continue
            from tests.restore_workflow.fixture import nominal_pair_metadata
            # Same public nominal callee contract on both implementations.
            # Record creation/binding has its own required scenario; it must
            # not prevent the independent propagation assertions from running.
            fields = nominal_pair_metadata(entry=22) if case['id'] == 'concurrent_unrelated' else None
            fixture_source = SOURCE.with_name('two-owners.s') if case['id'] in {
                'concurrent_semantic_independent', 'concurrent_conflict'} else (
                    SOURCE.with_name('propagating-call.s') if case['id']=='concurrent_unrelated' else
                    SOURCE.with_name('absolute-slot.s') if case['id']=='callers_shared_storage' else
                    SOURCE.with_name('shared-roots.s') if case['id']=='shared_code_reachability' else SOURCE)
            with project_fixture(source_path=fixture_source, metadata_fields=fields) as fixture:
                session = Session(origin, fixture)
                session.phase = 'admission'
                report['fixture_source'] = fixture_source.relative_to(ROOT).as_posix()
                report['fixture_source_sha256'] = hashlib.sha256(fixture_source.read_bytes()).hexdigest()
                report['fixture_payload_sha256'] = hashlib.sha256(fixture['raw']).hexdigest()
                if case['id'] in {'disk_set_replacement','ordinary_work_scale','disk_work_scale','disk_data_owner','retained_member_input','live_working_session'}:
                    report['outer_fixture_scope']='Harness bootstrap only; actual acceptance inputs are pinned in case evidence.'
                started = time.perf_counter()
                print('case '+case['id']+' started', file=sys.stderr, flush=True)
                try:
                    if implementation in ('current','append'):
                        admission = session.call('state', migrate_current_definitions=True)
                        report['one_time_admission_seconds'] = time.perf_counter()-started
                        if admission.get('authority') != 'current_definitions_review_v1':
                            raise AssertionError('replacement request silently fell back to legacy authority')
                    session.ready()
                    admitted = time.perf_counter()
                    report['admission_seconds'] = admitted-started
                    if result['inventory']['row_range_catalog'].get('status') == 'requires_current_native_context':
                        try:result['inventory']['row_range_catalog'] = scoped_inventory(session)
                        except Exception as exc:
                            if implementation!='append':raise
                            result['inventory']['row_range_catalog']={'status':'failed','errors':[str(exc)],'scope':'catalog only; scenario still executes'}
                    session.phase = 'case'
                    report['evidence'] = CASES[case['id']](session)
                    report['correctness'] = 'pass'
                except Exception as exc:
                    report['reason'] = f'{type(exc).__name__}: {exc}'
                    if hasattr(exc, 'evidence'):
                        report['evidence'] = exc.evidence
                report['total_seconds'] = time.perf_counter()-started
                report['metrics'], report['latency'] = case_metrics(case['id'], session.requests, report.get('evidence'),
                    correctness=report['correctness'], contract=contract)
                report['requests'] = session.requests
                print('case '+case['id']+' '+report['correctness'], file=sys.stderr, flush=True)
    result['correctness_status'] = 'pass' if all(c['correctness'] == 'pass' for c in result['cases']) else 'fail'
    result['requirement_groups'] = requirement_groups(result['cases'], contract)
    result['latency_status'] = 'pass' if all(c['latency'] == 'pass' for c in result['cases']) else 'fail'
    # Catalog inventory is deliberately not credited as execution coverage.
    # Missing per-operation mappings must remain visible even after the first
    # sixteen representative scenarios turn green.
    scoped = result['inventory']['row_range_catalog']
    result['inventory_status'] = 'fail' if (result['inventory']['unmapped_target_commands']
        or result['inventory']['changed_catalog_definitions'] or 'catalogs' not in scoped or scoped['errors']) else 'pass'
    result['unsupported_entry_interactions'] = [operation for operation in result['inventory']['service_missing_from_cli']
        if result['inventory']['operations'][operation].get('kind') != 'outside_surface']
    result['entry_point_status'] = 'fail' if result['unsupported_entry_interactions'] else 'pass'
    result['replacement_checklist'] = replacement_checklist(result, json.loads(COVERAGE.read_text()))
    from tests.restore_workflow.coverage import verdict as retained_verdict
    result['retained_coverage'] = retained_verdict(result, json.loads(RETAINED.read_text()))
    result['retained_coverage_status'] = result['retained_coverage']['status']
    result['compatibility'] = compatibility_tests() if run_compatibility else {'status': 'not_run', 'reason': 'use --compatibility for full qualification'}
    result['inputs_stable'] = inputs == qualification_inputs()
    result['native_backend_identity_stable'] = result['native_backend_sha256'] == c_backend.native_backend_identity(ROOT)['sha256']
    result['measurements']['total_run_seconds'] = time.perf_counter()-started_run
    result['status'] = acceptance_status(result)
    from tests.restore_workflow.coverage import migration_preview
    result['migration_preview'] = migration_preview(result, contract)
    return result


def acceptance_status(result):
    """The process exit must include retained coverage, not just scenarios."""
    gates = ('correctness_status', 'latency_status', 'inventory_status',
             'entry_point_status', 'retained_coverage_status')
    return 'pass' if (all(result.get(k) == 'pass' for k in gates)
        and result.get('compatibility', {}).get('status') == 'pass'
        and result.get('inputs_stable') is True
        and result.get('native_backend_identity_stable') is True) else 'fail'


def public_summary(result):
    """Reproducible compact receipt; full local result remains diagnosable."""
    import copy
    import re
    out = copy.deepcopy(result)
    encoded = json.dumps(result, sort_keys=True, separators=(',', ':')).encode()
    out['full_result_sha256'] = hashlib.sha256(encoded).hexdigest()
    inputs = out['qualification_inputs']
    out['qualification_inputs'] = {'head': inputs['head'],
        'tracked_diff_sha256': inputs['tracked_diff_sha256'],
        'files_count': len(inputs['files']),
        'files_sha256': hashlib.sha256(json.dumps(inputs['files'], sort_keys=True,
            separators=(',', ':')).encode()).hexdigest()}
    for case in out['cases']:
        for request in case.get('requests', []):
            request.pop('native_stages', None)
        for sample in case.get('evidence', {}).get('samples', []):
            sample.get('reconciliation', {}).pop('native_profile', None)
            for row in sample.get('diff_actual_work', {}).values():
                readset=row.pop('object_read_set',None)
                if readset is not None:
                    # Preserve measured work; private filesystem coordinates
                    # are an observer detail, not portable published evidence.
                    row['object_read_set_summary']={
                        'paths':len(readset),
                        'initial_bytes':sum(r['size']*r['initial_calls'] for r in readset.values()),
                        'recheck_bytes':sum(r['size']*r['recheck_calls'] for r in readset.values()),
                        'parsed_bytes':sum(r['parse_bytes'] for r in readset.values())}

    # Static mappings are checked in at the pinned contract; avoid duplicating
    # each compatibility node and catalog schema in the result.
    out['inventory'] = {k:v for k,v in out['inventory'].items() if k not in
        {'target_catalog','row_range_catalog','operations'}}
    for entry in out['replacement_checklist']['entries']:
        entry['proofs'] = [{'case': p['case']} for p in entry['proofs']]
    serialized = json.dumps(out, sort_keys=True)
    serialized = re.sub(r'/tmp/[^\s\"\']+', '${TMP}', serialized)
    return json.loads(serialized)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--receipt', type=Path, required=True)
    parser.add_argument('--implementation', choices=('legacy', 'current', 'append'), default='legacy')
    parser.add_argument('--compatibility', action='store_true', help='run the exact named catalog/operation compatibility controls')
    parser.add_argument('--case', action='append', choices=[c['id'] for c in json.loads(CONTRACT.read_text())['required_cases']])
    args = parser.parse_args()
    result = run(args.case, implementation=args.implementation, run_compatibility=args.compatibility)
    # Keep public receipts compact. Complete responses are inspected in-process;
    # their selected assertions and exact refusal are retained below. There is
    # no game media, snapshot or rendered game listing in this fixture report.
    for case in result['cases']:
        for request in case.get('requests', []):
            response = request.pop('result')
            request['response_revision'] = response.get('revision')
            if request['exit_code']:
                request['error'] = response.get('error', response)
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    args.receipt.write_text(json.dumps(result, indent=2, sort_keys=True)+'\n')
    print(json.dumps({'status': result['status'], 'receipt': str(args.receipt),
                      'passed': sum(c['correctness'] == 'pass' for c in result['cases']),
                      'failed': sum(c['correctness'] == 'fail' for c in result['cases'])}))
    return 0 if result['status'] == 'pass' else 1


if __name__ == '__main__':
    raise SystemExit(main())
