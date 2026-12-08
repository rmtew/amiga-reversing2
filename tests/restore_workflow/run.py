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
import os
import subprocess
import sys
import time
from pathlib import Path

from amiga_reversing.disasm.disk_set_state import MEMBER_OPERATIONS
from amiga_reversing.disasm.manual_action_catalog import target_action_catalog
from tests.restore_workflow.cases import CASES
from tests.restore_workflow.fixture import ROOT, SOURCE, project_fixture, real_server

CONTRACT = ROOT / 'docs/contracts/restore-workflow-v1.json'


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
    catalog = [{'id': c['action_id'], 'action': c.get('action'), 'effect': c.get('effect'),
                'category': c.get('category'), 'required_parameters': c.get('parameter_schema', {}).get('required', []),
                'coverage': 'not_yet_mapped_to_executable_case'} for c in target_action_catalog()]
    case_commands = {}
    case_tree = ast.parse(Path(__file__).with_name('cases.py').read_text())
    for name, implementation in CASES.items():
        function = next(n for n in case_tree.body if isinstance(n, ast.FunctionDef) and n.name == implementation.__name__)
        for value in ast.walk(function):
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                case_commands.setdefault(value.value, []).append(name)
    for command in catalog:
        if command['id'] in case_commands:
            command['coverage'] = {'required_cases': case_commands[command['id']],
                                   'limit': 'representative operation, not every parameter combination'}
    return {'cli_operations': sorted(cli), 'raw_service_operations': sorted(service),
            'disk_set_member_operations': list(MEMBER_OPERATIONS),
            'service_missing_from_cli': sorted((service | set(MEMBER_OPERATIONS))-set(cli)),
            'target_catalog': catalog,
            'row_range_catalog': {'status': 'requires_current_native_context'},
            'experimental_clients': ['amiga_reversing.tools.definition_edit_session'],
            'unmapped_target_commands': [c['id'] for c in catalog if isinstance(c['coverage'], str)],
            'coverage_status': 'incomplete: each required case needs executable assertions; inventory is not coverage'}


class Session:
    def __init__(self, origin, fixture):
        self.origin, self.fixture, self.requests = origin, fixture, []

    def call(self, operation, **parameters):
        command = [sys.executable, '-m', 'amiga_reversing.tools.restoration',
                   '--server', self.origin, '--target', self.fixture['target'],
                   '--timeout', '120', operation, '--request', '-']
        started = time.perf_counter()
        process = subprocess.run(command, input=json.dumps(parameters), text=True,
                                 capture_output=True, cwd=ROOT,
                                 env={**os.environ, 'PYTHONPATH': str(ROOT)}, timeout=125)
        elapsed = time.perf_counter()-started
        output = process.stdout if process.returncode == 0 else process.stderr
        # No target paths, random temporary names, native state or binary payloads.
        try:
            value = json.loads(output)
        except ValueError:
            value = {'error': output.strip()}
        public = json.loads(json.dumps(value).replace(str(ROOT), '${ROOT}').replace(self.fixture['target'], '${TARGET}'))
        self.requests.append({'operation': operation, 'exit_code': process.returncode,
                              'seconds': elapsed, 'result': public,
                              'latency_budget_seconds': (
                                  0.25 if operation in {'inspect', 'query'} or
                                  (operation == 'interpret' and parameters.get('command_id') in {'comment.edit', 'label.rename'})
                                  else 5.0 if operation in {'interpret', 'interpret_batch', 'rollback', 'export'} else None)})
        if process.returncode:
            # argparse usage is not the domain failure. Preserve its final
            # error line while keeping the complete response in the receipt.
            error = str(public.get('error', public))
            raise AssertionError(f'{operation}: {error.splitlines()[-1] if error else value}')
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


def run(case_ids=None):
    contract = json.loads(CONTRACT.read_text())
    result = {'schema': 'restore-workflow-result-v1',
              'contract_sha256': hashlib.sha256(CONTRACT.read_bytes()).hexdigest(),
              'fixture_source_sha256': hashlib.sha256(SOURCE.read_bytes()).hexdigest(),
              'revision': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
              'implementation_dirty': bool(subprocess.check_output(['git', 'diff', '--name-only'], cwd=ROOT, text=True).strip()),
              'inventory': inventory(), 'cases': [], 'measurements': {},
              'release_qualified': False}
    from amiga_reversing.disasm import c_backend
    result['native_backend_sha256'] = c_backend.native_backend_identity(ROOT)['sha256']
    result['harness_sha256'] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                                for p in Path(__file__).parent.glob('*.py')}
    result['worktree_diff_sha256'] = hashlib.sha256(subprocess.check_output(['git', 'diff', '--binary'], cwd=ROOT)).hexdigest()
    with real_server() as origin:
        for case in contract['required_cases']:
            report = {'id': case['id'], 'correctness': 'fail', 'latency': 'unmeasured'}
            result['cases'].append(report)
            if case_ids and case['id'] not in case_ids:
                report['reason'] = 'not_exercised_in_focused_run: required case remains red'
                continue
            if case['id'] not in CASES:
                report['reason'] = 'unimplemented_contract_assertions: not accepted as a pass'
                continue
            with project_fixture() as fixture:
                session = Session(origin, fixture)
                result['fixture_payload_sha256'] = hashlib.sha256(fixture['raw']).hexdigest()
                started = time.perf_counter()
                try:
                    session.ready()
                    admitted = time.perf_counter()
                    report['admission_seconds'] = admitted-started
                    report['evidence'] = CASES[case['id']](session)
                    report['correctness'] = 'pass'
                except (AssertionError, ValueError, KeyError, StopIteration) as exc:
                    report['reason'] = f'{type(exc).__name__}: {exc}'
                    if hasattr(exc, 'evidence'):
                        report['evidence'] = exc.evidence
                report['total_seconds'] = time.perf_counter()-started
                measured = [r for r in session.requests if r['latency_budget_seconds'] is not None]
                report['latency'] = ('fail' if any(r['seconds'] > r['latency_budget_seconds'] for r in measured)
                                     else 'pass' if measured else 'unmeasured')
                report['requests'] = session.requests
    result['correctness_status'] = 'pass' if all(c['correctness'] == 'pass' for c in result['cases']) else 'fail'
    result['latency_status'] = 'pass' if all(c['latency'] == 'pass' for c in result['cases']) else 'fail'
    # Catalog inventory is deliberately not credited as execution coverage.
    # Missing per-operation mappings must remain visible even after the first
    # sixteen representative scenarios turn green.
    result['inventory_status'] = 'fail' if result['inventory']['unmapped_target_commands'] else 'pass'
    result['status'] = 'pass' if all(result[k] == 'pass' for k in ('correctness_status', 'latency_status', 'inventory_status')) else 'fail'
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--receipt', type=Path, required=True)
    parser.add_argument('--case', action='append', choices=[c['id'] for c in json.loads(CONTRACT.read_text())['required_cases']])
    args = parser.parse_args()
    result = run(args.case)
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
