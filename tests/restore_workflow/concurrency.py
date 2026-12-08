"""Event-synchronized normal-client overlap tests with real native work.

Only the entry to the real slow function is delayed. No result is fabricated.
A nonblocking attempt at the actual target lease records legacy blocking;
watchdogs clean up a broken test, and never decide whether overlap passed.
"""
import contextlib
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from queue import Queue
from unittest.mock import patch

from amiga_reversing.disasm import restoration_verification, server, target_history
from tests.restore_workflow.cases import (
    ContractFailure,
    OperationRefusal,
    check,
    mutate,
    prepare_record,
    source,
    stale_and_matching_review,
)
from tests.restore_workflow.fixture import fresh_server


def checked_completion(state, base, *, conflict):
    """Equality of foreground output alone is never a conflict outcome."""
    job = state.get('job') or {}
    check(job.get('base_revision') == base and job.get('result_revision') == state['revision'],
          'completed propagation lacks exact base/result revision binding')
    for key in ('discarded_work', 'retried_work'):
        check(type(job.get(key)) is int and job[key] >= 0, f'missing actual {key} count')
    if conflict:
        check(job.get('outcome') in {'conflict', 'recomputed'}, 'explicit conflict/recompute outcome required')
        check(job['discarded_work']+job['retried_work'] > 0, 'invalidated native work is not accounted for')
    return job


def checked_original_completion(state, base, *, job_id, analysis_invocations):
    """An unrelated annotation must not turn acceptance into a hidden retry."""
    job = checked_completion(state, base, conflict=False)
    check(job.get('outcome') in {'completed', 'accepted'},
          'originally gated analysis was not accepted')
    check(job.get('job_id') == job_id and isinstance(job_id, str),
          'completion does not identify the originally gated job')
    check(analysis_invocations == 1 and job['discarded_work'] == job['retried_work'] == 0,
          'unrelated save discarded or reran the originally gated analysis')
    check(type(job.get('reconciled_components')) is int and job['reconciled_components'] >= 0,
          'narrow reconciliation work was not reported separately')
    return job


def overlap(session, *, verification=False, conflicting=False):
    current = session.ready().get('authority') == 'current_definitions_review_v1'
    if not verification and 'Pair_second(a0)' not in source(session):
        prepare_record(session)
    if not verification:
        check('Pair_second(a0)' in source(session), 'baseline dependent operand absent')
    entered, release, foreground_routed = (threading.Event() for _ in range(3))
    lease_observations = []
    lease_waits = []
    clocks = {}
    gate_lock = threading.Lock()
    ownership_lock = threading.Lock()
    held_by = {}
    progress = Queue()
    directory = session.fixture['root'].resolve()
    key = str(directory)
    target_history._locks.setdefault(key, threading.RLock())
    real_lock = target_history.target_lock
    real_route = server.route_request
    local = threading.local()
    from amiga_reversing.tools import definition_checkpoint
    function = (restoration_verification.render_source_from_binary_source_or_raise if verification
                else definition_checkpoint.reconcile_artifact if current
                else server.build_project_listing_artifact_profile)

    def slow(*args, **kwargs):
        with gate_lock:
            clocks['analysis_invocations'] = clocks.get('analysis_invocations', 0)+1
            first = not entered.is_set()
            if first:
                clocks['entered'] = time.perf_counter()
                clocks['gated_thread'] = threading.get_ident()
                entered.set()
        if not first:
            return function(*args, **kwargs)
        if not release.wait(30):
            raise AssertionError('native-stage test barrier watchdog expired')
        return function(*args, **kwargs)

    foreground = type(session)(session.origin, session.fixture)
    foreground_started = threading.Event()

    @contextlib.contextmanager
    def observed_lock(path):
        own_target = PathLike(path) == directory
        foreground_request = own_target and getattr(local, 'foreground', False)
        if foreground_request:
            lock = target_history._locks[key]
            available = lock.acquire(blocking=False)
            if available:
                lock.release()
            lease_observations.append(available)
            with ownership_lock:
                gated_owner = bool(held_by.get(clocks.get('gated_thread')))
            if not available and gated_owner:
                progress.put('blocked_by_gated_worker')
        started = time.perf_counter()
        with real_lock(path):
            if foreground_request:
                lease_waits.append(time.perf_counter()-started)
            thread = threading.get_ident()
            if own_target:
                with ownership_lock:
                    held_by[thread] = held_by.get(thread, 0)+1
            try:
                yield
            finally:
                if own_target:
                    with ownership_lock:
                        held_by[thread] -= 1

    def route(*args, **kwargs):
        body = args[3] if len(args) > 3 else kwargs.get('body')
        local.foreground = (isinstance(body, dict) and body.get('operation') == 'inspect'
                            and foreground_started.is_set() and entered.is_set() and not release.is_set())
        if local.foreground:
            foreground_routed.set()
        try:
            # Dynamic target_lock import in the normal route remains authority.
            return real_route(*args, **kwargs)
        finally:
            local.foreground = False

    def foreground_work():
        clocks['foreground_start'] = time.perf_counter()
        foreground_started.set()
        # Current rendered context, never a stale locator copied from before
        # the semantic edit. A pending result must not be passed off as current.
        foreground.call('inspect', section_index=0, source_offset=12)
        if conflicting:
            return mutate(foreground, 'target.custom_struct_field.rename',
                          {'struct_name': 'Pair', 'offset': 2, 'name': 'foreground_second'})
        return mutate(foreground, 'comment.edit', {'text': 'Saved while native work was gated.'}, offset=12)

    slow_owner = restoration_verification if verification else definition_checkpoint if current else server
    slow_name = ('render_source_from_binary_source_or_raise' if verification
                 else 'reconcile_artifact' if current else 'build_project_listing_artifact_profile')
    evidence = {'native_stage_barrier': slow_name, 'foreground_before_release': False,
                'lease_available': lease_observations, 'lease_waits_seconds': lease_waits,
                'discarded_work': None, 'retried_work': None}

    def semantic_work():
        result = mutate(session, 'target.custom_struct_field.rename',
                        {'struct_name': 'Pair', 'offset': 2, 'name': 'background_second'}, wait_ready=False)
        evidence['background_dispatch_seconds'] = next(r['seconds'] for r in reversed(session.requests)
                                                     if r['operation'] == 'interpret' and r['exit_code'] == 0)
        state = session.call('state')  # Dispatch once; do not race foreground with polling.
        clocks['job_id'] = (state.get('job') or {}).get('job_id')
        return result

    with ThreadPoolExecutor(max_workers=2) as pool, patch.object(slow_owner, slow_name, slow), patch.object(target_history, 'target_lock', observed_lock), patch.object(server, 'route_request', route):
        base_state = session.ready()
        revision = base_state['revision']
        base_subject = base_state['subject_revision']
        started = time.perf_counter()
        rejected = False
        background = pool.submit(session.call, 'verify', expected_revision=revision) if verification else pool.submit(semantic_work)
        try:
            check(entered.wait(30), 'real native work never reached test barrier')
            front = pool.submit(foreground_work)
            front.add_done_callback(lambda _future: progress.put('foreground_completed'))
            check(foreground_routed.wait(30), 'foreground never reached normal target route')
            if progress.get(timeout=30) == 'blocked_by_gated_worker':
                raise ContractFailure('foreground blocked by the target lease held across real native work', evidence)
            try:
                foreground_result = front.result(timeout=30)
            except OperationRefusal as exc:
                error = str(exc.payload.get('error', ''))
                if conflicting and (exc.payload.get('code') == 'dependency_conflict' or error.startswith('dependency_conflict:')):
                    rejected = True
                    evidence.update(conflict_outcome='explicit_foreground_dependency_refusal', rejected_foreground_edits=1)
                else:
                    raise ContractFailure(f'foreground refused during wider propagation: {exc}', evidence) from exc
            evidence['foreground_before_release'] = True
            evidence['useful_overlap_seconds'] = time.perf_counter()-clocks['foreground_start']
            samples = [r['seconds'] for r in foreground.requests if r['exit_code'] == 0 and r['operation'] in {'inspect', 'interpret'}]
            evidence['foreground_seconds'] = max(samples) if samples else None
            foreground_source = source(foreground)
        finally:
            clocks['released'] = time.perf_counter()
            release.set()
            dispatched = background.result(timeout=60)
            if not verification:
                session.complete(dispatched)
            if 'front' in locals():
                with contextlib.suppress(AssertionError):
                    front.result(timeout=60)
            session.requests.extend(foreground.requests)
            completed_state = session.ready()
            evidence['background_completion_seconds'] = time.perf_counter()-started
            evidence['test_gate_held_seconds'] = clocks['released']-clocks.get('entered', clocks['released'])
    text = source(session)
    if not conflicting:
        check('Saved while native work was gated.' in text, 'background completion lost foreground comment')
        if not verification:
            check('Pair_background_second(a0)' in text, 'completed semantic result lost its actual dependent operand')
            job = checked_original_completion(completed_state, revision,
                                             job_id=clocks.get('job_id'),
                                             analysis_invocations=clocks['analysis_invocations'])
            evidence['reconciled_components'] = job['reconciled_components']
            evidence['analysis_invocations'] = clocks['analysis_invocations']
            for key in ('discarded_work', 'retried_work'):
                evidence[key] = job[key]
            with fresh_server() as (origin, _):
                reopened = type(session)(origin, session.fixture)
                reopened.ready()
                fresh_text = source(reopened)
                check('Pair_background_second(a0)' in fresh_text and 'Saved while native work was gated.' in fresh_text,
                      'fresh reopen lost either dependent semantic output or foreground annotation')
                session.requests.extend(reopened.requests)
    else:
        job = checked_completion(completed_state, revision, conflict=not rejected)
        if not rejected:
            check(text == foreground_source, 'background overwrote the overlapping foreground definition')
        for key in ('discarded_work', 'retried_work'):
            evidence[key] = job[key]
        if rejected:
            check('Pair_background_second(a0)' in text, 'refused foreground edit corrupted the completed proposal')
            mutate(session, 'target.custom_struct_field.rename', {'struct_name': 'Pair', 'offset': 2, 'name': 'foreground_second'})
            text = source(session)
            evidence.update(explicit_refresh_retry=True, retried_requests=1)
        else:
            evidence['conflict_outcome'] = job['outcome']
        check('Pair_foreground_second(a0)' in text and 'Pair_background_second(a0)' not in text,
              'conflicting dependent operands do not match saved foreground definition')
    if verification:
        result = background.result()
        check(result.get('subject_revision') == base_subject or result.get('verified_revision') == revision,
              'frozen verification did not identify its original subject')
        receipt_id = result.get('receipt_id')
        check(isinstance(receipt_id, str), 'verification returned no usable normal review receipt')
        action = foreground_result['action']['action_id']
        evidence.update(stale_and_matching_review(session, receipt_id, action),
                        work_accounting_scope='two distinct driver-level verification subjects, not native pass counts')
    return evidence


def PathLike(path):
    from pathlib import Path
    return Path(path).resolve()
