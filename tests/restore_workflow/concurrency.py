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


def overlap(session, *, verification=False):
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
                raise ContractFailure(f'foreground refused during wider propagation: {exc}', evidence) from exc
            evidence['foreground_before_release'] = True
            evidence['useful_overlap_seconds'] = time.perf_counter()-clocks['foreground_start']
            samples = [r['seconds'] for r in foreground.requests if r['exit_code'] == 0 and r['operation'] in {'inspect', 'interpret'}]
            evidence['foreground_seconds'] = max(samples) if samples else None
            source(foreground)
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


def owner_jobs(session, *, conflicting):
    """Two actual semantic jobs; busy rejection cannot pass either control."""
    from amiga_reversing.tools import definition_checkpoint as dc
    from tests.restore_workflow.cases import clean_reopen_agreement

    prepare_record(session)
    entered, release = threading.Event(), threading.Event()
    original = dc.reconcile_artifact
    calls = []
    lock = threading.Lock()
    dispatched = None
    foreground = type(session)(session.origin, session.fixture)
    evidence = {'overlapping_owner': conflicting, 'busy_rejection_is_dependency_proof': False,
                'analysis_scope': 'whole accepted CFG', 'discarded_work': None, 'retried_work': None}

    def gated(*args, **kwargs):
        with lock:
            calls.append(threading.get_ident())
            first = len(calls) == 1
        if first:
            entered.set()
            check(release.wait(30), 'semantic owner gate watchdog expired')
        return original(*args, **kwargs)

    try:
        with patch.object(dc, 'reconcile_artifact', gated):
            dispatched = mutate(session, 'target.data_block.element.set',
                {'layout_id': 'pairs', 'offset': 0, 'width': 4, 'kind': 'array',
                 'array_count': 1, 'array_stride': 4, 'binding_kind': 'custom_struct', 'type_id': 'Pair'},
                wait_ready=False)
            check(entered.wait(30), 'background owner reconciliation never started')
            start = time.perf_counter()
            if conflicting:
                mutate(foreground, 'target.data_block.layout.remove', {'layout_id': 'pairs'})
                check('Pair_second(a0)' not in source(foreground), 'foreground owner removal did not retract its consumer')
            else:
                row = foreground.call('inspect', source_offset=12)
                ev = {'reason': 'Separate data owner at [36,40), adjacent to but disjoint from [28,36).',
                      'evidence_refs': [row['locator']['row_key']]}
                response = foreground.call('interpret_batch', expected_revision=row['revision'], entries=[
                    {'command_id': 'target.data_block.layout.create', 'context': {'kind': 'target'},
                     'parameters': {'layout_id': 'tail', 'hunk': 0, 'source_start': 36, 'source_end': 40,
                                    'name': 'tail_record', 'default_unit': 'word'}, 'evidence': ev},
                    {'command_id': 'target.data_block.element.set', 'context': {'kind': 'target'},
                     'parameters': {'layout_id': 'tail', 'offset': 0, 'width': 4, 'kind': 'array',
                                    'array_count': 1, 'array_stride': 4, 'binding_kind': 'custom_struct', 'type_id': 'Pair'},
                     'evidence': ev}])
                foreground.complete(response)
                check('tail_record' in source(foreground), 'independent foreground record was not saved')
            evidence['useful_overlap_seconds'] = time.perf_counter()-start
            evidence['foreground_before_release'] = not release.is_set()
            evidence['native_invocations_before_release'] = len(calls)
    except OperationRefusal as exc:
        raise ContractFailure('second semantic job was refused before dependency reconciliation: '+str(exc), evidence) from exc
    finally:
        release.set()
        session.requests.extend(foreground.requests)
        if dispatched is not None:
            try:
                result = session.complete(dispatched)
                evidence['background_outcome'] = 'accepted'
                evidence.update({key: result['job'][key] for key in ('discarded_work', 'retried_work')})
            except OperationRefusal as exc:
                evidence['background_outcome'] = exc.payload.get('outcome')
                evidence['background_error'] = str(exc)
                evidence['changed_components'] = exc.payload.get('changed_components', [])
                evidence.update({key: exc.payload.get(key) for key in ('discarded_work', 'retried_work')})
    check(evidence.get('native_invocations_before_release') == 2,
          'semantic overlap was not tested through two actual native jobs')
    if conflicting:
        check(evidence.get('background_outcome') == 'conflict' and evidence.get('discarded_work') == 1,
              'overlapping owner did not produce an explicit stale dependency refusal')
        check('Pair_second(a0)' not in source(session), 'refused background result overwrote owner removal')
        clean_reopen_agreement(session)
        mutate(session, 'target.data_block.layout.create',
               {'layout_id': 'pairs', 'hunk': 0, 'source_start': 28, 'source_end': 36,
                'name': 'record_pairs', 'default_unit': 'word'})
        mutate(session, 'target.data_block.element.set',
               {'layout_id': 'pairs', 'offset': 0, 'width': 4, 'kind': 'array', 'array_count': 1,
                'array_stride': 4, 'binding_kind': 'custom_struct', 'type_id': 'Pair'})
        check('Pair_second(a0)' in source(session), 'explicit refreshed retry did not restore the intended binding')
        evidence['explicit_refresh_retry'] = True
    else:
        if evidence.get('background_outcome') != 'accepted':
            raise ContractFailure('independent semantic owners still hit the conservative whole-subject read set', evidence)
        check(evidence['discarded_work'] == evidence['retried_work'] == 0, 'independent owner required discarded/replayed analysis')
        check('tail_record' in source(session) and 'Pair_second(a0)' in source(session), 'independent owner result was lost')
        clean_reopen_agreement(session)
    return evidence
