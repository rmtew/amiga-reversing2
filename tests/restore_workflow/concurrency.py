"""Event-synchronized normal-client overlap tests with real native work.

Only the entry to the real slow function is delayed. No result is fabricated.
A nonblocking attempt at the actual target lease records legacy blocking;
watchdogs clean up a broken test, and never decide whether overlap passed.
"""
import contextlib
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from amiga_reversing.disasm import restoration_verification, server, target_history
from tests.restore_workflow.cases import ContractFailure, check, mutate, source


def overlap(session, *, verification=False, conflicting=False):
    entered, release, foreground_routed = (threading.Event() for _ in range(3))
    lease_observations = []
    directory = session.fixture['root'].resolve()
    key = str(directory)
    target_history._locks.setdefault(key, threading.RLock())
    real_lock = target_history.target_lock
    real_route = server.route_request
    local = threading.local()
    function = restoration_verification.render_source_from_binary_source_or_raise if verification else server.build_project_listing_artifact_profile

    def slow(*args, **kwargs):
        entered.set()
        if not release.wait(30):
            raise AssertionError('native-stage test barrier watchdog expired')
        return function(*args, **kwargs)

    foreground = type(session)(session.origin, session.fixture)
    foreground_started = threading.Event()

    @contextlib.contextmanager
    def observed_lock(path):
        if PathLike(path) == directory and getattr(local, 'foreground', False):
            lock = target_history._locks[key]
            available = lock.acquire(blocking=False)
            if available:
                lock.release()
            lease_observations.append(available)
            foreground_routed.set()
        with real_lock(path):
            yield

    def route(*args, **kwargs):
        body = args[3] if len(args) > 3 else kwargs.get('body')
        local.foreground = (isinstance(body, dict) and body.get('operation') == 'inspect'
                            and foreground_started.is_set() and entered.is_set() and not release.is_set())
        try:
            # Dynamic target_lock import in the normal route remains authority.
            return real_route(*args, **kwargs)
        finally:
            local.foreground = False

    def foreground_work():
        foreground_started.set()
        # Current rendered context, never a stale locator copied from before
        # the semantic edit. A pending result must not be passed off as current.
        foreground.call('inspect', section_index=0, source_offset=12)
        if conflicting:
            return mutate(foreground, 'target.custom_struct.edit', {'name': 'Pair', 'size': 6})
        return mutate(foreground, 'comment.edit', {'text': 'Saved while native work was gated.'}, offset=12)

    slow_owner = restoration_verification if verification else server
    slow_name = 'render_source_from_binary_source_or_raise' if verification else 'build_project_listing_artifact_profile'
    evidence = {'native_stage_barrier': slow_name, 'foreground_before_release': False,
                'lease_available': lease_observations, 'discarded_work': None, 'retried_work': None}

    def semantic_work():
        result = mutate(session, 'target.custom_struct.add', {'name': 'Pair', 'size': 4}, wait_ready=False)
        session.call('state')  # Dispatch once; do not race foreground with polling.
        return result

    with ThreadPoolExecutor(max_workers=2) as pool, patch.object(slow_owner, slow_name, slow), patch.object(target_history, 'target_lock', observed_lock), patch.object(server, 'route_request', route):
        revision = session.ready()['revision']
        started = time.perf_counter()
        background = pool.submit(session.call, 'verify', expected_revision=revision) if verification else pool.submit(semantic_work)
        try:
            check(entered.wait(30), 'real native work never reached test barrier')
            front = pool.submit(foreground_work)
            check(foreground_routed.wait(30), 'foreground never reached normal target route')
            if False in lease_observations:
                raise ContractFailure('foreground blocked by the target lease held across real native work', evidence)
            try:
                front.result(timeout=30)
            except AssertionError as exc:
                raise ContractFailure(f'foreground refused during wider propagation: {exc}', evidence) from exc
            evidence['foreground_before_release'] = True
            evidence['useful_overlap_seconds'] = time.perf_counter()-started
            foreground_source = source(foreground)
        finally:
            release.set()
            background.result(timeout=60)
            if 'front' in locals():
                with contextlib.suppress(AssertionError):
                    front.result(timeout=60)
            session.requests.extend(foreground.requests)
            session.ready()
    text = source(session)
    if not conflicting:
        check('Saved while native work was gated.' in text, 'background completion lost foreground comment')
    else:
        check(text == foreground_source, 'background overwrote the overlapping foreground definition')
        check(session.ready()['ready'], 'overlapping source result is still stale/pending')
        evidence['conflict_outcome'] = 'foreground definition retained through completed propagation'
    if verification:
        result = background.result()
        check(result.get('subject_revision') == revision or result.get('revision') == revision,
              'frozen verification did not identify its original subject')
    return evidence


def PathLike(path):
    from pathlib import Path
    return Path(path).resolve()
