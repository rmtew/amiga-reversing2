"""Draft facts are replayed/queried without becoming an accepted target."""
import copy
import json
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from amiga_reversing.disasm import disk_set_drafts as drafts, server
from amiga_reversing.disasm.disk_set import DiskSet
from amiga_reversing.disasm.listing_projection import ListingProjectionService
from tests.test_disk_set_state import editable
from amiga_reversing.disasm import restoration
from tests.test_disk_set_state import request
from tests.test_scoped_scalar_arrays import snapshot


@pytest.fixture
def case(tmp_path, monkeypatch):
    service = ListingProjectionService()
    monkeypatch.setattr(server, '_LISTING_PROJECTION_SERVICE', service)
    project, target, media, full = editable(tmp_path, monkeypatch)
    member = tmp_path / 'extracted-main.bin'
    member.write_bytes(DiskSet.load(target, project_root=project).recover(media)[0]['main'])
    def call(operation, **body):
        return restoration.execute(target.name, {
            'operation':operation,'member_id':'main','input_mode':'member',
            'member_paths':{'main':str(member)},**body})
    call('state')
    try:
        yield project, target, member, call, full
    finally:
        service.reset()


def stage(case):
    _, target, _, call, _ = case
    inspected = call('inspect', source_offset=0)
    entry = request(inspected)
    entry.pop('expected_revision')
    before = snapshot(target)
    result = call('draft_create', expected_revision=inspected['revision'], entries=[entry])
    binding = {'expected_revision':result['parent_revision'], 'draft_id':result['draft_id'],
               'expected_draft_revision':result['draft_revision']}
    assert snapshot(target) == before
    return result, binding, before


def test_draft_replays_real_catalog_without_projection_or_stock_mutation(case, monkeypatch):
    from amiga_reversing.disasm import disk_set_state
    def forbidden(*args, **kwargs):
        raise AssertionError('draft authoring must not render or build')
    monkeypatch.setattr(disk_set_state, '_member_packages', forbidden)
    result, binding, before = stage(case)
    _, target, _, call, _ = case
    queried = call('draft_query', **binding)
    assert queried['status'] == 'authored_unverified' and queried['pin_current']
    assert queried['accepted'] is False and queried['promotion_supported'] is False
    assert queried['native_admission'] == 'not_performed_on_draft'
    assert any('Seeds the observed' in r['comment']for r in queried['items'])
    assert queried['actions'][0]['action_id'] == result['actions'][0]['action_id']
    assert snapshot(target) == before
    with pytest.raises(ValueError, match='promotion unsupported'):
        call('draft_promote', **binding, verification_id='forged-or-old')
    assert snapshot(target) == before


@pytest.mark.parametrize('change', ['wrong_bytes','missing_bytes','wrong_revision','wrong_member','wrong_draft','snapshot','backend'])
def test_changed_identity_never_turns_draft_into_current_fact(case, monkeypatch, change):
    project, target, member, call, _ = case
    _, binding, before = stage(case)
    if change == 'wrong_bytes':
        data = bytearray(member.read_bytes()); data[0] ^= 1; member.write_bytes(data)
    elif change == 'missing_bytes':member.unlink()
    elif change == 'wrong_revision':binding['expected_revision'] = '0'*64
    elif change == 'wrong_member':binding['member_id'] = 'return_view'
    elif change == 'wrong_draft':binding['expected_draft_revision'] = '0'*64
    elif change == 'snapshot':
        directory = drafts._directory(target, project, binding['draft_id'])
        (directory/'staged'/target.name/'analysis/main.metadata.json').write_text('{}')
    elif change == 'backend':
        from amiga_reversing.disasm import c_backend
        monkeypatch.setattr(c_backend, 'native_backend_identity', lambda *_:{'sha256':'different'})
    if change in {'wrong_bytes','missing_bytes','backend'}:
        result = call('draft_query', **binding)
        assert result['pin_current'] is False and result['stale_reason']
    else:
        with pytest.raises(ValueError):call('draft_query', **binding)
    with pytest.raises((ValueError, OSError)):
        call('draft_promote', **binding)
    assert snapshot(target) == before


def test_stale_parent_is_diagnosable_but_never_promotable(case):
    _, target, _, call, _ = case
    _, binding, _ = stage(case)
    i = call('inspect', source_offset=0)
    call('interpret', **request(i, text='A different accepted parent annotation.'))
    current = snapshot(target)
    result = call('draft_query', **binding)
    assert not result['pin_current'] and 'parent revision' in result['stale_reason']
    with pytest.raises(ValueError):call('draft_promote', **binding)
    assert snapshot(target) == current


def test_projection_isolated_and_queries_do_not_wait_for_worker(case, monkeypatch):
    from amiga_reversing.disasm import disk_set_state
    _, target, _, call, _ = case
    _, binding, before = stage(case)
    entered, release = threading.Event(), threading.Event()
    original = disk_set_state._member_packages
    def paused(*args, **kwargs):
        entered.set()
        assert release.wait(10)
        return original(*args, **kwargs)
    monkeypatch.setattr(disk_set_state, '_member_packages', paused)
    with ThreadPoolExecutor(max_workers=3) as pool:
        worker = pool.submit(call, 'draft_project', **binding)
        assert entered.wait(10)
        try:
            query = pool.submit(call, 'draft_query', **binding).result(timeout=5)
            stock = pool.submit(call, 'inspect', source_offset=0).result(timeout=5)
            assert query['status'] == 'working' and query['pin_current']
            assert stock['revision'] == binding['expected_revision']
            assert snapshot(target) == before
        finally:release.set()
        rendered = worker.result(timeout=20)
    assert rendered['status'] == 'projected_unverified'
    assert rendered['result']['candidate_revision'] != binding['expected_revision']
    assert snapshot(target) == before
    with pytest.raises(ValueError):call('draft_promote', **binding)


def test_failed_worker_keeps_reason_and_cannot_promote(case, monkeypatch):
    from amiga_reversing.disasm import disk_set_state
    _, target, _, call, _ = case
    _, binding, before = stage(case)
    def fail(*args, **kwargs):raise ValueError('controlled projection refusal')
    monkeypatch.setattr(disk_set_state, '_member_packages', fail)
    with pytest.raises(ValueError, match='controlled projection refusal'):
        call('draft_project', **binding)
    result = call('draft_query', **binding)
    assert result['status'] == 'failed'
    assert result['attempts'][-1]['reason'] == 'controlled projection refusal'
    with pytest.raises(ValueError):call('draft_promote', **binding)
    assert snapshot(target) == before


def test_independent_full_media_result_is_private_not_current_owner_proof(case):
    _, target, _, call, full = case
    _, binding, before = stage(case)
    projected = call('draft_project', **binding)
    verified = full('draft_verify', **binding,
                    expected_candidate_revision=projected['result']['candidate_revision'],
                    expected_source_package_sha256=projected['result']['source_package_sha256'])
    assert verified['status'] == 'verified_private_candidate'
    result = verified['result']
    assert result['coverage']['complete'] and result['coverage']['independent_redecode']
    receipt = result['verification']
    assert receipt['subject_revision'] == projected['result']['candidate_revision']
    assert receipt['subject_revision'] != binding['expected_revision']
    with pytest.raises(ValueError, match='does not match'):
        call('review', expected_revision=binding['expected_revision'],
             verification_id=receipt['receipt_id'], action_id='draft-only',
             decision='accept', reason='Must refuse candidate proof for old stock.')
    with pytest.raises(ValueError):
        call('draft_promote', **binding, verification_id=receipt['receipt_id'])
    assert snapshot(target) == before


def test_failed_media_verification_retains_diagnostic_and_refuses_promotion(case):
    _, target, _, call, full = case
    _, binding, before = stage(case)
    call('draft_project', **binding)
    with pytest.raises((ValueError, OSError)):
        full('draft_verify', **binding, media_paths={})
    result = call('draft_query', **binding)
    assert result['status'] == 'failed'
    assert result['attempts'][-1]['operation'] == 'draft_verify'
    assert result['attempts'][-1]['status'] == 'failed'
    assert result['attempts'][-1]['reason']
    with pytest.raises(ValueError):call('draft_promote', **binding)
    assert snapshot(target) == before


@pytest.mark.parametrize('changed', ['source', 'backend'])
def test_identity_change_during_projection_is_retained_failure(case, monkeypatch, changed):
    from amiga_reversing.disasm import disk_set_state, c_backend
    _, target, member, call, _ = case
    _, binding, before = stage(case)
    original = disk_set_state._member_packages
    def changed_after(*args, **kwargs):
        result = original(*args, **kwargs)
        if changed == 'source':
            data = bytearray(member.read_bytes()); data[0] ^= 1; member.write_bytes(data)
        else:
            monkeypatch.setattr(c_backend, 'native_backend_identity', lambda *_:{'sha256':'changed'})
        return result
    monkeypatch.setattr(disk_set_state, '_member_packages', changed_after)
    with pytest.raises(ValueError):call('draft_project', **binding)
    result = call('draft_query', **binding)
    assert result['status'] == 'failed' and not result['pin_current']
    assert result['attempts'][-1]['status'] == 'failed'
    assert snapshot(target) == before


def test_create_refuses_preview_and_embedded_owner_before_preparation(case, monkeypatch):
    from amiga_reversing.disasm import disk_set_state
    _, target, _, call, _ = case
    i = call('inspect', source_offset=0);e=request(i);e.pop('expected_revision')
    before = snapshot(target)
    def forbidden(*args, **kwargs):raise AssertionError('unexpected preparation')
    monkeypatch.setattr(disk_set_state, '_artifact', forbidden)
    invalid = copy.deepcopy(e);invalid['context']['element_kind']=None
    with pytest.raises(ValueError, match='preview'):
        call('draft_create', expected_revision=i['revision'], entries=[invalid])
    with pytest.raises(ValueError, match='canonical analysis owner'):
        call('draft_create', member_id='return_view', expected_revision=i['revision'], entries=[e])
    assert snapshot(target) == before


def test_other_owner_cannot_open_draft(case):
    project, target, _, call, _ = case
    _, binding, before = stage(case)
    other = target.parent/'another-owner'
    with pytest.raises(ValueError, match='unknown draft'):
        drafts.execute(other, {'operation':'draft_promote','member_id':'main',**binding},
                       project_root=project)
    assert not other.exists() and snapshot(target) == before


@pytest.mark.parametrize('key', ['expected_candidate_revision', 'expected_source_package_sha256'])
def test_verifier_requires_the_exact_projected_identity(case, key):
    _, target, _, call, full = case
    _, binding, before = stage(case)
    projected = call('draft_project', **binding)['result']
    check = {'expected_candidate_revision':projected['candidate_revision'],
             'expected_source_package_sha256':projected['source_package_sha256']}
    check[key] = '0'*64
    with pytest.raises(ValueError, match='projected draft identity'):
        full('draft_verify', **binding, **check)
    status = call('draft_query', **binding)
    assert status['status'] == 'failed' and status['attempts'][-1]['status']=='failed'
    assert snapshot(target) == before


def test_http_route_does_not_reacquire_stock_lease_for_pinned_worker(case, monkeypatch):
    """Exercise the outer HTTP router as well as domain execution."""
    from types import SimpleNamespace
    from amiga_reversing.disasm import disk_set_state
    _, target, member, call, _ = case
    _, binding, before = stage(case)
    monkeypatch.setattr(server, 'get_project', lambda _:SimpleNamespace(target_dir=str(target)))
    def route(operation, **body):
        return server.route_request('POST',f'/api/projects/{target.name}/restoration',{},
            {'operation':operation,'member_id':'main','input_mode':'member',
             'member_paths':{'main':str(member)},**body})['data']
    entered, release = threading.Event(), threading.Event()
    original = disk_set_state._member_packages
    def paused(*args, **kwargs):
        entered.set()
        assert release.wait(10)
        return original(*args, **kwargs)
    monkeypatch.setattr(disk_set_state, '_member_packages', paused)
    with ThreadPoolExecutor(max_workers=3) as pool:
        worker = pool.submit(route,'draft_project',**binding)
        assert entered.wait(10)
        try:
            queried = pool.submit(route,'draft_query',**binding).result(timeout=2)
            assert queried['status']=='working' and queried['pin_current']
            stock = pool.submit(route,'inspect',source_offset=0).result(timeout=2)
            assert stock['revision']==binding['expected_revision']
        finally:release.set()
        assert worker.result(timeout=20)['status']=='projected_unverified'
    assert snapshot(target)==before


@pytest.mark.parametrize('operation', ['inspect','query','interpret_batch','verify','draft_create','draft_query','draft_project','draft_verify'])
def test_only_pinned_snapshot_workers_leave_outer_http_lease(case, monkeypatch, operation):
    from types import SimpleNamespace
    from amiga_reversing.disasm import target_history
    _, target, _, _, _ = case
    monkeypatch.setattr(server, 'get_project', lambda _:SimpleNamespace(target_dir=str(target)))
    def observe(*args, **kwargs):
        return {'held':str(target.resolve()) in getattr(target_history._local,'held',set()),
                'snapshot':server._LISTING_CACHE_KEY_SNAPSHOT.get() is not None}
    monkeypatch.setattr(server, '_route_request_unlocked', observe)
    result=server.route_request('POST',f'/api/projects/{target.name}/restoration',{},
                                {'operation':operation,'skip_lock':True})
    expected = operation not in ('draft_project','draft_verify')
    assert result == {'held':expected,'snapshot':expected}


def test_draft_named_body_does_not_unlock_another_http_route(case, monkeypatch):
    from types import SimpleNamespace
    from amiga_reversing.disasm import target_history
    _, target, _, _, _ = case
    monkeypatch.setattr(server, 'get_project', lambda _:SimpleNamespace(target_dir=str(target)))
    monkeypatch.setattr(server, '_route_request_unlocked',lambda *a,**k:
        str(target.resolve()) in getattr(target_history._local,'held',set()))
    assert server.route_request('POST',f'/api/projects/{target.name}/command',{},
                                {'operation':'draft_project'})
    assert server.route_request('GET',f'/api/projects/{target.name}/restoration',{},
                                {'operation':'draft_project'})


@pytest.mark.parametrize('component', ['environment', 'renderer'])
def test_stale_draft_names_preparation_component_without_exposing_values(case, monkeypatch, component):
    from amiga_reversing.disasm import c_backend, reproduction
    _, _, _, call, _ = case
    _, binding, _ = stage(case)
    if component=='environment':
        monkeypatch.setattr(c_backend,'_projection_environment_identity',lambda:'changed-environment-hash')
        expected='environment_sha256'
    else:
        monkeypatch.setattr(reproduction,'source_renderer_tool_stamps',lambda *_:{'changed':'stamp'})
        expected='renderer_stamps'
    queried=call('draft_query',**binding)
    assert not queried['pin_current'] and expected in queried['stale_reason']
    assert 'changed-environment-hash'not in queried['stale_reason']


def test_unsupported_promote_does_not_hold_stock_lease_waiting_for_private_job(case, monkeypatch):
    from types import SimpleNamespace
    from amiga_reversing.disasm.target_history import target_lock
    project, target, member, call, _ = case
    _, binding, before = stage(case)
    directory = drafts._directory(target, project, binding['draft_id'])
    monkeypatch.setattr(server,'get_project',lambda _:SimpleNamespace(target_dir=str(target)))
    entered,done=threading.Event(),threading.Event()
    original=server._route_request_unlocked
    def observed(method,path,query,body=None):
        if body and body.get('operation')=='draft_promote':entered.set()
        return original(method,path,query,body)
    monkeypatch.setattr(server,'_route_request_unlocked',observed)
    def route(operation,**body):
        return server.route_request('POST',f'/api/projects/{target.name}/restoration',{},
            {'operation':operation,'member_id':'main','input_mode':'member',
             'member_paths':{'main':str(member)},**body})
    failures=[]
    def promote():
        try:route('draft_promote',**binding)
        except ValueError as exc:failures.append(str(exc))
        finally:done.set()
    with target_lock(directory):
        promoter=threading.Thread(target=promote,daemon=True);promoter.start()
        import time
        deadline=time.monotonic()+3
        while not entered.is_set()and not done.is_set():
            assert time.monotonic()<deadline
            done.wait(.01)
        reader=threading.Thread(target=lambda:route('state'),daemon=True);reader.start()
        reader.join(timeout=1)
        completed_before_unlock=not reader.is_alive()
    promoter.join(timeout=5);reader.join(timeout=5)
    assert completed_before_unlock,'unsupported promotion blocked the stock owner behind a private job'
    assert failures and 'promotion unsupported' in failures[0]
    assert snapshot(target)==before
