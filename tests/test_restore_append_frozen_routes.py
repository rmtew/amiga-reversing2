"""Normal frozen consumers must select the same append authority, never default HEAD."""
import pytest
from tests.restore_workflow.fixture import real_server,fresh_server,ROOT,fixture_backend,project_fixture
from tests.restore_workflow.persistent_session import fixture_case,field_batch
from tests.restore_workflow.run import Session
from tests.restore_workflow.cases import OperationRefusal


def test_append_nested_inventory_client_cannot_admit_default(tmp_path):
    with fixture_backend('append-first'),project_fixture() as fixture,real_server() as origin:
        # Disk and scaled inventory cases also construct this minimal dictionary.
        c=Session(origin,{'root':fixture['root'],'target':fixture['target']})
        actual=c.call('state',migrate_current_definitions=True)
        assert actual['storage_backend']=='append-first'
        assert 'restore-append-primary-v2' in (fixture['root']/'.restore-current'/'HEAD').read_text()


def test_append_inventory_refuses_a_fresh_other_backend():
    with project_fixture() as fixture,real_server() as origin:
        Session(origin,fixture).call('state',migrate_current_definitions=True)
        with fixture_backend('append-first'):
            selected=Session(origin,{'root':fixture['root'],'target':fixture['target']})
            with pytest.raises(AssertionError,match='another backend'):
                selected.call('inspect',source_offset=6)
            assert selected.requests==[], 'wrong backend was dispatched before refusing'


def test_append_normal_frozen_export_verify_and_cold_reopen(tmp_path,record_property):
    import json,time
    def stable(result):
        # Runtime profiling is not frozen source or package content.
        return {k:v for k,v in result.items() if k!='listing_profile'}
    with fixture_case(tmp_path,False) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture)
        base=c.call('state',migrate_current_definitions=True,storage_backend='append-first')['revision']
        pin=c.call('state',expected_revision=base,tool_authority='sealed_native_v1')['revision']
        before=c.call('export',revision=pin,binary_assets=True)
        row=c.call('inspect',expected_revision=pin,source_offset=6)
        saved=c.complete(c.call('interpret_batch',expected_revision=pin,entries=field_batch(row,'frozen_normal',comment='Normal frozen route.')))
        exported=c.call('export',revision=saved['revision'],binary_assets=True)
        assert exported['revision']==saved['revision'] and 'Pair_frozen_normal' in exported['source_text']
        proof=c.call('verify',expected_revision=saved['revision'],binary_assets=True)
        assert proof['frozen_revision']==saved['revision']
        assert proof['framework_exact'] and proof['exact'] and proof['status']=='exact'
        assert proof['definition_root_pin']=={'revision':saved['revision'],'snapshot':saved['actions'][0]['action_id'].split(':')[4]}
        with fresh_server() as (fresh,_):
            cold=Session(fresh,fixture)
            started=time.perf_counter()
            assert stable(cold.call('export',revision=saved['revision'],binary_assets=True))==stable(exported)
            cold_reopen_seconds=time.perf_counter()-started
            assert cold.call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'])['revision']==pin
            assert stable(cold.call('export',revision=pin,binary_assets=True))==stable(before)
            assert stable(cold.call('export',revision=saved['revision'],binary_assets=True))==stable(exported)
            with pytest.raises(OperationRefusal):cold.call('export',revision='0'*64)
        record_property('normal_append_frozen',json.dumps({'proof':proof,'historical_revision':saved['revision'],'reopened_inverse':pin,'cold_reopen_export_seconds':cold_reopen_seconds}))


def test_append_frozen_export_final_original_guard(tmp_path,monkeypatch):
    import contextlib
    from amiga_reversing.tools import source_definition_records as records
    with fixture_case(tmp_path,False) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True,storage_backend='append-first')['revision']
        original=fixture['original'].read_bytes();renderer=records.source_resource
        @contextlib.contextmanager
        def damage(*a,**kw):
            with renderer(*a,**kw) as artifact:yield artifact
            fixture['original'].write_bytes(bytes([original[0]^1])+original[1:])
        try:
            with monkeypatch.context() as patch:
                patch.setattr(records,'source_resource',damage)
                with pytest.raises(OperationRefusal,match='changed|digest|sha256|identity'):
                    c.call('export',revision=base)
        finally:fixture['original'].write_bytes(original)
        assert c.call('state')['revision']==base


def test_append_disk_whole_media_export_is_explicitly_unqualified(tmp_path):
    with fixture_case(tmp_path,True) as (fixture,route),real_server() as origin:
        c=Session(origin,fixture);base=c.call('state',migrate_current_definitions=True,storage_backend='append-first',**route)['revision']
        with pytest.raises(OperationRefusal,match='all canonical owners'):
            c.call('export',revision=base)
        assert c.call('state',**route)['revision']==base


def test_append_frozen_export_overlaps_current_save(tmp_path,monkeypatch):
    import contextlib,threading
    from concurrent.futures import ThreadPoolExecutor
    from amiga_reversing.tools import source_definition_records as records
    with fixture_case(tmp_path,False) as (fixture,route),real_server() as origin:
        first,second=Session(origin,fixture),Session(origin,fixture)
        base=first.call('state',migrate_current_definitions=True,storage_backend='append-first')['revision']
        row=second.call('inspect',expected_revision=base,source_offset=6)
        entered,released=threading.Event(),threading.Event();renderer=records.source_resource
        @contextlib.contextmanager
        def hold(*a,**kw):
            with renderer(*a,**kw) as artifact:
                entered.set();assert released.wait(15)
                yield artifact
        with monkeypatch.context() as patch,ThreadPoolExecutor(max_workers=1) as workers:
            patch.setattr(records,'source_resource',hold)
            future=workers.submit(first.call,'export',revision=base)
            assert entered.wait(10)
            try:
                saved=second.complete(second.call('interpret_batch',expected_revision=base,entries=field_batch(row,'during_export')))
                actual=second.call('inspect',expected_revision=saved['revision'],source_offset=6,include_outgoing_references=True)
                assert actual['outgoing_references']['items'][0]['symbol']=='Pair_during_export'
                assert not released.is_set()
            finally:released.set()
            frozen=future.result(15)
        assert frozen['revision']==base and 'Pair_during_export' not in frozen['source_text']
        assert second.call('rollback',expected_revision=saved['revision'],action_id=saved['actions'][0]['action_id'])['revision']==base
