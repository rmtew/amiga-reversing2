"""Shared acceptance observers use exact readers and see real payload access."""
import json
import pytest
from tests.restore_workflow.fixture import (ROOT,fixture_backend,project_fixture,real_server,
    disk_session_fixture,accepted_owner)
from tests.restore_workflow.run import Session
from tests.restore_workflow.cases import OperationRefusal
from tests.restore_workflow.scaling import raw_scale_source,_metadata_inventory
from tests.restore_workflow.scope import measured,set_phase


def test_exact_inventory_is_portable_and_detects_actual_unrelated_payload(tmp_path):
    text,metadata=raw_scale_source('code',64)
    path=tmp_path/'scale.s';path.write_text(text)
    with fixture_backend('append-first'),project_fixture(source_path=path,metadata_fields=metadata) as fixture,real_server() as origin:
        client=Session(origin,fixture)
        base=client.call('state',migrate_current_definitions=True)['revision']
        with measured() as inventory_work:
            inventory=_metadata_inventory(fixture)
        assert inventory['unrelated_keys'],'scale observer lost the unrelated source domain'
        assert json.loads(json.dumps(inventory['metadata_pin']))['revision']==base
        assert not any(set(row.get('append_body_keys',{})) & inventory['unrelated_keys']
            for row in inventory_work.values())
        # Deliberately consume an authenticated, actual unrelated source body.
        # Metadata-only routing must not trigger this; payload consumption must.
        with measured() as read_work,accepted_owner(fixture) as owner:
            set_phase('browse:deliberate_unrelated')
            key=sorted(inventory['unrelated_keys'])[0]
            assert owner.store.get(owner.tree,key)['body'] is not None
        assert any(key in row.get('append_body_keys',{}) for phase,row in read_work.items() if phase.startswith('browse:deliberate_unrelated'))
        assert client.ready()['revision']==base


def test_extent_readset_charges_fresh_checks_and_actual_json_slices(tmp_path):
    from amiga_reversing.tools.definition_append_store import AppendStore
    from amiga_reversing.tools import definition_resources as resources
    from tests.restore_workflow.scope import authenticated_read_set_failures
    with resources.operation():
        store=AppendStore.create(tmp_path/'store')
        store.commit({'owner\x1fr\x1fsource\x1f0':{'actual':'value'}})
    set_phase('extent_query')
    with measured(read_sets=True) as outer,measured(read_sets=True) as work:
        with resources.operation():
            store=AppendStore(tmp_path/'store');tree=store.resolve()
            assert store.get(tree,'owner\x1fr\x1fsource\x1f0')=={'actual':'value'}
    assert not authenticated_read_set_failures(work),authenticated_read_set_failures(work)
    assert not authenticated_read_set_failures(outer),authenticated_read_set_failures(outer)
    for field in ('object_hash_bytes','object_json_bytes_parsed'):
        assert sum(r.get(field,0) for r in work.values())==sum(r.get(field,0) for r in outer.values())>0
    import copy
    for damage in ('missing','fresh','parse'):
        bad=copy.deepcopy(work)
        phase=next(r for r in bad.values() if r.get('object_read_set'))
        records=phase['object_read_set']
        key=next(k for k,r in records.items() if r['parse_calls'])
        if damage=='missing':records.pop(key)
        elif damage=='fresh':records[key]['recheck_calls']=0
        else:records[key]['parse_bytes']+=1
        assert authenticated_read_set_failures(bad),damage


def test_canonical_disk_admission_is_explicit_and_normal(tmp_path):
    from tests.test_disk_set import fixture as disk_fixture
    import shutil,tempfile
    target=ROOT/'targets'/next(tempfile._get_candidate_names())
    try:
        _,target,paths,_=disk_fixture(tmp_path,project_root=ROOT,target_name=target.name)
        with fixture_backend('append-first'),real_server() as origin:
            raw=Session(origin,{'root':target,'target':target.name})
            with pytest.raises(OperationRefusal,match='exact canonical member_id'):
                raw.call('state',migrate_current_definitions=True,media_paths=paths)
            client=Session(origin,disk_session_fixture(target,paths))
            saved=client.call('state',migrate_current_definitions=True)
            assert 'member_id' in client.requests[-1]['parameter_keys']
            with accepted_owner(client.fixture,member_id='main',revision=saved['revision']) as owner:
                assert owner.owner=='main' and owner.revision==saved['revision']
                assert owner.document()['member']=='main'
            with measured() as owners,accepted_owner(client.fixture,member_id='palette') as owner:
                assert owner.owner=='palette'
            assert any('palette' in row.get('owner_names',[]) for row in owners.values())
    finally:shutil.rmtree(target,ignore_errors=True)


def test_append_document_override_is_counted_once_per_nested_scope():
    with fixture_backend('append-first'),project_fixture() as fixture,real_server() as origin:
        client=Session(origin,fixture);client.call('state',migrate_current_definitions=True)
        with measured() as outer,measured() as inner:
            with accepted_owner(fixture) as current:
                current.value('policy/target_type')
                assert not sum(row.get('document_calls',0) for row in inner.values())
                document=current.document()
            assert document['source_selections']
        for work in (outer,inner):
            assert work['__coverage__']['append_whole_document'] is True
            assert sum(row.get('document_calls',0) for row in work.values())==1
            assert sum(row.get('document_definition_rows',0) for row in work.values())>len(document['source_selections'])
