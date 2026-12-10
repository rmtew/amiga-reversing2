"""Normal read-set safety and a reproducible compressed-index bound failure.

These controls qualify the existing reader. A passing counterexample test does
not turn the frozen live-session fixed-work assertion green.
"""
import collections
import contextlib
import copy
import json
import shutil
from pathlib import Path
from unittest.mock import patch

import pytest

from amiga_reversing.tools import definition_components as cc
from amiga_reversing.tools import definition_resources as resources
from amiga_reversing.tools.definition_project_index import OwnerIndex
from tests.restore_workflow.cases import OperationRefusal
from tests.restore_workflow.fixture import ROOT,real_server,fresh_server,watch_ordinary_work
from tests.restore_workflow.persistent_session import fixture_case,field_batch
from tests.restore_workflow.run import Session
from tests.restore_workflow.scope import measured,set_phase
from tests.restore_workflow.working_session import _document,oracle,assert_diff
from tests.test_definition_group_index import owner


def records(work):
    return [record for row in work.values() for record in row.get('object_read_set',{}).values()]


def totals(work):
    rs=records(work)
    return {'objects':len(rs),
        'initial_bytes':sum(r['size']*r['initial_calls'] for r in rs),
        'guard_bytes':sum(r['size']*r['recheck_calls'] for r in rs),
        'parsed_bytes':sum(r['parse_bytes'] for r in rs),
        'duplicate_initial_calls':sum(max(0,r['initial_calls']-1) for r in rs),
        'duplicate_parse_calls':sum(max(0,r['parse_calls']-1) for r in rs)}


def test_existing_index_has_an_exact_fixed_work_counterexample(tmp_path,record_property):
    samples=[]
    key='00000000:00000003';missing='00000000:00000004'
    for count in (0,64):
        root=tmp_path/str(count);root.mkdir()
        values={key:'before','00000000:00000006':'anchor'}
        values.update({f'00000000:{16+n:08x}':'unrelated' for n in range(count)})
        before=OwnerIndex.create(root,values);after=before.with_value(key,'after')
        from amiga_reversing.tools import definition_project_index as index_module
        shapes={};leaf_keys=set()
        with measured(read_sets=True) as work:
            node=index_module._node
            def observe_node(root,identity,**kwargs):
                row=node(root,identity,**kwargs);shapes[identity]=row[0]
                if row[0]=='leaf':leaf_keys.add(row[1])
                return row
            set_phase('index_selected')
            with patch.object(index_module,'_node',observe_node),resources.operation():
                assert before.changed_keys(after)==[key]
                for _ in range(3):
                    assert before[key]=='before' and after[key]=='after'
                    assert before.get(missing) is after.get(missing) is None
        rs=records(work);sample=totals(work)
        assert rs and all(r['initial_calls']==r['recheck_calls']==1 for r in rs)
        assert all(r['parse_calls']<=1 for r in rs)
        assert sample['initial_bytes']==sample['guard_bytes']
        assert sum(row.get('object_hash_bytes',0) for row in work.values())==2*sample['initial_bytes']
        # Only selected trie ancestry changes; no leaf enumeration/full scan.
        assert sum(row.get('index_keys_enumerated',0) for row in work.values())==0
        assert leaf_keys<={key,'00000000:00000006'}
        sample.update(unrelated=count,node_shapes=dict(collections.Counter(shapes.values())),
            shape_bytes={kind:sum(r['size'] for r in rs if shapes[r['sha256']]==kind)
                for kind in set(shapes.values())},selected_leaf_keys=sorted(leaf_keys))
        samples.append(sample)
    assert samples[1]['initial_bytes']>samples[0]['initial_bytes'], 'counterexample stopped discriminating'
    assert samples[1]['objects']>samples[0]['objects']
    record_property('fixed_touch_counterexample',samples)


@pytest.mark.parametrize('disk',[False,True])
def test_normal_diff_authenticated_read_set_safety_and_interchange(tmp_path,disk,record_property):
    with fixture_case(tmp_path,disk,extra_code=8,extra_types=8) as (fixture,route):
        with real_server() as origin:
            c=Session(origin,fixture)
            base=c.call('state',migrate_current_definitions=True,**route)['revision']
            before=_document(fixture,disk)
            original_package=c.call('export',binary_assets=True)['package']
            row=c.call('inspect',source_offset=6,**route)
            changed=c.complete(c.call('interpret_batch',expected_revision=base,
                entries=field_batch(row,'readset_field',comment='Atomic read-set note.'),**route),
                member_id=route.get('member_id'))
            revision=changed['revision']
            query={'kind':'source_diff','base_revision':base,'revision':revision,**route}
            def diff():return c.call('query',**query)
            set_phase('readset_diff')
            with measured(read_sets=True) as work:
                actual=diff()
            assert records(work)
            assert all(r['initial_calls']==r['recheck_calls']==1 for r in records(work))
            assert all(r['parse_calls']<=1 for r in records(work))
            total=totals(work)
            assert total['initial_bytes']==total['guard_bytes']
            assert sum(r.get('object_hash_bytes',0) for r in work.values())==2*total['initial_bytes']
            assert not any(r.get('document_calls',0) or r.get('owner_render_calls',0) for phase,r in work.items() if phase!='__coverage__')
            record_property('normal_read_set',{'disk':disk,**total})
            assert diff()==actual  # New operation must freshly authenticate the same paths.
            with pytest.raises(OperationRefusal,match='stale'):
                c.call('query',**query,expected_revision=base)
            current,project=owner(fixture,disk,route)
            # Untimed full oracle and render stay outside the measured query.
            from amiga_reversing.tools import definition_checkpoint as dc
            document=current.document()
            clean,artifact,_=dc.migrate(current.original,document['policy'],member=document['member'],
                source_revision='readset-clean-oracle',load_address=0x1000,entry_address=0x1000,
                capture_source_definitions=True)
            with contextlib.closing(artifact):text=artifact.inline_source_text_with_profile()[0]
            assert all(clean[k]==document[k] for k in ('source_globals','source_selections','source_presentation'))
            expected=oracle(before,clean);assert_diff(actual,expected,base,revision)
            from amiga_reversing.disasm.source_package import validate_source_package
            package=c.call('export',binary_assets=True)['package']
            files=validate_source_package(package)
            assert any(raw.decode().replace('\r\n','\n').endswith(text) for name,raw in files.items() if name.endswith('.s'))
            # Cold order is not part of a source-decision diff. It remains
            # observable and authenticated by the real full exporter.
            cold=cc.order_object(current.manifest['groups']['source_globals/declarations'])
            assert cold is not None
            cold_path=current.store.root/'objects'/(cold['sha256']+'.json')
            queried={Path(p) for row in work.values() for p in row.get('object_read_set',{})}
            assert cold_path not in queried
            cold_raw=cold_path.read_bytes();cold_mode=cold_path.stat().st_mode & 0o777
            try:
                cold_path.chmod(0o600);cold_path.write_bytes(b'X'+cold_raw[1:])
                assert diff()==actual
                with pytest.raises(OperationRefusal,match='identity|component'):
                    c.call('export',binary_assets=True)
            finally:cold_path.write_bytes(cold_raw);cold_path.chmod(cold_mode)
            set_phase('readset_export')
            with measured(read_sets=True) as export_work:
                assert c.call('export',binary_assets=True)['package']==package
            exported=[r for row in export_work.values() for p,r in row.get('object_read_set',{}).items() if Path(p)==cold_path]
            assert exported
            record_property('cold_order_consumption',{'disk':disk,'size':len(cold_raw),'query_reads':0,
                'export_initial_calls':sum(r['initial_calls'] for r in exported),
                'export_recheck_calls':sum(r['recheck_calls'] for r in exported)})
            omitted=copy.deepcopy(actual);omitted['operands'].pop()
            with pytest.raises(AssertionError):assert_diff(omitted,expected,base,revision)
            # Referenced content must be checked even after a warm parse.
            paths=[Path(path) for phase in work.values() for path,rec in phase.get('object_read_set',{}).items()
                   if rec['category']=='index' and Path(path).is_relative_to(current.store.root)]
            assert paths
            from amiga_reversing.tools.definition_routine_index import FIELD
            interval=current.store.root/'objects'/(current.manifest[FIELD]['index']['sha256']+'.json')
            assert interval in paths,'interval proof escaped the measured authenticated set'
            root_ids={current.manifest['groups'].descriptor['sha256'],interval.stem}
            selected=next(p for p in paths if p.stem not in root_ids)
            content=selected.read_bytes();mode=selected.stat().st_mode & 0o777
            def corrupt():selected.chmod(0o600);selected.write_bytes(b'X'+content[1:])
            try:
                corrupt()
                with pytest.raises(OperationRefusal,match='identity|component'):diff()
            finally:selected.write_bytes(content);selected.chmod(mode)
            assert diff()==actual
            # A mutation after the captured read must fail at the final guard.
            real_hash=resources.content_hash;mutated=[];guard_seen=[]
            def mutation(raw,path=None,*,category='definition'):
                value=real_hash(raw,path,category=category)
                if path is not None and Path(path)==selected:
                    frame=resources.current()
                    if frame and frame.checking:guard_seen.append(True)
                    elif not mutated:corrupt();mutated.append(True)
                return value
            try:
                with patch.object(resources,'content_hash',mutation),pytest.raises(OperationRefusal,match='consumed input changed'):
                    diff()
                assert mutated and guard_seen
            finally:selected.write_bytes(content);selected.chmod(mode)
            # Discriminating negative: deleting that guard really permits a
            # result from captured bytes after the backing path changed.
            mutated.clear();guard_seen.clear()
            try:
                with patch.object(resources,'content_hash',mutation),patch.object(resources.OperationFrame,'check',lambda self:None):
                    assert diff()==actual
                assert mutated
            finally:selected.write_bytes(content);selected.chmod(mode)
            # Unconsumed corruption is not a scoped query dependency. Explicit
            # full snapshot verification still must reject it.
            unrelated=current.manifest['groups']['policy/custom_structs']['chunks']['Unused7']
            other=current.store.root/'objects'/(unrelated['sha256']+'.json')
            assert other not in paths
            saved=other.read_bytes();other_mode=other.stat().st_mode & 0o777
            try:
                other.chmod(0o600);other.write_bytes(b'X'+saved[1:])
                assert diff()==actual
                with resources.operation(),pytest.raises(ValueError,match='identity|component'):
                    current.authenticate_objects()
            finally:other.write_bytes(saved);other.chmod(other_mode)
            # Revision/input/engine/canonical owner are not interchangeable.
            wrong={**current.manifest,'header':{**current.manifest['header'],'backend_sha256':'0'*64}}
            wrong=cc._persist_manifest(current.store,wrong)
            if not disk:
                with pytest.raises(OperationRefusal,match='backend'):
                    c.call('query',**{**query,'revision':wrong['revision']})
            else:
                owners=project.manifest['owners'].with_value('main',wrong['revision'])
                bad_project=cc._persist_manifest(project.store,{**project.record,'owners':owners.descriptor})
                with pytest.raises(OperationRefusal,match='backend'):
                    c.call('query',**{**query,'revision':bad_project['revision']})
                with pytest.raises(OperationRefusal,match='member|owner'):
                    c.call('query',**{**query,'member_id':'missing'})
                assert c.call('query',**{**query,'member_id':'overlay'})['operands']==[]
            original_path=(Path(next(iter(route['media_paths'].values()))) if disk else current.original)
            original=original_path.read_bytes()
            try:
                original_path.write_bytes(original[:-1]+bytes([original[-1]^1]))
                with pytest.raises(OperationRefusal,match='original|input|media|identity'):diff()
            finally:original_path.write_bytes(original)
            assert diff()==actual and c.call('state',**route)['revision']==revision
            inverse=c.call('rollback',expected_revision=revision,action_id=changed['actions'][0]['action_id'],**route)
            assert inverse['revision']==base
            assert c.call('export',binary_assets=True)['package']==original_package
        # Restart from a copied saved store, not a resident artifact or journal.
        root=fixture['root']/'.restore-current';interchange=tmp_path/'interchange'
        shutil.copytree(root,interchange);shutil.rmtree(root);shutil.copytree(interchange,root)
        for name in ('target_metadata.json','manual_actions.jsonl','decision_journal.jsonl'):
            (fixture['root']/name).unlink(missing_ok=True)
        with fresh_server() as (origin,ordinary):
            reopened=Session(origin,fixture)
            restored=reopened.call('query',**query)
            assert restored==actual
            assert reopened.call('state',**route)['revision']==base
            assert reopened.call('export',binary_assets=True)['package']==original_package
        assert not any(ordinary.values())


@pytest.mark.parametrize('damage',['none','instrumentation','missing','guard','duplicate','parse','counter'])
def test_read_set_accounting_detects_missing_and_repeated_work(damage):
    from tests.restore_workflow.scope import authenticated_read_set_failures
    w={'__coverage__':{'authenticated_object_read_sets':True},'query':{
        'object_hash_bytes':20,'object_json_bytes_parsed':10,'object_read_set':{'path':{
            'size':10,'initial_calls':1,'recheck_calls':1,'parse_calls':1,'parse_bytes':10}}}}
    r=w['query']['object_read_set']['path']
    if damage=='instrumentation':w['__coverage__'].clear()
    if damage=='missing':w['query']['object_read_set'].clear()
    if damage=='guard':r['recheck_calls']=0
    if damage=='duplicate':r['initial_calls']=2
    if damage=='parse':r.update(parse_calls=2,parse_bytes=20)
    if damage=='counter':w['query'].pop('object_hash_bytes')
    assert bool(authenticated_read_set_failures(w)) is (damage!='none')
