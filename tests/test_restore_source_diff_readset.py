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


def test_normal_diff_fixed_touch_total_work(tmp_path,record_property):
    """Existing live-session edit, exact authenticated work at 0/64 routines."""
    samples=[]
    for code in (0,64):
        folder=tmp_path/str(code);folder.mkdir()
        with fixture_case(folder,False,extra_code=code) as (fixture,route),real_server() as origin:
            c=Session(origin,fixture)
            base=c.call('state',migrate_current_definitions=True)['revision']
            before=_document(fixture,False)
            prior,_=owner(fixture,False,{})
            row=c.call('inspect',source_offset=6)
            changed=c.complete(c.call('interpret_batch',expected_revision=base,
                entries=field_batch(row,'fixed_touch_field',comment='Fixed touched field and note.')))
            query={'kind':'source_diff','base_revision':base,'revision':changed['revision']}
            set_phase('fixed_diff')
            with measured(read_sets=True) as work:actual=c.call('query',**query)
            from tests.restore_workflow.scope import authenticated_read_set_failures
            assert not authenticated_read_set_failures(work)
            current,_=owner(fixture,False,{})
            roles=collections.defaultdict(set);roots=[]
            for view in (prior,current):
                roots.append(('owner/group-routing',view.manifest['groups'].descriptor['sha256']))
                roots.append(('routine-attribution',view.manifest['routine_attribution_index']['index']['sha256']))
                for name,group in view.manifest['groups'].items():
                    for identity in (cc.order_object(group),group.get('object')):
                        if identity:roles[identity['sha256']].add(name)
                    chunks=group.get('chunks',{})
                    if hasattr(chunks,'descriptor'):roots.append((name+'/routing',chunks.descriptor['sha256']))
                    for key,d in chunks.items():roles[d['sha256']].add(name+':'+key)
            wire={rec['sha256']:json.loads(Path(path).read_bytes()) for phase in work.values()
                for path,rec in phase.get('object_read_set',{}).items()}
            def assign(role,identity,visited):
                if identity in visited or identity not in wire:return
                visited.add(identity);roles[identity].add(role);value=wire[identity]
                if not isinstance(value,dict):return
                if set(value)=={'page'}:
                    for n in range(0,len(value['page']),64):assign(role,value['page'][n:n+64],visited)
                elif set(value)=={'children'}:
                    import base64
                    raw=base64.b64decode(value['children'])
                    for n in range(0,len(raw),32):assign(role,raw[n:n+32].hex(),visited)
                elif set(value)=={'run','next'}:assign(role,value['next'],visited)
            for role,identity in roots:assign(role,identity,set())
            shape=collections.Counter();details=[]
            # Attribute only already observed bytes, outside timed work.
            for phase in work.values():
                for path,rec in phase.get('object_read_set',{}).items():
                    value=json.loads(Path(path).read_bytes())
                    if isinstance(value,dict) and 'path' in value:kind='header:'+('/'.join(value['path']))
                    elif isinstance(value,dict) and set(value)=={'run','next'}:kind='index/run'
                    elif isinstance(value,dict) and set(value) in ({'page'},{'children'}):kind='index/page'
                    elif isinstance(value,dict) and set(value)=={'key','value'}:kind='index/leaf'
                    else:kind='payload:'+','.join(sorted(roles[rec['sha256']])) if roles[rec['sha256']] else rec['category']
                    if kind.startswith('index/'):kind+=':'+','.join(sorted(roles[rec['sha256']]))
                    shape[kind]+=rec['size']*(rec['initial_calls']+rec['recheck_calls'])
                    details.append({'kind':kind,'size':rec['size'],'initial':rec['initial_calls'],
                        'guard':rec['recheck_calls'],'parsed':rec['parse_bytes']})
            document=current.document()
            from amiga_reversing.tools import definition_checkpoint as dc
            clean,artifact,_=dc.migrate(current.original,document['policy'],member=document['member'],
                source_revision='fixed-diff-oracle',load_address=0x1000,entry_address=0x1000,capture_source_definitions=True)
            with contextlib.closing(artifact):
                assert all(clean[k]==document[k] for k in ('source_globals','source_selections','source_presentation'))
            assert_diff(actual,oracle(before,clean),base,changed['revision'])
            with fresh_server() as (fresh_origin,_):
                assert Session(fresh_origin,fixture).call('query',**query)==actual
            inverse=c.call('rollback',expected_revision=changed['revision'],action_id=changed['actions'][0]['action_id'])
            assert inverse['revision']==base and c.call('query',**query)==actual
            samples.append({'unrelated_routines':code,'totals':totals(work),'shape_bytes':dict(shape),
                'records':details,'actual_work':{key:sum(row.get(key,0) for row in work.values())
                    for key in ('object_hash_bytes','object_json_bytes_parsed','index_node_lookups','index_keys_enumerated')},
                'normal_cli_seconds':next(r['seconds'] for r in c.requests if r['operation']=='query')})
    record_property('current_diff_work_gate',samples)
    for metric in ('object_hash_bytes','object_json_bytes_parsed'):
        assert samples[0]['actual_work'][metric]==samples[1]['actual_work'][metric],metric+' grows with unrelated routines'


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


def _geometry_comparison_worker(connection, folder, fixed, code, types):
    """Counterfactual geometry, not a second writer or a supported format.

    Exercise the *existing* codec with its compression boundary moved past all
    keys. All stored pages route real key bits; none are padding/dummy reads.
    Spawn gives every comparison independent resources and native ownership.
    """
    import resource
    import time
    import traceback
    import tracemalloc
    from amiga_reversing.tools import definition_project_index as index
    try:
        folder=Path(folder);folder.mkdir()
        baseline_rss=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        with contextlib.ExitStack() as geometry:
            geometry.enter_context(patch.object(index,'DIRECTORY_DEPTH',index.MAX_DEPTH if fixed else 3))
            if fixed=='schema':
                from tests.restore_workflow.schema_codec_comparison import combined_codec
                geometry.enter_context(combined_codec())
            if fixed=='binary':
                # Compare the existing compact two-child migration wire
                # records too, through the same current traversal/writer.
                # The test adapter expands only in memory to that traversal's
                # existing 16-slot interface; no empty slots are persisted.
                from amiga_reversing.tools import definition_binary_index as binary
                geometry.enter_context(patch.object(index,'_route',lambda key:bytes(binary._bits(key))))
                def put_binary(root,value):
                    if set(value)=={'page'}:
                        assert value['page'][128:]==index.EMPTY*14
                        value={'branch':[value['page'][:64],value['page'][64:128]]}
                    return cc._put(root,value,category='index')
                def node_binary(root,identity,**kwargs):
                    row=binary._node(root,identity,**kwargs)
                    return ('page',row[1]+row[2]+index.EMPTY*14) if row[0]=='branch' else row
                geometry.enter_context(patch.object(index,'_put',put_binary))
                geometry.enter_context(patch.object(index,'_node',node_binary))
            with fixture_case(folder,False,extra_code=code,extra_types=types) as (fixture,route),real_server() as origin:
                c=Session(origin,fixture)
                with measured() as admission:
                    set_phase('geometry_admission')
                    base=c.call('state',migrate_current_definitions=True)['revision']
                before=_document(fixture,False)
                row=c.call('inspect',source_offset=6)
                began=time.perf_counter()
                with measured() as save_work:
                    set_phase('geometry_save')
                    changed=c.complete(c.call('interpret_batch',expected_revision=base,
                        entries=field_batch(row,'geometry_field',comment='Geometry comparison.')))
                save_seconds=time.perf_counter()-began
                query={'kind':'source_diff','base_revision':base,'revision':changed['revision']}
                began=time.perf_counter()
                with measured(read_sets=True) as reads:
                    set_phase('geometry_diff')
                    actual=c.call('query',**query)
                diff_seconds=time.perf_counter()-began
                current,_=owner(fixture,False,{})
                document=current.document()
                from amiga_reversing.tools import definition_checkpoint as dc
                clean,artifact,_=dc.migrate(current.original,document['policy'],member=document['member'],
                    source_revision='geometry-clean',load_address=0x1000,entry_address=0x1000,
                    capture_source_definitions=True)
                with contextlib.closing(artifact):
                    assert all(clean[k]==document[k] for k in ('source_globals','source_selections','source_presentation'))
                expected=oracle(before,clean);assert_diff(actual,expected,base,changed['revision'])
                rs=records(reads)
                assert rs and all(r['initial_calls']==r['recheck_calls']==1 for r in rs)
                assert all(r['parse_calls']<=1 for r in rs)
                assert sum(r.get('object_hash_bytes',0) for r in reads.values())==2*totals(reads)['initial_bytes']
                # Negative controls consume exactly the same current paths.
                with pytest.raises(OperationRefusal,match='stale'):
                    c.call('query',**query,expected_revision=base)
                selected=next(Path(p) for phase in reads.values() for p,r in phase.get('object_read_set',{}).items()
                    if r['category']=='index' and Path(p).is_relative_to(current.store.root))
                content=selected.read_bytes();mode=selected.stat().st_mode & 0o777
                def corrupt():selected.chmod(0o600);selected.write_bytes(b'X'+content[1:])
                try:
                    corrupt()
                    with pytest.raises(OperationRefusal,match='identity|component'):c.call('query',**query)
                finally:selected.write_bytes(content);selected.chmod(mode)
                real_hash=resources.content_hash;mutated=[];guard=[]
                def mutation(raw,path=None,*,category='definition'):
                    result=real_hash(raw,path,category=category)
                    if path is not None and Path(path)==selected:
                        if resources.current().checking:guard.append(True)
                        elif not mutated:corrupt();mutated.append(True)
                    return result
                try:
                    with patch.object(resources,'content_hash',mutation),pytest.raises(OperationRefusal,match='consumed input changed'):
                        c.call('query',**query)
                    assert mutated and guard
                finally:selected.write_bytes(content);selected.chmod(mode)
                tracemalloc.start()
                assert c.call('query',**query)==actual
                python_live,python_peak=tracemalloc.get_traced_memory();tracemalloc.stop()
                shape_bytes=collections.Counter()
                for phase in reads.values():
                    for path,record in phase.get('object_read_set',{}).items():
                        value=json.loads(Path(path).read_bytes())
                        shape=('page' if isinstance(value,dict) and set(value)=={'page'} else
                            'run' if isinstance(value,dict) and set(value)=={'run','next'} else
                            'binary_branch' if isinstance(value,dict) and set(value)=={'branch'} else
                            'leaf' if isinstance(value,dict) and set(value)=={'key','value'} else record['category'])
                        shape_bytes[shape]+=record['size']
                store_files=list((current.store.root/'objects').glob('*.json'))
                # A format change cannot silently reinterpret the old format's
                # canonical depth rules. This is a deliberate adoption blocker.
                if fixed=='schema':
                    # Explicit wire version: an unmodified legacy JSON reader
                    # cannot silently consume the admitted new header bytes.
                    from json.decoder import JSONDecoder
                    with pytest.raises((ValueError,UnicodeError)):
                        JSONDecoder().decode(current.store.path(current.revision).read_bytes().decode())
                elif fixed:
                    with patch.object(index,'DIRECTORY_DEPTH',3),resources.operation(),pytest.raises(ValueError,match='unary|wrong ownership'):
                        current.manifest['groups'].get('source_globals/expressions')
                inverse=c.call('rollback',expected_revision=changed['revision'],action_id=changed['actions'][0]['action_id'])
                assert inverse['revision']==base
                assert c.call('query',**query)==actual
                def summed(work):
                    keys=('immutable_objects_created','immutable_object_written_bytes','filesystem_file_syncs',
                        'filesystem_directory_syncs','filesystem_fsync_seconds','exclusive_lock_held_seconds',
                        'exclusive_lock_wait_seconds','index_serialized_bytes','index_node_lookups')
                    return {key:sum(v.get(key,0) for k,v in work.items() if k!='__coverage__') for key in keys}
                connection.send({'geometry':'schema_owned' if fixed=='schema' else 'fixed_binary' if fixed=='binary' else 'fixed_nibble' if fixed else 'compressed_runs','unrelated_code':code,
                    'unrelated_types':types,'read_set':totals(reads),'read_shape_bytes':dict(shape_bytes),
                    'save_work':summed(save_work),'admission_work':summed(admission),'save_seconds':save_seconds,
                    'diff_seconds':diff_seconds,'python_query_traced_live_bytes':python_live,
                    'python_query_traced_peak_bytes':python_peak,'process_peak_rss_kib':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                    'baseline_process_peak_rss_kib':baseline_rss,'objects_on_disk':len(store_files),
                    'object_bytes_on_disk':sum(p.stat().st_size for p in store_files),
                    'fresh_process':True,'clean_source_equal':True,'inverse_exact':True,'corrupt_race_stale_refused':True,
                    'adoption':'requires explicit new format/migration; counterfactual is not enabled' if fixed else 'current',
                    'expected_diff':expected})
    except BaseException:
        connection.send({'error':traceback.format_exc()})
    finally:connection.close()


def test_existing_codec_fixed_geometry_tradeoff_on_normal_diff(tmp_path,record_property):
    """Do not adopt stable routing merely because it removes branch growth."""
    import multiprocessing
    samples=[]
    for fixed in (False,True):
        for code,types in ((0,0),(64,0),(0,16)):
            context=multiprocessing.get_context('spawn');parent,child=context.Pipe()
            process=context.Process(target=_geometry_comparison_worker,args=(child,tmp_path/f'{fixed}-{code}-{types}',fixed,code,types))
            process.start();child.close()
            try:
                assert parent.poll(180),'normal geometry comparison watchdog'
                result=parent.recv()
                assert 'error' not in result,result.get('error')
                samples.append(result)
            finally:
                process.join(30)
                if process.is_alive():process.terminate();process.join()
                parent.close()
            assert process.exitcode==0
    record_property('normal_geometry_comparison',samples)
    # This comparison must retain the existing red until *all* consumed bytes,
    # not just branch count, satisfy the unchanged live-session requirement.
    runs=[s for s in samples if s['geometry']=='compressed_runs']
    fixed=[s for s in samples if s['geometry']=='fixed_nibble']
    assert runs[1]['read_set']['initial_bytes']>runs[0]['read_set']['initial_bytes']
    assert fixed[0]['read_set']['initial_bytes']>runs[0]['read_set']['initial_bytes']
    assert fixed[0]['save_work']['immutable_objects_created']>runs[0]['save_work']['immutable_objects_created']
    assert all(s['expected_diff']==samples[0]['expected_diff'] for s in samples)


def test_compact_binary_geometry_tradeoff_on_normal_diff(tmp_path,record_property):
    import multiprocessing
    samples=[]
    for code,types in ((0,0),(64,0),(0,16)):
        context=multiprocessing.get_context('spawn');parent,child=context.Pipe()
        process=context.Process(target=_geometry_comparison_worker,args=(child,tmp_path/f'binary-{code}-{types}','binary',code,types))
        process.start();child.close()
        try:
            assert parent.poll(180),'compact geometry comparison watchdog'
            result=parent.recv()
            assert 'error' not in result,result.get('error')
            samples.append(result)
        finally:
            process.join(30)
            if process.is_alive():process.terminate();process.join()
            parent.close()
        assert process.exitcode==0
    record_property('compact_binary_geometry_comparison',samples)
    assert all(s['read_set']['duplicate_initial_calls']==s['read_set']['duplicate_parse_calls']==0 for s in samples)
    assert all(s['read_shape_bytes']['binary_branch']==samples[0]['read_shape_bytes']['binary_branch'] for s in samples)
    assert all(s['expected_diff']==samples[0]['expected_diff'] for s in samples)


@pytest.mark.parametrize('variant',[False,'schema'],ids=['current','combined'])
def test_combined_schema_codec_compared_before_adoption(tmp_path,record_property,variant):
    import multiprocessing
    samples=[]
    for variant,code,types in ((variant,0,0),):
        context=multiprocessing.get_context('spawn');parent,child=context.Pipe()
        process=context.Process(target=_geometry_comparison_worker,args=(child,tmp_path/f'combined-{variant}-{code}-{types}',variant,code,types))
        process.start();child.close()
        try:
            assert parent.poll(180),'combined codec comparison watchdog'
            result=parent.recv()
            assert 'error' not in result,result.get('error')
            samples.append(result)
        finally:
            process.join(30)
            if process.is_alive():process.terminate();process.join()
            parent.close()
        assert process.exitcode==0
    record_property('combined_schema_codec_comparison',samples)
    assert samples[0]['inverse_exact']


def test_combined_codec_domain_order_absence_and_wire_version(tmp_path):
    from tests.restore_workflow.schema_codec_comparison import combined_codec,encode,decode,MAGIC,DOMAIN
    from amiga_reversing.tools.definition_group_index import MetadataMap
    from amiga_reversing.tools import definition_project_index as index
    values={'none':None,'boolean':True,'negative':-7,'count':2**40,'fraction':1.25,
        'name':'é\0雪','digest':'abcdef01'*8,'cold':['ordered',{'complete':'meaning'}]}
    assert decode(MAGIC+encode(values))==values
    with pytest.raises(ValueError):decode(MAGIC+encode(values)+b'junk')
    with pytest.raises(ValueError):decode((MAGIC+encode(values))[:-1])
    with combined_codec():
        # No type is inferred from an arbitrary mixed-key map. Its existing
        # compressed UTF-8 route retains lexical order and full fallback.
        arbitrary={'00000000:00000003':1,'a':2,'é':3,'\0':4}
        fallback=MetadataMap.create(tmp_path,arbitrary)
        assert fallback.descriptor['key_domain']=='utf8'
        assert list(fallback)==sorted(arbitrary)
        assert fallback.index.floor('b')==('a',2)
        coordinates={f'00000000:{n:08x}':n for n in (0,3,6)}
        scoped=MetadataMap.create(tmp_path,coordinates)
        assert scoped.descriptor['key_domain']=='coordinates'
        assert list(scoped)==sorted(coordinates)
        assert scoped.floor('00000000:00000004')==3
        assert scoped.get('00000000:00000004') is None
        assert scoped.get('value') is None  # Inverse value/list transition.
        # Retained old reader remains exact after creating/removing a child.
        later=scoped.changed({'00000000:00000003':30})
        assert scoped['00000000:00000003']==3 and later['00000000:00000003']==30
        assert scoped.changed_keys(later)==['00000000:00000003']
        restored=later.changed({'00000000:00000003':3})
        assert restored.descriptor==scoped.descriptor
        token=DOMAIN.set('families')
        try:
            names={'source_globals/expressions':1,'source_globals/labels':2,'source_routine_boundaries/00000006':3,'source_type_inputs/é':4}
            families=index.OwnerIndex.create(tmp_path,names)
        finally:DOMAIN.reset(token)
        assert list(families)==sorted(names)
        assert families.get('source_routine_inputs') is None
        assert families.changed_keys(families.with_value('source_globals/labels',20))==['source_globals/labels']
        tagged=scoped.descriptor
    # This is a versioned admission experiment, never automatic migration or
    # a root the unchanged normal reader silently interprets as old-format.
    with pytest.raises(ValueError,match='format'):index.OwnerIndex(tmp_path,tagged)
