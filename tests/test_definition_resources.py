"""Resource lifetime, authority and persistent-path negative controls."""

import copy
import hashlib
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from amiga_reversing.tools import definition_resources as r
from amiga_reversing.tools.definition_project_index import OwnerIndex


def test_shared_pages_are_readonly_and_writer_copy_is_isolated(tmp_path):
    raw = b'{"rows":[{"offset":2}]}'
    with r.operation():
        page = r.parsed(raw)
        with pytest.raises(TypeError):
            page["rows"][0]["offset"] = 4
        writable = copy.deepcopy(page)
        writable["rows"][0]["offset"] = 6
    with r.operation():
        assert r.parsed(raw)["rows"][0]["offset"] == 2


def test_eviction_keeps_active_lease_and_retires_previous_owner():
    pool = r.ResourcePool(limit=8, entries=2)
    disposed = []

    def build(name):
        return lambda: (name, 6, lambda value: disposed.append(value))

    with pool.lease(("owner", 1), build("old"), family="owner") as old:
        with pool.lease(("owner", 2), build("new"), family="owner"):
            assert old == "old" and "old" not in disposed
        assert "old" not in disposed
    assert "old" in disposed and pool.counters()["retained_bytes"] <= 8
    pool.clear()
    assert pool.counters()["entries"] == 0


def test_slow_builder_does_not_block_another_resource():
    pool = r.ResourcePool()
    entered = threading.Event()
    release = threading.Event()

    def build():
        entered.set()
        assert release.wait(10)
        return "A", 1, None

    def slow():
        with pool.lease("A", build):
            pass

    with ThreadPoolExecutor(max_workers=2) as workers:
        pending = workers.submit(slow)
        try:
            assert entered.wait(10)
            with pool.lease("B", lambda: ("B", 1, None)) as b:
                assert b == "B" and not release.is_set()
        finally:
            release.set()
        pending.result(timeout=10)


def test_operation_detects_same_size_changed_input_and_consumed_corruption(tmp_path):
    path = tmp_path / "original"
    path.write_bytes(b"original")
    with pytest.raises(ValueError, match="changed"):
        with r.operation():
            assert (
                r.read(path, sha256=hashlib.sha256(b"original").hexdigest())
                == b"original"
            )
            replacement = tmp_path / "replacement"
            replacement.write_bytes(b"changed!")
            replacement.replace(path)
    with pytest.raises(ValueError, match="identity"):
        with r.operation():
            r.read(path, sha256=hashlib.sha256(b"original").hexdigest())


@pytest.mark.parametrize("count", [3, 35, 257])
def test_owner_index_path_copy_and_exact_inverse(tmp_path, count):
    (tmp_path / "objects").mkdir()
    original = {
        f"owner_{n}": hashlib.sha256(str(n).encode()).hexdigest() for n in range(count)
    }
    before = OwnerIndex.create(tmp_path, original)
    first = before["owner_0"]
    changed = before.with_value("owner_0", "f" * 64)
    assert changed["owner_0"] == "f" * 64 and before["owner_0"] == first
    assert all(changed[k] == v for k, v in original.items() if k != "owner_0")
    assert changed.with_value("owner_0", first).descriptor == before.descriptor


def test_clear_retires_active_resource_only_after_lease_release():
    pool = r.ResourcePool()
    disposed = []
    with pool.lease("A", lambda: ("live", 8, disposed.append)) as value:
        pool.clear()
        assert value == "live" and disposed == []
    assert disposed == ["live"] and pool.counters()["entries"] == 0


def test_completed_job_retention_never_discards_active_work(monkeypatch):
    from amiga_reversing.disasm import restoration_current_semantics as semantics

    jobs = {"owner": {"running": {"status": "running"}}}
    jobs["owner"].update(
        {
            str(n): {"status": "completed", "_finished": n, "_charge": 10}
            for n in range(12)
        }
    )
    monkeypatch.setattr(semantics, "_jobs", jobs)
    with semantics._lock:
        semantics._prune_jobs_locked()
    assert "running" in jobs["owner"]
    assert len(jobs["owner"]) == 9
    assert set(jobs["owner"]) == {"running", *(str(n) for n in range(4, 12))}
    assert semantics.retained_job_resources() == {
        "records": 9,
        "active": 1,
        "completed_bytes": 80,
    }
    monkeypatch.setattr(semantics, "_MAX_COMPLETED_BYTES", 15)
    with semantics._lock:
        semantics._prune_jobs_locked()
    assert set(jobs["owner"]) == {"running", "11"}


def test_corrupt_consumed_index_refuses_instead_of_using_retained_page(tmp_path):
    (tmp_path / "objects").mkdir()
    index = OwnerIndex.create(tmp_path, {"main": "a" * 64})
    with r.operation():
        assert index["main"] == "a" * 64
    path = tmp_path / "objects" / (index.descriptor["sha256"] + ".json")
    raw = path.read_bytes()
    path.chmod(0o600)
    path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
    with pytest.raises(ValueError):
        with r.operation():
            index["main"]


def test_key_path_work_is_fixed_cold_warm_and_after_eviction(tmp_path, monkeypatch):
    """Real content hashes/parse bytes, not owner counts or omitted counters."""
    measurements = []
    for count in (0, 8, 32):
        directory = tmp_path / str(count)
        directory.mkdir()
        values = {"main": "a" * 64, **{f"unrelated_{n}": str(n) for n in range(count)}}
        index = OwnerIndex.create(directory, values)
        changed = index.with_value("main", "b" * 64)
        r.POOL.clear()
        samples = []
        for cold in (True, False, True):
            if cold:
                r.POOL.clear()
            work = {"hash": 0, "parse": 0, "reads": 0}
            original_hash, original_parse = r.content_hash, r.parse_object

            def hashed(raw, path=None, *, category="definition"):
                if category == "index":
                    work["hash"] += len(raw)
                    work["reads"] += 1
                return original_hash(raw, path, category=category)

            def parsed(raw):
                work["parse"] += len(raw)
                return original_parse(raw)

            with monkeypatch.context() as patch:
                patch.setattr(r, "content_hash", hashed)
                patch.setattr(r, "parse_object", parsed)
                with r.operation():
                    assert index["main"] == "a" * 64
                    assert changed["main"] == "b" * 64
                    assert index["main"] == "a" * 64
            samples.append(work)
        assert samples[0] == samples[1] == samples[2]
        assert changed.with_value("main", "a" * 64).descriptor == index.descriptor
        measurements.append(samples[0])
    assert measurements[0] == measurements[1] == measurements[2]
    assert measurements[0]["hash"] > 0 and measurements[0]["parse"] > 0


def test_prefix_unicode_and_wrong_leaf_root_bindings(tmp_path):
    from amiga_reversing.tools.definition_project_index import FORMAT
    from amiga_reversing.tools.definition_components import _put

    values = {"": "empty-key", "a": 1, "aa": 2, "a\x00": 3, "\u00e9": 4}
    index = OwnerIndex.create(tmp_path, values)
    assert dict(index) == values
    with pytest.raises(KeyError):
        index["absent"]
    with pytest.raises(ValueError, match="identity"):
        OwnerIndex(tmp_path, {**index.descriptor, "size": 1})["a"]
    wrong = _put(tmp_path, {"key": "another", "value": 1}, category="index")
    with pytest.raises(ValueError, match="ownership"):
        OwnerIndex(tmp_path, {**wrong, "format": FORMAT})["a"]
    for invalid in (None, "future"):
        with pytest.raises(ValueError, match="format"):
            OwnerIndex(tmp_path, {**index.descriptor, "format": invalid})


def test_grouped_object_durability_flushes_existing_retry_names(tmp_path, monkeypatch):
    from amiga_reversing.tools import definition_components as cc

    assert hasattr(cc, 'durable_objects'), 'normal immutable constructor lacks grouped durability'
    events=[]
    original=cc._fsync_directory
    def flushed(path):
        events.append(str(path))
        return original(path)
    monkeypatch.setattr(cc, '_fsync_directory', flushed)
    with cc.durable_objects(tmp_path):
        a = cc._put(tmp_path, {"a": 1})
        cc._put(tmp_path, {"b": 2})
        assert events == []
    assert events == [str(tmp_path / "objects")]
    events.clear()
    with pytest.raises(RuntimeError, match="interrupted"):
        with cc.durable_objects(tmp_path):
            orphan = cc._put(tmp_path, {"orphan": 3})
            raise RuntimeError("interrupted before directory flush")
    assert events == []
    with cc.durable_objects(tmp_path):
        assert cc._put(tmp_path, {"orphan": 3}) == orphan
        assert cc._put(tmp_path, {"a": 1}) == a
    assert events == [str(tmp_path / "objects")]


def test_failed_directory_flush_existing_object_retry_is_durable(tmp_path, monkeypatch):
    from amiga_reversing.tools import definition_components as cc

    flush = cc._fsync_directory

    def failed(path):
        raise OSError("directory sync interrupted")

    monkeypatch.setattr(cc, "_fsync_directory", failed)
    with pytest.raises(OSError, match="interrupted"):
        with cc.durable_objects(tmp_path):
            orphan = cc._put(tmp_path, {"retry": 4})
    assert (tmp_path / "objects" / (orphan["sha256"] + ".json")).exists()
    events = []

    def observed(path):
        events.append(path)
        return flush(path)

    monkeypatch.setattr(cc, "_fsync_directory", observed)
    assert cc._put(tmp_path, {"retry": 4}) == orphan
    assert events == [tmp_path / "objects"]


def test_compact_pages_pack_exact_prefix_code_and_reject_invalid_pages(tmp_path):
    from amiga_reversing.tools import definition_project_index as index
    from amiga_reversing.tools.definition_components import _put

    for key in [
        "",
        "a",
        "aa",
        "a\0",
        "é",
        "music_bank_instrument_voice_state_canonical_owner_0",
        "x" * 4096,
    ]:
        bits = [
            b
            for byte in key.encode()
            for b in (1, *((byte >> shift) & 1 for shift in range(7, -1, -1)))
        ] + [0]
        bits += [0] * ((-len(bits)) % 4)
        expected = tuple(
            sum(bits[i + j] << (3 - j) for j in range(4))
            for i in range(0, len(bits), 4)
        )
        assert index._digits(key) == expected
    with pytest.raises(ValueError, match="4096"):
        index._digits("x" * 4097)
    for invalid in ["f" * 1023, "F" * 1024, "g" * 1024, ["a" * 64] * 16]:
        row = _put(tmp_path, {"page": invalid}, category="index")
        with pytest.raises(ValueError, match="key-page"):
            index.OwnerIndex(tmp_path, {**row, "format": index.FORMAT})["main"]


def test_grouped_directory_identity_is_canonical_and_nested(tmp_path, monkeypatch):
    from pathlib import Path
    from amiga_reversing.tools import definition_components as cc

    monkeypatch.chdir(tmp_path)
    flush=cc._fsync_directory
    events=[]
    def observed(path):
        events.append(path)
        return flush(path)
    monkeypatch.setattr(cc, '_fsync_directory', observed)
    with cc.durable_objects(Path('.')):
        cc._put(Path('.'), {'relative':1})
        with cc.durable_objects(tmp_path):
            cc._put(tmp_path, {'absolute':2})
    assert events == [tmp_path/'objects']


def test_index_codec_cache_never_admits_a_wrong_format(tmp_path):
    from amiga_reversing.tools import definition_project_index as index
    from amiga_reversing.tools.definition_components import _put

    leaf = _put(tmp_path, {'key':'','value':'same-owned-value'},category='index')
    nil = _put(tmp_path, {'empty':True},category='index')
    binary = _put(tmp_path, {'branch':[leaf['sha256'],nil['sha256']]},category='index')
    old = index.OwnerIndex(tmp_path,{**binary,'format':index.BINARY_FORMAT})
    page = index.OwnerIndex.create(tmp_path,{'':'same-owned-value'})
    for warm in (False, True):
        with r.operation():
            if warm:
                assert old[''] == page[''] == 'same-owned-value'
            wrong = index.OwnerIndex(tmp_path,{**binary,'format':index.FORMAT})
            with pytest.raises(ValueError,match='key-page'):
                wrong['']
            wrong = index.OwnerIndex(tmp_path,{**page.descriptor,'format':index.BINARY_FORMAT})
            with pytest.raises(ValueError):
                wrong['']


def test_capacity_growth_evicts_idle_without_losing_active_reader():
    pool = r.ResourcePool(limit=8)
    disposed = []
    with pool.lease('held', lambda: ('held', 3, disposed.append)) as held:
        with pool.lease('idle', lambda: ('idle', 3, disposed.append)):
            pass
        pool.reweight('held', 9)
        assert held == 'held' and disposed == ['idle']
        assert pool.counters()['active'] == 1 and pool.counters()['retained_bytes'] == 9
    assert disposed == ['idle', 'held'] and pool.counters()['entries'] == 0
    with pytest.raises(ValueError, match='active lease'):
        pool.reweight('held', 3)


@pytest.mark.parametrize('peers', [0, 8, 32])
def test_long_shared_prefix_route_compression_census(tmp_path, peers):
    """Retain the original uncompressed census beside the integrated codec.

    The run/page counts are structural, not a speedup or publication proof.
    Normal-entry durability measurements live beside the existing save witness.
    """
    import json

    from amiga_reversing.tools import definition_project_index as index

    prefix = 'music_bank_instrument_voice_state_canonical_owner_'
    key = prefix + '0'
    values = {key: 'a' * 64, 'main': 'm' * 64,
              **{prefix + str(n): str(n) for n in range(1, peers + 1)}}
    before = index.OwnerIndex.create(tmp_path, values)
    after = before.with_value(key, 'b' * 64)
    assert dict(after) == {**values, key: 'b' * 64}
    assert after.with_value(key, values[key]).descriptor == before.descriptor
    from tests.restore_workflow.index_fixtures import page_fixture
    from amiga_reversing.tools import definition_page_index as old_codec
    old = old_codec.PageOwnerIndex(tmp_path, page_fixture(tmp_path, values))
    assert dict(old) == values
    digits = index._digits(key)
    identity = old.descriptor['sha256']
    unary = branches = runs = 0
    previous_unary = False
    with r.operation():
        for digit in digits:
            row = old_codec._node(tmp_path, identity)
            assert row[0] == 'page'
            count = sum(row[1][n:n+64] != index.EMPTY for n in range(0, 1024, 64))
            is_unary = count == 1
            unary += is_unary
            branches += not is_unary
            runs += is_unary and not previous_unary
            previous_unary = is_unary
            identity = row[1][digit*64:(digit+1)*64]
        assert old_codec._node(tmp_path, identity)[1] == key
    report = {'shared_prefix_peers': peers, 'key_bytes': len(key.encode()),
              'route_pages': len(digits), 'unary_pages': unary,
              'branch_pages': branches, 'maximal_unary_runs': runs,
              'run_plus_branch_plus_leaf_objects': runs + branches + 1,
              'current_route_plus_leaf_objects': len(digits) + 1,
              'exact_lookup_and_inverse': True,
              'kind': 'structural candidate only; no compressed writer measured'}
    print(json.dumps(report, sort_keys=True))
    assert unary > 100 and branches <= 4
    assert runs + branches + 1 < len(digits) + 1


def test_compressed_runs_insert_withdraw_and_merge_exactly(tmp_path):
    from amiga_reversing.tools import definition_project_index as ix

    assert ix.FORMAT == 'definition-key-runs-v1', 'run codec not integrated'
    values={'main':1,'music_bank_instrument_voice_state_canonical_owner_0':2,
            'music_bank_instrument_voice_state_canonical_owner_1':3,'é':4,'':5}
    before=ix.OwnerIndex.create(tmp_path,values)
    assert dict(before)==values
    with pytest.raises(KeyError):before['absent']
    for key in ('ma','main\0','music_bank_instrument_voice_state_canonical_owner_32','a','éx'):
        added=before.with_value(key,{'new':key})
        assert dict(added)=={**values,key:{'new':key}}
        assert added.without_value(key).descriptor==before.descriptor
        assert dict(before)==values
    for key in values:
        removed=before.without_value(key)
        assert dict(removed)=={k:v for k,v in values.items() if k!=key}
        assert removed.with_value(key,values[key]).descriptor==before.descriptor
    with pytest.raises(KeyError):before.without_value('absent')
    assert ix.OwnerIndex.create(tmp_path,{}).with_value('a',1).without_value('a').descriptor==ix.OwnerIndex.create(tmp_path,{}).descriptor
    import sys
    key='music_bank_instrument_voice_state_canonical_owner_0'
    solo=ix.OwnerIndex.create(tmp_path,{key:1})
    route=ix._route(key);identity=solo.descriptor['sha256']
    assert isinstance(route,bytes)
    for digit in route[:ix.DIRECTORY_DEPTH]:
        node=ix._node(tmp_path,identity)
        assert node[0]=='page'
        identity=node[1][digit*64:(digit+1)*64]
    node=ix._node(tmp_path,identity)
    assert node[0]=='run' and isinstance(node[1],bytes)
    assert sys.getsizeof(node[1])<sys.getsizeof(tuple(node[1]))


def test_runs_canonical_order_deep_prefix_and_malformed_nodes(tmp_path):
    import random
    from amiga_reversing.tools import definition_project_index as ix
    from amiga_reversing.tools.definition_components import _put

    rng=random.Random(812)
    keys=['','\0','a','aa','a\0','é','👾','x'*4095+'a','x'*4095+'b']
    keys += ['shared_prefix_'+'a'*(n%23)+str(n) for n in range(64)]
    values={key:n for n,key in enumerate(keys)}
    before=ix.OwnerIndex.create(tmp_path,values)
    order=list(values);rng.shuffle(order)
    assert ix.OwnerIndex.create(tmp_path,{k:values[k] for k in order}).descriptor==before.descriptor
    for key in order:
        with r.operation():
            changed=before.with_value(key,{'new':values[key]})
            assert changed[key]=={'new':values[key]}
            assert changed.with_value(key,values[key]).descriptor==before.descriptor
            missing=before.without_value(key)
            assert dict(missing)=={k:v for k,v in values.items() if k!=key}
            assert missing.with_value(key,values[key]).descriptor==before.descriptor
    assert dict(before)==values
    for invalid in ('','X','0'*(ix.MAX_DEPTH+1)):
        bad=_put(tmp_path,{'run':invalid,'next':before.descriptor['sha256']},category='index')
        for warm in (False,True):
            with r.operation():
                if warm: assert before['a']==values['a']
                with pytest.raises(ValueError):ix.OwnerIndex(tmp_path,{**bad,'format':ix.FORMAT})['a']
    from amiga_reversing.tools.definition_page_index import PageOwnerIndex
    assert not hasattr(PageOwnerIndex,'create') and not hasattr(PageOwnerIndex,'with_value')


def test_run_and_page_codec_contexts_remain_distinct(tmp_path):
    from amiga_reversing.tools import definition_project_index as ix
    from tests.restore_workflow.index_fixtures import page_fixture

    descriptor=page_fixture(tmp_path,{'main':1})
    old=ix.OwnerIndex(tmp_path,descriptor)
    new=ix.OwnerIndex.create(tmp_path,{'main':1})
    for warm in (False,True):
        with r.operation():
            if warm:assert old['main']==new['main']==1
            with pytest.raises(ValueError):
                ix.OwnerIndex(tmp_path,{**descriptor,'format':ix.FORMAT})['main']
            with pytest.raises(ValueError):
                ix.OwnerIndex(tmp_path,{**new.descriptor,'format':ix.PAGE_FORMAT})['main']


def test_request_index_snapshot_reuses_nodes_but_keeps_exact_size_root_and_final_bytes(tmp_path,monkeypatch):
    """Existing request snapshot may reuse meaning, never an unchecked path."""
    from amiga_reversing.tools import definition_project_index as ix
    left=tmp_path/'left';right=tmp_path/'right'
    left.mkdir();right.mkdir()
    a=ix.OwnerIndex.create(left,{'main':1,'other':2})
    b=ix.OwnerIndex.create(right,{'main':1,'other':2})
    assert a.descriptor==b.descriptor
    reads=[];read=r.read
    def observed(path,**kw):
        if kw.get('category')=='index':reads.append(str(path))
        return read(path,**kw)
    monkeypatch.setattr(r,'read',observed)
    with r.operation():
        assert a['main']==1
        first=list(reads);assert first
        assert ix.OwnerIndex(left,a.descriptor)['main']==1
        assert reads==first, 'same exact node is re-read through the request frame'
        with pytest.raises(ValueError,match='identity'):
            ix._node(left,a.descriptor['sha256'],size=a.descriptor['size']+1)
        changed=a.with_value('main',3)
        assert changed['main']==3 and a['main']==1
    # Same digest in a second store still needs its own path admission.
    path=right/'objects'/(b.descriptor['sha256']+'.json');raw=path.read_bytes()
    path.chmod(0o600);path.write_bytes(b'!' + raw[1:])
    with pytest.raises(ValueError,match='identity'):
        with r.operation():
            assert a['main']==1
            assert b['main']==1
    path.write_bytes(raw)
    # No request snapshot survives a new operation/process boundary.
    reads.clear()
    with r.operation():
        assert a['main']==1
        assert reads
    path=left/'objects'/(a.descriptor['sha256']+'.json');raw=path.read_bytes()
    with pytest.raises(ValueError,match='changed during operation'):
        with r.operation():
            assert a['main']==1
            path.chmod(0o600);path.write_bytes(b'!' + raw[1:])
            # The prior implementation also read the frame's captured bytes.
            assert a['main']==1
            r.before_publish() # Final byte authentication must still refuse.
    with pytest.raises(ValueError,match='identity'):
        with r.operation():assert a['main']==1
    path.write_bytes(raw)
    with r.operation():assert a['main']==1
