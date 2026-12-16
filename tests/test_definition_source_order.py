"""Immutable source order is current data, not a replay or analysis cache."""

import copy

import pytest

from amiga_reversing.tools import definition_components as cc
from tests.test_definition_components import current as component_current


@pytest.fixture
def current(tmp_path):
    return component_current.__wrapped__(tmp_path)


@pytest.mark.parametrize("key",["source_dependency_rows","source_globals/declarations","source_globals/expressions"])
def test_source_order_reference_and_legacy_inline_exact_inverse(current,key):
    _, document, state = current
    group = state.manifest["groups"][key]
    descriptor = cc.order_object(group)
    assert descriptor is not None
    keys = cc.order_keys(state.store.root, group)
    assert state.value(key) == (document["source_dependencies"]["rows"] if key=="source_dependency_rows" else document["source_globals"][key.split("/")[1]])
    inline = {**group, "order": list(keys)}
    legacy = cc.ScopedComponentUpdate(state, {key: inline}, {key: group}).commit()
    assert cc.order_object(legacy.manifest["groups"][key]) is None
    assert legacy.document() == state.document()
    assert legacy.value(key) == state.value(key)
    restored = cc.ScopedComponentUpdate.restore(
        legacy, state, {key: legacy.manifest["groups"][key]}
    ).commit()
    assert restored.revision == state.revision


def test_changed_order_requires_prepared_authentication(current):
    _, _, state = current
    key = "source_dependency_rows"
    group = state.manifest["groups"][key]
    keys = cc.order_keys(state.store.root, group)
    # Different valid objects alone do not authorize an order change.
    foreign = {
        **group,
        "order": cc.order_reference(state.store.root, list(reversed(keys))),
    }
    with (
        cc.object_access(state.store.root) as access,
        pytest.raises(ValueError, match="source order.*authentication"),
    ):
        cc.ScopedComponentUpdate(
            state, {key: foreign}, {key: group}, objects=access
        ).commit()
    assert state.store.resolve_head() == state.revision


def test_source_order_corruption_and_duplicate_keys_refuse(current):
    _, _, state = current
    key = "source_dependency_rows"
    group = state.manifest["groups"][key]
    descriptor = cc.order_object(group)
    path = state.store.root / "objects" / (descriptor["sha256"] + ".json")
    raw = path.read_bytes()
    path.chmod(0o600)
    path.write_bytes(raw.replace(b"[", b"{", 1))
    try:
        with pytest.raises(ValueError, match="identity|component"):
            state.value(key)
        with pytest.raises(ValueError, match="identity|component"):
            state.authenticate_objects()
    finally:
        path.write_bytes(raw)
        path.chmod(0o400)
    bad = copy.deepcopy(group)
    bad["order"] = cc.order_reference(
        state.store.root, cc.order_keys(state.store.root, group) * 2
    )
    malformed = cc.ScopedComponentUpdate(state, {key: bad}, {key: group}).commit()
    with pytest.raises(ValueError, match="ordered component index"):
        malformed.value(key)
    assert state.store.resolve_head() == malformed.revision


@pytest.mark.parametrize('operation',['add','replace','remove'])
def test_expression_cells_retract_and_reuse_cold_order(current,operation):
    from types import SimpleNamespace
    from unittest.mock import patch
    from amiga_reversing.tools import definition_type_scopes as scopes
    _,_,state=current
    def row(name):return {'kind':1,'source_section_index':0,'source_offset':0,
                         'operand_index':0,'expression':name}
    before=[] if operation=='add' else [row('Before')]
    after=[] if operation=='remove' else [row('After')]
    name='source_globals/expressions'
    group=cc._group(state.store.root,['source_globals','expressions'],before)
    subject=SimpleNamespace(manifest={'groups':{name:group}},store=state.store,
        _chunk=lambda name,descriptor:cc._read(state.store.root,descriptor))
    # Replacing source-site contents must not read/rewrite the unchanged order.
    context=(patch.object(cc,'order_keys',side_effect=AssertionError('unchanged order was consumed'))
             if operation=='replace' else __import__('contextlib').nullcontext())
    with context:result=scopes._replace_expressions(subject,before,after,scopes._Work())
    assert cc.order_object(result) is not None
    if operation=='replace':assert result['order']==group['order']
    assert len(cc.order_keys(state.store.root,result))==bool(after)
    assert result['count']==len(after)
    observed=[dict(row) for descriptor in result['chunks'].values()
              for row in cc._read(state.store.root,descriptor)]
    assert observed==after
