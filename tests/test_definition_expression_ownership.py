"""Independent source-expression cells, not an undo-order protocol."""

import copy
import itertools

import pytest

from amiga_reversing.tools import definition_expression_ownership as eo

HEADER = {
    "input": {"size": 64, "sha256": "1" * 64},
    "backend_sha256": "2" * 64,
    "context": {"platform": "amiga-raw", "load_address": 0},
}


def expr(offset, text, operand=0):
    return {
        "kind": 1,
        "source_offset": offset,
        "operand_index": operand,
        "expression": text,
    }


BASE = [
    {"kind": 3, "expression": "import"},
    expr(8, "a"),
    expr(4, "b", 1),
    expr(40, "c"),
    {"kind": 2, "expression": "tail"},
]


def test_shared_cells_are_order_independent_without_sorting_the_baseline():
    combined = []
    for apply_order, reset_order in itertools.product(
        itertools.permutations("ab"), repeat=2
    ):
        model = eo.Ownership(BASE, None, HEADER)
        for owner in apply_order:
            if owner == "a":
                model.replace("a", 0, 16, [eo.key(BASE[1]), eo.key(BASE[2])], [BASE[2]])
            else:
                model.replace("b", 32, 48, [eo.key(BASE[3])], [expr(40, "changed")])
        combined.append(
            (copy.deepcopy(model.materialize()), copy.deepcopy(model.state()))
        )
        for owner in reset_order:
            model = eo.Ownership(model.materialize(), model.state(), HEADER)
            model.release(owner)
        assert model.materialize() == BASE  # Original non-address order is intentional.
        assert model.state() is None
    assert all(value == combined[0] for value in combined)


def test_new_cells_share_a_stable_insertion_boundary():
    results = []
    for order in ("ab", "ba"):
        model = eo.Ownership([expr(40, "existing")], None, HEADER)
        for owner in order:
            offset = 4 if owner == "a" else 12
            model.replace(
                owner,
                offset,
                offset + 4,
                [eo.key(expr(offset, owner))],
                [expr(offset, owner)],
                absent=True,
            )
        results.append((model.materialize(), model.state()))
        reopened = eo.Ownership(*results[-1], HEADER)
        reopened.release("a")
        assert reopened.materialize() == [expr(12, "b"), expr(40, "existing")]
        reopened.release("b")
        assert reopened.materialize() == [expr(40, "existing")]
    assert results[0] == results[1]


def test_overlap_and_changed_owner_dependencies_refuse_without_partial_claim():
    model = eo.Ownership(BASE, None, HEADER)
    model.replace("a", 0, 16, [eo.key(BASE[1])], [])
    original = copy.deepcopy(model.state())
    with pytest.raises(ValueError, match="overlapping"):
        model.replace("b", 4, 20, [eo.key(BASE[2])], [])
    assert model.state() == original
    with pytest.raises(ValueError, match="changed expression owner"):
        model.replace("a", 0, 16, [eo.key(BASE[2])], [])
    assert model.state() == original


def test_unowned_or_owned_changes_and_wrong_bindings_refuse():
    model = eo.Ownership(BASE, None, HEADER)
    model.replace("a", 0, 16, [eo.key(BASE[1])], [])
    with pytest.raises(ValueError, match="unowned expression"):
        eo.Ownership([*model.materialize(), expr(50, "foreign")], model.state(), HEADER)
    with pytest.raises(ValueError, match="owned expression"):
        eo.Ownership([*model.materialize(), BASE[1]], model.state(), HEADER)
    bad = copy.deepcopy(HEADER)
    bad["input"]["sha256"] = "3" * 64
    with pytest.raises(ValueError, match="binding"):
        eo.Ownership(model.materialize(), model.state(), bad)
    state = copy.deepcopy(model.state())
    state["owners"][0]["claims"][0]["ordinal"] = 0
    with pytest.raises(ValueError, match="unowned expression"):
        eo.Ownership(model.materialize(), state, HEADER)
    with pytest.raises(ValueError, match="ambiguous baseline"):
        eo.Ownership([BASE[1], BASE[1]], None, HEADER).rows([eo.key(BASE[1])])


def test_new_owner_without_registry_is_not_reinterpreted_as_legacy():
    from types import SimpleNamespace

    values = {
        "source_globals/expressions": [],
        eo.VIEW_GROUPS[1]: [{"expression_owner": "record:0:0:4"}],
    }
    current = SimpleNamespace(
        manifest={"header": HEADER, "groups": {eo.VIEW_GROUPS[1]: {}}},
        value=values.__getitem__,
    )
    with pytest.raises(ValueError, match="missing shared expression ownership"):
        eo.Transaction(current)
