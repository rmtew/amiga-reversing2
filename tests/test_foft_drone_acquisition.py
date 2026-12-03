"""Synthetic native operands: a known A6 transfer is not a runtime witness."""

import pytest

from tools.foft_drone_acquisition_audit import choice_handoff


def fact(**extra):
    return {
        "operand_index": 0,
        "memory": False,
        "access": "register_read",
        "width_bytes": 4,
        "indexed": False,
        "bulk_transfer": False,
        "displacement_known": True,
        "displacement": 0,
        "ea_update": 0,
        "pc_relative": False,
        "base_register": None,
        "direct_register": None,
        "absolute_address": None,
        **extra,
    }


def fixture():
    caller = [
        {
            "mnemonic": "moveq",
            "operand_facts": [fact(immediate_value=3), fact(direct_register="D7")],
        },
        {
            "mnemonic": "lea",
            "source_offset": 0x326F0,
            "operand_facts": [
                fact(memory=True, access="address", pc_relative=True, displacement=8),
                fact(direct_register="A6", access="register_write"),
            ],
        },
        {"mnemonic": "bsr", "operand_facts": []},
    ]
    dispatcher = [
        {"mnemonic": name, "operand_facts": []}
        for name in [
            "lea",
            "addq",
            "tst",
            "beq",
            "dbf",
            "lea",
            "tst",
            "beq",
            "clr",
            "rts",
            "clr",
            "move",
            "jmp",
            "clr",
            "move",
            "bra",
        ]
    ]
    dispatcher[10]["operand_facts"] = [
        fact(
            memory=True, access="memory_write", width_bytes=2, absolute_address=0x102EE
        )
    ]
    dispatcher[11]["operand_facts"] = [
        fact(memory=True, access="memory_read", base_register="A7", ea_update=1),
        fact(direct_register="D1"),
    ]
    dispatcher[12]["operand_facts"] = [
        fact(memory=True, access="branch_target", base_register="A6")
    ]
    graph = {
        "edges": [
            {"source_offset": a - 0x800, "target_offset": b - 0x800, "kind": kind}
            for a, b, kind in [
                (0x32EF4, 0x3486E, 3),
                (0x32EF4, 0x32EF8, 1),
                (0x34878, 0x34894, 2),
                (0x34878, 0x3487A, 1),
                (0x3487A, 0x34876, 2),
                (0x3487A, 0x3487E, 1),
            ]
        ]
    }
    return caller, dispatcher, graph


def test_source_handoff_has_unknown_entry_state_and_no_runtime_or_target_closure_claim():
    result = choice_handoff(*fixture())
    assert result["source_established_entry"] == 0x32EFA
    assert result["discarded_bsr_return_bytes"] == 4
    assert not result["runtime_observed"] and not result["register_seeds_supplied"]
    assert not result["all_indirect_targets_closed"]


@pytest.mark.parametrize(
    "change",
    [
        "counter",
        "load_width",
        "load_target",
        "load_register",
        "call",
        "clobber",
        "update",
        "bulk",
        "writer",
        "pop_width",
        "pop_register",
        "jump",
        "edge",
    ],
)
def test_handoff_refuses_changed_control_inputs_clobbers_and_competing_effects(change):
    caller, dispatcher, graph = fixture()
    if change == "counter":
        caller[0]["operand_facts"][0]["immediate_value"] = 4
    elif change == "load_width":
        caller[1]["operand_facts"][1]["width_bytes"] = 2
    elif change == "load_target":
        caller[1]["operand_facts"][0]["displacement"] += 2
    elif change == "load_register":
        caller[1]["operand_facts"][1]["direct_register"] = "A5"
    elif change == "call":
        caller[2]["mnemonic"] = "jsr"
    elif change == "clobber":
        dispatcher[0]["operand_facts"] = [
            fact(direct_register="A6", access="register_write")
        ]
    elif change == "update":
        dispatcher[12]["operand_facts"][0]["ea_update"] = 1
    elif change == "bulk":
        dispatcher[0]["operand_facts"] = [fact(bulk_transfer=True)]
    elif change == "writer":
        dispatcher[10]["operand_facts"][0]["absolute_address"] = 0x32EFA
    elif change == "pop_width":
        dispatcher[11]["operand_facts"][0]["width_bytes"] = 2
    elif change == "pop_register":
        dispatcher[11]["operand_facts"][1]["direct_register"] = "D0"
    elif change == "jump":
        dispatcher[12]["operand_facts"][0]["base_register"] = "A5"
    else:
        graph["edges"].pop()
    with pytest.raises(ValueError, match="differs|clobbers|writer|native"):
        choice_handoff(caller, dispatcher, graph)
