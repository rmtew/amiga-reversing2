"""Synthetic failed guards stay negative and cannot claim an activation."""

from copy import deepcopy

import pytest

from amiga_reversing.tools.foft_system_activation_receipt import (
    guard_sample,
    normal_prefix_inputs,
)
from amiga_reversing.tools.foft_system_activation_scenario import build_scenario


def sample():
    recipe = build_scenario()["phases"][8]
    reads = []
    for spec in recipe["capture"]["memory_reads"]:
        raw = bytes(spec["size"])
        if spec["address"] == 0x4E2F8:
            raw = bytes.fromhex("0000ffff")
        read = {
            "address": hex(spec["address"]),
            "bytes": raw.hex(),
            "base_register": None,
            "offset": None,
        }
        if "expect_hex" in spec:
            read["expectation"] = {
                "expected_hex": spec["expect_hex"],
                "mask_hex": "ff" * spec["size"],
                "matched": raw.hex() == spec["expect_hex"],
            }
        reads.append(read)
    return {
        "name": "installed_systems_before",
        "status": "not_hit",
        "termination": "capture_expectation_mismatch",
        "stop_reason": "breakpoint-hit",
        "pc": hex(0xAA0),
        "stable_key": "s0:000002A0:instruction",
        "stop_event": {
            "reason": "breakpoint",
            "pc": 0xAA0,
            "frame": 10,
            "cck": 100,
            "seconds": 0.2,
        },
        "capture": {"memory_reads": reads},
        "payload": {
            "status": "pc_matched",
            "payload_sha256": "synthetic",
            "runtime_base": "0x800",
            "payload_offset": "0x2a0",
            "matching_offsets": ["0x2a0"],
            "sample_size": 16,
        },
    }, recipe


def test_guard_receipt_retains_failed_status_and_actual_zero_stock():
    phase, recipe = sample()
    result = guard_sample(phase, recipe, root_sha256="synthetic")
    assert result["phase_status"] == "not_hit"
    assert result["values"]["0x4e2ea"] == 0
    assert result["failed_guards"] == ["0x4e2f8", "0x4e2e4"]
    assert not result["activation_or_callback_witness"]
    assert not result["global_initial_state_invariant"]


@pytest.mark.parametrize(
    "change",
    [
        "status",
        "termination",
        "reason",
        "pc",
        "key",
        "hash",
        "mapping",
        "epoch",
        "short_sample",
        "reads",
        "address",
        "width",
        "expectation",
    ],
)
def test_guard_refuses_false_success_stale_mapping_and_unchecked_reads(change):
    phase, recipe = sample()
    if change == "status":
        phase["status"] = "hit"
    elif change == "termination":
        phase["termination"] = "timeout"
    elif change == "reason":
        phase["stop_event"]["reason"] = "frame"
    elif change == "pc":
        phase["stop_event"]["pc"] += 2
    elif change == "key":
        phase["stable_key"] = "s0:000002A2:instruction"
    elif change == "hash":
        phase["payload"]["payload_sha256"] = "other"
    elif change == "mapping":
        phase["payload"]["matching_offsets"].append("0x2a2")
    elif change == "epoch":
        phase["runtime_member"] = "other"
    elif change == "short_sample":
        phase["payload"]["sample_size"] = 8
    elif change == "reads":
        phase["capture"]["memory_reads"].pop()
    elif change == "address":
        phase["capture"]["memory_reads"][0]["address"] = "0x4e2ec"
    elif change == "width":
        phase["capture"]["memory_reads"][0]["bytes"] += "00"
    else:
        phase["capture"]["memory_reads"][2]["expectation"]["matched"] = True
    with pytest.raises(
        ValueError,
        match="prerequisite|Prerequisite|Activation|activation|Normal|normal|Unexpected|Only|Absolute",
    ):
        guard_sample(phase, recipe, root_sha256="synthetic")


def test_each_phase_owns_its_read_specs_and_only_prerequisite_has_default_hypotheses():
    recipe = build_scenario()
    assert len(recipe["phases"]) == 16
    for phase in recipe["phases"][9:]:
        assert all("expect_hex" not in r for r in phase["capture"]["memory_reads"])
    other = deepcopy(recipe)
    other["phases"][8]["capture"]["memory_reads"][0]["expect_hex"] = "ffff"
    assert recipe == build_scenario()


def input_trace():
    return [
        {
            "method": "key",
            "arguments": {"rawkey": key, "pressed": down},
            "anchor": {"phase": phase},
            "outcome": "acknowledged",
            "cleanup": False,
        }
        for key, down, phase in [
            (1, True, "keyboard_wait"),
            (1, False, "english_selected"),
            (64, True, "main_frame"),
            (64, False, "space_title_exit"),
            (65, True, "after_title_frame"),
            (65, False, "panel_departure"),
        ]
    ]


def test_only_three_ordinary_press_release_pairs_are_claimed():
    trace = input_trace()
    trace.append(
        {
            "method": "joystick",
            "arguments": {"port": 1},
            "cleanup": True,
            "anchor": {"phase": "installed_systems_before"},
            "outcome": "acknowledged",
        }
    )
    assert normal_prefix_inputs(trace)["selection_or_fire_applied"] is False


@pytest.mark.parametrize("change", ["F4", "fire", "missing", "failed", "cleanup_fire"])
def test_later_selection_fire_or_incomplete_input_is_not_a_negative_guard_witness(
    change,
):
    trace = input_trace()
    if change == "F4":
        trace.append({**trace[-1], "arguments": {"rawkey": 83, "pressed": True}})
    elif change == "fire":
        trace.append(
            {**trace[-1], "method": "joystick", "arguments": {"port": 1, "fire": True}}
        )
    elif change == "missing":
        trace.pop()
    elif change == "failed":
        trace[0]["outcome"] = "failed"
    else:
        trace.append(
            {
                "method": "joystick",
                "arguments": {"port": 1, "fire": True},
                "cleanup": True,
                "anchor": {"phase": "installed_systems_before"},
                "outcome": "acknowledged",
            }
        )
    with pytest.raises(
        ValueError,
        match="prerequisite|Prerequisite|Activation|activation|Normal|normal|Unexpected|Only|Absolute",
    ):
        normal_prefix_inputs(trace)


def request_rows():
    return [
        {
            "source_offset": pc - 0x800,
            "mnemonic": name,
            "provenance": "accepted_instruction",
            "operand_facts": ([{"immediate_value": 0xFFFF}] if name == "move" else [])
            + [
                {
                    "absolute_address": 0x1BDE,
                    "memory": True,
                    "width_bytes": 2,
                    "access": access,
                }
            ],
        }
        for pc, name, access in [
            (0xF6C, "tst", "memory_read"),
            (0x15B6, "move", "memory_write"),
            (0x15C0, "clr", "memory_write"),
            (0x2D96E, "clr", "memory_write"),
            (0x2DACE, "clr", "memory_write"),
            (0x2DB08, "clr", "memory_write"),
            (0x2DCC2, "clr", "memory_write"),
            (0x2DD7A, "clr", "memory_write"),
            (0x2DE4E, "clr", "memory_write"),
            (0x2DF8C, "clr", "memory_write"),
        ]
    ]


def test_word_request_inventory_uses_operands_not_label_substrings():
    from amiga_reversing.tools.foft_system_activation_receipt import request_references

    rows = request_rows()
    rows.append({"text": "dbf d3,abs_0_0001BDE6", "operand_facts": []})
    result = request_references(rows)
    assert result["reads"] == 1 and result["handler_clears"] == 7
    assert not result["indirect_or_asynchronous_alias_closure_proved"]


@pytest.mark.parametrize("change", ["width", "extra", "missing", "value", "unaccepted"])
def test_request_reference_inventory_does_not_hide_contradictory_operands(change):
    from amiga_reversing.tools.foft_system_activation_receipt import request_references

    rows = request_rows()
    if change == "width":
        rows[0]["operand_facts"][0]["width_bytes"] = 4
    elif change == "extra":
        rows.append(deepcopy(rows[-1]))
    elif change == "missing":
        rows.pop()
    elif change == "value":
        rows[1]["operand_facts"][0]["immediate_value"] = 1
    else:
        rows[0]["provenance"] = "raw"
    with pytest.raises(
        ValueError,
        match="prerequisite|Prerequisite|Activation|activation|Normal|normal|Unexpected|Only|Absolute",
    ):
        request_references(rows)
