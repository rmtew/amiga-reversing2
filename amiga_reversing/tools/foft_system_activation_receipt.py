"""Recheck the failed installed-system prerequisite without claiming activation.

A failed capture remains failed. This target receipt deliberately does not use
RootMemberRecordCatalog._qualify() to promote it to a successful record sample.
"""

import argparse
import hashlib
import json
from pathlib import Path

from amiga_reversing.disasm.disk_set import DiskSet

from .foft_object_draw_receipt import qualify_original_recipe
from .foft_system_activation_scenario import build_scenario
from .runtime_record_observation import _integer
from .runtime_root_records import absolute_capture_bytes


def guard_sample(phase, recipe_phase, *, root_sha256):
    """Accept only the canonical breakpoint and recomputed failed byte guards."""
    payload = phase.get("payload", {})
    stop = phase.get("stop_event", {})
    if (
        phase.get("name") != "installed_systems_before"
        or phase.get("status") != "not_hit"
        or phase.get("termination") != "capture_expectation_mismatch"
        or phase.get("stop_reason") != "breakpoint-hit"
        or stop.get("reason") != "breakpoint"
        or stop.get("pc") != 0xAA0
        or _integer(phase.get("pc")) != 0xAA0
        or phase.get("stable_key") != "s0:000002A0:instruction"
        or phase.get("runtime_member") is not None
        or payload.get("status") != "pc_matched"
        or payload.get("payload_sha256") != root_sha256
        or _integer(payload.get("runtime_base")) != 0x800
        or _integer(payload.get("payload_offset")) != 0x2A0
        or payload.get("matching_offsets") != ["0x2a0"]
        or type(payload.get("sample_size")) is not int
        or payload["sample_size"] < 16
    ):
        raise ValueError(
            "Failed prerequisite needs its fresh canonical breakpoint sample"
        )
    reads = phase.get("capture", {}).get("memory_reads", [])
    specs = recipe_phase["capture"]["memory_reads"]
    if len(reads) != len(specs):
        raise ValueError(
            "Prerequisite capture differs from the complete requested reads"
        )
    values, failed = {}, []
    for read, spec in zip(reads, specs, strict=True):
        address, size = spec["address"], spec["size"]
        if (
            _integer(read.get("address")) != address
            or read.get("base_register") is not None
            or read.get("offset") is not None
        ):
            raise ValueError("Prerequisite read address or provenance differs")
        data = absolute_capture_bytes(reads, address, size)
        if len(bytes.fromhex(read["bytes"])) != size:
            raise ValueError("Prerequisite read width differs")
        values[hex(address)] = int.from_bytes(data, "big")
        expectation = read.get("expectation")
        if "expect_hex" in spec:
            expected = bytes.fromhex(spec["expect_hex"])
            matched = data == expected
            if expectation != {
                "expected_hex": spec["expect_hex"],
                "mask_hex": "ff" * size,
                "matched": matched,
            }:
                raise ValueError(
                    "Recorded prerequisite expectation differs from actual bytes"
                )
            if not matched:
                failed.append(hex(address))
        elif expectation is not None:
            raise ValueError("Unrequested prerequisite expectation")
    if not failed:
        raise ValueError("A failed prerequisite must have an actual mismatching guard")
    return {
        "scope": "failed_prerequisite_capture_only",
        "phase_status": "not_hit",
        "pc": 0xAA0,
        "frame": stop["frame"],
        "cck": stop["cck"],
        "emulated_seconds": stop["seconds"],
        "values": values,
        "failed_guards": failed,
        "activation_or_callback_witness": False,
        "global_initial_state_invariant": False,
    }


def normal_prefix_inputs(trace):
    expected = [
        (1, True, "keyboard_wait"),
        (1, False, "english_selected"),
        (64, True, "main_frame"),
        (64, False, "space_title_exit"),
        (65, True, "after_title_frame"),
        (65, False, "panel_departure"),
    ]
    actual = []
    for item in trace:
        if item.get("outcome") != "acknowledged":
            raise ValueError("Normal prefix input was not acknowledged")
        if item.get("cleanup") is True:
            if (
                item.get("method") != "joystick"
                or item.get("arguments") not in ({"port": 1}, {"port": 2})
                or item.get("anchor", {}).get("phase") != "installed_systems_before"
            ):
                raise ValueError(
                    "Only neutral joystick cleanup follows the failed guard"
                )
        else:
            args = item.get("arguments", {})
            if item.get("method") != "key" or set(args) != {"rawkey", "pressed"}:
                raise ValueError("Unexpected activation input")
            actual.append(
                (args["rawkey"], args["pressed"], item.get("anchor", {}).get("phase"))
            )
    if actual != expected:
        raise ValueError("Normal prefix changed or later selection/fire was applied")
    return {"normal_key_press_release_pairs": 3, "selection_or_fire_applied": False}


def summarize(document, recipe_bytes, owner, member_path):
    recipe = build_scenario()
    catalog, observed, runner = qualify_original_recipe(
        document, recipe_bytes, recipe, owner, member_path
    )
    phases = runner["observation"]["scenario"]["phases"]
    names = [p["name"] for p in recipe["phases"][1:9]]
    if (
        runner["status"] != "incomplete"
        or [p["name"] for p in phases] != names
        or list(observed) != names[:-1]
        or any("loaded_member_observation" in p for p in phases)
    ):
        raise ValueError(
            "Prerequisite must be the actual final phase after the normal prefix"
        )
    catalog._qualify(observed["after_panel_frame"])
    result = guard_sample(
        phases[-1], recipe["phases"][8], root_sha256=owner.members["main"]["sha256"]
    )
    catalog._check()
    result.update(
        normal_prefix_inputs(runner["observation"]["scenario"]["input_trace"])
    )
    return {
        **result,
        "revision": runner["revision"],
        "root_sha256": owner.members["main"]["sha256"],
        "recipe_sha256": hashlib.sha256(recipe_bytes).hexdigest(),
        "result_scope": "original_media_normal_prefix_with_failed_hypothesis_guards",
        "full_media_rebuild_in_this_replay": False,
    }


def request_references(rows):
    """Direct accepted WORD operands only; no all-writer or alias closure."""
    found = []
    for row in rows:
        for fact in row.get("operand_facts", []):
            if fact.get("absolute_address") != 0x1BDE:
                continue
            if (
                row.get("provenance") != "accepted_instruction"
                or fact.get("memory") is not True
                or fact.get("width_bytes") != 2
                or fact.get("access") not in {"memory_read", "memory_write"}
            ):
                raise ValueError(
                    "Activation request has an incompatible native operand"
                )
            found.append(
                {
                    "pc": row["source_offset"] + 0x800,
                    "mnemonic": row["mnemonic"],
                    "access": fact["access"],
                }
            )
    expected = [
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
    if [(x["pc"], x["mnemonic"], x["access"]) for x in found] != expected:
        raise ValueError("Activation request direct reference inventory changed")
    producer = next(r for r in rows if r["source_offset"] == 0xDB6)
    if producer["operand_facts"][0].get("immediate_value") != 0xFFFF:
        raise ValueError("Activation request producer value differs")
    return {
        "address": 0x1BDE,
        "width": 2,
        "direct_references": found,
        "reads": 1,
        "polling_writes": 2,
        "handler_clears": 7,
        "indirect_or_asynchronous_alias_closure_proved": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", type=Path, required=True)
    parser.add_argument("--member", type=Path, required=True)
    parser.add_argument("--result", type=Path, required=True)
    parser.add_argument("--scenario", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--rows", type=Path, help="Optional accepted native operand snapshot"
    )
    args = parser.parse_args()
    owner = DiskSet.load(args.target, project_root=Path.cwd())
    result = summarize(
        json.loads(args.result.read_text()),
        args.scenario.read_bytes(),
        owner,
        args.member,
    )
    if args.rows is not None:
        data = args.member.read_bytes()
        rows = json.loads(args.rows.read_text())
        if (
            hashlib.sha256(data).hexdigest() != owner.members["main"]["sha256"]
            or not rows
            or not all(
                r.get("provenance") == "accepted_instruction"
                and type(r.get("source_offset")) is int
                and r["source_offset"] >= 0
                and type(r.get("size")) is int
                and r["size"] > 0
                and data[r["source_offset"] : r["source_offset"] + r["size"]]
                == bytes.fromhex(r["bytes"])
                for r in rows
            )
        ):
            raise ValueError(
                "Native request audit requires byte-checked accepted owner rows"
            )
        result["native_request_references"] = request_references(rows)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
