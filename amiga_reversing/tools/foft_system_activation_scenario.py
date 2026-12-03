"""Retained guarded activation trial; its source-default hypotheses failed.

Reproduce the archived input contract, not a verified route to a projectile.
The guard must stop before selection/fire when the installed slots differ.
"""

import copy

from .foft_approach_scenario import build_scenario as approach_scenario


def build_scenario():
    r = approach_scenario()
    r["phases"] = r["phases"][:8]
    r["input_events"] = r["input_events"][:3]
    regs = ["d0", "d1", "d7", "a0", "a1", "a2", "a3", "a6", "a7", "sr"]
    common = [
        {"address": a, "size": n}
        for a, n in [
            (0x4E2EA, 2),
            (0x4E6A0, 6),
            (0x4E2F8, 4),
            (0x4E37E, 2),
            (0x4E2E4, 2),
            (0x4E2E6, 4),
            (0x2DE56, 8),
            (0x2F094, 2),
            (0x4E726, 2),
            (0x1BDE, 2),
        ]
    ]

    def mem(reg, size, offset=0):
        return {"base_register": reg, "offset": offset, "size": size}

    def phase(name, pc, extra=(), **kw):
        item = {
            "name": name,
            "breakpoint_stable_key": f"s0:{pc - 0x800:08X}:instruction",
            "wait_seconds": 30,
            "max_frames": 128,
            "capture": {
                "registers": regs,
                "memory_reads": copy.deepcopy(common) + list(extra),
            },
        }
        item.update(kw)
        r["phases"].append(item)
        return item

    before = phase("installed_systems_before", 0xAA0)
    # Fail before new inputs if the observed initial prerequisites differ.
    for read in before["capture"]["memory_reads"]:
        if read["address"] == 0x4E2EA:
            read["expect_hex"] = "0000"
        if read["address"] == 0x4E2F8:
            read["expect_hex"] = "00000005"
        if read["address"] == 0x4E2E4:
            read["expect_hex"] = "0064"
    phase(
        "tertiary_selected",
        0xAA0,
        occurrences=64,
        until_memory={"address": 0x4E37E, "size": 1, "expect_hex": "04"},
    )
    r["input_events"].append(
        {
            "after_phase": "installed_systems_before",
            "control": "key 83",
            "release_after_phase": "tertiary_selected",
        }
    )
    phase("fusion_launch_entry", 0x2DD8A, [mem("a7", 4)])
    r["input_events"].append(
        {
            "after_phase": "tertiary_selected",
            "control": "port1 fire",
            "release_after_phase": "fusion_launch_entry",
        }
    )
    phase(
        "fusion_before_count_load",
        0x2DDC2,
        [mem("a6", 20), mem("a7", 4)],
        avoid_breakpoint_stable_keys=["s0:0002D59E:instruction"],
    )
    phase("fusion_state_initialized", 0x2DE06, [mem("a6", 20, -16), mem("a7", 4)])
    phase(
        "fusion_published",
        0x2DE54,
        [mem("a6", 10, -6), {"address": 0x29D30, "size": 12}, mem("a7", 4)],
    )
    call = phase(
        "fusion_callback_call",
        0xE80E,
        [mem("a0", 12), mem("a1", 64), mem("a1", 12, -12), mem("a7", 64)],
        occurrences=256,
        max_frames=16,
        until_memory={
            "base_register": "a0",
            "offset": 6,
            "size": 4,
            "expect_hex": "00029d3c",
        },
    )
    call["memory_access_watch"] = {
        "address": {"base_register": "a7", "offset": -2},
        "engine": "cpu",
        "access": "write",
        "length": 2,
        "wait_seconds": 10,
    }
    call["access_writer_stable_key"] = call["breakpoint_stable_key"]
    phase(
        "fusion_callback_return",
        0xE810,
        [mem("a0", 12), mem("a1", 64), mem("a7", 64)],
        avoid_breakpoint_stable_keys=["s0:0000DEE8:instruction"],
    )
    r.update(
        identifier="foft-original-installed-fusion-shot",
        description="Verify type-6 initial prerequisites, then ordinary F4 selection/fire of the installed Fusion type5, its append and an actual callback. No stock, slot, count or PC injection.",
    )
    return r
