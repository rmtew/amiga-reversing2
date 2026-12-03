"""Recheck the recognized UI-to-purchase handoff; never decode or execute code."""

import hashlib

from tools.foft_irq_write_audit import mem, require
from tools.foft_music_voice_effects_audit import ea
from tools.foft_object_store_bounds import edges, imm
from tools.foft_render_contract_audit import MAIN_SHA256, operand, window


def choice_handoff(caller, dispatcher, analysis):
    require(
        [r["mnemonic"] for r in caller] == ["moveq", "lea", "bsr"],
        "purchase caller framing differs",
    )
    imm(caller[0], 3, "D7", 4)
    ea(caller[1], 0, 0x32EFA)
    operand(caller[1], 1, register="A6", width=4)
    edges(analysis, 0x32EF4, {(3, 0x3486E), (1, 0x32EF8)})
    require(
        [r["mnemonic"] for r in dispatcher]
        == [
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
        ],
        "choice dispatcher framing differs",
    )
    require(
        not any(
            (p.get("direct_register") == "A6" and "write" in p.get("access", ""))
            or (p.get("base_register") == "A6" and p.get("ea_update"))
            or p.get("bulk_transfer")
            for r in dispatcher
            for p in r["operand_facts"]
        ),
        "choice dispatcher clobbers or ambiguously transfers A6",
    )
    for r in dispatcher:
        for p in r["operand_facts"]:
            if p["access"] == "memory_write":
                require(
                    p.get("absolute_address") == 0x102EE and p["width_bytes"] == 2,
                    "choice dispatcher has another memory writer",
                )
    pop, jump = dispatcher[11:13]
    mem(pop["operand_facts"][0], access="memory_read", width=4, base="A7", update=1)
    operand(pop, 1, register="D1", width=4)
    mem(jump["operand_facts"][0], access="branch_target", width=4, base="A6")
    edges(analysis, 0x34878, {(2, 0x34894), (1, 0x3487A)})
    edges(analysis, 0x3487A, {(2, 0x34876), (1, 0x3487E)})
    return {
        "caller": 0x32ED8,
        "callback_load": 0x32EF0,
        "callsite": 0x32EF4,
        "dispatcher": 0x3486E,
        "selection_tail_jump": 0x3489C,
        "source_established_entry": 0x32EFA,
        "discarded_bsr_return_bytes": 4,
        "initial_choice_counter_word": 3,
        "register_seeds_supplied": False,
        "runtime_observed": False,
        "all_indirect_targets_closed": False,
        "premise": "Original ordinary call/stack and unchanged code/registers; not an IRQ lifetime proof",
    }


def source_contract(rows, analysis, data):
    require(
        len(data) == 489472
        and hashlib.sha256(data).hexdigest() == MAIN_SHA256
        and all(
            r["provenance"] == "accepted_instruction"
            and data[r["source_offset"] : r["source_offset"] + r["size"]]
            == bytes.fromhex(r["bytes"])
            for r in rows
        ),
        "requires pinned member and accepted byte-checked native operands",
    )
    if "sections" in analysis:
        analysis = analysis["sections"][0]
    result = choice_handoff(
        window(rows, 0x32EEE, 0x32EF8), window(rows, 0x3486E, 0x348AA), analysis
    )
    menu_load = window(rows, 0x32EDC, 0x32EE0)[0]
    ea(menu_load, 0, 0x33BCA)
    operand(menu_load, 1, register="A6", width=4)
    edges(analysis, 0x32EE0, {(3, 0x347AE), (1, 0x32EE4)})
    edges(analysis, 0x323A6, {(2, 0x32ED8), (1, 0x323AA)})
    # Exact reader-backed list extent, not a scan for pointer-looking integers.
    raw = data[0x333CA:0x333E6]
    pointers = [int.from_bytes(raw[i : i + 4], "big") for i in range(0, len(raw), 4)]
    require(
        pointers == [0x33BFA, 0x34202, 0x34212, 0x34230, 0x3424E, 0x344C2, 0],
        "drone menu extent or targets differ",
    )
    reader = window(rows, 0x347AE, 0x347BA)
    require(
        [r["mnemonic"] for r in reader] == ["movea", "bsr", "tst", "bne", "rts"],
        "text-list reader framing differs",
    )
    mem(
        reader[0]["operand_facts"][0],
        access="memory_read",
        width=4,
        base="A6",
        update=1,
    )
    operand(reader[0], 1, register="A0", width=4)
    mem(reader[2]["operand_facts"][0], access="memory_read", width=4, base="A6")
    edges(analysis, 0x347B6, {(2, 0x347AE), (1, 0x347B8)})
    result.update(
        main_sha256=MAIN_SHA256,
        menu_runtime_span=[0x33BCA, 0x33BE6],
        menu_nonzero_display_records=6,
        zero_sentinel_consumed=False,
        code_classification="One authored source entry; native analysis starts with unknown registers",
    )
    return result


def main():
    import argparse
    import json
    from pathlib import Path

    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("rows", "analysis", "member", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    result = source_contract(
        json.loads(args.rows.read_bytes()),
        json.loads(args.analysis.read_bytes()),
        args.member.read_bytes(),
    )
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
