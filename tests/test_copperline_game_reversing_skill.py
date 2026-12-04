"""Skill contracts plus opt-in synthetic engine evidence, never game reachability."""

import json
import os
from pathlib import Path

import pytest

from amiga_reversing.disasm.c_backend import (
    assemble_platform_source_text_with_c_backend,
)
from amiga_reversing.tools.copperline_control import CopperlineProcess

SKILL = Path(__file__).resolve().parents[1] / ".agents/skills/copperline-game-reversing"


def test_repo_skill_metadata_and_inert_experiment_are_explicit():
    text = (SKILL / "SKILL.md").read_text()
    front = dict(
        line.split(": ", 1) for line in text.split("---", 2)[1].strip().splitlines()
    )
    assert set(front) == {"name", "description"}
    assert front["name"] == "copperline-game-reversing"
    ui = {
        key: json.loads(value)
        for line in (SKILL / "agents/openai.yaml").read_text().splitlines()[1:]
        for key, value in [line.strip().split(": ", 1)]
    }
    assert "$copperline-game-reversing" in ui["default_prompt"]
    assert 25 <= len(ui["short_description"]) <= 64
    plan = json.loads((SKILL / "references/foft-balance-plan.json").read_text())
    assert plan["executed"] is True
    assert plan["natural_reachability_admissible"] is False
    assert plan["original_media_admission"] is False
    assert plan["status"] == "verified_in_canonical_foft_runner"
    assert plan["one_edit"] == {
        "kind": "RAM",
        "address": 0x4E75C,
        "width_bytes": 4,
        "endianness": "big",
        "expected_original": 150,
        "changed": 3000,
    }


@pytest.mark.skipif(
    not os.environ.get("COPPERLINE_BINARY"), reason="Pinned local emulator required"
)
def test_pinned_synthetic_same_value_watch_reverse_and_clean_experiment(tmp_path):
    """Setup is injected synthetic code. No original game/source/DMA claim."""
    asm = """ SECTION code,CODE
 ORG $C10000
 moveq #42,d0
 move.w d0,$C11000.l
 move.w d0,$C11000.l
loop:
 addq.l #1,d0
 move.w d0,$C11000.l
 bra.s loop
"""
    program, _ = assemble_platform_source_text_with_c_backend("amiga-raw", asm)
    assert len(program) == 24
    code, cell, loop = 0xC10000, 0xC11000, 0xC1000E
    with CopperlineProcess(
        os.environ["COPPERLINE_BINARY"], rom=os.environ.get("COPPERLINE_ROM")
    ) as process:
        c = process.client
        if process.runtime_release == "1.3.0":
            assert process.reverse_before_anchor is False
        assert c.request("status")["tt_armed"] is True
        assert c.request(
            "mem.write", {"addr": code, "data": program.hex(), "encoding": "hex"}
        )["replay_unsafe"]
        c.request("mem.write", {"addr": cell, "data": "0000", "encoding": "hex"})
        c.request("regs.set", {"reg": "pc", "value": code})
        c.request("reverse_anchor")
        watch = c.request(
            "break.add", {"kind": "mmio", "addr": cell, "len": 2, "access": "write"}
        )["id"]
        armed = next(b for b in c.request("break.list")["breaks"] if b["id"] == watch)
        assert (armed["kind"], armed["addr"], armed["len"], armed["access"]) == (
            "mmio",
            cell,
            2,
            "write",
        )
        stops = []
        try:
            for writer in (code + 2, code + 8):
                stop = c.run_until({"pc": loop}, timeout=3)
                access = stop["access"]
                assert (
                    access["pc"],
                    access["addr"],
                    access["size"],
                    access["value"],
                ) == (writer, cell, 2, 42)
                assert (
                    c.read_memory(writer, 6)
                    == program[writer - code : writer - code + 6]
                )
                stops.append(stop)
        finally:
            c.remove_breakpoint(watch)
        assert c.registers()["pc"] == loop and c.read_memory(cell, 2) == b"\x00*"
        state = str(tmp_path / "synthetic-baseline.clstate")
        c.request("state.save", {"path": state})
        last = c.request("last_writer", {"addr": cell})
        assert last["outcome"] == "found"
        assert (last["record"]["pc"], last["record"]["old"], last["record"]["new"]) == (
            code + 2,
            0,
            42,
        )
        # The second store hit the CPU watch but is absent from WORD-delta history.
        assert last["record"]["pc"] != stops[-1]["access"]["pc"]
        assert c.registers()["pc"] != loop  # Query changed the stopped position.

        def reload():
            c.request("state.load", {"path": state})
            assert c.registers()["pc"] == loop and c.registers()["d0"] == 42
            assert c.read_memory(cell, 2) == b"\x00*"
            c.request("reverse_anchor")

        reload()
        c.request("step", {"n": 3})
        baseline = c.registers()["d0"]
        reload()
        before = c.registers()["d0"]
        c.request(
            "regs.set", {"reg": "d0", "value": 99}
        )  # Exactly one experimental edit.
        assert c.registers()["d0"] == 99
        c.request("reverse_anchor")
        c.request("step", {"n": 3})
        changed = c.registers()["d0"]
        reload()  # A scalar undo alone would not restore time/devices.
        c.request("step", {"n": 3})
        repeated = c.registers()["d0"]
        assert (before, baseline, changed, repeated) == (42, 43, 100, 43)
        reload()
        ambiguous = c.request(
            "break.add",
            {"kind": "pc", "addr": loop, "cond": {"lhs": "d0", "op": "ge", "rhs": 45}},
        )["id"]
        try:
            entry = next(
                b for b in c.request("break.list")["breaks"] if b["id"] == ambiguous
            )
            if process.runtime_release == "1.0.0":
                assert entry["cond"] == "$D0 GE $2D"  # Historical immediate-parse trap.
            else:
                assert entry["cond"] == "D0 GE $2D"
                stop = c.run_until({"pc": code + 0x100}, timeout=3)
                assert stop["pc"] == loop and c.registers()["d0"] == 45
        finally:
            c.remove_breakpoint(ambiguous)
        reload()
        conditional = c.request(
            "break.add",
            {
                "kind": "pc",
                "addr": loop,
                "cond": {"lhs": {"mem": cell}, "op": "ge", "rhs": 45},
            },
        )["id"]
        try:
            stop = c.run_until({"pc": code + 0x100}, timeout=3)
            assert stop["pc"] == loop and c.registers()["d0"] == 45
        finally:
            c.remove_breakpoint(conditional)


def test_skill_links_resolve_and_no_placeholders_remain():
    import re

    for path in [SKILL / "SKILL.md", SKILL.parent / "target-reversing-workflow/SKILL.md",
                 *SKILL.glob("references/*.md")]:
        text = path.read_text()
        assert "TODO" not in text
        for link in re.findall(r"\]\(([^)]+)\)", text):
            if not link.startswith(("https:", "#")):
                assert (path.parent / link.split("#")[0]).exists(), (path, link)


def test_short_pandora_suffix_uses_the_normal_compiler(monkeypatch, tmp_path):
    """Schema/identity plumbing only: synthetic listing, no live Pandora claim."""
    from amiga_reversing.tools import copperline_session as session
    from tests.test_copperline_session import _FakeArtifact

    path = SKILL / "references/pandora-idle-suffix.json"
    recipe = json.loads(path.read_text())
    view = {"base_addr": 0x10000, "source_start": 0, "source_end": 0x5C000}
    artifact = _FakeArtifact(
        {
            "stable_key": "s0:000005CA:instruction",
            "start_offset": 0x5CA,
            "runtime_observation_view": view,
        }
    )
    artifact._runtime_observation_views = (view,)
    monkeypatch.setattr(
        session, "build_project_listing_artifact_profile", lambda _: (0, {}, artifact)
    )
    compiled = session.compile_scenario(
        recipe["target_id"], path, tmp_path / "compiled.json"
    )
    assert compiled["start_observable"] == "verified_checkpoint"
    assert [p["breakpoint_address"] for p in compiled["phases"]] == [0x105CA, 0x105CA]
    assert compiled["phases"][0].get("occurrences", 1) == 1
    assert compiled["input_events"] == []


@pytest.mark.parametrize("flag", ["--checkpoint-save", "--checkpoint-load"])
def test_foft_example_does_not_weaken_original_media_admission(flag, tmp_path):
    from amiga_reversing.tools import copperline_session as session

    args = session.build_parser().parse_args(
        [
            "--target",
            "amiga_raw_foft",
            "--rom",
            str(tmp_path / "legal.rom"),
            "--floppy0",
            str(tmp_path / "original.ipf"),
            "--original-media-prefix",
            "foft",
            "--state-directory",
            str(tmp_path / "fresh"),
            "--scenario",
            str(SKILL / "references/foft-balance-plan.json"),
            flag,
            str(tmp_path / "state.json"),
        ]
    )
    with pytest.raises(
        ValueError, match="handoff does not match"
    ):
        session._validate_original_launch(args)


def test_foft_clean_checkpoint_suffix_waits_for_panel_then_uses_source_mapped_f8():
    root = SKILL.parents[2]
    scenario=json.loads((root/'runtime/scenarios/foft-docked-checkpoint-resume-edi.json').read_text())
    assert scenario['phases'][0]['observable']=='verified_checkpoint'
    saved, settled=scenario['phases'][1:3]
    assert saved['occurrences']==1 and saved['breakpoint_stable_key']=='s0:000002A0:instruction'
    assert settled['until_memory']=={'address':0x4E37C,'size':1,'expect_hex':'10','expect_mask_hex':'30'}
    assert scenario['input_events']==[{'after_phase':'docked_transition_settled',
        'control':'key 87','release_after_phase':'edi_entry'}]
    assert scenario.get('checkpoint_experiment') is None
