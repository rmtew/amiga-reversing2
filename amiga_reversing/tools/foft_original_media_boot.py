"""Fixed, content-bound natural FoFT boot qualification through the public CLI.

This does not register a general scenario prefix or admit arbitrary addresses,
input scripts, payload injection, checkpoints, or debugger commands.
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

from amiga_reversing.disasm.disk_set import DiskSet

from .copperline_control import CopperlineProcess
from .copperline_runtime import wait_for_pc
from .foft_original_media_inputs import CONTRACT
from .original_media_preflight import inspect_file, preflight_inputs


def validate_request(args):
    forbidden = (
        "preflight_original_media", "original_media_prefix", "scenario",
        "direct_payload_contract", "derived_artifact", "host_directory",
        "checkpoint_load", "checkpoint_save", "loadseg_watch_seconds",
        "breakpoint_stable_key", "observation_memory_equals",
        "observation_memory_write_watch",
    )
    if (args.verify_original_boot not in {"foft", "foft-first-draw"} or args.target != CONTRACT.target
            or not args.run or args.floppy0 is None or args.state_directory is None
            or args.observation_memory_address is not None
            or any(getattr(args, key) for key in forbidden)
            or args.continue_seconds != 60 or args.breakpoint_wait_seconds != 60):
        raise ValueError("FoFT boot qualification needs pinned original inputs, --run and a fresh private state directory; no other launch, observation or scenario mode")


def source_stop(client, main, address, name, report, save, *, width=16, wait_seconds=120):
    """A fixed recipe anchor must still contain the original source instruction."""
    offset = address - 0x800
    if width not in {2, 4, 6, 16} or not 0 <= offset <= len(main) - width:
        raise ValueError("Fixed source anchor is outside the authenticated main member")
    observation = wait_for_pc(client, address, wait_seconds)
    step = {"name": name, "runtime_address": address, "source_offset": offset,
            "observation": observation, "source_window_verified": False}
    report["steps"].append(step)
    save()
    if observation["status"] != "hit":
        raise ValueError("Natural source anchor not observed: " + name)
    sample = client.read_memory(address, width)
    if sample != main[offset:offset+width]:
        raise ValueError("Current source anchor bytes differ: " + name)
    step.update(source_window_verified=True, source_window_size=width,
                source_window_sha256=hashlib.sha256(sample).hexdigest())
    save()


def draw_snapshot(client, *, row_address=None, frame_address=None):
    """Bounded observations, without claiming allocation or callback closure."""
    regs = client.registers()
    row_address = regs["a0"] if row_address is None else row_address
    frame_address = regs["sp"] if frame_address is None else frame_address
    for address, size in [(frame_address, 96), (row_address, 12)]:
        if type(address) is not int or not 0 <= address <= 0x80000 - size:
            raise ValueError("Draw capture is outside the fixed chip-RAM window")
    return {"registers": regs,
        "global_count_word": int.from_bytes(client.read_memory(0x4E726, 2), "big"),
        "row_address": row_address, "frame_address": frame_address,
        "draw_row_hex": client.read_memory(row_address, 12).hex(),
        "stack_96_hex": client.read_memory(frame_address, 96).hex(),
        "view_root": 0xE816, "backup_root": 0xEB16,
        "snapshot_size": 3200,
        "view_hex": client.read_memory(0xE816, 3200).hex(),
        "backup_hex": client.read_memory(0xEB16, 3200).hex(),
        "storage_allocation_or_global_lifetime_proved": False}


def find_near_draw(client, main, report, save):
    """Follow at most 64 natural title invocations under one 120s deadline."""
    deadline = time.monotonic() + 120
    report["empty_depth_attempts"] = []

    def budget():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ValueError("Natural near-draw search wall budget exhausted")
        return min(120, remaining)

    for _ in range(64):
        source_stop(client, main, 0xE6E8, "depth_order_entry", report, save,
                    width=2, wait_seconds=budget())
        entry_regs = client.registers()
        count = entry_regs["d7"] & 65535
        sp = entry_regs["sp"]
        if not 1 <= count <= 200 or not 0 <= sp <= 0x80000 - 4:
            raise ValueError("First depth-order capture exceeds its positive-count/chip-RAM observation budget")
        caller = int.from_bytes(client.read_memory(sp, 4), "big")
        entry = {"registers": entry_regs, "input_count_word": count,
            "caller_return_address": caller, "view_root": 0xE816,
            "view_hex": client.read_memory(0xE816, count*16).hex(),
            "capture_budget_not_global_count_bound": True}
        report["depth_order_entry"] = entry
        save()
        if caller != 0x2C04C:
            raise ValueError("First depth-order caller differs from the fixed initial title recipe")
        end_guard = client.add_breakpoint(caller)
        try:
            try:
                source_stop(client, main, 0xE80E, "first_near_draw_call", report, save,
                            width=2, wait_seconds=budget())
                return count
            except ValueError:
                step = report["steps"][-1]
                obs = step["observation"]
                if (obs.get("status") != "not_hit" or int(obs.get("pc", "-1"), 0) != caller
                        or obs.get("stop_reason") != "breakpoint"
                        or int(obs.get("sp", "-1"), 0) != sp + 4
                        or client.read_memory(caller, 16) != main[caller-0x800:caller-0x800+16]):
                    raise
                step["expected_empty_attempt_return"] = True
                report["empty_depth_attempts"].append({"input_count_word": count,
                    "caller_return_address": caller, "observation": obs})
                save()
        finally:
            client.remove_breakpoint(end_guard)
    raise ValueError("Natural near-draw search visit budget exhausted")


def first_draw(client, main, report, save):
    # The original startup explicitly offers 1 English / 2 French / 3 German.
    # $974 polls the key-down event; $982 is the selected-English branch.
    source_stop(client, main, 0x974, "keyboard_selection_wait", report, save)
    client.key(1, pressed=True)
    report["input_events"] += 1
    try:
        source_stop(client, main, 0x982, "english_selected", report, save)
    finally:
        client.key(1, pressed=False)
        report["input_events"] += 1
        save()
    source_stop(client, main, 0xAA0, "first_main_frame_entry", report, save)
    count = find_near_draw(client, main, report, save)
    before = draw_snapshot(client)
    report["draw_before"] = before
    target = before["registers"]["a1"]
    if type(target) is not int:
        raise ValueError("Observed draw target is not an address")
    offset = target - 0x800
    if not 0 <= offset <= len(main) - 16:
        raise ValueError("Observed draw target is outside the authenticated main member")
    target_sample = client.read_memory(target, 16)
    report["draw_target"] = {"runtime_address": target, "source_offset": offset,
        "source_window_size": 16, "source_window_sha256": hashlib.sha256(target_sample).hexdigest(),
        "source_window_verified": target_sample == main[offset:offset+16],
        "new_static_edge_admitted": False}
    save()
    if not report["draw_target"]["source_window_verified"]:
        raise ValueError("Current draw target bytes differ from the original source")
    source_stop(client, main, target, "observed_callback_entry", report, save)
    report["draw_target"]["entry_pc_observed"] = True
    source_stop(client, main, 0xE810, "first_near_draw_return", report, save, width=4)
    after = draw_snapshot(client, row_address=before["row_address"], frame_address=before["frame_address"])
    report["draw_after"] = after
    if before["registers"]["sp"] != after["registers"]["sp"]:
        save()
        raise ValueError("Observed draw return belongs to a different stack frame")
    report["draw_comparison"] = {
        "global_count_equal": before["global_count_word"] == after["global_count_word"],
        "stack_pointer_equal": before["registers"]["sp"] == after["registers"]["sp"],
        "saved_frame_64_equal": before["stack_96_hex"][:128] == after["stack_96_hex"][:128],
        "backup_sample_equal": before["backup_hex"] == after["backup_hex"],
        "view_sample_equal": before["view_hex"] == after["view_hex"],
        "universal_preservation_or_scenery_handoff_proved": False,
    }
    save()
    source_stop(client, main, 0xE778, "depth_restore_count_load", report, save, width=6)
    source_stop(client, main, 0xE77E, "depth_restore_count_loaded", report, save, width=2)
    restore_regs = client.registers()
    restore_count = restore_regs["d7"] & 65535
    report["depth_restore"] = {"registers": restore_regs,
        "count_word": restore_count, "input_count_equal": restore_count == count}
    save()
    if (not 1 <= restore_count <= 200 or restore_regs["a0"] != 0xEB16
            or restore_regs["a1"] != 0xE816):
        raise ValueError("Natural restore exceeds its fixed positive-count/root capture contract")
    size = restore_count * 16
    backup = client.read_memory(0xEB16, size)
    report["depth_restore"].update(backup_hex=backup.hex(),
        backup_equals_first_call_sample=backup.hex() == before["backup_hex"][:size*2],
        first_backup_equals_input_view=before["backup_hex"][:count*32] == report["depth_order_entry"]["view_hex"])
    source_stop(client, main, 0xE780, "depth_restore_first_copy", report, save, width=2)
    report["depth_restore"]["dbf_initial_word"] = client.registers()["d7"] & 65535
    report["depth_restore"]["dbf_initial_matches_count"] = report["depth_restore"]["dbf_initial_word"] == restore_count - 1
    source_stop(client, main, 0xE78C, "depth_restore_complete", report, save, width=2)
    restored = client.read_memory(0xE816, size)
    report["depth_restore"].update(restored_view_hex=restored.hex(),
        restored_equals_backup=restored == backup,
        universal_preservation_or_scenery_handoff_proved=False)
    source_stop(client, main, 0x2C04C, "initial_title_draw_return", report, save)
    save()


def cli_boot(args, *, project_root: Path, binary_path: Path):
    validate_request(args)
    out = args.state_directory.resolve()
    target = project_root / "targets" / args.target
    if out.exists() or out.is_relative_to(target.resolve()):
        raise ValueError("Boot qualification requires a fresh state directory outside the source owner")
    media = {"game-disc": args.floppy0}
    preflight = preflight_inputs(CONTRACT, target_dir=target, project_root=project_root,
        rom_path=args.rom, media_paths=media, binary_path=binary_path)
    if not preflight["input_contract_satisfied"]:
        return {"status": "blocked", "preflight": preflight, "runtime_executed": False}
    owner = DiskSet.load(target, project_root=project_root)
    if owner.revision != preflight["revision"]:
        raise ValueError("Canonical owner changed after input verification")
    values, _, _ = owner.recover({key: str(path) for key, path in media.items()})
    for source in CONTRACT.sources:
        data = values[source.member]
        if len(data) != source.size or hashlib.sha256(data).hexdigest() != source.sha256:
            raise ValueError("Recovered boot source changed after preflight")
    out.mkdir(parents=True, exist_ok=False)
    report = {"kind": "foft_original_media_boot_qualification", "status": "incomplete",
        "revision": owner.revision, "preflight": preflight, "steps": [],
        "recipe": args.verify_original_boot,
        "recipe_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "mount_provenance": {"contract_role": "pinned_original_input",
            "actual_path": str(args.floppy0.resolve()),
            "sha256": preflight["files"]["media:game-disc"]["sha256"],
            "write_protected": True},
        "machine_profile": "a500ocs_512k", "runtime_executed": False,
        "live_handoff_verified": False, "scenario_prefix_admitted": False,
        "media_rebuild_verified": False, "all_placement_coverage": None,
        "guest_memory_writes": 0, "guest_register_writes": 0, "input_events": 0,
        "limits": ["Cold original IPF boot; only fixed recipe-defined observations and normal input",
                "No gameplay, callback, frame-order or rebuilt-media parity claim"]}

    def save():
        (out / "receipt.json").write_text(json.dumps(report, indent=2) + "\n")

    save()
    try:
        with CopperlineProcess(str(binary_path), rom=str(args.rom),
                               floppy=str(args.floppy0), machine_profile="a500ocs_512k") as process:
            report["runtime_executed"] = True
            for source in CONTRACT.sources:
                observation = wait_for_pc(process.client, source.load_address, 120)
                step = {"member_id": source.member, "observation": observation,
                    "runtime_address": source.load_address, "source_offset": 0,
                    "loaded_bytes_verified": False}
                report["steps"].append(step)
                save()
                if observation["status"] != "hit":
                    raise ValueError("Natural original-media entry not observed: " + source.member)
                loaded = process.client.read_memory(source.load_address, source.size)
                step.update(size=len(loaded), sha256=hashlib.sha256(loaded).hexdigest())
                if loaded != values[source.member]:
                    raise ValueError("Natural entry loaded bytes differ: " + source.member)
                step["loaded_bytes_verified"] = True
                save()
            report["live_handoff_verified"] = True
            if args.verify_original_boot == "foft-first-draw":
                first_draw(process.client, values["main"], report, save)
            report.update(status="verified_boot", live_handoff_verified=True)
    except Exception as exc:
        report.update(status="failed", error=str(exc))
    finally:
        report["inputs_after"] = {
            "rom": inspect_file(args.rom, CONTRACT.rom),
            "runtime": inspect_file(binary_path, CONTRACT.runtime),
            "media": inspect_file(args.floppy0, CONTRACT.media[0][1]),
        }
        if any(item["status"] != "verified" for item in report["inputs_after"].values()):
            report.update(status="failed", error="Pinned inputs changed during boot qualification",
                          live_handoff_verified=False)
        save()
    return report
