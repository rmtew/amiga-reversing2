"""Run the canonical independent media verifier and retain its existing native facts.

No server, renderer or analyzer is implemented here. The observer serializes the
artifact already constructed by DiskSet regeneration; evidence stays private.
"""

from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import time

from amiga_reversing.disasm.behaviour_validation import LoadedSource
from amiga_reversing.disasm.binary_source import read_binary_source_bytes
from amiga_reversing.disasm.c_backend import (
    native_backend_identity,
    observe_listing_artifacts,
)
from amiga_reversing.disasm.disk_set import DiskSet, execute_owner, file_at
from amiga_reversing.disasm.project_paths import PROJECT_ROOT


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write_bound(root, relative, data):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return dict(path=relative, size=len(data), sha256=sha(data))


def capture_verification(target, body, snapshots, *, project_root=PROJECT_ROOT):
    if body.get("operation", "verify") != "verify" or body.get("input_mode") != "media":
        raise ValueError(
            "snapshot retention requires the original full-media verify path"
        )
    if not body.get("media_paths") or not body.get("member_id"):
        raise ValueError("scoped media verification and original media are required")
    owner = DiskSet.load(Path(target), project_root=project_root)
    if body.get("expected_revision") != owner.revision:
        raise ValueError("stale snapshot parent revision")
    output = owner._private_build_output(snapshots)
    backend = native_backend_identity(project_root)["sha256"]
    captured = {}
    expected = {}
    for member, desc in owner.members.items():
        if desc.get("analysis") is not None:
            path = owner.root / desc["analysis"]["metadata"]["path"]
            expected[member] = (desc["sha256"], sha(path.read_bytes()))
    package = owner.package["manifest"]

    def observe(artifact, source, metadata_path, root):
        source_hash = sha(read_binary_source_bytes(source))
        raw_metadata = Path(metadata_path).read_bytes()
        matches = [
            m
            for m, identity in expected.items()
            if identity == (source_hash, sha(raw_metadata))
        ]
        if len(matches) != 1 or matches[0] in captured:
            raise ValueError(
                "native snapshot does not uniquely match a canonical member"
            )
        member = matches[0]
        started = time.perf_counter()
        analysis, profile = artifact.analysis_payload()
        if analysis["sections"][0]["section_size"] != owner.members[member]["size"]:
            raise ValueError("native snapshot extent differs from member")
        scoped_package = {
            "manifest": {
                "target_identity_sha256": source_hash,
                "files": [r for r in package["files"] if member in r["members"]],
            }
        }
        prefix = member + "/"
        files = {
            "analysis": write_bound(
                output,
                prefix + "analysis.json",
                json.dumps(analysis, sort_keys=True).encode(),
            ),
            "metadata": write_bound(output, prefix + "metadata.json", raw_metadata),
            "package": write_bound(
                output,
                prefix + "package.json",
                json.dumps(scoped_package, sort_keys=True).encode(),
            ),
            "profile": write_bound(
                output,
                prefix + "profile.json",
                json.dumps(profile, sort_keys=True).encode(),
            ),
        }
        captured[member] = dict(
            serialization_seconds=time.perf_counter() - started,
            files=files,
            identity=dict(
                target=owner.manifest["id"] + "/" + member,
                payload_sha256=source_hash,
                source_version=owner.revision,
                analysis_implementation_sha256=sha(
                    (
                        Path(project_root)
                        / "recipes/launch-targets/framework-source-manifest.json"
                    ).read_bytes()
                ),
                analysis_sha256=files["analysis"]["sha256"],
                metadata_sha256=files["metadata"]["sha256"],
                package_manifest_sha256=files["package"]["sha256"],
                analyzer=dict(
                    native_backend_sha256=backend,
                    source_revision=subprocess.check_output(
                        ["git", "rev-parse", "HEAD"], cwd=project_root, text=True
                    ).strip(),
                ),
                scorecard_implementation_sha256=sha(
                    (
                        Path(project_root)
                        / "amiga_reversing/disasm/progress_scorecard.py"
                    ).read_bytes()
                ),
                inventory_implementation_sha256=sha(
                    (
                        Path(project_root)
                        / "amiga_reversing/disasm/source_inventory.py"
                    ).read_bytes()
                ),
            ),
        )

    status = dict(
        schema="retained-reconstruction-evidence/v1",
        target_id=owner.manifest["id"],
        accepted=False,
        revision=owner.revision,
    )
    (output / "status.json").write_text(json.dumps(status, indent=2))
    with observe_listing_artifacts(observe):
        result = execute_owner(
            owner.root, {**body, "operation": "verify"}, project_root=project_root
        )
    if (
        result.get("kind") != "disk_set_build"
        or result.get("verification", {}).get("exact") is not True
        or DiskSet.load(owner.root, project_root=project_root).revision
        != owner.revision
        or set(captured) != set(expected)
        or not result["coverage"]["complete"]
        or not result["coverage"]["independent_redecode"]
        or not all(x["whole_file_exact"] for x in result["media"].values())
        or not all(
            result["regeneration"][member]["whole_source_package_exact"] for member in expected
        )
        or not all(
            result["members"][m]["native_exact"] and result["members"][m]["vasm_exact"]
            for m in expected
        )
    ):
        raise ValueError(
            "retained evidence lacks matching complete independent verification"
        )
    members = []
    for member, desc in owner.members.items():
        canonical, offset = owner.owner(member)
        members.append(
            dict(
                id=member,
                owner=canonical,
                owner_offset=offset,
                size=desc["size"],
                sha256=desc["sha256"],
            )
        )
    assets = [
        {
            k: r[k]
            for k in (
                "path",
                "size",
                "sha256",
                "source_offset",
                "source_section_index",
                "members",
                "classification",
            )
            if k in r
        }
        for r in package["files"]
        if r["kind"] == "asset"
    ]
    placements = [
        {
            k: r[k]
            for k in (
                "media",
                "member",
                "assembly_owner",
                "source_offset_bias",
                "size",
                "file",
            )
            if k in r
        }
        | {"physical_span_count": len(r.get("spans", []))}
        for r in result["coverage"]["direct_placements"]
    ]
    bundle = {
        **status,
        "accepted": True,
        "decoded": captured,
        "members": members,
        "assets": assets,
        "placements": placements,
        "media": [
            dict(
                id=name,
                size=Path(body["media_paths"][name]).stat().st_size,
                sha256=row["sha256"],
            )
            for name, row in result["media"].items()
        ],
        "verification": result["verification"],
        "source_package_sha256": owner.package["sha256"],
        "verification_result": write_bound(
            output, "verification.json", json.dumps(result, sort_keys=True).encode()
        ),
    }
    (output / "bundle.json").write_text(
        json.dumps(bundle, sort_keys=True, indent=2) + "\n"
    )
    (output / "status.json").write_text(
        json.dumps({**status, "accepted": True}, indent=2) + "\n"
    )
    return result, output / "bundle.json"


def _owner_snapshot_pin(owner):
    """Pin content and interpretation inputs; directory spelling is not identity."""
    from amiga_reversing.disasm.c_backend import _projection_environment_identity
    from amiga_reversing.disasm.reproduction import source_renderer_tool_stamps
    from amiga_reversing.disasm.source_package import validate_source_package
    from amiga_reversing.disasm import disk_set_drafts
    files = validate_source_package(owner.package)
    references = [m["recipe"] for m in owner.manifest["media"]]
    for member in owner.members.values():
        analysis = member.get("analysis")
        if analysis:
            references += [analysis["metadata"], *analysis["state_files"],
                           *analysis.get("state", {}).values()]
    state = {}
    for ref in references:
        path = file_at(owner.root, ref["path"])
        actual = sha(path.read_bytes()) if path.exists() else None
        if ref.get("sha256") is not None and actual != ref["sha256"]:
            raise ValueError("owner snapshot has stale referenced source/facts")
        state[ref["path"]] = actual
    return dict(revision=owner.revision, source_package_sha256=owner.package["sha256"],
                package_files={name: sha(data) for name, data in files.items()}, state_files=state,
                backend=native_backend_identity(owner.project_root)["sha256"],
                environment=_projection_environment_identity(),
                renderer=source_renderer_tool_stamps(owner.project_root),
                implementation=_PINNED_LOADED_SOURCE.require_current(),
                clone_implementation=disk_set_drafts.LOADED_SOURCE.require_current(),
                dependencies={item.path.name:item.require_current() for item in disk_set_drafts.DEPENDENCIES},
                framework_commit=subprocess.check_output(
                    ["git", "rev-parse", "HEAD"], cwd=owner.project_root, text=True).strip())


_PINNED_LOADED_SOURCE = LoadedSource(__file__)


def capture_pinned_verification(target, body, snapshots, *, project_root=PROJECT_ROOT):
    """Verify an exact accepted owner copy without holding its live lock.

    This is not draft promotion. The manifest/package subject is unchanged;
    canonical media verification locks only its private copy. A final live pin
    check is mandatory. No receipt is installed into the stock owner's store.
    """
    import copy
    from amiga_reversing.disasm.disk_set_drafts import _clone
    from amiga_reversing.disasm.target_history import target_lock
    if (body.get("operation", "verify") != "verify" or body.get("input_mode") != "media"
            or not body.get("media_paths") or not body.get("member_id")):
        raise ValueError("pinned owner verification requires scoped original full-media verify")
    target = Path(target)
    with target_lock(target):
        locked_at = time.perf_counter()
        owner = DiskSet.load(target, project_root=project_root)
        if (body.get("expected_revision") != owner.revision
                or body.get("expected_source_package_sha256") != owner.package["sha256"]
                or body["member_id"] not in owner.members):
            raise ValueError("stale pinned owner revision/package/member")
        pin = _owner_snapshot_pin(owner)
        workspace = owner._private_build_output(
            Path(snapshots).with_name(Path(snapshots).name + "-owner"))
        frozen_root = workspace / owner.manifest["id"]
        _clone(owner, frozen_root)
        frozen = DiskSet.load(frozen_root, project_root=project_root)
        if _owner_snapshot_pin(frozen) != pin:
            raise ValueError("owner copy does not reproduce pinned subject")
        (workspace / "pin.json").write_text(json.dumps(pin, sort_keys=True, indent=2)+"\n")
        initial_lock_seconds = time.perf_counter() - locked_at
    request = copy.deepcopy(body)
    request.pop("expected_source_package_sha256")
    result, bundle_path = capture_verification(frozen_root, request, snapshots,
                                               project_root=project_root)
    bundle = json.loads(bundle_path.read_text())
    try:
        if (result["revision"] != pin["revision"]
                or result["verification"]["subject_revision"] != pin["revision"]
                or result["verification"]["source_package_sha256"] != pin["source_package_sha256"]
                or _owner_snapshot_pin(DiskSet.load(frozen_root, project_root=project_root)) != pin):
            raise ValueError("verified copy no longer matches pinned subject")
        with target_lock(target):
            checked_at = time.perf_counter()
            if _owner_snapshot_pin(DiskSet.load(target, project_root=project_root)) != pin:
                raise ValueError("stale live owner/source/backend/commit after pinned verification")
            binding = dict(scope="exact_current_owner_snapshot", current_subject_checked=True,
                           revision=pin["revision"], source_package_sha256=pin["source_package_sha256"],
                           pin_sha256=sha(json.dumps(pin, sort_keys=True).encode()),
                           initial_stock_lock_seconds=initial_lock_seconds,
                           final_stock_lock_seconds=time.perf_counter()-checked_at,
                           stock_receipt_installed=False, draft_promotion=False)
            result["pinned_owner_verification"] = binding
            bundle["pinned_owner_verification"] = binding
            record = bundle_path.parent / bundle["verification_result"]["path"]
            # verification_result paths are relative to the snapshot directory.
            record.write_text(json.dumps(result, sort_keys=True))
            bundle["verification_result"]["size"] = record.stat().st_size
            bundle["verification_result"]["sha256"] = sha(record.read_bytes())
            bundle_path.write_text(json.dumps(bundle, sort_keys=True, indent=2)+"\n")
    except Exception as exc:
        bundle["accepted"] = False
        bundle["pinned_owner_failure"] = str(exc)
        bundle_path.write_text(json.dumps(bundle, sort_keys=True, indent=2)+"\n")
        status = bundle_path.parent / "status.json"
        status.write_text(json.dumps(dict(accepted=False, revision=pin["revision"],
            snapshot_verification_complete=True, current_subject_accepted=False, error=str(exc)),indent=2)+"\n")
        raise
    return result, bundle_path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--request", type=Path, required=True)
    parser.add_argument("--snapshots", type=Path, required=True)
    parser.add_argument("--result", type=Path, required=True)
    parser.add_argument("--pinned-owner", action="store_true",
                        help="Verify an exact accepted owner copy; recheck the live subject afterward")
    args = parser.parse_args()
    target = (PROJECT_ROOT / "targets" / args.target).resolve()
    if target.parent != (PROJECT_ROOT / "targets").resolve():
        parser.error("target must name a canonical target directory")
    capture = capture_pinned_verification if args.pinned_owner else capture_verification
    result, bundle = capture(target, json.loads(args.request.read_text()), args.snapshots)
    args.result.write_text(json.dumps(result, indent=2) + "\n")
    print(
        json.dumps(
            dict(
                revision=result["revision"],
                snapshot_bundle=str(bundle),
                verification="complete_independent_media",
            )
        )
    )


if __name__ == "__main__":
    main()
