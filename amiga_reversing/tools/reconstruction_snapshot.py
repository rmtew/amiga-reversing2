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

from amiga_reversing.disasm.binary_source import read_binary_source_bytes
from amiga_reversing.disasm.c_backend import (
    native_backend_identity,
    observe_listing_artifacts,
)
from amiga_reversing.disasm.disk_set import DiskSet, execute_owner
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
            x["whole_source_package_exact"] for x in result["regeneration"].values()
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--request", type=Path, required=True)
    parser.add_argument("--snapshots", type=Path, required=True)
    parser.add_argument("--result", type=Path, required=True)
    args = parser.parse_args()
    target = (PROJECT_ROOT / "targets" / args.target).resolve()
    if target.parent != (PROJECT_ROOT / "targets").resolve():
        parser.error("target must name a canonical target directory")
    result, bundle = capture_verification(
        target, json.loads(args.request.read_text()), args.snapshots
    )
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
