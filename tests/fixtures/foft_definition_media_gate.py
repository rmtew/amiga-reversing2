"""Private FoFT acceptance gate using existing packaging, assemblers and disk codec.

Not an authoring/promotion route: legacy owner supplies disk recipe and unchanged
Boot/Music5 sources. Only freshly checkpoint-generated Main output is substituted.
No regeneration/journal receipt is installed; this proves original bytes separately.
"""

import argparse
import json
import time
from pathlib import Path

from amiga_reversing.disasm.disk_set import DiskSet, compose_source_package
from amiga_reversing.disasm.disk_set_drafts import _clone
from amiga_reversing.disasm.disk_set_state import _member_packages
from amiga_reversing.disasm.source_package import (
    build_source_package,
    collect_package_includes,
)
from amiga_reversing.disasm.source_package_publish import publish_source_package
from amiga_reversing.tools.definition_checkpoint import ROOT, canonical, sha


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ["owner", "export", "checkpoint", "sdk", "ipf", "output"]:
        p.add_argument("--" + arg, type=Path, required=True)
    a = p.parse_args()
    image = a.ipf.read_bytes()
    if (
        len(image) != 995846
        or sha(image)
        != "da33fc1e068d73078094fc4cb6f72ab69a9c2f30f4094b8321033aedb6237b93"
    ):
        raise ValueError("wrong original FoFT media")
    exported = json.loads((a.export / "package.json").read_bytes())
    export_receipt = json.loads((a.export / "receipt.json").read_bytes())
    if (
        export_receipt["operation"] != "export"
        or export_receipt["disk_verified"] is not False
    ):
        raise ValueError("requires checkpoint export, not an inherited disk receipt")
    checkpoint = json.loads(a.checkpoint.read_bytes())
    if checkpoint["revision"] != export_receipt["revision"]:
        raise ValueError("checkpoint/export revision mismatch")
    owner = DiskSet.load(a.owner, project_root=ROOT)
    packages = _member_packages(owner, None, None)  # unchanged owners only; no analysis
    packages["main"] = build_source_package(
        {
            "filename": "main.s",
            "target": "main",
            "assembler_profile": "vasm",
            "source_text": exported["source_text"],
            "metadata_hash": checkpoint["admission_policy_sha256"],
            "target_identity_sha256": owner.members["main"]["sha256"],
        },
        exported["assets"],
        256,
        includes=collect_package_includes(exported["source_text"], a.sdk),
    )
    old_assets = {
        x["path"]: (x["size"], x["sha256"], x["source_offset"])
        for x in owner.package["manifest"]["files"]
        if x["kind"] == "asset"
    }
    combined = compose_source_package(owner.manifest, packages)
    new_assets = {
        x["path"]: (x["size"], x["sha256"], x["source_offset"])
        for x in combined["manifest"]["files"]
        if x["kind"] == "asset"
    }
    if old_assets != new_assets or len(new_assets) != 37:
        raise ValueError("original asset inventory changed")
    a.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    root = a.output / owner.manifest["id"]
    _clone(owner, root)
    publish_source_package(combined, root)
    manifest = dict(owner.manifest, package_sha256=combined["sha256"])
    (root / "manifest.json").write_bytes(canonical(manifest))
    candidate = DiskSet.load(root, project_root=ROOT)
    started = time.perf_counter()
    result = candidate.build(
        a.output / "disk",
        {"game-disc": str(a.ipf)},
        vasm=ROOT / "tools/vasmm68k_mot.exe",
    )
    seconds = time.perf_counter() - started
    result.update(
        experimental_definition_revision=export_receipt["revision"],
        checkpoint_source_package_json_sha256=sha(
            (a.export / "package.json").read_bytes()
        ),
        unchanged_asset_count=37,
        byte_gate_seconds=seconds,
        definition_analysis_proof="separate",
        canonical_regeneration_verifier=False,
        stock_receipt_installed=False,
    )
    (a.output / "result.json").write_bytes(canonical(result) + b"\n")
    print(
        json.dumps(
            {
                "seconds": seconds,
                "assets": 37,
                "source_package_sha256": combined["sha256"],
                "coverage": result["coverage"],
            },
            sort_keys=True,
        ),
        flush=True,
    )


if __name__ == "__main__":
    main()
