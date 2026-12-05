"""Opt-in filtered index over verified retained facts and an immutable public listing."""

import argparse
import hashlib
import json
import subprocess
from pathlib import Path

from amiga_reversing.disasm.reconstruction_index import (
    build_index,
    normalized_export,
    source_windows,
)
from amiga_reversing.tools.reconstruction_report import read_bound


def digest(data):
    return hashlib.sha256(data).hexdigest()


def git_file(root, commit, path):
    if len(commit) != 40 or any(c not in "0123456789abcdef" for c in commit):
        raise ValueError("exact published listing commit required")
    if Path(path).is_absolute() or ".." in Path(path).parts:
        raise ValueError("listing path escapes repository")
    return subprocess.check_output(
        ["git", "-C", str(root), "show", commit + ":" + path]
    )


def export_index(
    bundle_path, canonical_root, listing_root, listing_commit, curation_path, output
):
    bundle_path, canonical_root, listing_root = map(
        Path, (bundle_path, canonical_root, listing_root)
    )
    bundle = json.loads(bundle_path.read_bytes())
    if bundle.get("target_id") != "amiga_raw_foft":
        raise ValueError("this publication index is scoped to F.O.F.T.")
    if (
        bundle.get("schema") != "retained-reconstruction-evidence/v1"
        or bundle.get("accepted") is not True
    ):
        raise ValueError("verified retained evidence required")
    verification = read_bound(bundle_path.parent, bundle["verification_result"])
    if (
        verification.get("kind") != "disk_set_build"
        or not verification["verification"]["exact"]
        or verification["revision"] != bundle["revision"]
        or not verification["coverage"]["complete"]
        or not verification["coverage"]["independent_redecode"]
        or not all(m["whole_file_exact"] for m in verification["media"].values())
        or verification["verification"] != bundle["verification"]
    ):
        raise ValueError("full media receipt does not bind the retained facts")
    summary_raw = git_file(
        listing_root, listing_commit, "foft-sps0613/reports/summary.json"
    )
    summary = json.loads(summary_raw)
    if (
        summary["revision"] != bundle["revision"]
        or summary["members"] != bundle["members"]
        or summary["source_package_sha256"] != bundle["source_package_sha256"]
        or summary["verification_receipt"] != bundle["verification"]["receipt_id"]
    ):
        raise ValueError("published report and retained revision differ")
    canonical_package = json.loads(
        (canonical_root / "source-package-manifest.json").read_bytes()
    )
    if canonical_package["sha256"] != bundle["source_package_sha256"]:
        raise ValueError("canonical source package differs")
    exports = json.loads(git_file(listing_root, listing_commit, "exports.json"))
    manifest = {r["path"]: r for r in exports["files"]}
    facts, listings, listing_texts = {}, {}, {}
    for owner, record in bundle["decoded"].items():
        data = {
            k: read_bound(bundle_path.parent, record["files"][k])
            for k in ("analysis", "metadata", "package")
        }
        if record["identity"]["source_version"] != bundle["revision"] or record[
            "identity"
        ] != {k: summary["decoded"][owner]["identity"][k] for k in record["identity"]}:
            raise ValueError(
                "decoded member identity differs from the published report"
            )
        sources = [
            r for r in data["package"]["manifest"]["files"] if r["kind"] == "source"
        ]
        if len(sources) != 1:
            raise ValueError("one canonical member source required")
        source = sources[0]
        path = canonical_root / source["path"]
        if path.is_symlink() or not path.resolve().is_relative_to(
            canonical_root.resolve()
        ):
            raise ValueError("canonical source escapes its package")
        raw = path.read_bytes()
        if len(raw) != source["size"] or digest(raw) != source["sha256"]:
            raise ValueError("stale canonical source bytes")
        relative = f"foft-sps0613/{owner}/{source['path']}"
        published = git_file(listing_root, listing_commit, relative)
        if (
            relative not in manifest
            or digest(published) != manifest[relative]["sha256"]
        ):
            raise ValueError("published listing manifest differs")
        if published != raw and published != normalized_export(raw):
            raise ValueError(
                "listing is not the verified source or its SDK-only export"
            )
        base = f"https://github.com/rmtew/amiga-reversing-targets/blob/{listing_commit}/{relative}"
        listings[owner] = {
            "file": relative,
            "commit": listing_commit,
            "sha256": digest(published),
            "canonical_sha256": source["sha256"],
            "bytes": len(published),
            "lines": len(published.splitlines()),
            "github_url": base,
            "raw_url": base.replace(
                "github.com/", "raw.githubusercontent.com/"
            ).replace("/blob/", "/"),
            "github_preview": "unavailable_for_large_main"
            if owner == "main"
            else "not_claimed",
        }
        listing_texts[owner] = published
        facts[owner] = (data["analysis"], data["metadata"], data["package"])
    curation_raw = Path(curation_path).read_bytes()
    result = build_index(
        summary, facts, json.loads(curation_raw), listings, listing_texts
    )
    result.update(
        source_package_sha256=bundle["source_package_sha256"],
        report_sha256=digest(summary_raw),
        curation_sha256=digest(curation_raw),
    )
    Path(output).parent.mkdir(parents=True, exist_ok=True)
    windows = source_windows(result, listing_texts)
    for relative, data in windows.items():
        path = Path(output).parent / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    result["source_window_count"] = len(windows)
    Path(output).write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("bundle", "canonical-root", "listing-root", "curation", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--listing-commit", required=True)
    args = parser.parse_args()
    result = export_index(
        args.bundle,
        args.canonical_root,
        args.listing_root,
        args.listing_commit,
        args.curation,
        args.output,
    )
    print(
        json.dumps(
            {
                "revision": result["revision"],
                "entries": len(result["entries"]),
                "groups": len(result["groups"]),
                "assigned_unique_bytes": result["assigned_unique_bytes"],
            }
        )
    )


if __name__ == "__main__":
    main()
