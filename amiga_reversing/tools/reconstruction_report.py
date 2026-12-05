"""Export a static F.O.F.T. report from a verified private snapshot bundle only."""

import argparse
import hashlib
import json
from pathlib import Path

from amiga_reversing.disasm.reconstruction_report import (
    POLICY,
    alias_inventory,
    comparable,
    history_evidence,
    member_report,
    write_report,
)


def read_bound(root, record):
    relative = Path(record["path"])
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError("snapshot path must remain within bundle")
    path = root / relative
    if any(p.is_symlink() for p in [path, *path.parents]):
        raise ValueError("snapshot path cannot traverse symlinks")
    data = path.read_bytes()
    if (
        len(data) != record["size"]
        or hashlib.sha256(data).hexdigest() != record["sha256"]
    ):
        raise ValueError("snapshot content identity differs")
    return json.loads(data)


def export_report(
    bundle_path,
    output,
    *,
    analysis_commit,
    receipt_url,
    preimage=None,
    previous=None,
    publication_date=None,
    export_repository=None,
):
    if publication_date is not None:
        from datetime import date

        if date.fromisoformat(publication_date).isoformat() != publication_date:
            raise ValueError("canonical ISO publication date required")
    bundle_path = Path(bundle_path)
    root = bundle_path.parent
    bundle = json.loads(bundle_path.read_text())
    if (
        bundle.get("schema") != "retained-reconstruction-evidence/v1"
        or bundle.get("accepted") is not True
    ):
        raise ValueError("verified retained evidence required")
    verification = read_bound(root, bundle["verification_result"])
    if (
        verification.get("kind") != "disk_set_build"
        or verification.get("verification", {}).get("exact") is not True
        or verification["revision"] != bundle["revision"]
        or not verification["coverage"]["complete"]
        or not verification["coverage"]["independent_redecode"]
        or not all(x["whole_file_exact"] for x in verification["media"].values())
        or verification["verification"] != bundle["verification"]
    ):
        raise ValueError("snapshot does not match independent media receipt")
    if (
        not all(c in "0123456789abcdef" for c in analysis_commit)
        or len(analysis_commit) != 40
    ):
        raise ValueError("exact analysis commit required")
    if bundle.get("target_id") != "amiga_raw_foft":
        raise ValueError("this report entry point is scoped to F.O.F.T.")
    decoded = {}
    for name, item in bundle["decoded"].items():
        data = {
            k: read_bound(root, item["files"][k])
            for k in ("analysis", "metadata", "package")
        }
        identity = {
            **item["identity"],
            "map_policy": POLICY,
            "backend_sha256": item["identity"]["analyzer"]["native_backend_sha256"],
        }
        if identity["source_version"] != bundle["revision"]:
            raise ValueError("member facts revision differs")
        member = next(m for m in bundle["members"] if m["id"] == name)
        if member["owner"] != name or member["sha256"] != identity["payload_sha256"]:
            raise ValueError("canonical member identity differs")
        decoded[name] = member_report(
            data["analysis"], data["metadata"], data["package"], identity
        )
    counts = {
        name: {k: v for k, v in r["metrics"].items()} for name, r in decoded.items()
    }
    before = dict(
        status="unavailable",
        reason="No full native snapshot retained at the immediately preceding publication; no analysis was rerun for reporting.",
    )
    if preimage:
        p = Path(preimage)
        identity = json.loads((p / "identity.json").read_text())
        profile = json.loads((p / "resident-profile.json").read_text())
        before.update(
            identity=identity,
            accepted_instructions=profile["facts_v2"]["accepted_instructions"],
        )
        before["identity"].pop("files", None)
    summary = dict(
        schema="reconstruction-publication-map/v1",
        analysis_commit=analysis_commit,
        publication_date=publication_date,
        revision=bundle["revision"],
        decoded=decoded,
        members=bundle["members"],
        assets=bundle["assets"],
        placements=bundle["placements"],
        media=bundle["media"],
        unique_owner_bytes=alias_inventory(bundle["members"]),
        verification_receipt=bundle["verification"]["receipt_id"],
        source_package_sha256=bundle["source_package_sha256"],
        analysis_receipt_url=receipt_url,
        comparison=dict(
            before=before, after=counts, paired_native_counts_available=False
        ),
        history_note="First exact native map point retained by this export workflow. The earlier project tally is historical; an immediately preceding native preimage is unavailable, so there is no fabricated trend. Future comparisons require equal payload, analyzer, metric and map-policy identities.",
    )
    point = dict(
        revision=bundle["revision"],
        analysis_commit=analysis_commit,
        publication_date=publication_date,
        identity=decoded["main"]["identity"],
        metrics={k: v["value"] for k, v in decoded["main"]["metrics"].items()},
        evidence=history_evidence(decoded["main"]),
    )
    history = []
    if previous:
        old = json.loads(Path(previous).read_text())
        if old.get("schema") != "reconstruction-publication-map/v1":
            raise ValueError("unknown previous report schema")
        history = old.get("history", [])
        if (
            not history
            or not preimage
            or old["revision"] != before["identity"]["revision"]
        ):
            raise ValueError("previous report is not the pinned pre-edit revision")
        # Only the exact preceding report supplies this point's omitted summary.
        # Never spread an aggregate across older, unrecorded publications.
        previous_evidence = history_evidence(old["decoded"]["main"])
        if history[-1].get("evidence", previous_evidence) != previous_evidence:
            raise ValueError("previous history evidence differs from its report")
        history[-1]["evidence"] = previous_evidence
        point["comparison"] = comparable(history[-1]["identity"], point["identity"])
        summary["comparison"] = dict(
            before=old["decoded"]["main"]["metrics"],
            after=decoded["main"]["metrics"],
            paired_native_counts_available=point["comparison"]["comparable"],
            identity_check=point["comparison"],
        )
        summary["history_note"] = (
            "History links only comparable payload/analyzer/metric identities; breaks are retained explicitly."
        )
    summary["history"] = [*history, point]
    if export_repository is not None:
        bind_export_history(summary, export_repository)
    write_report(output, summary)
    return summary


def bind_export_history(summary, repository):
    """Join retained report identities to their first committed public exports.

    Read Git objects only: no analysis, render, build or working-tree report.
    The current uncommitted publication cannot acquire its own commit identity.
    """
    from datetime import datetime, timezone
    import subprocess

    def git(*args):
        return subprocess.check_output(
            ["git", "--no-replace-objects", "-C", str(repository), *args], text=True
        )

    path = "foft-sps0613/reports/summary.json"
    recorded = []
    for commit in git(
        "log", "--reverse", "--format=%H", "HEAD", "--", path
    ).splitlines():
        old = json.loads(git("show", f"{commit}:{path}"))
        if old.get("schema") != "reconstruction-publication-map/v1":
            continue
        identity = old.get("decoded", {}).get("main", {}).get("identity", {})
        if old.get("revision") != identity.get("source_version") or not isinstance(
            identity.get("payload_sha256"), str
        ):
            continue
        stamp = datetime.fromisoformat(
            git("show", "-s", "--format=%cI", commit).strip()
        )
        if stamp.tzinfo is None:
            raise ValueError("export commit requires an explicit time zone")
        recorded.append(
            (
                old,
                commit,
                stamp.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
            )
        )
    for point in summary["history"]:
        match = next(
            (
                (old, commit, stamp)
                for old, commit, stamp in recorded
                if old["revision"] == point["revision"]
                and old["decoded"]["main"]["identity"] == point["identity"]
            ),
            None,
        )
        point["export_commit"] = match[1] if match else None
        point["export_commit_time_utc"] = match[2] if match else None
        point["export_source_package_sha256"] = (
            match[0]["source_package_sha256"] if match else None
        )
        point["export_partition"] = None
        if match:
            member = match[0]["decoded"]["main"]
            totals = member.get("totals", {})
            keys = ("unclassified", "recognized", "structure", "assets")
            size = member.get("size")
            if type(size) is int and size > 0 and all(k in totals for k in keys):
                if (
                    any(type(totals[k]) is not int or totals[k] < 0 for k in keys)
                    or sum(totals[k] for k in keys) != size
                ):
                    raise ValueError(
                        "committed export partition must conserve its owner"
                    )
                point["export_partition"] = {
                    "owner_bytes": size,
                    **{k: totals[k] for k in keys},
                }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--bundle", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--analysis-commit", required=True)
    p.add_argument("--receipt-url", required=True)
    p.add_argument("--preimage", type=Path)
    p.add_argument("--previous", type=Path)
    p.add_argument(
        "--export-repository",
        type=Path,
        help="Read prior committed FoFT report identities and UTC export times",
    )
    p.add_argument(
        "--publication-date", help="Recorded ISO date; omitted dates stay unavailable"
    )
    a = p.parse_args()
    result = export_report(
        a.bundle,
        a.output,
        analysis_commit=a.analysis_commit,
        receipt_url=a.receipt_url,
        preimage=a.preimage,
        previous=a.previous,
        publication_date=a.publication_date,
        export_repository=a.export_repository,
    )
    print(
        json.dumps(
            dict(
                revision=result["revision"],
                members=list(result["decoded"]),
                unique_owner_bytes=result["unique_owner_bytes"],
            )
        )
    )


if __name__ == "__main__":
    main()
