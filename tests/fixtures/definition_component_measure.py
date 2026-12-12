"""Optional private-input benchmark for the review component revision store.

No media or generated source is included. Output is private current definitions
plus timing receipts. Run from the repository with PYTHONPATH=.; a new output
root is required. Complete export remains the existing source-definition CLI.
"""

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

from amiga_reversing.tools import definition_checkpoint as dc
from amiga_reversing.tools.definition_revisions import RevisionStore


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkpoint", type=Path, required=True)
    parser.add_argument("--original", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--comment-offset", type=lambda s: int(s, 0), required=True)
    parser.add_argument("--query-offset", type=lambda s: int(s, 0), required=True)
    args = parser.parse_args()
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    started = time.perf_counter()
    document = json.loads(args.checkpoint.read_bytes())
    loaded = time.perf_counter()
    store = RevisionStore(args.output / "state")
    current = store.import_current(document, args.original, expected_parent=None)
    imported = time.perf_counter()
    initial = current.revision
    old = next(
        r["comment"]
        for r in document["policy"]["entry_comments"]
        if r["addr"] == args.comment_offset
    )
    receipt = {
        "schema": "review-component-measurement-v1",
        "input": document["input"],
        "backend_sha256": document["backend_sha256"],
        "initial_revision": initial,
        "parse_seconds": loaded - started,
        "migration_seconds": imported - loaded,
        "runs": [],
        "disk_verified": False,
    }
    for number, text in enumerate((old + " review", old + " test", old)):
        started = time.perf_counter()
        current = current.replace_comment(
            offset=args.comment_offset, text=text, expected_revision=current.revision
        )
        committed = time.perf_counter()
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "amiga_reversing.tools.source_definition_records",
                "inspect",
                "--component-state",
                "--revision-store",
                str(store.root),
                "--revision",
                current.revision,
                "--original",
                str(args.original),
                "--offset",
                str(args.query_offset),
                "--output",
                str(args.output / f"lookup-{number}"),
            ],
            cwd=dc.ROOT,
            check=True,
            capture_output=True,
            text=True,
        )
        receipt["runs"].append(
            {
                "commit_seconds": committed - started,
                "fresh_process_seconds": time.perf_counter() - committed,
                "lookup": json.loads(result.stdout),
                **current.commit_profile,
            }
        )
    assert current.revision == initial
    assert current.document() == document
    receipt["inverse_revision_and_materialized_definitions_exact"] = True
    (args.output / "measurement.json").write_bytes(dc.canonical(receipt))
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()
