"""Operate the shared restoration service from a shell."""

from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path

from amiga_reversing.disasm.restoration_client import (
    RestorationClient,
    RestorationClientError,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", default="http://127.0.0.1:8123")
    parser.add_argument("--timeout", type=float, help="Positive HTTP wait seconds; does not change verification limits")
    parser.add_argument("--target")
    parser.add_argument("--stdio", action="store_true", help="Keep this CLI process open using the existing MCP stdio protocol")
    parser.add_argument(
        "operation", nargs="?",
        choices=(
            "state",
            "draft_create",
            "draft_query",
            "draft_project",
            "draft_verify",
            "draft_promote",
            "build",
            "export",
            "query",
            "inspect",
            "plan_local_scopes",
            "interpret",
            "interpret_batch",
            "verify",
            "verify_member",
            "regenerate",
            "probe",
            "behaviour",
            "review",
            "review_batch",
            "history",
            "rollback",
            "allocation_plan",
            "memory_plan",
            "memory_build",
        ),
    )
    parser.add_argument(
        "--request", type=Path, help="JSON operation parameters (use - for stdin)"
    )
    parser.add_argument("--assembler-profile", choices=("vasm", "devpac"))
    parser.add_argument("--layout-id", help="Canonical fixed layout; export does not imply runtime qualification")
    parser.add_argument("--binary-assets", action="store_true", default=None)
    parser.add_argument("--structure-macros", action="store_true", default=None)
    parser.add_argument("--minimum-asset-size", type=int)
    parser.add_argument("--expected-revision")
    parser.add_argument(
        "--kind",
        choices=(
            "symbols",
            "members",
            "summary",
            "references",
            "fields",
            "field_gaps",
            "instructions",
            "expressions",
            "base_candidates",
            "edges",
            "functions",
            "gaps",
            "typed_pointers",
            "memory_regions",
            "memory_layouts",
        ),
    )
    parser.add_argument("--query")
    parser.add_argument(
        "--relation",
        choices=(
            "callers",
            "callees",
            "ranges",
            "owned_blocks",
            "unresolved_transfers",
            "entry_evidence",
            "name_evidence",
        ),
    )
    parser.add_argument("--symbol")
    parser.add_argument("--section-index", type=int)
    parser.add_argument("--row-kind", choices=("instruction", "label", "data"))
    parser.add_argument("--source-offset", type=lambda x: int(x, 0))
    parser.add_argument("--end-offset", type=lambda x: int(x, 0))
    parser.add_argument("--struct-name")
    parser.add_argument("--exceptions-only", action="store_true", default=None)
    parser.add_argument("--field-offset", type=lambda x: int(x, 0))
    parser.add_argument("--direction", choices=("incoming", "outgoing", "both"))
    parser.add_argument("--limit", type=int)
    parser.add_argument("--cursor")
    parser.add_argument("--member-id")
    args = parser.parse_args(argv)
    try:
        if args.timeout is not None and (not math.isfinite(args.timeout) or args.timeout <= 0):
            raise ValueError("timeout must be positive and finite")
        client_options = {"timeout": args.timeout} if args.timeout is not None else {}
        if args.stdio:
            if any(value is not None for name,value in vars(args).items() if name not in {'server','timeout','stdio'}):
                raise ValueError('stdio uses existing MCP operation parameters; do not mix one-shot arguments')
            try:
                from amiga_reversing.tools.restoration_mcp import create_server
                adapter = create_server(RestorationClient(args.server, **client_options))
            except ImportError as exc:
                raise ValueError('stdio mode requires the optional mcp dependency') from exc
            adapter.run(transport='stdio')
            return 0
        if args.target is None or args.operation is None:
            raise ValueError('one-shot invocation requires --target and operation')
        parameters = {}
        if args.request:
            parameters = json.loads(
                sys.stdin.read()
                if str(args.request) == "-"
                else args.request.read_text(encoding="utf-8")
            )
            if not isinstance(parameters, dict) or "operation" in parameters:
                raise ValueError(
                    "Request must be an object of parameters without operation"
                )
        for name in (
            "assembler_profile",
            "layout_id",
            "binary_assets",
            "structure_macros",
            "minimum_asset_size",
            "expected_revision",
            "kind",
            "relation",
            "query",
            "symbol",
            "section_index",
            "source_offset",
            "row_kind",
            "end_offset",
            "struct_name",
            "exceptions_only",
            "field_offset",
            "direction",
            "limit",
            "cursor",
            "member_id",
        ):
            value = getattr(args, name)
            if value is not None:
                parameters[name] = value
        result = RestorationClient(args.server, **client_options).call(
            args.target, args.operation, **parameters
        )
    except RestorationClientError as exc:
        print(json.dumps(exc.payload, ensure_ascii=False), file=sys.stderr)
        return 1
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, ensure_ascii=False, indent=2))
    if args.operation == 'behaviour' and result.get('status') != 'pass':
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
