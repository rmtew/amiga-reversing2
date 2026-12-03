"""Bounded fresh sessions borrowing the existing invocation-owned native artifact.

No daemon, serialized native cache, arbitrary RPC or new game admission path.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import time
from pathlib import Path

from . import runtime_analysis


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def fingerprint(args):
    from amiga_reversing.disasm.c_backend import native_backend_identity
    from amiga_reversing.disasm.disk_set import DiskSet

    from . import copperline_session as cli
    from .copperline_checkpoint import snapshot_path
    owner = DiskSet.load(cli.ROOT/'targets'/args.target, project_root=cli.ROOT)
    binary = cli.resolve_binary(args.copperline)
    inputs = [args.rom, args.floppy0, args.checkpoint_load, snapshot_path(args.checkpoint_load), binary]
    implementations = [Path(__file__), Path(runtime_analysis.__file__), Path(cli.__file__)]
    implementations += [Path(__file__).with_name(name+'.py') for name in (
        'copperline_checkpoint','copperline_control','copperline_runtime','runtime_identity',
        'foft_original_media_prefix','original_media_prefix','foft_balance_experiment')]
    return {'revision': owner.revision, 'owner': str(owner.root.resolve()),
        'main': owner.members['main'],
        'files': {str(Path(p).resolve()):digest(p) for p in inputs+implementations},
        'native_backend_sha256': native_backend_identity(cli.ROOT)['sha256']}


def run_group(path, execute):
    from . import copperline_session as cli
    spec = json.loads(Path(path).read_text())
    rows = spec.get('sessions')
    if (spec.get('schema_version') != 1 or set(spec) != {'schema_version','sessions'}
            or not isinstance(rows,list) or not 2 <= len(rows) <= 4):
        raise ValueError('Session group requires 2..4 normal CLI sessions')
    parsed=[];common=None;directories=set()
    for row in rows:
        if (not isinstance(row,dict) or set(row) != {'argv'} or not isinstance(row['argv'],list)
                or any(not isinstance(a,str) for a in row['argv']) or '--session-group' in row['argv']):
            raise ValueError('Session group accepts only bounded normal CLI argument lists')
        args = cli.build_parser().parse_args(row['argv'])
        if (args.original_media_prefix != 'foft' or not args.checkpoint_load or args.checkpoint_save
                or not args.run or args.target != 'amiga_raw_foft'):
            raise ValueError('Session group currently requires FoFT checkpoint loads, no saves')
        cli._validate_original_launch(args)
        key=(args.target, str(args.rom.resolve()), str(args.floppy0.resolve()),
             str(args.checkpoint_load.resolve()), str(cli.resolve_binary(args.copperline).resolve()))
        if common is not None and common != key:
            raise ValueError('Session group must retain one owner, media/runtime and clean checkpoint')
        common=key
        directory=args.state_directory.resolve()
        if directory in directories or directory.exists():
            raise ValueError('Session group requires distinct fresh private state directories')
        directories.add(directory);parsed.append((row['argv'],args))
    expected=fingerprint(parsed[0][1]);runs=[];started=time.monotonic()
    with runtime_analysis.analysis_scope():
        for argv,args in parsed:
            if fingerprint(args) != expected:
                raise ValueError('Session group source/member/revision/input identity changed')
            timings={};output=io.StringIO();begin=time.monotonic()
            with contextlib.redirect_stdout(output):
                code=execute(args,argv,timings=timings)
            if fingerprint(args) != expected:
                raise ValueError('Session group source/member/revision/input changed during execution')
            runs.append({'result':json.loads(output.getvalue()), 'exit_code':code,
                'timings':timings, 'wall_seconds':time.monotonic()-begin,
                'native_artifacts_owned':runtime_analysis.artifact_count()})
            if code:
                break
    result={'kind':'copperline_session_group','status':'ok' if len(runs)==len(rows)and not any(
        r['exit_code']for r in runs)else'incomplete', 'revision':expected['revision'],
        'runs':runs,'wall_seconds':time.monotonic()-started,
        'artifact_lifetime':'one_invocation_only','fresh_emulator_per_run':True}
    print(json.dumps(result,indent=2))
    return 0 if result['status']=='ok'else 1
