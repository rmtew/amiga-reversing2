"""Opt-in private per-request profiles, including fresh scale-fixture processes.

Normal acceptance has no profiler. Profiles diagnose cumulative call costs;
controlled unprofiled runs remain the end-to-end latency measurements.
"""
import contextlib
import os


@contextlib.contextmanager
def capture(path, body):
    destination=os.environ.get('RESTORE_WORKFLOW_PROFILE_DIR')
    if not destination:
        yield
        return
    import cProfile
    import uuid
    from pathlib import Path
    operation=body.get('operation','request') if isinstance(body,dict) else path.rsplit('/',1)[-1]
    directory=Path(destination);directory.mkdir(parents=True,exist_ok=True)
    profile=cProfile.Profile();profile.enable()
    try:yield
    finally:
        profile.disable();profile.dump_stats(str(directory/(str(os.getpid())+'-'+operation+'-'+uuid.uuid4().hex+'.pstats')))


def summarize(directory):
    """Public numeric call costs, with no private path or input content.

    These are cumulative costs, not additive wall-time partitions. In
    particular owner authentication includes backend authentication. Lock
    wait/hold and graph work come from the existing scope recorder instead.
    """
    import pstats
    from pathlib import Path
    selected={'_require_loaded_native_identity','native_backend_identity','_authenticate',
              'open_owner','document','_render','_render_owner','open_source_artifact',
              'inline_source_text_with_profile','source_package_payload','_fresh_export_inputs'}
    result={}
    for path in sorted(Path(directory).glob('*.pstats')):
        operation='-'.join(path.stem.split('-')[1:-1]);stats=pstats.Stats(str(path))
        row=result.setdefault(operation,{'requests':0,'profiled_seconds':0,'calls':{}})
        row['requests']+=1;row['profiled_seconds']+=stats.total_tt
        for (filename,line,name),(primitive,total,self_seconds,cumulative,callers) in stats.stats.items():
            if name not in selected:continue
            key=Path(filename).name+':'+name
            entry=row['calls'].setdefault(key,{'primitive_calls':0,'total_calls':0,'self_seconds':0,'cumulative_seconds':0})
            for k,value in (('primitive_calls',primitive),('total_calls',total),('self_seconds',self_seconds),('cumulative_seconds',cumulative)):entry[k]+=value
    return result


def reuse_violations(coverage,repeated,changed,*,image_size):
    """Work gate: missing observers are unqualified, never zero work."""
    required=('native_tool_auth_read_bytes','current_snapshot_constructions',
              'component_view_constructions','owner_render_calls')
    if not all(coverage.get(name) is True for name in required):
        return ['resource work instrumentation unavailable']
    if any(name not in repeated for name in ('native_tool_auth_read_bytes','object_json_bytes_parsed',
                                             'owner_render_calls','current_snapshot_constructions')) or 'owner_render_calls' not in changed:
        return ['resource work samples unavailable']
    failures=[]
    if repeated['native_tool_auth_read_bytes']>2*image_size:failures.append('tool authentication repeated per nested call/owner')
    if repeated['object_json_bytes_parsed']:failures.append('unchanged definition pages reparsed')
    if repeated['owner_render_calls']:failures.append('unchanged owner rendering reconstructed')
    if repeated['current_snapshot_constructions']:failures.append('unchanged canonical snapshots reconstructed')
    if changed['owner_render_calls']>1:failures.append('annotation rebuilt unrelated owner rendering')
    return failures
