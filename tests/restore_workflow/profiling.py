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
