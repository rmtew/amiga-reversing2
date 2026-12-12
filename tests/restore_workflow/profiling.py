"""Opt-in private per-request profiles, including fresh scale-fixture processes.

Normal acceptance has no profiler. Profiles diagnose cumulative call costs;
controlled unprofiled runs remain the end-to-end latency measurements.
"""
import contextlib
import os
import threading

_PROFILE_LOCK=threading.Lock()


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
    name=str(os.getpid())+'-'+operation+'-'+uuid.uuid4().hex
    # CPython monitoring-backed profilers cannot claim the same tool ID in
    # overlapping request threads. Observation must never block/refuse work.
    if not _PROFILE_LOCK.acquire(blocking=False):
        (directory/(name+'.skipped')).write_text('concurrent profile; request ran unprofiled\n')
        yield
        return
    profile=None
    try:
        profile=cProfile.Profile();profile.enable()
        try:yield
        finally:
            profile.disable();profile.dump_stats(str(directory/(name+'.pstats')))
    finally:
        # Release the monitoring tool before allowing another profiler.
        del profile
        _PROFILE_LOCK.release()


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


def reuse_violations(coverage,phases,*,image_size):
    """Actual operation/save work, never inferred from absent phase counters."""
    required=('native_tool_auth_read_bytes','source_dto_constructions','owner_render_calls')
    if not all(coverage.get(name) is True for name in required):return ['resource work instrumentation unavailable']
    failures=[]
    for name in ('first_export','repeat_export','changed_export','annotation'):
        phase=phases.get(name)
        if not phase or not phase.get('active'):failures.append(name+' instrumentation inactive');continue
        operations=phase.get('operations',{})
        native=[]
        for row in operations.values():
            if row.get('phase_entries',0)<=0 or 'native_tool_auth_read_bytes' not in row:continue
            excluded=row.get('protocol_only_requests',0)+row.get('historical_job_requests',0)
            if excluded:
                if coverage.get('request_claims') is not True:
                    failures.append(name+' request-scope instrumentation unavailable')
                elif excluded==row['phase_entries']:
                    subject=('native_tool_auth_read_bytes','image_read_bytes','current_snapshot_constructions',
                             'canonical_owner_opens','object_hash_bytes','object_json_bytes_parsed')
                    if any(row.get(k,0)>0 for k in subject):failures.append(name+' source-free request consumed current subject')
                    continue
                elif row.get('historical_job_requests',0):
                    failures.append(name+' mixed historical/current scope needs separate work samples')
            native.append(row)
        if not native:failures.append(name+' native validation sample unavailable')
        for row in native:
            if not 0<row['native_tool_auth_read_bytes']<=2*image_size:failures.append(name+' repeated operation-level tool validation')
            if not row.get('project_validations',0) or not row.get('project_validation_serialized_bytes',0):failures.append(name+' project validation sample unavailable')
            if row.get('project_validation_serialized_bytes',0)>4096:failures.append(name+' whole project validation grows')
            if row.get('project_validation_serialized_bytes_under_lock',0)>2048:failures.append(name+' whole project validation under lock')
        if name=='annotation':
            saves=[operations[op] for op in ('interpret','semantic_job') if op in operations and operations[op].get('phase_entries',0)>0]
            if not saves:failures.append('save operation sample unavailable')
            if saves and not any('native_tool_auth_read_bytes' in row and row['native_tool_auth_read_bytes']>0 for row in saves):failures.append('save native validation sample unavailable')
            if not any(row.get('project_validations',0)>0 and row.get('project_validation_serialized_bytes_under_lock',0)>0 for row in saves):failures.append('save validation sample unavailable')
    first_rows=phases.get('first_export',{}).get('operations',{}).values()
    if not any(row.get('source_dto_constructions',0)>0 and row.get('owner_render_calls',0)>0 for row in first_rows):failures.append('first source construction positive control unavailable')
    for name,maximum in (('repeat_export',0),('changed_export',1)):
        rows=phases.get(name,{}).get('operations',{}).values()
        if sum(row.get('source_dto_constructions',0) for row in rows)>maximum:failures.append(name+' unrelated source programs reconstructed')
    return failures
