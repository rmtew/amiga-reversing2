"""Public synthetic source, real assemblers and actual server routing.

No fake listing/native artifacts and no user target mutation. The disposable
fixture lives under the configured project root so the normal entry point's
path/provenance resolver is exercised without monkeypatching domain services.
"""
import contextlib
import contextvars
import json
import multiprocessing
import shutil
import sys
import tempfile
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from amiga_reversing.disasm import c_backend, projects, server
from amiga_reversing.disasm.binary_source import write_source_descriptor
from amiga_reversing.disasm.target_metadata import (
    TargetMetadata,
    target_metadata_json_payload,
)

ROOT = Path(__file__).resolve().parents[2]
SOURCE = Path(__file__).with_name('original.s')
REQUESTED_BACKEND = contextvars.ContextVar('restore_fixture_backend',default=None)

def disk_session_fixture(root,media_paths,*,member_id='main',**extra):
    """An explicit fixture-owned admission selector, never first-owner guessing."""
    return {'root':Path(root),'target':Path(root).name,'media_paths':media_paths,
            'admission_member_id':member_id,**extra}


@contextlib.contextmanager
def accepted_owner(fixture,*,member_id=None,revision=None):
    """Untimed observer borrowing the real exact current/frozen reader."""
    from amiga_reversing.tools import definition_resources as resources
    from amiga_reversing.disasm import restoration_append as append,restoration_current as normal
    from amiga_reversing.disasm.disk_set import is_disk_set
    with resources.operation():
        if append.installed(fixture['root']):
            body={'member_id':member_id} if member_id is not None else {}
            if fixture.get('media_paths'):body['media_paths']=fixture['media_paths']
            current=append.open_current(fixture['root'],body,ROOT,selection=revision)
        elif is_disk_set(fixture['root']):
            from amiga_reversing.disasm import restoration_current_disk as disks
            body={'media_paths':fixture['media_paths']} if fixture.get('media_paths') else {}
            project,values,_=disks._open(fixture['root'],body,ROOT,revision=revision)
            if member_id is None:raise ValueError('disk observer requires an explicit canonical member')
            current=project.open_owner(member_id,project.plan._member_source(member_id,values).path)
        else:current=normal.open_current(fixture['root'],project_root=ROOT,revision=revision)
        yield current

@contextlib.contextmanager
def fixture_backend(backend):
    token=REQUESTED_BACKEND.set(backend)
    try:yield
    finally:REQUESTED_BACKEND.reset(token)

_ROUTE_TIMINGS = []
_TIMING_LOCK = threading.Lock()


def observed_route_time(start, end, operation, target):
    with _TIMING_LOCK:
        rows = [r for r in _ROUTE_TIMINGS if start<=r[0]<=r[1]<=end and r[2:]==(operation,target)]
    if len(rows)!=1:
        return {'available':False, 'reason':'No unique same-process domain route in this client interval.'}
    duration = rows[0][1]-rows[0][0]
    return {'available':True, 'server_route_seconds':duration, 'outside_server_seconds':max(0,end-start-duration),
            'limit':'Remainder includes CLI startup, contract handshake, transport, JSON and process teardown; not partitioned further.'}


def nominal_pair_metadata(*, entry=0):
    """A documented nominal routine input; no physical pointee is asserted."""
    from amiga_reversing.disasm.target_metadata import (
        CustomStructFieldMetadata,
        CustomStructMetadata,
        EntryRegisterSeedKind,
        EntryRegisterSeedMetadata,
        TargetMetadataReviewStatus,
        TargetMetadataSeedOrigin,
    )
    return target_metadata_json_payload(TargetMetadata(target_type='raw_binary',
        entry_register_seeds=(EntryRegisterSeedMetadata(entry_offset=entry, register='A0',
            kind=EntryRegisterSeedKind.STRUCT_PTR, struct_name='Pair', note='Public nominal routine input.'),),
        custom_structs=(CustomStructMetadata(name='Pair', size=4,
            fields=(CustomStructFieldMetadata(name='second', type='WORD', offset=2, size=2),),
            seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
            review_status=TargetMetadataReviewStatus.SEEDED, citation='Public record contract.'),)))


@contextlib.contextmanager
def watch_ordinary_work():
    """Entry counters reused on real normal operations; nested, never summed."""
    from amiga_reversing.disasm import decision_journal, manual_actions
    from amiga_reversing.tools import definition_checkpoint
    counts = {'whole_member_builds': 0, 'checkpoint_discovery': 0,
              'history_replay_passes': 0, 'decision_history_reads': 0}
    changed = []

    def wrap_aliases(original, key):
        def measured(*args, **kwargs):
            counts[key] += 1
            return original(*args, **kwargs)
        for module in tuple(sys.modules.values()):
            if getattr(module, '__name__', '').startswith('amiga_reversing.'):
                for name, value in tuple(vars(module).items()):
                    if value is original:
                        changed.append((module, name, original, measured))
                        setattr(module, name, measured)

    wrap_aliases(c_backend.build_listing_artifact_profile_from_binary_source, 'whole_member_builds')
    wrap_aliases(definition_checkpoint.open_artifact, 'checkpoint_discovery')
    wrap_aliases(manual_actions._project_actions, 'history_replay_passes')
    wrap_aliases(decision_journal.read_decision_journal, 'decision_history_reads')
    try:
        yield counts
    finally:
        for module, name, original, measured in reversed(changed):
            if getattr(module, name) is measured:
                setattr(module, name, original)


@contextlib.contextmanager
def project_fixture(*, source_path=SOURCE, metadata_fields=None, load_address=0x1000):
    (ROOT/'targets').mkdir(exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix='amiga_restore_contract_', dir=ROOT/'targets'))
    try:
        raw, _ = c_backend.assemble_platform_source_text_with_c_backend('amiga-raw', source_path.read_text(), project_root=ROOT)
        original = directory/'original.bin'
        original.write_bytes(raw)
        projects.initialize_project_metadata(directory, origin={'kind':'synthetic_restore_contract'})
        write_source_descriptor(directory, {'kind':'raw_binary','path':str(original),'address_model':'runtime_absolute',
            'load_address':load_address,'entrypoint':load_address,'code_start_offset':0})
        metadata = target_metadata_json_payload(TargetMetadata(target_type='raw_binary', entry_register_seeds=()))
        metadata['seeded_code_labels'] = [{'hunk':0,'addr':0,'name':'fixture_entry','seed_origin':'manual_analysis',
                                          'review_status':'seeded','citation':'Public synthetic entry.'}]
        metadata.update(metadata_fields or {})
        (directory/'target_metadata.json').write_text(json.dumps(metadata))
        offsets = ({'entry':0,'call':14,'helper':22,'records':28,'candidate':36,'receiver':40} if source_path == SOURCE else
                   {'entry':0,'call':16,'helper':24,'records':30,'candidate':38,'receiver':42}
                   if source_path == SOURCE.with_name('two-owners.s') else {})
        yield {'storage_backend':REQUESTED_BACKEND.get(),'target':directory.name,'root':directory,'original':original,'raw':raw,'offsets':offsets, 'evidence_offset':12 if source_path == SOURCE else 0}
    finally:
        # This server belongs only to the fixture. Close native handles before removal.
        server._LISTING_PROJECTION_SERVICE.reset()
        shutil.rmtree(directory)


@contextlib.contextmanager
def real_server():
    original_route = server.route_request
    def observed(method, path, query, body=None):
        started = time.perf_counter()
        try:
            from tests.restore_workflow.scope import request_phase
            from tests.restore_workflow.profiling import capture
            claim=('protocol' if path=='/api/app-contract' else 'job' if isinstance(body,dict) and body.get('state_scope')=='job' else 'current')
            with request_phase(body.get('operation') if isinstance(body,dict) else method,claim=claim), capture(path,body):
                return original_route(method,path,query,body)
        finally:
            parts = path.split('/')
            target = parts[3] if len(parts)>3 and parts[1:3]==['api','projects'] else None
            with _TIMING_LOCK:
                _ROUTE_TIMINGS.append((started,time.perf_counter(),body.get('operation') if isinstance(body,dict) else None,target))
    httpd = ThreadingHTTPServer(('127.0.0.1',0),server.DisasmApiHandler)
    worker = threading.Thread(target=httpd.serve_forever,daemon=True)
    worker.start()
    try:
        with patch.object(server,'route_request',observed):
            yield f'http://127.0.0.1:{httpd.server_port}'
    finally:
        httpd.shutdown();httpd.server_close();worker.join()


def _serve_fresh(connection, profile_scope=False, include_root=None):
    # Spawn, not fork: no resident native artifacts or parent's disposable indexes.
    from tests.restore_workflow.scope import measured, set_phase
    sdk=(patch.object(c_backend,'_platform_include_dir_for_listing',lambda *args:Path(include_root)) if include_root is not None else contextlib.nullcontext())
    with sdk, watch_ordinary_work() as calls, (measured(read_sets=profile_scope=='read_sets') if profile_scope else contextlib.nullcontext({})) as scope, real_server() as origin:
        from tests.restore_workflow.resource_control import ResourceControl
        control=ResourceControl()
        connection.send(origin)
        while True:
            command=connection.recv()
            if command=='stop':break
            if not isinstance(command,tuple) or len(command)!=2:raise ValueError('bad fixture control')
            if command[0]=='phase':
                set_phase(command[1]);connection.send('phase_set')
            elif command[0]=='resource':
                try:connection.send(control.call(command[1]))
                except Exception as error:connection.send({'error':str(error)})
            else:raise ValueError('bad fixture control')
        control.close()
        connection.send({**calls,'definition_scope':scope} if profile_scope else calls)
    connection.close()


@contextlib.contextmanager
def fresh_server(*, profile_scope=False, scope_control=None, include_root=None):
    """A genuine new interpreter; statistics count real work, not fake results."""
    context = multiprocessing.get_context('spawn')
    parent, child = context.Pipe()
    process = context.Process(target=_serve_fresh, args=(child,profile_scope,include_root))
    process.start()
    child.close()
    statistics = {}
    try:
        if not parent.poll(30):
            raise AssertionError('fresh server startup watchdog expired')
        origin=parent.recv()
        if scope_control is not None:
            def mark(label):
                parent.send(('phase',label))
                if not parent.poll(30) or parent.recv()!='phase_set':raise AssertionError('scope phase handoff failed')
            scope_control['mark']=mark
            def resource(method,**parameters):
                parent.send(('resource',{'method':method,**parameters}))
                if not parent.poll(60):raise AssertionError('resource fixture watchdog')
                result=parent.recv()
                if 'error' in result:raise AssertionError(result['error'])
                return result
            scope_control['resource']=resource
        yield origin, statistics
    finally:
        if process.is_alive():
            parent.send('stop')
            if parent.poll(30):
                statistics.update(parent.recv())
            process.join(30)
        if process.is_alive():
            process.terminate(); process.join()
            raise AssertionError('fresh server shutdown watchdog expired')
        parent.close()
