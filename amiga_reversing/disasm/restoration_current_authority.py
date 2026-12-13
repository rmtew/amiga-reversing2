"""Explicit raw-owner native custody admission on the existing state/publisher.

Only the tool is pinned here. Original raw paths keep full mutable obligations;
disk media/native pinning remains the existing canonical project operation.
"""
import json
import os
from pathlib import Path
from .behaviour_validation import LoadedSource

LOADED_SOURCE=LoadedSource(__file__)


def set_tool_authority(directory,body,project_root):
    from . import restoration_current as normal,c_backend
    from .sealed_native import admit
    from amiga_reversing.tools import definition_components as cc,definition_resources as resources
    from amiga_reversing.tools.definition_revisions import RevisionStore
    LOADED_SOURCE.require_current()
    resources.read(LOADED_SOURCE.path,sha256=LOADED_SOURCE.sha256,category='tool-source')
    if set(body)-{'operation','tool_authority','expected_revision'}:
        raise ValueError('unsupported raw native authority parameters')
    kind=body['tool_authority']
    if kind not in ('mutable','sealed_native_v1'):
        raise ValueError('choose explicit mutable or sealed_native_v1 tool authority')
    source=normal._source(Path(directory),project_root)
    store=RevisionStore(Path(directory)/normal.STORE_DIRECTORY)
    expected=body.get('expected_revision')
    if not expected or expected!=store.resolve_head():raise ValueError('stale native authority transition')
    from amiga_reversing.tools.definition_primary_references import open_root
    record=open_root(json.loads(resources.read(store.path(expected),category='manifest')))
    if record!=cc._seal(record) or record['schema'] not in cc.CURRENT_SCHEMAS:
        raise ValueError('migrate current definitions before pinning native execution')
    header=record['header']
    if (header['member']!=Path(directory).name or header['context']['load_address']!=source.load_address
            or header['context']['entry_address']!=source.entrypoint):
        raise ValueError('raw owner input binding changed')
    # Both directions authenticate mutable original/tool aliases. Register the
    # actual tool path as an input too, so converting ToolBinding to a pin does
    # not drop admission-time path freshness at final publication.
    cc._authenticate(header,source.path)
    identity=c_backend.native_backend_identity(project_root)
    dll=c_backend._cached_platform_file_dll(project_root)
    size=Path(identity['path']).stat().st_size
    resources.read(identity['path'],sha256=identity['sha256'],size=size,category='native-admission')
    candidate={k:v for k,v in record.items() if k not in ('revision','tool_authority')}
    candidate['schema']=cc.SCHEMA
    if kind=='sealed_native_v1':
        fd=getattr(dll,'_amiga_image_fd',None)
        if not getattr(dll,'_amiga_immutable_image',False) or fd is None:
            raise ValueError('sealed native authority unavailable; keep mutable authority')
        descriptor={'kind':'sealed_native_v1','sha256':identity['sha256'],'size':os.fstat(fd).st_size}
        admit(dll,descriptor)
        resources.current().bind_tool_authority(descriptor)
        candidate.update(schema=cc.PINNED_SCHEMA,tool_authority=descriptor)
    from amiga_reversing.tools.definition_group_index import opened
    candidate=opened(store.root,candidate)
    with store._lock(exclusive=True):
        if store._head_unlocked()!=expected:raise ValueError('stale native authority publication')
        cc._publish(store,candidate)
