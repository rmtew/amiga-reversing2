"""Explicit fresh-fixture append storage, using the normal Restore operations.

No legacy project is converted here. Unsupported operations fail before any
component publisher or wider compatibility writer can be entered.
"""
import hashlib,json
from pathlib import Path
from .behaviour_validation import LoadedSource
LOADED_SOURCE=LoadedSource(__file__)
from amiga_reversing.tools import definition_checkpoint as dc,definition_resources as resources
from amiga_reversing.tools.definition_append_store import AppendStore,SCHEMA
from amiga_reversing.tools.definition_append_current import AppendCurrent,admission_records,bind_captured_proofs,SEP


def installed(directory):
    head=Path(directory)/'.restore-current'/'HEAD'
    if not head.exists():return False
    try:return str(json.loads(head.read_bytes()).get('schema','')).startswith('restore-append-primary-')
    except (ValueError,UnicodeError):return False


def inputs(directory,body,project_root):
    from .disk_set import is_disk_set,DiskSet
    from .restoration_current import _source
    if not is_disk_set(directory):return _source(directory,project_root),Path(directory).name,None,None,()
    from .restoration_current_disk import _paths
    paths,_=_paths(directory,body,project_root)
    manifest_path=Path(directory)/'manifest.json'
    manifest_raw=resources.read(manifest_path,category='input-manifest')
    disk=DiskSet.load(directory,project_root=project_root)
    owner=body.get('member_id')
    if owner not in disk.members or disk.members[owner]['source'] is None:
        raise ValueError('append fixture requires an exact canonical member_id')
    # Bind every actual original, including same-size changes, to this request.
    claims=[(str(manifest_path.absolute()),hashlib.sha256(manifest_raw).hexdigest(),'input-manifest')]
    for media in disk.manifest['media']:
        recipe=media['recipe'];path=Path(directory)/recipe['path']
        resources.read(path,sha256=recipe['sha256'],category='input-manifest')
        claims.append((str(path.absolute()),recipe['sha256'],'input-manifest'))
    claims.extend((str(Path(path).absolute()),hashlib.sha256(resources.read(path,category='original-input')).hexdigest(),'original-input') for path in paths.values())
    values,_,_=disk.recover(paths)
    source=disk._member_source(owner,values)
    return source,owner,disk,values,tuple(claims)


def open_current(directory,body,project_root,*,selection=None):
    source,owner,disk,values,claims=inputs(directory,body,project_root)
    store=AppendStore(Path(directory)/'.restore-current')
    store.owner=owner if disk else None;store.logical_owner=owner
    store.original_claims=claims;store.input_revision=disk.input_definitions()['revision'] if disk else None
    store.target_directory=Path(directory);store.bound_source=source
    store.job_identity=str(store.root.resolve())+(':'+owner if disk else '')
    current=AppendCurrent(store,store.resolve(selection),owner,source)
    return current


def admit(directory,body,project_root):
    from .effective_metadata import effective_metadata_text
    source,owner,disk,values,claims=inputs(directory,body,project_root)
    root=Path(directory)/'.restore-current'
    if root.exists():raise ValueError('append storage requires a fresh fixture; no migration or fallback')
    if disk:
        member=disk.members[owner]
        if member.get('analysis') is None:raise ValueError('append field fixture requires its native analysis input')
        _,metadata=disk._analysis_input(owner,values)
        if member['analysis'].get('state'):
            from .disk_set_state import state_context
            with state_context(disk,owner):text=effective_metadata_text(directory,binary_source=source)
        else:text=metadata.read_text()
    else:text=effective_metadata_text(directory,binary_source=source)
    policy=json.loads(text) if text else {}
    document,artifact,elapsed=dc.migrate(source.path,policy,member=owner,
        source_revision=hashlib.sha256(text.encode()).hexdigest(),load_address=source.load_address,
        entry_address=source.entrypoint,capture_source_definitions=True,
        **({'disk_owner_binding':{'input_revision':disk.input_definitions()['revision'],'owner':owner}} if disk else {}))
    try:records=admission_records(document,artifact._definition_owned_bodies,source.read_bytes())
    finally:artifact.close()
    store=AppendStore.create(root);store.logical_owner=owner;store.owner=owner if disk else None
    store.original_claims=claims;store.input_revision=disk.input_definitions()['revision'] if disk else None
    store.bound_source=source;store.target_directory=Path(directory)
    tree=store.stage(records)
    current=AppendCurrent(store,tree,owner,source)
    from amiga_reversing.tools import definition_type_scopes as scopes
    keys=[name for name in current.manifest['groups'] if name.startswith((scopes.PREFIX,scopes.ROUTINES))]
    pin=store.commit(bind_captured_proofs(current,keys),staged=tree)
    return {'revision':pin.revision,'storage_backend':'append-first','admission_seconds':elapsed,
            'fresh_fixture':True,'review_only':True,'work':dict(store.work)}


def execute(directory,target_id,body,*,project_root):
    from . import restoration_current as normal
    LOADED_SOURCE.require_current()
    operation=body.get('operation');receipt=None
    if body.get('storage_backend') not in (None,'append-first'):raise ValueError('unknown explicit storage backend')
    if body.get('input_authority') or body.get('tool_authority') or body.get('source_routing'):
        raise ValueError('append fixture authority transitions are unsupported')
    if body.get('migrate_current_definitions'):
        if operation!='state' or body.get('storage_backend')!='append-first':raise ValueError('explicit fresh append admission required')
        receipt=admit(directory,body,project_root)
    current=open_current(directory,body,project_root)
    if 'expected_revision' in body:normal._require(current,body['expected_revision'])
    if operation=='state':
        from .restoration_current_semantics import job
        return {**normal._revision(current),'ready':True,'job':job(current,body.get('job_id')),
                'admission':receipt,'semantic_analysis_runs':0,'storage_backend':'append-first'}
    if operation=='inspect':
        if body.get('row_kind','instruction')!='instruction':raise ValueError('append fixture inspect producer unsupported; no storage fallback')
        result=normal._inspect(current,target_id,body)
        if body.get('include_outgoing_references'):normal._require(current,body.get('expected_revision'))
        normal._check_current_inspect(current)
        return result
    if operation=='query' and body.get('kind')=='references':
        if body.get('direction')!='outgoing' or type(body.get('source_offset')) is not int:
            raise ValueError('append fixture requires selected outgoing references; no storage fallback')
        result=normal._references(current,body);normal._check_current_inspect(current);return result
    if operation=='rollback':
        normal._require(current,body.get('expected_revision'))
        from amiga_reversing.tools.definition_append_current import inverse
        changed=inverse(current,body.get('action_id'))
        return {**normal._revision(changed),'saved':True,'storage_backend':'append-first','semantic_analysis_runs':0}
    if operation=='interpret_batch':
        normal._require(current,body.get('expected_revision'))
        entries=body.get('entries',[])
        if not entries or any(e.get('command_id') not in {'target.custom_struct_field.rename','comment.edit'} for e in entries):
            raise ValueError('append fixture operation unsupported; no storage fallback')
        return normal._semantic_batch(current,target_id,body)
    raise ValueError('append fixture operation unsupported; no storage fallback: '+str(operation))
