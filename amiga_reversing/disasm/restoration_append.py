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


def _plan(store,tree,directory,project_root,subject):
    from amiga_reversing.tools.definition_accepted_inputs import AcceptedInputs
    return AcceptedInputs(store,tree,directory,project_root,subject=subject)


def open_current(directory,body,project_root,*,selection=None):
    store=AppendStore(Path(directory)/'.restore-current');tree=store.resolve(selection)
    subject=store.get(tree,'@subject')
    if subject is None:raise ValueError('fresh append subject required; no existing-store conversion')
    authority=store.get(tree,'@authority') or {};store.bound_authority=authority
    if authority.get('tool_authority') is not None:resources.current().bind_tool_authority(authority['tool_authority'])
    owner=body.get('member_id',subject['owner']);disk=subject['kind']=='disk'
    member=owner
    if disk:
        plan=_plan(store,tree,directory,project_root,subject)
        if member not in plan.members:raise ValueError('append requires an admitted member')
        owner,bias=plan.owner(member)
        if owner not in subject.get('owners',[subject['owner']]):raise ValueError('append requires an accepted canonical owner')
    store.logical_owner=owner;store.owner=owner if disk else None
    store.target_directory=Path(directory);store.job_identity=str(store.root.resolve())+(':'+owner if disk else '')
    store.original_claims=();store.input_revision=None
    if disk:
        from .restoration_current_disk import _paths
        from .authenticated_media import recover
        mode=body.get('input_mode','media')
        if mode not in ('media','member'):raise ValueError('invalid input mode')
        if mode=='media' and body.get('member_paths'):raise ValueError('member paths require member input mode')
        paths={} if mode=='member' else _paths(directory,body,project_root)[0]
        media_authority=authority.get('input_authority')
        if mode=='member':
            if media_authority is not None:raise ValueError('sealed media authority requires media input mode')
            values=plan.analysis_values(member,body)
            store.original_claims=((str(Path(body['member_paths'][owner]).resolve()),plan.members[owner]['sha256'],'original-input'),)
        elif media_authority is None:
            if body.get('member_paths'):raise ValueError('member paths require member input mode')
            # The immutable admitted descriptor replaces mutable manifest and
            # recipe copies. Actual original media remains freshly checked.
            claims=[]
            claims.extend((str(Path(path).absolute()),m['sha256'],'original-input') for name,path in paths.items()
                for m in plan.manifest['media'] if m['id']==name)
            store.original_claims=tuple(claims)
        if mode=='member':pass
        elif media_authority is None:
            values=plan.recover_selected(paths)
        else:
            proof=recover(plan,paths,authority=media_authority)
            store.input_lease=proof;values=proof.values
        # RecoveredMembers authenticates this exact alias and placement lazily;
        # opening its canonical source alone would not consume the view claim.
        values[member]
        store.plan=plan;store.media_paths=paths
        # AcceptedProject.open_owner owns selected member validation and its
        # source capability. Do not materialize/authenticate it a second time
        # before entering that same owner. Media authentication above remains
        # independently fresh for every request.
        source=None if 'owners' in subject else plan._member_source(owner,values)
        store.input_revision=plan.revision
    else:
        from .restoration_current import _source
        if body.get('member_id') is not None:raise ValueError('raw append subject has no member_id')
        source=_source(Path(directory),project_root)
    store.bound_source=source
    if disk and 'owners' in subject:
        from amiga_reversing.tools.definition_accepted_project import AcceptedProject
        current=AcceptedProject(store,tree,plan,values).open_owner(owner)
        current.selected_member=member;current.owner_bias=bias;current.view_size=plan.members[member]['size']
        current.input_mode=body.get('input_mode','media')
        return current
    return AppendCurrent(store,tree,owner,source)


def open_frozen(directory,project_root,*,selection=None):
    """Existing consumers receive the exact committed project generation."""
    store=AppendStore(Path(directory)/'.restore-current')
    subject=store.get(store.resolve(selection),'@subject')
    if subject is None:raise ValueError('append frozen subject is absent')
    if subject['kind']!='raw' and not subject.get('owners'):
        raise ValueError('append frozen project requires accepted canonical owners; no legacy fallback')
    return open_current(directory,{},project_root,selection=selection)


def admit(directory,body,project_root):
    from .effective_metadata import effective_metadata_text
    root=Path(directory)/'.restore-current'
    if root.exists():raise ValueError('append storage requires a fresh fixture; no migration or fallback')
    source,owner,disk,values,claims=inputs(directory,body,project_root)
    if disk:
        from .restoration_current_disk import _paths
        paths,location=_paths(directory,body,project_root)
        location.write_text(json.dumps(paths))
    from .authored_subjects import bind_policy
    from amiga_reversing.tools.definition_append_current import generation_records
    admitted_owners=sorted(name for name in disk.members if disk.owner(name)==(name,0) and disk.members[name]['source'] is not None) if disk else [owner]
    records={};elapsed=0
    for name in admitted_owners:
        own_source=disk._member_source(name,values) if disk else source
        if disk:
            member=disk.members[name]
            if member.get('analysis') is not None:
                _,metadata=disk._analysis_input(name,values)
                if member['analysis'].get('state'):
                    from .disk_set_state import state_context
                    with state_context(disk,name):text=effective_metadata_text(directory,binary_source=own_source)
                else:text=metadata.read_text()
            else:
                from .target_metadata import TargetMetadata,target_metadata_json_payload
                text=json.dumps(target_metadata_json_payload(TargetMetadata(target_type='raw_binary',entry_register_seeds=())))
        else:text=effective_metadata_text(directory,binary_source=own_source)
        policy=bind_policy(json.loads(text) if text else {},name,admission=True)
        document,artifact,cost=dc.migrate(own_source.path,policy,member=name,
            source_revision=hashlib.sha256(text.encode()).hexdigest(),load_address=own_source.load_address,
            entry_address=own_source.entrypoint,capture_source_definitions=True,
            **({'disk_owner_binding':{'input_revision':disk.input_definitions()['revision'],'owner':name}} if disk else {}))
        elapsed+=cost
        try:records.update(generation_records(document,artifact._definition_owned_bodies,own_source.read_bytes()))
        finally:artifact.close()
    records['@subject']={'kind':'disk' if disk else 'raw','owner':owner,**({'owners':admitted_owners} if disk else {})}
    records['@authority']={}
    if disk:
        from amiga_reversing.tools.definition_accepted_inputs import AcceptedInputs
        records.update(AcceptedInputs.encode(disk.input_definitions(),disk))
    store=AppendStore.create(root);store.logical_owner=owner;store.owner=owner if disk else None
    store.original_claims=claims;store.input_revision=disk.input_definitions()['revision'] if disk else None
    store.bound_source=source;store.target_directory=Path(directory)
    tree=store.stage(records)
    if disk:
        records['@subject']={**records['@subject'],'input_meaning':store.subtree(tree,'@plan/').meaning.hex()}
        tree=store.stage({'@subject':records['@subject']},tree=tree)
    from amiga_reversing.tools.definition_generation_proof import consolidate_admission
    if disk:
        store.plan=disk;store.media_paths={k:Path(v) for k,v in body['media_paths'].items()};store.input_revision=disk.input_definitions()['revision']
        from amiga_reversing.tools.definition_accepted_project import AcceptedProject
        for name in admitted_owners:
            current=AcceptedProject(store,tree,disk,values).open_owner(name,check_imports=False)
            keys=[n for n in current.manifest['groups'] if n.startswith(('source_type_inputs/','source_routine_boundaries/'))]
            tree=store.stage(bind_captured_proofs(current,keys,entry_epoch=True,fresh_memory_report=True),tree=tree)
            current=AcceptedProject(store,tree,disk,values).open_owner(name,check_imports=False)
            tree=store.stage(consolidate_admission(current,{n:current.value(n) for n in keys}),tree=tree)
        pin=store.commit({},staged=tree)
    else:
        current=AppendCurrent(store,tree,owner,source)
        keys=[n for n in current.manifest['groups'] if n.startswith(('source_type_inputs/','source_routine_boundaries/'))]
        tree=store.stage(bind_captured_proofs(current,keys,entry_epoch=True,fresh_memory_report=True),tree=tree)
        current=AppendCurrent(store,tree,owner,source)
        pin=store.commit(consolidate_admission(current,{n:current.value(n) for n in keys}),staged=tree)
    return {'revision':pin.revision,'storage_backend':'append-first','admission_seconds':elapsed,
            'fresh_fixture':True,'review_only':True,'work':dict(store.work)}


def set_authority(directory,body,project_root):
    """Existing sealed-image contract, one metadata-only append publication."""
    import os
    from . import c_backend
    from .sealed_native import admit as admit_tool
    from .authenticated_media import recover
    allowed={'operation','expected_revision','input_authority','tool_authority','member_id','media_paths'}
    if set(body)-allowed:raise ValueError('unsupported append authority options')
    current=open_current(directory,body,project_root)
    from .restoration_current import _require
    _require(current,body.get('expected_revision'))
    disk=current.store.owner is not None
    key='input_authority' if disk else 'tool_authority'
    if set(body)&{'input_authority','tool_authority'}!={key}:raise ValueError('authority selector does not match canonical subject')
    kind=body[key]
    valid=('mutable','sealed_media_v1','sealed_media_tool_v1') if disk else ('mutable','sealed_native_v1')
    if kind not in valid:raise ValueError('unsupported existing sealed authority')
    authority={};store=current.store
    if disk and kind=='mutable':
        for relative,expected,category in store.get(current.tree,'@input_aliases') or []:
            resources.read(Path(directory)/relative,sha256=expected,category=category)
    if disk:
        # Explicit transition authenticates mutable originals even if an older
        # pinned lease is still valid; ordinary pinned operations do not.
        mutable=recover(store.plan,store.media_paths)
        mutable.check();resources.current().hold_input_lease(mutable)
        if kind!='mutable':
            descriptor={'kind':'sealed_media_v1','input_revision':store.plan.revision,
                'input_binding_sha256':store.plan.authentication_identity}
            proof=recover(store.plan,store.media_paths,authority=descriptor)
            resources.current().hold_input_lease(proof);authority['input_authority']=descriptor
    if kind in ('sealed_native_v1','sealed_media_tool_v1'):
        identity=c_backend.native_backend_identity(project_root);dll=c_backend._cached_platform_file_dll(project_root)
        resources.read(identity['path'],sha256=identity['sha256'],force=True,category='native-admission')
        if not getattr(dll,'_amiga_immutable_image',False) or getattr(dll,'_amiga_image_fd',None) is None:
            raise ValueError('sealed native authority unavailable; keep mutable authority')
        descriptor={'kind':'sealed_native_v1','sha256':identity['sha256'],'size':os.fstat(dll._amiga_image_fd).st_size}
        if descriptor['sha256']!=current.manifest['header']['backend_sha256']:raise ValueError('native upgrade requires reviewed re-admission')
        admit_tool(dll,descriptor);resources.current().bind_tool_authority(descriptor);authority['tool_authority']=descriptor
    elif current.tool_authority is not None:
        identity=c_backend.native_backend_identity(project_root)
        resources.read(identity['path'],sha256=current.manifest['header']['backend_sha256'],force=True,category='native-admission')
    pin=store.commit({'@authority':authority},expected=current.root_binding)
    return {'revision':pin.revision,'prior_revision':current.revision,'authority_admission':kind,'semantic_analysis_runs':0}


def _selection_target(current,target_id):
    return target_id+':'+current.owner if current.store.owner is not None else target_id


def catalog(directory,target_id,parameters,*,project_root):
    """The normal catalog consumes the same owner-bound current selection."""
    from . import restoration_current as normal
    LOADED_SOURCE.require_current()
    if set(parameters)-{'context','locator','locators','member_id'}:raise ValueError('unsupported accepted catalog parameters')
    current=open_current(directory,parameters,project_root)
    bounds=(current.owner_bias,current.owner_bias+current.view_size) if hasattr(current,'selected_member') else None
    result=normal._catalog(current,_selection_target(current,target_id),parameters,source_bounds=bounds)
    normal._check_current_inspect(current)
    if current.store.owner is not None:
        result.update(member_id=current.owner,canonical_owner=current.owner,owner_revision=current.owner_revision)
    return result


def execute(directory,target_id,body,*,project_root):
    from . import restoration_current as normal
    LOADED_SOURCE.require_current()
    operation=body.get('operation');receipt=None
    read_scope=body.get('read_scope','current');held_pin=None
    if read_scope not in ('current','held_revision'):raise ValueError('unknown inspect read scope')
    if read_scope=='held_revision':
        from amiga_reversing.tools.definition_root_selection import RootPin
        if operation!='inspect':raise ValueError('held revision scope is inspect only')
        held_pin=RootPin.read(body.get('definition_root_pin'))
        if body.get('expected_revision')!=held_pin.revision:raise ValueError('held inspect expected revision differs from pin')
        if any(k in body for k in ('migrate_current_definitions','input_authority','tool_authority')):
            raise ValueError('held inspect cannot change admission or authority')
    elif 'definition_root_pin' in body:raise ValueError('exact inspect pin requires explicit held revision scope')
    if body.get('storage_backend') not in (None,'append-first'):raise ValueError('unknown explicit storage backend')
    if body.get('source_routing'):raise ValueError('append source routing transition unsupported')
    if 'input_authority' in body or 'tool_authority' in body:
        if operation!='state' or body.get('migrate_current_definitions'):raise ValueError('authority admission is an explicit state transition')
        if 'input_authority' in body and 'member_id' not in body:
            subject_store=AppendStore(Path(directory)/'.restore-current')
            subject=subject_store.get(subject_store.resolve(),'@subject')
            if subject is None or subject['kind']!='disk':raise ValueError('media authority requires canonical disk subject')
            body={**body,'member_id':subject['owner']}
        transition=set_authority(directory,body,project_root)
        body={k:v for k,v in body.items() if k not in ('input_authority','tool_authority','expected_revision')}
        receipt=transition
    if body.get('migrate_current_definitions'):
        if operation!='state' or body.get('storage_backend')!='append-first':raise ValueError('explicit fresh append admission required')
        receipt=admit(directory,body,project_root)
    current=open_current(directory,body,project_root,selection=held_pin)
    selection_target=_selection_target(current,target_id)
    if 'expected_revision' in body:normal._require(current,body['expected_revision'])
    if operation=='state':
        from .restoration_current_semantics import job
        return {**normal._revision(current),'ready':True,'job':job(current,body.get('job_id')),
                'admission':receipt,'semantic_analysis_runs':0,'storage_backend':'append-first',
                **({'owners':dict(current.store.project.manifest['owners']),'linked_views':current.store.plan.linked_views()} if getattr(current.store,'project',None) is not None else {})}
    if getattr(current.store,'project',None) is not None:
        from .restoration_current_disk import _body
        body=_body(body,current.owner_bias,current.view_size)
        if operation in ('interpret','interpret_batch'):
            for entry in (body.get('entries',[]) if operation=='interpret_batch' else [body]):
                normal._check_source_context_bounds(entry.get('context'),(current.owner_bias,current.owner_bias+current.view_size))
    if operation=='plan_local_scopes':
        from . import restoration_current_scopes as scopes
        revision=scopes.validate_request(body,current.owner,routing={'member_id','media_paths','input_mode','member_paths'})
        namespace=current if revision==current.revision else current.store.open_current(revision=revision)
        result=scopes.plan(current,namespace,selection_target,body,owner=current.owner,subject=current.revision,
            bounds=(getattr(current,'owner_bias',0),getattr(current,'owner_bias',0)+getattr(current,'view_size',len(current.raw))))
        normal._check_current_inspect(current)
        return {**normal._revision(current),**result}
    if operation=='inspect':
        result=normal._inspect(current,selection_target,body)
        if getattr(current.store,'project',None) is not None:
            result.update(target_context={'kind':'target','canonical_owner':current.owner,'owner_revision':current.owner_revision},
                comment=normal._comment(current,body['source_offset']),owner_revision=current.owner_revision,
                member_id=current.selected_member,canonical_owner=current.owner,owner_source_offset=body['source_offset'])
        if body.get('include_outgoing_references'):normal._require(current,body.get('expected_revision'))
        if held_pin is None:normal._check_current_inspect(current)
        else:normal._check_inspect(current,held_pin=held_pin)
        if 'read_scope' in body:
            evidence={'current_evidence':held_pin is None,'evidence_scope':'current_revision' if held_pin is None else 'held_revision',
                'definition_root_pin':current.root_binding.record()}
            result.update(evidence)
            if 'outgoing_references' in result:result['outgoing_references'].update(evidence)
        return result
    if operation=='query' and body.get('kind')=='source_diff':
        from amiga_reversing.tools.definition_source_diff import compare
        if not isinstance(body.get('base_revision'),str) or not isinstance(body.get('revision'),str):raise ValueError('source diff requires two explicit revisions')
        before=open_current(directory,body,project_root,selection=body['base_revision'])
        after=open_current(directory,body,project_root,selection=body['revision'])
        return compare(before,after)
    if operation=='query' and body.get('kind') in ('review_notes','review_receipt'):
        if body['kind']=='review_notes':
            from .restoration_current_notes import query
            result=query(current,{k:v for k,v in body.items() if k not in ('member_id','media_paths','input_mode','member_paths')})
        else:
            from .restoration_current_reviews import read
            project=getattr(current.store,'project',None)
            if project is None:result=read(target_id,body,current.revision,normal._review_identity(current))
            else:
                from .restoration_current_disk import _review_identity,_REVIEW_ROUTING
                result=read(target_id,body,current.revision,_review_identity(project,current,current.owner,body),routing=_REVIEW_ROUTING,project_root=project.project_root)
        normal._check_current_inspect(current)
        return {**normal._revision(current),**result}
    if operation in ('behaviour','probe'):
        if getattr(current.store,'project',None) is not None:
            raise ValueError('native evidence requires an explicit canonical execution-input contract for disk')
        return (normal._behaviour if operation=='behaviour' else normal._probe)(current,target_id,body)
    if operation=='query':
        query={k:v for k,v in body.items() if k not in ('member_id','media_paths','storage_backend','input_mode','member_paths')}
        if hasattr(current,'selected_member') and query.get('kind')=='instructions':
            query.setdefault('source_offset',current.owner_bias);query.setdefault('end_offset',current.owner_bias+current.view_size)
        result=normal._query(current,query)
        normal._check_current_inspect(current);return result
    if operation=='allocation_plan':
        if hasattr(current,'selected_member') and (current.owner_bias!=0 or current.view_size!=len(current.raw)):
            raise ValueError('allocation planning requires the complete canonical owner view')
        selected={k:v for k,v in body.items() if k not in ('member_id','media_paths','input_mode','member_paths')}
        return normal._allocation_plan(current,selected)
    if operation=='build':
        from .restoration_current_disk import build
        if getattr(current.store,'project',None) is None:raise ValueError('whole-media build requires an accepted disk project')
        return build(current.store.project,current.store.project.callable_owner_values,current.store.media_paths,target_id,body)
    if operation=='regenerate':
        from .restoration_current_disk import regenerate
        if getattr(current.store,'project',None) is None:raise ValueError('regeneration requires accepted project')
        return regenerate(current.store.project,current.store.project.callable_owner_values,body)
    if operation=='verify':
        if getattr(current,'input_mode','media')=='member':raise ValueError('member inputs cannot verify whole media')
        if current.store.owner is not None:
            from . import restoration_current_disk as disk_current
            project=current.store.project
            if body.get('scope')=='components':
                return disk_current._verify_components(project,project.callable_owner_values,
                    {k:v for k,v in body.items() if k!='member_id'},target_id,normal)
            if body.get('scope') is not None:raise ValueError('unsupported accepted verification scope')
            normal._require(current,body.get('expected_revision'))
            return disk_current._verify(project,project.callable_owner_values,current.store.media_paths,target_id)
        normal._require(current,body.get('expected_revision'))
        return normal._verify(current,target_id,project_root=project_root,directory=directory,options=body)
    if operation=='verify_member':
        from .restoration_current_disk import _verify_member
        return _verify_member(current.store.project,current.store.project.callable_owner_values,body,target_id,normal)
    if operation in ('review','review_batch'):
        if getattr(current.store,'project',None) is not None:
            from .restoration_current_disk import _review
            return _review(current.store.project,current,current.owner,body,target_id,batch=operation=='review_batch')
        return normal._review(current,target_id,body,batch=operation=='review_batch')
    if operation=='rollback':
        normal._require(current,body.get('expected_revision'))
        from amiga_reversing.tools.definition_append_current import inverse
        changed=inverse(current,body.get('action_id'))
        return {**normal._revision(changed),'saved':True,'storage_backend':'append-first','semantic_analysis_runs':0}
    if operation in ('interpret','interpret_batch') and getattr(current.store,'project',None) is not None:
        entries=body.get('entries') if operation=='interpret_batch' else [body]
        normalized=[]
        for entry in entries:
            context=entry.get('context',{})
            if context.get('kind')=='target' and 'canonical_owner' in context:
                if context!={'kind':'target','canonical_owner':current.owner,'owner_revision':current.owner_revision}:
                    raise ValueError('wrong_owner_or_stale_context')
                entry={**entry,'context':{'kind':'target'}}
            normalized.append(entry)
        body=normalized[0] if operation=='interpret' else {**body,'entries':normalized}
    if operation=='interpret':
        def selected_result(result):
            return {**result,**({'member_id':current.selected_member,'canonical_owner':current.owner} if hasattr(current,'selected_member') else {})}
        if body.get('command_id') in {'comment.edit','review_note.add','review_note.edit','review_note.clear','range.review_note.add'}:return selected_result(normal._interpret(current,selection_target,body))
        from . import restoration_current_semantics as semantics
        if body.get('command_id') not in semantics.COMMANDS|set(normal.SCOPED_OWNERS)|normal.SCOPED_SEEDS|{'label.rename'}:
            raise ValueError('append intent has no owned semantic generation; no storage fallback')
        return selected_result(normal._semantic_interpret(current,selection_target,body))
    if operation=='interpret_batch':
        normal._require(current,body.get('expected_revision'))
        entries=body.get('entries',[])
        from . import restoration_current_semantics as semantics
        if not entries or any(e.get('command_id') not in semantics.COMMANDS|set(normal.SCOPED_OWNERS)|normal.SCOPED_SEEDS|{'label.rename','comment.edit'} for e in entries):
            raise ValueError('append fixture operation unsupported; no storage fallback')
        return normal._semantic_batch(current,selection_target,body)
    raise ValueError('append fixture operation unsupported; no storage fallback: '+str(operation))
