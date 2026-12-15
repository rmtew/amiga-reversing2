"""Normal review Restore disk routing over one current-definition project HEAD.

This is a scoped adapter to the existing owner reducers, solver and renderer.
Only one-time admission reads legacy policy. Frozen rebuilding uses the same
DiskSet placement and independent assembler gate on newly rendered sources.
"""
from amiga_reversing.tools.definition_resources import scoped as resource_scoped

import contextlib
import json
import os
import tempfile
import time
from pathlib import Path

from amiga_reversing.disasm.behaviour_validation import LoadedSource
from amiga_reversing.disasm.disk_set import DiskSet, compose_source_package
from amiga_reversing.tools import definition_checkpoint as dc
from amiga_reversing.tools.definition_components import _publish
from amiga_reversing.tools.definition_projects import (
    SCHEMA,
    PINNED_MEDIA_SCHEMA,
    PINNED_TOOL_SCHEMA,
    INDEXED_SCHEMAS,
    LEGACY_SCHEMA,
    AdmissionOwnerStore,
    ProjectDefinitions,
)
from amiga_reversing.tools.definition_revisions import RevisionStore

LOADED_SOURCE = LoadedSource(__file__)


def _root(directory):
    return Path(directory)/'.restore-current'


def is_current(directory):
    store=RevisionStore(_root(directory))
    revision=store.resolve_head()
    return revision is not None and json.loads(store.read_root(store.current_root())[0]).get('schema') in (*INDEXED_SCHEMAS, LEGACY_SCHEMA)


def _paths(directory, body, project_root):
    # Input locations are private runtime configuration, not portable facts.
    from amiga_reversing.disasm.restoration_verification import _directory
    path=_directory(Path(directory).name,project_root=project_root)/'disk-input-locations.json'
    paths=body.get('media_paths')
    if paths is None:
        if not path.is_file():raise ValueError('authenticated disk media paths required')
        paths=json.loads(path.read_bytes())
    if not isinstance(paths,dict) or any(not isinstance(v,str) for v in paths.values()):
        raise ValueError('disk media paths must name the original files')
    return paths,path


def admit(directory, body, *, project_root, fault=None):
    from amiga_reversing.disasm.disk_set_state import (
        _verify_snapshot_values,
        state_context,
    )
    from amiga_reversing.disasm.effective_metadata import effective_metadata_text
    from amiga_reversing.disasm.target_history import target_lock
    LOADED_SOURCE.require_current()
    started=time.perf_counter()
    directory=Path(directory)
    paths,location=_paths(directory,body,project_root)
    with target_lock(directory):
        store=RevisionStore(_root(directory))
        if store.resolve_head() is not None:raise ValueError('already admitted current project')
        legacy=DiskSet.load(directory,project_root=project_root)
        plan=legacy.input_definitions()
        if legacy.manifest['platform']!='amiga':raise ValueError('current disk admission currently qualified for amiga only')
        for member in legacy.members.values():
            if member['source'] is None:continue
            context=member['context']
            if context['address_model']!='runtime_absolute' or (member['kind']!='data' and context['code_start_offset']!=0):
                raise ValueError('current disk admission requires unprefixed runtime-absolute canonical owners')
        values,_,_=legacy.recover(paths)
        _verify_snapshot_values(legacy,values,set(legacy.members))
        owners={}
        stage=AdmissionOwnerStore(store.root)
        for name,member in legacy.members.items():
            if member['source'] is None:continue
            source=legacy._member_source(name,values)
            if member['analysis'] is not None:
                _,metadata=legacy._analysis_input(name,values)
                if member['analysis'].get('state'):
                    with state_context(legacy,name):
                        text=effective_metadata_text(directory,binary_source=source)
                    policy=json.loads(text)
                else:policy=json.loads(metadata.read_bytes())
            else:
                from amiga_reversing.disasm.target_metadata import (
                    TargetMetadata,
                    target_metadata_json_payload,
                )
                policy=target_metadata_json_payload(TargetMetadata(target_type='raw_binary',entry_register_seeds=()))
            from amiga_reversing.tools.definition_callable_imports import imports
            if imports(policy):raise ValueError('author callable imports only after authenticated canonical project admission')
            document,artifact,_=dc.migrate(source.path,policy,member=name,
                source_revision=legacy.revision,load_address=source.load_address,
                entry_address=member['context']['entrypoint'],capture_source_definitions=True,
                disk_owner_binding={'input_revision':plan['revision'],'owner':name})
            owned_bodies=artifact._definition_owned_bodies
            artifact.close()
            from .manual_actions import load_manual_projection
            from .restoration_current_notes import migrate
            if member['analysis'] is not None and member['analysis'].get('state'):
                with state_context(legacy,name):
                    projection=load_manual_projection(directory,binary_source=source)
                    document=migrate(document,projection)
                    from .restoration_legacy_audit import migrate as migrate_audit
                    document=migrate_audit(document,directory,projection)
            if member['kind']=='data' and document['definitions']['spans']:
                raise ValueError('data-only owner acquired executable instructions')
            current=stage.import_current(document,source.path,expected_parent=None,capture_type_inputs=True,owned_bodies=owned_bodies)
            owners[name]=current.revision
            if fault:fault('owner_staged')
        manifest=ProjectDefinitions.indexed(store,plan,owners)
        ProjectDefinitions(store.root,directory,project_root,manifest)
        if legacy.recover(paths)[0]!=values:raise ValueError('original media changed during admission')
        with store._lock(exclusive=True):
            if store._head_unlocked() is not None:raise ValueError('stale project admission')
            _publish(store,manifest,fault=fault)
        # Not used until authentication succeeds; no original bytes in this file.
        location.write_text(json.dumps(paths))
    return {'revision':manifest['revision'],'admission_seconds':time.perf_counter()-started,
            'one_time_history_read':True,'review_only':True}


def _open(directory, body, project_root, *, revision=None):
    from . import restoration_append as append
    if append.installed(directory):
        current=append.open_current(directory,body,project_root,selection=revision)
        if getattr(current.store,'project',None) is None:raise ValueError('accepted disk project required')
        project=current.store.project
        return project,project.callable_owner_values,current.store.media_paths
    project=ProjectDefinitions.open(_root(directory),directory,project_root,revision=revision)
    if project.record.get('tool_authority') is not None:
        from amiga_reversing.tools.definition_resources import current
        frame=current()
        if frame is not None:
            frame.bind_tool_authority(project.record['tool_authority'])
        else:
            # Private untimed oracle callers retain full mutable authentication.
            from . import c_backend
            from .sealed_native import admit as admit_tool
            c_backend.native_backend_identity(project_root)
            admit_tool(c_backend._cached_platform_file_dll(project_root),project.record['tool_authority'])
    if body.get('input_mode','media')=='member':
        if project.record.get('input_authority') is not None:
            raise ValueError('sealed media authority requires media input mode')
        member=body.get('member_id')
        if member not in project.plan.members:raise ValueError('member input requires exact member_id')
        values=project.plan.analysis_values(member,body)
        def check():
            if project.plan.analysis_values(member,body)!=values:raise ValueError('member input changed during operation')
        project.validate_inputs=check
        project.callable_owner_values=values
        return project,values,{}
    if body.get('input_mode','media')!='media' or body.get('member_paths'):
        raise ValueError('select exactly one input_mode: media or member')
    paths,location=_paths(directory,body,project_root)
    from amiga_reversing.disasm.authenticated_media import recover
    authority=project.record.get('input_authority')
    proof=recover(project.plan,paths,authority=authority)
    values=proof.values
    if authority is not None:paths=proof.paths
    project.validate_inputs=proof.check
    project.callable_owner_values=values
    return project,values,paths



def _set_input_authority(directory, body, project_root):
    """Explicit metadata-only transition; raw media never enters the checkpoint."""
    from amiga_reversing.disasm.authenticated_media import recover
    from amiga_reversing.tools.definition_resources import before_publish
    project=ProjectDefinitions.open(_root(directory),directory,project_root)
    if set(body)-{'operation','input_authority','expected_revision','media_paths','input_mode'}:
        raise ValueError('unsupported input authority transition parameters')
    expected=body.get('expected_revision')
    if expected!=project.revision:
        raise ValueError('stale input authority transition')
    if project.record['schema'] not in (SCHEMA,PINNED_MEDIA_SCHEMA,PINNED_TOOL_SCHEMA):
        raise ValueError('migrate project definitions before pinning media')
    kind=body['input_authority']
    if kind not in ('mutable','sealed_media_v1','sealed_media_tool_v1') or body.get('input_mode','media')!='media':
        raise ValueError('choose explicit mutable, sealed_media_v1 or sealed_media_tool_v1 authority')
    paths,_=_paths(directory,body,project_root)
    # Both directions authenticate mutable aliases at the transition. Warm
    # sealed operations later promise revision identity, not alias currency.
    mutable=recover(project.plan,paths)
    record={k:v for k,v in project.record.items() if k not in ('revision','input_authority','tool_authority')}
    if kind in ('sealed_media_v1','sealed_media_tool_v1'):
        authority={'kind':'sealed_media_v1','input_revision':project.plan.revision,
                   'input_binding_sha256':project.record['inputs']['sha256']}
        pin=recover(project.plan,paths,authority=authority)
        pin.check()
        record.update(schema=PINNED_MEDIA_SCHEMA,input_authority=authority)
        if kind=='sealed_media_tool_v1':
            from . import c_backend
            from .sealed_native import admit as admit_tool
            from amiga_reversing.tools import definition_resources as resources
            dll=c_backend._cached_platform_file_dll(project_root)
            identity=c_backend.native_backend_identity(project_root)
            if not getattr(dll,'_amiga_immutable_image',False) or dll._amiga_image_fd is None:
                raise ValueError('sealed native authority unavailable; keep mutable authority')
            descriptor={'kind':'sealed_native_v1','sha256':identity['sha256'],
                        'size':os.fstat(dll._amiga_image_fd).st_size}
            admit_tool(dll,descriptor)
            # Explicit whole-project admission, never repeated by an owner save.
            for revision in project.manifest['owners'].values():
                owner=json.loads(resources.read(project.store.path(revision),category='owner-root'))
                if owner['header']['backend_sha256']!=descriptor['sha256']:
                    raise ValueError('project owner decoder differs from native authority')
            record.update(schema=PINNED_TOOL_SCHEMA,tool_authority=descriptor)
    else:
        record['schema']=SCHEMA
    candidate=dc.seal(record)
    ProjectDefinitions(project.store.root,directory,project_root,candidate)
    with project.store._lock(exclusive=True):
        if project.store._head_unlocked()!=expected:
            raise ValueError('stale input authority publication')
        mutable.check()
        before_publish()
        _publish(project.store,candidate)
    return candidate['revision'], pin if kind in ('sealed_media_v1','sealed_media_tool_v1') else mutable


def _envelope(project,*,inventory=False):
    value={'revision':project.revision,'subject_revision':project.revision,
           'authority':'current_definitions_review_v1',
           'input_authority':project.record.get('input_authority',{'kind':'mutable'}),
           'tool_authority':project.record.get('tool_authority',{'kind':'mutable'})}
    if inventory:
        value['owners']=dict(project.manifest['owners'])
        value['linked_views']=(project.plan.linked_views() if hasattr(project.plan,'linked_views') else
            {k:{'owner':project.plan.owner(k)[0],'offset':project.plan.owner(k)[1]}
             for k,v in project.plan.members.items() if v['source'] is None})
    return value


def _selected(project, values, body):
    member=body.get('member_id')
    if member not in project.plan.members:raise ValueError('exact disk member_id required')
    owner,bias=project.plan.owner(member)
    source=project.plan._member_source(owner,values)
    current=project.open_owner(owner,source.path)
    # Existing normal semantic reducer needs the true source, not a child target.
    current.store.bound_source=source
    current.store.target_directory=project.directory
    return current,member,owner,bias


def _body(body,bias,size):
    value=dict(body)
    if 'source_offset' in value:
        offset=value['source_offset']
        if type(offset) is not int or not 0<=offset<size:raise ValueError('source offset outside selected disk view')
        value['source_offset']=offset+bias
    if 'end_offset' in value:
        end=value['end_offset']
        if type(end) is not int or not 0<end<=size:raise ValueError('end offset outside selected disk view')
        value['end_offset']=end+bias
    return value


def _render_owner(project,values,name):
    from amiga_reversing.disasm.source_package import build_source_package
    from amiga_reversing.tools.source_definition_records import source_resource
    source=project.plan._member_source(name,values)
    current=project.open_owner(name,source.path)
    with source_resource(current,source.path) as artifact:
        native=artifact.source_package_payload(256)
        text=native['source_text'] if native is not None else artifact.inline_source_text_with_profile()[0]
    # Native assets use the existing package attachment path, including
    # declaration fixups and exact original span admission.
    from amiga_reversing.disasm.source_export import _attach_native_source_package
    metadata_identity=(current.owner_revision if getattr(current.store,'backend',None)=='append-first' else dc.sha(dc.canonical({k:v for k,v in current.manifest['groups'].items() if not k.startswith('predicate_reviews/')})))
    payload={'source_text':text,'filename':name+'.s','target':name,'assembler_profile':'vasm',
             'metadata_hash':metadata_identity,
             'target_identity_sha256':current.manifest['header']['input']['sha256'],'header':''}
    if native is not None:
        _attach_native_source_package(payload,native,minimum_asset_size=256,
            include_root=project.project_root/'ext/amiga_includes/ndk_2.0/include')
        return payload['package']
    return build_source_package(payload,[],256)


def _render(project,values):
    packages={name:_render_owner(project,values,name) for name in project.manifest['owners']}
    project.fresh()
    return compose_source_package(project.plan.full_manifest() if hasattr(project.plan,'full_manifest') else project.plan.manifest,packages)

@resource_scoped
def export(directory,target_id,parameters,*,project_root,current=None):
    LOADED_SOURCE.require_current()
    from amiga_reversing.disasm.source_package import validate_source_package
    if set(parameters)-{'revision','assembler_profile','binary_assets','minimum_asset_size','structure_macros'}:
        raise ValueError('unsupported current disk export options')
    if parameters.get('assembler_profile','vasm')!='vasm' or parameters.get('structure_macros','false') not in (False,'false'):
        raise ValueError('current disk source uses canonical vasm output')
    if parameters.get('minimum_asset_size',256) not in (256,'256'):
        raise ValueError('current disk export currently uses canonical 256-byte asset admission')
    if 'binary_assets' in parameters and parameters['binary_assets'] not in (True,'true'):
        raise ValueError('current disk export is a complete source/assets package')
    from . import restoration_append as append
    if current is not None or append.installed(directory):
        current=current or append.open_current(directory,{},project_root,selection=parameters.get('revision'))
        project=current.store.project;values=project.callable_owner_values;paths=current.store.media_paths
    else:
        project,values,paths=_open(directory,{},project_root,revision=parameters.get('revision'))
    package=_render(project,values)
    files=validate_source_package(package)
    project.validate_inputs()
    return {**_envelope(project),'source_text':files[package['manifest']['source']].decode(),
            'package':package,'filename':target_id+'-vasm.s','assembler_profile':'vasm',
            'semantic_analysis_runs':0,'scope':'whole_disk_set_source_package','non_verification':True}


def _root_pin(subject):
    from amiga_reversing.tools.definition_root_selection import subject_pin
    return subject_pin(subject)


def _verify(project,values,paths,target_id,*,output=None,source_directory=None):
    """One frozen renderer/independent gate; build retains its private outputs."""
    from amiga_reversing.disasm import restoration_verification as verification
    package=_render(project,values)
    publication=None
    if source_directory is not None:
        from .restoration_source_publication import load
        package,publication=load(source_directory,project,package)
    def rebuild(destination):
        return project.plan.build_snapshot(destination,paths,package,
            frozen_revision=project.revision,validate_subject=project.fresh,
            vasm=project.project_root/'tools/vasmm68k_mot.exe')
    if output is None:
        with tempfile.TemporaryDirectory(prefix='restore-current-disk-proof-') as folder:
            proof=rebuild(Path(folder)/'rebuilt')
    else:
        # The canonical builder enforces a fresh private destination, assembles
        # both ways and independently re-decodes every physical placement.
        proof=rebuild(output)
    return verification._persist(target_id,{'target_id':target_id,
        'subject_revision':project.revision,'definition_root_pin':_root_pin(project),'current_owner_revisions':dict(project.manifest['owners']),
        'source_package_sha256':package['sha256'],**({'source_publication':publication} if publication is not None else {}),'input_authority':project.record.get('input_authority',{'kind':'mutable'}),'tool_authority':project.record.get('tool_authority',{'kind':'mutable'}),**proof,'kind':'current_definition_disk_build','exact':True,
        'analysis_scope':'canonical_owner_local','cross_owner_semantic_completeness':'not_verified'},project_root=project.project_root)


def build(project,values,paths,target_id,body):
    if set(body)-{'operation','expected_revision','media_paths','input_mode','output','source_directory'}:
        raise ValueError('whole-media build does not accept member selection or extra options')
    if not isinstance(body.get('expected_revision'),str) or body['expected_revision']!=project.revision:
        raise ValueError('build requires exact expected_revision of the frozen project')
    if body.get('input_mode','media')!='media':
        raise ValueError('whole-media build requires authenticated original media')
    if not isinstance(body.get('output'),str) or not body['output']:
        raise ValueError('build requires a fresh private output directory')
    if 'source_directory' in body and (not isinstance(body['source_directory'],str) or not body['source_directory']):
        raise ValueError('source_directory must name a frozen source publication')
    result=_verify(project,values,paths,target_id,output=body['output'],source_directory=body.get('source_directory'))
    return {**result,**_envelope(project),'frozen_revision':project.revision}


def regenerate(project,values,body):
    if set(body)-{'operation','expected_revision','media_paths','input_mode','member_id','output'}:
        raise ValueError('unsupported frozen source regeneration options')
    if body.get('expected_revision')!=project.revision or body.get('input_mode','media')!='media':
        raise ValueError('regenerate requires frozen project revision and authenticated original media')
    if not isinstance(body.get('output'),str) or not body['output']:
        raise ValueError('regenerate requires an explicit fresh private output directory; no in-place legacy refresh')
    _selected(project,values,body)
    project.plan._private_build_output(body['output'],create=False)
    from .restoration_source_publication import publish
    result=publish(project,_render(project,values),body['output'])
    return {**result,**_envelope(project),'frozen_revision':project.revision}


def _source_producer():
    from . import c_backend,source_export,source_package
    from amiga_reversing.tools import source_definition_records
    return {module.__name__:module.LOADED_SOURCE.require_current()
        for module in (c_backend,source_export,source_package,source_definition_records)}


def _closed_assembly_inputs(files):
    # SDK/application includes are not admitted original/definition inputs.
    # Without an assembler dependency inventory, do not presume their closure.
    return all(f.get('kind') in {'source','asset'} or
        f.get('kind')=='include' and f.get('provenance')=='native-platform-symbol-contracts' for f in files)


def _assembly_files(inputs):
    return inputs.get('manifest',{}).get('files',[])


def _verify_member(project,values,body,target_id,normal,*,assembly=None):
    if set(body)-{'operation','expected_revision','input_mode','member_paths','media_paths','member_id'}:
        raise ValueError('unsupported current member verification options')
    from amiga_reversing.disasm import restoration_verification as verification
    owns_assembly=assembly is None
    producer=_source_producer() if owns_assembly else assembly.tools['source_producer']
    current,member,owner,_=_selected(project,values,body)
    package=_render_owner(project,values,owner)
    # Frozen original definitions supply coordinates and all linked aliases. The
    # full owner is assembled (including opaque bytes and relocations); narrower
    # source spans are not certified by the assembler's flat-byte interface.
    with contextlib.ExitStack() as stack:
        if assembly is None:
            plan=project.plan
            assembly=stack.enter_context(plan.assembly_inputs(project.project_root/'tools/vasmm68k_mot.exe'))
            assembly.tools['source_producer']=producer
        plan=assembly.plan
        assembly.select(owner)
        folder=stack.enter_context(tempfile.TemporaryDirectory(prefix='restore-current-component-proof-'))
        built,builds=plan._assemble_members(Path(folder),values,{owner},
            vasm=project.project_root/'tools/vasmm68k_mot.exe',owner_package=package,assembly=assembly)
        assembly.check_tools()
    if owns_assembly and _source_producer()!=producer:
        raise ValueError('source producer changed during component assembly')
    project.validate_inputs();project.fresh(owners=[owner])
    from amiga_reversing.tools.definition_resources import before_publish
    before_publish()
    # Preserve the existing frozen-payload consumer contract. This receipt is
    # assembled-byte evidence, not a replay or another source renderer.
    member_target=target_id+'__member__'+owner
    rebuilt_path=verification._directory(member_target,project_root=project.project_root)/(builds[owner]['sha256']+'.bin')
    rebuilt_path.write_bytes(built[owner])
    member_proof=verification._persist(member_target,{
        'kind':'verification','target_id':member_target,
        'subject_revision':current.revision,'status':'exact','exact':True,'framework_exact':True,
        'current_definition_identity':normal._verification_identity(current),
        'definition_root_pin':_root_pin(current),
        'output_sha256':builds[owner]['sha256'],'rebuilt_path':str(rebuilt_path),
        'source_package_sha256':package['sha256'],
        'verification_scope':'whole_component','runtime':'not tested'})
    result={'target_id':target_id,'subject_revision':project.revision,
        'definition_root_pin':_root_pin(project),'owner_root_pin':_root_pin(current),'canonical_owner':owner,
        'owner_revision':getattr(current,'owner_revision',current.revision),'kind':'current_definition_disk_member_build',
        'analysis_scope':'canonical_owner_local','cross_owner_semantic_completeness':'not_verified',
        'source_package_sha256':package['sha256'],'verification_scope':'member','input_mode':body.get('input_mode','media'),
        'assembled_source_bounds':[0,assembly.members[owner]['size']],
        'owner_context':assembly.members[owner]['context'],'input_revision':assembly.input_revision,
        'assembly_tools':assembly.tools,
        'reusable_input_closure':_closed_assembly_inputs(_assembly_files(builds[owner]['assembly_inputs'])),
        'verification_implementation_sha256':LOADED_SOURCE.require_current(),
        'input_authority':project.record.get('input_authority',{'kind':'mutable'}),
        'tool_authority':project.record.get('tool_authority',{'kind':'mutable'}),
        'media_verification':'not_performed','media_exact':None,'all_placement_coverage':None,'runtime':'not tested',
        'exact':True,'members':builds,'member_verification_id':member_proof['receipt_id']}
    saved=verification._persist(target_id,result,project_root=project.project_root)
    return {**saved,**_envelope(project),'member_id':member,'frozen_revision':project.revision}


def _component_evidence(project,assembly,target_id,owner,revision,receipt_id):
    from .restoration_verification import load_receipt
    evidence=load_receipt(target_id,receipt_id,project_root=project.project_root)
    assembly.select(owner)
    member=assembly.members[owner]
    if (evidence.get('kind')!='current_definition_disk_member_build' or evidence.get('exact') is not True
            or evidence.get('analysis_scope')!='canonical_owner_local'
            or evidence.get('cross_owner_semantic_completeness')!='not_verified'
            or evidence.get('canonical_owner')!=owner or evidence.get('owner_revision')!=revision
            or evidence.get('input_revision')!=assembly.input_revision
            or evidence.get('owner_context')!=member['context']
            or evidence.get('assembled_source_bounds')!=[0,member['size']]
            or evidence.get('assembly_tools')!=assembly.tools
            or evidence.get('verification_implementation_sha256')!=LOADED_SOURCE.require_current()
            or evidence.get('input_authority')!=project.record.get('input_authority',{'kind':'mutable'})
            or evidence.get('tool_authority')!=project.record.get('tool_authority',{'kind':'mutable'})):
        raise ValueError('stale component evidence: owner, definitions, input, context or assembly tools differ')
    from amiga_reversing.tools.definition_root_selection import receipt_selection
    selection=receipt_selection(project.store,evidence['subject_revision'],evidence.get('definition_root_pin'))
    frozen=(project.at(project.store.resolve(selection)) if hasattr(project,'at') else
        ProjectDefinitions.open(project.store.root,project.directory,project.project_root,revision=selection))
    if frozen.manifest['owners'].get(owner)!=revision:raise ValueError('component root pin has wrong canonical owner')
    if hasattr(project,'at'):
        pin=receipt_selection(project.store,evidence['subject_revision'],evidence.get('owner_root_pin'))
        bound=project.at(project.store.resolve(pin))
        if bound.manifest['owners'].get(owner)!=revision or bound.open_owner(owner).manifest['header']['member']!=owner:
            raise ValueError('component owner root pin has wrong owner')
    else:
        raw,_=project.store.read_root(receipt_selection(project.store,revision,evidence.get('owner_root_pin')))
        if json.loads(raw).get('header',{}).get('member')!=owner:raise ValueError('component owner root pin has wrong owner')
    expected={owner,*[name for name,_,_ in assembly.aliases[owner]]}
    if set(evidence.get('members',{}))!=expected:
        raise ValueError('incomplete component alias coverage')
    for name in expected:
        record=evidence['members'][name];original=assembly.members[name]
        if record.get('sha256')!=original['sha256'] or record.get('bytes')!=original['size']:
            raise ValueError('component evidence differs from authenticated original')
    built=evidence['members'][owner]
    inputs=built.get('assembly_inputs',{})
    from .source_package import validate_source_package_manifest
    validate_source_package_manifest(inputs.get('manifest',{}),evidence.get('source_package_sha256'))
    files=_assembly_files(inputs)
    if evidence.get('reusable_input_closure') is not True or not _closed_assembly_inputs(files):
        raise ValueError('unclosed component assembly inputs; use full verification or admit the external dependencies')
    if inputs.get('source')!=member['source']:
        raise ValueError('component source placement differs from exported composition; full verification required')
    if (built.get('native_exact') is not True or built.get('vasm_exact') is not True
            or built.get('assembly_tools')!=assembly.tools
            or inputs.get('source_package_sha256')!=evidence.get('source_package_sha256')
            or not files or inputs.get('source') not in {f['path'] for f in files}):
        raise ValueError('component evidence lacks exact assembly input/tool binding')
    for name,bias,size in assembly.aliases[owner]:
        alias=evidence['members'][name]
        if alias.get('owner')!=owner or alias.get('offset')!=bias or alias.get('bytes')!=size:
            raise ValueError('component evidence has changed alias placement')
    return evidence


def _file_ancestors(path):
    parts=path.split('/')
    return ['/'.join(parts[:n]) for n in range(1,len(parts))]


def _change_file_index(index,owner,files,*,remove):
    """Update exact file/ancestor cells in the existing immutable index.

    Disjoint ownership is the admitted scope. Directory counters make a
    file-versus-directory conflict a bounded lookup, including absent cells.
    """
    for file in files:
        path=file['path'].lower();key='f:'+path
        expected={'owner':owner,'file':file}
        if remove:
            if index.get(key)!=expected:raise ValueError('source inventory differs from prior component evidence')
            index=index.without_value(key)
        else:
            if index.get(key) is not None or index.get('d:'+path,0):
                raise ValueError('Duplicate or reserved package path')
            if any(index.get('f:'+parent) is not None for parent in _file_ancestors(path)):
                raise ValueError('Package file/directory path collision')
            index=index.with_value(key,expected)
        for parent in _file_ancestors(path):
            key='d:'+parent;count=index.get(key,0)+( -1 if remove else 1 )
            if count<0:raise ValueError('invalid source-directory contribution')
            index=index.with_value(key,count) if count else index.without_value(key)
    return index


def _verify_components(project,values,body,target_id,normal):
    """Replace the exact changed part of an already complete frozen proof.

    The previous proof covers its exact authenticated owner-index root. Index
    delta comparison proves all other bindings unchanged; it does not reopen
    their certificates or replay a proof chain. Retrieval/file indexes are
    existing immutable-store artifacts, never authoring authority.
    """
    from . import restoration_verification as verification
    from amiga_reversing.tools.definition_project_index import OwnerIndex
    from .source_package import SCHEMA as package_schema,validate_source_package_manifest,_json as package_manifest_bytes
    allowed={'operation','scope','expected_revision','media_paths','input_mode',
             'base_verification_id','component_verification_ids'}
    if set(body)-allowed or body.get('input_mode','media')!='media':
        raise ValueError('component-set verification requires a complete authenticated media scope')
    if body.get('expected_revision')!=project.revision:
        raise ValueError('component-set verification requires an explicit frozen revision')
    plan=project.plan
    if not hasattr(plan,'assembly_record'):
        raise ValueError('explicit indexed assembly-binding migration required')
    with plan.assembly_inputs(project.project_root/'tools/vasmm68k_mot.exe') as assembly:
        assembly.tools['source_producer']=_source_producer()
        owners=project.manifest['owners'];base_id=body.get('base_verification_id')
        old_records={};checked=0
        if base_id is None:
            names=sorted(plan.assembly_names())
            if set(owners)!=set(names):raise ValueError('incomplete canonical project ownership')
            affected=names;covered=len(names);file_count=0
            receipts=OwnerIndex.create(project.store.root,{})
            inventory=OwnerIndex.create(project.store.root,{})
        else:
            base=verification.load_receipt(target_id,base_id,project_root=project.project_root)
            if (base.get('kind')!='current_definition_component_set' or base.get('schema')!='restore-component-set-v2'
                    or base.get('exact') is not True or base.get('complete_components') is not True
                    or base.get('analysis_scope')!='canonical_owner_local'
                    or base.get('cross_owner_semantic_completeness')!='not_verified'
                    or base.get('input_identity')!=project.record['inputs']
                    or base.get('assembly_tools')!=assembly.tools
                    or base.get('input_authority')!=project.record.get('input_authority',{'kind':'mutable'})
                    or base.get('tool_authority')!=project.record.get('tool_authority',{'kind':'mutable'})
                    or base.get('verification_implementation_sha256')!=LOADED_SOURCE.require_current()):
                raise ValueError('stale component-set evidence: composition, input, authority or tools differ; bootstrap older proof formats explicitly')
            from amiga_reversing.tools.definition_root_selection import receipt_selection
            selection=receipt_selection(project.store,base['subject_revision'],base.get('definition_root_pin'))
            previous=(project.at(project.store.resolve(selection)) if hasattr(project,'at') else
                ProjectDefinitions.open(project.store.root,project.directory,project.project_root,revision=selection))
            if previous.record['inputs']!=project.record['inputs']:
                raise ValueError('component composition changed; full verification or new admission required')
            # This is the proof's coverage domain, not an unauthenticated count
            # or a caller-selected list. Omitting any owner changes this root.
            if base.get('verified_owner_index')!=previous.record['owners']:
                raise ValueError('incomplete base component evidence: owner coverage root differs')
            before=previous.manifest['owners']
            affected=before.changed_keys(owners)
            if any(name not in owners or name not in before for name in affected):
                raise ValueError('canonical composition changed; explicit full bootstrap required')
            covered=base['covered_owner_count'];file_count=base['covered_file_count']
            receipts=OwnerIndex(project.store.root,base['component_receipts'])
            inventory=OwnerIndex(project.store.root,base['source_file_inventory'])
            for name in affected:
                old_records[name]=_component_evidence(project,assembly,target_id,name,before[name],receipts[name]);checked+=1
        supplied=body.get('component_verification_ids')
        if supplied is not None and (not isinstance(supplied,dict) or set(supplied)!=set(affected)):
            raise ValueError('incomplete affected component evidence: exact canonical delta required')
        # Retract every changed owner's old namespace before admitting any new
        # files, so a valid rename between affected owners composes atomically.
        for name,record in old_records.items():
            files=_assembly_files(record['members'][name]['assembly_inputs'])
            inventory=_change_file_index(inventory,name,files,remove=True);file_count-=len(files)
        assembled=[];changed={}
        for name in affected:
            if supplied is None:
                evidence=_verify_member(project,values,{'operation':'verify_member','member_id':name,'input_mode':'media'},
                    target_id,normal,assembly=assembly)
                identifier=evidence['receipt_id'];assembled.append(name)
            else:identifier=supplied[name]
            record=_component_evidence(project,assembly,target_id,name,owners[name],identifier);checked+=1
            files=_assembly_files(record['members'][name]['assembly_inputs'])
            mini={'schema':package_schema,'source':assembly.members[name]['source'],'files':files}
            validate_source_package_manifest(mini,dc.sha(package_manifest_bytes(mini)))
            inventory=_change_file_index(inventory,name,files,remove=False);file_count+=len(files)
            receipts=receipts.with_value(name,identifier);changed[name]=identifier
        assembly.check_tools();assembly.check_plan()
        if _source_producer()!=assembly.tools['source_producer']:
            raise ValueError('source producer changed during component composition')
        project.validate_inputs();project.fresh(owners=affected)
        result={'schema':'restore-component-set-v2','kind':'current_definition_component_set',
            'target_id':target_id,'subject_revision':project.revision,'definition_root_pin':_root_pin(project),'input_identity':project.record['inputs'],
            'input_revision':assembly.input_revision,'assembly_tools':assembly.tools,
            'verification_implementation_sha256':LOADED_SOURCE.require_current(),
            'input_authority':project.record.get('input_authority',{'kind':'mutable'}),
            'tool_authority':project.record.get('tool_authority',{'kind':'mutable'}),
            'verification_scope':'canonical_components','exact':True,'complete_components':True,
            'analysis_scope':'canonical_owner_local','cross_owner_semantic_completeness':'not_verified',
            'media_verification':'not_performed','media_exact':None,'all_placement_coverage':None,'runtime':'not tested',
            'verified_owner_index':project.record['owners'],'covered_owner_count':covered,'covered_file_count':file_count,
            'component_receipts':receipts.descriptor,'changed_component_receipts':changed,
            'source_file_inventory':inventory.descriptor,'affected_canonical_owners':sorted(affected),
            'reused_owner_count':covered-len(affected),'assembled_canonical_owners':assembled,
            'linked_views':assembly.linked,'verification_work':{**assembly.work,'owners_assembled':len(assembled),
                'input_manifest_materializations':0,'component_evidence_records_checked':checked},
            **({'base_verification_id':base_id} if base_id is not None else {})}
    from amiga_reversing.tools.definition_resources import before_publish
    before_publish()
    return verification._persist(target_id,result,project_root=project.project_root)


def _review_identity(project,current,owner,body):
    from .restoration_current import _verification_identity
    member=body['member_id'];_,bias=project.plan.owner(member)
    return {'owner_identity':_verification_identity(current),'canonical_owner':owner,
        'selected_member_id':member,'source_bounds':[bias,bias+project.plan.members[member]['size']],
        'project_inputs_sha256':dc.sha(dc.canonical(project.manifest['inputs']))}


_REVIEW_ROUTING={'member_id','media_paths','input_mode','member_paths'}


def _complete_build_evidence(project,proof):
    """Consume all claimed proof participants against the admitted input root.

    This is explicit whole-media proof validation, not an ordinary selected
    read or another build. No media payload, decoder or native solver runs.
    A content address authenticates a receipt's bytes, not its completeness.
    """
    coverage=proof.get('coverage',{});members=proof.get('members',{});media=proof.get('media',{})
    def refuse():raise ValueError('incomplete_verification: all admitted media/member coverage is required')
    if coverage.get('complete') is not True or coverage.get('independent_redecode') is not True:refuse()
    if set(members)!=set(project.plan.members) or set(media)!={m['id'] for m in project.plan.manifest['media']}:refuse()
    for item in project.plan.manifest['media']:
        row=media[item['id']]
        if row.get('sha256')!=item['sha256'] or row.get('whole_file_exact') is not True or row.get('codec_receipt',{}).get('redecoded') is not True:refuse()
    for name,row in members.items():
        item=project.plan.members[name];owner,bias=project.plan.owner(name)
        if row.get('sha256')!=item['sha256'] or row.get('bytes')!=item['size']:refuse()
        if item['source'] is not None:
            if row.get('kind')!='independent_assembly' or row.get('native_exact') is not True or row.get('vasm_exact') is not True:refuse()
        elif (row.get('kind')!='assembled_owner_slice' or row.get('owner')!=owner or row.get('offset')!=bias or row.get('separate_analysis_owner') is not False):refuse()
    direct=coverage.get('direct_placements',[]);embedded=coverage.get('embedded_placements',[])
    full_media=project.plan.full().manifest['media'] if hasattr(project.plan,'full') else project.plan.manifest['media']
    expected={(m['id'],file,name) for m in full_media for file,name in m['outputs'].items()}
    if len(direct)!=len(expected) or {(r.get('media'),r.get('file'),r.get('member')) for r in direct}!=expected:refuse()
    if {r.get('member') for r in direct+embedded}!=set(members):refuse()
    for row in direct+embedded:
        name=row['member'];item=project.plan.members[name];owner,bias=project.plan.owner(name)
        if (row.get('assembly_owner')!=owner or row.get('sha256')!=item['sha256'] or row.get('size')!=item['size'] or
                row.get('source_offset_bias',row.get('owner_source_offset'))!=bias or not row.get('spans')):refuse()


def _review(project,current,owner,body,target_id,*,batch=False):
    from . import restoration_current_reviews as reviews
    from . import restoration_verification as verification
    verification.LOADED_SOURCE.require_current()
    ids,reason=reviews.request(body,batch=batch,routing=_REVIEW_ROUTING)
    identity=_review_identity(project,current,owner,body)
    with project.store._lock(exclusive=False):
        if project.current_head()['revision']!=project.revision:raise ValueError('stale_revision: review project moved')
        proof=verification.load_receipt(target_id,body.get('verification_id'),project_root=project.project_root)
        if (proof.get('kind')!='current_definition_disk_build' or proof.get('exact') is not True
                or proof.get('subject_revision')!=project.revision
                or proof.get('current_owner_revisions')!=project.manifest['owners']
                or proof.get('definition_root_pin')!=_root_pin(project)):
            raise ValueError('stale_verification: receipt does not match complete current project')
        _complete_build_evidence(project,proof)
        reviews.selections(current,ids,bounds=identity['source_bounds'])
        project.validate_inputs();project.fresh()
        if getattr(current.store,'backend',None)=='append-first':
            from .restoration_current import _check_current_inspect
            _check_current_inspect(current)
        return reviews.publish(target_id,project.revision,identity,ids,reason,proof,batch=batch,disk=True,project_root=project.project_root)


@resource_scoped
def catalog(directory,target_id,parameters,*,project_root):
    """Use the normal source catalog on one authenticated canonical owner.

    Inspect locators already name canonical source coordinates. Never rebase
    them twice or let a linked view select bytes outside its declared extent.
    """
    LOADED_SOURCE.require_current()
    from amiga_reversing.disasm import restoration_current as normal
    if set(parameters)-{'context','locator','locators','member_id'}:
        raise ValueError('unsupported current disk catalog parameters')
    if parameters.get('context') not in {'row','range'}:
        raise ValueError('current disk source catalog requires row or range context')
    project,values,_=_open(directory,parameters,project_root)
    current,member,owner,bias=_selected(project,values,parameters)
    result=normal._catalog(current,target_id+':'+owner,parameters,
        source_bounds=(bias,bias+project.plan.members[member]['size']))
    project.validate_inputs()
    return {**result,**_envelope(project),'member_id':member,'canonical_owner':owner,
            'owner_revision':current.revision,'view_source_bias':bias}


@resource_scoped
def execute(directory,target_id,body,*,project_root):
    LOADED_SOURCE.require_current()
    from amiga_reversing.disasm import restoration_current as normal
    from amiga_reversing.disasm import restoration_current_semantics as semantics
    admission=None
    if 'input_authority' in body:
        if body.get('operation')!='state' or body.get('migrate_current_definitions'):
            raise ValueError('input authority is a separate explicit state transition')
        authority_transition=_set_input_authority(directory,body,project_root)
        body={k:v for k,v in body.items() if k not in ('input_authority','expected_revision')}
    if body.get('operation')=='state' and body.get('migrate_current_definitions') is True:
        if is_current(directory):
            from amiga_reversing.tools.definition_projects import migrate_project
            existing,values,_=_open(directory,body,project_root)
            admission=migrate_project(existing,expected_revision=body.get('expected_revision'),owner_values=values)
            # The request pins the migration's parent; subsequent dispatch
            # observes the atomically published new root, not a stale edit.
            body={k:v for k,v in body.items() if k!='expected_revision'}
        else:
            admission=admit(directory,body,project_root=project_root)
    project,values,paths=_open(directory,body,project_root)
    if 'expected_revision' in body and body['expected_revision']!=project.revision:
        raise ValueError('stale_revision: refresh the compound disk project')
    operation=body.get('operation')
    if operation=='state' and 'member_id' not in body:
        if 'job_id' in body:raise ValueError('disk semantic job state requires canonical member_id')
        return {**_envelope(project,inventory=True),'ready':True,'admission':admission,'semantic_analysis_runs':0}
    if operation=='build':
        return build(project,values,paths,target_id,body)
    if operation=='regenerate':
        return regenerate(project,values,body)
    if operation=='verify' and body.get('input_mode')=='member':
        raise ValueError('full-media verification requires authenticated original media, not member inputs')
    if operation=='verify_member':
        if body.get('input_mode','media') not in {'media','member'}:raise ValueError('invalid component proof input mode')
        return _verify_member(project,values,body,target_id,normal)
    if operation=='verify':
        if body.get('scope')=='components':
            return {**_verify_components(project,values,body,target_id,normal),**_envelope(project),'frozen_revision':project.revision}
        if set(body)&{'scope','base_verification_id','component_verification_ids'}:
            raise ValueError('unsupported verification scope')
        result=_verify(project,values,paths,target_id)
        return {**result,**_envelope(project),'frozen_revision':project.revision}
    if operation=='query' and body.get('kind')=='source_diff':
        from amiga_reversing.tools.definition_source_diff import compare
        if set(body)-{'operation','kind','base_revision','revision','expected_revision','member_id','media_paths'}:
            raise ValueError('unsupported source diff filter')
        if not isinstance(body.get('base_revision'),str) or not isinstance(body.get('revision'),str):
            raise ValueError('source diff requires two explicit immutable project revisions')
        before=ProjectDefinitions.open(_root(directory),directory,project_root,revision=body['base_revision'])
        after=ProjectDefinitions.open(_root(directory),directory,project_root,revision=body['revision'])
        if before.manifest['inputs']!=project.manifest['inputs'] or after.manifest['inputs']!=project.manifest['inputs']:
            raise ValueError('source diff project input ownership changed')
        if any(snapshot.record.get(key)!=project.record.get(key) for snapshot in (before,after)
               for key in ('input_authority','tool_authority')):
            raise ValueError('source diff authority changed; compare within one explicit authority')
        for snapshot in (before,after):
            snapshot.validate_inputs=project.validate_inputs
            snapshot.callable_owner_values=values
        old,member,owner,bias=_selected(before,values,body)
        new,_,_,_=_selected(after,values,body)
        result=compare(old,new,base_revision=before.revision,revision=after.revision)
        return {**result,**_envelope(after),'member_id':member,'canonical_owner':owner,'view_source_bias':bias,
                'owner_revision':new.revision,'base_owner_revision':old.revision}
    current,member,owner,bias=_selected(project,values,body)
    selected=_body(body,bias,project.plan.members[member]['size'])
    if operation in {'interpret','interpret_batch'}:
        entries=selected.get('entries') if operation=='interpret_batch' else [selected]
        if not isinstance(entries,list) or any(not isinstance(e,dict) for e in entries):
            raise ValueError('disk semantic edit requires owner-scoped entries')
        for entry in entries:
            normal._check_source_context_bounds(entry.get('context'),
                (bias,bias+project.plan.members[member]['size']))
    if 'expected_revision' in selected:selected['expected_revision']=current.revision
    scoped=target_id+':'+owner
    target_context={'kind':'target','canonical_owner':owner,'owner_revision':current.revision}
    def target_intent(entry):
        if entry.get('command_id') in semantics.COMMANDS:
            if entry.get('context')!=target_context:
                raise ValueError('wrong_owner_or_stale_context: obtain this canonical owner target context')
            return {**entry,'context':{'kind':'target'}}
        return entry
    if operation=='interpret':selected=target_intent(selected)
    if operation=='interpret_batch':
        if not isinstance(selected.get('entries'),list):raise ValueError('disk semantic batch needs owner-scoped entries')
        selected={**selected,'entries':[target_intent(e) for e in selected['entries']]}
    if operation=='state':
        job=semantics.job(current,body.get('job_id'))
        result={'ready':True,'job':job,'semantic_analysis_runs':0}
    elif operation=='probe':
        from .restoration_probe_source import FrozenProbeSource
        from . import restoration_verification as verification
        if set(body)-{'operation','expected_revision','member_id','media_paths','input_mode','question','scenario','verification_id'}:
            raise ValueError('unsupported canonical disk machine probe options')
        if member!=owner or bias or project.plan.members[member]['size']!=len(current.raw):
            raise ValueError('machine probe requires the complete canonical code owner, not a linked slice')
        if body.get('expected_revision')!=project.revision:
            raise ValueError('stale or missing machine probe revision')
        provider=FrozenProbeSource(current,target_id,project.revision,owner=owner,project=project)
        saved=verification.load_receipt(target_id,body.get('verification_id'))
        result=verification.run_probe(target_id,project.revision,body.get('question'),body.get('scenario'),saved,
            current=current,frozen_source=provider)
        result.update(frozen_revision=project.revision,is_current=project.store.resolve_head()==project.revision)
    elif operation=='inspect':
        if body.get('include_outgoing_references') and body.get('expected_revision')!=project.revision:
            raise ValueError('stale_revision: composite inspect requires exact project revision')
        result=normal._inspect(current,scoped,selected)
        result['comment']=normal._comment(current,selected['source_offset'])
        result['target_context']=target_context
    elif operation=='history':
        from .restoration_legacy_audit import history
        # Pagination is bound to the project revision and exact selected view,
        # while the captured records belong only to its canonical owner.
        result=history(current,body,subject_revision=project.revision,
            routing={'member_id','media_paths','input_mode','member_paths'})
    elif operation=='plan_local_scopes':
        from . import restoration_current_scopes as scopes
        revision=scopes.validate_request(selected,owner,routing={'member_id','media_paths','input_mode','member_paths'})
        namespace_project=ProjectDefinitions.open(_root(directory),directory,project_root,revision=revision)
        if namespace_project.manifest['inputs']!=project.manifest['inputs']:
            raise ValueError('wrong_namespace_binding: project input or ownership differs')
        namespace_project.validate_inputs=project.validate_inputs
        namespace_project.callable_owner_values=values
        namespace,_,namespace_owner,_=_selected(namespace_project,values,body)
        if namespace_owner!=owner:raise ValueError('wrong_owner: namespace canonical owner differs')
        result=scopes.plan(current,namespace,scoped,selected,owner=owner,subject=project.revision,
            bounds=(bias,bias+project.plan.members[member]['size']))
        with project.store._lock(exclusive=False):
            if project.current_head()['revision']!=project.revision:raise ValueError('stale_revision: project moved during planning')
            project.validate_inputs()
    elif operation=='allocation_plan':
        if bias or project.plan.members[member]['size']!=len(current.raw):
            raise ValueError('allocation planning requires the complete canonical owner view')
        result=normal._allocation_plan(current,{k:v for k,v in selected.items()
            if k not in {'member_id','media_paths','input_mode','member_paths'}})
        with project.store._lock(exclusive=False):
            if project.current_head()['revision']!=project.revision:
                raise ValueError('stale_revision: project moved during allocation planning')
            project.validate_inputs()
    elif operation=='interpret':result=normal._interpret(current,scoped,selected)
    elif operation=='interpret_batch':result=normal._semantic_batch(current,scoped,selected)
    elif operation=='rollback':
        if str(selected.get('action_id','')).startswith('definition-project-semantic:'):
            from amiga_reversing.tools.definition_callable_imports import undo_coupled
            result=undo_coupled(current,selected['action_id'])
        else:result=normal._rollback(current,selected)
    elif operation in {'review','review_batch'}:result=_review(project,current,owner,selected,target_id,batch=operation=='review_batch')
    elif operation=='query' and body.get('kind')=='review_receipt':
        from .restoration_current_reviews import read
        result=read(target_id,selected,project.revision,_review_identity(project,current,owner,selected),routing=_REVIEW_ROUTING,project_root=project.project_root)
    elif operation=='query' and body.get('kind')=='review_notes':
        from .restoration_current_notes import query
        result=query(current,{k:v for k,v in selected.items() if k not in {'member_id','media_paths','input_mode','member_paths'}})
    elif operation=='query' and body.get('kind')=='definitions':
        result=normal._definitions(current,{k:v for k,v in selected.items() if k not in {'member_id','media_paths','input_mode','member_paths'}})
    elif operation=='query' and body.get('kind')=='memory_regions':
        result=normal._memory_regions(current,{k:v for k,v in selected.items() if k not in {'member_id','media_paths','input_mode','member_paths'}})
    elif operation=='query' and body.get('kind')=='references':
        # These fields have already selected/authenticated the project owner.
        # Preserve the normal reader's strict filter contract for everything
        # else; routing metadata is not a source-reference predicate.
        result=normal._references(current,{k:v for k,v in selected.items() if k not in {'member_id','media_paths','input_mode','member_paths'}})
    elif operation=='query' and body.get('kind')=='instructions':
        start=selected.get('source_offset',bias);end=selected.get('end_offset',bias+project.plan.members[member]['size'])
        offsets=[r['source_offset'] for r in current._iter_rows('source_selections')
                 if r['kind']=='instruction' and start<=r['source_offset']<end]
        if len(offsets)>512:raise ValueError('bounded current disk instruction query exceeds 512 instructions')
        result={'items':[normal._instruction(current,offset) for offset in offsets]}
    else:raise ValueError('current disk operation not yet implemented: '+str(operation))
    # Owner publication moved the single project HEAD, never a child HEAD.
    if operation in {'interpret','interpret_batch','rollback'} and not result.get('pending'):
        project=ProjectDefinitions.open(_root(directory),directory,project_root,
            revision=getattr(current.store,'published_project_revision',None))
    result = {**result,**_envelope(project,inventory=operation=='state' and 'job_id' not in body),'member_id':member,'canonical_owner':owner,
            'owner_source_offset':selected.get('source_offset'),'owner_revision':project.manifest['owners'][owner]}
    if operation=='inspect' and body.get('include_outgoing_references'):
        result['outgoing_references'] = {**result['outgoing_references'],**_envelope(project),
            'member_id':member,'canonical_owner':owner,'owner_source_offset':selected.get('source_offset'),
            'owner_revision':current.revision}
        normal._check_current_inspect(current)
    return result
