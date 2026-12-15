"""Test-only counters around real work, with explicit request/job/lock phases."""
import contextlib
import os
import stat
import threading
import time
import weakref
from pathlib import Path
from unittest.mock import patch

_LABEL='unmarked'
_LOCAL=threading.local()
_RECORDER=None


def set_phase(label):
    global _LABEL
    if not isinstance(label,str) or not label or len(label)>64:raise ValueError('bad test phase')
    _LABEL=label


@contextlib.contextmanager
def request_phase(operation, *, claim="current"):
    before=getattr(_LOCAL,'phase',None)
    started=time.perf_counter()
    _LOCAL.phase=_LABEL+':'+str(operation)
    if _RECORDER is not None:
        _RECORDER('phase_entries',1)
        _RECORDER('protocol_only_requests',int(claim=='protocol'))
        _RECORDER('historical_job_requests',int(claim=='job'))
        _RECORDER('current_subject_requests',int(claim=='current'))
        _RECORDER('sealed_media_guard_checks',0)
        _RECORDER('sealed_media_read_bytes',0)
        _RECORDER('image_read_bytes',0)
        _RECORDER('native_tool_auth_read_bytes',0)
        _RECORDER('native_image_admission_read_bytes',0)
        _RECORDER('sealed_native_auth_read_bytes',0)
        _RECORDER('sealed_native_guard_checks',0)
        for name in ('input_definition_validation_calls','input_definition_validation_hash_bytes',
                     'input_definition_member_records_validated','input_definition_relationship_records_validated'):
            _RECORDER(name,0)
    try:yield
    finally:
        if _RECORDER is not None:_RECORDER('route_elapsed_seconds',time.perf_counter()-started)
        _LOCAL.phase=before


@contextlib.contextmanager
def measured(*, read_sets=False, allocation_counts=False, separate_jobs=False):
    from amiga_reversing.disasm import c_backend, disk_codecs, disk_set
    from amiga_reversing.disasm import restoration_current_semantics as sem
    from amiga_reversing.tools import definition_checkpoint as dc
    from amiga_reversing.tools import definition_components as cc
    from amiga_reversing.tools.definition_group_index import MetadataMap
    from amiga_reversing.tools.definition_projects import ProjectDefinitions
    from amiga_reversing.tools.definition_revisions import RevisionStore
    global _RECORDER
    result={'__coverage__':{'schema':'restore-test-scope-v1',
        'scope':'Python I/O, codec, component and writer hooks; native visits require a separate measured producer.',
        'request_claims':True,'owner_manifest_serialized_bytes':True,'owner_metadata_serialized_bytes':True,'index_serialized_bytes':True,'comment_code_auth_bytes':True,
        'native_tool_auth_read_bytes':True,'current_snapshot_constructions':True,'component_view_constructions':True,'owner_render_calls':True,'source_dto_constructions':True,'definition_object_hash_bytes':True,'index_metadata_hash_bytes':True,'tool_binding_checks':True}}
    result['__coverage__']['authenticated_object_read_sets']=read_sets
    result['__coverage__']['logical_read_frontier']=read_sets
    result['__coverage__']['worker_native_allocation_counts']=allocation_counts
    result['__coverage__']['bounded_index_budget']=bool(allocation_counts)
    append_context_owner=object()
    metadata_raw=weakref.WeakKeyDictionary()
    result['__coverage__']['stdlib_json_calls']=allocation_counts
    result['__coverage__']['stdlib_json_parsing']=True
    result['__coverage__']['append_body_json_parsing']=True
    import json
    json_loads,json_dumps=json.loads,json.dumps
    def measured_json_loads(raw,*args,**kwargs):
        add('stdlib_json_parse_calls',1)
        add('stdlib_json_parse_bytes',len(raw.encode('utf-8')) if isinstance(raw,str) else len(raw))
        frame=resources.current()
        source=metadata_raw.get(frame,{}).get(id(raw)) if frame is not None else None
        if source is not None and source[0] is raw:add('budget_head_parse_bytes' if source[1]=='HEAD' else 'budget_index_parse_bytes',len(raw))
        active,target=getattr(_LOCAL,'append_parse_contexts',{}).get(append_context_owner,(False,None))
        if active:
            size=len(raw.encode('utf-8')) if isinstance(raw,str) else len(raw)
            add('object_json_bytes_parsed',size);add('object_json_parse_calls',1)
            if read_sets and target is not None:
                phase,key=target
                with guard:
                    record=result[phase]['object_read_set'][key]
                    record['parse_calls']+=1;record['parse_bytes']+=size
                    record.setdefault('parse_input_sizes',[]).append(size)
        return json_loads(raw,*args,**kwargs)
    def measured_json_dumps(*args,**kwargs):
        text=json_dumps(*args,**kwargs)
        add('stdlib_json_serialization_calls',1);add('stdlib_json_serialized_bytes',len(text.encode('utf-8')))
        return text
    chunk=cc.CurrentDefinitions._chunk;metadata_get=MetadataMap.__getitem__
    @contextlib.contextmanager
    def logical_read(family):
        previous=getattr(_LOCAL,'definition_family',None)
        _LOCAL.definition_family=family
        try:yield
        finally:_LOCAL.definition_family=previous
    def measured_chunk(current,key,descriptor):
        with logical_read(key):return chunk(current,key,descriptor)
    def measured_metadata_get(current,key):
        family=key if current.groups else getattr(current,'_test_family',None)
        with logical_read(family):value=metadata_get(current,key)
        if read_sets and current.groups and isinstance(value,dict) and isinstance(value.get('chunks'),MetadataMap):
            value['chunks']._test_family=key
            value['chunks'].index._test_family=key
        return value
    result['__coverage__']['logical_label_metadata_serialization']=True
    # Per-frame weak ownership prevents recycled Python ids and does not keep
    # captured payloads or completed requests alive for observer bookkeeping.
    raw_objects=weakref.WeakKeyDictionary() if read_sets else None
    guard=threading.Lock()
    def add(key,value):
        phase=getattr(_LOCAL,'phase',None) or _LABEL+':other'
        with guard:
            row=result.setdefault(phase,{})
            row[key]=row.get(key,0)+value
            if getattr(_LOCAL,'exclusive',False):
                row[key+'_under_lock']=row.get(key+'_under_lock',0)+value
    def stage_counter(name,key,value):
        phase=getattr(_LOCAL,'phase',None) or _LABEL+':other'
        stage=getattr(_LOCAL,'publication_stage','prepare')
        frame=resources.current()
        if frame is not None and frame.checking:stage='final_file_auth'
        key=stage+'|'+key+('|locked' if getattr(_LOCAL,'exclusive',False) else '|unlocked')
        with guard:
            rows=result.setdefault(phase,{}).setdefault(name,{})
            rows[key]=rows.get(key,0)+value
    def publication_stage(original,label):
        def observed(*a,**kw):
            before=getattr(_LOCAL,'publication_stage','prepare');_LOCAL.publication_stage=label
            try:return original(*a,**kw)
            finally:_LOCAL.publication_stage=before
        return observed
    def implementation_source(path,kind,size):
        phase=getattr(_LOCAL,'phase',None) or _LABEL+':other'
        path=str(path).replace('\\','/')
        path='amiga_reversing/'+path.split('/amiga_reversing/',1)[-1] if '/amiga_reversing/' in path else path
        with guard:
            rows=result.setdefault(phase,{}).setdefault('implementation_auth_sources',{})
            row=rows.setdefault(path,{})
            row[kind+'_bytes']=row.get(kind+'_bytes',0)+size
            row[kind+'_calls']=row.get(kind+'_calls',0)+1
            if getattr(_LOCAL,'exclusive',False):
                row[kind+'_bytes_under_lock']=row.get(kind+'_bytes_under_lock',0)+size
                row[kind+'_calls_under_lock']=row.get(kind+'_calls_under_lock',0)+1
    from amiga_reversing.tools import definition_resources as resources
    binding_check=resources.ToolBinding.check
    def measured_binding(tool):
        add('tool_binding_checks',1)
        began=time.perf_counter()
        try:return binding_check(tool)
        finally:
            add('tool_full_auth_checks',int(tool.pin is None))
            add('tool_binding_check_seconds',time.perf_counter()-began)
    # Observe actual new index objects and successful durability operations,
    # rather than assuming every put creates content. The normal writer runs.
    from amiga_reversing.tools import definition_project_index as indexes
    point_lookup=indexes.OwnerIndex.__getitem__
    def measured_point(index,key):
        previous=getattr(_LOCAL,'point_pages',None);_LOCAL.point_pages=0
        add('budget_point_routes',1)
        try:return point_lookup(index,key)
        finally:
            phase=getattr(_LOCAL,'phase',None) or _LABEL+':other'
            with guard:
                row=result.setdefault(phase,{})
                row['budget_max_route_pages']=max(row.get('budget_max_route_pages',0),_LOCAL.point_pages)
                row['budget_max_route_key_bytes']=max(row.get('budget_max_route_key_bytes',0),len(key.encode('utf-8')) if isinstance(key,str) else 0)
            _LOCAL.point_pages=previous
    index_node=indexes._node
    index_iter=indexes.OwnerIndex.__iter__
    def measured_index_node(*args,**kwargs):
        add('index_node_lookups',1)
        if read_sets:stage_counter('index_ancestry_by_stage',getattr(_LOCAL,'definition_family',None) or 'unassigned',1)
        if read_sets:
            import sys
            phase=getattr(_LOCAL,'phase',None) or _LABEL+':other'
            at=sys._getframe(1);names=[]
            while at is not None and len(names)<6:
                names.append(at.f_code.co_name);at=at.f_back
            key=(getattr(_LOCAL,'definition_family',None) or 'unassigned')+'|'+('/'.join(names))
            with guard:
                counters=result.setdefault(phase,{}).setdefault('index_lookup_sources',{})
                counters[key]=counters.get(key,0)+1
        frame=resources.current()
        cache=getattr(frame,'index_nodes',{}) if frame is not None else {}
        cache_key=(indexes.FORMAT,args[0],args[1])
        decoded=cache_key not in cache
        value=index_node(*args,**kwargs)
        if value[0]=='page' and getattr(_LOCAL,'point_pages',None) is not None:_LOCAL.point_pages+=1
        if decoded and value[0]=='page':
            import sys
            add('index_page_payload_allocations',1)
            add('index_page_payload_bytes',len(value[1]))
            add('index_page_owned_capacity_bytes',sys.getsizeof(value[1]))
        return value
    def measured_index_iter(*args,**kwargs):
        with logical_read(getattr(args[0],'_test_family',getattr(_LOCAL,'definition_family',None))):
            for key in index_iter(*args,**kwargs):
                add('index_keys_enumerated',1)
                yield key
    result['__coverage__']['index_lookup_work']=True
    index_put=indexes._put
    index_durability=indexes.durable_objects
    @contextlib.contextmanager
    def measured_index_durability(*args,**kwargs):
        before=getattr(_LOCAL,'index_durability',False);_LOCAL.index_durability=True
        try:
            with index_durability(*args,**kwargs):yield
        finally:_LOCAL.index_durability=before
    replace=os.replace
    fsync=os.fsync
    result['__coverage__']['index_persistence']=True
    result['__coverage__']['all_object_writes_and_durability']=True
    def measured_index_put(*args,**kwargs):
        add('index_put_attempts',1)
        before=getattr(_LOCAL,'index_put',False);_LOCAL.index_put=True
        try:return index_put(*args,**kwargs)
        finally:_LOCAL.index_put=before
    def measured_replace(source,destination,*args,**kwargs):
        path=Path(destination)
        object_path=path.parent.name=='objects'
        observed=getattr(_LOCAL,'index_put',False) and object_path
        existed=path.exists() if object_path else None
        value=replace(source,destination,*args,**kwargs)
        if path.name=='HEAD' and path.parent.name=='.restore-current':add('budget_head_written_bytes',path.stat().st_size)
        if (object_path or path.parent.name=='roots') and not existed:
            # Charge all immutable output, including headers and payload, rather
            # than hide a metadata wrapper under a different category.
            add('budget_index_written_bytes',path.stat().st_size)
        if object_path and not existed:
            add('immutable_objects_created',1)
            add('immutable_object_written_bytes',path.stat().st_size)
        if observed and not existed:
            add('index_objects_created',1)
            add('index_written_bytes',path.stat().st_size)
        return value
    def measured_fsync(fd):
        observed=getattr(_LOCAL,'index_put',False) or getattr(_LOCAL,'index_durability',False)
        directory=stat.S_ISDIR(os.fstat(fd).st_mode)
        began=time.perf_counter()
        value=fsync(fd)
        add('filesystem_directory_syncs' if directory else 'filesystem_file_syncs',1)
        add('filesystem_fsync_seconds',time.perf_counter()-began)
        if observed:
            add('index_directory_syncs' if directory else 'index_file_syncs',1)
            add('index_fsync_seconds',time.perf_counter()-began)
        return value
    hash_content=resources.content_hash
    def measured_content(raw,path=None,*,category="definition"):
        if path is not None and ((Path(path).parent.name=='objects' and category!='definition') or Path(path).parent.name=='roots' or (Path(path).name=='DATA' and category=='index')):
            add('budget_index_hash_bytes',len(raw))
            frame=resources.current()
            if frame is not None:metadata_raw.setdefault(frame,{})[id(raw)]=(raw,'index')
        if category=='tool-source':
            implementation_source(path,'publication_bound',len(raw))
            add('implementation_auth_read_bytes',len(raw))
            add('implementation_auth_hash_bytes',len(raw))
            add('implementation_auth_hash_calls',1)
        if path is not None and Path(path).parent.name=='roots' and Path(path).suffix=='.json':
            add('root_snapshot_hash_bytes',len(raw));add('root_snapshot_hash_calls',1)
        if category=='comment-code':add('comment_code_auth_bytes',len(raw))
        if category=='original-input':add('original_input_auth_bytes',len(raw))
        if category=='source-import':
            add('source_import_auth_bytes',len(raw));add('source_import_auth_calls',1)
        if category=='component-root':add('component_root_auth_bytes',len(raw))
        if category=='native-admission':add('native_alias_admission_auth_bytes',len(raw))
        if path is not None and Path(path).parent.name=='objects':
            add('object_hash_bytes',len(raw))
            if read_sets:stage_counter('object_auth_by_stage',category,len(raw))
            add('definition_object_hash_bytes' if category=='definition' else 'index_metadata_hash_bytes',len(raw))
            phase=getattr(_LOCAL,'phase',None) or _LABEL+':other'
            with guard:
                hashes=result.setdefault(phase,{}).setdefault('object_hashes',{})
                identity=Path(path).stem;hashes[identity]=hashes.get(identity,0)+len(raw)
                if getattr(_LOCAL,'exclusive',False):
                    locked=result[phase].setdefault('object_hashes_under_lock',{})
                    locked[identity]=locked.get(identity,0)+len(raw)
                if read_sets:
                    frame=resources.current()
                    stage='recheck' if frame is not None and frame.checking else 'initial'
                    readset=result[phase].setdefault('object_read_set',{})
                    key=str(Path(path).absolute())
                    record=readset.setdefault(key,{'sha256':identity,'size':len(raw),
                        'category':category,'initial_calls':0,'recheck_calls':0,
                        'parse_calls':0,'parse_bytes':0})
                    record[stage+'_calls']+=1
                    family=getattr(_LOCAL,'definition_family',None)
                    if family:
                        logical=record.setdefault('logical_families',[])
                        if family not in logical:logical.append(family)
                    elif stage=='initial' and category=='index' and 'callers' not in record:
                        import sys
                        frame_at=sys._getframe(1);callers=[]
                        while frame_at is not None and len(callers)<16:
                            callers.append(frame_at.f_code.co_name)
                            frame_at=frame_at.f_back
                        record['callers']=callers
                    if stage=='initial' and frame is not None:
                        raw_objects.setdefault(frame,{})[id(raw)]=(phase,key)
        return hash_content(raw,path,category=category)
    produced=getattr(resources.OperationFrame,'produced',None)
    def measured_produced(frame,path,raw,*,sha256,category="definition"):
        value=produced(frame,path,raw,sha256=sha256,category=category)
        if Path(path).parent.name=='objects' and category!='definition':metadata_raw.setdefault(frame,{})[id(raw)]=(raw,'index')
        if Path(path).parent.name=='objects':
            add('constructed_object_bytes',len(raw));add('constructed_object_bindings',1)
            if read_sets:
                phase=getattr(_LOCAL,'phase',None) or _LABEL+':other';key=str(Path(path).absolute())
                with guard:
                    record=result.setdefault(phase,{}).setdefault('object_read_set',{}).setdefault(key,
                        {'sha256':sha256,'size':len(raw),'category':category,'initial_calls':0,'recheck_calls':0,'parse_calls':0,'parse_bytes':0})
                    record['constructed_calls']=record.get('constructed_calls',0)+1
                    raw_objects.setdefault(frame,{})[id(raw)]=(phase,key)
        return value
    parse_object=resources.parse_object
    def measured_parse(raw):
        add('object_json_parse_calls',1)
        add('object_json_bytes_parsed',len(raw))
        if read_sets:
            frame=resources.current()
            target=raw_objects.get(frame,{}).get(id(raw)) if frame is not None else None
            if target:
                with guard:
                    record=result[target[0]]['object_read_set'][target[1]]
                    record['parse_calls']+=1;record['parse_bytes']+=len(raw)
        return parse_object(raw)
    from amiga_reversing.tools import definition_policy_records as policy_records
    policy_row=policy_records.row
    def measured_policy_row(*args,**kwargs):
        add('accepted_policy_row_loads',1)
        return policy_row(*args,**kwargs)
    from amiga_reversing.tools.definition_append_current import AppendCurrent
    document=cc.CurrentDefinitions.document;append_document=AppendCurrent.document
    result['__coverage__']['append_whole_document']=True
    read=cc._read;sha=dc.sha
    construct=cc.CurrentDefinitions.__init__;view_construct=cc.ComponentView.__init__
    native_auth=c_backend._validate_loaded_native_identity
    load_native=c_backend._load_dll
    def measured_load(*args,**kwargs):
        previous=getattr(_LOCAL,'native_load',False);_LOCAL.native_load=True
        try:return load_native(*args,**kwargs)
        finally:_LOCAL.native_load=previous
    from amiga_reversing.disasm import restoration_current_disk
    render_owner=restoration_current_disk._render_owner
    from amiga_reversing.tools import source_definition_records as source_records
    create_dto=source_records._create_source_artifact
    def measured_dto(*args,**kwargs):
        add('source_dto_constructions',1)
        add('source_dto_owner_'+str(getattr(args[0].store,'owner','raw')),1)
        return create_dto(*args,**kwargs)
    trim=resources.ResourcePool._trim_locked
    def measured_trim(pool):
        byte_pressure=pool.bytes>pool.limit
        entry_pressure=len(pool.live)>pool.max_entries
        expired=trim(pool)
        add('resource_evictions',len(expired))
        for item in expired:
            if item[5] is not None and item[5][0]=='source-dto':
                add('source_dto_evictions',1)
                capacity=item[0][0]._definition_profile.get('native_owned_capacity',{})
                for part in ('artifact_and_names_bytes','policy_owned_heap_bytes','render_plan_owned_bytes','object_arena_owned_bytes','owned_requested_bytes'):
                    add('source_evicted_'+part,capacity.get(part,0))
                add('source_dto_byte_pressure_evictions',int(byte_pressure))
                add('source_dto_entry_pressure_evictions',int(entry_pressure))
        return expired
    owner=ProjectDefinitions.open_owner;recover=disk_set.DiskSet.recover
    extract=disk_codecs.ByteRanges.extract;digest=disk_codecs.digest
    lock=RevisionStore._lock;save=sem._save;read_bytes=Path.read_bytes
    from amiga_reversing.disasm.behaviour_validation import LoadedSource
    implementation_guard=LoadedSource.require_current
    def measured_implementation_guard(loaded):
        before=getattr(_LOCAL,'implementation_source',None)
        _LOCAL.implementation_source=str(loaded.path.resolve());began=time.perf_counter()
        add('implementation_auth_calls',1)
        try:return implementation_guard(loaded)
        finally:
            add('implementation_auth_seconds',time.perf_counter()-began)
            _LOCAL.implementation_source=before
    validate=ProjectDefinitions._validate;fresh=ProjectDefinitions.fresh;revision_path=RevisionStore.path;canonical=dc.canonical
    def measured_validate(*args,**kwargs):
        previous=getattr(_LOCAL,'project_validation',False);_LOCAL.project_validation=True
        add('project_validations',1)
        try:return validate(*args,**kwargs)
        finally:_LOCAL.project_validation=previous
    def measured_path(*args,**kwargs):
        revision=args[1] if len(args)>1 else kwargs.get('revision')
        if (getattr(_LOCAL,'project_validation',False)
                and revision!=getattr(_LOCAL,'project_root_revision',None)):
            add('project_owner_revision_checks',1)
        return revision_path(*args,**kwargs)
    def measured_fresh(project,**kwargs):
        previous=getattr(_LOCAL,'project_validation',False)
        root=getattr(_LOCAL,'project_root_revision',None)
        _LOCAL.project_validation=True;_LOCAL.project_root_revision=project.revision
        add('project_full_snapshot_checks',1)
        try:return fresh(project,**kwargs)
        finally:_LOCAL.project_validation=previous;_LOCAL.project_root_revision=root
    def measured_canonical(value):
        data=canonical(value)
        add('canonical_serialization_calls',1)
        add('canonical_serialized_bytes',len(data))
        if isinstance(value,dict) and isinstance(value.get('path'),list) and all(isinstance(p,str) for p in value['path']):
            from amiga_reversing.tools.definition_type_scopes import _control_dependency
            family='/'.join(value['path'])
            if _control_dependency(family):
                phase=getattr(_LOCAL,'phase',None) or _LABEL+':other'
                with guard:
                    entry=result.setdefault(phase,{}).setdefault('control_metadata_canonicalization',{}).setdefault(family,{'calls':0,'bytes':0})
                    entry['calls']+=1;entry['bytes']+=len(data)
        if isinstance(value,dict) and value.get('path')==['source_globals','labels']:
            add('logical_label_metadata_serialization_calls',1)
            add('logical_label_metadata_serialized_bytes',len(data))
        if getattr(_LOCAL,'owner_metadata_put',False):add('owner_metadata_serialized_bytes',len(data))
        if getattr(_LOCAL,'index_put',False):add('index_serialized_bytes',len(data))
        if getattr(_LOCAL,'project_validation',False):add('project_validation_serialized_bytes',len(data))
        if isinstance(value,dict) and value.get('schema')==cc.SCHEMA:
            add('owner_manifest_serialized_bytes',len(data))
        return data
    component_put=cc._put
    def measured_component_put(*args,**kwargs):
        previous=getattr(_LOCAL,'owner_metadata_put',False)
        _LOCAL.owner_metadata_put=kwargs.get('category')=='owner-metadata'
        try:return component_put(*args,**kwargs)
        finally:_LOCAL.owner_metadata_put=previous
    def measured_construct(*args,**kwargs):
        add('current_snapshot_constructions',1)
        return construct(*args,**kwargs)
    def measured_view(*args,**kwargs):
        add('component_view_constructions',1)
        return view_construct(*args,**kwargs)
    def measured_native(*args,**kwargs):
        add('native_tool_auth_calls',1)
        before=getattr(_LOCAL,'native_auth',False);_LOCAL.native_auth=True
        began=time.perf_counter()
        try:return native_auth(*args,**kwargs)
        finally:
            add('native_tool_auth_seconds',time.perf_counter()-began)
            _LOCAL.native_auth=before
    def measured_render(*args,**kwargs):
        add('owner_render_calls',1)
        return render_owner(*args,**kwargs)
    def record_document(value):
        add('document_calls',1)
        add('document_definition_rows',len(value['source_selections'])+sum(len(v) for v in value['definitions'].values()))
        return value
    def measured_document(current):return record_document(document(current))
    def measured_append_document(current):return record_document(append_document(current))
    def measured_read(*args,**kwargs):
        before=getattr(_LOCAL,'object',False);old_id=getattr(_LOCAL,'object_id',None)
        _LOCAL.object=True;_LOCAL.object_id=args[1]['sha256']
        try:
            value=read(*args,**kwargs)
            return value
        finally:_LOCAL.object=before;_LOCAL.object_id=old_id
    def measured_sha(data):
        if getattr(_LOCAL,'object',False):
            add('object_hash_bytes',len(data))
            phase=getattr(_LOCAL,'phase',None) or _LABEL+':other'
            with guard:
                row=result.setdefault(phase,{})
                identity=_LOCAL.object_id
                hashes=row.setdefault('object_hashes',{});hashes[identity]=hashes.get(identity,0)+len(data)
                if getattr(_LOCAL,'exclusive',False):
                    hashes=row.setdefault('object_hashes_under_lock',{})
                    hashes[identity]=hashes.get(identity,0)+len(data)
        return sha(data)
    def measured_owner(*args,**kwargs):
        add('canonical_owner_opens',1)
        phase=getattr(_LOCAL,'phase',None) or _LABEL+':other'
        with guard:result.setdefault(phase,{}).setdefault('owner_names',[]).append(args[1])
        return owner(*args,**kwargs)
    selected_init=disk_set.SelectedRecoveredMembers.__init__
    selected_get=disk_set.SelectedRecoveredMembers.__getitem__
    def measured_selected_init(values,*args,**kwargs):
        add('selected_recoveries',1)
        try:return selected_init(values,*args,**kwargs)
        finally:
            work=getattr(values,'work',{})
            add('image_read_bytes',work.get('auth_read_bytes',0))
            add('image_hash_bytes',work.get('auth_hash_bytes',0))
            add('selected_auth_stream_read_bytes',work.get('auth_read_bytes',0))
            add('selected_auth_stream_hash_bytes',work.get('auth_hash_bytes',0))
            phase=getattr(_LOCAL,'phase',None) or _LABEL+':other'
            with guard:
                row=result.setdefault(phase,{})
                row['selected_auth_max_buffer_bytes']=max(row.get('selected_auth_max_buffer_bytes',0),work.get('auth_buffer_peak',0))
    def measured_selected_get(values,name):
        depth=getattr(_LOCAL,'selected_depth',0);_LOCAL.selected_depth=depth+1
        before=dict(values.work);outputs=set(values.outputs)
        try:return selected_get(values,name)
        finally:
            _LOCAL.selected_depth=depth
            if not depth:
                read=values.work['payload_bytes']-before['payload_bytes']
                extracted=sum(len(v) for k,v in values.outputs.items() if k not in outputs)
                add('image_read_bytes',read);add('selected_payload_read_bytes',read)
                add('selected_codec_actions',values.work['actions']-before['actions'])
                add('selected_extraction_bytes',extracted);add('extraction_bytes',extracted)
                phase=getattr(_LOCAL,'phase',None) or _LABEL+':other'
                with guard:
                    row=result.setdefault(phase,{})
                    row.setdefault('selected_members',[]).extend(sorted(set(values.outputs)-outputs))
    result['__coverage__']['selected_codec_recovery']=True
    def measured_recover(plan,paths,**kwargs):
        add('recoveries',1)
        before=getattr(_LOCAL,'images',None)
        _LOCAL.images={str(Path(p).resolve()):m['size'] for m in plan.manifest['media']
                       for k,p in paths.items() if k==m['id'] and isinstance(p,(str,os.PathLike))}
        try:return recover(plan,paths,**kwargs)
        finally:_LOCAL.images=before
    media_reader=disk_set.DiskSet._authenticated_media
    def measured_media_reader(plan,paths):
        add('original_authentications',1)
        before=getattr(_LOCAL,'images',None)
        _LOCAL.images={str(Path(p).resolve()):m['size'] for m in plan.manifest['media']
                       for k,p in paths.items() if k==m['id'] and isinstance(p,(str,os.PathLike))}
        try:yield from media_reader(plan,paths)
        finally:_LOCAL.images=before
    def measured_bytes(path):
        value=read_bytes(path)
        if path.name=='HEAD' and path.parent.name=='.restore-current':
            frame=resources.current()
            if frame is not None:metadata_raw.setdefault(frame,{})[id(value)]=(value,'HEAD')
            add('root_selection_head_read_bytes',len(value));add('root_selection_head_read_calls',1)
        if path.parent.name=='roots' and path.suffix=='.json':
            add('root_snapshot_read_bytes',len(value));add('root_snapshot_read_calls',1)
        if getattr(_LOCAL,'implementation_source',None)==str(path.resolve()):
            implementation_source(path,'loaded_code',len(value))
            add('implementation_auth_read_bytes',len(value))
        if getattr(_LOCAL,'assembly_tool_source',None)==str(path.resolve()):
            add('assembly_tool_source_read_bytes',len(value))
        if getattr(_LOCAL,'native_auth',False):add('native_tool_auth_read_bytes',len(value))
        elif getattr(_LOCAL,'native_load',False):add('native_image_admission_read_bytes',len(value))
        if str(path.resolve()) in (getattr(_LOCAL,'images',None) or {}):add('image_read_bytes',len(value))
        return value
    def measured_digest(data):
        if getattr(_LOCAL,'input_definition_validation',False):add('input_definition_validation_hash_bytes',len(data))
        sizes=(getattr(_LOCAL,'images',None) or {}).values()
        if sizes:add('image_hash_bytes' if len(data) in sizes else 'extracted_member_hash_bytes',len(data))
        return digest(data)
    validate_inputs=disk_set.DiskSet._validate_input_definitions.__func__
    def measured_input_definitions(cls,record):
        old=getattr(_LOCAL,'input_definition_validation',False)
        _LOCAL.input_definition_validation=True
        add('input_definition_validation_calls',1)
        try:
            result=validate_inputs(cls,record)
            add('input_definition_member_records_validated',len(record['manifest']['members']))
            add('input_definition_relationship_records_validated',len(record['manifest']['relationships']))
            return result
        finally:_LOCAL.input_definition_validation=old
    result['__coverage__']['input_definition_validation']=True
    def measured_extract(cls,image,recipe,*,project_root):
        add('codec_extractions',1)
        value=extract(image,recipe,project_root=project_root)
        add('extraction_bytes',sum(len(v) for v in value[1].values()))
        return value
    @contextlib.contextmanager
    def measured_lock(store,*,exclusive):
        began=time.perf_counter()
        with lock(store,exclusive=exclusive):
            acquired=time.perf_counter();old=getattr(_LOCAL,'exclusive',False)
            add('exclusive_lock_wait_seconds' if exclusive else 'shared_lock_wait_seconds',acquired-began)
            _LOCAL.exclusive=old or exclusive
            if exclusive:
                add('sealed_media_read_bytes',0);add('image_read_bytes',0);add('image_hash_bytes',0)
                add('native_tool_auth_read_bytes',0);add('sealed_native_auth_read_bytes',0)
                add('native_image_admission_read_bytes',0)
                add('sealed_native_guard_checks',0)
            try:yield
            finally:
                held=time.perf_counter()-acquired;_LOCAL.exclusive=old
                add('exclusive_lock_held_seconds' if exclusive else 'shared_lock_held_seconds',held)
    job_sequence=0
    def measured_save(*args,**kwargs):
        nonlocal job_sequence
        with guard:
            job_sequence+=1
            job_number=job_sequence
        def native_allocations():
            from amiga_reversing.tools.definition_type_scopes import native_allocation_snapshot
            # Counters are thread-local: observe already admitted images on
            # this real worker, never load/authenticate another tool for a probe.
            with c_backend._NATIVE_IMAGE_LOCK:images=list(c_backend._OWNED_NATIVE_IMAGES.values())
            return {image._handle:native_allocation_snapshot(image) for image in images
                    if hasattr(image,'m68k_allocation_counts')}
        with request_phase((str(job_number)+':' if separate_jobs else '')+'semantic_job'):
            before=native_allocations() if allocation_counts else None
            try:return save(*args,**kwargs)
            finally:
                if before is not None:
                    after=native_allocations()
                    qualified=bool(before) and before.keys()==after.keys() and all(
                        a.enabled and after[k].enabled and after[k].calls>=a.calls and
                        after[k].requested_bytes>=a.requested_bytes for k,a in before.items())
                    add('native_allocation_counting_qualified',int(qualified))
                    add('native_allocation_images',len(after))
                    if qualified:
                        add('native_allocation_calls',sum(after[k].calls-a.calls for k,a in before.items()))
                        add('native_allocation_requested_bytes',sum(after[k].requested_bytes-a.requested_bytes for k,a in before.items()))
    from amiga_reversing.disasm.sealed_media import SealedImage
    seal_check=SealedImage.check;seal_read=SealedImage.read_bytes
    def measured_seal_check(image):
        add('assembly_tool_guard_checks' if getattr(image,'purpose',None)=='assembly_tool' else 'sealed_media_guard_checks',1)
        return seal_check(image)
    def measured_seal_read(image):
        value=seal_read(image)
        add('sealed_media_read_bytes',len(value))
        return value
    result['__coverage__']['sealed_media_guard_checks']=True
    result['__coverage__']['sealed_media_read_bytes']=True
    from amiga_reversing.disasm.sealed_native import SealedNative
    native_init=SealedNative.__init__;native_check=SealedNative.check;pread=os.pread
    def measured_sealed_init(*args,**kwargs):
        before=getattr(_LOCAL,'native_seal_auth',False);_LOCAL.native_seal_auth=True
        try:return native_init(*args,**kwargs)
        finally:_LOCAL.native_seal_auth=before
    def measured_pread(*args,**kwargs):
        value=pread(*args,**kwargs)
        if getattr(_LOCAL,'native_seal_auth',False):add('sealed_native_auth_read_bytes',len(value))
        elif getattr(_LOCAL,'assembly_tool_source',None):add('assembly_tool_image_auth_read_bytes',len(value))
        return value
    def measured_native_seal_check(*args,**kwargs):
        add('sealed_native_guard_checks',1)
        return native_check(*args,**kwargs)
    result['__coverage__']['sealed_native_guard_checks']=True
    result['__coverage__']['sealed_native_auth_read_bytes']=True
    from amiga_reversing.disasm import sealed_native
    capture_executable=sealed_native.captured_executable
    @contextlib.contextmanager
    def measured_capture(path,**kwargs):
        old=getattr(_LOCAL,'assembly_tool_source',None)
        _LOCAL.assembly_tool_source=str(Path(path).resolve())
        try:
            with capture_executable(path,**kwargs) as value:
                _LOCAL.assembly_tool_source=old
                try:yield value
                finally:_LOCAL.assembly_tool_source=str(Path(path).resolve())
        finally:_LOCAL.assembly_tool_source=old
    result['__coverage__']['assembly_tool_authentication']=True

    # The explicit fresh-fixture primary uses direct authenticated extents.
    # Observe actual work at its decoder/reservation boundary, with no zero
    # projection from the old object-file hooks.
    from amiga_reversing.tools.definition_append_store import AppendStore
    append_node,append_get,append_put,append_lock,append_value=AppendStore.node,AppendStore.get,AppendStore.put,AppendStore.lock,AppendStore.value
    append_ranges=AppendStore.select_ranges
    extent_bytes=resources._extent_bytes
    extent_frames=weakref.WeakKeyDictionary();extent_frame_sequence=[0]
    def extent_target(path,offset,size,digest,category='index'):
        frame=resources.current()
        if not read_sets or frame is None or Path(path).name!='DATA':return None
        phase=getattr(_LOCAL,'phase',None) or _LABEL+':other'
        with guard:
            if frame not in extent_frames:
                extent_frame_sequence[0]+=1;extent_frames[frame]=extent_frame_sequence[0]
            key=f'{Path(path).absolute()}#{offset}:{size}:{digest}:frame{extent_frames[frame]}'
            result.setdefault(phase,{}).setdefault('object_read_set',{}).setdefault(key,
                {'sha256':digest,'size':size,'category':category,'kind':'extent','offset':offset,
                 'initial_calls':0,'recheck_calls':0,'parse_calls':0,'parse_bytes':0,'parse_input_sizes':[]})
        return phase,key
    def measured_extent(path,offset,size,expected,category):
        raw=extent_bytes(path,offset,size,expected,category)
        if Path(path).name=='DATA':
            add('object_hash_bytes',len(raw))
            target=extent_target(path,offset,size,expected,category)
            if target is not None:
                frame=resources.current()
                with guard:
                    result[target[0]]['object_read_set'][target[1]][
                        'recheck_calls' if frame.checking else 'initial_calls']+=1
        return raw
    @contextlib.contextmanager
    def append_parse(store,ref):
        # Nested measurements each own their context and read-set identities.
        # Both observers charge the same actual parse, never each other's keys.
        contexts=getattr(_LOCAL,'append_parse_contexts',None)
        if contexts is None:contexts={};_LOCAL.append_parse_contexts=contexts
        previous=contexts.get(append_context_owner)
        active=isinstance(ref,append_module.Extent)
        target=extent_target(store.data,ref.offset,ref.size,ref.digest.hex()) if active else None
        contexts[append_context_owner]=(active,target)
        try:yield
        finally:
            if previous is None:contexts.pop(append_context_owner,None)
            else:contexts[append_context_owner]=previous
    from amiga_reversing.tools import definition_append_store as append_module
    append_primary_header=AppendStore.primary_header
    def measured_append_header(store,key,ref):
        with append_parse(store,ref):return append_primary_header(store,key,ref)
    def measured_append_node(store,ref):
        add('index_node_lookups',1)
        before=store.work['nodes'];value=append_node(store,ref)
        if store.work['nodes']>before:add('budget_index_parse_bytes',ref.size)
        return value
    append_decode_index=AppendStore.decode_index
    def measured_append_value(store,key,ref,**kwargs):
        # Body consumption, including operation-owned reuse, is distinct from
        # physical authentication bytes (already charged by content hooks).
        # Metadata-only primary-header reads do not enter this observer.
        if kwargs.get('body') and '\x1fr\x1f' in key:
            phase=getattr(_LOCAL,'phase',None) or _LABEL+':other'
            with guard:
                keys=result.setdefault(phase,{}).setdefault('append_body_keys',{})
                keys[key]=keys.get(key,0)+1
        with append_parse(store,ref):return append_value(store,key,ref,**kwargs)
    def measured_append_decode_index(store,raw,**kwargs):
        before=store.work['value_parse_bytes'];value=append_decode_index(store,raw,**kwargs)
        add('budget_index_parse_bytes',store.work['value_parse_bytes']-before)
        return value
    def measured_append_get(store,tree,key,*args,**kwargs):
        add('budget_point_routes',1)
        phase=getattr(_LOCAL,'phase',None) or _LABEL+':other'
        with guard:
            row=result.setdefault(phase,{})
            row['budget_max_route_pages']=max(row.get('budget_max_route_pages',0),tree.height if tree else 0)
            row['budget_max_route_key_bytes']=max(row.get('budget_max_route_key_bytes',0),len(key.encode()))
        return append_get(store,tree,key,*args,**kwargs)
    append_metadata=AppendStore.metadata
    def measured_append_metadata(store,tree,key,*args,**kwargs):
        add('budget_point_routes',1)
        phase=getattr(_LOCAL,'phase',None) or _LABEL+':other'
        with guard:
            row=result.setdefault(phase,{})
            row['budget_max_route_pages']=max(row.get('budget_max_route_pages',0),tree.height if tree else 0)
            row['budget_max_route_key_bytes']=max(row.get('budget_max_route_key_bytes',0),len(key.encode()))
        return append_metadata(store,tree,key,*args,**kwargs)
    def measured_append_ranges(store,tree,prefixes):
        prefixes=tuple(prefixes)
        # New batched range obligations are additional charged routes, not
        # excluded point work. Nodes/bytes remain observed at the real decoder.
        add('budget_range_routes',len(set(prefixes)))
        phase=getattr(_LOCAL,'phase',None) or _LABEL+':other'
        with guard:
            row=result.setdefault(phase,{})
            row['budget_max_route_pages']=max(row.get('budget_max_route_pages',0),tree.height if tree else 0)
            row['budget_max_route_key_bytes']=max(row.get('budget_max_route_key_bytes',0),max((len(key.encode()) for key in prefixes),default=0))
        return append_ranges(store,tree,prefixes)
    def measured_append_put(store,raw,*args,**kwargs):
        value=append_put(store,raw,*args,**kwargs)
        # Charge all records, even hot bodies, as with ordinary object writes.
        add('budget_index_written_bytes',len(raw));add('append_reserved_bytes',len(raw))
        return value
    @contextlib.contextmanager
    def measured_append_lock(store,publication=False):
        start=time.perf_counter()
        with append_lock(store,publication=publication) as handle:
            at=time.perf_counter();old=getattr(_LOCAL,'exclusive',False)
            add('append_publication_lock_wait_seconds' if publication else 'append_reservation_lock_wait_seconds',at-start)
            _LOCAL.exclusive=old or publication
            add('append_publication_locks' if publication else 'append_reservation_locks',1)
            try:yield handle
            finally:
                _LOCAL.exclusive=old
                add('append_publication_lock_held_seconds' if publication else 'append_reservation_lock_held_seconds',time.perf_counter()-at)

    from amiga_reversing.tools.definition_accepted_project import AcceptedProject
    accepted_owner=AcceptedProject.open_owner
    def measured_accepted_owner(project,owner_id,*args,**kwargs):
        add('canonical_owner_opens',1)
        phase=getattr(_LOCAL,'phase',None) or _LABEL+':other'
        with guard:result.setdefault(phase,{}).setdefault('owner_names',[]).append(owner_id)
        return accepted_owner(project,owner_id,*args,**kwargs)

    # digest aliases are direct calls in DiskSet and the registered codec.
    with contextlib.ExitStack() as patches:
        patches.enter_context(patch.object(disk_set.SelectedRecoveredMembers,'__init__',measured_selected_init))
        patches.enter_context(patch.object(disk_set.SelectedRecoveredMembers,'__getitem__',measured_selected_get))
        patches.enter_context(patch.object(AcceptedProject,'open_owner',measured_accepted_owner))
        for name,observer in (('node',measured_append_node),('get',measured_append_get),('put',measured_append_put),('lock',measured_append_lock),('value',measured_append_value),('decode_index',measured_append_decode_index),('primary_header',measured_append_header),('metadata',measured_append_metadata),('select_ranges',measured_append_ranges)):
            patches.enter_context(patch.object(AppendStore,name,observer))
        patches.enter_context(patch.object(resources,'_extent_bytes',measured_extent))
        patches.enter_context(patch.object(json,'loads',measured_json_loads))
        if allocation_counts:
            patches.enter_context(patch.object(json,'dumps',measured_json_dumps))
        if produced is not None:
            patches.enter_context(patch.object(resources.OperationFrame,'produced',measured_produced))
        if read_sets:
            patches.enter_context(patch.object(cc.CurrentDefinitions,'_chunk',measured_chunk))
            patches.enter_context(patch.object(MetadataMap,'__getitem__',measured_metadata_get))
        patches.enter_context(patch.object(sealed_native,'captured_executable',measured_capture))
        patches.enter_context(patch.object(disk_set.DiskSet,'_validate_input_definitions',classmethod(measured_input_definitions)))
        patches.enter_context(patch.object(policy_records,'row',measured_policy_row))
        for observer in (patch.object(indexes.OwnerIndex,'__getitem__',measured_point),patch.object(indexes,'_node',measured_index_node),patch.object(indexes.OwnerIndex,'__iter__',measured_index_iter),patch.object(cc,'_put',measured_component_put),patch.object(resources.ResourcePool,'_trim_locked',measured_trim),patch.object(SealedNative,'__init__',measured_sealed_init),patch.object(SealedNative,'check',measured_native_seal_check),patch.object(os,'pread',measured_pread),patch.object(SealedImage,'check',measured_seal_check),patch.object(SealedImage,'read_bytes',measured_seal_read),patch.object(indexes,'durable_objects',measured_index_durability),patch.object(indexes,'_put',measured_index_put),patch.object(os,'replace',measured_replace),patch.object(os,'fsync',measured_fsync),patch.object(disk_set.DiskSet,'_authenticated_media',measured_media_reader),patch.object(resources.ToolBinding,'check',measured_binding),patch.object(c_backend,'_load_dll',measured_load),patch.object(source_records,'_create_source_artifact',measured_dto),patch.object(resources,'content_hash',measured_content),patch.object(resources,'parse_object',measured_parse),patch.object(cc.CurrentDefinitions,'__init__',measured_construct),patch.object(cc.ComponentView,'__init__',measured_view),patch.object(c_backend,'_validate_loaded_native_identity',measured_native),patch.object(restoration_current_disk,'_render_owner',measured_render),patch.object(ProjectDefinitions,'_validate',measured_validate),patch.object(ProjectDefinitions,'fresh',measured_fresh),patch.object(RevisionStore,'path',measured_path),patch.object(dc,'canonical',measured_canonical),patch.object(cc.CurrentDefinitions,'document',measured_document),patch.object(AppendCurrent,'document',measured_append_document),patch.object(cc,'_read',measured_read),patch.object(
            dc,'sha',measured_sha),patch.object(ProjectDefinitions,'open_owner',measured_owner),patch.object(
            disk_set.DiskSet,'recover',measured_recover),patch.object(Path,'read_bytes',measured_bytes),patch.object(
            disk_codecs,'digest',measured_digest),patch.object(disk_set,'digest',measured_digest),patch.object(
            disk_codecs.ByteRanges,'extract',classmethod(measured_extract)),patch.object(RevisionStore,'_lock',measured_lock),patch.object(
            sem,'_save',measured_save)):
            patches.enter_context(observer)
        patches.enter_context(patch.object(LoadedSource,'require_current',measured_implementation_guard))
        result['__coverage__']['implementation_authentication']=True
        if read_sets:
            for obj,name,label in ((cc.ScopedComponentUpdate,'commit','commit'),(cc.ScopedComponentUpdate,'stage','staging'),(cc.ScopedComponentUpdate,'_checked_changes','logical_check'),(cc,'_publish','root_publish')):
                patches.enter_context(patch.object(obj,name,publication_stage(getattr(obj,name),label)))
            result['__coverage__']['publication_stage_ancestry']=True
        _RECORDER=add
        try:yield result
        finally:_RECORDER=None


def authenticated_read_set_failures(work):
    """Check observer completeness/reuse; this is NOT a fixed-work verdict."""
    coverage=work.get('__coverage__',{})
    if coverage.get('authenticated_object_read_sets') is not True:
        return ['authenticated object read-set instrumentation unavailable']
    failures=[];seen=0
    for phase,row in work.items():
        if phase=='__coverage__':continue
        records=list(row.get('object_read_set',{}).values());seen+=len(records)
        if any(any(type(r.get(k)) is not int or r[k]<0 for k in
                   ('size','initial_calls','recheck_calls','parse_calls','parse_bytes')) for r in records):
            failures.append('malformed authenticated object read-set record');continue
        if records and (type(row.get('object_hash_bytes')) is not int or
                        type(row.get('object_json_bytes_parsed')) is not int):
            failures.append('actual hash/parse counters absent');continue
        if any(r['size']==0 or r['initial_calls']>1 or (r['initial_calls']==0 and not r.get('constructed_calls')) or r['recheck_calls']!=1 for r in records):
            failures.append('captured object not authenticated once plus final guard')
        if any(r['parse_calls']>1 or (r['parse_bytes']!=sum(r.get('parse_input_sizes',[])) or len(r.get('parse_input_sizes',[]))!=r['parse_calls'] or any(not 0<n<=r['size'] for n in r.get('parse_input_sizes',[])) if r.get('kind')=='extent' else r['parse_bytes']!=r['size']*r['parse_calls']) for r in records):
            failures.append('captured object parsed repeatedly or incompletely')
        hashed=sum(r['size']*(r['initial_calls']+r['recheck_calls']) for r in records)
        parsed=sum(r['parse_bytes'] for r in records)
        if row.get('object_hash_bytes',0)!=hashed or row.get('object_json_bytes_parsed',0)!=parsed:
            failures.append('authenticated read set omits measured hash/parse work')
    if not seen:failures.append('authenticated object read set missing')
    return sorted(set(failures))
