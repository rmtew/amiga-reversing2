"""Canonical callable inputs in the current definition model.

A copied interface is an accepted, authenticated input, not an independent
summary authority. Canonical identity and semantic digest form the caller read
set. Memory, aliases and typed callee inputs deliberately remain unknown here.
"""
import json

from . import definition_checkpoint as dc
from amiga_reversing.disasm.behaviour_validation import LoadedSource

LOADED_SOURCE=LoadedSource(__file__)


def _auth():
    from .definition_resources import current
    frame=current()
    if frame is None:LOADED_SOURCE.require_current()
    else:frame.read(LOADED_SOURCE.path,sha256=LOADED_SOURCE.sha256,category='tool-source')


def imports(policy):
    return [r for r in policy.get('function_summaries',[]) if r.get('callable_kind')=='import']


def policy(current,*,kind=None):
    group=current.manifest['groups'].get('policy/function_summaries')
    from .definition_policy_records import present,selected,require
    if kind is not None and present(group):
        require(current,['function_summaries'])
        return {'function_summaries':selected(current,'function_summaries',kind+':')}
    # The authenticated root can prove the canonical empty definition without
    # opening an unrelated payload. A corrupt unused file is still refused by
    # explicit snapshot audit or any operation that actually consumes it.
    if group is None or group.get('object')=={'sha256':dc.sha(b'[]'),'size':2}:
        return {'function_summaries':[]}
    return {'function_summaries':current.value('policy/function_summaries')}


def contract_identity(owner,member,row):
    semantic={k:v for k,v in row.items() if k not in ('note','context_name') or (k=='context_name' and v)}
    return dc.sha(dc.canonical({'canonical_owner':owner,'input':member['sha256'],'contract':semantic}))


def resolve(current,request,*,project=None):
    _auth()
    project=project or getattr(current.store,'project',None)
    if project is None:raise ValueError('canonical callable imports require a disk project')
    callee=request.get('callee',{})
    owner=callee.get('canonical_owner');caller=current.store.owner
    if owner==caller or project.plan.owner(owner)!=(owner,0):
        raise ValueError('callable import requires a distinct canonical callee owner')
    member=project.plan.members[owner]
    if member['kind']!='code' or member['source'] is None:
        raise ValueError('callable import requires a canonical code owner')
    # Authenticated bytes are supplied by the existing input lease, including
    # member-input mode. Never reopen an unauthenticated external path.
    values=getattr(project,'callable_owner_values',None)
    if values is None:raise ValueError('canonical callable input lease unavailable')
    source=project.plan._member_source(owner,values)
    target=project.open_owner(owner,source.path,check_imports=False)
    from .definition_policy_records import present,row as policy_row,require
    if present(target.manifest['groups'].get('policy/function_summaries')):
        require(target,['function_summaries'])
        found=policy_row(target,'function_summaries','id:'+str(callee.get('function_summary_id')))
        rows=[] if found is None else [found]
    else:rows=target.value('policy/function_summaries')
    matching=[r for r in rows if r.get('callable_kind')=='direct' and
              r['entry_offset']==callee.get('entry_offset') and r['function_summary_id']==callee.get('function_summary_id')]
    if len(matching)!=1:raise ValueError('canonical callable contract absent or ambiguous')
    row=matching[0]
    if not any(r['section_index']==0 and r['offset']==row['entry_offset'] for r in target.value('definitions/spans')):
        raise ValueError('canonical callee entry is not accepted code')
    if (row['inputs'] or row['results'] or row['effects']['memory']['state']!='unknown' or
            row['effects']['escapes']['state']!='unknown' or row.get('context_name')):
        raise ValueError('wider callable import required: typed, memory, escape or phase contract')
    if imports(policy(target,kind='import')):raise ValueError('recursive callable import requires wider analysis')
    address=member['context']['load_address']+row['entry_offset']
    import contextlib
    site=request['call_site']
    with contextlib.closing(current.view()) as view:
        selected=view.query(site,expected_revision=current.revision,rendered=False)
    evidence=selected.get('instruction_evidence') or {}
    if not selected.get('exact_instruction_boundary') or evidence.get('flow')!='call':
        raise ValueError('canonical callable import requires an exact accepted call instruction')
    targets=[r.get('absolute_address') for r in evidence.get('operand_facts',[]) if r.get('access')=='branch_target']
    if targets!=[address]:raise ValueError('canonical callable target differs from actual caller operand')
    binding={'canonical_owner':owner,'entry_offset':row['entry_offset'],
             'function_summary_id':row['function_summary_id'],'input_sha256':member['sha256'],
             'runtime_address':address,'contract_sha256':contract_identity(owner,member,row)}
    return {'function_summary_id':f'catalog-function-summary-import-h0-{site:08X}',
            'hunk':0,'callable_kind':'import','call_site':site,'callee':binding,
            'inputs':[],'results':[],'effects':row['effects'],'note':'Authenticated canonical callable input.'}


class ResolvedCallableImport(dict):
    """Operation-owned validated input; never a legacy authoring shortcut."""


def resolve_intents(current,intents):
    result=[]
    for command,parameters in intents:
        if command=='target.function_summary.add' and parameters.get('callable_kind')=='import':
            if set(parameters)!={'hunk','callable_kind','call_site','callee'} or parameters['hunk']!=0 or set(parameters['callee'])!={'canonical_owner','entry_offset','function_summary_id'}:
                raise ValueError('callable import authoring requires only site and canonical callee identity')
            parameters=ResolvedCallableImport(resolve(current,parameters))
            current.store.callable_import_edit=True
        result.append((command,parameters))
    return result


def require_observations(document):
    observed=[json.loads(r['semantic_inputs_json']) for r in document.get('source_dependencies',{}).get('rows',[]) if r['kind']==13]
    for row in imports(document['policy']):
        matching=[r for r in observed if r['section']==0 and r['consumer']==row['call_site']]
        expected={'owner':row['callee']['canonical_owner'],'entry_offset':row['callee']['entry_offset'],
                  'contract_sha256':row['callee']['contract_sha256']}
        if len(matching)!=1 or matching[0].get('canonical_callee')!=expected:
            raise ValueError('native callable import was not consumed at the exact call site')


def require_current(current):
    if 'policy/function_summaries' not in current.manifest['groups']:return
    rows=imports(policy(current,kind='import'))
    if rows:
        _auth()
        from .definition_project_index import OwnerIndex
        project=getattr(current.store,'project',None)
        if project is not None and hasattr(project,'require_import_edges'):
            project.require_import_edges(current,rows)
        elif project is None or 'callable_callers' not in project.record:raise ValueError('canonical callable dependency index absent')
        if not hasattr(project,'require_import_edges'):
            index=OwnerIndex(project.store.root,project.record['callable_callers'])
            targets=sorted({r['callee']['canonical_owner'] for r in rows})
            if index.get('out:'+current.store.owner,[])!=targets or any(current.store.owner not in index.get('in:'+t,[]) for t in targets):
                raise ValueError('canonical callable dependency index differs from caller input')
    for row in rows:
        fresh=resolve(current,row)
        if fresh['callee']!=row['callee'] or fresh['effects']!=row['effects']:
            raise ValueError('stale canonical callable input: refresh dependent caller before publication')


def local_contracts(value):
    return [{k:v for k,v in r.items() if k!='note'} for r in value['function_summaries'] if r.get('callable_kind')!='import']


def require_policy_current(current,value,project):
    _auth()
    for row in imports(value):
        fresh=resolve(current,row,project=project)
        if fresh['callee']!=row['callee'] or fresh['effects']!=row['effects']:
            raise ValueError('dependency_conflict: canonical callable input changed before publication')


def update_index(root,index,owner,before,after):
    from .definition_project_index import OwnerIndex
    old={r['callee']['canonical_owner'] for r in imports(before)}
    new={r['callee']['canonical_owner'] for r in imports(after)}
    if not old and not new:return index
    if index is None:index=OwnerIndex.create(root,{})
    for target in old|new:
        key='in:'+target;callers=set(index.get(key,[]))
        if target in old and owner not in callers:raise ValueError('canonical caller index differs from accepted definition')
        callers.discard(owner)
        if target in new:callers.add(owner)
        index=index.with_value(key,sorted(callers)) if callers else index.without_value(key)
    key='out:'+owner
    return index.with_value(key,sorted(new)) if new else index.without_value(key)


def dependents(project,owner):
    if hasattr(project,"dependents"):return project.dependents(owner)
    from .definition_project_index import OwnerIndex
    return (OwnerIndex(project.store.root,project.record['callable_callers']).get('in:'+owner,[])
            if 'callable_callers' in project.record else [])


def has_dependents(current):
    project=getattr(current.store,'project',None)
    if project is not None and 'callable_callers' in project.record:_auth()
    return project is not None and bool(dependents(project,current.store.owner))


def _project_view(project,owners):
    from .definition_components import _persist_manifest
    from .definition_projects import ProjectDefinitions
    value=_persist_manifest(project.store,dc.seal({**project.record,'owners':owners.descriptor}))
    view=ProjectDefinitions(project.store.root,project.directory,project.project_root,value)
    view.validate_inputs=project.validate_inputs;view.callable_owner_values=project.callable_owner_values
    return view


def publish_bundle(project,prepared,*,edge_owner=None):
    """Use the one component stager and project publisher for a complete cone.

    Only immutable composition retries after unrelated saves. Native results
    and their semantic read sets are retained; conflicting changes refuse.
    """
    import time
    from .definition_projects import ProjectDefinitions
    from .definition_project_index import OwnerIndex
    from .definition_components import CurrentDefinitions,_persist_manifest,_publish,object_access,DefinitionDependencyConflict
    _auth()
    started=time.perf_counter()
    for attempt in range(1,9):
        observed=project.store.resolve_head()
        live=ProjectDefinitions.open(project.store.root,project.directory,project.project_root,revision=observed)
        if any(live.record.get(k)!=project.record.get(k) for k in ('inputs','input_authority','tool_authority')):
            raise ValueError('dependency_conflict: canonical project input authority changed')
        live.validate_inputs=project.validate_inputs;live.callable_owner_values=project.callable_owner_values
        if edge_owner is not None and dependents(live,edge_owner)!=dependents(project,edge_owner):
            raise ValueError('dependency_conflict: canonical callable readers changed')
        owners=live.manifest['owners'];parents={};stages={};accesses={}
        with object_access(project.store.root) as root_access:
            index=(OwnerIndex(project.store.root,live.record['callable_callers']) if 'callable_callers' in live.record else None)
            for owner,update in sorted(prepared.items()):
                original=live.plan._member_source(owner,live.callable_owner_values).path
                parent=live.open_owner(owner,original)
                manifest,access=update.stage(parent)
                child=CurrentDefinitions.from_prepared(parent.store,original,manifest)
                index=update_index(project.store.root,index,owner,policy(parent),policy(child))
                owners=owners.with_value(owner,manifest['revision'])
                parents[owner]=parent;stages[owner]=manifest;accesses[owner]=access
            fields={**live.record,'owners':owners.descriptor}
            if index is not None and len(index):fields['callable_callers']=index.descriptor
            else:fields.pop('callable_callers',None)
            root=_persist_manifest(project.store,dc.seal(fields))
            candidate=ProjectDefinitions(project.store.root,project.directory,project.project_root,root)
            candidate.validate_inputs=project.validate_inputs;candidate.callable_owner_values=project.callable_owner_values
            # Reuse the existing canonical identity checks against the complete
            # candidate, not a callee-first intermediate project.
            for owner in stages:
                original=candidate.plan._member_source(owner,candidate.callable_owner_values).path
                candidate.open_owner(owner,original)
        with project.store._lock(exclusive=True):
            if project.store._head_unlocked()!=observed:continue
            authenticated=0
            for owner,update in prepared.items():
                parent=parents[owner]
                update._checked_changes(parent,merge=False)
                authenticated+=(parent.authenticate_objects() if update.objects is None
                                else update.objects.bind_publication(project.store.root))
                authenticated+=accesses[owner].bind_publication(project.store.root)
            authenticated+=root_access.bind_publication(project.store.root)
            project.validate_inputs()
            _publish(project.store,root)
        return root,{'coupled_project':{'before':live.revision,'after':root['revision']},
            'immutable_staging_attempts':attempt,'authenticated_component_bytes':authenticated,
            'canonical_owners_prepared':sorted(prepared),'publication_roots':1,
            'effective_owner_parents':{owner:parent.revision for owner,parent in parents.items()},
            'reconciled_components':sum(parent.manifest['groups'].get(k)!=prepared[owner].base.manifest['groups'].get(k)
                for owner,parent in parents.items() for k in (prepared[owner].inventory_ignored or ())),
            'preparation_and_commit_seconds':time.perf_counter()-started}
    raise ValueError('publication_retry_limit: canonical project repeatedly changed')


def save_coupled(current,directory,source,intents,comments,pending):
    import copy
    from .definition_components import CurrentDefinitions
    from amiga_reversing.disasm.restoration_current_semantics import _save
    project=current.store.project;callee=current.store.owner
    if hasattr(project,'save_coupled'):return project.save_coupled(current,directory,source,intents,comments,pending)
    result=_save(current,directory,source,intents,comments,pending,prepare_only=True)
    # Changes outside the accepted callable boundary do not invalidate a
    # caller. Retain the current dependency and avoid a needless native solve.
    if (local_contracts(policy(current))==local_contracts(result['candidate']['policy']) and
            current.value('definitions/spans')==result['candidate']['definitions']['spans']):
        changed=result['prepared'].commit();changed.intent_details=result['authored']
        pending.update(outcome='accepted',result_revision=changed.revision,
            scope=result['profile']['scope'],reconciliation=result['profile'],reconciled_components=0)
        return changed
    manifest,_=result['prepared'].stage(current)
    view=_project_view(project,project.manifest['owners'].with_value(callee,manifest['revision']))
    updates={callee:result['prepared']};profiles={callee:result['profile']}
    for owner in dependents(project,callee):
        original=project.plan._member_source(owner,project.callable_owner_values).path
        old=project.open_owner(owner,original)
        # The old accepted caller is the base; the resolver reads the privately
        # staged callee. Neither root is presented as a current live revision.
        store=copy.copy(old.store);store.project=view
        caller=CurrentDefinitions.open(store,original,revision=old.revision)
        requests=[('target.function_summary.add',{'hunk':0,'callable_kind':'import','call_site':r['call_site'],
            'callee':{k:r['callee'][k] for k in ('canonical_owner','entry_offset','function_summary_id')}})
            for r in imports(policy(old,kind='import')) if r['callee']['canonical_owner']==callee]
        item=_save(caller,directory,view.plan._member_source(owner,view.callable_owner_values),requests,[],{},prepare_only=True)
        updates[owner]=item['prepared'];profiles[owner]=item['profile']
    root,profile=publish_bundle(project,updates,edge_owner=callee)
    from .definition_project_index import OwnerIndex
    changed=CurrentDefinitions.open(current.store,current.original,revision=OwnerIndex(project.store.root,root['owners'])[callee])
    changed.store.published_project_revision=root['revision']
    changed.commit_profile={**profile,'effective_parent_revision':profile['effective_owner_parents'][callee]}
    changed.intent_details=result['authored']
    pending.update(outcome='accepted',scope='canonical_callable_dependency_cone',result_revision=changed.revision,
        reconciliation={'scope':'canonical_callable_dependency_cone','owners':profiles},
        reconciled_components=profile['reconciled_components'],seconds=profile['preparation_and_commit_seconds'])
    return changed


def undo_coupled(current,action):
    _auth()
    from .definition_projects import ProjectDefinitions
    from .definition_components import CurrentDefinitions,ScopedComponentUpdate
    project=current.store.project
    parts=action.split(':')
    if len(parts)!=3 or parts[0]!='definition-project-semantic':raise ValueError('invalid coupled semantic action')
    before=ProjectDefinitions.open(project.store.root,project.directory,project.project_root,revision=parts[1])
    after=ProjectDefinitions.open(project.store.root,project.directory,project.project_root,revision=parts[2])
    if any(snapshot.record.get(k)!=project.record.get(k) for snapshot in (before,after)
           for k in ('inputs','input_authority','tool_authority')):
        raise ValueError('dependency_conflict: coupled inverse input/authority differs')
    changed=before.manifest['owners'].changed_keys(after.manifest['owners'])
    if current.store.owner not in changed:raise ValueError('wrong canonical owner for coupled semantic inverse')
    for owner in changed:
        if dependents(project,owner)!=dependents(after,owner):
            raise ValueError('dependency_conflict: coupled inverse reader set changed')
    updates={}
    for owner in changed:
        original=project.plan._member_source(owner,project.callable_owner_values).path
        live=project.open_owner(owner,original)
        prior=CurrentDefinitions.open(live.store,original,revision=before.manifest['owners'][owner])
        saved=CurrentDefinitions.open(live.store,original,revision=after.manifest['owners'][owner])
        ignored=frozenset(('policy/entry_comments','review_notes'))
        expected={k:v for k,v in saved.manifest['groups'].items() if k not in ignored}
        updates[owner]=ScopedComponentUpdate.restore(live,prior,expected,ignored=ignored)
    root,profile=publish_bundle(project,updates)
    current.store.published_project_revision=root['revision']
    return {'revision':root['revision'],'subject_revision':root['revision'],'commit_profile':profile,
            'semantic_analysis_runs':0,'scope':'coupled_canonical_inverse'}
