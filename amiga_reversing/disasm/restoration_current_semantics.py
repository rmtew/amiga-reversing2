"""Current-definition reconciliation used by the normal Restore dispatcher.

Jobs are disposable request state. Definitions and source decisions live only
in the component store. Closed scalar-layout owners use the ordinary native
routine solver; exact inverses restore accepted definitions directly. Broader
control, alias and call-dependent changes retain conservative reconciliation.
"""
from amiga_reversing.tools.definition_resources import scoped as resource_scoped

import contextlib
import json
import threading
import time
import uuid

from amiga_reversing.disasm import restoration_definition_intents as definitions
from amiga_reversing.disasm import restoration_owner_definitions as owners
from amiga_reversing.tools import definition_checkpoint as dc
from amiga_reversing.tools import source_definition_records as sr
from amiga_reversing.tools.definition_components import DefinitionDependencyConflict

_lock = threading.Lock()
_job_changed = threading.Condition(_lock)
_jobs = {}
# Job records are disposable coordination, never edit history. Accepted
# definitions and action tokens remain durable after result eviction.
_MAX_ACTIVE_JOBS=8
_MAX_COMPLETED_PER_OWNER=8
_MAX_COMPLETED_BYTES=8*1024*1024
_MAX_COMPLETED_JOBS=128
from concurrent.futures import ThreadPoolExecutor
_workers=ThreadPoolExecutor(max_workers=_MAX_ACTIVE_JOBS,thread_name_prefix='restore-propagation')


def _prune_jobs_locked():
    completed=[]
    for owner,records in list(_jobs.items()):
        ready=[(key,value) for key,value in records.items() if value['status'] in ('completed','failed')]
        for key,value in ready[:-_MAX_COMPLETED_PER_OWNER]:records.pop(key,None)
        completed.extend((value.get('_finished',0),owner,key,value.get('_charge',0))
                         for key,value in records.items() if value['status'] in ('completed','failed'))
    completed.sort();total=sum(row[3] for row in completed)
    while completed and (len(completed)>_MAX_COMPLETED_JOBS or total>_MAX_COMPLETED_BYTES):
        _,owner,key,charge=completed.pop(0);_jobs[owner].pop(key,None);total-=charge
    for owner in [owner for owner,records in _jobs.items() if not records]:_jobs.pop(owner)


def retained_job_resources():
    with _lock:
        records=[value for group in _jobs.values() for value in group.values()]
        return {'records':len(records),'active':sum(v['status']=='running' for v in records),
                'completed_bytes':sum(v.get('_charge',0) for v in records)}

TYPE_COMMANDS = frozenset({
    'target.custom_struct.add', 'target.custom_struct.edit', 'target.custom_struct.rename', 'target.custom_struct.remove',
    'target.custom_struct_field.add', 'target.custom_struct_field.rename',
    'target.custom_struct_field.remove', 'target.custom_struct_field.edit',
})
LEXICAL = frozenset({'policy/entry_comments','review_notes'})
COMMANDS = TYPE_COMMANDS | owners.COMMANDS | definitions.COMMANDS


def _job_key(current):
    return getattr(current.store, 'job_identity', str(current.store.root.resolve()))


def _snapshot_locked(key, job_id=None):
    jobs = _jobs.get(key, {})
    if job_id is not None and job_id not in jobs:
        raise ValueError('unknown semantic job; result may have expired; refresh the accepted current revision before retrying')
    value = jobs.get(job_id) if job_id is not None else next(reversed(jobs.values()), None)
    if value is None:return None
    if '_public' in value:return value['_public']
    # Never traverse a solver's mutable profile while it is being updated.
    # Running status has only fixed scalar fields and its immutable binding;
    # the complete result/profile is frozen once, after the worker finishes.
    fields=('job_id','status','base_revision','binding','scope','discarded_work',
            'retried_work','reconciled_components','seconds','bounded_preflight_refusal')
    return {**{name:value[name] for name in fields if name in value},
            'result_revision':None,'record_complete':False,'current_evidence':False}


def job(current, job_id=None):
    """Attach historical coordination to an independently authenticated view."""
    with _lock:return _snapshot_locked(_job_key(current),job_id)


def historical_job(directory,target_id,body):
    """Exact process-owned record, without promising current source/HEAD.

    This is neither a durable audit log nor an independent build receipt.
    No source, manifest, alias mapping or native image is consumed here.
    """
    from pathlib import Path
    allowed={'operation','state_scope','job_id','member_id','wait_seconds'}
    if (set(body)-allowed or body.get('operation')!='state' or body.get('state_scope')!='job'
            or not isinstance(body.get('job_id'),str) or not body['job_id']):
        raise ValueError('historical job scope needs one exact job_id; current input/revision options require current scope')
    owner=body.get('member_id')
    if owner is not None and (not isinstance(owner,str) or not owner):
        raise ValueError('historical job scope needs its exact canonical owner')
    wait=body.get('wait_seconds',0)
    import math
    if type(wait) not in (int,float) or not 0<=wait<=30 or not math.isfinite(wait):
        raise ValueError('job wait_seconds must be finite and between 0 and 30')
    deadline=time.monotonic()+wait
    key=str((Path(directory)/'.restore-current').resolve())
    if owner is not None:key+=':'+owner
    with _job_changed:
        while True:
            value=_snapshot_locked(key,body['job_id'])
            binding=value.get('binding',{})
            if binding.get('project_id')!=target_id or binding.get('canonical_owner')!=owner:
                raise ValueError('wrong project/canonical owner for dispatched job')
            remaining=deadline-time.monotonic()
            if value['status']!='running' or remaining<=0:break
            # Condition.wait releases registry ownership; no source, writer or
            # analysis lock is held. Spurious wakes recheck this exact job.
            _job_changed.wait(remaining)
    return {'authority':'dispatched_job_record_v1','state_scope':'job','current_evidence':False,
            'project_id':target_id,'canonical_owner':owner,'job':value,
            **({'wait_result':'terminal' if value['status']!='running' else 'timeout' if wait>0 else 'running',
                'wait_seconds':wait} if 'wait_seconds' in body else {}),
            'scope':'Exact historical dispatch/publication record only; refresh current source before new evidence or edits.'}


def _reseal(document):
    return dc.seal({**document, 'admission_policy_sha256': dc.sha(dc.canonical(document['policy']))})


def _type_layout(policy,name):
    row=next((r for r in policy.get('custom_structs',[]) if r['name']==name),None)
    if row is None:return None
    return {k:([{a:b for a,b in f.items() if a!='name'} for f in v] if k=='fields' else v)
        for k,v in row.items() if k not in {'source','citation'}}


def _check_type_scope(before, after, *, equivalent_identities=()):
    """Keep derived physical-owner and control admission out of this first lane.

    Nominal scalar fields can change source operands without changing accepted
    instruction/data ownership. Pointer/nested fields and materialized physical
    records additionally require retractable discovery/owner definitions.
    """
    old = {row['name']: row for row in before.get('custom_structs', [])}
    new = {row['name']: row for row in after.get('custom_structs', [])}
    changed = {name for name in old.keys() | new.keys() if old.get(name) != new.get(name)}
    widths = {'BYTE': 1, 'UBYTE': 1, 'SBYTE': 1, 'WORD': 2, 'UWORD': 2,
              'SWORD': 2, 'LONG': 4, 'ULONG': 4, 'SLONG': 4}
    for family in (old, new):
        for name, record in family.items():
            for field in record.get('fields', []):
                if name in changed and (
                        field.get('value_kind', 'scalar') != 'scalar' or
                        field.get('struct') or field.get('pointer_struct') or field.get('named_base') or
                        field.get('equate_group') or widths.get(field['type']) != field['size']):
                    raise ValueError('wider analysis required: pointer/nested or nonprimitive type dependency')
                if field.get('struct') in changed or (field.get('pointer_struct') in changed and
                        _type_layout(before,field['pointer_struct']) != _type_layout(after,field['pointer_struct'])):
                    raise ValueError('wider analysis required: incoming nested type dependency')
    # Renaming an identical scalar record does not alter its physical
    # interpretation. Only an explicit identity projection may establish this;
    # shape/field edits and all pointer/nested checks above remain conservative.
    physical_changed=changed-set(equivalent_identities)
    for policy, affected in ((before, physical_changed), (after, physical_changed & old.keys())):
        if any(row.get('struct_name') in affected for row in policy.get('seeded_entities', [])):
            raise ValueError('wider analysis required: materialized physical field owner')
        if any((element.get('type_binding') or {}).get('bound_type_id') in affected
               for layout in policy.get('data_block_layouts', []) for element in layout.get('elements', [])):
            raise ValueError('wider analysis required: materialized record binding')


def start(current, directory, source, intents, *, comments=(), single=True, entry_count=1):
    """Dispatch in the existing owner process; only commit creates saved state."""
    from pathlib import Path
    from amiga_reversing.tools.definition_resources import freeze
    key = _job_key(current)
    project=getattr(current.store,'project',None)
    binding=freeze({'schema':'restore-dispatched-job-v1','project_id':Path(directory).name,
        'canonical_owner':getattr(current.store,'owner',None),
        'base_owner_revision':current.revision,
        'base_project_revision':project.revision if project is not None else current.revision,
        'input_authority':project.record.get('input_authority',{'kind':'mutable'}) if project is not None else (getattr(current,'input_authority',None) or {'kind':'mutable'}),
        'tool_authority':current.tool_authority or {'kind':'mutable'},
        'owner_identity':{k:current.manifest['header'][k] for k in ('member','input','context','backend_sha256')}})
    with _lock:
        _prune_jobs_locked()
        if sum(v['status']=='running' for group in _jobs.values() for v in group.values())>=_MAX_ACTIVE_JOBS:
            raise ValueError('analysis capacity busy; current definitions and foreground reads remain available')
        pending = {'job_id': uuid.uuid4().hex, 'status': 'running',
                   'base_revision': current.revision, 'result_revision': None,'binding':binding,
                   'discarded_work': 0, 'retried_work': 0, 'reconciled_components': 0,
                   'scope': 'whole_accepted_cfg_reconciliation'}
        _jobs.setdefault(key, {})[pending['job_id']] = pending
    def worker():
        try:
            from amiga_reversing.tools.definition_resources import operation
            with operation() as frame:
                from amiga_reversing.tools.definition_publication_outcome import OutcomeRequest
                frame.publication_request=OutcomeRequest.for_intents(intents,single)
                changed = _save(current, directory, source, intents, comments, pending)
                tag = 'definition-semantic-with-comments' if comments else 'definition-semantic'
                parent = changed.commit_profile.get('effective_parent_revision', current.revision)
                coupled=changed.commit_profile.get('coupled_project')
                action_id=(f"definition-project-semantic:{coupled['before']}:{coupled['after']}" if coupled else f'{tag}:{parent}:{changed.revision}')
                action_id=changed.commit_profile.get('action_id',action_id)
                action = {'action_id': action_id,
                          'kind': 'current_semantic', 'atomic_entries': entry_count}
                if single and getattr(changed, 'intent_details', None):
                    action.update(changed.intent_details[0])
                if single and intents[0][0] in owners.COMMANDS:
                    parameters = intents[0][1]
                    owner_id = parameters.get('layout_id')
                    if owner_id is None:
                        ids = {row['layout_id'] for row in parameters.get('renames', [])}
                        owner_id = next(iter(ids)) if len(ids) == 1 else None
                    from amiga_reversing.tools import definition_physical_policy as physical
                    from amiga_reversing.tools.definition_publication_outcome import PublishedOutcome
                    if isinstance(changed,PublishedOutcome):
                        if not changed.layout_requested:raise ValueError('publication outcome lacks requested layout')
                        action['data_block_layout']=changed.data_block_layout
                    else:
                        group=changed.manifest['groups'].get('policy/data_block_layouts')
                        action['data_block_layout'] = (physical.owner(changed,owner_id) if physical.present(group) and owner_id is not None else
                            next((row for row in changed.value('policy/data_block_layouts') if row['layout_id']==owner_id),None))
                result = {'revision': changed.revision, 'subject_revision': changed.revision,
                          'current_evidence':False,'evidence_scope':'published_revision',
                          'authority': 'current_definitions_review_v1',
                          **({'action': action} if single else {'actions': [action]}),
                          'semantic_analysis_runs': 0 if changed.commit_profile.get('canonical_symbol_replacement') else changed.commit_profile.get('semantic_analysis_runs',1), 'commit_profile': changed.commit_profile}
                from amiga_reversing.tools.definition_publication_outcome import PublishedOutcome
                if isinstance(changed,PublishedOutcome):result.update(changed.revision_fields(semantic=True))
                else:
                    if getattr(changed.store,'project',None) is not None and hasattr(changed,'owner_revision'):result['owner_revision']=changed.owner_revision
                    if getattr(changed,'input_authority',None) is not None:
                        result['input_authority']=changed.input_authority
                    if changed.tool_authority is not None:
                        result['tool_authority']=changed.tool_authority
                    project_revision=getattr(changed.store,'published_project_revision',None)
                    if project_revision is not None:
                        project=changed.store.project
                        result.update(owner_revision=changed.revision,revision=project_revision,subject_revision=project_revision,
                            input_authority=project.record.get('input_authority',{'kind':'mutable'}),
                            tool_authority=project.record.get('tool_authority',{'kind':'mutable'}))
            with _lock:
                pending.update(_terminal='completed', result=result)
        except BaseException as exc:
            try:
                observed = current.store.resolve_head()
            except (ValueError, OSError):
                observed = None
            with _lock:
                pending.update(_terminal='failed', outcome='conflict' if 'dependency_conflict' in str(exc) else 'refused',
                               error=str(exc), discarded_work=1, observed_revision=observed,
                               changed_components=getattr(exc, 'changed_components', []))
        finally:
            from amiga_reversing.tools.definition_resources import retained_size
            # The sole worker now owns a finished result. Freeze off the registry
            # lock; polling never copies it or rebuilds an accepted source view.
            terminal=pending.pop('_terminal','failed')
            public=freeze({**{k:v for k,v in pending.items() if not k.startswith('_')},
                           'status':terminal,'record_complete':True,'current_evidence':False,
                           'publication':({'status':'reported','revision':pending['result']['revision']}
                               if terminal=='completed' else
                               {'status':'unreported','note':'Failure does not prove unchanged HEAD; refresh current source.'})})
            record={'status':terminal,'_public':public,'_finished':time.monotonic(),'_charge':0}
            record['_charge']=retained_size(record)
            with _lock:
                _jobs[key][pending['job_id']]=record
                _prune_jobs_locked()
                _job_changed.notify_all()
    _workers.submit(worker)
    with _lock:return _snapshot_locked(key,pending['job_id'])


@resource_scoped
def _save(current, directory, source, intents, comments, pending, *, prepare_only=False):
    """Reconcile once off the writer lock, then publish on an exact read set."""
    if getattr(current.store,'backend',None)=='append-first' and intents and all(c=='label.rename' for c,_ in intents):
        from amiga_reversing.tools.definition_binding_program import prepare_rename
        return prepare_rename(current,directory,source,intents,comments,pending)
    if 'source_globals/symbol_program' in current.manifest['groups']:
        from amiga_reversing.tools.source_symbol_program import save_rename
        if ('source_routine_inputs' not in current.manifest['groups'] and
                intents and all(command=='label.rename' for command,_ in intents)):
            return save_rename(current,directory,source,intents,comments,pending)
    # A rename still takes the conservative native source-planning route.
    # Retain that route's actual consumed/written objects rather than walking
    # the complete owner inventory again under the publication lock.
    if (getattr(current.store,'backend',None)!='append-first' and not prepare_only and
            intents and all(command=='label.rename' for command,_ in intents)):
        from amiga_reversing.tools.definition_components import object_access
        with object_access(current.store.root) as objects:
            return _save_impl(current,directory,source,intents,comments,pending,
                prepare_only=prepare_only,publication_objects=objects)
    return _save_impl(current,directory,source,intents,comments,pending,prepare_only=prepare_only)


def _save_impl(current,directory,source,intents,comments,pending,*,prepare_only=False,publication_objects=None):
    from amiga_reversing.disasm.effective_metadata import reduce_definition_type_intent
    from amiga_reversing.disasm.target_metadata import TargetMetadata, target_metadata_json_payload

    from amiga_reversing.tools.definition_resources import current as resource_frame
    project = getattr(current.store, 'project', None)
    if current.tool_authority is not None:
        resource_frame().bind_tool_authority(current.tool_authority)
    started = time.perf_counter()
    try:
        from amiga_reversing.tools import definition_callable_imports as callable_inputs
        if not prepare_only and callable_inputs.has_dependents(current):
            return callable_inputs.save_coupled(current,directory,source,intents,comments,pending)
        intents=callable_inputs.resolve_intents(current,intents)
        from amiga_reversing.tools import definition_physical_policy as physical
        from amiga_reversing.tools.definition_type_scopes import WiderAnalysisRequired
        if not prepare_only and len(intents)==1 and intents[0][0]=='target.data_block.element.set':
            try:return physical.save(current,directory,source,intents,comments,pending)
            except WiderAnalysisRequired as refusal:pending['keyed_physical_refusal']=str(refusal)
        from amiga_reversing.tools import definition_type_scopes
        if getattr(current.store,'backend',None)!='append-first' and not prepare_only and len(intents)==1 and intents[0][0] in {'target.code.seed','target.seed.remove'}:
            from amiga_reversing.tools import definition_control_regions
            try:return definition_control_regions.save(current,directory,source,intents,comments,pending)
            except definition_type_scopes.WiderAnalysisRequired as refusal:
                pending['selected_control_refusal']=str(refusal)
        canonical='source_globals/symbol_program' in current.manifest['groups']
        try:
            if prepare_only:raise definition_type_scopes.WiderAnalysisRequired('coordinated callable preparation')
            return definition_type_scopes.save(current,directory,source,intents,pending=pending,comments=comments)
        except definition_type_scopes.WiderAnalysisRequired as refusal:
            pending['bounded_preflight_refusal'] = str(refusal)
        if getattr(current.store,'backend',None)=='append-first':
            pending['publication_contract']='complete native owner generation required: '+pending.get('bounded_preflight_refusal','unknown')
        materialized_at=time.perf_counter()
        baseline = current.document()
        if canonical:
            from amiga_reversing.tools import source_symbol_program as symbols
            baseline=symbols.resolved(baseline)
        materialization_seconds=time.perf_counter()-materialized_at
        materialized_rows=sum(len(v) for v in baseline['definitions'].values() if isinstance(v,list))+len(baseline['source_selections'])
        if any(baseline.get(name) for name in (
                'source_record_views', 'source_routine_inputs', 'source_expression_ownership')):
            from amiga_reversing.tools.definition_region_storage import context_definitions
            contexts=context_definitions(baseline)
            if not contexts:
                raise ValueError('wider analysis required: scoped source dependencies need reconciliation')
            baseline={**baseline,'source_routine_inputs':contexts}
            baseline.pop('source_expression_ownership',None)
        # Comments have no semantic effect and remain owned by the lexical
        # writer. Do not feed stale comment text into the native source planner.
        policy = {**baseline['policy'], 'entry_comments': []}
        candidate = {**baseline, 'policy': policy}
        authored = []
        scope_before = baseline['policy']
        identity_destinations={row['name']:row['name'] for row in baseline['policy'].get('custom_structs',[])}
        for command, parameters in intents:
            if command in definitions.COMMANDS:
                if policy.get('data_block_layouts') and isinstance(parameters,definitions.SelectedSeed):
                    candidate,details=owners.apply_independent_seed(candidate,directory,source,command,parameters,
                        identity='current_definition:'+current.revision,spans=baseline['definitions']['spans'],size=baseline['input']['size'])
                    policy=candidate['policy'];authored.append(details)
                    continue
                fields, details = definitions.reduce(directory, policy, command, parameters, source=source,
                    identity='current_definition:'+current.revision, spans=baseline['definitions']['spans'],
                    size=baseline['input']['size'],accepted_owner=current.manifest['header']['member'] if getattr(current.store,'backend',None)=='append-first' else None)
                policy.update(fields)
                authored.append(details)
                continue
            if command == 'label.rename':
                from amiga_reversing.disasm.effective_metadata import (
                    reduce_definition_label_intent,
                )
                if owners.GROUP in candidate:
                    raise ValueError('wider label analysis required: physical owner composition')
                policy.update(json.loads(dc.canonical(reduce_definition_label_intent(
                    directory, TargetMetadata.from_dict(policy), parameters, binary_source=source,
                    intent_identity='current_definition:'+current.revision))))
                continue
            if command in owners.COMMANDS:
                candidate = owners.apply(candidate, directory, source, command, parameters,
                    intent_identity='current_definition:'+current.revision,
                    accepted_owner=current.manifest['header']['member'] if getattr(current.store,'backend',None)=='append-first' else None)
                policy = candidate['policy']
                continue
            # Shared codec uses JSON arrays, not Python tuple wire values.
            definition_before={**candidate,'policy':dict(policy)}
            metadata, intent = reduce_definition_type_intent(
                directory, TargetMetadata.from_dict(policy), command, parameters,
                binary_source=source, intent_identity='current_definition:'+current.revision,
                accepted_owner=current.manifest['header']['member'] if getattr(current.store,'backend',None)=='append-first' else None)
            del metadata
            policy.update(json.loads(dc.canonical(intent['changed_definition_fields'])))
            names=intent.get('renamed_type_identities',{})
            if names:
                from amiga_reversing.disasm.target_metadata import rename_custom_type_identities
                scope_before=json.loads(dc.canonical(target_metadata_json_payload(rename_custom_type_identities(TargetMetadata.from_dict(scope_before),names))))
                identity_destinations={old:names.get(new,new) for old,new in identity_destinations.items()}
                candidate=owners.rebind_type_identities(definition_before,{**candidate,'policy':policy},names,directory,source)
                policy=candidate['policy']
        projected={row['name']:row for row in scope_before.get('custom_structs',[])}
        final={row['name']:row for row in policy.get('custom_structs',[])}
        equivalent={name for old,new in identity_destinations.items() if old!=new and new in final
                    and projected.get(new)==final[new] for name in (old,new)}
        _check_type_scope(baseline['policy'], policy, equivalent_identities=equivalent)
        from amiga_reversing.disasm.restoration_runtime_definitions import check_scope,control_views
        check_scope(policy,baseline['input']['size'])
        candidate = _reseal({**candidate, 'policy': policy})
        runtime_views = control_views(policy) != control_views(baseline['policy'])
        # These declarations feed the native control/required-label producer.
        # A changed name in the certified literal route has already returned;
        # wider declaration changes must replace its complete contribution.
        control_fields=[key for key in ('seeded_code_entrypoints','seeded_code_labels','seeded_entities')
                        if policy.get(key,[])!=baseline['policy'].get(key,[])]
        control = bool(control_fields) or runtime_views
        if control:
            if baseline['context']['entry_address'] is None:
                # Data formats/names also own native facts and required-label
                # requests. Replace them with the same complete producer,
                # retaining its data_only input and disabled implicit entry.
                dc.require_data_only_policy(policy)
                if runtime_views:
                    raise ValueError('code-root changes require explicit data-to-code owner admission; current owner is data-only')
            else:
                roots = {baseline['context']['entry_address']-baseline['context']['load_address']}
                roots.update(r['addr'] for r in baseline['policy'].get('seeded_code_entrypoints',[]) if r.get('hunk',0) in (None,0))
                if any(r['kind'] in (1,2) and r['reason'] in (1,2,3) and r['offset'] not in roots
                       for r in baseline['definitions']['facts']):
                    raise ValueError('wider control analysis required: independent root has no current owner definition')
        contextual=bool(candidate.get('source_routine_inputs'))
        # Certified bindings already returned through keyed accepted inputs.
        # Unsupported closures use the one wider producer, not a second
        # whole-document attempt at the same selected transaction.
        artifact, captured, _ = dc.reconcile_artifact(candidate, current.original, canonical_output=canonical and not contextual, **({'control':True, 'runtime_views':runtime_views} if control else {}))
        with contextlib.closing(artifact):
            candidate = sr.capture_source_definitions(candidate, artifact, captured,raw=current.raw)
            extent_work={'scope':'one shared full/selected admission contract; proofs rederived by atomic publisher; pre-projection refresh retired'}
            profile = dict(artifact._definition_profile)
            profile['accepted_context_regions']=captured.get('accepted_context_regions',[])
            profile['control_extent_revalidation']=extent_work
            profile['subject_accepted_instructions'] = len(candidate['definitions']['spans'])
            profile['ordinary_work']={'baseline_materialization_seconds':materialization_seconds,
                'whole_owner_document_materialized':True,'materialized_definition_rows':materialized_rows,
                'materialized_output_ownership_headers':int('output_ownership' in baseline['definitions']),
                'accepted_cfg_input_instructions':len(baseline['definitions']['spans']),
                'accepted_cfg_input_bytes':sum(r['size'] for r in baseline['definitions']['spans']),
                'source_selections_replanned':len(candidate['source_selections']),
                'original_bytes_authenticated':baseline['input']['size'],'distinct_semantic_owners_reopened':1,
                'decoded_instruction_visits':None,'copied_definition_bytes':None,
                'counter_limits':'No per-visit decoder or Python copy-byte counters; exact materialized rows and solver input extents.',
                'native_stages':{k:v for k,v in profile.get('native_profile',{}).items()
                    if k in {'queue_iterations','platform_analysis_typed_graph_seconds','platform_analysis_typed_flow_seconds'}},
                'scope':'whole canonical owner; row counts are actual input/output rows, not a byte-copy estimate'}
        with _lock:
            pending['reconciliation'] = profile
            pending['scope'] = profile['scope']
        callable_inputs.require_observations(candidate)
        candidate['policy']['entry_comments'] = baseline['policy'].get('entry_comments', [])
        for offset, text in comments:
            rows = candidate['policy']['entry_comments']
            from amiga_reversing.tools.definition_comment_edit import set_comment
            set_comment(rows,offset,text)
        candidate = _reseal(candidate)
        owned_bodies=None
        if contextual:
            from amiga_reversing.tools import source_symbol_program as symbols
            output={}
            candidate=symbols.project(candidate,owned_output=output)
            owned_bodies=output['bodies']
            from amiga_reversing.tools.definition_routine_inputs import validate_call_contexts
            validate_call_contexts(candidate)
            profile['canonical_projection']='complete accepted region outputs through the shared native capture'
        elif canonical:
            owned_bodies=captured['owned_body_output']
            output=sr.OwnedOutputReplacement.full(current,baseline,candidate,captured)
            symbols.require_source_bodies(candidate,output)
            candidate=symbols.install_program(candidate,captured['canonical_program'],schema=current.manifest["groups"][symbols.GROUP]["header"]["schema"])
            profile['owned_output']={**output.report,'control_input_fields':control_fields,'runtime_views_changed':runtime_views}
            profile['canonical_projection']='native owned accepted-program handoff; no named DTO reconstruction'
        if not contextual and not canonical:owned_bodies=captured.get('owned_body_output')
        removed = ({'record_projection_inputs','source_expression_ownership'}-candidate.keys()) & current.manifest['groups'].keys()
        if owners.GROUP not in candidate and owners.GROUP in current.manifest['groups']:
            from amiga_reversing.tools import definition_physical_policy as physical
            # Cold independent assertions may be absent while the same primary
            # source/name authority remains. The full producer below owns its
            # replacement; do not simultaneously retract that replacement.
            if not physical.authority_present(current.manifest['groups'][owners.GROUP]):removed.add(owners.GROUP)
        preparing_at=time.perf_counter()
        prepared = current.prepare_update(candidate, ignore_groups={'review_notes'} if comments else LEXICAL,
            compose_groups={'policy/entry_comments'} if comments else (), remove_groups=removed,objects=publication_objects,owned_bodies=owned_bodies)
        if prepared.owned_proof_work is not None:
            profile['owned_proof_replacement']={**prepared.owned_proof_work,'prepare_seconds':time.perf_counter()-preparing_at}
        if canonical:
            profile['canonical_proof_rederivation']={'scope':'whole accepted owner; native boundary re-evaluation, not digest refresh',
                'prepare_seconds':time.perf_counter()-preparing_at,
                'type_inputs':sum(n.startswith('source_type_inputs/') for n in prepared.changes),
                'routine_boundaries':sum(n.startswith('source_routine_boundaries/') for n in prepared.changes),
                'input_source_units':len(candidate['source_selections'])}
        if prepare_only:return {'prepared':prepared,'candidate':candidate,'authored':authored,'profile':profile}
        try:
            changed = prepared.commit()
        except DefinitionDependencyConflict:
            from amiga_reversing.tools.definition_append_current import PreparedGeneration
            # This generation has already used its primary semantic-parent
            # contract. A genuine changed input must not enter the retired
            # physical-owner reconstruction or lose the actual conflict.
            if comments or isinstance(prepared,PreparedGeneration):
                raise
            # The original native result is retained. Reconcile only a proved
            # independent owner/source delta, then use the shared atomic
            # publisher again. A second movement refuses; no hidden solver retry.
            from amiga_reversing.disasm.restoration_owner_composition import compose
            live = current.store.open_current(current.original, revision=current.store.resolve_head())
            merged, composition = compose(baseline, candidate, live.document(), directory, source)
            from amiga_reversing.tools import definition_owned_program as primary
            bodies=primary.owned_body_proof(merged) if primary.present(live) else None
            changed = live.prepare_update(merged, ignore_groups=LEXICAL,objects=publication_objects,owned_bodies=bodies).commit()
            changed.commit_profile.update(effective_parent_revision=live.revision,
                                          dependency_composition=composition)
            keys = live.manifest['groups'].keys() | current.manifest['groups'].keys()
            changed.commit_profile['reconciled_components'] += sum(
                live.manifest['groups'].get(k) != current.manifest['groups'].get(k) for k in keys)
        with _lock:
            pending.update(outcome='accepted', result_revision=changed.revision,
                           reconciled_components=changed.commit_profile['reconciled_components'],
                           reconciliation=profile, seconds=time.perf_counter()-started)
        changed.intent_details = authored
        return changed
    except BaseException:
        with _lock:
            pending.update(seconds=time.perf_counter()-started)
        raise


def undo(current, before, after, *, restore_comments=False, directory=None, source=None):
    """Restore accepted decisions only while their semantic read set matches."""
    saved = current.store.open_current(current.original, revision=after)
    prior = current.store.open_current(current.original, revision=before)
    keys = current.manifest['groups'].keys() | saved.manifest['groups'].keys()
    ignored = {'review_notes'} if restore_comments else LEXICAL
    if (current.manifest['header'] != saved.manifest['header'] or
            prior.manifest['header'] != saved.manifest['header']):
        raise ValueError('dependency_conflict: semantic inverse owner/input/backend binding changed')
    if any(
                current.manifest['groups'].get(key) != saved.manifest['groups'].get(key)
                for key in keys if key not in ignored):
        if restore_comments or directory is None or source is None:
            raise ValueError('dependency_conflict: semantic inverse needs refresh; current definitions changed')
        from amiga_reversing.tools.definition_type_scopes import restore_scalar_types,WiderAnalysisRequired
        try:
            return restore_scalar_types(current,prior,saved,directory,source)
        except WiderAnalysisRequired:
            pass
        from amiga_reversing.disasm.restoration_owner_composition import compose
        document, profile = compose(saved.document(), prior.document(), current.document(), directory, source)
        from amiga_reversing.tools import definition_owned_program as primary
        # The composer has proved the inverse against accepted source outputs.
        # The common native capture owns its complete body payload, just as in
        # forward composition; neither an empty body nor old family inheritance
        # can satisfy the primary publisher.
        bodies=primary.owned_body_proof(document) if primary.present(current) else None
        changed = current.prepare_update(document, ignore_groups=LEXICAL,owned_bodies=bodies).commit()
        changed.commit_profile['dependency_composition'] = profile
        return changed
    # Exact inverse restores current accepted definitions directly. Only the
    # changed object references are consumed; optional full-snapshot proof is
    # independent of an ordinary save. Nonlocal composition above still uses
    # the shared solver and preserves its conservative conflict checks.
    from amiga_reversing.tools.definition_components import root_metadata
    if root_metadata(current.manifest)==root_metadata(prior.manifest):
        from amiga_reversing.tools.definition_components import ScopedComponentUpdate
        expected={key:value for key,value in saved.manifest['groups'].items() if key not in ignored}
        return ScopedComponentUpdate.restore(current,prior,expected,ignored=ignored).commit()
    document = prior.document()
    if not restore_comments:
        document['policy']['entry_comments'] = current.document()['policy'].get('entry_comments', [])
    removed = {owners.GROUP} if owners.GROUP not in document and owners.GROUP in current.manifest['groups'] else set()
    from amiga_reversing.tools import definition_owned_program as primary
    bodies=primary.owned_body_proof(document) if primary.present(current) else None
    return current.prepare_update(_reseal(document), ignore_groups=ignored, remove_groups=removed,owned_bodies=bodies).commit()
