"""Read-only source-scope proposals from explicit current-definition snapshots."""
import contextlib
from amiga_reversing.disasm.behaviour_validation import LoadedSource
from amiga_reversing.tools import definition_checkpoint as dc
from .source_local_scopes import imported_local_family

LOADED_SOURCE=LoadedSource(__file__)


def validate_request(body,owner,*,routing=()):
    LOADED_SOURCE.require_current()
    if set(body)-{'operation','expected_revision','namespace_revision','canonical_owner','source_offset','name',*routing}:
        raise ValueError('unsupported local-scope planning fields')
    if body.get('canonical_owner')!=owner:raise ValueError('wrong_owner: namespace must name the selected canonical owner')
    revision=body.get('namespace_revision')
    if not isinstance(revision,str) or len(revision)!=64 or any(c not in '0123456789abcdef' for c in revision):
        raise ValueError('local-scope planning requires an explicit portable namespace revision')
    if type(body.get('source_offset')) is not int:raise ValueError('local-scope owner requires exact source coordinates')
    return revision


def accepted_boundary(snapshot,offset):
    """Read accepted metadata, never try to render an unclassified position."""
    LOADED_SOURCE.require_current()
    with contextlib.closing(snapshot.view()) as view:
        result=view.query(offset,expected_revision=snapshot.revision,rendered=False)
    span=result.get('accepted_instruction_span')
    return span is not None and span['offset']==offset


def accepted_scope_inputs(snapshot,offset):
    """The native-proved qualified namespace, selected from primary facts."""
    from amiga_reversing.tools import definition_owned_program as owned,definition_physical_policy as physical
    from amiga_reversing.tools.definition_binding_program import SEP
    name='policy/seeded_code_labels';key=owned.key(0,offset)
    descriptor=snapshot.manifest['groups'][name]['chunks'].get(key)
    rows=[snapshot.record(name,key,descriptor=descriptor)] if descriptor is not None else []
    if len(rows)!=1 or '\\' in rows[0]['name']:raise ValueError('ambiguous current source namespace owner')
    prefix=snapshot.owner+SEP+'namespace'+SEP+rows[0]['name']+'\\'
    for _,claim in snapshot.store.items(snapshot.tree,prefix):
        target=claim['target_subject']
        if target[0]!='source' or target[1]!=0 or target[2]<=offset:raise ValueError('unresolved qualified namespace target')
        child=owned.key(0,target[2]);d=snapshot.manifest['groups']['source_globals/labels']['chunks'][child]
        if d.get('scope')!=[key,0]:raise ValueError('native qualified namespace owner differs')
        owner_claim=snapshot.logical_namespace(rows[0]['name'])
        if owner_claim is None or d.get('scope_binding')!=owner_claim['binding_subject']:raise ValueError('native local defining role differs')
        policy=snapshot.manifest['groups'][name]['chunks'].get(child)
        if policy is None:raise ValueError('qualified namespace lacks authored ownership')
        row=snapshot.record(name,child,descriptor=policy)
        if row['name']!=snapshot.record('source_globals/labels',child,descriptor=d)[0]['name']:raise ValueError('stale local source binding')
        rows.append(row)
    return {'seeded_code_labels':rows,'seeded_entities':physical.intersect(snapshot,'seeded_entities',0,offset,offset+1)}


def plan(current,namespace,target_id,body,*,owner,subject,bounds):
    """Use namespace/label codecs and bounded views, not full projection or analysis."""
    LOADED_SOURCE.require_current()
    from . import restoration_current as normal
    from .manual_action_catalog import listing_catalog_manual_payload
    from .listing_context import selected_listing_element_context
    if namespace.manifest['header']!=current.manifest['header']:
        raise ValueError('wrong_namespace_binding: input, decoder, address context or owner differs')
    offset=body['source_offset']
    if not bounds[0]<=offset<bounds[1]:raise ValueError('namespace owner outside selected source view')
    snapshots=(current,) if namespace is current else (current,namespace)
    owner_rows=[]
    for selected in snapshots:
        if not accepted_boundary(selected,offset):
            raise ValueError('namespace owner is not an exact accepted instruction boundary')
        inspected=normal._row(selected,target_id,{'source_offset':offset,'row_kind':'label'})
        row=inspected[0]
        if row['canonical_label_address_domain']!='source' or row['canonical_label_address']!=offset:
            raise ValueError('local scope requires a unique source-domain owner')
        owner_rows.append(inspected)
    def policy(snapshot):
        if getattr(snapshot.store,'backend',None)=='append-first':return accepted_scope_inputs(snapshot,offset)
        return {k:snapshot.value('policy/'+k) if 'policy/'+k in snapshot.manifest['groups'] else []
        for k in ('seeded_code_labels','seeded_entities')}
    origin=policy(namespace)
    live=origin if namespace is current else policy(current)
    family=imported_local_family(origin,live,owner_offset=offset,member_start=bounds[0],member_end=bounds[1],name=body.get('name'))
    desired=family['owner_name']
    if getattr(current.store,'backend',None)=='append-first':
        claim=current.logical_namespace(desired)
        if claim is not None and claim['target_subject']!=['source',0,offset]:raise ValueError('source-local owner name collides with an accepted definition')
    else:
        if any(desired in {r.get('name'),r.get('storage_name')} and
               (r.get('source_section_index',0)!=0 or r.get('source_offset')!=offset)
               for r in current.value('source_globals/labels')):
            raise ValueError('source-local owner name collides with another accepted source identity')
        if any(r['name']==desired for r in current.value('source_globals/declarations')):
            raise ValueError('source-local owner name collides with an accepted declaration')
    entries=[]
    def entry(at,parameters,inspected=None):
        # A proposal needs the ordinary row/catalog contract, not inspect's
        # review-note query or a second reconstruction of the checked owner.
        row,locator,_=inspected if inspected is not None else normal._row(current,target_id,{'source_offset':at,'row_kind':'label'})
        context={'kind':'row','locator':locator}
        commands=normal._commands(normal._row_actions(row),context)
        if not any(r['command_id']=='label.rename' and r['enabled'] for r in commands):
            raise ValueError('normal source label rename unavailable')
        # Schema/coordinate checking only. Do not reduce, apply or emit this payload.
        element=selected_listing_element_context(row,{'element_kind':'label'})
        listing_catalog_manual_payload(row,'label.rename',element_context=element,parameters=parameters)
        return {'command_id':'label.rename','context':context,'parameters':parameters,
            'evidence':{'reason':'Explicit portable namespace snapshot and exact accepted source owner/label; spelling proposal only.',
                        'evidence_refs':[locator['row_key']]}}
    if family['owner_name']!=family['current_owner_name']:entries.append(entry(offset,{'name':desired},owner_rows[0]))
    for child in family.pop('candidates'):
        at=child['source_offset']
        if not accepted_boundary(current,at):
            family['deferred'].append({**child,'reason':'not_an_accepted_instruction_boundary'});continue
        try:entries.append(entry(at,{'name':child['local_name'],'scope':'local','owner_offset':offset}))
        except ValueError as exc:
            if str(exc) not in {'explicit label selection required for ambiguous source labels',
                                'label has ambiguous source annotations',
                                'local label has ambiguous canonical source identity'}:raise
            family['deferred'].append({**child,'reason':'ambiguous_source_label'})
    result={'kind':'current_definition_source_local_plan','expected_revision':subject,
        'namespace_revision':body['namespace_revision'],'namespace_owner_revision':namespace.revision,
        'namespace_source':'explicit_current_definition_snapshot','namespace_policy_sha256':dc.sha(dc.canonical(origin)),
        'canonical_owner':owner,'owner_revision':current.revision,'source_bounds':list(bounds),
        'source_identity':normal._verification_identity(current),'entries':entries,**family,
        'complete':not family['deferred'],'writes_performed':False,'code_admission_changed':False,
        'apply_operation':'interpret_batch','verification_scope':'planning_only','media_verification':'not_performed'}
    return {**result,'plan_id':dc.sha(dc.canonical(result))}


def raw(current,target_id,body):
    from . import restoration_current as normal
    normal._require(current,body.get('expected_revision'))
    owner=current.manifest['header']['member'];revision=validate_request(body,owner)
    namespace=(current if revision==current.revision else current.store.open_current(current.original,revision=revision))
    result=plan(current,namespace,target_id,body,owner=owner,subject=current.revision,bounds=(0,len(current.raw)))
    with current.store._lock(exclusive=False):
        if current.store._head_unlocked()!=current.revision:raise ValueError('stale_revision: source moved during planning')
    return {**normal._revision(current),**result}
