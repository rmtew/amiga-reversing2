"""Current exact-source review selections; disposable evidence, never a journal."""
import re
from amiga_reversing.disasm.behaviour_validation import LoadedSource
from amiga_reversing.disasm import restoration_verification as verification

LOADED_SOURCE=LoadedSource(__file__)
KINDS={'current_definition_review','current_definition_batch_review',
       'current_definition_disk_review','current_definition_disk_batch_review'}
APPEND_ACTION=re.compile(r'definition-append-semantic:([0-9a-f]{64}):([0-9a-f]{64}):([0-9a-f]{64}):([0-9a-f]{64})\Z')


def request(body,*,batch,routing=()):
    LOADED_SOURCE.require_current()
    allowed={'operation','expected_revision','decision','reason','verification_id',
             'action_ids' if batch else 'action_id',*routing}
    if set(body)-allowed:raise ValueError('unsupported current review options')
    if body.get('decision')!='accept':raise ValueError('current-definition review supports exact-source acceptance only')
    reason=body.get('reason')
    if not isinstance(reason,str) or not reason.strip() or len(reason)>4096:
        raise ValueError('review requires a nonempty reason of at most 4096 characters')
    ids=body.get('action_ids') if batch else [body.get('action_id')]
    if (not isinstance(ids,list) or not 1<=len(ids)<=100 or
            any(not isinstance(i,str) or not i or len(i)>256 and APPEND_ACTION.fullmatch(i) is None for i in ids) or len(set(ids))!=len(ids)):
        raise ValueError('review requires 1..100 distinct current edit identities')
    return ids,reason


def selections(current,ids,*,bounds):
    """Prepare every decision without emitting any evidence or definition."""
    LOADED_SOURCE.require_current()
    from .restoration_current import _comment
    offsets=set()
    for identity in ids:
        match=APPEND_ACTION.fullmatch(identity)
        if match:
            from amiga_reversing.tools.definition_root_selection import RootPin
            from amiga_reversing.tools.definition_append_current import SEP,rk,sk,ok
            group='policy/entry_comments';a,b,c,d=match.groups()
            prior=current.store.open_current(current.original,revision=RootPin(a,b))
            changed=current.store.open_current(current.original,revision=RootPin(c,d))
            if prior.manifest['header']!=current.manifest['header'] or changed.manifest['header']!=current.manifest['header']:
                raise ValueError('wrong_owner_or_stale_edit: annotation owner changed')
            keys=list(current.store.diff(prior.tree,changed.tree,''))
            base=rk(current.owner,group,'')
            if any(k not in (sk(current.owner,group),ok(current.owner,group)) and not k.startswith(base) for k in keys):
                raise ValueError('review currently qualifies annotation-only transactions')
            sites=[int(k[len(base):].split(':')[1],16) for k in keys if k.startswith(base)]
            if not sites:raise ValueError('review annotation contribution absent')
            for offset in sites:
                if offset in offsets or not bounds[0]<=offset<bounds[1]:raise ValueError('conflicting or out-of-view annotation selection')
                offsets.add(offset)
                if _comment(prior,offset)==_comment(changed,offset) or _comment(changed,offset)!=_comment(current,offset):
                    raise ValueError('wrong_owner_or_stale_edit: reviewed annotation differs')
            continue
        try:
            tag,before,after,offset=identity.split(':');offset=int(offset)
        except (ValueError,AttributeError) as exc:raise ValueError('review requires a current-definition edit receipt') from exc
        if tag!='definition-comment':raise ValueError('review currently qualifies comment edit receipts only')
        if offset in offsets:raise ValueError('conflicting review selections share a source anchor')
        if not bounds[0]<=offset<bounds[1]:raise ValueError('review selection outside selected member view')
        offsets.add(offset)
        prior=current.store.open_current(current.original,revision=before)
        changed=current.store.open_current(current.original,revision=after)
        if (prior.manifest['header']!=current.manifest['header'] or changed.manifest['header']!=current.manifest['header']
                or _comment(prior,offset)==_comment(changed,offset) or _comment(changed,offset)!=_comment(current,offset)):
            raise ValueError('wrong_owner_or_stale_edit: reviewed annotation differs from current owner')


def publish(target,subject,identity,ids,reason,proof,*,batch,disk=False,project_root=None):
    LOADED_SOURCE.require_current()
    verification.LOADED_SOURCE.require_current()
    kind='current_definition_'+('disk_' if disk else '')+('batch_review' if batch else 'review')
    value={'kind':kind,'target_id':target,'subject_revision':subject,'review_identity':identity,
        'verification_id':proof['receipt_id'],'action':'accept_fact','reason':reason}
    value.update({'selected_action_ids':ids} if batch else {'selected_action_id':ids[0]})
    receipt=verification._persist(target,value,project_root=project_root)
    if not batch:
        return {'decision':{**receipt,'decision_id':receipt['receipt_id']},'verification':proof,'source_definitions_changed':False}
    return {'receipt':receipt,'decisions':[{'action_id':item,'action':'accept_fact',
        'decision_id':receipt['receipt_id']+':'+str(i),'receipt_id':receipt['receipt_id'],'selection_index':i} for i,item in enumerate(ids)],
        'verification':{key:proof[key] for key in ('receipt_id','kind','subject_revision','exact')},'source_definitions_changed':False}


def read(target,body,subject,identity,*,routing=(),project_root=None):
    LOADED_SOURCE.require_current()
    verification.LOADED_SOURCE.require_current()
    if set(body)-{'operation','kind','receipt_id','expected_revision',*routing}:raise ValueError('unsupported review receipt filters')
    receipt=verification.load_receipt(target,body.get('receipt_id'),project_root=project_root)
    if receipt.get('kind') not in KINDS or receipt.get('review_identity')!=identity:
        raise ValueError('wrong_owner_or_binding: receipt belongs to another review scope')
    return {'receipt':receipt,'is_current':receipt['subject_revision']==subject,'verification_rechecked':False,
        'scope':'Immutable exact-source acceptance evidence. Current means source-subject binding; no verification rerun or semantic/runtime proof.'}
