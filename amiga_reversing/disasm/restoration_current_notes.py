"""Current authored observations, bound to source owners; never analysis facts.

The existing note codecs and review-item projection define their meaning.
Only current note values are stored. Immutable component revisions implement
ordinary undo; no action log or generated review database supplies authority.
"""
import copy

from amiga_reversing.disasm.manual_actions import _review_note_item
from amiga_reversing.tools import definition_components as cc

GROUP='review_notes'
SCHEMA='restore-current-review-note-v1'
COMMANDS=frozenset({'review_note.add','review_note.edit','review_note.clear','range.review_note.add'})


def binding(current):
    h=current.manifest['header']
    return {'member':h['member'],'input_sha256':h['input']['sha256'],'context':h['context']}


def rows(current):
    values=current.value(GROUP) if GROUP in current.manifest['groups'] else []
    if GROUP in current.manifest['groups']:
        group=current.manifest['groups'][GROUP]
        if (group['kind']!='ordered-list' or group.get('scope_keys')!='note_id' or
                [n.get('note_id') for n in values]!=(current.cold_order(GROUP)['order'] if group.get('logical_records') else group['order'])):
            raise ValueError('review-note identity index differs from current definitions')
    seen=set()
    for n in values:
        if (n.get('schema')!=SCHEMA or not isinstance(n.get('note_id'),str) or not n['note_id'] or
                not isinstance(n.get('title'),str) or not isinstance(n.get('body'),str) or
                n.get('basis_kind') not in {'component_revision','legacy_checkpoint'} or
                not isinstance(n.get('basis_revision'),str) or len(n['basis_revision'])!=64 or
                type(n.get('end',n.get('addr'))) is not int or
                n.get('binding')!=binding(current) or n.get('note_id') in seen or
                n.get('target_kind') not in {'row','range'} or n.get('hunk')!=0 or
                type(n.get('addr')) is not int or not 0<=n['addr']<len(current.raw) or
                not n['addr']<=n.get('end',n['addr'])<=len(current.raw) or
                n.get('tracking') not in {'note_only','needs_review'}):
            raise ValueError('incompatible review-note owner or anchor')
        seen.add(n['note_id'])
    return values


def query(current,body=None):
    body=body or {}
    if set(body)-{'operation','kind','expected_revision'}:
        raise ValueError('unsupported review-note filter')
    items=[]
    for note in rows(current):
        n=copy.deepcopy(note)
        n.update(evidence_state='authored_observation',revision_changed=n['basis_revision']!=current.revision,
                 review_item=_review_note_item(n))
        shape=n.get('source_rows')
        if shape is None:n['source_shape_status']='unavailable_original_shape'
        else:
            from . import restoration_current as normal
            actual=[]
            try:
                for old in shape:
                    r,_,_=normal._row(current,'note-shape',{'source_offset':old['start'],'row_kind':old['kind']})
                    actual.append({'kind':r['kind'],'start':r['start_offset'],'end':r['end_offset']})
            except ValueError:actual=None
            n['source_shape_status']='same' if actual==shape else 'changed'
        items.append(n)
    return {'revision':current.revision,'subject_revision':current.revision,
            'authority':'current_definitions_review_v1','items':items,
            'scope':'Authored observations and non-blocking review items, not verified analysis or runtime evidence.'}


def interpret(current,target_id,body):
    from . import restoration_current as normal
    from .manual_action_catalog import listing_catalog_manual_payload,listing_range_catalog_manual_payload
    with cc.object_access(current.store.root) as objects:
        context=body.get('context',{});kind=context.get('kind');command=body['command_id']
        if kind not in {'row','range'} or set(context)!={'kind','locator' if kind=='row' else 'locators'}:
            raise ValueError('review note needs an exact source context')
        locators=[context['locator']] if kind=='row' else context['locators']
        if not isinstance(locators,list) or not 1<=len(locators)<=512:raise ValueError('bounded note source selection required')
        selected=[]
        for loc in locators:
            r,expected,_=normal._row(current,target_id,{'source_offset':loc.get('start_offset'),'row_kind':loc.get('kind')})
            if loc!=expected:raise ValueError('stale_locator: refresh note source scope')
            r['row_index']=len(selected);selected.append(r)
        if (body.get('evidence',{}).get('evidence_refs')!=[r['row_key'] for r in selected]
                or not str(body.get('evidence',{}).get('reason','')).strip()):
            raise ValueError('review note needs exact source evidence')
        payloads=([listing_catalog_manual_payload(selected[0],command,parameters=body.get('parameters'))] if kind=='row'
            else listing_range_catalog_manual_payload(selected,command,parameters=body.get('parameters')))
        if len(payloads)!=1:raise ValueError('one note per source selection required')
        action,payload=payloads[0];existing=rows(current)
        if action=='add_review_note':
            n=payload['note'];prior=None
            if any(r['note_id']==n['note_id'] for r in existing):raise ValueError('note already exists')
            if any(a['end_offset']!=b['start_offset'] for a,b in zip(selected,selected[1:])):
                raise ValueError('range note requires contiguous selected source rows')
            n={k:v for k,v in n.items() if k not in {'row_index','row_indexes'}}
            n.update(schema=SCHEMA,binding=binding(current),basis_revision=current.revision,basis_kind='component_revision',
                source_rows=[{'kind':r['kind'],'start':r['start_offset'],'end':r['end_offset']} for r in selected])
        else:
            nid=payload['note_id'];found=[r for r in existing if r['note_id']==nid]
            if len(found)!=1:raise ValueError('review note absent in this canonical owner')
            prior=found[0]
            if kind!='row' or selected[0]['start_offset']!=prior['addr']:
                raise ValueError('review note edit requires its original source anchor')
            if action=='edit_review_note':
                n={**prior,**{k:v for k,v in payload.items() if k!='note_id'},'last_edit_basis_revision':current.revision}
            elif action=='clear_review_note':n=None
            else:raise ValueError('unsupported review-note action')
        nid=(n or prior)['note_id']
        changed=current.update_review_note(nid,prior,n,objects=objects)
    return {'revision':changed.revision,'subject_revision':changed.revision,'authority':'current_definitions_review_v1',
        'action':{'action_id':changed.commit_profile.get('action_id',f'definition-note:{current.revision}:{changed.revision}:{nid}'),'kind':'current_review_note','note_id':nid},
        'semantic_analysis_runs':0,'commit_profile':changed.commit_profile}


def undo(current,token):
    try:_,before,after,nid=token.split(':',3)
    except ValueError as e:raise ValueError('invalid note inverse receipt') from e
    with cc.object_access(current.store.root) as objects:
        previous=current.store.open_current(current.original,revision=before)
        saved=current.store.open_current(current.original,revision=after)
        if current.manifest['header']!=saved.manifest['header'] or previous.manifest['header']!=saved.manifest['header']:
            raise ValueError('review-note inverse owner mismatch')
        old=next((n for n in rows(previous) if n['note_id']==nid),None)
        expected=next((n for n in rows(saved) if n['note_id']==nid),None)
        if old==expected:raise ValueError('receipt has no selected note change')
        changed=current.update_review_note(nid,expected,old,objects=objects)
    return {'revision':changed.revision,'subject_revision':changed.revision,'authority':'current_definitions_review_v1','semantic_analysis_runs':0}


def migrate(document,projection):
    """One-time existing projection input; unlocated/foreign notes refuse."""
    notes=[]
    for original in projection.review_notes:
        n={k:v for k,v in original.items() if k not in {'row_index','row_indexes'}}
        if (n.get('target_kind') not in {'row','range'} or n.get('hunk')!=0 or
                type(n.get('addr')) is not int or not 0<=n['addr']<document['input']['size'] or
                not n['addr']<=n.get('end',n['addr'])<=document['input']['size']):
            raise ValueError('legacy review note requires explicit source-owner migration')
        n.update(schema=SCHEMA,binding={'member':document['member'],'input_sha256':document['input']['sha256'],'context':document['context']},
                 basis_revision=document['revision'],basis_kind='legacy_checkpoint',source_rows=None)
        notes.append(n)
    if notes:return cc.dc.seal({**document,GROUP:sorted(notes,key=lambda n:n['note_id'])})
    return document
