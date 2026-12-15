"""Lexical owner reduction on the shared atomic component publisher.

Replacement consumes one comment page. Membership keeps the existing portable
ordinal table canonical; its table footprint is explicit, not a local-analysis
claim. No source decisions, history or rendered output are regenerated.
"""
import copy
from pathlib import Path

from . import definition_components as cc

GROUP='policy/entry_comments'
_SOURCE_PATH=Path(__file__)
_SOURCE_SHA=cc.dc.sha(_SOURCE_PATH.read_bytes())


def require_current():
    # Keep the old in-module implementation freshness guard after extraction.
    # Normal request frames also recheck this consumed file before publication.
    from . import definition_resources as resources
    try:resources.read(_SOURCE_PATH,sha256=_SOURCE_SHA,category='comment-code')
    except ValueError as exc:
        raise ValueError('comment implementation changed; restart owner') from exc


def comment_at(current,offset):
    group=current.manifest['groups'].get(GROUP)
    if group is None:return None
    if group['kind']=='value':rows=current._chunk(GROUP,group['object'])
    elif group['kind']=='paged-list':
        # Accepted primary annotations are source-site keyed, while the
        # retained component reader selects its admitted ordinal page.
        index=offset if group.get('logical_mode')=='rows' else offset//group.get('page_size',cc.PAGE)
        key=f"{0:08x}:{index:08x}"
        descriptor=group['chunks'].get(key)
        rows=[r for _,r in current._chunk(GROUP,descriptor)] if descriptor else []
    else:raise ValueError('incompatible comment owner; schema migration required')
    matches=[r for r in rows if r.get('hunk') in (None,0) and r.get('addr')==offset]
    if len(matches)>1:raise ValueError('ambiguous current comment owner')
    return matches[0]['comment'] if matches else None



def set_comment(rows, offset, text):
    """Own only the comment text; retain authored row order and provenance."""
    require_current()
    matches=[i for i,row in enumerate(rows) if row.get('hunk') in (None,0) and row['addr']==offset]
    if len(matches)>1:raise ValueError('ambiguous current comment owner')
    if text is None:
        rows[:]=[row for i,row in enumerate(rows) if i not in matches]
        return rows
    if matches:rows[matches[0]]={**rows[matches[0]],'comment':text}
    else:rows.append({'addr':offset,'hunk':0,'comment':text})
    return rows

def edit(current,*,offset,text,expected_revision,operation,fault=None):
    require_current()
    if expected_revision!=current.revision:raise ValueError('stale component writer base')
    if type(offset)is not int or not 0<=offset<len(current.raw):
        raise ValueError('comment outside authenticated member')
    if operation not in {'add','replace','remove'}:raise ValueError('unknown comment edit')
    if operation!='remove':
        cc.dc.cb.validate_entry_comments_with_c_backend((text,),project_root=cc.dc.ROOT)
        if not text:raise ValueError('new/replacement comment must be nonempty')
    with cc.object_access(current.store.root) as objects:
        old=comment_at(current,offset)
        if operation=='add' and old is not None:raise ValueError('comment already exists')
        if operation!='add' and old is None:raise ValueError('comment absent or ambiguous')
        if GROUP not in current.manifest['groups']:
            raise ValueError('comment lane absent; schema admission required')
        from . import definition_owned_program as primary
        primary_source=primary.present(current)
        if primary_source:
            key,descriptor,value=primary.at(current,offset)
            matches=[primary.unit(value)] if value[1]==offset else []
        else:
            units=current.manifest['groups']['source_selections']
            key=f"{0:08x}:{offset//units.get('page_size',cc.PAGE):08x}"
            descriptor=units['chunks'].get(key) if units['kind']=='paged-list' else None
            matches=[u for _,u in current._chunk('source_selections',descriptor)
                     if u['section_index']==0 and u['source_offset']==offset] if descriptor else []
        if len(matches)!=1:raise ValueError('comment requires an admitted source boundary')
        group=current.manifest['groups'][GROUP]
        if operation=='replace' and group['kind']=='paged-list':
            page=f"{0:08x}:{offset//group.get('page_size',cc.PAGE):08x}"
            rows=copy.deepcopy(current._chunk(GROUP,group['chunks'][page]))
            for _,row in rows:
                if row.get('hunk') in (None,0) and row.get('addr')==offset:row['comment']=text
            changed={**group,'chunks':dict(group['chunks'])}
            changed['chunks'][page]={**group['chunks'][page],**cc._put(current.store.root,rows)}
        else:
            # Canonical global ordinals are portable truth in this schema.
            # Adding/deleting a row may renumber later comment pages; never
            # disguise that as a fixed-cell update or touch unrelated source.
            rows=current.value(GROUP)
            if operation=='add':set_comment(rows,offset,text)
            elif operation=='remove':rows=[r for r in rows if not(r.get('hunk') in (None,0) and r.get('addr')==offset)]
            else:set_comment(rows,offset,text)
            changed=cc._group(current.store.root,['policy','entry_comments'],rows)
        def reconcile(base,live):
            require_current()
            current_units=live.manifest['groups'].get(primary.GROUP if primary_source else 'source_selections',{})
            if current_units.get('kind')!='paged-list' or current_units.get('chunks',{}).get(key)!=descriptor:
                raise ValueError('stale comment source boundary; refresh before retry')
            if comment_at(live,offset)!=old:
                raise ValueError('stale comment dependency_conflict: preserve the changed annotation and refresh')
        if current.root_binding is not None:
            reconcile.publication_inputs=('comment-source-boundary-v1',primary_source,key,descriptor,offset,old)
        if fault:
            cc._flush_object_names(current.store.root)
            fault('objects_durable')
        result=cc.ScopedComponentUpdate(current,{GROUP:changed},{},objects=objects,
            reconcile=reconcile,fault=fault).commit()
    result.commit_profile.update(semantic_analysis_runs=0,whole_document_materialized=False,
        comment_table_only=True,lexical_scope='comment_page' if operation=='replace' and group['kind']=='paged-list' else 'comment_membership_table')
    return result
