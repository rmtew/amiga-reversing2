"""Three-way publication of explicitly owned current source cells.

No analysis is performed here. A dependency proof must admit the live state
before these container deltas can compose; conflicting cells always refuse.
"""
from amiga_reversing.tools import definition_components as cc


def _conflict(name):raise cc.DefinitionDependencyConflict([name])


def _order(before,proposed,live,keys):
    result=[key for key in live if key in keys]
    for n,key in enumerate(proposed):
        if key in result or key not in keys:continue
        previous=next((x for x in reversed(proposed[:n]) if x in result),None)
        following=next((x for x in proposed[n+1:] if x in result),None)
        if previous is not None:result.insert(result.index(previous)+1,key)
        elif following is not None:result.insert(result.index(following),key)
        else:result.append(key)
    if set(result)!=set(keys):raise ValueError('incomplete composed source order')
    return result


def _expressions(base,live,name,old,new,current):
    def rows(owner,descriptor):return owner._chunk(name,descriptor) if descriptor else []
    def keyed(values):
        if any(row.get('kind')!=1 for row in values):_conflict(name)
        result={(r.get('source_section_index',0),r.get('source_offset',0),r.get('operand_index',0)):r for r in values}
        if len(result)!=len(values):_conflict(name)
        return result
    a,b,c=keyed(rows(base,old)),keyed(rows(base,new)),keyed(rows(live,current))
    for key in a.keys()|b.keys():
        if a.get(key)==b.get(key):continue
        if c.get(key)!=a.get(key):_conflict(name+':'+str(key))
        if key in b:c[key]=b[key]
        else:c.pop(key,None)
    values=[c[key] for key in sorted(c)]
    if not values:return None
    return {**(current or new),**cc._put(base.store.root,values),'count':len(values)}


def merge_group(base,live,name,proposed):
    old=base.manifest['groups'].get(name);current=live.manifest['groups'].get(name)
    if current==old:return proposed
    if proposed==old:return current
    if current==proposed:return current
    if name=='policy/entry_comments':
        def values(owner,group):return owner._borrow_value(name) if group else []
        key=lambda r:(r.get('hunk') or 0,r['addr'])
        avalues,cvalues=(values(owner,group) for owner,group in ((base,old),(live,current)))
        a,c=({key(r):r for r in rows} for rows in (avalues,cvalues))
        # Proposed data is not installed in base's manifest. Recover authored
        # ordinal order, not address/page iteration order, before composing it.
        if proposed['kind']=='value':
            bvalues=cc._read(base.store.root,proposed['object'])
        else:
            pairs=sorted((pair for d in proposed['chunks'].values() for pair in cc._read(base.store.root,d)),
                         key=lambda pair:pair[0])
            if [ordinal for ordinal,_ in pairs]!=list(range(proposed['count'])):
                _conflict(name+':invalid comment ordinals')
            bvalues=[row for _,row in pairs]
        b={key(r):r for r in bvalues}
        if any(len(rows)!=len(index) for rows,index in ((avalues,a),(bvalues,b),(cvalues,c))):
            _conflict(name+':ambiguous comment owner')
        for k in a.keys()|b.keys():
            if a.get(k)==b.get(k):continue
            if c.get(k)!=a.get(k):_conflict(name+':'+str(k))
            if k in b:c[k]=b[k]
            else:c.pop(k,None)
        order=_order([key(r) for r in avalues],[key(r) for r in bvalues],
                     [key(r) for r in cvalues],c)
        return cc._group(base.store.root,['policy','entry_comments'],[c[k] for k in order])
    if name.startswith('source_routine_boundaries/') and old and current and old['kind']==current['kind']==proposed['kind']=='value':
        from .definition_region_storage import owned_record_claim
        before=base._borrow_value(name)
        # Only a complete region-owned input proof can replace the global
        # entry epoch. Keep the proposed bytes (and its original proof epoch),
        # never re-stamp the certificate to the competing head.
        if before.get('region_storage') and owned_record_claim(base,name)==owned_record_claim(live,name):
            return proposed
    if name=='source_dependencies':
        a,b,c=(owner._chunk(name,group['object']) for owner,group in ((base,old),(base,proposed),(live,current)))
        result=dict(c)
        for key in a.keys()|b.keys():
            if a.get(key)==b.get(key):continue
            if key=='unavailable_ranges':
                aa,bb,ccc=({tuple(r) for r in value.get(key,[])} for value in (a,b,c))
                if not aa<=bb or not aa<=ccc:_conflict(name)
                result[key]=[list(r) for r in sorted(bb|ccc)]
            elif key=='policy_sha256' and b.get(key) is None and b.get('component_bound') is True:
                # Withdrawal is not a new whole-policy proof. Preserve the
                # producer's original epoch below: a concurrent epoch change
                # leaves diagnostics unavailable, never silently refreshed.
                result[key]=None
            else:
                if c.get(key) not in (a.get(key),b.get(key)):_conflict(name)
                if key in b:result[key]=b[key]
                else:result.pop(key,None)
        return cc._group(base.store.root,['source_dependencies'],result)
    if old and current and old['kind']==proposed['kind']==current['kind']=='symbol-program':
        from .definition_policy_records import BINDING
        def fixed(g):return {k:v for k,v in g.items() if k not in ('header','chunks','count','symbol_count','use_count')}
        if fixed(old)!=fixed(proposed) or fixed(old)!=fixed(current):_conflict(name)
        headers=[g['header'] for g in (old,proposed,current)]
        if any(h.get('policy_binding',{}).get('schema')!=BINDING for h in headers):_conflict(name)
        bare=lambda h:{k:v for k,v in h.items() if k!='policy_binding'}
        if bare(headers[0])!=bare(headers[1]) or bare(headers[0])!=bare(headers[2]):_conflict(name)
        header={**headers[2],'policy_binding':{**headers[2]['policy_binding']}}
        for field in ('fields','records'):
            a,b,c=(h['policy_binding'][field] for h in headers);values=dict(c)
            for key in a.keys()|b.keys():
                if a.get(key)==b.get(key):continue
                if c.get(key) not in (a.get(key),b.get(key)):_conflict(name+':policy:'+key)
                if key in b:values[key]=b[key]
                else:values.pop(key,None)
            header['policy_binding'][field]=values
        updates={};removed=[]
        for key in proposed['chunks'].changed_keys(old['chunks']):
            a,b,c=(g['chunks'].get(key) for g in (old,proposed,current))
            if a==b:continue
            if c not in (a,b):_conflict(name+':'+key)
            if b is None:removed.append(key)
            else:updates[key]=b
        return {**current,'header':header,'chunks':current['chunks'].changed(updates,removed),
            **{key:current[key]+proposed[key]-old[key] for key in ('count','symbol_count','use_count')}}
    if not old or not current or old['kind']!=proposed['kind'] or old['kind']!=current['kind'] or old['kind'] not in {'paged-list','ordered-list'}:
        _conflict(name)
    fixed=lambda g:{k:v for k,v in g.items() if k not in {'chunks','count','order'}}
    if fixed(old)!=fixed(proposed) or fixed(old)!=fixed(current):_conflict(name)
    from .definition_group_index import MetadataMap
    prior,new=old['chunks'],proposed['chunks']
    keys=new.changed_keys(prior) if isinstance(new,MetadataMap) else prior.keys()|new.keys()
    updates={};removed=[];delta=0
    for key in keys:
        a,b,c=(group['chunks'].get(key) for group in (old,proposed,current))
        if a==b:continue
        if c!=a:
            if name!='source_globals/expressions':_conflict(name+':'+key)
            b=_expressions(base,live,name,a,b,c)
        if current['kind']=='ordered-list':delta+=(b['count'] if b else 0)-(c['count'] if c else 0)
        if b is None:removed.append(key)
        else:updates[key]=b
    chunks=current['chunks']
    if isinstance(chunks,MetadataMap):chunks=chunks.changed(updates,removed)
    else:chunks={k:v for k,v in chunks.items() if k not in removed}|updates
    result={**current,'chunks':chunks,'count':current['count']+delta if current['kind']=='ordered-list' else current['count']+proposed['count']-old['count']}
    if result['kind']=='ordered-list':
        # Reserved source-site cells retain their order on replacement. A real
        # insertion/removal still consumes the complete declared order.
        if old['order']==proposed['order']:
            result['order']=current['order']
        else:
            order=_order(cc.order_keys(base.store.root,old),cc.order_keys(base.store.root,proposed),cc.order_keys(live.store.root,current),chunks)
            result['order']=(cc.order_reference(base.store.root,order)
                             if any(cc.order_object(g) is not None for g in (old,proposed,current)) else order)


    return result


def merge(base,live,changes,*,derived_source_authority=False,source_results=()):
    from . import definition_physical_policy as physical
    # This is a producer-owned relation, not another independently authored
    # family. Compose its source cells first; derive their namespace/support
    # delta once against the authenticated live parent. Explicit independent
    # owner/projection edits never acquire this permission.
    derived=derived_source_authority and physical.GROUP in changes
    primary={name:merge_group(base,live,name,value) for name,value in changes.items()
             if not (derived and name==physical.GROUP)}
    return physical.reconcile_changes(live,primary,(),source_results=source_results) if derived else primary
