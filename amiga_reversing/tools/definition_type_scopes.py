"""Portable accepted input/ownership boundaries for scalar layout reconciliation.

The one-time capture derives these records from accepted source, native lookup
provenance (including misses) and the existing bounded solver. They contain no
source text, bytes, native arena or edit history. Unsupported boundaries retain
an explicit wider-analysis requirement.
"""
import copy

from amiga_reversing.tools import definition_checkpoint as dc
from amiga_reversing.tools import definition_routine_inputs as routines
from amiga_reversing.tools.definition_revisions import _pin_decoder

SCHEMA = 'accepted-scalar-type-inputs-v1'
PREFIX = 'source_type_inputs/'


def window(raw, units, types, candidate_types, inputs, dll, *, copy_units=copy.deepcopy):
    """Rebase only source coordinates; the existing native solver does the work."""
    start=units[0]['source_offset'];end=units[-1]['source_offset']+units[-1]['source_size']
    local=copy_units(units)
    for unit in local:
        unit['source_offset']-=start
        unit['instruction_definition']['source_offset']-=start
    result=routines._native(raw[start:end],local,types,inputs,[],dll,candidate_types=candidate_types)
    result['end']+=start
    for unit in result['instructions']:
        unit['source_offset']+=start
        unit['instruction_definition']['source_offset']+=start
    for key in ('baseline_type_globals','candidate_type_globals'):
        for row in result[key]['expressions']:
            offset=row.get('source_offset',0)+start
            if offset:row['source_offset']=offset
    for row in result['owned']:row['offset']+=start
    return result


class _AcceptedRows:
    def __init__(self, document):self.document=document
    def _iter_rows(self,name):
        value=self.document
        for key in name.split('/'):value=value[key]
        return iter(value)
    def value(self,name):return list(self._iter_rows(name))
    @property
    def manifest(self):
        d=self.document
        return {'groups':{a+'/'+k:{} for a in ('definitions','policy','source_globals') for k in d[a]}}


def capture(document,raw):
    """Admission only: establish closed owners once, not on ordinary reopen."""
    types=document['policy'].get('custom_structs',[])
    if not types:return {}
    records={t['name']:{'schema':SCHEMA,'name':t['name'],'closed':False,'roots':[],
             'reason':'no qualified nominal routine boundary'} for t in types}
    if any(document.get(k) for k in ('source_record_views','source_routine_inputs','source_expression_ownership')):
        return records
    dependencies=document.get('source_dependencies',{})
    if dependencies.get('schema')!='restore-source-dependencies-v1' or dependencies.get('observed_inputs_unavailable'):
        return records
    by_offset={u['source_offset']:u for u in document['source_selections'] if u['section_index']==0}
    seeds=document['policy'].get('entry_register_seeds',[])
    starts=sorted({s['entry_offset'] for s in seeds if s.get('kind')=='struct_ptr'})
    dll,_=_pin_decoder(document['backend_sha256'])
    accepted=_AcceptedRows(document)
    for start in starts:
        units=[];offset=start
        while offset in by_offset and len(units)<512:
            unit=by_offset[offset]
            if unit['kind']!='instruction' or not unit.get('instruction_definition') or offset+unit['source_size']-start>4096:break
            units.append(unit);offset+=unit['source_size']
        if not units:continue
        try:
            inputs=routines._baseline_inputs_rows(seeds,start)
            result=window(raw,units,types,types,inputs,dll)
            end=result['end'];selected=[u for u in units if u['source_offset']<end]
            routines._control_preflight(accepted,selected,start,end)
        except (ValueError,KeyError) as error:
            for seed in seeds:
                if seed['entry_offset']==start and seed.get('struct_name') in records:
                    records[seed['struct_name']]['reason']=str(error)
            continue
        for name in {r['struct_name'] for r in inputs} & records.keys():
            records[name]['roots'].append({'start':start,'end':end,'inputs':inputs})
    binding={k:document[k] for k in ('input','backend_sha256','context')}
    for name,record in records.items():
        uses=[row for row in dependencies.get('rows',[]) if row.get('kind')==11 and name in (row.get('name'),row.get('result_name'))]
        covered=all(row.get('section',0)==0 and not row.get('has_source_root') and any(
            root['start']<=row['consumer']<root['end'] for root in record['roots']) for row in uses)
        physical=any(row.get('struct_name')==name for row in document['policy'].get('seeded_entities',[])) or any(
            (element.get('type_binding') or {}).get('bound_type_id')==name
            for layout in document['policy'].get('data_block_layouts',[]) for element in layout.get('elements',[]))
        record.update(binding=binding,lookup_consumers=sorted({row['consumer'] for row in uses}))
        if record['roots'] and covered and not physical:
            record.update(closed=True,reason='complete nominal scalar lookup coverage; native closed read-only owners')
        elif not covered:record['reason']='native type lookups escape the closed nominal owners'
        elif physical:record['reason']='physical record owner needs wider reconciliation'
    return records


def dependencies(groups):
    """Component identities, not copied facts or a whole-document fingerprint."""
    return {name:dc.sha(dc.canonical(group)) for name,group in groups.items()
        if name.startswith('definitions/') or name.startswith('policy/') and name not in {
            'policy/custom_structs','policy/entry_comments'} or name in {
            'source_globals/labels','source_globals/runtime_aliases','source_presentation'}}


class WiderAnalysisRequired(ValueError):
    pass


class _Work:
    def __init__(self):self.copied=0
    def copy(self,value):
        data=dc.canonical(value);self.copied+=len(data)
        import json
        return json.loads(data)


def _expression_key(row):
    return (row.get('source_section_index',0),row.get('source_offset',0),row.get('operand_index',0))


def _replace_layouts(current,before,after,work):
    from amiga_reversing.tools import definition_components as cc
    name='source_globals/declarations';group=current.manifest['groups'][name]
    keys=[key for key,chunk in group.get('chunks',{}).items() if chunk.get('bucket')=='layouts']
    if group['kind']!='ordered-list' or len(keys)!=1:
        raise WiderAnalysisRequired('layout declarations have no independent current owner')
    key=keys[0];rows=current._chunk(name,group['chunks'][key])
    if rows!=before:raise WiderAnalysisRequired('layout declaration ownership differs from native projection')
    changed=copy.deepcopy(group)
    changed['chunks'][key]={**cc._put(current.store.root,work.copy(after)),'bucket':'layouts','count':len(after)}
    changed['count']+=len(after)-len(before)
    return changed


def _replace_expressions(current,before,after,work):
    from amiga_reversing.tools import definition_components as cc
    name='source_globals/expressions';group=current.manifest['groups'][name]
    if group['kind']!='ordered-list':raise WiderAnalysisRequired('source expressions need current-cell ownership')
    old={_expression_key(row):row for row in before};new={_expression_key(row):row for row in after}
    if len(old)!=len(before) or len(new)!=len(after):raise WiderAnalysisRequired('overlapping type expression owners')
    changed=copy.deepcopy(group)
    buckets={f'{s:08x}:{o//cc.PAGE:08x}' for s,o,_ in old.keys()|new.keys()}
    for bucket in sorted(buckets):
        keys=[key for key,chunk in group['chunks'].items() if chunk.get('bucket')==bucket]
        if len(keys)>1:raise WiderAnalysisRequired('interleaved source expression ownership')
        key=keys[0] if keys else bucket+':0'
        rows=current._chunk(name,group['chunks'][key]) if keys else []
        if any(row.get('kind')!=1 for row in rows) or rows!=sorted(rows,key=_expression_key):
            raise WiderAnalysisRequired('mixed source expression decision order')
        cells={_expression_key(row):row for row in rows}
        if len(cells)!=len(rows):raise WiderAnalysisRequired('ambiguous source expression cell')
        relevant={k for k in old.keys()|new.keys() if f'{k[0]:08x}:{k[1]//cc.PAGE:08x}'==bucket}
        for location in relevant:
            if cells.get(location)!=old.get(location):raise WiderAnalysisRequired('independent expression at native field cell')
            if location in new:cells[location]=new[location]
            else:cells.pop(location,None)
        replacement=work.copy(sorted(cells.values(),key=_expression_key))
        changed['count']+=len(replacement)-len(rows)
        if replacement:
            changed['chunks'][key]={**cc._put(current.store.root,replacement),'bucket':bucket,'count':len(replacement)}
            if key not in changed['order']:changed['order'].append(key);changed['order'].sort()
        else:
            changed['chunks'].pop(key,None)
            if key in changed['order']:changed['order'].remove(key)
    return changed


def save(current,directory,source,intents,*,pending):
    """Existing normal type commands over admitted native read-only owners."""
    from amiga_reversing.tools import definition_components as cc
    with cc.object_access(current.store.root) as objects:
        return _save(current,directory,source,intents,pending=pending,objects=objects)


def _save(current,directory,source,intents,*,pending,objects):
    import time

    from amiga_reversing.disasm.effective_metadata import reduce_definition_type_intent
    from amiga_reversing.disasm.restoration_current_semantics import (
        TYPE_COMMANDS,
        _check_type_scope,
    )
    from amiga_reversing.disasm.target_metadata import TargetMetadata, target_metadata_json_payload
    from amiga_reversing.tools import definition_components as cc
    began=time.perf_counter();groups=current.manifest['groups'];work=_Work()
    if any(command not in TYPE_COMMANDS or command in {'target.custom_struct.add','target.custom_struct.remove','target.custom_struct.rename'} for command,_ in intents):
        raise WiderAnalysisRequired('type identity/control or non-type change needs wider reconciliation')
    if any(name in groups for name in ('source_record_views','source_routine_inputs','source_expression_ownership')):
        raise WiderAnalysisRequired('explicit source-input views need wider reconciliation')
    old=current._borrow_value('policy/custom_structs') if 'policy/custom_structs' in groups else []
    if 'policy/target_type' not in groups:
        raise WiderAnalysisRequired('current policy target identity is unavailable')
    # The shared parser consumes the JSON wire shape (arrays, not dataclass tuples).
    import json
    policy=json.loads(dc.canonical(target_metadata_json_payload(TargetMetadata(
        target_type=current._borrow_value('policy/target_type'),entry_register_seeds=()))))
    policy['custom_structs']=work.copy(old)
    for command,parameters in intents:
        _,intent=reduce_definition_type_intent(directory,TargetMetadata.from_dict(policy),command,parameters,
            binary_source=source,intent_identity='current_definition:'+current.revision)
        policy.update(intent['changed_definition_fields'])
    new=policy.get('custom_structs',[])
    _check_type_scope({'custom_structs':old},{'custom_structs':new})
    before={t['name']:t for t in old};after={t['name']:t for t in new}
    affected={name for name in before.keys()|after.keys() if before.get(name)!=after.get(name)}
    if not affected or not affected<=before.keys()&after.keys():
        raise WiderAnalysisRequired('type identity or empty delta needs wider reconciliation')
    expected_dependencies=dependencies(groups);roots={};readset={}
    for name in sorted(affected):
        group_name=PREFIX+name
        if group_name not in groups:raise WiderAnalysisRequired('no admitted scalar type owner')
        record=current._borrow_value(group_name)
        if not record.get('closed') or record.get('dependencies')!=expected_dependencies:
            raise WiderAnalysisRequired('type owner dependencies changed or are not closed')
        if record.get('other_types_identity')!=dc.sha(dc.canonical([t for t in old if t['name']!=name])):
            raise WiderAnalysisRequired('other layout dependencies changed')
        readset[group_name]=groups[group_name]
        for root in record['roots']:roots[(root['start'],root['end'])]=root
    native_before=[];native_after=[];unit_updates={};nodes=visits=decodes=materializations=0
    dll,_=_pin_decoder(current.manifest['header']['backend_sha256'])
    type_globals_before=type_globals_after=None
    for (start,end),root in sorted(roots.items()):
        units=routines._units(current,start,end)
        inputs=work.copy(root['inputs'])
        try:
            result=window(current.raw,units,old,new,inputs,dll,copy_units=work.copy)
        except ValueError as error:
            raise WiderAnalysisRequired('native scalar boundary: '+str(error)) from error
        if result['end']!=end:raise WiderAnalysisRequired('native owner boundary changed')
        nodes+=result['nodes'];visits+=result['total_visits'];decodes+=result['decoded_candidates'];materializations+=result['definition_materializations']
        gb=result['baseline_type_globals'];ga=result['candidate_type_globals']
        if type_globals_before is not None and (gb['declarations']!=type_globals_before or ga['declarations']!=type_globals_after):
            raise WiderAnalysisRequired('conflicting native declaration owners')
        type_globals_before,type_globals_after=gb['declarations'],ga['declarations']
        native_before.extend(gb['expressions']);native_after.extend(ga['expressions'])
        for original,projected in zip(units,result['instructions'],strict=True):
            replacement=work.copy(original);replacement['instruction_definition']=projected['instruction_definition']
            unit_updates[original['source_offset']]=replacement
    changes={'policy/custom_structs':cc._group(current.store.root,['policy','custom_structs'],new)}
    changes['source_globals/declarations']=_replace_layouts(current,type_globals_before,type_globals_after,work)
    changes['source_globals/expressions']=_replace_expressions(current,native_before,native_after,work)
    selected=groups['source_selections'];replacement=copy.deepcopy(selected)
    if selected['kind']!='paged-list' or selected.get('page_size')!=2:
        raise WiderAnalysisRequired('instruction source cells need one-time ownership admission')
    for key,descriptor in selected['chunks'].items():
        if not any(descriptor['start']<=offset<descriptor['end'] for offset in unit_updates):continue
        rows=current._chunk('source_selections',descriptor)
        if any(row['source_offset'] not in unit_updates for _,row in rows):
            raise WiderAnalysisRequired('source cell includes an unrelated owner')
        rows=work.copy(rows)
        for row in rows:row[1]=unit_updates[row[1]['source_offset']]
        replacement['chunks'][key]={**descriptor,**cc._put(current.store.root,rows)}
    changes['source_selections']=replacement
    # Preserve all semantic conflicts while allowing independent annotations.
    readset.update({name:group for name,group in groups.items() if name!='policy/entry_comments'})
    changed=cc.ScopedComponentUpdate(current,changes,readset,objects=objects,
        inventory_ignored={'policy/entry_comments'}).commit()
    profile={'scope':'closed_scalar_type_owners','metadata_descriptor_bytes':len(dc.canonical(selected)),
        'publication_authentication':'consumed and written immutable objects; full snapshot verification remains explicit','ordinary_work':{
        'whole_owner_document_materialized':False,'copied_definition_bytes':work.copied,
        'decoded_instruction_visits':decodes,'dependency_nodes_visited':visits,
        'definition_materializations':materializations,'source_selections_replanned':len(unit_updates),
        'distinct_semantic_owners_reopened':1,'counter_limits':'Canonical bytes of copied JSON definition values; native decoded candidates and solver visits. Immutable manifest descriptor work and original/tool authentication are separate.'},
        'selected_nodes':nodes,'native_visits':visits,'seconds':time.perf_counter()-began}
    pending.update(reconciliation=profile,scope=profile['scope'],outcome='accepted',result_revision=changed.revision,
        reconciled_components=changed.commit_profile['reconciled_components'],seconds=profile['seconds'])
    return changed
