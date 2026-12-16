"""Portable accepted input/ownership boundaries for scalar layout reconciliation.

The one-time capture derives these records from accepted source, native lookup
provenance (including misses) and the existing bounded solver. They contain no
source text, bytes, native arena or edit history. Unsupported boundaries retain
an explicit wider-analysis requirement.
"""
import copy
import ctypes as C
import time
from collections.abc import Mapping

from amiga_reversing.tools import definition_checkpoint as dc
from amiga_reversing.tools import definition_routine_inputs as routines
from amiga_reversing.tools.definition_revisions import _pin_decoder
from amiga_reversing.disasm.target_metadata import custom_type_references,TargetMetadata

SCHEMA = 'accepted-scalar-type-inputs-v1'
PREFIX = 'source_type_inputs/'
ROUTINES = 'source_routine_boundaries/'
ROUTINE_SCHEMA = 'accepted-scalar-routine-v1'
CONTROL_SCHEMA = 'accepted-control-routine-v1'
CANONICAL_DEPENDENCIES = 'canonical-declared-source-labels-v1'
LABEL_DEPENDENCIES = 'accepted-canonical-label-boundaries-v1'
FRONTIER = {'schema':'accepted-region-input-frontier-v1','state':'complete',
            'owner':'self','namespace':'source-global','semantics':'nominal-readonly'}
NATIVE_FRONTIER='native-owned-source-labels-v1'
KNOWN_POLICY_FIELDS=frozenset(TargetMetadata.__dataclass_fields__)
FRONTIER_INPUT_KEYS=tuple(sorted({'policy/'+name for name in KNOWN_POLICY_FIELDS}|
    {'source_globals/runtime_aliases','source_presentation'}))


def control_subject(document,units,calls,*,native_call_inputs=None):
    """Extent dependencies only, never a semantic-effect closure certificate."""
    start=units[0]['source_offset'];end=units[-1]['source_offset']+units[-1]['source_size']
    policy=document['policy'];targets={r['target'] for r in calls}
    contracts=[r for r in policy.get('function_summaries',[]) if r.get('entry_offset') in targets]
    roles=[r for r in policy.get('entry_register_seeds',[]) if start<=r.get('entry_offset',-1)<end]
    def names(value):
        if isinstance(value,dict):
            for key,item in value.items():
                if key in {'struct_name','pointer_struct'} and isinstance(item,str):yield item
                else:yield from names(item)
        elif isinstance(value,(list,tuple)):
            for item in value:yield from names(item)
    types={r['name']:r for r in policy.get('custom_structs',[])};needed=set(names([roles,contracts]));pending=list(needed)
    while pending:
        for target in set(custom_type_references(types.get(pending.pop(),{})))-needed:
            needed.add(target);pending.append(target)
    # Source spelling and comments cannot change a decoded control edge.
    # Original bytes/engine are bound separately; preserve only accepted
    # geometry and CPU here, plus positive/negative entry/label lookups.
    geometry=[(u['section_index'],u['source_offset'],u['source_size'],u['kind'],u.get('unsupported'),
        tuple(u.get('instruction_definition',{}).get(key) for key in
              ('source_section_index','source_offset','source_size','target_cpu'))) for u in units]
    label_points=sorted({(r.get('source_section_index',r.get('section_index',0)),r.get('source_offset',r.get('offset',-1)))
        for family in (document['source_globals'].get('labels',[]),document['definitions'].get('labels',[]),
                       document['definitions'].get('label_requests',[])) for r in family
        if start<=r.get('source_offset',r.get('offset',-1))<end})
    return dc.sha(dc.canonical({'units':geometry,**({'native_call_inputs':native_call_inputs} if native_call_inputs else {}),
        'entries':[r for r in policy.get('seeded_code_entrypoints',[]) if start<=r['addr']<end],
        'roles':roles,'types':{name:types.get(name) for name in sorted(needed)},
        'labels':sorted({(r.get('hunk',0),r['addr']) for r in policy.get('seeded_code_labels',[]) if start<=r['addr']<end}),
        'required_labels':label_points,
        'callable_entries':[r for r in policy.get('function_summaries',[]) if start<r.get('entry_offset',-1)<end],
        'calls':contracts,
        'runtime_scopes':{name:policy.get(name,[]) for name in ('execution_views','runtime_observation_views','runtime_data_ranges','memory_regions')},
        'incoming':[r for r in document['definitions']['facts'] if r.get('target_section_index')==0
            and start<r.get('target_offset',-1)<end and not start<=r.get('offset',-1)<end]}))


def control_boundary(document,raw,units,dll,*,report=None):
    if document['context'].get('platform')!='amiga-raw' or type(document['context'].get('load_address')) is not int:
        raise ValueError('control extent requires one explicitly based raw member')
    views=document['policy'].get('execution_views',[])
    canonical=(0,len(raw),document['context']['load_address'])
    if (len(views)>1 or any((r['source_start'],r['source_end'],r['base_addr'])!=canonical or
            r.get('runtime_view_provenance') not in (None,'configured') for r in views) or
            any(document['policy'].get(key) for key in ('runtime_observation_views','runtime_data_ranges','memory_regions'))):
        raise ValueError('runtime scope requires wider extent admission')
    start=units[0]['source_offset'];end=units[-1]['source_offset']+units[-1]['source_size']
    routines._control_preflight(_AcceptedRows(document),units,start,end)
    inputs=nominal_inputs(document['policy'].get('entry_register_seeds',[]),start)
    proof=routines._native_boundary(raw,units,document['policy'],inputs,dll,document['context']['load_address'],report=report)
    calls=[r for r in proof['dependencies'] if r['kind']==5]
    return {'schema':CONTROL_SCHEMA,'start':start,'end':end,'closed':True,'semantic_closed':False,
        'binding':{k:document[k] for k in ('input','backend_sha256','context')},
        'input_roles':inputs,'calls':calls,'control_subject':control_subject(document,units,calls),
        'proof':proof}


def window(raw, units, types, candidate_types, inputs, dll, *, copy_units=copy.deepcopy, candidate_inputs=None):
    """Rebase only source coordinates; the existing native solver does the work."""
    start=units[0]['source_offset'];end=units[-1]['source_offset']+units[-1]['source_size']
    local=copy_units(units)
    for unit in local:
        unit['source_offset']-=start
        unit['instruction_definition']['source_offset']-=start
    result=routines._native(raw[start:end],local,types,inputs,[],dll,candidate_types=candidate_types,candidate_inputs=candidate_inputs)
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


def nominal_inputs(seeds,start):
    rows=[r for r in seeds if r.get('entry_offset')==start]
    return routines._baseline_inputs_rows(rows,start) if rows else []


def source_spans(record):
    """Native-owned participant intervals; an envelope never owns its gaps."""
    return [(r['start'],r['end']) for r in record.get('participant_set',{}).get('regions',[])] or [(record['start'],record['end'])]


def source_units(current,record,working_set=None):
    from .definition_region_storage import selected_units
    return [u for a,b in source_spans(record) for u in
        (working_set.units(current,a,b) if working_set is not None else
         selected_units(current,a,b) if getattr(current.store,'backend',None)=='append-first' else
         routines._units(current,a,b))]


def entry_selectors(record,names):
    from .definition_policy_records import region_selectors
    targets=[r['target'] for r in record.get('participant_set',{}).get('calls',[])]
    result=region_selectors(0,0,names,targets)
    for a,b in source_spans(record):
        for family,kinds in region_selectors(a,b,names,targets).items():
            for kind,values in kinds.items():result[family][kind]=sorted(set(result[family][kind])|set(values))
    return result


def _participant_boundary(document,start,by_offset):
    import json
    from .definition_region_storage import binding
    from .definition_policy_records import region_selectors
    rows=[r for r in document['source_dependencies']['rows'] if r['kind']==18 and r['section']==0 and r['consumer']==start]
    if len(rows)!=1:return None
    wrapper=json.loads(rows[0]['semantic_inputs_json']);native=wrapper.get('native',{})
    if (wrapper.get('schema')!='accepted-program-definition-v1' or wrapper.get('binding')!=binding(document) or
            wrapper.get('native_sha256')!=dc.sha(dc.canonical(native))):
        raise ValueError('participant native input binding differs')
    participants=native.get('participant_set',{})
    domains={'registers':'policy-and-call-joins','memory':'unknown','stack':'unknown','platform':'unknown'}
    if (native.get('schema')!='native-accepted-program-v1' or native.get('entry')!=start or
            participants.get('state')!='complete' or not participants.get('calls') or participants.get('domains')!=domains):return None
    regions=participants['regions'];units=[]
    for r in native['code']:
        u=by_offset.get(r['offset'])
        if u is None or u['kind']!='instruction' or u['source_size']!=r['size'] or u['instruction_definition']['target_cpu']!=r['target_cpu']:
            return None
        units.append(u)
    inputs=document['policy'].get('entry_register_seeds',[])
    try:names={r['struct_name'] for p in regions for r in nominal_inputs(inputs,p['start'])}
    except ValueError:return None # unsupported root input domains remain unadmitted
    targets=[r['target'] for r in participants['calls']]
    merged=region_selectors(0,0,names,targets)
    for p in regions:
        for family,kinds in region_selectors(p['start'],p['end'],names,targets).items():
            for kind,values in kinds.items():merged[family][kind]=sorted(set(merged[family][kind])|set(values))
    owner=next((p for p in regions if p['start']==start and p['independent_entry']),None)
    if owner is None:return None
    from .definition_call_boundaries import accepted_region_policy
    try:
        _,imports=accepted_region_policy(document,units,document['policy'])
    except ValueError:return None
    return {'schema':ROUTINE_SCHEMA,'start':start,'end':owner['end'],'closed':True,
        'known_inbound':sum(r['target']==start for r in participants['calls']),'input_roles':nominal_inputs(inputs,start),'binding':{k:document[k] for k in ('input','backend_sha256','context')},
        'participant_set':participants,'policy_selectors':merged,'frontier_candidate':NATIVE_FRONTIER,
        'native_call_inputs':{str(r.entry):r.identity for r in imports}}


def capture(document,raw,*,canonical_output=False,entry_starts=None,source_sites=None):
    """Admission only: prove closed readers and negative type/input lookups."""
    types=document['policy'].get('custom_structs',[])
    references={row['name']:custom_type_references(row) for row in types}
    records={t['name']:{'schema':SCHEMA,'name':t['name'],'closed':False,'roots':[],
             'reason':'no qualified nominal routine boundary'} for t in types}
    if document.get('source_routine_inputs') and canonical_output:
        from .definition_region_storage import capture_entry_inputs
        return capture_entry_inputs(document,raw,records)
    if any(document.get(k) for k in ('source_record_views','source_routine_inputs','source_expression_ownership')):
        return records
    provenance=document.get('source_dependencies',{})
    if provenance.get('schema')!='restore-source-dependencies-v1' or provenance.get('observed_inputs_unavailable'):
        return records
    by_offset={u['source_offset']:u for u in document['source_selections'] if u['section_index']==0
               and (source_sites is None or u['source_offset'] in source_sites)}
    seeds=document['policy'].get('entry_register_seeds',[])
    starts={s['entry_offset'] for s in seeds if s.get('entry_offset') is not None}
    starts.update(r['addr'] for r in document['policy'].get('seeded_code_entrypoints',[]) if r.get('hunk',0) in (0,None))
    starts.update(r['entry_offset'] for r in document['policy'].get('function_summaries',[])
                  if r.get('callable_kind')=='direct' and r.get('hunk',0) in (0,None))
    context=document['context']
    if context.get('entry_address') is not None:starts.add(context['entry_address']-context['load_address'])
    # A point register seed is not a whole-state or routine-entry barrier.
    control_entries={r['addr'] for r in document['policy'].get('seeded_code_entrypoints',[]) if r.get('hunk',0) in (0,None)}
    control_entries.update(r['entry_offset'] for r in document['policy'].get('function_summaries',[])
        if r.get('callable_kind')=='direct' and r.get('hunk',0) in (0,None))
    if context.get('entry_address') is not None:control_entries.add(context['entry_address']-context['load_address'])
    dll,_=_pin_decoder(document['backend_sha256']);accepted=_AcceptedRows(document)
    binding={k:document[k] for k in ('input','backend_sha256','context')};boundaries={}
    all_starts=starts
    if entry_starts is not None:
        if not set(entry_starts)<=starts:raise ValueError('selected proof root is not an accepted entry')
        starts=set(entry_starts)
    for start in sorted(starts):
        participant=_participant_boundary(document,start,by_offset)
        if participant is not None:
            boundaries[f'{start:08x}']=participant
            continue
        units=[];offset=start
        while offset in by_offset and len(units)<512:
            unit=by_offset[offset]
            if unit['kind']!='instruction' or not unit.get('instruction_definition') or offset+unit['source_size']-start>4096:break
            units.append(unit);offset+=unit['source_size']
        if not units:continue
        try:
            inputs=nominal_inputs(seeds,start)
            result=window(raw,units,types,types,inputs,dll)
            end=result['end'];selected=[u for u in units if u['source_offset']<end]
            routines._control_preflight(accepted,selected,start,end)
        except (ValueError,KeyError):
            # The native scalar source editor excludes calls and branches.
            # A separate control-only proof may still admit their extent.
            if start not in control_entries:continue
            cap=min((root for root in all_starts if root>start),default=offset)
            selected=[u for u in units if u['source_offset']<cap]
            try:boundaries[f'{start:08x}']=control_boundary(document,raw,selected,dll)
            except (ValueError,KeyError,IndexError):pass
            continue
        incoming=[r for r in document['definitions']['facts'] if r.get('target_section_index')==0
                  and r.get('target_offset')==start and not start<=r.get('offset',-1)<end]
        boundary={'schema':ROUTINE_SCHEMA,'start':start,'end':end,'binding':binding,
                  'input_roles':inputs,'known_inbound':len(incoming),'closed':True}
        if not document['source_globals'].get('runtime_aliases'):
            from .definition_policy_records import region_selectors
            boundary['policy_selectors']=region_selectors(start,end,
                {r['struct_name'] for r in inputs if r.get('struct_name')},[])
        boundaries[f'{start:08x}']=boundary
        for name in {r['struct_name'] for r in inputs} & records.keys():
            records[name]['roots'].append({'start':start,'end':end,'inputs':inputs})
    for name,record in records.items():
        uses=[r for r in provenance.get('rows',[]) if r.get('kind')==11 and name in (r.get('name'),r.get('result_name'))]
        covered=all(r.get('section',0)==0 and not r.get('has_source_root') and any(
            root['start']<=r['consumer']<root['end'] for root in record['roots']) for r in uses)
        physical=any(r.get('struct_name')==name for r in document['policy'].get('runtime_data_ranges',[])) or any(r.get('struct_name')==name for r in document['policy'].get('seeded_entities',[])) or any(
            (e.get('type_binding') or {}).get('bound_type_id')==name
            for layout in document['policy'].get('data_block_layouts',[]) for e in layout.get('elements',[]))
        incoming=[other for other,targets in references.items() if other!=name and name in targets]
        own_references=bool(references[name])
        record.update(binding=binding,lookup_consumers=sorted({r['consumer'] for r in uses}),incoming_types=incoming,eligible=covered and not physical and not incoming and not own_references)
        from .definition_policy_records import type_names
        consumers={family:[row for row in rows if name in type_names(row)] for family,rows in document['policy'].items() if isinstance(rows,list)}
        consumers={family:rows for family,rows in consumers.items() if rows}
        record['type_consumers']={'schema':'accepted-type-consumers-v1','owner':document['member'],
            'state':'complete' if covered and not any(r.get('pointer_value_known') for r in uses) else 'unknown','policy':consumers,
            'source_sites':sorted({r['consumer'] for r in uses}),
            'regions':[(r['start'],r['end']) for r in record['roots']],
            'outside_or_physical':physical or not covered or any(r.get('pointer_value_known') for r in uses)}

        if record['roots'] and covered and not physical and not incoming and not own_references:
            record.update(closed=True,reason='complete nominal scalar lookup coverage; native closed read-only owners')
        elif not covered:record['reason']='native type lookups escape the closed nominal owners'
        elif physical or incoming or own_references:record['reason']='physical/referenced type owner needs wider reconciliation'
    from . import definition_region_storage
    boundaries=definition_region_storage.capture(document,raw,boundaries)
    from .definition_policy_records import region_selectors
    for record in records.values():
        if not record.get('closed') or document['source_globals'].get('runtime_aliases'):continue
        merged=region_selectors(0,0,[],[])
        for root in record['roots']:
            selected=boundaries[f"{root['start']:08x}"].get('policy_selectors')
            if selected is None:break
            for family,selectors in selected.items():
                for kind,values in selectors.items():merged[family][kind]=sorted(set(merged[family][kind])|set(values))
        else:
            record['policy_selectors']=merged
            record['frontier_candidate']=NATIVE_FRONTIER
    for root in boundaries.values():
        if root.get('schema')==ROUTINE_SCHEMA and root.get('closed') and 'policy_selectors' in root:
            root['frontier_candidate']=NATIVE_FRONTIER
    if canonical_output:
        for record in [*records.values(),*boundaries.values()]:
            record['dependency_semantics']=CANONICAL_DEPENDENCIES
    records['__routines__']=boundaries
    return records


def capture_owned_binding(current,before,document,raw):
    """Replace proofs owned by the already-checked native caller/data closure.

    This is the same proof producer as admission, with selected entry roots.
    Unaffected records retain their exact old dependency identities: no proof
    is made current by refreshing its hashes. The normal full read-set still
    guards publication; selected input construction is a separate work gate.
    """
    import json
    from .definition_region_storage import binding
    from amiga_reversing.disasm import restoration_owner_definitions as owners
    if binding(before)!=binding(document):raise ValueError('owned proof subject changed')
    groups=current.manifest['groups']
    if any(current.manifest['header'].get(k)!=before.get(k) for k in ('input','backend_sha256','context')):
        raise ValueError('owned proof canonical owner changed')
    old={r['layout_id']:r for r in before['policy'].get('data_block_layouts',[])}
    new={r['layout_id']:r for r in document['policy'].get('data_block_layouts',[])}
    changed={k for k in old.keys()|new.keys() if old.get(k)!=new.get(k)}
    if not changed or old.keys()!=new.keys():raise WiderAnalysisRequired('owned proof placement changed')
    allowed=set(owners.FAMILIES)|{'data_block_layouts','entry_comments'}
    if any(before['policy'].get(k)!=document['policy'].get(k)
           for k in before['policy'].keys()|document['policy'].keys() if k not in allowed):
        raise WiderAnalysisRequired('owned proof has changed entry/type inputs')
    names=set()
    for k in changed:
        if {f:v for f,v in old[k].items() if f!='elements'}!={f:v for f,v in new[k].items() if f!='elements'}:
            raise WiderAnalysisRequired('owned proof namespace/extent changed')
        for owner in (old[k],new[k]):
            for e in owner['elements']:
                b=e.get('type_binding') or {}
                if b.get('binding_kind')!='custom_struct' or e.get('reference_interpretation') or e.get('representation'):
                    raise WiderAnalysisRequired('owned proof has unclosed physical inputs')
                names.add(b['bound_type_id'])
    entry=document['context']['entry_address']-document['context']['load_address']
    def program(doc):
        rows=[r for r in doc['source_dependencies']['rows'] if r['kind']==18 and r['section']==0 and r['consumer']==entry]
        if len(rows)!=1:raise WiderAnalysisRequired('owned proof complete program input absent')
        wrapper=json.loads(rows[0]['semantic_inputs_json']);native=wrapper.get('native',{})
        if (wrapper.get('schema')!='accepted-program-definition-v1' or wrapper.get('binding')!=binding(doc)
                or wrapper.get('native_sha256')!=dc.sha(dc.canonical(native))):
            raise ValueError('owned proof program identity changed')
        if native.get('complete') is not True or native.get('entry')!=entry:
            raise WiderAnalysisRequired('owned proof program closure unknown')
        return native['code']
    code=program(before)
    if code!=program(document):raise WiderAnalysisRequired('owned proof control closure changed')
    sites={r['offset'] for r in code}
    by_site={u['source_offset']:u for u in document['source_selections'] if u['section_index']==0}
    for r in code:
        u=by_site.get(r['offset'])
        if (r['section']!=0 or u is None or u['kind']!='instruction' or u['source_size']!=r['size']
                or u['instruction_definition'].get('target_cpu',0)!=r['target_cpu']):
            raise ValueError('owned proof source input changed')
    starts={entry}
    starts.update(r['addr'] for r in document['policy'].get('seeded_code_entrypoints',[]) if r.get('hunk') in (0,None) and r['addr'] in sites)
    for name in names:
        key=PREFIX+name
        if key in groups:
            previous=current.value(key)
            if any(root['start'] not in sites for root in previous.get('roots',[])):
                raise WiderAnalysisRequired('physical type proof has an outside nominal owner')
    # Keep the complete semantic rows for eligibility/escape checks. Only the
    # native proof roots are selected, not arbitrary slices of observed state.
    fresh=capture(document,raw,entry_starts=starts,source_sites=sites)
    routines_=fresh.pop('__routines__',{})
    fresh={name:record for name,record in fresh.items() if name in names}
    owned_routines={key for key in before.get('source_routine_boundaries',{}) if int(key,16) in sites}
    owned_routines.update(routines_)
    return fresh,routines_,owned_routines,{'entry_roots':sorted(starts),'type_keys':sorted(names),
        'physical_owner_keys':sorted(changed),'native_source_sites':len(sites),
        'scope':'selected native proof roots; wider input/metadata preparation remains measured'}


def incoming_type_dependencies(groups,name,*,current=None):
    """Positive/absent reverse type-name lookups, not unrelated leaf content.

    Atomic type writers derive this small summary from each current cell. Full
    source export verifies it against the already-read declaration rows. Older
    or incomplete summaries require wider analysis, never an assumed absence.
    """
    group=groups.get('policy/custom_structs',{})
    if group.get('scope_keys')!='name':raise WiderAnalysisRequired('named type components need admission')
    if group.get('policy_records'):
        from .definition_group_index import MetadataMap
        if not isinstance(group['chunks'],MetadataMap):
            raise WiderAnalysisRequired('type reference lookup index needs admission')
        from .definition_policy_records import selected
        return sorted(r['name'] for r in (selected(current,'custom_structs','ref:'+name+':') if current is not None else _incoming_records(groups,name)))
    for descriptor in group['chunks'].values():
        references=descriptor.get('references')
        if (not isinstance(references,list) or any(not isinstance(value,str) or not value for value in references)
                or references!=sorted(set(references))):
            raise WiderAnalysisRequired('type reference lookup index needs admission')
    return sorted(key for key,descriptor in group['chunks'].items() if key!=name and name in descriptor['references'])



def _incoming_records(groups,name):
    # Admission-only descriptor construction has no CurrentDefinitions facade.
    # Read aliases at the primary root and leave row authentication to admission.
    group=groups['policy/custom_structs'];chunks=group['chunks']
    items=chunks.prefix_items('ref:'+name+':') if hasattr(chunks,'prefix_items') else ((k,v) for k,v in chunks.items() if k.startswith('ref:'+name+':'))
    return [{'name':d['alias_of']} for _,d in items]

def named_type(current,name):
    group=current.manifest['groups'].get('policy/custom_structs',{})
    if group.get('scope_keys')!='name' or name not in group['chunks']:
        raise WiderAnalysisRequired('named type component unavailable')
    from . import definition_policy_records as policies
    if policies.present(group):return policies.row(current,'custom_structs',name)
    descriptor=group['chunks'][name];rows=current._chunk('policy/custom_structs',descriptor)
    if len(rows)!=1 or rows[0][0]!=descriptor['ordinal'] or rows[0][1]['name']!=name:
        raise ValueError('type component identity differs')
    if 'references' in descriptor and descriptor['references']!=custom_type_references(rows[0][1]):
        raise ValueError('type reference index differs from its current declaration')
    return rows[0][1]


def _control_dependency(name):
    return (name.startswith('definitions/') or name.startswith('policy/') and name not in {
        'policy/custom_structs','policy/entry_comments','policy/entry_register_seeds'} or name in {
        'source_globals/labels','source_globals/runtime_aliases','source_presentation','source_scope_epoch'})


def _label_ranges(record):
    roots=record.get('roots',[]) if 'roots' in record else [record]
    spans=sorted({span for r in roots for span in source_spans(r)})
    if not spans or any(type(a) is not int or type(b) is not int or not 0<=a<b<=2**32 for a,b in spans):
        raise WiderAnalysisRequired('canonical label boundary coverage needs admission')
    result=[]
    for a,b in spans:
        if result and a<=result[-1][1]:result[-1][1]=max(b,result[-1][1])
        else:result.append([a,b])
    return result


def _label_boundaries(groups,ranges):
    """Primary source-label routes, including complete-empty intervals.

    This is accepted geometry, not a spelling digest or a second name table.
    Selected native imports and publisher symbol/use guards own actual name
    resolution; this lifetime proof only certifies complete label boundaries
    in its owned source regions. Unknown/legacy layouts retain their old proof.
    """
    from .definition_policy_records import interval_prefixes
    from .definition_group_index import MetadataMap
    from . import source_symbol_program as symbols
    group=groups['source_globals/labels'];program=groups.get(symbols.GROUP,{})
    physical_frontier=not bool(program)
    if program:symbols.require_header(program)
    else:
        from . import definition_physical_policy as physical
        authority=groups.get(physical.GROUP,{})
        if (not physical.authority_present(authority) or authority.get('namespace_complete') is not True or
                authority.get('nominal_coverage',{}).get('state')!='complete'):
            raise WiderAnalysisRequired('complete native source namespace requires admission')
    if (group.get('path')!=['source_globals','labels'] or group.get('kind')!='paged-list'
            or group.get('page_size')!=1):
        raise WiderAnalysisRequired('canonical label boundaries need point-owned admission')
    chunks=group['chunks']
    prefixes=sorted({p.rstrip(':') for a,b in ranges for p in interval_prefixes(a,b)})
    if isinstance(chunks,MetadataMap):
        if chunks.index.domain=='source-offset32':
            found=dict(chunks.index._iter_items(prefixes=[bytes(int(c,16) for c in p) for p in prefixes]))
        elif chunks.index.domain is None and chunks.index.legacy is None:
            found={k:v for p in prefixes for k,v in chunks.prefix_items('00000000:'+p)}
        else:raise WiderAnalysisRequired('canonical label routes need keyed admission')
    else:
        # Full admission already owns all primary descriptors. Ordinary reads
        # are required to use the authenticated coordinate index above.
        found={k:v for k,v in chunks.items() if any(k.startswith('00000000:'+p) for p in prefixes)}
    for key,descriptor in found.items():
        if (not key.startswith('00000000:') or len(key)!=17 or
                not any(a<=int(key[9:],16)<b for a,b in ranges) or (descriptor.get('scope') is not None and not (physical_frontier and
                    descriptor['scope'][0]==key))):
            raise WiderAnalysisRequired('canonical label boundary escapes explicit source ownership')
    if hasattr(chunks,"claim_descriptor"):found={k:chunks.claim_descriptor(k) for k in found}
    return found


class LabelBoundaryInputs:
    """One producer-owned selected coordinate universe at one staged root."""
    def __init__(self,groups,records):
        from . import definition_resources as resources
        self.groups=groups;self.frame=resources.current()
        self.ranges=_label_ranges({'roots':[r for record in records for r in record.get('roots',[record])]})
        self.routes=_label_boundaries(groups,self.ranges)
    def selected(self,groups,ranges):
        from . import definition_resources as resources
        if groups is not self.groups or resources.current() is not self.frame:
            raise ValueError('label generation root/lifetime differs')
        if any(not any(lo<=a<b<=hi for lo,hi in self.ranges) for a,b in ranges):
            raise ValueError('unowned label generation interval')
        return {key:d for key,d in self.routes.items() if any(a<=int(key[9:],16)<b for a,b in ranges)}


def bind_label_boundaries(record,groups,*,inputs=None):
    """Admission/full re-derivation only; never refresh a live permission.

    Full canonical capture supplied all producers and checked the source slot
    universe. Retain its selected positive/negative coordinate coverage inside
    that same accepted proof. Old proofs keep exact legacy dependencies until
    explicit checked admission; ordinary saves never invent this field.
    """
    if record.get('dependency_semantics')!=CANONICAL_DEPENDENCIES:
        if record.get('frontier_candidate')!=NATIVE_FRONTIER:return record
        from . import definition_physical_policy as physical,definition_owned_program as primary
        authority=groups.get(physical.GROUP,{})
        if (authority.get('nominal_coverage',{}).get('state')!='complete' or
                not {primary.GROUP,primary.PROOFS}<=authority.get('source_authority',{}).keys()):return record
        record={**record,'dependency_semantics':NATIVE_FRONTIER}
    try:
        ranges=_label_ranges(record);routes=_label_boundaries(groups,ranges) if inputs is None else inputs.selected(groups,ranges)
    except WiderAnalysisRequired:return record
    result={**record,'label_reads':{'schema':LABEL_DEPENDENCIES,'owner':'self',
        'namespace':'source-global','ranges':ranges,'routes':routes}}
    if record.get('frontier_candidate')==NATIVE_FRONTIER and 'policy_reads' in result:
        authority=groups.get('source_policy_inputs',{})
        program=groups.get('source_globals/symbol_program',{}).get('header',{}).get('policy_binding',{})
        fields=set(authority.get('policy_fields',[]))|set(program.get('fields',{}))|set(program.get('records',{}))
        if not fields-KNOWN_POLICY_FIELDS:result['input_frontier']=dict(FRONTIER)
    return result


def check_label_boundaries(record,groups):
    reads=record.get('label_reads')
    if (not isinstance(reads,dict) or set(reads)!={'schema','owner','namespace','ranges','routes'} or
            reads.get('schema')!=LABEL_DEPENDENCIES or reads.get('owner')!='self' or
            reads.get('namespace')!='source-global' or record.get('dependency_semantics') not in (CANONICAL_DEPENDENCIES,NATIVE_FRONTIER) or
            reads['ranges']!=_label_ranges(record) or not isinstance(reads['routes'],dict)):
        raise ValueError('canonical label dependency admission differs')
    if _label_boundaries(groups,reads['ranges'])!=reads['routes']:
        raise ValueError('canonical label boundary dependency changed')
    from .definition_components import _read
    chunks=groups['source_globals/labels']['chunks']
    if not hasattr(chunks,'root'):raise ValueError('canonical label read requires authenticated primary roots')
    for key,descriptor in reads['routes'].items():
        rows=_read(chunks.root,chunks[key] if hasattr(chunks,'claim_descriptor') else descriptor)
        if (len(rows)!=1 or len(rows[0])!=2 or not isinstance(rows[0][1],dict) or
                rows[0][1].get('source_section_index',0)!=0 or
                # Native records omit default zero coordinates; omission at a
                # nonzero route still fails this exact owner comparison.
                rows[0][1].get('source_offset',0)!=int(key[9:],16) or
                (record.get('dependency_semantics')==CANONICAL_DEPENDENCIES and type(rows[0][1].get('source_symbol_row')) is not int)):
            raise ValueError('canonical label contribution owner differs')
    return True


def _check_input_generation(current,records):
    """Consume the complete participants' claims as one exact-root generation.

    This owns discovery for this synchronous operation, not a permission cache.
    Policy claims are merged by the existing typed reader (including misses),
    and overlapping label intervals authenticate each contribution once. A
    different proof grammar retains its own conservative validator.
    """
    if not records:return
    if (not all(complete_frontier(r) and 'proof_generation' not in r for r in records)
            or len({r['dependency_semantics'] for r in records})!=1
            or any(r.get('dependencies')!=records[0].get('dependencies') for r in records)):
        if not all(current_dependencies(r,current) for r in records):
            raise ValueError('accepted input generation changed')
        markers=[r.get('proof_generation') for r in records]
        if markers[0] is not None and all(marker==markers[0] for marker in markers):
            from .definition_generation_proof import reader
            return reader(current,markers[0]['name']).record['claims']['dependencies']
        return dependencies(current.manifest['groups'],record=records[0])
    binding={k:current.manifest['header'][k] for k in ('input','backend_sha256','context')}
    if any(r.get('binding')!=binding for r in records):raise ValueError('accepted input owner changed')
    from . import definition_policy_records as policies
    for record in records:
        selectors=record.get('policy_selectors',{})
        if set(selectors)!=policies.FAMILIES or any(
                set(record['policy_reads']['families'].get(family,{}).get(kind,{}))!=set(selectors[family].get(kind,[]))
                for family in policies.FAMILIES for kind in ('keys','prefixes')):
            raise ValueError('omitted participant policy coverage')
    policies.checked_selections(current,[r['policy_reads'] for r in records])
    routes={};roots=[]
    for record in records:
        reads=record['label_reads']
        if (set(reads)!={'schema','owner','namespace','ranges','routes'} or
                reads['schema']!=LABEL_DEPENDENCIES or reads['owner']!='self' or
                reads['namespace']!='source-global' or reads['ranges']!=_label_ranges(record)):
            raise ValueError('canonical label dependency admission differs')
        roots.extend(record.get('roots',[record]))
        for key,descriptor in reads['routes'].items():
            if key in routes and routes[key]!=descriptor:raise ValueError('inconsistent label contribution')
            routes[key]=descriptor
    merged={**records[0],'roots':roots}
    merged['label_reads']={**records[0]['label_reads'],'ranges':_label_ranges(merged),'routes':routes}
    check_label_boundaries(merged,current.manifest['groups'])
    for record in records:
        reads=record['label_reads']
        projected={key:descriptor for key,descriptor in routes.items()
            if any(a<=int(key[9:],16)<b for a,b in reads['ranges'])}
        if projected!=reads['routes']:raise ValueError('omitted participant label contribution')
    actual=dependencies(current.manifest['groups'],record=records[0])
    if actual!=records[0]['dependencies']:
        raise ValueError('accepted input dependencies changed')
    return actual


def _type_boundaries(current,record,starts):
    participants={}
    generation=None
    if record.get('proof_generation'):
        from .definition_generation_proof import reader
        marker=record['proof_generation'];generation=reader(current,marker['name']);generation.require(current,marker)
    for start in sorted(starts):
        key=ROUTINES+f'{start:08x}'
        if generation is not None:value=generation.member(current,key)
        else:
            if key not in current.manifest['groups']:raise WiderAnalysisRequired('no proved closed routine entry')
            value=current._borrow_value(key)
        if value.get('schema')!=ROUTINE_SCHEMA or not value.get('closed'):
            raise WiderAnalysisRequired('control extent is not scalar semantic-edit ownership')
        participants[start]=value
    try:_check_input_generation(current,[record,*participants.values()])
    except ValueError as error:raise WiderAnalysisRequired('type input generation: '+str(error)) from error
    return participants


def migrate_label_proofs(current):
    """Checked explicit metadata admission of legacy canonical permissions.

    Validate the old permission under its original semantics before replacing
    only its label dependency representation. No solver result, policy input,
    source cell, logical type fact or failed permission is refreshed.
    """
    from . import definition_components as cc,definition_owned_program as owned
    groups=current.manifest['groups']
    if not owned.present(current):return {}
    changes={}
    for key in groups.selected_names(lambda name:name.startswith((PREFIX,ROUTINES))):
        record=current._borrow_value(key)
        if (record.get('dependency_semantics')!=CANONICAL_DEPENDENCIES or 'label_reads' in record or
                not (record.get('roots') or type(record.get('start')) is int)):
            continue
        if not current_dependencies(record,current):
            raise ValueError('stale canonical permission cannot migrate label dependencies: '+key)
        rebound=bind_label_boundaries(record,groups)
        if 'label_reads' not in rebound:continue # unsupported ownership stays legacy/broad
        # This checked transition drops exactly the replaced global evidence.
        # Every other accepted logical identity and semantic input stays exact.
        rebound={**rebound,'dependencies':{name:value for name,value in record['dependencies'].items()
            if name not in ('source_globals/labels','policy/seeded_code_labels')}}
        changes[key]=cc._group(current.store.root,groups[key]['path'],rebound)
    return changes


def complete_frontier(record):
    """Only the shared producer's closed readonly nominal contract.

    Missing coverage is unknown. Old proofs are not upgraded by readers or
    metadata admission, and an empty policy selection is still explicit.
    """
    return (record is not None and record.get('input_frontier')==FRONTIER and
            record.get('closed') is True and 'policy_reads' in record and 'label_reads' in record)


def frontier_owns_output(record,name):
    # The complete type/entry contribution and keyed consumer membership bind
    # the semantic inputs. Discovery facts/requests and the global entry epoch
    # are producer outputs, not additional inputs to a readonly name change.
    return complete_frontier(record) and (name.startswith('definitions/') or name=='source_scope_epoch')


def dependencies(groups,*,record=None):
    """Exact existing logical proof identities, from the selected primary families."""
    from .definition_policy_records import FAMILIES
    # The admitted exact policy read set replaces these global roots. Apply
    # the existing identity filter before opening/deriving those identities.
    excluded=set('policy/'+f for f in FAMILIES) if record is not None and 'policy_reads' in record else set()
    if record is not None and 'label_reads' in record:
        excluded.update(('source_globals/labels','policy/seeded_code_labels'))
    include=lambda name:_control_dependency(name) and name not in excluded and not frontier_owns_output(record,name)
    if complete_frontier(record):
        # The native metadata grammar is finite. Query its actual keys,
        # including absence, rather than enumerate every source/routine key in
        # the owner. Unknown future fields do not get this permission.
        from . import definition_physical_policy as physical
        authority=groups.get(physical.GROUP,{})
        program=groups.get('source_globals/symbol_program',{}).get('header',{}).get('policy_binding',{})
        fields=set(authority.get('policy_fields',[]))|set(program.get('fields',{}))|set(program.get('records',{}))
        if authority.get('unqualified_policy_fields') or fields-KNOWN_POLICY_FIELDS:
            raise WiderAnalysisRequired('unknown policy producer requires wider frontier')
        names=[name for name in FRONTIER_INPUT_KEYS if include(name) and name in groups]
    else:
        names=(groups.selected_names(include) if hasattr(groups,'selected_names') else
               sorted(name for name in groups if include(name)))
    def identity(name):
        admitted=groups.dependency_identity(name) if hasattr(groups,'dependency_identity') else None
        from .definition_group_index import logical_identity
        return admitted if admitted is not None else logical_identity(groups[name])
    return {name:identity(name) for name in names}


def current_dependencies(record,current):
    if 'proof_generation' in record:
        from .definition_generation_proof import reader
        try:
            marker=record['proof_generation'];generation=reader(current,marker['name']);generation.require(current,marker)
            key=PREFIX+record['name'] if 'name' in record else ROUTINES+f"{record['start']:08x}"
            if generation.member(current,key)!=record:return False
        except (ValueError,KeyError,TypeError):return False
        return True
    if record.get('binding')!={k:current.manifest['header'][k] for k in ('input','backend_sha256','context')}:return False
    from . import definition_policy_records as policies
    if 'policy_reads' in record:
        try:policies.check_reads(current,record['policy_reads'])
        except ValueError:return False
    if 'label_reads' in record:
        try:check_label_boundaries(record,current.manifest['groups'])
        except ValueError:return False
    expected=record.get('dependencies');actual=dependencies(current.manifest['groups'],record=record)
    if 'source_globals/symbol_program' not in current.manifest['groups']:return expected==actual
    if (record.get('dependency_semantics')!=CANONICAL_DEPENDENCIES or
            current.manifest['header']['context'].get('platform')!='amiga-raw'):return False
    from .source_definition_records import require_accepted_owner
    require_accepted_owner(current)
    from .source_symbol_program import code_policy_binding
    if not complete_frontier(record):code_policy_binding(current)
    # Declared code names do not seed entry/reachability. Canonical labels bind
    # the required physical boundaries without duplicating their spelling.
    without_names=lambda rows:{k:v for k,v in (rows or {}).items() if k!='policy/seeded_code_labels'}
    return without_names(expected)==without_names(actual)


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


def canonical_layout_declarations(current,rows,types):
    """Resolve selected native type IDs through the accepted named definition.

    The native custom-layout producer indexes its supplied policy array
    (m68k_render_ir.c:render_asm_declare_custom_struct_layouts). A window's array
    is a subset, not the owner's ordinal space. Field IDs are byte offset+1,
    with zero for SIZEOF, and must not be rebased or inferred from spelling.
    """
    if hasattr(current,'logical_claim'):
        from .definition_append_current import canonical_declaration
        return [canonical_declaration(row,types) for row in rows]
    table=current.manifest['groups']['policy/custom_structs']['chunks']
    identities={}
    for value in types:
        name=value.get('name');descriptor=table.get(name) if isinstance(name,str) else None
        ordinal=descriptor.get('ordinal') if isinstance(descriptor,Mapping) else None
        if (not isinstance(name,str) or name in identities or type(ordinal) is not int or not 0<=ordinal<65535 or
                ordinal+1 in identities.values()):
            raise WiderAnalysisRequired('nominal declaration type identity unavailable')
        identities[name]=ordinal+1
    result=[]
    for row in rows:
        local=row.get('nominal_type_plus_one');field=row.get('nominal_field_plus_one',0)
        if (row.get('kind')!=3 or type(local) is not int or not 1<=local<=len(types) or
                type(field) is not int or not 0<=field<=0xffffffff):
            raise WiderAnalysisRequired('nominal declaration producer identity unavailable')
        result.append({**row,'nominal_type_plus_one':identities[types[local-1]['name']]})
    return result


def _replace_layouts(current,before,after,work):
    from amiga_reversing.tools import definition_components as cc
    name='source_globals/declarations';group=current.manifest['groups'][name]
    from . import definition_physical_policy as physical
    if physical.present(group):return physical.replace(current,'source_declarations',before,after)
    if group['kind']!='ordered-list':raise WiderAnalysisRequired('declaration cells need admission')
    old={row['name']:row for row in before};new={row['name']:row for row in after}
    if len(old)!=len(before) or len(new)!=len(after):raise WiderAnalysisRequired('ambiguous declaration symbol')
    changed={**group,'chunks':dict(group['chunks']),'order':list(cc.order_keys(current.store.root,group))}
    for symbol,row in old.items():
        key='layout:'+symbol+':0'
        if key not in group['chunks'] or current._chunk(name,group['chunks'][key])!=[row]:
            raise WiderAnalysisRequired('declaration ownership differs')
    for symbol in old.keys()-new.keys():
        key='layout:'+symbol+':0'
        changed['chunks'].pop(key);changed['order'].remove(key)
    previous=None
    for row in after:
        key='layout:'+row['name']+':0'
        if row['name'] not in old:
            if key in changed['chunks']:raise WiderAnalysisRequired('declaration symbol already owned')
            changed['chunks'][key]={**cc._put(current.store.root,work.copy([row])),
                'bucket':'layout:'+row['name'],'count':1}
            if previous is None:raise WiderAnalysisRequired('new layout identity needs wider admission')
            changed['order'].insert(changed['order'].index(previous)+1,key)
        previous=key
    changed['count']+=len(after)-len(before)
    changed['order']=cc.order_reference(current.store.root,changed['order'])
    return changed


def _replace_expressions(current,before,after,work):
    from amiga_reversing.tools import definition_components as cc
    name='source_globals/expressions';group=current.manifest['groups'][name]
    if group.get('scope_keys')=='owned-source-sites':
        from . import definition_region_storage
        return definition_region_storage.replace_expressions(current,before,after,work)
    if group['kind']!='ordered-list':raise WiderAnalysisRequired('source expressions need current-cell ownership')
    old={_expression_key(row):row for row in before};new={_expression_key(row):row for row in after}
    if len(old)!=len(before) or len(new)!=len(after):raise WiderAnalysisRequired('overlapping type expression owners')
    changed={**group,'chunks':dict(group['chunks'])}
    order=None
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
            if key not in group['chunks']:
                if order is None:order=list(cc.order_keys(current.store.root,group))
                order.append(key);order.sort()
        else:
            changed['chunks'].pop(key,None)
            if key in group['chunks']:
                if order is None:order=list(cc.order_keys(current.store.root,group))
                order.remove(key)
    if order is not None:changed['order']=cc.order_reference(current.store.root,order)
    return changed


def seed_rows(current,start,end):
    group=current.manifest['groups'].get('policy/entry_register_seeds',{})
    if group.get('scope_keys')!='register-seed':raise WiderAnalysisRequired('routine input cells need admission')
    if group.get('policy_records'):
        from .definition_policy_records import coordinate_rows
        return coordinate_rows(current,'entry_register_seeds',start,end)
    return [row for key in group['order'] if start<=group['chunks'][key]['start']<end
            for row in current._chunk('policy/entry_register_seeds',group['chunks'][key])]


def type_entries(current,name):
    group=current.manifest['groups'].get('policy/entry_register_seeds',{})
    if group.get('scope_keys')!='register-seed':raise WiderAnalysisRequired('routine input cells need admission')
    if group.get('policy_records'):
        from .definition_policy_records import selected
        return {row['entry_offset'] for row in selected(current,'entry_register_seeds','type:'+name+':')}
    return {row['start'] for row in group['chunks'].values() if name in row.get('types',[])}


def boundary(current,start):
    key=ROUTINES+f'{start:08x}'
    if key not in current.manifest['groups']:raise WiderAnalysisRequired('no proved closed routine entry')
    record=current._borrow_value(key)
    if record.get('schema')!=ROUTINE_SCHEMA:
        raise WiderAnalysisRequired('control extent is not scalar semantic-edit ownership')
    if not record.get('closed') or not current_dependencies(record,current):
        raise WiderAnalysisRequired('routine control/input epoch changed')
    return record


def _source_cells(current,start,end,*,working_set=None):
    from .definition_record_view import _pages
    from . import definition_owned_program as primary
    if working_set is not None:
        return [working_set.at(current,u['source_offset'])[:2] for u in working_set.units(current,start,end)]
    if primary.present(current):return [(key,d) for key,d,_ in primary.window(current,start,end)]
    group=current.manifest['groups']['source_selections']
    if group['kind']!='paged-list':
        raise WiderAnalysisRequired('source cells require admitted page boundaries')
    return [(key,group['chunks'][key]) for key,_ in _pages(current,'source_selections',start,end)]


def _dependency_guard(base,roots,type_names,field_names,comments=(),*,working_set=None):
    from . import definition_policy_records as policies
    markers=[r.get('proof_generation') for r in roots]
    if markers and markers[0] is not None and all(marker==markers[0] for marker in markers):
        from .definition_generation_proof import reader
        marker=markers[0];generation=reader(base,marker['name']);generation.require(base,marker)
        if not {PREFIX+name for name in field_names}<=generation.record['members'].keys():
            raise WiderAnalysisRequired('edited type is outside the owning generation')
        comment_cells={key:desc for offset,_ in comments for key,desc in _source_cells(base,offset,offset+1)}
        def check(_base,live):
            from .definition_components import DefinitionDependencyConflict
            try:reader(live,marker['name']).require(live,marker)
            except ValueError as error:raise DefinitionDependencyConflict(['accepted input generation']) from error
            from . import definition_owned_program as primary
            chunks=live.manifest['groups'][primary.GROUP]['chunks']
            if any(chunks.get(key)!=desc for key,desc in comment_cells.items()):
                raise DefinitionDependencyConflict(['comment source boundary'])
        check.publication_inputs=('accepted-scalar-generation-v1',marker,comment_cells)
        check.strict_names=();check.primary_policy_reads=True;check.primary_label_reads=True
        return check
    scoped=all('policy_reads' in r for r in roots)
    labels=all('label_reads' in r for r in roots)
    frontier=all(complete_frontier(r) for r in roots)
    dependency_record=roots[0] if scoped or labels else None
    if dependency_record is not None and not frontier:
        dependency_record={k:v for k,v in dependency_record.items() if k!='input_frontier'}
    strict=dependencies(base.manifest['groups'],record=dependency_record)
    type_group=base.manifest['groups']['policy/custom_structs']
    expected_types={name:type_group['chunks'][name] for name in type_names}
    callable_consumers={name:policies.selected(base,'function_summaries','type:'+name+':') for name in field_names} if hasattr(base,'logical_claim') else {}
    contexts={name:incoming_type_dependencies(base.manifest['groups'],name,current=base) for name in field_names}
    expected_seeds={(r['start'],r['end']):seed_rows(base,r['start'],r['end']) for r in roots}
    expected_units={(r['start'],r['end']):_source_cells(base,r['start'],r['end'],working_set=working_set) for r in roots}
    memberships={name:type_entries(base,name) for name in field_names}
    proofs={ROUTINES+f'{r["start"]:08x}':base.manifest['groups'][ROUTINES+f'{r["start"]:08x}'] for r in roots}
    proofs.update({PREFIX+name:base.manifest['groups'][PREFIX+name] for name in field_names})
    entry_import=policies.semantic_entry(base._borrow_value('source_routine_inputs')) if any(r.get('entry_import') for r in roots) else None
    comment_cells={key:desc for offset,_ in comments for key,desc in _source_cells(base,offset,offset+1)}
    def check(_base,live):
        from amiga_reversing.tools.definition_components import DefinitionDependencyConflict
        changed=[]
        if any(live.manifest['groups'].get(name)!=desc for name,desc in proofs.items()):changed.append('admitted ownership proof')
        if entry_import is not None and ('source_routine_inputs' not in live.manifest['groups'] or policies.semantic_entry(live._borrow_value('source_routine_inputs'))!=entry_import):changed.append('accepted entry import')
        from . import definition_owned_program as primary
        source_group=live.manifest['groups'][primary.GROUP] if primary.present(live) else live.manifest['groups']['source_selections']
        if any(source_group['chunks'].get(key)!=desc for key,desc in comment_cells.items()):
            changed.append('comment source boundary')
        if scoped and labels and frontier:
            try:actual=_check_input_generation(live,roots)
            except ValueError:changed.append('primary policy/label input');actual=None
        else:actual=dependencies(live.manifest['groups'],record=dependency_record)
        if actual!=strict:changed.append('routine control/input epoch')
        for r in roots:
            try:
                if not (scoped and labels and frontier):
                    if scoped:policies.check_reads(live,r['policy_reads'])
                    if labels:check_label_boundaries(r,live.manifest['groups'])
                if r.get('native_call_inputs'):
                    from .definition_call_boundaries import AcceptedCallImport
                    for entry,identity in r['native_call_inputs'].items():
                        if AcceptedCallImport(live,int(entry)).identity!=identity:
                            changed.append('native callee input')
            except ValueError:changed.append('primary policy/label input')
        if labels and not frontier:
            from .source_symbol_program import code_policy_binding
            code_policy_binding(live)
        if any(policies.selected(live,'function_summaries','type:'+name+':')!=rows for name,rows in callable_consumers.items()):changed.append('typed callable consumer membership')
        actual=live.manifest['groups']['policy/custom_structs'].get('chunks',{})
        if any(actual.get(name)!=value for name,value in expected_types.items()):changed.append('routine type inputs')
        if any(incoming_type_dependencies(live.manifest['groups'],name,current=live)!=value for name,value in contexts.items()):changed.append('incoming type context')
        if any(type_entries(live,name)!=value for name,value in memberships.items()):changed.append('type consumer membership')
        for (start,end),rows in expected_seeds.items():
            if seed_rows(live,start,end)!=rows:changed.append('policy/entry_register_seeds: routine entry roles')
        for span,rows in expected_units.items():
            chunks=source_group['chunks']
            if any(chunks.get(key)!=desc for key,desc in rows):changed.append('routine source cells')
        if changed:raise DefinitionDependencyConflict(changed)
    # Pure guard inputs, captured from accepted definitions. Bind every
    # positive/negative ownership, entry, consumer and source-cell dependency;
    # the publisher may reuse this result only for the same immutable parent.
    check.publication_inputs=('scalar-dependency-guard-v1',strict,expected_types,contexts,
        expected_seeds,expected_units,memberships,proofs,comment_cells,entry_import,scoped,
        [(r.get('label_reads'),r.get('policy_reads')) for r in roots],dependency_record,callable_consumers)
    check.strict_names=tuple(strict)
    check.primary_policy_reads=scoped
    check.primary_label_reads=labels
    return check


def _diagnostic_withdrawal(current,roots,work):
    """Withdraw only changed entry observations; other diagnostics stay intact."""
    from amiga_reversing.tools import definition_components as cc
    groups=current.manifest['groups']
    # Borrow unchanged diagnostic identity fields; only replace the explicitly
    # withdrawn observation metadata. No copy of unrelated diagnostic inputs.
    header=dict(current._chunk('source_dependencies',groups['source_dependencies']['object']))
    header['policy_sha256']=None
    header['component_bound']=True
    header['scope_epoch_identity']=dc.sha(dc.canonical(groups['source_scope_epoch']))
    if not roots:return {'source_dependencies':cc._group(current.store.root,['source_dependencies'],header)}
    if 'source_dependency_rows' not in groups:raise WiderAnalysisRequired('local diagnostic rows need admission')
    group=groups['source_dependency_rows'];result={**group,'chunks':dict(group['chunks']),'order':list(cc.order_keys(current.store.root,group))}
    for key,desc in group['chunks'].items():
        if not any(root['start']<=desc['start']<root['end'] for root in roots):continue
        rows=current._chunk('source_dependency_rows',desc)
        kept=[row for row in rows if row['kind'] not in dc.OPTIONAL_MODEL_OBSERVATIONS]
        if len(kept)==len(rows):continue
        result['count']+=len(kept)-len(rows)
        if kept:result['chunks'][key]={**desc,**cc._put(current.store.root,work.copy(kept)),'count':len(kept)}
        else:result['chunks'].pop(key);result['order'].remove(key)
    header['unavailable_ranges']=sorted({tuple(row) for row in header.get('unavailable_ranges',[])}|{(r['start'],r['end']) for r in roots})
    result['order']=cc.order_reference(current.store.root,result['order'])
    return {'source_dependencies':cc._group(current.store.root,['source_dependencies'],header),'source_dependency_rows':result}


def restore_scalar_types(current,prior,saved,directory,source):
    """Recompute a closed scalar inverse with the ordinary guard/save path.

    Current named definitions are authority; the receipt selects the prior
    definitions to restore, not a whole old document to publish. Other producers
    retain the existing wider inverse/refusal path.
    """
    from . import definition_components as cc
    from . import definition_owned_program as primary,definition_physical_policy as physical
    allowed={'policy/custom_structs','source_globals/declarations','source_globals/expressions','source_selections',primary.GROUP,physical.GROUP}
    before,after=prior.manifest['groups'],saved.manifest['groups']
    changed=set(before.changed_keys(after))-{'policy/entry_comments','review_notes'}
    if 'policy/custom_structs' not in changed or changed-allowed:
        raise WiderAnalysisRequired('not a closed scalar definition inverse')
    with cc.object_access(current.store.root) as objects:
        a,b=(g['policy/custom_structs']['chunks'] for g in (before,after))
        names=set(a.changed_keys(b)) if hasattr(a,'changed_keys') else {n for n in a.keys()|b.keys() if a.get(n)!=b.get(n)}
        if not names or any(n not in a or n not in b or a[n]['ordinal']!=b[n]['ordinal'] for n in names):
            raise WiderAnalysisRequired('scalar inverse changes nominal identity')
        keyed=all(complete_frontier(saved._borrow_value(PREFIX+name)) for name in names)
        if not keyed and dependencies(before)!=dependencies(after):
            raise WiderAnalysisRequired('scalar inverse changes control/input epoch')
        roots={};type_names=set(names);intents=[];restored={}
        for name in sorted(names):
            record=saved._borrow_value(PREFIX+name)
            if not record.get('eligible',record.get('closed')) or not current_dependencies(record,saved):
                raise WiderAnalysisRequired('scalar inverse lacks an accepted type owner')
            starts=type_entries(saved,name)
            if not starts:raise WiderAnalysisRequired('scalar inverse has no closed current consumers')
            for start in starts:roots[start]=boundary(saved,start)
            restored[name]=copy.deepcopy(named_type(prior,name))
            intents.append(('target.custom_struct.edit',restored[name]))
        for root in roots.values():
            type_names.update(row['struct_name'] for row in root['input_roles'] if row.get('struct_name'))
        # Includes selected positive/negative type and entry inputs, source
        # cells, proof identities and incoming relationships. A real movement
        # conflicts rather than applying the old type to a different context.
        _dependency_guard(saved,list(roots.values()),type_names,names)(saved,current)
        pending={}
        result=_save(current,directory,source,intents,pending=pending,objects=objects,comments=(),restored_types=restored)
        result.commit_profile['scalar_type_inverse']=pending['reconciliation']
        return result


def save(current,directory,source,intents,*,pending,comments=()):
    from amiga_reversing.tools import definition_components as cc
    # Validate before selecting a narrow or wider scope. Otherwise an early
    # wider-family refusal bypasses the native text codec entirely.
    if comments:
        dc.cb.validate_entry_comments_with_c_backend(tuple(text for _,text in comments),project_root=dc.ROOT)
    with cc.object_access(current.store.root) as objects:
        return _save(current,directory,source,intents,pending=pending,objects=objects,comments=comments)


def declaration_source_identity(current):
    """Authenticated primary source identity, without enumerating source cells."""
    from . import definition_owned_program as owned
    return {name:current.manifest['groups'].dependency_identity(name) for name in
            (owned.GROUP,owned.PROOFS,'source_globals/runtime_aliases')}


def _nominal_entry_contributions(current,owner,roots,results,before_roles,after_roles,seeds):
    """Replace a closed entry contribution inside its existing generation.

    Storage/caller ownership is retained, never converted to readonly evidence.
    Only a paired, complete readonly entry can transfer nominal consumers. An
    unused declaration's exact negative source proof is the destination input.
    The result owns portable records; native scratch and borrowed inputs do not
    escape the operation. Unknown reads remain unknown reads, not empty memory.
    """
    from . import definition_policy_records as policy,definition_region_storage as regions
    if owner is None or len(roots)!=1:return None
    start,root=next(iter(roots.items()));result=results[0]
    old_names={r['struct_name'] for r in before_roles[start]}
    new_names={r['struct_name'] for r in after_roles[start]}
    mixed={}
    for name in old_names:
        if PREFIX+name not in owner.record['members']:continue
        prior=owner.member(current,PREFIX+name)
        if 'region_type_frontier' in prior:mixed[name]=prior
    if not mixed:return None
    if (root.get('known_inbound')!=0 or root.get('calls') or root.get('entry_import') or root.get('region_storage') or
            len(results)!=1 or len(result.binding_plans)!=2):
        raise ValueError('new nominal entry needs complete independent caller/source ownership')
    native=result.native
    effects=native['effect_contract']
    if any(effects[phase].get('unbounded') is not False or effects[phase].get('rows') or
           effects[phase].get('direct_writes') for phase in ('before','after')) or (
           native['storage'].get('complete') is not True or native['storage'].get('recorded_writes') or native['storage'].get('cells')):
        raise ValueError('nominal entry has escaping or shared-storage effects')
    expected={(0,u['source_offset']) for u in result.selected}
    if any(set(plan.instructions)!=expected or not plan.complete_names for plan in result.binding_plans):
        raise ValueError('new nominal entry source contribution is incomplete')
    # Native nominal uses and lookup misses are both part of this complete
    # replacement. A new address/alias dependency cannot inherit the old set.
    for phase in ('baseline','candidate'):
        if any(r['kind'] in (2,5,10,13,17) or r.get('has_source_root') or r.get('pointer_value_known')
               for r in native[phase+'_dependencies']):
            raise ValueError('nominal entry has unresolved external input consumers')
    label_inputs=LabelBoundaryInputs(current.manifest['groups'],[root])
    replacements={};adoptions={};coordinate=f'{start:08x}'
    def uses(name,phase):return result.binding_plans[phase].nominal_uses(name)
    for name,prior in mixed.items():
        frontier=prior['region_type_frontier']
        if frontier.get('state')!='complete' or coordinate not in frontier['regions'] or name in new_names:
            raise ValueError('nominal entry transfer needs complete replaceable source membership')
        remaining={k:v for k,v in frontier['regions'].items() if k!=coordinate}
        if not remaining or coordinate==frontier['writer']:
            raise ValueError('nominal entry transfer changes storage producer ownership')
        if uses(name,1):raise ValueError('withdrawn entry still uses its former nominal subject')
        replacements[PREFIX+name]={**prior,'region_type_frontier':{**frontier,'regions':remaining,
            'source_sites':[s for s in frontier['source_sites'] if not start<=s<root['end']]}}
    selectors=policy.region_selectors(start,root['end'],new_names,[])
    # The paired producer establishes readonly semantics; the existing binding
    # producer supplies label absence/namespace and exact keyed policy claims.
    entry=policy.bind_proof({**root,'input_roles':after_roles[start],
        'policy_selectors':selectors,'frontier_candidate':NATIVE_FRONTIER},current.manifest['groups'],label_inputs=label_inputs)
    if not complete_frontier(entry):raise ValueError('new nominal entry namespace coverage is unknown')
    replacements[ROUTINES+coordinate]=entry
    for name in new_names:
        prior=current.value(PREFIX+name)
        if (prior.get('schema')!='accepted-type-declarations-v1' or prior.get('owner')!=current.owner or
                prior.get('source_identity')!=declaration_source_identity(current) or
                prior.get('code_contribution')!={'state':'complete_empty','count':0}):
            raise ValueError('destination type needs complete prior consumer ownership')
        if policy.selected(current,'custom_structs','ref:'+name+':') or policy.selected(current,'function_summaries','type:'+name+':') or policy.selected(current,'entry_register_seeds','type:'+name+':'):
            raise ValueError('destination type has external or unowned consumers')
        for family in ('data_block_layouts','seeded_entities'):
            if any(current.manifest['groups']['policy/'+family]['chunks'].prefix_items('t:'+name.encode().hex()+'|')):
                raise ValueError('destination type has physical consumers')
        sites=sorted({r['consumer'] for r in native['candidate_dependencies'] if r['kind']==11 and name in (r.get('name'),r.get('result_name'))}|{u['source_offset'] for u in uses(name,1)})
        roles=[r for r in after_roles[start] if r['struct_name']==name]
        record={'schema':SCHEMA,'name':name,'closed':True,'eligible':True,'binding':root['binding'],
            'roots':[{'start':start,'end':root['end'],'inputs':roles}],
            'lookup_consumers':sites,'incoming_types':[],'incoming_type_dependencies':[],
            'type_consumers':{'schema':'accepted-type-consumers-v1','owner':current.owner,'state':'complete',
                'regions':[[start,root['end']]],'source_sites':sites,'outside_or_physical':False,
                'policy':{'entry_register_seeds':[r for r in seeds if r.get('struct_name')==name]},'declaration_uses':uses(name,1)},
            'policy_selectors':selectors,'frontier_candidate':NATIVE_FRONTIER}
        record=policy.bind_proof(record,current.manifest['groups'],label_inputs=label_inputs)
        if not complete_frontier(record):raise ValueError('destination nominal namespace is unknown')
        record['proof_generation']=owner.marker
        replacements[PREFIX+name]=record;adoptions[PREFIX+name]=prior
    selected=policy.region_selectors(start,root['end'],old_names|new_names,[])
    for name in new_names:
        selected['custom_structs']['prefixes'].append('ref:'+name+':')
        selected['entry_register_seeds']['prefixes'].append('type:'+name+':')
        selected['function_summaries']['prefixes'].append('type:'+name+':')
    reads=policy.bind_reads(current.manifest['groups'],selected)
    physical={family:{name:dict(current.manifest['groups']['policy/'+family]['chunks'].prefix_items('t:'+name.encode().hex()+'|')) for name in new_names}
              for family in ('data_block_layouts','seeded_entities')}
    from . import definition_physical_policy
    from amiga_reversing.disasm.restoration_owner_composition import _namespace
    declarations=[r for phase in ('baseline','candidate') for r in native[phase+'_globals']['declarations']]
    namespace=definition_physical_policy.namespace_claim(current,set(_namespace({'source_globals':{
        'labels':[],'runtime_aliases':[],'declarations':declarations}})))
    definition_physical_policy.check_namespace(current,namespace)
    return replacements,adoptions,reads,physical,namespace


def _declaration_save(current,directory,source,intents,*,pending,objects,comments,restored_types=None):
    """Unused nominal definitions: native declaration output, no code output.

    Empty source use is an admission proof, invalidated by any source change.
    It grants no permission to interpret a missing contextual reader as empty.
    """
    import json
    from . import definition_policy_records as records,definition_physical_policy as physical
    from .definition_mutation_batch import MutationBatch,proof_contribution
    from .source_definition_records import AcceptedDeclarationResult
    from . import definition_append_current as primary,definition_components as cc
    from amiga_reversing.disasm.effective_metadata import reduce_definition_type_intent
    from amiga_reversing.disasm.target_metadata import target_metadata_json_payload
    from amiga_reversing.disasm.restoration_owner_composition import _namespace
    if comments or len(intents)!=1:raise WiderAnalysisRequired('declaration-only transaction requires one typed intent')
    command,parameters=intents[0];adding=command.endswith('.add')
    if custom_type_references(parameters):raise WiderAnalysisRequired('referenced declaration requires complete dependency propagation')
    oldname=parameters.get('previous_name',parameters.get('name'))
    newname=parameters['name']
    before=[] if adding else [named_type(current,oldname)]
    if any(custom_type_references(r) for r in before):raise WiderAnalysisRequired('referenced declaration requires propagation')
    source_identity=declaration_source_identity(current)
    coverage=current.value('append_coverage')
    if coverage.get('state')!='complete' or coverage.get('binding')!={k:current.manifest['header'][k] for k in ('member','input','context','backend_sha256')}:
        raise WiderAnalysisRequired('declaration source coverage is unknown or unbound')
    prior=None if adding else current.value(PREFIX+oldname)
    if prior is not None and (prior.get('schema')!='accepted-type-declarations-v1' or prior.get('source_identity')!=source_identity or prior.get('owner')!=current.owner or prior.get('name')!=oldname or prior.get('code_contribution')!={'state':'complete_empty','count':0}):
        raise WiderAnalysisRequired('declaration has current or unknown source consumers')
    if (adding or newname!=oldname) and records.row(current,'custom_structs',newname) is not None:raise ValueError('type namespace collision')
    def negative(live,name):
        if records.selected(live,'custom_structs','ref:'+name+':') or records.selected(live,'entry_register_seeds','type:'+name+':') or records.selected(live,'function_summaries','type:'+name+':'):
            raise cc.DefinitionDependencyConflict(['type consumer '+name])
        for family in ('data_block_layouts','seeded_entities'):
            if any(live.manifest['groups']['policy/'+family]['chunks'].prefix_items('t:'+name.encode().hex()+'|')):raise cc.DefinitionDependencyConflict(['physical type consumer '+name])
    negative(current,oldname)
    policy=json.loads(dc.canonical(target_metadata_json_payload(TargetMetadata(target_type=current.value('policy/target_type'),entry_register_seeds=(),custom_structs=json.loads(dc.canonical(before))))))
    _,intent=reduce_definition_type_intent(directory,TargetMetadata.from_dict(policy),command,parameters,binary_source=source,intent_identity='current_definition:'+current.revision,accepted_owner=current.owner if getattr(current.store,'backend',None)=='append-first' else None)
    after_policy={**policy,**json.loads(dc.canonical(intent['changed_definition_fields']))};after=after_policy['custom_structs']
    if any(custom_type_references(r) for r in after):raise WiderAnalysisRequired('referenced declaration requires propagation')
    dll,_=_pin_decoder(current.manifest['header']['backend_sha256'])
    native=region_bundle(current.raw,[],policy,after_policy,[],[],[],[],dll,current.manifest['header']['context']['load_address'])
    result=AcceptedDeclarationResult({k:current.manifest['header'][k] for k in ('member','input','context','backend_sha256')},before,after,native)
    olddecl,newdecl=result.declarations
    namespace=physical.namespace_claim(current,set(_namespace({'source_globals':{'labels':[],'runtime_aliases':[],'declarations':list(olddecl)+list(newdecl)}})))
    def guard(base,live):
        if declaration_source_identity(live)!=source_identity or live.value('append_coverage')!=coverage:raise cc.DefinitionDependencyConflict(['declaration source use proof'])
        negative(live,oldname);physical.check_namespace(live,namespace)
        if prior is not None and live.value(PREFIX+oldname)!=prior:raise cc.DefinitionDependencyConflict(['declaration ownership'])
    guard.publication_inputs=('native-declaration-only-v1',source_identity,namespace)
    mutations=[records.prepare_replace(current,'custom_structs',after,before)]
    if prior is not None:mutations.append(proof_contribution(current,PREFIX+oldname,None))
    if after:
        proof={'schema':'accepted-type-declarations-v1','owner':current.owner,'name':newname,'source_identity':source_identity,'code_contribution':{'state':'complete_empty','count':0},'closed':False,'eligible':False}
        if prior is not None and oldname==newname:mutations.pop()
        mutations.append(proof_contribution(current,PREFIX+newname,proof))
    batch=MutationBatch.prepare(current,mutations,{'source_identity':source_identity,'namespace':namespace},reconcile=guard,native_results=[result],semantic={
        'declarations':{'before':olddecl,'after':newdecl},'proof_keys':[], 'authored':[],
        'policy_order_blocks':{'policy/custom_structs':[{'before':[r['name'] for r in before],'after':[r['name'] for r in after]}]},
        'declaration_order_blocks':[{'before':[primary.declaration_key(r) for r in olddecl],'after':[primary.declaration_key(r) for r in newdecl]}]})
    changed=cc.ScopedComponentUpdate.publish_records(current,batch,lambda *_: (_ for _ in ()).throw(ValueError('declaration output requires primary publisher')))
    pending.update(outcome='accepted',result_revision=changed.revision,scope='native_owned_declarations',reconciliation={'scope':'native_owned_declarations','ordinary_work':{'whole_owner_document_materialized':False,'native_allocation_instrumentation':native['native_allocator']['enabled'],'native_allocation_calls':native['native_allocator']['calls'],'native_allocation_requested_bytes':native['native_allocator']['requested_bytes'],'materialized_definition_rows':len(before)+len(after),'copied_definition_bytes':native['policy_serialized_bytes'],'decoded_instruction_visits':0},'accepted_region_work':[native]})
    return changed


def _save(current,directory,source,intents,*,pending,objects,comments,restored_types=None):
    import json,time
    from amiga_reversing.disasm.effective_metadata import reduce_definition_type_intent
    from amiga_reversing.disasm.restoration_current_semantics import TYPE_COMMANDS,_check_type_scope
    from amiga_reversing.disasm import restoration_definition_intents as definitions
    from amiga_reversing.disasm.target_metadata import TargetMetadata,target_metadata_json_payload
    from amiga_reversing.tools import definition_components as cc
    began=time.perf_counter();groups=current.manifest['groups'];work=_Work()
    objects.observe_rows=True
    from . import definition_policy_records as records
    if not all(records.present(groups.get('policy/'+family)) for family in ('custom_structs','entry_register_seeds')):
        raise WiderAnalysisRequired('selected policy inputs require explicit keyed admission')
    from . import definition_owned_program as primary
    from .definition_callable_imports import imports,policy as callable_policy
    if imports(callable_policy(current,kind='import')) or any(
            c=='target.function_summary.add' and p.get('callable_kind')=='import' for c,p in intents):
        raise WiderAnalysisRequired('canonical callable inputs use shared accepted-CFG reconciliation')
    if not intents:raise WiderAnalysisRequired('lexical-only batch needs its ordinary writer')
    if getattr(current.store,'backend',None)=='append-first' and len(intents)==1 and intents[0][0] in {'target.custom_struct.add','target.custom_struct.remove','target.custom_struct.rename'}:
        command,parameters=intents[0]
        name=parameters.get('previous_name',parameters.get('name'))
        if command.endswith(('.add','.remove')) or current.value(PREFIX+name).get('schema')=='accepted-type-declarations-v1':
            return _declaration_save(current,directory,source,intents,pending=pending,objects=objects,comments=comments,restored_types=restored_types)
    rename=(getattr(current.store,'backend',None)=='append-first' and len(intents)==1 and intents[0][0]=='target.custom_struct.rename')
    if rename and current.value(PREFIX+intents[0][1]['previous_name']).get('region_type_frontier'):
        from . import definition_region_storage
        return definition_region_storage.save(current,directory,source,intents,pending=pending,objects=objects,comments=comments)
    fields=rename or all(c in TYPE_COMMANDS and c not in {'target.custom_struct.add','target.custom_struct.remove','target.custom_struct.rename'} for c,_ in intents)
    nominal=all(c in {'target.code.register_seed.add','target.code.register_seed.remove'} for c,_ in intents)
    if nominal or all(c in {"target.function_summary.add","target.function_summary.remove"} for c,_ in intents):
        from . import definition_region_storage
        try:return definition_region_storage.save(current,directory,source,intents,pending=pending,objects=objects,comments=comments)
        except WiderAnalysisRequired as error:pending['region_preflight_refusal']=str(error)
        finally:objects.observe_rows=False
    if not fields and not nominal:raise WiderAnalysisRequired('wider semantic dependency family')
    dll,_=_pin_decoder(current.manifest['header']['backend_sha256'])
    allocator_before=native_allocation_snapshot(dll)
    contextual='source_routine_inputs' in groups
    if any(name in groups for name in ('source_record_views','source_expression_ownership')) or contextual and not fields:
        raise WiderAnalysisRequired('explicit source-input views need wider reconciliation')
    roots={};field_names=set();authored=[];seed_changes={};type_names=set()
    if fields:
        field_names={intents[0][1]['previous_name']} if rename else {p.get('struct_name') if c.startswith('target.custom_struct_field.') else p.get('name') for c,p in intents}
        if rename:
            new_name=intents[0][1]['name']
            if records.row(current,'custom_structs',new_name) is not None:raise ValueError('type namespace collision')
        for name in field_names:
            key=PREFIX+str(name)
            if key not in groups:raise WiderAnalysisRequired('no admitted scalar type owner')
            record=current._borrow_value(key)
            if rename:
                inventory=record.get('type_consumers',{})
                if inventory.get('owner')!=current.manifest['header']['member'] or inventory.get('state')!='complete' or inventory.get('outside_or_physical') or set(inventory.get('policy',{}))-{'entry_register_seeds'}:
                    raise WiderAnalysisRequired('complete type consumer ownership unavailable')
                if inventory.get('source_sites')!=record.get('lookup_consumers') or inventory.get('regions')!=[[r['start'],r['end']] for r in record['roots']]:raise WiderAnalysisRequired('type source contribution inventory differs')
                if inventory.get('policy',{}).get('entry_register_seeds',[])!=records.selected(current,'entry_register_seeds','type:'+name+':'):raise WiderAnalysisRequired('type entry consumer inventory changed')
                if records.selected(current,'function_summaries','type:'+name+':'):raise WiderAnalysisRequired('callable type consumer requires reader propagation')
            if not (record.get('eligible',record.get('closed')) or record.get('source_name_only')):
                raise WiderAnalysisRequired('type owner dependencies changed or are not closed')
            if record.get('incoming_type_dependencies')!=incoming_type_dependencies(groups,name,current=current):
                raise WiderAnalysisRequired('incoming type context changed')
            if primary.present(current) and 'source_globals/symbol_program' not in groups and not complete_frontier(record):
                raise WiderAnalysisRequired('owned source consumer coverage is unknown')
            starts=({r['start'] for r in record['roots']} if record.get('source_name_only') else type_entries(current,name))
            if not starts:raise WiderAnalysisRequired('type has no closed current consumers')
            roots.update(_type_boundaries(current,record,starts))
        type_names|=field_names
    else:
        seed_group=groups.get('policy/entry_register_seeds',{})
        if seed_group.get('scope_keys')!='register-seed':raise WiderAnalysisRequired('routine input cells need admission')
        for command,parameters in intents:
            if command.endswith('.add'):
                start=parameters.get('addr');type_names.add(parameters.get('struct_name'))
            else:
                if seed_group.get('policy_records'):
                    descriptor=seed_group['chunks'].get('id:'+str(parameters.get('register_seed_id')))
                    found=[] if descriptor is None else [descriptor]
                else:
                    found=[d for d in seed_group['chunks'].values() if d.get('assertion_id')==parameters.get('register_seed_id')]
                if len(found)!=1:raise WiderAnalysisRequired('register assertion identity unavailable')
                start=found[0]['start']
            if type(start) is not int:raise WiderAnalysisRequired('exact routine input entry required')
            roots[start]=boundary(current,start)
            if roots[start]['known_inbound'] and not roots[start].get('participant_set'):raise WiderAnalysisRequired('input change requires caller propagation')
    baseline_roles={start:(root['input_roles'] if root.get('entry_import') else nominal_inputs(seed_rows(current,start,root['end']),start)) for start,root in roots.items()}
    for roles in baseline_roles.values():type_names.update(row['struct_name'] for row in roles)
    for root in roots.values():
        if root.get('participant_set'):
            type_names.update(row['struct_name'] for a,b in source_spans(root) for row in seed_rows(current,a,b) if row.get('struct_name'))
    table=groups.get('policy/custom_structs',{})
    if table.get('scope_keys')!='name':raise WiderAnalysisRequired('named type cells need admission')
    old=[named_type(current,name) for name in sorted(type_names,key=lambda n:table['chunks'].get(n,{}).get('ordinal',-1))]
    policy=json.loads(dc.canonical(target_metadata_json_payload(TargetMetadata(target_type=current._borrow_value('policy/target_type'),entry_register_seeds=()))))
    policy['custom_structs']=work.copy(old)
    if nominal or rename:policy['entry_register_seeds']=work.copy([row for root in roots.values() for a,b in source_spans(root) for row in seed_rows(current,a,b)])
    for command,parameters in intents:
        if fields:
            _,intent=reduce_definition_type_intent(directory,TargetMetadata.from_dict(policy),command,parameters,binary_source=source,intent_identity='current_definition:'+current.revision,accepted_owner=current.owner if getattr(current.store,'backend',None)=='append-first' else None)
            policy.update(json.loads(dc.canonical(intent['changed_definition_fields'])))
        else:
            spans=[{'section_index':0,'offset':start,'size':routines._units(current,start,root['end'])[0]['source_size']} for start,root in roots.items()]
            delta,details=definitions.reduce(directory,policy,command,parameters,source=source,identity='current_definition:'+current.revision,spans=spans,size=len(current.raw))
            policy.update(json.loads(dc.canonical(delta)));authored.append(details)
    if restored_types is not None:
        # An inverse restores accepted provenance, rather than authoring a new
        # citation. The ordinary reducer must first prove the exact semantic
        # definition; only these two provenance fields may differ.
        semantic=lambda row:{k:v for k,v in row.items() if k not in {'source','citation'}}
        for index,row in enumerate(policy['custom_structs']):
            desired=restored_types.get(row['name'])
            if desired is None:continue
            if semantic(row)!=semantic(desired):raise WiderAnalysisRequired('inverse type reducer differs from accepted definition')
            policy['custom_structs'][index]=work.copy(desired)
    new=policy['custom_structs']
    if contextual or any(root.get('entry_import') for root in roots.values()):
        if not contextual:raise WiderAnalysisRequired('accepted entry import is absent')
        from amiga_reversing.disasm.restoration_current_semantics import _type_layout
        if any(_type_layout({'custom_structs':old},r['name'])!=_type_layout({'custom_structs':new},r['name']) for r in old):
            raise WiderAnalysisRequired('entry-import type meaning needs wider propagation')
        from .definition_policy_records import semantic_entry
        for root in roots.values():
            if not root.get('entry_import') or semantic_entry(current._borrow_value('source_routine_inputs'))!=root['entry_import']:
                raise WiderAnalysisRequired('accepted entry import changed or is absent')
    canonical='source_globals/symbol_program' in groups
    if canonical:
        from .source_symbol_program import selected_field_preflight
        selected_field_preflight(current,intents,old,new,frontier=all(complete_frontier(r) for r in roots.values()))
    if any(custom_type_references(row) for row in old+new):
        raise WiderAnalysisRequired('referenced type inputs need wider reconciliation')
    _check_type_scope({'custom_structs':old} if fields else {'custom_structs':[]},{'custom_structs':new},equivalent_identities=tuple(field_names|{new_name}) if rename else ())
    after_roles=baseline_roles if fields and not rename else {start:nominal_inputs(policy['entry_register_seeds'],start) for start in roots}
    working_set=shared_inputs=None
    if getattr(current.store,'backend',None)=='append-first' and primary.present(current) and not canonical:
        markers=[r.get('proof_generation') for r in roots.values()]
        if markers and markers[0] is not None and all(marker==markers[0] for marker in markers):
            from .definition_generation_proof import reader
            working_set=primary.AcceptedGenerationInputs(current,reader(current,markers[0]['name']))
        else:working_set=primary.AcceptedGenerationInputs.selected(current,[s for r in roots.values() for s in source_spans(r)])
        all_units=[u for r in roots.values() for u in source_units(current,r,working_set)]
        shared_inputs=primary.SelectedSourceInputs(current,all_units,old,dll,working_set=working_set)
    guard=_dependency_guard(current,list(roots.values()),type_names,field_names,comments,working_set=working_set)
    updates={};old_expr=[];new_expr=[]
    old_declarations=new_declarations=None;nodes=visits=decodes=materializations=0;region_work=[];region_results=[]
    def produce_regions():
        nonlocal old_declarations,new_declarations,nodes,visits,decodes,materializations
        for start,root in sorted(roots.items()):
            from . import definition_region_storage as regions
            units=(source_units(current,root,working_set) if working_set is not None else
                    regions.selected_units(current,start,root['end']) if canonical else routines._units(current,start,root['end']))
            try:
                before_policy=regions._policy({'policy':{'custom_structs':old}},start,root['end'],old,[])
                after_policy={**before_policy,'custom_structs':new}
                native_region={'start':start,'end':root['end'],'source_owner':current.manifest['header']['member'],'policy':before_policy,
                    'native_call_inputs':root.get('native_call_inputs',{})}
                if root.get('participant_set'):
                    before_policy['entry_register_seeds']=[row for a,b in source_spans(root) for row in seed_rows(current,a,b)]
                    after_policy['entry_register_seeds']=policy['entry_register_seeds']
                    native_region.update(start=units[0]['source_offset'],end=units[-1]['source_offset']+units[-1]['source_size'],
                        participant_set=root['participant_set'],policy=before_policy)
                evaluated=regions.evaluate(current.manifest['header'],current.raw,
                    native_region,units,
                    before_policy,after_policy,baseline_roles[start],after_roles[start],[],[],dll,
                    view=current if canonical else None,accepted_subject=current,source_inputs=shared_inputs)
                native=evaluated.native;region_results.append(evaluated)
                regions.require_closed_queries(native,[])
                region_work.append({k:v for k,v in native.items() if k not in
                    ('instructions','baseline_globals','candidate_globals','baseline_dependencies','candidate_dependencies','canonical_programs')})
                result={**native,'end':root['end'],'total_visits':native['visits'],'decoded_candidates':native['nodes']}
                if not canonical:result.update(baseline_type_globals=native['baseline_globals'],candidate_type_globals=native['candidate_globals'])
            except ValueError as error:
                if root.get('participant_set'):
                    raise ValueError('accepted participant output refused: '+str(error)) from error
                raise WiderAnalysisRequired('native routine boundary: '+str(error)) from error
            if result['end']!=root['end']:raise WiderAnalysisRequired('native routine extent differs')
            nodes+=result['nodes'];visits+=result['total_visits'];decodes+=result['decoded_candidates'];materializations+=result['definition_materializations']
            if not canonical:
                old_declarations=canonical_layout_declarations(current,result['baseline_type_globals']['declarations'],old)
                new_declarations=canonical_layout_declarations(current,result['candidate_type_globals']['declarations'],new)
                old_expr.extend(result['baseline_type_globals']['expressions']);new_expr.extend(result['candidate_type_globals']['expressions'])
                for before,after in zip(units,result['instructions'],strict=True):
                    from .source_identifier_records import adopt_instruction
                    updates[before['source_offset']]=adopt_instruction(work.copy(before),after)
    if shared_inputs is not None:
        from . import definition_region_storage as regions
        from .definition_call_boundaries import PreparedRegionCalls
        before_policies=[regions._policy({'policy':{'custom_structs':old}},start,root['end'],old,[]) for start,root in sorted(roots.items())]
        after_policies=[{**p,'custom_structs':new} for p in before_policies]
        prepared_calls={}
        for index,(start,root) in enumerate(sorted(roots.items())):
            if root.get('participant_set'):
                before_policies[index]['entry_register_seeds']=[r for a,b in source_spans(root) for r in seed_rows(current,a,b)]
                after_policies[index]['entry_register_seeds']=policy['entry_register_seeds']
            prepared=PreparedRegionCalls(current,source_units(current,root,working_set),before_policies[index])
            units=source_units(current,root,working_set)
            prepared_calls[units[0]['source_offset'],units[-1]['source_offset']+units[-1]['source_size']]=prepared
            before_policies[index]=prepared.policy
            after_policies[index]={**after_policies[index],'function_summaries':prepared.policy['function_summaries']}
        with_region_generation(before_policies,after_policies,dll,current.raw,current.manifest['header']['context']['load_address'],produce_regions,prepared_calls=prepared_calls)
    else:produce_regions()
    if canonical:
        from .source_symbol_program import save_selected_field
        changed=save_selected_field(current,old,new,region_results,
            guard,objects,pending,comments,nodes,visits,decodes,materializations,began)
        pending['reconciliation']['accepted_region_work']=region_work
        return changed
    strict={name:groups[name] for name in guard.strict_names}
    if all(complete_frontier(r) for r in roots.values()):
        from . import definition_physical_policy as physical
        from amiga_reversing.disasm.restoration_owner_composition import _namespace
        names=set()
        for declarations in (old_declarations,new_declarations):
            names.update(_namespace({'source_globals':{'labels':[],
                'declarations':declarations or [],'runtime_aliases':[]}}))
        namespace=physical.namespace_claim(current,names)
        physical.check_namespace(current,namespace)
        previous_guard=guard
        def checked_namespace(base,live):
            previous_guard(base,live)
            try:physical.check_namespace(live,namespace)
            except ValueError as error:raise cc.DefinitionDependencyConflict(['nominal namespace']) from error
        checked_namespace.publication_inputs=('nominal-frontier-v1',previous_guard.publication_inputs,namespace)
        guard=checked_namespace

    def prepare_comments():
        before=current._borrow_value('policy/entry_comments')
        rows=work.copy(before);source_claims={}
        for offset,text in comments:
            # Reconsume the exact authoring boundary inside this transaction.
            cells=[d for _,d in _source_cells(current,offset,offset+1) if d['start']<=offset<d['end']]
            if len(cells)!=1 or not (primary.at(current,offset)[2][1]==offset if primary.present(current) else any(r['source_offset']==offset for _,r in current._chunk('source_selections',cells[0]))):
                raise ValueError('comment source boundary changed')
            source_claims[f'00000000:{offset:08x}']=cells[0]
            from .definition_comment_edit import set_comment
            set_comment(rows,offset,text)
        return {'path':'policy/entry_comments','keys':tuple(source_claims),'before':before,'after':rows,'source_claims':source_claims}

    declaration_order_blocks=[]
    if hasattr(current,'logical_claim'):
        from .definition_append_current import declaration_key
        for owner in {r.get('nominal_type_name') for r in old_declarations if r.get('nominal_type_name')}:
            after_owner=new_name if rename and owner in field_names else owner
            declaration_order_blocks.append({'before':[declaration_key(r) for r in old_declarations if r.get('nominal_type_name')==owner], 'after':[declaration_key(r) for r in new_declarations if r.get('nominal_type_name')==after_owner]})
    ordered_rekeys={}
    if rename:
        from .definition_append_current import declaration_key
        by_field={r.get('nominal_field_plus_one',0):r for r in new_declarations if r.get('nominal_type_name')==new_name}
        ordered_rekeys={'policy/custom_structs':{next(iter(field_names)):new_name},'source_globals/declarations':{declaration_key(r):declaration_key(by_field[r.get('nominal_field_plus_one',0)]) for r in old_declarations if r.get('nominal_type_name') in field_names}}
    batch=None
    if (fields or nominal and getattr(current.store,'backend',None)=='append-first') and primary.present(current):
        from .definition_mutation_batch import MutationBatch
        policy_delta=(records.prepare_replace(current,'custom_structs',
            [r for r in new if r['name'] in (field_names|{new_name} if rename else field_names)],[r for r in old if r['name'] in field_names])
            if fields else records.prepare_replace(current,'entry_register_seeds',policy['entry_register_seeds'],
                [r for root in roots.values() for a,b in source_spans(root) for r in seed_rows(current,a,b)]))
        source_delta,_=primary.prepare_replace(current,updates,old_expr,new_expr,working_set=working_set)
        mutations=[policy_delta,source_delta]
        nominal_proofs=[]
        from .definition_generation_proof import reader as generation_reader
        markers=[r.get('proof_generation') for r in roots.values()]
        proof_owner=(generation_reader(current,markers[0]['name']) if markers and markers[0] is not None and all(m==markers[0] for m in markers) else None)
        generation_replacements={};generation_adoptions={}
        def input_proof(path):
            return proof_owner.member(current,path) if proof_owner is not None and path in proof_owner.record['members'] else current.value(path) if path in groups else None
        def contribute(path,after):
            from .definition_mutation_batch import proof_contribution
            if proof_owner is not None and (path in proof_owner.record['members'] or isinstance(after,dict) and after.get('proof_generation')==proof_owner.marker):
                generation_replacements[path]=after
            else:mutations.append(proof_contribution(current,path,after))
        if proof_owner is not None and fields and not rename:
            # The same complete paired producer just re-established these
            # regions. Bind its changed inputs once in the generation, rather
            # than leave stale pointers or manufacture scalar certificates.
            for path in [PREFIX+name for name in type_names]+[ROUTINES+f'{start:08x}' for start in roots]:
                if path in proof_owner.record['members']:contribute(path,input_proof(path))
        if nominal:
            if any(not getattr(result,'binding_plans',()) for result in region_results):
                raise WiderAnalysisRequired('nominal binding consumer coverage is unknown')
            # The existing native readonly producer replaces this region's
            # contribution. Retain only independently certified old regions;
            # an unused declaration permission is NOT evidence of a newly
            # complete consumer universe for the destination type.
            transition=_nominal_entry_contributions(current,proof_owner,roots,region_results,baseline_roles,after_roles,policy['entry_register_seeds'])
            if transition is not None:
                transitioned,generation_adoptions,transition_reads,transition_physical,transition_namespace=transition
                for path,after in transitioned.items():contribute(path,after)
            consumed={};input_guard=guard
            for name in sorted(type_names):
                path=PREFIX+name
                consumed[path]=current.logical_claim(path,'$') if hasattr(current,'logical_claim') else groups[path]
                if transition is not None and path in transitioned:continue
                prior=input_proof(path)
                if prior is None:continue # authenticated absent permission remains unknown
                if not complete_frontier(prior) or not current_dependencies(prior,current):
                    contribute(path,None);continue
                retained=[]
                for root in prior['roots']:
                    roles=after_roles.get(root['start'],root['inputs'])
                    if any(r.get('struct_name')==name for r in roles):retained.append({**root,'inputs':roles})
                # Keeping an independently supported old region is sound;
                # certifying a new region/type relationship requires its
                # complete ownership contribution, not a copied template.
                old_starts={r['start'] for r in prior['roots']}
                if any(start not in old_starts and any(r.get('struct_name')==name for r in roles) for start,roles in after_roles.items()):
                    contribute(path,None);continue
                within=lambda offset:any(start<=offset<root['end'] for start,root in roots.items())
                sites=sorted({s for s in prior['lookup_consumers'] if not within(s)}|{
                    r['consumer'] for result in region_results for r in result.native['candidate_dependencies']
                    if r['kind']==11 and name in (r.get('name'),r.get('result_name'))})
                inventory=prior['type_consumers']
                old_seeds=inventory.get('policy',{}).get('entry_register_seeds',[])
                seeds=[r for r in old_seeds if not within(r['entry_offset'])]+[r for r in policy['entry_register_seeds'] if r.get('struct_name')==name]
                successor={**prior,'roots':retained,'lookup_consumers':sites,
                    'type_consumers':{**inventory,'regions':[[r['start'],r['end']] for r in retained],
                        'source_sites':sites,'policy':{'entry_register_seeds':seeds},
                        'declaration_uses':[u for u in inventory['declaration_uses'] if not within(u['source_offset'])]+[
                            use for result in region_results for use in result.binding_plans[-1].nominal_uses(name)]}}
                selectors=records.region_selectors(0,0,[name],[])
                for root in retained:
                    selected=records.region_selectors(root['start'],root['end'],{r['struct_name'] for r in root['inputs']},[])
                    for family,kinds in selected.items():
                        for kind,values in kinds.items():selectors[family][kind]=sorted(set(selectors[family][kind])|set(values))
                successor['policy_selectors']=selectors
                contribute(path,successor);nominal_proofs.append(path)
            for start,root in roots.items():
                if transition is not None:continue
                successor={**root,'input_roles':after_roles[start],
                    'policy_selectors':entry_selectors(root,type_names if root.get('participant_set') else {r['struct_name'] for r in after_roles[start]})}
                path=ROUTINES+f'{start:08x}';contribute(path,successor);nominal_proofs.append(path)
            def guard(base,live):
                input_guard(base,live)
                if transition is not None:
                    # The adopted complete-empty declaration is a negative
                    # source proof at one exact primary identity. Do not bless
                    # it across a source move merely because its row survived.
                    source_identity=declaration_source_identity(live)
                    if any(prior['source_identity']!=source_identity for prior in generation_adoptions.values()):
                        raise cc.DefinitionDependencyConflict(['new nominal entry prior source coverage'])
                    try:records.check_reads(live,transition_reads)
                    except ValueError as error:raise cc.DefinitionDependencyConflict(['new nominal entry inputs/absence']) from error
                    from . import definition_physical_policy
                    try:definition_physical_policy.check_namespace(live,transition_namespace)
                    except ValueError as error:raise cc.DefinitionDependencyConflict(['new nominal entry namespace']) from error
                    for family,names in transition_physical.items():
                        for name,wanted in names.items():
                            if dict(live.manifest['groups']['policy/'+family]['chunks'].prefix_items('t:'+name.encode().hex()+'|'))!=wanted:
                                raise cc.DefinitionDependencyConflict(['new nominal entry physical consumers'])
                for path,wanted in consumed.items():
                    actual=live.logical_claim(path,'$') if hasattr(live,'logical_claim') else live.manifest['groups'][path]
                    if actual!=wanted:raise cc.DefinitionDependencyConflict(['nominal contribution '+path])
            guard.publication_inputs=('nominal-contribution-replacement-v1',input_guard.publication_inputs,consumed,None if transition is None else (transition_reads,transition_physical,transition_namespace))
            guard.strict_names=tuple(strict)
        if rename:
            mutations.append(records.prepare_replace(current,'entry_register_seeds',policy['entry_register_seeds'],[r for root in roots.values() for a,b in source_spans(root) for r in seed_rows(current,a,b)]))
            for name in field_names:
                prior=input_proof(PREFIX+name)
                successor={**prior,'name':new_name,'lookup_consumers':sorted({r['consumer'] for result in region_results for r in result.native['candidate_dependencies'] if r['kind']==11 and new_name in (r.get('name'),r.get('result_name'))})}
                successor['roots']=[{**r,'inputs':after_roles[r['start']]} for r in prior['roots']]
                inventory=prior['type_consumers']
                successor['type_consumers']={**inventory,'policy':{'entry_register_seeds':[r for r in policy['entry_register_seeds'] if r.get('struct_name')==new_name]},'source_sites':successor['lookup_consumers']}
                selectors=records.region_selectors(0,0,[],[])
                for start,root in roots.items():
                    selected=records.region_selectors(start,root['end'],{r['struct_name'] for r in after_roles[start]},[])
                    for family,kinds in selected.items():
                        for kind,values in kinds.items():selectors[family][kind]=sorted(set(selectors[family][kind])|set(values))
                successor['policy_selectors']=selectors
                contribute(PREFIX+name,None);contribute(PREFIX+new_name,successor)
            for start,root in roots.items():
                successor={**root,'input_roles':after_roles[start],'policy_selectors':records.region_selectors(start,root['end'],{r['struct_name'] for r in after_roles[start]},[])}
                contribute(ROUTINES+f'{start:08x}',successor)
        if hasattr(current,'logical_claim'):
            contributions=[(a,b,r.native['baseline_dependencies'],r.native['candidate_dependencies']) for (start,root),r in zip(sorted(roots.items()),region_results) for a,b in source_spans(root)]
            try:observations,_=primary.prepare_observations(current,contributions,
                regions.MODEL|{18} if any(r.get('participant_set') for r in roots.values()) else regions.MODEL,working_set=working_set)
            except primary.ObservationBoundaryMismatch as error:
                if any(r.get('participant_set') for r in roots.values()):
                    raise ValueError('accepted participant input observations differ') from error
                raise WiderAnalysisRequired('selected type entry lacks accepted address/value-origin imports') from error
            if observations.records:mutations.append(observations)
        affected_proof=None
        if generation_replacements:
            from .definition_generation_proof import GenerationReplacement
            affected_proof=GenerationReplacement(current,proof_owner.marker,generation_replacements,groups=mutations,adoptions=generation_adoptions)
        batch=MutationBatch.prepare(current,mutations,{
            'positive_and_absence':getattr(guard,'publication_inputs',None),
            'strict_groups':strict,'namespace':namespace if all(complete_frontier(r) for r in roots.values()) else None},
            annotations=prepare_comments() if comments else None,
            semantic={'declaration_order_blocks':declaration_order_blocks,'ordered_rekeys':ordered_rekeys,'declarations':{'before':old_declarations,'after':new_declarations},
                'proof_keys':nominal_proofs if nominal else [PREFIX+name for name in ((type_names-field_names)|{new_name} if rename else type_names)]+[ROUTINES+f'{start:08x}' for start in roots],
                'authored':authored},reconcile=guard,native_results=region_results,affected_proof=affected_proof)

    def publication_profile(source_descriptor_bytes):
        allocator_after=native_allocation_snapshot(dll)
        return {'scope':'closed_scalar_type_owners' if fields else 'closed_routine_inputs','selected_source_descriptor_bytes':source_descriptor_bytes,
            'generation_handoff':None if working_set is None else {
                'accepted_records':dict(working_set.work),'native_input':dict(shared_inputs.work),
                'pipeline_input_builds':sum(r.get('pipeline_input_builds',0) for r in region_work),
                'policy_parse_passes':sum(r.get('generation_policy_parse_passes',0) for r in region_work),
                'named_recapture_pairs':sum('binding_capture_work' in r for r in region_work),
                'named_recapture_allocation_requests':sum(r.get('binding_capture_work',{}).get('calls',0) for r in region_work),
                'named_recapture_ffi_bytes':sum(r.get('binding_capture_work',{}).get('borrowed_ffi_bytes',0) for r in region_work)},
            'ordinary_work':{'whole_owner_document_materialized':False,'native_allocation_instrumentation':bool(allocator_after.enabled),'native_allocation_calls':allocator_after.calls-allocator_before.calls,'native_allocation_requested_bytes':allocator_after.requested_bytes-allocator_before.requested_bytes,'materialized_definition_rows':materializations+sum(row['rows'] for (name,_),row in objects.row_reads.items() if name.startswith('definitions/') or name==primary.GROUP),'copied_definition_bytes':work.copied,'decoded_instruction_visits':decodes,
            'dependency_nodes_visited':visits,'definition_materializations':materializations,'source_selections_replanned':len(updates),'distinct_semantic_owners_reopened':1},
            'accepted_region_work':region_work,'selected_nodes':nodes,'native_visits':visits,'seconds':time.perf_counter()-began}

    def materialize(batch,guard=guard):
        changes={}
        if fields:
            changes['policy/custom_structs']=(batch.group('policy/custom_structs').materialize(current) if batch is not None else
                records.replace(current,'custom_structs',[r for r in new if r['name'] in field_names],[r for r in old if r['name'] in field_names]))
            changes['source_globals/declarations']=_replace_layouts(current,old_declarations,new_declarations,work)
        else:
            changes['policy/entry_register_seeds']=records.replace(current,'entry_register_seeds',policy['entry_register_seeds'],
                [row for start,root in roots.items() for row in seed_rows(current,start,root['end'])])
        owned_source=primary.present(current)
        if owned_source:
            if batch is not None:changes[primary.GROUP]=batch.group(primary.GROUP).materialize(current)
            else:changes[primary.GROUP],_=primary.replace(current,updates,old_expr,new_expr)
        else:changes['source_globals/expressions']=_replace_expressions(current,old_expr,new_expr,work)
        selected=groups[primary.GROUP] if owned_source else groups['source_selections'];cell_changes={}
        cells={key:desc for root in roots.values() for key,desc in _source_cells(current,root['start'],root['end'])}
        source_descriptor_bytes=len(dc.canonical(cells))
        if not owned_source:
            for key,desc in cells.items():
                rows=current._chunk('source_selections',desc)
                if any(row['source_offset'] not in updates for _,row in rows):raise WiderAnalysisRequired('mixed source owner cell')
                rows=work.copy(rows)
                for row in rows:row[1]=updates[row[1]['source_offset']]
                cell_changes[key]={**desc,**cc._put(current.store.root,rows)}
            chunks=selected['chunks']
            changes['source_selections']={**selected,'chunks':chunks.changed(cell_changes) if hasattr(chunks,'changed') else {**chunks,**cell_changes}}
        if nominal:changes.update(_diagnostic_withdrawal(current,list(roots.values()),work))
        if comments:
            note=batch.annotations if batch is not None else prepare_comments()
            changes['policy/entry_comments']=cc._group(current.store.root,['policy','entry_comments'],note['after'])
        if fields and any(records.meaning(a)!=records.meaning(b) for a,b in zip(old,new,strict=True)):
            proposed=groups.proposed(changes)
            proof_keys=[PREFIX+name for name in type_names]
            proof_keys.extend(ROUTINES+f'{start:08x}' for start in roots)
            for key in proof_keys:
                record=current._borrow_value(key)
                if not complete_frontier(record):continue
                # No custom reference/control/entry transition is admitted above;
                # the same native region producer proved both states closed. This
                # is new analyzed evidence, not refreshing an old failed digest.
                updated=records.bind_proof(record,proposed)
                updated={**updated,'dependencies':dependencies(proposed,record=updated)}
                changes[key]=cc._group(current.store.root,groups[key]['path'],updated)
        profile=publication_profile(source_descriptor_bytes)
        pending.update(reconciliation=profile,scope=profile['scope'])

        # Header/control policy identities remain strict. Source cells and entry
        # roles are admitted by the exact dependency guard and merge above.
        changed=cc.ScopedComponentUpdate(current,changes,strict,objects=objects,inventory_ignored={'policy/entry_comments','review_notes'},reconcile=guard,_source_results=region_results).commit()
        profile['seconds']=time.perf_counter()-began
        pending.update(outcome='accepted',result_revision=changed.revision,reconciled_components=changed.commit_profile['reconciled_components'],seconds=profile['seconds'])
        changed.intent_details=authored
        return changed

    if batch is not None:
        changed=cc.ScopedComponentUpdate.publish_records(current,batch,materialize)
        if getattr(current.store,'backend',None)=='append-first':
            descriptor_bytes=len(dc.canonical(batch.group(primary.GROUP).expected))
            profile=publication_profile(descriptor_bytes)
            pending.update(reconciliation=profile,scope=profile['scope'],outcome='accepted',result_revision=changed.revision,
                reconciled_components=changed.commit_profile['reconciled_components'],seconds=profile['seconds'])
        return changed
    if getattr(current.store,'backend',None)=='append-first':
        raise WiderAnalysisRequired('selected producer requires a complete logical output batch')
    return materialize(None)


# A synchronous callback owns the C policies/scratch; no handle survives save.
from contextvars import ContextVar
_REGION_GENERATION=ContextVar('accepted_region_generation',default=None)

class _NativeRegionGeneration:
    def __init__(self,handle,common,dll,serialized,prepared_calls):
        self.handle,self.common,self.dll,self.serialized=handle,common,dll,serialized
        self.used=0;self.active=True;self.prepared_calls=prepared_calls
    def invoke(self,policies,args):
        from . import definition_checkpoint as dc
        if not self.active:raise ValueError('affected generation native lifetime ended')
        selections=[]
        for policy,common in zip(policies,self.common,strict=True):
            if {k:v for k,v in policy.items() if k not in ('entry_register_seeds','function_summaries')}!={k:v for k,v in common.items() if k not in ('entry_register_seeds','function_summaries')}:
                raise WiderAnalysisRequired('affected generation common policy changed')
            for family in ('entry_register_seeds','function_summaries'):
                ids={dc.canonical(r):i for i,r in enumerate(common[family])}
                try:rows=(C.c_uint16*len(policy[family]))(*(ids[dc.canonical(r)] for r in policy[family]))
                except KeyError as error:raise WiderAnalysisRequired('affected generation input was not claimed') from error
                selections.extend((rows,len(rows)))
        f=self.dll.platform_file_region_generation_bundle_v2
        f.argtypes=[C.c_void_p,*([C.POINTER(C.c_uint16),C.c_size_t]*4),*self.bundle_args]
        f.restype=C.c_int
        rc=f(self.handle,*selections,*args)
        self.used+=1
        return rc

def with_region_generation(before,after,dll,raw,load,run,*,prepared_calls):
    """Parse one operation-owned policy table and lend exact regional views.

    Only keyed entry/call collections may differ between participants. Shared
    definitions remain one parsed table; no solver receives a superset view.
    Outputs are copied into their owned Python result before scratch reuse.
    """
    import tempfile
    from pathlib import Path
    from . import definition_checkpoint as dc
    if _REGION_GENERATION.get() is not None:raise ValueError('nested region generation')
    common=[]
    for participants in (before,after):
        base={k:v for k,v in participants[0].items() if k not in ('entry_register_seeds','function_summaries')}
        if any({k:v for k,v in p.items() if k not in ('entry_register_seeds','function_summaries')}!=base for p in participants):
            raise WiderAnalysisRequired('affected generation definitions are not shared')
        common.append({**base,**{family:list({dc.canonical(r):r for p in participants for r in p[family]}.values())
            for family in ('entry_register_seeds','function_summaries')}})
    result=[];failures=[]
    callback_type=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_void_p)
    serialized=sum(len(dc.canonical(p)) for p in common)
    @callback_type
    def callback(handle,_user):
        generation=_NativeRegionGeneration(handle,common,dll,serialized,prepared_calls)
        token=_REGION_GENERATION.set(generation)
        try:result.append(run());return 0
        except BaseException as error:failures.append(error);return -1
        finally:generation.active=False;generation.handle=None;_REGION_GENERATION.reset(token)
    function=dll.platform_file_region_generation_v1
    function.argtypes=[C.c_void_p,C.c_uint32,C.c_uint32,C.c_char_p,C.c_char_p,callback_type,C.c_void_p,C.POINTER(C.c_void_p)]
    function.restype=C.c_int
    error=C.c_void_p()
    try:
        with tempfile.TemporaryDirectory(prefix='region-generation-') as folder:
            paths=[Path(folder)/f'{i}.json' for i in (0,1)]
            for path,policy in zip(paths,common,strict=True):path.write_bytes(dc.native_policy_bytes(policy))
            allocation_failure=getattr(dll,'m68k_allocation_failed',None)
            if allocation_failure is not None:
                dll.m68k_allocation_clear_failure();allocation_failure.restype=C.c_uint
            rc=function(C.c_char_p(raw),len(raw),load,*(str(path).encode() for path in paths),callback,None,C.byref(error))
        if failures:raise failures[0]
        if rc and allocation_failure is not None and allocation_failure():raise MemoryError('native generation allocation failure; discard operation')
        if rc:raise WiderAnalysisRequired(C.string_at(error.value).decode() if error.value else 'affected generation refused')
        return result[0]
    finally:
        if error.value:dll.platform_file_free_text(error)


def region_bundle(raw,units,before_policy,after_policy,before_roles,after_roles,before_imports,after_imports,dll,load,*,definitions=None,source_imports=None,call_targets=(),call_target_definitions=None,nominal_type_ids=(),accepted_calls=(),output_domains=0,participants=None):
    """Complete selected source cells via the existing native projector."""
    import ctypes as C,json,tempfile
    from pathlib import Path
    from . import source_definition_records as sr
    if not hasattr(dll,'platform_file_region_source_bundle_v5'):
        raise WiderAnalysisRequired('native region generation identity contract needs matching-engine re-admission')
    defs=definitions if definitions is not None else (sr.Instruction*len(units))(*(sr.instruction(u['instruction_definition']) for u in units))
    heads=call_target_definitions if call_target_definitions is not None else (sr.Instruction*len(call_targets))(*(sr.instruction(u['instruction_definition']) for u in call_targets))
    keep=[]
    imported=(routines.AcceptedCall*len(accepted_calls))(*(routines.AcceptedCall(
        section=0,entry=r['entry_offset'],function_summary_id=r['function_summary_id'].encode()) for r in accepted_calls))
    keep.append(imported)
    def entry(roles,imports,policy):
        registers=(routines.RegisterInput*len(roles))(*(routines.RegisterInput(address_register=int(r['register'][1]),struct_name=r['struct_name'].encode(),alias_of=-1) for r in roles))
        states={'absent':0,'known':1,'unknown':2,'conflicting':3}
        cells=(routines.TypeImport*len(imports))(*(routines.TypeImport(**{**r,'state':states[r['state']],'struct_name':r.get('struct_name','').encode()}) for r in imports))
        keep.extend((registers,cells))
        parts=[]
        for part in participants or []:
            rs=nominal_inputs(policy.get('entry_register_seeds',[]),part['start']) if part['independent_entry'] else []
            regs=(routines.RegisterInput*len(rs))(*(routines.RegisterInput(address_register=int(r['register'][1]),struct_name=r['struct_name'].encode(),alias_of=-1) for r in rs))
            keep.append(regs)
            parts.append(routines.Participant(start=part['start'],end=part['end'],identity=f"region:{part['start']:08x}".encode(),
                independent_entry=part['independent_entry'],registers=regs,register_count=len(rs)))
        ps=(routines.Participant*len(parts))(*parts);keep.append(ps)
        return routines.EntryInput(identity=b'accepted-region-entry',registers=registers,register_count=len(roles),
            memory_unknown=1,stack_unknown=1,platform_unknown=1,type_imports=cells,type_import_count=len(imports),
            call_targets=heads,call_target_count=len(heads),participants=ps,participant_count=len(ps))
    a,b=entry(before_roles,before_imports,before_policy),entry(after_roles,after_imports,after_policy);observed=[[],[]]
    def sink_for(stage):
        @dc.DependencySink
        def sink(_user,pointer):
            r=pointer.contents
            if r.kind in (9,10,11,12,13,15,17) or participants and r.kind==18:
                observed[stage].append({name:(getattr(r,name).decode() if getattr(r,name) else None)
                    if kind is C.c_char_p else int(getattr(r,name)) for name,kind in dc.Dependency._fields_})
            return 0
        return sink
    sa,sb=sink_for(0),sink_for(1);output,error=C.c_void_p(),C.c_void_p()
    nominal_ids=None if nominal_type_ids is None else (C.c_uint32*len(nominal_type_ids))(*nominal_type_ids)
    bundle_args=[C.c_void_p,C.c_uint32,C.POINTER(sr.Instruction),C.c_size_t,
        C.c_uint32,C.c_uint32,C.c_uint32,C.POINTER(routines.EntryInput),C.POINTER(routines.EntryInput),
        dc.DependencySink,C.c_void_p,dc.DependencySink,C.c_void_p,C.POINTER(sr.Globals),C.POINTER(C.c_uint32),C.c_size_t,C.POINTER(routines.AcceptedCall),C.c_size_t,C.c_uint32,C.POINTER(C.c_void_p),C.POINTER(C.c_void_p)]
    generation=_REGION_GENERATION.get()
    args=(C.c_char_p(raw),len(raw),defs,len(units),load,
        units[0]['source_offset'] if units else 0,units[-1]['source_offset']+units[-1]['source_size'] if units else 0,
        C.byref(a),C.byref(b),sa,None,sb,None,C.byref(source_imports) if source_imports is not None else None,
        nominal_ids,0 if nominal_ids is None else len(nominal_ids),imported,len(imported),output_domains,C.byref(output),C.byref(error))
    try:
        allocation_before=native_allocation_snapshot(dll)
        allocation_failure=getattr(dll,'m68k_allocation_failed',None)
        if allocation_failure is not None:
            dll.m68k_allocation_clear_failure()
            allocation_failure.restype=C.c_uint
        if generation is not None:
            generation.bundle_args=bundle_args
            policy_serialized_bytes=generation.serialized if not generation.used else 0
            rc=generation.invoke((before_policy,after_policy),args)
        else:
            function=dll.platform_file_region_source_bundle_v5
            function.argtypes=bundle_args[:4]+[C.c_char_p,C.c_char_p]+bundle_args[4:]
            function.restype=C.c_int
            with tempfile.TemporaryDirectory(prefix='region-bundle-') as folder:
                paths=[Path(folder)/f'{i}.json' for i in (0,1)]
                policy_serialized_bytes=0
                for path,policy in zip(paths,(before_policy,after_policy),strict=True):
                    payload=dc.native_policy_bytes(policy);policy_serialized_bytes+=len(payload);path.write_bytes(payload);del payload
                rc=function(*args[:4],*(str(path).encode() for path in paths),*args[4:])
        if rc:
            if allocation_failure is not None and allocation_failure():raise MemoryError('native region allocation failure; discard operation')
            raise WiderAnalysisRequired(C.string_at(error.value).decode() if error.value else 'region source projection refused')
        allocation_after=native_allocation_snapshot(dll)
        raw_result=C.string_at(output.value);result=json.loads(raw_result)
        source_import_ffi_bytes=(0 if source_imports is None else C.sizeof(sr.Globals)+source_imports.expression_count*C.sizeof(sr.Expression)+source_imports.declaration_count*C.sizeof(sr.Declaration)+source_imports.label_count*C.sizeof(sr.Label))
        result.update(policy_serialized_bytes=policy_serialized_bytes,serialized_output_bytes=len(raw_result),
            source_import_ffi_bytes=source_import_ffi_bytes,call_target_ffi_bytes=C.sizeof(heads),borrowed_ffi_bytes=source_import_ffi_bytes+C.sizeof(defs)+C.sizeof(heads)+sum(C.sizeof(v) for v in keep)+C.sizeof(a)+C.sizeof(b))
        for program,size in zip(result.get('canonical_programs',[]),result.get('capture_serialized_bytes',[]),strict=True):
            program['work'].update(serialized_output_bytes=size,borrowed_ffi_bytes=0,native_handoff=True)
        result['baseline_dependencies'],result['candidate_dependencies']=observed
        result['native_allocator']={'enabled':bool(allocation_after.enabled),'calls':allocation_after.calls-allocation_before.calls,'requested_bytes':allocation_after.requested_bytes-allocation_before.requested_bytes,'scope':'all explicit project C allocator requests in this native call; external libc/Python allocation and retained high-water are separate'}
        return result
    finally:
        if output.value:dll.platform_file_free_text(output)
        if error.value:dll.platform_file_free_text(error)


class NativeAllocationCounts(C.Structure):
    _fields_=[('enabled',C.c_size_t),('calls',C.c_size_t),('requested_bytes',C.c_size_t)]


def native_allocation_snapshot(dll):
    dll.m68k_allocation_counts.argtypes=[]
    dll.m68k_allocation_counts.restype=NativeAllocationCounts
    return dll.m68k_allocation_counts()
