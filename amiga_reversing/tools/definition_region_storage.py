"""Region source ownership on the existing current-definition components.

Native transfer/projection owns semantics. These records bind its imports,
contributions and output sites to one immutable canonical owner; no second
store, listing generator, replay or independent value resolver lives here.
"""

import copy
import ctypes as C
import json
from bisect import bisect_right
from collections import ChainMap

from . import definition_checkpoint as dc
from . import definition_components as cc
from . import definition_type_scopes as scopes
from .definition_revisions import _pin_decoder

SCHEMA = "accepted-region-source-storage-v3"
MODEL = frozenset((11, 12, 13, 17))


def region_definition(region):
    """Admission producer: keep coordinates and policy keys, not policy copies."""
    from .definition_policy_records import region_selectors
    return {k:v for k,v in region.items() if k not in ('policy','roles')} | {
        'policy_inputs':{'schema':'accepted-region-policy-v1',
            'selectors':region_selectors(region['start'],region['end'],
                [r['name'] for r in region['policy']['custom_structs']],region['calls'])}}


def require_region_input(current,definition,*,selected=False,values=None):
    """Validate imported positive/negative dependencies without making a DTO."""
    from . import definition_policy_records as policies
    inputs=definition.get('policy_inputs',{})
    if 'proof_generation' in inputs:
        from .definition_generation_proof import require
        try:require(current,inputs['proof_generation'])
        except ValueError as error:raise scopes.WiderAnalysisRequired(str(error)) from error
    if inputs.get('schema')!='accepted-region-policy-v1' or 'reads' not in inputs:
        raise scopes.WiderAnalysisRequired('region policy needs current-definition admission')
    selectors=inputs.get('selectors',{})
    if (set(selectors)!=policies.FAMILIES or any(
            set(inputs['reads'].get('families',{}).get(family,{}).get(k,{}))!=set(selectors[family].get(k,[]))
            for family in policies.FAMILIES for k in ('keys','prefixes'))):
        raise scopes.WiderAnalysisRequired('region policy lookup coverage differs')
    try:
        values=policies.checked_selection(current,inputs['reads']) if values is None else values
    except ValueError as error:raise scopes.WiderAnalysisRequired(str(error)) from error
    return (inputs,values) if selected else inputs


def region_input(current,definition,*,generation=None):
    """The shared register/call writer and outside-reader input provider."""
    inputs,selected=require_region_input(current,definition,selected=True,
        values=None if generation is None else generation.values(current,definition))
    # Defaults and validation come from the same native-policy DTO as admission.
    if 'native_type_order' in definition:
        order=definition['native_type_order'];by_name={t['name']:t for t in selected['custom_structs']}
        if len(order)!=len(set(order)) or set(order)!=set(by_name):raise scopes.WiderAnalysisRequired('native boundary type-order coverage differs')
        selected={**selected,'custom_structs':[by_name[n] for n in order]}
    policy=_policy({'policy':selected},definition['start'],definition['end'],
        selected['custom_structs'],definition['calls'])
    return {**definition,'policy':policy,'roles':scopes.nominal_inputs(selected['entry_register_seeds'],definition['start'])}


class AffectedRegionGeneration:
    """Operation-owned exact inputs; no superset is passed to any solver."""
    def __init__(self,current,definitions):
        from . import definition_policy_records as policies
        from . import definition_resources as resources
        self.current=current;self.frame=resources.current()
        # Portable coordinates identify a region; exact owned records distinguish
        # its imported views. Never serialize the whole proof to address it.
        self.definitions=[];self.by_region={}
        for definition in definitions:
            identity=(definition['source_owner'],definition['start'],definition['end'])
            slots=self.by_region.setdefault(identity,[])
            if not any(self.definitions[i]==definition for i in slots):
                slots.append(len(self.definitions));self.definitions.append(resources.freeze(definition))
        # Validate coverage before combining, without deriving it per region.
        claims=[]
        for definition in self.definitions:
            inputs=definition.get('policy_inputs',{})
            selectors=inputs.get('selectors',{})
            if (inputs.get('schema')!='accepted-region-policy-v1' or
                set(selectors)!=policies.FAMILIES or 'reads' not in inputs or any(
                    set(inputs['reads'].get('families',{}).get(f,{}).get(k,{}))!=set(selectors[f].get(k,[]))
                    for f in policies.FAMILIES for k in ('keys','prefixes'))):
                raise scopes.WiderAnalysisRequired('region policy lookup coverage differs')
            claims.append(inputs['reads'])
        markers=[d['policy_inputs']['proof_generation'] for d in self.definitions if 'proof_generation' in d.get('policy_inputs',{})]
        self.policy_inputs=None
        if markers:
            if any(marker!=markers[0] for marker in markers) or len(markers)!=len(self.definitions):
                raise scopes.WiderAnalysisRequired('affected working generation ownership differs')
            from .definition_generation_proof import reader
            owner=reader(current,markers[0]['name']);owner.require(current,markers[0])
            self.policy_inputs=owner.policy_inputs
        try:values=policies.checked_selections(current,claims,inputs=self.policy_inputs)
        except ValueError as error:raise scopes.WiderAnalysisRequired(str(error)) from error
        self.selected=values
        self.spans={(d['start'],d['end']) for d in self.definitions}
        if any(d['source_owner']!=current.manifest['header']['member'] for d in self.definitions):
            raise scopes.WiderAnalysisRequired('affected generation source owner differs')
        self.source_units={};self.working_set=None
        if markers:
            from .definition_generation_proof import reader
            from .definition_owned_program import AcceptedGenerationInputs
            marker=markers[0]
            self.working_set=AcceptedGenerationInputs(current,reader(current,marker['name']))
    def values(self,current,definition):
        from . import definition_resources as resources
        if current is not self.current or resources.current() is not self.frame:
            raise scopes.WiderAnalysisRequired('affected policy snapshot or lifetime differs')
        index=self.slot(definition)
        if index is None:raise scopes.WiderAnalysisRequired('unowned affected region policy')
        return self.selected[index]
    def slot(self,definition):
        identity=(definition['source_owner'],definition['start'],definition['end'])
        return next((i for i in self.by_region.get(identity,()) if self.definitions[i]==definition),None)
    def owns(self,definition):return self.slot(definition) is not None

    def units(self,start,end):
        from . import definition_resources as resources
        if resources.current() is not self.frame or (start,end) not in self.spans:
            raise scopes.WiderAnalysisRequired('unowned affected generation source extent')
        if (start,end) not in self.source_units:
            self.source_units[start,end]=resources.freeze(selected_units(self.current,start,end) if self.working_set is None else self.working_set.units(self.current,start,end))
        return self.source_units[start,end]


def bind_region(definition,groups):
    from .definition_policy_records import bind_reads
    inputs=definition['policy_inputs']
    return {**definition,'policy_inputs':{**inputs,'reads':bind_reads(groups,inputs['selectors'])}}


def retained_type_outputs(current,definition):
    from . import definition_owned_program as owned
    return {group:{key:(descriptor['sha256'] if (descriptor:=current.manifest['groups'][group]['chunks'].get(key)) is not None else None)
            for key in definition['retained_sites']} for group in (owned.GROUP,owned.PROOFS)}


def check_retained_type_outputs(current,definition):
    if 'retained_outputs' not in definition or retained_type_outputs(current,definition)!=definition['retained_outputs']:
        raise scopes.WiderAnalysisRequired('native negative type-use contribution changed or is absent')


def _require_context_runtime(document):
    context=document['context'];policy=document['policy'];mappings=policy.get('execution_views',[])
    canonical=(0,document['input']['size'],context['load_address'])
    if (context['platform']!='amiga-raw' or context.get('code_start_offset',0)!=0 or len(mappings)>1
            or any((r['source_start'],r['source_end'],r['base_addr'])!=canonical
                or r.get('runtime_view_provenance') not in (None,'configured') for r in mappings)
            or any(policy.get(k) for k in ('runtime_observation_views','runtime_data_ranges','memory_regions'))):
        raise scopes.WiderAnalysisRequired('accepted context runtime/alias imports are not closed')


def _context_control(document,view):
    """Logical control closure; admission binds its immutable root read set.

    Include incoming edges as well as owned sites and negative label geometry.
    Ordinary saves retain this basis only while those authenticated roots and
    keyed positive/negative entry lookups stay unchanged.
    """
    spans=((view['request']['start'],view['producer_end']),(view['start'],view['end']))
    inside=lambda x:type(x) is int and any(a<=x<b for a,b in spans)
    controls={k:sorted((r for r in rows if inside(r.get('offset')) or
        r.get('target_section_index')==0 and inside(r.get('target_offset'))),key=dc.canonical)
        for k,rows in document['definitions'].items() if isinstance(rows,list)}
    labels=sorted(({'section':r.get('source_section_index',0),'offset':r.get('source_offset',0),
        'runtime':r.get('runtime_address') if r.get('has_runtime_address') else None}
        for r in document['source_globals']['labels'] if inside(r.get('source_offset',0))),key=dc.canonical)
    return dc.sha(dc.canonical({'controls':controls,'labels':labels}))


def _context_subject(document,boundary,*,semantic=False,control_basis=None):
    """Bind existing accepted contributions, including negative label geometry.

    Occurrence multiplicity matters; discovery/list order and display spelling
    do not. V3 uses the admitted control basis and selected callable inputs;
    legacy interchange retains the conservative owner-wide proof for migration.
    """
    controls=None if control_basis is not None else {k:sorted(v,key=dc.canonical) if isinstance(v,list) else v
        for k,v in document['definitions'].items()}
    labels=None if control_basis is not None else sorted(({'section':r.get('source_section_index',0),'offset':r.get('source_offset',0),
        'runtime':r.get('runtime_address') if r.get('has_runtime_address') else None}
        for r in document['source_globals']['labels']),key=dc.canonical)
    subject=boundary.subject
    if semantic:
        # Nominal field spelling is owned once by the canonical symbol table.
        # Entry meaning retains type identity, field geometry and pointer origin.
        from .source_definition_records import AcceptedCallBoundary
        policy=copy.deepcopy(boundary.value['policy'])
        for row in policy['custom_structs']:
            for field in row.get('fields',[]):field.pop('name',None)
        if control_basis is not None:
            # V3 admits unique qualified callable lookups. Their authoring
            # ordinals can move on remove/add; ABI argument/result order is
            # still semantic and is deliberately left untouched.
            lookup_keys=[(r['callable_kind'],r.get('hunk') or 0,
                r.get('entry_offset') if r['callable_kind']=='direct' else
                r.get('call_site') if r['callable_kind']=='import' else r.get('table_offset'))
                for r in policy['function_summaries']]
            if len(set(lookup_keys))!=len(lookup_keys):
                raise scopes.WiderAnalysisRequired('ambiguous callable priority needs wider context admission')
            policy['function_summaries']=sorted(policy['function_summaries'],key=dc.canonical)
        value=boundary.value
        subject=AcceptedCallBoundary(value['binding'],value['producer'],value['consumer'],policy,value['roots'],value['entry_context']).subject
    return dc.sha(dc.canonical({'input':subject,'control_basis':control_basis} if control_basis is not None else
        {'input':subject,'controls':controls,'labels':labels}))


def _owned_context_output(program,inputs):
    """Same native canonical source slots in full and selected production.

    Declarations/labels are shared authenticated imports, not context outputs.
    Nominal IDs retain type/field identity; their global declaration ordinal
    and spelling are not an independently authored copy of that identity.
    """
    uses=[r for r in program['uses'] if r['kind'] in (1,4)]
    referenced={r['symbol'] for r in uses}
    values={i:{k:v for k,v in symbol.items() if k!='declaration_ordinal'}
        for i,symbol in enumerate(program['symbols']) if i in referenced}
    for row in values.values():
        if row['origin']==2:row['name']=''
    ordered=sorted(values,key=lambda i:dc.canonical(values[i]));ids={old:new for new,old in enumerate(ordered)}
    return dc.sha(dc.canonical({'inputs':inputs,'instructions':program['instructions'],
        'expressions':program['globals']['expressions'],'symbols':[values[i] for i in ordered],
        'uses':sorted(({**r,'symbol':ids[r['symbol']]} for r in uses),key=dc.canonical)}))



def _context_output(document,view,units,expressions):
    from . import definition_routine_inputs as routines,source_symbol_program as symbols
    if view['schema']==routines.LEGACY_REGION_SCHEMA:
        return dc.sha(dc.canonical({'inputs':view['inputs'],'instructions':[u['instruction_definition'] for u in units],'expressions':expressions}))
    dll,_=_pin_decoder(document['backend_sha256'])
    program=symbols._selected_native({**document['source_globals'],'expressions':expressions},units,dll,
        binding={k:document[k] for k in ('member','input','context','backend_sha256')})
    if view['schema']==routines.REGION_SCHEMA:return _owned_context_output(program,view['inputs'])
    # Canonical typed slots, not rendered names, define a context result.
    # Physical spelling and all reference identities/multiplicity remain bound.
    for symbol in program['symbols']:
        if symbol['origin']==2:symbol['name']=''
    # Native capture sorts by spelling. Proof meaning uses canonical identities
    # instead, including reference multiplicity when a rename changes that order.
    ordered=sorted(enumerate(program['symbols']),key=lambda item:dc.canonical(item[1]))
    ids={old:new for new,(old,_) in enumerate(ordered)}
    program['symbols']=[symbol for _,symbol in ordered]
    program['uses']=[{**use,'symbol':ids[use['symbol']]} for use in program['uses']]
    return dc.sha(dc.canonical({'inputs':view['inputs'],**{k:v for k,v in program.items() if k!='work'}}))

def context_definitions(document):
    """Adopt checked legacy intent, never its body copies or physical proof.

    The next complete source capture rederives these inputs and outputs. Other
    view families and observed memory remain unsupported, rather than silently
    acquiring a global pointee or an empty storage effect.
    """
    from . import definition_routine_inputs as routines
    views = document.get(routines.GROUP, [])
    if not views:return []
    routines.validate_call_contexts(document)
    if document.get('source_record_views'):
        raise scopes.WiderAnalysisRequired('record/context ownership is not closed')
    result=[]
    for view in views:
        if view['schema'] in (routines.REGION_SCHEMA,routines.PREVIOUS_REGION_SCHEMA,routines.LEGACY_REGION_SCHEMA):
            result.append({**copy.deepcopy(view),'schema':routines.REGION_SCHEMA});continue
        context=view.get('call_context',{})
        if view['schema']!=routines.CALL_SCHEMA or context.get('entry_cells'):
            raise scopes.WiderAnalysisRequired('source context requires a complete accepted region boundary')
        result.append({'schema':routines.REGION_SCHEMA,'start':view['start'],'end':view['end'],
            'request':copy.deepcopy(context['request']),
            'dependencies':binding(document)})
    spans=sorted((v['start'],v['end']) for v in result)
    if any(a[1]>b[0] for a,b in zip(spans,spans[1:])):
        raise scopes.WiderAnalysisRequired('overlapping accepted entry contexts')
    return result


def validate_context_output(document, view):
    """Fresh exported definitions bind the complete selected output, not history."""
    from . import definition_routine_inputs as routines, source_definition_records as sr
    from . import source_symbol_program as symbols
    if symbols.present(document):document=symbols.resolved(document)
    _require_context_runtime(document)
    views=document.get(routines.GROUP,[])
    if (document.get('source_record_views') or document.get('source_expression_ownership') or
            any(v.get('schema') not in (routines.REGION_SCHEMA,routines.PREVIOUS_REGION_SCHEMA,routines.LEGACY_REGION_SCHEMA) for v in views)):
        raise ValueError('accepted context has mixed source ownership')
    if view.get('dependencies')!=binding(document):
        raise ValueError('accepted context canonical owner/input differs')
    if (view.get('owned_region')!={'source_owner':document['member'],'start':view['start'],'end':view['end'],'complete':True}
            or view.get('contribution')!={'complete':True,'cells':[]}):
        raise ValueError('missing or unclosed accepted context contribution')
    request=view['request']
    if (set(request)!={'start','site'} or any(type(n) is not int for n in request.values())
            or not 0<=request['start']<request['site']<document['input']['size']):
        raise ValueError('invalid accepted context producer')
    if (any(v['start']<view['producer_end'] and request['start']<v['end'] for v in views) or
            sum(v['start']<view['end'] and view['start']<v['end'] for v in views)!=1):
        raise ValueError('accepted context needs additional region entry closure')
    units=_units(document,request['start'],view['producer_end'])
    if units[0]['source_offset']!=request['start'] or units[-1]['source_offset']!=request['site']:
        raise ValueError('omitted accepted context producer boundary')
    definition=view.get('entry_definition') if view['schema'] in (routines.REGION_SCHEMA,routines.PREVIOUS_REGION_SCHEMA) else None
    if definition is not None:
        from .definition_policy_records import dependency_selectors
        if definition['policy_inputs'].get('selectors') != dependency_selectors(document,view):
            raise ValueError('accepted entry lookup coverage differs')
    boundary=sr.AcceptedCallBoundary.document(document,units,(view['start'],view['end']),definition=definition)
    basis=None
    if view['schema']==routines.REGION_SCHEMA:
        basis=_context_control(document,view)
        if basis!=view.get('control_basis'):raise ValueError('stale accepted context control closure')
    if _context_subject(document,boundary,semantic=view['schema']!=routines.LEGACY_REGION_SCHEMA,control_basis=basis)!=view.get('subject_sha256'):
        raise ValueError('stale accepted context input')
    selected=_units(document,view['start'],view['end'])
    expressions=[r for r in document['source_globals']['expressions']
        if view['start']<=r.get('source_offset',0)<view['end'] and r.get('kind')==1]
    if view.get('output_sha256')!=_context_output(document,view,selected,expressions):
        raise ValueError('stale or omitted accepted context output')


def project_contexts(document, raw, *, report=None):
    """Complete region-owned source output in the ordinary capture pipeline.

    Only readonly register-context regions are closed here. Writes, aliases,
    unknown effects and context cycles refuse: they need the storage/SCC import
    contract, not a context-specific writer or a presumed empty contribution.
    """
    from . import definition_routine_inputs as routines, source_definition_records as sr
    views=document.get(routines.GROUP,[])
    if not views:return document
    if any(v.get('schema')!=routines.REGION_SCHEMA for v in views):
        raise scopes.WiderAnalysisRequired('legacy contexts require checked definition adoption')
    _require_context_runtime(document)
    dll,_=_pin_decoder(document['backend_sha256']);result=copy.deepcopy(document);outputs=[]
    for view in views:
        start,end=view['start'],view['end'];request=view['request']
        producer=[u for u in result['source_selections'] if request['start']<=u['source_offset']<=request['site']]
        if not producer or producer[0]['source_offset']!=request['start'] or producer[-1]['source_offset']!=request['site']:
            raise scopes.WiderAnalysisRequired('accepted call producer boundary moved')
        producer_end=producer[-1]['source_offset']+producer[-1]['source_size']
        if any(v['start']<producer_end and request['start']<v['end'] for v in views):
            raise scopes.WiderAnalysisRequired('context producer requires upstream entry closure')
        from .definition_policy_records import dependency_selectors
        entry_definition={'schema':'accepted-call-entry-input-v1',
            'identity':sr.AcceptedCallBoundary.entry_identity(binding(result),producer,(start,end)),
            'policy_inputs':{'schema':'accepted-region-policy-v1',
                'selectors':dependency_selectors(result,{**view,'producer_end':producer_end})}}
        boundary=sr.AcceptedCallBoundary.document(result,producer,(start,end),definition=entry_definition)
        observed=boundary.solve(raw,dll)
        baseline=scopes.nominal_inputs(result['policy'].get('entry_register_seeds',[]),start)
        declared={r['register']:r['struct_name'] for r in baseline};roles=[]
        for role in observed['inputs']:
            if role['register'] not in declared:continue
            if declared[role['register']]!=role['struct_name']:
                raise scopes.WiderAnalysisRequired('call input conflicts with accepted callee type')
            roles.append(role)
        units=_units(result,start,end)
        region={'start':start,'end':end,'source_owner':result['member'],'policy':result['policy']}
        bundle=evaluate(result,raw,region,units,result['policy'],result['policy'],baseline,roles,[],[],dll)
        out=bundle.native
        if not out['storage']['complete'] or out['storage']['cells']:
            raise scopes.WiderAnalysisRequired('context writes require joined outside-reader closure')
        require_closed_queries(out,[])
        baseline_expressions=[r for r in result['source_globals']['expressions']
            if r.get('kind')==1 and start<=r.get('source_offset',0)<end]
        if not _equal(baseline_expressions,out['baseline_globals']['expressions']):
            raise scopes.WiderAnalysisRequired('accepted context needs complete baseline source imports')
        rows={u['source_offset']:u for u in out['instructions']}
        from .source_identifier_records import adopt_instruction
        for unit in result['source_selections']:
            if unit['source_offset'] in rows:adopt_instruction(unit,rows[unit['source_offset']])
        globals_=result['source_globals'];new=out['candidate_globals']
        globals_['expressions']=[r for r in globals_['expressions']
            if not (r.get('kind')==1 and start<=r.get('source_offset',0)<end)]+new['expressions']
        globals_['expressions'].sort(key=lambda r:(r.get('source_offset',0),r.get('operand_index',0),r.get('kind',0)))
        # This region owns operands/expressions. The complete ordinary producer
        # already owns declarations for this exact policy, including absolute
        # aliases absent from a region. Never retract that shared namespace.
        if any(d not in globals_['declarations'] for d in new['declarations']):
            raise scopes.WiderAnalysisRequired('context declaration namespace differs')
        if 'source_dependencies' in result:
            kinds={9,10,11,12,13,15,17}
            result['source_dependencies']['rows']=[r for r in result['source_dependencies']['rows']
                if not (start<=r['consumer']<end and r['kind'] in kinds)]+out['candidate_dependencies']
        selected=_units(result,start,end)
        expressions=[r for r in globals_['expressions'] if r.get('kind')==1 and start<=r.get('source_offset',0)<end]
        basis=_context_control(result,{**view,'producer_end':producer_end})
        outputs.append({**view,'inputs':roles,'entry_definition':entry_definition,'producer_end':producer_end,'control_basis':basis,
            'subject_sha256':_context_subject(result,boundary,semantic=True,control_basis=basis),'output_sha256':_context_output(result,{**view,'inputs':roles},selected,expressions),
            'owned_region':{'source_owner':result['member'],'start':start,'end':end,'complete':True},
            'contribution':semantic_storage(out['storage'])})
        if report is not None:report.append({'region':[start,end],'call':observed['accepted_boundary_work'],
            'native_allocator':out['native_allocator'],'copied_input_rows':len(producer)+len(units),
            'serialized_output_bytes':out['serialized_output_bytes'],'policy_serialized_bytes':out['policy_serialized_bytes'],
            'borrowed_ffi_bytes':out['borrowed_ffi_bytes']})
    result[routines.GROUP]=outputs
    return result



def capture_entry_inputs(document,raw,records):
    """Admission of the existing complete readonly entry contribution.

    Canonical nominal uses share one declaration identity. Spelling-only edits
    cannot change pointer values, call effects or consumer membership; semantic
    changes still require the ordinary wider producer. No call policy family
    or whole body is stored in this boundary record.
    """
    from . import definition_routine_inputs as routines
    from . import definition_policy_records as policies
    routines.validate_call_contexts(document)
    boundaries={};dll,_=_pin_decoder(document['backend_sha256'])
    if document.get('source_record_views') or document.get('source_expression_ownership'):return records
    for view in document[routines.GROUP]:
        if view.get('schema')!=routines.REGION_SCHEMA:return records
        start,end=view['start'],view['end'];units=_units(document,start,end)
        types=document['policy'].get('custom_structs',[])
        roles=view['inputs'];names={r['struct_name'] for r in roles}
        selected=[r for r in types if r['name'] in names]
        if any(scopes.custom_type_references(t) for t in selected):continue
        policy=_policy(document,start,end,selected,[])
        try:
            output=evaluate(document,raw,{'start':start,'end':end,'source_owner':document['member']},
                units,policy,policy,roles,roles,[],[],dll).native
            require_closed_queries(output,[])
            if semantic_storage(output['storage'])!={'complete':True,'cells':[]}:raise ValueError('entry storage is not readonly '+str(output['storage']))
            if any(u['instruction_definition']!=v['instruction_definition'] for u,v in zip(units,output['instructions'],strict=True)):raise ValueError('entry selected baseline differs')
        except (ValueError,KeyError) as error:
            for name in names:records[name]['reason']=str(error)
            continue
        root={'schema':scopes.ROUTINE_SCHEMA,'start':start,'end':end,'closed':True,
            'binding':{k:document[k] for k in ('input','backend_sha256','context')},
            'input_roles':roles,'known_inbound':sum(r.get('target_section_index')==0 and r.get('target_offset')==start
                and not start<=r.get('offset',-1)<end for r in document['definitions']['facts']),
            'entry_import':policies.semantic_entry(document[routines.GROUP]),
            'dependency_semantics':scopes.CANONICAL_DEPENDENCIES}
        try:root['policy_selectors']=policies.dependency_selectors(document,view)
        except ValueError as error:
            for name in names:records[name]['reason']=str(error)
            continue
        boundaries[f'{start:08x}']=root
        for name in names:
            records[name].update(policy_selectors=root['policy_selectors'],source_name_only=True,roots=records[name]['roots']+[{'start':start,'end':end,'inputs':roles}],
                binding=root['binding'],dependency_semantics=scopes.CANONICAL_DEPENDENCIES,
                reason='complete readonly accepted entry; only canonical nominal spelling is certified')
    records['__routines__']=boundaries
    # The same region producer may retain an opaque *modeled* barrier when
    # every source/entry reader is owned. It is never joined as an empty cell
    # contribution. Admission, not a normal save scan, establishes membership.
    if len(document[routines.GROUP])==1:
        view=document[routines.GROUP][0]
        try:
            _capture_context_caller(document,raw,view,boundaries,dll)
        except (ValueError,KeyError,IndexError) as error:
            key=f"{view['request']['start']:08x}"
            start=view['request']['start']
            head=next(u for u in document['source_selections'] if u['source_offset']==start)
            boundaries.setdefault(key,{'schema':scopes.ROUTINE_SCHEMA,
                'binding':{k:document[k] for k in ('input','backend_sha256','context')},
                'start':start,'end':start+head['source_size'],'closed':False})['region_storage_refusal']=str(error)
    return records


def _entry_reader_identity(view):
    return {k:view[k] for k in ('schema','start','end','request','producer_end','control_basis')}


def _capture_context_caller(document,raw,view,boundaries,dll):
    from .source_definition_records import AcceptedRegionResult,RegionEffectContract
    from .definition_policy_records import select_values
    if view.get('schema')!=scopes.routines.REGION_SCHEMA:
        raise ValueError('entry reader needs region-bound context admission')
    reader_root=boundaries.get(f"{view['start']:08x}",{})
    if not reader_root.get('closed') or not reader_root.get('entry_import') or reader_root.get('input_roles')!=view['inputs']:
        raise ValueError('entry reader has no complete readonly source ownership')
    start=view['request']['start']
    # Candidate extent is bounded by an accepted entry, then certified by the
    # ordinary native control producer (including incoming/escaping edges).
    starts={v['entry_offset'] for v in document['policy']['entry_register_seeds']}
    starts.update(v['entry_offset'] for v in document['policy']['function_summaries'] if v['callable_kind']=='direct')
    starts.update(v['addr'] for v in document['policy']['seeded_code_entrypoints'])
    end=min((a for a in starts if a>start),default=len(raw))
    units=_units(document,start,end)
    root=scopes.control_boundary(document,raw,units,dll)
    boundaries[f'{start:08x}']=root
    if any(r['kind'] in (3,4,8) and r.get('target_section_index')==0
            and start<=r.get('target_offset',-1)<end and not start<=r.get('offset',-1)<end
            for r in document['definitions']['facts']):
        # An independently called/tail-entered producer needs a return/output
        # summary for its other continuation. This slice owns neither one.
        raise ValueError('outside caller/escape requires wider return-reader closure')
    if view['request']['site'] not in {r['consumer'] for r in root['calls']}:
        raise ValueError('entry reader call is outside caller closure')
    calls=sorted({r['target'] for r in root['calls']})
    if any(start<=target<end for target in calls):raise ValueError('recursive caller requires wider SCC closure')
    if any(r['target_section']!=0 for r in root['calls']):raise ValueError('foreign callable owner requires broader closure')
    for row in document['source_dependencies']['rows']:
        if row['kind']!=13:continue
        call=json.loads(row['semantic_inputs_json'])
        if not call.get('target_known') or call.get('invalid') or call.get('generated_platform'):
            raise ValueError('opaque indirect/escape call needs broader reader closure')
        if call['target'] in calls and not start<=row['consumer']<end:
            raise ValueError('call effect has an unowned outside caller')
    selected=select_values(document['policy'],view['entry_definition']['policy_inputs']['selectors'])
    policy=_policy({'policy':selected},start,end,selected['custom_structs'],calls)
    roles=scopes.nominal_inputs(policy['entry_register_seeds'],start)
    region={'start':start,'end':end,'source_owner':document['member'],'calls':calls,'policy':policy}
    heads=[]
    for target in calls:
        targets=[u for u in document['source_selections'] if u['source_offset']==target and u['kind']=='instruction']
        if len(targets)!=1:raise ValueError('call input has no accepted canonical code owner')
        heads.append(targets[0])
    native=scopes.region_bundle(raw,units,policy,policy,roles,roles,[],[],dll,document['context']['load_address'],call_targets=heads)
    effects=RegionEffectContract(native,region,policies=(policy,policy))
    if not effects.contract['reusable_opaque'] or native['storage']['cells']:
        raise ValueError('caller has changed/unbounded memory, escape or direct-write effects')
    require_closed_queries(native,[])
    if not _equal(_model(native['baseline_dependencies'],start,end),_model(document['source_dependencies']['rows'],start,end)):
        raise ValueError('caller converged source model differs')
    if any(a['instruction_definition']!=b['instruction_definition'] for a,b in zip(units,native['instructions'],strict=True)):
        raise ValueError('caller native source preimage differs')
    reader=_entry_reader_identity(view)
    recipe={'schema':SCHEMA,'binding':binding(document),'namespace':[r['name'] for r in selected['custom_structs']],
        'region':region_definition(region),'effects':effects.parts['before'],
        'contribution':semantic_storage(native['storage']),'producers':[f'{start:08x}'],'readers':{},'entry_readers':[reader],
        'call_target_sites':[(u['source_offset'],u['source_size']) for u in heads],
        'control_document':{'policy':control_policy(document,root),'definitions':{'facts':[r for r in document['definitions']['facts'] if start<=r.get('offset',-1)<end]},
            'source_globals':{'labels':[r for r in document['source_globals']['labels'] if start<=r.get('source_offset',0)<end]}}}
    # Native unknown remains unknown. This wrapper verifies the retained
    # imported partition; it does not authorize a global pointee or empty kill.
    AcceptedRegionResult(binding(document),region,units,native,[],[],effect_import=recipe,effect_policies=(policy,policy))
    root['region_storage']=recipe
    boundaries[f'{start:08x}']=root
    for head in heads:
        target=head['source_offset'];key=f'{target:08x}'
        record=boundaries.setdefault(key,{'schema':scopes.ROUTINE_SCHEMA,
            'binding':{k:document[k] for k in ('input','backend_sha256','context')},
            'start':target,'end':target+head['source_size'],'closed':False})
        record['region_call_import']={'binding':binding(document),'writer':start,'target':target,
            'sites':sorted(r['consumer'] for r in root['calls'] if r['target']==target)}

def token(group):
    if group is None:
        return None
    if group["kind"] == "value":
        return group["object"]
    chunks = group["chunks"]
    return {"kind": group["kind"], "count": group["count"], "index": chunks.descriptor}


def binding(subject):
    """Exact canonical input identity; a linked view is never a new owner."""
    result = {k: subject[k] for k in ("input", "backend_sha256", "context", "member")}
    if "disk_owner_binding" in subject:
        result["disk_owner_binding"] = subject["disk_owner_binding"]
    return result


def require_bound_recipe(recipe, expected):
    if recipe.get("schema") != SCHEMA or recipe.get("binding") != expected:
        raise scopes.WiderAnalysisRequired("canonical region owner/input differs")
    regions = [recipe["region"], *recipe["readers"].values()]
    if any(region.get("source_owner") != expected["member"] for region in regions):
        raise scopes.WiderAnalysisRequired("foreign region summary/source owner")


def require_closed_queries(native, imports):
    """A changed nominal input must not introduce an unadmitted lookup miss.

    Imported absolute cells may be hits or misses, but do not authorize a new
    base/alias domain or another source cell. The existing native recorder owns
    query identity; this is an admission check, not another value resolver.
    """
    allowed = {(r["source_section"], r["source_offset"]) for r in imports}
    for rows in (native["baseline_dependencies"], native["candidate_dependencies"]):
        if any(
            r["kind"] == 15
            and (r["width"] != 4 or (r["target_section"], r["target"]) not in allowed)
            for r in rows
        ):
            raise scopes.WiderAnalysisRequired(
                "changed source-summary lookup requires wider imports"
            )



def evaluate(subject,raw,region,units,before_policy,after_policy,before_roles,after_roles,before_imports,after_imports,dll,*,view=None,effect_import=None,source_inputs=None,accepted_subject=None):
    from .source_definition_records import AcceptedRegionInput
    return AcceptedRegionInput(binding(subject),region,raw,units,before_policy,after_policy,
        before_roles,after_roles,before_imports,after_imports,view=view,effect_import=effect_import,source_inputs=source_inputs,
        accepted_subject=accepted_subject if accepted_subject is not None else subject if 'source_dependencies' in subject else view).solve(dll)

def _model(rows, start, end, kinds=MODEL):
    return [r for r in rows if start <= r["consumer"] < end and r["kind"] in kinds]


def _equal(a, b):
    return sorted(dc.canonical(r) for r in a) == sorted(dc.canonical(r) for r in b)


def _units(document, start, end):
    rows = sorted(
        (
            u
            for u in document["source_selections"]
            if start <= u["source_offset"] < end and u["section_index"] == 0
        ),
        key=lambda r: r["source_offset"],
    )
    if not rows or any(r["kind"] != "instruction" for r in rows):
        raise ValueError("region source has non-code ownership")
    return rows


def _policy(document, start, end, types, calls):
    from amiga_reversing.disasm.target_metadata import (
        TargetMetadata,
        target_metadata_json_payload,
    )

    policy = json.loads(
        dc.canonical(
            target_metadata_json_payload(
                TargetMetadata(target_type="raw_binary", entry_register_seeds=())
            )
        )
    )
    policy["custom_structs"] = types
    policy["entry_register_seeds"] = [
        r
        for r in document["policy"].get("entry_register_seeds", [])
        if start <= r.get("entry_offset", -1) < end
    ]
    policy["function_summaries"] = [
        r
        for r in document["policy"].get("function_summaries", [])
        if r.get("entry_offset") in calls
    ]
    return policy


def _imports(storage):
    return [
        {
            **{
                k: r[k]
                for k in ("source_section", "source_offset", "state", "struct_name")
            },
            **(
                {k: r[k] for k in ("array_count", "array_index", "byte_cursor")}
                if r["state"] == "known"
                else {}
            ),
        }
        for r in storage["cells"]
    ]


def join(dll, contributions):
    class Cell(C.Structure):
        _fields_ = [
            ("source_section", C.c_uint32),
            ("source_offset", C.c_uint32),
            ("struct_id", C.c_uint16),
            ("array_count", C.c_uint16),
            ("array_index", C.c_uint16),
            ("byte_cursor", C.c_int32),
            ("known_write", C.c_uint8),
            ("unknown_write", C.c_uint8),
            ("conflicted", C.c_uint8),
        ]

    class Storage(C.Structure):
        _fields_ = [
            ("arena", C.c_void_p),
            ("cells", C.POINTER(Cell)),
            ("count", C.c_size_t),
            ("capacity", C.c_size_t),
            ("recorded_writes", C.c_size_t),
            ("unknown_effect", C.c_uint8),
        ]

    packed = []
    sources = []
    names = {}
    for contribution in contributions:
        if not contribution["complete"]:
            raise scopes.WiderAnalysisRequired("unclosed storage contribution")
        rows = contribution["cells"]
        for r in rows:
            if r["known_write"] and r["state"] != "conflicting":
                names[r["struct_id"]] = r.get("known_struct_name", r["struct_name"])
        data = (Cell * len(rows))(
            *(
                Cell(
                    **{
                        k: r[k]
                        for k in (
                            "source_section",
                            "source_offset",
                            "struct_id",
                            "array_count",
                            "array_index",
                            "byte_cursor",
                            "known_write",
                            "unknown_write",
                        )
                    },
                    conflicted=r["state"] == "conflicting",
                )
                for r in rows
            )
        )
        packed.append(data)
        sources.append(Storage(cells=data, count=len(rows), capacity=len(rows)))
    refs = (C.POINTER(Storage) * len(sources))(*(C.pointer(r) for r in sources))
    out = Storage()
    dll.m68k_region_storage_join.argtypes = [
        C.POINTER(Storage),
        C.POINTER(C.POINTER(Storage)),
        C.c_size_t,
    ]
    dll.m68k_region_storage_cell_state.argtypes = [C.POINTER(Cell)]
    dll.m68k_region_storage_cell_state.restype = C.c_int
    dll.m68k_region_storage_destroy.argtypes = [C.POINTER(Storage)]
    try:
        if (
            dll.m68k_region_storage_join(C.byref(out), refs, len(sources))
            or out.unknown_effect
        ):
            raise scopes.WiderAnalysisRequired(
                "storage join requires wider alias closure"
            )
        cells = []
        for n in range(out.count):
            c = out.cells[n]
            state = ("absent", "known", "unknown", "conflicting")[
                dll.m68k_region_storage_cell_state(C.byref(c))
            ]
            cells.append(
                {
                    **{
                        k: getattr(c, k)
                        for k in (
                            "source_section",
                            "source_offset",
                            "struct_id",
                            "array_count",
                            "array_index",
                            "byte_cursor",
                            "known_write",
                            "unknown_write",
                        )
                    },
                    "state": state,
                    "struct_name": names.get(c.struct_id, "")
                    if state == "known"
                    else "",
                    "known_struct_name": names.get(c.struct_id, ""),
                }
            )
        return {"complete": True, "cells": cells}
    finally:
        dll.m68k_region_storage_destroy(C.byref(out))


def semantic_storage(storage):
    # Persist current semantic definitions, not native capacity or diagnostics.
    return {"complete": storage["complete"], "cells": copy.deepcopy(storage["cells"])}


def control_policy(document, root):
    """Retain exactly the control policy consumed by control_subject.

    Entry/label membership is region local. Call targets and interior callable
    entries remain explicit dependencies; unrelated routines are not copied
    with every save. The complete bounded nominal namespace remains available
    because a later input edit may select any of those admitted types.
    """
    start, end = root["start"], root["end"]
    policy = document["policy"]
    targets = {r["target"] for r in root.get("calls", [])}
    result = {
        k: policy.get(k, [])
        for k in (
            "custom_structs",
            "execution_views",
            "runtime_observation_views",
            "runtime_data_ranges",
            "memory_regions",
        )
    }
    for family in ("seeded_code_entrypoints", "seeded_code_labels"):
        result[family] = [r for r in policy.get(family, []) if start <= r["addr"] < end]
    result["function_summaries"] = [
        r
        for r in policy.get("function_summaries", [])
        if r["entry_offset"] in targets or start < r["entry_offset"] < end
    ]
    return result


def capture(document, raw, boundaries):
    """Once at admission: qualify source and read-set parity, not names alone."""
    rows = document.get("source_dependencies", {}).get("rows", [])
    types = document["policy"].get("custom_structs", [])
    if not rows or not types or len(types) > 16:
        return boundaries
    if any(scopes.custom_type_references(t) or t.get("tag_guard") for t in types):
        return boundaries
    load = document["context"].get("load_address")
    if document["context"].get("platform") != "amiga-raw" or type(load) is not int:
        return boundaries
    views = document["policy"].get("execution_views", [])
    canonical = (0, len(raw), load)
    if len(views) > 1 or any(
        (v["source_start"], v["source_end"], v["base_addr"]) != canonical
        or v.get("runtime_view_provenance") not in (None, "configured")
        for v in views
    ):
        return boundaries
    if any(
        document["policy"].get(k)
        for k in ("runtime_observation_views", "runtime_data_ranges", "memory_regions")
    ):
        return boundaries
    summaries = [r for r in rows if r["kind"] == 15]
    if not summaries:
        return boundaries
    dll, _ = _pin_decoder(document["backend_sha256"])
    result = dict(boundaries)
    regions = {}

    def owner(offset):
        found = [
            (key, r)
            for key, r in boundaries.items()
            if r["closed"] and r["start"] <= offset < r["end"]
        ]
        if len(found) != 1:
            raise ValueError("ambiguous region ownership")
        return found[0]

    writes = {}
    unowned_writers = set()
    for row in rows:
        if row["kind"] != 12:
            continue
        access = json.loads(row["semantic_inputs_json"])
        if (
            access["access"] != "write"
            or access["domain"] != "physical_bus"
            or access["width"] != 4
            or len(access["spans"]) != 1
        ):
            continue
        lo, hi = access["spans"][0]
        if hi - lo == 4 and load <= lo < load + len(raw):
            try:
                writer = owner(row["consumer"])[0]
            except ValueError:
                unowned_writers.add((0, lo - load))
                continue
            writes.setdefault((0, lo - load), set()).add(writer)
    for cell, producer_keys in writes.items():
        try:
            if cell in unowned_writers:
                raise ValueError("unowned writer requires wider region")
            for observation in rows:
                if observation["kind"] != 12:
                    continue
                access = json.loads(observation["semantic_inputs_json"])
                if access["access"] != "write":
                    continue
                if access["domain"] == "unknown_alias":
                    raise ValueError("unknown writer may alias summary cell")
                overlaps = any(
                    lo < load + cell[1] + 4 and load + cell[1] < hi
                    for lo, hi in access["spans"]
                )
                if overlaps and (
                    access["domain"] != "physical_bus"
                    or access["width"] != 4
                    or access["spans"] != [[load + cell[1], load + cell[1] + 4]]
                ):
                    raise ValueError("partial or overlapping summary writer")
            readers = {
                owner(r["consumer"])[0]
                for r in summaries
                if (r["target_section"], r["target"]) == cell
            }
            if not readers:
                continue
            all_keys = producer_keys | readers
            for key in all_keys:
                if key in regions:
                    continue
                root = boundaries[key]
                start, end = root["start"], root["end"]
                units = _units(document, start, end)
                model = _model(rows, start, end)
                if any(
                    r["kind"] in (2, 10) for r in rows if start <= r["consumer"] < end
                ):
                    raise ValueError("source-address producer needs wider boundary")
                calls = [r["target"] for r in root.get("calls", [])]
                for target in calls:
                    _, callee = owner(target)
                    if any(
                        # The participant-set record owns control membership,
                        # not a callee value read. Actual type/storage/effect
                        # inputs still prevent this control-only import.
                        r["kind"] not in (9,18)
                        for r in rows
                        if callee["start"] <= r["consumer"] < callee["end"]
                    ):
                        raise ValueError("callee source depends on inputs")
                policy = _policy(document, start, end, types, calls)
                roles = scopes.nominal_inputs(policy["entry_register_seeds"], start)
                queries = [v for v in summaries if start <= v["consumer"] < end]
                if key in producer_keys and queries:
                    raise ValueError("writer needs additional source-summary imports")
                if key in readers and any(
                    (q["target_section"], q["target"]) != cell for q in queries
                ):
                    raise ValueError("reader needs additional source-summary imports")
                if key in readers:
                    if (
                        key in producer_keys
                        or calls
                        or any(
                            json.loads(r["semantic_inputs_json"])["access"] == "write"
                            for r in model
                            if r["kind"] == 12
                        )
                    ):
                        raise ValueError("reader/write SCC requires wider region")
                    # A readonly reader has no local kill epoch that can
                    # turn this imported source-summary query into another one.
                    if any(
                        r["kind"] == 9
                        and r.get("name")
                        not in (
                            None,
                            "unknown memory root",
                            "nonliteral address producer",
                        )
                        for r in rows
                        if start <= r["consumer"] < end
                    ):
                        raise ValueError("reader control needs wider imports")
                regions[key] = {
                    "start": start,
                    "end": end,
                    "policy": policy,
                    "roles": roles,
                    "calls": calls,
                    "source_owner": document["member"],
                    "native_call_inputs":root.get('native_call_inputs',{}),
                }
            storage = {}
            effects = {}
            for key in producer_keys:
                region = regions[key]
                units = _units(document, region["start"], region["end"])
                native = evaluate(
                    document,raw,region,
                    units,
                    region["policy"],
                    region["policy"],
                    region["roles"],
                    region["roles"],
                    [],
                    [],
                    dll,
                ).native
                if not _equal(
                    _model(
                        native["baseline_dependencies"], region["start"], region["end"]
                    ),
                    _model(rows, region["start"], region["end"]),
                ):
                    raise ValueError("producer model parity differs")
                if any(
                    next(
                        r
                        for r in document["source_selections"]
                        if r["source_offset"] == u["source_offset"]
                    )["instruction_definition"]
                    != u["instruction_definition"]
                    for u in native["instructions"]
                ):
                    raise ValueError("producer source parity differs")
                storage[key] = native["storage"]
                from .source_definition_records import RegionEffectContract
                effects[key] = RegionEffectContract(native, region,policies=(region['policy'],region['policy'])).parts['after']
            joined = join(dll, list(storage.values()))
            if {(r["source_section"], r["source_offset"]) for r in joined["cells"]} != {
                cell
            }:
                raise ValueError("multiple cell closure needs wider join")
            for key in readers:
                r = regions[key]
                native = evaluate(
                    document,raw,r,
                    _units(document, r["start"], r["end"]),
                    r["policy"],
                    r["policy"],
                    r["roles"],
                    r["roles"],
                    _imports(joined),
                    _imports(joined),
                    dll,
                ).native
                if not _equal(
                    _model(native["baseline_dependencies"], r["start"], r["end"]),
                    _model(rows, r["start"], r["end"]),
                ):
                    raise ValueError("reader model parity differs")
                if any(
                    next(
                        v
                        for v in document["source_selections"]
                        if v["source_offset"] == u["source_offset"]
                    )["instruction_definition"]
                    != u["instruction_definition"]
                    for u in native["instructions"]
                ):
                    raise ValueError("reader source parity differs")
            for key in producer_keys:
                root = copy.deepcopy(result[key])
                root["region_storage"] = {
                    "schema": SCHEMA,
                    "binding": binding(document),
                    "namespace": [t["name"] for t in types],
                    "region": region_definition(regions[key]),
                    "contribution": semantic_storage(storage[key]),
                    "effects": effects[key],
                    "producers": sorted(producer_keys),
                    "readers": {k: region_definition(regions[k]) for k in sorted(readers)},
                    "control_document": {
                        "policy": control_policy(document, root),
                        "source_globals": {
                            "labels": [
                                r
                                for r in document["source_globals"]["labels"]
                                if root["start"]
                                <= r.get("source_offset", -1)
                                < root["end"]
                            ]
                        },
                        "definitions": {
                            family: [
                                r
                                for r in document["definitions"].get(family, [])
                                if root["start"] <= r.get("offset", -1) < root["end"]
                            ]
                            for family in ("labels", "label_requests")
                        },
                    },
                }
                root["region_storage"]["control_document"]["definitions"]["facts"] = [
                    r
                    for r in document["definitions"]["facts"]
                    if r.get("target_section_index") == 0
                    and root["start"] < r.get("target_offset", -1) < root["end"]
                    and not root["start"] <= r.get("offset", -1) < root["end"]
                ]
                from .definition_policy_records import FAMILIES
                root['region_storage']['control_document']['policy']={
                    k:v for k,v in root['region_storage']['control_document']['policy'].items() if k not in FAMILIES}
                result[key] = root
        except (ValueError, KeyError, IndexError) as error:
            for key in producer_keys:
                result[key] = {**result[key], "region_storage_refusal": str(error)}
            continue
    return _call_imports(document, result)


def capture_type_consumers(document,raw,records,boundaries):
    """Admission-owned type consumers across caller and joined-storage readers.

    A source name list is not closure. Native uses, typed observations, authored
    inputs and the existing storage producer/readers must all have one owner.
    Numeric body proof excludes hidden nominal consumers in opaque source text.
    """
    if not any(r.get('region_storage') for r in boundaries.values()):return
    from . import source_definition_records as sr,source_symbol_program as symbols
    try:
        _require_context_runtime(document)
        if document['source_globals'].get('runtime_aliases'):return
        permitted={'target_type','custom_structs','entry_register_seeds','seeded_code_labels',
            'seeded_code_entrypoints','entry_comments','execution_views','function_summaries','absolute_storage_slots','seeded_entities'}
        if any(v for k,v in document['policy'].items() if k not in permitted):return
        if any(r.get('pointer_struct') or r.get('semantic_type') for r in document['policy'].get('absolute_storage_slots',[])):return
        if any(r.get('struct_name') or r.get('pointer_struct') for r in document['policy'].get('seeded_entities',[])):return
        dll,_=_pin_decoder(document['backend_sha256']);program,keep=sr.prepare_program(dll,document)
        symbols.require_numeric_bodies(dll,program,document)
        uses=sr.nominal_use_ownership(document,dll,program,keep)
        types=document['policy']['custom_structs'];rows=document['source_dependencies']['rows']
        def owner(site):
            found=[(k,r) for k,r in boundaries.items() if r.get('closed') and r['start']<=site<r['end']]
            if len(found)!=1:raise ValueError('type consumer source ownership is absent or overlapping')
            return found[0]
        for name,record in list(records.items()):
            if any(scopes.custom_type_references(t) for t in types):continue
            if any(name in (i.get('struct_name'),) for c in document['policy'].get('function_summaries',[]) for i in c.get('inputs',[])):continue
            try:
                slot=32768+next(i for i,t in enumerate(types) if t['name']==name)
                sites={r['consumer'] for r in rows if name in (r.get('name'),r.get('result_name')) or r.get('resolved_type')==slot}
                if any(u['kind'] not in (1,4) or type(u['source_offset']) is not int for u in uses[name]):continue
                sites.update(u['source_offset'] for u in uses[name])
                selected=dict(owner(site) for site in sites)
                input_roots={}
                for seed in document['policy']['entry_register_seeds']:
                    if seed.get('struct_name')==name:
                        key,root=owner(seed['entry_offset'])
                        if root['start']!=seed['entry_offset']:raise ValueError('interior nominal entry requires wider closure')
                        input_roots[key]=root
                writers=[(k,r) for k,r in boundaries.items() if r.get('region_storage') and
                    any(c.get('known_struct_name')==name for c in r['region_storage']['contribution']['cells'])]
                if len(writers)!=1:continue
                writer,root=writers[0];recipe=root['region_storage']
                if recipe.get('entry_readers') or recipe['producers']!=[writer]:continue
                selected[writer]=root
                selected.update((k,boundaries[k]) for k in recipe['readers'])
                definitions={};input_only={}
                for key,r in (selected|input_roots).items():
                    calls=[c['target'] for c in r.get('calls',[])]
                    policy=_policy(document,r['start'],r['end'],types,calls)
                    definition=region_definition({'start':r['start'],'end':r['end'],'source_owner':document['member'],
                        'policy':policy,'calls':calls,'native_call_inputs':r.get('native_call_inputs',{})})
                    if key in selected:definitions[key]=definition
                    else:
                        # No output is fabricated or discarded. The full native
                        # nominal read/use relation is negative for this region;
                        # alpha-renaming its unused authored input retains its
                        # actual (possibly unknown) output unchanged.
                        basis={'policy':control_policy(document,r),'source_globals':{'labels':[v for v in document['source_globals']['labels'] if r['start']<=v.get('source_offset',0)<r['end']]},
                            'definitions':{family:[v for v in document['definitions'].get(family,[]) if
                                (family!='facts' and r['start']<=v.get('offset',-1)<r['end']) or
                                (family=='facts' and v.get('target_section_index')==0 and r['start']<v.get('target_offset',-1)<r['end'] and not r['start']<=v.get('offset',-1)<r['end'])]
                                for family in ('labels','label_requests','facts')}}
                        from .definition_policy_records import FAMILIES
                        basis['policy']={k:v for k,v in basis['policy'].items() if k not in FAMILIES}
                        input_only[key]={**definition,'control_document':basis,
                            'retained_sites':[f"{u['section_index']:08x}:{u['source_offset']:08x}" for u in _units(document,r['start'],r['end'])]}
                records[name]={'schema':'accepted-region-type-ownership-v1','name':name,'closed':False,'eligible':False,
                    'region_type_frontier':{'schema':'accepted-region-type-frontier-v1','state':'complete','binding':binding(document),
                        'writer':writer,'regions':definitions,'input_only':input_only,'source_sites':sorted(sites)}}
            except (ValueError,KeyError):continue
    except (ValueError,KeyError,scopes.WiderAnalysisRequired):return


def _call_imports(document, boundaries):
    """Admission-only complete call ownership, from native closed CFG records.

    This is a region replacement certificate, not per-value support. Unknown
    calls or uncovered accepted instructions cannot authorize a local edit.
    Entry callers of the writer need return-state propagation not owned here.
    """
    if not any(r.get("region_storage") for r in boundaries.values()):
        return boundaries
    closed = {k: r for k, r in boundaries.items() if r.get("closed")}
    ordered = sorted(closed.values(), key=lambda r: r["start"])
    if any(a["end"] > b["start"] for a, b in zip(ordered, ordered[1:])):
        return boundaries
    starts = [r["start"] for r in ordered]
    for unit in document["source_selections"]:
        if unit["kind"] != "instruction":
            continue
        index = bisect_right(starts, unit["source_offset"]) - 1
        if index < 0 or unit["source_offset"] + unit["source_size"] > ordered[index]["end"]:
            return boundaries
    calls = {}
    for key, root in closed.items():
        for call in root.get("calls", []):
            if call.get("target_section") != 0 or call.get("resolved_type") != 1:
                return boundaries
            calls.setdefault(call["target"], []).append((key, call["consumer"]))
    lookups = [
        json.loads(r["semantic_inputs_json"])
        for r in document["source_dependencies"]["rows"] if r["kind"] == 13
    ]
    if {(r["consumer"], r["target"]) for r in lookups} != {
        (pc, target) for target, sites in calls.items() for _, pc in sites
    } or any(
        not r.get("target_known") or r.get("invalid") or r.get("generated_platform")
        for r in lookups
    ):
        return boundaries
    result = dict(boundaries)
    for target, sites in calls.items():
        owners = {key for key, _ in sites}
        if len(owners) != 1:
            continue
        writer = closed[next(iter(owners))]
        if not writer.get("region_storage"):
            continue
        # Even a known caller can consume the changed writer's return state.
        # Such a call requires a larger certified region, never a no-op effect.
        if any(
            r.get("target_section_index") == 0
            and writer["start"] <= r.get("target_offset", -1) < writer["end"]
            and not writer["start"] <= r.get("offset", -1) < writer["end"]
            for r in document["definitions"]["facts"]
        ):
            continue
        callee_key = f"{target:08x}"
        if callee_key not in closed:
            continue
        result[callee_key] = {
            **result[callee_key],
            "region_call_import": {
                "binding": binding(document), "writer": writer["start"],
                "sites": sorted(pc for _, pc in sites), "target": target,
            },
        }
    return result


def _closed_call_contract(before, after, *, retained_effects=None):
    """Complete declared register transfer, consumed by the ordinary solver.

    Inputs/results may change: the WHOLE certified caller contribution and all
    joined-summary readers are replaced, not a cached value support count.
    The native contribution certifies effect subjects. Missing, indirect or
    unresolved memory/escape effects still require broader closure.
    """
    if not before or not after:
        raise scopes.WiderAnalysisRequired("call contract absence needs wider inference")
    identity = (
        "hunk", "callable_kind",
        "context_name", "entry_offset", "table_offset", "entry_count",
    )
    if retained_effects is None:identity=('function_summary_id',*identity)
    def value(contract, key):
        return (contract.get(key) or None) if key == "context_name" else contract.get(key)

    if any(value(before, k) != value(after, k) for k in identity):
        raise scopes.WiderAnalysisRequired("call identity changed")
    for contract in (before, after):
        effects = contract["effects"]
        if (
            effects.get("memory",{}).get('state') != 'explicit'
            or effects.get("escapes",{}).get('state') != 'explicit'
        ):
            same=(retained_effects is not None and retained_effects.get('entry_readers')
                and before.get('inputs')==after.get('inputs')
                and all(before['effects'].get(k)==after['effects'].get(k) for k in ('memory','escapes'))
                and effects.get('memory') in ({'state':'unknown'},{'state':'explicit','effects':[]})
                and effects.get('escapes') in ({'state':'unknown'},{'state':'explicit','escapes':[]}))
            if not same:raise scopes.WiderAnalysisRequired("unknown memory/escape call effect")
        regs = effects.get("registers", {})
        if regs.get("state") != "explicit" or any(
            r["effect"] not in {"preserved", "clobbered"}
            for r in regs.get("locations", [])
        ):
            raise scopes.WiderAnalysisRequired("unclosed register call effect")
        for result in contract.get('results',[]):
            index=result.get('input_index');arguments=contract.get('inputs',[])
            if (result.get('kind')!='identity_input' or type(index) is not int or not 0<=index<len(arguments)
                    or arguments[index].get('value_kind')!='abi_pointer'
                    or result.get('location')!=arguments[index].get('location')
                    or result.get('location',{}).get('kind')!='register'):
                raise scopes.WiderAnalysisRequired('call result alias or value needs wider dependency closure')
    if before['callable_kind']!='direct':raise scopes.WiderAnalysisRequired('indirect call requires wider closure')


def bind_admission(store, manifest, *, proof_keys=None):
    """Bind derived recipes to existing immutable component identities once."""
    from .definition_group_index import prepared,ProposedGroups

    groups = manifest["groups"]
    changes = {}
    # Full admission produces logical entry definitions. Bind their selected
    # positive/negative policy inputs at the SAME authoritative component root.
    if proof_keys is None and 'source_routine_inputs' in groups:
        views = cc._read(store.root, groups['source_routine_inputs']['object'])
        bound = [{**view, 'entry_definition':bind_region(view['entry_definition'],groups)}
                 if 'entry_definition' in view else view for view in views]
        if bound != views:
            changes['source_routine_inputs'] = cc._group(store.root,['source_routine_inputs'],bound)
            groups = groups.proposed(changes) if isinstance(groups,ProposedGroups) else groups.changed(changes) if hasattr(groups,'changed') else {**groups,**changes}
            manifest = {**manifest,'groups':groups}
    candidates=(sorted(proof_keys) if proof_keys is not None else
                (k for k in groups if k.startswith(scopes.ROUTINES)))
    keys=[]
    for k in candidates:
        if not k.startswith(scopes.ROUTINES):raise ValueError('owned proof is not a routine boundary')
        if cc._read(store.root,groups[k]['object']).get('region_storage'):keys.append(k)
    if not keys:
        return manifest
    if not isinstance(groups,ProposedGroups):manifest = prepared(store.root, manifest)
    groups = manifest["groups"]
    fixed = fixed_groups(groups)
    from . import source_symbol_program as symbols
    canonical=groups.get(symbols.GROUP,{}).get('header',{}).get('schema')==symbols.SCHEMA
    changes = {}
    for key in keys:
        record = dict(cc._read(store.root, groups[key]["object"]))
        record["region_storage"] = {**record["region_storage"], "fixed": fixed}
        recipe=record['region_storage']
        recipe['region']=bind_region(recipe['region'],groups)
        recipe['readers']={key:bind_region(value,groups) for key,value in recipe['readers'].items()}
        if canonical:record['region_storage']['dependency_semantics']=scopes.CANONICAL_DEPENDENCIES
        changes[key] = cc._group(
            store.root, ["source_routine_boundaries", key.split("/")[-1]], record
        )
    return {**manifest, "groups": groups.proposed(changes) if isinstance(groups,ProposedGroups) else groups.changed(changes)}


def partition_expressions(store, document, group):
    """Same ordered component codec, isolating mutable source-site cells once.

    Immutable static runs stay shared. Empty owned cells reserve negative
    lookups, so add/retract never changes the order or rewrites a static run.
    """
    # Ownership is supplied by the complete accepted-source producer, not by
    # whether an instruction currently happens to have a typed lookup. A miss
    # and a later newly resolved expression have the same source-site identity.
    sites = {}
    for unit in document['source_selections']:
        if unit['kind'] != 'instruction' or unit['section_index'] != 0:
            continue
        offset, size = unit['source_offset'], unit['source_size']
        if offset in sites or size <= 0:
            raise ValueError('ambiguous accepted instruction source ownership')
        sites[offset] = size
    chunks = {}
    order = []
    pending = []
    serial = 0

    def flush():
        nonlocal serial
        if not pending:
            return
        key = f"static:{serial:08x}"
        serial += 1
        order.append(key)
        chunks[key] = {
            **cc._put(store.root, list(pending)),
            "count": len(pending),
            "bucket": key,
        }
        pending.clear()

    def owned(row):
        return (row['kind'] == 1 and row.get('source_section_index', 0) == 0
                and row.get('source_offset', 0) in sites)

    indexed = {offset: [] for offset in sites}
    for row in document["source_globals"]["expressions"]:
        offset = row.get("source_offset", 0)
        if owned(row):
            indexed[offset].append(row)
    for row in document["source_globals"]["expressions"]:
        offset = row.get("source_offset", 0)
        if not owned(row):
            pending.append(row)
            continue
        key = f"field:{row.get('source_section_index', 0):08x}:{offset:08x}"
        if key in chunks:
            continue
        flush()
        order.append(key)
        values = indexed[offset]
        chunks[key] = {
            **cc._put(store.root, values),
            "count": len(values),
            "bucket": key,
            "start": offset,
            "end": offset + 1,
        }
    flush()
    # Merge complete-empty reservations without repeatedly searching/shifting
    # the whole order. Existing static runs retain their original order.
    missing = iter(sorted(offset for offset in sites
                          if f"field:00000000:{offset:08x}" not in chunks))
    next_offset = next(missing, None)
    merged = []

    def empty(offset):
        key = f"field:00000000:{offset:08x}"
        merged.append(key)
        chunks[key] = {**cc._put(store.root, []), "count": 0,
                       "bucket": key, "start": offset, "end": offset + 1}

    for key in order:
        if key.startswith('field:'):
            offset = int(key.rsplit(':', 1)[1], 16)
            while next_offset is not None and next_offset < offset:
                empty(next_offset)
                next_offset = next(missing, None)
        merged.append(key)
    while next_offset is not None:
        empty(next_offset)
        next_offset = next(missing, None)
    order = merged
    for offset, size in sites.items():
        chunks[f"field:00000000:{offset:08x}"]["source_site_size"] = size
    from . import source_symbol_program as symbols
    if document.get('source_globals',{}).get('symbol_program',{}).get('schema')==symbols.SCHEMA:
        next_id=max((r['source_symbol_row'] for r in document['source_globals']['expressions']),default=-1)+1
        for offset in sorted(sites):
            key=f'field:00000000:{offset:08x}';desc=chunks[key]
            rows=indexed[offset]
            reserved={f"{r['kind']}:{r.get('operand_index',0)}":r['source_symbol_row'] for r in rows if r['kind']==1}
            for operand in range(4):
                slot=f'1:{operand}'
                if slot not in reserved:
                    if next_id >= 2**32:raise ValueError('accepted expression identity capacity exceeded')
                    reserved[slot]=next_id;next_id+=1
            chunks[key]={**desc,'source_symbol_rows':reserved}
    return {
        **group,
        "scope_keys": "owned-source-sites",
        "source_site_schema": "accepted-instruction-source-sites-v1",
        "chunks": chunks,
        "order": cc.order_reference(store.root,order),
    }


def replace_expressions(current, before, after, work):
    name = "source_globals/expressions"
    group = current.manifest["groups"][name]
    old = {scopes._expression_key(r): r for r in before}
    new = {scopes._expression_key(r): r for r in after}
    updates = {}
    delta = 0
    if len(old) != len(before) or len(new) != len(after):
        raise scopes.WiderAnalysisRequired("ambiguous owned expression set")
    for section, offset in sorted({(s, o) for s, o, _ in old.keys() | new.keys()}):
        key = f"field:{section:08x}:{offset:08x}"
        if key not in group["chunks"]:
            raise scopes.WiderAnalysisRequired(
                "source expression cell requires admission"
            )
        descriptor = group["chunks"][key]
        rows = current._chunk(name, descriptor)
        cells = {scopes._expression_key(r): r for r in rows}
        if len(cells) != len(rows):
            raise scopes.WiderAnalysisRequired("ambiguous source expression ownership")
        for location in old.keys() | new.keys():
            if location[:2] != (section, offset):
                continue
            if cells.get(location) != old.get(location):
                raise scopes.WiderAnalysisRequired("owned baseline expression differs")
            if location in new:
                cells[location] = new[location]
            else:
                cells.pop(location, None)
        values = work.copy([cells[k] for k in sorted(cells)])
        updates[key] = {
            **descriptor,
            **cc._put(current.store.root, values),
            "count": len(values),
        }
        delta += len(values) - len(rows)
    return {
        **group,
        "chunks": group["chunks"].changed(updates),
        "count": group["count"] + delta,
    }



def fixed_groups(groups):
    fixed = {
        name: token(group)
        for name, group in groups.items()
        if name.startswith(("definitions/", "policy/"))
        and name
        not in (
            "policy/entry_comments",
            "policy/entry_register_seeds",
            "policy/custom_structs",
            "policy/function_summaries",
            "policy/seeded_code_entrypoints",
        )
        or name
        in (
            "source_scope_epoch",
            "source_globals/labels",
            "source_globals/runtime_aliases",
            "source_presentation",
            "source_globals/declarations",
        )
    }
    return fixed


def fixed_current(recipe,current):
    fixed=recipe['fixed']
    if all(entry_epoch_covered(r,current) for r in (recipe['region'],*recipe['readers'].values())):
        fixed={k:v for k,v in fixed.items() if k!='source_scope_epoch'}
    from . import source_symbol_program as symbols
    if symbols.GROUP in current.manifest['groups'] and recipe.get('dependency_semantics')==scopes.CANONICAL_DEPENDENCIES:
        symbols.code_policy_binding(current)
        fixed={n:v for n,v in fixed.items() if n!='policy/seeded_code_labels'}
    return fixed


def selected_units(current,start,end):
    from . import source_symbol_program as symbols,definition_record_view as rv
    if symbols.GROUP not in current.manifest['groups']:return scopes.routines._units(current,start,end)
    return scopes.routines._checked_units(sorted((u for u in rv._rows(current,'source_selections',start,end) if start<=u['source_offset']<end),key=lambda u:u['source_offset']),start,end)

def entry_epoch_covered(definition,current):
    from . import definition_policy_records as policies
    inputs=definition.get('policy_inputs',{})
    selectors=inputs.get('selectors',definition.get('policy_selectors',{}))
    reads=inputs.get('reads',definition.get('policy_reads'))
    if (reads is None or set(selectors)!=policies.FAMILIES
        or set(reads.get('families',{}))!=policies.FAMILIES
        or any(set(reads['families'][f].get(k,{}))!=set(selectors[f].get(k,[]))
               for f in policies.FAMILIES for k in ('keys','prefixes'))):return False
    minimum=policies.region_selectors(definition['start'],definition['end'],[],[])
    if any(not set(minimum[f]['prefixes'])<=set(selectors.get(f,{}).get('prefixes',[]))
           for f in ('entry_register_seeds','seeded_code_entrypoints')):return False
    try:policies.checked_selection(current,reads)
    except ValueError:return False
    return True


def owned_record_claim(current,name,definition=None):
    """Authenticate the same producer contribution and its actual inputs.

    Replace only the global entry-epoch dependency when positive AND absent
    entry lookups cover the entire owned region. Saved proof bytes stay intact;
    all other fields, contributions, labels and control dependencies stay exact.
    """
    record=current._borrow_value(name)
    if 'proof_generation' in record:
        from .definition_generation_proof import require
        require(current,record['proof_generation']);return record
    recipe=record.get('region_storage')
    if definition is None:definition=recipe['region'] if recipe else record
    if (record.get('closed') is not True
        or (definition['start'],definition['end'])!=(record['start'],record['end'])
        or not entry_epoch_covered(definition,current)):return record
    result={**record,'dependencies':{k:v for k,v in record['dependencies'].items() if k!='source_scope_epoch'}}
    recipe=record.get('region_storage')
    if recipe and all(entry_epoch_covered(r,current) for r in (recipe['region'],*recipe['readers'].values())):
        result['region_storage']={**recipe,'fixed':{k:v for k,v in recipe['fixed'].items() if k!='source_scope_epoch'}}
    return result


def save(current, directory, source, intents, *, pending, objects, comments):
    """One native region/reader transaction on the shared atomic publisher."""
    logical=getattr(current.store,'backend',None)=='append-first'
    mutations=[];generation_replacements={}
    def replace_proof(path,after):
        if 'proof_generation' in record:generation_replacements[path]=after
        else:
            from .definition_mutation_batch import proof_contribution
            mutations.append(proof_contribution(current,path,after))
    import time

    from amiga_reversing.disasm import restoration_definition_intents as definitions

    from . import definition_owned_program as primary
    primary_source=primary.present(current)
    if not primary_source and 'source_globals/symbol_program' in current.manifest['groups']:
        raise scopes.WiderAnalysisRequired('owned source program needs explicit admission')
    call_edit = bool(intents) and all(
        c in {"target.function_summary.add", "target.function_summary.remove"}
        for c, _ in intents
    )
    type_edit=(logical and len(intents)==1 and intents[0][0]=='target.custom_struct.rename')
    if not intents or not (type_edit or call_edit or all(
        c in {"target.code.register_seed.add", "target.code.register_seed.remove"}
        for c, _ in intents
    )):
        raise scopes.WiderAnalysisRequired(
            "region family does not own these definitions"
        )
    objects.observe_rows = True
    began = time.perf_counter()
    groups = current.manifest["groups"]
    observation_contract={k:groups[primary.PROOFS].get(k) for k in ('schema','complete','scope')} if primary_source else None
    work = scopes._Work()
    seed_group = groups["policy/entry_register_seeds"]
    from . import definition_policy_records as policies
    if not policies.present(seed_group) or call_edit and not policies.present(groups.get('policy/function_summaries')):
        raise scopes.WiderAnalysisRequired('selected region policy requires explicit keyed admission')
    starts = set()
    call_target = None
    call_record_descriptor = None
    type_frontier=None;type_record=None;type_name=new_type_name=None
    if type_edit:
        type_name=intents[0][1]['previous_name'];new_type_name=intents[0][1]['name']
        type_record=current.value(scopes.PREFIX+type_name)
        if 'proof_generation' in type_record:
            from .definition_generation_proof import require
            require(current,type_record['proof_generation'])
        type_frontier=type_record.get('region_type_frontier',{})
        if (type_frontier.get('schema')!='accepted-region-type-frontier-v1' or type_frontier.get('state')!='complete'
                or type_frontier.get('binding')!=binding(current.manifest['header'])):
            raise scopes.WiderAnalysisRequired('type caller/reader ownership is unknown or absent')
        if policies.row(current,'custom_structs',new_type_name) is not None:raise ValueError('type namespace collision')
        starts.add(int(type_frontier['writer'],16))
    if call_edit:
        found=[]
        for command,p in intents:
            value=(policies.row(current,'function_summaries','id:'+str(p.get('function_summary_id'))) if command.endswith('.remove') else p)
            if value is None:raise scopes.WiderAnalysisRequired('call contract identity absent')
            found.append(value.get('entry_offset'))
        if len(set(found))!=1 or found[0] is None:raise scopes.WiderAnalysisRequired('ambiguous selected callable input')
        summaries=policies.selected(current,'function_summaries',f'direct:00000000:{found[0]:08x}:')
        for command, p in intents:
            found = (
                [r["entry_offset"] for r in summaries
                 if r["function_summary_id"] == p.get("function_summary_id")]
                if command.endswith(".remove") else [p.get("entry_offset")]
            )
            starts.update(found)
        if len(starts) != 1 or None in starts:
            raise scopes.WiderAnalysisRequired("multiple or unknown call targets")
        call_target = starts.pop()
        matching = [r for r in summaries if r.get("entry_offset") == call_target]
        if (
            len(matching) != 1 or matching[0].get("callable_kind") != "direct"
            or matching[0].get("context_name")
        ):
            raise scopes.WiderAnalysisRequired("ambiguous or context-specific call declaration")
        call_key = scopes.ROUTINES + f"{call_target:08x}"
        if call_key not in groups:
            raise scopes.WiderAnalysisRequired("call target not admitted")
        call_record_descriptor = owned_record_claim(current,call_key)
        certificate = current._borrow_value(call_key).get("region_call_import")
        if not certificate or certificate["binding"] != binding(current.manifest["header"]):
            raise scopes.WiderAnalysisRequired("complete caller/import ownership not admitted")
        if certificate["target"] != call_target:
            raise scopes.WiderAnalysisRequired("call import target differs")
        starts.add(certificate["writer"])
    for command, p in (() if call_edit or type_edit else intents):
        if command.endswith(".add"):
            starts.add(p.get("addr"))
        else:
            from . import definition_policy_records as policies
            descriptor=seed_group['chunks'].get('id:'+str(p.get('register_seed_id'))) if policies.present(seed_group) else None
            found=([descriptor['start']] if descriptor is not None else []) if policies.present(seed_group) else [
                d['start'] for d in seed_group['chunks'].values() if d.get('assertion_id')==p.get('register_seed_id')]
            if len(found) != 1:
                raise scopes.WiderAnalysisRequired("register seed identity differs")
            starts.add(found[0])
    if len(starts) != 1:
        raise scopes.WiderAnalysisRequired(
            "multiple writer regions need combined closure"
        )
    start = starts.pop()
    key = scopes.ROUTINES + f"{start:08x}"
    if key not in groups:
        raise scopes.WiderAnalysisRequired("region ownership not admitted")
    record = current._borrow_value(key)
    if 'proof_generation' in record:
        from .definition_generation_proof import require
        require(current,record['proof_generation'])
    recipe = record.get("region_storage")
    if not recipe or recipe.get("schema") != SCHEMA or "fixed" not in recipe:
        raise scopes.WiderAnalysisRequired("region storage output not admitted")
    subject_binding = binding(current.manifest["header"])
    require_bound_recipe(recipe, subject_binding)
    contextual=bool(recipe.get('entry_readers'))
    if logical and (contextual or not primary_source):raise scopes.WiderAnalysisRequired('logical region needs complete primary source ownership; contextual output not yet admitted')
    context_views=current._borrow_value('source_routine_inputs') if contextual and 'source_routine_inputs' in groups else []
    if contextual and (not call_edit or [_entry_reader_identity(v) for v in context_views]!=recipe['entry_readers']):
        raise scopes.WiderAnalysisRequired('caller/entry reader ownership is absent or moved')
    if 'proof_generation' not in record and any(token(groups.get(name)) != value for name, value in fixed_current(recipe,current).items()):
        raise scopes.WiderAnalysisRequired("region control or effect context moved")
    for name in (
        "source_record_views",
        "source_routine_inputs",
        "source_expression_ownership",
    ):
        if name in groups and not (contextual and name=='source_routine_inputs'):
            raise scopes.WiderAnalysisRequired("overlapping source interpretation")
    expected_types = {}
    type_rows = []
    generation_definitions=[recipe['region'],*recipe['readers'].values()]
    if type_edit:generation_definitions.extend((type_frontier['regions']|type_frontier.get('input_only',{})).values())
    policy_generation=AffectedRegionGeneration(current,generation_definitions)
    region=region_input(current,recipe['region'],generation=policy_generation)
    if groups['policy/custom_structs'].get('scope_keys')!='name':raise scopes.WiderAnalysisRequired('named type component unavailable')
    for name in recipe["namespace"]:
        descriptor = (groups["policy/custom_structs"]["chunks"].get(name) if policy_generation.policy_inputs is None else policy_generation.policy_inputs.descriptor('custom_structs',name))
        if not descriptor:
            raise scopes.WiderAnalysisRequired("type namespace needs admission")
        row = (scopes.named_type(current,name) if policy_generation.policy_inputs is None else policy_generation.policy_inputs.row('custom_structs',name))
        expected_types[name] = descriptor
        type_rows.append(row)
    if type_rows != region['policy']['custom_structs']:
        raise scopes.WiderAnalysisRequired("nominal type definitions moved")
    end = region["end"]
    units = policy_generation.units(start,end)
    before_seeds = (scopes.seed_rows(current,start,end) if policy_generation.policy_inputs is None else policy_generation.policy_inputs.coordinate_rows('entry_register_seeds',start,end))
    # The provider owns this small DTO. Reducers replace top-level fields and
    # never mutate its borrowed immutable rows; only candidate keys diverge.
    old_policy = region['policy']
    old_policy['entry_register_seeds']=before_seeds
    policy = dict(old_policy)
    authored = []
    proof_owner=None
    if 'proof_generation' in record:
        from .definition_generation_proof import reader
        proof_owner=reader(current,record['proof_generation']['name'])
    type_policy=None;type_seed_rows=[];type_regions={};type_inputs={};type_input_only={}
    if type_edit:
        if recipe.get('entry_readers'):raise scopes.WiderAnalysisRequired('explicit contextual entry generation requires its own complete output')
        for name in (type_name,new_type_name):
            provider=policy_generation.policy_inputs if name==type_name else None
            if ((policies.selected(current,'custom_structs','ref:'+name+':') if provider is None else provider.selected('custom_structs','ref:'+name+':')) or
                    (policies.selected(current,'function_summaries','type:'+name+':') if provider is None else provider.selected('function_summaries','type:'+name+':'))):
                raise scopes.WiderAnalysisRequired('referenced/callable type requires wider consumer closure')
        type_seed_rows=(policies.selected(current,'entry_register_seeds','type:'+type_name+':') if policy_generation.policy_inputs is None else policy_generation.policy_inputs.selected('entry_register_seeds','type:'+type_name+':'))
        for rk,definition in (type_frontier['regions']|type_frontier.get('input_only',{})).items():
            if rk!=f"{definition['start']:08x}" or definition.get('source_owner')!=current.owner:
                raise scopes.WiderAnalysisRequired('type consumer canonical owner differs')
            (type_regions if rk in type_frontier['regions'] else type_input_only)[rk]=region_input(current,definition,generation=policy_generation)
            type_inputs[rk]=(proof_owner.member(current,scopes.ROUTINES+rk) if proof_owner is not None else current.value(scopes.ROUTINES+rk))
            if rk in type_frontier.get('input_only',{}):check_retained_type_outputs(current,definition)
        if (type_frontier['writer'] not in type_regions or not set(recipe['readers'])<=set(type_regions)
                or any(sum(r['start']<=site<r['end'] for r in type_regions.values())!=1 for site in type_frontier['source_sites'])
                or any(f"{r['entry_offset']:08x}" not in type_inputs for r in type_seed_rows)):
            raise scopes.WiderAnalysisRequired('type consumer closure is incomplete')
        from amiga_reversing.disasm.effective_metadata import reduce_definition_type_intent
        from amiga_reversing.disasm.target_metadata import TargetMetadata
        before_type_policy={**old_policy,'entry_register_seeds':type_seed_rows}
        _,detail=reduce_definition_type_intent(directory,TargetMetadata.from_dict(before_type_policy),intents[0][0],intents[0][1],binary_source=source,intent_identity='current_definition:'+current.revision)
        type_policy={**before_type_policy,**json.loads(dc.canonical(detail['changed_definition_fields']))}
        # Native slots are an operation-local ABI order. All participants use
        # the writer's authenticated namespace order; portable nominal identity
        # remains owner/name and no proof is rebound to a new digest.
        ordered_names=[row['name'] for row in type_rows]
        def ordered_types(rows,names):
            by_name={row['name']:row for row in rows}
            if len(by_name)!=len(rows) or set(by_name)!=set(names):
                raise scopes.WiderAnalysisRequired('affected generation nominal namespace differs')
            return [by_name[name] for name in names]
        for participant in (*type_regions.values(),*type_input_only.values()):
            participant['policy']={**participant['policy'],'custom_structs':ordered_types(participant['policy']['custom_structs'],ordered_names)}
        type_policy={**type_policy,'custom_structs':ordered_types(type_policy['custom_structs'],
            [new_type_name if name==type_name else name for name in ordered_names])}
        policy=_policy({'policy':type_policy},start,end,type_policy['custom_structs'],region['calls'])
        authored.append(detail)
    for command, p in (() if type_edit else intents):
        if not call_edit and command.endswith(".add") and p.get("struct_name") not in recipe["namespace"]:
            raise scopes.WiderAnalysisRequired("unadmitted nominal type")
        delta, detail = definitions.reduce(
            directory,
            policy,
            command,
            p,
            source=source,
            identity="current_definition:" + current.revision,
            spans=[
                {"section_index": 0, "offset": call_target if call_edit else start, "size": units[0]["source_size"]}
            ],
            size=len(current.raw),
        )
        policy.update(json.loads(dc.canonical(delta)))
        authored.append(detail)
    old_roles = scopes.nominal_inputs(before_seeds, start)
    new_roles = scopes.nominal_inputs(policy["entry_register_seeds"], start)
    if call_edit:
        old_contract = next((r for r in old_policy["function_summaries"] if r["entry_offset"] == call_target), None)
        new_contract = next((r for r in policy["function_summaries"] if r["entry_offset"] == call_target), None)
        _closed_call_contract(old_contract, new_contract,retained_effects=recipe if contextual else None)
        callable_name='id:'+new_contract['function_summary_id']
        callable_name_before=groups['policy/function_summaries']['chunks'].get(callable_name)
    dll, _ = _pin_decoder(subject_binding["backend_sha256"])
    allocation_before = scopes.native_allocation_snapshot(dll)
    source_inputs=None
    if 'source_globals/symbol_program' in groups or type_edit and primary_source:
        from .definition_owned_program import SelectedSourceInputs
        selected={u['source_offset']:u for u in units}
        if type_edit:
            for participant in type_regions.values():
                selected.update((u['source_offset'],u) for u in policy_generation.units(participant['start'],participant['end']))
        for view in context_views:
            selected.update((u['source_offset'],u) for u in selected_units(current,view['start'],view['end']))
        owned_units=list(selected.values())
        for site,size in recipe.get('call_target_sites',[]):
            selected.update((u['source_offset'],u) for u in selected_units(current,site,site+size))
        source_inputs=SelectedSourceInputs(current,list(selected.values()),type_rows,dll,owned_units=owned_units,working_set=policy_generation.working_set)
    input_allocation_after=scopes.native_allocation_snapshot(dll)
    def produce_generation():
        writer = evaluate(
            current.manifest["header"],current.raw,region,
            units,
            old_policy,
            policy,
            old_roles,
            new_roles,
            [],
            [],
            dll,view=current if "source_globals/symbol_program" in groups else None,effect_import=recipe if contextual else None,source_inputs=source_inputs,accepted_subject=current,
        )
        native=writer.native
        try:
            writer.effects.require_before(recipe.get('effects'))
        except ValueError as error:
            raise scopes.WiderAnalysisRequired(str(error)) from error
        require_closed_queries(native, [])
        producer_records = {}
        producer_descriptors = {}
        for producer in recipe["producers"]:
            name = scopes.ROUTINES + producer
            producer_descriptors[name] = groups[name]
            producer_records[producer] = proof_owner.member(current,name) if proof_owner is not None else current._borrow_value(name)
            retained = producer_records[producer]["region_storage"]
            require_bound_recipe(retained, subject_binding)
            if (
                retained["namespace"] != recipe["namespace"]
                or region_input(current,retained['region'],generation=policy_generation if policy_generation.owns(retained['region']) else None)['policy']['custom_structs'] != type_rows
            ):
                raise scopes.WiderAnalysisRequired(
                    "retained contribution type identity differs"
                )
        join_allocation_before=scopes.native_allocation_snapshot(dll)
        before_join = recipe['contribution'] if contextual else join(
            dll, [r["region_storage"]["contribution"] for r in producer_records.values()]
        )
        after_join = recipe['contribution'] if contextual else join(
            dll,
            [
                native["storage"]
                if p == f"{start:08x}"
                else r["region_storage"]["contribution"]
                for p, r in producer_records.items()
            ],
        )
        join_allocation_after=scopes.native_allocation_snapshot(dll)
        # State changes at certified cells propagate to their admitted readers. A
        # newly created/removed destination needs a NEW consumer closure; retaining
        # the old reader list would silently certify unrelated stale source.
        cell_ids=lambda joined:{(c['source_section'],c['source_offset']) for c in joined['cells']}
        if cell_ids(before_join)!=cell_ids(after_join):
            raise scopes.WiderAnalysisRequired('changed storage destination set requires wider reader closure')
        outputs = [writer]
        context_updates=[]
        if contextual:
            from .source_definition_records import AcceptedCallBoundary
            for view in context_views:
                definition=view['entry_definition']
                require_region_input(current,definition)
                producer=selected_units(current,view['request']['start'],view['producer_end'])
                boundary=AcceptedCallBoundary.current(current,producer,(view['start'],view['end']),definition=definition)
                boundary.source_inputs=source_inputs
                before_entry=boundary.solve(current.raw,dll)
                candidate_policy=copy.deepcopy(boundary.value['policy'])
                candidate_policy['function_summaries']=[new_contract if r['entry_offset']==call_target else r
                    for r in candidate_policy['function_summaries']]
                candidate=AcceptedCallBoundary(boundary.value['binding'],producer,(view['start'],view['end']),
                    candidate_policy,boundary.value['roots'],boundary.value['entry_context'])
                candidate.view=current;candidate.source_inputs=source_inputs
                after_entry=candidate.solve(current.raw,dll)
                declared={r['register']:r['struct_name'] for r in scopes.nominal_inputs(candidate_policy['entry_register_seeds'],view['start'])}
                def roles(entry):
                    selected=[]
                    for r in entry['inputs']:
                        if r['register'] not in declared:continue
                        if declared[r['register']]!=r['struct_name']:raise scopes.WiderAnalysisRequired('changed call entry type conflicts')
                        selected.append(r)
                    return selected
                if roles(before_entry)!=view['inputs']:raise scopes.WiderAnalysisRequired('accepted entry producer no longer matches source')
                next_roles=roles(after_entry)
                reader={'start':view['start'],'end':view['end'],'source_owner':subject_binding['member'],'policy':candidate_policy}
                bundle=evaluate(current.manifest['header'],current.raw,reader,selected_units(current,view['start'],view['end']),
                    boundary.value['policy'],candidate_policy,view['inputs'],next_roles,[],[],dll,view=current,source_inputs=source_inputs,accepted_subject=current)
                require_closed_queries(bundle.native,[])
                if bundle.native['storage']['cells'] or not bundle.native['storage']['complete']:
                    raise scopes.WiderAnalysisRequired('entry reader writes require broader storage/escape closure')
                if _owned_context_output(bundle.native['canonical_programs'][0],view['inputs'])!=view['output_sha256']:
                    raise scopes.WiderAnalysisRequired('accepted context source output moved')
                outputs.append(bundle)
                context_updates.append({**view,'inputs':next_roles,
                    'subject_sha256':_context_subject(None,candidate,semantic=True,control_basis=view['control_basis']),
                    'output_sha256':_owned_context_output(bundle.native['canonical_programs'][1],next_roles)})
        reader_seeds = {}
        summary_changed = before_join != after_join
        if summary_changed or type_edit:
            for definition in recipe["readers"].values():
                r=region_input(current,definition,generation=policy_generation)
                span = (r["start"], r["end"])
                reader_seeds[span] = (scopes.seed_rows(current,*span) if policy_generation.policy_inputs is None else policy_generation.policy_inputs.coordinate_rows('entry_register_seeds',*span))
                if reader_seeds[span] != r["policy"]["entry_register_seeds"]:
                    raise scopes.WiderAnalysisRequired(
                        "reader entry inputs need fresh admission"
                    )
                selected = policy_generation.units(r["start"],r["end"])
                reader_policy=(_policy({'policy':{**r['policy'],'custom_structs':type_policy['custom_structs'],
                    'entry_register_seeds':[{**s,'struct_name':new_type_name} if s.get('struct_name')==type_name else s for s in r['policy']['entry_register_seeds']]}},
                    r['start'],r['end'],type_policy['custom_structs'],r['calls']) if type_edit else r['policy'])
                outputs.append(
                        evaluate(
                            current.manifest["header"],current.raw,r,selected,
                            r["policy"],
                            reader_policy,
                            r["roles"],
                            scopes.nominal_inputs(reader_policy['entry_register_seeds'],r['start']),
                            _imports(before_join),
                            _imports(after_join),
                            dll,view=current if "source_globals/symbol_program" in groups else None,source_inputs=source_inputs,accepted_subject=current,
                        )
                )
        if type_edit:
            for rk,r in type_regions.items():
                if rk==type_frontier['writer'] or rk in recipe['readers']:continue
                after_policy={**r['policy'],'custom_structs':type_policy['custom_structs'],
                    'entry_register_seeds':[{**s,'struct_name':new_type_name} if s.get('struct_name')==type_name else s for s in r['policy']['entry_register_seeds']]}
                outputs.append(evaluate(current.manifest['header'],current.raw,r,policy_generation.units(r['start'],r['end']),
                    r['policy'],after_policy,r['roles'],scopes.nominal_inputs(after_policy['entry_register_seeds'],r['start']),[],[],dll,
                    source_inputs=source_inputs,accepted_subject=current))
        return writer,native,producer_records,producer_descriptors,join_allocation_before,join_allocation_after,before_join,after_join,outputs,context_updates,reader_seeds,summary_changed
    if type_edit:
        before_policies=[r['policy'] for r in type_regions.values()]
        after_policies=[{**r['policy'],'custom_structs':type_policy['custom_structs'],
            'entry_register_seeds':[{**seed,'struct_name':new_type_name} if seed.get('struct_name')==type_name else seed
                for seed in r['policy']['entry_register_seeds']]} for r in type_regions.values()]
        # Inferred callable records come from the same authenticated provider,
        # before native table construction; no purity or missing effects inferred.
        from .definition_call_boundaries import PreparedRegionCalls
        prepared_calls={}
        for index,r in enumerate(type_regions.values()):
            prepared=PreparedRegionCalls(current,policy_generation.units(r['start'],r['end']),before_policies[index])
            prepared_calls[(r['start'],r['end'])]=prepared
            before_policies[index]=prepared.policy
            after_policies[index]={**after_policies[index],'function_summaries':prepared.policy['function_summaries']}
        generation_result=scopes.with_region_generation(before_policies,after_policies,dll,current.raw,subject_binding["context"]["load_address"],produce_generation,prepared_calls=prepared_calls)
    else:generation_result=produce_generation()
    writer,native,producer_records,producer_descriptors,join_allocation_before,join_allocation_after,before_join,after_join,outputs,context_updates,reader_seeds,summary_changed=generation_result
    for _, _, out in outputs[1:]:
        if not type_edit:require_closed_queries(out, _imports(before_join) + _imports(after_join))
    if type_edit:
        for output in outputs:
            if output.effects.parts['before']!=output.effects.parts['after']:
                raise scopes.WiderAnalysisRequired('type rename changed modeled effects or opaque barriers')
            if not _equal([r for r in output.native['baseline_dependencies'] if r['kind']==15],
                    [r for r in output.native['candidate_dependencies'] if r['kind']==15]):
                raise scopes.WiderAnalysisRequired('type rename changed summary lookup closure')
    from . import source_symbol_program as symbols
    canonical=symbols.GROUP in groups
    bundles=outputs
    projected=[bundle.canonical(current) for bundle in bundles] if canonical else [None]*len(outputs)
    owned_control={}
    if canonical:
        for result in projected:owned_control.update(result['owned_output']['control_dependencies'])
    symbol_updates={};symbol_removed=[];symbol_delta=0;expression_before={}
    if canonical:
        for result in projected:
            symbol_updates.update(result['uses']);symbol_removed.extend(result['removed_uses']);symbol_delta+=result['use_delta']
            expression_before.update(result['expression_dependencies'])
    spans = [(r["start"], r["end"]) for r, _, _ in outputs]
    source_before = {}
    emitted_units={};model_contributions=[]
    if contextual:
        for site,size in recipe['call_target_sites']:
            _,descriptor,_,(_,head)=symbols.source_unit_at(current,site)
            if head['source_size']!=size or head['kind']!='instruction':
                raise scopes.WiderAnalysisRequired('call target accepted head changed')
            ck=primary.key(0,site) if primary_source else f"00000000:{site//groups['source_selections'].get('page_size',cc.PAGE):08x}"
            source_before[ck]=descriptor
    source_updates = {}
    model_before = {}
    old_expr = []
    new_expr = []
    dependencies=None if primary_source else groups["source_dependency_rows"]
    dep_changes={};dependency_delta=0
    model_kinds={9,10,11,12,13,15,17} if contextual else MODEL
    for (r, selected, out),result in zip(outputs,projected,strict=True):
        old_expr += result['baseline_expressions'] if result is not None else out["baseline_globals"]["expressions"]
        new_expr += result['candidate_expressions'] if result is not None else out["candidate_globals"]["expressions"]
        emitted=([{**row,'instruction_definition':instruction} for row,instruction in zip(out['instructions'],result['instructions'],strict=True)] if result is not None else out['instructions'])
        if primary_source:
            for before,after in zip(selected,emitted,strict=True):
                from .source_identifier_records import adopt_instruction
                emitted_units[before['source_offset']]=adopt_instruction(dict(before),after) if result is None else {**before,'instruction_definition':after['instruction_definition']}
        else:
            for before, after in zip(selected, emitted, strict=True):
                chunk_key = f"00000000:{before['source_offset'] // groups['source_selections'].get('page_size', cc.PAGE):08x}"
                descriptor = groups["source_selections"]["chunks"][chunk_key]
                source_before[chunk_key] = descriptor
                rows = work.copy(current._chunk("source_selections", descriptor))
                if len(rows) != 1:
                    raise scopes.WiderAnalysisRequired("mixed region source cell")
                if result is None and 'identifier_contribution' in before:
                    from .source_identifier_records import adopt_instruction
                    rows[0][1]=adopt_instruction(work.copy(before),after)
                else:
                    rows[0][1] = {**before,"instruction_definition": after["instruction_definition"]}
                source_updates[chunk_key] = {
                    **descriptor,
                    **cc._put(current.store.root, rows),
                }
        old_rows = _model(out["baseline_dependencies"], r["start"], r["end"],model_kinds)
        new_rows = _model(out["candidate_dependencies"], r["start"], r["end"],model_kinds)
        if primary_source:
            model_contributions.append((r['start'],r['end'],old_rows,new_rows))
            continue
        for offset in sorted({v["consumer"] for v in old_rows + new_rows}):
            prefix = f"00000000:{offset:08x}:"
            matched = []
            for occurrence in range(8):
                ck = prefix + str(occurrence)
                descriptor = dependencies["chunks"].get(ck)
                if descriptor is None:
                    break
                rows = current._chunk("source_dependency_rows", descriptor)
                matched.append((ck, descriptor, rows))
                model_before[ck] = descriptor
            actual = [v for _, _, rows in matched for v in rows if v["kind"] in model_kinds]
            expected = [v for v in old_rows if v["consumer"] == offset]
            if not _equal(actual, expected):
                raise scopes.WiderAnalysisRequired(
                    "owned converged model differs from baseline"
                )
            candidate = [v for v in new_rows if v["consumer"] == offset]
            if contextual:
                if not matched:raise scopes.WiderAnalysisRequired('new source observation needs owned site admission')
                # Existing site cells retain their ordered identities, including
                # complete-empty reservations. Replace the whole converged
                # multiset; do not invent one support/refcount per value.
                dependency_delta+=len(candidate)-len(actual)
                for index,(ck,descriptor,rows) in enumerate(matched):
                    values=[v for v in rows if v['kind'] not in model_kinds]+(candidate if index==0 else [])
                    if rows!=values:dep_changes[ck]={**descriptor,**cc._put(current.store.root,work.copy(values)),'count':len(values)}
                continue
            if len(candidate) != len(actual):
                raise scopes.WiderAnalysisRequired(
                    "model shape needs broader ownership"
                )
            by_kind = {}
            for v in candidate:
                by_kind.setdefault(v["kind"], []).append(v)
            for ck, descriptor, rows in matched:
                values = []
                for v in rows:
                    values.append(
                        by_kind[v["kind"]].pop(0) if v["kind"] in MODEL else v
                    )
                if rows != values:
                    dep_changes[ck] = {
                        **descriptor,
                        **cc._put(current.store.root, work.copy(values)),
                    }
    changes = {}
    if type_edit:
        mutations.append(policies.prepare_replace(current,'custom_structs',[r for r in type_policy['custom_structs'] if r['name']==new_type_name],[r for r in type_rows if r['name']==type_name]))
        mutations.append(policies.prepare_replace(current,'entry_register_seeds',type_policy['entry_register_seeds'],type_seed_rows))
    elif call_edit:
        # Preserve the existing declaration order, including unrelated contracts.
        replaced = [
            new_contract if r.get("entry_offset") == call_target else r
            for r in summaries
        ]
        prepared=policies.prepare_replace(current,'function_summaries',replaced,summaries)
        if logical:mutations.append(prepared)
        else:changes['policy/function_summaries']=prepared.materialize(current)
    else:
        prepared=policies.prepare_replace(current,'entry_register_seeds',policy['entry_register_seeds'],before_seeds)
        if logical:mutations.append(prepared)
        else:changes['policy/entry_register_seeds']=prepared.materialize(current)
    if canonical:
        symbol_group=groups[symbols.GROUP]
        policy_key='function_summaries' if call_edit else 'entry_register_seeds'
        from . import definition_policy_records as policy_records
        if policy_records.require(current,[policy_key]):
            header=policy_records.changed_header(symbol_group['header'],changes)
        else:
            value=current._borrow_value('policy/'+policy_key,group=changes['policy/'+policy_key])
            header=symbols.policy_header(symbol_group['header'],{policy_key:value})
        changes[symbols.GROUP]={**symbol_group,
            'header':header,
            'chunks':symbol_group['chunks'].changed(symbol_updates,symbol_removed),
            'use_count':symbol_group['use_count']+symbol_delta,'count':symbol_group['count']+symbol_delta}
    if primary_source:
        prepared,expected_sites=primary.prepare_replace(current,emitted_units,old_expr,new_expr,working_set=policy_generation.working_set)
        if logical:mutations.append(prepared)
        else:changes[primary.GROUP]=prepared.materialize(current)
        source_before.update(expected_sites)
        source_updates=prepared.updates if logical else {k:changes[primary.GROUP]['chunks'].get(k) for k in changes[primary.GROUP]['chunks'].changed_keys(groups[primary.GROUP]['chunks'])}
        prepared,model_before=primary.prepare_observations(current,model_contributions,model_kinds,working_set=policy_generation.working_set)
        if logical:mutations.append(prepared)
        else:changes[primary.PROOFS]=prepared.materialize(current)
    else:
        changes["source_selections"] = {
            **groups["source_selections"],
            "chunks": groups["source_selections"]["chunks"].changed(source_updates),
        }
        changes["source_dependency_rows"] = {
            **dependencies,
            'count':dependencies['count']+dependency_delta,
            "chunks": dependencies["chunks"].changed(dep_changes),
        }
        changes["source_globals/expressions"] = replace_expressions(
            current, old_expr, new_expr, work
        )
    if not logical:changes.update(scopes._diagnostic_withdrawal(current, [], work))
    else:
        from .definition_mutation_batch import scalar_replacement
        header=dict(current.value('source_dependencies'))
        header.update(policy_sha256=None,component_bound=True,scope_epoch_identity=dc.sha(dc.canonical(groups['source_scope_epoch'])))
        mutations.append(scalar_replacement(current,'source_dependencies',header))
    new_record = work.copy(record)
    new_record["region_storage"]["contribution"] = semantic_storage(native["storage"])
    new_record["region_storage"]["effects"] = writer.effects.parts['after']
    if type_edit:
        def renamed_definition(definition):
            from .definition_policy_records import region_selectors
            return {**definition,'native_type_order':[new_type_name if n==type_name else n for n in recipe['namespace']],
                'policy_inputs':{'schema':'accepted-region-policy-v1','selectors':region_selectors(definition['start'],definition['end'],
                    [new_type_name if n==type_name else n for n in recipe['namespace']],definition['calls'])}}
        new_record['region_storage']['namespace']=[new_type_name if n==type_name else n for n in recipe['namespace']]
        new_record['region_storage']['region']=renamed_definition(recipe['region'])
        new_record['region_storage']['readers']={k:renamed_definition(v) for k,v in recipe['readers'].items()}
        from .definition_mutation_batch import proof_contribution
        replace_proof(scopes.PREFIX+type_name,None)
        next_frontier={**type_frontier,**{kind:{k:renamed_definition(v) for k,v in type_frontier.get(kind,{}).items()} for kind in ('regions','input_only')}}
        replace_proof(scopes.PREFIX+new_type_name,{**type_record,'name':new_type_name,'region_type_frontier':next_frontier})
        for rk,r in (type_regions|type_input_only).items():
            if rk==type_frontier['writer']:continue
            previous=type_inputs[rk]
            following={**previous,'input_roles':[{**s,'struct_name':new_type_name} if s.get('struct_name')==type_name else s for s in previous.get('input_roles',[])]}
            definition=(type_frontier['regions']|type_frontier.get('input_only',{}))[rk]
            if 'policy_selectors' in following:following['policy_selectors']=renamed_definition(definition)['policy_inputs']['selectors']
            if rk in type_input_only and 'control_subject' in following:
                basis=work.copy(definition['control_document'])
                selected=policies.selection(current,definition['policy_inputs']['selectors'])
                basis['policy'].update(selected)
                basis['policy']['custom_structs']=type_policy['custom_structs']
                basis['policy']['entry_register_seeds']=[{**s,'struct_name':new_type_name} if s.get('struct_name')==type_name else s for s in selected['entry_register_seeds']]
                following['control_subject']=scopes.control_subject(basis,policy_generation.units(r['start'],r['end']),following.get('calls',[]),native_call_inputs=following.get('native_call_inputs'))
            replace_proof(scopes.ROUTINES+rk,following)
            producer_descriptors[scopes.ROUTINES+rk]=groups[scopes.ROUTINES+rk]
    if 'proof_generation' not in record:
        # The ordinary control certificate follows the current input roles too.
        mini = work.copy(recipe["control_document"])
        # The legacy control certificate is a derived digest. Its DTO is request
        # owned; authoritative definitions stay at their primary keyed roots.
        mini['policy'].update({k:policy[k] for k in ('custom_structs','entry_register_seeds','function_summaries')})
        from . import definition_policy_records as policy_records
        selected=policy_records.selection(current,recipe['region']['policy_inputs']['selectors'])
        mini['policy']['seeded_code_entrypoints']=selected['seeded_code_entrypoints']
        # Proofs consume proposed PRIMARY records, not a proposed owner-root ID.
        # Borrow the affected delta over the authenticated parent. Only the atomic
        # publisher builds a durable root; persisting here creates unreachable
        # intermediate roots and pulls their routing pages into the final read set.
        effective=groups.proposed(changes) if not logical else None
        # Consume the actual staged primary order, not a replacement-in-place DTO:
        # a renamed author ID may receive a new ordinal at the same callable target.
        selected_after=policy if logical else policy_records.selection(current,recipe['region']['policy_inputs']['selectors'],groups=effective)
        mini['policy'].update(selected_after)
        if contextual:
            from .definition_policy_records import semantic_entry
            for view in context_updates:
                view['entry_definition']=bind_region(view['entry_definition'],effective)
                reader_key=scopes.ROUTINES+f"{view['start']:08x}"
                producer_descriptors[reader_key]=groups[reader_key]
                before_reader=current._borrow_value(reader_key)
                next_reader={**before_reader,'input_roles':view['inputs'],'entry_import':semantic_entry(context_updates)}
                if 'policy_selectors' in next_reader:
                    next_reader=policy_records.bind_proof(next_reader,effective)
                changes[reader_key]=cc._group(current.store.root,['source_routine_boundaries',f"{view['start']:08x}"],next_reader)
            changes['source_routine_inputs']=cc._group(current.store.root,['source_routine_inputs'],context_updates)
            effective=effective.proposed(changes)
        if not logical:new_record['region_storage']['region']=bind_region(recipe['region'],effective)
        if primary_source:
            control_units=[primary.unit(primary.read(current,d)) for d in source_before.values()
                           if start<=d['start']<end]
            new_record['control_subject']=scopes.control_subject(mini,control_units,record['calls'],native_call_inputs=record.get('native_call_inputs'))
        else:
            new_record["control_subject"] = scopes.control_subject(
                mini,
                [
                    v
                    for _, v in sum(
                        [
                            current._chunk("source_selections", d)
                            for d in source_before.values()
                        ],
                        [],
                    )
                    if start <= v["source_offset"] < end
                ],
                record["calls"],
                native_call_inputs=record.get('native_call_inputs'),
            )
        new_record["input_roles"] = new_roles
        if logical:mutations.append(scalar_replacement(current,key,new_record))
        else:changes[key] = cc._group(current.store.root, ['source_routine_boundaries', f'{start:08x}'], new_record)
    else:
        new_record['input_roles']=new_roles
        replace_proof(key,new_record)
    if logical and comments:raise scopes.WiderAnalysisRequired('mixed regional authored comments need keyed annotation claims')
    if comments:
        comment_rows = work.copy(current._borrow_value("policy/entry_comments"))
        from .definition_comment_edit import set_comment

        for offset, text in comments:
            set_comment(comment_rows, offset, text)
        changes["policy/entry_comments"] = cc._group(
            current.store.root, ["policy", "entry_comments"], comment_rows
        )

    producer_inputs={scopes.ROUTINES+f"{r['start']:08x}":r for r in recipe['readers'].values()}
    producer_claims={} if 'proof_generation' in record else {name:owned_record_claim(current,name,producer_inputs.get(name)) for name in producer_descriptors}

    def guard(_base, live):
        if 'proof_generation' in record:
            from .definition_generation_proof import require
            try:require(live,record['proof_generation'])
            except ValueError as error:raise cc.DefinitionDependencyConflict(['affected generation input']) from error
            # Canonical generation claims cover member ownership, all policy
            # selectors/absence, metadata leaves and producer domains. External
            # inferred callees retain their independently authenticated import.
            imported_ids=set()
            for output in outputs:
                for imported in getattr(output,'call_inputs',()):
                    identity=(imported.entry,imported.identity)
                    if identity in imported_ids:continue
                    imported_ids.add(identity)
                    try:imported.require_current(live)
                    except ValueError as error:raise cc.DefinitionDependencyConflict(['accepted native callee input']) from error
            return
        if type_edit:
            if live.value(scopes.PREFIX+type_name)!=type_record or policies.row(live,'custom_structs',new_type_name) is not None:
                raise cc.DefinitionDependencyConflict(['type consumer ownership/namespace'])
            if policies.selected(live,'entry_register_seeds','type:'+type_name+':')!=type_seed_rows:
                raise cc.DefinitionDependencyConflict(['type input consumers'])
            for name in (type_name,new_type_name):
                if policies.selected(live,'custom_structs','ref:'+name+':') or policies.selected(live,'function_summaries','type:'+name+':'):
                    raise cc.DefinitionDependencyConflict(['type shared consumers'])
            try:AffectedRegionGeneration(live,generation_definitions)
            except scopes.WiderAnalysisRequired as error:raise cc.DefinitionDependencyConflict(['type region input']) from error
            for definition in type_frontier.get('input_only',{}).values():
                try:check_retained_type_outputs(live,definition)
                except ValueError as error:raise cc.DefinitionDependencyConflict(['retained type output']) from error
        checked_source_inputs=set()
        for output in outputs:
            source_input=getattr(output,'source_inputs',None)
            if source_input is not None and not source_input.canonical and id(source_input) not in checked_source_inputs:
                checked_source_inputs.add(id(source_input))
                from .definition_physical_policy import check_namespace
                try:check_namespace(live,source_input.namespace)
                except ValueError as error:raise cc.DefinitionDependencyConflict(['physical source namespace']) from error
                if any(live.manifest['groups'][primary.GROUP]['chunks'].get(k)!=d for k,d in source_input.site_descriptors.items()):
                    raise cc.DefinitionDependencyConflict(['accepted source import'])
            for imported in getattr(output,'call_inputs',()):
                try:imported.require_current(live)
                except ValueError as error:raise cc.DefinitionDependencyConflict(['accepted native callee input']) from error
        if primary_source and {k:live.manifest['groups'][primary.PROOFS].get(k) for k in observation_contract}!=observation_contract:
            raise cc.DefinitionDependencyConflict(['native observation scope/absence'])
        if any({'root':token(live.manifest['groups'].get(name)),'order':live.manifest['groups'].get(name,{}).get('order')}!=expected for name,expected in owned_control.items()):
            raise cc.DefinitionDependencyConflict(['owned control contribution'])
        if call_edit and (call_key not in live.manifest["groups"] or owned_record_claim(live,call_key) != call_record_descriptor):
            raise cc.DefinitionDependencyConflict(["call import ownership"])
        if call_edit and live.manifest['groups']['policy/function_summaries']['chunks'].get(callable_name)!=callable_name_before:
            raise cc.DefinitionDependencyConflict(['callable definition namespace'])
        if live.manifest["header"] != current.manifest["header"]:
            raise cc.DefinitionDependencyConflict(["canonical region owner"])
        if canonical:
            if live.manifest['groups'][symbols.GROUP]!=groups[symbols.GROUP]:
                raise cc.DefinitionDependencyConflict(['canonical source imports'])
            if primary_source:primary.verify_sites(live,expression_before)
        moved = [] if 'proof_generation' in record else [n for n, v in fixed_current(recipe,live).items()
                 if token(live.manifest["groups"].get(n)) != v]
        if moved:
            raise cc.DefinitionDependencyConflict(["region control/effects: " + ", ".join(moved)])
        if contextual and live.manifest['groups'].get('source_routine_inputs')!=groups['source_routine_inputs']:
            raise cc.DefinitionDependencyConflict(['accepted caller/reader context'])
        if any(
            n in live.manifest["groups"]
            for n in (
                "source_record_views",
                "source_routine_inputs",
                "source_expression_ownership",
            ) if not (contextual and n=='source_routine_inputs')
        ):
            raise cc.DefinitionDependencyConflict(["overlapping source interpretation"])
        if any(
            scopes.seed_rows(live, *span) != rows for span, rows in reader_seeds.items()
        ):
            raise cc.DefinitionDependencyConflict(["reader entry roles"])
        # Positive and absent keyed inputs are part of the atomic publication
        # read set, including readers whose joined boundary is unchanged.
        for definition in (recipe['region'],*recipe['readers'].values(),*(v['entry_definition'] for v in context_views)):
            try:require_region_input(live,definition)
            except scopes.WiderAnalysisRequired as error:
                raise cc.DefinitionDependencyConflict(['region policy dependency']) from error
        for n, d in (() if 'proof_generation' in record else producer_descriptors.items()):
            if n not in live.manifest["groups"] or owned_record_claim(live,n,producer_inputs.get(n))!=producer_claims[n]:
                raise cc.DefinitionDependencyConflict(["storage contribution"])
        if scopes.seed_rows(live, start, end) != before_seeds:
            raise cc.DefinitionDependencyConflict(["region input roles"])
        if any(
            live.manifest["groups"]["policy/custom_structs"]["chunks"].get(n) != d
            for n, d in expected_types.items()
        ):
            raise cc.DefinitionDependencyConflict(["region types"])
        for group_name, expected in (
            (primary.GROUP if primary_source else "source_selections", source_before),
            (primary.PROOFS if primary_source else "source_dependency_rows", model_before),
        ):
            if any(
                live.manifest["groups"][group_name]["chunks"].get(k) != d
                for k, d in expected.items()
            ):
                raise cc.DefinitionDependencyConflict(["region output cell"])

    guard.publication_inputs=('accepted-generation-v1',record['proof_generation']) if 'proof_generation' in record else ('owned-region-storage-v3',subject_binding,recipe,expected_types,observation_contract,type_record,type_seed_rows,
        before_seeds,reader_seeds,producer_descriptors,producer_claims,source_before,model_before,expression_before,
        groups[symbols.GROUP] if canonical else None,owned_control,call_key if call_edit else None,call_record_descriptor,
        groups.get('source_routine_inputs') if contextual else None,callable_name if call_edit else None,callable_name_before if call_edit else None,
        [(o.source_inputs.namespace,o.source_inputs.site_descriptors) for o in outputs if getattr(o,'source_inputs',None) is not None and not o.source_inputs.canonical])
    allocation_after = scopes.native_allocation_snapshot(dll)
    source_reads = sorted(
        {
            offset
            for (name, _), read in objects.row_reads.items()
            if name in ("source_selections",primary.GROUP)
            for offset in read["source_offsets"]
        }
    )
    selected_offsets = {
        u["source_offset"] for _, selected, _ in outputs for u in selected
    }
    emitted_offsets = {
        u["source_offset"] for _, _, o in outputs for u in o["instructions"]
    }
    row_counts = {}
    for (name, _), read in objects.row_reads.items():
        row_counts[name] = row_counts.get(name, 0) + read["rows"]
    profile = {
        "scope": "owned_region_storage_outputs",
        "summary_changed": summary_changed,
        "owned_outputs": [result["owned_output"] for result in projected if result is not None],
        "affected_regions": spans,
        "ordinary_work": {
            "whole_owner_document_materialized": False,
            "copied_definition_bytes": work.copied,
            "selected_input_work":None if source_inputs is None else source_inputs.work,
            "typed_working_input":None if policy_generation.working_set is None else dict(policy_generation.working_set.work),
            "native_input_allocator":{"calls":input_allocation_after.calls-allocation_before.calls,"requested_bytes":input_allocation_after.requested_bytes-allocation_before.requested_bytes},
            "distinct_semantic_owners_reopened": 1,
            "source_selections_replanned": len(source_updates),
            "affected_region_nodes": len(emitted_offsets & selected_offsets),
            "unrelated_region_nodes": len(emitted_offsets - selected_offsets),
            "affected_definition_rows": len(set(source_reads) & selected_offsets),
            "unrelated_definition_rows": len(set(source_reads) - selected_offsets),
            "source_rows_read": source_reads,
            "component_rows_read": row_counts,
            "native_allocation_instrumentation": bool(
                allocation_before.enabled and allocation_after.enabled
            ),
            "native_allocation_requested_bytes": allocation_after.requested_bytes
            - allocation_before.requested_bytes,
            "native_allocation_calls": allocation_after.calls - allocation_before.calls,
            "native_join_allocator":{"calls":join_allocation_after.calls-join_allocation_before.calls,"requested_bytes":join_allocation_after.requested_bytes-join_allocation_before.requested_bytes},
            "native_lookup_extent_bytes": sum(
                o["lookup_extent_bytes"] for _, _, o in outputs
            ),
            "native_work": [
                {
                    k: v
                    for k, v in o.items()
                    if k
                    not in (
                        "instructions",
                        "baseline_dependencies",
                        "candidate_dependencies",
                        "baseline_globals",
                        "candidate_globals",
                        "canonical_programs",
                    )
                }
                for _, _, o in outputs
            ],
            "canonical_capture_work":[work for result in projected if result is not None for work in result['native_capture_work']],
            "allocation_limits": "All explicit project C allocation requests during native reconciliation including policy parse, both solves, projection, serialization and joins; not external libc/Python allocation or RSS. Component rows and copied JSON bytes are separate.",
        },
    }
    pending.update(reconciliation=profile, scope=profile["scope"])
    certificate=symbols._SelectedSourceProof(current,changes,{},guard) if canonical else None
    if logical:
        from .definition_mutation_batch import MutationBatch
        guard.owned_region_outputs=tuple(outputs)
        declarations={'before':[],'after':[]};declaration_blocks=[]
        if type_edit:
            from .definition_append_current import canonical_declaration,declaration_key
            declarations={'before':[canonical_declaration(r,type_rows) for r in native['baseline_globals']['declarations'] if r.get('nominal_type_plus_one') and type_rows[r['nominal_type_plus_one']-1]['name']==type_name],
                'after':[canonical_declaration(r,policy['custom_structs']) for r in native['candidate_globals']['declarations'] if r.get('nominal_type_plus_one') and policy['custom_structs'][r['nominal_type_plus_one']-1]['name']==new_type_name]}
            declaration_blocks=[{k:[declaration_key(r) for r in v] for k,v in declarations.items()}]
        proof_keys=([scopes.PREFIX+new_type_name]+[scopes.ROUTINES+rk for rk in type_inputs] if type_edit else [key])
        affected_proof=None
        if generation_replacements:
            from .definition_generation_proof import GenerationReplacement
            affected_proof=GenerationReplacement(current,record['proof_generation'],generation_replacements,groups=mutations)
        changed=current.publish_batch(MutationBatch.prepare(current,mutations,
            {'source':source_before,'observations':model_before,'inputs':guard.publication_inputs},
            reconcile=guard,native_results=outputs,affected_proof=affected_proof,
            semantic={'declarations':declarations,'declaration_order_blocks':declaration_blocks,
                'policy_order_blocks':{'policy/custom_structs':[{'before':[type_name],'after':[new_type_name]}]} if type_edit else {},
                'proof_keys':proof_keys,'authored':authored}))
    else:
        changed = cc.ScopedComponentUpdate(current, changes, {}, objects=objects, inventory_ignored=None,
            reconcile=guard,_source_proof=certificate).commit()
    profile["seconds"] = time.perf_counter() - began
    pending.update(
        outcome="accepted",
        result_revision=changed.revision,
        seconds=profile["seconds"],
        reconciled_components=changed.commit_profile["reconciled_components"],
    )
    changed.intent_details = authored
    return changed
