"""Primary region-generation evidence on the existing append authority.

Participants own semantic contributions; one generation owns shared claims.
Member routes are namespace/membership records, not independently rebound
certificates. No history search, mutable cache or second store is involved.
"""
import copy,hashlib
from pathlib import Path
from . import definition_resources as resources,definition_policy_records as policies
from . import definition_checkpoint as dc

_SOURCE=Path(__file__);_SHA=hashlib.sha256(_SOURCE.read_bytes()).hexdigest()
def _auth():resources.read(_SOURCE,sha256=_SHA,category='tool-source')

SCHEMA='accepted-project-generation-v1'
MEMBER='accepted-generation-member-v1'
PREFIX='source_region_generation/'
MARKER='proof_generation'


def pointer(generation,name):return {'schema':MEMBER,'generation':generation,'member':name}
def is_pointer(value):return isinstance(value,dict) and value.get('schema')==MEMBER


def _project(reads,selectors):
    families={}
    for family,selection in selectors.items():
        source=reads['families'][family]
        families[family]={**({'empty_object':source['empty_object']} if 'empty_object' in source else {}),
            'keys':{k:source['keys'][k] for k in selection['keys']},
            'prefixes':{k:source['prefixes'][k] for k in selection['prefixes']}}
    return {'schema':reads['schema'],'families':families}


def _selectors(views):
    return {family:{kind:sorted({key for view in views.values() for key in view[family][kind]})
        for kind in ('keys','prefixes')} for family in policies.FAMILIES}


def encode(current,records,*,update=None,before=None):
    """Bind a complete owned replacement AFTER semantic output, once.

    Source/model records remain separately addressable primary leaves. This
    record binds their meanings, not copies of their payload or old templates.
    """
    _auth()
    from . import definition_region_storage as regions,definition_owned_program as owned
    from .definition_append_current import sk
    views={};dependency_names=set();cells={};header=current.manifest['header']
    binding=regions.binding(header)
    # In this admitted class native capture owns every nominal declaration and
    # body import. The cold enumeration is an output projection; keyed type
    # inputs and actual binding imports below own its semantic dependencies.
    # Retain the old conservative family claim when capture is incomplete.
    coverage=current.value('append_coverage')
    nominal_output=(any('region_type_frontier' in value for value in records.values()) and
        coverage.get('schema')=='accepted-native-nominal-coverage-v1' and
        coverage.get('state')=='complete' and coverage.get('binding')==
            {k:binding[k] for k in ('member','input','context','backend_sha256')})
    def policy_view(selectors):
        identity=dc.sha(dc.canonical(selectors))
        if identity in views and views[identity]!=selectors:raise ValueError('ambiguous generation selector')
        views[identity]=selectors;return identity
    def compact(value):
        if isinstance(value,list):return [compact(v) for v in value]
        if not isinstance(value,dict):return value
        result={}
        for key,item in value.items():
            if key in (MARKER,'control_subject','control_document'):continue
            if key=='binding' and isinstance(item,dict):
                if any(binding.get(k)!=v for k,v in item.items()):raise ValueError('generation participant binding differs')
                result[key]={'generation_binding':sorted(item)}
            elif key in ('dependencies','fixed') and isinstance(item,dict):
                names=sorted(n for n in item if n not in {'policy/'+f for f in policies.FAMILIES} and n!='source_scope_epoch'
                    and not (nominal_output and n=='source_globals/declarations'))
                dependency_names.update(names);result[key]={'generation_dependencies':names}
            elif key=='proof' and isinstance(item,dict):
                # Actual consumers retain native counts; canonical owned facts
                # are primary. The duplicated diagnostic dependency rows retire.
                result[key]={k:v for k,v in item.items() if k!='dependencies'}
            elif key=='policy_inputs':
                if item.get('schema')!='accepted-region-policy-v1' or 'selectors' not in item:raise ValueError('unknown generation policy')
                result[key]={'schema':item['schema'],'generation_policy':policy_view(item['selectors'])}
            elif key=='policy_reads':continue
            elif key=='policy_selectors':result['generation_policy']=policy_view(item)
            else:result[key]=compact(item)
        return result
    members={name:compact(value) for name,value in records.items()}
    type_members=[value for value in records.values() if 'region_type_frontier' in value]
    if type_members:
        if len(type_members)!=1:raise ValueError('generation needs one complete nominal consumer frontier')
        frontier=type_members[0]['region_type_frontier']
        if frontier.get('state')!='complete':raise ValueError('unknown generation consumer closure')
        definitions=frontier['regions']|frontier.get('input_only',{})
        # A readonly entry may leave the storage type's consumer closure and
        # join another nominal subject. It remains owned by this generation;
        # the paired producer, not a copied storage template, supplies it.
        from . import definition_type_scopes as scopes
        definitions=dict(definitions)
        for name,value in records.items():
            if name.startswith(scopes.PREFIX) and 'region_type_frontier' not in value and not scopes.complete_frontier(value):
                raise ValueError('unknown mixed nominal contribution')
            if name.startswith(scopes.ROUTINES) and scopes.complete_frontier(value):
                key=name[len(scopes.ROUTINES):]
                if key not in definitions:
                    definitions[key]={**value,'source_owner':current.owner}
        if any(name.startswith(scopes.ROUTINES) and name[len(scopes.ROUTINES):] not in definitions for name in records):
            raise ValueError('unowned mixed generation participant')
        type_names=[value['name'] for name,value in records.items() if name.startswith(scopes.PREFIX)]
    else:
        from . import definition_type_scopes as scopes
        if not records or not all(scopes.complete_frontier(value) for value in records.values()):
            raise ValueError('unknown scalar generation coverage')
        definitions={name[len(scopes.ROUTINES):]:{**value,'source_owner':current.owner}
            for name,value in records.items() if name.startswith(scopes.ROUTINES)}
        if not definitions:raise ValueError('scalar generation has no owned regions')
        type_names=[value['name'] for name,value in records.items() if name.startswith(scopes.PREFIX)]
    # Complete consumer membership, including absence of new outside readers,
    # belongs to the SAME generation as its source contributions.
    for type_name in type_names:
        global_type={family:{'keys':[],'prefixes':[]} for family in policies.FAMILIES}
        global_type['custom_structs']['prefixes']=['ref:'+type_name+':']
        global_type['entry_register_seeds']['prefixes']=['type:'+type_name+':']
        global_type['function_summaries']['prefixes']=['type:'+type_name+':']
        policy_view(global_type)
    for key,definition in definitions.items():
        name='source_routine_boundaries/'+key
        if name not in records or definition['source_owner']!=current.owner:raise ValueError('omitted generation participant')
        # Readonly members already own their selected label namespace, even
        # while the nominal type frontier supplies their region definition.
        for group in (owned.GROUP,owned.PROOFS,*(() if type_members and not scopes.complete_frontier(records[name]) else ('source_globals/labels',))):
            selected=cells.setdefault(group,{})
            for start,end in scopes.source_spans(definition):
                for prefix in policies.interval_prefixes(start,end):
                    selected['00000000:'+prefix.removesuffix(':')]={}
    from .definition_append_current import rk
    prefixes=[rk(current.owner,group,prefix) for group,spans in cells.items() for prefix in spans]
    selected=update.ranges(prefixes,before.source_selection,closed=True) if update is not None else current.store.select_ranges(current.tree,prefixes)
    for group,spans in cells.items():
        stem=rk(current.owner,group,'')
        for coordinate in spans:
            found={}
            for key,ref in selected.items(current.store,current.tree,rk(current.owner,group,coordinate)):
                current.store.primary_header(key,ref)  # actual header remains in fresh-byte guard
                found[key[len(stem):]]=ref.meaning.hex()
            spans[coordinate]=found
    dependencies={name:current.manifest['groups'].dependency_identity(name) for name in sorted(dependency_names)}
    inputs=policies.AcceptedPolicyInputs(current,_selectors(views),update=update,before=None if before is None else before.policy_inputs)
    reads=policies.bind_reads(current.manifest['groups'],_selectors(views),inputs=inputs)
    return {'schema':SCHEMA,'state':'complete','binding':binding,'members':members,
        'claims':{'policy':reads,'views':views,'dependencies':dependencies,'cells':cells,
            'observation_header':{k:current.manifest['groups'][owned.PROOFS].get(k) for k in ('schema','complete','scope')},
            'producer_fields':current.record('append_policy_fields','$'),
            'coverage':current.record('append_coverage','$'),
            'absent_groups':{name:current.store.get(current.tree,sk(current.owner,name))
                for name in ('source_record_views','source_routine_inputs','source_expression_ownership')}}}


class GenerationReader:
    """One exact-root/frame handle to the authoritative generation record."""
    def __init__(self,current,name):
        _auth()
        from .definition_append_current import rk,sk,group_values
        self.store,self.tree,self.owner,self.frame=current.store,current.tree,current.owner,resources.current()
        self.name=name;key=rk(current.owner,name,'$')
        self.selection=current.store.select(current.tree,(key,sk(current.owner,name)))
        reference=self.selection.find(current.store,current.tree,key)
        if reference is None:raise ValueError('generation record missing')
        self.identity=reference.meaning.hex()
        outer=current.store.get(current.tree,key,selection=self.selection)
        from .definition_append_store import PrimaryRecord
        if not isinstance(outer,PrimaryRecord) or 'alias_of' in outer['header']:raise ValueError('generation primary value kind differs')
        self.record=outer['body']
        if current.store.get(current.tree,sk(current.owner,name),selection=self.selection)!=group_values(current.owner,name,{})[sk(current.owner,name)]:
            raise ValueError('generation primary family missing/changed')
        if (set(self.record)!={'schema','state','binding','members','claims'} or
            self.record.get('schema')!=SCHEMA or self.record.get('state')!='complete' or
            set(self.record['claims'])!={'policy','views','dependencies','cells','observation_header','producer_fields','coverage','absent_groups'}):
            raise ValueError('unknown generation record')
        self.checked=False
    def _scope(self,current):
        if (resources.current() is not self.frame or current.store is not self.store or current.tree!=self.tree or current.owner!=self.owner):
            raise ValueError('generation exact root/lifetime differs')
    @property
    def marker(self):return {'name':self.name,'meaning':self.identity}
    def member(self,current,name):
        self._scope(current)
        if name not in self.record['members']:raise ValueError('generation member absent')
        claims=self.record['claims'];marker=self.marker
        def expand(value):
            if isinstance(value,list):return [expand(v) for v in value]
            if not isinstance(value,dict):return value
            if set(value)=={'generation_binding'}:return {k:self.record['binding'][k] for k in value['generation_binding']}
            if set(value)=={'generation_dependencies'}:return {k:claims['dependencies'][k] for k in value['generation_dependencies']}
            result={}
            for key,item in value.items():
                if key=='generation_policy':
                    if item not in claims['views']:raise ValueError('missing generation policy view')
                    selectors=claims['views'][item]
                    result['policy_selectors']=selectors;result['policy_reads']=_project(claims['policy'],selectors)
                elif key=='policy_inputs' and 'generation_policy' in item:
                    if item['generation_policy'] not in claims['views']:raise ValueError('missing generation policy view')
                    selectors=claims['views'][item['generation_policy']]
                    result[key]={'schema':item['schema'],'selectors':selectors,'reads':_project(claims['policy'],selectors),MARKER:marker}
                else:result[key]=expand(item)
            return result
        return {**expand(self.record['members'][name]),MARKER:marker}
    def require(self,current,marker):
        self._scope(current)
        if marker!=self.marker:raise ValueError('generation evidence changed')
        if self.checked:return
        from .definition_region_storage import binding
        from .definition_append_current import mk,sk,rk,group_values
        from . import definition_owned_program as owned
        if self.record['binding']!=binding(current.manifest['header']):raise ValueError('generation canonical owner changed')
        claims=self.record['claims']
        namespace={}
        for name in self.record['members']:
            expected=group_values(current.owner,name,pointer(self.name,name))
            namespace.update({key:expected[key] for key in (sk(current.owner,name),rk(current.owner,name,'$'))})
        namespace.update({sk(current.owner,name):value for name,value in claims['absent_groups'].items()})
        selection=current.store.select(current.tree,namespace)
        if any(current.store.get(current.tree,key,selection=selection)!=value for key,value in namespace.items()):
            raise ValueError('generation membership/negative producer namespace changed')
        if current.record('append_policy_fields','$')!=claims['producer_fields'] or current.record('append_coverage','$')!=claims['coverage']:
            raise ValueError('generation producer coverage changed/unknown')
        selectors={f:{k:list(v[k]) for k in ('keys','prefixes')} for f,v in claims['policy']['families'].items()}
        self.policy_inputs=policies.AcceptedPolicyInputs(current,selectors)
        policies.checked_selections(current,[_project(claims['policy'],view) for view in claims['views'].values()],inputs=self.policy_inputs)
        for name,expected in claims['dependencies'].items():
            if name not in current.manifest['groups'] or current.manifest['groups'].dependency_identity(name)!=expected:
                raise ValueError('generation shared dependency changed: '+name)
        prefixes=[route(current.owner,group,prefix) for group,spans in claims['cells'].items() for prefix in spans for route in (rk,)]
        self.source_selection=current.store.select_ranges(current.tree,prefixes)
        for group,spans in claims['cells'].items():
            stem=rk(current.owner,group,'')
            for prefix,expected in spans.items():
                actual={}
                for key,ref in self.source_selection.items(current.store,current.tree,rk(current.owner,group,prefix)):
                    current.store.primary_header(key,ref)
                    actual[key[len(stem):]]=ref.meaning.hex()
                if actual!=expected:raise ValueError('generation owned primary/absence changed')
        if {k:current.manifest['groups'][owned.PROOFS].get(k) for k in ('schema','complete','scope')}!=claims['observation_header']:
            raise ValueError('generation observation coverage unknown/changed')
        self.checked=True


def reader(current,name):
    # Typed operation ownership, never a global cross-request cache. A reader
    # owns exactly one generation and checks the exact root/frame on every use.
    holders=getattr(current,'_generation_readers',None)
    if holders is None:holders={};current._generation_readers=holders
    if name not in holders:holders[name]=GenerationReader(current,name)
    return holders[name]


def resolve(current,value,*,name):
    if not is_pointer(value):return value
    if set(value)!={'schema','generation','member'} or value['member']!=name:raise ValueError('malformed/wrong generation member')
    return reader(current,value['generation']).member(current,value['member'])


def require(current,marker):reader(current,marker['name']).require(current,marker)


def consolidate_admission(current,records):
    """Fresh complete admission only. Existing data is neither scanned nor migrated."""
    from .definition_append_current import group_values
    result={};owned_members={}
    for name,record in list(records.items()):
        frontier=record.get('region_type_frontier')
        if not frontier:continue
        gid=PREFIX+frontier['writer']
        names=[name,*('source_routine_boundaries/'+key for key in frontier['regions']|frontier.get('input_only',{}))]
        if any(member in owned_members for member in names):raise ValueError('overlapping generation producer ownership')
        owned_members.update({member:gid for member in names})
        members={member:records[member] for member in names}
        generation=encode(current,members)
        result.update(group_values(current.owner,gid,generation))
        for member in members:result.update(group_values(current.owner,member,pointer(gid,member)))
    # Closed scalar participants already have one native producer contract.
    # Connect overlapping type/entry ownership once at admission; no live scan
    # or independent graph is persisted or reconstructed during an edit.
    from . import definition_type_scopes as scopes
    candidates={name:record for name,record in records.items() if name.startswith(scopes.PREFIX)
        and scopes.complete_frontier(record) and name not in owned_members}
    while candidates:
        name,record=candidates.popitem();members={name:record};starts={r['start'] for r in record['roots']}
        changed=True
        while changed:
            changed=False
            for other,value in list(candidates.items()):
                roots={r['start'] for r in value['roots']}
                if roots&starts:
                    members[other]=candidates.pop(other);starts|=roots;changed=True
        names=[scopes.ROUTINES+f'{start:08x}' for start in sorted(starts)]
        if (not names or any(n not in records or n in owned_members or not scopes.complete_frontier(records[n])
                or 'region_storage' in records[n] or 'entry_import' in records[n] for n in names)):
            continue # unknown/other producer ownership retains conservative analysis
        members.update({n:records[n] for n in names});gid=PREFIX+'scalar_'+f'{min(starts):08x}'
        result.update(group_values(current.owner,gid,encode(current,members)))
        for member in members:
            owned_members[member]=gid;result.update(group_values(current.owner,member,pointer(gid,member)))
    # A complete native caller/entry set can own semantic propagation even
    # when the type has other, unrelated consumers. Do not manufacture a
    # global type certificate from that local contribution.
    pending={name:value for name,value in records.items() if name.startswith(scopes.ROUTINES)
        and value.get('participant_set') and scopes.complete_frontier(value) and name not in owned_members}
    while pending:
        name,value=pending.popitem();members={name:value};sites=set(scopes.source_spans(value))
        for other,record in list(pending.items()):
            if sites & set(scopes.source_spans(record)):
                members[other]=pending.pop(other);sites.update(scopes.source_spans(record))
        gid=PREFIX+'participants_'+f"{min(v['start'] for v in members.values()):08x}"
        result.update(group_values(current.owner,gid,encode(current,members)))
        for member in members:
            owned_members[member]=gid;result.update(group_values(current.owner,member,pointer(gid,member)))
    return result


def update(current,changes,replacements):
    """Replace members and shared claims once, after the one semantic reducer."""
    from .definition_append_current import AppendCurrent,group_values,sk,rk,mk
    by_generation={};remaining={}
    for name,after in replacements.items():
        spec=current.store.get(current.tree,sk(current.owner,name))
        before=current.record(name,'$') if spec is not None else None
        if is_pointer(before):by_generation.setdefault(before['generation'],{})[name]=after
        elif after is not None and MARKER in after:by_generation.setdefault(after[MARKER]['name'],{})[name]=after
        else:remaining[name]=after
    result=dict(changes);records_by_generation={}
    for gid,updated in by_generation.items():
        owner=reader(current,gid);owner.require(current,owner.marker)
        records={name:owner.member(current,name) for name in owner.record['members']}
        for name,after in updated.items():
            if after is None:
                records.pop(name,None)
                for key in (sk(current.owner,name),rk(current.owner,name,'$'),mk(current.owner,name,'$')):result[key]=None
            else:
                records[name]=after
                if name not in owner.record['members']:
                    result.update(group_values(current.owner,name,pointer(gid,name)))
        records_by_generation[gid]=records
    # One affected semantic tree is shared by binding and final publication.
    # Reapplying all leaf updates would rebuild the same paths a second time.
    staged=current.store.stage(result,tree=current.tree,with_witness=True)
    tree=staged.tree
    proposed=AppendCurrent(current.store,tree,current.owner,current.store.bound_source)
    proofs={}
    for gid,records in records_by_generation.items():
        following=encode(proposed,records,update=staged,before=reader(current,gid))
        proofs.update(group_values(current.owner,gid,following))
        from .definition_routine_index import append_changes
        proofs.update(append_changes(current,gid,reader(current,gid).record,following))
    return proposed,proofs,remaining



class GenerationReplacement:
    """The reducer's complete participant delta and one authenticated parent.

    Pointer membership and new-name absence are checked together. The owned
    semantic generation replaces per-member GroupMutation certificates.
    """
    def __init__(self,current,marker,replacements,*,groups=(),adoptions=None):
        from .definition_append_current import rk,sk,group_values
        self.frame=resources.current();self.marker=resources.freeze(marker)
        self.replacements=resources.freeze(replacements)
        self.owner=current.owner;self.store=current.store;self.base=current.root_binding
        owner=reader(current,marker['name']);owner.require(current,marker)
        self.members=set(owner.record['members'])
        self.groups=tuple(groups)
        self.actual_records={}
        self.protected={id(group) for group in self.groups}
        for name,value in replacements.items():
            if name not in self.members and (value is None or value.get(MARKER)!=marker):raise ValueError('new participant lacks owning generation')
        self.namespace={};self.validated_tree=None
        for name in set(replacements)-self.members:
            prior=(adoptions or {}).get(name)
            if prior is not None and (current.value(name)!=prior or is_pointer(current.record(name,'$'))):
                raise ValueError('generation adoption preimage differs')
            expected=group_values(current.owner,name,prior) if prior is not None else {}
            self.namespace.update({key:expected.get(key) for key in (sk(current.owner,name),rk(current.owner,name,'$'))})
    def require(self,current):
        if resources.current() is not self.frame or current.owner!=self.owner or current.store.data!=self.store.data:
            raise ValueError('generation replacement owner/lifetime differs')
        if self.validated_tree is current.tree:return
        owner=reader(current,self.marker['name']);owner.require(current,self.marker)
        selection=current.store.select(current.tree,self.namespace)
        for key,expected in self.namespace.items():
            if current.store.get(current.tree,key,selection=selection)!=expected:
                from .definition_components import DefinitionDependencyConflict
                raise DefinitionDependencyConflict(['generation membership/absence'])
        # Borrow the existing selected frontier. Every used r-value is still
        # authenticated at the CURRENT physical ref; unchanged frame objects
        # avoid routing/parse/serialization again. A moved/repacked ref reads
        # and authenticates independently before old native output can compose.
        from .definition_append_current import rk
        for group in self.groups:
            if group.frame is not self.frame or group.pin!=self.base or group.logical_expected is None:
                raise ValueError('generation changed-leaf ownership differs')
            wanted={rk(current.owner,group.path,key):expected for key,expected in group.logical_expected.items()}
            source=group.path in owner.record['claims']['cells']
            selection=owner.source_selection if source else current.store.select(current.tree,wanted)
            actual_records={}
            for key,expected in wanted.items():
                ref=selection.find(current.store,current.tree,key)
                actual=current.store.get(current.tree,key,selection=selection) if ref is not None else None
                actual_records[key]=actual
                if actual!=expected:raise ValueError('generation consumed before-value changed')
                local=key.rsplit('\x1f',1)[1]
                pair=group.records.get(local)
                if pair is not None and pair['before']!=group.typed_before(local,actual):
                    raise ValueError('generation typed before/absence differs')
            self.actual_records[group.path]=actual_records
        self.validated_tree=current.tree
    def protects(self,group):return id(group) in self.protected
    def check_records(self,current,name,old,new):
        """The same exact parent values authorize encoding, not a second walk."""
        self.require(current)
        from .definition_append_current import sk,ok
        if name not in self.actual_records:raise ValueError('unowned replacement family')
        actual=self.actual_records[name];special={sk(current.owner,name),ok(current.owner,name)}
        for key,value in old.items():
            if key not in special and (key not in actual or actual[key]!=value):
                raise ValueError('generation typed before-record or alias differs')
        for key in new.keys()-old.keys():
            if key not in special and (key not in actual or actual[key] is not None):
                raise ValueError('generation new record/namespace collision')
    def metadata(self,current,group,key):
        self.require(current)
        owner=reader(current,self.marker['name'])
        for prefix,rows in owner.record['claims']['cells'][group].items():
            if key.startswith(prefix):
                if key not in rows:return None
                from .definition_append_current import rk
                return current.store.metadata(current.tree,rk(current.owner,group,key),selection=owner.source_selection)
        raise ValueError('changed leaf outside generation metadata coverage')
    def publish(self,current,changes):
        self.require(current)
        proposed,proofs,unowned=update(current,changes,self.replacements)
        if unowned:raise ValueError('unowned generation replacement')
        return proposed,proofs


def unbound_member_replacement(current,name,before,after):
    """Low-level typed replacement, preserving evidence instead of refreshing it.

    Ordinary reducers use GenerationReplacement. Direct metadata/fault controls
    must be able to write an invalid/stale contribution and observe refusal;
    this codec never blesses it by rebinding shared claims.
    """
    from .definition_append_current import group_values,sk,rk,mk
    raw=current.record(name,'$')
    if not is_pointer(raw):raise ValueError('not a generation member')
    owner=reader(current,raw['generation'])
    if owner.member(current,name)!=before:raise ValueError('generation member preimage differs')
    replacement=copy.deepcopy(owner.record)
    def without_marker(value):
        if isinstance(value,dict):return {k:without_marker(v) for k,v in value.items() if k!=MARKER}
        if isinstance(value,list):return [without_marker(v) for v in value]
        return value
    result={}
    if after is None:
        replacement['members'].pop(name)
        result.update({key:None for key in (sk(current.owner,name),rk(current.owner,name,'$'),mk(current.owner,name,'$'))})
    else:
        def changed_only(old,new,stored):
            if old==new:return stored
            if isinstance(old,dict) and isinstance(new,dict) and isinstance(stored,dict):
                if any(key in stored for key in ('generation_binding','generation_dependencies','generation_policy')):
                    return without_marker(new) # keep changed/stale evidence literal; never rebind
                return {key:(changed_only(old[key],value,stored.get(key)) if key in old else without_marker(value))
                    for key,value in new.items() if key!=MARKER}
            return without_marker(new)
        replacement['members'][name]=changed_only(before,after,replacement['members'][name])
    result.update(group_values(current.owner,owner.name,replacement))
    from .definition_routine_index import append_changes
    result.update(append_changes(current,owner.name,owner.record,replacement))
    return result
