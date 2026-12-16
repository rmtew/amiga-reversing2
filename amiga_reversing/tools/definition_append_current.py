"""Logical accepted-record views for the opt-in append primary.

Only semantic records, relationships, and named presentation order are stored.
Component descriptors/ranks are derived call-boundary DTOs, never primary data.
"""
import copy,hashlib
from pathlib import Path
from collections.abc import Mapping
from . import definition_checkpoint as dc,definition_components as cc,definition_resources as resources
from .definition_append_store import AppendStore,canonical,Extent,PrimaryRecord
from .definition_group_index import MetadataMap
from . import definition_policy_records as policies,definition_owned_program as owned

_SOURCE=Path(__file__);_SOURCE_SHA=hashlib.sha256(_SOURCE.read_bytes()).hexdigest()
SEP='\x1f'
FAMILY_SCHEMA='accepted-program-family-v2'
def rk(owner,group,key):return owner+SEP+'r'+SEP+group+SEP+key
def mk(owner,group,key):return rk(owner,group,key)  # metadata is the primary entry header
def sk(owner,group):return owner+SEP+'g'+SEP+group
def ok(owner,group):return owner+SEP+'o'+SEP+group

def digest(value):return hashlib.sha256(canonical(value)).hexdigest()

class Descriptor(dict):pass

class Capability:
    def __init__(self,store,tree,owner):self.store,self.tree,self.owner=store,tree,owner
    def __str__(self):return str(self.store.root)+':'+self.owner+':'+(str(self.tree.offset)+':'+self.tree.digest.hex() if isinstance(self.tree,Extent) else 'prepared:'+str(id(self.tree)))
    def read_logical(self,descriptor):return descriptor.cap.current._chunk(descriptor.group,descriptor)

class LogicalMap(MetadataMap):
    def __init__(self,current,name,spec):
        self.current,self.name,self.spec=current,name,spec
        self.root=current.cap;self.groups=False;self.index=self
        self.legacy=None;self.domain=None;self.typed=False
    @property
    def descriptor(self):
        sub=self.current.store.subtree(self.current.tree,rk(self.current.owner,self.name,''))
        return {'format':'append-selected-family-v1','meaning':digest([self.spec['mode'],self.spec['header'],sub.meaning.hex() if sub else None])}
    def __contains__(self,key):return self.current.access.metadata(self.current.tree,mk(self.current.owner,self.name,key)) is not None
    def __iter__(self):
        base=mk(self.current.owner,self.name,'')
        return (k[len(base):] for k in self.current.store.keys(self.current.tree,base))
    def __len__(self):return self.spec['key_count']
    def __getitem__(self,key):
        selection=self.current.access
        m=selection.metadata(self.current.tree,mk(self.current.owner,self.name,key))
        if m is None:raise KeyError(key)
        return self.selected_descriptor(key,m,selection)
    def selected_descriptor(self,key,m,selection):
        """Borrow an already authenticated selected header, not another route."""
        result=Descriptor({**m,'ordinal':0,'sha256':m['logical_record_meaning'],'size':m['record_bytes']})
        if self.name=='policy/seeded_code_entrypoints':result['ordinal']=int(m.get('alias_of',key).rsplit(':',1)[1],16)
        result.cap=self.current.cap;result.group=self.name;result.key=key
        result.selection=selection
        if 'scope_key' in result:
            target=result.pop('scope_key');result['scope']=[target,0] if target else None
        if self.spec['mode']=='cells':result['program_order_identity']=self.spec['order_identity']
        return result
    def prefix_items(self,prefix):
        base=mk(self.current.owner,self.name,prefix)
        for key,m in self.current.access.metadata_items(self.current.tree,base):
            local=key[len(mk(self.current.owner,self.name,'')):]
            yield local,self.selected_descriptor(local,m,self.current.access)
    def floor(self,key):
        result=self.current.access.floor(self.current.tree,mk(self.current.owner,self.name,key))
        base=mk(self.current.owner,self.name,'')
        return self[result[len(base):]] if result and result.startswith(base) else None
    def __eq__(self,other):
        if isinstance(other,LogicalMap):return self.name==other.name and self.current.owner==other.current.owner and self.descriptor==other.descriptor
        return dict(self)==other
    def changed_keys(self,other):
        base=rk(self.current.owner,self.name,'')
        return [k[len(base):] for k in self.current.store.diff(self.current.tree,other.current.tree,base)]
    def claim_descriptor(self,key):
        d=self[key]
        return {**{k:v for k,v in d.items() if k not in ('ordinal','sha256','size','record_bytes','source_symbol_rows','scope')},'scope_key':d.get('scope',[None])[0] if d.get('scope') else None}
    def changed(self,*a,**k):raise ValueError('accepted primary changes require the shared generation')
    def with_value(self,*a,**k):raise ValueError('component index writer retired for accepted primary')
    def __deepcopy__(self,memo):return dict(self)

class Groups(Mapping):
    def __init__(self,current):self.current=current;self.cache={}
    def __iter__(self):
        base=self.current.owner+SEP+'g'+SEP
        return (key[len(base):] for key in self.current.store.keys(self.current.tree,base))
    def __len__(self):return len(list(iter(self)))
    def selected_names(self,predicate):return [k for k in self if predicate(k)]
    def dependency_identity(self,name,**kw):
        spec=self.current.access.get(self.current.tree,sk(self.current.owner,name))
        if spec is None:raise KeyError(name)
        if spec.get('schema')!=FAMILY_SCHEMA:raise ValueError('fresh keyed append family required; no layout adapter')
        return LogicalMap(self.current,name,spec).descriptor['meaning']
    def __getitem__(self,name):
        if name in self.cache:return self.cache[name]
        if name=='source_policy_inputs':return self.current.authority()
        spec=self.current.access.get(self.current.tree,sk(self.current.owner,name))
        if spec is None:raise KeyError(name)
        if spec.get('schema')!=FAMILY_SCHEMA:raise ValueError('fresh keyed append family required; no layout adapter')
        group={**spec['header'],'logical_records':True,'logical_mode':spec['mode']}
        if spec['mode']=='scalar':group['object']=LogicalMap(self.current,name,spec)['$']
        else:group['chunks']=LogicalMap(self.current,name,spec)
        self.cache[name]=group;return group

class AppendCurrent(cc.CurrentDefinitions):
    @property
    def access(self):return self.store.read_set(self.tree)
    def __init__(self,store,tree,owner,source):
        resources.read(_SOURCE,sha256=_SOURCE_SHA,category='tool-source')
        self.store,self.tree,self.owner=store,tree,owner
        self._authority=self.access.get(tree,'@authority') or {}
        if getattr(store,'bound_authority',self._authority)!=self._authority:
            raise cc.DefinitionDependencyConflict(['input/tool authority'])
        if self.tool_authority is not None:resources.current().bind_tool_authority(self.tool_authority)
        self.cap=Capability(store,tree,owner);self.cap.current=self
        self.root_binding=store.binding(tree);self.revision=self.root_binding.revision
        self.original=source.path;self.raw=source.read_bytes()
        if self.access.get(tree,owner+SEP+'layout')!=FAMILY_SCHEMA:raise ValueError('fresh keyed append layout required; no compatibility adapter')
        header=self.access.get(tree,owner+SEP+'header')
        if header is None:raise ValueError('append canonical owner was not admitted')
        expected=header.get('disk_owner_binding')
        if expected is not None and expected!={'input_revision':getattr(store,'input_revision',None),'owner':owner}:
            raise ValueError('append canonical disk input binding changed')
        if header['context']['load_address']!=source.load_address or header['context']['entry_address']!=source.entrypoint:
            raise ValueError('append source context changed')
        store.authenticate_originals()
        if hashlib.sha256(self.raw).hexdigest()!=header['input']['sha256']:raise ValueError('append original changed')
        dc.cb.native_backend_identity(dc.ROOT)
        if dc.cb.native_backend_identity(dc.ROOT)['sha256']!=header['backend_sha256']:raise ValueError('append tool changed')
        resources.read(self.original,sha256=header['input']['sha256'],category='original-input')
        self.manifest={'schema':'append-logical-subject-v1','header':header,'groups':Groups(self),'revision':self.revision}
        from .definition_binding_program import require_source_imports
        require_source_imports(header.get('source_imports',[]))
        self._loaded={};self._prepared_root=False
    @property
    def owner_revision(self):
        return self.store.subtree(self.tree,self.owner+SEP).meaning.hex()
    @property
    def tool_authority(self):return self._authority.get('tool_authority')
    @property
    def input_authority(self):return self._authority.get('input_authority')
    def publish_batch(self,batch):return _publish_batch(self,batch)
    def prepare_update(self,document,*,ignore_groups=(),remove_groups=(),compose_groups=(),objects=None,owned_bodies=None,accepted_preimage=None):
        from .definition_mutation_batch import MutationBatch
        if objects is not None:raise ValueError('append generation cannot consume physical object staging')
        if set(compose_groups)-{'policy/entry_comments'}:raise ValueError('unsupported generation composition')
        batch=MutationBatch.complete_generation(self,document,owned_bodies,ignored=ignore_groups,removed=remove_groups)
        return PreparedGeneration(self,batch)

    def _comment_update(self,offset,text,expected_revision,*,mode):
        if expected_revision!=self.revision:raise ValueError('stale_revision')
        from .definition_mutation_batch import MutationBatch
        from .definition_comment_edit import set_comment
        name='policy/entry_comments';key=owned.key(0,offset)
        if self.manifest['groups'][name]['logical_mode']!='rows':raise ValueError('keyed annotation admission required')
        descriptor=self.manifest['groups'][name]['chunks'].get(key)
        before=[self.record(name,key,descriptor=descriptor)] if descriptor is not None else []
        present=any(row['comment'] is not None for row in before)
        if present!=(mode!='add'):raise ValueError('comment presence changed')
        cell=owned.at(self,offset)[2]
        if cell[1]!=offset:raise ValueError('comment source boundary changed')
        after=copy.deepcopy(before);set_comment(after,offset,text)
        key=owned.key(cell[0],cell[1])
        batch=MutationBatch.prepare(self,(),{'source':[key]},
            annotations={'path':'policy/entry_comments','keys':[key],'before':before,'after':after,'source_claims':{key:None}},
            semantic={'declarations':{'before':[],'after':[]},'proof_keys':[],'authored':[]})
        return self.publish_batch(batch)
    def add_comment(self,*,offset,text,expected_revision):return self._comment_update(offset,text,expected_revision,mode='add')
    def replace_comment(self,*,offset,text,expected_revision):return self._comment_update(offset,text,expected_revision,mode='replace')
    def remove_comment(self,*,offset,expected_revision):return self._comment_update(offset,None,expected_revision,mode='remove')
    def update_review_fact(self,path,key,expected,replacement,*,source_keys=()):
        """A cold authored contribution; never a native conclusion or receipt log.

        One selected preimage and its source anchors survive preparation. The
        publisher checks them again on a moved parent and freshly seals bytes.
        Predicate reviews conservatively require their exact prepared parent.
        """
        from .definition_mutation_batch import MutationBatch
        from amiga_reversing.disasm.restoration_current_notes import binding
        note=path=='review_notes'
        if not note and not (path.startswith('predicate_reviews/') and key=='$'):
            raise ValueError('unsupported authored review contribution')
        if replacement is not None:
            if note:
                if replacement.get('schema')!='restore-current-review-note-v1' or replacement.get('note_id')!=key or replacement.get('binding')!=binding(self):
                    raise ValueError('review-note owner/identity mismatch')
            elif replacement.get('schema')!='restore-bounded-predicate-review-v1':
                raise ValueError('unsupported predicate contribution')
        actual=self.logical_claim(path,key)
        if (actual['body'] if actual is not None else None)!=expected:
            raise cc.DefinitionDependencyConflict(['authored review '+path+'/'+key])
        batch=MutationBatch.prepare(self,(),{},annotations={
            'path':path,'keys':[key],'before':([expected] if note and expected is not None else [] if note else expected),
            'after':([replacement] if note and replacement is not None else [] if note else replacement),
            'source_claims':dict.fromkeys(source_keys),'authored_review':True,'exact_parent':not note},
            semantic={'declarations':{'before':[],'after':[]},'proof_keys':[],'authored':[]})
        return self.publish_batch(batch)

    def update_review_note(self,note_id,expected,replacement,*,objects):
        if objects.written:raise ValueError('authored review must not stage component objects')
        row=replacement or expected
        keys=[owned.key(0,r['start']) for r in row.get('source_rows',())]
        return self.update_review_fact('review_notes',note_id,expected,replacement,source_keys=keys)

    def logical_namespace(self,name):return self.access.get(self.tree,self.owner+SEP+'namespace'+SEP+name)
    def authenticate_objects(self,*,definitions_only=False):
        # Explicit full/frozen validation only. Ordinary consumers select spans.
        return sum(len(canonical(value)) for _,value in self.store.items(self.tree,self.owner+SEP))
    def record(self,name,key,*,descriptor=None):
        selection=None
        if descriptor is not None:
            if descriptor.cap is not self.cap or descriptor.group!=name or descriptor.key!=key:raise ValueError('selected record owner/root differs')
            selection=descriptor.selection
        if selection is not None:
            ref=selection.find(self.store,self.tree,rk(self.owner,name,key))
            value=self.store.value(rk(self.owner,name,key),ref) if ref is not None else None
        else:value=self.access.get(self.tree,rk(self.owner,name,key))
        if value is None:raise KeyError(key)
        if not isinstance(value,PrimaryRecord):raise ValueError('accepted typed primary required')
        if 'alias_of' in value['header']:result=self.record(name,value['header']['alias_of'])
        else:
            result=value['body']
            if name=='source_globals/declarations' and declaration_key(result)!=key:raise ValueError('canonical declaration owner/key differs')
        if descriptor is not None and digest(result)!=descriptor['logical_record_meaning']:raise ValueError('selected proof/value meaning differs')
        from .definition_binding_program import resolve_record
        return resolve_record(self,name,result,value['header'])
    def logical_claim(self,name,key):return self.access.get(self.tree,rk(self.owner,name,key))
    def _chunk(self,name,descriptor):
        if hasattr(descriptor,'cap') and descriptor.cap is not self.cap:return descriptor.cap.current._chunk(name,descriptor)
        key=descriptor.key if hasattr(descriptor,'key') else descriptor['logical_record_key']
        value=self.record(name,key,descriptor=descriptor if isinstance(descriptor,Descriptor) else None)
        if not isinstance(descriptor,Descriptor):
            raw=self.logical_claim(name,key)
            if raw['header']['logical_record_meaning']!=descriptor['logical_record_meaning']:raise ValueError('logical record meaning changed')
        mode=self.manifest['groups'][name]['logical_mode']
        cc.observe_component_rows(name,descriptor['logical_record_meaning'],value)
        if mode in ('scalar','cells','proofs','control_sites'):return value
        rank=descriptor['ordinal'];rows=value if mode=='site_rows' else [value]
        if mode=='policy' and name.split('/')[-1] not in ('custom_structs','seeded_code_entrypoints'):return rows
        return [[rank+i,r] for i,r in enumerate(rows)]
    def value(self,name):
        if name=='source_policy_inputs':
            spec=self.access.get(self.tree,sk(self.owner,name))
            return copy.deepcopy(self.record(name,'$')) if spec is not None else self.authority()
        spec=self.access.get(self.tree,sk(self.owner,name))
        if spec is None:raise KeyError(name)
        if spec.get('schema')!=FAMILY_SCHEMA:raise ValueError('fresh keyed append family required; no layout adapter')
        if spec['mode']=='scalar':
            from .definition_generation_proof import resolve
            return copy.deepcopy(resolve(self,self.record(name,'$'),name=name))
        cold=self.cold_order(name,spec)
        rows={k:self.record(name,k) for k in cold['order']}
        values=list(rows.values())
        if spec['mode']=='site_rows':values=[r for rows_ in values for r in rows_]
        elif spec['mode']=='control_sites':
            expected=[(k,n) for k,vs in rows.items() for n in range(len(vs))]
            actual=[tuple(pair) for pair in cold['occurrences']]
            if sorted(actual)!=sorted(expected):raise ValueError('cold occurrence coverage differs')
            for key,vs in rows.items():
                if [n for k,n in actual if k==key]!=list(range(len(vs))):raise ValueError('cold order changed producer-local occurrence order')
            values=[rows[k][n] for k,n in actual]
        if name=='source_globals/declarations':
            types=self.value('policy/custom_structs') if any('nominal_type_name' in row for row in values) else []
            values=[native_declaration(row,types) for row in values]
        return copy.deepcopy(values)
    def cold_order(self,name,spec=None):
        spec=spec or self.access.get(self.tree,sk(self.owner,name))
        cold=self.access.get(self.tree,ok(self.owner,name))
        if cold is None or digest(cold)!=spec.get('order_identity'):raise ValueError('cold order identity differs')
        if len(cold['order'])!=len(set(cold['order'])):raise ValueError('duplicate cold primary identity')
        base=mk(self.owner,name,'');metadata=dict(self.access.metadata_items(self.tree,base))
        primaries={k[len(base):] for k,v in metadata.items() if 'alias_of' not in v}
        values_base=rk(self.owner,name,'')
        values={k[len(values_base):] for k in self.store.keys(self.tree,values_base)}
        if values!={k[len(base):] for k in metadata}:raise ValueError('cold primary/metadata ownership differs')
        if len(primaries)!=spec['primary_count'] or len(metadata)!=spec['key_count'] or primaries!=set(cold['order']):raise ValueError('cold order omits or invents primary ownership')
        return cold

    def _borrow_value(self,name,*,group=None):return self.value(name)
    def _iter_rows(self,name):return iter(self.value(name))
    def authority(self):
        marker=self.record('append_coverage','$')
        from . import definition_physical_policy as physical
        return {'owner_policy_schema':physical.SCHEMA,'binding':{k:self.manifest['header'][k] for k in ('input','backend_sha256','context')},
            'namespace_complete':self.access.get(self.tree,sk(self.owner,'source_globals/symbol_program')) is None,'nominal_coverage':marker,'policy_fields':self.record('append_policy_fields','$'),
            'source_authority':{owned.GROUP:{},owned.PROOFS:{}},'projection':{},'namespace_sources':{},'dependency_source':{}}
    def document(self):
        d=dict(self.manifest['header']);d.update(policy={},definitions={},source_globals={})
        for name in self.manifest['groups']:
            if name in ('source_policy_inputs',owned.GROUP,owned.PROOFS) or name.startswith(('append_','source_type_inputs/','source_routine_boundaries/','source_region_generation/')):continue
            parts=name.split('/');parent=d
            for k in parts[:-1]:parent=parent.setdefault(k,{})
            parent[parts[-1]]=self.value(name)
        if self.access.get(self.tree,sk(self.owner,'source_policy_inputs')) is not None:
            independent=self.record('source_policy_inputs','$')
            if independent.get('schema')=='accepted-independent-physical-inputs-v1':
                from amiga_reversing.disasm.restoration_owner_definitions import fingerprint
                independent={**independent,'schema':'restore-independent-data-policy-v1','projected_sha256':fingerprint(d['policy'])}
            d['source_policy_inputs']=independent
        cells=self.value(owned.GROUP);d['source_selections']=[owned.unit(c) for c in cells]
        d['source_globals']['expressions']=sorted(
            (e for c in cells for e in c[5]),key=owned.expression_order)
        rows=[dict(r) for c in self.value(owned.PROOFS) for r in c[3]]
        rows=owned.native_observation_types(rows,d['policy'].get('custom_structs',[]),self.owner)
        d['source_dependencies']={**d.get('source_dependencies',{}),'rows':rows}
        if d['source_dependencies'].pop('primary_contributions',None)=='accepted-physical-participant-v1':
            # Cold legacy interchange diagnostic only. Native per-site values
            # and keyed input claims remain the accepted proof authority.
            d['source_dependencies']['policy_sha256']=dc.sha(dc.canonical({k:v for k,v in d['policy'].items() if k!='entry_comments'}))
        d['admission_policy_sha256']=dc.sha(dc.canonical(d['policy']))
        d['source_definition_admission_sha256']=dc.sha(dc.canonical({k:d[k] for k in ('source_globals','source_selections','source_presentation')}))
        return dc.seal(d)
    def _fresh_export_subject(self,original):
        self.store.authenticate_originals()
        resources.read(original,sha256=self.manifest['header']['input']['sha256'],category='original-input');return self.raw
    def _source_snapshot(self,original):return self.document(),self._fresh_export_subject(original)


def declaration_producers(policy,presentation,owner):
    """Authored declarations and the native layout's derived size role."""
    from amiga_reversing.disasm.authored_subjects import require
    result={}
    for family,kind,field in (('target_equates',2,'name'),('rsset_layout_regions',3,'symbol')):
        for row in policy.get(family,[]):
            if row.get(field):result[kind,row[field]]={'definition_subject':require(row.get('authored_subject'),owner,family=family)}
    base=presentation.get('base_layout',{})
    for group in base.get('groups',[]) if policy.get('rsset_layout_regions') else ():
        slots=base.get('slots',[]);start,end=group['start_index'],group['end_index']
        if not 0<=start<end<=len(slots):raise ValueError('layout size role lacks complete slot ownership')
        names={s['layout_name'] for s in slots[start:end]}
        if len(names)!=1 or any(s['sizeof_symbol']!=group['sizeof_symbol'] for s in slots[start:end]):raise ValueError('layout size roles disagree')
        key=(3,group['sizeof_symbol'])
        if key in result:raise ValueError('authored and derived layout definition collide')
        result[key]={'definition_owner':['rsset-size',group['layout_kind'],next(iter(names))]}
    for observed in presentation.get('absolute_ranges',[]):
        if not observed.get('symbol_name'):continue
        key=(2,observed['symbol_name'])
        contribution={'definition_owner':['native-address',observed['owner_kind'],observed['start_address']],
                      '_literal_value':observed['start_address']}
        if key in result:
            if '_literal_value' in result[key] and result[key]['_literal_value']!=observed['start_address']:raise ValueError('conflicting native address definitions')
            result[key]={**result[key],'_literal_value':observed['start_address']}
        else:result[key]=contribution
    return result


def canonical_declaration(row,types,producers=None,*,required=False):
    if not row.get('nominal_type_plus_one'):
        result=dict(row)
        if producers is not None and row.get('kind') in (2,3):
            claim=producers.get((row['kind'],row.get('name')))
            if claim is None:
                if required:raise ValueError('declaration needs an authenticated producer or import')
            else:
                if '_literal_value' in claim:
                    literal=row.get('expression','');negative=literal.startswith('-');digits=literal[1:] if negative else literal
                    base=16 if digits.startswith('$') else 2 if digits.startswith('%') else 10
                    try:value=int(digits[1:] if base!=10 else digits,base)*(-1 if negative else 1)
                    except ValueError as error:raise ValueError('native address declaration lacks a literal value') from error
                    if value!=claim['_literal_value']:raise ValueError('native address declaration value differs from producer')
                result.update({k:v for k,v in claim.items() if k!='_literal_value'})
        return result
    if row.get('kind')!=3 or type(row['nominal_type_plus_one']) is not int or type(row.get('nominal_field_plus_one',0)) is not int or not 0<=row.get('nominal_field_plus_one',0)<=0xffffffff:raise ValueError('native declaration ownership unavailable')
    index=row['nominal_type_plus_one']-1
    if not 0<=index<len(types):raise ValueError('native declaration type ownership unavailable')
    result={k:v for k,v in row.items() if k!='nominal_type_plus_one'}
    result['nominal_type_name']=types[index]['name']
    if types[index].get('authored_subject') is not None:
        from amiga_reversing.disasm.authored_subjects import require
        result['nominal_subject']=copy.deepcopy(require(types[index]['authored_subject']))
    return result


def native_declaration(row,types):
    row={k:v for k,v in row.items() if k not in ('definition_subject','definition_owner')}
    if 'nominal_type_name' not in row:return dict(row)
    if row.get('kind')!=3 or type(row.get('nominal_field_plus_one',0)) is not int or not 0<=row.get('nominal_field_plus_one',0)<=0xffffffff:raise ValueError('canonical declaration ownership unavailable')
    names=[r['name'] for r in types]
    if 'nominal_subject' in row:
        from amiga_reversing.disasm.authored_subjects import resolve
        index,value=resolve(types,row['nominal_subject'])
        if value['name']!=row['nominal_type_name']:raise ValueError('declaration spelling differs from authored subject')
    else:
        if any(r.get('authored_subject') for r in types):raise ValueError('declaration lacks authored subject')
        if names.count(row['nominal_type_name'])!=1:raise ValueError('canonical declaration type owner absent/ambiguous')
        index=names.index(row['nominal_type_name'])
    result={k:v for k,v in row.items() if k not in ('nominal_type_name','nominal_subject')}
    result['nominal_type_plus_one']=index+1
    return result


def declaration_key(row):
    if 'definition_subject' in row:
        from amiga_reversing.disasm.authored_subjects import require
        subject=row['definition_subject'];require(subject,family=subject['producer']['family'])
        return 'd:a:'+subject['producer']['family']+':'+subject['id']
    if 'definition_owner' in row:return 'd:p:'+digest(row['definition_owner'])
    if 'nominal_subject' in row:
        from amiga_reversing.disasm.authored_subjects import require
        subject=require(row['nominal_subject'])
        return 'd:s:'+subject['id']+':'+f"{row.get('nominal_field_plus_one',0):08x}"
    if 'nominal_type_name' in row:return 'd:n:'+row['nominal_type_name'].encode().hex()+':'+f"{row.get('nominal_field_plus_one',0):08x}"
    from .definition_physical_policy import key
    return key('source_declarations',row)


def declaration_aliases(row,key):
    from .definition_physical_policy import aliases
    result=aliases('source_declarations',row,key)
    if 'nominal_type_name' in row:result.append('tn:'+row['nominal_type_name'].encode().hex()+'|'+key)
    return result


def stable_key(name,row):
    if name=='review_notes':return row['note_id']
    if name=='source_globals/labels':return owned.key(row.get('source_section_index',0),row.get('source_offset',0))
    if name=='source_globals/declarations':
        return declaration_key(row)
    if name in ('policy/data_block_layouts','policy/seeded_entities'):
        from .definition_physical_policy import key
        return key(name.split('/')[1],row)
    if name.startswith('policy/') and name.split('/')[1] in policies.FAMILIES:return policies.keys(name.split('/')[1],row,0)[0]
    if name in ('policy/entry_comments','policy/seeded_code_labels','policy/absolute_code_labels'):return owned.key(row.get('hunk') or 0,row['addr'])
    return digest(row)


def group_values(owner,name,value,mode=None,header=None,shape=None,*,metadata=None,symbol_base=None,current=None,binding_plan=None,definition_outputs=None):
    """Logical rows + semantic routing summaries, never component descriptors."""
    prior_metadata=metadata or {};result={};keys=[];order=[];metadata={}
    if mode is None:mode='rows' if isinstance(value,list) and value and all(isinstance(r,dict) for r in value) else 'scalar'
    if mode=='scalar':rows={'$':value}
    elif mode in ('cells','proofs'):rows={owned.key(v[0],v[1]):v for v in value}
    elif mode in ('site_rows','control_sites'):
        rows={}
        for ordinal,row in enumerate(value):
            k=owned.key(row.get('source_section_index',row.get('section_index',0)),row.get('source_offset',row.get('offset',0)))
            # Site owns the ordered multiset. Cross-site emission order is
            # stored once in the cold enumeration, never as producer identity.
            rows.setdefault(k,[]).append(row)
    else:rows={stable_key(name,row):row for row in value}
    if mode not in ('scalar','site_rows','control_sites') and len(rows)!=len(value):raise ValueError('ambiguous logical row identity: '+name)
    if mode=='cells' and symbol_base is None:
        symbol_base=max((e.get('source_symbol_row',-1) for c in value for e in c[5]),default=-1)+1
    for key,row in rows.items():
        result[rk(owner,name,key)]={'kind':'record','value':row};order.append(key);keys.append(key)
        m={'logical_record_key':key,'logical_record_meaning':digest(row),'record_bytes':len(canonical(row))}
        if mode=='scalar':m['complete_empty']=row is None or row==[] or row=={}
        if mode in ('cells','proofs'):m.update(start=row[1],end=row[1]+(row[2] if mode=='cells' else 1),count=1)
        if mode=='cells' and row[3]==1:
            m['source_site_size']=row[2]
            prior=prior_metadata.get(key,{})
            slots=prior.get('source_symbol_rows')
            if slots is None:
                slots={f"{e['kind']}:{e.get('operand_index',0)}":e['source_symbol_row'] for e in row[5] if 'source_symbol_row' in e}
                for n in range(4):slots.setdefault('1:'+str(n),symbol_base+(len(order)-1)*4+n)
            m['source_symbol_rows']=slots
        if mode=='policy':
            primary,aliases,desc=policies.entry(name.split('/')[1],row,0,lambda _: {},typed_consumers=True)
            m.update({k:v for k,v in desc.items() if k not in ('ordinal','sha256','size')})
            for alias in aliases:
                if rk(owner,name,alias) in result:raise ValueError('logical policy alias collision')
                result[rk(owner,name,alias)]={'kind':'alias','target':key};keys.append(alias)
                metadata[alias]={**m,'alias_of':key,'count':0}
        if name=='source_globals/labels':m.update(start=row[0].get('source_offset',0),end=row[0].get('source_offset',0)+1) if mode=='site_rows' else m.update(start=row.get('source_offset',0),end=row.get('source_offset',0)+1)
        if name=='source_globals/declarations' or name in ('policy/data_block_layouts','policy/seeded_entities'):
            from .definition_physical_policy import aliases,key as declkey
            family='source_declarations' if name=='source_globals/declarations' else name.split('/')[1]
            primary=declaration_key(row) if family=='source_declarations' else declkey(family,row)
            for alias in (declaration_aliases(row,primary) if family=='source_declarations' else aliases(family,row,primary)):
                if rk(owner,name,alias) in result:raise ValueError('ambiguous declaration/extent alias')
                result[rk(owner,name,alias)]={'kind':'alias','target':key};keys.append(alias);metadata[alias]={**m,'alias_of':key,'count':0}
        metadata[key]=m
    if name=='source_globals/labels':
        scope=None
        for key in sorted(order):
            row=rows[key][0] if mode=='site_rows' else rows[key]
            if row.get('name') and not row['name'].startswith('.') and '\\' not in row['name']:scope=key
            metadata[key]['scope_key']=scope
    from . import definition_binding_program as bindings
    bindings.finish(owner,name,rows,metadata,result,current=current,plan=binding_plan,definition_outputs=definition_outputs)
    for key,m in metadata.items():
        entry=result[rk(owner,name,key)]
        result[rk(owner,name,key)]=PrimaryRecord(m,None if entry['kind']=='alias' else entry['value'])
    if name=='review_notes':header={'path':[name],'kind':'ordered-list','scope_keys':'note_id','count':len(value)}
    h=header or {'path':name.split('/'),'kind':'value' if mode=='scalar' else 'paged-list','count':len(value) if mode!='scalar' else 1,'page_size':1}
    if mode=='policy':
        family=name.split('/')[1];h={**h,'policy_records':policies.SCHEMA,'scope_keys':{'custom_structs':'name','entry_register_seeds':'register-seed','function_summaries':'callable','seeded_code_entrypoints':'code-entry'}[family],'next_ordinal':len(value)}
    if name=='source_globals/declarations' or name in ('policy/data_block_layouts','policy/seeded_entities'):
        from .definition_physical_policy import ROWS
        h={**h,'physical_policy':ROWS,'scope_keys':'physical','next_ordinal':len(value)}
    if mode=='cells':h={**h,'path':[owned.GROUP],'schema':owned.SCHEMA,'page_size':1}
    if mode=='proofs':h={**h,'path':[owned.PROOFS],'schema':owned.SCHEMA,'page_size':1,'complete':True,'scope':shape}
    cold={'order':order}
    if mode=='control_sites':
        counters={};occurrences=[]
        for row in value:
            k=owned.key(row.get('source_section_index',row.get('section_index',0)),row.get('source_offset',row.get('offset',0)))
            n=counters.get(k,0);counters[k]=n+1;occurrences.append([k,n])
        cold['occurrences']=occurrences
    spec={'schema':FAMILY_SCHEMA,'mode':mode,'header':h,'key_count':len(keys),'primary_count':len(order)}
    if mode!='scalar':
        spec['order_identity']=digest(cold);result[ok(owner,name)]=cold
    result[sk(owner,name)]=spec
    if mode=='proofs':
        from .definition_physical_participant import contributions
        for key,row in rows.items():result.update(contributions(owner,key,row))
    from .definition_routine_index import append_contribution
    result.update(append_contribution(owner,name,value))
    return result


def generation_records(document,owned_bodies,raw,*,current=None):
    from amiga_reversing.disasm.authored_subjects import require_policy
    require_policy(document['policy'],document['member'],required=True)
    from . import definition_type_scopes as scopes,source_definition_records as sr
    from . import definition_binding_program as bindings
    binding_plan,binding_input=bindings.full_input(document,current)
    contribution=sr.require_owned_source_contribution(document,owned_bodies,binding_input[0])
    from .definition_routine_index import APPEND_SCHEMA
    owner=document['member'];records={owner+SEP+'routine_extent_schema':APPEND_SCHEMA,owner+SEP+'layout':FAMILY_SCHEMA,owner+SEP+'header':{k:document[k] for k in ('schema','member','source_revision','backend_sha256','input','context','disk_owner_binding') if k in document}}
    imports=bindings.source_imports(binding_plan)
    if imports:records[owner+SEP+'header']['source_imports']=imports
    def add(name,value,mode=None,header=None,shape=None):
        if name in ('definitions/spans','definitions/labels'):value=sorted(value,key=lambda r:(r.get('section_index',0),r['offset']))
        if name=='source_policy_inputs' and isinstance(value,dict) and value.get('schema')=='restore-independent-data-policy-v1':
            value={k:v for k,v in value.items() if k!='projected_sha256'}|{'schema':'accepted-independent-physical-inputs-v1'}
        records.update(group_values(owner,name,value,mode,header,shape,current=current,binding_plan=binding_plan))
    for family in ('policy','definitions','source_globals'):
        for name,value in document[family].items():
            if family=='source_globals' and name=='expressions':continue
            mode='rows' if (family,name) in (('source_globals','declarations'),('policy','data_block_layouts'),('policy','seeded_entities'),('policy','entry_comments'),('policy','seeded_code_labels'),('policy','absolute_code_labels')) else 'policy' if family=='policy' and name in policies.FAMILIES and isinstance(value,list) else 'control_sites' if family=='definitions' and name in ('facts','label_requests') else 'site_rows' if family=='definitions' and name in ('spans','labels') else 'site_rows' if (family,name)==('source_globals','labels') else None
            if (family,name)==('source_globals','declarations'):value=[canonical_declaration(row,document['policy'].get('custom_structs',[]),binding_plan.declaration_producers,required=True) for row in value]
            add(family+'/'+name,value,mode)
    for name in ('source_presentation',):add(name,document[name])
    for name in ('source_record_views','source_routine_inputs','source_expression_ownership','record_projection_inputs','source_policy_inputs'):
        if name in document:add(name,document[name])
    for name in ('review_notes',):
        if name in document:add(name,document[name])
    add('source_scope_epoch',{'schema':'accepted-routine-scope-epoch-v1','admitted_entry_inputs':dc.sha(dc.canonical(document['policy'].get('entry_register_seeds',[])))})
    records[bindings.marker(owner)]={'schema':bindings.SCHEMA,'coverage':'owned-sites-v1','global_names':'complete' if binding_plan.global_names_complete else 'unknown','imports':'owner-qualified','runtime_references':'complete_empty' if not document['policy'].get('manual_runtime_address_refs') else 'unknown'}
    values={}
    def keep(v):
        identity=digest(v);values[identity]=v;return {'sha256':identity,'size':len(canonical(v))}
    hot=owned.layout(document,keep,owned=owned_bodies);cold=owned.dependency_layout(document,keep)
    add(owned.GROUP,[values[d['sha256']] for d in hot['chunks'].values()],'cells')
    proof_cells=[]
    for descriptor in cold['chunks'].values():
        cell=values[descriptor['sha256']]
        proof_cells.append([*cell[:3],owned.canonical_observation_types(cell[3],document['policy'].get('custom_structs',[]),owner)])
    proof_sites={(v[0],v[1]) for v in proof_cells}
    for unit in document['source_selections']:
        point=(unit['section_index'],unit['source_offset'])
        if unit['kind']=='instruction' and point not in proof_sites:proof_cells.append([*point,True,[]])
    add(owned.PROOFS,proof_cells,'proofs',shape=[0,len(raw)])
    add('source_dependencies',{**{k:v for k,v in document.get('source_dependencies',{}).items() if k!='rows'},'primary_contributions':'accepted-physical-participant-v1','policy_sha256':None,'accepted_contribution':contribution})
    coverage,work=sr.nominal_frontier_coverage(document,binding_input=binding_input)
    add('append_coverage',coverage);add('append_policy_fields',sorted(document['policy']))
    inputs=scopes.capture(document,raw);boundaries=inputs.pop('__routines__',{})
    from .definition_region_storage import capture_type_consumers
    capture_type_consumers(document,raw,inputs,boundaries)
    # Store genuine native certificates; bind logical read sets after the initial
    # tree is staged, never copy component identities into the primary.
    for name,record in inputs.items():
        inventory=record.get('type_consumers')
        if inventory is not None:
            uses=work.get('nominal_uses',{}).get(name)
            inventory['declaration_uses']=uses
            if uses is None:inventory['state']='unknown'
        add(scopes.PREFIX+name,record)
    for key,record in boundaries.items():add(scopes.ROUTINES+key,record)
    return records


def admission_records(document,owned_bodies,raw):
    return generation_records(document,owned_bodies,raw)


def bind_captured_proofs(current,keys,*,entry_epoch=False,fresh_memory_report=False):
    """Bind only freshly produced native evidence to its logical inputs."""
    from . import definition_type_scopes as scopes
    result={}
    if entry_epoch:
        # The one canonical keyed primary, not a mutable admission-time list
        # digest or a chain token. Changed entry definitions must invalidate
        # unqualified old global scope proofs, including negative root claims.
        subtree=current.store.subtree(current.tree,rk(current.owner,'policy/entry_register_seeds',''))
        epoch={'schema':'accepted-routine-scope-epoch-keyed-v1','primary_meaning':subtree.meaning.hex() if subtree else None}
        if current.value('source_scope_epoch')!=epoch:
            result=group_values(current.owner,'source_scope_epoch',epoch)
            staged=current.store.stage(result,tree=current.tree)
            current=AppendCurrent(current.store,staged,current.owner,current.store.bound_source)
            diagnostics=current.value('source_dependencies')
            if diagnostics.get('component_bound'):
                diagnostics={**diagnostics,'scope_epoch_identity':dc.sha(dc.canonical(current.manifest['groups']['source_scope_epoch']))}
                result.update(group_values(current.owner,'source_dependencies',diagnostics))
    captured={name:current.value(name) for name in keys}
    selected=[r for r in captured.values() if scopes.complete_frontier(r) and 'region_storage' not in r and 'region_type_frontier' not in r]
    policy_inputs=label_inputs=None;dependency_inputs={}
    if selected:
        selectors={family:{kind:sorted({key for r in selected for key in r['policy_selectors'][family][kind]})
            for kind in ('keys','prefixes')} for family in policies.FAMILIES}
        policy_inputs=policies.AcceptedPolicyInputs(current,selectors)
        label_inputs=scopes.LabelBoundaryInputs(current.manifest['groups'],selected)
    for name,record in captured.items():
        if record.get('schema')=='accepted-type-declarations-v1':continue
        if 'region_type_frontier' in record:
            from .definition_region_storage import bind_region,retained_type_outputs,check_retained_type_outputs
            frontier=record['region_type_frontier']
            record={**record,'region_type_frontier':{**frontier,**{kind:{key:bind_region(value,current.manifest['groups']) for key,value in frontier.get(kind,{}).items()} for kind in ('regions','input_only')}}}
            for definition in record['region_type_frontier']['input_only'].values():
                if 'retained_outputs' in definition:check_retained_type_outputs(current,definition)
                else:definition['retained_outputs']=retained_type_outputs(current,definition)
            result.update(group_values(current.owner,name,record));continue
        inventory=record.get('type_consumers',{})
        if (name.startswith(scopes.PREFIX) and inventory.get('state')=='complete' and not record.get('roots') and
                not inventory.get('policy') and not inventory.get('outside_or_physical') and
                inventory.get('declaration_uses')==[] and not inventory.get('source_sites')):
            record={'schema':'accepted-type-declarations-v1','owner':current.owner,'name':name[len(scopes.PREFIX):],
                    'source_identity':scopes.declaration_source_identity(current),
                    'code_contribution':{'state':'complete_empty','count':0},'closed':False,'eligible':False}
            result.update(group_values(current.owner,name,record));continue
        if 'region_storage' in record:
            from . import definition_region_storage as regions
            recipe=dict(record['region_storage'])
            recipe['region']={**recipe['region'],'native_type_order':recipe['namespace']}
            recipe['readers']={k:{**v,'native_type_order':recipe['namespace']} for k,v in recipe['readers'].items()}
            if 'fixed' not in recipe:recipe['fixed']=regions.fixed_groups(current.manifest['groups'])
            recipe['region']=regions.bind_region(recipe['region'],current.manifest['groups'])
            recipe['readers']={k:regions.bind_region(v,current.manifest['groups']) for k,v in recipe['readers'].items()}
            record={**record,'region_storage':recipe}
        shared=scopes.complete_frontier(record) and 'region_storage' not in record
        record=policies.bind_proof(record,current.manifest['groups'],
            inputs=policy_inputs if shared else None,label_inputs=label_inputs if shared else None)
        shape=('policy_reads' in record,'label_reads' in record,scopes.complete_frontier(record))
        if shape not in dependency_inputs:dependency_inputs[shape]=scopes.dependencies(current.manifest['groups'],record=record)
        record={**record,'dependencies':dependency_inputs[shape]}
        if name.startswith(scopes.PREFIX):
            record['incoming_type_dependencies']=scopes.incoming_type_dependencies(current.manifest['groups'],name[len(scopes.PREFIX):])
        result.update(group_values(current.owner,name,record))
    if fresh_memory_report and 'memory_regions' in current.value('source_dependencies'):
        from .definition_allocation_inputs import bind_report
        prepared=AppendCurrent(current.store,current.store.stage(result,tree=current.tree),current.owner,current.store.bound_source)
        result.update(bind_report(prepared))
    return result


def selected_replacement(current,name,before,after,*,mode=None,order_rekeys=None,order_blocks=(),source_proof=None,record_proof=None,definition_outputs=None,binding_plans=None):
    """Replace keyed records; cold enumeration is touched only on membership/order changes."""
    spec=current.access.get(current.tree,sk(current.owner,name));mode=spec['mode'] if mode is None else mode
    if spec.get('schema')!=FAMILY_SCHEMA:raise ValueError('fresh keyed append family required')
    if mode=='scalar':
        from .definition_generation_proof import is_pointer,unbound_member_replacement
        if name.startswith(('source_type_inputs/','source_routine_boundaries/')) and isinstance(before,dict) and 'proof_generation' in before:
            return unbound_member_replacement(current,name,before,after)
        old=group_values(current.owner,name,before,mode)
        if current.logical_claim(name,'$')!=old[rk(current.owner,name,'$')]:raise ValueError('append scalar before-record differs: '+name)
        new=group_values(current.owner,name,after,mode)
        return {k:new.get(k) for k in old.keys()|new.keys() if old.get(k)!=new.get(k)}
    # Existing source slot identities are producer-owned, never positions in a
    # queried subset or in cold global enumeration.
    prior={}
    if mode=='cells':
        for row in before:
            key=owned.key(row[0],row[1])
            prior[key]=(source_proof.metadata(current,name,key) if source_proof is not None else current.access.metadata(current.tree,mk(current.owner,name,key)))
    old=group_values(current.owner,name,before,mode,metadata=prior,current=current,binding_plan=binding_plans[0] if binding_plans else None)
    new=group_values(current.owner,name,after,mode,metadata=prior,current=current,definition_outputs=definition_outputs,binding_plan=binding_plans[1] if binding_plans else None)
    result={};special={sk(current.owner,name),ok(current.owner,name)}
    if record_proof is not None:
        family=rk(current.owner,name,'')
        record_proof.check_records(current,name,{k:v for k,v in old.items() if k in special or k.startswith(family)},
            {k:v for k,v in new.items() if k in special or k.startswith(family)})
    for key,value in old.items():
        if key in special:continue
        if (source_proof is None and record_proof is None or not key.startswith(rk(current.owner,name,''))) and current.access.get(current.tree,key)!=value:raise ValueError('append typed before-record or alias differs: '+name)
        result[key]=None
    for key,value in new.items():
        if key in special:continue
        if (source_proof is None and record_proof is None or not key.startswith(rk(current.owner,name,''))) and key not in old and current.access.get(current.tree,key) is not None:raise ValueError('append new record/namespace collision: '+name)
        result[key]=value
    oldorder=old[ok(current.owner,name)];neworder=new[ok(current.owner,name)]
    replacement={**spec,'header':{**spec['header'],'count':spec['header']['count']+len(after)-len(before)},
        'key_count':spec['key_count']+new[sk(current.owner,name)]['key_count']-old[sk(current.owner,name)]['key_count'],
        'primary_count':spec['primary_count']+new[sk(current.owner,name)]['primary_count']-old[sk(current.owner,name)]['primary_count']}
    if 'next_ordinal' in replacement['header']:replacement['header']['next_ordinal']=replacement['header']['count']
    if set(oldorder['order'])!=set(neworder['order']) or mode=='control_sites' and oldorder!=neworder:
        rekeys=order_rekeys or {}
        if order_blocks:
            oldkeys=[k for b in order_blocks for k in b['before']];newkeys=[k for b in order_blocks for k in b['after']]
            if len(oldkeys)!=len(set(oldkeys)) or len(newkeys)!=len(set(newkeys)) or set(oldkeys)-set(oldorder['order']) or set(newkeys)-set(neworder['order']) or (set(oldorder['order'])-set(neworder['order']))-set(oldkeys) or (set(neworder['order'])-set(oldorder['order']))-set(newkeys):raise ValueError('incomplete ordered producer contribution')
        if order_blocks or rekeys and set(rekeys)==set(oldorder['order'])-set(neworder['order']) and set(rekeys.values())==set(neworder['order'])-set(oldorder['order']):
            # A checked bijection preserves the admitted complete key set.
            # Authenticate the consumed order, not every unrelated row it orders.
            cold=current.access.get(current.tree,ok(current.owner,name))
            if digest(cold)!=spec['order_identity'] or len(cold['order'])!=spec['primary_count'] or len(set(cold['order']))!=spec['primary_count'] or not (set(oldkeys) if order_blocks else set(rekeys))<=set(cold['order']):raise ValueError('ordered rename preimage differs')
        else:cold=current.cold_order(name,spec)
        if set(rekeys)-set(oldorder['order']) or set(rekeys.values())-set(neworder['order']) or len(set(rekeys.values()))!=len(rekeys):raise ValueError('ordered producer identity replacement differs')
        order=[rekeys.get(k,k) for k in cold['order'] if k in rekeys or k not in oldorder['order'] or k in neworder['order']]
        if order_blocks:
            order=list(cold['order'])
            for block in order_blocks:
                at=min((order.index(k) for k in block['before']),default=len(order))
                order=[k for k in order if k not in block['before']]
                order[at:at]=block['after']
        else:order.extend(k for k in neworder['order'] if k not in order)
        expected=(set(cold['order'])-set(oldorder['order']))|set(neworder['order'])
        if len(order)!=replacement['primary_count'] or len(order)!=len(set(order)) or set(order)!=expected:raise ValueError('ordered producer coverage differs')
        if mode=='control_sites':raise ValueError('control occurrence topology needs complete native generation')
        cold={'order':order};result[ok(current.owner,name)]=cold;replacement['order_identity']=digest(cold)
    if replacement!=spec:result[sk(current.owner,name)]=replacement
    # The producer owns a complete before/after contribution, including
    # unchanged co-definitions. Consume/check that preimage above, but do not
    # claim unchanged binding/namespace outputs as independent writes.
    return {key:value for key,value in result.items() if key not in old or old[key]!=value}


class PreparedGeneration:
    def __init__(self,current,batch):
        self.current,self.batch=current,batch
        self.owned_proof_work={'scope':'complete native owned generation','logical_batch':batch.ledger()}
        self.changes={}
    def commit(self):return self.current.publish_batch(self.batch)
    def require_parent(self,live):
        # Whole affected-owner native work is conservative. A different owner
        # or lexical note may compose, but every semantic input stays exact.
        if (live.owner!=self.current.owner or live.manifest['header']!=self.current.manifest['header']
                or live._authority!=self.current._authority):
            raise cc.DefinitionDependencyConflict(['accepted owner input/tool binding'])
        ignored=self.batch.generation['ignored']
        def selected(current):
            return {k:v for k,v in current.store.items(current.tree,current.owner+SEP)
                if not any(k in (sk(current.owner,n),ok(current.owner,n)) or k.startswith(rk(current.owner,n,'')) for n in ignored)}
        if selected(live)!=selected(self.current):raise cc.DefinitionDependencyConflict(['accepted owner semantic inputs'])
    def stage(self,live):
        return _publish_batch(self.current,self.batch,publish=False,live=live)



def generation_changes(current,batch):
    generation=batch.generation
    if generation['coverage']!='complete_owner':raise ValueError('unknown output generation')
    document=generation['document']
    # The full producer, not old component descriptors, supplies these records.
    dc.validate(document,current.original)
    after=generation_records(document,generation['owned_bodies'],current.raw,current=current)
    if any(sk(current.owner,name) in after for name in generation['removed']):
        raise ValueError('complete generation retains an explicitly withdrawn family')
    before=dict(current.store.items(current.tree,current.owner+SEP))
    # Lexical records are independent only when the producer did not author them.
    for name in generation['ignored']:
        prefix=(rk(current.owner,name,''),mk(current.owner,name,''))
        keys={key for key in before|after if key in (sk(current.owner,name),ok(current.owner,name)) or key.startswith(prefix)}
        for key in keys:
            if key in before:after[key]=before[key]
            else:after.pop(key,None)
    changes={key:after.get(key) for key in before.keys()|after.keys() if before.get(key)!=after.get(key)}
    return changes,{'scope':'complete_owner','before_records_read':len(before),'after_records_constructed':len(after),
        'changed_records':len(changes),'absence_claims':len(after.keys()-before.keys()),
        'retractions':len(before.keys()-after.keys()),'source_units':len(document['source_selections'])}


def annotation_replacement(live,note):
    before_notes={stable_key(note['path'],r):r for r in note['before']}
    after_notes={stable_key(note['path'],r):r for r in note['after']}
    touched={key for key in before_notes.keys()|after_notes.keys() if before_notes.get(key)!=after_notes.get(key)}
    return selected_replacement(live,note['path'],
        [r for r in note['before'] if stable_key(note['path'],r) in touched],
        [r for r in note['after'] if stable_key(note['path'],r) in touched])


def review_replacement(current,path,before,after):
    spec=current.access.get(current.tree,sk(current.owner,path))
    if path!='review_notes':
        if not path.startswith('predicate_reviews/'):raise ValueError('not an authored review family')
        if after is None:raise ValueError('predicate withdrawal must retain explicit decision')
        return group_values(current.owner,path,after) if spec is None else selected_replacement(current,path,before,after)
    if spec is None:
        if before:raise ValueError('missing review-note preimage')
        return group_values(current.owner,path,after,'rows') if after else {}
    if spec['mode']!='rows':raise ValueError('review-note identity admission differs')
    if spec['primary_count']==len(before) and not after:
        # Complete-empty is represented by absence of this authored collection.
        return {k:None for k in (sk(current.owner,path),ok(current.owner,path),*(rk(current.owner,path,r['note_id']) for r in before))}
    result=selected_replacement(current,path,before,after)
    # Notes have stable IDs and canonical cold order, never authoring sequence.
    cold=result.get(ok(current.owner,path))
    if cold is not None:
        cold={'order':sorted(cold['order'])};result[ok(current.owner,path)]=cold
        result[sk(current.owner,path)]['order_identity']=digest(cold)
    return result


def _publish_batch(self,batch,*,publish=True,live=None):
    """One typed semantic generation, one direct-extent root, no materializer."""
    from . import definition_physical_policy as physical
    batch.require(self)
    binding_result=None
    if (batch.semantic or {}).get('binding_replacements'):
        from .definition_binding_program import AcceptedBindingReplacement
        from .definition_physical_participant import Result as PhysicalResult
        if len(batch.native_results)!=1 or type(batch.native_results[0]) not in (AcceptedBindingReplacement,PhysicalResult):raise ValueError('unowned binding replacement')
        binding_result=batch.native_results[0]
        if batch.reconcile is not None:raise ValueError('binding result owns its publication read set, not a second callback')
    self._fresh_export_subject(self.original)
    live=self.store.open_current() if live is None else live
    if live.root_binding!=self.root_binding:
        # Rebase is admitted only by the same exact canonical dependency guard.
        if batch.generation is not None:PreparedGeneration(self,batch).require_parent(live)
        elif batch.reconcile is None and binding_result is None and not (batch.annotations and not batch.annotations.get('exact_parent',False)):raise cc.DefinitionDependencyConflict(['exact parent'])
    else:live=self
    if batch.reconcile is not None and (live is not self or getattr(batch.reconcile,'owned_region_outputs',None) is not None):batch.reconcile(self,live)
    if batch.generation is not None:
        changes,generation_work=generation_changes(live,batch)
    else:
        changes={};generation_members={}
        if binding_result is not None:
            # One canonical result owns moved-root validation and materialization.
            # Both paths still enter the existing final fresh-byte/HEAD guard.
            if type(binding_result) is PhysicalResult:
                changes.update(binding_result.publication_changes(live,batch))
                live=getattr(binding_result,'publication_parent',live)
                if publish:binding_result.inputs.native_preparation.close()
            else:
                binding_result.require(live,batch);changes.update(binding_result.changes)
        from .definition_generation_proof import is_pointer,MARKER
        for group in batch.groups:
            if group.logical_expected is None:raise ValueError('append batch lacks logical input claims')
            protected=batch.affected_proof is not None and batch.affected_proof.protects(group)
            for key,before in (() if protected else group.logical_expected.items()):
                if live.logical_claim(group.path,key)!=before:raise cc.DefinitionDependencyConflict([group.path+'/'+key])
            pairs=list(group.records.values())
            if group.path.startswith(('source_type_inputs/','source_routine_boundaries/')) and set(group.records)=={'$'}:
                pair=pairs[0]
                raw=live.logical_claim(group.path,'$')
                raw_value=None if raw is None else raw.get('body')
                if is_pointer(raw_value) or isinstance(pair['after'],dict) and MARKER in pair['after']:
                    actual=live.value(group.path) if raw_value is not None else None
                    if actual!=pair['before']:raise cc.DefinitionDependencyConflict(['generation participant '+group.path])
                    generation_members[group.path]=pair['after'];continue
            if group.path in (owned.GROUP,owned.PROOFS):
                changes.update(selected_replacement(live,group.path,[p['before'] for p in pairs if p['before'] is not None],[p['after'] for p in pairs if p['after'] is not None],source_proof=batch.affected_proof if protected else None))
            elif group.path.startswith('policy/') and group.path.split('/')[1] in policies.FAMILIES:
                changes.update(selected_replacement(live,group.path,[p['before'] for p in pairs if p['before'] is not None],
                    [p['after'] for p in pairs if p['after'] is not None],order_rekeys=batch.semantic.get('ordered_rekeys',{}).get(group.path),order_blocks=batch.semantic.get('policy_order_blocks',{}).get(group.path,()),record_proof=batch.affected_proof if protected else None))
            elif set(group.records)=={'$'}:
                spec=live.access.get(live.tree,sk(live.owner,group.path))
                if spec is not None and spec['mode']!='scalar':raise ValueError('scalar contribution family differs')
                if '$' in group.removed:
                    if spec is None:raise ValueError('missing scalar contribution')
                    changes.update({key:None for key in (sk(live.owner,group.path),rk(live.owner,group.path,'$'),mk(live.owner,group.path,'$'))})
                    from .definition_routine_index import append_changes
                    changes.update(append_changes(live,group.path,pairs[0]['before'],None))
                elif spec is None:changes.update(group_values(live.owner,group.path,pairs[0]['after']))
                else:changes.update(selected_replacement(live,group.path,pairs[0]['before'],pairs[0]['after']))
            else:raise ValueError('append batch family unsupported')
        declarations=batch.semantic['declarations']
        before,after=declarations['before'],declarations['after']
        changes.update(selected_replacement(live,'source_globals/declarations',before,after,order_rekeys=batch.semantic.get('ordered_rekeys',{}).get('source_globals/declarations'),order_blocks=batch.semantic.get('declaration_order_blocks',())))
        if batch.annotations:
            note=batch.annotations
            # Require exact selected authoring source; notes may not drift to a new body.
            for key,descriptor in note['source_claims'].items():
                if live.logical_claim(owned.GROUP,key)!=self.logical_claim(owned.GROUP,key):
                    raise cc.DefinitionDependencyConflict(['comment source '+key])
            if note.get('authored_review'):
                path=note['path'];key=note['keys'][0]
                if path!='review_notes' and not (path.startswith('predicate_reviews/') and key=='$' and note.get('exact_parent')):
                    raise ValueError('unowned review contribution')
                actual=live.logical_claim(path,key)
                expected=next(iter(note['before']),None) if path=='review_notes' else note['before']
                if (actual['body'] if actual is not None else None)!=expected:
                    raise cc.DefinitionDependencyConflict(['authored review preimage '+path+'/'+key])
                changes.update(review_replacement(live,path,note['before'],note['after']))
            else:
                changes.update(annotation_replacement(live,note))
    from .definition_binding_program import require_routes
    require_routes(live,changes)
    from .definition_physical_participant import require_contributions
    require_contributions(live,changes)
    from .definition_routine_index import require_append_contributions
    require_append_contributions(live,changes)
    proposed=None;generation_proofs={}
    if batch.affected_proof is not None:
        proposed,generation_proofs=batch.affected_proof.publish(live,changes)
    if batch.generation is None and generation_members:
        if proposed is not None:raise ValueError('mixed generation mutation interfaces')
        from .definition_generation_proof import update
        proposed,generation_proofs,unowned=update(live,changes,generation_members)
        if unowned:raise ValueError('unowned generation participant replacement')
    if proposed is None:
        tree=(self.store.stage(changes,expected=live.root_binding) if publish else self.store.changed_many(live.tree,changes))
        proposed=AppendCurrent(self.store,tree,self.owner,self.store.bound_source)
    else:tree=proposed.tree
    from .source_definition_records import AcceptedDeclarationResult
    declaration_only=(len(batch.native_results)==1 and type(batch.native_results[0]) is AcceptedDeclarationResult and batch.native_results[0].require(live,batch))
    if batch.generation is None and batch.groups and not (declaration_only or getattr(batch.reconcile,'owned_region_outputs',None)==batch.native_results or physical.readonly_source_replacement(live,{owned.GROUP:proposed.manifest['groups'][owned.GROUP]},batch.native_results)):
        raise ValueError('append native contribution class is not closed; no fallback')
    proof_keys=([name for name in proposed.manifest['groups'] if name.startswith(('source_type_inputs/','source_routine_boundaries/'))] if batch.generation is not None else batch.semantic['proof_keys'])
    from .definition_generation_proof import is_pointer
    proof_keys=[name for name in proof_keys if not is_pointer(proposed.record(name,'$'))]
    proof_changes={**generation_proofs,**bind_captured_proofs(proposed,proof_keys,entry_epoch=batch.generation is not None or any(g.path=='policy/entry_register_seeds' for g in batch.groups),fresh_memory_report=batch.generation is not None)}
    if batch.generation is not None:
        from .definition_generation_proof import consolidate_admission
        tree=self.store.stage(proof_changes,tree=tree)
        bound=AppendCurrent(self.store,tree,self.owner,self.store.bound_source)
        proof_changes=consolidate_admission(bound,{name:bound.value(name) for name in proof_keys})
    if not publish:
        tree=self.store.stage(proof_changes,tree=tree)
        return AppendCurrent(self.store,tree,self.owner,self.store.bound_source)
    project=getattr(self.store,'project',None)
    if project is not None:
        candidate=project.at(tree).open_owner(self.owner,check_imports=False)
        relationships=project.relationships(live,candidate)
        tree=self.store.stage(relationships,tree=tree)
        project.at(tree).open_owner(self.owner)
    require_append_contributions(proposed,proof_changes)
    # Seal one final logical tree, including proof replacements, before
    # constructing its owned publication result. No post-commit owner reopen.
    from .definition_publication_outcome import PreparedOutcome
    tree=self.store.stage(proof_changes,expected=live.root_binding,tree=tree)
    profile={'scope':('append_complete_owned_generation' if batch.generation is not None else 'append_owned_annotation' if not batch.groups else 'append_owned_field_note'),
        'effective_parent_revision':live.revision,'effective_parent_pin':live.root_binding.record(),
        'reconciled_components':len(batch.groups),'logical_batch':batch.ledger(),
        'generation_work':(generation_work if batch.generation is not None else {'scope':'selected_owned_contributions','changed_records':len(changes)})}
    result=PreparedOutcome.capture(proposed,tree,parent=live.root_binding,profile=profile,details=batch.semantic['authored'] if batch.semantic is not None else ())
    return self.store.commit({},expected=live.root_binding,staged=tree,outcome=result)



def inverse(current,action_id):
    """Selective inverse of the exact committed logical/physical transaction."""
    from .definition_root_selection import RootPin
    from . import definition_type_scopes as scopes
    parts=action_id.split(':') if isinstance(action_id,str) else []
    if len(parts)!=5 or parts[0]!='definition-append-semantic':raise ValueError('append inverse needs its exact committed action')
    before_pin=RootPin(parts[1],parts[2]);after_pin=RootPin(parts[3],parts[4])
    before=current.store.resolve(before_pin);after=current.store.resolve(after_pin)
    changes={};conflicts=[];annotations={}
    project=getattr(current.store,'project',None)
    for key in current.store.diff(before,after,'' if project is not None else current.owner+SEP):
        old=current.store.get(before,key);saved=current.store.get(after,key)
        owner,sep,rest=key.partition(SEP)
        path=next((name for name in ('policy/entry_comments','review_notes')
            if key in (sk(owner,name),ok(owner,name)) or key.startswith(rk(owner,name,''))),None)
        if sep and path is not None:
            # Counters/order describe the collection, not an authored subject.
            # Rebuild them once from the actual inverse rows on the live root.
            if key.startswith(rk(owner,path,'')):
                site=key[len(rk(owner,path,'')):]
                if current.access.get(current.tree,key)!=saved:
                    raise cc.DefinitionDependencyConflict(['inverse annotation '+site])
                if path=='policy/entry_comments':
                    source=rk(owner,owned.GROUP,site)
                    expected=current.store.get(after,source)
                    actual=current.access.get(current.tree,source)
                    # An annotation owns its accepted source boundary, not the
                    # nominal spelling/type emitted at that boundary. Both full
                    # cells are authenticated; input identity is checked by open.
                    # Retyping/renaming may replace derived text without deleting
                    # the site. Code/data or extent changes must still refuse.
                    if expected is None or actual is None or actual['body'][:4]!=expected['body'][:4]:
                        raise cc.DefinitionDependencyConflict(['inverse annotation source '+site])
                pair=annotations.setdefault((owner,path),{'before':[],'after':[]})
                if saved is not None:pair['before'].append(saved['body'])
                if old is not None:pair['after'].append(old['body'])
            continue
        if current.access.get(current.tree,key)!=saved:conflicts.append(key)
        changes[key]=old
    semantic=bool(changes)
    for (owner,path),pair in annotations.items():
        view=current if owner==current.owner else project.at(current.tree).open_owner(owner)
        changes.update(review_replacement(view,path,pair['before'],pair['after']) if path=='review_notes'
            else selected_replacement(view,path,pair['before'],pair['after']))
    # Namespace claims are semantic, not an invitation to overwrite a
    # different subject with identical bytes. Refuse before staging anything.
    type_prefix=rk(current.owner,'policy/custom_structs','')
    for key,desired in changes.items():
        if not key.startswith(type_prefix) or desired is None:continue
        wanted=desired.get('body') if isinstance(desired,dict) else None
        if not isinstance(wanted,dict) or not wanted.get('authored_subject'):continue
        actual=current.access.get(current.tree,key)
        live_value=actual.get('body') if isinstance(actual,dict) else None
        saved=current.store.get(after,key)
        saved_value=saved.get('body') if isinstance(saved,dict) else None
        if (isinstance(live_value,dict) and live_value.get('authored_subject')!=wanted['authored_subject']
                and (saved_value is None or saved_value.get('authored_subject')!=live_value.get('authored_subject'))):
            raise cc.DefinitionDependencyConflict(['occupied type name '+wanted['name']])
    def composed_inverse():
        prior=current.store.open_current(revision=before_pin)
        saved=current.store.open_current(revision=after_pin)
        # Authored lexical replacement cannot be silently preserved as if undone.
        if prior.value('policy/entry_comments')!=saved.value('policy/entry_comments'):
            raise cc.DefinitionDependencyConflict(['inverse '+key for key in conflicts])
        from amiga_reversing.disasm.restoration_owner_composition import compose
        document,profile=compose(saved.document(),prior.document(),current.document(),
            current.store.target_directory,current.store.bound_source)
        # Same proven accepted-output composition as forward publication. No
        # metadata-only counter merge and no refreshed stale native certificate.
        bodies=owned.owned_body_proof(document)
        changed=current.prepare_update(document,ignore_groups={'policy/entry_comments','review_notes'},owned_bodies=bodies).commit()
        changed.commit_profile['dependency_composition']=profile
        return changed
    from .definition_physical_participant import inverse_collections,reconcile_inverse
    propagated_inverse=reconcile_inverse(current,before,after,changes,conflicts)
    if propagated_inverse is not None:return propagated_inverse
    physical_inverse=inverse_collections(current,before,after,changes,conflicts)
    if physical_inverse is not None:changes=physical_inverse;conflicts=[]
    if project is not None:
        owners={k.split(SEP,1)[0] for k in changes if SEP in k}
        if current.owner not in owners:raise ValueError('wrong canonical owner for inverse')
        if any(k.startswith('@') and not k.startswith('@call/') for k in changes):raise ValueError('inverse cannot change admitted project inputs/authority')
        if conflicts:raise cc.DefinitionDependencyConflict(['project inverse changed output'])
        tree=current.store.stage(changes,expected=current.root_binding)
        if semantic and physical_inverse is None:
            for owner in owners:
                for key in current.store.diff(before,tree,owner+SEP):
                    if not any(key in (sk(owner,n),ok(owner,n)) or key.startswith(rk(owner,n,'')) for n in ('policy/entry_comments','review_notes')):
                        raise cc.DefinitionDependencyConflict(['project inverse semantic dependency'])
        candidate=project.at(tree)
        checked=set(owners)
        for owner in owners:checked.update(candidate.dependents(owner))
        for owner in checked:candidate.open_owner(owner)
        from .definition_publication_outcome import PreparedOutcome
        result=PreparedOutcome.capture(candidate.open_owner(current.owner),tree,parent=current.root_binding)
        return current.store.commit({},expected=current.root_binding,staged=tree,outcome=result)
    if conflicts:return composed_inverse()
    if not changes:raise ValueError('append inverse has no committed delta')
    tree=current.store.stage(changes,expected=current.root_binding)
    proposed=AppendCurrent(current.store,tree,current.owner,current.store.bound_source)
    # Exact inverse restores the already committed logical preimage, including
    # its evidence state. It does not author or refresh a native certificate.
    # In particular an unrelated proof may already have been stale at that
    # root; revalidating it as newly produced evidence would reject exact undo.
    # Moved-parent composition below still requires current dependency proofs.
    if tree.meaning==before.meaning:
        from .definition_publication_outcome import PreparedOutcome
        result=PreparedOutcome.capture(proposed,tree,parent=current.root_binding)
        return current.store.commit({},expected=current.root_binding,staged=tree,outcome=result)
    proof_keys={key.split(SEP,3)[2] for key in changes if key.startswith(current.owner+SEP+'r'+SEP) and key.split(SEP,3)[2].startswith((scopes.PREFIX,scopes.ROUTINES))}
    for name in proof_keys:
        if name not in proposed.manifest['groups']:continue
        record=proposed.value(name)
        # An explicit unqualified record carries no permission to run selected
        # analysis. Preserve that unknown state; do not demand or invent a proof.
        if record.get('closed') is False and not record.get('eligible',False):continue
        if not scopes.current_dependencies(record,proposed):
            if current.revision!=after_pin.revision:return composed_inverse()
            raise cc.DefinitionDependencyConflict(['inverse proof '+name])
    from .definition_publication_outcome import PreparedOutcome
    result=PreparedOutcome.capture(proposed,tree,parent=current.root_binding)
    return current.store.commit({},expected=current.root_binding,staged=tree,outcome=result)
