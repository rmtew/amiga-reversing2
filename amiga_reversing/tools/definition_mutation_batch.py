"""Operation-owned logical replacements before any physical index construction.

No persistence, admission or independent authority lives here. Existing producers
own semantics; the existing publisher owns materialization and final checks.
"""
from dataclasses import dataclass
from contextvars import ContextVar
from pathlib import Path
import hashlib
from . import definition_checkpoint as dc,definition_resources as resources

_SOURCE=Path(__file__);_SHA=hashlib.sha256(_SOURCE.read_bytes()).hexdigest()
def _auth():resources.read(_SOURCE,sha256=_SHA,category='tool-source')

_MATERIALIZING=ContextVar('definition_batch_materializing',default=None)


def publishing():return _MATERIALIZING.get()
def owner(current):return (str(current.store.root),getattr(current.store,'owner',None))


class Payloads:
    def __init__(self,current=None):
        _auth();self.values={};self.logical=current is not None and getattr(current.store,'backend',None)=='append-first'
    def __call__(self,value):
        if self.logical:return {}  # owned typed records are sealed once by the primary publisher
        raw=dc.canonical(value);identity=dc.sha(raw)
        prior=self.values.setdefault(identity,raw)
        if prior!=raw:raise ValueError('ambiguous prepared record')
        return {'sha256':identity,'size':len(raw)}


@dataclass(frozen=True,slots=True)
class GroupMutation:
    owner:tuple
    revision:str
    pin:object
    path:str
    frame:object
    header:object
    updates:object
    removed:frozenset
    expected:object
    records:object
    payloads:tuple
    logical_expected:object
    accepted_inputs:object=None

    @classmethod
    def prepare(cls,current,path,header,updates,removed,expected,records,payloads,*,working_set=None):
        if set(updates)&set(removed) or (set(updates)|set(removed))-set(expected):
            raise ValueError('missing or conflicting keyed claims')
        if path=='policy/custom_structs' and getattr(current.store,'backend',None)=='append-first':
            from amiga_reversing.disasm.authored_subjects import require
            for pair in records.values():
                for phase in ('before','after'):
                    if pair[phase] is not None:require(pair[phase].get('authored_subject'),current.owner)
        if getattr(current.store,'backend',None)=='append-first':updates={}
        return cls(owner(current),current.revision,current.root_binding,path,resources.current(),
            resources.freeze(header),resources.freeze(updates),frozenset(removed),
            resources.freeze(expected),resources.freeze(records),tuple(payloads.values.items()),
            resources.freeze({k:(current.logical_claim(path,k) if working_set is None else working_set.logical_claim(current,path,k)) for k in expected}) if hasattr(current,"logical_claim") else None,
            working_set)
    def typed_before(self,key,actual):
        """Borrow the exact typed view derived from the sealed raw preimage.

        Rebase must first authenticate/compare actual to logical_expected.
        This preserves canonical binding IDs without resolving the same names
        again or confusing the resolved native view with a physical record.
        """
        if self.accepted_inputs is None:
            return actual.get('body') if actual is not None and 'alias_of' not in actual['header'] else None
        inputs=self.accepted_inputs;inputs.require(inputs.current)
        if inputs.logical_claim(inputs.current,self.path,key)!=actual:
            raise ValueError('accepted typed/raw preimage differs')
        return inputs.acquire(inputs.current,self.path,key)[1]
    def require(self,current):
        if self.frame is not resources.current():raise ValueError('prepared record lifetime ended')
        if owner(current)!=self.owner or current.revision!=self.revision or current.root_binding!=self.pin:
            raise ValueError('prepared record owner/revision differs')
        if self.logical_expected is not None:
            if any(current.logical_claim(self.path,k)!=v for k,v in self.logical_expected.items()):raise ValueError('logical keyed claim changed')
            return
        group=current.manifest['groups'][self.path]
        for key,before in self.expected.items():
            if group['chunks'].get(key)!=before:raise ValueError('prepared positive/absence claim changed: '+key)
    def materialize(self,current):
        if getattr(current.store,'backend',None)=='append-first':raise ValueError('component materializer retired for accepted primary')
        self.require(current)
        from . import definition_components as cc
        for identity,raw in self.payloads:
            actual=cc._put_bytes(current.store.root,raw)
            if actual!={'sha256':identity,'size':len(raw)}:raise ValueError('prepared record identity differs')
        group=current.manifest['groups'][self.path]
        return {**self.header,'chunks':group['chunks'].changed(self.updates,self.removed)}


def scalar_replacement(current,path,after):
    """One complete cold contribution, not a guessed row-level patch."""
    if not hasattr(current,'logical_claim'):raise ValueError('scalar batch needs logical primary')
    before=current.value(path)
    payloads=Payloads(current)
    return GroupMutation.prepare(current,path,current.manifest['groups'][path],{},(),{'$':None},
        {'$':{'before':before,'after':after}},payloads)


def proof_contribution(current,path,after):
    """Complete creation/retraction at the existing accepted-proof boundary."""
    if not path.startswith(('source_type_inputs/','source_routine_boundaries/')):raise ValueError('not an accepted proof contribution')
    group=current.manifest['groups'].get(path)
    before=current.value(path) if group is not None else None
    return GroupMutation.prepare(current,path,group or {'kind':'value'}, {},('$',) if after is None else (),{'$':None},
        {'$':{'before':before,'after':after}},Payloads(current))


@dataclass(frozen=True,slots=True)
class MutationBatch:
    owner:tuple
    revision:str
    pin:object
    frame:object
    groups:tuple
    claims:object
    annotations:object
    semantic:object
    reconcile:object
    native_results:tuple
    generation:object=None
    affected_proof:object=None

    @classmethod
    def prepare(cls,current,groups,claims,*,annotations=None,semantic=None,reconcile=None,native_results=(),affected_proof=None):
        _auth();groups=tuple(groups)
        if len({g.path for g in groups})!=len(groups):raise ValueError('duplicate mutation family')
        if not groups and not annotations:
            from .definition_binding_program import AcceptedBindingReplacement
            from .definition_physical_participant import Result as PhysicalResult
            if len(native_results)!=1 or type(native_results[0]) not in (AcceptedBindingReplacement,PhysicalResult):
                raise ValueError('empty mutation lacks an owned binding result')
        if any(g.owner!=owner(current) or g.revision!=current.revision or g.pin!=current.root_binding for g in groups):
            raise ValueError('mixed prepared owners/revisions')
        return cls(owner(current),current.revision,current.root_binding,resources.current(),groups,resources.freeze(claims),resources.freeze(annotations),resources.freeze(semantic),reconcile,tuple(native_results),affected_proof=affected_proof)
    @classmethod
    def complete_generation(cls,current,document,owned_bodies,*,ignored=(),removed=()):
        """Complete wider producer output, before any physical record encoding.

        Scope is the full accepted owner, not an inferred regional read set.
        A moved parent must compose through the existing semantic reconciler.
        """
        _auth()
        if set(ignored)-{'policy/entry_comments','review_notes'}:
            raise ValueError('complete generation cannot ignore semantic dependencies')
        if owned_bodies is None:raise ValueError('complete generation needs native owned body output')
        for key,value in current.manifest['header'].items():
            if document.get(key)!=value:raise ValueError('generation changed immutable subject: '+key)
        from amiga_reversing.disasm import restoration_owner_definitions as owners
        from . import source_definition_records as source
        source.require_owned_body_output(document,{'owned_body_output':owned_bodies})
        owners.validate(document)
        if getattr(current.store,'backend',None)=='append-first':
            from amiga_reversing.disasm.authored_subjects import require_policy
            require_policy(document['policy'],current.owner,required=True)
        generation=resources.freeze({'document':document,'owned_bodies':owned_bodies,
            'ignored':sorted(ignored),'removed':sorted(removed),'coverage':'complete_owner'})
        return cls(owner(current),current.revision,current.root_binding,resources.current(),(),
            resources.freeze({'parent':current.revision,'scope':'complete_owner','namespace':'complete_owner'}),
            None,None,None,(),generation)

    def group(self,path):return next(g for g in self.groups if g.path==path)
    def require(self,current):
        if self.frame is None or self.frame is not resources.current():raise ValueError('prepared operation lifetime ended')
        if owner(current)!=self.owner or current.revision!=self.revision or current.root_binding!=self.pin:
            raise ValueError('prepared batch owner/revision differs')
        for group in self.groups:
            if self.affected_proof is None or not self.affected_proof.protects(group):group.require(current)
        if self.affected_proof is not None:self.affected_proof.require(current)
    def consume(self,current,materializer):
        _auth();self.require(current)
        token=_MATERIALIZING.set(self)
        try:return materializer(self)
        finally:_MATERIALIZING.reset(token)
    def ledger(self):
        return {'groups':len(self.groups),'generation_participants':len(self.affected_proof.replacements) if self.affected_proof is not None else 0,'records':sum(len(g.records) for g in self.groups),
                'key_claims':sum(len(g.expected) for g in self.groups),
                'payloads':sum(len(g.payloads) for g in self.groups),
                'canonical_payload_bytes':sum(len(raw) for g in self.groups for _,raw in g.payloads),
                'annotation_records':len(self.annotations['keys']) if self.annotations else 0,
                **({'generation_units':len(self.generation['document']['source_selections']),
                    'owned_body_units':len(self.generation['owned_bodies']['units']),'scope':'complete_owner'} if self.generation is not None else {})}
