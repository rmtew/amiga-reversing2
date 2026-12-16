"""Operation-owned result of the existing atomic append publication.

A published receipt is not a Current view. Semantic fields are captured from
accepted proposed records before sealing; only the real commit can bind its
exact physical pin. Independent reads always open and authenticate their root.
"""
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
import hashlib,math
from . import definition_resources as resources
from .definition_root_selection import RootPin

SOURCE=Path(__file__);SHA=hashlib.sha256(SOURCE.read_bytes()).hexdigest()


def owned(value):
    has_enums=False
    def require(v):
        nonlocal has_enums
        if isinstance(v,Enum):
            has_enums=True
            require(v.value)
            return
        if v is None or type(v) in (str,int,bool):return
        if type(v) is float and math.isfinite(v):return
        if type(v) in (dict,resources.FrozenDict):
            if any(type(k) is not str for k in v):raise ValueError('publication result has a non-string key')
            for item in v.values():require(item)
            return
        if type(v) in (list,tuple,resources.FrozenList):
            for item in v:require(item)
            return
        raise ValueError('publication result retains an unowned value')
    require(value)
    def close(v):
        if isinstance(v,Enum):return close(v.value)
        if type(v) in (resources.FrozenDict,resources.FrozenList) and not has_enums:return v
        if type(v) in (dict,resources.FrozenDict):return resources.freeze({k:close(x) for k,x in v.items()})
        if type(v) in (list,tuple,resources.FrozenList):return resources.freeze([close(x) for x in v])
        return v
    return close(value)


@dataclass(frozen=True,slots=True)
class OutcomeRequest:
    needs_layout:bool=False
    layout_id:object=None
    @classmethod
    def for_intents(cls,intents,single):
        from amiga_reversing.disasm import restoration_owner_definitions as owners
        if not single or intents[0][0] not in owners.COMMANDS:return cls()
        parameters=intents[0][1];identity=parameters.get('layout_id')
        if identity is None:
            ids={r['layout_id'] for r in parameters.get('renames',[])}
            identity=next(iter(ids)) if len(ids)==1 else None
        return cls(True,identity)


@dataclass(slots=True)
class PublishedOutcome:
    root_binding:RootPin
    owner_revision:object
    canonical_owner:str
    header:object
    authority:object
    commit_profile:dict
    intent_details:object
    layout_requested:bool=False
    data_block_layout:object=None
    @property
    def revision(self):return self.root_binding.revision
    @property
    def tool_authority(self):return self.authority.get('tool_authority')
    @property
    def input_authority(self):return self.authority.get('input_authority')
    def revision_fields(self,*,semantic=False):
        result={'revision':self.revision,'subject_revision':self.revision,
            'authority':'current_definitions_review_v1','current_evidence':False,
            'evidence_scope':'published_revision','definition_root_pin':self.root_binding.record()}
        if self.owner_revision is not None:
            result['owner_revision']=self.owner_revision
            if not semantic:result['canonical_owner']=self.canonical_owner
        if self.tool_authority is not None:result['tool_authority']=self.tool_authority
        elif not semantic:result['tool_authority']={'kind':'mutable'}
        if self.input_authority is not None:result['input_authority']=self.input_authority
        return result


@dataclass(frozen=True,slots=True)
class PreparedOutcome:
    frame:object
    logical_revision:str
    expected_parent:RootPin
    owner_revision:object
    canonical_owner:str
    header:object
    authority:object
    profile:object
    details:object
    layout_requested:bool
    data_block_layout:object
    @classmethod
    def capture(cls,current,tree,*,parent,profile=None,details=()):
        resources.read(SOURCE,sha256=SHA,category='tool-source')
        if type(parent) is not RootPin:raise ValueError('publication outcome lacks exact parent')
        header=current.store.get(tree,current.owner+'\x1fheader')
        authority=current.store.get(tree,'@authority') or {}
        if header!=current.manifest['header'] or authority!=current._authority:
            raise ValueError('publication outcome proposed identity differs')
        if any(k not in header for k in ('member','input','context','backend_sha256')):
            raise ValueError('publication outcome lacks accepted owner identity')
        project=getattr(current.store,'project',None)
        owner_revision=None
        if project is not None:
            sub=current.store.subtree(tree,current.owner+'\x1f')
            if sub is None:raise ValueError('publication outcome owner absent')
            owner_revision=sub.meaning.hex()
        frame=resources.current()
        request=getattr(frame,'publication_request',OutcomeRequest())
        layout=None
        if request.needs_layout and request.layout_id is not None:
            from . import definition_physical_policy as physical
            group=current.manifest['groups'].get('policy/data_block_layouts')
            layout=(physical.owner(current,request.layout_id) if physical.present(group) else
                next((r for r in current.value('policy/data_block_layouts') if r['layout_id']==request.layout_id),None))
        return cls(frame,tree.meaning.hex(),parent,owner_revision,header['member'],owned(header),owned(authority),
            owned(profile or {}),owned(details),request.needs_layout,owned(layout))
    def require(self,tree,expected):
        if self.frame is not resources.current() or expected!=self.expected_parent or tree.meaning.hex()!=self.logical_revision:
            raise ValueError('publication outcome parent or logical root differs')
    def complete(self,pin,tree,work):
        # Pure ownership check: no Current, store lookup, input read or source
        # authentication after commit. Never reset the frame's generation.
        if self.frame is not resources.current() or self.frame.generation!=self.frame.published_generation:
            raise ValueError('publication outcome consumed new facts after publication')
        if (type(pin) is not RootPin or pin.revision!=self.logical_revision or tree.meaning.hex()!=self.logical_revision
                or pin.snapshot!=hashlib.sha256(tree.wire()).hexdigest()):
            raise ValueError('publication outcome exact committed pin differs')
        profile={**self.profile,'work':dict(work)}
        parent=profile.get('effective_parent_pin')
        if parent is not None:
            profile['action_id']=f"definition-append-semantic:{parent['revision']}:{parent['snapshot']}:{pin.revision}:{pin.snapshot}"
            # Internal construction capability is not a new public field.
            profile.pop('effective_parent_pin')
        return PublishedOutcome(pin,self.owner_revision,self.canonical_owner,self.header,self.authority,profile,self.details,
            self.layout_requested,self.data_block_layout)
