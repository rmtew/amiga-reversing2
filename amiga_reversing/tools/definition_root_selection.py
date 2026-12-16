"""Authenticated committed ROOT selection at the existing RevisionStore.

The existing immutable index maps only logical root revisions and exact root
snapshots. Its root and current snapshot are one HEAD value, never separately
published. Detached data/index nodes confer no committed status. This module
has no HEAD writer, child locator, source producer or alternative authority.
"""
from dataclasses import dataclass
from pathlib import Path
import hashlib
import json
import re
from . import definition_resources as resources

SCHEMA='restore-root-selection-v1'
_ID=re.compile('[0-9a-f]{64}\\Z')
_SOURCE=Path(__file__)
_SOURCE_SHA=hashlib.sha256(_SOURCE.read_bytes()).hexdigest()


def _auth():resources.read(_SOURCE,sha256=_SOURCE_SHA,category='tool-source')


@dataclass(frozen=True,slots=True)
class RootPin:
    revision:str
    snapshot:str
    def __post_init__(self):
        if any(not isinstance(v,str) or _ID.fullmatch(v) is None for v in (self.revision,self.snapshot)):raise ValueError('invalid root pin')
    def record(self):return {'revision':self.revision,'snapshot':self.snapshot}
    @classmethod
    def read(cls,value):
        if not isinstance(value,dict) or set(value)!={'revision','snapshot'}:raise ValueError('invalid root pin record')
        return cls(**value)


@dataclass(frozen=True,slots=True)
class Publication:
    before:dict|None
    after:dict
    def __post_init__(self):
        object.__setattr__(self,'before',resources.freeze(self.before))
        object.__setattr__(self,'after',resources.freeze(self.after))


class RootSelection:
    def __init__(self,root):self.root=Path(root)
    def head(self):
        _auth();path=self.root/'HEAD'
        if not path.exists():return None
        raw=path.read_bytes()
        try:value=json.loads(raw)
        except ValueError:raise ValueError('root selection requires checked admission')
        if not isinstance(value,dict) or set(value)!={'schema','current','archive'} or value['schema']!=SCHEMA:raise ValueError('invalid root selection HEAD')
        RootPin.read(value['current'])
        from .definition_project_index import FORMAT
        descriptor=value['archive']
        if (not isinstance(descriptor,dict) or set(descriptor)!={'format','sha256','size'} or descriptor['format']!=FORMAT
                or not isinstance(descriptor['sha256'],str) or _ID.fullmatch(descriptor['sha256']) is None
                or type(descriptor['size']) is not int or descriptor['size']<=0):raise ValueError('invalid root archive binding')
        return value
    def resolve(self,selection,*,head=None):
        _auth();head=self.head() if head is None else head
        if head is None:raise ValueError('root was never committed')
        from .definition_project_index import OwnerIndex
        registry=OwnerIndex(self.root,head['archive'])
        if isinstance(selection,str):
            if _ID.fullmatch(selection) is None:raise ValueError('invalid logical revision')
            value=registry.get('L:'+selection)
        elif isinstance(selection,RootPin):value=registry.get('S:'+selection.snapshot)
        else:raise ValueError('root selection requires revision or exact pin')
        if value is None:raise ValueError('root was never committed')
        pin=RootPin.read(value)
        if isinstance(selection,str):
            if pin.revision!=selection:raise ValueError('wrong canonical root binding')
        elif pin!=selection:raise ValueError('wrong exact physical root binding')
        if registry.get('S:'+pin.snapshot)!=pin.record():raise ValueError('canonical root has no committed physical pin')
        return pin
    def prepare(self,current,roots):
        """Stage one approved publication bundle; no authority changes here.

        The producer authenticates root bytes/logical meanings. Pass precisely
        the reachable project/canonical-owner roots, never every staged object.
        """
        _auth()
        if not isinstance(current,RootPin):raise ValueError('missing current root pin')
        roots=tuple(roots)
        if current not in roots:raise ValueError('current root missing from publication bundle')
        before=self.head()
        from .definition_project_index import OwnerIndex
        from .definition_components import durable_objects
        registry=OwnerIndex.create(self.root,{}) if before is None else OwnerIndex(self.root,before['archive'])
        values={}
        for pin in roots:
            if not isinstance(pin,RootPin):raise ValueError('unclassified root bundle')
            canonical=registry.get('L:'+pin.revision)
            if canonical is None:
                # Multiple packings in one approved bundle have one explicitly
                # ordered first representation; never silently replace it.
                values.setdefault('L:'+pin.revision,pin.record())
            else:
                old=RootPin.read(canonical)
                if old.revision!=pin.revision or registry.get('S:'+old.snapshot)!=old.record():raise ValueError('invalid canonical archive entry')
            exact=registry.get('S:'+pin.snapshot)
            if exact is not None and exact!=pin.record():raise ValueError('wrong physical membership')
            prior=values.setdefault('S:'+pin.snapshot,pin.record())
            if prior!=pin.record():raise ValueError('ambiguous physical root')
        with durable_objects(self.root):registry=registry.changed(values)
        return Publication(before,{'schema':SCHEMA,'current':current.record(),'archive':registry.descriptor})
    def require_current(self,publication):
        _auth()
        if self.head()!=publication.before:raise ValueError('stale archive generation')


def indexed(root):
    """Old plain HEAD is an explicit compatibility input, never guessed history."""
    path=Path(root)/'HEAD'
    return path.exists() and _ID.fullmatch(path.read_text().strip()) is None


def current(root):
    record=RootSelection(root).head()
    return None if record is None else RootPin.read(record['current'])


def snapshot_path(root,pin):return Path(root)/'roots'/(pin.snapshot+'.json')


def read_snapshot(root,pin):
    _auth()
    if not isinstance(pin,RootPin):raise ValueError('exact root pin required')
    path=snapshot_path(root,pin)
    if path.is_symlink() or not path.is_file():raise ValueError('missing or invalid root snapshot')
    return resources.read(path,sha256=pin.snapshot,category='component-root')


def read_committed(root,selection):
    selector=RootSelection(root)
    pin=selector.resolve(selection)
    return pin,read_snapshot(root,pin)


def subject_pin(subject):
    """Transport an already authenticated selection; never infer old membership.

    This is not semantic proof identity: unrelated authored changes need not
    invalidate accepted predicates. Byte receipts/publications bind a physical
    generation separately from those portable logical dependencies.
    """
    pin=getattr(subject,'root_binding',None)
    if pin is None:return None
    if not isinstance(pin,RootPin) or pin.revision!=subject.revision:
        raise ValueError('subject root pin disagrees with logical revision')
    return pin.record()


def require_subject_pin(subject,value):
    expected=subject_pin(subject)
    if value!=expected:raise ValueError('missing or different exact definition root pin')
    return expected


def receipt_selection(store,revision,record):
    """Decode a receipt's exact selector; the ordinary reader proves membership.

    Legacy receipts remain logical-only on legacy stores. Missing physical pins
    are never upgraded by choosing today's canonical or current generation.
    """
    if getattr(store,'backend',None)=='append-first':
        if record is None:raise ValueError('receipt is missing exact definition root pin')
        pin=RootPin.read(record)
        if pin.revision!=revision:raise ValueError('receipt root pin has wrong logical revision')
        store.resolve(pin)
        return pin
    if indexed(store.root):
        if record is None:raise ValueError('receipt is missing exact definition root pin')
        pin=RootPin.read(record)
        if pin.revision!=revision:raise ValueError('receipt root pin has wrong logical revision')
        return pin
    if record is not None:raise ValueError('legacy store cannot authenticate receipt root pin')
    return revision
