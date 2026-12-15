"""Authored identity in the accepted typed program, before native lowering.

Subjects and reference bindings live in their owning definition records. There
is no catalogue, allocation counter, history lookup or alternate reducer.
"""
import copy
import uuid
from .behaviour_validation import LoadedSource

LOADED_SOURCE=LoadedSource(__file__)


def _auth():
    from amiga_reversing.tools import definition_resources as resources
    frame=resources.current()
    if frame is None:LOADED_SOURCE.require_current()
    else:frame.read(LOADED_SOURCE.path,sha256=LOADED_SOURCE.sha256,category="tool-source")

SUBJECT='authored_subject'
REFERENCES='authored_references'
TYPE_KEYS=frozenset(('struct_name','struct','pointer_struct','base_struct','tag_root_struct'))
DEFINITIONS=('custom_structs','target_equates','rsset_layout_regions')


def require(subject,owner=None,*,family='custom_structs'):
    _auth()
    if (not isinstance(subject,dict) or set(subject)!={'producer','id'}
        or set(subject.get('producer',{}))!={'owner','family'}
        or family not in DEFINITIONS or subject['producer']['family']!=family
        or not isinstance(subject['producer']['owner'],str) or not subject['producer']['owner']
        or not isinstance(subject['id'],str) or len(subject['id'])!=32
        or any(c not in '0123456789abcdef' for c in subject['id'])
        or owner is not None and subject['producer']['owner']!=owner):
        raise ValueError('invalid or wrong-owner authored type subject')
    return subject


def create(owner,family='custom_structs'):
    _auth()
    return {'producer':{'owner':owner,'family':family},'id':uuid.uuid4().hex}


def _bindings(row,types):
    """Only explicit typed fields; never search expressions or source spelling."""
    result={}
    for key,value in row.items():
        if key in TYPE_KEYS and isinstance(value,str) and value in types:
            result[key]=types[value]
        elif key=='type_binding' and isinstance(value,dict) and value.get('binding_kind')=='custom_struct':
            name=value.get('bound_type_id')
            if name not in types:raise ValueError('authored type binding has absent subject')
            result['type_binding.bound_type_id']=types[name]
    return result


def reference_rows(policy):
    """The shared typed contribution traversal, not a spelling scan."""
    def rows(row):
        if not isinstance(row,dict):return
        yield row
        for key,items in row.items():
            if key not in (SUBJECT,REFERENCES) and isinstance(items,(list,tuple)):
                for child in items:yield from rows(child)
    for items in policy.values():
        if isinstance(items,(list,tuple)):
            for row in items:yield from rows(row)


def type_subjects(policy,owner):
    types={};ids=set()
    for row in policy.get('custom_structs',[]):
        subject=require(row.get(SUBJECT),owner)
        if row['name'] in types or subject['id'] in ids:raise ValueError('duplicate authored type subject or name')
        types[row['name']]=subject;ids.add(subject['id'])
    return types


def require_definitions(policy,owner):
    for family in DEFINITIONS:
        ids=set()
        for row in policy.get(family,[]):
            subject=require(row.get(SUBJECT),owner,family=family)
            if subject['id'] in ids:raise ValueError('duplicate authored declaration subject')
            ids.add(subject['id'])


def _bind_owned(value,owner):
    """Only the reducer's newly owned candidate may be updated in place."""
    require_definitions(value,owner)
    types=type_subjects(value,owner)
    for row in reference_rows(value):
        expected=_bindings(row,types);actual=row.get(REFERENCES)
        if actual is not None and actual!=expected:raise ValueError('stale authored type reference binding')
        if expected:row[REFERENCES]=copy.deepcopy(expected)
        else:row.pop(REFERENCES,None)
    return value


def bind_policy(policy,owner,*,admission=False):
    """Bind actual schema references, and reject a stale same-name substitute.

    Admission creates subjects once. Normal operations preserve supplied
    subjects; only their shared reducer is allowed to create a new subject.
    """
    _auth()
    value=copy.deepcopy(policy)
    if admission:
        for family in DEFINITIONS:
            for row in value.get(family,[]):
                if SUBJECT in row:raise ValueError('fresh admission cannot import authored identities')
                row[SUBJECT]=create(owner,family)
    return _bind_owned(value,owner)


def transition(before,after,command,parameters,*,owner=None,expected_subject=None,created_definitions=()):
    """Identity part of the shared semantic reducer, not a post-save patch."""
    _auth()
    prior=before.get('custom_structs',[])
    subjects=[row[SUBJECT] for family in DEFINITIONS for row in before.get(family,[]) if SUBJECT in row]
    if subjects:
        inferred=require(subjects[0],family=subjects[0]['producer']['family'])['producer']['owner']
        if owner is not None and owner!=inferred:raise ValueError('authored producer owner changed')
        owner=inferred
        # New consumers may be bound below, but accepted consumers must
        # already carry complete identity. Do not repair a missing preimage.
        require_policy(before,owner,required=True)
    if owner is None:
        if expected_subject is not None:raise ValueError('subject-targeted edit requires accepted authored identity')
        return after
    old_name=parameters.get('previous_name',parameters.get('struct_name',parameters.get('name')))
    old=next((r for r in prior if r['name']==old_name),None)
    if expected_subject is not None and (old is None or require(expected_subject,owner)!=old.get(SUBJECT)):
        raise ValueError('stale authored subject; same name is a different type')
    value=copy.deepcopy(after)
    for row in value.get('custom_structs',[]):
        predecessor=old if command=='target.custom_struct.rename' and row['name']==parameters['name'] else next((r for r in prior if r['name']==row['name']),None)
        if predecessor is None:
            if not (command=='target.custom_struct.add' and row['name']==parameters['name'] or row['name'] in created_definitions):raise ValueError('unowned authored type creation')
            row[SUBJECT]=create(owner)
        else:row[SUBJECT]=copy.deepcopy(require(predecessor.get(SUBJECT),owner))
    for family,stem in (('target_equates','equate'),('rsset_layout_regions','rsset_region')):
        key=(lambda r:r['name']) if family=='target_equates' else (lambda r:(r.get('layout_name') or 'app',r.get('base_symbol') or '__amiga_app_base__',r['offset']))
        for row in value.get(family,[]):
            previous=parameters.get('previous_name') if family=='target_equates' and command=='target.equate.rename' and row['name']==parameters['name'] else key(row)
            predecessor=next((r for r in before.get(family,[]) if key(r)==previous),None)
            if predecessor is None:
                # Only the typed reducer factory may supply a new declaration.
                # Do not repair missing ownership in this validation boundary.
                require(row.get(SUBJECT),owner,family=family)
            else:row[SUBJECT]=copy.deepcopy(require(predecessor.get(SUBJECT),owner,family=family))
    # Existing rename logic changes only typed spellings. Embedded references
    # keep their subjects. Added/edited references are freshly bound by the
    # reducer, whereas unchanged records must retain their accepted binding.
    return _bind_owned(value,owner)


def resolve(types,subject,owner=None):
    require(subject,owner)
    found=[(i,row) for i,row in enumerate(types) if row.get(SUBJECT)==subject]
    if len(found)!=1:raise ValueError('authored type subject absent or ambiguous')
    return found[0]


def require_policy(policy,owner,*,required=False):
    """An accepted producer may not infer missing authored reference bindings."""
    _auth()
    if not required and not any(row.get(SUBJECT) is not None for family in DEFINITIONS for row in policy.get(family,[])):return
    require_definitions(policy,owner)
    types=type_subjects(policy,owner)
    for row in reference_rows(policy):
        expected=_bindings(row,types)
        if (expected and row.get(REFERENCES)!=expected or
                not expected and REFERENCES in row):
            raise ValueError('accepted policy lacks authored reference coverage')


def native_policy(policy,owner=None):
    """Validate subject bindings before borrowing their semantic ABI values.

    Authored subjects remain in the canonical input and its read claims. They
    are not semantic fields in the native policy ABI (whose nested records
    deliberately reject unknown keys). Full and selected producers use this
    same ephemeral lowering; effects/absence/unknown fields are unchanged.
    """
    subjects=[r[SUBJECT] for family in DEFINITIONS for r in policy.get(family,[]) if SUBJECT in r]
    if subjects and owner is None:owner=require(subjects[0],family=subjects[0]['producer']['family'])['producer']['owner']
    def contains_reference(value):
        if isinstance(value,dict):
            return REFERENCES in value or any(contains_reference(v) for v in value.values())
        if isinstance(value,(list,tuple)):return any(contains_reference(v) for v in value)
        return False
    require_policy(policy,owner,required=bool(subjects) or contains_reference(policy))
    definitions={id(row) for family in DEFINITIONS for row in policy.get(family,[])}
    typed_rows={id(row) for row in reference_rows(policy)}
    def lower(value):
        if isinstance(value,dict):
            # Only fields owned/validated by the typed producer can disappear
            # at the ABI boundary. Reserved-looking keys in opaque dictionaries
            # must not hide an unsupported semantic input from native parsing.
            if (SUBJECT in value and id(value) not in definitions or
                    REFERENCES in value and id(value) not in typed_rows):
                raise ValueError('authored identity has no typed contribution owner')
            return {k:lower(v) for k,v in value.items() if k not in (SUBJECT,REFERENCES)}
        if isinstance(value,(list,tuple)):return [lower(v) for v in value]
        return value
    return lower(policy)
