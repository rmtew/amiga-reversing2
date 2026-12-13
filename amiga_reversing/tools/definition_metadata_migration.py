"""Explicit one-time metadata codec admission, outside ordinary read/write work.

Current definitions remain authority. No journal, native discovery, second
writer or persistent cache is introduced by this conversion.
"""
import hashlib
from pathlib import Path
from .definition_group_index import MetadataMap
from . import definition_resources as resources

_SOURCE=Path(__file__)
_SOURCE_SHA=hashlib.sha256(_SOURCE.read_bytes()).hexdigest()


def _auth():
    resources.read(_SOURCE,sha256=_SOURCE_SHA,category='tool-source')


def migration_groups(current):
    """Explicit whole-metadata admission; never called by open or ordinary save.

    Re-encode the existing primary maps once. Authored values and old semantic
    proof records are retained verbatim; a root-bound old proof must re-admit
    or widen on use, not be refreshed because its encoding changed.
    """
    _auth()
    from .definition_components import LEGACY_SCHEMA
    from . import definition_policy_records as policies
    previous=current.manifest['groups']
    changes=policies.migration(current)
    from .definition_type_scopes import migrate_label_proofs
    changes.update(migrate_label_proofs(current))
    rebuild=(not isinstance(previous,MetadataMap) or not previous.index.writable)
    from .definition_routine_index import FIELD
    from .definition_project_index import OwnerIndex
    if FIELD in current.manifest and not OwnerIndex(current.store.root,current.manifest[FIELD]['index']).writable:rebuild=True
    rows={}
    # This explicit transition owns the full audit/materialization cost. The
    # normal publisher continues to receive only selected records/ancestors.
    for name,group in previous.items():
        value=changes.get(name,group)
        chunks=value.get('chunks')
        if isinstance(chunks,MetadataMap) and not chunks.index.writable:
            value={**value,'chunks':MetadataMap.create(current.store.root,dict(chunks),domain=chunks.index.domain)}
            changes[name]=value;rebuild=True
        rows[name]=value
    from . import definition_physical_policy as physical,definition_components as cc
    old=previous.get(physical.GROUP)
    if old is not None and old.get('owner_policy_schema')!=physical.SCHEMA:
        # Explicit cold admission derives a primary encoding from the saved
        # definitions, not replay or a new semantic solve. Existing logical
        # type/routine proofs remain verbatim and must still pass on use.
        document=current.document()
        for family in physical.FAMILIES:
            name='policy/'+family
            value=document['policy'].get(family)
            if not isinstance(value,list) or not physical.eligible(family,value):
                raise ValueError('physical policy cannot be admitted without complete primary identities')
            rows[name]=cc._group(current.store.root,['policy',family],value)
            changes[name]=rows[name]
        admitted=physical.admit(current.store.root,document,rows)
        for name in admitted.removed:rows.pop(name,None);changes.pop(name,None)
        rows.update(admitted);changes.update(admitted);rebuild=True
    from . import definition_owned_program as owned_program
    marker='source_globals/symbol_program'
    if marker in rows and owned_program.GROUP not in rows:
        # Explicit existing metadata admission owns this full typed validation.
        # No semantic proof is rebound just because the source codec changes.
        rows=owned_program.admit(current.store,current.document(),rows)
        changes.update({n:rows[n] for n in (owned_program.GROUP,owned_program.PROOFS)})
        rebuild=True
    elif owned_program.GROUP in rows and owned_program.PROOFS not in rows:
        raise ValueError('owned source program lacks dependency authority')
    if not rebuild:
        if not changes and current.manifest['schema']!=LEGACY_SCHEMA:return None
        return previous.changed(changes) if isinstance(previous,MetadataMap) else rows
    marker='source_globals/symbol_program'
    if marker in rows and rows[marker]['header'].get('policy_binding',{}).get('schema')==policies.BINDING:
        rows[marker]={**rows[marker],'header':policies.bind_header(rows[marker]['header'],rows)}
    return MetadataMap.create(current.store.root,rows,groups=True,
        domain=previous.index.domain if isinstance(previous,MetadataMap) else None)


def migration_manifest(current,groups):
    """Upgrade the existing disposable extent projection on admission only."""
    _auth()
    from .definition_components import SCHEMA,CURRENT_SCHEMAS
    from .definition_routine_index import FIELD,prepare
    from .definition_project_index import OwnerIndex
    manifest={**current.manifest,'schema':current.manifest['schema'] if current.manifest['schema'] in CURRENT_SCHEMAS else SCHEMA,'groups':groups}
    if FIELD in manifest:
        index=OwnerIndex(current.store.root,manifest[FIELD]['index'])
        if not index.writable:
            manifest[FIELD]=prepare(current.store.root,groups,domain=index.domain)
    return manifest
