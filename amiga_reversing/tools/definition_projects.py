"""Thin immutable project manifests over the existing canonical owner store.

There is one writer lock and HEAD. Owner objects/manifests are durable before
that HEAD moves; links never acquire an owner or their own mutable revision.
No original bytes, generated package, solver cache or edit history is stored.
"""

import json
from pathlib import Path

from amiga_reversing.disasm.disk_set import DiskSet
from amiga_reversing.tools import definition_checkpoint as dc
from amiga_reversing.tools import definition_resources as resources
from amiga_reversing.tools.definition_components import _publish, _read
from amiga_reversing.tools.definition_input_index import IndexedInputPlan
from amiga_reversing.tools.definition_project_index import OwnerIndex
from amiga_reversing.tools.definition_revisions import RevisionStore

LEGACY_SCHEMA = "restore-current-project-review-v1"
PREVIOUS_SCHEMA = "restore-current-project-review-v2"
KEY_PATH_SCHEMA = "restore-current-project-review-v3"
PAGE_SCHEMA = "restore-current-project-review-v4"
SCHEMA = "restore-current-project-review-v5"
PINNED_MEDIA_SCHEMA = "restore-current-project-review-v6"
PINNED_TOOL_SCHEMA = "restore-current-project-review-v7"
INDEXED_SCHEMAS = (SCHEMA, PINNED_MEDIA_SCHEMA, PINNED_TOOL_SCHEMA, PAGE_SCHEMA, KEY_PATH_SCHEMA, PREVIOUS_SCHEMA)
_IMPLEMENTATION = dc.sha(Path(__file__).read_bytes())


def seal_project(root,value):
    from . import definition_primary_references as primary
    from .definition_components import _seal
    if primary.active(root):
        primary.seal(root)
        value={**value,'record_storage':{'schema':primary.SCHEMA}}
    return _seal(value)


def _open_record(raw):
    from .definition_components import _open_root
    return _open_root(raw)


class ProjectDefinitions:
    def __init__(self, root, directory, project_root, manifest):
        self.store = RevisionStore(root)
        self.directory, self.project_root = Path(directory), Path(project_root)
        self._validate(manifest)
        self.record = manifest
        if manifest.get('record_storage',{}).get('schema')=='restore-sealed-record-sets-v1':
            from .definition_primary_references import bind_root
            bind_root(self.store.root)
        self.root_binding=getattr(manifest,'root_pin',None)
        self._prepared_frame=getattr(manifest,'producer_frame',None)
        if manifest["schema"] in INDEXED_SCHEMAS:
            inputs = _read(self.store.root, manifest["inputs"], category="input-index")
            if manifest["schema"] in (SCHEMA, PINNED_MEDIA_SCHEMA, PINNED_TOOL_SCHEMA, PAGE_SCHEMA):
                from amiga_reversing.tools.definition_project_index import (
                    FORMAT, PREVIOUS_FORMAT,
                    PAGE_FORMAT,
                )

                expected_formats = (PAGE_FORMAT,) if manifest["schema"] == PAGE_SCHEMA else (FORMAT,PREVIOUS_FORMAT)

                if (
                    manifest["owners"].get("format") not in expected_formats
                    or inputs.get("schema") != "restore-indexed-inputs-v2"
                    or any(
                        inputs.get(k, {}).get("format") not in expected_formats
                        for k in ("members", "links")
                    )
                ):
                    raise ValueError(
                        "project requires matching key codec; explicit migration required"
                    )
            owners = OwnerIndex(self.store.root, manifest["owners"])
        else:
            inputs, owners = manifest["inputs"], manifest["owners"]
        self.manifest = {**manifest, "inputs": inputs, "owners": owners}

        def plan():
            if inputs.get("schema") in (
                "restore-indexed-inputs-v1",
                "restore-indexed-inputs-v2",
            ):
                return (
                    IndexedInputPlan(self.store.root, directory, project_root, inputs),
                    resources.retained_size(inputs),
                    None,
                )
            value = DiskSet.from_input_definitions(
                directory, inputs, project_root=project_root
            )
            from types import MappingProxyType

            record = resources.freeze(value.current_input_definitions)
            value.current_input_definitions = record
            value.manifest = record["manifest"]
            value._member_index = MappingProxyType(
                {m["id"]: m for m in value.manifest["members"]}
            )
            value._restore_input_capability = (
                value.current_input_definitions,
                value.manifest,
                value._member_index,
            )
            return value, resources.retained_size(record), None

        frame = resources.current()
        key = (
            "input-plan",
            str(self.directory.absolute()),
            str(self.project_root.absolute()),
            inputs["revision"],
            manifest["inputs"].get("sha256")
            if manifest["schema"] in INDEXED_SCHEMAS
            else inputs["revision"],
        )
        if frame:
            # The immutable Python plan remains alive through this facade's
            # strong reference; it has no invalidating native destructor.
            with resources.POOL.lease(key, plan) as value:
                self.plan = value
        else:
            self.plan = plan()[0]

    def _validate(self, manifest):
        if dc.sha(Path(__file__).read_bytes()) != _IMPLEMENTATION:
            raise ValueError("project store implementation changed; restart owner")
        from .definition_components import _seal
        expected = {"schema", "inputs", "owners", "revision"}
        if "record_storage" in manifest:
            if manifest["record_storage"]!={"schema":"restore-sealed-record-sets-v1"}:raise ValueError("invalid project record storage")
            expected.add("record_storage")
        if isinstance(manifest, dict):
            if "callable_callers" in manifest and manifest.get("schema") in (SCHEMA,PINNED_MEDIA_SCHEMA,PINNED_TOOL_SCHEMA):
                expected.add("callable_callers")
            if manifest.get("schema") in (PINNED_MEDIA_SCHEMA, PINNED_TOOL_SCHEMA):
                expected.add("input_authority")
            if manifest.get("schema") == PINNED_TOOL_SCHEMA:
                expected.add("tool_authority")
        if (
            not isinstance(manifest, dict)
            or set(manifest) != expected
            or manifest["schema"] not in (*INDEXED_SCHEMAS, LEGACY_SCHEMA)
            or manifest != _seal(manifest)
        ):
            raise ValueError("invalid current project revision")
        if manifest["schema"] in INDEXED_SCHEMAS:
            for field in ("inputs", "owners", *(("callable_callers",) if "callable_callers" in manifest else ())):
                if (
                    not isinstance(manifest[field], dict)
                    or not {"sha256", "size"} <= manifest[field].keys()
                ):
                    raise ValueError("invalid indexed project binding")
            if manifest["schema"] == PINNED_TOOL_SCHEMA:
                from amiga_reversing.disasm.sealed_native import validate_descriptor
                validate_descriptor(manifest['tool_authority'])
            if manifest["schema"] in (PINNED_MEDIA_SCHEMA,PINNED_TOOL_SCHEMA):
                authority=manifest['input_authority']
                if (not isinstance(authority,dict) or set(authority)!={'kind','input_revision','input_binding_sha256'}
                    or authority['kind']!='sealed_media_v1'
                    or authority['input_binding_sha256']!=manifest['inputs']['sha256']):
                    raise ValueError('invalid sealed-media authority binding')
                inputs=_read(self.store.root,manifest['inputs'],category='input-index')
                if authority['input_revision']!=inputs['revision']:
                    raise ValueError('sealed-media input revision differs')
        else:
            plan = DiskSet.from_input_definitions(
                self.directory, manifest["inputs"], project_root=self.project_root
            )
            if set(manifest["owners"]) != {
                k for k, v in plan.members.items() if v["source"] is not None
            }:
                raise ValueError("incomplete canonical current project owners")

    @staticmethod
    def indexed(store, inputs, owners):
        return seal_project(store.root,
            {
                "schema": SCHEMA,
                "inputs": IndexedInputPlan.encode(store.root, inputs),
                "owners": OwnerIndex.create(store.root, owners).descriptor,
            }
        )

    @classmethod
    def open(cls, root, directory, project_root, *, revision=None):
        store = RevisionStore(root)
        revision = revision or store.current_root()
        if revision is None:
            raise ValueError("current project is not admitted")
        from . import definition_root_selection as selection
        expected=revision.revision if isinstance(revision,selection.RootPin) else revision
        raw,binding=store.read_root(revision)
        manifest=_open_record(raw)
        if manifest.get("revision") != expected:
            raise ValueError("project revision filename differs")
        value=cls(root,directory,project_root,manifest)
        value.root_binding=binding if selection.indexed(store.root) else None
        return value

    @property
    def revision(self):
        return self.manifest["revision"]

    def _root_bytes(self,revision,*,exact=None):
        from . import definition_root_selection as selection
        if selection.indexed(self.store.root):
            frame=resources.current()
            if (exact is not None and exact==self.root_binding and self._prepared_frame is not None
                    and self._prepared_frame() is frame and frame is not None
                    and getattr(frame,'generated_roots',{}).get(id(self.record))==(self.store.root,self.record)):
                return selection.read_snapshot(self.store.root,exact)
            return selection.read_committed(self.store.root,exact or revision)[1]
        return self.store.read_root(revision)[0]

    def fresh(self, *, owners=None):
        value = _open_record(
            self._root_bytes(self.revision,exact=self.root_binding)
        )
        self._validate(value)
        if value != self.record:
            raise ValueError("immutable project revision changed")
        if owners is None:
            for revision in self.manifest['owners'].values():self.store.check_revision(revision)
        else:
            for name in owners:self.store.check_revision(self.manifest['owners'][name])

    def current_head(self):
        revision = self.store._head_unlocked()
        value = _open_record(
            self._root_bytes(self.store.current_root())
        )
        self._validate(value)
        if value["inputs"] != self.record["inputs"] or value.get("input_authority") != self.record.get("input_authority") or value.get("tool_authority") != self.record.get("tool_authority"):
            raise ValueError("current project input ownership changed")
        return {
            **value,
            "inputs": self.manifest["inputs"],
            "owners": OwnerIndex(self.store.root, value["owners"])
            if value["schema"] in INDEXED_SCHEMAS
            else value["owners"],
        }

    def owner_store(self, owner):
        if owner not in self.manifest["owners"]:
            raise ValueError("not a canonical project owner")
        return ProjectOwnerStore(self, owner)

    def open_owner(self, owner, original, *, check_imports=True):
        store = self.owner_store(owner)
        store.original=original
        revision=self.manifest['owners'][owner]
        frame=resources.current()
        if self._prepared_frame is not None and self._prepared_frame() is frame and frame is not None:
            from .definition_components import CurrentDefinitions
            owned=[value for root,value in getattr(frame,'generated_roots',{}).values()
                   if root==store.root and value['revision']==revision and value.get('header',{}).get('member')==owner]
            if owned:
                if len({value.root_pin for value in owned})!=1:raise ValueError('ambiguous prepared canonical owner generation')
                current=CurrentDefinitions.from_prepared(store,original,owned[-1])
            else:current=store.open_current(original,revision=revision)
        else:current=store.open_current(original,revision=revision)
        self.require_owner_binding(owner,current)
        from .definition_callable_imports import require_current
        if check_imports:require_current(current)
        return current

    def require_owner_binding(self,owner,current):
        """The same canonical identity for open and accepted-source producers."""
        if getattr(current.store,'project',None) is not self or getattr(current.store,'owner',None)!=owner:
            raise ValueError('current canonical owner store differs')
        member = self.plan.members[owner]
        header = current.manifest["header"]
        context = member["context"]
        if (
            header.get("disk_owner_binding")
            != {"input_revision": self.manifest["inputs"]["revision"], "owner": owner}
            or header["member"] != owner
            or header["input"] != {"size": member["size"], "sha256": member["sha256"]}
            or header["context"]["load_address"] != context["load_address"]
            or header["context"]["entry_address"] != context["entrypoint"]
        ):
            raise ValueError("current canonical owner binding differs")
        return member


class ProjectOwnerStore(RevisionStore):
    """Same owner writer/components, with its HEAD published by the project."""

    def __init__(self, project, owner):
        super().__init__(project.store.root)
        self.project, self.owner = project, owner
        self.job_identity = str(self.root.resolve()) + ":" + owner

    def _head_unlocked(self):
        return self.project.current_head()["owners"][self.owner]

    def prepare_component_head(self,manifest,owner_parent):
        from .definition_components import object_access
        with object_access(self.root):return self._prepare_component_head(manifest,owner_parent)

    def _prepare_component_head(self,manifest,owner_parent):
        revision = self.project.store._head_unlocked()
        parent = _open_record(
            self.project._root_bytes(self.project.store.current_root())
        )
        self.project._validate(parent)
        if parent["inputs"] != self.project.record["inputs"] or parent.get("input_authority") != self.project.record.get("input_authority") or parent.get("tool_authority") != self.project.record.get("tool_authority"):
            raise ValueError("current project input ownership changed")
        if parent["schema"] not in (SCHEMA, PINNED_MEDIA_SCHEMA, PINNED_TOOL_SCHEMA):
            raise ValueError(
                "legacy flat project requires explicit indexed migration before editing"
            )
        validate_inputs = getattr(self.project, "validate_inputs", None)
        if validate_inputs is None:
            raise ValueError(
                "canonical project writer needs freshly authenticated original media"
            )
        if OwnerIndex(self.root,parent['owners'])[self.owner]!=owner_parent.revision:
            return None
        owners = OwnerIndex(self.root, parent["owners"]).with_value(
            self.owner, manifest["revision"]
        )
        from . import definition_callable_imports as ci
        index=(OwnerIndex(self.root,parent['callable_callers']) if 'callable_callers' in parent else None)
        relevant=getattr(self,'callable_import_edit',False) or (index is not None and
            (index.get('in:'+self.owner,[]) or index.get('out:'+self.owner,[])))
        fields={**parent,'owners':owners.descriptor}
        if relevant:
            from .definition_components import CurrentDefinitions
            old=owner_parent
            if old is None:raise ValueError('canonical callable publication needs its authenticated parent')
            new=CurrentDefinitions.from_prepared(self,self.original,manifest)
            before,after=ci.policy(old),ci.policy(new)
            if index is not None and index.get('in:'+self.owner,[]) and (ci.local_contracts(before)!=ci.local_contracts(after) or
                    old.manifest['groups'].get('definitions/spans')!=new.manifest['groups'].get('definitions/spans')):
                raise ValueError('coordinated_callable_publication_required: dependent caller must be prepared before callee publication')
            live_project=ProjectDefinitions(self.root,self.project.directory,self.project.project_root,parent)
            live_project.validate_inputs=self.project.validate_inputs
            live_project.callable_owner_values=self.project.callable_owner_values
            ci.require_policy_current(new,after,live_project)
            index=ci.update_index(self.root,index,self.owner,before,after)
            if index is not None and len(index):fields['callable_callers']=index.descriptor
            else:fields.pop('callable_callers',None)
        from .definition_components import _persist_manifest
        value=_persist_manifest(self.project.store,seal_project(self.root,fields))
        return revision,manifest['revision'],value

    def component_head_current(self,prepared):
        before,_,value=prepared
        if self.project.store._head_unlocked()!=before:return False
        if value.selection_plan is not None:
            from .definition_root_selection import RootSelection
            return RootSelection(self.root).head()==value.selection_plan.before
        return True

    def _publish_component_head(self,manifest,*,fault=None,prepared=None):
        if prepared is None:
            parent=getattr(self,'publication_parent',None)
            if parent is None:raise ValueError('canonical publication requires its owned parent')
            prepared=self.prepare_component_head(manifest,parent)
        if prepared is None:raise ValueError('stale canonical publication parent')
        if prepared[1]!=manifest['revision'] or not self.component_head_current(prepared):raise ValueError('stale canonical publication')
        self.project.validate_inputs()
        value=prepared[2]
        _publish(self.project.store,value,fault=fault)
        self.published_project_revision=value['revision']


class AdmissionOwnerStore(RevisionStore):
    """One-time migration staging; no HEAD is visible until all owners exist."""

    def _head_unlocked(self):
        return None

    def _publish_component_head(self, manifest, *, fault=None,prepared=None):
        # _publish has already persisted its immutable manifest and objects.
        if fault:
            fault("owner_staged")


@resources.scoped
def migrate_project(project, *, expected_revision, owner_values=None):
    """Explicit one-time portable index migration, with no history or analysis."""
    if project.record["schema"] in (SCHEMA, PINNED_MEDIA_SCHEMA, PINNED_TOOL_SCHEMA):
        return _migrate_owner_metadata(project, owner_values, expected_revision)
    if project.record["schema"] not in (
        LEGACY_SCHEMA,
        PREVIOUS_SCHEMA,
        KEY_PATH_SCHEMA,
        PAGE_SCHEMA,
    ):
        raise ValueError("project already has indexed current definitions")
    if expected_revision != project.revision:
        raise ValueError("stale project migration base")
    inputs = (
        project.manifest["inputs"]
        if project.record["schema"] == LEGACY_SCHEMA
        else project.plan.input_definitions()
    )
    candidate = ProjectDefinitions.indexed(
        project.store, inputs, dict(project.manifest["owners"])
    )
    with project.store._lock(exclusive=True):
        if project.store._head_unlocked() != expected_revision:
            raise ValueError("stale project migration base")
        validate = getattr(project, "validate_inputs", None)
        if validate is None:
            raise ValueError("project migration needs authenticated originals")
        validate()
        _publish(project.store, candidate)
    return {
        "revision": candidate["revision"],
        "prior_revision": project.revision,
        "migration": "project_to_compressed_key_index",
        "one_time_history_read": False,
        "semantic_analysis_runs": 0,
    }


def _migrate_owner_metadata(project, values, expected_revision):
    """One atomic project root over fully staged canonical metadata migrations."""
    if values is None or expected_revision != project.revision:
        raise ValueError('stale project migration base or missing authenticated owners')
    owners = project.manifest['owners']
    changes = {}
    for name in owners:
        source = project.plan._member_source(name, values)
        current = project.open_owner(name, source.path)
        from .definition_metadata_migration import migration_groups,migration_manifest
        groups=migration_groups(current)
        if groups is None:continue
        current._fresh_export_subject(source.path)
        current.authenticate_objects()
        # AdmissionOwnerStore writes durable immutable objects/roots but never
        # exposes an owner HEAD. One final project HEAD is the only publication.
        stage = AdmissionOwnerStore(project.store.root)
        candidate = _publish(stage, migration_manifest(current,groups))
        changes[name] = candidate['revision']
    input_upgrade=hasattr(project.plan,'record') and ('assembly_owners' not in project.plan.record or
        any(not OwnerIndex(project.store.root,project.plan.record[k]).writable for k in ('members','links','assembly_owners') if k in project.plan.record))
    index_upgrade=not owners.writable
    if index_upgrade:owners=OwnerIndex.create(project.store.root,dict(owners))
    call_upgrade='callable_callers' in project.record and not OwnerIndex(project.store.root,project.record['callable_callers']).writable
    if not changes and not input_upgrade and not index_upgrade and not call_upgrade:raise ValueError('project already has indexed current definitions')
    for name, revision in sorted(changes.items()):owners=owners.with_value(name, revision)
    fields={**project.record,'owners':owners.descriptor}
    if 'callable_callers' in fields:
        calls=OwnerIndex(project.store.root,fields['callable_callers'])
        if not calls.writable:fields['callable_callers']=OwnerIndex.create(project.store.root,dict(calls)).descriptor
    if input_upgrade:
        fields['inputs']=IndexedInputPlan.encode(project.store.root,project.plan.input_definitions())
        if 'input_authority' in fields:
            fields['input_authority']={**fields['input_authority'],'input_binding_sha256':fields['inputs']['sha256']}
    candidate = seal_project(project.store.root,fields)
    with project.store._lock(exclusive=True):
        if project.store._head_unlocked() != expected_revision:
            raise ValueError('stale project migration base')
        validate = getattr(project, 'validate_inputs', None)
        if validate is None:raise ValueError('project migration needs authenticated originals')
        validate()
        _publish(project.store, candidate)
    return {'revision':candidate['revision'],'prior_revision':project.revision,
            'migration':'indexed_assembly_bindings' if input_upgrade else 'indexed_owner_metadata','one_time_history_read':False,
            'semantic_analysis_runs':0,'migrated_owners':sorted(changes)}
