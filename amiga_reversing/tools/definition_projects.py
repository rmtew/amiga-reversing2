"""Thin immutable project manifests over the existing canonical owner store.

There is one writer lock and HEAD. Owner objects/manifests are durable before
that HEAD moves; links never acquire an owner or their own mutable revision.
No original bytes, generated package, solver cache or edit history is stored.
"""
import json
from pathlib import Path

from amiga_reversing.disasm.disk_set import DiskSet
from amiga_reversing.tools import definition_checkpoint as dc
from amiga_reversing.tools.definition_components import _publish
from amiga_reversing.tools.definition_revisions import RevisionStore

SCHEMA = 'restore-current-project-review-v1'
_IMPLEMENTATION = dc.sha(Path(__file__).read_bytes())


class ProjectDefinitions:
    def __init__(self, root, directory, project_root, manifest):
        self.store = RevisionStore(root)
        self.directory, self.project_root = Path(directory), Path(project_root)
        self._validate(manifest)
        self.manifest = manifest
        self.plan = DiskSet.from_input_definitions(directory, manifest['inputs'], project_root=project_root)

    def _validate(self, manifest):
        if dc.sha(Path(__file__).read_bytes()) != _IMPLEMENTATION:
            raise ValueError('project store implementation changed; restart owner')
        if (not isinstance(manifest,dict) or set(manifest) != {'schema','inputs','owners','revision'}
                or manifest['schema'] != SCHEMA or manifest != dc.seal(manifest)):
            raise ValueError('invalid current project revision')
        plan = DiskSet.from_input_definitions(self.directory,manifest['inputs'],project_root=self.project_root)
        owners = {k for k,v in plan.members.items() if v['source'] is not None}
        if not isinstance(manifest['owners'],dict) or set(manifest['owners']) != owners:
            raise ValueError('incomplete canonical current project owners')
        # The sealed project binds the complete canonical inventory. Owner
        # references are resolved and authenticated when consumed, through
        # open_owner/current-head publication. Do not walk untouched owners
        # merely to resolve one member. Full render/verification consumes all
        # owners and fresh() additionally validates every reference spelling.
        # Parsing/sealing this thin root still costs its serialized size; it
        # is not a claim of constant work for arbitrarily large root metadata.

    @classmethod
    def open(cls, root, directory, project_root, *, revision=None):
        store = RevisionStore(root)
        revision = revision or store.resolve_head()
        if revision is None:
            raise ValueError('current project is not admitted')
        manifest = json.loads(store.path(revision).read_bytes())
        if manifest.get('revision') != revision:
            raise ValueError('project revision filename differs')
        return cls(root,directory,project_root,manifest)

    @property
    def revision(self):
        return self.manifest['revision']

    def fresh(self):
        value = json.loads(self.store.path(self.revision).read_bytes())
        self._validate(value)
        if value != self.manifest:
            raise ValueError('immutable project revision changed')
        for revision in value['owners'].values():
            self.store.path(revision)

    def current_head(self):
        revision = self.store._head_unlocked()
        value = json.loads(self.store.path(revision).read_bytes())
        self._validate(value)
        if value['inputs'] != self.manifest['inputs']:
            raise ValueError('current project input ownership changed')
        return value

    def owner_store(self, owner):
        if owner not in self.manifest['owners']:
            raise ValueError('not a canonical project owner')
        return ProjectOwnerStore(self, owner)

    def open_owner(self, owner, original):
        store = self.owner_store(owner)
        current = store.open_current(original,revision=self.manifest['owners'][owner])
        member = self.plan.members[owner]
        header = current.manifest['header']
        context = member['context']
        if (header.get('disk_owner_binding') != {'input_revision':self.manifest['inputs']['revision'],'owner':owner}
                or header['member'] != owner or header['input'] != {'size':member['size'],'sha256':member['sha256']}
                or header['context']['load_address'] != context['load_address']
                or header['context']['entry_address'] != context['entrypoint']):
            raise ValueError('current canonical owner binding differs')
        return current


class ProjectOwnerStore(RevisionStore):
    """Same owner writer/components, with its HEAD published by the project."""
    def __init__(self, project, owner):
        super().__init__(project.store.root)
        self.project, self.owner = project, owner
        self.job_identity = str(self.root.resolve())+":"+owner

    def _head_unlocked(self):
        return self.project.current_head()['owners'][self.owner]

    def _publish_component_head(self, manifest, *, fault=None):
        parent = self.project.current_head()
        validate_inputs=getattr(self.project,'validate_inputs',None)
        if validate_inputs is None:
            raise ValueError('canonical project writer needs freshly authenticated original media')
        validate_inputs()
        # Called inside the same RevisionStore writer lock, after ordinary
        # owner dependency/stale checks and all object/manifest fsyncs.
        value = dc.seal({**parent, 'owners':{**parent['owners'],self.owner:manifest['revision']}})
        _publish(self.project.store,value,fault=fault)
        self.published_project_revision=value["revision"]


class AdmissionOwnerStore(RevisionStore):
    """One-time migration staging; no HEAD is visible until all owners exist."""
    def _head_unlocked(self):
        return None

    def _publish_component_head(self, manifest, *, fault=None):
        # _publish has already persisted its immutable manifest and objects.
        if fault:
            fault('owner_staged')
