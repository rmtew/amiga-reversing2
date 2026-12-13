"""Portable indexed input bindings; canonical recovery/build stays in DiskSet.

Ordinary owner lookup reads only its binding and radix path. Explicit full
recovery reconstructs the original flat input contract in a detached resource
frame: admission metadata is not silently added to an edit's read set.
"""

from collections.abc import Mapping, Sequence
from pathlib import Path

from amiga_reversing.disasm.disk_set import DiskSet
from amiga_reversing.tools import definition_checkpoint as dc
from amiga_reversing.tools.definition_components import _put as _store
from amiga_reversing.tools.definition_components import _read as _load


def _put(root, value):
    return _store(root, value, category="input-index")


def _read(root, row):
    if set(row) == {"sha256"}:
        digest = row["sha256"]
        from .definition_primary_references import Identity
        if isinstance(digest,Identity):return _load(root,{"sha256":digest,"size":digest.logical_size},category="input-index")
        if (
            not isinstance(digest, str)
            or len(digest) != 64
            or any(c not in "0123456789abcdef" for c in digest)
        ):
            raise ValueError("invalid indexed input identity")
        raw = resources.read(
            root / "objects" / (digest + ".json"), sha256=digest, category="input-index"
        )
        return resources.parsed(raw, identity=digest)
    return _load(root, row, category="input-index")


def _reference(root, value):
    # Content identity binds both content and length. Avoid redundant variable
    # size fields in the hot routing root; cold sections authenticate on use.
    return {"sha256": _put(root, value)["sha256"]}


from amiga_reversing.tools import definition_resources as resources
from amiga_reversing.tools.definition_project_index import OwnerIndex

LEGACY_SCHEMA = "restore-indexed-inputs-v1"
SCHEMA = "restore-indexed-inputs-v2"


class MemberBindings(Mapping):
    def __init__(self, root, descriptor):
        self.root, self.index = root, OwnerIndex(root, descriptor)

    def __iter__(self):
        return iter(self.index)

    def __len__(self):
        return len(self.index)

    def __getitem__(self, name):
        return _read(self.root, self.index[name])


class MemberRows(Sequence):
    def __init__(self, members, order, root):
        self.members, self.order, self.root = members, order, root

    def __len__(self):
        return len(self.members)

    def __getitem__(self, index):
        order = _read(self.root, self.order)
        if isinstance(index, slice):
            return [self.members[name] for name in order[index]]
        return self.members[order[index]]


class MediaRows(Sequence):
    def __init__(self, root, reference):
        self.root, self.reference = root, reference

    def __len__(self):
        return len(_read(self.root, self.reference))

    def __getitem__(self, index):
        rows = _read(self.root, self.reference)
        if isinstance(index, slice):
            return [row["summary"] for row in rows[index]]
        return rows[index]["summary"]


class IndexedInputPlan(DiskSet):
    @staticmethod
    def encode(root, record):
        # This is one-time admission/migration, never a hot-path conversion.
        manifest = record["manifest"]
        members = OwnerIndex.create(
            root, {m["id"]: _put(root, m) for m in manifest["members"]}
        )
        links = OwnerIndex.create(
            root,
            {
                r["member"]: r
                for r in manifest["relationships"]
                if r["kind"] == "embedded"
            },
        )
        # An authenticated canonical-owner binding, admitted with the original
        # flat definitions. Point queries do not rediscover reverse links.
        by_name={m['id']:m for m in manifest['members']}
        forward={r['member']:r for r in manifest['relationships'] if r['kind']=='embedded'}
        assembly={name:{'member':members[name],'aliases':[]} for name,m in by_name.items() if m['source'] is not None}
        for name,m in by_name.items():
            if m['source'] is not None:continue
            owner=name;bias=0;seen=set()
            while owner in forward:
                if owner in seen:raise ValueError('cyclic admitted assembly ownership')
                seen.add(owner);link=forward[owner];bias+=link['offset'];owner=link['owner']
            assembly[owner]['aliases'].append({'name':name,'offset':bias,'member':members[name]})
        assembly_index=OwnerIndex.create(root,{name:_reference(root,row) for name,row in assembly.items()})
        media = [
            {
                "summary": {k: v for k, v in m.items() if k != "outputs"},
                "record": _put(root, m),
            }
            for m in manifest["media"]
        ]
        return _put(
            root,
            {
                "schema": SCHEMA,
                "revision": record["revision"],
                "record_schema": record["schema"],
                "extras": {
                    k: v
                    for k, v in record.items()
                    if k not in ("schema", "manifest", "recipes", "revision")
                },
                "header": {
                    k: v
                    for k, v in manifest.items()
                    if k not in ("members", "media", "relationships")
                },
                "members": members.descriptor,
                "member_order": _reference(
                    root, [m["id"] for m in manifest["members"]]
                ),
                "links": links.descriptor,
                'assembly_owners':assembly_index.descriptor,
                "relationships": _reference(root, manifest["relationships"]),
                "media": _reference(root, media),
                "recipes": _reference(
                    root,
                    {
                        name: _reference(root, recipe)
                        for name, recipe in record["recipes"].items()
                    },
                ),
            },
        )

    def __init__(self, store_root, directory, project_root, record):
        self.store_root = Path(store_root)
        self.root = Path(directory)
        self.project_root = Path(project_root)
        if record.get("schema") not in (SCHEMA, LEGACY_SCHEMA):
            raise ValueError("incompatible indexed input schema")
        record = resources.freeze(record)
        self.record = record
        self.authentication_identity = dc.sha(dc.canonical(record))
        self.package = None
        self.current_input_definitions = record
        self._bindings = MemberBindings(self.store_root, record["members"])
        self._links = OwnerIndex(self.store_root, record["links"])
        self.manifest = {
            **record["header"],
            "members": MemberRows(
                self._bindings, record["member_order"], self.store_root
            ),
            "media": (
                MediaRows(self.store_root, record["media"])
                if record["schema"] == SCHEMA
                else [dict(m["summary"]) for m in record["media"]]
            ),
        }

    @property
    def revision(self):
        return self.record["revision"]

    @property
    def members(self):
        return self._bindings

    def _require_input_definitions(self):
        if (
            self.current_input_definitions is not self.record
            or self.package is not None
            or self._bindings.index.descriptor!=self.record['members']
            or self._links.descriptor!=self.record['links']
            or any(self.manifest.get(k)!=v for k,v in self.record['header'].items())
        ):
            raise ValueError("indexed input capability rebound")

    def owner(self, member_id):
        self._require_input_definitions()
        if member_id not in self.members:
            raise ValueError("unknown disk-set member")
        bias = 0
        seen = set()
        while member_id in self._links:
            if member_id in seen:
                raise ValueError("cyclic indexed member relationship")
            seen.add(member_id)
            link = self._links[member_id]
            bias += link["offset"]
            member_id = link["owner"]
        return member_id, bias

    def linked_views(self):
        return {
            name: {"owner": self.owner(name)[0], "offset": self.owner(name)[1]}
            for name in self._links
        }

    def assembly_names(self):
        if 'assembly_owners' not in self.record:
            raise ValueError('explicit indexed assembly-binding migration required')
        return iter(OwnerIndex(self.store_root,self.record['assembly_owners']))

    def assembly_record(self,owner):
        self._require_input_definitions()
        if self.record['extras']['tools']!=DiskSet._input_definition_tools():
            raise ValueError('indexed input implementation changed; reviewed re-admission required')
        if 'assembly_owners' not in self.record:
            raise ValueError('explicit indexed assembly-binding migration required')
        index=OwnerIndex(self.store_root,self.record['assembly_owners'])
        row=_read(self.store_root,index[owner])
        if row['member']!=self._bindings.index[owner]:raise ValueError('canonical assembly binding differs')
        member=_read(self.store_root,row['member'])
        if member['id']!=owner or member['source'] is None:raise ValueError('not a canonical assembly owner')
        aliases=[]
        for alias in row['aliases']:
            name=alias['name']
            if alias['member']!=self._bindings.index[name] or self.owner(name)!=(owner,alias['offset']):
                raise ValueError('indexed assembly alias binding differs')
            linked=_read(self.store_root,alias['member'])
            if linked['source'] is not None:raise ValueError('assembly alias became an independent source')
            aliases.append((name,alias['offset'],linked))
        return member,aliases

    def input_definitions(self):
        manifest = {
            **self.record["header"],
            "members": [
                self.members[name]
                for name in _read(self.store_root, self.record["member_order"])
            ],
            "media": [
                _read(self.store_root, m["record"])
                for m in (
                    _read(self.store_root, self.record["media"])
                    if self.record["schema"] == SCHEMA
                    else self.record["media"]
                )
            ],
            "relationships": _read(self.store_root, self.record["relationships"]),
        }
        record = dc.seal(
            {
                **self.record["extras"],
                "schema": self.record["record_schema"],
                "manifest": manifest,
                "recipes": {
                    name: _read(self.store_root, row)
                    for name, row in (
                        _read(self.store_root, self.record["recipes"])
                        if self.record["schema"] == SCHEMA
                        else self.record["recipes"]
                    ).items()
                },
            }
        )
        if record["revision"] != self.record["revision"]:
            raise ValueError("indexed input reconstruction identity differs")
        return record

    def full(self):
        return DiskSet.from_input_definitions(
            self.root, self.input_definitions(), project_root=self.project_root
        )

    def full_manifest(self):
        return self.input_definitions()["manifest"]

    def recover(self, paths):
        with resources.detached_operation():
            return self.full().recover(paths)

    def build_snapshot(self, *args, **kwargs):
        with resources.detached_operation():
            return self.full().build_snapshot(*args, **kwargs)

    def analysis_values(self, member_id, body):
        # The retained member-file boundary also validates related linked rows.
        # Reuse that canonical codec; it performs no solver or history replay.
        with resources.detached_operation():
            return self.full().analysis_values(member_id, body)
