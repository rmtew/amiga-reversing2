"""Current owner metadata on the existing immutable key index.

Only selected metadata paths are opened by browse/save. Explicit canonical
source admission uses versioned inline group records and typed coordinate roots;
old roots keep their original reader/writer until explicit re-admission. Complete iteration is
explicit (export, full validation, wider analysis). No prior revision, source
text, payload or derived analysis is part of this representation.
"""

import copy
import hashlib
from pathlib import Path
from collections.abc import Mapping

FORMAT = "definition-owner-groups-v1"
CHUNKS = "definition-owner-chunks-v1"
_SOURCE_PATH = Path(__file__)
_SOURCE_SHA = hashlib.sha256(_SOURCE_PATH.read_bytes()).hexdigest()


def require_current():
    from .definition_resources import read

    read(_SOURCE_PATH, sha256=_SOURCE_SHA, category="tool-source")


class MetadataMap(Mapping):
    def __init__(self, root, descriptor, *, groups=False):
        from .definition_project_index import OwnerIndex

        self.root, self.groups = root, groups
        self.index = OwnerIndex(root, descriptor)

    @property
    def descriptor(self):
        return self.index.descriptor

    def __getitem__(self, key):
        value = self.index[key]
        if not self.groups:
            return value
        from .definition_components import _read

        if self.index.domain=='source-groups':
            if not isinstance(value,dict) or set(value)!={'group_record'}:
                raise ValueError('missing source group record')
            group=decode_header(value['group_record'])
            # This pre-existing public schema key intentionally names the
            # nested dependency row field; preserve that one declared alias.
            expected_path=['source_dependencies','rows'] if key=='source_dependency_rows' else None
            path=group.get('path')
            if not isinstance(path,list) or not all(isinstance(part,str) for part in path):
                raise ValueError('source group record owner/path differs')
            if (path!=expected_path if expected_path is not None else '/'.join(path)!=key):
                raise ValueError('source group record owner/path differs')
        else:group = dict(_read(self.root, value, category="owner-metadata"))
        if group.get("kind") != "value":
            binding = group["chunks"]
            if (
                not isinstance(binding, dict)
                or set(binding) != {"schema", "index"}
                or binding["schema"] != CHUNKS
            ):
                raise ValueError("invalid current chunk index binding")
            group["chunks"] = MetadataMap(self.root, binding["index"])
        return group

    def __contains__(self, key):
        return key in self.index

    def __iter__(self):
        return iter(self.index)

    def changed_keys(self, other):
        if isinstance(other, MetadataMap) and self.groups == other.groups:
            return self.index.changed_keys(other.index)
        return sorted(key for key in self.keys() | other.keys()
                      if self.get(key) != other.get(key) or
                      (key in self) != (key in other))

    def floor(self, key):
        if self.groups:
            raise ValueError("address lookup requires chunk metadata")
        row = self.index.floor(key)
        return row[1] if row is not None else None

    def __len__(self):
        return len(self.index)

    def __eq__(self, other):
        if (
            isinstance(other, MetadataMap)
            and self.root == other.root
            and self.groups == other.groups
        ):
            return self.descriptor == other.descriptor
        return isinstance(other, Mapping) and dict(self) == dict(other)

    def __deepcopy__(self, memo):
        return {key: copy.deepcopy(value, memo) for key, value in self.items()}

    @classmethod
    def create(cls, root, values, *, groups=False, domain=None):
        from .definition_project_index import OwnerIndex
        from .definition_components import durable_objects

        if groups and any(value.get('format')=='source-symbol-components-v2' for value in values.values()):
            domain='source-groups'
        with durable_objects(root):
            items = {
                key: store_group(root, value, inline=domain=='source-groups') if groups else value
                for key, value in values.items()
            }
            index = OwnerIndex.create(root, items,domain=domain)
        return cls(root, index.descriptor, groups=groups)

    def changed(self, values, removed=()):
        from .definition_components import durable_objects

        index = self.index
        with durable_objects(self.root):
            changed = {}
            for key, value in sorted(values.items()):
                if self.groups and self.get(key) == value:
                    continue
                changed[key] = store_group(self.root, value,inline=self.index.domain=='source-groups') if self.groups else value
            index = index.changed(changed, removed)
        return MetadataMap(self.root, index.descriptor, groups=self.groups)


def store_group(root, value, *, inline=False):
    from .definition_components import _put

    group = dict(value)
    if group.get("kind") != "value":
        chunks = group["chunks"]
        if not isinstance(chunks, MetadataMap):
            if group["path"] == ["source_selections"]:
                # Predecessor lookup is valid only for disjoint start-page
                # extents. Old ambiguous inputs stay on the full reader; do
                # not silently hide a prior overlapping owner at migration.
                previous = {}
                for key, row in sorted(chunks.items()):
                    section = key.split(":", 1)[0]
                    if row["start"] < previous.get(section, 0):
                        raise ValueError(
                            "overlapping source ranges require explicit ownership resolution"
                        )
                    previous[section] = row["end"]
            domain=None
            if inline:
                import re
                if group['path']==['source_globals','symbol_program']:domain='source-symbols'
                elif group['path'] in (['source_selections'],['source_globals','labels']) and all(
                        re.fullmatch(r'00000000:[0-9a-f]{8}',key) for key in chunks):domain='source-offset32'
            chunks = MetadataMap.create(root, chunks,domain=domain)
        if chunks.root != root or chunks.groups:
            raise ValueError("chunk index owner differs")
        group["chunks"] = {"schema": CHUNKS, "index": chunks.descriptor}
    return {'group_record':encode_header(group)} if inline else _put(root, group, category="owner-metadata")


def record(manifest):
    require_current()
    groups = manifest.get("groups")
    if not isinstance(groups, MetadataMap):
        return manifest
    return {**manifest, "groups": {"schema": FORMAT, "index": groups.descriptor}}


def opened(root, manifest):
    require_current()
    from .definition_components import SCHEMA

    if manifest.get("schema") != SCHEMA:
        return manifest
    groups = manifest["groups"]
    if isinstance(groups, MetadataMap):
        if groups.root != root or not groups.groups:
            raise ValueError("metadata owner differs")
        return manifest
    if (
        not isinstance(groups, dict)
        or set(groups) != {"schema", "index"}
        or groups["schema"] != FORMAT
    ):
        raise ValueError("invalid owner metadata binding")
    return {**manifest, "groups": MetadataMap(root, groups["index"], groups=True)}


def prepared(root, manifest):
    require_current()
    from .definition_components import SCHEMA

    groups = manifest["groups"]
    initial = not isinstance(groups, MetadataMap)
    if initial:
        groups = MetadataMap.create(root, groups, groups=True)
    from .definition_routine_index import FIELD, prepare
    # New admission/explicit metadata migration constructs the projection once.
    # Existing saved revisions lacking it keep their legacy read cost; a normal
    # save must not hide a whole-owner index migration.
    if initial or FIELD in manifest:
        manifest = {**manifest, FIELD: prepare(root, groups, None if initial else manifest.get(FIELD))}
    return opened(root, {**manifest, "schema": SCHEMA, "groups": groups})


# These are operational unsigned counts in the existing source/group schema,
# not arbitrary user values. A natural uint64 wire width keeps selected headers
# independent of the number of unrelated admitted rows. Other fields keep their
# exact meaning; no tagged copy of every metadata value is introduced.
_COUNT_FIELDS=('count','symbol_count','use_count','page_size')

def encode_header(group):
    result=dict(group)
    for key in _COUNT_FIELDS:
        if key in result:
            value=result[key]
            if type(value) is not int or not 0<=value<2**64:raise ValueError('group count outside uint64')
            result[key]=value.to_bytes(8,'big').hex()
    return result

def decode_header(record):
    import re
    if not isinstance(record,dict):raise ValueError('invalid source group header')
    result=dict(record)
    for key in _COUNT_FIELDS:
        if key in result:
            value=result[key]
            if not isinstance(value,str) or re.fullmatch('[0-9a-f]{16}',value) is None:
                raise ValueError('invalid source group count')
            result[key]=int(value,16)
    return result
