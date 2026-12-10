"""Review-only, logically flat current definitions behind an atomic manifest.

Objects are named semantic JSON, not native caches. Every manifest enumerates
its complete current state; no prior manifest or operation replay is required.
Git owns history. Unreferenced objects/pending files are disposable.
"""

import copy
import contextlib
import contextvars
import json
import os
import tempfile
import time
from collections import defaultdict
from pathlib import Path
from types import MappingProxyType

from amiga_reversing.tools import definition_checkpoint as dc
from amiga_reversing.tools.definition_revisions import (
    ImmutableDefinitionView,
    _pin_decoder,
)

SCHEMA = "restore-current-components-review-v1"
PAGE = 0x4000
_CODEC = dc.sha(Path(__file__).read_bytes())
_OBJECT_SCOPE = contextvars.ContextVar('definition_object_scope', default=None)


class ObjectAccess:
    """Request-owned authentication set, never a cache or persisted authority.

    Cached parsed values count as consumed too. Publication reauthenticates
    their backing objects and every object written by this computation. An
    untouched object's digest is inherited; full snapshot checks still read it.
    """
    def __init__(self, root):
        self.root = Path(root)
        self.consumed, self.written = {}, {}

    def add(self, root, descriptor, *, written=False):
        if Path(root) != self.root:
            return
        values = self.written if written else self.consumed
        key = descriptor['sha256']
        row = {'sha256': key, 'size': descriptor['size']}
        if key in values and values[key] != row:
            raise ValueError('ambiguous immutable object identity')
        values[key] = row

    def authenticate(self, root):
        if Path(root) != self.root:
            raise ValueError('object authentication owner differs')
        objects = {**self.consumed, **self.written}
        return sum(_read(root, row, parse=False) for row in objects.values())

    def require_changes(self, groups, changes):
        """Every new object reference must originate in this prepared write.

        Descriptor comparison is outside the publication lock. Unchanged
        inherited references are not read; the immutable parent binds them.
        """
        def refs(group):
            return {'value': group['object']} if group['kind'] == 'value' else group['chunks']
        for name, group in changes.items():
            prior = refs(groups[name]) if name in groups else {}
            for key, row in refs(group).items():
                if row == prior.get(key):
                    continue
                registered = self.written.get(row['sha256']) or self.consumed.get(row['sha256'])
                if registered != {'sha256':row['sha256'], 'size':row['size']}:
                    raise ValueError('new immutable object lacks prepared write authentication')


@contextlib.contextmanager
def object_access(root):
    access = ObjectAccess(root)
    token = _OBJECT_SCOPE.set(access)
    try:
        yield access
    finally:
        _OBJECT_SCOPE.reset(token)


def _seal(value):
    return dc.seal(value)


def _authenticate(header, original):
    if dc.sha(Path(__file__).read_bytes()) != _CODEC:
        raise ValueError("component implementation changed; restart owner")
    if dc.sha(Path(dc.__file__).read_bytes()) != dc._CODEC_SHA256:
        raise ValueError("checkpoint tooling changed; restart owner")
    if any(k.startswith(("AMIGA_REVERSING_", "M68K_")) for k in os.environ):
        raise ValueError("component state requires default settings")
    if header["schema"] != dc.SCHEMA:
        raise ValueError("incompatible current definition schema")
    from amiga_reversing.tools import definition_resources as resources
    try:
        raw = resources.read(original,sha256=header['input']['sha256'],size=header['input']['size'])
    except ValueError as error:
        raise ValueError('original input bytes do not match current state') from error
    if {"size": len(raw), "sha256": dc.sha(raw)} != header["input"]:
        raise ValueError("original input bytes do not match current state")
    if dc.cb.native_backend_identity(dc.ROOT)["sha256"] != header["backend_sha256"]:
        raise ValueError("incompatible current state backend")
    return raw


def _fsync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


_DIRECTORY_SCOPE = contextvars.ContextVar("definition_directory_scope", default=None)


@contextlib.contextmanager
def durable_objects(root):
    """Durable immutable names before returning a grouped constructor.

    File contents still sync before rename. The directory sync is grouped, not
    omitted. A failed scope may leave unreferenced names; every later put also
    registers existing names, so retry never assumes an orphan was durable.
    """
    root = Path(root).absolute()
    previous = _DIRECTORY_SCOPE.get()
    if previous is not None and previous[0] == root:
        yield
        return
    scope = (root, set())
    token = _DIRECTORY_SCOPE.set(scope)
    try:
        yield
        for directory in sorted(scope[1]):
            _fsync_directory(directory)
    finally:
        _DIRECTORY_SCOPE.reset(token)


def _durable_directory(directory):
    directory = Path(directory).absolute()
    scope = _DIRECTORY_SCOPE.get()
    if scope is not None and directory.parent == scope[0]:
        scope[1].add(directory)
    else:
        _fsync_directory(directory)


def _put(root, value, *, category="definition"):
    raw = dc.canonical(value)
    digest = dc.sha(raw)
    directory = root / "objects"
    directory.mkdir(mode=0o700, exist_ok=True)
    path = directory / (digest + ".json")
    if path.exists():
        if path.read_bytes() != raw:
            raise ValueError("immutable component was changed")
    else:
        fd, temporary = tempfile.mkstemp(prefix=".pending-", dir=directory)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temporary, 0o400)
            os.replace(temporary, path)
        finally:
            Path(temporary).unlink(missing_ok=True)
    _durable_directory(directory)
    descriptor = {"sha256": digest, "size": len(raw)}
    from amiga_reversing.tools import definition_resources as resources

    if resources.current() is not None:
        # Admit the exact normalized written representation once. Later reads
        # authenticate its backing bytes but never parse our own output again.
        resources.read(path,sha256=digest,size=len(raw),force=True,category=category)
        if category != 'index':
            resources.parsed(raw,identity=digest)

    access = _OBJECT_SCOPE.get()
    if access is not None:
        access.add(root, descriptor, written=True)
    return descriptor


def _read(root, descriptor, *, parse=True, category="definition"):
    digest = descriptor["sha256"]
    if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        raise ValueError("invalid component identity")
    from amiga_reversing.tools import definition_resources as resources
    try:
        raw = resources.read(root / "objects" / (digest + ".json"),sha256=digest,size=descriptor['size'],force=not parse,category=category)
    except ValueError as error:
        raise ValueError('component bytes do not match identity') from error
    return resources.parsed(raw,identity=digest) if parse else len(raw)


def _partition_key(row, path):
    if path == ["source_selections"]:
        return row["section_index"], row["source_offset"]
    if path == ["source_globals", "labels"]:
        return row.get("source_section_index", 0), row.get("source_offset", 0)
    if path[0] == "definitions" and path[1] in (
        "facts",
        "spans",
        "labels",
        "label_requests",
    ):
        return row["section_index"], row["offset"]
    if (
        path[0] == "policy"
        and path[1]
        in (
            "entry_comments",
            "seeded_entities",
            "seeded_code_labels",
            "seeded_code_entrypoints",
        )
        and type(row.get("addr")) is int
    ):
        return row.get("hunk") or 0, row["addr"]
    return None


def _ordered_bucket(path, row):
    if path == ['source_dependencies','rows']:
        return f"{row.get('section',0):08x}:{row['consumer']:08x}"
    if path == ["source_globals", "declarations"]:
        return "layout:"+row['name'] if row.get("kind") == 3 else "other"
    return f"{row.get('source_section_index', 0):08x}:{row.get('source_offset', 0) // PAGE:08x}"


def _ordered_group(path, value, put):
    """Ordered current cells; changed lengths never renumber unrelated objects."""
    chunks, order, occurrences = {}, [], defaultdict(int)
    previous = None
    for row in value:
        bucket = _ordered_bucket(path, row)
        if bucket != previous:
            key = bucket + ":" + str(occurrences[bucket])
            occurrences[bucket] += 1
            order.append(key)
            chunks[key] = {"bucket": bucket, "rows": []}
            previous = bucket
        chunks[key]["rows"].append(row)
    for chunk in chunks.values():
        rows = chunk.pop("rows")
        chunk.update(put(rows), count=len(rows))
        if path == ['source_dependencies','rows']:
            chunk.update(start=rows[0]['consumer'],end=rows[0]['consumer']+1)
    return {"path": path, "kind": "ordered-list", "count": len(value), "order": order, "chunks": chunks}


def _group_layout(path, value, put):
    if path == ['review_notes']:
        chunks={}
        for row in value:
            key=row['note_id']
            if key in chunks:raise ValueError('duplicate current review note')
            chunks[key]={**put([row]),'count':1,'start':row['addr'],'end':row.get('end',row['addr'])}
        return {'path':path,'kind':'ordered-list','scope_keys':'note_id','order':sorted(chunks),'chunks':chunks,'count':len(chunks)}

    if path == ['policy','entry_register_seeds'] and isinstance(value,list) and all(
            type(r.get('entry_offset')) is int for r in value) and len({(r['entry_offset'],r['register']) for r in value})==len(value):
        order=[];chunks={}
        for row in value:
            from amiga_reversing.disasm.manual_action_catalog import target_catalog_manual_payload
            _,payload=target_catalog_manual_payload('target.code.register_seed.add',{
                'hunk':row.get('hunk') or 0,'addr':row['entry_offset'],'register':row['register'],'struct_name':row.get('struct_name') or 'unknown'})
            key=f"{row['entry_offset']:08x}:{row['register']}"
            order.append(key);chunks[key]={**put([row]),'start':row['entry_offset'],'end':row['entry_offset']+1,
                'types':[row['struct_name']] if row.get('struct_name') else [],'count':1,'bucket':key,
                'assertion_id':payload['register_seed']['register_seed_id']}
        return {'path':path,'kind':'ordered-list','scope_keys':'register-seed','order':order,'chunks':chunks,'count':len(value)}
    if path == ['policy','custom_structs'] and isinstance(value,list):
        chunks={}
        for ordinal,row in enumerate(value):
            if row['name'] in chunks:raise ValueError('ambiguous named type owner')
            from amiga_reversing.disasm.target_metadata import custom_type_references
            chunks[row['name']]={**put([[ordinal,row]]),'ordinal':ordinal,'references':custom_type_references(row)}
        return {'path':path,'kind':'paged-list','scope_keys':'name','count':len(value),'chunks':chunks}
    if path in (["source_globals", "declarations"], ["source_globals", "expressions"], ['source_dependencies','rows']) and isinstance(value, list):
        return _ordered_group(path, value, put)
    if (
        isinstance(value, list)
        and value
        and all(_partition_key(r, path) is not None for r in value)
    ):
        page_size = 2 if path == ["source_selections"] else 1 if path == ["source_globals", "labels"] else PAGE
        pages = defaultdict(list)
        for ordinal, row in enumerate(value):
            section, offset = _partition_key(row, path)
            pages[f"{section:08x}:{offset // page_size:08x}"].append([ordinal, row])
        chunks = {}
        for key, rows in sorted(pages.items()):
            offsets = [_partition_key(r, path)[1] for _, r in rows]
            ends = [
                o + max(1, r.get("source_size", r.get("size", 1)))
                for o, (_, r) in zip(offsets, rows, strict=True)
            ]
            chunks[key] = {**put(rows), "start": min(offsets), "end": max(ends)}
        if path == ["source_globals", "labels"]:
            scope = None
            prior_section = None
            for ordinal, row in sorted(enumerate(value), key=lambda pair: (pair[1].get("source_section_index", 0), pair[1].get("source_offset", 0), pair[0])):
                section, offset = _partition_key(row, path)
                if section != prior_section:
                    scope, prior_section = None, section
                key = f"{section:08x}:{offset:08x}"
                name = row.get("name", "")
                if name and not name.startswith(".") and "\\" not in name:
                    scope = [key, ordinal]
                chunks[key]["scope"] = scope
        return {
            **({"page_size": page_size} if page_size != PAGE else {}),
            "path": path,
            "kind": "paged-list",
            "count": len(value),
            "chunks": chunks,
        }
    if len(path)==2 and path[0]=="source_routine_boundaries":
        return {"path":path,"kind":"value","object":put(value),"start":value["start"],"end":value["end"],"closed":value["closed"]}
    return {"path": path, "kind": "value", "object": put(value)}


def _group(root, path, value):
    return _group_layout(path, value, lambda rows: _put(root, rows))


def _group_identity(path, value):
    """Reconstruct existing storage identities from portable current facts.

    No I/O, discovery or new authority: import/export can verify the same
    component contract ordinary writers read directly from their manifest.
    """

    def identify(rows):
        raw = dc.canonical(rows)
        return {"sha256": dc.sha(raw), "size": len(raw)}

    return _group_layout(path, value, identify)


def _publish(store, manifest, *, fault=None):
    """Referenced objects are durable before manifest, and manifest before HEAD."""
    manifest = _seal(manifest)
    raw = dc.canonical(manifest)
    path = store.path(manifest["revision"])
    if path.exists():
        if path.read_bytes() != raw:
            raise ValueError("immutable manifest was changed")
    else:
        fd, temp = tempfile.mkstemp(prefix=".manifest-pending-", dir=store.root)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temp, 0o400)
            os.replace(temp, path)
            _fsync_directory(store.root)
        finally:
            Path(temp).unlink(missing_ok=True)
    from amiga_reversing.tools import definition_resources as resources
    if resources.current() is not None:
        resources.read(path,sha256=dc.sha(raw),size=len(raw),force=True,category='manifest')
    if fault:
        fault("manifest_durable")
    if hasattr(store, "_publish_component_head"):
        store._publish_component_head(manifest, fault=fault)
        return manifest
    fd, temp = tempfile.mkstemp(prefix=".head-pending-", dir=store.root)
    try:
        with os.fdopen(fd, "w") as stream:
            stream.write(manifest["revision"] + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        if fault:
            fault("head_pending_durable")
        from amiga_reversing.tools.definition_resources import before_publish
        before_publish()
        os.replace(temp, store.root / "HEAD")
        _fsync_directory(store.root)
        if fault:
            fault("head_published")
    finally:
        Path(temp).unlink(missing_ok=True)
    return manifest


def _record_input_affinity(manifest):
    return dc.sha(
        dc.canonical(
            {
                "header": manifest["header"],
                "groups": {
                    name: group
                    for name, group in manifest["groups"].items()
                    if name not in ("record_projection_inputs", "policy/entry_comments")
                },
            }
        )
    )


def import_current(store, document, original, *, expected_parent, capture_type_inputs=False):
    """One-time migration from a validated materialized checkpoint, no replay."""
    raw = dc.validate(document, original)
    from amiga_reversing.tools import definition_type_scopes as type_scopes
    inputs = type_scopes.capture(document, raw) if capture_type_inputs else document.get("source_type_inputs", {})
    inputs = dict(inputs)
    boundaries = inputs.pop('__routines__', document.get('source_routine_boundaries', {}))
    if document.get("source_definition_admission_sha256") != dc.sha(
        dc.canonical(
            {
                k: document[k]
                for k in ("source_globals", "source_selections", "source_presentation")
            }
        )
    ):
        raise ValueError("source definition admission mismatch")
    with store._lock(exclusive=True):
        if store._head_unlocked() != expected_parent:
            raise ValueError("stale component writer base")
        groups = {}
        header = {
            k: v
            for k, v in document.items()
            if k
            not in (
                "revision",
                "admission_policy_sha256",
                "source_definition_admission_sha256",
                "policy",
                "definitions",
                "source_globals",
                "source_selections",
                "source_presentation",
                "record_projection_inputs",
                "source_record_views",
                "source_routine_inputs",
                "source_expression_ownership",
                "source_policy_inputs",
                "review_notes",
                "legacy_audit",
                "predicate_reviews",
                "source_dependencies",
                "source_type_inputs",
                "source_routine_boundaries",
                "source_scope_epoch",
            )
        }
        for name in ("policy", "definitions", "source_globals"):
            if not document[name]:
                groups[name] = _group(store.root, [name], {})
            for field, value in document[name].items():
                groups[name + "/" + field] = _group(store.root, [name, field], value)
        for name in ("source_selections", "source_presentation"):
            groups[name] = _group(store.root, [name], document[name])
        if 'review_notes' in document:
            groups['review_notes']=_group(store.root,['review_notes'],document['review_notes'])
        if 'legacy_audit' in document:
            groups['legacy_audit']=_group(store.root,['legacy_audit'],document['legacy_audit'])
        for key,row in document.get('predicate_reviews',{}).items():
            groups['predicate_reviews/'+key]=_group(store.root,['predicate_reviews',key],row)
        if capture_type_inputs or 'source_scope_epoch' in document:
            epoch=document.get('source_scope_epoch',{'schema':'accepted-routine-scope-epoch-v1',
                'admitted_entry_inputs':dc.sha(dc.canonical(document['policy'].get('entry_register_seeds',[])))})
            groups['source_scope_epoch']=_group(store.root,['source_scope_epoch'],epoch)
        from amiga_reversing.disasm import restoration_owner_definitions as owners
        owners.validate(document)
        if owners.GROUP in document:
            groups[owners.GROUP] = _group(store.root, [owners.GROUP], document[owners.GROUP])
        if 'source_dependencies' in document:
            groups['source_dependencies'] = _group(store.root, ['source_dependencies'], {k:v for k,v in document['source_dependencies'].items() if k!='rows'})
            groups['source_dependency_rows'] = _group(store.root,['source_dependencies','rows'],document['source_dependencies']['rows'])
        if "source_record_views" in document:
            if not isinstance(document["source_record_views"], list):
                raise ValueError("incompatible source record-view binding")
            for view in document["source_record_views"]:
                if (
                    not isinstance(view, dict)
                    or not isinstance(view.get("dependencies"), dict)
                    or view.get("schema") != "constant-base-source-record-view-v1"
                    or view.get("dependencies", {}).get("input") != document["input"]
                    or view.get("dependencies", {}).get("backend_sha256")
                    != document["backend_sha256"]
                ):
                    raise ValueError("incompatible source record-view binding")
            groups["source_record_views"] = _group(
                store.root, ["source_record_views"], document["source_record_views"]
            )
        if "source_routine_inputs" in document:
            from amiga_reversing.tools.definition_routine_inputs import (
                SCHEMAS as routine_schemas,
            )

            views = document["source_routine_inputs"]
            if not isinstance(views, list) or any(
                not isinstance(v, dict)
                or v.get("schema") not in routine_schemas
                or v.get("dependencies", {}).get("input") != document["input"]
                or v.get("dependencies", {}).get("backend_sha256")
                != document["backend_sha256"]
                for v in views
            ):
                raise ValueError("incompatible routine source-input binding")
            groups["source_routine_inputs"] = _group(
                store.root, ["source_routine_inputs"], views
            )
        from amiga_reversing.tools import definition_expression_ownership as eo

        eo.validate_document(document)
        if eo.GROUP in document:
            groups[eo.GROUP] = _group(store.root, [eo.GROUP], document[eo.GROUP])
        if "record_projection_inputs" in document:
            groups["record_projection_inputs"] = _group(
                store.root,
                ["record_projection_inputs"],
                document["record_projection_inputs"],
            )
        scope_dependencies = type_scopes.dependencies(groups)
        for name, value in inputs.items():
            record = copy.deepcopy(value)
            binding = {k: document[k] for k in ("input", "backend_sha256", "context")}
            if record.get("schema") != type_scopes.SCHEMA or record.get("name") != name:
                raise ValueError("incompatible source-type input definition")
            if record.get("closed") and record.get("binding") != binding:
                raise ValueError("source-type input binding changed")
            if capture_type_inputs:
                record["dependencies"] = scope_dependencies
                record['incoming_type_dependencies'] = type_scopes.incoming_type_dependencies(groups,name)
            elif record.get("dependencies") != scope_dependencies:
                raise ValueError("stale source-type input dependencies")
            groups[type_scopes.PREFIX+name] = _group(store.root, ["source_type_inputs", name], record)
        for key,record in boundaries.items():
            if record.get('schema')!=type_scopes.ROUTINE_SCHEMA or record.get('binding')!={k:document[k] for k in ('input','backend_sha256','context')}:
                raise ValueError('routine boundary input binding differs')
            if capture_type_inputs:record={**record,'dependencies':scope_dependencies}
            groups[type_scopes.ROUTINES+key]=_group(store.root,['source_routine_boundaries',key],record)
        manifest = {"schema": SCHEMA, "header": header, "groups": groups}
        if "record_projection_inputs" in document:
            from amiga_reversing.tools.definition_record_dependencies import (
                dependency_subject,
                semantic_policy_sha256,
            )

            inputs = document["record_projection_inputs"]
            if (
                inputs.get("schema") != "record-projection-use-index-review-v2"
                or inputs.get("input") != document["input"]
                or inputs.get("backend_sha256") != document["backend_sha256"]
                or inputs.get("semantic_policy_sha256")
                != semantic_policy_sha256(document["policy"])
                or inputs.get("dependency_subject_sha256")
                != dependency_subject(document)
            ):
                raise ValueError("stale record projection inputs at migration")
            manifest["record_projection_affinity"] = _record_input_affinity(manifest)
        manifest = _publish(store, manifest)
    return CurrentDefinitions(store, manifest, original)


class CurrentDefinitions:
    def __init__(self, store, manifest, original):
        if manifest.get("schema") != SCHEMA or manifest != _seal(manifest):
            raise ValueError("incompatible or modified component manifest")
        self.store, self.manifest, self.original = store, manifest, Path(original)
        self.revision = manifest["revision"]
        self.raw = _authenticate(manifest["header"], original)
        self._loaded = {}

    @classmethod
    def open(cls, store, original, *, revision):
        manifest = json.loads(store.path(revision).read_bytes())
        if manifest.get("revision") != revision:
            raise ValueError("manifest disagrees with requested revision")
        return cls(store, manifest, original)

    def _chunk(self, key, descriptor):
        access = _OBJECT_SCOPE.get()
        if access is not None:
            access.add(self.store.root, descriptor)
        identity = descriptor["sha256"]
        if identity not in self._loaded:
            self._loaded[identity] = _read(self.store.root, descriptor)
        return self._loaded[identity]

    def _borrow_value(self, name):
        """Borrow ordered JSON for trusted internal read-only checks only.

        Same authenticated chunks and complete ordinal check as value(), with
        no deep copy for a fingerprint/validator that cannot mutate its input.
        Do not expose the returned mutable containers or pass them to a writer.
        No semantic result or cross-request analysis cache is retained here.
        """
        group = self.manifest["groups"][name]
        if group["kind"] == "value":
            return self._chunk(name, group["object"])
        if group["kind"] == "ordered-list":
            if len(group["order"]) != len(set(group["order"])) or set(group["order"]) != set(group["chunks"]):
                raise ValueError("invalid ordered component index")
            rows = []
            for key in group["order"]:
                chunk = group["chunks"][key]
                values = self._chunk(name, chunk)
                if not isinstance(values, list) or len(values) != chunk["count"]:
                    raise ValueError("invalid ordered component count")
                rows.extend(values)
            if len(rows) != group["count"]:
                raise ValueError("incomplete ordered component")
            return rows
        rows = [r for d in group["chunks"].values() for r in self._chunk(name, d)]
        rows.sort(key=lambda r: r[0])
        if [r[0] for r in rows] != list(range(group["count"])):
            raise ValueError("component row ordinals are incomplete or duplicated")
        return [r[1] for r in rows]

    def value(self, name):
        borrowed = self._borrow_value(name)
        if self.manifest["groups"][name]["kind"] == "value":
            return copy.deepcopy(borrowed)
        return [copy.deepcopy(row) for row in borrowed]

    def _iter_rows(self, name):
        """Borrow flat read-only rows for internal checks, in unspecified order.

        Uses the same authenticated immutable components as value(), retaining
        its complete/unique ordinal check without copying every field. Public
        value() still returns independent mutable copies. No derived index or
        persisted authority is added.
        """
        group = self.manifest["groups"][name]
        if group["kind"] == "value":
            rows = self._chunk(name, group["object"])
            if not isinstance(rows, list):
                raise ValueError("row iteration requires a current list")
            for row in rows:
                yield MappingProxyType(row)
            return
        if group["kind"] == "ordered-list":
            for row in self._borrow_value(name):
                yield MappingProxyType(row)
            return
        if group["kind"] != "paged-list":
            raise ValueError("unrecognized current definition representation")
        count = group["count"]
        seen = bytearray(count)
        found = 0
        for descriptor in group["chunks"].values():
            for ordinal, row in self._chunk(name, descriptor):
                if (
                    type(ordinal) is not int
                    or not 0 <= ordinal < count
                    or seen[ordinal]
                ):
                    raise ValueError(
                        "component row ordinals are incomplete or duplicated"
                    )
                seen[ordinal] = 1
                found += 1
                yield MappingProxyType(row)
        if found != count:
            raise ValueError("component row ordinals are incomplete or duplicated")

    def authenticate_objects(self, *, definitions_only=False):
        total = 0
        for group in self.manifest["groups"].values():
            if definitions_only and group['path'][0] in {'legacy_audit','predicate_reviews'}:
                # Optional audit is not an input to the emitter. Explicit
                # full snapshot verification still authenticates this object.
                continue
            refs = (
                [group["object"]]
                if group["kind"] == "value"
                else group["chunks"].values()
            )
            for descriptor in refs:
                total += _read(self.store.root, descriptor, parse=False)
        return total

    def _successor(self, manifest):
        """Retain parsed immutable components, never analysis conclusions.

        Writers already reauthenticate objects before publication. Keep only
        buffers whose exact descriptor is referenced by both revisions; public
        reads still return copies and every later mutation/export authenticates
        files afresh. The child owns its lookup dictionary, not a mutable head.
        """
        child = CurrentDefinitions(self.store, manifest, self.original)

        def descriptors(value):
            return {
                (row["sha256"], row["size"])
                for group in value["groups"].values()
                for row in (
                    [group["object"]]
                    if group["kind"] == "value"
                    else group["chunks"].values()
                )
            }

        allowed = {
            digest for digest, _ in descriptors(self.manifest) & descriptors(manifest)
        }
        child._loaded = {
            digest: value for digest, value in self._loaded.items() if digest in allowed
        }
        return child

    def document(self):
        """Full materialization is explicit, for export/wider analysis only."""
        self.authenticate_objects()
        document = copy.deepcopy(self.manifest["header"])
        for name, group in self.manifest["groups"].items():
            target = document
            for part in group["path"][:-1]:
                target = target.setdefault(part, {})
            target[group["path"][-1]] = (copy.deepcopy(self._chunk(name,group['object']))
                if name=='source_dependencies' and 'source_dependency_rows' in self.manifest['groups'] else self.value(name))
        document["admission_policy_sha256"] = dc.sha(dc.canonical(document["policy"]))
        document["source_definition_admission_sha256"] = dc.sha(
            dc.canonical(
                {
                    k: document[k]
                    for k in (
                        "source_globals",
                        "source_selections",
                        "source_presentation",
                    )
                }
            )
        )
        from amiga_reversing.tools import definition_expression_ownership as eo

        eo.validate_document(document)
        return dc.seal(document)

    def _fresh_export_subject(self, original):
        # A pinned export may target an older revision, never silently HEAD.
        # Authenticate its immutable manifest and every component, not history.
        manifest = json.loads(self.store.path(self.revision).read_bytes())
        if manifest != self.manifest or manifest != _seal(manifest):
            raise ValueError("component manifest changed during export")
        return _authenticate(manifest["header"], original)

    def _source_snapshot(self, original):
        """Private, isolated DTO input, not a resealed legacy checkpoint.

        Each JSON component is freshly authenticated and parsed exactly once.
        Values belong to this call: do not borrow the interactive view's mutable
        Python objects. The native renderer gets the same explicit definitions.
        """
        raw = self._fresh_export_subject(original)
        document = dict(self.manifest["header"])
        for group in self.manifest["groups"].values():
            if group['path'][0] in {'legacy_audit','predicate_reviews'}:
                # Optional migration compatibility, not source or a release
                # dependency. Its own reader authenticates it when requested.
                continue
            if group["path"][0] in {"source_type_inputs",'source_routine_boundaries','source_dependencies','source_scope_epoch'} or group["path"] in (["record_projection_inputs"], ["source_policy_inputs"], ["review_notes"]):
                # Analysis/edit observations are not emitter inputs. Still
                # authenticate their bytes; do not parse them for export.
                for row in ([group['object']] if group['kind']=='value' else group['chunks'].values()):
                    _read(self.store.root,row,parse=False)
                continue
            if group["kind"] == "value":
                value = _read(self.store.root, group["object"])
            elif group["kind"] == "ordered-list":
                if len(group["order"]) != len(set(group["order"])) or set(group["order"]) != set(group["chunks"]):
                    raise ValueError("invalid ordered component index")
                value = []
                for key in group["order"]:
                    descriptor = group["chunks"][key]
                    rows = _read(self.store.root, descriptor)
                    if len(rows) != descriptor["count"]:
                        raise ValueError("invalid ordered component count")
                    value.extend(rows)
                if len(value) != group["count"]:
                    raise ValueError("incomplete ordered component")
            elif group["kind"] == "paged-list":
                rows = [
                    r
                    for d in group["chunks"].values()
                    for r in _read(self.store.root, d)
                ]
                rows.sort(key=lambda r: r[0])
                if [r[0] for r in rows] != list(range(group["count"])):
                    raise ValueError(
                        "component row ordinals are incomplete or duplicated"
                    )
                value = [r[1] for r in rows]
            else:
                raise ValueError("unknown component representation")
            if group['path']==['policy','custom_structs'] and group.get('scope_keys')=='name' and any(
                    'references' in descriptor for descriptor in group['chunks'].values()):
                if group!=_group_identity(group['path'],value):
                    raise ValueError('type reference index differs from current definitions')
            target = document
            for part in group["path"][:-1]:
                target = target.setdefault(part, {})
            target[group["path"][-1]] = value
        document["revision"] = self.revision
        dc.validate_definition_rows(document, raw)
        from amiga_reversing.tools import definition_expression_ownership as eo

        eo.validate_document(document)
        return document, raw

    def record_array_projection(self, *, section, start, end, struct_name, array_count):
        """Bounded read-only planning, never dependency-closed edit admission.

        One-time migration binds the observations to exact component references.
        A semantic component edit invalidates that affinity. Version 2 excludes
        only entry comments; source/input/tool checks remain. No whole-document
        materialization or analysis is needed for these immutable queries.
        """
        from amiga_reversing.tools import definition_record_dependencies as rd

        self._fresh_export_subject(self.original)
        if "record_projection_inputs" not in self.manifest[
            "groups"
        ] or self.manifest.get("record_projection_affinity") != _record_input_affinity(
            self.manifest
        ):
            raise ValueError("stale or missing record projection affinity")
        index = self.value("record_projection_inputs")
        result = rd.select_owner_candidates(
            index,
            member_size=len(self.raw),
            section=section,
            start=start,
            end=end,
            struct_name=struct_name,
        )
        records = self.value("policy/custom_structs")
        matched = [r for r in records if r["name"] == struct_name]
        if (
            len(matched) != 1
            or type(array_count) is not int
            or not 0 <= array_count <= 65535
        ):
            raise ValueError("unproved record type/count")
        size = matched[0]["size"]
        if not size or (array_count and size * array_count != end - start):
            raise ValueError("record owner/count/stride mismatch")
        queries = [
            {**use["input"], "array_count": array_count} for use in result["candidates"]
        ]
        decoder, _ = _pin_decoder(self.manifest["header"]["backend_sha256"])
        result["projections"] = rd.project(
            {"custom_structs": records}, struct_name, queries, dll=decoder
        )
        result["revision"] = self.revision
        result["latest_head_claimed"] = False
        result["semantic_analysis_runs"] = 0
        self._fresh_export_subject(self.original)
        return result

    def edit_session(self):
        """Explicit review lane; semantic preparation is lazy and separately timed."""
        from amiga_reversing.tools.definition_edit_session import RecordEditSession

        return RecordEditSession(self)

    def set_routine_source_inputs(
        self,
        *,
        start,
        end,
        enabled_registers=None,
        from_call=None,
        entry_context=None,
        expected_revision,
        fault=None,
    ):
        """Scoped scalar source-input view; not a global value/alias edit."""
        from amiga_reversing.tools.definition_routine_inputs import save

        return save(
            self,
            start=start,
            end=end,
            enabled_registers=enabled_registers,
            from_call=from_call,
            entry_context=entry_context,
            expected_revision=expected_revision,
            fault=fault,
        )

    def reset_routine_source_inputs(self, *, start, expected_revision, fault=None):
        from amiga_reversing.tools.definition_routine_inputs import save

        return save(
            self,
            start=start,
            reset=True,
            expected_revision=expected_revision,
            fault=fault,
        )

    def bind_record_view(
        self, *, producer, end, struct_name, count, expected_revision, fault=None
    ):
        """Review lane: locally derived source-input typing, not global type flow."""
        from amiga_reversing.tools.definition_record_view import save

        return save(
            self,
            producer=producer,
            end=end,
            struct_name=struct_name,
            count=count,
            expected_revision=expected_revision,
            fault=fault,
        )

    def remove_record_view(self, *, producer, expected_revision, fault=None):
        from amiga_reversing.tools.definition_record_view import save

        return save(
            self,
            producer=producer,
            expected_revision=expected_revision,
            remove=True,
            fault=fault,
        )

    def record_dependency_scope(self, *, start, end, struct_name):
        from amiga_reversing.tools.definition_record_dependencies import (
            dependency_scope,
        )

        return dependency_scope(
            self, self.original, start=start, end=end, struct_name=struct_name
        )

    def update_review_note(self,note_id,expected,replacement,*,objects):
        """Compare one current note, preserving unrelated live state atomically."""
        from amiga_reversing.disasm import restoration_current_notes as notes
        with self.store._lock(exclusive=True):
            head=self.store._head_unlocked()
            live=CurrentDefinitions.open(self.store,self.original,revision=head)
            if live.manifest['header']!=self.manifest['header']:
                raise ValueError('note owner/input binding changed')
            # A source change during preflight cannot silently re-anchor a note.
            if any(live.manifest['groups'].get(k)!=self.manifest['groups'].get(k)
                   for k in ('source_selections','source_globals/labels')):
                raise ValueError('stale note source scope; refresh and retry')
            group=live.manifest['groups'].get(notes.GROUP)
            if group is not None and (group['kind']!='ordered-list' or group.get('scope_keys')!='note_id'):
                raise ValueError('incompatible current note component')
            descriptor=group['chunks'].get(note_id) if group else None
            values=live._chunk(notes.GROUP,descriptor) if descriptor else []
            if len(values)>1 or (values[0] if values else None)!=expected:
                raise ValueError('conflicting_undo_or_note_write: preserve current note and refresh')
            if replacement is not None and replacement.get('binding')!=notes.binding(live):
                raise ValueError('review-note owner/input mismatch')
            chunks=dict(group['chunks']) if group else {}
            if replacement is None:chunks.pop(note_id,None)
            else:
                chunks[note_id]={**_put(self.store.root,[replacement]),'count':1,
                    'start':replacement['addr'],'end':replacement.get('end',replacement['addr'])}
            groups=dict(live.manifest['groups'])
            if chunks:groups[notes.GROUP]={'path':[notes.GROUP],'kind':'ordered-list','scope_keys':'note_id',
                'order':sorted(chunks),'chunks':chunks,'count':len(chunks)}
            else:groups.pop(notes.GROUP,None)
            authenticated=objects.authenticate(self.store.root)
            manifest=_publish(self.store,{**live.manifest,'groups':groups})
        result=live._successor(manifest)
        result.commit_profile={'semantic_analysis_runs':0,'whole_document_materialized':False,
            'changed_note_components':1,'authenticated_component_bytes':authenticated,
            'effective_parent_revision':live.revision}
        return result

    def replace_comment(self, *, offset, text, expected_revision, fault=None):
        """Durable lexical commit: one small object + complete atomic manifest."""
        if expected_revision != self.revision:
            raise ValueError("stale component writer base")
        dc.cb.validate_entry_comments_with_c_backend((text,), project_root=dc.ROOT)
        if not text:
            raise ValueError("comment deletion requires wider admission")
        with self.store._lock(exclusive=True):
            if self.store._head_unlocked() != expected_revision:
                raise ValueError("stale component writer base")
            current = json.loads(self.store.path(self.revision).read_bytes())
            if current != self.manifest:
                raise ValueError("immutable manifest was changed")
            _authenticate(self.manifest["header"], self.original)
            authenticated_bytes = self.authenticate_objects(definitions_only=True)
            group = self.manifest["groups"]["policy/entry_comments"]
            key = f"{0:08x}:{offset // PAGE:08x}"
            if group["kind"] != "paged-list" or key not in group["chunks"]:
                raise ValueError("existing comment not found")
            rows = copy.deepcopy(_read(self.store.root, group["chunks"][key]))
            matches = [
                r
                for _, r in rows
                if r.get("addr") == offset and r.get("hunk", 0) in (None, 0)
            ]
            if len(matches) != 1 or not matches[0].get("comment"):
                raise ValueError("existing comment is absent or ambiguous")
            matches[0]["comment"] = text
            descriptor = _put(self.store.root, rows)
            manifest = {**self.manifest, "groups": dict(self.manifest["groups"])}
            changed_group = {**group, "chunks": dict(group["chunks"])}
            changed_group["chunks"][key] = {**group["chunks"][key], **descriptor}
            manifest["groups"]["policy/entry_comments"] = changed_group
            if fault:
                fault("objects_durable")
            manifest = _publish(self.store, manifest, fault=fault)
        result = self._successor(manifest)
        result.commit_profile = {
            "authenticated_component_bytes": authenticated_bytes,
            "changed_object_bytes": descriptor["size"],
            "manifest_bytes": len(dc.canonical(manifest)),
            "whole_document_materialized": False,
            "semantic_analysis_runs": 0,
        }
        return result

    def _edit_comment_membership(
        self, *, offset, text, expected_revision, remove, fault=None
    ):
        """First/last annotations change only the existing comment lane.

        Regroup this small table so positional order remains canonical after
        deletion. No source definitions or semantic dependencies are copied.
        """
        if expected_revision != self.revision:
            raise ValueError("stale component writer base")
        if type(offset) is not int or not 0 <= offset < len(self.raw):
            raise ValueError("comment outside authenticated member")
        if not remove:
            dc.cb.validate_entry_comments_with_c_backend((text,), project_root=dc.ROOT)
            if not text:
                raise ValueError("new comment must be nonempty")
        with self.store._lock(exclusive=True):
            if self.store._head_unlocked() != expected_revision:
                raise ValueError("stale component writer base")
            if json.loads(self.store.path(self.revision).read_bytes()) != self.manifest:
                raise ValueError("immutable manifest was changed")
            _authenticate(self.manifest["header"], self.original)
            authenticated_bytes = self.authenticate_objects(definitions_only=True)
            if "policy/entry_comments" not in self.manifest["groups"]:
                raise ValueError("comment lane absent; schema admission required")
            units = self.manifest["groups"]["source_selections"]
            key = f"{0:08x}:{offset // units.get("page_size", PAGE):08x}"
            if units["kind"] != "paged-list" or key not in units["chunks"]:
                raise ValueError("comment requires an admitted source boundary")
            matches = [
                u
                for _, u in _read(self.store.root, units["chunks"][key])
                if u["section_index"] == 0 and u["source_offset"] == offset
            ]
            if len(matches) != 1:
                raise ValueError("comment requires an admitted source boundary")
            rows = self.value("policy/entry_comments")
            matched = [
                i
                for i, row in enumerate(rows)
                if row.get("addr") == offset and row.get("hunk", 0) in (0, None)
            ]
            if (remove and len(matched) != 1) or (not remove and matched):
                raise ValueError(
                    "comment absent or ambiguous"
                    if remove
                    else "comment already exists"
                )
            if remove:
                rows.pop(matched[0])
            else:
                rows.append({"addr": offset, "hunk": 0, "comment": text})
            manifest = {**self.manifest, "groups": dict(self.manifest["groups"])}
            group = _group(self.store.root, ["policy", "entry_comments"], rows)
            manifest["groups"]["policy/entry_comments"] = group
            if fault:
                fault("objects_durable")
            manifest = _publish(self.store, manifest, fault=fault)
        result = self._successor(manifest)
        result.commit_profile = {
            "authenticated_component_bytes": authenticated_bytes,
            "whole_document_materialized": False,
            "semantic_analysis_runs": 0,
            "comment_table_only": True,
        }
        return result

    def add_comment(self, *, offset, text, expected_revision, fault=None):
        return self._edit_comment_membership(
            offset=offset,
            text=text,
            expected_revision=expected_revision,
            remove=False,
            fault=fault,
        )

    def remove_comment(self, *, offset, expected_revision, fault=None):
        return self._edit_comment_membership(
            offset=offset,
            text=None,
            expected_revision=expected_revision,
            remove=True,
            fault=fault,
        )

    def view(self):
        return ComponentView(self)

    def prepare_update(self, document, *, ignore_groups=(), remove_groups=()):
        """Prepare changed immutable objects off the writer lock.

        The full read set is conservative. Only explicitly lexical/disposable
        groups may move concurrently; publication rechecks everything else.
        This consumes accepted decisions, never an analyser cache or a journal.
        """
        if (set(ignore_groups) - {'policy/entry_comments', 'record_projection_inputs', 'review_notes'} or
                set(remove_groups) - {'record_projection_inputs', 'source_policy_inputs'}):
            raise ValueError('semantic dependencies cannot be ignored or removed')
        dc.validate(document, self.original)
        from amiga_reversing.disasm import restoration_owner_definitions as owners
        owners.validate(document)
        if any(document.get(key) != value for key, value in self.manifest['header'].items()):
            raise ValueError('semantic update changed immutable subject binding')
        changes = {}
        if owners.GROUP in document and owners.GROUP not in self.manifest['groups']:
            changes[owners.GROUP] = _group(self.store.root, [owners.GROUP], document[owners.GROUP])
        if 'source_dependencies' in document and 'source_dependencies' not in self.manifest['groups']:
            changes['source_dependencies'] = _group(self.store.root, ['source_dependencies'], document['source_dependencies'])
        # Definitions may add a previously empty policy field. Never silently
        # drop it just because admission omitted the empty component.
        existing = self.manifest['groups']
        for family in ('policy', 'definitions', 'source_globals'):
            for field, value in document[family].items():
                name = family+'/'+field
                if name not in existing and name not in ignore_groups and name not in remove_groups:
                    changes[name] = _group(self.store.root, [family, field], value)
        for name, group in self.manifest['groups'].items():
            if name in ignore_groups or name in remove_groups:
                continue
            value = document
            for part in group['path']:
                value = value[part]
            if name=='source_dependencies' and 'source_dependency_rows' in self.manifest['groups']:
                value={k:v for k,v in value.items() if k!='rows'}
                old_value=self._chunk(name,group['object'])
            else:old_value=self.value(name)
            if group['path'] in (["policy"], ["definitions"], ["source_globals"]) and old_value == {}:
                # Empty root markers preserve containers; their child fields
                # remain independent definitions (including ignored lanes).
                continue
            if value != old_value:
                changes[name] = _group(self.store.root, group['path'], value)
        if 'source_scope_epoch' in self.manifest['groups'] and document['policy'].get('entry_register_seeds',[])!=self.value('policy/entry_register_seeds'):
            # Wider reconciliation may introduce escaping consumers/callers.
            # Only the bounded routine writer can preserve the prior closure.
            changes['source_scope_epoch']=_group(self.store.root,['source_scope_epoch'],{
                'schema':'accepted-routine-scope-epoch-v1','admitted_entry_inputs':dc.sha(dc.canonical(document['policy'].get('entry_register_seeds',[])))})
        return PreparedUpdate(self, changes, frozenset(ignore_groups), frozenset(remove_groups))


def root_metadata(manifest):
    return {key:value for key,value in manifest.items() if key not in {'groups','revision'}}


class ScopedComponentUpdate:
    """Sparse publication of native-reconciled source decisions on a read set.

    A request may supply its consumed/written object set. Other callers retain
    complete authentication; full export/verification never uses this scope.
    """
    def __init__(self, base, changes, expected, *, objects=None, inventory_ignored=None, reconcile=None, removed=()):
        self.base, self.changes, self.expected = base, changes, expected
        self.objects = objects
        self.inventory_ignored = inventory_ignored
        self.reconcile = reconcile
        self.removed = frozenset(removed)
        if self.removed & self.changes.keys():
            raise ValueError("conflicting group replacement and retraction")

    @classmethod
    def restore(cls, current, prior, expected, *, ignored=()):
        """Restore accepted component decisions, authenticating changed objects.

        This is an exact semantic inverse; dependency composition stays with
        the ordinary solver when another semantic owner has moved. Group
        additions can retract, but other root metadata must still match.
        """
        if prior.manifest['header'] != current.manifest['header']:
            raise ValueError('inverse immutable subject differs')
        groups=current.manifest['groups']; previous=prior.manifest['groups']
        if root_metadata(prior.manifest)!=root_metadata(current.manifest):
            raise ValueError('scoped inverse root metadata differs')
        removed=(groups.keys()-previous.keys())-set(ignored)
        changes={name:group for name,group in previous.items()
                 if name not in ignored and group != groups.get(name)}
        access=ObjectAccess(current.store.root)
        for name,group in changes.items():
            refs={'value':group['object']} if group['kind']=='value' else group['chunks']
            old=groups.get(name,{})
            inherited={'value':old['object']} if old.get('kind')=='value' else old.get('chunks',{})
            for key,row in refs.items():
                if row!=inherited.get(key):
                    access.add(current.store.root,row)
        return cls(current,changes,expected,objects=access,inventory_ignored=ignored,removed=removed)

    def commit(self):
        base = self.base
        if self.objects is not None:
            self.objects.require_changes(base.manifest['groups'], self.changes)
        with base.store._lock(exclusive=True):
            head = base.store._head_unlocked()
            if head is None:
                raise ValueError("semantic owner disappeared")
            live = CurrentDefinitions.open(base.store, base.original, revision=head)
            if live.manifest["header"] != base.manifest["header"]:
                raise ValueError("dependency_conflict: scoped input binding changed")
            if root_metadata(live.manifest)!=root_metadata(base.manifest):
                raise DefinitionDependencyConflict(['root metadata'])
            changed = [name for name, value in self.expected.items() if live.manifest["groups"].get(name) != value]
            if any(name not in self.expected or name not in base.manifest['groups'] for name in self.removed):
                raise ValueError('group retraction requires an exact accepted dependency')
            if self.inventory_ignored is not None:
                # Negative group lookups are dependencies too. In particular,
                # a concurrently added source/alias policy must invalidate a
                # proof captured when that component was absent.
                changed.extend((live.manifest['groups'].keys() ^ base.manifest['groups'].keys())
                               - set(self.inventory_ignored))
            if changed:
                raise DefinitionDependencyConflict(changed)
            changes=self.changes
            if self.reconcile is not None:
                self.reconcile(base,live)
                from amiga_reversing.tools.definition_component_merge import merge
                changes=merge(base,live,changes)
                if self.objects is not None:self.objects.require_changes(live.manifest['groups'],changes)
            authenticated = (live.authenticate_objects() if self.objects is None
                             else self.objects.authenticate(live.store.root))
            groups = dict(live.manifest["groups"])
            groups.update(changes)
            for name in self.removed:groups.pop(name,None)
            manifest = _publish(base.store, {**live.manifest, "groups": groups})
        result = live._successor(manifest)
        result.commit_profile = {"base_revision": base.revision, "result_revision": result.revision,
            "effective_parent_revision": live.revision, "changed_components": len(self.changes)+len(self.removed),
            "reconciled_components": int(live.revision != base.revision),
            "authenticated_component_bytes": authenticated,
            "authenticated_consumed_objects": None if self.objects is None else len(self.objects.consumed),
            "authenticated_written_objects": None if self.objects is None else len(self.objects.written),
            "whole_document_written_under_lock": False}
        return result


class DefinitionDependencyConflict(ValueError):
    def __init__(self, changed_components):
        self.changed_components = sorted(changed_components)
        super().__init__('dependency_conflict: current semantic definitions changed ('+
                         ', '.join(self.changed_components)+'); refresh and retry')


class PreparedUpdate:
    """One exact-parent write with explicit read dependencies and reconciliation."""
    def __init__(self, base, changes, ignored, removed):
        self.base, self.changes = base, changes
        self.ignored, self.removed = ignored, removed

    def commit(self):
        base = self.base
        with base.store._lock(exclusive=True):
            head = base.store._head_unlocked()
            if head is None:
                raise ValueError('stale semantic owner disappeared')
            live = CurrentDefinitions.open(base.store, base.original, revision=head)
            if live.manifest['header'] != base.manifest['header']:
                raise ValueError('dependency_conflict: owner/input/backend binding changed')
            keys = live.manifest['groups'].keys() | base.manifest['groups'].keys()
            changed = [key for key in keys if key not in self.ignored
                       and live.manifest['groups'].get(key) != base.manifest['groups'].get(key)]
            if changed:
                raise DefinitionDependencyConflict(changed)
            live.authenticate_objects()
            groups = dict(live.manifest['groups'])
            groups.update(self.changes)
            for key in self.removed:
                groups.pop(key, None)
            manifest = {**live.manifest, 'groups': groups}
            if 'record_projection_inputs' in self.removed:
                manifest.pop('record_projection_affinity', None)
            reconciled = sum(live.manifest['groups'].get(key) != base.manifest['groups'].get(key)
                             for key in self.ignored)
            manifest = _publish(base.store, manifest)
        result = live._successor(manifest)
        result.commit_profile = {'changed_components': len(self.changes),
                                 'reconciled_components': reconciled,
                                 'base_revision': base.revision, 'result_revision': result.revision,
                                 'whole_document_written_under_lock': False}
        return result


class ComponentView(ImmutableDefinitionView):
    def __init__(self, current):
        self.current = current
        self.revision = current.revision
        self._raw = current.raw
        self._document = {**current.manifest["header"], "revision": self.revision}
        self.decoder_identity = self._document["backend_sha256"]
        self._pinned_decoder, self._decoder_fd = _pin_decoder(self.decoder_identity)
        self.input_identity = dict(self._document["input"])
        self._closed = False
        self._source_scopes = None

    def query(self, offset, *, expected_revision, rendered=False):
        started = time.perf_counter()
        self._fresh(expected_revision)
        if type(offset) is not int or not 0 <= offset < len(self._raw):
            raise ValueError("source offset outside authenticated member")
        group = self.current.manifest["groups"]["source_selections"]
        if group["kind"] != "paged-list":
            raise ValueError("source selection group has no address partition")
        units = [
            row
            for d in group["chunks"].values()
            if d["start"] <= offset < d["end"]
            for _, row in self.current._chunk("source_selections", d)
        ]
        self._source_units = {u["source_offset"]: u for u in units}
        self._spans = [
            {
                "section_index": u["section_index"],
                "offset": u["source_offset"],
                "size": u["source_size"],
            }
            for u in units
            if u["kind"] == "instruction"
        ]
        self._spans.sort(key=lambda r: r["offset"])
        self._starts = [r["offset"] for r in self._spans]
        self._facts = defaultdict(list)
        self._incoming = defaultdict(list)
        self._labels = defaultdict(list)
        self._label_requests = defaultdict(list)
        self._seeds = defaultdict(list)
        if self._source_scopes is None or self.current.manifest["groups"]["source_globals/labels"].get("page_size") == 1:
            label_group = self.current.manifest["groups"]["source_globals/labels"]
            self._source_scopes = []
            if label_group["kind"] == "paged-list" and label_group.get("page_size") == 1:
                candidates = [d for d in label_group["chunks"].values() if d["start"] <= offset]
                nearest = max(candidates, key=lambda d: d["start"], default=None)
                scope = nearest.get("scope") if nearest else None
                if scope is not None:
                    key, ordinal = scope
                    rows = self.current._chunk("source_globals/labels", label_group["chunks"][key])
                    matches = [r for n, r in rows if n == ordinal]
                    if len(matches) != 1:
                        raise ValueError("invalid source-scope owner index")
                    label = matches[0]
                    name = label.get("name", "")
                    if not name or name.startswith(".") or "\\" in name or label.get("source_offset", 0) > offset:
                        raise ValueError("invalid source-scope owner")
                    self._source_scopes.append((label.get("source_offset", 0), name[:63]))
            else:
                labels = self.current.value("source_globals/labels")
                for label in sorted(labels, key=lambda r: r.get("source_offset", 0)):
                    name = label.get("name", "")
                    if name and not name.startswith(".") and "\\" not in name:
                        self._source_scopes.append((label.get("source_offset", 0), name[:63]))
        result = super().query(
            offset, expected_revision=expected_revision, rendered=rendered
        )
        containing = [
            u
            for u in units
            if u["source_offset"] <= offset < u["source_offset"] + u["source_size"]
        ]
        if len(containing) > 1:
            raise ValueError("ambiguous accepted source ownership")
        result["source_unit"] = None
        if containing:
            unit = containing[0]
            # Source-defining ownership, not an inferred native catalog or a
            # payload preview. In particular, opaque assets stay opaque.
            result["source_unit"] = {
                k: copy.deepcopy(unit[k])
                for k in (
                    "section_index",
                    "source_offset",
                    "source_size",
                    "kind",
                    "selected_owner",
                )
                if k in unit
            }
        if "source_routine_inputs" in self.current.manifest["groups"]:
            for view in self.current._iter_rows("source_routine_inputs"):
                if view["start"] <= offset < view["end"] and view.get("call_context"):
                    result["source_input_view"] = {
                        "scope": "call-context source interpretation; global policy unchanged",
                        "inputs": copy.deepcopy(view["inputs"]),
                        "from_call": copy.deepcopy(view["call_context"]["request"]),
                        "callee": view["start"],
                        "memory_stack_platform": "unknown",
                    }
                    entry = view["call_context"].get("entry_cells")
                    if entry is not None:
                        result["source_input_view"]["observed_entry"] = {
                            "identity": entry["identity"],
                            "context": entry["evidence"]["context"],
                            "enabled": entry["enabled"],
                            "scope": "only this accepted entry context; no global pointee or lifetime proof",
                        }
        if rendered:
            from amiga_reversing.tools.source_definition_records import (
                render_entry_comment,
            )

            comments = self.current.manifest["groups"].get("policy/entry_comments")
            rows = []
            if comments:
                if comments["kind"] == "value":
                    rows = self.current.value("policy/entry_comments")
                else:
                    key = f"{0:08x}:{offset // PAGE:08x}"
                    if key in comments["chunks"]:
                        rows = [
                            r
                            for _, r in self.current._chunk(
                                "policy/entry_comments", comments["chunks"][key]
                            )
                        ]
            boundary = result["rendered_source_span"]["offset"]
            texts = [
                r["comment"]
                for r in rows
                if r.get("addr") == boundary
                and r.get("hunk", 0) in (0, None)
                and r.get("comment")
            ]
            result["entry_comments"] = texts
            result["rendered_instruction"] = (
                "".join(render_entry_comment(self._pinned_decoder, t) for t in texts)
                + result["rendered_instruction"]
            )
            result["render_rows_built"] += len(texts)
        result.update(
            schema=SCHEMA,
            scope="component_revision_rendered_lookup",
            facts_loaded=False,
            unavailable=[
                "unloaded facts/inbound indexes",
                "native edit catalog contexts",
                "full listing line number",
            ],
        )
        result["query_seconds"] = time.perf_counter() - started
        return result
