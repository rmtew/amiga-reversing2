"""One target owns a disk set, scoped analysis members and exact image builds.

Scoped journals and source builds can use freshly hash-verified owner members.
Authenticating physical placements and whole-image equality separately requires
the original media; member-only analysis never certifies those properties.
"""

from __future__ import annotations

import base64
import copy
import contextlib
import json
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from collections.abc import Mapping


class RecoveredMembers(Mapping):
    """Authenticated media outputs, validating selected member/alias claims.

    This is an operation's immutable extracted bytes, not an input lease.
    The caller still authenticates complete original media on every recovery
    and at publication. Iterating is explicitly whole-member validation.
    """
    def __init__(self,plan,outputs):self.plan,self.outputs,self.checked,self.definitions=plan,outputs,{},{}
    def __iter__(self):return iter(self.plan.members)
    def __len__(self):return len(self.plan.members)
    def __getitem__(self,name):
        if name in self.checked:return self.checked[name]
        member=self.plan.members[name]
        self.definitions[name]=member
        owner,offset=self.plan.owner(name)
        if name in self.outputs:data=self.outputs[name]
        else:
            if owner==name:raise ValueError('missing canonical media output')
            data=self[owner][offset:offset+member['size']]
        if owner!=name and data!=self[owner][offset:offset+member['size']]:
            raise ValueError('selected embedded placement differs')
        if len(data)!=member['size'] or digest(data)!=member['sha256']:
            raise ValueError('selected extracted member identity differs')
        self.checked[name]=data
        return data

class SelectedRecoveredMembers(RecoveredMembers):
    """One request/held generation's selected bytes, never an input lease.

    Fresh full-image hashing is a separate mutable custody obligation. Only a
    fixed hash buffer and selected payloads are materialized; no images, global
    output dictionary or recipe enumeration survives authentication. Existing
    publication/current-read original guards independently remain fresh.
    """
    AUTH_CHUNK=64*1024
    def __init__(self,plan,paths):
        import hashlib
        plan._require_input_definitions()
        super().__init__(plan,{})
        self.paths=dict(paths);self.media={m['id']:m for m in plan.manifest['media']}
        self.work={'auth_read_bytes':0,'auth_hash_bytes':0,'auth_buffer_peak':0,'payload_bytes':0,'actions':0}
        if set(paths)!=set(self.media):raise ValueError('supply exactly the declared private media bindings')
        for name,media in self.media.items():
            h=hashlib.sha256();total=0
            with self._path(name).open('rb') as stream:
                while chunk:=stream.read(self.AUTH_CHUNK):
                    total+=len(chunk);self.work['auth_read_bytes']+=len(chunk)
                    self.work['auth_buffer_peak']=max(self.work['auth_buffer_peak'],len(chunk))
                    if total>media['size']:raise ValueError('private disk-set media extent differs')
                    h.update(chunk);self.work['auth_hash_bytes']+=len(chunk)
            if total!=media['size'] or h.hexdigest()!=media['sha256']:
                raise ValueError('private disk-set media identity differs')
    def _path(self,media):
        path=Path(self.paths[media]).resolve()
        if path.is_relative_to(self.plan.root.resolve()):raise ValueError('original media must remain outside owned source')
        return path
    def _read(self,media,offset,size):
        if not 0<=offset<offset+size<=self.media[media]['size']:raise ValueError('selected media extent differs')
        with self._path(media).open('rb') as stream:
            stream.seek(offset);data=stream.read(size)
        self.work['payload_bytes']+=len(data)
        if len(data)!=size:raise ValueError('short selected media extent')
        return data
    def __getitem__(self,name):
        if name not in self.checked and name not in self.outputs:
            record=self.plan.recovery_record(name);member=record['definition']
            if member['id']!=name:raise ValueError('selected member owner identity differs')
            seen=set()
            for placement in record['placements']:
                media_id=placement['media'];media=self.media[media_id];action=placement['action']
                coordinate=(media_id,action['file'])
                if coordinate in seen:raise ValueError('duplicate selected placement')
                seen.add(coordinate)
                header=self.plan.recipe_header(media_id)
                if (media['codec']!='byte_ranges' or header['kind']!=media['codec'] or
                        header['image_sha256']!=media['sha256'] or action['size']!=member['size'] or
                        action['sha256']!=member['sha256']):raise ValueError('selected codec/placement identity differs')
                data=CODECS[media['codec']].extract_action(lambda at,size:self._read(media_id,at,size),
                    header,action,image_size=media['size'],project_root=self.plan.project_root)
                self.work['actions']+=1
                if name in self.outputs and self.outputs[name]!=data:raise ValueError('replicated member content differs')
                self.outputs[name]=data
        return super().__getitem__(name)


from amiga_reversing.disasm.disk_codecs import CODECS, digest, verify_write_coverage
from amiga_reversing.disasm.source_package import (
    _json as package_manifest_bytes,
)
from amiga_reversing.disasm.source_package import (
    materialize_source_package,
    validate_source_package,
)
from amiga_reversing.disasm.source_package_publish import load_published_source_package

MAX_BYTES = 32 * 1024 * 1024

ASSEMBLY_ARGUMENTS = ('-m68000','-Fbin','-quiet','-no-opt','-nosym')


class _AssemblyInputs:
    """One operation's validated input/alias index and executed assembler lease.

    Disposable metadata, not another persisted definition or proof store. Full
    manifest construction is counted separately from selected assembly work.
    """
    def __init__(self, plan, executable):
        from amiga_reversing.tools.definition_resources import freeze
        from .c_backend import native_backend_identity
        self.plan=plan
        self.input_revision=plan.revision
        self.platform=plan.manifest['platform']
        self.indexed=hasattr(plan,'assembly_record')
        self.members={} if self.indexed else freeze(dict(plan.members))
        links={} if self.indexed else {r['member']:r for r in plan.manifest['relationships'] if r['kind']=='embedded'}
        self.aliases={}
        pending=[]
        self.linked={}
        self.work={'input_index_member_visits':len(self.members),
            'input_index_relationship_visits':0 if self.indexed else len(plan.manifest['relationships']),
            'input_index_member_records_copied':len(self.members),
            'input_index_alias_visits':0,'input_index_link_steps':0,'assembly_member_visits':0,
            'assembly_relationship_visits':0,'assembly_alias_visits':0,'assembled_bytes':0,
            'native_assembly_calls':0,'vasm_assembly_calls':0,'staged_bytes_rechecked':0}
        for name,m in self.members.items():
            if m['source'] is not None:self.aliases[name]=[]
            else:pending.append((name,m['size']))
        for name,size in pending:
            self.work['input_index_alias_visits']+=1
            owner=name;bias=0;seen=set()
            while owner in links:
                if owner in seen:raise ValueError('cyclic assembly ownership')
                seen.add(owner);row=links[owner];owner=row['owner'];bias+=row['offset']
                self.work['input_index_link_steps']+=1
            if owner not in self.aliases:raise ValueError('assembly alias has no canonical owner')
            self.aliases[owner].append((name,bias,size))
            self.linked[name]={'owner':owner,'offset':bias,'size':size}
        self.executable,self.pass_fds,vasm,self.check_tools=executable
        self.tools={'native_backend_sha256':native_backend_identity(plan.project_root)['sha256'],
            'vasm':vasm,'vasm_arguments':list(ASSEMBLY_ARGUMENTS),'native_target_cpu':'68000'}

    def check_plan(self):
        if self.plan.current_input_definitions is not None:self.plan._require_input_definitions()
        if self.plan.revision!=self.input_revision:
            raise ValueError('assembly input plan changed during verification')

    def select(self,owner):
        if not self.indexed or owner in self.aliases:return
        member,aliases=self.plan.assembly_record(owner)
        self.members[owner]=member;self.aliases[owner]=[]
        self.work['input_index_member_visits']+=1
        for name,bias,linked in aliases:
            self.members[name]=linked
            self.aliases[owner].append((name,bias,linked['size']))
            self.linked[name]={'owner':owner,'offset':bias,'size':linked['size']}
            self.work['input_index_member_visits']+=1
            self.work['input_index_alias_visits']+=1
            self.work['input_index_relationship_visits']+=1
            self.work['input_index_link_steps']+=1




def subject_identity(manifest):
    """The set's identity includes member scopes/links, not a runtime address."""
    return digest(
        json.dumps(
            {
                k: manifest[k]
                for k in (
                    "id",
                    "project_id",
                    "build_id",
                    "platform",
                    "media",
                    "members",
                    "relationships",
                )
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
    )


def compose_source_package(manifest, member_packages):
    """Collect native-produced member sources without editing their text.

    Only identical include files may merge automatically. Sharing executable
    or asset ownership requires a declared relation, not a filename collision.
    """
    owned = {m["id"]: m for m in manifest["members"] if m["source"] is not None}
    if set(member_packages) != set(owned):
        raise ValueError("source packages must match the independent assembly owners")
    records, values = {}, {}
    for member in owned:
        package = member_packages[member]
        files = validate_source_package(package)
        for original in package["manifest"]["files"]:
            record = copy.deepcopy(original)
            old = record["path"]
            name = (
                owned[member]["source"] if old == package["manifest"]["source"] else old
            )
            data = files[old]
            if name in values:
                if (
                    data != values[name]
                    or record["kind"] != "include"
                    or records[name]["kind"] != "include"
                ):
                    raise ValueError("member source-package ownership collision")
                records[name]["members"].append(member)
                continue
            record.update(path=name, members=[member])
            records[name], values[name] = record, data
    base = copy.deepcopy(member_packages[next(iter(owned))]["manifest"])
    base.update(
        source=next(iter(owned.values()))["source"],
        target=manifest["id"],
        target_identity_sha256=subject_identity(manifest),
        metadata_hash=digest(
            json.dumps([m["analysis"] for m in owned.values()], sort_keys=True).encode()
        ),
        application={"kind": "disk_set", "assembly_owners": list(owned)},
        files=[records[p] for p in sorted(records)],
    )
    result = {
        "manifest": base,
        "sha256": digest(package_manifest_bytes(base)),
        "files": [
            {"path": p, "data_base64": base64.b64encode(values[p]).decode("ascii")}
            for p in sorted(values)
        ],
    }
    validate_source_package(result)
    return result


def identity(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}", value
    ):
        raise ValueError("invalid disk-set identity")
    return value


def sha(value):
    if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{64}", value):
        raise ValueError("invalid disk-set hash")
    return value


def extent(value, maximum=MAX_BYTES):
    if type(value) is not int or not 0 < value <= maximum:
        raise ValueError("invalid disk-set extent")
    return value


def file_at(root, name):
    if (
        not isinstance(name, str)
        or not name
        or "\\" in name
        or Path(name).is_absolute()
        or any(p in {"", ".", ".."} for p in name.split("/"))
    ):
        raise ValueError("invalid disk-set relative path")
    path = root
    for part in name.split("/"):
        path = path / part
        if path.is_symlink():
            raise ValueError("disk-set paths cannot traverse symlinks")
    return path


def checked_file(root, reference):
    if set(reference) != {"path", "sha256"}:
        raise ValueError("invalid disk-set file reference")
    path = file_at(root, reference["path"])
    if path.stat().st_size > MAX_BYTES:
        raise ValueError("disk-set file budget exceeded")
    data = path.read_bytes()
    if digest(data) != sha(reference["sha256"]):
        raise ValueError("stale disk-set file identity")
    return data


def is_disk_set(root):
    path = root / "manifest.json"
    return path.is_file() and json.loads(path.read_bytes()).get("kind") == "disk_set"


def create_disk_set(
    root, manifest, member_packages, owned_files, media_paths, *, project_root
):
    """Publish a verified fresh owner through the normal target directory.

    Title adapters supply facts and codec data. They do not become runtime
    dependencies and cannot create independently registered member projects.
    """
    from amiga_reversing.disasm.projects import initialize_project_metadata
    from amiga_reversing.disasm.source_package_publish import publish_source_package

    root = Path(root)
    if root.parent.resolve() != (Path(project_root) / "targets").resolve():
        raise ValueError("disk-set owners belong in the canonical targets directory")
    if any(p.is_symlink() for p in (root, *root.parents)):
        raise ValueError("disk-set import cannot traverse symlinks")
    if root.exists() or root.is_symlink():
        raise FileExistsError("disk-set import requires a fresh owner")
    m = copy.deepcopy(manifest)
    if identity(m["id"]) != root.name:
        raise ValueError("disk-set owner id/path differs")
    package = compose_source_package(m, member_packages)
    m["package_sha256"] = package["sha256"]
    refs = [v["recipe"] for v in m["media"]]
    for member in m["members"]:
        if member["analysis"] is not None:
            refs += [member["analysis"]["metadata"], *member["analysis"]["state_files"]]
            refs += [
                r
                for r in member["analysis"].get("state", {}).values()
                if r["sha256"] is not None
            ]
    if set(owned_files) != {r["path"] for r in refs}:
        raise ValueError("disk-set import file inventory differs")
    package_files = validate_source_package(package)
    if set(owned_files) & (
        set(package_files)
        | {"manifest.json", "source-package-manifest.json", ".project.json"}
    ):
        raise ValueError("disk-set import ownership collision")
    all_paths = [*owned_files, *package_files]
    if len({p.casefold() for p in all_paths}) != len(all_paths):
        raise ValueError("disk-set import case collision")
    root.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(
        prefix=".disk-set-import-", dir=root.parent
    ) as tmp:
        stage = Path(tmp) / root.name
        stage.mkdir()
        for name, data in owned_files.items():
            if not isinstance(data, bytes) or len(data) > MAX_BYTES:
                raise ValueError("invalid imported state/recipe bytes")
            p = file_at(stage, name)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
        publish_source_package(package, stage)
        (stage / "manifest.json").write_text(json.dumps(m, indent=2) + "\n")
        initialize_project_metadata(
            stage,
            origin={
                "kind": "disk_set_import",
                "platform": m["platform"],
                "subject": subject_identity(m),
            },
        )
        owner = DiskSet.load(stage, project_root=project_root)
        owner.recover(media_paths)
        if any((m["analysis"] or {}).get("state") for m in owner.members.values()):
            from amiga_reversing.disasm.disk_set_state import verify_journal_snapshots

            verify_journal_snapshots(owner, media_paths)
        if root.exists():
            raise FileExistsError("disk-set owner appeared during import")
        stage.rename(root)
    return DiskSet.load(root, project_root=project_root)


@dataclass
class DiskSet:
    root: Path
    project_root: Path
    manifest: dict
    package: dict | None
    current_input_definitions: dict | None = None

    @classmethod
    def load(cls, root, *, project_root, require_source_package=True, _input_definitions=None):
        root = Path(root)
        if root.is_symlink():
            raise ValueError("disk-set target cannot be a symlink")
        if _input_definitions is not None:
            cls._validate_input_definitions(_input_definitions)
        m = (json.loads((root / "manifest.json").read_bytes()) if _input_definitions is None
             else json.loads(json.dumps(_input_definitions['manifest'])))
        if (
            set(m)
            != ({
                "schema_version",
                "kind",
                "id",
                "name",
                "project_id",
                "build_id",
                "platform",
                "package_sha256",
                "media",
                "members",
                "relationships",
            } - ({'package_sha256'} if _input_definitions is not None else set()))
            or type(m["schema_version"]) is not int
            or m["schema_version"] != 1
            or m["kind"] != "disk_set"
            or identity(m["id"]) != root.name
            or not isinstance(m["name"], str)
            or not m["name"]
            or m["platform"] not in {"amiga", "atari-st"}
        ):
            raise ValueError("invalid disk-set manifest")
        identity(m["project_id"])
        identity(m["build_id"])
        if _input_definitions is not None:
            package = None
            files = {v['source'] for v in m['members'] if isinstance(v,dict) and v.get('source') is not None}
        elif require_source_package:
            package = load_published_source_package(root)
            files = validate_source_package(package)
        else:
            # Catalog intake validates the complete replay/ownership contract.
            # Produced files are required by source build and publication paths.
            from .source_package import validate_source_package_manifest
            record = json.loads(file_at(root, "source-package-manifest.json").read_bytes())
            files = validate_source_package_manifest(record["manifest"], record["sha256"])
            package = {"manifest": record["manifest"], "sha256": record["sha256"], "files": []}
        if package is not None and package["sha256"] != sha(m["package_sha256"]):
            raise ValueError("stale disk-set source package")
        for key in ("media", "members"):
            if not isinstance(m[key], list) or not 1 <= len(m[key]) <= 256:
                raise ValueError("invalid disk-set collection")
            ids = [identity(v["id"]) for v in m[key]]
            if len({v.casefold() for v in ids}) != len(ids):
                raise ValueError("duplicate disk-set identity")
        if (
            sum(extent(v["size"]) for v in m["media"]) > MAX_BYTES
            or sum(extent(v["size"]) for v in m["members"]) > MAX_BYTES
        ):
            raise ValueError("disk-set aggregate byte budget exceeded")
        members = {v["id"]: v for v in m["members"]}
        for member in members.values():
            if set(member) != {
                "id",
                "kind",
                "sha256",
                "size",
                "context",
                "source",
                "analysis",
            }:
                raise ValueError("invalid disk-set member")
            if member["kind"] not in {"code", "mixed", "data"}:
                raise ValueError("invalid member content kind")
            data_only = member["kind"] == "data"
            sha(member["sha256"])
            extent(member["size"])
            c = member["context"]
            if (
                set(c)
                != {
                    "address_model",
                    "load_address",
                    "entrypoint",
                    "code_start_offset",
                    "phase",
                }
                or c["address_model"] not in {"runtime_absolute", "local_offset"}
                or c["phase"]
                not in {
                    "pre_handoff",
                    "handoff",
                    "decoded_resource",
                    "decoded_snapshot",
                }
                or type(c["load_address"]) is not int
                or not 0 <= c["load_address"] < 0x1000000
                or c["load_address"] + member["size"] > 0x1000000
                or (
                    data_only
                    and (
                        c["entrypoint"] is not None
                        or c["code_start_offset"] is not None
                    )
                )
                or (
                    not data_only
                    and (
                        any(
                            type(c[k]) is not int or not 0 <= c[k] < 0x1000000
                            for k in ("entrypoint", "code_start_offset")
                        )
                        or not c["load_address"] + c["code_start_offset"]
                        <= c["entrypoint"]
                        < c["load_address"] + member["size"]
                    )
                )
            ):
                raise ValueError("invalid member address context")
            if member["source"] is not None:
                if (
                    member["source"] not in files
                    or not member["source"].endswith(".s")
                    or "/" in member["source"]
                ):
                    raise ValueError("member assembly source missing")
                a = member["analysis"]
                if data_only:
                    if a is not None:
                        raise ValueError(
                            "data-only member cannot declare instruction analysis"
                        )
                elif _input_definitions is not None:
                    if a != {'kind':'native_current_owner'}:
                        raise ValueError('current input owner lacks an explicit analysis boundary')
                else:
                    if (
                        not isinstance(a, dict)
                        or set(a)
                        not in (
                            {"metadata", "state_files"},
                            {"metadata", "state_files", "state"},
                        )
                        or not isinstance(a["state_files"], list)
                    ):
                        raise ValueError("member analysis import missing")
                    json.loads(checked_file(root, a["metadata"]))
                    for r in a["state_files"]:
                        checked_file(root, r)
            elif member["analysis"] is not None:
                raise ValueError("shared member cannot double-own analysis")
        from amiga_reversing.disasm.disk_set_state import validate_states

        if _input_definitions is None:
            validate_states(root, m, source_files=files)
        links = {}
        if not isinstance(m["relationships"], list):
            raise ValueError("invalid member relationships")
        for link in m["relationships"]:
            if isinstance(link, dict) and link.get("kind") == "load":
                if (
                    set(link)
                    != {
                        "kind",
                        "source",
                        "member",
                        "source_offset",
                        "source_size",
                        "member_offset",
                        "size",
                        "destination",
                        "trigger",
                        "evidence",
                    }
                    or link["source"] not in members
                    or link["member"] not in members
                    or type(link["source_offset"]) is not int
                    or link["source_offset"] < 0
                    or link["source_offset"] + extent(link["source_size"])
                    > members[link["source"]]["size"]
                    or type(link["member_offset"]) is not int
                    or link["member_offset"] < 0
                    or link["member_offset"] + extent(link["size"])
                    > members[link["member"]]["size"]
                    or type(link["destination"]) is not int
                    or link["destination"]
                    != members[link["member"]]["context"]["load_address"]
                    + link["member_offset"]
                    or any(
                        not isinstance(link[k], str) or not link[k]
                        for k in ("trigger", "evidence")
                    )
                ):
                    raise ValueError("invalid static load relationship")
                continue
            if (
                set(link) != {"kind", "member", "owner", "offset", "size", "evidence"}
                or link["kind"] != "embedded"
                or link["member"] in links
                or link["member"] not in members
                or link["owner"] not in members
                or type(link["offset"]) is not int
                or link["offset"] < 0
                or not isinstance(link["evidence"], str)
                or not link["evidence"]
            ):
                raise ValueError("invalid embedded-member relationship")
            child, parent = members[link["member"]], members[link["owner"]]
            if (
                child["source"] is not None
                or child["analysis"] is not None
                or extent(link["size"]) != child["size"]
                or link["offset"] + link["size"] > parent["size"]
                or child["context"]["address_model"]
                != parent["context"]["address_model"]
                or child["context"]["load_address"]
                != parent["context"]["load_address"] + link["offset"]
            ):
                raise ValueError("embedded member scope or ownership differs")
            links[link["member"]] = link
        for name in members:
            seen = set()
            while name in links:
                if name in seen:
                    raise ValueError("member relationship cycle")
                seen.add(name)
                name = links[name]["owner"]
            if members[name]["source"] is None:
                raise ValueError("member has no assembly/analysis owner")
        bound = set()
        for media in m["media"]:
            if (
                set(media) != {"id", "sha256", "size", "codec", "recipe", "outputs"}
                or media["codec"] not in CODECS
                or m["platform"] not in CODECS[media["codec"]].platforms
                or not isinstance(media["outputs"], dict)
                or not media["outputs"]
                or not set(media["outputs"].values()) <= set(members)
            ):
                raise ValueError("invalid disk-set media binding")
            sha(media["sha256"])
            extent(media["size"])
            if _input_definitions is None:
                recipe = json.loads(checked_file(root, media['recipe']))
            else:
                if media['codec']!='byte_ranges' or media['recipe']!={'definition':media['id']}:
                    raise ValueError('current input codec or recipe binding is unsupported')
                recipe = _input_definitions['recipes'][media['id']]
                CODECS['byte_ranges'].validate_definition(recipe, media['size'])
            if recipe.get("image_sha256") != media["sha256"]:
                raise ValueError("recipe media identity differs")
            bound.update(media["outputs"].values())
        owners = {
            name for name, member in members.items() if member["source"] is not None
        }
        if not owners <= bound:
            raise ValueError("unbound disk-set assembly owner")
        if len({members[name]["source"] for name in owners}) != len(owners):
            raise ValueError("independent members cannot double-own an assembly source")
        if _input_definitions is None:
            for record in package["manifest"]["files"]:
                refs = record.get("members")
                if (
                    not isinstance(refs, list)
                    or not refs
                    or len(set(refs)) != len(refs)
                    or not set(refs) <= owners
                ):
                    raise ValueError("source file lacks scoped member ownership")
            for name in owners:
                record = next(
                    r
                    for r in package["manifest"]["files"]
                    if r["path"] == members[name]["source"]
                )
                if record["kind"] != "source" or record["members"] != [name]:
                    raise ValueError("member assembly entry ownership differs")
            if package["manifest"]["target"] != m["id"] or package["manifest"][
                "target_identity_sha256"
            ] != subject_identity(m):
                raise ValueError("source package is not bound to this disk-set subject")
        return cls(root, Path(project_root), m, package, _input_definitions)

    @staticmethod
    def _input_definition_tools():
        from . import disk_codecs
        return {'disk_set':digest(Path(__file__).read_bytes()),
                'disk_codecs':digest(Path(disk_codecs.__file__).read_bytes())}

    @classmethod
    def _validate_input_definitions(cls, record):
        if (not isinstance(record,dict) or set(record)!={'schema','manifest','recipes','tools','revision'} or
                record.get('schema')!='restore-disk-input-definitions-v1' or
                record['tools']!=cls._input_definition_tools()):
            raise ValueError('incompatible current disk input definitions or tooling')
        body={k:v for k,v in record.items() if k!='revision'}
        if digest(json.dumps(body,sort_keys=True,separators=(',',':')).encode())!=record['revision']:
            raise ValueError('modified current disk input definitions')
        media=record['manifest'].get('media') if isinstance(record['manifest'],dict) else None
        if (not isinstance(media,list) or not media or any(not isinstance(m,dict) or not isinstance(m.get('id'),str) for m in media) or
                not isinstance(record['recipes'],dict) or set(record['recipes'])!={m['id'] for m in media}):
            raise ValueError('current disk recipe inventory differs')

    def input_definitions(self):
        """One-time projection of input/ownership facts, never source or state.

        Source definitions and their multi-owner atomic publication are a
        distinct boundary. No legacy package, policy or journal is needed to
        reopen this portable input plan, and it cannot invoke legacy analysis.
        """
        if self.current_input_definitions is not None:
            self._validate_input_definitions(self.current_input_definitions)
            return json.loads(json.dumps(self.current_input_definitions))
        manifest=json.loads(json.dumps(self.manifest));manifest.pop('package_sha256')
        recipes={}
        for media in manifest['media']:
            if media['codec']!='byte_ranges':
                raise ValueError('current input admission for this codec requires separate qualification')
            recipes[media['id']]=json.loads(checked_file(self.root,media['recipe']))
            CODECS['byte_ranges'].validate_definition(recipes[media['id']],media['size'])
            media['recipe']={'definition':media['id']}
        for member in manifest['members']:
            member['analysis']=({'kind':'native_current_owner'} if member['analysis'] is not None else None)
        body={'schema':'restore-disk-input-definitions-v1','manifest':manifest,'recipes':recipes,
              'tools':self._input_definition_tools()}
        return {**body,'revision':digest(json.dumps(body,sort_keys=True,separators=(',',':')).encode())}

    @classmethod
    def from_input_definitions(cls, root, record, *, project_root):
        try:
            record=json.loads(json.dumps(record))
            return cls.load(root,project_root=project_root,_input_definitions=record)
        except (KeyError,TypeError,AttributeError,OverflowError) as exc:
            raise ValueError('malformed current disk input definitions') from exc

    def _recipe(self, media):
        if self.current_input_definitions is not None:
            self._require_input_definitions()
            return self.current_input_definitions['recipes'][media['id']]
        return json.loads(checked_file(self.root,media['recipe']))

    def _require_input_definitions(self):
        owned=getattr(self,'_restore_input_capability',None)
        if owned is not None:
            if (self.current_input_definitions is not owned[0] or self.manifest is not owned[1]
                    or getattr(self,'_member_index',None) is not owned[2] or self.package is not None):
                raise ValueError('immutable input capability was rebound')
            return
        self._validate_input_definitions(self.current_input_definitions)
        if self.manifest!=self.current_input_definitions['manifest'] or self.package is not None:
            raise ValueError('current disk input owner changed without a new definition revision')

    @property
    def revision(self):
        if self.current_input_definitions is not None:
            self._require_input_definitions()
            return self.current_input_definitions['revision']
        return digest(
            json.dumps(self.manifest, sort_keys=True, separators=(",", ":")).encode()
        )

    @property
    def members(self):
        if getattr(self,'_restore_input_capability',None) is not None:
            self._require_input_definitions()
            return self._member_index
        if self.current_input_definitions is not None:
            self._require_input_definitions()
            return {m['id']:json.loads(json.dumps(m)) for m in self.manifest['members']}
        return {m["id"]: m for m in self.manifest["members"]}

    def member_restoration(self, member_id):
        from amiga_reversing.disasm.disk_set_state import MEMBER_OPERATIONS

        analysis_member, bias = self.owner(member_id)
        analysis = self.members[analysis_member]["analysis"]
        editable = bool((analysis or {}).get("state"))
        return {
            "member_id": member_id,
            "analysis_owner": analysis_member if analysis is not None else None,
            "source_offset_bias": bias,
            "editable": editable,
            "restoration_operations": [*MEMBER_OPERATIONS, "verify"]
            if editable
            else [],
        }

    def owner(self, member_id):
        if self.current_input_definitions is not None:
            self._require_input_definitions()
        if member_id not in self.members:
            raise ValueError("unknown disk-set member")
        links = {
            v["member"]: v
            for v in self.manifest["relationships"]
            if v["kind"] == "embedded"
        }
        bias = 0
        while member_id in links:
            bias += links[member_id]["offset"]
            member_id = links[member_id]["owner"]
        return member_id, bias

    def _read_media_binding(self, binding):
        # An explicit kernel-sealed capability is process ownership, never a
        # JSON/path shortcut. All canonical size/hash/codec checks still run.
        from amiga_reversing.disasm.sealed_media import SealedImage
        if isinstance(binding, SealedImage):
            return binding.read_bytes()
        input_path = Path(binding).resolve()
        if input_path.is_relative_to(self.root.resolve()):
            raise ValueError("private original media must remain outside the owned source directory")
        return input_path.read_bytes()

    def _authenticated_media(self, media_paths):
        """Read/hash exact originals; cached extraction never proves path currency.

        Kept separate so reuse can authenticate input without repeating codecs.
        Events and timestamps cannot detect every existing writable mmap store.
        """
        if self.current_input_definitions is not None:
            self._require_input_definitions()
        if not isinstance(media_paths, dict) or set(media_paths) != {
            m["id"] for m in self.manifest["media"]
        }:
            raise ValueError("supply exactly the declared private media bindings")
        for m in self.manifest["media"]:
            image = self._read_media_binding(media_paths[m["id"]])
            if len(image) != m["size"] or digest(image) != m["sha256"]:
                raise ValueError("private disk-set media identity differs")
            yield m, image

    def recover(self, media_paths, *, _defer_members=False):
        values, images, receipts = {}, {}, {}
        for m, image in self._authenticated_media(media_paths):
            recipe = self._recipe(m)
            receipt, outputs = CODECS[m["codec"]].extract(
                image, recipe, project_root=self.project_root
            )
            if set(outputs) != set(m["outputs"]):
                raise ValueError("codec output/member inventory differs")
            for filename, data in outputs.items():
                name = m["outputs"][filename]
                if not _defer_members:
                    member = self.members[name]
                    if len(data) != member["size"] or digest(data) != member["sha256"]:
                        raise ValueError("extracted member identity differs")
                if name in values and values[name] != data:
                    raise ValueError("replicated member content differs")
                values[name] = data
            images[m["id"]], receipts[m["id"]] = image, receipt
        if _defer_members:
            # Only the admitted primary plan has independently authenticated
            # keyed membership/relationship claims. Legacy recovery continues
            # checking its complete manifest, as before.
            if not hasattr(self,'authentication_identity'):
                raise ValueError('selected recovery requires an admitted input root')
            return RecoveredMembers(self,values),images,receipts
        for name, member in self.members.items():
            if name not in values:
                owner, offset = self.owner(name)
                values[name] = values[owner][offset : offset + member["size"]]
                if (
                    len(values[name]) != member["size"]
                    or digest(values[name]) != member["sha256"]
                ):
                    raise ValueError("derived member identity differs")
        for link in self.manifest["relationships"]:
            if link["kind"] != "embedded":
                continue
            if (
                values[link["member"]]
                != values[link["owner"]][link["offset"] : link["offset"] + link["size"]]
            ):
                raise ValueError("embedded member byte identity differs")
        return values, images, receipts

    def analysis_values(self, member_id, body):
        """Resolve real input bytes; member hashes never certify disk placement."""
        if self.current_input_definitions is not None:
            self._require_input_definitions()
        mode = body.get("input_mode", "media")
        if mode == "media":
            if body.get("member_paths"):
                raise ValueError("member_paths require input_mode member")
            return self.recover(body.get("media_paths", {}))[0]
        if mode != "member" or body.get("media_paths"):
            raise ValueError("select exactly one input_mode: media or member")
        owner, _ = self.owner(member_id)
        paths = body.get("member_paths")
        if not isinstance(paths, dict) or set(paths) != {owner}:
            raise ValueError("supply exactly the selected analysis owner's member bytes")
        value = paths[owner]
        if not isinstance(value, (str, Path)) or not value:
            raise ValueError("member input requires a readable byte-bearing file")
        path = Path(value).resolve()
        if path.is_relative_to(self.root.resolve()):
            raise ValueError("private member input cannot be inside the owned source directory")
        record = self.members[owner]
        if not path.is_file():
            raise ValueError("member input file is unavailable")
        try:
            with path.open("rb") as stream:
                data = stream.read(record["size"] + 1)
        except OSError as exc:
            raise ValueError("member input file is unavailable") from exc
        if len(data) != record["size"] or digest(data) != record["sha256"]:
            raise ValueError("member input length or SHA-256 differs from manifest")
        values = {owner: data}
        for name, member in self.members.items():
            linked_owner, offset = self.owner(name)
            if name != owner and linked_owner == owner:
                child = data[offset:offset + member["size"]]
                if len(child) != member["size"] or digest(child) != member["sha256"]:
                    raise ValueError("embedded member identity differs")
                values[name] = child
        return values

    def _analysis_input(self, member_id, values):
        if self.current_input_definitions is not None:
            raise ValueError('current input plan requires current owner definitions; legacy analysis is not a fallback')
        source = self._member_source(member_id, values)
        owner, _ = self.owner(member_id)
        metadata = file_at(self.root, self.members[owner]["analysis"]["metadata"]["path"])
        return source, metadata

    def _member_source(self, member_id, values):
        """Authenticate a recovered canonical member; no policy or history read."""
        from amiga_reversing.disasm.binary_source import (
            BinarySourceKind,
            RawAddressModel,
            RawBinarySource,
        )

        owner, _ = self.owner(member_id)
        data=values[owner]
        member=values.definitions[owner] if isinstance(values,RecoveredMembers) and values.plan is self else self.members[owner]
        if len(data) != member['size'] or digest(data) != member['sha256']:
            raise ValueError('recovered canonical member identity differs')
        cache = self.project_root / ".amiga_reversing/disk-set-artifacts"
        if any(p.is_symlink() for p in (cache, *cache.parents)):
            raise ValueError("private member cache cannot traverse symlinks")
        cache.mkdir(parents=True, exist_ok=True)
        path = cache / (member["sha256"] + ".bin")
        if path.is_symlink():
            raise ValueError("private member cache cannot be a symlink")
        if path.exists() and path.read_bytes() != values[owner]:
            raise ValueError("private member cache identity differs")
        if not path.exists():
            with tempfile.NamedTemporaryFile(dir=cache, delete=False) as stream:
                temporary = Path(stream.name)
                stream.write(values[owner])
            try:
                if path.exists() and path.read_bytes() != values[owner]:
                    raise ValueError("private member cache identity differs")
                os.replace(temporary, path)
            finally:
                temporary.unlink(missing_ok=True)

        @dataclass(frozen=True, slots=True)
        class MemberSource(RawBinarySource):
            platform: str = "amiga"

            @property
            def backend_name(self):
                return self.platform + "-raw"

        c = member["context"]
        return MemberSource(
            kind=BinarySourceKind.RAW_BINARY,
            path=path,
            address_model=RawAddressModel(c["address_model"]),
            load_address=c["load_address"],
            entrypoint=c["entrypoint"],
            code_start_offset=c["code_start_offset"],
            display_path=self.manifest["id"] + ":" + owner,
            analysis_cache_path=cache / (self.revision + "-" + owner),
            platform=self.manifest["platform"],
        )

    def query(self, member_id, body, media_paths):
        """Read-only native analysis, scoped before local C coordinates are used."""
        if self.current_input_definitions is not None:
            raise ValueError('current input plan requires current owner definitions; legacy analysis is not a fallback')
        from amiga_reversing.disasm.c_backend import (
            build_listing_artifact_profile_from_binary_source,
        )
        from amiga_reversing.disasm.restoration import _pagination

        owner, bias = self.owner(member_id)
        if (
            self.members[member_id]["kind"] == "data"
            or self.members[owner]["analysis"] is None
        ):
            raise ValueError("data-only member has no instruction analysis owner")
        kind = body.get("kind")
        if kind not in {
            "instructions",
            "symbols",
            "fields",
            "references",
            "edges",
            "summary",
        }:
            raise ValueError("unsupported disk-set member query")
        if owner != member_id and kind != "instructions":
            raise ValueError(
                "shared views currently query instructions; use canonical analysis owner for other facts"
            )
        filters = {
            k: body[k]
            for k in (
                "kind",
                "query",
                "section_index",
                "source_offset",
                "end_offset",
                "symbol",
                "struct_name",
                "field_offset",
                "direction",
            )
            if k in body
        }
        offset, limit = _pagination(
            body, self.revision, {**filters, "member_id": member_id}
        )
        if kind == "instructions":
            lo, hi = (
                filters.get("source_offset", 0),
                filters.get("end_offset", self.members[member_id]["size"]),
            )
            if (
                type(lo) is not int
                or type(hi) is not int
                or not 0 <= lo < hi <= self.members[member_id]["size"]
            ):
                raise ValueError("instruction query outside member view")
            filters.update(source_offset=lo + bias, end_offset=hi + bias)
        from .disk_set_state import _input_values

        values = _input_values(self, member_id, {**body, "media_paths": media_paths})
        source, metadata = self._analysis_input(member_id, values)
        _, _, artifact = build_listing_artifact_profile_from_binary_source(
            source, metadata_path=metadata, project_root=self.project_root
        )
        try:
            if kind == "summary":
                analysis = artifact.analysis_payload()[0]
                items = [
                    {
                        "section_index": s["section_index"],
                        "accepted_code_bytes": sum(
                            r["end_offset"] - r["start_offset"]
                            for r in s["accepted_code_runs"]
                        ),
                        "accepted_code_runs": s["accepted_code_run_count"],
                        "cfg_blocks": s["block_count"],
                        "typed_accesses": s["recovered_platform_typed_access_count"],
                        "unresolved_typed_accesses": s[
                            "recovered_platform_unresolved_typed_access_count"
                        ],
                        "orphan_signals": s["orphan_code_signal_count"],
                    }
                    for s in analysis["sections"]
                ]
                from amiga_reversing.disasm.restoration import _page

                page = _page(items, offset, limit)
            else:
                page = artifact.query_payload(**filters, offset=offset, limit=limit)
        finally:
            artifact.close()
        # A shared view returns its owner's stable coordinates, never a second
        # independently editable set of facts at the same runtime address.
        return page, {
            "target_id": self.manifest["id"],
            "member_id": member_id,
            "analysis_member_id": owner,
            "artifact_sha256": self.members[owner]["sha256"],
            "source_offset_bias": bias,
            "coordinate_scope": "analysis_owner",
        }

    def recover_member_package(self, member_id, media_paths):
        """Replay a recovered member and export without a previous rendered package."""
        if self.current_input_definitions is not None:
            raise ValueError('current input plan has no retained generated source package')
        from .c_backend import listing_artifact_source_projection_with_c_backend_profile
        from .disk_set_state import _verify_snapshot_values
        from .facts_v2_source_refusal import facts_v2_source_refused
        from .source_package import build_source_package, collect_package_includes

        owner, _ = self.owner(member_id)
        member = self.members[owner]
        if member["analysis"] is None:
            raise ValueError("member has no replayable analysis")
        values, _, _ = self.recover(media_paths)
        _verify_snapshot_values(self, values, {owner})
        source, metadata = self._analysis_input(owner, values)
        text, profile, native = listing_artifact_source_projection_with_c_backend_profile(
            source, metadata_path=metadata, project_root=self.project_root,
            use_persisted_policy=True)
        if facts_v2_source_refused(profile):
            raise ValueError("native disk-set member source projection refused")
        includes = self.project_root / "ext" / "amiga_includes" / "ndk_2.0" / "include"
        if self.manifest["platform"] == "atari-st":
            includes = self.project_root / "ext" / "atarist_includes" / "devpac_3_10" / "include"
        payload = {
            "filename": member["source"], "source_text": text, "target": owner,
            "assembler_profile": "vasm", "metadata_hash": member["analysis"]["metadata"]["sha256"],
            "target_identity_sha256": member["sha256"],
        }
        return build_source_package(
            payload, native["assets"] if native else [],
            self.package["manifest"]["policy"]["minimum_asset_size"],
            includes=collect_package_includes(text, includes))

    def regenerate(self, media_paths):
        """Compare native member projections with the one owned source bundle."""
        if self.current_input_definitions is not None:
            raise ValueError('current input plan requires current owner definitions for source regeneration')
        values, _, _ = self.recover(media_paths)
        return self._regenerate_values(values, set(self.members))

    def _regenerate_values(self, values, selected):
        from amiga_reversing.disasm.c_backend import (
            listing_artifact_source_projection_with_c_backend_profile,
        )
        from amiga_reversing.disasm.source_package import collect_package_includes

        expected = validate_source_package(self.package)
        results = {}
        for member, m in self.members.items():
            if member not in selected or m["source"] is None:
                continue
            if m["analysis"] is None:
                results[member] = {
                    "status": "data_source_build_only",
                    "native_projection_supported": False,
                }
                continue
            source, metadata = self._analysis_input(member, values)
            text, profile, native = (
                listing_artifact_source_projection_with_c_backend_profile(
                    source,
                    metadata_path=metadata,
                    project_root=self.project_root,
                    use_persisted_policy=True,
                )
            )
            from amiga_reversing.disasm.facts_v2_source_refusal import (
                facts_v2_source_refused,
            )

            if facts_v2_source_refused(profile):
                raise ValueError("native disk-set member source projection refused")
            files = {m["source"]: text.encode()}
            for record in [
                *(native["assets"] if native else []),
                *collect_package_includes(text, self.root),
            ]:
                path, data = record["path"], bytes.fromhex(record["data_hex"])
                if path in files and files[path] != data:
                    raise ValueError("member native source-file collision")
                files[path] = data
            owned = {
                r["path"]: expected[r["path"]]
                for r in self.package["manifest"]["files"]
                if member in r["members"]
            }
            if files != owned:
                changed = sorted(
                    p
                    for p in files.keys() | owned.keys()
                    if files.get(p) != owned.get(p)
                )
                raise ValueError(
                    "member source regeneration differs: "
                    + member
                    + ": "
                    + ", ".join(changed)
                )
            from .disk_member_artifacts import native_profile_for_source
            results[member] = {
                "files": len(files), "whole_source_package_exact": True,
                "native_profile": native_profile_for_source(
                    profile, source, metadata, self.project_root
                ),
            }
        return results

    def _private_build_output(self, output, *, create=True):
        output = Path(output).absolute()
        allowed = [
            Path("/tmp"),
            self.project_root / "bin/rebuilt",
            self.project_root / ".amiga_reversing",
        ]
        for parent in (output, *output.parents):
            if parent.is_symlink():
                raise ValueError("disk-set output cannot traverse symlinks")
        output = output.resolve()
        if output.is_relative_to(self.root.resolve()):
            raise ValueError(
                "private build output cannot be inside the owned source directory"
            )
        if not any(
            output.is_relative_to(p.resolve()) and output != p.resolve()
            for p in allowed
        ):
            raise ValueError("disk-set output must be fresh private storage")
        if create:
            output.mkdir(mode=0o700, parents=True, exist_ok=False)
        elif output.exists():
            raise ValueError('private output must be a fresh directory')
        return output

    @contextlib.contextmanager
    def assembly_inputs(self, vasm, *, require_capture=True):
        from .sealed_native import captured_executable
        capture=(captured_executable(vasm) if require_capture else
                 captured_executable(vasm,require_immutable=False))
        with capture as executable:
            inputs=_AssemblyInputs(self, executable)
            yield inputs
            inputs.check_plan()

    def _assemble_members(self, output, values, selected, *, vasm, owner_package=None, assembly=None):
        from amiga_reversing.disasm.c_backend import (
            assemble_platform_source_path_with_c_backend,
        )

        built, builds = {}, {}
        with contextlib.ExitStack() as stack:
            if assembly is None:
                assembly=stack.enter_context(self.assembly_inputs(vasm,require_capture=owner_package is not None))
            if assembly.plan is not self:
                raise ValueError('assembly input index belongs to another plan')
            if assembly.indexed:
                for name in selected:assembly.select(name)
            if set(selected)-assembly.members.keys():raise ValueError('unknown selected assembly member')
            owners=sorted(name for name in selected if assembly.members[name]['source'] is not None)
            tmp=stack.enter_context(tempfile.TemporaryDirectory(prefix="disk-set-source-only-"))
            stage = Path(tmp)
            # A current owner may be proved without rendering unrelated owners.
            # This is the same assembler/oracle/byte comparison as a full build;
            # the caller must not promote it to a placement or media proof.
            if owner_package is not None and len(selected) != 1:
                raise ValueError('one exact assembly owner required for a component package')
            package=owner_package if owner_package is not None else self.package
            materialize_source_package(package, stage)
            for name in owners:
                member=assembly.members[name]
                assembly.work['assembly_member_visits']+=1
                source = stage / (owner_package['manifest']['source'] if owner_package is not None else member["source"])
                native, _ = assemble_platform_source_path_with_c_backend(
                    assembly.platform + "-raw",
                    source,
                    include_dir=stage,
                    target_cpu="68000",
                    project_root=self.project_root,
                )
                assembly.work['native_assembly_calls']+=1
                oracle = output / (name + "-vasm.bin")
                p = subprocess.run(
                    [
                        assembly.executable,
                        *ASSEMBLY_ARGUMENTS,
                        "-o",
                        str(oracle),
                        str(source),
                    ],
                    cwd=stage,
                    capture_output=True,
                    text=True,
                    timeout=120,
                    pass_fds=assembly.pass_fds,
                )
                assembly.work['vasm_assembly_calls']+=1
                if p.returncode or not oracle.is_file():
                    raise ValueError(
                        "independent member assembly failed: " + p.stdout + p.stderr
                    )
                other = oracle.read_bytes()
                if native != other or native != values[name]:
                    raise ValueError("member assembly differs from oracle or original")
                built[name] = native
                assembly.work['assembled_bytes']+=len(native)
                (output / (name + "-native.bin")).write_bytes(native)
                builds[name] = {
                    "kind": "independent_assembly",
                    "bytes": len(native),
                    "sha256": digest(native),
                    "native_exact": True,
                    "vasm_exact": True,
                    "source": member["source"],
                    'assembly_tools':assembly.tools,
                    'assembly_inputs':{'source_package_sha256':package['sha256'],
                        'source':str(source.relative_to(stage)),
                        **({'manifest':package['manifest']} if owner_package is not None else {})},
                }
            # The private stage is part of the exact captured package, including
            # includes and INCBINs; it must not change during either assembler.
            for record in package['manifest']['files']:
                raw=(stage/record['path']).read_bytes()
                assembly.work['staged_bytes_rechecked']+=len(raw)
                if len(raw)!=record['size'] or digest(raw)!=record['sha256']:
                    raise ValueError('assembly package inputs changed during verification')
        for owner in owners:
            for name,offset,size in assembly.aliases[owner]:
                assembly.work['assembly_alias_visits']+=1
                built[name] = built[owner][offset : offset + size]
                if built[name] != values[name]:
                    raise ValueError("assembled embedded member differs")
                builds[name] = {
                    "kind": "assembled_owner_slice",
                    "owner": owner,
                    "offset": offset,
                    "bytes": size,
                    "sha256": digest(built[name]),
                    "separate_analysis_owner": False,
                }
        return built, builds

    def build_member(self, member_id, output, body, *, vasm):
        """Source-only proof for one owner, deliberately without media claims."""
        if self.current_input_definitions is not None:
            raise ValueError('current input plan requires a pinned current source snapshot for build')
        if body.get("input_mode") != "member":
            raise ValueError("member source verification requires input_mode member")
        owner, _ = self.owner(member_id)
        values = self.analysis_values(member_id, body)
        output = self._private_build_output(output)
        _, builds = self._assemble_members(output, values, {owner}, vasm=vasm)
        if self.analysis_values(member_id, body) != values:
            raise ValueError("member input changed during build")
        if DiskSet.load(self.root, project_root=self.project_root).revision != self.revision:
            raise ValueError("disk-set state changed during member build")
        receipt = {
            "kind": "disk_set_member_source_build",
            "target": self.manifest["id"], "revision": self.revision,
            "analysis_member_id": owner, "members": builds,
            "verification_scope": "member", "input_mode": "member",
            "media_verification": "not_performed", "media_exact": None,
            "all_placement_coverage": None, "runtime": "not tested",
        }
        (output / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
        return receipt

    def build(self, output, media_paths, *, vasm):
        if self.current_input_definitions is not None:
            raise ValueError('current input plan requires a pinned current source snapshot for build')
        values, images, _ = self.recover(media_paths)
        output = self._private_build_output(output)
        built, builds = self._assemble_members(output, values, set(self.members), vasm=vasm)
        return self._finish_build(output,media_paths,images,built,builds,
            validate_subject=lambda: self._validate_live_build(), revision=self.revision)

    def _validate_live_build(self):
        if DiskSet.load(self.root,project_root=self.project_root).revision != self.revision:
            raise ValueError('disk-set state changed during build')

    def build_snapshot(self, output, media_paths, package, *, frozen_revision, validate_subject, vasm):
        """Exact gate for freshly rendered, pinned current definitions.

        No legacy regeneration or persisted source package is read. The caller
        supplies a revision validator; native/vasm assembly, codec re-decode and
        all placement checks are shared with the established disk gate below.
        """
        if self.current_input_definitions is None:
            raise ValueError('current source snapshot requires portable disk inputs')
        self._require_input_definitions()
        validate_source_package(package)
        if (package['manifest']['target'] != self.manifest['id'] or
                package['manifest']['target_identity_sha256'] != subject_identity(self.manifest)):
            raise ValueError('snapshot package belongs to another disk subject')
        validate_subject()
        values,images,_=self.recover(media_paths)
        output=self._private_build_output(output)
        # A scoped source package view, not another mutable owner or project.
        snapshot=DiskSet(self.root,self.project_root,self.manifest,package)
        built,builds=snapshot._assemble_members(output,values,set(self.members),vasm=vasm)
        return self._finish_build(output,media_paths,images,built,builds,
            validate_subject=validate_subject,revision=frozen_revision)

    def _finish_build(self, output, media_paths, images, built, builds, *, validate_subject, revision):
        media_receipts, direct_placements, embedded_placements = {}, [], []
        for m in self.manifest["media"]:
            recipe = self._recipe(m)
            codec = CODECS[m["codec"]]
            image, receipt = codec.rebuild(
                images[m["id"]],
                recipe,
                {f: built[n] for f, n in m["outputs"].items()},
                project_root=self.project_root,
            )
            completed = receipt.get("write_coverage")
            verify_write_coverage(codec.required_coverage(recipe), completed)
            _, decoded = codec.extract(image, recipe, project_root=self.project_root)
            if decoded != {f: built[n] for f, n in m["outputs"].items()}:
                raise ValueError("independent disk-set member re-decode differs")
            for placement in completed:
                member = m["outputs"][placement["file"]]
                assembly_owner, parent_bias = self.owner(member)
                direct_placements.append(
                    {
                        "media": m["id"],
                        "member": member,
                        "assembly_owner": assembly_owner,
                        "source_offset_bias": parent_bias,
                        **placement,
                    }
                )
                for child in self.members:
                    child_owner, child_bias = self.owner(child)
                    child_size = self.members[child]["size"]
                    if (
                        child == member
                        or child_owner != assembly_owner
                        or self.members[child]["source"] is not None
                        or not parent_bias
                        <= child_bias
                        < child_bias + child_size
                        <= parent_bias + placement["size"]
                    ):
                        continue
                    spans = []
                    for span in placement["spans"]:
                        start = parent_bias + span["source_offset"]
                        lo, hi = (
                            max(start, child_bias),
                            min(start + span["length"], child_bias + child_size),
                        )
                        if lo < hi:
                            spans.append(
                                {
                                    "source_offset": lo - child_bias,
                                    **codec.clip_coverage(span, lo - start, hi - lo),
                                }
                            )
                    if sum(s["length"] for s in spans) != child_size:
                        raise ValueError(
                            "embedded member placement write coverage is incomplete"
                        )
                    embedded_placements.append(
                        {
                            "media": m["id"],
                            "member": child,
                            "within_file": placement["file"],
                            "assembly_owner": assembly_owner,
                            "owner_source_offset": child_bias,
                            "size": child_size,
                            "sha256": digest(built[child]),
                            "spans": spans,
                        }
                    )
            if image != images[m["id"]]:
                raise ValueError("exact disk-set restoration changed media identity")
            if self._read_media_binding(media_paths[m["id"]]) != images[m["id"]]:
                raise ValueError("original media changed during build")
            (output / (m["id"] + codec.suffix)).write_bytes(image)
            media_receipts[m["id"]] = {
                "sha256": digest(image),
                "whole_file_exact": True,
                "codec_receipt": receipt,
            }
        validate_subject()
        receipt = {
            "kind": "disk_set_build",
            "target": self.manifest["id"],
            "revision": revision,
            "members": builds,
            "media": media_receipts,
            "coverage": {
                "complete": True,
                "direct_placements": direct_placements,
                "embedded_placements": embedded_placements,
                "independent_redecode": True,
            },
            "runtime": "not tested",
        }
        (output / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
        return receipt


def execute_owner(root, body, *, project_root, projection_service=None):
    from .disk_set_drafts import OPERATIONS
    from .disk_set_drafts import execute as execute_draft
    if body.get("operation") in OPERATIONS:
        return execute_draft(root, body, project_root=project_root,
                             projection_service=projection_service)
    import time

    from .disk_member_artifacts import member_artifact_scope
    from .target_history import target_lock

    with target_lock(root):
        # Canonical inspection contexts never contain this preview-only field.
        # Reject it before entering the mutation scope, whose failure cleanup
        # must still invalidate any potentially touched native owner.
        operation = body.get("operation")
        entries = [body] if operation == "interpret" else body.get("entries", ())
        if operation in {"interpret", "interpret_batch"} and isinstance(entries, (list, tuple)):
            for entry in entries:
                context = entry.get("context") if isinstance(entry, dict) else None
                if isinstance(context, dict) and "element_kind" in context:
                    raise ValueError(
                        "use the exact inspected context, not a command preview context"
                    )
        with member_artifact_scope(projection_service, root, body) as profile:
            started = time.perf_counter()
            result = _execute_owner(root, body, project_root=project_root)
            if profile["pre_edit_analysis"]:
                profile["operation_seconds"] = time.perf_counter() - started
                result["workflow_profile"] = {**result.get("workflow_profile", {}), **profile}
            return result


def _execute_owner(root, body, *, project_root):
    """Canonical restoration operations for a disk-set owner (not child targets)."""
    from amiga_reversing.disasm.disk_set_state import MEMBER_OPERATIONS
    from amiga_reversing.disasm.restoration import _envelope, _page, _pagination
    from amiga_reversing.disasm.target_history import target_lock

    from .disk_set_drafts import OPERATIONS as DRAFT_OPERATIONS

    with target_lock(root):
        owner = DiskSet.load(root, project_root=project_root)
        current = {"revision": owner.revision, "subject_revision": owner.revision}
        operation = body.get("operation")
        mode = body.get("input_mode", "media")
        if not isinstance(mode, str) or mode not in {"media", "member"}:
            raise ValueError("input_mode must be media or member")
        if ((mode == "member" and body.get("media_paths"))
                or (mode == "media" and body.get("member_paths"))):
            raise ValueError("select exactly one input_mode: media or member")
        if operation in {"build", "verify"} and mode != "media":
            raise ValueError("disk build/verify requires media input_mode and original media")
        if (
            operation
            in {
                "build",
                "verify",
                "verify_member",
                "interpret",
                "interpret_batch",
                "plan_local_scopes",
                "regenerate",
                "rollback",
                "review",
            }
            or body.get("expected_revision") is not None
        ) and body.get("expected_revision") != owner.revision:
            raise ValueError(
                "stale_revision: reload the disk-set owner before deciding"
            )
        members = [
            {**m, **owner.member_restoration(m["id"])}
            for m in owner.manifest["members"]
        ]
        if operation == "state":
            return {
                **current,
                "ready": True,
                "kind": "disk_set",
                "analysis_input_modes": ["media", "member"],
                "experimental_draft_operations": sorted(DRAFT_OPERATIONS),
                "draft_promotion_supported": False,
                "disk_verification_operation": "verify",
                "member_verification_operation": "verify_member",
                "members": members,
                "analysis_owner_count": len(
                    {
                        owner.owner(m["id"])[0]
                        for m in members
                        if owner.members[owner.owner(m["id"])[0]]["analysis"]
                        is not None
                    }
                ),
                "member_mutation_supported": any(
                    (m["analysis"] or {}).get("state") for m in owner.members.values()
                ),
                "unknowns": [
                    "Only declared editable members expose scoped Restore commands; other members remain sealed.",
                    "Exact source/media builds do not prove natural boot or playback.",
                ],
            }
        if operation == "verify_member":
            from amiga_reversing.disasm.disk_set_state import verify_member_source
            return verify_member_source(owner, body.get("member_id"), body)
        if operation in MEMBER_OPERATIONS:
            from amiga_reversing.disasm.disk_set_state import (
                edit_member,
                edit_member_batch,
                history_member,
                inspect_member,
                plan_member_local_scopes,
                regenerate_member,
                review_member,
                rollback_member,
            )

            member = body.get("member_id")
            if not isinstance(member, str):
                raise ValueError("disk-set analysis requires an explicit member_id")
            return {
                "interpret": edit_member,
                "interpret_batch": edit_member_batch,
                "regenerate": regenerate_member,
                "inspect": inspect_member,
                "plan_local_scopes": plan_member_local_scopes,
                "history": history_member,
                "rollback": rollback_member,
                "review": review_member,
            }[operation](owner, member, body)
        if operation == "query":
            if body.get("kind") == "members":
                filters = {"kind": "members"}
                offset, limit = _pagination(body, owner.revision, filters)
                return _envelope(_page(members, offset, limit), current, filters)
            member = body.get("member_id")
            if not isinstance(member, str):
                raise ValueError("disk-set analysis requires an explicit member_id")
            page, scope = owner.query(member, body, body.get("media_paths", {}))
            filters = {
                k: body[k]
                for k in (
                    "kind",
                    "query",
                    "section_index",
                    "source_offset",
                    "end_offset",
                    "symbol",
                    "struct_name",
                    "field_offset",
                    "direction",
                )
                if k in body
            }
            filters["member_id"] = member
            if DiskSet.load(root, project_root=project_root).revision != owner.revision:
                raise ValueError("disk-set state changed during analysis")
            return {**_envelope(page, current, filters), "scope": scope}
        if operation in {"build", "verify"}:
            output = body.get("output")
            if not isinstance(output, (str, Path)) or not output:
                raise ValueError(
                    "disk-set build and verification require a fresh private output directory"
                )
            media_paths = body.get("media_paths", {})
            analysis_member = None
            if body.get("member_id") is not None:
                if operation != "verify" or not isinstance(body["member_id"], str):
                    raise ValueError(
                        "member_id is supported only for scoped verification"
                    )
                analysis_member, _ = owner.owner(body["member_id"])
                if not (owner.members[analysis_member]["analysis"] or {}).get("state"):
                    raise ValueError(
                        "scoped verification requires editable member analysis"
                    )
                from amiga_reversing.disasm.disk_set_state import (
                    verify_journal_snapshots,
                )

                verify_journal_snapshots(owner, media_paths)
            regeneration = (
                owner.regenerate(media_paths) if operation == "verify" else None
            )
            result = owner.build(
                output,
                media_paths,
                vasm=Path(project_root) / "tools/vasmm68k_mot.exe",
            )
            if regeneration is not None:
                result["regeneration"] = regeneration
                if analysis_member is not None:
                    from amiga_reversing.disasm.disk_set_state import (
                        persist_member_verification,
                    )

                    result["verification"] = persist_member_verification(
                        owner,
                        analysis_member,
                        result,
                        regeneration,
                    )
                (Path(output) / "receipt.json").write_text(
                    json.dumps(result, indent=2) + "\n"
                )
            return result
        raise ValueError(
            "disk-set member operation is not supported by this sealed-import slice"
        )
