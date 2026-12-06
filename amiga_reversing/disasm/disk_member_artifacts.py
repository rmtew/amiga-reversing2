"""Request-scoped borrowing from the existing resident listing owner.

The disk-set target lock must cover this entire scope, including release.
No artifact or proof is persisted here; authentication still precedes borrowing.
"""

import json
import math
import time

from .behaviour_validation import LoadedSource

LOADED_SOURCE = LoadedSource(__file__)
from contextlib import contextmanager
from contextvars import ContextVar

_SCOPE = ContextVar("disk_member_artifact_scope", default=None)
_MUTATIONS = {"interpret", "interpret_batch", "rollback", "regenerate", "review"}


def native_profile_for_source(profile, source, metadata, project_root):
    """Retain existing native measurements, never paths or a verification verdict.

    C phase timers are CPU-clock seconds and may overlap/nest. This describes
    the artifact construction, not work repeated by a later cache hit.
    """
    from .c_backend import native_backend_identity
    from .disk_codecs import digest

    def numbers(value):
        if not isinstance(value, dict):
            return {}
        return {
            key: item
            for key, item in value.items()
            if isinstance(key, str)
            and (type(item) is int or (type(item) is float and math.isfinite(item)))
        }

    facts = numbers(profile.get("facts_v2"))
    return {
        "available": bool(facts),
        "clock": "native_cpu_clock_seconds_nested",
        "coverage": "existing_counters_not_complete_partition",
        "facts_v2": facts,
        "timing": numbers(profile.get("timing")),
        "inputs": {
            "source_sha256": digest(source.read_bytes()),
            "metadata_sha256": digest(metadata.read_bytes()),
            "backend_sha256": native_backend_identity(project_root)["sha256"],
        },
    }


def record_candidate_native_profile(member, profile, source, metadata, project_root):
    scope = _SCOPE.get()
    if scope is not None:
        scope[1].setdefault("candidate_native_profiles", {})[member] = (
            native_profile_for_source(profile, source, metadata, project_root)
        )


def member_project_prefix(root):
    return "disk-member:" + json.dumps(str(root.resolve())) + ":"


def member_project_id(root, member):
    return member_project_prefix(root) + json.dumps(member)


def release_member_preimage(root):
    """Drop the inspected owner before constructing a changed candidate."""
    scope = _SCOPE.get()
    if scope is not None and scope[0] is not None:
        scope[0].clear_projects_with_prefix(member_project_prefix(root))
        scope[1]["preimage_released_before_candidate"] = True


def existing_authored_comment_edit(owner, member, prepared):
    """Only an ordinary overwrite with the same canonical authorship identity.

    This is a retention eligibility check, not projection admission. The staged
    effective document and compiled policy must still pass the native projector.
    """
    from dataclasses import asdict

    from .disk_set import checked_file
    from .effective_metadata import _manual_comment_to_entry_comment

    if len(prepared) != 1 or prepared[0][0] != "create_manual_comment":
        return False
    comment = prepared[0][1].get("comment", {})
    if "replaces_imported_comment" in comment:
        return False
    entry = _manual_comment_to_entry_comment(comment)
    if entry is None:
        return False
    expected = asdict(entry)
    metadata = json.loads(checked_file(owner.root, owner.members[member]["analysis"]["metadata"]))
    matches = [item for item in metadata.get("entry_comments", ())
               if item.get("citation") == expected["citation"]]
    return len(matches) == 1 and matches[0].get("comment") != expected["comment"] and {
        k: v for k, v in matches[0].items() if k != "comment"
    } == {k: v for k, v in expected.items() if k != "comment"}


class _BorrowedArtifact:
    def __init__(self, artifact):
        self._artifact = artifact
        self._released = False

    def __getattr__(self, name):
        if self._released:
            raise RuntimeError("member artifact borrow already released")
        return getattr(self._artifact, name)

    def close(self):
        # Only ListingProjectionService closes the resident native owner.
        self._released = True


@contextmanager
def member_artifact_scope(service, root, body):
    profile = {"pre_edit_analysis": []}
    pending = {"artifact": None, "promoted": False, "body": body}
    token = _SCOPE.set((service, profile, pending))
    succeeded = False
    try:
        yield profile
        succeeded = True
    finally:
        artifact = pending['artifact']
        if artifact is not None:
            artifact.close()
        # Failed edits invalidate too: never preserve a potentially touched owner.
        member = body.get("member_id")
        if (
            service is not None
            and isinstance(member, str)
            and body.get("operation") in _MUTATIONS
            and not (succeeded and pending['promoted'])
        ):
            service.clear_projects_with_prefix(member_project_prefix(root))
        _SCOPE.reset(token)


def prepare_member_artifact(
    owner, member, source, metadata, build, *, authenticated_seconds,
    authentication_breakdown=None,
    effective_metadata_profile=None,
):
    scope = _SCOPE.get()
    if scope is None or scope[0] is None:
        return build()
    service, profile = scope[:2]
    identity_started = time.perf_counter()
    try:
        project_id, key = _member_artifact_key(owner, member, source, metadata)
    except BaseException:
        service.clear_project(member_project_id(owner.root, member))
        raise
    identity_seconds = time.perf_counter() - identity_started
    artifact = service.valid_artifact(project_id, key)
    reused = artifact is not None
    started = time.perf_counter()
    if artifact is None:
        artifact = build()
        service.set_artifact(project_id=project_id, cache_key=key, artifact=artifact)
    profile["pre_edit_analysis"].append(
        {
            "reused": reused,
            "authentication_seconds": authenticated_seconds,
            "authentication_breakdown": dict(authentication_breakdown or {}),
            "effective_metadata_profile": dict(effective_metadata_profile or {}),
            "identity_seconds": identity_seconds,
            "native_preparation_seconds": time.perf_counter() - started,
            "artifact_construction_profile": native_profile_for_source(
                artifact.summary_payload()[1], source, metadata, owner.project_root
            ),
        }
    )
    return _BorrowedArtifact(artifact)


def _member_artifact_key(owner, member, source, metadata):
    from .binary_source import read_binary_source_bytes
    from .c_backend import LOADED_SOURCE as BACKEND_SOURCE
    from .c_backend import native_backend_identity, _projection_environment_identity
    from .disk_codecs import digest
    from .reproduction import source_renderer_tool_stamps

    project_id = member_project_id(owner.root, member)
    raw = read_binary_source_bytes(source)
    record = owner.members[owner.owner(member)[0]]
    if len(raw) != record["size"] or digest(raw) != record["sha256"]:
        raise ValueError("member bytes changed before resident artifact borrowing")
    # Actual bytes and validated loaded backend identity, never a caller digest.
    key = digest(
        json.dumps(
            {
                "root": str(owner.root.resolve()),
                "project_root": str(owner.project_root.resolve()),
                "member": member,
                "analysis_owner": owner.owner(member)[0],
                "revision": owner.revision,
                "package": owner.package["sha256"],
                "source_context": owner.members[owner.owner(member)[0]]["context"],
                "source_path": str(source.path.resolve()),
                "platform": source.backend_name,
                "source_sha256": digest(raw),
                "metadata_sha256": digest(metadata.read_bytes()),
                "backend": native_backend_identity(owner.project_root),
                "implementation": LOADED_SOURCE.require_current(),
                "backend_source": BACKEND_SOURCE.require_current(),
                "renderer": source_renderer_tool_stamps(owner.project_root),
                "environment": _projection_environment_identity(),
            },
            sort_keys=True,
        ).encode()
    )
    return project_id, key


def candidate_artifact_sink(owner, member, source, metadata):
    """Keep only the newly analysed raw candidate, never a changed preimage."""
    scope = _SCOPE.get()
    if scope is None or scope[0] is None:
        return None
    pending = scope[2]
    body = pending['body']
    if (body.get('operation') not in {'interpret', 'interpret_batch'}
            or body.get('input_mode') != 'member' or body.get('member_id') != member):
        return None
    from .c_backend import LOADED_SOURCE as BACKEND_SOURCE
    from .reproduction import source_renderer_tool_stamps
    from .c_backend import _projection_environment_identity
    stamp = (LOADED_SOURCE.require_current(), BACKEND_SOURCE.require_current(),
             source_renderer_tool_stamps(owner.project_root), _projection_environment_identity())
    def capture(artifact):
        if not artifact.matches_prepared_inputs(source, metadata, owner.project_root):
            return False
        pending.update(artifact=artifact, member=member, stamp=stamp)
        return True
    return capture


def promote_candidate(owner, member, source):
    """Transfer ownership only after checked assembly and atomic publication."""
    scope = _SCOPE.get()
    if scope is None or scope[0] is None or scope[2]['artifact'] is None:
        return
    service, profile, pending = scope
    artifact = pending['artifact']
    from .c_backend import LOADED_SOURCE as BACKEND_SOURCE
    from .c_backend import _projection_environment_identity
    from .reproduction import source_renderer_tool_stamps
    metadata = owner.root / owner.members[member]['analysis']['metadata']['path']
    stamp = (LOADED_SOURCE.require_current(), BACKEND_SOURCE.require_current(),
             source_renderer_tool_stamps(owner.project_root), _projection_environment_identity())
    if (member != pending['member'] or stamp != pending['stamp']
            or not artifact.matches_prepared_inputs(source, metadata, owner.project_root)):
        profile['candidate_retention'] = {'promoted': False, 'reason': 'input_identity_changed'}
        return
    project_id, key = _member_artifact_key(owner, member, source, metadata)
    service.set_artifact(project_id=project_id, cache_key=key, artifact=artifact)
    pending.update(artifact=None, promoted=True)
    profile['candidate_retention'] = {'promoted': True, 'revision': owner.revision,
                                      'verification_scope': 'unchanged_preparation_only'}
