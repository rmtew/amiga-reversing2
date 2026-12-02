"""One immutable canonical analysis snapshot per public runtime CLI invocation.

All callers retain their existing close discipline. Within the scope they
borrow the same read-only artifact; the owner closes it on exit, including
exceptions. Payload/manifest validation remains independent at every boundary.
"""
import copy
import hashlib
from contextlib import contextmanager
from contextvars import ContextVar

_current = ContextVar('runtime_analysis_snapshot', default=None)
_member_bindings = ContextVar('runtime_analysis_members', default=None)


class _BorrowedArtifact:
    def __init__(self, artifact):
        self._artifact = artifact

    def __getattr__(self, name):
        return getattr(self._artifact, name)

    def close(self):
        pass  # The scope owns this artifact.


@contextmanager
def analysis_scope():
    cache = {}
    token = _current.set(cache)
    try:
        yield
    finally:
        _current.reset(token)
        for profile in cache.values():
            profile[2].close()


def build_project_listing_artifact_profile(target_id):
    from amiga_reversing.disasm.c_backend import (
        build_project_listing_artifact_profile as build,
    )
    cache = _current.get()
    binding = (_member_bindings.get() or {}).get(target_id)
    key = target_id if binding is None else (target_id, binding['member'], binding['revision'])
    if binding is not None:
        _check_member_revision(binding)
        def build(_):
            return _build_member_profile(binding)
    if cache is None:
        return build(target_id)
    if key not in cache:
        cache[key] = build(target_id)
    profile = cache[key]
    return profile[0], profile[1], _BorrowedArtifact(profile[2])


def _check_member_revision(binding):
    from amiga_reversing.disasm.disk_set import DiskSet
    owner = binding['owner']
    if DiskSet.load(owner.root, project_root=owner.project_root).revision != binding['revision']:
        raise ValueError('Disk-set runtime analysis revision changed')
    data = binding['source'].path.read_bytes()
    if len(data) != binding['size'] or hashlib.sha256(data).hexdigest() != binding['subject']['artifact_sha256']:
        raise ValueError('Disk-set runtime source bytes changed')


def _build_member_profile(binding):
    from amiga_reversing.disasm.c_backend import (
        build_listing_artifact_profile_from_binary_source,
    )
    _check_member_revision(binding)
    profile = build_listing_artifact_profile_from_binary_source(binding['source'],
        metadata_path=binding['metadata'], project_root=binding['owner'].project_root)
    try:
        _check_member_revision(binding)
        profile[2]._runtime_member_subject = copy.deepcopy(binding['subject'])
        profile[2]._runtime_member_revision = binding['revision']
        profile[2]._runtime_member_size = binding['size']
        return profile
    except BaseException:
        profile[2].close()
        raise


@contextmanager
def member_analysis_scope(owner, member_id, values):
    """Bind canonical owned bytes to analysis only; never certify live mappings.

    Member identity and revision participate in the cache key. Embedded aliases
    are intentionally not accepted as independent analysis owners. Callers still
    need their separately checked media/bootstrap policy before guest execution.
    """
    if _current.get() is None:
        raise ValueError('Member analysis requires an owning analysis scope')
    target = owner.manifest['id']
    bindings = _member_bindings.get() or {}
    if target in bindings:
        raise ValueError('Runtime member is already bound for this owner')
    if member_id not in owner.members or owner.owner(member_id) != (member_id, 0):
        raise ValueError('Runtime analysis requires an independent canonical member')
    member = owner.members[member_id]
    data = values.get(member_id)
    if (not member.get('analysis') or type(data) is not bytes
            or len(data) != member['size'] or hashlib.sha256(data).hexdigest() != member['sha256']):
        raise ValueError('Runtime analysis member bytes or analysis identity differ')
    source, metadata = owner._analysis_input(member_id, values)
    subject = {'target_id': target, 'analysis_member_id': member_id,
        'artifact_sha256': member['sha256'], 'context': copy.deepcopy(member['context'])}
    binding = {'owner': owner, 'member': member_id, 'revision': owner.revision,
        'source': source, 'metadata': metadata, 'subject': subject, 'size': member['size']}
    _check_member_revision(binding)
    token = _member_bindings.set({**bindings, target: binding})
    try:
        yield source, copy.deepcopy(subject)
    finally:
        _member_bindings.reset(token)
        _check_member_revision(binding)
