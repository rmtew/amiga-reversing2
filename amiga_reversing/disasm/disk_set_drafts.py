"""Opt-in immutable member drafts; never a second accepted target or emitter.

Catalog admission and normal journal replay happen under the stock owner lock.
Projection/verification read isolated snapshots off that lock. Promotion remains
unsupported until atomic receipt-bound finalization is separately qualified.
"""
from __future__ import annotations

import copy
import json
import os
import re
import shutil
import time
import uuid
from pathlib import Path

from .behaviour_validation import LoadedSource
from .disk_codecs import digest
from .disk_set import DiskSet, compose_source_package, file_at
from .target_history import target_lock

LOADED_SOURCE = LoadedSource(__file__)
DEPENDENCIES = tuple(LoadedSource(Path(__file__).with_name(name)) for name in (
    'disk_set.py', 'disk_set_state.py', 'manual_actions.py', 'effective_metadata.py',
    'manual_action_catalog.py', 'source_package.py', 'source_package_publish.py',
))
OPERATIONS = frozenset({'draft_create', 'draft_query', 'draft_project', 'draft_verify', 'draft_promote'})
FIELDS = frozenset({'entry_comments', 'seeded_code_labels', 'seeded_entities',
                    'custom_structs', 'data_block_layouts', 'register_annotations',
                    'absolute_code_labels', 'target_equates'})


def _write(path, value):
    temporary = path.with_suffix('.pending')
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')
    temporary.replace(path)


def _directory(root, project_root, draft_id):
    if not isinstance(draft_id, str) or not re.fullmatch('[0-9a-f]{32}', draft_id):
        raise ValueError('draft_id must be a server-created UUID')
    base = Path(project_root) / '.amiga_reversing/restore-drafts'
    directory = base / digest(str(Path(root).resolve()).encode()) / draft_id
    if any(p.is_symlink() for p in (directory, *directory.parents)):
        raise ValueError('draft storage cannot traverse symlinks')
    return directory


def _files(root):
    result = {}
    for p in sorted(root.rglob('*')):
        if p.is_symlink():
            raise ValueError('draft snapshot cannot contain symlinks')
        if p.is_file() and p.name != '.target-history.lock':
            result[p.relative_to(root).as_posix()] = digest(p.read_bytes())
    return result


def _clone(owner, root):
    from .source_package_publish import publish_source_package
    root.mkdir(parents=True)
    publish_source_package(owner.package, root)
    refs = [m['recipe'] for m in owner.manifest['media']]
    for member in owner.members.values():
        a = member['analysis']
        if a:
            refs += [a['metadata'], *a['state_files'],
                     *[r for r in a.get('state', {}).values() if r['sha256'] is not None]]
    for ref in refs:
        p = file_at(root, ref['path'])
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(file_at(owner.root, ref['path']).read_bytes())
    _write(root / 'manifest.json', owner.manifest)


def _pin(owner, member, body):
    from .disk_set_state import _input_values
    from .disk_member_artifacts import _member_artifact_key
    values = _input_values(owner, member, body)
    source, metadata = owner._analysis_input(member, values)
    return _source_pin(owner, member, source, metadata), source


def _source_pin(owner, member, source, metadata):
    from .disk_member_artifacts import _member_artifact_key
    from .c_backend import _projection_environment_identity, native_backend_identity
    from .reproduction import source_renderer_tool_stamps
    return {'artifact_key': _member_artifact_key(owner, member, source, metadata)[1],
            'implementation': LOADED_SOURCE.require_current(),
            'dependencies': {item.path.name: item.require_current() for item in DEPENDENCIES},
            # Diagnostic hashes only: never serialize environment values/secrets.
            'environment_sha256': _projection_environment_identity(),
            'renderer_stamps': source_renderer_tool_stamps(owner.project_root),
            'native_backend_sha256': native_backend_identity(owner.project_root)['sha256'],
            'source_sha256': digest(source.read_bytes()),
            'metadata_sha256': digest(metadata.read_bytes())}


def _load(root, body, project_root):
    directory = _directory(root, project_root, body.get('draft_id'))
    record = json.loads((directory / 'draft.json').read_text())
    revision = digest(json.dumps(record, sort_keys=True).encode())
    if (body.get('expected_draft_revision') != revision
            or record['owner_root'] != str(Path(root).resolve())
            or record['member_id'] != body.get('member_id')
            or body.get('expected_revision') != record['parent_revision']):
        raise ValueError('draft identity, owner/member or parent revision differs')
    for name in ('parent', 'staged'):
        if _files(directory / name) != record['files'][name]:
            raise ValueError('immutable draft snapshot changed')
    return directory, record, revision


def _current(root, body, project_root, record):
    owner = DiskSet.load(root, project_root=project_root)
    if owner.revision != record['parent_revision']:
        raise ValueError('stale draft parent revision')
    pin, source = _pin(owner, record['member_id'], body)
    if pin != record['pin']:
        changed = sorted(k for k in set(pin) | set(record['pin']) if pin.get(k) != record['pin'].get(k))
        raise ValueError('stale draft source/backend/implementation identity: '+', '.join(changed))
    return owner, source


def _envelope(record, revision, status):
    return {'draft_id': record['draft_id'], 'draft_revision': revision,
            'parent_revision': record['parent_revision'],
            'member_id': record['member_id'], 'status': status,
            'accepted': False, 'promotion_supported': False,
            'verification_scope': 'draft_not_current_owner',
            'stock_package_sha256': record['parent_package_sha256']}


def _create(root, body, project_root, service):
    from .disk_member_artifacts import member_artifact_scope
    from .disk_set_state import (_artifact, _prepare_member_interpretation,
                                 state_context, _member_records)
    from .manual_actions import append_manual_actions, manual_action_kind, load_manual_projection
    from .effective_metadata import effective_metadata_text
    from .source_label_identity import reuse_source_global_point_actions
    from .c_backend import validate_entry_comments_with_c_backend
    started = time.perf_counter()
    if body.get('input_mode') != 'member':
        raise ValueError('draft_create initially requires hash-authenticated member mode')
    entries = body.get('entries')
    if (not isinstance(entries, list) or not entries
            or any(not isinstance(e, dict) or set(e) & {
                'operation', 'member_id', 'expected_revision', 'media_paths',
                'member_paths', 'input_mode'} for e in entries)):
        raise ValueError('draft needs nonempty entries using outer member/input bindings')
    if any('element_kind' in (e.get('context') or {}) for e in entries):
        raise ValueError('use exact inspected context, not a command preview context')
    with target_lock(root), member_artifact_scope(service, root, body) as profile:
        owner = DiskSet.load(root, project_root=project_root)
        if body.get('expected_revision') != owner.revision:
            raise ValueError('stale_revision: draft needs the inspected parent')
        member = body.get('member_id')
        if member not in owner.members or owner.owner(member) != (member, 0):
            raise ValueError('draft requires the canonical analysis owner, not an embedded view')
        state_context(owner, member)
        source, artifact = _artifact(owner, member, {}, input_body=body)
        try:
            pin = _source_pin(owner, member, source, file_at(
                owner.root, owner.members[member]['analysis']['metadata']['path']))
            prepared = [action for entry in entries for action in
                        _prepare_member_interpretation(owner, member, entry,
                                                       artifact=artifact, source=source)]
        finally:
            artifact.close()  # Borrow release only; the resident owner survives.
        draft_id = uuid.uuid4().hex
        directory = _directory(root, project_root, draft_id)
        directory.mkdir(parents=True)
        try:
            _clone(owner, directory / 'parent' / owner.manifest['id'])
            _clone(owner, directory / 'staged' / owner.manifest['id'])
            staged = DiskSet.load(directory / 'staged' / owner.manifest['id'], project_root=project_root)
            with state_context(staged, member):
                before = effective_metadata_text(staged.root, binary_source=source)
                metadata_path = owner.members[member]['analysis']['metadata']['path']
                if json.loads(before) != json.loads(file_at(owner.root, metadata_path).read_text()):
                    raise ValueError('parent journal/metadata projection differs')
                projection = load_manual_projection(staged.root, binary_source=source)
                normalized = reuse_source_global_point_actions(prepared, projection.labels)
                actions = append_manual_actions(staged.root, actions=[
                    (manual_action_kind(kind), payload) for kind, payload in normalized],
                    binary_source=source)
                projection = load_manual_projection(staged.root, binary_source=source)
                if projection.review_state == 'blocked':
                    raise ValueError('draft journal replay blocked')
                metadata = effective_metadata_text(staged.root, binary_source=source)
                validate_entry_comments_with_c_backend(tuple(
                    x['comment'] for x in json.loads(metadata).get('entry_comments', ())),
                    project_root=project_root)
                file_at(staged.root, metadata_path).write_text(metadata)
                # Journal IDs/provenance are staged, never appended to stock.
                staged_actions = [r for r in _member_records(staged.root)
                                  if r['action_id'] in {a['action_id'] for a in actions}]
            current = DiskSet.load(root, project_root=project_root)
            if current.revision != owner.revision or _pin(current, member, body)[0] != pin:
                raise ValueError('draft parent/input changed during authoring')
            record = {'schema': 'disk-member-draft/v1', 'draft_id': draft_id,
                      'owner_root': str(Path(root).resolve()), 'owner_id': owner.manifest['id'], 'member_id': member,
                      'parent_revision': owner.revision, 'parent_package_sha256': owner.package['sha256'],
                      'pin': pin, 'metadata_path': metadata_path,
                      'actions': staged_actions,
                      'files': {n: _files(directory / n) for n in ('parent', 'staged')}}
            _write(directory / 'draft.json', record)
            _write(directory / 'status.json', {'status': 'authored_unverified', 'attempts': []})
        except BaseException:
            shutil.rmtree(directory)
            raise
        revision = digest(json.dumps(record, sort_keys=True).encode())
        return {**_envelope(record, revision, 'authored_unverified'),
                'native_admission': 'not_performed_on_draft', 'actions': actions,
                'workflow_profile': {**profile, 'draft_create_seconds': time.perf_counter()-started}}


def execute(root, body, *, project_root, projection_service=None):
    operation = body.get('operation')
    if operation == 'draft_create':
        return _create(root, body, project_root, projection_service)
    if operation == 'draft_query':
        directory, record, revision = _load(root, body, project_root)
        state = json.loads((directory / 'status.json').read_text())
        return _query(root, body, project_root, directory, record, revision, state)
    # Per-draft serialization does not take the stock owner lock across work.
    directory = _directory(root, project_root, body.get('draft_id'))
    if not directory.is_dir():
        raise ValueError('unknown draft')
    with target_lock(directory):
        directory, record, revision = _load(root, body, project_root)
        state = json.loads((directory / 'status.json').read_text())
        if operation == 'draft_promote':
            raise ValueError('draft promotion unsupported: independent receipt-bound atomic finalization is not implemented')
        if operation not in {'draft_project', 'draft_verify'}:
            raise ValueError('unsupported draft operation')
        return _work(root, body, project_root, directory, record, revision, state)


def _work(root, body, project_root, directory, record, revision, state):
    started = time.perf_counter()
    operation = body['operation']
    attempt = {'operation': operation, 'status': 'running', 'worker_pid': os.getpid()}
    state['attempts'].append(attempt)
    state['status'] = 'working'
    _write(directory / 'status.json', state)
    try:
        with target_lock(root):
            owner, source = _current(root, body, project_root, record)
        if operation == 'draft_project':
            from .disk_set_state import _member_packages
            from .source_package_publish import publish_source_package
            out = directory / 'projection' / record['owner_id']
            if out.exists():
                raise ValueError('draft projection already attempted; retain result and create a new draft')
            out.parent.mkdir()
            shutil.copytree(directory / 'parent' / record['owner_id'], out)
            candidate = DiskSet.load(out, project_root=project_root)
            if candidate.revision != record['parent_revision']:
                raise ValueError('immutable draft parent copy differs')
            a = candidate.members[record['member_id']]['analysis']
            for ref in [a['metadata'], *a['state'].values()]:
                p = file_at(directory / 'staged' / record['owner_id'], ref['path'])
                if p.exists():
                    data = p.read_bytes()
                    if digest(data) != record['files']['staged'][record['owner_id']+'/'+ref['path']]:
                        raise ValueError('immutable staged state changed during projection')
                    file_at(out, ref['path']).write_bytes(data)
                    ref['sha256'] = digest(data)
            package = compose_source_package(candidate.manifest,
                _member_packages(candidate, record['member_id'], source))
            publish_source_package(package, out)
            candidate.manifest['package_sha256'] = package['sha256']
            _write(out / 'manifest.json', candidate.manifest)
            candidate = DiskSet.load(out, project_root=project_root)
            result = {'candidate_revision': candidate.revision,
                      'source_package_sha256': package['sha256'],
                      'source_files': {r['path']: r['sha256'] for r in package['manifest']['files']}}
            _write(directory / 'projection.json', result)
            state['status'] = 'projected_unverified'
        else:
            from .disk_set import execute_owner
            if state.get('verified'):
                raise ValueError('draft already verified; do not repeat unchanged verification')
            projection = json.loads((directory / 'projection.json').read_text())
            candidate = DiskSet.load(directory / 'projection' / record['owner_id'], project_root=project_root)
            if (candidate.revision != projection['candidate_revision']
                    or candidate.package['sha256'] != projection['source_package_sha256']
                    or body.get('expected_candidate_revision') != candidate.revision
                    or body.get('expected_source_package_sha256') != candidate.package['sha256']):
                raise ValueError('projected draft identity changed')
            # Existing full-media verifier, separate native regeneration and gate.
            result = execute_owner(candidate.root, {
                'operation': 'verify', 'member_id': record['member_id'],
                'expected_revision': candidate.revision, 'input_mode': 'media',
                'media_paths': body.get('media_paths', {}),
                'output': str(directory / 'verification')}, project_root=project_root)
            state['status'] = 'verified_private_candidate'
            state['verified'] = {'candidate_revision': candidate.revision,
                                 'verification_id': result['verification']['receipt_id']}
        _load(root, body, project_root)  # Frozen authoring files must still be identical.
        with target_lock(root):
            _current(root, body, project_root, record)
        attempt.update(status='pass', wall_seconds=time.perf_counter()-started)
        return {**_envelope(record, revision, state['status']), 'result': result,
                'wall_seconds': attempt['wall_seconds']}
    except Exception as exc:
        state['status'] = 'failed'
        state.pop('verified', None)
        attempt.update(status='failed', error_type=type(exc).__name__, reason=str(exc),
                       wall_seconds=time.perf_counter()-started)
        raise
    finally:
        _write(directory / 'status.json', state)


def _query(root, body, project_root, directory, record, revision, state):
    try:
        with target_lock(root):
            _current(root, body, project_root, record)
        current, reason = True, None
    except (ValueError, OSError) as exc:
        current, reason = False, str(exc)
    field = body.get('metadata_field', 'entry_comments')
    offset, limit = body.get('offset', 0), body.get('limit', 50)
    if field not in FIELDS or type(offset) is not int or offset < 0 or type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError('bounded draft query needs a supported metadata field')
    data = file_at(directory / 'staged' / record['owner_id'], record['metadata_path']).read_bytes()
    if digest(data) != record['files']['staged'][record['owner_id']+'/'+record['metadata_path']]:
        raise ValueError('immutable staged metadata changed during query')
    metadata = json.loads(data)
    rows = metadata.get(field, [])
    return {**_envelope(record, revision, state['status']), 'pin_current': current,
            'stale_reason': reason, 'native_admission': 'not_performed_on_draft',
            'metadata_field': field, 'items': rows[offset:offset+limit],
            'total': len(rows), 'actions': record['actions'], 'attempts': state['attempts']}
