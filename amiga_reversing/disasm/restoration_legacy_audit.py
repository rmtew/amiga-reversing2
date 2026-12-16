"""One-time legacy audit capture; never authority for current edits or review.

The optional cold component is a frozen compatibility artifact. Current edits
do not append to it, and a history read never opens or replays a journal.
"""
import json

from .behaviour_validation import LoadedSource

LOADED_SOURCE = LoadedSource(__file__)
GROUP = 'legacy_audit'


def migrate(document, directory, projection):
    from .manual_actions import manual_action_log_path, manual_action_interpretation
    from .decision_journal import read_decision_journal, project_decision_journal
    from amiga_reversing.tools.definition_checkpoint import seal

    LOADED_SOURCE.require_current()
    if projection.review_state == 'blocked':
        # A fresh input may legitimately have no applicable old projection.
        # Preserve normal source admission, but never rebind its old audit to
        # the new bytes or authorize any history fallback after admission.
        return document
    path = manual_action_log_path(directory)
    records = [json.loads(line) for line in path.read_text().splitlines() if line.strip()][1:] if path.exists() else []
    journal = read_decision_journal(directory)
    if not journal['valid']:
        raise ValueError('invalid legacy audit migration input')
    decisions = {}
    projected = project_decision_journal(journal['records'])
    for bucket in ('accepted_facts', 'deferred_facts', 'rejected_facts'):
        for row in projected[bucket]:
            if row.get('fact_type') != 'restoration_interpretation': continue
            action = row.get('selected_identity', {}).get('subject_id')
            if action in decisions: raise ValueError('ambiguous legacy audit decision')
            decisions[action] = row
    items = []
    for row in reversed(records):
        decision = decisions.get(row['action_id'])
        status = ('unassessed' if 'interpretation' not in row else 'hypothesis')
        if decision:
            status = {'accept_fact':'accepted', 'defer_fact':'deferred', 'reject_fact':'rejected'}[decision['action']]
        items.append({'audit_action_id': row['action_id'], 'kind': row['kind'],
            'sequence': row['sequence'], 'active_at_migration': row['action_id'] in projection.active_action_ids,
            'interpretation': manual_action_interpretation(row), 'decision_at_migration': decision,
            'status_at_migration': status, 'reviewable': False, 'verification_current': False})
    archive = {'schema':'restore-legacy-audit-v1', 'member':document['member'],
        'input':document['input'], 'context':document['context'],
        'migration_source_revision':document['source_revision'],
        'backend_sha256':document['backend_sha256'], 'items':items}
    return seal({**document, GROUP:archive})


def history(current, body, *, subject_revision=None, routing=()):
    from .restoration import _envelope, _page, _pagination
    from amiga_reversing.tools.definition_checkpoint import sha, canonical

    LOADED_SOURCE.require_current()
    if body.get('mode') != 'legacy_audit':
        raise ValueError('current history requires explicit mode legacy_audit; Git owns current edit history')
    if set(body)-{'operation','expected_revision','mode','limit','cursor'}-set(routing):
        raise ValueError('unsupported legacy audit filter')
    if GROUP not in current.manifest['groups']:
        raise ValueError('legacy audit unavailable: this admission did not capture it; no journal fallback')
    archive = current.value(GROUP)
    header = current.manifest['header']
    if (archive['schema'] != 'restore-legacy-audit-v1' or
        any(archive[k] != header[k] for k in ('member','input','context','backend_sha256')) or
        archive['migration_source_revision'] != header['source_revision']):
        raise ValueError('legacy audit owner/input binding differs')
    revision = subject_revision or current.revision
    if body.get('expected_revision') != revision: raise ValueError('stale_revision: pin current history request')
    binding = {'archive_sha256':sha(canonical(archive)), 'member':archive['member'],
               'input_sha256':archive['input']['sha256'],
               'migration_source_revision':archive['migration_source_revision']}
    filters = {'operation':'history','mode':'legacy_audit', **binding,
               **{k:body[k] for k in routing if k in body and k == 'member_id'}}
    offset, limit = _pagination(body, revision, filters)
    return {**_envelope(_page(archive['items'],offset,limit,
                scope='Frozen legacy audit at migration; not current accepted facts'),
                {'revision':revision,'subject_revision':revision},filters),
            'audit_only':True,'audit_binding':binding,
            'unknowns':['Frozen pre-admission audit only; active/decision fields describe migration time. '
                        'No current review, rollback or verification authority. Git owns subsequent edit history.']}
