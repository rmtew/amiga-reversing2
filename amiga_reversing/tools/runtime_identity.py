"""Native-owned code windows for byte identity beside mutable data.

The existing sixteen-byte identity threshold and affine source mapping remain
unchanged. A short basic block can borrow preceding contiguous accepted code;
it cannot borrow data or an unrecognized gap merely to fill the identity sample.
"""


def canonical_code_identity_view(artifact, row, view):
    start, end, base = (view.get(k) for k in ('source_start', 'source_end', 'base_addr'))
    offset = row['start_offset']
    if (row['kind'] != 'instruction' or row['section_index'] != view.get('section_index', 0)
            or any(type(v) is not int for v in (start, end, base, offset))
            or not 0 <= start <= offset < end):
        raise ValueError('Canonical code identity requires a containing source view')
    items = []
    # payload_at_pc expands ambiguous samples up to 256 bytes. Preserve that
    # budget within native-owned code instead of capping repeated prefixes at
    # a 32-byte lookahead. Pagination remains bounded independently of content.
    for _ in range(8):
        page = artifact.query_payload('instructions', section_index=row['section_index'],
            source_offset=max(start, offset-256), end_offset=min(end, offset+256),
            offset=len(items), limit=64)
        batch = page['items']
        if (not batch or len(batch) > 64 or (items and
                batch[0]['source_offset'] < items[-1]['source_offset']+items[-1]['size'])):
            raise ValueError('Canonical code identity query did not progress')
        items.extend(batch)
        if not page.get('has_more'):
            break
    else:
        raise ValueError('Canonical code identity query exceeds its bounded budget')
    if not items:
        raise ValueError('Canonical code identity query is incomplete')
    for index, item in enumerate(items):
        lo, size = item['source_offset'], item['size']
        if (item['provenance'] != 'accepted_instruction' or type(lo) is not int
                or type(size) is not int or size <= 0 or not start <= lo < lo+size <= end
                or (index and items[index-1]['source_offset']+items[index-1]['size'] > lo)):
            raise ValueError('Canonical code identity contains invalid instruction ownership')
    selected = [i for i, item in enumerate(items) if item['source_offset'] == offset]
    if len(selected) != 1:
        raise ValueError('Canonical code identity has no unique anchor instruction')
    left = right = selected[0]
    while left and items[left-1]['source_offset']+items[left-1]['size'] == items[left]['source_offset']:
        left -= 1
    while right+1 < len(items) and items[right]['source_offset']+items[right]['size'] == items[right+1]['source_offset']:
        right += 1
    lo, hi = items[left]['source_offset'], items[right]['source_offset']+items[right]['size']
    if hi-lo < 16:
        raise ValueError('Canonical code run is shorter than the sixteen-byte identity requirement')
    return {'section_index': row['section_index'], 'source_start': lo, 'source_end': hi,
        'base_addr': base+lo-start, 'mapping_source': 'canonical_accepted_code_window'}


def phase_identity_view(phase):
    identity = phase.get('identity_view')
    if identity is None:
        return phase.get('runtime_view')
    view = phase.get('runtime_view')
    if not isinstance(view, dict) or not isinstance(identity, dict):
        raise ValueError('Code identity needs its canonical source view')
    values = [v.get(k) for v in (view, identity) for k in ('source_start', 'source_end', 'base_addr')]
    offset, address = phase.get('source_offset'), phase.get('breakpoint_address')
    if any(type(v) is not int for v in (*values, offset, address)):
        raise ValueError('Code identity source coordinates must be integers')
    start, end, base, lo, hi, code_base = values
    if (not start <= lo <= offset < hi <= end or hi-lo < 16
            or code_base-lo != base-start or address != base+offset-start
            or identity.get('section_index', 0) != view.get('section_index', 0)):
        raise ValueError('Code identity conflicts with the canonical mapping or extent')
    return identity


def canonical_access_writer_identity(artifact, row, view, stable_key):
    """Bind an observational writer hint to this member's accepted code only."""
    identity = canonical_code_identity_view(artifact, row, view)
    address = view['base_addr'] + row['start_offset'] - view['source_start']
    if (row.get('runtime_address', address) != address
            or row.get('runtime_breakpoint_address', address) != address):
        raise ValueError('Access writer conflicts with the canonical runtime mapping')
    return {'stable_key': stable_key, 'source_offset': row['start_offset'],
            'breakpoint_address': address, 'runtime_view': dict(view),
            'identity_view': identity}


def terminal_identity_view(scenario, result, pc, default_view):
    """Select a plain terminal anchor's native window for a fresh PC read.

    Do not reuse a cached byte verdict, a partial scenario, or an anchor left
    behind by an access watch/profile. The caller must still read current RAM
    and verify its source offset/base and the original member/input bindings.
    """
    phases, observed = scenario.get('phases', []), result.get('phases', [])
    if not phases or len(phases) != len(observed):
        return default_view
    last, stop = phases[-1], observed[-1]
    try:
        stopped_pc = int(stop['pc'], 0) if isinstance(stop.get('pc'), str) else stop.get('pc')
    except ValueError:
        return default_view
    if (type(pc) is not int or last.get('breakpoint_address') != pc or stopped_pc != pc
            or stop.get('status') != 'hit' or stop.get('name') != last.get('name')
            or not isinstance(last.get('stable_key'), str)
            or stop.get('stable_key') != last['stable_key']
            or any(k in last for k in ('memory_access_watch', 'chip_bus_trace'))
            or last.get('identity_view', {}).get('mapping_source') != 'canonical_accepted_code_window'):
        return default_view
    identity = phase_identity_view(last)
    if (not default_view['source_start'] <= identity['source_start'] < identity['source_end'] <= default_view['source_end']
            or identity['base_addr']-identity['source_start'] != default_view['base_addr']-default_view['source_start']
            or identity.get('section_index', 0) != default_view.get('section_index', 0)):
        raise ValueError('Terminal code identity conflicts with the authenticated member view')
    return identity


def verified_member_runtime_row(artifact, target_id, pc, payload, observation):
    """Map an observed PC only after exact original-media member handoff.

    This is a session-local observation. It neither persists a runtime view nor
    admits code, and cannot use a child payload or a claimed load address alone.
    """
    subject = getattr(artifact, '_runtime_member_subject', None)
    size = getattr(artifact, '_runtime_member_size', None)
    if not isinstance(subject, dict) or subject.get('target_id') != target_id or type(size) is not int:
        return None
    context = subject.get('context', {})
    if not isinstance(context, dict):
        return None
    base = context.get('load_address')
    handoff = observation.get('original_media_handoff', {})
    if (not isinstance(handoff, dict) or context.get('address_model') != 'runtime_absolute' or type(base) is not int
            or handoff.get('kind') != 'normal_input' or handoff.get('member_subject') != subject
            or payload.get('status') != 'pc_matched'
            or payload.get('payload_sha256') != subject.get('artifact_sha256')):
        return None
    try:
        offset = int(payload['payload_offset'], 0)
        runtime_base = int(payload['runtime_base'], 0)
    except (KeyError, TypeError, ValueError):
        return None
    if runtime_base != base or not 0 <= offset < size or pc != base+offset:
        return None
    loaded = handoff.get('loaded_payloads', [])
    if not isinstance(loaded, list):
        return None
    matching = [p for p in loaded
        if isinstance(p, dict) and p.get('member') == subject['analysis_member_id'] and p.get('byte_exact') is True
        and p.get('size') == size and p.get('sha256') == subject['artifact_sha256']
        and p.get('runtime_base') == base and p.get('source_offset') == 0]
    if len(matching) != 1:
        return None
    row = artifact.row_for_source_identity(section_index=0, offset=offset, kind='instruction')
    if (row is None or row.get('kind') != 'instruction' or row.get('section_index') != 0
            or row.get('start_offset') != offset or row.get('runtime_address', pc) != pc):
        return None
    return {**row, 'runtime_address': pc, 'runtime_observation_view': {
        'section_index': 0, 'source_start': 0, 'source_end': size, 'base_addr': base,
        'analysis_member_id': subject['analysis_member_id'],
        'subject_revision': artifact._runtime_member_revision,
        'mapping_source': 'verified_original_media_member_handoff'}}


def verified_loaded_member_runtime_row(artifact, root_artifact, target_id, pc, payload, observation, plan):
    """Resolve only a fresh code match linked to the latest whole-load epoch."""
    root = getattr(root_artifact, '_runtime_member_subject', None)
    subject = getattr(artifact, '_runtime_member_subject', None)
    handoff = observation.get('original_media_handoff', {})
    if (not isinstance(root, dict) or not isinstance(subject, dict)
            or root.get('target_id') != target_id or subject.get('target_id') != target_id
            or plan.get('target_id') != target_id
            or root.get('analysis_member_id') != plan['source_member']
            or subject.get('analysis_member_id') != plan['analysis_owner']
            or subject.get('artifact_sha256') != plan['owner_sha256']
            or getattr(root_artifact, '_runtime_member_revision', None) != plan['revision']
            or getattr(artifact, '_runtime_member_revision', None) != plan['revision']
            or handoff.get('kind') != 'normal_input' or handoff.get('member_subject') != root
            or payload.get('status') != 'pc_matched'
            or payload.get('payload_sha256') != plan['owner_sha256']):
        return None
    loaded = handoff.get('loaded_payloads', [])
    if not isinstance(loaded, list) or len([p for p in loaded if isinstance(p, dict)
            and p.get('member') == root['analysis_member_id'] and p.get('byte_exact') is True
            and p.get('sha256') == root['artifact_sha256']
            and p.get('size') == getattr(root_artifact, '_runtime_member_size', None)
            and p.get('runtime_base') == root['context']['load_address']
            and p.get('source_offset') == 0]) != 1:
        return None
    phases = observation.get('scenario', {}).get('phases', [])
    if not isinstance(phases, list) or not phases:
        return None
    receipts = [p['loaded_member_observation'] for p in phases
                if isinstance(p, dict) and isinstance(p.get('loaded_member_observation'), dict)]
    if len(receipts) < 2:
        return None
    begin, verified = receipts[-2:]
    if (begin.get('status') != 'load_started' or verified.get('status') != 'member_bytes_matched'
            or type(verified.get('epoch')) is not int or verified['epoch'] < 1
            or begin.get('epoch') != verified['epoch']
            or any(r.get('kind') != 'loaded_member_observation'
                   or r.get('scope') != 'sampled_runtime_member'
                   or any(r.get(k) != v for k, v in plan.items() if k != 'kind')
                   for r in (begin, verified))):
        return None
    last = phases[-1]
    if (last.get('status') != 'hit' or last.get('runtime_member') != {
            'member_id': plan['member_id'], 'analysis_owner': plan['analysis_owner'],
            'epoch': verified['epoch'], 'revision': plan['revision']}):
        return None
    try:
        offset = int(payload['payload_offset'], 0)
        base = int(payload['runtime_base'], 0)
        stopped_pc = int(last['pc'], 0)
    except (KeyError, TypeError, ValueError):
        return None
    if (not plan['source_start'] <= offset < plan['source_end']
            or base != plan['runtime_base']-plan['source_start'] or pc != base+offset or stopped_pc != pc):
        return None
    row = artifact.row_for_source_identity(section_index=0, offset=offset, kind='instruction')
    if (row is None or row.get('kind') != 'instruction' or row.get('section_index') != 0
            or row.get('start_offset') != offset or row.get('runtime_address', pc) != pc):
        return None
    return {**row, 'runtime_address': pc, 'runtime_observation_view': {
        'section_index': 0, 'source_start': plan['source_start'], 'source_end': plan['source_end'],
        'base_addr': plan['runtime_base'], 'runtime_member_id': plan['member_id'],
        'analysis_member_id': plan['analysis_owner'], 'subject_revision': plan['revision'],
        'load_epoch': verified['epoch'], 'mapping_source': 'verified_loaded_member_observation'}}
