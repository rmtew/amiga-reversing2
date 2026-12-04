"""Fixed one-field counterfactuals, never reachability or media admission.

The clean checkpoint service does not call this module. A separate explicit
experiment selector must authenticate and restore an unedited root first.
"""
from __future__ import annotations

import hashlib
import json

EXPERIMENT = 'foft-credit-3000'
BALANCES = {EXPERIMENT: 3000, 'foft-credit-4040': 4040}
ADDRESS = 0x4E75C
SOURCE_OFFSET = ADDRESS-0x800


def source_field(owner, values, revision):
    """Require the effective source's existing named LONG, not an address guess."""
    if owner.revision != revision or owner.owner('main') != ('main', 0):
        raise ValueError('Balance experiment requires the current independent main owner')
    _, path = owner._analysis_input('main', values)
    data = path.read_bytes()
    rows = json.loads(data)['seeded_entities']
    matches = [r for r in rows if r.get('name') == 'gCreditBalance']
    if (len(matches) != 1 or any(matches[0].get(k) != v for k, v in {
            'hunk': 0, 'addr': SOURCE_OFFSET, 'end': SOURCE_OFFSET+4,
            'type': 'data', 'unit': 'long'}.items())
            or owner.members['main']['context']['load_address'] != 0x800):
        raise ValueError('Balance experiment source field or runtime mapping differs')
    return {'member_id': 'main', 'member_revision': revision,
        'artifact_sha256': owner.members['main']['sha256'], 'section_index': 0,
        'source_offset': SOURCE_OFFSET, 'name': 'gCreditBalance', 'width_bytes': 4,
        'endianness': 'big', 'metadata_sha256': hashlib.sha256(data).hexdigest()}


def apply(client, field, *, receipt, selector=EXPERIMENT):
    """One expected-value edit at the immutable docked base; never execute code."""
    if not isinstance(selector, str) or selector not in BALANCES:
        raise ValueError('Balance experiment requires a registered fixed selector')
    value = BALANCES[selector]
    if client.registers()['pc'] != 0xAA0:
        raise ValueError('Balance experiment requires the saved frame-loop anchor')
    old = client.read_memory(ADDRESS, 4)
    if old != (150).to_bytes(4, 'big'):
        raise ValueError('Balance experiment requires actual original 150-credit LONG')
    if not client.read_memory(0x4E37C, 1)[0] & 0x10:
        raise ValueError('Balance experiment requires observed docked mode')
    # Record the attempted write before calling the transport: an exception
    # cannot leave a partial experiment classified as an unedited execution.
    receipt.update(kind='edited_state_experiment', status='write_attempted',
        experiment=selector, natural_reachability_admissible=False,
        original_media_admission=False, source_field=field, address=ADDRESS,
        old_value=150, new_value=value, width_bytes=4, endianness='big')
    client.request('mem.write', {'addr': ADDRESS, 'data': value.to_bytes(4, 'big').hex(), 'encoding': 'hex'})
    actual = client.read_memory(ADDRESS, 4)
    receipt['readback_value'] = int.from_bytes(actual, 'big')
    if actual != value.to_bytes(4, 'big'):
        raise ValueError('Balance experiment readback differs')
    client.request('reverse_anchor')
    receipt.update(status='applied', reverse_anchor='after_single_balance_edit',
                   replay_across_edit=False)
