"""Typed observations under an authenticated root handoff, without an observed load.

This is distinct from a loaded-member epoch and never admits code or disk proof.
The caller still qualifies its exact original-media recipe and input contract.
"""
from __future__ import annotations

import copy

from .runtime_record_observation import (
    MAX_RECORD_BYTES,
    MemberRecordCatalog,
    _digest,
    _integer,
    assemble_record_reads,
    project_record,
)


def absolute_capture_bytes(reads, address, size, *, declaration=None):
    if (not isinstance(reads, list) or len(reads) > 16 or any(not isinstance(r, dict) for r in reads)
            or type(address) is not int or type(size) is not int
            or not 0 < size <= MAX_RECORD_BYTES or not 0 <= address < address+size <= 0x1000000):
        raise ValueError('Absolute record view exceeds the existing capture bounds')
    lower, upper = (address, address+size) if declaration is None else declaration
    if (type(lower) is not int or type(upper) is not int
            or not 0 <= lower <= address < address+size <= upper <= 0x1000000):
        raise ValueError('Requested capture span exceeds its declared window')
    data, covered = bytearray(size), set()
    for read in reads:
        if read.get('base_register') is not None:
            continue
        start = _integer(read.get('address'))
        if type(start) is not int or not isinstance(read.get('bytes'), str):
            raise ValueError('Absolute record view requires actual byte-bearing reads')
        raw = bytes.fromhex(read['bytes'])
        end = start+len(raw)
        if not 1 <= len(raw) <= 64:
            raise ValueError('Absolute capture fragments must retain the 1..64-byte limit')
        if end <= address or start >= address+size:
            continue
        lo, hi = max(start, address), min(end, address+size)
        span = set(range(lo-address, hi-address))
        if not lower <= start < end <= upper or covered.intersection(span):
            raise ValueError('Absolute record fragments overlap or exceed the requested span')
        covered.update(span)
        data[lo-address:hi-address] = raw[lo-start:hi-start]
    if len(covered) != size:
        raise ValueError('Absolute record view lacks complete capture coverage')
    return bytes(data)


class RootMemberRecordCatalog(MemberRecordCatalog):
    """A root-owner handoff and fresh code sample qualify each retained phase."""
    def __init__(self, owner, member_id, member_path, *, revision, runner):
        super().__init__(owner, member_id, member_path, revision=revision)
        self.runner = copy.deepcopy(runner)
        subject = self.runner.get('member_subject', {})
        member = owner.members[member_id]
        context = member['context']
        if (self.analysis_owner != member_id or context.get('address_model') != 'runtime_absolute'
                or self.runner.get('revision') != revision or self.runner.get('status') not in {'ok', 'failed', 'incomplete'}
                or self.runner.get('backend') != 'copperline'
                or not str(self.runner.get('kind', '')).endswith('_original_media_scenario')
                or self.runner.get('preflight', {}).get('input_contract_satisfied') is not True
                or self.runner.get('guest_memory_writes') != 0 or self.runner.get('guest_register_writes') != 0
                or subject.get('target_id') != owner.manifest['id']
                or subject.get('analysis_member_id') != member_id
                or subject.get('artifact_sha256') != member['sha256']
                or subject.get('context') != context
                or self.runner.get('mount_provenance', {}).get('contract_role') != 'pinned_original_input'
                or self.runner.get('mount_provenance', {}).get('write_protected') is not True):
            raise ValueError('Root records require their exact uninjected original-media owner context')
        self.base = context['load_address']
        loaded = [r for r in self.runner.get('loaded_payloads', []) if r.get('member') == member_id]
        if (len(loaded) != 1 or any(loaded[0].get(k) != v for k, v in {
                'runtime_base': self.base, 'source_offset': 0, 'byte_exact': True,
                'size': member['size'], 'sha256': member['sha256']}.items())):
            raise ValueError('Root records need one authenticated complete owner handoff')
        self.phases = self.runner.get('observation', {}).get('scenario', {}).get('phases', [])
        if not self.phases or len({p['name'] for p in self.phases}) != len(self.phases):
            raise ValueError('Root record phase names must be nonempty and unique')
        self._check()

    def _qualify(self, phase):
        self._check()
        matches = [i for i, p in enumerate(self.phases) if p.get('name') == phase.get('name')]
        if len(matches) != 1 or self.phases[matches[0]] != phase:
            raise ValueError('Root record phase is not the actual retained session observation')
        if any('loaded_member_observation' in p for p in self.phases[:matches[0]+1]):
            raise ValueError('Root record interpretation stops at the first member load observation')
        payload = phase.get('payload', {})
        offset = _integer(payload.get('payload_offset'))
        pc = _integer(phase.get('pc'))
        if (phase.get('status') != 'hit' or phase.get('runtime_member') is not None
                or payload.get('status') != 'pc_matched'
                or payload.get('payload_sha256') != self.owner.members[self.member]['sha256']
                or _integer(payload.get('runtime_base')) != self.base
                or type(offset) is not int or not 0 <= offset < self.owner.members[self.member]['size']
                or pc != self.base+offset
                or phase.get('stable_key') != f's0:{offset:08X}:instruction'
                or type(payload.get('sample_size')) is not int or payload['sample_size'] < 16
                or payload.get('matching_offsets') != [hex(offset)]):
            raise ValueError('Root record phase lacks its fresh canonical owner code match')
        return {'member_id': self.member, 'analysis_owner': self.analysis_owner, 'revision': self.revision,
            'root_handoff_sha256': self.owner.members[self.member]['sha256'],
            'root_mapping_scope': 'full_owner_handoff_without_observed_member_load',
            'session_status': self.runner['status'], 'load_epoch': None}

    def capture(self, phase, type_name, register, selected_fields, *, offset=0):
        evidence = self._qualify(phase)
        shapes = [s for s in self.metadata.custom_structs if s.name == type_name]
        if len(shapes) != 1 or register not in {f'a{i}' for i in range(8)} or type(offset) is not int:
            raise ValueError('Root record needs one declared type and checked address-register view')
        base = _integer(phase.get('capture', {}).get('registers', {}).get(register))
        data = assemble_record_reads(phase['capture'].get('memory_reads', []), register, base, offset, shapes[0].size)
        result = project_record(shapes[0], data, selected_fields)
        self._check()
        return {**result, **evidence, 'address': base+offset}

    def capture_array(self, phase, type_name, address, count, selected_fields):
        evidence = self._qualify(phase)
        placement = self.locate(address, type_name)
        if (placement is None or type(count) is not int or count < 1
                or placement['record_index']+count > placement['record_count']):
            raise ValueError('Root array needs a positive count within one existing declared binding')
        shapes = [s for s in self.metadata.custom_structs if s.name == type_name]
        if len(shapes) != 1:
            raise ValueError('Root array needs one declared record type')
        # Captured chunks may cross an active-prefix boundary only within the
        # actual canonical declaration. Never infer or fill unobserved bytes.
        start = address-placement['record_index']*placement['stride']
        end = start+placement['record_count']*placement['stride']
        size = count*placement['stride']
        data = absolute_capture_bytes(phase['capture'].get('memory_reads', []), address, size,
                                     declaration=(start, end))
        rows, padding = [], []
        for i in range(count):
            start = i*placement['stride']
            rows.append(project_record(shapes[0], data[start:start+shapes[0].size], selected_fields))
            if placement['stride'] != shapes[0].size:
                padding.append({'row': i, 'size': placement['stride']-shapes[0].size,
                                'sha256': _digest(data[start+shapes[0].size:start+placement['stride']])})
        self._check()
        return {**evidence, 'scope': 'bounded_root_array_interpretation', 'placement': placement,
            'address': address, 'count': count, 'rows': rows, 'padding': padding,
            'declared_records_from_start': placement['record_count']-placement['record_index'],
            'active_span_sha256': _digest(data),
            'global_count_or_allocation_bound_proved': False,
            'code_or_disk_admission': False}
