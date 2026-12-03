"""Project bounded captured records through their canonical member's types.

This interprets observations; it does not assert receiver ownership, dereference
pointers, admit code or produce a disk verification receipt. Actual source owner
bytes and revision are rechecked, rather than accepting a schema/digest claim.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict

from amiga_reversing.disasm.disk_set import DiskSet
from amiga_reversing.disasm.record_arrays import _WIDTHS as RECORD_SCALAR_WIDTHS
from amiga_reversing.disasm.target_metadata import TargetMetadata

# The public scenario API permits sixteen reads of at most 64 bytes each.
# This projection ceiling composes that existing budget; it admits no new reads.
MAX_RECORD_BYTES = 16*64


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _integer(value):
    return int(value, 0) if isinstance(value, str) else value


def project_record(shape, data, selected_fields):
    """Flat BYTE/WORD/LONG records; gaps are retained as hashes, not guessed."""
    if (shape.base_struct is not None or type(shape.base_offset) is not int or shape.base_offset != 0
            or type(shape.size) is not int or not 0 < shape.size <= MAX_RECORD_BYTES
            or type(data) is not bytes or len(data) != shape.size):
        raise ValueError('Record projection requires exact bounded bytes and a flat type')
    covered = set()
    fields = {}
    for field in shape.fields:
        if (not field.name or field.name in fields or field.struct is not None
                or not isinstance(field.type, str)
                or field.type.upper() not in RECORD_SCALAR_WIDTHS
                or type(field.size) is not int or field.size != RECORD_SCALAR_WIDTHS.get(field.type.upper())
                or type(field.offset) is not int or not 0 <= field.offset < field.offset+field.size <= shape.size
                or covered.intersection(range(field.offset, field.offset+field.size))):
            raise ValueError('Record fields overlap, exceed extent or have unsupported widths')
        covered.update(range(field.offset, field.offset+field.size))
        fields[field.name] = field
    if (not isinstance(selected_fields, (list, tuple)) or not selected_fields
            or any(not isinstance(name, str) for name in selected_fields)
            or len(set(selected_fields)) != len(selected_fields)
            or any(name not in fields for name in selected_fields)):
        raise ValueError('Select distinct declared record fields only')
    values = {}
    for name in selected_fields:
        f = fields[name]
        values[name] = {'value': int.from_bytes(data[f.offset:f.offset+f.size], 'big'),
            'offset': f.offset, 'size': f.size, 'value_kind': f.value_kind,
            **({'pointer_struct': f.pointer_struct, 'pointer_address_domain': f.pointer_address_domain}
               if f.value_kind == 'struct_pointer' else {})}
    gaps = []
    index = 0
    while index < shape.size:
        if index in covered:
            index += 1
            continue
        end = index+1
        while end < shape.size and end not in covered:
            end += 1
        gaps.append({'offset': index, 'size': end-index, 'sha256': _digest(data[index:end])})
        index = end
    return {'type_name': shape.name, 'size': shape.size,
        'schema_sha256': _digest(json.dumps(asdict(shape), sort_keys=True, separators=(',', ':')).encode()),
        'record_sha256': _digest(data), 'fields': values, 'unknown_spans': gaps,
        'scope': 'observed_record_interpretation', 'receiver_ownership_proved': False,
        'code_or_disk_admission': False}


class MemberRecordCatalog:
    def __init__(self, owner, member_id, member_path, *, revision):
        self.owner, self.member, self.revision = owner, member_id, revision
        self.analysis_owner, _ = owner.owner(member_id)
        self.body = {'input_mode': 'member', 'member_paths': {self.analysis_owner: str(member_path)}}
        values = self._check()
        _, metadata_path = owner._analysis_input(member_id, values)
        self.metadata = TargetMetadata.from_dict(json.loads(metadata_path.read_bytes()))
        self._check()

    def _check(self):
        current = DiskSet.load(self.owner.root, project_root=self.owner.project_root)
        if current.revision != self.revision:
            raise ValueError('Record projection owner revision changed')
        return current.analysis_values(self.member, self.body)

    def capture(self, phase, type_name, register, selected_fields, *, offset=0):
        self._check()
        expected = {'member_id': self.member, 'analysis_owner': self.analysis_owner,
                    'revision': self.revision}
        subject = phase.get('runtime_member', {})
        payload = phase.get('payload', {})
        if (phase.get('status') != 'hit' or payload.get('status') != 'pc_matched'
                or payload.get('payload_sha256') != self.owner.members[self.analysis_owner]['sha256']
                or any(subject.get(k) != v for k, v in expected.items())
                or type(subject.get('epoch')) is not int or subject['epoch'] < 1):
            raise ValueError('Record capture is not qualified for this member/revision')
        shapes = [s for s in self.metadata.custom_structs if s.name == type_name]
        if len(shapes) != 1:
            raise ValueError('Record type must be unique in the selected analysis owner')
        if register not in {f'a{i}' for i in range(8)} or type(offset) is not int:
            raise ValueError('Record capture requires an address register and integer offset')
        base = _integer(phase.get('capture', {}).get('registers', {}).get(register))
        if type(base) is not int or not 0 <= base+offset < base+offset+shapes[0].size <= 0x1000000:
            raise ValueError('Record capture address is unavailable or exceeds runtime bounds')
        data = assemble_record_reads(phase['capture'].get('memory_reads', []),
                                     register, base, offset, shapes[0].size)
        result = project_record(shapes[0], data, selected_fields)
        self._check()
        return {**result, **expected, 'load_epoch': subject['epoch'], 'address': base+offset}

    def locate(self, address, type_name):
        """Match declared record starts only, never pointer-looking contents."""
        self._check()
        shapes = [s for s in self.metadata.custom_structs if s.name == type_name]
        if len(shapes) != 1 or type(address) is not int or not 0 <= address <= 0xFFFFFF:
            raise ValueError('Record placement needs one declared type and an integer address')
        shape = shapes[0]
        member = self.owner.members[self.member]
        _, bias = self.owner.owner(self.member)
        base = member['context']['load_address']
        if (member['context']['address_model'] != 'runtime_absolute'
                or type(shape.size) is not int or not 0 < shape.size <= MAX_RECORD_BYTES
                or shape.base_struct is not None or shape.base_offset != 0):
            raise ValueError('Record placement requires a bounded flat absolute member view')
        source = address-base+bias
        found = []
        for layout in self.metadata.data_block_layouts:
            if layout.hunk != 0:
                continue
            for element in layout.elements:
                binding = element.type_binding
                if (not isinstance(binding, dict) or binding.get('binding_kind') != 'custom_struct'
                        or binding.get('bound_type_id') != type_name
                        or element.kind not in {'array', 'struct'}):
                    continue
                count = element.array_count if element.kind == 'array' else 1
                stride = element.array_stride if element.kind == 'array' else shape.size
                start = layout.source_start+element.offset
                if (type(count) is not int or type(stride) is not int or count < 1
                        or stride < shape.size or element.width != count*stride
                        or start+element.width > layout.source_end):
                    raise ValueError('Record binding has incompatible count, stride or extent')
                delta = source-start
                if (delta >= 0 and delta % stride == 0 and delta//stride < count
                        and bias <= source < source+shape.size <= bias+member['size']):
                    found.append({'layout_id': layout.layout_id, 'type_name': type_name,
                        'binding_id': binding['type_binding_id'], 'record_index': delta//stride,
                        'record_count': count, 'stride': stride, 'source_offset': source,
                        'address': address, 'size': shape.size,
                        'scope': 'declared_record_match', 'allocation_lifetime_proved': False})
        if len(found) > 1:
            raise ValueError('Record placement is ambiguous across declared bindings')
        self._check()
        return found[0] if found else None


def assemble_record_reads(reads, register, base, offset, size):
    """Require complete, nonoverlapping bytes at one captured register root.

    Read order does not affect byte order. Nothing is filled or inferred from
    source bytes, duplicate observations or another register's matching address.
    Unrelated nonintersecting reads may coexist in the same phase.
    """
    if (not isinstance(reads, list) or len(reads) > 16
            or any(not isinstance(r, dict) for r in reads)
            or register not in {f'a{i}' for i in range(8)}
            or type(base) is not int or type(offset) is not int
            or type(size) is not int or not 0 < size <= MAX_RECORD_BYTES
            or not 0 <= base <= 0xFFFFFF
            or not 0 <= base+offset < base+offset+size <= 0x1000000):
        raise ValueError('Record capture exceeds the existing bounded read budget')
    result, covered = bytearray(size), set()
    for read in reads:
        if read.get('base_register') != register:
            continue
        start = read.get('offset', 0)
        if type(start) is not int or not isinstance(read.get('bytes'), str):
            raise ValueError('Record capture requires actual byte-bearing reads with integer offsets')
        data = bytes.fromhex(read['bytes'])
        end = start+len(data)
        if not 1 <= len(data) <= 64:
            raise ValueError('Record capture requires actual byte-bearing reads of 1..64 bytes')
        if end <= offset or start >= offset+size:
            continue
        span = set(range(start-offset, end-offset))
        if (not offset <= start < end <= offset+size
                or _integer(read.get('address')) != base+start
                or covered.intersection(span)):
            raise ValueError('Record byte-bearing reads overlap or disagree with the bounded register view')
        result[start-offset:end-offset] = data
        covered.update(span)
    if len(covered) != size:
        raise ValueError('Record capture lacks complete byte-bearing read coverage')
    return bytes(result)
