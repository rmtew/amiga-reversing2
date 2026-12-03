"""Typed observations retain member scope without inferring pointer ownership."""
import hashlib
import json
from dataclasses import replace

import pytest

from amiga_reversing.disasm.disk_set import DiskSet, subject_identity
from amiga_reversing.disasm.source_package import _json
from amiga_reversing.disasm.source_package_publish import (
    load_published_source_package,
    publish_source_package,
)
from amiga_reversing.disasm.target_metadata import (
    CustomStructFieldMetadata as Field,
)
from amiga_reversing.disasm.target_metadata import (
    CustomStructMetadata as Struct,
)
from amiga_reversing.disasm.target_metadata import (
    TargetMetadata,
    TargetMetadataReviewStatus,
    TargetMetadataSeedOrigin,
    target_metadata_json_payload,
)
from amiga_reversing.tools.runtime_record_observation import (
    MemberRecordCatalog,
    project_record,
)
from tests.test_disk_set import fixture as disk_fixture


def shape():
    return Struct(name='Voice', size=12, fields=(Field('phase', 'word', 0, 2),
        Field('instrument', 'long', 4, 4, value_kind='struct_pointer', pointer_struct='Header',
              pointer_address_domain='runtime_only', pointer_symbol_group='fixture-headers'),
        Field('counter', 'byte', 10, 1)), seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS, review_status=TargetMetadataReviewStatus.SEEDED,
        citation='Synthetic field layout', source='synthetic')


DATA = bytes.fromhex('0002aabb00001000ccdd7fee')


@pytest.fixture
def fixture(tmp_path):
    project, target, media, manifest = disk_fixture(tmp_path)
    values = DiskSet.load(target, project_root=project).recover(media)[0]
    spec = next(m for m in manifest['members'] if m['id'] == 'overlay')
    metadata = TargetMetadata(target_type='raw_binary', entry_register_seeds=(), custom_structs=(shape(),
        Struct(name='Header', size=2, fields=(Field('value', 'word', 0, 2),), seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS,
               review_status=TargetMetadataReviewStatus.SEEDED, citation='Synthetic header')))
    raw = json.dumps(target_metadata_json_payload(metadata)).encode()
    (target/spec['analysis']['metadata']['path']).write_bytes(raw)
    spec['analysis']['metadata']['sha256'] = hashlib.sha256(raw).hexdigest()
    package = load_published_source_package(target)
    package['manifest']['target_identity_sha256'] = subject_identity(manifest)
    package['sha256'] = hashlib.sha256(_json(package['manifest'])).hexdigest()
    publish_source_package(package, target)
    manifest['package_sha256'] = package['sha256']
    (target/'manifest.json').write_text(json.dumps(manifest))
    owner = DiskSet.load(target, project_root=project)
    path = tmp_path/'overlay.bin'
    path.write_bytes(values['overlay'])
    catalog = MemberRecordCatalog(owner, 'overlay', path, revision=owner.revision)
    phase = {'status': 'hit', 'payload': {'status': 'pc_matched', 'payload_sha256': spec['sha256']},
        'runtime_member': {'member_id': 'overlay', 'analysis_owner': 'overlay', 'revision': owner.revision, 'epoch': 2},
        'capture': {'registers': {'a3': '0x1200'}, 'memory_reads': [
            {'address': '0x1200', 'base_register': 'a3', 'offset': 0, 'bytes': DATA.hex()}]}}
    return catalog, phase, path


def test_member_scoped_types_decode_values_keep_pointers_numeric_and_gaps_explicit(fixture):
    catalog, phase, _ = fixture
    r = catalog.capture(phase, 'Voice', 'a3', ['phase', 'instrument'])
    assert r['fields']['phase']['value'] == 2 and r['fields']['instrument']['value'] == 0x1000
    assert r['fields']['instrument']['pointer_address_domain'] == 'runtime_only'
    assert r['analysis_owner'] == 'overlay' and r['load_epoch'] == 2
    assert [(v['offset'], v['size']) for v in r['unknown_spans']] == [(2, 2), (8, 2), (11, 1)]
    assert not r['receiver_ownership_proved'] and not r['code_or_disk_admission']
    assert 'bytes' not in json.dumps(r)


@pytest.mark.parametrize('bad', [b'', DATA[:-1], hashlib.sha256(DATA).hexdigest()])
def test_digest_assertion_missing_or_wrong_width_capture_is_not_data(bad):
    with pytest.raises(ValueError, match='exact bounded bytes'):
        project_record(shape(), bad, ['phase'])


@pytest.mark.parametrize('change', ['member', 'revision', 'owner', 'payload', 'epoch', 'bytes', 'duplicate'])
def test_capture_requires_matching_member_revision_and_one_real_read(fixture, change):
    catalog, phase, _ = fixture
    if change in {'member', 'revision', 'owner'}:
        key = {'member': 'member_id', 'revision': 'revision', 'owner': 'analysis_owner'}[change]
        phase['runtime_member'][key] = 'other'
    elif change == 'payload':
        phase['payload']['payload_sha256'] = '0'*64
    elif change == 'epoch':
        phase['runtime_member']['epoch'] = True
    elif change == 'bytes':
        phase['capture']['memory_reads'][0].pop('bytes')
    else:
        phase['capture']['memory_reads'] *= 2
    with pytest.raises(ValueError, match='qualified|byte-bearing'):
        catalog.capture(phase, 'Voice', 'a3', ['phase'])


def test_same_size_wrong_owner_file_and_stale_metadata_fail(fixture):
    catalog, phase, path = fixture
    path.write_bytes(b'bad!')
    with pytest.raises(ValueError, match='SHA-256 differs'):
        catalog.capture(phase, 'Voice', 'a3', ['phase'])


@pytest.mark.parametrize('mutate', ['overlap', 'width', 'extent', 'inherited', 'array'])
def test_unproved_record_shapes_do_not_get_flattened(mutate):
    s = shape()
    if mutate == 'overlap':
        s = replace(s, fields=(*s.fields, Field('extra', 'word', 4, 2)))
    elif mutate == 'width':
        s = replace(s, fields=(replace(s.fields[0], size=4),))
    elif mutate == 'extent':
        s = replace(s, fields=(replace(s.fields[0], offset=12),))
    elif mutate == 'inherited':
        s = replace(s, base_struct='Other')
    else:
        s = replace(s, fields=(replace(s.fields[0], type='word_array'),))
    with pytest.raises(ValueError, match='flat type|fields overlap'):
        project_record(s, DATA, ['phase'])


def test_stale_revision_and_changed_bound_metadata_fail(fixture):
    catalog, phase, _ = fixture
    revision = catalog.revision
    catalog.revision = 'stale'
    with pytest.raises(ValueError, match='owner revision changed'):
        catalog.capture(phase, 'Voice', 'a3', ['phase'])
    catalog.revision = revision
    spec = catalog.owner.members['overlay']['analysis']['metadata']
    (catalog.owner.root/spec['path']).write_text('{}')
    with pytest.raises(ValueError, match='stale disk-set file identity'):
        catalog.capture(phase, 'Voice', 'a3', ['phase'])


def test_embedded_view_requires_full_owner_bytes_not_child_substitution(fixture, tmp_path):
    catalog, _, _ = fixture
    child = tmp_path/'child.bin'
    child.write_bytes(bytes.fromhex('4e75'))
    with pytest.raises(ValueError, match='length or SHA-256 differs'):
        MemberRecordCatalog(catalog.owner, 'return_view', child, revision=catalog.revision)


def placement_catalog():
    from types import SimpleNamespace
    c = MemberRecordCatalog.__new__(MemberRecordCatalog)
    c._check = lambda: None
    c.member = 'main'
    c.owner = SimpleNamespace(members={'main': {'size': 64,
        'context': {'address_model': 'runtime_absolute', 'load_address': 0x1000}},
        'alias': {'size': 24, 'context': {'address_model': 'runtime_absolute', 'load_address': 0x2000}}},
        owner=lambda name: ('main', 12) if name == 'alias' else ('main', 0))
    element = SimpleNamespace(type_binding={'binding_kind': 'custom_struct',
        'bound_type_id': 'Voice', 'type_binding_id': 'fixture-voice'}, kind='array',
        array_count=4, array_stride=12, offset=0, width=48)
    layout = SimpleNamespace(layout_id='fixture-records', hunk=0, source_start=0,
        source_end=48, elements=(element,))
    c.metadata = SimpleNamespace(custom_structs=(shape(),), data_block_layouts=(layout,))
    return c, layout, element


def test_declared_placement_uses_record_starts_and_keeps_alias_window_separate():
    c, _, _ = placement_catalog()
    assert c.locate(0x1018, 'Voice')['record_index'] == 2
    assert c.locate(0x1019, 'Voice') is None
    assert c.locate(0x1030, 'Voice') is None
    c.member = 'alias'
    result = c.locate(0x2000, 'Voice')
    assert result['source_offset'] == 12 and result['record_index'] == 1
    assert not result['allocation_lifetime_proved']
    assert c.locate(0x2018, 'Voice') is None


@pytest.mark.parametrize('change', ['stride', 'extent', 'duplicate'])
def test_ambiguous_or_incompatible_placement_is_not_guessed(change):
    c, layout, element = placement_catalog()
    if change == 'stride':
        element.array_stride = 8
    elif change == 'extent':
        layout.source_end = 40
    else:
        layout.elements *= 2
    with pytest.raises(ValueError, match='incompatible|ambiguous'):
        c.locate(0x1000, 'Voice')
