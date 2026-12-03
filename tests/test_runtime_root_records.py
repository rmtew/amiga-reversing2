"""Root handoffs are distinct from load epochs, aliases and disk-build receipts."""
import copy
import hashlib
import json

import pytest

from amiga_reversing.disasm.disk_set import DiskSet, subject_identity
from amiga_reversing.disasm.source_package import _json
from amiga_reversing.disasm.source_package_publish import (
    load_published_source_package,
    publish_source_package,
)
from amiga_reversing.disasm.target_metadata import (
    CustomStructFieldMetadata,
    CustomStructMetadata,
    DataBlockElementKind,
    DataBlockElementMetadata,
    DataBlockLayoutMetadata,
    TargetMetadata,
    TargetMetadataReviewStatus,
    TargetMetadataSeedOrigin,
    target_metadata_json_payload,
)
from amiga_reversing.tools.runtime_record_observation import MemberRecordCatalog
from amiga_reversing.tools.runtime_root_records import (
    RootMemberRecordCatalog,
    absolute_capture_bytes,
)
from tests.test_disk_set import fixture as disk_fixture
from tests.test_runtime_record_observation import DATA, shape


@pytest.fixture
def fixture(tmp_path):
    raw = bytes.fromhex('70074e75')+bytes(range(60))
    text = ' SECTION code,code\n ORG $1000\n dc.b '+','.join(str(b) for b in raw)+'\n'
    project, target, media, manifest = disk_fixture(tmp_path, main_data=raw, main_text=text)
    values = DiskSet.load(target, project_root=project).recover(media)[0]
    spec = next(m for m in manifest['members'] if m['id'] == 'main')
    origin, review = TargetMetadataSeedOrigin.MANUAL_ANALYSIS, TargetMetadataReviewStatus.SEEDED
    binding = {'binding_kind': 'custom_struct', 'bound_type_id': 'Voice', 'type_binding_id': 'fixture-voices',
        'layout_id': 'fixture-records', 'element_offset': 0, 'element_width': 48, 'array_count': 4,
        'owner_action_id': 'fixture'}
    layout = DataBlockLayoutMetadata('fixture-records', 0, 16, 64, origin, review, 'Synthetic data extent',
        elements=(DataBlockElementMetadata('fixture-records', 0, 48, DataBlockElementKind.ARRAY,
            origin, review, 'Synthetic array', array_count=4, array_stride=12, type_binding=binding),))
    meta = TargetMetadata(target_type='raw_binary', entry_register_seeds=(), custom_structs=(shape(),
        CustomStructMetadata(name='Header', size=2, fields=(CustomStructFieldMetadata('value', 'word', 0, 2),),
            seed_origin=origin, review_status=review, citation='Synthetic header')), data_block_layouts=(layout,))
    encoded = json.dumps(target_metadata_json_payload(meta)).encode()
    (target/spec['analysis']['metadata']['path']).write_bytes(encoded)
    spec['analysis']['metadata']['sha256'] = hashlib.sha256(encoded).hexdigest()
    package = load_published_source_package(target)
    package['manifest']['target_identity_sha256'] = subject_identity(manifest)
    package['sha256'] = hashlib.sha256(_json(package['manifest'])).hexdigest()
    publish_source_package(package, target)
    manifest['package_sha256'] = package['sha256']
    (target/'manifest.json').write_text(json.dumps(manifest))
    owner = DiskSet.load(target, project_root=project)
    path = tmp_path/'main.bin';path.write_bytes(values['main'])
    phase = {'name': 'root', 'status': 'hit', 'pc': '0x1000', 'stable_key': 's0:00000000:instruction',
        'payload': {'status': 'pc_matched', 'payload_sha256': spec['sha256'], 'sample_size': 16,
                    'payload_offset': '0x0', 'runtime_base': '0x1000', 'matching_offsets': ['0x0']},
        'capture': {'registers': {'a3': '0x1010'}, 'memory_reads': [
            {'base_register': 'a3', 'offset': 0, 'address': '0x1010', 'bytes': DATA.hex()},
            {'base_register': None, 'offset': None, 'address': '0x1010', 'bytes': (DATA*4).hex()}]}}
    runner = {'kind': 'fixture_original_media_scenario', 'status': 'ok', 'backend': 'copperline',
        'revision': owner.revision, 'preflight': {'input_contract_satisfied': True},
        'guest_memory_writes': 0, 'guest_register_writes': 0,
        'member_subject': {'target_id': manifest['id'], 'analysis_member_id': 'main',
                           'artifact_sha256': spec['sha256'], 'context': spec['context']},
        'mount_provenance': {'contract_role': 'pinned_original_input', 'write_protected': True},
        'loaded_payloads': [{'member': 'main', 'runtime_base': 0x1000, 'source_offset': 0,
                             'byte_exact': True, 'size': len(raw), 'sha256': spec['sha256']}],
        'observation': {'scenario': {'phases': [phase]}}}
    return owner, path, runner, phase


def catalog(fixture):
    owner, path, runner, _ = fixture
    return RootMemberRecordCatalog(owner, 'main', path, revision=owner.revision, runner=runner)


def test_root_record_needs_no_fabricated_load_epoch_and_preserves_unknowns(fixture):
    c = catalog(fixture);phase = fixture[3]
    result = c.capture(phase, 'Voice', 'a3', ['phase', 'instrument'])
    assert result['fields']['phase']['value'] == 2 and result['load_epoch'] is None
    assert result['root_mapping_scope'] == 'full_owner_handoff_without_observed_member_load'
    assert result['unknown_spans'] and not result['code_or_disk_admission']
    assert c.locate(result['address'], 'Voice')['record_count'] == 4
    owner, path, _, phase = fixture
    with pytest.raises(ValueError, match='qualified for this member'):
        MemberRecordCatalog(owner, 'main', path, revision=owner.revision).capture(
            phase, 'Voice', 'a3', ['phase'])


def test_complete_declared_array_capture_can_interpret_smaller_observed_active_prefix(fixture):
    c = catalog(fixture)
    result = c.capture_array(fixture[3], 'Voice', 0x1010, 2, ['phase', 'instrument'])
    assert result['count'] == 2 and result['declared_records_from_start'] == 4
    assert len(result['rows']) == 2 and result['rows'][1]['fields']['instrument']['value'] == 0x1000
    assert result['active_span_sha256'] == hashlib.sha256(DATA*2).hexdigest()
    assert not result['global_count_or_allocation_bound_proved'] and not result['code_or_disk_admission']


@pytest.mark.parametrize('change', ['subject', 'revision', 'context', 'owner', 'partial', 'hash', 'duplicate', 'writes', 'readonly', 'preflight'])
def test_root_context_requires_the_real_full_owner_and_uninjected_provenance(fixture, change):
    owner, path, runner, _ = fixture
    if change == 'subject': runner['member_subject']['analysis_member_id'] = 'overlay'
    elif change == 'revision': runner['revision'] = 'stale'
    elif change == 'context': runner['member_subject']['context'] = {'load_address': 0x2000}
    elif change == 'owner': path.write_bytes(b'X'*path.stat().st_size)
    elif change == 'partial': runner['loaded_payloads'][0]['size'] -= 1
    elif change == 'hash': runner['loaded_payloads'][0]['sha256'] = '0'*64
    elif change == 'duplicate': runner['loaded_payloads'] *= 2
    elif change == 'writes': runner['guest_register_writes'] = 1
    elif change == 'readonly': runner['mount_provenance']['write_protected'] = False
    else: runner['preflight']['input_contract_satisfied'] = False
    with pytest.raises(ValueError, match='context|owner|handoff|SHA-256'):
        catalog(fixture)


@pytest.mark.parametrize('change', ['payload', 'offset', 'base', 'phase', 'loaded', 'epoch', 'sample', 'duplicate'])
def test_root_phase_still_requires_its_actual_fresh_namespace_and_rejects_prior_loads(fixture, change):
    runner, phase = fixture[2:]
    if change == 'payload': phase['payload']['payload_sha256'] = '0'*64
    elif change == 'offset': phase['payload']['payload_offset'] = '0x2'
    elif change == 'base': phase['payload']['runtime_base'] = '0x2000'
    elif change == 'phase': phase['status'] = 'not_hit'
    elif change == 'loaded': runner['observation']['scenario']['phases'].insert(0,
        {'name': 'load', 'loaded_member_observation': {'status': 'load_started'}})
    elif change == 'epoch': phase['runtime_member'] = {'epoch': 1}
    elif change == 'sample': phase['payload']['sample_size'] = 4
    else: runner['observation']['scenario']['phases'] *= 2
    with pytest.raises(ValueError, match='phase|match|load'):
        catalog(fixture).capture(phase, 'Voice', 'a3', ['phase'])


def test_later_failure_or_load_does_not_retroactively_erase_an_earlier_root_sample(fixture):
    runner, phase = fixture[2:]
    runner['status'] = 'failed'
    runner['observation']['scenario']['phases'].append({'name': 'later_load', 'status': 'not_hit',
        'loaded_member_observation': {'status': 'load_started'}})
    result = catalog(fixture).capture(phase, 'Voice', 'a3', ['phase'])
    assert result['session_status'] == 'failed' and result['fields']['phase']['value'] == 2
    assert not result['code_or_disk_admission']


def test_mutated_or_foreign_phase_and_out_of_binding_array_are_not_accepted(fixture):
    c = catalog(fixture);phase = fixture[3]
    altered = copy.deepcopy(phase);altered['capture']['registers']['a3'] = '0x101c'
    with pytest.raises(ValueError, match='actual retained'):
        c.capture(altered, 'Voice', 'a3', ['phase'])
    for address, count in ((0x1011, 1), (0x1010, 5), (0x1010, 0), (0x1010, True)):
        with pytest.raises(ValueError, match='binding'):
            c.capture_array(phase, 'Voice', address, count, ['phase'])


@pytest.mark.parametrize('change', ['gap', 'overlap', 'overread', 'register', 'oversize'])
def test_absolute_array_fragments_need_complete_exact_capture_coverage(change):
    reads = [{'address': 0x1000, 'bytes': (DATA*4).hex()}]
    if change == 'gap': reads[0]['bytes'] = reads[0]['bytes'][:-2]
    elif change == 'overlap': reads *= 2
    elif change == 'overread': reads[0]['bytes'] += '00'
    elif change == 'register': reads[0]['base_register'] = 'a3'
    else: reads[0]['bytes'] = '00'*65
    with pytest.raises(ValueError, match='coverage|span|limit'):
        absolute_capture_bytes(reads, 0x1000, 48)


def test_root_projection_rehashes_owner_at_capture_time_and_rejects_child_substitution(fixture, tmp_path):
    owner, path, runner, phase = fixture
    c = catalog(fixture)
    original = path.read_bytes()
    path.write_bytes(b'X'*len(original))
    with pytest.raises(ValueError, match='SHA-256'):
        c.capture(phase, 'Voice', 'a3', ['phase'])
    path.write_bytes(original)
    with pytest.raises(ValueError, match='context'):
        RootMemberRecordCatalog(owner, 'return_view', path, revision=owner.revision, runner=runner)
    child = tmp_path/'child.bin';child.write_bytes(bytes.fromhex('4e75'))
    with pytest.raises(ValueError, match='length or SHA-256 differs'):
        RootMemberRecordCatalog(owner, 'return_view', child, revision=owner.revision, runner=runner)


@pytest.mark.parametrize('status', ['ok', 'failed', 'incomplete'])
def test_qualified_prior_samples_retain_their_actual_overall_session_status(fixture, status):
    fixture[2]['status'] = status
    result = catalog(fixture).capture(fixture[3], 'Voice', 'a3', ['phase'])
    assert result['session_status'] == status
    assert not result['code_or_disk_admission']


def test_active_array_prefix_may_use_larger_real_chunks_only_inside_canonical_declaration(fixture):
    owner, path, runner, phase = fixture
    phase['capture']['memory_reads'][1]['bytes'] = (DATA*3).hex()
    c = catalog(fixture)
    result = c.capture_array(phase, 'Voice', 0x1010, 2, ['phase'])
    assert result['active_span_sha256'] == hashlib.sha256(DATA*2).hexdigest()
    with pytest.raises(ValueError, match='coverage'):
        c.capture_array(phase, 'Voice', 0x1010, 4, ['phase'])
    phase['capture']['memory_reads'][1]['bytes'] = (DATA*4+b'\0').hex()
    with pytest.raises(ValueError, match='span'):
        catalog(fixture).capture_array(phase, 'Voice', 0x1010, 2, ['phase'])


def test_resumed_original_checkpoint_cannot_satisfy_fresh_cold_root_qualifier(fixture):
    owner, path, runner, _ = fixture
    runner['kind'] = 'foft_checkpoint_resume_scenario'
    runner['execution_origin'] = 'checkpoint_resume'
    # Even copying valid inherited loads into the envelope cannot qualify a resume.
    with pytest.raises(ValueError, match='uninjected original-media owner'):
        RootMemberRecordCatalog(owner, 'main', path, revision=owner.revision, runner=runner)
