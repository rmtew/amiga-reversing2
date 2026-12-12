"""Accepted call inputs are semantic records, never reconstructed page layouts.

The normal active-view publication gate remains an explicit refusal until its
complete owned outputs can be replaced by the shared region transaction.
"""
import copy
import contextlib
import json
import shutil
import tempfile
import time
from pathlib import Path

import pytest

from amiga_reversing.tools import definition_checkpoint as dc
from amiga_reversing.tools import definition_routine_inputs as routines
from amiga_reversing.tools import source_definition_records as records
from tests.test_definition_call_inputs import call_routine


@contextlib.contextmanager
def normal_active_call(tmp_path, policy, disk):
    """A saved v4 view is migration input, not an extra normal edit route."""
    from tests.restore_workflow.fixture import ROOT, project_fixture, real_server
    from tests.test_restore_caller_session import MemberSession, normal_current
    text = (' SECTION code,code\n ORG $1000\n'
            ' movea.l 0(a3),a0\n bsr.w consumer\n rts\n'
            'consumer: move.w 4(a0),d0\n move.w 2(a1),d1\n rts\n')
    from amiga_reversing.disasm.target_metadata import (TargetMetadata, target_metadata_json_payload,
        CustomStructMetadata, CustomStructFieldMetadata, EntryRegisterSeedMetadata,
        EntryRegisterSeedKind, TargetMetadataSeedOrigin, TargetMetadataReviewStatus)
    metadata = json.loads(dc.canonical(target_metadata_json_payload(TargetMetadata(target_type='raw_binary',
        entry_register_seeds=tuple(EntryRegisterSeedMetadata(entry_offset=r['entry_offset'], register=r['register'],
            kind=EntryRegisterSeedKind.STRUCT_PTR, struct_name=r['struct_name'], note=r['note'])
            for r in policy['entry_register_seeds']),
        custom_structs=tuple(CustomStructMetadata(name=r['name'], size=r['size'],
            fields=tuple(CustomStructFieldMetadata(**{**f, 'type':f['type'].upper(),
                'value_kind':'struct_pointer' if f.get('pointer_struct') else 'scalar'}) for f in r['fields']),
            seed_origin=TargetMetadataSeedOrigin.MANUAL_ANALYSIS, review_status=TargetMetadataReviewStatus.SEEDED,
            citation='Public accepted call-boundary fixture.') for r in policy['custom_structs'])))))
    TargetMetadata.from_dict(metadata)
    with contextlib.ExitStack() as stack:
        if disk:
            from tests.test_disk_set import fixture as make_disk
            from tests.test_restore_region_disk import selected
            raw, _ = dc.cb.assemble_platform_source_text_with_c_backend('amiga-raw', text, project_root=ROOT)
            directory = Path(tempfile.mkdtemp(prefix='call_boundary_', dir=ROOT/'targets'));directory.rmdir()
            _, target, paths, _ = make_disk(tmp_path, project_root=ROOT, target_name=directory.name,
                main_data=raw, main_text=text, main_metadata=metadata, return_offset=8)
            stack.callback(shutil.rmtree, target, ignore_errors=True)
            f = {'root': target, 'target': target.name, 'media_paths': paths, 'raw': raw, 'evidence_offset': 0}
        else:
            path = tmp_path/'active-call.s';path.write_text(text)
            f = stack.enter_context(project_fixture(source_path=path, metadata_fields=metadata))
        origin = stack.enter_context(real_server());client = MemberSession(origin, f)
        client.call('state', migrate_current_definitions=True,
                    **({'media_paths': f['media_paths']} if disk else {}))
        current = selected(f)[1] if disk else normal_current(f)
        saved = current.set_routine_source_inputs(start=10, end=20,
            from_call={'start': 0, 'site': 4}, expected_revision=current.revision)
        assert saved.value(routines.GROUP)[0]['call_context']['schema'] == 'nominal-direct-call-source-context-v4'
        yield client, f, saved


def normal_edit(client, command, parameters, *, wait=True):
    row = client.call('inspect', source_offset=0)
    result = client.call('interpret', expected_revision=row['revision'], command_id=command,
        context=row.get('target_context', {'kind':'target'}) if command.startswith('target.') else row['commands']['context'],
        parameters=parameters, evidence={'reason':'Accepted active call lifecycle contract.',
            'evidence_refs':[row['locator']['row_key']]})
    return client.complete(result) if wait else result


@pytest.mark.parametrize('disk', [False, True])
def test_normal_active_call_lifecycle_preserves_explicit_refusal(tmp_path, call_routine, disk, record_property):
    from threading import Event
    from unittest.mock import patch
    from tests.restore_workflow.cases import OperationRefusal, undo
    from tests.restore_workflow.fixture import fresh_server
    from tests.test_restore_caller_session import MemberSession
    from amiga_reversing.tools import definition_type_scopes as scopes
    with normal_active_call(tmp_path, call_routine.document()['policy'], disk) as (client, f, saved):
        assert 'Cell_value' in str(client.call('inspect', source_offset=10))
        assert 'Other_value' not in str(client.call('inspect', source_offset=14))
        before = client.ready()['revision']
        entered, release = Event(), Event()
        native = scopes.save
        def gated(*args, **kwargs):
            entered.set();assert release.wait(30)
            return native(*args, **kwargs)
        with patch.object(scopes, 'save', gated):
            pending = normal_edit(client, 'target.custom_struct_field.rename',
                {'struct_name':'Cell', 'offset':4, 'name':'renamed_value'}, wait=False)
            assert entered.wait(30)
            try:
                assert 'Cell_value' in str(client.call('inspect', source_offset=10))
                note = normal_edit(client, 'comment.edit', {'text':'Independent active-call note.'})
                assert not release.is_set()
            finally:
                release.set()
            with pytest.raises(OperationRefusal, match='scoped source dependencies need reconciliation'):
                client.complete(pending)
        assert client.ready()['revision'] == note['revision']
        with fresh_server() as (origin, _):
            reopened = MemberSession(origin, f)
            assert 'Independent active-call note.' in str(reopened.call('inspect', source_offset=0))
            assert 'Cell_value' in str(reopened.call('inspect', source_offset=10))
            undo(reopened, note['action'])
            assert reopened.ready()['revision'] == before
        record_property('active_call', {'disk':disk, 'normal_semantic_gate':'refused',
            'legacy_prepare':saved.commit_profile,
            'requests':[{'operation':r['operation'], 'seconds':r['seconds'],
                'route_timing':r['route_timing']} for r in client.requests]})


@pytest.mark.xfail(strict=True, reason='accepted active-call output has no shared region publication contract')
@pytest.mark.parametrize('disk', [False, True])
def test_normal_active_call_and_type_edit_share_one_authority(tmp_path, call_routine, disk):
    from tests.restore_workflow.cases import mutate, undo
    from tests.restore_workflow.fixture import fresh_server
    from tests.test_restore_caller_session import MemberSession
    with normal_active_call(tmp_path, call_routine.document()['policy'], disk) as (client, f, saved):
        before = client.ready()['revision']
        changed = normal_edit(client, 'target.custom_struct_field.rename',
                         {'struct_name': 'Cell', 'offset': 4, 'name': 'renamed_value'})
        with fresh_server() as (origin, _):
            reopened = MemberSession(origin, f)
            assert 'Cell_renamed_value' in str(reopened.call('inspect', source_offset=10))
            undo(reopened, changed['action'])
            assert reopened.ready()['revision'] == before


def test_call_boundary_has_one_cold_and_current_meaning(call_routine):
    current = call_routine
    units = routines._call_units(current, {"start": 0, "site": 4})
    boundary = records.AcceptedCallBoundary.current(current, units, (10, 20))
    portable = records.AcceptedCallBoundary.document(current.document(), units, (10, 20))
    assert boundary.subject == portable.subject
    dll, _ = routines._pin_decoder(current.manifest['header']['backend_sha256'])
    assert boundary.solve(current.raw, dll)['inputs'] == [
        {'register': 'A0', 'struct_name': 'Cell'},
        {'register': 'A3', 'struct_name': 'Container'}]
    changed = current.document()
    changed['policy']['entry_register_seeds'][0]['struct_name'] = 'Other'
    assert records.AcceptedCallBoundary.document(changed, units, (10, 20)).subject != boundary.subject
    changed = current.document()
    changed['member'] = 'same-address-overlay'
    assert records.AcceptedCallBoundary.document(changed, units, (10, 20)).subject != boundary.subject


def test_call_boundary_consumes_real_intermediate_effects(call_routine, record_property):
    # The first BSR calls gate; the second BSR supplies the consumer context.
    # Same transfer as full analysis: an unproved intermediate call destroys
    # A0; an explicitly preserved A0 survives. No concrete pointee is supplied.
    raw = bytes.fromhex('206b00006100000e610000044e75302800044e754e75')
    policy = copy.deepcopy(call_routine.document()['policy'])
    policy['entry_register_seeds'] = [policy['entry_register_seeds'][0],
        {**policy['entry_register_seeds'][1], 'entry_offset': 14}]
    summary = {'function_summary_id': 'accepted_gate', 'hunk': 0, 'callable_kind': 'direct', 'entry_offset': 20,
        'inputs': [{'location': {'kind': 'register', 'register': 'A0', 'width': 4},
                    'value_kind': 'abi_pointer'}],
        'results': [{'kind': 'identity_input',
                     'location': {'kind': 'register', 'register': 'A0', 'width': 4}, 'input_index': 0}],
        'effects': {'schema_version': 1,
            'registers': {'state': 'explicit', 'locations': [
                {'location': {'kind': 'register', 'register': f'{kind}{i}', 'width': 4},
                 'effect': 'preserved' if kind == 'A' and i in (0, 7) else 'clobbered'}
                for kind in ('D', 'A') for i in range(8)]},
            'memory': {'state': 'explicit', 'effects': []}, 'escapes': {'state': 'explicit', 'escapes': []}}}
    policy['function_summaries'] = [summary]
    path = call_routine.original.parent / 'calls.bin'
    path.write_bytes(raw)
    doc, artifact, _ = dc.migrate(path, policy, member='calls', source_revision='public',
        load_address=0, entry_address=0, capture_source_definitions=True)
    artifact.close()
    units = [u for u in doc['source_selections'] if u['source_offset'] <= 8]
    boundary = records.AcceptedCallBoundary.document(doc, units, (14, 20))
    dll, _ = routines._pin_decoder(doc['backend_sha256'])
    # Executable old-input control: the historical types-only preparation
    # cannot transport this real intermediate call's accepted identity effect.
    with pytest.raises(ValueError, match='wider input/effect boundary'):
        routines._native_call(raw, units, policy['custom_structs'], boundary.value['roots'], dll)
    result = boundary.solve(raw, dll)
    assert result['inputs'] == [{'register': 'A0', 'struct_name': 'Cell'}]
    record_property('intermediate_call', {'nodes':result['nodes'], 'visits':result['visits'],
        'boundary_work':result['accepted_boundary_work']})
    unknown = copy.deepcopy(doc)
    unknown['policy']['function_summaries'] = []
    absent = records.AcceptedCallBoundary.document(unknown, units, (14, 20))
    assert absent.subject != boundary.subject
    with pytest.raises(ValueError, match='wider input/effect boundary'):
        absent.solve(raw, dll)
    clobbered = copy.deepcopy(doc)
    clobbered['policy']['function_summaries'][0]['results'] = []
    clobbered['policy']['function_summaries'][0]['effects']['registers']['locations'][8]['effect'] = 'clobbered'
    assert records.AcceptedCallBoundary.document(clobbered, units, (14, 20)).solve(raw, dll)['inputs'] == []


def test_call_boundary_rejects_changed_bytes_and_engine(call_routine):
    current = call_routine
    units = routines._call_units(current, {'start': 0, 'site': 4})
    boundary = records.AcceptedCallBoundary.current(current, units, (10, 20))
    dll, _ = routines._pin_decoder(current.manifest['header']['backend_sha256'])
    bad = bytearray(current.raw);bad[-1] ^= 1
    with pytest.raises(ValueError, match='original binding'):
        boundary.solve(bytes(bad), dll)
    bad = current.document();bad['backend_sha256'] = '0' * 64
    with pytest.raises(ValueError, match='executed engine'):
        records.AcceptedCallBoundary.document(bad, units, (10, 20)).solve(current.raw, dll)


def test_portable_call_validation_rejects_omitted_producer_head(call_routine):
    from tests.test_definition_call_inputs import derive
    document = derive(call_routine).document()
    document['source_selections'] = [u for u in document['source_selections'] if u['source_offset'] != 0]
    with pytest.raises(ValueError, match='stale or incompatible call'):
        routines.validate_call_contexts(document)


def test_call_input_does_not_authorize_legacy_outside_reader_publication(call_routine, tmp_path):
    """Input transport is not complete region/call output ownership."""
    from amiga_reversing.tools.definition_revisions import RevisionStore
    # Consumer now calls the outside reader instead of owning its instruction.
    raw = bytes.fromhex('206b0000610000044e7530280004610000044e75322900024e75')
    original = tmp_path/'outside-call.bin';original.write_bytes(raw)
    doc, artifact, _ = dc.migrate(original, call_routine.document()['policy'], member='outside-call',
        source_revision='public', load_address=0, entry_address=0, capture_source_definitions=True)
    artifact.close()
    current = RevisionStore(tmp_path/'outside-store').import_current(doc, original, expected_parent=None)
    units = routines._call_units(current, {'start':0, 'site':4})
    boundary = records.AcceptedCallBoundary.current(current, units, (10,20))
    dll, _ = routines._pin_decoder(doc['backend_sha256'])
    assert {'register':'A0', 'struct_name':'Cell'} in boundary.solve(current.raw, dll)['inputs']
    with pytest.raises(ValueError, match='routine source inputs refused'):
        current.set_routine_source_inputs(start=10, end=20, from_call={'start':0, 'site':4},
            expected_revision=current.revision)
    assert current.store.resolve_head() == current.revision


@pytest.mark.parametrize('disk,code', [(False,0), (False,64), (True,0), (True,64)])
def test_current_call_input_work_is_visible_on_admitted_owner(tmp_path, disk, code, record_property):
    from tests.test_restore_owner_label_control import admitted_owner
    from tests.restore_workflow.scope import measured, set_phase
    with admitted_owner(tmp_path, disk, code=code) as (client, f, current, start, admission):
        set_phase('accepted_call_input')
        began = time.perf_counter()
        with measured(read_sets=True, allocation_counts=True) as work:
            units = routines._call_units(current, {'start':0, 'site':14})
            boundary = records.AcceptedCallBoundary.current(current, units, (24,30))
            dll, _ = routines._pin_decoder(current.manifest['header']['backend_sha256'])
            result = boundary.solve(current.raw, dll)
        assert {'register':'A2', 'struct_name':'Pair'} in result['inputs']
        assert result['accepted_boundary_work']['producer_rows'] > 0
        assert result['accepted_boundary_work']['native_allocation_calls'] > 0
        record_property('admitted_call_input', {'disk':disk, 'unrelated_routines':code,
            'admission_seconds':admission, 'preparation_seconds':time.perf_counter()-began,
            'work':work, 'boundary_work':result['accepted_boundary_work'],
            'normal_active_context_qualified':False})
