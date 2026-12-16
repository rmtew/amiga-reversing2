"""Normal participant propagation: selected, wider, and a retained caller red.

The caller requirement is deliberately red until the native generation owns
the complete caller/callee contribution.  A refusal is not its acceptance.
"""
import contextlib
import copy
import json
from threading import Event

import pytest

from amiga_reversing.tools import definition_checkpoint as dc
from tests.restore_workflow.cases import OperationRefusal
from tests.restore_workflow.fixture import (
    ROOT, fixture_backend, fresh_server, project_fixture, real_server,
)
from tests.test_restore_append_region_frontier import (
    Client, admit, annotation, case, contract, oracle,
)
from tests.test_restore_authored_identity import change
from tests.test_restore_region_call_contracts import replace_contract


@pytest.mark.parametrize('disk', [False, True])
@pytest.mark.parametrize('peer_edit', ['note', 'shared_type'])
def test_changed_opaque_domain_widens_without_blocking_foreground(
    tmp_path, disk, peer_edit, monkeypatch, record_property,
):
    """Complete wider output remains off-lock; current is never partial output."""
    with case(tmp_path, disk) as (fixture, start), real_server() as origin:
        first, peer = Client(origin, fixture), Client(origin, fixture)
        base = admit(first)
        frozen = first.call('inspect', source_offset=start + 44,
                            expected_revision=base, read_scope='current', include_outgoing_references=True)
        pin = frozen['definition_root_pin']
        old = contract(first, start)
        opaque = copy.deepcopy(old)
        opaque['effects']['memory'] = {'state': 'unknown'}
        entered, release = Event(), Event()
        original = dc.reconcile_artifact
        events, solves = [], []

        def after_native(*args, **kwargs):
            result = original(*args, **kwargs)
            solves.append(True)
            if len(solves) == 1:
                events.append('wider_native_output_ready')
                entered.set()
                assert release.wait(30), 'foreground overlap watchdog'
            return result

        with monkeypatch.context() as local:
            local.setattr(dc, 'reconcile_artifact', after_native)
            pending = replace_contract(first, start, opaque, pending=True)
            try:
                assert entered.wait(20)
                current = peer.call('inspect', source_offset=start + 44,
                                    expected_revision=base, include_outgoing_references=True)
                assert current['source_definition_row'] == frozen['source_definition_row']
                assert current['outgoing_references']['items'] == frozen['outgoing_references']['items']
                assert current['outgoing_references']['revision'] == base
                events.append('foreground_source_and_references_complete')
                foreground = (annotation(peer, start + 44, 'Foreground during opaque propagation.')
                    if peer_edit == 'note' else change(peer, start,
                        'target.custom_struct_field.rename',
                        {'struct_name': 'Pair', 'offset': 2, 'name': 'foreground_field'}))
                events.append('foreground_save_durable')
                assert not release.is_set()
                held = peer.call('inspect', source_offset=start + 44,
                    expected_revision=base, read_scope='held_revision',
                    definition_root_pin=pin,
                    include_outgoing_references=True)
                assert held['source_definition_row'] == frozen['source_definition_row']
                assert held['outgoing_references']['items'] == frozen['outgoing_references']['items']
                with pytest.raises(OperationRefusal):
                    peer.call('inspect', source_offset=start + 44,
                        expected_revision=base, read_scope='current', include_outgoing_references=True)
            finally:
                release.set()
            if peer_edit == 'shared_type':
                with pytest.raises(OperationRefusal, match='conflict|changed|dependency'):
                    first.complete(pending)
                assert first.call('state')['revision'] == foreground['revision']
                saved = None
            else:
                saved = first.complete(pending)
                assert saved['job']['scope'] == 'whole_accepted_cfg_reconciliation'
                assert saved['job']['region_preflight_refusal']
                assert saved['job']['discarded_work'] == saved['job']['retried_work'] == 0
                events.append('wider_save_durable')

        revision = first.call('state')['revision']
        view = first.call('inspect', source_offset=start + 44,
                         expected_revision=revision, include_outgoing_references=True)
        expected = 'Pair_foreground_field' if peer_edit == 'shared_type' else 'Pair_second'
        assert expected in str(view['instructions'])
        assert expected in str(view['outgoing_references'])
        assert view['outgoing_references']['revision'] == revision
        independent = oracle(fixture)
        proof = None
        if peer_edit == 'note':
            proof = first.call('verify', expected_revision=revision, binary_assets=True)
            assert proof['exact'] and (not disk or proof['coverage']['complete'])
        with fresh_server() as (fresh, replay):
            cold = Client(fresh, fixture)
            assert expected in str(cold.call('inspect', source_offset=start + 44,
                expected_revision=revision, include_outgoing_references=True))
            if saved:
                inverse = cold.call('rollback', expected_revision=revision,
                                   action_id=saved['actions'][0]['action_id'])
                assert inverse['revision'] == foreground['revision']
            inverse = cold.call('rollback', expected_revision=cold.call('state')['revision'],
                               action_id=foreground['action']['action_id'])
            assert inverse['revision'] == base
        assert not any(replay.values())
        record_property('opaque_propagation_gate', json.dumps({
            'disk': disk, 'peer_edit': peer_edit, 'events': events,
            'wider_native_runs': len(solves), 'oracle': independent,
            'frozen_proof': proof, 'saved_profile': saved['job']['reconciliation'] if saved else None,
            'gate_waits_are_not_latency_samples': True,
        }))


@contextlib.contextmanager
def caller_entry_case(tmp_path, disk, code=0, *, second=False, domain=None):
    """Same independent entry now actually calls an unseeded dependent body."""
    from tests.test_restore_caller_session import shared_storage_subsystem
    text, metadata, start, _ = shared_storage_subsystem(code, 0, cyclic=True, outside=True, call_first=True)
    text = text.replace('independent_call_reader: move.w 2(a4),d5\n rts\n',
        'independent_call_reader: bsr.w dependent_reader\n rts\n')
    text += 'dependent_reader: move.w 2(a4),d5\n rts\n'
    if second:
        peer=start+62+10*code
        text += 'peer_caller: bsr.w dependent_reader\n rts\n'
        if second!='dormant':
            metadata['seeded_code_entrypoints'].append({'hunk':0,'addr':peer,'name':'peer_caller',
                'source_locator':'ManualSeed:participant-peer-root','seed_origin':'manual_analysis',
                'review_status':'seeded','citation':'Independent public caller of the same real entry.'})
            metadata['entry_register_seeds'].append({**metadata['entry_register_seeds'][0],
                'entry_offset':peer,'register':'A4','struct_name':'Pair'})
    if domain=='alias':
        text=text.replace('dependent_reader: move.w 2(a4),d5','dependent_reader: move.l a4,0(a5)')
    elif domain=='escape':
        from tests.test_restore_caller_session import identity_summary
        effect=identity_summary();effect.update(entry_offset=start+56+10*code,
            function_summary_id='opaque_reader_escape',inputs=[],results=[],note='Explicit unknown escape domain; never empty.')
        effect['effects']['memory']={'state':'explicit','effects':[]}
        effect['effects']['escapes']={'state':'unknown'}
        metadata['function_summaries'].append(effect)
    if not disk:
        path = tmp_path / 'entry-caller.s'
        path.write_text(text)
        with project_fixture(source_path=path, metadata_fields=metadata) as fixture:
            yield fixture, start
    else:
        import shutil
        import tempfile
        from pathlib import Path
        from tests.test_disk_set import fixture as disk_fixture
        raw, _ = dc.cb.assemble_platform_source_text_with_c_backend('amiga-raw', text, project_root=ROOT)
        target = Path(tempfile.mkdtemp(prefix='restore_entry_caller_', dir=ROOT / 'targets'))
        target.rmdir()
        try:
            _, target, paths, _ = disk_fixture(tmp_path, project_root=ROOT, target_name=target.name,
                main_text=text, main_data=raw, main_metadata=metadata, return_offset=start)
            original = tmp_path / 'entry-caller.bin'
            original.write_bytes(raw)
            yield {'root': target, 'target': target.name, 'original': original,
                   'media_paths': paths, 'raw': raw, 'start': start}, start
        finally:
            shutil.rmtree(target, ignore_errors=True)


@pytest.mark.parametrize('disk', [False, True])
@pytest.mark.parametrize('code', [0, 64])
def test_new_entry_propagates_owned_callee_contribution(tmp_path, disk, code, record_property):
    """Unqualified acceptance requirement, never credit a safe refusal as green."""
    from tests.restore_workflow.scope import measured, set_phase
    from tests.restore_workflow.index_budget import violations
    with fixture_backend('append-first'), caller_entry_case(tmp_path, disk, code) as (fixture, start), real_server() as origin:
        client = Client(origin, fixture)
        base = admit(client)
        old_view = client.call('inspect', expected_revision=base, read_scope='current',
            source_offset=start + 56 + 10 * code, include_outgoing_references=True)
        # This is the actual normal register-seed operation, not installed
        # from_call metadata, a legacy source view or a fabricated native row.
        try:
            with measured(read_sets=True, allocation_counts=True) as work:
                set_phase('new_caller_save')
                saved = change(client, start, 'target.code.register_seed.add',
                    {'hunk': 0, 'addr': start + 50, 'register': 'A4', 'struct_name': 'Other'})
                set_phase('new_caller_current')
                view = client.call('inspect', expected_revision=saved['revision'],
                    source_offset=start + 56 + 10 * code, include_outgoing_references=True)
        except OperationRefusal as error:
            record_property('new_caller_first_refusal', json.dumps({
                'disk': disk, 'error': str(error),
                'head_preserved': client.call('state')['revision'] == base,
            }))
            raise
        oracle(fixture)
        assert 'Other_other' in view['source_definition_row']['text']
        assert 'Other_other' in str(view['outgoing_references']['items'])
        held = client.call('inspect', expected_revision=base, read_scope='held_revision',
            definition_root_pin=old_view['definition_root_pin'],
            source_offset=start + 56 + 10 * code, include_outgoing_references=True)
        assert held['source_definition_row'] == old_view['source_definition_row']
        assert held['outgoing_references']['items'] == old_view['outgoing_references']['items']
        proof = None
        if not code:
            proof = client.call('verify', expected_revision=saved['revision'], binary_assets=True)
            assert proof['exact'] and (not disk or proof['coverage']['complete'])
        with fresh_server() as (fresh, replay):
            cold = Client(fresh, fixture)
            result = cold.call('inspect', expected_revision=saved['revision'],
                source_offset=start + 56 + 10 * code, include_outgoing_references=True)
            assert result['source_definition_row'] == view['source_definition_row']
            assert result['outgoing_references']['items'] == view['outgoing_references']['items']
            inverse = cold.call('rollback', expected_revision=saved['revision'],
                action_id=saved['action']['action_id'])
            assert inverse['revision'] == base
        assert not any(replay.values())
        record_property('new_caller_success', json.dumps({'disk': disk, 'code': code,
            'job': saved['job'], 'work': work, 'budget_violations': violations(work),
            'cold_inverse_and_held': True, 'independent_bytes': proof}))
        assert saved['job']['reconciliation']['ordinary_work']['whole_owner_document_materialized'] is False, (
            'local new entry still needs whole-owner preparation; full oracle parity is not locality')
        # These retain their original meanings when the ownership red moves.
        assert not violations(work), violations(work)
        worker = next(v for p, v in work.items() if p.endswith(':semantic_job'))
        assert work['__coverage__']['worker_native_allocation_counts'] is True
        assert 0 < worker['native_allocation_calls'] <= 350
        assert 0 < worker['native_allocation_requested_bytes'] <= 2768552
        allowed = ((start + 50, start + 56), (start + 56 + 10 * code, start + 62 + 10 * code))
        for shape in work.get('__wire_shapes__', {}).values():
            site = shape.get('owned_source_site')
            if site is not None:
                assert site[0] == 0 and any(lo <= site[1] < hi for lo, hi in allowed), site
