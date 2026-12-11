"""Normal selected-root acceptance. Red until an owned closure replaces the owner.

Correctness and durable undo precede the work assertion: a rejected proposal or
fast no-op must never qualify as a selected root edit. No new API or producer.
"""
import time
from collections import Counter
from unittest.mock import patch

import pytest

from amiga_reversing.tools import definition_checkpoint as dc
from tests.restore_workflow.cases import source, undo, mutate, clean_reopen_agreement
from tests.restore_workflow.scope import measured, set_phase
from tests.test_restore_owner_label_control import admitted_owner, root_seed
from tests.test_restore_caller_session import MemberSession, normal_current
from tests.test_restore_region_disk import selected, clean_disk
from tests.restore_workflow.fixture import fresh_server


@pytest.mark.parametrize('disk', [False, True])
@pytest.mark.parametrize('code', [0, 64])
def test_normal_root_uses_only_its_admitted_closure(tmp_path, disk, code, record_property):
    """Same already-reachable helper, not a broad newly discovered component."""
    with admitted_owner(tmp_path, disk, code) as (c, f, current, start, admission):
        base = c.ready()['revision']
        original = source(c)
        authored = mutate(c, 'comment.edit', {'text': 'Authored outside selected root output.'}, offset=start+44)
        old_owner = selected(f)[1] if disk else normal_current(f)
        old = old_owner.document()
        native = dc.reconcile_artifact
        inputs = []
        def observe(document, *args, **kwargs):
            inputs.append({'spans': len(document['definitions']['spans']),
                           'facts': len(document['definitions']['facts']),
                           'requests': len(document['definitions']['label_requests'])})
            return native(document, *args, **kwargs)
        from amiga_reversing.tools import definition_resources as resources
        memory_before = resources.memory_status()
        pool_before = resources.POOL.counters()
        set_phase('selected_root_save')
        began = time.perf_counter()
        with measured(read_sets=True, allocation_counts=True) as work, patch.object(dc, 'reconcile_artifact', observe):
            added = root_seed(c, 'selected_overlap', 24)
        elapsed = time.perf_counter()-began
        memory_after = resources.memory_status()
        pool_after = resources.POOL.counters()
        live_owner = selected(f)[1] if disk else normal_current(f)
        live = live_owner.document()
        layout = {}
        for family in ('facts', 'label_requests'):
            name = 'definitions/'+family
            prior, after = old_owner.manifest['groups'][name], live_owner.manifest['groups'][name]
            changed = after['chunks'].changed_keys(prior['chunks'])
            ordinal_only = []
            for key in changed:
                a, b = prior['chunks'].get(key), after['chunks'].get(key)
                if a is not None and b is not None:
                    aa, bb = old_owner._chunk(name,a), live_owner._chunk(name,b)
                    if Counter(dc.canonical(r) for _,r in aa) == Counter(dc.canonical(r) for _,r in bb):
                        ordinal_only.append(key)
            layout[family] = {'changed_cells':len(changed), 'semantic_unchanged_cells':ordinal_only}
        # Existing v1 ownership must not be relabelled as a partial claim.
        from amiga_reversing.tools.source_definition_records import require_control_output_header
        with pytest.raises(ValueError,match='ownership'):
            require_control_output_header({**live['definitions']['output_ownership'],
                'region':{'section':0,'start':24,'end':30}},live['input']['size'])
        # The added root does not change accepted instruction closure at all.
        # It does change authored root and native fact/request contributions.
        assert live['definitions']['spans'] == old['definitions']['spans']
        assert Counter(dc.canonical(r) for r in live['definitions']['facts']) != Counter(dc.canonical(r) for r in old['definitions']['facts'])
        assert any(r['addr'] == 24 and r['name'] == 'selected_overlap' for r in live['policy']['seeded_code_entrypoints'])
        assert 'Authored outside selected root output.' in str(c.call('inspect', source_offset=start+44))
        if disk:
            clean_disk(c, control_occurrences=True)
        else:
            clean_reopen_agreement(c, dependency_kinds=(9,10,11,12,13,15), control_occurrences=True)
        with fresh_server() as (server, _):
            fresh = MemberSession(server, f)
            assert source(fresh) == source(c)
            undo(fresh, added['action'])
            assert 'Authored outside selected root output.' in str(fresh.call('inspect', source_offset=start+44))
            undo(fresh, authored['action'])
            assert fresh.ready()['revision'] == base and source(fresh) == original
        profile = added['job']['reconciliation']
        record_property('selected_root', {'disk': disk, 'unrelated_routines': code,
            'admission_seconds': admission, 'durable_save_seconds': elapsed,
            'actual_native_inputs': inputs, 'operation_work': work,
            'primary_layout':layout, 'memory_before':memory_before,'memory_after':memory_after,
            'resource_pool_before':pool_before,'resource_pool_after':pool_after,
            'memory_scope':'Whole test/server process, not isolated native peak; pool counters are owned retained capacity, not RSS.',
            'reconciliation': profile, 'accepted_closure_unchanged': True,
            'clean_multiset_source': True, 'restart_inverse': True})
        # Deliberately strict and shared with the original locality gate.
        # Header authentication/index ancestry is reported separately; it may
        # not be substituted for materialized/solved unrelated source payload.
        assert profile['ordinary_work']['whole_owner_document_materialized'] is False
        assert all(row['spans'] <= 3 for row in inputs), 'root edit imported unrelated accepted instructions'
        assert profile['ordinary_work']['source_selections_replanned'] <= 3
