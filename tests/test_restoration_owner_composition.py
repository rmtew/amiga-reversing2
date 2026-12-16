"""Native dependency witnesses, three-way ownership and conservative negatives."""
import contextlib
import copy
import json

import pytest

from amiga_reversing.disasm import restoration_owner_composition as composition
from amiga_reversing.disasm import restoration_owner_definitions as owners
from amiga_reversing.disasm.binary_source import resolve_target_binary_source
from amiga_reversing.tools import definition_checkpoint as dc
from amiga_reversing.tools import source_definition_records as sr
from tests.restore_workflow.fixture import (
    ROOT,
    SOURCE,
    nominal_pair_metadata,
    project_fixture,
)


def reconcile(document, fixture):
    document = dc.seal({**document, 'admission_policy_sha256': dc.sha(dc.canonical(document['policy']))})
    artifact, captured, _ = dc.reconcile_artifact(document, fixture['original'],control=True)
    with contextlib.closing(artifact):
        return sr.capture_source_definitions(document, artifact, captured)


@pytest.fixture
def subject(request, tmp_path):
    metadata = json.loads(dc.canonical(nominal_pair_metadata()))
    metadata['entry_register_seeds'] = []
    field = metadata['custom_structs'][0]['fields'][0]
    metadata['custom_structs'][0]['fields'].insert(0, {**field, 'name': 'first', 'offset': 0})
    path=SOURCE.with_name('two-owners.s')
    if getattr(request,'param',None)=='cross_boundary':
        path=tmp_path/'cross-boundary.s'
        path.write_text(SOURCE.with_name('two-owners.s').read_text().replace('move.w 2(a1),d0','move.w 10(a0),d0'))
    elif getattr(request,'param',None) in ('unknown_write','static_input'):
        kind=request.param
        path=tmp_path/(kind+'.s')
        # Both native input-domain controls retain the real four-byte helper
        # extent. This is a semantic change to the actual admitted program.
        replacement={'unknown_write':'move.l d0,(a0,d1.w)',
                     'static_input':'move.l $4.w,a0'}[kind]
        path.write_text(SOURCE.with_name('two-owners.s').read_text().replace('move.w 2(a0),d1',replacement))
    with project_fixture(source_path=path, metadata_fields=metadata) as fixture:
        policy = json.loads((fixture['root']/'target_metadata.json').read_text())
        base, artifact, _ = dc.migrate(fixture['original'], policy, member=fixture['target'],
            source_revision='public-two-owner-control', load_address=4096, entry_address=4096,
            capture_source_definitions=True)
        artifact.close()
        source = resolve_target_binary_source(fixture['root'], ROOT)
        def edit(document, command, parameters):
            return owners.apply(document, fixture['root'], source, command, parameters,
                                intent_identity='current_definition:'+document['revision'])
        for identity, start, end in [('pairs', 30, 38), ('tail', 38, 42)]:
            base = edit(base, 'target.data_block.layout.create', {'layout_id': identity, 'hunk': 0,
                'source_start': start, 'source_end': end, 'name': identity, 'default_unit': 'word'})
        base = reconcile(base, fixture)
        def bind(document, identity):
            return reconcile(edit(document, 'target.data_block.element.set', {'layout_id': identity,
                'offset': 0, 'width': 8 if identity == 'pairs' else 4, 'kind': 'array',
                'array_count': 2 if identity == 'pairs' else 1, 'array_stride': 4,
                'binding_kind': 'custom_struct', 'type_id': 'Pair'}), fixture)
        a, b = bind(base, 'pairs'), bind(base, 'tail')
        yield fixture, source, base, a, b, bind(a, 'tail')


def source_equal(a, b, *, policy=True):
    for key in (('policy',) if policy else ()) + ('source_globals', 'source_selections', 'source_presentation'):
        assert a[key] == b[key], key
    assert a['source_dependencies'].get('observed_inputs_unavailable')
    assert not any(r['kind'] == 11 for r in a['source_dependencies']['rows'])


@pytest.mark.parametrize('reverse', [False, True])
def test_native_misses_resolve_and_inverse_retracts_only_its_owner(subject, reverse):
    fixture, source, base, a, b, expected = subject
    first, second = (b, a) if reverse else (a, b)
    # A previously absent source type is part of the dependency witness.
    misses = [r for r in base['source_dependencies']['rows'] if r['kind'] == 2 and r['target'] in (30, 38)]
    assert misses and all(r['result_name'] is None for r in misses)
    merged, profile = composition.compose(base, first, second, fixture['root'], source)
    assert profile['native_reruns'] == 0 and profile['consumers'] > 0
    source_equal(merged, expected, policy=False)
    inverse, _ = composition.compose(first, base, merged, fixture['root'], source)
    source_equal(inverse, second)
    # Independent clean discovery is an oracle, not a merge prerequisite.
    clean, artifact, _ = dc.migrate(fixture['original'], merged['policy'], member=fixture['target'],
        source_revision='clean-composed-control', load_address=4096, entry_address=4096,
        capture_source_definitions=True)
    artifact.close()
    source_equal(merged, clean)


@pytest.mark.parametrize('subject',['cross_boundary'],indirect=True)
def test_actual_displaced_read_can_depend_on_both_adjacent_bindings(subject):
    fixture,source,base,a,b,clean=subject
    # Same-size instruction and same base root, but the read reaches the next
    # owner. Coalescing the two arrays makes a previously absent field resolve.
    assert not any(r.get('source_offset')==12 for r in a['source_globals']['expressions'])
    assert any(r.get('source_offset')==12 and r['expression']=='Pair_second'
               for r in clean['source_globals']['expressions'])
    with pytest.raises(ValueError,match='both edited owners'):
        composition.compose(base,a,b,fixture['root'],source)


@pytest.mark.parametrize(('change', 'match'), [
    ('missing', 'missing or stale'), ('stale', 'missing or stale'),
    ('unknown', 'unknown, destructive'), ('overlap', 'overlapping owner'),
    ('seed', 'entry/shared-storage'), ('changed_type', 'upstream semantic'),
    ('negative_cross_read', 'both edited owners'), ('partition', 'ownership partition'),
    ('context', 'immutable subject binding'), ('unknown_root', 'unknown dependency root'),
    ('future_column', 'unknown definition columns'),
    ('foreign_label','label contribution outside'),('missing_label','label partition'),
    ('false_label_claim','canonical positive/negative'),('namespace','namespace collision'),
    ('unknown_label_column','unknown label contribution'),
    ('runtime_alias','runtime/alias'),('call','entry/shared-storage'),('storage','entry/shared-storage'),
])
def test_unproved_or_changed_dependencies_refuse(subject, change, match):
    fixture, source, base, a, b, _ = (copy.deepcopy(v) for v in subject)
    if change == 'missing':
        a.pop('source_dependencies')
    elif change == 'stale':
        a['source_dependencies']['backend_sha256'] = '0'*64
    elif change == 'unknown':
        a['source_dependencies']['rows'][next(i for i,r in enumerate(a['source_dependencies']['rows']) if r['kind']==9)]['resolved_type'] = 0
    elif change == 'overlap':
        b = copy.deepcopy(a)
    elif change == 'seed':
        b['policy']['entry_register_seeds'] = [{'unknown': True}]
    elif change == 'changed_type':
        b['policy']['custom_structs'][0]['fields'][0]['name'] = 'changed'
        b['source_dependencies']['policy_sha256'] = dc.sha(dc.canonical({k:v for k,v in b['policy'].items() if k != 'entry_comments'}))
    elif change == 'context':
        b['context']['load_address'] += 2
    elif change == 'unknown_root':
        next(r for r in b['source_dependencies']['rows'] if r['kind']==10)['has_source_root'] = 0
    elif change == 'future_column':
        b['policy']['seeded_entities'][0]['future_column'] = 'preserve or refuse'
        b[owners.GROUP]['projected_sha256'] = owners.fingerprint(b['policy'])
    elif change == 'foreign_label':
        next(r for r in b['definitions']['labels'] if r['offset']==30)['confidence']=3
    elif change == 'missing_label':
        b['definitions']['labels'].pop()
    elif change == 'false_label_claim':
        next(r for r in a['definitions']['labels'] if r['offset']==30)['confidence']=2
    elif change == 'unknown_label_column':
        next(r for r in a['definitions']['labels'] if r['offset']==30)['future_support']='not certified'
    elif change == 'namespace':
        rows=b['source_globals']['labels'];rows[1]['name']=rows[0]['name']
    elif change == 'runtime_alias':
        b['policy']['execution_views']=[{'unresolved':True}]
    elif change == 'call':
        b['policy']['function_summaries']=[{'unresolved':True}]
    elif change == 'storage':
        b['policy']['absolute_storage_slots']=[{'unresolved':True}]
    elif change == 'negative_cross_read':
        # Simulate an additional native lookup dependency on the other owner;
        # its miss is not permission to assume independence.
        for d in (base,a,b):
            root = next(r for r in d['source_dependencies']['rows'] if r['kind']==10 and r['consumer']==24)
            d['source_dependencies']['rows'].append({**root,'target':38})
    else:
        a['source_selections'].pop()
    with pytest.raises(ValueError, match=match):
        composition.compose(base,a,b,fixture['root'],source)


@pytest.mark.parametrize('body', [
    'lea data(pc),a0\n move.w d0,(a0)\n rts\ndata: dc.w 0',
    'lea data(pc),a0\n pea data(pc)\n rts\ndata: dc.w 0',
    'lea data(pc),a1\n move.w (a0),d0\n rts\ndata: dc.w 0',
    'lea data(pc),a0\n jsr (a1)\n rts\ndata: dc.w 0',
    'lea data(pc),a0\n movea.l (a0),a1\n move.w (a1),d0\n rts\ndata: dc.l 0',
    'lea data(pc),a0\n tst.w (a0)\n beq.w done\n nop\ndone: rts\ndata: dc.w 0',
    'lea data(pc),a0\n move.w (a0,d0.w),d1\n rts\ndata: dc.w 0',
])
def test_actual_native_observer_does_not_certify_stores_unknowns_or_control(tmp_path, body):
    path = tmp_path/'negative.s'
    path.write_text(' SECTION code,code\n ORG $1000\n '+body+'\n')
    with project_fixture(source_path=path) as fixture:
        policy = json.loads((fixture['root']/'target_metadata.json').read_text())
        doc, artifact, _ = dc.migrate(fixture['original'], policy, member=fixture['target'],
            source_revision='negative-control', load_address=4096, entry_address=4096,
            capture_source_definitions=True)
        artifact.close()
        with pytest.raises(ValueError, match='unknown, destructive'):
            composition._witness(doc)
