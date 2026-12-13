"""Dependency-checked composition of closed read-only owner binding changes.

The native ordinary solver supplies converged roots and negative type queries.
This is a three-way edit of accepted definitions, not a resolver, replay or
permission to merge arbitrary physically separated ranges. Wider subjects keep
exact-parent publication and conservative conflict behavior.
"""
import copy
import hashlib
from pathlib import Path

from amiga_reversing.disasm import restoration_owner_definitions as owners
from amiga_reversing.tools import definition_checkpoint as dc

GROUP = 'source_dependencies'
_SOURCE=Path(__file__)
_SOURCE_SHA=hashlib.sha256(_SOURCE.read_bytes()).hexdigest()


def _refuse(reason):
    raise ValueError('dependency_conflict: '+reason)


def _rows(rows, key):
    result = {}
    for row in rows:
        identity = key(row)
        if identity in result:
            _refuse('ambiguous source-definition ownership')
        result[identity] = row
    return result


def _owners(doc):
    return _rows(doc['policy'].get('data_block_layouts', []), lambda x: x['layout_id'])


def _span(row):
    return row['hunk'], row['source_start'], row['source_end']


def _contains(spans, section, offset):
    return any(s == section and start <= offset < end for s, start, end in spans)


def _witness(doc):
    group = doc.get(GROUP, {})
    if (group.get('schema') != 'restore-source-dependencies-v1' or
            group.get('input') != doc['input'] or group.get('backend_sha256') != doc['backend_sha256'] or
            group.get('policy_sha256') != dc.sha(dc.canonical({
                k: v for k, v in doc['policy'].items() if k != 'entry_comments'}))):
        _refuse('missing or stale native dependency witness')
    return _witness_rows(doc,group)


def _witness_rows(doc,group):
    """Native read-only/affine closure, after the caller authenticates inputs."""
    proofs = [r for r in group['rows'] if r['kind'] == 9]
    expected = {(r['section_index'], r['offset'], r['size']) for r in doc['definitions']['spans']}
    observed = {(r['section'], r['consumer'], r['width']) for r in proofs}
    if observed != expected or len(proofs) != len(expected) or any(r['resolved_type'] != 1 for r in proofs):
        _refuse('subject has unknown, destructive or nonliteral dependencies')
    roots = {}
    for row in group['rows']:
        if row['kind'] == 10:
            if not row['has_source_root']:
                _refuse('unknown dependency root')
            targets=roots.setdefault((row['section'], row['consumer']), set())
            targets.add((row['target_section'],row['target']))
            # Native type lookup uses the base, while field eligibility also
            # reads the effective extent (including a negative lookup). Width
            # is bounded by the accepted instruction, never an owner-size scan.
            width=row['width'];start=row['target']+row['displacement']
            if type(width) is not int or not 0<=width<=16 or start<0 or start+width>doc['input']['size']:
                _refuse('unknown memory extent')
            targets.update((row['target_section'],start+i) for i in range(width))
    return group, roots


def _label_demands(doc):
    """Required names/requests from the canonical projection, including absence.

    A label's strength is an output of these producers, not an immutable CFG
    input. Unknown producer forms still fail the enclosing closed-subject proof.
    """
    policy=doc['policy']
    named={(r.get('hunk',0),r['addr']) for r in policy.get('seeded_entities',[])
           if r.get('type')=='data' and r.get('name')}
    named.update((r.get('hunk',0),r['addr']) for family in ('seeded_code_labels','seeded_code_entrypoints')
                 for r in policy.get(family,[]) if r.get('name'))
    named.update((r['section_index'],r['offset']) for r in doc['definitions']['label_requests'] if r['confidence']>=3)
    return named


def _label_delta(before,after,spans):
    key=lambda r:(r['section_index'],r['offset'])
    a,b=(_rows(d['definitions']['labels'],key) for d in (before,after))
    if a.keys()!=b.keys():_refuse('label partition changed; complete producer replacement required')
    claims=(_label_demands(before),_label_demands(after))
    changed={k for k in a if a[k]!=b[k]}
    if any(not _contains(spans,*site) for site in changed):
        _refuse('label contribution outside changed owners')
    if any({k:v for k,v in a[site].items() if k!='confidence'} !=
           {k:v for k,v in b[site].items() if k!='confidence'} for site in changed):
        _refuse('unknown label contribution requires complete producer replacement')
    for required in claims:
        if any(_contains(spans,*site) and site not in a for site in required):
            _refuse('label lacks its canonical positive/negative producer claim')
    # Validate complete owned claims even when a false output tries to look
    # unchanged. A delta-only check would miss a new required producer whose
    # label was incorrectly left at its old inferred strength.
    for site in a:
        if not _contains(spans,*site):continue
        for rows,required in zip((a,b),claims,strict=True):
            confidence=rows[site]['confidence']
            if (type(confidence) is not int or confidence not in (1,2,3) or
                    (confidence==3)!=(site in required)):
                _refuse('label strength lacks its canonical positive/negative producer claim')
    return a,b,changed


def _namespace(doc):
    """Claims from native accepted records, never a scan of rendered spelling."""
    names={}
    def claim(name,identity):
        if not name:return
        if name in names and names[name]!=identity:_refuse('source namespace collision')
        names[name]=identity
    for row in doc['source_globals']['labels']:
        identity=('source',row.get('source_section_index',0),row.get('source_offset',0))
        claim(row.get('name'),identity)
        if row.get('has_storage_label'):claim(row.get('storage_name'),identity)
    for row in doc['source_globals']['runtime_aliases']:
        claim(row.get('name'),('source',row.get('source_section_index',0),row.get('source_offset',0)))
    for row in doc['source_globals']['declarations']:
        identity=(('source',row.get('section_index',0),row.get('offset',0)) if row.get('has_source_target') else
                  ('declaration',dc.sha(dc.canonical({k:v for k,v in row.items() if k not in ('source_symbol_row','identifier_definition')}))))
        claim(row.get('name'),identity)
    return names


def compose(base, desired, live, directory, source):
    """Apply only this owner's source delta; preserve independent accepted work.

    Initial scope is bindings on existing fixed-extent owners, unchanged scalar
    types and upstream inputs, with a native closed read-only-subject witness.
    Unknown lookups count as reads. Cross-owner consumers are conflicts.
    """
    from amiga_reversing.tools.definition_resources import read
    read(_SOURCE,sha256=_SOURCE_SHA,category='tool-source')
    for doc in (base, desired, live):
        if any(doc.get(k) != base.get(k) for k in (
                'schema', 'member', 'source_revision', 'backend_sha256', 'context', 'input')):
            _refuse('immutable subject binding changed')
        owners.validate(doc)
        if owners.GROUP not in doc:
            _refuse('missing independent owner definitions')
        if doc['context']['platform'] != 'amiga-raw':
            _refuse('platform effects need wider composition')
        if any(doc.get(k) for k in ('source_record_views', 'source_routine_inputs', 'source_expression_ownership')):
            _refuse('scoped view requires wider composition')
        if any(doc['policy'].get(k) for k in ('entry_register_seeds', 'function_summaries',
                                             'absolute_storage_slots', 'rsset_use_site_bindings')):
            _refuse('entry/shared-storage contracts require wider composition')
        if any(doc['policy'].get(k) for k in ('runtime_observation_views','runtime_data_ranges')):
            _refuse('runtime/alias scope requires wider composition')
        # The normal raw loader records its existing full-source affine view.
        # Authenticate it against this owner, not its display name or a fixture
        # offset. Other mappings/lifetimes are not certified by source spans.
        for view in doc['policy'].get('execution_views',[]):
            if (any(type(view.get(k)) is not int for k in ('source_start','source_end','base_addr')) or
                (view['source_start'],view['source_end'],view['base_addr']) !=
                    (0,doc['input']['size'],doc['context']['load_address']) or
                view.get('runtime_view_provenance') not in (None,'configured') or
                view.get('runtime_view_use') not in (None,'control')):
                _refuse('runtime/alias scope requires wider composition')
        from amiga_reversing.disasm.restoration_current_semantics import (
            _check_type_scope,
        )
        _check_type_scope({'custom_structs': []}, {'custom_structs': doc['policy'].get('custom_structs', [])})
        if any(doc[owners.GROUP]['independent'][k] for k in ('manual_runtime_address_refs', 'manual_data_references')):
            _refuse('imported pointer/reference inputs need wider composition')
        projected = owners.compose(doc, directory, source)
        if any(projected['policy'].get(k, []) != doc['policy'].get(k, []) for k in owners.FAMILIES):
            _refuse('effective owner contribution does not match independent definitions')
        from amiga_reversing.tools.source_definition_records import require_control_output_ownership
        require_control_output_ownership(doc)
        _namespace(doc)
    old, new, current = (_owners(d) for d in (base, desired, live))
    if old.keys() != new.keys() or old.keys() != current.keys():
        _refuse('owner creation/removal needs wider composition')
    edited = {k for k in old if old[k] != new[k]}
    concurrent = {k for k in old if old[k] != current[k]}
    if not edited or edited & concurrent:
        _refuse('overlapping owner definitions')
    groups_roots = [_witness(d) for d in (base, desired, live)]
    # Extents, identity and names must remain stable in this first lane.
    for name in old:
        for row in (new[name], current[name]):
            if {k: v for k, v in row.items() if k != 'elements'} != {
                    k: v for k, v in old[name].items() if k != 'elements'}:
                _refuse('owner geometry or naming changed')
    edited_spans = [_span(old[k]) for k in edited]
    concurrent_spans = [_span(old[k]) for k in concurrent]
    all_spans = [_span(row) for row in old.values()]
    for i, (s, a, b) in enumerate(all_spans):
        if any(s == t and a < d and c < b for t, c, d in all_spans[i+1:]):
            _refuse('aliasing source owners')
    owned_policy = {*owners.FAMILIES, 'data_block_layouts', 'entry_comments'}
    for doc in (desired, live):
        if ({k: v for k, v in doc['policy'].items() if k not in owned_policy} !=
                {k: v for k, v in base['policy'].items() if k not in owned_policy} or
                {k:v for k,v in doc['definitions'].items() if k!='labels'} !=
                {k:v for k,v in base['definitions'].items() if k!='labels'} or
                {k: v for k, v in doc[owners.GROUP].items() if k != 'projected_sha256'} !=
                {k: v for k, v in base[owners.GROUP].items() if k != 'projected_sha256'}):
            _refuse('upstream semantic input changed')
    labels,desired_labels,label_changes=_label_delta(base,desired,edited_spans)
    _,live_labels,concurrent_labels=_label_delta(base,live,concurrent_spans)
    if label_changes & concurrent_labels:_refuse('overlapping label producers')
    # The numerical address-input graph must agree, independently of whether a
    # type query hit. A changed unknown/alias would invalidate this equality.
    roots = groups_roots[0][1]
    if any(other[1] != roots for other in groups_roots[1:]):
        _refuse('source-root dependency changed')
    affected = {site for site, targets in roots.items()
                if any(_contains(edited_spans, s, o) for s, o in targets)}
    for site in affected:
        if any(_contains(concurrent_spans, s, o) for s, o in roots[site]):
            _refuse('consumer depends on both edited owners')
    result = copy.deepcopy(live)
    result['policy']['data_block_layouts'] = [new[r['layout_id']] if r['layout_id'] in edited else r
                                             for r in live['policy']['data_block_layouts']]
    result = owners.compose(result, directory, source)
    # Preserve the complete imported control contribution. Only certified
    # data-owner label demands change; facts, roots, edges, requests and body
    # coverage remain exact. A changed label partition or opaque support widens.
    result['definitions']={**live['definitions'],'labels':[
        desired_labels[k] if k in label_changes else live_labels[k] for k in sorted(labels)]}

    def patch(rows_a, rows_b, rows_live, key, allowed, *, additions=False):
        a, b, c = (_rows(rows, key) for rows in (rows_a, rows_b, rows_live))
        if not additions and a.keys() != b.keys():
            _refuse('source ownership partition changed')
        changed = {k for k in a.keys() | b.keys() if a.get(k) != b.get(k)}
        for k in changed:
            row = b.get(k, a.get(k))
            if not allowed(row) or c.get(k) != a.get(k):
                _refuse('dependent source decision overlaps or lacks provenance')
            if k in b:
                c[k] = b[k]
            else:
                c.pop(k, None)
        return c, changed

    def address(row):
        return row.get('source_section_index', row.get('section_index', 0)), row.get('source_offset', 0)

    selections, _ = patch(base['source_selections'], desired['source_selections'], live['source_selections'],
        address, lambda r: (address(r) in affected if r['kind'] == 'instruction' else
            any(s == r['section_index'] and a <= r['source_offset'] and
                r['source_offset']+r['source_size'] <= b for s, a, b in edited_spans)))
    result['source_selections'] = [selections[k] for k in sorted(selections)]
    # Existing emitter references expressions by source/operand, never list
    # position. Declaration order remains unchanged and no ordinal is invented.
    from amiga_reversing.tools.definition_expression_ownership import (
        key as expression_key,
    )
    for doc in (base, desired, live):
        if any(r['kind'] != 1 or r.get('symbol_index', 0) for r in doc['source_globals']['expressions']):
            _refuse('non-source expression requires wider composition')
    expressions, _ = patch(base['source_globals']['expressions'], desired['source_globals']['expressions'],
        live['source_globals']['expressions'], expression_key, lambda r: address(r) in affected, additions=True)
    result['source_globals']['expressions'] = [expressions[k] for k in sorted(expressions)]
    labels, _ = patch(base['source_globals']['labels'], desired['source_globals']['labels'],
        live['source_globals']['labels'], address,
        lambda r: _contains(edited_spans, *address(r)))
    result['source_globals']['labels'] = [labels[k] for k in sorted(labels)]
    def declaration_key(r):
        return (r['kind'], r.get('section_index', 0), r.get('offset', 0)) if r.get('has_source_target') else (r['kind'], r['name'])
    declarations, _ = patch(base['source_globals']['declarations'], desired['source_globals']['declarations'],
        live['source_globals']['declarations'], declaration_key,
        lambda r: r.get('has_source_target') and _contains(edited_spans, r.get('section_index', 0), r.get('offset', 0)))
    result['source_globals']['declarations'] = [declarations[declaration_key(r)] for r in live['source_globals']['declarations']]
    names=_namespace(result)
    # Independently prove that the composed owner projection makes exactly the
    # same positive/absent demands used by the accepted regional result.
    _label_delta(live,result,edited_spans)
    for name in ('runtime_aliases', 'schema'):
        if any(d['source_globals'][name] != base['source_globals'][name] for d in (desired, live)):
            _refuse('global alias or schema dependency changed')
    if any(d['source_presentation'] != base['source_presentation'] for d in (desired, live)):
        _refuse('presentation dependency changed')
    # Replace native query outcomes only at affected consumers, retaining both
    # positive and absent lookups for the independent result.
    witness = copy.deepcopy(groups_roots[2][0])
    witness['rows'] = [r for r in witness['rows'] if (r['section'], r['consumer']) not in affected]
    witness['rows'] += [r for r in groups_roots[1][0]['rows'] if (r['section'], r['consumer']) in affected]
    # The source delta is closed, but neighbouring same-type owners may be
    # coalesced differently by a clean solver (array_count, for example).
    # These optional model snapshots are not the dependency proof. Retract
    # them instead of presenting stitched snapshots as converged inputs.
    witness['rows'] = [r for r in witness['rows'] if r['kind'] not in dc.OPTIONAL_MODEL_OBSERVATIONS]
    witness['observed_inputs_unavailable'] = 'Independent source composition did not recompute converged model inputs.'
    witness['rows'].sort(key=lambda r: (r['section'], r['consumer'], r['kind'], r['target_section'], r['target']))
    witness['policy_sha256'] = dc.sha(dc.canonical({k: v for k, v in result['policy'].items() if k != 'entry_comments'}))
    result[GROUP] = witness
    result['source_definition_admission_sha256'] = dc.sha(dc.canonical({
        k: result[k] for k in ('source_globals', 'source_selections', 'source_presentation')}))
    result['admission_policy_sha256'] = dc.sha(dc.canonical(result['policy']))
    return dc.seal(result), {'owners': len(edited), 'consumers': len(affected),
                             'label_contributions':len(label_changes),'concurrent_label_contributions':len(concurrent_labels),
                             'native_reruns': 0, 'source_partition': 'unchanged',
                             'input_subject_instructions':sum(len(d['definitions']['spans']) for d in (base,desired,live)),
                             'input_dependency_rows':sum(len(g[0]['rows']) for g in groups_roots),
                             'namespace_records_read':sum(len(d['source_globals'][k]) for d in (base,desired,live,result)
                                 for k in ('labels','declarations','runtime_aliases')),
                             'result_namespace_claims':len(names),
                             'proof_scope':'native closed read-only subject, unchanged control/request contribution and owned label demands'}
